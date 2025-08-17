use std::borrow::Cow;
use std::sync::Arc;

use anyhow::{Context, Result};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{account::Account, pubkey::Pubkey};
use spl_token::state as spl_token_legacy;

use crate::types::{Features, Finding, Severity};

/// Public entry: run all detectors on a given mint
pub fn run_all(rpc: &RpcClient, mint: &Pubkey) -> (Features, Vec<Finding>) {
    let mut features = Features::default();
    let mut findings = Vec::new();

    // 1) Mint & Freeze authority (works for legacy & token-2022)
    if let Err(e) = detect_mint_and_freeze(rpc, mint, &mut features, &mut findings) {
        findings.push(Finding {
            rule: Cow::Borrowed("DETECT_MINT_FREEZE_ERROR"),
            severity: Severity::Low,
            details: serde_json::json!({ "msg": "Could not determine mint/freeze authority", "error": e.to_string() }),
            slot: current_slot_safe(rpc),
        });
    }

    // 2) Transfer-fee + Transfer-hook (Token-2022 extensions)
    if let Err(e) = detect_token2022_extensions(rpc, mint, &mut features, &mut findings) {
        // Not all mints are Token-2022; report low-severity info only when unpack attempt fails
        findings.push(Finding {
            rule: Cow::Borrowed("TOKEN2022_EXTENSION_CHECK"),
            severity: Severity::Low,
            details: serde_json::json!({ "msg": "Could not read Token-2022 extensions; mint may be legacy SPL or unpack failed", "error": e.to_string() }),
            slot: current_slot_safe(rpc),
        });
    }

    (features, findings)
}

/// Read the account once (helper)
fn get_mint_account(rpc: &RpcClient, mint: &Pubkey) -> Result<Account> {
    rpc.get_account(mint)
        .with_context(|| format!("rpc.get_account({}) failed", mint))
}

/// Detector: presence of mint & freeze authorities
fn detect_mint_and_freeze(
    rpc: &RpcClient,
    mint: &Pubkey,
    features: &mut Features,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let slot = current_slot_safe(rpc);
    let account = get_mint_account(rpc, mint)?;

    // Try legacy SPL-Token first (fast, strict)
    if let Ok(legacy_mint) = spl_token_legacy::Mint::unpack(&account.data) {
        let mint_auth_present = legacy_mint.mint_authority.is_some();
        let freeze_auth_present = legacy_mint.freeze_authority.is_some();

        features.mint_authority_present = mint_auth_present;
        features.freeze_authority_present = freeze_auth_present;

        if mint_auth_present {
            findings.push(Finding {
                rule: Cow::Borrowed("MINT_AUTHORITY_SET"),
                severity: Severity::High,
                details: serde_json::json!({"msg": "Mint authority is set; supply can be changed"}),
                slot,
            });
        }
        if freeze_auth_present {
            findings.push(Finding {
                rule: Cow::Borrowed("FREEZE_AUTHORITY_SET"),
                severity: Severity::Medium,
                details: serde_json::json!({"msg": "Freeze authority is set; accounts can be frozen"}),
                slot,
            });
        }

        return Ok(());
    }

    // Fallback to account-decoder (covers parsed/Token-2022 layouts without hard dependency)
    if let Ok(ui_mint) = solana_account_decoder::parse_token::parse_mint(&account.data) {
        let mint_auth_present = ui_mint.mint_authority.is_some();
        let freeze_auth_present = ui_mint.freeze_authority.is_some();

        features.mint_authority_present = mint_auth_present;
        features.freeze_authority_present = freeze_auth_present;

        if mint_auth_present {
            findings.push(Finding {
                rule: Cow::Borrowed("MINT_AUTHORITY_SET"),
                severity: Severity::High,
                details: serde_json::json!({"msg": "Mint authority is set; supply can be changed"}),
                slot,
            });
        }
        if freeze_auth_present {
            findings.push(Finding {
                rule: Cow::Borrowed("FREEZE_AUTHORITY_SET"),
                severity: Severity::Medium,
                details: serde_json::json!({"msg": "Freeze authority is set; accounts can be frozen"}),
                slot,
            });
        }

        return Ok(());
    }

    // If both decoders fail, return error so caller can log a soft finding.
    anyhow::bail!("Neither legacy SPL nor parse_token could decode mint data")
}

/// Detector: Token-2022 extensions (transfer-fee & transfer-hook)
fn detect_token2022_extensions(
    rpc: &RpcClient,
    mint: &Pubkey,
    features: &mut Features,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    // These imports are inside the fn so projects without token-2022 can feature-gate easily.
    use spl_token_2022::{
        extension::{
            BaseStateWithExtensions, StateWithExtensions, transfer_fee::TransferFeeConfig,
            transfer_hook::TransferHook,
        },
        state::Mint as Mint2022,
    };

    let slot = current_slot_safe(rpc);
    let account = get_mint_account(rpc, mint)?;

    // Try unpacking as Token-2022 with extensions
    let state = StateWithExtensions::<Mint2022>::unpack(&account.data)
        .context("StateWithExtensions::<Mint2022>::unpack failed")?;

    // Transfer Fee
    if let Ok(cfg) = state.get_extension::<TransferFeeConfig>() {
        // Prefer the currently-active (newer) epoch settings if present
        let bps = cfg
            .newer_transfer_fee
            .transfer_fee_basis_points
            .max(cfg.older_transfer_fee.transfer_fee_basis_points) as u32;

        features.transfer_fee_bps_max = Some(bps);

        findings.push(Finding {
            rule: Cow::Borrowed("TRANSFER_FEE_PRESENT"),
            severity: Severity::Medium,
            details: serde_json::json!({
                "msg": "Transfer fee is configured (Token-2022)",
                "basis_points_max": bps
            }),
            slot,
        });
    }

    // Transfer Hook
    if state.get_extension::<TransferHook>().is_ok() {
        features.transfer_hook_present = true;

        findings.push(Finding {
            rule: Cow::Borrowed("TRANSFER_HOOK_PRESENT"),
            severity: Severity::Medium,
            details: serde_json::json!({
                "msg": "Transfer Hook extension detected (Token-2022). Program can run custom logic on transfers."
            }),
            slot,
        });
    }

    Ok(())
}

/// Defensive slot fetch: never fail the whole pipeline just for slot.
fn current_slot_safe(rpc: &RpcClient) -> u64 {
    rpc.get_slot().unwrap_or(0)
}

