// scoring.rs
use crate::types::{Features, Severity};

#[derive(Debug, Clone)]
pub struct Deduction {
    pub rule: &'static str,
    pub points: u8, // points deducted
    pub reason: &'static str,
}

pub struct ScoreResult {
    pub score: u8,          // 0..=100
    pub severity: Severity, // Low / Medium / High
    pub deductions: Vec<Deduction>,
}

/// Compute a risk score from collected features.
/// Starts at 100 and deducts per finding.
pub fn score(features: &Features) -> ScoreResult {
    let mut score: i32 = 100;
    let mut deds: Vec<Deduction> = Vec::new();

    // 1) Mint authority present (-35)
    if features.mint_authority_present {
        apply(
            &mut score,
            &mut deds,
            "MINT_AUTHORITY_SET",
            35,
            "Mint authority can inflate supply at any time",
        );
    }

    // 2) Freeze authority present (-20)
    if features.freeze_authority_present {
        apply(
            &mut score,
            &mut deds,
            "FREEZE_AUTHORITY_SET",
            20,
            "Freeze authority can block transfers or freeze accounts",
        );
    }

    // 3) Transfer fee (Token-2022) (-15 if > 3%)
    if let Some(bps) = features.transfer_fee_bps_max {
        if bps > 300 {
            apply(
                &mut score,
                &mut deds,
                "TRANSFER_FEE_HIGH",
                15,
                "High transfer fee detected (>3%)",
            );
        }
    }

    // 4) Transfer hook present (Token-2022) (-20)
    if features.transfer_hook_present {
        apply(
            &mut score,
            &mut deds,
            "TRANSFER_HOOK_PRESENT",
            20,
            "Transfer hook can selectively block sells (honeypot risk)",
        );
    }

    // 5) Holder concentration (Top-5)
    if let Some(pct) = features.top5_share_pct {
        if pct >= 70.0 {
            apply(
                &mut score,
                &mut deds,
                "TOP5_CONCENTRATION_70_PLUS",
                25,
                "Top-5 wallets hold ≥70% of supply (high rug risk)",
            );
        } else if pct >= 50.0 {
            apply(
                &mut score,
                &mut deds,
                "TOP5_CONCENTRATION_50_PLUS",
                15,
                "Top-5 wallets hold ≥50% of supply",
            );
        }
    }

    // 6) LP lock/burn (-25 if explicitly unlocked; small nudge if unknown)
    match features.lp_locked {
        Some(false) => apply(
            &mut score,
            &mut deds,
            "LP_NOT_LOCKED",
            25,
            "LP tokens are not locked/burned (liquidity can be pulled)",
        ),
        Some(true) => { /* no deduction */ }
        None => apply(
            &mut score,
            &mut deds,
            "LP_STATUS_UNKNOWN",
            5,
            "Cannot verify LP lock/burn status",
        ),
    }

    // Clamp and derive severity
    let score = score.clamp(0, 100) as u8;
    let severity = match score {
        0..=39 => Severity::High,
        40..=69 => Severity::Medium,
        _ => Severity::Low,
    };

    ScoreResult {
        score,
        severity,
        deductions: deds,
    }
}

fn apply(
    score: &mut i32,
    deds: &mut Vec<Deduction>,
    rule: &'static str,
    pts: u8,
    reason: &'static str,
) {
    *score -= pts as i32;
    deds.push(Deduction {
        rule,
        points: pts,
        reason,
    });
}
