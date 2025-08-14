use std::borrow::Cow;

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Finding {
    pub rule: Cow<'static, str>,
    pub severity: Severity,
    pub details: serde_json::Value,
    pub slot: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Features {
    pub mint_authority_present: bool,
    pub freeze_authority_present: bool,
    pub transfer_fee_bps_max: Option<u32>,
    pub transfer_hook_present: bool,
    pub top5_share_pct: Option<f64>,
    pub lp_locked: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Report {
    pub mint: String,
    pub score: u8,
    pub severity: Severity,
    pub features: Features,
    pub findings: Vec<Finding>,
}
