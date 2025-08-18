mod detectors;
mod scoring;
mod types;

use solana_client::rpc_client::RpcClient;
use solana_sdk::pubkey::Pubkey;
use types::Report;

fn main() {
    // Example: public Solana RPC
    let rpc = RpcClient::new("https://api.mainnet-beta.solana.com".to_string());

    // Example mint: SOL wrapped token (So111...)
    let mint_str = "So11111111111111111111111111111111111111112";
    let mint = Pubkey::from_str(mint_str).expect("invalid pubkey");

    // Fetch current slot
    let slot = rpc.get_slot().expect("cannot fetch slot");

    // Run detectors
    let (features, findings) = detectors::detect_mint_authority(&rpc, &mint, slot);

    // Score
    let scored = scoring::score(&features);

    // Build report
    let report = Report {
        mint: mint_str.to_string(),
        score: scored.score,
        severity: scored.severity,
        features,
        findings,
    };

    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
