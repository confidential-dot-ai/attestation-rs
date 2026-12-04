//! Bare-metal Intel TDX attestation example.
//!
//! Run on a TDX-enabled machine:
//!   cargo run --example tdx --features "tdx,attest"

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This example requires Linux.");
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    use attestation::{PlatformResult, PlatformType, Policies, TdxParams};

    let nonce = b"example-tdx-nonce";

    eprintln!("Generating TDX attestation evidence...");
    let evidence_json = attestation::attest(
        PlatformType::Tdx,
        nonce,
        &attestation::AttestOptions::default(),
    )
    .await
    .expect("attestation failed");

    eprintln!("Evidence: {} bytes", evidence_json.len());

    eprintln!("Verifying...");
    let policies = Policies {
        tdx: Some(TdxParams {
            report_data: Some(nonce.to_vec()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let verified = attestation::Verifier::default()
        .evaluate(&evidence_json, &policies)
        .await
        .expect("verification failed");

    eprintln!("Passed: {}", verified.passed());
    eprintln!(
        "Launch digest: {}",
        verified.platform.claims().launch_digest
    );
    if let PlatformResult::Tdx(result) = &verified.platform {
        if let Some(tcb_status) = &result.tcb_status {
            eprintln!("TCB status: {:?}", tcb_status.tcb_status);
            eprintln!("FMSPC: {}", tcb_status.fmspc);
        }
    }

    println!("{}", String::from_utf8_lossy(&evidence_json));
}
