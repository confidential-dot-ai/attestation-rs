# Changelog

All notable changes to `attestation-rs` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Releases tag the
`attestation` and `attestation-cli` crate version and alias the corresponding
`ghcr.io/confidential-dot-ai/attestation-api` image manifest.

## [0.12.1] - 2026-12-27

HTTP `/verify`, the CLI flags and exit codes, and the Rust API are unchanged
from `v0.12.0`; only the value of `NRAS_GPU_URL` changes, to the v4 endpoint.
Verifiers on this version verify driver 595.112.13 GPUs through NRAS and still
verify 595.71.05 GPUs. Held NRAS answers work in both directions between this
version and `v0.11.0`/`v0.12.0`.

### Fixed
- GPU evidence goes to NRAS's v4 endpoint (`/v4/attest/gpu`, the new
  `NV_NRAS_GPU_URL` default) with claims version 4.0, chosen by device kind.
  The v3 endpoint refuses driver 595.112.13 evidence under every claims
  version (error 4024); v4 returns the same device claims for 595.71.05
  evidence (B200 and B300 checked live). NRAS answers held under the v3 URL
  (by attesters up to 0.12.0) are still used, and answers are recorded under
  both the v4 and v3 URLs so older verifiers find them too. attestation-api
  warns when `nras.gpu_url` is a v3 URL. NVSwitch evidence still goes to
  `/v3/attest/switch` with claims version 2.0 (#265).
- NRAS tokens get 60 seconds of clock leeway on `nbf` and `exp`, so a token
  checked right after NRAS issued it no longer fails as not yet valid (#265).
- A forced refresh of collateral read from the disk cache asks the vendor
  once even within the recheck interval. A stale NRAS key set from an earlier
  run no longer fails with "NRAS signed with a key it has not published yet"
  (#265).

## [0.12.0] - 2026-12-27

HTTP `/verify` and CLI interfaces remain backwards-compatible with `v0.11.0`.
Building or running with the `nvidia-gpu-attest` feature now needs NVIDIA
Attestation SDK 2026.11.23 (`libnvat.so.2`, libnvat 2.1.0) instead of 1.2.0.

### Added
- Support for NVIDIA driver 595.112.13 GPU evidence. That driver cannot be
  verified with Attestation SDK releases before 2026.10.02. Verifiers on this
  version accept both 595.71.05 and 595.112.13 evidence, so upgrade every
  verifier before the first 595.112.13 guest starts (#263).

### Changed
- The GPU collector and local verifier build against NVIDIA Attestation SDK
  2026.11.23 (libnvat 2.1.0) and request GPU claims v4. An opaque-data (minimum
  SVN) mismatch now fails `measres`; other findings are unchanged (#263).
- OCSP status requests keep naming certificates by SHA-1 cert ID, so held
  statuses from older verifiers still match (#263).
- A TDX refusal for TCB Info issued for another platform now names both FMSPCs
  (#259).

## [0.11.0] - 2026-12-14

HTTP `/verify` and CLI interfaces remain backwards-compatible with `v0.10.0`;
new policy and claim fields are optional or additive. See **Changed** below for
Rust library API updates.

### Added
- NVIDIA GPU VBIOS (`min_vbios_versions`) and driver (`min_driver_versions`)
  minimum version floor policies on `NvidiaGpuDevicePolicy`, validated in
  `attestation-api` `/verify` and exposed in `attestation-cli` via
  `--nvidia-gpu-min-vbios-version` and `--nvidia-gpu-min-driver-version`
  (#253).
- `kind` (`"gpu"` or `"switch"`) on `NvidiaGpuDeviceClaims` and the
  `NvidiaDeviceKind` enum (#218).
- `migratable` flag on `TdxResult` and parsed TDX attributes
  (`claims.platform_data.td_attributes.migratable`), plus `is_debug()` and
  `is_migratable()` on `TdxReportBody` (#226).

### Changed
- **Rust API breaking:** `AttestationEvidence::held_collateral` now returns
  `Result<Vec<HeldResponse>>` so direct callers enforce attached-collateral
  bounds (#228).
- **Rust API struct additions:** `TdxResult` gained `migratable: bool` (#226),
  `NvidiaGpuDevicePolicy` gained `min_vbios_versions` and
  `min_driver_versions` (#253), and `NvidiaGpuDeviceClaims` gained
  `kind: Option<NvidiaDeviceKind>` (#218). Struct literals constructed without
  `..Default::default()` need updating.
- **Rust API internal cleanup:** Azure vTPM quote-to-TEE binding and claim
  checks in `platforms::tpm_common` moved behind crate-internal typestate
  types; `azure_vtpm_available`, `parse_hcl_report`, `HclReportData`,
  `HCL_REPORT_TYPE_*`, `TpmQuote`, `DecodedTpmQuote`, `decode_tpm_quote`,
  `verify_tpm_signature`, `verify_tpm_pcrs`, and `extract_ak_pub_from_*`
  remain exported (#238, #239, #240, #241).
- Refactored collateral store lifecycle, SEV-SNP verification, and NVIDIA SDK
  loopback listener state machines into explicit types (#230, #231, #232,
  #235, #244, #245, #247, #248, #249, #250, #251, #255).

### Security
- Refuse TDX quotes with `TD_ATTRIBUTES.MIGRATABLE` (bit 29) set across bare
  TDX, Azure TDX, GCP TDX, site mode, and `attestation-site-collateral`
  enrollment (#226).
- Verify fetched GCP SEV-SNP VCEKs before querying Google launch endorsements
  (#243).
- Cap attached collateral at 64 entries and `MAX_EVIDENCE_SIZE` expanded bytes,
  reject duplicate attached URLs, validate policy and GPU requests before
  staging attached collateral, and share carried issuer chains via `Arc<str>`
  (#228).
- Require `TPMS_ATTEST` magic (`0xff544347`) and strict framing when parsing
  TPM quotes (#225).
- Parse Intel DCAP PEM certificate chains in a single linear pass (#227).
- Bump `serde_json` to `1.0.157` (RUSTSEC-2026-0649, RUSTSEC-2026-0650,
  RUSTSEC-2026-0659) (#236, #253).
- Pin `debian:bookworm-slim` by digest in `Dockerfile` and pull patched `pam`
  (CVE-2025-6020) and `zlib` (CVE-2026-85091) packages into the
  `attestation-api` runtime image (#229).

### Fixed
- Verify NVIDIA NVSwitch NRAS tokens under `x-nvidia-switch-*` claims and
  require each device's signed architecture check (#218).
- Coalesce NVIDIA SDK loopback `Forwarder` slots with an RAII guard to prevent
  cancellation leaks and eviction races (#254).
- Honor `keep_failing` for cached memory and disk collateral entries (#233).
- Eliminate a timing race in the NVIDIA SDK loopback header-timeout test
  (#237).
- Allow `crates/attestation/fuzz` to build cleanly with plain `cargo build` and
  sync `crates/attestation/fuzz/Cargo.lock` to `0.11.0` (#257).

## [0.10.0] - 2026-12-04

### Added
- RTMR[3] runtime-measurement binding verification (`rtmr3_binding`) matching
  `attestation-go`'s `runtimemeasure` (#222).
- `aws-lc-rs` rustls provider with `X25519MLKEM768` post-quantum key exchange
  preference (#215).
- `--accept-tcb-status` CLI flag for explicitly accepting non-`UpToDate` TDX
  TCB statuses (#221).

### Changed
- **Breaking:** `verify` fails closed and returns
  `Err(AttestationError::PolicyRejected { verified, failures })` when genuine
  evidence violates a policy rule; use `evaluate` to inspect verdicts as values
  (#221).
- **Breaking:** TDX verification accepts only an `UpToDate` TCB status by
  default unless `accepted_tcb_statuses` lists additional statuses (#221).

### Fixed
- Publish only PCRs present in the TPM quote's signed selection (#224).

## [0.9.0] - 2026-12-03

### Added
- Offline SEV-SNP site mode in `attestation` and `attestation-api`, verifying
  bare-metal SEV-SNP evidence against enrolled VCEKs, family CRLs, and
  `snp_min_tcb` at the generation's preparation time (#205, #206, #208, #209).
- Recording forwarding mode in the NVIDIA SDK loopback listener,
  `record_site_gpu_collateral`, and the `attestation-site-collateral` binary
  (`record` and `check`) for preparing and validating offline GPU generations
  (#211, #212, #213).

### Fixed
- Collect SEV-SNP site reports without host-supplied certificates (#210).

## [0.8.0] - 2026-12-02

### Added
- Offline TDX and NVIDIA GPU site-mode verification (`[verify.site]`) against
  a pre-loaded collateral generation judged at preparation time (#174, #175,
  #177).
- Local NVIDIA GPU verification via NVIDIA's attestation SDK (`libnvat`) over
  a loopback responder fed only held RIMs and certificate statuses (#183, #184,
  #186, #187, #188).
- `expected_ueids` pin on `NvidiaGpuParams` (#194).

### Changed
- **Breaking:** Removed `platforms::tdx::dcap::{evaluate_tcb_status,
  check_qe_report}` and made `platforms::nvidia_gpu::{gather_bundle,
  verify_bundle}` private; added `expected_ueids` to `NvidiaGpuParams`;
  `attestation-api --config <path>` fails if the file is missing (#181, #191,
  #194, #196, #200).

### Security
- Verify NVIDIA RIM signatures exclusively under NVIDIA's pinned chain, verify
  each GPU's certificate chain before SDK parsing, require `nextUpdate` on
  stored status responses, and harden the SDK FFI and loopback listener (#193,
  #197, #198, #199, #204).
- Grade Intel TDX module and QE identities strictly against TCB Info (#173,
  #196).
- Open the TDX QGS `AF_VSOCK` socket with `SOCK_CLOEXEC` (#203).

## [0.7.0] - 2026-11-30

### Added
- Unified `Policies`, `Verifier`, and `Collateral` layer across Rust, CLI,
  HTTP API, and WASM, with attached collateral, version floors, upstream cache
  discovery (HTTPS and vsock), and `attestation-cache` (#126, #134, #141, #142,
  #143, #146).
- SEV-SNP kernel measurement registers, Azure vTPM PCR pins, allowlist sets for
  MRTD/RTMRs/launch digests, and GCE launch endorsement verification (#122,
  #123, #125, #154).
- Unix domain socket listener and v0.6.0 `/verify` compatibility layer in
  `attestation-api` (#161, #178, #179).

### Changed
- **Breaking:** Replaced the v0.5.0/v0.6.0 library, CLI, and WASM interfaces
  (see [docs/migration.md](docs/migration.md)) and refused
  `server.tls.enabled = true` in `attestation-api` (#146, #156).

## [0.6.0] - 2026-11-02

### Added
- Disk persistence for AMD VCEKs and chains, expected measurements on
  `POST /verify`, and WASM TDX TCB verification and SEV-SNP parity (#83, #86,
  #87, #118).

### Fixed
- Capture Intel issuer chains for TCB Info and QE Identity verification,
  refresh collateral in place, include Turin FMC SPL in VCEK URLs, and return
  HTTP 502 when collateral cannot be fetched (#84, #85, #89, #90, #91).

For releases prior to `v0.6.0`, see the
[GitHub Releases](https://github.com/confidential-dot-ai/attestation-rs/releases).

[0.12.0]: https://github.com/confidential-dot-ai/attestation-rs/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/confidential-dot-ai/attestation-rs/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/confidential-dot-ai/attestation-rs/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/confidential-dot-ai/attestation-rs/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/confidential-dot-ai/attestation-rs/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/confidential-dot-ai/attestation-rs/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/confidential-dot-ai/attestation-rs/compare/v0.5.0...v0.6.0
