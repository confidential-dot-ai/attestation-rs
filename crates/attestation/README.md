# attestation: Rust library and shared policy contract

Generate and verify TEE evidence with one policy-driven Rust interface across
AMD SEV-SNP, Intel TDX, Azure, GCP and dstack, and NVIDIA GPU evidence that
travels with the CPU evidence. Verification runs natively or in WebAssembly,
with pure-Rust signature checks and shared vendor collateral handling.

See the [supported platform matrix](../../README.md#capabilities) and
[generate/verify walkthrough](../../README.md#verify-evidence-in-rust) to get
started; this guide covers policy fields, results and integration choices.

**Breaking in 0.10.0:** `verify` returns `Err(PolicyRejected)` when genuine
evidence breaks a rule, instead of `Ok` with `passed()` false; use `evaluate`
for the old answer. TDX accepts only an `UpToDate` TCB unless
`accepted_tcb_statuses` lists more. `Platform::verify` is now
`Platform::evaluate`; `Platform::gather_and_verify` rejects, and
`gather_and_evaluate` answers as `evaluate` does.
`az_snp::verify::verify_report` is now `evaluate_report`.

## Rust verification

This function accepts TDX only. Supply a fresh relying-party challenge and a
trusted expected MRTD; do not derive either from the untrusted evidence.

```rust
use attestation::{Policies, TdxParams};

async fn check(
    evidence: &[u8], nonce: &[u8], expected_mrtd: [u8; 48],
) -> attestation::Result<attestation::Verified> {
    let policies = Policies {
        tdx: Some(TdxParams {
            report_data: Some(nonce.to_vec()),
            mrtd: Some(vec![expected_mrtd]),
            ..Default::default()
        }),
        ..Default::default()
    };
    attestation::verify(evidence, &policies).await
}
```

`Ok` is acceptance: the evidence is genuine and every rule held. For
explicit storage and time control, reuse `Verifier::new(context)` and call
`verifier.verify(evidence, &policies).await`. To report on evidence rather
than accept it, call `verifier.evaluate(...)`: it answers `Ok` whether or not
the rules held, so read `passed()`. `Context::new()` uses native
network access; `Context::offline()` does not. Both accept attached collateral.
`Context::held(responses)` uses only attached collateral and the vendor
responses you pass.
Native `.with_cache_dir(dir)` persists copies; `.with_upstream(url)?` chooses a
cache; `.at(unix_seconds)?` fixes evaluation time. With `nvidia-gpu-attest` on
Linux, `.with_local_gpu_verification()?` verifies GPU evidence (not NVSwitch) with
NVIDIA's SDK instead of NRAS, from held RIMs and certificate statuses; it needs a
context that fetches nothing from vendors. See the
[collateral lifecycle](../../docs/collateral.md) for their limits.

To verify against a site's generation of vendor objects, build a
`SiteSelection` (`SiteSelection::new` for TDX, `SiteSelection::snp` for
SEV-SNP) and call `verify_with_site_selection` (or
`evaluate_with_site_selection`). It fetches nothing and judges
everything at the generation's preparation time; generate the evidence with
`attest_for_site`. See [site mode](../../docs/collateral.md#site-mode).

## Policies

`Policies` is the shared Rust/serde contract used by API `/verify` and WASM
`evaluate`. Enabled platform features determine the library policy keys; see
the [API](../attestation-api/README.md) and [WASM](../attestation-wasm/README.md)
guides for their interface-specific choices.

- `Policies::default()` / `{}` accepts **no CPU platform**.
- `Policies::all()` accepts every compiled-in CPU platform with default checks,
  not GPU bundles. Use only when every such platform is acceptable.
- `.with_report_data(&nonce)` sets the nonce on CPU policies already present;
  it does not add platforms or set GPU params.
- Each absent or null CPU policy refuses that platform. `{ "tdx": {} }`
  accepts TDX with defaults, but pins neither workload nor challenge.
- Unknown keys and fields are refused, including irrelevant fields set to null.
- Bytes in policy JSON use standard base64, not hex. Rust digest sets are
  `Option<Vec<[u8; 48]>>`. JSON accepts one 48-byte value or a nonempty array;
  serialization emits arrays. A measurement must equal one of the values.

Minimal JSON (illustrative challenge only; use a fresh random challenge):

```json
{"tdx":{"report_data":"AQIDBA==","accepted_tcb_statuses":["UpToDate"]}}
```

| Policy | Fields |
| --- | --- |
| `tdx`, `gcp-tdx`, `az-tdx`, `dstack` | `report_data`, `init_data`, `mrtd`, `rtmr0`–`rtmr3`, `allow_debug`, `accepted_tcb_statuses` |
| `snp`, `gcp-snp`, `az-snp` | `report_data`, `host_data`, `launch_digest`, `allow_debug`, `min_tcb`, `max_vmpl` |
| `tdx`, `gcp-tdx`, `az-tdx` additionally | `rtmr3_binding`: [RTMR[3] anchor and workloads](#runtime-measurement-bindings) |
| `snp`, `gcp-snp` additionally | `host_data_binding`: [HOSTDATA anchor](#runtime-measurement-bindings) |
| `snp` additionally | `measurement_registers`: [guest kernel measurement registers](#snp-kernel-measurement-registers) |
| `az-tdx`, `az-snp` additionally | `pcrs`: map of index 0–23 to 32-byte SHA-256 value; duplicate indices refused |
| `nvidia_gpu` (Rust field `gpu`) | `user_nonce`, `required`, `expected_archs`, `expected_ueids`, `allowed_bindings`, `device_policy` |
| `floors` | [Collateral version floors](../../docs/collateral.md#freshness-and-version-floors) |

Rust cloud wrapper params contain `tdx: TdxParams` or `snp: SnpParams`; JSON
flattens them. `DstackParams` wraps `TdxParams`. Azure params additionally
contain a `BTreeMap<u8, [u8; 32]>` of PCR pins.

Default CPU checks disallow debug; SNP requires VMPL 0 and applies no caller
minimum TCB unless set. TDX defaults accept only `UpToDate`. To accept
`SWHardeningNeeded`, `ConfigurationNeeded`, `ConfigurationAndSWHardeningNeeded`,
`OutOfDate` or `OutOfDateConfigurationNeeded`, list it with `UpToDate` in
`accepted_tcb_statuses` (`TdxTcbStatus::VALID` holds all six). `Revoked` and
`NoMatchingLevel` are accepted only when listed too. The set must not be
empty. It applies to the TD's launch TCB status and, for TDX 1.5 quotes, to the current
platform's TCB status. Both include the grades of the TDX module and the QE
from Intel's TCB Info and QE Identity.

`report_data` is at most 64 bytes and zero-padded for CPU reports; Azure binds
it to the vTPM quote nonce instead. `host_data` is at most 32 bytes; TDX
`init_data` is at most 48. On Azure the init-data pin is a 32-byte hash checked
against PCR[8]. Empty report data is an all-zero pin, not a fresh challenge.

SNP `min_tcb` is an object with `bootloader`, `tee`, `snp`, `microcode` and
optional `fmc`; on every SNP platform the reported, committed and launch TCB
must each meet it, component by component (not an aggregate version).
See generated rustdocs for exact field types. API adds
[server-side policy restrictions](../attestation-api/README.md#verification-and-tokens).

### Runtime measurement bindings

`runtime_measurement` ports attestation-go's `runtimemeasure` conventions byte
for byte, so either library verifies what the other's guests measure. One
difference is open: for SNP KMR this library refuses an anchor, while
attestation-go seeds `SHA384(anchor)` into a register. The shared conventions:

- On TDX, the measured initrd seeds RTMR[3] with `SHA384(anchor)`
  (`seed(anchor)` = `SHA384(0x00*48 || SHA384(anchor))`). A measurer then
  extends one event per workload image, `SHA384("sha256:<hex>")`, and records
  each digest in a journal first, so every image is measured exactly once.
- On SNP, the launcher commits `SHA256(anchor)` as HOSTDATA. There are no
  runtime extends.

The anchor is the exact bytes the guest committed. A re-encoded anchor or a
stripped trailing newline is a different anchor.

Pin the binding in a policy with `rtmr3_binding` (TDX) or `host_data_binding`
(SNP). Each takes an object with these fields:

- `anchor`: the anchor bytes, base64. Set this or `anchor_digest`.
- `anchor_digest`: SHA-384 on TDX or SHA-256 on SNP, base64.
- `extends`: the canonical digests measured after the seed, in order. TDX
  only, at most 4096.

A binding pin identifies the anchor only on a pinned guest image. RTMR[3] is
guest-extendable and HOSTDATA is launcher-chosen, so any other image can
present the expected value. Pin `rtmr3_binding` together with `mrtd` and the
boot RTMRs (`rtmr1`, `rtmr2`), and `host_data_binding` together with
`launch_digest`, each naming images that enforce the anchor.

The pin passes only when the signed register equals that exact chain. The
result reports it as `rtmr3_binding_match` or `host_data_binding_match`; a
failed pin makes `verify` return `PolicyRejected` with that field in
`failures`. The following pins are refused as `InvalidParams`:

- an empty anchor;
- an all-zero digest or the digest of the empty file;
- a non-canonical extend;
- extends on SNP;
- `rtmr3_binding` on dstack, whose RTMR[3] holds dstack's own events;
- `host_data_binding` on az-snp, whose paravisor owns HOSTDATA.

A guest's journal can run ahead of its quote. To find the prefix the quote
proves, call `runtime_measurement::match_binding_prefix` on a verified result.
These functions take the whole `Verified` and refuse one whose `passed()` is
false, including stale or below-floor collateral.
`verify_binding`, `parse_journal` and the per-mechanism `Backend`s are in the
same module. Each `Backend`'s `Capability` names its register holder:

| Backend | Register | Holder | Guarantee |
|---|---|---|---|
| `TdxRtmr3` | TDX RTMR[3] | platform | The guest can only extend it; history survives a guest-kernel compromise. |
| `SnpHostData` | SNP HOSTDATA | launch | Fixed at launch; nothing extends it. |
| `SnpKmr` | SNP KMR | guest kernel | History holds only while the pinned image's guest kernel is uncompromised. |

The `attest` feature adds the in-guest side: `Rtmr3Register` over
`/sys/devices/virtual/misc/tdx_guest/measurements/rtmr3:sha384` (Linux 6.16 or
later) and `Journal`, which writes attestation-go's journal file format. A journal
holds at most 4096 digests and 1 MiB, the limits its readers enforce, so
`measure_once` refuses a new digest past either one before extending.

### SNP kernel measurement registers

A bare-metal SNP guest kernel with the measurement-register provider keeps 16
SHA-384 registers and an event log, and writes a commitment to them and the
requester's 64 bytes into `REPORT_DATA`. SNP evidence carries the log as
`event_log`.

The register holder differs from RTMR[3]. The TDX module holds RTMR[3], so the
guest can only extend it, even after a guest-kernel compromise. The guest kernel
holds KMR: code running in that kernel can reset the registers, rewrite the log
and still get genuine reports with a matching commitment. KMR history holds
only while the guest kernel of the pinned image is uncompromised; it is not
equivalent to RTMR[3]. `Capability::holder` states this for each `Backend`.

- `measurement_registers` (expected final values in index order, at most 16;
  later registers must be zero, `[]` = all zero) selects this mode. It needs
  the requester's exact 64 bytes as `report_data`, `launch_digest` and VMPL 0.
  Take the expected values from your own reference (image manifest, workload
  policy), never from the presented log.
- **Every pinned `launch_digest` must be a provider image**: without the
  provider, guest root chooses `REPORT_DATA` and can forge any registers.
- Gate on `passed()`, never on `report_data_match` alone: that field is the
  commitment and the launch digest pin, not the registers. The result carries
  `measurement_registers` only when it passed. A malformed `event_log` is an error.
- `report_data` must be a fresh challenge: the registers are a snapshot at
  report time, and a reused value replays an older snapshot.
- On a provider image only this mode binds a nonce (API tokens, GPU binding).
  Azure and GCP refuse it (`InvalidParams`). Upgrade verifiers (library, API,
  WASM, CLI) before deploying provider images: older verifiers reject evidence
  that carries `event_log`.
- The API and WASM take this policy as JSON (registers base64); the CLI takes
  `--expected-mr INDEX=HEX` ([CLI guide](../attestation-cli/README.md)). A full
  4096-entry log fits the API's 1 MiB body.

With `allow_debug`, the host can read and change guest memory; with `min_tcb`
unset, a host on firmware with known bugs can forge registers. Production
verifiers set `min_tcb` and leave debug off. Every SNP result refuses a guest
policy that allows a migration agent, and every TDX result refuses a TD with the
migratable attribute set.

## Results, errors and retry

| Outcome | Library contract |
| --- | --- |
| Genuine evidence, every requested rule and collateral check passed | `Ok(v)` and `v.passed()` |
| Measurement/nonce mismatch, debug/VMPL/TCB rejection, revocation, stale beyond grace or below-floor collateral | `verify`: `Err(PolicyRejected { verified, failures })`; `evaluate`: `Ok(v)` and `!v.passed()` |
| Malformed evidence, invalid params, disabled/disallowed platform, bad signature/chain/event log or GPU nonce binding | Non-retryable `Err` |
| Required collateral absent and unavailable | `Err(CollateralUnavailable { collateral, retry_after, detail })` |

Only `is_retryable()` errors should enter a bounded retry/backoff path; honor
`retry_after()` when present. Do not retry a policy mismatch as if it were a
network outage. `PolicyRejected` carries the whole verdict and `failures`, the
rules it broke by their path in the serialized verdict (`mrtd_match`,
`rtmr_match[3]`, `tcb_status_accepted`, `gpu.device_policy_met`), or
`collateral <name>` for a piece of collateral.
`*_match: None` means a check was not requested, not that it passed. Read platform fields via `verified.platform`, optional GPU result via
`verified.gpu` with that feature, and freshness via `verified.collateral`.

Plain serialization of `Verified` does not add a `passed` field; call
`passed()` yourself. CLI, HTTP API and WASM add it to their own output. A
result from `evaluate` is `#[must_use]`, but it is not an acceptance decision;
`Verified::accept()` turns it into one.

## Generation and features

The default features are `snp`, `tdx`, `az-snp`, `az-tdx`, `gcp-snp`, `gcp-tdx`.
Use `default-features = false` to choose fewer. `dstack` implies `tdx`.
`attest` enables Linux guest generation and implies `snp` and `tdx`;
`az-snp-attest` / `az-tdx-attest` are compatibility aliases. Native generation:

```rust,ignore
let platform = attestation::detect()?;
let raw = attestation::attest(
    platform, &nonce, &attestation::AttestOptions::default(),
).await?;
let verifier = attestation::Verifier::new(attestation::Context::new());
let envelope = verifier.attach_collateral(&raw, &nonce).await?;
```

This integration fragment requires a Linux TEE, `attest`, and an application
nonce. Attachment may be incomplete; see [lifecycle](../../docs/collateral.md).
Without a device node, as in a container, SEV-SNP and TDX reports come
through ConfigFS TSM when configfs is mounted at `/sys/kernel/config`.
Platform examples are hardware-only, for example:

```sh
cargo run --locked -p attestation --example snp --features snp,attest
cargo run --locked -p attestation --example tdx --features tdx,attest
cargo run --locked -p attestation --example az_snp --features az-snp,attest
cargo run --locked -p attestation --example az_tdx --features az-tdx,attest
cargo run --locked -p attestation --example gcp_snp --features gcp-snp,attest
cargo run --locked -p attestation --example gcp_tdx --features gcp-tdx,attest
cargo run --locked -p attestation --example gpu_nras --features attest,nvidia-gpu-attest
```

`nvidia-gpu` adds portable bundle verification through NRAS.
`nvidia-gpu-attest` adds the NVIDIA SDK dependency for collection and local
GPU verification. With `attest` it provides `attest_with_nvidia_gpu`, which
generates CPU and GPU evidence under one nonce of at least 16 bytes. It needs
compatible NVIDIA drivers/CC hardware, SDK build prerequisites and `libnvat`
at runtime. See [NVIDIA's SDK](https://github.com/NVIDIA/attestation-sdk)
for installation and service terms, and [NRAS limits](../../docs/collateral.md#nvidia-gpu).

## Development

```sh
cargo test --locked -p attestation
cargo test --locked -p attestation --doc
cargo doc --locked -p attestation --no-deps
cargo check --locked -p attestation --target wasm32-unknown-unknown --no-default-features --features snp,tdx,az-snp,az-tdx,gcp-snp,gcp-tdx,dstack
```

The WASM target must be installed first. Evidence signature checks use
pure-Rust crypto, except that local GPU verification calls NVIDIA's C SDK.
Linux generation paths are not compiled on WASM. Native
HTTPS clients use rustls with the aws-lc-rs provider, which needs a C
compiler to build; they prefer the X25519MLKEM768 key exchange and trust only
the bundled Mozilla roots, not the OS store. The library license is
Apache-2.0, as specified in `Cargo.toml`.
