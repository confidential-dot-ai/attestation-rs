# Migrating from v0.6.0 and earlier

v0.7.0 replaced the interface of v0.6.0 and 0.5.0. This guide describes the
current interface on main. Upgrade binaries and their clients together; old
request/result types are not wire-compatible. The exception is the API
service's `/verify`, which still answers the old request shape within the
limits under [HTTP clients and operators](#http-clients-and-operators). See the
interface guides for complete examples rather than copying obsolete parameter
names.

## Rust

| Previous interface | Replacement |
| --- | --- |
| `VerifyParams` | Per-platform params inside `Policies` |
| `VerificationResult` | `Verified` with `PlatformResult`, optional GPU result and collateral |
| `signature_valid`, `collateral_verified` | `verify`'s `Ok` is acceptance; `evaluate`'s `Ok` establishes genuineness, check `Verified::passed()` |
| Policy mismatch errors | `PolicyRejected { verified, failures }` from `verify`; result fields such as `report_data_match`, `min_tcb_met`, `crl_ok` |
| `CertProvider`, `DefaultCertProvider`, `TdxCollateralProvider`, static providers | Reusable `Verifier::new(Context)` |
| `CertFetchError` | `CollateralUnavailable { collateral, retry_after, detail }` |
| Single digest pins | Nonempty sets: `Vec<[u8; 48]>` |
| `Collateral` with any bounds | `Collateral: Clone + Send + Sync + 'static`; `Collateral::Id` the same plus `PartialEq` |

Choose platforms explicitly; omitted policies refuse evidence. Use
[the Rust example](../crates/attestation/README.md#rust-verification) and handle
`PolicyRejected` and the other non-retryable errors (with `evaluate`, `Ok(v)`
with `!v.passed()` instead of `PolicyRejected`). Only collateral
unavailability is retryable. RTMR pins are separate `rtmr0`–`rtmr3` fields.

`Policies` is serde JSON across Rust/API/WASM. Bytes are standard base64;
allowed digest sets accept a scalar or array and serialize as arrays. Unknown
fields are refused. Serialized policies omit absent platforms and include
`floors`; Azure PCR maps serialize empty maps when unpinned. Do not depend on
old policy-claim formatting or error message text.

`Context::with_vendors()` exists and bypasses automatic host discovery.
`with_upstream(url)?` selects a cache, `with_cache_dir(dir)` persists collateral,
and `Context::offline()` disables fetching. Generate with `attest`, then call
`Verifier::attach_collateral` if the recipient needs attached copies. The raw
library `attest` call does not attach them. See [lifecycle](collateral.md).

## CLI

Add `--platform` or a platform-specific measurement pin to every verify call:

```sh
attestation-cli verify --platform snp --expected-report-data "$NONCE_HEX" < evidence.json
```

Read `passed`, not `signature_valid`. Handle exit 0 (passed), 1 (rejected),
2 (usage/invalid params) and 3 (collateral unavailable). Retry only 3 with a
bounded policy. Repeat measurement flags for allowlists. `--offline` uses
attached/saved collateral, not an expiry bypass. There are no upstream, floor
or grace flags. [CLI guide](../crates/attestation-cli/README.md).

## HTTP clients and operators

- Replace top-level `params` with `policies` keyed by accepted platform. Until
  a client does, `/verify` answers its `params` requests in
  [the v0.6.0 shape](../crates/attestation-api/README.md#the-v060-request-shape),
  unless `attestation.allow_legacy_params = false`. A client that asks for a
  token must migrate first: `issue_token` requires `policies`.
- Move `expected_report_data` to `<platform>.report_data`, `expected_mrtd` to
  `mrtd`, `expected_rtmrN` to `rtmrN`, and `expected_launch_digest` to
  `launch_digest`. Init-data policy is `init_data` for TDX, `host_data` for SNP.
- Move GPU policy fields under `policies.nvidia_gpu`: `user_nonce`, `required`,
  `expected_archs`, `allowed_bindings`, `device_policy`.
- Preserve top-level `platform`, platform-specific `evidence`, `nvidia_gpu`
  evidence and `collateral`; do not nest the full envelope under `evidence`.
- Read top-level `passed`; GPU results are under `result.gpu`, collateral under
  `result.collateral`. HTTP 200 alone is not acceptance.
- Azure results and tokens, in both request shapes, list a
  `claims.platform_data.tpm.pcrNN` value only for a PCR in the quote's signed
  selection.
- Retry 502 `collateral_unavailable` and 503 `overloaded` with bounded
  backoff and `Retry-After`; 400/422 are not transient collateral failures.
- Delete `[certs]` configuration. Move NRAS URL overrides to `[nras]` as
  `gpu_url` / `switch_url`. Removed `/certs/status` and `/certs/refresh` routes
  are no longer available. Unknown settings fail startup.
- `server.tls.enabled = true` now fails startup: the service does not
  terminate TLS. Terminate TLS in front of it.
- SNP now requires its AMD CRL. Plan vendor access or host-cache discovery;
  do not treat temporary CRL unavailability as a valid verdict.
- dstack remains outside the API contract; do not add its policy key.

Check [server policy restrictions and tokens](../crates/attestation-api/README.md#verification-and-tokens).
Token issuance requires nonempty platform report data; the relying party must
still bind the token policy to its own challenge. Config cannot lower version
floors or change the fixed grace period.

## WASM

Replace platform-specific `verify_*` exports with async
`collateral_needed(envelope_json)` and
`verify(envelope_json, policies_json, collateral_json)`, which throws
`policy_rejected` unless every rule held (`evaluate` takes the same arguments
and returns a verdict with `passed` instead). All arguments are JSON strings,
not JS typed arrays. Catch errors by `kind`. Keep attached collateral intact; fetch missing vendor responses with
their issuer-chain headers. See the [browser example](../crates/attestation-wasm/README.md).
Dstack is enabled in this harness, NVIDIA is not.

## SNP behavior changes

- A guest policy that allows a migration agent (`MIGRATE_MA`) is now rejected
  on every SNP platform.
- With `min_tcb` set, the reported, committed and launch TCB must each meet it,
  on every SNP platform (Azure and GCP included), not the reported TCB alone.
- New, optional: `SnpEvidence.event_log` and `SnpParams.measurement_registers`
  for [guest kernel measurement registers](../crates/attestation/README.md#snp-kernel-measurement-registers)
  (CLI `--expected-mr`). Bare-metal SNP only; Azure and GCP refuse the policy.
  Every pinned `launch_digest` must be an image with the kernel provider, and
  consumers must gate on `passed()`, never on `report_data_match` alone.
- Upgrade verifiers (library, API, WASM, CLI) before deploying provider images:
  older verifiers reject evidence that carries `event_log`.

## Runtime measurement bindings

New, optional: `TdxParams.rtmr3_binding` and `SnpParams.host_data_binding`
pin a guest's [runtime measurement binding](../crates/attestation/README.md#runtime-measurement-bindings)
(CLI `--rtmr3-anchor`, `--rtmr3-extends`, `--host-data-anchor`). Pin the guest
image beside them. Params refuse unknown fields, so upgrade verifiers before
sending these pins.

## TDX behavior changes

- The quote's TDX module must match a module identity in Intel's TCB Info.
  The module's and the QE's grades are folded into the TCB status that
  `accepted_tcb_statuses` checks.
- A TDX 1.5 quote's current platform is graded too and must also have an
  accepted status.
- Verification requires TCB Info version 3 and QE Identity version 2.
- Only an `UpToDate` TCB is accepted by default, in the library, API, CLI and
  WASM. List any other status in `accepted_tcb_statuses` (CLI:
  `--accept-tcb-status`) to accept it. The API's v0.6.0 `params` shape cannot
  list statuses, so it accepts only `UpToDate`.

## Evidence transport and cache rollout

Evidence now may carry substantial collateral. Transport it as an HTTP body
or file, not an environment variable, command-line argument, header or
certificate extension. Preserve the complete envelope; check body limits at
every hop (the HTTP API accepts at most 1 MiB; the library limit is 10 MiB).
Dropping collateral forces fetching and can break offline verification.

Cache deployment is optional for correctness but not an elimination of all
live dependencies. Deploy a protected HTTPS site cache before pointing Linux
host caches at it; enable host vsock port 8455 for supported guests. Test cold
start, warmed operation and restart with your own network policy. Explicit
cache-config failures are fatal; browser OPTIONS is unauthenticated while
protected GET requires a key. See [operations](../crates/attestation-cache/README.md).

Floors and 7-day grace bound accepted old collateral; they do not guarantee the
latest vendor publication. NRAS nonce-bound answers remain a live dependency
when no valid answer is attached. No GPU end-to-end or production rollout claim
is made here.
