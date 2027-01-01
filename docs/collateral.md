# Evidence and collateral

## Lifecycle and trust

1. A relying party issues a fresh challenge and chooses accepted platforms,
   workload measurements and other [Policies](../crates/attestation/README.md#policies).
2. An attester produces an `AttestationEvidence` JSON envelope: `platform`,
   platform-specific `evidence`, optional `nvidia_gpu`, and optional `collateral`.
   `attestation::attest(platform, report_data, &options)` produces CPU evidence;
   it does **not** attach collateral itself.
3. `Verifier::attach_collateral(&evidence, report_data)` gathers collateral
   through its store and returns the augmented envelope. CLI `attest` and API
   `/attest` (outside site mode) attempt this automatically. Preserve the whole
   envelope in transit.
4. A verifier authenticates evidence and collateral, evaluates the policy and
   checks freshness. `verify` accepts only when every check held, collateral
   and GPU included; a caller of `evaluate` must check the complete
   `Verified::passed()`: `verified.platform.passed()` alone omits collateral
   and GPU checks.

Collateral supplies AMD VCEKs and CRLs, Intel TCB Info/QE Identity/CRLs,
Google launch endorsements and NVIDIA NRAS signing keys. Each piece is checked
against compiled-in vendor trust anchors and the identity named by the evidence.
The NRAS JWKS is not itself signed: its keys carry certificate chains; the
actual token signing key and its validity are checked when used.

An attached item is `{ "url": "<vendor URL>", "body": "<standard base64>",
"issuer_chain": "<optional PEM>" }`. Attachment omits roots and deduplicates
issuer chains: a piece without a chain inherits the preceding chain. Do not
reorder or selectively reconstruct the array. Attached copies are untrusted
inputs, not new trust anchors; an invalid attached piece is an error even if
another source has a good copy.

Attachment is best effort for unavailable collateral. The vendor client
retries short outages once; attachment keeps what it gathered, without an
incomplete NRAS signing-key set. CLI/API can still return evidence if attachment
fails. A successful attest response is not proof that a disconnected verifier
will have everything it needs.

## Store and offline use

`attestation::verify` reuses one process-wide store. For explicit lifecycle,
reuse a `Verifier::new(Context::new())`. Native contexts use memory and network;
`with_cache_dir(dir)` adds persistent disk storage. CLI uses the user cache
directory automatically; the API uses an in-memory store.

The store checks incoming copies and does not replace a newer held version
with an older one. Failed refreshes retain a good copy. Refresh is randomized
in the last quarter of validity, at least a day before `nextUpdate`.

`Context::offline()` disables network, but accepts attached collateral, held
responses and configured disk storage. Missing collateral is
`CollateralUnavailable`. `Context::held(responses)` supplies vendor responses
without native disk/network access. WASM always requires attached or
caller-supplied responses; see [WASM](../crates/attestation-wasm/README.md).

`Context::at(unix_seconds)?` fixes evaluation time for reproducible checks.
It is not a substitute for a trusted current clock in a live verifier.

At a site, `verify_with_site_selection` verifies bare-metal TDX or SEV-SNP evidence,
and the NVIDIA GPU evidence it carries, against the site's generation: the
vendor objects prepared for it, judged at the time they were prepared.
Supply bare evidence and a `SiteSelection` of the preparation time and the
objects, which verifications share: the FMSPC's TCB
Info, TD QE Identity, the quote issuer's PCK CRL and the Intel Root CA CRL,
plus, for GPU evidence, NVIDIA's RIMs at
`https://rim.attestation.nvidia.com/v1/rim/<id>` and its certificate status
at `https://ocsp.ndis.nvidia.com#cert-id=<hex>`, where `<hex>` is the
lowercase SHA-256 of the DER `CertID` the status answers for. GPU evidence
is verified locally with NVIDIA's SDK, so it needs a build with
`nvidia-gpu-attest`; the SDK checks NVIDIA's status signers against the
system clock. Every Intel object must be current through its `nextUpdate`,
as Intel's QVL judges it, and not below its version floor; every NVIDIA
status between its `thisUpdate` and `nextUpdate` and within its responder
certificate's validity; and every RIM's signers unexpired. Anything else is
an error. A passing verdict requires the caller's pins and UpToDate
platform, QE, module and, for a TDX 1.5 quote, current-platform grades.

For bare-metal AMD SEV-SNP evidence, build the selection with
`SiteSelection::snp`, which also takes the site's minimum TCB for each
enrolled processor family (Milan or Genoa). Its objects are one VCEK per
enrolled chip and reported TCB, at the `Vcek` URL of its family, chip ID and
TCB, and AMD's VCEK CRL for each family. The report is verified only with
the generation's VCEK for the chip and reported TCB it names, whatever
certificate the evidence carries: a report from a chip or at a TCB the
generation does not hold is an error. So are a VLEK-signed report, a masked
chip ID, a family without a site minimum, and SNP params that allow debug or
a VMPL above 0. The VCEK and CRL must be current at the preparation time,
without grace, and the CRL not below its version floor. A passing verdict
requires the caller's pins and the reported, committed and launch TCB each at
or above both the site minimum and the caller's `min_tcb`, component by
component.

## Freshness and version floors

Each result lists used collateral with `name`, `from`, `version`,
`next_update`, `current`, `stale` and `floor` (optional fields where applicable).
Sources include `attached`, `held`, `memory`, `disk`, `vendor` and `cache`.

A piece beyond `nextUpdate` remains acceptable for the fixed **7-day grace**,
marked stale. Beyond grace, or below its version floor, it fails the verdict
(`PolicyRejected` from `verify`, `passed() == false` from `evaluate`), not a
retryable error. Grace does not waive evidence
signature checks, certificate checks or NRAS token expiration.

`verify_attached_current` verifies bare TDX or SEV-SNP evidence at a time
the caller passes, with only the collateral attached to the evidence, and
with version floors as above. Every TDX collateral object and AMD CRL the
verdict used must be within `thisUpdate..=nextUpdate` at that time, else the
answer is `CollateralOutsideValidity`, naming the object's kind. A VCEK
outside its validity is `CollateralOutsideValidity` naming `vcek`, as in
`verify`; a VLEK outside its validity is a `CertChainError`. Collateral the
evidence does not carry is a final `CertChainError`.
`Verifier::verify_current` applies the same window to the collateral of any
context, at the context's evaluation time, with the same answer.

`Policies::floors` uses `collateral::VersionFloors`. Current defaults, recorded
in source as served on 2026-10-14, are:

| Field | Default |
| --- | ---: |
| `amd_crl_milan` | 12 |
| `amd_crl_genoa` | 11 |
| `amd_crl_turin` | 8 |
| `intel_tcb_info` | 20 |
| `intel_qe_identity` | 20 |

AMD versions are CRL Numbers; Intel versions are tcbEvaluationDataNumber.
Intel PCK and Root CA CRLs have no floor (their CRL Number is 1). Omitted floor
fields retain defaults. Raise floors to reject older signed copies. Library
and WASM allow lowering them; the API refuses that. CLI has no floor or grace
flags. No surface exposes a configurable grace period.

A cache is not an authority on the newest version. A new verifier may receive
an older valid copy bounded only by its floors and validity plus grace.
Persistence and already-observed newer versions help; they do not prove global
freshness. Cache HTTP 200 means bytes were served, not that a policy passed.

## Upstream selection

On Linux, discovery checks for `/dev/tdx_guest`, `/dev/sev-guest` or configfs-TSM.
In such a guest, each context probes `GET /health` on host CID 2, vsock port
8455. Until found, it uses vendors and retries discovery every minute. Once
found, that context stays on the host cache; outage does not trigger direct
vendor fallback. Outside these detected guests, vendors are used. Azure vTPM
guests and dstack containers without these interfaces do not auto-discover.

Native Rust callers can set `Context::with_upstream(url)?`: HTTPS base URL
without query, loopback-only HTTP, or `vsock://CID:PORT` (Linux). Use
`with_upstream_key(Some(key))` for authenticated upstream requests.
`with_vendors()` bypasses host discovery. Explicit upstreams never fall back
to vendors; offline contexts fetch nothing. CLI and API have no explicit
upstream option: they use discovery. `RUST_LOG=info` shows the chosen source.

The cache maps vendor URLs to `GET /{vendor host}/{vendor path}?{query}`.
A cache 404 is retryable `CollateralUnavailable`, not proof the vendor never
published the piece. A direct vendor 404 for a VCEK or TCB Info named by the
evidence is non-retryable. Google's missing endorsement instead gives
`endorsement_match: false`.

See [host/site setup](../crates/attestation-cache/README.md). This cache is
for **verification collateral**, not quote generation. Intel PCCS / `pccsd`
and quote-generation services provision material needed to make a TDX quote;
`attestation-cache` does not replace them or supply a quote-generation endpoint.

## Platform checks and limits

SNP checks the VEK issuing ASK/ASVK against AMD's CRL. TDX checks the PCK chain
against Intel CRLs, and grades the platform, the TDX module, the QE and, for a
TDX 1.5 quote, the current platform against TCB Info and QE Identity. Azure additionally
checks its vTPM evidence; PCR pins count, and results list PCR values, only in
the signed SHA-256 selection of a TPM2_Quote. GCP checks the measured firmware against Google's launch
endorsement; this identifies endorsed firmware, not a Google-hosted machine.
None of these checks alone selects an approved application: pin measurements
and bind the challenge using a policy from the relying party, not the attester.

Dstack verifies its TDX quote and requested measurement pins, but does not
replay its application event log or check Docker image digest policy. Those
remain caller responsibilities; do not treat an unverified event log as claims.

## NVIDIA GPU

GPU evidence is a bundle alongside CPU evidence, not a standalone CPU platform.
Verification needs explicit `Policies::gpu` (`nvidia_gpu` in JSON), a user nonce
of at least 16 bytes, and matching CPU `report_data`. `Policies::all()` and
`with_report_data()` do not enable GPU verification. Set `required` if missing
GPU evidence must fail.

NRAS attestation requests are nonce-bound and go directly to NRAS, never through
`attestation-cache`. Cached NRAS keys alone cannot replace that request. An
attached NRAS answer can be reused only while all its tokens are valid; once
expired it needs a fresh NRAS answer. This is a live external dependency when
no usable answer is attached.

Local verification (`Context::with_local_gpu_verification`) replaces NRAS: it
runs NVIDIA's SDK in-process against the RIMs and certificate statuses the
context holds. It needs a Linux build with `nvidia-gpu-attest`, a context that
fetches nothing from vendors (`Context::held` or `Context::offline`), and no
libcurl proxy variable (`http_proxy`, `all_proxy`, `ALL_PROXY`) set. Site mode
uses it. The shipped WASM harness does not enable NVIDIA
verification, even though the library's portable feature can compile for WASM.
When an attached NRAS answer is used, the verifier authenticates its signed
claims and nonce, but does not bind that answer to the supplied bundle's
device-evidence bytes.
Nonce binding proves participation under the same challenge, not physical
CPU/GPU co-location: an attester can relay another GPU's evidence. To accept
only known devices, set `expected_ueids` to their UEIDs; the verified devices
must then match that list exactly. The verifier
checks each NRAS submodule's signed nonce rather than re-deriving NVIDIA's
detached submodule digest. No live GPU end-to-end validation is implied by
these interfaces.

GPUs and NVSwitches are verified in separate groups, each under its own
derived nonce. Verification fails unless each device's token has its group's
`eat_nonce` and passes its kind's signed checks:
`x-nvidia-gpu-attestation-report-nonce-match` and `x-nvidia-gpu-arch-check`
for a GPU, `x-nvidia-switch-attestation-report-nonce-match` and
`x-nvidia-switch-arch-check` for an NVSwitch. If a required check is absent
or false, `/verify` returns 422 `verification_failed`.
A signed `hwmodel` that does not name its group's architecture instead sets
`device_count_match` to false, as does a group without exactly one claim per
device, so the result does not pass. Each verified device in
the GPU result's `claims.devices` carries `kind` (`"gpu"` or `"switch"`), the
group it was verified in, and `hwmodel`, the signed model string exactly as
NVIDIA issued it, such as `GH100 A01 GSP BROM` or `LS_10 A01 FSP BROM`.
`/verify` answers these devices at `result.gpu.claims.devices` for `policies`
requests and at `result.claims.nvidia_gpu.devices` for `params` requests.
`expected_archs` and `device_count_match` cover every device, NVSwitches
included, so an allowlist of GPU models should check only the devices whose
`kind` is `"gpu"`. A `policies` request reports an architecture or count mismatch in
`result.gpu.archs_allowed` or `result.gpu.device_count_match`, with `passed`
false. A `params` request returns 422 `verification_failed` instead. Local verification refuses NVSwitch evidence, so every
device it verifies is a GPU.

## Site mode

The service runs in site mode for its whole life when its configuration has
a `[verify.site]` table. At startup it reads the generation file that
`generation` names, once, and refuses to start if the file is missing, not a
regular file, over 16 MiB or 8192 objects, or invalid, and with
`token.enabled` or `attestation.allow_debug`. It never fetches collateral,
and judges every verdict at the generation's preparation time.

The generation file is one JSON object, and unknown fields are refused:

```json
{
  "prepared_at": "2026-12-01T10:00:00Z",
  "objects": [
    { "url": "https://api.trustedservices.intel.com/...", "body": "<base64>", "issuer_chain": "<PEM>" }
  ]
}
```

`prepared_at` is an RFC 3339 time. Each object carries the exact vendor
`url` it was fetched from, its standard base64 `body`, and the literal PEM
`issuer_chain` where Intel supplies one. A TDX site's objects are one each of the
FMSPC's TCB Info (its `fmspc` in lowercase hex), TD QE Identity, the PCK
CA's CRL (with `&encoding=der`) and the Root CA CRL, and any number of
NVIDIA objects: RIMs at
`https://rim.attestation.nvidia.com/v1/rim/<id>` and certificate statuses at
`https://ocsp.ndis.nvidia.com#cert-id=<hex>`, where `<hex>` is 64 lowercase
hex digits. NVIDIA objects carry no issuer chain, and each URL appears once.
An empty body or any other URL is refused. Before listening, the service
checks the four Intel objects, their signing certificates and CRLs, and their
signed validity and version floors at the preparation time, and, with
`local_gpu_verification`, every RIM, signed under NVIDIA's RIM root by a
chain begun by then, and every status, good then for the certificate its
URL names. It exits if any check fails.

An SEV-SNP site's file holds AMD objects instead of Intel's, and
`snp_min_tcb`, the minimum TCB of each enrolled processor family:

```json
{
  "prepared_at": "2026-12-01T10:00:00Z",
  "snp_min_tcb": { "Genoa": { "bootloader": 10, "tee": 0, "snp": 27, "microcode": 28 } },
  "objects": [
    { "url": "https://kdsintf.amd.com/vcek/v1/Genoa/<chip-id>?blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=28", "body": "<base64>" },
    { "url": "https://kdsintf.amd.com/vcek/v1/Genoa/crl", "body": "<base64>" }
  ]
}
```

`snp_min_tcb` is present exactly when the objects are AMD's. Its keys are
`Milan` and `Genoa`, each holding all four components, integers from 0
through 255, not all zero. A VCEK's URL names its family, its 64-byte chip
ID in lowercase hex, and the four components of the reported TCB it signs
for, in the order shown, as decimals zero-padded to two digits. Each family has
one or more VCEKs, its VCEK CRL at `https://kdsintf.amd.com/vcek/v1/<family>/crl`
and its minimum, or none of them. AMD objects carry no issuer chain, each URL
appears once, and `prepared_at` is a whole second. A file with both Intel and
AMD objects is refused. NVIDIA objects are as above. Before listening, the
service checks that each VCEK is AMD's for the chip and TCB its URL names,
valid at the preparation time and at or above its family's minimum, and that
each VCEK CRL is signed by its family's ARK, current at the preparation time
without grace, at or above its version floor, and revokes the ASK of no
enrolled VCEK.

`/attest` emits bare evidence of the generation's platform, TDX or SEV-SNP,
with GPU evidence when asked and no attached collateral. For SNP it requests the signed report from
`/dev/sev-guest` if present. Otherwise it writes the challenge to ConfigFS
TSM's `inblob` and reads the report from `outblob`, without reading `auxblob`.
Neither path attaches a certificate; the verifier uses the enrolled VCEK.
If the report is not 1184 bytes, names a signer other than a VCEK, or masks
the chip ID, `/attest` returns HTTP 422 (`verification_failed`) instead of
evidence. It does not retry with a host certificate.

`/verify` returns its verdict directly and verifies
NVIDIA GPU evidence only with `local_gpu_verification = true`, locally with
NVIDIA's SDK against the generation's RIMs and statuses. The SDK checks the
certificates that sign NVIDIA's statuses against the guest's clock, not the
preparation time: once they expire, a few months after NVIDIA issues them,
GPU evidence no longer verifies against the generation. A service so
configured refuses to start in a build without `nvidia-gpu-attest`, with a
libcurl proxy variable set, or if NVIDIA's SDK fails to initialize.
`/verify` answers 422 to evidence from another platform than the
generation's, to an SEV-SNP report the generation does not cover, and to GPU
evidence or a GPU policy without local GPU
verification. It answers 400 to `issue_token: true` and to any `collateral`
field. `/health` reports `"mode": "site"` and, in `generation`, the
lowercase hex SHA-256 of the generation file's bytes.

An SEV-SNP site verifier needs no more configuration than a TDX one:

```toml
[verify.site]
generation = "/etc/attestation/generation.json"
local_gpu_verification = false
```

A relying party sends the worker's raw report, with or without its VCEK,
and pins the challenge and the launch digest; the site's minimum TCB applies
whether or not the request sets `min_tcb`:

```json
{
  "platform": "snp",
  "evidence": { "attestation_report": "<base64 report>" },
  "policies": { "snp": { "report_data": "<base64 challenge>", "launch_digest": ["<base64 measurement>"] } }
}
```

A replacement chip or a firmware update that changes a chip's reported TCB
does not verify until a new generation enrolls it. When preparing a generation,
use a family CRL whose validity window includes `prepared_at`. After its
`nextUpdate`, fetch a current CRL before preparing another generation. An
existing generation still describes revocation status at its preparation time.

### Preparing and checking GPU objects (`attestation-site-collateral`)

In the SDK-linked Linux build (`cargo build -p attestation-api --features
nvidia-gpu-attest --bin attestation-site-collateral`), the
`attestation-site-collateral` tool handles the NVIDIA half of a TDX generation
using enrolled evidence: a bare (no `collateral` field, as a site-mode service
returns it), non-debug bare-metal TDX `/attest` response requested with
`nvidia_gpu: true` and a 32-byte random `report_data` challenge (zero-padded
to 64 bytes in the quote). Both
commands refuse to run with a libcurl proxy variable (`http_proxy`,
`all_proxy`, `ALL_PROXY`) set.

- `attestation-site-collateral record <EVIDENCE>`: authenticates the TDX
  quote offline, runs NVIDIA's SDK while forwarding RIM and status requests
  only to `https://rim.attestation.nvidia.com` and
  `https://ocsp.ndis.nvidia.com` without redirects, verifies the evidence
  again offline from the recorded objects alone, and prints
  `{"objects": [...], "ueids": [...]}` to stdout.
- `attestation-site-collateral check <GENERATION> <EVIDENCE>`: loads
  `<GENERATION>` with the service's exact site-mode startup checks
  (`local_gpu_verification = true`), verifies `<EVIDENCE>` against it with
  no network at `prepared_at`, as site mode's `/verify` would (the
  generation's platform, bare evidence, shipped version floors and the
  default GPU policy), prints `{"ueids": [...]}` on pass, and exits non-zero
  on any refusal.

When assembling a generation file, merge Intel's four objects with the
objects `record` printed, set `prepared_at` to a time after `record` finished
(a `prepared_at` before a recorded status's `thisUpdate` fails the startup
checks), and run `check` on the file before shipping it. The printed `ueids`
can serve as a relying party's `expected_ueids`.
