# attestation-cli

Build from the workspace root:

```sh
cargo build --locked -p attestation-cli --release --features attest,nvidia-gpu
```

`attest` and `detect` are Linux-only. This build verifies NVIDIA bundles but
does not collect them; collection requires `nvidia-gpu-attest` and NVIDIA's
SDK/runtime. That build adds `attest --nvidia-gpu`, which uses the report data
as the GPU user nonce (at least 16 bytes). See
[capabilities](../../README.md#capabilities).

## Generate and verify

On a compatible guest (use a fresh relying-party challenge, not this literal):

```sh
attestation-cli detect
attestation-cli attest --platform snp --report-data "example-challenge" --output evidence.json
```

`--report-data`, `--report-data-hex` and `--report-data-file` are mutually
exclusive. Omission uses empty report data. Generation attempts to attach
collateral; a warning or partial attachment does not make generation fail.

Verification works without TEE hardware. `NONCE_HEX` is the challenge's hex
encoding, chosen independently of the evidence:

```sh
attestation-cli verify --evidence evidence.json --platform snp --expected-report-data "$NONCE_HEX"
```

For a bare-metal SNP guest kernel with
[measurement registers](../attestation/README.md#snp-kernel-measurement-registers),
pin the registers with `--expected-mr INDEX=HEX` (index 0–15, 48 bytes; repeat
an index only once). Any `--expected-mr` selects that mode: `--expected-report-data`
is then the 64 bytes the requester gave the kernel, `--expected-launch-digest`
(provider images only) is required, and registers not given must be zero:

```sh
attestation-cli verify --evidence evidence.json --expected-launch-digest "$DIGEST" \
  --expected-report-data "$NONCE_HEX" --expected-mr "0=$MR0" --expected-mr "4=$MR4"
```

Use measurement pins to identify an approved workload. For TDX, where `MRTD`
and `RTMR1` are trusted 96-character hex values:

```sh
attestation-cli verify --platform tdx --expected-report-data "$NONCE_HEX" --expected-mrtd "$MRTD" --expected-rtmr1 "$RTMR1" < evidence.json
```

To check a TDX guest's RTMR[3] against the anchor it was launched with and the
workload images it measured, pass the anchor file and each image digest in
measurement order. Pin the guest image too: RTMR[3] proves the anchor only
for an image whose initrd seeds it.

```sh
attestation-cli verify --expected-report-data "$NONCE_HEX" --expected-mrtd "$MRTD" \
  --expected-rtmr1 "$RTMR1" --expected-rtmr2 "$RTMR2" --rtmr3-anchor anchor.pem \
  --rtmr3-extends "sha256:$IMAGE1" --rtmr3-extends "sha256:$IMAGE2" < evidence.json
```

`--rtmr3-anchor-digest HEX` takes the anchor's SHA-384 instead of the file.
`--host-data-anchor FILE` (or `--host-data-anchor-digest HEX`, its SHA-256)
checks SNP HOSTDATA the same way, beside `--expected-launch-digest`. See
[runtime measurement bindings](../attestation/README.md#runtime-measurement-bindings).

`--platform` takes `snp`, `tdx`, `az-snp`, `az-tdx`, `gcp-snp` or `gcp-tdx`
and is repeatable. Without it, platform-specific pins determine the
accepted intersection: MRTD/RTMR, `--rtmr3-anchor` and `--accept-tcb-status`
pins accept TDX variants, launch-digest pins accept SNP variants,
`--host-data-anchor` accepts bare-metal and GCP SNP, PCR pins accept Azure
variants, and `--expected-mr` accepts bare-metal SNP. No platform and no
platform-specific pins is exit 2; the evidence tag never chooses your policy.
A pin irrelevant to an explicitly accepted platform is also exit 2.

`--expected-mrtd`, `--expected-rtmr0`–`--expected-rtmr3` and
`--expected-launch-digest` are repeatable allowlists, each 48-byte hex values.
`--expected-pcr INDEX=HEX` pins a 32-byte SHA-256 PCR at index 0–23; repeat an
index only once. `--expected-init-data` pins TDX MRCONFIGID, SNP HOST_DATA or
Azure PCR[8] init-data hash. See [Policies](../attestation/README.md#policies)
for defaults and platform semantics.

TDX accepts only an `UpToDate` TCB. `--accept-tcb-status STATUS` also accepts
`STATUS`, an Intel status name such as `OutOfDate` or `SWHardeningNeeded`
(exact case); repeat it for more. It applies to the accepted TDX platforms and
needs at least one.

GPU verification uses `--nvidia-gpu-user-nonce HEX`; if CPU report data is not
pinned explicitly it is set to that nonce. Add `--nvidia-gpu-required` to
reject a missing bundle, and optionally
`--nvidia-gpu-expected-archs HOPPER,BLACKWELL,LS10`. The nonce must be at least
16 bytes. The CLI verifies GPU evidence through NRAS only;
[NRAS remains necessary](../../docs/collateral.md#nvidia-gpu) when no usable
attached answer is available.

## Output and exit codes

Verification writes JSON including `passed` to stdout, diagnostics to stderr.
Use the exit code or `passed`, not the removed `signature_valid` field.

| Verify exit | Meaning |
| --- | --- |
| 0 | All checks passed |
| 1 | Policy/freshness rejection or non-genuine/unverifiable evidence |
| 2 | Usage, input-file or invalid-parameter error |
| 3 | Collateral unavailable; bounded retry may help |

These are the `verify` contract; generation and detection failures use exit 1.
Only exit 3 is the retryable verification category. `RUST_LOG=info` enables
upstream-selection logging (default level: warn).

Collateral persists in the OS user cache directory under `attestation` when
that directory can be resolved. `--offline` disables network and uses attached
and saved collateral; a missing piece exits 3. Offline mode is not an expiry
or policy bypass. There are no CLI flags for upstream, floors or grace:
[discovery and freshness](../../docs/collateral.md) apply.
