# attestation-api

HTTP generation and verification over the [Rust library](../attestation/README.md).
The API accepts the six CPU platforms and optional NVIDIA bundles; it refuses
dstack evidence and policy keys (even null keys), regardless of workspace
features. See [capabilities](../../README.md#capabilities).

## Run and configure

From the workspace root:

```sh
cargo build --locked -p attestation-api --release
cargo run --locked -p attestation-api --release --bin attestation-api --   -c crates/attestation-api/config.example.toml
cargo test --locked -p attestation-api
```

[config.example.toml](config.example.toml) is the configuration reference.
Unknown keys are startup errors, including the removed `[certs]` settings.
Default bind is `0.0.0.0:8400`, API keys are empty, `/attest` is enabled and
token issuance is disabled. These are development defaults, not an
access-control recommendation. The service speaks plain HTTP only and refuses
`server.tls.enabled = true`. Terminate TLS in front of it and bind to an
address only the terminator reaches: loopback for a sidecar (the example
config does this), a private address for an ingress. The container image runs
with no config and so binds `0.0.0.0:8400`; run it only behind a terminator on
a private network. The service logs a warning at startup when it binds a
non-loopback TCP address. Set `auth.api_keys` before exposing the service.

To serve on a Unix socket instead, set `bind = "unix:///run/attestation-api/api.sock"`
(an absolute path). `socket_mode` sets the socket's mode (default `"0660"`;
modes granting access to other users, or without owner write, are refused) and
`socket_group` chgrps it to a group name or gid, so filesystem permissions
decide who can connect. Unset, the socket keeps the group the filesystem
assigns: the process group, or the parent's under a setgid directory, so set
it explicitly in shared directories. Group names resolve against `/etc/group`
only, not NSS; give a numeric gid for groups from LDAP or sssd. The socket is bound in a private 0700 directory
`.sock-<12 hex>` next to the target, given its mode and group there, then
renamed into place, so it is never connectable with looser permissions. The
process therefore needs write access to the parent directory, which must exist,
and the staging path must fit the platform's socket path limit (107 bytes on
Linux, 103 on macOS and the BSDs). A process killed
mid-bind can leave that directory behind; it is safe to delete. A socket at
the path that refuses connections is replaced; a live one, one the process
cannot connect to, or anything else there is a startup error. That check is
not atomic with the replacement, so run one instance per path. Shutdown
removes the socket file.

All endpoints except `/health` require `Authorization: Bearer TOKEN` when
keys are configured. An empty list allows unauthenticated access and logs a
warning. Set `attestation.enabled = false` for a verifier-only deployment.
`attestation.platforms` restricts generation, not the caller's verification
policy. Default builds verify NVIDIA bundles through NRAS; GPU collection
requires `--features nvidia-gpu-attest` plus the SDK/runtime on Linux.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Process health, mode and store statistics |
| GET | `/platform` | Guest platform detection |
| POST | `/attest` | Generate evidence, attempt collateral attachment |
| POST | `/verify` | Evaluate evidence and policy; optionally issue a JWT |
| GET | `/token/jwks` | Public keys for issued JWTs |

## Generate evidence

This example is for an unauthenticated local development service on a supported
Linux guest. In real use choose a fresh random challenge and send the bearer
header when configured. `AQIDBA==` is an illustrative challenge, not a secure
nonce-generation procedure:

```sh
curl --fail-with-body http://127.0.0.1:8400/attest   -H 'Content-Type: application/json'   -d '{"platform":"auto","report_data":"AQIDBA=="}' > evidence.json
```

The response is an envelope with `platform`, `evidence`, optional `nvidia_gpu`
and `collateral`. Preserve all fields. Generation can succeed without complete
collateral: see [attachment semantics](../../docs/collateral.md#lifecycle-and-trust).
GPU generation adds `"nvidia_gpu": true` and requires a nonce of at least
16 bytes.

## Verification and tokens

Use the [shared policy contract](../attestation/README.md#policies). `/verify`
takes platform-specific `evidence`, not a nested envelope. This example uses
`jq` to preserve the generated envelope and add an independently selected SNP
policy (choose the intended platform, never infer it from the received tag):

```sh
jq '. + {policies: {snp: {report_data: "AQIDBA=="}}, issue_token: false}'   evidence.json > verify-request.json
curl --fail-with-body http://127.0.0.1:8400/verify   -H 'Content-Type: application/json' --data-binary @verify-request.json
```

This policy checks a challenge and defaults only; add trusted measurement pins
for workload identity. A non-SNP envelope is refused by this SNP-only policy.
The result is `{ "result": ..., "passed": bool, "token": ... }`, with token
omitted when not issued. **HTTP 200 does not mean passed.**

With `[verify.site]` (site mode), the service loads one generation of
vendor objects from the file `generation` names, once at startup, refuses to
start if it is missing or invalid or its Intel objects, or with local GPU
verification its NVIDIA objects, fail their own checks, and never fetches
collateral. Every verdict is judged at the
generation's preparation time. The generation is for bare-metal TDX or
SEV-SNP. `/attest` on a guest of that platform produces bare evidence, with
GPU evidence when asked, and attaches no collateral. `/verify` checks
evidence of that platform against the generation, and takes GPU evidence or a GPU policy only with
`local_gpu_verification = true`. That setting needs a build with
`nvidia-gpu-attest`; a build without it refuses to start. Site mode answers
422 `platform_not_allowed` (`verification_failed` in the `params` shape) to
another platform, or to GPU evidence or a GPU policy without local GPU
verification, and 400 to `issue_token: true` or any `collateral` field. A
`params` request asks for GPU verification only when it sets an
`nvidia_gpu_*` field. `/platform` returns the generation's platform if this
guest can attest as that platform, or `503 no_platform` otherwise. In the
latter case `/health` reports `"platform": null`. `/health`
reports `"mode": "stock"` or `"mode": "site"` and, in site mode, the
generation file's SHA-256 in `generation`. See the
[generation file](../../docs/collateral.md#site-mode). The
`attestation-site-collateral` binary records a generation's NVIDIA objects and
checks a finished generation offline; see
[preparing GPU objects](../../docs/collateral.md#preparing-and-checking-gpu-objects-attestation-site-collateral).

The server additionally refuses these policies with 400:

- `allow_debug: true` (including GPU device policy), unless
  `attestation.allow_debug` is enabled;
- SNP `max_vmpl > 0`, unless `allow_nonzero_vmpl` is enabled;
- TDX `Revoked` / `NoMatchingLevel`, unless
  `allow_revoked_or_unlisted_tcb` is enabled. Other statuses are accepted
  when the policy lists them; by default only `UpToDate` is;
- collateral floors below shipped defaults, always;
- GPU device policy disabling `require_secboot` or `require_measres_success`, always.

For JWT issuance, enable `[token]`, then request `issue_token: true`. The policy
for the evidence's platform must contain nonempty `report_data`. A token is
issued only on a passing result. Tokens use ES256 and include `result` and the
serialized policy as `policy`. For Azure, `result.claims.platform_data.tpm`
lists only the PCRs in the quote's signed selection; pin PCRs with
`policies.<az-*>.pcrs`. Default duration is 5 minutes; an empty key path
uses an ephemeral key, so configure persistence if keys must survive restart.

To pin a guest's launch anchor, add `rtmr3_binding` to a TDX policy or
`host_data_binding` to an SNP policy
([semantics](../attestation/README.md#runtime-measurement-bindings)). Pin the
guest image beside it (`mrtd` and the boot RTMRs, or `launch_digest`): the
binding proves the anchor only for an image that enforces it.

For SNP measurement registers, add `measurement_registers` to the `snp`
policy ([semantics](../attestation/README.md#snp-kernel-measurement-registers));
`report_data` is then the requester's 64 bytes. The token's
`result.measurement_registers` carries the registers only on a passing result.

A newly issued token is **not proof of fresh evidence**: callers could replay
old evidence and ask for a new token. The relying party must validate the token
and compare `policy.<platform>.report_data` with its own outstanding challenge,
where `<platform>` is the token's platform claim.

### The v0.6.0 request shape

`/verify` also answers requests in the contract of release v0.6.0, so the
service can be upgraded before its clients. Such a request carries a flat
`params` object in place of `policies`:

| `params` field | Checked as |
| --- | --- |
| `expected_report_data` | `report_data` |
| `expected_init_data_hash` | `init_data` on TDX, `host_data` on SNP |
| `expected_mrtd`, `expected_rtmr0`–`expected_rtmr3` | `mrtd`, `rtmr0`–`rtmr3`, one value each; TDX only |
| `expected_launch_digest` | `launch_digest`, one value; SNP only |
| `allow_debug`, `min_tcb` | The same; `min_tcb` is SNP only |
| `nvidia_gpu_user_nonce`, `nvidia_gpu_required`, `nvidia_gpu_expected_archs` | `nvidia_gpu.user_nonce`, `required`, `expected_archs`; only `required` demands a GPU bundle |

The policy is for the request's `platform` alone, with the defaults for
everything `params` cannot say, and the server restrictions above apply. The
platform is any this service verifies but `dstack`, which is a 400. The
answer is `{ "result": ... }` in that contract's shape: `signature_valid`,
`platform`, `claims` (GPU claims under `claims.nvidia_gpu`),
`collateral_verified`, `tcb_status` on TDX and the `*_match` fields.
`collateral_verified` says that the revocation lists, and on TDX the TCB
status, were evaluated and held.
`report_data_match` and `init_data_match` are always there, `null` when the
check was not asked for; the others are left out then. There is no `passed`
field: **for a `params` request, HTTP 200 does mean passed**, and no other
status is a result. Errors have that contract's two answers: a result that did
not pass, like any other refusal by the verifier, is a 422
`verification_failed`, and
collateral the service could not get is a 502 `cert_fetch_failed`. Which of the
two an upstream failure gets is the current verifier's judgement. A body that
does not parse is a 400 `bad_request`, where it was a plain-text 422.

It is the same verifier, so its current rules apply in full, among them the
[SNP behavior changes](../../docs/migration.md#snp-behavior-changes) and, on
GCP, a firmware endorsement that must match. One rule is not carried over, the
7-day grace period for collateral: a `params` request that would pass on a
piece past its `nextUpdate` is a 502 `cert_fetch_failed`, to retry while the
service refetches the piece. v0.6.0 refused a revocation list past it, and
`collateral_verified` cannot say that one was used.

Two values in the answer follow the verifier. On TDX, `tcb_status.tcb_status`
is the platform's status combined with the quoting enclave's, which the added
`tcb_status.qe_tcb_status` gives; v0.6.0 reported the platform's alone. A GPU
device's `arch` is what its signed model names, or `null`; v0.6.0 fell back to
what the request claimed. The contract itself differs from v0.6.0 only by
refusing more:

- TDX TCB Info past its `nextUpdate` is that 502, where it was accepted with
  `tcb_status.collateral_expired` set;
- an unknown member in `params` or beside it is a 400, where it was ignored;
- `min_tcb.fmc` is enforced and `min_tcb` on TDX is a 422, where both were
  ignored;
- a TDX TCB status other than `UpToDate` is a 422, since `params` cannot list
  the statuses to accept (`policies` can, in `accepted_tcb_statuses`);
- a request with neither `params` nor `policies` allows no platform, where it
  was verified with no checks;
- `issue_token` and attached `collateral` require `policies`.

Set `attestation.allow_legacy_params = false` to refuse `params` with a 400.

## Errors and collateral

| Response | Meaning |
| --- | --- |
| 200 | Evaluated; inspect `passed` (a `params` request: passed) |
| 400 `bad_request` | Malformed request or invalid/disallowed params |
| 401 `unauthorized` | Missing/incorrect configured bearer token |
| 413 `payload_too_large` | Body exceeds 1 MiB |
| 415 `unsupported_media_type` | Missing JSON content type |
| 422 `platform_not_allowed` | No policy for the evidence platform |
| 422 `verification_failed` | Evidence/collateral cannot be verified, or a `params` request did not pass |
| 502 `collateral_unavailable` | Missing collateral could not be fetched (or not within `verify.fetch_deadline_ms`); bounded retry may help |
| 503 `overloaded` | The queue is full, no worker was free within `verify.queue_deadline_ms`, or the request outlived its total deadline |
| 503 `no_platform` | No platform detected, for `/platform` or `/attest` with `"platform": "auto"` |

`collateral_unavailable` and `overloaded` carry `Retry-After` (1 s unless a
vendor asked for longer, at most 3600 s); honor it. Match error keys, not
message text. A request for tokens without token configuration also fails;
turn on token configuration before requesting them.

The listener speaks HTTP/1.1 only. List the collateral every request needs in
`[verify] warm`. Missing collateral and NRAS answers are fetched outside the
workers: at most 32 requests in flight per vendor host, 100 NRAS POSTs a second,
and a 429 or 503 from NRAS pauses it. Request bodies take at most
`server.max_connections` × 1 MiB; cap connections per client at the TLS terminator.

One in-memory verifier/store is reused for the process. The API has no disk
cache or explicit collateral-upstream configuration. It uses native
[host discovery](../../docs/collateral.md#upstream-selection) and attached
collateral; a host/site cache can provide persistence outside the API.
`[nras]` overrides NRAS endpoints, not collateral-cache routing.

All requests share a limit of 10 new pieces per second per vendor host. Apply
per-client rate limiting at the boundary, especially with public verification:
forged evidence can consume the shared fetch budget. The service does not
replace workload authorization, challenge management or network access control.

## Container

`docker build .` builds the API image from the workspace root. The published
image is `ghcr.io/confidential-dot-ai/attestation-api`. It is built without
`nvidia-gpu-attest`, so it cannot collect GPU evidence or run site mode with
`local_gpu_verification`. A container usually has no configfs mount; at
startup the service mounts configfs at `/sys/kernel/config` when nothing is
mounted there and it has `CAP_SYS_ADMIN`, so ConfigFS TSM reports work without
a device node. No deployment or live hardware validation is implied by the
examples above.
