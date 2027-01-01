# attestation-wasm

The JS harness verifies the six CPU platforms and dstack using the same
[Policies](../attestation/README.md#policies) as Rust. It does no network or
disk I/O and does not enable NVIDIA GPU verification.

## Build

Install the Rust `wasm32-unknown-unknown` target and
[wasm-pack](https://rustwasm.github.io/wasm-pack/installer/), then:

```sh
cd crates/attestation-wasm
wasm-pack build --target web --release
```

Serve `pkg/attestation_wasm.js` and `pkg/attestation_wasm_bg.wasm` over HTTP,
not `file://`. The module exports these async functions returning JSON strings:

- `collateral_needed(envelope_json)` lists vendor URLs missing from the evidence
  or needing replacement under default policies/floors.
- `verify(envelope_json, policies_json, collateral_json)` returns the result,
  with `passed: true`, only when every rule held, and throws otherwise. The
  third argument is an array of `{url, body, issuer_chain}` encoded as JSON, or
  `"[]"` when nothing else is needed.
- `evaluate(envelope_json, policies_json, collateral_json)` takes the same
  arguments and returns the result whether or not it passed, for reports. It
  is not an acceptance decision: read `passed`.

Policies take the `rtmr3_binding` and `host_data_binding` pins
([runtime measurement bindings](../attestation/README.md#runtime-measurement-bindings)).
These synchronous helpers follow the same conventions. Anchors are base64,
digest lists are JSON arrays, and register values come back as hex:

- `canonical_digest(reference)` returns the `"sha256:<hex>"` form of an
  image digest or a `name@sha256:<hex>` reference.
- `rtmr3_expected(anchor_b64, digests_json)` and `host_data(anchor_b64)`
  return the value a guest launched with that anchor carries.
- `rtmr3_seed(anchor_b64)`, `rtmr3_event(digest)`, `rtmr3_extend(reg_hex, event_hex)`
  and `rtmr3_from_digests_seeded(seed_hex, digests_json)` are the RTMR[3]
  primitives, byte for byte as in attestation-go's `runtimemeasure`.
- `launch_file_digest(platform, anchor_b64)` returns, in hex, the digest a
  pin's `anchor_digest` holds in base64: SHA-384 on TDX flavours, SHA-256 on
  SNP ones.
- `parse_journal(journal)` returns `{digests, skipped}` from a measurer's
  journal file.
- `verify_binding(verified_json, anchor_b64, digests_json)`,
  `match_binding_prefix(verified_json, anchor_b64, claimed_json)` and
  `match_launch_file_digest_prefix(verified_json, digest_hex, claimed_json)`
  check the JSON `verify` or `evaluate` returned. They do not verify it again,
  so pass only that JSON. A mismatch throws with `kind` set to `binding_mismatch`, and a result
  that did not pass throws with `not_passed`.

`collateral_needed` uses `Policies::all()` with default floors, not your custom
policy. With raised floors, callers may need to supply newer copies themselves;
a stale or below-floor piece is not `collateral_unavailable`: `verify` throws
`policy_rejected` and `evaluate` returns `passed: false`.

For bare TDX or SEV-SNP evidence that carries its collateral, these exports
verify with only that collateral, at a time the caller passes, with no grace.
`eval_time` is Unix seconds, a JS number holding an integer up to 2^53 − 1;
the library refuses times after 253402300799 with `bad_request`. Every TDX
collateral object and AMD CRL a verdict uses must be within
`thisUpdate..=nextUpdate` then, else they throw `collateral_outside_validity`;
a VEK outside its validity throws `verification_failed`. Their error messages
quote no bytes of the evidence, its collateral, the policies or the caller data.

- `verify_attached_current(envelope_json, policies_json, eval_time)` (async)
  returns the result with `passed: true`, and throws as `verify` does otherwise.
- `verify_attached_current_snp_registers(envelope_json, policies_json, floors_json, caller_data_b64, eval_time)`
  (async) verifies SEV-SNP evidence whose `REPORT_DATA` commits to the first
  `event_count` entries of its `event_log` and to the caller's 64 bytes,
  without a launch digest; later entries are not authenticated. `floors_json`
  is a floor per family, `{ "milan", "genoa", "turin" }` (`fmc` for Turin
  only). The SEV-SNP params must not pin what the mode decides (see
  `verify_attached_current_snp_registers` in the library). It returns
  `{ result, ungrounded_registers: { event_count, register_0 } }`, with
  `register_0` in hex: the guest's claim, not a measurement tied to a trusted
  boot. `result.measurement_registers` stays `null`. Compare them with
  `replay_rtlog` over the events you expect: the log does not carry them.
- `replay_rtlog(events_json)` returns the `confos-rtlog/v1` register (hex) for
  a JSON array of `{ kind, value }` objects, in log order.

## Hosts without JS

Hosts without JS, such as Go's wazero, load a separate build of this crate,
`attestation_wasm_raw.wasm`, which imports nothing. JS hosts load
`attestation_wasm_bg.wasm` through the wasm-pack glue. The two are different
bytes: pin each by its own digest. Build the raw module after wasm-pack with

```sh
cargo build --release -p attestation-wasm --target wasm32-unknown-unknown --no-default-features --features raw
```

and take its `attestation_wasm.wasm`, which wasm-pack overwrites. It exports:

- `attestation_verify_attached_current(envelope_ptr, envelope_len, policies_ptr, policies_len, eval_time: u64) -> u64`
- `attestation_verify_attached_current_snp_registers(envelope_ptr, envelope_len, policies_ptr, policies_len, floors_ptr, floors_len, caller_data_ptr, eval_time: u64) -> u64`,
  with the floors JSON as in JS and the caller data as the first 64 bytes of
  the buffer at `caller_data_ptr`
- `attestation_replay_rtlog(events_ptr, events_len) -> u64`
- `attestation_collateral_needed(envelope_ptr, envelope_len, eval_time: u64) -> u64`
- `attestation_verify_current(envelope_ptr, envelope_len, policies_ptr, policies_len, collateral_ptr, collateral_len, eval_time: u64) -> u64`
- `attestation_host_data(anchor_ptr, anchor_len) -> u64`
- `attestation_launch_file_digest(platform_ptr, platform_len, anchor_ptr, anchor_len) -> u64`,
  with the platform name as UTF-8 bytes
- `attestation_rtmr3_expected(anchor_ptr, anchor_len, digests_ptr, digests_len) -> u64`
- `attestation_match_binding_prefix(verified_ptr, verified_len, anchor_ptr, anchor_len, claimed_ptr, claimed_len) -> u64`
- `attestation_match_launch_file_digest_prefix(verified_ptr, verified_len, digest_ptr, digest_len, claimed_ptr, claimed_len) -> u64`
- `attestation_alloc(len) -> ptr` and `attestation_free(ptr, len)`

Anchors and launch file digests are bytes, not base64 or hex. The prefix
matchers do not check the verdict: pass only the `ok` of this module's
`attestation_verify_current` or `attestation_verify_attached_current`,
unchanged. A verdict from JS `verify`, storage or the network can carry stale
collateral or forged registers. `attestation_collateral_needed` and
`attestation_verify_current` judge at `eval_time` (Unix seconds), where the JS
exports read the clock. `attestation_verify_current` answers as JS `verify` but
with no grace, like the attached-collateral exports: a piece outside
`thisUpdate..=nextUpdate` at `eval_time` is `collateral_outside_validity`, where
JS `verify` passes it for 7 days past nextUpdate, marked `stale`.
`attestation_collateral_needed` does not list a piece the evidence carries that
is up to 7 days past its nextUpdate: to verify such evidence, remove its
`collateral` and ask again. As in JS, SEV-SNP evidence without a VEK names its
VCEK URL from the unverified report. `attestation_verify_current` refuses
policies floors above 2^53 − 1, as the attached-collateral exports do.

Each answer is `{"ok": ...}`, with exactly what the JS export of that name
returns (the JSON text, or the hex as a JSON string), or `{"error": {kind,
message, failures?, result?}}`, as the JS export throws it. One kind exists only
here: `internal`, a verifier that did not finish in one step. The error messages
of `attestation_collateral_needed` and `attestation_verify_current` are fixed
text, as for the attached-collateral exports, and quote no caller bytes.

The host contract:

- **Instantiate with no imports.** The module reads no clock and has no
  randomness: `eval_time` is the only time, and a request for random bytes
  fails. It also exports `__getrandom_custom`, which always fails; hosts do
  not call it.
- **Arguments.** Get a buffer with `attestation_alloc(len)` (0 for a length of
  0 or over 10 MiB, the evidence size limit), write the bytes, and pass its
  pointer and a length within it. Anything else (a pointer the module did not
  return, or a length past the buffer) is a `bad_request` answer, not a trap.
  The module never frees an argument: free each with `attestation_free(ptr,
  len)` when done.
- **Answers.** The return value is `(ptr << 32) | len`. The host owns that
  buffer: read the bytes, then free them with `attestation_free(ptr, len)`.
  `attestation_free` ignores anything that is not a live buffer of exactly
  that length.
- **One call at a time** per instance. `eval_time` is a u64 up to 2^53 − 1
  (`bad_request` above), and the library refuses times after 253402300799.
- **A trap ends the instance**, for example when linear memory runs out:
  discard it and instantiate again.

## Browser integration

This function assumes `init()` has completed, an evidence envelope JSON string,
a relying-party policy object and a configured HTTPS cache URL. It preserves
vendor URLs as collateral identities while fetching through the cache. Do not
ship a private site-wide cache key in a public browser application.

```js
import init, { collateral_needed, verify } from './pkg/attestation_wasm.js';
await init();

async function verifyEnvelope(envelope, policies, cacheBase, bearerKey) {
  const urls = JSON.parse(await collateral_needed(envelope));
  const chainHeaders = ['TCB-Info-Issuer-Chain',
    'SGX-Enclave-Identity-Issuer-Chain', 'SGX-PCK-CRL-Issuer-Chain'];
  const collateral = [];
  for (const url of urls) {
    const vendor = new URL(url);
    const target = `${cacheBase.replace(/\/$/, '')}/${vendor.host}${vendor.pathname}${vendor.search}`;
    const response = await fetch(target, {
      headers: bearerKey ? { Authorization: `Bearer ${bearerKey}` } : {},
    });
    if (!response.ok) throw new Error(`collateral HTTP ${response.status}`);
    const bytes = new Uint8Array(await response.arrayBuffer());
    let binary = '';
    const chunkSize = 0x8000;
    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
    }
    const chain = chainHeaders.map(h => response.headers.get(h)).find(Boolean);
    collateral.push({ url, body: btoa(binary),
      issuer_chain: chain ? decodeURIComponent(chain) : undefined });
  }
  return JSON.parse(await verify(
    envelope, JSON.stringify(policies), JSON.stringify(collateral),
  ));
}
```

Complete acceptable attached collateral can produce an empty URL list. Intel
PCS does not provide browser CORS headers; the
[cache](../attestation-cache/README.md#authentication-and-cors) exposes its issuer
chains and supports bearer-authenticated preflight. Fetch failures in the
wrapper are separate from verifier exceptions. Apply bounded retry and your
own request controls; do not let untrusted evidence authorize arbitrary fetches.

Verifier exceptions have a stable `kind`: `bad_request`,
`platform_not_allowed`, `policy_rejected`, `verification_failed`, or
`collateral_unavailable`. Only the last indicates missing/unavailable
collateral. `policy_rejected` is genuine evidence that broke a rule
(mismatches, including a failed `rtmr3_binding` or `host_data_binding` pin, a
TDX TCB status not accepted, expired/below-floor collateral): the Error carries
`failures`, the rules it broke, and `result`, the whole verdict. `evaluate`
returns that verdict instead, with `passed: false`. The binding helpers add
`binding_mismatch` and `not_passed`.

TDX accepts only an `UpToDate` TCB unless `accepted_tcb_statuses` lists more.

## Node example and tests

[example.mjs](example.mjs) generates live SNP evidence through the native CLI,
then checks it in WASM. It requires Linux SNP hardware and vendor access for
missing collateral, and is not a fixture-only quick start:

```sh
cd crates/attestation-wasm
wasm-pack build --target nodejs
node example.mjs
```

`cargo test --locked -p attestation-wasm` runs fixture-based entrypoint tests
natively. It does not exercise browser networking, deployed CORS, or a live
GPU. See [collateral limitations](../../docs/collateral.md).

The tests in `tests/` run both built modules, offline, on the same fixtures:
the JS package, and the raw module against it. One command builds both and
runs them:

```sh
cd crates/attestation-wasm && wasm-pack build --target nodejs --release && cargo build --release --target wasm32-unknown-unknown --no-default-features --features raw && cp "${CARGO_TARGET_DIR:-../../target}/wasm32-unknown-unknown/release/attestation_wasm.wasm" pkg/attestation_wasm_raw.wasm && node --test tests/*.test.mjs
```

`ATTESTATION_WASM_PKG` and `ATTESTATION_WASM_RAW` point the tests at modules
built elsewhere.
