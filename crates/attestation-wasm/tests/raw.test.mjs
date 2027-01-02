// The raw build, the module for hosts without JS, against the JS package.

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { isDeepStrictEqual } from 'node:util';

import {
  b64, failure, FLOORS, KERNEL_AT, KERNEL_CALLER, kernelEnvelope, NOW, PCK_CRL_NEXT_UPDATE, piece, rawModule,
  read, SNP, TDX, tdxEnvelope, wasm,
} from './fixtures.mjs';
import { overlongQuotes, tdxEnvelopeWith } from './fixtures.mjs';

const artifact = new WebAssembly.Module(readFileSync(rawModule));
const raw = new WebAssembly.Instance(artifact, {}).exports;
const MAX_BUFFER = 10 * 1024 * 1024;
const CANARY_TEXT_OR_HEX = /CANARY|43414e415259/i;

/** `bytes` in a buffer from attestation_alloc: [ptr, len]. */
function argument(bytes) {
  const ptr = raw.attestation_alloc(bytes.length);
  assert.notEqual(ptr, 0);
  new Uint8Array(raw.memory.buffer).set(bytes, ptr);
  return [ptr, bytes.length];
}

/** The response text at a packed `(ptr << 32) | len`, freed once read. */
function response(packed) {
  const [ptr, len] = [Number(packed >> 32n), Number(packed & 0xffffffffn)];
  const text = Buffer.from(raw.memory.buffer, ptr, len).toString();
  raw.attestation_free(ptr, len);
  return text;
}

/** Call `exported` with each of `inputs` (strings or bytes) in a fresh buffer, then free them. */
function withArguments(inputs, exported) {
  const held = inputs.map((input) => argument(Buffer.from(input)));
  const text = response(exported(...held));
  for (const [ptr, len] of held) raw.attestation_free(ptr, len);
  return text;
}

const verify = (envelope, policies, evalTime) =>
  withArguments([envelope, policies], ([e, el], [p, pl]) =>
    raw.attestation_verify_attached_current(e, el, p, pl, BigInt(evalTime)));

const fresh = (envelope, policies, callerData, evalTime) =>
  withArguments([envelope, policies, FLOORS, callerData], ([e, el], [p, pl], [f, fl], [c]) =>
    raw.attestation_verify_attached_current_snp_registers(e, el, p, pl, f, fl, c, BigInt(evalTime)));

const replay = (events) =>
  withArguments([events], ([e, el]) => raw.attestation_replay_rtlog(e, el));

const needed = (envelope, evalTime) =>
  withArguments([envelope], ([e, el]) => raw.attestation_collateral_needed(e, el, BigInt(evalTime)));

const verifySupplied = (envelope, policies, collateral, evalTime) =>
  withArguments([envelope, policies, collateral], ([e, el], [p, pl], [c, cl]) =>
    raw.attestation_verify_current(e, el, p, pl, c, cl, BigInt(evalTime)));

const hostData = (anchor) =>
  withArguments([anchor], ([a, al]) => raw.attestation_host_data(a, al));

const launchFileDigest = (platform, anchor) =>
  withArguments([platform, anchor], ([p, pl], [a, al]) => raw.attestation_launch_file_digest(p, pl, a, al));

const rtmr3Expected = (anchor, digests) =>
  withArguments([anchor, digests], ([a, al], [d, dl]) => raw.attestation_rtmr3_expected(a, al, d, dl));

const bindingPrefix = (verified, anchor, claimed) =>
  withArguments([verified, anchor, claimed], ([v, vl], [a, al], [c, cl]) =>
    raw.attestation_match_binding_prefix(v, vl, a, al, c, cl));

const launchFileDigestPrefix = (verified, digest, claimed) =>
  withArguments([verified, digest, claimed], ([v, vl], [d, dl], [c, cl]) =>
    raw.attestation_match_launch_file_digest_prefix(v, vl, d, dl, c, cl));

/** `envelope` with its attached collateral taken out: [the bare envelope, the collateral JSON]. */
function detached(envelope) {
  const { collateral, ...bare } = JSON.parse(envelope);
  return [JSON.stringify(bare), JSON.stringify(collateral)];
}

const KERNEL_CALLER_BYTES = Buffer.from(KERNEL_CALLER, 'base64');

/** The JS error, as JSON text in the field order the raw module uses. */
async function jsError(call) {
  const { kind, message, failures, result } = await failure(call);
  return JSON.stringify(result ? { kind, message, failures, result } : { kind, message });
}

/** The raw error, reparsed through JS so that its field order shows. */
const rawError = (text) => JSON.stringify(JSON.parse(text).error);

test('the raw build imports nothing', () => {
  assert.deepEqual(WebAssembly.Module.imports(artifact), []);
});

test('the raw build exports its ABI, taking and returning only integers', () => {
  const arity = {
    attestation_alloc: 1,
    attestation_free: 2,
    attestation_verify_attached_current: 5,
    attestation_verify_attached_current_snp_registers: 8,
    attestation_replay_rtlog: 2,
    attestation_collateral_needed: 3,
    attestation_verify_current: 7,
    attestation_host_data: 2,
    attestation_launch_file_digest: 4,
    attestation_rtmr3_expected: 4,
    attestation_match_binding_prefix: 6,
    attestation_match_launch_file_digest_prefix: 6,
  };
  for (const [name, length] of Object.entries(arity)) assert.equal(raw[name].length, length, name);
  const abi = ['memory memory', 'function __getrandom_custom', ...Object.keys(arity).map((name) => `function ${name}`)];
  // Linker metadata from rustc before 1.97: both or neither.
  const linkerGlobals = ['global __data_end', 'global __heap_base'];
  const shapes = [abi.toSorted(), [...abi, ...linkerGlobals].toSorted()];
  const exported = WebAssembly.Module.exports(artifact).map(({ kind, name }) => `${kind} ${name}`).toSorted();
  assert.ok(shapes.some((shape) => isDeepStrictEqual(exported, shape)), `unexpected exports: ${exported.join(', ')}`);
});

test('its randomness source fails and writes nothing', () => {
  const [ptr, len] = argument(Buffer.alloc(16));
  assert.notEqual(raw.__getrandom_custom(ptr, len), 0);
  assert.deepEqual(Buffer.from(raw.memory.buffer, ptr, len), Buffer.alloc(16));
  raw.attestation_free(ptr, len);
});

test('an accepted verdict is the JS result, byte for byte', async () => {
  const js = await wasm.verify_attached_current(tdxEnvelope(), TDX, NOW);
  assert.equal(verify(tdxEnvelope(), TDX, NOW), `{"ok":${js}}`);
});

test('refusals are the JS errors', async () => {
  const after = PCK_CRL_NEXT_UPDATE + 1;
  const outside = await jsError(() => wasm.verify_attached_current(tdxEnvelope(), TDX, after));
  assert.match(outside, /collateral_outside_validity/);
  assert.equal(rawError(verify(tdxEnvelope(), TDX, after)), outside);

  const kernel = kernelEnvelope();
  const call = () => wasm.verify_attached_current_snp_registers(kernel, SNP, FLOORS, KERNEL_CALLER, KERNEL_AT);
  const rejected = await jsError(call);
  assert.match(rejected, /policy_rejected/);
  assert.equal(rawError(fresh(kernel, SNP, KERNEL_CALLER_BYTES, KERNEL_AT)), rejected);

  const malformed = await jsError(() => wasm.verify_attached_current(tdxEnvelope(), '{', NOW));
  assert.equal(rawError(verify(tdxEnvelope(), '{', NOW)), malformed);
  const positional = await jsError(() => wasm.replay_rtlog('[["a","b"]]'));
  assert.equal(rawError(replay('[["a","b"]]')), positional);
});

test('a TDX quote with a length field of 2^32 - 1 is the JS error', async () => {
  for (const quote of overlongQuotes()) {
    const envelope = tdxEnvelopeWith(quote);
    const js = await jsError(() => wasm.verify_attached_current(envelope, TDX, NOW));
    assert.equal(rawError(verify(envelope, TDX, NOW)), js);
  }
});

// attestation-spec@0f0b7b2 test-vectors/rtlog.json case rtlog-generic-utf8.
test('the rtlog replay is the JS result', () => {
  const events = JSON.stringify([{ kind: 'app', value: 'café <>&' }]);
  assert.equal(replay(events), `{"ok":${JSON.stringify(wasm.replay_rtlog(events))}}`);
});

test('detached evidence verifies with the collateral collateral_needed lists', async () => {
  for (const [envelope, policies, evalTime] of [[tdxEnvelope(), TDX, NOW], [kernelEnvelope(), SNP, KERNEL_AT]]) {
    const [bare, collateral] = detached(envelope);
    const urls = JSON.parse(collateral).map(({ url }) => url);
    assert.deepEqual(JSON.parse(needed(bare, evalTime)).ok.toSorted(), urls.toSorted());
    assert.deepEqual(JSON.parse(needed(envelope, evalTime)).ok, []);
    const attached = JSON.parse(await wasm.verify_attached_current(envelope, policies, evalTime));
    const asHeld = { ...attached, collateral: attached.collateral.map((piece) => ({ ...piece, from: 'held' })) };
    assert.deepEqual(JSON.parse(verifySupplied(bare, policies, collateral, evalTime)).ok, asHeld);
    const firstNextUpdate = Math.min(...asHeld.collateral.map(({ next_update }) => next_update));
    assert.equal(JSON.parse(verifySupplied(bare, policies, collateral, firstNextUpdate)).ok.passed, true);
    for (const [e, c] of [[bare, collateral], [envelope, '[]']]) {
      const stale = JSON.parse(verifySupplied(e, policies, c, firstNextUpdate + 1)).error;
      assert.equal(stale.kind, 'collateral_outside_validity');
    }
  }
});

/** The fixture response to each URL, as the collateral JSON a host passes. */
function fetched(urls) {
  const files = (url) => {
    const fmspc = new URL(url).searchParams.get('fmspc');
    if (fmspc) return [`tcb_info_${fmspc}.json`, 'tcb_signing_chain.pem'];
    if (url.endsWith('/qe/identity')) return ['td_qe_identity.json', 'tcb_signing_chain.pem'];
    if (url.endsWith('ca=platform')) return ['pck_crl_platform.der', 'pck_crl_platform_chain.pem'];
    if (url.endsWith('ca=processor')) return ['pck_crl_processor.pem', 'pck_crl_processor_chain.pem'];
    if (url.endsWith('/IntelSGXRootCA.der')) return ['root_ca_crl.der'];
    if (url.endsWith('/Genoa/crl')) return ['amd_crl_genoa.der'];
    throw new Error(`no fixture for ${url}`);
  };
  return JSON.stringify(urls.map((url) => piece(url, ...files(url))));
}

test('Azure evidence verifies with the collateral collateral_needed lists', () => {
  const evidence = JSON.parse(read('az_tdx/confos-boot-evidence.json'));
  const azTdx = JSON.stringify({ platform: 'az-tdx', evidence });
  const azSnp = read('az_snp/genoa-v5-attestation.json').toString();
  for (const [platform, envelope] of [['az-snp', azSnp], ['az-tdx', azTdx]]) {
    const collateral = fetched(JSON.parse(needed(envelope, NOW)).ok);
    const policies = JSON.stringify({ [platform]: {} });
    const accepted = JSON.parse(verifySupplied(envelope, policies, collateral, NOW)).ok;
    assert.deepEqual([accepted.platform, accepted.passed], [platform, true]);
    const nonce = JSON.stringify({ [platform]: { report_data: b64('another nonce') } });
    const rejected = JSON.parse(verifySupplied(envelope, nonce, collateral, NOW)).error;
    assert.deepEqual([rejected.kind, rejected.failures], ['policy_rejected', ['report_data_match']], platform);
    const firstNextUpdate = Math.min(...accepted.collateral.map(({ next_update }) => next_update));
    const stale = JSON.parse(verifySupplied(envelope, policies, collateral, firstNextUpdate + 1)).error;
    assert.equal(stale.kind, 'collateral_outside_validity', platform);
  }
});

test('supplied-collateral refusals carry the verifier kinds', () => {
  const [bare, collateral] = detached(tdxEnvelope());
  const missing = JSON.parse(verifySupplied(bare, TDX, '[]', NOW)).error;
  assert.deepEqual(missing, { kind: 'collateral_unavailable', message: 'collateral the evidence needs is not held' });
  const nonce = JSON.stringify({ tdx: { report_data: b64('another nonce') } });
  const rejected = JSON.parse(verifySupplied(bare, nonce, collateral, NOW)).error;
  assert.deepEqual(
    [rejected.kind, rejected.failures, rejected.result.passed], ['policy_rejected', ['report_data_match'], false]);
  const forged = JSON.parse(collateral).map((piece) => ({ ...piece, body: b64('not a CRL') }));
  const notGenuine = JSON.parse(verifySupplied(bare, TDX, JSON.stringify(forged), NOW)).error;
  assert.equal(notGenuine.kind, 'verification_failed');
  const unparsed = JSON.parse(verifySupplied(bare, TDX, '{', NOW)).error;
  const shape = 'collateral must be a JSON array of { url, body, issuer_chain }';
  assert.deepEqual(unparsed, { kind: 'bad_request', message: shape });
  assert.equal(JSON.parse(needed('{', NOW)).error.kind, 'verification_failed');
});

test('the launch helpers are the JS results and errors', async () => {
  const anchor = Buffer.from('anchor bytes');
  const digests = JSON.stringify([`sha256:${'ab'.repeat(32)}`]);
  assert.equal(hostData(anchor), `{"ok":${JSON.stringify(wasm.host_data(b64(anchor)))}}`);
  const [live] = argument(Buffer.from('x'));
  assert.equal(response(raw.attestation_host_data(live, 0)), `{"ok":${JSON.stringify(wasm.host_data(''))}}`);
  raw.attestation_free(live, 1);
  for (const platform of ['snp', 'az-snp', 'tdx', 'az-tdx']) {
    const js = wasm.launch_file_digest(platform, b64(anchor));
    assert.equal(launchFileDigest(platform, anchor), `{"ok":${JSON.stringify(js)}}`, platform);
  }
  assert.equal(rtmr3Expected(anchor, digests), `{"ok":${JSON.stringify(wasm.rtmr3_expected(b64(anchor), digests))}}`);
  for (const [why, platform] of [['no launch file family', 'dstack'], ['unknown platform', 'sgx']]) {
    const js = await jsError(() => wasm.launch_file_digest(platform, b64(anchor)));
    assert.equal(rawError(launchFileDigest(platform, anchor)), js, why);
  }
  const notUtf8 = JSON.parse(launchFileDigest(Buffer.from([0xff, 0xfe]), anchor)).error;
  assert.deepEqual(notUtf8, { kind: 'bad_request', message: 'platform must be UTF-8' });
  for (const list of ['["sha256:AB"]', '{']) {
    const js = await jsError(() => wasm.rtmr3_expected(b64(anchor), list));
    assert.equal(rawError(rtmr3Expected(anchor, list)), js, list);
  }
});

/** The TDX RTMR[3] hardware vector: its verdict at capture time, anchor, journal and measured digest count. */
function rtmr3Vector() {
  const [vector, pieces] = ['tdx-rtmr3-hw/', 'tdx-rtmr3-hw/collateral/rs-cache/attestation/'];
  const files = readdirSync(new URL(`../../attestation/test_data/${pieces}`, import.meta.url));
  const collateral = `[${files.map((file) => read(pieces + file)).join(',')}]`;
  const policies = JSON.stringify({ tdx: { report_data: b64(read(`${vector}nonce.bin`)) } });
  const capturedAt = Date.parse(read(`${vector}capture-time.txt`).toString().trim()) / 1000;
  const answer = verifySupplied(read(`${vector}evidence.json`), policies, collateral, capturedAt);
  const verified = JSON.stringify(JSON.parse(answer).ok);
  const lines = (file) => read(vector + file).toString().trim().split('\n');
  const measured = lines('digests.txt').length;
  return { verified, anchor: read(`${vector}anchor.pem`), journal: JSON.stringify(lines('journal.txt')), measured };
}

test('the journal prefix matchers are the JS results and errors', async () => {
  const { verified, anchor, journal, measured } = rtmr3Vector();
  const digest = Buffer.from(wasm.launch_file_digest('tdx', b64(anchor)), 'hex');
  assert.equal(wasm.match_binding_prefix(verified, b64(anchor), journal), measured);
  assert.equal(bindingPrefix(verified, anchor, journal), `{"ok":${measured}}`);
  assert.equal(launchFileDigestPrefix(verified, digest, journal), `{"ok":${measured}}`);
  const failed = JSON.stringify({ ...JSON.parse(verified), report_data_match: false });
  for (const [why, verdict, pin, claimed] of [['other anchor', verified, Buffer.from('other'), journal],
    ['bad verdict', '{', anchor, journal], ['failed verdict', failed, anchor, journal],
    ['tag in journal', verified, anchor, '["nginx:latest"]']]) {
    const js = await jsError(() => wasm.match_binding_prefix(verdict, b64(pin), claimed));
    assert.equal(rawError(bindingPrefix(verdict, pin, claimed)), js, why);
  }
  for (const [why, d] of [['SHA-256 width', wasm.launch_file_digest('snp', b64(anchor))], ['other', 'ab'.repeat(48)]]) {
    const js = await jsError(() => wasm.match_launch_file_digest_prefix(verified, d, journal));
    assert.equal(rawError(launchFileDigestPrefix(verified, Buffer.from(d, 'hex'), journal)), js, why);
  }
});

/** The error of the response to a call with hostile pointers, lengths or times. */
function hostileError(exported) {
  return JSON.parse(response(exported())).error;
}

test('pointers, lengths and times the module did not hand out are bad_request', () => {
  const [p, pl] = argument(Buffer.from(TDX));
  const [e, el] = argument(Buffer.from(tdxEnvelope()));
  const [caller] = argument(Buffer.alloc(64));
  const [events] = argument(Buffer.from('x[{"kind":"a","value":"b"}]'));
  const now = BigInt(NOW);
  const calls = [
    () => raw.attestation_verify_attached_current(8, el, p, pl, now),
    () => raw.attestation_verify_attached_current(e, el + 1, p, pl, now),
    () => raw.attestation_verify_attached_current(e, 0xffffffff, p, pl, now),
    () => raw.attestation_verify_attached_current(e, el, p, pl, 2n ** 64n - 1n),
    () => raw.attestation_replay_rtlog(events + 1, 26),
    () => raw.attestation_collateral_needed(e, el + 1, now),
    () => raw.attestation_collateral_needed(e, el, 2n ** 53n),
    () => raw.attestation_verify_current(e, el, p, pl, 8, 1, now),
    () => raw.attestation_host_data(8, 1),
    () => raw.attestation_launch_file_digest(p, pl, 8, 1),
    () => raw.attestation_rtmr3_expected(8, 1, p, pl),
    () => raw.attestation_match_binding_prefix(8, 1, p, pl, p, pl),
    () => raw.attestation_match_launch_file_digest_prefix(p, pl, 8, 1, p, pl),
  ];
  for (const call of calls) assert.equal(hostileError(call).kind, 'bad_request');
  const beyond = hostileError(() => raw.attestation_verify_attached_current(e, el, p, pl, 2n ** 53n));
  assert.equal(beyond.message, 'eval_time must be an integer from 0 to 2^53 - 1');
  const snp = raw.attestation_verify_attached_current_snp_registers;
  assert.equal(hostileError(() => snp(e, el, p, pl, p, pl, caller, 2n ** 53n)).message, beyond.message);
  const [k, kl] = argument(Buffer.from(kernelEnvelope()));
  const [s, sl] = argument(Buffer.from(SNP));
  const [f, fl] = argument(Buffer.from(FLOORS));
  const [short] = argument(KERNEL_CALLER_BYTES.subarray(0, 63));
  const [kernelCaller] = argument(KERNEL_CALLER_BYTES);
  const kernelWith = (callerData) => hostileError(() => snp(k, kl, s, sl, f, fl, callerData, BigInt(KERNEL_AT)));
  const notAllocated = 'an argument is not within a buffer from attestation_alloc';
  assert.deepEqual(kernelWith(short), { kind: 'bad_request', message: notAllocated });
  assert.equal(kernelWith(kernelCaller).kind, 'policy_rejected');
  const library = hostileError(() => raw.attestation_verify_attached_current(e, el, p, pl, 2n ** 53n - 1n));
  assert.equal(library.kind, 'bad_request');
  assert.notEqual(library.message, beyond.message);
  for (const len of [0, MAX_BUFFER + 1, 0xffffffff]) assert.equal(raw.attestation_alloc(len), 0);
  const largest = raw.attestation_alloc(MAX_BUFFER);
  assert.notEqual(largest, 0);
  raw.attestation_free(largest, MAX_BUFFER);

  raw.attestation_free(8, 1);
  raw.attestation_free(e, el + 1);
  raw.attestation_free(e, el - 1);
  const stillLive = JSON.parse(response(raw.attestation_verify_attached_current(e, el, p, pl, now)));
  assert.equal(stillLive.ok.passed, true);
  raw.attestation_free(p, pl);
  assert.equal(hostileError(() => raw.attestation_verify_attached_current(e, el, p, pl, now)).kind, 'bad_request');
});

test('errors quote no bytes of the evidence, the policies or the caller data', () => {
  const tcbInfo = read('collateral/2026-10-14/tcb_info_00a06d080000.json')
    .toString()
    .replace('"issueDate":"', '"issueDate":"CANARY');
  const canaryCaller = Buffer.alloc(64, 'CANARY');
  const unknownField = JSON.parse(tdxEnvelope());
  unknownField.evidence.CANARY = 1;
  const binding = { anchor: 'AAAA', extends: ['CANARY'] };
  const [[bare], [canaryTcbBare, canaryTcbCollateral]] = [detached(tdxEnvelope()), detached(tdxEnvelope(tcbInfo))];
  const answers = [
    verify(tdxEnvelope(tcbInfo), TDX, NOW),
    verify(JSON.stringify(unknownField), TDX, NOW),
    verify(tdxEnvelope(), JSON.stringify({ tdx: { CANARY: 1 } }), NOW),
    verify(tdxEnvelope(), JSON.stringify({ CANARY: {} }), NOW),
    verify(tdxEnvelope(), JSON.stringify({ tdx: { rtmr3_binding: binding } }), NOW),
    verify(kernelEnvelope(), JSON.stringify({ snp: { host_data_binding: binding } }), KERNEL_AT),
    fresh(kernelEnvelope('CANARY'), SNP, KERNEL_CALLER_BYTES, KERNEL_AT),
    fresh(kernelEnvelope(), SNP, canaryCaller, KERNEL_AT),
    replay(JSON.stringify([{ CANARY: 1 }])),
    verifySupplied(canaryTcbBare, TDX, canaryTcbCollateral, NOW),
    verifySupplied(bare, TDX, JSON.stringify([{ url: 'CANARY', body: 'CANARY!' }]), NOW),
    verifySupplied(bare, JSON.stringify({ tdx: { CANARY: 1 } }), '[]', NOW),
    needed(JSON.stringify(unknownField), NOW),
    replay(JSON.stringify([{ kind: 'CANARY\0', value: 'v' }])),
    replay(JSON.stringify([{ kind: 'k', value: 'CANARY\0' }])),
  ];
  for (const answer of answers) assert.doesNotMatch(JSON.stringify(JSON.parse(answer).error), CANARY_TEXT_OR_HEX);
});
