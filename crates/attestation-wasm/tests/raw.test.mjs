// The raw build, the module for hosts without JS, against the JS package.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { isDeepStrictEqual } from 'node:util';

import {
  failure, FLOORS, KERNEL_AT, KERNEL_CALLER, kernelEnvelope, NOW, PCK_CRL_NEXT_UPDATE, rawModule, read, SNP,
  TDX, tdxEnvelope, wasm,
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
    replay(JSON.stringify([{ kind: 'CANARY\0', value: 'v' }])),
    replay(JSON.stringify([{ kind: 'k', value: 'CANARY\0' }])),
  ];
  for (const answer of answers) assert.doesNotMatch(JSON.stringify(JSON.parse(answer).error), CANARY_TEXT_OR_HEX);
});
