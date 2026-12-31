// Runs the built package; the crate README gives the command.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  b64, failure, KERNEL_AT, KERNEL_CALLER, FLOORS, kernelEnvelope, NOW, PCK_CRL_NEXT_UPDATE, read, SNP,
  TDX, tdxEnvelope, wasm,
} from './fixtures.mjs';

const EVAL_TIME_MESSAGE = 'eval_time must be an integer from 0 to 2^53 - 1';
const CANARY_TEXT_OR_HEX = /CANARY|43414e415259/i;

test('TDX evidence with its attached collateral passes inside every window', async () => {
  const result = JSON.parse(await wasm.verify_attached_current(tdxEnvelope(), TDX, NOW));
  assert.equal(result.passed, true);
  assert.ok(result.collateral.every((c) => c.from === 'attached'));
});

test('it passes at the PCK CRL nextUpdate and is collateral_outside_validity a second later', async () => {
  const last = JSON.parse(await wasm.verify_attached_current(tdxEnvelope(), TDX, PCK_CRL_NEXT_UPDATE));
  assert.equal(last.passed, true);
  const call = () => wasm.verify_attached_current(tdxEnvelope(), TDX, PCK_CRL_NEXT_UPDATE + 1);
  const error = await failure(call);
  assert.equal(error.kind, 'collateral_outside_validity');
  assert.match(error.message, /pck-crl/);
});

// attestation-spec@0f0b7b2 test-vectors/snp-reports.json case genoa_kmr_full.
test('the genuine kernel report, with registers 1 to 15 extended, is refused', async () => {
  const call = () =>
    wasm.verify_attached_current_snp_registers(kernelEnvelope(), SNP, FLOORS, KERNEL_CALLER, KERNEL_AT);
  const error = await failure(call);
  assert.equal(error.kind, 'policy_rejected');
  assert.deepEqual(error.failures, ['report_data_match']);
  assert.equal(error.result.measurement_registers, null);
  assert.equal(error.result.ungrounded_registers, undefined);
});

// attestation-spec@0f0b7b2 test-vectors/rtlog.json case rtlog-exact.
test('the rtlog replay matches the public vector', () => {
  const events = [
    ['rootfs', 'sha256:3c47ef972d531d524daa15fa33dd885dd23de6221bbd10a29eb42ecfcf2ef422'],
    ['trust-anchor', 'sha256:6e95d0c05a1e7860960df04e887fc66823dc0e93e08898cacfa05e8ccbc6a48e'],
    ['allowlist', 'sha256:559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd'],
  ].map(([kind, value]) => ({ kind, value }));
  assert.equal(
    wasm.replay_rtlog(JSON.stringify(events)),
    'cfa3dc443601eb0d17219f53fc28f049af03152d2e68fe5b49358e63f2a39a5be21b6c33f44cde51bc5dd53400bd0d5d',
  );
});

test('an eval_time that is not a JS number holding an exact integer is bad_request', async () => {
  for (const evalTime of [-1, 1.5, 2 ** 53, NaN, String(NOW), null, true, [NOW]]) {
    for (const call of [
      () => wasm.verify_attached_current(tdxEnvelope(), TDX, evalTime),
      () => wasm.verify_attached_current_snp_registers(kernelEnvelope(), SNP, FLOORS, KERNEL_CALLER, evalTime),
    ]) {
      const error = await failure(call);
      assert.equal(error.kind, 'bad_request');
      assert.equal(error.message, EVAL_TIME_MESSAGE);
    }
  }
});

/** Calls with CANARY in each input the caller or the evidence controls. */
function canaryCalls() {
  const canary = 'CANARY';
  const tcbInfo = read('collateral/2026-10-14/tcb_info_00a06d080000.json')
    .toString()
    .replace('"issueDate":"', `"issueDate":"${canary}`);
  const unknownField = JSON.parse(tdxEnvelope());
  unknownField.evidence[canary] = 1;
  const kernelAt = (envelope, callerData) =>
    () => wasm.verify_attached_current_snp_registers(envelope, SNP, FLOORS, callerData, KERNEL_AT);
  const binding = { anchor: 'AAAA', extends: [canary] };
  return [
    () => wasm.verify_attached_current(tdxEnvelope(), JSON.stringify({ tdx: { rtmr3_binding: binding } }), NOW),
    () => wasm.verify_attached_current(kernelEnvelope(), JSON.stringify({ snp: { host_data_binding: binding } }), KERNEL_AT),
    () => wasm.verify_attached_current(tdxEnvelope(tcbInfo), TDX, NOW),
    () => wasm.verify_attached_current(JSON.stringify(unknownField), TDX, NOW),
    () => wasm.verify_attached_current(tdxEnvelope(), JSON.stringify({ tdx: { [canary]: 1 } }), NOW),
    () => wasm.verify_attached_current(tdxEnvelope(), JSON.stringify({ [canary]: {} }), NOW),
    () => wasm.verify_attached_current_snp_registers(kernelEnvelope(), SNP, JSON.stringify({ [canary]: {} }), KERNEL_CALLER, KERNEL_AT),
    kernelAt(kernelEnvelope(canary), KERNEL_CALLER),
    kernelAt(kernelEnvelope(), canary),
    kernelAt(kernelEnvelope(), b64(Buffer.alloc(64, canary))),
    () => wasm.replay_rtlog(JSON.stringify([{ kind: `${canary}\0`, value: 'v' }])),
    () => wasm.replay_rtlog(JSON.stringify([{ kind: 'k', value: `${canary}\0` }])),
    () => wasm.replay_rtlog(JSON.stringify([{ [canary]: 1 }])),
  ];
}

test('errors quote no bytes of the evidence, the collateral, the policies or the caller data', async () => {
  for (const call of canaryCalls()) {
    const error = await failure(call);
    assert.doesNotMatch(`${error.message} ${error.kind}`, CANARY_TEXT_OR_HEX);
  }
});
