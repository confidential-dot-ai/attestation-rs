// More refusals of the JS package; the crate README gives the command.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  b64, failure, FLOORS, KERNEL_AT, kernelEnvelope, NOW, overlongQuotes, SNP, TDX, tdxEnvelope, tdxEnvelopeWith, wasm,
} from './fixtures.mjs';

test('caller data that is not 64 bytes, and malformed policies or events, are bad_request', async () => {
  for (const length of [63, 65]) {
    const callerData = b64(Buffer.alloc(length));
    const call = () => wasm.verify_attached_current_snp_registers(kernelEnvelope(), SNP, FLOORS, callerData, KERNEL_AT);
    assert.equal((await failure(call)).kind, 'bad_request');
  }
  const tooHighFloor = JSON.stringify({ tdx: {}, floors: { intel_tcb_info: 2 ** 53 } });
  for (const policies of ['{', tooHighFloor]) {
    const error = await failure(() => wasm.verify_attached_current(tdxEnvelope(), policies, NOW));
    assert.equal(error.kind, 'bad_request');
  }
  for (const events of ['{}', '[{"kind":"a","value":"b","more":1}]', '[["a","b"]]']) {
    assert.equal((await failure(() => wasm.replay_rtlog(events))).kind, 'bad_request');
  }
});

test('a policy_rejected message names no collateral identifier', async () => {
  const raised = JSON.stringify({ tdx: {}, floors: { intel_tcb_info: 21 } });
  const error = await failure(() => wasm.verify_attached_current(tdxEnvelope(), raised, NOW));
  assert.equal(error.kind, 'policy_rejected');
  assert.ok(error.failures.some((f) => f.includes('00a06d080000')));
  assert.ok(!error.message.includes('00a06d080000'), error.message);
});

test('a TDX quote with a length field of 2^32 - 1 is verification_failed', async () => {
  for (const quote of overlongQuotes()) {
    const error = await failure(() => wasm.verify_attached_current(tdxEnvelopeWith(quote), TDX, NOW));
    assert.equal(error.kind, 'verification_failed');
  }
});
