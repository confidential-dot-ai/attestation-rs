// The built package and the fixtures the artifact tests share.

import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const pkg = resolve(process.env.ATTESTATION_WASM_PKG ?? join(here, '..', 'pkg'));
export const wasm = createRequire(import.meta.url)(join(pkg, 'attestation_wasm.js'));
/** The raw build, for hosts without JS: ATTESTATION_WASM_RAW, else beside the package. */
export const rawModule = resolve(process.env.ATTESTATION_WASM_RAW ?? join(pkg, 'attestation_wasm_raw.wasm'));
const data = join(here, '..', '..', 'attestation', 'test_data');
export const read = (file) => readFileSync(join(data, file));
export const b64 = (bytes) => Buffer.from(bytes).toString('base64');
// 2026-10-16T00:00:00Z: the Intel fixture collateral is current.
export const NOW = 1_792_108_800;
// 2026-10-20T00:00:00Z: the Genoa kernel fixture's VCEK and AMD CRL are current.
export const KERNEL_AT = 1_792_454_400;
// 2026-11-13T22:31:40Z: nextUpdate of the PCK CRL, the first TDX piece to expire.
export const PCK_CRL_NEXT_UPDATE = 1_794_609_100;

export function piece(url, file, chain) {
  const dir = 'collateral/2026-10-14/';
  const issuer = chain && { issuer_chain: read(dir + chain).toString() };
  return { url, body: b64(read(dir + file)), ...issuer };
}

export function tdxEnvelope(tcbInfo = read('collateral/2026-10-14/tcb_info_00a06d080000.json')) {
  const pcs = 'https://api.trustedservices.intel.com';
  const collateral = [
    piece('https://certificates.trustedservices.intel.com/IntelSGXRootCA.der', 'root_ca_crl.der'),
    { ...piece(`${pcs}/tdx/certification/v4/tcb?fmspc=00a06d080000`, 'tcb_info_00a06d080000.json', 'tcb_signing_chain.pem'), body: b64(tcbInfo) },
    piece(`${pcs}/tdx/certification/v4/qe/identity`, 'td_qe_identity.json', 'tcb_signing_chain.pem'),
    piece(`${pcs}/sgx/certification/v4/pckcrl?ca=platform`, 'pck_crl_platform.der', 'pck_crl_platform_chain.pem'),
  ];
  const quote = b64(read('tdx_quote_00a06d080000.dat'));
  return JSON.stringify({ platform: 'tdx', evidence: { quote }, collateral });
}

// The Genoa kernel fixture: 4096 events across all 16 registers.
export function kernelEnvelope(eventLog = b64(read('snp/kmr-full-event-log.bin'))) {
  const evidence = {
    attestation_report: b64(read('snp/kmr-full-report.bin')),
    cert_chain: { vcek: b64(read('snp/kmr-vcek.der')) },
    event_log: eventLog,
  };
  const crl = piece('https://kdsintf.amd.com/vcek/v1/Genoa/crl', 'amd_crl_genoa.der');
  return JSON.stringify({ platform: 'snp', evidence, collateral: [crl] });
}

export const TDX = JSON.stringify({ tdx: {} });
export const SNP = JSON.stringify({ snp: {} });
export const FLOORS = JSON.stringify({ genoa: { bootloader: 0, tee: 0, snp: 0, microcode: 0 } });
export const KERNEL_CALLER = b64(read('snp/kmr-full-caller-data.bin'));

/** The error `call` throws or rejects with. */
export async function failure(call) {
  try {
    await call();
  } catch (error) {
    return error;
  }
  throw new Error('the call did not fail');
}
