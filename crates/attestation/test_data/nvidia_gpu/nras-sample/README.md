NRAS detached EATs copied unchanged from NVIDIA's attestation SDK test data
(Apache-2.0), commit `0c1be386a8fbb8f2766a6a556d10df86f5fed9d3`,
`nv-attestation-sdk-cpp/unit-tests/testdata/sample_attestation_data/`:

- `hopperClaimsv3_detached_eat.json`: issued by `https://nras.attestation.nvidia.com`
  under key `nv-eat-kid-prod-20250609211310110-…`, long expired.
- `switch_detached_eat.json`: issued by `https://nras.attestation-stg.nvidia.com`
  under key `nv-eat-kid-stg-20250627231638491-…`, a staging key.

Tests re-sign their claims under a test anchor.
