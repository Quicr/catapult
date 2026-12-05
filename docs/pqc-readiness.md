# Post-quantum signature readiness

Catapult signs and verifies with HMAC-SHA256, ES256 and PS256 today. This
note records what has to change before it can accept post-quantum
signatures (ML-DSA, FIPS 204; possibly SLH-DSA, FIPS 205), so that work
elsewhere does not hard-wire classical sizes in the meantime.

## Sizes

| Scheme | Public key | Signature | Token, raw* | Token, base64url* |
|---|---|---|---|---|
| ES256 | 65 B | 64 B | ~0.4 KB | ~0.5 KB |
| PS256 (2048-bit) | 270 B | 256 B | ~0.6 KB | ~0.8 KB |
| ML-DSA-44 | 1,312 B | 2,420 B | ~2.8 KB | ~3.7 KB |
| ML-DSA-65 | 1,952 B | 3,309 B | ~3.6 KB | ~4.9 KB |
| ML-DSA-87 | 2,592 B | 4,627 B | ~5.0 KB | ~6.6 KB |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | ~8.2 KB | ~10.9 KB |

\* With a typical C4M claim set of about 300 bytes. The signature
dominates; claims and headers do not grow.

The default limits (`include/catapult/internal/parse_limits.hpp`) are the
CTA-5007-B recommendation: 4,096 bytes encoded, 3,200 bytes decoded.
ML-DSA-44 tokens fit; ML-DSA-65 and larger need a build with
`CATAPULT_PQC_TOKEN_LIMITS` (see [the ceilings](#the-ceilings)).

## Where sizes matter

| Place | Today | PQC impact |
|---|---|---|
| Token size ceilings (`kAbsoluteMaxEncodedTokenBytes`, `kAbsoluteMaxDecodedCborBytes`) | equal to the defaults, so callers can only tighten; 8,192 / 6,144 with `CATAPULT_PQC_TOKEN_LIMITS` | Ready behind the build option; see below. |
| `ParseLimits` on the raw-bytes path | `CwtVerifier(keys, limits)`, `MultiSignedCwtVerifier(..., limits)` and `peekCwtHeader(bytes, limits)` bound the whole token | Ready. Only the envelope takes the caller's cap; claims keep the default bounds, since a larger signature does not make them larger. |
| Signed-input gather (`CryptographicAlgorithm::verifyPartsImpl`, 4 KiB stack buffer) | gathers the COSE `Sig_structure` | None. The signature is not part of the signed input, which stays a few hundred bytes. Above 4 KiB it falls back to one heap buffer. |
| ES256 fixed sizes (64-byte raw signature, 72-byte DER buffer) | local to `Es256Algorithm` | None; each algorithm checks its own sizes. |
| COSE algorithm allow-list (`verifySingleCose` in `src/cwt.cpp`) | HMAC, ES256, PS256; Mac0 vs Sign1 decided by algorithm id | Add the ML-DSA ids (COSE registry: ML-DSA-44 -48, ML-DSA-65 -49, ML-DSA-87 -50; check the registry when implementing). Consider letting the algorithm object declare Mac0 or Sign1 instead of a list. |
| DPoP proof signature cap (`internal::kMaxDpopSignatureBytes`) and `DpopValidatorConfig::max_proof_bytes` = 4,096 | cap 1,024; 5,120 with `CATAPULT_PQC_TOKEN_LIMITS` | Signature cap ready behind the build option. `max_proof_bytes` has no compiled ceiling: a deployment raises it (8,192 fits an ML-DSA-87 proof, whose `kccs` key is 2,592 bytes). The `kccs` key itself still needs the ML-DSA key type (next row). |
| Key types (`KeyMaterial`, `cose_key.cpp`) | EC2, RSA, symmetric | Add the key type the COSE ML-DSA specification defines, with public-key size checks per parameter set. |
| OpenSSL | 3.x; WebAssembly build pins 3.5.9 | ML-DSA and SLH-DSA need OpenSSL 3.5 or later. Make the minimum a build-time check where PQC is enabled. |

## Verification stays streaming

`verifyParts` hands the signed input to the algorithm in pieces, without
joining them. For ML-DSA, check whether the OpenSSL in use accepts the
message in parts (`EVP_PKEY_verify_message_update`); if not, the default
gather applies, and it stays on the stack because the signed input is
small. Either way no token-sized copy is needed. The per-key context pool
(`PkeyVerifyPool` in `src/crypto.cpp`) applies to ML-DSA as it does to
ES256.

## The ceilings

The absolute ceilings are what the fuzz targets and the CTA-5007-B
baseline are anchored to, and callers may only tighten below them. The
options were to raise only the ceilings (keeping the CTA-5007-B
defaults), to raise the defaults with them, or to accept ML-DSA-44 only.

**Decision: raise only the ceilings, as a compile-time opt-in.** The CMake
option `CATAPULT_PQC_TOKEN_LIMITS` (default OFF) sets these:

| Limit | Default (both modes) | Ceiling, OFF | Ceiling, ON |
|---|---|---|---|
| `max_encoded_token_bytes` | 4,096 | 4,096 | 8,192 |
| `max_decoded_cbor_bytes` | 3,200 | 3,200 | 6,144 |
| DPoP signature (`kMaxDpopSignatureBytes`) | n/a (fixed cap) | 1,024 | 5,120 |
| `DpopValidatorConfig::max_proof_bytes` | 4,096 | no ceiling | no ceiling |

- 6,144 decoded bytes holds an ML-DSA-87 token (about 5.0 KB) with about
  1 KB to spare for larger claim sets. 8,192 is the base64url length of
  6,144 bytes, so the encoded and decoded ceilings agree as 4,096 and
  3,072 do today. SLH-DSA (about 8.2 KB raw) does not fit, deliberately.
- 5,120 is ML-DSA-87's 4,627-byte signature rounded up to the next KiB.
- The defaults stay the CTA-5007-B values in both modes. A deployment
  that issues PQC tokens builds with the option and passes larger
  `ParseLimits` to `CwtVerifier`, `MultiSignedCwtVerifier` or
  `peekCwtHeader` (and a larger `max_proof_bytes` for DPoP). Without the
  option nothing changes.
- The definition is PUBLIC on the `catapult` target, so consumers and the
  installed package see the same constants; `catapultConfig.cmake` also
  sets `CATAPULT_PQC_TOKEN_LIMITS`. Code can test
  `catapult::kPqcTokenLimits`.

The tests `A token with an ML-DSA-65-sized signature needs the PQC limits`
and its ML-DSA-87 twin in `tests/parse_limits.cpp`, and `the signature cap
admits PQC-sized signatures only in PQC mode` in
`tests/dpop_parse_diff.cpp`, pin both modes. CI runs the suite once with
the option on, and fuzzes `fuzz_cwt_verify` (which uses the widest limits
the build accepts, with `-max_len=8192`) and `fuzz_dpop_parse_diff` with
it on.

Raising the defaults as well, once PQC tokens are expected everywhere,
departs from the CTA-5007-B recommendation and should follow the C4M
specification's own guidance on token size.

## Cost

A larger signature costs bandwidth on every MOQT request that carries
the token, and some verification time (measure ML-DSA verify against
ES256 on the target hardware before assuming either way). The planned
cache of verified tokens matters more with PQC: a relay that has
verified a token once need not verify it again.
