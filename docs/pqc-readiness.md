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

The current limits (`include/catapult/internal/parse_limits.hpp`) are the
CTA-5007-B recommendation: 4,096 bytes encoded, 3,200 bytes decoded.
ML-DSA-44 tokens fit; ML-DSA-65 and larger do not.

## Where sizes matter

| Place | Today | PQC impact |
|---|---|---|
| Token size ceilings (`kAbsoluteMaxEncodedTokenBytes`, `kAbsoluteMaxDecodedCborBytes`) | equal to the defaults, so callers can only tighten | **Blocks ML-DSA-65/87.** Needs a decision; see below. |
| `ParseLimits` on the raw-bytes path | `CwtVerifier(keys, limits)`, `MultiSignedCwtVerifier(..., limits)` and `peekCwtHeader(bytes, limits)` bound the whole token | Ready. Only the envelope takes the caller's cap; claims keep the default bounds, since a larger signature does not make them larger. |
| Signed-input gather (`CryptographicAlgorithm::verifyPartsImpl`, 4 KiB stack buffer) | gathers the COSE `Sig_structure` | None. The signature is not part of the signed input, which stays a few hundred bytes. Above 4 KiB it falls back to one heap buffer. |
| ES256 fixed sizes (64-byte raw signature, 72-byte DER buffer) | local to `Es256Algorithm` | None; each algorithm checks its own sizes. |
| COSE algorithm allow-list (`verifySingleCose` in `src/cwt.cpp`) | HMAC, ES256, PS256; Mac0 vs Sign1 decided by algorithm id | Add the ML-DSA ids (COSE registry: ML-DSA-44 -48, ML-DSA-65 -49, ML-DSA-87 -50; check the registry when implementing). Consider letting the algorithm object declare Mac0 or Sign1 instead of a list. |
| DPoP proof signature cap (`kMaxSignatureBytes` = 1,024, `src/dpop.cpp`) and `DpopValidatorConfig::max_proof_bytes` = 4,096 | sized for ES256 | **Blocks PQC DPoP proofs.** Both need raising for ML-DSA proofs. |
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

## Decision needed: the ceilings

The absolute ceilings are what the fuzz targets and the CTA-5007-B
baseline are anchored to, and the code states that callers may only
tighten them. Accepting ML-DSA-65 or ML-DSA-87 needs one of:

1. **Raise only the ceilings** (for example 6,144 decoded and 8,192
   encoded bytes, enough for ML-DSA-87) and keep the defaults at the
   CTA-5007-B values. A deployment that issues PQC tokens opts in through
   `ParseLimits`; everyone else is unchanged. The fuzzers' `-max_len`
   and corpora must then cover the new ceiling.
2. **Raise the defaults with the ceilings** once PQC tokens are expected
   everywhere. This departs from the CTA-5007-B recommendation, so it
   should follow the C4M specification's own guidance on token size.
3. **ML-DSA-44 only**, which fits today's limits.

The test `A token with an ML-DSA-65-sized signature exceeds the ceiling`
in `tests/parse_limits.cpp` pins the current behaviour and is meant to
change when this is decided.

## Cost

A larger signature costs bandwidth on every MOQT request that carries
the token, and some verification time (measure ML-DSA verify against
ES256 on the target hardware before assuming either way). The planned
cache of verified tokens matters more with PQC: a relay that has
verified a token once need not verify it again.
