# Catapult fuzz harnesses

This directory ships libFuzzer harnesses for every parser catapult exposes to
untrusted input. Each harness is a single translation unit that defines
`LLVMFuzzerTestOneInput` and calls exactly one entry point, so a crash bisects
directly to the parser under test rather than to a composition of them.

## What is fuzzed

| Harness | Target | Notes |
|---|---|---|
| `fuzz_strict_cbor` | `internal::loadStrict` | The libcbor reference loader the differential harnesses compare against (test-only, not in the library) — must not crash on any byte string. |
| `fuzz_cbor_reader` | `internal::validateStrict` vs `internal::loadStrict` | Differential: the allocation-free validator must accept and reject exactly what the libcbor-based loader does, under each option set the token path uses, and `CborReader` must walk any accepted input to its end. |
| `fuzz_claims_decoder` | `decodeClaims` vs `internal::decodePayloadReference`; `encodeClaims` vs `internal::encodeClaimsReference` | Differential: the zero-copy claim decoder must agree with the libcbor reference decoder on every payload — same exception class, or byte-identical re-encoding, claim-key lists and moqt flags — and every decoded token must encode to the same bytes as through the libcbor reference encoder. |
| `fuzz_cwt_decode_payload` | `decodeClaims` | Payload-only decode; exercises the CBOR-to-CatToken conversion without triggering crypto. |
| `fuzz_cwt_header` | `peekCwtHeader` vs `internal::decodeHeaderReference` | Header extraction by the parse key routing depends on: never throws, and whatever it accepts the reference reads alike. |
| `fuzz_cwt_verify` | `CwtVerifier::verify`, `MultiSignedCwtVerifier::verify` | Every rejection reported without throwing; a one-key and a routed verifier agree, and recycled `ClaimBuffers` give the same claims. |
| `fuzz_base64url` | `base64UrlDecode` | Input surface for every base64url-encoded token. |
| `fuzz_dpop_deserialize` | `DpopProof::parse` | Strict COSE_Sign1 DPoP proof parser (`kccs` COSE_Key, `actx`, `ath`) accepting attacker-controlled proofs. |
| `fuzz_dpop_parse_diff` | `DpopProof::parse`, `CosePublicKey::decode`, `internal::decodeCoseKey` vs `internal::parseDpopProofReference`, `internal::decodeCoseKeyReference` | Differential: the zero-copy proof and COSE_Key decoders must agree with the libcbor reference decoders. The first input byte routes the rest to the whole proof, the protected header, the payload or a COSE_Key. |

Every harness catches `catapult::CatError` (and any expected `std::exception`)
and returns `0`, except `fuzz_cwt_header` and `fuzz_cwt_verify`, whose
targets report rejections and must not throw at all. Uncaught exceptions, timeouts, and sanitizer traps are all
treated as failures by the driver — a harness is intentionally silent on
"parser rejected the input" outcomes because that is the desired behaviour.

## Build

Fuzzing is off by default. Enable with:

```sh
cmake -S . -B build-fuzz \
  -DCATAPULT_ENABLE_FUZZERS=ON \
  -DCATAPULT_ENABLE_SANITIZERS=ON \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=Debug
cmake --build build-fuzz --target catapult_fuzz_all
```

`CATAPULT_ENABLE_FUZZERS` is gated on Clang because libFuzzer's
`-fsanitize=fuzzer` is Clang-only.

> **Apple Clang note.** Xcode ships Clang without the libFuzzer runtime
> archive (`libclang_rt.fuzzer_osx.a`); compilation succeeds but the link
> step fails with "library not found". Use an LLVM Clang toolchain from
> Homebrew (`brew install llvm && export
> CC=$(brew --prefix llvm)/bin/clang CXX=$(brew --prefix llvm)/bin/clang++`)
> or run the harnesses on Linux, which is what CI does.

## Run

```sh
# 30-second smoke, one harness:
./build-fuzz/fuzz/fuzz_strict_cbor -max_total_time=30 fuzz/corpus/strict_cbor

# All harnesses, CI-style short soak:
for h in fuzz_strict_cbor fuzz_cwt_decode_payload fuzz_cwt_header \
         fuzz_base64url fuzz_dpop_deserialize; do
  ./build-fuzz/fuzz/$h -max_total_time=60 fuzz/corpus/$h || exit 1
done
```

With `-DCATAPULT_PQC_TOKEN_LIMITS=ON`, `fuzz_cwt_verify` verifies under the
raised 6,144-byte ceiling; pass `-max_len=8192` so libFuzzer generates inputs
past its 4,096-byte default.

## Corpus

Seed corpora live under `fuzz/corpus/<harness>`. The CI job runs each harness
for a bounded time so the seeded corpus is loaded on every run; crashes are
reported as artefacts. Long-running (48-hour) soaks are the responsibility of
the embedder's dedicated fuzzing infrastructure — this tree only guarantees
that a checked-in corpus never crashes and that the harnesses build clean
under ASan/UBSan.

## Adding new inputs

Drop the raw bytes into `corpus/<harness>/<descriptive-name>.bin`. libFuzzer
loads every file in the seed directory on startup. Prefer inputs that come
from real captures over synthetic ones.
