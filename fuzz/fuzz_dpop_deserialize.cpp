// Fuzz target: DPoP proof parsing. `DpopProof::parse` strictly decodes
// attacker-controlled COSE_Sign1 proof bytes (protected header with `kccs`
// COSE_Key, CWT claims with `actx` / `ath`) and must reject malformed input
// without corruption. This is the pre-crypto stage; signature verification
// is not exercised here so that failures bisect cleanly to parser bugs.

#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>

#include "catapult/dpop.hpp"
#include "catapult/error.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  try {
    (void)catapult::DpopProof::parse(std::span<const uint8_t>(data, size));
  } catch (const catapult::CatError&) {
    // Expected on malformed proofs.
  } catch (const std::exception&) {
  }
  return 0;
}
