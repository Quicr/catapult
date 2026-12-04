// Fuzz target: peekCwtHeader reads the protected header with no crypto
// gating, by the same parse CwtVerifier runs before key routing. It must
// reject any input without throwing (an escaping exception is a crash),
// and whatever it accepts, the libcbor reference reads alike.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "catapult/cwt.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/claims_reference.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> in(data, size);
  const auto header = catapult::peekCwtHeader(in);
  if (!header) return 0;
  catapult::CwtHeader reference;
  try {
    reference = catapult::internal::decodeHeaderReference(in);
  } catch (const catapult::CatError&) {
    std::abort();
  }
  if (reference.alg != header->alg || reference.kid != header->kid ||
      reference.typ != header->typ) {
    std::abort();
  }
  return 0;
}
