// Differential fuzzer: validateStrict() (allocation-free) must accept and
// reject exactly what loadStrict() (libcbor DOM + checks) does, for every
// option set the token path uses, and CborReader must walk whatever
// validateStrict() accepts to its end.

#include <cstdint>
#include <cstdlib>
#include <span>

#include "catapult/error.hpp"
#include "catapult/internal/cbor_reader.hpp"
#include "catapult/internal/strict_cbor.hpp"

using namespace catapult;
using namespace catapult::internal;

namespace {

bool accepts(bool (*fn)(std::span<const uint8_t>, const StrictCborOptions&),
             std::span<const uint8_t> data, const StrictCborOptions& opts) {
  return fn(data, opts);
}

bool oldAccepts(std::span<const uint8_t> data, const StrictCborOptions& opts) {
  try {
    (void)loadStrict(data, opts);
    return true;
  } catch (const CatError&) {
    return false;
  }
}

bool newAccepts(std::span<const uint8_t> data, const StrictCborOptions& opts) {
  try {
    validateStrict(data, opts);
  } catch (const CatError&) {
    return false;
  }
  CborReader r(data);
  r.skip();
  if (!r.atEnd()) std::abort();  // accepted input must be one whole item
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> in(data, size);
  StrictCborOptions strict;
  StrictCborOptions token = StrictCborOptions::signedTokenInput();
  StrictCborOptions tagged = token;
  tagged.allowed_tags = {16, 17, 18, 52, 54, 61};
  for (const auto* opts : {&strict, &token, &tagged}) {
    if (accepts(oldAccepts, in, *opts) != accepts(newAccepts, in, *opts)) {
      std::abort();
    }
  }
  return 0;
}
