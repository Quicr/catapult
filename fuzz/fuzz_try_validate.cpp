// Differential fuzzer: Cwt::tryValidateCwt (reports rejections) must
// accept exactly what Cwt::validateCwt (throws them) accepts, with an
// algorithm and with a KeyResolver, and must never throw for a rejection
// of a COSE_Sign1 or COSE_Mac0. Seeds named mac_*.bin are MACed with
// kFuzzKey, so mutations of them reach the claims as well.

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <memory>
#include <span>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/key_resolver.hpp"

using namespace catapult;

namespace {

const std::vector<uint8_t> kFuzzKey(32, 0x2b);

struct Keys {
  HmacSha256Algorithm hmac{kFuzzKey};
  StaticKeyResolver resolver;
  Keys() {
    resolver.add("k1", ALG_HMAC256_256,
                 std::make_shared<HmacSha256Algorithm>(kFuzzKey));
    resolver.add("", ALG_HMAC256_256,
                 std::make_shared<HmacSha256Algorithm>(kFuzzKey));
  }
};

template <typename Throwing>
bool throwingAccepts(Throwing&& f) {
  try {
    (void)f();
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static const Keys keys;
  const std::span<const uint8_t> in(data, size);

  const bool a = Cwt::tryValidateCwt(in, keys.hmac).has_value();
  const bool b =
      throwingAccepts([&] { return Cwt::validateCwt(in, keys.hmac); });
  if (a != b) std::abort();

  const bool c = Cwt::tryValidateCwt(in, keys.resolver).has_value();
  const bool d =
      throwingAccepts([&] { return Cwt::validateCwt(in, keys.resolver); });
  if (c != d) std::abort();
  return 0;
}
