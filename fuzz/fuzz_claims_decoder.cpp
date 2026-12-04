// Differential fuzzer: the zero-copy claim decoder (Cwt::decodePayload) must
// agree with the libcbor reference decoder (internal::decodePayloadReference)
// on every input: both throw the same exception class, or both succeed with
// byte-identical re-encodings, equal claim-key lists and the same moqt
// "unrecognized" flag. A third decode goes through one ClaimBuffers kept
// across every input, recycling each token, and must agree too: nothing of
// an earlier input may show through.

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <span>
#include <string>
#include <typeinfo>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/internal/claims_reference.hpp"
#include "catapult/moqt_claims.hpp"

using namespace catapult;

namespace {

struct Outcome {
  std::string error;
  std::vector<uint8_t> encoded;
  std::string encode_error;
  std::vector<int64_t> present;
  std::vector<int64_t> unrecognized;
  bool moqt_unrecognized = false;
  bool operator==(const Outcome&) const = default;
};

template <typename Decode>
Outcome run(Decode decode, std::span<const uint8_t> in,
            ClaimBuffers* recycle = nullptr) {
  Outcome o;
  try {
    CatToken t = decode(in);
    o.present = t.presentClaimKeys();
    o.unrecognized = t.unrecognizedClaimKeys();
    if (const auto* m = t.extended.getMoqtClaimsReadOnly()) {
      o.moqt_unrecognized = m->isUnrecognized();
    }
    try {
      o.encoded = Cwt(ALG_HMAC256_256, t).encodePayload();
    } catch (const std::exception& e) {
      o.encode_error = typeid(e).name();
    }
    if (recycle) recycle->recycle(std::move(t));
  } catch (const std::exception& e) {
    o.error = typeid(e).name();
  }
  return o;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> in(data, size);
  const Outcome zero_copy =
      run([](std::span<const uint8_t> b) { return Cwt::decodePayload(b); }, in);
  const Outcome reference = run(
      [](std::span<const uint8_t> b) {
        return internal::decodePayloadReference(b);
      },
      in);
  if (!(zero_copy == reference)) std::abort();
  static ClaimBuffers buffers;
  const Outcome recycled = run(
      [](std::span<const uint8_t> b) { return Cwt::decodePayload(b, buffers); },
      in, &buffers);
  if (!(recycled == zero_copy)) std::abort();
  return 0;
}
