// Fuzz target: CwtVerifier and MultiSignedCwtVerifier on attacker bytes.
// verify() must report every rejection without throwing (an escaping
// exception is a crash). A verifier
// holding one key and one routing by (kid, alg) to that key must agree on
// every token the resolver can route, a verifier that tries keys for
// kid-less tokens must accept nothing the one-key verifier rejects, and a
// verify through recycled
// ClaimBuffers must give the same claims. Seeds named mac_*.bin are MACed
// with kFuzzKey, so mutations of them reach the claims as well.
//
// The verifiers take the widest ParseLimits the build accepts. That is the
// defaults, unless the build has CATAPULT_PQC_TOKEN_LIMITS, whose larger
// ceilings are then what gets fuzzed (run with -max_len=8192).

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/key_resolver.hpp"
#include "catapult/parse_limits.hpp"

using namespace catapult;

namespace {

const std::vector<uint8_t> kFuzzKey(32, 0x2b);

ParseLimits widestLimits() {
  ParseLimits l = ParseLimits::defaults();
  l.max_encoded_token_bytes = kAbsoluteMaxEncodedTokenBytes;
  l.max_decoded_cbor_bytes = kAbsoluteMaxDecodedCborBytes;
  return l;
}

struct Verifiers {
  CwtVerifier oneKey{std::make_shared<HmacSha256Algorithm>(kFuzzKey),
                     widestLimits()};
  CwtVerifier byKid{
      [] {
        auto keys = std::make_shared<StaticKeyResolver>();
        keys->add("k1", ALG_HMAC256_256,
                  std::make_shared<HmacSha256Algorithm>(kFuzzKey));
        keys->add("", ALG_HMAC256_256,
                  std::make_shared<HmacSha256Algorithm>(kFuzzKey));
        return keys;
      }(),
      widestLimits()};
  // No kid-less entry: kid-less tokens are tried against "other", then
  // "k1"; typ, when present, must be "CAT".
  CwtVerifier trial{[] {
                      auto keys = std::make_shared<StaticKeyResolver>();
                      keys->add("other", ALG_HMAC256_256,
                                std::make_shared<HmacSha256Algorithm>(
                                    std::vector<uint8_t>(32, 0x11)));
                      keys->add(
                          "k1", ALG_HMAC256_256,
                          std::make_shared<HmacSha256Algorithm>(kFuzzKey));
                      return keys;
                    }(),
                    CwtVerifyOptions{.limits = widestLimits(),
                                     .expected_typ = "CAT",
                                     .try_keys_without_kid = true}};
  MultiSignedCwtVerifier multi{{std::make_shared<HmacSha256Algorithm>(kFuzzKey),
                                std::make_shared<Es256Algorithm>()},
                               MultiSignaturePolicy::RequireAny,
                               widestLimits()};
  ClaimBuffers buffers;
};

// Some decodable claims do not re-encode; both sides must agree on that.
std::optional<std::vector<uint8_t>> encoded(const CatToken& claims) {
  try {
    return encodeClaims(claims);
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static Verifiers v;
  const std::span<const uint8_t> in(data, size);

  (void)v.multi.verify(in);

  const auto one = v.oneKey.verify(in);
  const auto routed = v.byKid.verify(in);
  if (routed && !one) std::abort();
  if (one && (!one->kid || *one->kid == "k1") && !routed) std::abort();

  // Only kFuzzKey can verify a token, so the trial verifier never accepts
  // one the single-key verifier rejects.
  if (v.trial.verify(in) && !one) std::abort();

  auto recycled = v.byKid.verify(in, v.buffers);
  if (recycled.isSuccess() != routed.isSuccess()) std::abort();
  if (recycled) {
    if (encoded(recycled->claims) != encoded(routed->claims)) std::abort();
    v.buffers.recycle(std::move(recycled).value());
  }
  return 0;
}
