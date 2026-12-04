/**
 * @file claim_buffers.cpp
 * @brief Decoding through ClaimBuffers gives exactly the tokens a fresh
 *        decode gives, and nothing of a recycled token shows through.
 */

#include <doctest/doctest.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <typeinfo>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/key_resolver.hpp"
#include "catapult/moqt_claims.hpp"
#include "catapult/token.hpp"

using namespace catapult;
using Bytes = std::vector<uint8_t>;

namespace {

struct Outcome {
  std::string error;  // exception class from decoding, empty on success
  Bytes encoded;
  std::vector<int64_t> present;
  std::vector<int64_t> unrecognized;
  bool operator==(const Outcome&) const = default;
};

Outcome describe(const CatToken& t) {
  Outcome o;
  o.present = t.presentClaimKeys();
  o.unrecognized = t.unrecognizedClaimKeys();
  try {
    o.encoded = Cwt(ALG_HMAC256_256, t).encodePayload();
  } catch (const std::exception& e) {
    o.error = std::string("encode: ") + typeid(e).name();
  }
  return o;
}

Outcome fresh(const Bytes& in) {
  try {
    return describe(Cwt::decodePayload(in));
  } catch (const std::exception& e) {
    return {typeid(e).name(), {}, {}, {}};
  }
}

Outcome reused(const Bytes& in, ClaimBuffers& buffers) {
  try {
    CatToken t = Cwt::decodePayload(in, buffers);
    Outcome o = describe(t);
    buffers.recycle(std::move(t));
    return o;
  } catch (const std::exception& e) {
    return {typeid(e).name(), {}, {}, {}};
  }
}

CatToken richToken() {
  CatToken t;
  t.core.iss = "issuer-with-a-name-longer-than-the-small-string-buffer";
  t.informational.sub = "subject-also-longer-than-the-small-string-buffer";
  t.core.aud = std::vector<std::string>{
      "relay-one.example.net", "relay-two.example.net", "relay-3.example"};
  t.core.cti = Bytes(24, 0xc7);
  t.core.exp = 2000000000;
  auto claims = MoqtClaims::create();
  claims.addScope(std::vector<int>{moqt_actions::PUBLISH},
                  MoqtNamespaceMatch::exactly({"live", "sports", "final"}),
                  MoqtBinaryMatch::prefix("video-track"));
  claims.addScope(
      std::vector<int>{moqt_actions::SUBSCRIBE, moqt_actions::FETCH},
      MoqtNamespaceMatch::startingWith({"vod"}));
  t.extended.setMoqtClaims(std::move(claims));
  return t;
}

Bytes payload(const CatToken& t) {
  return Cwt(ALG_HMAC256_256, t).encodePayload();
}

std::vector<Bytes> corpus() {
  std::vector<Bytes> out;
  const auto dir = std::filesystem::path(TEST_DATA_DIR) / ".." / ".." / "fuzz" /
                   "corpus" / "fuzz_claims_decoder";
  if (std::filesystem::exists(dir)) {
    for (const auto& e : std::filesystem::directory_iterator(dir)) {
      std::ifstream f(e.path(), std::ios::binary);
      out.emplace_back(std::istreambuf_iterator<char>(f),
                       std::istreambuf_iterator<char>());
    }
  }
  out.push_back(payload(richToken()));
  CatToken small;
  small.core.iss = "i";
  out.push_back(payload(small));
  out.push_back(payload(CatToken{}));
  return out;
}

}  // namespace

TEST_SUITE("ClaimBuffers") {
  TEST_CASE("Decoding through recycled buffers gives the same tokens") {
    const auto seeds = corpus();
    REQUIRE(seeds.size() >= 20);
    ClaimBuffers buffers;
    std::mt19937 rng(20261207);
    int decoded = 0;
    for (int i = 0; i < 20000; ++i) {
      Bytes in = seeds[rng() % seeds.size()];
      if (rng() % 2 && !in.empty()) {  // half mutated, so some fail midway
        in[rng() % in.size()] ^= static_cast<uint8_t>(1u << (rng() % 8));
      }
      const Outcome a = fresh(in);
      const Outcome b = reused(in, buffers);
      CHECK(a == b);
      if (a.error.empty()) ++decoded;
    }
    CHECK(decoded > 5000);
  }

  TEST_CASE("Nothing of a recycled token reaches the next one") {
    ClaimBuffers buffers;
    buffers.recycle(Cwt::decodePayload(payload(richToken())));
    CatToken sparse;
    sparse.core.iss = "only";
    const CatToken t = Cwt::decodePayload(payload(sparse), buffers);
    CHECK(t.core.iss == "only");
    CHECK_FALSE(t.informational.sub.has_value());
    CHECK_FALSE(t.core.aud.has_value());
    CHECK_FALSE(t.core.cti.has_value());
    CHECK(t.extended.getMoqtClaimsReadOnly() == nullptr);
    CHECK(t.presentClaimKeys() == std::vector<int64_t>{CLAIM_ISS});

    // Shorter values in recycled, longer buffers: no stale tail.
    buffers.recycle(Cwt::decodePayload(payload(richToken())));
    CatToken shorter = richToken();
    shorter.core.aud = std::vector<std::string>{"a"};
    shorter.core.cti = Bytes{1};
    const CatToken u = Cwt::decodePayload(payload(shorter), buffers);
    CHECK(payload(u) == payload(shorter));
  }

  TEST_CASE("A moved ClaimBuffers keeps working") {
    ClaimBuffers buffers;
    buffers.recycle(Cwt::decodePayload(payload(richToken())));
    ClaimBuffers moved = std::move(buffers);
    CHECK(payload(Cwt::decodePayload(payload(richToken()), moved)) ==
          payload(richToken()));
    // The moved-from one starts over, empty.
    buffers = ClaimBuffers();  // NOLINT(bugprone-use-after-move)
    CHECK(payload(Cwt::decodePayload(payload(richToken()), buffers)) ==
          payload(richToken()));
  }

  TEST_CASE("tryValidateCwt with buffers matches tryValidateCwt without") {
    HmacSha256Algorithm hmac(std::vector<uint8_t>(32, 0x44));
    StaticKeyResolver resolver;
    resolver.add(
        "", ALG_HMAC256_256,
        std::make_shared<HmacSha256Algorithm>(std::vector<uint8_t>(32, 0x44)));
    const auto token =
        Cwt(ALG_HMAC256_256, richToken()).createCwt(CwtMode::MACed, hmac);
    ClaimBuffers buffers;
    for (int i = 0; i < 3; ++i) {
      auto with = Cwt::tryValidateCwt(token, resolver, ParseLimits::defaults(),
                                      nullptr, &buffers);
      const auto without = Cwt::tryValidateCwt(token, resolver);
      REQUIRE(with.has_value());
      REQUIRE(without.has_value());
      CHECK(with->encodePayload() == without->encodePayload());
      buffers.recycle(*std::move(with));
    }
  }
}
