/**
 * @file try_validate.cpp
 * @brief Cwt::tryValidateCwt accepts exactly what validateCwt accepts, and
 *        reports each rejection as the kind matching the exception
 *        validateCwt throws.
 */

#include <doctest/doctest.h>

#include <functional>
#include <memory>
#include <random>
#include <string>
#include <typeinfo>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/key_resolver.hpp"
#include "catapult/verified_token_cache.hpp"

using namespace catapult;
using catapult::internal::CborWriter;
using Rejection = Cwt::Rejection;

namespace {

const std::vector<uint8_t> kMacKey(32, 0x2b);

// COSE_Mac0 with caller-built header buckets around a one-claim payload.
std::vector<uint8_t> mac0(const std::function<void(CborWriter&)>& prot,
                          const std::function<void(CborWriter&)>& unprot) {
  CborWriter p, payload;
  prot(p);
  payload.map(1);
  payload.integer(CLAIM_ISS);
  payload.text("issuer");
  CborWriter mac_input;
  mac_input.array(4);
  mac_input.text("MAC0");
  mac_input.bytes(p.data());
  mac_input.bytes({});
  mac_input.bytes(payload.data());
  HmacSha256Algorithm hmac(kMacKey);
  const auto tag = hmac.sign(mac_input.data());
  CborWriter out;
  out.tag(17);
  out.array(4);
  out.bytes(p.data());
  unprot(out);
  out.bytes(payload.data());
  out.bytes(tag);
  return out.take();
}

std::vector<uint8_t> macWithKid(const std::string& kid) {
  return mac0(
      [&](CborWriter& w) {
        w.map(2);
        w.integer(1);
        w.integer(ALG_HMAC256_256);
        w.integer(4);
        w.bytes({reinterpret_cast<const uint8_t*>(kid.data()), kid.size()});
      },
      [](CborWriter& w) {
        w.map(1);
        w.text("note");  // unprotected, so mutations here keep the MAC
        w.text("x");
      });
}

// The kinds tryValidateCwt may report for what validateCwt threw.
bool kindMatches(const std::exception& e, Rejection kind) {
  if (dynamic_cast<const SignatureVerificationError*>(&e)) {
    return kind == Rejection::BadSignature;
  }
  if (dynamic_cast<const CryptoError*>(&e)) {
    return kind == Rejection::MissingAlgorithm ||
           kind == Rejection::AlgorithmMismatch ||
           kind == Rejection::UnsupportedAlgorithm;
  }
  if (dynamic_cast<const InvalidCborError*>(&e)) {
    return kind == Rejection::MalformedCbor || kind == Rejection::BadClaims;
  }
  if (dynamic_cast<const InvalidTokenFormatError*>(&e)) {
    return kind == Rejection::BadStructure || kind == Rejection::BadClaims;
  }
  if (dynamic_cast<const InvalidClaimValueError*>(&e)) {
    return kind == Rejection::BadHeader || kind == Rejection::BadClaims;
  }
  return kind == Rejection::BadClaims;
}

std::vector<std::vector<uint8_t>> mutations(const std::vector<uint8_t>& seed,
                                            int count, uint32_t rngSeed) {
  std::mt19937 rng(rngSeed);
  std::vector<std::vector<uint8_t>> out{seed};
  for (int i = 0; i < count; ++i) {
    auto m = seed;
    const int edits = 1 + static_cast<int>(rng() % 3);
    for (int e = 0; e < edits && !m.empty(); ++e) {
      const size_t at = rng() % m.size();
      switch (rng() % 4) {
        case 0:
          m[at] = static_cast<uint8_t>(rng());
          break;
        case 1:
          m[at] ^= static_cast<uint8_t>(1u << (rng() % 8));
          break;
        case 2:
          m.insert(m.begin() + static_cast<long>(at),
                   static_cast<uint8_t>(rng()));
          break;
        default:
          m.erase(m.begin() + static_cast<long>(at));
          break;
      }
    }
    out.push_back(std::move(m));
  }
  return out;
}

}  // namespace

TEST_SUITE("tryValidateCwt") {
  TEST_CASE("Agrees with validateCwt, with an algorithm") {
    HmacSha256Algorithm hmac(kMacKey);
    auto [priv, pub] = Es256Algorithm::generateSecureKeyPair();
    Es256Algorithm es256(priv, pub);
    const auto esToken = Cwt(ALG_ES256, CatToken().withIssuer("issuer"))
                             .createCwt(CwtMode::Signed, es256);

    struct Seed {
      std::vector<uint8_t> bytes;
      const CryptographicAlgorithm* alg;
    };
    const std::vector<Seed> seeds = {{macWithKid("k1"), &hmac},
                                     {esToken, &es256}};
    int accepted = 0;
    for (size_t s = 0; s < seeds.size(); ++s) {
      for (const auto& m :
           mutations(seeds[s].bytes, 10000, 7 + static_cast<uint32_t>(s))) {
        Rejection why = Rejection::None;
        const auto tried = Cwt::tryValidateCwt(m, *seeds[s].alg,
                                               ParseLimits::defaults(), &why);
        try {
          const Cwt thrown = Cwt::validateCwt(m, *seeds[s].alg);
          REQUIRE(tried.has_value());
          CHECK(tried->encodePayload() == thrown.encodePayload());
          ++accepted;
        } catch (const std::exception& e) {
          CAPTURE(typeid(e).name());
          CAPTURE(static_cast<int>(why));
          CHECK_FALSE(tried.has_value());
          CHECK(kindMatches(e, why));
        }
      }
    }
    CHECK(accepted >= 2);  // the seeds, at least
  }

  TEST_CASE("Agrees with validateCwt, with a resolver") {
    StaticKeyResolver resolver;
    resolver.add("k1", ALG_HMAC256_256,
                 std::make_shared<HmacSha256Algorithm>(kMacKey), {"issuer"});
    int accepted = 0;
    for (const auto& m : mutations(macWithKid("k1"), 10000, 99)) {
      Rejection why = Rejection::None;
      const auto tried =
          Cwt::tryValidateCwt(m, resolver, ParseLimits::defaults(), &why);
      bool threw = false;
      try {
        (void)Cwt::validateCwt(m, resolver);
      } catch (const std::exception&) {
        threw = true;
      }
      CAPTURE(static_cast<int>(why));
      CHECK(tried.has_value() == !threw);
      if (tried) ++accepted;
    }
    CHECK(accepted >= 1);
  }

  TEST_CASE("Reports each kind of rejection") {
    HmacSha256Algorithm hmac(kMacKey);
    StaticKeyResolver resolver;
    resolver.add("k1", ALG_HMAC256_256,
                 std::make_shared<HmacSha256Algorithm>(kMacKey), {"issuer"});
    StaticKeyResolver otherIssuer;
    otherIssuer.add("k1", ALG_HMAC256_256,
                    std::make_shared<HmacSha256Algorithm>(kMacKey),
                    {"someone-else"});
    // `w` by reference: the call that sets it is another argument, and
    // argument order is unspecified, so it must be read in here.
    auto why = [](const std::optional<Cwt>& r, const Rejection& w) {
      CHECK_FALSE(r.has_value());
      return w;
    };
    Rejection w = Rejection::None;
    const auto good = macWithKid("k1");

    const std::vector<uint8_t> garbage = {0xff, 0x00};
    CHECK(why(Cwt::tryValidateCwt(garbage, hmac, {}, &w), w) ==
          Rejection::MalformedCbor);

    auto badMac = good;
    badMac.back() ^= 1;
    CHECK(why(Cwt::tryValidateCwt(badMac, hmac, {}, &w), w) ==
          Rejection::BadSignature);
    CHECK(why(Cwt::tryValidateCwt(badMac, resolver, {}, &w), w) ==
          Rejection::BadSignature);

    CHECK(why(Cwt::tryValidateCwt(macWithKid("nope"), resolver, {}, &w), w) ==
          Rejection::UnknownKey);
    CHECK(why(Cwt::tryValidateCwt(good, otherIssuer, {}, &w), w) ==
          Rejection::IssuerNotAllowed);

    Es256Algorithm es256;
    CHECK(why(Cwt::tryValidateCwt(good, es256, {}, &w), w) ==
          Rejection::AlgorithmMismatch);

    const auto crit = mac0(
        [](CborWriter& p) {
          p.map(2);
          p.integer(1);
          p.integer(ALG_HMAC256_256);
          p.integer(2);
          p.array(0);
        },
        [](CborWriter& u) { u.map(0); });
    CHECK(why(Cwt::tryValidateCwt(crit, hmac, {}, &w), w) ==
          Rejection::BadHeader);

    CHECK(Cwt::tryValidateCwt(good, hmac).has_value());
    CHECK(Cwt::tryValidateCwt(good, resolver).has_value());
  }

  TEST_CASE("An integer header label outside the COSE range is rejected") {
    // {-70000: "note"} in the unprotected bucket: the label must not be
    // skipped with "note" then read as the next label.
    const auto t = mac0(
        [](CborWriter& p) {
          p.map(1);
          p.integer(1);
          p.integer(ALG_HMAC256_256);
        },
        [](CborWriter& u) {
          u.map(1);
          u.integer(-70000);
          u.text("note");
        });
    HmacSha256Algorithm hmac(kMacKey);
    CHECK_THROWS_AS(Cwt::validateCwt(t, hmac), InvalidTokenFormatError);
    Rejection w = Rejection::None;
    CHECK_FALSE(Cwt::tryValidateCwt(t, hmac, {}, &w).has_value());
    CHECK(w == Rejection::BadStructure);
  }

  TEST_CASE("A resolver without find() falls back to resolve()") {
    struct OnlyResolve final : KeyResolver {
      HmacSha256Algorithm key{kMacKey};
      const CryptographicAlgorithm& resolve(std::string_view kid,
                                            int64_t) const override {
        if (kid != "k1") throw MissingKeyError("unknown");
        return key;
      }
    } resolver;
    CHECK(Cwt::tryValidateCwt(macWithKid("k1"), resolver).has_value());
    Rejection w = Rejection::None;
    CHECK_FALSE(
        Cwt::tryValidateCwt(macWithKid("k2"), resolver, {}, &w).has_value());
    CHECK(w == Rejection::UnknownKey);
  }

  TEST_CASE("VerifiedTokenCache::tryValidate caches only successes") {
    auto resolver = std::make_shared<StaticKeyResolver>();
    resolver->add("k1", ALG_HMAC256_256,
                  std::make_shared<HmacSha256Algorithm>(kMacKey));
    VerifiedTokenCache cache(resolver);
    auto bad = macWithKid("k1");
    bad.back() ^= 1;
    Rejection w = Rejection::None;
    CHECK(cache.tryValidate(bad, std::chrono::system_clock::now(), &w) ==
          nullptr);
    CHECK(w == Rejection::BadSignature);
    CHECK(cache.size() == 0);

    const auto good = macWithKid("k1");
    const auto first = cache.tryValidate(good);
    REQUIRE(first != nullptr);
    CHECK(cache.tryValidate(good) == first);
    CHECK(cache.validate(good) == first);
    CHECK(cache.stats().hits == 2);
  }
}
