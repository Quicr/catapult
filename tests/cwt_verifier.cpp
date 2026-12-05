/**
 * @file cwt_verifier.cpp
 * @brief CwtVerifier, MultiSignedCwtVerifier, issueCwt and peekCwtHeader:
 *        every rejection is reported as its kind, never thrown.
 */

#include <doctest/doctest.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "catapult/base64.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/key_resolver.hpp"

using namespace catapult;
using catapult::internal::CborWriter;
using Bytes = std::vector<uint8_t>;
using R = CwtRejection;

namespace {

const Bytes kMacKey(32, 0x2b);

// COSE_Mac0 with caller-built header buckets around a one-claim payload.
Bytes mac0(const std::function<void(CborWriter&)>& prot,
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

Bytes macWithKid(const std::string& kid) {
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

CatToken claims(const std::string& iss = "issuer") {
  return CatToken().withIssuer(iss);
}

std::shared_ptr<StaticKeyResolver> keysFor(
    const std::string& kid, std::shared_ptr<const CryptographicAlgorithm> key,
    std::vector<std::string> issuers = {}) {
  auto keys = std::make_shared<StaticKeyResolver>();
  const int64_t alg = key->algorithmId();
  keys->add(kid, alg, std::move(key), std::move(issuers));
  return keys;
}

std::vector<Bytes> mutations(const Bytes& seed, int count, uint32_t rngSeed) {
  std::mt19937 rng(rngSeed);
  std::vector<Bytes> out{seed};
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

TEST_SUITE("CwtVerifier") {
  TEST_CASE("Issues each message type from the key and verifies it") {
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    auto es256 = std::make_shared<Es256Algorithm>();
    auto ps256 = std::make_shared<Ps256Algorithm>();
    auto aes = std::make_shared<AesGcmAlgorithm>(Bytes(16, 7), ALG_A128GCM);
    auto chacha = std::make_shared<ChaCha20Poly1305Algorithm>(Bytes(32, 9));
    struct Case {
      std::shared_ptr<const CryptographicAlgorithm> key;
      uint8_t tag;  // COSE message tag, as the token's first byte
    };
    for (const auto& c : std::vector<Case>{{hmac, 0xd1},
                                           {es256, 0xd2},
                                           {ps256, 0xd2},
                                           {aes, 0xd0},
                                           {chacha, 0xd0}}) {
      CAPTURE(c.key->algorithmId());
      const auto token = issueCwt(claims(), *c.key, {.kid = "k1"});
      CHECK(token.front() == c.tag);
      const auto cwt = CwtVerifier(keysFor("k1", c.key)).verify(token);
      REQUIRE(cwt);
      CHECK(cwt->claims.core.iss == "issuer");
      CHECK(cwt->alg == c.key->algorithmId());
      CHECK(cwt->kid == "k1");
      // One key, any kid.
      CHECK(CwtVerifier(c.key).verify(token));
      CHECK(CwtVerifier(c.key)
                .verifyBase64(issueCwtBase64(claims(), *c.key))
                ->claims.core.iss == "issuer");
    }
  }

  TEST_CASE("Reports each kind of rejection") {
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    const CwtVerifier byKid(keysFor("k1", hmac, {"issuer"}));
    const CwtVerifier oneKey(hmac);
    const auto good = macWithKid("k1");
    REQUIRE(byKid.verify(good));
    REQUIRE(oneKey.verify(good));

    CHECK(oneKey.verify(Bytes{0xff, 0x00}).error() == R::MalformedCbor);
    CHECK(oneKey.verify(Bytes{0x80}).error() == R::BadStructure);

    auto badMac = good;
    badMac.back() ^= 1;
    CHECK(oneKey.verify(badMac).error() == R::BadSignature);
    CHECK(byKid.verify(badMac).error() == R::BadSignature);

    CHECK(byKid.verify(macWithKid("nope")).error() == R::UnknownKey);
    CHECK(CwtVerifier(keysFor("k1", hmac, {"someone-else"}))
              .verify(good)
              .error() == R::IssuerNotAllowed);
    CHECK(
        CwtVerifier(std::make_shared<Es256Algorithm>()).verify(good).error() ==
        R::AlgorithmMismatch);

    const auto crit = mac0(
        [](CborWriter& p) {
          p.map(2);
          p.integer(1);
          p.integer(ALG_HMAC256_256);
          p.integer(2);
          p.array(0);
        },
        [](CborWriter& u) { u.map(0); });
    CHECK(oneKey.verify(crit).error() == R::BadHeader);

    const auto noAlg =
        mac0([](CborWriter& p) { p.map(0); }, [](CborWriter& u) { u.map(0); });
    CHECK(oneKey.verify(noAlg).error() == R::MissingAlgorithm);

    // {-70000: "note"} in the unprotected bucket: the label must not be
    // skipped with "note" then read as the next label.
    const auto farLabel = mac0(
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
    CHECK(oneKey.verify(farLabel).error() == R::BadStructure);

    CHECK(oneKey.verifyBase64("not base64!").error() == R::MalformedBase64);
  }

  TEST_CASE("COSE_Encrypt0 rejections") {
    auto aes = std::make_shared<AesGcmAlgorithm>(Bytes(16, 7), ALG_A128GCM);
    const CwtVerifier verifier(aes);
    const auto token = issueCwt(claims(), *aes);
    REQUIRE(verifier.verify(token));

    auto tampered = token;
    tampered.back() ^= 1;
    CHECK(verifier.verify(tampered).error() == R::BadSignature);

    const auto otherKey =
        std::make_shared<AesGcmAlgorithm>(Bytes(16, 8), ALG_A128GCM);
    CHECK(CwtVerifier(otherKey).verify(token).error() == R::BadSignature);

    const auto otherAlg =
        std::make_shared<AesGcmAlgorithm>(Bytes(32, 7), ALG_A256GCM);
    CHECK(CwtVerifier(otherAlg).verify(token).error() == R::AlgorithmMismatch);

    // Tagged as a COSE_Mac0: the tag names another message type.
    auto mislabelled = token;
    REQUIRE(mislabelled.front() == 0xd0);
    mislabelled.front() = 0xd1;
    CHECK(verifier.verify(mislabelled).error() == R::BadStructure);
  }

  TEST_CASE("Tightened limits reject a larger token as TooLarge") {
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    const auto token = issueCwt(claims(std::string(200, 'i')), *hmac);
    auto limits = ParseLimits::defaults();
    limits.max_decoded_cbor_bytes = 128;
    limits.max_encoded_token_bytes = 160;
    const CwtVerifier tight(hmac, limits);
    CHECK(tight.verify(token).error() == R::TooLarge);
    CHECK(tight.verifyBase64(base64UrlEncode(token)).error() == R::TooLarge);
    CHECK(CwtVerifier(hmac).verify(token));
  }

  TEST_CASE("Limits above the ceilings are a configuration error") {
    auto limits = ParseLimits::defaults();
    limits.max_decoded_cbor_bytes = kAbsoluteMaxDecodedCborBytes + 1;
    CHECK_THROWS_AS(
        CwtVerifier(std::make_shared<HmacSha256Algorithm>(kMacKey), limits),
        InvalidParseLimitsError);
    CHECK_THROWS_AS(CwtVerifier(std::shared_ptr<const KeyResolver>{}),
                    std::invalid_argument);
  }

  TEST_CASE("value() throws CwtRejectedError carrying the reason") {
    const CwtVerifier verifier(std::make_shared<HmacSha256Algorithm>(kMacKey));
    auto bad = macWithKid("k1");
    bad.back() ^= 1;
    try {
      (void)verifier.verify(bad).value();
      FAIL("value() did not throw");
    } catch (const CwtRejectedError& e) {
      CHECK(e.reason() == R::BadSignature);
      CHECK(e.errorCode() == CatErrorCode::SIGNATURE_VERIFICATION_FAILED);
    }
    CHECK(rejectionToString(R::BadSignature) == "bad_signature");
  }

  TEST_CASE("A resolver without find() falls back to resolve()") {
    struct OnlyResolve final : KeyResolver {
      HmacSha256Algorithm key{kMacKey};
      const CryptographicAlgorithm& resolve(std::string_view kid,
                                            int64_t) const override {
        if (kid != "k1") throw MissingKeyError("unknown");
        return key;
      }
    };
    const CwtVerifier verifier(std::make_shared<OnlyResolve>());
    CHECK(verifier.verify(macWithKid("k1")));
    CHECK(verifier.verify(macWithKid("k2")).error() == R::UnknownKey);
  }

  TEST_CASE("Recycled buffers give the same tokens, kid included") {
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    const CwtVerifier verifier(
        keysFor("a-key-id-longer-than-sso-buffers", hmac));
    const auto token =
        issueCwt(claims(), *hmac, {.kid = "a-key-id-longer-than-sso-buffers"});
    ClaimBuffers buffers;
    for (int i = 0; i < 3; ++i) {
      auto with = verifier.verify(token, buffers);
      const auto without = verifier.verify(token);
      REQUIRE(with);
      REQUIRE(without);
      CHECK(encodeClaims(with->claims) == encodeClaims(without->claims));
      CHECK(with->kid == without->kid);
      buffers.recycle(std::move(with).value());
    }
  }

  TEST_CASE("Mutated tokens verify or are rejected, never throw") {
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    auto es256 = std::make_shared<Es256Algorithm>();
    auto aes = std::make_shared<AesGcmAlgorithm>(Bytes(16, 7), ALG_A128GCM);
    struct Seed {
      Bytes bytes;
      std::shared_ptr<const CryptographicAlgorithm> key;
    };
    const std::vector<Seed> seeds = {{macWithKid("k1"), hmac},
                                     {issueCwt(claims(), *es256), es256},
                                     {issueCwt(claims(), *aes), aes}};
    for (size_t s = 0; s < seeds.size(); ++s) {
      const CwtVerifier verifier(seeds[s].key);
      int accepted = 0;
      for (const auto& m :
           mutations(seeds[s].bytes, 5000, 7 + static_cast<uint32_t>(s))) {
        const auto cwt = verifier.verify(m);
        if (cwt) {
          CHECK(cwt->claims.core.iss == "issuer");
          ++accepted;
        }
      }
      CHECK(accepted >= 1);
    }
  }
}

TEST_SUITE("peekCwtHeader") {
  TEST_CASE("Reads alg, kid and typ without verifying") {
    HmacSha256Algorithm hmac(kMacKey);
    const auto token = issueCwt(claims(), hmac, {.kid = "k9"});
    const auto h = peekCwtHeader(token);
    REQUIRE(h);
    CHECK(h->alg == ALG_HMAC256_256);
    CHECK(h->kid == "k9");
    CHECK(h->typ == "CAT");

    const auto bare = issueCwt(claims(), hmac, {.typ = std::nullopt});
    const auto b = peekCwtHeader(bare);
    REQUIRE(b);
    CHECK_FALSE(b->kid.has_value());
    CHECK_FALSE(b->typ.has_value());

    CHECK(peekCwtHeader(Bytes{0xff}).error() == R::MalformedCbor);
  }
}

TEST_SUITE("MultiSignedCwtVerifier") {
  TEST_CASE("Verifies a COSE_Sign under each policy") {
    auto es256 = std::make_shared<Es256Algorithm>();
    auto ps256 = std::make_shared<Ps256Algorithm>();
    const auto both = issueMultiSignedCwt(claims(), {*es256, *ps256});
    const auto one = issueMultiSignedCwt(claims(), {*es256});

    const MultiSignedCwtVerifier all({es256, ps256});
    const auto cwt = all.verify(both);
    REQUIRE(cwt);
    CHECK(cwt->claims.core.iss == "issuer");
    CHECK(cwt->signers == std::vector<int64_t>{ALG_ES256, ALG_PS256});
    CHECK(all.verify(one).error() == R::BadSignature);

    const MultiSignedCwtVerifier any({es256, ps256},
                                     MultiSignaturePolicy::RequireAny);
    CHECK(any.verify(one));
    CHECK(any.verifyBase64(base64UrlEncode(both)));

    auto tampered = both;
    tampered[tampered.size() - 3] ^= 1;
    CHECK_FALSE(all.verify(tampered));
    CHECK(all.verify(Bytes{0xff}).error() == R::MalformedCbor);
  }

  TEST_CASE("Rejects a bad key set at construction") {
    auto es256 = std::make_shared<Es256Algorithm>();
    CHECK_THROWS_AS(MultiSignedCwtVerifier({}), std::invalid_argument);
    CHECK_THROWS_AS(MultiSignedCwtVerifier({es256, nullptr}),
                    std::invalid_argument);
    CHECK_THROWS_AS(
        MultiSignedCwtVerifier({es256, std::make_shared<Es256Algorithm>()}),
        std::invalid_argument);
  }
}

namespace {

// `token` behind a CWT tag, 61 (RFC 8392 §6).
Bytes cwtTagged(const Bytes& token) {
  Bytes out = {0xd8, 0x3d};
  out.insert(out.end(), token.begin(), token.end());
  return out;
}

// A COSE_Mac0 whose `kid` (and an optional `typ`) is in the unprotected
// header.
Bytes macWithUnprotectedKid(const std::string& kid, bool typToo = false) {
  return mac0(
      [](CborWriter& w) {
        w.map(1);
        w.integer(1);
        w.integer(ALG_HMAC256_256);
      },
      [&](CborWriter& w) {
        w.map(typToo ? 2 : 1);
        w.integer(4);
        w.bytes({reinterpret_cast<const uint8_t*>(kid.data()), kid.size()});
        if (typToo) {
          w.integer(16);
          w.text("CAT");
        }
      });
}

}  // namespace

TEST_SUITE("CwtVerifier interop") {
  TEST_CASE("issueCwt writes kid as a byte string") {
    HmacSha256Algorithm hmac(kMacKey);
    const auto token = issueCwt(claims(), hmac, {.kid = "k1"});
    // Protected header {1: 5, 4: h'6b31', 16: "CAT"}.
    const Bytes kidBstr = {0x04, 0x42, 'k', '1'};
    CHECK(std::search(token.begin(), token.end(), kidBstr.begin(),
                      kidBstr.end()) != token.end());
    CHECK(peekCwtHeader(token)->kid == "k1");
    auto hmacKey = std::make_shared<HmacSha256Algorithm>(kMacKey);
    const auto cwt = CwtVerifier(keysFor("k1", hmacKey)).verify(token);
    REQUIRE(cwt);
    CHECK(cwt->kid == "k1");
  }

  TEST_CASE("An outer CWT tag is accepted only around a COSE tag") {
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    const CwtVerifier verifier(hmac);
    const auto token = issueCwt(claims(), *hmac);
    REQUIRE(token.front() == 0xd1);  // 17(...)
    CHECK(verifier.verify(cwtTagged(token)));
    CHECK(peekCwtHeader(cwtTagged(token))->alg == ALG_HMAC256_256);
    // 61 must wrap the COSE tag, once.
    const Bytes untagged(token.begin() + 1, token.end());
    CHECK(verifier.verify(cwtTagged(untagged)).error() == R::BadStructure);
    CHECK(verifier.verify(cwtTagged(cwtTagged(token))).error() ==
          R::BadStructure);
    CHECK(peekCwtHeader(cwtTagged(cwtTagged(token))).error() ==
          R::BadStructure);
    CHECK(peekCwtHeader(cwtTagged(untagged)).error() == R::BadStructure);
    // A wrong COSE tag under 61 is still wrong.
    auto mislabelled = token;
    mislabelled.front() = 0xd2;
    CHECK(verifier.verify(cwtTagged(mislabelled)).error() == R::BadStructure);

    auto aes = std::make_shared<AesGcmAlgorithm>(Bytes(16, 7), ALG_A128GCM);
    CHECK(CwtVerifier(aes).verify(cwtTagged(issueCwt(claims(), *aes))));

    auto es256 = std::make_shared<Es256Algorithm>();
    const MultiSignedCwtVerifier multi({es256});
    const auto signed1 = issueMultiSignedCwt(claims(), {*es256});
    CHECK(multi.verify(cwtTagged(signed1)));
    const Bytes bare(signed1.begin() + 2, signed1.end());  // drop 98's head
    CHECK(multi.verify(cwtTagged(bare)).error() == R::BadStructure);
  }

  TEST_CASE("A kid in the unprotected header routes to the key") {
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    const CwtVerifier verifier(keysFor("u1", hmac));
    const auto cwt = verifier.verify(macWithUnprotectedKid("u1"));
    REQUIRE(cwt);
    CHECK(cwt->kid == "u1");
    CHECK(peekCwtHeader(macWithUnprotectedKid("u1"))->kid == "u1");
    CHECK(verifier.verify(macWithUnprotectedKid("other")).error() ==
          R::UnknownKey);
    // Signed under kMacKey but routed to a different key: the MAC fails.
    auto otherKey = std::make_shared<HmacSha256Algorithm>(Bytes(32, 0x11));
    CHECK(CwtVerifier(keysFor("u1", otherKey))
              .verify(macWithUnprotectedKid("u1"))
              .error() == R::BadSignature);
  }

  TEST_CASE("expected_typ rejects other token types") {
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    const CwtVerifier cat(hmac, {.expected_typ = "CAT"});
    CHECK(cat.verify(issueCwt(claims(), *hmac)));  // typ "CAT" by default
    CHECK(cat.verify(issueCwt(claims(), *hmac, {.typ = "dpop-proof+cwt"}))
              .error() == R::BadHeader);
    const auto noTyp = issueCwt(claims(), *hmac, {.typ = std::nullopt});
    CHECK(cat.verify(noTyp));
    const CwtVerifier strict(hmac,
                             {.expected_typ = "CAT", .require_typ = true});
    CHECK(strict.verify(noTyp).error() == R::BadHeader);
    // typ outside the protected header is not integrity-protected.
    CHECK(CwtVerifier(keysFor("u1", hmac), {.expected_typ = "CAT"})
              .verify(macWithUnprotectedKid("u1", /*typToo=*/true))
              .error() == R::BadHeader);
    // An integer typ (a CoAP content format) is not "CAT".
    const auto intTyp = mac0(
        [](CborWriter& w) {
          w.map(2);
          w.integer(1);
          w.integer(ALG_HMAC256_256);
          w.integer(16);
          w.integer(61);
        },
        [](CborWriter& w) { w.map(0); });
    CHECK(CwtVerifier(hmac).verify(intTyp));
    CHECK(cat.verify(intTyp).error() == R::BadHeader);
  }

  TEST_CASE("try_keys_without_kid tries each key of the token's alg") {
    auto k1 = std::make_shared<HmacSha256Algorithm>(Bytes(32, 1));
    auto k2 = std::make_shared<HmacSha256Algorithm>(Bytes(32, 2));
    auto es = std::make_shared<Es256Algorithm>();
    auto keys = std::make_shared<StaticKeyResolver>();
    keys->add("k1", ALG_HMAC256_256, k1);
    keys->add("es", ALG_ES256, es);
    keys->add("k2", ALG_HMAC256_256, k2, {"issuer"});
    const auto byK2 = issueCwt(claims(), *k2);  // no kid

    CHECK(CwtVerifier(keys).verify(byK2).error() == R::UnknownKey);
    const CwtVerifier trial(keys, {.try_keys_without_kid = true});
    const auto cwt = trial.verify(byK2);
    REQUIRE(cwt);
    CHECK(cwt->kid == "k2");
    CHECK(cwt->alg == ALG_HMAC256_256);
    CHECK(trial.verify(issueCwt(claims(), *es)));
    // The matched key's issuer list still applies.
    CHECK(trial.verify(issueCwt(claims("mallory"), *k2)).error() ==
          R::IssuerNotAllowed);
    // No key verifies: a bad signature, not an unknown key.
    HmacSha256Algorithm stranger(Bytes(32, 3));
    CHECK(trial.verify(issueCwt(claims(), stranger)).error() ==
          R::BadSignature);
    // A token that names a kid is never tried against the others.
    CHECK(trial.verify(issueCwt(claims(), *k2, {.kid = "nope"})).error() ==
          R::UnknownKey);
    // A kid-less entry, when registered, is used without trying others.
    keys->add("", ALG_HMAC256_256, k1);
    CHECK(trial.verify(byK2).error() == R::BadSignature);

    // A copy of the resolver lists its own keys.
    auto copy = std::make_shared<StaticKeyResolver>(*keys);
    keys.reset();
    REQUIRE(copy->candidates(ALG_HMAC256_256).size() == 3);
    CHECK(copy->candidates(ALG_HMAC256_256)[1].kid == "k2");
    CHECK(copy->candidates(ALG_ES256).size() == 1);
    CHECK(copy->candidates(ALG_PS256).empty());
  }
}
