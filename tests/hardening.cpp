/**
 * @file hardening.cpp
 * @brief Regression tests for the security-review follow-ups: COSE header
 *        rules, deterministic CBOR, request-restriction claims, store
 *        bounds, side-effect-free revalidation and issuer-bound keys.
 */

#include <doctest/doctest.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "catapult/base64.hpp"
#include "catapult/cose_key.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/dpop.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "reference/strict_cbor.hpp"
#include "catapult/key_resolver.hpp"
#include "catapult/token.hpp"
#include "catapult/usage_state.hpp"
#include "catapult/validator.hpp"

using namespace catapult;
using catapult::internal::CborWriter;
using namespace std::chrono_literals;
using Clock = std::chrono::system_clock;

namespace {

int64_t nowS() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             Clock::now().time_since_epoch())
      .count();
}

const std::vector<uint8_t> kMacKey(32, 9);

// COSE_Mac0 with caller-built header buckets around a minimal payload.
std::vector<uint8_t> mac0(const std::function<void(CborWriter&)>& prot,
                          const std::function<void(CborWriter&)>& unprot) {
  CborWriter p, payload;
  prot(p);
  payload.map(1);
  payload.integer(CLAIM_ISS);
  payload.text("iss");
  CborWriter mac_input;
  mac_input.array(4);
  mac_input.text("MAC0");
  mac_input.bytes(p.data());
  mac_input.bytes({});
  mac_input.bytes(payload.data());
  HmacSha256Algorithm hmac(kMacKey);
  auto tag = hmac.sign(mac_input.data());
  CborWriter out;
  out.tag(17);
  out.array(4);
  out.bytes(p.data());
  unprot(out);
  out.bytes(payload.data());
  out.bytes(tag);
  return out.take();
}

// COSE_Mac0 with a caller-built protected header and payload.
std::vector<uint8_t> mac0Payload(const std::function<void(CborWriter&)>& prot,
                                 const std::function<void(CborWriter&)>& body) {
  CborWriter p, payload;
  prot(p);
  body(payload);
  CborWriter mac_input;
  mac_input.array(4);
  mac_input.text("MAC0");
  mac_input.bytes(p.data());
  mac_input.bytes({});
  mac_input.bytes(payload.data());
  HmacSha256Algorithm hmac(kMacKey);
  auto tag = hmac.sign(mac_input.data());
  CborWriter out;
  out.tag(17);
  out.array(4);
  out.bytes(p.data());
  out.map(0);
  out.bytes(payload.data());
  out.bytes(tag);
  return out.take();
}

const CwtVerifier& macVerifier() {
  static const CwtVerifier verifier(
      std::make_shared<HmacSha256Algorithm>(kMacKey));
  return verifier;
}

void algHeader(CborWriter& w, int extra = 0) {
  w.map(1 + extra);
  w.integer(1);
  w.integer(ALG_HMAC256_256);
}

}  // namespace

TEST_SUITE("COSE header rules (RFC 9052 §3)") {
  TEST_CASE("Well-formed headers verify") {
    auto t = mac0([](CborWriter& w) { algHeader(w); },
                  [](CborWriter& w) { w.map(0); });
    CHECK(macVerifier().verify(t));
  }

  TEST_CASE("crit names an extension we do not implement: rejected") {
    auto t = mac0(
        [](CborWriter& w) {
          algHeader(w, 2);
          w.integer(2);
          w.array(1);
          w.integer(99);
          w.integer(99);
          w.integer(1);
        },
        [](CborWriter& w) { w.map(0); });
    CHECK(macVerifier().verify(t).error() == CwtRejection::BadHeader);
  }

  TEST_CASE("alg or crit in the unprotected bucket: rejected") {
    auto alg_unprot = mac0([](CborWriter& w) { algHeader(w); },
                           [](CborWriter& w) {
                             w.map(1);
                             w.integer(1);
                             w.integer(ALG_HMAC256_256);
                           });
    CHECK(macVerifier().verify(alg_unprot).error() == CwtRejection::BadHeader);
    auto crit_unprot = mac0([](CborWriter& w) { algHeader(w); },
                            [](CborWriter& w) {
                              w.map(1);
                              w.integer(2);
                              w.array(1);
                              w.integer(4);
                            });
    CHECK(macVerifier().verify(crit_unprot).error() == CwtRejection::BadHeader);
  }

  TEST_CASE("A label in both buckets: rejected") {
    auto t = mac0(
        [](CborWriter& w) {
          algHeader(w, 1);
          w.integer(4);
          w.bytes(moqtBytes("k1"));
        },
        [](CborWriter& w) {
          w.map(1);
          w.integer(4);
          w.bytes(moqtBytes("k2"));
        });
    CHECK(macVerifier().verify(t).error() == CwtRejection::BadHeader);
  }

  TEST_CASE("A byte-string kid routes through the resolver") {
    auto t = mac0(
        [](CborWriter& w) {
          algHeader(w, 1);
          w.integer(4);
          w.bytes(moqtBytes("key-1"));
        },
        [](CborWriter& w) { w.map(0); });
    CHECK(peekCwtHeader(t)->kid == "key-1");
    auto r = std::make_shared<StaticKeyResolver>();
    r->add("key-1", ALG_HMAC256_256,
           std::make_shared<HmacSha256Algorithm>(kMacKey));
    const auto cwt = CwtVerifier(r).verify(t);
    REQUIRE(cwt);
    CHECK(cwt->kid == "key-1");
  }
}

TEST_SUITE("Deterministic CBOR (RFC 8949 §4.2)") {
  using catapult::internal::loadStrict;
  TEST_CASE("Non-shortest heads are rejected for every major type") {
    for (auto bytes : std::vector<std::vector<uint8_t>>{
             {0x18, 0x05},              // uint 5 in a one-byte argument
             {0x38, 0x00},              // -1 likewise
             {0x58, 0x01, 0x41},        // bstr length 1 in a one-byte head
             {0x79, 0x00, 0x01, 0x41},  // tstr length in two bytes
             {0x98, 0x01, 0x00},        // array count
             {0xb8, 0x01, 0x01, 0x00},  // map count
         }) {
      CAPTURE(bytes.size());
      CHECK_THROWS_AS(loadStrict(bytes), InvalidCborError);
    }
    internal::StrictCborOptions tags;
    tags.allowed_tags = {52};
    const std::vector<uint8_t> tag = {0xd9, 0x00, 0x34, 0x44, 1, 2, 3, 4};
    CHECK_THROWS_AS(loadStrict(tag, tags), InvalidCborError);
  }

  TEST_CASE("Floats must use their shortest exact width") {
    const std::vector<uint8_t> one_double = {0xfb, 0x3f, 0xf0, 0, 0,
                                             0,    0,    0,    0};
    const std::vector<uint8_t> one_single = {0xfa, 0x3f, 0x80, 0, 0};
    const std::vector<uint8_t> one_half = {0xf9, 0x3c, 0x00};
    CHECK_THROWS_AS(loadStrict(one_double), InvalidCborError);
    CHECK_THROWS_AS(loadStrict(one_single), InvalidCborError);
    CHECK_NOTHROW(loadStrict(one_half));
    // 0.1 needs a double.
    const std::vector<uint8_t> tenth = {0xfb, 0x3f, 0xb9, 0x99, 0x99,
                                        0x99, 0x99, 0x99, 0x9a};
    CHECK_NOTHROW(loadStrict(tenth));
  }

  TEST_CASE("undefined and unassigned simple values are rejected") {
    CHECK_THROWS(loadStrict(std::vector<uint8_t>{0xf7}));
    CHECK_THROWS(loadStrict(std::vector<uint8_t>{0xe0}));
    CHECK_THROWS(loadStrict(std::vector<uint8_t>{0xf8, 0x20}));
  }

  TEST_CASE("Our encoder emits preferred floats, so tokens round-trip") {
    CatToken t;
    t.withGeoCoordinate(1.5, -0.25, 100.0);
    t.cat.catpor = CatProofOfPossession{0.5, {1}, std::nullopt};
    auto bytes = encodeClaims(t);
    auto back = decodeClaims(bytes);
    CHECK(back.cat.catgeocoord->front().lat == 1.5);
    CHECK(back.cat.catgeocoord->front().lon == -0.25);
    CHECK(back.cat.catpor->probability == 0.5);
  }
}

TEST_SUITE("Tokens from other issuers") {
  // moqx writes moqt-reval, cti, iss, exp and moqt in that order and its
  // protected header as {typ, alg}. Neither is RFC 8949 length-first order;
  // neither RFC 8392 nor RFC 9052 requires it, and the tag covers the bytes.
  TEST_CASE("Claims and header keys in any order are accepted") {
    const int64_t exp = nowS() + 600;
    auto token = mac0Payload(
        [](CborWriter& w) {
          w.map(2);
          w.integer(16);
          w.text("CAT");
          w.integer(1);
          w.integer(ALG_HMAC256_256);
        },
        [&](CborWriter& w) {
          w.map(5);
          w.integer(CLAIM_MOQT_REVAL);
          w.integer(300);
          w.integer(CLAIM_CTI);
          w.bytes(std::vector<uint8_t>{'i', 'd'});
          w.integer(CLAIM_ISS);
          w.text("auth.example");
          w.integer(CLAIM_EXP);
          w.integer(exp);
          w.integer(CLAIM_MOQT);  // {0: [[[6], [h'live']]]}
          w.map(1);
          w.integer(0);
          w.array(1);
          w.array(2);
          w.array(1);
          w.integer(moqt_actions::PUBLISH);
          w.array(1);
          w.bytes(std::vector<uint8_t>{'l', 'i', 'v', 'e'});
        });
    const auto cwt = macVerifier().verify(token);
    REQUIRE(cwt);
    CHECK(cwt->claims.core.iss == "auth.example");
    CHECK(cwt->claims.core.exp == exp);
    CHECK(cwt->claims.core.cti == std::vector<uint8_t>{'i', 'd'});
    CHECK(cwt->alg == ALG_HMAC256_256);
    const auto* moqt = cwt->claims.extended.getMoqtClaimsReadOnly();
    REQUIRE(moqt != nullptr);
    const MoqtTrackNamespace live{"live"};
    CHECK(
        moqt->isAuthorized(moqt_actions::PUBLISH, live.view(), moqtBytes("x")));
    CHECK(cwt->claims.extended.revalidationInterval() ==
          std::chrono::milliseconds(300000));
  }

  TEST_CASE("Wide integers and float64 numbers are accepted") {
    // {1: "a", 4: exp} with key 1 written as 0x18 0x01 and exp as a uint64,
    // plus moqt-reval 300.0 as a float64: valid CBOR, valid per the draft.
    const int64_t exp = nowS() + 600;
    auto token = mac0Payload(
        [](CborWriter& w) { algHeader(w); },
        [&](CborWriter& w) {
          w.map(3);
          w.raw(std::vector<uint8_t>{0x18, 0x01});
          w.text("a");
          w.integer(CLAIM_EXP);
          std::vector<uint8_t> u64 = {0x1b};
          for (int i = 7; i >= 0; --i) {
            u64.push_back(static_cast<uint8_t>(exp >> (8 * i)));
          }
          w.raw(u64);
          w.integer(CLAIM_MOQT_REVAL);
          // 300.0 as float64
          w.raw(std::vector<uint8_t>{0xfb, 0x40, 0x72, 0xc0, 0, 0, 0, 0, 0});
        });
    const auto t = macVerifier().verify(token).value().claims;
    CHECK(t.core.iss == "a");
    CHECK(t.core.exp == exp);
    CHECK(t.extended.revalidationInterval() ==
          std::chrono::milliseconds(300000));
  }

  TEST_CASE("Signed input is right at every length boundary") {
    // The ToBeSigned / ToBeMaced heads change width at 24, 256 and 65536
    // bytes. An unregistered claim (ignored) pads the payload across them.
    auto [priv, pub] = Es256Algorithm::generateSecureKeyPair();
    auto es256 = std::make_shared<Es256Algorithm>(priv, pub);
    const CwtVerifier es256Verifier(es256);
    for (size_t pad :
         {0, 1, 5, 6, 7, 8, 200, 230, 231, 232, 233, 234, 240, 1000, 3000}) {
      CAPTURE(pad);
      const std::vector<uint8_t> filler(pad, 0xab);
      auto mac = mac0Payload([](CborWriter& w) { algHeader(w); },
                             [&](CborWriter& w) {
                               w.map(2);
                               w.integer(CLAIM_ISS);
                               w.text("a");
                               w.integer(499);
                               w.bytes(filler);
                             });
      CHECK(macVerifier().verify(mac));
      CatToken t;
      t.core.iss = "a";
      t.custom[499] = std::string(pad, 'x');
      const auto signed_token = issueCwt(t, *es256);
      const auto cwt = es256Verifier.verify(signed_token);
      REQUIRE(cwt);
      CHECK(cwt->claims.core.iss == "a");
    }
  }

  TEST_CASE("Duplicate keys and undefined are still rejected") {
    auto dup = mac0Payload([](CborWriter& w) { algHeader(w); },
                           [](CborWriter& w) {
                             w.map(2);
                             w.integer(CLAIM_ISS);
                             w.text("a");
                             w.integer(CLAIM_ISS);
                             w.text("b");
                           });
    CHECK(macVerifier().verify(dup).error() == CwtRejection::BadClaims);
    // The same key 1 twice, once in one byte and once in two (0x18 0x01).
    auto wide_dup = mac0Payload([](CborWriter& w) { algHeader(w); },
                                [](CborWriter& w) {
                                  w.map(2);
                                  w.integer(CLAIM_ISS);
                                  w.text("a");
                                  w.raw(std::vector<uint8_t>{0x18, 0x01});
                                  w.text("b");
                                });
    CHECK(macVerifier().verify(wide_dup).error() == CwtRejection::BadClaims);
    // {1: undefined}
    auto undef = mac0Payload([](CborWriter& w) { algHeader(w); },
                             [](CborWriter& w) {
                               w.map(1);
                               w.integer(CLAIM_ISS);
                               w.raw(std::vector<uint8_t>{0xf7});
                             });
    CHECK(macVerifier().verify(undef).error() == CwtRejection::BadClaims);
  }
}

TEST_SUITE("Relying-party claim policy") {
  // {1: "auth.example", 4: exp, 3: ["relay.example"], 499: 7}: iss, exp,
  // aud and an unregistered claim, in that wire order.
  std::vector<uint8_t> tokenWithUnknownClaim(int64_t exp) {
    return mac0Payload([](CborWriter& w) { algHeader(w); },
                       [&](CborWriter& w) {
                         w.map(4);
                         w.integer(CLAIM_ISS);
                         w.text("auth.example");
                         w.integer(CLAIM_EXP);
                         w.integer(exp);
                         w.integer(CLAIM_AUD);
                         w.array(1);
                         w.text("relay.example");
                         w.integer(499);
                         w.integer(7);
                       });
  }

  TEST_CASE("Decoding records every top-level claim key in wire order") {
    const auto t = macVerifier()
                       .verify(tokenWithUnknownClaim(nowS() + 600))
                       .value()
                       .claims;
    CHECK(t.presentClaimKeys() ==
          std::vector<int64_t>{CLAIM_ISS, CLAIM_EXP, CLAIM_AUD, 499});
    CHECK(t.unrecognizedClaimKeys() == std::vector<int64_t>{499});
    CHECK(CatToken{}.presentClaimKeys().empty());
  }

  TEST_CASE("withAllowedClaims refuses a claim outside the list") {
    const auto t = macVerifier()
                       .verify(tokenWithUnknownClaim(nowS() + 600))
                       .value()
                       .claims;
    CatTokenValidator lax;
    CHECK_NOTHROW(lax.validate(t));  // default: unknown claims are ignored
    CatTokenValidator allow_all;
    allow_all.withAllowedClaims({CLAIM_ISS, CLAIM_EXP, CLAIM_AUD, 499});
    CHECK_NOTHROW(allow_all.validate(t));
    CatTokenValidator no_aud;
    no_aud.withAllowedClaims({CLAIM_ISS, CLAIM_EXP, 499});
    CHECK_THROWS_AS(no_aud.validate(t), InvalidClaimValueError);
  }

  TEST_CASE("withRejectUnrecognizedClaims refuses unknown claims") {
    const auto t = macVerifier()
                       .verify(tokenWithUnknownClaim(nowS() + 600))
                       .value()
                       .claims;
    CatTokenValidator v;
    v.withRejectUnrecognizedClaims();
    CHECK_THROWS_AS(v.validate(t), InvalidClaimValueError);
    auto known = t;
    known.unrecognized_claim_keys.clear();
    CHECK_NOTHROW(v.validate(known));
  }

  TEST_CASE("withRejectUnexpectedAudience refuses aud nobody configured") {
    auto t = CatToken::builder()
                 .issuer("auth.example")
                 .audience("relay.example")
                 .expiresIn(std::chrono::minutes(10))
                 .build();
    CatTokenValidator lax;
    CHECK_NOTHROW(lax.validate(t));  // default: aud checked only if configured
    CatTokenValidator strict;
    strict.withRejectUnexpectedAudience();
    CHECK_THROWS_AS(strict.validate(t), InvalidAudienceError);
    strict.withExpectedAudiences({"relay.example"});
    CHECK_NOTHROW(strict.validate(t));
    t.core.aud.reset();
    CatTokenValidator no_aud;
    no_aud.withRejectUnexpectedAudience();
    CHECK_NOTHROW(no_aud.validate(t));
  }
}

TEST_SUITE("Request restriction claims") {
  CatToken base() {
    CatToken t;
    t.core.exp = nowS() + 600;
    return t;
  }

  TEST_CASE("catnip: address, prefix, ASN and ASN range") {
    // [52(h'c0a80164'), 52([8, h'0a']), 64512, [64512, 64768]] (draft vector)
    const std::vector<uint8_t> payload = {
        0xa1, 0x19, 0x01, 0x37, 0x84, 0xd8, 0x34, 0x44, 0xc0, 0xa8,
        0x01, 0x64, 0xd8, 0x34, 0x82, 0x08, 0x41, 0x0a, 0x19, 0xfc,
        0x00, 0x82, 0x19, 0xfc, 0x00, 0x19, 0xfd, 0x00};
    auto t = decodeClaims(payload);
    REQUIRE(t.cat.catnip.has_value());
    REQUIRE(t.cat.catnip->size() == 4);
    CHECK(encodeClaims(t) == payload);

    CatTokenValidator v;
    auto ip = [&](const char* addr) {
      PolicyContext c;
      c.client_ip = std::string_view(addr);
      return c;
    };
    CHECK_NOTHROW(v.validate(t, ip("192.168.1.100")));
    CHECK_NOTHROW(v.validate(t, ip("10.20.30.40")));
    CHECK_NOTHROW(v.validate(t, ip("::ffff:10.0.0.1")));  // IPv4-mapped
    PolicyContext asn_ctx = ip("203.0.113.1");
    asn_ctx.client_asn = 64600;
    CHECK_NOTHROW(v.validate(t, asn_ctx));
    asn_ctx.client_asn = 1;
    CHECK_THROWS_AS(v.validate(t, asn_ctx), InvalidClaimValueError);
    // Outside every IP entry and no ASN known: undecidable, fail closed.
    CHECK_THROWS_AS(v.validate(t, ip("203.0.113.1")),
                    MissingRequiredClaimError);
    CHECK_THROWS_AS(v.validate(t), MissingRequiredClaimError);
  }

  TEST_CASE("catnip prefixes must be canonical (RFC 9164)") {
    // 52([8, h'0a00']) has a trailing zero byte.
    const std::vector<uint8_t> trailing = {0xa1, 0x19, 0x01, 0x37, 0x81, 0xd8,
                                           0x34, 0x82, 0x08, 0x42, 0x0a, 0x00};
    CHECK_THROWS(decodeClaims(trailing));
    // 52([4, h'0f']) sets bits past the prefix.
    const std::vector<uint8_t> bits = {0xa1, 0x19, 0x01, 0x37, 0x81, 0xd8,
                                       0x34, 0x82, 0x04, 0x41, 0x0f};
    CHECK_THROWS(decodeClaims(bits));
  }

  TEST_CASE("catnip: the encoder and builder refuse what the decoder would") {
    const std::vector<CatNipEntry> bad = {
        CatNipEntry{260, {192, 168, 1, 0}},              // old tag
        CatNipEntry{kRfc9164IPv4Tag, {192, 168, 1}},     // short address
        CatNipEntry{kRfc9164IPv6Tag, {192, 168, 1, 0}},  // v4 bytes, v6 tag
        CatNipEntry::prefix(kRfc9164IPv4Tag, {10, 0, 0, 0}, 33),  // too long
        CatNipEntry::prefix(kRfc9164IPv4Tag, {10, 0, 0, 1}, 8),   // host bits
        CatNipEntry::prefix(kRfc9164IPv4Tag, {10, 64, 0, 0}, 9),  // bit 9 set
        CatNipEntry::asnRange(64768, 64512),                      // lo > hi
    };
    for (const auto& e : bad) {
      CHECK_THROWS_AS(e.validate(), InvalidClaimValueError);
      CHECK_THROWS_AS(CatToken().withNetworkInterfaces({e}),
                      InvalidClaimValueError);
      CatToken t;
      t.cat.catnip = std::vector<CatNipEntry>{e};  // bypasses the builder
      CHECK_THROWS_AS(encodeClaims(t), InvalidClaimValueError);
    }
  }

  TEST_CASE("catnip: every valid shape survives encode and decode") {
    std::vector<uint8_t> v6(16, 0);
    v6[0] = 0x20;
    v6[1] = 0x01;
    v6[2] = 0x0d;
    v6[3] = 0xb8;  // 2001:db8::
    std::vector<uint8_t> v6_host = v6;
    v6_host[15] = 1;  // 2001:db8::1
    const std::vector<CatNipEntry> good = {
        CatNipEntry{kRfc9164IPv4Tag, {192, 168, 1, 100}},
        CatNipEntry{kRfc9164IPv6Tag, v6_host},
        CatNipEntry::prefix(kRfc9164IPv4Tag, {192, 168, 1, 0}, 24),
        CatNipEntry::prefix(kRfc9164IPv4Tag, {10, 128, 0, 0}, 9),
        CatNipEntry::prefix(kRfc9164IPv4Tag, {0, 0, 0, 0}, 0),
        CatNipEntry::prefix(kRfc9164IPv6Tag, v6, 32),
        CatNipEntry::asn(64512),
        CatNipEntry::asnRange(64512, 64768),
    };
    auto t = base();
    t.withNetworkInterfaces(good);
    const auto back = decodeClaims(encodeClaims(t));
    REQUIRE(back.cat.catnip.has_value());
    REQUIRE(back.cat.catnip->size() == good.size());
    for (size_t i = 0; i < good.size(); ++i) {
      const auto& a = good[i];
      const auto& b = (*back.cat.catnip)[i];
      CAPTURE(i);
      CHECK(a.kind == b.kind);
      CHECK(a.tag == b.tag);
      CHECK(a.value == b.value);
      CHECK(a.prefix_len == b.prefix_len);
      CHECK(a.asn_lo == b.asn_lo);
      CHECK(a.asn_hi == b.asn_hi);
    }
  }

  TEST_CASE("cattpk, catalpn, catm") {
    auto t = base();
    t.cat.cattpk = std::vector<uint8_t>{1, 2, 3};
    t.cat.catalpn = std::vector<std::vector<uint8_t>>{{'m', 'o', 'q'}};
    t.cat.catm = std::vector<std::string>{"CONNECT"};
    CatTokenValidator v;
    const std::vector<uint8_t> tp = {1, 2, 3};
    const std::vector<uint8_t> other_tp = {9};
    const std::vector<uint8_t> moq = {'m', 'o', 'q'};
    PolicyContext c;
    c.tls_key_thumbprint = std::span<const uint8_t>(tp);
    c.alpn = std::span<const uint8_t>(moq);
    c.request_method = std::string_view("CONNECT");
    CHECK_NOTHROW(v.validate(t, c));

    auto wrong_key = c;
    wrong_key.tls_key_thumbprint = std::span<const uint8_t>(other_tp);
    CHECK_THROWS_AS(v.validate(t, wrong_key), InvalidClaimValueError);
    auto wrong_method = c;
    wrong_method.request_method = std::string_view("GET");
    CHECK_THROWS_AS(v.validate(t, wrong_method), InvalidClaimValueError);
    auto no_alpn = c;
    no_alpn.alpn.reset();
    CHECK_THROWS_AS(v.validate(t, no_alpn), MissingRequiredClaimError);
  }

  TEST_CASE("catu and cath") {
    auto t = base();
    CatUriMatchMap catu;
    catu.components[1] = UriComponentMatch{
        UriMatchType::Exact,
        std::vector<uint8_t>{'r', 'e', 'l', 'a', 'y', '.', 'e', 'x'}};
    t.cat.catu = catu;
    CatHostHeaderMatchList cath;
    cath.entries.push_back(CatHeaderMatch{
        "X-Tenant", UriComponentMatch{UriMatchType::Prefix, {'a', 'c'}}});
    t.cat.cath = cath;
    CatTokenValidator v;
    const std::vector<std::pair<std::string_view, std::string_view>> headers = {
        {"x-tenant", "acme"}};
    PolicyContext c;
    c.request_uri = std::string_view("https://relay.ex/moq");
    c.request_headers = std::span(headers);
    CHECK_NOTHROW(v.validate(t, c));
    auto other_host = c;
    other_host.request_uri = std::string_view("https://evil.ex/moq");
    CHECK_THROWS_AS(v.validate(t, other_host), InvalidClaimValueError);
    const std::vector<std::pair<std::string_view, std::string_view>> wrong = {
        {"X-Tenant", "zeta"}};
    auto bad_header = c;
    bad_header.request_headers = std::span(wrong);
    CHECK_THROWS_AS(v.validate(t, bad_header), InvalidClaimValueError);
  }

  TEST_CASE("catgeocoord: within the radius") {
    auto t = base();
    t.withGeoCoordinate(48.8566, 2.3522, 5000.0);  // Paris, 5 km
    CatTokenValidator v;
    PolicyContext inside;
    inside.client_location = PolicyContext::GeoPoint{48.86, 2.34};
    CHECK_NOTHROW(v.validate(t, inside));
    PolicyContext outside;
    outside.client_location =
        PolicyContext::GeoPoint{51.5074, -0.1278};  // London
    CHECK_THROWS_AS(v.validate(t, outside), GeographicValidationError);
  }

  TEST_CASE("Restrictions inside or-alternatives") {
    CatToken lan;
    lan.cat.catnip = std::vector<CatNipEntry>{
        CatNipEntry::prefix(kRfc9164IPv4Tag, {10, 0, 0, 0}, 8)};
    CatToken asn;
    asn.cat.catnip = std::vector<CatNipEntry>{CatNipEntry::asn(64512)};
    auto t = base();
    t.composite.orClaim = composite_utils::createOrFromTokens({lan, asn});
    CatTokenValidator v;
    PolicyContext c;
    c.client_ip = std::string_view("10.1.1.1");
    c.client_asn = 1;
    CHECK_NOTHROW(v.validate(t, c));
    c.client_ip = std::string_view("192.0.2.1");
    CHECK_THROWS(v.validate(t, c));
  }

  TEST_CASE("An empty restriction is malformed on the wire") {
    // {label: []} for each list claim, and {312: {}} for catu.
    auto payload = [](uint8_t label_lo, uint8_t empty) {
      return std::vector<uint8_t>{0xa1, 0x19, 0x01, label_lo, empty};
    };
    CHECK_THROWS_AS(decodeClaims(payload(0x37, 0x80)),
                    InvalidClaimValueError);  // catnip
    CHECK_THROWS_AS(decodeClaims(payload(0x38, 0xa0)),
                    InvalidClaimValueError);  // catu
    CHECK_THROWS_AS(decodeClaims(payload(0x39, 0x80)),
                    InvalidClaimValueError);  // catm
    CHECK_THROWS_AS(decodeClaims(payload(0x3a, 0x80)),
                    InvalidClaimValueError);  // catalpn
    CHECK_THROWS_AS(decodeClaims(payload(0x3b, 0x80)),
                    InvalidClaimValueError);  // cath
    CHECK_THROWS_AS(decodeClaims(payload(0x3c, 0x80)),
                    InvalidClaimValueError);  // catgeoiso3166
  }

  TEST_CASE("An empty restriction built in memory matches nothing") {
    // Every request fact is present, so only the empty list can refuse.
    const std::vector<uint8_t> moq = {'m', 'o', 'q'};
    const std::vector<std::pair<std::string_view, std::string_view>> headers = {
        {"x-tenant", "acme"}};
    PolicyContext c;
    c.client_ip = std::string_view("192.0.2.1");
    c.client_asn = 64512;
    c.alpn = std::span<const uint8_t>(moq);
    c.request_method = std::string_view("GET");
    c.request_uri = std::string_view("https://relay.ex/moq");
    c.request_headers = std::span(headers);
    c.client_location = PolicyContext::GeoPoint{48.86, 2.34};
    CatTokenValidator v;
    CHECK_NOTHROW(v.validate(base(), c));

    auto t = base();
    t.cat.catnip = std::vector<CatNipEntry>{};
    CHECK_THROWS_AS(v.validate(t, c), InvalidClaimValueError);
    t = base();
    t.cat.catalpn = std::vector<std::vector<uint8_t>>{};
    CHECK_THROWS_AS(v.validate(t, c), InvalidClaimValueError);
    t = base();
    t.cat.catm = std::vector<std::string>{};
    CHECK_THROWS_AS(v.validate(t, c), InvalidClaimValueError);
    t = base();
    t.cat.catu = CatUriMatchMap{};
    CHECK_THROWS_AS(v.validate(t, c), InvalidClaimValueError);
    t = base();
    t.cat.cath = CatHostHeaderMatchList{};
    CHECK_THROWS_AS(v.validate(t, c), InvalidClaimValueError);
    t = base();
    t.cat.catgeocoord = std::vector<GeoCoordinate>{};
    CHECK_THROWS_AS(v.validate(t, c), GeographicValidationError);
    t = base();
    t.cat.catgeoiso3166 = std::vector<std::string>{};
    CHECK_THROWS_AS(v.validate(t, c), GeographicValidationError);
  }
}

TEST_SUITE("Usage store bounds") {
  TEST_CASE("catreplay=2 requires exp") {
    InMemoryUsageState usage;
    CatTokenValidator v;
    v.withUsageStateHook(&usage);
    CatToken t;
    t.core.cti = std::vector<uint8_t>{1};
    t.cat.catreplay = CatReplayMode::RevokeOnReplay;
    CHECK_THROWS_AS(v.validate(t), MissingRequiredClaimError);
  }

  TEST_CASE("Replay-triggered revocations expire with the token") {
    InMemoryUsageState usage;
    const auto t0 = Clock::now();
    const auto until = t0 + 60s;
    REQUIRE(usage.admit("c", CatReplayMode::RevokeOnReplay, t0, until) ==
            UsageAdmitResult::Admitted);
    CHECK(usage.admit("c", CatReplayMode::RevokeOnReplay, t0, until) ==
          UsageAdmitResult::Revoked);
    CHECK(usage.isRevoked("c", t0));
    usage.purgeExpired(t0 + 61s);
    CHECK(usage.size() == 0);
    // Operator revocations are permanent.
    REQUIRE(usage.revoke("op") == RevokeResult::Accepted);
    usage.purgeExpired(t0 + 3600s);
    CHECK(usage.isRevoked("op", t0 + 3600s));
  }
}

namespace {
struct FleetReplayStore final : ReplayStore {
  InMemoryReplayStore inner;
  ReplayAdmitResult admit(std::string_view k, Clock::time_point n,
                          std::chrono::seconds w) override {
    return inner.admit(k, n, w);
  }
  void purgeExpired(Clock::time_point n, std::chrono::seconds w) override {
    inner.purgeExpired(n, w);
  }
  std::size_t size() const override { return inner.size(); }
  StoreCapabilities capabilities() const override {
    return {StoreAtomicity::ClusterWide, StoreDurability::Persistent,
            StoreScope::FleetWide, "test-shared"};
  }
};
}  // namespace

TEST_SUITE("Fleet deployment gate") {
  TEST_CASE("forMoqtRelay accepts shared stores and refuses local ones") {
    MoqtRelayProfile p;
    p.issuers = {"https://issuer.example"};
    p.audiences = {"relay"};
    p.dpop = std::make_shared<DpopProofValidator>(
        DpopValidatorConfig{}, std::make_shared<FleetReplayStore>());
    CHECK_NOTHROW(CatTokenValidator::forMoqtRelay(p));
    p.usage = std::make_shared<InMemoryUsageState>();
    CHECK_THROWS_AS(CatTokenValidator::forMoqtRelay(p),
                    InsufficientBackendCapabilitiesError);
  }

  TEST_CASE("PerRelay DPoP scope relaxes only the proof store") {
    MoqtRelayProfile p;
    p.issuers = {"https://issuer.example"};
    p.audiences = {"relay"};
    // Default scope: an in-memory proof store (or none) is refused.
    p.dpop = std::make_shared<DpopProofValidator>();
    CHECK_THROWS_AS(CatTokenValidator::forMoqtRelay(p),
                    InsufficientBackendCapabilitiesError);

    p.dpop_replay_scope = MoqtRelayProfile::DpopReplayScope::PerRelay;
    CHECK_NOTHROW(CatTokenValidator::forMoqtRelay(p));
    p.dpop = nullptr;  // the default in-memory validator is fine too
    CHECK_NOTHROW(CatTokenValidator::forMoqtRelay(p));

    // The catreplay store must still be fleet-wide.
    p.usage = std::make_shared<InMemoryUsageState>();
    CHECK_THROWS_AS(CatTokenValidator::forMoqtRelay(p),
                    InsufficientBackendCapabilitiesError);
  }
}

TEST_SUITE("CTA-5007-B catdpop and catgeocoord") {
  // { 8: {5: ckt}, 321: <settings> }
  std::vector<uint8_t> dpopToken(const std::vector<uint8_t>& settings) {
    std::vector<uint8_t> p = {0xa2, 0x08, 0xa1, 0x05, 0x58, 0x20};
    p.insert(p.end(), 32, 0x11);
    p.insert(p.end(), {0x19, 0x01, 0x41});
    p.insert(p.end(), settings.begin(), settings.end());
    return p;
  }

  TEST_CASE("catdpop: window optional, unknown keys ignored unless critical") {
    // {1: 1}: no window, the relay default applies.
    auto t = decodeClaims(dpopToken({0xa1, 0x01, 0x01}));
    CHECK_FALSE(t.dpop.catdpop->window_seconds.has_value());
    // {0: 60, 7: 1}: an unknown, non-critical key is ignored.
    CHECK_NOTHROW(
        decodeClaims(dpopToken({0xa2, 0x00, 0x18, 0x3c, 0x07, 0x01})));
    // {-1: [7], 7: 1}: the unknown key is critical, so the token is rejected.
    CHECK_THROWS_AS(
        decodeClaims(dpopToken({0xa2, 0x07, 0x01, 0x20, 0x81, 0x07})),
        InvalidClaimValueError);
    // crit may not list the keys every recipient already understands.
    CHECK_THROWS(decodeClaims(dpopToken({0xa1, 0x20, 0x81, 0x00})));
    // window 0 is meaningless.
    CHECK_THROWS(decodeClaims(dpopToken({0xa1, 0x00, 0x00})));
  }

  TEST_CASE("catgeocoord: the draft's zone-list vector") {
    // {317: [[37.7749, -122.4194, 100]]} from cbor_geographic_claims.
    const std::vector<uint8_t> payload = {
        0xa1, 0x19, 0x01, 0x3d, 0x81, 0x83, 0xfb, 0x40, 0x42,
        0xe3, 0x2f, 0xec, 0x56, 0xd5, 0xd0, 0xfb, 0xc0, 0x5e,
        0x9a, 0xd7, 0x73, 0x18, 0xfc, 0x50, 0x18, 0x64};
    auto t = decodeClaims(payload);
    REQUIRE(t.cat.catgeocoord.has_value());
    REQUIRE(t.cat.catgeocoord->size() == 1);
    CHECK(t.cat.catgeocoord->front().radius == 100.0);
    CHECK(encodeClaims(t) == payload);
  }

  TEST_CASE("catgeocoord: a request inside any zone is accepted") {
    CatToken t;
    t.core.exp = nowS() + 600;
    t.withGeoCoordinate(48.8566, 2.3522, 5000.0);   // Paris
    t.withGeoCoordinate(51.5074, -0.1278, 5000.0);  // London
    CatTokenValidator v;
    PolicyContext london;
    london.client_location = PolicyContext::GeoPoint{51.51, -0.13};
    CHECK_NOTHROW(v.validate(t, london));
    PolicyContext berlin;
    berlin.client_location = PolicyContext::GeoPoint{52.52, 13.405};
    CHECK_THROWS_AS(v.validate(t, berlin), GeographicValidationError);
  }

  TEST_CASE("Builder refuses an out-of-range zone instead of dropping it") {
    CHECK_THROWS_AS(CatToken::builder().geoCoordinate(95.0, 0.0, 10.0),
                    InvalidClaimValueError);
  }
}

TEST_SUITE("Multi-signature policy") {
  TEST_CASE("Every configured signer must have signed by default") {
    CatToken t;
    t.core.iss = "multi";
    auto es = std::make_shared<Es256Algorithm>();
    auto ps_keys = Ps256Algorithm::generateSecureKeyPair();
    auto ps = std::make_shared<Ps256Algorithm>(ps_keys.first, ps_keys.second);

    const auto wire = base64UrlEncode(issueMultiSignedCwt(t, {*es}));

    CHECK(MultiSignedCwtVerifier({es, ps}).verifyBase64(wire).error() ==
          CwtRejection::BadSignature);
    CHECK(MultiSignedCwtVerifier({es, ps}, MultiSignaturePolicy::RequireAny)
              .verifyBase64(wire));
  }

  TEST_CASE("A signature with no key of its algorithm is refused") {
    CatToken t;
    Es256Algorithm es;
    const auto wire = base64UrlEncode(issueMultiSignedCwt(t, {es}));
    auto hmac = std::make_shared<HmacSha256Algorithm>(kMacKey);
    for (auto policy :
         {MultiSignaturePolicy::RequireAll, MultiSignaturePolicy::RequireAny}) {
      CHECK(MultiSignedCwtVerifier({hmac}, policy).verifyBase64(wire).error() ==
            CwtRejection::UnknownKey);
    }
  }
}

TEST_SUITE("Canonical signatures and encodings") {
  TEST_CASE("ECDSA signatures are always low-S") {
    // n/2 for P-256, big-endian.
    const std::vector<uint8_t> half_n = {
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b,
        0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8};
    Es256Algorithm token_signer;
    auto dpop_key = CoseSigningKey::generate(ALG_ES256);
    const std::vector<uint8_t> msg = {1, 2, 3};
    for (int i = 0; i < 64; ++i) {
      for (const auto& sig : {token_signer.sign(msg), dpop_key.sign(msg)}) {
        REQUIRE(sig.size() == 64);
        const bool low_s = !std::lexicographical_compare(
            half_n.begin(), half_n.end(), sig.begin() + 32, sig.end());
        CHECK(low_s);
      }
    }
  }

  TEST_CASE("base64url accepts only the canonical form") {
    CHECK(base64UrlDecode("QQ") == std::vector<uint8_t>{0x41});
    CHECK(base64UrlDecode("QQ==") == std::vector<uint8_t>{0x41});
    CHECK_THROWS_AS(base64UrlDecode("QR"), InvalidBase64Error);   // stray bits
    CHECK_THROWS_AS(base64UrlDecode("QQ="), InvalidBase64Error);  // short pad
    CHECK_THROWS_AS(base64UrlDecode("Q"), InvalidBase64Error);    // 1 mod 4
    CHECK_THROWS_AS(base64UrlDecode("QUJD="), InvalidBase64Error);
  }
}

TEST_SUITE("request_time sanity") {
  TEST_CASE("A stale or future request_time is refused when bounded") {
    CatToken t;
    t.core.exp = nowS() + 600;
    CatTokenValidator v;
    PolicyContext c;
    c.request_time = Clock::now() - std::chrono::hours(2);
    CHECK_NOTHROW(v.validate(t, c));  // unbounded by default
    v.withRequestTimeTolerance(60s);
    CHECK_THROWS_AS(v.validate(t, c), InvalidClaimValueError);
    c.request_time = Clock::now() + std::chrono::hours(2);
    CHECK_THROWS_AS(v.validate(t, c), InvalidClaimValueError);
    c.request_time = Clock::now() - 5s;
    CHECK_NOTHROW(v.validate(t, c));
  }
}

TEST_SUITE("Usage state scoping") {
  CatToken replayToken(const char* iss) {
    CatToken t;
    t.core.iss = iss;
    t.core.exp = nowS() + 600;
    t.core.cti = std::vector<uint8_t>{1, 2, 3};
    t.cat.catreplay = CatReplayMode::RejectOnReplay;
    return t;
  }

  TEST_CASE("Same cti from different issuers does not collide") {
    auto usage = std::make_shared<InMemoryUsageState>();
    CatTokenValidator v;
    v.withUsageStateHook(usage);
    PolicyContext c1;
    c1.connection_id = "c1";
    PolicyContext c2;
    c2.connection_id = "c2";
    CHECK_NOTHROW(v.validate(replayToken("https://a"), c1));
    // Issuer B's token with the same cti binds its own connection.
    CHECK_NOTHROW(v.validate(replayToken("https://b"), c2));
    // Revoking A's token leaves B's alone.
    const std::vector<uint8_t> cti = {1, 2, 3};
    REQUIRE(usage->revoke(usageStateKey("https://a", cti)) ==
            RevokeResult::Accepted);
    CHECK_THROWS_AS(v.validate(replayToken("https://a"), c1),
                    ReplayAttackError);
    CHECK_NOTHROW(v.validate(replayToken("https://b"), c2));
  }

  TEST_CASE("Equal connection ids on two relays are different connections") {
    auto shared = std::make_shared<InMemoryUsageState>();
    CatTokenValidator relay_a;
    relay_a.withUsageStateHook(shared).withRelayInstanceId("relay-a");
    CatTokenValidator relay_b;
    relay_b.withUsageStateHook(shared).withRelayInstanceId("relay-b");
    PolicyContext conn;
    conn.connection_id = "7";  // relay-local counter
    auto t = replayToken("https://a");
    CHECK_NOTHROW(relay_a.validate(t, conn));
    CHECK_THROWS_AS(relay_b.validate(t, conn), ReplayAttackError);
    // Validators in one process share the default instance id.
    CatTokenValidator worker1;
    worker1.withUsageStateHook(shared);
    CatTokenValidator worker2;
    worker2.withUsageStateHook(shared);
    auto t2 = replayToken("https://c");
    CHECK_NOTHROW(worker1.validate(t2, conn));
    CHECK_NOTHROW(worker2.validate(t2, conn));
  }
}

TEST_SUITE("revalidate()") {
  TEST_CASE("Single-use and DPoP-bound tokens survive revalidation") {
    auto signer = DpopProofSigner::generate();
    CatToken t;
    t.core.exp = nowS() + 600;
    t.core.cti = std::vector<uint8_t>{7};
    t.cat.catreplay = CatReplayMode::RevokeOnReplay;
    CatConfirmation cnf;
    auto ckt = signer.ckt();
    cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
    t.dpop.cnf = cnf;
    t.withMoqtScope(std::vector<int>{moqt_actions::SUBSCRIBE},
                    MoqtNamespaceMatch::startingWith({"live"}));
    t.withMoqtRevalidationInterval(60s);

    HmacSha256Algorithm key(kMacKey);
    auto bytes = issueCwt(t, key);
    auto decoded = macVerifier().verify(bytes).value().claims;

    auto usage = std::make_shared<InMemoryUsageState>();
    auto dpop = std::make_shared<DpopProofValidator>();
    CatTokenValidator v;
    v.withUsageStateHook(usage).withDpopValidator(dpop).withMoqtRevalidation(
        1s);

    MoqtTrackNamespace ns{"live", "a"};
    const std::string track = "video";
    MoqtRequest req{moqt_actions::SUBSCRIBE, ns.view(), moqtBytes(track)};
    auto proof = signer.createProof(req, bytes);
    PolicyContext admit;
    admit.presented_token = std::span<const uint8_t>(bytes);
    admit.dpop_proof_bytes = std::span<const uint8_t>(proof);
    admit.moqt_action = req.action;
    admit.moqt_namespace = ns.view();
    admit.moqt_track = moqtBytes(track);
    auto validated = v.intoValidated(decoded, admit);
    const auto replay_entries = dpop->replayStore().size();
    const auto usage_entries = usage->size();

    // The stream's own context, without a proof.
    PolicyContext stream = admit;
    stream.dpop_proof_bytes.reset();
    stream.presented_token.reset();
    for (int i = 0; i < 3; ++i) {
      CHECK_NOTHROW(v.revalidate(validated, stream));
    }
    CHECK(dpop->replayStore().size() == replay_entries);
    CHECK(usage->size() == usage_entries);

    // Scope still applies.
    MoqtTrackNamespace other{"vod"};
    auto out_of_scope = stream;
    out_of_scope.moqt_namespace = other.view();
    CHECK(v.tryRevalidate(validated, out_of_scope) ==
          CatErrorCode::INVALID_CLAIM_VALUE);

    // Revocation ends the stream at the next revalidation.
    REQUIRE(usage->revoke(usageStateKey(std::nullopt, *t.core.cti)) ==
            RevokeResult::Accepted);
    CHECK_THROWS_AS(v.revalidate(validated, stream), ReplayAttackError);
  }

  TEST_CASE("Expiry ends the stream at revalidation") {
    CatToken t;
    t.core.exp = nowS() + 10;
    t.withMoqtScope(std::vector<int>{moqt_actions::SETUP});
    CatTokenValidator v;
    PolicyContext c;
    c.moqt_action = moqt_actions::SETUP;
    auto validated = v.intoValidated(t, c);
    c.request_time = Clock::now() + 20s;
    CHECK_THROWS_AS(v.revalidate(validated, c), TokenExpiredError);
  }
}

TEST_SUITE("Issuer-bound keys and the relay preset") {
  TEST_CASE("A key bound to an issuer cannot sign for another") {
    auto key = std::make_shared<HmacSha256Algorithm>(kMacKey);
    auto r = std::make_shared<StaticKeyResolver>();
    r->add("tenant-a", ALG_HMAC256_256, key, {"https://a.example"});
    auto sign = [&](const char* iss) {
      CatToken t;
      t.core.iss = iss;
      return issueCwt(t, *key, {.kid = "tenant-a"});
    };
    const CwtVerifier bound(r);
    CHECK(bound.verify(sign("https://a.example")));
    CHECK(bound.verify(sign("https://b.example")).error() ==
          CwtRejection::IssuerNotAllowed);
    // An unbound key still accepts any issuer.
    auto open = std::make_shared<StaticKeyResolver>();
    open->add("tenant-a", ALG_HMAC256_256, key);
    CHECK(CwtVerifier(open).verify(sign("https://b.example")));
  }

  TEST_CASE("forMoqtRelay requires issuers, audiences and a named action") {
    CHECK_THROWS_AS(CatTokenValidator::forMoqtRelay({}),
                    InvalidClaimValueError);
    MoqtRelayProfile p;
    p.issuers = {"https://issuer.example"};
    p.audiences = {"relay"};
    // The default (fleet) refuses in-memory stores.
    CHECK_THROWS_AS(CatTokenValidator::forMoqtRelay(p),
                    InsufficientBackendCapabilitiesError);
    p.dpop = std::make_shared<DpopProofValidator>();
    CHECK_THROWS_AS(CatTokenValidator::forMoqtRelay(p),
                    InsufficientBackendCapabilitiesError);
    p.deployment = MoqtRelayProfile::Deployment::SingleRelay;
    auto v = CatTokenValidator::forMoqtRelay(p);
    CatToken t;
    t.core.iss = "https://issuer.example";
    t.core.aud = std::vector<std::string>{"relay"};
    t.core.exp = nowS() + 60;
    t.withMoqtScope(std::vector<int>{moqt_actions::SETUP});
    CHECK_THROWS_AS(v.validate(t), MissingRequiredClaimError);
    PolicyContext setup;
    setup.moqt_action = moqt_actions::SETUP;
    CHECK_NOTHROW(v.validate(t, setup));
    t.core.aud = std::vector<std::string>{"elsewhere"};
    CHECK_THROWS_AS(v.validate(t, setup), InvalidAudienceError);
  }
}

#ifdef CATAPULT_ENABLE_JSON
#include "catapult/json_serialization.hpp"

TEST_SUITE("JSON round-trips keep restrictions exact") {
  TEST_CASE("Every catnip form and geo zone survives JSON unchanged") {
    CatToken t;
    t.core.exp = nowS() + 600;
    t.cat.catnip = std::vector<CatNipEntry>{
        CatNipEntry{kRfc9164IPv4Tag, {192, 168, 1, 100}},
        CatNipEntry::prefix(kRfc9164IPv4Tag, {10, 0, 0, 0}, 8),
        CatNipEntry::prefix(
            kRfc9164IPv6Tag,
            {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 32),
        CatNipEntry::asn(64512), CatNipEntry::asnRange(64512, 64768)};
    t.withGeoCoordinate(48.8566, 2.3522, 5000.0);
    t.withGeoCoordinate(51.5074, -0.1278);

    nlohmann::json j;
    json_serialization::to_json(j, t);
    CatToken back;
    json_serialization::from_json(j, back);
    // The CBOR encodings are identical, so no restriction changed.
    CHECK(encodeClaims(back) == encodeClaims(t));
  }

  TEST_CASE("Malformed restriction JSON is rejected, not dropped") {
    auto load = [](const char* text) {
      CatToken t;
      json_serialization::from_json(nlohmann::json::parse(text), t);
      return t;
    };
    CHECK_THROWS(
        load(R"({"cat":{"catnip":[{"tag":52,"value_b64":"wKgBZA"}]}})"));
    CHECK_THROWS(load(
        R"({"cat":{"catnip":[{"kind":"prefix","tag":52,"value_b64":"CgAAAQ","prefix_len":8}]}})"));
    CHECK_THROWS(load(
        R"({"cat":{"catnip":[{"kind":"asn_range","asn_lo":9,"asn_hi":1}]}})"));
    CHECK_THROWS(load(R"({"cat":{"catgeocoord":[{"lat":95,"lon":0}]}})"));
    CHECK_THROWS(load(R"({"cat":{"catgeocoord":[]}})"));
  }

  TEST_CASE("MOQT patterns carry readable text beside their base64") {
    static const uint8_t kNotUtf8[] = {0xff, 0x00};
    CatToken t;
    t.withMoqtScope(std::vector<int>{moqt_actions::PUBLISH},
                    MoqtNamespaceMatch({MoqtBinaryMatch::exact("orgs"),
                                        MoqtBinaryMatch::exact("moqx-demo"),
                                        MoqtBinaryMatch::exact(MoqtBytes{kNotUtf8}),
                                        MoqtBinaryMatch::exact(std::string_view("a\nb"))},
                                       false),
                    MoqtBinaryMatch::prefix(""));
    nlohmann::json j;
    json_serialization::to_json(j, t);
    const auto& scope = j["extended"]["moqt"]["scopes"][0];
    const auto& fields = scope["namespace"]["fields"];
    CHECK(fields[0]["pattern_b64"] == "b3Jncw");
    CHECK(fields[0]["pattern_utf8"] == "orgs");
    CHECK(fields[1]["pattern_utf8"] == "moqx-demo");
    // Bytes that are not UTF-8, or hold control characters, stay base64 only.
    CHECK_FALSE(fields[2].contains("pattern_utf8"));
    CHECK_FALSE(fields[3].contains("pattern_utf8"));
    CHECK(scope["track"]["pattern_utf8"] == "");
    // Still valid JSON: it serializes.
    CHECK_NOTHROW(j.dump());
  }
}
#endif
