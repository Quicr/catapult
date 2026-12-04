#include "catapult/cwt.hpp"

#include <cbor.h>
#include <doctest/doctest.h>

#include "catapult/crypto.hpp"

using namespace catapult;

namespace {

// Build a POR structure that matches the shape used by the encoder.
CatProofOfPossession makePor() {
  CatProofOfPossession por;
  por.probability = 0.5;
  por.identifier = {0xDE, 0xAD, 0xBE, 0xEF};
  return por;
}

CatUriMatchMap makeCatu() {
  CatUriMatchMap m;
  m.components[3] = UriComponentMatch{UriMatchType::Prefix,
                                      {'/', 'a', 'p', 'i'}};
  return m;
}

}  // namespace

auto createTestToken() {
  return CatToken()
      .withIssuer("https://example.com")
      .withAudience({"https://api.example.com"})
      .withCwtIdString("test-payload")
      .withVersion(1)
      .withUriMatch(makeCatu())
      .withReplayProtection(CatReplayMode::RejectOnReplay)
      .withProofOfPossession(makePor())
      .withGeoCoordinate(51.5074, -0.1278)
      .withGeohash(GeohashClaimValue{std::string{"gcpvj"}});
}

TEST_CASE("CwtConstruction") {
  auto token = createTestToken();
  Cwt cwt(ALG_ES256, token);

  CHECK(cwt.header.alg == ALG_ES256);
  CHECK(cwt.header.typ == "CAT");
  CHECK_FALSE(cwt.header.kid.has_value());
  CHECK(cwt.payload.core.iss == token.core.iss);
  CHECK(cwt.payload.cat.catv == token.cat.catv);
}

TEST_CASE("CwtWithKeyId") {
  auto token = createTestToken();
  Cwt cwt(ALG_HMAC256_256, token);
  cwt.withKeyId("test-key-id");

  CHECK(cwt.header.kid == "test-key-id");
}

TEST_CASE("CwtHeaderTypes") {
  // Issued tokens carry typ "CAT" unless told otherwise; a header read
  // back holds only what the token carries.
  const CwtIssueOptions options;
  CHECK(options.typ == "CAT");
  CHECK_FALSE(options.kid.has_value());

  const CwtHeader header;
  CHECK(header.alg == 0);
  CHECK_FALSE(header.kid.has_value());
  CHECK_FALSE(header.typ.has_value());
}

TEST_CASE("PayloadEncoding") {
  auto token = createTestToken();
  Cwt cwt(ALG_HMAC256_256, token);

  REQUIRE_NOTHROW({
    auto encoded = cwt.encodePayload();
    CHECK_FALSE(encoded.empty());
  });

  CatToken emptyToken;
  Cwt emptyCwt(ALG_ES256, emptyToken);
  REQUIRE_NOTHROW({
    auto emptyEncoded = emptyCwt.encodePayload();
    CHECK_FALSE(emptyEncoded.empty());
  });
}

TEST_CASE("PayloadDecoding") {
  auto token = createTestToken();
  Cwt cwt(ALG_HMAC256_256, token);

  auto encoded = cwt.encodePayload();
  auto decoded = Cwt::decodePayload(encoded);

  CHECK(decoded.core.iss == token.core.iss);
  CHECK(decoded.core.aud == token.core.aud);
  CHECK(decoded.core.cti == token.core.cti);
  CHECK(decoded.cat.catv == token.cat.catv);
  CHECK(decoded.cat.catreplay == token.cat.catreplay);
  REQUIRE(decoded.cat.geohash.has_value());
  CHECK(decoded.cat.geohash->isString());
  CHECK(decoded.cat.geohash->asString() == "gcpvj");

  CatToken emptyToken;
  Cwt emptyCwt(ALG_ES256, emptyToken);
  auto emptyEncoded = emptyCwt.encodePayload();
  auto emptyDecoded = Cwt::decodePayload(emptyEncoded);

  CHECK_FALSE(emptyDecoded.core.iss.has_value());
  CHECK_FALSE(emptyDecoded.core.aud.has_value());
  CHECK_FALSE(emptyDecoded.core.cti.has_value());
  CHECK_FALSE(emptyDecoded.cat.catv.has_value());
}

TEST_CASE("PayloadDecodingInvalidCbor") {
  std::vector<uint8_t> invalidData = {0xFF, 0xFF, 0xFF};
  CHECK_THROWS_AS(Cwt::decodePayload(invalidData), InvalidCborError);
}

TEST_CASE("PayloadDecodingNonMapCbor") {
  std::vector<uint8_t> arrayData = {0x83, 0x01, 0x02, 0x03};
  CHECK_THROWS_AS(Cwt::decodePayload(arrayData), InvalidTokenFormatError);
}

TEST_CASE("RoundtripEncodingDecoding") {
  auto originalToken = CatToken()
                           .withIssuer("https://test.com")
                           .withAudience({"api1", "api2"})
                           .withCwtIdString("test-id-123")
                           .withVersion(1)
                           .withUriMatch(makeCatu())
                           .withGeoCoordinate(40.7128, -74.0060)
                           .withGeohash(GeohashClaimValue{std::string{"dr5reg"}})
                           .withReplayProtection(CatReplayMode::RejectOnReplay)
                           .withProofOfPossession(makePor());

  Cwt cwt(ALG_ES256, originalToken);

  auto encoded1 = cwt.encodePayload();
  auto decoded1 = Cwt::decodePayload(encoded1);

  Cwt cwt2(ALG_ES256, decoded1);
  auto encoded2 = cwt2.encodePayload();
  auto decoded2 = Cwt::decodePayload(encoded2);

  CHECK(decoded1.core.iss == decoded2.core.iss);
  CHECK(decoded1.core.aud == decoded2.core.aud);
  CHECK(decoded1.core.cti == decoded2.core.cti);
  CHECK(decoded1.cat.catv == decoded2.cat.catv);
  CHECK(decoded1.cat.catreplay == decoded2.cat.catreplay);
}

TEST_CASE("PayloadValidation") {
  auto token = createTestToken();
  Cwt cwt(ALG_HMAC256_256, token);
  auto encoded = cwt.encodePayload();

  struct cbor_load_result result;
  cbor_item_t* item = cbor_load(encoded.data(), encoded.size(), &result);

  REQUIRE(result.error.code == CBOR_ERR_NONE);
  REQUIRE(cbor_isa_map(item));

  struct cbor_pair* pairs = cbor_map_handle(item);
  size_t map_size = cbor_map_size(item);
  bool found_iss = false, found_aud = false, found_cti = false;

  for (size_t i = 0; i < map_size; i++) {
    if (cbor_isa_uint(pairs[i].key)) {
      uint64_t claim_id = cbor_get_int(pairs[i].key);
      cbor_item_t* value = pairs[i].value;

      switch (claim_id) {
        case CLAIM_ISS:
          found_iss = cbor_isa_string(value);
          break;
        case CLAIM_AUD:
          found_aud = cbor_isa_array(value);
          if (cbor_isa_array(value)) {
            size_t aud_size = cbor_array_size(value);
            cbor_item_t** aud_items = cbor_array_handle(value);
            for (size_t j = 0; j < aud_size; j++) {
              CHECK(cbor_isa_string(aud_items[j]));
            }
          }
          break;
        case CLAIM_CTI:
          // CTA-5007-B / RFC 8392 §3.1.7: cti is a byte string.
          found_cti = cbor_isa_bytestring(value);
          break;
        case CLAIM_CATREPLAY:
        case CLAIM_CATV:
          CHECK(cbor_isa_uint(value));
          break;
        case CLAIM_GEOHASH:
          CHECK((cbor_isa_string(value) || cbor_isa_array(value)));
          break;
        case CLAIM_CATU:
          CHECK(cbor_isa_map(value));
          break;
        case CLAIM_CATPOR:
          CHECK(cbor_isa_array(value));
          break;
        case CLAIM_CATGEOCOORD:
          // CTA-5007-B: an array of zones, each [lat, lon, ?radius].
          CHECK(cbor_isa_array(value));
          if (cbor_isa_array(value)) {
            REQUIRE(cbor_array_size(value) >= 1);
            cbor_item_t* zone = cbor_array_handle(value)[0];
            CHECK(cbor_isa_array(zone));
            CHECK(cbor_array_size(zone) >= 2);
            CHECK(cbor_array_size(zone) <= 3);
          }
          break;
      }
    }
  }

  CHECK(found_iss);
  CHECK(found_aud);
  CHECK(found_cti);

  cbor_decref(&item);
}

// C-01: catv is closed at version 1; higher/lower values MUST be rejected so
// a future-version producer cannot pass a token past a validator that has no
// semantics for that version.
TEST_CASE("CatvRejectsUnsupportedVersion") {
  auto token = CatToken().withIssuer("https://test.com").withVersion(2);
  Cwt cwt(ALG_HMAC256_256, token);
  auto encoded = cwt.encodePayload();
  CHECK_THROWS_AS(Cwt::decodePayload(encoded), InvalidClaimValueError);
}

// C-01: catgeoiso3166 wire shape (alpha-2 / alpha-3 / numeric-3). Reject any
// free-form label so the geographic gate isn't bypassable by a garbage code
// that happens to survive a string decode.
TEST_CASE("CatgeoIso3166RejectsMalformedCodes") {
  auto make = [](std::vector<std::string> codes) {
    auto token = CatToken().withIssuer("https://test.com").withVersion(1);
    token.cat.catgeoiso3166 = std::move(codes);
    Cwt cwt(ALG_HMAC256_256, token);
    return cwt.encodePayload();
  };

  // Lowercase alpha-2 — rejected.
  CHECK_THROWS_AS(Cwt::decodePayload(make({"us"})), InvalidClaimValueError);
  // Length 4 — rejected.
  CHECK_THROWS_AS(Cwt::decodePayload(make({"USAA"})), InvalidClaimValueError);
  // Digits with alpha in a 3-char code — rejected.
  CHECK_THROWS_AS(Cwt::decodePayload(make({"U1S"})), InvalidClaimValueError);
  // Well-formed shapes accepted.
  REQUIRE_NOTHROW(Cwt::decodePayload(make({"US", "USA", "840"})));
}

// C-01: cnf.jkt is a 32-byte SHA-256 JWK thumbprint (RFC 7638). A shorter or
// longer thumbprint cannot bind a proof of possession — reject at decode
// rather than accept a bogus binding.
TEST_CASE("CnfJktMustBe32Bytes") {
  auto make = [](std::vector<uint8_t> jkt) {
    auto token = CatToken().withIssuer("https://test.com").withVersion(1);
    CatConfirmation cnf;
    cnf.jkt = std::move(jkt);
    token.dpop.cnf = cnf;
    Cwt cwt(ALG_HMAC256_256, token);
    return cwt.encodePayload();
  };

  std::vector<uint8_t> short_jkt(20, 0xAA);
  CHECK_THROWS_AS(Cwt::decodePayload(make(short_jkt)),
                  InvalidClaimValueError);
  std::vector<uint8_t> long_jkt(48, 0xAA);
  CHECK_THROWS_AS(Cwt::decodePayload(make(long_jkt)),
                  InvalidClaimValueError);
  std::vector<uint8_t> good_jkt(32, 0xAA);
  REQUIRE_NOTHROW(Cwt::decodePayload(make(good_jkt)));
}

// C-01: catdpop is a CBOR map with integer labels 0 (window_seconds, uint)
// and 1 (honor_jti, bool). A malformed subfield is a fail-closed condition:
// silently dropping it would fall back to the caller's defaults and defeat
// the issuer's override.
TEST_CASE("CatdpopFailsClosedOnMalformedSubfields") {
  // Well-formed catdpop round-trips.
  {
    auto token = CatToken().withIssuer("https://test.com").withVersion(1);
    CatDpopSettings dpop;
    dpop.window_seconds = 60;
    dpop.honor_jti = true;
    token.dpop.catdpop = dpop;
    CatConfirmation cnf;
    cnf.ckt = std::vector<uint8_t>(32, 0x11);
    token.dpop.cnf = cnf;
    Cwt cwt(ALG_HMAC256_256, token);
    auto encoded = cwt.encodePayload();
    auto decoded = Cwt::decodePayload(encoded);
    REQUIRE(decoded.dpop.catdpop.has_value());
    CHECK(decoded.dpop.catdpop->window_seconds == 60);
    CHECK(decoded.dpop.catdpop->honor_jti == true);
  }

  // Directly craft a catdpop with a text-string label — decoder must reject.
  {
    // Payload: { 321: { "bad": 60 } }  — catdpop (id 321 = 0x141) with a
    // text-string key inside its inner map.
    // a1               map(1)
    //   19 01 41       uint 321  (claim id catdpop)
    //   a1             map(1)
    //     63 62 61 64  tstr(3) "bad"
    //     18 3c        uint 60
    std::vector<uint8_t> payload = {0xa1, 0x19, 0x01, 0x41, 0xa1, 0x63,
                                    'b',  'a',  'd',  0x18, 0x3c};
    CHECK_THROWS_AS(Cwt::decodePayload(payload), InvalidClaimValueError);
  }

  // catdpop jti must be 0 or 1 (draft vectors use uints, not bools).
  {
    // { 321: { 1: 2 } }
    std::vector<uint8_t> payload = {0xa1, 0x19, 0x01, 0x41, 0xa1, 0x01, 0x02};
    CHECK_THROWS_AS(Cwt::decodePayload(payload), InvalidClaimValueError);
    // { 321: { 1: "1" } }
    std::vector<uint8_t> text = {0xa1, 0x19, 0x01, 0x41, 0xa1, 0x01, 0x61, '1'};
    CHECK_THROWS_AS(Cwt::decodePayload(text), InvalidClaimValueError);
  }
  {
    // { 8: {5: ckt}, 321: {0: 60, 1: 1} }: `1: 1` is the draft's encoding
    // of "detect replays".
    std::vector<uint8_t> payload = {0xa2, 0x08, 0xa1, 0x05, 0x58, 0x20};
    payload.insert(payload.end(), 32, 0x11);
    for (uint8_t b : {0x19, 0x01, 0x41, 0xa2, 0x00, 0x18, 0x3c, 0x01, 0x01}) {
      payload.push_back(b);
    }
    auto token = Cwt::decodePayload(payload);
    REQUIRE(token.dpop.catdpop.has_value());
    CHECK(token.dpop.catdpop->honor_jti == true);

    // Same without cnf, without a window, or with an unknown setting.
    std::vector<uint8_t> no_cnf = {0xa1, 0x19, 0x01, 0x41, 0xa2,
                                   0x00, 0x18, 0x3c, 0x01, 0x01};
    CHECK_THROWS_AS(Cwt::decodePayload(no_cnf), InvalidClaimValueError);
    std::vector<uint8_t> no_window = {0xa1, 0x19, 0x01, 0x41, 0xa1, 0x01, 0x01};
    CHECK_THROWS_AS(Cwt::decodePayload(no_window), InvalidClaimValueError);
    std::vector<uint8_t> unknown = {0xa1, 0x19, 0x01, 0x41, 0xa2,
                                    0x00, 0x18, 0x3c, 0x07, 0x01};
    CHECK_THROWS_AS(Cwt::decodePayload(unknown), InvalidClaimValueError);
  }
}
