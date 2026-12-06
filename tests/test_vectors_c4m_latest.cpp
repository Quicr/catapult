// Appendix A test vectors from the latest draft-ietf-moq-c4m (moq-wg/CAT-4-MOQT
// main @ 55d8a2e), extracted verbatim into
// tests/test_data/c4m_draft_latest_vectors.json. Every assertion here is
// anchored to bytes the draft publishes.
#include <doctest/doctest.h>
#include <nlohmann/json.hpp>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>

#include <chrono>
#include <fstream>
#include <string>
#include <vector>

#include "catapult/base64.hpp"
#include "catapult/cose_key.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/error.hpp"
#include "catapult/token.hpp"
#include "catapult/validator.hpp"
#include "test_support.hpp"

using namespace catapult;
using json = nlohmann::json;

namespace {

std::vector<uint8_t> hexToBytes(const std::string& hex) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

const json& vectors() {
  static const json j = [] {
    std::ifstream f(std::string(TEST_DATA_DIR) + "/c4m_draft_latest_vectors.json");
    REQUIRE_MESSAGE(f.is_open(), "cannot open c4m_draft_latest_vectors.json");
    json parsed;
    f >> parsed;
    return parsed;
  }();
  return j;
}

const json& byId(const char* section, const std::string& id) {
  for (const auto& v : vectors()["vectors"][section]) {
    if (v["id"] == id) return v;
  }
  FAIL("missing vector " << id);
  static json none;
  return none;
}

std::vector<uint8_t> derPublicKey(const std::vector<uint8_t>& x,
                                  const std::vector<uint8_t>& y) {
  std::vector<uint8_t> point{0x04};
  point.insert(point.end(), x.begin(), x.end());
  point.insert(point.end(), y.begin(), y.end());
  OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0);
  OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point.data(),
                                   point.size());
  OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY* pkey = nullptr;
  EVP_PKEY_fromdata_init(ctx);
  EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
  unsigned char* der = nullptr;
  int len = i2d_PUBKEY(pkey, &der);
  std::vector<uint8_t> out(der, der + len);
  OPENSSL_free(der);
  EVP_PKEY_free(pkey);
  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  return out;
}

std::vector<uint8_t> stdHmacKey() {
  return hexToBytes(vectors()["keys"]["hmac_sha256"].get<std::string>());
}

PolicyContext at(int64_t t) {
  PolicyContext ctx;
  ctx.request_time =
      std::chrono::system_clock::time_point(std::chrono::seconds(t));
  return ctx;
}

}  // namespace

TEST_SUITE("draft-ietf-moq-c4m latest: Appendix A") {
  TEST_CASE("CBOR encoding vectors decode") {
    CHECK(decodeClaims(hexToBytes(
              byId("cbor_encoding", "cbor_issuer_only")["payload_cbor_hex"]))
              .core.iss == "https://auth.example.com");
    auto core = decodeClaims(
        hexToBytes(byId("cbor_encoding", "cbor_core_claims")["payload_cbor_hex"]));
    CHECK(core.core.exp == 1700086400);
    CHECK(core.core.nbf == 1700000000);
    auto both = decodeClaims(hexToBytes(
        byId("cbor_encoding", "cbor_catu_with_moqt")["payload_cbor_hex"]));
    REQUIRE(both.cat.catu.has_value());
    REQUIRE(both.extended.hasMoqtClaims());
    MoqtTrackNamespace vod{"example.com", "vod"};
    CHECK(both.extended.moqt->isAuthorized(moqt_actions::SUBSCRIBE, vod.view(),
                                           moqtBytes("x")));
    CHECK(both.extended.moqt->isAuthorized(moqt_actions::FETCH, vod.view(),
                                           moqtBytes("x")));
    CHECK_FALSE(both.extended.moqt->isAuthorized(moqt_actions::PUBLISH,
                                                 vod.view(), moqtBytes("x")));
    auto alpn = decodeClaims(
        hexToBytes(byId("cbor_encoding", "cbor_alpn")["payload_cbor_hex"]));
    REQUIRE(alpn.cat.catalpn.has_value());
  }

  TEST_CASE("Token structure vectors verify and re-encode byte-for-byte") {
    HmacSha256Algorithm hmac(stdHmacKey());
    for (const char* id : {"token_hmac_minimal", "token_hmac_full"}) {
      CAPTURE(id);
      const auto& v = byId("token_structure", id);
      auto bytes = base64UrlDecode(v["cose_b64"].get<std::string>());
      CHECK(bytes == hexToBytes(v["cose_hex"]));
      auto cwt = test::verifyWith(hmac, bytes).value();
      CHECK(cwt.claims.core.iss.has_value());
    }
    const auto& es = byId("token_structure", "token_es256");
    Es256Algorithm verifier(
        derPublicKey(hexToBytes(es["public_key_x_hex"]),
                     hexToBytes(es["public_key_y_hex"])));
    auto cwt = test::verifyWith(
                   verifier, base64UrlDecode(es["cose_b64"].get<std::string>()))
                   .value();
    CHECK(cwt.claims.core.nbf == 1700000000);
  }

  TEST_CASE("DPoP binding vectors carry cnf.jkt and catdpop") {
    HmacSha256Algorithm hmac(stdHmacKey());
    for (const char* id : {"dpop_jwk_binding", "dpop_no_jti"}) {
      CAPTURE(id);
      const auto& v = byId("dpop_binding", id);
      auto token = test::verifyWith(hmac, hexToBytes(v["cose_hex"]))->claims;
      REQUIRE(token.dpop.cnf.has_value());
      CHECK(token.dpop.cnf->jkt == hexToBytes(v["dpop"]["cnf_jkt_hex"]));
      REQUIRE(token.dpop.catdpop.has_value());
      CHECK(token.dpop.catdpop->window_seconds == v["dpop"]["window_seconds"]);
      CHECK(token.dpop.catdpop->honor_jti == v["dpop"]["honor_jti"].get<bool>());
    }

    // ES256 token whose jkt is the RFC 7638 thumbprint of the test key.
    const auto& v = byId("dpop_binding", "dpop_es256_real_binding");
    auto x = hexToBytes(v["public_key_x_hex"]);
    auto y = hexToBytes(v["public_key_y_hex"]);
    Es256Algorithm verifier(derPublicKey(x, y));
    auto token = test::verifyWith(verifier, hexToBytes(v["cose_hex"]))->claims;
    CHECK_FALSE(token.dpop.catdpop->honor_jti.has_value());
    CHECK(token.dpop.catdpop->window_seconds == 120);
    CosePublicKey key;
    key.kty = cose_kty::EC2;
    key.crv = cose_crv::P256;
    key.x = x;
    key.y = y;
    auto jkt = key.jwkThumbprint();
    CHECK(token.dpop.cnf->jkt == std::vector<uint8_t>(jkt.begin(), jkt.end()));
    // §"DPoP Proof" example: the same key's RFC 9679 thumbprint.
    auto ckt = key.thumbprint();
    CHECK(std::vector<uint8_t>(ckt.begin(), ckt.end()) ==
          hexToBytes("750ca40795ab23e51a75dc76fa12c052f6f6c57ba8a732337b91f096592b6ef6"));
  }

  TEST_CASE("MOQT scope vectors: decode, MAC, authorization tests") {
    HmacSha256Algorithm hmac(stdHmacKey());
    for (const auto& v : vectors()["vectors"]["moqt_scopes"]) {
      const std::string id = v["id"];
      CAPTURE(id);
      auto payload = decodeClaims(hexToBytes(v["payload_cbor_hex"]));
      auto token = test::verifyWith(hmac, hexToBytes(v["cose_hex"]))->claims;
      REQUIRE(token.extended.hasMoqtClaims());
      CHECK(*token.extended.moqt == *payload.extended.moqt);
      CHECK(token.extended.moqt->getScopeCount() == v["moqt_scopes"].size());
      // Our encoder reproduces the draft's bytes exactly.
      CHECK(encodeClaims(token) ==
            hexToBytes(v["payload_cbor_hex"]));
      if (v.contains("moqt_reval")) {
        CHECK(token.extended.moqt_reval ==
              std::chrono::milliseconds(
                  static_cast<int64_t>(v["moqt_reval"].get<double>() * 1000)));
      }

      for (const auto& t : v["authorization_tests"]) {
        const int action = t["action"];
        CAPTURE(action);
        std::vector<std::vector<uint8_t>> fields;
        for (const auto& f : t["namespace"]) {
          const std::string s = f;
          fields.emplace_back(s.begin(), s.end());
        }
        MoqtTrackNamespace ns(std::move(fields));
        const std::string track = t["track"];
        // The draft's own matching, which is namespace-only for namespace
        // actions (catapult's default is stricter).
        const bool got = token.extended.moqt->isAuthorized(
            action, ns.view(), moqtBytes(track),
            /*strict_namespace_actions=*/false);
        if (id == "moqt_admin_wildcard" && action == 0) {
          // This vector predates the action renumbering (it still lists
          // ClientSetup = 0). 0 is not an action in the current table, so
          // it authorizes nothing.
          CHECK_FALSE(got);
          continue;
        }
        CHECK(got == t["expected"].get<bool>());
      }
    }
  }

  TEST_CASE("Composite vectors use key 0, which a verifier must not parse") {
    for (const auto& v : vectors()["vectors"]["composite"]) {
      CAPTURE(v["id"].get<std::string>());
      CHECK_THROWS(decodeClaims(hexToBytes(v["payload_cbor_hex"])));
    }
  }

  TEST_CASE("Validation vectors reach the expected outcome at reference_time") {
    const auto key = stdHmacKey();
    for (const auto& v : vectors()["vectors"]["validation"]) {
      const std::string id = v["id"];
      CAPTURE(id);
      const auto& val = v["validation"];
      auto bytes = base64UrlDecode(v["token"].get<std::string>());
      const std::string expected =
          val.value("expected_error", std::string("valid"));

      if (id == "invalid_algorithm_mismatch") {
        Es256Algorithm es(derPublicKey(
            hexToBytes(vectors()["keys"]["es256_public_key_x"]),
            hexToBytes(vectors()["keys"]["es256_public_key_y"])));
        CHECK(test::verifyWith(es, bytes).error() ==
              CwtRejection::AlgorithmMismatch);
        continue;
      }
      std::vector<uint8_t> verify_key = key;
      if (val.contains("wrong_key_hex")) verify_key = hexToBytes(val["wrong_key_hex"]);
      HmacSha256Algorithm hmac(verify_key);
      if (expected == "SignatureVerificationFailed") {
        CHECK(test::verifyWith(hmac, bytes).error() ==
              CwtRejection::BadSignature);
        continue;
      }

      auto token = test::verifyWith(hmac, bytes)->claims;
      CatTokenValidator validator;
      if (val.contains("expected_issuers")) {
        validator.withExpectedIssuers(val["expected_issuers"]);
      }
      if (val.contains("expected_audiences")) {
        validator.withExpectedAudiences(val["expected_audiences"]);
      }
      const auto ctx = at(val["reference_time"].get<int64_t>());
      if (expected == "valid") {
        CHECK_NOTHROW(validator.validate(token, ctx));
      } else if (expected == "TokenExpired") {
        CHECK_THROWS_AS(validator.validate(token, ctx), TokenExpiredError);
      } else if (expected == "TokenNotYetValid") {
        CHECK_THROWS_AS(validator.validate(token, ctx), TokenNotYetValidError);
      } else if (expected == "InvalidIssuer") {
        CHECK_THROWS_AS(validator.validate(token, ctx), InvalidIssuerError);
      } else if (expected == "InvalidAudience") {
        CHECK_THROWS_AS(validator.validate(token, ctx), InvalidAudienceError);
      } else {
        FAIL("unhandled expectation " << expected);
      }
    }
  }
}
