/**
 * @file dpop.cpp
 * @brief DPoP for MOQT (draft-ietf-moq-c4m §"DPoP for MOQT").
 */

#include <doctest/doctest.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "catapult/cose_key.hpp"
#include "catapult/dpop.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_writer.hpp"

using namespace catapult;
using catapult::internal::CborWriter;
using namespace std::chrono_literals;
using Clock = std::chrono::system_clock;

namespace {

std::vector<uint8_t> hex(std::string_view h) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < h.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16)));
  }
  return out;
}

// Draft Appendix A ES256 test key.
const auto kPriv = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
const auto kX = hex("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
const auto kY = hex("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");

CoseSigningKey specKey() {
  OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
  BIGNUM* d = BN_bin2bn(kPriv.data(), static_cast<int>(kPriv.size()), nullptr);
  std::vector<uint8_t> pub{0x04};
  pub.insert(pub.end(), kX.begin(), kX.end());
  pub.insert(pub.end(), kY.begin(), kY.end());
  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0);
  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d);
  OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size());
  OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY* pkey = nullptr;
  EVP_PKEY_fromdata_init(ctx);
  EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params);
  unsigned char* der = nullptr;
  int len = i2d_PrivateKey(pkey, &der);
  std::vector<uint8_t> der_v(der, der + len);
  OPENSSL_free(der);
  EVP_PKEY_free(pkey);
  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  BN_free(d);
  return CoseSigningKey::fromPrivateKeyDer(ALG_ES256, der_v);
}

const std::vector<uint8_t> kToken = {0xd2, 0x84, 0x01, 0x02, 0x03};

struct Request {
  MoqtTrackNamespace ns{"cdn", "example.com"};
  std::string track = "/sports/live";
  MoqtRequest view(int action = moqt_actions::SUBSCRIBE) const {
    MoqtRequest r;
    r.action = action;
    r.track_namespace = ns.view();
    r.track_name = moqtBytes(track);
    return r;
  }
};

CatConfirmation cktOf(const DpopProofSigner& s) {
  CatConfirmation c;
  auto t = s.ckt();
  c.ckt = std::vector<uint8_t>(t.begin(), t.end());
  return c;
}

CatDpopSettings settings(int64_t window, bool jti) {
  CatDpopSettings d;
  d.window_seconds = window;
  d.honor_jti = jti;
  return d;
}

// Hand-build and sign a proof so malformed shapes can be tested.
struct Craft {
  std::function<void(CborWriter&)> protected_hdr;
  std::function<void(CborWriter&)> unprotected = [](CborWriter& w) { w.map(0); };
  std::function<void(CborWriter&)> payload;
};

std::vector<uint8_t> build(const CoseSigningKey& key, const Craft& c) {
  CborWriter ph, pl;
  c.protected_hdr(ph);
  c.payload(pl);
  CborWriter tbs;
  tbs.array(4);
  tbs.text("Signature1");
  tbs.bytes(ph.data());
  tbs.bytes({});
  tbs.bytes(pl.data());
  auto sig = key.sign(tbs.data());
  CborWriter out;
  out.tag(18);
  out.array(4);
  out.bytes(ph.data());
  if (c.unprotected) {
    c.unprotected(out);
  } else {
    out.map(0);
  }
  out.bytes(pl.data());
  out.bytes(sig);
  return out.take();
}

void stdHeader(CborWriter& w, const CoseSigningKey& key, int extra = 0) {
  w.map(3 + extra);
  w.integer(1);
  w.integer(key.algorithm());
  w.integer(14);
  w.map(1);
  w.integer(8);
  w.map(1);
  w.integer(1);
  w.raw(key.publicKey().encode());
  w.integer(16);
  w.text("dpop-proof+cwt");
}

void stdPayload(CborWriter& w, int64_t iat, int extra_actx = 0) {
  uint8_t ath[32];
  SHA256(kToken.data(), kToken.size(), ath);
  w.map(4);
  w.integer(6);
  w.integer(iat);
  w.integer(7);
  w.bytes(moqtBytes("cti-1"));
  w.integer(dpop_labels::ACTX);
  w.map(4 + extra_actx);
  w.integer(0);
  w.text("moqt");
  w.integer(1);
  w.integer(4);
  w.integer(2);
  w.array(2);
  w.bytes(moqtBytes("cdn"));
  w.bytes(moqtBytes("example.com"));
  w.integer(3);
  w.bytes(moqtBytes("/sports/live"));
  if (extra_actx) {
    w.integer(9);
    w.integer(0);
  }
  w.integer(dpop_labels::ATH);
  w.bytes(ath);
}

}  // namespace

TEST_SUITE("COSE_Key") {
  TEST_CASE("Spec test key: RFC 9679 ckt and RFC 7638 jkt") {
    auto key = specKey();
    auto ckt = key.publicKey().thumbprint();
    CHECK(std::vector<uint8_t>(ckt.begin(), ckt.end()) ==
          hex("750ca40795ab23e51a75dc76fa12c052f6f6c57ba8a732337b91f096592b6ef6"));
    auto jkt = key.publicKey().jwkThumbprint();
    CHECK(std::vector<uint8_t>(jkt.begin(), jkt.end()) ==
          hex("0cebf1bc9880748a95588905b79843b42ba75cb174055e3e246bf87fe00b4a6d"));
  }

  TEST_CASE("Encode / decode round-trips for every supported key type") {
    for (int64_t alg : {ALG_ES256, ALG_ES384, ALG_EDDSA, ALG_PS256}) {
      CAPTURE(alg);
      auto key = CoseSigningKey::generate(alg);
      auto decoded = CosePublicKey::decode(key.publicKey().encode());
      CHECK(decoded == key.publicKey());
      CHECK(decoded.supportsAlgorithm(alg));
      auto v = CoseVerifier::create(decoded, alg);
      const std::vector<uint8_t> msg = {1, 2, 3};
      CHECK(v->verify(msg, key.sign(msg)));
      CHECK_FALSE(v->verify(std::vector<uint8_t>{1, 2, 4}, key.sign(msg)));
    }
  }

  TEST_CASE("Rejects private keys, bad sizes, unknown curves and labels") {
    auto pub = specKey().publicKey();
    auto encode = [&](const std::function<void(CborWriter&)>& f) {
      CborWriter w;
      f(w);
      return w.take();
    };
    // d present
    CHECK_THROWS(CosePublicKey::decode(encode([&](CborWriter& w) {
      w.map(5); w.integer(1); w.integer(2); w.integer(-1); w.integer(1);
      w.integer(-2); w.bytes(pub.x); w.integer(-3); w.bytes(pub.y);
      w.integer(-4); w.bytes(pub.x);
    })));
    // short x
    CHECK_THROWS(CosePublicKey::decode(encode([&](CborWriter& w) {
      w.map(4); w.integer(1); w.integer(2); w.integer(-1); w.integer(1);
      w.integer(-2); w.bytes(std::span(pub.x).first(31)); w.integer(-3); w.bytes(pub.y);
    })));
    // P-521
    CHECK_THROWS(CosePublicKey::decode(encode([&](CborWriter& w) {
      w.map(4); w.integer(1); w.integer(2); w.integer(-1); w.integer(3);
      w.integer(-2); w.bytes(pub.x); w.integer(-3); w.bytes(pub.y);
    })));
    // compressed point (bool y)
    CHECK_THROWS(CosePublicKey::decode(encode([&](CborWriter& w) {
      w.map(4); w.integer(1); w.integer(2); w.integer(-1); w.integer(1);
      w.integer(-2); w.bytes(pub.x); w.integer(-3); w.raw(std::vector<uint8_t>{0xf5});
    })));
    // unknown label
    CHECK_THROWS(CosePublicKey::decode(encode([&](CborWriter& w) {
      w.map(5); w.integer(1); w.integer(2); w.integer(-1); w.integer(1);
      w.integer(-2); w.bytes(pub.x); w.integer(-3); w.bytes(pub.y);
      w.integer(-9); w.integer(0);
    })));
    // alg inconsistent with key
    CHECK_THROWS(CosePublicKey::decode(encode([&](CborWriter& w) {
      w.map(5); w.integer(1); w.integer(2); w.integer(3); w.integer(ALG_ES384);
      w.integer(-1); w.integer(1); w.integer(-2); w.bytes(pub.x); w.integer(-3); w.bytes(pub.y);
    })));
  }

  TEST_CASE("Small-order and non-canonical Ed25519 keys are refused") {
    auto encode = [](std::vector<uint8_t> x) {
      CborWriter w;
      w.map(3);
      w.integer(1);
      w.integer(cose_kty::OKP);
      w.integer(-1);
      w.integer(cose_crv::ED25519);
      w.integer(-2);
      w.bytes(x);
      return w.take();
    };
    std::vector<uint8_t> identity(32, 0);
    identity[0] = 1;
    CHECK_THROWS(CosePublicKey::decode(encode(identity)));
    auto with_sign = identity;
    with_sign[31] |= 0x80;  // same point class with the sign bit set
    CHECK_THROWS(CosePublicKey::decode(encode(with_sign)));
    CHECK_THROWS(CosePublicKey::decode(encode(std::vector<uint8_t>(32, 0))));
    auto order8 = hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
    CHECK_THROWS(CosePublicKey::decode(encode(order8)));
    std::vector<uint8_t> p_plus_1(32, 0xff);  // y = p + 1, non-canonical
    p_plus_1[0] = 0xee;
    p_plus_1[31] = 0x7f;
    CHECK_THROWS(CosePublicKey::decode(encode(p_plus_1)));
    // A real key still parses.
    auto real = CoseSigningKey::generate(ALG_EDDSA).publicKey();
    CHECK_NOTHROW(CosePublicKey::decode(real.encode()));
  }

  TEST_CASE("Off-curve point is refused by the verifier") {
    auto pub = specKey().publicKey();
    pub.y.back() ^= 1;
    CHECK_THROWS_AS(CoseVerifier::create(pub, ALG_ES256), CryptoError);
  }

  TEST_CASE("Signing key must match the algorithm") {
    CHECK_THROWS(CoseSigningKey::generate(ALG_HMAC256_256));
  }
}

TEST_SUITE("DPoP proof format") {
  TEST_CASE("Signer output parses back with the draft structure") {
    auto signer = DpopProofSigner(specKey());
    Request req;
    const std::vector<uint8_t> cti = {0xa1, 0xb2};
    auto bytes = signer.createProof(req.view(), kToken,
                                    Clock::time_point(1749999000s), std::span(cti));
    auto proof = DpopProof::parse(bytes);
    CHECK(proof.algorithm() == ALG_ES256);
    CHECK(proof.iat() == 1749999000);
    CHECK(std::vector<uint8_t>(proof.cti().begin(), proof.cti().end()) == cti);
    CHECK(proof.action() == moqt_actions::SUBSCRIBE);
    REQUIRE(proof.trackNamespace());
    CHECK(proof.trackNamespace()->size() == 2);
    CHECK(proof.matchesRequest(req.view()));
    CHECK(proof.key() == signer.publicKey());
    uint8_t ath[32];
    SHA256(kToken.data(), kToken.size(), ath);
    CHECK(std::ranges::equal(proof.ath(), std::span(ath)));
  }

  TEST_CASE("Untagged COSE_Sign1 is accepted") {
    auto key = specKey();
    auto bytes = build(key, {[&](CborWriter& w) { stdHeader(w, key); }, {},
                             [](CborWriter& w) { stdPayload(w, 1); }});
    bytes.erase(bytes.begin());  // drop tag 18
    CHECK_NOTHROW(DpopProof::parse(bytes));
  }

  TEST_CASE("Strict profile rejections") {
    auto key = specKey();
    auto hdr = [&](CborWriter& w) { stdHeader(w, key); };
    auto pl = [](CborWriter& w) { stdPayload(w, 1); };

    SUBCASE("wrong typ") {
      Craft c{[&](CborWriter& w) {
                w.map(3); w.integer(1); w.integer(-7); w.integer(14); w.map(1);
                w.integer(8); w.map(1); w.integer(1); w.raw(key.publicKey().encode());
                w.integer(16); w.text("dpop+jwt");
              }, {}, pl};
      CHECK_THROWS(DpopProof::parse(build(key, c)));
    }
    SUBCASE("crit in protected header") {
      Craft c{[&](CborWriter& w) {
                stdHeader(w, key, 1);
                w.integer(2);
                w.array(0);
              }, {}, pl};
      CHECK_THROWS(DpopProof::parse(build(key, c)));
    }
    SUBCASE("alg in unprotected header") {
      Craft c{hdr, [](CborWriter& w) { w.map(1); w.integer(1); w.integer(-7); }, pl};
      CHECK_THROWS(DpopProof::parse(build(key, c)));
    }
    SUBCASE("unknown actx key") {
      Craft c{hdr, {}, [](CborWriter& w) { stdPayload(w, 1, 1); }};
      CHECK_THROWS(DpopProof::parse(build(key, c)));
    }
    SUBCASE("missing ath") {
      Craft c{hdr, {}, [](CborWriter& w) {
                w.map(1); w.integer(6); w.integer(1);
              }};
      CHECK_THROWS(DpopProof::parse(build(key, c)));
    }
    SUBCASE("kccs with a second confirmation method") {
      Craft c{[&](CborWriter& w) {
                w.map(3); w.integer(1); w.integer(-7); w.integer(14); w.map(1);
                w.integer(8); w.map(2); w.integer(1); w.raw(key.publicKey().encode());
                w.integer(3); w.bytes(moqtBytes("kid"));
                w.integer(16); w.text("dpop-proof+cwt");
              }, {}, pl};
      CHECK_THROWS(DpopProof::parse(build(key, c)));
    }
    SUBCASE("duplicate actx via a wide integer label") {
      Craft c{hdr, {}, [](CborWriter& w) {
                uint8_t ath[32] = {};
                w.map(5);
                w.integer(6); w.integer(1);
                w.integer(7); w.bytes(moqtBytes("c"));
                w.integer(dpop_labels::ACTX);
                w.map(2); w.integer(0); w.text("moqt"); w.integer(1); w.integer(4);
                // the same label again, as a 64-bit negative integer head
                w.raw(std::vector<uint8_t>{0x3b, 0, 0, 0, 0, 0, 1, 0, 2});
                w.map(2); w.integer(0); w.text("moqt"); w.integer(1); w.integer(6);
                w.integer(dpop_labels::ATH); w.bytes(ath);
              }};
      CHECK_THROWS(DpopProof::parse(build(key, c)));
    }
    SUBCASE("oversized proof") {
      std::vector<uint8_t> big(5000, 0);
      CHECK_THROWS(DpopProof::parse(big));
    }
    SUBCASE("trailing bytes") {
      auto b = build(key, {hdr, {}, pl});
      b.push_back(0);
      CHECK_THROWS(DpopProof::parse(b));
    }
  }
}

TEST_SUITE("DPoP relay validation") {
  TEST_CASE("Valid proof is accepted for every supported algorithm") {
    for (int64_t alg : {ALG_ES256, ALG_ES384, ALG_EDDSA}) {
      CAPTURE(alg);
      DpopProofValidator v;
      auto signer = DpopProofSigner::generate(alg);
      Request req;
      auto proof = signer.createProof(req.view(), kToken);
      CHECK(v.validate(proof, kToken, cktOf(signer), settings(300, true),
                       req.view()) == DpopError::Ok);
    }
  }

  TEST_CASE("PS256 only when allowlisted") {
    auto signer = DpopProofSigner::generate(ALG_PS256);
    Request req;
    auto proof = signer.createProof(req.view(), kToken);
    DpopProofValidator strict;
    CHECK(strict.validate(proof, kToken, cktOf(signer), std::nullopt,
                          req.view()) == DpopError::UnsupportedAlgorithm);
    DpopValidatorConfig cfg;
    cfg.allowed_algorithms.push_back(ALG_PS256);
    DpopProofValidator relaxed(cfg);
    CHECK(relaxed.validate(proof, kToken, cktOf(signer), std::nullopt,
                           req.view()) == DpopError::Ok);
  }

  TEST_CASE("Symmetric algorithm cannot be allowlisted") {
    DpopValidatorConfig cfg;
    cfg.allowed_algorithms = {ALG_HMAC256_256};
    DpopProofValidator v(cfg);
    auto signer = DpopProofSigner::generate(ALG_ES256);
    Request req;
    CHECK(v.validate(signer.createProof(req.view(), kToken), kToken,
                     cktOf(signer), std::nullopt, req.view()) ==
          DpopError::UnsupportedAlgorithm);
  }

  TEST_CASE("Key binding via ckt, jkt and COSE_Key") {
    DpopProofValidator v;
    auto signer = DpopProofSigner(specKey());
    auto other = DpopProofSigner::generate();
    Request req;

    CHECK(v.validate(signer.createProof(req.view(), kToken), kToken,
                     cktOf(other), std::nullopt, req.view()) == DpopError::KeyNotBound);

    CatConfirmation jkt;
    jkt.jkt = hex("0cebf1bc9880748a95588905b79843b42ba75cb174055e3e246bf87fe00b4a6d");
    CHECK(v.validate(signer.createProof(req.view(), kToken), kToken, jkt,
                     std::nullopt, req.view()) == DpopError::Ok);

    CatConfirmation ck;
    ck.cose_key = signer.publicKey().encode();
    CHECK(v.validate(signer.createProof(req.view(), kToken), kToken, ck,
                     std::nullopt, req.view()) == DpopError::Ok);

    // Every present method must match.
    CatConfirmation both = cktOf(signer);
    both.jkt = std::vector<uint8_t>(32, 0);
    CHECK(v.validate(signer.createProof(req.view(), kToken), kToken, both,
                     std::nullopt, req.view()) == DpopError::KeyNotBound);

    CatConfirmation kid_only;
    kid_only.kid = std::vector<uint8_t>{1, 2};
    CHECK(v.validate(signer.createProof(req.view(), kToken), kToken, kid_only,
                     std::nullopt, req.view()) == DpopError::UnverifiableBinding);
  }

  TEST_CASE("ath binds the proof to the presented token") {
    DpopProofValidator v;
    auto signer = DpopProofSigner::generate();
    Request req;
    auto proof = signer.createProof(req.view(), kToken);
    std::vector<uint8_t> other_token = kToken;
    other_token.back() ^= 1;
    CHECK(v.validate(proof, other_token, cktOf(signer), std::nullopt,
                     req.view()) == DpopError::TokenHashMismatch);
  }

  TEST_CASE("actx must name exactly the requested action") {
    DpopProofValidator v;
    auto signer = DpopProofSigner::generate();
    Request req;
    auto proof = signer.createProof(req.view(), kToken);
    auto check = [&](const MoqtRequest& r) {
      return v.validate(proof, kToken, cktOf(signer), std::nullopt, r);
    };
    CHECK(check(req.view(moqt_actions::FETCH)) == DpopError::ActionMismatch);

    Request other_track = req;
    other_track.track = "/sports/other";
    CHECK(check(other_track.view()) == DpopError::ActionMismatch);

    Request longer_ns;
    longer_ns.ns = MoqtTrackNamespace{"cdn", "example.com", "x"};
    CHECK(check(longer_ns.view()) == DpopError::ActionMismatch);

    // Same bytes split differently across fields must not match.
    Request resplit;
    resplit.ns = MoqtTrackNamespace{"cdnexample", ".com"};
    CHECK(check(resplit.view()) == DpopError::ActionMismatch);

    MoqtRequest no_track = req.view();
    no_track.track_name.reset();
    CHECK(check(no_track) == DpopError::ActionMismatch);
  }

  TEST_CASE("SETUP proofs carry no namespace or track") {
    DpopProofValidator v;
    auto signer = DpopProofSigner::generate();
    MoqtRequest setup{moqt_actions::SETUP, std::nullopt, std::nullopt};
    auto proof = signer.createProof(setup, kToken);
    CHECK(v.validate(proof, kToken, cktOf(signer), std::nullopt, setup) ==
          DpopError::Ok);
  }

  TEST_CASE("iat window from catdpop, clamped by the relay") {
    DpopValidatorConfig cfg;
    cfg.max_window = 120s;
    cfg.max_future_skew = 5s;
    DpopProofValidator v(cfg);
    auto signer = DpopProofSigner::generate();
    Request req;
    const auto now = Clock::now();
    auto at = [&](std::chrono::seconds offset) {
      return signer.createProof(req.view(), kToken, now + offset);
    };
    auto run = [&](const std::vector<uint8_t>& p, std::optional<CatDpopSettings> s) {
      return v.validate(p, kToken, cktOf(signer), s, req.view(), now);
    };
    CHECK(run(at(-50s), settings(60, false)) == DpopError::Ok);
    CHECK(run(at(-70s), settings(60, false)) == DpopError::IatOutOfWindow);
    // Token asks for 600s; relay caps it at 120s.
    CHECK(run(at(-100s), settings(600, false)) == DpopError::Ok);
    CHECK(run(at(-130s), settings(600, false)) == DpopError::IatOutOfWindow);
    CHECK(run(at(4s), settings(60, false)) == DpopError::Ok);
    CHECK(run(at(10s), settings(60, false)) == DpopError::IatOutOfWindow);
  }

  TEST_CASE("Tampered signature is rejected") {
    DpopProofValidator v;
    auto signer = DpopProofSigner::generate();
    Request req;
    auto proof = signer.createProof(req.view(), kToken);
    proof.back() ^= 1;
    CHECK(v.validate(proof, kToken, cktOf(signer), std::nullopt, req.view()) ==
          DpopError::BadSignature);
  }

  TEST_CASE("Replay detection") {
    Request req;
    auto signer = DpopProofSigner::generate();
    const std::vector<uint8_t> cti = {9, 9, 9};
    auto proof = signer.createProof(req.view(), kToken, Clock::now(), std::span(cti));

    SUBCASE("default config always detects replays") {
      DpopProofValidator v;
      CHECK(v.validate(proof, kToken, cktOf(signer), settings(60, false),
                       req.view()) == DpopError::Ok);
      CHECK(v.validate(proof, kToken, cktOf(signer), settings(60, false),
                       req.view()) == DpopError::Replay);
    }
    SUBCASE("token-directed: catdpop jti=0 disables detection") {
      DpopValidatorConfig cfg;
      cfg.always_detect_replay = false;
      DpopProofValidator v(cfg);
      CHECK(v.validate(proof, kToken, cktOf(signer), settings(60, false),
                       req.view()) == DpopError::Ok);
      CHECK(v.validate(proof, kToken, cktOf(signer), settings(60, false),
                       req.view()) == DpopError::Ok);
      CHECK(v.validate(proof, kToken, cktOf(signer), settings(60, true),
                       req.view()) == DpopError::Ok);
      CHECK(v.validate(proof, kToken, cktOf(signer), settings(60, true),
                       req.view()) == DpopError::Replay);
    }
    SUBCASE("cti is namespaced per key") {
      DpopProofValidator v;
      auto other = DpopProofSigner::generate();
      auto other_proof =
          other.createProof(req.view(), kToken, Clock::now(), std::span(cti));
      CHECK(v.validate(other_proof, kToken, cktOf(other), std::nullopt,
                       req.view()) == DpopError::Ok);
      CHECK(v.validate(proof, kToken, cktOf(signer), std::nullopt, req.view()) ==
            DpopError::Ok);
    }
    SUBCASE("verify() alone records nothing") {
      DpopProofValidator v;
      VerifiedDpopProof out;
      for (int i = 0; i < 3; ++i) {
        CHECK(v.verify(proof, kToken, cktOf(signer), std::nullopt, req.view(),
                       Clock::now(), out) == DpopError::Ok);
      }
      CHECK(v.replayStore().size() == 0);
      CHECK(v.commit(out, Clock::now()) == DpopError::Ok);
      CHECK(v.commit(out, Clock::now()) == DpopError::Replay);
    }
    SUBCASE("replay state lasts for the proof's own window only") {
      auto store = std::make_shared<InMemoryReplayStore>(1024, 1, 128);
      DpopProofValidator v({}, store);
      const auto t0 = Clock::now();
      auto p = signer.createProof(req.view(), kToken, t0, std::span(cti));
      CHECK(v.validate(p, kToken, cktOf(signer), settings(30, true), req.view(),
                       t0) == DpopError::Ok);
      CHECK(v.validate(p, kToken, cktOf(signer), settings(30, true), req.view(),
                       t0 + 29s) == DpopError::Replay);
      // Past iat + window the proof is stale anyway; its entry is gone.
      CHECK(v.validate(p, kToken, cktOf(signer), settings(30, true), req.view(),
                       t0 + 32s) == DpopError::IatOutOfWindow);
      v.purgeExpired(t0 + 32s);
      CHECK(store->size() == 0);
    }
    SUBCASE("exhausted store fails closed") {
      auto store = std::make_shared<InMemoryReplayStore>(1, 1000, 128);
      DpopProofValidator v({}, store);
      CHECK(v.validate(proof, kToken, cktOf(signer), std::nullopt, req.view()) ==
            DpopError::Ok);
      auto p2 = signer.createProof(req.view(), kToken);
      CHECK(v.validate(p2, kToken, cktOf(signer), std::nullopt, req.view()) ==
            DpopError::ReplayStoreExhausted);
    }
  }

  TEST_CASE("Unbound keys never reach the key cache; cache is bounded") {
    DpopValidatorConfig cfg;
    cfg.key_cache_capacity = 16;
    DpopProofValidator v(cfg);
    Request req;
    auto bound = DpopProofSigner::generate();
    for (int i = 0; i < 8; ++i) {
      auto attacker = DpopProofSigner::generate();
      CHECK(v.validate(attacker.createProof(req.view(), kToken), kToken,
                       cktOf(bound), std::nullopt, req.view()) ==
            DpopError::KeyNotBound);
    }
    CHECK(v.keyCacheSize() == 0);
    for (int i = 0; i < 40; ++i) {
      auto s = DpopProofSigner::generate();
      CHECK(v.validate(s.createProof(req.view(), kToken), kToken, cktOf(s),
                       std::nullopt, req.view()) == DpopError::Ok);
    }
    CHECK(v.keyCacheSize() <= 16);
  }

  TEST_CASE("Concurrent validation from many threads") {
    // One key at a rate no real client sends: disable the per-key limit.
    DpopValidatorConfig cfg;
    cfg.per_key_proofs_per_second = 0;
    DpopProofValidator v(cfg);
    auto signer = DpopProofSigner::generate();
    Request req;
    std::atomic<int> ok{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
      threads.emplace_back([&] {
        for (int i = 0; i < 50; ++i) {
          auto p = signer.createProof(req.view(), kToken);
          if (v.validate(p, kToken, cktOf(signer), std::nullopt, req.view()) ==
              DpopError::Ok) {
            ok.fetch_add(1);
          }
        }
      });
    }
    for (auto& t : threads) t.join();
    CHECK(ok.load() == 400);
  }

  TEST_CASE("Per-key rate limit bounds one client's share of the store") {
    DpopValidatorConfig cfg;
    cfg.per_key_proofs_per_second = 10;
    cfg.per_key_burst = 5;
    DpopProofValidator v(cfg);
    auto noisy = DpopProofSigner::generate();
    auto quiet = DpopProofSigner::generate();
    Request req;
    const auto t0 = Clock::now();
    auto send = [&](const DpopProofSigner& s, Clock::time_point at) {
      return v.validate(s.createProof(req.view(), kToken, at), kToken, cktOf(s),
                        std::nullopt, req.view(), at);
    };
    for (int i = 0; i < 5; ++i) CHECK(send(noisy, t0) == DpopError::Ok);
    CHECK(send(noisy, t0) == DpopError::RateLimited);
    // Other keys are unaffected.
    CHECK(send(quiet, t0) == DpopError::Ok);
    // Tokens refill at the configured rate.
    CHECK(send(noisy, t0 + std::chrono::milliseconds(150)) == DpopError::Ok);
    // A rate-limited proof is not recorded in the replay store.
    CHECK(v.replayStore().size() == 7);
  }

  TEST_CASE("Missing or garbage proof bytes") {
    DpopProofValidator v;
    auto signer = DpopProofSigner::generate();
    Request req;
    CHECK(v.validate({}, kToken, cktOf(signer), std::nullopt, req.view()) ==
          DpopError::MissingProof);
    const std::vector<uint8_t> junk = {0xff, 0x00, 0x13};
    CHECK(v.validate(junk, kToken, cktOf(signer), std::nullopt, req.view()) ==
          DpopError::Malformed);
  }
}
