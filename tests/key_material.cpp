/**
 * @file key_material.cpp
 * @brief Loading keys from PEM / DER and HKDF-SHA256.
 */

#include "catapult/key_material.hpp"

#include <doctest/doctest.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <memory>
#include <string>
#include <vector>

#include "catapult/cwt.hpp"
#include "catapult/token.hpp"

using namespace catapult;

namespace {

struct PkeyFree {
  void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;

Pkey generate(const char* type, const char* param) {
  if (param) return Pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, type, param));
  if (std::string(type) == "RSA") {
    return Pkey(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048)));
  }
  return Pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, type));
}

std::string pem(EVP_PKEY* k, bool priv) {
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
  REQUIRE(bio);
  REQUIRE((priv ? PEM_write_bio_PrivateKey(bio.get(), k, nullptr, nullptr, 0,
                                           nullptr, nullptr)
                : PEM_write_bio_PUBKEY(bio.get(), k)) == 1);
  char* data = nullptr;
  const long len = BIO_get_mem_data(bio.get(), &data);
  return std::string(data, static_cast<size_t>(len));
}

std::vector<uint8_t> der(EVP_PKEY* k, bool priv) {
  unsigned char* buf = nullptr;
  const int len = priv ? i2d_PrivateKey(k, &buf) : i2d_PUBKEY(k, &buf);
  REQUIRE(len > 0);
  std::vector<uint8_t> out(buf, buf + len);
  OPENSSL_free(buf);
  return out;
}

std::vector<uint8_t> fromHex(std::string_view h) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < h.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(
        std::stoi(std::string(h.substr(i, 2)), nullptr, 16)));
  }
  return out;
}

}  // namespace

TEST_SUITE("KeyMaterial") {
  TEST_CASE("Key type decides the algorithm, from PEM or DER") {
    struct Case {
      const char* type;
      const char* param;
      int64_t alg;
    };
    for (const Case c :
         {Case{"EC", "P-256", ALG_ES256}, Case{"EC", "P-384", ALG_ES384},
          Case{"ED25519", nullptr, ALG_EDDSA},
          Case{"RSA", nullptr, ALG_PS256}}) {
      CAPTURE(c.alg);
      Pkey k = generate(c.type, c.param);
      REQUIRE(k);
      const auto priv_pem = KeyMaterial::parse(pem(k.get(), true));
      CHECK(priv_pem.alg == c.alg);
      CHECK(priv_pem.has_private);
      const auto pub_pem = KeyMaterial::parse(pem(k.get(), false));
      CHECK(pub_pem.alg == c.alg);
      CHECK_FALSE(pub_pem.has_private);
      CHECK(pub_pem.public_der == priv_pem.public_der);
      const auto priv_der = KeyMaterial::parse(der(k.get(), true));
      CHECK(priv_der.has_private);
      CHECK(priv_der.public_der == priv_pem.public_der);
      const auto pub_der = KeyMaterial::parse(der(k.get(), false));
      CHECK_FALSE(pub_der.has_private);
    }
  }

  TEST_CASE("A public-only key verifies a token signed with its private key") {
    for (const char* curve : {"P-256", "RSA"}) {
      CAPTURE(curve);
      Pkey k = std::string(curve) == "RSA" ? generate("RSA", nullptr)
                                           : generate("EC", curve);
      const auto signer = KeyMaterial::parse(pem(k.get(), true));
      const auto verifier = KeyMaterial::parse(pem(k.get(), false));
      auto token = CatToken::builder()
                       .issuer("auth.example")
                       .expiresIn(std::chrono::minutes(5))
                       .build();
      const auto bytes = issueCwt(token, *signer.tokenAlgorithm());
      const auto cwt =
          CwtVerifier(std::shared_ptr<const CryptographicAlgorithm>(
                          verifier.tokenAlgorithm()))
              .verify(bytes);
      REQUIRE(cwt);
      CHECK(cwt->claims.core.iss == "auth.example");
      CHECK(cwt->alg == signer.alg);
    }
  }

  TEST_CASE("Token and DPoP keys are refused for the wrong use") {
    Pkey p384 = generate("EC", "P-384");
    const auto es384 = KeyMaterial::parse(pem(p384.get(), true));
    CHECK_THROWS_AS((void)es384.tokenAlgorithm(), CryptoError);
    CHECK_NOTHROW((void)es384.dpopSigningKey());

    Pkey rsa = generate("RSA", nullptr);
    CHECK_THROWS_AS(
        (void)KeyMaterial::parse(pem(rsa.get(), true)).dpopSigningKey(),
        CryptoError);
    Pkey p256 = generate("EC", "P-256");
    CHECK_THROWS_AS(
        (void)KeyMaterial::parse(pem(p256.get(), false)).dpopSigningKey(),
        CryptoError);  // public only
  }

  TEST_CASE("cnf thumbprints from a public key match the signer's") {
    for (const char* type : {"P-256", "ED25519"}) {
      CAPTURE(type);
      Pkey k = std::string(type) == "ED25519" ? generate("ED25519", nullptr)
                                              : generate("EC", type);
      const auto signing =
          KeyMaterial::parse(pem(k.get(), true)).dpopSigningKey();
      const auto pub = KeyMaterial::parse(pem(k.get(), false)).cosePublicKey();
      CHECK(pub.thumbprint() == signing.publicKey().thumbprint());
      CHECK(pub.jwkThumbprint() == signing.publicKey().jwkThumbprint());
    }
  }

  TEST_CASE("Encrypted, unsupported and garbage input is refused") {
    CHECK_THROWS_AS(KeyMaterial::parse(std::string_view(
                        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n"
                        "-----END ENCRYPTED PRIVATE KEY-----\n")),
                    CryptoError);
    CHECK_THROWS_AS(KeyMaterial::parse(
                        std::string_view("-----BEGIN PUBLIC KEY-----\ngarbage\n"
                                         "-----END PUBLIC KEY-----\n")),
                    CryptoError);
    CHECK_THROWS_AS(KeyMaterial::parse(std::string_view("not a key")),
                    CryptoError);
    Pkey p521 = generate("EC", "P-521");
    CHECK_THROWS_AS(KeyMaterial::parse(pem(p521.get(), true)), CryptoError);
    CHECK_THROWS_AS(KeyMaterial::readFile("/nonexistent/key.pem"), CryptoError);
  }
}

TEST_SUITE("HKDF-SHA256") {
  TEST_CASE("RFC 5869 test case 1") {
    const std::vector<uint8_t> ikm(22, 0x0b);
    const auto salt = fromHex("000102030405060708090a0b0c");
    const auto info = fromHex("f0f1f2f3f4f5f6f7f8f9");
    const auto okm =
        hkdfSha256(ikm,
                   std::string_view(reinterpret_cast<const char*>(salt.data()),
                                    salt.size()),
                   std::string_view(reinterpret_cast<const char*>(info.data()),
                                    info.size()),
                   42);
    CHECK(std::vector<uint8_t>(okm.begin(), okm.end()) ==
          fromHex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4"
                  "c5bf34007208d5b887185865"));
  }

  TEST_CASE("Length bounds") {
    const std::vector<uint8_t> ikm(16, 1);
    CHECK(hkdfSha256(ikm, "s", "i").size() == 32);
    CHECK_THROWS_AS((void)hkdfSha256(ikm, "s", "i", 0), CryptoError);
    CHECK_THROWS_AS((void)hkdfSha256(ikm, "s", "i", 255 * 32 + 1), CryptoError);
  }
}
