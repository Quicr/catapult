#include "catapult/key_material.hpp"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <fstream>
#include <iterator>
#include <limits>

#include "catapult/error.hpp"

namespace catapult {

namespace {

struct PkeyFree {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct BioFree {
  void operator()(BIO* b) const noexcept { BIO_free(b); }
};
struct KdfCtxFree {
  void operator()(EVP_PKEY_CTX* c) const noexcept { EVP_PKEY_CTX_free(c); }
};
using KeyPkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
using KeyBioPtr = std::unique_ptr<BIO, BioFree>;

int refusePassword(char*, int, int, void*) { return 0; }

int64_t algForKey(EVP_PKEY* pkey) {
  const int id = EVP_PKEY_get_base_id(pkey);
  if (id == EVP_PKEY_RSA || id == EVP_PKEY_RSA_PSS) return ALG_PS256;
  if (id == EVP_PKEY_ED25519) return ALG_EDDSA;
  if (id == EVP_PKEY_EC) {
    char group[64] = {0};
    size_t len = 0;
    if (EVP_PKEY_get_group_name(pkey, group, sizeof(group), &len) == 1) {
      const std::string_view g(group, len);
      if (g == "prime256v1" || g == "P-256") return ALG_ES256;
      if (g == "secp384r1" || g == "P-384") return ALG_ES384;
    }
    throw CryptoError("unsupported EC curve (expected P-256 or P-384)");
  }
  throw CryptoError("unsupported key type (expected EC, RSA or Ed25519)");
}

template <typename Out>
Out derOf(EVP_PKEY* pkey, bool priv) {
  unsigned char* buf = nullptr;
  const int len = priv ? i2d_PrivateKey(pkey, &buf) : i2d_PUBKEY(pkey, &buf);
  if (len <= 0) throw CryptoError("cannot serialize key");
  Out out(buf, buf + len);
  OPENSSL_clear_free(buf, static_cast<size_t>(len));
  return out;
}

}  // namespace

KeyMaterial KeyMaterial::parse(std::span<const uint8_t> data) {
  if (data.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw CryptoError("key too large");
  }
  const std::string_view text(reinterpret_cast<const char*>(data.data()),
                              data.size());
  KeyPkeyPtr pkey;
  bool priv = false;
  if (text.find("-----BEGIN") != std::string_view::npos) {
    if (text.find("ENCRYPTED") != std::string_view::npos) {
      throw CryptoError("encrypted PEM keys are not supported");
    }
    KeyBioPtr bio(BIO_new_mem_buf(data.data(), static_cast<int>(data.size())));
    if (!bio) throw CryptoError("BIO_new_mem_buf failed");
    if (text.find("PRIVATE KEY") != std::string_view::npos) {
      pkey.reset(
          PEM_read_bio_PrivateKey(bio.get(), nullptr, refusePassword, nullptr));
      priv = true;
    } else {
      pkey.reset(
          PEM_read_bio_PUBKEY(bio.get(), nullptr, refusePassword, nullptr));
    }
  } else {
    const unsigned char* p = data.data();
    pkey.reset(d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(data.size())));
    priv = pkey != nullptr;
    if (!pkey) {
      p = data.data();
      pkey.reset(d2i_PUBKEY(nullptr, &p, static_cast<long>(data.size())));
    }
  }
  if (!pkey) {
    throw CryptoError("cannot parse key (expected a PEM or DER key)");
  }
  KeyMaterial k;
  k.alg = algForKey(pkey.get());
  k.has_private = priv;
  if (priv) k.private_der = derOf<SecureVector<uint8_t>>(pkey.get(), true);
  k.public_der = derOf<std::vector<uint8_t>>(pkey.get(), false);
  return k;
}

KeyMaterial KeyMaterial::parse(std::string_view pem_or_der) {
  return parse(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(pem_or_der.data()), pem_or_der.size()));
}

KeyMaterial KeyMaterial::readFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) throw CryptoError("cannot read key file " + path);
  const SecureVector<uint8_t> data((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
  return parse(std::span<const uint8_t>(data.data(), data.size()));
}

std::unique_ptr<CryptographicAlgorithm> KeyMaterial::tokenAlgorithm() const {
  if (alg == ALG_ES256) {
    return has_private
               ? std::make_unique<Es256Algorithm>(private_der, public_der)
               : std::make_unique<Es256Algorithm>(public_der);
  }
  if (alg == ALG_PS256) {
    return has_private
               ? std::make_unique<Ps256Algorithm>(private_der, public_der)
               : std::make_unique<Ps256Algorithm>(public_der);
  }
  throw CryptoError("token keys must be ES256 or PS256");
}

CoseSigningKey KeyMaterial::dpopSigningKey() const {
  if (!has_private) throw CryptoError("a DPoP signing key must be private");
  if (alg != ALG_ES256 && alg != ALG_ES384 && alg != ALG_EDDSA) {
    throw CryptoError("DPoP keys must be ES256, ES384 or EdDSA");
  }
  return CoseSigningKey::fromPrivateKeyDer(
      alg, std::span<const uint8_t>(private_der.data(), private_der.size()));
}

CosePublicKey KeyMaterial::cosePublicKey() const {
  return CosePublicKey::fromPublicKeyDer(alg, public_der);
}

SecureVector<uint8_t> hkdfSha256(std::span<const uint8_t> secret,
                                 std::string_view salt, std::string_view info,
                                 size_t length) {
  if (length == 0 || length > 255 * 32) {
    throw CryptoError("HKDF-SHA256 output length out of range");
  }
  constexpr size_t kMaxInt =
      static_cast<size_t>(std::numeric_limits<int>::max());
  if (secret.size() > kMaxInt || salt.size() > kMaxInt ||
      info.size() > kMaxInt) {
    throw CryptoError("HKDF input too large");
  }
  std::unique_ptr<EVP_PKEY_CTX, KdfCtxFree> ctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
  SecureVector<uint8_t> out(length);
  size_t out_len = length;
  if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
      EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) <= 0 ||
      EVP_PKEY_CTX_set1_hkdf_salt(
          ctx.get(), reinterpret_cast<const unsigned char*>(salt.data()),
          static_cast<int>(salt.size())) <= 0 ||
      EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), secret.data(),
                                 static_cast<int>(secret.size())) <= 0 ||
      EVP_PKEY_CTX_add1_hkdf_info(
          ctx.get(), reinterpret_cast<const unsigned char*>(info.data()),
          static_cast<int>(info.size())) <= 0 ||
      EVP_PKEY_derive(ctx.get(), out.data(), &out_len) <= 0 ||
      out_len != length) {
    throw CryptoError("HKDF-SHA256 derivation failed");
  }
  return out;
}

}  // namespace catapult
