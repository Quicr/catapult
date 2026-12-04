#include "catapult/crypto.hpp"

#include <cbor.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>

#include "catapult/base64.hpp"
#include "catapult/cwt.hpp"
#include "catapult/internal/cbor_owned.hpp"
#include "catapult/internal/ecdsa.hpp"
#include "catapult/logging.hpp"

namespace catapult {

namespace {
// OpenSSL takes `int` for buffer sizes on EVP_*Update / HMAC / BIO_new_mem_buf.
// When a caller hands us a span/vector whose size exceeds INT_MAX, silently
// narrowing produces a shorter encrypt/decrypt than requested — a corruption
// / availability hazard at CDN scale. Fail closed with a CryptoError instead
// so the narrowing is explicit at every call site.
int toOpenSslInt(size_t n, const char* what) {
  if (n > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw CryptoError(std::string("buffer size exceeds OpenSSL int limit: ") +
                      what);
  }
  return static_cast<int>(n);
}
}  // namespace

// RAII deleter implementations
void EvpKeyDeleter::operator()(EVP_PKEY* key) const noexcept {
  if (key) EVP_PKEY_free(key);
}

void BioDeleter::operator()(BIO* bio) const noexcept {
  if (bio) BIO_free(bio);
}

/**
 * @brief RAII wrapper for OpenSSL contexts
 */
template <typename T, void (*Deleter)(T*)>
class OpenSSLWrapper {
 public:
  explicit OpenSSLWrapper(T* ptr) : ptr_(ptr) {}
  ~OpenSSLWrapper() {
    if (ptr_) Deleter(ptr_);
  }

  // Move-only semantics
  OpenSSLWrapper(const OpenSSLWrapper&) = delete;
  OpenSSLWrapper& operator=(const OpenSSLWrapper&) = delete;
  OpenSSLWrapper(OpenSSLWrapper&& other) noexcept : ptr_(other.ptr_) {
    other.ptr_ = nullptr;
  }
  OpenSSLWrapper& operator=(OpenSSLWrapper&& other) noexcept {
    if (this != &other) {
      if (ptr_) Deleter(ptr_);
      ptr_ = other.ptr_;
      other.ptr_ = nullptr;
    }
    return *this;
  }

  T* get() const noexcept { return ptr_; }
  T* release() noexcept {
    T* tmp = ptr_;
    ptr_ = nullptr;
    return tmp;
  }

 private:
  T* ptr_;
};

using EvpMdCtxWrapper = OpenSSLWrapper<EVP_MD_CTX, EVP_MD_CTX_free>;
using EvpPkeyCtxWrapper = OpenSSLWrapper<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
using EvpCipherCtxWrapper = OpenSSLWrapper<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>;

std::vector<uint8_t> hashSha256(const std::vector<uint8_t>& data) {
  std::vector<uint8_t> hash(SHA256_DIGEST_LENGTH);
  SHA256(data.data(), data.size(), hash.data());
  return hash;
}

std::vector<uint8_t> hashSha512_256(const std::vector<uint8_t>& data) {
  std::vector<uint8_t> hash(SHA256_DIGEST_LENGTH);
  unsigned int len = 0;
  auto ctx = EvpMdCtxWrapper(EVP_MD_CTX_new());
  if (!ctx.get() ||
      EVP_DigestInit_ex(ctx.get(), EVP_sha512_256(), nullptr) != 1 ||
      EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1 ||
      EVP_DigestFinal_ex(ctx.get(), hash.data(), &len) != 1) {
    throw std::runtime_error("SHA-512/256 digest failed");
  }
  hash.resize(len);
  return hash;
}

// Base structure builder - handles common CBOR operations
class SigStructureBuilder {
 protected:
  CborItemPtr createArray(size_t size) {
    auto array = checkedCborItem(cbor_new_definite_array(size));
    if (!array) {
      throw InvalidCborError("Failed to create Sig_structure array");
    }
    return array;
  }

  void addString(CborItemPtr& array, const std::string& value) {
    auto item = checkedCborItem(cbor_build_stringn(value.data(), value.size()));
    if (!item || !cbor_array_push(array.get(), item.get())) {
      throw InvalidCborError("Failed to add string to Sig_structure");
    }
  }

  void addByteString(CborItemPtr& array, std::span<const uint8_t> data) {
    auto item = cbor_build_bytestring_owned(data.data(), data.size());
    if (!item || !cbor_array_push(array.get(), item.get())) {
      throw InvalidCborError("Failed to add bytestring to Sig_structure");
    }
  }

  std::vector<uint8_t> serialize(CborItemPtr& structure) {
    unsigned char* raw_buffer;
    size_t buffer_size;
    size_t length =
        cbor_serialize_alloc(structure.get(), &raw_buffer, &buffer_size);

    if (length == 0) {
      CAT_LOG_ERROR("Sig_structure serialization failed");
      throw InvalidCborError("Failed to serialize Sig_structure");
    }

    auto buffer = CborBufferPtr(raw_buffer);
    return std::vector<uint8_t>(buffer.get(), buffer.get() + length);
  }

 public:
  virtual ~SigStructureBuilder() = default;
  virtual std::vector<uint8_t> build() = 0;
};

// Single signature implementation
class SingleSignatureStructureBuilder : public SigStructureBuilder {
 private:
  std::span<const uint8_t> protectedHeader_;
  std::span<const uint8_t> externalAAD_;
  std::span<const uint8_t> payload_;

 public:
  SingleSignatureStructureBuilder(std::span<const uint8_t> protectedHeader,
                                  std::span<const uint8_t> externalAAD,
                                  std::span<const uint8_t> payload)
      : protectedHeader_(protectedHeader),
        externalAAD_(externalAAD),
        payload_(payload) {}

  std::vector<uint8_t> build() override {
    try {
      auto sigStructure = createArray(4);
      addString(sigStructure, "Signature1");
      addByteString(sigStructure, protectedHeader_);
      addByteString(sigStructure, externalAAD_);
      addByteString(sigStructure, payload_);
      return serialize(sigStructure);
    } catch (const std::exception& e) {
      CAT_LOG_ERROR("Failed to create COSE_Sign1 Sig_structure: {}", e.what());
      throw InvalidCborError(
          std::string("COSE_Sign1 Sig_structure creation failed: ") + e.what());
    }
  }
};

// COSE_Mac0 MAC_structure implementation (RFC 8152 §6.3):
//   MAC_structure = [ context: "MAC0", protected, external_aad, payload ]
class Mac0StructureBuilder : public SigStructureBuilder {
 private:
  std::span<const uint8_t> protectedHeader_;
  std::span<const uint8_t> externalAAD_;
  std::span<const uint8_t> payload_;

 public:
  Mac0StructureBuilder(std::span<const uint8_t> protectedHeader,
                       std::span<const uint8_t> externalAAD,
                       std::span<const uint8_t> payload)
      : protectedHeader_(protectedHeader),
        externalAAD_(externalAAD),
        payload_(payload) {}

  std::vector<uint8_t> build() override {
    try {
      auto macStructure = createArray(4);
      addString(macStructure, "MAC0");
      addByteString(macStructure, protectedHeader_);
      addByteString(macStructure, externalAAD_);
      addByteString(macStructure, payload_);
      return serialize(macStructure);
    } catch (const std::exception& e) {
      CAT_LOG_ERROR("Failed to create COSE_Mac0 MAC_structure: {}", e.what());
      throw InvalidCborError(
          std::string("COSE_Mac0 MAC_structure creation failed: ") + e.what());
    }
  }
};

// COSE_Encrypt0 Enc_structure implementation (RFC 8152 §5.3):
//   Enc_structure = [ context: "Encrypt0", protected, external_aad ]
// The serialized Enc_structure is used as the AAD input to the AEAD; it does
// not include the plaintext.
class Enc0StructureBuilder : public SigStructureBuilder {
 private:
  std::span<const uint8_t> protectedHeader_;
  std::span<const uint8_t> externalAAD_;

 public:
  Enc0StructureBuilder(std::span<const uint8_t> protectedHeader,
                       std::span<const uint8_t> externalAAD)
      : protectedHeader_(protectedHeader), externalAAD_(externalAAD) {}

  std::vector<uint8_t> build() override {
    try {
      auto encStructure = createArray(3);
      addString(encStructure, "Encrypt0");
      addByteString(encStructure, protectedHeader_);
      addByteString(encStructure, externalAAD_);
      return serialize(encStructure);
    } catch (const std::exception& e) {
      CAT_LOG_ERROR("Failed to create COSE_Encrypt0 Enc_structure: {}",
                    e.what());
      throw InvalidCborError(
          std::string("COSE_Encrypt0 Enc_structure creation failed: ") +
          e.what());
    }
  }
};

// Multi-signature implementation
class MultiSignatureStructureBuilder : public SigStructureBuilder {
 private:
  std::span<const uint8_t> bodyProtectedHeader_;
  std::span<const uint8_t> signatureProtectedHeader_;
  std::span<const uint8_t> externalAAD_;
  std::span<const uint8_t> payload_;

 public:
  MultiSignatureStructureBuilder(
      std::span<const uint8_t> bodyProtectedHeader,
      std::span<const uint8_t> signatureProtectedHeader,
      std::span<const uint8_t> externalAAD, std::span<const uint8_t> payload)
      : bodyProtectedHeader_(bodyProtectedHeader),
        signatureProtectedHeader_(signatureProtectedHeader),
        externalAAD_(externalAAD),
        payload_(payload) {}

  std::vector<uint8_t> build() override {
    try {
      // Create 5-element array for COSE_Sign
      auto sigStructure = createArray(5);

      // Add context "Signature"
      addString(sigStructure, "Signature");

      // Add body_protected
      addByteString(sigStructure, bodyProtectedHeader_);

      // Add sign_protected
      addByteString(sigStructure, signatureProtectedHeader_);

      // Add external_aad
      addByteString(sigStructure, externalAAD_);

      // Add payload
      addByteString(sigStructure, payload_);

      return serialize(sigStructure);

    } catch (const std::exception& e) {
      CAT_LOG_ERROR("Failed to create COSE_Sign Sig_structure: {}", e.what());
      throw InvalidCborError(
          std::string("COSE_Sign Sig_structure creation failed: ") + e.what());
    }
  }
};

std::vector<uint8_t> createCoseSign1Input(
    std::span<const uint8_t> protectedHeader, std::span<const uint8_t> payload,
    std::span<const uint8_t> externalAAD) {
  SingleSignatureStructureBuilder builder(protectedHeader, externalAAD,
                                          payload);
  return builder.build();
}

std::vector<uint8_t> createCoseSignInput(
    std::span<const uint8_t> bodyProtectedHeader,
    std::span<const uint8_t> signatureProtectedHeader,
    std::span<const uint8_t> externalAAD, std::span<const uint8_t> payload) {
  MultiSignatureStructureBuilder builder(
      bodyProtectedHeader, signatureProtectedHeader, externalAAD, payload);
  return builder.build();
}

std::vector<uint8_t> createCoseMac0Input(
    std::span<const uint8_t> protectedHeader, std::span<const uint8_t> payload,
    std::span<const uint8_t> externalAAD) {
  Mac0StructureBuilder builder(protectedHeader, externalAAD, payload);
  return builder.build();
}

std::vector<uint8_t> createCoseEncrypt0Aad(
    std::span<const uint8_t> protectedHeader,
    std::span<const uint8_t> externalAAD) {
  Enc0StructureBuilder builder(protectedHeader, externalAAD);
  return builder.build();
}

std::vector<uint8_t> createJwtSigningInput(
    const std::vector<uint8_t>& header, const std::vector<uint8_t>& payload) {
  // Legacy JWT-style signing input for testing purposes.
  std::string headerB64 = base64UrlEncode(header);
  std::string payloadB64 = base64UrlEncode(payload);
  std::string signingInput = headerB64 + "." + payloadB64;
  return std::vector<uint8_t>(signingInput.begin(), signingInput.end());
}

bool CryptographicAlgorithm::verifyPartsImpl(
    std::span<const std::span<const uint8_t>> parts,
    std::span<const uint8_t> signature) const {
  size_t total = 0;
  for (const auto& part : parts) total += part.size();
  // Tokens are a few hundred bytes: gather on the stack, not the heap.
  constexpr size_t kStackBytes = 4096;
  if (total <= kStackBytes) {
    std::array<uint8_t, kStackBytes> buf;
    size_t at = 0;
    for (const auto& part : parts) {
      if (!part.empty()) std::memcpy(buf.data() + at, part.data(), part.size());
      at += part.size();
    }
    return verifyImpl({buf.data(), total}, signature);
  }
  std::vector<uint8_t> joined;
  joined.reserve(total);
  for (const auto& part : parts) {
    joined.insert(joined.end(), part.begin(), part.end());
  }
  return verifyImpl(joined, signature);
}

//
// HmacSha256Algorithm
//

SecureVector<uint8_t> HmacSha256Algorithm::generateSecureKey() {
  CAT_LOG_DEBUG("Generating secure HMAC256 key of {} bytes",
                crypto_constants::HMAC_KEY_SIZE);
  SecureVector<uint8_t> key(crypto_constants::HMAC_KEY_SIZE);
  if (RAND_bytes(key.data(), crypto_constants::HMAC_KEY_SIZE) != 1) {
    CAT_LOG_ERROR("Failed to generate random bytes for HMAC key");
    unsigned long err = ERR_get_error();
    if (err == 0) {
      throwOsError("RAND_bytes");
    } else {
      throw CryptoError("Failed to generate random key: OpenSSL error " +
                        std::to_string(err));
    }
  }
  CAT_LOG_DEBUG("Successfully generated secure HMAC256 key");
  return key;
}

// ---------------------------------------------------------------------------
// Reusable OpenSSL contexts
//
// Creating and freeing OpenSSL contexts on every call cost 10 heap
// allocations per HMAC and about 48 per ES256 verification. Contexts are
// prepared once per key and reused. OpenSSL contexts are not thread-safe,
// so each call leases one from a small pool owned by the key object and
// returns it; the pool frees them (and the key material they hold) when
// the key object goes away, rather than leaving copies in per-thread
// caches.
// ---------------------------------------------------------------------------

namespace {

constexpr size_t kMaxPooledContexts = 64;

const EVP_MD* sha256Md() {
  static const EVP_MD* md = EVP_MD_fetch(nullptr, "SHA256", nullptr);
  return md;
}

// SHA-256 of the concatenated parts with a per-thread digest context. The
// context holds no key material, so a thread-local one is safe.
bool sha256Parts(std::span<const std::span<const uint8_t>> parts,
                 std::array<uint8_t, 32>& out) {
  struct Holder {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    ~Holder() { EVP_MD_CTX_free(ctx); }
  };
  thread_local Holder holder;
  const EVP_MD* md = sha256Md();
  if (!holder.ctx || !md || EVP_DigestInit_ex2(holder.ctx, md, nullptr) != 1) {
    return false;
  }
  for (const auto& part : parts) {
    if (EVP_DigestUpdate(holder.ctx, part.data(), part.size()) != 1) {
      return false;
    }
  }
  unsigned int len = 0;
  return EVP_DigestFinal_ex(holder.ctx, out.data(), &len) == 1 && len == 32;
}

}  // namespace

void hashSha256Into(std::span<const uint8_t> data,
                    std::array<uint8_t, 32>& out) {
  const std::span<const uint8_t> parts[] = {data};
  if (!sha256Parts(parts, out)) throw CryptoError("SHA-256 failed");
}

namespace {

// A pool of contexts of one kind; `Free` releases one.
template <typename Ctx, void (*Free)(Ctx*)>
class CtxPool {
 public:
  ~CtxPool() {
    for (Ctx* c : free_) Free(c);
  }
  /// A pooled context, or nullptr when the pool is empty.
  Ctx* take() {
    std::lock_guard<std::mutex> lock(mu_);
    if (free_.empty()) return nullptr;
    Ctx* c = free_.back();
    free_.pop_back();
    return c;
  }
  void give(Ctx* c) {
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (free_.size() < kMaxPooledContexts) {
        free_.push_back(c);
        return;
      }
    }
    Free(c);
  }

 private:
  std::mutex mu_;
  std::vector<Ctx*> free_;
};

// Returns a leased context to its pool when it goes out of scope; a
// context that hit an error is freed instead of reused.
template <typename Pool, typename Ctx, void (*Free)(Ctx*)>
struct Lease {
  Pool& pool;
  Ctx* ctx;
  bool ok = true;
  ~Lease() {
    if (!ctx) return;
    if (ok) {
      pool.give(ctx);
    } else {
      Free(ctx);
    }
  }
};

// Verify-initialised EVP_PKEY_CTXs for one public key (ES256 / PS256).
class PkeyVerifyPool : public CtxPool<EVP_PKEY_CTX, EVP_PKEY_CTX_free> {
 public:
  PkeyVerifyPool(const EvpKeyPtr* key, bool pss) : key_(key), pss_(pss) {}

  EVP_PKEY_CTX* make() const {
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_from_pkey(nullptr, key_->get(), nullptr);
    if (!c) return nullptr;
    bool ok = EVP_PKEY_verify_init(c) == 1 &&
              EVP_PKEY_CTX_set_signature_md(c, sha256Md()) == 1;
    if (ok && pss_) {
      try {
        configurePs256PssCtxPublic(c);
      } catch (const CryptoError&) {
        ok = false;
      }
    }
    if (!ok) {
      EVP_PKEY_CTX_free(c);
      return nullptr;
    }
    return c;
  }

  /// Verify a DER (ES256) or raw (PS256) signature over a SHA-256 digest.
  bool verifyDigest(const std::array<uint8_t, 32>& digest,
                    std::span<const uint8_t> sig) {
    EVP_PKEY_CTX* c = take();
    if (!c) c = make();
    if (!c) return false;
    Lease<PkeyVerifyPool, EVP_PKEY_CTX, EVP_PKEY_CTX_free> lease{*this, c};
    const int r = EVP_PKEY_verify(c, sig.data(), sig.size(), digest.data(),
                                  digest.size());
    if (r < 0) lease.ok = false;  // an error, not just a bad signature
    return r == 1;
  }

  static void configurePs256PssCtxPublic(EVP_PKEY_CTX* pctx);

 private:
  const EvpKeyPtr* key_;
  bool pss_;
};

}  // namespace

// HMAC contexts keyed once with the algorithm's key.
struct HmacCtxPool : CtxPool<EVP_MAC_CTX, EVP_MAC_CTX_free> {
  explicit HmacCtxPool(SecureVector<uint8_t> key) : key_(std::move(key)) {}

  EVP_MAC_CTX* make() const {
    static EVP_MAC* mac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    if (!mac) return nullptr;
    EVP_MAC_CTX* c = EVP_MAC_CTX_new(mac);
    if (!c) return nullptr;
    char digest[] = "SHA256";
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_end()};
    if (EVP_MAC_init(c, key_.data(), key_.size(), params) != 1) {
      EVP_MAC_CTX_free(c);
      return nullptr;
    }
    return c;
  }

  /// HMAC-SHA256 of the concatenated parts into `out`; returns its length,
  /// 0 on failure.
  size_t mac(std::span<const std::span<const uint8_t>> parts,
             std::array<uint8_t, EVP_MAX_MD_SIZE>& out) {
    EVP_MAC_CTX* c = take();
    // A reused context is re-armed with the key it already holds.
    if (c && EVP_MAC_init(c, nullptr, 0, nullptr) != 1) {
      EVP_MAC_CTX_free(c);
      c = nullptr;
    }
    if (!c) c = make();
    if (!c) return 0;
    Lease<HmacCtxPool, EVP_MAC_CTX, EVP_MAC_CTX_free> lease{*this, c};
    for (const auto& part : parts) {
      if (EVP_MAC_update(c, part.data(), part.size()) != 1) {
        lease.ok = false;
        return 0;
      }
    }
    size_t len = 0;
    if (EVP_MAC_final(c, out.data(), &len, out.size()) != 1) {
      lease.ok = false;
      return 0;
    }
    return len;
  }

 private:
  SecureVector<uint8_t> key_;
};

void HmacSha256Algorithm::initPool(SecureVector<uint8_t> key) {
  pool_ = std::make_shared<HmacCtxPool>(std::move(key));
}

std::vector<uint8_t> HmacSha256Algorithm::signImpl(
    std::span<const uint8_t> data) const {
  std::array<uint8_t, EVP_MAX_MD_SIZE> mac;
  const std::span<const uint8_t> parts[] = {data};
  const size_t len = pool_ ? pool_->mac(parts, mac) : 0;  // null if moved from
  if (len == 0) throw CryptoError("HMAC signing failed");
  std::vector<uint8_t> result(mac.begin(), mac.begin() + len);
  OPENSSL_cleanse(mac.data(), mac.size());
  return result;
}

bool HmacSha256Algorithm::verifyImpl(std::span<const uint8_t> data,
                                     std::span<const uint8_t> signature) const {
  const std::span<const uint8_t> parts[] = {data};
  return verifyPartsImpl(parts, signature);
}

bool HmacSha256Algorithm::verifyPartsImpl(
    std::span<const std::span<const uint8_t>> parts,
    std::span<const uint8_t> signature) const {
  std::array<uint8_t, EVP_MAX_MD_SIZE> mac;
  const size_t len = pool_ ? pool_->mac(parts, mac) : 0;  // null if moved from
  // Use constant-time comparison to prevent timing attacks
  const bool ok =
      len != 0 && secure_utils::constantTimeEqual(
                      std::span<const uint8_t>(mac.data(), len), signature);
  OPENSSL_cleanse(mac.data(), mac.size());
  return ok;
}

int64_t HmacSha256Algorithm::algorithmId() const { return ALG_HMAC256_256; }

// Default implementation for base class - throws error for non-encryption
// algorithms
std::vector<uint8_t> CryptographicAlgorithm::encryptImpl(
    std::span<const uint8_t>, std::span<const uint8_t>,
    std::span<const uint8_t>) const {
  throw CryptoError("Algorithm does not support encryption");
}

std::vector<uint8_t> CryptographicAlgorithm::decryptImpl(
    std::span<const uint8_t>, std::span<const uint8_t>,
    std::span<const uint8_t>) const {
  throw CryptoError("Algorithm does not support decryption");
}

//
// ES256 Implementation
//

struct Es256Algorithm::Impl {
  EvpKeyPtr privateKey;
  EvpKeyPtr publicKey;
  // Declared after the key, so it is destroyed first.
  PkeyVerifyPool verifyPool{&publicKey, /*pss=*/false};
  Impl() = default;
};

void Es256Algorithm::initializeImpl() {
  try {
    pImpl_ = std::make_unique<Impl>();
  } catch (const std::bad_alloc&) {
    throwOsError("Es256Algorithm constructor memory allocation");
  }
}

void Es256Algorithm::loadPrivateKey(const uint8_t* keyData, size_t keySize) {
  auto priv_bio =
      BioPtr(BIO_new_mem_buf(keyData, toOpenSslInt(keySize, "ES256 priv DER")));
  pImpl_->privateKey.reset(d2i_PrivateKey_bio(priv_bio.get(), nullptr));

  if (!pImpl_->privateKey) {
    throw CryptoError("Failed to load private key");
  }
}

void Es256Algorithm::loadPublicKey(const uint8_t* keyData, size_t keySize) {
  auto pub_bio =
      BioPtr(BIO_new_mem_buf(keyData, toOpenSslInt(keySize, "ES256 pub DER")));
  pImpl_->publicKey.reset(d2i_PUBKEY_bio(pub_bio.get(), nullptr));

  if (!pImpl_->publicKey) {
    throw CryptoError("Failed to load public key");
  }
}

Es256Algorithm::Es256Algorithm() {
  initializeImpl();
  auto keyPair = generateSecureKeyPair();
  loadPrivateKey(keyPair.first.data(), keyPair.first.size());
  loadPublicKey(keyPair.second.data(), keyPair.second.size());
}

Es256Algorithm::Es256Algorithm(const std::vector<uint8_t>& privateKey,
                               const std::vector<uint8_t>& publicKey) {
  initializeImpl();
  loadPrivateKey(privateKey.data(), privateKey.size());
  loadPublicKey(publicKey.data(), publicKey.size());
}

Es256Algorithm::Es256Algorithm(const SecureVector<uint8_t>& privateKey,
                               const std::vector<uint8_t>& publicKey) {
  initializeImpl();
  loadPrivateKey(privateKey.data(), privateKey.size());
  loadPublicKey(publicKey.data(), publicKey.size());
}

Es256Algorithm::Es256Algorithm(const std::vector<uint8_t>& publicKey) {
  initializeImpl();
  loadPublicKey(publicKey.data(), publicKey.size());
}

Es256Algorithm::~Es256Algorithm() = default;

Es256Algorithm::Es256Algorithm(Es256Algorithm&& other) noexcept
    : pImpl_(std::move(other.pImpl_)) {}

Es256Algorithm& Es256Algorithm::operator=(Es256Algorithm&& other) noexcept {
  if (this != &other) {
    pImpl_ = std::move(other.pImpl_);
  }
  return *this;
}

std::pair<SecureVector<uint8_t>, std::vector<uint8_t>>
Es256Algorithm::generateSecureKeyPair() {
  CAT_LOG_DEBUG("Generating secure ES256 key pair");
  auto pctx = EvpPkeyCtxWrapper(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
  if (!pctx.get()) {
    CAT_LOG_ERROR("Failed to create EC key context for ES256");
    throw CryptoError("Failed to create EC key context");
  }

  if (EVP_PKEY_keygen_init(pctx.get()) <= 0) {
    throw CryptoError("Failed to initialize EC key generation");
  }

  if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx.get(),
                                             NID_X9_62_prime256v1) <= 0) {
    throw CryptoError("Failed to set EC curve");
  }

  EVP_PKEY* pkey = nullptr;
  if (EVP_PKEY_keygen(pctx.get(), &pkey) <= 0) {
    throw CryptoError("Failed to generate EC key pair");
  }

  auto pkey_wrapper = EvpKeyPtr(pkey);

  // Extract private key directly into secure memory
  auto priv_bio = BioPtr(BIO_new(BIO_s_mem()));
  if (!priv_bio.get()) {
    throw CryptoError("Failed to create BIO for private key");
  }
  if (!i2d_PrivateKey_bio(priv_bio.get(), pkey)) {
    throw CryptoError("Failed to serialize private key");
  }
  char* priv_data;
  long priv_len = BIO_get_mem_data(priv_bio.get(), &priv_data);
  SecureVector<uint8_t> securePrivateKey(priv_data, priv_data + priv_len);

  // Securely clear BIO buffer containing private key before it's freed
  BUF_MEM* bm = nullptr;
  BIO_get_mem_ptr(priv_bio.get(), &bm);
  if (bm && bm->data && bm->length > 0) {
    OPENSSL_cleanse(bm->data, bm->length);
  }

  // Extract public key into regular memory
  auto pub_bio = BioPtr(BIO_new(BIO_s_mem()));
  if (!pub_bio.get()) {
    throw CryptoError("Failed to create BIO for public key");
  }
  if (!i2d_PUBKEY_bio(pub_bio.get(), pkey)) {
    throw CryptoError("Failed to serialize public key");
  }
  char* pub_data;
  long pub_len = BIO_get_mem_data(pub_bio.get(), &pub_data);
  std::vector<uint8_t> publicKey(pub_data, pub_data + pub_len);

  CAT_LOG_DEBUG("Successfully generated secure ES256 key pair");
  return std::make_pair(std::move(securePrivateKey), std::move(publicKey));
}

std::vector<uint8_t> Es256Algorithm::getPublicKey() const {
  if (!pImpl_->publicKey) {
    return std::vector<uint8_t>();
  }

  auto bio = BioPtr(BIO_new(BIO_s_mem()));
  if (!i2d_PUBKEY_bio(bio.get(), pImpl_->publicKey.get())) {
    return std::vector<uint8_t>();
  }

  char* data;
  long len = BIO_get_mem_data(bio.get(), &data);
  std::vector<uint8_t> result(data, data + len);

  return result;
}

namespace {
// COSE ES256 signatures are the raw fixed-width concatenation r || s of the
// two ECDSA components, each 32 bytes for P-256 (RFC 8152 §8.1, RFC 8422
// §5.4). OpenSSL's EVP_DigestSign path emits/expects DER-encoded ECDSA_SIG,
// so we transcode at the boundary.
constexpr size_t kEs256ComponentBytes = 32;
constexpr size_t kEs256RawSignatureBytes = 2 * kEs256ComponentBytes;

}  // namespace

void internal::ecdsaNormalizeLowS(std::span<uint8_t> raw) {
  const size_t comp = raw.size() / 2;
  const int nid = comp == 32   ? NID_X9_62_prime256v1
                  : comp == 48 ? NID_secp384r1
                               : 0;
  if (nid == 0 || raw.size() != 2 * comp) {
    throw CryptoError("unsupported ECDSA signature size");
  }
  struct BnFree {
    void operator()(BIGNUM* b) const noexcept { BN_free(b); }
  };
  // Curve orders are constant; build them once per process (thread-safe
  // static initialisation) rather than an EC_GROUP per signature.
  static const auto order_of = [](int curve) {
    EC_GROUP* g = EC_GROUP_new_by_curve_name(curve);
    if (!g) throw CryptoError("EC group unavailable");
    BIGNUM* n = BN_dup(EC_GROUP_get0_order(g));
    EC_GROUP_free(g);
    if (!n) throw CryptoError("BIGNUM allocation failed");
    return std::unique_ptr<BIGNUM, BnFree>(n);
  };
  static const auto p256 = order_of(NID_X9_62_prime256v1);
  static const auto p384 = order_of(NID_secp384r1);
  const BIGNUM* n = nid == NID_X9_62_prime256v1 ? p256.get() : p384.get();
  std::unique_ptr<BIGNUM, BnFree> s(
      BN_bin2bn(raw.data() + comp, static_cast<int>(comp), nullptr));
  std::unique_ptr<BIGNUM, BnFree> half(BN_dup(n));
  if (!s || !half || !BN_rshift1(half.get(), half.get())) {
    throw CryptoError("BIGNUM allocation failed");
  }
  if (BN_cmp(s.get(), half.get()) <= 0) return;
  if (!BN_sub(s.get(), n, s.get()) ||
      BN_bn2binpad(s.get(), raw.data() + comp, static_cast<int>(comp)) !=
          static_cast<int>(comp)) {
    throw CryptoError("ECDSA low-S normalisation failed");
  }
}

namespace {

std::vector<uint8_t> es256DerToRaw(std::span<const uint8_t> der) {
  const uint8_t* p = der.data();
  ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
  if (!sig) {
    throw CryptoError("Failed to parse DER ECDSA signature");
  }
  const BIGNUM* r = nullptr;
  const BIGNUM* s = nullptr;
  ECDSA_SIG_get0(sig, &r, &s);

  std::vector<uint8_t> raw(kEs256RawSignatureBytes, 0);
  int rBytes = BN_num_bytes(r);
  int sBytes = BN_num_bytes(s);
  if (rBytes > static_cast<int>(kEs256ComponentBytes) ||
      sBytes > static_cast<int>(kEs256ComponentBytes)) {
    ECDSA_SIG_free(sig);
    throw CryptoError("ECDSA signature component exceeds 32 bytes");
  }
  // Left-pad each component to exactly 32 bytes (big-endian). rBytes/sBytes
  // are already bounded >= 0 (BN_num_bytes contract) and <=
  // kEs256ComponentBytes by the check above, so the subtraction is non-negative
  // — cast each int to size_t up front to keep the pointer offset in unsigned
  // arithmetic.
  BN_bn2bin(r,
            raw.data() + (kEs256ComponentBytes - static_cast<size_t>(rBytes)));
  BN_bn2bin(s, raw.data() + kEs256ComponentBytes +
                   (kEs256ComponentBytes - static_cast<size_t>(sBytes)));
  ECDSA_SIG_free(sig);
  return raw;
}

// DER `SEQUENCE { INTEGER r, INTEGER s }` for a raw 64-byte r || s, written
// into `out` (72 bytes is the most it can take). Returns the length. Done by
// hand so verification allocates nothing: each INTEGER drops leading zero
// bytes and gains one zero byte back if its top bit is set.
size_t es256RawToDer(std::span<const uint8_t> raw,
                     std::array<uint8_t, 72>& out) {
  if (raw.size() != kEs256RawSignatureBytes) {
    throw CryptoError("ES256 raw signature must be exactly 64 bytes");
  }
  size_t at = 2;  // room for the SEQUENCE header
  for (size_t part = 0; part < 2; ++part) {
    const uint8_t* v = raw.data() + part * kEs256ComponentBytes;
    size_t skip = 0;
    while (skip < kEs256ComponentBytes - 1 && v[skip] == 0) ++skip;
    const size_t len = kEs256ComponentBytes - skip;
    const bool pad = (v[skip] & 0x80) != 0;
    out[at++] = 0x02;  // INTEGER
    out[at++] = static_cast<uint8_t>(len + (pad ? 1 : 0));
    if (pad) out[at++] = 0x00;
    std::memcpy(out.data() + at, v + skip, len);
    at += len;
  }
  out[0] = 0x30;  // SEQUENCE; content is at most 70 bytes, a short length
  out[1] = static_cast<uint8_t>(at - 2);
  return at;
}
}  // namespace

std::vector<uint8_t> Es256Algorithm::signImpl(
    std::span<const uint8_t> data) const {
  if (!pImpl_->privateKey) {
    throw CryptoError("No private key available for signing");
  }

  auto mdctx = EvpMdCtxWrapper(EVP_MD_CTX_new());
  if (!mdctx.get()) throw CryptoError("Failed to create signing context");

  if (EVP_DigestSignInit(mdctx.get(), nullptr, EVP_sha256(), nullptr,
                         pImpl_->privateKey.get()) <= 0) {
    throw CryptoError("Failed to initialize signing");
  }

  if (EVP_DigestSignUpdate(mdctx.get(), data.data(), data.size()) <= 0) {
    throw CryptoError("Failed to update signing context");
  }

  size_t sigLen;
  if (EVP_DigestSignFinal(mdctx.get(), nullptr, &sigLen) <= 0) {
    throw CryptoError("Failed to determine signature length");
  }

  std::vector<uint8_t> derSignature(sigLen);
  if (EVP_DigestSignFinal(mdctx.get(), derSignature.data(), &sigLen) <= 0) {
    throw CryptoError("Failed to sign data");
  }

  derSignature.resize(sigLen);
  auto raw = es256DerToRaw(derSignature);
  internal::ecdsaNormalizeLowS(raw);
  return raw;
}

bool Es256Algorithm::verifyImpl(std::span<const uint8_t> data,
                                std::span<const uint8_t> signature) const {
  const std::span<const uint8_t> parts[] = {data};
  return verifyPartsImpl(parts, signature);
}

bool Es256Algorithm::verifyPartsImpl(
    std::span<const std::span<const uint8_t>> parts,
    std::span<const uint8_t> signature) const {
  if (!pImpl_->publicKey) {
    return false;
  }

  // COSE ES256: signature MUST be exactly 64 bytes of raw r || s. Reject
  // any other length before touching the crypto path.
  if (signature.size() != kEs256RawSignatureBytes) {
    return false;
  }

  std::array<uint8_t, 72> der;
  const size_t der_len = es256RawToDer(signature, der);
  std::array<uint8_t, 32> digest;
  if (!sha256Parts(parts, digest)) return false;
  return pImpl_->verifyPool.verifyDigest(digest, {der.data(), der_len});
}

int64_t Es256Algorithm::algorithmId() const { return ALG_ES256; }

//
// PS256 Implementation (RSASSA-PSS with SHA-256, salt=32)
//

struct Ps256Algorithm::Impl {
  EvpKeyPtr privateKey;
  EvpKeyPtr publicKey;
  // Declared after the key, so it is destroyed first.
  PkeyVerifyPool verifyPool{&publicKey, /*pss=*/true};
  Impl() = default;
};

namespace {

// RSA key policy for PS256: enforce modulus bounds and reject non-RSA keys.
// Centralising this guard keeps the private/public loader branches in sync
// — a mismatch here is the kind of defect that lets a 1024-bit key sneak
// in through one entry point but not the other.
void enforcePs256RsaKeyPolicy(EVP_PKEY* pkey) {
  if (!pkey) throw CryptoError("PS256 key is null");
  if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
    throw CryptoError("PS256 requires an RSA key");
  }
  const int bits = EVP_PKEY_bits(pkey);
  if (bits < static_cast<int>(crypto_constants::PS256_MIN_MODULUS_BITS)) {
    throw CryptoError("RSA modulus too small for PS256");
  }
  if (bits > static_cast<int>(crypto_constants::PS256_MAX_MODULUS_BITS)) {
    throw CryptoError("RSA modulus too large for PS256");
  }
}

// RSASSA-PSS parameters pinned to JWS/COSE PS256: hash = MGF1 digest =
// SHA-256, salt = 32 bytes. `pctx` is owned by the surrounding MD_CTX and
// MUST NOT be freed here.
void configurePs256PssCtx(EVP_PKEY_CTX* pctx) {
  if (!pctx) throw CryptoError("PS256 pkey ctx is null");
  if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0) {
    throw CryptoError("Failed to set PSS padding");
  }
  if (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) <= 0) {
    throw CryptoError("Failed to set MGF1 SHA-256");
  }
  if (EVP_PKEY_CTX_set_rsa_pss_saltlen(
          pctx, static_cast<int>(crypto_constants::PS256_SALT_BYTES)) <= 0) {
    throw CryptoError("Failed to set PSS salt length");
  }
}

}  // namespace

void PkeyVerifyPool::configurePs256PssCtxPublic(EVP_PKEY_CTX* pctx) {
  configurePs256PssCtx(pctx);
}

void Ps256Algorithm::initializeImpl() {
  try {
    pImpl_ = std::make_unique<Impl>();
  } catch (const std::bad_alloc&) {
    throwOsError("Ps256Algorithm constructor memory allocation");
  }
}

void Ps256Algorithm::loadPrivateKey(const uint8_t* keyData, size_t keySize) {
  auto priv_bio = BioPtr(BIO_new_mem_buf(keyData, static_cast<int>(keySize)));
  pImpl_->privateKey.reset(d2i_PrivateKey_bio(priv_bio.get(), nullptr));
  if (!pImpl_->privateKey) {
    throw CryptoError("Failed to load RSA private key");
  }
  enforcePs256RsaKeyPolicy(pImpl_->privateKey.get());
}

void Ps256Algorithm::loadPublicKey(const uint8_t* keyData, size_t keySize) {
  auto pub_bio = BioPtr(BIO_new_mem_buf(keyData, static_cast<int>(keySize)));
  pImpl_->publicKey.reset(d2i_PUBKEY_bio(pub_bio.get(), nullptr));
  if (!pImpl_->publicKey) {
    throw CryptoError("Failed to load RSA public key");
  }
  enforcePs256RsaKeyPolicy(pImpl_->publicKey.get());
}

Ps256Algorithm::Ps256Algorithm() {
  initializeImpl();
  auto keyPair = generateSecureKeyPair();
  loadPrivateKey(keyPair.first.data(), keyPair.first.size());
  loadPublicKey(keyPair.second.data(), keyPair.second.size());
}

Ps256Algorithm::Ps256Algorithm(const std::vector<uint8_t>& privateKey,
                               const std::vector<uint8_t>& publicKey) {
  initializeImpl();
  loadPrivateKey(privateKey.data(), privateKey.size());
  loadPublicKey(publicKey.data(), publicKey.size());
}

Ps256Algorithm::Ps256Algorithm(const SecureVector<uint8_t>& privateKey,
                               const std::vector<uint8_t>& publicKey) {
  initializeImpl();
  loadPrivateKey(privateKey.data(), privateKey.size());
  loadPublicKey(publicKey.data(), publicKey.size());
}

Ps256Algorithm::Ps256Algorithm(const std::vector<uint8_t>& publicKey) {
  initializeImpl();
  loadPublicKey(publicKey.data(), publicKey.size());
}

Ps256Algorithm::~Ps256Algorithm() = default;

Ps256Algorithm::Ps256Algorithm(Ps256Algorithm&& other) noexcept
    : pImpl_(std::move(other.pImpl_)) {}

Ps256Algorithm& Ps256Algorithm::operator=(Ps256Algorithm&& other) noexcept {
  if (this != &other) {
    pImpl_ = std::move(other.pImpl_);
  }
  return *this;
}

std::pair<SecureVector<uint8_t>, std::vector<uint8_t>>
Ps256Algorithm::generateSecureKeyPair(int modulusBits) {
  if (modulusBits <
          static_cast<int>(crypto_constants::PS256_MIN_MODULUS_BITS) ||
      modulusBits >
          static_cast<int>(crypto_constants::PS256_MAX_MODULUS_BITS)) {
    throw CryptoError("Requested PS256 modulus size out of policy range");
  }
  CAT_LOG_DEBUG("Generating secure PS256 key pair ({} bits)", modulusBits);

  auto pctx = EvpPkeyCtxWrapper(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
  if (!pctx.get()) {
    throw CryptoError("Failed to create RSA key context");
  }
  if (EVP_PKEY_keygen_init(pctx.get()) <= 0) {
    throw CryptoError("Failed to initialize RSA key generation");
  }
  if (EVP_PKEY_CTX_set_rsa_keygen_bits(pctx.get(), modulusBits) <= 0) {
    throw CryptoError("Failed to set RSA modulus bits");
  }

  EVP_PKEY* pkey = nullptr;
  if (EVP_PKEY_keygen(pctx.get(), &pkey) <= 0) {
    throw CryptoError("Failed to generate RSA key pair");
  }
  auto pkey_wrapper = EvpKeyPtr(pkey);

  // Extract private key into secure memory (PKCS#8 DER).
  auto priv_bio = BioPtr(BIO_new(BIO_s_mem()));
  if (!priv_bio.get() || !i2d_PrivateKey_bio(priv_bio.get(), pkey)) {
    throw CryptoError("Failed to serialize RSA private key");
  }
  char* priv_data;
  long priv_len = BIO_get_mem_data(priv_bio.get(), &priv_data);
  SecureVector<uint8_t> securePrivateKey(priv_data, priv_data + priv_len);
  // Scrub the BIO's heap buffer before OpenSSL releases it — the public key
  // path above has no secret to protect, but this one does.
  BUF_MEM* bm = nullptr;
  BIO_get_mem_ptr(priv_bio.get(), &bm);
  if (bm && bm->data && bm->length > 0) {
    OPENSSL_cleanse(bm->data, bm->length);
  }

  // Public key (SubjectPublicKeyInfo DER).
  auto pub_bio = BioPtr(BIO_new(BIO_s_mem()));
  if (!pub_bio.get() || !i2d_PUBKEY_bio(pub_bio.get(), pkey)) {
    throw CryptoError("Failed to serialize RSA public key");
  }
  char* pub_data;
  long pub_len = BIO_get_mem_data(pub_bio.get(), &pub_data);
  std::vector<uint8_t> publicKey(pub_data, pub_data + pub_len);

  CAT_LOG_DEBUG("Successfully generated secure PS256 key pair");
  return std::make_pair(std::move(securePrivateKey), std::move(publicKey));
}

std::vector<uint8_t> Ps256Algorithm::getPublicKey() const {
  if (!pImpl_->publicKey) return {};
  auto bio = BioPtr(BIO_new(BIO_s_mem()));
  if (!bio.get() || !i2d_PUBKEY_bio(bio.get(), pImpl_->publicKey.get())) {
    return {};
  }
  char* data;
  long len = BIO_get_mem_data(bio.get(), &data);
  return std::vector<uint8_t>(data, data + len);
}

std::vector<uint8_t> Ps256Algorithm::signImpl(
    std::span<const uint8_t> data) const {
  if (!pImpl_->privateKey) {
    throw CryptoError("No RSA private key available for signing");
  }
  auto mdctx = EvpMdCtxWrapper(EVP_MD_CTX_new());
  if (!mdctx.get()) throw CryptoError("Failed to create signing context");

  EVP_PKEY_CTX* pctx = nullptr;
  if (EVP_DigestSignInit(mdctx.get(), &pctx, EVP_sha256(), nullptr,
                         pImpl_->privateKey.get()) <= 0) {
    throw CryptoError("Failed to initialize PS256 signing");
  }
  configurePs256PssCtx(pctx);

  if (EVP_DigestSignUpdate(mdctx.get(), data.data(), data.size()) <= 0) {
    throw CryptoError("Failed to update PS256 signing context");
  }

  size_t sigLen = 0;
  if (EVP_DigestSignFinal(mdctx.get(), nullptr, &sigLen) <= 0) {
    throw CryptoError("Failed to determine PS256 signature length");
  }
  std::vector<uint8_t> signature(sigLen);
  if (EVP_DigestSignFinal(mdctx.get(), signature.data(), &sigLen) <= 0) {
    throw CryptoError("Failed to sign data with PS256");
  }
  signature.resize(sigLen);
  return signature;
}

bool Ps256Algorithm::verifyImpl(std::span<const uint8_t> data,
                                std::span<const uint8_t> signature) const {
  const std::span<const uint8_t> parts[] = {data};
  return verifyPartsImpl(parts, signature);
}

bool Ps256Algorithm::verifyPartsImpl(
    std::span<const std::span<const uint8_t>> parts,
    std::span<const uint8_t> signature) const {
  if (!pImpl_->publicKey) return false;

  // PS256 signatures are exactly `modulus/8` bytes. Reject anything else
  // up front so that an attacker-supplied length cannot steer the OpenSSL
  // path into inconsistent error handling.
  const size_t modBytes =
      (static_cast<size_t>(EVP_PKEY_bits(pImpl_->publicKey.get())) + 7U) / 8U;
  if (signature.size() != modBytes) return false;

  std::array<uint8_t, 32> digest;
  if (!sha256Parts(parts, digest)) return false;
  return pImpl_->verifyPool.verifyDigest(digest, signature);
}

int64_t Ps256Algorithm::algorithmId() const { return ALG_PS256; }

//
// AES-GCM Algorithm
//

AesGcmAlgorithm::AesGcmAlgorithm(const std::vector<uint8_t>& key,
                                 int64_t algorithmId)
    : key_(key.begin(), key.end()), algorithmId_(algorithmId) {
  if (!crypto_constants::is_valid_aes_key_size(key.size())) {
    throw CryptoError("Invalid AES key size");
  }

  // Validate algorithm ID matches key size
  switch (algorithmId) {
    case ALG_A128GCM:
      if (key.size() != crypto_constants::AES128_KEY_SIZE) {
        throw CryptoError(
            "Key size doesn't match algorithm (A128GCM requires 128-bit key)");
      }
      break;
    case ALG_A192GCM:
      if (key.size() != crypto_constants::AES192_KEY_SIZE) {
        throw CryptoError(
            "Key size doesn't match algorithm (A192GCM requires 192-bit key)");
      }
      break;
    case ALG_A256GCM:
      if (key.size() != crypto_constants::AES256_KEY_SIZE) {
        throw CryptoError(
            "Key size doesn't match algorithm (A256GCM requires 256-bit key)");
      }
      break;
    default:
      throw CryptoError("Invalid AES-GCM algorithm identifier");
  }
}

AesGcmAlgorithm::AesGcmAlgorithm(SecureVector<uint8_t> key, int64_t algorithmId)
    : key_(std::move(key)), algorithmId_(algorithmId) {
  if (!crypto_constants::is_valid_aes_key_size(key_.size())) {
    throw CryptoError("Invalid AES key size");
  }
}

SecureVector<uint8_t> AesGcmAlgorithm::generateSecureKey(size_t keySize) {
  if (!crypto_constants::is_valid_aes_key_size(keySize)) {
    throw CryptoError("Invalid AES key size");
  }

  CAT_LOG_DEBUG("Generating secure AES key of {} bytes", keySize);
  SecureVector<uint8_t> key(keySize);
  if (RAND_bytes(key.data(), toOpenSslInt(keySize, "AES key size")) != 1) {
    CAT_LOG_ERROR("Failed to generate random bytes for AES key");
    unsigned long err = ERR_get_error();
    if (err == 0) {
      throwOsError("RAND_bytes");
    } else {
      throw CryptoError("Failed to generate random key: OpenSSL error " +
                        std::to_string(err));
    }
  }
  CAT_LOG_DEBUG("Successfully generated secure AES key");
  return key;
}

std::vector<uint8_t> AesGcmAlgorithm::generateIV() {
  // 12 bytes IV for AES-GCM only
  std::vector<uint8_t> iv(crypto_constants::GCM_IV_SIZE);
  if (RAND_bytes(iv.data(), crypto_constants::GCM_IV_SIZE) != 1) {
    unsigned long err = ERR_get_error();
    if (err == 0) {
      throwOsError("RAND_bytes");
    } else {
      throw CryptoError("Failed to generate random IV: OpenSSL error " +
                        std::to_string(err));
    }
  }
  return iv;
}

std::vector<uint8_t> AesGcmAlgorithm::signImpl(std::span<const uint8_t>) const {
  throw CryptoError("AES-GCM algorithm does not support signing");
}

bool AesGcmAlgorithm::verifyImpl(std::span<const uint8_t>,
                                 std::span<const uint8_t>) const {
  throw CryptoError(
      "AES-GCM algorithm does not support signature verification");
}

std::vector<uint8_t> AesGcmAlgorithm::encryptImpl(
    std::span<const uint8_t> data, std::span<const uint8_t> iv,
    std::span<const uint8_t> aad) const {
  if (iv.size() != crypto_constants::GCM_IV_SIZE) {
    throw CryptoError("Invalid IV size for AES-GCM (must be 12 bytes)");
  }

  // Use RAII wrapper for automatic cleanup
  auto ctx = EvpCipherCtxWrapper(EVP_CIPHER_CTX_new());
  if (!ctx.get()) {
    throw CryptoError("Failed to create AES-GCM context");
  }

  // Determine cipher type based on key size
  const EVP_CIPHER* cipher;
  switch (key_.size()) {
    case crypto_constants::AES128_KEY_SIZE:
      cipher = EVP_aes_128_gcm();
      break;
    case crypto_constants::AES192_KEY_SIZE:
      cipher = EVP_aes_192_gcm();
      break;
    case crypto_constants::AES256_KEY_SIZE:
      cipher = EVP_aes_256_gcm();
      break;
    default:
      throw CryptoError("Invalid AES key size");
  }

  // Initialize encryption
  if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key_.data(), iv.data()) !=
      1) {
    throw CryptoError("Failed to initialize AES-GCM encryption");
  }

  // Feed AAD (Enc_structure for COSE_Encrypt0) before plaintext so the tag
  // covers the associated data. Skipped when empty to preserve behavior for
  // callers not using COSE.
  if (!aad.empty()) {
    int aad_out = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &aad_out, aad.data(),
                          static_cast<int>(aad.size())) != 1) {
      throw CryptoError("Failed to feed AES-GCM AAD");
    }
  }

  // Encrypt data
  std::vector<uint8_t> ciphertext(data.size() + crypto_constants::GCM_TAG_SIZE);
  int len;
  if (EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &len, data.data(),
                        toOpenSslInt(data.size(), "AES-GCM plaintext")) != 1) {
    throw CryptoError("Failed to encrypt data");
  }
  int ciphertext_len = len;

  // Finalize encryption
  if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + len, &len) != 1) {
    throw CryptoError("Failed to finalize AES-GCM encryption");
  }
  ciphertext_len += len;

  // Get authentication tag
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                          crypto_constants::GCM_TAG_SIZE,
                          ciphertext.data() + ciphertext_len) != 1) {
    throw CryptoError("Failed to get AES-GCM authentication tag");
  }

  ciphertext.resize(static_cast<size_t>(ciphertext_len) +
                    crypto_constants::GCM_TAG_SIZE);
  return ciphertext;
}

std::vector<uint8_t> AesGcmAlgorithm::decryptImpl(
    std::span<const uint8_t> encryptedData, std::span<const uint8_t> iv,
    std::span<const uint8_t> aad) const {
  if (iv.size() != crypto_constants::GCM_IV_SIZE) {
    throw CryptoError("Invalid IV size for AES-GCM (must be 12 bytes)");
  }

  if (encryptedData.size() < crypto_constants::GCM_TAG_SIZE) {
    throw CryptoError("Encrypted data too short (missing authentication tag)");
  }

  auto ctx = EvpCipherCtxWrapper(EVP_CIPHER_CTX_new());
  if (!ctx.get()) {
    throw CryptoError("Failed to create AES-GCM context");
  }

  // Determine cipher type based on key size
  const EVP_CIPHER* cipher;
  switch (key_.size()) {
    case crypto_constants::AES128_KEY_SIZE:
      cipher = EVP_aes_128_gcm();
      break;
    case crypto_constants::AES192_KEY_SIZE:
      cipher = EVP_aes_192_gcm();
      break;
    case crypto_constants::AES256_KEY_SIZE:
      cipher = EVP_aes_256_gcm();
      break;
    default:
      throw CryptoError("Invalid AES key size");
  }

  // Initialize decryption
  if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, key_.data(), iv.data()) !=
      1) {
    throw CryptoError("Failed to initialize AES-GCM decryption");
  }

  // Separate ciphertext and tag
  size_t ciphertext_len = encryptedData.size() - crypto_constants::GCM_TAG_SIZE;
  const uint8_t* ciphertext = encryptedData.data();
  const uint8_t* tag = encryptedData.data() + ciphertext_len;

  // Set authentication tag
  // Note: const_cast is safe here - OpenSSL's EVP_CTRL_GCM_SET_TAG only reads
  // the tag data, never modifies it. The non-const API is a legacy artifact.
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                          crypto_constants::GCM_TAG_SIZE,
                          const_cast<uint8_t*>(tag)) != 1) {
    throw CryptoError("Failed to set AES-GCM authentication tag");
  }

  // Feed AAD before ciphertext so the tag check covers it.
  if (!aad.empty()) {
    int aad_out = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &aad_out, aad.data(),
                          static_cast<int>(aad.size())) != 1) {
      throw CryptoError("Failed to feed AES-GCM AAD");
    }
  }

  // Decrypt data
  std::vector<uint8_t> plaintext(ciphertext_len);
  int len;
  if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len, ciphertext,
                        toOpenSslInt(ciphertext_len, "AES-GCM ciphertext")) !=
      1) {
    throw CryptoError("Failed to decrypt data");
  }
  int plaintext_len = len;

  // Finalize decryption (this verifies the authentication tag)
  int ret = EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + len, &len);

  if (ret <= 0) {
    throw CryptoError("AES-GCM authentication tag verification failed");
  }
  plaintext_len += len;

  plaintext.resize(static_cast<size_t>(plaintext_len));
  return plaintext;
}

int64_t AesGcmAlgorithm::algorithmId() const { return algorithmId_; }

//
// ChaCha20-Poly1305 Implementation
//

ChaCha20Poly1305Algorithm::ChaCha20Poly1305Algorithm(
    const std::vector<uint8_t>& key)
    : key_(key.begin(), key.end()) {
  if (key.size() != crypto_constants::ChaCha20_KEY_SIZE) {
    throw CryptoError("Invalid ChaCha20 key size (must be 32 bytes)");
  }
}

ChaCha20Poly1305Algorithm::ChaCha20Poly1305Algorithm(SecureVector<uint8_t> key)
    : key_(std::move(key)) {
  if (key_.size() != crypto_constants::ChaCha20_KEY_SIZE) {
    throw CryptoError("Invalid ChaCha20 key size (must be 32 bytes)");
  }
}

SecureVector<uint8_t> ChaCha20Poly1305Algorithm::generateSecureKey() {
  CAT_LOG_DEBUG("Generating secure ChaCha20 key of {} bytes",
                crypto_constants::ChaCha20_KEY_SIZE);
  SecureVector<uint8_t> key(crypto_constants::ChaCha20_KEY_SIZE);
  if (RAND_bytes(key.data(), crypto_constants::ChaCha20_KEY_SIZE) != 1) {
    CAT_LOG_ERROR("Failed to generate random bytes for ChaCha20 key");
    unsigned long err = ERR_get_error();
    if (err == 0) {
      throwOsError("RAND_bytes");
    } else {
      throw CryptoError("Failed to generate random key: OpenSSL error " +
                        std::to_string(err));
    }
  }
  CAT_LOG_DEBUG("Successfully generated secure ChaCha20 key");
  return key;
}

std::vector<uint8_t> ChaCha20Poly1305Algorithm::generateNonce() {
  std::vector<uint8_t> nonce(crypto_constants::ChaCha20_NONCE_SIZE);
  if (RAND_bytes(nonce.data(), crypto_constants::ChaCha20_NONCE_SIZE) != 1) {
    unsigned long err = ERR_get_error();
    if (err == 0) {
      throwOsError("RAND_bytes");
    } else {
      throw CryptoError("Failed to generate random nonce: OpenSSL error " +
                        std::to_string(err));
    }
  }
  return nonce;
}

std::vector<uint8_t> ChaCha20Poly1305Algorithm::signImpl(
    std::span<const uint8_t>) const {
  throw CryptoError("ChaCha20-Poly1305 algorithm does not support signing");
}

bool ChaCha20Poly1305Algorithm::verifyImpl(std::span<const uint8_t>,
                                           std::span<const uint8_t>) const {
  throw CryptoError(
      "ChaCha20-Poly1305 algorithm does not support signature verification");
}

std::vector<uint8_t> ChaCha20Poly1305Algorithm::encryptImpl(
    std::span<const uint8_t> data, std::span<const uint8_t> nonce,
    std::span<const uint8_t> aad) const {
  if (nonce.size() != crypto_constants::ChaCha20_NONCE_SIZE) {
    throw CryptoError(
        "Invalid nonce size for ChaCha20-Poly1305 (must be 12 bytes)");
  }

  auto ctx = EvpCipherCtxWrapper(EVP_CIPHER_CTX_new());
  if (!ctx.get()) {
    throw CryptoError("Failed to create ChaCha20-Poly1305 context");
  }

  // Initialize encryption
  if (EVP_EncryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr,
                         key_.data(), nonce.data()) != 1) {
    throw CryptoError("Failed to initialize ChaCha20-Poly1305 encryption");
  }

  // Feed AAD (COSE Enc_structure) before plaintext.
  if (!aad.empty()) {
    int aad_out = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &aad_out, aad.data(),
                          static_cast<int>(aad.size())) != 1) {
      throw CryptoError("Failed to feed ChaCha20-Poly1305 AAD");
    }
  }

  // Encrypt data
  std::vector<uint8_t> ciphertext(data.size() +
                                  crypto_constants::ChaCha20_TAG_SIZE);
  int len;
  if (EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &len, data.data(),
                        toOpenSslInt(data.size(), "ChaCha20 plaintext")) != 1) {
    throw CryptoError("Failed to encrypt data");
  }
  int ciphertext_len = len;

  // Finalize encryption
  if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + len, &len) != 1) {
    throw CryptoError("Failed to finalize ChaCha20-Poly1305 encryption");
  }
  ciphertext_len += len;

  // Get authentication tag
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG,
                          crypto_constants::ChaCha20_TAG_SIZE,
                          ciphertext.data() + ciphertext_len) != 1) {
    throw CryptoError("Failed to get ChaCha20-Poly1305 authentication tag");
  }

  ciphertext.resize(static_cast<size_t>(ciphertext_len) +
                    crypto_constants::ChaCha20_TAG_SIZE);
  return ciphertext;
}

std::vector<uint8_t> ChaCha20Poly1305Algorithm::decryptImpl(
    std::span<const uint8_t> encryptedData, std::span<const uint8_t> nonce,
    std::span<const uint8_t> aad) const {
  if (nonce.size() != crypto_constants::ChaCha20_NONCE_SIZE) {
    throw CryptoError(
        "Invalid nonce size for ChaCha20-Poly1305 (must be 12 bytes)");
  }

  if (encryptedData.size() < crypto_constants::ChaCha20_TAG_SIZE) {
    throw CryptoError("Encrypted data too short (missing authentication tag)");
  }

  // Use RAII wrapper for automatic cleanup
  auto ctx = EvpCipherCtxWrapper(EVP_CIPHER_CTX_new());
  if (!ctx.get()) {
    throw CryptoError("Failed to create ChaCha20-Poly1305 context");
  }

  // Initialize decryption
  if (EVP_DecryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr,
                         key_.data(), nonce.data()) != 1) {
    throw CryptoError("Failed to initialize ChaCha20-Poly1305 decryption");
  }

  // Separate ciphertext and tag
  size_t ciphertext_len =
      encryptedData.size() - crypto_constants::ChaCha20_TAG_SIZE;
  const uint8_t* ciphertext = encryptedData.data();
  const uint8_t* tag = encryptedData.data() + ciphertext_len;

  // Set authentication tag
  // Note: const_cast is safe here - OpenSSL's EVP_CTRL_AEAD_SET_TAG only reads
  // the tag data, never modifies it. The non-const API is a legacy artifact.
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG,
                          crypto_constants::ChaCha20_TAG_SIZE,
                          const_cast<uint8_t*>(tag)) != 1) {
    throw CryptoError("Failed to set ChaCha20-Poly1305 authentication tag");
  }

  // Feed AAD before ciphertext so tag check covers it.
  if (!aad.empty()) {
    int aad_out = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &aad_out, aad.data(),
                          static_cast<int>(aad.size())) != 1) {
      throw CryptoError("Failed to feed ChaCha20-Poly1305 AAD");
    }
  }

  // Decrypt data
  std::vector<uint8_t> plaintext(ciphertext_len);
  int len;
  if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len, ciphertext,
                        toOpenSslInt(ciphertext_len, "ChaCha20 ciphertext")) !=
      1) {
    throw CryptoError("Failed to decrypt data");
  }
  int plaintext_len = len;

  // Finalize decryption (this verifies the authentication tag)
  int ret = EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + len, &len);

  if (ret <= 0) {
    throw CryptoError(
        "ChaCha20-Poly1305 authentication tag verification failed");
  }
  plaintext_len += len;

  plaintext.resize(static_cast<size_t>(plaintext_len));
  return plaintext;
}

int64_t ChaCha20Poly1305Algorithm::algorithmId() const {
  return ALG_ChaCha20_Poly1305;
}

}  // namespace catapult