/**
 * @file cose_key.hpp
 * @brief COSE_Key public keys, RFC 9679 / RFC 7638 thumbprints, and the
 *        verifier / signing-key pair used for CAT-4-MOQT DPoP proofs.
 *
 * draft-ietf-moq-c4m §"DPoP for MOQT": the proof carries the client key as a
 * COSE_Key inside its `kccs` header and the token binds it with `cnf.ckt`
 * (RFC 9679 COSE Key Thumbprint) or, for CAT compatibility, `cnf.jkt`
 * (RFC 7638 JWK SHA-256 thumbprint of the equivalent JWK).
 *
 * Supported key / algorithm pairs (anything else is rejected at parse or
 * verifier-construction time):
 *
 *   | alg         | kty | crv            | notes                       |
 *   |-------------|-----|----------------|-----------------------------|
 *   | ES256 (-7)  | EC2 | P-256 (1)      | MUST per draft              |
 *   | ES384 (-35) | EC2 | P-384 (2)      | SHOULD per draft            |
 *   | EdDSA (-8)  | OKP | Ed25519 (6)    | SHOULD per draft            |
 *   | PS256 (-37) | RSA | —              | 2048..4096-bit modulus      |
 *
 * Private key material (`d`, RSA private parameters) inside a COSE_Key is
 * rejected: a proof that leaks its private key cannot prove possession.
 */

#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "crypto.hpp"

#ifdef CATAPULT_COSE_KEY_FROM_ITEM
struct cbor_item_t;
#endif

namespace catapult {

/// COSE key-type values (RFC 9053 §7).
namespace cose_kty {
inline constexpr int64_t OKP = 1;
inline constexpr int64_t EC2 = 2;
inline constexpr int64_t RSA = 3;
}  // namespace cose_kty

/// COSE elliptic-curve identifiers (RFC 9053 §7.1).
namespace cose_crv {
inline constexpr int64_t P256 = 1;
inline constexpr int64_t P384 = 2;
inline constexpr int64_t ED25519 = 6;
}  // namespace cose_crv

using Sha256Digest = std::array<uint8_t, 32>;

/**
 * @brief A validated COSE_Key public key.
 *
 * Construction (via `decode`) enforces exact coordinate sizes for
 * the curve, rejects private parameters and unknown labels, and requires that
 * an embedded `alg` (label 3) be consistent with the key type.
 */
struct CosePublicKey {
  int64_t kty = 0;
  std::optional<int64_t> crv;  ///< EC2 / OKP only
  std::optional<int64_t> alg;  ///< optional COSE_Key `alg` (label 3)
  std::vector<uint8_t> x;      ///< EC2 / OKP x coordinate
  std::vector<uint8_t> y;      ///< EC2 y coordinate
  std::vector<uint8_t> n;      ///< RSA modulus (no leading zero)
  std::vector<uint8_t> e;      ///< RSA public exponent (no leading zero)

  /// Parse a CBOR-encoded COSE_Key. Throws `InvalidClaimValueError`.
  static CosePublicKey decode(std::span<const uint8_t> cbor);

#ifdef CATAPULT_COSE_KEY_FROM_ITEM
  // Not public API: defined only while building catapult, for src/cwt.cpp
  // until it calls internal::decodeCoseKey. Delete together with
  // src/cose_key_from_item.cpp.
  static CosePublicKey fromItem(const cbor_item_t* item);
#endif

  /// Import a DER SubjectPublicKeyInfo. The key type and curve must match
  /// `alg_id` (ES256, ES384, EdDSA or PS256). Throws `CryptoError`.
  static CosePublicKey fromPublicKeyDer(int64_t alg_id,
                                        std::span<const uint8_t> der);

  /// Deterministic CBOR encoding (RFC 8949 §4.2.1) of the key, including
  /// `alg` when set.
  [[nodiscard]] std::vector<uint8_t> encode() const;

  /// RFC 9679 COSE Key Thumbprint (SHA-256) — the `cnf.ckt` value.
  [[nodiscard]] Sha256Digest thumbprint() const;

  /// RFC 7638 JWK SHA-256 thumbprint of the equivalent JWK — `cnf.jkt`.
  [[nodiscard]] Sha256Digest jwkThumbprint() const;

  /// True when `alg_id` is a signature algorithm this key can be used with.
  [[nodiscard]] bool supportsAlgorithm(int64_t alg_id) const noexcept;

  friend bool operator==(const CosePublicKey&, const CosePublicKey&) = default;
};

/**
 * @brief Immutable public-key verifier for one (key, alg) pair.
 *
 * Thread-safe: `verify` may be called concurrently from any number of
 * threads. Construction performs point-on-curve / modulus-size validation and
 * is the expensive step; callers should cache instances (see
 * `DpopProofValidator`).
 */
class CoseVerifier {
 public:
  /// Throws `CryptoError` if the key is unusable for `alg_id`.
  static std::shared_ptr<const CoseVerifier> create(const CosePublicKey& key,
                                                    int64_t alg_id);

  /// Verify a COSE signature (raw r||s for ECDSA) over `data`.
  [[nodiscard]] bool verify(std::span<const uint8_t> data,
                            std::span<const uint8_t> signature) const noexcept;

  [[nodiscard]] int64_t algorithm() const noexcept { return alg_; }

  ~CoseVerifier();
  CoseVerifier(const CoseVerifier&) = delete;
  CoseVerifier& operator=(const CoseVerifier&) = delete;

 private:
  CoseVerifier(EVP_PKEY* key, int64_t alg) noexcept : key_(key), alg_(alg) {}
  EVP_PKEY* key_;
  int64_t alg_;
};

/**
 * @brief Asymmetric signing key for DPoP proofs (client side).
 *
 * Move-only. Signing is thread-safe.
 */
class CoseSigningKey {
 public:
  /// Generate a fresh key for `alg_id` (ES256, ES384, EdDSA, PS256).
  static CoseSigningKey generate(int64_t alg_id);

  /// Import a DER private key (PKCS#8 or traditional). The key type and
  /// curve must match `alg_id`.
  static CoseSigningKey fromPrivateKeyDer(int64_t alg_id,
                                          std::span<const uint8_t> der);

  /// Produce a COSE signature (raw r||s for ECDSA) over `data`.
  [[nodiscard]] std::vector<uint8_t> sign(std::span<const uint8_t> data) const;

  [[nodiscard]] int64_t algorithm() const noexcept { return alg_; }
  [[nodiscard]] const CosePublicKey& publicKey() const noexcept {
    return public_key_;
  }

  CoseSigningKey(CoseSigningKey&&) noexcept;
  CoseSigningKey& operator=(CoseSigningKey&&) noexcept;
  CoseSigningKey(const CoseSigningKey&) = delete;
  CoseSigningKey& operator=(const CoseSigningKey&) = delete;
  ~CoseSigningKey();

 private:
  CoseSigningKey(EVP_PKEY* key, int64_t alg);
  EVP_PKEY* key_ = nullptr;
  int64_t alg_ = 0;
  CosePublicKey public_key_;
};

}  // namespace catapult
