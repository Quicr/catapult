/**
 * @file key_material.hpp
 * @brief Loading issuer and DPoP keys from PEM or DER, and deriving HMAC
 *        keys from configured secrets.
 *
 * Relays and issuers keep keys in files. `KeyMaterial` reads one (private or
 * public, PEM or DER), infers the COSE algorithm from the key type, and
 * produces what each use needs: a token signer or verifier, a DPoP proof
 * signing key, or a COSE public key for `cnf` thumbprints.
 */

#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "cose_key.hpp"
#include "crypto.hpp"

namespace catapult {

/**
 * @brief A private or public key read from PEM or DER.
 */
struct KeyMaterial {
  /// COSE algorithm implied by the key type: ES256 (P-256), ES384 (P-384),
  /// PS256 (RSA) or EdDSA (Ed25519).
  int64_t alg = 0;
  /// True when the input held a private key.
  bool has_private = false;
  /// DER private key (traditional or PKCS#8) when `has_private`.
  SecureVector<uint8_t> private_der;
  /// DER SubjectPublicKeyInfo, always set.
  std::vector<uint8_t> public_der;

  /// Parse PEM (`-----BEGIN ... KEY-----`) or DER, private or public.
  /// Encrypted PEM is refused rather than prompting for a password.
  /// @throws CryptoError on anything else.
  static KeyMaterial parse(std::span<const uint8_t> pem_or_der);
  static KeyMaterial parse(std::string_view pem_or_der);

  /// Read and parse a key file. @throws CryptoError.
  static KeyMaterial readFile(const std::string& path);

  /// Token signer and verifier (with a private key) or verifier only, for
  /// ES256 or PS256 keys. @throws CryptoError for other key types.
  [[nodiscard]] std::unique_ptr<CryptographicAlgorithm> tokenAlgorithm() const;

  /// DPoP proof signing key (ES256, ES384 or EdDSA). Needs a private key.
  /// @throws CryptoError otherwise.
  [[nodiscard]] CoseSigningKey dpopSigningKey() const;

  /// The public key as a COSE_Key, e.g. for `cnf.ckt` / `cnf.jkt`
  /// thumbprints of a client key.
  [[nodiscard]] CosePublicKey cosePublicKey() const;
};

/**
 * @brief HKDF-SHA256 (RFC 5869): derive `length` bytes from `secret`.
 *
 * For turning a configured shared secret into an HMAC key bound to one
 * purpose through `salt` and `info`.
 * @throws CryptoError if `length` is 0 or more than 255 * 32 bytes.
 */
[[nodiscard]] SecureVector<uint8_t> hkdfSha256(std::span<const uint8_t> secret,
                                               std::string_view salt,
                                               std::string_view info,
                                               size_t length = 32);

}  // namespace catapult
