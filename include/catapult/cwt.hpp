/**
 * @file cat_cwt.hpp
 * @brief CBOR Web Token (CWT) structure and encoding/decoding
 */

#pragma once

#include <concepts>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "error.hpp"
#include "parse_limits.hpp"
#include "token.hpp"

// Forward declarations for CBOR types
typedef struct cbor_item_t cbor_item_t;

namespace catapult {

// Forward declarations
class KeyResolver;
class CryptographicAlgorithm;
class ClaimBuffers;
struct VerifiedCwt;
namespace internal {
struct TokenRecycler;
struct StrictCborOptions;
}  // namespace internal

/**
 * @brief RAII wrapper for CBOR items
 */
struct CborItemDeleter {
  void operator()(cbor_item_t* item) const noexcept;
};
using CborItemPtr = std::unique_ptr<cbor_item_t, CborItemDeleter>;

/**
 * @brief RAII wrapper for CBOR buffer
 */
struct CborBufferDeleter {
  void operator()(unsigned char* buffer) const noexcept;
};
using CborBufferPtr = std::unique_ptr<unsigned char, CborBufferDeleter>;

/**
 * @brief CBOR encoding
 */
template <typename T>
concept CborEncodable = requires(T t) {
  { t.has_value() } -> std::convertible_to<bool>;
  { t.value() };
};

/**
 * @brief Why a CWT was rejected.
 *
 * Verification reports these instead of throwing: every rejection an
 * attacker can cause costs no exception, which matters under a flood of
 * bad tokens.
 */
enum class CwtRejection : uint8_t {
  TooLarge,              ///< over the `ParseLimits` byte limits
  MalformedBase64,       ///< verifyBase64(): not base64url
  MalformedCbor,         ///< not strict CBOR, or nested too deep
  BadStructure,          ///< not a COSE message catapult accepts
  BadHeader,             ///< breaks a COSE header rule (RFC 9052 §3)
  MissingAlgorithm,      ///< no protected `alg`
  AlgorithmMismatch,     ///< `alg` is not the key's algorithm
  UnsupportedAlgorithm,  ///< `alg` is not one catapult verifies
  UnknownKey,            ///< no key for the token's (`kid`, `alg`)
  BadSignature,          ///< signature, MAC or AEAD tag did not verify
  IssuerNotAllowed,      ///< the key may not sign for the token's `iss`
  BadClaims,             ///< the verified claims do not decode
};

/// A short, stable name for `r`, for logs and metric labels.
std::string_view rejectionToString(CwtRejection r) noexcept;

/**
 * @brief Thrown by `Result<..., CwtRejection>::value()` on a rejection,
 *        for callers that prefer exceptions.
 */
class CwtRejectedError : public CatError {
 public:
  explicit CwtRejectedError(CwtRejection reason);
  CwtRejection reason() const noexcept { return reason_; }

 private:
  CwtRejection reason_;
};

/// Lets `Result::value()` throw CwtRejectedError.
[[noreturn]] void throwResultError(CwtRejection r);

/**
 * @brief The COSE protected header of a CWT: routing metadata.
 */
struct CwtHeader {
  int64_t alg = 0;                 ///< COSE algorithm (label 1)
  std::optional<std::string> kid;  ///< key ID (label 4)
  std::optional<std::string> typ;  ///< content type (label 16)
};

/**
 * @brief Which keys a multi-signed CWT must be signed with.
 */
enum class MultiSignaturePolicy {
  RequireAll,  ///< every configured key has a verified signature
  RequireAny,  ///< at least one; every signature present must verify
};

/**
 * @brief CWT creation mode enumeration
 */
enum class CwtMode {
  Signed,       ///< Signed CWT (COSE_Sign1) - single signature
  MultiSigned,  ///< Multi-signed CWT (COSE_Sign) - multiple signatures
  MACed,        ///< MACed CWT (COSE_Mac0)
  Encrypted     ///< Encrypted CWT (COSE_Encrypt0)
};

/**
 * @brief COSE signature structure for multi-signature support
 */
struct CoseSignature {
  std::vector<uint8_t>
      protectedHeader;             ///< Signature-specific protected header
  std::vector<uint8_t> signature;  ///< Digital signature bytes
  int64_t algorithmId;             ///< Algorithm ID for this signature

  CoseSignature(const std::vector<uint8_t>& header,
                const std::vector<uint8_t>& sig, int64_t algId)
      : protectedHeader(header), signature(sig), algorithmId(algId) {}
};

/**
 * @brief CBOR Web Token (CWT) per RFC 8392.
 *
 * Encapsulates a CAT token payload with COSE security (signing, MAC, or
 * encryption). Supports COSE_Sign1, COSE_Sign (multi-signature), COSE_Mac0,
 * and COSE_Encrypt0 envelopes.
 *
 * Typical creation flow:
 *   Cwt cwt(ALG_HMAC256_256, token);
 *   cwt.withKeyId("key-1");
 *   auto bytes = cwt.createCwt(CwtMode::MACed, hmacAlgorithm);
 *
 * Typical validation flow:
 *   auto header = Cwt::decodeHeader(bytes);  // extract kid without crypto
 *   auto cwt = Cwt::validateCwt(bytes, algorithm);  // full verification
 */
class Cwt {
 public:
  CwtHeader header;                       ///< CWT header
  CatToken payload;                       ///< Token payload
  std::vector<uint8_t> signature;         ///< Digital signature (COSE_Sign1)
  std::vector<CoseSignature> signatures;  ///< Multiple signatures (COSE_Sign)

  /**
   * @brief Construct a CWT with algorithm and token
   * @param alg COSE algorithm identifier
   * @param token CAT token payload
   */
  Cwt(int64_t alg, const CatToken& token);
  /// As above, taking ownership of the token instead of copying it.
  Cwt(int64_t alg, CatToken&& token);

  /**
   * @brief Set the key ID in the header
   * @param kid Key identifier
   * @return Reference to this CWT for chaining
   */
  Cwt& withKeyId(const std::string& kid);

  /**
   * @brief Add a signature for COSE_Sign (multi-signature) mode.
   * @param algorithm Cryptographic algorithm for this signature
   * @param signatureHeader Optional signature-specific protected header
   * @return Reference to this CWT for chaining
   */
  Cwt& addSignature(const class CryptographicAlgorithm& algorithm,
                    const std::vector<uint8_t>& signatureHeader = {});

  /**
   * @brief Encode the payload to CBOR format
   * @return CBOR-encoded payload bytes
   */
  std::vector<uint8_t> encodePayload() const;

  /**
   * @brief Decode a payload from CBOR format
   * @param cborData CBOR-encoded data
   * @return Decoded CAT token
   */
  static CatToken decodePayload(std::span<const uint8_t> cborData);

  /**
   * @brief decodePayload() that takes the decoded token's strings and
   *        vectors from `buffers` where it can, so that a token shaped
   *        like one recycled before decodes without allocating.
   */
  static CatToken decodePayload(std::span<const uint8_t> cborData,
                                ClaimBuffers& buffers);

  /**
   * @brief Create and sign/MAC/encrypt a CWT (RFC 8392)
   * @param mode Creation mode (Signed, MACed, or Encrypted)
   * @param algorithm Cryptographic algorithm implementation
   * @return Raw CBOR-encoded CWT bytes
   */
  std::vector<uint8_t> createCwt(
      CwtMode mode, const class CryptographicAlgorithm& algorithm) const;

  /**
   * @brief Decode the COSE protected header from a CWT without MAC/signature
   *        verification.
   *
   * Parses only the outer CBOR array and the protected-header bytestring to
   * extract routing metadata (alg, kid, typ). No cryptographic operations are
   * performed, so the returned header MUST NOT be trusted for authorization
   * decisions — use it solely to select which key to pass to validateCwt().
   *
   * @param cwtBytes Raw CBOR-encoded CWT bytes (COSE_Sign1, COSE_Mac0, or
   *                 COSE_Encrypt0)
   * @return CwtHeader populated with alg, and optionally kid and typ
   * @throws InvalidCborError if the bytes are not valid CBOR
   * @throws InvalidTokenFormatError if the structure is not a valid COSE array
   *         or the protected header cannot be decoded
   */
  static CwtHeader decodeHeader(std::span<const uint8_t> cwtBytes);

  /**
   * @brief decodeHeader() with caller-supplied parse limits, which bound
   *        the whole token. Pass the same limits as to validateCwt().
   * @throws InvalidParseLimitsError if `limits` exceed the ceilings in
   *         `parse_limits.hpp`
   */
  static CwtHeader decodeHeader(std::span<const uint8_t> cwtBytes,
                                const ParseLimits& limits);

  /**
   * @brief Validate a COSE_Sign1 CWT from raw CBOR bytes (RFC 8392)
   * @param cwtBytes Raw CBOR-encoded CWT bytes
   * @param algorithm Cryptographic algorithm implementation
   * @return Decoded and verified CWT instance
   * @throws CryptoError if validation fails
   * @throws InvalidTokenFormatError if token is COSE_Sign format
   */
  static Cwt validateCwt(std::span<const uint8_t> cwtBytes,
                         const class CryptographicAlgorithm& algorithm);

  /**
   * @brief validateCwt() with caller-supplied parse limits.
   *
   * `max_decoded_cbor_bytes` and `max_cbor_depth` bound the whole token.
   * The limits are checked first (see `parse_limits.hpp`); the claims
   * inside keep the default bounds, since a larger signature does not
   * make the claims any larger.
   *
   * @throws InvalidParseLimitsError if `limits` exceed the ceilings
   */
  static Cwt validateCwt(std::span<const uint8_t> cwtBytes,
                         const class CryptographicAlgorithm& algorithm,
                         const ParseLimits& limits);

  /**
   * @brief Validate a COSE_Sign1 CWT with a KeyResolver.
   *
   * Extracts (`kid`, `alg`) from the protected header before any
   * cryptographic work and asks the resolver for the matching verifier.
   * The resolver's `resolve()` MUST throw on unknown routing metadata;
   * this overload never falls back to a default key.
   *
   * @throws MissingKeyError (via the resolver) if the key set does not
   *         cover the presented (kid, alg).
   * @throws CryptoError, InvalidCborError, InvalidTokenFormatError as with
   *         the algorithm-taking overload above.
   */
  static Cwt validateCwt(std::span<const uint8_t> cwtBytes,
                         const class KeyResolver& resolver);

  /**
   * @brief The KeyResolver overload with caller-supplied parse limits,
   *        applied to the header read and the validation alike.
   */
  static Cwt validateCwt(std::span<const uint8_t> cwtBytes,
                         const class KeyResolver& resolver,
                         const ParseLimits& limits);

  using Rejection = CwtRejection;

  /**
   * @brief validateCwt() that reports a rejection instead of throwing it.
   *
   * Accepts exactly the tokens validateCwt() accepts. For COSE_Sign1 and
   * COSE_Mac0, every rejection an attacker without the key can cause
   * (malformed input, header rules, unknown keys, bad signatures) is
   * reported without an exception, which matters under a flood of bad
   * tokens. Claims are decoded only after the signature verifies; an
   * error there, and any COSE_Encrypt0 rejection, is caught and reported
   * as `BadClaims` or its kind.
   *
   * @param why set to the reason when the result is empty; may be null
   * @return the verified token, or nullopt
   * @throws InvalidParseLimitsError if `limits` exceed the ceilings
   * @throws std::bad_alloc
   */
  static std::optional<Cwt> tryValidateCwt(
      std::span<const uint8_t> cwtBytes,
      const class CryptographicAlgorithm& algorithm,
      const ParseLimits& limits = ParseLimits::defaults(),
      Rejection* why = nullptr, ClaimBuffers* buffers = nullptr);

  /// tryValidateCwt() with a KeyResolver, which it queries with
  /// KeyResolver::find(). `buffers`, when given, is used as by
  /// decodePayload(bytes, buffers).
  static std::optional<Cwt> tryValidateCwt(
      std::span<const uint8_t> cwtBytes, const class KeyResolver& resolver,
      const ParseLimits& limits = ParseLimits::defaults(),
      Rejection* why = nullptr, ClaimBuffers* buffers = nullptr);

  using MultiSignaturePolicy = ::catapult::MultiSignaturePolicy;

  /**
   * @brief Validate a multi-signed CWT with per-signature algorithms
   * @param cwtBytes Raw CBOR-encoded CWT bytes
   * @param algorithms Map of algorithm ID to verifier. Each verifier's
   *        `algorithmId()` must equal its key.
   * @param policy By default every configured signer must have signed;
   *        a token signed by a subset is rejected.
   * @return Decoded and verified CWT instance
   * @throws CryptoError if validation fails
   */
  static Cwt validateMultiSignedCwt(
      std::span<const uint8_t> cwtBytes,
      const std::map<
          int64_t, std::reference_wrapper<const class CryptographicAlgorithm>>&
          algorithms,
      MultiSignaturePolicy policy = MultiSignaturePolicy::RequireAll);

  // Base64url convenience helpers

  /**
   * @brief Create CWT and return as base64url-encoded string
   */
  std::string createCwtBase64(
      CwtMode mode, const class CryptographicAlgorithm& algorithm) const;

  /**
   * @brief Validate a base64url-encoded CWT string
   */
  static Cwt validateCwtBase64(const std::string& encodedCwt,
                               const class CryptographicAlgorithm& algorithm);

  /**
   * @brief Validate a base64url-encoded CWT string with caller-supplied
   *        parse limits.
   *
   * Same contract as the default overload; the limits are validated (see
   * `parse_limits.hpp`) before any parse work runs. Callers pass a
   * tightened `ParseLimits` when their transport layer already enforces
   * smaller ceilings — the library never runs a limit looser than the
   * default. See FC-9 in `docs/security-invariants.md`.
   */
  static Cwt validateCwtBase64(const std::string& encodedCwt,
                               const class CryptographicAlgorithm& algorithm,
                               const ParseLimits& limits);

  /**
   * @brief Validate a base64url-encoded CWT string with a KeyResolver.
   *
   * Convenience overload; see the raw-bytes variant for contract details.
   */
  static Cwt validateCwtBase64(const std::string& encodedCwt,
                               const class KeyResolver& resolver);

  /**
   * @brief Validate a base64url-encoded CWT string with a KeyResolver
   *        and caller-supplied parse limits.
   */
  static Cwt validateCwtBase64(const std::string& encodedCwt,
                               const class KeyResolver& resolver,
                               const ParseLimits& limits);

  /**
   * @brief Validate a base64url-encoded multi-signed CWT
   */
  static Cwt validateMultiSignedCwtBase64(
      const std::string& encodedCwt,
      const std::map<
          int64_t, std::reference_wrapper<const class CryptographicAlgorithm>>&
          algorithms,
      MultiSignaturePolicy policy = MultiSignaturePolicy::RequireAll);

  /**
   * @brief Create COSE header for the CWT
   * @return CBOR-encoded COSE header bytes
   */
  std::vector<uint8_t> createCoseHeader() const;
};

/**
 * @brief Buffers kept between decodes, so that decoding tokens shaped like
 *        ones seen before allocates nothing.
 *
 * A relay that validates every request hands each token back when it is
 * done with it; the next decode reuses that token's strings and vectors
 * (claim keys, `iss`, `sub`, `aud`, `cti`, the `moqt` scopes) instead of
 * allocating new ones. A decoded token never holds anything of a recycled
 * one: the decode builds a new token as always, and every buffer it takes
 * is emptied or overwritten first.
 *
 * Bounded: only a few dozen buffers are kept, none larger than 4 KiB. Not
 * thread-safe; keep one per thread.
 *
 * @code
 *   thread_local ClaimBuffers buffers;
 *   auto cwt = Cwt::tryValidateCwt(bytes, resolver, limits, &why, &buffers);
 *   if (cwt) { ...authorize with cwt->payload...;
 * buffers.recycle(*std::move(cwt)); }
 * @endcode
 */
class ClaimBuffers {
 public:
  ClaimBuffers();
  ~ClaimBuffers();
  ClaimBuffers(ClaimBuffers&&) noexcept;
  ClaimBuffers& operator=(ClaimBuffers&&) noexcept;
  ClaimBuffers(const ClaimBuffers&) = delete;
  ClaimBuffers& operator=(const ClaimBuffers&) = delete;

  /// Keep the buffers of a token the caller has finished with. Like any
  /// moved-from object, `done` is left valid but unspecified.
  void recycle(CatToken&& done);
  void recycle(Cwt&& done) { recycle(std::move(done.payload)); }
  /// Keep the buffers of a verified token, its `kid` included.
  void recycle(VerifiedCwt&& done);

 private:
  friend struct internal::TokenRecycler;
  std::unique_ptr<internal::TokenRecycler> pools_;
};

// ---------------------------------------------------------------------------
// Verifying
// ---------------------------------------------------------------------------

/**
 * @brief A CWT whose signature, MAC or AEAD tag verified.
 *
 * Verification covers the token's bytes only. Claims that depend on the
 * request or the clock (`exp`, `nbf`, scopes, DPoP, replay) are checked
 * by `CatTokenValidator` against `claims`, on every request.
 */
struct VerifiedCwt {
  CatToken claims;
  int64_t alg = 0;                 ///< algorithm of the key that verified it
  std::optional<std::string> kid;  ///< protected `kid`, when present
};

/**
 * @brief Verifies COSE_Sign1, COSE_Mac0 and COSE_Encrypt0 CWTs against a
 *        set of keys, under fixed parse limits.
 *
 * Build one at start-up and share it: `verify()` is const and safe to call
 * from many threads, as long as the key resolver is.
 *
 * @code
 *   const CwtVerifier verifier(keys);              // a KeyResolver
 *   auto cwt = verifier.verify(bytes);
 *   if (!cwt) return deny(rejectionToString(cwt.error()));
 *   validator.validate(cwt->claims, context);      // exp, scope, ...
 * @endcode
 *
 * The key is chosen by the protected (`kid`, `alg`) through
 * `KeyResolver::find()`, before any cryptographic work. After the
 * signature verifies, `KeyResolver::allowsIssuer()` must accept the
 * token's `iss`.
 */
class CwtVerifier {
 public:
  using Outcome = Result<VerifiedCwt, CwtRejection>;

  /// @throws InvalidParseLimitsError if `limits` exceed the ceilings in
  ///         `parse_limits.hpp`
  /// @throws std::invalid_argument if `keys` is null
  explicit CwtVerifier(std::shared_ptr<const KeyResolver> keys,
                       const ParseLimits& limits = ParseLimits::defaults());

  /// A verifier with one key, used whatever `kid` a token carries. The
  /// token's `alg` must still be the key's.
  explicit CwtVerifier(std::shared_ptr<const CryptographicAlgorithm> key,
                       const ParseLimits& limits = ParseLimits::defaults());

  CwtVerifier(const CwtVerifier&);
  CwtVerifier& operator=(const CwtVerifier&);
  CwtVerifier(CwtVerifier&&) noexcept;
  CwtVerifier& operator=(CwtVerifier&&) noexcept;
  ~CwtVerifier();

  /// Verify raw CWT bytes. Throws nothing but std::bad_alloc and what
  /// the KeyResolver throws.
  Outcome verify(std::span<const uint8_t> token) const;

  /// verify() that decodes the claims into `buffers`, so that tokens
  /// shaped like recycled ones decode without allocating.
  Outcome verify(std::span<const uint8_t> token, ClaimBuffers& buffers) const;

  /// verify() for a base64url token, whose encoded size is checked
  /// against `ParseLimits::max_encoded_token_bytes` before decoding.
  Outcome verifyBase64(std::string_view token) const;

  const ParseLimits& limits() const noexcept { return limits_; }

 private:
  Outcome run(std::span<const uint8_t> token, ClaimBuffers* buffers) const;

  std::shared_ptr<const KeyResolver> keys_;
  ParseLimits limits_;
  // Envelope options for non-default limits; null for the defaults.
  std::shared_ptr<const internal::StrictCborOptions> envelope_;
};

/// A COSE_Sign CWT whose signatures verified.
struct VerifiedMultiSignedCwt {
  CatToken claims;
  std::vector<int64_t> signers;  ///< algorithm of each verified signature
};

/**
 * @brief Verifies multi-signed (COSE_Sign) CWTs, one key per algorithm.
 */
class MultiSignedCwtVerifier {
 public:
  using Outcome = Result<VerifiedMultiSignedCwt, CwtRejection>;

  /// @throws std::invalid_argument if `keys` is empty, holds a null key or
  ///         two keys of one algorithm
  /// @throws InvalidParseLimitsError if `limits` exceed the ceilings
  explicit MultiSignedCwtVerifier(
      std::vector<std::shared_ptr<const CryptographicAlgorithm>> keys,
      MultiSignaturePolicy policy = MultiSignaturePolicy::RequireAll,
      const ParseLimits& limits = ParseLimits::defaults());

  /// Verify raw CWT bytes. Throws only std::bad_alloc.
  Outcome verify(std::span<const uint8_t> token) const;
  Outcome verifyBase64(std::string_view token) const;

 private:
  std::map<int64_t, std::shared_ptr<const CryptographicAlgorithm>> keys_;
  MultiSignaturePolicy policy_;
  ParseLimits limits_;
};

/**
 * @brief Read the protected header of a CWT without verifying it.
 *
 * For tools and diagnostics: nothing here is authenticated, so it must
 * not drive an authorization decision. `CwtVerifier` routes keys itself.
 */
Result<CwtHeader, CwtRejection> peekCwtHeader(
    std::span<const uint8_t> token,
    const ParseLimits& limits = ParseLimits::defaults());

// ---------------------------------------------------------------------------
// Issuing
// ---------------------------------------------------------------------------

/// Protected-header fields of an issued CWT.
struct CwtIssueOptions {
  std::optional<std::string> kid;          ///< `kid` (label 4)
  std::optional<std::string> typ = "CAT";  ///< `typ` (label 16)
};

/**
 * @brief Issue a CWT carrying `claims`, protected by `key`.
 *
 * The COSE message follows from the key: COSE_Mac0 for a MAC key,
 * COSE_Sign1 for a signing key, COSE_Encrypt0 for an AEAD key. The
 * message is tagged (RFC 9052 §2).
 *
 * @throws CatError if the claims do not encode or the key cannot sign
 */
std::vector<uint8_t> issueCwt(const CatToken& claims,
                              const CryptographicAlgorithm& key,
                              const CwtIssueOptions& options = {});

/// issueCwt(), base64url-encoded.
std::string issueCwtBase64(const CatToken& claims,
                           const CryptographicAlgorithm& key,
                           const CwtIssueOptions& options = {});

/// Issue a multi-signed (COSE_Sign) CWT, one signature per key.
/// @throws CatError if `keys` is empty or a key cannot sign
std::vector<uint8_t> issueMultiSignedCwt(
    const CatToken& claims,
    const std::vector<std::reference_wrapper<const CryptographicAlgorithm>>&
        keys,
    const CwtIssueOptions& options = {});

// ---------------------------------------------------------------------------
// Claims codec
// ---------------------------------------------------------------------------

/// The CBOR claims set of `claims`, as a CWT carries it.
/// @throws CatError if a claim does not encode
std::vector<uint8_t> encodeClaims(const CatToken& claims);

/**
 * @brief Decode a CBOR claims set. Verifies nothing.
 *
 * For tools and tests; relays get claims from `CwtVerifier`.
 *
 * @throws InvalidCborError, InvalidTokenFormatError or another CatError
 *         naming the claim that does not decode
 */
CatToken decodeClaims(std::span<const uint8_t> cbor);

/// decodeClaims() into recycled buffers; see ClaimBuffers.
CatToken decodeClaims(std::span<const uint8_t> cbor, ClaimBuffers& buffers);

}  // namespace catapult