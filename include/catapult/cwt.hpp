/**
 * @file cwt.hpp
 * @brief Issue and verify CBOR Web Tokens (RFC 8392) carrying CAT claims.
 *
 * Verifying: build a CwtVerifier once, then `verify(bytes)` each token. It
 * returns `Result<VerifiedCwt, CwtRejection>` and never throws on a bad
 * token. Issuing: `issueCwt(claims, key)`; the COSE message type follows
 * from the key.
 */

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "error.hpp"
#include "parse_limits.hpp"
#include "token.hpp"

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

// ---------------------------------------------------------------------------
// Verifying
// ---------------------------------------------------------------------------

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
 * @brief A CWT whose signature, MAC or AEAD tag verified.
 *
 * Verification covers the token's bytes only. Claims that depend on the
 * request or the clock (`exp`, `nbf`, scopes, DPoP, replay) are checked
 * by `CatTokenValidator` against `claims`, on every request.
 */
struct VerifiedCwt {
  CatToken claims;
  int64_t alg = 0;  ///< algorithm of the key that verified it
  /// The token's `kid` when it carries one; otherwise, when the key was
  /// found by `CwtVerifyOptions::try_keys_without_kid`, that key's kid.
  std::optional<std::string> kid;
};

/**
 * @brief How a CwtVerifier treats a token, beyond the keys.
 *
 * @code
 *   // A relay that only takes C4M tokens, some issued without a kid:
 *   const CwtVerifier verifier(keys, {.expected_typ = "CAT",
 *                                     .try_keys_without_kid = true});
 * @endcode
 */
struct CwtVerifyOptions {
  ParseLimits limits = ParseLimits::defaults();

  /// When set, a token whose `typ` (label 16) is not this text is rejected
  /// as BadHeader: a different text, a non-text value, or `typ` in the
  /// unprotected header. Explicit typing (RFC 8725 §3.11) stops another
  /// kind of COSE object, such as a DPoP proof, being taken for a token.
  std::optional<std::string> expected_typ;

  /// With `expected_typ`, also reject a token that has no `typ`.
  bool require_typ = false;

  /// A token without a `kid`, for which the resolver has no kid-less key,
  /// is tried against each key `KeyResolver::candidates()` lists for its
  /// `alg`, in order, until one verifies. Off by default: a forged
  /// kid-less token then costs one verification per candidate key.
  bool try_keys_without_kid = false;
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
  CwtVerifier(std::shared_ptr<const KeyResolver> keys,
              CwtVerifyOptions options);

  /// A verifier with one key, used whatever `kid` a token carries. The
  /// token's `alg` must still be the key's.
  explicit CwtVerifier(std::shared_ptr<const CryptographicAlgorithm> key,
                       const ParseLimits& limits = ParseLimits::defaults());
  CwtVerifier(std::shared_ptr<const CryptographicAlgorithm> key,
              CwtVerifyOptions options);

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

  const ParseLimits& limits() const noexcept { return options_.limits; }
  const CwtVerifyOptions& options() const noexcept { return options_; }

 private:
  Outcome run(std::span<const uint8_t> token, ClaimBuffers* buffers) const;

  std::shared_ptr<const KeyResolver> keys_;
  CwtVerifyOptions options_;
  // Envelope options for non-default limits; null for the defaults.
  std::shared_ptr<const internal::StrictCborOptions> envelope_;
};

/**
 * @brief Which keys a multi-signed CWT must be signed with.
 */
enum class MultiSignaturePolicy {
  RequireAll,  ///< every configured key has a verified signature
  RequireAny,  ///< at least one; every signature present must verify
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
  // Envelope options for non-default limits; null for the defaults.
  std::shared_ptr<const internal::StrictCborOptions> envelope_;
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
  std::optional<std::string> kid;          ///< `kid` (label 4), as a bstr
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
 *   auto cwt = verifier.verify(bytes, buffers);
 *   if (!cwt) return deny(cwt.error());
 *   ...authorize with cwt->claims...
 *   buffers.recycle(std::move(cwt).value());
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
  /// Keep the buffers of a verified token, its `kid` included.
  void recycle(VerifiedCwt&& done);

 private:
  friend struct internal::TokenRecycler;
  std::unique_ptr<internal::TokenRecycler> pools_;
};

}  // namespace catapult