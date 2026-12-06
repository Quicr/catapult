/**
 * @file parse_limits.hpp
 * @brief Shared resource limits for all parse entry points.
 *
 * CTA-5007-B §4.3.1 recommends that CAT processors enforce a maximum
 * encoded token size (RECOMMENDED: 4096 bytes) and a total bound across
 * concurrently processed tokens. The defaults here apply to every public
 * parse boundary; callers may tighten them but should not relax them
 * without documenting the operational reason.
 *
 * The struct is deliberately trivial and header-only so it can be
 * included from crypto/CWT/DPoP/URI code paths without pulling in
 * additional dependencies.
 */

#pragma once

#include <cstddef>

namespace catapult::internal {

/// CTA-5007-B §4.3.1 RECOMMENDED maximum encoded token size, in bytes.
/// Applies to base64url-encoded CWTs, the legacy JWT-shaped compat format,
/// and every DPoP proof accepted from an untrusted source.
inline constexpr std::size_t kMaxEncodedTokenBytes = 4096;

/// Default ceiling on raw (post-base64-decode) CBOR bytes. Base64url
/// expansion is ~4/3, so a 4096-byte encoded input decodes to at most 3072
/// bytes; we keep a small margin for headers.
inline constexpr std::size_t kMaxDecodedCborBytes = 3200;

/// True when the library was built with `-DCATAPULT_PQC_TOKEN_LIMITS=ON`,
/// which raises the absolute token-size ceilings (not the defaults) far
/// enough for post-quantum (ML-DSA-65/87) signatures. See
/// docs/pqc-readiness.md.
#if defined(CATAPULT_PQC_TOKEN_LIMITS) && CATAPULT_PQC_TOKEN_LIMITS
inline constexpr bool kPqcTokenLimits = true;
#else
inline constexpr bool kPqcTokenLimits = false;
#endif

/// Largest `max_decoded_cbor_bytes` a caller may configure. Without PQC
/// limits it equals the default, so callers can only tighten. With them it
/// is 6,144 bytes: an ML-DSA-87 token (4,627-byte signature plus a typical
/// C4M claim set and headers) is about 5.0 KB, which leaves about 1 KB for
/// larger claim sets. SLH-DSA (about 8.2 KB) deliberately does not fit.
inline constexpr std::size_t kCeilingDecodedCborBytes =
    kPqcTokenLimits ? 6144 : kMaxDecodedCborBytes;

/// Largest `max_encoded_token_bytes` a caller may configure. With PQC
/// limits it is 8,192 bytes, the base64url length of a 6,144-byte token
/// (6,144 * 4 / 3), so the two ceilings agree as 4,096 / 3,072 do today.
/// An ML-DSA-87 token is about 6.6 KB encoded.
inline constexpr std::size_t kCeilingEncodedTokenBytes =
    kPqcTokenLimits ? 8192 : kMaxEncodedTokenBytes;

/// Hard cap on a DPoP proof's signature field. 1,024 bytes covers every
/// classical algorithm (ES256 64 B, ES384 96 B, EdDSA 64 B, RSA up to 512
/// B). With PQC limits it is 5,120 bytes: ML-DSA-87 signatures are 4,627
/// bytes (FIPS 204), rounded up to the next KiB.
inline constexpr std::size_t kMaxDpopSignatureBytes =
    kPqcTokenLimits ? 5120 : 1024;

/// Maximum CBOR container nesting depth. CTA-5007-B tokens do not exceed
/// 8 levels in practice; we keep a small margin.
inline constexpr std::size_t kMaxCborDepth = 16;

/// Maximum accepted URI byte length across every matcher entry point.
inline constexpr std::size_t kMaxUriLength = 8192;

/// Maximum regex pattern length (mirrors CTA-5007-B recommendations
/// for the `catu` regex match type; see also H-03).
inline constexpr std::size_t kMaxRegexPatternLength = 256;

/// Maximum number of regex patterns retained by a single matcher.
inline constexpr std::size_t kMaxRegexPatterns = 50;

/// Maximum accepted length of any individual string value inside a decoded
/// CBOR claim payload. Applies uniformly to every text string the CAT
/// decoder extracts (issuer, audience elements, catalpn entries, etc.).
/// Chosen well above any legitimate wire form so a well-formed token cannot
/// trip it, and well below `kMaxDecodedCborBytes` so a single oversized
/// string cannot dominate the token budget.
inline constexpr std::size_t kMaxClaimStringBytes = 65536;

/**
 * @brief Aggregated parse limits threaded through every codec entry point.
 *
 * Every attacker-facing parser (CBOR, base64, JWT split, DPoP, URI, JSON)
 * consults these values before allocating buffers or invoking libcbor. The
 * defaults are the CTA-5007-B recommended values; a caller may pass a
 * customised instance to `withDefaults().withMaxEncodedTokenBytes(...)`
 * style construction, but the defaults must remain conservative enough
 * that leaving them alone keeps the library on the standards baseline.
 */
struct ParseLimits {
  /// Base64url text, checked by `CwtVerifier::verifyBase64` before decoding.
  std::size_t max_encoded_token_bytes = kMaxEncodedTokenBytes;
  /// CBOR bytes, applied to the whole COSE message (envelope, claims and
  /// signature): the decoded base64 input, or raw bytes passed to
  /// `CwtVerifier::verify`. For a token carried as raw CBOR, as in an MOQT
  /// AUTHORIZATION TOKEN, this is the size limit.
  std::size_t max_decoded_cbor_bytes = kMaxDecodedCborBytes;
  std::size_t max_cbor_depth = kMaxCborDepth;
  std::size_t max_uri_length = kMaxUriLength;
  std::size_t max_regex_pattern_length = kMaxRegexPatternLength;
  std::size_t max_regex_patterns = kMaxRegexPatterns;

  /// Return the process-wide defaults. Preferred over default-constructing
  /// so intent is explicit at call sites.
  static constexpr ParseLimits defaults() noexcept { return ParseLimits{}; }
};

}  // namespace catapult::internal
