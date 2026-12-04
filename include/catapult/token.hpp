/**
 * @file cat_token.hpp
 * @brief CAT token class
 */

#pragma once

#include <chrono>
#include <concepts>
#include <memory>
#include <span>
#include <stdexcept>
#include <unordered_map>
#include <vector>

#include "claims.hpp"
#include "composite.hpp"
#include "moqt_claims.hpp"

namespace catapult {

// Forward declarations for MOQT Claims
struct ExtendedCatClaims;

/**
 * @brief Main CAT token class containing all claim groups
 *
 * Usage patterns:
 * 1. Direct modification of existing tokens:
 *    token.withIssuer("example.com").withAudience({"client1", "client2"});
 *
 * 2. Factory methods for new tokens:
 *    auto tokenPtr = CatToken::createValidated(core_claims, cat_claims);
 */
// Forward declaration
class CatTokenBuilder;

/**
 * @brief Main CAT token class containing all claim groups
 *
 * Usage patterns:
 * 1. Builder pattern (recommended):
 *    auto token = CatToken::builder()
 *        .issuer("example.com")
 *        .audience("client")
 *        .expiresIn(std::chrono::hours{1})
 *        .build();
 *
 * 2. Direct modification:
 *    token.withIssuer("example.com").withAudience({"client1", "client2"});
 *
 * 3. Factory methods:
 *    auto tokenPtr = CatToken::createValidated(core_claims, cat_claims);
 */
class CatToken {
 public:
  CoreClaims core{};                    ///< Core CWT claims
  CatClaims cat{};                      ///< CAT-specific claims
  InformationalClaims informational{};  ///< Informational claims
  DpopClaims dpop{};                    ///< DPoP claims
  RequestClaims request{};              ///< Request claims
  CompositeClaims composite{};          ///< Composite claims
  ExtendedCatClaims extended{};         ///< Extended claims including MOQT
  std::unordered_map<int64_t, std::string> custom{};  ///< Custom claims
  /// Top-level claim keys of the decoded payload, recognized or not, in
  /// wire order. Set by `Cwt::decodePayload`; empty for a token built in
  /// memory. Lets a relying party reject claims it does not enforce (see
  /// `CatTokenValidator::withAllowedClaims`).
  std::vector<int64_t> present_claim_keys{};
  /// The keys in `present_claim_keys` this library does not recognize.
  /// Their values are not decoded and grant nothing.
  std::vector<int64_t> unrecognized_claim_keys{};

  CatToken() = default;
  // Non-virtual on purpose. `CatToken` is a value type, never inherited
  // from. A virtual destructor pinned a vtable pointer onto every
  // in-memory instance (a per-token, per-worker overhead the relay hot
  // path pays on every admission) with no `delete p` on a base pointer
  // ever taking advantage of it.
  ~CatToken() = default;
  // A user-declared destructor suppresses the implicit move operations, so
  // they are declared here: without them every std::move of a token was a
  // deep copy (tests/move_semantics.cpp checks they stay cheap).
  CatToken(const CatToken&) = default;
  CatToken& operator=(const CatToken&) = default;
  CatToken(CatToken&&) noexcept = default;
  CatToken& operator=(CatToken&&) noexcept = default;

  // Read-only projection over the claim groups. Prefer these accessors
  // in new code — they let downstream callers (and future ABI-break
  // cleanups) move to a `private:` claim body without churning every
  // read site. The direct fields above remain public for source-compat
  // with the 500+ call sites that mutate them in-place; they will be
  // privatised in a subsequent ABI break.
  [[nodiscard]] const CoreClaims& coreClaims() const noexcept { return core; }
  [[nodiscard]] const CatClaims& catClaims() const noexcept { return cat; }
  [[nodiscard]] const InformationalClaims& informationalClaims()
      const noexcept {
    return informational;
  }
  [[nodiscard]] const DpopClaims& dpopClaims() const noexcept { return dpop; }
  [[nodiscard]] const RequestClaims& requestClaims() const noexcept {
    return request;
  }
  [[nodiscard]] const CompositeClaims& compositeClaims() const noexcept {
    return composite;
  }
  [[nodiscard]] const ExtendedCatClaims& extendedClaims() const noexcept {
    return extended;
  }
  [[nodiscard]] const std::unordered_map<int64_t, std::string>& customClaims()
      const noexcept {
    return custom;
  }
  [[nodiscard]] const std::vector<int64_t>& presentClaimKeys() const noexcept {
    return present_claim_keys;
  }
  [[nodiscard]] const std::vector<int64_t>& unrecognizedClaimKeys()
      const noexcept {
    return unrecognized_claim_keys;
  }

  /**
   * @brief Create a builder for fluent token construction
   */
  [[nodiscard]] static CatTokenBuilder builder();

  /**
   * @brief Constructor for runtime initialization with validation
   */
  CatToken(CoreClaims core_claims, CatClaims cat_claims = {},
           InformationalClaims info_claims = {}, DpopClaims dpop_claims = {},
           RequestClaims req_claims = {}, CompositeClaims comp_claims = {})
      : core(std::move(core_claims)),
        cat(std::move(cat_claims)),
        informational(std::move(info_claims)),
        dpop(std::move(dpop_claims)),
        request(std::move(req_claims)),
        composite(std::move(comp_claims)) {
    validateTokenStructure();
  }

  /**
   * @brief Build a `CatToken` from its per-group claim buckets, running
   *        the structural validator before returning.
   *
   * This is the shared construction body for `createValidated` (heap-
   * owning) and `createValidatedStack` (by value). Every field of every
   * claim bucket is `constructible_from` the corresponding template
   * parameter, so this factory supports both rvalue-move and lvalue-copy
   * of pre-built claim objects.
   */
  template <
      typename CoreClaims_T = CoreClaims, typename CatClaims_T = CatClaims,
      typename InfoClaims_T = InformationalClaims,
      typename DpopClaims_T = DpopClaims, typename ReqClaims_T = RequestClaims,
      typename CompClaims_T = CompositeClaims>
  static CatToken createValidatedStack(CoreClaims_T&& core_claims,
                                       CatClaims_T&& cat_claims = {},
                                       InfoClaims_T&& info_claims = {},
                                       DpopClaims_T&& dpop_claims = {},
                                       ReqClaims_T&& req_claims = {},
                                       CompClaims_T&& comp_claims = {})
    requires std::constructible_from<CoreClaims, CoreClaims_T> &&
             std::constructible_from<CatClaims, CatClaims_T> &&
             std::constructible_from<InformationalClaims, InfoClaims_T> &&
             std::constructible_from<DpopClaims, DpopClaims_T> &&
             std::constructible_from<RequestClaims, ReqClaims_T> &&
             std::constructible_from<CompositeClaims, CompClaims_T>
  {
    CatToken token;
    token.core = std::forward<CoreClaims_T>(core_claims);
    token.cat = std::forward<CatClaims_T>(cat_claims);
    token.informational = std::forward<InfoClaims_T>(info_claims);
    token.dpop = std::forward<DpopClaims_T>(dpop_claims);
    token.request = std::forward<ReqClaims_T>(req_claims);
    token.composite = std::forward<CompClaims_T>(comp_claims);
    token.validateTokenStructure();
    return token;
  }

  /**
   * @brief Heap-owning wrapper around `createValidatedStack` for callers
   *        that need to hand the token off across a thread boundary.
   *
   * Structural checks run inside `createValidatedStack`; if it throws,
   * no heap allocation happens and the caller sees the same typed error
   * they would from the by-value factory.
   */
  template <
      typename CoreClaims_T = CoreClaims, typename CatClaims_T = CatClaims,
      typename InfoClaims_T = InformationalClaims,
      typename DpopClaims_T = DpopClaims, typename ReqClaims_T = RequestClaims,
      typename CompClaims_T = CompositeClaims>
  static std::unique_ptr<CatToken> createValidated(
      CoreClaims_T&& core_claims, CatClaims_T&& cat_claims = {},
      InfoClaims_T&& info_claims = {}, DpopClaims_T&& dpop_claims = {},
      ReqClaims_T&& req_claims = {}, CompClaims_T&& comp_claims = {})
    requires std::constructible_from<CoreClaims, CoreClaims_T> &&
             std::constructible_from<CatClaims, CatClaims_T> &&
             std::constructible_from<InformationalClaims, InfoClaims_T> &&
             std::constructible_from<DpopClaims, DpopClaims_T> &&
             std::constructible_from<RequestClaims, ReqClaims_T> &&
             std::constructible_from<CompositeClaims, CompClaims_T>
  {
    return std::make_unique<CatToken>(
        createValidatedStack(std::forward<CoreClaims_T>(core_claims),
                             std::forward<CatClaims_T>(cat_claims),
                             std::forward<InfoClaims_T>(info_claims),
                             std::forward<DpopClaims_T>(dpop_claims),
                             std::forward<ReqClaims_T>(req_claims),
                             std::forward<CompClaims_T>(comp_claims)));
  }

  /**
   * @brief Validate token structure at runtime with enhanced bounds checking
   */
  void validateTokenStructure() const {
    // Validate that essential claims are present and valid
    // Note: Time relationship validation (EXP vs NBF) is handled by
    // CatTokenValidator during validation, not during construction

    // Reject timestamps that could not plausibly refer to a live CAT
    // deployment. The lower bound (2000-01-01) rejects negative-year
    // wraparound and legacy 32-bit epoch garbage; the upper bound
    // (3000-01-01) leaves generous headroom while still catching
    // "-1 got sign-cast to a huge uint" bugs upstream. These are not
    // policy bounds — they are sanity bounds on the wire form.
    constexpr int64_t MAX_TIMESTAMP = 32503680000;  // 3000-01-01 UTC
    constexpr int64_t MIN_TIMESTAMP = 946684800;    // 2000-01-01 UTC

    if (core.exp.has_value()) {
      if (core.exp.value() > MAX_TIMESTAMP ||
          core.exp.value() < MIN_TIMESTAMP) {
        throw InvalidClaimValueError(
            "Expiration time is outside reasonable bounds");
      }
    }

    if (core.nbf.has_value()) {
      if (core.nbf.value() > MAX_TIMESTAMP ||
          core.nbf.value() < MIN_TIMESTAMP) {
        throw InvalidClaimValueError(
            "Not-before time is outside reasonable bounds");
      }
    }

    // `catu` used to carry a single uint usage-limit. In CTA-5007-B it is a
    // URI-component match map; the bounds check moved to the validator.

    // Validate string lengths to prevent DoS attacks
    if (core.iss.has_value() && core.iss->length() > 256) {
      throw InvalidClaimValueError("Issuer string too long");
    }

    // Validate audience list size
    if (core.aud.has_value() && core.aud->size() > 100) {
      throw InvalidClaimValueError("Too many audiences specified");
    }
  }

  /**
   * @brief Fluent interface methods for building CAT tokens
   * @{
   */
  CatToken& withIssuer(const std::string& issuer);
  CatToken& withAudience(const std::vector<std::string>& audience);
  CatToken& withExpiration(const std::chrono::system_clock::time_point& exp);
  CatToken& withNotBefore(const std::chrono::system_clock::time_point& nbf);
  CatToken& withCwtId(std::vector<uint8_t> cti);
  CatToken& withCwtIdString(std::string_view cti);
  CatToken& withVersion(uint32_t version);
  CatToken& withUriMatch(CatUriMatchMap catu);
  CatToken& withReplayProtection(CatReplayMode mode);
  CatToken& withProofOfPossession(CatProofOfPossession por);
  CatToken& withGeoCoordinate(double lat, double lon,
                              std::optional<double> radius = std::nullopt);
  CatToken& withGeohash(GeohashClaimValue geohash);
  CatToken& withGeoAltitude(GeoAltitude altitude);
  CatToken& withNetworkInterfaces(std::vector<CatNipEntry> nips);
  CatToken& withMethods(std::vector<std::string> methods);
  CatToken& withAlpnProtocols(std::vector<std::vector<uint8_t>> protocols);
  CatToken& withHeaderMatches(CatHostHeaderMatchList cath);
  CatToken& withCountries(const std::vector<std::string>& countries);
  CatToken& withTokenPublicKeyThumbprint(std::vector<uint8_t> thumbprint);

  // New claim methods
  CatToken& withSubject(const std::string& subject);
  CatToken& withIssuedAt(const std::chrono::system_clock::time_point& iat);
  CatToken& withInterfaceData(CatIfData data);
  CatToken& withConfirmation(CatConfirmation cnf);
  CatToken& withDpopClaim(CatDpopSettings dpop);
  CatToken& withInterfaceClaim(CatRequestDirective interface_claim);
  CatToken& withRequestClaim(CatRequestDirective request_claim);

  // Composite claim builder methods
  CatToken& withOrComposite(std::unique_ptr<OrClaim> orClaim);
  CatToken& withNorComposite(std::unique_ptr<NorClaim> norClaim);
  CatToken& withAndComposite(std::unique_ptr<AndClaim> andClaim);

  // MOQT claim builder methods

  /**
   * @brief Set pre-built MOQT claims directly
   *
   * Use when you have already constructed a MoqtClaims object with multiple
   * scopes configured.
   */
  CatToken& withMoqtClaims(MoqtClaims claims);

  /**
   * @brief Append one `moqt` scope.
   *
   * @param actions  Range of MOQT action codes (`moqt_actions::*`)
   * @param ns       Namespace match list; nullopt = any namespace
   * @param track    Track-name match; nullopt = any track (requires `ns`)
   */
  template <std::ranges::range ActionRange>
  CatToken& withMoqtScope(const ActionRange& actions,
                          std::optional<MoqtNamespaceMatch> ns = std::nullopt,
                          std::optional<MoqtBinaryMatch> track = std::nullopt);

  /// Append one `moqt` scope with compile-time validated actions.
  template <int... Actions>
  CatToken& withMoqtActions(
      std::optional<MoqtNamespaceMatch> ns = std::nullopt,
      std::optional<MoqtBinaryMatch> track = std::nullopt);

  /// Set `moqt-reval`. Zero means "MUST NOT be revalidated".
  CatToken& withMoqtRevalidationInterval(std::chrono::seconds interval);

  /** @} */  // end of BuilderMethods group
};

/**
 * @brief Compile-time claim validation utilities
 */
namespace claim_validation {
/**
 * @brief Validate claim at compile time
 */
template <int64_t ClaimId>
consteval bool validate_claim_id() noexcept {
  return composite_constants::is_valid_claim_id(ClaimId);
}

/**
 * @brief Type-safe claim identifier wrapper
 */
template <int64_t Id>
struct ClaimIdentifier {
  static constexpr int64_t value = Id;
  static_assert(validate_claim_id<Id>(), "Invalid claim identifier");
};

// Pre-defined claim identifiers with compile-time validation

// Core CWT claims
using IssuerClaim = ClaimIdentifier<CLAIM_ISS>;
using AudienceClaim = ClaimIdentifier<CLAIM_AUD>;
using SubjectClaim = ClaimIdentifier<CLAIM_SUB>;
using ExpirationClaim = ClaimIdentifier<CLAIM_EXP>;
using NotBeforeClaim = ClaimIdentifier<CLAIM_NBF>;
using IssuedAtClaim = ClaimIdentifier<CLAIM_IAT>;
using CwtIdClaim = ClaimIdentifier<CLAIM_CTI>;
using ConfirmationClaim = ClaimIdentifier<CLAIM_CNF>;

// CAT claims
using CatReplayClaim = ClaimIdentifier<CLAIM_CATREPLAY>;
using CatProofClaim = ClaimIdentifier<CLAIM_CATPOR>;
using CatVersionClaim = ClaimIdentifier<CLAIM_CATV>;
using CatNetworkInterfacesClaim = ClaimIdentifier<CLAIM_CATNIP>;
using CatUsageClaim = ClaimIdentifier<CLAIM_CATU>;
using CatMethodsClaim = ClaimIdentifier<CLAIM_CATM>;
using CatAlpnClaim = ClaimIdentifier<CLAIM_CATALPN>;
using CatHostsClaim = ClaimIdentifier<CLAIM_CATH>;
using CatGeoIsoClaim = ClaimIdentifier<CLAIM_CATGEOISO3166>;
using CatGeoCoordClaim = ClaimIdentifier<CLAIM_CATGEOCOORD>;
using GeohashClaim = ClaimIdentifier<CLAIM_GEOHASH>;
using CatGeoAltitudeClaim = ClaimIdentifier<CLAIM_CATGEOALT>;
using CatTokenPublicKeyClaim = ClaimIdentifier<CLAIM_CATTPK>;
using CatInterfaceDataClaim = ClaimIdentifier<CLAIM_CATIFDATA>;
using CatDpopClaim = ClaimIdentifier<CLAIM_CATDPOP>;
using CatInterfaceClaim = ClaimIdentifier<CLAIM_CATIF>;
using CatRequestClaim = ClaimIdentifier<CLAIM_CATR>;

// Composite claims
using OrClaim = ClaimIdentifier<CLAIM_OR>;
using NorClaim = ClaimIdentifier<CLAIM_NOR>;
using AndClaim = ClaimIdentifier<CLAIM_AND>;

// MOQT claims
using MoqtClaim = ClaimIdentifier<CLAIM_MOQT>;
using MoqtRevalidationClaim = ClaimIdentifier<CLAIM_MOQT_REVAL>;

/**
 * @brief Compile-time claim registry for validation and introspection
 */
template <typename... ClaimTypes>
struct ClaimRegistry {
  static constexpr size_t count = sizeof...(ClaimTypes);
  static constexpr std::array<int64_t, count> ids = {ClaimTypes::value...};

  template <int64_t Id>
  static constexpr bool contains() {
    return ((ClaimTypes::value == Id) || ...);
  }

  static constexpr bool is_valid_id(int64_t id) {
    return ((ClaimTypes::value == id) || ...);
  }
};

/**
 * @brief Registry of all standard claims for validation
 */
using StandardClaimRegistry = ClaimRegistry<
    IssuerClaim, AudienceClaim, SubjectClaim, ExpirationClaim, NotBeforeClaim,
    IssuedAtClaim, CwtIdClaim, ConfirmationClaim, CatReplayClaim, CatProofClaim,
    CatVersionClaim, CatNetworkInterfacesClaim, CatUsageClaim, CatMethodsClaim,
    CatAlpnClaim, CatHostsClaim, CatGeoIsoClaim, CatGeoCoordClaim, GeohashClaim,
    CatGeoAltitudeClaim, CatTokenPublicKeyClaim, CatInterfaceDataClaim,
    CatDpopClaim, CatInterfaceClaim, CatRequestClaim, OrClaim, NorClaim,
    AndClaim, MoqtClaim, MoqtRevalidationClaim>;
}  // namespace claim_validation

//
// Implementations for MOQT functionality
//

template <std::ranges::range ActionRange>
CatToken& CatToken::withMoqtScope(const ActionRange& actions,
                                  std::optional<MoqtNamespaceMatch> ns,
                                  std::optional<MoqtBinaryMatch> track) {
  extended.getMoqtClaims().addScope(actions, std::move(ns), std::move(track));
  return *this;
}

template <int... Actions>
CatToken& CatToken::withMoqtActions(std::optional<MoqtNamespaceMatch> ns,
                                    std::optional<MoqtBinaryMatch> track) {
  static_assert(sizeof...(Actions) > 0, "at least one action required");
  static_assert((moqt_actions::is_valid_action(Actions) && ...),
                "All actions must be valid MOQT actions");
  constexpr std::array<int, sizeof...(Actions)> actions{Actions...};
  extended.getMoqtClaims().addScope(actions, std::move(ns), std::move(track));
  return *this;
}

/**
 * @brief Runtime token factory functions
 */
namespace token_factory {

/**
 * @brief Create a token with geographic restrictions (runtime version)
 */
inline CatToken create_geo_token(const std::string& issuer,
                                 const std::string& audience, double lat,
                                 double lon) {
  if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) {
    throw std::invalid_argument("Invalid geographic coordinates");
  }

  CatToken token;
  token.core.iss = issuer;
  token.core.aud = std::vector<std::string>{audience};

  auto coord = GeoCoordinate::createSafe(lat, lon);
  if (!coord.has_value()) {
    throw std::invalid_argument("Failed to create valid geographic coordinate");
  }
  token.cat.catgeocoord = std::vector<GeoCoordinate>{coord.value()};

  return token;
}

/**
 * @brief Create a token with geographic restrictions (compile-time version)
 * @tparam LatInt Latitude as integer (lat * 10000)
 * @tparam LonInt Longitude as integer (lon * 10000)
 */
template <int LatInt, int LonInt>
CatToken create_geo_token_fixed(const std::string& issuer,
                                const std::string& audience) {
  constexpr double lat = static_cast<double>(LatInt) / 10000.0;
  constexpr double lon = static_cast<double>(LonInt) / 10000.0;

  static_assert(composite_constants::is_valid_latitude(lat),
                "Invalid latitude at compile time");
  static_assert(composite_constants::is_valid_longitude(lon),
                "Invalid longitude at compile time");

  CatToken token;
  token.core.iss = issuer;
  token.core.aud = std::vector<std::string>{audience};

  GeoCoordinate coord;
  coord.lat = lat;
  coord.lon = lon;
  token.cat.catgeocoord = std::vector<GeoCoordinate>{coord};

  return token;
}
}  // namespace token_factory

/**
 * @brief Literal operators for common claim values
 */
namespace literals {
inline std::string operator""_catv(const char* str, size_t len) {
  return std::string(str, len);
}

inline std::string operator""_iss(const char* str, size_t len) {
  return std::string(str, len);
}
}  // namespace literals

/**
 * @brief Builder class for fluent CatToken construction
 */
class CatTokenBuilder {
 private:
  CatToken token_;

 public:
  CatTokenBuilder() = default;

  CatTokenBuilder& issuer(const std::string& iss);
  CatTokenBuilder& audience(const std::string& aud);
  CatTokenBuilder& audience(const std::vector<std::string>& auds);
  CatTokenBuilder& expiresAt(int64_t exp);
  CatTokenBuilder& expiresIn(std::chrono::seconds duration);
  CatTokenBuilder& notBefore(int64_t nbf);
  CatTokenBuilder& tokenId(std::vector<uint8_t> cti);
  CatTokenBuilder& tokenIdFromString(std::string_view cti);
  CatTokenBuilder& version(uint32_t v);
  CatTokenBuilder& uriMatch(CatUriMatchMap catu);
  CatTokenBuilder& replayMode(CatReplayMode mode);
  CatTokenBuilder& proofOfPossession(CatProofOfPossession por);
  CatTokenBuilder& subject(const std::string& sub);
  CatTokenBuilder& geoCoordinate(double lat, double lon,
                                 std::optional<double> radius = std::nullopt);
  CatTokenBuilder& geohash(GeohashClaimValue hash);
  CatTokenBuilder& altitude(GeoAltitude alt);
  CatTokenBuilder& networkInterfaces(std::vector<CatNipEntry> nips);
  CatTokenBuilder& methods(std::vector<std::string> m);
  CatTokenBuilder& alpn(std::vector<std::vector<uint8_t>> protocols);
  CatTokenBuilder& headerMatches(CatHostHeaderMatchList h);
  CatTokenBuilder& countries(const std::vector<std::string>& iso3166);
  /// Bind to a DPoP key by RFC 7638 JWK thumbprint (`cnf.jkt`).
  CatTokenBuilder& dpopThumbprint(std::vector<uint8_t> jkt);
  /// Bind to a DPoP key by RFC 9679 COSE Key Thumbprint (`cnf.ckt`), the
  /// draft-ietf-moq-c4m preferred method (`DpopProofSigner::ckt()`).
  CatTokenBuilder& dpopCkt(std::span<const uint8_t> ckt);
  [[nodiscard]] CatToken build();
};

inline CatTokenBuilder CatToken::builder() { return CatTokenBuilder{}; }

// CatTokenBuilder inline implementations.
//
// Every setter delegates to the corresponding `CatToken::with*` method
// so the mutation logic lives in exactly one place. The builder
// contributes the two behaviours the direct API deliberately lacks:
//   1. `build()` runs `validateTokenStructure()` and returns by value;
//      calling `with*` on a `CatToken` never runs structural checks.
//   2. Convenience shapes over the raw claim types (`expiresAt(int64)`,
//      `tokenIdFromString(sv)`, `audience(single)`, `dpopThumbprint`)
//      that fold into the same primitive setter.
inline CatTokenBuilder& CatTokenBuilder::issuer(const std::string& iss) {
  token_.withIssuer(iss);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::audience(const std::string& aud) {
  token_.withAudience(std::vector<std::string>{aud});
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::audience(
    const std::vector<std::string>& auds) {
  token_.withAudience(auds);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::expiresAt(int64_t exp) {
  token_.core.exp = exp;
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::expiresIn(
    std::chrono::seconds duration) {
  token_.core.exp = std::chrono::system_clock::to_time_t(
      std::chrono::system_clock::now() + duration);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::notBefore(int64_t nbf) {
  token_.core.nbf = nbf;
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::tokenId(std::vector<uint8_t> cti) {
  token_.withCwtId(std::move(cti));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::tokenIdFromString(
    std::string_view cti) {
  token_.withCwtIdString(cti);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::version(uint32_t v) {
  token_.withVersion(v);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::uriMatch(CatUriMatchMap catu) {
  token_.withUriMatch(std::move(catu));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::replayMode(CatReplayMode mode) {
  token_.withReplayProtection(mode);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::proofOfPossession(
    CatProofOfPossession por) {
  token_.withProofOfPossession(std::move(por));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::subject(const std::string& sub) {
  token_.withSubject(sub);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::geoCoordinate(
    double lat, double lon, std::optional<double> radius) {
  // An out-of-range zone is an error: silently dropping it would issue a
  // token without the restriction the caller asked for.
  auto coord = GeoCoordinate::createSafe(lat, lon, radius);
  if (!coord.has_value()) {
    throw InvalidClaimValueError("catgeocoord zone out of range");
  }
  if (!token_.cat.catgeocoord) token_.cat.catgeocoord.emplace();
  token_.cat.catgeocoord->push_back(*coord);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::geohash(GeohashClaimValue hash) {
  token_.withGeohash(std::move(hash));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::altitude(GeoAltitude alt) {
  token_.withGeoAltitude(alt);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::networkInterfaces(
    std::vector<CatNipEntry> nips) {
  token_.withNetworkInterfaces(std::move(nips));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::methods(std::vector<std::string> m) {
  token_.withMethods(std::move(m));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::alpn(
    std::vector<std::vector<uint8_t>> protocols) {
  token_.withAlpnProtocols(std::move(protocols));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::headerMatches(
    CatHostHeaderMatchList h) {
  token_.withHeaderMatches(std::move(h));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::countries(
    const std::vector<std::string>& iso3166) {
  token_.withCountries(iso3166);
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::dpopThumbprint(
    std::vector<uint8_t> jkt) {
  CatConfirmation cnf;
  cnf.jkt = std::move(jkt);
  token_.withConfirmation(std::move(cnf));
  return *this;
}

inline CatTokenBuilder& CatTokenBuilder::dpopCkt(std::span<const uint8_t> ckt) {
  CatConfirmation cnf;
  cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
  token_.withConfirmation(std::move(cnf));
  return *this;
}

inline CatToken CatTokenBuilder::build() {
  token_.validateTokenStructure();
  return std::move(token_);
}

}  // namespace catapult