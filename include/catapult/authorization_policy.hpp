/**
 * @file authorization_policy.hpp
 * @brief Pluggable operator-supplied authorization policy hook for CAT
 *        semantic-claim enforcement.
 *
 * `CatTokenValidator` can decide whether a token is *structurally* well
 * formed and whether its temporal / issuer / audience / replay claims hold.
 * It cannot decide the semantic questions that a real deployment must
 * enforce — those depend on request context (client IP, DPoP key,
 * revocation feeds, geo policy) that the library never sees:
 *
 *   - `catpor` (proof-of-possession): does the resource server have a live
 *     block-list check for `identifier`, and should this request be sampled
 *     against it (given `probability`)?
 *   - `catif` / `catr`: does the requesting interface / renewal directive
 *     match what the relay knows about this session?
 *   - `catgeoiso3166` / `geohash` / `catgeoalt`: is the requester in one of
 *     the permitted regions?
 *
 * `AuthorizationPolicyHook` is the seam. When a token carries any of these
 * claims, `CatTokenValidator` MUST NOT admit it unless an operator-supplied
 * policy has explicitly said "yes". Without a policy installed the
 * validator fails closed — silently ignoring an enforcement-carrying claim
 * would let a misconfigured relay believe it was enforcing when it was
 * not, which is exactly the failure mode the claims exist to prevent.
 *
 * @note Callers who genuinely want to admit tokens carrying these claims
 *   without semantic enforcement (test suites, exploratory tooling) can
 *   install `PermissivePolicy` explicitly. That is a deliberate,
 *   auditable choice — not a silent default.
 */

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "claims.hpp"
#include "moqt_claims.hpp"

namespace catapult {

// Forward declaration kept lightweight so `authorization_policy.hpp` does
// not pull in `dpop.hpp` transitively.
struct VerifiedDpopProof;

/**
 * @brief Request-side context handed to every `AuthorizationPolicyHook`
 *        callback.
 *
 * `AuthorizationPolicyHook` decides whether a token's semantic claim is
 * satisfied by the *current request*, not by the token alone. The library
 * has no privileged view of that request, so it forwards whatever the
 * caller supplies here. Every field is optional: a caller that does not
 * yet know a value passes `std::nullopt`, and a hook must be prepared for
 * that case (a strict hook should reject when a needed field is missing;
 * a permissive hook may ignore it).
 *
 * All string_view / pointer fields must reference storage that outlives
 * the `validate()` call; the context is never copied and never retained
 * past the callback.
 */
struct PolicyContext {
  /**
   * @brief Human-readable client identifier — subject, session id, or
   *        similar. Not necessarily authenticated on its own; treat as a
   *        hint unless the caller documents otherwise.
   */
  std::optional<std::string_view> client_id;

  /**
   * @brief Client network origin (typically the peer IP address as a
   *        printable string; IPv4 dotted-quad or IPv6 textual form).
   */
  std::optional<std::string_view> client_ip;

  /**
   * @brief The CAT token bytes exactly as presented by the client.
   *
   * Required when the token carries `cnf`: the DPoP proof's `ath` is the
   * SHA-256 of these bytes.
   */
  std::optional<std::span<const uint8_t>> presented_token;

  /**
   * @brief DPoP proof bytes that accompanied this MOQT action, if any.
   */
  std::optional<std::span<const uint8_t>> dpop_proof_bytes;

  /**
   * @brief Set by `CatTokenValidator` (never by the caller) once the DPoP
   *        proof has been verified, so policy hooks can inspect it.
   */
  const VerifiedDpopProof* dpop_proof = nullptr;

  /**
   * @brief MOQT action being authorized (`moqt_actions::*`).
   */
  std::optional<int> moqt_action;

  /**
   * @brief Track Namespace being addressed, field by field, byte-exact.
   *        Required for namespace- and track-scoped actions.
   */
  std::optional<MoqtNamespace> moqt_namespace;

  /**
   * @brief Track Name being addressed, byte-exact. Required for
   *        track-scoped actions. For REQUEST_UPDATE, set it only when the
   *        request being updated addressed a track.
   */
  std::optional<MoqtBytes> moqt_track;

  /**
   * @brief Identifier of the QUIC / WebTransport connection carrying the
   *        request. Required for tokens with `catreplay` = 1, which bind
   *        the token's `cti` to the first connection that presents it.
   *        Must be unique per connection for the lifetime of the replay
   *        state (at least until token expiry), e.g. a relay-local
   *        connection counter plus relay instance id.
   */
  std::optional<std::string_view> connection_id;

  /// @name Request facts for restriction claims
  ///
  /// The library enforces `catnip`, `cattpk`, `catalpn`, `catm`, `catu`,
  /// `cath` and `catgeocoord` itself from these facts. When a token carries
  /// one of those claims and the fact it needs is absent, validation fails
  /// with `MissingRequiredClaimError`: a restriction is never skipped.
  /// `client_ip` (above) is the address `catnip` IP entries match against.
  /// @{

  /// Autonomous system number of `client_ip`, for `catnip` ASN entries.
  std::optional<uint32_t> client_asn;

  /// Thumbprint of the client's TLS public key, compared byte-for-byte with
  /// `cattpk` (compute it the way your issuer does, e.g. SHA-256 of the
  /// SubjectPublicKeyInfo).
  std::optional<std::span<const uint8_t>> tls_key_thumbprint;

  /// Negotiated ALPN protocol identifier, for `catalpn`.
  std::optional<std::span<const uint8_t>> alpn;

  /// Request URI, for `catu`. For MOQT over WebTransport this is the
  /// CONNECT URI; for native QUIC, the URI the client connected to.
  std::optional<std::string_view> request_uri;

  /// Request method (e.g. "CONNECT"), for `catm`.
  std::optional<std::string_view> request_method;

  /// Request headers as (name, value) pairs, for `cath`. Names are matched
  /// case-insensitively.
  std::optional<std::span<const std::pair<std::string_view, std::string_view>>>
      request_headers;

  /// Client location in decimal degrees, for `catgeocoord`.
  struct GeoPoint {
    double lat = 0;
    double lon = 0;
  };
  std::optional<GeoPoint> client_location;
  /// @}

  /**
   * @brief Wall-clock time of the request. Callers that want to align
   *        policy decisions with the same `now` used for `exp` / `nbf`
   *        pass the shared timestamp here; hooks that consult external
   *        state may prefer their own clock.
   */
  std::optional<std::chrono::system_clock::time_point> request_time;

  /**
   * @brief Opaque session-scope handle the relay can use to correlate a
   *        policy decision with a persistent session (session id,
   *        connection id, or a hash of them). Non-owning; the hook must
   *        not retain the pointer past the callback.
   *
   * The library never inspects this field; it is a pass-through for
   * operator-supplied policy code that needs to bind a decision to a
   * session-scoped external record (e.g., a DPoP jkt already pinned at
   * connection establishment).
   */
  std::optional<std::string_view> session_id;
};

/**
 * @brief Declares which `PolicyContext` fields the validator will require
 *        callers to populate before invoking the authorization-policy hook.
 *
 * A relay knows which request-side facts its policies depend on: a policy
 * enforcing IP allowlists needs `client_ip`; a policy binding DPoP proofs
 * needs `dpop_proof`; a MOQT-aware policy needs the action/namespace/track
 * triple. Rather than trust each hook implementation to check its own
 * inputs (and silently succeed on unpopulated fields when it forgets), the
 * validator enforces the required-field contract centrally.
 *
 * `validate(token, ctx)` throws `MissingRequiredClaimError` before any
 * `AuthorizationPolicyHook::accept*` callback fires if a required field
 * is missing. Fields not listed here are informational and may be
 * `std::nullopt`; hooks are still free to inspect them.
 */
struct RequiredPolicyContextFields {
  bool client_id = false;
  bool client_ip = false;
  bool dpop_proof = false;
  bool moqt_action = false;
  bool moqt_namespace = false;
  bool moqt_track = false;
  bool request_time = false;
  bool session_id = false;
  bool connection_id = false;

  /// Convenience: require every field. Suitable for the strictest MOQT
  /// deployments where any missing input is a bug on the caller side.
  [[nodiscard]] static constexpr RequiredPolicyContextFields all() noexcept {
    RequiredPolicyContextFields r;
    r.client_id = true;
    r.client_ip = true;
    r.dpop_proof = true;
    r.moqt_action = true;
    r.moqt_namespace = true;
    r.moqt_track = true;
    r.request_time = true;
    r.session_id = true;
    r.connection_id = true;
    return r;
  }
};

/**
 * @brief Operator-supplied semantic enforcement for CAT claims that the
 *        library cannot enforce from token state alone.
 *
 * Each accept*() method reports whether the corresponding claim's
 * requirement has been satisfied by the current request context, passed
 * in as a `PolicyContext`. A `false` return causes `CatTokenValidator`
 * to reject the token with the appropriate CatError subclass.
 *
 * All accept*() methods are called only when the token actually carries
 * the corresponding claim; a policy authoring a strict-only deployment
 * does not need to worry about "should I return true when the claim is
 * absent?" — that path never reaches the hook.
 *
 * ## Lifetime and concurrency contract
 *
 * - **Ownership.** `withAuthorizationPolicy(std::shared_ptr)` shares
 *   ownership. The raw-pointer overload does not: that hook MUST outlive
 *   every validator that references it.
 * - **Configuration mutation.** `withAuthorizationPolicy()` is NOT safe
 *   to call concurrently with `validate()` on the same validator. Swap
 *   hooks by preparing a new validator or serialising externally.
 * - **Concurrent invocation.** Every accept*() method is called
 *   concurrently from every worker thread when the validator is shared
 *   on a thread pool. Implementations MUST be safe under concurrent
 *   calls; mutable dependencies (blocklists, feature-flag caches) must
 *   be synchronised or immutable.
 * - **Exception behaviour.** The validator does NOT catch exceptions
 *   from an accept*() call; an escaped exception aborts admission and
 *   unwinds through the caller. Prefer returning `false` for policy
 *   failure; reserve exceptions for programmer bugs.
 * - **PolicyContext view lifetimes.** The `PolicyContext` reference and
 *   every field on it are valid only for the duration of the callback.
 *   Do not retain views past return; copy any bytes the hook needs to
 *   keep.
 */
class AuthorizationPolicyHook {
 public:
  virtual ~AuthorizationPolicyHook() = default;

  /**
   * @brief Decide whether the presented request satisfies the token's
   *        proof-of-possession requirement.
   *
   * A real implementation resolves `por.identifier` against the issuer's
   * block list and, if `por.probability < 1.0`, sample-checks according
   * to that probability. Returning `false` here yields an authorization
   * failure, not a replay/expiry error — the token is intact, its PoP
   * commitment was simply not honoured.
   */
  virtual bool acceptProofOfPossession(const CatProofOfPossession& por,
                                       const PolicyContext& ctx) = 0;

  /**
   * @brief Decide whether the request satisfies a request-context
   *        directive (`catif` or `catr`).
   *
   * `claim_name` is `"catif"` or `"catr"` so a single policy can dispatch
   * on which directive is in play. The value is the still-opaque wire
   * bytes; the draft's semantics are not stable enough for the library
   * to attempt structural decoding.
   */
  virtual bool acceptRequestDirective(std::string_view claim_name,
                                      const CatRequestDirective& directive,
                                      const PolicyContext& ctx) = 0;

  /**
   * @brief Decide whether the request originates from one of the
   *        permitted ISO 3166 regions.
   */
  virtual bool acceptGeoIso3166(const std::vector<std::string>& allowed_codes,
                                const PolicyContext& ctx) = 0;

  /**
   * @brief Decide whether the request's location falls under an allowed
   *        geohash prefix (or array of prefixes).
   */
  virtual bool acceptGeohash(const GeohashClaimValue& allowed,
                             const PolicyContext& ctx) = 0;

  /**
   * @brief Decide whether the request's altitude satisfies the token's
   *        `catgeoalt` restriction.
   */
  virtual bool acceptGeoAltitude(const GeoAltitude& allowed,
                                 const PolicyContext& ctx) = 0;
};

/**
 * @brief Default policy that admits every claim it is asked about.
 *
 * Provided as a convenience for tests and for deployments that have
 * consciously decided to disable one or more semantic checks (for
 * example, during a staged rollout where the block-list feed is not yet
 * wired up). Installing this policy is an explicit, auditable choice —
 * it MUST NOT be the default in production.
 */
class PermissivePolicy final : public AuthorizationPolicyHook {
 public:
  bool acceptProofOfPossession(const CatProofOfPossession&,
                               const PolicyContext&) override {
    return true;
  }
  bool acceptRequestDirective(std::string_view, const CatRequestDirective&,
                              const PolicyContext&) override {
    return true;
  }
  bool acceptGeoIso3166(const std::vector<std::string>&,
                        const PolicyContext&) override {
    return true;
  }
  bool acceptGeohash(const GeohashClaimValue&, const PolicyContext&) override {
    return true;
  }
  bool acceptGeoAltitude(const GeoAltitude&, const PolicyContext&) override {
    return true;
  }
};

/**
 * @brief Default policy that rejects every claim it is asked about.
 *
 * Provided so a caller who wants a "no semantic claims allowed at all"
 * posture (e.g. an issuance-only environment) can wire that in without
 * writing a bespoke class. `RejectingPolicy` is not what
 * `CatTokenValidator` falls back to when no hook is installed — the
 * validator's fail-closed default throws before it would consult a
 * hook — but it is the right choice when the caller wants to admit a
 * token *only if it does not carry any of these claims*.
 */
class RejectingPolicy final : public AuthorizationPolicyHook {
 public:
  bool acceptProofOfPossession(const CatProofOfPossession&,
                               const PolicyContext&) override {
    return false;
  }
  bool acceptRequestDirective(std::string_view, const CatRequestDirective&,
                              const PolicyContext&) override {
    return false;
  }
  bool acceptGeoIso3166(const std::vector<std::string>&,
                        const PolicyContext&) override {
    return false;
  }
  bool acceptGeohash(const GeohashClaimValue&, const PolicyContext&) override {
    return false;
  }
  bool acceptGeoAltitude(const GeoAltitude&, const PolicyContext&) override {
    return false;
  }
};

}  // namespace catapult
