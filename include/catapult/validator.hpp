/**
 * @file cat_validator.hpp
 * @brief Token validation and encoding/decoding functionality
 */

#pragma once

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <ranges>
#include <unordered_set>
#include <utility>

#include "async_store.hpp"
#include "authorization_policy.hpp"
#include "crypto.hpp"
#include "dpop.hpp"
#include "error.hpp"
#include "revalidation_callback.hpp"
#include "token.hpp"
#include "usage_state.hpp"

namespace catapult {

// Forward declarations
class CatToken;
class CatTokenValidator;

/**
 * @brief Immutable, validated view of a CAT token.
 *
 * A `ValidatedCatToken` can only be produced by
 * `CatTokenValidator::intoValidated`, which enforces every semantic check the
 * validator performs. Once constructed, the underlying claims are read-only:
 * callers cannot mutate fields around the checks that were applied.
 *
 * This addresses catapult_analysis M-01: parsed authorization objects must
 * not expose mutable state that lets callers write invalid values after
 * `build()` has done only structural validation. Relay code should prefer
 * this type over passing a mutable `CatToken` around after validation.
 *
 * The token is stored by value, so `ValidatedCatToken` is move-only. It is
 * safe to `const&`-share across threads.
 */
class ValidatedCatToken {
 public:
  ValidatedCatToken(const ValidatedCatToken&) = delete;
  ValidatedCatToken& operator=(const ValidatedCatToken&) = delete;
  ValidatedCatToken(ValidatedCatToken&&) noexcept = default;
  ValidatedCatToken& operator=(ValidatedCatToken&&) noexcept = default;
  ~ValidatedCatToken() = default;

  const CoreClaims& core() const noexcept { return token_.core; }
  const CatClaims& cat() const noexcept { return token_.cat; }
  const InformationalClaims& informational() const noexcept {
    return token_.informational;
  }
  const DpopClaims& dpop() const noexcept { return token_.dpop; }
  const RequestClaims& request() const noexcept { return token_.request; }
  const CompositeClaims& composite() const noexcept { return token_.composite; }
  const ExtendedCatClaims& extended() const noexcept { return token_.extended; }
  const std::unordered_map<int64_t, std::string>& custom() const noexcept {
    return token_.custom;
  }

  /**
   * @brief Access the underlying `CatToken` as an immutable reference.
   *
   * Retained for interop with APIs that take `const CatToken&`. Callers
   * MUST NOT `const_cast` the reference — doing so re-introduces the M-01
   * mutable-state hazard.
   */
  const CatToken& token() const noexcept { return token_; }

  /// `moqt-reval` interval the relay must revalidate within, or nullopt
  /// when the token must not be revalidated.
  std::optional<std::chrono::milliseconds> revalidationInterval()
      const noexcept {
    return token_.extended.revalidationInterval();
  }

 private:
  friend class CatTokenValidator;
  explicit ValidatedCatToken(CatToken token) noexcept
      : token_(std::move(token)) {}
  CatToken token_;
};

/**
 * @brief A token that passed every check but whose replay and usage state
 *        is not yet recorded.
 *
 * Produced by `CatTokenValidator::prepareAdmission()` and consumed by
 * `commitAdmission()`. Move-only; dropping it admits nothing and records
 * nothing.
 */
class PendingAdmission {
 public:
  PendingAdmission(const PendingAdmission&) = delete;
  PendingAdmission& operator=(const PendingAdmission&) = delete;
  // A moved-from admission is disarmed: committing it fails instead of
  // admitting its (moved-out, empty) token.
  PendingAdmission(PendingAdmission&& o) noexcept
      : token_(std::move(o.token_)),
        dpop_(std::move(o.dpop_)),
        usage_(std::move(o.usage_)),
        now_(o.now_),
        started_(o.started_),
        armed_(std::exchange(o.armed_, false)) {}
  PendingAdmission& operator=(PendingAdmission&& o) noexcept {
    if (this != &o) {
      token_ = std::move(o.token_);
      dpop_ = std::move(o.dpop_);
      usage_ = std::move(o.usage_);
      now_ = o.now_;
      started_ = o.started_;
      armed_ = std::exchange(o.armed_, false);
    }
    return *this;
  }
  ~PendingAdmission() = default;

  /// True when commit needs the DPoP replay store or the usage store.
  [[nodiscard]] bool needsStore() const noexcept {
    return armed_ && (dpop_.has_value() || usage_.has_value());
  }

 private:
  friend class CatTokenValidator;
  struct UsagePlan {
    std::string key;      ///< `usageStateKey(iss, cti)`
    std::string binding;  ///< relay instance + connection id (`catreplay` 1)
    CatReplayMode mode = CatReplayMode::None;
    std::optional<std::chrono::system_clock::time_point> retain_until;
  };
  PendingAdmission() = default;
  CatToken token_;
  std::optional<VerifiedDpopProof> dpop_;
  std::optional<UsagePlan> usage_;
  std::chrono::system_clock::time_point now_{};
  std::chrono::steady_clock::time_point started_{};
  bool armed_ = false;  ///< set only by a successful prepareAdmission()
};

/// Completion of an asynchronous admission; called exactly once.
using AdmissionDone =
    std::function<void(Result<ValidatedCatToken, CatErrorCode>)>;
/// Completion of an asynchronous revalidation; `SUCCESS` or the reason.
using RevalidationDone = std::function<void(CatErrorCode)>;

/**
 * @brief Validator for CAT tokens with configurable validation rules
 */
/**
 * @brief Settings for `CatTokenValidator::forMoqtRelay()`.
 */
struct MoqtRelayProfile {
  std::vector<std::string> issuers;    ///< required, non-empty
  std::vector<std::string> audiences;  ///< required, non-empty
  /// DPoP validator shared by every connection; one is created when null.
  std::shared_ptr<DpopProofValidator> dpop;
  /// Replay / usage backend for `catreplay`. Without one, `catreplay`
  /// tokens are rejected.
  std::shared_ptr<UsageStateHook> usage;
  /// Policy hook for `catpor`, `catif`, `catr` and the ISO / geohash /
  /// altitude claims. Without one, tokens carrying them are rejected.
  std::shared_ptr<AuthorizationPolicyHook> policy;
  /// Shortest `moqt-reval` the relay re-runs `revalidate()` at; unset means
  /// the relay does not revalidate and such tokens are rejected.
  std::optional<std::chrono::milliseconds> min_revalidation;
  /// See `CatTokenValidator::withStrictNamespaceActions()`.
  bool strict_namespace_actions = true;
  int64_t clock_skew_seconds = 0;

  /// `Fleet` (the default) refuses to build unless the DPoP replay store
  /// (see `dpop_replay_scope`) and the usage store meet
  /// `fleet_requirements`: in-memory stores let a token or proof be
  /// replayed against a sibling relay. A single relay with no peers opts
  /// out with `SingleRelay`.
  enum class Deployment { Fleet, SingleRelay };
  Deployment deployment = Deployment::Fleet;
  FleetRequirements fleet_requirements{};

  /// Where a DPoP proof `cti` must be unique in a `Fleet` deployment.
  ///
  /// `Fleet` (the default) requires the DPoP replay store to meet
  /// `fleet_requirements`, so a proof accepted by one relay is a replay on
  /// every relay.
  ///
  /// `PerRelay` accepts a per-process replay store: a proof captured in
  /// flight (from relay logs or a compromised relay) can then be replayed
  /// for the same action, namespace and track once on each sibling relay
  /// that accepts the token, within the proof window. This is the usual
  /// RFC 9449 deployment and what draft-ietf-moq-c4m requires ("the
  /// relay"); see docs/replay-protection.md §4.6 for the risk and the
  /// mitigations. It never relaxes the `catreplay` usage store, which
  /// still has to meet `fleet_requirements`. Logged at startup.
  enum class DpopReplayScope { Fleet, PerRelay };
  DpopReplayScope dpop_replay_scope = DpopReplayScope::Fleet;
  /// See `CatTokenValidator::withRelayInstanceId()`.
  std::optional<std::string> relay_instance_id;
  /// See `CatTokenValidator::withRequestTimeTolerance()`.
  std::chrono::seconds request_time_tolerance{60};
  /// Asynchronous stores for event-loop relays (`admitAsync()`). When set,
  /// the fleet gate checks these instead of the synchronous stores, and
  /// synchronous admission refuses tokens that would need them.
  std::shared_ptr<AsyncReplayStore> async_replay;
  std::shared_ptr<AsyncUsageStateHook> async_usage;
};

class CatTokenValidator {
 private:
  std::optional<std::unordered_set<std::string>>
      expectedIssuers_;  ///< Expected token issuers
  std::optional<std::unordered_set<std::string>>
      expectedAudiences_;       ///< Expected token audiences
  int64_t clockSkewTolerance_;  ///< Clock skew tolerance in seconds
  std::shared_ptr<RevalidationCallback> revalidation_callback_;
  ///< Observability hook fired during moqt-reval enforcement.
  ///< `shared_ptr` so the validator can co-own the hook when the
  ///< caller passes ownership via `withRevalidationCallback(shared_ptr)`;
  ///< the raw-pointer overload stores it as a non-owning alias
  ///< (`shared_ptr` with a no-op deleter) for source-compat with
  ///< pre-owning callers. `nullptr` (default) means "do nothing" —
  ///< equivalent to installing a NoopRevalidationCallback but without
  ///< the vtable dispatch.
  std::shared_ptr<UsageStateHook> usage_state_;
  ///< Enforcement hook for CTA-5007-B `catreplay` modes. See the
  ///< comment on `revalidation_callback_` for the ownership rules.
  ///< `nullptr` means "do not enforce" — a token carrying
  ///< `catreplay=RejectOnReplay` or `RevokeOnReplay` is then rejected
  ///< outright, because silently downgrading to `None` would let a
  ///< misconfigured relay believe it was enforcing replay when it
  ///< was not.
  std::shared_ptr<AuthorizationPolicyHook> authz_policy_;
  ///< Enforcement hook for semantic claims the library cannot decide
  ///< from token state alone: `catpor`, `catif`, `catr`,
  ///< `catgeoiso3166`, `geohash`, `catgeoalt`. Ownership as above.
  ///< `nullptr` means "no policy" — when a token carries any of these
  ///< claims and no hook is installed, validation fails closed with a
  ///< missing-required-claim error. Test suites and staged rollouts
  ///< can install `PermissivePolicy` to opt out of enforcement
  ///< explicitly.
  RequiredPolicyContextFields required_context_fields_{};
  ///< Which `PolicyContext` fields the validator will require callers
  ///< to populate before dispatching to `authz_policy_`. Default is
  ///< "no field is required" — the caller is responsible for opting
  ///< in per deployment via `withRequiredContextFields()`. When a
  ///< required field is missing, `validate()` throws
  ///< `MissingRequiredClaimError` *before* any policy callback fires,
  ///< so a forgetful caller cannot silently succeed against a hook
  ///< that fails to check its own inputs.
  std::shared_ptr<DpopProofValidator> dpop_validator_;
  ///< Verifies DPoP proofs for tokens carrying `cnf`. Without one, every
  ///< DPoP-bound token is rejected.
  std::shared_ptr<AsyncReplayStore> async_replay_;
  std::shared_ptr<AsyncUsageStateHook> async_usage_;
  ///< Stores for `commitAdmission()`. When set, they replace the DPoP
  ///< validator's replay store / `usage_state_` for asynchronous admission,
  ///< and synchronous admission of a token that needs them fails closed.
  std::optional<std::chrono::milliseconds> min_reval_interval_;
  ///< Shortest `moqt-reval` interval this relay can honour. Unset means
  ///< the relay does not revalidate, so every token with a non-zero
  ///< `moqt-reval` is rejected (draft-ietf-moq-c4m §"moqt-reval claim").
  bool strict_namespace_actions_ = true;
  ///< See `withStrictNamespaceActions()`.
  std::optional<std::unordered_set<int64_t>> allowed_claims_;
  ///< See `withAllowedClaims()`.
  bool reject_unrecognized_claims_ = false;
  ///< See `withRejectUnrecognizedClaims()`.
  bool reject_unexpected_audience_ = false;
  ///< See `withRejectUnexpectedAudience()`.
  bool moqt_action_required_ = false;
  std::optional<std::chrono::seconds> request_time_tolerance_;
  ///< When set, `PolicyContext::request_time` must lie within this distance
  ///< of the system clock.
  std::string relay_instance_id_;
  ///< Prefixed to `PolicyContext::connection_id` for `catreplay` = 1
  ///< bindings. Random per process unless set by `withRelayInstanceId()`.
  static constexpr size_t kMaxConnectionIdBytes = 128;
  ///< Set by `forMoqtRelay()`: every request must name its MOQT action, so
  ///< the "actions are blocked by default" rule cannot be bypassed by a
  ///< call that leaves the action out (e.g. a SETUP check).
  ///< See `withStrictNamespaceActions()`.
  bool moqt_scope_context_optional_ = false;
  ///< When false (the default) a token carrying MOQT scope claims is
  ///< rejected unless the caller supplied a complete
  ///< `(moqt_action, moqt_namespace, moqt_track)` tuple on the
  ///< `PolicyContext`. This closes the P1 finding in
  ///< `PRODUCTION_READINESS_AUDIT.md` where a MOQT-scoped token could
  ///< be admitted by a token-only `validate(token)` call because the
  ///< scope check silently skipped on missing tuple. Set to true via
  ///< `withMoqtScopeContextOptional(true)` only for non-MOQT
  ///< integrations that intentionally accept scoped tokens without
  ///< checking the tuple; production relays MUST leave this at the
  ///< default.

 public:
  /**
   * @brief Construct a validator with default settings
   */
  CatTokenValidator();

  /**
   * @brief A validator configured for a MOQT relay.
   *
   * Requires expected issuers and audiences, installs DPoP (a new
   * `DpopProofValidator` unless one is supplied) and requires every
   * request to name its MOQT action (`PolicyContext::moqt_action`; SETUP is
   * `moqt_actions::SETUP`). Throws `InvalidClaimValueError` if issuers or
   * audiences are empty. Prefer this over a bare `CatTokenValidator`, whose
   * defaults check neither issuer nor audience.
   */
  static CatTokenValidator forMoqtRelay(MoqtRelayProfile profile);

  /**
   * @brief Set expected token issuers
   * @param issuers List of valid issuers
   * @return Reference to this validator for chaining
   */
  CatTokenValidator& withExpectedIssuers(
      const std::vector<std::string>& issuers);

  /**
   * @brief Set expected token audiences
   * @param audiences List of valid audiences
   * @return Reference to this validator for chaining
   */
  CatTokenValidator& withExpectedAudiences(
      const std::vector<std::string>& audiences);

  /**
   * @brief Set clock skew tolerance
   * @param toleranceSeconds Tolerance in seconds
   * @return Reference to this validator for chaining
   */
  CatTokenValidator& withClockSkewTolerance(int64_t toleranceSeconds);

  /**
   * @brief Install an observability callback for moqt-reval enforcement.
   *
   * The callback fires on every token whose payload carries `moqt-reval`,
   * both when the token is still within its interval (`Fresh`) and when
   * it has crossed the deadline (`Expired`, immediately before the
   * validator throws `TokenRevalidationRequiredError`).
   *
   * Ownership is not transferred — the callback must outlive the
   * validator. Pass `nullptr` to disable (equivalent to the default).
   * See RevalidationCallback docs for the on-hot-path contract.
   */
  CatTokenValidator& withRevalidationCallback(RevalidationCallback* callback);
  CatTokenValidator& withRevalidationCallback(
      std::shared_ptr<RevalidationCallback> callback);

  /**
   * @brief Install a usage-state hook for `catreplay` enforcement.
   *
   * When the validator sees a token whose `catreplay` claim is
   * `RejectOnReplay` or `RevokeOnReplay`, it consults the installed
   * `UsageStateHook` to decide whether the token's `cti` has already
   * been admitted. Without a hook installed the validator MUST fail
   * closed on those modes — otherwise a claim intended to enforce
   * one-time or revocable use would silently degrade to unenforced.
   *
   * Ownership is not transferred — the hook must outlive the validator.
   * Pass `nullptr` to disable (equivalent to the default; tokens with
   * `catreplay=RejectOnReplay|RevokeOnReplay` will then throw
   * `MissingRequiredClaimError` or `ReplayAttackError` as appropriate).
   *
   * The default `InMemoryUsageState` is suitable for tests and single-
   * process relays. Multi-instance deployments MUST supply an external
   * implementation whose state is shared across relays.
   */
  CatTokenValidator& withUsageStateHook(UsageStateHook* hook);
  CatTokenValidator& withUsageStateHook(std::shared_ptr<UsageStateHook> hook);

  /**
   * @brief Install a semantic authorization-policy hook.
   *
   * Consulted when a token carries any of `catpor`, `catif`,
   * `catr`, `catgeoiso3166`, `geohash`, or `catgeoalt`. Without a hook
   * installed the validator MUST fail closed on these claims — the
   * library cannot decide their semantics from token state alone, and
   * silently accepting would let a misconfigured relay believe it was
   * enforcing an authorization rule when it was not.
   *
   * Ownership is not transferred — the hook must outlive the validator.
   * Pass `nullptr` to disable (equivalent to the default).
   *
   * Test suites and deployments that have consciously opted out of
   * enforcement can install `PermissivePolicy`; that is an explicit,
   * auditable choice rather than a silent default.
   */
  CatTokenValidator& withAuthorizationPolicy(AuthorizationPolicyHook* hook);
  CatTokenValidator& withAuthorizationPolicy(
      std::shared_ptr<AuthorizationPolicyHook> hook);

  /**
   * @brief Declare which `PolicyContext` fields the caller must populate
   *        before the authorization-policy hook is consulted.
   *
   * When a token carries a claim that requires the hook (see
   * `withAuthorizationPolicy`), the validator first checks that every
   * field marked in `fields` is populated on the incoming `PolicyContext`.
   * If any required field is missing the validator throws
   * `MissingRequiredClaimError` and no `accept*()` callback fires.
   *
   * This lets a relay express the request-side contract centrally rather
   * than trust every hook implementation to check its own inputs — a hook
   * that forgets to reject on a missing field would otherwise silently
   * admit unenforced tokens.
   *
   * The default is "no field required" — callers must opt in explicitly.
   * Use `RequiredPolicyContextFields::all()` for the strictest MOQT
   * deployments.
   */
  CatTokenValidator& withRequiredContextFields(
      RequiredPolicyContextFields fields);

  /**
   * @brief Opt out of the MOQT scope-context requirement (fail-open path).
   *
   * By default, a token carrying MOQT scope claims requires the caller to
   * supply the full `(moqt_action, moqt_namespace, moqt_track)` tuple on
   * the `PolicyContext`. A missing or partial tuple is
   * `MissingRequiredClaimError` — otherwise a `validate(token)` call with
   * empty context would silently admit a scoped token without ever
   * comparing the requested flow to its scopes (see
   * `PRODUCTION_READINESS_AUDIT.md` P1 §MOQT scope enforcement).
   *
   * A non-MOQT integration that deliberately admits scoped tokens without
   * checking the tuple can opt out here. The default is enforcement;
   * opting out is an explicit, auditable choice.
   */
  CatTokenValidator& withMoqtScopeContextOptional(bool optional = true);

  /**
   * @brief Accept only tokens whose top-level claims are all in `claims`.
   *
   * A relying party that enforces a known set of claims can refuse a token
   * carrying any other: a restriction the relay ignores would grant more
   * than the issuer intended. The check uses the claim keys recorded by
   * `decodeClaims`, so it applies to decoded tokens; a token built in
   * memory carries no key list and passes it.
   *
   * @throws InvalidClaimValueError naming the first claim not allowed.
   */
  CatTokenValidator& withAllowedClaims(std::vector<int64_t> claims);

  /**
   * @brief Reject a token carrying a top-level claim this library does not
   *        recognize, instead of ignoring it (the CTA-5007-B default).
   */
  CatTokenValidator& withRejectUnrecognizedClaims(bool reject = true);

  /**
   * @brief With no expected audience configured, reject a token that
   *        carries `aud`, since the relay cannot honour it.
   *
   * By default `aud` is checked only when `withExpectedAudiences()` is set.
   */
  CatTokenValidator& withRejectUnexpectedAudience(bool reject = true);

  /**
   * @brief Enable DPoP (draft-ietf-moq-c4m §"DPoP for MOQT").
   *
   * Tokens carrying `cnf` are admitted only with a valid proof in
   * `PolicyContext::dpop_proof_bytes`, the presented token bytes in
   * `PolicyContext::presented_token` and the MOQT action tuple. Proof
   * replay state is committed only after every other check passes.
   */
  CatTokenValidator& withDpopValidator(
      std::shared_ptr<DpopProofValidator> validator);

  /**
   * @brief Record DPoP proof `cti`s through an asynchronous store.
   *
   * Used by `commitAdmission()` / `admitAsync()` in place of the DPoP
   * validator's synchronous replay store; the validator still verifies
   * proofs and applies the per-key rate limit. Synchronous admission of a
   * DPoP token then throws, so a relay cannot fall back to a store its
   * siblings do not share.
   */
  CatTokenValidator& withAsyncReplayStore(
      std::shared_ptr<AsyncReplayStore> store);

  /// Asynchronous `catreplay` store; see `withAsyncReplayStore()`.
  CatTokenValidator& withAsyncUsageStore(
      std::shared_ptr<AsyncUsageStateHook> store);

  /**
   * @brief Phase 1 of asynchronous admission: every check, no side effects.
   *
   * Runs exactly the checks of `intoValidated(token, context)`, including
   * DPoP proof verification, and throws the same errors, but records no
   * replay or usage state. CPU-only; safe on an event loop. The context is
   * not retained.
   */
  [[nodiscard]] PendingAdmission prepareAdmission(
      CatToken token, const PolicyContext& context) const;

  /**
   * @brief Phase 2: record the DPoP proof `cti`, then the `catreplay`
   *        binding, and complete.
   *
   * `done` is called exactly once, on the thread that completes the last
   * store operation (possibly inline, before this returns). A pending
   * admission that needs no store completes inline. The validator may be
   * destroyed before `done` runs; the stores it was configured with are
   * kept alive by the operation. Without asynchronous stores, the
   * synchronous ones are used inline.
   */
  void commitAdmission(PendingAdmission pending, AdmissionDone done) const;

  /// `prepareAdmission()` then `commitAdmission()`; a check failure
  /// completes `done` inline with its error code.
  void admitAsync(CatToken token, const PolicyContext& context,
                  AdmissionDone done) const;

  /// Asynchronous `revalidate()`: the checks run inline, then the
  /// revocation lookup goes through the asynchronous usage store.
  void revalidateAsync(const ValidatedCatToken& token,
                       const PolicyContext& context,
                       RevalidationDone done) const;

  /**
   * @brief Declare that this relay revalidates tokens with `moqt-reval`.
   *
   * @param min_interval the shortest interval the relay can revalidate
   *        at; tokens asking for a shorter interval are rejected. The
   *        relay is responsible for re-running `validate()` on ongoing
   *        streams within `ValidatedCatToken::revalidationInterval()`.
   */
  /**
   * @brief Refuse namespace-scoped actions (PUBLISH_NAMESPACE,
   *        SUBSCRIBE_NAMESPACE, SUBSCRIBE_TRACKS) under scopes that restrict
   *        the track name, and prefix subscriptions under scopes that pin
   *        the namespace length.
   *
   * On by default. The draft matches those actions on the namespace alone,
   * which lets a track-restricted token announce or subscribe to the whole
   * namespace; pass `false` for that only if the relay authorizes every
   * track it forwards individually. See `MoqtScope::authorizes`.
   */
  CatTokenValidator& withStrictNamespaceActions(bool strict = true);

  /**
   * @brief Identify this relay in `catreplay` = 1 connection bindings.
   *
   * Bindings are stored as `<instance id>/<connection_id>`, so relay-local
   * connection ids (counters, socket handles) cannot collide across relays
   * sharing a usage store. The default is random per process. Never derive
   * `connection_id` from client-chosen values such as the QUIC DCID.
   */
  CatTokenValidator& withRelayInstanceId(std::string id);

  /**
   * @brief Bound how far `PolicyContext::request_time` may be from the
   *        system clock.
   *
   * `request_time` decides `exp`, `nbf` and DPoP freshness. A relay that
   * passes a stale value (e.g. the connection start time on a later
   * action) would admit expired tokens and stale proofs. Off by default so
   * tests and replay tooling can inject historic times.
   */
  CatTokenValidator& withRequestTimeTolerance(std::chrono::seconds tolerance);

  CatTokenValidator& withMoqtRevalidation(
      std::chrono::milliseconds min_interval);

  /**
   * @brief Validate a CAT token
   * @param token Token to validate
   * @throws Various CatError subclasses on validation failure
   */
  void validate(const CatToken& token) const;

  /**
   * @brief Validate a CAT token with request-side context supplied to the
   *        authorization-policy hook.
   *
   * Callers with a live request (client IP, DPoP proof, MOQT
   * action/namespace/track, session identity) should prefer this overload
   * so a shared validator can distinguish requests. The context is
   * forwarded to every `AuthorizationPolicyHook::accept*` callback; the
   * library itself does not inspect it. Every field of `PolicyContext` is
   * optional — a hook must be prepared for `std::nullopt` when the caller
   * cannot supply a value.
   *
   * The single-argument `validate(token)` overload is equivalent to
   * passing a default-constructed (empty) context. Prefer this overload
   * on the relay hot path so a policy that requires a context does not
   * silently accept token-only calls.
   *
   * @throws Various CatError subclasses on validation failure
   */
  void validate(const CatToken& token, const PolicyContext& context) const;

  /**
   * @brief Revalidate an admitted token for an ongoing stream
   *        (draft-ietf-moq-c4m §"moqt-reval claim").
   *
   * Re-runs every check whose outcome can change while a stream is open:
   * `exp` / `nbf`, the expected issuer / audience lists, `moqt-reval`
   * support, composite claims, policy hooks, request restrictions, the MOQT
   * scope for `context` (the stream's action / namespace / track) and
   * revocation of the token's `cti`.
   *
   * Nothing is recorded: no DPoP proof is needed (possession was proven when
   * the stream was admitted) and no replay or usage state is written, so a
   * single-use token survives revalidation. Signatures are not re-verified;
   * the draft allows skipping them while the issuer keys are unchanged.
   *
   * @throws the same CatError subclasses as `validate()`
   */
  void revalidate(const ValidatedCatToken& token,
                  const PolicyContext& context) const;

  /// Non-throwing `revalidate()`.
  [[nodiscard]] CatErrorCode tryRevalidate(
      const ValidatedCatToken& token,
      const PolicyContext& context) const noexcept;

  /**
   * @brief Non-throwing validation for the relay hot path.
   *
   * Runs the same checks as `validate()` but reports failure through a
   * `CatErrorCode` return value rather than an exception. Returns
   * `CatErrorCode::SUCCESS` when the token passes every check.
   *
   * The relay admission path should prefer this entry point: exception
   * unwinding across a per-request boundary is the largest single source
   * of latency variance on this code path, and validation failure is an
   * expected outcome for untrusted input, not an exceptional condition.
   *
   * @note The underlying validation still allocates internally. A future
   *   change is expected to introduce an allocation-lean verifier for
   *   pre-parsed input; this method provides the exception-free surface
   *   that verifier will export.
   */
  [[nodiscard]] CatErrorCode tryValidate(const CatToken& token) const noexcept;

  /**
   * @brief Non-throwing validation with a `PolicyContext`.
   *
   * Companion to `validate(token, context)`; same semantics as
   * `tryValidate(token)` except the request context is forwarded to the
   * authorization-policy hook.
   */
  [[nodiscard]] CatErrorCode tryValidate(
      const CatToken& token, const PolicyContext& context) const noexcept;

  /**
   * @brief Validate a token and consume it into an immutable
   *        `ValidatedCatToken`.
   *
   * On success the returned wrapper takes ownership of the claims and is the
   * only handle from which they can be read. On failure the same exceptions
   * as `validate()` are thrown; the caller loses the moved-from token, which
   * is the intended contract — an invalid token has no defined content.
   *
   * The single-argument overload supplies an empty `PolicyContext` and is
   * only safe when the token cannot carry a context-requiring claim.
   * Relay code SHOULD prefer the context-taking overload below so a
   * shared validator applies the same request-side checks it would
   * apply to `validate(token, context)`.
   *
   * @throws Various CatError subclasses on validation failure
   */
  [[nodiscard]] ValidatedCatToken intoValidated(CatToken token) const;

  /**
   * @brief Validate a token with request-side context and consume it into
   *        an immutable `ValidatedCatToken`.
   *
   * Runs the same checks as `validate(token, context)` and, on success,
   * returns the caller's only handle to the validated claims. This is the
   * canonical relay admission entry point: the request tuple, DPoP proof,
   * and session identity supplied on `context` are honoured, and on
   * success the caller cannot regress the token to mutable state.
   *
   * On failure the same exceptions as `validate(token, context)` are
   * thrown; the moved-from token is destroyed. Callers observe no
   * partially-validated state.
   *
   * @throws Various CatError subclasses on validation failure
   */
  [[nodiscard]] ValidatedCatToken intoValidated(
      CatToken token, const PolicyContext& context) const;

  /**
   * @brief Non-throwing companion to `intoValidated`.
   *
   * Returns a `Result` carrying either an immutable `ValidatedCatToken`
   * or the `CatErrorCode` describing why validation failed. On failure
   * the input `token` is dropped (see `intoValidated` for rationale) but
   * no exception is raised.
   */
  [[nodiscard]] Result<ValidatedCatToken, CatErrorCode> tryIntoValidated(
      CatToken token) const noexcept;

  /**
   * @brief Non-throwing companion to `intoValidated(token, context)`.
   *
   * Same semantics as `tryIntoValidated(token)` except the request
   * context is forwarded to the authorization-policy hook and MOQT
   * scope check.
   */
  [[nodiscard]] Result<ValidatedCatToken, CatErrorCode> tryIntoValidated(
      CatToken token, const PolicyContext& context) const noexcept;

  /**
   * @brief Validate multiple typed composite claims using CompositeClaimType
   * concept
   * @tparam T The composite claim type that satisfies CompositeClaimType
   * @param claims Vector of typed composite claims to validate
   * @return true if all claims are valid
   */
  template <CompositeClaimType T>
  bool validateTypedComposites(const std::vector<T>& claims) const;

  /**
   * @brief Validate a typed OR composite claim
   * @param orClaim The OR composite claim to validate
   * @return true if the claim is valid
   */
  bool validateTypedOrClaim(const OrClaim& orClaim) const;

  /**
   * @brief Validate a typed AND composite claim
   * @param andClaim The AND composite claim to validate
   * @return true if the claim is valid
   */
  bool validateTypedAndClaim(const AndClaim& andClaim) const;

  /**
   * @brief Validate a typed NOR composite claim
   * @param norClaim The NOR composite claim to validate
   * @return true if the claim is valid
   */
  bool validateTypedNorClaim(const NorClaim& norClaim) const;

 private:
  void validateGeographicRestrictions(const CatToken& token) const;
  void validateMoqtRevalidation(const CatToken& token) const;
  enum class Mode { Admit, Revalidate };
  void validateImpl(const CatToken& token, const PolicyContext& context,
                    Mode mode) const;
  // Steps of `validate()`; see token.cpp for the ordering rationale.
  std::optional<VerifiedDpopProof> verifyDpop(const CatToken& token,
                                              const PolicyContext& ctx,
                                              int64_t now) const;
  // Every check of `validate()` up to, not including, the state writes.
  // Returns the verified proof (admission only) and the clock reading.
  struct Checked {
    std::optional<VerifiedDpopProof> dpop;
    std::chrono::system_clock::time_point now;
  };
  Checked checkAll(const CatToken& token, const PolicyContext& context,
                   Mode mode) const;
  // The `catreplay` write admission needs; throws if it cannot be made.
  std::optional<PendingAdmission::UsagePlan> planUsage(
      const CatToken& token, const PolicyContext& ctx,
      bool store_available) const;
  // Revocation lookup key for revalidation, if the token has one.
  std::optional<std::string> revocationKey(const CatToken& token) const;
  // Returns false when a hook rejects; throws when `throw_on_reject` or
  // when enforcement is impossible (no hook, missing required context).
  bool applyPolicy(const CatToken& token, const PolicyContext& ctx,
                   bool throw_on_reject) const;
  bool moqtScopesAccept(const CatToken& token, const PolicyContext& ctx,
                        bool throw_on_reject) const;
  // Composite claim evaluation with the request context. `acceptable` is
  // false for "not acceptable"; malformed or unevaluable claim sets throw
  // instead (which must reject the token even under `nor`). `grants_moqt`
  // is true when a `moqt` claim on an accepted path authorizes the request:
  // only such a claim can lift the "MOQT actions are blocked" default.
  struct ClaimSetVerdict {
    bool acceptable = false;
    bool grants_moqt = false;
  };
  // `negated` is true under an odd number of `nor`s, where "not
  // acceptable" would turn into a pass: a claim set that cannot be
  // understood there rejects the token instead.
  ClaimSetVerdict claimSetAcceptable(const CatToken& claim_set,
                                     const PolicyContext& ctx, int64_t now,
                                     bool negated = false) const;
  ClaimSetVerdict compositesAcceptable(const CompositeClaims& composite,
                                       const PolicyContext& ctx, int64_t now,
                                       bool negated = false) const;
  template <CompositeOperator Op>
  ClaimSetVerdict compositeAcceptable(const TypedCompositeClaim<Op>& composite,
                                      const PolicyContext& ctx, int64_t now,
                                      size_t depth, bool negated = false) const;
  ClaimSetVerdict claimSetEntryAcceptable(const ClaimSet& cs,
                                          const PolicyContext& ctx, int64_t now,
                                          size_t depth, bool negated) const;
};

/**
 * @brief Create a minimal valid token using token factory utilities
 * @param issuer The token issuer
 * @param audience The token audience
 * @return A minimal valid CatToken
 */
CatToken createMinimalToken(const std::string& issuer,
                            const std::string& audience);

/**
 * @brief Create typed composite claims using factory utilities
 * @tparam Op The composite operator (OR, AND, NOR)
 * @param tokens Vector of tokens to include in the composite
 * @return A typed composite claim
 */
template <CompositeOperator Op>
  requires(is_valid_operator<Op>())
TypedCompositeClaim<Op> createTypedComposite(
    const std::vector<CatToken>& tokens);

/**
 * @brief Validate a typed composite claim using the CompositeClaimType concept
 * @tparam T The composite claim type that satisfies CompositeClaimType
 * @tparam Validator The validator type that satisfies TokenValidator
 * @param compositeClaim The composite claim to validate
 * @param validator The validator to use for individual token validation
 * @return true if the composite claim is valid and all its tokens pass
 * validation
 */
template <CompositeClaimType T, TokenValidator Validator>
bool validateTypedCompositeClaim(const T& compositeClaim,
                                 const Validator& validator);

// Template implementation
template <CompositeClaimType T, TokenValidator Validator>
bool validateTypedCompositeClaim(const T& compositeClaim,
                                 const Validator& validator) {
  // First validate the depth using the concept
  if (!composite_utils::validateDepth(compositeClaim)) {
    throw InvalidClaimValueError(
        "Typed composite claim exceeds maximum nesting depth");
  }

  // Then validate the composite claim itself
  return compositeClaim.evaluate(validator);
}

// CatTokenValidator template method implementation
template <CompositeClaimType T>
bool CatTokenValidator::validateTypedComposites(
    const std::vector<T>& claims) const {
  return std::ranges::all_of(claims, [this](const T& claim) {
    try {
      return validateTypedCompositeClaim(claim, *this);
    } catch (const CatError&) {
      return false;
    }
  });
}

// Template implementations for factory functions

template <CompositeOperator Op>
  requires(is_valid_operator<Op>())
TypedCompositeClaim<Op> createTypedComposite(
    const std::vector<CatToken>& tokens) {
  TypedCompositeClaim<Op> composite;
  for (const auto& token : tokens) {
    composite.addToken(token);
  }

  // Compile-time validation of depth
  if constexpr (composite_constants::ENABLE_DEPTH_VALIDATION) {
    if (!composite.isDepthValid()) {
      throw InvalidClaimValueError(
          "Composite claim exceeds maximum nesting depth");
    }
  }

  return composite;
}

}  // namespace catapult