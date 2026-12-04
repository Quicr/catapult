#include "catapult/token.hpp"

#include <openssl/rand.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <sstream>

#include "catapult/claims.hpp"
#include "catapult/composite_impl.hpp"
#include "catapult/cwt.hpp"
#include "catapult/dpop.hpp"
#include "catapult/internal/parse_limits.hpp"
#include "catapult/internal/request_restrictions.hpp"
#include "catapult/internal/safe_arith.hpp"
#include "catapult/logging.hpp"
#include "catapult/metrics.hpp"
// This translation unit defines the legacy JWT-shaped API when the build
// option is enabled; opt into the acknowledgement macro so the
// declarations in validator.hpp are visible here.
#define CATAPULT_LEGACY_JWT_ACKNOWLEDGE_INSECURE 1
#include "catapult/validator.hpp"

namespace catapult {

// CTA-5007-B §4.6.3–4.6.4: recipients MUST NOT permit leeway when validating
// `exp` and `nbf`. Default tolerance is zero; callers who need a non-zero
// tolerance must set it explicitly via withClockSkewTolerance() and must
// document the operational reason.
namespace {
const std::string& processRelayInstanceId();
}  // namespace

CatTokenValidator::CatTokenValidator()
    : clockSkewTolerance_(0), relay_instance_id_(processRelayInstanceId()) {}

CatTokenValidator& CatTokenValidator::withExpectedIssuers(
    const std::vector<std::string>& issuers) {
  expectedIssuers_ =
      std::unordered_set<std::string>(issuers.begin(), issuers.end());
  return *this;
}

CatTokenValidator& CatTokenValidator::withExpectedAudiences(
    const std::vector<std::string>& audiences) {
  expectedAudiences_ =
      std::unordered_set<std::string>(audiences.begin(), audiences.end());
  return *this;
}

CatTokenValidator& CatTokenValidator::withClockSkewTolerance(
    int64_t toleranceSeconds) {
  if (toleranceSeconds < 0) {
    throw InvalidClaimValueError("Clock skew tolerance must be non-negative");
  }
  clockSkewTolerance_ = toleranceSeconds;
  return *this;
}

namespace {

// Wrap a caller-owned raw pointer as a `shared_ptr` with a no-op
// deleter so validators uniformly hold `shared_ptr<Hook>` regardless of
// how the caller installed the hook. The raw-pointer overloads exist
// for source compatibility with callers that already manage the hook's
// lifetime elsewhere; the `shared_ptr` overloads let a caller hand
// ownership to the validator directly.
template <typename Hook>
std::shared_ptr<Hook> nonOwningShared(Hook* raw) noexcept {
  if (raw == nullptr) return {};
  return std::shared_ptr<Hook>(raw, [](Hook*) {});
}

}  // namespace

CatTokenValidator& CatTokenValidator::withRevalidationCallback(
    RevalidationCallback* callback) {
  revalidation_callback_ = nonOwningShared(callback);
  return *this;
}

CatTokenValidator& CatTokenValidator::withRevalidationCallback(
    std::shared_ptr<RevalidationCallback> callback) {
  revalidation_callback_ = std::move(callback);
  return *this;
}

CatTokenValidator& CatTokenValidator::withUsageStateHook(UsageStateHook* hook) {
  usage_state_ = nonOwningShared(hook);
  return *this;
}

CatTokenValidator& CatTokenValidator::withUsageStateHook(
    std::shared_ptr<UsageStateHook> hook) {
  usage_state_ = std::move(hook);
  return *this;
}

CatTokenValidator& CatTokenValidator::withAuthorizationPolicy(
    AuthorizationPolicyHook* hook) {
  authz_policy_ = nonOwningShared(hook);
  return *this;
}

CatTokenValidator& CatTokenValidator::withAuthorizationPolicy(
    std::shared_ptr<AuthorizationPolicyHook> hook) {
  authz_policy_ = std::move(hook);
  return *this;
}

CatTokenValidator& CatTokenValidator::withRequiredContextFields(
    RequiredPolicyContextFields fields) {
  required_context_fields_ = fields;
  return *this;
}

CatTokenValidator& CatTokenValidator::withAllowedClaims(
    std::vector<int64_t> claims) {
  allowed_claims_.emplace(claims.begin(), claims.end());
  return *this;
}

CatTokenValidator& CatTokenValidator::withRejectUnrecognizedClaims(
    bool reject) {
  reject_unrecognized_claims_ = reject;
  return *this;
}

CatTokenValidator& CatTokenValidator::withRejectUnexpectedAudience(
    bool reject) {
  reject_unexpected_audience_ = reject;
  return *this;
}

CatTokenValidator& CatTokenValidator::withMoqtScopeContextOptional(
    bool optional) {
  moqt_scope_context_optional_ = optional;
  return *this;
}

CatTokenValidator CatTokenValidator::forMoqtRelay(MoqtRelayProfile profile) {
  if (profile.issuers.empty() || profile.audiences.empty()) {
    throw InvalidClaimValueError(
        "forMoqtRelay requires expected issuers and audiences");
  }
  if (profile.deployment == MoqtRelayProfile::Deployment::Fleet) {
    // The store that admission actually writes is the one gated: the
    // asynchronous store when set (synchronous admission then refuses
    // tokens that need a store), otherwise the synchronous one.
    if (profile.dpop_replay_scope ==
        MoqtRelayProfile::DpopReplayScope::PerRelay) {
      CAT_LOG_WARN(
          "forMoqtRelay: DPoP proof replay is detected per relay "
          "(dpop_replay_scope = PerRelay); a captured proof can be replayed "
          "once on each sibling relay within its window. catreplay state "
          "is still required to be fleet-wide.");
    } else if (profile.async_replay) {
      requireFleetCapableReplayBackend(*profile.async_replay,
                                       profile.fleet_requirements);
    } else if (!profile.dpop) {
      throw InsufficientBackendCapabilitiesError(
          "forMoqtRelay: a fleet deployment needs a DpopProofValidator built "
          "on a shared replay store (or DpopReplayScope::PerRelay, or "
          "Deployment::SingleRelay)");
    } else {
      requireFleetCapableReplayBackend(profile.dpop->replayStore(),
                                       profile.fleet_requirements);
    }
    if (profile.async_usage) {
      requireFleetCapableUsageBackend(*profile.async_usage,
                                      profile.fleet_requirements);
    } else if (profile.usage) {
      requireFleetCapableUsageBackend(*profile.usage,
                                      profile.fleet_requirements);
    }
  }
  CatTokenValidator v;
  v.withExpectedIssuers(profile.issuers)
      .withExpectedAudiences(profile.audiences)
      .withClockSkewTolerance(profile.clock_skew_seconds)
      .withDpopValidator(profile.dpop ? std::move(profile.dpop)
                                      : std::make_shared<DpopProofValidator>())
      .withStrictNamespaceActions(profile.strict_namespace_actions);
  if (profile.usage) v.withUsageStateHook(std::move(profile.usage));
  if (profile.async_replay) {
    v.withAsyncReplayStore(std::move(profile.async_replay));
  }
  if (profile.async_usage)
    v.withAsyncUsageStore(std::move(profile.async_usage));
  if (profile.policy) v.withAuthorizationPolicy(std::move(profile.policy));
  if (profile.min_revalidation) {
    v.withMoqtRevalidation(*profile.min_revalidation);
  }
  if (profile.relay_instance_id) {
    v.withRelayInstanceId(std::move(*profile.relay_instance_id));
  }
  v.withRequestTimeTolerance(profile.request_time_tolerance);
  v.moqt_action_required_ = true;
  return v;
}

namespace {
// Random per process: unique across a fleet and across restarts, and shared
// by every validator in the process so per-worker validators agree on which
// connection owns a binding.
const std::string& processRelayInstanceId() {
  static const std::string id = [] {
    unsigned char b[12];
    if (RAND_bytes(b, sizeof(b)) != 1) throw CryptoError("RAND_bytes failed");
    static constexpr char hex[] = "0123456789abcdef";
    std::string s;
    for (unsigned char c : b) {
      s.push_back(hex[c >> 4]);
      s.push_back(hex[c & 0xF]);
    }
    return s;
  }();
  return id;
}
}  // namespace

CatTokenValidator& CatTokenValidator::withRequestTimeTolerance(
    std::chrono::seconds tolerance) {
  if (tolerance.count() < 0) {
    throw InvalidClaimValueError("request time tolerance must be >= 0");
  }
  request_time_tolerance_ = tolerance;
  return *this;
}

CatTokenValidator& CatTokenValidator::withRelayInstanceId(std::string id) {
  if (id.empty() || id.size() > 64) {
    throw InvalidClaimValueError("relay instance id must be 1..64 bytes");
  }
  relay_instance_id_ = std::move(id);
  return *this;
}

CatTokenValidator& CatTokenValidator::withStrictNamespaceActions(bool strict) {
  strict_namespace_actions_ = strict;
  return *this;
}

CatTokenValidator& CatTokenValidator::withDpopValidator(
    std::shared_ptr<DpopProofValidator> validator) {
  dpop_validator_ = std::move(validator);
  return *this;
}

CatTokenValidator& CatTokenValidator::withMoqtRevalidation(
    std::chrono::milliseconds min_interval) {
  if (min_interval.count() <= 0) {
    throw InvalidClaimValueError("minimum revalidation interval must be > 0");
  }
  min_reval_interval_ = min_interval;
  return *this;
}

/**
 * @brief Template-based claim validation helper
 */
template <typename ClaimType>
consteval void validate_single_claim() {
  static_assert(ClaimType::value > 0 && ClaimType::value <= 65535,
                "Invalid claim identifier");
  static_assert(composite_constants::is_valid_claim_id(ClaimType::value),
                "Claim not validated by composite constants");
}

template <typename... ClaimTypes>
consteval void validate_claims() {
  static_assert(sizeof...(ClaimTypes) > 0, "At least one claim type required");
  (validate_single_claim<ClaimTypes>(), ...);
}

void CatTokenValidator::validate(const CatToken& token) const {
  validate(token, PolicyContext{});
}

namespace {

enum class Temporal { Ok, Expired, NotYetValid };

// `exp` / `nbf` with the configured leeway. Overflow and an inverted
// (nbf > exp) window make the claim set malformed, not merely unacceptable.
Temporal checkTemporal(const CatToken& t, int64_t now, int64_t skew) {
  if (t.core.exp && t.core.nbf && *t.core.nbf > *t.core.exp) {
    throw InvalidClaimValueError(
        "Token 'nbf' is after 'exp' — token is uninhabitable");
  }
  if (t.core.exp) {
    int64_t deadline;
    if (internal::addOverflow(*t.core.exp, skew, deadline)) {
      throw InvalidClaimValueError(
          "'exp' + clock skew tolerance overflows int64_t");
    }
    // RFC 8392 / RFC 7519: not accepted "on or after" exp.
    if (now >= deadline) return Temporal::Expired;
  }
  if (t.core.nbf) {
    int64_t floor;
    if (internal::subOverflow(*t.core.nbf, skew, floor)) {
      throw InvalidClaimValueError(
          "'nbf' - clock skew tolerance overflows int64_t");
    }
    if (now < floor) return Temporal::NotYetValid;
  }
  return Temporal::Ok;
}

bool audienceMatches(const std::vector<std::string>& aud,
                     const std::unordered_set<std::string>& expected) {
  return std::ranges::any_of(
      aud, [&](const std::string& a) { return expected.contains(a); });
}

// Only the parts of the Full Track Name an action addresses are carried
// in the request, so a stray field cannot make a proof or scope mismatch.
MoqtRequest requestFrom(const PolicyContext& ctx) {
  MoqtRequest r;
  r.action = *ctx.moqt_action;
  const auto target =
      moqt_actions::target_of(r.action, ctx.moqt_track.has_value());
  if (target != moqt_actions::Target::Session) {
    r.track_namespace = ctx.moqt_namespace;
  }
  if (target == moqt_actions::Target::Track) {
    r.track_name = ctx.moqt_track;
  }
  return r;
}

// Throws unless the context carries every Full Track Name part the action
// addresses.
void requireMoqtTuple(const PolicyContext& ctx, const char* why) {
  if (!ctx.moqt_action) {
    throw MissingRequiredClaimError(
        std::string("policy context: moqt_action (") + why + ")");
  }
  if (!moqt_actions::is_valid_action(*ctx.moqt_action)) {
    throw InvalidClaimValueError("policy context: unknown MOQT action");
  }
  const auto target =
      moqt_actions::target_of(*ctx.moqt_action, ctx.moqt_track.has_value());
  if (target != moqt_actions::Target::Session && !ctx.moqt_namespace) {
    throw MissingRequiredClaimError(
        std::string("policy context: moqt_namespace (") + why + ")");
  }
  if (target == moqt_actions::Target::Track && !ctx.moqt_track) {
    throw MissingRequiredClaimError(
        std::string("policy context: moqt_track (") + why + ")");
  }
}

// Claims that bind the token itself (and `moqt-reval`, which the draft
// confines to the base claim set) make a composite claim set malformed. The
// decoder rejects them on the wire; this walk covers tokens built in memory
// and runs over every claim set, independent of evaluation short-circuits.
void assertCompositeWellFormed(const CompositeClaims& c, size_t depth);

void assertClaimSetWellFormed(const ClaimSet& cs, size_t depth) {
  if (depth > composite_constants::MAX_NESTING_DEPTH) {
    throw InvalidClaimValueError(
        "Composite claim nesting depth exceeds maximum");
  }
  auto walk = [&](const auto& composite) {
    if (composite.claims.empty() ||
        composite.claims.size() >
            composite_constants::MAX_CLAIM_SETS_PER_COMPOSITE) {
      throw InvalidClaimValueError("composite claim set count out of range");
    }
    for (const auto& inner : composite.claims) {
      assertClaimSetWellFormed(inner, depth + 1);
    }
  };
  if (cs.token) {
    const auto& t = *cs.token;
    if (t.extended.moqt_reval) {
      throw InvalidClaimValueError(
          "'moqt-reval' MUST NOT appear inside a composite claim");
    }
    if (t.dpop.cnf || t.dpop.catdpop || t.cat.catreplay) {
      throw InvalidClaimValueError(
          "'cnf', 'catdpop' and 'catreplay' are not permitted inside a "
          "composite claim");
    }
    assertCompositeWellFormed(t.composite, depth);
  } else if (cs.orComposite) {
    walk(*cs.orComposite);
  } else if (cs.andComposite) {
    walk(*cs.andComposite);
  } else if (cs.norComposite) {
    walk(*cs.norComposite);
  } else {
    throw InvalidClaimValueError("empty composite claim set");
  }
}

void assertCompositeWellFormed(const CompositeClaims& c, size_t depth) {
  auto check = [&](const auto& opt) {
    if (!opt || !*opt) return;
    const auto& composite = **opt;
    if (composite.claims.empty() ||
        composite.claims.size() >
            composite_constants::MAX_CLAIM_SETS_PER_COMPOSITE) {
      throw InvalidClaimValueError("composite claim set count out of range");
    }
    for (const auto& cs : composite.claims) {
      assertClaimSetWellFormed(cs, depth + 1);
    }
  };
  check(c.orClaim);
  check(c.norClaim);
  check(c.andClaim);
}

}  // namespace

// Validation order (production readiness gate 1):
//   1. temporal, issuer and audience claims
//   2. structural sanity of geographic claims
//   3. `moqt-reval` capability
//   4. DPoP proof (stateless verification)
//   5. composite claims, evaluated against the request
//   6. operator policy hooks (they see the verified DPoP proof)
//   7. MOQT scopes
//   8. commit: DPoP `cti` replay state, then `catreplay` usage state
// Nothing is written before step 8, so a request rejected for any
// request-specific reason leaves no trace in replay or usage state.
void CatTokenValidator::validate(const CatToken& token,
                                 const PolicyContext& context) const {
  validateImpl(token, context, Mode::Admit);
}

void CatTokenValidator::revalidate(const ValidatedCatToken& token,
                                   const PolicyContext& context) const {
  validateImpl(token.token(), context, Mode::Revalidate);
}

CatErrorCode CatTokenValidator::tryRevalidate(
    const ValidatedCatToken& token,
    const PolicyContext& context) const noexcept {
  try {
    revalidate(token, context);
    return CatErrorCode::SUCCESS;
  } catch (const CatError& e) {
    return e.errorCode();
  } catch (...) {
    return CatErrorCode::INVALID_CLAIM_VALUE;
  }
}

CatTokenValidator::Checked CatTokenValidator::checkAll(
    const CatToken& token, const PolicyContext& context, Mode mode) const {
  CAT_LOG_DEBUG("Starting token validation");
  if (moqt_action_required_ && !context.moqt_action) {
    throw MissingRequiredClaimError("policy context: moqt_action");
  }
  if (request_time_tolerance_ && context.request_time) {
    const auto drift = *context.request_time - std::chrono::system_clock::now();
    if (std::chrono::abs(drift) > *request_time_tolerance_) {
      throw InvalidClaimValueError(
          "policy context: request_time is too far from the system clock");
    }
  }

  using namespace claim_validation;
  validate_claims<IssuerClaim, AudienceClaim, ExpirationClaim, NotBeforeClaim,
                  CwtIdClaim, CatUsageClaim, CatVersionClaim>();

  // Claims the relying party does not enforce: refuse rather than ignore.
  if (reject_unrecognized_claims_ && !token.unrecognized_claim_keys.empty()) {
    throw InvalidClaimValueError(
        "token carries unrecognized claim " +
        std::to_string(token.unrecognized_claim_keys.front()));
  }
  if (allowed_claims_) {
    for (const int64_t key : token.present_claim_keys) {
      if (!allowed_claims_->contains(key)) {
        throw InvalidClaimValueError("claim " + std::to_string(key) +
                                     " is not accepted by this relying party");
      }
    }
  }

  // One whole-second clock reading for every step, including the commits,
  // so a check and the state it writes cannot disagree about "now".
  const int64_t now =
      std::chrono::duration_cast<std::chrono::seconds>(
          context.request_time.value_or(std::chrono::system_clock::now())
              .time_since_epoch())
          .count();
  const auto now_tp =
      std::chrono::system_clock::time_point(std::chrono::seconds(now));

  switch (checkTemporal(token, now, clockSkewTolerance_)) {
    case Temporal::Expired:
      throw TokenExpiredError();
    case Temporal::NotYetValid:
      throw TokenNotYetValidError();
    case Temporal::Ok:
      break;
  }
  if (expectedIssuers_) {
    if (!token.core.iss) throw MissingRequiredClaimError("iss");
    if (!expectedIssuers_->contains(*token.core.iss)) {
      throw InvalidIssuerError();
    }
  }
  if (expectedAudiences_) {
    if (!token.core.aud) throw MissingRequiredClaimError("aud");
    if (!audienceMatches(*token.core.aud, *expectedAudiences_)) {
      throw InvalidAudienceError();
    }
  } else if (reject_unexpected_audience_ && token.core.aud) {
    throw InvalidAudienceError();
  }

  if (token.dpop.catdpop && !token.dpop.cnf) {
    throw InvalidClaimValueError("'catdpop' requires a 'cnf' claim");
  }
  validateGeographicRestrictions(token);
  validateMoqtRevalidation(token);

  // Possession is proven once, when the action is admitted; an ongoing
  // stream has no fresh proof to check.
  auto dpop =
      mode == Mode::Admit ? verifyDpop(token, context, now) : std::nullopt;
  PolicyContext ctx = context;
  ctx.dpop_proof = dpop ? &*dpop : nullptr;

  ClaimSetVerdict composite_verdict{true, false};
  if (token.composite.hasComposites()) {
    assertCompositeWellFormed(token.composite, 0);
    composite_verdict = compositesAcceptable(token.composite, ctx, now);
    if (!composite_verdict.acceptable) {
      throw InvalidClaimValueError("Composite claim validation failed");
    }
  }
  (void)applyPolicy(token, ctx, /*throw_on_reject=*/true);
  if (std::string failed;
      !internal::requestRestrictionsSatisfied(token, ctx, failed)) {
    if (failed == "catgeocoord") {
      throw GeographicValidationError("catgeocoord does not match the client");
    }
    throw InvalidClaimValueError(failed + " does not match the request");
  }
  (void)moqtScopesAccept(token, ctx, /*throw_on_reject=*/true);
  // draft-ietf-moq-c4m: "The default for all actions is Blocked". A MOQT
  // request needs a `moqt` claim that authorizes it, either at top level
  // (checked just above) or on a composite path that was accepted.
  if (ctx.moqt_action && !moqt_scope_context_optional_ &&
      !token.extended.hasMoqtClaims() && !composite_verdict.grants_moqt) {
    throw InvalidClaimValueError(
        "no 'moqt' claim authorizes this action; MOQT actions are blocked by "
        "default");
  }
  return Checked{std::move(dpop), now_tp};
}

namespace {
[[noreturn]] void throwAsyncOnly(const char* store) {
  throw MissingRequiredClaimError(
      std::string(store) +
      " (this validator records state asynchronously; admit with "
      "prepareAdmission()/commitAdmission() or admitAsync())");
}

void throwOnDpopCommit(DpopError e) {
  switch (e) {
    case DpopError::Ok:
      return;
    case DpopError::Replay:
      throw ReplayAttackError();
    case DpopError::RateLimited:
      throw DpopValidationError(to_string(DpopError::RateLimited));
    default:
      CAT_LOG_ERROR(
          "DPoP replay store exhausted — failing closed. Provision a larger "
          "or distributed replay backend.");
      throw ReplayAttackError();
  }
}

// `throwOnDpopCommit` as an error code, for the asynchronous path.
CatErrorCode dpopCommitCode(DpopError e) noexcept {
  switch (e) {
    case DpopError::Ok:
      return CatErrorCode::SUCCESS;
    case DpopError::Replay:
      return CatErrorCode::REPLAY_ATTACK_DETECTED;
    case DpopError::RateLimited:
      return CatErrorCode::DPOP_VALIDATION_FAILED;
    default:
      CAT_LOG_ERROR(
          "DPoP replay store exhausted — failing closed. Provision a larger "
          "or distributed replay backend.");
      return CatErrorCode::REPLAY_ATTACK_DETECTED;
  }
}

CatErrorCode usageResultCode(UsageAdmitResult r) noexcept {
  switch (r) {
    case UsageAdmitResult::Admitted:
      return CatErrorCode::SUCCESS;
    case UsageAdmitResult::Replay:
    case UsageAdmitResult::Revoked:
      break;
    case UsageAdmitResult::StoreExhausted:
      CAT_LOG_ERROR(
          "UsageStateHook returned StoreExhausted for a well-formed catreplay "
          "token — replay protection is failing closed under load. This is a "
          "hard incident: provision a larger or distributed backend.");
      break;
  }
  return CatErrorCode::REPLAY_ATTACK_DETECTED;
}
}  // namespace

void CatTokenValidator::validateImpl(const CatToken& token,
                                     const PolicyContext& context,
                                     Mode mode) const {
  const Checked checked = checkAll(token, context, mode);

  if (mode == Mode::Revalidate) {
    // Read-only: a revoked token stops here, but nothing is recorded.
    if (const auto key = revocationKey(token)) {
      if (async_usage_) throwAsyncOnly("synchronous usage store");
      if (usage_state_ == nullptr) throw ReplayAttackError();
      if (usage_state_->isRevoked(*key, checked.now)) {
        throw ReplayAttackError();
      }
    }
    return;
  }

  // Every precondition of the writes is checked before the first write, so
  // a request rejected here consumes neither the proof nor the token.
  const auto usage = planUsage(token, context, usage_state_ != nullptr);
  if (checked.dpop && async_replay_) throwAsyncOnly("synchronous replay store");
  if (usage && async_usage_) throwAsyncOnly("synchronous usage store");

  if (checked.dpop) {
    throwOnDpopCommit(dpop_validator_->commit(*checked.dpop, checked.now));
  }
  if (usage) {
    const UsageAdmitResult r =
        usage->mode == CatReplayMode::RejectOnReplay
            ? usage_state_->admitConnection(usage->key, usage->binding,
                                            checked.now, *usage->retain_until)
            : usage_state_->admit(usage->key, usage->mode, checked.now,
                                  usage->retain_until);
    if (usageResultCode(r) != CatErrorCode::SUCCESS) throw ReplayAttackError();
  }
}

std::optional<std::string> CatTokenValidator::revocationKey(
    const CatToken& token) const {
  if (!token.cat.catreplay || *token.cat.catreplay == CatReplayMode::None ||
      !token.core.cti) {
    return std::nullopt;
  }
  return usageStateKey(token.core.iss, *token.core.cti);
}

// draft-ietf-moq-c4m §"moqt-reval claim": the value is how often an ongoing
// stream must be revalidated. A relay that cannot revalidate (no
// `withMoqtRevalidation`) or not that often MUST reject the token. Zero or
// absent means "MUST NOT be revalidated".
void CatTokenValidator::validateMoqtRevalidation(const CatToken& token) const {
  const auto interval = token.extended.revalidationInterval();
  if (!interval) return;
  const bool supported =
      min_reval_interval_.has_value() && *interval >= *min_reval_interval_;
  if (revalidation_callback_) {
    std::string_view token_id;
    if (token.core.cti && !token.core.cti->empty()) {
      token_id = std::string_view(
          reinterpret_cast<const char*>(token.core.cti->data()),
          token.core.cti->size());
    }
    const auto secs =
        std::chrono::duration_cast<std::chrono::seconds>(*interval);
    revalidation_callback_->onRevalidationCheck(
        supported ? RevalidationStatus::Fresh : RevalidationStatus::Expired,
        token_id, token.informational.iat.value_or(0), secs, secs);
  }
  if (!supported) {
    throw TokenRevalidationRequiredError();
  }
}

// draft-ietf-moq-c4m §"Token Binding": "A relay MUST NOT accept a token
// that contains a cnf claim for an MOQT action unless the action is
// accompanied by a valid DPoP proof."
std::optional<VerifiedDpopProof> CatTokenValidator::verifyDpop(
    const CatToken& token, const PolicyContext& ctx, int64_t now) const {
  if (!token.dpop.cnf) return std::nullopt;
  if (!dpop_validator_) {
    throw MissingRequiredClaimError(
        "DPoP validator (token carries 'cnf'; install one with "
        "withDpopValidator())");
  }
  requireMoqtTuple(ctx, "required for DPoP");
  if (!ctx.dpop_proof_bytes || ctx.dpop_proof_bytes->empty()) {
    throw DpopValidationError(to_string(DpopError::MissingProof));
  }
  if (!ctx.presented_token) {
    throw MissingRequiredClaimError(
        "policy context: presented_token (required for DPoP ath)");
  }
  VerifiedDpopProof out;
  const auto now_tp =
      std::chrono::system_clock::time_point(std::chrono::seconds(now));
  const DpopError e = dpop_validator_->verify(
      *ctx.dpop_proof_bytes, *ctx.presented_token, *token.dpop.cnf,
      token.dpop.catdpop, requestFrom(ctx), now_tp, out);
  if (e != DpopError::Ok) {
    CAT_METRIC_INC(::catapult::metrics::names::kDpopValidateReject);
    throw DpopValidationError(to_string(e));
  }
  CAT_METRIC_INC(::catapult::metrics::names::kDpopValidateAllow);
  return out;
}

void CatTokenValidator::validateGeographicRestrictions(
    const CatToken& token) const {
  for (const auto& coords : token.cat.catgeocoord
                                ? *token.cat.catgeocoord
                                : std::vector<GeoCoordinate>{}) {
    // NaN / ±Inf must be rejected explicitly. Range comparisons against
    // NaN always yield false, so a plain `< -90 || > 90` bounds check
    // would silently accept a NaN latitude.
    if (!std::isfinite(coords.lat) || !std::isfinite(coords.lon)) {
      throw GeographicValidationError("Non-finite coordinates");
    }
    if (coords.lat < -90.0 || coords.lat > 90.0 || coords.lon < -180.0 ||
        coords.lon > 180.0) {
      throw GeographicValidationError("Invalid coordinates");
    }
    // Radius is metres. A negative or non-finite radius is nonsense; a
    // radius wider than half the Earth's circumference (≈2e7 m) makes the
    // "restriction" meaningless and typically indicates a producer bug or
    // an attempt to bypass geo enforcement by widening the accepted zone
    // beyond the planet.
    if (coords.radius.has_value()) {
      const double r = *coords.radius;
      if (!std::isfinite(r) || r < 0.0 || r > 2.0e7) {
        throw GeographicValidationError("Invalid coordinate radius");
      }
    }
  }

  if (token.cat.catgeoalt) {
    // Altitude in metres. Bounds reflect physical plausibility: below the
    // Mariana Trench (~-11 km) or above the Kármán line + margin (~100
    // km + some) is not a location a resource server would meaningfully
    // gate on and is more likely to indicate a malformed token.
    const auto& alt = *token.cat.catgeoalt;
    if (alt.altitude < -12000 || alt.altitude > 500000) {
      throw GeographicValidationError("Altitude out of plausible range");
    }
    if (alt.deviation.has_value()) {
      const int32_t d = *alt.deviation;
      if (d < 0 || d > 500000) {
        throw GeographicValidationError("Altitude deviation out of range");
      }
    }
  }

  if (token.cat.geohash) {
    static constexpr std::string_view valid_chars =
        "0123456789bcdefghjkmnpqrstuvwxyz";
    auto validate = [&](const std::string& gh) {
      if (gh.empty() || gh.length() > 12) {
        throw GeographicValidationError("Invalid geohash length");
      }
      for (char c : gh) {
        if (valid_chars.find(static_cast<char>(std::tolower(
                static_cast<unsigned char>(c)))) == std::string_view::npos) {
          throw GeographicValidationError("Invalid geohash character");
        }
      }
    };
    const auto& gh = *token.cat.geohash;
    if (gh.isString()) {
      validate(gh.asString());
    } else {
      // Array form: reject an empty array (issuer emitted the structured
      // form but populated nothing — indistinguishable from "no
      // restriction" but wire-forms as one, so the safe interpretation is
      // to reject rather than silently allow everywhere) and cap the
      // number of alternatives to bound validator work.
      const auto& arr = gh.asArray();
      if (arr.empty()) {
        throw GeographicValidationError("Empty geohash array");
      }
      if (arr.size() > 64) {
        throw GeographicValidationError("Too many geohash alternatives");
      }
      for (const auto& s : arr) {
        validate(s);
      }
    }
  }
}

// `catreplay` (draft-ietf-moq-c4m §"Replay Protection without DPoP"):
//   1  single connection: the first connection to present the token binds
//      its `cti`; reuse on that connection is allowed, any other connection
//      is rejected. Requires `cti`, `exp` and `PolicyContext::connection_id`.
//   2  implementation-defined: single use, and a replay revokes the `cti`.
// State is retained until `exp` plus the validator's leeway, so a token
// cannot be replayed inside the leeway after its binding has aged out.
std::optional<PendingAdmission::UsagePlan> CatTokenValidator::planUsage(
    const CatToken& token, const PolicyContext& ctx,
    bool store_available) const {
  if (!token.cat.catreplay || *token.cat.catreplay == CatReplayMode::None) {
    return std::nullopt;
  }
  const CatReplayMode mode = *token.cat.catreplay;
  if (!token.core.cti || token.core.cti->empty()) {
    throw MissingRequiredClaimError(
        "cti (required when 'catreplay' opts into replay enforcement)");
  }
  // Without `exp` the replay state could never be released, so the store
  // would only grow; both modes need a bounded lifetime.
  if (!token.core.exp) {
    throw MissingRequiredClaimError(
        "exp (required when 'catreplay' opts into replay enforcement)");
  }
  if (!store_available && !async_usage_) {
    // Fail closed rather than accept a token that opted into replay
    // enforcement and silently receive none.
    throw ReplayAttackError();
  }
  PendingAdmission::UsagePlan plan;
  plan.mode = mode;
  // Scoped by issuer: one issuer's tokens cannot touch another's `cti`.
  plan.key = usageStateKey(token.core.iss, *token.core.cti);
  // The token is accepted while now < exp + leeway; keep the state one
  // second past that so it outlives every second the token is usable in.
  int64_t until;
  if (internal::addOverflow(*token.core.exp, clockSkewTolerance_ + 1, until)) {
    throw InvalidClaimValueError("'exp' + leeway overflows int64_t");
  }
  plan.retain_until =
      std::chrono::system_clock::time_point(std::chrono::seconds(until));

  if (mode == CatReplayMode::RejectOnReplay) {
    if (!ctx.connection_id || ctx.connection_id->empty()) {
      throw MissingRequiredClaimError(
          "policy context: connection_id (required when 'catreplay' is 1)");
    }
    if (ctx.connection_id->size() > kMaxConnectionIdBytes) {
      throw InvalidClaimValueError("policy context: connection_id too long");
    }
    // Relay-local connection ids collide across relays sharing a store;
    // prefixing the relay instance makes the binding fleet-unique.
    plan.binding = relay_instance_id_;
    plan.binding.push_back('/');
    plan.binding.append(*ctx.connection_id);
  }
  return plan;
}

// Claims whose semantics need operator context (`catpor`, `catif`, `catr`,
// geographic claims) are decided by `authz_policy_`. Any of them present and
// no hook installed fails closed.
bool CatTokenValidator::applyPolicy(const CatToken& token,
                                    const PolicyContext& context,
                                    bool throw_on_reject) const {
  const bool has_por = token.cat.catpor.has_value();
  const bool has_catif = token.request.catif.has_value();
  const bool has_catr = token.request.catr.has_value();
  // A present but empty country list matches no location; it never means
  // "anywhere". The decoder already rejects one; this covers tokens built
  // in memory.
  if (token.cat.catgeoiso3166 && token.cat.catgeoiso3166->empty()) {
    if (throw_on_reject) {
      throw GeographicValidationError("catgeoiso3166 is empty");
    }
    return false;
  }
  const bool has_geoiso = token.cat.catgeoiso3166.has_value();
  const bool has_geohash = token.cat.geohash.has_value();
  const bool has_geoalt = token.cat.catgeoalt.has_value();
  if (!(has_por || has_catif || has_catr || has_geoiso || has_geohash ||
        has_geoalt)) {
    return true;
  }
  if (authz_policy_ == nullptr) {
    throw MissingRequiredClaimError(
        "authorization policy hook (token carries semantic claims requiring "
        "operator-supplied enforcement)");
  }

  // Enforce the required-field contract centrally so a hook that forgets to
  // check its inputs cannot silently admit an unenforced request.
  const auto& req = required_context_fields_;
  auto need = [](bool required, bool present, const char* name) {
    if (required && !present) {
      throw MissingRequiredClaimError(std::string("policy context: ") + name);
    }
  };
  need(req.client_id, context.client_id.has_value(), "client_id");
  need(req.client_ip, context.client_ip.has_value(), "client_ip");
  need(req.dpop_proof, context.dpop_proof != nullptr, "dpop_proof");
  need(req.moqt_action, context.moqt_action.has_value(), "moqt_action");
  need(req.moqt_namespace, context.moqt_namespace.has_value(),
       "moqt_namespace");
  need(req.moqt_track, context.moqt_track.has_value(), "moqt_track");
  need(req.request_time, context.request_time.has_value(), "request_time");
  need(req.session_id, context.session_id.has_value(), "session_id");
  need(req.connection_id, context.connection_id.has_value(), "connection_id");

  auto reject = [&](auto&& error) {
    if (throw_on_reject) throw error;
    return false;
  };
  if (has_por &&
      !authz_policy_->acceptProofOfPossession(*token.cat.catpor, context)) {
    return reject(
        InvalidClaimValueError("catpor rejected by authorization policy"));
  }
  if (has_catif && !authz_policy_->acceptRequestDirective(
                       "catif", *token.request.catif, context)) {
    return reject(
        InvalidClaimValueError("catif rejected by authorization policy"));
  }
  if (has_catr && !authz_policy_->acceptRequestDirective(
                      "catr", *token.request.catr, context)) {
    return reject(
        InvalidClaimValueError("catr rejected by authorization policy"));
  }
  if (has_geoiso &&
      !authz_policy_->acceptGeoIso3166(*token.cat.catgeoiso3166, context)) {
    return reject(GeographicValidationError(
        "catgeoiso3166 rejected by authorization policy"));
  }
  if (has_geohash &&
      !authz_policy_->acceptGeohash(*token.cat.geohash, context)) {
    return reject(
        GeographicValidationError("geohash rejected by authorization policy"));
  }
  if (has_geoalt &&
      !authz_policy_->acceptGeoAltitude(*token.cat.catgeoalt, context)) {
    return reject(GeographicValidationError(
        "catgeoalt rejected by authorization policy"));
  }
  return true;
}

// draft-ietf-moq-c4m §"moqt claim": a `moqt` claim, when present, must
// authorize the action, namespace and track.
//
// `withMoqtScopeContextOptional(true)` is for non-MOQT integrations that
// validate scoped tokens without a request tuple; production relays leave
// it off.
bool CatTokenValidator::moqtScopesAccept(const CatToken& token,
                                         const PolicyContext& ctx,
                                         bool throw_on_reject) const {
  const auto* moqt = token.extended.getMoqtClaimsReadOnly();
  if (moqt == nullptr) {
    // No `moqt` here; whether anything grants the request is decided by
    // the caller (see the blocked-by-default check in validate()).
    return true;
  }
  if (moqt_scope_context_optional_ && !ctx.moqt_action) return true;
  requireMoqtTuple(ctx, "required by MOQT-scoped token");
  const auto r = requestFrom(ctx);
  if (moqt->isAuthorized(r.action, r.track_namespace, r.track_name,
                         strict_namespace_actions_)) {
    return true;
  }
  if (throw_on_reject) {
    throw InvalidClaimValueError(
        "MOQT scopes do not authorize the requested action/namespace/track");
  }
  return false;
}

// draft-lemmons-cose-composite-claims: a claim set is acceptable when every
// claim in it is acceptable; absent claims impose no constraint (so `iss` /
// `aud` are not *required* inside a claim set, only checked when present).
// Anything that makes the token malformed or impossible to evaluate (missing
// request context, no policy hook) throws instead of returning false —
// otherwise a `nor` over an unevaluable claim set would pass.
CatTokenValidator::ClaimSetVerdict CatTokenValidator::claimSetAcceptable(
    const CatToken& cs, const PolicyContext& ctx, int64_t now,
    bool negated) const {
  constexpr ClaimSetVerdict kRejected{false, false};
  if (checkTemporal(cs, now, clockSkewTolerance_) != Temporal::Ok) {
    return kRejected;
  }
  if (cs.core.iss && expectedIssuers_ &&
      !expectedIssuers_->contains(*cs.core.iss)) {
    return kRejected;
  }
  if (cs.core.aud && expectedAudiences_ &&
      !audienceMatches(*cs.core.aud, *expectedAudiences_)) {
    return kRejected;
  }
  validateGeographicRestrictions(cs);
  if (!applyPolicy(cs, ctx, /*throw_on_reject=*/false)) return kRejected;
  if (std::string failed;
      !internal::requestRestrictionsSatisfied(cs, ctx, failed)) {
    return kRejected;
  }
  bool grants = false;
  if (const auto* moqt = cs.extended.getMoqtClaimsReadOnly()) {
    if (moqt->isUnrecognized()) {
      // draft-ietf-moq-c4m: such a claim set is "not acceptable". Under a
      // `nor` that would grant, so fail closed instead.
      if (negated) {
        throw InvalidClaimValueError(
            "'moqt' claim with unrecognized keys inside a 'nor' claim");
      }
      return kRejected;
    }
    if (!moqtScopesAccept(cs, ctx, /*throw_on_reject=*/false)) {
      return kRejected;
    }
    grants = ctx.moqt_action.has_value();
  }
  if (cs.composite.hasComposites()) {
    const auto inner = compositesAcceptable(cs.composite, ctx, now, negated);
    if (!inner.acceptable) return kRejected;
    grants = grants || inner.grants_moqt;
  }
  return {true, grants};
}

CatTokenValidator::ClaimSetVerdict CatTokenValidator::claimSetEntryAcceptable(
    const ClaimSet& cs, const PolicyContext& ctx, int64_t now, size_t depth,
    bool negated) const {
  if (cs.token) return claimSetAcceptable(*cs.token, ctx, now, negated);
  if (cs.orComposite) {
    return compositeAcceptable(*cs.orComposite, ctx, now, depth + 1, negated);
  }
  if (cs.andComposite) {
    return compositeAcceptable(*cs.andComposite, ctx, now, depth + 1, negated);
  }
  if (cs.norComposite) {
    return compositeAcceptable(*cs.norComposite, ctx, now, depth + 1, negated);
  }
  throw InvalidClaimValueError("empty composite claim set");
}

// `or` and `nor` evaluate every branch: a later branch may be the one that
// grants the MOQT request, and a malformed later branch must not hide
// behind an earlier acceptable one. Only accepted branches can grant; a
// `nor` never grants.
template <CompositeOperator Op>
CatTokenValidator::ClaimSetVerdict CatTokenValidator::compositeAcceptable(
    const TypedCompositeClaim<Op>& composite, const PolicyContext& ctx,
    int64_t now, size_t depth, bool negated) const {
  const bool inner_negated = negated != (Op == CompositeOperator::NOR);
  if (depth > composite_constants::MAX_NESTING_DEPTH ||
      composite.getDepth() > composite_constants::MAX_NESTING_DEPTH) {
    throw InvalidClaimValueError(
        "Composite claim nesting depth exceeds maximum");
  }
  if (composite.claims.empty()) {
    throw InvalidClaimValueError("composite claim must not be empty");
  }
  bool any_acceptable = false;
  bool all_acceptable = true;
  bool grants = false;
  for (const auto& cs : composite.claims) {
    const auto v = claimSetEntryAcceptable(cs, ctx, now, depth, inner_negated);
    any_acceptable = any_acceptable || v.acceptable;
    all_acceptable = all_acceptable && v.acceptable;
    grants = grants || (v.acceptable && v.grants_moqt);
    if constexpr (Op == CompositeOperator::AND) {
      if (!v.acceptable) return {false, false};
    }
  }
  if constexpr (Op == CompositeOperator::OR) {
    return {any_acceptable, any_acceptable && grants};
  } else if constexpr (Op == CompositeOperator::AND) {
    return {all_acceptable, all_acceptable && grants};
  } else {
    return {!any_acceptable, false};
  }
}

CatTokenValidator::ClaimSetVerdict CatTokenValidator::compositesAcceptable(
    const CompositeClaims& c, const PolicyContext& ctx, int64_t now,
    bool negated) const {
  ClaimSetVerdict result{true, false};
  auto fold = [&](const ClaimSetVerdict& v) {
    result.acceptable = result.acceptable && v.acceptable;
    result.grants_moqt = result.grants_moqt || v.grants_moqt;
  };
  if (c.orClaim && *c.orClaim)
    fold(compositeAcceptable(**c.orClaim, ctx, now, 1, negated));
  if (!result.acceptable) return {false, false};
  if (c.norClaim && *c.norClaim) {
    fold(compositeAcceptable(**c.norClaim, ctx, now, 1, negated));
  }
  if (!result.acceptable) return {false, false};
  if (c.andClaim && *c.andClaim) {
    fold(compositeAcceptable(**c.andClaim, ctx, now, 1, negated));
  }
  if (!result.acceptable) return {false, false};
  return result;
}

namespace {

// Map a thrown `CatError` (or unknown) to the metric-name for the
// admission-outcome counter. Kept next to the intoValidated wrappers so
// a new reject class shows up in both the exception hierarchy and the
// metric taxonomy in the same diff.
const char* rejectMetricFor(CatErrorCode code) noexcept {
  using namespace ::catapult::metrics::names;
  switch (code) {
    case CatErrorCode::TOKEN_EXPIRED:
      return kAdmissionRejectExpired;
    case CatErrorCode::TOKEN_NOT_YET_VALID:
      return kAdmissionRejectNotYetValid;
    case CatErrorCode::INVALID_ISSUER:
      return kAdmissionRejectIssuer;
    case CatErrorCode::INVALID_AUDIENCE:
      return kAdmissionRejectAudience;
    case CatErrorCode::USAGE_LIMIT_EXCEEDED:
      return kAdmissionRejectUsage;
    case CatErrorCode::REPLAY_ATTACK_DETECTED:
      return kAdmissionRejectReplay;
    default:
      // Everything else — missing/invalid claim, unsupported alg, crypto
      // errors, policy-hook rejection — collapses to `reject.other`.
      // Split further when a specific class earns operator attention.
      return kAdmissionRejectOther;
  }
}

}  // namespace

ValidatedCatToken CatTokenValidator::intoValidated(CatToken token) const {
  return intoValidated(std::move(token), PolicyContext{});
}

ValidatedCatToken CatTokenValidator::intoValidated(
    CatToken token, const PolicyContext& context) const {
  auto t0 = std::chrono::steady_clock::now();
  try {
    validate(token, context);
    auto t1 = std::chrono::steady_clock::now();
    CAT_METRIC_INC(::catapult::metrics::names::kAdmissionAllow);
    CAT_METRIC_OBSERVE_NS(
        ::catapult::metrics::names::kAdmissionLatencyNs,
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    return ValidatedCatToken(std::move(token));
  } catch (const CatError& e) {
    auto t1 = std::chrono::steady_clock::now();
    CAT_METRIC_INC(rejectMetricFor(e.errorCode()));
    CAT_METRIC_OBSERVE_NS(
        ::catapult::metrics::names::kAdmissionLatencyNs,
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    throw;
  } catch (...) {
    auto t1 = std::chrono::steady_clock::now();
    CAT_METRIC_INC(::catapult::metrics::names::kAdmissionRejectOther);
    CAT_METRIC_OBSERVE_NS(
        ::catapult::metrics::names::kAdmissionLatencyNs,
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    throw;
  }
}

CatErrorCode CatTokenValidator::tryValidate(
    const CatToken& token) const noexcept {
  return tryValidate(token, PolicyContext{});
}

CatErrorCode CatTokenValidator::tryValidate(
    const CatToken& token, const PolicyContext& context) const noexcept {
  try {
    validate(token, context);
    return CatErrorCode::SUCCESS;
  } catch (const CatError& e) {
    return e.errorCode();
  } catch (...) {
    // A non-CatError escape from validate() would be a bug: every
    // internal failure mode is expected to map to a CatError subclass.
    // Fall back to a generic "invalid claim" code so the caller still
    // fails closed rather than propagating an unknown exception.
    return CatErrorCode::INVALID_CLAIM_VALUE;
  }
}

Result<ValidatedCatToken, CatErrorCode> CatTokenValidator::tryIntoValidated(
    CatToken token) const noexcept {
  auto code = tryValidate(token);
  if (code != CatErrorCode::SUCCESS) {
    return Result<ValidatedCatToken, CatErrorCode>::error(code);
  }
  return Result<ValidatedCatToken, CatErrorCode>::success(
      ValidatedCatToken(std::move(token)));
}

Result<ValidatedCatToken, CatErrorCode> CatTokenValidator::tryIntoValidated(
    CatToken token, const PolicyContext& context) const noexcept {
  auto code = tryValidate(token, context);
  if (code != CatErrorCode::SUCCESS) {
    return Result<ValidatedCatToken, CatErrorCode>::error(code);
  }
  return Result<ValidatedCatToken, CatErrorCode>::success(
      ValidatedCatToken(std::move(token)));
}

// ---------------------------------------------------------------------------
// Asynchronous admission. `prepareAdmission` is `validate()` minus the
// writes; `commitAdmission` performs the writes in the same order (DPoP
// proof `cti`, then `catreplay`) through completion callbacks.
// ---------------------------------------------------------------------------

namespace {
void recordAdmission(CatErrorCode code,
                     std::chrono::steady_clock::time_point started) {
  CAT_METRIC_INC(code == CatErrorCode::SUCCESS
                     ? ::catapult::metrics::names::kAdmissionAllow
                     : rejectMetricFor(code));
  CAT_METRIC_OBSERVE_NS(::catapult::metrics::names::kAdmissionLatencyNs,
                        std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::steady_clock::now() - started)
                            .count());
  (void)code;
  (void)started;
}

// Wraps a store completion so a store that completes twice, or completes
// and then throws, cannot run the continuation twice.
template <typename R, typename F>
std::function<void(R)> once(F next) {
  auto fired = std::make_shared<std::atomic<bool>>(false);
  return [fired, next = std::move(next)](R r) mutable {
    if (fired->exchange(true, std::memory_order_acq_rel)) return;
    next(r);
  };
}
}  // namespace

CatTokenValidator& CatTokenValidator::withAsyncReplayStore(
    std::shared_ptr<AsyncReplayStore> store) {
  async_replay_ = std::move(store);
  return *this;
}

CatTokenValidator& CatTokenValidator::withAsyncUsageStore(
    std::shared_ptr<AsyncUsageStateHook> store) {
  async_usage_ = std::move(store);
  return *this;
}

PendingAdmission CatTokenValidator::prepareAdmission(
    CatToken token, const PolicyContext& context) const {
  PendingAdmission pending;
  pending.started_ = std::chrono::steady_clock::now();
  try {
    Checked checked = checkAll(token, context, Mode::Admit);
    pending.usage_ = planUsage(token, context, usage_state_ != nullptr);
    pending.dpop_ = std::move(checked.dpop);
    pending.now_ = checked.now;
    pending.token_ = std::move(token);
    pending.armed_ = true;
  } catch (const CatError& e) {
    recordAdmission(e.errorCode(), pending.started_);
    throw;
  } catch (...) {
    CAT_METRIC_INC(::catapult::metrics::names::kAdmissionRejectOther);
    throw;
  }
  return pending;
}

void CatTokenValidator::commitAdmission(PendingAdmission pending,
                                        AdmissionDone done) const {
  // Everything the continuations need is owned here, so the validator may
  // go away while a store round trip is in flight.
  struct State {
    PendingAdmission p;
    AdmissionDone done;
    std::shared_ptr<DpopProofValidator> dpop;
    std::shared_ptr<AsyncReplayStore> replay;
    std::shared_ptr<AsyncUsageStateHook> usage_async;
    std::shared_ptr<UsageStateHook> usage_sync;
    std::atomic<bool> finished{false};
  };
  struct Flow {
    static void finish(const std::shared_ptr<State>& st, CatErrorCode code) {
      if (st->finished.exchange(true, std::memory_order_acq_rel)) return;
      recordAdmission(code, st->p.started_);
      AdmissionDone done = std::move(st->done);
      if (code == CatErrorCode::SUCCESS) {
        done(Result<ValidatedCatToken, CatErrorCode>::success(
            ValidatedCatToken(std::move(st->p.token_))));
      } else {
        done(Result<ValidatedCatToken, CatErrorCode>::error(code));
      }
    }

    static void replay(const std::shared_ptr<State>& st) {
      if (!st->p.dpop_) return usage(st);
      if (!st->replay) {
        const CatErrorCode code =
            dpopCommitCode(st->dpop->commit(*st->p.dpop_, st->p.now_));
        if (code != CatErrorCode::SUCCESS) return finish(st, code);
        return usage(st);
      }
      std::optional<DpopProofValidator::ReplayEntry> entry;
      const DpopError e =
          st->dpop->prepareCommit(*st->p.dpop_, st->p.now_, entry);
      if (e != DpopError::Ok) return finish(st, dpopCommitCode(e));
      if (!entry) return usage(st);
      auto next = once<ReplayAdmitResult>([st](ReplayAdmitResult r) {
        const CatErrorCode code =
            dpopCommitCode(DpopProofValidator::replayOutcome(r));
        if (code != CatErrorCode::SUCCESS) return finish(st, code);
        usage(st);
      });
      try {
        st->replay->admitAsync(entry->key, st->p.now_, entry->retention, next);
      } catch (...) {
        next(ReplayAdmitResult::StoreExhausted);
      }
    }

    static void usage(const std::shared_ptr<State>& st) {
      if (!st->p.usage_) return finish(st, CatErrorCode::SUCCESS);
      const auto& u = *st->p.usage_;
      auto next = once<UsageAdmitResult>(
          [st](UsageAdmitResult r) { finish(st, usageResultCode(r)); });
      const bool connection = u.mode == CatReplayMode::RejectOnReplay;
      try {
        if (st->usage_async) {
          if (connection) {
            st->usage_async->admitConnectionAsync(u.key, u.binding, st->p.now_,
                                                  *u.retain_until, next);
          } else {
            st->usage_async->admitAsync(u.key, u.mode, st->p.now_,
                                        u.retain_until, next);
          }
        } else if (st->usage_sync) {
          next(connection ? st->usage_sync->admitConnection(
                                u.key, u.binding, st->p.now_, *u.retain_until)
                          : st->usage_sync->admit(u.key, u.mode, st->p.now_,
                                                  u.retain_until));
        } else {
          // planUsage() requires a store; reaching here is a bug.
          next(UsageAdmitResult::StoreExhausted);
        }
      } catch (...) {
        next(UsageAdmitResult::StoreExhausted);
      }
    }
  };

  auto st = std::make_shared<State>();
  st->p = std::move(pending);
  st->done = std::move(done);
  st->dpop = dpop_validator_;
  st->replay = async_replay_;
  st->usage_async = async_usage_;
  st->usage_sync = usage_state_;
  if (!st->p.armed_) {
    // Moved-from or never prepared: there is no checked token to admit.
    return Flow::finish(st, CatErrorCode::INVALID_CLAIM_VALUE);
  }
  if (st->p.dpop_ && !st->dpop) {
    // A proof is only verified with a DPoP validator installed.
    return Flow::finish(st, CatErrorCode::INVALID_CLAIM_VALUE);
  }
  Flow::replay(st);
}

void CatTokenValidator::admitAsync(CatToken token, const PolicyContext& context,
                                   AdmissionDone done) const {
  std::optional<PendingAdmission> pending;
  try {
    pending.emplace(prepareAdmission(std::move(token), context));
  } catch (const CatError& e) {
    done(Result<ValidatedCatToken, CatErrorCode>::error(e.errorCode()));
    return;
  } catch (...) {
    done(Result<ValidatedCatToken, CatErrorCode>::error(
        CatErrorCode::INVALID_CLAIM_VALUE));
    return;
  }
  commitAdmission(std::move(*pending), std::move(done));
}

void CatTokenValidator::revalidateAsync(const ValidatedCatToken& token,
                                        const PolicyContext& context,
                                        RevalidationDone done) const {
  std::optional<std::string> key;
  std::chrono::system_clock::time_point now;
  try {
    now = checkAll(token.token(), context, Mode::Revalidate).now;
    key = revocationKey(token.token());
    if (key && !async_usage_ && usage_state_ == nullptr) {
      throw ReplayAttackError();
    }
  } catch (const CatError& e) {
    done(e.errorCode());
    return;
  } catch (...) {
    done(CatErrorCode::INVALID_CLAIM_VALUE);
    return;
  }
  if (!key) {
    done(CatErrorCode::SUCCESS);
    return;
  }
  auto next = once<bool>([done = std::move(done)](bool revoked) {
    done(revoked ? CatErrorCode::REPLAY_ATTACK_DETECTED
                 : CatErrorCode::SUCCESS);
  });
  if (async_usage_) {
    const auto store = async_usage_;
    try {
      store->isRevokedAsync(*key, now, next);
    } catch (...) {
      next(true);
    }
    return;
  }
  bool revoked = true;
  try {
    revoked = usage_state_->isRevoked(*key, now);
  } catch (...) {
  }
  next(revoked);
}

bool CatTokenValidator::validateTypedOrClaim(const OrClaim& orClaim) const {
  const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  return compositeAcceptable(orClaim, PolicyContext{}, now, 1).acceptable;
}

bool CatTokenValidator::validateTypedAndClaim(const AndClaim& andClaim) const {
  const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  return compositeAcceptable(andClaim, PolicyContext{}, now, 1).acceptable;
}

bool CatTokenValidator::validateTypedNorClaim(const NorClaim& norClaim) const {
  const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  return compositeAcceptable(norClaim, PolicyContext{}, now, 1).acceptable;
}

CatToken createMinimalToken(const std::string& issuer,
                            const std::string& audience) {
  CatToken token;
  token.core.iss = issuer;
  token.core.aud = std::vector<std::string>{audience};
  return token;
}

// Explicit template instantiations for composite claims with CatTokenValidator
template bool CompositeClaims::validateAll<CatTokenValidator>(
    const CatTokenValidator& validator) const;
template CompositeVerdict OrClaim::evaluateClaimSet<CatTokenValidator>(
    const ClaimSet& claimSet, const CatTokenValidator& validator) const;
template CompositeVerdict AndClaim::evaluateClaimSet<CatTokenValidator>(
    const ClaimSet& claimSet, const CatTokenValidator& validator) const;
template CompositeVerdict NorClaim::evaluateClaimSet<CatTokenValidator>(
    const ClaimSet& claimSet, const CatTokenValidator& validator) const;

}  // namespace catapult