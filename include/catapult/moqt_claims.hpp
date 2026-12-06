/**
 * @file moqt_claims.hpp
 * @brief CAT-4-MOQT `moqt` / `moqt-reval` claims (draft-ietf-moq-c4m, v1).
 *
 * Wire form (draft §"moqt claim"):
 *
 *     moqt-value       = { 0 => [ + moqt-scope ], * int => any }
 *     moqt-scope       = [ moqt-actions, ? [ + moqt-ns-match ],
 *                          ? moqt-track-match ]
 *     moqt-ns-match    = bin-match / nil       ; nil only as the last element
 *     moqt-track-match = bin-match
 *     bin-match        = bstr / [ 1 (prefix) / 2 (suffix), bstr ]
 *
 * Matching is bytewise against the fields of the MOQT Full Track Name. The
 * i-th namespace match applies to the i-th Track Namespace field; a list
 * ending in nil pins the namespace length, otherwise longer namespaces whose
 * leading fields match are included. A scope of length 1 places no namespace
 * or track restriction; length 2 places no track restriction.
 *
 * A map key other than 0 makes the containing claim set "not acceptable"
 * (fail closed). At top level the token is rejected during decode; inside a
 * composite claim the claim set evaluates as not acceptable.
 */

#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <concepts>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "error.hpp"

namespace catapult {

/**
 * @brief MOQT claim labels.
 *
 * The draft leaves these as TBD_MOQT / TBD_MOQT_REVAL pending IANA. Its test
 * vectors use the RFC 8392 Private Use keys -65537 and -65538; we use the
 * same values so tokens interoperate with other draft implementations.
 * Swap both together once IANA assigns permanent labels.
 */
constexpr int64_t CLAIM_MOQT = -65537;        ///< `moqt` scope claim
constexpr int64_t CLAIM_MOQT_REVAL = -65538;  ///< `moqt-reval` claim

/// Map key inside the `moqt` claim value that holds the scope list.
constexpr uint64_t MOQT_SCOPES_KEY = 0;

/// Byte view of one MOQT field (namespace element or track name).
using MoqtBytes = std::span<const uint8_t>;
/// View of a Track Namespace: an ordered list of fields.
using MoqtNamespace = std::span<const MoqtBytes>;

[[nodiscard]] inline MoqtBytes moqtBytes(std::string_view s) noexcept {
  return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

/**
 * @brief MOQT action codes (draft §"moqt claim", action table).
 */
namespace moqt_actions {
constexpr int SETUP = 1;
constexpr int PUBLISH_NAMESPACE = 2;
constexpr int SUBSCRIBE_NAMESPACE = 3;
constexpr int SUBSCRIBE = 4;
constexpr int REQUEST_UPDATE = 5;
constexpr int PUBLISH = 6;
constexpr int FETCH = 7;
constexpr int TRACK_STATUS = 8;
constexpr int SUBSCRIBE_TRACKS = 9;

constexpr int MIN_ACTION = SETUP;
constexpr int MAX_ACTION = SUBSCRIBE_TRACKS;

constexpr bool is_valid_action(int action) noexcept {
  return action >= MIN_ACTION && action <= MAX_ACTION;
}

/// Which parts of the Full Track Name an action addresses.
enum class Target : uint8_t {
  Session,    ///< SETUP: no namespace or track
  Namespace,  ///< namespace-scoped actions: no track
  Track,      ///< track-scoped actions: namespace and track
};

constexpr Target target_of(int action) noexcept {
  switch (action) {
    case SETUP:
      return Target::Session;
    case PUBLISH_NAMESPACE:
    case SUBSCRIBE_NAMESPACE:
    case SUBSCRIBE_TRACKS:
      return Target::Namespace;
    default:
      return Target::Track;
  }
}

/// Target of a concrete request. REQUEST_UPDATE modifies an earlier request
/// and addresses whatever that request addressed: the relay passes the
/// original namespace, and the original track only if there was one.
constexpr Target target_of(int action, bool has_track) noexcept {
  if (action == REQUEST_UPDATE && !has_track) return Target::Namespace;
  return target_of(action);
}

constexpr std::string_view action_name(int action) noexcept {
  switch (action) {
    case SETUP:
      return "SETUP";
    case PUBLISH_NAMESPACE:
      return "PUBLISH_NAMESPACE";
    case SUBSCRIBE_NAMESPACE:
      return "SUBSCRIBE_NAMESPACE";
    case SUBSCRIBE:
      return "SUBSCRIBE";
    case REQUEST_UPDATE:
      return "REQUEST_UPDATE";
    case PUBLISH:
      return "PUBLISH";
    case FETCH:
      return "FETCH";
    case TRACK_STATUS:
      return "TRACK_STATUS";
    case SUBSCRIBE_TRACKS:
      return "SUBSCRIBE_TRACKS";
    default:
      return "UNKNOWN";
  }
}
}  // namespace moqt_actions

template <typename T>
concept MoqtActionType = std::integral<T>;

/**
 * @brief Owning Track Namespace with a stable `MoqtNamespace` view.
 *
 * Convenience for callers that hold fields as strings; relays that already
 * have contiguous field buffers can build a `MoqtNamespace` span directly.
 */
class MoqtTrackNamespace {
 public:
  MoqtTrackNamespace() = default;
  MoqtTrackNamespace(std::initializer_list<std::string_view> fields) {
    for (auto f : fields) fields_.emplace_back(f.begin(), f.end());
    rebuild();
  }
  explicit MoqtTrackNamespace(std::vector<std::vector<uint8_t>> fields)
      : fields_(std::move(fields)) {
    rebuild();
  }
  MoqtTrackNamespace(const MoqtTrackNamespace& o) : fields_(o.fields_) {
    rebuild();
  }
  MoqtTrackNamespace(MoqtTrackNamespace&& o) noexcept
      : fields_(std::move(o.fields_)), views_(std::move(o.views_)) {}
  MoqtTrackNamespace& operator=(MoqtTrackNamespace o) noexcept {
    fields_.swap(o.fields_);
    views_.swap(o.views_);
    return *this;
  }

  /// The view refers into this object, so it is only available on lvalues:
  /// `MoqtTrackNamespace{...}.view()` would dangle and does not compile.
  [[nodiscard]] MoqtNamespace view() const& noexcept { return views_; }
  MoqtNamespace view() const&& = delete;
  [[nodiscard]] const std::vector<std::vector<uint8_t>>& fields()
      const noexcept {
    return fields_;
  }

 private:
  void rebuild() {
    views_.clear();
    views_.reserve(fields_.size());
    for (const auto& f : fields_) views_.emplace_back(f.data(), f.size());
  }
  std::vector<std::vector<uint8_t>> fields_;
  std::vector<MoqtBytes> views_;
};

/// `bin-match` type. EXACT is the bare-bytestring wire form.
enum class BinaryMatchType : uint8_t {
  EXACT = 0,
  PREFIX = 1,
  SUFFIX = 2,
};

namespace internal {
struct TokenRecycler;  // reuses claim buffers between decodes (cwt.cpp)
}  // namespace internal

/**
 * @brief One `bin-match`: exact, prefix or suffix over raw bytes.
 */
class MoqtBinaryMatch {
 public:
  static MoqtBinaryMatch exact(MoqtBytes b) {
    return {BinaryMatchType::EXACT, b};
  }
  static MoqtBinaryMatch exact(std::string_view s) {
    return exact(moqtBytes(s));
  }
  static MoqtBinaryMatch prefix(MoqtBytes b) {
    return {BinaryMatchType::PREFIX, b};
  }
  static MoqtBinaryMatch prefix(std::string_view s) {
    return prefix(moqtBytes(s));
  }
  static MoqtBinaryMatch suffix(MoqtBytes b) {
    return {BinaryMatchType::SUFFIX, b};
  }
  static MoqtBinaryMatch suffix(std::string_view s) {
    return suffix(moqtBytes(s));
  }

  [[nodiscard]] bool matches(MoqtBytes data) const noexcept {
    switch (type_) {
      case BinaryMatchType::EXACT:
        return std::ranges::equal(pattern_, data);
      case BinaryMatchType::PREFIX:
        return data.size() >= pattern_.size() &&
               std::ranges::equal(pattern_, data.first(pattern_.size()));
      case BinaryMatchType::SUFFIX:
        return data.size() >= pattern_.size() &&
               std::ranges::equal(pattern_, data.last(pattern_.size()));
    }
    return false;
  }
  [[nodiscard]] bool matches(std::string_view s) const noexcept {
    return matches(moqtBytes(s));
  }

  [[nodiscard]] BinaryMatchType type() const noexcept { return type_; }
  [[nodiscard]] const std::vector<uint8_t>& pattern() const noexcept {
    return pattern_;
  }

  friend bool operator==(const MoqtBinaryMatch&,
                         const MoqtBinaryMatch&) = default;

 private:
  friend struct internal::TokenRecycler;
  MoqtBinaryMatch(BinaryMatchType t, MoqtBytes b)
      : type_(t), pattern_(b.begin(), b.end()) {}
  /// Takes `storage` for the pattern, reusing its capacity.
  MoqtBinaryMatch(BinaryMatchType t, MoqtBytes b, std::vector<uint8_t> storage)
      : type_(t), pattern_(std::move(storage)) {
    pattern_.assign(b.begin(), b.end());
  }
  BinaryMatchType type_;
  std::vector<uint8_t> pattern_;
};

/**
 * @brief Namespace match list: per-field matches plus an optional nil
 *        terminator that pins the namespace length.
 */
class MoqtNamespaceMatch {
 public:
  /// `fields` must be non-empty unless `exact_length` is set (which encodes
  /// as `[nil]` and matches only the empty namespace).
  MoqtNamespaceMatch(std::vector<MoqtBinaryMatch> fields, bool exact_length)
      : fields_(std::move(fields)), exact_length_(exact_length) {
    if (fields_.empty() && !exact_length_) {
      throw InvalidClaimValueError(
          "moqt namespace match list must not be empty");
    }
  }

  /// Exact namespace of the given fields, with the length pinned.
  static MoqtNamespaceMatch exactly(
      std::initializer_list<std::string_view> fields) {
    std::vector<MoqtBinaryMatch> m;
    for (auto f : fields) m.push_back(MoqtBinaryMatch::exact(f));
    return {std::move(m), true};
  }
  /// Namespaces starting with the given exact fields (any length).
  static MoqtNamespaceMatch startingWith(
      std::initializer_list<std::string_view> fields) {
    std::vector<MoqtBinaryMatch> m;
    for (auto f : fields) m.push_back(MoqtBinaryMatch::exact(f));
    return {std::move(m), false};
  }

  [[nodiscard]] bool matches(MoqtNamespace ns) const noexcept {
    if (ns.size() < fields_.size()) return false;
    if (exact_length_ && ns.size() != fields_.size()) return false;
    for (size_t i = 0; i < fields_.size(); ++i) {
      if (!fields_[i].matches(ns[i])) return false;
    }
    return true;
  }

  [[nodiscard]] const std::vector<MoqtBinaryMatch>& fields() const noexcept {
    return fields_;
  }
  [[nodiscard]] bool exactLength() const noexcept { return exact_length_; }

  friend bool operator==(const MoqtNamespaceMatch&,
                         const MoqtNamespaceMatch&) = default;

 private:
  friend struct internal::TokenRecycler;
  std::vector<MoqtBinaryMatch> fields_;
  bool exact_length_;
};

/**
 * @brief One scope entry: actions plus optional namespace / track matches.
 *
 * Action codes the library does not know are retained for round-trip but
 * never authorize anything.
 */
class MoqtScope {
 public:
  MoqtScope(std::vector<uint64_t> actions,
            std::optional<MoqtNamespaceMatch> ns = std::nullopt,
            std::optional<MoqtBinaryMatch> track = std::nullopt)
      : actions_(std::move(actions)),
        namespace_(std::move(ns)),
        track_(std::move(track)) {
    if (actions_.empty()) {
      throw InvalidClaimValueError("moqt scope must list at least one action");
    }
    if (track_ && !namespace_) {
      throw InvalidClaimValueError(
          "moqt scope with a track match requires a namespace match");
    }
    for (uint64_t a : actions_) {
      if (a <= static_cast<uint64_t>(moqt_actions::MAX_ACTION)) {
        action_mask_ |= (1u << a);
      }
    }
  }

  template <std::ranges::range R>
    requires std::integral<std::ranges::range_value_t<R>>
  static MoqtScope create(const R& actions,
                          std::optional<MoqtNamespaceMatch> ns = std::nullopt,
                          std::optional<MoqtBinaryMatch> track = std::nullopt) {
    std::vector<uint64_t> a;
    for (auto v : actions) {
      if (v < 0) throw InvalidClaimValueError("moqt action must be >= 0");
      a.push_back(static_cast<uint64_t>(v));
    }
    return MoqtScope(std::move(a), std::move(ns), std::move(track));
  }

  [[nodiscard]] bool allowsAction(int action) const noexcept {
    return moqt_actions::is_valid_action(action) &&
           (action_mask_ & (1u << action)) != 0;
  }

  /**
   * @brief Does this scope authorize the request?
   *
   * Only the dimensions an action addresses are evaluated: SETUP checks the
   * action only; namespace-scoped actions check the namespace; track-scoped
   * actions check both. A dimension the action addresses but the caller did
   * not supply fails closed.
   *
   * Namespace-scoped actions reach every track in the namespace, and
   * SUBSCRIBE_NAMESPACE / SUBSCRIBE_TRACKS name a namespace *prefix* that
   * reaches longer namespaces. So by default (`strict_namespace_actions`)
   * a scope that restricts the track name never authorizes a
   * namespace-scoped action, and a scope that pins the namespace length
   * never authorizes a prefix subscription.
   *
   * The draft matches namespace-scoped actions on the namespace only (its
   * `moqt_publisher_exact` vector grants PUBLISH_NAMESPACE under a scope
   * with a track match). Pass `false` for that only if the relay authorizes
   * every track it forwards or accepts as SUBSCRIBE / PUBLISH itself;
   * otherwise a token limited to some tracks receives all of them.
   */
  [[nodiscard]] bool authorizes(
      int action, std::optional<MoqtNamespace> ns,
      std::optional<MoqtBytes> track,
      bool strict_namespace_actions = true) const noexcept {
    if (!allowsAction(action)) return false;
    const auto target = moqt_actions::target_of(action, track.has_value());
    if (target == moqt_actions::Target::Session) return true;
    if (!ns) return false;
    if (namespace_ && !namespace_->matches(*ns)) return false;
    if (target == moqt_actions::Target::Namespace) {
      if (!strict_namespace_actions) return true;
      if (track_) return false;
      const bool prefix_request = action == moqt_actions::SUBSCRIBE_NAMESPACE ||
                                  action == moqt_actions::SUBSCRIBE_TRACKS;
      return !(prefix_request && namespace_ && namespace_->exactLength());
    }
    if (!track) return false;
    return !track_ || track_->matches(*track);
  }

  [[nodiscard]] const std::vector<uint64_t>& actions() const noexcept {
    return actions_;
  }
  [[nodiscard]] const std::optional<MoqtNamespaceMatch>& namespaceMatch()
      const noexcept {
    return namespace_;
  }
  [[nodiscard]] const std::optional<MoqtBinaryMatch>& trackMatch()
      const noexcept {
    return track_;
  }

  friend bool operator==(const MoqtScope& a, const MoqtScope& b) {
    return a.actions_ == b.actions_ && a.namespace_ == b.namespace_ &&
           a.track_ == b.track_;
  }

 private:
  friend struct internal::TokenRecycler;
  std::vector<uint64_t> actions_;
  std::optional<MoqtNamespaceMatch> namespace_;
  std::optional<MoqtBinaryMatch> track_;
  uint32_t action_mask_ = 0;
};

/**
 * @brief Decoded `moqt` claim: an OR over scopes.
 */
class MoqtClaims {
 public:
  MoqtClaims() = default;

  static MoqtClaims create(size_t initial_capacity = 4) {
    MoqtClaims c;
    c.scopes_.reserve(initial_capacity);
    return c;
  }

  void addScope(MoqtScope scope) { scopes_.push_back(std::move(scope)); }

  template <std::ranges::range R>
    requires std::integral<std::ranges::range_value_t<R>>
  void addScope(const R& actions,
                std::optional<MoqtNamespaceMatch> ns = std::nullopt,
                std::optional<MoqtBinaryMatch> track = std::nullopt) {
    scopes_.push_back(
        MoqtScope::create(actions, std::move(ns), std::move(track)));
  }

  /// True when any scope authorizes the request (see
  /// `MoqtScope::authorizes`). A claim marked unrecognized never authorizes.
  [[nodiscard]] bool isAuthorized(
      int action, std::optional<MoqtNamespace> ns,
      std::optional<MoqtBytes> track,
      bool strict_namespace_actions = true) const noexcept {
    if (unrecognized_) return false;
    return std::ranges::any_of(scopes_, [&](const MoqtScope& s) {
      return s.authorizes(action, ns, track, strict_namespace_actions);
    });
  }

  [[nodiscard]] const std::vector<MoqtScope>& getScopes() const noexcept {
    return scopes_;
  }
  [[nodiscard]] size_t getScopeCount() const noexcept { return scopes_.size(); }
  [[nodiscard]] bool empty() const noexcept { return scopes_.empty(); }
  void clear() noexcept { scopes_.clear(); }

  /**
   * @brief Marks a claim whose map carried keys this implementation does not
   *        understand (draft §"Extensibility"). Set only by the decoder for
   *        claim sets nested in a composite claim; such a claim set is not
   *        acceptable.
   */
  void markUnrecognized() noexcept { unrecognized_ = true; }
  [[nodiscard]] bool isUnrecognized() const noexcept { return unrecognized_; }

  friend bool operator==(const MoqtClaims& a, const MoqtClaims& b) {
    return a.scopes_ == b.scopes_ && a.unrecognized_ == b.unrecognized_;
  }

 private:
  friend struct internal::TokenRecycler;
  std::vector<MoqtScope> scopes_;
  bool unrecognized_ = false;
};

/**
 * @brief Compile-time action set for role helpers.
 */
template <int... Actions>
class CompileTimeActionSet {
  static constexpr std::array<int, sizeof...(Actions)> actions_{Actions...};
  static_assert((moqt_actions::is_valid_action(Actions) && ...),
                "All actions must be valid MOQT actions");

 public:
  [[nodiscard]] static constexpr bool contains(int action) noexcept {
    return ((action == Actions) || ...);
  }
  static constexpr size_t size() noexcept { return sizeof...(Actions); }
  [[nodiscard]] static constexpr std::span<const int> get_actions() noexcept {
    return {actions_.data(), actions_.size()};
  }
};

namespace role_actions {
inline constexpr CompileTimeActionSet<moqt_actions::PUBLISH,
                                      moqt_actions::PUBLISH_NAMESPACE>
    publisher{};
inline constexpr CompileTimeActionSet<moqt_actions::SUBSCRIBE,
                                      moqt_actions::FETCH>
    subscriber{};
inline constexpr CompileTimeActionSet<
    moqt_actions::SUBSCRIBE, moqt_actions::FETCH,
    moqt_actions::SUBSCRIBE_NAMESPACE, moqt_actions::TRACK_STATUS>
    read_only{};
inline constexpr CompileTimeActionSet<
    moqt_actions::SETUP, moqt_actions::PUBLISH_NAMESPACE,
    moqt_actions::SUBSCRIBE_NAMESPACE, moqt_actions::SUBSCRIBE,
    moqt_actions::REQUEST_UPDATE, moqt_actions::PUBLISH, moqt_actions::FETCH,
    moqt_actions::TRACK_STATUS, moqt_actions::SUBSCRIBE_TRACKS>
    full_access{};
}  // namespace role_actions

/**
 * @brief MOQT claims attached to a CAT token.
 */
struct ExtendedCatClaims {
  std::optional<MoqtClaims> moqt;  ///< `moqt` claim

  /**
   * @brief `moqt-reval` revalidation interval.
   *
   * The wire value is a CBOR number of seconds (int or float); it is stored
   * rounded *down* to milliseconds; non-zero values below 1 ms are rejected.
   * Zero means "MUST NOT be revalidated" (same as absent).
   */
  std::optional<std::chrono::milliseconds> moqt_reval;

  void setMoqtClaims(MoqtClaims claims) { moqt = std::move(claims); }
  [[nodiscard]] const MoqtClaims* getMoqtClaimsReadOnly() const noexcept {
    return moqt ? &*moqt : nullptr;
  }
  [[nodiscard]] MoqtClaims& getMoqtClaims() {
    if (!moqt) moqt.emplace();
    return *moqt;
  }
  [[nodiscard]] bool hasMoqtClaims() const noexcept { return moqt.has_value(); }

  /// Effective revalidation interval: nullopt when absent or zero.
  [[nodiscard]] std::optional<std::chrono::milliseconds> revalidationInterval()
      const noexcept {
    if (!moqt_reval || moqt_reval->count() == 0) return std::nullopt;
    return moqt_reval;
  }
};

}  // namespace catapult
