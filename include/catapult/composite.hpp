/**
 * @file cat_composite.hpp
 * @brief Composite claim definitions and logic for CAT tokens
 */

#pragma once

#include <algorithm>
#include <atomic>
#include <concepts>
#include <limits>
#include <memory>
#include <ranges>
#include <stdexcept>
#include <utility>
#include <vector>

#include "error.hpp"
#include "internal/memory_pool.hpp"

namespace catapult {

// Forward declarations
class CatToken;
class CatTokenValidator;

/**
 * @brief Composite claim logical operators
 */
enum class CompositeOperator : uint8_t {
  OR,   ///< At least one claim set must be acceptable
  NOR,  ///< No claim sets can be acceptable
  AND   ///< All claim sets must be acceptable
};

template <CompositeOperator Op>
constexpr bool is_valid_operator() {
  return Op == CompositeOperator::OR || Op == CompositeOperator::NOR ||
         Op == CompositeOperator::AND;
}

/// Three-valued result of evaluating a composite with a generic validator.
enum class CompositeVerdict : uint8_t { NotAcceptable, Acceptable, Unknown };

// Forward declarations - TypedCompositeClaim templates
template <CompositeOperator Op>
  requires(is_valid_operator<Op>())
class TypedCompositeClaim;
using OrClaim = TypedCompositeClaim<CompositeOperator::OR>;
using AndClaim = TypedCompositeClaim<CompositeOperator::AND>;
using NorClaim = TypedCompositeClaim<CompositeOperator::NOR>;

/**
 * @brief  composite claim token validator
 */
template <typename T>
concept TokenValidator = requires(T validator, const CatToken& token) {
  { validator.validate(token) } -> std::same_as<void>;
};

/*
 * @brief Validator concept for composite claim types
 */
template <typename T>
concept CompositeClaimType = requires(T claim) {
  { T::operation } -> std::convertible_to<CompositeOperator>;
  { claim.getDepth() } -> std::same_as<size_t>;
};

/**
 * @brief Composite claim set representation
 *
 * A claim set can either be a regular CatToken or a nested composite claim.
 * This enables arbitrary nesting depth as required by the specification.
 */
struct ClaimSet {
  std::unique_ptr<CatToken> token;
  std::unique_ptr<OrClaim> orComposite;
  std::unique_ptr<AndClaim> andComposite;
  std::unique_ptr<NorClaim> norComposite;

  ClaimSet() = default;
  ClaimSet(const CatToken& t);
  ClaimSet(std::unique_ptr<CatToken> t) : token(std::move(t)) {}
  ClaimSet(std::unique_ptr<OrClaim> c) : orComposite(std::move(c)) {}
  ClaimSet(std::unique_ptr<AndClaim> c) : andComposite(std::move(c)) {}
  ClaimSet(std::unique_ptr<NorClaim> c) : norComposite(std::move(c)) {}

  ClaimSet(const ClaimSet& other);
  ClaimSet(ClaimSet&& other) noexcept = default;
  ClaimSet& operator=(ClaimSet other) noexcept;

  // Explicit destructor to control destruction order
  ~ClaimSet() {
    // Reset in specific order to avoid circular destruction issues
    orComposite.reset();
    andComposite.reset();
    norComposite.reset();
    token.reset();
  }

  void swap(ClaimSet& other) noexcept;

  bool hasToken() const { return token != nullptr; }
  bool hasComposite() const {
    return orComposite || andComposite || norComposite;
  }
};

/**
 * @brief Compile-time constants for composite claim validation
 */
namespace composite_constants {
constexpr size_t MAX_NESTING_DEPTH = 10;
constexpr size_t MIN_REQUIRED_DEPTH_SUPPORT = 4;
constexpr bool ENABLE_DEPTH_VALIDATION = true;
constexpr size_t MAX_CLAIM_SETS_PER_COMPOSITE = 100;

/**
 * @brief Compile-time validation of claim identifier
 */
// RFC 8392 §9.1: registered labels are 1..65535; labels below -65536 are
// Private Use (used by draft-ietf-moq-c4m for its unassigned claims).
consteval bool is_valid_claim_id(int64_t claim_id) noexcept {
  return (claim_id >= 1 && claim_id <= 65535) || claim_id < -65536;
}

/**
 * @brief Validation of COSE algorithm
 */
consteval bool is_valid_cose_algorithm(int64_t alg_id) noexcept {
  return alg_id == -4 || alg_id == -7;  // HMAC256, ES256
}

/**
 * @brief Enhanced validation of geographic coordinates
 */
consteval bool is_valid_latitude(double lat) noexcept {
  return lat >= -90.0 && lat <= 90.0;
}

consteval bool is_valid_longitude(double lon) noexcept {
  return lon >= -180.0 && lon <= 180.0;
}

consteval bool is_valid_coordinate_pair(double lat, double lon) noexcept {
  return is_valid_latitude(lat) && is_valid_longitude(lon);
}

consteval bool is_valid_usage_limit(uint32_t limit) noexcept {
  return limit > 0 && limit <= UINT32_MAX;
}

template <size_t N>
consteval bool is_valid_string_length(const char (&)[N]) noexcept {
  return N > 1 && N <= 1024;  // Reasonable bounds
}

consteval bool is_valid_string_length(size_t len) noexcept {
  return len > 0 && len <= 1024;
}

consteval bool is_valid_composite_size(size_t size) noexcept {
  return size > 0 && size <= MAX_CLAIM_SETS_PER_COMPOSITE;
}
}  // namespace composite_constants

/**
 * @brief Compile-time composite claim creation with optional memory pool
 * optimization
 *
 * Composite claim that provides compile-time type safety and
 * operator validation. Supports optional memory pool allocation for improved
 * performance in high-frequency scenarios.
 *
 * @tparam Op The composite operator (OR, AND, NOR)
 */
template <CompositeOperator Op>
  requires(is_valid_operator<Op>())
class TypedCompositeClaim {
 public:
  static constexpr CompositeOperator operation = Op;
  std::vector<ClaimSet> claims;

  /**
   * @brief Default constructor
   */
  constexpr TypedCompositeClaim() = default;

  /**
   * @brief Copy constructor (atomic cache is not copied, will be recalculated)
   */
  TypedCompositeClaim(const TypedCompositeClaim& other)
      : claims(other.claims), cached_depth_(0) {}

  /**
   * @brief Move constructor
   */
  TypedCompositeClaim(TypedCompositeClaim&& other) noexcept
      : claims(std::move(other.claims)),
        cached_depth_(other.cached_depth_.load(std::memory_order_relaxed)) {}

  /**
   * @brief Copy assignment
   */
  TypedCompositeClaim& operator=(const TypedCompositeClaim& other) {
    if (this != &other) {
      claims = other.claims;
      cached_depth_.store(0, std::memory_order_relaxed);
    }
    return *this;
  }

  /**
   * @brief Move assignment
   */
  TypedCompositeClaim& operator=(TypedCompositeClaim&& other) noexcept {
    if (this != &other) {
      claims = std::move(other.claims);
      cached_depth_.store(other.cached_depth_.load(std::memory_order_relaxed),
                          std::memory_order_relaxed);
    }
    return *this;
  }

  /**
   * @brief Constructor with designated initializers
   * @param init_claims Initial list of claim sets
   */
  constexpr TypedCompositeClaim(std::initializer_list<ClaimSet> init_claims)
      : claims(init_claims) {}

  /**
   * @brief Evaluate with a generic `TokenValidator`.
   *
   * A generic validator only reports "valid" or "threw", and a throw can
   * mean "not acceptable" or "could not be evaluated". The result is
   * therefore three-valued (Kleene logic): a throw is `Unknown`, and only
   * `Acceptable` counts as true. Under `nor` an unknown claim set can never
   * make the composite pass. `CatTokenValidator` uses its own
   * context-aware evaluator instead of this one.
   */
  template <TokenValidator Validator>
  bool evaluate(const Validator& validator) const {
    return evaluateVerdict(validator) == CompositeVerdict::Acceptable;
  }

  template <TokenValidator Validator>
  CompositeVerdict evaluateVerdict(const Validator& validator) const {
    bool unknown = false;
    if constexpr (Op == CompositeOperator::AND) {
      for (const auto& cs : claims) {
        const auto v = evaluateClaimSet(cs, validator);
        if (v == CompositeVerdict::NotAcceptable) {
          return CompositeVerdict::NotAcceptable;
        }
        unknown |= v == CompositeVerdict::Unknown;
      }
      return unknown ? CompositeVerdict::Unknown : CompositeVerdict::Acceptable;
    } else {
      CompositeVerdict any = CompositeVerdict::NotAcceptable;
      for (const auto& cs : claims) {
        const auto v = evaluateClaimSet(cs, validator);
        if (v == CompositeVerdict::Acceptable) {
          any = CompositeVerdict::Acceptable;
          break;
        }
        unknown |= v == CompositeVerdict::Unknown;
      }
      if (any != CompositeVerdict::Acceptable && unknown) {
        any = CompositeVerdict::Unknown;
      }
      if constexpr (Op == CompositeOperator::OR) {
        return any;
      } else {
        return any == CompositeVerdict::Unknown ? CompositeVerdict::Unknown
               : any == CompositeVerdict::Acceptable
                   ? CompositeVerdict::NotAcceptable
                   : CompositeVerdict::Acceptable;
      }
    }
  }

  /**
   * @brief Optimized depth calculation with memoization (thread-safe)
   */
  size_t getDepth() const noexcept {
    size_t depth = cached_depth_.load(std::memory_order_relaxed);
    if (depth == 0) {
      depth = calculateDepthRecursive();
      cached_depth_.store(depth, std::memory_order_relaxed);
    }
    return depth;
  }

  /**
   * @brief Invalidate depth cache when structure changes
   */
  void invalidateDepthCache() noexcept {
    cached_depth_.store(0, std::memory_order_relaxed);
  }

 private:
  mutable std::atomic<size_t> cached_depth_{0};  ///< Cached depth value

  size_t calculateDepthRecursive() const noexcept {
    size_t maxDepth = 1;
    for (const auto& claimSet : claims) {
      if (claimSet.hasComposite()) {
        size_t childDepth = 0;
        if (claimSet.orComposite) {
          childDepth = claimSet.orComposite->getDepth();
        } else if (claimSet.andComposite) {
          childDepth = claimSet.andComposite->getDepth();
        } else if (claimSet.norComposite) {
          childDepth = claimSet.norComposite->getDepth();
        }
        // Cap child depth to prevent overflow from circular references
        if (childDepth > composite_constants::MAX_NESTING_DEPTH) {
          childDepth = composite_constants::MAX_NESTING_DEPTH;
        }
        maxDepth = std::max(maxDepth, childDepth + 1);
      }
    }
    return maxDepth;
  }

 public:
  /**
   * @brief Compile-time depth validation
   */
  constexpr bool isDepthValid() const noexcept {
    if constexpr (composite_constants::ENABLE_DEPTH_VALIDATION) {
      return getDepth() <= composite_constants::MAX_NESTING_DEPTH;
    } else {
      return true;
    }
  }

  /**
   * @brief Add a claim set to this composite claim
   * @param claimSet The claim set to add
   *
   * Pool optimization is applied to the composite claim allocation itself,
   * not to individual ClaimSet objects which are stored directly in the vector.
   */
  void addClaimSet(const ClaimSet& claimSet) {
    if (claims.size() >= composite_constants::MAX_CLAIM_SETS_PER_COMPOSITE) {
      throw InvalidClaimValueError("Too many claim sets in composite");
    }
    claims.push_back(claimSet);
    invalidateDepthCache();
  }

  /**
   * @brief Add a token as a claim set
   * @param token The token to wrap in a ClaimSet and add
   *
   * Pool optimization is applied to the composite claim allocation itself,
   * not to individual ClaimSet objects which are stored directly in the vector.
   */
  void addToken(const CatToken& token) {
    if (claims.size() >= composite_constants::MAX_CLAIM_SETS_PER_COMPOSITE) {
      throw InvalidClaimValueError("Too many claim sets in composite");
    }
    claims.emplace_back(token);
    invalidateDepthCache();
  }

 private:
  template <typename Validator>
  CompositeVerdict evaluateClaimSet(const ClaimSet& claimSet,
                                    const Validator& validator) const;
};

/**
 * @brief Composite claims container structure using TypedCompositeClaim
 */
struct CompositeClaims {
  std::optional<std::unique_ptr<OrClaim>> orClaim;    ///< OR composite claim
  std::optional<std::unique_ptr<NorClaim>> norClaim;  ///< NOR composite claim
  std::optional<std::unique_ptr<AndClaim>> andClaim;  ///< AND composite claim

  CompositeClaims() = default;

  // Copy and move constructors for proper unique_ptr handling
  CompositeClaims(const CompositeClaims& other);
  CompositeClaims(CompositeClaims&& other) noexcept = default;
  CompositeClaims& operator=(const CompositeClaims& other);
  CompositeClaims& operator=(CompositeClaims&& other) noexcept = default;

  /**
   * @brief Check if any composite claims are present
   * @return true if at least one composite claim is set
   */
  bool hasComposites() const;

  /**
   * @brief Validate all composite claims
   * @param validator The validator context to use
   * @return true if all composite claims are satisfied
   */
  template <TokenValidator Validator>
  bool validateAll(const Validator& validator) const;
};

/**
 * @brief Compile-time utility functions for creating composite claims
 */
namespace composite_utils {

/**
 * @brief Create a typed composite claim
 */
template <CompositeOperator Op, typename... ClaimSets>
  requires(is_valid_operator<Op>()) &&
          (std::constructible_from<ClaimSet, ClaimSets> && ...)
constexpr auto createTypedComposite(ClaimSets&&... claimSets) {
  return TypedCompositeClaim<Op>{std::forward<ClaimSets>(claimSets)...};
}

/**
 * @brief Compile-time OR composite creation
 */
template <typename... ClaimSets>
constexpr auto createOrCompositeTyped(ClaimSets&&... claimSets) {
  return createTypedComposite<CompositeOperator::OR>(
      std::forward<ClaimSets>(claimSets)...);
}

/**
 * @brief Compile-time AND composite creation
 */
template <typename... ClaimSets>
constexpr auto createAndCompositeTyped(ClaimSets&&... claimSets) {
  return createTypedComposite<CompositeOperator::AND>(
      std::forward<ClaimSets>(claimSets)...);
}

/**
 * @brief Compile-time NOR composite creation
 */
template <typename... ClaimSets>
constexpr auto createNorCompositeTyped(ClaimSets&&... claimSets) {
  return createTypedComposite<CompositeOperator::NOR>(
      std::forward<ClaimSets>(claimSets)...);
}

/**
 * @brief Constexpr validation of composite depth
 */
template <CompositeClaimType T>
constexpr bool validateDepth(const T& claim) noexcept {
  return claim.getDepth() <= composite_constants::MAX_NESTING_DEPTH &&
         claim.getDepth() >= 1;
}

/**
 * @brief Runtime utility functions using TypedCompositeClaim.
 *
 * These factories create typed composite claims from collections of claim
 * sets or tokens.
 */

[[nodiscard]] std::unique_ptr<OrClaim> createOrComposite(
    const std::vector<ClaimSet>& claimSets);

[[nodiscard]] std::unique_ptr<NorClaim> createNorComposite(
    const std::vector<ClaimSet>& claimSets);

[[nodiscard]] std::unique_ptr<AndClaim> createAndComposite(
    const std::vector<ClaimSet>& claimSets);

[[nodiscard]] std::unique_ptr<OrClaim> createOrFromTokens(
    const std::vector<CatToken>& tokens);

[[nodiscard]] std::unique_ptr<NorClaim> createNorFromTokens(
    const std::vector<CatToken>& tokens);

[[nodiscard]] std::unique_ptr<AndClaim> createAndFromTokens(
    const std::vector<CatToken>& tokens);

/**
 * @brief Constexpr composite claim factory with enhanced type safety
 */
template <CompositeOperator Op>
  requires(is_valid_operator<Op>())
struct CompositeFactory {
  template <std::ranges::range R>
    requires std::convertible_to<std::ranges::range_value_t<R>, ClaimSet>
  static constexpr auto create(R&& claimSets) {
    TypedCompositeClaim<Op> composite;

    std::ranges::for_each(claimSets, [&composite](auto&& claimSet) {
      composite.addClaimSet(std::forward<decltype(claimSet)>(claimSet));
    });

    // Compile-time depth validation
    static_assert(composite.isDepthValid(),
                  "Composite claim exceeds maximum nesting depth");

    return composite;
  }

  template <typename... ClaimSets>
    requires(std::convertible_to<ClaimSets, ClaimSet> && ...)
  static constexpr auto create(ClaimSets&&... claimSets) {
    auto composite =
        TypedCompositeClaim<Op>{std::forward<ClaimSets>(claimSets)...};

    // Compile-time validation
    static_assert(sizeof...(claimSets) > 0,
                  "Composite claim must contain at least one claim set");
    static_assert(sizeof...(claimSets) <= 100,
                  "Too many claim sets in composite");

    return composite;
  }
};

/**
 * @brief Type aliases for factories with compile-time validation
 */
using OrFactory = CompositeFactory<CompositeOperator::OR>;
using AndFactory = CompositeFactory<CompositeOperator::AND>;
using NorFactory = CompositeFactory<CompositeOperator::NOR>;

/**
 * @brief Compile-time helper for creating validated composites
 */
template <CompositeOperator Op, typename... ClaimSets>
constexpr auto make_validated_composite(ClaimSets&&... claimSets)
  requires(is_valid_operator<Op>() &&
           (std::convertible_to<ClaimSets, ClaimSet> && ...))
{
  return CompositeFactory<Op>::create(std::forward<ClaimSets>(claimSets)...);
}

}  // namespace composite_utils

}  // namespace catapult