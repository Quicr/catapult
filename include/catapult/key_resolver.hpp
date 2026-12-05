/**
 * @file key_resolver.hpp
 * @brief Pluggable verification-key lookup for CWT / DPoP validation.
 *
 * `CwtVerifier` routes each token to a key through a `KeyResolver`,
 * because catapult itself does not know which key material to trust — that
 * decision belongs to the deployment (a relay may resolve keys from a
 * hosted JWKS URL, a signed feed, a local file, or a preprovisioned map).
 *
 * `KeyResolver` is the seam. Given the routing metadata in a COSE protected
 * header (`kid`, `alg`), the resolver returns the verifier that catapult
 * should use, or throws to reject the token outright. The library ships
 * `StaticKeyResolver` as an in-tree default suitable for tests, examples,
 * and deployments where the key set is fixed at process start.
 *
 * ## Contract
 *
 * `resolve()` MUST be safe to call concurrently — a relay may validate
 * many tokens in parallel and each will call in.
 *
 * `resolve()` MUST return the same verifier for the same `(kid, alg)` pair
 * for the lifetime of a validated token: catapult calls it exactly once
 * per validation, but a resolver that rotates keys mid-request without
 * external coordination can produce inconsistent verification outcomes
 * against composite claims.
 *
 * On unknown `kid`, on unknown `alg`, or when the presented `alg` does not
 * match the algorithm bound to the resolved key, resolvers MUST throw
 * (typically `MissingKeyError` or `CryptoError`). Returning nullptr or a
 * mismatched algorithm is a fail-open bug.
 *
 * ## Fail-open vs fail-closed
 *
 * Every default implementation in this file fails closed: unknown kid,
 * empty resolver, or algorithm mismatch all throw. Deployments that need
 * a "trust anything with a kid" resolver must write their own — the
 * library will not ship a default that opens that hole.
 */

#pragma once

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "error.hpp"

namespace catapult {

class CryptographicAlgorithm;

/**
 * @brief Thrown when a KeyResolver cannot map (kid, alg) to a verifier.
 *
 * Distinct from generic CryptoError so relays can surface a specific
 * error code for "we don't recognize this signing key" separately from
 * "signature verification failed against a key we do recognize".
 */
class MissingKeyError : public CatError {
 public:
  explicit MissingKeyError(std::string_view details)
      : CatError(CatErrorCode::CRYPTO_OPERATION_FAILED,
                 std::string("Verification key not resolvable: ") +
                     std::string(details)) {}
};

/**
 * @brief Abstract verification-key lookup hook.
 *
 * Given the `kid` and `alg` extracted from a COSE protected header, return
 * the `CryptographicAlgorithm` catapult should use to verify the token.
 *
 * The returned reference must remain valid until the current validation
 * call returns; a resolver that owns its algorithms internally satisfies
 * this trivially. Resolvers that hand out algorithms owned elsewhere are
 * responsible for ensuring lifetime.
 */
class KeyResolver {
 public:
  virtual ~KeyResolver() = default;

  /**
   * @brief Resolve a verifier for the given routing metadata.
   *
   * @param kid Key ID from the COSE protected header (label 4). May be
   *   empty when the token omits `kid`; resolvers that require a kid MUST
   *   throw MissingKeyError in that case rather than silently picking
   *   a default.
   * @param alg COSE algorithm identifier from the protected header
   *   (label 1). Used both to route the lookup and to reject a token that
   *   presents an algorithm the resolved key was not issued for.
   * @return Reference to a CryptographicAlgorithm bound to the matching
   *   verification key.
   * @throws MissingKeyError if no key matches the routing metadata.
   * @throws CryptoError if the resolved key exists but is not usable for
   *   the presented algorithm.
   */
  virtual const CryptographicAlgorithm& resolve(std::string_view kid,
                                                int64_t alg) const = 0;

  /**
   * @brief resolve() without throwing: nullptr when no key matches.
   *
   * Used by `CwtVerifier`, so that a token naming an unknown key
   * is rejected without an exception. The default calls resolve() and
   * catches; resolvers that see many unknown kids should override it.
   */
  virtual const CryptographicAlgorithm* find(std::string_view kid,
                                             int64_t alg) const {
    try {
      return &resolve(kid, alg);
    } catch (const CatError&) {
      return nullptr;
    }
  }

  /**
   * @brief May the key registered for (kid, alg) sign tokens for `iss`?
   *
   * Called by `CwtVerifier::verify()` after the signature has
   * verified. In a key set shared by several issuers, binding each key to
   * its issuer stops one tenant's key from minting tokens that claim to come
   * from another. The default allows any issuer.
   */
  virtual bool allowsIssuer(std::string_view kid, int64_t alg,
                            std::optional<std::string_view> iss) const {
    (void)kid;
    (void)alg;
    (void)iss;
    return true;
  }

  /// A key a token without a `kid` may be tried against.
  struct Candidate {
    std::string_view kid;  ///< the kid the key is registered under
    const CryptographicAlgorithm* key;
  };

  /**
   * @brief The keys for `alg` that a token without a `kid` may be tried
   *        against, in a fixed order. Used only by a CwtVerifier built
   *        with `CwtVerifyOptions::try_keys_without_kid`.
   *
   * The views must stay valid while the resolver is unchanged. Default:
   * none.
   */
  virtual std::span<const Candidate> candidates(int64_t alg) const {
    (void)alg;
    return {};
  }
};

/**
 * @brief In-process static key set with lookup by (kid, alg).
 *
 * Suitable for tests, examples, and deployments where the trusted key set
 * is known at process start and does not rotate. Multi-process fleets or
 * setups that hot-load JWKS documents should write a resolver that owns a
 * refreshable index.
 *
 * ## Lifetime
 *
 * `add()` takes a shared_ptr so the resolver participates in ownership.
 * The stored algorithm outlives every `resolve()` call by construction —
 * callers do not need to keep the algorithm alive separately.
 *
 * ## Thread safety
 *
 * `resolve()` is safe to call concurrently once the resolver is populated;
 * the underlying map is read-only after `add()` calls stop. Callers must
 * not interleave `add()` with `resolve()` — build the resolver during
 * startup, then hand it out.
 *
 * ## Fail-closed semantics
 *
 * An empty resolver rejects every lookup. An unknown kid rejects. A known
 * kid presented with a mismatched alg rejects. There is no "if in doubt,
 * accept" path.
 */
class StaticKeyResolver final : public KeyResolver {
 public:
  /**
   * @brief Register a verifier for a (kid, alg) pair.
   *
   * @param kid Key identifier. Empty kids are permitted — a token that
   *   omits kid can still be routed if the resolver has an empty-kid
   *   entry — but they are not preferred; prefer explicit kids in
   *   production.
   * @param alg COSE algorithm identifier bound to this key. Registering
   *   the same kid under multiple algs is supported (some deployments
   *   rotate signing algorithms without changing key material).
   * @param algorithm Verifier. Ownership is shared with the resolver.
   */
  /// Register a verification key. When `issuers` is non-empty, tokens
  /// verified with this key must carry an `iss` from that list.
  void add(std::string kid, int64_t alg,
           std::shared_ptr<const CryptographicAlgorithm> algorithm,
           std::vector<std::string> issuers = {});

  const CryptographicAlgorithm& resolve(std::string_view kid,
                                        int64_t alg) const override;
  const CryptographicAlgorithm* find(std::string_view kid,
                                     int64_t alg) const override;
  bool allowsIssuer(std::string_view kid, int64_t alg,
                    std::optional<std::string_view> iss) const override;
  /// Every key registered for `alg`, in the order added.
  std::span<const Candidate> candidates(int64_t alg) const override;

  StaticKeyResolver() = default;
  StaticKeyResolver(const StaticKeyResolver& other);
  StaticKeyResolver& operator=(const StaticKeyResolver& other);
  StaticKeyResolver(StaticKeyResolver&&) noexcept = default;
  StaticKeyResolver& operator=(StaticKeyResolver&&) noexcept = default;

  /**
   * @brief Number of registered (kid, alg) entries.
   *
   * Primarily for tests and diagnostics — a production resolver typically
   * does not need to expose its interior.
   */
  std::size_t size() const noexcept;

 private:
  struct Key {
    std::string kid;
    int64_t alg;
    bool operator==(const Key& other) const noexcept {
      return kid == other.kid && alg == other.alg;
    }
  };
  struct KeyHash {
    std::size_t operator()(const Key& k) const noexcept {
      // Boost-style hash combine. int64_t alg is folded in via the
      // fixed multiplicative constant used by the C++ standard's
      // "golden ratio" hash-mixing convention.
      auto h1 = std::hash<std::string>{}(k.kid);
      auto h2 = std::hash<int64_t>{}(k.alg);
      return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
  };

  struct Entry {
    std::shared_ptr<const CryptographicAlgorithm> algorithm;
    std::vector<std::string> issuers;  ///< empty: any issuer
  };
  std::unordered_map<Key, Entry, KeyHash> entries_;
  /// Registration order, for candidates().
  std::vector<Key> order_;
  /// Views into entries_, per algorithm; rebuilt by reindex().
  std::unordered_map<int64_t, std::vector<Candidate>> byAlg_;
  void reindex();
};

}  // namespace catapult
