/**
 * @file verified_token_cache.hpp
 * @brief Verify each token once, not on every request that presents it.
 *
 * A MOQT client presents the same token on every action of a session:
 * each SUBSCRIBE, FETCH or PUBLISH on a new track carries it again.
 * `PolicyCache` remembers decisions for a (token, resource, context)
 * tuple, so a new track misses it and the relay verifies the signature
 * again; for ES256 that is most of the cost of an admission.
 *
 * `VerifiedTokenCache` sits one layer down. It remembers that a token's
 * bytes were verified (signature, COSE structure, key routing, issuer
 * binding) and keeps the decoded token, so a repeat presentation costs a
 * SHA-256 of the token and a hash-map lookup instead of a signature
 * verification and a decode. A hit allocates nothing and copies nothing:
 * callers share one immutable `Cwt`.
 *
 * ## What it does not cache
 *
 * Only verification. Claim checks that depend on the request or the
 * clock (`exp`, `nbf`, scope against the requested track, DPoP binding,
 * replay protection) MUST still run on every request, against the
 * returned token: pass `cwt->payload` to `CatTokenValidator::validate`
 * as before. Failures are never cached, so a flood of bad tokens cannot
 * evict good ones or be replayed from the cache.
 *
 * ## Lifetime and keys
 *
 * An entry lasts until the token's `exp` or `max_ttl` after it was
 * verified, whichever comes first. The cache is bound to one
 * `KeyResolver` and one `ParseLimits` for its whole life, so a hit is
 * always a token that resolver verified under those limits. Call
 * `clear()` after removing or rotating a key: entries verified with the
 * old key would otherwise stay until they expire.
 *
 * Entries are keyed on the SHA-256 of the full token bytes. The cache is
 * safe to call from many threads; it is split into shards, each with its
 * own lock and LRU order.
 */

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

#include "cwt.hpp"
#include "parse_limits.hpp"

namespace catapult {

class KeyResolver;

class VerifiedTokenCache {
 public:
  struct Options {
    /// Most tokens held at once, across all shards. Zero disables
    /// caching: every call verifies.
    std::size_t capacity = 16384;
    /// Independent locks; more shards, less contention.
    std::size_t shards = 16;
    /// Upper bound on how long an entry lives, even for a token whose
    /// `exp` is later (or absent).
    std::chrono::seconds max_ttl{300};
    /// Limits every verification runs under.
    ParseLimits limits = ParseLimits::defaults();
  };

  struct Stats {
    std::uint64_t hits = 0;
    std::uint64_t misses = 0;
    std::uint64_t evictions = 0;  ///< removed for capacity, not expiry
  };

  /// @throws InvalidParseLimitsError if `options.limits` exceed the
  ///         ceilings in `parse_limits.hpp`
  /// @throws std::invalid_argument if `options.shards` is zero
  explicit VerifiedTokenCache(std::shared_ptr<const KeyResolver> resolver,
                              Options options);
  explicit VerifiedTokenCache(std::shared_ptr<const KeyResolver> resolver);
  ~VerifiedTokenCache();

  VerifiedTokenCache(const VerifiedTokenCache&) = delete;
  VerifiedTokenCache& operator=(const VerifiedTokenCache&) = delete;

  /**
   * @brief The verified token for `cwtBytes`: from the cache, or verified
   *        now with `Cwt::validateCwt(cwtBytes, resolver, limits)`.
   *
   * Throws whatever `validateCwt` throws; nothing is cached then.
   * `now` is the clock the entry lifetimes are measured against.
   */
  std::shared_ptr<const Cwt> validate(
      std::span<const uint8_t> cwtBytes,
      std::chrono::system_clock::time_point now =
          std::chrono::system_clock::now());

  /**
   * @brief validate() that reports a rejection instead of throwing it,
   *        through `Cwt::tryValidateCwt`.
   * @return the verified token, or nullptr with `*why` set
   */
  std::shared_ptr<const Cwt> tryValidate(
      std::span<const uint8_t> cwtBytes,
      std::chrono::system_clock::time_point now =
          std::chrono::system_clock::now(),
      Cwt::Rejection* why = nullptr);

  /// Drop every entry. Call after removing or rotating a key.
  void clear();

  std::size_t size() const;
  Stats stats() const;

 private:
  struct Shard;
  using Digest = std::array<uint8_t, 32>;

  Shard& shardFor(const Digest& digest) const;
  /// False when the token is not worth hashing (caching off, or too big
  /// for the limits, which verification rejects at once).
  bool cacheable(std::span<const uint8_t> cwtBytes) const noexcept;
  std::shared_ptr<const Cwt> lookup(const Digest& digest,
                                    std::chrono::system_clock::time_point now);
  void store(const Digest& digest, const std::shared_ptr<const Cwt>& cwt,
             std::chrono::system_clock::time_point now);

  std::shared_ptr<const KeyResolver> resolver_;
  Options options_;
  std::size_t per_shard_capacity_ = 0;
  std::unique_ptr<Shard[]> shards_;
  mutable std::atomic<std::uint64_t> hits_{0};
  mutable std::atomic<std::uint64_t> misses_{0};
  mutable std::atomic<std::uint64_t> evictions_{0};
};

}  // namespace catapult
