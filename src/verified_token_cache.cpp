#include "catapult/verified_token_cache.hpp"

#include <cstring>
#include <list>
#include <mutex>
#include <stdexcept>
#include <unordered_map>

#include "catapult/crypto.hpp"
#include "catapult/key_resolver.hpp"

namespace catapult {

namespace {

using Clock = std::chrono::system_clock;

// The digest is SHA-256 output, which no caller can steer, so its first
// bytes are already a uniform hash.
struct DigestHash {
  std::size_t operator()(const std::array<uint8_t, 32>& d) const noexcept {
    std::size_t h;
    std::memcpy(&h, d.data(), sizeof h);
    return h;
  }
};

}  // namespace

struct VerifiedTokenCache::Shard {
  struct Entry {
    Digest digest;
    std::shared_ptr<const Cwt> cwt;
    Clock::time_point expires_at;
  };
  std::mutex mu;
  std::list<Entry> lru;  // most recently used first
  std::unordered_map<Digest, std::list<Entry>::iterator, DigestHash> index;
};

VerifiedTokenCache::VerifiedTokenCache(
    std::shared_ptr<const KeyResolver> resolver)
    : VerifiedTokenCache(std::move(resolver), Options{}) {}

VerifiedTokenCache::VerifiedTokenCache(
    std::shared_ptr<const KeyResolver> resolver, Options options)
    : resolver_(std::move(resolver)), options_(options) {
  if (!resolver_) {
    throw std::invalid_argument("VerifiedTokenCache needs a KeyResolver");
  }
  if (options_.shards == 0) {
    throw std::invalid_argument("VerifiedTokenCache needs at least one shard");
  }
  validateParseLimits(options_.limits);
  per_shard_capacity_ =
      (options_.capacity + options_.shards - 1) / options_.shards;
  shards_ = std::make_unique<Shard[]>(options_.shards);
}

VerifiedTokenCache::~VerifiedTokenCache() = default;

VerifiedTokenCache::Shard& VerifiedTokenCache::shardFor(
    const Digest& digest) const {
  uint32_t pick;
  std::memcpy(&pick, digest.data() + sizeof(std::size_t), sizeof pick);
  return shards_[pick % options_.shards];
}

bool VerifiedTokenCache::cacheable(
    std::span<const uint8_t> cwtBytes) const noexcept {
  return per_shard_capacity_ != 0 &&
         cwtBytes.size() <= options_.limits.max_decoded_cbor_bytes;
}

std::shared_ptr<const Cwt> VerifiedTokenCache::lookup(const Digest& digest,
                                                      Clock::time_point now) {
  Shard& shard = shardFor(digest);
  std::lock_guard<std::mutex> lock(shard.mu);
  const auto it = shard.index.find(digest);
  if (it == shard.index.end()) return nullptr;
  if (it->second->expires_at <= now) {
    shard.lru.erase(it->second);
    shard.index.erase(it);
    return nullptr;
  }
  shard.lru.splice(shard.lru.begin(), shard.lru, it->second);
  return it->second->cwt;
}

void VerifiedTokenCache::store(const Digest& digest,
                               const std::shared_ptr<const Cwt>& cwt,
                               Clock::time_point now) {
  // Lifetime: until `exp` or `max_ttl`, whichever is sooner. Compared in
  // seconds so that a far-future `exp` cannot overflow the clock.
  Clock::time_point expires_at = now + options_.max_ttl;
  if (const auto& exp = cwt->payload.core.exp) {
    const int64_t nowSec =
        std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch())
            .count();
    if (*exp <= nowSec) return;  // expired; the validator rejects it
    if (*exp - nowSec < options_.max_ttl.count()) {
      expires_at = now + std::chrono::seconds(*exp - nowSec);
    }
  }

  Shard& shard = shardFor(digest);
  std::lock_guard<std::mutex> lock(shard.mu);
  const auto it = shard.index.find(digest);
  if (it != shard.index.end()) {  // another thread verified it meanwhile
    it->second->cwt = cwt;
    it->second->expires_at = expires_at;
    shard.lru.splice(shard.lru.begin(), shard.lru, it->second);
    return;
  }
  shard.lru.push_front({digest, cwt, expires_at});
  shard.index.emplace(digest, shard.lru.begin());
  while (shard.lru.size() > per_shard_capacity_) {
    shard.index.erase(shard.lru.back().digest);
    shard.lru.pop_back();
    evictions_.fetch_add(1, std::memory_order_relaxed);
  }
}

std::shared_ptr<const Cwt> VerifiedTokenCache::validate(
    std::span<const uint8_t> cwtBytes, Clock::time_point now) {
  auto verify = [&] {
    return std::make_shared<const Cwt>(
        Cwt::validateCwt(cwtBytes, *resolver_, options_.limits));
  };
  if (!cacheable(cwtBytes)) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return verify();
  }
  Digest digest;
  hashSha256Into(cwtBytes, digest);
  if (auto hit = lookup(digest, now)) {
    hits_.fetch_add(1, std::memory_order_relaxed);
    return hit;
  }
  misses_.fetch_add(1, std::memory_order_relaxed);
  auto cwt = verify();  // throws on failure: nothing is cached
  store(digest, cwt, now);
  return cwt;
}

std::shared_ptr<const Cwt> VerifiedTokenCache::tryValidate(
    std::span<const uint8_t> cwtBytes, Clock::time_point now,
    Cwt::Rejection* why) {
  auto verify = [&]() -> std::shared_ptr<const Cwt> {
    auto cwt = Cwt::tryValidateCwt(cwtBytes, *resolver_, options_.limits, why);
    if (!cwt) return nullptr;
    return std::make_shared<const Cwt>(std::move(*cwt));
  };
  if (!cacheable(cwtBytes)) {
    misses_.fetch_add(1, std::memory_order_relaxed);
    return verify();
  }
  Digest digest;
  hashSha256Into(cwtBytes, digest);
  if (auto hit = lookup(digest, now)) {
    hits_.fetch_add(1, std::memory_order_relaxed);
    return hit;
  }
  misses_.fetch_add(1, std::memory_order_relaxed);
  auto cwt = verify();
  if (cwt) store(digest, cwt, now);
  return cwt;
}

void VerifiedTokenCache::clear() {
  for (std::size_t i = 0; i < options_.shards; ++i) {
    std::lock_guard<std::mutex> lock(shards_[i].mu);
    shards_[i].index.clear();
    shards_[i].lru.clear();
  }
}

std::size_t VerifiedTokenCache::size() const {
  std::size_t total = 0;
  for (std::size_t i = 0; i < options_.shards; ++i) {
    std::lock_guard<std::mutex> lock(shards_[i].mu);
    total += shards_[i].lru.size();
  }
  return total;
}

VerifiedTokenCache::Stats VerifiedTokenCache::stats() const {
  return {hits_.load(std::memory_order_relaxed),
          misses_.load(std::memory_order_relaxed),
          evictions_.load(std::memory_order_relaxed)};
}

}  // namespace catapult
