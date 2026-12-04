/**
 * @file verified_token_cache.cpp
 * @brief VerifiedTokenCache: hits skip verification, failures and expired
 *        tokens are never served, and it is safe across threads.
 */

#include "catapult/verified_token_cache.hpp"

#include <doctest/doctest.h>

#include <atomic>
#include <chrono>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/error.hpp"
#include "catapult/key_resolver.hpp"

using namespace catapult;
using namespace std::chrono_literals;

namespace {

using Clock = std::chrono::system_clock;

const std::vector<uint8_t> kKey(32, 0x11);

// Resolves every token to one HMAC key and counts how often it was asked:
// each count is one verification.
class CountingResolver final : public KeyResolver {
 public:
  const CryptographicAlgorithm& resolve(std::string_view,
                                        int64_t) const override {
    calls.fetch_add(1);
    return key_;
  }
  mutable std::atomic<int> calls{0};

 private:
  HmacSha256Algorithm key_{kKey};
};

Clock::time_point at(int64_t unixSeconds) {
  return Clock::time_point(std::chrono::seconds(unixSeconds));
}

std::vector<uint8_t> token(const std::string& iss,
                           std::optional<int64_t> exp = std::nullopt) {
  CatToken t;
  t.withIssuer(iss);
  t.core.exp = exp;
  return Cwt(ALG_HMAC256_256, std::move(t))
      .createCwt(CwtMode::MACed, HmacSha256Algorithm(kKey));
}

}  // namespace

TEST_SUITE("VerifiedTokenCache") {
  TEST_CASE("A repeat presentation is served without verifying again") {
    auto resolver = std::make_shared<CountingResolver>();
    VerifiedTokenCache cache(resolver);
    const auto t = token("issuer-a");

    const auto first = cache.validate(t, at(1000));
    const auto second = cache.validate(t, at(1001));
    CHECK(first == second);  // the same immutable token, not a copy
    CHECK(resolver->calls.load() == 1);
    CHECK(second->payload.core.iss == "issuer-a");
    CHECK(cache.stats().hits == 1);
    CHECK(cache.stats().misses == 1);
    CHECK(cache.size() == 1);
  }

  TEST_CASE("Failures are not cached") {
    auto resolver = std::make_shared<CountingResolver>();
    VerifiedTokenCache cache(resolver);
    auto bad = token("issuer-a");
    bad.back() ^= 0x01;  // the last byte is in the MAC tag

    CHECK_THROWS_AS(cache.validate(bad, at(1000)), SignatureVerificationError);
    CHECK_THROWS_AS(cache.validate(bad, at(1000)), SignatureVerificationError);
    CHECK(resolver->calls.load() == 2);
    CHECK(cache.size() == 0);
    // The genuine token is a separate entry.
    CHECK(cache.validate(token("issuer-a"), at(1000))->payload.core.iss ==
          "issuer-a");
  }

  TEST_CASE("An entry lasts until exp or max_ttl, whichever is sooner") {
    auto resolver = std::make_shared<CountingResolver>();
    VerifiedTokenCache::Options o;
    o.max_ttl = 60s;
    VerifiedTokenCache cache(resolver, o);

    const auto soon = token("soon", 1010);
    (void)cache.validate(soon, at(1000));
    (void)cache.validate(soon, at(1009));
    CHECK(resolver->calls.load() == 1);
    (void)cache.validate(soon, at(1010));  // exp reached: verified again
    CHECK(resolver->calls.load() == 2);
    CHECK(cache.size() == 0);  // and, being expired, not stored

    const auto noExp = token("no-exp");
    (void)cache.validate(noExp, at(2000));
    (void)cache.validate(noExp, at(2059));
    CHECK(resolver->calls.load() == 3);
    (void)cache.validate(noExp, at(2060));  // max_ttl reached
    CHECK(resolver->calls.load() == 4);

    const auto farFuture = token("far", std::numeric_limits<int64_t>::max());
    (void)cache.validate(farFuture, at(3000));
    (void)cache.validate(farFuture, at(3059));
    CHECK(resolver->calls.load() == 5);
  }

  TEST_CASE("The least recently used token is evicted at capacity") {
    auto resolver = std::make_shared<CountingResolver>();
    VerifiedTokenCache::Options o;
    o.capacity = 2;
    o.shards = 1;
    VerifiedTokenCache cache(resolver, o);
    const auto a = token("a"), b = token("b"), c = token("c");

    (void)cache.validate(a, at(1000));
    (void)cache.validate(b, at(1000));
    (void)cache.validate(a, at(1000));  // a is now the most recent
    (void)cache.validate(c, at(1000));  // evicts b
    CHECK(cache.size() == 2);
    CHECK(cache.stats().evictions == 1);
    const int before = resolver->calls.load();
    (void)cache.validate(a, at(1000));
    CHECK(resolver->calls.load() == before);
    (void)cache.validate(b, at(1000));
    CHECK(resolver->calls.load() == before + 1);
  }

  TEST_CASE("clear() and a zero capacity force verification") {
    auto resolver = std::make_shared<CountingResolver>();
    VerifiedTokenCache cache(resolver);
    const auto t = token("a");
    (void)cache.validate(t, at(1000));
    cache.clear();
    CHECK(cache.size() == 0);
    (void)cache.validate(t, at(1000));
    CHECK(resolver->calls.load() == 2);

    VerifiedTokenCache::Options off;
    off.capacity = 0;
    VerifiedTokenCache disabled(resolver, off);
    (void)disabled.validate(t, at(1000));
    (void)disabled.validate(t, at(1000));
    CHECK(resolver->calls.load() == 4);
    CHECK(disabled.size() == 0);
  }

  TEST_CASE("The cache's limits apply to every token") {
    auto resolver = std::make_shared<CountingResolver>();
    const auto t = token("a");
    VerifiedTokenCache::Options o;
    o.limits.max_decoded_cbor_bytes = t.size() - 1;
    VerifiedTokenCache cache(resolver, o);
    CHECK_THROWS_AS(cache.validate(t, at(1000)), InvalidCborError);
    CHECK(cache.size() == 0);

    VerifiedTokenCache::Options loose;
    loose.limits.max_decoded_cbor_bytes = kAbsoluteMaxDecodedCborBytes + 1;
    CHECK_THROWS_AS(VerifiedTokenCache(resolver, loose),
                    InvalidParseLimitsError);
    VerifiedTokenCache::Options noShards;
    noShards.shards = 0;
    CHECK_THROWS_AS(VerifiedTokenCache(resolver, noShards),
                    std::invalid_argument);
    CHECK_THROWS_AS(VerifiedTokenCache(nullptr), std::invalid_argument);
  }

  TEST_CASE("Many threads share one cache") {
    // Run under TSan in CI.
    auto resolver = std::make_shared<CountingResolver>();
    VerifiedTokenCache::Options o;
    o.capacity = 3;  // smaller than the working set: evictions race too
    o.shards = 2;
    VerifiedTokenCache cache(resolver, o);
    const std::vector<std::vector<uint8_t>> tokens = {token("t0"), token("t1"),
                                                      token("t2"), token("t3")};

    std::atomic<int> wrong{0};
    std::vector<std::thread> threads;
    for (int th = 0; th < 8; ++th) {
      threads.emplace_back([&, th] {
        for (int i = 0; i < 500; ++i) {
          const size_t k = static_cast<size_t>(th + i) % tokens.size();
          const auto cwt = cache.validate(tokens[k], at(1000));
          if (cwt->payload.core.iss != "t" + std::to_string(k)) ++wrong;
        }
      });
    }
    for (auto& th : threads) th.join();
    CHECK(wrong.load() == 0);
    const auto s = cache.stats();
    CHECK(s.hits + s.misses == 8 * 500);
    CHECK(cache.size() <= 4);
  }
}
