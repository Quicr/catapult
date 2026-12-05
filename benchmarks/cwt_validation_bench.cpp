#include <benchmark/benchmark.h>

#include <chrono>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/key_resolver.hpp"
#include "catapult/verified_token_cache.hpp"

using namespace catapult;

struct HmacKeyEntry {
  std::string id;
  std::vector<uint8_t> secret;
};

static std::vector<HmacKeyEntry> generateKeySet(size_t count) {
  std::vector<HmacKeyEntry> keys;
  keys.reserve(count);
  for (size_t i = 0; i < count; i++) {
    auto secret = secure_utils::to_regular_vector(
        HmacSha256Algorithm::generateSecureKey());
    keys.push_back({"key-" + std::to_string(i), std::move(secret)});
  }
  return keys;
}

CatToken benchToken() {
  CatToken token;
  token.core.iss = "bench-issuer";
  token.core.aud = std::vector<std::string>{"bench-audience"};
  auto now = std::chrono::system_clock::now();
  token.core.exp =
      std::chrono::system_clock::to_time_t(now + std::chrono::hours(1));
  return token;
}

static std::vector<uint8_t> createTestCwt(const HmacKeyEntry& key,
                                          bool withKid = true) {
  CwtIssueOptions options;
  if (withKid) options.kid = key.id;
  return issueCwt(benchToken(), HmacSha256Algorithm(key.secret), options);
}

// One verifier per key, for deployments whose tokens carry no kid.
static std::vector<CwtVerifier> oneVerifierPerKey(
    const std::vector<HmacKeyEntry>& keys) {
  std::vector<CwtVerifier> verifiers;
  for (const auto& k : keys) {
    verifiers.emplace_back(std::make_shared<HmacSha256Algorithm>(k.secret));
  }
  return verifiers;
}

// One verifier routing by kid over the whole key set.
static CwtVerifier routedVerifier(const std::vector<HmacKeyEntry>& keys) {
  auto resolver = std::make_shared<StaticKeyResolver>();
  for (const auto& k : keys) {
    resolver->add(k.id, ALG_HMAC256_256,
                  std::make_shared<HmacSha256Algorithm>(k.secret));
  }
  return CwtVerifier(resolver);
}

// Trial loop: try each key until the MAC verifies.
static void BM_ValidateCwt_TrialLoop(benchmark::State& state) {
  const int numKeys = state.range(0);
  const int signingKeyIndex = state.range(1);

  auto keys = generateKeySet(numKeys);
  const auto verifiers = oneVerifierPerKey(keys);
  auto cwtBytes = createTestCwt(keys[signingKeyIndex]);

  for (auto _ : state) {
    for (const auto& verifier : verifiers) {
      auto cwt = verifier.verify(cwtBytes);
      if (cwt) {
        benchmark::DoNotOptimize(cwt);
        break;
      }
    }
  }
}

// Routed by kid: one lookup, one MAC, wherever the key sits.
static void BM_ValidateCwt_RoutedByKid(benchmark::State& state) {
  const int numKeys = state.range(0);
  const int signingKeyIndex = state.range(1);

  auto keys = generateKeySet(numKeys);
  const auto verifier = routedVerifier(keys);
  auto cwtBytes = createTestCwt(keys[signingKeyIndex]);

  for (auto _ : state) {
    auto cwt = verifier.verify(cwtBytes);
    benchmark::DoNotOptimize(cwt);
  }
}

// Args: {numKeys, signingKeyIndex}
// Best case for trial loop: signing key is first
BENCHMARK(BM_ValidateCwt_TrialLoop)
    ->Args({2, 0})
    ->Args({5, 0})
    ->Args({10, 0})
    ->Args({50, 0})
    ->Args({100, 0});

// Worst case for trial loop: signing key is last
BENCHMARK(BM_ValidateCwt_TrialLoop)
    ->Args({2, 1})
    ->Args({5, 4})
    ->Args({10, 9})
    ->Args({50, 49})
    ->Args({100, 99});

// Routed by kid: constant time regardless of key position
BENCHMARK(BM_ValidateCwt_RoutedByKid)
    ->Args({2, 0})
    ->Args({5, 0})
    ->Args({10, 0})
    ->Args({50, 0})
    ->Args({100, 0})
    ->Args({2, 1})
    ->Args({5, 4})
    ->Args({10, 9})
    ->Args({50, 49})
    ->Args({100, 99});

// Throughput over tokens signed by random keys, routed by kid.
static void BM_ValidateCwt_Throughput_HMAC(benchmark::State& state) {
  const int numKeys = state.range(0);
  auto keys = generateKeySet(numKeys);
  const auto verifier = routedVerifier(keys);

  std::mt19937 rng(42);
  std::uniform_int_distribution<int> dist(0, numKeys - 1);

  constexpr int kBatchSize = 1000;
  std::vector<std::vector<uint8_t>> tokens;
  tokens.reserve(kBatchSize);
  for (int i = 0; i < kBatchSize; i++) {
    tokens.push_back(createTestCwt(keys[dist(rng)]));
  }

  int idx = 0;
  for (auto _ : state) {
    auto cwt = verifier.verify(tokens[idx % kBatchSize]);
    benchmark::DoNotOptimize(cwt);
    idx++;
  }

  state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_ValidateCwt_Throughput_HMAC)
    ->Args({1})
    ->Args({3})
    ->Args({10})
    ->Args({50})
    ->Args({100})
    ->Unit(benchmark::kMicrosecond);

// ES256 CWT validation throughput for comparison
static void BM_ValidateCwt_Throughput_ES256(benchmark::State& state) {
  auto keyPair = Es256Algorithm::generateSecureKeyPair();
  Es256Algorithm signer(keyPair.first, keyPair.second);
  const CwtVerifier verifier(std::make_shared<Es256Algorithm>(keyPair.second));
  auto cwtBytes = issueCwt(benchToken(), signer, {.kid = "es256-key"});

  for (auto _ : state) {
    auto validated = verifier.verify(cwtBytes);
    benchmark::DoNotOptimize(validated);
  }

  state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_ValidateCwt_Throughput_ES256)->Unit(benchmark::kMicrosecond);

// The same ES256 token presented again: a VerifiedTokenCache hit.
static void BM_VerifiedTokenCache_Hit_ES256(benchmark::State& state) {
  auto keyPair = Es256Algorithm::generateSecureKeyPair();
  Es256Algorithm signer(keyPair.first, keyPair.second);

  CatToken token;
  token.core.iss = "bench-issuer";
  token.core.aud = std::vector<std::string>{"bench-audience"};
  auto now = std::chrono::system_clock::now();
  token.core.exp =
      std::chrono::system_clock::to_time_t(now + std::chrono::hours(1));

  auto cwtBytes = issueCwt(token, signer, {.kid = "es256-key"});
  auto span = std::span<const uint8_t>(cwtBytes.data(), cwtBytes.size());

  auto resolver = std::make_shared<StaticKeyResolver>();
  resolver->add("es256-key", ALG_ES256,
                std::make_shared<Es256Algorithm>(keyPair.second));
  VerifiedTokenCache cache{CwtVerifier(resolver)};
  (void)cache.verify(span);

  for (auto _ : state) {
    auto validated = cache.verify(span);
    benchmark::DoNotOptimize(validated);
  }

  state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_VerifiedTokenCache_Hit_ES256)->Unit(benchmark::kMicrosecond);

// Rejections under a flood. Arg 0: garbage bytes; 1: unknown kid;
// 2: forged MAC.
static void BM_Reject(benchmark::State& state) {
  const int64_t kind = state.range(0);
  const HmacSha256Algorithm key{std::vector<uint8_t>(32, 0x5c)};
  auto resolver = std::make_shared<StaticKeyResolver>();
  resolver->add(
      "k1", ALG_HMAC256_256,
      std::make_shared<HmacSha256Algorithm>(std::vector<uint8_t>(32, 0x5c)));
  const CwtVerifier verifier(resolver);
  CatToken token;
  token.core.iss = "bench-issuer";
  auto bad = issueCwt(token, key, {.kid = kind == 1 ? "unknown" : "k1"});
  if (kind == 0) bad = {0xa1, 0x01, 0xff};
  if (kind == 2) bad.back() ^= 0x01;

  for (auto _ : state) {
    benchmark::DoNotOptimize(verifier.verify(bad));
  }
  state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_Reject)->Arg(0)->Arg(1)->Arg(2)->Unit(benchmark::kMicrosecond);

// peekCwtHeader alone: the cost of reading routing metadata.
static void BM_PeekHeader_Only(benchmark::State& state) {
  auto keys = generateKeySet(10);
  auto cwtBytes = createTestCwt(keys[5]);

  for (auto _ : state) {
    auto header = peekCwtHeader(cwtBytes);
    benchmark::DoNotOptimize(header);
  }

  state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_PeekHeader_Only)->Unit(benchmark::kNanosecond);

// Token without kid: the trial loop is the only way to find its key.
static void BM_ValidateCwt_NoKid_TrialLoop(benchmark::State& state) {
  const int numKeys = state.range(0);
  auto keys = generateKeySet(numKeys);
  const auto verifiers = oneVerifierPerKey(keys);
  auto cwtBytes = createTestCwt(keys[numKeys / 2], /*withKid=*/false);

  for (auto _ : state) {
    for (const auto& verifier : verifiers) {
      auto cwt = verifier.verify(cwtBytes);
      if (cwt) {
        benchmark::DoNotOptimize(cwt);
        break;
      }
    }
  }

  state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_ValidateCwt_NoKid_TrialLoop)
    ->Args({2})
    ->Args({5})
    ->Args({10})
    ->Args({50})
    ->Unit(benchmark::kMicrosecond);
