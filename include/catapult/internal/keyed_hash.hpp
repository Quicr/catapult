#pragma once

// Keyed hash for hash tables indexed by attacker-influenced bytes (DPoP proof
// `cti`, token `cti`). `std::hash` is unkeyed, so a client that chooses the
// key bytes can precompute bucket collisions and turn a shard's lookups into
// O(n) scans under its mutex. SipHash-1-3 with a per-process random key makes
// bucket placement unpredictable.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace catapult::internal {

/// 128-bit SipHash key drawn once per process from the OpenSSL CSPRNG.
const std::array<uint64_t, 2>& processHashKey() noexcept;

inline uint64_t sipHash13(std::string_view data,
                          const std::array<uint64_t, 2>& key) noexcept {
  auto rotl = [](uint64_t x, int b) { return (x << b) | (x >> (64 - b)); };
  uint64_t v0 = 0x736f6d6570736575ULL ^ key[0];
  uint64_t v1 = 0x646f72616e646f6dULL ^ key[1];
  uint64_t v2 = 0x6c7967656e657261ULL ^ key[0];
  uint64_t v3 = 0x7465646279746573ULL ^ key[1];
  auto round = [&] {
    v0 += v1;
    v1 = rotl(v1, 13);
    v1 ^= v0;
    v0 = rotl(v0, 32);
    v2 += v3;
    v3 = rotl(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = rotl(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = rotl(v1, 17);
    v1 ^= v2;
    v2 = rotl(v2, 32);
  };
  const auto* p = reinterpret_cast<const unsigned char*>(data.data());
  const size_t len = data.size();
  const size_t full = len & ~size_t{7};
  for (size_t i = 0; i < full; i += 8) {
    uint64_t m = 0;
    for (size_t b = 0; b < 8; ++b) m |= uint64_t{p[i + b]} << (8 * b);
    v3 ^= m;
    round();
    v0 ^= m;
  }
  uint64_t last = uint64_t{len & 0xff} << 56;
  for (size_t i = full; i < len; ++i)
    last |= uint64_t{p[i]} << (8 * (i - full));
  v3 ^= last;
  round();
  v0 ^= last;
  v2 ^= 0xff;
  round();
  round();
  round();
  return v0 ^ v1 ^ v2 ^ v3;
}

/// Drop-in hasher for `std::unordered_map<std::string, ...>`.
struct KeyedStringHash {
  using is_transparent = void;
  size_t operator()(std::string_view s) const noexcept {
    return static_cast<size_t>(sipHash13(s, processHashKey()));
  }
};

}  // namespace catapult::internal
