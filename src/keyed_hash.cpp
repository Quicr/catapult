#include "catapult/internal/keyed_hash.hpp"

#include <openssl/rand.h>

#include <random>

namespace catapult::internal {

const std::array<uint64_t, 2>& processHashKey() noexcept {
  static const std::array<uint64_t, 2> key = [] {
    std::array<uint64_t, 2> k{};
    if (RAND_bytes(reinterpret_cast<unsigned char*>(k.data()),
                   static_cast<int>(sizeof(k))) != 1) {
      // The key only needs to be unpredictable to remote clients; fall
      // back to the OS entropy source rather than fail.
      std::random_device rd;
      k[0] = (uint64_t{rd()} << 32) ^ rd();
      k[1] = (uint64_t{rd()} << 32) ^ rd();
    }
    return k;
  }();
  return key;
}

}  // namespace catapult::internal
