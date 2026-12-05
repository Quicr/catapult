/**
 * @file test_support.hpp
 * @brief Small helpers shared by the tests.
 */

#pragma once

#include <cstdint>
#include <memory>
#include <span>

#include "catapult/cwt.hpp"

namespace catapult::test {

/// A non-owning shared_ptr to `x`, for handing a stack-allocated key to an
/// API that shares ownership (CwtVerifier, MultiSignedCwtVerifier). `x`
/// must outlive every copy.
template <typename T>
std::shared_ptr<const T> borrow(const T& x) {
  return std::shared_ptr<const T>(std::shared_ptr<const T>{}, &x);
}

/// Verify `token` with one stack-held key, whatever its kid.
template <typename Key>
CwtVerifier::Outcome verifyWith(const Key& key,
                                std::span<const uint8_t> token) {
  return CwtVerifier(std::shared_ptr<const CryptographicAlgorithm>(
                         std::shared_ptr<const CryptographicAlgorithm>{}, &key))
      .verify(token);
}

}  // namespace catapult::test
