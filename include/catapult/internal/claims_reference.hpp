/**
 * @file claims_reference.hpp
 * @brief The libcbor-based claim decoder, for tests and fuzzing only.
 *
 * `decodeClaims` decodes claims in place over validated bytes. This is
 * the previous decoder, built on a libcbor tree, kept so the two can be
 * checked against each other (tests/claims_decoder_diff.cpp and the
 * fuzz_claims_decoder target). Not for production use.
 *
 * Defined only when catapult is built with CATAPULT_REFERENCE_DECODERS (the
 * default for a top-level build, where the tests are; off as a subproject).
 */

#pragma once

#include <cstdint>
#include <span>

#include "catapult/cwt.hpp"
#include "catapult/token.hpp"

namespace catapult::internal {

/// Decode a CWT claim set with the libcbor reference decoder. Same contract
/// as `decodeClaims`.
CatToken decodePayloadReference(std::span<const uint8_t> cborData);

/// Read a token's protected header with the libcbor reference code. Same
/// contract as `peekCwtHeader`, which may reject more.
CwtHeader decodeHeaderReference(std::span<const uint8_t> cwtBytes);

}  // namespace catapult::internal
