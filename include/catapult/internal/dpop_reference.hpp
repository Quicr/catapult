/**
 * @file dpop_reference.hpp
 * @brief The libcbor-based DPoP proof and COSE_Key decoders, for tests and
 *        fuzzing only.
 *
 * `DpopProof::parse` and `CosePublicKey::decode` read validated bytes in
 * place. These are the previous decoders, built on a libcbor tree, kept so
 * the two can be checked against each other (tests/dpop_parse_diff.cpp and
 * the fuzz_dpop_parse_diff target). Not for production use.
 *
 * Defined only when catapult is built with CATAPULT_REFERENCE_DECODERS.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "catapult/cose_key.hpp"
#include "catapult/internal/strict_cbor.hpp"

namespace catapult::internal {

/// Everything `DpopProof::parse` extracts, as plain values.
struct DpopProofFields {
  int64_t alg = 0;
  CosePublicKey key;
  std::vector<uint8_t> cti;
  int64_t iat = 0;
  int action = 0;
  std::optional<std::vector<std::vector<uint8_t>>> track_namespace;
  std::optional<std::vector<uint8_t>> track_name;
  std::vector<uint8_t> ath;
  std::vector<uint8_t> to_be_signed;
  std::vector<uint8_t> signature;

  bool operator==(const DpopProofFields&) const = default;
};

/// Same contract as `DpopProof::parse`.
DpopProofFields parseDpopProofReference(std::span<const uint8_t> wire,
                                        std::size_t max_bytes = 4096);

/// Same contract as `decodeCoseKey`: `loadStrict(cbor, opts)`, then the
/// COSE_Key rules.
CosePublicKey decodeCoseKeyReference(std::span<const uint8_t> cbor,
                                     const StrictCborOptions& opts);

/// Same contract as `CosePublicKey::decode`.
CosePublicKey decodeCoseKeyReference(std::span<const uint8_t> cbor);

/// The COSE_Key rules applied to an item `loadStrict` already loaded, for
/// the other reference decoders.
CosePublicKey coseKeyFromItemReference(const cbor_item_t* item);

}  // namespace catapult::internal
