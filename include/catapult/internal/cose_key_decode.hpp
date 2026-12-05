/**
 * @file cose_key_decode.hpp
 * @brief COSE_Key decoding over the allocation-free strict CBOR reader.
 *
 * `CosePublicKey::decode` applies one fixed strictness policy. Keys embedded
 * in other structures (a token's `cnf` claim, a DPoP proof's `kccs` header)
 * follow the rules of the structure that carries them, so these entry
 * points take the policy, or skip validation when the caller has already
 * validated the enclosing item.
 */

#pragma once

#include <cstdint>
#include <span>

#include "catapult/cose_key.hpp"
#include "catapult/internal/cbor_options.hpp"
#include "catapult/internal/cbor_reader.hpp"

namespace catapult::internal {

/// Validate `cbor` with `opts` (throws `InvalidCborError`), then parse it as
/// a COSE_Key (throws `InvalidClaimValueError`).
CosePublicKey decodeCoseKey(std::span<const uint8_t> cbor,
                            const StrictCborOptions& opts);

/// Read the next item of `r` as a COSE_Key. The bytes must already have
/// passed `checkStrict`; only the COSE_Key rules are applied here.
CosePublicKey readCoseKey(CborReader& r);

}  // namespace catapult::internal
