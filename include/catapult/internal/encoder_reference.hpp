/**
 * @file encoder_reference.hpp
 * @brief The libcbor-based CWT encoder, for tests and fuzzing only.
 *
 * `encodeClaims` and the issue functions write CBOR with
 * internal::CborWriter. These are the encoder they replaced, built on a
 * libcbor tree, kept so the two can be checked for byte-identical output
 * (tests/claims_encoder_diff.cpp and the fuzz_claims_decoder target). Not
 * for production use.
 *
 * Defined only when catapult is built with CATAPULT_REFERENCE_DECODERS (the
 * default for a top-level build, where the tests are; off as a subproject).
 */

#pragma once

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/token.hpp"

namespace catapult::internal {

/// `encodeClaims` with the reference encoder.
std::vector<uint8_t> encodeClaimsReference(const CatToken& claims);

/// `issueCwt` with the reference encoder and Sig_structure builders.
std::vector<uint8_t> issueCwtReference(const CatToken& claims,
                                       const CryptographicAlgorithm& key,
                                       const CwtIssueOptions& options = {});

/// `issueCwtBase64` with the reference encoder.
std::string issueCwtBase64Reference(const CatToken& claims,
                                    const CryptographicAlgorithm& key,
                                    const CwtIssueOptions& options = {});

/// `issueMultiSignedCwt` with the reference encoder.
std::vector<uint8_t> issueMultiSignedCwtReference(
    const CatToken& claims,
    const std::vector<std::reference_wrapper<const CryptographicAlgorithm>>&
        keys,
    const CwtIssueOptions& options = {});

/// The libcbor Sig_structure / MAC_structure builders behind
/// `createCoseSign1Input`, `createCoseSignInput` and `createCoseMac0Input`.
std::vector<uint8_t> createCoseSign1InputReference(
    std::span<const uint8_t> protectedHeader, std::span<const uint8_t> payload,
    std::span<const uint8_t> externalAAD = {});

std::vector<uint8_t> createCoseSignInputReference(
    std::span<const uint8_t> bodyProtectedHeader,
    std::span<const uint8_t> signatureProtectedHeader,
    std::span<const uint8_t> externalAAD, std::span<const uint8_t> payload);

std::vector<uint8_t> createCoseMac0InputReference(
    std::span<const uint8_t> protectedHeader, std::span<const uint8_t> payload,
    std::span<const uint8_t> externalAAD = {});

}  // namespace catapult::internal
