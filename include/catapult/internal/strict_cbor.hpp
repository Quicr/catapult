/**
 * @file strict_cbor.hpp
 * @brief Strict CBOR loader for security-critical parse paths.
 *
 * CTA-5007-B §4.5 and RFC 8949 §4.2 (Core Deterministic Encoding) require
 * relays to reject non-canonical CBOR: non-shortest integer encodings,
 * indefinite-length items, duplicate map keys, trailing bytes after the
 * root item, and improper tags. libcbor's default DOM loader silently
 * tolerates several of these. This wrapper enforces the checks before
 * a decoded value is handed to downstream claim parsers.
 *
 * The wrapper does not (yet) replace libcbor as the underlying parser;
 * it adds a post-parse validation pass and rejects inputs that would
 * otherwise sneak through. Task #19 will thread ParseLimits through
 * every decoder so limits are configurable rather than compiled in.
 */

#pragma once

#include <cbor.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>
#include <vector>

#include "catapult/error.hpp"
#include "catapult/internal/cbor_options.hpp"
#include "catapult/internal/cbor_owned.hpp"
#include "catapult/internal/parse_limits.hpp"

namespace catapult::internal {

/**
 * @brief Load a CBOR item and validate it against strict rules.
 *
 * @param data   Input bytes (must be fully consumed by a single CBOR item).
 * @param opts   Strictness options.
 * @return Owning CBOR item.
 *
 * @throws InvalidCborError if the input is not well-formed, has trailing
 *   bytes, uses indefinite-length forms, contains duplicate map keys,
 *   nests deeper than allowed, or carries an unrecognized tag.
 */
CborItemPtr loadStrict(std::span<const uint8_t> data,
                       const StrictCborOptions& opts = {});

/**
 * @brief Result of loading an outer COSE envelope under strict rules.
 *
 * `tag` carries the outer COSE tag value if the envelope was tagged; the
 * caller uses it to enforce tag/structure agreement (e.g. Sign1 ↔ 18,
 * Mac0 ↔ 17, Sign ↔ 98). `item` owns the inner item that was inside the
 * tag (if any) — always the array that carries the COSE members.
 */
struct StrictCoseEnvelope {
  CborItemPtr item;
  std::optional<uint64_t> tag;
};

/**
 * @brief Load an outer COSE envelope through the strict loader.
 *
 * Applies the same well-formedness, canonical-encoding, and size checks
 * as `loadStrict` to the entire outer COSE byte stream, whitelisting the
 * COSE tags the caller expects (18 for COSE_Sign1, 17 for COSE_Mac0, 16
 * for COSE_Encrypt0, 98 for COSE_Sign). All non-tag strict checks — no
 * indefinite-length forms, no duplicate map keys, no trailing bytes, no
 * unshortest integers — still apply. Also peels the tag so the caller
 * uniformly sees the inner CBOR array.
 *
 * @throws InvalidCborError if the envelope is malformed or its outer tag
 *   is not in `allowed_tags`.
 */
StrictCoseEnvelope loadStrictCoseEnvelope(
    std::span<const uint8_t> data,
    std::initializer_list<uint64_t> allowed_tags);

/// As above with prepared options whose `allowed_tags` already holds the
/// accepted outer tags, so hot paths can keep them in a static and skip
/// building the list on every call.
StrictCoseEnvelope loadStrictCoseEnvelope(std::span<const uint8_t> data,
                                          const StrictCborOptions& opts);

/**
 * @brief Recursively sort the pairs of every map in a CBOR tree so that the
 *   serialized form satisfies RFC 8949 §4.2.3 "length-first" ordering.
 *
 * Rationale: catapult stores several claim maps in std::unordered_map, whose
 * iteration order is nondeterministic, and libcbor's cbor_map_add preserves
 * insertion order. Without this pass the encoder would emit tokens that the
 * strict loader (loadStrict) itself would reject on round-trip.
 *
 * The reorder is in-place. Duplicate keys are not resolved here; loadStrict
 * catches them separately.
 */
void canonicalizeMapOrder(cbor_item_t* item);

/// Build a CBOR float in preferred serialization: the shortest of half,
/// single or double that represents `value` exactly.
CborItemPtr buildPreferredFloat(double value);

}  // namespace catapult::internal
