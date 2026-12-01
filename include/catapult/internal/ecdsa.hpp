#pragma once

#include <cstdint>
#include <span>

namespace catapult::internal {

/// Rewrite a raw ECDSA signature `r || s` (P-256: 64 bytes, P-384: 96) so
/// that s <= n/2. (r, s) and (r, n - s) are both valid, so leaving the
/// choice to the signer makes signatures malleable; the library always
/// emits the low-S form.
void ecdsaNormalizeLowS(std::span<uint8_t> raw_signature);

}  // namespace catapult::internal
