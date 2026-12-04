#include "catapult/internal/strict_cbor.hpp"

#include <cbor.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "catapult/error.hpp"

namespace catapult::internal {

namespace {

// Identity of a map key by value: integers by sign and magnitude, definite
// strings by major type and content, anything else by its serialisation.
std::string decodedKeyIdentity(cbor_item_t* key,
                               const std::vector<uint8_t>& serialized) {
  std::string id;
  if (cbor_isa_uint(key) || cbor_isa_negint(key)) {
    id.push_back(cbor_isa_uint(key) ? 'u' : 'n');
    const uint64_t v = cbor_get_int(key);
    id.append(reinterpret_cast<const char*>(&v), sizeof(v));
  } else if (cbor_isa_bytestring(key) && cbor_bytestring_is_definite(key)) {
    id.push_back('b');
    id.append(reinterpret_cast<const char*>(cbor_bytestring_handle(key)),
              cbor_bytestring_length(key));
  } else if (cbor_isa_string(key) && cbor_string_is_definite(key)) {
    id.push_back('t');
    id.append(reinterpret_cast<const char*>(cbor_string_handle(key)),
              cbor_string_length(key));
  } else {
    id.push_back('x');
    id.append(serialized.begin(), serialized.end());
  }
  return id;
}

// RFC 8949 §4.2.1 "Preferred serialization": an unsigned integer MUST be
// encoded in the fewest bytes that can represent it. libcbor exposes the
// as-parsed width via cbor_int_get_width(); compare against the minimum
// width that would suffice for the value.
//
// The check applies uniformly to CBOR_TYPE_UINT and CBOR_TYPE_NEGINT since
// negative integers on the wire encode `(-n - 1)` as an unsigned value in
// the same major-type-1 width.
void checkShortestIntegerEncoding(cbor_item_t* item) {
  const uint64_t v = cbor_get_int(item);
  const cbor_int_width w = cbor_int_get_width(item);
  cbor_int_width minimal;
  if (v <= 23) {
    minimal = CBOR_INT_8;  // inline / 1-byte head
  } else if (v <= 0xFF) {
    minimal = CBOR_INT_8;
  } else if (v <= 0xFFFF) {
    minimal = CBOR_INT_16;
  } else if (v <= 0xFFFFFFFFULL) {
    minimal = CBOR_INT_32;
  } else {
    minimal = CBOR_INT_64;
  }
  // Inline (v<=23) is represented by libcbor as CBOR_INT_8 too, so any
  // narrower-than-minimal encoding is impossible; only wider is a bug.
  if (static_cast<int>(w) > static_cast<int>(minimal)) {
    throw InvalidCborError(
        "Integer not encoded in the shortest form (RFC 8949 §4.2.1)");
  }
}

// Recursively walk the DOM tree, enforcing:
//   - no indefinite-length containers,
//   - no unrecognized tag items,
//   - no duplicate map keys (byte-level comparison of the canonical
//     serialization of each key),
//   - nesting depth within limit.
//
// Duplicate detection reserialises each key and compares byte strings; this
// is O(n^2 * key_size) worst case but adequate for CAT payloads capped at
// 4 KiB. It intentionally does not depend on hashing to keep the check
// independent of libcbor's internal ordering.
void walk(cbor_item_t* item, const StrictCborOptions& opts, std::size_t depth) {
  if (!item) {
    throw InvalidCborError("Null CBOR item during strict validation");
  }
  if (depth > opts.max_depth) {
    throw InvalidCborError("CBOR nesting depth exceeds strict limit");
  }

  switch (cbor_typeof(item)) {
    case CBOR_TYPE_UINT:
    case CBOR_TYPE_NEGINT:
      if (opts.require_shortest_integer) {
        checkShortestIntegerEncoding(item);
      }
      if (opts.require_int64_range && cbor_isa_negint(item) &&
          cbor_get_int(item) >
              static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        throw InvalidCborError("Negative integer below -2^63");
      }
      return;

    case CBOR_TYPE_BYTESTRING:
      if (opts.require_definite_length && cbor_bytestring_is_indefinite(item)) {
        throw InvalidCborError("Indefinite-length bytestring is not canonical");
      }
      return;

    case CBOR_TYPE_STRING:
      if (opts.require_definite_length && cbor_string_is_indefinite(item)) {
        throw InvalidCborError("Indefinite-length string is not canonical");
      }
      if (opts.require_valid_utf8 && cbor_string_is_definite(item) &&
          !isValidUtf8({cbor_string_handle(item), cbor_string_length(item)})) {
        throw InvalidCborError("Text string is not valid UTF-8");
      }
      return;

    case CBOR_TYPE_ARRAY: {
      if (opts.require_definite_length && cbor_array_is_indefinite(item)) {
        throw InvalidCborError("Indefinite-length array is not canonical");
      }
      std::size_t n = cbor_array_size(item);
      cbor_item_t** items = cbor_array_handle(item);
      for (std::size_t i = 0; i < n; ++i) {
        walk(items[i], opts, depth + 1);
      }
      return;
    }

    case CBOR_TYPE_MAP: {
      if (opts.require_definite_length && cbor_map_is_indefinite(item)) {
        throw InvalidCborError("Indefinite-length map is not canonical");
      }
      std::size_t n = cbor_map_size(item);
      cbor_pair* pairs = cbor_map_handle(item);

      // We serialise each key once and use it for three checks: recursive
      // walk (already done), duplicate detection, and canonical ordering
      // (RFC 8949 §4.2.3 "Length-first Core Deterministic Encoding":
      // shorter serialised key first; ties broken by bytewise lex order).
      const bool need_serialized =
          opts.forbid_duplicate_map_keys || opts.require_canonical_map_order;
      std::vector<std::vector<uint8_t>> keySerializations;
      if (need_serialized) {
        keySerializations.reserve(n);
      }
      std::set<std::string> seenKeys;

      auto lengthFirstLess = [](const std::vector<uint8_t>& a,
                                const std::vector<uint8_t>& b) {
        if (a.size() != b.size()) return a.size() < b.size();
        return std::lexicographical_compare(a.begin(), a.end(), b.begin(),
                                            b.end());
      };

      for (std::size_t i = 0; i < n; ++i) {
        if (opts.strict_map_keys) {
          const auto kt = cbor_typeof(pairs[i].key);
          if (kt != CBOR_TYPE_UINT && kt != CBOR_TYPE_NEGINT &&
              kt != CBOR_TYPE_BYTESTRING && kt != CBOR_TYPE_STRING) {
            throw InvalidCborError(
                "CBOR map key must be an integer, text or byte string");
          }
        }
        walk(pairs[i].key, opts, depth + 1);
        walk(pairs[i].value, opts, depth + 1);

        if (!need_serialized) continue;

        unsigned char* buf = nullptr;
        size_t buf_size = 0;
        size_t len = cbor_serialize_alloc(pairs[i].key, &buf, &buf_size);
        if (len == 0) {
          if (buf) free(buf);
          throw InvalidCborError("Failed to serialize map key");
        }
        std::vector<uint8_t> serialized(buf, buf + len);
        free(buf);

        // Duplicates are judged on the decoded key, not on libcbor's
        // re-serialisation: that keeps the wire integer width, so `1` and a
        // wide-encoded `1` would otherwise both be accepted and later
        // lookups would see whichever comes last. An ordered set keeps the
        // check O(n log n) with nothing for an attacker to collide.
        if (opts.forbid_duplicate_map_keys &&
            !seenKeys.insert(decodedKeyIdentity(pairs[i].key, serialized))
                 .second) {
          throw InvalidCborError("Duplicate CBOR map key");
        }
        if (opts.require_canonical_map_order && !keySerializations.empty()) {
          if (!lengthFirstLess(keySerializations.back(), serialized)) {
            throw InvalidCborError(
                "Map keys not in canonical length-first order "
                "(RFC 8949 §4.2.3)");
          }
        }
        keySerializations.push_back(std::move(serialized));
      }
      return;
    }

    case CBOR_TYPE_TAG: {
      const uint64_t tag = cbor_tag_value(item);
      if (opts.forbid_unrecognized_tags && !opts.isTagAllowed(tag)) {
        throw InvalidCborError("Unrecognized CBOR tag in strict input");
      }
      // cbor_tag_item returns a new reference; wrap it so the recursive
      // walk cannot leak on throw.
      CborItemPtr inner(cbor_tag_item(item));
      walk(inner.get(), opts, depth + 1);
      return;
    }

    case CBOR_TYPE_FLOAT_CTRL:
      // Bool / null / undefined / half/single/double float. Reject NaN
      // and negative zero here so downstream code cannot silently accept
      // them (RFC 8949 §4.2.2).
      if (cbor_float_ctrl_is_ctrl(item)) return;
      {
        double v = cbor_float_get_float(item);
        if (v != v) {  // NaN
          throw InvalidCborError("NaN not permitted in strict CBOR");
        }
        // -0.0 has the same value as 0.0 but a different bit pattern.
        if (v == 0.0 && std::signbit(v)) {
          throw InvalidCborError("Negative zero not permitted in strict CBOR");
        }
      }
      return;
  }
}

}  // namespace

// Recursively sort each map's pairs in place by their canonical
// serialization (RFC 8949 §4.2.3 length-first order). Called by encoders
// so that maps built from unordered containers still round-trip through
// loadStrict.
void canonicalizeMapOrder(cbor_item_t* item) {
  if (!item) return;
  switch (cbor_typeof(item)) {
    case CBOR_TYPE_ARRAY: {
      const std::size_t n = cbor_array_size(item);
      cbor_item_t** items = cbor_array_handle(item);
      for (std::size_t i = 0; i < n; ++i) {
        canonicalizeMapOrder(items[i]);
      }
      return;
    }
    case CBOR_TYPE_MAP: {
      const std::size_t n = cbor_map_size(item);
      cbor_pair* pairs = cbor_map_handle(item);
      for (std::size_t i = 0; i < n; ++i) {
        canonicalizeMapOrder(pairs[i].key);
        canonicalizeMapOrder(pairs[i].value);
      }
      // Serialize each key once so the sort compares stable byte strings.
      std::vector<std::pair<std::vector<uint8_t>, std::size_t>> keyed;
      keyed.reserve(n);
      for (std::size_t i = 0; i < n; ++i) {
        unsigned char* buf = nullptr;
        size_t buf_size = 0;
        size_t len = cbor_serialize_alloc(pairs[i].key, &buf, &buf_size);
        if (len == 0) {
          if (buf) free(buf);
          throw InvalidCborError(
              "Failed to serialize map key during canonicalization");
        }
        std::vector<uint8_t> serialized(buf, buf + len);
        free(buf);
        keyed.emplace_back(std::move(serialized), i);
      }
      std::stable_sort(keyed.begin(), keyed.end(),
                       [](const auto& a, const auto& b) {
                         const auto& ka = a.first;
                         const auto& kb = b.first;
                         if (ka.size() != kb.size()) {
                           return ka.size() < kb.size();
                         }
                         return std::lexicographical_compare(
                             ka.begin(), ka.end(), kb.begin(), kb.end());
                       });
      std::vector<cbor_pair> reordered(n);
      for (std::size_t i = 0; i < n; ++i) {
        reordered[i] = pairs[keyed[i].second];
      }
      for (std::size_t i = 0; i < n; ++i) {
        pairs[i] = reordered[i];
      }
      return;
    }
    case CBOR_TYPE_TAG: {
      // cbor_tag_item returns a new reference; balance it immediately.
      CborItemPtr inner(cbor_tag_item(item));
      canonicalizeMapOrder(inner.get());
      return;
    }
    default:
      return;
  }
}

StrictCoseEnvelope loadStrictCoseEnvelope(
    std::span<const uint8_t> data,
    std::initializer_list<uint64_t> allowed_tags) {
  StrictCborOptions opts = StrictCborOptions::signedTokenInput();
  // The outer COSE tag itself is legal only under this specific call, so
  // widen the allowlist to the caller's expected tag(s) — everything else
  // still falls under the strict-by-default policy.
  for (uint64_t t : allowed_tags) {
    opts.allowed_tags.push_back(t);
  }
  return loadStrictCoseEnvelope(data, opts);
}

StrictCoseEnvelope loadStrictCoseEnvelope(std::span<const uint8_t> data,
                                          const StrictCborOptions& opts) {
  CborItemPtr root = loadStrict(data, opts);

  StrictCoseEnvelope env;
  if (cbor_isa_tag(root.get())) {
    env.tag = cbor_tag_value(root.get());
    // cbor_tag_item returns a new (owned) reference; wrap it before
    // dropping the parent so ownership is single-rooted.
    CborItemPtr inner(cbor_tag_item(root.get()));
    env.item = std::move(inner);
  } else {
    env.item = std::move(root);
  }
  return env;
}

namespace {

// Wire-level pre-scan: walk each CBOR head and reject declared lengths that
// exceed what the remaining input can possibly hold.
//
// libcbor's `cbor_load` pre-allocates the storage for every array/map/string
// based on the length field parsed from the head byte(s), *before* the
// element/byte payload is consumed. A crafted 42-byte input carrying a head
// like `9a XX XX XX XX` (major type 4, 4-byte length prefix ~4 billion) will
// therefore cause a multi-GB allocation attempt that OOMs the process even
// though the wire encoding is nowhere near that size.
//
// The pre-scan below reads the CBOR wire encoding token by token (without
// allocating) and enforces:
//   - declared bytestring/string length must fit within remaining input,
//   - declared array/map length (number of items) must fit within remaining
//     input, using 1 byte as the theoretical minimum encoded size of an
//     element (map counts twice for key+value pairs),
//   - nesting depth is bounded before recursion is entered,
//   - indefinite-length forms are rejected up front (loadStrict already
//     rejects them post-parse, but doing it here lets us skip the eager
//     libcbor allocation entirely for such inputs).
//
// This is a fail-closed pre-check. Everything strictly checked post-parse
// (canonical integer form, duplicate keys, canonical map order, disallowed
// tags, NaN/negative-zero, etc.) still runs in `walk()` on the DOM.
struct PreScanCursor {
  const uint8_t* p;
  const uint8_t* end;
  std::size_t depth_limit;
  std::size_t max_bytes;
  bool shortest_heads;
  bool preferred_floats;
  bool forbid_undefined;
};

// Read a big-endian unsigned integer of `n` bytes from the cursor. Advances
// the cursor by `n`. Caller must have already checked `n` bytes are available.
uint64_t readBe(PreScanCursor& c, std::size_t n) {
  uint64_t v = 0;
  for (std::size_t i = 0; i < n; ++i) {
    v = (v << 8) | c.p[i];
  }
  c.p += n;
  return v;
}

void preScanOne(PreScanCursor& c, std::size_t depth) {
  if (depth > c.depth_limit) {
    throw InvalidCborError("CBOR nesting depth exceeds strict limit");
  }
  if (c.p >= c.end) {
    throw InvalidCborError("Truncated CBOR head");
  }
  const uint8_t initial = *c.p++;
  const uint8_t mt = (initial >> 5) & 0x07;
  const uint8_t ai = initial & 0x1F;

  auto readLen = [&](uint64_t& out) {
    if (ai <= 23) {
      out = ai;
      return;
    }
    std::size_t n = 0;
    switch (ai) {
      case 24:
        n = 1;
        break;
      case 25:
        n = 2;
        break;
      case 26:
        n = 4;
        break;
      case 27:
        n = 8;
        break;
      case 31:
        // Indefinite length — rejected by strict; the walk pass will fire
        // its own error message if a caller ever gets past pre-scan.
        throw InvalidCborError("Indefinite-length CBOR item is not canonical");
      default:
        throw InvalidCborError("Reserved additional-info in CBOR head");
    }
    if (static_cast<std::size_t>(c.end - c.p) < n) {
      throw InvalidCborError("Truncated CBOR length field");
    }
    out = readBe(c, n);
    // RFC 8949 §4.2.1: the argument must use the shortest head that can
    // hold it. Checked on the wire because libcbor normalises widths.
    if (c.shortest_heads) {
      const bool longer = (n == 1 && out < 24) || (n == 2 && out <= 0xFF) ||
                          (n == 4 && out <= 0xFFFF) ||
                          (n == 8 && out <= 0xFFFFFFFFull);
      if (longer) {
        throw InvalidCborError(
            "CBOR head not in shortest form (RFC 8949 §4.2.1)");
      }
    }
  };

  switch (mt) {
    case 0:  // unsigned int
    case 1:  // negative int
    {
      uint64_t v;
      readLen(v);
      return;
    }
    case 2:  // byte string
    case 3:  // text string
    {
      uint64_t len;
      readLen(len);
      // Declared byte length must fit within remaining input.
      if (len > c.max_bytes || len > static_cast<uint64_t>(c.end - c.p)) {
        throw InvalidCborError(
            "CBOR bytestring/textstring length exceeds remaining input");
      }
      c.p += static_cast<std::size_t>(len);
      return;
    }
    case 4:  // array
    case 5:  // map
    {
      uint64_t count;
      readLen(count);
      const std::size_t items = (mt == 5) ? 2 : 1;  // map pairs count twice
      // Each nested item is at least 1 byte on the wire (a smallest int is
      // one head byte). Reject counts that cannot possibly fit.
      const std::size_t remaining = static_cast<std::size_t>(c.end - c.p);
      if (count > c.max_bytes || count * items > remaining) {
        throw InvalidCborError(
            "CBOR array/map declared count exceeds remaining input");
      }
      const std::size_t total_items = static_cast<std::size_t>(count) * items;
      for (std::size_t i = 0; i < total_items; ++i) {
        preScanOne(c, depth + 1);
      }
      return;
    }
    case 6:  // tag
    {
      uint64_t tag;
      readLen(tag);
      preScanOne(c, depth + 1);
      return;
    }
    case 7:  // float / simple
    {
      // 20..22 are false / true / null; 23 is undefined; 0..19 are
      // unassigned simple values with no meaning in this profile.
      if (ai <= 23) {
        if (ai < 20) throw InvalidCborError("Unassigned CBOR simple value");
        if (ai == 23 && c.forbid_undefined) {
          throw InvalidCborError("CBOR 'undefined' is not permitted");
        }
        return;
      }
      std::size_t n = 0;
      switch (ai) {
        case 24:
          n = 1;
          break;
        case 25:
          n = 2;
          break;
        case 26:
          n = 4;
          break;
        case 27:
          n = 8;
          break;
        case 31:
          throw InvalidCborError("Indefinite-length break outside container");
        default:
          throw InvalidCborError("Reserved additional-info in CBOR head");
      }
      if (static_cast<std::size_t>(c.end - c.p) < n) {
        throw InvalidCborError("Truncated CBOR float/simple payload");
      }
      if (n == 1) {
        // Two-byte simple values below 32 are not well-formed (§3.3), and
        // the rest are unassigned.
        throw InvalidCborError("Unsupported CBOR simple value");
      }
      if (c.preferred_floats && n >= 4) {
        const uint64_t bits = readBe(c, n);
        bool shorter_fits = false;
        if (n == 4) {
          float f;
          const auto b32 = static_cast<uint32_t>(bits);
          std::memcpy(&f, &b32, sizeof(f));
          shorter_fits = !std::isnan(f) && fitsHalfFloat(f);
        } else {
          double d;
          std::memcpy(&d, &bits, sizeof(d));
          shorter_fits =
              !std::isnan(d) && static_cast<double>(static_cast<float>(d)) == d;
        }
        if (shorter_fits) {
          throw InvalidCborError(
              "CBOR float not in preferred serialization (RFC 8949 §4.2.1)");
        }
        return;
      }
      c.p += n;
      return;
    }
  }
}

void preScanStrict(std::span<const uint8_t> data,
                   const StrictCborOptions& opts) {
  PreScanCursor c{data.data(),
                  data.data() + data.size(),
                  opts.max_depth,
                  opts.max_bytes,
                  opts.require_shortest_integer,
                  opts.require_preferred_floats,
                  opts.forbid_undefined};
  preScanOne(c, 0);
  if (c.p != c.end) {
    throw InvalidCborError("Trailing bytes after CBOR root item");
  }
}

}  // namespace

bool isValidUtf8(std::span<const uint8_t> s) noexcept {
  std::size_t i = 0;
  const std::size_t n = s.size();
  while (i < n) {
    const uint8_t c = s[i];
    if (c < 0x80) {
      ++i;
      continue;
    }
    std::size_t len;
    uint32_t cp;
    if (c >= 0xC2 && c <= 0xDF) {
      len = 2;
      cp = c & 0x1Fu;
    } else if (c >= 0xE0 && c <= 0xEF) {
      len = 3;
      cp = c & 0x0Fu;
    } else if (c >= 0xF0 && c <= 0xF4) {
      len = 4;
      cp = c & 0x07u;
    } else {
      return false;  // continuation byte, overlong lead (C0/C1) or > F4
    }
    if (n - i < len) return false;
    for (std::size_t k = 1; k < len; ++k) {
      const uint8_t b = s[i + k];
      if ((b & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (b & 0x3Fu);
    }
    if (len == 3 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) {
      return false;  // overlong or a UTF-16 surrogate
    }
    if (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)) return false;
    i += len;
  }
  return true;
}

bool fitsHalfFloat(float f) noexcept {
  if (f == 0.0f || std::isinf(f)) return true;
  if (std::isnan(f)) return false;
  const float a = std::fabs(f);
  if (a > 65504.0f) return false;
  int e = 0;
  (void)std::frexp(a, &e);  // a = m * 2^e, m in [0.5, 1)
  // Half has 11 significant bits for normals (exponent >= -14) and a fixed
  // quantum of 2^-24 for subnormals.
  const float quantum =
      e >= -13 ? std::ldexp(1.0f, e - 11) : std::ldexp(1.0f, -24);
  return std::fmod(a, quantum) == 0.0f;
}

CborItemPtr buildPreferredFloat(double value) {
  const auto f = static_cast<float>(value);
  if (!std::isnan(value) && static_cast<double>(f) == value) {
    return checkedCborItem(fitsHalfFloat(f) ? cbor_build_float2(f)
                                            : cbor_build_float4(f));
  }
  return checkedCborItem(cbor_build_float8(value));
}

CborItemPtr loadStrict(std::span<const uint8_t> data,
                       const StrictCborOptions& opts) {
  if (data.empty()) {
    throw InvalidCborError("Empty CBOR input");
  }
  if (data.size() > opts.max_bytes) {
    throw InvalidCborError("CBOR input exceeds strict size limit");
  }

  // Pre-scan the wire encoding before handing bytes to libcbor. libcbor
  // allocates array/map/string storage from the wire-declared length
  // header before verifying enough payload bytes remain, so a small
  // crafted input can trigger a multi-GB allocation. The pre-scan
  // rejects such inputs before any allocation happens.
  preScanStrict(data, opts);

  cbor_load_result result{};
  auto item = cbor_load_owned(data.data(), data.size(), result);
  if (result.error.code != CBOR_ERR_NONE || !item) {
    throw InvalidCborError("Malformed CBOR input");
  }
  if (result.read != data.size()) {
    throw InvalidCborError("Trailing bytes after CBOR root item");
  }

  walk(item.get(), opts, 0);
  return item;
}

}  // namespace catapult::internal
