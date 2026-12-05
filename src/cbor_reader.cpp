#include "catapult/internal/cbor_reader.hpp"

#include <array>
#include <cmath>
#include <cstring>
#include <limits>

#include "catapult/error.hpp"

namespace catapult::internal {

namespace {

uint64_t readBigEndian(const uint8_t* p, std::size_t n) noexcept {
  uint64_t v = 0;
  for (std::size_t i = 0; i < n; ++i) v = (v << 8) | p[i];
  return v;
}

double halfToDouble(uint16_t h) noexcept {
  const int exp = (h >> 10) & 0x1f;
  const int mant = h & 0x3ff;
  double v;
  if (exp == 0) {
    v = std::ldexp(static_cast<double>(mant), -24);
  } else if (exp == 31) {
    v = mant == 0 ? std::numeric_limits<double>::infinity()
                  : std::numeric_limits<double>::quiet_NaN();
  } else {
    v = std::ldexp(static_cast<double>(mant + 1024), exp - 25);
  }
  return (h & 0x8000) ? -v : v;
}

double floatFromBits(uint64_t bits, std::size_t width) noexcept {
  if (width == 2) return halfToDouble(static_cast<uint16_t>(bits));
  if (width == 4) {
    float f;
    const auto b = static_cast<uint32_t>(bits);
    std::memcpy(&f, &b, sizeof(f));
    return static_cast<double>(f);
  }
  double d;
  std::memcpy(&d, &bits, sizeof(d));
  return d;
}

// Width of a head's argument for additional info 24..27; 0 otherwise.
std::size_t argWidth(uint8_t info) noexcept {
  switch (info) {
    case 24:
      return 1;
    case 25:
      return 2;
    case 26:
      return 4;
    case 27:
      return 8;
    default:
      return 0;
  }
}

const char* badArgWidth(uint8_t info) noexcept {
  return info == 31 ? "Indefinite-length CBOR item is not canonical"
                    : "Reserved additional-info in CBOR head";
}

// A map key, compared by value: integers by sign and magnitude, strings by
// type and content, anything else by its encoding. Views into the input.
struct KeyRef {
  char kind;  // 'u' 'n' 'b' 't' 'x'
  uint64_t value;
  const uint8_t* data;
  std::size_t size;
  const uint8_t* raw;  ///< the key's full encoding, for order checks
  std::size_t raw_size;

  bool sameAs(const KeyRef& o) const noexcept {
    if (kind != o.kind) return false;
    if (kind == 'u' || kind == 'n') return value == o.value;
    return size == o.size && std::memcmp(data, o.data, size) == 0;
  }
};

// Every check returns false on the first violation and leaves its reason
// in `err`, so a rejection costs neither an allocation nor an exception.
struct Validator {
  // A constructor, not aggregate initialization: that would zero all of
  // `keys` (12 KB) on every call. Only keys[0, live_keys) is ever read,
  // and each entry is written before it is.
  Validator(const uint8_t* begin, const uint8_t* stop,
            const StrictCborOptions& options) noexcept
      : p(begin), end(stop), opts(options) {}

  const uint8_t* p;
  const uint8_t* end;
  const StrictCborOptions& opts;
  std::array<KeyRef, kMaxLiveMapKeys> keys;
  std::size_t live_keys = 0;
  const char* err = nullptr;

  std::size_t remaining() const noexcept {
    return static_cast<std::size_t>(end - p);
  }

  bool fail(const char* why) noexcept {
    err = why;
    return false;
  }

  bool checkNegint(uint64_t magnitude) noexcept {
    if (opts.require_int64_range &&
        magnitude > static_cast<uint64_t>(INT64_MAX)) {
      return fail("Negative integer below -2^63");
    }
    return true;
  }

  bool checkText(const uint8_t* data, std::size_t size) noexcept {
    if (opts.require_valid_utf8 && !isValidUtf8({data, size})) {
      return fail("Text string is not valid UTF-8");
    }
    return true;
  }

  // Reads a head; returns major type, additional info and argument.
  bool head(uint8_t& major, uint8_t& info, uint64_t& arg) noexcept {
    if (p >= end) return fail("Truncated CBOR head");
    const uint8_t initial = *p++;
    major = initial >> 5;
    info = initial & 0x1f;
    if (major == 7) return true;  // simple values and floats: caller reads
    if (info <= 23) {
      arg = info;
      return true;
    }
    const std::size_t n = argWidth(info);
    if (n == 0) return fail(badArgWidth(info));
    if (remaining() < n) return fail("Truncated CBOR length field");
    arg = readBigEndian(p, n);
    p += n;
    if (opts.require_shortest_integer) {
      const bool longer = (n == 1 && arg < 24) || (n == 2 && arg <= 0xFF) ||
                          (n == 4 && arg <= 0xFFFF) ||
                          (n == 8 && arg <= 0xFFFFFFFFull);
      if (longer) {
        return fail("CBOR head not in shortest form (RFC 8949 §4.2.1)");
      }
    }
    return true;
  }

  bool simpleOrFloat(uint8_t info) noexcept {
    if (info <= 23) {
      if (info < 20) return fail("Unassigned CBOR simple value");
      if (info == 23 && opts.forbid_undefined) {
        return fail("CBOR 'undefined' is not permitted");
      }
      return true;
    }
    if (info == 31) {
      return fail("Indefinite-length break outside container");
    }
    if (info > 27) return fail("Reserved additional-info in CBOR head");
    const std::size_t n = argWidth(info);
    if (remaining() < n) {
      return fail("Truncated CBOR float/simple payload");
    }
    if (n == 1) return fail("Unsupported CBOR simple value");
    const uint64_t bits = readBigEndian(p, n);
    p += n;
    const double v = floatFromBits(bits, n);
    if (std::isnan(v)) return fail("NaN not permitted in strict CBOR");
    if (v == 0.0 && std::signbit(v)) {
      return fail("Negative zero not permitted in strict CBOR");
    }
    if (opts.require_preferred_floats && n >= 4) {
      const bool shorter_fits =
          n == 4 ? fitsHalfFloat(static_cast<float>(v))
                 : static_cast<double>(static_cast<float>(v)) == v;
      if (shorter_fits) {
        return fail(
            "CBOR float not in preferred serialization (RFC 8949 §4.2.1)");
      }
    }
    return true;
  }

  bool item(std::size_t depth) noexcept {
    if (depth > opts.max_depth) {
      return fail("CBOR nesting depth exceeds strict limit");
    }
    uint8_t major, info;
    uint64_t arg = 0;
    if (!head(major, info, arg)) return false;
    switch (major) {
      case 0:
        return true;
      case 1:
        return checkNegint(arg);
      case 2:
      case 3:
        if (arg > opts.max_bytes || arg > remaining()) {
          return fail(
              "CBOR bytestring/textstring length exceeds remaining input");
        }
        if (major == 3 && !checkText(p, static_cast<std::size_t>(arg))) {
          return false;
        }
        p += arg;
        return true;
      case 4:
        if (arg > opts.max_bytes || arg > remaining()) {
          return fail("CBOR array/map declared count exceeds remaining input");
        }
        for (uint64_t i = 0; i < arg; ++i) {
          if (!item(depth + 1)) return false;
        }
        return true;
      case 5:
        return map(arg, depth);
      case 6:
        if (opts.forbid_unrecognized_tags && !opts.isTagAllowed(arg)) {
          return fail("Unrecognized CBOR tag in strict input");
        }
        return item(depth + 1);
      default:
        return simpleOrFloat(info);
    }
  }

  bool map(uint64_t pairs, std::size_t depth) noexcept {
    if (pairs > opts.max_bytes || pairs * 2 > remaining()) {
      return fail("CBOR array/map declared count exceeds remaining input");
    }
    const std::size_t first = live_keys;
    for (uint64_t i = 0; i < pairs; ++i) {
      KeyRef k;
      if (!key(depth + 1, k)) return false;
      if (opts.forbid_duplicate_map_keys) {
        for (std::size_t j = first; j < live_keys; ++j) {
          if (keys[j].sameAs(k)) return fail("Duplicate CBOR map key");
        }
      }
      if (opts.require_canonical_map_order && live_keys > first) {
        const KeyRef& prev = keys[live_keys - 1];
        const bool less = prev.raw_size != k.raw_size
                              ? prev.raw_size < k.raw_size
                              : std::memcmp(prev.raw, k.raw, k.raw_size) < 0;
        if (!less) {
          return fail(
              "Map keys not in canonical length-first order "
              "(RFC 8949 §4.2.3)");
        }
      }
      if (live_keys == keys.size()) return fail("Too many CBOR map keys");
      keys[live_keys++] = k;
      if (!item(depth + 1)) return false;  // value
    }
    live_keys = first;  // this map's keys are done
    return true;
  }

  bool key(std::size_t depth, KeyRef& k) noexcept {
    const uint8_t* start = p;
    k = KeyRef{};
    if (p < end) {
      const uint8_t major = *p >> 5;
      if (major <= 3) {
        uint8_t m, info;
        uint64_t arg = 0;
        if (depth > opts.max_depth) {
          return fail("CBOR nesting depth exceeds strict limit");
        }
        if (!head(m, info, arg)) return false;
        if (m <= 1) {
          if (m == 1 && !checkNegint(arg)) return false;
          k.kind = m == 0 ? 'u' : 'n';
          k.value = arg;
        } else {
          if (arg > opts.max_bytes || arg > remaining()) {
            return fail(
                "CBOR bytestring/textstring length exceeds remaining input");
          }
          if (m == 3 && !checkText(p, static_cast<std::size_t>(arg))) {
            return false;
          }
          k.kind = m == 2 ? 'b' : 't';
          k.data = p;
          k.size = static_cast<std::size_t>(arg);
          p += arg;
        }
        k.raw = start;
        k.raw_size = static_cast<std::size_t>(p - start);
        return true;
      }
    }
    if (opts.strict_map_keys) {
      return fail("CBOR map key must be an integer, text or byte string");
    }
    if (!item(depth)) return false;
    k.kind = 'x';
    k.data = start;
    k.size = static_cast<std::size_t>(p - start);
    k.raw = start;
    k.raw_size = k.size;
    return true;
  }
};

}  // namespace

const char* checkStrict(std::span<const uint8_t> data,
                        const StrictCborOptions& opts) noexcept {
  if (data.empty()) return "Empty CBOR input";
  if (data.size() > opts.max_bytes) {
    return "CBOR input exceeds strict size limit";
  }
  Validator v{data.data(), data.data() + data.size(), opts};
  if (!v.item(0)) return v.err;
  if (v.p != v.end) return "Trailing bytes after CBOR root item";
  return nullptr;
}

void validateStrict(std::span<const uint8_t> data,
                    const StrictCborOptions& opts) {
  if (const char* why = checkStrict(data, opts)) throw InvalidCborError(why);
}

// ---------------------------------------------------------------------------
// CborReader
// ---------------------------------------------------------------------------

CborReader::Head CborReader::peekHead() const {
  if (p_ >= end_) throw InvalidCborError("Truncated CBOR head");
  Head h{static_cast<uint8_t>(*p_ >> 5), static_cast<uint8_t>(*p_ & 0x1f), 0,
         1};
  if (h.info <= 23) {
    h.arg = h.info;
    return h;
  }
  const std::size_t n = argWidth(h.info);
  if (n == 0) throw InvalidCborError(badArgWidth(h.info));
  if (static_cast<std::size_t>(end_ - p_) < 1 + n) {
    throw InvalidCborError("Truncated CBOR length field");
  }
  h.arg = readBigEndian(p_ + 1, n);
  h.size = 1 + n;
  return h;
}

CborType CborReader::peekType() const {
  const Head h = peekHead();
  switch (h.major) {
    case 0:
      return CborType::Uint;
    case 1:
      return CborType::Negint;
    case 2:
      return CborType::Bytes;
    case 3:
      return CborType::Text;
    case 4:
      return CborType::Array;
    case 5:
      return CborType::Map;
    case 6:
      return CborType::Tag;
    default:
      return h.info >= 25 && h.info <= 27 ? CborType::Float : CborType::Simple;
  }
}

CborReader::Head CborReader::take(uint8_t major) {
  const Head h = peekHead();
  if (h.major != major) throw InvalidCborError("Unexpected CBOR type");
  p_ += h.size;
  return h;
}

uint64_t CborReader::readUint() { return take(0).arg; }

int64_t CborReader::readInt() {
  const Head h = peekHead();
  if (h.major > 1) throw InvalidCborError("Unexpected CBOR type");
  if (h.arg > static_cast<uint64_t>(INT64_MAX)) {
    throw InvalidCborError("CBOR integer out of int64 range");
  }
  p_ += h.size;
  const auto v = static_cast<int64_t>(h.arg);
  return h.major == 0 ? v : -1 - v;
}

std::span<const uint8_t> CborReader::readBytes() {
  const Head h = take(2);
  if (h.arg > static_cast<uint64_t>(end_ - p_)) {
    throw InvalidCborError("Truncated CBOR byte string");
  }
  std::span<const uint8_t> out(p_, static_cast<std::size_t>(h.arg));
  p_ += h.arg;
  return out;
}

std::string_view CborReader::readText() {
  const Head h = take(3);
  if (h.arg > static_cast<uint64_t>(end_ - p_)) {
    throw InvalidCborError("Truncated CBOR text string");
  }
  std::string_view out(reinterpret_cast<const char*>(p_),
                       static_cast<std::size_t>(h.arg));
  p_ += h.arg;
  return out;
}

std::size_t CborReader::readArrayHeader() {
  return static_cast<std::size_t>(take(4).arg);
}

std::size_t CborReader::readMapHeader() {
  return static_cast<std::size_t>(take(5).arg);
}

uint64_t CborReader::readTag() { return take(6).arg; }

bool CborReader::readBool() {
  const Head h = peekHead();
  if (h.major != 7 || (h.info != 20 && h.info != 21)) {
    throw InvalidCborError("Unexpected CBOR type");
  }
  p_ += 1;
  return h.info == 21;
}

bool CborReader::tryReadNull() {
  if (p_ < end_ && *p_ == 0xf6) {
    ++p_;
    return true;
  }
  return false;
}

double CborReader::readFloat() {
  const Head h = peekHead();
  if (h.major != 7 || h.info < 25 || h.info > 27) {
    throw InvalidCborError("Unexpected CBOR type");
  }
  p_ += h.size;
  return floatFromBits(h.arg, h.size - 1);
}

void CborReader::skipOne(std::size_t depth) {
  if (depth > kMaxCborDepth) {
    throw InvalidCborError("CBOR nesting depth exceeds strict limit");
  }
  const Head h = peekHead();
  p_ += h.size;
  switch (h.major) {
    case 2:
    case 3:
      if (h.arg > static_cast<uint64_t>(end_ - p_)) {
        throw InvalidCborError("Truncated CBOR string");
      }
      p_ += h.arg;
      return;
    case 4:
      for (uint64_t i = 0; i < h.arg; ++i) skipOne(depth + 1);
      return;
    case 5:
      for (uint64_t i = 0; i < h.arg * 2; ++i) skipOne(depth + 1);
      return;
    case 6:
      skipOne(depth + 1);
      return;
    default:
      return;  // integers, simple values and floats are all in the head
  }
}

void CborReader::skip() { skipOne(0); }

std::span<const uint8_t> CborReader::readRawItem() {
  const uint8_t* start = p_;
  skip();
  return {start, static_cast<std::size_t>(p_ - start)};
}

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

}  // namespace catapult::internal
