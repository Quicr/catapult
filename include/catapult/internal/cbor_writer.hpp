#pragma once

// Minimal append-only CBOR writer for structures whose exact bytes matter:
// RFC 9679 COSE Key Thumbprint input, DPoP proof headers / payloads and
// COSE Sig_structure, CWT claim sets and COSE messages. Every head and float
// is emitted in preferred (shortest) form and callers are responsible for
// writing map entries in RFC 8949 §4.2.1 deterministic key order. No
// allocation beyond the output vector.

#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace catapult::internal {

class CborWriter {
 public:
  enum Major : uint8_t {
    kUint = 0,
    kNegint = 1,
    kBytes = 2,
    kText = 3,
    kArray = 4,
    kMap = 5,
    kTag = 6,
    kSimple = 7,
  };

  CborWriter() = default;
  explicit CborWriter(std::size_t reserve) { out_.reserve(reserve); }

  void head(Major major, uint64_t value) {
    std::array<uint8_t, kMaxHeadSize> buf;
    const std::size_t n = encodeHead(major, value, buf);
    out_.insert(out_.end(), buf.begin(), buf.begin() + n);
  }

  static constexpr std::size_t kMaxHeadSize = 9;

  // The head head() writes for (major, value), into `buf`. Returns its size.
  static std::size_t encodeHead(Major major, uint64_t value,
                                std::span<uint8_t, kMaxHeadSize> buf) noexcept {
    const auto m = static_cast<uint8_t>(major << 5);
    if (value < 24) {
      buf[0] = static_cast<uint8_t>(m | value);
      return 1;
    }
    std::size_t width;
    if (value <= 0xFF) {
      buf[0] = static_cast<uint8_t>(m | 24);
      width = 1;
    } else if (value <= 0xFFFF) {
      buf[0] = static_cast<uint8_t>(m | 25);
      width = 2;
    } else if (value <= 0xFFFFFFFFull) {
      buf[0] = static_cast<uint8_t>(m | 26);
      width = 4;
    } else {
      buf[0] = static_cast<uint8_t>(m | 27);
      width = 8;
    }
    for (std::size_t i = 0; i < width; ++i) {
      buf[1 + i] = static_cast<uint8_t>(value >> (8 * (width - 1 - i)));
    }
    return 1 + width;
  }

  // The head integer() writes for `v`.
  static std::size_t encodeInteger(
      int64_t v, std::span<uint8_t, kMaxHeadSize> buf) noexcept {
    return v >= 0 ? encodeHead(kUint, static_cast<uint64_t>(v), buf)
                  : encodeHead(kNegint, static_cast<uint64_t>(-(v + 1)), buf);
  }

  void integer(int64_t v) {
    // -1 - v (in encodeInteger) cannot overflow, even for INT64_MIN.
    std::array<uint8_t, kMaxHeadSize> buf;
    const std::size_t n = encodeInteger(v, buf);
    out_.insert(out_.end(), buf.begin(), buf.begin() + n);
  }

  void bytes(std::span<const uint8_t> b) {
    head(kBytes, b.size());
    out_.insert(out_.end(), b.begin(), b.end());
  }

  void text(std::string_view s) {
    head(kText, s.size());
    out_.insert(out_.end(), s.begin(), s.end());
  }

  void array(std::size_t n) { head(kArray, n); }
  void map(std::size_t n) { head(kMap, n); }
  void tag(uint64_t t) { head(kTag, t); }
  void null() { out_.push_back(0xF6); }
  void boolean(bool b) { out_.push_back(b ? 0xF5 : 0xF4); }

  // RFC 8949 §4.2.1 preferred serialization: the shortest of half, single
  // or double that holds `v` exactly. NaN is written as the double
  // 0x7FF8000000000000, whatever its payload.
  void preferredFloat(double v) {
    const auto f = static_cast<float>(v);
    if (!std::isnan(v) && static_cast<double>(f) == v) {
      if (const auto h = exactHalf(f)) {
        out_.push_back(0xF9);
        putBigEndian(*h, 2);
      } else {
        out_.push_back(0xFA);
        putBigEndian(std::bit_cast<uint32_t>(f), 4);
      }
      return;
    }
    out_.push_back(0xFB);
    putBigEndian(
        std::isnan(v) ? 0x7FF8000000000000ull : std::bit_cast<uint64_t>(v), 8);
  }

  // The binary16 bits of `f` when it is exactly representable as one
  // (infinities included, NaN not).
  static std::optional<uint16_t> exactHalf(float f) noexcept {
    const auto bits = std::bit_cast<uint32_t>(f);
    const auto sign = static_cast<uint16_t>((bits >> 16) & 0x8000u);
    const uint32_t exp = (bits >> 23) & 0xFFu;
    const uint32_t mant = bits & 0x7FFFFFu;
    if (exp == 0xFF) {
      if (mant != 0) return std::nullopt;  // NaN
      return static_cast<uint16_t>(sign | 0x7C00u);
    }
    if (exp == 0) {
      // Zero; a binary32 subnormal is far below the smallest half.
      if (mant != 0) return std::nullopt;
      return sign;
    }
    const int e = static_cast<int>(exp) - 127;
    if (e > 15 || e < -24) return std::nullopt;
    if (e >= -14) {  // half normal: 10 fraction bits
      if ((mant & 0x1FFFu) != 0) return std::nullopt;
      return static_cast<uint16_t>(
          sign | (static_cast<uint32_t>(e + 15) << 10) | (mant >> 13));
    }
    // Half subnormal: the value in units of 2^-24, implicit bit included.
    const uint32_t full = 0x800000u | mant;
    const int shift = -e - 1;  // 14..23
    if ((full & ((1u << shift) - 1)) != 0) return std::nullopt;
    return static_cast<uint16_t>(sign | (full >> shift));
  }

  // Append already-encoded CBOR verbatim.
  void raw(std::span<const uint8_t> encoded) {
    out_.insert(out_.end(), encoded.begin(), encoded.end());
  }

  [[nodiscard]] const std::vector<uint8_t>& data() const noexcept {
    return out_;
  }
  [[nodiscard]] std::size_t size() const noexcept { return out_.size(); }
  void reserve(std::size_t n) { out_.reserve(n); }

  // For a container whose head is written after its contents: overwrite
  // one byte already written, or drop everything from `n` on.
  void patch(std::size_t at, uint8_t byte) { out_.at(at) = byte; }
  void truncate(std::size_t n) {
    if (n < out_.size()) out_.resize(n);
  }
  [[nodiscard]] std::vector<uint8_t> take() noexcept { return std::move(out_); }

 private:
  void putBigEndian(uint64_t v, int n) {
    for (int i = n - 1; i >= 0; --i) {
      out_.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
  }

  std::vector<uint8_t> out_;
};

}  // namespace catapult::internal
