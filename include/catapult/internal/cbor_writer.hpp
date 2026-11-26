#pragma once

// Minimal append-only CBOR writer for structures whose exact bytes matter:
// RFC 9679 COSE Key Thumbprint input, DPoP proof headers / payloads and
// COSE Sig_structure. Every head is emitted in preferred (shortest) form and
// callers are responsible for writing map entries in RFC 8949 §4.2.1
// deterministic key order. No allocation beyond the output vector.

#include <cstddef>
#include <cstdint>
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
    const auto m = static_cast<uint8_t>(major << 5);
    if (value < 24) {
      out_.push_back(static_cast<uint8_t>(m | value));
    } else if (value <= 0xFF) {
      out_.push_back(static_cast<uint8_t>(m | 24));
      out_.push_back(static_cast<uint8_t>(value));
    } else if (value <= 0xFFFF) {
      out_.push_back(static_cast<uint8_t>(m | 25));
      putBigEndian(value, 2);
    } else if (value <= 0xFFFFFFFFull) {
      out_.push_back(static_cast<uint8_t>(m | 26));
      putBigEndian(value, 4);
    } else {
      out_.push_back(static_cast<uint8_t>(m | 27));
      putBigEndian(value, 8);
    }
  }

  void integer(int64_t v) {
    if (v >= 0) {
      head(kUint, static_cast<uint64_t>(v));
    } else {
      // -1 - v without overflowing for INT64_MIN.
      head(kNegint, static_cast<uint64_t>(-(v + 1)));
    }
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

  // Append already-encoded CBOR verbatim.
  void raw(std::span<const uint8_t> encoded) {
    out_.insert(out_.end(), encoded.begin(), encoded.end());
  }

  [[nodiscard]] const std::vector<uint8_t>& data() const noexcept {
    return out_;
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
