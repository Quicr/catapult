/**
 * @file cbor_reader.hpp
 * @brief Allocation-free strict CBOR validation and a zero-copy pull reader.
 *
 * The token hot path decodes in two passes over the caller's bytes:
 *
 *  1. `validateStrict()` checks the whole input against `StrictCborOptions`
 *     (well-formedness, definite lengths, depth, tags, duplicate keys,
 *     simple values, NaN / negative zero, and the optional encoding rules)
 *     in one walk, without allocating. It accepts exactly what the libcbor
 *     reference loader `loadStrict()` accepts; the differential fuzzer
 *     `fuzz_cbor_reader` holds it to that.
 *  2. `CborReader` then reads the validated bytes. Byte and text strings
 *     are views into the input, so nothing is copied or allocated.
 *
 * Keeping every security rule in pass 1 keeps the decoders in pass 2 small
 * and keeps the rules in one fuzzable place.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "catapult/internal/cbor_options.hpp"

namespace catapult::internal {

/// Map keys tracked at once (across nesting) for duplicate detection.
/// Inputs that need more are rejected rather than checked more slowly.
inline constexpr std::size_t kMaxLiveMapKeys = 256;

/// Check that `data` is exactly one CBOR item satisfying `opts`, without
/// allocating or throwing. Returns nullptr if it does, otherwise the first
/// violation (a static string).
const char* checkStrict(std::span<const uint8_t> data,
                        const StrictCborOptions& opts) noexcept;

/// checkStrict() that throws `InvalidCborError` on the first violation.
void validateStrict(std::span<const uint8_t> data,
                    const StrictCborOptions& opts);

enum class CborType : uint8_t {
  Uint,
  Negint,
  Bytes,
  Text,
  Array,
  Map,
  Tag,
  Simple,  ///< false, true, null, undefined
  Float,
};

/**
 * @brief Pull reader over CBOR that `validateStrict()` has accepted.
 *
 * Every read checks the type it expects and throws `InvalidCborError` when
 * the next item is something else, so a decoder never misreads a value.
 * Structural problems (truncation, bad heads) cannot occur on validated
 * input; they are still checked and throw rather than read out of bounds.
 */
class CborReader {
 public:
  explicit CborReader(std::span<const uint8_t> data) noexcept
      : begin_(data.data()), p_(data.data()), end_(data.data() + data.size()) {}

  [[nodiscard]] bool atEnd() const noexcept { return p_ == end_; }
  [[nodiscard]] std::size_t offset() const noexcept {
    return static_cast<std::size_t>(p_ - begin_);
  }
  /// Type of the next item.
  [[nodiscard]] CborType peekType() const;

  uint64_t readUint();
  /// An unsigned or negative integer that fits in int64_t.
  int64_t readInt();
  std::span<const uint8_t> readBytes();
  std::string_view readText();
  /// Element count; the elements follow.
  std::size_t readArrayHeader();
  /// Pair count; the keys and values follow, alternating.
  std::size_t readMapHeader();
  /// Tag number; the tagged item follows.
  uint64_t readTag();
  bool readBool();
  /// Consume a null if it is next. Returns whether it was.
  bool tryReadNull();
  /// A half, single or double float, as a double.
  double readFloat();
  /// Skip one complete item, including everything nested in it.
  void skip();
  /// The bytes of the next complete item, consumed.
  std::span<const uint8_t> readRawItem();

 private:
  struct Head {
    uint8_t major;
    uint8_t info;
    uint64_t arg;
    std::size_t size;  ///< bytes taken by the head itself
  };
  [[nodiscard]] Head peekHead() const;
  Head take(uint8_t major);
  void skipOne(std::size_t depth);

  const uint8_t* begin_;
  const uint8_t* p_;
  const uint8_t* end_;
};

}  // namespace catapult::internal
