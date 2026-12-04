/**
 * @file cbor_reader.cpp
 * @brief validateStrict() and CborReader: agreement with loadStrict() and
 *        zero-copy reads.
 */

#include "catapult/internal/cbor_reader.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <ostream>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "catapult/error.hpp"
#include "catapult/internal/strict_cbor.hpp"

using namespace catapult;
using namespace catapult::internal;

namespace {

using Bytes = std::vector<uint8_t>;

bool oldAccepts(const Bytes& in, const StrictCborOptions& o) {
  try {
    (void)loadStrict(in, o);
    return true;
  } catch (const CatError&) {
    return false;
  }
}

bool newAccepts(const Bytes& in, const StrictCborOptions& o) {
  try {
    validateStrict(in, o);
  } catch (const CatError&) {
    return false;
  }
  CborReader r(in);
  r.skip();
  REQUIRE(r.atEnd());
  return true;
}

std::vector<StrictCborOptions> optionSets() {
  StrictCborOptions strict;
  StrictCborOptions token = StrictCborOptions::signedTokenInput();
  StrictCborOptions tagged = token;
  tagged.allowed_tags = {16, 17, 18, 52, 54, 61};
  return {strict, token, tagged};
}

void checkAgree(const Bytes& in) {
  for (const auto& o : optionSets()) {
    const bool a = oldAccepts(in, o);
    const bool b = newAccepts(in, o);
    if (a != b) {
      std::string hex;
      for (uint8_t c : in) {
        static const char* d = "0123456789abcdef";
        hex += d[c >> 4];
        hex += d[c & 15];
      }
      CAPTURE(hex);
      CAPTURE(o.require_canonical_map_order);
      CHECK(a == b);
    }
  }
}

}  // namespace

TEST_SUITE("CBOR reader") {
  TEST_CASE("Agrees with loadStrict on edge cases") {
    const std::vector<Bytes> cases = {
        {},                              // empty
        {0x00},                          // 0
        {0x18, 0x01},                    // 1 in a wide head
        {0x19, 0x00, 0x01},              // 1 in a 16-bit head
        {0x1b, 0, 0, 0, 0, 0, 0, 0, 1},  // 1 in a 64-bit head
        {0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},  // -2^64
        {0x5f, 0xff},                          // indefinite bytes
        {0x9f, 0xff},                          // indefinite array
        {0x1c},                                // reserved info
        {0x62, 0x61},                          // truncated text
        {0x9a, 0xff, 0xff, 0xff, 0xff},        // huge array count
        {0xa2, 0x01, 0x00, 0x01, 0x00},        // duplicate key
        {0xa2, 0x01, 0x00, 0x18, 0x01, 0x00},  // duplicate key, two widths
        {0xa2, 0x02, 0x00, 0x01, 0x00},        // keys out of order
        {0xa2, 0x61, 0x61, 0x00, 0x41, 0x61, 0x00},  // "a" and h'61'
        {0xa2, 0x81, 0x01, 0x00, 0x81, 0x01, 0x00},  // [1] twice
        {0xf7},                                      // undefined
        {0xf6},                                      // null
        {0xf4},                                      // false
        {0xf0},                                      // unassigned simple
        {0xf8, 0x20},                                // two-byte simple
        {0xf9, 0x7e, 0x00},                          // half NaN
        {0xf9, 0x80, 0x00},                          // half -0
        {0xf9, 0x3c, 0x00},                          // half 1.0
        {0xfa, 0x3f, 0x80, 0x00, 0x00},              // 1.0 as float32
        {0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0},        // 1.0 as float64
        {0xfb, 0x40, 0x72, 0xc0, 0, 0, 0, 0, 0},     // 300.0 as float64
        {0xd2, 0x80},                                // tag 18
        {0xd8, 0x34, 0x44, 1, 2, 3, 4},              // tag 52
        {0xc0, 0x00},                                // tag 0
        {0x00, 0x00},                                // trailing byte
        {0xff},                                      // lone break
    };
    for (const auto& c : cases) checkAgree(c);
    // Nesting at and past the depth limit.
    for (size_t depth : {kMaxCborDepth, kMaxCborDepth + 1}) {
      Bytes deep(depth, 0x81);
      deep.push_back(0x00);
      checkAgree(deep);
    }
  }

  TEST_CASE("UTF-8, map key types and integer range") {
    struct Case {
      Bytes in;
      bool ok;
    };
    const std::vector<Case> cases = {
        {{0x63, 'a', 'b', 'c'}, true},            // ASCII
        {{0x62, 0xc3, 0xa9}, true},               // U+00E9
        {{0x63, 0xe2, 0x82, 0xac}, true},         // U+20AC
        {{0x64, 0xf0, 0x9f, 0x98, 0x80}, true},   // U+1F600
        {{0x61, 0xff}, false},                    // invalid byte
        {{0x62, 0xc0, 0x80}, false},              // overlong NUL
        {{0x63, 0xe0, 0x80, 0x80}, false},        // overlong 3-byte
        {{0x63, 0xed, 0xa0, 0x80}, false},        // surrogate U+D800
        {{0x64, 0xf4, 0x90, 0x80, 0x80}, false},  // above U+10FFFF
        {{0x62, 0xe2, 0x82}, false},              // truncated sequence
        {{0x61, 0x80}, false},                    // lone continuation
        {{0xa1, 0x61, 0xff, 0x00}, false},        // invalid text key
        {{0xa1, 0x81, 0x01, 0x00}, false},        // array as key
        {{0xa1, 0xa0, 0x00}, false},              // map as key
        {{0xa1, 0xf9, 0x3c, 0x00, 0x00}, false},  // float as key
        {{0xa1, 0xf4, 0x00}, false},              // false as key
        {{0xa1, 0x41, 0x01, 0x00}, true},         // byte string key
        {{0xa1, 0x20, 0x00}, true},               // -1 as key
        {{0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, true},
        {{0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0}, false},  // -2^63 - 1
        {{0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, false},
    };
    const auto token = StrictCborOptions::signedTokenInput();
    for (const auto& c : cases) {
      checkAgree(c.in);
      CAPTURE(c.in.size());
      CHECK(newAccepts(c.in, token) == c.ok);
    }
  }

  TEST_CASE("Agrees with loadStrict on mutated tokens") {
    // A COSE_Mac0 with a realistic claim set, then random byte flips,
    // insertions and truncations of it.
    const Bytes seed = {
        0xd1, 0x84, 0x43, 0xa1, 0x01, 0x05, 0xa0, 0x58, 0x2c, 0xa4, 0x01,
        0x6c, 0x61, 0x75, 0x74, 0x68, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70,
        0x6c, 0x65, 0x03, 0x81, 0x6d, 0x72, 0x65, 0x6c, 0x61, 0x79, 0x2e,
        0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x04, 0x1a, 0x65, 0x55,
        0x42, 0x80, 0x3a, 0x00, 0x01, 0x00, 0x00, 0xa1, 0x00, 0x80, 0x58,
        0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};
    checkAgree(seed);
    std::mt19937 rng(20261204);
    for (int i = 0; i < 20000; ++i) {  // longer runs: fuzz_cbor_reader
      Bytes m = seed;
      const int edits = 1 + static_cast<int>(rng() % 4);
      for (int e = 0; e < edits && !m.empty(); ++e) {
        const size_t at = rng() % m.size();
        switch (rng() % 4) {
          case 0:
            m[at] = static_cast<uint8_t>(rng());
            break;
          case 1:
            m.insert(m.begin() + static_cast<long>(at),
                     static_cast<uint8_t>(rng()));
            break;
          case 2:
            m.erase(m.begin() + static_cast<long>(at));
            break;
          default:
            m.resize(at);
            break;
        }
      }
      checkAgree(m);
    }
  }

  TEST_CASE("Reads are typed views into the input") {
    // {1: "iss", 2: h'0102', 3: [-5, 1.5], 4: true, 5: null}
    const Bytes in = {0xa5, 0x01, 0x63, 'i',  's',  's',  0x02,
                      0x42, 0x01, 0x02, 0x03, 0x82, 0x24, 0xf9,
                      0x3e, 0x00, 0x04, 0xf5, 0x05, 0xf6};
    REQUIRE_NOTHROW(validateStrict(in, StrictCborOptions{}));
    CborReader r(in);
    CHECK(r.readMapHeader() == 5);
    CHECK(r.readUint() == 1);
    const auto iss = r.readText();
    CHECK(iss == "iss");
    CHECK(iss.data() ==
          reinterpret_cast<const char*>(in.data() + 3));  // no copy
    CHECK(r.readInt() == 2);
    CHECK(r.readBytes().size() == 2);
    CHECK(r.readUint() == 3);
    CHECK(r.readArrayHeader() == 2);
    CHECK(r.readInt() == -5);
    CHECK(r.readFloat() == 1.5);
    CHECK(r.readUint() == 4);
    CHECK(r.readBool());
    CHECK(r.readUint() == 5);
    CHECK(r.tryReadNull());
    CHECK(r.atEnd());

    CborReader wrong(in);
    (void)wrong.readMapHeader();
    CHECK_THROWS_AS((void)wrong.readText(), InvalidCborError);  // key is a uint
  }
}
