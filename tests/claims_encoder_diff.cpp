/**
 * @file claims_encoder_diff.cpp
 * @brief The CborWriter claim encoder and COSE writer must produce exactly
 *        the bytes of the libcbor reference encoder.
 *
 * Agreement means: both throw the same exception class with the same
 * message, or both succeed with byte-identical output. Covered: tokens
 * built for every claim type and its edge values, the vector payloads and
 * the fuzz_claims_decoder corpus decoded and re-encoded, random tokens,
 * whole issued tokens (MAC0 and deterministic Sign1 / COSE_Sign whole,
 * ECDSA / PSS / AEAD up to their randomized parts) and Sig_structures at
 * CBOR head-size boundaries. fuzz/fuzz_claims_decoder.cpp compares the two
 * encoders on everything it decodes.
 */

#include <cbor.h>
#include <doctest/doctest.h>

#include <chrono>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <initializer_list>
#include <limits>
#include <optional>
#include <random>
#include <string>
#include <typeinfo>
#include <vector>

#include "catapult/composite.hpp"
#include "catapult/cose_key.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_reader.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "reference/encoder_reference.hpp"
#include "reference/strict_cbor.hpp"
#include "catapult/moqt_claims.hpp"
#include "catapult/token.hpp"

using namespace catapult;
using Bytes = std::vector<uint8_t>;
using internal::CborWriter;

namespace {

struct Encoded {
  std::string error;    // exception class, empty on success
  std::string message;  // its what()
  Bytes bytes;
  bool operator==(const Encoded&) const = default;
};

template <typename F>
Encoded run(F f) {
  Encoded e;
  try {
    e.bytes = f();
  } catch (const std::exception& ex) {
    e.error = typeid(ex).name();
    e.message = ex.what();
  }
  return e;
}

std::string hex(const Bytes& b) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (uint8_t c : b) {
    s += d[c >> 4];
    s += d[c & 15];
  }
  return s;
}

Bytes fromHex(const std::string& h) {
  Bytes out;
  for (size_t i = 0; i + 1 < h.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoi(h.substr(i, 2), nullptr, 16)));
  }
  return out;
}

// Equal, except that when embedded CBOR (a cnf COSE_Key, raw catdpop)
// breaks several strictness rules, validateStrict may name a different one
// first than loadStrict did: the InvalidCborError message (possibly
// wrapped, by the issue functions) may differ.
bool agree(const Encoded& mine, const Encoded& reference) {
  const std::string_view cbor_error = "Invalid CBOR encoding: ";
  if (!mine.error.empty() && mine.error == reference.error &&
      mine.message.find(cbor_error) != std::string::npos &&
      reference.message.find(cbor_error) != std::string::npos) {
    return true;
  }
  return mine == reference;
}

// Returns false (and reports) on disagreement.
bool sameEncoding(const CatToken& t) {
  const Encoded mine = run([&] { return encodeClaims(t); });
  const Encoded reference =
      run([&] { return internal::encodeClaimsReference(t); });
  if (agree(mine, reference)) return true;
  CAPTURE(hex(mine.bytes));
  CAPTURE(hex(reference.bytes));
  CAPTURE(mine.error);
  CAPTURE(reference.error);
  CAPTURE(mine.message);
  CAPTURE(reference.message);
  CHECK(mine == reference);
  return false;
}

// Doubles at and around every float width boundary.
std::vector<double> interestingDoubles() {
  return {0.0,
          -0.0,
          1.0,
          -1.0,
          0.5,
          1.5,
          0.1,
          1.0 / 3.0,
          48.85,
          2.35,
          65504.0,
          65505.0,
          65520.0,
          -65504.0,
          5.960464477539063e-08,   // smallest half subnormal
          2.9802322387695312e-08,  // half of it
          6.103515625e-05,         // smallest half normal
          6.097555160522461e-05,   // largest half subnormal
          3.0517578125e-05,
          1.0009765625,  // 1 + 2^-10
          1.00048828125,
          std::numeric_limits<float>::max(),
          std::numeric_limits<float>::min(),
          std::numeric_limits<float>::denorm_min(),
          std::numeric_limits<double>::max(),
          std::numeric_limits<double>::min(),
          std::numeric_limits<double>::denorm_min(),
          std::numeric_limits<double>::infinity(),
          -std::numeric_limits<double>::infinity(),
          std::numeric_limits<double>::quiet_NaN(),
          -std::numeric_limits<double>::quiet_NaN(),
          16777216.0,
          16777217.0,
          4294967295.0,
          4294967296.0,
          4294967295.5,
          1e300};
}

// Integers at every head-width boundary, both signs.
std::vector<int64_t> interestingInts() {
  std::vector<int64_t> out;
  for (int64_t v : std::initializer_list<int64_t>{
           0, 1, 23, 24, 255, 256, 65535, 65536, 4294967295LL, 4294967296LL,
           std::numeric_limits<int64_t>::max()}) {
    out.push_back(v);
    out.push_back(-v - 1);
  }
  return out;
}

double randomDouble(std::mt19937_64& rng) {
  const auto pool = interestingDoubles();
  switch (rng() % 5) {
    case 0:
      return pool[rng() % pool.size()];
    case 1:
      return std::bit_cast<double>(static_cast<uint64_t>(rng()));
    case 2:
      return static_cast<double>(
          std::bit_cast<float>(static_cast<uint32_t>(rng())));
    case 3: {
      // A random half, widened.
      const auto h = static_cast<uint16_t>(rng());
      const int exp = (h >> 10) & 0x1F;
      const int mant = h & 0x3FF;
      double v =
          exp == 0 ? std::ldexp(mant, -24) : std::ldexp(1024 + mant, exp - 25);
      if (exp == 31) v = std::numeric_limits<double>::infinity();
      return (h & 0x8000) ? -v : v;
    }
    default:
      return static_cast<double>(static_cast<int64_t>(rng() % 2000000) -
                                 1000000) /
             static_cast<double>(1 + rng() % 1000);
  }
}

int64_t randomInt(std::mt19937_64& rng) {
  static const auto pool = interestingInts();
  if (rng() % 3 == 0) return pool[rng() % pool.size()];
  const int bits = static_cast<int>(rng() % 64);
  const auto v = static_cast<int64_t>(rng() >> (63 - bits) >> 1);
  return rng() % 2 ? v : -v - 1;
}

std::string randomText(std::mt19937_64& rng, size_t max_len = 40) {
  static const std::vector<std::string> pieces = {"a", "Z", "/", "-", " ",
                                                  "é", "€", "𝄞", "0"};
  std::string s;
  const size_t n = rng() % (max_len + 1);
  while (s.size() < n) s += pieces[rng() % pieces.size()];
  return s;
}

Bytes randomBytes(std::mt19937_64& rng, size_t max_len = 40) {
  Bytes b(rng() % (max_len + 1));
  for (auto& c : b) c = static_cast<uint8_t>(rng());
  return b;
}

size_t randomLen(std::mt19937_64& rng) {
  // Mostly small, sometimes over a head-size boundary.
  static const size_t sizes[] = {0, 1, 23, 24, 25, 255, 256, 300};
  return rng() % 4 == 0 ? sizes[rng() % std::size(sizes)] : rng() % 5;
}

// A random CBOR item: shortest-form or not, canonical map order or not.
// Many are strictly valid; the others exercise rejection.
void randomItem(std::mt19937_64& rng, CborWriter& w, int depth) {
  const unsigned pick = static_cast<unsigned>(rng() % (depth > 3 ? 8 : 11));
  switch (pick) {
    case 0:
    case 1:
      w.integer(randomInt(rng));
      return;
    case 2:
      w.bytes(randomBytes(rng, rng() % 8 == 0 ? 300 : 20));
      return;
    case 3:
      w.text(randomText(rng));
      return;
    case 4:
      w.preferredFloat(randomDouble(rng));
      return;
    case 5: {
      // A float in a random width, preferred or not.
      const unsigned width = static_cast<unsigned>(rng() % 3);
      w.raw(Bytes{static_cast<uint8_t>(0xF9 + width)});
      for (unsigned i = 0; i < (2u << width); ++i) {
        w.raw(Bytes{static_cast<uint8_t>(rng())});
      }
      return;
    }
    case 6: {
      static const uint8_t simple[] = {0xF4, 0xF5, 0xF6, 0xF7, 0xE0, 0xF8};
      w.raw(Bytes{simple[rng() % std::size(simple)]});
      if (w.data().back() == 0xF8) w.raw(Bytes{static_cast<uint8_t>(rng())});
      return;
    }
    case 7:
      // Non-shortest integer head, or a tag.
      if (rng() % 2) {
        w.raw(Bytes{0x18, static_cast<uint8_t>(rng() % 24)});
      } else {
        w.tag(rng() % 60);
        w.integer(1);
      }
      return;
    case 8: {
      const size_t n = rng() % 5;
      w.array(n);
      for (size_t i = 0; i < n; ++i) randomItem(rng, w, depth + 1);
      return;
    }
    default: {
      // Map: keys sorted length-first unless we choose not to.
      const size_t n = rng() % 6;
      std::vector<std::pair<Bytes, Bytes>> entries;
      for (size_t i = 0; i < n; ++i) {
        CborWriter k, v;
        if (rng() % 4) {
          k.integer(rng() % 3 ? static_cast<int64_t>(rng() % 50) - 25
                              : randomInt(rng));
        } else {
          k.text(randomText(rng, 6));
        }
        randomItem(rng, v, depth + 1);
        entries.emplace_back(k.take(), v.take());
      }
      if (rng() % 8) {
        std::sort(entries.begin(), entries.end(),
                  [](const auto& a, const auto& b) {
                    if (a.first.size() != b.first.size()) {
                      return a.first.size() < b.first.size();
                    }
                    return a.first < b.first;
                  });
      }
      w.map(entries.size());
      for (const auto& [k, v] : entries) {
        w.raw(k);
        w.raw(v);
      }
      return;
    }
  }
}

Bytes randomMap(std::mt19937_64& rng) {
  CborWriter w;
  do {
    w = CborWriter();
    randomItem(rng, w, 0);
  } while (rng() % 4 && (w.data().empty() || (w.data()[0] >> 5) != 5));
  return w.take();
}

MoqtBinaryMatch randomMatch(std::mt19937_64& rng) {
  const Bytes b = randomBytes(rng, rng() % 6 == 0 ? 300 : 12);
  const std::string_view s(reinterpret_cast<const char*>(b.data()), b.size());
  switch (rng() % 3) {
    case 0:
      return MoqtBinaryMatch::exact(s);
    case 1:
      return MoqtBinaryMatch::prefix(s);
    default:
      return MoqtBinaryMatch::suffix(s);
  }
}

std::vector<CatNipEntry> randomNips(std::mt19937_64& rng) {
  std::vector<CatNipEntry> nips;
  const size_t n = randomLen(rng) % 30;
  for (size_t i = 0; i < n; ++i) {
    const bool v6 = rng() % 2;
    const uint64_t tag = v6 ? kRfc9164IPv6Tag : kRfc9164IPv4Tag;
    Bytes addr = randomBytes(rng, 0);
    addr.resize(v6 ? 16 : 4);
    for (auto& c : addr) c = static_cast<uint8_t>(rng() % 3 ? rng() : 0);
    switch (rng() % 5) {
      case 0:
        nips.push_back(CatNipEntry{tag, addr});
        break;
      case 1: {
        const auto len = static_cast<uint8_t>(rng() % (v6 ? 129 : 33));
        // Clear bits past the prefix; sometimes leave them (invalid).
        if (rng() % 8) {
          for (size_t bit = len; bit < addr.size() * 8; ++bit) {
            addr[bit / 8] &= static_cast<uint8_t>(~(0x80u >> (bit % 8)));
          }
        }
        nips.push_back(CatNipEntry::prefix(tag, addr, len));
        break;
      }
      case 2:
        nips.push_back(CatNipEntry::asn(static_cast<uint32_t>(randomInt(rng))));
        break;
      case 3: {
        auto lo = static_cast<uint32_t>(randomInt(rng));
        auto hi = static_cast<uint32_t>(randomInt(rng));
        if (rng() % 8 && lo > hi) std::swap(lo, hi);
        nips.push_back(CatNipEntry::asnRange(lo, hi));
        break;
      }
      default: {
        // Wrong tag or length: the encoder must refuse it, as before.
        CatNipEntry e{rng() % 2 ? 53u : tag, randomBytes(rng, 20)};
        nips.push_back(e);
        break;
      }
    }
  }
  return nips;
}

CatToken randomClaimSet(std::mt19937_64& rng, int depth);

template <typename Make>
auto randomComposite(std::mt19937_64& rng, int depth, Make make) {
  std::vector<CatToken> sets;
  const size_t n = rng() % 8 == 0 ? 0 : 1 + rng() % 3;
  for (size_t i = 0; i < n; ++i) sets.push_back(randomClaimSet(rng, depth + 1));
  return make(sets);
}

CatToken randomClaimSet(std::mt19937_64& rng, int depth) {
  CatToken t;
  auto maybe = [&](unsigned one_in) { return rng() % one_in == 0; };
  if (maybe(2)) t.core.iss = randomText(rng, rng() % 10 == 0 ? 300 : 30);
  if (maybe(3)) {
    std::vector<std::string> aud(randomLen(rng));
    for (auto& a : aud) a = randomText(rng, 10);
    t.core.aud = aud;
  }
  if (maybe(2)) t.core.exp = randomInt(rng);
  if (maybe(3)) t.core.nbf = randomInt(rng);
  if (maybe(3)) t.core.cti = randomBytes(rng, 30);
  if (maybe(3)) t.informational.sub = randomText(rng);
  if (maybe(3)) t.informational.iat = randomInt(rng);
  if (maybe(5)) {
    if (rng() % 2) {
      t.informational.catifdata = CatIfData{randomText(rng)};
    } else {
      std::vector<std::string> v(randomLen(rng));
      for (auto& s : v) s = randomText(rng, 8);
      t.informational.catifdata = CatIfData{v};
    }
  }
  if (maybe(5)) {
    CatConfirmation c;
    if (rng() % 2) c.ckt = randomBytes(rng, 32);
    if (rng() % 3 == 0) c.jkt = randomBytes(rng, 32);
    if (rng() % 3 == 0) c.kid = randomBytes(rng, 300);
    if (rng() % 3 == 0) {
      static const std::vector<Bytes> keys = {
          CoseSigningKey::generate(ALG_ES256).publicKey().encode(),
          CoseSigningKey::generate(ALG_EDDSA).publicKey().encode()};
      c.cose_key = rng() % 4 ? keys[rng() % keys.size()] : randomMap(rng);
    }
    t.dpop.cnf = c;
  }
  if (maybe(5)) {
    CatDpopSettings d;
    if (rng() % 3 == 0) {
      d.raw = randomMap(rng);
    } else {
      if (rng() % 2) d.window_seconds = randomInt(rng);
      if (rng() % 2) d.honor_jti = rng() % 2;
      if (rng() % 3 == 0) {
        std::vector<int64_t> crit(randomLen(rng));
        for (auto& k : crit) k = randomInt(rng);
        d.crit = crit;
      }
      if (rng() % 4 == 0) d.raw = randomMap(rng);  // ignored when typed
    }
    t.dpop.catdpop = d;
  }
  if (maybe(4)) {
    t.cat.catreplay = static_cast<CatReplayMode>(rng() % 3 ? rng() % 3 : rng());
  }
  if (maybe(5)) {
    CatProofOfPossession por;
    por.probability =
        rng() % 4 ? std::ldexp(rng() % 1025, -10) : randomDouble(rng);
    por.identifier = randomBytes(rng, 20);
    if (rng() % 2) por.expiry = randomInt(rng);
    t.cat.catpor = por;
  }
  if (maybe(3)) t.cat.catv = static_cast<uint32_t>(randomInt(rng));
  if (maybe(4)) {
    CatUriMatchMap catu;
    const size_t n = randomLen(rng) % 40;
    for (size_t i = 0; i < n; ++i) {
      const int64_t label =
          rng() % 3 ? static_cast<int64_t>(rng() % 40) - 20 : randomInt(rng);
      const auto type = static_cast<UriMatchType>(rng() % 7);
      catu.components[label] = UriComponentMatch{type, randomBytes(rng, 20)};
    }
    t.cat.catu = catu;
  }
  if (maybe(5)) t.cat.catnip = randomNips(rng);
  if (maybe(4)) {
    std::vector<std::string> m(randomLen(rng));
    for (auto& s : m) s = randomText(rng, 7);
    t.cat.catm = m;
  }
  if (maybe(5)) {
    std::vector<Bytes> alpn(randomLen(rng));
    for (auto& a : alpn) a = randomBytes(rng, 10);
    t.cat.catalpn = alpn;
  }
  if (maybe(5)) {
    CatHostHeaderMatchList cath;
    const size_t n = randomLen(rng);
    for (size_t i = 0; i < n; ++i) {
      cath.entries.push_back(
          CatHeaderMatch{randomText(rng, 12),
                         UriComponentMatch{static_cast<UriMatchType>(rng() % 7),
                                           randomBytes(rng, 20)}});
    }
    t.cat.cath = cath;
  }
  if (maybe(5)) {
    std::vector<std::string> c(randomLen(rng));
    for (auto& s : c) s = randomText(rng, 3);
    t.cat.catgeoiso3166 = c;
  }
  if (maybe(4)) {
    std::vector<GeoCoordinate> zones(rng() % 8 == 0 ? 0 : 1 + rng() % 3);
    for (auto& z : zones) {
      z.lat = randomDouble(rng);
      z.lon = randomDouble(rng);
      if (rng() % 2) {
        z.radius =
            rng() % 2 ? static_cast<double>(rng() % 100000) : randomDouble(rng);
      }
    }
    t.cat.catgeocoord = zones;
  }
  if (maybe(5)) {
    if (rng() % 2) {
      t.cat.geohash = GeohashClaimValue{randomText(rng, 12)};
    } else {
      std::vector<std::string> v(randomLen(rng));
      for (auto& s : v) s = randomText(rng, 12);
      t.cat.geohash = GeohashClaimValue{v};
    }
  }
  if (maybe(5)) {
    GeoAltitude alt(static_cast<int32_t>(randomInt(rng)));
    if (rng() % 2) alt.deviation = static_cast<int32_t>(randomInt(rng));
    t.cat.catgeoalt = alt;
  }
  if (maybe(5)) t.cat.cattpk = randomBytes(rng, 64);
  if (maybe(5)) t.request.catif = CatRequestDirective{randomBytes(rng, 10)};
  if (maybe(5)) t.request.catr = CatRequestDirective{randomBytes(rng, 10)};
  if (maybe(3)) {
    const size_t scopes = rng() % 10 == 0 ? 0 : 1 + rng() % 3;
    if (scopes == 0) {
      // An empty moqt claim: the encoder must refuse it.
      t.extended.setMoqtClaims(MoqtClaims::create());
    }
    for (size_t i = 0; i < scopes; ++i) {
      std::vector<uint64_t> actions(1 + rng() % 4);
      for (auto& a : actions) {
        a = rng() % 4 ? rng() % 30 : static_cast<uint64_t>(rng());
      }
      std::optional<MoqtNamespaceMatch> ns;
      std::optional<MoqtBinaryMatch> track;
      if (rng() % 3) {
        std::vector<MoqtBinaryMatch> fields;
        for (size_t n = rng() % 4; n > 0; --n) {
          fields.push_back(randomMatch(rng));
        }
        const bool exact = fields.empty() || rng() % 2;
        ns.emplace(std::move(fields), exact);
        if (rng() % 2) track = randomMatch(rng);
      }
      t.withMoqtScope(actions, std::move(ns), std::move(track));
    }
  }
  if (maybe(4)) {
    t.extended.moqt_reval = std::chrono::milliseconds(
        rng() % 2 ? static_cast<int64_t>(rng() % 100) * 1000
                  : randomInt(rng) / (1 + static_cast<int64_t>(rng() % 1000)));
  }
  if (depth < 2 && maybe(6)) {
    switch (rng() % 3) {
      case 0:
        t.composite.orClaim = randomComposite(rng, depth, [](const auto& s) {
          return composite_utils::createOrFromTokens(s);
        });
        break;
      case 1:
        t.composite.andClaim = randomComposite(rng, depth, [](const auto& s) {
          return composite_utils::createAndFromTokens(s);
        });
        break;
      default:
        t.composite.norClaim = randomComposite(rng, depth, [](const auto& s) {
          return composite_utils::createNorFromTokens(s);
        });
        break;
    }
  }
  return t;
}

// Every "payload_cbor_hex" value in the vector files.
std::vector<Bytes> vectorPayloads() {
  std::vector<Bytes> out;
  for (const char* name : {"cat_test_vectors.json", "c4m_pr47_vectors.json",
                           "c4m_draft_latest_vectors.json"}) {
    std::ifstream f(std::string(TEST_DATA_DIR) + "/" + name);
    const std::string text((std::istreambuf_iterator<char>(f)),
                           std::istreambuf_iterator<char>());
    const std::string key = "\"payload_cbor_hex\"";
    for (size_t at = text.find(key); at != std::string::npos;
         at = text.find(key, at + 1)) {
      const size_t q1 = text.find('"', text.find(':', at) + 1);
      const size_t q2 = text.find('"', q1 + 1);
      out.push_back(fromHex(text.substr(q1 + 1, q2 - q1 - 1)));
    }
  }
  return out;
}

std::vector<Bytes> fuzzCorpus() {
  std::vector<Bytes> out;
  const std::filesystem::path dir = std::filesystem::path(TEST_DATA_DIR) /
                                    ".." / ".." / "fuzz" / "corpus" /
                                    "fuzz_claims_decoder";
  if (!std::filesystem::exists(dir)) return out;
  for (const auto& e : std::filesystem::directory_iterator(dir)) {
    std::ifstream f(e.path(), std::ios::binary);
    out.emplace_back(std::istreambuf_iterator<char>(f),
                     std::istreambuf_iterator<char>());
  }
  return out;
}

// Tokens built by hand to reach every claim writer and its edge cases.
std::vector<CatToken> builtTokens() {
  std::vector<CatToken> out;

  CatUriMatchMap catu;
  catu.components[1] = UriComponentMatch{UriMatchType::Exact, {'h', 'o'}};
  catu.components[3] = UriComponentMatch{UriMatchType::Prefix, {'/', 'a'}};
  catu.components[-2] =
      UriComponentMatch{UriMatchType::SHA256, Bytes(32, 0x11)};
  catu.components[-300] =
      UriComponentMatch{UriMatchType::SHA512_256, Bytes(32, 0x12)};
  catu.components[24] = UriComponentMatch{UriMatchType::Suffix, {}};
  CatHostHeaderMatchList cath;
  cath.entries.push_back(CatHeaderMatch{
      "X-Tenant", UriComponentMatch{UriMatchType::Prefix, {'a', 'c'}}});
  CatProofOfPossession por;
  por.probability = 0.5;
  por.identifier = {1, 2, 3};
  por.expiry = 1700000000;
  CatDpopSettings dpop;
  dpop.window_seconds = 120;
  dpop.honor_jti = true;
  dpop.crit = std::vector<int64_t>{0, -1, 1, 500, -70000};
  CatConfirmation cnf;
  cnf.ckt = Bytes(32, 0xab);
  CatRequestDirective dir;
  dir.raw = {0xa1, 0x01, 0x02};

  auto full = CatToken::builder()
                  .issuer("auth.example")
                  .audience(std::vector<std::string>{"a", "b"})
                  .expiresAt(1800000000)
                  .notBefore(1700000000)
                  .tokenIdFromString("id-1")
                  .version(1)
                  .uriMatch(catu)
                  .replayMode(CatReplayMode::RejectOnReplay)
                  .proofOfPossession(por)
                  .subject("user")
                  .geoCoordinate(48.85, 2.35, 500.0)
                  .geohash(GeohashClaimValue{std::string("u09tv")})
                  .altitude(GeoAltitude{100, 5})
                  .networkInterfaces(
                      {CatNipEntry{kRfc9164IPv4Tag, {192, 168, 1, 7}},
                       CatNipEntry::prefix(kRfc9164IPv4Tag, {10, 0, 0, 0}, 8),
                       CatNipEntry::prefix(kRfc9164IPv6Tag,
                                           {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                            0, 0, 0, 0, 0, 0, 0, 0},
                                           32),
                       CatNipEntry::asn(64512), CatNipEntry::asnRange(1, 9)})
                  .methods({"GET", "POST"})
                  .alpn({{'h', '3'}})
                  .headerMatches(cath)
                  .countries({"FR", "USA", "250"})
                  .build();
  full.withIssuedAt(
      std::chrono::system_clock::time_point(std::chrono::seconds(1700000000)));
  full.withInterfaceData(CatIfData{std::vector<std::string>{"x", "y"}});
  full.withTokenPublicKeyThumbprint(Bytes(32, 0x22));
  full.withConfirmation(cnf);
  full.withDpopClaim(dpop);
  full.withInterfaceClaim(dir);
  full.withRequestClaim(dir);
  full.withMoqtActions<moqt_actions::PUBLISH, moqt_actions::SUBSCRIBE>(
      MoqtNamespaceMatch::startingWith({"live"}),
      MoqtBinaryMatch::suffix(std::string_view("-hd")));
  full.withMoqtActions<moqt_actions::FETCH>(
      MoqtNamespaceMatch::exactly({"vod", "x"}));
  full.withMoqtActions<moqt_actions::FETCH>();
  full.withMoqtRevalidationInterval(std::chrono::seconds(300));
  full.custom[499] = "custom";
  out.push_back(full);

  // Every integer claim at every width.
  for (int64_t v : interestingInts()) {
    CatToken t;
    t.core.exp = v;
    t.core.nbf = v;
    t.informational.iat = v;
    t.cat.catv = static_cast<uint32_t>(v);
    t.cat.catgeoalt =
        GeoAltitude(static_cast<int32_t>(v), static_cast<int32_t>(v / 2));
    t.cat.catreplay = static_cast<CatReplayMode>(static_cast<uint32_t>(v));
    CatDpopSettings d;
    d.window_seconds = v;
    d.crit = std::vector<int64_t>{v};
    t.dpop.catdpop = d;
    t.extended.moqt_reval = std::chrono::milliseconds(v);
    out.push_back(t);
  }

  // Every float claim at every width.
  for (double v : interestingDoubles()) {
    CatToken t;
    t.cat.catgeocoord = std::vector<GeoCoordinate>{GeoCoordinate(v, -v, v)};
    CatProofOfPossession p;
    p.probability = v;
    p.identifier = {9};
    t.cat.catpor = p;
    out.push_back(t);
    CatToken r;
    r.cat.catgeocoord =
        std::vector<GeoCoordinate>{GeoCoordinate(1, 2, std::abs(v))};
    out.push_back(r);
  }

  // Strings and byte strings at every head-size boundary.
  for (size_t n : {0, 23, 24, 255, 256, 65535, 65536}) {
    CatToken t;
    t.core.iss = std::string(n, 'i');
    t.core.cti = Bytes(n, 0xc7);
    t.informational.sub = std::string(n, 's');
    t.cat.catm = std::vector<std::string>(n % 300, "GET");
    t.cat.cattpk = Bytes(n, 1);
    t.request.catif = CatRequestDirective{Bytes(n, 0xa0)};
    out.push_back(t);
  }

  // cnf variants: each method alone, all together, COSE_Keys of each kty.
  for (int variant = 0; variant < 8; ++variant) {
    CatToken t;
    CatConfirmation c;
    if (variant == 0) c.jkt = Bytes(32, 0x33);
    if (variant == 1) c.kid = Bytes{'k', '1'};
    if (variant == 2) {
      c.cose_key = CoseSigningKey::generate(ALG_ES256).publicKey().encode();
    }
    if (variant == 3) {
      c.cose_key = CoseSigningKey::generate(ALG_EDDSA).publicKey().encode();
    }
    if (variant == 4) {
      c.cose_key = CoseSigningKey::generate(ALG_ES256).publicKey().encode();
      c.kid = Bytes(300, 'k');
      c.ckt = Bytes(32, 1);
      c.jkt = Bytes(32, 2);
    }
    if (variant == 5) c.cose_key = Bytes{0xa0};        // parses, not a key
    if (variant == 6) c.cose_key = Bytes{0x01};        // not a map
    if (variant == 7) c.cose_key = Bytes{0xa1, 0x01};  // truncated
    t.withConfirmation(c);
    out.push_back(t);
  }
  {
    CatToken t;
    t.dpop.cnf = CatConfirmation{};  // no method
    out.push_back(t);
  }

  // catdpop raw pass-through, valid and not.
  for (const Bytes& raw :
       {Bytes{0xa0}, Bytes{0xa1, 0x00, 0x18, 0x78}, Bytes{0xa1, 0x01, 0xf5},
        Bytes{0x80}, Bytes{}, Bytes{0xa1, 0x00}, Bytes{0xa1, 0x18, 0x01, 0x01},
        Bytes{0xa2, 0x01, 0x01, 0x00, 0x00},
        Bytes{0xa1, 0x00, 0xf9, 0x3c, 0x00},
        Bytes{0xa1, 0x00, 0xd8, 0x34, 0x40}}) {
    CatToken t;
    CatDpopSettings d;
    d.raw = raw;
    t.dpop.catdpop = d;
    out.push_back(t);
  }
  {
    CatToken t;
    t.dpop.catdpop = CatDpopSettings{};  // empty map
    out.push_back(t);
  }

  // Invalid values the encoder must refuse, as it did.
  {
    CatToken t;
    t.cat.catgeocoord = std::vector<GeoCoordinate>{};
    out.push_back(t);
  }
  {
    CatToken t;
    CatProofOfPossession p;
    p.probability = 0.5;  // empty identifier
    t.cat.catpor = p;
    out.push_back(t);
  }
  {
    CatToken t;
    t.cat.catnip = std::vector<CatNipEntry>{CatNipEntry{53, {1, 2, 3, 4}}};
    out.push_back(t);
  }
  {
    CatToken t;
    t.extended.setMoqtClaims(MoqtClaims::create());
    out.push_back(t);
  }
  {
    CatToken t;
    t.request.catif = CatRequestDirective{};  // empty: not written
    t.request.catr = CatRequestDirective{};
    out.push_back(t);
  }

  // Composites, nested, and the bare-composite claim set form.
  CatToken a, b, c;
  a.core.iss = "a";
  b.cat.catm = std::vector<std::string>{"GET"};
  c.core.exp = 1800000000;
  CatToken inner;
  inner.composite.andClaim = composite_utils::createAndFromTokens({a, b});
  CatToken comp;
  comp.composite.orClaim = composite_utils::createOrFromTokens({inner, c});
  comp.composite.norClaim = composite_utils::createNorFromTokens({b});
  comp.core.iss = "outer";
  out.push_back(comp);
  {
    CatToken t;
    auto bare = std::make_unique<OrClaim>();
    bare->claims.emplace_back(composite_utils::createAndFromTokens({a}));
    bare->claims.emplace_back(composite_utils::createNorFromTokens({b, c}));
    bare->claims.emplace_back(composite_utils::createOrFromTokens({c}));
    t.composite.orClaim = std::move(bare);
    out.push_back(t);
  }
  {
    CatToken t;
    auto empty = std::make_unique<AndClaim>();
    t.composite.andClaim = std::move(empty);
    out.push_back(t);
  }
  {
    CatToken t;
    auto hollow = std::make_unique<AndClaim>();
    hollow->claims.emplace_back();
    t.composite.andClaim = std::move(hollow);
    out.push_back(t);
  }

  out.emplace_back();
  return out;
}

// Deterministic signer with a chosen COSE alg id and signature size, so
// whole Sign1 and COSE_Sign tokens can be compared.
class FixedAlgorithm final : public CryptographicAlgorithm {
 public:
  FixedAlgorithm(int64_t alg, size_t sig_bytes)
      : alg_(alg), sig_bytes_(sig_bytes) {}
  int64_t algorithmId() const override { return alg_; }

 protected:
  std::vector<uint8_t> signImpl(std::span<const uint8_t> data) const override {
    const auto tag = mac_.sign(data);
    Bytes sig(sig_bytes_);
    for (size_t i = 0; i < sig.size(); ++i) sig[i] = tag[i % tag.size()];
    return sig;
  }
  bool verifyImpl(std::span<const uint8_t>,
                  std::span<const uint8_t>) const override {
    return false;
  }

 private:
  int64_t alg_;
  size_t sig_bytes_;
  HmacSha256Algorithm mac_{Bytes(32, 0x42)};
};

// The parts of a COSE message that do not depend on randomness.
struct CoseParts {
  uint64_t tag = 0;
  size_t members = 0;
  Bytes prot;
  Bytes unprot;
  Bytes payload;
  size_t last_size = 0;  // signature / tag / ciphertext length
  std::vector<Bytes> sig_prot;
  bool operator==(const CoseParts&) const = default;
};

CoseParts parts(const Bytes& token) {
  auto opts = internal::StrictCborOptions::signedTokenInput().withAllowedTags(
      {16, 17, 18, 98});
  opts.max_bytes = std::numeric_limits<size_t>::max();
  internal::validateStrict(token, opts);
  internal::CborReader r(token);
  CoseParts p;
  p.tag = r.readTag();
  p.members = r.readArrayHeader();
  const auto bytes = [](std::span<const uint8_t> s) {
    return Bytes(s.begin(), s.end());
  };
  p.prot = bytes(r.readBytes());
  const auto unprot = r.readRawItem();
  p.unprot = bytes(unprot);
  if (p.tag == 16) {
    // {5: iv}: keep the head and IV length, not the IV.
    p.unprot.resize(std::min<size_t>(p.unprot.size(), 3));
    p.last_size = r.readBytes().size();
    return p;
  }
  p.payload = bytes(r.readBytes());
  if (p.tag == 98) {
    const size_t n = r.readArrayHeader();
    for (size_t i = 0; i < n; ++i) {
      r.readArrayHeader();
      p.sig_prot.push_back(bytes(r.readBytes()));
      r.skip();
      p.last_size += r.readBytes().size();
    }
  } else {
    p.last_size = r.readBytes().size();
  }
  CHECK(r.atEnd());
  return p;
}

}  // namespace

TEST_SUITE("Claim encoder differential") {
  TEST_CASE("Agrees with the reference on tokens covering every claim type") {
    for (const auto& t : builtTokens()) CHECK(sameEncoding(t));
  }

  TEST_CASE("Agrees on decoded vector payloads and the fuzz corpus") {
    int decoded = 0;
    auto payloads = vectorPayloads();
    CHECK(payloads.size() >= 50);
    for (auto& p : fuzzCorpus()) payloads.push_back(std::move(p));
    for (const auto& p : payloads) {
      try {
        const CatToken t = decodeClaims(p);
        ++decoded;
        CHECK(sameEncoding(t));
      } catch (const CatError&) {
      }
    }
    CHECK(decoded >= 50);
  }

  TEST_CASE("Agrees on random tokens") {
    std::mt19937_64 rng(20261204);
    const char* env = std::getenv("CATAPULT_DIFF_ITERATIONS");
    const int iterations = env ? std::atoi(env) : 5000;
    int disagreements = 0;
    int encoded = 0;
    for (int i = 0; i < iterations && disagreements < 5; ++i) {
      const CatToken t = randomClaimSet(rng, 0);
      if (!sameEncoding(t)) ++disagreements;
      try {
        (void)encodeClaims(t);
        ++encoded;
      } catch (const std::exception&) {
      }
    }
    MESSAGE(iterations << " random tokens, " << encoded << " encodable");
    CHECK(disagreements == 0);
    CHECK(encoded > iterations / 4);
  }

  TEST_CASE("Embedded raw catdpop maps and COSE_Keys") {
    std::mt19937_64 rng(808);
    int accepted = 0;
    // fuzz_claims_decoder covers the volume in CI.
    for (int i = 0; i < 3000; ++i) {
      CatToken t;
      if (i % 2) {
        CatDpopSettings d;
        d.raw = randomMap(rng);
        t.dpop.catdpop = d;
      } else {
        // A real key, sometimes with an extra (unknown) parameter.
        CborWriter k;
        const auto key = CoseSigningKey::generate(ALG_ES256).publicKey();
        const bool extra = rng() % 2;
        k.map(extra ? 5 : 4);
        k.integer(1);
        k.integer(2);  // EC2
        if (extra) {
          k.integer(static_cast<int64_t>(rng() % 20) + 4);
          randomItem(rng, k, 1);
        }
        k.integer(-1);
        k.integer(1);  // P-256
        k.integer(-2);
        k.bytes(key.x);
        k.integer(-3);
        k.bytes(key.y);
        CatConfirmation c;
        c.cose_key = k.take();
        t.dpop.cnf = c;
      }
      CHECK(sameEncoding(t));
      try {
        (void)encodeClaims(t);
        ++accepted;
      } catch (const std::exception&) {
      }
    }
    MESSAGE(accepted << " of 3000 accepted");
    CHECK(accepted > 300);
  }

  TEST_CASE("Issued MAC0 and deterministic Sign1 / COSE_Sign tokens match") {
    const HmacSha256Algorithm hmac(Bytes(32, 7));
    std::mt19937_64 rng(77);
    std::vector<CatToken> tokens = builtTokens();
    for (int i = 0; i < 300; ++i) tokens.push_back(randomClaimSet(rng, 0));
    std::vector<CwtIssueOptions> options(6);
    options[1].kid = "";
    options[2].kid = std::string(23, 'k');
    options[3].kid = std::string(24, 'k');
    options[3].typ = std::nullopt;
    options[4].kid = std::string(300, 'k');
    options[4].typ = std::string(256, 't');
    options[5].typ = "";
    for (size_t i = 0; i < tokens.size(); ++i) {
      const auto& t = tokens[i];
      const auto& o = options[i % options.size()];
      CHECK(agree(run([&] { return issueCwt(t, hmac, o); }), run([&] {
                    return internal::issueCwtReference(t, hmac, o);
                  })));
      const FixedAlgorithm fixed(-7, i % 3 == 0 ? 0 : 64 + i);
      CHECK(agree(run([&] { return issueCwt(t, fixed, o); }), run([&] {
                    return internal::issueCwtReference(t, fixed, o);
                  })));
      const FixedAlgorithm other(-37, 256);
      using Keys =
          std::vector<std::reference_wrapper<const CryptographicAlgorithm>>;
      const Keys keys = i % 2 ? Keys{fixed} : Keys{fixed, other, hmac};
      CHECK(
          agree(run([&] { return issueMultiSignedCwt(t, keys, o); }), run([&] {
                  return internal::issueMultiSignedCwtReference(t, keys, o);
                })));
    }
    CHECK(issueCwtBase64(tokens[0], hmac) ==
          internal::issueCwtBase64Reference(tokens[0], hmac));
  }

  TEST_CASE("COSE alg ids at the accepted range and head-width boundaries") {
    CatToken t;
    t.core.iss = "a";
    // int64_t is long on Linux and long long on macOS: name the type.
    for (int64_t alg : std::initializer_list<int64_t>{
             0, 1, 23, 24, 255, 256, 65535, 65536, -1, -24, -25, -256, -257,
             -65536, -65537, std::numeric_limits<int64_t>::min(),
             std::numeric_limits<int64_t>::max()}) {
      CAPTURE(alg);
      const FixedAlgorithm fixed(alg, 32);
      const Encoded mine = run([&] { return issueCwt(t, fixed); });
      CHECK(mine == run([&] { return internal::issueCwtReference(t, fixed); }));
      CHECK(mine.error.empty() == (alg >= -65536 && alg <= 65535));
      const std::vector<std::reference_wrapper<const CryptographicAlgorithm>>
          keys{fixed};
      CHECK(run([&] { return issueMultiSignedCwt(t, keys); }) == run([&] {
              return internal::issueMultiSignedCwtReference(t, keys);
            }));
    }
  }

  TEST_CASE("ES256, PS256 and AEAD tokens match up to their random parts") {
    const Es256Algorithm es256;
    const auto [priv, pub] = Ps256Algorithm::generateSecureKeyPair();
    const Ps256Algorithm ps256(priv, pub);
    const AesGcmAlgorithm aes(AesGcmAlgorithm::generateSecureKey(16),
                              ALG_A128GCM);
    std::mt19937_64 rng(5);
    std::vector<CatToken> tokens = builtTokens();
    for (int i = 0; i < 20; ++i) tokens.push_back(randomClaimSet(rng, 0));
    CwtIssueOptions kid;
    kid.kid = "key-1";
    for (const auto& t : tokens) {
      for (const CryptographicAlgorithm* key :
           std::initializer_list<const CryptographicAlgorithm*>{&es256, &ps256,
                                                                &aes}) {
        const Encoded mine = run([&] { return issueCwt(t, *key, kid); });
        const Encoded ref =
            run([&] { return internal::issueCwtReference(t, *key, kid); });
        CHECK(mine.error == ref.error);
        if (!mine.error.empty()) CHECK(agree(mine, ref));
        if (mine.error.empty() && ref.error.empty()) {
          CHECK(mine.bytes.size() == ref.bytes.size());
          CHECK(parts(mine.bytes) == parts(ref.bytes));
        }
      }
      using Keys =
          std::vector<std::reference_wrapper<const CryptographicAlgorithm>>;
      const Keys keys{es256, ps256};
      const Encoded mine = run([&] { return issueMultiSignedCwt(t, keys); });
      const Encoded ref =
          run([&] { return internal::issueMultiSignedCwtReference(t, keys); });
      CHECK(mine.error == ref.error);
      if (mine.error.empty() && ref.error.empty()) {
        CHECK(parts(mine.bytes) == parts(ref.bytes));
      }
    }
  }

  TEST_CASE("Sig_structure and MAC_structure at head-size boundaries") {
    std::mt19937_64 rng(9);
    for (size_t n : {0, 1, 23, 24, 255, 256, 65535, 65536}) {
      Bytes big(n);
      for (auto& c : big) c = static_cast<uint8_t>(rng());
      const Bytes small{0xa1, 0x01, 0x05};
      for (int pos = 0; pos < 4; ++pos) {
        const Bytes& a = pos == 0 || pos == 3 ? big : small;
        const Bytes& b = pos == 1 || pos == 3 ? big : small;
        const Bytes& c = pos == 2 || pos == 3 ? big : Bytes{};
        CAPTURE(n);
        CAPTURE(pos);
        CHECK(createCoseSign1Input(a, b, c) ==
              internal::createCoseSign1InputReference(a, b, c));
        CHECK(createCoseMac0Input(a, b, c) ==
              internal::createCoseMac0InputReference(a, b, c));
        CHECK(createCoseSignInput(a, small, c, b) ==
              internal::createCoseSignInputReference(a, small, c, b));
        CHECK(createCoseSignInput(small, a, b, c) ==
              internal::createCoseSignInputReference(small, a, b, c));
      }
    }
  }

  TEST_CASE("preferredFloat writes what buildPreferredFloat serialized") {
    std::mt19937_64 rng(31);
    std::vector<double> values = interestingDoubles();
    for (int i = 0; i < 200000; ++i) values.push_back(randomDouble(rng));
    int mismatches = 0;
    for (double v : values) {
      CborWriter w;
      w.preferredFloat(v);
      const auto item = internal::buildPreferredFloat(v);
      size_t len = 0;
      const auto buf = cbor_serialize_alloc_owned(item.get(), len);
      const Bytes ref(buf.get(), buf.get() + len);
      if (w.data() != ref && ++mismatches <= 5) {
        CAPTURE(v);
        CAPTURE(hex(w.data()));
        CAPTURE(hex(ref));
        CHECK(false);
      }
    }
    CHECK(mismatches == 0);
  }

  // The new encoder appends an embedded COSE_Key or raw catdpop map as is,
  // where the reference re-serialized libcbor's tree of it. That is only
  // the same if libcbor writes back exactly the bytes it loaded under the
  // strict options those claims are checked with.
  TEST_CASE("libcbor re-serializes strictly valid CBOR byte for byte") {
    std::mt19937_64 rng(4242);
    const internal::StrictCborOptions strict;
    int valid = 0;
    int differ = 0;
    for (int i = 0; i < 100000 && differ < 5; ++i) {
      CborWriter w;
      randomItem(rng, w, 0);
      const Bytes in = w.take();
      if (internal::checkStrict(in, strict) != nullptr) continue;
      ++valid;
      const auto item = internal::loadStrict(in, strict);
      size_t len = 0;
      const auto buf = cbor_serialize_alloc_owned(item.get(), len);
      const Bytes out(buf.get(), buf.get() + len);
      if (out != in) {
        ++differ;
        CAPTURE(hex(in));
        CAPTURE(hex(out));
        CHECK(false);
      }
    }
    MESSAGE(valid << " strictly valid random items");
    CHECK(valid > 10000);
    CHECK(differ == 0);
  }
}
