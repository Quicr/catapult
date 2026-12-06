/**
 * @file claims_decoder_diff.cpp
 * @brief The zero-copy claim decoder (decodeClaims) must agree with
 *        the libcbor reference decoder on every input.
 *
 * Agreement means: both throw the same exception class, or both succeed
 * with byte-identical re-encodings, equal claim-key lists and the same
 * moqt "unrecognized" flag. The corpus is the vector payloads, tokens built
 * to cover every claim type, the payload fuzz corpus, and random mutations.
 * fuzz/fuzz_claims_decoder.cpp runs the same comparison under libFuzzer.
 */

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <random>
#include <string>
#include <typeinfo>
#include <vector>

#include "catapult/composite.hpp"
#include "catapult/cose_key.hpp"
#include "catapult/cwt.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "reference/claims_reference.hpp"
#include "catapult/moqt_claims.hpp"
#include "catapult/token.hpp"

using namespace catapult;
using Bytes = std::vector<uint8_t>;

namespace {

struct Outcome {
  std::string error;  // exception class from decoding, empty on success
  Bytes encoded;
  std::string encode_error;
  std::vector<int64_t> present;
  std::vector<int64_t> unrecognized;
  bool moqt_unrecognized = false;
  bool operator==(const Outcome&) const = default;
};

template <typename Decode>
Outcome run(Decode decode, const Bytes& in) {
  Outcome o;
  try {
    const CatToken t = decode(in);
    o.present = t.presentClaimKeys();
    o.unrecognized = t.unrecognizedClaimKeys();
    if (const auto* m = t.extended.getMoqtClaimsReadOnly()) {
      o.moqt_unrecognized = m->isUnrecognized();
    }
    try {
      o.encoded = encodeClaims(t);
    } catch (const std::exception& e) {
      o.encode_error = typeid(e).name();
    }
  } catch (const std::exception& e) {
    o.error = typeid(e).name();
  }
  return o;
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

// Returns false (and reports) on disagreement.
bool agree(const Bytes& in) {
  const Outcome zero_copy =
      run([](const Bytes& b) { return decodeClaims(b); }, in);
  const Outcome reference = run(
      [](const Bytes& b) { return internal::decodePayloadReference(b); }, in);
  if (zero_copy == reference) return true;
  CAPTURE(hex(in));
  CAPTURE(zero_copy.error);
  CAPTURE(reference.error);
  CAPTURE(zero_copy.encode_error);
  CAPTURE(reference.encode_error);
  CHECK(zero_copy == reference);
  return false;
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

// Payloads built to exercise every claim type the decoder handles.
std::vector<Bytes> builtPayloads() {
  std::vector<Bytes> out;
  auto add = [&](const CatToken& t) { out.push_back(encodeClaims(t)); };

  CatUriMatchMap catu;
  catu.components[1] = UriComponentMatch{UriMatchType::Exact, {'h', 'o'}};
  catu.components[3] = UriComponentMatch{UriMatchType::Prefix, {'/', 'a'}};
  catu.components[-2] =
      UriComponentMatch{UriMatchType::SHA256, Bytes(32, 0x11)};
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
  full.withMoqtRevalidationInterval(std::chrono::seconds(300));
  full.custom[499] = "custom";
  add(full);

  // cnf variants.
  for (int variant = 0; variant < 3; ++variant) {
    CatToken t;
    CatConfirmation c;
    if (variant == 0) c.jkt = Bytes(32, 0x33);
    if (variant == 1) c.kid = Bytes{'k', '1'};
    if (variant == 2) {
      c.cose_key = CoseSigningKey::generate(ALG_ES256).publicKey().encode();
    }
    t.withConfirmation(c);
    add(t);
  }

  // Composites, nested.
  CatToken a, b, c;
  a.core.iss = "a";
  b.cat.catm = std::vector<std::string>{"GET"};
  c.core.exp = 1800000000;
  CatToken inner;
  inner.composite.andClaim = composite_utils::createAndFromTokens({a, b});
  CatToken comp;
  comp.composite.orClaim = composite_utils::createOrFromTokens({inner, c});
  comp.composite.norClaim = composite_utils::createNorFromTokens({b});
  add(comp);

  add(CatToken{});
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

}  // namespace

TEST_SUITE("Zero-copy claim decoder") {
  TEST_CASE("Agrees with the reference decoder on the vector payloads") {
    const auto payloads = vectorPayloads();
    CHECK(payloads.size() >= 50);
    for (const auto& p : payloads) agree(p);
  }

  TEST_CASE("Agrees on payloads covering every claim type") {
    const auto payloads = builtPayloads();
    for (const auto& p : payloads) {
      CHECK(agree(p));
      CHECK_NOTHROW((void)decodeClaims(p));
    }
  }

  TEST_CASE("Agrees on non-canonical encodings in raw-stored claims") {
    using internal::CborWriter;
    // catif {1: 2} with the 2 in a one-byte head (0x18 0x02): the stored
    // form is libcbor's re-serialization in both decoders.
    CborWriter w;
    w.map(1);
    w.integer(CLAIM_CATIF);
    w.map(1);
    w.integer(1);
    w.raw(Bytes{0x18, 0x02});
    const Bytes catif = w.take();
    CHECK(agree(catif));
    CHECK(decodeClaims(catif).request.catif->raw == Bytes{0xa1, 0x01, 0x02});

    // cnf with a COSE_Key whose keys are not in canonical order.
    const auto key = CoseSigningKey::generate(ALG_ES256).publicKey();
    CborWriter k;
    k.map(4);
    k.integer(-3);  // y before x, kty and crv
    k.bytes(key.y);
    k.integer(-2);
    k.bytes(key.x);
    k.integer(1);
    k.integer(2);  // EC2
    k.integer(-1);
    k.integer(1);  // P-256
    CborWriter c;
    c.map(1);
    c.integer(CLAIM_CNF);
    c.map(1);
    c.integer(1);  // COSE_Key
    c.raw(k.take());
    const Bytes unsorted = c.take();
    CHECK(agree(unsorted));
    CHECK(decodeClaims(unsorted).dpop.cnf->cose_key == key.encode());
  }

  TEST_CASE("Both decoders read a single-string aud as a one-entry list") {
    // RFC 8392 section 3.1.3: aud is a StringOrURI; CAT also allows an array.
    const Bytes single = fromHex("a1036772656c61792d61");  // {3: "relay-a"}
    CHECK(agree(single));
    CHECK(decodeClaims(single).core.aud == std::vector<std::string>{"relay-a"});
    const Bytes number = fromHex("a10301");  // {3: 1}
    CHECK(agree(number));
    CHECK_THROWS_AS((void)decodeClaims(number), InvalidClaimValueError);
  }

  TEST_CASE("Agrees on the fuzz_claims_decoder seed corpus") {
    const auto corpus = fuzzCorpus();
    // The tracked, named seeds (hash-named libFuzzer output is git-ignored).
    CHECK(corpus.size() >= 20);
    for (const auto& p : corpus) agree(p);
  }

  TEST_CASE("Agrees on mutated payloads") {
    std::vector<Bytes> seeds = builtPayloads();
    for (const auto& p : vectorPayloads()) seeds.push_back(p);
    std::mt19937 rng(20261205);
    const char* env = std::getenv("CATAPULT_DIFF_ITERATIONS");
    const int iterations =
        env ? std::atoi(env) : 20000;  // longer runs: fuzz_claims_decoder
    int disagreements = 0;
    int accepted = 0;
    for (int i = 0; i < iterations && disagreements < 5; ++i) {
      Bytes m = seeds[rng() % seeds.size()];
      const int edits = 1 + static_cast<int>(rng() % 3);
      for (int e = 0; e < edits && !m.empty(); ++e) {
        const size_t at = rng() % m.size();
        switch (rng() % 5) {
          case 0:
            m[at] = static_cast<uint8_t>(rng());
            break;
          case 1:
            m[at] ^= static_cast<uint8_t>(1u << (rng() % 8));
            break;
          case 2:
            m.insert(m.begin() + static_cast<long>(at),
                     static_cast<uint8_t>(rng()));
            break;
          case 3:
            m.erase(m.begin() + static_cast<long>(at));
            break;
          default:
            m.resize(at);
            break;
        }
      }
      if (!agree(m)) ++disagreements;
      try {
        (void)decodeClaims(m);
        ++accepted;
      } catch (const std::exception&) {
      }
    }
    MESSAGE(iterations << " mutations, " << accepted
                       << " accepted by both decoders");
    CHECK(disagreements == 0);
    CHECK(accepted > iterations / 20);  // the comparison reaches decoding
  }
}

TEST_SUITE("Header decoder differential") {
  // peekCwtHeader (views) against the libcbor reference. peekCwtHeader
  // parses the whole COSE message, as CwtVerifier does, so it may reject
  // more; whatever it accepts, the reference accepts with the same alg,
  // kid and typ.
  bool headersAgree(const Bytes& token) {
    const auto a = peekCwtHeader(token);
    if (!a) return true;
    std::optional<CwtHeader> b;
    try {
      b = internal::decodeHeaderReference(token);
    } catch (const CatError&) {
      return false;
    }
    return a->alg == b->alg && a->kid == b->kid && a->typ == b->typ;
  }

  TEST_CASE("Agrees on signed, MACed and mutated tokens") {
    HmacSha256Algorithm hmac(std::vector<uint8_t>(32, 1));
    auto [priv, pub] = Es256Algorithm::generateSecureKeyPair();
    Es256Algorithm es256(priv, pub);
    CatToken t;
    t.core.iss = "auth.example";
    std::vector<Bytes> seeds;
    for (const char* kid : {"", "k1", "a-much-longer-key-identifier"}) {
      CwtIssueOptions options;
      if (*kid) options.kid = kid;
      seeds.push_back(issueCwt(t, hmac, options));
      seeds.push_back(issueCwt(t, es256, options));
    }
    for (const auto& s : seeds) {
      REQUIRE(peekCwtHeader(s));
      CHECK(headersAgree(s));
    }
    std::mt19937 rng(20261206);
    int disagreements = 0;
    for (int i = 0; i < 20000 && disagreements < 5; ++i) {
      Bytes m = seeds[rng() % seeds.size()];
      // Mutate the header region more often: it is near the front.
      const size_t span = std::min<size_t>(m.size(), 24);
      const int edits = 1 + static_cast<int>(rng() % 3);
      for (int e = 0; e < edits && !m.empty(); ++e) {
        const size_t at =
            (rng() % 2 ? rng() % span : rng() % m.size()) % m.size();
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
            m[at] ^= static_cast<uint8_t>(1u << (rng() % 8));
            break;
        }
      }
      if (!headersAgree(m)) {
        ++disagreements;
        std::string hex;
        for (uint8_t c : m) {
          static const char* d = "0123456789abcdef";
          hex += d[c >> 4];
          hex += d[c & 15];
        }
        CAPTURE(hex);
        CHECK(false);
      }
    }
    CHECK(disagreements == 0);
  }
}
