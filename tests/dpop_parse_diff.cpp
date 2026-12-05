/**
 * @file dpop_parse_diff.cpp
 * @brief DpopProof::parse and the COSE_Key decoders must agree with the
 *        libcbor reference decoders on every input.
 *
 * Agreement means: both throw the same exception class (and, for the
 * profile's own rejections, the same message), or both succeed with equal
 * fields. The corpus is real proofs for every algorithm, hand-built proofs
 * covering the optional parameters, and random mutations of the outer
 * envelope and of the protected header, payload and COSE_Key re-wrapped so
 * they reach the inner parsers. fuzz/fuzz_dpop_parse_diff.cpp runs the
 * same comparison under libFuzzer.
 */

#include <doctest/doctest.h>

#include <chrono>
#include <optional>
#include <random>
#include <string>
#include <typeinfo>
#include <vector>

#include "catapult/cose_key.hpp"
#include "catapult/dpop.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/internal/cose_key_decode.hpp"
#include "catapult/internal/parse_limits.hpp"
#include "reference/dpop_reference.hpp"
#include "reference/strict_cbor.hpp"

using namespace catapult;
using catapult::internal::CborWriter;
using Bytes = std::vector<uint8_t>;

namespace {

struct Failure {
  std::string type;
  std::string message;  // only for the decoders' own semantic rejections
  bool operator==(const Failure&) const = default;
};

Failure failureOf(const std::exception& e) {
  Failure f{typeid(e).name(), {}};
  // CBOR-level rejections come from two different validators whose
  // messages differ; the class is what callers see.
  if (!dynamic_cast<const InvalidCborError*>(&e)) f.message = e.what();
  return f;
}

template <typename T>
struct Outcome {
  std::optional<Failure> error;
  std::optional<T> value;
  bool operator==(const Outcome&) const = default;
};

template <typename T, typename F>
Outcome<T> run(F f) {
  Outcome<T> o;
  try {
    o.value = f();
  } catch (const std::exception& e) {
    o.error = failureOf(e);
  }
  return o;
}

internal::DpopProofFields fieldsOf(const DpopProof& p) {
  internal::DpopProofFields f;
  f.alg = p.algorithm();
  f.key = p.key();
  f.cti.assign(p.cti().begin(), p.cti().end());
  f.iat = p.iat();
  f.action = p.action();
  f.track_namespace = p.trackNamespace();
  f.track_name = p.trackName();
  f.ath.assign(p.ath().begin(), p.ath().end());
  f.to_be_signed.assign(p.toBeSigned().begin(), p.toBeSigned().end());
  f.signature.assign(p.signature().begin(), p.signature().end());
  return f;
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

std::string describe(const std::optional<Failure>& f) {
  return f ? f->type + ": " + f->message : "accepted";
}

size_t accepted_proofs = 0;
size_t accepted_keys = 0;

bool proofAgrees(const Bytes& in, size_t max_bytes = 4096) {
  const auto fresh = run<internal::DpopProofFields>(
      [&] { return fieldsOf(DpopProof::parse(in, max_bytes)); });
  const auto reference = run<internal::DpopProofFields>(
      [&] { return internal::parseDpopProofReference(in, max_bytes); });
  if (fresh == reference) {
    accepted_proofs += fresh.value.has_value();
    return true;
  }
  CAPTURE(hex(in));
  CAPTURE(max_bytes);
  CAPTURE(describe(fresh.error));
  CAPTURE(describe(reference.error));
  CHECK(fresh == reference);
  return false;
}

internal::StrictCborOptions relaxedOptions() {
  return internal::StrictCborOptions::signedTokenInput().withAllowedTags(
      {52, 54});
}

bool keyAgrees(const Bytes& in) {
  bool ok = true;
  const auto check = [&](const auto& fresh, const auto& reference,
                         const char* path) {
    if (fresh == reference) return;
    const std::string where = path;
    CAPTURE(where);
    CAPTURE(hex(in));
    CAPTURE(describe(fresh.error));
    CAPTURE(describe(reference.error));
    CHECK(fresh == reference);
    ok = false;
  };
  const auto strict_new =
      run<CosePublicKey>([&] { return CosePublicKey::decode(in); });
  const auto strict_ref =
      run<CosePublicKey>([&] { return internal::decodeCoseKeyReference(in); });
  check(strict_new, strict_ref, "decode");
  accepted_keys += strict_new.value.has_value();

  static const auto relaxed = relaxedOptions();
  const auto relaxed_new =
      run<CosePublicKey>([&] { return internal::decodeCoseKey(in, relaxed); });
  const auto relaxed_ref = run<CosePublicKey>(
      [&] { return internal::decodeCoseKeyReference(in, relaxed); });
  check(relaxed_new, relaxed_ref, "decodeCoseKey(relaxed)");
  return ok;
}

// ---------------------------------------------------------------------------
// Corpus
// ---------------------------------------------------------------------------

struct ProofParts {
  Bytes protected_hdr;
  Bytes unprotected = {0xa0};  // encoded map
  Bytes payload;
  Bytes signature = Bytes(64, 0x5a);
  bool tagged = true;

  Bytes wire() const {
    CborWriter w(64 + protected_hdr.size() + payload.size());
    if (tagged) w.tag(18);
    w.array(4);
    w.bytes(protected_hdr);
    w.raw(unprotected);
    w.bytes(payload);
    w.bytes(signature);
    return w.take();
  }
};

Bytes protectedHeader(int64_t alg, const Bytes& key, bool with_kid = false,
                      bool reorder = false) {
  CborWriter w;
  w.map(with_kid ? 4 : 3);
  auto typ = [&] {
    w.integer(dpop_labels::TYP);
    w.text(kDpopProofType);
  };
  if (reorder) typ();
  w.integer(dpop_labels::ALG);
  w.integer(alg);
  if (with_kid) {
    w.integer(4);
    w.bytes(Bytes{'k', 'i', 'd'});
  }
  w.integer(dpop_labels::KCCS);
  w.map(1);
  w.integer(dpop_labels::KCCS_CNF);
  w.map(1);
  w.integer(dpop_labels::CNF_COSE_KEY);
  w.raw(key);
  if (!reorder) typ();
  return w.take();
}

Bytes payload(bool with_ns, bool with_track, bool extra_claim) {
  CborWriter w;
  w.map(4 + extra_claim);
  w.integer(dpop_labels::CTI);
  w.bytes(Bytes{1, 2, 3, 4});
  w.integer(dpop_labels::IAT);
  w.integer(1700000000);
  if (extra_claim) {
    w.integer(1);  // iss: ignored by this profile
    w.text("issuer");
  }
  w.integer(dpop_labels::ACTX);
  w.map(2 + with_ns + with_track);
  w.integer(actx_labels::TYPE);
  w.text(kActxTypeMoqt);
  w.integer(actx_labels::ACTION);
  w.integer(3);
  if (with_ns) {
    w.integer(actx_labels::NAMESPACE);
    w.array(2);
    w.bytes(Bytes{'l', 'i', 'v', 'e'});
    w.bytes(Bytes{});
  }
  if (with_track) {
    w.integer(actx_labels::TRACK);
    w.bytes(Bytes{'h', 'd'});
  }
  w.integer(dpop_labels::ATH);
  w.bytes(Bytes(32, 0xa7));
  return w.take();
}

// A COSE_Key with optional parameters, in writer order (not canonical).
Bytes keyWithExtras(const CosePublicKey& k, int64_t alg) {
  CborWriter w;
  const bool rsa = k.kty == cose_kty::RSA;
  w.map(rsa ? 6 : (k.kty == cose_kty::EC2 ? 7 : 6));
  w.integer(4);  // key_ops
  w.array(1);
  w.integer(2);  // verify
  w.integer(1);
  w.integer(k.kty);
  w.integer(2);  // kid
  w.bytes(Bytes{'k', '1'});
  w.integer(3);
  w.integer(alg);
  if (rsa) {
    w.integer(-1);
    w.bytes(k.n);
    w.integer(-2);
    w.bytes(k.e);
  } else {
    w.integer(-2);
    w.bytes(k.x);
    w.integer(-1);
    w.integer(*k.crv);
    if (k.kty == cose_kty::EC2) {
      w.integer(-3);
      w.bytes(k.y);
    }
  }
  return w.take();
}

struct Corpus {
  std::vector<Bytes> proofs;
  std::vector<ProofParts> parts;
  std::vector<Bytes> keys;
};

const Corpus& corpus() {
  static const Corpus c = [] {
    Corpus c;
    const auto now =
        std::chrono::system_clock::time_point(std::chrono::seconds(1700000000));
    const Bytes token{'t', 'o', 'k'};
    const MoqtBytes fields[] = {moqtBytes("a"), moqtBytes("bc")};
    const MoqtNamespace ns(fields);
    const MoqtBytes track = moqtBytes("t");
    for (int64_t alg : {ALG_ES256, ALG_ES384, ALG_EDDSA, ALG_PS256}) {
      const auto signer = DpopProofSigner::generate(alg);
      MoqtRequest bare{moqt_actions::SETUP, std::nullopt, std::nullopt};
      MoqtRequest scoped{moqt_actions::SUBSCRIBE_NAMESPACE, ns, std::nullopt};
      MoqtRequest full{moqt_actions::SUBSCRIBE, ns, track};
      const Bytes cti{9, 9};
      c.proofs.push_back(signer.createProof(bare, token, now));
      c.proofs.push_back(signer.createProof(scoped, token, now, cti));
      c.proofs.push_back(signer.createProof(full, token, now));

      const auto& key = signer.publicKey();
      c.keys.push_back(key.encode());
      c.keys.push_back(keyWithExtras(key, alg));
      for (const Bytes& k : {key.encode(), keyWithExtras(key, alg)}) {
        for (int v = 0; v < 4; ++v) {
          ProofParts p;
          p.protected_hdr = protectedHeader(alg, k, v & 1, v & 2);
          p.payload = payload(v & 1, v & 2, v == 3);
          p.tagged = v != 2;
          if (v == 1) p.unprotected = {0xa1, 0x04, 0x42, 'k', 'k'};
          c.parts.push_back(p);
          c.proofs.push_back(p.wire());
        }
      }
    }
    return c;
  }();
  return c;
}

// ---------------------------------------------------------------------------
// Mutation
// ---------------------------------------------------------------------------

constexpr uint8_t kInteresting[] = {
    0x00, 0x01, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1f, 0x20, 0x3f,
    0x40, 0x41, 0x5f, 0x60, 0x7f, 0x80, 0x9f, 0xa0, 0xa1, 0xbf,
    0xc0, 0xd2, 0xd8, 0xf4, 0xf6, 0xf7, 0xf9, 0xfb, 0xff};

Bytes mutate(Bytes b, std::mt19937& rng) {
  auto pick = [&](size_t n) {
    return std::uniform_int_distribution<size_t>(0, n - 1)(rng);
  };
  auto byte = [&]() -> uint8_t {
    return pick(2) ? kInteresting[pick(sizeof(kInteresting))]
                   : static_cast<uint8_t>(pick(256));
  };
  const size_t rounds = 1 + pick(3);
  for (size_t r = 0; r < rounds; ++r) {
    switch (b.empty() ? 1 : pick(6)) {
      case 0:
        b[pick(b.size())] = byte();
        break;
      case 1:
        b.insert(b.begin() + static_cast<std::ptrdiff_t>(pick(b.size() + 1)),
                 byte());
        break;
      case 2:
        b.erase(b.begin() + static_cast<std::ptrdiff_t>(pick(b.size())));
        break;
      case 3:
        b.resize(pick(b.size()));
        break;
      case 4:
        b[pick(b.size())] ^= static_cast<uint8_t>(1u << pick(8));
        break;
      default: {  // duplicate a short run
        const size_t at = pick(b.size());
        const size_t len = std::min<size_t>(1 + pick(8), b.size() - at);
        const Bytes run(b.begin() + static_cast<std::ptrdiff_t>(at),
                        b.begin() + static_cast<std::ptrdiff_t>(at + len));
        b.insert(b.begin() + static_cast<std::ptrdiff_t>(pick(b.size() + 1)),
                 run.begin(), run.end());
        break;
      }
    }
  }
  return b;
}

}  // namespace

TEST_SUITE("DPoP parse differential") {
  TEST_CASE("real proofs agree, for every algorithm and shape") {
    for (const auto& p : corpus().proofs) {
      REQUIRE(proofAgrees(p));
      REQUIRE_NOTHROW((void)DpopProof::parse(p));
      for (size_t max : {size_t{64}, size_t{300}, p.size(), p.size() - 1}) {
        REQUIRE(proofAgrees(p, max));
      }
    }
  }

  TEST_CASE("the signature cap admits PQC-sized signatures only in PQC mode") {
    // No post-quantum algorithm is implemented yet, so this checks the
    // size gate alone: a proof whose signature field is ML-DSA-87-sized
    // (4,627 bytes, FIPS 204) parses only in a CATAPULT_PQC_TOKEN_LIMITS
    // build, and only once the caller raises the proof size limit.
    constexpr size_t kMlDsa87Signature = 4627;
    constexpr size_t kCap = internal::kMaxDpopSignatureBytes;
    constexpr size_t kWideProof = 8192;
    static_assert(kCap == (internal::kPqcTokenLimits ? 5120 : 1024));

    ProofParts p = corpus().parts.front();
    const auto withSignature = [&](size_t n) {
      p.signature = Bytes(n, 0x5a);
      return p.wire();
    };

    // At and just over the cap, in either mode.
    const Bytes at_cap = withSignature(kCap);
    REQUIRE(proofAgrees(at_cap, kWideProof));
    CHECK(DpopProof::parse(at_cap, kWideProof).signature().size() == kCap);
    const Bytes over_cap = withSignature(kCap + 1);
    REQUIRE(proofAgrees(over_cap, kWideProof));
    CHECK_THROWS_AS((void)DpopProof::parse(over_cap, kWideProof),
                    InvalidClaimValueError);

    const Bytes pqc = withSignature(kMlDsa87Signature);
    REQUIRE(pqc.size() > 4096);
    REQUIRE(proofAgrees(pqc, kWideProof));
    // The default proof size limit rejects it in both modes.
    CHECK_THROWS_AS((void)DpopProof::parse(pqc), InvalidTokenFormatError);
    if constexpr (internal::kPqcTokenLimits) {
      const auto proof = DpopProof::parse(pqc, kWideProof);
      CHECK(proof.signature().size() == kMlDsa87Signature);
      CHECK(proof.algorithm() == ALG_ES256);
    } else {
      CHECK_THROWS_AS((void)DpopProof::parse(pqc, kWideProof),
                      InvalidClaimValueError);
    }
  }

  TEST_CASE("real COSE_Keys agree") {
    for (const auto& k : corpus().keys) {
      REQUIRE(keyAgrees(k));
      // Keys with extras are written out of canonical order: the strict
      // decode rejects them, the relaxed path accepts them.
      REQUIRE_NOTHROW((void)internal::decodeCoseKey(k, relaxedOptions()));
    }
  }

  TEST_CASE("mutated proofs agree") {
    std::mt19937 rng(0xd0b0);
    const auto& c = corpus();
    size_t n = 0, failures = 0;
    accepted_proofs = 0;
    // Sized to stay cheap under the sanitizers; fuzz_dpop_parse_diff runs
    // the same comparison at volume in CI.
    for (int round = 0; round < 250; ++round) {
      for (const auto& p : c.proofs) {
        failures += !proofAgrees(mutate(p, rng));
        ++n;
      }
      for (const auto& base : c.parts) {
        // Re-wrap mutated inner byte strings so they reach the inner parsers.
        ProofParts p = base;
        switch (rng() % 4) {
          case 0:
            p.protected_hdr = mutate(p.protected_hdr, rng);
            break;
          case 1:
            p.payload = mutate(p.payload, rng);
            break;
          case 2:
            p.unprotected = mutate(p.unprotected, rng);
            break;
          default:
            p.protected_hdr = mutate(p.protected_hdr, rng);
            p.payload = mutate(p.payload, rng);
        }
        failures += !proofAgrees(p.wire());
        ++n;
      }
      if (failures > 10) break;
    }
    MESSAGE(n << " mutated proofs, " << accepted_proofs << " accepted");
    CHECK(n >= 15000);
    CHECK(failures == 0);
  }

  TEST_CASE("proofs with mutated COSE_Keys agree") {
    std::mt19937 rng(0xc05e);
    const auto& c = corpus();
    size_t n = 0, failures = 0;
    for (int round = 0; round < 400 && failures <= 10; ++round) {
      for (const auto& k : c.keys) {
        const Bytes key = mutate(k, rng);
        failures += !keyAgrees(key);
        const auto& base = c.parts[n % c.parts.size()];
        ProofParts p = base;
        p.protected_hdr = protectedHeader(ALG_ES256, key, round & 1);
        failures += !proofAgrees(p.wire());
        ++n;
      }
    }
    MESSAGE(n << " mutated keys");
    CHECK(n >= 3200);
    CHECK(failures == 0);
  }
}
