// Differential fuzzer: DpopProof::parse and the COSE_Key decoders must agree
// with the libcbor reference decoders (internal::parseDpopProofReference,
// internal::decodeCoseKeyReference) on every input: both throw the same
// exception class (and the same message for the profile's own rejections),
// or both succeed with equal fields.
//
// The first byte picks where the rest goes, so mutations reach the inner
// parsers without first having to keep the outer envelope intact:
//   0: the whole proof         1: the protected header of a fixed proof
//   2: the payload of a fixed proof
//   3: a COSE_Key, decoded strictly, under token rules, and inside kccs

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <typeinfo>
#include <vector>

#include "catapult/cose_key.hpp"
#include "catapult/dpop.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/internal/cose_key_decode.hpp"
#include "catapult/internal/dpop_reference.hpp"
#include "catapult/internal/strict_cbor.hpp"

using namespace catapult;
using Bytes = std::vector<uint8_t>;

namespace {

struct Outcome {
  std::string error;
  std::string message;
  std::optional<internal::DpopProofFields> proof;
  std::optional<CosePublicKey> key;
  bool operator==(const Outcome&) const = default;
};

template <typename F>
Outcome run(F f) {
  Outcome o;
  try {
    f(o);
  } catch (const std::exception& e) {
    o.error = typeid(e).name();
    // The two CBOR validators word their rejections differently.
    if (!dynamic_cast<const InvalidCborError*>(&e)) o.message = e.what();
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

Bytes protectedHeader(std::span<const uint8_t> key) {
  internal::CborWriter w;
  w.map(3);
  w.integer(dpop_labels::ALG);
  w.integer(ALG_ES256);
  w.integer(dpop_labels::KCCS);
  w.map(1);
  w.integer(dpop_labels::KCCS_CNF);
  w.map(1);
  w.integer(dpop_labels::CNF_COSE_KEY);
  w.raw(key);
  w.integer(dpop_labels::TYP);
  w.text(kDpopProofType);
  return w.take();
}

Bytes payload() {
  internal::CborWriter w;
  w.map(4);
  w.integer(dpop_labels::IAT);
  w.integer(1700000000);
  w.integer(dpop_labels::CTI);
  w.bytes(Bytes{1, 2, 3, 4});
  w.integer(dpop_labels::ACTX);
  w.map(2);
  w.integer(actx_labels::TYPE);
  w.text(kActxTypeMoqt);
  w.integer(actx_labels::ACTION);
  w.integer(4);
  w.integer(dpop_labels::ATH);
  w.bytes(Bytes(32, 0xa7));
  return w.take();
}

Bytes wrap(std::span<const uint8_t> protected_hdr,
           std::span<const uint8_t> claims) {
  internal::CborWriter w;
  w.tag(18);
  w.array(4);
  w.bytes(protected_hdr);
  w.map(0);
  w.bytes(claims);
  w.bytes(Bytes(64, 0x5a));
  return w.take();
}

void compareProof(std::span<const uint8_t> wire) {
  const Outcome fresh =
      run([&](Outcome& o) { o.proof = fieldsOf(DpopProof::parse(wire)); });
  const Outcome reference = run(
      [&](Outcome& o) { o.proof = internal::parseDpopProofReference(wire); });
  if (!(fresh == reference)) std::abort();
}

void compareKey(std::span<const uint8_t> in) {
  static const auto relaxed =
      internal::StrictCborOptions::signedTokenInput().withAllowedTags({52, 54});
  if (!(run([&](Outcome& o) { o.key = CosePublicKey::decode(in); }) ==
        run([&](Outcome& o) {
          o.key = internal::decodeCoseKeyReference(in);
        }))) {
    std::abort();
  }
  if (!(run([&](Outcome& o) {
          o.key = internal::decodeCoseKey(in, relaxed);
        }) == run([&](Outcome& o) {
          o.key = internal::decodeCoseKeyReference(in, relaxed);
        }))) {
    std::abort();
  }
  compareProof(wrap(protectedHeader(in), payload()));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  static const Bytes kKey =
      CoseSigningKey::generate(ALG_ES256).publicKey().encode();
  static const Bytes kProtected = protectedHeader(kKey);
  static const Bytes kPayload = payload();
  const auto in = std::span<const uint8_t>(data, size).subspan(1);
  switch (data[0] % 4) {
    case 0:
      compareProof(in);
      break;
    case 1:
      compareProof(wrap(in, kPayload));
      break;
    case 2:
      compareProof(wrap(kProtected, in));
      break;
    default:
      compareKey(in);
      break;
  }
  return 0;
}
