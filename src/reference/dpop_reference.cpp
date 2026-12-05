// The libcbor-tree DPoP proof and COSE_Key decoders that DpopProof::parse
// and CosePublicKey::decode replaced, kept verbatim in behaviour as the
// reference for differential tests and fuzzing.

#include "catapult/internal/dpop_reference.hpp"

#include <cbor.h>

#include <algorithm>
#include <iterator>
#include <limits>
#include <string>
#include <string_view>

#include "catapult/dpop.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_owned.hpp"
#include "catapult/internal/cbor_writer.hpp"

namespace catapult::internal {

namespace {

// ---------------------------------------------------------------------------
// COSE_Key
// ---------------------------------------------------------------------------

constexpr int64_t kLabelKty = 1;
constexpr int64_t kLabelKid = 2;
constexpr int64_t kLabelAlg = 3;
constexpr int64_t kLabelKeyOps = 4;
constexpr int64_t kLabelCrv = -1;
constexpr int64_t kLabelX = -2;
constexpr int64_t kLabelY = -3;
constexpr int64_t kLabelD = -4;
constexpr int64_t kLabelRsaN = -1;
constexpr int64_t kLabelRsaE = -2;
constexpr int64_t kLabelRsaD = -3;

constexpr size_t kMaxKidBytes = 256;
constexpr size_t kMinRsaModulusBytes = 256;
constexpr size_t kMaxRsaModulusBytes = 512;
constexpr size_t kMaxRsaExponentBytes = 8;

[[noreturn]] void bad(const char* what) {
  throw InvalidClaimValueError(std::string("COSE_Key: ") + what);
}

bool readInt(const cbor_item_t* item, int64_t& out) {
  if (cbor_isa_uint(item)) {
    uint64_t v = cbor_get_int(item);
    if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return false;
    }
    out = static_cast<int64_t>(v);
    return true;
  }
  if (cbor_isa_negint(item)) {
    uint64_t v = cbor_get_int(item);
    if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return false;
    }
    out = -1 - static_cast<int64_t>(v);
    return true;
  }
  return false;
}

std::vector<uint8_t> readBytes(const cbor_item_t* item, size_t max,
                               const char* what) {
  if (!cbor_isa_bytestring(item) || !cbor_bytestring_is_definite(item)) {
    bad(what);
  }
  size_t len = cbor_bytestring_length(item);
  if (len > max) bad(what);
  const unsigned char* p = cbor_bytestring_handle(item);
  return std::vector<uint8_t>(p, p + len);
}

size_t coordinateSize(int64_t crv) {
  switch (crv) {
    case cose_crv::P256:
      return 32;
    case cose_crv::P384:
      return 48;
    case cose_crv::ED25519:
      return 32;
    default:
      return 0;
  }
}

bool ed25519KeyIsSafe(const std::vector<uint8_t>& x) {
  if (x.size() != 32) return false;
  uint8_t y[32];
  std::copy(x.begin(), x.end(), y);
  y[31] &= 0x7f;
  bool ge_p = y[31] == 0x7f;
  for (int i = 30; ge_p && i >= 1; --i) ge_p = y[i] == 0xff;
  if (ge_p && y[0] >= 0xed) return false;
  static constexpr uint8_t kSmallOrder[5][32] = {
      {0x01},
      {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
      {0x00},
      {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
       0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
       0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
      {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
       0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
       0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
  };
  for (const auto& bad_y : kSmallOrder) {
    if (std::equal(std::begin(y), std::end(y), std::begin(bad_y))) return false;
  }
  return true;
}

CosePublicKey coseKeyFromItem(const cbor_item_t* item) {
  if (!item || !cbor_isa_map(item) || !cbor_map_is_definite(item)) {
    bad("must be a definite-length map");
  }
  const size_t count = cbor_map_size(item);
  if (count > 16) bad("too many parameters");
  const cbor_pair* pairs = cbor_map_handle(item);

  std::optional<int64_t> kty;
  for (size_t i = 0; i < count; ++i) {
    int64_t label = 0;
    if (!readInt(pairs[i].key, label)) bad("labels must be integers");
    if (label == kLabelKty) {
      int64_t v = 0;
      if (!readInt(pairs[i].value, v)) bad("kty must be an integer");
      kty = v;
    }
  }
  if (!kty) bad("missing kty");
  if (*kty != cose_kty::EC2 && *kty != cose_kty::OKP && *kty != cose_kty::RSA) {
    bad("unsupported kty");
  }

  CosePublicKey key;
  key.kty = *kty;
  bool have_x = false, have_y = false, have_n = false, have_e = false;
  for (size_t i = 0; i < count; ++i) {
    int64_t label = 0;
    (void)readInt(pairs[i].key, label);
    const cbor_item_t* v = pairs[i].value;
    if (label == kLabelKty) continue;
    if (label == kLabelAlg) {
      int64_t a = 0;
      if (!readInt(v, a)) bad("alg must be an integer");
      key.alg = a;
      continue;
    }
    if (label == kLabelKid) {
      (void)readBytes(v, kMaxKidBytes, "kid must be a byte string");
      continue;
    }
    if (label == kLabelKeyOps) {
      if (!cbor_isa_array(v)) bad("key_ops must be an array");
      continue;
    }
    if (key.kty == cose_kty::RSA) {
      if (label == kLabelRsaN) {
        key.n = readBytes(v, kMaxRsaModulusBytes, "RSA n invalid");
        have_n = true;
      } else if (label == kLabelRsaE) {
        key.e = readBytes(v, kMaxRsaExponentBytes, "RSA e invalid");
        have_e = true;
      } else if (label <= kLabelRsaD && label >= -12) {
        bad("private key parameters are not allowed");
      } else {
        bad("unknown RSA parameter");
      }
      continue;
    }
    if (label == kLabelCrv) {
      int64_t c = 0;
      if (!readInt(v, c)) bad("crv must be an integer");
      key.crv = c;
    } else if (label == kLabelX) {
      key.x = readBytes(v, 66, "x invalid");
      have_x = true;
    } else if (label == kLabelY) {
      if (key.kty != cose_kty::EC2) bad("y is only valid for EC2");
      key.y = readBytes(v, 66, "y must be a byte string");
      have_y = true;
    } else if (label == kLabelD) {
      bad("private key parameters are not allowed");
    } else {
      bad("unknown key parameter");
    }
  }

  if (key.kty == cose_kty::RSA) {
    if (!have_n || !have_e) bad("RSA key requires n and e");
    if (key.n.size() < kMinRsaModulusBytes || key.n.front() == 0) {
      bad("RSA modulus too small or not minimally encoded");
    }
    if (key.e.empty() || key.e.front() == 0) bad("RSA exponent invalid");
  } else {
    if (!key.crv) bad("missing crv");
    const bool ec2_ok =
        key.kty == cose_kty::EC2 &&
        (*key.crv == cose_crv::P256 || *key.crv == cose_crv::P384);
    const bool okp_ok =
        key.kty == cose_kty::OKP && *key.crv == cose_crv::ED25519;
    if (!ec2_ok && !okp_ok) bad("unsupported curve");
    const size_t w = coordinateSize(*key.crv);
    if (!have_x || key.x.size() != w) bad("x has the wrong length");
    if (key.kty == cose_kty::OKP && !ed25519KeyIsSafe(key.x)) {
      bad("Ed25519 key is a small-order point or not canonical");
    }
    if (key.kty == cose_kty::EC2 && (!have_y || key.y.size() != w)) {
      bad("y has the wrong length");
    }
  }
  if (key.alg && !key.supportsAlgorithm(*key.alg)) {
    bad("alg is inconsistent with the key");
  }
  return key;
}

// ---------------------------------------------------------------------------
// DPoP proof
// ---------------------------------------------------------------------------

constexpr uint64_t kCoseSign1Tag = 18;
constexpr size_t kMaxSignatureBytes = 1024;
constexpr size_t kMaxActxFields = 32;
constexpr size_t kMaxActxFieldBytes = 4096;
constexpr int64_t kHeaderKid = 4;

[[noreturn]] void malformed(const char* what) {
  throw InvalidClaimValueError(std::string("DPoP proof: ") + what);
}

StrictCborOptions proofCborOptions(size_t max_bytes) {
  StrictCborOptions o;
  o.max_bytes = max_bytes;
  o.max_depth = 8;
  o.require_canonical_map_order = false;
  o.require_shortest_integer = false;
  o.require_preferred_floats = false;
  return o;
}

std::span<const uint8_t> bstr(const cbor_item_t* item, size_t max,
                              const char* what) {
  if (!cbor_isa_bytestring(item) || !cbor_bytestring_is_definite(item)) {
    malformed(what);
  }
  const size_t len = cbor_bytestring_length(item);
  if (len > max) malformed(what);
  return {cbor_bytestring_handle(item), len};
}

std::string_view tstr(const cbor_item_t* item, size_t max, const char* what) {
  if (!cbor_isa_string(item) || !cbor_string_is_definite(item)) {
    malformed(what);
  }
  const size_t len = cbor_string_length(item);
  if (len > max) malformed(what);
  return {reinterpret_cast<const char*>(cbor_string_handle(item)), len};
}

const cbor_item_t* findIntKey(const cbor_item_t* map, int64_t key) {
  const size_t n = cbor_map_size(map);
  const cbor_pair* pairs = cbor_map_handle(map);
  for (size_t i = 0; i < n; ++i) {
    int64_t k = 0;
    if (readInt(pairs[i].key, k) && k == key) return pairs[i].value;
  }
  return nullptr;
}

std::vector<uint8_t> buildToBeSigned(std::span<const uint8_t> protected_hdr,
                                     std::span<const uint8_t> payload) {
  CborWriter w(32 + protected_hdr.size() + payload.size());
  w.array(4);
  w.text("Signature1");
  w.bytes(protected_hdr);
  w.bytes({});
  w.bytes(payload);
  return w.take();
}

}  // namespace

CosePublicKey decodeCoseKeyReference(std::span<const uint8_t> cbor,
                                     const StrictCborOptions& opts) {
  auto item = loadStrict(cbor, opts);
  return coseKeyFromItem(item.get());
}

CosePublicKey decodeCoseKeyReference(std::span<const uint8_t> cbor) {
  StrictCborOptions opts;
  opts.max_bytes = 2048;
  opts.max_depth = 4;
  return decodeCoseKeyReference(cbor, opts);
}

DpopProofFields parseDpopProofReference(std::span<const uint8_t> wire,
                                        size_t max_bytes) {
  if (wire.empty() || wire.size() > max_bytes) {
    throw InvalidTokenFormatError();
  }
  auto opts = proofCborOptions(max_bytes);
  opts.allowed_tags = {kCoseSign1Tag};
  auto outer = loadStrict(wire, opts);

  CborItemPtr untagged;
  cbor_item_t* sign1 = outer.get();
  if (cbor_isa_tag(sign1)) {
    if (cbor_tag_value(sign1) != kCoseSign1Tag) malformed("unexpected tag");
    untagged = CborItemPtr(cbor_tag_item(sign1));
    sign1 = untagged.get();
  }
  if (!cbor_isa_array(sign1) || cbor_array_size(sign1) != 4) {
    malformed("must be a COSE_Sign1 array");
  }
  cbor_item_t** parts = cbor_array_handle(sign1);

  DpopProofFields p;
  const auto protected_bytes = bstr(parts[0], max_bytes, "protected header");
  const auto payload_bytes = bstr(parts[2], max_bytes, "payload");
  const auto sig = bstr(parts[3], kMaxSignatureBytes, "signature");
  if (protected_bytes.empty()) malformed("protected header is empty");

  if (!cbor_isa_map(parts[1])) malformed("unprotected header must be a map");
  {
    const size_t n = cbor_map_size(parts[1]);
    const cbor_pair* pairs = cbor_map_handle(parts[1]);
    for (size_t i = 0; i < n; ++i) {
      int64_t k = 0;
      if (!readInt(pairs[i].key, k) || k != kHeaderKid) {
        malformed("unprotected header carries a disallowed parameter");
      }
    }
  }

  auto hdr = loadStrict(protected_bytes, proofCborOptions(max_bytes));
  if (!cbor_isa_map(hdr.get())) malformed("protected header must be a map");
  bool have_alg = false, have_typ = false, have_kccs = false;
  {
    const size_t n = cbor_map_size(hdr.get());
    const cbor_pair* pairs = cbor_map_handle(hdr.get());
    for (size_t i = 0; i < n; ++i) {
      int64_t k = 0;
      if (!readInt(pairs[i].key, k))
        malformed("header labels must be integers");
      const cbor_item_t* v = pairs[i].value;
      switch (k) {
        case dpop_labels::ALG:
          if (!readInt(v, p.alg)) malformed("alg must be an integer");
          have_alg = true;
          break;
        case dpop_labels::TYP:
          if (tstr(v, 64, "typ must be a text string") != kDpopProofType) {
            malformed("typ is not dpop-proof+cwt");
          }
          have_typ = true;
          break;
        case dpop_labels::KCCS: {
          if (!cbor_isa_map(v)) malformed("kccs must be a map");
          const cbor_item_t* cnf = findIntKey(v, dpop_labels::KCCS_CNF);
          if (!cnf || !cbor_isa_map(cnf) || cbor_map_size(cnf) != 1) {
            malformed("kccs must carry cnf with exactly one COSE_Key");
          }
          const cbor_item_t* key = findIntKey(cnf, dpop_labels::CNF_COSE_KEY);
          if (!key) malformed("kccs cnf must carry a COSE_Key");
          p.key = coseKeyFromItem(key);
          have_kccs = true;
          break;
        }
        case kHeaderKid:
          (void)bstr(v, 256, "kid must be a byte string");
          break;
        default:
          malformed("protected header carries an unsupported parameter");
      }
    }
  }
  if (!have_alg || !have_typ || !have_kccs) {
    malformed("protected header requires alg, typ and kccs");
  }

  auto claims = loadStrict(payload_bytes, proofCborOptions(max_bytes));
  if (!cbor_isa_map(claims.get())) malformed("payload must be a map");
  bool have_cti = false, have_iat = false, have_actx = false, have_ath = false;
  {
    const size_t n = cbor_map_size(claims.get());
    const cbor_pair* pairs = cbor_map_handle(claims.get());
    for (size_t i = 0; i < n; ++i) {
      int64_t k = 0;
      if (!readInt(pairs[i].key, k)) malformed("claim keys must be integers");
      const cbor_item_t* v = pairs[i].value;
      switch (k) {
        case dpop_labels::CTI: {
          const auto c = bstr(v, 1024, "cti must be a byte string");
          if (c.empty()) malformed("cti must not be empty");
          p.cti.assign(c.begin(), c.end());
          have_cti = true;
          break;
        }
        case dpop_labels::IAT:
          if (!readInt(v, p.iat)) malformed("iat must be an integer");
          have_iat = true;
          break;
        case dpop_labels::ATH: {
          const auto a = bstr(v, 32, "ath must be a byte string");
          if (a.size() != 32) malformed("ath must be a SHA-256 hash");
          p.ath.assign(a.begin(), a.end());
          have_ath = true;
          break;
        }
        case dpop_labels::ACTX: {
          if (!cbor_isa_map(v)) malformed("actx must be a map");
          bool have_type = false, have_action = false;
          const size_t m = cbor_map_size(v);
          const cbor_pair* ap = cbor_map_handle(v);
          for (size_t j = 0; j < m; ++j) {
            if (!cbor_isa_uint(ap[j].key)) malformed("actx keys must be uints");
            const cbor_item_t* av = ap[j].value;
            switch (cbor_get_int(ap[j].key)) {
              case actx_labels::TYPE:
                if (tstr(av, 64, "actx type must be text") != kActxTypeMoqt) {
                  malformed("actx type is not moqt");
                }
                have_type = true;
                break;
              case actx_labels::ACTION: {
                if (!cbor_isa_uint(av) ||
                    cbor_get_int(av) > static_cast<uint64_t>(
                                           std::numeric_limits<int>::max())) {
                  malformed("actx action must be a small uint");
                }
                p.action = static_cast<int>(cbor_get_int(av));
                have_action = true;
                break;
              }
              case actx_labels::NAMESPACE: {
                if (!cbor_isa_array(av) ||
                    cbor_array_size(av) > kMaxActxFields) {
                  malformed("actx namespace must be an array of fields");
                }
                std::vector<std::vector<uint8_t>> ns;
                ns.reserve(cbor_array_size(av));
                cbor_item_t** f = cbor_array_handle(av);
                for (size_t x = 0; x < cbor_array_size(av); ++x) {
                  const auto b = bstr(f[x], kMaxActxFieldBytes,
                                      "actx namespace field must be bytes");
                  ns.emplace_back(b.begin(), b.end());
                }
                p.track_namespace = std::move(ns);
                break;
              }
              case actx_labels::TRACK: {
                const auto b = bstr(av, kMaxActxFieldBytes,
                                    "actx track must be a byte string");
                p.track_name.emplace(b.begin(), b.end());
                break;
              }
              default:
                malformed("actx carries an unknown key");
            }
          }
          if (!have_type || !have_action)
            malformed("actx requires type and action");
          have_actx = true;
          break;
        }
        default:
          break;
      }
    }
  }
  if (!have_cti || !have_iat || !have_actx || !have_ath) {
    malformed("payload requires cti, iat, actx and ath");
  }

  p.signature.assign(sig.begin(), sig.end());
  p.to_be_signed = buildToBeSigned(protected_bytes, payload_bytes);
  return p;
}

CosePublicKey coseKeyFromItemReference(const cbor_item_t* item) {
  return coseKeyFromItem(item);
}

}  // namespace catapult::internal
