#include "catapult/cose_key.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <limits>
#include <string>

#include "catapult/base64.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_reader.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/internal/cose_key_decode.hpp"
#include "catapult/internal/ecdsa.hpp"

namespace catapult {

namespace {

// COSE_Key labels (RFC 9052 §7.1, RFC 9053 §7).
constexpr int64_t kLabelKty = 1;
constexpr int64_t kLabelKid = 2;
constexpr int64_t kLabelAlg = 3;
constexpr int64_t kLabelKeyOps = 4;
constexpr int64_t kLabelCrv = -1;   // EC2 / OKP
constexpr int64_t kLabelX = -2;     // EC2 / OKP
constexpr int64_t kLabelY = -3;     // EC2
constexpr int64_t kLabelD = -4;     // EC2 / OKP private
constexpr int64_t kLabelRsaN = -1;  // RSA
constexpr int64_t kLabelRsaE = -2;  // RSA
constexpr int64_t kLabelRsaD = -3;  // RSA private (-3 .. -12 all private)

constexpr size_t kMaxKidBytes = 256;
constexpr size_t kMinRsaModulusBytes = 256;  // 2048 bits
constexpr size_t kMaxRsaModulusBytes = 512;  // 4096 bits
constexpr size_t kMaxRsaExponentBytes = 8;

[[noreturn]] void bad(const char* what) {
  throw InvalidClaimValueError(std::string("COSE_Key: ") + what);
}

// An integer that fits in int64_t, consumed. Anything else is left unread.
bool readInt(internal::CborReader& r, int64_t& out) {
  internal::CborReader probe = r;
  switch (probe.peekType()) {
    case internal::CborType::Uint: {
      const uint64_t v = probe.readUint();
      if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        return false;
      }
      out = static_cast<int64_t>(v);
      break;
    }
    case internal::CborType::Negint:
      // Below -2^63 only when the caller's options let it through.
      try {
        out = probe.readInt();
      } catch (const InvalidCborError&) {
        return false;
      }
      break;
    default:
      return false;
  }
  r = probe;
  return true;
}

std::vector<uint8_t> readBytes(internal::CborReader& r, size_t max,
                               const char* what) {
  if (r.peekType() != internal::CborType::Bytes) bad(what);
  const auto b = r.readBytes();
  if (b.size() > max) bad(what);
  return std::vector<uint8_t>(b.begin(), b.end());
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

// RFC 8032 public keys: reject non-canonical encodings (y >= p) and the
// eight small-order points. A token bound to a small-order key would accept
// signatures forged without any private key. Compared with the sign bit
// cleared, the five y values below cover all eight torsion points.
bool ed25519KeyIsSafe(const std::vector<uint8_t>& x) {
  if (x.size() != 32) return false;
  uint8_t y[32];
  std::copy(x.begin(), x.end(), y);
  y[31] &= 0x7f;
  // p = 2^255 - 19, little-endian: ed ff .. ff 7f. y >= p is non-canonical.
  bool ge_p = y[31] == 0x7f;
  for (int i = 30; ge_p && i >= 1; --i) ge_p = y[i] == 0xff;
  if (ge_p && y[0] >= 0xed) return false;
  static constexpr uint8_t kSmallOrder[5][32] = {
      {0x01},  // identity
      {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},  // order 2
      {0x00},                                                        // order 4
      {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
       0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
       0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},  // order 8
      {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
       0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
       0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},  // order 8
  };
  for (const auto& bad_y : kSmallOrder) {
    if (std::equal(std::begin(y), std::end(y), std::begin(bad_y))) return false;
  }
  return true;
}

Sha256Digest sha256(std::span<const uint8_t> data) {
  Sha256Digest out{};
  SHA256(data.data(), data.size(), out.data());
  return out;
}

struct EvpPkeyCtxFree {
  void operator()(EVP_PKEY_CTX* c) const noexcept { EVP_PKEY_CTX_free(c); }
};
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxFree>;
struct MdCtxFree {
  void operator()(EVP_MD_CTX* c) const noexcept { EVP_MD_CTX_free(c); }
};
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxFree>;
struct ParamBldFree {
  void operator()(OSSL_PARAM_BLD* b) const noexcept { OSSL_PARAM_BLD_free(b); }
};
struct ParamFree {
  void operator()(OSSL_PARAM* p) const noexcept { OSSL_PARAM_free(p); }
};
struct BnFree {
  void operator()(BIGNUM* b) const noexcept { BN_free(b); }
};
using BnPtr = std::unique_ptr<BIGNUM, BnFree>;
struct PkeyFree {
  void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;

const char* curveName(int64_t crv) {
  return crv == cose_crv::P256   ? "P-256"
         : crv == cose_crv::P384 ? "P-384"
                                 : nullptr;
}

const EVP_MD* digestFor(int64_t alg) {
  switch (alg) {
    case ALG_ES256:
    case ALG_PS256:
      return EVP_sha256();
    case ALG_ES384:
      return EVP_sha384();
    default:
      return nullptr;  // EdDSA: one-shot, no external digest
  }
}

size_t ecdsaComponentBytes(int64_t alg) {
  return alg == ALG_ES256 ? 32 : alg == ALG_ES384 ? 48 : 0;
}

// Build an EVP_PKEY from a validated COSE public key. Point-on-curve and
// modulus-size checks happen here so a cached verifier is always sound.
PkeyPtr importPublicKey(const CosePublicKey& key) {
  if (key.kty == cose_kty::OKP) {
    EVP_PKEY* k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                              key.x.data(), key.x.size());
    if (!k) throw CryptoError("Ed25519 public key import failed");
    return PkeyPtr(k);
  }

  std::unique_ptr<OSSL_PARAM_BLD, ParamBldFree> bld(OSSL_PARAM_BLD_new());
  if (!bld) throw CryptoError("OSSL_PARAM_BLD_new failed");
  const char* type = nullptr;
  std::vector<uint8_t> point;
  BnPtr n, e;
  if (key.kty == cose_kty::EC2) {
    type = "EC";
    point.reserve(1 + key.x.size() + key.y.size());
    point.push_back(0x04);
    point.insert(point.end(), key.x.begin(), key.x.end());
    point.insert(point.end(), key.y.begin(), key.y.end());
    if (!OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                         curveName(*key.crv), 0) ||
        !OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                          point.data(), point.size())) {
      throw CryptoError("EC param build failed");
    }
  } else if (key.kty == cose_kty::RSA) {
    type = "RSA";
    n.reset(BN_bin2bn(key.n.data(), static_cast<int>(key.n.size()), nullptr));
    e.reset(BN_bin2bn(key.e.data(), static_cast<int>(key.e.size()), nullptr));
    if (!n || !e ||
        !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) ||
        !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e.get())) {
      throw CryptoError("RSA param build failed");
    }
  } else {
    throw CryptoError("unsupported COSE key type");
  }
  std::unique_ptr<OSSL_PARAM, ParamFree> params(
      OSSL_PARAM_BLD_to_param(bld.get()));
  PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
  if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0) {
    throw CryptoError("public key import init failed");
  }
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) <=
          0 ||
      !raw) {
    throw CryptoError("public key import failed");
  }
  PkeyPtr pkey(raw);
  // EVP_PKEY_fromdata does not prove the point lies on the curve; an
  // off-curve point enables invalid-curve attacks. Check explicitly.
  PkeyCtxPtr check(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr));
  if (!check || EVP_PKEY_public_check(check.get()) != 1) {
    throw CryptoError("public key failed validation");
  }
  if (key.kty == cose_kty::RSA) {
    const int bits = EVP_PKEY_get_bits(pkey.get());
    if (bits < 2048 || bits > 4096)
      throw CryptoError("RSA modulus size out of range");
  }
  return pkey;
}

std::vector<uint8_t> bnToFixed(const BIGNUM* bn, size_t width) {
  std::vector<uint8_t> out(width);
  if (BN_bn2binpad(bn, out.data(), static_cast<int>(width)) !=
      static_cast<int>(width)) {
    throw CryptoError("big number does not fit");
  }
  return out;
}

std::vector<uint8_t> bnToMinimal(const BIGNUM* bn) {
  std::vector<uint8_t> out(static_cast<size_t>(BN_num_bytes(bn)));
  BN_bn2bin(bn, out.data());
  return out;
}

CosePublicKey exportPublicKey(EVP_PKEY* pkey, int64_t alg) {
  CosePublicKey key;
  if (alg == ALG_EDDSA) {
    key.kty = cose_kty::OKP;
    key.crv = cose_crv::ED25519;
    key.x.resize(32);
    size_t len = key.x.size();
    if (EVP_PKEY_get_raw_public_key(pkey, key.x.data(), &len) != 1 ||
        len != 32) {
      throw CryptoError("Ed25519 public key export failed");
    }
    return key;
  }
  if (alg == ALG_ES256 || alg == ALG_ES384) {
    key.kty = cose_kty::EC2;
    key.crv = alg == ALG_ES256 ? cose_crv::P256 : cose_crv::P384;
    BIGNUM* x = nullptr;
    BIGNUM* y = nullptr;
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x) ||
        !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y)) {
      BN_free(x);
      BN_free(y);
      throw CryptoError("EC public key export failed");
    }
    BnPtr xg(x), yg(y);
    const size_t w = coordinateSize(*key.crv);
    key.x = bnToFixed(x, w);
    key.y = bnToFixed(y, w);
    return key;
  }
  if (alg == ALG_PS256) {
    key.kty = cose_kty::RSA;
    BIGNUM* n = nullptr;
    BIGNUM* e = nullptr;
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) ||
        !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e)) {
      BN_free(n);
      BN_free(e);
      throw CryptoError("RSA public key export failed");
    }
    BnPtr ng(n), eg(e);
    key.n = bnToMinimal(n);
    key.e = bnToMinimal(e);
    return key;
  }
  throw CryptoError("unsupported DPoP signing algorithm");
}

// Confirm a private key's type/curve matches the declared algorithm.
void checkKeyMatchesAlg(EVP_PKEY* pkey, int64_t alg) {
  switch (alg) {
    case ALG_EDDSA:
      if (EVP_PKEY_get_id(pkey) == EVP_PKEY_ED25519) return;
      break;
    case ALG_ES256:
    case ALG_ES384: {
      if (EVP_PKEY_get_id(pkey) != EVP_PKEY_EC) break;
      char group[32] = {0};
      size_t glen = 0;
      if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                         group, sizeof(group), &glen) != 1) {
        break;
      }
      const std::string g(group, glen);
      if (alg == ALG_ES256 && (g == "prime256v1" || g == "P-256")) return;
      if (alg == ALG_ES384 && (g == "secp384r1" || g == "P-384")) return;
      break;
    }
    case ALG_PS256:
      if (EVP_PKEY_get_id(pkey) == EVP_PKEY_RSA &&
          EVP_PKEY_get_bits(pkey) >= 2048 && EVP_PKEY_get_bits(pkey) <= 4096) {
        return;
      }
      break;
    default:
      break;
  }
  throw CryptoError("private key does not match the requested algorithm");
}

std::vector<uint8_t> rawToDerEcdsa(std::span<const uint8_t> raw, size_t comp) {
  BnPtr r(BN_bin2bn(raw.data(), static_cast<int>(comp), nullptr));
  BnPtr s(BN_bin2bn(raw.data() + comp, static_cast<int>(comp), nullptr));
  if (!r || !s) return {};
  ECDSA_SIG* sig = ECDSA_SIG_new();
  if (!sig) return {};
  if (ECDSA_SIG_set0(sig, r.get(), s.get()) != 1) {
    ECDSA_SIG_free(sig);
    return {};
  }
  (void)r.release();
  (void)s.release();
  int len = i2d_ECDSA_SIG(sig, nullptr);
  std::vector<uint8_t> der(len > 0 ? static_cast<size_t>(len) : 0);
  unsigned char* p = der.data();
  if (len <= 0 || i2d_ECDSA_SIG(sig, &p) != len) der.clear();
  ECDSA_SIG_free(sig);
  return der;
}

std::vector<uint8_t> derToRawEcdsa(std::span<const uint8_t> der, size_t comp) {
  const unsigned char* p = der.data();
  ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
  if (!sig) throw CryptoError("ECDSA signature decode failed");
  const BIGNUM* r = nullptr;
  const BIGNUM* s = nullptr;
  ECDSA_SIG_get0(sig, &r, &s);
  std::vector<uint8_t> raw(2 * comp);
  const bool ok = BN_bn2binpad(r, raw.data(), static_cast<int>(comp)) ==
                      static_cast<int>(comp) &&
                  BN_bn2binpad(s, raw.data() + comp, static_cast<int>(comp)) ==
                      static_cast<int>(comp);
  ECDSA_SIG_free(sig);
  if (!ok) throw CryptoError("ECDSA signature component too large");
  return raw;
}

bool configurePss(EVP_PKEY_CTX* pctx) {
  return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
         EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0 &&
         EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) > 0;
}

}  // namespace

// ---------------------------------------------------------------------------
// CosePublicKey
// ---------------------------------------------------------------------------

CosePublicKey CosePublicKey::decode(std::span<const uint8_t> cbor) {
  static const internal::StrictCborOptions kOpts = [] {
    internal::StrictCborOptions o;
    o.max_bytes = 2048;
    o.max_depth = 4;
    return o;
  }();
  return internal::decodeCoseKey(cbor, kOpts);
}

CosePublicKey internal::decodeCoseKey(std::span<const uint8_t> cbor,
                                      const StrictCborOptions& opts) {
  validateStrict(cbor, opts);
  CborReader r(cbor);
  return readCoseKey(r);
}

CosePublicKey internal::readCoseKey(CborReader& r) {
  if (r.peekType() != CborType::Map) bad("must be a definite-length map");
  CborReader pass1 = r;
  r.skip();
  const size_t count = pass1.readMapHeader();
  if (count > 16) bad("too many parameters");
  const CborReader pairs = pass1;

  // First pass: kty decides how negative labels are interpreted.
  std::optional<int64_t> kty;
  for (size_t i = 0; i < count; ++i) {
    int64_t label = 0;
    if (!readInt(pass1, label)) bad("labels must be integers");
    if (label == kLabelKty) {
      int64_t v = 0;
      if (!readInt(pass1, v)) bad("kty must be an integer");
      kty = v;
    } else {
      pass1.skip();
    }
  }
  if (!kty) bad("missing kty");
  if (*kty != cose_kty::EC2 && *kty != cose_kty::OKP && *kty != cose_kty::RSA) {
    bad("unsupported kty");
  }

  CosePublicKey key;
  key.kty = *kty;
  bool have_x = false, have_y = false, have_n = false, have_e = false;
  CborReader v = pairs;
  for (size_t i = 0; i < count; ++i) {
    int64_t label = 0;
    (void)readInt(v, label);  // checked in the first pass
    if (label == kLabelKty) {
      v.skip();
      continue;
    }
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
      if (v.peekType() != CborType::Array) bad("key_ops must be an array");
      v.skip();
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
    // EC2 / OKP
    if (label == kLabelCrv) {
      int64_t c = 0;
      if (!readInt(v, c)) bad("crv must be an integer");
      key.crv = c;
    } else if (label == kLabelX) {
      key.x = readBytes(v, 66, "x invalid");
      have_x = true;
    } else if (label == kLabelY) {
      // A boolean y (compressed point) is not accepted.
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

bool CosePublicKey::supportsAlgorithm(int64_t alg_id) const noexcept {
  switch (alg_id) {
    case ALG_ES256:
      return kty == cose_kty::EC2 && crv == cose_crv::P256;
    case ALG_ES384:
      return kty == cose_kty::EC2 && crv == cose_crv::P384;
    case ALG_EDDSA:
      return kty == cose_kty::OKP && crv == cose_crv::ED25519;
    case ALG_PS256:
      return kty == cose_kty::RSA;
    default:
      return false;
  }
}

std::vector<uint8_t> CosePublicKey::encode() const {
  // Deterministic order: 1, 3, -1, -2, -3 (encoded-key bytewise order).
  internal::CborWriter w(160 + n.size());
  if (kty == cose_kty::RSA) {
    w.map(alg ? 4 : 3);
    w.integer(kLabelKty);
    w.integer(kty);
    if (alg) {
      w.integer(kLabelAlg);
      w.integer(*alg);
    }
    w.integer(kLabelRsaN);
    w.bytes(n);
    w.integer(kLabelRsaE);
    w.bytes(e);
    return w.take();
  }
  const bool ec2 = kty == cose_kty::EC2;
  w.map((ec2 ? 4 : 3) + (alg ? 1 : 0));
  w.integer(kLabelKty);
  w.integer(kty);
  if (alg) {
    w.integer(kLabelAlg);
    w.integer(*alg);
  }
  w.integer(kLabelCrv);
  w.integer(crv.value_or(0));
  w.integer(kLabelX);
  w.bytes(x);
  if (ec2) {
    w.integer(kLabelY);
    w.bytes(y);
  }
  return w.take();
}

Sha256Digest CosePublicKey::thumbprint() const {
  // RFC 9679 §3: deterministic CBOR of exactly the required parameters for
  // the key type — EC2 {kty, crv, x, y}, OKP {kty, crv, x}, RSA {kty, n, e}.
  internal::CborWriter w(160 + n.size());
  if (kty == cose_kty::RSA) {
    w.map(3);
    w.integer(kLabelKty);
    w.integer(kty);
    w.integer(kLabelRsaN);
    w.bytes(n);
    w.integer(kLabelRsaE);
    w.bytes(e);
  } else {
    const bool ec2 = kty == cose_kty::EC2;
    w.map(ec2 ? 4 : 3);
    w.integer(kLabelKty);
    w.integer(kty);
    w.integer(kLabelCrv);
    w.integer(crv.value_or(0));
    w.integer(kLabelX);
    w.bytes(x);
    if (ec2) {
      w.integer(kLabelY);
      w.bytes(y);
    }
  }
  return sha256(w.data());
}

Sha256Digest CosePublicKey::jwkThumbprint() const {
  // RFC 7638 §3.2: required members only, lexicographic order, no
  // whitespace. base64url values carry no padding and need no escaping.
  std::string json;
  if (kty == cose_kty::RSA) {
    json = R"({"e":")" + base64UrlEncode(e) + R"(","kty":"RSA","n":")" +
           base64UrlEncode(n) + R"("})";
  } else if (kty == cose_kty::OKP) {
    json =
        R"({"crv":"Ed25519","kty":"OKP","x":")" + base64UrlEncode(x) + R"("})";
  } else {
    const char* crv_name = *crv == cose_crv::P256 ? "P-256" : "P-384";
    json = std::string(R"({"crv":")") + crv_name + R"(","kty":"EC","x":")" +
           base64UrlEncode(x) + R"(","y":")" + base64UrlEncode(y) + R"("})";
  }
  return sha256({reinterpret_cast<const uint8_t*>(json.data()), json.size()});
}

// ---------------------------------------------------------------------------
// CoseVerifier
// ---------------------------------------------------------------------------

std::shared_ptr<const CoseVerifier> CoseVerifier::create(
    const CosePublicKey& key, int64_t alg_id) {
  if (!key.supportsAlgorithm(alg_id)) {
    throw CryptoError("key type does not match the signature algorithm");
  }
  PkeyPtr pkey = importPublicKey(key);
  return std::shared_ptr<const CoseVerifier>(
      new CoseVerifier(pkey.release(), alg_id));
}

CoseVerifier::~CoseVerifier() { EVP_PKEY_free(key_); }

bool CoseVerifier::verify(std::span<const uint8_t> data,
                          std::span<const uint8_t> signature) const noexcept {
  MdCtxPtr md(EVP_MD_CTX_new());
  if (!md) return false;
  EVP_PKEY_CTX* pctx = nullptr;
  if (alg_ == ALG_EDDSA) {
    if (signature.size() != 64) return false;
    if (EVP_DigestVerifyInit(md.get(), nullptr, nullptr, nullptr, key_) != 1) {
      return false;
    }
    return EVP_DigestVerify(md.get(), signature.data(), signature.size(),
                            data.data(), data.size()) == 1;
  }
  std::vector<uint8_t> der;
  std::span<const uint8_t> sig = signature;
  if (alg_ == ALG_ES256 || alg_ == ALG_ES384) {
    const size_t comp = ecdsaComponentBytes(alg_);
    if (signature.size() != 2 * comp) return false;
    der = rawToDerEcdsa(signature, comp);
    if (der.empty()) return false;
    sig = der;
  }
  if (EVP_DigestVerifyInit(md.get(), &pctx, digestFor(alg_), nullptr, key_) !=
      1) {
    return false;
  }
  if (alg_ == ALG_PS256 && !configurePss(pctx)) return false;
  return EVP_DigestVerify(md.get(), sig.data(), sig.size(), data.data(),
                          data.size()) == 1;
}

// ---------------------------------------------------------------------------
// CoseSigningKey
// ---------------------------------------------------------------------------

CoseSigningKey::CoseSigningKey(EVP_PKEY* key, int64_t alg)
    : key_(key), alg_(alg), public_key_(exportPublicKey(key, alg)) {}

CoseSigningKey::CoseSigningKey(CoseSigningKey&& o) noexcept
    : key_(o.key_), alg_(o.alg_), public_key_(std::move(o.public_key_)) {
  o.key_ = nullptr;
}

CoseSigningKey& CoseSigningKey::operator=(CoseSigningKey&& o) noexcept {
  if (this != &o) {
    EVP_PKEY_free(key_);
    key_ = o.key_;
    alg_ = o.alg_;
    public_key_ = std::move(o.public_key_);
    o.key_ = nullptr;
  }
  return *this;
}

CoseSigningKey::~CoseSigningKey() { EVP_PKEY_free(key_); }

CoseSigningKey CoseSigningKey::generate(int64_t alg_id) {
  EVP_PKEY* k = nullptr;
  switch (alg_id) {
    case ALG_ES256:
      k = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
      break;
    case ALG_ES384:
      k = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384");
      break;
    case ALG_EDDSA:
      k = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
      break;
    case ALG_PS256:
      k = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048));
      break;
    default:
      throw CryptoError("unsupported DPoP signing algorithm");
  }
  if (!k) throw CryptoError("key generation failed");
  PkeyPtr guard(k);
  CoseSigningKey out(k, alg_id);
  (void)guard.release();
  return out;
}

CosePublicKey CosePublicKey::fromPublicKeyDer(int64_t alg_id,
                                              std::span<const uint8_t> der) {
  if (der.size() > static_cast<size_t>(std::numeric_limits<long>::max())) {
    throw CryptoError("public key too large");
  }
  const unsigned char* p = der.data();
  PkeyPtr k(d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size())));
  if (!k || p != der.data() + der.size()) {
    throw CryptoError("public key decode failed");
  }
  checkKeyMatchesAlg(k.get(), alg_id);
  return exportPublicKey(k.get(), alg_id);
}

CoseSigningKey CoseSigningKey::fromPrivateKeyDer(int64_t alg_id,
                                                 std::span<const uint8_t> der) {
  if (der.size() > static_cast<size_t>(std::numeric_limits<long>::max())) {
    throw CryptoError("private key too large");
  }
  const unsigned char* p = der.data();
  PkeyPtr k(d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size())));
  if (!k) throw CryptoError("private key decode failed");
  checkKeyMatchesAlg(k.get(), alg_id);
  CoseSigningKey out(k.get(), alg_id);
  (void)k.release();
  return out;
}

std::vector<uint8_t> CoseSigningKey::sign(std::span<const uint8_t> data) const {
  if (!key_) throw CryptoError("signing key is empty");
  MdCtxPtr md(EVP_MD_CTX_new());
  if (!md) throw CryptoError("EVP_MD_CTX_new failed");
  EVP_PKEY_CTX* pctx = nullptr;
  if (EVP_DigestSignInit(md.get(), &pctx, digestFor(alg_), nullptr, key_) !=
      1) {
    throw CryptoError("sign init failed");
  }
  if (alg_ == ALG_PS256 && !configurePss(pctx))
    throw CryptoError("PSS setup failed");
  size_t len = 0;
  if (EVP_DigestSign(md.get(), nullptr, &len, data.data(), data.size()) != 1) {
    throw CryptoError("sign size query failed");
  }
  std::vector<uint8_t> sig(len);
  if (EVP_DigestSign(md.get(), sig.data(), &len, data.data(), data.size()) !=
      1) {
    throw CryptoError("sign failed");
  }
  sig.resize(len);
  if (alg_ == ALG_ES256 || alg_ == ALG_ES384) {
    auto raw = derToRawEcdsa(sig, ecdsaComponentBytes(alg_));
    internal::ecdsaNormalizeLowS(raw);
    return raw;
  }
  return sig;
}

}  // namespace catapult
