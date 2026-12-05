#include "catapult/cwt.hpp"

#include <cbor.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <concepts>
#include <limits>
#include <new>
#include <optional>
#include <typeinfo>
#include <utility>

#include "catapult/base64.hpp"
#include "catapult/cose_key.hpp"
#include "catapult/crypto.hpp"
#include "catapult/dpop.hpp"
#include "catapult/internal/cbor_extract.hpp"
#include "catapult/internal/cbor_owned.hpp"
#include "catapult/internal/cbor_reader.hpp"
#include "catapult/internal/claims_reference.hpp"
#include "catapult/internal/cose_key_decode.hpp"
#include "catapult/internal/parse_limits.hpp"
#include "catapult/internal/strict_cbor.hpp"
#include "catapult/key_resolver.hpp"
#include "catapult/logging.hpp"
#include "catapult/metrics.hpp"

namespace catapult {

namespace {

// Outer COSE envelope options, built once per process: building the tag
// list per call allocated on every token.
const internal::StrictCborOptions& singleRecipientEnvelope() {
  static const internal::StrictCborOptions o = [] {
    auto opts = internal::StrictCborOptions::signedTokenInput();
    opts.allowed_tags = {16, 17, 18};  // COSE_Encrypt0, COSE_Mac0, Sign1
    return opts;
  }();
  return o;
}

const internal::StrictCborOptions& multiSignedEnvelope() {
  static const internal::StrictCborOptions o = [] {
    auto opts = internal::StrictCborOptions::signedTokenInput();
    opts.allowed_tags = {98};  // COSE_Sign
    return opts;
  }();
  return o;
}

}  // namespace

namespace {

// COSE alg IDs are drawn from the IANA COSE Algorithms registry, which uses
// small positive/negative integers. Reject anything outside a conservative
// range so an attacker cannot smuggle a value whose CBOR round-trip would
// overflow int64_t (see RFC 8152 §8, RFC 9053 §2.1). The range easily covers
// every currently-registered algorithm identifier.
constexpr int64_t kMinCoseAlgId = -65536;
constexpr int64_t kMaxCoseAlgId = 65535;

// Decode an RFC 8392 NumericDate value into whole seconds since the Unix
// epoch. Accepts the three CBOR shapes RFC 8392 §3.1.1–3.1.6 permits:
//
//   - unsigned integer: post-1970 whole-second timestamps.
//   - negative integer: pre-1970 whole-second timestamps. Rare in practice
//     but spec-permitted; rejecting them would silently coerce a spec-
//     compliant token into a parse failure.
//   - floating-point: fractional-second timestamps.
//
// `is_expiry_like` controls float rounding to preserve fail-closed semantics
// on the wire → int64 downcast:
//   - `true`  (`exp`)     → floor toward -infinity: a fractional expiry
//     is treated as expiring at the earlier integer second, so tokens
//     become invalid slightly sooner than the fractional value states.
//   - `false` (`nbf`)     → ceil toward +infinity: a fractional not-before
//     is treated as valid only from the later integer second, so tokens
//     become valid slightly later than the fractional value states.
//   - `iat` uses floor (informational only; matches historical behaviour).
//
// NaN, ±Infinity, and values outside `[INT64_MIN, INT64_MAX]` are rejected.
#ifdef CATAPULT_REFERENCE_DECODERS
bool decodeNumericDate(cbor_item_t* value, bool round_up_on_fraction,
                       int64_t& out) {
  if (cbor_isa_uint(value)) {
    uint64_t raw = cbor_get_int(value);
    if (raw > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return false;
    }
    out = static_cast<int64_t>(raw);
    return true;
  }
  if (cbor_isa_negint(value)) {
    // libcbor stores negative ints as their (-1 - n) magnitude in an
    // unsigned 64-bit field. The most-negative representable int64_t is
    // -2^63, which corresponds to magnitude (2^63 - 1) i.e.
    // static_cast<uint64_t>(INT64_MAX).
    uint64_t magnitude = cbor_get_int(value);
    if (magnitude >
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return false;
    }
    out = -static_cast<int64_t>(magnitude) - 1;
    return true;
  }
  if (cbor_isa_float_ctrl(value) && !cbor_float_ctrl_is_ctrl(value)) {
    double d = cbor_float_get_float(value);
    if (std::isnan(d) || std::isinf(d)) return false;
    // Bound BEFORE rounding so we never round-then-cast an out-of-range
    // double into UB. The int64_t max value is not exactly representable
    // as a double; use the largest double strictly less than 2^63 as the
    // upper bound.
    constexpr double kMax = 9223372036854774784.0;   // largest double < 2^63
    constexpr double kMin = -9223372036854775808.0;  // exactly -2^63
    if (d > kMax || d < kMin) return false;
    double rounded = round_up_on_fraction ? std::ceil(d) : std::floor(d);
    out = static_cast<int64_t>(rounded);
    return true;
  }
  return false;
}
#endif  // CATAPULT_REFERENCE_DECODERS

// Decode a COSE alg header value, enforcing the same range and rejecting
// negints whose (-1 - n) representation would exceed int64_t.
bool decodeAlgCborValue(cbor_item_t* value, int64_t& out) {
  if (cbor_isa_uint(value)) {
    uint64_t raw = cbor_get_int(value);
    if (raw > static_cast<uint64_t>(kMaxCoseAlgId)) return false;
    out = static_cast<int64_t>(raw);
    return true;
  }
  if (cbor_isa_negint(value)) {
    uint64_t magnitude = cbor_get_int(value);  // encodes -1 - value
    if (magnitude > static_cast<uint64_t>(-(kMinCoseAlgId + 1))) return false;
    out = -static_cast<int64_t>(magnitude) - 1;
    return true;
  }
  return false;
}

// RFC 9052 §3 header rules shared by every COSE structure, applied before
// any crypto:
//  - the unprotected bucket is a map and labels are ints or text strings;
//  - a label appears in at most one bucket;
//  - `alg` (1) and `crit` (2) never appear unprotected;
//  - `crit` names extensions the recipient MUST understand. Catapult
//    implements no header extensions, so any `crit` rejects the message
//    rather than silently ignoring a parameter the sender marked critical.
void checkCoseHeaderBuckets(std::span<const uint8_t> protected_bytes,
                            cbor_item_t* unprotected) {
  if (unprotected == nullptr || !cbor_isa_map(unprotected)) {
    throw InvalidTokenFormatError();
  }
  CborItemPtr prot;
  if (!protected_bytes.empty()) {
    try {
      prot = catapult::internal::loadStrict(
          protected_bytes,
          catapult::internal::StrictCborOptions::signedTokenInput());
    } catch (const InvalidCborError&) {
      throw InvalidTokenFormatError();
    }
    if (!cbor_isa_map(prot.get())) throw InvalidTokenFormatError();
  }
  std::vector<std::string> seen;
  auto collect = [&](cbor_item_t* map, bool is_protected) {
    const size_t n = cbor_map_size(map);
    cbor_pair* pairs = cbor_map_handle(map);
    for (size_t i = 0; i < n; ++i) {
      std::string id;
      int64_t label = 0;
      if (decodeAlgCborValue(pairs[i].key, label)) {
        if (label == 2) {
          throw InvalidClaimValueError(
              "COSE 'crit' header parameter names an unsupported extension");
        }
        if (label == 1 && !is_protected) {
          throw InvalidClaimValueError(
              "COSE 'alg' must be in the protected header");
        }
        id = "i" + std::to_string(label);
      } else if (cbor_isa_string(pairs[i].key)) {
        id = "t" + std::string(reinterpret_cast<const char*>(
                                   cbor_string_handle(pairs[i].key)),
                               cbor_string_length(pairs[i].key));
      } else {
        throw InvalidTokenFormatError();
      }
      if (std::find(seen.begin(), seen.end(), id) != seen.end()) {
        throw InvalidClaimValueError(
            "COSE header parameter appears in both header buckets");
      }
      seen.push_back(std::move(id));
    }
  };
  if (prot) collect(prot.get(), true);
  collect(unprotected, false);
}

// ---------------------------------------------------------------------------
// Zero-copy COSE_Sign1 / COSE_Mac0 verification
// ---------------------------------------------------------------------------

// A rejection on the zero-copy path, before it becomes an exception or a
// CwtRejection. Messages are static strings, so rejecting allocates
// nothing.
struct Reject {
  CwtRejection kind{};
  const char* message = "";
  bool failed = false;
  explicit operator bool() const noexcept { return failed; }
};

Reject reject(CwtRejection kind, const char* message = "") {
  return {kind, message, true};
}

// A COSE header label: an integer in the COSE range or a text string.
struct HeaderLabel {
  bool is_int;
  int64_t number;
  std::string_view text;
  bool operator==(const HeaderLabel& o) const noexcept {
    return is_int == o.is_int && (is_int ? number == o.number : text == o.text);
  }
};

// Same range rule as decodeAlgCborValue(). False for an integer outside
// the COSE range (consumed) or an item that is not an integer.
bool readCoseInt(internal::CborReader& r, int64_t& out) {
  int64_t v = 0;
  switch (r.peekType()) {
    case internal::CborType::Uint: {
      const uint64_t u = r.readUint();
      if (u > static_cast<uint64_t>(kMaxCoseAlgId)) return false;
      v = static_cast<int64_t>(u);
      break;
    }
    case internal::CborType::Negint:
      v = r.readInt();  // strict input keeps negative integers in int64
      break;
    default:
      return false;
  }
  if (v < kMinCoseAlgId || v > kMaxCoseAlgId) return false;
  out = v;
  return true;
}

// An integer label outside the COSE range is an error, as in the reference
// decoder; it must not fall through and take the next item as a label.
bool readHeaderLabel(internal::CborReader& r, HeaderLabel& l) {
  l = HeaderLabel{};
  const auto t = r.peekType();
  if (t == internal::CborType::Uint || t == internal::CborType::Negint) {
    l.is_int = true;
    return readCoseInt(r, l.number);
  }
  if (t == internal::CborType::Text) {
    l.text = r.readText();
    return true;
  }
  return false;
}

// Called after checkHeadersZeroCopy() has read every protected label.
bool protectedHas(std::span<const uint8_t> prot, const HeaderLabel& label) {
  if (prot.empty()) return false;
  internal::CborReader r(prot);
  const size_t n = r.readMapHeader();
  for (size_t i = 0; i < n; ++i) {
    HeaderLabel l;
    if (readHeaderLabel(r, l) && l == label) return true;
    r.skip();
  }
  return false;
}

// RFC 9052 §3 header rules (see checkCoseHeaderBuckets) on views, plus the
// protected `alg` (0 when absent). With `readAlg` false the alg value is
// not read, as for a COSE_Sign body, which carries none of its own.
Reject checkHeadersZeroCopy(std::span<const uint8_t> prot,
                            std::span<const uint8_t> unprot, int64_t& alg,
                            bool readAlg = true) {
  using R = CwtRejection;
  constexpr const char* kCrit =
      "COSE 'crit' header parameter names an unsupported extension";
  alg = 0;
  HeaderLabel l;
  if (!prot.empty()) {
    if (internal::checkStrict(
            prot, internal::StrictCborOptions::signedTokenInput())) {
      return reject(R::BadStructure);
    }
    internal::CborReader r(prot);
    if (r.peekType() != internal::CborType::Map) {
      return reject(R::BadStructure);
    }
    const size_t n = r.readMapHeader();
    for (size_t i = 0; i < n; ++i) {
      if (!readHeaderLabel(r, l)) return reject(R::BadStructure);
      if (l.is_int && l.number == 2) return reject(R::BadHeader, kCrit);
      if (l.is_int && l.number == 1 && readAlg) {
        if (!readCoseInt(r, alg)) return reject(R::BadStructure);
        continue;
      }
      r.skip();
    }
  }
  internal::CborReader u(unprot);
  const size_t n = u.readMapHeader();
  for (size_t i = 0; i < n; ++i) {
    if (!readHeaderLabel(u, l)) return reject(R::BadStructure);
    if (l.is_int && l.number == 2) return reject(R::BadHeader, kCrit);
    if (l.is_int && l.number == 1) {
      return reject(R::BadHeader, "COSE 'alg' must be in the protected header");
    }
    if (protectedHas(prot, l)) {
      return reject(R::BadHeader,
                    "COSE header parameter appears in both header buckets");
    }
    u.skip();
  }
  return {};
}

// The protected `kid` (label 4: a bstr in COSE, text accepted too) and
// `typ` (16, text), as views into the header.
Reject readKidAndTyp(std::span<const uint8_t> prot,
                     std::optional<std::string_view>& kid,
                     std::optional<std::string_view>& typ) {
  if (prot.empty()) return {};
  internal::CborReader h(prot);
  const size_t n = h.readMapHeader();
  for (size_t i = 0; i < n; ++i) {
    if (h.peekType() != internal::CborType::Uint) {
      h.skip();  // label
      h.skip();  // value
      continue;
    }
    const uint64_t label = h.readUint();
    const auto type = h.peekType();
    if (label == 4) {
      if (type == internal::CborType::Text) {
        kid = h.readText();
      } else if (type == internal::CborType::Bytes) {
        const auto b = h.readBytes();
        kid =
            std::string_view(reinterpret_cast<const char*>(b.data()), b.size());
      } else {
        return reject(CwtRejection::BadStructure);
      }
    } else if (label == 16 && type == internal::CborType::Text) {
      typ = h.readText();
    } else {
      h.skip();
    }
  }
  return {};
}

void putCborHead(uint8_t major, uint64_t v, uint8_t* out, size_t& at) {
  const auto m = static_cast<uint8_t>(major << 5);
  if (v < 24) {
    out[at++] = static_cast<uint8_t>(m | v);
    return;
  }
  const int n = v <= 0xFF ? 1 : v <= 0xFFFF ? 2 : v <= 0xFFFFFFFFull ? 4 : 8;
  out[at++] = static_cast<uint8_t>(m | (n == 1   ? 24
                                        : n == 2 ? 25
                                        : n == 4 ? 26
                                                 : 27));
  for (int i = n - 1; i >= 0; --i)
    out[at++] = static_cast<uint8_t>(v >> (8 * i));
}

// The ToBeSigned / ToBeMaced bytes, [context, protected, h'', payload], as
// four pieces: two small heads written here and two views into the token.
struct CoseToBeSigned {
  std::array<uint8_t, 24> head{};
  std::array<uint8_t, 10> mid{};
  std::array<std::span<const uint8_t>, 4> parts;

  CoseToBeSigned(std::string_view context, std::span<const uint8_t> prot,
                 std::span<const uint8_t> payload) {
    size_t h = 0;
    putCborHead(4, 4, head.data(), h);  // array(4)
    putCborHead(3, context.size(), head.data(), h);
    std::memcpy(head.data() + h, context.data(), context.size());
    h += context.size();
    putCborHead(2, prot.size(), head.data(), h);
    size_t m = 0;
    putCborHead(2, 0, mid.data(), m);  // external_aad: h''
    putCborHead(2, payload.size(), mid.data(), m);
    parts = {std::span<const uint8_t>(head.data(), h), prot,
             std::span<const uint8_t>(mid.data(), m), payload};
  }
};

// A COSE_Sign1 or COSE_Mac0, as views into the token.
struct CoseView {
  std::optional<uint64_t> tag;
  std::span<const uint8_t> prot, unprot, payload, signature;
  int64_t alg = 0;
};

// Envelope, structure and header rules for a single-recipient message,
// on views and without throwing. A three-element body is a COSE_Encrypt0
// and sets `encrypt0`.
Reject parseSingleCose(std::span<const uint8_t> cwtBytes,
                       const internal::StrictCborOptions& envelope, CoseView& v,
                       bool& encrypt0) {
  using R = CwtRejection;
  encrypt0 = false;
  if (const char* why = internal::checkStrict(cwtBytes, envelope)) {
    return reject(R::MalformedCbor, why);
  }
  internal::CborReader r(cwtBytes);
  if (r.peekType() == internal::CborType::Tag) v.tag = r.readTag();
  if (r.peekType() != internal::CborType::Array) {
    return reject(R::BadStructure);
  }
  const size_t elements = r.readArrayHeader();
  if (elements == 3) {
    // COSE_Encrypt0: [protected, unprotected, ciphertext]; the ciphertext
    // goes in `payload`.
    encrypt0 = true;
    if (r.peekType() != internal::CborType::Bytes) {
      return reject(R::BadStructure);
    }
    v.prot = r.readBytes();
    if (r.peekType() != internal::CborType::Map) {
      return reject(R::BadStructure);
    }
    v.unprot = r.readRawItem();
    if (r.peekType() != internal::CborType::Bytes) {
      return reject(R::BadStructure);
    }
    v.payload = r.readBytes();
    return checkHeadersZeroCopy(v.prot, v.unprot, v.alg);
  }
  if (elements != 4 || r.peekType() != internal::CborType::Bytes) {
    return reject(R::BadStructure);
  }
  v.prot = r.readBytes();
  if (r.peekType() != internal::CborType::Map) return reject(R::BadStructure);
  v.unprot = r.readRawItem();
  if (r.peekType() != internal::CborType::Bytes) {
    return reject(R::BadStructure);
  }
  v.payload = r.readBytes();
  if (r.peekType() != internal::CborType::Bytes) {
    return reject(R::BadStructure);  // COSE_Sign is not handled here
  }
  v.signature = r.readBytes();
  return checkHeadersZeroCopy(v.prot, v.unprot, v.alg);
}

// Algorithm checks come before any crypto, so a token naming another
// algorithm costs no verification work.
Reject verifyCoseView(const CoseView& v,
                      const CryptographicAlgorithm& algorithm) {
  using R = CwtRejection;
  if (v.alg == 0) {
    return reject(R::MissingAlgorithm,
                  "Token missing required algorithm header");
  }
  if (v.alg != algorithm.algorithmId()) {
    return reject(
        R::AlgorithmMismatch,
        "Token algorithm does not match provided verification algorithm");
  }
  const bool isMac = v.alg == ALG_HMAC256_256;
  if (!isMac && v.alg != ALG_ES256 && v.alg != ALG_PS256) {
    return reject(R::UnsupportedAlgorithm,
                  "Unknown algorithm ID in token header");
  }
  if (v.tag.has_value() && *v.tag != (isMac ? 17u : 18u)) {
    return reject(R::BadStructure);
  }
  const CoseToBeSigned tbs(isMac ? "MAC0" : "Signature1", v.prot, v.payload);
  if (!algorithm.verifyParts(tbs.parts, v.signature)) {
    return reject(R::BadSignature,
                  isMac ? "COSE_Mac0 tag verification failed"
                        : "COSE_Sign1 signature verification failed");
  }
  return {};
}

#ifdef CATAPULT_REFERENCE_DECODERS
// CTA-5007-B `catnip` entry: RFC 9164 tagged address (52/54 bstr) or
// prefix (52/54 [len, trimmed-bytes]), an ASN (uint), or an ASN range
// ([lo, hi]). Prefixes must be canonical per RFC 9164 §4: no trailing zero
// bytes and no bits set beyond the prefix length.
CatNipEntry decodeCatNipEntry(cbor_item_t* item) {
  auto asn = [](cbor_item_t* v) {
    if (!cbor_isa_uint(v) || cbor_get_int(v) > 0xFFFFFFFFull) {
      throw InvalidClaimValueError("'catnip' ASN must be a 32-bit uint");
    }
    return static_cast<uint32_t>(cbor_get_int(v));
  };
  if (cbor_isa_uint(item)) return CatNipEntry::asn(asn(item));
  if (cbor_isa_array(item)) {
    if (cbor_array_size(item) != 2) {
      throw InvalidClaimValueError("'catnip' ASN range must be [lo, hi]");
    }
    cbor_item_t** r = cbor_array_handle(item);
    const uint32_t lo = asn(r[0]);
    const uint32_t hi = asn(r[1]);
    if (lo > hi) throw InvalidClaimValueError("'catnip' ASN range is empty");
    return CatNipEntry::asnRange(lo, hi);
  }
  if (!cbor_isa_tag(item)) {
    throw InvalidClaimValueError("'catnip' entry has an unsupported type");
  }
  const uint64_t tag = cbor_tag_value(item);
  if (tag != kRfc9164IPv4Tag && tag != kRfc9164IPv6Tag) {
    throw InvalidClaimValueError(
        "'catnip' entry uses an unrecognised tag (only RFC 9164 52/54)");
  }
  const size_t width =
      tag == kRfc9164IPv4Tag ? kRfc9164IPv4Bytes : kRfc9164IPv6Bytes;
  CborItemPtr inner(cbor_tag_item(item));
  if (inner && cbor_isa_bytestring(inner.get())) {
    if (cbor_bytestring_length(inner.get()) != width) {
      throw InvalidClaimValueError(
          "'catnip' address length does not match its tag (RFC 9164 §3)");
    }
    const unsigned char* d = cbor_bytestring_handle(inner.get());
    return CatNipEntry{tag, std::vector<uint8_t>(d, d + width)};
  }
  if (!inner || !cbor_isa_array(inner.get()) ||
      cbor_array_size(inner.get()) != 2) {
    throw InvalidClaimValueError(
        "'catnip' tagged item must be an address or [prefix-len, bytes]");
  }
  cbor_item_t** pr = cbor_array_handle(inner.get());
  if (!cbor_isa_uint(pr[0]) || !cbor_isa_bytestring(pr[1])) {
    throw InvalidClaimValueError("'catnip' prefix must be [uint, bstr]");
  }
  const uint64_t len = cbor_get_int(pr[0]);
  const size_t nbytes = cbor_bytestring_length(pr[1]);
  const unsigned char* d = cbor_bytestring_handle(pr[1]);
  if (len > width * 8 || nbytes > (len + 7) / 8 ||
      (nbytes > 0 && d[nbytes - 1] == 0)) {
    throw InvalidClaimValueError("'catnip' prefix is not canonical (RFC 9164)");
  }
  std::vector<uint8_t> addr(width, 0);
  std::copy(d, d + nbytes, addr.begin());
  if (len % 8 != 0 && nbytes == (len + 7) / 8 &&
      (addr[len / 8] & static_cast<uint8_t>(0xFF >> (len % 8))) != 0) {
    throw InvalidClaimValueError(
        "'catnip' prefix has bits set past its length");
  }
  return CatNipEntry::prefix(tag, std::move(addr), static_cast<uint8_t>(len));
}
#endif  // CATAPULT_REFERENCE_DECODERS

// draft-ietf-moq-c4m decode ceilings for the `moqt` claim. Each bounds the
// work a single token can make the relay do on every authorization.
constexpr size_t kMaxMoqtScopes = 100;
constexpr size_t kMaxMoqtActionsPerScope = 32;
constexpr size_t kMaxMoqtNamespaceFields = 32;
constexpr size_t kMaxMoqtMatchBytes = 4096;
// 2^32 seconds (~136 years) keeps the millisecond conversion far from
// int64 overflow while admitting any plausible interval.
constexpr double kMaxMoqtRevalSeconds = 4294967296.0;

#ifdef CATAPULT_REFERENCE_DECODERS
MoqtBytes bstrView(cbor_item_t* item) {
  if (!cbor_bytestring_is_definite(item)) {
    throw InvalidClaimValueError("MOQT match value must be definite-length");
  }
  const size_t len = cbor_bytestring_length(item);
  if (len > kMaxMoqtMatchBytes) {
    throw InvalidClaimValueError("MOQT match value too long");
  }
  return {cbor_bytestring_handle(item), len};
}

// bin-match = bstr / [ match-type, bstr ], match-type = 1 (prefix) / 2
// (suffix). Anything else — including [0, x] and the old `contains` type —
// is rejected so a recipient never widens a scope it does not understand.
MoqtBinaryMatch parseMoqtBinaryMatch(cbor_item_t* item) {
  if (cbor_isa_bytestring(item)) {
    return MoqtBinaryMatch::exact(bstrView(item));
  }
  if (cbor_isa_array(item) && cbor_array_size(item) == 2) {
    cbor_item_t** el = cbor_array_handle(item);
    if (!cbor_isa_uint(el[0]) || !cbor_isa_bytestring(el[1])) {
      throw InvalidClaimValueError("MOQT match tuple must be [uint, bstr]");
    }
    switch (cbor_get_int(el[0])) {
      case 1:
        return MoqtBinaryMatch::prefix(bstrView(el[1]));
      case 2:
        return MoqtBinaryMatch::suffix(bstrView(el[1]));
      default:
        throw InvalidClaimValueError("MOQT match tuple has unknown type");
    }
  }
  throw InvalidClaimValueError(
      "MOQT match must be a byte string or [type, byte string]");
}

MoqtScope parseMoqtScope(cbor_item_t* scope) {
  if (!cbor_isa_array(scope)) {
    throw InvalidClaimValueError("MOQT scope must be an array");
  }
  const size_t len = cbor_array_size(scope);
  if (len < 1 || len > 3) {
    throw InvalidClaimValueError("MOQT scope must have 1 to 3 elements");
  }
  cbor_item_t** el = cbor_array_handle(scope);

  if (!cbor_isa_array(el[0])) {
    throw InvalidClaimValueError("MOQT scope actions must be an array");
  }
  const size_t n_actions = cbor_array_size(el[0]);
  if (n_actions == 0 || n_actions > kMaxMoqtActionsPerScope) {
    throw InvalidClaimValueError("MOQT scope action count out of range");
  }
  std::vector<uint64_t> actions;
  actions.reserve(n_actions);
  cbor_item_t** acts = cbor_array_handle(el[0]);
  for (size_t i = 0; i < n_actions; ++i) {
    if (!cbor_isa_uint(acts[i])) {
      throw InvalidClaimValueError("MOQT action must be an unsigned integer");
    }
    // Unknown action codes are kept but never authorize anything.
    actions.push_back(cbor_get_int(acts[i]));
  }

  std::optional<MoqtNamespaceMatch> ns;
  if (len >= 2) {
    if (!cbor_isa_array(el[1])) {
      throw InvalidClaimValueError("MOQT namespace matches must be an array");
    }
    const size_t n_fields = cbor_array_size(el[1]);
    if (n_fields == 0 || n_fields > kMaxMoqtNamespaceFields + 1) {
      throw InvalidClaimValueError("MOQT namespace match count out of range");
    }
    cbor_item_t** f = cbor_array_handle(el[1]);
    std::vector<MoqtBinaryMatch> fields;
    fields.reserve(n_fields);
    bool exact_length = false;
    for (size_t i = 0; i < n_fields; ++i) {
      if (cbor_is_null(f[i])) {
        if (i + 1 != n_fields) {
          throw InvalidClaimValueError(
              "MOQT nil namespace match is only allowed as the last element");
        }
        exact_length = true;
        continue;
      }
      fields.push_back(parseMoqtBinaryMatch(f[i]));
    }
    if (fields.size() > kMaxMoqtNamespaceFields) {
      throw InvalidClaimValueError("MOQT namespace match count out of range");
    }
    ns.emplace(std::move(fields), exact_length);
  }

  std::optional<MoqtBinaryMatch> track;
  if (len == 3) {
    track = parseMoqtBinaryMatch(el[2]);
  }
  return MoqtScope(std::move(actions), std::move(ns), std::move(track));
}

// moqt-value = { 0 => [ + moqt-scope ], * int => any }. Unknown keys make
// the claim set not acceptable: at top level that rejects the token; in a
// composite claim set the decoded claim is marked unrecognized and the
// validator treats that claim set as not acceptable.
void decodeMoqtClaim(cbor_item_t* value, CatToken& token, bool top_level) {
  if (!cbor_isa_map(value)) {
    throw InvalidClaimValueError("'moqt' must be a CBOR map");
  }
  const size_t n = cbor_map_size(value);
  cbor_pair* pairs = cbor_map_handle(value);
  cbor_item_t* scopes = nullptr;
  bool unrecognized = false;
  for (size_t i = 0; i < n; ++i) {
    cbor_item_t* k = pairs[i].key;
    if (cbor_isa_uint(k) && cbor_get_int(k) == MOQT_SCOPES_KEY) {
      scopes = pairs[i].value;
    } else if (cbor_isa_uint(k) || cbor_isa_negint(k)) {
      unrecognized = true;
    } else {
      throw InvalidClaimValueError("'moqt' map keys must be integers");
    }
  }
  if (unrecognized && top_level) {
    throw InvalidClaimValueError(
        "'moqt' claim carries a key this implementation does not recognize");
  }
  if (scopes == nullptr) {
    throw InvalidClaimValueError("'moqt' claim is missing scopes (key 0)");
  }
  if (!cbor_isa_array(scopes)) {
    throw InvalidClaimValueError("'moqt' scopes must be an array");
  }
  const size_t n_scopes = cbor_array_size(scopes);
  if (n_scopes == 0 || n_scopes > kMaxMoqtScopes) {
    throw InvalidClaimValueError("'moqt' scope count out of range");
  }
  auto claims = MoqtClaims::create(n_scopes);
  cbor_item_t** sc = cbor_array_handle(scopes);
  for (size_t i = 0; i < n_scopes; ++i) {
    claims.addScope(parseMoqtScope(sc[i]));
  }
  if (unrecognized) {
    claims.markUnrecognized();
  }
  token.extended.setMoqtClaims(std::move(claims));
}

// moqt-reval-value = number (seconds). Stored rounded down to milliseconds.
std::chrono::milliseconds decodeMoqtReval(cbor_item_t* value) {
  double seconds = 0;
  if (cbor_isa_uint(value)) {
    const uint64_t v = cbor_get_int(value);
    if (static_cast<double>(v) > kMaxMoqtRevalSeconds) {
      throw InvalidClaimValueError("'moqt-reval' is out of range");
    }
    return std::chrono::milliseconds(static_cast<int64_t>(v) * 1000);
  }
  if (cbor_isa_float_ctrl(value) && !cbor_float_ctrl_is_ctrl(value)) {
    seconds = cbor_float_get_float(value);
    if (!std::isfinite(seconds) || seconds < 0 ||
        seconds > kMaxMoqtRevalSeconds) {
      throw InvalidClaimValueError("'moqt-reval' is out of range");
    }
    // Round down (the interval is an upper bound). A non-zero interval
    // below 1 ms would become 0, i.e. "never revalidate"; no relay can
    // honour it, so the token is rejected as the draft requires.
    const auto ms = static_cast<int64_t>(std::floor(seconds * 1000.0));
    if (ms == 0 && seconds > 0) {
      throw InvalidClaimValueError(
          "'moqt-reval' is shorter than any supported revalidation interval");
    }
    return std::chrono::milliseconds(ms);
  }
  throw InvalidClaimValueError(
      "'moqt-reval' must be a non-negative number of seconds");
}
#endif  // CATAPULT_REFERENCE_DECODERS

}  // namespace

#ifdef CATAPULT_REFERENCE_DECODERS
namespace {
CatToken decodeClaimSet(cbor_item_t* item, size_t depth);
}  // namespace

// The libcbor-based claim decoder, kept as the reference the zero-copy
// decoder is differentially tested against (claims_reference.hpp).
CatToken internal::decodePayloadReference(std::span<const uint8_t> cborData) {
  // Strict load enforces empty/oversize rejection, definite-length forms,
  // no duplicate keys, no unrecognized tags, no trailing bytes, and the
  // per-token size cap. This is the primary CAT payload parse entry
  // point so all downstream extraction runs on a canonical DOM.
  //
  // CATNIP entries (CLAIM_CATNIP=311) carry CBOR tags on each network-
  // identifier value, so the payload policy widens the allowlist to
  // admit those tags. The catnip-typed decoder below is still
  // responsible for enforcing that only tagged bytestrings appear and
  // that the tag number/value combination is well-formed.
  //
  // RFC 9164 defines the two IP-address CBOR tags CATNIP references:
  //   52  IPv4 address (RFC 9164 §3.1) — bytestring OR array [prefix, addr]
  //   54  IPv6 address (RFC 9164 §3.2) — bytestring OR array [prefix, addr]
  // A CATNIP claim under CTA-5007-B carries either or both. Both are
  // whitelisted here so a well-formed dual-stack policy round-trips;
  // per-entry semantic validation of the tag/value combination remains
  // the CLAIM_CATNIP switch's responsibility below.
  // Built once: rebuilding the tag list allocated on every decode.
  static const catapult::internal::StrictCborOptions kPayloadOptions = [] {
    auto o = catapult::internal::StrictCborOptions::signedTokenInput();
    o.allowed_tags = {kRfc9164IPv4Tag, kRfc9164IPv6Tag};
    return o;
  }();
  auto item = catapult::internal::loadStrict(cborData, kPayloadOptions);
  return decodeClaimSet(item.get(), 0);
}
#endif  // CATAPULT_REFERENCE_DECODERS

// The pools behind ClaimBuffers. Every buffer handed out is emptied first
// (pop() clears it), and the decoder then fills it from the token being
// read, so nothing of a recycled token reaches a new one.
struct internal::TokenRecycler {
  static constexpr size_t kMaxSpare = 32;         // buffers kept per pool
  static constexpr size_t kMaxSpareBytes = 4096;  // larger ones are freed

  std::vector<int64_t> keys;
  std::vector<std::string> strings;
  std::vector<std::vector<std::string>> lists;
  std::vector<std::vector<uint8_t>> bytes;
  std::vector<std::vector<uint64_t>> actions;
  std::vector<std::vector<MoqtBinaryMatch>> fields;
  std::vector<std::vector<MoqtScope>> scopes;

  // Pools never grow past kMaxSpare, so recycling never allocates.
  TokenRecycler() {
    strings.reserve(kMaxSpare);
    lists.reserve(kMaxSpare);
    bytes.reserve(kMaxSpare);
    actions.reserve(kMaxSpare);
    fields.reserve(kMaxSpare);
    scopes.reserve(kMaxSpare);
  }

  static TokenRecycler* of(ClaimBuffers& b) { return b.pools_.get(); }

  template <typename T>
  static T pop(std::vector<T>& pool) {
    if (pool.empty()) return T{};
    T x = std::move(pool.back());
    pool.pop_back();
    x.clear();
    return x;
  }

  template <typename T>
  static void give(std::vector<T>& pool, T&& x) {
    if (pool.size() >= kMaxSpare ||
        x.capacity() * sizeof(typename T::value_type) > kMaxSpareBytes) {
      return;
    }
    x.clear();
    pool.push_back(std::move(x));
  }

  std::string text(std::string_view v) {
    std::string s = pop(strings);
    s.assign(v);
    return s;
  }

  std::vector<uint8_t> byteString(std::span<const uint8_t> b) {
    std::vector<uint8_t> v = pop(bytes);
    v.assign(b.begin(), b.end());
    return v;
  }

  MoqtBinaryMatch match(BinaryMatchType t, MoqtBytes b) {
    return MoqtBinaryMatch(t, b, pop(bytes));
  }

  MoqtClaims moqtClaims(size_t n_scopes) {
    MoqtClaims c;
    c.scopes_ = pop(scopes);
    c.scopes_.reserve(n_scopes);
    return c;
  }

  void take(CatToken& t) {
    if (t.present_claim_keys.capacity() > keys.capacity() &&
        t.present_claim_keys.capacity() * sizeof(int64_t) <= kMaxSpareBytes) {
      keys = std::move(t.present_claim_keys);
      keys.clear();
    }
    if (t.core.iss) give(strings, std::move(*t.core.iss));
    if (t.informational.sub) give(strings, std::move(*t.informational.sub));
    if (t.core.aud) {
      for (auto& a : *t.core.aud) give(strings, std::move(a));
      give(lists, std::move(*t.core.aud));
    }
    if (t.core.cti) give(bytes, std::move(*t.core.cti));
    if (t.extended.moqt) {
      for (auto& sc : t.extended.moqt->scopes_) {
        give(actions, std::move(sc.actions_));
        if (sc.namespace_) {
          for (auto& f : sc.namespace_->fields_) {
            give(bytes, std::move(f.pattern_));
          }
          give(fields, std::move(sc.namespace_->fields_));
        }
        if (sc.track_) give(bytes, std::move(sc.track_->pattern_));
      }
      give(scopes, std::move(t.extended.moqt->scopes_));
    }
  }
};

ClaimBuffers::ClaimBuffers()
    : pools_(std::make_unique<internal::TokenRecycler>()) {}
ClaimBuffers::~ClaimBuffers() = default;
ClaimBuffers::ClaimBuffers(ClaimBuffers&&) noexcept = default;
ClaimBuffers& ClaimBuffers::operator=(ClaimBuffers&&) noexcept = default;

void ClaimBuffers::recycle(CatToken&& done) {
  if (!pools_) pools_ = std::make_unique<internal::TokenRecycler>();
  pools_->take(done);
}

namespace {

#ifdef CATAPULT_REFERENCE_DECODERS
// draft-lemmons-cose-composite-claims: `or` / `nor` / `and` carry an array
// of claim sets. Each element is decoded with the same strict rules as the
// top-level set, one level deeper.
template <CompositeOperator Op>
std::unique_ptr<TypedCompositeClaim<Op>> decodeComposite(cbor_item_t* value,
                                                         size_t depth) {
  if (!cbor_isa_array(value)) {
    throw InvalidClaimValueError("composite claim value must be an array");
  }
  const size_t n = cbor_array_size(value);
  if (n == 0 || n > composite_constants::MAX_CLAIM_SETS_PER_COMPOSITE) {
    throw InvalidClaimValueError("composite claim set count out of range");
  }
  if (depth + 1 > composite_constants::MAX_NESTING_DEPTH) {
    throw InvalidClaimValueError("composite claim nesting too deep");
  }
  auto composite = std::make_unique<TypedCompositeClaim<Op>>();
  composite->claims.reserve(n);
  cbor_item_t** el = cbor_array_handle(value);
  for (size_t i = 0; i < n; ++i) {
    if (!cbor_isa_map(el[i])) {
      throw InvalidClaimValueError("composite claim sets must be maps");
    }
    composite->claims.emplace_back(
        std::make_unique<CatToken>(decodeClaimSet(el[i], depth + 1)));
  }
  return composite;
}
#endif  // CATAPULT_REFERENCE_DECODERS

[[noreturn]] void rejectNested(const char* claim) {
  throw InvalidClaimValueError(std::string("'") + claim +
                               "' is not permitted inside a composite claim");
}

#ifdef CATAPULT_REFERENCE_DECODERS
CatToken decodeClaimSet(cbor_item_t* item, size_t depth) {
  if (!cbor_isa_map(item)) {
    throw InvalidTokenFormatError();
  }

  // Helper lambda for extracting strings with length validation.
  // The per-string cap is defined in `internal/parse_limits.hpp` alongside
  // the other decoder ceilings.
  auto extract_string = [](cbor_item_t* str_item) -> std::string {
    if (!str_item) return {};
    return catapult::internal::extractTextString(
        str_item, "String value", catapult::internal::kMaxClaimStringBytes);
  };

  // Parse into CatToken
  CatToken token;
  struct cbor_pair* pairs = cbor_map_handle(item);
  size_t map_size = cbor_map_size(item);

  // Bounds check
  if (!pairs || map_size == 0) {
    return token;
  }

  // CTA-5007-B §4.5 / C-05 fix: a security parser MUST NOT silently repair
  // input. Any malformed claim (non-uint key, unexpected value type, out-of-
  // range integer, unknown/experimental claim id) causes the whole token to
  // be rejected. Widening the acceptance set is exactly the class of bug that
  // lets an attacker smuggle scope past authorization checks.
  //
  // CAT-4-MOQT (draft-ietf-moq-c4m-01) emits `moqt-reval` as a separate
  // top-level claim. CBOR map ordering is not fixed, so buffer any reval
  // value we see and apply it after the loop — `moqt-reval` is meaningful
  // only in the presence of a `moqt` scope set, but we accept either
  // ordering during decode.
  for (size_t i = 0; i < map_size; i++) {
    cbor_item_t* key_item = pairs[i].key;
    cbor_item_t* value_item = pairs[i].value;

    // RFC 8392 claim keys are integers; negative keys are legal (the
    // draft's MOQT claims sit in the Private Use range below -65536).
    int64_t claim_id = 0;
    if (cbor_isa_uint(key_item) || cbor_isa_negint(key_item)) {
      const uint64_t raw = cbor_get_int(key_item);
      if (raw > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        throw InvalidTokenFormatError();
      }
      claim_id = cbor_isa_uint(key_item) ? static_cast<int64_t>(raw)
                                         : -1 - static_cast<int64_t>(raw);
    } else {
      throw InvalidTokenFormatError();
    }
    // 0 is not a valid claim key (draft-ietf-moq-c4m Appendix A uses it as a
    // deliberately unparseable stand-in for unassigned composite labels).
    if (claim_id == 0) {
      throw InvalidTokenFormatError();
    }
    if (token.present_claim_keys.empty()) {
      token.present_claim_keys.reserve(map_size);  // one allocation per token
    }
    token.present_claim_keys.push_back(claim_id);

    switch (claim_id) {
      case CLAIM_ISS:
        if (!cbor_isa_string(value_item)) {
          throw InvalidClaimValueError("'iss' must be a text string");
        }
        token.core.iss = extract_string(value_item);
        break;

      case CLAIM_AUD:
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'aud' must be an array");
        }
        {
          size_t array_size = cbor_array_size(value_item);
          // Limit audience array size to prevent memory exhaustion
          constexpr size_t MAX_AUDIENCE_COUNT = 100;
          if (array_size > MAX_AUDIENCE_COUNT) {
            throw InvalidClaimValueError("Too many audience values");
          }
          cbor_item_t** array_handle = cbor_array_handle(value_item);
          if (!array_handle && array_size > 0) {
            throw InvalidCborError("Invalid 'aud' array handle");
          }

          std::vector<std::string> audiences;
          audiences.reserve(array_size);
          for (size_t j = 0; j < array_size; j++) {
            if (!array_handle[j] || !cbor_isa_string(array_handle[j])) {
              throw InvalidClaimValueError(
                  "'aud' array entries must be text strings");
            }
            audiences.emplace_back(extract_string(array_handle[j]));
          }
          token.core.aud = std::move(audiences);
        }
        break;

      case CLAIM_EXP: {
        // RFC 8392 NumericDate: uint, negint, or float. Floor on fractional
        // seconds so the expiry lands at the earlier integer second — a
        // token with a fractional exp becomes invalid slightly *sooner*
        // than the wire value states, which is the fail-closed direction.
        int64_t exp_val;
        if (!decodeNumericDate(value_item, /*round_up_on_fraction=*/false,
                               exp_val)) {
          throw InvalidClaimValueError(
              "'exp' must be a NumericDate (uint, negint, or non-NaN float in "
              "int64 range)");
        }
        token.core.exp = exp_val;
        break;
      }

      case CLAIM_NBF: {
        // Ceil on fractional seconds so the not-before lands at the later
        // integer second — a token with a fractional nbf becomes valid
        // slightly *later* than the wire value states, matching exp's
        // fail-closed rounding direction.
        int64_t nbf_val;
        if (!decodeNumericDate(value_item, /*round_up_on_fraction=*/true,
                               nbf_val)) {
          throw InvalidClaimValueError(
              "'nbf' must be a NumericDate (uint, negint, or non-NaN float in "
              "int64 range)");
        }
        token.core.nbf = nbf_val;
        break;
      }

      case CLAIM_CTI:
        // RFC 8392 §3.1.7: `cti` is a CBOR byte string. Reject the older
        // text-string form; that shape was never spec-compliant and only
        // survived because early producers used std::string internally.
        if (!cbor_isa_bytestring(value_item)) {
          throw InvalidClaimValueError("'cti' must be a byte string");
        }
        token.core.cti = catapult::internal::extractBytestring(
            value_item, "'cti'", catapult::internal::kMaxClaimStringBytes);
        break;

      case CLAIM_CATREPLAY:
        if (depth > 0) rejectNested("catreplay");
        if (!cbor_isa_uint(value_item)) {
          throw InvalidClaimValueError(
              "'catreplay' must be an unsigned integer mode");
        }
        {
          uint64_t mode = cbor_get_int(value_item);
          if (mode > std::numeric_limits<uint32_t>::max()) {
            throw InvalidClaimValueError("'catreplay' mode exceeds uint32");
          }
          // Reject unknown modes explicitly — the CTA-5007-B enum is closed;
          // any future mode is a new authorization semantics we can't apply.
          switch (mode) {
            case 0:
            case 1:
            case 2:
              token.cat.catreplay = static_cast<CatReplayMode>(mode);
              break;
            default:
              throw InvalidClaimValueError("Unknown 'catreplay' mode");
          }
        }
        break;

      case CLAIM_CATPOR:
        // CTA-5007-B `catpor`: array [probability, identifier, ?expiry].
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'catpor' must be an array");
        }
        {
          size_t n = cbor_array_size(value_item);
          if (n < 2 || n > 3) {
            throw InvalidClaimValueError(
                "'catpor' array must have 2 or 3 elements");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          if (!arr) {
            throw InvalidCborError("Invalid 'catpor' array handle");
          }
          CatProofOfPossession por;
          if (!cbor_isa_float_ctrl(arr[0]) || cbor_float_ctrl_is_ctrl(arr[0])) {
            throw InvalidClaimValueError(
                "'catpor' probability must be a float");
          }
          por.probability = cbor_float_get_float(arr[0]);
          if (!cbor_isa_bytestring(arr[1])) {
            throw InvalidClaimValueError(
                "'catpor' identifier must be a byte string");
          }
          {
            size_t idlen = cbor_bytestring_length(arr[1]);
            const unsigned char* iddata = cbor_bytestring_handle(arr[1]);
            por.identifier.assign(iddata, iddata + idlen);
          }
          if (n == 3) {
            if (!cbor_isa_uint(arr[2])) {
              throw InvalidClaimValueError(
                  "'catpor' expiry must be an unsigned integer");
            }
            uint64_t e = cbor_get_int(arr[2]);
            if (e >
                static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
              throw InvalidClaimValueError("'catpor' expiry exceeds int64");
            }
            por.expiry = static_cast<int64_t>(e);
          }
          if (!por.is_valid()) {
            throw InvalidClaimValueError(
                "'catpor' probability out of [0,1] or empty identifier");
          }
          token.cat.catpor = std::move(por);
        }
        break;

      case CLAIM_CATV:
        // CTA-5007-B §4.6: the only currently defined CAT version is 1. A
        // token that carries any other value is either a forward-version
        // token that this validator cannot understand or a producer bug;
        // in either case fail closed rather than accept an authorisation
        // the version semantics were meant to gate.
        if (!cbor_isa_uint(value_item)) {
          throw InvalidClaimValueError("'catv' must be an unsigned integer");
        }
        {
          uint64_t v = cbor_get_int(value_item);
          if (v > std::numeric_limits<uint32_t>::max()) {
            throw InvalidClaimValueError("'catv' exceeds uint32 range");
          }
          if (v != 1) {
            throw InvalidClaimValueError(
                "'catv' value is not a supported CAT version (only 1)");
          }
          token.cat.catv = static_cast<uint32_t>(v);
        }
        break;

      case CLAIM_CATU:
        // CTA-5007-B `catu`: map from component label (int) to match map.
        if (!cbor_isa_map(value_item)) {
          throw InvalidClaimValueError("'catu' must be a CBOR map");
        }
        {
          CatUriMatchMap catu;
          struct cbor_pair* u_pairs = cbor_map_handle(value_item);
          size_t u_size = cbor_map_size(value_item);
          // An empty match map is malformed, not "any URI".
          if (u_size == 0) {
            throw InvalidClaimValueError("'catu' must not be empty");
          }
          if (!u_pairs) {
            throw InvalidCborError("Invalid 'catu' map handle");
          }
          for (size_t k = 0; k < u_size; ++k) {
            cbor_item_t* lbl = u_pairs[k].key;
            cbor_item_t* entry = u_pairs[k].value;
            int64_t label = 0;
            if (cbor_isa_uint(lbl)) {
              uint64_t raw = cbor_get_int(lbl);
              if (raw >
                  static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                throw InvalidClaimValueError(
                    "'catu' component label exceeds int64 range");
              }
              label = static_cast<int64_t>(raw);
            } else if (cbor_isa_negint(lbl)) {
              uint64_t mag = cbor_get_int(lbl);
              if (mag >
                  static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                throw InvalidClaimValueError(
                    "'catu' negative label exceeds int64 range");
              }
              label = -static_cast<int64_t>(mag) - 1;
            } else {
              throw InvalidClaimValueError(
                  "'catu' component label must be an integer");
            }
            // CTA-5007-B: match-map = { match-type => match-value }. One
            // entry per component — a second entry would be a constraint
            // this model cannot hold, so it is rejected rather than dropped.
            if (!cbor_isa_map(entry) || cbor_map_size(entry) != 1) {
              throw InvalidClaimValueError(
                  "'catu' component must be a single-entry match map");
            }
            cbor_pair* mp = cbor_map_handle(entry);
            if (!cbor_isa_uint(mp[0].key)) {
              throw InvalidClaimValueError(
                  "'catu' match type must be an unsigned integer");
            }
            const uint64_t type_u = cbor_get_int(mp[0].key);
            if (type_u > 6) {
              throw InvalidClaimValueError("'catu' unknown match type");
            }
            UriComponentMatch match;
            match.type = static_cast<UriMatchType>(type_u);
            const bool hashed = match.type == UriMatchType::SHA256 ||
                                match.type == UriMatchType::SHA512_256;
            if (hashed) {
              if (!cbor_isa_bytestring(mp[0].value)) {
                throw InvalidClaimValueError(
                    "'catu' hash match value must be a byte string");
              }
              match.value = catapult::internal::extractBytestring(
                  mp[0].value, "'catu' value",
                  catapult::internal::kMaxClaimStringBytes);
            } else {
              if (!cbor_isa_string(mp[0].value)) {
                throw InvalidClaimValueError(
                    "'catu' match value must be a text string");
              }
              const std::string v = extract_string(mp[0].value);
              match.value.assign(v.begin(), v.end());
            }
            catu.components.emplace(label, std::move(match));
          }
          token.cat.catu = std::move(catu);
        }
        break;

      case CLAIM_CATM:
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'catm' must be an array");
        }
        {
          size_t n = cbor_array_size(value_item);
          constexpr size_t MAX_METHODS = 32;
          // An empty restriction list is malformed, not "no restriction".
          if (n == 0) {
            throw InvalidClaimValueError("'catm' must not be empty");
          }
          if (n > MAX_METHODS) {
            throw InvalidClaimValueError("Too many 'catm' entries");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          std::vector<std::string> methods;
          methods.reserve(n);
          for (size_t j = 0; j < n; ++j) {
            if (!cbor_isa_string(arr[j])) {
              throw InvalidClaimValueError(
                  "'catm' entries must be text strings");
            }
            methods.emplace_back(extract_string(arr[j]));
          }
          token.cat.catm = std::move(methods);
        }
        break;

      case CLAIM_CATALPN:
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'catalpn' must be an array");
        }
        {
          size_t n = cbor_array_size(value_item);
          constexpr size_t MAX_ALPN = 32;
          // An empty restriction list is malformed, not "no restriction".
          if (n == 0) {
            throw InvalidClaimValueError("'catalpn' must not be empty");
          }
          if (n > MAX_ALPN) {
            throw InvalidClaimValueError("Too many 'catalpn' entries");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          std::vector<std::vector<uint8_t>> alpn;
          alpn.reserve(n);
          for (size_t j = 0; j < n; ++j) {
            if (!cbor_isa_bytestring(arr[j])) {
              throw InvalidClaimValueError(
                  "'catalpn' entries must be byte strings");
            }
            size_t alen = cbor_bytestring_length(arr[j]);
            const unsigned char* adata = cbor_bytestring_handle(arr[j]);
            alpn.emplace_back(adata, adata + alen);
          }
          token.cat.catalpn = std::move(alpn);
        }
        break;

      case CLAIM_CATH:
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'cath' must be an array");
        }
        {
          size_t n = cbor_array_size(value_item);
          constexpr size_t MAX_HDRS = 32;
          // An empty restriction list is malformed, not "no restriction".
          if (n == 0) {
            throw InvalidClaimValueError("'cath' must not be empty");
          }
          if (n > MAX_HDRS) {
            throw InvalidClaimValueError("Too many 'cath' entries");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          CatHostHeaderMatchList cath;
          cath.entries.reserve(n);
          for (size_t j = 0; j < n; ++j) {
            if (!cbor_isa_array(arr[j]) || cbor_array_size(arr[j]) != 2) {
              throw InvalidClaimValueError(
                  "'cath' entry must be [name, [type, value]]");
            }
            cbor_item_t** pair = cbor_array_handle(arr[j]);
            if (!cbor_isa_string(pair[0])) {
              throw InvalidClaimValueError(
                  "'cath' header name must be a text string");
            }
            if (!cbor_isa_array(pair[1]) || cbor_array_size(pair[1]) != 2) {
              throw InvalidClaimValueError(
                  "'cath' match must be [type, value]");
            }
            cbor_item_t** m = cbor_array_handle(pair[1]);
            if (!cbor_isa_uint(m[0])) {
              throw InvalidClaimValueError("'cath' match type must be uint");
            }
            uint64_t type_u = cbor_get_int(m[0]);
            if (type_u > 6) {
              throw InvalidClaimValueError("'cath' unknown match type");
            }
            if (!cbor_isa_bytestring(m[1])) {
              throw InvalidClaimValueError(
                  "'cath' match value must be a byte string");
            }
            CatHeaderMatch hm;
            hm.name = extract_string(pair[0]);
            hm.match.type = static_cast<UriMatchType>(type_u);
            size_t mvlen = cbor_bytestring_length(m[1]);
            const unsigned char* mvdata = cbor_bytestring_handle(m[1]);
            hm.match.value.assign(mvdata, mvdata + mvlen);
            cath.entries.push_back(std::move(hm));
          }
          token.cat.cath = std::move(cath);
        }
        break;

      case CLAIM_CATNIP:
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'catnip' must be an array");
        }
        {
          size_t n = cbor_array_size(value_item);
          constexpr size_t MAX_NIPS = 32;
          // An empty restriction list is malformed, not "no restriction".
          if (n == 0) {
            throw InvalidClaimValueError("'catnip' must not be empty");
          }
          if (n > MAX_NIPS) {
            throw InvalidClaimValueError("Too many 'catnip' entries");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          std::vector<CatNipEntry> nips;
          nips.reserve(n);
          for (size_t j = 0; j < n; ++j) {
            nips.push_back(decodeCatNipEntry(arr[j]));
          }
          token.cat.catnip = std::move(nips);
        }
        break;

      case CLAIM_CATGEOISO3166:
        // CTA-5007-B `catgeoiso3166`: array of ISO 3166 country/subdivision
        // codes. Enforce the wire shape (alpha-2, alpha-3, or numeric-3) at
        // decode time so a caller can't smuggle a free-form label past a
        // geographic gate. Runtime membership against the full ISO registry
        // is a policy concern for the embedder; here we reject anything that
        // is not syntactically well-formed.
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'catgeoiso3166' must be an array");
        }
        {
          size_t n = cbor_array_size(value_item);
          constexpr size_t MAX_ISO = 250;
          // An empty restriction list is malformed, not "no restriction".
          if (n == 0) {
            throw InvalidClaimValueError("'catgeoiso3166' must not be empty");
          }
          if (n > MAX_ISO) {
            throw InvalidClaimValueError("Too many 'catgeoiso3166' entries");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          std::vector<std::string> codes;
          codes.reserve(n);
          auto check_iso_shape = [](const std::string& s) {
            const size_t len = s.size();
            if (len == 2) {
              for (char c : s) {
                if (c < 'A' || c > 'Z') return false;
              }
              return true;
            }
            if (len == 3) {
              bool all_alpha = true;
              bool all_digit = true;
              for (char c : s) {
                if (c < 'A' || c > 'Z') all_alpha = false;
                if (c < '0' || c > '9') all_digit = false;
              }
              return all_alpha || all_digit;
            }
            return false;
          };
          for (size_t j = 0; j < n; ++j) {
            if (!cbor_isa_string(arr[j])) {
              throw InvalidClaimValueError(
                  "'catgeoiso3166' entries must be text strings");
            }
            std::string code = extract_string(arr[j]);
            if (!check_iso_shape(code)) {
              throw InvalidClaimValueError(
                  "'catgeoiso3166' entry is not a well-formed ISO 3166 code "
                  "(expected 2 uppercase, 3 uppercase, or 3 digits)");
            }
            codes.emplace_back(std::move(code));
          }
          token.cat.catgeoiso3166 = std::move(codes);
        }
        break;

      case CLAIM_CATGEOCOORD:
        // CTA-5007-B: array of zones, each `[latitude, longitude, ?radius]`
        // with numeric (int or float) components.
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'catgeocoord' must be an array");
        }
        {
          const size_t zones = cbor_array_size(value_item);
          constexpr size_t kMaxGeoZones = 64;
          if (zones == 0 || zones > kMaxGeoZones) {
            throw InvalidClaimValueError(
                "'catgeocoord' zone count out of range");
          }
          auto read_number = [](cbor_item_t* it) -> double {
            if (cbor_isa_uint(it)) return static_cast<double>(cbor_get_int(it));
            if (cbor_isa_negint(it)) {
              return -1.0 - static_cast<double>(cbor_get_int(it));
            }
            if (cbor_isa_float_ctrl(it) && !cbor_float_ctrl_is_ctrl(it)) {
              return cbor_float_get_float(it);
            }
            throw InvalidClaimValueError(
                "'catgeocoord' values must be numbers");
          };
          std::vector<GeoCoordinate> list;
          list.reserve(zones);
          cbor_item_t** zs = cbor_array_handle(value_item);
          for (size_t z = 0; z < zones; ++z) {
            if (!cbor_isa_array(zs[z]) || cbor_array_size(zs[z]) < 2 ||
                cbor_array_size(zs[z]) > 3) {
              throw InvalidClaimValueError(
                  "'catgeocoord' zone must be [lat, lon, ?radius]");
            }
            cbor_item_t** arr = cbor_array_handle(zs[z]);
            std::optional<double> radius;
            if (cbor_array_size(zs[z]) == 3) radius = read_number(arr[2]);
            auto coord = GeoCoordinate::createSafe(read_number(arr[0]),
                                                   read_number(arr[1]), radius);
            if (!coord.has_value()) {
              throw InvalidClaimValueError("'catgeocoord' out of range");
            }
            list.push_back(*coord);
          }
          token.cat.catgeocoord = std::move(list);
        }
        break;

      case CLAIM_GEOHASH:
        // CTA-5007-B `geohash`: text string OR CBOR array of strings.
        if (cbor_isa_string(value_item)) {
          token.cat.geohash = GeohashClaimValue(extract_string(value_item));
        } else if (cbor_isa_array(value_item)) {
          size_t n = cbor_array_size(value_item);
          constexpr size_t MAX_GEOHASH = 32;
          if (n > MAX_GEOHASH) {
            throw InvalidClaimValueError("Too many 'geohash' entries");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          std::vector<std::string> hashes;
          hashes.reserve(n);
          for (size_t j = 0; j < n; ++j) {
            if (!cbor_isa_string(arr[j])) {
              throw InvalidClaimValueError(
                  "'geohash' array entries must be text strings");
            }
            hashes.emplace_back(extract_string(arr[j]));
          }
          token.cat.geohash = GeohashClaimValue(std::move(hashes));
        } else {
          throw InvalidClaimValueError(
              "'geohash' must be a text string or array of strings");
        }
        break;

      case CLAIM_CATGEOALT:
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError("'catgeoalt' must be an array");
        }
        {
          size_t n = cbor_array_size(value_item);
          if (n < 1 || n > 2) {
            throw InvalidClaimValueError(
                "'catgeoalt' must have 1 or 2 elements");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          auto read_int32 = [](cbor_item_t* it) -> int32_t {
            if (cbor_isa_uint(it)) {
              uint64_t v = cbor_get_int(it);
              if (v >
                  static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
                throw InvalidClaimValueError(
                    "'catgeoalt' int exceeds int32 range");
              }
              return static_cast<int32_t>(v);
            }
            if (cbor_isa_negint(it)) {
              uint64_t mag = cbor_get_int(it);
              if (mag >
                  static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
                throw InvalidClaimValueError(
                    "'catgeoalt' negint exceeds int32 range");
              }
              return -static_cast<int32_t>(mag) - 1;
            }
            throw InvalidClaimValueError(
                "'catgeoalt' element must be an integer");
          };
          GeoAltitude alt;
          alt.altitude = read_int32(arr[0]);
          if (n == 2) {
            alt.deviation = read_int32(arr[1]);
          }
          token.cat.catgeoalt = alt;
        }
        break;

      case CLAIM_CATTPK:
        if (!cbor_isa_bytestring(value_item)) {
          throw InvalidClaimValueError("'cattpk' must be a byte string");
        }
        token.cat.cattpk = catapult::internal::extractBytestring(
            value_item, "'cattpk'", catapult::internal::kMaxClaimStringBytes);
        break;

      case CLAIM_SUB:
        if (!cbor_isa_string(value_item)) {
          throw InvalidClaimValueError("'sub' must be a text string");
        }
        token.informational.sub = extract_string(value_item);
        break;

      case CLAIM_IAT: {
        // `iat` is informational only, but still a NumericDate: accept
        // negint and float shapes per RFC 8392. Floor fractional values —
        // "issued at some point during that second" is the intuitive
        // reading and matches historical behaviour for whole-second
        // values.
        int64_t iat_val;
        if (!decodeNumericDate(value_item, /*round_up_on_fraction=*/false,
                               iat_val)) {
          throw InvalidClaimValueError(
              "'iat' must be a NumericDate (uint, negint, or non-NaN float in "
              "int64 range)");
        }
        token.informational.iat = iat_val;
        break;
      }

      case CLAIM_CATIFDATA:
        if (cbor_isa_string(value_item)) {
          token.informational.catifdata = CatIfData(extract_string(value_item));
        } else if (cbor_isa_array(value_item)) {
          size_t n = cbor_array_size(value_item);
          constexpr size_t MAX_IFDATA = 32;
          if (n > MAX_IFDATA) {
            throw InvalidClaimValueError("Too many 'catifdata' entries");
          }
          cbor_item_t** arr = cbor_array_handle(value_item);
          std::vector<std::string> vals;
          vals.reserve(n);
          for (size_t j = 0; j < n; ++j) {
            if (!cbor_isa_string(arr[j])) {
              throw InvalidClaimValueError(
                  "'catifdata' array entries must be text strings");
            }
            vals.emplace_back(extract_string(arr[j]));
          }
          token.informational.catifdata = CatIfData(std::move(vals));
        } else {
          throw InvalidClaimValueError(
              "'catifdata' must be a text string or array of strings");
        }
        break;

      case CLAIM_CNF:
        // RFC 8747 `cnf`: a map of confirmation methods. The draft binds
        // DPoP keys with `ckt` (5, RFC 9679) or CAT's `jkt` (323); `kid` (3)
        // and an inline COSE_Key (1) are also decoded. Any other method
        // binds the token to a key we cannot verify, so it is rejected.
        if (depth > 0) rejectNested("cnf");
        if (!cbor_isa_map(value_item)) {
          throw InvalidClaimValueError("'cnf' must be a CBOR map");
        }
        {
          CatConfirmation cnf;
          struct cbor_pair* cnf_pairs = cbor_map_handle(value_item);
          const size_t cnf_size = cbor_map_size(value_item);
          if (cnf_size == 0) {
            throw InvalidClaimValueError("'cnf' must not be empty");
          }
          auto thumbprint = [](cbor_item_t* v, const char* name) {
            if (!cbor_isa_bytestring(v) || cbor_bytestring_length(v) != 32) {
              throw InvalidClaimValueError(std::string("'cnf' ") + name +
                                           " must be a 32-byte SHA-256 value");
            }
            const unsigned char* d = cbor_bytestring_handle(v);
            return std::vector<uint8_t>(d, d + 32);
          };
          for (size_t k = 0; k < cnf_size; ++k) {
            cbor_item_t* lbl = cnf_pairs[k].key;
            cbor_item_t* val = cnf_pairs[k].value;
            if (!cbor_isa_uint(lbl)) {
              throw InvalidClaimValueError(
                  "'cnf' carries an unsupported confirmation method");
            }
            switch (cbor_get_int(lbl)) {
              case cnf_labels::CKT:
                cnf.ckt = thumbprint(val, "ckt");
                break;
              case cnf_labels::JKT:
                cnf.jkt = thumbprint(val, "jkt");
                break;
              case cnf_labels::KID:
                if (!cbor_isa_bytestring(val)) {
                  throw InvalidClaimValueError(
                      "'cnf' kid must be a byte string");
                }
                cnf.kid = catapult::internal::extractBytestring(
                    val, "'cnf' kid", 256);
                break;
              case cnf_labels::COSE_KEY: {
                // Validate now so a malformed key fails the token, then keep
                // the canonical encoding for binding comparisons.
                const auto key = CosePublicKey::fromItem(val);
                cnf.cose_key = key.encode();
                break;
              }
              default:
                throw InvalidClaimValueError(
                    "'cnf' carries an unsupported confirmation method");
            }
          }
          token.dpop.cnf = std::move(cnf);
        }
        break;

      case CLAIM_CATDPOP:
        if (depth > 0) rejectNested("catdpop");
        // CTA-5007-B §4.8.2 `catdpop`: map with integer keys
        //   -1 -> crit: keys the recipient MUST understand
        //    0 -> window (seconds, > 0); the relay default applies if absent
        //    1 -> jti: 0 = no replay detection, 1 = detect replays
        // Unknown keys are ignored unless listed in `crit`; a critical key we
        // do not implement rejects the token. A malformed known key is an
        // error, never treated as absent.
        if (!cbor_isa_map(value_item)) {
          throw InvalidClaimValueError("'catdpop' must be a CBOR map");
        }
        {
          constexpr int64_t kCrit = -1;
          constexpr int64_t kWindow = 0;
          constexpr int64_t kJti = 1;
          CatDpopSettings settings;
          struct cbor_pair* dp_pairs = cbor_map_handle(value_item);
          const size_t dp_size = cbor_map_size(value_item);
          for (size_t k = 0; k < dp_size; ++k) {
            int64_t label = 0;
            if (!decodeAlgCborValue(dp_pairs[k].key, label)) {
              throw InvalidClaimValueError("'catdpop' keys must be integers");
            }
            cbor_item_t* val = dp_pairs[k].value;
            if (label == kWindow) {
              if (!cbor_isa_uint(val) || cbor_get_int(val) == 0 ||
                  cbor_get_int(val) >
                      static_cast<uint64_t>(
                          std::numeric_limits<int64_t>::max())) {
                throw InvalidClaimValueError(
                    "'catdpop' window must be a positive integer");
              }
              settings.window_seconds = static_cast<int64_t>(cbor_get_int(val));
            } else if (label == kJti) {
              if (cbor_isa_uint(val) && cbor_get_int(val) <= 1) {
                settings.honor_jti = cbor_get_int(val) == 1;
              } else if (cbor_isa_float_ctrl(val) && cbor_is_bool(val)) {
                settings.honor_jti = cbor_get_bool(val);
              } else {
                throw InvalidClaimValueError("'catdpop' jti must be 0 or 1");
              }
            } else if (label == kCrit) {
              if (!cbor_isa_array(val) || cbor_array_size(val) == 0) {
                throw InvalidClaimValueError(
                    "'catdpop' crit must be a non-empty array");
              }
              std::vector<int64_t> crit;
              cbor_item_t** c = cbor_array_handle(val);
              for (size_t ci = 0; ci < cbor_array_size(val); ++ci) {
                int64_t ck = 0;
                if (!decodeAlgCborValue(c[ci], ck) || ck == kCrit ||
                    ck == kWindow || ck == kJti) {
                  throw InvalidClaimValueError(
                      "'catdpop' crit must list extension keys only");
                }
                crit.push_back(ck);
              }
              settings.crit = std::move(crit);
            }
            // Any other key: ignored unless critical (checked below).
          }
          if (settings.crit && !settings.crit->empty()) {
            // No catdpop extensions are implemented, so every critical key
            // is one we do not understand.
            throw InvalidClaimValueError(
                "'catdpop' marks an unsupported setting as critical");
          }
          token.dpop.catdpop = std::move(settings);
        }
        break;

      case CLAIM_CATIF:
      case CLAIM_CATR:
        // `catif`/`catr` — until the draft finalises typed fields, preserve
        // the wire bytes so downstream inspectors can look at them.
        if (!cbor_isa_map(value_item) && !cbor_isa_bytestring(value_item)) {
          throw InvalidClaimValueError(
              "'catif'/'catr' must be a CBOR map or byte string");
        }
        {
          unsigned char* buf = nullptr;
          size_t buf_size = 0;
          size_t len = cbor_serialize_alloc(value_item, &buf, &buf_size);
          if (len == 0) {
            if (buf) free(buf);
            throw InvalidCborError("Failed to serialize catif/catr");
          }
          CatRequestDirective dir;
          dir.raw.assign(buf, buf + len);
          free(buf);
          if (claim_id == CLAIM_CATIF) {
            token.request.catif = std::move(dir);
          } else {
            token.request.catr = std::move(dir);
          }
        }
        break;

      case CLAIM_MOQT:
        decodeMoqtClaim(value_item, token, depth == 0);
        break;

      case CLAIM_MOQT_REVAL:
        // draft-ietf-moq-c4m: "This claim MUST NOT be used outside of a
        // base claimset. If used within a composition claims, the token is
        // not well-formed."
        if (depth > 0) rejectNested("moqt-reval");
        token.extended.moqt_reval = decodeMoqtReval(value_item);
        break;

      case CLAIM_OR:
        token.composite.orClaim =
            decodeComposite<CompositeOperator::OR>(value_item, depth);
        break;

      case CLAIM_NOR:
        token.composite.norClaim =
            decodeComposite<CompositeOperator::NOR>(value_item, depth);
        break;

      case CLAIM_AND:
        token.composite.andClaim =
            decodeComposite<CompositeOperator::AND>(value_item, depth);
        break;

      default:
        // Unknown / unregistered claim ids are ignored (CTA-5007-B §4.5 —
        // "unrecognized claims MUST NOT be processed"). This is *not* silent
        // repair: unknown ids simply don't grant any authorization by
        // themselves. Known-claim malformation is still rejected above. When
        // typed representations land (task #13), add the registered CAT
        // claims (CATNIP, CATM, CATALPN, CATH, CATGEOISO3166, CATIF, CATR)
        // to this switch so their type is checked strictly.
        CAT_LOG_DEBUG("Ignoring unregistered CAT claim id: {}", claim_id);
        token.unrecognized_claim_keys.push_back(claim_id);
        break;
    }
  }

  // `catdpop` only parameterises proofs for a `cnf`-bound token; without
  // `cnf` it binds nothing, which is an issuer error.
  if (token.dpop.catdpop && !token.dpop.cnf) {
    throw InvalidClaimValueError("'catdpop' requires a 'cnf' claim");
  }
  return token;
}
#endif  // CATAPULT_REFERENCE_DECODERS

// ---------------------------------------------------------------------------
// Zero-copy claim decoding
//
// The decoders below mirror decodeClaimSet() and its helpers above, case for
// case, but read the validated payload in place through ItemView instead of
// a libcbor tree. They make the same accept/reject decisions and throw the
// same exception types; tests/claims_decoder_diff.cpp and the
// fuzz_claims_decoder target hold them to that against the libcbor version
// (internal::decodePayloadReference).
// ---------------------------------------------------------------------------

// One complete CBOR item that internal::validateStrict() has accepted.
class ItemView {
 public:
  ItemView() = default;
  explicit ItemView(std::span<const uint8_t> raw) : raw_(raw) {}

  std::span<const uint8_t> raw() const noexcept { return raw_; }
  uint8_t major() const noexcept { return raw_[0] >> 5; }
  bool isUint() const noexcept { return major() == 0; }
  bool isNegint() const noexcept { return major() == 1; }
  bool isBytes() const noexcept { return major() == 2; }
  bool isText() const noexcept { return major() == 3; }
  bool isArray() const noexcept { return major() == 4; }
  bool isMap() const noexcept { return major() == 5; }
  bool isTag() const noexcept { return major() == 6; }
  /// A half, single or double float (libcbor: float_ctrl, not ctrl).
  bool isFloat() const noexcept {
    const uint8_t info = raw_[0] & 0x1f;
    return major() == 7 && info >= 25 && info <= 27;
  }
  bool isNull() const noexcept { return raw_[0] == 0xf6; }
  bool isBool() const noexcept { return raw_[0] == 0xf4 || raw_[0] == 0xf5; }
  bool boolValue() const noexcept { return raw_[0] == 0xf5; }

  /// Integer magnitude (as cbor_get_int), string length, element or pair
  /// count, or tag number.
  uint64_t arg() const {
    const uint8_t info = raw_[0] & 0x1f;
    if (info <= 23) return info;
    const size_t n = info == 24 ? 1 : info == 25 ? 2 : info == 26 ? 4 : 8;
    if (raw_.size() < 1 + n) throw InvalidCborError("Truncated CBOR head");
    uint64_t v = 0;
    for (size_t i = 1; i <= n; ++i) v = (v << 8) | raw_[i];
    return v;
  }
  std::span<const uint8_t> bytes() const {
    internal::CborReader r(raw_);
    return r.readBytes();
  }
  std::string_view text() const {
    internal::CborReader r(raw_);
    return r.readText();
  }
  double floatValue() const {
    internal::CborReader r(raw_);
    return r.readFloat();
  }
  ItemView tagged() const {
    internal::CborReader r(raw_);
    (void)r.readTag();
    return ItemView(r.readRawItem());
  }

 private:
  std::span<const uint8_t> raw_;
};

// Walks the elements of an array, or the keys and values of a map,
// alternating.
class Children {
 public:
  explicit Children(ItemView container) : r_(container.raw()) {
    count_ = container.isArray() ? r_.readArrayHeader() : r_.readMapHeader();
  }
  size_t count() const noexcept { return count_; }
  ItemView next() { return ItemView(r_.readRawItem()); }

 private:
  internal::CborReader r_;
  size_t count_ = 0;
};

// The first `n` elements of a small array (n <= N), like cbor_array_handle.
template <size_t N>
std::array<ItemView, N> elementsOf(ItemView array, size_t n) {
  std::array<ItemView, N> out{};
  Children c(array);
  for (size_t i = 0; i < n && i < N; ++i) out[i] = c.next();
  return out;
}

std::string_view textViewOf(ItemView v, std::string_view field,
                            size_t max_bytes) {
  const auto t = v.text();
  if (t.size() > max_bytes) {
    throw InvalidClaimValueError(std::string(field) +
                                 " exceeds maximum length");
  }
  return t;
}

std::string textOf(ItemView v, std::string_view field, size_t max_bytes) {
  return std::string(textViewOf(v, field, max_bytes));
}

std::span<const uint8_t> bytesViewOf(ItemView v, std::string_view field,
                                     size_t max_bytes) {
  const auto b = v.bytes();
  if (b.size() > max_bytes) {
    throw InvalidClaimValueError(std::string(field) +
                                 " exceeds maximum length");
  }
  return b;
}

std::vector<uint8_t> bytesOf(ItemView v, std::string_view field,
                             size_t max_bytes) {
  const auto b = bytesViewOf(v, field, max_bytes);
  return std::vector<uint8_t>(b.begin(), b.end());
}

bool decodeNumericDateV(ItemView value, bool round_up_on_fraction,
                        int64_t& out) {
  if (value.isUint()) {
    const uint64_t raw = value.arg();
    if (raw > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return false;
    }
    out = static_cast<int64_t>(raw);
    return true;
  }
  if (value.isNegint()) {
    const uint64_t magnitude = value.arg();
    if (magnitude >
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return false;
    }
    out = -static_cast<int64_t>(magnitude) - 1;
    return true;
  }
  if (value.isFloat()) {
    const double d = value.floatValue();
    if (std::isnan(d) || std::isinf(d)) return false;
    constexpr double kMax = 9223372036854774784.0;   // largest double < 2^63
    constexpr double kMin = -9223372036854775808.0;  // exactly -2^63
    if (d > kMax || d < kMin) return false;
    const double rounded = round_up_on_fraction ? std::ceil(d) : std::floor(d);
    out = static_cast<int64_t>(rounded);
    return true;
  }
  return false;
}

bool decodeAlgV(ItemView value, int64_t& out) {
  if (value.isUint()) {
    const uint64_t raw = value.arg();
    if (raw > static_cast<uint64_t>(kMaxCoseAlgId)) return false;
    out = static_cast<int64_t>(raw);
    return true;
  }
  if (value.isNegint()) {
    const uint64_t magnitude = value.arg();
    if (magnitude > static_cast<uint64_t>(-(kMinCoseAlgId + 1))) return false;
    out = -static_cast<int64_t>(magnitude) - 1;
    return true;
  }
  return false;
}

CatNipEntry decodeCatNipEntryV(ItemView item) {
  auto asn = [](ItemView v) {
    if (!v.isUint() || v.arg() > 0xFFFFFFFFull) {
      throw InvalidClaimValueError("'catnip' ASN must be a 32-bit uint");
    }
    return static_cast<uint32_t>(v.arg());
  };
  if (item.isUint()) return CatNipEntry::asn(asn(item));
  if (item.isArray()) {
    if (item.arg() != 2) {
      throw InvalidClaimValueError("'catnip' ASN range must be [lo, hi]");
    }
    const auto r = elementsOf<2>(item, 2);
    const uint32_t lo = asn(r[0]);
    const uint32_t hi = asn(r[1]);
    if (lo > hi) throw InvalidClaimValueError("'catnip' ASN range is empty");
    return CatNipEntry::asnRange(lo, hi);
  }
  if (!item.isTag()) {
    throw InvalidClaimValueError("'catnip' entry has an unsupported type");
  }
  const uint64_t tag = item.arg();
  if (tag != kRfc9164IPv4Tag && tag != kRfc9164IPv6Tag) {
    throw InvalidClaimValueError(
        "'catnip' entry uses an unrecognised tag (only RFC 9164 52/54)");
  }
  const size_t width =
      tag == kRfc9164IPv4Tag ? kRfc9164IPv4Bytes : kRfc9164IPv6Bytes;
  const ItemView inner = item.tagged();
  if (inner.isBytes()) {
    const auto d = inner.bytes();
    if (d.size() != width) {
      throw InvalidClaimValueError(
          "'catnip' address length does not match its tag (RFC 9164 §3)");
    }
    return CatNipEntry{tag, std::vector<uint8_t>(d.begin(), d.end())};
  }
  if (!inner.isArray() || inner.arg() != 2) {
    throw InvalidClaimValueError(
        "'catnip' tagged item must be an address or [prefix-len, bytes]");
  }
  const auto pr = elementsOf<2>(inner, 2);
  if (!pr[0].isUint() || !pr[1].isBytes()) {
    throw InvalidClaimValueError("'catnip' prefix must be [uint, bstr]");
  }
  const uint64_t len = pr[0].arg();
  const auto d = pr[1].bytes();
  const size_t nbytes = d.size();
  if (len > width * 8 || nbytes > (len + 7) / 8 ||
      (nbytes > 0 && d[nbytes - 1] == 0)) {
    throw InvalidClaimValueError("'catnip' prefix is not canonical (RFC 9164)");
  }
  std::vector<uint8_t> addr(width, 0);
  std::copy(d.begin(), d.end(), addr.begin());
  if (len % 8 != 0 && nbytes == (len + 7) / 8 &&
      (addr[len / 8] & static_cast<uint8_t>(0xFF >> (len % 8))) != 0) {
    throw InvalidClaimValueError(
        "'catnip' prefix has bits set past its length");
  }
  return CatNipEntry::prefix(tag, std::move(addr), static_cast<uint8_t>(len));
}

MoqtBytes bstrViewV(ItemView item) {
  const auto b = item.bytes();
  if (b.size() > kMaxMoqtMatchBytes) {
    throw InvalidClaimValueError("MOQT match value too long");
  }
  return b;
}

MoqtBinaryMatch parseMoqtBinaryMatchV(ItemView item,
                                      internal::TokenRecycler* rc) {
  auto make = [rc](BinaryMatchType t, MoqtBytes b) {
    if (rc) return rc->match(t, b);
    switch (t) {
      case BinaryMatchType::PREFIX:
        return MoqtBinaryMatch::prefix(b);
      case BinaryMatchType::SUFFIX:
        return MoqtBinaryMatch::suffix(b);
      default:
        return MoqtBinaryMatch::exact(b);
    }
  };
  if (item.isBytes()) {
    return make(BinaryMatchType::EXACT, bstrViewV(item));
  }
  if (item.isArray() && item.arg() == 2) {
    const auto el = elementsOf<2>(item, 2);
    if (!el[0].isUint() || !el[1].isBytes()) {
      throw InvalidClaimValueError("MOQT match tuple must be [uint, bstr]");
    }
    switch (el[0].arg()) {
      case 1:
        return make(BinaryMatchType::PREFIX, bstrViewV(el[1]));
      case 2:
        return make(BinaryMatchType::SUFFIX, bstrViewV(el[1]));
      default:
        throw InvalidClaimValueError("MOQT match tuple has unknown type");
    }
  }
  throw InvalidClaimValueError(
      "MOQT match must be a byte string or [type, byte string]");
}

MoqtScope parseMoqtScopeV(ItemView scope, internal::TokenRecycler* rc) {
  if (!scope.isArray()) {
    throw InvalidClaimValueError("MOQT scope must be an array");
  }
  const size_t len = scope.arg();
  if (len < 1 || len > 3) {
    throw InvalidClaimValueError("MOQT scope must have 1 to 3 elements");
  }
  const auto el = elementsOf<3>(scope, len);

  if (!el[0].isArray()) {
    throw InvalidClaimValueError("MOQT scope actions must be an array");
  }
  const size_t n_actions = el[0].arg();
  if (n_actions == 0 || n_actions > kMaxMoqtActionsPerScope) {
    throw InvalidClaimValueError("MOQT scope action count out of range");
  }
  std::vector<uint64_t> actions =
      rc ? rc->pop(rc->actions) : std::vector<uint64_t>{};
  actions.reserve(n_actions);
  Children acts(el[0]);
  for (size_t i = 0; i < n_actions; ++i) {
    const ItemView a = acts.next();
    if (!a.isUint()) {
      throw InvalidClaimValueError("MOQT action must be an unsigned integer");
    }
    // Unknown action codes are kept but never authorize anything.
    actions.push_back(a.arg());
  }

  std::optional<MoqtNamespaceMatch> ns;
  if (len >= 2) {
    if (!el[1].isArray()) {
      throw InvalidClaimValueError("MOQT namespace matches must be an array");
    }
    const size_t n_fields = el[1].arg();
    if (n_fields == 0 || n_fields > kMaxMoqtNamespaceFields + 1) {
      throw InvalidClaimValueError("MOQT namespace match count out of range");
    }
    std::vector<MoqtBinaryMatch> fields =
        rc ? rc->pop(rc->fields) : std::vector<MoqtBinaryMatch>{};
    fields.reserve(n_fields);
    bool exact_length = false;
    Children f(el[1]);
    for (size_t i = 0; i < n_fields; ++i) {
      const ItemView field = f.next();
      if (field.isNull()) {
        if (i + 1 != n_fields) {
          throw InvalidClaimValueError(
              "MOQT nil namespace match is only allowed as the last element");
        }
        exact_length = true;
        continue;
      }
      fields.push_back(parseMoqtBinaryMatchV(field, rc));
    }
    if (fields.size() > kMaxMoqtNamespaceFields) {
      throw InvalidClaimValueError("MOQT namespace match count out of range");
    }
    ns.emplace(std::move(fields), exact_length);
  }

  std::optional<MoqtBinaryMatch> track;
  if (len == 3) {
    track = parseMoqtBinaryMatchV(el[2], rc);
  }
  return MoqtScope(std::move(actions), std::move(ns), std::move(track));
}

void decodeMoqtClaimV(ItemView value, CatToken& token, bool top_level,
                      internal::TokenRecycler* rc) {
  if (!value.isMap()) {
    throw InvalidClaimValueError("'moqt' must be a CBOR map");
  }
  Children pairs(value);
  const size_t n = pairs.count();
  std::optional<ItemView> scopes;
  bool unrecognized = false;
  for (size_t i = 0; i < n; ++i) {
    const ItemView k = pairs.next();
    const ItemView v = pairs.next();
    if (k.isUint() && k.arg() == MOQT_SCOPES_KEY) {
      scopes = v;
    } else if (k.isUint() || k.isNegint()) {
      unrecognized = true;
    } else {
      throw InvalidClaimValueError("'moqt' map keys must be integers");
    }
  }
  if (unrecognized && top_level) {
    throw InvalidClaimValueError(
        "'moqt' claim carries a key this implementation does not recognize");
  }
  if (!scopes) {
    throw InvalidClaimValueError("'moqt' claim is missing scopes (key 0)");
  }
  if (!scopes->isArray()) {
    throw InvalidClaimValueError("'moqt' scopes must be an array");
  }
  const size_t n_scopes = scopes->arg();
  if (n_scopes == 0 || n_scopes > kMaxMoqtScopes) {
    throw InvalidClaimValueError("'moqt' scope count out of range");
  }
  auto claims = rc ? rc->moqtClaims(n_scopes) : MoqtClaims::create(n_scopes);
  Children sc(*scopes);
  for (size_t i = 0; i < n_scopes; ++i) {
    claims.addScope(parseMoqtScopeV(sc.next(), rc));
  }
  if (unrecognized) {
    claims.markUnrecognized();
  }
  token.extended.setMoqtClaims(std::move(claims));
}

std::chrono::milliseconds decodeMoqtRevalV(ItemView value) {
  if (value.isUint()) {
    const uint64_t v = value.arg();
    if (static_cast<double>(v) > kMaxMoqtRevalSeconds) {
      throw InvalidClaimValueError("'moqt-reval' is out of range");
    }
    return std::chrono::milliseconds(static_cast<int64_t>(v) * 1000);
  }
  if (value.isFloat()) {
    const double seconds = value.floatValue();
    if (!std::isfinite(seconds) || seconds < 0 ||
        seconds > kMaxMoqtRevalSeconds) {
      throw InvalidClaimValueError("'moqt-reval' is out of range");
    }
    const auto ms = static_cast<int64_t>(std::floor(seconds * 1000.0));
    if (ms == 0 && seconds > 0) {
      throw InvalidClaimValueError(
          "'moqt-reval' is shorter than any supported revalidation interval");
    }
    return std::chrono::milliseconds(ms);
  }
  throw InvalidClaimValueError(
      "'moqt-reval' must be a non-negative number of seconds");
}

// Payload options: token input rules plus the RFC 9164 catnip tags.
const internal::StrictCborOptions& payloadOptions() {
  static const internal::StrictCborOptions o = [] {
    auto opts = internal::StrictCborOptions::signedTokenInput();
    opts.allowed_tags = {kRfc9164IPv4Tag, kRfc9164IPv6Tag};
    return opts;
  }();
  return o;
}

// One head of validated CBOR: major type, additional info, argument and
// the bytes the head takes. Bounds are checked all the same.
struct RawHead {
  uint8_t major;
  uint8_t info;
  uint64_t arg;
  size_t size;
};

RawHead rawHeadAt(std::span<const uint8_t> in, size_t at) {
  if (at >= in.size()) throw InvalidCborError("truncated CBOR item");
  RawHead h{static_cast<uint8_t>(in[at] >> 5),
            static_cast<uint8_t>(in[at] & 0x1f), 0, 1};
  if (h.info < 24) {
    h.arg = h.info;
    return h;
  }
  if (h.info > 27) throw InvalidCborError("indefinite or reserved CBOR head");
  const size_t n = size_t{1} << (h.info - 24);
  if (in.size() - at - 1 < n) throw InvalidCborError("truncated CBOR head");
  for (size_t i = 0; i < n; ++i) h.arg = (h.arg << 8) | in[at + 1 + i];
  h.size = 1 + n;
  return h;
}

void appendBytes(std::vector<uint8_t>& out, std::span<const uint8_t> b) {
  out.insert(out.end(), b.begin(), b.end());
}

void appendHead(std::vector<uint8_t>& out, uint8_t major, uint64_t arg) {
  uint8_t buf[9];
  size_t n = 0;
  putCborHead(major, arg, buf, n);
  out.insert(out.end(), buf, buf + n);
}

// Copies one validated item as catif / catr have always been stored: every
// length and tag head in its shortest form, and an integer whose value fits
// its initial byte moved there; integers in wider heads keep their width,
// as do floats. (The rules libcbor's re-serialization of a loaded item
// follows; stored bytes must not change.) Returns the offset after the item.
size_t copyNormalized(std::span<const uint8_t> in, size_t at,
                      std::vector<uint8_t>& out, size_t depth = 0) {
  if (depth > internal::kMaxCborDepth) {
    throw InvalidCborError("CBOR nested too deeply");
  }
  const RawHead h = rawHeadAt(in, at);
  const size_t start = at;
  at += h.size;
  switch (h.major) {
    case 0:  // unsigned integer
    case 1:  // negative integer
      if (h.info == 24 && h.arg < 24) {
        appendHead(out, h.major, h.arg);
      } else {
        appendBytes(out, in.subspan(start, at - start));
      }
      return at;
    case 2:  // byte string
    case 3:  // text string
      if (h.arg > in.size() - at) throw InvalidCborError("truncated string");
      appendHead(out, h.major, h.arg);
      appendBytes(out, in.subspan(at, static_cast<size_t>(h.arg)));
      return at + static_cast<size_t>(h.arg);
    case 4:  // array
    case 5: {  // map
      appendHead(out, h.major, h.arg);
      const uint64_t items = h.major == 4 ? h.arg : 2 * h.arg;
      for (uint64_t i = 0; i < items; ++i) {
        at = copyNormalized(in, at, out, depth + 1);
      }
      return at;
    }
    case 6:  // tag
      appendHead(out, h.major, h.arg);
      return copyNormalized(in, at, out, depth + 1);
    default:  // floats and simple values keep their encoding
      appendBytes(out, in.subspan(start, at - start));
      return at;
  }
}

CatToken decodeClaimSetV(ItemView item, size_t depth,
                         internal::TokenRecycler* rc = nullptr);

template <CompositeOperator Op>
std::unique_ptr<TypedCompositeClaim<Op>> decodeCompositeV(ItemView value,
                                                          size_t depth) {
  if (!value.isArray()) {
    throw InvalidClaimValueError("composite claim value must be an array");
  }
  const size_t n = value.arg();
  if (n == 0 || n > composite_constants::MAX_CLAIM_SETS_PER_COMPOSITE) {
    throw InvalidClaimValueError("composite claim set count out of range");
  }
  if (depth + 1 > composite_constants::MAX_NESTING_DEPTH) {
    throw InvalidClaimValueError("composite claim nesting too deep");
  }
  auto composite = std::make_unique<TypedCompositeClaim<Op>>();
  composite->claims.reserve(n);
  Children el(value);
  for (size_t i = 0; i < n; ++i) {
    const ItemView set = el.next();
    if (!set.isMap()) {
      throw InvalidClaimValueError("composite claim sets must be maps");
    }
    composite->claims.emplace_back(
        std::make_unique<CatToken>(decodeClaimSetV(set, depth + 1)));
  }
  return composite;
}

CatToken decodeClaimSetV(ItemView item, size_t depth,
                         internal::TokenRecycler* rc) {
  if (!item.isMap()) {
    throw InvalidTokenFormatError();
  }
  auto extract_string = [](ItemView v) {
    return textOf(v, "String value", internal::kMaxClaimStringBytes);
  };

  // A recycled string when buffers were supplied, else a new one.
  auto owned_string = [rc](ItemView v) {
    const auto t =
        textViewOf(v, "String value", internal::kMaxClaimStringBytes);
    return rc ? rc->text(t) : std::string(t);
  };

  CatToken token;
  Children pairs(item);
  const size_t map_size = pairs.count();
  if (map_size == 0) {
    return token;
  }
  if (rc) token.present_claim_keys = std::exchange(rc->keys, {});
  token.present_claim_keys.reserve(map_size);  // one allocation per token

  for (size_t i = 0; i < map_size; i++) {
    const ItemView key_item = pairs.next();
    const ItemView value_item = pairs.next();

    int64_t claim_id = 0;
    if (key_item.isUint() || key_item.isNegint()) {
      const uint64_t raw = key_item.arg();
      if (raw > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        throw InvalidTokenFormatError();
      }
      claim_id = key_item.isUint() ? static_cast<int64_t>(raw)
                                   : -1 - static_cast<int64_t>(raw);
    } else {
      throw InvalidTokenFormatError();
    }
    if (claim_id == 0) {
      throw InvalidTokenFormatError();
    }
    token.present_claim_keys.push_back(claim_id);

    switch (claim_id) {
      case CLAIM_ISS:
        if (!value_item.isText()) {
          throw InvalidClaimValueError("'iss' must be a text string");
        }
        token.core.iss = owned_string(value_item);
        break;

      case CLAIM_AUD:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'aud' must be an array");
        }
        {
          const size_t array_size = value_item.arg();
          constexpr size_t MAX_AUDIENCE_COUNT = 100;
          if (array_size > MAX_AUDIENCE_COUNT) {
            throw InvalidClaimValueError("Too many audience values");
          }
          std::vector<std::string> audiences =
              rc ? rc->pop(rc->lists) : std::vector<std::string>{};
          audiences.reserve(array_size);
          Children el(value_item);
          for (size_t j = 0; j < array_size; j++) {
            const ItemView a = el.next();
            if (!a.isText()) {
              throw InvalidClaimValueError(
                  "'aud' array entries must be text strings");
            }
            audiences.emplace_back(owned_string(a));
          }
          token.core.aud = std::move(audiences);
        }
        break;

      case CLAIM_EXP: {
        int64_t exp_val;
        if (!decodeNumericDateV(value_item, /*round_up_on_fraction=*/false,
                                exp_val)) {
          throw InvalidClaimValueError(
              "'exp' must be a NumericDate (uint, negint, or non-NaN float in "
              "int64 range)");
        }
        token.core.exp = exp_val;
        break;
      }

      case CLAIM_NBF: {
        int64_t nbf_val;
        if (!decodeNumericDateV(value_item, /*round_up_on_fraction=*/true,
                                nbf_val)) {
          throw InvalidClaimValueError(
              "'nbf' must be a NumericDate (uint, negint, or non-NaN float in "
              "int64 range)");
        }
        token.core.nbf = nbf_val;
        break;
      }

      case CLAIM_CTI:
        if (!value_item.isBytes()) {
          throw InvalidClaimValueError("'cti' must be a byte string");
        }
        if (rc) {
          token.core.cti = rc->byteString(
              bytesViewOf(value_item, "'cti'", internal::kMaxClaimStringBytes));
        } else {
          token.core.cti =
              bytesOf(value_item, "'cti'", internal::kMaxClaimStringBytes);
        }
        break;

      case CLAIM_CATREPLAY:
        if (depth > 0) rejectNested("catreplay");
        if (!value_item.isUint()) {
          throw InvalidClaimValueError(
              "'catreplay' must be an unsigned integer mode");
        }
        {
          const uint64_t mode = value_item.arg();
          if (mode > std::numeric_limits<uint32_t>::max()) {
            throw InvalidClaimValueError("'catreplay' mode exceeds uint32");
          }
          switch (mode) {
            case 0:
            case 1:
            case 2:
              token.cat.catreplay = static_cast<CatReplayMode>(mode);
              break;
            default:
              throw InvalidClaimValueError("Unknown 'catreplay' mode");
          }
        }
        break;

      case CLAIM_CATPOR:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'catpor' must be an array");
        }
        {
          const size_t n = value_item.arg();
          if (n < 2 || n > 3) {
            throw InvalidClaimValueError(
                "'catpor' array must have 2 or 3 elements");
          }
          const auto arr = elementsOf<3>(value_item, n);
          CatProofOfPossession por;
          if (!arr[0].isFloat()) {
            throw InvalidClaimValueError(
                "'catpor' probability must be a float");
          }
          por.probability = arr[0].floatValue();
          if (!arr[1].isBytes()) {
            throw InvalidClaimValueError(
                "'catpor' identifier must be a byte string");
          }
          {
            const auto id = arr[1].bytes();
            por.identifier.assign(id.begin(), id.end());
          }
          if (n == 3) {
            if (!arr[2].isUint()) {
              throw InvalidClaimValueError(
                  "'catpor' expiry must be an unsigned integer");
            }
            const uint64_t e = arr[2].arg();
            if (e >
                static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
              throw InvalidClaimValueError("'catpor' expiry exceeds int64");
            }
            por.expiry = static_cast<int64_t>(e);
          }
          if (!por.is_valid()) {
            throw InvalidClaimValueError(
                "'catpor' probability out of [0,1] or empty identifier");
          }
          token.cat.catpor = std::move(por);
        }
        break;

      case CLAIM_CATV:
        if (!value_item.isUint()) {
          throw InvalidClaimValueError("'catv' must be an unsigned integer");
        }
        {
          const uint64_t v = value_item.arg();
          if (v > std::numeric_limits<uint32_t>::max()) {
            throw InvalidClaimValueError("'catv' exceeds uint32 range");
          }
          if (v != 1) {
            throw InvalidClaimValueError(
                "'catv' value is not a supported CAT version (only 1)");
          }
          token.cat.catv = static_cast<uint32_t>(v);
        }
        break;

      case CLAIM_CATU:
        if (!value_item.isMap()) {
          throw InvalidClaimValueError("'catu' must be a CBOR map");
        }
        {
          CatUriMatchMap catu;
          Children u(value_item);
          const size_t u_size = u.count();
          if (u_size == 0) {
            throw InvalidClaimValueError("'catu' must not be empty");
          }
          for (size_t k = 0; k < u_size; ++k) {
            const ItemView lbl = u.next();
            const ItemView entry = u.next();
            int64_t label = 0;
            if (lbl.isUint()) {
              const uint64_t raw = lbl.arg();
              if (raw >
                  static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                throw InvalidClaimValueError(
                    "'catu' component label exceeds int64 range");
              }
              label = static_cast<int64_t>(raw);
            } else if (lbl.isNegint()) {
              const uint64_t mag = lbl.arg();
              if (mag >
                  static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                throw InvalidClaimValueError(
                    "'catu' negative label exceeds int64 range");
              }
              label = -static_cast<int64_t>(mag) - 1;
            } else {
              throw InvalidClaimValueError(
                  "'catu' component label must be an integer");
            }
            if (!entry.isMap() || entry.arg() != 1) {
              throw InvalidClaimValueError(
                  "'catu' component must be a single-entry match map");
            }
            Children mp(entry);
            const ItemView mkey = mp.next();
            const ItemView mval = mp.next();
            if (!mkey.isUint()) {
              throw InvalidClaimValueError(
                  "'catu' match type must be an unsigned integer");
            }
            const uint64_t type_u = mkey.arg();
            if (type_u > 6) {
              throw InvalidClaimValueError("'catu' unknown match type");
            }
            UriComponentMatch match;
            match.type = static_cast<UriMatchType>(type_u);
            const bool hashed = match.type == UriMatchType::SHA256 ||
                                match.type == UriMatchType::SHA512_256;
            if (hashed) {
              if (!mval.isBytes()) {
                throw InvalidClaimValueError(
                    "'catu' hash match value must be a byte string");
              }
              match.value =
                  bytesOf(mval, "'catu' value", internal::kMaxClaimStringBytes);
            } else {
              if (!mval.isText()) {
                throw InvalidClaimValueError(
                    "'catu' match value must be a text string");
              }
              const std::string v = extract_string(mval);
              match.value.assign(v.begin(), v.end());
            }
            catu.components.emplace(label, std::move(match));
          }
          token.cat.catu = std::move(catu);
        }
        break;

      case CLAIM_CATM:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'catm' must be an array");
        }
        {
          const size_t n = value_item.arg();
          constexpr size_t MAX_METHODS = 32;
          if (n == 0) {
            throw InvalidClaimValueError("'catm' must not be empty");
          }
          if (n > MAX_METHODS) {
            throw InvalidClaimValueError("Too many 'catm' entries");
          }
          std::vector<std::string> methods;
          methods.reserve(n);
          Children el(value_item);
          for (size_t j = 0; j < n; ++j) {
            const ItemView m = el.next();
            if (!m.isText()) {
              throw InvalidClaimValueError(
                  "'catm' entries must be text strings");
            }
            methods.emplace_back(extract_string(m));
          }
          token.cat.catm = std::move(methods);
        }
        break;

      case CLAIM_CATALPN:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'catalpn' must be an array");
        }
        {
          const size_t n = value_item.arg();
          constexpr size_t MAX_ALPN = 32;
          if (n == 0) {
            throw InvalidClaimValueError("'catalpn' must not be empty");
          }
          if (n > MAX_ALPN) {
            throw InvalidClaimValueError("Too many 'catalpn' entries");
          }
          std::vector<std::vector<uint8_t>> alpn;
          alpn.reserve(n);
          Children el(value_item);
          for (size_t j = 0; j < n; ++j) {
            const ItemView a = el.next();
            if (!a.isBytes()) {
              throw InvalidClaimValueError(
                  "'catalpn' entries must be byte strings");
            }
            const auto b = a.bytes();
            alpn.emplace_back(b.begin(), b.end());
          }
          token.cat.catalpn = std::move(alpn);
        }
        break;

      case CLAIM_CATH:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'cath' must be an array");
        }
        {
          const size_t n = value_item.arg();
          constexpr size_t MAX_HDRS = 32;
          if (n == 0) {
            throw InvalidClaimValueError("'cath' must not be empty");
          }
          if (n > MAX_HDRS) {
            throw InvalidClaimValueError("Too many 'cath' entries");
          }
          CatHostHeaderMatchList cath;
          cath.entries.reserve(n);
          Children el(value_item);
          for (size_t j = 0; j < n; ++j) {
            const ItemView e = el.next();
            if (!e.isArray() || e.arg() != 2) {
              throw InvalidClaimValueError(
                  "'cath' entry must be [name, [type, value]]");
            }
            const auto pair = elementsOf<2>(e, 2);
            if (!pair[0].isText()) {
              throw InvalidClaimValueError(
                  "'cath' header name must be a text string");
            }
            if (!pair[1].isArray() || pair[1].arg() != 2) {
              throw InvalidClaimValueError(
                  "'cath' match must be [type, value]");
            }
            const auto m = elementsOf<2>(pair[1], 2);
            if (!m[0].isUint()) {
              throw InvalidClaimValueError("'cath' match type must be uint");
            }
            const uint64_t type_u = m[0].arg();
            if (type_u > 6) {
              throw InvalidClaimValueError("'cath' unknown match type");
            }
            if (!m[1].isBytes()) {
              throw InvalidClaimValueError(
                  "'cath' match value must be a byte string");
            }
            CatHeaderMatch hm;
            hm.name = extract_string(pair[0]);
            hm.match.type = static_cast<UriMatchType>(type_u);
            const auto mv = m[1].bytes();
            hm.match.value.assign(mv.begin(), mv.end());
            cath.entries.push_back(std::move(hm));
          }
          token.cat.cath = std::move(cath);
        }
        break;

      case CLAIM_CATNIP:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'catnip' must be an array");
        }
        {
          const size_t n = value_item.arg();
          constexpr size_t MAX_NIPS = 32;
          if (n == 0) {
            throw InvalidClaimValueError("'catnip' must not be empty");
          }
          if (n > MAX_NIPS) {
            throw InvalidClaimValueError("Too many 'catnip' entries");
          }
          std::vector<CatNipEntry> nips;
          nips.reserve(n);
          Children el(value_item);
          for (size_t j = 0; j < n; ++j) {
            nips.push_back(decodeCatNipEntryV(el.next()));
          }
          token.cat.catnip = std::move(nips);
        }
        break;

      case CLAIM_CATGEOISO3166:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'catgeoiso3166' must be an array");
        }
        {
          const size_t n = value_item.arg();
          constexpr size_t MAX_ISO = 250;
          if (n == 0) {
            throw InvalidClaimValueError("'catgeoiso3166' must not be empty");
          }
          if (n > MAX_ISO) {
            throw InvalidClaimValueError("Too many 'catgeoiso3166' entries");
          }
          std::vector<std::string> codes;
          codes.reserve(n);
          auto check_iso_shape = [](const std::string& s) {
            const size_t len = s.size();
            if (len == 2) {
              for (char c : s) {
                if (c < 'A' || c > 'Z') return false;
              }
              return true;
            }
            if (len == 3) {
              bool all_alpha = true;
              bool all_digit = true;
              for (char c : s) {
                if (c < 'A' || c > 'Z') all_alpha = false;
                if (c < '0' || c > '9') all_digit = false;
              }
              return all_alpha || all_digit;
            }
            return false;
          };
          Children el(value_item);
          for (size_t j = 0; j < n; ++j) {
            const ItemView c = el.next();
            if (!c.isText()) {
              throw InvalidClaimValueError(
                  "'catgeoiso3166' entries must be text strings");
            }
            std::string code = extract_string(c);
            if (!check_iso_shape(code)) {
              throw InvalidClaimValueError(
                  "'catgeoiso3166' entry is not a well-formed ISO 3166 code "
                  "(expected 2 uppercase, 3 uppercase, or 3 digits)");
            }
            codes.emplace_back(std::move(code));
          }
          token.cat.catgeoiso3166 = std::move(codes);
        }
        break;

      case CLAIM_CATGEOCOORD:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'catgeocoord' must be an array");
        }
        {
          const size_t zones = value_item.arg();
          constexpr size_t kMaxGeoZones = 64;
          if (zones == 0 || zones > kMaxGeoZones) {
            throw InvalidClaimValueError(
                "'catgeocoord' zone count out of range");
          }
          auto read_number = [](ItemView it) -> double {
            if (it.isUint()) return static_cast<double>(it.arg());
            if (it.isNegint()) {
              return -1.0 - static_cast<double>(it.arg());
            }
            if (it.isFloat()) {
              return it.floatValue();
            }
            throw InvalidClaimValueError(
                "'catgeocoord' values must be numbers");
          };
          std::vector<GeoCoordinate> list;
          list.reserve(zones);
          Children zs(value_item);
          for (size_t z = 0; z < zones; ++z) {
            const ItemView zone = zs.next();
            if (!zone.isArray() || zone.arg() < 2 || zone.arg() > 3) {
              throw InvalidClaimValueError(
                  "'catgeocoord' zone must be [lat, lon, ?radius]");
            }
            const auto arr = elementsOf<3>(zone, zone.arg());
            std::optional<double> radius;
            if (zone.arg() == 3) radius = read_number(arr[2]);
            auto coord = GeoCoordinate::createSafe(read_number(arr[0]),
                                                   read_number(arr[1]), radius);
            if (!coord.has_value()) {
              throw InvalidClaimValueError("'catgeocoord' out of range");
            }
            list.push_back(*coord);
          }
          token.cat.catgeocoord = std::move(list);
        }
        break;

      case CLAIM_GEOHASH:
        if (value_item.isText()) {
          token.cat.geohash = GeohashClaimValue(extract_string(value_item));
        } else if (value_item.isArray()) {
          const size_t n = value_item.arg();
          constexpr size_t MAX_GEOHASH = 32;
          if (n > MAX_GEOHASH) {
            throw InvalidClaimValueError("Too many 'geohash' entries");
          }
          std::vector<std::string> hashes;
          hashes.reserve(n);
          Children el(value_item);
          for (size_t j = 0; j < n; ++j) {
            const ItemView h = el.next();
            if (!h.isText()) {
              throw InvalidClaimValueError(
                  "'geohash' array entries must be text strings");
            }
            hashes.emplace_back(extract_string(h));
          }
          token.cat.geohash = GeohashClaimValue(std::move(hashes));
        } else {
          throw InvalidClaimValueError(
              "'geohash' must be a text string or array of strings");
        }
        break;

      case CLAIM_CATGEOALT:
        if (!value_item.isArray()) {
          throw InvalidClaimValueError("'catgeoalt' must be an array");
        }
        {
          const size_t n = value_item.arg();
          if (n < 1 || n > 2) {
            throw InvalidClaimValueError(
                "'catgeoalt' must have 1 or 2 elements");
          }
          const auto arr = elementsOf<2>(value_item, n);
          auto read_int32 = [](ItemView it) -> int32_t {
            if (it.isUint()) {
              const uint64_t v = it.arg();
              if (v >
                  static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
                throw InvalidClaimValueError(
                    "'catgeoalt' int exceeds int32 range");
              }
              return static_cast<int32_t>(v);
            }
            if (it.isNegint()) {
              const uint64_t mag = it.arg();
              if (mag >
                  static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
                throw InvalidClaimValueError(
                    "'catgeoalt' negint exceeds int32 range");
              }
              return -static_cast<int32_t>(mag) - 1;
            }
            throw InvalidClaimValueError(
                "'catgeoalt' element must be an integer");
          };
          GeoAltitude alt;
          alt.altitude = read_int32(arr[0]);
          if (n == 2) {
            alt.deviation = read_int32(arr[1]);
          }
          token.cat.catgeoalt = alt;
        }
        break;

      case CLAIM_CATTPK:
        if (!value_item.isBytes()) {
          throw InvalidClaimValueError("'cattpk' must be a byte string");
        }
        token.cat.cattpk =
            bytesOf(value_item, "'cattpk'", internal::kMaxClaimStringBytes);
        break;

      case CLAIM_SUB:
        if (!value_item.isText()) {
          throw InvalidClaimValueError("'sub' must be a text string");
        }
        token.informational.sub = owned_string(value_item);
        break;

      case CLAIM_IAT: {
        int64_t iat_val;
        if (!decodeNumericDateV(value_item, /*round_up_on_fraction=*/false,
                                iat_val)) {
          throw InvalidClaimValueError(
              "'iat' must be a NumericDate (uint, negint, or non-NaN float in "
              "int64 range)");
        }
        token.informational.iat = iat_val;
        break;
      }

      case CLAIM_CATIFDATA:
        if (value_item.isText()) {
          token.informational.catifdata = CatIfData(extract_string(value_item));
        } else if (value_item.isArray()) {
          const size_t n = value_item.arg();
          constexpr size_t MAX_IFDATA = 32;
          if (n > MAX_IFDATA) {
            throw InvalidClaimValueError("Too many 'catifdata' entries");
          }
          std::vector<std::string> vals;
          vals.reserve(n);
          Children el(value_item);
          for (size_t j = 0; j < n; ++j) {
            const ItemView v = el.next();
            if (!v.isText()) {
              throw InvalidClaimValueError(
                  "'catifdata' array entries must be text strings");
            }
            vals.emplace_back(extract_string(v));
          }
          token.informational.catifdata = CatIfData(std::move(vals));
        } else {
          throw InvalidClaimValueError(
              "'catifdata' must be a text string or array of strings");
        }
        break;

      case CLAIM_CNF:
        if (depth > 0) rejectNested("cnf");
        if (!value_item.isMap()) {
          throw InvalidClaimValueError("'cnf' must be a CBOR map");
        }
        {
          CatConfirmation cnf;
          Children cp(value_item);
          const size_t cnf_size = cp.count();
          if (cnf_size == 0) {
            throw InvalidClaimValueError("'cnf' must not be empty");
          }
          auto thumbprint = [](ItemView v, const char* name) {
            if (!v.isBytes() || v.arg() != 32) {
              throw InvalidClaimValueError(std::string("'cnf' ") + name +
                                           " must be a 32-byte SHA-256 value");
            }
            const auto d = v.bytes();
            return std::vector<uint8_t>(d.begin(), d.end());
          };
          for (size_t k = 0; k < cnf_size; ++k) {
            const ItemView lbl = cp.next();
            const ItemView val = cp.next();
            if (!lbl.isUint()) {
              throw InvalidClaimValueError(
                  "'cnf' carries an unsupported confirmation method");
            }
            switch (lbl.arg()) {
              case cnf_labels::CKT:
                cnf.ckt = thumbprint(val, "ckt");
                break;
              case cnf_labels::JKT:
                cnf.jkt = thumbprint(val, "jkt");
                break;
              case cnf_labels::KID:
                if (!val.isBytes()) {
                  throw InvalidClaimValueError(
                      "'cnf' kid must be a byte string");
                }
                cnf.kid = bytesOf(val, "'cnf' kid", 256);
                break;
              case cnf_labels::COSE_KEY: {
                // Validated with the payload; only the COSE_Key rules
                // remain. The canonical encoding is kept.
                internal::CborReader keyReader(val.raw());
                const auto key = internal::readCoseKey(keyReader);
                cnf.cose_key = key.encode();
                break;
              }
              default:
                throw InvalidClaimValueError(
                    "'cnf' carries an unsupported confirmation method");
            }
          }
          token.dpop.cnf = std::move(cnf);
        }
        break;

      case CLAIM_CATDPOP:
        if (depth > 0) rejectNested("catdpop");
        if (!value_item.isMap()) {
          throw InvalidClaimValueError("'catdpop' must be a CBOR map");
        }
        {
          constexpr int64_t kCrit = -1;
          constexpr int64_t kWindow = 0;
          constexpr int64_t kJti = 1;
          CatDpopSettings settings;
          Children dp(value_item);
          const size_t dp_size = dp.count();
          for (size_t k = 0; k < dp_size; ++k) {
            const ItemView key = dp.next();
            const ItemView val = dp.next();
            int64_t label = 0;
            if (!decodeAlgV(key, label)) {
              throw InvalidClaimValueError("'catdpop' keys must be integers");
            }
            if (label == kWindow) {
              if (!val.isUint() || val.arg() == 0 ||
                  val.arg() > static_cast<uint64_t>(
                                  std::numeric_limits<int64_t>::max())) {
                throw InvalidClaimValueError(
                    "'catdpop' window must be a positive integer");
              }
              settings.window_seconds = static_cast<int64_t>(val.arg());
            } else if (label == kJti) {
              if (val.isUint() && val.arg() <= 1) {
                settings.honor_jti = val.arg() == 1;
              } else if (val.isBool()) {
                settings.honor_jti = val.boolValue();
              } else {
                throw InvalidClaimValueError("'catdpop' jti must be 0 or 1");
              }
            } else if (label == kCrit) {
              if (!val.isArray() || val.arg() == 0) {
                throw InvalidClaimValueError(
                    "'catdpop' crit must be a non-empty array");
              }
              std::vector<int64_t> crit;
              Children c(val);
              for (size_t ci = 0; ci < c.count(); ++ci) {
                int64_t ck = 0;
                if (!decodeAlgV(c.next(), ck) || ck == kCrit || ck == kWindow ||
                    ck == kJti) {
                  throw InvalidClaimValueError(
                      "'catdpop' crit must list extension keys only");
                }
                crit.push_back(ck);
              }
              settings.crit = std::move(crit);
            }
          }
          if (settings.crit && !settings.crit->empty()) {
            throw InvalidClaimValueError(
                "'catdpop' marks an unsupported setting as critical");
          }
          token.dpop.catdpop = std::move(settings);
        }
        break;

      case CLAIM_CATIF:
      case CLAIM_CATR:
        if (!value_item.isMap() && !value_item.isBytes()) {
          throw InvalidClaimValueError(
              "'catif'/'catr' must be a CBOR map or byte string");
        }
        {
          const auto raw = value_item.raw();
          CatRequestDirective dir;
          dir.raw.reserve(raw.size());
          if (copyNormalized(raw, 0, dir.raw) != raw.size()) {
            throw InvalidCborError("catif/catr item has trailing bytes");
          }
          if (claim_id == CLAIM_CATIF) {
            token.request.catif = std::move(dir);
          } else {
            token.request.catr = std::move(dir);
          }
        }
        break;

      case CLAIM_MOQT:
        decodeMoqtClaimV(value_item, token, depth == 0, rc);
        break;

      case CLAIM_MOQT_REVAL:
        if (depth > 0) rejectNested("moqt-reval");
        token.extended.moqt_reval = decodeMoqtRevalV(value_item);
        break;

      case CLAIM_OR:
        token.composite.orClaim =
            decodeCompositeV<CompositeOperator::OR>(value_item, depth);
        break;

      case CLAIM_NOR:
        token.composite.norClaim =
            decodeCompositeV<CompositeOperator::NOR>(value_item, depth);
        break;

      case CLAIM_AND:
        token.composite.andClaim =
            decodeCompositeV<CompositeOperator::AND>(value_item, depth);
        break;

      default:
        // Unknown / unregistered claim ids are ignored (CTA-5007-B §4.5).
        CAT_LOG_DEBUG("Ignoring unregistered CAT claim id: {}", claim_id);
        token.unrecognized_claim_keys.push_back(claim_id);
        break;
    }
  }

  if (token.dpop.catdpop && !token.dpop.cnf) {
    throw InvalidClaimValueError("'catdpop' requires a 'cnf' claim");
  }
  return token;
}

}  // namespace

CatToken decodeClaims(std::span<const uint8_t> cborData) {
  // One allocation-free strict pass over the payload (definite lengths, no
  // duplicate keys, only the RFC 9164 catnip tags 52/54, no trailing bytes,
  // size and depth caps), then the claims are read in place: nothing is
  // copied except into the decoded token's own fields.
  internal::validateStrict(cborData, payloadOptions());
  return decodeClaimSetV(ItemView(cborData), 0);
}

CatToken decodeClaims(std::span<const uint8_t> cborData,
                      ClaimBuffers& buffers) {
  internal::validateStrict(cborData, payloadOptions());
  return decodeClaimSetV(ItemView(cborData), 0,
                         internal::TokenRecycler::of(buffers));
}

#ifdef CATAPULT_REFERENCE_DECODERS
CwtHeader internal::decodeHeaderReference(std::span<const uint8_t> cwtBytes) {
  // Outer COSE envelope: strict loader with tag 16/17/18 whitelisted. The
  // helper enforces size, definite-length, duplicate-key, trailing-bytes,
  // and nesting-depth policy uniformly across every COSE-parse entry
  // point (see also MultiSignedCwtVerifier, DpopProof).
  auto env = catapult::internal::loadStrictCoseEnvelope(
      cwtBytes, singleRecipientEnvelope());
  CborItemPtr coseItem = std::move(env.item);

  if (!cbor_isa_array(coseItem.get())) {
    throw InvalidTokenFormatError();
  }

  size_t arraySize = cbor_array_size(coseItem.get());
  if (arraySize < 3 || arraySize > 4) {
    throw InvalidTokenFormatError();
  }

  cbor_item_t** coseArray = cbor_array_handle(coseItem.get());
  if (!coseArray || !cbor_isa_bytestring(coseArray[0])) {
    throw InvalidTokenFormatError();
  }

  auto protectedHeaderBytes =
      std::vector<uint8_t>(cbor_bytestring_handle(coseArray[0]),
                           cbor_bytestring_handle(coseArray[0]) +
                               cbor_bytestring_length(coseArray[0]));
  checkCoseHeaderBuckets(protectedHeaderBytes, coseArray[1]);

  coseItem.reset();

  // Decode the protected header map under strict rules: attacker-controlled
  // bytes must reject indefinite-length forms, duplicate keys, trailing
  // bytes, and unrecognised CBOR tags.
  CborItemPtr headerItem;
  try {
    headerItem = catapult::internal::loadStrict(
        std::span<const uint8_t>(protectedHeaderBytes.data(),
                                 protectedHeaderBytes.size()),
        catapult::internal::StrictCborOptions::signedTokenInput());
  } catch (const InvalidCborError&) {
    throw InvalidTokenFormatError();
  }
  if (!headerItem || !cbor_isa_map(headerItem.get())) {
    throw InvalidTokenFormatError();
  }

  int64_t algId = 0;
  std::optional<std::string> kid;
  std::optional<std::string> typ;

  struct cbor_pair* pairs = cbor_map_handle(headerItem.get());
  size_t mapSize = cbor_map_size(headerItem.get());

  for (size_t i = 0; i < mapSize; i++) {
    if (!cbor_isa_uint(pairs[i].key)) continue;
    uint64_t label = cbor_get_int(pairs[i].key);

    if (label == 1) {  // alg
      if (!decodeAlgCborValue(pairs[i].value, algId)) {
        throw InvalidTokenFormatError();
      }
    } else if (label == 4) {  // kid: a bstr in COSE; text accepted too
      if (cbor_isa_string(pairs[i].value)) {
        kid = std::string(
            reinterpret_cast<const char*>(cbor_string_handle(pairs[i].value)),
            cbor_string_length(pairs[i].value));
      } else if (cbor_isa_bytestring(pairs[i].value)) {
        kid = std::string(reinterpret_cast<const char*>(
                              cbor_bytestring_handle(pairs[i].value)),
                          cbor_bytestring_length(pairs[i].value));
      } else {
        throw InvalidTokenFormatError();
      }
    } else if (label == 16) {  // content type / typ
      if (cbor_isa_string(pairs[i].value)) {
        typ = std::string(
            reinterpret_cast<const char*>(cbor_string_handle(pairs[i].value)),
            cbor_string_length(pairs[i].value));
      }
    }
  }

  CwtHeader header;
  header.alg = algId;
  header.kid = std::move(kid);
  header.typ = std::move(typ);
  return header;
}
#endif  // CATAPULT_REFERENCE_DECODERS

namespace {

constexpr size_t kMaxSignatures = 100;

// The Sig_structure of one COSE_Sign signature (RFC 9052 §4.4),
// ["Signature", body_protected, sign_protected, h'', payload], as pieces
// over the token: verified without assembling it.
struct CoseSignToBeSigned {
  std::array<uint8_t, 24> head{};
  std::array<uint8_t, 9> mid{};
  std::array<uint8_t, 10> tail{};
  std::array<std::span<const uint8_t>, 6> parts;

  CoseSignToBeSigned(std::span<const uint8_t> body,
                     std::span<const uint8_t> sign,
                     std::span<const uint8_t> payload) {
    constexpr std::string_view kContext = "Signature";
    size_t h = 0;
    putCborHead(4, 5, head.data(), h);  // array(5)
    putCborHead(3, kContext.size(), head.data(), h);
    std::memcpy(head.data() + h, kContext.data(), kContext.size());
    h += kContext.size();
    putCborHead(2, body.size(), head.data(), h);
    size_t m = 0;
    putCborHead(2, sign.size(), mid.data(), m);
    size_t t = 0;
    putCborHead(2, 0, tail.data(), t);  // external_aad: h''
    putCborHead(2, payload.size(), tail.data(), t);
    parts = {std::span<const uint8_t>(head.data(), h),
             body,
             std::span<const uint8_t>(mid.data(), m),
             sign,
             std::span<const uint8_t>(tail.data(), t),
             payload};
  }
};

// COSE_Sign verified in place: strict validation, then views into the
// token. Fills `payload` (a view) and `signers` (the algorithm of each
// verified signature). Every key-free check runs before any crypto.
Reject verifyCoseSign(
    std::span<const uint8_t> token,
    const std::map<int64_t, std::shared_ptr<const CryptographicAlgorithm>>&
        keys,
    MultiSignaturePolicy policy, const internal::StrictCborOptions& envelope,
    std::span<const uint8_t>& payload, std::vector<int64_t>& signers) {
  using R = CwtRejection;
  if (const char* why = internal::checkStrict(token, envelope)) {
    return reject(R::MalformedCbor, why);
  }
  internal::CborReader r(token);
  if (r.peekType() == internal::CborType::Tag) {
    (void)r.readTag();  // the envelope options allow tag 98 only
  }
  if (r.peekType() != internal::CborType::Array || r.readArrayHeader() != 4 ||
      r.peekType() != internal::CborType::Bytes) {
    return reject(R::BadStructure);
  }
  const auto body = r.readBytes();
  if (r.peekType() != internal::CborType::Map) return reject(R::BadStructure);
  const auto bodyUnprot = r.readRawItem();
  // The body carries no algorithm of its own; its header rules still hold.
  int64_t ignored = 0;
  if (const auto bad = checkHeadersZeroCopy(body, bodyUnprot, ignored,
                                            /*readAlg=*/false)) {
    return bad;
  }
  if (r.peekType() != internal::CborType::Bytes) {
    return reject(R::BadStructure);
  }
  payload = r.readBytes();
  if (r.peekType() != internal::CborType::Array) {
    return reject(R::BadStructure);
  }
  const size_t count = r.readArrayHeader();
  // RFC 9052 §4.1: one or more signatures; none would leave the payload
  // unauthenticated inside an envelope that looks signed.
  if (count == 0 || count > kMaxSignatures) return reject(R::BadStructure);

  signers.clear();
  signers.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    if (r.peekType() != internal::CborType::Array ||
        r.readArrayHeader() != 3 ||
        r.peekType() != internal::CborType::Bytes) {
      return reject(R::BadStructure);
    }
    const auto sign = r.readBytes();
    if (r.peekType() != internal::CborType::Map) {
      return reject(R::BadStructure);
    }
    const auto signUnprot = r.readRawItem();
    if (r.peekType() != internal::CborType::Bytes) {
      return reject(R::BadStructure);
    }
    const auto signature = r.readBytes();
    int64_t alg = 0;
    if (const auto bad = checkHeadersZeroCopy(sign, signUnprot, alg)) {
      return bad;
    }
    if (alg == 0) {
      return reject(R::MissingAlgorithm, "signature without an algorithm");
    }
    const auto key = keys.find(alg);
    if (key == keys.end()) {
      return reject(R::UnknownKey, "no key for a signature's algorithm");
    }
    const CoseSignToBeSigned tbs(body, sign, payload);
    if (!key->second->verifyParts(tbs.parts, signature)) {
      return reject(R::BadSignature, "COSE_Sign signature verification failed");
    }
    signers.push_back(alg);
  }
  if (policy == MultiSignaturePolicy::RequireAll) {
    for (const auto& [alg, key] : keys) {
      (void)key;
      if (std::find(signers.begin(), signers.end(), alg) == signers.end()) {
        return reject(R::BadSignature, "a required signer did not sign");
      }
    }
  }
  return {};
}

}  // namespace

// ---------------------------------------------------------------------------
// CwtVerifier and friends
// ---------------------------------------------------------------------------

std::string_view rejectionToString(CwtRejection r) noexcept {
  switch (r) {
    case CwtRejection::TooLarge:
      return "too_large";
    case CwtRejection::MalformedBase64:
      return "malformed_base64";
    case CwtRejection::MalformedCbor:
      return "malformed_cbor";
    case CwtRejection::BadStructure:
      return "bad_structure";
    case CwtRejection::BadHeader:
      return "bad_header";
    case CwtRejection::MissingAlgorithm:
      return "missing_algorithm";
    case CwtRejection::AlgorithmMismatch:
      return "algorithm_mismatch";
    case CwtRejection::UnsupportedAlgorithm:
      return "unsupported_algorithm";
    case CwtRejection::UnknownKey:
      return "unknown_key";
    case CwtRejection::BadSignature:
      return "bad_signature";
    case CwtRejection::IssuerNotAllowed:
      return "issuer_not_allowed";
    case CwtRejection::BadClaims:
      return "bad_claims";
  }
  return "unknown";
}

namespace {

CatErrorCode errorCodeFor(CwtRejection r) {
  using R = CwtRejection;
  switch (r) {
    case R::MalformedBase64:
      return CatErrorCode::INVALID_BASE64;
    case R::MalformedCbor:
      return CatErrorCode::INVALID_CBOR;
    case R::MissingAlgorithm:
    case R::AlgorithmMismatch:
    case R::UnsupportedAlgorithm:
      return CatErrorCode::UNSUPPORTED_ALGORITHM;
    case R::UnknownKey:
      return CatErrorCode::CRYPTO_OPERATION_FAILED;
    case R::BadSignature:
      return CatErrorCode::SIGNATURE_VERIFICATION_FAILED;
    case R::IssuerNotAllowed:
      return CatErrorCode::INVALID_ISSUER;
    case R::BadClaims:
      return CatErrorCode::INVALID_CLAIM_VALUE;
    default:
      return CatErrorCode::INVALID_TOKEN_FORMAT;
  }
}

}  // namespace

CwtRejectedError::CwtRejectedError(CwtRejection reason)
    : CatError(errorCodeFor(reason),
               "CWT rejected: " + std::string(rejectionToString(reason))),
      reason_(reason) {}

void throwResultError(CwtRejection r) { throw CwtRejectedError(r); }

namespace {

// Envelope options for `limits` over `base`; null when the limits are the
// defaults, so the common path shares one set and builds nothing.
std::shared_ptr<const internal::StrictCborOptions> envelopeFor(
    const ParseLimits& limits, const internal::StrictCborOptions& base) {
  validateParseLimits(limits);
  if (limits.max_decoded_cbor_bytes == base.max_bytes &&
      limits.max_cbor_depth == base.max_depth) {
    return nullptr;
  }
  auto custom = std::make_shared<internal::StrictCborOptions>(base);
  custom->max_bytes = limits.max_decoded_cbor_bytes;
  custom->max_depth = limits.max_cbor_depth;
  return custom;
}

// CwtVerifier(key): one key for every kid. The algorithm checks in
// verifyCoseView() and openEncrypt0() still reject a token naming another
// algorithm.
class SingleKeyResolver final : public KeyResolver {
 public:
  explicit SingleKeyResolver(std::shared_ptr<const CryptographicAlgorithm> key)
      : key_(std::move(key)) {
    if (!key_) throw std::invalid_argument("CwtVerifier needs a key");
  }
  const CryptographicAlgorithm& resolve(std::string_view,
                                        int64_t) const override {
    return *key_;
  }
  const CryptographicAlgorithm* find(std::string_view, int64_t) const override {
    return key_.get();
  }

 private:
  std::shared_ptr<const CryptographicAlgorithm> key_;
};

bool isAeadAlgorithm(int64_t alg) {
  return alg == ALG_A128GCM || alg == ALG_A192GCM || alg == ALG_A256GCM ||
         alg == ALG_ChaCha20_Poly1305;
}

// A COSE_Encrypt0 opened with `key`: algorithm rules before any crypto,
// then the AEAD tag over the Enc_structure (RFC 9052 §5.3), which binds
// the protected header to the ciphertext.
Reject openEncrypt0(const CoseView& v, const CryptographicAlgorithm& key,
                    std::vector<uint8_t>& plaintext) {
  using R = CwtRejection;
  if (v.tag.has_value() && *v.tag != 16) return reject(R::BadStructure);
  if (v.alg == 0) {
    return reject(R::MissingAlgorithm,
                  "Token missing required algorithm header");
  }
  if (v.alg != key.algorithmId()) {
    return reject(
        R::AlgorithmMismatch,
        "Token algorithm does not match provided verification algorithm");
  }
  if (!isAeadAlgorithm(v.alg) || !key.supportsEncryption()) {
    return reject(R::UnsupportedAlgorithm,
                  "COSE_Encrypt0 needs an AEAD algorithm");
  }
  // The IV: unprotected label 5, a byte string.
  std::span<const uint8_t> iv;
  internal::CborReader u(v.unprot);
  const size_t n = u.readMapHeader();
  for (size_t i = 0; i < n && iv.empty(); ++i) {
    if (u.peekType() != internal::CborType::Uint) {
      u.skip();  // label
      u.skip();  // value
      continue;
    }
    if (u.readUint() == 5 && u.peekType() == internal::CborType::Bytes) {
      iv = u.readBytes();
    } else {
      u.skip();
    }
  }
  if (iv.empty()) return reject(R::BadStructure);
  try {
    plaintext = key.decrypt(v.payload, iv, createCoseEncrypt0Aad(v.prot));
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception&) {
    return reject(R::BadSignature, "COSE_Encrypt0 tag verification failed");
  }
  return {};
}

template <typename Outcome>
Outcome fail(const Reject& r) {
  if (r.kind == CwtRejection::BadSignature) {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectSignature);
  } else {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectFormat);
  }
  // Debug, not warning: under a flood of forged tokens, logging each one
  // would cost more than rejecting it.
  CAT_LOG_DEBUG("CWT rejected ({}): {}", rejectionToString(r.kind), r.message);
  return Outcome::error(r.kind);
}

std::string kidString(std::string_view kid, ClaimBuffers* buffers) {
  if (buffers) {
    if (auto* rc = internal::TokenRecycler::of(*buffers)) return rc->text(kid);
  }
  return std::string(kid);
}

}  // namespace

CwtVerifier::CwtVerifier(std::shared_ptr<const KeyResolver> keys,
                         const ParseLimits& limits)
    : keys_(std::move(keys)),
      limits_(limits),
      envelope_(envelopeFor(limits, singleRecipientEnvelope())) {
  if (!keys_) throw std::invalid_argument("CwtVerifier needs a KeyResolver");
}

CwtVerifier::CwtVerifier(std::shared_ptr<const CryptographicAlgorithm> key,
                         const ParseLimits& limits)
    : CwtVerifier(std::make_shared<SingleKeyResolver>(std::move(key)), limits) {
}

CwtVerifier::CwtVerifier(const CwtVerifier&) = default;
CwtVerifier& CwtVerifier::operator=(const CwtVerifier&) = default;
CwtVerifier::CwtVerifier(CwtVerifier&&) noexcept = default;
CwtVerifier& CwtVerifier::operator=(CwtVerifier&&) noexcept = default;
CwtVerifier::~CwtVerifier() = default;

CwtVerifier::Outcome CwtVerifier::verify(std::span<const uint8_t> token) const {
  return run(token, nullptr);
}

CwtVerifier::Outcome CwtVerifier::verify(std::span<const uint8_t> token,
                                         ClaimBuffers& buffers) const {
  return run(token, &buffers);
}

CwtVerifier::Outcome CwtVerifier::verifyBase64(std::string_view token) const {
  using R = CwtRejection;
  if (token.size() > limits_.max_encoded_token_bytes) {
    return fail<Outcome>(reject(R::TooLarge, "encoded token too large"));
  }
  std::vector<uint8_t> bytes;
  try {
    bytes = base64UrlDecode(token);
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception&) {
    return fail<Outcome>(reject(R::MalformedBase64));
  }
  return run(bytes, nullptr);
}

// Every check that needs no key comes first, then the key by (kid, alg),
// then one signature, MAC or AEAD operation, and only then the claims.
CwtVerifier::Outcome CwtVerifier::run(std::span<const uint8_t> token,
                                      ClaimBuffers* buffers) const {
  using R = CwtRejection;
  const auto& envelope = envelope_ ? *envelope_ : singleRecipientEnvelope();
  if (token.size() > envelope.max_bytes) {
    return fail<Outcome>(reject(R::TooLarge, "token too large"));
  }
  CoseView v;
  bool encrypt0 = false;
  if (const auto r = parseSingleCose(token, envelope, v, encrypt0)) {
    return fail<Outcome>(r);
  }
  if (v.alg == 0) {
    return fail<Outcome>(
        reject(R::MissingAlgorithm, "Token missing required algorithm header"));
  }
  std::optional<std::string_view> kid, typ;
  if (const auto r = readKidAndTyp(v.prot, kid, typ)) return fail<Outcome>(r);
  const std::string_view k = kid.value_or(std::string_view{});
  const CryptographicAlgorithm* key = keys_->find(k, v.alg);
  if (!key) return fail<Outcome>(reject(R::UnknownKey, "no key for the token"));

  std::vector<uint8_t> plaintext;
  std::span<const uint8_t> payload = v.payload;
  if (encrypt0) {
    if (const auto r = openEncrypt0(v, *key, plaintext)) {
      return fail<Outcome>(r);
    }
    payload = plaintext;
  } else if (const auto r = verifyCoseView(v, *key)) {
    return fail<Outcome>(r);
  }

  VerifiedCwt out;
  try {
    out.claims =
        buffers ? decodeClaims(payload, *buffers) : decodeClaims(payload);
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception& e) {
    CAT_LOG_DEBUG("CWT claims do not decode: {}", e.what());
    return fail<Outcome>(reject(R::BadClaims, "claims do not decode"));
  }
  std::optional<std::string_view> iss;
  if (out.claims.core.iss) iss = *out.claims.core.iss;
  if (!keys_->allowsIssuer(k, v.alg, iss)) {
    if (buffers) buffers->recycle(std::move(out.claims));
    return fail<Outcome>(reject(R::IssuerNotAllowed, "issuer not allowed"));
  }
  out.alg = key->algorithmId();
  if (kid) out.kid = kidString(*kid, buffers);
  return Outcome(std::move(out));
}

void ClaimBuffers::recycle(VerifiedCwt&& done) {
  recycle(std::move(done.claims));
  if (done.kid) {
    internal::TokenRecycler::give(pools_->strings, std::move(*done.kid));
  }
}

MultiSignedCwtVerifier::MultiSignedCwtVerifier(
    std::vector<std::shared_ptr<const CryptographicAlgorithm>> keys,
    MultiSignaturePolicy policy, const ParseLimits& limits)
    : policy_(policy),
      limits_(limits),
      envelope_(envelopeFor(limits, multiSignedEnvelope())) {
  if (keys.empty()) {
    throw std::invalid_argument("MultiSignedCwtVerifier needs a key");
  }
  for (auto& key : keys) {
    if (!key) throw std::invalid_argument("MultiSignedCwtVerifier: null key");
    const int64_t alg = key->algorithmId();
    if (!keys_.emplace(alg, std::move(key)).second) {
      throw std::invalid_argument(
          "MultiSignedCwtVerifier: two keys for one algorithm");
    }
  }
}

MultiSignedCwtVerifier::Outcome MultiSignedCwtVerifier::verify(
    std::span<const uint8_t> token) const {
  using R = CwtRejection;
  const auto& envelope = envelope_ ? *envelope_ : multiSignedEnvelope();
  if (token.size() > envelope.max_bytes) {
    return fail<Outcome>(reject(R::TooLarge, "token too large"));
  }
  std::span<const uint8_t> payload;
  VerifiedMultiSignedCwt out;
  if (const auto r = verifyCoseSign(token, keys_, policy_, envelope, payload,
                                    out.signers)) {
    return fail<Outcome>(r);
  }
  try {
    out.claims = decodeClaims(payload);
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception& e) {
    CAT_LOG_DEBUG("COSE_Sign claims do not decode: {}", e.what());
    return fail<Outcome>(reject(R::BadClaims, "claims do not decode"));
  }
  return Outcome(std::move(out));
}

MultiSignedCwtVerifier::Outcome MultiSignedCwtVerifier::verifyBase64(
    std::string_view token) const {
  using R = CwtRejection;
  if (token.size() > limits_.max_encoded_token_bytes) {
    return fail<Outcome>(reject(R::TooLarge, "encoded token too large"));
  }
  std::vector<uint8_t> bytes;
  try {
    bytes = base64UrlDecode(token);
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception&) {
    return fail<Outcome>(reject(R::MalformedBase64));
  }
  return verify(bytes);
}

Result<CwtHeader, CwtRejection> peekCwtHeader(std::span<const uint8_t> token,
                                              const ParseLimits& limits) {
  using Outcome = Result<CwtHeader, CwtRejection>;
  using R = CwtRejection;
  const auto custom = envelopeFor(limits, singleRecipientEnvelope());
  const auto& envelope = custom ? *custom : singleRecipientEnvelope();
  if (token.size() > envelope.max_bytes) {
    return fail<Outcome>(reject(R::TooLarge, "token too large"));
  }
  CoseView v;
  bool encrypt0 = false;
  if (const auto r = parseSingleCose(token, envelope, v, encrypt0)) {
    return fail<Outcome>(r);
  }
  if (v.alg == 0) {
    return fail<Outcome>(
        reject(R::MissingAlgorithm, "Token missing required algorithm header"));
  }
  std::optional<std::string_view> kid, typ;
  if (const auto r = readKidAndTyp(v.prot, kid, typ)) return fail<Outcome>(r);
  CwtHeader header;
  header.alg = v.alg;
  if (kid) header.kid.emplace(*kid);
  if (typ) header.typ.emplace(*typ);
  return Outcome(std::move(header));
}
}  // namespace catapult