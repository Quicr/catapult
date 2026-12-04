#include "catapult/cwt.hpp"

#include <cbor.h>

#include <algorithm>
#include <cmath>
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

// Envelope options under caller-supplied limits: the shared set when the
// limits are the defaults, so the common path builds nothing; otherwise a
// copy carrying the caller's byte and depth caps. Only the envelope takes
// the caller's byte cap: a larger signature (post-quantum ones run to
// several KB) grows the envelope, not the headers or the claims.
class EnvelopeOptions {
 public:
  explicit EnvelopeOptions(const ParseLimits& limits) {
    validateParseLimits(limits);
    const auto& shared = singleRecipientEnvelope();
    if (limits.max_decoded_cbor_bytes != shared.max_bytes ||
        limits.max_cbor_depth != shared.max_depth) {
      custom_ = shared;
      custom_->max_bytes = limits.max_decoded_cbor_bytes;
      custom_->max_depth = limits.max_cbor_depth;
    }
  }
  const internal::StrictCborOptions& get() const {
    return custom_ ? *custom_ : singleRecipientEnvelope();
  }

 private:
  std::optional<internal::StrictCborOptions> custom_;
};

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

// Build the CBOR alg header value with an overflow-safe negint conversion.
CborItemPtr buildAlgCborValue(int64_t alg) {
  if (alg < kMinCoseAlgId || alg > kMaxCoseAlgId) {
    throw InvalidCborError("COSE algorithm id out of accepted range");
  }
  if (alg >= 0) {
    return cbor_build_uint64_owned(static_cast<uint64_t>(alg));
  }
  // Encode -1 - alg without overflowing when alg == INT64_MIN.
  uint64_t magnitude = static_cast<uint64_t>(-(alg + 1));
  return cbor_build_negint64_owned(magnitude);
}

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

// The exception validateCwt() has always thrown for each kind.
[[noreturn]] void throwRejection(const Reject& r) {
  using R = CwtRejection;
  switch (r.kind) {
    case R::TooLarge:
    case R::MalformedCbor:
      throw InvalidCborError(r.message);
    case R::BadHeader:
      throw InvalidClaimValueError(r.message);
    case R::MissingAlgorithm:
    case R::AlgorithmMismatch:
    case R::UnsupportedAlgorithm:
      throw CryptoError(r.message);
    case R::BadSignature:
      throw SignatureVerificationError(r.message);
    default:
      throw InvalidTokenFormatError();
  }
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
// protected `alg` (0 when absent).
Reject checkHeadersZeroCopy(std::span<const uint8_t> prot,
                            std::span<const uint8_t> unprot, int64_t& alg) {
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
      if (l.is_int && l.number == 1) {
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

// COSE_Sign1 / COSE_Mac0 verified in place; returns the payload, or nullopt
// for a COSE_Encrypt0, which the general path handles.
std::optional<std::span<const uint8_t>> verifySingleCose(
    std::span<const uint8_t> cwtBytes, const CryptographicAlgorithm& algorithm,
    const internal::StrictCborOptions& envelope) {
  CoseView v;
  bool encrypt0 = false;
  if (const auto r = parseSingleCose(cwtBytes, envelope, v, encrypt0)) {
    throwRejection(r);
  }
  if (encrypt0) return std::nullopt;
  if (const auto r = verifyCoseView(v, algorithm)) throwRejection(r);
  return v.payload;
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

CborItemPtr buildClaimKey(int64_t id) {
  if (id >= 0) {
    return cbor_build_uint64_owned(static_cast<uint64_t>(id));
  }
  return cbor_build_negint64_owned(static_cast<uint64_t>(-(id + 1)));
}

}  // namespace

// RAII deleter implementations
void CborItemDeleter::operator()(cbor_item_t* item) const noexcept {
  if (item) {
    cbor_decref(&item);
  }
}

void CborBufferDeleter::operator()(unsigned char* buffer) const noexcept {
  if (buffer) {
    free(buffer);
  }
}

/**
 * @brief RAII CBOR map builder
 */
class CborMapBuilder {
  template <typename TokenType>
  friend class ClaimProcessor;

 public:
  explicit CborMapBuilder(size_t initial_capacity = 20)
      : root_(cbor_new_definite_map(initial_capacity)) {
    if (!root_) {
      CAT_LOG_ERROR("Failed to create CBOR map with capacity {}",
                    initial_capacity);
      if (errno == ENOMEM) {
        throwOsError("cbor_new_definite_map");
      } else {
        throw InvalidCborError("Failed to create CBOR map");
      }
    }
  }

  ~CborMapBuilder() = default;

  CborMapBuilder(const CborMapBuilder&) = delete;
  CborMapBuilder& operator=(const CborMapBuilder&) = delete;
  CborMapBuilder(CborMapBuilder&&) = default;
  CborMapBuilder& operator=(CborMapBuilder&&) = default;

  /**
   * @brief Add a claim
   */
  /**
   * @brief Add claim using ClaimIdentifier type for compile-time safety
   */
  template <typename ClaimType, typename T>
  void addClaim(T&& value)
    requires CborEncodable<T>
  {
    static_assert(ClaimType::value > 0, "Claim ID must be positive");
    static_assert(ClaimType::value <= 65535,
                  "Claim ID must be within valid range");

    if constexpr (requires { value.has_value(); }) {
      // Handle optional types (std::optional, etc.)
      if (!value.has_value()) {
        CAT_LOG_TRACE("Skipping claim {} - no value provided",
                      ClaimType::value);
        return;
      }
      addClaimImpl(ClaimType::value, std::forward<T>(value).value());
    } else {
      // Handle direct values
      addClaimImpl(ClaimType::value, std::forward<T>(value));
    }
  }

  CborItemPtr release() { return std::move(root_); }

 private:
  CborItemPtr root_;

  void addClaimImpl(int64_t claim_id, const std::string& value) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto val = checkedCborItem(cbor_build_stringn(value.data(), value.size()));
    addPair(std::move(key), std::move(val));
  }

  void addClaimImpl(int64_t claim_id, const std::vector<std::string>& values) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto array = checkedCborItem(cbor_new_definite_array(values.size()));

    for (const auto& val : values) {
      auto str_item =
          checkedCborItem(cbor_build_stringn(val.data(), val.size()));
      if (!cbor_array_push(array.get(), str_item.get())) {
        throw InvalidCborError("Failed to add string to array");
      }
    }

    addPair(std::move(key), std::move(array));
  }

  void addClaimImpl(int64_t claim_id, int64_t value) {
    // Signed CBOR: negative int64s round-trip through the negint major
    // type (RFC 8949 §3.1) rather than being blindly cast to uint64.
    // Without this branch a caller setting `exp = -1` would emit CBOR
    // 0x1B FF...FF (uint 2^64-1), whose semantics have nothing to do
    // with the intended NumericDate.
    auto key = cbor_build_uint64_owned(claim_id);
    CborItemPtr val;
    if (value >= 0) {
      val = cbor_build_uint64_owned(static_cast<uint64_t>(value));
    } else {
      // Encode -1 - value as the negint magnitude without overflowing at
      // INT64_MIN.
      uint64_t magnitude = static_cast<uint64_t>(-(value + 1));
      val = cbor_build_negint64_owned(magnitude);
    }
    addPair(std::move(key), std::move(val));
  }

  void addClaimImpl(int64_t claim_id, uint32_t value) {
    auto key = cbor_build_uint64_owned(claim_id);
    // Route through the shortest-form helper so a small `catv` (value 1) is
    // emitted as CBOR uint8, not uint32; loadStrict rejects non-shortest
    // integer encodings per RFC 8949 §4.2.1.
    auto val = cbor_build_uint64_owned(value);
    addPair(std::move(key), std::move(val));
  }

  void addClaimImpl(int64_t claim_id, bool value) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto val = checkedCborItem(cbor_build_bool(value));
    addPair(std::move(key), std::move(val));
  }

  // CTA-5007-B `catgeocoord`: array of zones `[lat, lon, ?radius]`.
  void addClaimImpl(int64_t claim_id, const std::vector<GeoCoordinate>& zones) {
    if (zones.empty()) {
      throw InvalidClaimValueError("'catgeocoord' needs at least one zone");
    }
    auto key = cbor_build_uint64_owned(claim_id);
    auto list = cbor_new_definite_array_owned(zones.size());
    for (const auto& z : zones) {
      auto item = buildGeoZone(z);
      if (!cbor_array_push(list.get(), item.get())) {
        throw InvalidCborError("Failed to push catgeocoord zone");
      }
    }
    addPair(std::move(key), std::move(list));
  }

  static CborItemPtr buildGeoZone(const GeoCoordinate& coord) {
    const size_t len = coord.radius.has_value() ? 3 : 2;
    auto arr = cbor_new_definite_array_owned(len);
    auto lat_val = catapult::internal::buildPreferredFloat(coord.lat);
    if (!cbor_array_push(arr.get(), lat_val.get())) {
      throw InvalidCborError("Failed to push catgeocoord latitude");
    }
    auto lon_val = catapult::internal::buildPreferredFloat(coord.lon);
    if (!cbor_array_push(arr.get(), lon_val.get())) {
      throw InvalidCborError("Failed to push catgeocoord longitude");
    }
    if (coord.radius.has_value()) {
      // Radius is metres; whole values are sent as integers, as in the
      // draft's vectors.
      const double r = *coord.radius;
      auto rad_val = (r >= 0 && r <= 4294967295.0 && std::floor(r) == r)
                         ? cbor_build_uint64_owned(static_cast<uint64_t>(r))
                         : catapult::internal::buildPreferredFloat(r);
      if (!cbor_array_push(arr.get(), rad_val.get())) {
        throw InvalidCborError("Failed to push catgeocoord radius");
      }
    }
    return arr;
  }

  // CTA-5007-B `catgeoalt`: array `[altitude, deviation?]`.
  void addClaimImpl(int64_t claim_id, const GeoAltitude& alt) {
    auto key = cbor_build_uint64_owned(claim_id);
    const size_t len = alt.deviation.has_value() ? 2 : 1;
    auto arr = cbor_new_definite_array_owned(len);
    // Negative altitudes encode as negints (RFC 8949): -1 - value, computed
    // in int64 so INT32_MIN cannot overflow.
    const int64_t altitude = alt.altitude;
    auto alt_val =
        altitude >= 0
            ? cbor_build_uint64_owned(static_cast<uint64_t>(altitude))
            : cbor_build_negint64_owned(static_cast<uint64_t>(-(altitude + 1)));
    if (!cbor_array_push(arr.get(), alt_val.get())) {
      throw InvalidCborError("Failed to push catgeoalt altitude");
    }
    if (alt.deviation.has_value()) {
      const int32_t d = *alt.deviation;
      auto dev_val = d >= 0 ? cbor_build_uint64_owned(static_cast<uint64_t>(d))
                            : cbor_build_negint64_owned(static_cast<uint64_t>(
                                  -(static_cast<int64_t>(d) + 1)));
      if (!cbor_array_push(arr.get(), dev_val.get())) {
        throw InvalidCborError("Failed to push catgeoalt deviation");
      }
    }
    addPair(std::move(key), std::move(arr));
  }

  // CTA-5007-B `geohash`: either a text string or an array of strings.
  void addClaimImpl(int64_t claim_id, const GeohashClaimValue& gh) {
    auto key = cbor_build_uint64_owned(claim_id);
    if (gh.isString()) {
      auto val = checkedCborItem(
          cbor_build_stringn(gh.asString().data(), gh.asString().size()));
      addPair(std::move(key), std::move(val));
      return;
    }
    const auto& arr_val = gh.asArray();
    auto arr = cbor_new_definite_array_owned(arr_val.size());
    for (const auto& s : arr_val) {
      auto item = checkedCborItem(cbor_build_stringn(s.data(), s.size()));
      if (!cbor_array_push(arr.get(), item.get())) {
        throw InvalidCborError("Failed to push geohash entry");
      }
    }
    addPair(std::move(key), std::move(arr));
  }

  // CTA-5007-B `catreplay`: unsigned integer mode (0/1/2/...).
  void addClaimImpl(int64_t claim_id, CatReplayMode mode) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto val = cbor_build_uint64_owned(static_cast<uint64_t>(mode));
    addPair(std::move(key), std::move(val));
  }

  // CTA-5007-B `catpor`: [probability, identifier, ?expiry].
  void addClaimImpl(int64_t claim_id, const CatProofOfPossession& por) {
    if (!por.is_valid()) {
      throw InvalidClaimValueError(
          "'catpor' probability out of [0,1] or empty identifier");
    }
    auto key = cbor_build_uint64_owned(claim_id);
    const size_t len = por.expiry.has_value() ? 3 : 2;
    auto arr = cbor_new_definite_array_owned(len);
    auto prob = catapult::internal::buildPreferredFloat(por.probability);
    if (!cbor_array_push(arr.get(), prob.get())) {
      throw InvalidCborError("Failed to push catpor probability");
    }
    auto ident = cbor_build_bytestring_owned(por.identifier.data(),
                                             por.identifier.size());
    if (!cbor_array_push(arr.get(), ident.get())) {
      throw InvalidCborError("Failed to push catpor identifier");
    }
    if (por.expiry.has_value()) {
      const int64_t e = *por.expiry;
      auto exp_val =
          e >= 0 ? cbor_build_uint64_owned(static_cast<uint64_t>(e))
                 : cbor_build_negint64_owned(static_cast<uint64_t>(-(e + 1)));
      if (!cbor_array_push(arr.get(), exp_val.get())) {
        throw InvalidCborError("Failed to push catpor expiry");
      }
    }
    addPair(std::move(key), std::move(arr));
  }

  // CTA-5007-B `catnip`: array of tagged NIP entries.
  void addClaimImpl(int64_t claim_id, const std::vector<CatNipEntry>& nips) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto arr = cbor_new_definite_array_owned(nips.size());
    for (const auto& e : nips) {
      // Never write an entry the decoder (and so every relay) rejects.
      e.validate();
      CborItemPtr item;
      switch (e.kind) {
        case CatNipEntry::Kind::Asn:
          item = cbor_build_uint64_owned(e.asn_lo);
          break;
        case CatNipEntry::Kind::AsnRange: {
          item = cbor_new_definite_array_owned(2);
          auto lo = cbor_build_uint64_owned(e.asn_lo);
          auto hi = cbor_build_uint64_owned(e.asn_hi);
          if (!cbor_array_push(item.get(), lo.get()) ||
              !cbor_array_push(item.get(), hi.get())) {
            throw InvalidCborError("Failed to build catnip ASN range");
          }
          break;
        }
        case CatNipEntry::Kind::Address:
        case CatNipEntry::Kind::Prefix: {
          CborItemPtr inner;
          if (e.kind == CatNipEntry::Kind::Address) {
            inner = cbor_build_bytestring_owned(e.value.data(), e.value.size());
          } else {
            // RFC 9164 §4: only the bytes the prefix covers, without
            // trailing zero bytes.
            size_t nbytes =
                std::min<size_t>((e.prefix_len + 7u) / 8u, e.value.size());
            while (nbytes > 0 && e.value[nbytes - 1] == 0) --nbytes;
            inner = cbor_new_definite_array_owned(2);
            auto len = cbor_build_uint64_owned(e.prefix_len);
            auto bytes = cbor_build_bytestring_owned(e.value.data(), nbytes);
            if (!cbor_array_push(inner.get(), len.get()) ||
                !cbor_array_push(inner.get(), bytes.get())) {
              throw InvalidCborError("Failed to build catnip prefix");
            }
          }
          item = checkedCborItem(cbor_new_tag(e.tag));
          if (!item) throw InvalidCborError("Failed to build catnip tag");
          cbor_tag_set_item(item.get(), inner.get());
          break;
        }
      }
      if (!cbor_array_push(arr.get(), item.get())) {
        throw InvalidCborError("Failed to push catnip entry");
      }
    }
    addPair(std::move(key), std::move(arr));
  }

  // CTA-5007-B `catu`: map from component label (int) to [type, value].
  void addClaimImpl(int64_t claim_id, const CatUriMatchMap& catu) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto m = cbor_new_definite_map_owned(catu.components.size());
    for (const auto& [label, match] : catu.components) {
      auto lbl_key =
          label >= 0
              ? cbor_build_uint64_owned(static_cast<uint64_t>(label))
              : cbor_build_negint64_owned(static_cast<uint64_t>(-(label + 1)));
      auto entry = cbor_new_definite_map_owned(1);
      auto ty = cbor_build_uint64_owned(static_cast<uint64_t>(match.type));
      const bool hashed = match.type == UriMatchType::SHA256 ||
                          match.type == UriMatchType::SHA512_256;
      CborItemPtr val;
      if (hashed) {
        val =
            cbor_build_bytestring_owned(match.value.data(), match.value.size());
      } else {
        val = checkedCborItem(cbor_build_stringn(
            reinterpret_cast<const char*>(match.value.data()),
            match.value.size()));
      }
      addPairToMap(entry.get(), std::move(ty), std::move(val));
      addPairToMap(m.get(), std::move(lbl_key), std::move(entry));
    }
    addPair(std::move(key), std::move(m));
  }

  // CTA-5007-B `catalpn`: array of ALPN byte strings (exact byte match).
  void addClaimImpl(int64_t claim_id,
                    const std::vector<std::vector<uint8_t>>& alpn) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto arr = cbor_new_definite_array_owned(alpn.size());
    for (const auto& proto : alpn) {
      auto val = cbor_build_bytestring_owned(proto.data(), proto.size());
      if (!cbor_array_push(arr.get(), val.get())) {
        throw InvalidCborError("Failed to push catalpn entry");
      }
    }
    addPair(std::move(key), std::move(arr));
  }

  // CTA-5007-B `cath`: array of [header_name, [type, value]] pairs.
  void addClaimImpl(int64_t claim_id, const CatHostHeaderMatchList& cath) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto arr = cbor_new_definite_array_owned(cath.entries.size());
    for (const auto& e : cath.entries) {
      auto pair = cbor_new_definite_array_owned(2);
      auto name =
          checkedCborItem(cbor_build_stringn(e.name.data(), e.name.size()));
      if (!cbor_array_push(pair.get(), name.get())) {
        throw InvalidCborError("Failed to push cath header name");
      }
      auto match = cbor_new_definite_array_owned(2);
      auto ty = cbor_build_uint64_owned(static_cast<uint64_t>(e.match.type));
      if (!cbor_array_push(match.get(), ty.get())) {
        throw InvalidCborError("Failed to push cath match type");
      }
      auto val_bstr = cbor_build_bytestring_owned(e.match.value.data(),
                                                  e.match.value.size());
      if (!cbor_array_push(match.get(), val_bstr.get())) {
        throw InvalidCborError("Failed to push cath match value");
      }
      if (!cbor_array_push(pair.get(), match.get())) {
        throw InvalidCborError("Failed to push cath match tuple");
      }
      if (!cbor_array_push(arr.get(), pair.get())) {
        throw InvalidCborError("Failed to push cath entry");
      }
    }
    addPair(std::move(key), std::move(arr));
  }

  // RFC 8747 `cnf`: map of confirmation methods (see decoder).
  void addClaimImpl(int64_t claim_id, const CatConfirmation& cnf) {
    auto key = cbor_build_uint64_owned(claim_id);
    const size_t entries = cnf.ckt.has_value() + cnf.jkt.has_value() +
                           cnf.kid.has_value() + cnf.cose_key.has_value();
    if (entries == 0) {
      throw InvalidClaimValueError("'cnf' must carry a confirmation method");
    }
    auto m = cbor_new_definite_map_owned(entries);
    auto add_bytes = [&](int64_t label, const std::vector<uint8_t>& b) {
      addPairToMap(m.get(), cbor_build_uint64_owned(label),
                   cbor_build_bytestring_owned(b.data(), b.size()));
    };
    if (cnf.cose_key.has_value()) {
      auto item = catapult::internal::loadStrict(*cnf.cose_key);
      (void)CosePublicKey::fromItem(item.get());
      addPairToMap(m.get(), cbor_build_uint64_owned(cnf_labels::COSE_KEY),
                   std::move(item));
    }
    if (cnf.kid.has_value()) add_bytes(cnf_labels::KID, *cnf.kid);
    if (cnf.ckt.has_value()) add_bytes(cnf_labels::CKT, *cnf.ckt);
    if (cnf.jkt.has_value()) add_bytes(cnf_labels::JKT, *cnf.jkt);
    addPair(std::move(key), std::move(m));
  }

  // draft-ietf-moq-c4m-01 `catdpop`: CBOR map with labels
  //   0 -> window-seconds (uint)
  //   1 -> honor_jti (bool)
  void addClaimImpl(int64_t claim_id, const CatDpopSettings& d) {
    auto key = cbor_build_uint64_owned(claim_id);
    // If only the raw pass-through bytes are present, they must decode
    // to a CBOR map — draft-ietf-moq-c4m-01 defines `catdpop` as a map
    // with integer labels. Emitting them as a byte string would produce
    // a wire form no compliant recipient can consume; reject rather
    // than round-trip a malformed representation.
    const bool has_typed = d.window_seconds.has_value() ||
                           d.honor_jti.has_value() || d.crit.has_value();
    if (!has_typed && d.raw.has_value()) {
      auto raw_item = catapult::internal::loadStrict(
          std::span<const uint8_t>(d.raw->data(), d.raw->size()));
      if (!cbor_isa_map(raw_item.get())) {
        throw InvalidClaimValueError(
            "'catdpop' raw bytes must encode a CBOR map");
      }
      addPair(std::move(key), std::move(raw_item));
      return;
    }
    size_t entries = 0;
    if (d.window_seconds.has_value()) ++entries;
    if (d.honor_jti.has_value()) ++entries;
    if (d.crit.has_value()) ++entries;
    auto m = cbor_new_definite_map_owned(entries);
    if (d.crit.has_value()) {
      auto arr = cbor_new_definite_array_owned(d.crit->size());
      for (int64_t k : *d.crit) {
        auto item = buildClaimKey(k);
        if (!cbor_array_push(arr.get(), item.get())) {
          throw InvalidCborError("Failed to push catdpop crit");
        }
      }
      addPairToMap(m.get(), buildClaimKey(-1), std::move(arr));
    }
    if (d.window_seconds.has_value()) {
      auto lbl = cbor_build_uint64_owned(0);
      const int64_t v = *d.window_seconds;
      if (v < 0) {
        throw InvalidClaimValueError(
            "'catdpop' window-seconds must be non-negative");
      }
      auto val = cbor_build_uint64_owned(static_cast<uint64_t>(v));
      addPairToMap(m.get(), std::move(lbl), std::move(val));
    }
    if (d.honor_jti.has_value()) {
      auto lbl = cbor_build_uint64_owned(1);
      auto val = cbor_build_uint64_owned(*d.honor_jti ? 1u : 0u);
      addPairToMap(m.get(), std::move(lbl), std::move(val));
    }
    addPair(std::move(key), std::move(m));
  }

  // CTA-5007-B `catifdata`: string or array-of-strings.
  void addClaimImpl(int64_t claim_id, const CatIfData& v) {
    auto key = cbor_build_uint64_owned(claim_id);
    if (v.isString()) {
      auto val = checkedCborItem(
          cbor_build_stringn(v.asString().data(), v.asString().size()));
      addPair(std::move(key), std::move(val));
      return;
    }
    const auto& arr_val = v.asArray();
    auto arr = cbor_new_definite_array_owned(arr_val.size());
    for (const auto& s : arr_val) {
      auto item = checkedCborItem(cbor_build_stringn(s.data(), s.size()));
      if (!cbor_array_push(arr.get(), item.get())) {
        throw InvalidCborError("Failed to push catifdata entry");
      }
    }
    addPair(std::move(key), std::move(arr));
  }

  // `catif` / `catr` — opaque directive bytes today, until the draft
  // finalises typed accessors (tracked as future work).
  void addClaimImpl(int64_t claim_id, const CatRequestDirective& dir) {
    if (dir.empty()) return;
    auto key = cbor_build_uint64_owned(claim_id);
    auto val = cbor_build_bytestring_owned(dir.raw.data(), dir.raw.size());
    addPair(std::move(key), std::move(val));
  }

  // `cti` (RFC 8392 §3.1.7): CBOR byte string. Also used for `cattpk`,
  // and any other typed byte string claim.
  void addClaimImpl(int64_t claim_id, const std::vector<uint8_t>& data) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto val = cbor_build_bytestring_owned(data.data(), data.size());
    addPair(std::move(key), std::move(val));
  }

  void addPair(CborItemPtr key, CborItemPtr value) {
    addPairToMap(root_.get(), std::move(key), std::move(value));
  }

  void addPairToMap(cbor_item_t* map, CborItemPtr key, CborItemPtr value) {
    if (!map || !key || !value) throw std::bad_alloc();
    struct cbor_pair pair = {key.get(), value.get()};
    if (!cbor_map_add(map, pair)) {
      throw InvalidCborError("Failed to add pair to CBOR map");
    }
    // cbor_map_add calls cbor_incref on both key and value.
    // Let CborItemPtr destructors balance the extra increfs.
  }
};

/**
 * @brief Compile-time claim processing
 */
template <typename TokenType>
class ClaimProcessor {
 public:
  static void processAllClaims(CborMapBuilder& builder,
                               const TokenType& token) {
    using namespace claim_validation;

    // Process core claims using ClaimIdentifier types
    builder.addClaim<IssuerClaim>(token.core.iss);
    builder.addClaim<AudienceClaim>(token.core.aud);
    builder.addClaim<ExpirationClaim>(token.core.exp);
    builder.addClaim<NotBeforeClaim>(token.core.nbf);
    builder.addClaim<CwtIdClaim>(token.core.cti);

    // Process informational claims
    builder.addClaim<SubjectClaim>(token.informational.sub);
    builder.addClaim<IssuedAtClaim>(token.informational.iat);
    builder.addClaim<CatInterfaceDataClaim>(token.informational.catifdata);

    // Process DPoP claims
    builder.addClaim<ConfirmationClaim>(token.dpop.cnf);
    builder.addClaim<CatDpopClaim>(token.dpop.catdpop);

    // Process CAT claims using ClaimIdentifier types
    builder.addClaim<CatReplayClaim>(token.cat.catreplay);
    builder.addClaim<CatProofClaim>(token.cat.catpor);
    builder.addClaim<CatVersionClaim>(token.cat.catv);
    builder.addClaim<CatUsageClaim>(token.cat.catu);
    builder.addClaim<CatNetworkInterfacesClaim>(token.cat.catnip);
    builder.addClaim<CatMethodsClaim>(token.cat.catm);
    builder.addClaim<CatAlpnClaim>(token.cat.catalpn);
    builder.addClaim<CatHostsClaim>(token.cat.cath);
    builder.addClaim<CatGeoIsoClaim>(token.cat.catgeoiso3166);
    builder.addClaim<CatGeoCoordClaim>(token.cat.catgeocoord);
    builder.addClaim<GeohashClaim>(token.cat.geohash);
    builder.addClaim<CatGeoAltitudeClaim>(token.cat.catgeoalt);
    builder.addClaim<CatTokenPublicKeyClaim>(token.cat.cattpk);
    builder.addClaim<CatInterfaceClaim>(token.request.catif);
    builder.addClaim<CatRequestClaim>(token.request.catr);

    // Process extended claims (MOQT)
    processExtendedClaims(builder, token.extended);

    // Composite claims (draft-lemmons-cose-composite-claims)
    processCompositeClaims(builder, token.composite);

    // Compile-time validation that all used claims are in the registry
    static_assert(StandardClaimRegistry::contains<IssuerClaim::value>(),
                  "IssuerClaim not in registry");
    static_assert(StandardClaimRegistry::contains<AudienceClaim::value>(),
                  "AudienceClaim not in registry");
    static_assert(StandardClaimRegistry::contains<ExpirationClaim::value>(),
                  "ExpirationClaim not in registry");
    static_assert(StandardClaimRegistry::contains<NotBeforeClaim::value>(),
                  "NotBeforeClaim not in registry");
    static_assert(StandardClaimRegistry::contains<CwtIdClaim::value>(),
                  "CwtIdClaim not in registry");
    static_assert(StandardClaimRegistry::contains<CatReplayClaim::value>(),
                  "CatReplayClaim not in registry");
    static_assert(StandardClaimRegistry::contains<CatProofClaim::value>(),
                  "CatProofClaim not in registry");
    static_assert(StandardClaimRegistry::contains<CatVersionClaim::value>(),
                  "CatVersionClaim not in registry");
    static_assert(StandardClaimRegistry::contains<CatUsageClaim::value>(),
                  "CatUsageClaim not in registry");
    static_assert(StandardClaimRegistry::contains<CatGeoCoordClaim::value>(),
                  "CatGeoCoordClaim not in registry");
    static_assert(StandardClaimRegistry::contains<GeohashClaim::value>(),
                  "GeohashClaim not in registry");
  }

 private:
  static void processExtendedClaims(CborMapBuilder& builder,
                                    const ExtendedCatClaims& extended) {
    if (extended.hasMoqtClaims()) {
      builder.addPairToMap(
          builder.root_.get(), buildClaimKey(CLAIM_MOQT),
          buildMoqtClaimItem(*extended.getMoqtClaimsReadOnly()));
    }
    if (extended.moqt_reval.has_value()) {
      const int64_t ms = extended.moqt_reval->count();
      if (ms < 0) {
        throw InvalidClaimValueError("'moqt-reval' must be non-negative");
      }
      CborItemPtr val =
          (ms % 1000 == 0)
              ? cbor_build_uint64_owned(static_cast<uint64_t>(ms / 1000))
              : catapult::internal::buildPreferredFloat(
                    static_cast<double>(ms) / 1000.0);
      builder.addPairToMap(builder.root_.get(), buildClaimKey(CLAIM_MOQT_REVAL),
                           std::move(val));
    }
  }

  static CborItemPtr buildClaimSetItem(const TokenType& token) {
    CborMapBuilder nested(kMaxClaimsPerSet);
    processAllClaims(nested, token);
    return nested.release();
  }

  template <CompositeOperator Op>
  static CborItemPtr buildCompositeArray(const TypedCompositeClaim<Op>& c) {
    if (c.claims.empty() ||
        c.claims.size() > composite_constants::MAX_CLAIM_SETS_PER_COMPOSITE) {
      throw InvalidClaimValueError("composite claim set count out of range");
    }
    auto arr = cbor_new_definite_array_owned(c.claims.size());
    for (const auto& cs : c.claims) {
      CborItemPtr item;
      if (cs.token) {
        item = buildClaimSetItem(*cs.token);
      } else {
        // A bare nested composite is a claim set holding only that claim.
        CborMapBuilder wrapper(1);
        if (cs.orComposite) {
          wrapper.addPairToMap(wrapper.root_.get(), buildClaimKey(CLAIM_OR),
                               buildCompositeArray(*cs.orComposite));
        } else if (cs.andComposite) {
          wrapper.addPairToMap(wrapper.root_.get(), buildClaimKey(CLAIM_AND),
                               buildCompositeArray(*cs.andComposite));
        } else if (cs.norComposite) {
          wrapper.addPairToMap(wrapper.root_.get(), buildClaimKey(CLAIM_NOR),
                               buildCompositeArray(*cs.norComposite));
        } else {
          throw InvalidClaimValueError("empty composite claim set");
        }
        item = wrapper.release();
      }
      if (!cbor_array_push(arr.get(), item.get())) {
        throw InvalidCborError("Failed to push composite claim set");
      }
    }
    return arr;
  }

  static void processCompositeClaims(CborMapBuilder& builder,
                                     const CompositeClaims& composite) {
    if (composite.orClaim && *composite.orClaim) {
      builder.addPairToMap(builder.root_.get(), buildClaimKey(CLAIM_OR),
                           buildCompositeArray(**composite.orClaim));
    }
    if (composite.norClaim && *composite.norClaim) {
      builder.addPairToMap(builder.root_.get(), buildClaimKey(CLAIM_NOR),
                           buildCompositeArray(**composite.norClaim));
    }
    if (composite.andClaim && *composite.andClaim) {
      builder.addPairToMap(builder.root_.get(), buildClaimKey(CLAIM_AND),
                           buildCompositeArray(**composite.andClaim));
    }
  }

  static CborItemPtr serializeBinaryMatch(const MoqtBinaryMatch& match) {
    const auto& p = match.pattern();
    if (match.type() == BinaryMatchType::EXACT) {
      return cbor_build_bytestring_owned(p.data(), p.size());
    }
    auto arr = cbor_new_definite_array_owned(2);
    auto type_val = cbor_build_uint8_owned(static_cast<uint8_t>(match.type()));
    auto bstr = cbor_build_bytestring_owned(p.data(), p.size());
    if (!cbor_array_push(arr.get(), type_val.get()) ||
        !cbor_array_push(arr.get(), bstr.get())) {
      throw InvalidCborError("Failed to build MOQT match");
    }
    return arr;
  }

  // moqt-value = { 0 => [ + moqt-scope ] }
  static CborItemPtr buildMoqtClaimItem(const MoqtClaims& moqt_claims) {
    const auto& scopes = moqt_claims.getScopes();
    if (scopes.empty()) {
      throw InvalidClaimValueError("'moqt' claim requires at least one scope");
    }
    auto scope_list = cbor_new_definite_array_owned(scopes.size());
    for (const auto& scope : scopes) {
      const size_t len = scope.trackMatch()       ? 3
                         : scope.namespaceMatch() ? 2
                                                  : 1;
      auto scope_array = cbor_new_definite_array_owned(len);

      auto actions = cbor_new_definite_array_owned(scope.actions().size());
      for (uint64_t a : scope.actions()) {
        auto item = cbor_build_uint64_owned(a);
        if (!cbor_array_push(actions.get(), item.get())) {
          throw InvalidCborError("Failed to push MOQT action");
        }
      }
      bool ok = cbor_array_push(scope_array.get(), actions.get());

      if (const auto& ns = scope.namespaceMatch()) {
        auto fields = cbor_new_definite_array_owned(
            ns->fields().size() + (ns->exactLength() ? 1 : 0));
        for (const auto& f : ns->fields()) {
          auto item = serializeBinaryMatch(f);
          ok = ok && cbor_array_push(fields.get(), item.get());
        }
        if (ns->exactLength()) {
          auto nil = cbor_new_null_owned();
          ok = ok && cbor_array_push(fields.get(), nil.get());
        }
        ok = ok && cbor_array_push(scope_array.get(), fields.get());
      }
      if (const auto& tr = scope.trackMatch()) {
        auto item = serializeBinaryMatch(*tr);
        ok = ok && cbor_array_push(scope_array.get(), item.get());
      }
      ok = ok && cbor_array_push(scope_list.get(), scope_array.get());
      if (!ok) {
        throw InvalidCborError("Failed to build MOQT scope");
      }
    }
    auto map = cbor_new_definite_map_owned(1);
    struct cbor_pair pair = {cbor_build_uint64_owned(MOQT_SCOPES_KEY).release(),
                             scope_list.get()};
    const bool added = cbor_map_add(map.get(), pair);
    cbor_decref(&pair.key);
    if (!added) {
      throw InvalidCborError("Failed to build 'moqt' map");
    }
    return map;
  }

 public:
  static constexpr size_t kMaxClaimsPerSet = 40;
};

Cwt::Cwt(int64_t alg, const CatToken& token)
    : header{alg, std::nullopt, "CAT"}, payload(token) {}

Cwt::Cwt(int64_t alg, CatToken&& token)
    : header{alg, std::nullopt, "CAT"}, payload(std::move(token)) {}

Cwt& Cwt::withKeyId(const std::string& kid) {
  header.kid = kid;
  return *this;
}

Cwt& Cwt::addSignature(const CryptographicAlgorithm& algorithm,
                       const std::vector<uint8_t>& signatureHeader) {
  try {
    // Create payload and body header for signing
    auto payloadBytes = encodePayload();
    auto bodyHeader = createCoseHeader();

    // Create signature-specific header or use empty one
    std::vector<uint8_t> sigHeader = signatureHeader;
    if (sigHeader.empty()) {
      // Create minimal signature header with just algorithm
      auto headerMap = checkedCborItem(cbor_new_definite_map(1));
      auto alg_key = checkedCborItem(cbor_build_uint8(1));
      auto alg_val = buildAlgCborValue(algorithm.algorithmId());

      struct cbor_pair alg_pair = {alg_key.get(), alg_val.get()};
      if (!cbor_map_add(headerMap.get(), alg_pair)) {
        throw InvalidCborError("Failed to add algorithm to signature header");
      }

      unsigned char* raw_buffer;
      size_t buffer_size;
      size_t length =
          cbor_serialize_alloc(headerMap.get(), &raw_buffer, &buffer_size);
      if (length == 0) {
        throw InvalidCborError("Failed to serialize signature header");
      }

      auto buffer = CborBufferPtr(raw_buffer);
      sigHeader = std::vector<uint8_t>(buffer.get(), buffer.get() + length);
    }

    // Create COSE Sig_structure for COSE_Sign (multi-signature)
    // Use the specialized function for proper COSE_Sign structure
    auto signingInput =
        createCoseSignInput(bodyHeader, sigHeader, {}, payloadBytes);

    // Sign the data
    auto signatureBytes = algorithm.sign(signingInput);

    // Add to signatures array with algorithm ID
    signatures.emplace_back(sigHeader, signatureBytes, algorithm.algorithmId());

    return *this;

  } catch (const std::exception& e) {
    CAT_LOG_ERROR("Failed to add signature: {}", e.what());
    throw CryptoError(std::string("Signature addition failed: ") + e.what());
  }
}

std::vector<uint8_t> Cwt::encodePayload() const {
  try {
    CborMapBuilder builder(ClaimProcessor<CatToken>::kMaxClaimsPerSet);

    // Process all claims using compile-time dispatch
    ClaimProcessor<CatToken>::processAllClaims(builder, payload);

    // Get the CBOR root and serialize
    auto root = builder.release();
    // Some claim maps (e.g. catu.components) come from unordered containers,
    // so the pair-insertion order isn't canonical. Sort every nested map by
    // length-first key order before serializing so tokens round-trip through
    // the strict decoder.
    catapult::internal::canonicalizeMapOrder(root.get());

    unsigned char* raw_buffer;
    size_t buffer_size;
    size_t length = cbor_serialize_alloc(root.get(), &raw_buffer, &buffer_size);

    if (length == 0) {
      CAT_LOG_ERROR("CBOR serialization failed - length is 0");
      if (raw_buffer == nullptr && errno == ENOMEM) {
        throwOsError("cbor_serialize_alloc");
      } else {
        throw InvalidCborError("Failed to serialize CBOR data");
      }
    }

    CAT_LOG_DEBUG("CBOR serialization successful, {} bytes generated", length);

    auto buffer = CborBufferPtr(raw_buffer);
    auto result = std::vector<uint8_t>(buffer.get(), buffer.get() + length);

    return result;

  } catch (const CatError&) {
    // Preserve typed CAT errors from downstream helpers (e.g. an
    // InvalidClaimValueError thrown by a claim serializer) so the caller
    // can distinguish "the claim itself was invalid" from "libcbor
    // couldn't serialize a well-formed structure".
    throw;
  } catch (const std::bad_alloc&) {
    // Allocation failure inside libcbor or a CBOR helper must be
    // surfaced as-is; a caller running out of memory should not learn
    // about it as `InvalidCborError`.
    throw;
  } catch (const std::exception& e) {
    // Everything else is genuinely a CBOR-encoding failure; wrap with
    // the original message so diagnostics don't lose the source type.
    throw InvalidCborError(std::string("CBOR encoding failed (") +
                           typeid(e).name() + "): " + e.what());
  }
}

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

// A sub-item as a libcbor tree, for the two rare claims whose stored form
// is defined by libcbor (catif/catr raw re-serialization, COSE_Key parsing).
CborItemPtr loadSubItem(ItemView v) {
  return internal::loadStrict(v.raw(), payloadOptions());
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
                // Rare path: parse through libcbor exactly as the reference
                // decoder does, then keep the canonical encoding.
                const auto loaded = loadSubItem(val);
                const auto key = CosePublicKey::fromItem(loaded.get());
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
          // Rare path: store libcbor's re-serialization, exactly as the
          // reference decoder does (it can differ from the wire bytes, e.g.
          // for integers in wider heads than needed).
          const auto loaded = loadSubItem(value_item);
          unsigned char* buf = nullptr;
          size_t buf_size = 0;
          const size_t len =
              cbor_serialize_alloc(loaded.get(), &buf, &buf_size);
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

CatToken Cwt::decodePayload(std::span<const uint8_t> cborData) {
  // One allocation-free strict pass over the payload (definite lengths, no
  // duplicate keys, only the RFC 9164 catnip tags 52/54, no trailing bytes,
  // size and depth caps), then the claims are read in place: nothing is
  // copied except into the decoded token's own fields.
  internal::validateStrict(cborData, payloadOptions());
  return decodeClaimSetV(ItemView(cborData), 0);
}

CatToken Cwt::decodePayload(std::span<const uint8_t> cborData,
                            ClaimBuffers& buffers) {
  internal::validateStrict(cborData, payloadOptions());
  return decodeClaimSetV(ItemView(cborData), 0,
                         internal::TokenRecycler::of(buffers));
}

std::vector<uint8_t> Cwt::createCoseHeader() const {
  try {
    // Create COSE header map manually
    size_t header_fields = 1;  // alg is required
    if (header.kid.has_value()) header_fields++;
    if (header.typ.has_value()) header_fields++;

    auto headerMap = checkedCborItem(cbor_new_definite_map(header_fields));

    // Add algorithm (label 1, required)
    auto alg_key = checkedCborItem(cbor_build_uint8(1));
    auto alg_val = buildAlgCborValue(header.alg);

    struct cbor_pair alg_pair = {alg_key.get(), alg_val.get()};
    if (!cbor_map_add(headerMap.get(), alg_pair)) {
      throw InvalidCborError("Failed to add algorithm to COSE header");
    }

    // Add key ID if present (label 4)
    if (header.kid.has_value()) {
      auto kid_key = checkedCborItem(cbor_build_uint8(4));
      auto kid_val = checkedCborItem(
          cbor_build_stringn(header.kid->data(), header.kid->size()));

      struct cbor_pair kid_pair = {kid_key.get(), kid_val.get()};
      if (!cbor_map_add(headerMap.get(), kid_pair)) {
        throw InvalidCborError("Failed to add key ID to COSE header");
      }
    }

    // Add content type if present (label 16)
    if (header.typ.has_value()) {
      auto typ_key = checkedCborItem(cbor_build_uint8(16));
      auto typ_val = checkedCborItem(
          cbor_build_stringn(header.typ->data(), header.typ->size()));

      struct cbor_pair typ_pair = {typ_key.get(), typ_val.get()};
      if (!cbor_map_add(headerMap.get(), typ_pair)) {
        throw InvalidCborError("Failed to add content type to COSE header");
      }
    }

    // Serialize to buffer
    unsigned char* raw_buffer;
    size_t buffer_size;
    size_t length =
        cbor_serialize_alloc(headerMap.get(), &raw_buffer, &buffer_size);

    if (length == 0) {
      CAT_LOG_ERROR("COSE header serialization failed");
      throw InvalidCborError("Failed to serialize COSE header");
    }

    auto buffer = CborBufferPtr(raw_buffer);
    return std::vector<uint8_t>(buffer.get(), buffer.get() + length);

  } catch (const std::exception& e) {
    throw InvalidCborError(std::string("COSE header creation failed: ") +
                           e.what());
  }
}

std::vector<uint8_t> Cwt::createCwt(
    CwtMode mode, const CryptographicAlgorithm& algorithm) const {
  try {
    CAT_LOG_DEBUG("Creating CWT with mode {}", static_cast<int>(mode));

    // Step 1: Create COSE header
    auto coseHeader = createCoseHeader();

    // Step 2: Encode payload
    auto payloadBytes = encodePayload();

    // Step 3 & 4: Handle different COSE modes with appropriate signing input
    std::vector<uint8_t> signatureBytes;
    std::vector<uint8_t> encryptedPayload;
    std::vector<uint8_t> iv;

    switch (mode) {
      case CwtMode::Signed: {
        // Use COSE_Sign1 Sig_structure (RFC 8152 §4.4).
        auto signingInput = createCoseSign1Input(coseHeader, payloadBytes);
        signatureBytes = algorithm.sign(signingInput);
        break;
      }
      case CwtMode::MACed: {
        // Use COSE_Mac0 MAC_structure (RFC 8152 §6.3). Previously this path
        // reused the "Signature1" context, which is non-conformant and
        // opens the door to cross-context tag confusion.
        auto macInput = createCoseMac0Input(coseHeader, payloadBytes);
        signatureBytes = algorithm.sign(macInput);
        break;
      }
      case CwtMode::MultiSigned:
        // For COSE_Sign, signatures should already be added via addSignature()
        if (signatures.empty()) {
          throw CryptoError(
              "No signatures available for COSE_Sign mode. Use addSignature() "
              "first.");
        }
        break;
      case CwtMode::Encrypted:
        if (!algorithm.supportsEncryption()) {
          throw CryptoError("Algorithm does not support encryption");
        }

        // Generate IV/nonce for AEAD encryption
        if (algorithm.algorithmId() == ALG_A128GCM ||
            algorithm.algorithmId() == ALG_A192GCM ||
            algorithm.algorithmId() == ALG_A256GCM) {
          iv = AesGcmAlgorithm::generateIV();
        } else if (algorithm.algorithmId() == ALG_ChaCha20_Poly1305) {
          iv = ChaCha20Poly1305Algorithm::generateNonce();
        } else {
          throw CryptoError("Unsupported encryption algorithm");
        }

        {
          // Bind the protected header to the ciphertext via the Enc_structure
          // AAD (RFC 8152 §5.3). Without this, an attacker can substitute the
          // alg/kid in the protected header without invalidating the tag.
          auto encAad = createCoseEncrypt0Aad(coseHeader);
          encryptedPayload = algorithm.encrypt(payloadBytes, iv, encAad);
        }
        break;
    }

    // Step 5: Create COSE structure based on mode
    CborItemPtr coseStructure;

    if (mode == CwtMode::MultiSigned) {
      // For COSE_Sign: [protected_header, unprotected_header, payload,
      // signatures_array]
      coseStructure = checkedCborItem(cbor_new_definite_array(4));

      // Add protected header (encoded as bstr)
      auto protectedHeader = checkedCborItem(
          cbor_build_bytestring(coseHeader.data(), coseHeader.size()));
      if (!cbor_array_push(coseStructure.get(), protectedHeader.get())) {
        throw InvalidCborError(
            "Failed to add protected header to COSE_Sign structure");
      }

      // Add empty unprotected header (map)
      auto unprotectedHeader = checkedCborItem(cbor_new_definite_map(0));
      if (!cbor_array_push(coseStructure.get(), unprotectedHeader.get())) {
        throw InvalidCborError(
            "Failed to add unprotected header to COSE_Sign structure");
      }

      // Add payload (encoded as bstr)
      auto payloadBstr = checkedCborItem(
          cbor_build_bytestring(payloadBytes.data(), payloadBytes.size()));
      if (!cbor_array_push(coseStructure.get(), payloadBstr.get())) {
        throw InvalidCborError("Failed to add payload to COSE_Sign structure");
      }

      // Add signatures array
      auto signaturesArray =
          checkedCborItem(cbor_new_definite_array(signatures.size()));
      for (const auto& sig : signatures) {
        // Each signature is: [protected_header, unprotected_header, signature]
        auto sigStructure = checkedCborItem(cbor_new_definite_array(3));

        // Add signature protected header
        auto sigProtectedHeader = checkedCborItem(cbor_build_bytestring(
            sig.protectedHeader.data(), sig.protectedHeader.size()));
        if (!cbor_array_push(sigStructure.get(), sigProtectedHeader.get())) {
          throw InvalidCborError("Failed to add signature protected header");
        }

        // Add empty signature unprotected header
        auto sigUnprotectedHeader = checkedCborItem(cbor_new_definite_map(0));
        if (!cbor_array_push(sigStructure.get(), sigUnprotectedHeader.get())) {
          throw InvalidCborError("Failed to add signature unprotected header");
        }

        // Add signature bytes
        auto sigBytes = checkedCborItem(
            cbor_build_bytestring(sig.signature.data(), sig.signature.size()));
        if (!cbor_array_push(sigStructure.get(), sigBytes.get())) {
          throw InvalidCborError("Failed to add signature bytes");
        }

        // Add this signature to the signatures array
        if (!cbor_array_push(signaturesArray.get(), sigStructure.get())) {
          throw InvalidCborError("Failed to add signature to signatures array");
        }
      }

      // Add signatures array to main structure
      if (!cbor_array_push(coseStructure.get(), signaturesArray.get())) {
        throw InvalidCborError(
            "Failed to add signatures array to COSE_Sign structure");
      }
    } else if (mode == CwtMode::Encrypted) {
      // For COSE_Encrypt0: [protected_header, unprotected_header, ciphertext]
      coseStructure = checkedCborItem(cbor_new_definite_array(3));

      // Add protected header (encoded as bstr)
      auto protectedHeader = checkedCborItem(
          cbor_build_bytestring(coseHeader.data(), coseHeader.size()));
      if (!cbor_array_push(coseStructure.get(), protectedHeader.get())) {
        throw InvalidCborError(
            "Failed to add protected header to COSE_Encrypt0 structure");
      }

      // Add unprotected header with IV (map)
      auto unprotectedHeader = checkedCborItem(cbor_new_definite_map(1));
      auto ivKey =
          checkedCborItem(cbor_build_uint8(5));  // COSE header label for IV
      auto ivVal = checkedCborItem(cbor_build_bytestring(iv.data(), iv.size()));
      struct cbor_pair iv_pair = {ivKey.get(), ivVal.get()};
      if (!cbor_map_add(unprotectedHeader.get(), iv_pair)) {
        throw InvalidCborError("Failed to add IV to unprotected header");
      }

      if (!cbor_array_push(coseStructure.get(), unprotectedHeader.get())) {
        throw InvalidCborError(
            "Failed to add unprotected header to COSE_Encrypt0 structure");
      }

      // Add encrypted payload (encoded as bstr)
      auto ciphertextBstr = checkedCborItem(cbor_build_bytestring(
          encryptedPayload.data(), encryptedPayload.size()));
      if (!cbor_array_push(coseStructure.get(), ciphertextBstr.get())) {
        throw InvalidCborError(
            "Failed to add ciphertext to COSE_Encrypt0 structure");
      }
    } else {
      // For COSE_Sign1/COSE_Mac0: [protected_header, unprotected_header,
      // payload, signature]
      coseStructure = checkedCborItem(cbor_new_definite_array(4));

      // Add protected header (encoded as bstr)
      auto protectedHeader = checkedCborItem(
          cbor_build_bytestring(coseHeader.data(), coseHeader.size()));
      if (!cbor_array_push(coseStructure.get(), protectedHeader.get())) {
        throw InvalidCborError(
            "Failed to add protected header to COSE structure");
      }

      // Add empty unprotected header (map)
      auto unprotectedHeader = checkedCborItem(cbor_new_definite_map(0));
      if (!cbor_array_push(coseStructure.get(), unprotectedHeader.get())) {
        throw InvalidCborError(
            "Failed to add unprotected header to COSE structure");
      }

      // Add payload (encoded as bstr)
      auto payloadBstr = checkedCborItem(
          cbor_build_bytestring(payloadBytes.data(), payloadBytes.size()));
      if (!cbor_array_push(coseStructure.get(), payloadBstr.get())) {
        throw InvalidCborError("Failed to add payload to COSE structure");
      }

      // Add signature (encoded as bstr)
      auto signatureBstr = checkedCborItem(
          cbor_build_bytestring(signatureBytes.data(), signatureBytes.size()));
      if (!cbor_array_push(coseStructure.get(), signatureBstr.get())) {
        throw InvalidCborError("Failed to add signature to COSE structure");
      }
    }

    // Step 6: Wrap in the COSE message tag (RFC 9052 §2) so the message type
    // is explicit on the wire; draft-ietf-moq-c4m tokens are tagged COSE_Mac0
    // and other implementations reject the untagged form.
    {
      uint64_t coseTag = 0;
      switch (mode) {
        case CwtMode::Signed:
          coseTag = 18;  // COSE_Sign1
          break;
        case CwtMode::MACed:
          coseTag = 17;  // COSE_Mac0
          break;
        case CwtMode::MultiSigned:
          coseTag = 98;  // COSE_Sign
          break;
        case CwtMode::Encrypted:
          coseTag = 16;  // COSE_Encrypt0
          break;
      }
      auto tagged = checkedCborItem(cbor_new_tag(coseTag));
      cbor_tag_set_item(tagged.get(), coseStructure.get());
      coseStructure = std::move(tagged);
    }

    // Step 7: Serialize COSE structure to raw CBOR bytes (RFC 8392 Section 9.2)
    unsigned char* raw_buffer;
    size_t buffer_size;
    size_t length =
        cbor_serialize_alloc(coseStructure.get(), &raw_buffer, &buffer_size);

    if (length == 0) {
      throw InvalidCborError("Failed to serialize COSE structure");
    }

    auto buffer = CborBufferPtr(raw_buffer);
    std::vector<uint8_t> coseBytes(buffer.get(), buffer.get() + length);

    CAT_LOG_DEBUG("Created CWT token of {} bytes", coseBytes.size());

    return coseBytes;

  } catch (const std::exception& e) {
    CAT_LOG_ERROR("CWT creation failed: {}", e.what());
    throw CryptoError(std::string("CWT creation failed: ") + e.what());
  }
}

std::string Cwt::createCwtBase64(
    CwtMode mode, const CryptographicAlgorithm& algorithm) const {
  auto cwtBytes = createCwt(mode, algorithm);
  return base64UrlEncode(cwtBytes);
}

CwtHeader Cwt::decodeHeader(std::span<const uint8_t> cwtBytes) {
  return decodeHeader(cwtBytes, ParseLimits::defaults());
}

CwtHeader Cwt::decodeHeader(std::span<const uint8_t> cwtBytes,
                            const ParseLimits& limits) {
  // Views into the token: no tree, no copies until the kid and typ strings.
  const EnvelopeOptions envelope(limits);
  internal::validateStrict(cwtBytes, envelope.get());
  internal::CborReader r(cwtBytes);
  if (r.peekType() == internal::CborType::Tag) (void)r.readTag();
  if (r.peekType() != internal::CborType::Array) {
    throw InvalidTokenFormatError();
  }
  const size_t elements = r.readArrayHeader();
  if (elements < 3 || elements > 4 ||
      r.peekType() != internal::CborType::Bytes) {
    throw InvalidTokenFormatError();
  }
  const auto prot = r.readBytes();
  if (r.peekType() != internal::CborType::Map) {
    throw InvalidTokenFormatError();
  }
  const auto unprot = r.readRawItem();
  if (prot.empty()) throw InvalidTokenFormatError();
  int64_t algId = 0;
  if (const auto bad = checkHeadersZeroCopy(prot, unprot, algId)) {
    throwRejection(bad);
  }
  std::optional<std::string_view> kid;
  std::optional<std::string_view> typ;
  if (const auto bad = readKidAndTyp(prot, kid, typ)) throwRejection(bad);

  CwtHeader header;
  header.alg = algId;
  header.kid = kid ? std::optional<std::string>(*kid) : std::nullopt;
  header.typ = typ ? std::optional<std::string>(*typ) : std::nullopt;
  return header;
}

#ifdef CATAPULT_REFERENCE_DECODERS
CwtHeader internal::decodeHeaderReference(std::span<const uint8_t> cwtBytes) {
  // Outer COSE envelope: strict loader with tag 16/17/18 whitelisted. The
  // helper enforces size, definite-length, duplicate-key, trailing-bytes,
  // and nesting-depth policy uniformly across every COSE-parse entry
  // point (see also validateCwt, validateMultiSignedCwt, DpopProof).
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

Cwt Cwt::validateCwt(std::span<const uint8_t> cwtBytes,
                     const CryptographicAlgorithm& algorithm) {
  return validateCwt(cwtBytes, algorithm, ParseLimits::defaults());
}

Cwt Cwt::validateCwt(std::span<const uint8_t> cwtBytes,
                     const CryptographicAlgorithm& algorithm,
                     const ParseLimits& limits) {
  const EnvelopeOptions envelope(limits);
  try {
    CAT_LOG_DEBUG("Validating CWT token of {} bytes", cwtBytes.size());

    // COSE_Sign1 / COSE_Mac0: verified on views into the token, no copies.
    if (auto payload = verifySingleCose(cwtBytes, algorithm, envelope.get())) {
      Cwt verified(algorithm.algorithmId(), decodePayload(*payload));
      CAT_LOG_DEBUG("CWT validation successful");
      return verified;
    }

    // COSE_Encrypt0. Outer COSE envelope: strict loader with the RFC 8152
    // single- recipient tags whitelisted. This is the single strict-CBOR
    // boundary for the outer body — no ad-hoc raw parse remains. If the
    // producer emitted a tag, it must be 16 (COSE_Encrypt0), 17
    // (COSE_Mac0), or 18 (COSE_Sign1); anything else is rejected before
    // we spend any crypto.
    auto env =
        catapult::internal::loadStrictCoseEnvelope(cwtBytes, envelope.get());
    CborItemPtr coseItem = std::move(env.item);
    std::optional<uint64_t> coseTag = env.tag;

    if (!cbor_isa_array(coseItem.get())) {
      throw InvalidTokenFormatError();
    }

    // Step 3: Handle different COSE structures. Wire bytes are kept as spans
    // into the CBOR DOM so we do not allocate a fresh vector per request just
    // to hand them to a helper that copies again. Only the AEAD-decrypted
    // plaintext needs to be owned; everything else lives in `coseItem`.
    std::span<const uint8_t> protectedHeaderBytes;
    std::span<const uint8_t> payloadBytes;
    std::vector<uint8_t> decryptedPayload;
    bool isMultiSigned = false;
    std::vector<CoseSignature> validatedSignatures;

    size_t arraySize = cbor_array_size(coseItem.get());

    if (arraySize == 3) {
      // COSE_Encrypt0: [protected_header, unprotected_header, ciphertext]
      // If a tag is present it must be 16 (COSE_Encrypt0). RFC 8152 §2:
      // the tag identifies the message type, so an Encrypt0-shaped body
      // labelled as Sign1 (18) or Mac0 (17) is not a well-formed COSE
      // structure and must be rejected before we spend any crypto on it.
      if (coseTag.has_value() && *coseTag != 16) {
        throw InvalidTokenFormatError();
      }
      if (!algorithm.supportsEncryption()) {
        throw CryptoError(
            "Algorithm does not support decryption for COSE_Encrypt0");
      }

      cbor_item_t** coseArray = cbor_array_handle(coseItem.get());
      if (!coseArray) {
        throw InvalidTokenFormatError();
      }

      // Protected header (bytestring)
      if (!cbor_isa_bytestring(coseArray[0])) {
        throw InvalidTokenFormatError();
      }
      protectedHeaderBytes =
          std::span<const uint8_t>(cbor_bytestring_handle(coseArray[0]),
                                   cbor_bytestring_length(coseArray[0]));

      checkCoseHeaderBuckets(protectedHeaderBytes, coseArray[1]);

      // Extract IV from unprotected header (map)

      std::span<const uint8_t> iv;
      struct cbor_pair* pairs = cbor_map_handle(coseArray[1]);
      size_t map_size = cbor_map_size(coseArray[1]);

      for (size_t i = 0; i < map_size; i++) {
        if (cbor_isa_uint(pairs[i].key) &&
            cbor_get_int(pairs[i].key) == 5) {  // IV label
          if (cbor_isa_bytestring(pairs[i].value)) {
            iv = std::span<const uint8_t>(
                cbor_bytestring_handle(pairs[i].value),
                cbor_bytestring_length(pairs[i].value));
            break;
          }
        }
      }

      if (iv.empty()) {
        throw InvalidTokenFormatError();
      }

      // Ciphertext (bytestring)
      if (!cbor_isa_bytestring(coseArray[2])) {
        throw InvalidTokenFormatError();
      }
      std::span<const uint8_t> ciphertext(cbor_bytestring_handle(coseArray[2]),
                                          cbor_bytestring_length(coseArray[2]));

      // Decrypt with Enc_structure as AAD to authenticate the protected
      // header (RFC 8152 §5.3). Producers built after this change will
      // include the AAD; producers that did not will fail this tag check,
      // which is the intended outcome — accepting them would silently
      // drop protected-header authentication.
      auto encAad = createCoseEncrypt0Aad(protectedHeaderBytes);
      decryptedPayload = algorithm.decrypt(ciphertext, iv, encAad);
      payloadBytes = decryptedPayload;

    } else if (arraySize == 4) {
      cbor_item_t** coseArray = cbor_array_handle(coseItem.get());
      if (!coseArray) {
        throw InvalidTokenFormatError();
      }

      // Protected header (bytestring)
      if (!cbor_isa_bytestring(coseArray[0])) {
        throw InvalidTokenFormatError();
      }
      protectedHeaderBytes =
          std::span<const uint8_t>(cbor_bytestring_handle(coseArray[0]),
                                   cbor_bytestring_length(coseArray[0]));
      checkCoseHeaderBuckets(protectedHeaderBytes, coseArray[1]);

      // Payload (bytestring)
      if (!cbor_isa_bytestring(coseArray[2])) {
        throw InvalidTokenFormatError();
      }
      payloadBytes =
          std::span<const uint8_t>(cbor_bytestring_handle(coseArray[2]),
                                   cbor_bytestring_length(coseArray[2]));

      // Check if the 4th element is an array (COSE_Sign) or bytestring
      // (COSE_Sign1)
      if (cbor_isa_array(coseArray[3])) {
        // COSE_Sign format — validateCwt only handles COSE_Sign1
        throw InvalidTokenFormatError();
      } else if (cbor_isa_bytestring(coseArray[3])) {
        // COSE_Sign1/COSE_Mac0
        std::span<const uint8_t> signatureBytes(
            cbor_bytestring_handle(coseArray[3]),
            cbor_bytestring_length(coseArray[3]));

        // Route to the correct RFC 8152 structure for the supplied
        // algorithm: MAC0 for symmetric MAC algs, Sign1 for signatures.
        // Using the wrong context lets a token authenticated in one mode
        // pass verification in the other, so this dispatch must match the
        // encoder's choice exactly.
        const bool isMac = algorithm.algorithmId() == ALG_HMAC256_256;
        // If a tag was present, require it to match the structure the
        // algorithm dispatch selected: Sign1 ↔ 18, Mac0 ↔ 17. Otherwise a
        // Sign1-shaped body carrying tag 17 would be MAC-verified while
        // producers labelled it as a signature, which is exactly the
        // envelope-confusion class the tag is meant to prevent.
        if (coseTag.has_value()) {
          if (isMac && *coseTag != 17) {
            throw InvalidTokenFormatError();
          }
          if (!isMac && *coseTag != 18) {
            throw InvalidTokenFormatError();
          }
        }
        auto verifyInput =
            isMac ? createCoseMac0Input(protectedHeaderBytes, payloadBytes)
                  : createCoseSign1Input(protectedHeaderBytes, payloadBytes);
        bool isValid = algorithm.verify(verifyInput, signatureBytes);

        if (!isValid) {
          throw SignatureVerificationError(
              isMac ? "COSE_Mac0 tag verification failed"
                    : "COSE_Sign1 signature verification failed");
        }
      } else {
        throw InvalidTokenFormatError();
      }
    } else {
      throw InvalidTokenFormatError();
    }

    // Step 4: Decode payload and create CWT. Do this before releasing
    // coseItem, since payloadBytes may point into it.
    auto decodedPayload = decodePayload(payloadBytes);

    // Parse protected header to get algorithm — strict parse rejects
    // indefinite-length maps, duplicate keys, and trailing bytes.
    CborItemPtr headerItem;
    try {
      headerItem = catapult::internal::loadStrict(
          protectedHeaderBytes,
          catapult::internal::StrictCborOptions::signedTokenInput());
    } catch (const InvalidCborError&) {
      throw;
    }
    if (!headerItem || !cbor_isa_map(headerItem.get())) {
      throw InvalidCborError("Invalid COSE protected header");
    }

    // Extract algorithm from header and verify it matches
    int64_t headerAlgId = 0;
    struct cbor_pair* headerPairs = cbor_map_handle(headerItem.get());
    size_t headerMapSize = cbor_map_size(headerItem.get());

    if (headerPairs) {
      for (size_t i = 0; i < headerMapSize; i++) {
        if (cbor_isa_uint(headerPairs[i].key) &&
            cbor_get_int(headerPairs[i].key) == 1) {  // algorithm label
          if (!decodeAlgCborValue(headerPairs[i].value, headerAlgId)) {
            throw InvalidTokenFormatError();
          }
          break;
        }
      }
    }

    headerItem.reset();

    // Verify algorithm matches to prevent algorithm confusion attacks
    int64_t algId = algorithm.algorithmId();

    if (headerAlgId == 0) {
      throw CryptoError("Token missing required algorithm header");
    }

    if (headerAlgId != algId) {
      throw CryptoError(
          "Token algorithm does not match provided verification algorithm");
    }

    auto isKnownAlgorithm = [](int64_t alg) {
      return alg == ALG_ES256 || alg == ALG_PS256 || alg == ALG_HMAC256_256 ||
             alg == ALG_A128GCM || alg == ALG_A192GCM || alg == ALG_A256GCM ||
             alg == ALG_ChaCha20_Poly1305;
    };
    if (!isKnownAlgorithm(headerAlgId)) {
      throw CryptoError("Unknown algorithm ID in token header");
    }

    Cwt validatedCwt(algId, std::move(decodedPayload));

    if (isMultiSigned) {
      validatedCwt.signatures = std::move(validatedSignatures);
    }

    CAT_LOG_DEBUG("CWT validation successful");
    return validatedCwt;

  } catch (const SignatureVerificationError& e) {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectSignature);
    CAT_LOG_WARN("CWT signature verification failed: {}", e.what());
    throw;
  } catch (const CatError& e) {
    // Typed errors keep their class so callers can tell a forged token
    // from a malformed one.
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectFormat);
    CAT_LOG_DEBUG("CWT validation failed: {}", e.what());
    throw;
  } catch (const std::exception& e) {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectFormat);
    CAT_LOG_ERROR("CWT validation failed: {}", e.what());
    throw CryptoError(std::string("CWT validation failed: ") + e.what());
  }
}

Cwt Cwt::validateCwtBase64(const std::string& encodedCwt,
                           const CryptographicAlgorithm& algorithm) {
  return validateCwtBase64(encodedCwt, algorithm, ParseLimits::defaults());
}

Cwt Cwt::validateCwtBase64(const std::string& encodedCwt,
                           const CryptographicAlgorithm& algorithm,
                           const ParseLimits& limits) {
  // Refuse a caller configuration that would loosen the compiled ceiling
  // or disable a check outright. Enforced before we look at input bytes
  // so a misconfiguration surfaces as a configuration error, not as an
  // input-format error.
  validateParseLimits(limits);
  // CTA-5007-B §4.3.1: reject oversized encoded CATs before spending any
  // base64 or CBOR allocation on attacker-controlled input.
  if (encodedCwt.size() > limits.max_encoded_token_bytes) {
    CAT_LOG_ERROR("Encoded CWT exceeds configured maximum ({} > {})",
                  encodedCwt.size(), limits.max_encoded_token_bytes);
    throw InvalidTokenFormatError();
  }
  auto cwtBytes = base64UrlDecode(encodedCwt);
  if (cwtBytes.size() > limits.max_decoded_cbor_bytes) {
    CAT_LOG_ERROR("Decoded CWT exceeds configured ceiling ({} > {} bytes)",
                  cwtBytes.size(), limits.max_decoded_cbor_bytes);
    throw InvalidTokenFormatError();
  }
  return validateCwt(cwtBytes, algorithm, limits);
}

// Resolver-based overloads. Extract routing metadata from the protected
// header before touching the payload; any resolver failure short-circuits
// with a MissingKeyError before we spend crypto work on an untrusted key.
Cwt Cwt::validateCwt(std::span<const uint8_t> cwtBytes,
                     const KeyResolver& resolver) {
  return validateCwt(cwtBytes, resolver, ParseLimits::defaults());
}

Cwt Cwt::validateCwt(std::span<const uint8_t> cwtBytes,
                     const KeyResolver& resolver, const ParseLimits& limits) {
  const auto header = decodeHeader(cwtBytes, limits);
  const std::string kid = header.kid.value_or(std::string{});
  const auto& algorithm = resolver.resolve(kid, header.alg);
  Cwt cwt = validateCwt(cwtBytes, algorithm, limits);
  // The key verified the token; now check it may speak for this issuer.
  std::optional<std::string_view> iss;
  if (cwt.payload.core.iss) iss = *cwt.payload.core.iss;
  if (!resolver.allowsIssuer(kid, header.alg, iss)) {
    throw InvalidIssuerError();
  }
  return cwt;
}

namespace {

// The kind for an exception the throwing path raised.
CwtRejection classifyThrown(const std::exception& e) {
  using R = CwtRejection;
  if (dynamic_cast<const MissingKeyError*>(&e)) return R::UnknownKey;
  if (dynamic_cast<const InvalidIssuerError*>(&e)) return R::IssuerNotAllowed;
  if (dynamic_cast<const CryptoError*>(&e)) return R::BadSignature;
  if (dynamic_cast<const InvalidCborError*>(&e)) return R::MalformedCbor;
  if (dynamic_cast<const InvalidTokenFormatError*>(&e)) return R::BadStructure;
  return R::BadClaims;
}

// Runs a throwing step and reports its exception instead. For the rare
// paths only: COSE_Encrypt0, and claims that fail after a valid signature.
template <typename F>
std::optional<Cwt> reportThrown(F&& step, CwtRejection* why,
                                std::optional<CwtRejection> as = {}) {
  try {
    return step();
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception& e) {
    if (why) *why = as ? *as : classifyThrown(e);
  }
  return std::nullopt;
}

std::optional<Cwt> rejected(const Reject& r, CwtRejection* why) {
  if (r.kind == CwtRejection::BadSignature) {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectSignature);
  } else {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectFormat);
  }
  // Debug, not warning: under a flood of forged tokens, logging each one
  // would cost more than rejecting it.
  CAT_LOG_DEBUG("CWT rejected: {}", r.message);
  if (why) *why = r.kind;
  return std::nullopt;
}

std::optional<Cwt> decodeVerified(int64_t alg, std::span<const uint8_t> payload,
                                  CwtRejection* why, ClaimBuffers* buffers) {
  return reportThrown(
      [&] {
        return Cwt(alg, buffers ? Cwt::decodePayload(payload, *buffers)
                                : Cwt::decodePayload(payload));
      },
      why, CwtRejection::BadClaims);
}

}  // namespace

std::optional<Cwt> Cwt::tryValidateCwt(std::span<const uint8_t> cwtBytes,
                                       const CryptographicAlgorithm& algorithm,
                                       const ParseLimits& limits,
                                       Rejection* why, ClaimBuffers* buffers) {
  const EnvelopeOptions envelope(limits);
  CoseView v;
  bool encrypt0 = false;
  if (const auto r = parseSingleCose(cwtBytes, envelope.get(), v, encrypt0)) {
    return rejected(r, why);
  }
  if (encrypt0) {
    return reportThrown(
        [&] { return validateCwt(cwtBytes, algorithm, limits); }, why);
  }
  if (const auto r = verifyCoseView(v, algorithm)) return rejected(r, why);
  return decodeVerified(algorithm.algorithmId(), v.payload, why, buffers);
}

std::optional<Cwt> Cwt::tryValidateCwt(std::span<const uint8_t> cwtBytes,
                                       const KeyResolver& resolver,
                                       const ParseLimits& limits,
                                       Rejection* why, ClaimBuffers* buffers) {
  const EnvelopeOptions envelope(limits);
  CoseView v;
  bool encrypt0 = false;
  if (const auto r = parseSingleCose(cwtBytes, envelope.get(), v, encrypt0)) {
    return rejected(r, why);
  }
  if (encrypt0) {
    return reportThrown([&] { return validateCwt(cwtBytes, resolver, limits); },
                        why);
  }
  // As decodeHeader(): routing needs a protected header.
  if (v.prot.empty()) return rejected(reject(Rejection::BadStructure), why);
  std::optional<std::string_view> kid, typ;
  if (const auto r = readKidAndTyp(v.prot, kid, typ)) return rejected(r, why);
  const std::string_view k = kid.value_or(std::string_view{});
  const CryptographicAlgorithm* algorithm = resolver.find(k, v.alg);
  if (!algorithm) {
    return rejected(reject(Rejection::UnknownKey, "no key for the token"), why);
  }
  if (const auto r = verifyCoseView(v, *algorithm)) return rejected(r, why);
  auto cwt = decodeVerified(algorithm->algorithmId(), v.payload, why, buffers);
  if (!cwt) return cwt;
  std::optional<std::string_view> iss;
  if (cwt->payload.core.iss) iss = *cwt->payload.core.iss;
  if (!resolver.allowsIssuer(k, v.alg, iss)) {
    return rejected(reject(Rejection::IssuerNotAllowed, "issuer not allowed"),
                    why);
  }
  return cwt;
}

Cwt Cwt::validateCwtBase64(const std::string& encodedCwt,
                           const KeyResolver& resolver) {
  return validateCwtBase64(encodedCwt, resolver, ParseLimits::defaults());
}

Cwt Cwt::validateCwtBase64(const std::string& encodedCwt,
                           const KeyResolver& resolver,
                           const ParseLimits& limits) {
  validateParseLimits(limits);
  if (encodedCwt.size() > limits.max_encoded_token_bytes) {
    CAT_LOG_ERROR("Encoded CWT exceeds configured maximum ({} > {})",
                  encodedCwt.size(), limits.max_encoded_token_bytes);
    throw InvalidTokenFormatError();
  }
  auto cwtBytes = base64UrlDecode(encodedCwt);
  if (cwtBytes.size() > limits.max_decoded_cbor_bytes) {
    CAT_LOG_ERROR("Decoded CWT exceeds configured ceiling ({} > {} bytes)",
                  cwtBytes.size(), limits.max_decoded_cbor_bytes);
    throw InvalidTokenFormatError();
  }
  return validateCwt(cwtBytes, resolver, limits);
}

namespace {
Cwt verifyMultiSigned(
    std::span<const uint8_t> cwtBytes,
    const std::map<int64_t,
                   std::reference_wrapper<const CryptographicAlgorithm>>&
        algorithms,
    MultiSignaturePolicy policy, const internal::StrictCborOptions& envelope);
}  // namespace

Cwt Cwt::validateMultiSignedCwt(
    std::span<const uint8_t> cwtBytes,
    const std::map<int64_t,
                   std::reference_wrapper<const CryptographicAlgorithm>>&
        algorithms,
    MultiSignaturePolicy policy) {
  return verifyMultiSigned(cwtBytes, algorithms, policy, multiSignedEnvelope());
}

namespace {
Cwt verifyMultiSigned(
    std::span<const uint8_t> cwtBytes,
    const std::map<int64_t,
                   std::reference_wrapper<const CryptographicAlgorithm>>&
        algorithms,
    MultiSignaturePolicy policy, const internal::StrictCborOptions& envelope) {
  try {
    CAT_LOG_DEBUG("Validating multi-signed CWT token of {} bytes",
                  cwtBytes.size());

    // Outer envelope for COSE_Sign (RFC 8152 §4.1) is tag 98. Route this
    // through the same strict-CBOR boundary as the single-recipient path:
    // whitelisting only tag 98 keeps a producer from labelling a multi-
    // signed body as Sign1/Mac0/Encrypt0 and vice-versa.
    auto env = catapult::internal::loadStrictCoseEnvelope(cwtBytes, envelope);
    CborItemPtr coseItem = std::move(env.item);

    if (!cbor_isa_array(coseItem.get())) {
      throw InvalidTokenFormatError();
    }

    std::vector<uint8_t> protectedHeaderBytes;
    std::vector<uint8_t> payloadBytes;
    std::vector<CoseSignature> validatedSignatures;

    size_t arraySize = cbor_array_size(coseItem.get());

    if (arraySize != 4) {
      throw InvalidTokenFormatError();
    }

    cbor_item_t** coseArray = cbor_array_handle(coseItem.get());
    if (!coseArray) {
      throw InvalidTokenFormatError();
    }

    if (!cbor_isa_bytestring(coseArray[0])) {
      throw InvalidTokenFormatError();
    }
    protectedHeaderBytes =
        std::vector<uint8_t>(cbor_bytestring_handle(coseArray[0]),
                             cbor_bytestring_handle(coseArray[0]) +
                                 cbor_bytestring_length(coseArray[0]));
    checkCoseHeaderBuckets(protectedHeaderBytes, coseArray[1]);

    // Strictly validate the outer protected header before per-signature
    // work, matching validateCwt's treatment. An empty protected header is
    // permitted (RFC 8152 §3): a zero-length bytestring means "no
    // protected header", not "malformed CBOR".
    if (!protectedHeaderBytes.empty()) {
      try {
        CborItemPtr outerHeaderItem = catapult::internal::loadStrict(
            std::span<const uint8_t>(protectedHeaderBytes.data(),
                                     protectedHeaderBytes.size()),
            catapult::internal::StrictCborOptions::signedTokenInput());
        if (!outerHeaderItem || !cbor_isa_map(outerHeaderItem.get())) {
          throw InvalidTokenFormatError();
        }
      } catch (const InvalidCborError&) {
        throw InvalidTokenFormatError();
      }
    }

    if (!cbor_isa_bytestring(coseArray[2])) {
      throw InvalidTokenFormatError();
    }
    payloadBytes =
        std::vector<uint8_t>(cbor_bytestring_handle(coseArray[2]),
                             cbor_bytestring_handle(coseArray[2]) +
                                 cbor_bytestring_length(coseArray[2]));

    if (!cbor_isa_array(coseArray[3])) {
      throw InvalidTokenFormatError();
    }

    cbor_item_t** signaturesArray = cbor_array_handle(coseArray[3]);
    size_t signaturesCount = cbor_array_size(coseArray[3]);

    if (!signaturesArray) {
      throw InvalidTokenFormatError();
    }

    constexpr size_t MAX_SIGNATURES = 100;
    if (signaturesCount > MAX_SIGNATURES) {
      throw InvalidClaimValueError("Too many signatures");
    }
    // RFC 8152 §4.1: a COSE_Sign body MUST carry at least one signature
    // (the CDDL requires `+ COSE_Signature`, i.e. one-or-more). An empty
    // signatures array leaves the payload unauthenticated but wrapped in
    // a legitimate-looking Sign envelope; treat it as a malformed proof
    // so a hostile producer cannot smuggle unsigned claims through the
    // multi-signature path.
    if (signaturesCount == 0) {
      throw InvalidTokenFormatError();
    }

    for (size_t i = 0; i < signaturesCount; i++) {
      if (!cbor_isa_array(signaturesArray[i]) ||
          cbor_array_size(signaturesArray[i]) != 3) {
        throw InvalidTokenFormatError();
      }

      cbor_item_t** signatureStructure = cbor_array_handle(signaturesArray[i]);
      if (!signatureStructure) {
        throw InvalidTokenFormatError();
      }

      if (!cbor_isa_bytestring(signatureStructure[0])) {
        throw InvalidTokenFormatError();
      }
      std::vector<uint8_t> sigProtectedHeader(
          cbor_bytestring_handle(signatureStructure[0]),
          cbor_bytestring_handle(signatureStructure[0]) +
              cbor_bytestring_length(signatureStructure[0]));
      checkCoseHeaderBuckets(sigProtectedHeader, signatureStructure[1]);

      if (!cbor_isa_bytestring(signatureStructure[2])) {
        throw InvalidTokenFormatError();
      }
      std::vector<uint8_t> signatureBytes(
          cbor_bytestring_handle(signatureStructure[2]),
          cbor_bytestring_handle(signatureStructure[2]) +
              cbor_bytestring_length(signatureStructure[2]));

      int64_t sigAlgId = 0;
      bool algFound = false;

      if (!sigProtectedHeader.empty()) {
        // Per-signature protected header: strict parse.
        CborItemPtr sigHeaderItem;
        try {
          sigHeaderItem = catapult::internal::loadStrict(
              std::span<const uint8_t>(sigProtectedHeader.data(),
                                       sigProtectedHeader.size()),
              catapult::internal::StrictCborOptions::signedTokenInput());
        } catch (const InvalidCborError&) {
          throw InvalidTokenFormatError();
        }
        if (sigHeaderItem && cbor_isa_map(sigHeaderItem.get())) {
          struct cbor_pair* pairs = cbor_map_handle(sigHeaderItem.get());
          size_t mapSize = cbor_map_size(sigHeaderItem.get());

          if (!pairs) {
            throw InvalidTokenFormatError();
          }

          for (size_t j = 0; j < mapSize; j++) {
            if (cbor_isa_uint(pairs[j].key) &&
                cbor_get_int(pairs[j].key) == 1) {
              if (!decodeAlgCborValue(pairs[j].value, sigAlgId)) {
                throw InvalidTokenFormatError();
              }
              algFound = true;
              break;
            }
          }
        }
      }

      if (!algFound) {
        throw CryptoError("Algorithm ID not found in signature " +
                          std::to_string(i) + " protected header");
      }

      auto algIt = algorithms.find(sigAlgId);
      if (algIt == algorithms.end()) {
        throw CryptoError("No algorithm provided for signature " +
                          std::to_string(i) + " with algorithm ID " +
                          std::to_string(sigAlgId));
      }

      // A verifier registered under the wrong id would verify a signature
      // with a different algorithm than its header declares.
      if (algIt->second.get().algorithmId() != sigAlgId) {
        throw CryptoError("Configured verifier does not match signature " +
                          std::to_string(i) + " algorithm");
      }

      auto signingInput = createCoseSignInput(
          protectedHeaderBytes, sigProtectedHeader, {}, payloadBytes);
      bool isValid = algIt->second.get().verify(signingInput, signatureBytes);

      if (!isValid) {
        throw SignatureVerificationError(
            "Multi-signed CWT signature verification failed for signature " +
            std::to_string(i));
      }

      validatedSignatures.emplace_back(sigProtectedHeader, signatureBytes,
                                       sigAlgId);
    }

    if (policy == MultiSignaturePolicy::RequireAll) {
      for (const auto& [alg, verifier] : algorithms) {
        (void)verifier;
        const bool signed_by = std::any_of(
            validatedSignatures.begin(), validatedSignatures.end(),
            [alg](const CoseSignature& sig) { return sig.algorithmId == alg; });
        if (!signed_by) {
          throw CryptoError(
              "Multi-signed CWT lacks a required signature for "
              "algorithm " +
              std::to_string(alg));
        }
      }
    }

    coseItem.reset();

    // Step 4: Decode payload and create CWT
    auto decodedPayload = Cwt::decodePayload(payloadBytes);

    int64_t primaryAlgId =
        validatedSignatures.empty() ? 0 : validatedSignatures[0].algorithmId;

    Cwt validatedCwt(primaryAlgId, decodedPayload);
    validatedCwt.signatures = std::move(validatedSignatures);

    CAT_LOG_DEBUG("Multi-signed CWT validation successful with {} signatures",
                  validatedCwt.signatures.size());
    return validatedCwt;

  } catch (const SignatureVerificationError& e) {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectSignature);
    CAT_LOG_WARN("Multi-signed CWT signature verification failed: {}",
                 e.what());
    throw;
  } catch (const CatError& e) {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectFormat);
    CAT_LOG_DEBUG("Multi-signed CWT validation failed: {}", e.what());
    throw;
  } catch (const std::exception& e) {
    CAT_METRIC_INC(::catapult::metrics::names::kCwtRejectFormat);
    CAT_LOG_ERROR("Multi-signed CWT validation failed: {}", e.what());
    throw CryptoError(std::string("Multi-signed CWT validation failed: ") +
                      e.what());
  }
}
}  // namespace

Cwt Cwt::validateMultiSignedCwtBase64(
    const std::string& encodedCwt,
    const std::map<int64_t,
                   std::reference_wrapper<const CryptographicAlgorithm>>&
        algorithms,
    MultiSignaturePolicy policy) {
  // Mirror validateCwtBase64: cap encoded and decoded sizes before any
  // CBOR allocation on attacker-controlled input.
  if (encodedCwt.size() > internal::kMaxEncodedTokenBytes) {
    CAT_LOG_ERROR(
        "Encoded multi-signed CWT exceeds CTA-5007-B recommended maximum "
        "({} > {})",
        encodedCwt.size(), internal::kMaxEncodedTokenBytes);
    throw InvalidTokenFormatError();
  }
  auto cwtBytes = base64UrlDecode(encodedCwt);
  if (cwtBytes.size() > internal::kMaxDecodedCborBytes) {
    CAT_LOG_ERROR(
        "Decoded multi-signed CWT exceeds internal ceiling ({} > {} bytes)",
        cwtBytes.size(), internal::kMaxDecodedCborBytes);
    throw InvalidTokenFormatError();
  }
  return validateMultiSignedCwt(cwtBytes, algorithms, policy);
}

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
    : policy_(policy), limits_(limits) {
  validateParseLimits(limits);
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

namespace {

// The kind for an exception the multi-signed path raised.
CwtRejection classify(const std::exception& e) {
  using R = CwtRejection;
  if (dynamic_cast<const InvalidCborError*>(&e)) return R::MalformedCbor;
  if (dynamic_cast<const InvalidTokenFormatError*>(&e)) return R::BadStructure;
  if (dynamic_cast<const InvalidClaimValueError*>(&e)) return R::BadHeader;
  return R::BadSignature;
}

}  // namespace

MultiSignedCwtVerifier::Outcome MultiSignedCwtVerifier::verify(
    std::span<const uint8_t> token) const {
  using R = CwtRejection;
  const auto custom = envelopeFor(limits_, multiSignedEnvelope());
  const auto& envelope = custom ? *custom : multiSignedEnvelope();
  if (token.size() > envelope.max_bytes) {
    return fail<Outcome>(reject(R::TooLarge, "token too large"));
  }
  std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>> refs;
  for (const auto& [alg, key] : keys_) refs.emplace(alg, std::cref(*key));
  try {
    Cwt cwt = verifyMultiSigned(token, refs, policy_, envelope);
    VerifiedMultiSignedCwt out;
    out.claims = std::move(cwt.payload);
    for (const auto& sig : cwt.signatures)
      out.signers.push_back(sig.algorithmId);
    return Outcome(std::move(out));
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception& e) {
    return Outcome::error(classify(e));
  }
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

namespace {

Cwt sealed(const CatToken& claims, const CryptographicAlgorithm& key,
           const CwtIssueOptions& options) {
  Cwt cwt(key.algorithmId(), claims);
  cwt.header.kid = options.kid;
  cwt.header.typ = options.typ;
  return cwt;
}

}  // namespace

std::vector<uint8_t> issueCwt(const CatToken& claims,
                              const CryptographicAlgorithm& key,
                              const CwtIssueOptions& options) {
  const CwtMode mode = key.supportsEncryption() ? CwtMode::Encrypted
                       : key.algorithmId() == ALG_HMAC256_256 ? CwtMode::MACed
                                                              : CwtMode::Signed;
  return sealed(claims, key, options).createCwt(mode, key);
}

std::string issueCwtBase64(const CatToken& claims,
                           const CryptographicAlgorithm& key,
                           const CwtIssueOptions& options) {
  return base64UrlEncode(issueCwt(claims, key, options));
}

std::vector<uint8_t> issueMultiSignedCwt(
    const CatToken& claims,
    const std::vector<std::reference_wrapper<const CryptographicAlgorithm>>&
        keys,
    const CwtIssueOptions& options) {
  if (keys.empty()) throw CryptoError("issueMultiSignedCwt needs a key");
  Cwt cwt = sealed(claims, keys.front().get(), options);
  for (const auto& key : keys) cwt.addSignature(key.get());
  return cwt.createCwt(CwtMode::MultiSigned, keys.front().get());
}

std::vector<uint8_t> encodeClaims(const CatToken& claims) {
  return Cwt(0, claims).encodePayload();
}

CatToken decodeClaims(std::span<const uint8_t> cbor) {
  return Cwt::decodePayload(cbor);
}

CatToken decodeClaims(std::span<const uint8_t> cbor, ClaimBuffers& buffers) {
  return Cwt::decodePayload(cbor, buffers);
}

}  // namespace catapult