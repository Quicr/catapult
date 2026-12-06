/**
 * @file claims_reference.cpp
 * @brief The libcbor claim and header decoders the zero-copy ones replaced.
 *
 * Kept, unchanged in behaviour, as the independent reference that
 * tests/claims_decoder_diff.cpp and fuzz_claims_decoder hold the zero-copy
 * decoders to. Test-only: built into catapult_reference, never into the
 * library.
 */

#include "reference/claims_reference.hpp"

#include <cbor.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <new>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "catapult/cose_key.hpp"
#include "catapult/cwt.hpp"
#include "catapult/dpop.hpp"
#include "catapult/logging.hpp"
#include "reference/cbor_extract.hpp"
#include "reference/cbor_owned.hpp"
#include "reference/dpop_reference.hpp"
#include "reference/strict_cbor.hpp"

namespace catapult {

namespace {

// The limits the library's decoder enforces, copied: the reference must
// enforce the same ones.
constexpr int64_t kMinCoseAlgId = -65536;
constexpr int64_t kMaxCoseAlgId = 65535;
constexpr size_t kMaxMoqtScopes = 100;
constexpr size_t kMaxMoqtActionsPerScope = 32;
constexpr size_t kMaxMoqtNamespaceFields = 32;
constexpr size_t kMaxMoqtMatchBytes = 4096;
constexpr double kMaxMoqtRevalSeconds = 4294967296.0;

[[noreturn]] void rejectNested(const char* claim) {
  throw InvalidClaimValueError(std::string("'") + claim +
                               "' is not permitted inside a composite claim");
}

const internal::StrictCborOptions& singleRecipientEnvelope() {
  static const internal::StrictCborOptions o = [] {
    auto opts = internal::StrictCborOptions::signedTokenInput();
    // COSE_Encrypt0, COSE_Mac0, Sign1, and the CWT tag that may wrap them.
    opts.allowed_tags = {16, 17, 18, 61};
    return opts;
  }();
  return o;
}

}  // namespace

namespace {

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

}  // namespace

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

namespace {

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
        // RFC 8392 section 3.1.3 defines aud as a single StringOrURI; CAT also
        // allows an array.
        if (cbor_isa_string(value_item)) {
          token.core.aud = std::vector<std::string>{extract_string(value_item)};
          break;
        }
        if (!cbor_isa_array(value_item)) {
          throw InvalidClaimValueError(
              "'aud' must be a text string or an array");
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
                const auto key = internal::coseKeyFromItemReference(val);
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

}  // namespace

CwtHeader internal::decodeHeaderReference(std::span<const uint8_t> cwtBytes) {
  // Outer COSE envelope: strict loader with tag 16/17/18 whitelisted. The
  // helper enforces size, definite-length, duplicate-key, trailing-bytes,
  // and nesting-depth policy uniformly across every COSE-parse entry
  // point (see also MultiSignedCwtVerifier, DpopProof).
  auto env = catapult::internal::loadStrictCoseEnvelope(
      cwtBytes, singleRecipientEnvelope());
  CborItemPtr coseItem = std::move(env.item);
  // A CWT tag (61, RFC 8392 §6) must wrap one COSE tag.
  if (env.tag == 61u) {
    if (!cbor_isa_tag(coseItem.get()) || cbor_tag_value(coseItem.get()) == 61) {
      throw InvalidTokenFormatError();
    }
    coseItem = CborItemPtr(cbor_tag_item(coseItem.get()));
  }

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

  // An unprotected kid (label 4) routes when the protected header has none;
  // checkCoseHeaderBuckets() rejected it in both.
  std::optional<std::string> unprotectedKid;
  if (cbor_isa_map(coseArray[1])) {
    struct cbor_pair* u = cbor_map_handle(coseArray[1]);
    for (size_t i = 0; i < cbor_map_size(coseArray[1]); i++) {
      if (!cbor_isa_uint(u[i].key) || cbor_get_int(u[i].key) != 4) continue;
      if (cbor_isa_string(u[i].value)) {
        unprotectedKid = std::string(
            reinterpret_cast<const char*>(cbor_string_handle(u[i].value)),
            cbor_string_length(u[i].value));
      } else if (cbor_isa_bytestring(u[i].value)) {
        unprotectedKid = std::string(
            reinterpret_cast<const char*>(cbor_bytestring_handle(u[i].value)),
            cbor_bytestring_length(u[i].value));
      } else {
        throw InvalidTokenFormatError();
      }
    }
  }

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
  header.kid = kid ? std::move(kid) : std::move(unprotectedKid);
  header.typ = std::move(typ);
  return header;
}

}  // namespace catapult
