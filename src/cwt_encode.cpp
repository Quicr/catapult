// CWT issuing: the claim set encoder and the COSE messages around it,
// written with internal::CborWriter. The output is byte-for-byte what the
// earlier libcbor encoder produced (src/reference/claims_encoder_reference.cpp,
// checked by tests/claims_encoder_diff.cpp): preferred-width heads and
// floats, definite lengths, and every map in RFC 8949 §4.2.3 length-first
// key order.

#include <algorithm>
#include <array>
#include <cmath>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <new>
#include <span>
#include <string>
#include <typeinfo>
#include <utility>
#include <vector>

#include "catapult/base64.hpp"
#include "catapult/cose_key.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/internal/cbor_reader.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/internal/cose_key_decode.hpp"
#include "catapult/logging.hpp"

namespace catapult {

namespace {

using internal::CborWriter;

// The range the decoder accepts for a COSE alg (cwt.cpp); never issue a
// token it would reject.
constexpr int64_t kMinCoseAlgId = -65536;
constexpr int64_t kMaxCoseAlgId = 65535;

void writeAlg(CborWriter& w, int64_t alg) {
  if (alg < kMinCoseAlgId || alg > kMaxCoseAlgId) {
    throw InvalidCborError("COSE algorithm id out of accepted range");
  }
  w.integer(alg);
}

// Embedded CBOR (a cnf COSE_Key, raw catdpop) is held to the rules the
// claims decoder applies, so the issuer cannot emit a token relays reject.
const internal::StrictCborOptions& embeddedItemOptions() {
  static const internal::StrictCborOptions o;
  return o;
}

// An integer map key as encoded. Maps are ordered by these bytes, shorter
// first, then bytewise (RFC 8949 §4.2.3).
struct EncodedKey {
  explicit EncodedKey(int64_t key) noexcept
      : size(static_cast<uint8_t>(CborWriter::encodeInteger(key, bytes))) {}

  [[nodiscard]] std::span<const uint8_t> view() const noexcept {
    return std::span<const uint8_t>(bytes).first(size);
  }
  friend bool operator<(const EncodedKey& a, const EncodedKey& b) noexcept {
    if (a.size != b.size) return a.size < b.size;
    const auto av = a.view();
    const auto bv = b.view();
    return std::lexicographical_compare(av.begin(), av.end(), bv.begin(),
                                        bv.end());
  }

  std::array<uint8_t, CborWriter::kMaxHeadSize> bytes{};
  uint8_t size;
};

// A claim set map, written straight into the output. Claims go in in the
// order they are processed, so the first invalid claim is the one
// reported, and are put into key order by finish(). When they are already
// in order and fewer than 24, the one-byte head reserved up front is
// patched; otherwise the entries are copied once behind the right head.
class ClaimMapWriter {
 public:
  ClaimMapWriter(CborWriter& w, std::size_t max_entries)
      : w_(w), start_(w.size()), max_entries_(max_entries) {
    w_.map(0);  // placeholder head, one byte
  }

  // Write `key`; the caller writes the value next.
  CborWriter& entry(int64_t key) {
    if (entries_.size() >= max_entries_) {
      throw InvalidCborError("Failed to add pair to CBOR map");
    }
    entries_.push_back({EncodedKey(key), w_.size()});
    w_.raw(entries_.back().key.view());
    return w_;
  }

  void finish() {
    const std::size_t n = entries_.size();
    const auto by_key = [](const Entry& a, const Entry& b) {
      return a.key < b.key;
    };
    if (n < 24 && std::is_sorted(entries_.begin(), entries_.end(), by_key)) {
      w_.patch(start_, static_cast<uint8_t>(0xA0 | n));
      return;
    }
    const std::size_t body_at = start_ + 1;
    const std::vector<uint8_t> body(
        w_.data().begin() + static_cast<std::ptrdiff_t>(body_at),
        w_.data().end());
    for (std::size_t i = 0; i < n; ++i) {
      entries_[i].end = i + 1 < n ? entries_[i + 1].begin : w_.size();
    }
    std::stable_sort(entries_.begin(), entries_.end(), by_key);
    w_.truncate(start_);
    w_.map(n);
    const std::span<const uint8_t> all(body);
    for (const auto& e : entries_) {
      w_.raw(all.subspan(e.begin - body_at, e.end - e.begin));
    }
  }

 private:
  struct Entry {
    EncodedKey key;
    std::size_t begin;  // offset of the key in the output
    std::size_t end = 0;
  };

  CborWriter& w_;
  std::size_t start_;
  std::size_t max_entries_;
  std::vector<Entry> entries_;
};

// An optional-like claim value: encoded when present.
template <typename T>
concept CborEncodable = requires(T t) {
  { t.has_value() } -> std::convertible_to<bool>;
  { t.value() };
};

void writeTextArray(CborWriter& w, const std::vector<std::string>& values) {
  w.array(values.size());
  for (const auto& v : values) w.text(v);
}

// Unsigned values (catnip ASNs, enum values) the old encoder built with its
// shortest-width unsigned builder.
template <typename T>
  requires std::is_unsigned_v<T>
void writeUint(CborWriter& w, T v) {
  w.head(CborWriter::kUint, static_cast<uint64_t>(v));
}

class ClaimEncoder {
 public:
  static constexpr std::size_t kMaxClaimsPerSet = 40;

  static void writeClaimSet(CborWriter& w, const CatToken& token) {
    ClaimMapWriter m(w, kMaxClaimsPerSet);
    processAllClaims(m, token);
    m.finish();
  }

 private:
  template <typename ClaimType, typename T>
    requires CborEncodable<T>
  static void addClaim(ClaimMapWriter& m, const T& value) {
    static_assert(ClaimType::value > 0, "Claim ID must be positive");
    static_assert(ClaimType::value <= 65535,
                  "Claim ID must be within valid range");
    if (!value.has_value()) return;
    add(m, ClaimType::value, value.value());
  }

  static void processAllClaims(ClaimMapWriter& m, const CatToken& token) {
    using namespace claim_validation;

    addClaim<IssuerClaim>(m, token.core.iss);
    addClaim<AudienceClaim>(m, token.core.aud);
    addClaim<ExpirationClaim>(m, token.core.exp);
    addClaim<NotBeforeClaim>(m, token.core.nbf);
    addClaim<CwtIdClaim>(m, token.core.cti);

    addClaim<SubjectClaim>(m, token.informational.sub);
    addClaim<IssuedAtClaim>(m, token.informational.iat);
    addClaim<CatInterfaceDataClaim>(m, token.informational.catifdata);

    addClaim<ConfirmationClaim>(m, token.dpop.cnf);
    addClaim<CatDpopClaim>(m, token.dpop.catdpop);

    addClaim<CatReplayClaim>(m, token.cat.catreplay);
    addClaim<CatProofClaim>(m, token.cat.catpor);
    addClaim<CatVersionClaim>(m, token.cat.catv);
    addClaim<CatUsageClaim>(m, token.cat.catu);
    addClaim<CatNetworkInterfacesClaim>(m, token.cat.catnip);
    addClaim<CatMethodsClaim>(m, token.cat.catm);
    addClaim<CatAlpnClaim>(m, token.cat.catalpn);
    addClaim<CatHostsClaim>(m, token.cat.cath);
    addClaim<CatGeoIsoClaim>(m, token.cat.catgeoiso3166);
    addClaim<CatGeoCoordClaim>(m, token.cat.catgeocoord);
    addClaim<GeohashClaim>(m, token.cat.geohash);
    addClaim<CatGeoAltitudeClaim>(m, token.cat.catgeoalt);
    addClaim<CatTokenPublicKeyClaim>(m, token.cat.cattpk);
    addClaim<CatInterfaceClaim>(m, token.request.catif);
    addClaim<CatRequestClaim>(m, token.request.catr);

    addExtendedClaims(m, token.extended);
    addCompositeClaims(m, token.composite);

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

  static void add(ClaimMapWriter& m, int64_t id, const std::string& value) {
    m.entry(id).text(value);
  }

  static void add(ClaimMapWriter& m, int64_t id,
                  const std::vector<std::string>& values) {
    writeTextArray(m.entry(id), values);
  }

  // NumericDate and other signed claims: negatives use the negint major
  // type (RFC 8949 §3.1), never a wrapped uint64.
  static void add(ClaimMapWriter& m, int64_t id, int64_t value) {
    m.entry(id).integer(value);
  }

  static void add(ClaimMapWriter& m, int64_t id, uint32_t value) {
    writeUint(m.entry(id), value);
  }

  static void add(ClaimMapWriter& m, int64_t id, bool value) {
    m.entry(id).boolean(value);
  }

  // CTA-5007-B `catgeocoord`: array of zones `[lat, lon, ?radius]`.
  static void add(ClaimMapWriter& m, int64_t id,
                  const std::vector<GeoCoordinate>& zones) {
    if (zones.empty()) {
      throw InvalidClaimValueError("'catgeocoord' needs at least one zone");
    }
    CborWriter& w = m.entry(id);
    w.array(zones.size());
    for (const auto& z : zones) {
      w.array(z.radius.has_value() ? 3 : 2);
      w.preferredFloat(z.lat);
      w.preferredFloat(z.lon);
      if (z.radius.has_value()) {
        // Radius is metres; whole values are sent as integers, as in the
        // draft's vectors.
        const double r = *z.radius;
        if (r >= 0 && r <= 4294967295.0 && std::floor(r) == r) {
          w.head(CborWriter::kUint, static_cast<uint64_t>(r));
        } else {
          w.preferredFloat(r);
        }
      }
    }
  }

  // CTA-5007-B `catgeoalt`: array `[altitude, deviation?]`.
  static void add(ClaimMapWriter& m, int64_t id, const GeoAltitude& alt) {
    CborWriter& w = m.entry(id);
    w.array(alt.deviation.has_value() ? 2 : 1);
    w.integer(alt.altitude);
    if (alt.deviation.has_value()) w.integer(*alt.deviation);
  }

  // CTA-5007-B `geohash`: either a text string or an array of strings.
  static void add(ClaimMapWriter& m, int64_t id, const GeohashClaimValue& gh) {
    if (gh.isString()) {
      m.entry(id).text(gh.asString());
    } else {
      writeTextArray(m.entry(id), gh.asArray());
    }
  }

  // CTA-5007-B `catreplay`: unsigned integer mode (0/1/2/...).
  static void add(ClaimMapWriter& m, int64_t id, CatReplayMode mode) {
    writeUint(m.entry(id), static_cast<uint64_t>(mode));
  }

  // CTA-5007-B `catpor`: [probability, identifier, ?expiry].
  static void add(ClaimMapWriter& m, int64_t id,
                  const CatProofOfPossession& por) {
    if (!por.is_valid()) {
      throw InvalidClaimValueError(
          "'catpor' probability out of [0,1] or empty identifier");
    }
    CborWriter& w = m.entry(id);
    w.array(por.expiry.has_value() ? 3 : 2);
    w.preferredFloat(por.probability);
    w.bytes(por.identifier);
    if (por.expiry.has_value()) w.integer(*por.expiry);
  }

  // CTA-5007-B `catnip`: array of tagged NIP entries.
  static void add(ClaimMapWriter& m, int64_t id,
                  const std::vector<CatNipEntry>& nips) {
    CborWriter& w = m.entry(id);
    w.array(nips.size());
    for (const auto& e : nips) {
      // Never write an entry the decoder (and so every relay) rejects.
      e.validate();
      switch (e.kind) {
        case CatNipEntry::Kind::Asn:
          writeUint(w, e.asn_lo);
          break;
        case CatNipEntry::Kind::AsnRange:
          w.array(2);
          writeUint(w, e.asn_lo);
          writeUint(w, e.asn_hi);
          break;
        case CatNipEntry::Kind::Address:
          w.tag(e.tag);
          w.bytes(e.value);
          break;
        case CatNipEntry::Kind::Prefix: {
          // RFC 9164 §4: only the bytes the prefix covers, without
          // trailing zero bytes.
          size_t nbytes =
              std::min<size_t>((e.prefix_len + 7u) / 8u, e.value.size());
          while (nbytes > 0 && e.value[nbytes - 1] == 0) --nbytes;
          w.tag(e.tag);
          w.array(2);
          writeUint(w, e.prefix_len);
          w.bytes(std::span<const uint8_t>(e.value).first(nbytes));
          break;
        }
      }
    }
  }

  // CTA-5007-B `catu`: map from component label (int) to {type: value}.
  static void add(ClaimMapWriter& m, int64_t id, const CatUriMatchMap& catu) {
    // components is unordered: write the labels in key order.
    std::vector<std::pair<EncodedKey, const UriComponentMatch*>> sorted;
    sorted.reserve(catu.components.size());
    for (const auto& [label, match] : catu.components) {
      sorted.emplace_back(EncodedKey(label), &match);
    }
    std::sort(sorted.begin(), sorted.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    CborWriter& w = m.entry(id);
    w.map(sorted.size());
    for (const auto& [label, match] : sorted) {
      w.raw(label.view());
      w.map(1);
      writeUint(w, static_cast<uint64_t>(match->type));
      if (match->type == UriMatchType::SHA256 ||
          match->type == UriMatchType::SHA512_256) {
        w.bytes(match->value);
      } else {
        w.text(
            std::string_view(reinterpret_cast<const char*>(match->value.data()),
                             match->value.size()));
      }
    }
  }

  // CTA-5007-B `catalpn`: array of ALPN byte strings (exact byte match).
  static void add(ClaimMapWriter& m, int64_t id,
                  const std::vector<std::vector<uint8_t>>& alpn) {
    CborWriter& w = m.entry(id);
    w.array(alpn.size());
    for (const auto& proto : alpn) w.bytes(proto);
  }

  // CTA-5007-B `cath`: array of [header_name, [type, value]] pairs.
  static void add(ClaimMapWriter& m, int64_t id,
                  const CatHostHeaderMatchList& cath) {
    CborWriter& w = m.entry(id);
    w.array(cath.entries.size());
    for (const auto& e : cath.entries) {
      w.array(2);
      w.text(e.name);
      w.array(2);
      writeUint(w, static_cast<uint64_t>(e.match.type));
      w.bytes(e.match.value);
    }
  }

  // RFC 8747 `cnf`: map of confirmation methods (see decoder). Labels 1, 3,
  // 5 and 323 are written in key order.
  static void add(ClaimMapWriter& m, int64_t id, const CatConfirmation& cnf) {
    const size_t entries = cnf.ckt.has_value() + cnf.jkt.has_value() +
                           cnf.kid.has_value() + cnf.cose_key.has_value();
    if (entries == 0) {
      throw InvalidClaimValueError("'cnf' must carry a confirmation method");
    }
    std::span<const uint8_t> cose_key;
    if (cnf.cose_key.has_value()) {
      cose_key = *cnf.cose_key;
      // The key rules under the options the item is held to here, not
      // decode()'s tighter standalone limits.
      (void)internal::decodeCoseKey(cose_key, embeddedItemOptions());
    }
    CborWriter& w = m.entry(id);
    w.map(entries);
    if (cnf.cose_key.has_value()) {
      w.integer(cnf_labels::COSE_KEY);
      // Strictly valid CBOR is already in the form the encoder would write.
      w.raw(cose_key);
    }
    const auto add_bytes = [&](int64_t label, const std::vector<uint8_t>& b) {
      w.integer(label);
      w.bytes(b);
    };
    if (cnf.kid.has_value()) add_bytes(cnf_labels::KID, *cnf.kid);
    if (cnf.ckt.has_value()) add_bytes(cnf_labels::CKT, *cnf.ckt);
    if (cnf.jkt.has_value()) add_bytes(cnf_labels::JKT, *cnf.jkt);
  }

  // draft-ietf-moq-c4m-01 `catdpop`: CBOR map with labels
  //   0 -> window-seconds (uint)
  //   1 -> honor_jti (uint 0/1)
  //  -1 -> crit (array of labels)
  // written in that (key) order.
  static void add(ClaimMapWriter& m, int64_t id, const CatDpopSettings& d) {
    // If only the raw pass-through bytes are present, they must decode
    // to a CBOR map — draft-ietf-moq-c4m-01 defines `catdpop` as a map
    // with integer labels. Emitting them as a byte string would produce
    // a wire form no compliant recipient can consume; reject rather
    // than round-trip a malformed representation.
    const bool has_typed = d.window_seconds.has_value() ||
                           d.honor_jti.has_value() || d.crit.has_value();
    if (!has_typed && d.raw.has_value()) {
      const std::span<const uint8_t> raw(*d.raw);
      internal::validateStrict(raw, embeddedItemOptions());
      if (internal::CborReader(raw).peekType() != internal::CborType::Map) {
        throw InvalidClaimValueError(
            "'catdpop' raw bytes must encode a CBOR map");
      }
      m.entry(id).raw(raw);
      return;
    }
    if (d.window_seconds.has_value() && *d.window_seconds < 0) {
      throw InvalidClaimValueError(
          "'catdpop' window-seconds must be non-negative");
    }
    CborWriter& w = m.entry(id);
    w.map(static_cast<size_t>(d.window_seconds.has_value()) +
          d.honor_jti.has_value() + d.crit.has_value());
    if (d.window_seconds.has_value()) {
      w.integer(0);
      w.integer(*d.window_seconds);
    }
    if (d.honor_jti.has_value()) {
      w.integer(1);
      w.integer(*d.honor_jti ? 1 : 0);
    }
    if (d.crit.has_value()) {
      w.integer(-1);
      w.array(d.crit->size());
      for (int64_t k : *d.crit) w.integer(k);
    }
  }

  // CTA-5007-B `catifdata`: string or array-of-strings.
  static void add(ClaimMapWriter& m, int64_t id, const CatIfData& v) {
    if (v.isString()) {
      m.entry(id).text(v.asString());
    } else {
      writeTextArray(m.entry(id), v.asArray());
    }
  }

  // `catif` / `catr` — opaque directive bytes today, until the draft
  // finalises typed accessors (tracked as future work).
  static void add(ClaimMapWriter& m, int64_t id,
                  const CatRequestDirective& dir) {
    if (dir.empty()) return;
    m.entry(id).bytes(dir.raw);
  }

  // `cti` (RFC 8392 §3.1.7): CBOR byte string. Also used for `cattpk`,
  // and any other typed byte string claim.
  static void add(ClaimMapWriter& m, int64_t id,
                  const std::vector<uint8_t>& data) {
    m.entry(id).bytes(data);
  }

  static void addExtendedClaims(ClaimMapWriter& m,
                                const ExtendedCatClaims& extended) {
    if (extended.hasMoqtClaims()) {
      writeMoqtClaim(m, *extended.getMoqtClaimsReadOnly());
    }
    if (extended.moqt_reval.has_value()) {
      const int64_t ms = extended.moqt_reval->count();
      if (ms < 0) {
        throw InvalidClaimValueError("'moqt-reval' must be non-negative");
      }
      CborWriter& w = m.entry(CLAIM_MOQT_REVAL);
      if (ms % 1000 == 0) {
        w.integer(ms / 1000);
      } else {
        w.preferredFloat(static_cast<double>(ms) / 1000.0);
      }
    }
  }

  template <CompositeOperator Op>
  static void writeCompositeArray(CborWriter& w,
                                  const TypedCompositeClaim<Op>& c) {
    if (c.claims.empty() ||
        c.claims.size() > composite_constants::MAX_CLAIM_SETS_PER_COMPOSITE) {
      throw InvalidClaimValueError("composite claim set count out of range");
    }
    w.array(c.claims.size());
    for (const auto& cs : c.claims) {
      if (cs.token) {
        writeClaimSet(w, *cs.token);
        continue;
      }
      // A bare nested composite is a claim set holding only that claim.
      if (cs.orComposite) {
        w.map(1);
        w.integer(CLAIM_OR);
        writeCompositeArray(w, *cs.orComposite);
      } else if (cs.andComposite) {
        w.map(1);
        w.integer(CLAIM_AND);
        writeCompositeArray(w, *cs.andComposite);
      } else if (cs.norComposite) {
        w.map(1);
        w.integer(CLAIM_NOR);
        writeCompositeArray(w, *cs.norComposite);
      } else {
        throw InvalidClaimValueError("empty composite claim set");
      }
    }
  }

  static void addCompositeClaims(ClaimMapWriter& m,
                                 const CompositeClaims& composite) {
    if (composite.orClaim && *composite.orClaim) {
      writeCompositeArray(m.entry(CLAIM_OR), **composite.orClaim);
    }
    if (composite.norClaim && *composite.norClaim) {
      writeCompositeArray(m.entry(CLAIM_NOR), **composite.norClaim);
    }
    if (composite.andClaim && *composite.andClaim) {
      writeCompositeArray(m.entry(CLAIM_AND), **composite.andClaim);
    }
  }

  static void writeBinaryMatch(CborWriter& w, const MoqtBinaryMatch& match) {
    const auto& p = match.pattern();
    if (match.type() == BinaryMatchType::EXACT) {
      w.bytes(p);
      return;
    }
    w.array(2);
    writeUint(w, static_cast<uint8_t>(match.type()));
    w.bytes(p);
  }

  // moqt-value = { 0 => [ + moqt-scope ] }
  static void writeMoqtClaim(ClaimMapWriter& m, const MoqtClaims& moqt_claims) {
    const auto& scopes = moqt_claims.getScopes();
    if (scopes.empty()) {
      throw InvalidClaimValueError("'moqt' claim requires at least one scope");
    }
    CborWriter& w = m.entry(CLAIM_MOQT);
    w.map(1);
    writeUint(w, MOQT_SCOPES_KEY);
    w.array(scopes.size());
    for (const auto& scope : scopes) {
      const auto& ns = scope.namespaceMatch();
      const auto& tr = scope.trackMatch();
      w.array(1 + static_cast<size_t>(ns.has_value()) + tr.has_value());
      w.array(scope.actions().size());
      for (uint64_t a : scope.actions()) writeUint(w, a);
      if (ns) {
        w.array(ns->fields().size() + (ns->exactLength() ? 1 : 0));
        for (const auto& f : ns->fields()) writeBinaryMatch(w, f);
        if (ns->exactLength()) w.null();
      }
      if (tr) writeBinaryMatch(w, *tr);
    }
  }
};

// The COSE messages catapult issues.
enum class CoseMessage { Sign1, Sign, Mac0, Encrypt0 };

// One COSE_Sign signature: its protected header and bytes.
struct CoseSignature {
  std::vector<uint8_t> protectedHeader;
  std::vector<uint8_t> signature;
  int64_t algorithmId;
};

// Builds the COSE message for issueCwt() and issueMultiSignedCwt(): the
// protected header, the encoded claims and, for COSE_Sign, the signatures
// added so far. Holds the claims by reference: it lives only as long as
// one issue call.
class CoseWriter {
 public:
  CoseWriter(CwtHeader h, const CatToken& claims)
      : header(std::move(h)), payload(claims) {}

  CoseWriter& addSignature(const CryptographicAlgorithm& algorithm);
  std::vector<uint8_t> encodePayload() const;
  std::vector<uint8_t> createCoseHeader() const;
  std::vector<uint8_t> createCwt(CoseMessage mode,
                                 const CryptographicAlgorithm& algorithm) const;

  CwtHeader header;
  const CatToken& payload;
  std::vector<CoseSignature> signatures;
};

CoseWriter& CoseWriter::addSignature(const CryptographicAlgorithm& algorithm) {
  try {
    auto payloadBytes = encodePayload();
    auto bodyHeader = createCoseHeader();

    // Signature header: just the algorithm.
    CborWriter h(8);
    h.map(1);
    h.integer(1);
    writeAlg(h, algorithm.algorithmId());
    std::vector<uint8_t> sigHeader = h.take();

    auto signingInput =
        createCoseSignInput(bodyHeader, sigHeader, {}, payloadBytes);
    auto signatureBytes = algorithm.sign(signingInput);
    signatures.push_back({std::move(sigHeader), std::move(signatureBytes),
                          algorithm.algorithmId()});
    return *this;
  } catch (const std::exception& e) {
    CAT_LOG_ERROR("Failed to add signature: {}", e.what());
    throw CryptoError(std::string("Signature addition failed: ") + e.what());
  }
}

std::vector<uint8_t> CoseWriter::encodePayload() const {
  try {
    CborWriter w(256);
    ClaimEncoder::writeClaimSet(w, payload);
    CAT_LOG_DEBUG("CBOR serialization successful, {} bytes generated",
                  w.size());
    return w.take();
  } catch (const CatError&) {
    // Keep typed CAT errors (e.g. an InvalidClaimValueError from a claim
    // writer) so the caller can tell an invalid claim from an encoding
    // failure.
    throw;
  } catch (const std::bad_alloc&) {
    throw;
  } catch (const std::exception& e) {
    throw InvalidCborError(std::string("CBOR encoding failed (") +
                           typeid(e).name() + "): " + e.what());
  }
}

std::vector<uint8_t> CoseWriter::createCoseHeader() const {
  try {
    const size_t fields = 1 + static_cast<size_t>(header.kid.has_value()) +
                          header.typ.has_value();
    CborWriter w(16 + (header.kid ? header.kid->size() : 0) +
                 (header.typ ? header.typ->size() : 0));
    w.map(fields);
    w.integer(1);  // alg
    writeAlg(w, header.alg);
    if (header.kid.has_value()) {
      w.integer(4);  // kid: a bstr (RFC 9052 §3.1)
      w.bytes({reinterpret_cast<const uint8_t*>(header.kid->data()),
               header.kid->size()});
    }
    if (header.typ.has_value()) {
      w.integer(16);  // content type
      w.text(*header.typ);
    }
    return w.take();
  } catch (const std::exception& e) {
    throw InvalidCborError(std::string("COSE header creation failed: ") +
                           e.what());
  }
}

std::vector<uint8_t> CoseWriter::createCwt(
    CoseMessage mode, const CryptographicAlgorithm& algorithm) const {
  try {
    CAT_LOG_DEBUG("Creating CWT with mode {}", static_cast<int>(mode));

    auto coseHeader = createCoseHeader();
    auto payloadBytes = encodePayload();

    std::vector<uint8_t> signatureBytes;
    std::vector<uint8_t> encryptedPayload;
    std::vector<uint8_t> iv;

    switch (mode) {
      case CoseMessage::Sign1: {
        // COSE_Sign1 Sig_structure (RFC 8152 §4.4).
        auto signingInput = createCoseSign1Input(coseHeader, payloadBytes);
        signatureBytes = algorithm.sign(signingInput);
        break;
      }
      case CoseMessage::Mac0: {
        // COSE_Mac0 MAC_structure (RFC 8152 §6.3), not the "Signature1"
        // context: reusing it would open cross-context tag confusion.
        auto macInput = createCoseMac0Input(coseHeader, payloadBytes);
        signatureBytes = algorithm.sign(macInput);
        break;
      }
      case CoseMessage::Sign:
        if (signatures.empty()) {
          throw CryptoError(
              "No signatures available for COSE_Sign mode. Use addSignature() "
              "first.");
        }
        break;
      case CoseMessage::Encrypt0:
        if (!algorithm.supportsEncryption()) {
          throw CryptoError("Algorithm does not support encryption");
        }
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
          // AAD (RFC 8152 §5.3), so alg/kid cannot be swapped.
          auto encAad = createCoseEncrypt0Aad(coseHeader);
          encryptedPayload = algorithm.encrypt(payloadBytes, iv, encAad);
        }
        break;
    }

    constexpr size_t kMaxHead = CborWriter::kMaxHeadSize;
    size_t reserve = 2 + 1 + 2 * kMaxHead + coseHeader.size() + 8 + iv.size() +
                     kMaxHead + payloadBytes.size() + kMaxHead +
                     signatureBytes.size() + encryptedPayload.size();
    for (const auto& sig : signatures) {
      reserve +=
          2 + 2 * kMaxHead + sig.protectedHeader.size() + sig.signature.size();
    }
    CborWriter w(reserve);

    // The COSE message tag (RFC 9052 §2) makes the message type explicit;
    // draft-ietf-moq-c4m tokens are tagged COSE_Mac0 and other
    // implementations reject the untagged form.
    switch (mode) {
      case CoseMessage::Sign1:
        w.tag(18);
        break;
      case CoseMessage::Mac0:
        w.tag(17);
        break;
      case CoseMessage::Sign:
        w.tag(98);
        break;
      case CoseMessage::Encrypt0:
        w.tag(16);
        break;
    }

    if (mode == CoseMessage::Sign) {
      // [protected, unprotected, payload, [+ [protected, unprotected, sig]]]
      w.array(4);
      w.bytes(coseHeader);
      w.map(0);
      w.bytes(payloadBytes);
      w.array(signatures.size());
      for (const auto& sig : signatures) {
        w.array(3);
        w.bytes(sig.protectedHeader);
        w.map(0);
        w.bytes(sig.signature);
      }
    } else if (mode == CoseMessage::Encrypt0) {
      // [protected, {5: iv}, ciphertext]
      w.array(3);
      w.bytes(coseHeader);
      w.map(1);
      w.integer(5);  // IV
      w.bytes(iv);
      w.bytes(encryptedPayload);
    } else {
      // COSE_Sign1 / COSE_Mac0: [protected, unprotected, payload, tag]
      w.array(4);
      w.bytes(coseHeader);
      w.map(0);
      w.bytes(payloadBytes);
      w.bytes(signatureBytes);
    }

    CAT_LOG_DEBUG("Created CWT token of {} bytes", w.size());
    return w.take();
  } catch (const std::exception& e) {
    CAT_LOG_ERROR("CWT creation failed: {}", e.what());
    throw CryptoError(std::string("CWT creation failed: ") + e.what());
  }
}

CoseWriter writerFor(const CatToken& claims, const CryptographicAlgorithm& key,
                     const CwtIssueOptions& options) {
  return CoseWriter({key.algorithmId(), options.kid, options.typ}, claims);
}

}  // namespace

std::vector<uint8_t> issueCwt(const CatToken& claims,
                              const CryptographicAlgorithm& key,
                              const CwtIssueOptions& options) {
  const CoseMessage message = key.supportsEncryption() ? CoseMessage::Encrypt0
                              : key.algorithmId() == ALG_HMAC256_256
                                  ? CoseMessage::Mac0
                                  : CoseMessage::Sign1;
  return writerFor(claims, key, options).createCwt(message, key);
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
  CoseWriter writer = writerFor(claims, keys.front().get(), options);
  for (const auto& key : keys) writer.addSignature(key.get());
  return writer.createCwt(CoseMessage::Sign, keys.front().get());
}

std::vector<uint8_t> encodeClaims(const CatToken& claims) {
  return CoseWriter({}, claims).encodePayload();
}

}  // namespace catapult
