// The libcbor-based CWT encoder that src/cwt_encode.cpp replaced, kept
// unchanged in behaviour as the reference tests/claims_encoder_diff.cpp and
// fuzz_claims_decoder compare the shipped encoder against. Compiled only with
// CATAPULT_REFERENCE_DECODERS; not for production use.

#include <cbor.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <concepts>
#include <functional>
#include <new>
#include <string>
#include <typeinfo>
#include <utility>
#include <vector>

#include "catapult/cose_key.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/logging.hpp"
#include "reference/cbor_owned.hpp"
#include "reference/dpop_reference.hpp"
#include "reference/encoder_reference.hpp"
#include "reference/strict_cbor.hpp"

namespace catapult::internal {

namespace {

// libcbor copies with memcpy, which must not be passed a null pointer even
// for zero bytes; an empty std::string or vector may hand it one.
cbor_item_t* buildText(const char* data, size_t length) {
  return cbor_build_stringn(length == 0 ? "" : data, length);
}

cbor_item_t* buildBytes(const uint8_t* data, size_t length) {
  static const uint8_t kNone = 0;
  return cbor_build_bytestring(length == 0 ? &kNone : data, length);
}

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

CborItemPtr buildClaimKey(int64_t id) {
  if (id >= 0) {
    return cbor_build_uint64_owned(static_cast<uint64_t>(id));
  }
  return cbor_build_negint64_owned(static_cast<uint64_t>(-(id + 1)));
}

// Base structure builder - handles common CBOR operations
class SigStructureBuilder {
 protected:
  CborItemPtr createArray(size_t size) {
    auto array = checkedCborItem(cbor_new_definite_array(size));
    if (!array) {
      throw InvalidCborError("Failed to create Sig_structure array");
    }
    return array;
  }

  void addString(CborItemPtr& array, const std::string& value) {
    auto item = checkedCborItem(buildText(value.data(), value.size()));
    if (!item || !cbor_array_push(array.get(), item.get())) {
      throw InvalidCborError("Failed to add string to Sig_structure");
    }
  }

  void addByteString(CborItemPtr& array, std::span<const uint8_t> data) {
    auto item = cbor_build_bytestring_owned(data.data(), data.size());
    if (!item || !cbor_array_push(array.get(), item.get())) {
      throw InvalidCborError("Failed to add bytestring to Sig_structure");
    }
  }

  std::vector<uint8_t> serialize(CborItemPtr& structure) {
    unsigned char* raw_buffer;
    size_t buffer_size;
    size_t length =
        cbor_serialize_alloc(structure.get(), &raw_buffer, &buffer_size);

    if (length == 0) {
      CAT_LOG_ERROR("Sig_structure serialization failed");
      throw InvalidCborError("Failed to serialize Sig_structure");
    }

    auto buffer = CborBufferPtr(raw_buffer);
    return std::vector<uint8_t>(buffer.get(), buffer.get() + length);
  }

 public:
  virtual ~SigStructureBuilder() = default;
  virtual std::vector<uint8_t> build() = 0;
};

// Single signature implementation
class SingleSignatureStructureBuilder : public SigStructureBuilder {
 private:
  std::span<const uint8_t> protectedHeader_;
  std::span<const uint8_t> externalAAD_;
  std::span<const uint8_t> payload_;

 public:
  SingleSignatureStructureBuilder(std::span<const uint8_t> protectedHeader,
                                  std::span<const uint8_t> externalAAD,
                                  std::span<const uint8_t> payload)
      : protectedHeader_(protectedHeader),
        externalAAD_(externalAAD),
        payload_(payload) {}

  std::vector<uint8_t> build() override {
    try {
      auto sigStructure = createArray(4);
      addString(sigStructure, "Signature1");
      addByteString(sigStructure, protectedHeader_);
      addByteString(sigStructure, externalAAD_);
      addByteString(sigStructure, payload_);
      return serialize(sigStructure);
    } catch (const std::exception& e) {
      CAT_LOG_ERROR("Failed to create COSE_Sign1 Sig_structure: {}", e.what());
      throw InvalidCborError(
          std::string("COSE_Sign1 Sig_structure creation failed: ") + e.what());
    }
  }
};

// COSE_Mac0 MAC_structure implementation (RFC 8152 §6.3):
//   MAC_structure = [ context: "MAC0", protected, external_aad, payload ]
class Mac0StructureBuilder : public SigStructureBuilder {
 private:
  std::span<const uint8_t> protectedHeader_;
  std::span<const uint8_t> externalAAD_;
  std::span<const uint8_t> payload_;

 public:
  Mac0StructureBuilder(std::span<const uint8_t> protectedHeader,
                       std::span<const uint8_t> externalAAD,
                       std::span<const uint8_t> payload)
      : protectedHeader_(protectedHeader),
        externalAAD_(externalAAD),
        payload_(payload) {}

  std::vector<uint8_t> build() override {
    try {
      auto macStructure = createArray(4);
      addString(macStructure, "MAC0");
      addByteString(macStructure, protectedHeader_);
      addByteString(macStructure, externalAAD_);
      addByteString(macStructure, payload_);
      return serialize(macStructure);
    } catch (const std::exception& e) {
      CAT_LOG_ERROR("Failed to create COSE_Mac0 MAC_structure: {}", e.what());
      throw InvalidCborError(
          std::string("COSE_Mac0 MAC_structure creation failed: ") + e.what());
    }
  }
};

// Multi-signature implementation
class MultiSignatureStructureBuilder : public SigStructureBuilder {
 private:
  std::span<const uint8_t> bodyProtectedHeader_;
  std::span<const uint8_t> signatureProtectedHeader_;
  std::span<const uint8_t> externalAAD_;
  std::span<const uint8_t> payload_;

 public:
  MultiSignatureStructureBuilder(
      std::span<const uint8_t> bodyProtectedHeader,
      std::span<const uint8_t> signatureProtectedHeader,
      std::span<const uint8_t> externalAAD, std::span<const uint8_t> payload)
      : bodyProtectedHeader_(bodyProtectedHeader),
        signatureProtectedHeader_(signatureProtectedHeader),
        externalAAD_(externalAAD),
        payload_(payload) {}

  std::vector<uint8_t> build() override {
    try {
      // Create 5-element array for COSE_Sign
      auto sigStructure = createArray(5);

      // Add context "Signature"
      addString(sigStructure, "Signature");

      // Add body_protected
      addByteString(sigStructure, bodyProtectedHeader_);

      // Add sign_protected
      addByteString(sigStructure, signatureProtectedHeader_);

      // Add external_aad
      addByteString(sigStructure, externalAAD_);

      // Add payload
      addByteString(sigStructure, payload_);

      return serialize(sigStructure);

    } catch (const std::exception& e) {
      CAT_LOG_ERROR("Failed to create COSE_Sign Sig_structure: {}", e.what());
      throw InvalidCborError(
          std::string("COSE_Sign Sig_structure creation failed: ") + e.what());
    }
  }
};

}  // namespace

namespace {

// An optional-like claim value: encoded when present.
template <typename T>
concept CborEncodable = requires(T t) {
  { t.has_value() } -> std::convertible_to<bool>;
  { t.value() };
};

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
    auto val = checkedCborItem(buildText(value.data(), value.size()));
    addPair(std::move(key), std::move(val));
  }

  void addClaimImpl(int64_t claim_id, const std::vector<std::string>& values) {
    auto key = cbor_build_uint64_owned(claim_id);
    auto array = checkedCborItem(cbor_new_definite_array(values.size()));

    for (const auto& val : values) {
      auto str_item = checkedCborItem(buildText(val.data(), val.size()));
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
          buildText(gh.asString().data(), gh.asString().size()));
      addPair(std::move(key), std::move(val));
      return;
    }
    const auto& arr_val = gh.asArray();
    auto arr = cbor_new_definite_array_owned(arr_val.size());
    for (const auto& s : arr_val) {
      auto item = checkedCborItem(buildText(s.data(), s.size()));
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
        val = checkedCborItem(
            buildText(reinterpret_cast<const char*>(match.value.data()),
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
      auto name = checkedCborItem(buildText(e.name.data(), e.name.size()));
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
      (void)internal::coseKeyFromItemReference(item.get());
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
      auto val =
          checkedCborItem(buildText(v.asString().data(), v.asString().size()));
      addPair(std::move(key), std::move(val));
      return;
    }
    const auto& arr_val = v.asArray();
    auto arr = cbor_new_definite_array_owned(arr_val.size());
    for (const auto& s : arr_val) {
      auto item = checkedCborItem(buildText(s.data(), s.size()));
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
    // Create payload and body header for signing
    auto payloadBytes = encodePayload();
    auto bodyHeader = createCoseHeader();

    // Signature header: just the algorithm.
    std::vector<uint8_t> sigHeader;
    {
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
        createCoseSignInputReference(bodyHeader, sigHeader, {}, payloadBytes);

    // Sign the data
    auto signatureBytes = algorithm.sign(signingInput);

    // Add to signatures array with algorithm ID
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

std::vector<uint8_t> CoseWriter::createCoseHeader() const {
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
          buildBytes(reinterpret_cast<const uint8_t*>(header.kid->data()),
                     header.kid->size()));

      struct cbor_pair kid_pair = {kid_key.get(), kid_val.get()};
      if (!cbor_map_add(headerMap.get(), kid_pair)) {
        throw InvalidCborError("Failed to add key ID to COSE header");
      }
    }

    // Add content type if present (label 16)
    if (header.typ.has_value()) {
      auto typ_key = checkedCborItem(cbor_build_uint8(16));
      auto typ_val =
          checkedCborItem(buildText(header.typ->data(), header.typ->size()));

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

std::vector<uint8_t> CoseWriter::createCwt(
    CoseMessage mode, const CryptographicAlgorithm& algorithm) const {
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
      case CoseMessage::Sign1: {
        // Use COSE_Sign1 Sig_structure (RFC 8152 §4.4).
        auto signingInput =
            createCoseSign1InputReference(coseHeader, payloadBytes);
        signatureBytes = algorithm.sign(signingInput);
        break;
      }
      case CoseMessage::Mac0: {
        // Use COSE_Mac0 MAC_structure (RFC 8152 §6.3). Previously this path
        // reused the "Signature1" context, which is non-conformant and
        // opens the door to cross-context tag confusion.
        auto macInput = createCoseMac0InputReference(coseHeader, payloadBytes);
        signatureBytes = algorithm.sign(macInput);
        break;
      }
      case CoseMessage::Sign:
        // For COSE_Sign, signatures should already be added via addSignature()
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

    if (mode == CoseMessage::Sign) {
      // For COSE_Sign: [protected_header, unprotected_header, payload,
      // signatures_array]
      coseStructure = checkedCborItem(cbor_new_definite_array(4));

      // Add protected header (encoded as bstr)
      auto protectedHeader =
          checkedCborItem(buildBytes(coseHeader.data(), coseHeader.size()));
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
      auto payloadBstr =
          checkedCborItem(buildBytes(payloadBytes.data(), payloadBytes.size()));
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
        auto sigProtectedHeader = checkedCborItem(
            buildBytes(sig.protectedHeader.data(), sig.protectedHeader.size()));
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
            buildBytes(sig.signature.data(), sig.signature.size()));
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
    } else if (mode == CoseMessage::Encrypt0) {
      // For COSE_Encrypt0: [protected_header, unprotected_header, ciphertext]
      coseStructure = checkedCborItem(cbor_new_definite_array(3));

      // Add protected header (encoded as bstr)
      auto protectedHeader =
          checkedCborItem(buildBytes(coseHeader.data(), coseHeader.size()));
      if (!cbor_array_push(coseStructure.get(), protectedHeader.get())) {
        throw InvalidCborError(
            "Failed to add protected header to COSE_Encrypt0 structure");
      }

      // Add unprotected header with IV (map)
      auto unprotectedHeader = checkedCborItem(cbor_new_definite_map(1));
      auto ivKey =
          checkedCborItem(cbor_build_uint8(5));  // COSE header label for IV
      auto ivVal = checkedCborItem(buildBytes(iv.data(), iv.size()));
      struct cbor_pair iv_pair = {ivKey.get(), ivVal.get()};
      if (!cbor_map_add(unprotectedHeader.get(), iv_pair)) {
        throw InvalidCborError("Failed to add IV to unprotected header");
      }

      if (!cbor_array_push(coseStructure.get(), unprotectedHeader.get())) {
        throw InvalidCborError(
            "Failed to add unprotected header to COSE_Encrypt0 structure");
      }

      // Add encrypted payload (encoded as bstr)
      auto ciphertextBstr = checkedCborItem(
          buildBytes(encryptedPayload.data(), encryptedPayload.size()));
      if (!cbor_array_push(coseStructure.get(), ciphertextBstr.get())) {
        throw InvalidCborError(
            "Failed to add ciphertext to COSE_Encrypt0 structure");
      }
    } else {
      // For COSE_Sign1/COSE_Mac0: [protected_header, unprotected_header,
      // payload, signature]
      coseStructure = checkedCborItem(cbor_new_definite_array(4));

      // Add protected header (encoded as bstr)
      auto protectedHeader =
          checkedCborItem(buildBytes(coseHeader.data(), coseHeader.size()));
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
      auto payloadBstr =
          checkedCborItem(buildBytes(payloadBytes.data(), payloadBytes.size()));
      if (!cbor_array_push(coseStructure.get(), payloadBstr.get())) {
        throw InvalidCborError("Failed to add payload to COSE structure");
      }

      // Add signature (encoded as bstr)
      auto signatureBstr = checkedCborItem(
          buildBytes(signatureBytes.data(), signatureBytes.size()));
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
        case CoseMessage::Sign1:
          coseTag = 18;  // COSE_Sign1
          break;
        case CoseMessage::Mac0:
          coseTag = 17;  // COSE_Mac0
          break;
        case CoseMessage::Sign:
          coseTag = 98;  // COSE_Sign
          break;
        case CoseMessage::Encrypt0:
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

CoseWriter writerFor(const CatToken& claims, const CryptographicAlgorithm& key,
                     const CwtIssueOptions& options) {
  return CoseWriter({key.algorithmId(), options.kid, options.typ}, claims);
}

}  // namespace

std::vector<uint8_t> issueCwtReference(const CatToken& claims,
                                       const CryptographicAlgorithm& key,
                                       const CwtIssueOptions& options) {
  const CoseMessage message = key.supportsEncryption() ? CoseMessage::Encrypt0
                              : key.algorithmId() == ALG_HMAC256_256
                                  ? CoseMessage::Mac0
                                  : CoseMessage::Sign1;
  return writerFor(claims, key, options).createCwt(message, key);
}

std::string issueCwtBase64Reference(const CatToken& claims,
                                    const CryptographicAlgorithm& key,
                                    const CwtIssueOptions& options) {
  return base64UrlEncode(issueCwtReference(claims, key, options));
}

std::vector<uint8_t> issueMultiSignedCwtReference(
    const CatToken& claims,
    const std::vector<std::reference_wrapper<const CryptographicAlgorithm>>&
        keys,
    const CwtIssueOptions& options) {
  if (keys.empty()) throw CryptoError("issueMultiSignedCwt needs a key");
  CoseWriter writer = writerFor(claims, keys.front().get(), options);
  for (const auto& key : keys) writer.addSignature(key.get());
  return writer.createCwt(CoseMessage::Sign, keys.front().get());
}

std::vector<uint8_t> encodeClaimsReference(const CatToken& claims) {
  return CoseWriter({}, claims).encodePayload();
}

std::vector<uint8_t> createCoseSign1InputReference(
    std::span<const uint8_t> protectedHeader, std::span<const uint8_t> payload,
    std::span<const uint8_t> externalAAD) {
  return SingleSignatureStructureBuilder(protectedHeader, externalAAD, payload)
      .build();
}

std::vector<uint8_t> createCoseSignInputReference(
    std::span<const uint8_t> bodyProtectedHeader,
    std::span<const uint8_t> signatureProtectedHeader,
    std::span<const uint8_t> externalAAD, std::span<const uint8_t> payload) {
  return MultiSignatureStructureBuilder(bodyProtectedHeader,
                                        signatureProtectedHeader, externalAAD,
                                        payload)
      .build();
}

std::vector<uint8_t> createCoseMac0InputReference(
    std::span<const uint8_t> protectedHeader, std::span<const uint8_t> payload,
    std::span<const uint8_t> externalAAD) {
  return Mac0StructureBuilder(protectedHeader, externalAAD, payload).build();
}

}  // namespace catapult::internal
