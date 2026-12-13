/**
 * @file json_serialization.cpp
 * @brief JSON serialization implementation for CAT tokens
 *
 * JSON is a debugging/interop surface only — the wire form is CBOR per
 * CTA-5007-B. Byte-string typed fields (cti, catalpn entries, jkt, catnip
 * value, cattpk, catpor identifier, catif/catr raw bytes, UriComponentMatch
 * value, catdpop opaque fields) are encoded as base64url strings to preserve
 * type information across the JSON boundary. Typed enums serialise as their
 * numeric value so JSON round-trips are unambiguous.
 */

#include "catapult/json_serialization.hpp"

#include <optional>

#include "catapult/claims.hpp"
#include "catapult/internal/cbor_options.hpp"
#include "catapult/moqt_claims.hpp"

namespace catapult {
namespace json_serialization {

namespace {

std::string bytes_to_b64(const std::vector<uint8_t>& bytes) {
  return base64UrlEncode(bytes);
}

std::vector<uint8_t> b64_to_bytes(const std::string& s) {
  return base64UrlDecode(s);
}

nlohmann::json component_match_to_json(const UriComponentMatch& m) {
  nlohmann::json out = nlohmann::json::object();
  out["type"] = static_cast<uint32_t>(m.type);
  out["value_b64"] = bytes_to_b64(m.value);
  return out;
}

UriComponentMatch component_match_from_json(const nlohmann::json& j) {
  UriComponentMatch m;
  if (j.contains("type") && j["type"].is_number_unsigned()) {
    m.type = static_cast<UriMatchType>(j["type"].get<uint32_t>());
  }
  if (j.contains("value_b64") && j["value_b64"].is_string()) {
    m.value = b64_to_bytes(j["value_b64"].get<std::string>());
  }
  return m;
}

}  // namespace

void to_json(nlohmann::json& j, const CoreClaims& claims) {
  j = nlohmann::json::object();

  if (claims.iss.has_value()) {
    j["iss"] = claims.iss.value();
  }
  if (claims.aud.has_value()) {
    j["aud"] = claims.aud.value();
  }
  if (claims.exp.has_value()) {
    j["exp"] = claims.exp.value();
  }
  if (claims.nbf.has_value()) {
    j["nbf"] = claims.nbf.value();
  }
  if (claims.cti.has_value()) {
    // cti is a CBOR byte string (RFC 8392 §3.1.7). Emit base64url so JSON
    // round-trips preserve the byte-string typing.
    j["cti_b64"] = bytes_to_b64(claims.cti.value());
  }
}

void to_json(nlohmann::json& j, const GeoCoordinate& coord) {
  j = nlohmann::json::object();
  j["lat"] = coord.lat;
  j["lon"] = coord.lon;
  if (coord.radius.has_value()) {
    j["radius"] = coord.radius.value();
  }
}

static void to_json(nlohmann::json& j, const CatProofOfPossession& por) {
  j = nlohmann::json::object();
  j["probability"] = por.probability;
  j["identifier_b64"] = bytes_to_b64(por.identifier);
  if (por.expiry.has_value()) {
    j["expiry"] = por.expiry.value();
  }
}

static const char* nipKindName(CatNipEntry::Kind k) {
  switch (k) {
    case CatNipEntry::Kind::Address:
      return "address";
    case CatNipEntry::Kind::Prefix:
      return "prefix";
    case CatNipEntry::Kind::Asn:
      return "asn";
    case CatNipEntry::Kind::AsnRange:
      return "asn_range";
  }
  return "address";
}

static void to_json(nlohmann::json& j, const CatNipEntry& entry) {
  j = nlohmann::json::object();
  j["kind"] = nipKindName(entry.kind);
  switch (entry.kind) {
    case CatNipEntry::Kind::Prefix:
      j["prefix_len"] = entry.prefix_len;
      [[fallthrough]];
    case CatNipEntry::Kind::Address:
      j["tag"] = entry.tag;
      j["value_b64"] = bytes_to_b64(entry.value);
      break;
    case CatNipEntry::Kind::Asn:
      j["asn"] = entry.asn_lo;
      break;
    case CatNipEntry::Kind::AsnRange:
      j["asn_lo"] = entry.asn_lo;
      j["asn_hi"] = entry.asn_hi;
      break;
  }
}

// Strict: a `catnip` entry that cannot be represented exactly is an error,
// never a silently different (narrower or broader) restriction.
static CatNipEntry catNipFromJson(const nlohmann::json& e) {
  auto bad = [](const char* why) -> InvalidClaimValueError {
    return InvalidClaimValueError(std::string("JSON 'catnip' entry: ") + why);
  };
  if (!e.is_object() || !e.contains("kind") || !e["kind"].is_string()) {
    throw bad("missing kind");
  }
  const auto kind = e["kind"].get<std::string>();
  auto u32 = [&](const char* name) {
    if (!e.contains(name) || !e[name].is_number_unsigned() ||
        e[name].get<uint64_t>() > 0xFFFFFFFFull) {
      throw bad("ASN must be a 32-bit unsigned number");
    }
    return static_cast<uint32_t>(e[name].get<uint64_t>());
  };
  if (kind == "asn") return CatNipEntry::asn(u32("asn"));
  if (kind == "asn_range") {
    const uint32_t lo = u32("asn_lo");
    const uint32_t hi = u32("asn_hi");
    if (lo > hi) throw bad("empty ASN range");
    return CatNipEntry::asnRange(lo, hi);
  }
  if (kind != "address" && kind != "prefix") throw bad("unknown kind");
  if (!e.contains("tag") || !e["tag"].is_number_unsigned() ||
      !e.contains("value_b64") || !e["value_b64"].is_string()) {
    throw bad("IP entry needs tag and value_b64");
  }
  const auto tag = e["tag"].get<uint64_t>();
  const size_t width = tag == kRfc9164IPv4Tag   ? kRfc9164IPv4Bytes
                       : tag == kRfc9164IPv6Tag ? kRfc9164IPv6Bytes
                                                : 0;
  auto value = b64_to_bytes(e["value_b64"].get<std::string>());
  if (width == 0 || value.size() != width) throw bad("address size or tag");
  if (kind == "address") return CatNipEntry{tag, std::move(value)};
  if (!e.contains("prefix_len") || !e["prefix_len"].is_number_unsigned() ||
      e["prefix_len"].get<uint64_t>() > width * 8) {
    throw bad("prefix_len out of range");
  }
  const auto len = static_cast<uint8_t>(e["prefix_len"].get<uint64_t>());
  for (size_t bit = len; bit < width * 8; ++bit) {
    if (value[bit / 8] & (0x80u >> (bit % 8))) {
      throw bad("bits set past the prefix length");
    }
  }
  return CatNipEntry::prefix(tag, std::move(value), len);
}

static void to_json(nlohmann::json& j, const GeoAltitude& alt) {
  j = nlohmann::json::object();
  j["altitude"] = alt.altitude;
  if (alt.deviation.has_value()) {
    j["deviation"] = alt.deviation.value();
  }
}

static void to_json(nlohmann::json& j, const CatUriMatchMap& map) {
  j = nlohmann::json::object();
  for (const auto& [component, match] : map.components) {
    j[std::to_string(component)] = component_match_to_json(match);
  }
}

static void to_json(nlohmann::json& j, const CatHostHeaderMatchList& list) {
  j = nlohmann::json::array();
  for (const auto& entry : list.entries) {
    nlohmann::json e = nlohmann::json::object();
    e["name"] = entry.name;
    e["match"] = component_match_to_json(entry.match);
    j.push_back(std::move(e));
  }
}

static void to_json(nlohmann::json& j, const GeohashClaimValue& gh) {
  if (gh.isString()) {
    j = gh.asString();
  } else {
    j = gh.asArray();
  }
}

static void to_json(nlohmann::json& j, const CatIfData& d) {
  if (d.isString()) {
    j = d.asString();
  } else {
    j = d.asArray();
  }
}

static void to_json(nlohmann::json& j, const CatConfirmation& cnf) {
  j = nlohmann::json::object();
  if (cnf.ckt.has_value()) {
    j["ckt_b64"] = bytes_to_b64(cnf.ckt.value());
  }
  if (cnf.jkt.has_value()) {
    j["jkt_b64"] = bytes_to_b64(cnf.jkt.value());
  }
  if (cnf.kid.has_value()) {
    j["kid_b64"] = bytes_to_b64(cnf.kid.value());
  }
  if (cnf.cose_key.has_value()) {
    j["cose_key_b64"] = bytes_to_b64(cnf.cose_key.value());
  }
}

static void to_json(nlohmann::json& j, const CatDpopSettings& dp) {
  j = nlohmann::json::object();
  if (dp.window_seconds.has_value()) {
    j["window_seconds"] = dp.window_seconds.value();
  }
  if (dp.honor_jti.has_value()) {
    j["honor_jti"] = dp.honor_jti.value();
  }
  if (dp.raw.has_value()) {
    j["raw_b64"] = bytes_to_b64(dp.raw.value());
  }
}

static void to_json(nlohmann::json& j, const CatRequestDirective& d) {
  j = nlohmann::json::object();
  j["raw_b64"] = bytes_to_b64(d.raw);
}

void to_json(nlohmann::json& j, const CatClaims& claims) {
  j = nlohmann::json::object();

  if (claims.catv.has_value()) {
    j["catv"] = claims.catv.value();
  }
  if (claims.catu.has_value()) {
    to_json(j["catu"], claims.catu.value());
  }
  if (claims.catreplay.has_value()) {
    j["catreplay"] = static_cast<uint32_t>(claims.catreplay.value());
  }
  if (claims.catpor.has_value()) {
    to_json(j["catpor"], claims.catpor.value());
  }
  if (claims.catgeocoord.has_value()) {
    auto zones = nlohmann::json::array();
    for (const auto& z : claims.catgeocoord.value()) {
      nlohmann::json zj;
      to_json(zj, z);
      zones.push_back(std::move(zj));
    }
    j["catgeocoord"] = std::move(zones);
  }
  if (claims.geohash.has_value()) {
    to_json(j["geohash"], claims.geohash.value());
  }
  if (claims.catgeoalt.has_value()) {
    to_json(j["catgeoalt"], claims.catgeoalt.value());
  }
  if (claims.catnip.has_value()) {
    auto arr = nlohmann::json::array();
    for (const auto& entry : claims.catnip.value()) {
      nlohmann::json e;
      to_json(e, entry);
      arr.push_back(std::move(e));
    }
    j["catnip"] = std::move(arr);
  }
  if (claims.catm.has_value()) {
    j["catm"] = claims.catm.value();
  }
  if (claims.catalpn.has_value()) {
    auto arr = nlohmann::json::array();
    for (const auto& proto : claims.catalpn.value()) {
      arr.push_back(bytes_to_b64(proto));
    }
    j["catalpn"] = std::move(arr);
  }
  if (claims.cath.has_value()) {
    to_json(j["cath"], claims.cath.value());
  }
  if (claims.catgeoiso3166.has_value()) {
    j["catgeoiso3166"] = claims.catgeoiso3166.value();
  }
  if (claims.cattpk.has_value()) {
    j["cattpk_b64"] = bytes_to_b64(claims.cattpk.value());
  }
}

void to_json(nlohmann::json& j, const InformationalClaims& claims) {
  j = nlohmann::json::object();

  if (claims.sub.has_value()) {
    j["sub"] = claims.sub.value();
  }
  if (claims.iat.has_value()) {
    j["iat"] = claims.iat.value();
  }
  if (claims.catifdata.has_value()) {
    to_json(j["catifdata"], claims.catifdata.value());
  }
}

void to_json(nlohmann::json& j, const DpopClaims& claims) {
  j = nlohmann::json::object();

  if (claims.cnf.has_value()) {
    to_json(j["cnf"], claims.cnf.value());
  }
  if (claims.catdpop.has_value()) {
    to_json(j["catdpop"], claims.catdpop.value());
  }
}

void to_json(nlohmann::json& j, const RequestClaims& claims) {
  j = nlohmann::json::object();

  if (claims.catif.has_value()) {
    to_json(j["catif"], claims.catif.value());
  }
  if (claims.catr.has_value()) {
    to_json(j["catr"], claims.catr.value());
  }
}

// Namespace fields and track names are bytes, but usually readable text.
// Returns the pattern as text when it is well-formed UTF-8 without control
// characters, so JSON readers need not decode pattern_b64 to see it.
static std::optional<std::string> printable_utf8(
    const std::vector<uint8_t>& bytes) {
  if (!internal::isValidUtf8(bytes)) return std::nullopt;
  for (const uint8_t b : bytes) {
    if (b < 0x20 || b == 0x7f) return std::nullopt;
  }
  return std::string(bytes.begin(), bytes.end());
}

void to_json(nlohmann::json& j, const MoqtBinaryMatch& match) {
  j = nlohmann::json::object();
  j["type"] = match.type() == BinaryMatchType::EXACT    ? "exact"
              : match.type() == BinaryMatchType::PREFIX ? "prefix"
                                                        : "suffix";
  j["pattern_b64"] = bytes_to_b64(match.pattern());
  if (const auto text = printable_utf8(match.pattern())) {
    j["pattern_utf8"] = *text;
  }
}

void to_json(nlohmann::json& j, const MoqtScope& scope) {
  j = nlohmann::json::object();
  j["actions"] = scope.actions();
  if (scope.namespaceMatch()) {
    auto fields = nlohmann::json::array();
    for (const auto& f : scope.namespaceMatch()->fields()) {
      nlohmann::json fj;
      to_json(fj, f);
      fields.push_back(std::move(fj));
    }
    j["namespace"] = {{"fields", std::move(fields)},
                      {"exact_length", scope.namespaceMatch()->exactLength()}};
  }
  if (scope.trackMatch()) {
    to_json(j["track"], *scope.trackMatch());
  }
}

void to_json(nlohmann::json& j, const MoqtClaims& claims) {
  j = nlohmann::json::object();
  auto scopes = nlohmann::json::array();
  for (const auto& scope : claims.getScopes()) {
    nlohmann::json sj;
    to_json(sj, scope);
    scopes.push_back(std::move(sj));
  }
  j["scopes"] = std::move(scopes);
}

void to_json(nlohmann::json& j, const ExtendedCatClaims& claims) {
  j = nlohmann::json::object();
  if (claims.hasMoqtClaims()) {
    to_json(j["moqt"], *claims.getMoqtClaimsReadOnly());
  }
  if (claims.moqt_reval.has_value()) {
    j["moqt_reval_ms"] = claims.moqt_reval->count();
  }
}

void to_json(nlohmann::json& j, const ClaimSet& claimSet) {
  j = nlohmann::json::object();

  if (claimSet.hasToken()) {
    j["type"] = "token";
    to_json(j["content"], *claimSet.token);
  } else if (claimSet.orComposite) {
    j["type"] = "or_composite";
    to_json(j["content"], *claimSet.orComposite);
  } else if (claimSet.andComposite) {
    j["type"] = "and_composite";
    to_json(j["content"], *claimSet.andComposite);
  } else if (claimSet.norComposite) {
    j["type"] = "nor_composite";
    to_json(j["content"], *claimSet.norComposite);
  } else {
    j["type"] = "empty";
    j["content"] = nullptr;
  }
}

void to_json(nlohmann::json& j, const OrClaim& orClaim) {
  j = nlohmann::json::object();
  j["operator"] = "OR";
  j["depth"] = orClaim.getDepth();

  auto claims_array = nlohmann::json::array();
  for (const auto& claim : orClaim.claims) {
    nlohmann::json claim_json;
    to_json(claim_json, claim);
    claims_array.push_back(claim_json);
  }
  j["claims"] = claims_array;
}

void to_json(nlohmann::json& j, const AndClaim& andClaim) {
  j = nlohmann::json::object();
  j["operator"] = "AND";
  j["depth"] = andClaim.getDepth();

  auto claims_array = nlohmann::json::array();
  for (const auto& claim : andClaim.claims) {
    nlohmann::json claim_json;
    to_json(claim_json, claim);
    claims_array.push_back(claim_json);
  }
  j["claims"] = claims_array;
}

void to_json(nlohmann::json& j, const NorClaim& norClaim) {
  j = nlohmann::json::object();
  j["operator"] = "NOR";
  j["depth"] = norClaim.getDepth();

  auto claims_array = nlohmann::json::array();
  for (const auto& claim : norClaim.claims) {
    nlohmann::json claim_json;
    to_json(claim_json, claim);
    claims_array.push_back(claim_json);
  }
  j["claims"] = claims_array;
}

void to_json(nlohmann::json& j, const CompositeClaims& claims) {
  j = nlohmann::json::object();

  if (claims.orClaim.has_value() && claims.orClaim.value()) {
    to_json(j["or"], *claims.orClaim.value());
  }

  if (claims.andClaim.has_value() && claims.andClaim.value()) {
    to_json(j["and"], *claims.andClaim.value());
  }

  if (claims.norClaim.has_value() && claims.norClaim.value()) {
    to_json(j["nor"], *claims.norClaim.value());
  }
}

void to_json(nlohmann::json& j, const CatToken& token) {
  j = nlohmann::json::object();

  // Add core claims if they have any values
  nlohmann::json core_json;
  to_json(core_json, token.core);
  if (!core_json.empty()) {
    j["core"] = core_json;
  }

  // Add CAT claims if they have any values
  nlohmann::json cat_json;
  to_json(cat_json, token.cat);
  if (!cat_json.empty()) {
    j["cat"] = cat_json;
  }

  // Add informational claims if they have any values
  nlohmann::json info_json;
  to_json(info_json, token.informational);
  if (!info_json.empty()) {
    j["informational"] = info_json;
  }

  // Add DPoP claims if they have any values
  nlohmann::json dpop_json;
  to_json(dpop_json, token.dpop);
  if (!dpop_json.empty()) {
    j["dpop"] = dpop_json;
  }

  // Add request claims if they have any values
  nlohmann::json request_json;
  to_json(request_json, token.request);
  if (!request_json.empty()) {
    j["request"] = request_json;
  }

  // Add extended claims if they have any values
  nlohmann::json extended_json;
  to_json(extended_json, token.extended);
  if (!extended_json.empty()) {
    j["extended"] = extended_json;
  }

  // Add composite claims if they have any values
  nlohmann::json composite_json;
  to_json(composite_json, token.composite);
  if (!composite_json.empty()) {
    j["composite"] = composite_json;
  }

  // Add custom claims if any exist
  if (!token.custom.empty()) {
    j["custom"] = token.custom;
  }
}

std::string to_pretty_json(const CatToken& token, int indent) {
  nlohmann::json j;
  to_json(j, token);
  return j.dump(indent);
}

std::string to_compact_json(const CatToken& token) {
  nlohmann::json j;
  to_json(j, token);
  return j.dump();
}

void from_json(const nlohmann::json& j, CatToken& token) {
  // Clear the token first
  token = CatToken{};

  // Parse core claims
  if (j.contains("core") && j["core"].is_object()) {
    const auto& core_json = j["core"];
    if (core_json.contains("iss") && core_json["iss"].is_string()) {
      token.core.iss = core_json["iss"].get<std::string>();
    }
    if (core_json.contains("aud") && core_json["aud"].is_array()) {
      token.core.aud = core_json["aud"].get<std::vector<std::string>>();
    }
    if (core_json.contains("exp") && core_json["exp"].is_number()) {
      token.core.exp = core_json["exp"].get<int64_t>();
    }
    if (core_json.contains("nbf") && core_json["nbf"].is_number()) {
      token.core.nbf = core_json["nbf"].get<int64_t>();
    }
    if (core_json.contains("cti_b64") && core_json["cti_b64"].is_string()) {
      token.core.cti = b64_to_bytes(core_json["cti_b64"].get<std::string>());
    }
  }

  // Parse CAT claims
  if (j.contains("cat") && j["cat"].is_object()) {
    const auto& cat_json = j["cat"];
    if (cat_json.contains("catv") && cat_json["catv"].is_number_unsigned()) {
      token.cat.catv = cat_json["catv"].get<uint32_t>();
    }
    if (cat_json.contains("catu") && cat_json["catu"].is_object()) {
      CatUriMatchMap m;
      for (auto it = cat_json["catu"].begin(); it != cat_json["catu"].end();
           ++it) {
        try {
          int64_t component = std::stoll(it.key());
          m.components[component] = component_match_from_json(it.value());
        } catch (const std::exception&) {
          // Skip malformed entries
        }
      }
      token.cat.catu = std::move(m);
    }
    if (cat_json.contains("catreplay") &&
        cat_json["catreplay"].is_number_unsigned()) {
      token.cat.catreplay =
          static_cast<CatReplayMode>(cat_json["catreplay"].get<uint32_t>());
    }
    if (cat_json.contains("catpor") && cat_json["catpor"].is_object()) {
      CatProofOfPossession por;
      const auto& p = cat_json["catpor"];
      if (p.contains("probability") && p["probability"].is_number()) {
        por.probability = p["probability"].get<double>();
      }
      if (p.contains("identifier_b64") && p["identifier_b64"].is_string()) {
        por.identifier = b64_to_bytes(p["identifier_b64"].get<std::string>());
      }
      if (p.contains("expiry") && p["expiry"].is_number()) {
        por.expiry = p["expiry"].get<int64_t>();
      }
      token.cat.catpor = std::move(por);
    }
    if (cat_json.contains("catgeocoord")) {
      // A zone list; a single zone object is accepted for older documents.
      // An invalid zone is an error, never a silently dropped restriction.
      const auto& gj = cat_json["catgeocoord"];
      const auto zones = gj.is_array() ? gj : nlohmann::json::array({gj});
      std::vector<GeoCoordinate> list;
      for (const auto& z : zones) {
        if (!z.is_object() || !z.contains("lat") || !z["lat"].is_number() ||
            !z.contains("lon") || !z["lon"].is_number()) {
          throw InvalidClaimValueError(
              "JSON 'catgeocoord' zone needs lat and lon");
        }
        std::optional<double> radius;
        if (z.contains("radius")) {
          if (!z["radius"].is_number()) {
            throw InvalidClaimValueError(
                "JSON 'catgeocoord' radius must be a number");
          }
          radius = z["radius"].get<double>();
        }
        auto coord = GeoCoordinate::createSafe(z["lat"].get<double>(),
                                               z["lon"].get<double>(), radius);
        if (!coord)
          throw InvalidClaimValueError("JSON 'catgeocoord' out of range");
        list.push_back(*coord);
      }
      if (list.empty()) {
        throw InvalidClaimValueError("JSON 'catgeocoord' has no zones");
      }
      token.cat.catgeocoord = std::move(list);
    }
    if (cat_json.contains("geohash")) {
      const auto& g = cat_json["geohash"];
      if (g.is_string()) {
        token.cat.geohash = GeohashClaimValue(g.get<std::string>());
      } else if (g.is_array()) {
        token.cat.geohash =
            GeohashClaimValue(g.get<std::vector<std::string>>());
      }
    }
    if (cat_json.contains("catgeoalt") && cat_json["catgeoalt"].is_object()) {
      const auto& a = cat_json["catgeoalt"];
      GeoAltitude alt;
      if (a.contains("altitude") && a["altitude"].is_number()) {
        alt.altitude = a["altitude"].get<int32_t>();
      }
      if (a.contains("deviation") && a["deviation"].is_number()) {
        alt.deviation = a["deviation"].get<int32_t>();
      }
      token.cat.catgeoalt = alt;
    }
    if (cat_json.contains("catnip") && cat_json["catnip"].is_array()) {
      std::vector<CatNipEntry> entries;
      for (const auto& e : cat_json["catnip"]) {
        entries.push_back(catNipFromJson(e));
      }
      token.cat.catnip = std::move(entries);
    }
    if (cat_json.contains("catm") && cat_json["catm"].is_array()) {
      token.cat.catm = cat_json["catm"].get<std::vector<std::string>>();
    }
    if (cat_json.contains("catalpn") && cat_json["catalpn"].is_array()) {
      std::vector<std::vector<uint8_t>> protocols;
      for (const auto& p : cat_json["catalpn"]) {
        if (p.is_string()) {
          protocols.push_back(b64_to_bytes(p.get<std::string>()));
        }
      }
      token.cat.catalpn = std::move(protocols);
    }
    if (cat_json.contains("cath") && cat_json["cath"].is_array()) {
      CatHostHeaderMatchList list;
      for (const auto& e : cat_json["cath"]) {
        CatHeaderMatch entry;
        if (e.contains("name") && e["name"].is_string()) {
          entry.name = e["name"].get<std::string>();
        }
        if (e.contains("match") && e["match"].is_object()) {
          entry.match = component_match_from_json(e["match"]);
        }
        list.entries.push_back(std::move(entry));
      }
      token.cat.cath = std::move(list);
    }
    if (cat_json.contains("catgeoiso3166") &&
        cat_json["catgeoiso3166"].is_array()) {
      token.cat.catgeoiso3166 =
          cat_json["catgeoiso3166"].get<std::vector<std::string>>();
    }
    if (cat_json.contains("cattpk_b64") && cat_json["cattpk_b64"].is_string()) {
      token.cat.cattpk =
          b64_to_bytes(cat_json["cattpk_b64"].get<std::string>());
    }
  }

  // Parse informational claims
  if (j.contains("informational") && j["informational"].is_object()) {
    const auto& info_json = j["informational"];
    if (info_json.contains("sub") && info_json["sub"].is_string()) {
      token.informational.sub = info_json["sub"].get<std::string>();
    }
    if (info_json.contains("iat") && info_json["iat"].is_number()) {
      token.informational.iat = info_json["iat"].get<int64_t>();
    }
    if (info_json.contains("catifdata")) {
      const auto& d = info_json["catifdata"];
      if (d.is_string()) {
        token.informational.catifdata = CatIfData(d.get<std::string>());
      } else if (d.is_array()) {
        token.informational.catifdata =
            CatIfData(d.get<std::vector<std::string>>());
      }
    }
  }

  // Parse DPoP claims
  if (j.contains("dpop") && j["dpop"].is_object()) {
    const auto& dpop_json = j["dpop"];
    if (dpop_json.contains("cnf") && dpop_json["cnf"].is_object()) {
      const auto& c = dpop_json["cnf"];
      CatConfirmation cnf;
      for (auto [field, name] :
           {std::pair{&cnf.ckt, "ckt_b64"}, std::pair{&cnf.jkt, "jkt_b64"},
            std::pair{&cnf.kid, "kid_b64"},
            std::pair{&cnf.cose_key, "cose_key_b64"}}) {
        if (c.contains(name) && c[name].is_string()) {
          *field = b64_to_bytes(c[name].get<std::string>());
        }
      }
      token.dpop.cnf = std::move(cnf);
    }
    if (dpop_json.contains("catdpop") && dpop_json["catdpop"].is_object()) {
      const auto& d = dpop_json["catdpop"];
      CatDpopSettings dp;
      if (d.contains("window_seconds") && d["window_seconds"].is_number()) {
        dp.window_seconds = d["window_seconds"].get<int64_t>();
      }
      if (d.contains("honor_jti") && d["honor_jti"].is_boolean()) {
        dp.honor_jti = d["honor_jti"].get<bool>();
      }
      if (d.contains("raw_b64") && d["raw_b64"].is_string()) {
        dp.raw = b64_to_bytes(d["raw_b64"].get<std::string>());
      }
      token.dpop.catdpop = std::move(dp);
    }
  }

  // Parse request claims
  if (j.contains("request") && j["request"].is_object()) {
    const auto& request_json = j["request"];
    if (request_json.contains("catif") && request_json["catif"].is_object()) {
      const auto& c = request_json["catif"];
      CatRequestDirective d;
      if (c.contains("raw_b64") && c["raw_b64"].is_string()) {
        d.raw = b64_to_bytes(c["raw_b64"].get<std::string>());
      }
      token.request.catif = std::move(d);
    }
    if (request_json.contains("catr") && request_json["catr"].is_object()) {
      const auto& c = request_json["catr"];
      CatRequestDirective d;
      if (c.contains("raw_b64") && c["raw_b64"].is_string()) {
        d.raw = b64_to_bytes(c["raw_b64"].get<std::string>());
      }
      token.request.catr = std::move(d);
    }
  }

  // Parse custom claims
  if (j.contains("custom") && j["custom"].is_array()) {
    for (const auto& custom_pair : j["custom"]) {
      if (custom_pair.is_array() && custom_pair.size() == 2) {
        int64_t key = custom_pair[0];
        std::string value = custom_pair[1];
        token.custom[key] = value;
      }
    }
  }

  // Note: Extended claims (MOQT) and composite claims parsing would require
  // more complex logic and is intentionally simplified for this example
  // In a production implementation, you'd want full bidirectional parsing
}

std::string to_base64_json(const CatToken& token, bool pretty, int indent) {
  std::string json_str =
      pretty ? to_pretty_json(token, indent) : to_compact_json(token);
  return base64_utils::json_to_base64(json_str);
}

CatToken from_base64_json(const std::string& base64_json) {
  if (!base64_utils::is_valid_base64(base64_json)) {
    throw std::invalid_argument("Invalid base64 format");
  }

  std::string json_str = base64_utils::base64_to_json(base64_json);

  nlohmann::json j = nlohmann::json::parse(json_str);

  CatToken token;
  from_json(j, token);
  return token;
}

namespace base64_utils {

std::string json_to_base64(const std::string& json_string) {
  // Convert string to vector<uint8_t> for base64 encoding
  std::vector<uint8_t> data(json_string.begin(), json_string.end());
  return base64UrlEncode(data);
}

std::string base64_to_json(const std::string& base64_string) {
  try {
    // Decode base64 to vector<uint8_t>
    std::vector<uint8_t> decoded_data = base64UrlDecode(base64_string);
    // Convert back to string
    return std::string(decoded_data.begin(), decoded_data.end());
  } catch (const std::exception& e) {
    throw std::invalid_argument("Failed to decode base64: " +
                                std::string(e.what()));
  }
}

bool is_valid_base64(const std::string& base64_string) {
  if (base64_string.empty()) {
    return false;
  }

  // Use the actual base64UrlDecode function to validate
  try {
    base64UrlDecode(base64_string);
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

}  // namespace base64_utils

}  // namespace json_serialization
}  // namespace catapult
