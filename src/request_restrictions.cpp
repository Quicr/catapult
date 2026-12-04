#include "catapult/internal/request_restrictions.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>
#include <optional>

#include "catapult/error.hpp"
#include "catapult/uri.hpp"

namespace catapult::internal {

namespace {

struct ClientAddress {
  uint64_t tag = 0;  // kRfc9164IPv4Tag or kRfc9164IPv6Tag
  std::array<uint8_t, 16> bytes{};
  size_t len = 0;
};

// Parse the printable client address. IPv4-mapped IPv6 (::ffff:a.b.c.d) is
// treated as the IPv4 address so v4 restrictions apply to dual-stack peers.
std::optional<ClientAddress> parseClientIp(std::string_view text) {
  char buf[64];
  if (text.empty() || text.size() >= sizeof(buf)) return std::nullopt;
  std::memcpy(buf, text.data(), text.size());
  buf[text.size()] = '\0';
  ClientAddress a;
  if (inet_pton(AF_INET, buf, a.bytes.data()) == 1) {
    a.tag = kRfc9164IPv4Tag;
    a.len = 4;
    return a;
  }
  if (inet_pton(AF_INET6, buf, a.bytes.data()) == 1) {
    static constexpr uint8_t kMapped[12] = {0, 0, 0, 0, 0,    0,
                                            0, 0, 0, 0, 0xff, 0xff};
    if (std::memcmp(a.bytes.data(), kMapped, sizeof(kMapped)) == 0) {
      std::memmove(a.bytes.data(), a.bytes.data() + 12, 4);
      a.tag = kRfc9164IPv4Tag;
      a.len = 4;
      return a;
    }
    a.tag = kRfc9164IPv6Tag;
    a.len = 16;
    return a;
  }
  return std::nullopt;
}

bool prefixMatches(const CatNipEntry& e, const ClientAddress& a) {
  if (e.tag != a.tag || e.value.size() != a.len) return false;
  const size_t full = e.prefix_len / 8;
  if (std::memcmp(e.value.data(), a.bytes.data(), full) != 0) return false;
  const unsigned rem = e.prefix_len % 8;
  if (rem == 0) return true;
  const auto mask = static_cast<uint8_t>(0xFF << (8 - rem));
  return (e.value[full] & mask) == (a.bytes[full] & mask);
}

bool catnipSatisfied(const std::vector<CatNipEntry>& nips,
                     const PolicyContext& ctx) {
  std::optional<ClientAddress> addr;
  if (ctx.client_ip) {
    addr = parseClientIp(*ctx.client_ip);
    if (!addr) {
      throw InvalidClaimValueError("policy context: client_ip is not an IP");
    }
  }
  bool needs_ip = false;
  bool needs_asn = false;
  for (const auto& e : nips) {
    switch (e.kind) {
      case CatNipEntry::Kind::Address:
      case CatNipEntry::Kind::Prefix: {
        if (!addr) {
          needs_ip = true;
          continue;
        }
        const bool hit =
            e.kind == CatNipEntry::Kind::Address
                ? (e.tag == addr->tag && e.value.size() == addr->len &&
                   std::memcmp(e.value.data(), addr->bytes.data(), addr->len) ==
                       0)
                : prefixMatches(e, *addr);
        if (hit) return true;
        break;
      }
      case CatNipEntry::Kind::Asn:
      case CatNipEntry::Kind::AsnRange:
        if (!ctx.client_asn) {
          needs_asn = true;
          continue;
        }
        if (*ctx.client_asn >= e.asn_lo && *ctx.client_asn <= e.asn_hi) {
          return true;
        }
        break;
    }
  }
  // Nothing matched. If an entry could not be evaluated, the answer is
  // unknown rather than "no": surface the missing fact.
  if (needs_ip) {
    throw MissingRequiredClaimError("policy context: client_ip (catnip)");
  }
  if (needs_asn) {
    throw MissingRequiredClaimError("policy context: client_asn (catnip)");
  }
  return false;
}

bool equalBytes(const std::vector<uint8_t>& a, std::span<const uint8_t> b) {
  return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

bool iequals(std::string_view a, std::string_view b) {
  return a.size() == b.size() &&
         std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
           return std::tolower(static_cast<unsigned char>(x)) ==
                  std::tolower(static_cast<unsigned char>(y));
         });
}

// Great-circle distance in metres (haversine, mean Earth radius).
double distanceMetres(double lat1, double lon1, double lat2, double lon2) {
  constexpr double kEarthRadius = 6371008.8;
  constexpr double kRad = 3.14159265358979323846 / 180.0;
  const double dlat = (lat2 - lat1) * kRad;
  const double dlon = (lon2 - lon1) * kRad;
  const double h = std::sin(dlat / 2) * std::sin(dlat / 2) +
                   std::cos(lat1 * kRad) * std::cos(lat2 * kRad) *
                       std::sin(dlon / 2) * std::sin(dlon / 2);
  return 2 * kEarthRadius * std::asin(std::min(1.0, std::sqrt(h)));
}

template <typename T>
const T& need(const std::optional<T>& fact, const char* name) {
  if (!fact) {
    throw MissingRequiredClaimError(std::string("policy context: ") + name);
  }
  return *fact;
}

}  // namespace

bool requestRestrictionsSatisfied(const CatToken& t, const PolicyContext& ctx,
                                  std::string& failed_claim) {
  const auto& c = t.cat;
  auto fail = [&](const char* claim) {
    failed_claim = claim;
    return false;
  };
  // A present but empty restriction matches nothing; it never means "no
  // restriction". The decoder already rejects these; this covers tokens
  // built in memory.
  if (c.catnip && c.catnip->empty()) return fail("catnip");
  if (c.catalpn && c.catalpn->empty()) return fail("catalpn");
  if (c.catm && c.catm->empty()) return fail("catm");
  if (c.catu && c.catu->empty()) return fail("catu");
  if (c.cath && c.cath->empty()) return fail("cath");
  if (c.catgeocoord && c.catgeocoord->empty()) return fail("catgeocoord");
  if (c.catnip && !catnipSatisfied(*c.catnip, ctx)) {
    return fail("catnip");
  }
  if (c.cattpk) {
    const auto tp = need(ctx.tls_key_thumbprint, "tls_key_thumbprint (cattpk)");
    if (!equalBytes(*c.cattpk, tp)) return fail("cattpk");
  }
  if (c.catalpn) {
    const auto alpn = need(ctx.alpn, "alpn (catalpn)");
    if (std::none_of(c.catalpn->begin(), c.catalpn->end(),
                     [&](const auto& p) { return equalBytes(p, alpn); })) {
      return fail("catalpn");
    }
  }
  if (c.catm) {
    const auto method = need(ctx.request_method, "request_method (catm)");
    if (std::none_of(c.catm->begin(), c.catm->end(),
                     [&](const std::string& m) { return m == method; })) {
      return fail("catm");
    }
  }
  if (c.catu) {
    const auto uri = need(ctx.request_uri, "request_uri (catu)");
    if (!matchesCatu(*c.catu, uri)) return fail("catu");
  }
  if (c.cath) {
    const auto headers = need(ctx.request_headers, "request_headers (cath)");
    for (const auto& want : c.cath->entries) {
      // Every entry must hold; a missing header does not match.
      const bool ok =
          std::any_of(headers.begin(), headers.end(), [&](const auto& h) {
            return iequals(h.first, want.name) &&
                   matchesUriComponent(want.match, h.second);
          });
      if (!ok) return fail("cath");
    }
  }
  if (c.catgeocoord) {
    const auto& at = need(ctx.client_location, "client_location (catgeocoord)");
    if (!std::isfinite(at.lat) || !std::isfinite(at.lon)) {
      return fail("catgeocoord");
    }
    const bool inside = std::any_of(
        c.catgeocoord->begin(), c.catgeocoord->end(), [&](const auto& g) {
          return distanceMetres(g.lat, g.lon, at.lat, at.lon) <=
                 g.radius.value_or(0.0);
        });
    if (!inside) return fail("catgeocoord");
  }
  return true;
}

}  // namespace catapult::internal
