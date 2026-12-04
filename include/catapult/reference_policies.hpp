/**
 * @file reference_policies.hpp
 * @brief Reference `AuthorizationPolicyHook` implementations shipped with
 *        the catapult library.
 *
 * `authorization_policy.hpp` defines the seam; this header ships two
 * concrete building blocks that are useful in production integrations
 * and give operators a starting point rather than forcing them to write
 * the wiring from scratch.
 *
 *   - `IpAllowlistPolicy` — an IP gate: it accepts a claim only when
 *     `ctx.client_ip` is inside one of the operator-supplied IPv4/IPv6
 *     CIDR blocks *and* the `next` policy it wraps accepts the claim.
 *     Without a `next` policy it rejects every claim, since it evaluates
 *     none of them itself.
 *
 *   DPoP (`cnf` / `catdpop`) is enforced natively by `CatTokenValidator`
 *   with a `DpopProofValidator`; no policy is needed for it.
 *
 * The classes are `final` and internally use only immutable state
 * after construction — safe to share across every worker thread of a
 * relay's dispatch pool without external synchronisation.
 *
 * @note No class here fully replaces a hand-rolled deployment-specific
 *   policy. They are the pieces every deployment needs; the hard part
 *   — a block-list feed, a geo lookup, a rich `catif`/`catr` policy —
 *   remains operator responsibility.
 */

#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "authorization_policy.hpp"
#include "dpop.hpp"

namespace catapult {

// --------------------------------------------------------------------------
// IP allowlist
// --------------------------------------------------------------------------

/**
 * @brief Parsed CIDR entry. Public so callers who want to introspect an
 *        `IpAllowlistPolicy`'s configured entries (metrics, admin
 *        endpoints) can do so without stringifying and re-parsing.
 */
struct IpAllowlistEntry {
  bool is_v6 = false;
  uint8_t bytes[16] = {};   ///< network-order prefix bytes; unused bytes zero
  uint8_t prefix_bits = 0;  ///< 0..32 for v4, 0..128 for v6
};

/**
 * @brief Reference policy that admits a request only when
 *        `ctx.client_ip` falls inside one of the configured
 *        IPv4/IPv6 CIDR blocks (or matches a bare-host entry).
 *
 * ## Wire format for entries
 *
 * Each entry passed to the constructor is one of:
 *   - IPv4 address (`10.1.2.3`) — treated as `/32`.
 *   - IPv4 CIDR (`10.0.0.0/8`).
 *   - IPv6 address (`2001:db8::1`) — treated as `/128`.
 *   - IPv6 CIDR (`2001:db8::/32`).
 *
 * Parsing uses `inet_pton`; any entry that fails to parse causes the
 * constructor to throw `std::invalid_argument`. This is a
 * configuration-time failure, not a per-request one.
 *
 * ## Contract on the accept*() methods
 *
 * This policy is an IP gate; it evaluates none of the claims it is asked
 * about. Each `accept*()` returns true only when `client_ip` is on the
 * allowlist **and** the `next` policy accepts the claim. Without a `next`
 * policy every claim is rejected: approving a `catgeoiso3166` or `catpor`
 * claim on the strength of an IP match alone would silently replace the
 * claim's check with an unrelated one.
 *
 * ## `client_ip` handling
 *
 * If `ctx.client_ip` is `std::nullopt`, every `accept*()` method on
 * this policy returns `false`: absence of an IP under this policy is
 * a policy failure, not a permissive default. Callers who want to
 * short-circuit missing IPs earlier should set
 * `RequiredPolicyContextFields::client_ip = true` on the validator so
 * the missing field surfaces as `MissingRequiredClaimError`.
 */
class IpAllowlistPolicy final : public AuthorizationPolicyHook {
 public:
  /**
   * @brief Build the policy from a list of textual IPv4/IPv6 addresses
   *        or CIDR blocks. Throws `std::invalid_argument` on any
   *        malformed entry.
   */
  explicit IpAllowlistPolicy(const std::vector<std::string>& entries,
                             AuthorizationPolicyHook* next = nullptr);

  /**
   * @brief Test whether an address string (as it would appear on
   *        `PolicyContext::client_ip`) is inside the allowlist.
   *        Useful for host-side pre-filtering that wants to short-
   *        circuit before invoking the full validator.
   */
  [[nodiscard]] bool contains(std::string_view ip) const noexcept;

  /**
   * @brief Number of parsed entries. Exposed for host-side metrics /
   *        introspection.
   */
  [[nodiscard]] size_t size() const noexcept { return entries_.size(); }

  bool acceptProofOfPossession(const CatProofOfPossession&,
                               const PolicyContext& ctx) override;
  bool acceptRequestDirective(std::string_view, const CatRequestDirective&,
                              const PolicyContext& ctx) override;
  bool acceptGeoIso3166(const std::vector<std::string>&,
                        const PolicyContext& ctx) override;
  bool acceptGeohash(const GeohashClaimValue&,
                     const PolicyContext& ctx) override;
  bool acceptGeoAltitude(const GeoAltitude&, const PolicyContext& ctx) override;

 private:
  [[nodiscard]] bool matches(const PolicyContext& ctx) const noexcept;

  std::vector<IpAllowlistEntry> entries_;
  AuthorizationPolicyHook* next_;  ///< evaluates the claims; non-owning
};

// --------------------------------------------------------------------------
// Composition
// --------------------------------------------------------------------------

/**
 * @brief Compose two or more `AuthorizationPolicyHook` instances with
 *        AND-semantics: every `accept*()` returns `true` only if every
 *        composed policy returns `true`, evaluated left-to-right and
 *        short-circuiting on the first `false`.
 *
 * The chain does not own the composed policies. Every referenced hook
 * must outlive the `ChainedPolicy` that wraps it, and each of the
 * composed hooks must itself satisfy the concurrent-invocation
 * contract on `AuthorizationPolicyHook`.
 */
class ChainedPolicy final : public AuthorizationPolicyHook {
 public:
  explicit ChainedPolicy(std::vector<AuthorizationPolicyHook*> chain) noexcept
      : chain_(std::move(chain)) {}

  bool acceptProofOfPossession(const CatProofOfPossession& por,
                               const PolicyContext& ctx) override {
    for (auto* p : chain_)
      if (!p->acceptProofOfPossession(por, ctx)) return false;
    return true;
  }
  bool acceptRequestDirective(std::string_view name,
                              const CatRequestDirective& d,
                              const PolicyContext& ctx) override {
    for (auto* p : chain_)
      if (!p->acceptRequestDirective(name, d, ctx)) return false;
    return true;
  }
  bool acceptGeoIso3166(const std::vector<std::string>& codes,
                        const PolicyContext& ctx) override {
    for (auto* p : chain_)
      if (!p->acceptGeoIso3166(codes, ctx)) return false;
    return true;
  }
  bool acceptGeohash(const GeohashClaimValue& v,
                     const PolicyContext& ctx) override {
    for (auto* p : chain_)
      if (!p->acceptGeohash(v, ctx)) return false;
    return true;
  }
  bool acceptGeoAltitude(const GeoAltitude& v,
                         const PolicyContext& ctx) override {
    for (auto* p : chain_)
      if (!p->acceptGeoAltitude(v, ctx)) return false;
    return true;
  }

 private:
  std::vector<AuthorizationPolicyHook*> chain_;
};

}  // namespace catapult
