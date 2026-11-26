#pragma once

// Native enforcement of CAT request-restriction claims (CTA-5007-B):
// `catnip`, `cattpk`, `catalpn`, `catm`, `catu`, `cath`, `catgeocoord`.
// Each claim is decided from a fact the relay places in `PolicyContext`.

#include <string>

#include "catapult/authorization_policy.hpp"
#include "catapult/token.hpp"

namespace catapult::internal {

/// Returns true when every restriction claim in `claims` is satisfied by the
/// request. On false, `failed_claim` names the first claim that did not
/// match. Throws `MissingRequiredClaimError` when a claim is present but the
/// fact needed to decide it is not in `ctx`.
bool requestRestrictionsSatisfied(const CatToken& claims,
                                  const PolicyContext& ctx,
                                  std::string& failed_claim);

}  // namespace catapult::internal
