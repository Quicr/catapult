/**
 * @file cat_composite_impl.hpp
 * @brief Template method implementations for composite claims
 */

#pragma once

namespace catapult {

// Template method definition for TypedCompositeClaim
template <CompositeOperator Op>
  requires(is_valid_operator<Op>())
template <typename Validator>
CompositeVerdict TypedCompositeClaim<Op>::evaluateClaimSet(
    const ClaimSet& claimSet, const Validator& validator) const {
  if (claimSet.hasToken()) {
    try {
      validator.validate(*claimSet.token);
      return CompositeVerdict::Acceptable;
    } catch (const CatError&) {
      return CompositeVerdict::Unknown;
    }
  }
  if (claimSet.orComposite)
    return claimSet.orComposite->evaluateVerdict(validator);
  if (claimSet.andComposite) {
    return claimSet.andComposite->evaluateVerdict(validator);
  }
  if (claimSet.norComposite) {
    return claimSet.norComposite->evaluateVerdict(validator);
  }
  return CompositeVerdict::Unknown;
}

// Template method definition for CompositeClaims
template <TokenValidator Validator>
bool CompositeClaims::validateAll(const Validator& validator) const {
  if (orClaim && !(*orClaim)->evaluate(validator)) {
    return false;
  }
  if (norClaim && !(*norClaim)->evaluate(validator)) {
    return false;
  }
  if (andClaim && !(*andClaim)->evaluate(validator)) {
    return false;
  }
  return true;
}

}  // namespace catapult