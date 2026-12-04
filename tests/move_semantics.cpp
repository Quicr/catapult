/**
 * @file move_semantics.cpp
 * @brief Tokens move without copying.
 *
 * A user-declared destructor suppresses the implicit move operations; then
 * std::move quietly falls back to a deep copy. CatToken had exactly that,
 * so every hand-off of a decoded token (into VerifiedCwt, into ValidatedCatToken)
 * copied every string and vector in it. These checks keep it from coming
 * back.
 */

#include <doctest/doctest.h>

#include <type_traits>
#include <utility>

#include "catapult/composite.hpp"
#include "catapult/cwt.hpp"
#include "catapult/moqt_claims.hpp"
#include "catapult/token.hpp"
#include "catapult/validator.hpp"

using namespace catapult;

static_assert(std::is_nothrow_move_constructible_v<CatToken>);
static_assert(std::is_nothrow_move_assignable_v<CatToken>);
static_assert(std::is_nothrow_move_constructible_v<ValidatedCatToken>);
static_assert(std::is_nothrow_move_constructible_v<VerifiedCwt>);
static_assert(std::is_nothrow_move_constructible_v<MoqtClaims>);
static_assert(std::is_nothrow_move_constructible_v<ClaimSet>);

TEST_CASE("Moving a token hands over its buffers instead of copying them") {
  CatToken t;
  t.core.iss = std::string(100, 'i');  // beyond the small-string buffer
  t.core.cti = std::vector<uint8_t>(64, 7);
  const char* iss = t.core.iss->data();
  const uint8_t* cti = t.core.cti->data();

  CatToken moved = std::move(t);
  CHECK(moved.core.iss->data() == iss);
  CHECK(moved.core.cti->data() == cti);

  VerifiedCwt cwt;
  cwt.claims = std::move(moved);
  CHECK(cwt.claims.core.iss->data() == iss);

  CatTokenValidator v;
  const ValidatedCatToken validated = v.intoValidated(std::move(cwt.claims));
  CHECK(validated.core().iss->data() == iss);
  CHECK(validated.core().cti->data() == cti);
}
