#include <doctest/doctest.h>
#include "catapult/authorization_policy.hpp"
#include "catapult/claims.hpp"
#include "catapult/validator.hpp"
#include "catapult/crypto.hpp"
#include <chrono>
#include <future>
#include <thread>

using namespace catapult;

// Places the client at the token's own `catgeocoord`, so a structurally
// valid coordinate claim is satisfied by the request.
[[maybe_unused]] static PolicyContext atTokenLocation(const CatToken& t) {
    PolicyContext ctx;
    if (t.cat.catgeocoord) {
        ctx.client_location =
            PolicyContext::GeoPoint{t.cat.catgeocoord->front().lat, t.cat.catgeocoord->front().lon};
    }
    return ctx;
}


namespace {
// These tests predate the authorization-policy hook. They construct
// tokens that carry semantic claims (geohash, coordinates) purely to
// exercise structural / temporal checks. Install a permissive policy
// so those tokens continue to reach the code paths under test; the
// enforcement contract itself is covered by dedicated tests in
// authorization_policy.cpp.
PermissivePolicy& sharedPermissivePolicy() {
  static PermissivePolicy policy;
  return policy;
}
}  // namespace

// Baseline "valid" token used by structural / temporal / audience tests.
// Deliberately carries no semantic claims (catgeoiso/geohash/catpor/etc.)
// so it can be validated without an authorization-policy hook — those
// claims are covered by their own dedicated tests.
static CatToken createValidToken() {
    auto now = std::chrono::system_clock::now();
    auto exp = now + std::chrono::hours(1);
    auto nbf = now - std::chrono::minutes(5);

    return CatToken()
        .withIssuer("https://trusted-issuer.com")
        .withAudience({"https://my-service.com"})
        .withExpiration(exp)
        .withNotBefore(nbf)
        .withCwtIdString("valid-token")
        .withVersion(1);
}

TEST_CASE("ValidatorSuccess") {
    auto token = createValidToken();

    CatTokenValidator validator;
    validator.withExpectedIssuers({"https://trusted-issuer.com"})
            .withExpectedAudiences({"https://my-service.com"})
            .withClockSkewTolerance(60)
            .withAuthorizationPolicy(&sharedPermissivePolicy());

    REQUIRE_NOTHROW(validator.validate(token));
}

TEST_CASE("ValidatorExpiredToken") {
    auto now = std::chrono::system_clock::now();
    auto expiredTime = now - std::chrono::hours(1);
    auto token = CatToken()
        .withIssuer("https://trusted-issuer.com")
        .withAudience({"https://my-service.com"})
        .withExpiration(expiredTime)
        .withCwtIdString("expired-token");
    
    CatTokenValidator validator;
    validator.withExpectedIssuers({"https://trusted-issuer.com"})
            .withExpectedAudiences({"https://my-service.com"});
    
    REQUIRE_THROWS_AS(validator.validate(token), TokenExpiredError);
}

TEST_CASE("ValidatorNotYetValid") {
    auto now = std::chrono::system_clock::now();
    auto futureTime = now + std::chrono::hours(1);
    auto expTime = now + std::chrono::hours(2);
    auto token = CatToken()
        .withIssuer("https://trusted-issuer.com")
        .withAudience({"https://my-service.com"})
        .withExpiration(expTime)
        .withNotBefore(futureTime)
        .withCwtIdString("future-token");
    
    CatTokenValidator validator;
    validator.withExpectedIssuers({"https://trusted-issuer.com"})
            .withExpectedAudiences({"https://my-service.com"});
    
    REQUIRE_THROWS_AS(validator.validate(token), TokenNotYetValidError);
}

TEST_CASE("ValidatorInvalidIssuer") {
    auto now = std::chrono::system_clock::now();
    auto exp = now + std::chrono::hours(1);
    auto token = CatToken()
        .withIssuer("https://untrusted-issuer.com")
        .withAudience({"https://my-service.com"})
        .withExpiration(exp)
        .withCwtIdString("invalid-issuer-token");
    
    CatTokenValidator validator;
    validator.withExpectedIssuers({"https://trusted-issuer.com"})
            .withExpectedAudiences({"https://my-service.com"});
    
    REQUIRE_THROWS_AS(validator.validate(token), InvalidIssuerError);
}

TEST_CASE("ValidatorInvalidAudience") {
    auto now = std::chrono::system_clock::now();
    auto exp = now + std::chrono::hours(1);
    auto token = CatToken()
        .withIssuer("https://trusted-issuer.com")
        .withAudience({"https://other-service.com"})
        .withExpiration(exp)
        .withCwtIdString("invalid-audience-token");
    
    CatTokenValidator validator;
    validator.withExpectedIssuers({"https://trusted-issuer.com"})
            .withExpectedAudiences({"https://my-service.com"});
    
    REQUIRE_THROWS_AS(validator.validate(token), InvalidAudienceError);
}

TEST_CASE("ValidatorMissingIssuer") {
    auto now = std::chrono::system_clock::now();
    auto exp = now + std::chrono::hours(1);
    auto token = CatToken()
        .withAudience({"https://my-service.com"})
        .withExpiration(exp)
        .withCwtIdString("no-issuer-token");
        
    
    CatTokenValidator validator;
    validator.withExpectedIssuers({"https://trusted-issuer.com"})
            .withExpectedAudiences({"https://my-service.com"});
    
    REQUIRE_THROWS_AS(validator.validate(token), MissingRequiredClaimError);
}

TEST_CASE("ValidatorMissingAudience") {
    auto now = std::chrono::system_clock::now();
    auto exp = now + std::chrono::hours(1);
    auto token = CatToken()
        .withIssuer("https://trusted-issuer.com")
        .withExpiration(exp)
        .withCwtIdString("no-audience-token");
        
    
    CatTokenValidator validator;
    validator.withExpectedIssuers({"https://trusted-issuer.com"})
            .withExpectedAudiences({"https://my-service.com"});
    
    REQUIRE_THROWS_AS(validator.validate(token), MissingRequiredClaimError);
}

TEST_CASE("ValidatorGeographicValidation") {
    CatTokenValidator validator;
    validator.withAuthorizationPolicy(&sharedPermissivePolicy());

    // Test invalid latitude
    auto token1 = CatToken().withGeoCoordinate(91.0, 0.0); // Invalid latitude
    REQUIRE_THROWS_AS(validator.validate(token1), GeographicValidationError);

    // Test invalid longitude
    auto token2 = CatToken().withGeoCoordinate(0.0, 181.0); // Invalid longitude
    REQUIRE_THROWS_AS(validator.validate(token2), GeographicValidationError);

    // Test invalid geohash
    auto token3 = CatToken().withGeohash(GeohashClaimValue{std::string{""}}); // Empty geohash
    REQUIRE_THROWS_AS(validator.validate(token3), GeographicValidationError);

    // Test valid coordinates
    auto token4 = CatToken().withGeoCoordinate(40.7128, -74.0060);
    REQUIRE_NOTHROW(validator.validate(token4, atTokenLocation(token4)));

    // Test valid geohash
    auto token5 = CatToken().withGeohash(GeohashClaimValue{std::string{"dr5reg"}});
    REQUIRE_NOTHROW(validator.validate(token5));
}

TEST_CASE("ValidatorClockSkewTolerance") {
    auto now = std::chrono::system_clock::now();
    // Token expired 30 seconds ago
    auto recentlyExpired = now - std::chrono::seconds(30);
    auto token = CatToken()
        .withIssuer("https://trusted-issuer.com")
        .withAudience({"https://my-service.com"})
        .withExpiration(recentlyExpired)
        .withCwtIdString("recently-expired-token");
        
    
    // CTA-5007-B §4.6.3–4.6.4: default is zero tolerance, so a recently
    // expired token MUST be rejected without an explicit opt-in tolerance.
    CatTokenValidator strictDefault;
    strictDefault.withExpectedIssuers({"https://trusted-issuer.com"})
        .withExpectedAudiences({"https://my-service.com"});
    REQUIRE_THROWS_AS(strictDefault.validate(token), TokenExpiredError);

    // Callers who explicitly opt into a non-zero tolerance for operational
    // clock-skew reasons may still accept it.
    CatTokenValidator withOptIn;
    withOptIn.withExpectedIssuers({"https://trusted-issuer.com"})
        .withExpectedAudiences({"https://my-service.com"})
        .withClockSkewTolerance(60);
    REQUIRE_NOTHROW(withOptIn.validate(token));
}

TEST_CASE("ValidatorMultipleAudiences") {
    auto now = std::chrono::system_clock::now();
    auto exp = now + std::chrono::hours(1);
    auto token = CatToken()
        .withIssuer("https://trusted-issuer.com")
        .withAudience({"https://service1.com", "https://service2.com", "https://my-service.com"})
        .withExpiration(exp)
        .withCwtIdString("multi-audience-token");
        
    
    CatTokenValidator validator;
    validator.withExpectedIssuers({"https://trusted-issuer.com"})
            .withExpectedAudiences({"https://my-service.com", "https://another-service.com"});
    
    // Should pass because one audience matches
    REQUIRE_NOTHROW(validator.validate(token));
}

TEST_CASE("ValidatorNoExpectedIssuerOrAudience") {
    auto token = createValidToken();

    // Validator without expected issuers or audiences should not validate them
    CatTokenValidator validator;
    validator.withAuthorizationPolicy(&sharedPermissivePolicy());
    REQUIRE_NOTHROW(validator.validate(token));
}

TEST_CASE("MOQT builder methods") {
    auto exp = std::chrono::system_clock::now() + std::chrono::hours(1);
    auto token = CatToken()
        .withIssuer("https://moqt-server.com")
        .withExpiration(exp)
        .withMoqtActions<moqt_actions::SUBSCRIBE, moqt_actions::PUBLISH>(
            MoqtNamespaceMatch::startingWith({"live"}),
            MoqtBinaryMatch::suffix("/video"))
        .withMoqtScope(std::vector<int>{moqt_actions::PUBLISH_NAMESPACE},
                       MoqtNamespaceMatch::exactly({"user", "alice"}))
        .withMoqtRevalidationInterval(std::chrono::seconds(300));

    const auto* moqt = token.extended.getMoqtClaimsReadOnly();
    REQUIRE(moqt != nullptr);
    REQUIRE(moqt->getScopeCount() == 2);
    CHECK(moqt->getScopes()[0].allowsAction(moqt_actions::SUBSCRIBE));
    CHECK_FALSE(moqt->getScopes()[0].allowsAction(moqt_actions::FETCH));

    MoqtTrackNamespace live{"live", "stream1"};
    MoqtTrackNamespace alice{"user", "alice"};
    MoqtTrackNamespace other{"recorded"};
    CHECK(moqt->isAuthorized(moqt_actions::SUBSCRIBE, live.view(), moqtBytes("cam/video")));
    CHECK_FALSE(moqt->isAuthorized(moqt_actions::SUBSCRIBE, other.view(), moqtBytes("cam/video")));
    CHECK_FALSE(moqt->isAuthorized(moqt_actions::SUBSCRIBE, live.view(), moqtBytes("cam/audio")));
    CHECK(moqt->isAuthorized(moqt_actions::PUBLISH_NAMESPACE, alice.view(), std::nullopt));
    CHECK(token.extended.revalidationInterval() == std::chrono::seconds(300));
}

TEST_CASE("CatToken createValidated survives creator thread exit") {
    std::promise<std::unique_ptr<CatToken>> handoff;
    auto future = handoff.get_future();

    std::thread producer([&handoff]() {
        CoreClaims core;
        core.iss = "https://example.com";
        core.aud = std::vector<std::string>{"https://relay.example.com"};
        core.exp = std::chrono::duration_cast<std::chrono::seconds>(
                       (std::chrono::system_clock::now() + std::chrono::hours(1))
                           .time_since_epoch())
                       .count();
        handoff.set_value(CatToken::createValidated(std::move(core)));
    });

    auto tokenPtr = future.get();
    producer.join();

    REQUIRE(tokenPtr);
    CHECK(tokenPtr->core.iss == "https://example.com");
    // tokenPtr destructor runs here, on a thread other than the producer.
}

// Note: Token encoding/decoding tests would require full CBOR implementation
// These are simplified tests for the current implementation level