/**
 * @file moqt_relay_flow.cpp
 * @brief End-to-end relay authorization per draft-ietf-moq-c4m: issuer →
 *        client → relay, through `CatTokenValidator`.
 */

#include <doctest/doctest.h>

#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include "catapult/authorization_policy.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/dpop.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/token.hpp"
#include "catapult/usage_state.hpp"
#include "catapult/validator.hpp"

using namespace catapult;
using namespace std::chrono_literals;
using Clock = std::chrono::system_clock;

namespace {

int64_t nowS() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             Clock::now().time_since_epoch())
      .count();
}

CatToken scopedToken() {
  CatToken t;
  t.core.iss = "https://issuer.example";
  t.core.exp = nowS() + 3600;
  t.withMoqtScope(std::vector<int>{moqt_actions::SUBSCRIBE, moqt_actions::FETCH},
                  MoqtNamespaceMatch::exactly({"cdn", "example.com"}),
                  MoqtBinaryMatch::prefix("/sports/"));
  return t;
}

struct Req {
  MoqtTrackNamespace ns{"cdn", "example.com"};
  std::string track = "/sports/live";
  int action = moqt_actions::SUBSCRIBE;
  MoqtRequest view() const { return {action, ns.view(), moqtBytes(track)}; }
};

// A relay that has the token bytes as presented and one proof per action.
struct Flow {
  HmacSha256Algorithm issuer_key{std::vector<uint8_t>(32, 7)};
  DpopProofSigner client = DpopProofSigner::generate();
  std::vector<uint8_t> token_bytes;
  CatToken decoded;

  explicit Flow(CatToken token, bool bind = true) {
    if (bind) {
      CatConfirmation cnf;
      auto ckt = client.ckt();
      cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
      token.dpop.cnf = cnf;
      CatDpopSettings s;
      s.window_seconds = 60;
      s.honor_jti = true;
      token.dpop.catdpop = s;
    }
    token_bytes = Cwt(ALG_HMAC256_256, token).createCwt(CwtMode::MACed, issuer_key);
    decoded = Cwt::validateCwt(token_bytes, issuer_key).payload;
  }

  std::vector<uint8_t> proof(const Req& r) const {
    return client.createProof(r.view(), token_bytes);
  }

  PolicyContext ctx(const Req& r, const std::vector<uint8_t>* proof) const {
    PolicyContext c;
    c.presented_token = std::span<const uint8_t>(token_bytes);
    if (proof) c.dpop_proof_bytes = std::span<const uint8_t>(*proof);
    c.moqt_action = r.action;
    c.moqt_namespace = r.ns.view();
    c.moqt_track = moqtBytes(r.track);
    return c;
  }
};

CatTokenValidator dpopValidator() {
  CatTokenValidator v;
  v.withExpectedIssuers({"https://issuer.example"})
      .withDpopValidator(std::make_shared<DpopProofValidator>());
  return v;
}

}  // namespace

TEST_SUITE("Relay flow: DPoP-bound tokens") {
  TEST_CASE("In-scope action with a valid proof is admitted") {
    Flow f(scopedToken());
    auto v = dpopValidator();
    Req r;
    auto p = f.proof(r);
    CHECK_NOTHROW(v.validate(f.decoded, f.ctx(r, &p)));
  }

  TEST_CASE("cnf without a DPoP validator, proof or token bytes fails closed") {
    Flow f(scopedToken());
    Req r;
    auto p = f.proof(r);
    CatTokenValidator no_dpop;
    CHECK_THROWS_AS(no_dpop.validate(f.decoded, f.ctx(r, &p)),
                    MissingRequiredClaimError);

    auto v = dpopValidator();
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(r, nullptr)), DpopValidationError);

    auto ctx = f.ctx(r, &p);
    ctx.presented_token.reset();
    CHECK_THROWS_AS(v.validate(f.decoded, ctx), MissingRequiredClaimError);

    auto no_action = f.ctx(r, &p);
    no_action.moqt_action.reset();
    CHECK_THROWS_AS(v.validate(f.decoded, no_action), MissingRequiredClaimError);
  }

  TEST_CASE("Replayed proof is rejected") {
    Flow f(scopedToken());
    auto v = dpopValidator();
    Req r;
    auto p = f.proof(r);
    REQUIRE_NOTHROW(v.validate(f.decoded, f.ctx(r, &p)));
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(r, &p)), ReplayAttackError);
  }

  TEST_CASE("Proof for a different track, action or token is rejected") {
    Flow f(scopedToken());
    auto v = dpopValidator();
    Req r;
    auto p = f.proof(r);

    Req other_track = r;
    other_track.track = "/sports/other";
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(other_track, &p)),
                    DpopValidationError);

    Req fetch = r;
    fetch.action = moqt_actions::FETCH;
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(fetch, &p)), DpopValidationError);

    // A proof the same client made for another token (ath mismatch).
    Flow g(scopedToken());
    auto foreign = f.client.createProof(r.view(), g.token_bytes);
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(r, &foreign)),
                    DpopValidationError);
  }

  TEST_CASE("Stolen token without the private key is useless") {
    Flow f(scopedToken());
    auto v = dpopValidator();
    Req r;
    auto attacker = DpopProofSigner::generate();
    auto p = attacker.createProof(r.view(), f.token_bytes);
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(r, &p)), DpopValidationError);
  }

  TEST_CASE("Valid proof does not bypass the moqt scope") {
    Flow f(scopedToken());
    auto v = dpopValidator();
    Req r;
    r.track = "/news/live";  // outside prefix /sports/
    auto p = f.proof(r);
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(r, &p)), InvalidClaimValueError);
  }

  TEST_CASE("A request rejected after DPoP verification does not burn the proof") {
    auto token = scopedToken();
    CatProofOfPossession por;
    por.identifier = {1};
    token.cat.catpor = por;
    Flow f(token);
    auto dpop = std::make_shared<DpopProofValidator>();
    CatTokenValidator v;
    v.withDpopValidator(dpop);
    Req r;
    auto p = f.proof(r);

    RejectingPolicy reject;
    v.withAuthorizationPolicy(&reject);
    CHECK_THROWS(v.validate(f.decoded, f.ctx(r, &p)));
    CHECK(dpop->replayStore().size() == 0);

    PermissivePolicy allow;
    v.withAuthorizationPolicy(&allow);
    CHECK_NOTHROW(v.validate(f.decoded, f.ctx(r, &p)));
    CHECK(dpop->replayStore().size() == 1);
  }

  TEST_CASE("Policy hooks see the verified proof") {
    struct Spy final : AuthorizationPolicyHook {
      const VerifiedDpopProof* seen = nullptr;
      bool acceptProofOfPossession(const CatProofOfPossession&,
                                   const PolicyContext& c) override {
        seen = c.dpop_proof;
        return c.dpop_proof != nullptr;
      }
      bool acceptRequestDirective(std::string_view, const CatRequestDirective&,
                                  const PolicyContext&) override {
        return true;
      }
      bool acceptGeoIso3166(const std::vector<std::string>&,
                            const PolicyContext&) override {
        return true;
      }
      bool acceptGeohash(const GeohashClaimValue&, const PolicyContext&) override {
        return true;
      }
      bool acceptGeoAltitude(const GeoAltitude&, const PolicyContext&) override {
        return true;
      }
    } spy;
    auto token = scopedToken();
    CatProofOfPossession por;
    por.identifier = {1};
    token.cat.catpor = por;
    Flow f(token);
    auto v = dpopValidator();
    v.withAuthorizationPolicy(&spy);
    Req r;
    auto p = f.proof(r);
    CHECK_NOTHROW(v.validate(f.decoded, f.ctx(r, &p)));
    CHECK(spy.seen != nullptr);
  }
}

TEST_SUITE("Relay flow: moqt claim semantics") {
  TEST_CASE("MOQT actions are blocked when the token has no moqt claim") {
    CatToken t;
    t.core.exp = nowS() + 60;
    CatTokenValidator v;
    Req r;
    Flow f(t, /*bind=*/false);
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(r, nullptr)),
                    InvalidClaimValueError);
    // Non-MOQT validation (no action named) is unaffected.
    CHECK_NOTHROW(v.validate(f.decoded));
  }

  TEST_CASE("Scope tuple must cover every part the action addresses") {
    Flow f(scopedToken(), false);
    CatTokenValidator v;
    Req r;
    auto ctx = f.ctx(r, nullptr);
    ctx.moqt_track.reset();
    CHECK_THROWS_AS(v.validate(f.decoded, ctx), MissingRequiredClaimError);
  }
}

TEST_SUITE("Relay flow: composite claims") {
  // draft example: alternatives with different expiries in an `or`.
  CatToken orToken() {
    CatToken a;
    a.core.exp = nowS() + 60;
    a.withMoqtScope(std::vector<int>{moqt_actions::PUBLISH},
                    MoqtNamespaceMatch::startingWith({"example", "com"}),
                    MoqtBinaryMatch::prefix("bob"));
    CatToken b;
    b.core.exp = nowS() + 600;
    b.withMoqtScope(std::vector<int>{moqt_actions::PUBLISH},
                    MoqtNamespaceMatch::startingWith({"example", "com"}),
                    MoqtBinaryMatch::exact("logs/12345/bob"));
    CatToken outer;
    outer.core.iss = "https://issuer.example";
    outer.core.exp = nowS() + 600;
    outer.composite.orClaim = composite_utils::createOrFromTokens({a, b});
    return outer;
  }

  TEST_CASE("or over moqt alternatives: each branch is evaluated with the request") {
    Flow f(orToken(), false);
    CatTokenValidator v;
    v.withExpectedIssuers({"https://issuer.example"});
    Req r;
    r.action = moqt_actions::PUBLISH;
    r.ns = MoqtTrackNamespace{"example", "com"};
    r.track = "bob/cam";
    CHECK_NOTHROW(v.validate(f.decoded, f.ctx(r, nullptr)));
    r.track = "logs/12345/bob";
    CHECK_NOTHROW(v.validate(f.decoded, f.ctx(r, nullptr)));
    r.track = "alice";
    CHECK_THROWS(v.validate(f.decoded, f.ctx(r, nullptr)));
  }

  TEST_CASE("Expired or branch is not acceptable; the other still grants") {
    auto t = orToken();
    (*t.composite.orClaim)->claims[0].token->core.exp = nowS() - 10;
    Flow f(t, false);
    CatTokenValidator v;
    Req r;
    r.action = moqt_actions::PUBLISH;
    r.ns = MoqtTrackNamespace{"example", "com"};
    r.track = "bob/cam";
    CHECK_THROWS(v.validate(f.decoded, f.ctx(r, nullptr)));
    r.track = "logs/12345/bob";
    CHECK_NOTHROW(v.validate(f.decoded, f.ctx(r, nullptr)));
  }

  TEST_CASE("An accepted or-branch without moqt grants no MOQT action") {
    // or: [ {moqt: SUBSCRIBE ["public"]}, {exp} ] with no top-level moqt.
    // The second branch is acceptable but authorizes nothing, so it must
    // not lift the blocked-by-default rule for an unrelated PUBLISH.
    CatToken scoped;
    scoped.withMoqtScope(std::vector<int>{moqt_actions::SUBSCRIBE},
                         MoqtNamespaceMatch::startingWith({"public"}));
    CatToken bare;
    bare.core.exp = nowS() + 600;
    CatToken t;
    t.core.exp = nowS() + 600;
    t.composite.orClaim = composite_utils::createOrFromTokens({scoped, bare});
    Flow f(t, false);
    CatTokenValidator v;

    Req publish;
    publish.action = moqt_actions::PUBLISH;
    publish.ns = MoqtTrackNamespace{"secret", "admin"};
    publish.track = "x";
    CHECK_THROWS_AS(v.validate(f.decoded, f.ctx(publish, nullptr)),
                    InvalidClaimValueError);

    Req subscribe;
    subscribe.ns = MoqtTrackNamespace{"public", "news"};
    CHECK_NOTHROW(v.validate(f.decoded, f.ctx(subscribe, nullptr)));
  }

  TEST_CASE("Strict namespace actions refuse track-restricted announcements") {
    CatToken t;
    t.core.exp = nowS() + 600;
    t.withMoqtScope(std::vector<int>{moqt_actions::PUBLISH_NAMESPACE},
                    MoqtNamespaceMatch::exactly({"example.com", "alice"}),
                    MoqtBinaryMatch::prefix("video-"));
    PolicyContext ctx;
    MoqtTrackNamespace ns{"example.com", "alice"};
    ctx.moqt_action = moqt_actions::PUBLISH_NAMESPACE;
    ctx.moqt_namespace = ns.view();
    CatTokenValidator spec;
    CHECK_NOTHROW(spec.validate(t, ctx));
    CatTokenValidator strict;
    strict.withStrictNamespaceActions();
    CHECK_THROWS_AS(strict.validate(t, ctx), InvalidClaimValueError);
  }

  TEST_CASE("Composite claims survive the wire") {
    auto t = orToken();
    auto bytes = Cwt(ALG_HMAC256_256, t).encodePayload();
    auto decoded = Cwt::decodePayload(bytes);
    REQUIRE(decoded.composite.orClaim.has_value());
    CHECK((*decoded.composite.orClaim)->claims.size() == 2);
    CHECK(Cwt(ALG_HMAC256_256, decoded).encodePayload() == bytes);
  }

  TEST_CASE("nor deny-list cannot be bypassed by a missing request context") {
    // Grant PUBLISH everywhere, deny anything under ["secret"]. Before the
    // fix a nested claim set was validated with an empty context: the
    // `moqt` check threw, counted as "not acceptable", and NOR passed.
    CatToken deny;
    deny.withMoqtScope(std::vector<int>{moqt_actions::PUBLISH},
                       MoqtNamespaceMatch::startingWith({"secret"}));
    CatToken t;
    t.core.exp = nowS() + 600;
    t.withMoqtScope(std::vector<int>{moqt_actions::PUBLISH},
                    MoqtNamespaceMatch({MoqtBinaryMatch::prefix("")}, false));
    t.composite.norClaim = composite_utils::createNorFromTokens({deny});
    Flow f(t, false);
    CatTokenValidator v;

    Req open;
    open.action = moqt_actions::PUBLISH;
    open.ns = MoqtTrackNamespace{"public"};
    CHECK_NOTHROW(v.validate(f.decoded, f.ctx(open, nullptr)));

    Req secret = open;
    secret.ns = MoqtTrackNamespace{"secret", "plans"};
    CHECK_THROWS(v.validate(f.decoded, f.ctx(secret, nullptr)));

    // Partial context must reject, never admit.
    auto partial = f.ctx(secret, nullptr);
    partial.moqt_namespace.reset();
    CHECK_THROWS(v.validate(f.decoded, partial));
  }

  TEST_CASE("Nested claim sets do not require iss/aud") {
    CatToken inner;
    inner.core.exp = nowS() + 60;
    inner.cat.catv = 1;
    CatToken outer;
    outer.core.iss = "https://issuer.example";
    outer.core.exp = nowS() + 60;
    outer.composite.andClaim = composite_utils::createAndFromTokens({inner});
    CatTokenValidator v;
    v.withExpectedIssuers({"https://issuer.example"});
    CHECK_NOTHROW(v.validate(outer));

    // ...but a present nested iss is checked.
    inner.core.iss = "https://evil.example";
    outer.composite.andClaim = composite_utils::createAndFromTokens({inner});
    CHECK_THROWS(v.validate(outer));
  }

  TEST_CASE("Unknown moqt key inside a composite: claim set not acceptable") {
    // { exp, or: [ { moqt: {0: [[[6]]], 1: 0} }, { moqt: {0: [[[4]]]} } ] }
    using internal::CborWriter;
    CborWriter w;
    w.map(2);
    w.integer(CLAIM_EXP);
    w.integer(nowS() + 600);
    w.integer(CLAIM_OR);
    w.array(2);
    w.map(1);
    w.integer(CLAIM_MOQT);
    w.map(2);
    w.integer(0);
    w.array(1);
    w.array(1);
    w.array(1);
    w.integer(moqt_actions::SETUP);
    w.integer(1);
    w.integer(0);
    w.map(1);
    w.integer(CLAIM_MOQT);
    w.map(1);
    w.integer(0);
    w.array(1);
    w.array(1);
    w.array(1);
    w.integer(moqt_actions::SUBSCRIBE_NAMESPACE);
    auto token = Cwt::decodePayload(w.data());
    CatTokenValidator v;
    PolicyContext setup;
    setup.moqt_action = moqt_actions::SETUP;
    CHECK_THROWS(v.validate(token, setup));
    PolicyContext subns;
    MoqtTrackNamespace ns{"a"};
    subns.moqt_action = moqt_actions::SUBSCRIBE_NAMESPACE;
    subns.moqt_namespace = ns.view();
    CHECK_NOTHROW(v.validate(token, subns));
  }

  TEST_CASE("Unrecognized moqt keys under nor reject the token") {
    // nor: [ { moqt: {0: [[[6]]], 1: 0} } ] — a deny-list with an extension
    // this relay does not understand must not silently stop denying.
    using internal::CborWriter;
    CborWriter w;
    w.map(2);
    w.integer(CLAIM_EXP);
    w.integer(nowS() + 600);
    w.integer(CLAIM_NOR);
    w.array(1);
    w.map(1);
    w.integer(CLAIM_MOQT);
    w.map(2);
    w.integer(0);
    w.array(1);
    w.array(1);
    w.array(1);
    w.integer(moqt_actions::SETUP);
    w.integer(1);
    w.integer(0);
    auto token = Cwt::decodePayload(w.data());
    token.withMoqtScope(std::vector<int>{moqt_actions::SETUP});
    CatTokenValidator v;
    PolicyContext setup;
    setup.moqt_action = moqt_actions::SETUP;
    CHECK_THROWS_AS(v.validate(token, setup), InvalidClaimValueError);
  }

  TEST_CASE("Binding and reval claims are rejected inside composites") {
    using internal::CborWriter;
    for (int64_t claim : {CLAIM_MOQT_REVAL, CLAIM_CATREPLAY}) {
      CborWriter w;
      w.map(1);
      w.integer(CLAIM_OR);
      w.array(1);
      w.map(1);
      w.integer(claim);
      w.integer(1);
      CHECK_THROWS_AS(Cwt::decodePayload(w.data()), InvalidClaimValueError);
    }
  }
}

TEST_SUITE("Relay flow: catreplay") {
  struct RecordingUsage final : UsageStateHook {
    InMemoryUsageState inner;
    Clock::time_point last_retain_until{};
    UsageAdmitResult admit(std::string_view cti, CatReplayMode m,
                           Clock::time_point now,
                           std::optional<Clock::time_point> e) override {
      return inner.admit(cti, m, now, e);
    }
    UsageAdmitResult admitConnection(std::string_view cti, std::string_view c,
                                     Clock::time_point now,
                                     Clock::time_point until) override {
      last_retain_until = until;
      return inner.admitConnection(cti, c, now, until);
    }
    RevokeResult revoke(std::string_view cti) override {
      return inner.revoke(cti);
    }
    bool isRevoked(std::string_view cti, Clock::time_point now) const override {
      return inner.isRevoked(cti, now);
    }
    void purgeExpired(Clock::time_point now) override { inner.purgeExpired(now); }
    std::size_t size() const override { return inner.size(); }
  };

  TEST_CASE("Binding is retained through the exp leeway") {
    const int64_t exp = nowS() + 100;
    CatToken t;
    t.core.exp = exp;
    t.core.cti = std::vector<uint8_t>{1, 2, 3};
    t.cat.catreplay = CatReplayMode::RejectOnReplay;
    RecordingUsage usage;
    CatTokenValidator v;
    v.withClockSkewTolerance(30).withUsageStateHook(&usage);
    PolicyContext ctx;
    ctx.connection_id = "c1";
    REQUIRE_NOTHROW(v.validate(t, ctx));
    CHECK(usage.last_retain_until ==
          Clock::time_point(std::chrono::seconds(exp + 31)));

    // Inside the leeway after exp, another connection is still refused.
    PolicyContext later;
    later.connection_id = "c2";
    later.request_time = Clock::time_point(std::chrono::seconds(exp + 20));
    CHECK_THROWS_AS(v.validate(t, later), ReplayAttackError);
  }

  TEST_CASE("Token is rejected at exactly exp + leeway, so no replay gap") {
    const int64_t exp = nowS() + 100;
    CatToken t;
    t.core.exp = exp;
    t.core.cti = std::vector<uint8_t>{4, 5, 6};
    t.cat.catreplay = CatReplayMode::RevokeOnReplay;
    InMemoryUsageState usage;
    CatTokenValidator v;
    v.withClockSkewTolerance(30).withUsageStateHook(&usage);
    PolicyContext first;
    first.request_time = Clock::time_point(std::chrono::seconds(exp + 29)) +
                         std::chrono::milliseconds(900);
    REQUIRE_NOTHROW(v.validate(t, first));
    PolicyContext at_deadline;
    at_deadline.request_time = Clock::time_point(std::chrono::seconds(exp + 30));
    CHECK_THROWS_AS(v.validate(t, at_deadline), TokenExpiredError);
    PolicyContext just_after;
    just_after.request_time = Clock::time_point(std::chrono::seconds(exp + 30)) +
                              std::chrono::milliseconds(500);
    CHECK_THROWS_AS(v.validate(t, just_after), TokenExpiredError);
  }

  TEST_CASE("catreplay=1 requires cti and exp") {
    InMemoryUsageState usage;
    CatTokenValidator v;
    v.withUsageStateHook(&usage);
    PolicyContext ctx;
    ctx.connection_id = "c1";
    CatToken no_exp;
    no_exp.core.cti = std::vector<uint8_t>{1};
    no_exp.cat.catreplay = CatReplayMode::RejectOnReplay;
    CHECK_THROWS_AS(v.validate(no_exp, ctx), MissingRequiredClaimError);
    CatToken no_cti;
    no_cti.core.exp = nowS() + 60;
    no_cti.cat.catreplay = CatReplayMode::RejectOnReplay;
    CHECK_THROWS_AS(v.validate(no_cti, ctx), MissingRequiredClaimError);
  }
}
