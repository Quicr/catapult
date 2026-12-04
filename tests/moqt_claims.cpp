/**
 * @file moqt_claims.cpp
 * @brief `moqt` / `moqt-reval` claims per draft-ietf-moq-c4m.
 *
 * Matching cases are taken from the draft's "Text examples of permissions"
 * section; wire cases build CBOR by hand so the decoder is tested against
 * bytes, not against our own encoder.
 */

#include <doctest/doctest.h>

#include <chrono>
#include <cmath>
#include <functional>
#include <limits>
#include <string>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/moqt_claims.hpp"
#include "catapult/token.hpp"

using namespace catapult;
using catapult::internal::CborWriter;
using namespace std::chrono_literals;

namespace {

struct Req {
  MoqtTrackNamespace ns;
  std::string track;
};

bool allows(const MoqtClaims& c, int action, const Req& r) {
  return c.isAuthorized(action, r.ns.view(), moqtBytes(r.track));
}

std::vector<int> pubSubFetch() {
  return {moqt_actions::PUBLISH_NAMESPACE, moqt_actions::SUBSCRIBE_NAMESPACE,
          moqt_actions::PUBLISH, moqt_actions::FETCH};
}

// `{ -65537: { 0: [ scopes... ] } }` with the scopes written by `body`.
template <typename F>
std::vector<uint8_t> moqtPayload(size_t n_scopes, F body) {
  CborWriter w;
  w.map(1);
  w.integer(CLAIM_MOQT);
  w.map(1);
  w.integer(0);
  w.array(n_scopes);
  body(w);
  return w.take();
}

std::vector<uint8_t> revalPayload(const std::function<void(CborWriter&)>& v) {
  CborWriter w;
  w.map(1);
  w.integer(CLAIM_MOQT_REVAL);
  v(w);
  return w.take();
}

}  // namespace

TEST_SUITE("MOQT actions") {
  TEST_CASE("Action codes follow the draft table") {
    CHECK(moqt_actions::SETUP == 1);
    CHECK(moqt_actions::PUBLISH_NAMESPACE == 2);
    CHECK(moqt_actions::SUBSCRIBE_NAMESPACE == 3);
    CHECK(moqt_actions::SUBSCRIBE == 4);
    CHECK(moqt_actions::REQUEST_UPDATE == 5);
    CHECK(moqt_actions::PUBLISH == 6);
    CHECK(moqt_actions::FETCH == 7);
    CHECK(moqt_actions::TRACK_STATUS == 8);
    CHECK(moqt_actions::SUBSCRIBE_TRACKS == 9);
    CHECK_FALSE(moqt_actions::is_valid_action(0));
    CHECK_FALSE(moqt_actions::is_valid_action(10));
  }

  TEST_CASE("Each action addresses the right part of the Full Track Name") {
    using moqt_actions::Target;
    CHECK(moqt_actions::target_of(moqt_actions::SETUP) == Target::Session);
    CHECK(moqt_actions::target_of(moqt_actions::PUBLISH_NAMESPACE) ==
          Target::Namespace);
    CHECK(moqt_actions::target_of(moqt_actions::SUBSCRIBE_NAMESPACE) ==
          Target::Namespace);
    CHECK(moqt_actions::target_of(moqt_actions::SUBSCRIBE_TRACKS) ==
          Target::Namespace);
    for (int a : {moqt_actions::SUBSCRIBE, moqt_actions::REQUEST_UPDATE,
                  moqt_actions::PUBLISH, moqt_actions::FETCH,
                  moqt_actions::TRACK_STATUS}) {
      CHECK(moqt_actions::target_of(a) == Target::Track);
    }
  }
}

TEST_SUITE("MOQT matching (draft examples)") {
  TEST_CASE("Exact namespace with nil terminator and exact track") {
    MoqtClaims c;
    c.addScope(pubSubFetch(), MoqtNamespaceMatch::exactly({"example", "com"}),
               MoqtBinaryMatch::exact("/bob"));
    const int P = moqt_actions::PUBLISH;
    CHECK(allows(c, P, {{"example", "com"}, "/bob"}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, ""}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, "/bob/123"}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, "/alice"}));
    CHECK_FALSE(allows(c, P, {{"alternate", "example", "com"}, "/bob"}));
    CHECK_FALSE(allows(c, P, {{"12345"}, ""}));
    CHECK_FALSE(allows(c, P, {{"example"}, "com/bob"}));
    CHECK_FALSE(allows(c, P, {{"example", "com", "/bob"}, ""}));
    CHECK_FALSE(allows(c, P, {{"example", "com", ""}, "/bob"}));
    CHECK_FALSE(allows(c, moqt_actions::SUBSCRIBE, {{"example", "com"}, "/bob"}));
  }

  TEST_CASE("Prefix track match") {
    MoqtClaims c;
    c.addScope(pubSubFetch(), MoqtNamespaceMatch::exactly({"example", "com"}),
               MoqtBinaryMatch::prefix("/bob"));
    const int P = moqt_actions::PUBLISH;
    CHECK(allows(c, P, {{"example", "com"}, "/bob"}));
    CHECK(allows(c, P, {{"example", "com"}, "/bob/123"}));
    CHECK(allows(c, P, {{"example", "com"}, "/bob/logs"}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, ""}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, "/alice"}));
    CHECK_FALSE(allows(c, P, {{"alternate", "example", "com"}, "/bob"}));
    CHECK_FALSE(allows(c, P, {{"example"}, "com/bob"}));
  }

  TEST_CASE("Namespace prefix without nil admits longer namespaces") {
    MoqtClaims c;
    c.addScope(pubSubFetch(),
               MoqtNamespaceMatch::startingWith({"example", "com"}));
    const int P = moqt_actions::PUBLISH;
    CHECK(allows(c, P, {{"example", "com"}, "/bob"}));
    CHECK(allows(c, P, {{"example", "com", ""}, "/bob"}));
    CHECK(allows(c, P, {{"example", "com", "bob"}, "/bob"}));
    CHECK(allows(c, P, {{"example", "com"}, ""}));
    CHECK(allows(c, P, {{"example", "com", "/bob"}, ""}));
    CHECK_FALSE(allows(c, P, {{"alternate", "example", "com"}, "/bob"}));
    CHECK_FALSE(allows(c, P, {{"12345"}, ""}));
    CHECK_FALSE(allows(c, P, {{"example"}, "com/bob"}));
  }

  TEST_CASE("Prefix match on an individual namespace field") {
    MoqtClaims c;
    c.addScope(pubSubFetch(),
               MoqtNamespaceMatch({MoqtBinaryMatch::exact("example"),
                                   MoqtBinaryMatch::prefix("user-")},
                                  true),
               MoqtBinaryMatch::exact("/data"));
    const int P = moqt_actions::PUBLISH;
    CHECK(allows(c, P, {{"example", "user-alice"}, "/data"}));
    CHECK(allows(c, P, {{"example", "user-bob"}, "/data"}));
    CHECK(allows(c, P, {{"example", "user-"}, "/data"}));
    CHECK_FALSE(allows(c, P, {{"example", "alice"}, "/data"}));
    CHECK_FALSE(allows(c, P, {{"example", "user-alice", "extra"}, "/data"}));
    CHECK_FALSE(allows(c, P, {{"example", "USER-alice"}, "/data"}));
    CHECK_FALSE(allows(c, P, {{"example"}, "/data"}));
  }

  TEST_CASE("Suffix match on track name") {
    MoqtClaims c;
    c.addScope(std::vector<int>{moqt_actions::PUBLISH},
               MoqtNamespaceMatch::exactly({"example", "com"}),
               MoqtBinaryMatch::suffix(".json"));
    const int P = moqt_actions::PUBLISH;
    CHECK(allows(c, P, {{"example", "com"}, "data.json"}));
    CHECK(allows(c, P, {{"example", "com"}, "/api/response.json"}));
    CHECK(allows(c, P, {{"example", "com"}, ".json"}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, "data.xml"}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, "json"}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, "data.JSON"}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, "data.json.bak"}));
  }

  TEST_CASE("Multiple scopes are an OR") {
    MoqtClaims c;
    c.addScope(std::vector<int>{moqt_actions::PUBLISH},
               MoqtNamespaceMatch::exactly({"example", "com"}),
               MoqtBinaryMatch::prefix("/bob"));
    c.addScope(std::vector<int>{moqt_actions::PUBLISH},
               MoqtNamespaceMatch::exactly({"example", "com"}),
               MoqtBinaryMatch::exact("/logs/12345/bob"));
    const int P = moqt_actions::PUBLISH;
    CHECK(allows(c, P, {{"example", "com"}, "/bob/123"}));
    CHECK(allows(c, P, {{"example", "com"}, "/logs/12345/bob"}));
    CHECK_FALSE(allows(c, P, {{"example", "com"}, ""}));
  }

  TEST_CASE("[nil] matches only the empty namespace") {
    MoqtClaims c;
    c.addScope(std::vector<int>{moqt_actions::SUBSCRIBE},
               MoqtNamespaceMatch({}, true));
    CHECK(allows(c, moqt_actions::SUBSCRIBE, {{}, "x"}));
    CHECK_FALSE(allows(c, moqt_actions::SUBSCRIBE, {{""}, "x"}));
  }

  TEST_CASE("Empty patterns are bytewise, not wildcards") {
    CHECK(MoqtBinaryMatch::exact("").matches(""));
    CHECK_FALSE(MoqtBinaryMatch::exact("").matches("a"));
    CHECK(MoqtBinaryMatch::prefix("").matches("anything"));
    CHECK(MoqtBinaryMatch::suffix("").matches(""));
  }

  TEST_CASE("No normalization is applied") {
    CHECK_FALSE(MoqtBinaryMatch::exact("bob").matches("Bob"));
    const uint8_t nul[] = {'a', 0, 'b'};
    CHECK(MoqtBinaryMatch::exact(MoqtBytes(nul)).matches(MoqtBytes(nul)));
    CHECK_FALSE(MoqtBinaryMatch::exact("a").matches(MoqtBytes(nul)));
  }
}

TEST_SUITE("MOQT scope dimensions") {
  TEST_CASE("SETUP is authorized by action alone") {
    MoqtClaims c;
    c.addScope(std::vector<int>{moqt_actions::SETUP},
               MoqtNamespaceMatch::exactly({"a"}), MoqtBinaryMatch::exact("t"));
    CHECK(c.isAuthorized(moqt_actions::SETUP, std::nullopt, std::nullopt));
  }

  TEST_CASE("Track-restricted scopes and namespace-wide actions") {
    // A namespace subscription or announcement reaches every track under
    // the namespace, so it would exceed a scope limited to one track.
    MoqtClaims c;
    c.addScope(std::vector<int>{moqt_actions::SUBSCRIBE,
                                moqt_actions::SUBSCRIBE_NAMESPACE,
                                moqt_actions::PUBLISH_NAMESPACE,
                                moqt_actions::SUBSCRIBE_TRACKS},
               MoqtNamespaceMatch::exactly({"example", "com"}),
               MoqtBinaryMatch::exact("/bob"));
    MoqtTrackNamespace ns{"example", "com"};
    CHECK(c.isAuthorized(moqt_actions::SUBSCRIBE, ns.view(), moqtBytes("/bob")));
    for (int a : {moqt_actions::SUBSCRIBE_NAMESPACE,
                  moqt_actions::PUBLISH_NAMESPACE,
                  moqt_actions::SUBSCRIBE_TRACKS}) {
      CAPTURE(a);
      // Draft semantics: namespace only (see moqt_publisher_exact vector).
      CHECK(c.isAuthorized(a, ns.view(), std::nullopt));
      // Strict mode refuses the wider grant.
      CHECK_FALSE(c.isAuthorized(a, ns.view(), std::nullopt, true));
    }
  }

  TEST_CASE("Strict mode: length-pinned namespace never grants a prefix subscription") {
    MoqtClaims c;
    c.addScope(std::vector<int>{moqt_actions::SUBSCRIBE_NAMESPACE,
                                moqt_actions::PUBLISH_NAMESPACE},
               MoqtNamespaceMatch::exactly({"a", "b"}));
    MoqtTrackNamespace ns{"a", "b"};
    // A prefix of ["a","b"] would also reach ["a","b","c",...].
    CHECK_FALSE(c.isAuthorized(moqt_actions::SUBSCRIBE_NAMESPACE, ns.view(),
                               std::nullopt, true));
    // Announcing exactly ["a","b"] stays within the pinned length.
    CHECK(c.isAuthorized(moqt_actions::PUBLISH_NAMESPACE, ns.view(),
                         std::nullopt, true));

    MoqtClaims open;
    open.addScope(std::vector<int>{moqt_actions::SUBSCRIBE_NAMESPACE},
                  MoqtNamespaceMatch::startingWith({"a"}));
    MoqtTrackNamespace broader{};
    CHECK(open.isAuthorized(moqt_actions::SUBSCRIBE_NAMESPACE, ns.view(),
                            std::nullopt));
    // A shorter (broader) prefix than the scope allows is refused.
    CHECK_FALSE(open.isAuthorized(moqt_actions::SUBSCRIBE_NAMESPACE,
                                  broader.view(), std::nullopt));
  }


  TEST_CASE("A dimension the action needs but the caller omits fails closed") {
    MoqtClaims c;
    c.addScope(std::vector<int>{moqt_actions::SUBSCRIBE});  // any ns, track
    MoqtTrackNamespace ns{"a"};
    CHECK_FALSE(c.isAuthorized(moqt_actions::SUBSCRIBE, std::nullopt,
                               moqtBytes("t")));
    CHECK_FALSE(c.isAuthorized(moqt_actions::SUBSCRIBE, ns.view(), std::nullopt));
    CHECK(c.isAuthorized(moqt_actions::SUBSCRIBE, ns.view(), moqtBytes("t")));
  }

  TEST_CASE("REQUEST_UPDATE addresses what the updated request addressed") {
    MoqtClaims c;
    c.addScope(std::vector<int>{moqt_actions::REQUEST_UPDATE},
               MoqtNamespaceMatch::startingWith({"a"}),
               MoqtBinaryMatch::exact("t"));
    MoqtTrackNamespace ns{"a", "b"};
    // Update of a track subscription: track checked.
    CHECK(c.isAuthorized(moqt_actions::REQUEST_UPDATE, ns.view(), moqtBytes("t")));
    CHECK_FALSE(
        c.isAuthorized(moqt_actions::REQUEST_UPDATE, ns.view(), moqtBytes("x")));
    // Update of a namespace subscription: namespace only (and refused in
    // strict mode under a track-restricted scope).
    CHECK(c.isAuthorized(moqt_actions::REQUEST_UPDATE, ns.view(), std::nullopt));
    CHECK_FALSE(c.isAuthorized(moqt_actions::REQUEST_UPDATE, ns.view(),
                               std::nullopt, true));
  }

  TEST_CASE("Unknown action codes are kept but authorize nothing") {
    MoqtClaims c;
    c.addScope(std::vector<int>{0, 42});
    CHECK(c.getScopes()[0].actions() == std::vector<uint64_t>{0, 42});
    CHECK_FALSE(c.isAuthorized(0, std::nullopt, std::nullopt));
    CHECK_FALSE(c.isAuthorized(42, std::nullopt, std::nullopt));
  }

  TEST_CASE("Construction rejects ill-formed scopes") {
    CHECK_THROWS_AS(MoqtScope(std::vector<uint64_t>{}), InvalidClaimValueError);
    CHECK_THROWS_AS(MoqtScope(std::vector<uint64_t>{4}, std::nullopt,
                              MoqtBinaryMatch::exact("t")),
                    InvalidClaimValueError);
    CHECK_THROWS_AS(MoqtNamespaceMatch({}, false), InvalidClaimValueError);
  }
}

TEST_SUITE("MOQT claim wire form") {
  TEST_CASE("Decodes the draft's map form with per-field matches") {
    // { -65537: {0: [[[4,7], ['cdn','example.com',nil], [1,'/sports/']]]} }
    auto payload = moqtPayload(1, [](CborWriter& w) {
      w.array(3);
      w.array(2);
      w.integer(4);
      w.integer(7);
      w.array(3);
      w.bytes(moqtBytes("cdn"));
      w.bytes(moqtBytes("example.com"));
      w.null();
      w.array(2);
      w.integer(1);
      w.bytes(moqtBytes("/sports/"));
    });
    auto token = Cwt::decodePayload(payload);
    REQUIRE(token.extended.hasMoqtClaims());
    const auto& c = *token.extended.getMoqtClaimsReadOnly();
    CHECK(allows(c, moqt_actions::SUBSCRIBE, {{"cdn", "example.com"}, "/sports/live"}));
    CHECK_FALSE(allows(c, moqt_actions::SUBSCRIBE,
                       {{"cdn", "example.com", "x"}, "/sports/live"}));
    CHECK_FALSE(allows(c, moqt_actions::PUBLISH, {{"cdn", "example.com"}, "/sports/live"}));
  }

  TEST_CASE("Encode / decode round-trips every scope shape") {
    CatToken t;
    t.withMoqtScope(std::vector<int>{moqt_actions::SETUP});
    t.withMoqtScope(std::vector<int>{moqt_actions::SUBSCRIBE_NAMESPACE},
                    MoqtNamespaceMatch::startingWith({"a"}));
    t.withMoqtScope(std::vector<int>{4, 7},
                    MoqtNamespaceMatch({MoqtBinaryMatch::exact("x"),
                                        MoqtBinaryMatch::suffix(".y")},
                                       true),
                    MoqtBinaryMatch::prefix("p"));
    t.withMoqtScope(std::vector<int>{6}, MoqtNamespaceMatch({}, true),
                    MoqtBinaryMatch::exact(""));
    t.withMoqtRevalidationInterval(300s);
    Cwt cwt(ALG_HMAC256_256, t);
    auto decoded = Cwt::decodePayload(cwt.encodePayload());
    CHECK(*decoded.extended.moqt == *t.extended.moqt);
    CHECK(decoded.extended.moqt_reval == 300s);
  }

  TEST_CASE("Unknown moqt map key rejects a top-level claim") {
    CborWriter w;
    w.map(1);
    w.integer(CLAIM_MOQT);
    w.map(2);
    w.integer(0);
    w.array(1);
    w.array(1);
    w.array(1);
    w.integer(4);
    w.integer(1);  // unknown key
    w.integer(0);
    CHECK_THROWS_AS(Cwt::decodePayload(w.data()), InvalidClaimValueError);
  }

  TEST_CASE("Legacy array form and missing scopes are rejected") {
    CborWriter legacy;
    legacy.map(1);
    legacy.integer(CLAIM_MOQT);
    legacy.array(1);
    legacy.array(1);
    legacy.array(1);
    legacy.integer(4);
    CHECK_THROWS_AS(Cwt::decodePayload(legacy.data()), InvalidClaimValueError);

    CborWriter empty;
    empty.map(1);
    empty.integer(CLAIM_MOQT);
    empty.map(0);
    CHECK_THROWS_AS(Cwt::decodePayload(empty.data()), InvalidClaimValueError);
  }

  TEST_CASE("nil anywhere but last is rejected") {
    auto payload = moqtPayload(1, [](CborWriter& w) {
      w.array(2);
      w.array(1);
      w.integer(4);
      w.array(2);
      w.null();
      w.bytes(moqtBytes("a"));
    });
    CHECK_THROWS_AS(Cwt::decodePayload(payload), InvalidClaimValueError);
  }

  TEST_CASE("Malformed scopes are rejected") {
    auto bad = [](auto body) {
      return Cwt::decodePayload(moqtPayload(1, body));
    };
    // empty action list
    CHECK_THROWS(bad([](CborWriter& w) { w.array(1); w.array(0); }));
    // empty namespace match list
    CHECK_THROWS(bad([](CborWriter& w) {
      w.array(2); w.array(1); w.integer(4); w.array(0);
    }));
    // match type 0 / 3 inside a tuple
    for (int type : {0, 3}) {
      CHECK_THROWS(bad([type](CborWriter& w) {
        w.array(2); w.array(1); w.integer(4); w.array(1);
        w.array(2); w.integer(type); w.bytes(moqtBytes("x"));
      }));
    }
    // text string where bytes are required
    CHECK_THROWS(bad([](CborWriter& w) {
      w.array(2); w.array(1); w.integer(4); w.array(1); w.text("x");
    }));
    // nil as the track match
    CHECK_THROWS(bad([](CborWriter& w) {
      w.array(3); w.array(1); w.integer(4); w.array(1); w.bytes(moqtBytes("a"));
      w.null();
    }));
    // four-element scope
    CHECK_THROWS(bad([](CborWriter& w) {
      w.array(4); w.array(1); w.integer(4); w.array(1); w.bytes(moqtBytes("a"));
      w.bytes(moqtBytes("t")); w.integer(0);
    }));
    // negative action
    CHECK_THROWS(bad([](CborWriter& w) { w.array(1); w.array(1); w.integer(-1); }));
  }

  TEST_CASE("Scope count is bounded") {
    auto payload = moqtPayload(101, [](CborWriter& w) {
      for (int i = 0; i < 101; ++i) {
        w.array(1);
        w.array(1);
        w.integer(4);
      }
    });
    CHECK_THROWS_AS(Cwt::decodePayload(payload), InvalidClaimValueError);
  }
}

TEST_SUITE("moqt-reval wire form") {
  TEST_CASE("Accepts integer and fractional seconds") {
    auto t = Cwt::decodePayload(revalPayload([](CborWriter& w) { w.integer(300); }));
    CHECK(t.extended.moqt_reval == 300s);

    // 1.5 as a CBOR half float (its preferred serialization)
    std::vector<uint8_t> f = {0xa1, 0x3a, 0x00, 0x01, 0x00, 0x01,
                              0xf9, 0x3e, 0x00};
    auto tf = Cwt::decodePayload(f);
    CHECK(tf.extended.moqt_reval == 1500ms);
  }

  TEST_CASE("Zero is decoded but means no revalidation") {
    auto t = Cwt::decodePayload(revalPayload([](CborWriter& w) { w.integer(0); }));
    CHECK(t.extended.moqt_reval == 0ms);
    CHECK_FALSE(t.extended.revalidationInterval().has_value());
  }

  TEST_CASE("Non-zero intervals below 1 ms are rejected, not treated as 0") {
    // 0.0004 as a CBOR float64
    std::vector<uint8_t> tiny = {0xa1, 0x3a, 0x00, 0x01, 0x00, 0x01, 0xfb,
                                 0x3f, 0x3a, 0x36, 0xe2, 0xeb, 0x1c, 0x43, 0x2d};
    CHECK_THROWS_AS(Cwt::decodePayload(tiny), InvalidClaimValueError);
  }

  TEST_CASE("Negative, non-finite and non-numeric values are rejected") {
    CHECK_THROWS(Cwt::decodePayload(revalPayload([](CborWriter& w) { w.integer(-1); })));
    CHECK_THROWS(Cwt::decodePayload(revalPayload([](CborWriter& w) { w.text("5"); })));
    std::vector<uint8_t> nan = {0xa1, 0x3a, 0x00, 0x01, 0x00, 0x01,
                                0xfb, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0};
    CHECK_THROWS(Cwt::decodePayload(nan));
    std::vector<uint8_t> neg = {0xa1, 0x3a, 0x00, 0x01, 0x00, 0x01,
                                0xfb, 0xbf, 0xf0, 0, 0, 0, 0, 0, 0};
    CHECK_THROWS(Cwt::decodePayload(neg));
  }

  TEST_CASE("moqt-reval does not require a moqt claim") {
    auto t = Cwt::decodePayload(revalPayload([](CborWriter& w) { w.integer(60); }));
    CHECK_FALSE(t.extended.hasMoqtClaims());
    CHECK(t.extended.revalidationInterval() == 60s);
  }
}
