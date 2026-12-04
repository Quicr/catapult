/**
 * @file revalidation_callback.cpp
 * @brief `moqt-reval` enforcement and the RevalidationCallback hook.
 *
 * draft-ietf-moq-c4m §"moqt-reval claim": the claim is a revalidation
 * interval, not a lifetime. A relay that cannot revalidate (or not that
 * often) MUST reject the token; zero means "MUST NOT be revalidated".
 */

#include <doctest/doctest.h>

#include <atomic>
#include <chrono>
#include <string>

#include "catapult/moqt_claims.hpp"
#include "catapult/revalidation_callback.hpp"
#include "catapult/token.hpp"
#include "catapult/validator.hpp"

using namespace catapult;
using namespace std::chrono_literals;

namespace {

class RecordingCallback final : public RevalidationCallback {
 public:
  std::atomic<int> fresh_count{0};
  std::atomic<int> expired_count{0};
  std::chrono::seconds last_interval{0};

  void onRevalidationCheck(RevalidationStatus status, std::string_view,
                           int64_t, std::chrono::seconds reval_interval,
                           std::chrono::seconds) noexcept override {
    if (status == RevalidationStatus::Fresh) {
      fresh_count.fetch_add(1, std::memory_order_relaxed);
    } else {
      expired_count.fetch_add(1, std::memory_order_relaxed);
    }
    last_interval = reval_interval;
  }
};

int64_t nowSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

CatToken makeMoqtToken(std::chrono::seconds reval_interval) {
  CatToken token;
  token.core.iss = "issuer";
  token.core.exp = nowSeconds() + 3600;
  token.informational.iat = nowSeconds();
  token.withMoqtActions<moqt_actions::SUBSCRIBE>(
      MoqtNamespaceMatch::exactly({"ns"}), MoqtBinaryMatch::exact("tr"));
  token.withMoqtRevalidationInterval(reval_interval);
  return token;
}

struct Request {
  MoqtTrackNamespace ns{"ns"};
  std::string track = "tr";
  PolicyContext ctx() const {
    PolicyContext c;
    c.moqt_action = moqt_actions::SUBSCRIBE;
    c.moqt_namespace = ns.view();
    c.moqt_track = moqtBytes(track);
    return c;
  }
};

}  // namespace

TEST_SUITE("moqt-reval") {
  TEST_CASE("Relay that does not revalidate rejects tokens with moqt-reval") {
    Request req;
    CatTokenValidator validator;
    CHECK_THROWS_AS(validator.validate(makeMoqtToken(300s), req.ctx()),
                    TokenRevalidationRequiredError);
  }

  TEST_CASE("Relay that revalidates accepts an interval it supports") {
    Request req;
    CatTokenValidator validator;
    validator.withMoqtRevalidation(60s);
    CHECK_NOTHROW(validator.validate(makeMoqtToken(300s), req.ctx()));
    CHECK_NOTHROW(validator.validate(makeMoqtToken(60s), req.ctx()));
  }

  TEST_CASE("Interval shorter than the relay supports is rejected") {
    Request req;
    CatTokenValidator validator;
    validator.withMoqtRevalidation(60s);
    CHECK_THROWS_AS(validator.validate(makeMoqtToken(30s), req.ctx()),
                    TokenRevalidationRequiredError);
  }

  TEST_CASE("Zero means no revalidation and needs no relay support") {
    Request req;
    CatTokenValidator validator;
    CHECK_NOTHROW(validator.validate(makeMoqtToken(0s), req.ctx()));
  }

  TEST_CASE("A long-lived token is not expired by its reval interval") {
    // Old behaviour treated iat + reval as a lifetime; that is not the
    // claim's meaning.
    Request req;
    CatTokenValidator validator;
    validator.withMoqtRevalidation(1s);
    auto token = makeMoqtToken(60s);
    token.informational.iat = nowSeconds() - 3000;
    CHECK_NOTHROW(validator.validate(token, req.ctx()));
  }

  TEST_CASE("ValidatedCatToken exposes the interval to schedule revalidation") {
    Request req;
    CatTokenValidator validator;
    validator.withMoqtRevalidation(1s);
    auto validated = validator.intoValidated(makeMoqtToken(300s), req.ctx());
    REQUIRE(validated.revalidationInterval().has_value());
    CHECK(*validated.revalidationInterval() == 300s);

    auto none = validator.intoValidated(makeMoqtToken(0s), req.ctx());
    CHECK_FALSE(none.revalidationInterval().has_value());
  }
}

TEST_SUITE("RevalidationCallback") {
  TEST_CASE("Supported interval fires Fresh with the interval") {
    Request req;
    RecordingCallback cb;
    CatTokenValidator validator;
    validator.withRevalidationCallback(&cb).withMoqtRevalidation(10s);
    CHECK_NOTHROW(validator.validate(makeMoqtToken(300s), req.ctx()));
    CHECK(cb.fresh_count.load() == 1);
    CHECK(cb.expired_count.load() == 0);
    CHECK(cb.last_interval == 300s);
  }

  TEST_CASE("Unsupported interval fires Expired before rejecting") {
    Request req;
    RecordingCallback cb;
    CatTokenValidator validator;
    validator.withRevalidationCallback(&cb);
    CHECK_THROWS_AS(validator.validate(makeMoqtToken(300s), req.ctx()),
                    TokenRevalidationRequiredError);
    CHECK(cb.fresh_count.load() == 0);
    CHECK(cb.expired_count.load() == 1);
  }

  TEST_CASE("Callback is not invoked on tokens without moqt-reval") {
    RecordingCallback cb;
    CatTokenValidator validator;
    validator.withRevalidationCallback(&cb);
    CatToken plain;
    plain.core.iss = "issuer";
    plain.core.exp = nowSeconds() + 3600;
    CHECK_NOTHROW(validator.validate(plain));
    CHECK(cb.fresh_count.load() == 0);
    CHECK(cb.expired_count.load() == 0);
  }

  TEST_CASE("NoopRevalidationCallback compiles and runs") {
    Request req;
    NoopRevalidationCallback noop;
    CatTokenValidator validator;
    validator.withRevalidationCallback(&noop).withMoqtRevalidation(1s);
    CHECK_NOTHROW(validator.validate(makeMoqtToken(300s), req.ctx()));
  }
}
