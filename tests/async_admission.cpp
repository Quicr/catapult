/**
 * @file async_admission.cpp
 * @brief `prepareAdmission` / `commitAdmission` / `admitAsync` /
 *        `revalidateAsync` with completion-based stores.
 *
 * The deferred stores below queue every operation and complete it only when
 * the test drains the queue, the way a networked backend completes on a
 * later event-loop turn.
 */

#include <doctest/doctest.h>

#include <chrono>
#include <deque>
#include <atomic>
#include <functional>
#include <mutex>
#include <thread>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "catapult/async_store.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/dpop.hpp"
#include "catapult/token.hpp"
#include "catapult/usage_state.hpp"
#include "catapult/validator.hpp"
#include "test_support.hpp"

using namespace catapult;
using Clock = std::chrono::system_clock;

namespace {

int64_t nowS() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             Clock::now().time_since_epoch())
      .count();
}

// const, not constexpr: StoreCapabilities holds a std::string, which GCC 11
// cannot evaluate at compile time.
const StoreCapabilities kShared{StoreAtomicity::ClusterWide,
                                StoreDurability::Persistent,
                                StoreScope::FleetWide, "test-shared"};

// Completions are queued and run by `drain()`, like a backend reply that
// arrives on a later event-loop turn.
struct Loop {
  std::deque<std::function<void()>> queue;
  std::size_t drain() {
    std::size_t n = 0;
    while (!queue.empty()) {
      auto f = std::move(queue.front());
      queue.pop_front();
      f();
      ++n;
    }
    return n;
  }
};

struct DeferredReplayStore final : AsyncReplayStore {
  Loop& loop;
  InMemoryReplayStore inner;
  std::size_t calls = 0;
  bool fail = false;
  explicit DeferredReplayStore(Loop& l) : loop(l) {}
  void admitAsync(std::string_view jti, Clock::time_point now,
                  std::chrono::seconds window, Done done) override {
    ++calls;
    std::string key(jti);  // views do not outlive the call
    loop.queue.push_back([this, key, now, window, done] {
      done(fail ? ReplayAdmitResult::StoreExhausted
                : inner.admit(key, now, window));
    });
  }
  StoreCapabilities capabilities() const override { return kShared; }
};

struct DeferredUsageStore final : AsyncUsageStateHook {
  Loop& loop;
  InMemoryUsageState inner;
  std::size_t calls = 0;
  explicit DeferredUsageStore(Loop& l) : loop(l) {}
  void admitAsync(std::string_view cti, CatReplayMode mode,
                  Clock::time_point now,
                  std::optional<Clock::time_point> expiry,
                  AdmitDone done) override {
    ++calls;
    std::string key(cti);
    loop.queue.push_back([this, key, mode, now, expiry, done] {
      done(inner.admit(key, mode, now, expiry));
    });
  }
  void admitConnectionAsync(std::string_view cti, std::string_view conn,
                            Clock::time_point now,
                            Clock::time_point retain_until,
                            AdmitDone done) override {
    ++calls;
    std::string key(cti), c(conn);
    loop.queue.push_back([this, key, c, now, retain_until, done] {
      done(inner.admitConnection(key, c, now, retain_until));
    });
  }
  void isRevokedAsync(std::string_view cti, Clock::time_point now,
                      RevokedDone done) override {
    ++calls;
    std::string key(cti);
    loop.queue.push_back(
        [this, key, now, done] { done(inner.isRevoked(key, now)); });
  }
  StoreCapabilities capabilities() const override { return kShared; }
};

struct Req {
  MoqtTrackNamespace ns{"cdn", "example.com"};
  std::string track = "/sports/live";
  int action = moqt_actions::SUBSCRIBE;
  MoqtRequest view() const { return {action, ns.view(), moqtBytes(track)}; }
};

CatToken scopedToken() {
  CatToken t;
  t.core.iss = "https://issuer.example";
  t.core.exp = nowS() + 3600;
  t.withMoqtScope(std::vector<int>{moqt_actions::SUBSCRIBE},
                  MoqtNamespaceMatch::exactly({"cdn", "example.com"}),
                  MoqtBinaryMatch::prefix("/sports/"));
  return t;
}

// A DPoP-bound token as the relay sees it, plus its client.
struct Bound {
  HmacSha256Algorithm issuer_key{std::vector<uint8_t>(32, 7)};
  DpopProofSigner client = DpopProofSigner::generate();
  std::vector<uint8_t> token_bytes;
  CatToken decoded;

  Bound() {
    CatToken t = scopedToken();
    CatConfirmation cnf;
    auto ckt = client.ckt();
    cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
    t.dpop.cnf = cnf;
    token_bytes = issueCwt(t, issuer_key);
    decoded = CwtVerifier(test::borrow(issuer_key)).verify(token_bytes)->claims;
  }
  std::vector<uint8_t> proof(const Req& r) const {
    return client.createProof(r.view(), token_bytes);
  }
  PolicyContext ctx(const Req& r, const std::vector<uint8_t>& proof) const {
    PolicyContext c;
    c.presented_token = std::span<const uint8_t>(token_bytes);
    c.dpop_proof_bytes = std::span<const uint8_t>(proof);
    c.moqt_action = r.action;
    c.moqt_namespace = r.ns.view();
    c.moqt_track = moqtBytes(r.track);
    return c;
  }
};

struct Outcome {
  int calls = 0;
  std::optional<CatErrorCode> code;
  AdmissionDone callback() {
    return [this](Result<ValidatedCatToken, CatErrorCode> r) {
      ++calls;
      code = r.isSuccess() ? CatErrorCode::SUCCESS : r.error();
    };
  }
};

CatTokenValidator asyncValidator(std::shared_ptr<AsyncReplayStore> replay,
                                 std::shared_ptr<AsyncUsageStateHook> usage) {
  CatTokenValidator v;
  v.withExpectedIssuers({"https://issuer.example"})
      .withDpopValidator(std::make_shared<DpopProofValidator>())
      .withAsyncReplayStore(std::move(replay))
      .withAsyncUsageStore(std::move(usage));
  return v;
}

}  // namespace

TEST_SUITE("Async admission") {
  TEST_CASE("DPoP admission completes only when the store replies") {
    Loop loop;
    auto replay = std::make_shared<DeferredReplayStore>(loop);
    auto v = asyncValidator(replay, std::make_shared<DeferredUsageStore>(loop));
    Bound b;
    Req r;
    const auto proof = b.proof(r);

    Outcome first;
    v.admitAsync(b.decoded, b.ctx(r, proof), first.callback());
    CHECK(first.calls == 0);  // waiting on the store
    CHECK(loop.drain() == 1);
    CHECK(first.calls == 1);
    CHECK(first.code == CatErrorCode::SUCCESS);

    // The same proof again is a replay, detected by the async store.
    Outcome again;
    v.admitAsync(b.decoded, b.ctx(r, proof), again.callback());
    loop.drain();
    CHECK(again.calls == 1);
    CHECK(again.code == CatErrorCode::REPLAY_ATTACK_DETECTED);
  }

  TEST_CASE("A rejected request touches no store and completes inline") {
    Loop loop;
    auto replay = std::make_shared<DeferredReplayStore>(loop);
    auto v = asyncValidator(replay, std::make_shared<DeferredUsageStore>(loop));
    Bound b;
    Req out_of_scope;
    out_of_scope.track = "/news/live";
    const auto proof = b.proof(out_of_scope);
    Outcome o;
    v.admitAsync(b.decoded, b.ctx(out_of_scope, proof), o.callback());
    CHECK(o.calls == 1);
    CHECK(o.code != CatErrorCode::SUCCESS);
    CHECK(replay->calls == 0);
    CHECK(loop.queue.empty());
  }

  TEST_CASE("prepareAdmission throws like validate and writes nothing") {
    Loop loop;
    auto replay = std::make_shared<DeferredReplayStore>(loop);
    auto v = asyncValidator(replay, std::make_shared<DeferredUsageStore>(loop));
    Bound b;
    Req r;
    const auto proof = b.proof(r);
    auto ctx = b.ctx(r, proof);
    ctx.presented_token.reset();
    CHECK_THROWS_AS((void)v.prepareAdmission(b.decoded, ctx),
                    MissingRequiredClaimError);

    // A prepared admission that is dropped records nothing either.
    {
      auto pending = v.prepareAdmission(b.decoded, b.ctx(r, proof));
      CHECK(pending.needsStore());
    }
    CHECK(replay->calls == 0);
    Outcome o;
    v.admitAsync(b.decoded, b.ctx(r, proof), o.callback());
    loop.drain();
    CHECK(o.code == CatErrorCode::SUCCESS);  // the proof was never consumed
  }

  TEST_CASE("A moved-from pending admission cannot be committed") {
    Loop loop;
    auto replay = std::make_shared<DeferredReplayStore>(loop);
    auto v = asyncValidator(replay, std::make_shared<DeferredUsageStore>(loop));
    Bound b;
    Req r;
    const auto proof = b.proof(r);
    auto pending = v.prepareAdmission(b.decoded, b.ctx(r, proof));
    auto moved = std::move(pending);
    CHECK_FALSE(pending.needsStore());  // NOLINT(bugprone-use-after-move)
    Outcome o;
    v.commitAdmission(std::move(pending), o.callback());  // NOLINT
    CHECK(o.calls == 1);
    CHECK(o.code == CatErrorCode::INVALID_CLAIM_VALUE);
    CHECK(replay->calls == 0);

    Outcome real;
    v.commitAdmission(std::move(moved), real.callback());
    loop.drain();
    CHECK(real.code == CatErrorCode::SUCCESS);
  }

  TEST_CASE("catreplay=1 binds through the async usage store") {
    Loop loop;
    auto usage = std::make_shared<DeferredUsageStore>(loop);
    auto v = asyncValidator(std::make_shared<DeferredReplayStore>(loop), usage);
    CatToken t;
    t.core.iss = "https://issuer.example";
    t.core.exp = nowS() + 600;
    t.core.cti = std::vector<uint8_t>{1, 2, 3};
    t.cat.catreplay = CatReplayMode::RejectOnReplay;

    PolicyContext c1;
    c1.connection_id = "c1";
    PolicyContext c2;
    c2.connection_id = "c2";

    Outcome a, same, other;
    v.admitAsync(t, c1, a.callback());
    loop.drain();
    v.admitAsync(t, c1, same.callback());
    loop.drain();
    v.admitAsync(t, c2, other.callback());
    loop.drain();
    CHECK(a.code == CatErrorCode::SUCCESS);
    CHECK(same.code == CatErrorCode::SUCCESS);
    CHECK(other.code == CatErrorCode::REPLAY_ATTACK_DETECTED);
    CHECK(usage->calls == 3);

    // Missing connection id is caught before any write.
    Outcome none;
    v.admitAsync(t, PolicyContext{}, none.callback());
    CHECK(none.code == CatErrorCode::MISSING_REQUIRED_CLAIM);
    CHECK(usage->calls == 3);
  }

  TEST_CASE("Store failure fails closed") {
    Loop loop;
    auto replay = std::make_shared<DeferredReplayStore>(loop);
    replay->fail = true;
    auto v = asyncValidator(replay, std::make_shared<DeferredUsageStore>(loop));
    Bound b;
    Req r;
    const auto proof = b.proof(r);
    Outcome o;
    v.admitAsync(b.decoded, b.ctx(r, proof), o.callback());
    loop.drain();
    CHECK(o.code == CatErrorCode::REPLAY_ATTACK_DETECTED);
  }

  TEST_CASE("A misbehaving store cannot complete twice or hang on a throw") {
    struct Twice final : AsyncReplayStore {
      void admitAsync(std::string_view, Clock::time_point, std::chrono::seconds,
                      Done done) override {
        done(ReplayAdmitResult::Admitted);
        done(ReplayAdmitResult::Admitted);
        throw std::runtime_error("after completing");
      }
    };
    struct Throws final : AsyncReplayStore {
      void admitAsync(std::string_view, Clock::time_point, std::chrono::seconds,
                      Done) override {
        throw std::runtime_error("backend down");
      }
    };
    Bound b;
    Req r;
    {
      auto v = asyncValidator(std::make_shared<Twice>(), nullptr);
      const auto proof = b.proof(r);
      Outcome o;
      v.admitAsync(b.decoded, b.ctx(r, proof), o.callback());
      CHECK(o.calls == 1);
      CHECK(o.code == CatErrorCode::SUCCESS);
    }
    {
      auto v = asyncValidator(std::make_shared<Throws>(), nullptr);
      const auto proof = b.proof(r);
      Outcome o;
      v.admitAsync(b.decoded, b.ctx(r, proof), o.callback());
      CHECK(o.calls == 1);
      CHECK(o.code == CatErrorCode::REPLAY_ATTACK_DETECTED);
    }
  }

  TEST_CASE("The validator may be destroyed while a commit is in flight") {
    Loop loop;
    Bound b;
    Req r;
    const auto proof = b.proof(r);
    Outcome o;
    {
      auto v = asyncValidator(std::make_shared<DeferredReplayStore>(loop),
                              std::make_shared<DeferredUsageStore>(loop));
      v.admitAsync(b.decoded, b.ctx(r, proof), o.callback());
    }
    CHECK(o.calls == 0);
    loop.drain();
    CHECK(o.code == CatErrorCode::SUCCESS);
  }

  TEST_CASE("Synchronous admission refuses tokens that need the async stores") {
    Loop loop;
    auto v = asyncValidator(std::make_shared<DeferredReplayStore>(loop),
                            std::make_shared<DeferredUsageStore>(loop));
    Bound b;
    Req r;
    const auto proof = b.proof(r);
    CHECK_THROWS_AS(v.validate(b.decoded, b.ctx(r, proof)),
                    MissingRequiredClaimError);
    // A token that needs no store still validates synchronously.
    PolicyContext ctx;
    ctx.moqt_action = r.action;
    ctx.moqt_namespace = r.ns.view();
    ctx.moqt_track = moqtBytes(r.track);
    CHECK_NOTHROW(v.validate(scopedToken(), ctx));
  }

  TEST_CASE("Without async stores, commit uses the synchronous ones inline") {
    CatTokenValidator v;
    v.withExpectedIssuers({"https://issuer.example"})
        .withDpopValidator(std::make_shared<DpopProofValidator>());
    Bound b;
    Req r;
    const auto proof = b.proof(r);
    Outcome first, again;
    v.admitAsync(b.decoded, b.ctx(r, proof), first.callback());
    v.admitAsync(b.decoded, b.ctx(r, proof), again.callback());
    CHECK(first.code == CatErrorCode::SUCCESS);
    CHECK(again.code == CatErrorCode::REPLAY_ATTACK_DETECTED);
  }

  TEST_CASE("revalidateAsync looks up revocation through the async store") {
    Loop loop;
    auto usage = std::make_shared<DeferredUsageStore>(loop);
    auto v = asyncValidator(std::make_shared<DeferredReplayStore>(loop), usage);
    CatToken t;
    t.core.iss = "https://issuer.example";
    t.core.exp = nowS() + 600;
    t.core.cti = std::vector<uint8_t>{9};
    t.cat.catreplay = CatReplayMode::RevokeOnReplay;

    std::optional<ValidatedCatToken> admitted;
    v.admitAsync(t, PolicyContext{},
                 [&](Result<ValidatedCatToken, CatErrorCode> res) {
                   REQUIRE(res.isSuccess());
                   admitted.emplace(std::move(res).value());
                 });
    loop.drain();
    REQUIRE(admitted.has_value());

    std::optional<CatErrorCode> code;
    v.revalidateAsync(*admitted, PolicyContext{},
                      [&](CatErrorCode c) { code = c; });
    CHECK_FALSE(code.has_value());
    loop.drain();
    CHECK(code == CatErrorCode::SUCCESS);

    (void)usage->inner.revoke(usageStateKey(t.core.iss, *t.core.cti));
    code.reset();
    v.revalidateAsync(*admitted, PolicyContext{},
                      [&](CatErrorCode c) { code = c; });
    loop.drain();
    CHECK(code == CatErrorCode::REPLAY_ATTACK_DETECTED);
  }

  TEST_CASE("Completions on other threads; one winner per proof") {
    // Each store call completes on its own thread, as a client library's
    // I/O threads would.
    struct Threaded final : AsyncReplayStore {
      std::mutex mu;
      InMemoryReplayStore inner;
      std::vector<std::thread> threads;
      void admitAsync(std::string_view jti, Clock::time_point now,
                      std::chrono::seconds window, Done done) override {
        std::string key(jti);
        std::lock_guard<std::mutex> lock(mu);
        threads.emplace_back([this, key, now, window, done] {
          done(inner.admit(key, now, window));
        });
      }
      void join() {
        std::lock_guard<std::mutex> lock(mu);
        for (auto& t : threads) t.join();
        threads.clear();
      }
      StoreCapabilities capabilities() const override { return kShared; }
    };
    auto store = std::make_shared<Threaded>();
    auto v = asyncValidator(store, nullptr);
    Bound b;
    Req r;

    constexpr int kProofs = 16;
    constexpr int kAttemptsEach = 4;
    std::vector<std::vector<uint8_t>> proofs;
    for (int i = 0; i < kProofs; ++i) proofs.push_back(b.proof(r));

    std::atomic<int> completions{0}, admitted{0};
    std::vector<std::thread> submitters;
    for (int a = 0; a < kAttemptsEach; ++a) {
      submitters.emplace_back([&] {
        for (const auto& p : proofs) {
          v.admitAsync(b.decoded, b.ctx(r, p),
                       [&](Result<ValidatedCatToken, CatErrorCode> res) {
                         completions.fetch_add(1);
                         if (res.isSuccess()) admitted.fetch_add(1);
                       });
        }
      });
    }
    for (auto& t : submitters) t.join();
    store->join();
    CHECK(completions.load() == kProofs * kAttemptsEach);
    CHECK(admitted.load() == kProofs);
  }

  TEST_CASE("Fleet gate checks the async stores admission will use") {
    Loop loop;
    MoqtRelayProfile p;
    p.issuers = {"https://issuer.example"};
    p.audiences = {"relay"};
    // No shared synchronous store: the async ones are what admission writes.
    p.async_replay = std::make_shared<DeferredReplayStore>(loop);
    p.async_usage = std::make_shared<DeferredUsageStore>(loop);
    CHECK_NOTHROW(CatTokenValidator::forMoqtRelay(p));

    p.async_replay = std::make_shared<InlineAsyncReplayStore>(
        std::make_shared<InMemoryReplayStore>());
    CHECK_THROWS_AS(CatTokenValidator::forMoqtRelay(p),
                    InsufficientBackendCapabilitiesError);
  }
}
