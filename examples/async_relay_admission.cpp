/**
 * @file async_relay_admission.cpp
 * @brief Admitting MOQT requests on an event loop with asynchronous shared
 *        stores (`admitAsync`, `revalidateAsync`).
 *
 * A relay that runs every connection on one event-loop thread must not wait
 * for a networked replay store. This example shows the shape:
 *
 *   - `EventLoop`        — the relay's single thread; callbacks are posted
 *                          to it.
 *   - `RemoteKv`         — stands in for Redis: every operation completes on
 *                          an I/O thread after a simulated round trip, or
 *                          times out.
 *   - `KvReplayStore` /
 *     `KvUsageStore`     — `AsyncReplayStore` / `AsyncUsageStateHook`
 *                          adapters over it: copy the arguments, give each
 *                          call a deadline, complete exactly once.
 *   - `main()`           — admits a DPoP-bound, single-connection
 *                          (`catreplay` = 1) SUBSCRIBE, rejects the replayed
 *                          proof and a second connection, revalidates the
 *                          stream, and shows a backend stall failing closed.
 *
 * Read with `docs/replay-protection.md` §4.5 and `docs/moqt_scope_design.md`
 * ("Asynchronous admission").
 */

#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "catapult/async_store.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/dpop.hpp"
#include "catapult/token.hpp"
#include "catapult/validator.hpp"

using namespace catapult;
using namespace std::chrono_literals;
using Clock = std::chrono::system_clock;

// ---------------------------------------------------------------------------
// The relay's event loop: one thread runs every posted task in order.
// ---------------------------------------------------------------------------
class EventLoop {
 public:
  void post(std::function<void()> task) {
    {
      std::lock_guard<std::mutex> lock(mu_);
      tasks_.push_back(std::move(task));
    }
    cv_.notify_one();
  }
  /// Run tasks until `pending` drops to zero.
  void runUntilIdle(const int& pending) {
    while (pending > 0) {
      std::unique_lock<std::mutex> lock(mu_);
      cv_.wait(lock, [&] { return !tasks_.empty(); });
      auto task = std::move(tasks_.front());
      tasks_.pop_front();
      lock.unlock();
      task();
    }
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::function<void()>> tasks_;
};

// ---------------------------------------------------------------------------
// A fake networked KV. Each operation runs on an I/O thread after `rtt`;
// `stall` makes the next operations never answer, to show the deadline.
// A real adapter would use the Redis client's async API instead.
// ---------------------------------------------------------------------------
class RemoteKv {
 public:
  std::chrono::milliseconds rtt{2};
  bool stall = false;

  ~RemoteKv() {
    for (auto& t : io_) t.join();
  }

  /// SET key NX PX ttl: true if the key was set.
  void setNx(std::string key, Clock::time_point now, Clock::duration ttl,
             std::function<void(std::optional<bool>)> reply) {
    run(
        [this, key = std::move(key), now, ttl] {
          std::lock_guard<std::mutex> lock(mu_);
          auto it = data_.find(key);
          if (it != data_.end() && it->second.expiry > now) return false;
          data_[key] = {"1", now + ttl};
          return true;
        },
        std::move(reply));
  }

  /// GET key (nullopt-in-optional means "missing").
  void get(
      std::string key, Clock::time_point now,
      std::function<void(std::optional<std::optional<std::string>>)> reply) {
    run(
        [this, key = std::move(key), now]() -> std::optional<std::string> {
          std::lock_guard<std::mutex> lock(mu_);
          auto it = data_.find(key);
          if (it == data_.end() || it->second.expiry <= now)
            return std::nullopt;
          return it->second.value;
        },
        std::move(reply));
  }

  /// Atomic "bind if unbound, or already bound to `value`" (one Lua script
  /// in Redis). true = bound to `value`, false = bound elsewhere.
  void bind(std::string key, std::string value, Clock::time_point now,
            Clock::time_point expiry,
            std::function<void(std::optional<bool>)> reply) {
    run(
        [this, key = std::move(key), value = std::move(value), now, expiry] {
          std::lock_guard<std::mutex> lock(mu_);
          auto it = data_.find(key);
          if (it != data_.end() && it->second.expiry > now &&
              it->second.value != value) {
            return false;
          }
          data_[key] = {value, expiry};
          return true;
        },
        std::move(reply));
  }

 private:
  // Runs `op` on an I/O thread after `rtt` and delivers its result, or
  // delivers nothing if the backend is stalled. `nullopt` = backend error.
  template <typename Op, typename R>
  void run(Op op, std::function<void(std::optional<R>)> reply) {
    const bool stalled = stall;
    const auto delay = rtt;
    std::lock_guard<std::mutex> lock(io_mu_);
    io_.emplace_back([op = std::move(op), reply = std::move(reply), stalled,
                      delay]() mutable {
      if (stalled) return;  // the reply is lost
      std::this_thread::sleep_for(delay);
      reply(op());
    });
  }

  struct Entry {
    std::string value;
    Clock::time_point expiry;
  };
  std::mutex mu_;
  std::unordered_map<std::string, Entry> data_;
  std::mutex io_mu_;
  std::vector<std::thread> io_;
};

// ---------------------------------------------------------------------------
// Deadline helper: completes `done` with `on_timeout` unless the reply
// arrives first. Exactly one of the two wins.
// ---------------------------------------------------------------------------
template <typename R>
std::function<void(R)> withDeadline(std::chrono::milliseconds deadline,
                                    R on_timeout, std::function<void(R)> done) {
  struct Shared {
    std::mutex mu;
    std::function<void(R)> done;
  };
  auto shared = std::make_shared<Shared>();
  shared->done = std::move(done);
  auto fire = [shared](R r) {
    std::function<void(R)> d;
    {
      std::lock_guard<std::mutex> lock(shared->mu);
      d = std::move(shared->done);
      shared->done = nullptr;
    }
    if (d) d(r);
  };
  // A production relay arms a timer on its loop; a detached sleeper keeps
  // the example self-contained.
  std::thread([fire, deadline, on_timeout] {
    std::this_thread::sleep_for(deadline);
    fire(on_timeout);
  }).detach();
  return fire;
}

constexpr auto kDeadline = 50ms;

class KvReplayStore final : public AsyncReplayStore {
 public:
  explicit KvReplayStore(std::shared_ptr<RemoteKv> kv) : kv_(std::move(kv)) {}

  void admitAsync(std::string_view jti, Clock::time_point now,
                  std::chrono::seconds window, Done done) override {
    auto finish = withDeadline<ReplayAdmitResult>(
        kDeadline, ReplayAdmitResult::StoreExhausted, std::move(done));
    // Copy the key: the view is only valid during this call.
    kv_->setNx("dpop:" + std::string(jti), now, window,
               [finish](std::optional<bool> set) {
                 if (!set) return finish(ReplayAdmitResult::StoreExhausted);
                 finish(*set ? ReplayAdmitResult::Admitted
                             : ReplayAdmitResult::Replay);
               });
  }

  StoreCapabilities capabilities() const override {
    return {StoreAtomicity::ClusterWide, StoreDurability::Persistent,
            StoreScope::FleetWide, "example-kv"};
  }

 private:
  std::shared_ptr<RemoteKv> kv_;
};

class KvUsageStore final : public AsyncUsageStateHook {
 public:
  explicit KvUsageStore(std::shared_ptr<RemoteKv> kv) : kv_(std::move(kv)) {}

  // `catreplay` = 2 is not shown; this example fails it closed.
  void admitAsync(std::string_view, CatReplayMode, Clock::time_point,
                  std::optional<Clock::time_point>, AdmitDone done) override {
    done(UsageAdmitResult::StoreExhausted);
  }
  // `catreplay` = 1: bind the token to the first connection.
  void admitConnectionAsync(std::string_view cti, std::string_view conn,
                            Clock::time_point now,
                            Clock::time_point retain_until,
                            AdmitDone done) override {
    auto finish = withDeadline<UsageAdmitResult>(
        kDeadline, UsageAdmitResult::StoreExhausted, std::move(done));
    kv_->bind("use:" + std::string(cti), std::string(conn), now, retain_until,
              [finish](std::optional<bool> bound) {
                if (!bound) return finish(UsageAdmitResult::StoreExhausted);
                finish(*bound ? UsageAdmitResult::Admitted
                              : UsageAdmitResult::Replay);
              });
  }
  void isRevokedAsync(std::string_view cti, Clock::time_point now,
                      RevokedDone done) override {
    // Any error or timeout answers "revoked" (fail closed).
    auto finish = withDeadline<bool>(kDeadline, true, std::move(done));
    kv_->get("rev:" + std::string(cti), now,
             [finish](std::optional<std::optional<std::string>> v) {
               finish(!v || v->has_value());
             });
  }

  StoreCapabilities capabilities() const override {
    return {StoreAtomicity::ClusterWide, StoreDurability::Persistent,
            StoreScope::FleetWide, "example-kv"};
  }

 private:
  std::shared_ptr<RemoteKv> kv_;
};

// ---------------------------------------------------------------------------

int main() {
  // Issuer and client setup (normally separate processes).
  auto issuer_key =
      std::make_shared<HmacSha256Algorithm>(std::vector<uint8_t>(32, 7));
  DpopProofSigner client = DpopProofSigner::generate();

  CatToken t;
  t.core.iss = "https://issuer.example";
  t.core.aud = std::vector<std::string>{"relay.example"};
  t.core.exp = std::chrono::duration_cast<std::chrono::seconds>(
                   Clock::now().time_since_epoch())
                   .count() +
               600;
  t.core.cti = std::vector<uint8_t>{0xA1, 0xB2};
  t.cat.catreplay = CatReplayMode::RejectOnReplay;  // one connection only
  t.withMoqtScope(std::vector<int>{moqt_actions::SUBSCRIBE},
                  MoqtNamespaceMatch::exactly({"live", "sports"}),
                  MoqtBinaryMatch::prefix("cam-"));
  CatConfirmation cnf;
  auto ckt = client.ckt();
  cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
  t.dpop.cnf = cnf;
  const auto token_bytes = issueCwt(t, *issuer_key);

  // Relay startup: the async stores are what the fleet gate checks.
  auto kv = std::make_shared<RemoteKv>();
  MoqtRelayProfile profile;
  profile.issuers = {"https://issuer.example"};
  profile.audiences = {"relay.example"};
  profile.async_replay = std::make_shared<KvReplayStore>(kv);
  profile.async_usage = std::make_shared<KvUsageStore>(kv);
  profile.min_revalidation = 30s;
  const auto validator = CatTokenValidator::forMoqtRelay(profile);
  const CwtVerifier verifier(issuer_key);

  EventLoop loop;
  int pending = 0;

  // One SUBSCRIBE request as the relay sees it.
  MoqtTrackNamespace ns{"live", "sports"};
  const std::string track = "cam-1";
  const auto proof = client.createProof(
      {moqt_actions::SUBSCRIBE, ns.view(), moqtBytes(track)}, token_bytes);
  std::string connection = "42";
  auto contextFor = [&](const std::vector<uint8_t>& p) {
    PolicyContext ctx;
    ctx.presented_token = std::span<const uint8_t>(token_bytes);
    ctx.dpop_proof_bytes = std::span<const uint8_t>(p);
    ctx.moqt_action = moqt_actions::SUBSCRIBE;
    ctx.moqt_namespace = ns.view();
    ctx.moqt_track = moqtBytes(track);
    ctx.connection_id = connection;
    return ctx;
  };

  // Admit on the loop. The callback may run on an I/O thread, so it posts
  // the result back to the loop before touching relay state.
  std::optional<ValidatedCatToken> stream;
  auto admit = [&](const char* label, const std::vector<uint8_t>& p) {
    ++pending;
    loop.post([&, label, p] {
      // The signature check runs here, on the loop thread.
      auto cwt = verifier.verify(token_bytes);
      if (!cwt) {
        std::cout << label << ": rejected, " << rejectionToString(cwt.error())
                  << "\n";
        --pending;
        return;
      }
      validator.admitAsync(
          std::move(cwt->claims), contextFor(p),
          [&, label](Result<ValidatedCatToken, CatErrorCode> r) {
            auto shared = std::make_shared<decltype(r)>(std::move(r));
            loop.post([&, label, shared] {
              if (shared->isSuccess()) {
                std::cout << label << ": admitted\n";
                stream.emplace(std::move(*shared).value());
              } else {
                std::cout << label << ": rejected ("
                          << errorCodeToString(shared->error()) << ")\n";
              }
              --pending;
            });
          });
      // The loop is free here while the store round trip is in flight.
    });
  };

  admit("SUBSCRIBE", proof);
  loop.runUntilIdle(pending);
  admit("SUBSCRIBE replayed proof", proof);
  loop.runUntilIdle(pending);
  connection = "77";  // the same token on another connection
  admit(
      "SUBSCRIBE on connection 77",
      client.createProof({moqt_actions::SUBSCRIBE, ns.view(), moqtBytes(track)},
                         token_bytes));
  loop.runUntilIdle(pending);
  connection = "42";

  // A moqt-reval tick for the open stream.
  if (stream) {
    ++pending;
    validator.revalidateAsync(*stream, contextFor({}), [&](CatErrorCode c) {
      loop.post([&, c] {
        std::cout << "revalidate: " << errorCodeToString(c) << "\n";
        --pending;
      });
    });
    loop.runUntilIdle(pending);
  }

  // The backend stops answering: the deadline turns that into a rejection.
  kv->stall = true;
  const auto fresh = client.createProof(
      {moqt_actions::SUBSCRIBE, ns.view(), moqtBytes(track)}, token_bytes);
  admit("SUBSCRIBE during backend stall", fresh);
  loop.runUntilIdle(pending);
  return 0;
}
