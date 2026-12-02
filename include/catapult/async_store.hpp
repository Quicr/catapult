#pragma once

/**
 * @file async_store.hpp
 * @brief Completion-based replay and usage stores for event-loop relays.
 *
 * `ReplayStore` and `UsageStateHook` are synchronous: with a networked
 * backend, the admitting thread waits on the round trip. A relay that runs
 * connections on an event loop instead implements these interfaces and
 * admits through `CatTokenValidator::commitAdmission()` / `admitAsync()`.
 *
 * ## Contract for implementations
 *
 * - **Same semantics as the synchronous stores.** Every operation is atomic
 *   across the fleet, with per-entry expiry; see `docs/operations.md` §7.
 * - **Exactly one completion.** `done` is invoked exactly once, on any
 *   thread, possibly before the call returns. A timeout, a lost connection
 *   or any other backend failure completes with `StoreExhausted` (or
 *   `true` for `isRevokedAsync`): never `Admitted`, never silence.
 * - **Arguments are views.** `std::string_view` arguments are valid only
 *   for the duration of the call; copy what outlives it.
 * - **No exceptions.** A store that throws before completing is treated as
 *   `StoreExhausted`; a completion after a throw is ignored.
 */

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

#include "replay_store.hpp"
#include "usage_state.hpp"

namespace catapult {

/// Asynchronous counterpart of `ReplayStore` (DPoP proof `cti`).
class AsyncReplayStore {
 public:
  using Done = std::function<void(ReplayAdmitResult)>;

  virtual ~AsyncReplayStore() = default;

  /// `ReplayStore::admit()`, completing through `done`.
  virtual void admitAsync(std::string_view jti,
                          std::chrono::system_clock::time_point now,
                          std::chrono::seconds window, Done done) = 0;

  /// See `ReplayStore::capabilities()`; checked by the fleet gate.
  virtual StoreCapabilities capabilities() const {
    return StoreCapabilities{StoreAtomicity::PerProcess,
                             StoreDurability::Ephemeral, StoreScope::SingleNode,
                             "unspecified"};
  }
};

/// Asynchronous counterpart of `UsageStateHook` (`catreplay`).
class AsyncUsageStateHook {
 public:
  using AdmitDone = std::function<void(UsageAdmitResult)>;
  /// `true` when revoked, and on any backend failure (fail closed).
  using RevokedDone = std::function<void(bool)>;

  virtual ~AsyncUsageStateHook() = default;

  /// `UsageStateHook::admit()`, completing through `done`.
  virtual void admitAsync(
      std::string_view cti, CatReplayMode mode,
      std::chrono::system_clock::time_point now,
      std::optional<std::chrono::system_clock::time_point> expiry,
      AdmitDone done) = 0;

  /// `UsageStateHook::admitConnection()`, completing through `done`.
  virtual void admitConnectionAsync(
      std::string_view cti, std::string_view connection_id,
      std::chrono::system_clock::time_point now,
      std::chrono::system_clock::time_point retain_until, AdmitDone done) = 0;

  /// `UsageStateHook::isRevoked()`, completing through `done`.
  virtual void isRevokedAsync(std::string_view cti,
                              std::chrono::system_clock::time_point now,
                              RevokedDone done) = 0;

  /// See `UsageStateHook::capabilities()`; checked by the fleet gate.
  virtual StoreCapabilities capabilities() const {
    return StoreCapabilities{StoreAtomicity::PerProcess,
                             StoreDurability::Ephemeral, StoreScope::SingleNode,
                             "unspecified"};
  }
};

/// Runs a synchronous `ReplayStore` inline. For tests and for backends that
/// are already non-blocking (in-memory); it does not make a blocking store
/// asynchronous.
class InlineAsyncReplayStore final : public AsyncReplayStore {
 public:
  explicit InlineAsyncReplayStore(std::shared_ptr<ReplayStore> store)
      : store_(std::move(store)) {}
  void admitAsync(std::string_view jti,
                  std::chrono::system_clock::time_point now,
                  std::chrono::seconds window, Done done) override {
    ReplayAdmitResult r = ReplayAdmitResult::StoreExhausted;
    try {
      r = store_->admit(jti, now, window);
    } catch (...) {
    }
    done(r);
  }
  StoreCapabilities capabilities() const override {
    return store_->capabilities();
  }

 private:
  std::shared_ptr<ReplayStore> store_;
};

/// Runs a synchronous `UsageStateHook` inline; see `InlineAsyncReplayStore`.
class InlineAsyncUsageStateHook final : public AsyncUsageStateHook {
 public:
  explicit InlineAsyncUsageStateHook(std::shared_ptr<UsageStateHook> hook)
      : hook_(std::move(hook)) {}
  void admitAsync(std::string_view cti, CatReplayMode mode,
                  std::chrono::system_clock::time_point now,
                  std::optional<std::chrono::system_clock::time_point> expiry,
                  AdmitDone done) override {
    UsageAdmitResult r = UsageAdmitResult::StoreExhausted;
    try {
      r = hook_->admit(cti, mode, now, expiry);
    } catch (...) {
    }
    done(r);
  }
  void admitConnectionAsync(std::string_view cti,
                            std::string_view connection_id,
                            std::chrono::system_clock::time_point now,
                            std::chrono::system_clock::time_point retain_until,
                            AdmitDone done) override {
    UsageAdmitResult r = UsageAdmitResult::StoreExhausted;
    try {
      r = hook_->admitConnection(cti, connection_id, now, retain_until);
    } catch (...) {
    }
    done(r);
  }
  void isRevokedAsync(std::string_view cti,
                      std::chrono::system_clock::time_point now,
                      RevokedDone done) override {
    bool revoked = true;
    try {
      revoked = hook_->isRevoked(cti, now);
    } catch (...) {
    }
    done(revoked);
  }
  StoreCapabilities capabilities() const override {
    return hook_->capabilities();
  }

 private:
  std::shared_ptr<UsageStateHook> hook_;
};

/// Fleet startup gates for the asynchronous stores; same checks as the
/// synchronous overloads.
void requireFleetCapableReplayBackend(
    const AsyncReplayStore& store,
    FleetRequirements requirements = FleetRequirements{});
void requireFleetCapableUsageBackend(
    const AsyncUsageStateHook& hook,
    FleetRequirements requirements = FleetRequirements{});

}  // namespace catapult
