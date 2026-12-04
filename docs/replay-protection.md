# Replay protection design

How catapult stops a captured CAT token or DPoP proof from being used again,
and what changes when one relay becomes many. Backend contracts and the
operational runbook live in [`operations.md`](operations.md); the
fail-closed rules are FC-4 to FC-6 in
[`security-invariants.md`](security-invariants.md).

## 1. Threat

An attacker who observes or steals a token (or a token plus a DPoP proof)
presents it again:

* on a new connection to the same relay,
* on a sibling relay in the same fleet,
* on a relay that has restarted since the first use.

The defence is layered. Which layers apply depends on what the issuer put in
the token.

| Token carries | Replay defence | State kept |
|---|---|---|
| Nothing special (plain bearer) | `exp` / `nbf` only. Replayable until `exp + leeway` | None |
| `cnf` (DPoP-bound) | Proof of possession: each request needs a fresh proof signed by the client key, bound to the token and the action | DPoP proof `cti`, per proof window |
| `catreplay` = 1 | Token bound to the first connection that presents it | `cti` → connection, until `exp + leeway` |
| `catreplay` = 2 | Single use; a second use revokes the `cti` | `cti` used / revoked, until `exp` |

`cnf` and `catreplay` can be combined; both are then enforced.

## 2. Layers

### 2.1 Lifetime (`exp`, `nbf`)

Always checked against the relay clock with `clock_skew_seconds` leeway.
This bounds every other layer: no replay state is kept past
`exp + leeway + 1 s`, because the token is rejected after that anyway.
Bearer tokens without `cnf` or `catreplay` rely on this alone, so issuers
should keep their `exp` short.

### 2.2 DPoP proofs (`cnf`)

`DpopProofValidator` (`include/catapult/dpop.hpp`) checks, per request:

1. The proof is signed by the key named in the token's `cnf`.
2. `ath` equals SHA-256 of the token bytes as presented, so a proof cannot
   be moved to another token.
3. `actx` matches the MOQT action, namespace and track exactly, so a proof
   for SUBSCRIBE `a/b` cannot authorise PUBLISH or another track.
4. `iat` lies within the freshness window: the token's `catdpop` window
   (default 300 s, clamped to `max_window` 3600 s), with at most
   `max_future_skew` (5 s) of client clock running ahead.
5. The proof `cti` has not been seen before (`commit()`).

Step 5 records `key_thumbprint || cti` in a `ReplayStore`. The key prefix
stops one client from pre-burning another client's ids. The entry is kept
only until the proof itself stops being acceptable (`iat + window + 1 s`),
so store size tracks `proof rate × window`, not token lifetime.
`always_detect_replay` (default true) records every proof even when
`catdpop` does not ask for it.

A per-key token bucket (`per_key_proofs_per_second` 50, `per_key_burst`
200) runs before the store write, so one key cannot fill the store and
deny DPoP to everyone else.

A stolen token without the private key is useless. A stolen proof is good
for one use, for one action, inside its window.

### 2.3 `catreplay` (bearer replay control)

Enforced by `CatTokenValidator` through a `UsageStateHook`
(`include/catapult/usage_state.hpp`). Keys are `usageStateKey(iss, cti)`:
SHA-256 over a length-prefixed issuer and `cti`, so two issuers' `cti`
values never collide.

**Mode 1, connection-bound (`admitConnection`).** MOQT sends many requests
on one connection (SETUP, then several SUBSCRIBEs), so strict single use
would break it. Instead the first admission binds the `cti` to a connection
and later admissions succeed only on that connection.

* The binding value is `<relay_instance_id>/<connection_id>`.
  `connection_id` comes from the relay (a counter, a socket handle), never
  from the client (not the QUIC DCID). The instance prefix makes it unique
  across relays sharing a store.
* The binding is kept until `exp + leeway + 1 s`, even after the connection
  closes, so a reconnect with the same token is a replay.
* `cti`, `exp` and `PolicyContext::connection_id` are required.

**Mode 2, single use (`admit(..., RevokeOnReplay, ...)`).** The first use
records the `cti`. A second use returns `Revoked` and moves the `cti` into
the revoked set until `exp`, so every later presentation fails too. `exp`
is required so the revoked set cannot only grow.

**Ordering.** `catreplay` admission is the last step of validation (step 9
in `security-invariants.md` §3). Every check that could reject has already
run, so a token is never consumed by a request that then fails. The store
has no rollback.

**Revalidation.** `revalidate()` (for `moqt-reval`) calls only the read-only
`isRevoked()`. Re-checking a live stream does not count as a new use.

## 3. Failing closed

| Situation | Result |
|---|---|
| `catreplay` set, no `UsageStateHook` installed | Rejected (`ReplayAttackError`); never treated as `None` |
| `cnf` set, no DPoP validator | Rejected |
| Store returns `StoreExhausted` (full, or backend error) | Rejected as a replay |
| Backend throws | DPoP: `ReplayStoreExhausted`; usage: admission aborts |
| `isRevoked()` cannot reach its backend | Must answer `true` |
| `PolicyCache` hit | Still runs DPoP and `cti` admission (FC-6) |
| `VerifiedTokenCache` hit | Skips only signature verification and decode; every claim check, DPoP and `catreplay` admission still run |
| Async store completes with `StoreExhausted`, throws, or completes twice | Rejected; the second completion is ignored |
| Async store never completes | Request stays pending: adapters must enforce a deadline (§4.5) |
| Validator has async stores, caller uses synchronous `validate()` on a DPoP / `catreplay` token | Rejected (`MissingRequiredClaimError`); never falls back to a local store |

A store outage therefore stops admission of DPoP and `catreplay` tokens. It
never lets them through unchecked.

## 4. Single relay vs fleet

The guarantee is only as wide as the store behind it. Each store reports
`StoreCapabilities` (`include/catapult/store_capabilities.hpp`):

| Capability | In-memory stores | What a fleet needs |
|---|---|---|
| `atomicity` | `PerProcess` | `ClusterWide`: two relays racing on one key never both get `Admitted` |
| `scope` | `SingleNode` | `FleetWide`: every relay that accepts the same tokens sees the same state |
| `durability` | `Ephemeral` | `Persistent`: state survives a restart for the longest retention period |

### 4.1 What is per instance and what is shared

| State | Where it lives | Scope with in-memory stores | Scope with a shared backend |
|---|---|---|---|
| DPoP proof `cti` (`ReplayStore`) | Backend | Per process | Fleet-wide |
| `catreplay` bindings and revocations (`UsageStateHook`) | Backend | Per process | Fleet-wide |
| `relay_instance_id` | Validator | Per process (random default) | Per process, by design |
| `connection_id` | Relay | Per connection | Per connection, by design |
| Per-key DPoP rate limiter | `DpopProofValidator` | Per process | **Still per process** |
| Parsed-key cache | `DpopProofValidator` | Per process | Per process (no security role) |
| Verified tokens (`VerifiedTokenCache`) | Relay | Per process | Per process; call `clear()` after removing or rotating a key |
| Clock | Host | Per host | Per host; keep NTP in sync |

### 4.2 Single relay (`Deployment::SingleRelay`)

One process accepts the tokens; no peer accepts the same ones.

* `InMemoryReplayStore` and `InMemoryUsageState` are enough. They are
  sharded, mutex-guarded and bounded, and `admit()` is atomic across all
  threads in the process.
* Every guarantee in §2 holds within the process.
* **Restart gap.** The stores are ephemeral. After a restart:
  * a DPoP proof still inside its window can be used once more;
  * a `catreplay` = 1 token can bind to a new connection;
  * a `catreplay` = 2 token can be used once more, and stored revocations
    are gone.

  The exposure lasts up to the longest proof window (DPoP) or token `exp`
  (`catreplay`). Accept it only when token lifetimes are short compared
  with uptime, or plug in a persistent backend even for one relay.
* Set `deployment = Deployment::SingleRelay` explicitly. It is not the
  default.

### 4.3 Fleet (`Deployment::Fleet`, the default)

Several relays accept the same tokens, for example behind anycast or a load
balancer, or on reconnect to a different PoP.

**With in-memory stores, replay protection is per instance only.** A proof
or `catreplay` token used on relay A is fresh on relay B. Mode 1 is then
"one connection per relay", and mode 2 is "one use per relay".

To stop that configuration from shipping, `forMoqtRelay()` checks the stores
at startup when `deployment == Fleet`:

* No DPoP validator: `InsufficientBackendCapabilitiesError`.
* The DPoP `ReplayStore` must pass `requireFleetCapableReplayBackend()`,
  unless `dpop_replay_scope = PerRelay` (§4.6).
* If a usage hook is installed, it must pass
  `requireFleetCapableUsageBackend()`. With no hook, `catreplay` tokens are
  rejected outright, which is safe.

`FleetRequirements` defaults to requiring all three capabilities. The
in-memory stores meet none of them, so a fleet built on them fails at
startup, not in production.

With a shared backend that meets the contract in `operations.md` §7:

* **DPoP.** A proof admitted anywhere is a replay everywhere for the rest of
  its window.
* **`catreplay` = 1.** The first relay to admit the token binds it to
  `relayA/<conn>`. Relay B's binding `relayB/<conn>` differs, so B gets
  `Replay` even if its local connection id happens to be equal. Atomicity
  decides a race between two relays: exactly one binds.
* **`catreplay` = 2.** One use across the whole fleet; a second use anywhere
  revokes it everywhere.
* **Restarts** lose nothing, because the backend is persistent.

`relay_instance_id` defaults to a random value per process, which is
correct. If you set it yourself (for example to a hostname for logs), it
must be unique per running process. Two processes sharing an id plus a
colliding `connection_id` would see each other's bindings as "same
connection".

### 4.4 Fleet caveats

* **Rate limiting is per instance.** Each `DpopProofValidator` has its own
  token bucket, so one client key spread across N relays can write about
  N × `per_key_proofs_per_second` entries into the shared store. Size the
  store for that, or rate-limit in the backend.
* **Clocks.** Each relay judges `exp`, `nbf`, `iat` and retention by its own
  clock. Retention is computed by the admitting relay, so a relay with a
  slow clock can make an entry expire early for the whole fleet. Keep NTP
  tight; `clock_skew_seconds` should cover issuer drift, not relay drift.
* **Rollback.** `usageStateKey` changed in this release. Rolling back across
  that change loses `catreplay` bindings that are still live (see
  `operations.md` §6).
* **Not yet verified.** No shared backend ships in-tree;
  `examples/fleet_adapter_integration.cpp` shows the adapter shape. The
  multi-relay race test on `catreplay` = 1 is part of production gate 8.

### 4.5 Synchronous vs asynchronous stores

The guarantees above do not depend on how the store is called. What changes
is who waits for the round trip.

| | Synchronous (`ReplayStore`, `UsageStateHook`) | Asynchronous (`AsyncReplayStore`, `AsyncUsageStateHook`) |
|---|---|---|
| Entry point | `intoValidated()` / `validate()` | `admitAsync()`, or `prepareAdmission()` + `commitAdmission()` |
| Calling thread during a store round trip | Blocked | Free; the result arrives through a callback |
| Fits | Thread-per-request relays, worker pools, in-memory stores | Event-loop relays (one thread, many connections) with a networked store |
| Store round trips per admission | 0–2 | 0–2, the same |
| Revalidation | `revalidate()` | `revalidateAsync()` |

**How the async path keeps the same guarantees.** Admission is split at
the point where the synchronous path starts writing:

1. `prepareAdmission()` runs every check (temporal, issuer and audience,
   DPoP signature and binding, composites, policy, restrictions, scope, and
   the `catreplay` preconditions such as `connection_id`) and writes
   nothing. A request that fails here consumes neither the proof nor the
   token, exactly as in the synchronous path.
2. `commitAdmission()` performs only the two writes, in the same order:
   the DPoP proof `cti` (after the per-key rate limit), then the
   `catreplay` binding. A failed first write skips the second.

Further properties:

* **Exactly one completion.** The callback runs once: inline when nothing
  needs a store, otherwise on the thread that completes the last write.
  Duplicate completions and complete-then-throw are ignored.
* **Fails closed.** `StoreExhausted`, an exception, or a revocation lookup
  that answers `true` on error are all rejections.
* **No silent downgrade.** With async stores configured, the fleet gate
  checks those stores, and synchronous admission of a token that needs a
  store throws instead of using the DPoP validator's in-process store.
* **Lifetime.** The in-flight operation owns the stores and the token, so a
  validator can be replaced (for example on config reload) while commits
  are pending.
* **A moved-from `PendingAdmission` cannot commit**, so an empty token is
  never admitted.

**What the adapter owns.**

* **A deadline on every backend call.** The library has no timer of its
  own. A completion that never arrives leaves the request pending, and
  the client sees a hung SUBSCRIBE rather than an error. Complete with
  `StoreExhausted` (or `true` for `isRevokedAsync`) when the deadline
  passes.
* **Copy the arguments.** `string_view` arguments are valid only during
  the call.
* **Hop back to the loop.** Completions can arrive on the client library's
  I/O threads. Post the result back to the connection's loop before
  touching connection state.

`examples/async_relay_admission.cpp` is a runnable version: one event-loop
thread, a simulated networked KV with per-call deadlines, DPoP and
`catreplay` = 1 admission, revalidation, and a backend stall failing closed.

### 4.6 DPoP replay scope: fleet or per relay

`MoqtRelayProfile::dpop_replay_scope` decides whether DPoP proof `cti`s are
unique across the fleet or only within each relay. It does not affect the
`catreplay` usage store, which a `Fleet` deployment always gates.

| | `Fleet` (default) | `PerRelay` |
|---|---|---|
| Proof replay store | Must pass `requireFleetCapableReplayBackend()` | Per process (in-memory is fine) |
| Cost per DPoP admission | One shared-store round trip | None |
| Shared-store outage | DPoP admission stops fleet-wide (fail closed) | No effect on DPoP |
| Residual risk | None beyond using a proof before the real client | One replay of a captured proof per sibling relay (below) |
| Startup | Silent | Logs a warning |

**Why per relay is a legitimate choice.** draft-ietf-moq-c4m requires the
`cti` check of "the relay" (Relay Validation step 7) and asks for shared
state only for `catreplay` bearer tokens ("SHOULD share "cti" bindings ...
or use DPoP"). RFC 9449 deployments commonly keep `jti` caches per
instance, with shared stores optional. Token theft alone is already useless
against DPoP; a per-relay store only weakens protection against a
**captured proof**.

**The risk you accept with `PerRelay`.**

* *Needs:* the token bytes **and** a proof the client already sent, used
  within the proof window (`catdpop` window, default 60 s). Proofs only
  travel inside TLS, so the realistic sources are relay logs or packet
  captures, a compromised relay, or client-side logs. A fully compromised
  client holds the key and can mint proofs, so no replay store helps there.
* *Gets:* the **same** action, namespace and track (bound by `actx`), once on
  each sibling relay that accepts the token's `aud`.
* *Lasts:* an admitted subscription persists. `revalidate()` re-checks the
  token but no proof, so a replayed SUBSCRIBE can run until the token
  expires or its `cti` is revoked, not just for the proof window.

| Replayed proof for | Severity |
|---|---|
| SUBSCRIBE, FETCH, TRACK_STATUS | Medium: an extra viewer of a track the token already grants |
| PUBLISH, PUBLISH_NAMESPACE | High: publishing into the namespace via another relay |
| SETUP | Low: every later action still needs its own proof |

**Mitigations when choosing `PerRelay`:**

1. Never log proofs or token bytes on relays.
2. Keep the `catdpop` window short (30–60 s).
3. Scope `aud` to a region or relay cluster, so fewer relays accept a
   replay.
4. Keep tokens short-lived with `moqt-reval`, which bounds how long a
   replayed subscription lives.
5. Keep publishers on `Fleet` scope: put PUBLISH-capable tokens behind a
   relay group with a shared proof store, or issue them a distinct `aud`
   served by such a group.

The gap closes completely without shared state once proofs are bound to a
relay or connection (for example a TLS exporter in `actx`); that is open
spec issue M-19.

## 5. Choosing a configuration

| Deployment | DPoP store | Usage store | `deployment` |
|---|---|---|---|
| Tests, local development | In-memory | In-memory | `SingleRelay` |
| One relay, short-lived tokens, restart gap acceptable | In-memory | In-memory | `SingleRelay` |
| One relay, no restart gap allowed | Persistent adapter | Persistent adapter | `SingleRelay` |
| More than one relay accepting the same tokens | Shared adapter (`ClusterWide`, `FleetWide`, `Persistent`) | Same, if issuers use `catreplay` | `Fleet` |
| Subscriber fleet on DPoP, shared store not wanted for proofs (§4.6) | In-memory, `dpop_replay_scope = PerRelay` | Shared adapter, if issuers use `catreplay` | `Fleet` |
| Fleet with `catreplay` bearer tokens | Either of the above | **Shared adapter, required** (otherwise "single connection" becomes "one connection per relay") | `Fleet` |

## 6. Worked example: a regional relay fleet

A hypothetical live-streaming service, `live.example.com`, runs MOQT relays
in three regions. The example shows how the pieces in §2–§4 are configured
and what happens on the wire. The Redis adapters below are sketches: no
shared backend ships in-tree (see `examples/fleet_adapter_integration.cpp`
for the adapter shape).

### 6.1 Topology

```
                    issuer: https://auth.live.example.com
                    (mints tokens with aud = one region)
                                   │
        ┌──────────────────────────┼──────────────────────────┐
        ▼                          ▼                          ▼
  us-east (8 relays)        eu-west (8 relays)         ap-south (8 relays)
  anycast / L4 LB           anycast / L4 LB            anycast / L4 LB
  aud = relay.us-east...    aud = relay.eu-west...     aud = relay.ap-south...
        │                          │                          │
  Redis Cluster us-east     Redis Cluster eu-west      Redis Cluster ap-south
  (replay + usage keys)     (replay + usage keys)      (replay + usage keys)
```

The key design choice is **scoping tokens to a region with `aud`**. A
"fleet" in §4 means every relay that accepts the same tokens. A relay in
eu-west rejects a token minted for us-east (`InvalidAudienceError`) before
any replay state is touched, so each region's store only has to be atomic
across that region's relays. The alternative, one global audience, needs one
global store and puts a cross-region round trip on every admission.

Inside a region the load balancer may send a reconnect, or an attacker, to
any of the 8 relays, so all 8 share one store.

### 6.2 Token profile (issuer side)

| Claim | Value | Why |
|---|---|---|
| `iss` | `https://auth.live.example.com` | Matched against `issuers` |
| `aud` | `relay.eu-west.live.example.com` | Pins the token to one region's fleet |
| `exp` | now + 10 min | Bounds every retention period below |
| `cti` | 16 random bytes | Key for `catreplay` state |
| `cnf.ckt` | RFC 9679 thumbprint of the client's DPoP key | Token useless without the key |
| `catdpop` | `{0: 60, 1: true}` (60 s window, replay-detect proofs) | Short proof window keeps the DPoP store small |
| `catreplay` | 1 for bearer-only clients; absent for DPoP clients | See 6.6 |
| `moqt` | SUBSCRIBE, FETCH on `("live.example.com", "sports")`, tracks `video-*` | Limits what a proof can authorise |

```cpp
auto token = CatToken::builder()
                 .issuer("https://auth.live.example.com")
                 .audience("relay.eu-west.live.example.com")
                 .expiresIn(std::chrono::minutes{10})
                 .tokenId(randomBytes(16))
                 .build();
token.withMoqtActions<moqt_actions::SUBSCRIBE, moqt_actions::FETCH>(
    MoqtNamespaceMatch::exactly({"live.example.com", "sports"}),
    MoqtBinaryMatch::prefix("video-"));

CatConfirmation cnf;
const Sha256Digest ckt = client_key.ckt();
cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
token.withConfirmation(std::move(cnf));

CatDpopSettings catdpop;
catdpop.window_seconds = 60;
catdpop.honor_jti = true;
token.withDpopClaim(std::move(catdpop));
```

### 6.3 Shared store layout (Redis Cluster, one per region)

All keys for one token or proof carry the same hash tag `{…}`, so a Lua
script touching both `use:` and `rev:` runs on one shard and stays atomic.

| Key | Value | TTL | Written by |
|---|---|---|---|
| `dpop:{hex(thumbprint‖cti)}` | `1` | proof `iat + window + 1 s` | `ReplayStore::admit` |
| `use:{hex(usageStateKey)}` | `<relay_instance_id>/<connection_id>` (mode 1) or `1` (mode 2) | `exp + leeway + 1 s` | `admitConnection` / `admit` |
| `rev:{hex(usageStateKey)}` | `1` | `exp` (replay-triggered) or none (operator `revoke`) | `admit` mode 2, `revoke` |

`admitConnection` as one script (Redis 7+ for `PEXPIREAT … GT`):

```lua
-- KEYS[1] = use:{k}  KEYS[2] = rev:{k}
-- ARGV[1] = "<relay_instance_id>/<connection_id>"  ARGV[2] = retain_until_ms
if redis.call('EXISTS', KEYS[2]) == 1 then return 'REVOKED' end
local bound = redis.call('GET', KEYS[1])
if not bound then
  redis.call('SET', KEYS[1], ARGV[1], 'PXAT', ARGV[2])
  return 'ADMITTED'
end
if bound == ARGV[1] then
  redis.call('PEXPIREAT', KEYS[1], ARGV[2], 'GT')  -- extend, never shorten
  return 'ADMITTED'
end
return 'REPLAY'
```

`admit(…, RevokeOnReplay, …)`:

```lua
-- KEYS[1] = use:{k}  KEYS[2] = rev:{k}  ARGV[1] = exp_ms
if redis.call('EXISTS', KEYS[2]) == 1 then return 'REVOKED' end
if redis.call('SET', KEYS[1], '1', 'NX', 'PXAT', ARGV[1]) then
  return 'ADMITTED'
end
redis.call('SET', KEYS[2], '1', 'PXAT', ARGV[1])
return 'REVOKED'
```

DPoP admission is a plain `SET dpop:{k} 1 NX PX <window_ms>`.

**Replication caveat.** Redis replicates asynchronously. If a shard primary
fails right after acknowledging a write, the promoted replica may not have
it, and that `cti` is admissible once more. Have the adapter follow each
write with `WAIT 1 <timeout>` and return `StoreExhausted` if no replica
acknowledges in time. Run AOF persistence so a full-cluster restart keeps
state. If even that window is unacceptable, use a store with synchronous
consensus (etcd, FoundationDB, a SERIALIZABLE database). Only then is
reporting `ClusterWide` strictly true.

### 6.4 Adapters (sketch)

```cpp
class RedisReplayStore final : public ReplayStore {
 public:
  RedisReplayStore(std::shared_ptr<RedisCluster> r, std::string name)
      : redis_(std::move(r)), name_(std::move(name)) {}

  ReplayAdmitResult admit(std::string_view key, Clock::time_point,
                          std::chrono::seconds window) override {
    // SET dpop:{hex(key)} 1 NX PX window_ms, then WAIT 1 20ms.
    auto r = redis_->setNxPx("dpop:{" + hex(key) + "}", window, /*wait=*/1);
    if (!r) return ReplayAdmitResult::StoreExhausted;  // timeout, no replica ack
    return *r ? ReplayAdmitResult::Admitted : ReplayAdmitResult::Replay;
  }
  void purgeExpired(Clock::time_point, std::chrono::seconds) override {}  // Redis TTLs
  std::size_t size() const override { return 0; }  // export from Redis INFO instead

  StoreCapabilities capabilities() const override {
    return {StoreAtomicity::ClusterWide, StoreDurability::Persistent,
            StoreScope::FleetWide, name_};
  }

 private:
  std::shared_ptr<RedisCluster> redis_;
  std::string name_;
};

// RedisUsageStore : UsageStateHook has the same shape:
//   admitConnection -> EVALSHA of the 6.3 script, mapped to UsageAdmitResult
//   admit           -> EVALSHA of the RevokeOnReplay script
//   revoke          -> SET rev:{k} 1           (operator action, no TTL)
//   isRevoked       -> EXISTS rev:{k}; on any error return true
//   every error     -> StoreExhausted, never Admitted
```

**Event-loop relays** implement the async interfaces instead. Same Redis
commands, a callback instead of a return value, and a deadline on each
call:

```cpp
class RedisAsyncReplayStore final : public AsyncReplayStore {
 public:
  void admitAsync(std::string_view key, Clock::time_point,
                  std::chrono::seconds window, Done done) override {
    auto finish = withDeadline(20ms, ReplayAdmitResult::StoreExhausted,
                               std::move(done));        // exactly-once
    redis_->setNxPxAsync("dpop:{" + hex(key) + "}", window,  // copies key
        [finish](std::optional<bool> set) {             // on an I/O thread
          if (!set) return finish(ReplayAdmitResult::StoreExhausted);
          finish(*set ? ReplayAdmitResult::Admitted : ReplayAdmitResult::Replay);
        });
  }
  // capabilities() as above
};
// RedisAsyncUsageStore : AsyncUsageStateHook, same scripts as RedisUsageStore;
// isRevokedAsync completes `true` on error or timeout.
```

Both adapters report `Persistent`. `MoqtRelayProfile` applies one
`FleetRequirements` to both stores, and its default requires persistence, so
an ephemeral DPoP store fails the startup gate unless you relax
`fleet_requirements` (which then relaxes it for the usage store too).

### 6.5 Relay startup (every relay in eu-west)

```cpp
CatTokenValidator buildValidator(const RelayEnv& env) {
  auto redis = RedisCluster::connect(env.redis_seeds,  // eu-west cluster only
                                     {.timeout = std::chrono::milliseconds{20}});
  auto replay = std::make_shared<RedisReplayStore>(redis, "redis:eu-west");
  auto usage  = std::make_shared<RedisUsageStore>(redis, "redis:eu-west");

  DpopValidatorConfig dpop_cfg;
  dpop_cfg.default_window = std::chrono::seconds{60};
  dpop_cfg.max_window = std::chrono::seconds{300};   // ceiling for catdpop
  dpop_cfg.max_future_skew = std::chrono::seconds{5};
  dpop_cfg.per_key_proofs_per_second = 50.0;         // per relay, see 6.7
  dpop_cfg.per_key_burst = 200;

  MoqtRelayProfile p;
  p.issuers = {"https://auth.live.example.com"};
  p.audiences = {"relay.eu-west.live.example.com"};  // this region only
  p.dpop = std::make_shared<DpopProofValidator>(dpop_cfg, replay);
  p.usage = usage;
  p.min_revalidation = std::chrono::seconds{30};
  p.clock_skew_seconds = 5;
  p.deployment = MoqtRelayProfile::Deployment::Fleet;  // the default
  // Pod name for logs plus a per-boot nonce. Must differ on every process
  // start: connection counters restart at 0, so a stable id would let a new
  // connection "eu-7/42" match a binding made before the restart.
  p.relay_instance_id = env.pod_name + "-" + hex(randomBytes(4));

  // Throws InsufficientBackendCapabilitiesError if either store does not
  // report ClusterWide + Persistent + FleetWide. The relay then exits and
  // the orchestrator keeps it out of rotation.
  return CatTokenValidator::forMoqtRelay(std::move(p));
}
```

### 6.6 Per-request admission

```cpp
// Called for SETUP and for every SUBSCRIBE / FETCH / ... on the connection.
std::optional<ValidatedCatToken> Relay::admit(const Connection& conn,
                                              const MoqtMessage& msg) {
  PolicyContext ctx;
  ctx.presented_token  = conn.token_bytes;      // exactly as received
  ctx.dpop_proof_bytes = msg.dpop_proof;        // fresh proof per message
  ctx.moqt_action      = msg.action;            // from the MOQT message,
  ctx.moqt_namespace   = msg.track_namespace;   //   never from the proof
  ctx.moqt_track       = msg.track_name;
  ctx.connection_id    = conn.id;               // relay counter, e.g. "42"
  ctx.client_ip        = conn.peer_ip;
  ctx.request_time     = std::chrono::system_clock::now();
  auto cwt = issuer_.verify(conn.token_bytes);  // a CwtVerifier
  if (!cwt) {
    log_.info("reject: {}", rejectionToString(cwt.error()));
    return std::nullopt;
  }
  try {
    return validator_.intoValidated(std::move(cwt->claims), ctx);
  } catch (const ReplayAttackError&) {
    // DPoP replay, catreplay replay/revoked, or a store that could not answer.
    metrics_.inc("catapult.admission.reject.replay");
  } catch (const DpopValidationError& e) {
    log_.warn("dpop: {}", e.what());
  } catch (const CatError& e) {
    log_.info("reject: {}", e.what());
  }
  return std::nullopt;  // send the MOQT error for this request
}
```

On an event loop, the same admission without blocking the loop thread
(set `p.async_replay` / `p.async_usage` at startup instead of `p.usage`):

```cpp
void Relay::admitAsync(ConnectionPtr conn, MoqtMessage msg) {
  PolicyContext ctx = contextFor(*conn, msg);           // as above
  auto cwt = issuer_.verify(conn->token_bytes);
  if (!cwt) return conn->reject(msg, cwt.error());
  // Checks run now, on the loop; only the store writes are asynchronous.
  validator_.admitAsync(std::move(cwt->claims), ctx,
      [loop = loop_, conn, msg](Result<ValidatedCatToken, CatErrorCode> r) {
        auto res = std::make_shared<decltype(r)>(std::move(r));
        loop->post([conn, msg, res] {                   // back on the loop
          if (res->isSuccess()) conn->accept(msg, std::move(*res).value());
          else conn->reject(msg, res->error());
        });
      });
}
```

**`catreplay` = 1 or DPoP?** They solve the same problem. DPoP already makes
a stolen token useless, and DPoP clients can reconnect with the same token.
`catreplay` = 1 is for clients that cannot hold a key, and it costs them a
fresh token on every reconnect (6.8, t = 90 s). Issue one or the other per
client class; both together is allowed but rarely worth it.

### 6.7 Sizing (eu-west)

| Input | Value |
|---|---|
| Concurrent sessions | 200,000 |
| Proofs per session per second (SETUP, SUBSCRIBE, FETCH, updates) | 0.2 average |
| Proof retention | at most `window + 1 s` = 61 s |
| Token lifetime | 10 min |

* DPoP keys live: 200,000 × 0.2 × 61 ≈ **2.4 M**, about 250 MB at ~100 B each.
* Usage keys live: one per token still inside `exp + leeway`, about
  200,000 to 400,000 with 10-minute tokens refreshed before expiry.
* Worst case for one abusive client key: the per-key limiter is per relay,
  so spread over 8 relays it can write 8 × 50 × 61 ≈ **24,000** DPoP keys.
  Size headroom for that, or enforce a per-key limit inside Redis.

### 6.8 What happens, step by step

Alice (DPoP client, `catreplay` = 1 for illustration) in Paris; Mallory has
copied her token and one proof from a debug log.

| Time | Event | Relay | Store operation | Result |
|---|---|---|---|---|
| 0 s | Alice connects, SETUP with proof p1 | eu-7, conn 42 | `SET dpop:{p1} NX` ok; bind `use:{T}` → `eu-7-a1f3/42` | Admitted |
| 2 s | SUBSCRIBE `video-1080p`, proof p2 | eu-7, conn 42 | `SET dpop:{p2} NX` ok; binding matches, TTL extended | Admitted |
| 3 s | Mallory sends token + p2 | eu-3 (LB) | `SET dpop:{p2} NX` fails | `Replay` → rejected |
| 4 s | Mallory makes a fresh proof with her own key | eu-3 | none: proof key ≠ `cnf.ckt` | `KeyNotBound` → rejected |
| 5 s | Same, but T were a bearer token with `catreplay` = 1 | eu-3, conn 9 | binding is `eu-7-a1f3/42` ≠ `eu-3-77c0/9` | `Replay` → rejected |
| 6 s | Mallory sends T to us-east | us-east-2 | none | `InvalidAudienceError` |
| 30 s | `moqt-reval` tick on Alice's stream | eu-7 | `EXISTS rev:{T}` → 0 | Stream continues |
| 90 s | Alice's Wi-Fi drops; she reconnects with T | eu-2, conn 3 | binding is `eu-7-a1f3/42` | `Replay`: client must fetch a new token |
| 5 min | eu-7 crashes and restarts | eu-7 | new instance id `eu-7-c09e`; Redis keeps all state | No replay window |
| 6 min | Shard holding `use:{T}` fails over (≈ 5 s) | any | writes time out → `StoreExhausted`; `isRevoked` errors → `true` | New admissions for keys on that shard fail; **live `catreplay` streams on it are cut at their next revalidation** |
| 10 min + 5 s | `exp + leeway` passes | — | Redis expires `use:{T}` | T rejected as expired anyway |

The 6-minute row is the operational trade-off of failing closed: a store
outage stops new admissions and, through revalidation, ends existing
`catreplay` streams. Alert on `catapult.replay.store_exhausted` and size
Redis for fast failover.

### 6.9 Rollout checklist

1. Issuer mints regional `aud` values; clients pick the region's token
   endpoint.
2. One Redis Cluster per region, AOF on, replicas ≥ 1, Redis 7+.
3. Adapters return `StoreExhausted` on every error and `WAIT 1` after writes.
4. Relays start with `Deployment::Fleet`; a relay that fails the gate never
   enters the load balancer.
5. `relay_instance_id` changes on every process start.
6. `connection_id` is a relay-local counter, never the QUIC DCID.
7. NTP on relays; `clock_skew_seconds` covers issuer drift only.
8. Dashboards: `catapult.replay.hit`, `catapult.replay.store_exhausted`,
   `catapult.admission.reject.replay`, Redis memory and failover events.
9. Before launch, run the multi-relay race test: N relays admit the same
   `catreplay` = 1 token at once and exactly one binds (production gate 8).
