# Operating catapult in a MOQT relay fleet

The runbook for production readiness gate 11 and the backend contract for
gates 4 and 5. It assumes the relay is built with
`CatTokenValidator::forMoqtRelay()`; see `docs/moqt_scope_design.md` for the
API.

## 1. Deployment checklist

| Item | Requirement |
|---|---|
| Validator | `forMoqtRelay()` with expected issuers and audiences, `Deployment::Fleet` |
| Issuer keys | ES256 / PS256, each bound to its issuer with `StaticKeyResolver::add(kid, alg, key, {iss})` |
| DPoP replay store | Shared, atomic `ReplayStore` passing `requireFleetCapableReplayBackend`, or per relay with `dpop_replay_scope = PerRelay` after reviewing `docs/replay-protection.md` §4.6 |
| Usage store | Shared, atomic `UsageStateHook` passing `requireFleetCapableUsageBackend` (only if issuers use `catreplay`) |
| Connection ids | Relay-generated, never client-chosen (not the QUIC DCID); `relay_instance_id` set or left to the per-process default |
| Request facts | `client_ip`, `client_asn`, `alpn`, `request_uri`, `request_method`, `request_headers`, `tls_key_thumbprint` and `client_location` populated wherever issuers use the matching restriction claims |
| Revalidation | `min_revalidation` set and a timer calling `revalidate()` per stream if issuers use `moqt-reval` |
| Clock | NTP-disciplined, alarm above 1 s offset (§3) |
| Metrics | Exported and alerted (§4) |

`forMoqtRelay()` refuses to build when the stores are not fleet-capable, so
a misconfigured relay fails at startup rather than in production.

## 2. Key rotation

Tokens are verified with the key named by their `kid`; overlap is what makes
rotation safe.

1. **Publish** the new key to every relay (add it to the resolver with its
   issuer binding). Relays now accept both keys.
2. **Wait** until every relay reports the new key (config-version metric).
3. **Switch** the issuer to sign with the new key.
4. **Drain**: keep the old key for the longest token lifetime plus the
   validator's clock skew (and the longest `moqt-reval` interval, if streams
   are revalidated).
5. **Remove** the old key. A rise in `catapult.cwt.reject.signature` right
   after removal means the drain was too short; re-add the key.

**Compromise of an issuer key:** remove it everywhere at once (accepting
that valid tokens die with it) and rotate. Removing the key stops **new**
admissions only. It does not end streams already admitted under it:

- `revalidate()` re-checks the token's claims (`exp`, `nbf`, `moqt-reval`,
  scope) but not the key that signed it, and `ValidatedCatToken` does not
  record which key that was.
- Revoking a `cti` (`usageStateKey(iss, cti)`) ends a stream at its next
  `revalidate()` only if the token carries both `cti` and a `catreplay`
  mode. A token forged with the stolen key need carry neither, nor
  `moqt-reval`, and can set any `exp`.

So the relay must end those sessions itself: record the `kid` each
connection was admitted under (`Cwt::decodeHeader(token).kid`) and, on
compromise, close every connection admitted under the removed `kid`. Short
token lifetimes bound how long an unclosed session can last.

**DPoP client keys** are not rotated by the relay: a client gets a new key
by obtaining a new token bound to it.

## 3. Clock synchronisation

Every time decision uses the relay clock: `exp`/`nbf`, DPoP `iat`
freshness, replay retention and revalidation.

* Run NTP/PTP on every relay and alert when the offset exceeds 1 s.
* `clock_skew_seconds` should cover issuer-to-relay drift only; it also
  lengthens every token's life, so keep it small (0–30 s).
* `DpopValidatorConfig::max_future_skew` (default 5 s) bounds client clocks
  running ahead. Clients far behind fail with `IatOutOfWindow`; the fix is
  on the client.
* `forMoqtRelay()` rejects a `request_time` more than 60 s from the relay
  clock; pass the time of the action, not of the connection.

## 4. Metrics and alerts

| Metric | Meaning | Alert |
|---|---|---|
| `catapult.admission.allow` / `reject.*` | Outcome of every `intoValidated()` | Sudden shift in the reject mix |
| `catapult.admission.latency_ns` | End-to-end validation time | p99 above your SLO |
| `catapult.cwt.reject.signature` | Signature / MAC did not verify | Any sustained rate: forgery or a rotation mistake (§2) |
| `catapult.cwt.reject.format` | Malformed token | Spike: client bug or probing |
| `catapult.dpop.reject` | DPoP proof failed | Spike after a client release |
| `catapult.replay.hit` | Replayed DPoP proof | Sustained rate: token theft or a client resending proofs |
| `catapult.replay.store_exhausted` | Replay store full, failing closed | **Page.** DPoP is down for affected clients |
| `catapult.admission.reject.usage_exhausted` | Usage store full | **Page.** |
| `catapult.admission.reject.replay` | `catreplay` / DPoP replay | Sustained rate: stolen tokens |

Also export the store sizes (`ReplayStore::size()`, `UsageStateHook::size()`)
and alert at 70% of capacity.

## 5. Incident response

| Symptom | Likely cause | Action |
|---|---|---|
| `replay.store_exhausted` firing | Store undersized, or one client flooding | Check the top keys hitting `RateLimited` in the logs; lower `per_key_proofs_per_second` or raise capacity; size as `peak proofs/s × typical window` |
| `cwt.reject.signature` up after a deploy | Key removed too early or resolver misconfigured | Re-add the previous key (§2) |
| All DPoP clients failing `IatOutOfWindow` | Relay clock wrong | Fix NTP; the library cannot correct it |
| `MissingRequiredClaimError` naming a context field | Relay not supplying a request fact that tokens now carry | Populate the field; do not strip the claim |
| `TokenRevalidationRequiredError` | Issuer started using `moqt-reval` shorter than `min_revalidation` | Lower `min_revalidation` (and the revalidation timer) or ask the issuer to lengthen it |
| Shared store unavailable | Backend outage | The library fails closed (`StoreExhausted`); admission stops for `catreplay` / DPoP tokens until it recovers. Do not fail open |
| Admissions pending, never completing | Async adapter without a deadline | Complete every backend call with `StoreExhausted` on timeout (§7) |

## 6. Rollout and rollback

* Roll out by relay pool with a canary; compare the canary's reject mix and
  latency with the baseline before widening.
* Library upgrades that tighten validation (new required claims, stricter
  parsing) show up as `reject.other` / `reject.policy` increases; diff the
  canary's rejected tokens before proceeding.
* Rollback is safe in either direction as long as both versions share the
  replay and usage backends and the key set. State written by one version is
  read correctly by the other only if the key derivation is unchanged; the
  usage key (`usageStateKey`) changed in this release, so a rollback across
  it forgets `catreplay` bindings made by the new version. Do not roll back
  across it while single-connection tokens are in flight.

## 7. Shared backend contract (gates 4 and 5)

The in-memory stores are per-process. A fleet needs backends shared by every
relay that accepts the same tokens, with these semantics. Each operation
must be **atomic across the fleet**: two relays racing on the same key must
never both succeed.

### `ReplayStore` (DPoP proof `cti`)

| Call | Semantics | Redis-style |
|---|---|---|
| `admit(key, now, window)` | If `key` exists and has not expired: `Replay`. Otherwise store it with expiry `now + window` and return `Admitted`. Per-entry expiry: never shorten an entry because a later call used a smaller window | `SET key 1 NX PX window_ms` → OK = Admitted, nil = Replay |
| capacity / errors | Return `StoreExhausted` on any backend error or capacity refusal. Never `Admitted` | — |
| `capabilities()` | `ClusterWide`, `Persistent` (survives a restart for at least the longest window), `FleetWide` | — |

### `UsageStateHook` (`catreplay`)

Keys are `usageStateKey(iss, cti)` (32 raw bytes).

| Call | Semantics | Redis-style (one Lua script per call) |
|---|---|---|
| `admitConnection(key, conn, now, retain_until)` | Unbound or expired: bind to `conn` until `retain_until`, `Admitted`. Bound to `conn`: extend, `Admitted`. Bound elsewhere: `Replay`. Revoked: `Revoked` | `GET`; if nil `SET key conn PXAT`; compare |
| `admit(key, RevokeOnReplay, now, expiry)` | First use: record, `Admitted`. Second use: move to revoked until `expiry`, `Revoked` | `SET NX`; on failure `SET rev:key 1 PXAT expiry` |
| `revoke(key)` | Permanent revocation (operator) | `SET rev:key 1` |
| `isRevoked(key, now)` | Read-only; on backend error answer **true** (fail closed) | `EXISTS rev:key` |
| errors | `StoreExhausted`, never `Admitted` | — |

### Asynchronous adapters

Event-loop relays implement `AsyncReplayStore` / `AsyncUsageStateHook`
(`include/catapult/async_store.hpp`) with the same semantics, completing
through a callback, and admit with `admitAsync()`
(`docs/moqt_scope_design.md`, "Asynchronous admission"). Give every
backend call a deadline and complete with `StoreExhausted` when it passes:
a completion that never arrives leaves the request pending forever.

`examples/fleet_adapter_integration.cpp` shows the adapter shape around a
`Backend` interface; replace its fake backend with the real one and run its
checks against it.

## 8. Remaining verification (gates 7 and 8)

* **Interop (gate 7):** exchange tokens and DPoP proofs with another
  draft-ietf-moq-c4m implementation: decode each other's Appendix A vectors,
  then live tokens with `moqt`, `moqt-reval`, `cnf.ckt` / `cnf.jkt` and
  proofs for every action. The provisional labels (`moqt` -65537, `moqt-reval`
  -65538, `actx` -65539, `ath` -65540, composites 324–326) must agree.
* **Scale (gate 8):** run `perf/load_harness` on target hardware against
  the real shared backends with a realistic mix (DPoP share, reconnect and
  expiry churn, revalidation), measure p50/p95/p99 and saturation, and
  include a multi-relay race test on `catreplay=1` tokens.
