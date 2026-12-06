# MOQT authorization: the `moqt`, `moqt-reval` and DPoP claims

This describes how catapult implements
[draft-ietf-moq-c4m](https://github.com/moq-wg/CAT-4-MOQT) (CAT-4-MOQT,
version 1), tracked at `moq-wg/CAT-4-MOQT` main `55d8a2e`. The draft's
Appendix A vectors live in `tests/test_data/c4m_draft_latest_vectors.json`
and are exercised by `tests/test_vectors_c4m_latest.cpp`.

## Claim labels

The draft leaves its claim keys as TBD. catapult uses the RFC 8392 Private
Use keys the draft's vectors use, and the next two for the DPoP proof
claims:

| Claim        | Label    | Where              |
|--------------|----------|--------------------|
| `moqt`       | `-65537` | token              |
| `moqt-reval` | `-65538` | token              |
| `actx`       | `-65539` | DPoP proof payload |
| `ath`        | `-65540` | DPoP proof payload |

Swap them in `moqt_claims.hpp` / `dpop.hpp` together once IANA assigns
values; the wire form is otherwise incompatible.

## `moqt` claim

```
moqt-value = { 0 => [ + moqt-scope ], * int => any }
moqt-scope = [ actions, ? [ + ns-match ], ? track-match ]
ns-match   = bin-match / nil          ; nil only as the last element
bin-match  = bstr / [ 1 (prefix) / 2 (suffix), bstr ]
```

* Scopes are an OR: any scope that authorizes the request wins.
* Within a scope, the action must be listed and every present match must
  hold.
* Namespace matching is **per field**: the i-th match applies to the i-th
  Track Namespace field. A trailing `nil` pins the namespace length;
  without it, longer namespaces whose leading fields match are included.
* Matching is bytewise with no normalization.
* A map key other than `0` makes the claim set not acceptable. At top level
  the token is rejected at decode time. Inside a composite claim set,
  that set alone is not acceptable.
* Unknown action codes are kept but never authorize anything.

| Action               | Code | Addresses          |
|----------------------|------|--------------------|
| SETUP                | 1    | session            |
| PUBLISH_NAMESPACE    | 2    | namespace          |
| SUBSCRIBE_NAMESPACE  | 3    | namespace          |
| SUBSCRIBE            | 4    | namespace + track  |
| REQUEST_UPDATE       | 5    | namespace + track  |
| PUBLISH              | 6    | namespace + track  |
| FETCH                | 7    | namespace + track  |
| TRACK_STATUS         | 8    | namespace + track  |
| SUBSCRIBE_TRACKS     | 9    | namespace          |

Only the parts an action addresses are matched (`moqt_actions::target_of`).
A part the action addresses but the caller does not supply fails closed.

Namespace actions (PUBLISH_NAMESPACE, SUBSCRIBE_NAMESPACE, SUBSCRIBE_TRACKS)
reach every track in the namespace, and the two subscriptions also reach
longer namespaces. So by default a scope that restricts the track grants
none of them, and a length-pinned scope grants neither subscription;
otherwise a token limited to some tracks would receive all of them. The
draft matches these actions on the namespace alone (its
`moqt_publisher_exact` vector grants PUBLISH_NAMESPACE under a scope with a
track match). A relay that authorizes every track it forwards itself can opt
into that with `withStrictNamespaceActions(false)`.

```cpp
// SUBSCRIBE / FETCH on exactly ["cdn", "example.com"], tracks under /sports/
token.withMoqtScope(std::vector<int>{moqt_actions::SUBSCRIBE, moqt_actions::FETCH},
                    MoqtNamespaceMatch::exactly({"cdn", "example.com"}),
                    MoqtBinaryMatch::prefix("/sports/"));

// Second namespace field must start with "user-", length pinned to 2
token.withMoqtScope(std::vector<int>{moqt_actions::PUBLISH},
                    MoqtNamespaceMatch({MoqtBinaryMatch::exact("example"),
                                        MoqtBinaryMatch::prefix("user-")},
                                       /*exact_length=*/true));
```

When a request names a MOQT action, a token with no `moqt` claim that could
grant it is rejected: "the default for all actions is Blocked".

## `moqt-reval`

`moqt-reval` is a revalidation interval in seconds, given as an int or a
float. It is **not** a lifetime. Zero or absent means the token MUST NOT be
revalidated.

* A relay declares that it revalidates with
  `CatTokenValidator::withMoqtRevalidation(min_interval)`. Without that
  call, every token with a non-zero interval is rejected
  (`TokenRevalidationRequiredError`). A token whose interval is shorter than
  `min_interval` is also rejected.
* After admission, `ValidatedCatToken::revalidationInterval()` tells the
  relay how soon it must re-run `validate()` on ongoing streams.
* `moqt-reval` inside a composite claim makes the token malformed.

## `catreplay` for MOQT

* `1`: single connection. The first connection to present the token binds
  its `cti`. Reuse on that connection is allowed; any other connection is
  rejected. Requires `cti`, `exp` and `PolicyContext::connection_id`. The
  binding is kept until `exp` plus the validator's leeway.
* `2`: implementation-defined. Here it means single use, and a replay
  revokes the `cti`.

Multi-relay deployments must back `UsageStateHook::admitConnection` with
shared, atomic state, or use DPoP.

## DPoP

A token carrying `cnf` is admitted only together with a valid DPoP proof
for the exact action. The proof is a COSE_Sign1 with:

* protected header: `alg` (ES256, ES384 or EdDSA by default; PS256 opt-in),
  `typ` `"dpop-proof+cwt"`, and `kccs` carrying the client COSE_Key;
* payload: `cti`, `iat`, `actx` `{0:"moqt", 1:action, 2:[ns...], 3:track}`
  and `ath` (SHA-256 of the token bytes as presented).

The binding is `cnf.ckt` (RFC 9679, preferred), `cnf.jkt` (RFC 7638) or an
inline `cnf` COSE_Key. When several are present, all must match.

```cpp
// client
auto signer = DpopProofSigner::generate(ALG_ES256);    // issuer binds signer.ckt()
auto proof  = signer.createProof({moqt_actions::SUBSCRIBE, ns.view(),
                                  moqtBytes(track)}, token_bytes);

// relay, once at startup
auto dpop = std::make_shared<DpopProofValidator>();   // pass a shared ReplayStore
CatTokenValidator validator;                          // for multi-relay fleets
validator.withDpopValidator(dpop);

// per action
auto cwt = issuer.verify(token_bytes).value();  // issuer: a CwtVerifier
PolicyContext ctx;
ctx.presented_token  = token_bytes;
ctx.dpop_proof_bytes = proof;
ctx.moqt_action      = moqt_actions::SUBSCRIBE;
ctx.moqt_namespace   = ns.view();
ctx.moqt_track       = moqtBytes(track);
ctx.connection_id    = conn_id;
auto validated = validator.intoValidated(std::move(cwt.claims), ctx);
```

## Validation order

`CatTokenValidator::validate` runs in this order:

1. temporal, issuer and audience checks
2. structural checks on geographic claims
3. `moqt-reval` capability
4. DPoP verification (stateless)
5. composite claims, evaluated with the request context
6. policy hooks, which see the verified proof
7. MOQT scopes
8. commit: DPoP `cti` replay state, then `catreplay` usage state

Nothing is written before step 8, so a request rejected for any reason
consumes neither the proof nor the token.

## Composite claims

`or` / `nor` / `and` use labels 324 / 325 / 326, which are this library's
choice; the composite-claims draft has not assigned any. Each nested claim
set is evaluated against the same request:

* Claims that are present must be acceptable; absent claims impose no
  constraint, so `iss` / `aud` are not required inside a claim set.
* A claim set that cannot be evaluated, for example because the request
  context is missing, rejects the whole token, even under `nor`.
* `cnf`, `catdpop`, `catreplay` and `moqt-reval` are rejected inside
  composites.

## Relay setup

Prefer the preset over a bare validator. It requires expected issuers and
audiences, installs DPoP, and requires every request to name its MOQT
action (SETUP is `moqt_actions::SETUP`):

```cpp
MoqtRelayProfile profile;
profile.issuers   = {"https://issuer.example"};
profile.audiences = {"relay.example"};
profile.dpop      = std::make_shared<DpopProofValidator>(cfg, shared_replay_store);
profile.usage     = shared_usage_store;           // for catreplay
profile.min_revalidation = std::chrono::seconds(30);
auto validator = CatTokenValidator::forMoqtRelay(profile);
```

A fleet that does not want a shared store for DPoP proofs sets
`profile.dpop_replay_scope = MoqtRelayProfile::DpopReplayScope::PerRelay`;
the `catreplay` store stays fleet-gated. The trade-off is in
`docs/replay-protection.md` §4.6.

Bind each issuer key to its issuer with
`StaticKeyResolver::add(kid, alg, key, {"https://issuer.example"})` so one
issuer's key cannot mint tokens for another.

## Asynchronous admission (event-loop relays)

`intoValidated()` is synchronous: with a networked replay or usage store,
the calling thread waits for the round trip. A relay that runs connections
on an event loop admits in two phases instead:

| Phase | Call | Work | Side effects |
|---|---|---|---|
| 1 | `prepareAdmission(token, ctx)` | every check, including the DPoP signature; throws like `validate()` | none |
| 2 | `commitAdmission(pending, done)` | DPoP proof `cti`, then the `catreplay` binding, through `AsyncReplayStore` / `AsyncUsageStateHook` | the two writes |

`admitAsync(token, ctx, done)` runs both phases. `revalidateAsync()` runs the
checks inline and the revocation lookup through the async usage store.

```cpp
MoqtRelayProfile profile;
// ... issuers, audiences, dpop (for proof verification) ...
profile.async_replay = my_redis_replay;   // implements AsyncReplayStore
profile.async_usage  = my_redis_usage;    // implements AsyncUsageStateHook
auto validator = CatTokenValidator::forMoqtRelay(profile);

// on the event loop
validator.admitAsync(std::move(token), ctx,
    [loop, conn](Result<ValidatedCatToken, CatErrorCode> r) {
      // may run on a store I/O thread: hop back to the loop
      loop->post([conn, r = std::move(r)]() mutable { conn->onAdmission(std::move(r)); });
    });
```

Guarantees:

* `done` runs **exactly once**: inline when nothing needs a store or a check
  fails, otherwise on the thread that completes the last store operation.
  A store that completes twice, or throws, cannot run it twice.
* Nothing is written unless every check passes, and the order of writes is
  the same as the synchronous path. A dropped `PendingAdmission` records
  nothing; a moved-from one fails to commit.
* Store failures, timeouts and exceptions complete as rejections (fail
  closed).
* The operation owns what it needs, so the validator may be destroyed while
  a commit is in flight.
* When async stores are configured, the fleet gate checks them, and
  synchronous admission of a token that would need them throws
  `MissingRequiredClaimError`, so nothing falls back to a store the other
  relays don't share.
* Without async stores, `commitAdmission` uses the synchronous stores
  inline. `InlineAsyncReplayStore` / `InlineAsyncUsageStateHook` adapt a
  synchronous store to the async interface but do not make it non-blocking.

Runnable example: `examples/async_relay_admission.cpp`. Design and failure
modes: `docs/replay-protection.md` §4.5.

Store implementations receive `string_view` arguments that are valid only
during the call, must complete with `StoreExhausted` (or `true` for
`isRevokedAsync`) on any failure, including a timeout, and must not stay
silent. Per-operation semantics are the same as the synchronous stores
(`docs/operations.md` §7).

## Revalidating ongoing streams

When `ValidatedCatToken::revalidationInterval()` is set, call
`validator.revalidate(validated, stream_ctx)` at least that often for every
open stream. `stream_ctx` holds the stream's action, namespace and track.
Revalidation re-checks expiry, issuer and audience, policy, request
restrictions, scope and revocation. It needs no DPoP proof and records
nothing, so single-use tokens survive it.

## Request restriction claims

The library enforces these claims from facts the relay supplies. A missing
fact rejects the request rather than skipping the check.

| Claim | `PolicyContext` fact |
|---|---|
| `catnip` (IP, CIDR, ASN, ASN range) | `client_ip`, `client_asn` |
| `cattpk` | `tls_key_thumbprint` |
| `catalpn` | `alpn` |
| `catm` | `request_method` |
| `catu` | `request_uri` (WebTransport CONNECT URI or connect URI) |
| `cath` | `request_headers` |
| `catgeocoord` | `client_location` |

`catpor`, `catif`, `catr`, `catgeoiso3166`, `geohash` and `catgeoalt` still
go to the `AuthorizationPolicyHook`.

## Replay-store sizing

`DpopValidatorConfig::per_key_proofs_per_second` (default 50, burst 200)
caps each client key's share of the replay store at about rate × window
entries. Size shared stores for peak proofs/s × typical window, and alert
on `catapult.replay.store_exhausted`.
