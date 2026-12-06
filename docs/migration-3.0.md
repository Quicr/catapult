# Migrating from catapult 2.0 to 3.0

For MOQT relay, issuer and client developers moving from `main` (CMake
`VERSION 2.0.0`) to 3.0.0. 3.0 implements draft-ietf-moq-c4m (CAT-4-MOQT)
as of `moq-wg/CAT-4-MOQT` main `55d8a2e`. It breaks the C++ API **and** the
token wire format. Claim semantics are in `docs/moqt_scope_design.md`, the
fleet runbook in `docs/operations.md`, replay design in
`docs/replay-protection.md`, fail-closed rules in
`docs/security-invariants.md`, COSE usage in `docs/cwt_usage.md`.

## 1. Who must act

| Role | Must change | Why |
|---|---|---|
| Issuer (token minting) | Yes | `moqt`, `moqt-reval`, `cnf`, `catdpop`, `catreplay` wire forms and meanings changed |
| Relay (validation) | Yes | Validator API, DPoP, request facts, stores and defaults changed |
| Client using DPoP | Yes | DPoP proof format replaced (JWT / old CWT → COSE_Sign1 `dpop-proof+cwt`) |
| Client using bearer tokens only | No code change | Tokens are opaque bytes; must receive 3.0 tokens once the relay is 3.0 |
| Custom `UsageStateHook` / `AuthorizationPolicyHook` / `ReplayStore` | Yes | New pure virtuals, removed pure virtual, changed retention contract |

Short version:

* 2.0 and 3.0 MOQT tokens are **not interchangeable in either direction**
  (§2.1). Upgrade issuers and relays as a coordinated pair, segmented so a
  token only reaches a relay that speaks its format (§5).
* Relays should build with `CatTokenValidator::forMoqtRelay()`.
* Many things that 2.0 silently accepted now reject (§4). Expect the reject
  mix to change on the canary even with correct tokens if request facts are
  not populated.

## 2. Wire-format changes

### 2.1 Mixed-version outcome

| Token from | Validated by | Outcome |
|---|---|---|
| 3.0 issuer, carries `moqt` / `moqt-reval` | 2.0 relay | Rejected at decode: 2.0 requires unsigned claim keys, 3.0 labels are negative |
| 2.0 issuer, carries `moqt` (65000) | 3.0 relay | 65000 is an unknown label and is ignored, so the token grants no MOQT action and every action is rejected ("default is Blocked") |
| 2.0 issuer, `cnf` with `jkt` under label 3 | 3.0 relay | Label 3 decodes as `kid`, which the library cannot verify: DPoP fails closed (`UnverifiableBinding`) |
| 2.0 issuer, `cnf` with text key `"kid"` | 3.0 relay | Rejected at decode (unsupported confirmation method) |
| 2.0 client DPoP proof | 3.0 relay | `Malformed`; 3.0 accepts only the new proof format |

### 2.2 Claim-by-claim

| Item | 2.0 | 3.0 | Consequence of a mismatch |
|---|---|---|---|
| `moqt` label | `65000` | `-65537` (`CLAIM_MOQT`) | See §2.1 |
| `moqt` value | array of scopes `[actions, [ns-conds...], track]` | map `{0: [+ scope]}`; scope `[actions, ?[+ ns-match], ?track-match]` | — |
| Namespace match | AND of conditions over the whole namespace as one string | Per Track Namespace **field**; trailing `nil` pins length | Same patterns authorize different requests; re-author scopes |
| Match types | exact, prefix, suffix, contains (3, in-memory only) | exact (bare bstr), `[1, bstr]` prefix, `[2, bstr]` suffix; no contains, no "any" match object | Omit the namespace / track match to mean "any" |
| Unknown `moqt` map key | n/a | Top level: token rejected. Inside a composite: that claim set not acceptable | — |
| Action codes | `CLIENT_SETUP`=0, `SERVER_SETUP`=1, `ANNOUNCE`=2, `SUBSCRIBE_UPDATE`=5 (deprecated aliases) | `SETUP`=1 … `TRACK_STATUS`=8, `SUBSCRIBE_TRACKS`=9; 0 is invalid | Unknown codes are kept but never authorize |
| `moqt-reval` label | `65001` | `-65538` (`CLAIM_MOQT_REVAL`) | See §2.1 |
| `moqt-reval` meaning | Lifetime: reject once `iat + moqt-reval` has passed | Revalidation interval for ongoing streams; int or float seconds; 0 / absent = MUST NOT revalidate | A relay without `withMoqtRevalidation()` rejects every non-zero value (§4) |
| `cnf` methods | `jkt` emitted under label 3, `kid` as text key `"kid"` | `1` COSE_Key, `3` kid (bstr), `5` ckt (RFC 9679), `323` jkt; 32-byte thumbprints; any other method rejected at decode | Issuers should bind with `ckt` |
| `catdpop` | `{0: window (uint, ≥0), 1: honor_jti (bool)}` | `{-1: crit, 0: window (uint, >0), 1: jti (uint 0/1; bool accepted)}`; requires `cnf` | Window 0 now rejects; a `crit` key this library does not implement rejects; `catdpop` without `cnf` rejects |
| `catreplay` = 1 | Reject a duplicate `cti` (single use) | Single **connection**: `cti` bound to the first connection; reuse on it allowed. Requires `cti`, `exp`, `PolicyContext::connection_id` | Clients that reconnect with the same token are now rejected; clients that reuse it on one connection are now admitted |
| `catreplay` = 2 | Revoke on duplicate | Unchanged here: single use, replay revokes | — |
| `catnip` | RFC 9164 tagged address only (tag 52/54 bstr) | Also tagged prefix `[len, bytes]`, ASN (uint), ASN range `[lo, hi]`; prefixes must be canonical | 2.0 relays reject the new entry forms |
| `catgeocoord` | One `[lat, lon, ?radius]` | Array of zones; request must fall in any | — |
| Composite labels | 324 / 325 / 326 | Unchanged | `cnf`, `catdpop`, `catreplay`, `moqt-reval` inside a composite now make the token invalid |
| COSE envelope | `createCwt` emitted untagged | Tagged: Sign1 18, Mac0 17, Encrypt0 16, Sign 98 | 3.0 validators still accept untagged; a present tag must match the structure |

### 2.3 DPoP proof

| | 2.0 | 3.0 |
|---|---|---|
| Encoding | JWT (`dpop-proof+jwt`) or CWT | COSE_Sign1 only, `typ` `"dpop-proof+cwt"` (`kDpopProofType`) |
| Client key | JWK, or COSE_Key at header label 4 | `kccs` (protected header 14) carrying the COSE_Key |
| Algorithms | Verifier supplied by the relay (`set_cwt_verifier`) | From the proof; `DpopValidatorConfig::allowed_algorithms` (ES256, ES384, EdDSA by default) |
| Action binding | `actx` label 400 with URI / `tns` / `tn` strings | `actx` `-65539`: `{0: "moqt", 1: action, 2: [ns fields], 3: track}` |
| Token binding | `ath` label 401, optional | `ath` `-65540`, required: SHA-256 of the token bytes **as presented** |
| Replay id | `jti` | `cti` (label 7) |
| Nonce | label 402 | Removed |

## 3. API changes

### 3.1 `validator.hpp`

| 2.0 | 3.0 |
|---|---|
| Bare `CatTokenValidator` + builders | Prefer `CatTokenValidator::forMoqtRelay(MoqtRelayProfile)`; throws `InvalidClaimValueError` on empty issuers / audiences and `InsufficientBackendCapabilitiesError` for a `Deployment::Fleet` without a fleet-capable DPoP replay store or usage store |
| DPoP via policy hook | `withDpopValidator(std::shared_ptr<DpopProofValidator>)` |
| `moqt-reval` checked against `iat` | `withMoqtRevalidation(std::chrono::milliseconds min_interval)`; `ValidatedCatToken::revalidationInterval()`; `revalidate()` / `tryRevalidate()` for open streams |
| — | `withStrictNamespaceActions()`, `withRelayInstanceId()`, `withRequestTimeTolerance()` |
| — | `MoqtRelayProfile::dpop_replay_scope` (`Fleet` default, `PerRelay`): lets a fleet keep DPoP proof replay state per relay; the `catreplay` store stays fleet-gated. See `docs/replay-protection.md` §4.6 |
| — | Asynchronous admission (additive): `prepareAdmission()` / `commitAdmission()`, `admitAsync()`, `revalidateAsync()`, `withAsyncReplayStore()` / `withAsyncUsageStore()`, `MoqtRelayProfile::async_replay` / `async_usage`. See `docs/moqt_scope_design.md`, "Asynchronous admission" |

```cpp
// 2.0
CatTokenValidator v;
v.withExpectedIssuers({"https://issuer.example"})
 .withExpectedAudiences({"relay.example"});
auto t = v.intoValidated(std::move(cwt.payload));
// ...then isAuthorized() and DpopProofValidator::validate_proof() by hand

// 3.0
MoqtRelayProfile p;
p.issuers   = {"https://issuer.example"};
p.audiences = {"relay.example"};
p.dpop      = std::make_shared<DpopProofValidator>(DpopValidatorConfig{}, shared_replay_store);
p.usage     = shared_usage_store;            // if issuers use catreplay
p.min_revalidation = std::chrono::seconds(30); // if issuers use moqt-reval
auto v = CatTokenValidator::forMoqtRelay(std::move(p));

PolicyContext ctx;
ctx.presented_token  = token_bytes;          // exact bytes received
ctx.dpop_proof_bytes = proof_bytes;
ctx.moqt_action      = moqt_actions::SUBSCRIBE;
ctx.moqt_namespace   = ns.view();            // MoqtTrackNamespace ns
ctx.moqt_track       = moqtBytes(track);
ctx.connection_id    = conn_id;              // relay-generated
auto t = v.intoValidated(std::move(cwt.payload), ctx);
```

Scope, DPoP and restriction checks now happen inside `intoValidated` /
`validate`; remove hand-written `isAuthorized()` and proof checks.

### 3.2 `authorization_policy.hpp` / `reference_policies.hpp`

| 2.0 | 3.0 |
|---|---|
| `AuthorizationPolicyHook::acceptDpopBinding(...)` (pure virtual) | **Removed.** Delete your override (`override` will fail to compile) |
| `PolicyContext::dpop_proof` : `const DpopPayload*` | `const VerifiedDpopProof*`, set by the validator only |
| `PolicyContext::moqt_namespace` : `optional<string_view>` | `optional<MoqtNamespace>` (span of fields) |
| `PolicyContext::moqt_track` : `optional<string_view>` | `optional<MoqtBytes>` |
| — | `presented_token`, `dpop_proof_bytes`, `connection_id`, `client_asn`, `tls_key_thumbprint`, `alpn`, `request_uri`, `request_method`, `request_headers`, `client_location` |
| — | `RequiredPolicyContextFields::connection_id` (included in `all()`) |
| `DpopBindingPolicy` | **Removed**; DPoP is native |
| `IpAllowlistPolicy(entries)` pass-through for every claim | `IpAllowlistPolicy(entries, AuthorizationPolicyHook* next = nullptr)`: accepts only if IP matches **and** `next` accepts; without `next` it rejects every claim |
| `ChainedPolicy` / `PermissivePolicy` / `RejectingPolicy` | Same, minus `acceptDpopBinding` |

### 3.3 `dpop.hpp` (rewritten)

Removed: `DpopEncoding`, `DpopHeader`, `AuthorizationContext`,
`DpopPayload`, `DpopValidationSettings` (incl. `overlayCatDpopSettings`),
`DpopKeyPair`, `EnhancedDpopClaims`, `moqt_dpop::*`,
`DpopProof::create_for_moqt_action*` / `deserialize*`,
`DpopProofValidator::validate_proof*` / `set_cwt_verifier` /
`update_settings`, old `dpop_labels` values (400–402).

| Need | 3.0 |
|---|---|
| Client key | `DpopProofSigner::generate(ALG_ES256)` or `DpopProofSigner(CoseSigningKey::fromPrivateKeyDer(...))` |
| Thumbprint for the issuer | `signer.ckt()` (RFC 9679), `signer.jkt()` (RFC 7638); `Sha256Digest` |
| Create proof | `signer.createProof(MoqtRequest{action, ns.view(), moqtBytes(track)}, token_bytes)` → `std::vector<uint8_t>` |
| Relay config | `DpopValidatorConfig` (window, skew, algorithms, per-key rate limit, cache sizes) + `std::shared_ptr<ReplayStore>` |
| Relay check | Normally via `CatTokenValidator`; directly: `verify(...)` then `commit(...)`, or `validate(...)`; returns `DpopError` |
| Parse | `DpopProof::parse(bytes)` |

`cose_key.hpp` is new: `CosePublicKey`, `CoseVerifier`, `CoseSigningKey`,
`Sha256Digest`.

### 3.4 `moqt_claims.hpp` / `token.hpp`

| 2.0 | 3.0 |
|---|---|
| `MoqtCompoundMatch` (`any`, `single`, `all`) | `MoqtNamespaceMatch(fields, exact_length)`, `::exactly({...})`, `::startingWith({...})` |
| `MoqtBinaryMatch::any()`, `::contains()`, `is_wildcard()`, `pattern_as_string()`, public `match_type` / `pattern` | Removed; `type()`, `pattern()`; `exact/prefix/suffix` take `string_view` or `MoqtBytes` |
| `MoqtActionScope` | `MoqtScope(actions, optional<MoqtNamespaceMatch>, optional<MoqtBinaryMatch>)`; track match requires a namespace match |
| `isAuthorized(action, string_view ns, string_view track)` | `isAuthorized(int, optional<MoqtNamespace>, optional<MoqtBytes>, bool strict_namespace_actions = true)` |
| `addCompileTimeScope<...>()`, `getTotalActionCount()` | Removed; use `addScope` / `CatToken::withMoqtActions<...>()` |
| `MoqtClaims::setRevalidationInterval` / `getRevalidationInterval*` | `CatToken::withMoqtRevalidationInterval(seconds)` (0 allowed = must not revalidate), `ExtendedCatClaims::moqt_reval` (ms), `revalidationInterval()` |
| `CatToken::withMoqtActionsDynamic(...)` (2 overloads) | `CatToken::withMoqtScope(actions, ns, track)` |
| `withMoqtActions<A...>(ns_match, track_match)` | `withMoqtActions<A...>(optional ns = nullopt, optional track = nullopt)` |
| `moqt_actions::CLIENT_SETUP`, `SERVER_SETUP`, `ANNOUNCE`, `SUBSCRIBE_UPDATE` | `SETUP`, `PUBLISH_NAMESPACE`, `REQUEST_UPDATE`; new `SUBSCRIBE_TRACKS`, `target_of()`, `MIN_ACTION` / `MAX_ACTION` |
| `std::string` namespace | `MoqtTrackNamespace{"a", "b"}` owns fields; `.view()` (deleted on rvalues — keep the object alive) |

```cpp
// 2.0
MoqtClaims moqt;
moqt.addScope(std::vector<int>{moqt_actions::PUBLISH},
              MoqtBinaryMatch::exact("live"), MoqtBinaryMatch::any());
moqt.setRevalidationInterval(std::chrono::minutes{30});
token.extended.setMoqtClaims(std::move(moqt));

// 3.0
token.withMoqtActions<moqt_actions::SETUP>();   // SETUP needs its own grant
token.withMoqtActions<moqt_actions::PUBLISH>(MoqtNamespaceMatch::exactly({"live"}));
token.withMoqtRevalidationInterval(std::chrono::minutes{30});
```

### 3.5 `claims.hpp` / `token.hpp` (other claims)

| 2.0 | 3.0 |
|---|---|
| `CatConfirmation{jkt, kid (std::string), raw}` | `{ckt, jkt, kid (bytes), cose_key}`, `hasVerifiableKey()`; `cnf_labels::{COSE_KEY, KID, CKT, JKT}` |
| `CatTokenBuilder::dpopThumbprint(jkt)` | Kept; new `dpopCkt(std::span<const uint8_t>)` (preferred) |
| `CatDpopSettings{window_seconds, honor_jti, raw}` | Adds `crit` (`optional<vector<int64_t>>`); `window_seconds` optional → relay default |
| `CatClaims::catgeocoord` : `optional<GeoCoordinate>` | `optional<std::vector<GeoCoordinate>>`; `withGeoCoordinate()` and builder `geoCoordinate()` append a zone |
| `CatTokenBuilder::geoCoordinate` dropped out-of-range input silently | Throws `InvalidClaimValueError` |
| `CatNipEntry{tag, value}` | Adds `kind`, `prefix_len`, `asn_lo`, `asn_hi`; factories `prefix()`, `asn()`, `asnRange()`. `{tag, value}` still means an address |
| `CatReplayMode::RejectOnReplay` = single use | = single connection (§2.2) |

```cpp
token.cat.catgeocoord = coord;                               // 2.0
token.cat.catgeocoord = std::vector<GeoCoordinate>{coord};   // 3.0
```

JSON (`json_serialization`) forms changed and are strict (bad input throws
`InvalidClaimValueError` instead of being dropped):

| Field | 2.0 | 3.0 |
|---|---|---|
| `catnip[i]` | `{tag, value_b64}` | `{kind: "address"\|"prefix"\|"asn"\|"asn_range", ...}` with `tag`/`value_b64`/`prefix_len` or `asn` / `asn_lo`/`asn_hi` |
| `catgeocoord` | one `{lat, lon, radius}` | array of zones (a single object is still read) |
| `cnf` | `jkt_b64`, `kid` (string), `raw_b64` | `ckt_b64`, `jkt_b64`, `kid_b64`, `cose_key_b64` |
| `moqt.scopes[i]` | `namespace_match`, `track_match`, numeric `type` | `namespace: {fields, exact_length}`, `track`, `type` `"exact"\|"prefix"\|"suffix"` |
| reval | `moqt.revalidation_interval` | `moqt_reval_ms` |

### 3.6 `usage_state.hpp` / `replay_store.hpp`

**New pure virtuals on `UsageStateHook`** — custom backends must add:

```cpp
UsageAdmitResult admitConnection(std::string_view cti, std::string_view connection_id,
                                 std::chrono::system_clock::time_point now,
                                 std::chrono::system_clock::time_point retain_until) override;
bool isRevoked(std::string_view cti,
               std::chrono::system_clock::time_point now) const override; // error => true
```

Semantics and Redis shapes: `docs/operations.md` §7;
`examples/fleet_adapter_integration.cpp` shows an adapter.

* Keys passed to the hook are now `usageStateKey(iss, cti)` (32 raw bytes),
  not the raw `cti`. Use it for operator `revoke()` calls.
* `ReplayStore::admit(jti, now, window)`: windows now differ per call; each
  entry must be retained for its own `now + window` and never expired early.
  No new virtuals.

**New, optional:** `async_store.hpp` adds `AsyncReplayStore` and
`AsyncUsageStateHook` for backends that complete through a callback, the
`InlineAsync*` adapters, and async overloads of the two
`requireFleetCapable*Backend` gates. `DpopProofValidator` gains
`prepareCommit()` / `replayOutcome()`, which split `commit()` so the replay
write can go through an async store.

### 3.7 `cwt.hpp`, `key_resolver.hpp`, `error.hpp`, `composite.hpp`, misc

| Header | Change |
|---|---|
| `cwt.hpp` | Rewritten; see §3.8. Issued COSE is tagged. Multi-signed verification defaults to `MultiSignaturePolicy::RequireAll`: every configured signer must have signed; pass `RequireAny` for the 2.0 behaviour. `createDpopSigningInput` removed |
| `key_resolver.hpp` | `KeyResolver::allowsIssuer(kid, alg, iss)` virtual, default allows (not pure). `StaticKeyResolver::add(kid, alg, key, std::vector<std::string> issuers = {})` binds a key to issuers |
| `error.hpp` | `SignatureVerificationError` now derives from `CryptoError` (was `CatError`); catch it **before** `CryptoError`. New `DpopValidationError` / `CatErrorCode::DPOP_VALIDATION_FAILED` (2008). `TokenRevalidationRequiredError` now means "relay cannot honour this `moqt-reval`" |
| `composite.hpp` | `CompositeVerdict`, `evaluateVerdict()`; generic `evaluate()` treats a throwing claim set as unknown, so `nor` over an unevaluable set no longer passes. `is_valid_claim_id` accepts labels `< -65536` |
| `metrics.hpp` | Removed `kPolicyDpopBindingAccept/Reject`; added `kCwtRejectSignature`, `kCwtRejectFormat` |
| `crypto.hpp` | `ALG_ES384`, `ALG_EDDSA` constants |
| `uri.hpp` | `matchesUriComponent()` |

### 3.8 `cwt.hpp`: `CwtVerifier` and `issueCwt`

The `Cwt` class, which was both the token builder and the verification
result, is gone, along with `CwtMode`. Verifying is an object bound once to
its keys and limits that reports rejections instead of throwing them;
issuing is a function whose COSE message follows from the key.

| 2.0 | 3.0 |
|---|---|
| `Cwt(alg, t).withKeyId(k).createCwt(CwtMode::MACed / Signed / Encrypted, key)` | `issueCwt(t, key, {.kid = k})`; Mac0, Sign1 or Encrypt0 from the key |
| `createCwtBase64(...)` | `issueCwtBase64(t, key, options)` |
| `Cwt(...).addSignature(a).addSignature(b).createCwt(CwtMode::MultiSigned, a)` | `issueMultiSignedCwt(t, {a, b}, options)` |
| `Cwt::validateCwt(bytes, key)` | `CwtVerifier(std::make_shared<Key>(...)).verify(bytes)` |
| `Cwt::validateCwt(bytes, resolver[, limits])` | `CwtVerifier(resolver[, limits]).verify(bytes)` |
| `Cwt::validateCwtBase64(...)` | `verifier.verifyBase64(encoded)` |
| `Cwt::validateMultiSignedCwt(bytes, {alg: key}, policy)` | `MultiSignedCwtVerifier({keys}, policy[, limits]).verify(bytes)`; `signers` lists the verified algorithms |
| `Cwt::decodeHeader(bytes[, limits])` | `peekCwtHeader(bytes[, limits])`, returning `Result<CwtHeader, CwtRejection>` |
| `Cwt::encodePayload()` / `Cwt::decodePayload(bytes)` | `encodeClaims(t)` / `decodeClaims(bytes[, buffers])` |
| `cwt.payload` | `VerifiedCwt::claims`, with `alg` and `kid` beside it |
| `catch (SignatureVerificationError&)` etc. around validation | `if (!r) ... r.error()`: a `CwtRejection` (`BadSignature`, `UnknownKey`, `TooLarge`, ...); `rejectionToString()` for logs |
| `CwtHeader(alg)` defaulting `typ` to `"CAT"` | `CwtHeader` is a plain readout; `CwtIssueOptions::typ` defaults to `"CAT"` |

`verify(bytes).value()` throws `CwtRejectedError` for callers that want an
exception. Parse limits above the ceilings now fail when the verifier is
built (`InvalidParseLimitsError`), not on the first token.
`VerifiedTokenCache` takes a `CwtVerifier`, and its `verify()` returns
`Result<std::shared_ptr<const VerifiedCwt>, CwtRejection>`. The libcbor
RAII types (`CborItemPtr`, `CborBufferPtr`) are no longer public.

On the wire, `issueCwt` now writes `kid` as a byte string, as RFC 9052
§3.1 defines it (2.0 wrote text). 3.0 verifiers accept either form;
moqx relays from before their catapult switch accept only the byte
string. A 3.0 verifier also routes on a `kid` in the unprotected
header and accepts an outer CWT tag (61) around the COSE tag.
`CwtVerifyOptions` adds `expected_typ` / `require_typ` (explicit typing)
and `try_keys_without_kid` (trial verification for issuers that omit
`kid`, over `KeyResolver::candidates()`).

## 4. Behaviour changes that still compile

| Change | Effect |
|---|---|
| Token with `cnf` and no `withDpopValidator()` | Rejected (was accepted) |
| Token with `cnf` and no / bad proof | `DpopValidationError` |
| Request names a MOQT action, token grants none | Rejected; a token with no `moqt` claim no longer passes MOQT requests |
| `forMoqtRelay()` | Every request must set `moqt_action`, including `moqt_actions::SETUP`; issuers must grant SETUP |
| Part of the request an action addresses is missing (namespace / track) | Rejected (fail closed) |
| `catnip`, `cattpk`, `catalpn`, `catm`, `catu`, `cath`, `catgeocoord` | Now enforced by the library; a missing `PolicyContext` fact → `MissingRequiredClaimError` (2.0 did not enforce them) |
| Non-zero `moqt-reval` and no `withMoqtRevalidation()` | Rejected (`TokenRevalidationRequiredError`); 2.0 compared against `iat` instead. Interval below `min_interval` also rejects |
| `catreplay` 1/2 | Now also require `exp`; 1 requires `connection_id`; no usage hook → rejected |
| `catdpop` | No longer reaches the policy hook; enforced by `DpopProofValidator`. The token's window replaces `default_window` (it may be longer) and is capped at `DpopValidatorConfig::max_window`; proof replay detection stays on while `always_detect_replay` is true (default) |
| `catdpop` without `cnf`, unknown `crit` key, window 0 | Rejected at decode |
| `IpAllowlistPolicy` without `next` | Rejects every policy-gated claim |
| Multi-signed CWT missing a configured signer | Rejected (`RequireAll` default) |
| `StaticKeyResolver` with issuer list | Token whose `iss` is not listed is rejected after signature check |
| `forMoqtRelay()` `request_time` | Must be within 60 s of the relay clock (`request_time_tolerance`) |
| Validation order | Nothing (DPoP `cti`, usage) is recorded unless every check passes; see `docs/moqt_scope_design.md` "Validation order" |
| PUBLISH_NAMESPACE, SUBSCRIBE_NAMESPACE, SUBSCRIBE_TRACKS under a scope that restricts the track | Rejected by default: these actions reach every track in the namespace. SUBSCRIBE_NAMESPACE / SUBSCRIBE_TRACKS under a length-pinned namespace (trailing `nil`) are rejected too. The draft's namespace-only matching is opt-in (`withStrictNamespaceActions(false)`, `MoqtRelayProfile::strict_namespace_actions = false`, `isAuthorized(..., false)`), for relays that authorize every forwarded track themselves |

## 5. Rollout

Because neither version accepts the other's MOQT tokens (§2.1), a fleet
cannot flip relays and issuers independently. Segment by audience:

1. **Relays (canary pool).** Deploy 3.0 with `forMoqtRelay()` under a **new
   `aud`** value. Populate every request fact your issuers' restriction
   claims need; configure `min_revalidation` if issuers will use
   `moqt-reval`; shared replay / usage backends (operations.md §1, §7).
2. **Issuers.** Add 3.0 minting for the new `aud` alongside 2.0 minting for
   the old one. Grant `SETUP`, bind DPoP with `ckt`, re-author namespace
   matches per field, review `catreplay` = 1 use.
3. **Clients.** Ship the DPoP proof change (`DpopProofSigner`) with or before
   the switch to 3.0 tokens; a 3.0 relay rejects 2.0 proofs.
   Bearer-only clients need no code change.
4. **Route** clients to the 3.0 pool together with 3.0 tokens; widen by pool
   comparing reject mix and latency (operations.md §4, §6).
5. **Retire** 2.0 minting once the longest 2.0 token lifetime has passed.

Rollback:

* A 2.0 relay rejects 3.0 tokens; rolling a pool back requires routing its
  clients back to 2.0 tokens.
* The usage key changed (`usageStateKey`). Rolling back across it forgets
  `catreplay` bindings; see `docs/operations.md` §6.

## 6. Checklist

- [ ] Relays use `CatTokenValidator::forMoqtRelay()` with issuers, audiences, `Deployment::Fleet`
- [ ] `DpopProofValidator` built with a shared, fleet-capable `ReplayStore`
- [ ] `PolicyContext` sets `presented_token` (exact bytes), `dpop_proof_bytes`, `moqt_action` (incl. SETUP), `moqt_namespace` per field, `moqt_track`, `connection_id`, `request_time`
- [ ] Request facts populated for every restriction claim your issuers use
- [ ] `min_revalidation` set and `revalidate()` timer running if `moqt-reval` is issued
- [ ] Custom `UsageStateHook`: `admitConnection` and `isRevoked` implemented, atomic, fail closed
- [ ] Custom `ReplayStore`: per-entry retention honoured
- [ ] Custom policy hooks: `acceptDpopBinding` removed; `IpAllowlistPolicy` given a `next`
- [ ] `catch (SignatureVerificationError&)` placed before `catch (CryptoError&)`
- [ ] Token verification moved to a shared `CwtVerifier`; rejections handled as `CwtRejection` (§3.8)
- [ ] Issuer keys bound to issuers with `StaticKeyResolver::add(..., {iss})`
- [ ] Issuers: new labels, `{0: [...]}` moqt map, per-field namespace matches, SETUP granted, `cnf.ckt`, `catdpop` window > 0, `catreplay` semantics reviewed, new `aud`
- [ ] Clients: `DpopProofSigner::createProof` for every action, over the exact token bytes
- [ ] JSON consumers updated for `catnip`, `catgeocoord`, `cnf`, `moqt` shapes
- [ ] Multi-signed CWT callers choose `MultiSignaturePolicy`
- [ ] Dashboards: `catapult.cwt.reject.*` added, `policy.dpop_binding.*` removed
- [ ] Canary reject mix compared before widening; rollback plan accounts for §5
