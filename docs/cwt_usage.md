# CWT API Usage Guide

How to issue and verify CAT tokens as CWTs (RFC 8392) with `catapult/cwt.hpp`.
The API has one way to do each thing:

| To | Use | Returns |
|----|-----|---------|
| Issue a token | `issueCwt(claims, key, {.kid = ...})` | CWT bytes; the COSE message follows from the key |
| Verify a token | `CwtVerifier(keys, limits).verify(bytes)` | `Result<VerifiedCwt, CwtRejection>`; never throws on a bad token |
| Verify each token once | `VerifiedTokenCache(verifier).verify(bytes)` | `Result<shared_ptr<const VerifiedCwt>, CwtRejection>` |
| Multi-signed (COSE_Sign) | `issueMultiSignedCwt` / `MultiSignedCwtVerifier` | as above |
| Read a header unverified | `peekCwtHeader(bytes)` | `Result<CwtHeader, CwtRejection>`, for tools only |
| Encode / decode claims | `encodeClaims` / `decodeClaims` | bytes / `CatToken`; throws, verifies nothing |

## Table of Contents

- [Token Creation](#token-creation)
- [Issuing](#issuing)
- [Verifying](#verifying)
- [The relay hot path](#the-relay-hot-path)
- [Multi Signature Operations](#multi-signature-operations)
- [Tools and diagnostics](#tools-and-diagnostics)

## Token Creation

Use the `CatToken::builder()` fluent API to construct tokens:

```cpp
#include "catapult/token.hpp"

using namespace catapult;

using namespace std::chrono_literals;

// Basic token with core claims
auto token = CatToken::builder()
    .issuer("auth.example.com")
    .audience("api.example.com")
    .expiresIn(2h)
    .build();

// Token bound to a client DPoP key by its RFC 9679 COSE Key Thumbprint
// (cnf.ckt). See docs/moqt_scope_design.md for the proof / relay flow.
auto client = DpopProofSigner::generate(ALG_ES256);
auto ckt = client.ckt();
auto dpopToken = CatToken::builder()
    .issuer("auth.moqt-cdn.example.com")
    .audience("relay.moqt-cdn.example.com")
    .expiresIn(1h)
    .dpopCkt(ckt)
    .build();

// Token with geographic and network restrictions
CatNipEntry v4_nip{kRfc9164IPv4Tag, {192, 168, 1, 0}};
CatHostHeaderMatchList hosts{{
    CatHeaderMatch{"host",
                   {UriMatchType::Exact,
                    {'a','p','i','.','e','x','a','m','p','l','e','.','c','o','m'}}}}};
auto restrictedToken = CatToken::builder()
    .issuer("geo-auth.example.com")
    .audience("cdn.example.com")
    .expiresIn(1h)
    .geoCoordinate(37.7749, -122.4194, 100.0)  // lat, lon, radius (m)
    .countries({"US", "CA"})
    .networkInterfaces({v4_nip})
    .headerMatches(hosts)
    .alpn({{'h','3'}, {'h','2'}})  // ALPN protocol ids as byte strings
    .build();

// Token with CAT-specific claims
CatProofOfPossession por{
    /*probability=*/1.0,
    /*identifier=*/{0x01, 0x02, 0x03, 0x04},
    /*expiry=*/std::nullopt};
auto catToken = CatToken::builder()
    .issuer("cat-issuer.example.com")
    .audience("service.example.com")
    .expiresIn(1h)
    .version(1)                             // catv is a uint32
    .replayMode(CatReplayMode::RejectOnReplay)
    .proofOfPossession(std::move(por))
    .subject("user@example.com")
    .build();
```

## Issuing

`issueCwt` protects the claims with a key. The key decides the COSE message,
so a token can never be issued in a mode its key does not support:

| Key | Message | Tag |
|-----|---------|-----|
| `HmacSha256Algorithm` | COSE_Mac0 | 17 |
| `Es256Algorithm`, `Ps256Algorithm` | COSE_Sign1 | 18 |
| `AesGcmAlgorithm`, `ChaCha20Poly1305Algorithm` | COSE_Encrypt0 | 16 |

```cpp
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"

using namespace catapult;

auto [privateKey, publicKey] = Es256Algorithm::generateSecureKeyPair();
Es256Algorithm signer(privateKey, publicKey);

std::vector<uint8_t> token = issueCwt(claims, signer, {.kid = "es256-key-001"});
std::string encoded = issueCwtBase64(claims, signer, {.kid = "es256-key-001"});
```

`CwtIssueOptions` sets the protected header: `kid`, written as a byte
string (RFC 9052 §3.1), and `typ`, which defaults to `"CAT"` (set it to
`std::nullopt` to leave it out).

### PS256 (RSASSA-PSS)

PS256 is the RSASSA-PSS form of RSA signatures (RFC 8230, RFC 7518 §3.5)
with SHA-256 for both the message digest and the MGF1 digest, and the
salt length pinned to the hash output (32 bytes). RSA moduli below
2048 bits (RFC 7518 §3.3) are refused; the implementation also caps the
upper bound at 8192 bits as a DoS guard against attacker-supplied keys.
PS256 signatures are probabilistic — two signatures over the same
message with the same key will differ, and both will verify. The
on-wire form of the signature is `modulus/8` bytes (256 for a 2048-bit
key); no DER/raw transcoding is performed by the signer or verifier.

Signing algorithms today are ES256 (COSE alg `-7`) and PS256 (`-37`).
DPoP proofs (draft-ietf-moq-c4m) are COSE_Sign1 CWTs signed with ES256,
ES384 or EdDSA; PS256 proofs are accepted only when added to
`DpopValidatorConfig::allowed_algorithms`. See
`examples/moqt_dpop_example.cpp` (`--alg=ES256|ES384|EdDSA` or `--all`).

## Verifying

Build a `CwtVerifier` once, at start-up, and share it: `verify()` is const
and thread-safe as long as the key resolver is.

```cpp
// A key set, routed by the token's (kid, alg). kid is read from the
// protected header, or from the unprotected one when the protected has none.
auto keys = std::make_shared<StaticKeyResolver>();
keys->add("es256-key-001", ALG_ES256, std::make_shared<Es256Algorithm>(publicKey),
          /*issuers=*/{"auth.example.com"});
const CwtVerifier verifier(keys);

// Or a single key, used whatever kid a token carries.
const CwtVerifier single(std::make_shared<Es256Algorithm>(publicKey));

auto cwt = verifier.verify(token);           // or verifyBase64(encoded)
if (!cwt) {
  log("rejected: {}", rejectionToString(cwt.error()));   // e.g. "bad_signature"
  return;
}
std::cout << cwt->claims.core.iss.value_or("none") << " via " << cwt->kid.value_or("-");
```

A token may carry the CWT tag (61) around its COSE tag (RFC 8392 §6):
`61(17([...]))` verifies like `17([...])`; a CWT tag alone does not.

`CwtVerifyOptions` adds checks beyond the keys:

```cpp
const CwtVerifier relay(keys, {
    .limits = ParseLimits::defaults(),
    .expected_typ = "CAT",           // typ, when present, must be "CAT"
    .require_typ = false,            // true: typ must be present too
    .try_keys_without_kid = true,    // kid-less tokens: try each key of the alg
});
```

- `expected_typ` rejects, as `BadHeader`, a token whose `typ` is another
  text, not text, or outside the protected header. It keeps another COSE
  object, such as a DPoP proof (`dpop-proof+cwt`), from passing as a token.
- `try_keys_without_kid` serves issuers that leave `kid` out. A kid-less
  token for which the resolver has no kid-less key is tried against
  `KeyResolver::candidates(alg)` in order, and the first key that verifies
  wins; `VerifiedCwt::kid` then names it. Each candidate costs one
  verification on a forged token, so keep key sets for kid-less issuers
  small. A token that names an unknown kid is still `UnknownKey`.

`verify()` reports every rejection as a `CwtRejection` and throws only
`std::bad_alloc` (and whatever your `KeyResolver` throws). Checks run
cheapest first, so a forged or malformed token costs as little as possible:
size, strict CBOR, COSE structure and header rules, then the key by
(`kid`, `alg`), then one signature, MAC or AEAD operation, then the claims,
then `KeyResolver::allowsIssuer`.

| `CwtRejection` | Meaning |
|----------------|---------|
| `TooLarge` | over the `ParseLimits` byte limits |
| `MalformedBase64` | `verifyBase64()`: not base64url |
| `MalformedCbor` | not strict CBOR, or nested too deep |
| `BadStructure` | not a COSE message catapult accepts |
| `BadHeader` | breaks a COSE header rule (RFC 9052 §3), e.g. `crit` |
| `MissingAlgorithm` | no protected `alg` |
| `AlgorithmMismatch` | `alg` is not the key's algorithm |
| `UnsupportedAlgorithm` | `alg` is not one catapult verifies |
| `UnknownKey` | no key for the token's (`kid`, `alg`) |
| `BadSignature` | signature, MAC or AEAD tag did not verify |
| `IssuerNotAllowed` | the key may not sign for the token's `iss` |
| `BadClaims` | the verified claims do not decode |

Callers that prefer exceptions write `verifier.verify(token).value()`, which
throws `CwtRejectedError` (a `CatError`; `reason()` gives the kind).

Verification covers the token's bytes. Claims that depend on the request or
the clock (`exp`, `nbf`, scopes, DPoP, replay) are checked by
`CatTokenValidator` against `cwt->claims`, on every request.

### Parse limits

A verifier is bound to one `ParseLimits`, checked when it is built: limits
above the ceilings in `parse_limits.hpp` throw `InvalidParseLimitsError`
from the constructor, a configuration error rather than a per-token one.
Pass tighter limits when the transport already caps token size.

## The relay hot path

```cpp
// Start-up.
const CwtVerifier verifier(keys);
VerifiedTokenCache cache(verifier);   // verify each token once per session

// Per MOQT action.
auto cwt = cache.verify(token_bytes);
if (!cwt) return deny(rejectionToString(cwt.error()));
validator.validate((*cwt)->claims, context);   // exp, scope, DPoP, replay
```

A cache hit costs a SHA-256 and a lookup and allocates nothing. Without the
cache, `verify(bytes, buffers)` decodes into recycled `ClaimBuffers`, so a
token shaped like the previous one decodes without allocating:

```cpp
thread_local ClaimBuffers buffers;
auto cwt = verifier.verify(token_bytes, buffers);
if (!cwt) return deny(rejectionToString(cwt.error()));
// ... authorize with cwt->claims ...
buffers.recycle(std::move(cwt).value());
```

## Multi Signature Operations

COSE_Sign carries one signature per key, each under its own algorithm.

```cpp
auto [esPriv, esPub] = Es256Algorithm::generateSecureKeyPair();
auto [psPriv, psPub] = Ps256Algorithm::generateSecureKeyPair();
Es256Algorithm es256(esPriv, esPub);
Ps256Algorithm ps256(psPriv, psPub);

auto token = issueMultiSignedCwt(claims, {es256, ps256}, {.kid = "multi"});

// One verification key per algorithm.
const MultiSignedCwtVerifier verifier(
    {std::make_shared<Es256Algorithm>(esPub), std::make_shared<Ps256Algorithm>(psPub)},
    MultiSignaturePolicy::RequireAll);   // or RequireAny

auto cwt = verifier.verify(token);
if (cwt) {
  for (int64_t alg : cwt->signers) std::cout << "signed with " << alg << "\n";
}
```

`RequireAll` rejects a token that lacks a signature from any configured key;
`RequireAny` needs at least one, and every signature present must verify.

## Tools and diagnostics

`peekCwtHeader(bytes)` reads `alg`, `kid` and `typ` without verifying
anything, by the same parse the verifier runs. Use it to show which key a
token asks for; never to decide anything. `decodeClaims(bytes)` decodes a
claims set without verifying it, and throws on malformed input; tools use it
for `--decode-only`. See `tools/c4m_validate.cpp`.

For complete programs, see the `examples/` directory.
