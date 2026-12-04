# Catapult

![Catapult Icon](catapult-icon.svg)

[![CI](https://github.com/Quicr/catapult/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/ci.yml)
[![Sanitizers](https://github.com/Quicr/catapult/actions/workflows/sanitizers.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/sanitizers.yml)
[![Fuzz](https://github.com/Quicr/catapult/actions/workflows/fuzz.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/fuzz.yml)
[![Benchmarks](https://github.com/Quicr/catapult/actions/workflows/benchmarks.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/benchmarks.yml)
[![Code Formatting](https://github.com/Quicr/catapult/actions/workflows/format.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/format.yml)
[![License](https://img.shields.io/badge/License-BSD_2--Clause-blue.svg)](BSD-2-Clause.txt)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://en.cppreference.com/w/cpp/20)

Catapult is a C++20 library for Common Access Tokens (CAT, CTA-5007-B). Its
main use is authorizing Media over QUIC (MOQT) through CAT-4-MOQT
(draft-ietf-moq-c4m): issuers sign tokens that grant MOQT actions on
namespaces and tracks, clients bind them to a key with DPoP proofs, and
relays validate both before admitting a request. It works for any other
token-based access control too.

CI covers Linux x86_64 and ARM64, macOS ARM64 and Windows x86_64 (MSVC).

## Get started

There are three ways in, depending on what you need.

### 1. Use the library

```bash
git clone https://github.com/Quicr/catapult.git && cd catapult
git submodule update --init --recursive
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j && ctest --test-dir build
```

Issue a token, prove possession on the client, and admit the request on a
relay:

```cpp
#include "catapult/catapult.hpp"
using namespace catapult;

// Issuer key (relays hold only the public half) and the client's DPoP key.
auto [issuer_private, issuer_public] = Es256Algorithm::generateSecureKeyPair();
Es256Algorithm issuer(issuer_private, issuer_public);
const DpopProofSigner client = DpopProofSigner::generate(ALG_ES256);

// 1. Issuer: a token that may PUBLISH in namespace ("live"), bound to the
//    client key through cnf.ckt.
auto token = CatToken::builder()
                 .issuer("auth.example")
                 .audience("relay.example")
                 .expiresIn(std::chrono::hours{1})
                 .build();
CatConfirmation cnf;
const Sha256Digest ckt = client.ckt();
cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
token.withConfirmation(std::move(cnf));
token.withMoqtActions<moqt_actions::PUBLISH>(MoqtNamespaceMatch::exactly({"live"}));
std::vector<uint8_t> cwt = issueCwt(token, issuer);  // COSE_Sign1, from the key

// 2. Client: one DPoP proof per MOQT request.
const MoqtTrackNamespace live{"live"};
const MoqtRequest request{moqt_actions::PUBLISH, live.view(), moqtBytes("video")};
std::vector<uint8_t> proof = client.createProof(request, cwt);

// 3. Relay: configure once, then admit each request.
CatTokenValidator validator;
validator.withExpectedIssuers({"auth.example"})
    .withExpectedAudiences({"relay.example"})
    .withDpopValidator(std::make_shared<DpopProofValidator>());
const CwtVerifier verifier(std::make_shared<Es256Algorithm>(issuer_public));

PolicyContext ctx;
ctx.presented_token = cwt;
ctx.dpop_proof_bytes = proof;
ctx.moqt_action = request.action;
ctx.moqt_namespace = request.track_namespace;
ctx.moqt_track = request.track_name;

// A bad token is reported, never thrown: no exception under a flood.
auto verified = verifier.verify(cwt);  // Result<VerifiedCwt, CwtRejection>
if (!verified) return deny(rejectionToString(verified.error()));

// Throws a CatError subclass if a claim, the scope or the proof fails.
// Presenting the same proof again throws ReplayAttackError.
ValidatedCatToken admitted =
    validator.intoValidated(std::move(verified->claims), ctx);
```

Next: [Examples](#examples) for complete programs, and
[docs/replay-protection.md](docs/replay-protection.md) before running more
than one relay.

### 2. Use the command-line tools

`c4m_generate` makes keys, tokens and DPoP proofs; `c4m_validate` checks a
token blob exactly as a relay would.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCATAPULT_INSTALL=OFF
cmake --build build --target c4m_generate c4m_validate

./build/c4m_generate keygen --alg ES256 --out issuer
./build/c4m_generate token --key issuer.key --iss auth.example \
    --aud relay.example --scope 'publish:live/*:video' --out token.b64
./build/c4m_validate --token token.b64 --key issuer.pub \
    --action publish --namespace live/sports --track video
```

Full reference, DPoP proofs and scripting: [docs/tools.md](docs/tools.md).

### 3. Use it in a browser

The web tool runs the same two programs, compiled to WebAssembly, in your
browser: <https://quicr.github.io/catapult/>. Keys and tokens never leave
the page. To run it locally, see [docs/tools.md](docs/tools.md#web-tool).

## Examples

All are built with the project (`build/<name>`).

| Example | Shows |
|---------|-------|
| [relay_token_validation](examples/relay_token_validation.cpp) | Relay admission: signature, claims, MOQT scope and DPoP proof, with rejected cases |
| [moqt_dpop_example](examples/moqt_dpop_example.cpp) | End-to-end issuer → client DPoP proof → relay, for ES256, ES384 and EdDSA client keys |
| [server_token_issuance](examples/server_token_issuance.cpp) | Issuing CAT tokens for MOQT clients |
| [client_token_usage](examples/client_token_usage.cpp) | Client side: presenting tokens with DPoP proofs |
| [async_relay_admission](examples/async_relay_admission.cpp) | Event-loop relay using asynchronous shared replay and usage stores (`admitAsync`, `revalidateAsync`) |
| [fleet_adapter_integration](examples/fleet_adapter_integration.cpp) | Wiring a shared `ReplayStore`, `UsageStateHook` and `PolicyCache` for a relay fleet |
| [cat_cwt_crypto](examples/cat_cwt_crypto.cpp) | CWT MAC, signature and encryption with composite claims |
| [cat_cwt_per_signature_example](examples/cat_cwt_per_signature_example.cpp) | COSE_Sign with a different algorithm per signature |
| [cat_token_json_example](examples/cat_token_json_example.cpp) | JSON form of CAT tokens |

## Documentation

| Guide | Read it for |
|-------|-------------|
| [MOQT authorization](docs/moqt_scope_design.md) | The `moqt`, `moqt-reval` and DPoP claims, validation order, relay setup, asynchronous admission |
| [Replay protection](docs/replay-protection.md) | DPoP proof replay and `catreplay`, single relay vs fleet, synchronous vs asynchronous stores, DPoP replay scope |
| [Operations](docs/operations.md) | Running a relay fleet: deployment checklist, key rotation, clocks, metrics, shared-store contracts |
| [CWT usage](docs/cwt_usage.md) | Creating and validating CWTs: MAC, encryption, single and multi signature |
| [Migrating to 3.0](docs/migration-3.0.md) | API changes from 2.x |
| [Tools and web tool](docs/tools.md) | `c4m_generate`, `c4m_validate`, the web tool, and the cross-implementation vector checks |
| [Building and testing](docs/building.md) | Prerequisites, build options, Docker, sanitizers, fuzzing, benchmarks |

Metrics: install a `MetricsSink` with `catapult::metrics::setMetricsSink(...)`
(`include/catapult/metrics.hpp`) to receive counters and observations for
parser decisions, policy outcomes, DPoP results and cache hits. With no sink
installed this costs nothing.

## License

BSD 2-Clause; see [BSD-2-Clause.txt](BSD-2-Clause.txt).
