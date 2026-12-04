# Catapult

![Catapult Icon](catapult-icon.svg)

[![CI](https://github.com/Quicr/catapult/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/ci.yml)
[![Sanitizers](https://github.com/Quicr/catapult/actions/workflows/sanitizers.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/sanitizers.yml)
[![Fuzz](https://github.com/Quicr/catapult/actions/workflows/fuzz.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/fuzz.yml)
[![Benchmarks](https://github.com/Quicr/catapult/actions/workflows/benchmarks.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/benchmarks.yml)
[![Code Formatting](https://github.com/Quicr/catapult/actions/workflows/format.yml/badge.svg?branch=main)](https://github.com/Quicr/catapult/actions/workflows/format.yml)
[![License](https://img.shields.io/badge/License-BSD_2--Clause-blue.svg)](BSD-2-Clause.txt)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://en.cppreference.com/w/cpp/20)

CI covers Linux x86_64, Linux ARM64, macOS ARM64 (Apple Silicon), and Windows x86_64 (MSVC v143 on Server 2022).

Catapult is a modern C++ library that provides secure, high-performance implementation
for Common Access Token. One of the primary application goals for Catapult is 
supporting authorization for Media Over QUIC applications. However, the 
library is designed to be flexible and can be used in various other contexts
where secure token-based access control is required.

## Build Process

### Prerequisites

- C++ Compiler: GCC-12+ or Clang-17+ with full C++20 support
- CMake: 3.16 or later
- Git: For cloning and submodule management
- Just: `cargo install just` or `brew install just` (optional, for justfile support)
- Dependencies: OpenSSL, libcbor, nlohmann-json, spdlog

### Clone and Setup

```bash
# Clone the repository
git clone <repository-url>
cd catapult

# Initialize and update submodules
git submodule update --init --recursive
```

### Local Build

#### Using Just (Recommended)

```bash
# Build the project (using make internally)
just build

# Build using cmake directly
just build-cmake

# Run tests
just test

# Run specific test suites (doctest filters use wildcards)
./build/catapult_tests --test-suite="*MOQT*"   # MOQT-related suites
./build/catapult_tests --test-suite="*DPoP*"   # DPoP-related suites
./build/catapult_tests --list-test-suites      # See all suites

# Clean build directory
just clean

# Show all available commands
just help
```

#### Using Make (Traditional)

```bash
# Build the project
make

# Run tests  
make test

# Show all available commands
make help
```

#### Using CMake Directly

```bash
# Create build directory
mkdir build && cd build

# Configure with CMake
cmake .. -DCMAKE_BUILD_TYPE=Release -DENABLE_LOGGING=ON

# Build the project
make -j$(nproc)

# Run tests
./catapult_tests

# Run a specific test suite (doctest filters use wildcards)
./catapult_tests --test-suite="*MOQT*"

# List all suites, or query the doctest options
./catapult_tests --list-test-suites
./catapult_tests --help
```

## Docker Build and Test

### Quick Start with Docker Scripts

Build the project:
```bash
# Build for Alpine 
./docker-build.sh

# Build for Alpine x86_64 (explicit)
./docker-build.sh alpine

# Build for Raspberry Pi ARM64
./docker-build.sh raspberrypi

# Clean build
CLEAN=true ./docker-build.sh alpine
```

Run tests:
```bash

# Run basic tests on specific platform
./docker-test.sh alpine
./docker-test.sh raspberrypi

# Run all test types (basic, memory, performance, analysis)
./docker-test.sh alpine all
./docker-test.sh raspberrypi all

```

## Build Options

| Option | Default | Purpose |
|--------|---------|---------|
| `ENABLE_LOGGING` | ON | Compile in spdlog-based logging |
| `CATAPULT_ENABLE_JSON` | ON | JSON serialization (requires nlohmann_json) |
| `CATAPULT_ENABLE_SANITIZERS` | OFF | ASan + UBSan |
| `CATAPULT_ENABLE_TSAN` | OFF | ThreadSanitizer (mutually exclusive with ASan) |
| `CATAPULT_ENABLE_WERROR` | OFF | Treat compiler warnings as errors |
| `CATAPULT_ENABLE_LTO` | OFF | Link-time optimization for library targets |
| `CATAPULT_ENABLE_FUZZERS` | OFF | Build libFuzzer harnesses (Clang only) |

## C4M Command-Line Tools

Two binaries under `tools/` create and check C4M (draft-ietf-moq-c4m) tokens
without writing any code:

- `c4m_generate` makes issuer and DPoP keys, signed or MACed tokens, and
  DPoP proofs.
- `c4m_validate` checks a token blob the way a relay does: COSE signature or
  MAC first, then every claim check in `CatTokenValidator`, including MOQT
  scopes and the DPoP binding.

### Build only the tools

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCATAPULT_INSTALL=OFF
cmake --build build --target c4m_validate     # just the validator
cmake --build build --target c4m_generate     # just the generator
```

Each target builds only libcatapult and that one binary, not the tests or
examples. Both need `CATAPULT_ENABLE_JSON=ON` (the default).
`CATAPULT_INSTALL=OFF` lets the build use the bundled `nlohmann_json`
submodule; without it, configuring fails unless a system `nlohmann_json` is
installed.

### Quick start

```bash
# 1. Keys: an issuer key and a DPoP client key (PEM by default)
./build/c4m_generate keygen --alg ES256 --out issuer   # issuer.key, issuer.pub
./build/c4m_generate keygen --alg ES256 --out client   # client.key, client.pub

# 2. A token that may PUBLISH or SUBSCRIBE track "video" in any namespace
#    under "live", bound to the client key (cnf.ckt)
./build/c4m_generate token --key issuer.key --kid key-1 \
    --iss auth.example --aud relay.example \
    --scope 'publish,subscribe:live/*:video' \
    --dpop-key client.key --out token.b64

# 3. The client's DPoP proof for one request
./build/c4m_generate proof --dpop-key client.key --token token.b64 \
    --action publish --namespace live/sports --track video --out proof.b64

# 4. Validate it as the relay would
./build/c4m_validate --token token.b64 --key issuer.pub \
    --iss auth.example --aud relay.example \
    --action publish --namespace live/sports --track video --proof proof.b64
```

```
Result:   VALID
Input:    191 bytes (base64)
Header:   {"alg":"ES256","kid":"key-1","typ":"CAT"}
Checked:
  - ES256 signature
  - issuer
  - audience
  - exp / nbf / moqt-reval
  - moqt scope for PUBLISH live/sports / video
  - DPoP proof (cnf binding, ath, request)
Claims:
{ ... }
```

A rejected token prints `INVALID` with the stage that failed and the error,
for example `Stage: signature` and
`Error: SignatureVerificationError: COSE_Sign1 signature verification failed`.

### c4m_generate

| Command | What it makes |
|---------|---------------|
| `keygen --alg ALG [--out PREFIX] [--key-format pem\|der]` | `PREFIX.key` and `PREFIX.pub`, or `PREFIX.secret` (hex) for HS256. Prints the PEMs without `--out`. ALG: `ES256`, `ES384`, `PS256`, `EdDSA`, `HS256` |
| `token --key FILE [claims...]` | A COSE_Sign1 token (ES256, PS256) or a COSE_Mac0 token (HS256). The algorithm comes from the key unless `--alg` is given |
| `proof --dpop-key FILE --token FILE --action A [--namespace NS] [--track T]` | A DPoP proof for one MOQT request, signed with an ES256, ES384 or EdDSA key |

Token claims: `--iss`, `--aud` (repeatable), `--sub`, `--cti`, `--exp-in SECONDS`
(default 3600), `--exp UNIX`, `--nbf UNIX`, `--no-iat`, `--reval SECONDS`
(`moqt-reval`), `--kid`, `--scope SPEC` (repeatable), `--dpop-key FILE` or
`--cnf-ckt HEX` to bind the token, and `--claims-json FILE` to start from
claims in catapult's JSON form.

A scope `SPEC` is `ACTIONS[:NAMESPACE[:TRACK]]`:

| Part | Syntax |
|------|--------|
| `ACTIONS` | Comma list of names (`publish`, `subscribe`, `fetch`, `publish_namespace`, ...) or numbers |
| `NAMESPACE` | Fields split by `/`. Each field is `x` (exact), `x*` (prefix), `*x` (suffix) or `*` (any). A trailing `/*` allows any number of further fields. Empty means any namespace |
| `TRACK` | `x`, `x*`, `*x`; empty or `*` means any track |

Quote specs that contain `*` so the shell does not expand them.

Output: `--format base64` (default, base64url), `hex` or `raw` (CBOR bytes),
`--out FILE`, and `--json` to print the token together with its decoded claims.

### c4m_validate

| Option | Meaning |
|--------|---------|
| `--token FILE` | Token to check; `-` reads stdin |
| `--token-format auto\|raw\|hex\|base64` | Input encoding; `auto` (default) tells hex, base64/base64url and raw CBOR apart |
| `--key FILE` | Issuer public key (PEM or DER; a private key also works) or HS256 secret (hex, base64 or raw) |
| `--alg ALG` | Expected algorithm. By default it comes from the token header; if given, the header must match |
| `--iss` / `--aud` | Accepted issuers / audiences (repeatable). Skipped with a warning when absent |
| `--skew SECONDS`, `--now UNIX` | Clock skew tolerance, and the time to validate at (for fixed test vectors) |
| `--action`, `--namespace`, `--track` | The MOQT request to check against the token's scopes. Without `--action` the scope check is skipped with a warning |
| `--proof FILE` | DPoP proof for a token bound with `cnf` |
| `--skip-dpop` | Ignore the `cnf` binding (with a warning) |
| `--client-ip IP` | Client address, for `catnip` |
| `--signature-only` | Verify the signature or MAC and stop |
| `--decode-only` | No checks at all. Prints the header and claims marked UNVERIFIED; works without a key |
| `--json`, `--quiet` | JSON result (verdict, stage, error type, checks, warnings, claims), or only the verdict |

Exit status: `0` valid, `1` invalid, `2` bad usage or unreadable input, so
the tool works in scripts:

```bash
./build/c4m_validate --token "$TOKEN_FILE" --key issuer.pub --quiet || echo rejected
./build/c4m_generate token --key issuer.key --iss a --format raw \
  | ./build/c4m_validate --token - --key issuer.pub
```

### In a web browser

The web tool (`tools/web/index.html`) has tabs for Keys, Generate token,
DPoP proof and Validate. Each tab shows its input on the left and its output
on the right, with Copy and Download on every key, token, proof and result,
and a Session panel lists everything created so far. It runs in one of two
ways.

**In the browser, with WebAssembly.** `tools/web/build_wasm.sh` compiles
OpenSSL, catapult, `c4m_generate` and `c4m_validate` to WebAssembly and
writes a static site to `build-wasm/site`. The page runs the tools' own
`main()` in the browser, so keys and tokens never leave it. It needs
Emscripten and Node to build, and any static file server to host.

```bash
tools/web/build_wasm.sh                          # writes build-wasm/site
python3 -m http.server -d build-wasm/site 8000   # http://127.0.0.1:8000
```

The `Web Tool (GitHub Pages)` workflow builds this site on every push,
checks the WebAssembly build with the round-trip script and the cat-token
vectors, and publishes it to GitHub Pages from `main`.

**With a local server.** `tools/c4m_web.py` serves the same page and runs
the native binaries for each request. It needs only Python 3.

```bash
python3 tools/c4m_web.py --build-dir build              # http://127.0.0.1:8080
python3 tools/c4m_web.py --build-dir build --port 9000
```

The server passes form fields to the binaries as fixed flags (never through a
shell), and keeps keys and tokens in a temporary directory for a single
request only. It listens on localhost by default. Keys pasted into the page
are sent to the server, so use `--host 0.0.0.0` only on a trusted network and
never with production keys.

### Round trip and cross-implementation vectors

```bash
# Generate keys, tokens and proofs for every algorithm and encoding, then
# check that each good one is accepted and each broken one is rejected.
tools/c4m_roundtrip.sh build

# Run the cat-token (Rust) test vectors through c4m_validate
python3 tools/verify_cat_token_vectors.py --validator build/c4m_validate
python3 tools/verify_cat_token_vectors.py --validator build/c4m_validate --ref <sha>
```

CI runs both in the `c4m-tools` job. The vector check is pinned to a
cat-token commit and is strict. A second, advisory step runs against
cat-token `main` to report drift. Where cat-token still encodes an older draft
than catapult (`moqt` as claim 327 instead of -65537, and the `catnip` IP
prefix form), the vectors are listed in `KNOWN_DIVERGENCES` in the script,
with the reason. They are reported but do not fail the run.

## Sanitizer Testing (ASan/UBSan)

```bash
cmake -S . -B build-san \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCATAPULT_ENABLE_SANITIZERS=ON \
  -DENABLE_LOGGING=OFF

cmake --build build-san -j$(nproc 2>/dev/null || sysctl -n hw.ncpu)

# Run tests under sanitizers
ASAN_OPTIONS="detect_leaks=1:halt_on_error=1" \
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
ctest --test-dir build-san --output-on-failure --timeout 600
```

On macOS, remove `detect_leaks=1` as it is not supported.

## Fuzzing (Clang + libFuzzer)

```bash
CC=clang CXX=clang++ cmake -S . -B build-fuzz \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCATAPULT_ENABLE_FUZZERS=ON

cmake --build build-fuzz -j$(nproc 2>/dev/null || sysctl -n hw.ncpu)

# Fuzz targets live under build-fuzz/fuzz/. Corpora are under fuzz/corpus/.
./build-fuzz/fuzz/fuzz_base64url fuzz/corpus/fuzz_base64url -runs=100000
```

## Observability

Applications inject a `MetricsSink` implementation via
`catapult::metrics::setMetricsSink(...)` (from `include/catapult/metrics.hpp`)
to receive counter, observation, and gauge samples for parser decisions,
policy accept/reject events, DPoP proof outcomes, and cache hits. When no
sink is installed the observability path is zero-cost.

## Benchmarks

### Local Benchmarks

```bash
# Google Benchmark executable (if available)
./build/catapult_benchmarks
```


