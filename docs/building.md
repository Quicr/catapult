# Building and testing catapult

- [Prerequisites](#prerequisites)
- [Build and test](#build-and-test)
- [Build options](#build-options)
- [Docker](#docker)
- [Sanitizers](#sanitizers-asan-ubsan-tsan)
- [Fuzzing](#fuzzing)
- [Benchmarks](#benchmarks)
- [API documentation](#api-documentation)

## Prerequisites

- A C++20 compiler: GCC 12+, Clang 17+ or MSVC v143 (Visual Studio 2022)
- CMake 3.16 or later
- OpenSSL 3 (system package; on Windows the repo's `vcpkg.json` installs it)
- `nlohmann_json` (system package) when JSON support and install rules are
  both on, which is the default. With `-DCATAPULT_INSTALL=OFF` the bundled
  submodule is used instead.
- Optional: [just](https://github.com/casey/just) (`brew install just` or
  `cargo install just`) for the shortcuts below

nlohmann_json and doctest are bundled as git submodules, with libcbor,
which only the tests and fuzzers use (the library has no CBOR dependency):

```bash
git clone https://github.com/Quicr/catapult.git
cd catapult
git submodule update --init --recursive
```

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The test binary takes doctest filters:

```bash
./build/catapult_tests --list-test-suites      # every suite
./build/catapult_tests --test-suite="*MOQT*"   # MOQT suites
./build/catapult_tests --test-suite="*DPoP*"   # DPoP suites
./build/catapult_tests --help                  # all doctest options
```

With `just`, the same steps are `just build` and `just test`; `just help`
lists every recipe, including `just clean`, `just install`, `just
sanitizers`, `just fuzz`, `just bench` and `just docs`.

## Build options

| Option | Default | Purpose |
|--------|---------|---------|
| `ENABLE_LOGGING` | ON | Compile in spdlog-based logging |
| `ENABLE_METRICS` | ON | Emit metrics at hot-path instrumentation points |
| `CATAPULT_ENABLE_JSON` | ON | JSON serialization (requires nlohmann_json); needed by the C4M tools |
| `CATAPULT_INSTALL` | ON | Install and package-config rules |
| `CATAPULT_ENABLE_SANITIZERS` | OFF | ASan + UBSan |
| `CATAPULT_ENABLE_TSAN` | OFF | ThreadSanitizer (mutually exclusive with ASan) |
| `CATAPULT_ENABLE_WERROR` | OFF | Treat compiler warnings as errors |
| `CATAPULT_ENABLE_LTO` | OFF | Link-time optimization for library targets |
| `CATAPULT_ENABLE_FUZZERS` | OFF | Build libFuzzer harnesses (Clang only) |
| `CATAPULT_PQC_TOKEN_LIMITS` | OFF | Raise the absolute token-size ceilings to 8,192 encoded / 6,144 decoded bytes and the DPoP signature cap to 5,120 bytes, so post-quantum (ML-DSA-65/87) tokens and proofs can be accepted. The defaults stay the CTA-5007-B values; a deployment opts in through `ParseLimits` and `DpopValidatorConfig::max_proof_bytes`. See [pqc-readiness.md](pqc-readiness.md) |
| `CATAPULT_REFERENCE_DECODERS` | ON top-level, OFF as a subproject | Build `catapult_reference`, the test-only libcbor implementations the differential tests and fuzzers compare against. Never part of the library; forced on when the tests or fuzzers are built |

## Docker

```bash
./docker-build.sh                      # Alpine x86_64 (default)
./docker-build.sh raspberrypi          # Raspberry Pi ARM64
CLEAN=true ./docker-build.sh alpine    # clean build

./docker-test.sh alpine                # basic tests
./docker-test.sh alpine all            # basic, memory, performance, analysis
```

## Sanitizers (ASan, UBSan, TSan)

```bash
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug \
  -DCATAPULT_ENABLE_SANITIZERS=ON -DENABLE_LOGGING=OFF
cmake --build build-san -j

ASAN_OPTIONS="detect_leaks=1:halt_on_error=1" \
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
ctest --test-dir build-san --output-on-failure --timeout 600
```

On macOS, drop `detect_leaks=1`; it is not supported there. For
ThreadSanitizer, configure with `-DCATAPULT_ENABLE_TSAN=ON` instead (it
cannot be combined with ASan).

## Fuzzing

Needs Clang with libFuzzer.

```bash
CC=clang CXX=clang++ cmake -S . -B build-fuzz \
  -DCMAKE_BUILD_TYPE=Debug -DCATAPULT_ENABLE_FUZZERS=ON
cmake --build build-fuzz -j

# Targets are in build-fuzz/fuzz/, corpora in fuzz/corpus/
./build-fuzz/fuzz/fuzz_base64url fuzz/corpus/fuzz_base64url -runs=100000
```

## Benchmarks

Built when Google Benchmark is installed:

```bash
./build/catapult_benchmarks
```

## API documentation

```bash
doxygen Doxyfile     # or: just docs; output in docs/html/
```
