# C4M command-line tools and web tool

Two binaries under `tools/` create and check C4M (draft-ietf-moq-c4m) tokens
without writing any code:

- `c4m_generate` makes issuer and DPoP keys, signed or MACed tokens, and
  DPoP proofs.
- `c4m_validate` checks a token blob the way a relay does: COSE signature or
  MAC first, then every claim check in `CatTokenValidator`, including MOQT
  scopes and the DPoP binding.

The same two programs also run in a web page, either compiled to
WebAssembly or behind a small local server.

- [Build](#build)
- [Quick start](#quick-start)
- [c4m_generate reference](#c4m_generate)
- [c4m_validate reference](#c4m_validate)
- [Web tool](#web-tool)
- [Testing: round trip and cat-token vectors](#testing-round-trip-and-cat-token-vectors)

## Build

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

## Quick start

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
`Error: CwtRejectedError: CWT rejected: bad_signature`.

## c4m_generate

| Command | What it makes |
|---------|---------------|
| `keygen --alg ALG [--out PREFIX] [--key-format pem\|der]` | `PREFIX.key` and `PREFIX.pub`, or `PREFIX.secret` (hex) for HS256. Prints the PEMs without `--out`. ALG: `ES256`, `ES384`, `PS256`, `EdDSA`, `HS256` |
| `token --key FILE [claims...]` | A COSE_Sign1 token (ES256, PS256) or a COSE_Mac0 token (HS256). The algorithm comes from the key unless `--alg` is given |
| `proof --dpop-key FILE --token FILE --action A [--namespace NS] [--track T]` | A DPoP proof for one MOQT request, signed with an ES256, ES384 or EdDSA key |

Token claims: `--iss`, `--aud` (repeatable), `--sub`, `--cti`, `--exp-in SECONDS`
(default 3600), `--exp UNIX`, `--nbf UNIX`, `--no-iat`, `--reval SECONDS`
(`moqt-reval`), `--kid`, `--scope SPEC` (repeatable), `--dpop-key FILE` or
`--cnf-ckt HEX` to bind the token, and `--claims-json FILE` to start from
claims in catapult's JSON form. Times are Unix timestamps in seconds
(`date +%s` prints the current one).

A scope `SPEC` is `ACTIONS[:NAMESPACE[:TRACK]]`:

| Part | Syntax |
|------|--------|
| `ACTIONS` | Comma list of names (`publish`, `subscribe`, `fetch`, `publish_namespace`, ...) or numbers |
| `NAMESPACE` | Fields split by `/`. Each field is `x` (exact), `x*` (prefix), `*x` (suffix) or `*` (any). A trailing `/*` allows any number of further fields. Empty means any namespace |
| `TRACK` | `x`, `x*`, `*x`; empty or `*` means any track |

Quote specs that contain `*` so the shell does not expand them.

Output: `--format base64` (default, base64url), `hex` or `raw` (CBOR bytes),
`--out FILE`, and `--json` to print the token together with its decoded claims.

## c4m_validate

| Option | Meaning |
|--------|---------|
| `--token FILE` | Token to check; `-` reads stdin |
| `--token-format auto\|raw\|hex\|base64` | Input encoding; `auto` (default) tells hex, base64/base64url and raw CBOR apart |
| `--key FILE` | Issuer public key (PEM or DER; a private key also works) or HS256 secret (hex, base64 or raw) |
| `--alg ALG` | Expected algorithm. By default it comes from the key: an asymmetric key gives its own algorithm, anything else is an HS256 secret. The token's header, which is unauthenticated, must match; it never chooses the algorithm |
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

## Web tool

The web tool (`tools/web/index.html`) has tabs for Keys, Generate token,
DPoP proof and Validate. Each tab shows its input on the left and its output
on the right, with Copy and Download on every key, token, proof and result,
and a Session panel lists everything created so far. **Clear** on a tab
resets that tab; **Start new test** in the Session panel clears every tab and
the session list. It runs in one of two ways.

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
vectors, and publishes it to <https://quicr.github.io/catapult/> from `main`.

**Linking to a validation.** Another page can open the tool with the Validate
tab filled in by putting the inputs in the URL fragment: `validate`, then any of
`token`, `key`, `iss`, `aud`, `action`, `namespace`, `track`, `now` and `min_reval`,
URL-encoded (`iss` and `aud` may hold several lines), and `run=1` to validate at once.
`min_reval` is `c4m_validate --min-reval`: the shortest `moqt-reval` the relay honours.
Without it, a token carrying `moqt-reval` is rejected, as the draft requires of a
validator that can't revalidate. Pass the relay's own minimum (moqx:
`min_revalidation_interval_seconds`, 10 by default) to check a token the way it does:

```
https://quicr.github.io/catapult/#validate&token=0oRM…&key=-----BEGIN%20PUBLIC%20KEY-----…&aud=moqx&action=PUBLISH&namespace=live%2Fx&track=video&run=1
```

The fragment never reaches the server, and the page clears it from the address
bar once read.

**What a token allows.** With an action filled in, the Validate tab also lists
every MOQT action for the same namespace and track, each marked allowed or not,
from one more validator run per action (DPoP is not checked in that list). When
a token fails only because its scopes don't cover the request, the page reruns
the checks without the request: if those pass, it marks signature, issuer,
audience and times as passed and the scope check as the one that failed,
instead of stopping at the first error.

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

It answers only requests addressed to localhost, which stops another web
page from reaching it by pointing its own hostname at your machine (DNS
rebinding), and it accepts only JSON bodies, which other sites cannot send
without the browser asking first. When serving beyond localhost, name the
addresses people will use:

```bash
python3 tools/c4m_web.py --build-dir build --host 0.0.0.0 \
    --allow-host mybox.local --allow-host 192.168.1.20
```

## Testing: round trip and cat-token vectors

```bash
# Generate keys, tokens and proofs for every algorithm and encoding, then
# check that each good one is accepted and each broken one is rejected.
tools/c4m_roundtrip.sh build

# Run the cat-token (Rust) test vectors through c4m_validate
python3 tools/verify_cat_token_vectors.py --validator build/c4m_validate
python3 tools/verify_cat_token_vectors.py --validator build/c4m_validate --ref <sha>
```

The `C4M Tools` workflow runs both against the native build, and the
`Web Tool (GitHub Pages)` workflow runs them against the WebAssembly build.
The vector check is pinned to a cat-token commit and is strict; a second,
advisory step runs against cat-token `main` to report drift. Where cat-token
still encodes an older draft than catapult (`moqt` as claim 327 instead of
-65537, and the `catnip` IP prefix form), the vectors are listed in
`KNOWN_DIVERGENCES` in the script, with the reason. They are reported but do
not fail the run.
