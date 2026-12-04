#!/usr/bin/env bash
# Build c4m_generate and c4m_validate as WebAssembly and assemble the static
# web tool, which runs entirely in the browser (no server).
#
#   tools/web/build_wasm.sh [build-dir]        (default: build-wasm)
#
# Needs Emscripten (emcc, emcmake) and Node. Output:
#   <build-dir>/site/   index.html, c4m-backend.js and the .js/.wasm modules,
#                       ready for GitHub Pages or any static file server
#   <build-dir>/cmake/  c4m_generate_node.js, c4m_validate_node.js: the same
#                       code with direct file access, for testing under Node
#
# OpenSSL is downloaded, checked against its published SHA-256, and built
# once into <build-dir>/deps; delete that directory to rebuild it.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
OUT=$(mkdir -p "${1:-$ROOT/build-wasm}" && cd "${1:-$ROOT/build-wasm}" && pwd)

OPENSSL_VERSION=3.5.9
OPENSSL_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
OPENSSL_URL=https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz

DEPS=$OUT/deps
SSL=$DEPS/openssl-$OPENSSL_VERSION-wasm
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu)

for tool in emcc emcmake emconfigure emmake node; do
  command -v "$tool" > /dev/null || { echo "error: $tool not found (install Emscripten and Node)" >&2; exit 1; }
done

# --- OpenSSL (libcrypto + libssl, static, no asm, no threads) --------------
if [[ ! -f $SSL/lib/libcrypto.a ]]; then
  echo "==> OpenSSL $OPENSSL_VERSION for WebAssembly"
  mkdir -p "$DEPS/src"
  tarball=$DEPS/src/openssl-$OPENSSL_VERSION.tar.gz
  [[ -f $tarball ]] || curl -fsSL "$OPENSSL_URL" -o "$tarball"
  actual=$( (sha256sum "$tarball" 2>/dev/null || shasum -a 256 "$tarball") | cut -d' ' -f1)
  if [[ $actual != "$OPENSSL_SHA256" ]]; then
    echo "error: $tarball checksum $actual does not match $OPENSSL_SHA256" >&2
    rm -f "$tarball"
    exit 1
  fi
  src=$DEPS/src/openssl-$OPENSSL_VERSION
  rm -rf "$src"
  tar -xzf "$tarball" -C "$DEPS/src"
  # `set -e` does not apply inside a group followed by `||`, so chain with &&.
  # linux-generic32 is plain C with 32-bit longs, matching wasm32. Configure
  # derives a cross-compile prefix from emcc's path; clear it so make runs
  # $CC as given.
  ( cd "$src" &&
    emconfigure ./Configure linux-generic32 --prefix="$SSL" --libdir=lib \
      no-asm no-threads no-shared no-dso no-engine no-afalgeng no-async \
      no-ui-console no-tests no-apps no-docs no-secure-memory \
      -DOPENSSL_NO_SECURE_MEMORY &&
    sed -i.bak 's|^CROSS_COMPILE=.*$|CROSS_COMPILE=|' Makefile &&
    emmake make -j"$JOBS" build_libs &&
    emmake make install_dev
  ) > "$DEPS/openssl-build.log" 2>&1 || {
    echo "error: OpenSSL build failed; see $DEPS/openssl-build.log" >&2
    tail -30 "$DEPS/openssl-build.log" >&2
    exit 1
  }
fi

# --- catapult tools ----------------------------------------------------------
echo "==> c4m_generate / c4m_validate"
emcmake cmake -S "$ROOT" -B "$OUT/cmake" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS="-fwasm-exceptions" \
  -DCMAKE_C_FLAGS="-fwasm-exceptions" \
  -DCMAKE_EXE_LINKER_FLAGS="-fwasm-exceptions" \
  -DENABLE_LOGGING=OFF -DENABLE_METRICS=OFF -DCATAPULT_INSTALL=OFF \
  -DOPENSSL_ROOT_DIR="$SSL" -DOPENSSL_USE_STATIC_LIBS=ON \
  -DOPENSSL_INCLUDE_DIR="$SSL/include" \
  -DOPENSSL_CRYPTO_LIBRARY="$SSL/lib/libcrypto.a" \
  -DOPENSSL_SSL_LIBRARY="$SSL/lib/libssl.a" > "$OUT/cmake-configure.log"
cmake --build "$OUT/cmake" -j"$JOBS" --target \
  c4m_generate c4m_validate c4m_generate_node c4m_validate_node

# --- static site -------------------------------------------------------------
echo "==> site"
SITE=$OUT/site
rm -rf "$SITE"
mkdir -p "$SITE"
for tool in c4m_generate c4m_validate; do
  cp "$OUT/cmake/$tool.js" "$OUT/cmake/$tool.wasm" "$SITE/"
done
cp "$ROOT/tools/web/c4m-backend.js" "$SITE/"
# Load the in-browser backend; the page falls back to the c4m_web.py server
# only when this script is absent.
sed 's|<!-- C4M_BACKEND -->|<script src="c4m-backend.js"></script>|' \
  "$ROOT/tools/web/index.html" > "$SITE/index.html"
grep -q 'src="c4m-backend.js"' "$SITE/index.html" || {
  echo "error: index.html lacks the <!-- C4M_BACKEND --> marker" >&2
  exit 1
}
touch "$SITE/.nojekyll"

echo "site ready: $SITE ($(du -sh "$SITE" | cut -f1))"
echo "try it:     python3 -m http.server -d $SITE 8000"
