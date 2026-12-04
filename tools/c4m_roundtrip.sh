#!/usr/bin/env bash
# Generate C4M keys, tokens and DPoP proofs with c4m_generate, then check
# that c4m_validate accepts the good ones and rejects each broken one.
#
#   tools/c4m_roundtrip.sh <build-dir>
#
# Exit status is non-zero if any scenario gives the wrong verdict.
set -euo pipefail

BUILD_DIR=${1:?usage: $0 <build-dir>}
# Absolute, because the scenarios run from a temporary directory.
BUILD_DIR=$(cd "$BUILD_DIR" && pwd)
GEN="$BUILD_DIR/c4m_generate"
VAL="$BUILD_DIR/c4m_validate"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

failures=0
pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1"; failures=$((failures + 1)); }

# expect <valid|invalid> <name> <c4m_validate args...>
expect() {
  local want=$1 name=$2 rc=0
  shift 2
  "$VAL" --quiet "$@" > out.txt 2>&1 || rc=$?
  if [[ $want == valid && $rc == 0 ]] || [[ $want == invalid && $rc == 1 ]]; then
    pass "$name"
  else
    fail "$name (exit $rc: $(cat out.txt))"
  fi
}

echo "keys:"
for spec in issuer:ES256 rsa:PS256 client:ES256 client384:ES384 ed:EdDSA mac:HS256; do
  "$GEN" keygen --alg "${spec#*:}" --out "${spec%%:*}" > /dev/null
  pass "keygen ${spec#*:}"
done
"$GEN" keygen --alg ES256 --key-format der --out issuer_der > /dev/null
pass "keygen ES256 (DER)"

echo "tokens:"
common=(--iss auth.example --aud relay.example)
"$GEN" token --key issuer.key --kid k1 "${common[@]}" \
  --scope 'publish,subscribe:live/*:video' --dpop-key client.key --out bound.b64
"$GEN" token --key issuer.key "${common[@]}" --scope 'fetch:vod:*' --out plain.b64
"$GEN" token --key issuer.key "${common[@]}" --format hex --out plain.hex
"$GEN" token --key issuer.key "${common[@]}" --format raw --out plain.cbor
"$GEN" token --key issuer_der.key "${common[@]}" --out der.b64
"$GEN" token --key rsa.key "${common[@]}" --out rsa.b64
"$GEN" token --alg HS256 --key mac.secret "${common[@]}" --out mac.b64
"$GEN" token --key issuer.key "${common[@]}" --exp 1000000000 --no-iat --out expired.b64
"$GEN" token --key issuer.key "${common[@]}" --nbf 4000000000 --out future.b64
"$GEN" token --key issuer.key "${common[@]}" --scope 'subscribe:live:*' \
  --dpop-key client384.key --out bound384.b64
"$GEN" token --key issuer.key "${common[@]}" --scope 'subscribe:live:*' \
  --dpop-key ed.key --out bound_ed.b64
pass "generated 11 tokens"

"$GEN" proof --dpop-key client.key --token bound.b64 --action publish \
  --namespace live/sports --track video --out proof.b64
"$GEN" proof --dpop-key client.key --token bound.b64 --action subscribe \
  --namespace other --track video --out proof_other_ns.b64
"$GEN" proof --dpop-key client384.key --token bound384.b64 --action subscribe \
  --namespace live --track x --out proof384.b64
"$GEN" proof --dpop-key ed.key --token bound_ed.b64 --action subscribe \
  --namespace live --track x --out proof_ed.b64
pass "generated 4 DPoP proofs"

# Tampered copy: flip one bit in the last byte of the signature.
python3 -I - bound.b64 tampered.b64 <<'EOF'
import base64, sys
s = open(sys.argv[1]).read().strip()
b = bytearray(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
b[-1] ^= 1
open(sys.argv[2], "w").write(base64.urlsafe_b64encode(bytes(b)).decode().rstrip("="))
EOF

req=(--action publish --namespace live/sports --track video)

echo "accepted:"
expect valid "ES256 + scope + DPoP" --token bound.b64 --key issuer.pub \
  "${common[@]}" "${req[@]}" --proof proof.b64
expect valid "fetch scope, no binding" --token plain.b64 --key issuer.pub \
  "${common[@]}" --action fetch --namespace vod --track movie
expect valid "hex input" --token plain.hex --key issuer.pub "${common[@]}"
expect valid "raw CBOR input" --token plain.cbor --key issuer.pub "${common[@]}"
expect valid "stdin input" --token - --key issuer.pub "${common[@]}" < plain.b64
expect valid "DER keys" --token der.b64 --key issuer_der.pub "${common[@]}"
expect valid "private key as verifier" --token plain.b64 --key issuer.key
expect valid "PS256" --token rsa.b64 --key rsa.pub "${common[@]}"
expect valid "HS256 (COSE_Mac0)" --token mac.b64 --key mac.secret "${common[@]}"
expect valid "ES384 DPoP key" --token bound384.b64 --key issuer.pub \
  --action subscribe --namespace live --track x --proof proof384.b64
expect valid "EdDSA DPoP key" --token bound_ed.b64 --key issuer.pub \
  --action subscribe --namespace live --track x --proof proof_ed.b64
expect valid "expired token, --now in window" --token expired.b64 \
  --key issuer.pub --now 999999000
expect valid "signature only" --token bound.b64 --key issuer.pub --signature-only

echo "rejected:"
expect invalid "tampered signature" --token tampered.b64 --key issuer.pub --skip-dpop
expect invalid "wrong issuer key" --token bound.b64 --key client.pub --skip-dpop
expect invalid "HS256 wrong secret" --token mac.b64 --key <(printf '%064d' 0)
expect invalid "wrong issuer" --token plain.b64 --key issuer.pub --iss evil.example
expect invalid "wrong audience" --token plain.b64 --key issuer.pub --aud evil.example
expect invalid "expired" --token expired.b64 --key issuer.pub
expect invalid "not yet valid" --token future.b64 --key issuer.pub
expect invalid "action outside scope" --token plain.b64 --key issuer.pub \
  --action publish --namespace vod --track movie
expect invalid "namespace outside scope" --token plain.b64 --key issuer.pub \
  --action fetch --namespace live --track movie
expect invalid "bound token, no proof" --token bound.b64 --key issuer.pub "${req[@]}"
expect invalid "proof for another request" --token bound.b64 --key issuer.pub \
  --action subscribe --namespace live --track video --proof proof.b64
expect invalid "scope denies, proof matches" --token bound.b64 --key issuer.pub \
  --action subscribe --namespace other --track video --proof proof_other_ns.b64
expect invalid "proof from another key" --token bound384.b64 --key issuer.pub \
  --action subscribe --namespace live --track x --proof proof_ed.b64
expect invalid "--alg disagrees with header" --token plain.b64 --key issuer.pub --alg PS256
# The header says HS256; the key says ES256. The key decides, so the token
# is refused rather than checked as an HMAC keyed with the public key.
expect invalid "HS256 header, ES256 key" --token mac.b64 --key issuer.pub

echo "decode:"
if "$VAL" --token bound.b64 --decode-only --json | grep -q '"DECODED (UNVERIFIED)"'; then
  pass "decode-only"
else
  fail "decode-only"
fi

echo
if (( failures )); then
  echo "$failures scenario(s) failed"
  exit 1
fi
echo "all scenarios passed"
