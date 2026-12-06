#!/usr/bin/env python3
"""Check the cat-token (Rust) cross-implementation test vectors, or the
draft-ietf-moq-c4m Appendix A test vectors, with c4m_validate.

Every vector in https://github.com/Quicr/cat-token/tree/main/tests/test_data
is run through the c4m_validate binary, the same way a user would run it:

  token_structure   signature / MAC verifies; decoded claims match
  validation        full validation gives the expected pass / error
  dpop_binding      signature verifies; decoded cnf thumbprint matches
  moqt_scopes       every authorization_tests entry is admitted / denied
  composite_claims  signature verifies and the claims decode
  cbor_encoding     payload-only vectors decode to the expected claims

Usage:
  verify_cat_token_vectors.py --validator build/c4m_validate [--ref main]
  verify_cat_token_vectors.py --validator build/c4m_validate --dir path/
  verify_cat_token_vectors.py --validator build/c4m_validate \
      --spec draft-ietf-moq-c4m-02     # Appendix A of the draft at a git ref

Vectors listed in KNOWN_DIVERGENCES are reported but do not fail the run.
Exit status is 1 when any other vector fails.
"""

import argparse
import base64
import json
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

REPO_RAW = "https://raw.githubusercontent.com/Quicr/cat-token/{ref}/tests/test_data/{name}"
SPEC_RAW = "https://raw.githubusercontent.com/moq-wg/CAT-4-MOQT/{ref}/draft-ietf-moq-c4m.md"

# Appendix A section heading -> vector group.
SPEC_SECTIONS = {
    "Keys": "keys",
    "CBOR Encoding of Claims": "cbor_encoding",
    "Token Structure": "token_structure",
    "DPoP Binding": "dpop_binding",
    "MOQT Authorization Scopes": "moqt_scopes",
    "Composite Claims": "composite_claims",
    "Token Validation": "validation",
}

# Appendix A vectors that contradict the draft's own normative text. Same
# rules as KNOWN_DIVERGENCES; each entry should become a spec erratum.
SPEC_ERRATA = {
    "moqt_admin_wildcard": (
        "grants actions 0-8, but the draft's action table runs 1 (SETUP) to "
        "9 (SUBSCRIBE_TRACKS); action 0 is not defined"
    ),
    "composite_or_simple": "composite claims use key 0, which the draft leaves unassigned (TBD)",
    "composite_and": "composite claims use key 0, which the draft leaves unassigned (TBD)",
    "composite_nor": "composite claims use key 0, which the draft leaves unassigned (TBD)",
    "composite_nested": "composite claims use key 0, which the draft leaves unassigned (TBD)",
}
FILES = [
    "cat_test_vectors.json",  # shared keys
    "token_structure.json",
    "validation.json",
    "dpop_binding.json",
    "moqt_scopes.json",
    "composite_claims.json",
    "cbor_encoding.json",
]

# Vectors where cat-token and draft-ietf-moq-c4m (latest), which catapult
# implements, encode a claim differently. Every check of a listed vector is
# still run and printed, but does not fail the run; a listed vector whose
# checks all pass is flagged so the entry can be dropped. Keep each reason
# specific.
MOQT_327 = (
    "cat-token encodes moqt as claim 327 holding a bare scope array; the "
    "latest draft uses claim -65537 holding {0: [scopes]}, so catapult "
    "treats 327 as unknown and denies every action"
)
KNOWN_DIVERGENCES = {
    "moqt_publisher_exact": MOQT_327,
    "moqt_subscriber_prefix": MOQT_327,
    "moqt_multi_scope": MOQT_327,
    "moqt_admin_wildcard": MOQT_327
    + "; it also uses action 0 (CLIENT_SETUP), which the draft dropped",
    "moqt_suffix_match": MOQT_327,
    "cbor_network_identifiers": (
        "cat-token encodes a catnip IP prefix as tag 52 over a map "
        "{8: h'0a'}; RFC 9164 and the draft use tag 52 over [8, h'0a']"
    ),
}

# cat-token error names -> c4m_validate outcomes: an error_type, or, for a
# token CwtVerifier rejected, "rejection:<CwtRejection label>".
ERROR_MAP = {
    "TokenExpired": {"TokenExpiredError"},
    "TokenNotYetValid": {"TokenNotYetValidError"},
    "InvalidIssuer": {"InvalidIssuerError", "rejection:issuer_not_allowed"},
    "InvalidAudience": {"InvalidAudienceError"},
    "SignatureVerificationFailed": {"rejection:bad_signature"},
    "InvalidTokenFormat": {
        "InvalidTokenFormatError",
        "InvalidCborError",
        "InvalidClaimValueError",
        "rejection:malformed_cbor",
        "rejection:bad_structure",
        "rejection:bad_header",
        "rejection:missing_algorithm",
        "rejection:algorithm_mismatch",
        "rejection:unsupported_algorithm",
        "rejection:bad_signature",
        "rejection:bad_claims",
        "rejection:too_large",
    },
}


def outcome(res):
    """The ERROR_MAP key a c4m_validate result stands for."""
    if res.get("rejection"):
        return "rejection:" + res["rejection"]
    return res.get("error_type")

# SubjectPublicKeyInfo prefix for an uncompressed P-256 point.
P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
)


def unfold_json(block):
    """Parse a folded JSON block: a line break inside a string, with the
    indentation after it, is not part of the string (Appendix A)."""
    out, in_str, esc, i = [], False, False, 0
    while i < len(block):
        c = block[i]
        if in_str and c == "\n":
            while i + 1 < len(block) and block[i + 1] in " \n":
                i += 1
        else:
            if in_str and not esc and c == '"':
                in_str = False
            elif not in_str and c == '"':
                in_str = True
            esc = in_str and c == "\\" and not esc
            out.append(c)
        i += 1
    return json.loads("".join(out))


def load_spec_vectors(ref):
    with urllib.request.urlopen(SPEC_RAW.format(ref=ref), timeout=30) as resp:
        md = resp.read().decode()
    appendix = md[md.index("Appendix A: Test Vectors"):]
    data = {}
    for title, name in SPEC_SECTIONS.items():
        start = appendix.index(f"## {title}\n")
        body = appendix[start:]
        block = body[body.index("~~~ json\n") + len("~~~ json\n"):]
        block = block[:block.index("\n~~~")]
        value = unfold_json(block)
        data[name] = {"keys": value} if name == "keys" else {"vectors": value}
    data["cat_test_vectors"] = data.pop("keys")
    return data


def load_vectors(args):
    if args.spec:
        return load_spec_vectors(args.spec)
    data = {}
    for name in FILES:
        if args.dir:
            text = (Path(args.dir) / name).read_text()
        else:
            url = REPO_RAW.format(ref=args.ref, name=name)
            with urllib.request.urlopen(url, timeout=30) as resp:
                text = resp.read().decode()
        data[name.removesuffix(".json")] = json.loads(text)
    return data


class Runner:
    def __init__(self, validator, workdir, keys):
        self.validator = validator
        self.workdir = Path(workdir)
        self.counter = 0
        self.hmac_key = self.write("hmac.secret", keys["hmac_sha256"])
        self.es256_pub = self.write_es256_pub(
            "es256.pub", keys["es256_public_key_x"], keys["es256_public_key_y"]
        )
        self.passed = 0
        self.failed = []
        self.known = []
        self.explained = set()
        self.known_results = {}

    def write(self, name, text):
        path = self.workdir / name
        path.write_text(text)
        return str(path)

    def write_es256_pub(self, name, x_hex, y_hex):
        der = P256_SPKI_PREFIX + b"\x04" + bytes.fromhex(x_hex) + bytes.fromhex(y_hex)
        path = self.workdir / name
        path.write_bytes(der)
        return str(path)

    def key_for(self, vector):
        """Issuer key implied by the vector (HMAC unless it is ES256)."""
        if "key_hex" in vector:
            return self.write(f"{vector['id']}.secret", vector["key_hex"])
        if vector.get("algorithm") == "ES256" and "public_key_x_hex" in vector:
            # dpop_es256_real_binding carries the *client* key; the issuer
            # still signs with the shared key, so only token_structure
            # vectors name their own issuer key.
            if vector["id"].startswith("token_"):
                return self.write_es256_pub(
                    f"{vector['id']}.pub",
                    vector["public_key_x_hex"],
                    vector["public_key_y_hex"],
                )
        alg = self.header_alg(vector["cose_hex"])
        return self.es256_pub if alg == "ES256" else self.hmac_key

    def run(self, token_hex, *extra):
        self.counter += 1
        token = self.write(f"token{self.counter}.hex", token_hex)
        cmd = [self.validator, "--token", token, "--json", *extra]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode == 2:
            raise RuntimeError(f"usage error: {' '.join(cmd)}\n{proc.stderr}")
        return json.loads(proc.stdout)

    def header_alg(self, token_hex):
        return self.run(token_hex, "--decode-only")["header"].get("alg")

    def record(self, check_id, ok, detail):
        vector_id = check_id.split("#")[0]
        if vector_id in KNOWN_DIVERGENCES:
            self.known.append(check_id)
            self.known_results.setdefault(vector_id, []).append(ok)
            print(f"  KNOWN {check_id}: {'as expected' if ok else detail}")
            if vector_id not in self.explained:
                self.explained.add(vector_id)
                print(f"        ({KNOWN_DIVERGENCES[vector_id]})")
        elif ok:
            self.passed += 1
            print(f"  PASS  {check_id}")
        else:
            self.failed.append(check_id)
            print(f"  FAIL  {check_id}: {detail}")


def find_key(obj, key):
    """First value stored under `key` anywhere in nested JSON."""
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            found = find_key(v, key)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = find_key(v, key)
            if found is not None:
                return found
    return None


def compare_claims(expected, decoded):
    """Compare the simple scalar claims; returns a list of mismatches."""
    diffs = []
    for name in ("iss", "sub", "exp", "nbf", "iat", "catv"):
        if name in expected:
            got = find_key(decoded, name)
            if got != expected[name]:
                diffs.append(f"{name}: expected {expected[name]!r}, got {got!r}")
    if "aud" in expected:
        want = expected["aud"] if isinstance(expected["aud"], list) else [expected["aud"]]
        got = find_key(decoded, "aud")
        if got != want:
            diffs.append(f"aud: expected {want!r}, got {got!r}")
    return diffs


def pick_now(claims):
    """A time inside the token's validity window."""
    for name in ("iat", "nbf"):
        value = find_key(claims, name)
        if isinstance(value, int):
            return value
    exp = find_key(claims, "exp")
    return exp - 60 if isinstance(exp, int) else None


def describe(result):
    if result.get("valid"):
        return "valid"
    return f"{result.get('error_type')}: {result.get('error')}"


def check_token_structure(r, vectors):
    for v in vectors:
        res = r.run(v["cose_hex"], "--key", r.key_for(v), "--signature-only")
        ok = res["valid"] == v.get("valid", True)
        detail = describe(res)
        if ok and res["valid"]:
            diffs = compare_claims(v.get("claims", {}), res["claims"])
            ok = not diffs
            detail = "; ".join(diffs)
        r.record(v["id"], ok, detail)


def check_validation(r, vectors):
    for v in vectors:
        if "cose_hex" not in v and "token" in v:  # the draft gives base64url
            t = v["token"]
            v["cose_hex"] = base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)).hex()
        spec = v["validation"]
        if "wrong_key_hex" in spec:
            args = ["--key", r.write(f"{v['id']}.secret", spec["wrong_key_hex"])]
        elif spec.get("verifier_algorithm_id") == -7:
            args = ["--key", r.es256_pub, "--alg", "ES256"]
        else:
            args = ["--key", r.key_for(v)]
        args.append("--skip-dpop")
        for iss in spec.get("expected_issuers", []):
            args += ["--iss", iss]
        for aud in spec.get("expected_audiences", []):
            args += ["--aud", aud]
        if "reference_time" in spec:
            args += ["--now", str(spec["reference_time"])]
        res = r.run(v["cose_hex"], *args)
        if spec["expected_result"] == "valid":
            r.record(v["id"], res["valid"], describe(res))
        else:
            want = ERROR_MAP.get(spec.get("expected_error"), set())
            ok = not res["valid"] and (not want or outcome(res) in want)
            r.record(
                v["id"],
                ok,
                f"expected {spec.get('expected_error')}, got {describe(res)}",
            )


def check_dpop_binding(r, vectors):
    for v in vectors:
        res = r.run(v["cose_hex"], "--key", r.key_for(v), "--signature-only")
        ok = res["valid"]
        detail = describe(res)
        want = v.get("dpop", {}).get("cnf_jkt_hex")
        if ok and want:
            got_b64 = find_key(res["claims"], "jkt_b64")
            got = (
                base64.urlsafe_b64decode(got_b64 + "=" * (-len(got_b64) % 4)).hex()
                if got_b64
                else None
            )
            ok = got == want
            detail = f"cnf.jkt expected {want}, got {got}"
        r.record(v["id"], ok, detail)


def check_moqt_scopes(r, vectors):
    for v in vectors:
        key = r.key_for(v)
        sig = r.run(v["cose_hex"], "--key", key, "--signature-only")
        if not sig["valid"]:
            r.record(v["id"], False, describe(sig))
            continue
        now = pick_now(sig["claims"])
        for i, t in enumerate(v.get("authorization_tests", [])):
            # Honour moqt-reval and catreplay 1 as a revalidating relay would,
            # and match namespace actions as the draft does (catapult's
            # default is stricter; see moqt_publisher_exact).
            args = ["--key", key, "--skip-dpop", "--action", str(t["action"]),
                    "--min-reval", "1", "--connection-id", "vector-test",
                    "--draft-namespace-matching"]
            if now is not None:
                args += ["--now", str(now)]
            if t.get("namespace"):
                args += ["--namespace", "/".join(t["namespace"])]
            if t.get("track"):
                args += ["--track", t["track"]]
            check_id = f"{v['id']}#{i}"
            try:
                res = r.run(v["cose_hex"], *args)
            except RuntimeError as e:
                r.record(check_id, False, str(e).splitlines()[0])
                continue
            r.record(
                check_id,
                res["valid"] == t["expected"],
                f"action {t['action']} {'/'.join(t.get('namespace', []))} "
                f"{t.get('track', '')!r}: expected "
                f"{'admit' if t['expected'] else 'deny'}, got {describe(res)}",
            )


def check_composite(r, vectors):
    for v in vectors:
        res = r.run(v["cose_hex"], "--key", r.key_for(v), "--signature-only")
        r.record(v["id"], res["valid"], describe(res))


def check_cbor_encoding(r, vectors):
    for v in vectors:
        payload = bytes.fromhex(v["payload_cbor_hex"])
        if len(payload) < 24:
            length = bytes([0x40 | len(payload)])
        elif len(payload) < 256:
            length = bytes([0x58, len(payload)])
        else:
            length = bytes([0x59]) + len(payload).to_bytes(2, "big")
        # Unsigned COSE_Sign1 wrapper (protected {1: 5}) so --decode-only
        # can reach the payload decoder.
        envelope = bytes.fromhex("d28443a10105a0") + length + payload + b"\x40"
        res = r.run(envelope.hex(), "--decode-only")
        if res.get("claims") is None:
            r.record(v["id"], False, describe(res))
            continue
        diffs = compare_claims(v.get("claims", {}), res["claims"])
        r.record(v["id"], not diffs, "; ".join(diffs))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--validator", required=True, help="path to c4m_validate")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--ref", default="main", help="cat-token git ref (default main)")
    source.add_argument("--dir", help="read vectors from a local directory")
    source.add_argument("--spec", metavar="REF",
                        help="draft-ietf-moq-c4m Appendix A at this git ref of "
                             "moq-wg/CAT-4-MOQT")
    args = parser.parse_args()

    data = load_vectors(args)
    if args.spec:
        KNOWN_DIVERGENCES.clear()
        KNOWN_DIVERGENCES.update(SPEC_ERRATA)
        print(f"draft-ietf-moq-c4m Appendix A from moq-wg/CAT-4-MOQT@{args.spec}")
    else:
        print(f"cat-token vectors from {args.dir or 'Quicr/cat-token@' + args.ref}")

    with tempfile.TemporaryDirectory() as workdir:
        r = Runner(args.validator, workdir, data["cat_test_vectors"]["keys"])
        groups = [
            ("token_structure", check_token_structure),
            ("validation", check_validation),
            ("dpop_binding", check_dpop_binding),
            ("moqt_scopes", check_moqt_scopes),
            ("composite_claims", check_composite),
            ("cbor_encoding", check_cbor_encoding),
        ]
        for name, check in groups:
            print(f"{name}:")
            check(r, data[name]["vectors"])

    print(
        f"\n{r.passed} passed, {len(r.failed)} failed, "
        f"{len(r.known)} known divergences"
    )
    for vector_id, results in r.known_results.items():
        if all(results):
            print(f"note: {vector_id} now passes every check; remove it from "
                  "KNOWN_DIVERGENCES")
    if r.failed:
        print("failed: " + ", ".join(r.failed))
    return 1 if r.failed else 0


if __name__ == "__main__":
    sys.exit(main())
