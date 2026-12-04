#!/usr/bin/env python3
"""Browser front end for c4m_generate and c4m_validate.

  python3 tools/c4m_web.py --build-dir build            # http://127.0.0.1:8080
  python3 tools/c4m_web.py --build-dir build --port 9000 --host 0.0.0.0

The page posts form fields to this server, which runs the binaries with a
fixed set of flags (never through a shell) and returns their JSON output.
Keys and tokens are written to a private temporary directory for the
duration of one request only.

This is a testing tool. Keys pasted into the page travel to this server,
so do not expose it beyond localhost with production keys.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY = 256 * 1024
TIMEOUT = 20

# Form field -> flag. Only these reach the command line.
TOKEN_FIELDS = {
    "alg": "--alg", "kid": "--kid", "iss": "--iss", "sub": "--sub",
    "cti": "--cti", "exp_in": "--exp-in", "exp": "--exp", "nbf": "--nbf",
    "reval": "--reval", "cnf_ckt": "--cnf-ckt", "format": "--format",
}
VALIDATE_FIELDS = {
    "alg": "--alg", "skew": "--skew", "now": "--now",
    "client_ip": "--client-ip", "action": "--action",
    "namespace": "--namespace", "track": "--track",
}
VALIDATE_FLAGS = {
    "skip_dpop": "--skip-dpop", "signature_only": "--signature-only",
    "decode_only": "--decode-only",
}


class ToolError(Exception):
    pass


def lines(value):
    """Split a multi-value form field (one value per line)."""
    return [v.strip() for v in str(value or "").splitlines() if v.strip()]


class Tools:
    def __init__(self, build_dir):
        self.generate = Path(build_dir) / "c4m_generate"
        self.validate = Path(build_dir) / "c4m_validate"
        for exe in (self.generate, self.validate):
            if not exe.exists():
                sys.exit(f"{exe} not found; build it with "
                         f"cmake --build {build_dir} --target {exe.name}")

    @staticmethod
    def run(cmd, ok_codes=(0,)):
        proc = subprocess.run(
            [str(c) for c in cmd], capture_output=True, text=True,
            timeout=TIMEOUT,
        )
        if proc.returncode not in ok_codes:
            raise ToolError((proc.stderr or proc.stdout).strip())
        return json.loads(proc.stdout)

    def keygen(self, req):
        return self.run([self.generate, "keygen", "--alg",
                         req.get("alg") or "ES256", "--json"])

    def token(self, req, tmp):
        key = tmp / "issuer.key"
        key.write_text(req.get("key", ""))
        cmd = [self.generate, "token", "--key", key, "--json"]
        for field, flag in TOKEN_FIELDS.items():
            if str(req.get(field) or "").strip():
                cmd += [flag, str(req[field]).strip()]
        for aud in lines(req.get("aud")):
            cmd += ["--aud", aud]
        for scope in lines(req.get("scopes")):
            cmd += ["--scope", scope]
        if str(req.get("dpop_key") or "").strip():
            dpop = tmp / "dpop.key"
            dpop.write_text(req["dpop_key"])
            cmd += ["--dpop-key", dpop]
        return self.run(cmd)

    def proof(self, req, tmp):
        key = tmp / "dpop.key"
        key.write_text(req.get("dpop_key", ""))
        token = tmp / "token.txt"
        token.write_text(req.get("token", ""))
        cmd = [self.generate, "proof", "--dpop-key", key, "--token", token,
               "--json", "--action", req.get("action", "")]
        if str(req.get("namespace") or "").strip():
            cmd += ["--namespace", req["namespace"].strip()]
        if str(req.get("track") or "").strip():
            cmd += ["--track", req["track"].strip()]
        return self.run(cmd)

    def check(self, req, tmp):
        token = tmp / "token.txt"
        token.write_text(req.get("token", ""))
        cmd = [self.validate, "--token", token, "--json"]
        if str(req.get("key") or "").strip():
            key = tmp / "issuer.key"
            key.write_text(req["key"])
            cmd += ["--key", key]
        for field, flag in VALIDATE_FIELDS.items():
            if str(req.get(field) or "").strip():
                cmd += [flag, str(req[field]).strip()]
        for iss in lines(req.get("iss")):
            cmd += ["--iss", iss]
        for aud in lines(req.get("aud")):
            cmd += ["--aud", aud]
        for field, flag in VALIDATE_FLAGS.items():
            if req.get(field):
                cmd.append(flag)
        if str(req.get("proof") or "").strip() and not req.get("skip_dpop"):
            proof = tmp / "proof.txt"
            proof.write_text(req["proof"])
            cmd += ["--proof", proof]
        # 1 = token rejected, which is a normal answer for this endpoint.
        return self.run(cmd, ok_codes=(0, 1))


def make_handler(tools):
    routes = {
        "/api/keygen": lambda req, tmp: tools.keygen(req),
        "/api/token": tools.token,
        "/api/proof": tools.proof,
        "/api/validate": tools.check,
    }

    class Handler(BaseHTTPRequestHandler):
        def send(self, status, body, ctype):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'unsafe-inline'; "
                             "script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path in ("/", "/index.html"):
                self.send(200, PAGE, "text/html; charset=utf-8")
            else:
                self.send(404, "not found", "text/plain")

        def do_POST(self):
            route = routes.get(self.path)
            if route is None:
                return self.send(404, "not found", "text/plain")
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self.send(413, json.dumps({"error": "request too large"}),
                                 "application/json")
            with tempfile.TemporaryDirectory(prefix="c4m-web-") as tmp:
                try:
                    req = json.loads(self.rfile.read(length) or b"{}")
                    if not isinstance(req, dict):
                        raise ValueError("expected a JSON object")
                    result = route(req, Path(tmp))
                except (ToolError, ValueError, subprocess.TimeoutExpired) as e:
                    # Drop the CLI's --help hint and the server's temp paths.
                    msg = str(e).split("\n(run ")[0].replace(tmp + "/", "")
                    msg = msg.removeprefix("error: ")
                    return self.send(400, json.dumps({"error": msg}),
                                     "application/json")
            self.send(200, json.dumps(result), "application/json")

        def log_message(self, fmt, *args):
            sys.stderr.write(f"{self.address_string()} {fmt % args}\n")

    return Handler


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>C4M Token Tool</title>
<style>
:root {
  --bg: #f6f7f9; --panel: #fff; --text: #1d2330; --muted: #5d6678;
  --border: #d9dde5; --accent: #2457c5; --accent-text: #fff;
  --ok-bg: #e5f5ea; --ok: #17663a; --bad-bg: #fbe9e9; --bad: #9b1c1c;
  --warn: #8a5a00; --code-bg: #f0f2f6;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #12151b; --panel: #1b1f27; --text: #e4e7ee; --muted: #9aa3b5;
    --border: #2e3442; --accent: #6d9bff; --accent-text: #0b1020;
    --ok-bg: #133222; --ok: #7fdca2; --bad-bg: #3a1717; --bad: #ff9c9c;
    --warn: #f0c060; --code-bg: #141821;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; }
header { padding: 20px 16px 8px; max-width: 1100px; margin: 0 auto; }
h1 { font-size: 22px; margin: 0 0 4px; }
header p { margin: 0; color: var(--muted); }
nav { display: flex; gap: 4px; max-width: 1100px; margin: 12px auto 0;
  padding: 0 16px; flex-wrap: wrap; }
nav button { border: 1px solid var(--border); border-bottom: none;
  background: transparent; color: var(--muted); padding: 8px 14px;
  border-radius: 8px 8px 0 0; cursor: pointer; font: inherit; }
nav button.active { background: var(--panel); color: var(--text);
  font-weight: 600; }
main { max-width: 1100px; margin: 0 auto; padding: 0 16px 32px; }
section { display: none; background: var(--panel);
  border: 1px solid var(--border); border-radius: 0 8px 8px 8px;
  padding: 16px; }
section.active { display: block; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px; }
label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 4px; }
input, select, textarea { width: 100%; padding: 7px 9px; font: inherit;
  color: var(--text); background: var(--bg); border: 1px solid var(--border);
  border-radius: 6px; }
textarea { font-family: ui-monospace, Menlo, Consolas, monospace;
  font-size: 13px; min-height: 84px; resize: vertical; }
.wide { grid-column: 1 / -1; }
.checks { display: flex; gap: 16px; flex-wrap: wrap; }
.checks label { display: flex; gap: 6px; align-items: center; color: var(--text);
  font-size: 14px; margin: 0; }
.checks input { width: auto; }
.row { display: flex; gap: 8px; margin-top: 14px; flex-wrap: wrap; }
button.primary { background: var(--accent); color: var(--accent-text);
  border: none; padding: 9px 16px; border-radius: 6px; font: inherit;
  font-weight: 600; cursor: pointer; }
button.secondary { background: transparent; color: var(--accent);
  border: 1px solid var(--border); padding: 9px 14px; border-radius: 6px;
  font: inherit; cursor: pointer; }
.hint { font-size: 13px; color: var(--muted); margin: 6px 0 0; }
.result { margin-top: 16px; }
.verdict { display: inline-block; padding: 4px 10px; border-radius: 6px;
  font-weight: 700; margin-bottom: 8px; }
.verdict.ok { background: var(--ok-bg); color: var(--ok); }
.verdict.bad { background: var(--bad-bg); color: var(--bad); }
.verdict.warn { background: var(--code-bg); color: var(--warn); }
ul.list { margin: 4px 0 10px; padding-left: 20px; }
ul.warn li { color: var(--warn); }
pre { background: var(--code-bg); border: 1px solid var(--border);
  border-radius: 6px; padding: 10px; overflow: auto; max-height: 420px;
  font-size: 13px; margin: 6px 0 0; white-space: pre-wrap; word-break: break-all; }
h3 { font-size: 15px; margin: 14px 0 4px; }
</style>
</head>
<body>
<header>
  <h1>C4M Token Tool</h1>
  <p>Generate and validate CAT-4-MOQT tokens with catapult's
     <code>c4m_generate</code> and <code>c4m_validate</code>. For testing:
     keys you paste here are sent to the local server.</p>
</header>
<nav>
  <button data-tab="validate" class="active">Validate</button>
  <button data-tab="token">Generate token</button>
  <button data-tab="proof">DPoP proof</button>
  <button data-tab="keys">Keys</button>
</nav>
<main>

<section id="validate" class="active">
  <div class="grid">
    <div class="wide"><label for="v-token">Token (base64, hex)</label>
      <textarea id="v-token" placeholder="0oRMowEm..."></textarea></div>
    <div class="wide"><label for="v-key">Issuer public key (PEM) or HS256 secret (hex)</label>
      <textarea id="v-key" placeholder="-----BEGIN PUBLIC KEY-----"></textarea></div>
    <div><label for="v-iss">Accepted issuers (one per line)</label>
      <textarea id="v-iss" style="min-height:44px"></textarea></div>
    <div><label for="v-aud">Accepted audiences (one per line)</label>
      <textarea id="v-aud" style="min-height:44px"></textarea></div>
    <div><label for="v-action">MOQT action</label>
      <select id="v-action"><option value="">(no scope check)</option></select></div>
    <div><label for="v-namespace">Namespace (fields split by /)</label>
      <input id="v-namespace" placeholder="live/sports"></div>
    <div><label for="v-track">Track</label><input id="v-track" placeholder="video"></div>
    <div><label for="v-now">Validate as of (Unix time)</label>
      <input id="v-now" placeholder="now"></div>
    <div class="wide"><label for="v-proof">DPoP proof (for cnf-bound tokens)</label>
      <textarea id="v-proof" style="min-height:44px"></textarea></div>
    <div class="wide checks">
      <label><input type="checkbox" id="v-skip_dpop"> Ignore DPoP binding</label>
      <label><input type="checkbox" id="v-signature_only"> Signature only</label>
      <label><input type="checkbox" id="v-decode_only"> Decode only (no checks)</label>
    </div>
  </div>
  <div class="row"><button class="primary" id="v-run">Validate</button></div>
  <div class="result" id="v-out"></div>
</section>

<section id="token">
  <div class="grid">
    <div class="wide"><label for="t-key">Issuer private key (PEM) or HS256 secret (hex)</label>
      <textarea id="t-key" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
      <p class="hint">Create one on the Keys tab.</p></div>
    <div><label for="t-alg">Algorithm</label>
      <select id="t-alg"><option value="">From key</option><option>ES256</option>
      <option>PS256</option><option>HS256</option></select></div>
    <div><label for="t-kid">Key id (kid)</label><input id="t-kid"></div>
    <div><label for="t-iss">Issuer</label><input id="t-iss" placeholder="auth.example"></div>
    <div><label for="t-aud">Audiences (one per line)</label>
      <textarea id="t-aud" style="min-height:44px" placeholder="relay.example"></textarea></div>
    <div><label for="t-sub">Subject</label><input id="t-sub"></div>
    <div><label for="t-cti">Token id (cti)</label><input id="t-cti"></div>
    <div><label for="t-exp_in">Expires in (seconds)</label><input id="t-exp_in" placeholder="3600"></div>
    <div><label for="t-nbf">Not before (Unix time)</label><input id="t-nbf"></div>
    <div><label for="t-reval">moqt-reval (seconds)</label><input id="t-reval"></div>
    <div><label for="t-format">Output</label>
      <select id="t-format"><option>base64</option><option>hex</option></select></div>
    <div class="wide"><label for="t-scopes">MOQT scopes, one per line: ACTIONS:NAMESPACE:TRACK</label>
      <textarea id="t-scopes" style="min-height:56px" placeholder="publish,subscribe:live/*:video"></textarea>
      <p class="hint">Fields: <code>x</code> exact, <code>x*</code> prefix,
      <code>*x</code> suffix, <code>*</code> any. A trailing <code>/*</code>
      allows more namespace fields. Empty namespace or track = any.</p></div>
    <div class="wide"><label for="t-dpop_key">Bind to DPoP client key (private PEM, optional)</label>
      <textarea id="t-dpop_key" style="min-height:44px"></textarea></div>
  </div>
  <div class="row">
    <button class="primary" id="t-run">Generate token</button>
    <button class="secondary" id="t-send">Send to Validate</button>
  </div>
  <div class="result" id="t-out"></div>
</section>

<section id="proof">
  <div class="grid">
    <div class="wide"><label for="p-dpop_key">DPoP client private key (PEM)</label>
      <textarea id="p-dpop_key"></textarea></div>
    <div class="wide"><label for="p-token">Token the proof goes with</label>
      <textarea id="p-token"></textarea></div>
    <div><label for="p-action">MOQT action</label><select id="p-action"></select></div>
    <div><label for="p-namespace">Namespace</label><input id="p-namespace" placeholder="live/sports"></div>
    <div><label for="p-track">Track</label><input id="p-track" placeholder="video"></div>
  </div>
  <div class="row">
    <button class="primary" id="p-run">Create proof</button>
    <button class="secondary" id="p-send">Send to Validate</button>
  </div>
  <div class="result" id="p-out"></div>
</section>

<section id="keys">
  <div class="grid">
    <div><label for="k-alg">Algorithm</label>
      <select id="k-alg"><option>ES256</option><option>ES384</option>
      <option>PS256</option><option>EdDSA</option><option>HS256</option></select>
      <p class="hint">Issuer keys: ES256, PS256, HS256. DPoP client keys:
      ES256, ES384, EdDSA.</p></div>
  </div>
  <div class="row">
    <button class="primary" id="k-run">Generate key</button>
    <button class="secondary" id="k-issuer">Use as issuer key</button>
    <button class="secondary" id="k-client">Use as DPoP client key</button>
  </div>
  <div class="result" id="k-out"></div>
</section>

</main>
<script>
const ACTIONS = ["SETUP", "PUBLISH_NAMESPACE", "SUBSCRIBE_NAMESPACE", "SUBSCRIBE",
  "REQUEST_UPDATE", "PUBLISH", "FETCH", "TRACK_STATUS", "SUBSCRIBE_TRACKS"];
const $ = (id) => document.getElementById(id);
for (const sel of [$("v-action"), $("p-action")]) {
  for (const a of ACTIONS) sel.add(new Option(a, a));
}
$("p-action").value = "PUBLISH";

document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
function showTab(tab) {
  document.querySelectorAll("nav button").forEach((x) => x.classList.toggle("active", x.dataset.tab === tab));
  document.querySelectorAll("section").forEach((s) => s.classList.toggle("active", s.id === tab));
}

function collect(prefix, names) {
  const out = {};
  for (const n of names) {
    const el = $(prefix + "-" + n);
    out[n] = el.type === "checkbox" ? el.checked : el.value;
  }
  return out;
}

async function call(path, body, outEl) {
  outEl.textContent = "Working…";
  try {
    const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await res.json();
    if (!res.ok) { showError(outEl, data.error || res.statusText); return null; }
    return data;
  } catch (e) { showError(outEl, String(e)); return null; }
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function showError(outEl, msg) {
  outEl.replaceChildren(el("span", "verdict bad", "Error"), el("pre", "", msg));
}
function block(title, text) {
  const d = el("div");
  d.append(el("h3", "", title), el("pre", "", text));
  return d;
}
function list(title, items, cls) {
  const d = el("div");
  d.append(el("h3", "", title));
  const ul = el("ul", "list " + (cls || ""));
  for (const i of items) ul.append(el("li", "", i));
  d.append(ul);
  return d;
}

let lastToken = "", lastProof = "", lastKey = null;

$("v-run").addEventListener("click", async () => {
  const out = $("v-out");
  const r = await call("/api/validate", collect("v", ["token", "key", "iss", "aud", "action",
    "namespace", "track", "now", "proof", "skip_dpop", "signature_only", "decode_only"]), out);
  if (!r) return;
  const cls = r.valid ? "ok" : (r.result || "").startsWith("DECODED") ? "warn" : "bad";
  const parts = [el("span", "verdict " + cls, r.result || (r.valid ? "VALID" : "INVALID"))];
  if (!r.valid && r.error) parts.push(block("Stopped at " + r.stage, r.error_type + ": " + r.error));
  if (r.header && Object.keys(r.header).length) parts.push(block("Header", JSON.stringify(r.header)));
  if (r.checks && r.checks.length) parts.push(list("Checked", r.checks));
  if (r.warnings && r.warnings.length) parts.push(list("Warnings", r.warnings, "warn"));
  if (r.claims) parts.push(block("Claims" + (r.claims_verified ? "" : " (unverified)"), JSON.stringify(r.claims, null, 2)));
  out.replaceChildren(...parts);
});

$("t-run").addEventListener("click", async () => {
  const out = $("t-out");
  const r = await call("/api/token", collect("t", ["key", "alg", "kid", "iss", "aud", "sub", "cti",
    "exp_in", "nbf", "reval", "format", "scopes", "dpop_key"]), out);
  if (!r) return;
  lastToken = r.token;
  out.replaceChildren(el("span", "verdict ok", `${r.envelope} · ${r.alg} · ${r.size} bytes`),
    block("Token (" + r.format + ")", r.token), block("Claims", JSON.stringify(r.claims, null, 2)));
});
$("t-send").addEventListener("click", () => {
  if (!lastToken) return;
  $("v-token").value = lastToken;
  $("p-token").value = lastToken;
  if ($("t-iss").value && !$("v-iss").value) $("v-iss").value = $("t-iss").value;
  if ($("t-aud").value && !$("v-aud").value) $("v-aud").value = $("t-aud").value;
  if (lastKey && lastKey.issuer) $("v-key").value = lastKey.issuer;
  showTab("validate");
});

$("p-run").addEventListener("click", async () => {
  const out = $("p-out");
  const r = await call("/api/proof", collect("p", ["dpop_key", "token", "action", "namespace", "track"]), out);
  if (!r) return;
  lastProof = r.proof;
  out.replaceChildren(el("span", "verdict ok", `${r.alg} proof for ${r.action} · ${r.size} bytes`),
    block("Proof (" + r.format + ")", r.proof));
});
$("p-send").addEventListener("click", () => {
  if (!lastProof) return;
  $("v-proof").value = lastProof;
  $("v-token").value = $("p-token").value;
  $("v-action").value = $("p-action").value;
  $("v-namespace").value = $("p-namespace").value;
  $("v-track").value = $("p-track").value;
  showTab("validate");
});

let lastGenerated = null;
$("k-run").addEventListener("click", async () => {
  const out = $("k-out");
  const r = await call("/api/keygen", { alg: $("k-alg").value }, out);
  if (!r) return;
  lastGenerated = r;
  const parts = [el("span", "verdict ok", r.alg)];
  if (r.secret_hex) parts.push(block("Shared secret (hex)", r.secret_hex));
  if (r.private_key_pem) parts.push(block("Private key", r.private_key_pem));
  if (r.public_key_pem) parts.push(block("Public key", r.public_key_pem));
  if (r.ckt_hex) parts.push(block("cnf.ckt thumbprint (hex)", r.ckt_hex));
  out.replaceChildren(...parts);
});
$("k-issuer").addEventListener("click", () => {
  if (!lastGenerated) return;
  const r = lastGenerated;
  $("t-key").value = r.secret_hex || r.private_key_pem;
  lastKey = { issuer: r.secret_hex || r.public_key_pem };
  showTab("token");
});
$("k-client").addEventListener("click", () => {
  if (!lastGenerated || !lastGenerated.private_key_pem) return;
  $("t-dpop_key").value = lastGenerated.private_key_pem;
  $("p-dpop_key").value = lastGenerated.private_key_pem;
  showTab("token");
});
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--build-dir", default="build",
                        help="directory holding c4m_generate and c4m_validate")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    tools = Tools(args.build_dir)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(tools))
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: listening beyond localhost; anyone who can reach this "
              "port can use your keys and tokens", file=sys.stderr)
    print(f"C4M token tool on http://{args.host}:{args.port}/ (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
