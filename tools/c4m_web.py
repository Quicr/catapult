#!/usr/bin/env python3
"""Browser front end for c4m_generate and c4m_validate.

  python3 tools/c4m_web.py --build-dir build            # http://127.0.0.1:8080
  python3 tools/c4m_web.py --build-dir build --port 9000 --host 0.0.0.0

The page (tools/web/index.html) posts form fields to this server, which runs the binaries with a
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
    "min_reval": "--min-reval",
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


LOOPBACK_NAMES = {"127.0.0.1", "localhost", "::1"}
WILDCARD_HOSTS = {"0.0.0.0", "::", ""}


def host_name(header):
    """Host header without its port: "[::1]:8080" -> "::1"."""
    header = (header or "").strip().lower()
    if header.startswith("["):
        return header[1:header.find("]")] if "]" in header else ""
    return header.rsplit(":", 1)[0] if ":" in header else header


def make_handler(tools, allowed_hosts):
    """`allowed_hosts`: Host names to serve, or None to serve any."""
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
                             "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; "
                             "script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(data)

        def host_ok(self):
            # A page on another site can point its own hostname at this
            # server (DNS rebinding); its requests then carry that hostname.
            if allowed_hosts is None or host_name(self.headers.get("Host")) in allowed_hosts:
                return True
            self.send(403, "unexpected Host header", "text/plain")
            return False

        def do_GET(self):
            if not self.host_ok():
                return
            if self.path in ("/", "/index.html"):
                # Read per request so edits to the page show up on reload.
                self.send(200, PAGE_FILE.read_text(), "text/html; charset=utf-8")
            else:
                self.send(404, "not found", "text/plain")

        def do_POST(self):
            if not self.host_ok():
                return
            route = routes.get(self.path)
            if route is None:
                return self.send(404, "not found", "text/plain")
            # JSON only: another site's form or fetch cannot send this
            # content type without a CORS preflight, which is refused.
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if ctype.lower() != "application/json":
                return self.send(415, json.dumps({"error": "expected application/json"}),
                                 "application/json")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0:
                return self.send(400, json.dumps({"error": "bad Content-Length"}),
                                 "application/json")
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


PAGE_FILE = Path(__file__).resolve().parent / "web" / "index.html"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--build-dir", default="build",
                        help="directory holding c4m_generate and c4m_validate")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--allow-host", action="append", default=[],
                        metavar="NAME",
                        help="also accept requests addressed to NAME (the "
                             "machine's name or address when serving beyond "
                             "localhost); repeatable")
    args = parser.parse_args()

    allowed = LOOPBACK_NAMES | {h.lower() for h in args.allow_host}
    if args.host.lower() not in WILDCARD_HOSTS:
        allowed.add(args.host.lower())
    elif not args.allow_host:
        # Listening on every interface with no names given: callers may use
        # any address, so the Host check cannot be applied.
        allowed = None

    tools = Tools(args.build_dir)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(tools, allowed))
    if args.host not in LOOPBACK_NAMES:
        print("warning: listening beyond localhost; anyone who can reach this "
              "port can use your keys and tokens", file=sys.stderr)
    if allowed is None:
        print("warning: no --allow-host given, so the Host check that blocks "
              "DNS rebinding is off", file=sys.stderr)
    print(f"C4M token tool on http://{args.host}:{args.port}/ (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
