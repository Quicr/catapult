// In-browser backend for the C4M web tool.
//
// Runs the WebAssembly builds of c4m_generate and c4m_validate (see
// build_wasm.sh) with the same command lines tools/c4m_web.py builds, so
// keys and tokens never leave the browser. Inputs are written to the
// module's in-memory filesystem for the duration of one call.
"use strict";

(function () {
  // Form field -> flag. Only these reach the command line (as c4m_web.py).
  const TOKEN_FIELDS = {
    alg: "--alg", kid: "--kid", iss: "--iss", sub: "--sub", cti: "--cti",
    exp_in: "--exp-in", exp: "--exp", nbf: "--nbf", reval: "--reval",
    cnf_ckt: "--cnf-ckt", format: "--format",
  };
  const VALIDATE_FIELDS = {
    alg: "--alg", skew: "--skew", now: "--now", client_ip: "--client-ip",
    action: "--action", namespace: "--namespace", track: "--track",
    min_reval: "--min-reval",
  };
  const VALIDATE_FLAGS = {
    skip_dpop: "--skip-dpop", signature_only: "--signature-only",
    decode_only: "--decode-only",
  };

  const str = (v) => (v === undefined || v === null ? "" : String(v)).trim();
  const lines = (v) => str(v).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

  // One module instance per tool, created on first use. Output goes to
  // whichever call is running; calls are serialized below.
  const tools = {};
  let sink = null;

  function loadScript(src) {
    return new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = src;
      s.onload = resolve;
      s.onerror = () => reject(new Error("could not load " + src));
      document.head.append(s);
    });
  }

  async function tool(name) {
    if (!tools[name]) {
      tools[name] = (async () => {
        if (typeof globalThis["create_" + name] !== "function") {
          await loadScript(name + ".js");
        }
        const mod = await globalThis["create_" + name]({
          print: (t) => sink && sink.out.push(t),
          printErr: (t) => sink && sink.err.push(t),
        });
        mod.FS.mkdir("/work");
        return mod;
      })();
    }
    return tools[name];
  }

  let queue = Promise.resolve();

  // Run `name` with `args`; `files` maps a path under /work to its text.
  function run(name, args, files, okCodes) {
    const job = queue.then(async () => {
      const mod = await tool(name);
      const written = [];
      sink = { out: [], err: [] };
      try {
        for (const [file, text] of Object.entries(files)) {
          mod.FS.writeFile("/work/" + file, text);
          written.push("/work/" + file);
        }
        const code = mod.callMain(args);
        const { out, err } = sink;
        if (!(okCodes || [0]).includes(code)) {
          const msg = (err.join("\n") || out.join("\n") || "exit code " + code)
            .split("\n(run ")[0].replace(/\/work\//g, "").replace(/^error: /, "");
          throw new Error(msg);
        }
        return JSON.parse(out.join("\n"));
      } finally {
        sink = null;
        for (const f of written) {
          try { mod.FS.unlink(f); } catch (_) { /* already gone */ }
        }
      }
    });
    queue = job.catch(() => {});
    return job;
  }

  function keygen(req) {
    return run("c4m_generate", ["keygen", "--alg", str(req.alg) || "ES256", "--json"], {});
  }

  function token(req) {
    const args = ["token", "--key", "/work/issuer.key", "--json"];
    const files = { "issuer.key": req.key || "" };
    for (const [field, flag] of Object.entries(TOKEN_FIELDS)) {
      if (str(req[field])) args.push(flag, str(req[field]));
    }
    for (const aud of lines(req.aud)) args.push("--aud", aud);
    for (const scope of lines(req.scopes)) args.push("--scope", scope);
    if (str(req.dpop_key)) {
      files["dpop.key"] = req.dpop_key;
      args.push("--dpop-key", "/work/dpop.key");
    }
    return run("c4m_generate", args, files);
  }

  function proof(req) {
    const args = ["proof", "--dpop-key", "/work/dpop.key", "--token", "/work/token.txt",
      "--json", "--action", str(req.action)];
    if (str(req.namespace)) args.push("--namespace", str(req.namespace));
    if (str(req.track)) args.push("--track", str(req.track));
    return run("c4m_generate", args,
      { "dpop.key": req.dpop_key || "", "token.txt": req.token || "" });
  }

  function validate(req) {
    const args = ["--token", "/work/token.txt", "--json"];
    const files = { "token.txt": req.token || "" };
    if (str(req.key)) {
      files["issuer.key"] = req.key;
      args.push("--key", "/work/issuer.key");
    }
    for (const [field, flag] of Object.entries(VALIDATE_FIELDS)) {
      if (str(req[field])) args.push(flag, str(req[field]));
    }
    for (const iss of lines(req.iss)) args.push("--iss", iss);
    for (const aud of lines(req.aud)) args.push("--aud", aud);
    for (const [field, flag] of Object.entries(VALIDATE_FLAGS)) {
      if (req[field]) args.push(flag);
    }
    if (str(req.proof) && !req.skip_dpop) {
      files["proof.txt"] = req.proof;
      args.push("--proof", "/work/proof.txt");
    }
    // Exit code 1 means the token was rejected: a normal answer.
    return run("c4m_validate", args, files, [0, 1]);
  }

  const handlers = { keygen, token, proof, validate };
  globalThis.C4M_BACKEND = {
    call(name, body) {
      const h = handlers[name];
      return h ? h(body || {}) : Promise.reject(new Error("unknown request " + name));
    },
  };
})();
