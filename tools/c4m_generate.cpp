/**
 * @file c4m_generate.cpp
 * @brief Command-line generator for C4M (CAT-4-MOQT) keys, tokens and DPoP
 *        proofs.
 *
 *   c4m_generate keygen --alg ES256 --out issuer
 *   c4m_generate token  --alg ES256 --key issuer.key --iss auth.example \
 *                       --aud relay.example --scope publish:live:video
 *   c4m_generate proof  --dpop-key client.key --token token.b64 \
 *                       --action publish --namespace live --track video
 *
 * Run with `--help` for every option.
 */

#include <openssl/rand.h>

#include <chrono>
#include <nlohmann/json.hpp>

#include "c4m_common.hpp"
#include "catapult/json_serialization.hpp"

using namespace catapult;
using namespace c4m_tools;
using json = nlohmann::json;

namespace {

void printUsage(const char* prog) {
  std::cout
      << "Usage: " << prog << " <command> [options]\n"
      << "\n"
      << "Commands:\n"
      << "  keygen   Generate an issuer key (ES256, PS256, HS256) or a DPoP\n"
      << "           client key (ES256, ES384, EdDSA)\n"
      << "  token    Create a signed (COSE_Sign1) or MACed (COSE_Mac0) C4M "
         "token\n"
      << "  proof    Create a DPoP proof for one MOQT action\n"
      << "\n"
      << "keygen options:\n"
      << "  --alg ALG            ES256 (default), ES384, PS256, EdDSA, HS256\n"
      << "  --out PREFIX         Write PREFIX.key and PREFIX.pub (or "
         "PREFIX.secret\n"
      << "                       for HS256); without it, print to stdout\n"
      << "  --key-format F       pem (default) or der\n"
      << "  --json               Print the keys as JSON\n"
      << "\n"
      << "token options:\n"
      << "  --key FILE           Issuer private key (PEM/DER) or HS256 secret\n"
      << "  --alg ALG            ES256, PS256 or HS256 (default: from the "
         "key)\n"
      << "  --secret-format F    HS256 secret encoding: auto (default), hex,\n"
      << "                       base64, raw\n"
      << "  --kid KID            Key id in the protected header\n"
      << "  --claims-json FILE   Start from claims in catapult JSON form\n"
      << "  --iss ISSUER         Issuer\n"
      << "  --aud AUDIENCE       Audience (repeatable)\n"
      << "  --sub SUBJECT        Subject\n"
      << "  --cti ID             Token id (string)\n"
      << "  --exp-in SECONDS     Expire SECONDS from now (default 3600)\n"
      << "  --exp UNIX           Expire at a Unix time\n"
      << "  --nbf UNIX           Not valid before a Unix time\n"
      << "  --no-iat             Leave out the issued-at claim\n"
      << "  --scope SPEC         MOQT scope (repeatable), see below\n"
      << "  --reval SECONDS      moqt-reval revalidation interval\n"
      << "  --dpop-key FILE      Bind the token to this DPoP key (cnf.ckt)\n"
      << "  --cnf-ckt HEX        Bind to a precomputed RFC 9679 thumbprint\n"
      << "  --format F           base64 (default), hex or raw\n"
      << "  --out FILE           Write the token to FILE (default stdout)\n"
      << "  --json               Print token and decoded claims as JSON\n"
      << "\n"
      << "proof options:\n"
      << "  --dpop-key FILE      DPoP private key (ES256, ES384 or EdDSA)\n"
      << "  --token FILE         Token the proof accompanies ('-' = stdin)\n"
      << "  --token-format F     auto (default), raw, hex, base64\n"
      << "  --action ACTION      MOQT action (name or number)\n"
      << "  --namespace NS       Track namespace, fields split by '/'\n"
      << "  --track NAME         Track name\n"
      << "  --format F           base64 (default), hex or raw\n"
      << "  --out FILE           Write the proof to FILE (default stdout)\n"
      << "  --json               Print the proof as JSON\n"
      << "\n"
      << "Scope SPEC is ACTIONS[:NAMESPACE[:TRACK]]:\n"
      << "  ACTIONS    comma list of names or numbers: publish,subscribe,...\n"
      << "  NAMESPACE  fields split by '/'. Per field: 'x' exact, 'x*' "
         "prefix,\n"
      << "             '*x' suffix, '*' any. A trailing '/*' allows any "
         "number\n"
      << "             of further fields. Empty = any namespace.\n"
      << "  TRACK      'x' exact, 'x*' prefix, '*x' suffix; empty or '*' = "
         "any\n"
      << "\n"
      << "Examples:\n"
      << "  " << prog << " keygen --alg ES256 --out issuer\n"
      << "  " << prog << " keygen --alg ES256 --out client\n"
      << "  " << prog
      << " token --key issuer.key --iss auth.example --aud relay.example \\\n"
      << "      --scope publish,subscribe:live/*:video --dpop-key client.key "
         "--out token.b64\n"
      << "  " << prog
      << " proof --dpop-key client.key --token token.b64 --action publish \\\n"
      << "      --namespace live/sports --track video\n";
}

std::string pemFrom(EVP_PKEY* pkey, bool priv) {
  OsslBio bio(BIO_new(BIO_s_mem()));
  int ok = priv ? PEM_write_bio_PrivateKey(bio.get(), pkey, nullptr, nullptr, 0,
                                           nullptr, nullptr)
                : PEM_write_bio_PUBKEY(bio.get(), pkey);
  if (ok != 1) throw UsageError("cannot write PEM key");
  char* data = nullptr;
  long len = BIO_get_mem_data(bio.get(), &data);
  return std::string(data, static_cast<size_t>(len));
}

Bytes pkcs8From(EVP_PKEY* pkey) {
  OsslBio bio(BIO_new(BIO_s_mem()));
  if (i2d_PKCS8PrivateKey_bio(bio.get(), pkey, nullptr, nullptr, 0, nullptr,
                              nullptr) != 1) {
    throw UsageError("cannot write DER key");
  }
  char* data = nullptr;
  long len = BIO_get_mem_data(bio.get(), &data);
  return Bytes(data, data + len);
}

// ---------------------------------------------------------------------------
// keygen
// ---------------------------------------------------------------------------

int runKeygen(Args& args) {
  int64_t alg = ALG_ES256;
  std::string out_prefix;
  std::string key_format = "pem";
  bool as_json = false;
  while (!args.done()) {
    std::string a = args.next();
    if (a == "--alg") {
      alg = parseAlg(args.value(a));
    } else if (a == "--out") {
      out_prefix = args.value(a);
    } else if (a == "--key-format") {
      key_format = args.value(a);
      if (key_format != "pem" && key_format != "der") {
        throw UsageError("--key-format must be pem or der");
      }
    } else if (a == "--json") {
      as_json = true;
    } else {
      throw UsageError("unknown keygen option " + a);
    }
  }

  if (alg == ALG_HMAC256_256) {
    Bytes secret(32);
    if (RAND_bytes(secret.data(), static_cast<int>(secret.size())) != 1) {
      throw UsageError("RAND_bytes failed");
    }
    std::string hex = toHex(secret);
    if (as_json) {
      json j{{"alg", "HS256"}, {"secret_hex", hex}};
      if (!out_prefix.empty()) j["secret_file"] = out_prefix + ".secret";
      std::cout << j.dump(2) << "\n";
    }
    if (!out_prefix.empty()) {
      writeOutput(out_prefix + ".secret", hex + "\n");
      if (!as_json) std::cout << "wrote " << out_prefix << ".secret\n";
    } else if (!as_json) {
      std::cout << hex << "\n";
    }
    return 0;
  }

  OsslPkey pkey;
  switch (alg) {
    case ALG_ES256:
      pkey.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
      break;
    case ALG_ES384:
      pkey.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384"));
      break;
    case ALG_PS256:
      pkey.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA",
                                   static_cast<size_t>(2048)));
      break;
    case ALG_EDDSA:
      pkey.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
      break;
    default:
      throw UsageError("cannot generate a key for " + algName(alg));
  }
  if (!pkey) throw UsageError("key generation failed");

  std::string priv_pem = pemFrom(pkey.get(), true);
  std::string pub_pem = pemFrom(pkey.get(), false);

  if (!out_prefix.empty()) {
    if (key_format == "pem") {
      writeOutput(out_prefix + ".key", priv_pem);
      writeOutput(out_prefix + ".pub", pub_pem);
    } else {
      Bytes priv = pkcs8From(pkey.get());
      Bytes pub = derFrom(pkey.get(), false);
      writeOutput(out_prefix + ".key", std::string(priv.begin(), priv.end()));
      writeOutput(out_prefix + ".pub", std::string(pub.begin(), pub.end()));
    }
  }

  if (as_json) {
    json j{{"alg", algName(alg)},
           {"private_key_pem", priv_pem},
           {"public_key_pem", pub_pem}};
    if (alg == ALG_ES256 || alg == ALG_ES384 || alg == ALG_EDDSA) {
      // The thumbprint a token's cnf.ckt carries when bound to this key.
      DpopProofSigner signer(
          CoseSigningKey::fromPrivateKeyDer(alg, derFrom(pkey.get(), true)));
      Sha256Digest ckt = signer.ckt();
      j["ckt_hex"] = toHex(ckt);
    }
    if (!out_prefix.empty()) {
      j["private_key_file"] = out_prefix + ".key";
      j["public_key_file"] = out_prefix + ".pub";
    }
    std::cout << j.dump(2) << "\n";
  } else if (out_prefix.empty()) {
    std::cout << priv_pem << pub_pem;
  } else {
    std::cout << "wrote " << out_prefix << ".key and " << out_prefix << ".pub ("
              << algName(alg) << ", " << key_format << ")\n";
  }
  return 0;
}

// ---------------------------------------------------------------------------
// token
// ---------------------------------------------------------------------------

MoqtBinaryMatch parseMatch(const std::string& s) {
  if (s == "*") return MoqtBinaryMatch::prefix(std::string_view{});
  if (s.size() > 1 && s.back() == '*') {
    return MoqtBinaryMatch::prefix(std::string_view(s).substr(0, s.size() - 1));
  }
  if (s.size() > 1 && s.front() == '*') {
    return MoqtBinaryMatch::suffix(std::string_view(s).substr(1));
  }
  return MoqtBinaryMatch::exact(std::string_view(s));
}

void addScope(CatToken& token, const std::string& spec) {
  // ACTIONS[:NAMESPACE[:TRACK]]
  std::vector<std::string> parts;
  size_t start = 0;
  for (int i = 0; i < 2; ++i) {
    size_t colon = spec.find(':', start);
    if (colon == std::string::npos) break;
    parts.push_back(spec.substr(start, colon - start));
    start = colon + 1;
  }
  parts.push_back(spec.substr(start));

  std::vector<int> actions;
  std::stringstream ss(parts[0]);
  std::string item;
  while (std::getline(ss, item, ',')) {
    if (!item.empty()) actions.push_back(parseAction(item));
  }
  if (actions.empty()) throw UsageError("--scope needs at least one action");

  std::optional<MoqtNamespaceMatch> ns;
  if (parts.size() > 1 && !parts[1].empty()) {
    std::vector<std::string> fields = splitNamespace(parts[1]);
    bool exact_length = true;
    if (fields.size() > 1 && fields.back() == "*") {
      fields.pop_back();
      exact_length = false;
    }
    std::vector<MoqtBinaryMatch> matches;
    for (const auto& f : fields) matches.push_back(parseMatch(f));
    ns.emplace(std::move(matches), exact_length);
  }

  std::optional<MoqtBinaryMatch> track;
  if (parts.size() > 2 && !parts[2].empty() && parts[2] != "*") {
    track = parseMatch(parts[2]);
  }

  token.extended.getMoqtClaims().addScope(actions, std::move(ns),
                                          std::move(track));
}

int runToken(Args& args) {
  std::string key_path;
  std::optional<int64_t> alg;
  BlobFormat secret_format = BlobFormat::Auto;
  std::optional<std::string> kid;
  std::optional<std::string> claims_json;
  std::optional<std::string> iss;
  std::vector<std::string> aud;
  std::optional<std::string> sub;
  std::optional<std::string> cti;
  std::optional<int64_t> exp_in;
  std::optional<int64_t> exp_at;
  std::optional<int64_t> nbf;
  bool with_iat = true;
  std::vector<std::string> scopes;
  std::optional<int64_t> reval;
  std::optional<std::string> dpop_key;
  std::optional<std::string> cnf_ckt;
  BlobFormat format = BlobFormat::Base64;
  std::string out_path;
  bool as_json = false;

  while (!args.done()) {
    std::string a = args.next();
    if (a == "--key") {
      key_path = args.value(a);
    } else if (a == "--alg") {
      alg = parseAlg(args.value(a));
    } else if (a == "--secret-format") {
      secret_format = parseBlobFormat(args.value(a));
    } else if (a == "--kid") {
      kid = args.value(a);
    } else if (a == "--claims-json") {
      claims_json = args.value(a);
    } else if (a == "--iss") {
      iss = args.value(a);
    } else if (a == "--aud") {
      aud.push_back(args.value(a));
    } else if (a == "--sub") {
      sub = args.value(a);
    } else if (a == "--cti") {
      cti = args.value(a);
    } else if (a == "--exp-in") {
      exp_in = args.intValue(a);
    } else if (a == "--exp") {
      exp_at = args.intValue(a);
    } else if (a == "--nbf") {
      nbf = args.intValue(a);
    } else if (a == "--no-iat") {
      with_iat = false;
    } else if (a == "--scope") {
      scopes.push_back(args.value(a));
    } else if (a == "--reval") {
      reval = args.intValue(a);
    } else if (a == "--dpop-key") {
      dpop_key = args.value(a);
    } else if (a == "--cnf-ckt") {
      cnf_ckt = args.value(a);
    } else if (a == "--format") {
      format = parseBlobFormat(args.value(a));
    } else if (a == "--out") {
      out_path = args.value(a);
    } else if (a == "--json") {
      as_json = true;
    } else {
      throw UsageError("unknown token option " + a);
    }
  }

  if (key_path.empty()) throw UsageError("token needs --key");
  if (format == BlobFormat::Auto) format = BlobFormat::Base64;
  if (exp_in && exp_at) throw UsageError("use --exp-in or --exp, not both");
  if (dpop_key && cnf_ckt) {
    throw UsageError("use --dpop-key or --cnf-ckt, not both");
  }
  if (!alg) {
    try {
      alg = loadAsymmetricKeyFile(key_path).alg;
    } catch (const UsageError&) {
      throw UsageError("cannot infer the algorithm from " + key_path +
                       "; pass --alg (HS256 for a shared secret)");
    }
  }

  CatToken token;
  if (claims_json) {
    Bytes raw = readInput(*claims_json);
    json_serialization::from_json(json::parse(raw.begin(), raw.end()), token);
  }

  auto now = std::chrono::system_clock::now();
  if (iss) token.withIssuer(*iss);
  if (!aud.empty()) token.withAudience(aud);
  if (sub) token.withSubject(*sub);
  if (cti) token.withCwtIdString(*cti);
  if (exp_at) {
    token.withExpiration(
        std::chrono::system_clock::time_point(std::chrono::seconds(*exp_at)));
  } else if (exp_in || !token.core.exp) {
    token.withExpiration(now + std::chrono::seconds(exp_in.value_or(3600)));
  }
  if (nbf) {
    token.withNotBefore(
        std::chrono::system_clock::time_point(std::chrono::seconds(*nbf)));
  }
  if (with_iat) token.withIssuedAt(now);
  for (const auto& s : scopes) addScope(token, s);
  if (reval) token.withMoqtRevalidationInterval(std::chrono::seconds(*reval));

  if (dpop_key || cnf_ckt) {
    CatConfirmation cnf;
    if (dpop_key) {
      LoadedKey k = loadAsymmetricKeyFile(*dpop_key);
      if (!k.has_private) {
        throw UsageError(
            "--dpop-key needs the client's private key; use "
            "--cnf-ckt with a thumbprint otherwise");
      }
      DpopProofSigner signer(
          CoseSigningKey::fromPrivateKeyDer(k.alg, k.private_der));
      Sha256Digest ckt = signer.ckt();
      cnf.ckt = Bytes(ckt.begin(), ckt.end());
    } else {
      Bytes ckt = fromHex(*cnf_ckt);
      if (ckt.size() != 32) throw UsageError("--cnf-ckt must be 32 bytes");
      cnf.ckt = std::move(ckt);
    }
    token.withConfirmation(std::move(cnf));
  }

  auto algorithm =
      makeTokenAlgorithm(*alg, key_path, secret_format, /*need_private=*/true);
  Cwt cwt(*alg, token);
  if (kid) cwt.withKeyId(*kid);
  CwtMode mode = *alg == ALG_HMAC256_256 ? CwtMode::MACed : CwtMode::Signed;
  Bytes bytes = cwt.createCwt(mode, *algorithm);

  std::string encoded = encodeBlob(bytes, format);
  if (as_json) {
    json claims;
    json_serialization::to_json(claims, token);
    json j{{"token", format == BlobFormat::Raw
                         ? catapult::base64UrlEncodeImpl(bytes)
                         : encoded},
           {"format",
            format == BlobFormat::Raw ? "base64" : blobFormatName(format)},
           {"size", bytes.size()},
           {"alg", algName(*alg)},
           {"envelope", mode == CwtMode::MACed ? "COSE_Mac0" : "COSE_Sign1"},
           {"claims", claims}};
    if (kid) j["kid"] = *kid;
    if (!out_path.empty()) {
      writeOutput(out_path, encoded);
      j["out"] = out_path;
    }
    std::cout << j.dump(2) << "\n";
  } else {
    writeOutput(out_path, format == BlobFormat::Raw || !out_path.empty()
                              ? encoded
                              : encoded + "\n");
  }
  return 0;
}

// ---------------------------------------------------------------------------
// proof
// ---------------------------------------------------------------------------

int runProof(Args& args) {
  std::string dpop_key;
  std::string token_path;
  BlobFormat token_format = BlobFormat::Auto;
  std::optional<int> action;
  std::optional<std::string> ns;
  std::optional<std::string> track;
  BlobFormat format = BlobFormat::Base64;
  std::string out_path;
  bool as_json = false;

  while (!args.done()) {
    std::string a = args.next();
    if (a == "--dpop-key") {
      dpop_key = args.value(a);
    } else if (a == "--token") {
      token_path = args.value(a);
    } else if (a == "--token-format") {
      token_format = parseBlobFormat(args.value(a));
    } else if (a == "--action") {
      action = parseAction(args.value(a));
    } else if (a == "--namespace") {
      ns = args.value(a);
    } else if (a == "--track") {
      track = args.value(a);
    } else if (a == "--format") {
      format = parseBlobFormat(args.value(a));
    } else if (a == "--out") {
      out_path = args.value(a);
    } else if (a == "--json") {
      as_json = true;
    } else {
      throw UsageError("unknown proof option " + a);
    }
  }
  if (dpop_key.empty() || token_path.empty() || !action) {
    throw UsageError("proof needs --dpop-key, --token and --action");
  }
  if (format == BlobFormat::Auto) format = BlobFormat::Base64;

  LoadedKey k = loadAsymmetricKeyFile(dpop_key);
  if (!k.has_private) throw UsageError("--dpop-key needs a private key");
  DpopProofSigner signer(
      CoseSigningKey::fromPrivateKeyDer(k.alg, k.private_der));

  Bytes token = decodeBlob(readInput(token_path), token_format);

  MoqtTrackNamespace track_ns;
  MoqtRequest request;
  request.action = *action;
  if (ns) {
    track_ns = toTrackNamespace(splitNamespace(*ns));
    request.track_namespace = track_ns.view();
  }
  if (track) request.track_name = moqtBytes(*track);

  Bytes proof = signer.createProof(request, token);
  std::string encoded = encodeBlob(proof, format);
  if (as_json) {
    json j{{"proof", format == BlobFormat::Raw
                         ? catapult::base64UrlEncodeImpl(proof)
                         : encoded},
           {"format",
            format == BlobFormat::Raw ? "base64" : blobFormatName(format)},
           {"size", proof.size()},
           {"alg", algName(k.alg)},
           {"action", std::string(moqt_actions::action_name(*action))}};
    if (!out_path.empty()) {
      writeOutput(out_path, encoded);
      j["out"] = out_path;
    }
    std::cout << j.dump(2) << "\n";
  } else {
    writeOutput(out_path, format == BlobFormat::Raw || !out_path.empty()
                              ? encoded
                              : encoded + "\n");
  }
  return 0;
}

}  // namespace

int main(int argc, char* argv[]) {
  if (argc < 2) {
    printUsage(argv[0]);
    return 2;
  }
  std::string command = argv[1];
  if (command == "--help" || command == "-h" || command == "help") {
    printUsage(argv[0]);
    return 0;
  }
  try {
    Args args(argc, argv, 2);
    if (command == "keygen") return runKeygen(args);
    if (command == "token") return runToken(args);
    if (command == "proof") return runProof(args);
    throw UsageError("unknown command '" + command + "'");
  } catch (const UsageError& e) {
    std::cerr << "error: " << e.what() << "\n(run " << argv[0]
              << " --help for usage)\n";
    return 2;
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
}
