/**
 * @file c4m_validate.cpp
 * @brief Command-line validator for C4M (CAT-4-MOQT) token blobs.
 *
 *   c4m_validate --token token.b64 --key issuer.pub \
 *                --iss auth.example --aud relay.example \
 *                --action publish --namespace live --track video \
 *                --proof proof.b64
 *
 * Runs the same two steps a relay runs: COSE signature / MAC verification
 * (`CwtVerifier`) and then every semantic check in
 * `CatTokenValidator::intoValidated`. Exit status: 0 valid, 1 invalid,
 * 2 bad usage or unreadable input. Run with `--help` for every option.
 */

#include <nlohmann/json.hpp>

#include "c4m_common.hpp"
#include "catapult/json_serialization.hpp"

using namespace catapult;
using namespace c4m_tools;
using json = nlohmann::json;

namespace {

void printUsage(const char* prog) {
  std::cout
      << "Usage: " << prog << " --token FILE [options]\n"
      << "\n"
      << "Input:\n"
      << "  --token FILE         Token blob ('-' = stdin)\n"
      << "  --token-format F     auto (default), raw, hex, base64\n"
      << "\n"
      << "Signature / MAC:\n"
      << "  --key FILE           Issuer public key (PEM/DER; a private key "
         "also\n"
      << "                       works) or HS256 shared secret\n"
      << "  --alg ALG            ES256, PS256 or HS256 (default: from the "
         "key;\n"
      << "                       a non-PEM/DER key is an HS256 secret). The "
         "token\n"
      << "                       header must match it.\n"
      << "  --secret-format F    HS256 secret encoding: auto (default), hex,\n"
      << "                       base64, raw\n"
      << "  --decode-only        Skip all checks and print the claims\n"
      << "                       (UNVERIFIED)\n"
      << "  --signature-only     Verify the signature / MAC and stop; no "
         "claim\n"
      << "                       checks\n"
      << "\n"
      << "Claim checks:\n"
      << "  --iss ISSUER         Accepted issuer (repeatable)\n"
      << "  --aud AUDIENCE       Accepted audience (repeatable)\n"
      << "  --skew SECONDS       Clock skew tolerance for exp/nbf\n"
      << "  --now UNIX           Validate as of this Unix time (default: "
         "now)\n"
      << "  --client-ip IP       Client address, for catnip\n"
      << "  --connection-id ID   Connection the request arrived on, for "
         "catreplay 1\n"
      << "  --min-reval SECONDS  Shortest moqt-reval this relay honours; "
         "without it\n"
      << "                       tokens carrying moqt-reval are rejected\n"
      << "\n"
      << "MOQT request (checked against the token's moqt scopes):\n"
      << "  --action ACTION      MOQT action (name or number)\n"
      << "  --namespace NS       Track namespace, fields split by '/'\n"
      << "  --track NAME         Track name\n"
      << "  Without --action the scope check is skipped (reported as a\n"
      << "  warning).\n"
      << "  --draft-namespace-matching\n"
      << "                       Match namespace actions on the namespace\n"
      << "                       alone, as the draft does, instead of\n"
      << "                       refusing them under track-restricted\n"
      << "                       scopes (reported as a warning)\n"
      << "\n"
      << "DPoP (tokens bound with cnf):\n"
      << "  --proof FILE         DPoP proof sent with the request\n"
      << "  --proof-format F     auto (default), raw, hex, base64\n"
      << "  --skip-dpop          Ignore the cnf binding (reported as a "
         "warning)\n"
      << "\n"
      << "Output:\n"
      << "  --json               Machine-readable result\n"
      << "  --quiet              Print only VALID / INVALID\n"
      << "\n"
      << "Exit status: 0 valid, 1 invalid, 2 usage error.\n"
      << "\n"
      << "Examples:\n"
      << "  " << prog << " --token token.b64 --key issuer.pub\n"
      << "  " << prog
      << " --token token.b64 --key issuer.pub --iss auth.example \\\n"
      << "      --aud relay.example --action publish --namespace live "
         "--track video \\\n"
      << "      --proof proof.b64\n"
      << "  " << prog << " --token token.hex --decode-only\n";
}

// ---------------------------------------------------------------------------
// Unverified payload extraction for --decode-only
// ---------------------------------------------------------------------------

/// Just enough CBOR to find the payload bstr of a COSE_Sign1 / COSE_Mac0 /
/// COSE_Sign envelope. Definite lengths only, as COSE requires.
class CborReader {
 public:
  explicit CborReader(std::span<const uint8_t> data) : data_(data) {}

  struct Head {
    uint8_t major;
    uint64_t value;
  };

  Head head() {
    uint8_t ib = byte();
    uint8_t major = ib >> 5;
    uint8_t info = ib & 0x1f;
    uint64_t value = info;
    if (info == 24) {
      value = byte();
    } else if (info >= 25 && info <= 27) {
      size_t n = size_t{1} << (info - 24);
      value = 0;
      for (size_t i = 0; i < n; ++i) value = (value << 8) | byte();
    } else if (info > 27) {
      throw InvalidCborError("indefinite or reserved CBOR length");
    }
    return {major, value};
  }

  std::span<const uint8_t> bytes(uint64_t n) {
    if (n > data_.size() - pos_) throw InvalidCborError("truncated CBOR");
    auto out = data_.subspan(pos_, static_cast<size_t>(n));
    pos_ += static_cast<size_t>(n);
    return out;
  }

  void skip(int depth = 0) {
    if (depth > 32) throw InvalidCborError("CBOR nested too deeply");
    Head h = head();
    switch (h.major) {
      case 0:
      case 1:
      case 7:
        return;
      case 2:
      case 3:
        bytes(h.value);
        return;
      case 4:
        for (uint64_t i = 0; i < h.value; ++i) skip(depth + 1);
        return;
      case 5:
        for (uint64_t i = 0; i < h.value * 2; ++i) skip(depth + 1);
        return;
      case 6:
        skip(depth + 1);
        return;
    }
  }

 private:
  uint8_t byte() {
    if (pos_ >= data_.size()) throw InvalidCborError("truncated CBOR");
    return data_[pos_++];
  }
  std::span<const uint8_t> data_;
  size_t pos_ = 0;
};

std::span<const uint8_t> unverifiedPayload(std::span<const uint8_t> cwt,
                                           std::optional<uint64_t>& tag) {
  CborReader r(cwt);
  CborReader::Head h = r.head();
  // CWT tag 61 may wrap the COSE tag.
  while (h.major == 6) {
    if (h.value != 61) tag = h.value;
    h = r.head();
  }
  if (h.major != 4 || h.value < 3) {
    throw InvalidCborError("not a COSE message (expected an array)");
  }
  if (tag == 16) {
    throw InvalidCborError(
        "COSE_Encrypt0 payload is encrypted; cannot decode without the key");
  }
  r.skip();  // protected header
  r.skip();  // unprotected header
  CborReader::Head p = r.head();
  if (p.major != 2) {
    throw InvalidCborError("COSE payload is detached or not a bstr");
  }
  return r.bytes(p.value);
}

std::string envelopeName(std::optional<uint64_t> tag) {
  if (!tag) return "untagged";
  switch (*tag) {
    case 16:
      return "COSE_Encrypt0";
    case 17:
      return "COSE_Mac0";
    case 18:
      return "COSE_Sign1";
    case 98:
      return "COSE_Sign";
    default:
      return "tag(" + std::to_string(*tag) + ")";
  }
}

// ---------------------------------------------------------------------------
// Result reporting
// ---------------------------------------------------------------------------

struct Report {
  bool valid = false;
  std::string stage;  // where validation stopped
  std::string error;
  std::string error_type;
  std::string rejection;  // CwtRejection label, when the token was rejected
  json header = json::object();
  json claims;  // null until decoded
  bool claims_verified = false;
  bool decoded_only = false;        // --decode-only succeeded
  std::vector<std::string> checks;  // what was enforced
  std::vector<std::string> warnings;
  std::string detected_format;
  size_t size = 0;
};

std::string errorType(const std::exception& e) {
  if (dynamic_cast<const CwtRejectedError*>(&e)) return "CwtRejectedError";
  if (dynamic_cast<const SignatureVerificationError*>(&e))
    return "SignatureVerificationError";
  if (dynamic_cast<const TokenExpiredError*>(&e)) return "TokenExpiredError";
  if (dynamic_cast<const TokenNotYetValidError*>(&e))
    return "TokenNotYetValidError";
  if (dynamic_cast<const TokenRevalidationRequiredError*>(&e))
    return "TokenRevalidationRequiredError";
  if (dynamic_cast<const InvalidIssuerError*>(&e)) return "InvalidIssuerError";
  if (dynamic_cast<const InvalidAudienceError*>(&e))
    return "InvalidAudienceError";
  if (dynamic_cast<const DpopValidationError*>(&e))
    return "DpopValidationError";
  if (dynamic_cast<const MissingRequiredClaimError*>(&e))
    return "MissingRequiredClaimError";
  if (dynamic_cast<const InvalidClaimValueError*>(&e))
    return "InvalidClaimValueError";
  if (dynamic_cast<const ReplayAttackError*>(&e)) return "ReplayAttackError";
  if (dynamic_cast<const InvalidCborError*>(&e)) return "InvalidCborError";
  if (dynamic_cast<const InvalidTokenFormatError*>(&e))
    return "InvalidTokenFormatError";
  if (dynamic_cast<const CryptoError*>(&e)) return "CryptoError";
  if (dynamic_cast<const CatError*>(&e)) return "CatError";
  return "Error";
}

void recordError(Report& report, const std::exception& e) {
  report.error = e.what();
  report.error_type = errorType(e);
  if (const auto* r = dynamic_cast<const CwtRejectedError*>(&e)) {
    report.rejection = std::string(rejectionToString(r->reason()));
  }
}

std::string verdict(const Report& r) {
  if (r.decoded_only) return "DECODED (UNVERIFIED)";
  return r.valid ? "VALID" : "INVALID";
}

void printText(const Report& r, bool quiet) {
  if (quiet) {
    std::cout << verdict(r) << "\n";
    return;
  }
  std::cout << "Result:   " << verdict(r) << "\n";
  if (!r.valid && !r.decoded_only) {
    std::cout << "Stage:    " << r.stage << "\n"
              << "Error:    " << r.error_type << ": " << r.error << "\n";
  }
  std::cout << "Input:    " << r.size << " bytes (" << r.detected_format
            << ")\n";
  if (!r.header.empty()) std::cout << "Header:   " << r.header.dump() << "\n";
  if (!r.checks.empty()) {
    std::cout << "Checked:\n";
    for (const auto& c : r.checks) std::cout << "  - " << c << "\n";
  }
  for (const auto& w : r.warnings) std::cout << "WARNING:  " << w << "\n";
  if (!r.claims.is_null()) {
    std::cout << "Claims" << (r.claims_verified ? "" : " (UNVERIFIED)") << ":\n"
              << r.claims.dump(2) << "\n";
  }
}

void printJson(const Report& r) {
  json j{{"valid", r.valid},
         {"result", verdict(r)},
         {"input_format", r.detected_format},
         {"size", r.size},
         {"header", r.header},
         {"claims", r.claims},
         {"claims_verified", r.claims_verified},
         {"checks", r.checks},
         {"warnings", r.warnings}};
  if (!r.valid && !r.decoded_only) {
    j["stage"] = r.stage;
    j["error"] = r.error;
    j["error_type"] = r.error_type;
    if (!r.rejection.empty()) j["rejection"] = r.rejection;
  }
  std::cout << j.dump(2) << "\n";
}

}  // namespace

int main(int argc, char* argv[]) {
  std::string token_path;
  BlobFormat token_format = BlobFormat::Auto;
  std::string key_path;
  std::optional<int64_t> alg;
  BlobFormat secret_format = BlobFormat::Auto;
  bool decode_only = false;
  bool signature_only = false;
  std::optional<int64_t> now;
  std::vector<std::string> issuers;
  std::vector<std::string> audiences;
  std::optional<int64_t> skew;
  std::optional<std::string> client_ip;
  std::optional<std::string> connection_id;
  std::optional<int64_t> min_reval;
  std::optional<int> action;
  std::optional<std::string> ns;
  std::optional<std::string> track;
  std::optional<std::string> proof_path;
  BlobFormat proof_format = BlobFormat::Auto;
  bool skip_dpop = false;
  bool draft_namespace_matching = false;
  bool as_json = false;
  bool quiet = false;

  try {
    Args args(argc, argv, 1);
    if (args.done()) {
      printUsage(argv[0]);
      return 2;
    }
    while (!args.done()) {
      std::string a = args.next();
      if (a == "--help" || a == "-h") {
        printUsage(argv[0]);
        return 0;
      } else if (a == "--token") {
        token_path = args.value(a);
      } else if (a == "--token-format") {
        token_format = parseBlobFormat(args.value(a));
      } else if (a == "--key") {
        key_path = args.value(a);
      } else if (a == "--alg") {
        alg = parseAlg(args.value(a));
      } else if (a == "--secret-format") {
        secret_format = parseBlobFormat(args.value(a));
      } else if (a == "--decode-only") {
        decode_only = true;
      } else if (a == "--signature-only") {
        signature_only = true;
      } else if (a == "--now") {
        now = args.intValue(a);
      } else if (a == "--iss") {
        issuers.push_back(args.value(a));
      } else if (a == "--aud") {
        audiences.push_back(args.value(a));
      } else if (a == "--skew") {
        skew = args.intValue(a);
      } else if (a == "--connection-id") {
        connection_id = args.value(a);
      } else if (a == "--min-reval") {
        min_reval = args.intValue(a);
        if (*min_reval <= 0) throw UsageError("--min-reval must be positive");
      } else if (a == "--client-ip") {
        client_ip = args.value(a);
      } else if (a == "--action") {
        action = parseAction(args.value(a));
      } else if (a == "--namespace") {
        ns = args.value(a);
      } else if (a == "--track") {
        track = args.value(a);
      } else if (a == "--proof") {
        proof_path = args.value(a);
      } else if (a == "--proof-format") {
        proof_format = parseBlobFormat(args.value(a));
      } else if (a == "--skip-dpop") {
        skip_dpop = true;
      } else if (a == "--draft-namespace-matching") {
        draft_namespace_matching = true;
      } else if (a == "--json") {
        as_json = true;
      } else if (a == "--quiet" || a == "-q") {
        quiet = true;
      } else {
        throw UsageError("unknown option " + a);
      }
    }
    if (token_path.empty()) throw UsageError("--token is required");
    if (!decode_only && key_path.empty()) {
      throw UsageError("--key is required (or use --decode-only)");
    }
    if ((ns || track) && !action) {
      throw UsageError("--namespace / --track need --action");
    }
    if (proof_path && skip_dpop) {
      throw UsageError("use --proof or --skip-dpop, not both");
    }
  } catch (const UsageError& e) {
    std::cerr << "error: " << e.what() << "\n(run " << argv[0]
              << " --help for usage)\n";
    return 2;
  }

  Report report;
  Bytes token;
  Bytes proof;
  try {
    BlobFormat detected = BlobFormat::Auto;
    token = decodeBlob(readInput(token_path), token_format, &detected);
    report.detected_format = blobFormatName(detected);
    report.size = token.size();
    if (proof_path) {
      proof = decodeBlob(readInput(*proof_path), proof_format);
    }
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 2;
  }

  // Parsed (not trusted) header: tells the user which key the token wants.
  report.stage = "header";
  std::optional<int64_t> header_alg;
  try {
    CwtHeader h = peekCwtHeader(token).value();
    header_alg = h.alg;
    report.header["alg"] = algName(h.alg);
    if (h.kid) report.header["kid"] = *h.kid;
    if (h.typ) report.header["typ"] = *h.typ;
  } catch (const std::exception& e) {
    recordError(report, e);
  }

  if (decode_only) {
    report.stage = "decode";
    try {
      std::optional<uint64_t> tag;
      auto payload = unverifiedPayload(token, tag);
      report.header["envelope"] = envelopeName(tag);
      CatToken claims = decodeClaims(payload);
      json_serialization::to_json(report.claims, claims);
      report.warnings.push_back(
          "--decode-only: signature and claims were NOT checked");
      report.decoded_only = true;
    } catch (const std::exception& e) {
      recordError(report, e);
    }
    as_json ? printJson(report) : printText(report, quiet);
    // Decoding succeeded is the only thing --decode-only can report.
    return report.claims.is_null() ? 1 : 0;
  }

  if (!header_alg) {
    as_json ? printJson(report) : printText(report, quiet);
    return 1;
  }

  try {
    // 1. Signature / MAC.
    report.stage = "signature";
    // The algorithm comes from --alg or the key, never from the token: its
    // header is unauthenticated, so it must agree, not decide. A key file
    // that is not an asymmetric key is an HS256 secret; a PEM file that
    // does not parse is a bad key, not a secret.
    int64_t use_alg = ALG_HMAC256_256;
    if (alg) {
      use_alg = *alg;
    } else {
      try {
        const Bytes key_bytes = readInput(key_path);
        const std::string_view key_text(
            reinterpret_cast<const char*>(key_bytes.data()), key_bytes.size());
        if (key_text.find("-----BEGIN") != std::string_view::npos) {
          use_alg = loadAsymmetricKey(key_bytes).alg;
        } else {
          try {
            use_alg = loadAsymmetricKey(key_bytes).alg;
          } catch (const UsageError&) {
            use_alg = ALG_HMAC256_256;
          }
        }
      } catch (const UsageError& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
      }
    }
    if (use_alg != *header_alg) {
      throw InvalidClaimValueError(
          "token header alg is " + algName(*header_alg) + " but " +
          (alg ? std::string("--alg") : std::string("the key")) + " is " +
          algName(use_alg));
    }
    std::unique_ptr<CryptographicAlgorithm> verifier;
    try {
      verifier = makeTokenAlgorithm(use_alg, key_path, secret_format,
                                    /*need_private=*/false);
    } catch (const UsageError& e) {
      std::cerr << "error: " << e.what() << "\n";
      return 2;
    }
    auto verified = CwtVerifier(std::shared_ptr<const CryptographicAlgorithm>(
                                    std::move(verifier)))
                        .verify(token);
    if (!verified && verified.error() == CwtRejection::BadClaims) {
      // The signature verified; decode the claims again to say which one
      // is bad. The payload is authenticated, so this reads no forgery.
      // (COSE_Encrypt0 has no readable payload: no detail then.)
      std::optional<uint64_t> tag;
      std::string detail;
      try {
        const auto payload = unverifiedPayload(token, tag);
        try {
          (void)decodeClaims(payload);
        } catch (const std::exception& e) {
          detail = e.what();
        }
      } catch (const std::exception&) {
      }
      if (!detail.empty()) {
        report.rejection = "bad_claims";
        report.error_type = "CwtRejectedError";
        report.error = "CWT rejected: bad_claims: " + detail;
        as_json ? printJson(report) : printText(report, quiet);
        return 1;
      }
    }
    VerifiedCwt cwt = std::move(verified).value();
    report.checks.push_back(algName(use_alg) + " " +
                            (use_alg == ALG_HMAC256_256 ? "MAC" : "signature"));
    json_serialization::to_json(report.claims, cwt.claims);
    report.claims_verified = true;
    if (signature_only) {
      report.warnings.push_back(
          "--signature-only: claims (exp, iss, aud, scopes, DPoP) were NOT "
          "checked");
      report.valid = true;
      report.stage = "done";
      as_json ? printJson(report) : printText(report, quiet);
      return 0;
    }

    // 2. Claims.
    report.stage = "claims";
    CatTokenValidator validator;
    if (!issuers.empty()) {
      validator.withExpectedIssuers(issuers);
      report.checks.push_back("issuer");
    } else {
      report.warnings.push_back("issuer not checked (no --iss)");
    }
    if (!audiences.empty()) {
      validator.withExpectedAudiences(audiences);
      report.checks.push_back("audience");
    } else {
      report.warnings.push_back("audience not checked (no --aud)");
    }
    if (skew) validator.withClockSkewTolerance(*skew);
    if (draft_namespace_matching) {
      validator.withStrictNamespaceActions(false);
      report.warnings.push_back(
          "namespace actions matched on the namespace alone "
          "(--draft-namespace-matching)");
    }
    report.checks.push_back("exp / nbf / moqt-reval");
    // One-shot run: an in-memory store is enough for catreplay.
    validator.withUsageStateHook(std::make_shared<InMemoryUsageState>());
    validator.withDpopValidator(std::make_shared<DpopProofValidator>());

    PolicyContext ctx;
    ctx.presented_token = token;
    if (now) {
      ctx.request_time =
          std::chrono::system_clock::time_point(std::chrono::seconds(*now));
      report.checks.push_back("as of Unix time " + std::to_string(*now));
    }
    if (client_ip) ctx.client_ip = *client_ip;
    if (connection_id) ctx.connection_id = *connection_id;
    if (min_reval) {
      validator.withMoqtRevalidation(std::chrono::seconds(*min_reval));
      report.checks.push_back("moqt-reval at least " +
                              std::to_string(*min_reval) + " s");
    }

    MoqtTrackNamespace track_ns;
    if (action) {
      ctx.moqt_action = *action;
      if (ns) {
        track_ns = toTrackNamespace(splitNamespace(*ns));
        ctx.moqt_namespace = track_ns.view();
      }
      if (track) ctx.moqt_track = moqtBytes(*track);
      report.checks.push_back(
          "moqt scope for " + std::string(moqt_actions::action_name(*action)) +
          (ns ? " " + *ns : "") + (track ? " / " + *track : ""));
    } else if (cwt.claims.extended.getMoqtClaimsReadOnly()) {
      validator.withMoqtScopeContextOptional(true);
      report.warnings.push_back(
          "moqt scopes not checked (no --action / --namespace / --track)");
    }

    bool bound = cwt.claims.dpop.cnf.has_value();
    if (bound && skip_dpop) {
      cwt.claims.dpop.cnf.reset();
      cwt.claims.dpop.catdpop.reset();
      report.warnings.push_back(
          "token is DPoP-bound (cnf) but --skip-dpop ignored the binding");
    } else if (bound) {
      if (!proof_path) {
        report.warnings.push_back(
            "token is DPoP-bound (cnf): pass --proof, or --skip-dpop to "
            "check the rest");
      }
      ctx.dpop_proof_bytes = proof;
      report.checks.push_back("DPoP proof (cnf binding, ath, request)");
    }

    ValidatedCatToken validated =
        validator.intoValidated(std::move(cwt.claims), ctx);
    report.valid = true;
    report.stage = "done";
  } catch (const std::exception& e) {
    report.valid = false;
    recordError(report, e);
  }

  as_json ? printJson(report) : printText(report, quiet);
  return report.valid ? 0 : 1;
}
