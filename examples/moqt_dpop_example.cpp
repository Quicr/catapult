/**
 * @file moqt_dpop_example.cpp
 * @brief End-to-end CAT-4-MOQT example: issuer -> client DPoP proof -> relay.
 *
 * draft-ietf-moq-c4m binds a CAT token to a client key through `cnf` and
 * requires every MOQT action to carry a DPoP proof: a COSE_Sign1 CWT that
 * names the exact action / Track Namespace / Track Name (`actx`) and the
 * SHA-256 of the token as presented (`ath`). This example walks the whole
 * flow and shows which requests the relay accepts and why it rejects the
 * rest:
 *
 *   ./moqt_dpop_example                # client DPoP key: ES256 (default)
 *   ./moqt_dpop_example --alg=ES384
 *   ./moqt_dpop_example --alg=EdDSA
 *   ./moqt_dpop_example --all          # every supported DPoP algorithm
 *
 * The issuer always signs the CAT token itself with ES256; `--alg` selects
 * only the client's DPoP key algorithm.
 */

#include <chrono>
#include <cstring>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "catapult/claims.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/dpop.hpp"
#include "catapult/error.hpp"
#include "catapult/moqt_claims.hpp"
#include "catapult/token.hpp"
#include "catapult/validator.hpp"

using namespace catapult;

namespace {

constexpr const char* kIssuer = "moqt-authority.example.com";
constexpr const char* kRelay = "moqt-relay.example.com";

const char* alg_name(int64_t alg_id) {
  switch (alg_id) {
    case ALG_ES256:
      return "ES256";
    case ALG_ES384:
      return "ES384";
    case ALG_EDDSA:
      return "EdDSA";
    default:
      return "Unknown";
  }
}

std::string to_hex(std::span<const uint8_t> bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    out.push_back(kDigits[b >> 4]);
    out.push_back(kDigits[b & 0x0f]);
  }
  return out;
}

/**
 * @brief Issuer side: mint a CAT token bound to `client` and sign it.
 *
 * The token grants SUBSCRIBE and FETCH on Track Namespace
 * ("example.com", "live") — exactly two fields — for any track whose name
 * starts with "video-". `cnf.ckt` is the RFC 9679 thumbprint of the
 * client's DPoP public key; the relay only accepts proofs signed by that
 * key. `catdpop` asks for a 5-minute proof window and `cti` replay
 * detection.
 */
std::vector<uint8_t> issue_token(const DpopProofSigner& client,
                                 const CryptographicAlgorithm& issuer_signer,
                                 std::string_view token_id) {
  auto token = CatToken::builder()
                   .issuer(kIssuer)
                   .audience(kRelay)
                   .expiresIn(std::chrono::hours{1})
                   .tokenIdFromString(token_id)
                   .build();

  token.withMoqtActions<moqt_actions::SUBSCRIBE, moqt_actions::FETCH>(
      MoqtNamespaceMatch::exactly({"example.com", "live"}),
      MoqtBinaryMatch::prefix("video-"));
  // Ongoing subscriptions must be revalidated every 30 minutes.
  token.withMoqtRevalidationInterval(std::chrono::minutes{30});

  CatConfirmation cnf;
  const Sha256Digest ckt = client.ckt();
  cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
  token.withConfirmation(std::move(cnf));

  CatDpopSettings catdpop;
  catdpop.window_seconds = 300;
  catdpop.honor_jti = true;
  token.withDpopClaim(std::move(catdpop));

  return issueCwt(token, issuer_signer, {.kid = "issuer-key-2026"});
}

/**
 * @brief Relay side: everything a relay holds for the lifetime of the
 *        process. The DPoP validator (and its replay store) is built once
 *        and shared by every connection.
 */
struct Relay {
  CwtVerifier issuer;
  std::shared_ptr<DpopProofValidator> dpop;
  CatTokenValidator validator;

  explicit Relay(std::shared_ptr<const CryptographicAlgorithm> issuer_key)
      : issuer(std::move(issuer_key)),
        dpop(std::make_shared<DpopProofValidator>(DpopValidatorConfig{})) {
    validator.withExpectedIssuers({kIssuer})
        .withExpectedAudiences({kRelay})
        .withDpopValidator(dpop)
        // This relay can re-run validation on ongoing streams at most once
        // per minute, so it accepts any `moqt-reval` >= 60 s.
        .withMoqtRevalidation(std::chrono::seconds{60});
  }

  /**
   * @brief Authorize one MOQT action. Returns an empty string on accept,
   *        otherwise the rejection reason.
   *
   * @param token_bytes CAT token exactly as received from the client
   * @param proof       DPoP proof that accompanied the MOQT message
   * @param request     action / namespace / track from the MOQT message
   *                    itself — never from the proof
   */
  std::string authorize(std::span<const uint8_t> token_bytes,
                        std::span<const uint8_t> proof,
                        const MoqtRequest& request) const {
    // 1. Verify the issuer's signature and decode the claims. A bad token
    //    is reported, not thrown.
    auto cwt = issuer.verify(token_bytes);
    if (!cwt) return "token: " + std::string(rejectionToString(cwt.error()));
    try {
      // 2. Run every semantic check, DPoP included. `presented_token` must be
      //    the bytes as received so the proof's `ath` can be checked.
      PolicyContext ctx;
      ctx.presented_token = token_bytes;
      ctx.dpop_proof_bytes = proof;
      ctx.moqt_action = request.action;
      ctx.moqt_namespace = request.track_namespace;
      ctx.moqt_track = request.track_name;
      ctx.request_time = std::chrono::system_clock::now();

      const ValidatedCatToken validated =
          validator.intoValidated(std::move(cwt->claims), ctx);
      if (auto reval = validated.revalidationInterval()) {
        std::cout
            << "      (revalidate within "
            << std::chrono::duration_cast<std::chrono::seconds>(*reval).count()
            << " s)\n";
      }
      return {};
    } catch (const DpopValidationError& e) {
      return std::string("DPoP: ") + e.what();
    } catch (const ReplayAttackError& e) {
      return std::string("replay: ") + e.what();
    } catch (const CatError& e) {
      return e.what();
    }
  }
};

int run_demo(int64_t alg_id) {
  std::cout << "MOQT + DPoP End-to-End Example  [DPoP alg=" << alg_name(alg_id)
            << "]\n\n";

  try {
    // Issuer signing key. The relay only ever holds the public half.
    auto [issuer_private, issuer_public] =
        Es256Algorithm::generateSecureKeyPair();
    Es256Algorithm issuer_signer(issuer_private, issuer_public);
    auto issuer_verifier = std::make_shared<Es256Algorithm>(issuer_public);

    // 1. Client generates its DPoP key pair and registers the public key
    //    (or its thumbprint) with the issuer during authentication.
    std::cout << "1. Client generates its " << alg_name(alg_id)
              << " DPoP key\n";
    const DpopProofSigner client = DpopProofSigner::generate(alg_id);
    const Sha256Digest ckt = client.ckt();
    std::cout << "   cnf.ckt (RFC 9679): " << to_hex(ckt) << "\n\n";

    // 2. Issuer mints a token bound to that key.
    std::cout << "2. Issuer mints a CAT token bound to the client key\n"
              << "   scope: SUBSCRIBE, FETCH on (\"example.com\", \"live\"), "
                 "tracks \"video-*\"\n";
    const std::vector<uint8_t> token = issue_token(client, issuer_signer, "t1");
    std::cout << "   token: " << token.size() << " bytes\n\n";

    // 3. The relay is configured once at startup.
    const Relay relay(issuer_verifier);

    const MoqtTrackNamespace ns{"example.com", "live"};
    auto request = [&](int action, std::string_view track) {
      return MoqtRequest{action, ns.view(), moqtBytes(track)};
    };

    int failures = 0;
    auto expect = [&](const char* label, bool want_accept,
                      std::span<const uint8_t> token_bytes,
                      std::span<const uint8_t> proof, const MoqtRequest& req) {
      std::cout << "   " << label << "\n";
      const std::string reason = relay.authorize(token_bytes, proof, req);
      const bool accepted = reason.empty();
      std::cout << "      -> " << (accepted ? "ACCEPT" : "REJECT")
                << (accepted ? "" : " (" + reason + ")") << "\n";
      if (accepted != want_accept) {
        std::cout << "      UNEXPECTED: wanted "
                  << (want_accept ? "ACCEPT" : "REJECT") << "\n";
        ++failures;
      }
    };

    std::cout << "3. Client sends MOQT requests; relay validates each one\n";

    // a) In-scope SUBSCRIBE with a matching proof.
    const MoqtRequest sub_hd = request(moqt_actions::SUBSCRIBE, "video-hd");
    const std::vector<uint8_t> proof_hd = client.createProof(sub_hd, token);
    std::cout << "   (DPoP proof: " << proof_hd.size() << " bytes)\n";
    expect("a) SUBSCRIBE video-hd with matching proof", true, token, proof_hd,
           sub_hd);

    // b) The proof names video-hd but the SUBSCRIBE asks for video-sd. Both
    //    tracks are inside the token's scope; the proof's `actx` still has to
    //    name exactly the requested track.
    const std::vector<uint8_t> proof_hd2 = client.createProof(sub_hd, token);
    expect("b) SUBSCRIBE video-sd with a proof for video-hd", false, token,
           proof_hd2, request(moqt_actions::SUBSCRIBE, "video-sd"));

    // c) Replaying the proof accepted in (a).
    expect("c) SUBSCRIBE video-hd replaying proof (a)", false, token, proof_hd,
           sub_hd);

    // d) A proof made for a different token (also bound to this key) does not
    //    transfer: its `ath` is the hash of the other token.
    const std::vector<uint8_t> other_token =
        issue_token(client, issuer_signer, "t2");
    const std::vector<uint8_t> proof_other =
        client.createProof(sub_hd, other_token);
    expect("d) SUBSCRIBE video-hd with a proof for another token", false, token,
           proof_other, sub_hd);

    // e) Someone who copied the token but not the key signs a proof with
    //    their own key.
    const DpopProofSigner attacker = DpopProofSigner::generate(alg_id);
    const std::vector<uint8_t> proof_attacker =
        attacker.createProof(sub_hd, token);
    expect("e) SUBSCRIBE video-hd with a proof from an unbound key", false,
           token, proof_attacker, sub_hd);

    // f) A valid proof does not widen the token's scope.
    const MoqtRequest pub = request(moqt_actions::PUBLISH, "video-hd");
    expect("f) PUBLISH video-hd (not granted by the token)", false, token,
           client.createProof(pub, token), pub);

    // g) A fresh proof for the original request is accepted again.
    expect("g) SUBSCRIBE video-hd with a fresh proof", true, token,
           client.createProof(sub_hd, token), sub_hd);

    std::cout << "\n"
              << (failures == 0
                      ? "All scenarios behaved as expected.\n"
                      : "Some scenarios did NOT behave as expected.\n");
    return failures == 0 ? 0 : 1;
  } catch (const std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
  }
}

void print_help(const char* argv0) {
  std::cout << "Usage: " << argv0 << " [--alg=ES256|ES384|EdDSA]\n"
            << "       " << argv0 << " --all\n"
            << "       " << argv0 << " --help\n\n"
            << "Flags:\n"
            << "  --alg=NAME  Client DPoP key algorithm (default ES256).\n"
            << "  --all       Run the demo once per supported algorithm.\n"
            << "  --help      Print this help.\n";
}

bool starts_with(const char* s, const char* prefix) {
  return std::strncmp(s, prefix, std::strlen(prefix)) == 0;
}

}  // namespace

int main(int argc, char** argv) {
  int64_t alg_id = ALG_ES256;
  bool run_all = false;

  for (int i = 1; i < argc; ++i) {
    const char* arg = argv[i];
    if (std::strcmp(arg, "--help") == 0 || std::strcmp(arg, "-h") == 0) {
      print_help(argv[0]);
      return 0;
    }
    if (std::strcmp(arg, "--all") == 0) {
      run_all = true;
    } else if (starts_with(arg, "--alg=")) {
      const std::string v = arg + std::strlen("--alg=");
      if (v == "ES256") {
        alg_id = ALG_ES256;
      } else if (v == "ES384") {
        alg_id = ALG_ES384;
      } else if (v == "EdDSA") {
        alg_id = ALG_EDDSA;
      } else {
        std::cerr << "Unknown --alg value: " << v << "\n";
        print_help(argv[0]);
        return 2;
      }
    } else {
      std::cerr << "Unknown argument: " << arg << "\n";
      print_help(argv[0]);
      return 2;
    }
  }

  if (!run_all) {
    return run_demo(alg_id);
  }

  int worst = 0;
  for (int64_t alg : {ALG_ES256, ALG_ES384, ALG_EDDSA}) {
    std::cout
        << "\n============================================================"
           "===============\n";
    const int rc = run_demo(alg);
    if (rc != 0) worst = rc;
  }
  return worst;
}
