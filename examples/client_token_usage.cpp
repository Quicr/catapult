/**
 * @file client_token_usage.cpp
 * @brief Client-side: Using CAT tokens with DPoP proofs for MOQT operations
 */

#include <chrono>
#include <iostream>
#include <vector>

#include "catapult/catapult.hpp"

using namespace catapult;

int main() {
  std::cout << "=== MOQT Client: Token Usage ===\n\n";

  // Client's DPoP key pair (persisted across sessions; in production load it
  // with CoseSigningKey::fromPrivateKeyDer and wrap it in a DpopProofSigner).
  const DpopProofSigner client_keys = DpopProofSigner::generate(ALG_ES256);
  std::cout << "Client thumbprint (ckt): " << base64UrlEncode(client_keys.ckt())
            << "\n\n";

  // Token received from auth server (simulated: an issuer binds a token to
  // the client's `ckt`). The client treats it as opaque bytes.
  std::vector<uint8_t> received_token;
  {
    auto [issuer_private, issuer_public] =
        Es256Algorithm::generateSecureKeyPair();
    Es256Algorithm issuer(issuer_private, issuer_public);
    auto token = CatToken::builder()
                     .issuer("auth.moqt-cdn.example.com")
                     .audience("relay.moqt-cdn.example.com")
                     .expiresIn(std::chrono::hours{1})
                     .build();
    CatConfirmation cnf;
    const Sha256Digest ckt = client_keys.ckt();
    cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
    token.withConfirmation(std::move(cnf));
    token.withMoqtActions<moqt_actions::PUBLISH>(
        MoqtNamespaceMatch::exactly({"example.com", "my-stream"}));
    received_token = Cwt(ALG_ES256, token).createCwt(CwtMode::Signed, issuer);
  }
  std::cout << "Received token from auth server (" << received_token.size()
            << " bytes)\n\n";

  // Operation: PUBLISH track "video" in namespace ("example.com", "my-stream")
  const MoqtTrackNamespace ns{"example.com", "my-stream"};
  const std::string track = "video";
  const int action = moqt_actions::PUBLISH;

  std::cout << "Preparing PUBLISH request:\n";
  std::cout << "  Namespace: (example.com, my-stream)\n";
  std::cout << "  Track: " << track << "\n\n";

  // Generate a DPoP proof for this specific action. The proof names the
  // action, namespace and track exactly as they appear in the MOQT message,
  // and binds to the token bytes exactly as they will be presented. A fresh
  // proof (with a fresh `cti`) is needed for every action.
  const MoqtRequest request{action, ns.view(), moqtBytes(track)};
  const std::vector<uint8_t> proof =
      client_keys.createProof(request, received_token);
  std::cout << "DPoP proof generated (" << proof.size()
            << " bytes, COSE_Sign1 typ=" << kDpopProofType << ")\n\n";

  // The token and proof travel with the MOQT message as raw bytes.
  std::cout << "Sending with " << moqt_actions::action_name(action) << ":\n";
  std::cout << "  token: " << base64UrlEncode(received_token).substr(0, 20)
            << "...\n";
  std::cout << "  proof: " << base64UrlEncode(proof).substr(0, 50) << "...\n";

  return 0;
}
