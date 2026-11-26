/**
 * @file server_token_issuance.cpp
 * @brief Server-side: Auth server creating CAT tokens for MOQT clients
 */

#include <chrono>
#include <iostream>
#include <vector>

#include "catapult/catapult.hpp"

using namespace catapult;

int main() {
  std::cout << "=== Auth Server: Token Issuance ===\n\n";

  // Server's signing key (in production, load from secure storage)
  auto [server_private_key, server_public_key] =
      Es256Algorithm::generateSecureKeyPair();
  Es256Algorithm signer(server_private_key, server_public_key);

  // Client's DPoP public key (received during authentication; simulated
  // here by generating one). The server binds the token to it via the
  // RFC 9679 COSE Key Thumbprint in `cnf.ckt`.
  const DpopProofSigner client_dpop = DpopProofSigner::generate(ALG_ES256);
  const Sha256Digest ckt = client_dpop.publicKey().thumbprint();
  std::cout << "Client key thumbprint (ckt): " << base64UrlEncode(ckt)
            << "\n\n";

  auto token = CatToken::builder()
                   .issuer("auth.moqt-cdn.example.com")
                   .audience("relay.moqt-cdn.example.com")
                   .subject("user-12345")
                   .expiresIn(std::chrono::hours{1})
                   .build();
  {
    CatConfirmation cnf;
    cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
    token.withConfirmation(std::move(cnf));
  }

  // MOQT permissions. Actions not granted by some scope are blocked, so the
  // session-level SETUP needs its own scope.
  token.withMoqtActions<moqt_actions::SETUP>();
  // Publish into the user's own namespace ("example.com", "user-12345"),
  // any track.
  token.withMoqtActions<moqt_actions::PUBLISH_NAMESPACE, moqt_actions::PUBLISH>(
      MoqtNamespaceMatch::exactly({"example.com", "user-12345"}));
  // Read tracks prefixed "public-" under any namespace starting with
  // ("example.com", "public").
  token.withMoqtActions<moqt_actions::SUBSCRIBE, moqt_actions::FETCH>(
      MoqtNamespaceMatch::startingWith({"example.com", "public"}),
      MoqtBinaryMatch::prefix("public-"));
  token.withMoqtRevalidationInterval(std::chrono::minutes{30});

  // Create signed CWT
  Cwt cwt(ALG_ES256, token);
  cwt.withKeyId("auth-server-key-2024");
  std::string signed_token = cwt.createCwtBase64(CwtMode::Signed, signer);

  std::cout << "Issued token:\n" << signed_token << "\n\n";
  std::cout << "Token length: " << signed_token.size() << " bytes\n";
  std::cout << "Permissions granted:\n";
  std::cout << "  - SETUP\n";
  std::cout << "  - PUBLISH_NAMESPACE/PUBLISH in (example.com, user-12345)\n";
  std::cout << "  - SUBSCRIBE/FETCH under (example.com, public, ...), tracks "
               "prefixed 'public-'\n";
  std::cout << "  - revalidate every 30 minutes; DPoP proof required\n";

  return 0;
}
