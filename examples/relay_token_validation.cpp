/**
 * @file relay_token_validation.cpp
 * @brief Relay-side: Validating CAT tokens and DPoP proofs for MOQT
 * authorization
 *
 * This example demonstrates the typical relay flow:
 * 1. Token and DPoP proof bytes are received with an MOQT message
 * 2. The token's CWT signature is verified and its claims decoded
 * 3. CatTokenValidator checks the claims, the DPoP proof and the MOQT
 *    scopes against the action / namespace / track in the MOQT message
 */

#include <chrono>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "catapult/catapult.hpp"

using namespace catapult;

// Once the CWT signature check passes AND CatTokenValidator has run every
// semantic check, the relay should carry the token as an immutable
// ValidatedCatToken rather than a mutable CatToken. This stops downstream
// authorization code from silently mutating a field the validator already
// examined.
struct AuthorizationResult {
  bool authorized = false;
  std::string reason;
  std::optional<ValidatedCatToken> token;
};

/**
 * @brief Authorize one MOQT action from bytes received on the network
 *
 * @param cwt_bytes   CAT token exactly as received (the DPoP proof's `ath`
 *                    is computed over these bytes)
 * @param proof_bytes DPoP proof that accompanied the MOQT message
 * @param request     action / namespace / track taken from the MOQT message
 * @param verifier    Algorithm with issuer's public key for signature
 *                    verification
 * @param validator   Configured CatTokenValidator (expected issuers,
 *                    audiences, DPoP validator)
 * @return AuthorizationResult with an immutable ValidatedCatToken on success
 */
AuthorizationResult authorize_moqt(std::span<const uint8_t> cwt_bytes,
                                   std::span<const uint8_t> proof_bytes,
                                   const MoqtRequest& request,
                                   const CryptographicAlgorithm& verifier,
                                   const CatTokenValidator& validator) {
  AuthorizationResult result;

  try {
    // Validate signature and deserialize directly from raw CBOR bytes
    Cwt cwt = Cwt::validateCwt(cwt_bytes, verifier);

    PolicyContext ctx;
    ctx.presented_token = cwt_bytes;
    ctx.dpop_proof_bytes = proof_bytes;
    ctx.moqt_action = request.action;
    ctx.moqt_namespace = request.track_namespace;
    ctx.moqt_track = request.track_name;

    // Consume the parsed CatToken into a ValidatedCatToken; on failure
    // intoValidated throws and no ValidatedCatToken is produced.
    result.token.emplace(validator.intoValidated(std::move(cwt.payload), ctx));
    result.authorized = true;
    result.reason = "All validations passed";
  } catch (const SignatureVerificationError& e) {
    result.reason = std::string("CWT signature invalid: ") + e.what();
  } catch (const InvalidTokenFormatError& e) {
    result.reason = std::string("Invalid CWT format: ") + e.what();
  } catch (const CryptoError& e) {
    result.reason = std::string("CWT validation failed: ") + e.what();
  } catch (const DpopValidationError& e) {
    result.reason = std::string("DPoP proof rejected: ") + e.what();
  } catch (const CatError& e) {
    result.reason = std::string("Token validation failed: ") + e.what();
  } catch (const std::exception& e) {
    result.reason = std::string("Unexpected error: ") + e.what();
  }

  return result;
}

int main() {
  std::cout << "=== MOQT Relay: Token Validation from Network Bytes ===\n\n";

  // ========================================
  // SETUP: Simulate what the auth server and client do
  // ========================================

  // Issuer's key pair (auth server has private key, relay has public key)
  auto [issuer_private, issuer_public] =
      Es256Algorithm::generateSecureKeyPair();
  Es256Algorithm issuer_signer(issuer_private, issuer_public);
  Es256Algorithm issuer_verifier(issuer_public);  // Relay only has public key

  // Client's DPoP key pair
  const DpopProofSigner client_keys = DpopProofSigner::generate(ALG_ES256);

  // Auth server creates the token. Bind the client's public key via
  // `cnf.ckt` — the RFC 9679 COSE Key Thumbprint — per draft-ietf-moq-c4m
  // §"Token Binding". The relay accepts an action only with a DPoP proof
  // signed by that key.
  auto token = CatToken::builder()
                   .issuer("auth.moqt-cdn.example.com")
                   .audience("relay.moqt-cdn.example.com")
                   .expiresIn(std::chrono::hours{1})
                   .build();
  {
    CatConfirmation cnf;
    const Sha256Digest ckt = client_keys.ckt();
    cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
    token.withConfirmation(std::move(cnf));
  }
  // PUBLISH any track in namespace ("live").
  token.withMoqtActions<moqt_actions::PUBLISH>(
      MoqtNamespaceMatch::exactly({"live"}));

  // ========================================
  // SERIALIZE: Auth server creates CWT bytes
  // ========================================

  std::cout << "Step 1: Auth server serializes token to CWT\n";
  Cwt cwt(ALG_ES256, token);
  std::vector<uint8_t> cwt_bytes =
      cwt.createCwt(CwtMode::Signed, issuer_signer);
  std::cout << "  CWT size: " << cwt_bytes.size() << " bytes\n\n";

  // ========================================
  // RELAY: configured once at startup
  // ========================================

  std::cout << "Step 2: Relay configures its validators\n\n";
  // One DPoP validator (and replay store) shared by every connection.
  auto dpop_validator = std::make_shared<DpopProofValidator>();
  CatTokenValidator cat_validator;
  cat_validator.withExpectedIssuers({"auth.moqt-cdn.example.com"})
      .withExpectedAudiences({"relay.moqt-cdn.example.com"})
      .withDpopValidator(dpop_validator);

  // ========================================
  // TEST SCENARIOS
  // ========================================

  const MoqtTrackNamespace live{"live"};
  const MoqtTrackNamespace other{"other"};
  auto print = [](const AuthorizationResult& r) {
    std::cout << "  Result: " << (r.authorized ? "AUTHORIZED" : "DENIED")
              << " - " << r.reason << "\n\n";
  };

  // Test 1: Valid request
  std::cout << "Test 1: Valid PUBLISH to live/video\n";
  const MoqtRequest req1{moqt_actions::PUBLISH, live.view(),
                         moqtBytes("video")};
  auto result1 =
      authorize_moqt(cwt_bytes, client_keys.createProof(req1, cwt_bytes), req1,
                     issuer_verifier, cat_validator);
  print(result1);
  if (result1.token) {
    std::cout << "  Token issuer: "
              << result1.token->core().iss.value_or("unknown") << "\n\n";
  }

  // Test 2: Unauthorized action
  std::cout << "Test 2: SUBSCRIBE (not permitted)\n";
  const MoqtRequest req2{moqt_actions::SUBSCRIBE, live.view(),
                         moqtBytes("video")};
  auto result2 =
      authorize_moqt(cwt_bytes, client_keys.createProof(req2, cwt_bytes), req2,
                     issuer_verifier, cat_validator);
  print(result2);

  // Test 3: Wrong namespace
  std::cout << "Test 3: PUBLISH to wrong namespace\n";
  const MoqtRequest req3{moqt_actions::PUBLISH, other.view(),
                         moqtBytes("video")};
  auto result3 =
      authorize_moqt(cwt_bytes, client_keys.createProof(req3, cwt_bytes), req3,
                     issuer_verifier, cat_validator);
  print(result3);

  // Test 4: Missing DPoP proof for a bound token
  std::cout << "Test 4: PUBLISH to live/video without a DPoP proof\n";
  auto result4 =
      authorize_moqt(cwt_bytes, {}, req1, issuer_verifier, cat_validator);
  print(result4);

  // Test 5: Invalid CWT signature
  std::cout << "Test 5: Invalid CWT signature (tampered bytes)\n";
  std::vector<uint8_t> tampered_bytes = cwt_bytes;
  if (!tampered_bytes.empty()) {
    tampered_bytes.back() ^= 0xFF;  // Flip bits in last byte
  }
  auto result5 = authorize_moqt(tampered_bytes,
                                client_keys.createProof(req1, tampered_bytes),
                                req1, issuer_verifier, cat_validator);
  print(result5);

  const bool as_expected = result1.authorized && !result2.authorized &&
                           !result3.authorized && !result4.authorized &&
                           !result5.authorized;
  std::cout << (as_expected ? "All scenarios behaved as expected.\n"
                            : "Some scenarios did NOT behave as expected.\n");
  return as_expected ? 0 : 1;
}
