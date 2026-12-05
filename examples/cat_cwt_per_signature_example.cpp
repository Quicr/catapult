/**
 * @file cat_cwt_per_signature_example.cpp
 * @brief Example demonstrating COSE_Sign with per-signature algorithm support
 *
 * This example shows how to create CWTs with multiple signatures using
 * different algorithms and validate them with the per-signature validation
 * method.
 */

#include <iostream>
#include <memory>
#include <vector>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/logging.hpp"

using namespace catapult;

int main() {
  try {
    CAT_LOG_INFO("=== COSE_Sign with Per-Signature Algorithm Support ===");

    // Create a sample CAT token
    CatToken token;
    token.core.iss = "multi-alg-authority";
    token.core.aud = {"service-a", "service-b"};
    token.core.exp = 1234567890;
    token.cat.catv = 1u;
    {
      CatUriMatchMap catu;
      catu.components[3] =
          UriComponentMatch{UriMatchType::Exact, {'/', 'a', 'p', 'i'}};
      token.cat.catu = catu;
    }

    CAT_LOG_INFO("Created CAT token with issuer: {}",
                 token.core.iss.value_or("none"));

    // Create different cryptographic algorithms
    auto es256Algorithm = std::make_shared<Es256Algorithm>();

    std::vector<uint8_t> hmacKey(
        reinterpret_cast<const uint8_t*>("hmac-secret-key-16"),
        reinterpret_cast<const uint8_t*>("hmac-secret-key-16") + 16);
    auto hmacAlgorithm = std::make_shared<HmacSha256Algorithm>(hmacKey);

    // Create the multi-signed CWT using COSE_Sign format, with an ES256
    // signature (PKI authority) and an HMAC signature (internal authority)
    std::vector<uint8_t> multiSignedCwt =
        issueMultiSignedCwt(token, {*es256Algorithm, *hmacAlgorithm},
                            {.kid = "multi-authority-key"});

    CAT_LOG_INFO("COSE_Sign CWT created successfully!");

    // Validate the multi-signed CWT with per-signature algorithms
    const MultiSignedCwtVerifier verifier({es256Algorithm, hmacAlgorithm});
    auto validated = verifier.verify(multiSignedCwt);
    if (!validated) {
      CAT_LOG_ERROR("Validation failed: {}",
                    rejectionToString(validated.error()));
      return 1;
    }

    CAT_LOG_INFO("Validated signatures count: {}", validated->signers.size());
    CAT_LOG_INFO("Decoded issuer: {}",
                 validated->claims.core.iss.value_or("none"));
    CAT_LOG_INFO("Decoded audience count: {}",
                 validated->claims.core.aud.has_value()
                     ? validated->claims.core.aud->size()
                     : 0);
    CAT_LOG_INFO("Decoded CAT version: {}",
                 validated->claims.cat.catv.has_value()
                     ? std::to_string(*validated->claims.cat.catv)
                     : std::string{"none"});
    CAT_LOG_INFO("Decoded CAT usage components: {}",
                 validated->claims.cat.catu.has_value()
                     ? validated->claims.cat.catu->components.size()
                     : 0);

    // Display validated signatures with their algorithm IDs
    CAT_LOG_INFO("Validated signatures:");
    for (size_t i = 0; i < validated->signers.size(); ++i) {
      const int64_t algId = validated->signers[i];
      std::string algName = "Unknown";
      if (algId == es256Algorithm->algorithmId()) {
        algName = "ES256";
      } else if (algId == hmacAlgorithm->algorithmId()) {
        algName = "HMAC-SHA256";
      }
      CAT_LOG_INFO("  Signature {}: {} (ID: {})", i, algName, algId);
    }

    CAT_LOG_INFO("\n=== Example completed successfully! ===");

    return 0;

  } catch (const std::exception& e) {
    CAT_LOG_ERROR("Example failed: {}", e.what());
    return 1;
  }
}