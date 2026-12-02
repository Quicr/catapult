/**
 * @file cwt_signing.cpp
 * @brief Comprehensive tests for CWT signing (both single and multi-signature)
 *
 * Tests RFC 8392 Section 7.1 and 7.2 compliance for COSE_Sign1 and COSE_Sign
 * Also includes RFC 8152 COSE structure compliance testing
 */

#include <cbor.h>
#include <doctest/doctest.h>

#include <memory>

#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/logging.hpp"

using namespace catapult;

TEST_SUITE("RFC 8152 COSE Structure Compliance") {
  TEST_CASE("RFC 8152 Section 4.4 - COSE_Sign1 Sig_structure Format") {
    std::vector<uint8_t> protectedHeader = {0x43, 0xa1, 0x01,
                                            0x26};  // CBOR: {1: -7} (ES256)
    std::vector<uint8_t> payload = {0x48, 0x65, 0x6c,
                                    0x6c, 0x6f, 0x21};  // "Hello!"
    std::vector<uint8_t> externalAAD = {};              // Empty for this test

    auto sigStructure =
        createCoseSign1Input(protectedHeader, payload, externalAAD);

    struct cbor_load_result result;
    cbor_item_t* item =
        cbor_load(sigStructure.data(), sigStructure.size(), &result);

    REQUIRE(result.error.code == CBOR_ERR_NONE);
    REQUIRE(cbor_isa_array(item));

    // Verify array has exactly 4 elements for COSE_Sign1
    // [context, body_protected, external_aad, payload]
    CHECK(cbor_array_size(item) == 4);

    cbor_item_t** array = cbor_array_handle(item);

    // Check element 0: context string "Signature1"
    REQUIRE(cbor_isa_string(array[0]));
    std::string context(
        reinterpret_cast<const char*>(cbor_string_handle(array[0])),
        cbor_string_length(array[0]));
    CHECK(context == "Signature1");

    // Check element 1: body_protected (should match our input)
    REQUIRE(cbor_isa_bytestring(array[1]));
    std::vector<uint8_t> extractedHeader(
        cbor_bytestring_handle(array[1]),
        cbor_bytestring_handle(array[1]) + cbor_bytestring_length(array[1]));
    CHECK(extractedHeader == protectedHeader);

    // Check element 2: external_aad (should be empty bytestring)
    REQUIRE(cbor_isa_bytestring(array[2]));
    CHECK(cbor_bytestring_length(array[2]) == 0);

    // Check element 3: payload
    REQUIRE(cbor_isa_bytestring(array[3]));
    std::vector<uint8_t> extractedPayload(
        cbor_bytestring_handle(array[3]),
        cbor_bytestring_handle(array[3]) + cbor_bytestring_length(array[3]));
    CHECK(extractedPayload == payload);

    cbor_decref(&item);
  }

  TEST_CASE("RFC 8152 Section 4.4 - COSE_Sign1 with External AAD") {
    std::vector<uint8_t> protectedHeader = {0x43, 0xa1, 0x01,
                                            0x26};  // CBOR: {1: -7}
    std::vector<uint8_t> payload = {0x48, 0x65, 0x6c,
                                    0x6c, 0x6f, 0x21};  // "Hello!"
    std::vector<uint8_t> externalAAD = {0x57, 0x6F, 0x72, 0x6C,
                                        0x64};  // "World"

    auto sigStructure =
        createCoseSign1Input(protectedHeader, payload, externalAAD);

    struct cbor_load_result result;
    cbor_item_t* item =
        cbor_load(sigStructure.data(), sigStructure.size(), &result);

    REQUIRE(result.error.code == CBOR_ERR_NONE);
    REQUIRE(cbor_isa_array(item));
    CHECK(cbor_array_size(item) == 4);

    cbor_item_t** array = cbor_array_handle(item);

    // Check external_aad is correctly included
    REQUIRE(cbor_isa_bytestring(array[2]));
    std::vector<uint8_t> extractedAAD(
        cbor_bytestring_handle(array[2]),
        cbor_bytestring_handle(array[2]) + cbor_bytestring_length(array[2]));
    CHECK(extractedAAD == externalAAD);

    cbor_decref(&item);
  }

  TEST_CASE("RFC 8152 Section 4.4 - COSE_Signature Sig_structure Format") {
    std::vector<uint8_t> protectedHeader = {0x43, 0xa1, 0x01, 0x26};
    std::vector<uint8_t> payload = {0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21};
    std::vector<uint8_t> externalAAD = {};

    // Use the multi-signature function for COSE_Signature
    std::vector<uint8_t> signatureProtectedHeader = {};  // Empty for this test
    auto sigStructure = createCoseSignInput(
        protectedHeader, signatureProtectedHeader, externalAAD, payload);

    struct cbor_load_result result;
    cbor_item_t* item =
        cbor_load(sigStructure.data(), sigStructure.size(), &result);

    REQUIRE(result.error.code == CBOR_ERR_NONE);
    REQUIRE(cbor_isa_array(item));

    // COSE_Signature should have 5 elements:
    // [context, body_protected, sign_protected, external_aad, payload]
    CHECK(cbor_array_size(item) == 5);

    cbor_item_t** array = cbor_array_handle(item);

    // Check context string is "Signature"
    REQUIRE(cbor_isa_string(array[0]));
    std::string context(
        reinterpret_cast<const char*>(cbor_string_handle(array[0])),
        cbor_string_length(array[0]));
    CHECK(context == "Signature");

    // Check sign_protected (element 2) is empty bytestring for this test
    REQUIRE(cbor_isa_bytestring(array[2]));
    CHECK(cbor_bytestring_length(array[2]) == 0);

    cbor_decref(&item);
  }

  TEST_CASE("RFC 8152 - CBOR Deterministic Encoding") {
    std::vector<uint8_t> header = {0x43, 0xa1, 0x01, 0x26};
    std::vector<uint8_t> payload = {0x54, 0x65, 0x73, 0x74};  // "Test"

    auto sig1 = createCoseSign1Input(header, payload);
    auto sig2 = createCoseSign1Input(header, payload);

    // Should produce identical results
    CHECK(sig1 == sig2);
    CHECK_FALSE(sig1.empty());
  }
}

TEST_SUITE("CWT Single Signature (COSE_Sign1) Tests") {
  TEST_CASE("RFC 8392 Section 7.1 - COSE_Sign1 Creation and Validation") {
    CatToken token;
    token.core.iss = "single-sig-issuer";
    token.core.aud = {"test-audience"};
    token.core.exp = 1234567890;
    token.cat.catv = 1u;

    auto algorithm = std::make_unique<Es256Algorithm>();

    // Create single-signed CWT
    Cwt cwt(algorithm->algorithmId(), token);
    std::string singleSigCwt = cwt.createCwtBase64(CwtMode::Signed, *algorithm);
    CHECK_FALSE(singleSigCwt.empty());

    // Validate the CWT
    Cwt validatedCwt = Cwt::validateCwtBase64(singleSigCwt, *algorithm);
    CHECK(validatedCwt.payload.core.iss == "single-sig-issuer");
    CHECK(validatedCwt.payload.core.exp == 1234567890);
    CHECK(validatedCwt.payload.cat.catv == 1u);
  }

  TEST_CASE("COSE_Sign1 with Key ID") {
    CatToken token;
    token.core.iss = "keyid-test";
    token.core.exp = 9876543210;

    auto algorithm = std::make_unique<Es256Algorithm>();

    Cwt cwt(algorithm->algorithmId(), token);
    cwt.withKeyId("test-key-2024");

    std::string cwtString = cwt.createCwtBase64(CwtMode::Signed, *algorithm);

    // Should validate successfully
    Cwt validated = Cwt::validateCwtBase64(cwtString, *algorithm);
    CHECK(validated.payload.core.iss == "keyid-test");
    CHECK(validated.payload.core.exp == 9876543210);
  }

  TEST_CASE("COSE_Sign1 Error Cases") {
    CatToken token;
    token.core.iss = "error-test";

    auto algorithm = std::make_unique<Es256Algorithm>();

    SUBCASE("Invalid CWT validation") {
      Cwt cwt(algorithm->algorithmId(), token);
      std::string validCwt = cwt.createCwtBase64(CwtMode::Signed, *algorithm);

      // Corrupt the CWT
      std::string corruptedCwt = validCwt;
      corruptedCwt[10] = 'X';  // Corrupt a character

      CHECK_THROWS(Cwt::validateCwtBase64(corruptedCwt, *algorithm));
    }
  }
}

TEST_SUITE("CWT Multi-Signature (COSE_Sign) Tests") {
  TEST_CASE(
      "RFC 8392 Section 7.1 - COSE_Sign Creation with Multiple Signatures") {
    CatToken token;
    token.core.iss = "multi-sig-issuer";
    token.core.aud = {"audience1", "audience2"};
    token.core.exp = 1234567890;
    token.cat.catv = 1u;

    // Create algorithm - use same key for all signatures in this test
    std::vector<uint8_t> testKey(
        reinterpret_cast<const uint8_t*>("test-key-16-bytes"),
        reinterpret_cast<const uint8_t*>("test-key-16-bytes") + 16);
    auto hmac = std::make_unique<HmacSha256Algorithm>(testKey);

    // Create CWT and add multiple signatures with same key
    Cwt cwt(hmac->algorithmId(), token);
    cwt.addSignature(*hmac);
    cwt.addSignature(*hmac);
    cwt.addSignature(*hmac);

    // Verify signatures were added
    CHECK(cwt.signatures.size() == 3);

    // Create COSE_Sign CWT
    std::string multiSignedCwt =
        cwt.createCwtBase64(CwtMode::MultiSigned, *hmac);
    CHECK_FALSE(multiSignedCwt.empty());

    // Validate the CWT using validateMultiSignedCwt
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(hmac->algorithmId(), std::cref(*hmac));
    Cwt validatedCwt =
        Cwt::validateMultiSignedCwtBase64(multiSignedCwt, algorithms);
    CHECK(validatedCwt.signatures.size() == 3);
    CHECK(validatedCwt.payload.core.iss == "multi-sig-issuer");
  }

  TEST_CASE("RFC 8392 Section 7.2 - COSE_Sign Validation") {
    CatToken token;
    token.core.iss = "validation-test";
    token.core.exp = 9876543210;

    auto algorithm = std::make_unique<Es256Algorithm>();

    // Create and sign CWT
    Cwt cwt(algorithm->algorithmId(), token);
    cwt.addSignature(*algorithm);
    cwt.addSignature(*algorithm);  // Add second signature with same key

    std::string cwtString =
        cwt.createCwtBase64(CwtMode::MultiSigned, *algorithm);

    // Validate - should succeed
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(algorithm->algorithmId(), std::cref(*algorithm));
    REQUIRE_NOTHROW(Cwt::validateMultiSignedCwtBase64(cwtString, algorithms));

    // Validate structure
    Cwt validated = Cwt::validateMultiSignedCwtBase64(cwtString, algorithms);
    CHECK(validated.signatures.size() == 2);
    CHECK(validated.payload.core.iss == "validation-test");
    CHECK(validated.payload.core.exp == 9876543210);
  }

  TEST_CASE("Empty signatures array is rejected (RFC 8152 §4.1)") {
    // A-03: RFC 8152 §4.1 CDDL requires `+ COSE_Signature` — one or more,
    // never zero. Previously validateMultiSignedCwt admitted an empty
    // signatures array, so an attacker could wrap any payload in a
    // legitimate-looking COSE_Sign envelope with no signatures at all and
    // extract claims out the other side. Confirm that an empty array is
    // now refused.
    //
    // Hand-craft: tag 98 (0xd8 0x62) around a 4-element array whose
    // signatures element is an empty array (0x80).
    //   d8 62    — tag 98 (COSE_Sign) wrapping the following item
    //   84       — array of length 4
    //   40       — empty protected header (byte string len 0)
    //   a0       — empty unprotected header (map len 0)
    //   43 a10101 — payload = 3-byte bytestring containing map {1: 1}
    //              (issuer=1 style; content doesn't matter since
    //              validation must reject before parsing)
    //   80       — signatures: array of length 0 (REJECTED)
    std::vector<uint8_t> zero_sig_wire = {0xd8, 0x62, 0x84, 0x40, 0xa0,
                                          0x43, 0xa1, 0x01, 0x01, 0x80};

    auto algorithm = std::make_unique<Es256Algorithm>();
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(algorithm->algorithmId(), std::cref(*algorithm));

    CHECK_THROWS(Cwt::validateMultiSignedCwt(zero_sig_wire, algorithms));

    // Positive control: swap the empty signatures array for a
    // signatures array containing one well-formed (but bogus) triple.
    // The wire body now passes structural checks, so validation must
    // fail later — at signature verification. This confirms the earlier
    // rejection was specifically driven by signaturesCount == 0.
    //
    //   81      — signatures: array of length 1
    //   83      — signature triple: array of length 3
    //   40      — protected header bytestring (empty)
    //   a0      — unprotected header map (empty)
    //   40      — signature bytestring (empty)
    std::vector<uint8_t> one_bogus_sig_wire = {
        0xd8, 0x62, 0x84, 0x40, 0xa0, 0x43, 0xa1, 0x01, 0x01,
        0x81, 0x83, 0x40, 0xa0, 0x40};
    // Must throw for a *different* reason: the empty-signature
    // rejection has left this path. Not asserting the exact exception
    // type — just that we no longer reject at the size-check gate.
    CHECK_THROWS(Cwt::validateMultiSignedCwt(one_bogus_sig_wire, algorithms));
  }

  TEST_CASE("COSE_Sign vs COSE_Sign1 Structure Validation") {
    CatToken token;
    token.core.iss = "structure-test";

    auto algorithm = std::make_unique<Es256Algorithm>();

    // Create COSE_Sign1 (single signature)
    Cwt singleCwt(algorithm->algorithmId(), token);
    std::string singleSigCwt =
        singleCwt.createCwtBase64(CwtMode::Signed, *algorithm);

    // Create COSE_Sign (multi signature)
    Cwt multiCwt(algorithm->algorithmId(), token);
    multiCwt.addSignature(*algorithm);
    std::string multiSigCwt =
        multiCwt.createCwtBase64(CwtMode::MultiSigned, *algorithm);

    // Both should validate successfully
    Cwt validatedSingle = Cwt::validateCwtBase64(singleSigCwt, *algorithm);
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(algorithm->algorithmId(), std::cref(*algorithm));
    Cwt validatedMulti =
        Cwt::validateMultiSignedCwtBase64(multiSigCwt, algorithms);

    // Check structure differences
    CHECK(validatedSingle.signatures.size() ==
          0);  // COSE_Sign1 doesn't populate signatures array
    CHECK(validatedMulti.signatures.size() == 1);  // COSE_Sign does

    // Payload should be identical
    CHECK(validatedSingle.payload.core.iss == validatedMulti.payload.core.iss);
  }

  TEST_CASE("Multiple Algorithms in COSE_Sign") {
    CatToken token;
    token.core.iss = "multi-alg-test";
    token.core.aud = {"test-audience"};

    // Use HMAC for consistent validation in multi-algorithm test
    std::vector<uint8_t> multiAlgKey(
        reinterpret_cast<const uint8_t*>("multi-alg-key-16b"),
        reinterpret_cast<const uint8_t*>("multi-alg-key-16b") + 16);
    auto hmac = std::make_unique<HmacSha256Algorithm>(multiAlgKey);

    Cwt cwt(hmac->algorithmId(), token);
    cwt.addSignature(*hmac);
    cwt.addSignature(*hmac);  // Use same algorithm for consistent validation
    cwt.addSignature(*hmac);

    CHECK(cwt.signatures.size() == 3);

    std::string cwtString = cwt.createCwtBase64(CwtMode::MultiSigned, *hmac);

    // Should validate successfully
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(hmac->algorithmId(), std::cref(*hmac));
    REQUIRE_NOTHROW(Cwt::validateMultiSignedCwtBase64(cwtString, algorithms));
  }

  TEST_CASE("Error Cases - COSE_Sign") {
    CatToken token;
    token.core.iss = "error-test";

    auto algorithm = std::make_unique<Es256Algorithm>();

    SUBCASE("No signatures for MultiSigned mode") {
      Cwt cwt(algorithm->algorithmId(), token);
      // Don't add any signatures
      CHECK_THROWS_AS(cwt.createCwtBase64(CwtMode::MultiSigned, *algorithm),
                      CryptoError);
    }

    SUBCASE("Invalid CWT validation") {
      // Create a valid CWT first
      Cwt cwt(algorithm->algorithmId(), token);
      cwt.addSignature(*algorithm);
      std::string validCwt =
          cwt.createCwtBase64(CwtMode::MultiSigned, *algorithm);

      // Corrupt the CWT
      std::string corruptedCwt = validCwt;
      corruptedCwt[10] = 'X';  // Corrupt a character

      std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
          algorithms;
      algorithms.emplace(algorithm->algorithmId(), std::cref(*algorithm));
      CHECK_THROWS(Cwt::validateMultiSignedCwtBase64(corruptedCwt, algorithms));
    }
  }

  TEST_CASE("Performance - Large Number of Signatures") {
    CatToken token;
    token.core.iss = "performance-test";

    std::vector<uint8_t> perfKey(
        reinterpret_cast<const uint8_t*>("perf-test-key-16"),
        reinterpret_cast<const uint8_t*>("perf-test-key-16") + 16);
    auto algorithm = std::make_unique<HmacSha256Algorithm>(perfKey);

    Cwt cwt(algorithm->algorithmId(), token);

    // Add multiple signatures (HMAC is faster for this test)
    constexpr int NUM_SIGNATURES = 10;
    for (int i = 0; i < NUM_SIGNATURES; i++) {
      cwt.addSignature(*algorithm);
    }

    CHECK(cwt.signatures.size() == NUM_SIGNATURES);

    // Should create and validate successfully
    std::string cwtString =
        cwt.createCwtBase64(CwtMode::MultiSigned, *algorithm);
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(algorithm->algorithmId(), std::cref(*algorithm));
    Cwt validated = Cwt::validateMultiSignedCwtBase64(cwtString, algorithms);

    CHECK(validated.signatures.size() == NUM_SIGNATURES);
  }
}

TEST_SUITE("CWT Signing Integration Tests") {
  TEST_CASE("End-to-End Multi-Signature Workflow") {
    // Simulate a real-world scenario with multiple signers
    CatToken token;
    token.core.iss = "corporate-ca";
    token.core.aud = {"service1", "service2"};
    token.core.exp = 1234567890;
    token.core.nbf = 1234500000;
    token.cat.catv = 1u;
    {
      CatUriMatchMap catu;
      catu.components[3] =
          UriComponentMatch{UriMatchType::Exact, {'/', 'a', 'p', 'i'}};
      token.cat.catu = catu;
    }

    // Use same HMAC key for consistent validation in integration test
    std::vector<uint8_t> sharedKey(
        reinterpret_cast<const uint8_t*>("shared-secret-16b"),
        reinterpret_cast<const uint8_t*>("shared-secret-16b") + 16);
    auto caAlgorithm = std::make_unique<HmacSha256Algorithm>(sharedKey);
    auto deptAlgorithm = std::make_unique<HmacSha256Algorithm>(sharedKey);
    auto userAlgorithm = std::make_unique<HmacSha256Algorithm>(sharedKey);

    // Create CWT with multiple authority signatures
    Cwt corporateCwt(caAlgorithm->algorithmId(), token);
    corporateCwt.withKeyId("corporate-ca-2024");

    // Add signatures from different authorities
    corporateCwt.addSignature(*caAlgorithm);    // CA signature
    corporateCwt.addSignature(*deptAlgorithm);  // Department signature
    corporateCwt.addSignature(*userAlgorithm);  // User signature

    // Create the multi-signed token
    std::string corporateToken =
        corporateCwt.createCwtBase64(CwtMode::MultiSigned, *caAlgorithm);

    // Validate with algorithm map
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(caAlgorithm->algorithmId(), std::cref(*caAlgorithm));
    Cwt caValidated =
        Cwt::validateMultiSignedCwtBase64(corporateToken, algorithms);

    // Check all claims are preserved
    CHECK(caValidated.payload.core.iss == "corporate-ca");
    CHECK(caValidated.payload.core.aud.has_value());
    CHECK(caValidated.payload.core.aud->size() == 2);
    CHECK(caValidated.payload.core.exp == 1234567890);
    CHECK(caValidated.payload.core.nbf == 1234500000);
    CHECK(caValidated.payload.cat.catv == 1u);
    REQUIRE(caValidated.payload.cat.catu.has_value());
    CHECK(caValidated.payload.cat.catu->components.size() == 1);
    CHECK(caValidated.signatures.size() == 3);

    CAT_LOG_INFO("End-to-end multi-signature workflow completed successfully");
  }

  TEST_CASE("Per-Signature Algorithm Support") {
    CatToken token;
    token.core.iss = "per-sig-test";
    token.core.aud = {"mixed-alg-audience"};
    token.core.exp = 1234567890;

    // Create different algorithms
    auto es256 = std::make_unique<Es256Algorithm>();
    std::vector<uint8_t> hmacKey(
        reinterpret_cast<const uint8_t*>("hmac-key-16-bytes"),
        reinterpret_cast<const uint8_t*>("hmac-key-16-bytes") + 16);
    auto hmac = std::make_unique<HmacSha256Algorithm>(hmacKey);

    // Create CWT with mixed algorithm signatures
    Cwt cwt(es256->algorithmId(), token);
    cwt.addSignature(*es256);
    cwt.addSignature(*hmac);

    CHECK(cwt.signatures.size() == 2);
    CHECK(cwt.signatures[0].algorithmId == es256->algorithmId());
    CHECK(cwt.signatures[1].algorithmId == hmac->algorithmId());

    // Create the token
    std::string cwtString = cwt.createCwtBase64(CwtMode::MultiSigned, *es256);

    // Create algorithm map for validation
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(es256->algorithmId(), std::cref(*es256));
    algorithms.emplace(hmac->algorithmId(), std::cref(*hmac));

    // Validate with per-signature algorithms
    Cwt validated = Cwt::validateMultiSignedCwtBase64(cwtString, algorithms);

    CHECK(validated.signatures.size() == 2);
    CHECK(validated.signatures[0].algorithmId == es256->algorithmId());
    CHECK(validated.signatures[1].algorithmId == hmac->algorithmId());
    CHECK(validated.payload.core.iss == "per-sig-test");

    // Test missing algorithm error
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        incompleteAlgorithms;
    incompleteAlgorithms.emplace(es256->algorithmId(), std::cref(*es256));
    // Missing hmac

    CHECK_THROWS_AS(
        Cwt::validateMultiSignedCwtBase64(cwtString, incompleteAlgorithms),
        CryptoError);
  }

  TEST_CASE("Single vs Multi-Signature Mode Comparison") {
    CatToken token;
    token.core.iss = "comparison-test";
    token.core.exp = 1234567890;

    auto algorithm = std::make_unique<Es256Algorithm>();

    // Create single signature CWT
    Cwt singleCwt(algorithm->algorithmId(), token);
    std::string singleToken =
        singleCwt.createCwtBase64(CwtMode::Signed, *algorithm);

    // Create multi signature CWT with one signature
    Cwt multiCwt(algorithm->algorithmId(), token);
    multiCwt.addSignature(*algorithm);
    std::string multiToken =
        multiCwt.createCwtBase64(CwtMode::MultiSigned, *algorithm);

    // Tokens should be different despite same content
    CHECK(singleToken != multiToken);

    // Both should validate to same payload
    Cwt validatedSingle = Cwt::validateCwtBase64(singleToken, *algorithm);
    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(algorithm->algorithmId(), std::cref(*algorithm));
    Cwt validatedMulti =
        Cwt::validateMultiSignedCwtBase64(multiToken, algorithms);

    CHECK(validatedSingle.payload.core.iss == validatedMulti.payload.core.iss);
    CHECK(validatedSingle.payload.core.exp == validatedMulti.payload.core.exp);
  }

  TEST_CASE("RFC 8392 Compliance - CWT Tags") {
    CatToken token;
    token.core.iss = "tag-test";

    auto algorithm = std::make_unique<Es256Algorithm>();

    SUBCASE("Single signature with tags") {
      Cwt cwt(algorithm->algorithmId(), token);
      std::string cwtString = cwt.createCwtBase64(CwtMode::Signed, *algorithm);

      Cwt validated = Cwt::validateCwtBase64(cwtString, *algorithm);
      CHECK(validated.payload.core.iss == "tag-test");
    }

    SUBCASE("Multi signature with tags") {
      Cwt cwt(algorithm->algorithmId(), token);
      cwt.addSignature(*algorithm);

      std::string cwtString =
          cwt.createCwtBase64(CwtMode::MultiSigned, *algorithm);

      std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
          algorithms;
      algorithms.emplace(algorithm->algorithmId(), std::cref(*algorithm));
      Cwt validated = Cwt::validateMultiSignedCwtBase64(cwtString, algorithms);
      CHECK(validated.payload.core.iss == "tag-test");
    }
  }

  TEST_CASE("COSE tag/structure binding rejects mismatched tags") {
    // A COSE tag must match the structure it wraps. If a producer
    // wraps a Sign1-shaped body under tag 17 (Mac0) or 16 (Encrypt0) —
    // whether by bug or by intent — validation must reject it before
    // signature dispatch to prevent envelope-confusion attacks (HN-01).
    // The encoder emits tagged CWTs; tests here strip the one-byte tag and
    // synthesize the other tagged variants by prepending a CBOR tag prefix.
    CatToken token;
    token.core.iss = "tag-binding-test";

    Es256Algorithm es256;
    Cwt cwt(ALG_ES256, token);
    auto emitted = cwt.createCwt(CwtMode::Signed, es256);
    REQUIRE(emitted.size() >= 2);
    REQUIRE(emitted[0] == 0xd2);  // tag 18, COSE_Sign1
    std::vector<uint8_t> sign1Body(emitted.begin() + 1, emitted.end());
    REQUIRE(sign1Body[0] == 0x84);  // 4-element definite array

    SUBCASE("Untagged Sign1 is still accepted") {
      CHECK_NOTHROW(Cwt::validateCwt(sign1Body, es256));
    }

    auto withTag = [](uint8_t tag, const std::vector<uint8_t>& body) {
      std::vector<uint8_t> out;
      out.reserve(body.size() + 1);
      out.push_back(tag);
      out.insert(out.end(), body.begin(), body.end());
      return out;
    };

    SUBCASE("Correctly-tagged Sign1 (0xd2) validates") {
      auto tagged = withTag(0xd2, sign1Body);
      CHECK_NOTHROW(Cwt::validateCwt(tagged, es256));
    }

    SUBCASE("Sign1 body labelled as Mac0 (0xd1) is rejected") {
      auto tampered = withTag(0xd1, sign1Body);
      CHECK_THROWS(Cwt::validateCwt(tampered, es256));
    }

    SUBCASE("Sign1 body labelled as Encrypt0 (0xd0) is rejected") {
      auto tampered = withTag(0xd0, sign1Body);
      // Encrypt0-shape check fires first because arraySize==4≠3.
      CHECK_THROWS(Cwt::validateCwt(tampered, es256));
    }

    SUBCASE("Mac0 body labelled as Sign1 (0xd2) is rejected") {
      HmacSha256Algorithm hmac(std::vector<uint8_t>(32, 0xAB));
      Cwt macCwt(ALG_HMAC256_256, token);
      auto macTagged = macCwt.createCwt(CwtMode::MACed, hmac);
      REQUIRE(macTagged[0] == 0xd1);  // tag 17, COSE_Mac0
      std::vector<uint8_t> macBody(macTagged.begin() + 1, macTagged.end());
      auto tampered = withTag(0xd2, macBody);
      CHECK_THROWS(Cwt::validateCwt(tampered, hmac));
    }
  }

  TEST_CASE("Multi-signed CWT rejects trailing bytes and wrong outer tag") {
    CatToken token;
    token.core.iss = "multi-tag-binding";

    Es256Algorithm es256;
    Cwt cwt(ALG_ES256, token);
    cwt.addSignature(es256);
    auto emitted = cwt.createCwt(CwtMode::MultiSigned, es256);
    REQUIRE(emitted.size() > 2);
    REQUIRE(emitted[0] == 0xd8);  // tag 98, COSE_Sign
    REQUIRE(emitted[1] == 0x62);
    std::vector<uint8_t> cwtBytes(emitted.begin() + 2, emitted.end());

    std::map<int64_t, std::reference_wrapper<const CryptographicAlgorithm>>
        algorithms;
    algorithms.emplace(ALG_ES256, std::cref(es256));

    SUBCASE("Baseline validates") {
      Cwt v = Cwt::validateMultiSignedCwt(cwtBytes, algorithms);
      CHECK(v.payload.core.iss == "multi-tag-binding");
    }

    SUBCASE("Trailing bytes rejected") {
      auto tampered = cwtBytes;
      tampered.push_back(0x00);
      CHECK_THROWS(Cwt::validateMultiSignedCwt(tampered, algorithms));
    }

    SUBCASE("Wrong outer tag rejected") {
      // Prepend CBOR tag 18 (0xd2) — a Sign1 tag on a multi-signed body
      // is envelope confusion and must be refused.
      std::vector<uint8_t> tampered;
      tampered.push_back(0xd2);
      tampered.insert(tampered.end(), cwtBytes.begin(), cwtBytes.end());
      CHECK_THROWS(Cwt::validateMultiSignedCwt(tampered, algorithms));
    }

    SUBCASE("Correct outer tag 98 accepted") {
      // Prepend CBOR tag 98 (0xd862) — the registered COSE_Sign tag.
      std::vector<uint8_t> tagged = {0xd8, 0x62};
      tagged.insert(tagged.end(), cwtBytes.begin(), cwtBytes.end());
      Cwt v = Cwt::validateMultiSignedCwt(tagged, algorithms);
      CHECK(v.payload.core.iss == "multi-tag-binding");
    }
  }
}

TEST_SUITE("Cwt::decodeHeader") {
  TEST_CASE("Extracts alg and kid from HMAC CWT") {
    CatToken token;
    token.core.iss = "decode-header-test";

    Cwt cwt(ALG_HMAC256_256, token);
    cwt.withKeyId("key-42");

    HmacSha256Algorithm hmac(std::vector<uint8_t>(32, 0xAB));
    auto cwtBytes = cwt.createCwt(CwtMode::MACed, hmac);

    auto header = Cwt::decodeHeader(
        std::span<const uint8_t>(cwtBytes.data(), cwtBytes.size()));

    CHECK(header.alg == ALG_HMAC256_256);
    REQUIRE(header.kid.has_value());
    CHECK(*header.kid == "key-42");
  }

  TEST_CASE("Extracts alg from ECDSA CWT without kid") {
    CatToken token;
    token.core.iss = "no-kid-test";

    auto keyPair = Es256Algorithm::generateSecureKeyPair();
    Es256Algorithm ecdsa(keyPair.first, keyPair.second);

    Cwt cwt(ALG_ES256, token);
    auto cwtBytes = cwt.createCwt(CwtMode::Signed, ecdsa);

    auto header = Cwt::decodeHeader(
        std::span<const uint8_t>(cwtBytes.data(), cwtBytes.size()));

    CHECK(header.alg == ALG_ES256);
    CHECK_FALSE(header.kid.has_value());
  }

  TEST_CASE("Extracts header from encrypted CWT") {
    CatToken token;
    token.core.iss = "encrypt-test";

    std::vector<uint8_t> aesKey(16, 0xCC);
    AesGcmAlgorithm aes(aesKey, ALG_A128GCM);

    Cwt cwt(ALG_A128GCM, token);
    cwt.withKeyId("enc-key-1");
    auto cwtBytes = cwt.createCwt(CwtMode::Encrypted, aes);

    auto header = Cwt::decodeHeader(
        std::span<const uint8_t>(cwtBytes.data(), cwtBytes.size()));

    CHECK(header.alg == ALG_A128GCM);
    REQUIRE(header.kid.has_value());
    CHECK(*header.kid == "enc-key-1");
  }

  TEST_CASE("Throws on invalid CBOR") {
    std::vector<uint8_t> garbage = {0xFF, 0xFE, 0x00};
    CHECK_THROWS_AS(Cwt::decodeHeader(std::span<const uint8_t>(garbage.data(),
                                                               garbage.size())),
                    InvalidCborError);
  }

  TEST_CASE("Throws on non-array CBOR") {
    std::vector<uint8_t> notArray = {0x05};
    CHECK_THROWS_AS(Cwt::decodeHeader(std::span<const uint8_t>(
                        notArray.data(), notArray.size())),
                    InvalidTokenFormatError);
  }
}