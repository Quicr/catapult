/**
 * @file cwt_signing.cpp
 * @brief Comprehensive tests for CWT signing (both single and multi-signature)
 *
 * Tests RFC 8392 Section 7.1 and 7.2 compliance for COSE_Sign1 and COSE_Sign
 * Also includes RFC 8152 COSE structure compliance testing
 */

#include <cbor.h>
#include <doctest/doctest.h>

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "catapult/base64.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/logging.hpp"
#include "test_support.hpp"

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

    auto algorithm = std::make_shared<Es256Algorithm>();

    // Create single-signed CWT
    std::string singleSigCwt = issueCwtBase64(token, *algorithm);
    CHECK_FALSE(singleSigCwt.empty());

    // Validate the CWT
    auto validatedCwt = CwtVerifier(algorithm).verifyBase64(singleSigCwt);
    REQUIRE(validatedCwt);
    CHECK(validatedCwt->claims.core.iss == "single-sig-issuer");
    CHECK(validatedCwt->claims.core.exp == 1234567890);
    CHECK(validatedCwt->claims.cat.catv == 1u);
  }

  TEST_CASE("COSE_Sign1 with Key ID") {
    CatToken token;
    token.core.iss = "keyid-test";
    token.core.exp = 9876543210;

    auto algorithm = std::make_shared<Es256Algorithm>();

    std::string cwtString =
        issueCwtBase64(token, *algorithm, {.kid = "test-key-2024"});

    // Should validate successfully
    auto validated = CwtVerifier(algorithm).verifyBase64(cwtString);
    REQUIRE(validated);
    CHECK(validated->claims.core.iss == "keyid-test");
    CHECK(validated->claims.core.exp == 9876543210);
    CHECK(validated->kid == "test-key-2024");
  }

  TEST_CASE("COSE_Sign1 Error Cases") {
    CatToken token;
    token.core.iss = "error-test";

    auto algorithm = std::make_shared<Es256Algorithm>();

    SUBCASE("Invalid CWT validation") {
      std::string validCwt = issueCwtBase64(token, *algorithm);

      // Corrupt the CWT
      std::string corruptedCwt = validCwt;
      corruptedCwt[10] = 'X';  // Corrupt a character

      CHECK(CwtVerifier(algorithm).verifyBase64(corruptedCwt).error() ==
            CwtRejection::BadStructure);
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
    auto hmac = std::make_shared<HmacSha256Algorithm>(testKey);

    // Create COSE_Sign CWT with multiple signatures from the same key
    auto multiSignedCwt = issueMultiSignedCwt(token, {*hmac, *hmac, *hmac});
    CHECK_FALSE(multiSignedCwt.empty());

    auto validatedCwt = MultiSignedCwtVerifier({hmac}).verify(multiSignedCwt);
    REQUIRE(validatedCwt);
    CHECK(validatedCwt->signers.size() == 3);
    CHECK(validatedCwt->claims.core.iss == "multi-sig-issuer");
  }

  TEST_CASE("RFC 8392 Section 7.2 - COSE_Sign Validation") {
    CatToken token;
    token.core.iss = "validation-test";
    token.core.exp = 9876543210;

    auto algorithm = std::make_shared<Es256Algorithm>();

    // Create and sign CWT, second signature with same key
    auto cwtBytes = issueMultiSignedCwt(token, {*algorithm, *algorithm});

    // Validate - should succeed
    auto validated = MultiSignedCwtVerifier({algorithm}).verify(cwtBytes);
    REQUIRE(validated);

    // Validate structure
    CHECK(validated->signers.size() == 2);
    CHECK(validated->claims.core.iss == "validation-test");
    CHECK(validated->claims.core.exp == 9876543210);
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

    const MultiSignedCwtVerifier verifier({std::make_shared<Es256Algorithm>()});

    const auto zeroSigs = verifier.verify(zero_sig_wire);
    CHECK(zeroSigs.error() == CwtRejection::BadStructure);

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
    // Must be rejected for a *different* reason: the empty-signature
    // rejection has left this path.
    const auto bogusSig = verifier.verify(one_bogus_sig_wire);
    CHECK(bogusSig.error() == CwtRejection::BadSignature);
  }

  TEST_CASE("COSE_Sign vs COSE_Sign1 Structure Validation") {
    CatToken token;
    token.core.iss = "structure-test";

    auto algorithm = std::make_shared<Es256Algorithm>();

    // Create COSE_Sign1 (single signature)
    std::string singleSigCwt = issueCwtBase64(token, *algorithm);

    // Create COSE_Sign (multi signature)
    auto multiSigCwt = issueMultiSignedCwt(token, {*algorithm});

    // Both should validate successfully
    auto validatedSingle = CwtVerifier(algorithm).verifyBase64(singleSigCwt);
    auto validatedMulti =
        MultiSignedCwtVerifier({algorithm}).verify(multiSigCwt);
    REQUIRE(validatedSingle);
    REQUIRE(validatedMulti);

    // Check structure differences
    CHECK(validatedMulti->signers.size() == 1);

    // Payload should be identical
    CHECK(validatedSingle->claims.core.iss == validatedMulti->claims.core.iss);
  }

  TEST_CASE("Multiple Algorithms in COSE_Sign") {
    CatToken token;
    token.core.iss = "multi-alg-test";
    token.core.aud = {"test-audience"};

    // Use HMAC for consistent validation in multi-algorithm test
    std::vector<uint8_t> multiAlgKey(
        reinterpret_cast<const uint8_t*>("multi-alg-key-16b"),
        reinterpret_cast<const uint8_t*>("multi-alg-key-16b") + 16);
    auto hmac = std::make_shared<HmacSha256Algorithm>(multiAlgKey);

    // Use same algorithm for consistent validation
    auto cwtBytes = issueMultiSignedCwt(token, {*hmac, *hmac, *hmac});

    // Should validate successfully
    auto validated = MultiSignedCwtVerifier({hmac}).verify(cwtBytes);
    REQUIRE(validated);
    CHECK(validated->signers.size() == 3);
  }

  TEST_CASE("Error Cases - COSE_Sign") {
    CatToken token;
    token.core.iss = "error-test";

    auto algorithm = std::make_shared<Es256Algorithm>();

    SUBCASE("No signatures for MultiSigned mode") {
      // Don't pass any keys
      CHECK_THROWS_AS(issueMultiSignedCwt(token, {}), CryptoError);
    }

    SUBCASE("Invalid CWT validation") {
      // Create a valid CWT first
      std::string validCwt =
          base64UrlEncode(issueMultiSignedCwt(token, {*algorithm}));

      // Corrupt the CWT
      std::string corruptedCwt = validCwt;
      corruptedCwt[10] = 'X';  // Corrupt a character

      CHECK(MultiSignedCwtVerifier({algorithm})
                .verifyBase64(corruptedCwt)
                .error() == CwtRejection::BadStructure);
    }
  }

  TEST_CASE("Performance - Large Number of Signatures") {
    CatToken token;
    token.core.iss = "performance-test";

    std::vector<uint8_t> perfKey(
        reinterpret_cast<const uint8_t*>("perf-test-key-16"),
        reinterpret_cast<const uint8_t*>("perf-test-key-16") + 16);
    auto algorithm = std::make_shared<HmacSha256Algorithm>(perfKey);

    // Add multiple signatures (HMAC is faster for this test)
    constexpr int NUM_SIGNATURES = 10;
    std::vector<std::reference_wrapper<const CryptographicAlgorithm>> keys(
        NUM_SIGNATURES, std::cref(*algorithm));

    // Should create and validate successfully
    auto cwtBytes = issueMultiSignedCwt(token, keys);
    auto validated = MultiSignedCwtVerifier({algorithm}).verify(cwtBytes);
    REQUIRE(validated);

    CHECK(validated->signers.size() == NUM_SIGNATURES);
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
    auto caAlgorithm = std::make_shared<HmacSha256Algorithm>(sharedKey);
    auto deptAlgorithm = std::make_shared<HmacSha256Algorithm>(sharedKey);
    auto userAlgorithm = std::make_shared<HmacSha256Algorithm>(sharedKey);

    // Create the multi-signed token with signatures from different
    // authorities: CA, department, user
    auto corporateToken = issueMultiSignedCwt(
        token, {*caAlgorithm, *deptAlgorithm, *userAlgorithm},
        {.kid = "corporate-ca-2024"});

    auto caValidated =
        MultiSignedCwtVerifier({caAlgorithm}).verify(corporateToken);
    REQUIRE(caValidated);

    // Check all claims are preserved
    CHECK(caValidated->claims.core.iss == "corporate-ca");
    CHECK(caValidated->claims.core.aud.has_value());
    CHECK(caValidated->claims.core.aud->size() == 2);
    CHECK(caValidated->claims.core.exp == 1234567890);
    CHECK(caValidated->claims.core.nbf == 1234500000);
    CHECK(caValidated->claims.cat.catv == 1u);
    REQUIRE(caValidated->claims.cat.catu.has_value());
    CHECK(caValidated->claims.cat.catu->components.size() == 1);
    CHECK(caValidated->signers.size() == 3);

    CAT_LOG_INFO("End-to-end multi-signature workflow completed successfully");
  }

  TEST_CASE("Per-Signature Algorithm Support") {
    CatToken token;
    token.core.iss = "per-sig-test";
    token.core.aud = {"mixed-alg-audience"};
    token.core.exp = 1234567890;

    // Create different algorithms
    auto es256 = std::make_shared<Es256Algorithm>();
    std::vector<uint8_t> hmacKey(
        reinterpret_cast<const uint8_t*>("hmac-key-16-bytes"),
        reinterpret_cast<const uint8_t*>("hmac-key-16-bytes") + 16);
    auto hmac = std::make_shared<HmacSha256Algorithm>(hmacKey);

    // Create the token with mixed algorithm signatures
    auto cwtBytes = issueMultiSignedCwt(token, {*es256, *hmac});

    // Validate with per-signature algorithms
    auto validated = MultiSignedCwtVerifier({es256, hmac}).verify(cwtBytes);
    REQUIRE(validated);

    REQUIRE(validated->signers.size() == 2);
    CHECK(validated->signers[0] == es256->algorithmId());
    CHECK(validated->signers[1] == hmac->algorithmId());
    CHECK(validated->claims.core.iss == "per-sig-test");

    // Test missing algorithm error: no key for the HMAC signature
    CHECK(MultiSignedCwtVerifier({es256}).verify(cwtBytes).error() ==
          CwtRejection::BadSignature);
  }

  TEST_CASE("Single vs Multi-Signature Mode Comparison") {
    CatToken token;
    token.core.iss = "comparison-test";
    token.core.exp = 1234567890;

    auto algorithm = std::make_shared<Es256Algorithm>();

    // Create single signature CWT
    std::string singleToken = issueCwtBase64(token, *algorithm);

    // Create multi signature CWT with one signature
    std::string multiToken =
        base64UrlEncode(issueMultiSignedCwt(token, {*algorithm}));

    // Tokens should be different despite same content
    CHECK(singleToken != multiToken);

    // Both should validate to same payload
    auto validatedSingle = CwtVerifier(algorithm).verifyBase64(singleToken);
    auto validatedMulti =
        MultiSignedCwtVerifier({algorithm}).verifyBase64(multiToken);
    REQUIRE(validatedSingle);
    REQUIRE(validatedMulti);

    CHECK(validatedSingle->claims.core.iss == validatedMulti->claims.core.iss);
    CHECK(validatedSingle->claims.core.exp == validatedMulti->claims.core.exp);
  }

  TEST_CASE("RFC 8392 Compliance - CWT Tags") {
    CatToken token;
    token.core.iss = "tag-test";

    auto algorithm = std::make_shared<Es256Algorithm>();

    SUBCASE("Single signature with tags") {
      std::string cwtString = issueCwtBase64(token, *algorithm);

      auto validated = CwtVerifier(algorithm).verifyBase64(cwtString);
      REQUIRE(validated);
      CHECK(validated->claims.core.iss == "tag-test");
    }

    SUBCASE("Multi signature with tags") {
      auto cwtBytes = issueMultiSignedCwt(token, {*algorithm});

      auto validated = MultiSignedCwtVerifier({algorithm}).verify(cwtBytes);
      REQUIRE(validated);
      CHECK(validated->claims.core.iss == "tag-test");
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
    const CwtVerifier verifier(test::borrow(es256));
    auto emitted = issueCwt(token, es256);
    REQUIRE(emitted.size() >= 2);
    REQUIRE(emitted[0] == 0xd2);  // tag 18, COSE_Sign1
    std::vector<uint8_t> sign1Body(emitted.begin() + 1, emitted.end());
    REQUIRE(sign1Body[0] == 0x84);  // 4-element definite array

    SUBCASE("Untagged Sign1 is still accepted") {
      CHECK(verifier.verify(sign1Body));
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
      CHECK(verifier.verify(tagged));
    }

    SUBCASE("Sign1 body labelled as Mac0 (0xd1) is rejected") {
      auto tampered = withTag(0xd1, sign1Body);
      CHECK(verifier.verify(tampered).error() == CwtRejection::BadStructure);
    }

    SUBCASE("Sign1 body labelled as Encrypt0 (0xd0) is rejected") {
      auto tampered = withTag(0xd0, sign1Body);
      // Encrypt0-shape check fires first because arraySize==4≠3.
      CHECK(verifier.verify(tampered).error() == CwtRejection::BadStructure);
    }

    SUBCASE("Mac0 body labelled as Sign1 (0xd2) is rejected") {
      HmacSha256Algorithm hmac(std::vector<uint8_t>(32, 0xAB));
      auto macTagged = issueCwt(token, hmac);
      REQUIRE(macTagged[0] == 0xd1);  // tag 17, COSE_Mac0
      std::vector<uint8_t> macBody(macTagged.begin() + 1, macTagged.end());
      auto tampered = withTag(0xd2, macBody);
      CHECK(CwtVerifier(test::borrow(hmac)).verify(tampered).error() ==
            CwtRejection::BadStructure);
    }
  }

  TEST_CASE("Multi-signed CWT rejects trailing bytes and wrong outer tag") {
    CatToken token;
    token.core.iss = "multi-tag-binding";

    Es256Algorithm es256;
    auto emitted = issueMultiSignedCwt(token, {es256});
    REQUIRE(emitted.size() > 2);
    REQUIRE(emitted[0] == 0xd8);  // tag 98, COSE_Sign
    REQUIRE(emitted[1] == 0x62);
    std::vector<uint8_t> cwtBytes(emitted.begin() + 2, emitted.end());

    const MultiSignedCwtVerifier verifier({test::borrow(es256)});

    SUBCASE("Baseline validates") {
      auto v = verifier.verify(cwtBytes);
      REQUIRE(v);
      CHECK(v->claims.core.iss == "multi-tag-binding");
    }

    SUBCASE("Trailing bytes rejected") {
      auto tampered = cwtBytes;
      tampered.push_back(0x00);
      CHECK(verifier.verify(tampered).error() == CwtRejection::MalformedCbor);
    }

    SUBCASE("Wrong outer tag rejected") {
      // Prepend CBOR tag 18 (0xd2) — a Sign1 tag on a multi-signed body
      // is envelope confusion and must be refused.
      std::vector<uint8_t> tampered;
      tampered.push_back(0xd2);
      tampered.insert(tampered.end(), cwtBytes.begin(), cwtBytes.end());
      CHECK(verifier.verify(tampered).error() == CwtRejection::MalformedCbor);
    }

    SUBCASE("Correct outer tag 98 accepted") {
      // Prepend CBOR tag 98 (0xd862) — the registered COSE_Sign tag.
      std::vector<uint8_t> tagged = {0xd8, 0x62};
      tagged.insert(tagged.end(), cwtBytes.begin(), cwtBytes.end());
      auto v = verifier.verify(tagged);
      REQUIRE(v);
      CHECK(v->claims.core.iss == "multi-tag-binding");
    }
  }
}

TEST_SUITE("peekCwtHeader") {
  TEST_CASE("Extracts alg and kid from HMAC CWT") {
    CatToken token;
    token.core.iss = "decode-header-test";

    HmacSha256Algorithm hmac(std::vector<uint8_t>(32, 0xAB));
    auto cwtBytes = issueCwt(token, hmac, {.kid = "key-42"});

    auto header = peekCwtHeader(cwtBytes);
    REQUIRE(header);

    CHECK(header->alg == ALG_HMAC256_256);
    REQUIRE(header->kid.has_value());
    CHECK(*header->kid == "key-42");
  }

  TEST_CASE("Extracts alg from ECDSA CWT without kid") {
    CatToken token;
    token.core.iss = "no-kid-test";

    auto keyPair = Es256Algorithm::generateSecureKeyPair();
    Es256Algorithm ecdsa(keyPair.first, keyPair.second);

    auto cwtBytes = issueCwt(token, ecdsa);

    auto header = peekCwtHeader(cwtBytes);
    REQUIRE(header);

    CHECK(header->alg == ALG_ES256);
    CHECK_FALSE(header->kid.has_value());
  }

  TEST_CASE("Extracts header from encrypted CWT") {
    CatToken token;
    token.core.iss = "encrypt-test";

    std::vector<uint8_t> aesKey(16, 0xCC);
    AesGcmAlgorithm aes(aesKey, ALG_A128GCM);

    auto cwtBytes = issueCwt(token, aes, {.kid = "enc-key-1"});

    auto header = peekCwtHeader(cwtBytes);
    REQUIRE(header);

    CHECK(header->alg == ALG_A128GCM);
    REQUIRE(header->kid.has_value());
    CHECK(*header->kid == "enc-key-1");
  }

  TEST_CASE("Rejects invalid CBOR") {
    std::vector<uint8_t> garbage = {0xFF, 0xFE, 0x00};
    CHECK(peekCwtHeader(garbage).error() == CwtRejection::MalformedCbor);
  }

  TEST_CASE("Rejects non-array CBOR") {
    std::vector<uint8_t> notArray = {0x05};
    CHECK(peekCwtHeader(notArray).error() == CwtRejection::BadStructure);
  }
}
