/**
 * @file parse_limits.cpp
 * @brief End-to-end coverage for CTA-5007-B parse-boundary hardening.
 *
 * strict_cbor.cpp exercises loadStrict directly. These cases pin the
 * higher-level effect: the CWT and DPoP decoders reject the same classes
 * of malformed input (trailing bytes, duplicate keys, indefinite-length
 * forms, unrecognised tags in the protected header).
 */

#include "catapult/internal/parse_limits.hpp"

#include <cbor.h>
#include <doctest/doctest.h>

#include <algorithm>
#include <memory>
#include <span>
#include <vector>

#include "catapult/base64.hpp"
#include "catapult/crypto.hpp"
#include "catapult/cwt.hpp"
#include "catapult/dpop.hpp"
#include "catapult/error.hpp"
#include "catapult/key_resolver.hpp"
#include "catapult/parse_limits.hpp"
#include "catapult/uri.hpp"

using namespace catapult;

namespace {

std::vector<uint8_t> buildTaggedCoseSign1(std::vector<uint8_t> protHdr,
                                          std::vector<uint8_t> payload,
                                          std::vector<uint8_t> signature) {
  std::vector<uint8_t> out;
  // Tag 18 (COSE_Sign1), shortest head
  out.push_back(0xd2);
  // 4-element array
  out.push_back(0x84);

  auto pushBstr = [&](const std::vector<uint8_t>& b) {
    if (b.size() <= 23) {
      out.push_back(static_cast<uint8_t>(0x40 | b.size()));
    } else {
      out.push_back(0x58);
      out.push_back(static_cast<uint8_t>(b.size()));
    }
    out.insert(out.end(), b.begin(), b.end());
  };

  pushBstr(protHdr);
  out.push_back(0xa0);  // empty unprotected map
  pushBstr(payload);
  pushBstr(signature);
  return out;
}

// Signs like a post-quantum scheme would, as far as sizes go: a signature
// of an ML-DSA parameter set's size (FIPS 204) built by repeating an HMAC
// tag. It reports PS256's COSE id so the token takes the COSE_Sign1 path.
// Test only; it has none of ML-DSA's security.
template <size_t SignatureBytes>
class PqcSizedAlgorithm final : public CryptographicAlgorithm {
 public:
  static constexpr size_t kSignatureBytes = SignatureBytes;
  int64_t algorithmId() const override { return ALG_PS256; }

 protected:
  std::vector<uint8_t> signImpl(std::span<const uint8_t> data) const override {
    const auto tag = mac_.sign(data);
    std::vector<uint8_t> sig(kSignatureBytes);
    for (size_t i = 0; i < sig.size(); ++i) sig[i] = tag[i % tag.size()];
    return sig;
  }
  bool verifyImpl(std::span<const uint8_t> data,
                  std::span<const uint8_t> signature) const override {
    const auto expected = signImpl(data);
    return std::equal(expected.begin(), expected.end(), signature.begin(),
                      signature.end());
  }

 private:
  HmacSha256Algorithm mac_{std::vector<uint8_t>(32, 0x42)};
};

using Mldsa65SizedAlgorithm = PqcSizedAlgorithm<3309>;
using Mldsa87SizedAlgorithm = PqcSizedAlgorithm<4627>;

// The widest limits validateParseLimits accepts in this build.
ParseLimits ceilingLimits() {
  ParseLimits widest = ParseLimits::defaults();
  widest.max_encoded_token_bytes = kAbsoluteMaxEncodedTokenBytes;
  widest.max_decoded_cbor_bytes = kAbsoluteMaxDecodedCborBytes;
  return widest;
}

// A token signed with `Algorithm` is over the CTA-5007-B defaults in both
// build modes. Without CATAPULT_PQC_TOKEN_LIMITS no ParseLimits can admit
// it; with it, a caller that raises ParseLimits to the ceiling can.
template <typename Algorithm>
void checkPqcSizedToken() {
  auto pq = std::make_shared<Algorithm>();
  const auto token = issueCwt(CatToken().withIssuer("issuer"), *pq);
  const auto encoded = base64UrlEncode(token);
  CHECK(token.front() == 0xd2);  // COSE_Sign1
  CHECK(token.size() > Algorithm::kSignatureBytes);
  CHECK(token.size() > ParseLimits::defaults().max_decoded_cbor_bytes);
  CHECK(encoded.size() > ParseLimits::defaults().max_encoded_token_bytes);

  // Default limits reject it whatever the build mode.
  CHECK(CwtVerifier(pq).verify(token).error() == CwtRejection::TooLarge);
  CHECK(CwtVerifier(pq).verifyBase64(encoded).error() ==
        CwtRejection::TooLarge);

  const ParseLimits widest = ceilingLimits();
  if constexpr (kPqcTokenLimits) {
    CHECK(token.size() <= kAbsoluteMaxDecodedCborBytes);
    CHECK(encoded.size() <= kAbsoluteMaxEncodedTokenBytes);
    const auto raw = CwtVerifier(pq, widest).verify(token);
    REQUIRE(raw);
    CHECK(raw->claims.core.iss == "issuer");
    CHECK(CwtVerifier(pq, widest).verifyBase64(encoded));
    CHECK(peekCwtHeader(token, widest));
  } else {
    CHECK(token.size() > kAbsoluteMaxDecodedCborBytes);
    CHECK(CwtVerifier(pq, widest).verify(token).error() ==
          CwtRejection::TooLarge);
    CHECK(CwtVerifier(pq, widest).verifyBase64(encoded).error() ==
          CwtRejection::TooLarge);
  }
}

std::vector<uint8_t> smallMacToken(const HmacSha256Algorithm& key) {
  return issueCwt(CatToken().withIssuer("issuer"), key);
}

}  // namespace

TEST_SUITE("CTA-5007-B parse boundary hardening") {
  TEST_CASE("peekCwtHeader rejects trailing bytes on the COSE root") {
    // Minimal untagged Sign1: [h'', {}, h'', h'']  → 0x84 0x40 0xa0 0x40 0x40
    std::vector<uint8_t> good = {0x84, 0x40, 0xa0, 0x40, 0x40};
    // Append a spurious second CBOR item to trigger the trailing-byte
    // rejection path.
    std::vector<uint8_t> withTrailer = good;
    withTrailer.push_back(0x01);
    CHECK(peekCwtHeader(withTrailer).error() == CwtRejection::MalformedCbor);
  }

  TEST_CASE("peekCwtHeader rejects a COSE input exceeding the size cap") {
    std::vector<uint8_t> oversized(catapult::internal::kMaxDecodedCborBytes + 1,
                                   0x00);
    CHECK(peekCwtHeader(oversized).error() == CwtRejection::TooLarge);
  }

  TEST_CASE("peekCwtHeader rejects protected header with duplicate keys") {
    // Protected header map contains alg=ES256 twice: {1: -7, 1: -7}
    std::vector<uint8_t> dupHdr = {0xa2, 0x01, 0x26, 0x01, 0x26};
    auto cose = buildTaggedCoseSign1(dupHdr, /*payload=*/{}, /*sig=*/{});
    CHECK(peekCwtHeader(cose).error() == CwtRejection::BadStructure);
  }

  TEST_CASE(
      "peekCwtHeader rejects protected header with indefinite-length map") {
    // 0xbf ... 0xff would be an indefinite-length map; strict parse rejects.
    std::vector<uint8_t> indefHdr = {0xbf, 0x01, 0x26, 0xff};
    auto cose = buildTaggedCoseSign1(indefHdr, {}, {});
    CHECK(peekCwtHeader(cose).error() == CwtRejection::BadStructure);
  }

  TEST_CASE(
      "UriMatcher surfaces regex compile failures instead of silently"
      " accepting the claim") {
    UriMatcher matcher;
    UriPattern bad{UriPatternType::Regex, "([unclosed"};
    CHECK_THROWS_AS(matcher.addPattern(bad), InvalidClaimValueError);
  }

  TEST_CASE("UriMatcher rejects oversized regex patterns") {
    UriMatcher matcher;
    UriPattern huge{
        UriPatternType::Regex,
        std::string(catapult::internal::kMaxRegexPatternLength + 1, 'a')};
    CHECK_THROWS_AS(matcher.addPattern(huge), InvalidClaimValueError);
  }
}

TEST_SUITE("Public ParseLimits configuration") {
  TEST_CASE("Defaults pass validation") {
    // The shipped defaults are the CTA-5007-B recommendation; they must
    // always be accepted, otherwise every caller who does not override
    // would be blocked at construction.
    CHECK_NOTHROW(validateParseLimits(ParseLimits::defaults()));
  }

  TEST_CASE("Zero on any field is rejected as disabling the check") {
    ParseLimits limits = ParseLimits::defaults();
    limits.max_encoded_token_bytes = 0;
    CHECK_THROWS_AS(validateParseLimits(limits), InvalidParseLimitsError);
  }

  TEST_CASE("Values above the compiled ceiling are rejected") {
    // Loosening the ceiling is not a supported operation — the ceiling
    // is what the fuzz corpus is anchored against. Callers may only
    // tighten below it.
    ParseLimits limits = ParseLimits::defaults();
    limits.max_encoded_token_bytes = kAbsoluteMaxEncodedTokenBytes + 1;
    CHECK_THROWS_AS(validateParseLimits(limits), InvalidParseLimitsError);
  }

  TEST_CASE("Tightening below the default is accepted") {
    // A relay whose transport layer caps token bytes tighter than 4 KiB
    // can legitimately narrow the parse ceiling. Enforcement propagates
    // through the public CWT overload.
    ParseLimits tight = ParseLimits::defaults();
    tight.max_encoded_token_bytes = 100;
    CHECK_NOTHROW(validateParseLimits(tight));
  }

  TEST_CASE(
      "verifyBase64 with a tightened ParseLimits rejects oversized "
      "input the default overload would have accepted") {
    // Build an encoded input larger than the tightened cap but smaller
    // than the default cap. The overload MUST honour the caller.
    ParseLimits tight = ParseLimits::defaults();
    tight.max_encoded_token_bytes = 32;
    // A 40-char base64 string; content does not need to be valid CBOR
    // because the size check fires first.
    std::string oversize(40, 'A');
    auto hmac =
        std::make_shared<HmacSha256Algorithm>(std::vector<uint8_t>(32, 0x00));
    CHECK(CwtVerifier(hmac, tight).verifyBase64(oversize).error() ==
          CwtRejection::TooLarge);
  }

  TEST_CASE(
      "CwtVerifier with an invalid ParseLimits reports it as a "
      "configuration error at construction") {
    ParseLimits bad = ParseLimits::defaults();
    bad.max_encoded_token_bytes = 0;
    auto hmac =
        std::make_shared<HmacSha256Algorithm>(std::vector<uint8_t>(32, 0x00));
    CHECK_THROWS_AS(CwtVerifier(hmac, bad), InvalidParseLimitsError);
  }

  TEST_CASE("The raw-bytes verify honours tightened limits") {
    auto hmac =
        std::make_shared<HmacSha256Algorithm>(std::vector<uint8_t>(32, 0x07));
    const auto token = smallMacToken(*hmac);
    ParseLimits exact = ParseLimits::defaults();
    exact.max_decoded_cbor_bytes = token.size();
    ParseLimits tight = exact;
    tight.max_decoded_cbor_bytes = token.size() - 1;

    CHECK(CwtVerifier(hmac).verify(token));
    CHECK(CwtVerifier(hmac, exact).verify(token));
    CHECK(CwtVerifier(hmac, tight).verify(token).error() ==
          CwtRejection::TooLarge);
    CHECK(peekCwtHeader(token, exact));
    CHECK(peekCwtHeader(token, tight).error() == CwtRejection::TooLarge);

    auto resolver = std::make_shared<StaticKeyResolver>();
    resolver->add(
        "", ALG_HMAC256_256,
        std::make_shared<HmacSha256Algorithm>(std::vector<uint8_t>(32, 0x07)));
    CHECK(CwtVerifier(resolver, exact).verify(token));
    CHECK(CwtVerifier(resolver, tight).verify(token).error() ==
          CwtRejection::TooLarge);

    ParseLimits shallow = ParseLimits::defaults();
    shallow.max_cbor_depth = 1;  // the COSE array holds a map
    CHECK(CwtVerifier(hmac, shallow).verify(token).error() ==
          CwtRejection::MalformedCbor);
  }

  TEST_CASE("Verifiers and peekCwtHeader refuse limits above the ceiling") {
    auto hmac =
        std::make_shared<HmacSha256Algorithm>(std::vector<uint8_t>(32, 0x07));
    const auto token = smallMacToken(*hmac);
    ParseLimits loose = ParseLimits::defaults();
    loose.max_decoded_cbor_bytes = kAbsoluteMaxDecodedCborBytes + 1;
    CHECK_THROWS_AS(CwtVerifier(hmac, loose), InvalidParseLimitsError);
    CHECK_THROWS_AS(
        MultiSignedCwtVerifier({std::make_shared<Es256Algorithm>()},
                               MultiSignaturePolicy::RequireAll, loose),
        InvalidParseLimitsError);
    CHECK_THROWS_AS((void)peekCwtHeader(token, loose), InvalidParseLimitsError);
  }

  TEST_CASE("The defaults are the CTA-5007-B values in every build mode") {
    // CATAPULT_PQC_TOKEN_LIMITS raises the ceilings only; a deployment
    // opts in to larger tokens through ParseLimits.
    static_assert(ParseLimits::defaults().max_encoded_token_bytes == 4096);
    static_assert(ParseLimits::defaults().max_decoded_cbor_bytes == 3200);
    static_assert(kAbsoluteMaxEncodedTokenBytes ==
                  (kPqcTokenLimits ? 8192 : 4096));
    static_assert(kAbsoluteMaxDecodedCborBytes ==
                  (kPqcTokenLimits ? 6144 : 3200));
    CHECK_NOTHROW(validateParseLimits(ceilingLimits()));
  }

  TEST_CASE("A token with an ML-DSA-65-sized signature needs the PQC limits") {
    // docs/pqc-readiness.md: a 3,309-byte signature plus a small claim set
    // is over the 3,200-byte default. Only a CATAPULT_PQC_TOKEN_LIMITS
    // build lets a caller raise ParseLimits far enough to admit it.
    checkPqcSizedToken<Mldsa65SizedAlgorithm>();
  }

  TEST_CASE("A token with an ML-DSA-87-sized signature needs the PQC limits") {
    // A 4,627-byte signature: about 4.6 KB raw and 6.2 KB base64url here,
    // inside the PQC ceilings of 6,144 and 8,192 bytes.
    checkPqcSizedToken<Mldsa87SizedAlgorithm>();
  }
}
