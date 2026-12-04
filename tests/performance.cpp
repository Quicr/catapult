/**
 * @file performance.cpp
 * @brief Performance tests for high-scale token validation (100K+ operations)
 */

#include <catch2/catch_test_macros.hpp>
#include <catch2/benchmark/catch_benchmark.hpp>
#include "catapult/catapult_minimal.hpp"
#include "catapult/moqt_claims.hpp"
#include "catapult/dpop.hpp"
#include <chrono>
#include <vector>
#include <numeric>

using namespace catapult;

namespace {

struct TestFixture {
    SecureVector<uint8_t> hmac_key;
    SecureVector<uint8_t> es256_private;
    std::vector<uint8_t> es256_public;
    std::string hmac_token;
    std::string es256_token;
    CatToken base_token;

    TestFixture() {
        hmac_key = HmacSha256Algorithm::generateSecureKey();
        auto [priv, pub] = Es256Algorithm::generateSecureKeyPair();
        es256_private = std::move(priv);
        es256_public = std::move(pub);

        base_token = CatToken::builder()
            .issuer("perf-test.example.com")
            .audience("relay.example.com")
            .expiresIn(std::chrono::hours{1})
            .build();

        MoqtClaims moqt;
        std::vector<int> actions = {moqt_actions::PUBLISH, moqt_actions::SUBSCRIBE};
        moqt.addScope(actions);
        base_token.extended.setMoqtClaims(std::move(moqt));

        HmacSha256Algorithm hmac(hmac_key);
        Cwt hmac_cwt(ALG_HMAC256_256, base_token);
        hmac_token = hmac_cwt.createCwtBase64(CwtMode::MACed, hmac);

        Es256Algorithm es256(es256_private, es256_public);
        Cwt es256_cwt(ALG_ES256, base_token);
        es256_token = es256_cwt.createCwtBase64(CwtMode::Signed, es256);
    }
};

}  // namespace

TEST_CASE("HMAC token validation throughput", "[performance][hmac]") {
    TestFixture fixture;
    HmacSha256Algorithm hmac(fixture.hmac_key);

    constexpr size_t iterations = 100000;
    size_t successful = 0;

    auto start = std::chrono::high_resolution_clock::now();

    for (size_t i = 0; i < iterations; ++i) {
        try {
            auto validated = Cwt::validateCwtBase64(fixture.hmac_token, hmac);
            if (validated.payload.core.iss.has_value()) {
                ++successful;
            }
        } catch (...) {
        }
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    double ops_per_sec = (iterations * 1000.0) / duration_ms;

    INFO("HMAC validations: " << iterations);
    INFO("Duration: " << duration_ms << " ms");
    INFO("Throughput: " << ops_per_sec << " ops/sec");
    INFO("Successful: " << successful);

    REQUIRE(successful == iterations);
    REQUIRE(ops_per_sec > 10000);  // Expect >10K ops/sec for HMAC
}

TEST_CASE("ES256 token validation throughput", "[performance][es256]") {
    TestFixture fixture;
    Es256Algorithm verifier(fixture.es256_public);

    constexpr size_t iterations = 10000;  // Fewer iterations for asymmetric
    size_t successful = 0;

    auto start = std::chrono::high_resolution_clock::now();

    for (size_t i = 0; i < iterations; ++i) {
        try {
            auto validated = Cwt::validateCwtBase64(fixture.es256_token, verifier);
            if (validated.payload.core.iss.has_value()) {
                ++successful;
            }
        } catch (...) {
        }
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    double ops_per_sec = (iterations * 1000.0) / duration_ms;

    INFO("ES256 validations: " << iterations);
    INFO("Duration: " << duration_ms << " ms");
    INFO("Throughput: " << ops_per_sec << " ops/sec");
    INFO("Successful: " << successful);

    REQUIRE(successful == iterations);
    REQUIRE(ops_per_sec > 500);  // Expect >500 ops/sec for ES256
}

TEST_CASE("MOQT authorization check throughput", "[performance][moqt]") {
    MoqtClaims moqt;
    std::vector<int> pub = {moqt_actions::PUBLISH};
    std::vector<int> sub = {moqt_actions::SUBSCRIBE};
    std::vector<int> fetch = {moqt_actions::FETCH};
    moqt.addScope(pub, MoqtNamespaceMatch::exactly({"live"}));
    moqt.addScope(sub, MoqtNamespaceMatch({MoqtBinaryMatch::prefix("")}, false),
                  MoqtBinaryMatch::prefix("public-"));
    moqt.addScope(fetch, MoqtNamespaceMatch({MoqtBinaryMatch::prefix("vod-")}, false));

    MoqtTrackNamespace live{"live"};
    MoqtTrackNamespace any_ns{"any-ns"};
    std::vector<std::string> tracks;
    for (int t = 0; t < 100; ++t) tracks.push_back("track-" + std::to_string(t));

    constexpr size_t iterations = 1000000;
    size_t authorized = 0;

    auto start = std::chrono::high_resolution_clock::now();

    for (size_t i = 0; i < iterations; ++i) {
        if (moqt.isAuthorized(moqt_actions::PUBLISH, live.view(),
                              moqtBytes(tracks[i % 100]))) {
            ++authorized;
        }
        if (moqt.isAuthorized(moqt_actions::SUBSCRIBE, any_ns.view(),
                              moqtBytes("public-track"))) {
            ++authorized;
        }
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    double ops_per_sec = (iterations * 2 * 1000.0) / duration_ms;

    INFO("MOQT auth checks: " << iterations * 2);
    INFO("Duration: " << duration_ms << " ms");
    INFO("Throughput: " << ops_per_sec << " ops/sec");

    REQUIRE(authorized == iterations * 2);
    REQUIRE(ops_per_sec > 1000000);  // Expect >1M ops/sec for in-memory checks
}

namespace {

struct DpopRequest {
    MoqtTrackNamespace ns{"ns"};
    std::string track = "track";
    MoqtRequest view() const {
        return {moqt_actions::PUBLISH, ns.view(), moqtBytes(track)};
    }
};

double opsPerSec(size_t n, std::chrono::high_resolution_clock::time_point start) {
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::high_resolution_clock::now() - start)
                  .count();
    return (n * 1000.0) / static_cast<double>(ms > 0 ? ms : 1);
}

}  // namespace

TEST_CASE("DPoP proof generation throughput", "[performance][dpop]") {
    auto signer = DpopProofSigner::generate(ALG_ES256);
    DpopRequest req;
    const std::vector<uint8_t> token = {1, 2, 3, 4};

    constexpr size_t iterations = 10000;
    size_t generated = 0;
    auto start = std::chrono::high_resolution_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        if (!signer.createProof(req.view(), token).empty()) ++generated;
    }
    double ops = opsPerSec(iterations, start);
    INFO("Throughput: " << ops << " ops/sec");
    REQUIRE(generated == iterations);
    REQUIRE(ops > 500);
}

TEST_CASE("DPoP proof validation throughput", "[performance][dpop]") {
    auto signer = DpopProofSigner::generate(ALG_ES256);
    DpopRequest req;
    const std::vector<uint8_t> token = {1, 2, 3, 4};
    CatConfirmation cnf;
    auto ckt = signer.ckt();
    cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());

    constexpr size_t iterations = 10000;
    std::vector<std::vector<uint8_t>> proofs;
    proofs.reserve(iterations);
    for (size_t i = 0; i < iterations; ++i) {
        proofs.push_back(signer.createProof(req.view(), token));
    }

    // Throughput from a single key: disable the per-key rate limit.
    DpopValidatorConfig unlimited;
    unlimited.per_key_proofs_per_second = 0;
    DpopProofValidator validator(unlimited);
    size_t valid = 0;
    auto start = std::chrono::high_resolution_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        if (validator.validate(proofs[i], token, cnf, std::nullopt, req.view()) ==
            DpopError::Ok) {
            ++valid;
        }
    }
    double ops = opsPerSec(iterations, start);
    INFO("Throughput: " << ops << " ops/sec");
    REQUIRE(valid == iterations);
    REQUIRE(ops > 500);
}

TEST_CASE("Token creation throughput", "[performance][creation]") {
    auto [priv, pub] = Es256Algorithm::generateSecureKeyPair();
    Es256Algorithm signer(priv, pub);

    constexpr size_t iterations = 10000;
    size_t created = 0;

    auto start = std::chrono::high_resolution_clock::now();

    for (size_t i = 0; i < iterations; ++i) {
        auto token = CatToken::builder()
            .issuer("test.example.com")
            .audience("client.example.com")
            .expiresIn(std::chrono::hours{1})
            .build();

        Cwt cwt(ALG_ES256, token);
        auto encoded = cwt.createCwtBase64(CwtMode::Signed, signer);
        if (!encoded.empty()) {
            ++created;
        }
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    double ops_per_sec = (iterations * 1000.0) / duration_ms;

    INFO("Tokens created: " << iterations);
    INFO("Duration: " << duration_ms << " ms");
    INFO("Throughput: " << ops_per_sec << " ops/sec");

    REQUIRE(created == iterations);
    REQUIRE(ops_per_sec > 500);  // Expect >500 ops/sec
}

namespace {

struct E2eSetup {
    std::vector<uint8_t> auth_pub;
    std::unique_ptr<Es256Algorithm> auth_verifier;
    DpopProofSigner client = DpopProofSigner::generate(ALG_ES256);
    std::vector<uint8_t> token_bytes;
    DpopRequest req;

    E2eSetup() {
        auto [priv, pub] = Es256Algorithm::generateSecureKeyPair();
        auth_pub = pub;
        Es256Algorithm signer(priv, pub);
        auth_verifier = std::make_unique<Es256Algorithm>(auth_pub);

        auto token = CatToken::builder()
            .issuer("auth.example.com")
            .audience("relay.example.com")
            .expiresIn(std::chrono::hours{1})
            .build();
        CatConfirmation cnf;
        auto ckt = client.ckt();
        cnf.ckt = std::vector<uint8_t>(ckt.begin(), ckt.end());
        token.dpop.cnf = std::move(cnf);
        token.withMoqtScope(std::vector<int>{moqt_actions::PUBLISH},
                            MoqtNamespaceMatch::exactly({"ns"}));
        Cwt cwt(ALG_ES256, token);
        token_bytes = cwt.createCwt(CwtMode::Signed, signer);
    }

    PolicyContext ctx(const std::vector<uint8_t>& proof) const {
        PolicyContext c;
        c.presented_token = std::span<const uint8_t>(token_bytes);
        c.dpop_proof_bytes = std::span<const uint8_t>(proof);
        c.moqt_action = moqt_actions::PUBLISH;
        c.moqt_namespace = req.ns.view();
        c.moqt_track = moqtBytes(req.track);
        return c;
    }
};

}  // namespace

TEST_CASE("End-to-end relay validation throughput", "[performance][e2e]") {
    E2eSetup e;
    DpopValidatorConfig unlimited;  // single-key throughput test
    unlimited.per_key_proofs_per_second = 0;
    auto dpop = std::make_shared<DpopProofValidator>(unlimited);
    CatTokenValidator validator;
    validator.withDpopValidator(dpop);

    constexpr size_t iterations = 20000;
    std::vector<std::vector<uint8_t>> proofs;
    proofs.reserve(iterations);
    for (size_t i = 0; i < iterations; ++i) {
        proofs.push_back(e.client.createProof(e.req.view(), e.token_bytes));
    }

    size_t authorized = 0;
    auto start = std::chrono::high_resolution_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        // Full relay path: issuer signature, claims, DPoP, scopes.
        auto cwt = Cwt::validateCwt(e.token_bytes, *e.auth_verifier);
        if (validator.tryValidate(cwt.payload, e.ctx(proofs[i])) ==
            CatErrorCode::SUCCESS) {
            ++authorized;
        }
    }
    double ops = opsPerSec(iterations, start);
    INFO("Throughput: " << ops << " ops/sec");
    REQUIRE(authorized == iterations);
    REQUIRE(ops > 1000);
}

TEST_CASE("End-to-end relay validation with token cache", "[performance][e2e][cache]") {
    // The relay verifies the issuer signature once per connection and reuses
    // the decoded token; every MOQT action still pays a DPoP verification.
    E2eSetup e;
    DpopValidatorConfig unlimited;  // single-key throughput test
    unlimited.per_key_proofs_per_second = 0;
    auto dpop = std::make_shared<DpopProofValidator>(unlimited);
    CatTokenValidator validator;
    validator.withDpopValidator(dpop);
    auto cached = Cwt::validateCwt(e.token_bytes, *e.auth_verifier);

    constexpr size_t iterations = 20000;
    std::vector<std::vector<uint8_t>> proofs;
    proofs.reserve(iterations);
    for (size_t i = 0; i < iterations; ++i) {
        proofs.push_back(e.client.createProof(e.req.view(), e.token_bytes));
    }

    size_t authorized = 0;
    auto start = std::chrono::high_resolution_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        if (validator.tryValidate(cached.payload, e.ctx(proofs[i])) ==
            CatErrorCode::SUCCESS) {
            ++authorized;
        }
    }
    double ops = opsPerSec(iterations, start);
    INFO("Throughput: " << ops << " ops/sec");
    REQUIRE(authorized == iterations);
    // Each action is one ECDSA P-256 verification plus parsing; the target
    // reflects that real per-proof crypto cost.
    REQUIRE(ops > 5000);
}
