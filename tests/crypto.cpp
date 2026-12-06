#include "catapult/crypto.hpp"

#include <cbor.h>
#include <doctest/doctest.h>

#include <atomic>
#include <memory>
#include <random>
#include <thread>
#include <vector>

using namespace catapult;

TEST_CASE("Base64UrlEncoding") {
  std::vector<uint8_t> data = {0x4d, 0x61, 0x6e};  // "Man"
  std::string encoded = base64UrlEncode(data);
  CHECK(encoded == "TWFu");

  auto decoded = base64UrlDecode(encoded);
  CHECK(decoded == data);
}

TEST_CASE("Base64UrlEncodingPadding") {
  std::vector<uint8_t> data = {0x4d, 0x61};  // "Ma"
  std::string encoded = base64UrlEncode(data);
  CHECK(encoded == "TWE");  // No padding in URL-safe base64

  auto decoded = base64UrlDecode(encoded);
  CHECK(decoded == data);
}

TEST_CASE("Base64UrlInvalidCharacter") {
  REQUIRE_THROWS_AS(base64UrlDecode("TW@u"), InvalidBase64Error);
}

TEST_CASE("Sha256Hash") {
  std::vector<uint8_t> testData = {
      0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20,
      0x57, 0x6f, 0x72, 0x6c, 0x64};  // "Hello World"
  auto hash = hashSha256(testData);
  CHECK(hash.size() == 32);  // SHA256 produces 32-byte hash

  // Test that same input produces same hash
  auto hash2 = hashSha256(testData);
  CHECK(hash == hash2);

  // Test that different input produces different hash
  std::vector<uint8_t> differentData = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
  auto differentHash = hashSha256(differentData);
  CHECK(hash != differentHash);
}

TEST_CASE("CreateJwtSigningInput") {
  std::vector<uint8_t> header = {
      0x7b, 0x22, 0x61, 0x6c, 0x67, 0x22, 0x3a, 0x22,
      0x48, 0x53, 0x32, 0x35, 0x36, 0x22, 0x7d};  // {"alg":"HS256"}
  std::vector<uint8_t>
      payload = {0x7b, 0x22, 0x73, 0x75, 0x62, 0x22, 0x3a,
                 0x22, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
                 0x37, 0x38, 0x39, 0x30, 0x22, 0x7d};  // {"sub":"1234567890"}

  auto signingInput = createJwtSigningInput(header, payload);

  // Should be base64url(header) + "." + base64url(payload)
  std::string expected =
      base64UrlEncode(header) + "." + base64UrlEncode(payload);
  std::string actual(signingInput.begin(), signingInput.end());

  CHECK(actual == expected);
}

TEST_CASE("HmacSha256GenerateKey") {
  auto key =
      secure_utils::to_regular_vector(HmacSha256Algorithm::generateSecureKey());
  CHECK(key.size() == 32);  // 256 bits = 32 bytes

  // Generate another key and verify they're different
  auto key2 =
      secure_utils::to_regular_vector(HmacSha256Algorithm::generateSecureKey());
  CHECK(key != key2);
}

TEST_CASE("HmacSha256SignAndVerify") {
  std::vector<uint8_t> testData = {
      0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20,
      0x57, 0x6f, 0x72, 0x6c, 0x64};  // "Hello World"
  auto key =
      secure_utils::to_regular_vector(HmacSha256Algorithm::generateSecureKey());
  HmacSha256Algorithm algorithm(key);

  auto signature = algorithm.sign(testData);
  CHECK_FALSE(signature.empty());

  // Verify with correct key
  CHECK(algorithm.verify(testData, signature));

  // Verify with different data should fail
  std::vector<uint8_t> differentData = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
  CHECK_FALSE(algorithm.verify(differentData, signature));

  // Verify with different key should fail
  auto key2 =
      secure_utils::to_regular_vector(HmacSha256Algorithm::generateSecureKey());
  HmacSha256Algorithm algorithm2(key2);
  CHECK_FALSE(algorithm2.verify(testData, signature));
}

TEST_CASE("HmacSha256 gives the same MAC on every use of one key") {
  // Pooled contexts are reused. On OpenSSL 3.0.2 a context re-armed without
  // its key MACs with the wrong key after the first use.
  const std::vector<uint8_t> key(32, 0x0b);
  const HmacSha256Algorithm reused(key);
  for (int i = 0; i < 4; ++i) {
    const std::vector<uint8_t> data{'m', static_cast<uint8_t>('0' + i)};
    const auto expected = HmacSha256Algorithm(key).sign(data);
    CHECK(reused.sign(data) == expected);
    CHECK(reused.verify(data, expected));
  }
}

TEST_CASE("HmacSha256AlgorithmId") {
  auto key =
      secure_utils::to_regular_vector(HmacSha256Algorithm::generateSecureKey());
  HmacSha256Algorithm algorithm(key);

  CHECK(algorithm.algorithmId() == ALG_HMAC256_256);
}

TEST_CASE("Es256GenerateKeyPair") {
  auto keyPair = Es256Algorithm::generateSecureKeyPair();
  CHECK_FALSE(keyPair.first.empty());   // Private key
  CHECK_FALSE(keyPair.second.empty());  // Public key

  auto keyPair2 = Es256Algorithm::generateSecureKeyPair();
  CHECK(secure_utils::to_regular_vector(keyPair.first) !=
        secure_utils::to_regular_vector(keyPair2.first));
  CHECK(keyPair.second != keyPair2.second);
}

TEST_CASE("Es256AlgorithmId") {
  Es256Algorithm algorithm;
  CHECK(algorithm.algorithmId() == ALG_ES256);
}

// Note: Full Es256 sign/verify tests would require proper key loading
// which is not fully implemented in the simplified version

TEST_SUITE("Ps256Algorithm") {
  TEST_CASE("algorithm id reports COSE PS256 (-37)") {
    Ps256Algorithm algorithm;
    CHECK(algorithm.algorithmId() == ALG_PS256);
    CHECK(ALG_PS256 == -37);
  }

  TEST_CASE("generateSecureKeyPair yields distinct nonempty keys") {
    auto a = Ps256Algorithm::generateSecureKeyPair();
    auto b = Ps256Algorithm::generateSecureKeyPair();
    CHECK_FALSE(a.first.empty());
    CHECK_FALSE(a.second.empty());
    CHECK(secure_utils::to_regular_vector(a.first) !=
          secure_utils::to_regular_vector(b.first));
    CHECK(a.second != b.second);
  }

  TEST_CASE("generateSecureKeyPair rejects out-of-range modulus sizes") {
    CHECK_THROWS_AS(Ps256Algorithm::generateSecureKeyPair(1024), CryptoError);
    CHECK_THROWS_AS(
        Ps256Algorithm::generateSecureKeyPair(
            static_cast<int>(crypto_constants::PS256_MAX_MODULUS_BITS) + 1),
        CryptoError);
  }

  TEST_CASE("sign/verify round-trip succeeds with same key pair") {
    auto kp = Ps256Algorithm::generateSecureKeyPair();
    Ps256Algorithm signer(kp.first, kp.second);
    Ps256Algorithm verifier(kp.second);  // verify-only

    std::vector<uint8_t> msg = {'h', 'e', 'l', 'l', 'o', ' ',
                                'P', 'S', '2', '5', '6'};
    auto sig = signer.sign(msg);
    CHECK_FALSE(sig.empty());

    // PS256 signature size equals the modulus size in bytes (2048/8 = 256).
    CHECK(sig.size() == 256);

    CHECK(signer.verify(msg, sig));
    CHECK(verifier.verify(msg, sig));
  }

  TEST_CASE("verify fails on tampered payload") {
    auto kp = Ps256Algorithm::generateSecureKeyPair();
    Ps256Algorithm alg(kp.first, kp.second);

    std::vector<uint8_t> msg = {'o', 'r', 'i', 'g'};
    auto sig = alg.sign(msg);

    auto tampered = msg;
    tampered[0] ^= 0x01;
    CHECK_FALSE(alg.verify(tampered, sig));
  }

  TEST_CASE("verify fails on tampered signature") {
    auto kp = Ps256Algorithm::generateSecureKeyPair();
    Ps256Algorithm alg(kp.first, kp.second);

    std::vector<uint8_t> msg = {'p', 'a', 'y', 'l', 'o', 'a', 'd'};
    auto sig = alg.sign(msg);

    auto tampered = sig;
    tampered.back() ^= 0xFF;
    CHECK_FALSE(alg.verify(msg, tampered));
  }

  TEST_CASE("verify fails under wrong public key") {
    auto kp1 = Ps256Algorithm::generateSecureKeyPair();
    auto kp2 = Ps256Algorithm::generateSecureKeyPair();
    Ps256Algorithm signer(kp1.first, kp1.second);
    Ps256Algorithm wrong(kp2.second);  // verify-only, wrong pub

    std::vector<uint8_t> msg = {'x', 'y', 'z'};
    auto sig = signer.sign(msg);

    CHECK_FALSE(wrong.verify(msg, sig));
    // Sanity: the real verifier still passes.
    Ps256Algorithm right(kp1.second);
    CHECK(right.verify(msg, sig));
  }

  TEST_CASE("verify fails on wrong signature length") {
    auto kp = Ps256Algorithm::generateSecureKeyPair();
    Ps256Algorithm alg(kp.second);

    std::vector<uint8_t> msg = {'a'};
    std::vector<uint8_t> short_sig(100, 0xAB);
    std::vector<uint8_t> long_sig(257, 0xAB);
    CHECK_FALSE(alg.verify(msg, short_sig));
    CHECK_FALSE(alg.verify(msg, long_sig));
  }

  TEST_CASE("sign without private key throws") {
    auto kp = Ps256Algorithm::generateSecureKeyPair();
    Ps256Algorithm verify_only(kp.second);

    std::vector<uint8_t> msg = {'q'};
    CHECK_THROWS_AS(verify_only.sign(msg), CryptoError);
  }

  TEST_CASE("loading a non-RSA key is rejected") {
    auto ec_kp = Es256Algorithm::generateSecureKeyPair();
    // ec_kp.second is a DER EC public key — PS256 must refuse it.
    CHECK_THROWS_AS(Ps256Algorithm(ec_kp.second), CryptoError);
  }

  TEST_CASE("getPublicKey round-trips through verify-only constructor") {
    auto kp = Ps256Algorithm::generateSecureKeyPair();
    Ps256Algorithm signer(kp.first, kp.second);
    auto pub = signer.getPublicKey();
    REQUIRE(pub == kp.second);

    Ps256Algorithm verifier(pub);
    std::vector<uint8_t> msg = {'r', 't'};
    auto sig = signer.sign(msg);
    CHECK(verifier.verify(msg, sig));
  }

  TEST_CASE("PS256 signature is salted (two signatures of same data differ)") {
    // RSASSA-PSS is probabilistic (unlike RSASSA-PKCS1-v1_5). Two sign
    // operations over the same message with the same key MUST produce
    // different signatures, both of which verify. If this ever fails,
    // the padding configuration has silently regressed to a
    // deterministic scheme.
    auto kp = Ps256Algorithm::generateSecureKeyPair();
    Ps256Algorithm alg(kp.first, kp.second);
    std::vector<uint8_t> msg = {'s', 'a', 'l', 't', 'e', 'd'};
    auto s1 = alg.sign(msg);
    auto s2 = alg.sign(msg);
    CHECK(s1 != s2);
    CHECK(alg.verify(msg, s1));
    CHECK(alg.verify(msg, s2));
  }
}
TEST_CASE("verifyParts matches verify, for every split") {
  // ES256 signatures cover r and s with leading zero bytes (about 1 in 256)
  // and with the top bit set (about 1 in 2), the cases the hand-written DER
  // encoding must get right.
  std::mt19937 rng(42);
  auto [priv, pub] = Es256Algorithm::generateSecureKeyPair();
  Es256Algorithm es256(priv, pub);
  auto [rpriv, rpub] = Ps256Algorithm::generateSecureKeyPair();
  Ps256Algorithm ps256(rpriv, rpub);
  HmacSha256Algorithm hmac(std::vector<uint8_t>(32, 3));

  auto check = [&](const CryptographicAlgorithm& alg, int rounds) {
    for (int i = 0; i < rounds; ++i) {
      std::vector<uint8_t> msg(1 + rng() % 300);
      for (auto& b : msg) b = static_cast<uint8_t>(rng());
      const auto sig = alg.sign(msg);
      const size_t a = rng() % (msg.size() + 1);
      const size_t b = a + rng() % (msg.size() - a + 1);
      const std::span<const uint8_t> whole(msg);
      const std::span<const uint8_t> parts[] = {
          whole.subspan(0, a), whole.subspan(a, b - a), whole.subspan(b)};
      CHECK(alg.verify(msg, sig));
      CHECK(alg.verifyParts(parts, sig));
      auto bad = sig;
      bad[rng() % bad.size()] ^= 0x01;
      CHECK_FALSE(alg.verifyParts(parts, bad));
    }
  };
  check(es256, 3000);
  check(ps256, 20);
  check(hmac, 200);
}

TEST_CASE("One key object verifies from many threads at once") {
  // Each key object reuses its OpenSSL contexts; concurrent callers must
  // each get a context of their own. Run under TSan in CI.
  auto [priv, pub] = Es256Algorithm::generateSecureKeyPair();
  Es256Algorithm es256(priv, pub);
  HmacSha256Algorithm hmac(std::vector<uint8_t>(32, 9));
  const std::vector<uint8_t> msg(200, 0x5a);
  const auto esSig = es256.sign(msg);
  const auto macSig = hmac.sign(msg);
  auto esBad = esSig;
  esBad[10] ^= 1;
  auto macBad = macSig;
  macBad[10] ^= 1;

  std::atomic<int> failures{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; ++t) {
    threads.emplace_back([&] {
      for (int i = 0; i < 200; ++i) {
        if (!es256.verify(msg, esSig) || es256.verify(msg, esBad) ||
            !hmac.verify(msg, macSig) || hmac.verify(msg, macBad)) {
          ++failures;
        }
      }
    });
  }
  for (auto& th : threads) th.join();
  CHECK(failures.load() == 0);
}

TEST_CASE("A copied HMAC key outlives the original") {
  // Copies share the original's context pool.
  const std::vector<uint8_t> msg(16, 1);
  std::vector<uint8_t> sig;
  std::unique_ptr<HmacSha256Algorithm> copy;
  {
    HmacSha256Algorithm a(std::vector<uint8_t>(32, 4));
    sig = a.sign(msg);
    copy = std::make_unique<HmacSha256Algorithm>(a);
    CHECK(a.verify(msg, sig));
  }
  CHECK(copy->verify(msg, sig));
  CHECK(copy->sign(msg) == sig);
  CHECK_FALSE(
      HmacSha256Algorithm(std::vector<uint8_t>(32, 5)).verify(msg, sig));
}

TEST_CASE("Enc_structure matches libcbor's encoding at every head size") {
  // Expected bytes from libcbor, an independent encoder. An empty vector's
  // data() may be null, which libcbor hands to memcpy: pass a real pointer.
  static const uint8_t kNone = 0;
  auto ptr = [](const std::vector<uint8_t>& v) {
    return v.empty() ? &kNone : v.data();
  };
  auto reference = [&](const std::vector<uint8_t>& prot,
                       const std::vector<uint8_t>& aad) {
    cbor_item_t* a = cbor_new_definite_array(3);
    REQUIRE(cbor_array_push(a, cbor_move(cbor_build_string("Encrypt0"))));
    REQUIRE(cbor_array_push(
        a, cbor_move(cbor_build_bytestring(ptr(prot), prot.size()))));
    REQUIRE(cbor_array_push(
        a, cbor_move(cbor_build_bytestring(ptr(aad), aad.size()))));
    unsigned char* buf = nullptr;
    size_t cap = 0;
    const size_t n = cbor_serialize_alloc(a, &buf, &cap);
    std::vector<uint8_t> out(buf, buf + n);
    free(buf);
    cbor_decref(&a);
    return out;
  };
  for (size_t len : {0, 1, 23, 24, 255, 256, 65535, 65536}) {
    CAPTURE(len);
    const std::vector<uint8_t> prot(len, 0xa1);
    for (size_t aadLen : {0, 24}) {
      const std::vector<uint8_t> aad(aadLen, 0x5c);
      CHECK(createCoseEncrypt0Aad(prot, aad) == reference(prot, aad));
    }
  }
}

// decryptParts reuses pooled decrypt contexts. Each call must start from a
// fresh per-message state: a failed tag, another IV or other AAD on one
// call must not change the outcome of the next.
TEST_CASE("decryptParts: pooled AEAD contexts carry no state between calls") {
  using Bytes = std::vector<uint8_t>;
  using Part = std::span<const uint8_t>;
  const std::vector<std::shared_ptr<CryptographicAlgorithm>> keys = {
      std::make_shared<AesGcmAlgorithm>(Bytes(16, 1), ALG_A128GCM),
      std::make_shared<AesGcmAlgorithm>(Bytes(32, 2), ALG_A256GCM),
      std::make_shared<ChaCha20Poly1305Algorithm>(Bytes(32, 3))};
  for (const auto& key : keys) {
    CAPTURE(key->algorithmId());
    const Bytes ivA(12, 0xa1), ivB(12, 0xb2);
    const Bytes aad = {'h', 'e', 'a', 'd', 'e', 'r'};
    const Bytes msgA(40, 'a'), msgB(3, 'b');
    const auto sealedA = key->encrypt(msgA, ivA, aad);
    const auto sealedB = key->encrypt(msgB, ivB, Bytes{});
    auto forged = sealedA;
    forged[5] ^= 0x01;

    // The AAD in pieces, as the verifier passes the Enc_structure.
    const Part split[] = {Part(aad.data(), 2), Part(), Part(aad.data() + 2, 4)};
    const Part none[] = {Part()};
    Bytes out;
    for (int round = 0; round < 50; ++round) {
      REQUIRE(key->decryptParts(sealedA, ivA, split, out));
      CHECK(out == msgA);
      // A forged ciphertext: false, and no unauthenticated plaintext left.
      CHECK_FALSE(key->decryptParts(forged, ivA, split, out));
      CHECK(out.empty());
      REQUIRE(key->decryptParts(sealedB, ivB, none, out));
      CHECK(out == msgB);
      // Right ciphertext, wrong IV or AAD.
      CHECK_FALSE(key->decryptParts(sealedA, ivB, split, out));
      CHECK_FALSE(key->decryptParts(sealedA, ivA, none, out));
      CHECK(out.empty());
    }
    // Malformed input is false, not an exception.
    CHECK_FALSE(key->decryptParts(Bytes(15, 0), ivA, none, out));
    CHECK_FALSE(key->decryptParts(sealedA, Bytes(8, 0), split, out));
  }
}

TEST_CASE("decryptParts: copies share the pool; a moved-from key rejects") {
  using Bytes = std::vector<uint8_t>;
  using Part = std::span<const uint8_t>;
  AesGcmAlgorithm key(Bytes(16, 4), ALG_A128GCM);
  const Bytes iv(12, 7), msg(10, 'x');
  const auto sealed = key.encrypt(msg, iv, Bytes{});
  const Part none[] = {Part()};
  Bytes out;
  AesGcmAlgorithm copy = key;
  REQUIRE(copy.decryptParts(sealed, iv, none, out));
  CHECK(out == msg);
  AesGcmAlgorithm moved = std::move(key);
  CHECK(moved.decryptParts(sealed, iv, none, out));
  // Deliberately used after the move: a moved-from key has no pool and
  // must reject, not crash.
  // NOLINTNEXTLINE(bugprone-use-after-move)
  CHECK_FALSE(key.decryptParts(sealed, iv, none, out));
  CHECK(copy.decryptParts(sealed, iv, none, out));
}

TEST_CASE("decryptParts: one key opened from many threads") {
  using Bytes = std::vector<uint8_t>;
  using Part = std::span<const uint8_t>;
  const AesGcmAlgorithm key(Bytes(16, 9), ALG_A128GCM);
  const Bytes msg(64, 'm');
  std::atomic<int> wrong{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; ++t) {
    threads.emplace_back([&, t] {
      const Bytes iv(12, static_cast<uint8_t>(t));
      const auto sealed = key.encrypt(msg, iv, Bytes{});
      auto forged = sealed;
      forged.back() ^= 0x80;
      const Part none[] = {Part()};
      Bytes out;
      for (int i = 0; i < 500; ++i) {
        if (!key.decryptParts(sealed, iv, none, out) || out != msg) ++wrong;
        if (key.decryptParts(forged, iv, none, out) || !out.empty()) ++wrong;
      }
    });
  }
  for (auto& th : threads) th.join();
  CHECK(wrong.load() == 0);
}
