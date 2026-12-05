/**
 * @file dpop.hpp
 * @brief DPoP for MOQT (draft-ietf-moq-c4m §"DPoP for MOQT").
 *
 * A DPoP proof is a COSE_Sign1 whose protected header carries
 *
 *     1  (alg)  : asymmetric COSE algorithm
 *     16 (typ)  : "dpop-proof+cwt"
 *     14 (kccs) : { 8 (cnf): { 1 (COSE_Key): <client public key> } }
 *
 * and whose payload is the CWT claims set
 *
 *     7 (cti)  : bstr     unique proof identifier
 *     6 (iat)  : int      creation time
 *     actx     : { 0: "moqt", 1: action, ? 2: [* bstr], ? 3: bstr }
 *     ath      : bstr     SHA-256 of the CAT token bytes as presented
 *
 * `DpopProofSigner` builds proofs (client side). `DpopProofValidator`
 * implements the relay validation list. Validation is split into a
 * side-effect-free `verify()` and a `commit()` that records the proof `cti`
 * for replay detection, so the token validator can run every other
 * authorization check before any state is written.
 */

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "claims.hpp"
#include "cose_key.hpp"
#include "internal/keyed_hash.hpp"
#include "moqt_claims.hpp"
#include "replay_store.hpp"

namespace catapult {

/// COSE / CWT labels used by DPoP proofs.
namespace dpop_labels {
inline constexpr int64_t ALG = 1;           ///< protected header: alg
inline constexpr int64_t KCCS = 14;         ///< protected header: kccs
inline constexpr int64_t TYP = 16;          ///< protected header: typ
inline constexpr int64_t KCCS_CNF = 8;      ///< kccs claim: cnf
inline constexpr int64_t CNF_COSE_KEY = 1;  ///< cnf method: COSE_Key
inline constexpr int64_t IAT = 6;           ///< payload: iat
inline constexpr int64_t CTI = 7;           ///< payload: cti
/// TBD_ACTX / TBD_ATH are unassigned. Like the draft's moqt / moqt-reval
/// placeholders (-65537 / -65538) these use the next RFC 8392 Private Use
/// keys. Swap them together once IANA assigns values.
inline constexpr int64_t ACTX = -65539;  ///< payload: actx
inline constexpr int64_t ATH = -65540;   ///< payload: ath
}  // namespace dpop_labels

/// Keys inside the `actx` map.
namespace actx_labels {
inline constexpr uint64_t TYPE = 0;
inline constexpr uint64_t ACTION = 1;
inline constexpr uint64_t NAMESPACE = 2;
inline constexpr uint64_t TRACK = 3;
}  // namespace actx_labels

inline constexpr std::string_view kDpopProofType = "dpop-proof+cwt";
inline constexpr std::string_view kActxTypeMoqt = "moqt";

/**
 * @brief The MOQT action being authorized. Non-owning views; the caller keeps
 *        the referenced bytes alive for the duration of the call.
 *
 * Supply `track_namespace` for namespace- and track-scoped actions and
 * `track_name` for track-scoped actions (see `moqt_actions::target_of`).
 */
struct MoqtRequest {
  int action = 0;
  std::optional<MoqtNamespace> track_namespace;
  std::optional<MoqtBytes> track_name;
};

/**
 * @brief A parsed DPoP proof whose signature has NOT been verified.
 *
 * Only `DpopProofValidator` should make authorization decisions from it.
 */
class DpopProof {
 public:
  /// Strictly parse wire bytes. Throws `InvalidTokenFormatError` or
  /// `InvalidClaimValueError` on any deviation from the profile.
  static DpopProof parse(std::span<const uint8_t> wire,
                         size_t max_bytes = 4096);

  [[nodiscard]] int64_t algorithm() const noexcept { return alg_; }
  [[nodiscard]] const CosePublicKey& key() const noexcept { return key_; }
  [[nodiscard]] std::span<const uint8_t> cti() const noexcept { return cti_; }
  [[nodiscard]] int64_t iat() const noexcept { return iat_; }
  [[nodiscard]] int action() const noexcept { return action_; }
  [[nodiscard]] const std::optional<std::vector<std::vector<uint8_t>>>&
  trackNamespace() const noexcept {
    return namespace_;
  }
  [[nodiscard]] const std::optional<std::vector<uint8_t>>& trackName()
      const noexcept {
    return track_;
  }
  [[nodiscard]] std::span<const uint8_t> ath() const noexcept { return ath_; }

  /// draft step 8: `actx` names exactly the requested action, Track
  /// Namespace and Track Name (presence and bytes).
  [[nodiscard]] bool matchesRequest(const MoqtRequest& request) const noexcept;

  /// COSE Sig_structure ("Signature1", protected, h'', payload).
  [[nodiscard]] std::span<const uint8_t> toBeSigned() const noexcept {
    return to_be_signed_;
  }
  [[nodiscard]] std::span<const uint8_t> signature() const noexcept {
    return signature_;
  }

 private:
  DpopProof() = default;
  int64_t alg_ = 0;
  CosePublicKey key_;
  std::vector<uint8_t> cti_;
  int64_t iat_ = 0;
  int action_ = 0;
  std::optional<std::vector<std::vector<uint8_t>>> namespace_;
  std::optional<std::vector<uint8_t>> track_;
  std::vector<uint8_t> ath_;
  std::vector<uint8_t> to_be_signed_;
  std::vector<uint8_t> signature_;
};

/**
 * @brief Client-side proof generator bound to one key pair.
 *
 * Thread-safe: `createProof` may be called concurrently.
 */
class DpopProofSigner {
 public:
  explicit DpopProofSigner(CoseSigningKey key);

  /// Generate a fresh key pair (ES256 by default).
  static DpopProofSigner generate(int64_t alg = ALG_ES256);

  /**
   * @brief Build and sign a proof for one MOQT action.
   *
   * @param request     action / namespace / track exactly as sent in the
   *                    MOQT message
   * @param token_bytes the CAT token exactly as it will be presented
   * @param now         proof `iat`
   * @param cti         proof identifier; 16 random bytes when omitted
   */
  [[nodiscard]] std::vector<uint8_t> createProof(
      const MoqtRequest& request, std::span<const uint8_t> token_bytes,
      std::chrono::system_clock::time_point now =
          std::chrono::system_clock::now(),
      std::optional<std::span<const uint8_t>> cti = std::nullopt) const;

  [[nodiscard]] const CosePublicKey& publicKey() const noexcept {
    return key_.publicKey();
  }
  /// `cnf.ckt` value an issuer binds the token to (RFC 9679).
  [[nodiscard]] Sha256Digest ckt() const { return publicKey().thumbprint(); }
  /// `cnf.jkt` value for CAT issuers that bind with RFC 7638 thumbprints.
  [[nodiscard]] Sha256Digest jkt() const { return publicKey().jwkThumbprint(); }
  [[nodiscard]] int64_t algorithm() const noexcept { return key_.algorithm(); }

 private:
  CoseSigningKey key_;
  std::vector<uint8_t> protected_header_;  // encoded once
};

/// Outcome of DPoP validation. Anything but `Ok` rejects the action.
enum class DpopError : uint8_t {
  Ok = 0,
  MissingProof,          ///< token is bound (`cnf`) but no proof supplied
  Malformed,             ///< proof failed strict parsing
  UnsupportedAlgorithm,  ///< `alg` not asymmetric / not allowlisted
  UnverifiableBinding,   ///< `cnf` names no key the library can check
  KeyNotBound,           ///< proof key does not match `cnf`
  TokenHashMismatch,     ///< `ath` != SHA-256(token as presented)
  IatOutOfWindow,        ///< `iat` too old or too far in the future
  ActionMismatch,        ///< `actx` differs from the requested action
  BadSignature,          ///< signature does not verify
  Replay,                ///< proof `cti` already seen within the window
  ReplayStoreExhausted,  ///< replay store full — fail closed
  RateLimited,           ///< this key exceeded its proof rate
};

[[nodiscard]] std::string_view to_string(DpopError e) noexcept;

/**
 * @brief Relay-side DPoP policy. Construct once at startup.
 */
struct DpopValidatorConfig {
  /// Accepted proof algorithms. Symmetric algorithms are never accepted,
  /// whatever this list says. ES256 is mandatory per the draft.
  std::vector<int64_t> allowed_algorithms{ALG_ES256, ALG_ES384, ALG_EDDSA};
  /// Freshness window when the token's `catdpop` gives none.
  std::chrono::seconds default_window{300};
  /// Ceiling for token-supplied windows (larger values are clamped).
  std::chrono::seconds max_window{3600};
  /// How far in the future a proof `iat` may be (clock skew).
  std::chrono::seconds max_future_skew{5};
  /// Detect `cti` replays even when `catdpop` does not request it.
  bool always_detect_replay = true;
  /// Parsed-key cache size (verifiers keyed by RFC 9679 thumbprint). 0
  /// disables caching.
  size_t key_cache_capacity = 4096;
  /// Upper bound on proof size. The default suits classical algorithms.
  /// A proof signed with ML-DSA-87 carries a 2,592-byte key in `kccs` and
  /// a 4,627-byte signature, about 7.4 KB in all, so a deployment that
  /// accepts post-quantum proofs raises this (8,192 is enough) and builds
  /// with `-DCATAPULT_PQC_TOKEN_LIMITS=ON`, which raises the signature cap
  /// the parser applies from 1,024 to 5,120 bytes.
  size_t max_proof_bytes = 4096;
  /// Upper bound on proof `cti` length.
  size_t max_cti_bytes = 64;
  /// Per-key proof rate (token bucket keyed by the proof key's RFC 9679
  /// thumbprint), applied in `commit()`. It bounds how much of a shared
  /// replay store one client can occupy (about rate x window live entries)
  /// so a single key cannot exhaust it for everyone. 0 disables.
  double per_key_proofs_per_second = 50.0;
  /// Bucket size: proofs a key may send in a burst.
  uint32_t per_key_burst = 200;
  /// Keys tracked by the limiter (bounded; idle keys are dropped first).
  size_t rate_limiter_capacity = 100'000;
};

/**
 * @brief A proof that passed `verify()` and still needs `commit()`.
 */
struct VerifiedDpopProof {
  Sha256Digest key_thumbprint{};  ///< RFC 9679 thumbprint of the proof key
  std::vector<uint8_t> cti;
  int64_t iat = 0;
  int action = 0;
  std::chrono::seconds window{0};  ///< freshness window applied to `iat`
  bool replay_detection = true;    ///< whether `commit()` must record `cti`
};

/**
 * @brief Implements draft-ietf-moq-c4m §"Relay Validation" steps 2–8.
 *
 * Thread-safe. One instance is meant to be shared by every connection on a
 * relay; the replay store may additionally be shared across relays.
 */
class DpopProofValidator {
 public:
  /// `store` defaults to an in-memory store; pass a shared backend for
  /// multi-relay deployments.
  explicit DpopProofValidator(DpopValidatorConfig config = {},
                              std::shared_ptr<ReplayStore> store = nullptr);

  /**
   * @brief Check a proof against its token and the request. No side effects.
   *
   * @param proof_bytes proof as received
   * @param token_bytes CAT token exactly as presented (for `ath`)
   * @param cnf         the token's verified `cnf` claim
   * @param catdpop     the token's `catdpop` claim, if any
   * @param request     the MOQT action being authorized
   * @param now         current time
   * @param out         set on success
   */
  [[nodiscard]] DpopError verify(std::span<const uint8_t> proof_bytes,
                                 std::span<const uint8_t> token_bytes,
                                 const CatConfirmation& cnf,
                                 const std::optional<CatDpopSettings>& catdpop,
                                 const MoqtRequest& request,
                                 std::chrono::system_clock::time_point now,
                                 VerifiedDpopProof& out) const noexcept;

  /// Record the proof `cti` (draft step 7). Call only after every other
  /// authorization check for the action has passed.
  [[nodiscard]] DpopError commit(
      const VerifiedDpopProof& proof,
      std::chrono::system_clock::time_point now) noexcept;

  /// The replay-store write `commit()` would make, for callers that perform
  /// it themselves (e.g. through an `AsyncReplayStore`).
  struct ReplayEntry {
    std::string key;  ///< namespaced by the proof key
    std::chrono::seconds retention{1};
  };

  /// First half of `commit()`: applies the per-key rate limit and, when
  /// the proof needs replay detection, sets `out` to the entry to record.
  /// The caller then records it and maps the result with
  /// `replayOutcome()`.
  [[nodiscard]] DpopError prepareCommit(
      const VerifiedDpopProof& proof, std::chrono::system_clock::time_point now,
      std::optional<ReplayEntry>& out) noexcept;

  /// Map a replay-store result to the `commit()` outcome (with metrics).
  [[nodiscard]] static DpopError replayOutcome(ReplayAdmitResult r) noexcept;

  /// `verify` followed by `commit`.
  [[nodiscard]] DpopError validate(
      std::span<const uint8_t> proof_bytes,
      std::span<const uint8_t> token_bytes, const CatConfirmation& cnf,
      const std::optional<CatDpopSettings>& catdpop, const MoqtRequest& request,
      std::chrono::system_clock::time_point now =
          std::chrono::system_clock::now()) noexcept;

  [[nodiscard]] const DpopValidatorConfig& config() const noexcept {
    return config_;
  }
  [[nodiscard]] ReplayStore& replayStore() const noexcept { return *store_; }
  [[nodiscard]] size_t keyCacheSize() const noexcept;
  /// Drop expired replay entries (call periodically).
  void purgeExpired(std::chrono::system_clock::time_point now =
                        std::chrono::system_clock::now());

 private:
  std::shared_ptr<const CoseVerifier> verifierFor(const CosePublicKey& key,
                                                  const Sha256Digest& tp,
                                                  int64_t alg) const;
  [[nodiscard]] bool algorithmAllowed(int64_t alg) const noexcept;
  /// Upper bound on any replay entry's retention (for store purges).
  [[nodiscard]] std::chrono::seconds maxReplayRetention() const noexcept {
    return config_.max_window + config_.max_future_skew +
           std::chrono::seconds{1};
  }
  DpopValidatorConfig config_;
  std::shared_ptr<ReplayStore> store_;

  // Sharded LRU of verifiers keyed by (thumbprint, alg). Only keys that
  // already matched a verified token's `cnf` reach the cache, so an
  // attacker cannot fill it with arbitrary keys.
  struct CacheShard {
    using Key = std::string;  // 32-byte thumbprint + 8-byte alg
    struct Entry {
      Key key;
      std::shared_ptr<const CoseVerifier> verifier;
    };
    mutable std::mutex mu;
    std::list<Entry> lru;
    std::unordered_map<Key, std::list<Entry>::iterator> index;
  };
  static constexpr size_t kCacheShards = 16;
  mutable std::array<CacheShard, kCacheShards> cache_;

  struct Bucket {
    double tokens = 0;
    std::chrono::system_clock::time_point last{};
  };
  struct LimiterShard {
    std::mutex mu;
    std::unordered_map<std::string, Bucket, internal::KeyedStringHash,
                       std::equal_to<>>
        buckets;
  };
  std::array<LimiterShard, kCacheShards> limiter_;
  [[nodiscard]] bool rateAllows(const Sha256Digest& key,
                                std::chrono::system_clock::time_point now);
};

}  // namespace catapult
