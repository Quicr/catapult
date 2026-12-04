#include "catapult/dpop.hpp"

#include <cbor.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <limits>

#include "catapult/error.hpp"
#include "catapult/internal/cbor_owned.hpp"
#include "catapult/internal/cbor_writer.hpp"
#include "catapult/internal/strict_cbor.hpp"
#include "catapult/logging.hpp"
#include "catapult/metrics.hpp"

namespace catapult {

namespace {

constexpr uint64_t kCoseSign1Tag = 18;
constexpr size_t kMaxSignatureBytes = 1024;
constexpr size_t kMaxActxFields = 32;
constexpr size_t kMaxActxFieldBytes = 4096;
constexpr int64_t kHeaderKid = 4;

[[noreturn]] void malformed(const char* what) {
  throw InvalidClaimValueError(std::string("DPoP proof: ") + what);
}

// Proofs come from arbitrary client stacks; RFC 9052 does not require
// deterministic encoding and the signature covers the exact bytes, so map
// order and integer width are not enforced. Duplicate keys, indefinite
// lengths and unexpected tags still are.
internal::StrictCborOptions proofCborOptions(size_t max_bytes) {
  internal::StrictCborOptions o;
  o.max_bytes = max_bytes;
  o.max_depth = 8;
  o.require_canonical_map_order = false;
  o.require_shortest_integer = false;
  o.require_preferred_floats = false;
  return o;
}

bool readInt(const cbor_item_t* item, int64_t& out) {
  if (!cbor_isa_uint(item) && !cbor_isa_negint(item)) return false;
  const uint64_t v = cbor_get_int(item);
  if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
    return false;
  }
  out = cbor_isa_uint(item) ? static_cast<int64_t>(v)
                            : -1 - static_cast<int64_t>(v);
  return true;
}

std::span<const uint8_t> bstr(const cbor_item_t* item, size_t max,
                              const char* what) {
  if (!cbor_isa_bytestring(item) || !cbor_bytestring_is_definite(item)) {
    malformed(what);
  }
  const size_t len = cbor_bytestring_length(item);
  if (len > max) malformed(what);
  return {cbor_bytestring_handle(item), len};
}

std::string_view tstr(const cbor_item_t* item, size_t max, const char* what) {
  if (!cbor_isa_string(item) || !cbor_string_is_definite(item)) {
    malformed(what);
  }
  const size_t len = cbor_string_length(item);
  if (len > max) malformed(what);
  return {reinterpret_cast<const char*>(cbor_string_handle(item)), len};
}

const cbor_item_t* findIntKey(const cbor_item_t* map, int64_t key) {
  const size_t n = cbor_map_size(map);
  const cbor_pair* pairs = cbor_map_handle(map);
  for (size_t i = 0; i < n; ++i) {
    int64_t k = 0;
    if (readInt(pairs[i].key, k) && k == key) return pairs[i].value;
  }
  return nullptr;
}

std::vector<uint8_t> buildToBeSigned(std::span<const uint8_t> protected_hdr,
                                     std::span<const uint8_t> payload) {
  internal::CborWriter w(32 + protected_hdr.size() + payload.size());
  w.array(4);
  w.text("Signature1");
  w.bytes(protected_hdr);
  w.bytes({});
  w.bytes(payload);
  return w.take();
}

Sha256Digest sha256(std::span<const uint8_t> data) {
  Sha256Digest d{};
  SHA256(data.data(), data.size(), d.data());
  return d;
}

bool equalDigest(std::span<const uint8_t> a, const Sha256Digest& b) {
  return a.size() == b.size() &&
         CRYPTO_memcmp(a.data(), b.data(), b.size()) == 0;
}

bool isAsymmetricSignature(int64_t alg) {
  return alg == ALG_ES256 || alg == ALG_ES384 || alg == ALG_EDDSA ||
         alg == ALG_PS256;
}

}  // namespace

// ---------------------------------------------------------------------------
// DpopProof
// ---------------------------------------------------------------------------

DpopProof DpopProof::parse(std::span<const uint8_t> wire, size_t max_bytes) {
  if (wire.empty() || wire.size() > max_bytes) {
    throw InvalidTokenFormatError();
  }
  auto opts = proofCborOptions(max_bytes);
  opts.allowed_tags = {kCoseSign1Tag};
  auto outer = internal::loadStrict(wire, opts);

  CborItemPtr untagged;
  cbor_item_t* sign1 = outer.get();
  if (cbor_isa_tag(sign1)) {
    if (cbor_tag_value(sign1) != kCoseSign1Tag) malformed("unexpected tag");
    untagged = CborItemPtr(cbor_tag_item(sign1));
    sign1 = untagged.get();
  }
  if (!cbor_isa_array(sign1) || cbor_array_size(sign1) != 4) {
    malformed("must be a COSE_Sign1 array");
  }
  cbor_item_t** parts = cbor_array_handle(sign1);

  DpopProof p;
  const auto protected_bytes = bstr(parts[0], max_bytes, "protected header");
  const auto payload_bytes = bstr(parts[2], max_bytes, "payload");
  const auto sig = bstr(parts[3], kMaxSignatureBytes, "signature");
  if (protected_bytes.empty()) malformed("protected header is empty");

  // Unprotected header: only `kid` may appear; alg / typ / kccs / crit must
  // be integrity protected.
  if (!cbor_isa_map(parts[1])) malformed("unprotected header must be a map");
  {
    const size_t n = cbor_map_size(parts[1]);
    const cbor_pair* pairs = cbor_map_handle(parts[1]);
    for (size_t i = 0; i < n; ++i) {
      int64_t k = 0;
      if (!readInt(pairs[i].key, k) || k != kHeaderKid) {
        malformed("unprotected header carries a disallowed parameter");
      }
    }
  }

  // Protected header.
  auto hdr = internal::loadStrict(protected_bytes, proofCborOptions(max_bytes));
  if (!cbor_isa_map(hdr.get())) malformed("protected header must be a map");
  bool have_alg = false, have_typ = false, have_kccs = false;
  {
    const size_t n = cbor_map_size(hdr.get());
    const cbor_pair* pairs = cbor_map_handle(hdr.get());
    for (size_t i = 0; i < n; ++i) {
      int64_t k = 0;
      if (!readInt(pairs[i].key, k))
        malformed("header labels must be integers");
      const cbor_item_t* v = pairs[i].value;
      switch (k) {
        case dpop_labels::ALG:
          if (!readInt(v, p.alg_)) malformed("alg must be an integer");
          have_alg = true;
          break;
        case dpop_labels::TYP:
          if (tstr(v, 64, "typ must be a text string") != kDpopProofType) {
            malformed("typ is not dpop-proof+cwt");
          }
          have_typ = true;
          break;
        case dpop_labels::KCCS: {
          if (!cbor_isa_map(v)) malformed("kccs must be a map");
          const cbor_item_t* cnf = findIntKey(v, dpop_labels::KCCS_CNF);
          if (!cnf || !cbor_isa_map(cnf) || cbor_map_size(cnf) != 1) {
            malformed("kccs must carry cnf with exactly one COSE_Key");
          }
          const cbor_item_t* key = findIntKey(cnf, dpop_labels::CNF_COSE_KEY);
          if (!key) malformed("kccs cnf must carry a COSE_Key");
          p.key_ = CosePublicKey::fromItem(key);
          have_kccs = true;
          break;
        }
        case kHeaderKid:
          (void)bstr(v, 256, "kid must be a byte string");
          break;
        default:
          // Includes `crit` (2): an extension we do not implement must not
          // be silently ignored.
          malformed("protected header carries an unsupported parameter");
      }
    }
  }
  if (!have_alg || !have_typ || !have_kccs) {
    malformed("protected header requires alg, typ and kccs");
  }

  // Payload claims.
  auto claims =
      internal::loadStrict(payload_bytes, proofCborOptions(max_bytes));
  if (!cbor_isa_map(claims.get())) malformed("payload must be a map");
  bool have_cti = false, have_iat = false, have_actx = false, have_ath = false;
  {
    const size_t n = cbor_map_size(claims.get());
    const cbor_pair* pairs = cbor_map_handle(claims.get());
    for (size_t i = 0; i < n; ++i) {
      int64_t k = 0;
      if (!readInt(pairs[i].key, k)) malformed("claim keys must be integers");
      const cbor_item_t* v = pairs[i].value;
      switch (k) {
        case dpop_labels::CTI: {
          const auto c = bstr(v, 1024, "cti must be a byte string");
          if (c.empty()) malformed("cti must not be empty");
          p.cti_.assign(c.begin(), c.end());
          have_cti = true;
          break;
        }
        case dpop_labels::IAT:
          if (!readInt(v, p.iat_)) malformed("iat must be an integer");
          have_iat = true;
          break;
        case dpop_labels::ATH: {
          const auto a = bstr(v, 32, "ath must be a byte string");
          if (a.size() != 32) malformed("ath must be a SHA-256 hash");
          p.ath_.assign(a.begin(), a.end());
          have_ath = true;
          break;
        }
        case dpop_labels::ACTX: {
          if (!cbor_isa_map(v)) malformed("actx must be a map");
          bool have_type = false, have_action = false;
          const size_t m = cbor_map_size(v);
          const cbor_pair* ap = cbor_map_handle(v);
          for (size_t j = 0; j < m; ++j) {
            if (!cbor_isa_uint(ap[j].key)) malformed("actx keys must be uints");
            const cbor_item_t* av = ap[j].value;
            switch (cbor_get_int(ap[j].key)) {
              case actx_labels::TYPE:
                if (tstr(av, 64, "actx type must be text") != kActxTypeMoqt) {
                  malformed("actx type is not moqt");
                }
                have_type = true;
                break;
              case actx_labels::ACTION: {
                if (!cbor_isa_uint(av) ||
                    cbor_get_int(av) > static_cast<uint64_t>(
                                           std::numeric_limits<int>::max())) {
                  malformed("actx action must be a small uint");
                }
                p.action_ = static_cast<int>(cbor_get_int(av));
                have_action = true;
                break;
              }
              case actx_labels::NAMESPACE: {
                if (!cbor_isa_array(av) ||
                    cbor_array_size(av) > kMaxActxFields) {
                  malformed("actx namespace must be an array of fields");
                }
                std::vector<std::vector<uint8_t>> ns;
                ns.reserve(cbor_array_size(av));
                cbor_item_t** f = cbor_array_handle(av);
                for (size_t x = 0; x < cbor_array_size(av); ++x) {
                  const auto b = bstr(f[x], kMaxActxFieldBytes,
                                      "actx namespace field must be bytes");
                  ns.emplace_back(b.begin(), b.end());
                }
                p.namespace_ = std::move(ns);
                break;
              }
              case actx_labels::TRACK: {
                const auto b = bstr(av, kMaxActxFieldBytes,
                                    "actx track must be a byte string");
                p.track_.emplace(b.begin(), b.end());
                break;
              }
              default:
                // actx decides what is authorized; refuse keys we do not
                // understand rather than ignore a narrowing constraint.
                malformed("actx carries an unknown key");
            }
          }
          if (!have_type || !have_action)
            malformed("actx requires type and action");
          have_actx = true;
          break;
        }
        default:
          break;  // other claims carry no meaning for this profile
      }
    }
  }
  if (!have_cti || !have_iat || !have_actx || !have_ath) {
    malformed("payload requires cti, iat, actx and ath");
  }

  p.signature_.assign(sig.begin(), sig.end());
  p.to_be_signed_ = buildToBeSigned(protected_bytes, payload_bytes);
  return p;
}

bool DpopProof::matchesRequest(const MoqtRequest& request) const noexcept {
  if (request.action != action_) return false;
  if (request.track_namespace.has_value() != namespace_.has_value())
    return false;
  if (namespace_) {
    const auto& want = *request.track_namespace;
    if (want.size() != namespace_->size()) return false;
    for (size_t i = 0; i < want.size(); ++i) {
      if (!std::ranges::equal(want[i], (*namespace_)[i])) return false;
    }
  }
  if (request.track_name.has_value() != track_.has_value()) return false;
  return !track_ || std::ranges::equal(*request.track_name, *track_);
}

// ---------------------------------------------------------------------------
// DpopProofSigner
// ---------------------------------------------------------------------------

DpopProofSigner::DpopProofSigner(CoseSigningKey key) : key_(std::move(key)) {
  if (!isAsymmetricSignature(key_.algorithm())) {
    throw CryptoError("DPoP proofs require an asymmetric algorithm");
  }
  // Deterministic order: 1 (alg), 14 (kccs), 16 (typ).
  internal::CborWriter w(256);
  w.map(3);
  w.integer(dpop_labels::ALG);
  w.integer(key_.algorithm());
  w.integer(dpop_labels::KCCS);
  w.map(1);
  w.integer(dpop_labels::KCCS_CNF);
  w.map(1);
  w.integer(dpop_labels::CNF_COSE_KEY);
  w.raw(key_.publicKey().encode());
  w.integer(dpop_labels::TYP);
  w.text(kDpopProofType);
  protected_header_ = w.take();
}

DpopProofSigner DpopProofSigner::generate(int64_t alg) {
  return DpopProofSigner(CoseSigningKey::generate(alg));
}

std::vector<uint8_t> DpopProofSigner::createProof(
    const MoqtRequest& request, std::span<const uint8_t> token_bytes,
    std::chrono::system_clock::time_point now,
    std::optional<std::span<const uint8_t>> cti) const {
  std::array<uint8_t, 16> random_cti{};
  std::span<const uint8_t> proof_cti;
  if (cti) {
    if (cti->empty())
      throw InvalidClaimValueError("DPoP cti must not be empty");
    proof_cti = *cti;
  } else {
    if (RAND_bytes(random_cti.data(), static_cast<int>(random_cti.size())) !=
        1) {
      throw CryptoError("RAND_bytes failed");
    }
    proof_cti = random_cti;
  }
  const auto ath = sha256(token_bytes);
  const int64_t iat =
      std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch())
          .count();

  // Deterministic order: 6 (iat), 7 (cti), ACTX, ATH.
  internal::CborWriter payload(128);
  payload.map(4);
  payload.integer(dpop_labels::IAT);
  payload.integer(iat);
  payload.integer(dpop_labels::CTI);
  payload.bytes(proof_cti);
  payload.integer(dpop_labels::ACTX);
  payload.map(2 + request.track_namespace.has_value() +
              request.track_name.has_value());
  payload.integer(actx_labels::TYPE);
  payload.text(kActxTypeMoqt);
  payload.integer(actx_labels::ACTION);
  payload.integer(request.action);
  if (request.track_namespace) {
    payload.integer(actx_labels::NAMESPACE);
    payload.array(request.track_namespace->size());
    for (const auto& f : *request.track_namespace) payload.bytes(f);
  }
  if (request.track_name) {
    payload.integer(actx_labels::TRACK);
    payload.bytes(*request.track_name);
  }
  payload.integer(dpop_labels::ATH);
  payload.bytes(ath);

  const auto signature =
      key_.sign(buildToBeSigned(protected_header_, payload.data()));

  internal::CborWriter out(64 + protected_header_.size() +
                           payload.data().size() + signature.size());
  out.tag(kCoseSign1Tag);
  out.array(4);
  out.bytes(protected_header_);
  out.map(0);
  out.bytes(payload.data());
  out.bytes(signature);
  return out.take();
}

// ---------------------------------------------------------------------------
// DpopProofValidator
// ---------------------------------------------------------------------------

std::string_view to_string(DpopError e) noexcept {
  switch (e) {
    case DpopError::Ok:
      return "ok";
    case DpopError::MissingProof:
      return "missing DPoP proof";
    case DpopError::Malformed:
      return "malformed DPoP proof";
    case DpopError::UnsupportedAlgorithm:
      return "unsupported DPoP algorithm";
    case DpopError::UnverifiableBinding:
      return "token cnf names no verifiable key";
    case DpopError::KeyNotBound:
      return "DPoP key does not match token cnf";
    case DpopError::TokenHashMismatch:
      return "DPoP ath does not match the token";
    case DpopError::IatOutOfWindow:
      return "DPoP iat outside the freshness window";
    case DpopError::ActionMismatch:
      return "DPoP actx does not match the request";
    case DpopError::BadSignature:
      return "DPoP signature invalid";
    case DpopError::Replay:
      return "DPoP proof replayed";
    case DpopError::ReplayStoreExhausted:
      return "DPoP replay store exhausted";
    case DpopError::RateLimited:
      return "DPoP proof rate exceeded for this key";
  }
  return "unknown";
}

DpopProofValidator::DpopProofValidator(DpopValidatorConfig config,
                                       std::shared_ptr<ReplayStore> store)
    : config_(std::move(config)), store_(std::move(store)) {
  if (config_.max_window.count() <= 0 || config_.default_window.count() < 0 ||
      config_.max_future_skew.count() < 0 || config_.max_cti_bytes == 0) {
    throw InvalidClaimValueError("invalid DpopValidatorConfig");
  }
  if (!store_) {
    store_ = std::make_shared<InMemoryReplayStore>(
        1'000'000, 10'000, Sha256Digest{}.size() + config_.max_cti_bytes);
  }
}

bool DpopProofValidator::algorithmAllowed(int64_t alg) const noexcept {
  return isAsymmetricSignature(alg) &&
         std::ranges::find(config_.allowed_algorithms, alg) !=
             config_.allowed_algorithms.end();
}

std::shared_ptr<const CoseVerifier> DpopProofValidator::verifierFor(
    const CosePublicKey& key, const Sha256Digest& tp, int64_t alg) const {
  if (config_.key_cache_capacity == 0) {
    return CoseVerifier::create(key, alg);
  }
  CacheShard::Key cache_key(reinterpret_cast<const char*>(tp.data()),
                            tp.size());
  cache_key.append(reinterpret_cast<const char*>(&alg), sizeof(alg));
  auto& shard = cache_[tp[0] % kCacheShards];
  {
    std::lock_guard<std::mutex> lock(shard.mu);
    if (auto it = shard.index.find(cache_key); it != shard.index.end()) {
      shard.lru.splice(shard.lru.begin(), shard.lru, it->second);
      return it->second->verifier;
    }
  }
  // Import outside the lock: it is the expensive step.
  auto verifier = CoseVerifier::create(key, alg);
  const size_t per_shard = std::max<size_t>(
      1, (config_.key_cache_capacity + kCacheShards - 1) / kCacheShards);
  std::lock_guard<std::mutex> lock(shard.mu);
  if (auto it = shard.index.find(cache_key); it != shard.index.end()) {
    return it->second->verifier;  // raced with another importer
  }
  shard.lru.push_front({cache_key, verifier});
  shard.index.emplace(std::move(cache_key), shard.lru.begin());
  while (shard.lru.size() > per_shard) {
    shard.index.erase(shard.lru.back().key);
    shard.lru.pop_back();
  }
  return verifier;
}

size_t DpopProofValidator::keyCacheSize() const noexcept {
  size_t total = 0;
  for (auto& shard : cache_) {
    std::lock_guard<std::mutex> lock(shard.mu);
    total += shard.lru.size();
  }
  return total;
}

DpopError DpopProofValidator::verify(
    std::span<const uint8_t> proof_bytes, std::span<const uint8_t> token_bytes,
    const CatConfirmation& cnf, const std::optional<CatDpopSettings>& catdpop,
    const MoqtRequest& request, std::chrono::system_clock::time_point now,
    VerifiedDpopProof& out) const noexcept {
  try {
    if (proof_bytes.empty()) return DpopError::MissingProof;
    if (!cnf.hasVerifiableKey()) return DpopError::UnverifiableBinding;

    // Step 2: structure, typ, alg.
    std::optional<DpopProof> parsed;
    try {
      parsed.emplace(DpopProof::parse(proof_bytes, config_.max_proof_bytes));
    } catch (const CatError&) {
      return DpopError::Malformed;
    }
    const DpopProof& proof = *parsed;
    if (!algorithmAllowed(proof.algorithm()) ||
        !proof.key().supportsAlgorithm(proof.algorithm())) {
      return DpopError::UnsupportedAlgorithm;
    }
    if (proof.cti().size() > config_.max_cti_bytes) return DpopError::Malformed;

    // Step 4: key binding. Checked before any key import so only keys a
    // verified token vouches for reach the crypto layer and the cache.
    const Sha256Digest tp = proof.key().thumbprint();
    if (cnf.ckt && !equalDigest(*cnf.ckt, tp)) return DpopError::KeyNotBound;
    if (cnf.jkt && !equalDigest(*cnf.jkt, proof.key().jwkThumbprint())) {
      return DpopError::KeyNotBound;
    }
    if (cnf.cose_key &&
        CosePublicKey::decode(*cnf.cose_key).thumbprint() != tp) {
      return DpopError::KeyNotBound;
    }

    // Step 5: ath binds the proof to this token.
    if (!equalDigest(proof.ath(), sha256(token_bytes))) {
      return DpopError::TokenHashMismatch;
    }

    // Step 8: actx names exactly this action.
    if (!proof.matchesRequest(request)) return DpopError::ActionMismatch;

    // Step 6: freshness.
    std::chrono::seconds window = config_.default_window;
    if (catdpop && catdpop->window_seconds) {
      window = std::chrono::seconds(*catdpop->window_seconds);
    }
    window = std::min(window, config_.max_window);
    const int64_t now_s =
        std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch())
            .count();
    if (proof.iat() > now_s + config_.max_future_skew.count() ||
        proof.iat() < now_s - window.count()) {
      return DpopError::IatOutOfWindow;
    }

    // Step 3: signature with the key from kccs.
    std::shared_ptr<const CoseVerifier> verifier;
    try {
      verifier = verifierFor(proof.key(), tp, proof.algorithm());
    } catch (const CryptoError&) {
      return DpopError::Malformed;  // e.g. point not on curve
    }
    if (!verifier->verify(proof.toBeSigned(), proof.signature())) {
      return DpopError::BadSignature;
    }

    out.key_thumbprint = tp;
    out.cti.assign(proof.cti().begin(), proof.cti().end());
    out.iat = proof.iat();
    out.action = proof.action();
    out.window = window;
    out.replay_detection = config_.always_detect_replay ||
                           (catdpop && catdpop->honor_jti.value_or(false));
    return DpopError::Ok;
  } catch (...) {
    // Allocation failure or an unexpected library error: fail closed.
    return DpopError::Malformed;
  }
}

DpopError DpopProofValidator::prepareCommit(
    const VerifiedDpopProof& proof, std::chrono::system_clock::time_point now,
    std::optional<ReplayEntry>& out) noexcept {
  out.reset();
  try {
    if (!rateAllows(proof.key_thumbprint, now)) {
      CAT_LOG_WARN("DPoP proof rate exceeded for a client key");
      return DpopError::RateLimited;
    }
    if (!proof.replay_detection) return DpopError::Ok;
    // Namespace the cti by key so one client cannot burn another's ids.
    ReplayEntry entry;
    entry.key.assign(reinterpret_cast<const char*>(proof.key_thumbprint.data()),
                     proof.key_thumbprint.size());
    entry.key.append(reinterpret_cast<const char*>(proof.cti.data()),
                     proof.cti.size());
    // A proof stops being acceptable once `iat + window` has passed, so its
    // `cti` only needs retaining until then (plus one second for the
    // inclusive bound). Retaining per proof rather than for the relay's
    // maximum window keeps the store proportional to rate x token window.
    const int64_t now_s =
        std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch())
            .count();
    int64_t remaining = proof.iat - now_s + proof.window.count() + 1;
    remaining = std::clamp<int64_t>(remaining, 1, maxReplayRetention().count());
    entry.retention = std::chrono::seconds(remaining);
    out = std::move(entry);
    return DpopError::Ok;
  } catch (...) {
  }
  return DpopError::ReplayStoreExhausted;
}

DpopError DpopProofValidator::replayOutcome(ReplayAdmitResult r) noexcept {
  switch (r) {
    case ReplayAdmitResult::Admitted:
      CAT_METRIC_INC(::catapult::metrics::names::kReplayAdmitted);
      return DpopError::Ok;
    case ReplayAdmitResult::Replay:
      CAT_METRIC_INC(::catapult::metrics::names::kReplayHit);
      return DpopError::Replay;
    case ReplayAdmitResult::StoreExhausted:
      break;
  }
  CAT_METRIC_INC(::catapult::metrics::names::kReplayStoreExhausted);
  CAT_LOG_ERROR("DPoP replay store exhausted; rejecting proof");
  return DpopError::ReplayStoreExhausted;
}

DpopError DpopProofValidator::commit(
    const VerifiedDpopProof& proof,
    std::chrono::system_clock::time_point now) noexcept {
  std::optional<ReplayEntry> entry;
  const DpopError e = prepareCommit(proof, now, entry);
  if (e != DpopError::Ok || !entry) return e;
  try {
    return replayOutcome(store_->admit(entry->key, now, entry->retention));
  } catch (...) {
  }
  return replayOutcome(ReplayAdmitResult::StoreExhausted);
}

DpopError DpopProofValidator::validate(
    std::span<const uint8_t> proof_bytes, std::span<const uint8_t> token_bytes,
    const CatConfirmation& cnf, const std::optional<CatDpopSettings>& catdpop,
    const MoqtRequest& request,
    std::chrono::system_clock::time_point now) noexcept {
  VerifiedDpopProof verified;
  DpopError e =
      verify(proof_bytes, token_bytes, cnf, catdpop, request, now, verified);
  if (e == DpopError::Ok) e = commit(verified, now);
  if (e == DpopError::Ok) {
    CAT_METRIC_INC(::catapult::metrics::names::kDpopValidateAllow);
  } else {
    CAT_METRIC_INC(::catapult::metrics::names::kDpopValidateReject);
  }
  return e;
}

bool DpopProofValidator::rateAllows(const Sha256Digest& key,
                                    std::chrono::system_clock::time_point now) {
  const double rate = config_.per_key_proofs_per_second;
  if (rate <= 0) return true;
  const auto burst =
      static_cast<double>(std::max<uint32_t>(1, config_.per_key_burst));
  auto& shard = limiter_[key[1] % kCacheShards];
  const size_t per_shard = std::max<size_t>(
      1, (config_.rate_limiter_capacity + kCacheShards - 1) / kCacheShards);
  std::lock_guard<std::mutex> lock(shard.mu);
  const std::string_view id(reinterpret_cast<const char*>(key.data()),
                            key.size());
  auto it = shard.buckets.find(id);
  if (it == shard.buckets.end()) {
    if (shard.buckets.size() >= per_shard) {
      // Bounded eviction: drop a few idle (refilled) buckets, which is
      // equivalent to forgetting them; otherwise drop arbitrary ones.
      const auto refill = std::chrono::duration<double>(burst / rate);
      size_t scanned = 0;
      for (auto b = shard.buckets.begin();
           b != shard.buckets.end() && scanned < 64; ++scanned) {
        b = (now - b->second.last >= refill) ? shard.buckets.erase(b)
                                             : std::next(b);
      }
      while (shard.buckets.size() >= per_shard) {
        shard.buckets.erase(shard.buckets.begin());
      }
    }
    it = shard.buckets.emplace(std::string(id), Bucket{burst, now}).first;
  }
  Bucket& b = it->second;
  const double elapsed =
      std::max(0.0, std::chrono::duration<double>(now - b.last).count());
  b.tokens = std::min(burst, b.tokens + elapsed * rate);
  b.last = std::max(b.last, now);
  if (b.tokens < 1.0) return false;
  b.tokens -= 1.0;
  return true;
}

void DpopProofValidator::purgeExpired(
    std::chrono::system_clock::time_point now) {
  store_->purgeExpired(now, maxReplayRetention());
}

}  // namespace catapult
