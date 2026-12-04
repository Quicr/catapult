/**
 * @file c4m_common.hpp
 * @brief Shared helpers for the c4m_generate / c4m_validate command-line
 *        tools: blob encodings, key files, and argument parsing.
 */

#pragma once

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "catapult/catapult.hpp"

namespace c4m_tools {

using Bytes = std::vector<uint8_t>;

/// Thrown for bad command lines and unreadable inputs (exit code 2).
class UsageError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// Read a whole file, or stdin when `path` is "-".
inline Bytes readInput(const std::string& path) {
  if (path == "-") {
    std::cin >> std::noskipws;
    return Bytes(std::istreambuf_iterator<char>(std::cin),
                 std::istreambuf_iterator<char>());
  }
  std::ifstream in(path, std::ios::binary);
  if (!in) throw UsageError("cannot read " + path);
  return Bytes(std::istreambuf_iterator<char>(in),
               std::istreambuf_iterator<char>());
}

/// Write bytes to a file, or stdout when `path` is empty or "-".
inline void writeOutput(const std::string& path, std::string_view data) {
  if (path.empty() || path == "-") {
    std::cout << data;
    std::cout.flush();
    return;
  }
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) throw UsageError("cannot write " + path);
  out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

// ---------------------------------------------------------------------------
// Blob encodings: raw CBOR, hex, base64 / base64url
// ---------------------------------------------------------------------------

enum class BlobFormat { Auto, Raw, Hex, Base64 };

inline BlobFormat parseBlobFormat(std::string_view s) {
  if (s == "auto") return BlobFormat::Auto;
  if (s == "raw" || s == "cbor" || s == "bin") return BlobFormat::Raw;
  if (s == "hex") return BlobFormat::Hex;
  if (s == "base64" || s == "b64" || s == "base64url")
    return BlobFormat::Base64;
  throw UsageError("unknown format '" + std::string(s) +
                   "' (expected auto, raw, hex or base64)");
}

inline std::string blobFormatName(BlobFormat f) {
  switch (f) {
    case BlobFormat::Raw:
      return "raw";
    case BlobFormat::Hex:
      return "hex";
    case BlobFormat::Base64:
      return "base64";
    default:
      return "auto";
  }
}

inline std::string toHex(std::span<const uint8_t> data) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (uint8_t b : data) {
    out.push_back(digits[b >> 4]);
    out.push_back(digits[b & 0x0f]);
  }
  return out;
}

inline std::string stripWhitespace(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (!std::isspace(static_cast<unsigned char>(c))) out.push_back(c);
  }
  return out;
}

inline Bytes fromHex(std::string_view s) {
  std::string clean = stripWhitespace(s);
  if (clean.starts_with("0x") || clean.starts_with("0X")) clean.erase(0, 2);
  if (clean.size() % 2 != 0) throw UsageError("hex input has odd length");
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  Bytes out;
  out.reserve(clean.size() / 2);
  for (size_t i = 0; i < clean.size(); i += 2) {
    int hi = nibble(clean[i]);
    int lo = nibble(clean[i + 1]);
    if (hi < 0 || lo < 0) throw UsageError("invalid hex character");
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

/// Accepts standard base64 or base64url, with or without padding.
inline Bytes fromBase64(std::string_view s) {
  std::string clean = stripWhitespace(s);
  while (!clean.empty() && clean.back() == '=') clean.pop_back();
  for (char& c : clean) {
    if (c == '+') c = '-';
    if (c == '/') c = '_';
  }
  return catapult::base64UrlDecode(clean);
}

template <typename Pred>
bool looksLikeText(std::span<const uint8_t> data, Pred ok) {
  bool any = false;
  for (uint8_t b : data) {
    char c = static_cast<char>(b);
    if (std::isspace(static_cast<unsigned char>(c))) continue;
    if (!ok(c)) return false;
    any = true;
  }
  return any;
}

/// Decode a blob in the given format. `Auto` picks hex, then base64, then
/// raw CBOR; a COSE message never starts with a printable byte, so raw input
/// is never mistaken for text. `detected` reports the format used.
inline Bytes decodeBlob(const Bytes& input, BlobFormat format,
                        BlobFormat* detected = nullptr) {
  std::string_view text(reinterpret_cast<const char*>(input.data()),
                        input.size());
  if (format == BlobFormat::Auto) {
    auto isHex = [](char c) {
      return std::isxdigit(static_cast<unsigned char>(c)) != 0;
    };
    auto isB64 = [](char c) {
      return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '-' ||
             c == '_' || c == '+' || c == '/' || c == '=';
    };
    std::string clean = stripWhitespace(text);
    bool hexPrefixed = clean.starts_with("0x") || clean.starts_with("0X");
    if (hexPrefixed || (clean.size() % 2 == 0 && looksLikeText(input, isHex))) {
      format = BlobFormat::Hex;
    } else if (looksLikeText(input, isB64)) {
      format = BlobFormat::Base64;
    } else {
      format = BlobFormat::Raw;
    }
  }
  if (detected) *detected = format;
  switch (format) {
    case BlobFormat::Hex:
      return fromHex(text);
    case BlobFormat::Base64:
      return fromBase64(text);
    default:
      return input;
  }
}

inline std::string encodeBlob(std::span<const uint8_t> data,
                              BlobFormat format) {
  switch (format) {
    case BlobFormat::Raw:
      return std::string(data.begin(), data.end());
    case BlobFormat::Hex:
      return toHex(data);
    default:
      return catapult::base64UrlEncodeImpl(data);
  }
}

// ---------------------------------------------------------------------------
// Algorithms
// ---------------------------------------------------------------------------

inline int64_t parseAlg(std::string_view s) {
  std::string u(s);
  std::transform(u.begin(), u.end(), u.begin(),
                 [](unsigned char c) { return std::toupper(c); });
  if (u == "ES256") return catapult::ALG_ES256;
  if (u == "ES384") return catapult::ALG_ES384;
  if (u == "PS256") return catapult::ALG_PS256;
  if (u == "EDDSA" || u == "ED25519") return catapult::ALG_EDDSA;
  if (u == "HS256" || u == "HMAC256" || u == "HMAC256/256")
    return catapult::ALG_HMAC256_256;
  throw UsageError("unknown algorithm '" + std::string(s) +
                   "' (expected ES256, ES384, PS256, EdDSA or HS256)");
}

inline std::string algName(int64_t alg) {
  switch (alg) {
    case catapult::ALG_ES256:
      return "ES256";
    case catapult::ALG_ES384:
      return "ES384";
    case catapult::ALG_PS256:
      return "PS256";
    case catapult::ALG_EDDSA:
      return "EdDSA";
    case catapult::ALG_HMAC256_256:
      return "HS256";
    default:
      return "alg(" + std::to_string(alg) + ")";
  }
}

// ---------------------------------------------------------------------------
// Asymmetric keys (PEM or DER, public or private)
// ---------------------------------------------------------------------------

struct OsslPkeyFree {
  void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct OsslBioFree {
  void operator()(BIO* b) const { BIO_free(b); }
};
using OsslPkey = std::unique_ptr<EVP_PKEY, OsslPkeyFree>;
using OsslBio = std::unique_ptr<BIO, OsslBioFree>;

struct LoadedKey {
  bool has_private = false;
  Bytes private_der;  ///< traditional / PKCS#8 DER, when has_private
  Bytes public_der;   ///< SubjectPublicKeyInfo DER
  int64_t alg = 0;    ///< COSE algorithm implied by the key type
};

inline int noPassword(char*, int, int, void*) { return 0; }

inline int64_t algForKey(EVP_PKEY* pkey) {
  int id = EVP_PKEY_get_base_id(pkey);
  if (id == EVP_PKEY_RSA || id == EVP_PKEY_RSA_PSS) return catapult::ALG_PS256;
  if (id == EVP_PKEY_ED25519) return catapult::ALG_EDDSA;
  if (id == EVP_PKEY_EC) {
    char group[64] = {0};
    size_t len = 0;
    if (EVP_PKEY_get_group_name(pkey, group, sizeof(group), &len) == 1) {
      std::string_view g(group, len);
      if (g == "prime256v1" || g == "P-256") return catapult::ALG_ES256;
      if (g == "secp384r1" || g == "P-384") return catapult::ALG_ES384;
    }
    throw UsageError("unsupported EC curve (expected P-256 or P-384)");
  }
  throw UsageError("unsupported key type (expected EC, RSA or Ed25519)");
}

inline Bytes derFrom(EVP_PKEY* pkey, bool priv) {
  unsigned char* buf = nullptr;
  int len = priv ? i2d_PrivateKey(pkey, &buf) : i2d_PUBKEY(pkey, &buf);
  if (len <= 0) throw UsageError("cannot serialize key");
  Bytes out(buf, buf + len);
  OPENSSL_free(buf);
  return out;
}

/// Load a PEM or DER key file holding either a private key or a public key.
/// Encrypted PEM keys are rejected rather than prompting for a password.
inline LoadedKey loadAsymmetricKey(const Bytes& data) {
  OsslPkey pkey;
  bool priv = false;
  std::string_view text(reinterpret_cast<const char*>(data.data()),
                        data.size());
  if (text.find("-----BEGIN") != std::string_view::npos) {
    if (text.find("ENCRYPTED") != std::string_view::npos) {
      throw UsageError("encrypted PEM keys are not supported");
    }
    OsslBio bio(BIO_new_mem_buf(data.data(), static_cast<int>(data.size())));
    if (text.find("PRIVATE KEY") != std::string_view::npos) {
      pkey.reset(
          PEM_read_bio_PrivateKey(bio.get(), nullptr, noPassword, nullptr));
      priv = true;
    } else {
      pkey.reset(PEM_read_bio_PUBKEY(bio.get(), nullptr, noPassword, nullptr));
    }
  } else {
    const unsigned char* p = data.data();
    pkey.reset(d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(data.size())));
    priv = pkey != nullptr;
    if (!pkey) {
      p = data.data();
      pkey.reset(d2i_PUBKEY(nullptr, &p, static_cast<long>(data.size())));
    }
  }
  if (!pkey) {
    throw UsageError(
        "cannot parse key (expected a PEM or DER public/private "
        "key)");
  }
  LoadedKey key;
  key.alg = algForKey(pkey.get());
  key.has_private = priv;
  if (priv) key.private_der = derFrom(pkey.get(), true);
  key.public_der = derFrom(pkey.get(), false);
  return key;
}

inline LoadedKey loadAsymmetricKeyFile(const std::string& path) {
  return loadAsymmetricKey(readInput(path));
}

/// HMAC secrets: hex, base64 or raw bytes (auto-detected like tokens).
inline Bytes loadSecretFile(const std::string& path, BlobFormat format) {
  Bytes raw = readInput(path);
  // A trailing newline from `echo` or an editor is not part of the secret.
  while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r'))
    raw.pop_back();
  return decodeBlob(raw, format);
}

/// Build the COSE algorithm object used to sign or verify the token.
inline std::unique_ptr<catapult::CryptographicAlgorithm> makeTokenAlgorithm(
    int64_t alg, const std::string& key_path, BlobFormat key_format,
    bool need_private) {
  using namespace catapult;
  if (alg == ALG_HMAC256_256) {
    return std::make_unique<HmacSha256Algorithm>(
        loadSecretFile(key_path, key_format));
  }
  if (alg != ALG_ES256 && alg != ALG_PS256) {
    throw UsageError("token algorithm must be ES256, PS256 or HS256, not " +
                     algName(alg));
  }
  LoadedKey key = loadAsymmetricKeyFile(key_path);
  if (key.alg != alg) {
    throw UsageError("key type is " + algName(key.alg) + " but algorithm is " +
                     algName(alg));
  }
  if (need_private && !key.has_private) {
    throw UsageError("signing needs a private key; " + key_path +
                     " holds only a public key");
  }
  if (alg == ALG_ES256) {
    return need_private ? std::make_unique<Es256Algorithm>(key.private_der,
                                                           key.public_der)
                        : std::make_unique<Es256Algorithm>(key.public_der);
  }
  return need_private
             ? std::make_unique<Ps256Algorithm>(key.private_der, key.public_der)
             : std::make_unique<Ps256Algorithm>(key.public_der);
}

// ---------------------------------------------------------------------------
// MOQT request parsing
// ---------------------------------------------------------------------------

/// Action by name (case-insensitive, e.g. "publish") or number.
inline int parseAction(std::string_view s) {
  using namespace catapult;
  std::string u(s);
  std::transform(u.begin(), u.end(), u.begin(),
                 [](unsigned char c) { return std::toupper(c); });
  for (int a = moqt_actions::MIN_ACTION; a <= moqt_actions::MAX_ACTION; ++a) {
    if (moqt_actions::action_name(a) == u) return a;
  }
  try {
    size_t used = 0;
    int a = std::stoi(u, &used);
    if (used == u.size() && moqt_actions::is_valid_action(a)) return a;
  } catch (const std::exception&) {
  }
  throw UsageError("unknown MOQT action '" + std::string(s) + "'");
}

/// Split on '/'; "live/sports" → {"live", "sports"}. Empty → empty tuple.
inline std::vector<std::string> splitNamespace(std::string_view s) {
  std::vector<std::string> out;
  if (s.empty()) return out;
  size_t start = 0;
  while (true) {
    size_t slash = s.find('/', start);
    out.emplace_back(s.substr(start, slash - start));
    if (slash == std::string_view::npos) break;
    start = slash + 1;
  }
  return out;
}

inline catapult::MoqtTrackNamespace toTrackNamespace(
    const std::vector<std::string>& fields) {
  std::vector<Bytes> raw;
  for (const auto& f : fields) raw.emplace_back(f.begin(), f.end());
  return catapult::MoqtTrackNamespace(std::move(raw));
}

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

/// Minimal `--name value` / `--flag` parser.
class Args {
 public:
  Args(int argc, char** argv, int first) {
    for (int i = first; i < argc; ++i) args_.emplace_back(argv[i]);
  }

  bool done() const { return pos_ >= args_.size(); }
  const std::string& peek() const { return args_[pos_]; }
  std::string next() { return args_[pos_++]; }

  std::string value(const std::string& flag) {
    if (done()) throw UsageError(flag + " needs a value");
    return next();
  }

  int64_t intValue(const std::string& flag) {
    std::string v = value(flag);
    try {
      size_t used = 0;
      int64_t n = std::stoll(v, &used);
      if (used == v.size()) return n;
    } catch (const std::exception&) {
    }
    throw UsageError(flag + " expects an integer, got '" + v + "'");
  }

 private:
  std::vector<std::string> args_;
  size_t pos_ = 0;
};

}  // namespace c4m_tools
