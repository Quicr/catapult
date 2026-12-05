#include "catapult/key_resolver.hpp"

#include <algorithm>

#include "catapult/crypto.hpp"

namespace catapult {

void StaticKeyResolver::add(
    std::string kid, int64_t alg,
    std::shared_ptr<const CryptographicAlgorithm> algorithm,
    std::vector<std::string> issuers) {
  if (!algorithm) {
    throw MissingKeyError("null algorithm supplied to StaticKeyResolver::add");
  }
  Key key{std::move(kid), alg};
  auto [it, added] = entries_.insert_or_assign(
      key, Entry{std::move(algorithm), std::move(issuers)});
  (void)it;
  if (added) order_.push_back(std::move(key));
  reindex();
}

StaticKeyResolver::StaticKeyResolver(const StaticKeyResolver& other)
    : entries_(other.entries_), order_(other.order_) {
  reindex();
}

StaticKeyResolver& StaticKeyResolver::operator=(
    const StaticKeyResolver& other) {
  if (this != &other) {
    entries_ = other.entries_;
    order_ = other.order_;
    reindex();
  }
  return *this;
}

// The candidates view this resolver's own map nodes, which stay put across
// rehashes and moves; a copy rebuilds them over its own nodes.
void StaticKeyResolver::reindex() {
  byAlg_.clear();
  for (const Key& k : order_) {
    const auto it = entries_.find(k);
    byAlg_[k.alg].push_back(
        Candidate{it->first.kid, it->second.algorithm.get()});
  }
}

std::span<const KeyResolver::Candidate> StaticKeyResolver::candidates(
    int64_t alg) const {
  const auto it = byAlg_.find(alg);
  if (it == byAlg_.end()) return {};
  return it->second;
}

bool StaticKeyResolver::allowsIssuer(
    std::string_view kid, int64_t alg,
    std::optional<std::string_view> iss) const {
  auto it = entries_.find(Key{std::string(kid), alg});
  if (it == entries_.end()) return false;
  const auto& allowed = it->second.issuers;
  if (allowed.empty()) return true;
  return iss &&
         std::find(allowed.begin(), allowed.end(), *iss) != allowed.end();
}

const CryptographicAlgorithm& StaticKeyResolver::resolve(std::string_view kid,
                                                         int64_t alg) const {
  auto it = entries_.find(Key{std::string(kid), alg});
  if (it == entries_.end()) {
    // Deliberately do not echo the caller-provided kid back into the error
    // string: kids can carry attacker-controlled content and logging them
    // verbatim through validation-error surfaces is a foot-gun. The alg
    // is a small integer identifier and is safe to include.
    throw MissingKeyError("no verifier registered for the presented alg " +
                          std::to_string(alg));
  }
  return *it->second.algorithm;
}

const CryptographicAlgorithm* StaticKeyResolver::find(std::string_view kid,
                                                      int64_t alg) const {
  auto it = entries_.find(Key{std::string(kid), alg});
  return it == entries_.end() ? nullptr : it->second.algorithm.get();
}

std::size_t StaticKeyResolver::size() const noexcept { return entries_.size(); }

}  // namespace catapult
