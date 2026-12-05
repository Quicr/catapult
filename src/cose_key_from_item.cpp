// Transitional bridge for src/cwt.cpp, which still decodes `cnf` COSE_Keys
// from libcbor items. Remove this file, its CMake entry and the guarded
// declaration in cose_key.hpp once cwt.cpp calls internal::decodeCoseKey.

#include <cbor.h>

#include <new>
#include <span>
#include <string>

#include "catapult/cose_key.hpp"
#include "catapult/error.hpp"
#include "catapult/internal/cbor_owned.hpp"
#include "catapult/internal/cbor_reader.hpp"
#include "catapult/internal/cose_key_decode.hpp"

namespace catapult {

// The item was loaded by loadStrict, so its encoding is valid strict CBOR;
// re-encoding it lets the one COSE_Key decoder handle both paths.
CosePublicKey CosePublicKey::fromItem(const cbor_item_t* item) {
  if (!item || !cbor_isa_map(item) || !cbor_map_is_definite(item)) {
    throw InvalidClaimValueError("COSE_Key: must be a definite-length map");
  }
  unsigned char* raw = nullptr;
  size_t capacity = 0;
  const size_t len = cbor_serialize_alloc(item, &raw, &capacity);
  const CborBufferPtr owned(raw);
  if (len == 0 || !owned) throw std::bad_alloc();
  internal::CborReader r(std::span<const uint8_t>(owned.get(), len));
  return internal::readCoseKey(r);
}

}  // namespace catapult
