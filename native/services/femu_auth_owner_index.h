#ifndef FEMU_AUTH_OWNER_INDEX_H
#define FEMU_AUTH_OWNER_INDEX_H

#include "femu_slice.h"

/* The original and lowercase spellings can have different byte lengths. Return precisely the suffix of the normalized key. */
static inline femu_slice_t auth_stored_email(femu_slice_t key)
  _requires(key.ptr != NULL && key.len >= 6)
  _ensures(return.ptr == key.ptr + 6 && return.len + 6 == key.len)
{
  return (femu_slice_t){key.ptr + 6U, key.len - 6U};
}

/* Keep the smallest UID in the original lookup key. Only shared keys need secondary entries. A zero separator cannot occur in a phone number or in a percent-encoded provider key. */
typedef struct {
  femu_slice_t key;
  const char *prefix;
  femu_slice_t suffix;
} auth_owner_index_t;

static inline auth_owner_index_t auth_phone_index(femu_slice_t key, femu_slice_t phone)
  _ensures(return.key.ptr == key.ptr && return.key.len == key.len && return.prefix != NULL)
  _ensures(return.suffix.ptr == phone.ptr && return.suffix.len == phone.len)
{
  return (auth_owner_index_t){key, "phoneown/", phone};
}

static inline auth_owner_index_t auth_provider_index(femu_slice_t key)
  _ensures(return.key.ptr == key.ptr && return.key.len == key.len && return.prefix != NULL)
  _ensures(return.suffix.ptr == key.ptr && return.suffix.len == key.len)
{
  return (auth_owner_index_t){key, "idpown/", key};
}

#endif
