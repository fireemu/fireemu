#ifndef FEMU_AUTH_IMPORT_FIELDS_H
#define FEMU_AUTH_IMPORT_FIELDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Report a malformed local ID before a missing one. Email checks run only after both local ID checks. */
static inline uint32_t femu_auth_import_profile(bool id_text, size_t length, bool email_text, bool email, bool at)
  _ensures(return == (!id_text ? 1 : (length == 0 ? 2 : (!email_text ? 3 : (email && !at ? 4 : 0)))))
{
  if (!id_text) return 1U;
  if (length == 0U) return 2U;
  if (!email_text) return 3U;
  return email && !at ? 4U : 0U;
}

/* A phone type error precedes format validation and both precede the customAttributes type check. */
static inline uint32_t femu_auth_import_contact(bool phone_text, bool phone, bool number, bool claims_text)
  _ensures(return == (!phone_text ? 1 : (phone && !number ? 2 : (!claims_text ? 3 : 0))))
{
  if (!phone_text) return 1U;
  if (phone && !number) return 2U;
  return claims_text ? 0U : 3U;
}

/* Imports preserve a supplied empty field independently of a missing field. */
static inline void femu_auth_import_empty(bool name, size_t name_len, bool photo, size_t photo_len,
                                          _out bool *empty_name, _out bool *empty_photo)
  _ensures(*empty_name == (name && name_len == 0))
  _ensures(*empty_photo == (photo && photo_len == 0))
{
  *empty_name = name && name_len == 0U;
  *empty_photo = photo && photo_len == 0U;
}

/* Reserve a provider slot only when the preceding count is a writable index. */
static inline bool femu_auth_import_slot(size_t used, size_t capacity, _out size_t *next)
  _ensures(return == (used < capacity))
  _ensures(return ==> (*next == used + 1 && *next <= capacity))
  _ensures(!return ==> *next == used)
{
  *next = used;
  if (used >= capacity) return false;
  *next = used + 1U;
  return true;
}

/* Imported timestamps outside the open interval leave the generated dates intact. */
static inline bool femu_auth_import_millis(bool valid, bool present, int64_t millis)
  _ensures(return == (valid && present && millis > -1000000000000000000 && millis < 1000000000000000000))
{
  return valid && present && millis > -1000000000000000000LL && millis < 1000000000000000000LL;
}

/* A delimiter window is nonempty and wholly inside the input. Its end can also point to an empty suffix. */
static inline bool femu_auth_marker_span(size_t offset, size_t length, size_t size, _out size_t *end, _out size_t *suffix)
  _ensures(return == (length > 0 && (_specint)offset + (_specint)length <= (_specint)size))
  _ensures(return ==> (*end > offset && *end <= size && *end == offset + length && *suffix == size - *end))
  _ensures(!return ==> (*end == 0 && *suffix == 0))
{
  *end = 0U;
  *suffix = 0U;
  if (length == 0U || offset > size || length > size - offset) return false;
  *end = offset + length;
  *suffix = size - *end;
  return true;
}

/* The raw field takes priority. A supplied raw value suppresses even an incorrectly typed hash. */
static inline uint32_t femu_auth_password_source(bool raw_text, bool raw, bool hash_text, bool hash)
  _ensures(return == (!raw_text ? 1 : (raw ? 2 : (!hash_text ? 3 : (hash ? 4 : 0)))))
{
  if (!raw_text) return 1U;
  if (raw) return 2U;
  if (!hash_text) return 3U;
  return hash ? 4U : 0U;
}

#endif
