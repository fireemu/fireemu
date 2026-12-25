#ifndef FEMU_AUTH_PROVIDER_RECORDS_H
#define FEMU_AUTH_PROVIDER_RECORDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The list callback stores one record and its sequence at the same index. The caller publishes the increment only if the record decoded. */
static inline bool femu_idp_collect_entry(size_t key, size_t prefix, size_t used, size_t capacity, _out size_t *len, _out size_t *next)
  _ensures(return == (key >= prefix && used < capacity))
  _ensures(return ==> *len + prefix == key && *next == used + 1 && *next <= capacity)
  _ensures(!return ==> *len == 0 && *next == used)
{
  *len = 0U;
  *next = used;
  if (key < prefix || used >= capacity) return false;
  *len = key - prefix;
  *next = used + 1U;
  return true;
}

/* An insertion at dest moves the preceding block one slot to the right. Both arrays share the smaller of their allocation limits. */
static inline bool femu_idp_move_rows(size_t dest, size_t index, size_t count, size_t limit, _out size_t *target, _out size_t *rows)
  _ensures(return == (dest < index && index < count && count <= limit))
  _ensures(return ==> *target == dest + 1 && *rows == index - dest && *target + *rows == index + 1)
  _ensures(return ==> dest < *target && *target <= index && *target + *rows <= count && *rows < limit)
  _ensures(!return ==> *target == 0 && *rows == 0)
{
  *target = 0U;
  *rows = 0U;
  if (dest >= index || index >= count || count > limit) return false;
  *target = dest + 1U;
  *rows = index - dest;
  return true;
}

/* A range starts with '<kind>/' and ends just before '<kind>0'. The counter key '<kind>seq' is two bytes longer. */
static inline bool femu_idp_range_lengths(size_t prefix, size_t bound, size_t key_space, size_t sequence_space,
                                          _out size_t *key_length, _out size_t *sequence_length)
  _ensures(return == (prefix <= bound && (_specint)prefix + 5 <= key_space && (_specint)prefix + 7 <= sequence_space))
  _ensures(return ==> *key_length == prefix + 5 && *key_length <= key_space && *sequence_length == prefix + 7 &&
                        *sequence_length <= sequence_space)
  _ensures(!return ==> *key_length == 0 && *sequence_length == 0)
{
  *key_length = 0U;
  *sequence_length = 0U;
  if (prefix > bound || prefix > key_space || key_space - prefix < 5U) return false;
  if (prefix > sequence_space || sequence_space - prefix < 7U) return false;
  *key_length = prefix + 5U;
  *sequence_length = prefix + 7U;
  return true;
}

/* A valid page cursor names the final visible row and must leave at least one following row. */
static inline bool femu_idp_page_cursor(size_t count, size_t start, size_t shown, _out size_t *index)
  _ensures(return == (shown > 0 && (_specint)start + shown < count))
  _ensures(return ==> *index == start + shown - 1 && start <= *index && *index + 1 < count)
  _ensures(!return ==> *index == count)
{
  *index = count;
  if (start >= count || shown == 0U || shown >= count - start) return false;
  *index = start + shown - 1U;
  return true;
}

/* Copying a stored document omits the fixed-width sequence. SAML rows carry a binary sequence and the others carry decimal digits followed by a space. */
static inline bool femu_idp_document_range(size_t len, bool saml, _out size_t *start, _out size_t *bytes)
  _ensures(return == (len >= (saml ? 8 : 21)))
  _ensures(return ==> *start == (saml ? 8 : 21) && *bytes + *start == len && *start <= len)
  _ensures(!return ==> *start == 0 && *bytes == 0)
{
  size_t offset = saml ? 8U : 21U;
  *start = 0U;
  *bytes = 0U;
  if (len < offset) return false;
  *start = offset;
  *bytes = len - offset;
  return true;
}

#endif
