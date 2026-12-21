#ifndef FEMU_AUTH_OWNER_RULES_H
#define FEMU_AUTH_OWNER_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Count a scalar as one selector and an array by its items. Saturate an unrepresentable count so it cannot pass an admission limit. */
static inline size_t femu_auth_selector_total(size_t total, bool scalar, size_t count, size_t limit)
  _requires(total <= limit)
  _ensures((_specint)return == ((_specint)total + (scalar ? 1 : (_specint)count) > (_specint)limit ?
                                (_specint)limit : (_specint)total + (scalar ? 1 : (_specint)count)))
{
  size_t extra = scalar ? 1U : count;
  return extra > limit - total ? limit : total + extra;
}

/* Validate each federated field in input order. A missing raw ID takes priority over a reserved provider ID. */
static inline uint32_t femu_auth_identity_field(size_t slot, bool absent, bool text, size_t length, bool reserved)
  _ensures(return == (absent ? (slot < 2 ? 1 : 0) : (!text ? 2 : (slot < 2 && length == 0 ? 1 :
                        (slot == 1 && reserved ? 3 : 4)))))
{
  if (absent) return slot < 2U ? 1U : 0U;
  if (!text) return 2U;
  if (slot < 2U && length == 0U) return 1U;
  return slot == 1U && reserved ? 3U : 4U;
}

/* Null and missing optional members leave the default unchanged. Other wrong kinds are errors. */
static inline uint32_t femu_auth_optional_value(bool absent, bool text)
  _ensures(return == (absent ? 0 : (text ? 1 : 2)))
{
  if (absent) return 0U;
  return text ? 1U : 2U;
}

static inline bool femu_auth_optional_bool(bool absent, bool boolean, bool value, bool fallback, _out bool *out)
  _ensures(return == (absent || boolean))
  _ensures(*out == (!absent && boolean ? value : fallback))
{
  *out = !absent && boolean ? value : fallback;
  return absent || boolean;
}

/* Reserve one byte per input byte only for a supported international number. */
static inline bool femu_auth_phone_length(size_t length, uint8_t first)
  _ensures(return == (length >= 2 && length <= 64 && first == 43))
{
  return length >= 2U && length <= 64U && first == 43U;
}

/* Starting after the plus, consume a mapped keypad digit, a separator or an invalid symbol. Zero signals failure. */
static inline size_t femu_auth_phone_step(size_t used, uint8_t kept, size_t capacity)
  _requires(used > 0 && used <= capacity)
  _ensures(return <= capacity)
  _ensures(return == (kept == 1 ? 0 : (kept == 0 ? used : (used == capacity ? 0 : used + 1))))
  _ensures(return > used ==> used < capacity)
{
  if (kept == 1U) return 0U;
  if (kept == 0U) return used;
  if (used == capacity) return 0U;
  return used + 1U;
}

/* A matching primary owner can reuse the number only if the secondary range is empty. Keep allocation failure distinct. */
static inline uint32_t femu_auth_phone_owner(bool found, bool same, bool scanned, bool another)
  _ensures(return == (!found ? 0 : (!same ? 1 : (!scanned ? 2 : (another ? 1 : 0)))))
{
  if (!found) return 0U;
  if (!same) return 1U;
  if (!scanned) return 2U;
  return another ? 1U : 0U;
}

/* No entry, delete only the secondary row, delete the primary row or promote the first remaining secondary. */
static inline uint32_t femu_auth_owner_removal(bool found, bool primary, bool successor)
  _ensures(return == (!found ? 0 : (!primary ? 1 : (successor ? 3 : 2))))
{
  if (!found) return 0U;
  if (!primary) return 1U;
  return successor ? 3U : 2U;
}

/* Empty copied fields may have null storage. */
static inline bool femu_auth_owner_copy_ok(size_t key, bool key_copy, size_t value, bool value_copy)
  _ensures(return == ((key == 0 || key_copy) && (value == 0 || value_copy)))
{
  return (key == 0U || key_copy) && (value == 0U || value_copy);
}

/* Stage insertion and removal against the same set of secondary indexes. */
static inline bool femu_auth_user_indexes(size_t email, size_t phone, size_t providers, size_t capacity,
                                          _out bool *email_index, _out bool *phone_index)
  _ensures(return == (providers <= capacity))
  _ensures(*email_index == (email > 0) && *phone_index == (phone > 0))
{
  *email_index = email != 0U;
  *phone_index = phone != 0U;
  return providers <= capacity;
}

#endif
