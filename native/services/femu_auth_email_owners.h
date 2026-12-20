#ifndef FEMU_AUTH_EMAIL_OWNERS_H
#define FEMU_AUTH_EMAIL_OWNERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Replace email/ with emailown/ and add a NUL before the UID. The key may end at that separator for a range scan. */
static inline size_t femu_auth_owner_key_shape(size_t key, size_t uid, size_t limit, _out size_t *separator)
  _ensures((_specint)return == (key >= 6 && (_specint)key + 4 + (_specint)uid <= (_specint)limit ?
                                (_specint)key + 4 + (_specint)uid : 0))
  _ensures(return == 0 ==> *separator == 0)
  _ensures(return > 0 ==> *separator >= 9 && *separator < return && (_specint)*separator == (_specint)key + 3 &&
                          (_specint)*separator + 1 + (_specint)uid == (_specint)return)
{
  *separator = 0U;
  if (key < 6U || key > limit || limit - key < 4U || uid > limit - key - 4U) return 0U;
  *separator = key + 3U;
  return key + 4U + uid;
}

/* Decode one stored decimal digit with the unsigned wraparound used by the sequence counter. */
static inline uint64_t femu_auth_order_step(uint64_t value, uint8_t byte)
  _ensures((_specint)return == ((_specint)value * 10 + (_specint)byte + 18446744073709551568) % 18446744073709551616)
{
  return value * 10ULL + (uint64_t)byte - 48ULL;
}

/* Compare at most the twenty bytes of an order key and stay within both borrowed values. */
static inline size_t femu_auth_order_width(size_t a, size_t b)
  _ensures(return <= a && return <= b && return <= 20)
  _ensures(return == a || return == b || return == 20)
{
  size_t smaller = a < b ? a : b;
  return smaller < 20U ? smaller : 20U;
}

/* Keys with no recorded sequence sort last. For truncated keys break equal-prefix ties by length. */
static inline int32_t femu_auth_order_cmp(size_t a, size_t b, int32_t order)
  _ensures(return == (a == 0 ? (b == 0 ? 0 : 1) : (b == 0 ? -1 : (order != 0 ? order :
                       (a < b && a < 20 ? -1 : (b < a && b < 20 ? 1 : 0))))))
{
  if (a == 0U) return b == 0U ? 0 : 1;
  if (b == 0U) return -1;
  if (order != 0) return order;
  if (a < b && a < 20U) return -1;
  return b < a && b < 20U ? 1 : 0;
}

/* Add the active owner slot or another batch of entries within the allocator's element limit. */
static inline size_t femu_auth_owner_buffer(size_t used, size_t extra, size_t limit)
  _ensures((_specint)return == ((_specint)used + (_specint)extra <= (_specint)limit ? (_specint)used + (_specint)extra : 0))
{
  if (used > limit || extra > limit - used) return 0U;
  return used + extra;
}

/* Distinguish a failed key allocation from a missing owner. */
static inline uint32_t femu_auth_active_state(bool allocated, bool found)
  _ensures(return == (!allocated ? 0 : (found ? 2 : 1)))
{
  if (!allocated) return 0U;
  return found ? 2U : 1U;
}

/* A new order entry is needed only if the address already has a live owner. */
static inline uint32_t femu_auth_import_owner(bool active, bool scanned, size_t count)
  _ensures(return == (active ? 1 : (!scanned ? 0 : (count > 0 ? 1 : 2))))
{
  if (active) return 1U;
  if (!scanned) return 0U;
  return count == 0U ? 2U : 1U;
}

/* A failed key allocation must never make an address appear free. */
static inline bool femu_auth_email_reservation(bool allocated, bool active, bool self)
  _ensures(return == (!allocated || (active && !self)))
{
  return !allocated || (active && !self);
}

/* Remember a match with the lookup owner even when later records have different UIDs. */
static inline bool femu_auth_owner_seen(bool active, bool recorded, bool same)
  _ensures(return == (recorded || (active && same)))
{
  return recorded || (active && same);
}

static inline bool femu_auth_owner_suffix(size_t prefix, size_t key, _out size_t *length)
  _ensures(return == (prefix <= key))
  _ensures(*length == (prefix <= key ? key - prefix : 0))
{
  *length = prefix <= key ? key - prefix : 0U;
  return prefix <= key;
}

#endif
