#ifndef FEMU_AUTHCFG_MASK_H
#define FEMU_AUTHCFG_MASK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_AUTHCFG_IDENT(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 95)
#define FEMU_AUTHCFG_TAIL(c) ((c) == 46 || ((c) >= 48 && (c) <= 57))

/* A dot ends an identifier. Neither dots nor digits may begin one. */
static inline bool femu_authcfg_mask_byte(uint8_t ch, bool start)
  _ensures(return == (FEMU_AUTHCFG_IDENT(ch) || (!start && FEMU_AUTHCFG_TAIL(ch))))
{
  if (ch == '_' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) return true;
  if (start) return false;
  return ch == '.' || (ch >= '0' && ch <= '9');
}

#define FEMU_AUTHCFG_VALID_AT(s, k) (FEMU_AUTHCFG_IDENT(s[k]) || (k > 0 && s[k - 1] != 46 && FEMU_AUTHCFG_TAIL(s[k])))

/* A nonempty sequence of dotted identifiers, with no empty segment at either end or between dots. */
static inline bool femu_authcfg_mask_path(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && s[len - 1] != 46 && _forall(size_t k, k < len ==> FEMU_AUTHCFG_VALID_AT(s, k))))
{
  if (len == 0U || s[len - 1U] == '.') return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len > 0 && len <= s._length && s[len - 1] != 46)
    _invariant(_forall(size_t k, k < i ==> FEMU_AUTHCFG_VALID_AT(s, k)))
    _decreases(len - i)
  {
    if (!femu_authcfg_mask_byte(s[i], i == 0U || s[i - 1U] == '.')) return false;
    i++;
  }
  return true;
}

#undef FEMU_AUTHCFG_VALID_AT
#undef FEMU_AUTHCFG_TAIL
#undef FEMU_AUTHCFG_IDENT

/* A duplicate succeeds even at capacity. Only a new accepted path advances the write position. */
static inline bool femu_authcfg_mask_insert(size_t count, size_t capacity, bool duplicate, _out size_t *after)
  _ensures(return == (duplicate || count < capacity))
  _ensures(*after == (duplicate || count >= capacity ? count : count + 1))
  _ensures(*after != count ==> (count < capacity && *after <= capacity))
{
  *after = count;
  if (duplicate) return true;
  if (count >= capacity) return false;
  *after = count + 1U;
  return true;
}

#endif
