#ifndef FEMU_STORAGE_FIELDS_H
#define FEMU_STORAGE_FIELDS_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

#define ST_ENFORCED(s) (s[0] == 101 && s[1] == 110 && s[2] == 102 && s[3] == 111 && s[4] == 114 && s[5] == 99 && s[6] == 101 && s[7] == 100)
#define ST_INHERITED(s) (s[0] == 105 && s[1] == 110 && s[2] == 104 && s[3] == 101 && s[4] == 114 && s[5] == 105 && s[6] == 116 && s[7] == 101 && s[8] == 100)

static inline bool femu_storage_pap_valid(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 8 && ST_ENFORCED(s)) || (n == 9 && ST_INHERITED(s))))
{
  if (n == 8U) return ST_ENFORCED(s);
  if (n == 9U) return ST_INHERITED(s);
  return false;
}

/* Token states: 0 expects a name, 1 reads a name, 2 follows a group, 3 rejects. */
#define ST_SPACE(c) (c == 32 || c == 9 || c == 10 || c == 13)
#define ST_TOKEN(t,c) (ST_SPACE(c) ? t : (c < 32 || c == 127) ? 3 : (c == 40 || c == 47) ? (t == 1 ? 0 : 3) : \
                       c == 44 ? (t == 0 ? 3 : 0) : c == 41 ? (t == 0 ? 3 : 2) : (t == 2 ? 3 : 1))

static inline uint32_t femu_storage_field_token(uint32_t t, uint8_t c)
  _requires(t <= 2)
  _ensures(return == ST_TOKEN(t,c))
  _ensures(return <= 3)
{
  if (ST_SPACE(c)) return t;
  if (c < 32U || c == 127U) return 3U;
  if (c == 40U || c == 47U) return t == 1U ? 0U : 3U;
  if (c == 44U) return t == 0U ? 3U : 0U;
  if (c == 41U) return t == 0U ? 3U : 2U;
  return t == 2U ? 3U : 1U;
}

/* Validate before any write. Count path edges as well as open groups to bound mask recursion. */
static inline bool femu_storage_fields_valid(_array const uint8_t *s, size_t n, _array uint8_t *parents, _out size_t *stop, _out size_t *open, _out uint32_t *token)
  _requires(n <= s._length)
  _requires(64 <= parents._length)
  _ensures(return ==> n > 0)
  _ensures(*stop < n && *token != 3 && s[*stop] == 41 ==> *open == 0)
  _ensures(*stop < n && *token != 3 && s[*stop] != 41 ==> *stop >= 64)
  _ensures(*stop <= n && *open <= 64 && *token <= 3)
  _ensures(return == (*stop == n && *open == 0 && (*token == 1 || *token == 2)))
  _ensures(*stop < n ==> (*token == 3 || s[*stop] == 40 || s[*stop] == 41 || s[*stop] == 47))
{
  *stop = 0U;
  *open = 0U;
  *token = 0U;
  size_t i = 0U;
  size_t depth = 0U;
  /* Each group saves the base depth to restore when its children end. */
  size_t base = 0U;
  size_t edges = 0U;
  uint32_t t = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && depth <= base && base <= edges && edges <= 64 && edges <= i && t <= 2 && (i > 0 || t == 0) && 64 <= parents._length)
    _decreases(n - i)
  {
    uint8_t c = s[i];
    t = femu_storage_field_token(t, c);
    if (t == 3U || ((c == 40U || c == 47U) && edges == 64U) || (c == 41U && depth == 0U)) {
      *stop = i;
      *open = depth;
      *token = t;
      return false;
    }
    if (c == 41U) {
      size_t idx = depth - 1U;
      size_t saved = (size_t)parents[idx];
      depth = idx;
      base = saved >= depth && saved < base ? saved : depth;
      edges = base;
    }
    if (c == 40U || c == 47U) edges = edges + 1U;
    if (c == 40U) {
      parents[depth] = (uint8_t)base;
      depth = depth + 1U;
      base = edges;
    }
    if (c == 44U) edges = base;
    i++;
  }
  *stop = i;
  *open = depth;
  *token = t;
  return depth == 0U && t != 0U;
}
#undef ST_TOKEN
#undef ST_SPACE
#undef ST_INHERITED
#undef ST_ENFORCED
#endif
