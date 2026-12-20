#ifndef FEMU_STORAGE_CONFIG_RULES_H
#define FEMU_STORAGE_CONFIG_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_same.h"

/* A zero result means that the next name, record or terminating byte would exceed the available slots. */
static inline size_t sc_next_slot(size_t count, size_t limit)
  _ensures((_specint)return == (count < limit ? (_specint)count + 1 : 0))
  _ensures(return <= limit)
{
  return count < limit ? count + 1U : 0U;
}

/* Both lookup and insertion use the same table order. Unrecognized selectors follow the original key path fallback. */
static inline uint32_t sc_list(uint32_t list)
  _ensures(return == (list == 0 ? 0 : list == 1 ? 1 : 2))
  _ensures(return < 3)
{
  return list < 2U ? list : 2U;
}

enum { SC_MISS = 0, SC_MATCH = 1, SC_STAR = 2 };

/* A wildcard takes precedence even if an exact origin also occurs. Header names alone use ASCII case folding. */
static inline uint32_t sc_name_match(_array const uint8_t *a, size_t n, _array const uint8_t *b, size_t m, bool wildcard, bool fold)
  _requires(n <= a._length && m <= b._length)
  _ensures(return <= 2)
  _ensures((return == 2) == (wildcard && n == 1 && a[0] == 42))
  _ensures((return != 2 && fold) ==> (return == 1) == (n == m && _forall(size_t j, j < n ==> FEMU_SVC_LOWER(a[j]) == FEMU_SVC_LOWER(b[j]))))
  _ensures((return != 2 && !fold) ==> (return == 1) == (n == m && _forall(size_t j, j < n ==> a[j] == b[j])))
{
  if (wildcard && n == 1U && a[0] == '*') return SC_STAR;
  bool same = fold ? femu_svc_ieq(a, n, b, m) : femu_svc_same(a, n, b, m);
  return same ? SC_MATCH : SC_MISS;
}

/* Both CORS arrays reject a wrong type before checking their respective limits. */
enum { SC_ARRAY_OK = 0, SC_NOT_ARRAY = 1, SC_TOO_MANY = 2 };
static inline uint32_t sc_array_status(uint32_t kind, size_t count, size_t limit)
  _ensures(return == (kind != 5 ? 1 : count > limit ? 2 : 0))
{
  if (kind != 5U) return SC_NOT_ARRAY;
  return count > limit ? SC_TOO_MANY : SC_ARRAY_OK;
}

static inline bool sc_max_age(bool present, uint32_t kind, int64_t age, _out uint32_t *value)
  _ensures(return == (!present || (kind == 2 && age >= 0 && age <= 4294967295)))
  _ensures((_specint)*value == (return && present ? (_specint)age : 3600))
{
  *value = 3600U;
  if (!present) return true;
  if (kind != 2U || age < 0 || age > (int64_t)UINT32_MAX) return false;
  *value = (uint32_t)age;
  return true;
}

/* The total includes space for a comma with every additional header and one spare byte for the empty list. */
static inline size_t sc_join_capacity(size_t total, size_t len, size_t limit)
  _ensures((_specint)return == ((_specint)total + (_specint)len < (_specint)limit ?
            (_specint)total + (_specint)len + 1 : 0))
  _ensures(return <= limit)
{
  if (total >= limit || len >= limit - total) return 0U;
  return total + len + 1U;
}

/* The method can suppress an origin match. Only a wildcard origin suppresses Vary. */
static inline uint32_t sc_rule_mode(uint32_t origin, uint32_t method)
  _ensures(return == (method == 0 || origin == 0 ? 0 : origin == 2 ? 2 : 1))
{
  if (method == SC_MISS || origin == SC_MISS) return SC_MISS;
  return origin == SC_STAR ? SC_STAR : SC_MATCH;
}

/* Trimmed empty fields count neither as header names nor towards the 64-name limit. */
enum { SC_SKIP = 0, SC_KEEP = 1, SC_OVERFLOW = 2 };
static inline uint32_t sc_wanted_action(size_t len, size_t count, size_t limit)
  _ensures(return == (len == 0 ? 0 : count < limit ? 1 : 2))
{
  if (len == 0U) return SC_SKIP;
  return count < limit ? SC_KEEP : SC_OVERFLOW;
}

/* The response is empty without a request list, verbatim for a wildcard and filtered in configured order otherwise. */
static inline uint32_t sc_header_mode(size_t wanted, uint32_t match)
  _ensures(return == (wanted == 0 || match == 0 ? 0 : match == 2 ? 2 : 1))
{
  if (wanted == 0U || match == SC_MISS) return SC_MISS;
  return match == SC_STAR ? SC_STAR : SC_MATCH;
}

#define SC_SHORT(c) ((c) == 34 || (c) == 92 || (c) == 0 || (c) == 9 || (c) == 10 || (c) == 13)
#define SC_CODE(c) ((c) == 0 ? 48 : (c) == 9 ? 116 : (c) == 10 ? 110 : (c) == 13 ? 114 : (_specint)(c))
#define SC_WIDTH(c) (SC_SHORT(c) ? 2 : (c) < 16 ? 5 : (c) < 32 || (c) == 127 ? 6 : 1)
#define SC_LOW(c) ((_specint)(c) % 16 + ((_specint)(c) % 16 < 10 ? 48 : 87))

/* Emit one complete debug escape, leaving the entire buffer untouched when it would not fit. */
static inline size_t sc_debug_piece(uint8_t c, _array uint8_t *out, size_t at, size_t limit)
  _requires(at <= limit && limit <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return == (SC_WIDTH(c) <= limit - at ? SC_WIDTH(c) : 0))
  _ensures(return <= limit - at)
  _ensures(_forall(size_t j, (j < at || (at + return <= j && j < out._length)) ==> out[j] == _old(out[j])))
  _ensures(_forall(size_t j, (at <= j && j < at + return) ==> out[j] != 0))
  _ensures(return == 1 ==> out[at] == c)
  _ensures(return == 2 ==> out[at] == 92 && (_specint)out[at + 1] == SC_CODE(c))
  _ensures(return >= 5 ==> out[at] == 92 && out[at + 1] == 117 && out[at + 2] == 123 &&
             (_specint)out[at + return - 2] == SC_LOW(c) && out[at + return - 1] == 125)
  _ensures(return == 6 ==> (_specint)out[at + 3] == 48 + (_specint)c / 16)
{
  size_t width = SC_WIDTH(c);
  if (width > limit - at) return 0U;
  if (width == 1U) {
    out[at] = c;
  } else if (width == 2U) {
    out[at] = '\\';
    out[at + 1U] = c == 0U ? '0' : c == 9U ? 't' : c == 10U ? 'n' : c == 13U ? 'r' : c;
  } else if (width == 5U) {
    uint8_t lo = (uint8_t)(c % 16U);
    out[at] = '\\';
    out[at + 1U] = 'u';
    out[at + 2U] = '{';
    out[at + 3U] = (uint8_t)(lo < 10U ? lo + 48U : lo + 87U);
    out[at + 4U] = '}';
    return 5U;
  } else {
    uint8_t lo = (uint8_t)(c % 16U);
    out[at] = '\\';
    out[at + 1U] = 'u';
    out[at + 2U] = '{';
    out[at + 3U] = (uint8_t)('0' + c / 16U);
    out[at + 4U] = (uint8_t)(lo < 10U ? lo + 48U : lo + 87U);
    out[at + 5U] = '}';
    return 6U;
  }
  return width;
}

/* The unknown-key diagnostic always ends with a closing quote and a terminator, never a partial escape. */
static inline size_t sc_debug_key(_array const uint8_t *key, size_t len, _array uint8_t *out, size_t cap)
  _requires(len <= key._length && cap <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(cap == 0 ==> return == 0)
  _ensures(cap > 0 ==> return < cap && out[return] == 0)
  _ensures(cap < 3 ==> return == 0)
  _ensures(cap >= 3 ==> return >= 2 && out[0] == 34 && out[return - 1] == 34)
  _ensures(_forall(size_t j, j < return ==> out[j] != 0))
  _ensures(_forall(size_t j, (return < j && j < out._length) ==> out[j] == _old(out[j])))
{
  if (cap < 3U) {
    if (cap > 0U) out[0] = 0U;
    return 0U;
  }
  out[0] = '"';
  size_t i = 0U, n = 1U;
  while (i < len)
    _invariant(i <= len && len <= key._length && 3 <= cap && cap <= out._length && out._length == _old(out._length))
    _invariant(1 <= n && n <= cap - 2 && out[0] == 34)
    _invariant(_forall(size_t j, j < n ==> out[j] != 0))
    _invariant(_forall(size_t j, (n <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(len - i)
  {
    size_t k = sc_debug_piece(key[i], out, n, cap - 2U);
    if (k == 0U) break;
    n += k;
    i++;
  }
  out[n] = '"';
  out[n + 1U] = 0U;
  return n + 1U;
}
#undef SC_SHORT
#undef SC_CODE
#undef SC_WIDTH
#undef SC_LOW
#endif
