#ifndef FEMU_FN_CORE_PATHS_H
#define FEMU_FN_CORE_PATHS_H

#include <stdbool.h>
#include "femu_fn_core_text.h"

#define FEMU_FN_SPACE(c) (c == 32 || (c >= 9 && c <= 13))

/* The first byte of `s[0..len)` that is not C white space (`isspace`), or `len`. */
static inline size_t femu_fn_space_start(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len && (return == len || !FEMU_FN_SPACE(s[return])))
  _ensures(_forall(size_t k, k < return ==> FEMU_FN_SPACE(s[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_FN_SPACE(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!(c == 32U || (c >= 9U && c <= 13U))) return i;
    i++;
  }
  return len;
}

/* The end of `s[start..len)` without its trailing C white space. */
static inline size_t femu_fn_space_end(_array const uint8_t *s, size_t start, size_t len)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len && (return == start || !FEMU_FN_SPACE(s[return - 1])))
  _ensures(_forall(size_t k, (return <= k && k < len) ==> FEMU_FN_SPACE(s[k])))
{
  size_t e = len;
  while (e > start)
    _invariant(start <= e && e <= len && len <= s._length)
    _invariant(_forall(size_t k, (e <= k && k < len) ==> FEMU_FN_SPACE(s[k])))
    _decreases(e)
  {
    uint8_t c = s[e - 1U];
    if (!(c == 32U || (c >= 9U && c <= 13U))) return e;
    e--;
  }
  return start;
}

typedef struct { size_t start, end; } femu_fn_trim_t;

/* Trim a probe result in place. A line made entirely of white space has an empty suffix at len. */
static inline femu_fn_trim_t trim_line(_array uint8_t *line, size_t len)
  _requires(len < line._length)
  _ensures(line._length == _old(line._length))
  _ensures(return.start <= return.end && return.end <= len && (return.start == return.end) == (return.start == len))
  _ensures(return.start < return.end ==> (!FEMU_FN_SPACE(line[return.start]) && !FEMU_FN_SPACE(line[return.end - 1])))
  _ensures(_forall(size_t k, k < return.start ==> FEMU_FN_SPACE(_old(line[k]))))
  _ensures(_forall(size_t k, (return.end <= k && k < len) ==> FEMU_FN_SPACE(_old(line[k]))))
  _ensures(line[return.end] == 0)
  _ensures(_forall(size_t k, (k < line._length && k != return.end) ==> line[k] == _old(line[k])))
{
  size_t from = femu_fn_space_start(line, len);
  size_t end = femu_fn_space_end(line, from, len);
  line[end] = 0U;
  return (femu_fn_trim_t){.start = from, .end = end};
}

#undef FEMU_FN_SPACE

/* Whether joining `name` onto the base `s[0..len)` needs a slash between them: a non-empty base not ending in one. */
static inline bool femu_fn_needs_slash(_array const char *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && s[len - 1] != 47))
{
  if (len == 0U) return false;
  return s[len - 1U] != 47;
}

#define FEMU_FN_JOIN_SLASH(b, n) ((n) != 0 && b[n - 1] != 47)
#define FEMU_FN_JOIN_PREFIX(b, n) ((_specint)n + (FEMU_FN_JOIN_SLASH(b, n) ? 1 : 0))
#define FEMU_FN_JOIN_LEN(b, n, m) (FEMU_FN_JOIN_PREFIX(b, n) + m)

/* Join two path fragments. On truncation preserve the longest prefix that fits with its terminator. */
static inline bool join(_array char *out, size_t cap, _array const char *base, size_t n, _array const char *name, size_t m)
  _requires(cap <= out._length && n <= base._length && m <= name._length)
  _ensures(return == (FEMU_FN_JOIN_LEN(base, n, m) < cap))
  _ensures(out._length == _old(out._length))
  _ensures(cap > 0 ==> out[return ? FEMU_FN_JOIN_LEN(base, n, m) : cap - 1] == 0)
  _ensures(_forall(size_t k, (k < n && k + 1 < cap) ==> out[k] == base[k]))
  _ensures(FEMU_FN_JOIN_SLASH(base, n) && n + 1 < cap ==> out[n] == 47)
  _ensures(_forall(size_t k, (k < m && FEMU_FN_JOIN_PREFIX(base, n) + k + 1 < cap) ==>
                    out[FEMU_FN_JOIN_PREFIX(base, n) + k] == name[k]))
  _ensures(_forall(size_t k, (k < out._length && (cap <= k || FEMU_FN_JOIN_LEN(base, n, m) < k)) ==> out[k] == _old(out[k])))
{
  size_t pos = fn_append_lit(out, 0U, cap, base, n);
  if (n >= cap) return false;
  if (femu_fn_needs_slash(base, n)) {
    if (cap - pos == 1U) return false;
    out[pos] = '/';
    pos++;
  }
  fn_append_lit(out, pos, cap, name, m);
  return m < cap - pos;
}

#undef FEMU_FN_JOIN_LEN
#undef FEMU_FN_JOIN_PREFIX
#undef FEMU_FN_JOIN_SLASH

#endif
