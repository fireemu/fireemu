#ifndef FEMU_FN_CORE_IDENT_H
#define FEMU_FN_CORE_IDENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FN_IDENT(c) ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c == 95)

/* A byte of a capture name in a trigger pattern (`{name}`): an ASCII letter, digit or underscore. */
static inline bool femu_fn_capture_ident_byte(uint8_t c)
  _ensures(return == FEMU_FN_IDENT(c))
{
  return (c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 95U;
}

/* The first byte of `s[from..len)` that is not a capture name byte, or `len`. */
static inline size_t femu_fn_ident_end(_array const uint8_t *s, size_t from, size_t len)
  _requires(from <= len && len <= s._length)
  _ensures(from <= return && return <= len && (return == len || !FEMU_FN_IDENT(s[return])))
  _ensures(_forall(size_t k, (from <= k && k < return) ==> FEMU_FN_IDENT(s[k])))
{
  size_t i = from;
  while (i < len)
    _invariant(from <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> FEMU_FN_IDENT(s[k])))
    _decreases(len - i)
  {
    if (!femu_fn_capture_ident_byte(s[i])) return i;
    i++;
  }
  return len;
}

/* The input is the part following an opening brace. Zero denotes a malformed capture. Otherwise the result is the identifier length and the next byte is either '=' or the final '}'. */
static inline size_t femu_fn_database_capture(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return != 0 ==> (return < len && s[len - 1] == 125 && (return == len - 1 || s[return] == 61)))
  _ensures(_forall(size_t k, k < return ==> FEMU_FN_IDENT(s[k])))
  _ensures(_forall(size_t j, (j > 0 && j < len && s[len - 1] == 125 && (j == len - 1 || s[j] == 61) &&
                               _forall(size_t k, k < j ==> FEMU_FN_IDENT(s[k]))) ==> return == j))
{
  if (len < 2U || s[len - 1U] != '}') return 0U;
  size_t name = femu_fn_ident_end(s, 0U, len - 1U);
  if (name != len - 1U && s[name] != '=') return 0U;
  return name;
}

#endif
