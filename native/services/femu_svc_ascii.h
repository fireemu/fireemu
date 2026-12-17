#ifndef FEMU_SVC_ASCII_H
#define FEMU_SVC_ASCII_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Searches, comparisons and trims over bytes that outside input names: header values, query strings, object names. */

#define FEMU_SVC_LOWER(c) (((c) >= 65 && (c) <= 90) ? (_specint)(c) + 32 : (_specint)(c))
#define FEMU_SVC_BLANK(c) ((c) == 32 || (c) == 9)

static inline uint8_t femu_svc_lower(uint8_t c)
  _ensures((_specint)return == FEMU_SVC_LOWER(c))
{
  if (c >= 65U && c <= 90U) return (uint8_t)(c + 32U);
  return c;
}

/* Equal ignoring ASCII case. */
static inline bool femu_svc_ieq(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len <= a._length && b_len <= b._length)
  _ensures(return == (a_len == b_len && _forall(size_t j, j < a_len ==> FEMU_SVC_LOWER(a[j]) == FEMU_SVC_LOWER(b[j]))))
{
  if (a_len != b_len) return false;
  size_t i = 0U;
  while (i < a_len)
    _invariant(i <= a_len && a_len == b_len && a_len <= a._length && b_len <= b._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_SVC_LOWER(a[j]) == FEMU_SVC_LOWER(b[j])))
    _decreases(a_len - i)
  {
    if (femu_svc_lower(a[i]) != femu_svc_lower(b[i])) return false;
    i++;
  }
  return true;
}

/* `s` starts with the `prefix_len` bytes of `prefix`. */
static inline bool femu_svc_prefix(_array const uint8_t *s, size_t len, _array const uint8_t *prefix, size_t prefix_len)
  _requires(len <= s._length && prefix_len <= prefix._length)
  _ensures(return == (prefix_len <= len && _forall(size_t j, j < prefix_len ==> s[j] == prefix[j])))
{
  if (prefix_len > len) return false;
  size_t i = 0U;
  while (i < prefix_len)
    _invariant(i <= prefix_len && prefix_len <= len && len <= s._length && prefix_len <= prefix._length)
    _invariant(_forall(size_t j, j < i ==> s[j] == prefix[j]))
    _decreases(prefix_len - i)
  {
    if (s[i] != prefix[i]) return false;
    i++;
  }
  return true;
}

/* The first `byte` from `lo`, or `hi` when there is none before it. */
static inline size_t femu_svc_find(_array const uint8_t *s, size_t lo, size_t hi, uint8_t byte)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> s[return] == byte)
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> s[j] != byte))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> s[j] != byte))
    _decreases(hi - i)
  {
    if (s[i] == byte) return i;
    i++;
  }
  return hi;
}

/* One past the last `byte` before `hi`, or `lo` when there is none after `lo`. */
static inline size_t femu_svc_after_last(_array const uint8_t *s, size_t lo, size_t hi, uint8_t byte)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return > lo ==> s[return - 1] == byte)
  _ensures(_forall(size_t j, (return <= j && j < hi) ==> s[j] != byte))
{
  size_t i = hi;
  while (i > lo)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (i <= j && j < hi) ==> s[j] != byte))
    _decreases(i)
  {
    if (s[i - 1U] == byte) return i;
    i--;
  }
  return lo;
}

/* Past the spaces and tabs that start the bytes from `lo` to `hi`. */
static inline size_t femu_svc_blank_end(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> !FEMU_SVC_BLANK(s[return]))
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> FEMU_SVC_BLANK(s[j])))
  _ensures((lo < hi && !FEMU_SVC_BLANK(s[lo])) ==> return == lo)
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_SVC_BLANK(s[j])))
    _decreases(hi - i)
  {
    if (s[i] != 32U && s[i] != 9U) return i;
    i++;
  }
  return hi;
}

/* Where the spaces and tabs that end the bytes from `lo` to `hi` begin. */
static inline size_t femu_svc_blank_start(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return > lo ==> !FEMU_SVC_BLANK(s[return - 1]))
  _ensures(_forall(size_t j, (return <= j && j < hi) ==> FEMU_SVC_BLANK(s[j])))
  _ensures((lo < hi && !FEMU_SVC_BLANK(s[hi - 1])) ==> return == hi)
{
  size_t i = hi;
  while (i > lo)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (i <= j && j < hi) ==> FEMU_SVC_BLANK(s[j])))
    _invariant(i < hi ==> FEMU_SVC_BLANK(s[hi - 1]))
    _decreases(i)
  {
    if (s[i - 1U] != 32U && s[i - 1U] != 9U) return i;
    i--;
  }
  return lo;
}

#endif
