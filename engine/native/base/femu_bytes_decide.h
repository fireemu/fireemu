#ifndef FEMU_BYTES_DECIDE_H
#define FEMU_BYTES_DECIDE_H
/* Byte-string and counter decisions shared by the configuration, control and file readers, proved with C-with-PAL
 * (scripts/verify-pal.sh): equality with a known name, prefixes and suffixes, memcmp order, bounds and saturating
 * sums. Callers pass a C string's bytes with its strlen. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#ifndef C2PULSE
#include "femu_simd_scan.h"
#endif

/* Whether `s` is exactly the `n` bytes of `t`. */
static inline bool femu_bytes_eq(_array const uint8_t *s, size_t len, _array const uint8_t *t, size_t n)
  _requires(s._length == len && t._length == n)
  _ensures(return == (len == n && _forall(size_t j, j < n ==> s[j] == t[j])))
{
  if (len != n) return false;
  size_t j = 0U;
  while (j < n)
    _invariant(s._length == len && t._length == n && len == n && j <= n)
    _invariant(_forall(size_t k, k < j ==> s[k] == t[k]))
    _decreases(n - j)
  {
    if (s[j] != t[j]) return false;
    j = j + 1U;
  }
  return true;
}

/* Whether `s` starts with the `n` bytes of `t` and has at least `more` bytes after them. */
static inline bool femu_bytes_prefix(_array const uint8_t *s, size_t len, _array const uint8_t *t, size_t n, size_t more)
  _requires(s._length == len && t._length == n && n <= 4096 && more <= 4096)
  _ensures(return == (len >= n + more && _forall(size_t j, j < n ==> s[j] == t[j])))
{
  if (len < n + more) return false;
  size_t j = 0U;
  while (j < n)
    _invariant(s._length == len && t._length == n && len >= n + more && j <= n)
    _invariant(_forall(size_t k, k < j ==> s[k] == t[k]))
    _decreases(n - j)
  {
    if (s[j] != t[j]) return false;
    j = j + 1U;
  }
  return true;
}

/* Whether `s` ends with the `n` bytes of `t` and has at least `more` bytes before them. */
static inline bool femu_bytes_suffix(_array const uint8_t *s, size_t len, _array const uint8_t *t, size_t n, size_t more)
  _requires(s._length == len && t._length == n && n <= 4096 && more <= 4096)
  _ensures(return == (len >= n + more && _forall(size_t j, j < n ==> s[len - n + j] == t[j])))
{
  if (len < n + more) return false;
  size_t at = len - n;
  size_t j = 0U;
  while (j < n)
    _invariant(s._length == len && t._length == n && len >= n + more && at == len - n && j <= n)
    _invariant(_forall(size_t k, k < j ==> s[at + k] == t[k]))
    _decreases(n - j)
  {
    if (s[at + j] != t[j]) return false;
    j = j + 1U;
  }
  return true;
}

/* The length of the longest common prefix of `a` and `b`. */
static inline size_t femu_bytes_common(_array const uint8_t *a, size_t alen, _array const uint8_t *b, size_t blen)
  _requires(a._length == alen && b._length == blen)
  _ensures(return <= alen && return <= blen)
  _ensures(_forall(size_t j, j < return ==> a[j] == b[j]))
  _ensures((return < alen && return < blen) ==> a[return] != b[return])
{
  size_t j = 0U;
  while (j < alen && j < blen)
    _invariant(a._length == alen && b._length == blen && j <= alen && j <= blen)
    _invariant(_forall(size_t k, k < j ==> a[k] == b[k]))
    _decreases(alen - j)
  {
    if (a[j] != b[j]) return j;
    j = j + 1U;
  }
  return j;
}

/* memcmp order of two byte strings from their common prefix `k` and the bytes after it (`ak`, `bk`, read only when
 * `k` is below both lengths): -1, 0 or 1. */
static inline int femu_bytes_order(size_t k, size_t alen, size_t blen, uint8_t ak, uint8_t bk)
  _requires(k <= alen && k <= blen)
  _ensures((k < alen && k < blen) ==> return == (ak < bk ? -1 : (ak > bk ? 1 : 0)))
  _ensures(!(k < alen && k < blen) ==> return == (alen < blen ? -1 : (alen > blen ? 1 : 0)))
{
  if (k < alen && k < blen) {
    if (ak < bk) return -1;
    if (ak > bk) return 1;
    return 0;
  }
  if (alen < blen) return -1;
  if (alen > blen) return 1;
  return 0;
}

/* Whether some byte of `s` is an ASCII control character (below 0x20, or 0x7F). */
static inline bool femu_bytes_has_control(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == _exists(size_t j, j < len && (s[j] < 32 || s[j] == 127)))
{
  size_t j = 0U;
#ifndef C2PULSE
  while (len - j >= 16U) {
    if (femu_simd_any_strict_ctl16(s + j)) return true;
    j += 16U;
  }
#endif
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(!_exists(size_t k, k < j && (s[k] < 32 || s[k] == 127)))
    _decreases(len - j)
  {
    if (s[j] < 32U || s[j] == 127U) return true;
    j = j + 1U;
  }
  return false;
}

/* `a + b`, or UINT64_MAX when the sum does not fit. */
static inline uint64_t femu_u64_sat_add(uint64_t a, uint64_t b)
  _ensures(a <= 18446744073709551615 - b ==> return == a + b)
  _ensures(a > 18446744073709551615 - b ==> return == 18446744073709551615)
{
  if (a > 18446744073709551615ULL - b) return 18446744073709551615ULL;
  return a + b;
}

/* The smaller of two limits. */
static inline uint64_t femu_u64_min(uint64_t a, uint64_t b)
  _ensures(return <= a && return <= b && (return == a || return == b))
{
  return a < b ? a : b;
}

/* Whether `lo <= v <= hi`: counts and lengths against their limits. */
static inline bool femu_u64_within(uint64_t v, uint64_t lo, uint64_t hi)
  _ensures(return == (lo <= v && v <= hi))
{
  return lo <= v && v <= hi;
}

/* The index of the first nonzero flag, or `n` when there is none (the first of several keys present wins). */
static inline size_t femu_bytes_first_set(_array const uint8_t *flags, size_t n)
  _requires(flags._length == n)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < return ==> flags[j] == 0))
  _ensures(return < n ==> flags[return] != 0)
{
  size_t j = 0U;
  while (j < n)
    _invariant(flags._length == n && j <= n)
    _invariant(_forall(size_t k, k < j ==> flags[k] == 0))
    _decreases(n - j)
  {
    if (flags[j] != 0U) return j;
    j = j + 1U;
  }
  return n;
}

/* Whether some byte of `s` is `b`. */
static inline bool femu_bytes_contains(_array const uint8_t *s, size_t len, uint8_t b)
  _requires(s._length == len)
  _ensures(return == _exists(size_t j, j < len && s[j] == b))
{
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(!_exists(size_t k, k < j && s[k] == b))
    _decreases(len - j)
  {
    if (s[j] == b) return true;
    j = j + 1U;
  }
  return false;
}

/* Whether snprintf's answer `n` says the whole text and its NUL fit a buffer of `cap` bytes (no error, no cut). With
 * `nonempty` an empty text counts as a failure too. */
static inline bool femu_text_fits(int64_t n, uint64_t cap, bool nonempty)
  _ensures(return == (n >= (nonempty ? 1 : 0) && n < cap))
{
  if (n < 0 || (nonempty && n == 0)) return false;
  return (uint64_t)n < cap;
}

/* The first index at or after `from` holding `b`, or `len` when none does. */
static inline size_t femu_bytes_find_byte(_array const uint8_t *s, size_t len, size_t from, uint8_t b)
  _requires(s._length == len && from <= len)
  _ensures(from <= return && return <= len)
  _ensures(return < len ==> s[return] == b)
  _ensures(_forall(size_t k, from <= k && k < return ==> s[k] != b))
{
  size_t j = from;
  while (j < len)
    _invariant(s._length == len && from <= j && j <= len)
    _invariant(_forall(size_t k, from <= k && k < j ==> s[k] != b))
    _decreases(len - j)
  {
    if (s[j] == b) return j;
    j = j + 1U;
  }
  return len;
}

/* The next capacity of a growing array (8 first, then double) and whether that many `elem`-byte entries still fit in
 * 64 bits. */
static inline bool femu_cap_grow(uint64_t cap, uint64_t elem, _out uint64_t *next)
  _requires(elem > 0)
  _ensures(return == (cap <= 9223372036854775807 && elem > 0 &&
                      (cap == 0 ? 8 : 2 * (_specint)cap) <= 18446744073709551615 / (_specint)elem))
  _ensures(return ==> *next == (cap == 0 ? 8 : 2 * (_specint)cap))
{
  *next = 0U;
  if (cap > 9223372036854775807ULL) return false;
  uint64_t n = cap == 0U ? 8U : cap * 2U;
  if (n > 18446744073709551615ULL / elem) return false;
  *next = n;
  return true;
}

/* A string literal as the bytes and length the byte kernels take (`sizeof` without the NUL). */
#define FEMU_BYTES_LIT(lit) (const uint8_t *)(lit), sizeof(lit) - 1U

/* Whether `s` equals the lowercase name `lower` of `n` bytes, ASCII letters of `s` compared case-insensitively. */
static inline bool femu_bytes_ieq_lower(_array const uint8_t *s, size_t len, _array const uint8_t *lower, size_t n)
  _requires(s._length == len && lower._length == n)
  _ensures(return == (len == n && _forall(size_t j, j < n ==>
                                          ((s[j] >= 65 && s[j] <= 90) ? s[j] + 32 : s[j]) == lower[j])))
{
  if (len != n) return false;
  size_t j = 0U;
  while (j < n)
    _invariant(s._length == len && lower._length == n && len == n && j <= n)
    _invariant(_forall(size_t k, k < j ==> ((s[k] >= 65 && s[k] <= 90) ? s[k] + 32 : s[k]) == lower[k]))
    _decreases(n - j)
  {
    uint8_t ch = s[j];
    if (ch >= 65U && ch <= 90U) ch = (uint8_t)(ch + 32U);
    if (ch != lower[j]) return false;
    j = j + 1U;
  }
  return true;
}

/* Whether a name of `a` bytes and a value of `b` bytes still fit a budget of `cap` bytes of which `used` are taken. */
static inline bool femu_bytes_budget_fits(uint64_t a, uint64_t b, uint64_t used, uint64_t cap)
  _ensures(return == (a <= cap && b <= cap && used <= cap && (_specint)a + (_specint)b + (_specint)used <= (_specint)cap))
{
  if (used > cap) return false;
  uint64_t room = cap - used;
  if (a > room) return false;
  return b <= room - a;
}

#endif
