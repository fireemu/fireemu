#ifndef FEMU_FS_ADMIN_TEXT_H
#define FEMU_FS_ADMIN_TEXT_H
/* Scans of the Firestore admin API over request text: blank ends of list items and the last segment of a prefix.
 * Proved. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* C's `isspace` in the C locale: space, tab, line feed, vertical tab, form feed, carriage return. */
#define FEMU_FS_BLANK(c) ((c) == 32 || ((c) >= 9 && (c) <= 13))

/* The first byte of `s[0..n)` that is not blank, or `n`. */
static inline size_t femu_fs_trim_start(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> !FEMU_FS_BLANK(s[return]))
  _ensures(_forall(size_t j, j < return ==> FEMU_FS_BLANK(s[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_BLANK(s[j])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_FS_BLANK(c)) return i;
    i++;
  }
  return n;
}

/* The end of `s[start..n)` without its blank tail: the position after its last byte that is not blank, or `start`. */
static inline size_t femu_fs_trim_end(_array const uint8_t *s, size_t start, size_t n)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return > start ==> !FEMU_FS_BLANK(s[return - 1]))
  _ensures(_forall(size_t j, (return <= j && j < n) ==> FEMU_FS_BLANK(s[j])))
{
  size_t z = n;
  while (z > start)
    _invariant(start <= z && z <= n && n <= s._length)
    _invariant(_forall(size_t j, (z <= j && j < n) ==> FEMU_FS_BLANK(s[j])))
    _decreases(z)
  {
    uint8_t c = s[z - 1U];
    if (!FEMU_FS_BLANK(c)) return z;
    z--;
  }
  return start;
}

/* Where the last segment of `s[0..n)` starts: after its last `/`, or at zero. */
static inline size_t femu_fs_last_segment_start(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return > 0 ==> s[return - 1] == 47)
  _ensures(_forall(size_t j, (return <= j && j < n) ==> s[j] != 47))
{
  size_t pos = n;
  while (pos > 0U)
    _invariant(pos <= n && n <= s._length)
    _invariant(_forall(size_t j, (pos <= j && j < n) ==> s[j] != 47))
    _decreases(pos)
  {
    if (s[pos - 1U] == 47U) return pos;
    pos--;
  }
  return 0U;
}

#endif
