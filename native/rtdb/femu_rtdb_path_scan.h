#ifndef FEMU_RTDB_PATH_SCAN_H
#define FEMU_RTDB_PATH_SCAN_H
/* How a Realtime Database path splits into segments (femu_rtdb_path.c): runs of `/` separate them, and empty
 * segments are skipped. Proved with C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Where the run of `/` from `at` ends. */
static inline size_t femu_rtdb_path_slashes_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(at <= return && return <= len)
  _ensures(_forall(size_t k, (at <= k && k < return) ==> text[k] == 47))
  _ensures(return < len ==> text[return] != 47)
{
  size_t i = at;
  while (i < len && text[i] == 47U)
    _invariant(at <= i && i <= len && text._length == len)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> text[k] == 47))
    _decreases(len - i)
  {
    i = i + 1U;
  }
  return i;
}

/* Where the segment from `at` ends: at the next `/` or the end. */
static inline size_t femu_rtdb_path_segment_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(at <= return && return <= len)
  _ensures(_forall(size_t k, (at <= k && k < return) ==> text[k] != 47))
  _ensures(return < len ==> text[return] == 47)
{
  size_t i = at;
  while (i < len && text[i] != 47U)
    _invariant(at <= i && i <= len && text._length == len)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> text[k] != 47))
    _decreases(len - i)
  {
    i = i + 1U;
  }
  return i;
}

/* The next non-empty segment at or after `at`: it starts at `*start` (after the slashes there), is `*seg_len` bytes
 * long, and reading goes on at `*next`; false, with `*next` at the end, when only slashes are left. */
static inline bool femu_rtdb_path_next_segment(_array const uint8_t *text, size_t len, size_t at, _out size_t *start,
                                               _out size_t *seg_len, _out size_t *next)
  _requires(text._length == len && at <= len)
  _ensures(at <= *start && *start <= len)
  _ensures(_forall(size_t k, (at <= k && k < *start) ==> text[k] == 47))
  _ensures(*start < len ==> text[*start] != 47)
  _ensures(return == (*start < len))
  _ensures(!return ==> (*next == len && *seg_len == 0))
  _ensures(return ==> (*seg_len >= 1 && *next == *start + *seg_len && *next <= len))
  _ensures(return ==> _forall(size_t k, (*start <= k && k < *next) ==> text[k] != 47))
  _ensures(return ==> (*next < len ==> text[*next] == 47))
{
  size_t s = femu_rtdb_path_slashes_end(text, len, at);
  *start = s;
  if (s >= len) {
    *seg_len = 0U;
    *next = len;
    return false;
  }
  size_t e = femu_rtdb_path_segment_end(text, len, s);
  *seg_len = e - s;
  *next = e;
  return true;
}

#endif
