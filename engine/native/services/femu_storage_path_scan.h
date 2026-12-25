#ifndef FEMU_STORAGE_PATH_SCAN_H
#define FEMU_STORAGE_PATH_SCAN_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Steps over a request path as sent (femu_storage.c, se_raw_reserved): its leading slashes and its segments; and the
 * port of a Host header (femu_storage_xml.c, femu_storage_host_without_port). */

/* Past the `/` that start the bytes from `lo` to `hi`. */
static inline size_t femu_storage_slashes_end(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> s[return] != 47)
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> s[j] == 47))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> s[j] == 47))
    _decreases(hi - i)
  {
    if (s[i] != 47U) return i;
    i++;
  }
  return hi;
}

/* The end of the path segment from `lo`: the first `/` or `?`, or `hi`. */
static inline size_t femu_storage_segment_end(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> (s[return] == 47 || s[return] == 63))
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> (s[j] != 47 && s[j] != 63)))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> (s[j] != 47 && s[j] != 63)))
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (c == 47U || c == 63U) return i;
    i++;
  }
  return hi;
}

/* Whether the host's last `:` at `c` starts a port to drop: one or more ASCII digits follow it, and the name before it
 * has no other `:` unless it ends with `]` (an IPv6 literal). */
static inline bool femu_storage_host_port_ok(_array const uint8_t *s, size_t len, size_t c)
  _requires(c < len && len <= s._length && s[c] == 58)
  _ensures(return == (c + 1 < len && _forall(size_t j, (c < j && j < len) ==> (s[j] >= 48 && s[j] <= 57)) &&
                      (_forall(size_t j, j < c ==> s[j] != 58) || (c > 0 && s[c - 1] == 93))))
{
  if (len - c < 2U) return false;
  size_t i = c + 1U;
  while (i < len)
    _invariant(c < i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (c < j && j < i) ==> (s[j] >= 48 && s[j] <= 57)))
    _decreases(len - i)
  {
    uint8_t d = s[i];
    if (d < 48U || d > 57U) return false;
    i++;
  }
  if (femu_svc_find(s, 0U, c, 58U) == c) return true;
  if (c == 0U) return false;
  return s[c - 1U] == 93U;
}

#endif
