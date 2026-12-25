#ifndef FEMU_PS_REGISTRY_SCAN_H
#define FEMU_PS_REGISTRY_SCAN_H
/* Pub/Sub registry decisions over names and durations, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* `/snapshots/` at `k`. */
#define FEMU_PS_SNAPSHOTS_AT(s, k) ((s)[k] == 47 && (s)[(k) + 1] == 115 && (s)[(k) + 2] == 110 && (s)[(k) + 3] == 97 && \
  (s)[(k) + 4] == 112 && (s)[(k) + 5] == 115 && (s)[(k) + 6] == 104 && (s)[(k) + 7] == 111 && (s)[(k) + 8] == 116 && \
  (s)[(k) + 9] == 115 && (s)[(k) + 10] == 47)
/* `projects/` at the start. */
#define FEMU_PS_PROJECTS_PREFIX(s) ((s)[0] == 112 && (s)[1] == 114 && (s)[2] == 111 && (s)[3] == 106 && (s)[4] == 101 && \
  (s)[5] == 99 && (s)[6] == 116 && (s)[7] == 115 && (s)[8] == 47)

/* Whether a name starts with `projects/`. */
static inline bool femu_ps_projects_prefix(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 9 && FEMU_PS_PROJECTS_PREFIX(s)))
{
  return n >= 9U && FEMU_PS_PROJECTS_PREFIX(s);
}

/* The first `/snapshots/` at or after `start`, or `n` when there is none. */
static inline size_t femu_ps_snapshots_separator(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(return == n || (start <= return && n - return >= 11 && FEMU_PS_SNAPSHOTS_AT(s, return)))
  _ensures(_forall(size_t j, (start <= j && j < return && j + 11 <= n) ==> !FEMU_PS_SNAPSHOTS_AT(s, j)))
{
  size_t i = start;
  while (n - i >= 11U)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i && j + 11 <= n) ==> !FEMU_PS_SNAPSHOTS_AT(s, j)))
    _decreases(n - i)
  {
    if (FEMU_PS_SNAPSHOTS_AT(s, i)) return i;
    i++;
  }
  return n;
}

/* The whole seconds of a duration, rounded toward zero (a negative duration's positive nanos count toward it). */
static inline int64_t femu_ps_whole_seconds(int64_t seconds, int32_t nanos)
  _ensures(return == ((seconds < 0 && nanos > 0) ? seconds + 1 : seconds))
{
  return seconds < 0 && nanos > 0 ? seconds + 1 : seconds;
}

#endif
