#ifndef FEMU_RTDB_WS_NOTIFY_PLAN_H
#define FEMU_RTDB_WS_NOTIFY_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Strip the base path and keep one spare element for the empty relative path. Zero indicates an invalid allocation. */
static inline size_t ws_write_depth(size_t base, size_t child, size_t cap, _out size_t *depth)
  _ensures(return <= cap)
  _ensures((return == 0) == (child < base || (_specint)child - base >= cap))
  _ensures(return == 0 ==> *depth == 0)
  _ensures(return > 0 ==> (*depth == child - base && return == *depth + 1))
{
  if (child < base || child - base >= cap) {
    *depth = 0U;
    return 0U;
  }
  *depth = child - base;
  return *depth + 1U;
}

/* Recheck permissions first. A rules-only notification needs no value diff, even after a prior allocation failure. */
static inline int ws_notify_refresh(bool writing, bool listening, bool failed, bool ready)
  _ensures(return == (!writing || !listening ? 0 : (failed ? -1 : (ready ? 2 : 1))))
{
  if (!writing || !listening) return 0;
  if (failed) return -1;
  return ready ? 2 : 1;
}

/* A missing view or deletion remains observable. Only equality between two loaded, non-deleted values suppresses a path. */
static inline bool ws_notify_change(bool loaded, bool previous, bool removed, bool equal,
                                    size_t used, size_t count, _out size_t *next)
  _requires(used < count)
  _ensures(return == (!loaded || !previous || removed || !equal))
  _ensures(*next == (return ? used + 1 : used) && *next <= count)
{
  (void)count;
  if (loaded && previous && !removed && equal) {
    *next = used;
    return false;
  }
  *next = used + 1U;
  return true;
}

/* Register an overlapping listener once. A window sorts after direct, covered and ranked listeners. */
static inline int ws_notify_group(bool above, bool below, bool window, bool patch, bool covered,
                                  size_t used, size_t listeners, _out size_t *next)
  _requires(used < listeners)
  _ensures(return == (!above && !below ? -1 : (window ? 3 : (patch && !above ? (covered ? 1 : 2) : 0))))
  _ensures(*next == (return < 0 ? used : used + 1) && *next <= listeners)
{
  (void)listeners;
  *next = used;
  if (!above && !below) return -1;
  *next = used + 1U;
  if (window) return 3;
  if (patch && !above) return covered ? 1 : 2;
  return 0;
}

/* A write at the listener or above it forces a snapshot. Only strict descendants join the relative path list. */
static inline bool ws_notify_target(bool covers, bool inside, bool *snapshot,
                                    size_t used, size_t cap, _out size_t *next)
  _requires(used < cap)
  _ensures(*snapshot == (_old(*snapshot) || covers))
  _ensures(return == (!covers && inside))
  _ensures(*next == (return ? used + 1 : used) && *next <= cap)
{
  (void)cap;
  *next = used;
  if (covers) *snapshot = true;
  else if (inside) {
    *next = used + 1U;
    return true;
  }
  return false;
}

/* 0 skips, 1 reads a direct priority, 2 sends a snapshot, 3 updates a window, 4 sends a direct value and 5 merges. */
static inline int ws_notify_kind(bool snapshot, size_t children, bool window, bool patch, bool priority, bool exact)
  _ensures(return == (snapshot ? (!window && !patch && priority && exact ? 1 : 2) :
                      (children == 0 ? 0 : (window ? 3 : (patch ? 5 : 4)))))
{
  if (snapshot) return !window && !patch && priority && exact ? 1 : 2;
  if (!children) return 0;
  if (window) return 3;
  return patch ? 5 : 4;
}

#endif
