#ifndef FEMU_RTDB_WS_WINDOW_PLAN_H
#define FEMU_RTDB_WS_WINDOW_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A merge can contain every old and new child plus one entry per path in the patch. */
static inline bool ws_window_size(size_t old_count, size_t fresh, size_t paths, size_t cap, _out size_t *slots)
  _ensures(return == ((_specint)old_count + fresh + paths <= cap))
  _ensures(*slots <= cap && (_specint)*slots == (return ? (_specint)old_count + fresh + paths : 0))
{
  if (old_count > cap || fresh > cap - old_count || paths > cap - old_count - fresh) {
    *slots = 0U;
    return false;
  }
  *slots = old_count + fresh + paths;
  return true;
}

/* 0 discards the path, 1 emits a whole child and 2 keeps the relative key. A retained gap needs a separate read. */
static inline int ws_window_keep(bool shown, bool entered, bool holds, bool deeper, _out bool *load)
  _ensures(*load == (!shown && !entered && holds))
  _ensures(return == ((deeper && shown != entered) || (!shown && !entered && !holds) ? 0 : (!shown && !deeper ? 1 : 2)))
{
  *load = !shown && !entered && holds;
  /* A child patch has one common ancestor below the query. On a membership change
   * discard all its paths so the parent diff supplies whole children and replacements. */
  if (deeper && shown != entered) return 0;
  if (!shown && !entered && !holds) return 0;
  return !shown && !deeper ? 1 : 2;
}

/* Reserve a whole child once. Children already in the old window are not fresh additions. */
static inline bool ws_window_add(bool shown, bool *added, size_t count, size_t slots, _out size_t *next)
  _requires(count < slots)
  _ensures(return == (!shown && !_old(*added)))
  _ensures(*added == (_old(*added) || return))
  _ensures(*next == (return ? count + 1 : count) && *next <= slots)
{
  (void)slots;
  *next = count;
  if (shown || *added) return false;
  *added = true;
  *next = count + 1U;
  return true;
}

/* 0 recomputes the diff, 1 emits the patch, 2 completes a limited top-level patch with fresh children. */
static inline int ws_window_complete(size_t kept, bool deeper, bool limited, size_t paths)
  _ensures(return == (kept == 0 || (!deeper && limited && kept != paths) ? 0 : (!deeper && limited ? 2 : 1)))
{
  if (kept == 0U) return 0;
  if (deeper || !limited) return 1;
  return kept == paths ? 2 : 0;
}

/* The reversal swaps disjoint pairs on opposite sides of the midpoint. */
static inline size_t ws_window_peer(size_t index, size_t count)
  _requires(index < count / 2)
  _ensures(index < return && return < count && return == count - 1 - index)
{
  return count - 1U - index;
}

/* New or changed values enter the diff. An eviction is sent only for a write to the child or an actual removal. */
static inline bool ws_window_member(bool prior, bool fresh, bool equal, bool written, bool removed)
  _ensures(return == (fresh ? (!prior || !equal) : (prior && (written || removed))))
{
  if (fresh) return !prior || !equal;
  return prior && (written || removed);
}

/* A null update outside both views is observable only when the query could have held that child. */
static inline bool ws_window_delete(bool removed, bool shown, bool fits, bool limited, size_t old_count, size_t limit)
  _ensures(return == (removed && (shown || (fits && (!limited || old_count < limit)))))
{
  if (!removed) return false;
  return shown || (fits && (!limited || old_count < limit));
}

/* Keep a direct write at its own path if the changed child was already visible. */
static inline bool ws_window_single(bool patch, bool covers, bool shown, bool remains)
  _ensures(return == (!patch && covers && shown && remains))
{
  return !patch && covers && shown && remains;
}

#endif
