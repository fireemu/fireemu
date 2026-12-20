#ifndef FEMU_RTDB_SERVER_STREAM_H
#define FEMU_RTDB_SERVER_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* 0 skips delivery, 1 compares the unfiltered value, 2 updates a filtered child, 3 recomputes the whole filter. */
static inline int port_set_action(bool priority, bool filtered, bool same, bool inside, bool covers)
  _ensures(return == ((priority && !filtered) || !same || (!inside && !covers) ? 0 : (!filtered ? 1 : (inside ? 2 : 3))))
{
  if ((priority && !filtered) || !same || (!inside && !covers)) return 0;
  if (!filtered) return 1;
  return inside ? 2 : 3;
}

/* Only children present in both views can carry a relative update. A priority uses its resolved value. */
static inline int port_child_action(bool before, bool after, bool priority)
  _ensures(return == (before && after ? (priority ? 2 : 1) : 0))
{
  if (!before || !after) return 0;
  return priority ? 2 : 1;
}

/* Distinguish a failed lookup from a removal inside the subscription. Otherwise compare the rendered views. */
static inline int port_stream_action(bool loaded, bool inside, bool removed)
  _ensures(return == (!loaded ? -1 : (inside && removed ? 1 : 0)))
{
  if (!loaded) return -1;
  return inside && removed ? 1 : 0;
}

/* A null replacement counts as a change even if no previous value can be loaded. */
static inline uint8_t port_patch_effect(bool loaded, bool removed, bool previous, bool equal)
  _ensures(return == (!loaded ? 3 : (removed ? 2 : (!previous ? 3 : (equal ? 1 : 2)))))
{
  if (!loaded) return 3U;
  if (removed) return 2U;
  if (!previous) return 3U;
  return equal ? 1U : 2U;
}

/* Check both the suffix slice and the output member slot before exposing either one. */
static inline bool port_member_slot(size_t skip, size_t length, size_t used, size_t count,
                                    _out size_t *next, _out size_t *suffix)
  _ensures(return == (skip <= length && used < count))
  _ensures(return ==> (*next == used + 1 && *next <= count && *suffix == length - skip))
  _ensures(!return ==> (*next == used && *suffix == 0))
{
  if (skip > length || used >= count) {
    *next = used;
    *suffix = 0U;
    return false;
  }
  *next = used + 1U;
  *suffix = length - skip;
  return true;
}

/* An ancestor replacement emits a single put. Only changed descendants need entries in a patch. */
static inline int port_patch_update(uint8_t effect, bool covers, size_t used, size_t total, _out size_t *next)
  _requires(used < total)
  _ensures(return == (effect == 3 ? -1 : (effect != 2 ? 0 : (covers ? 1 : 2))))
  _ensures(*next <= total && *next == (return == 2 ? used + 1 : used))
{
  (void)total;
  *next = used;
  if (effect == 3U) return -1;
  if (effect != 2U) return 0;
  if (covers) return 1;
  *next = used + 1U;
  return 2;
}

/* Filtered queries are reconsidered once per overlapping patch. Other listeners share the effect cache. */
static inline int port_patch_route(bool same, bool above, bool below, bool filtered)
  _ensures(return == (!same || (!above && !below) ? 0 : (filtered ? 1 : 2)))
{
  if (!same || (!above && !below)) return 0;
  return filtered ? 1 : 2;
}

/* Subscriber callbacks and Functions admission can be enabled independently. */
static inline uint32_t port_observers(bool subscribers, bool functions)
  _ensures(return <= 3 && (return == 1 || return == 3) == subscribers && (return >= 2) == functions)
{
  if (functions) return subscribers ? 3U : 2U;
  return subscribers ? 1U : 0U;
}

#endif
