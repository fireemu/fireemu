#ifndef FEMU_WC_MAP_CHECKS_H
#define FEMU_WC_MAP_CHECKS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Last duplicate wins. A failed decode invalidates even a previously found field. */
#define FEMU_WC_KEY_ABSENT 0U
#define FEMU_WC_KEY_KEEP 1U
#define FEMU_WC_KEY_REPLACE 2U
#define FEMU_WC_KEY_OOM 3U
static inline uint32_t femu_wc_key_choice(bool oom, bool match, bool have)
  _ensures(return == (oom ? 3 : match ? 2 : have ? 1 : 0))
{
  if (oom) return FEMU_WC_KEY_OOM;
  if (match) return FEMU_WC_KEY_REPLACE;
  return have ? FEMU_WC_KEY_KEEP : FEMU_WC_KEY_ABSENT;
}

/* Saturating addition is essential when several maps in the same form name the last possible ID. */
static inline uint64_t femu_wc_map_id(uint64_t base, uint64_t offset)
  _ensures((_specint)return == ((_specint)base + offset > 18446744073709551615 ? 18446744073709551615 : (_specint)base + offset))
{
  return base > UINT64_MAX - offset ? UINT64_MAX : base + offset;
}

#define FEMU_WC_MAP_SKIP 0U
#define FEMU_WC_MAP_ACCEPT 1U
#define FEMU_WC_MAP_AHEAD 2U
static inline uint32_t femu_wc_map_verdict(uint64_t id, uint64_t next, bool present, bool duplicate)
  _ensures(return == (!present || duplicate || id < next ? 0 : (_specint)id > (_specint)next + 1000 ? 2 : 1))
{
  if (!present || duplicate || id < next) return FEMU_WC_MAP_SKIP;
  return id - next > 1000U ? FEMU_WC_MAP_AHEAD : FEMU_WC_MAP_ACCEPT;
}

/* The earliest incoming instance, or count. Both deduplication and the gap scan use this lookup. */
static inline size_t femu_wc_map_find(_array const uint64_t *ids, size_t count, uint64_t wanted)
  _requires(count <= ids._length)
  _ensures(return <= count)
  _ensures(return < count ==> ids[return] == wanted)
  _ensures(_forall(size_t j, j < return ==> ids[j] != wanted))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= ids._length)
    _invariant(_forall(size_t j, j < i ==> ids[j] != wanted))
    _decreases(count - i)
  {
    if (ids[i] == wanted) return i;
    i++;
  }
  return count;
}

/* Only the contiguous prefix may leave the buffer. A closed stream discards it instead. */
#define FEMU_WC_MAP_WAIT 0U
#define FEMU_WC_MAP_DISPATCH 1U
#define FEMU_WC_MAP_CLEAR 2U
static inline uint32_t femu_wc_drain_action(size_t count, uint64_t head, uint64_t next, bool open, bool ended)
  _ensures(return == (count == 0 || head != next ? 0 : open && !ended ? 1 : 2))
{
  if (count == 0U || head != next) return FEMU_WC_MAP_WAIT;
  return open && !ended ? FEMU_WC_MAP_DISPATCH : FEMU_WC_MAP_CLEAR;
}

/* Entries that must move down to fill the hole left by a removed map. */
static inline size_t femu_wc_map_tail(size_t count, size_t index)
  _ensures((_specint)return == (index < count ? (_specint)count - index - 1 : 0))
{
  if (index >= count) return 0U;
  return count - index - 1U;
}

/* Charge only maps that remain after draining the contiguous prefix. */
static inline size_t femu_wc_waiting_bytes(size_t used, uint64_t id, uint64_t gap, size_t bytes)
  _ensures(id < gap ==> return == used)
  _ensures(id >= gap ==> (_specint)return == (_specint)_inline_pulse(SizeT.v (Pulse.Lib.C.SizeT.add_wrap $(used) $(bytes))))
  _ensures((id >= gap && (_specint)used + bytes < (_specint)_inline_pulse(Pulse.Lib.C.Palow.Target.addr_limit)) ==> (_specint)return == (_specint)used + bytes)
{
  return id >= gap ? used + bytes : used;
}

#endif
