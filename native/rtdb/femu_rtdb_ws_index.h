#ifndef FEMU_RTDB_WS_INDEX_H
#define FEMU_RTDB_WS_INDEX_H

/* C-with-PAL kernel: the decisions of the onDisconnect tree a connection queues (femu_rtdb_ws_pending.inc) and of the
 * windowed listener update (femu_rtdb_ws.inc). The hash index of a node's children is open addressing kept at most
 * half full, built once a node has FEMU_RTDB_WS_INDEX_FROM children; a message's changes are journalled. The glue
 * around them only allocates, frees and follows the links of the nodes. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_RTDB_WS_INDEX_FROM 8U

/* Whether one more child fits without building the index anew: a node of fewer than FEMU_RTDB_WS_INDEX_FROM children
 * needs no index, and an index takes one more entry while it stays at most half full. */
static inline bool femu_rtdb_ws_index_room(size_t child_count, bool indexed, size_t used, size_t cap)
  _requires(used <= cap && (_specint)cap <= 4611686018427387903 && (_specint)child_count < 18446744073709551615)
  _ensures(return == ((_specint)child_count + 1 < 8 || (indexed && 2 * ((_specint)used + 1) <= cap)))
{
  return child_count < FEMU_RTDB_WS_INDEX_FROM - 1U || (indexed && used < cap / 2U);
}

/* The slots of an index for `count` children: at least 16 and twice the children and one more, and less than twice
 * that (it doubles from 16). In 64 bits: the width of `size_t` is not known to the proof. */
static inline uint64_t femu_rtdb_ws_index_capacity(uint64_t count)
  _requires((_specint)count < 1152921504606846976)
  _ensures(return >= 16 && (_specint)return >= 2 * ((_specint)count + 1))
  _ensures(return == 16 || (_specint)return < 4 * ((_specint)count + 1))
{
  uint64_t cap = 16U;
  while (cap / 2U <= count)
    _invariant(cap >= 16 && (cap == 16 || (_specint)cap < 4 * ((_specint)count + 1)))
    _invariant((_specint)cap <= 4 * ((_specint)count + 1) + 16)
    _decreases(4 * ((_specint)count + 1) + 16 - cap)
  {
    cap = cap + cap;
  }
  return cap;
}

/* The slot after `at` in an index of `cap` slots, wrapping to the first. */
static inline size_t femu_rtdb_ws_index_next(size_t at, size_t cap)
  _requires(cap > 0 && at < cap)
  _ensures(return < cap && return == (at + 1 == cap ? 0 : at + 1))
{
  return at + 1U == cap ? 0U : at + 1U;
}

/* The first slot to probe for a key of hash `hash`. In 64 bits: the width of `size_t` is not known to the proof. */
static inline uint64_t femu_rtdb_ws_index_home(uint64_t hash, uint64_t cap)
  _requires(cap > 0)
  _ensures(return < cap && return == hash % cap)
{
  return hash % cap;
}

/* What a slot is: free (ends a probe), removed (a tombstone, skipped) or holding a child. */
#define FEMU_RTDB_WS_SLOT_FREE 0U
#define FEMU_RTDB_WS_SLOT_REMOVED 1U
#define FEMU_RTDB_WS_SLOT_CHILD 2U

/* What a lookup does at a slot: FEMU_RTDB_WS_PROBE_MISS at a free slot (the key is not there), FEMU_RTDB_WS_PROBE_HIT at
 * the child of the key (`same_key`, read only for a child), FEMU_RTDB_WS_PROBE_ON at a tombstone or another child. */
#define FEMU_RTDB_WS_PROBE_MISS 0
#define FEMU_RTDB_WS_PROBE_HIT 1
#define FEMU_RTDB_WS_PROBE_ON 2
static inline int femu_rtdb_ws_probe_step(unsigned state, bool same_key)
  _requires(state <= 2)
  _ensures(return == (state == 0 ? 0 : ((state == 2 && same_key) ? 1 : 2)))
{
  if (state == FEMU_RTDB_WS_SLOT_FREE) return FEMU_RTDB_WS_PROBE_MISS;
  return state == FEMU_RTDB_WS_SLOT_CHILD && same_key ? FEMU_RTDB_WS_PROBE_HIT : FEMU_RTDB_WS_PROBE_ON;
}

/* Whether the journal of a message has room for one more change. */
static inline bool femu_rtdb_ws_journal_room(size_t count, size_t cap)
  _ensures(return == (count < cap))
{
  return count < cap;
}

/* The entries of a full journal grown: 16, then doubling. */
static inline uint64_t femu_rtdb_ws_journal_grow(uint64_t cap)
  _requires((_specint)cap <= 288230376151711744)
  _ensures(return > cap && return == (cap == 0 ? 16 : 2 * cap))
{
  return cap == 0U ? 16U : cap + cap;
}

/* The children a node renders in the order of the official emulator's hash map rather than in the order written:
 * five or more, or two or more once the node had five (`hashed`, kept until the node is replaced or emptied). */
#define FEMU_RTDB_WS_HASHED_FROM 5U
static inline bool femu_rtdb_ws_hashed_after_add(size_t child_count)
  _ensures(return == (child_count >= 5))
{
  return child_count >= FEMU_RTDB_WS_HASHED_FROM;
}

static inline bool femu_rtdb_ws_hash_ordered(size_t child_count, bool hashed)
  _ensures(return == (child_count >= 5 || (hashed && child_count >= 2)))
{
  return child_count >= FEMU_RTDB_WS_HASHED_FROM || (hashed && child_count >= 2U);
}

/* The slots of a windowed update's key table: the children of both views, and for each written path its key at the
 * listened place and its suffix in a merge, and one more. */
static inline uint64_t femu_rtdb_ws_keys_room(uint64_t old_count, uint64_t fresh_count, uint64_t paths)
  _requires((_specint)old_count < 1152921504606846976 && (_specint)fresh_count < 1152921504606846976 &&
            (_specint)paths < 1152921504606846976)
  _ensures((_specint)return == (_specint)old_count + fresh_count + 2 * paths + 1)
{
  return old_count + fresh_count + paths + paths + 1U;
}

/* Whether a listener's window was full before the write (only then can an entry fall outside it). */
static inline bool femu_rtdb_ws_window_full(bool limited, size_t count, size_t limit)
  _ensures(return == (limited && count >= limit))
{
  return limited && count >= limit;
}

/* Whether an entry sorts within the old window: the old window's first child (`first_cmp`, its order against the
 * entry) sorts at or before it and its last child (`last_cmp`) at or after it. */
static inline bool femu_rtdb_ws_window_holds(int first_cmp, int last_cmp)
  _ensures(return == (first_cmp <= 0 && last_cmp >= 0))
{
  return first_cmp <= 0 && last_cmp >= 0;
}

/* Which end of the old window a child of order `cmp` against the current end replaces: the first when it sorts
 * before it (`want_first`), the last when it sorts after it. */
static inline bool femu_rtdb_ws_window_end_moves(int cmp, bool want_first)
  _ensures(return == (want_first ? cmp < 0 : cmp > 0))
{
  return want_first ? cmp < 0 : cmp > 0;
}

/* Where a pending write at `depth` of a path of `path_depth` keys goes: 0 at the node itself, 1 into the value the
 * node stores, 2 down to a child. */
static inline uint32_t femu_rtdb_ws_place_step(size_t depth, size_t path_depth, bool has_value)
  _ensures(return == (depth == path_depth ? 0 : (has_value ? 1 : 2)))
{
  if (depth == path_depth) return 0U;
  return has_value ? 1U : 2U;
}

/* Whether forgetting a location below a stored value leaves the value as it is: it is no object, is a prioritized
 * leaf (`.value`), or has no child at the key. */
static inline bool femu_rtdb_ws_forget_untouched(bool is_object, bool has_dot_value, bool has_child)
  _ensures(return == (!is_object || has_dot_value || !has_child))
{
  return !is_object || has_dot_value || !has_child;
}

/* Whether a member of the stored value becomes a pending child when the value is spread: not null, and not the
 * child at the key when the rest of the path vanishes from it. */
static inline bool femu_rtdb_ws_forget_spreads(bool is_null, bool at_key, bool vanishes)
  _ensures(return == (!is_null && !(at_key && vanishes)))
{
  return !is_null && !(at_key && vanishes);
}

#endif
