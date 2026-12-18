#ifndef FEMU_RTDB_REGEX_ALLOC_H
#define FEMU_RTDB_REGEX_ALLOC_H
/* Proved capacity, limit, hash-slot, work-accounting, and range-bound decisions for femu_rtdb_rules_regex.c. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Growth decision for reserve(): 0 = already fits, 1 = grow to *out_cap, 2 = overflow / refuse. */
static inline uint8_t femu_rtdb_regex_reserve_cap(uint64_t cap, uint64_t need, uint64_t elem_size, uint64_t limit,
                                                  _out uint64_t *out_cap)
  _requires(elem_size > 0 && limit > 0)
  _ensures(return <= 2)
  _ensures((need <= cap) ==> (return == 0 && *out_cap == cap))
  _ensures((return == 1) ==>
           (need > cap && *out_cap >= need && *out_cap <= limit / elem_size &&
            (*out_cap == 8 || (_specint)*out_cap < 2 * (_specint)need)))
  _ensures((return == 2) ==>
           (need > cap && *out_cap == 0 &&
            (2 * (_specint)need > (_specint)(limit / elem_size) || (_specint)(limit / elem_size) < 8 ||
             need > limit / 2)))
{
  *out_cap = 0U;
  if (need <= cap) {
    *out_cap = cap;
    return 0U;
  }
  uint64_t half_limit = limit / 2U;
  uint64_t max_items = limit / elem_size;
  uint64_t wanted = cap == 0U ? 8U : cap;
  while (wanted < need)
    _invariant(wanted > 0 && wanted >= cap && half_limit == limit / 2 && max_items == limit / elem_size)
    _invariant(wanted == 8 || (_specint)wanted < 2 * (_specint)need)
    _decreases(need - wanted)
  {
    if (wanted > half_limit) return 2U;
    wanted = wanted + wanted;
  }
  if (wanted > max_items) return 2U;
  *out_cap = wanted;
  return 1U;
}

/* Whether `size + header_size` fits in `limit` without wrapping (ctx_realloc). */
static inline bool femu_rtdb_regex_block_size_fits(uint64_t size, uint64_t header_size, uint64_t limit)
  _requires(header_size <= limit)
  _ensures(return == ((_specint)size + header_size <= (_specint)limit))
{
  return size <= limit - header_size;
}

/* Next capacity for the ctx_t block table: 64, then doubling (ctx_realloc). */
static inline uint64_t femu_rtdb_regex_block_next_cap(uint64_t cap)
  _requires((_specint)cap <= 4611686018427387903)
  _ensures(return > cap && return == (cap == 0 ? 64 : 2 * cap))
{
  return cap == 0U ? 64U : cap + cap;
}

/* Interner slot table decision: 0 = ok without rehash, 1 = grow to *out_slots, 2 = count limit exceeded (interner_add). */
static inline uint8_t femu_rtdb_regex_interner_grow(uint32_t count, uint64_t slot_count, _out uint64_t *out_slots)
  _requires((_specint)slot_count <= 4611686018427387903)
  _ensures(return <= 2)
  _ensures((count >= 4294967293) ==> (return == 2 && *out_slots == 0))
  _ensures((count < 4294967293 && 2 * ((_specint)count + 1) <= (_specint)slot_count) ==>
           (return == 0 && *out_slots == slot_count))
  _ensures((count < 4294967293 && 2 * ((_specint)count + 1) > (_specint)slot_count) ==>
           (return == 1 && *out_slots == (slot_count == 0 ? 64 : 2 * slot_count)))
{
  *out_slots = 0U;
  if (count >= 4294967293U) return 2U;
  if (((uint64_t)count + 1U) * 2U > slot_count) {
    *out_slots = slot_count == 0U ? 64U : slot_count + slot_count;
    return 1U;
  }
  *out_slots = slot_count;
  return 0U;
}

/* Initial hash bucket for open addressing with power-of-two table mask (interner_find, interner_place). */
static inline uint64_t femu_rtdb_regex_hash_slot(uint64_t hash, uint64_t mask)
  _ensures(return <= mask)
  _ensures((_Bool)_inline_pulse($(return) == FStar.UInt64.logand $(hash) $(mask)))
{
  _ghost_stmt(FStar.UInt.logand_le #64 (UInt64.v $(hash)) (UInt64.v $(mask)));
  return hash & mask;
}

/* Next linear-probe slot in a table of `slot_count` entries (interner_find, interner_place). */
static inline size_t femu_rtdb_regex_probe_next(size_t slot, size_t slot_count)
  _requires(slot_count > 0 && slot < slot_count)
  _ensures(return < slot_count && return == (slot + 1 == slot_count ? 0 : slot + 1))
{
  return slot + 1U == slot_count ? 0U : slot + 1U;
}

/* Work charge for sort comparisons: 8 comparisons per step, rounded up (ctx_sort, events_sort). */
static inline uint64_t femu_rtdb_regex_sort_work(uint64_t comparisons)
  _requires((_specint)comparisons <= 18446744073709551608)
  _ensures((_specint)return == ((_specint)comparisons + 7) / 8)
{
  return (comparisons + 7U) / 8U;
}

/* Saturating addition of per-regex work into load work (regex_run). */
static inline uint64_t femu_rtdb_regex_sat_add_work(uint64_t load_work, uint64_t work, uint64_t max_work)
  _requires(load_work <= max_work)
  _ensures(return <= max_work)
  _ensures(((_specint)load_work + work >= (_specint)max_work) ==> return == max_work)
  _ensures(((_specint)load_work + work < (_specint)max_work) ==> (_specint)return == (_specint)load_work + work)
{
  return work >= max_work - load_work ? max_work : load_work + work;
}

/* Graph state limit: MAX_GRAPH_STATES = 250000 (graph_add_state). */
static inline bool femu_rtdb_regex_state_limit_ok(size_t count)
  _ensures(return == (count < 250000))
{
  return count < 250000U;
}

/* Graph edge limit: MAX_GRAPH_EDGES = 1000000 (graph_add_edge). */
static inline bool femu_rtdb_regex_edge_limit_ok(size_t edge_count)
  _ensures(return == (edge_count < 1000000))
{
  return edge_count < 1000000U;
}

/* Reference product-state bound: PRODUCT_STATES = 20000 (automaton_complement, automaton_intersection). */
static inline bool femu_rtdb_regex_product_limit_ok(size_t count)
  _ensures(return == (count <= 20000))
{
  return count <= 20000U;
}

/* Reference complement-edge bound: COMPLEMENT_EDGES = 2000000 (automaton_complement). */
static inline bool femu_rtdb_regex_complement_limit_ok(size_t gaps)
  _ensures(return == (gaps <= 2000000))
{
  return gaps <= 2000000U;
}

/* Upper end of the i-th interval among `count` sorted endpoints (graph_determinize_runs, automaton_complement, automaton_counted). */
static inline uint32_t femu_rtdb_regex_interval_hi(size_t idx, size_t count, uint32_t next_point)
  _requires(idx < count && (idx + 1 < count ==> (next_point >= 1 && next_point <= 65536)))
  _ensures(return <= 65535)
  _ensures(return == (idx + 1 < count ? next_point - 1 : 65535))
{
  return idx + 1U < count ? next_point - 1U : 65535U;
}

/* Upper end of a state interval clipped to a row run [*, next_start - 1] (graph_run_targets). */
static inline uint32_t femu_rtdb_regex_run_hi(uint32_t end, uint32_t next_start)
  _requires(next_start >= 1)
  _ensures(return == (end < next_start ? end : next_start - 1))
{
  return end < next_start ? end : next_start - 1U;
}

/* Radix-sort byte key extraction for event_t.at at shift 0, 8, or 16 (events_sort). */
static inline uint32_t femu_rtdb_regex_radix_byte(uint32_t at, uint32_t shift)
  _requires(shift == 0 || shift == 8 || shift == 16)
  _ensures(return < 256)
  _ensures(shift == 0 ==> return == at % 256)
  _ensures(shift == 8 ==> return == (at / 256) % 256)
  _ensures(shift == 16 ==> return == (at / 65536) % 256)
{
  if (shift == 0U) return at % 256U;
  if (shift == 8U) return (at / 256U) % 256U;
  return (at / 65536U) % 256U;
}

/* Whether a non-deterministic graph qualifies for the leading-wildcard run-determinization fast path (graph_determinize). */
static inline bool femu_rtdb_regex_leading_wildcard(size_t count, uint32_t init_edges, uint16_t lo, uint16_t hi,
                                                    uint32_t to, uint32_t initial)
  _ensures(return == (count >= 2048 && init_edges != 0 && lo == 0 && hi == 65535 && to == initial))
{
  return count >= 2048U && init_edges != 0U && lo == 0U && hi == 65535U && to == initial;
}

#endif
