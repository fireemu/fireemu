#ifndef FEMU_RTDB_REGEX_STEPS_H
#define FEMU_RTDB_REGEX_STEPS_H
/* Proved event-sweep, radix-sort, partition-remap, and admission/reader step kernels for femu_rtdb_rules_regex.c.
 * Fixed-width structs only, so PAL --portable proves arrays. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_regex_algo.h"
#include "femu_rtdb_regex_cmp.h"
#include "pal.h"

/* Emits start and end sweep events for `edges[0..edge_count)` at `events[event_count..]` and returns
 * `event_count + 2 * edge_count` (graph_determinize). */
static inline size_t femu_rtdb_regex_emit_events(_array const femu_rtdb_regex_edge_t *edges, uint32_t edge_count,
                                                 _array femu_rtdb_regex_event_t *events, size_t event_cap,
                                                 size_t event_count)
  _requires(edges._length == edge_count && events._length == event_cap)
  _requires(event_count <= event_cap && 2 * (_specint)edge_count <= (_specint)event_cap - (_specint)event_count)
  _requires(_forall(size_t e, e < edge_count ==> edges[e].to <= 2147483647))
  _ensures(events._length == event_cap && (_specint)return == (_specint)event_count + 2 * (_specint)edge_count)
  _ensures(_forall(size_t k, k < event_count ==>
                   (events[k].at == _old(events[k].at) && events[k].target == _old(events[k].target))))
  _ensures(_forall(size_t e, e < edge_count ==>
                   (events[event_count + 2 * e].at == edges[e].lo &&
                    (_specint)events[event_count + 2 * e].target == 2 * (_specint)edges[e].to + 1 &&
                    (_specint)events[event_count + 2 * e + 1].at == (_specint)edges[e].hi + 1 &&
                    (_specint)events[event_count + 2 * e + 1].target == 2 * (_specint)edges[e].to)))
{
  (void)event_cap;
  size_t out = event_count;
  uint32_t e = 0U;
  while (e < edge_count)
    _invariant(e <= edge_count && (_specint)out == (_specint)event_count + 2 * (_specint)e &&
               edges._length == edge_count && events._length == event_cap)
    _invariant(event_count <= event_cap && 2 * (_specint)edge_count <= (_specint)event_cap - (_specint)event_count)
    _invariant(_forall(size_t i, i < edge_count ==> edges[i].to <= 2147483647))
    _invariant(_forall(size_t k, k < event_count ==>
                       (events[k].at == _old(events[k].at) && events[k].target == _old(events[k].target))))
    _invariant(_forall(size_t i, i < e ==>
                       (events[event_count + 2 * i].at == edges[i].lo &&
                        (_specint)events[event_count + 2 * i].target == 2 * (_specint)edges[i].to + 1 &&
                        (_specint)events[event_count + 2 * i + 1].at == (_specint)edges[i].hi + 1 &&
                        (_specint)events[event_count + 2 * i + 1].target == 2 * (_specint)edges[i].to)))
    _decreases(edge_count - e)
  {
    uint32_t t2 = edges[e].to * 2U;
    events[out].at = (uint32_t)edges[e].lo;
    events[out].target = t2 + 1U;
    events[out + 1U].at = (uint32_t)edges[e].hi + 1U;
    events[out + 1U].target = t2;
    out = out + 2U;
    e = e + 1U;
  }
  return out;
}

/* Drains remaining closing events (`target % 2 == 0`) in `events[next_event..event_count)`, decrementing
 * `held[target / 2]` when positive (graph_determinize). */
static inline void femu_rtdb_regex_drain_held(_array const femu_rtdb_regex_event_t *events, size_t event_count,
                                              size_t next_event, _array uint32_t *held, size_t held_len)
  _requires(events._length == event_count && next_event <= event_count && held._length == held_len)
  _requires(_forall(size_t i, (next_event <= i && i < event_count) ==> events[i].target / 2 < held_len))
  _ensures(held._length == held_len)
  _ensures(_forall(size_t s, s < held_len ==> held[s] <= _old(held[s])))
  _ensures(_forall(size_t s, (s < held_len && held[s] < _old(held[s])) ==>
                   _exists(size_t i, next_event <= i && i < event_count &&
                           events[i].target % 2 == 0 && events[i].target / 2 == s)))
  _ensures(_forall(size_t i, (next_event <= i && i < event_count && events[i].target % 2 == 0 &&
                              _old(held[events[i].target / 2]) > 0) ==>
                   held[events[i].target / 2] < _old(held[events[i].target / 2])))
{
  (void)held_len;
  size_t i = next_event;
  while (i < event_count)
    _invariant(next_event <= i && i <= event_count && events._length == event_count && held._length == held_len)
    _invariant(_forall(size_t j, (next_event <= j && j < event_count) ==> events[j].target / 2 < held_len))
    _invariant(_forall(size_t s, s < held_len ==> held[s] <= _old(held[s])))
    _invariant(_forall(size_t s, (s < held_len && held[s] < _old(held[s])) ==>
                       _exists(size_t j, next_event <= j && j < i &&
                               events[j].target % 2 == 0 && events[j].target / 2 == s)))
    _invariant(_forall(size_t j, (next_event <= j && j < i && events[j].target % 2 == 0 &&
                                  _old(held[events[j].target / 2]) > 0) ==>
                       held[events[j].target / 2] < _old(held[events[j].target / 2])))
    _decreases(event_count - i)
  {
    if (events[i].target % 2U == 0U) {
      size_t t = (size_t)(events[i].target / 2U);
      if (held[t] > 0U) held[t] = held[t] - 1U;
    }
    i = i + 1U;
  }
}

/* Zeroes `counts[0..256]` and tallies each event's radix byte `(at >> shift) & 0xFF` into `counts[byte + 1]`
 * (events_sort). */
static inline void femu_rtdb_regex_radix_count(_array const femu_rtdb_regex_event_t *events, size_t n, uint32_t shift,
                                               _array uint32_t *counts)
  _requires(events._length == n && counts._length == 257 && n <= 10000000)
  _requires(shift == 0 || shift == 8 || shift == 16)
  _ensures(counts._length == 257 && counts[0] == 0)
  _ensures(_forall(size_t b, b <= 256 ==> counts[b] <= n))
  _ensures(_forall(size_t b, (1 <= b && b <= 256) ==>
                   ((counts[b] > 0) == _exists(size_t k, k < n &&
                     ((shift == 0 ? events[k].at : shift == 8 ? events[k].at / 256 : events[k].at / 65536) % 256) + 1 == b))))
{
  size_t z = 0U;
  while (z <= 256U)
    _invariant(z <= 257 && counts._length == 257)
    _invariant(z > 0 ==> counts[0] == 0)
    _invariant(_forall(size_t b, b < z ==> counts[b] == 0))
    _decreases(257 - z)
  {
    counts[z] = 0U;
    z = z + 1U;
  }
  size_t k = 0U;
  while (k < n)
    _invariant(k <= n && events._length == n && counts._length == 257 && counts[0] == 0)
    _invariant(_forall(size_t b, b <= 256 ==> counts[b] <= k))
    _invariant(_forall(size_t b, (1 <= b && b <= 256) ==>
                       ((counts[b] > 0) == _exists(size_t j, j < k &&
                         ((shift == 0 ? events[j].at : shift == 8 ? events[j].at / 256 : events[j].at / 65536) % 256) + 1 == b))))
    _decreases(n - k)
  {
    uint32_t at = events[k].at;
    uint32_t shifted = shift == 0U ? at : shift == 8U ? at / 256U : at / 65536U;
    size_t idx = (size_t)(shifted % 256U) + 1U;
    counts[idx] = counts[idx] + 1U;
    k = k + 1U;
  }
}

/* Scatters `events[0..n)` into `spare[0..n)` using prefix-sum cursors `counts[0..255]`; returns false if any
 * cursor would step past `n` (events_sort). */
static inline bool femu_rtdb_regex_radix_scatter(_array const femu_rtdb_regex_event_t *events, size_t n, uint32_t shift,
                                                 _array uint32_t *counts, _array femu_rtdb_regex_event_t *spare)
  _requires(events._length == n && spare._length == n && counts._length == 257 && n <= 10000000)
  _requires(shift == 0 || shift == 8 || shift == 16)
  _ensures(counts._length == 257 && spare._length == n)
  _ensures(_forall(size_t b, b <= 256 ==> counts[b] >= _old(counts[b])))
  _ensures(counts[256] == _old(counts[256]))
  _ensures(return ==> _forall(size_t k, k < n ==>
                              (_old(counts[(shift == 0 ? events[k].at : shift == 8 ? events[k].at / 256 : events[k].at / 65536) % 256]) <
                               counts[(shift == 0 ? events[k].at : shift == 8 ? events[k].at / 256 : events[k].at / 65536) % 256] &&
                               counts[(shift == 0 ? events[k].at : shift == 8 ? events[k].at / 256 : events[k].at / 65536) % 256] <= n)))
{
  size_t k = 0U;
  while (k < n)
    _invariant(k <= n && events._length == n && spare._length == n && counts._length == 257)
    _invariant(_forall(size_t b, b <= 256 ==> counts[b] >= _old(counts[b])))
    _invariant(counts[256] == _old(counts[256]))
    _invariant(_forall(size_t j, j < k ==>
                       (_old(counts[(shift == 0 ? events[j].at : shift == 8 ? events[j].at / 256 : events[j].at / 65536) % 256]) <
                        counts[(shift == 0 ? events[j].at : shift == 8 ? events[j].at / 256 : events[j].at / 65536) % 256] &&
                        counts[(shift == 0 ? events[j].at : shift == 8 ? events[j].at / 256 : events[j].at / 65536) % 256] <= n)))
    _decreases(n - k)
  {
    uint32_t at = events[k].at;
    uint32_t shifted = shift == 0U ? at : shift == 8U ? at / 256U : at / 65536U;
    size_t bucket = (size_t)(shifted % 256U);
    uint32_t pos = counts[bucket];
    if ((size_t)pos >= n) return false;
    spare[pos] = events[k];
    counts[bucket] = pos + 1U;
    k = k + 1U;
  }
  return true;
}

/* Remaps every edge target `edges[e].to` through `membership` in place, preserving `lo` and `hi` (graph_refine). */
static inline void femu_rtdb_regex_remap_targets(_array femu_rtdb_regex_edge_t *edges, uint32_t edge_count,
                                                 _array const uint32_t *membership, size_t mem_len)
  _requires(edges._length == edge_count && membership._length == mem_len)
  _requires(_forall(size_t e, e < edge_count ==> edges[e].to < mem_len))
  _ensures(edges._length == edge_count)
  _ensures(_forall(size_t e, e < edge_count ==>
                   (edges[e].lo == _old(edges[e].lo) && edges[e].hi == _old(edges[e].hi) &&
                    edges[e].to == membership[_old(edges[e].to)])))
{
  (void)mem_len;
  uint32_t e = 0U;
  while (e < edge_count)
    _invariant(e <= edge_count && edges._length == edge_count && membership._length == mem_len)
    _invariant(_forall(size_t i, i < edge_count ==> _old(edges[i].to) < mem_len))
    _invariant(_forall(size_t i, (e <= i && i < edge_count) ==>
                       (edges[i].lo == _old(edges[i].lo) && edges[i].hi == _old(edges[i].hi) &&
                        edges[i].to == _old(edges[i].to))))
    _invariant(_forall(size_t i, i < e ==>
                       (edges[i].lo == _old(edges[i].lo) && edges[i].hi == _old(edges[i].hi) &&
                        edges[i].to == membership[_old(edges[i].to)])))
    _decreases(edge_count - e)
  {
    edges[e].to = membership[edges[e].to];
    e = e + 1U;
  }
}

/* Whether `units[at]` equals `unit` within `units[0..count)` (peek_is). */
static inline bool femu_rtdb_regex_peek_is(_array const uint16_t *units, size_t count, size_t at, uint16_t unit)
  _requires(units._length == count && at <= count)
  _ensures(return == (at < count && units[at] == unit))
{
  return at < count && units[at] == unit;
}

/* Combined guard check for `counted_guard`: true iff the counted repetition exceeds the 5,001-subset guard. */
static inline bool femu_rtdb_regex_counted_exceeds_guard(bool no_word, bool nullable, bool unbounded, uint32_t width,
                                                         uint32_t min, uint32_t max)
  _ensures(return == ((!no_word && !nullable && min > 5000) ||
                      (uint64_t)width * (uint64_t)(unbounded ? (nullable ? 0 : min) : max) + 2 > 5001))
{
  if (!no_word && !nullable && min > 5000U) return true;
  uint32_t copies = unbounded ? (nullable ? 0U : min) : max;
  return (uint64_t)width * (uint64_t)copies + 2U > 5001U;
}

/* Whether another AST node index fits below `NO_NODE` (UINT32_MAX) (ast_new). */
static inline bool femu_rtdb_regex_ast_can_alloc(size_t node_count)
  _ensures(return == (node_count < 4294967294))
{
  return node_count < 4294967294U;
}

/* Whether the UTF-16 string pool length stays below `UINT32_MAX / 2` before joining (string_join). */
static inline bool femu_rtdb_regex_pool_can_join(size_t pool_len)
  _ensures(return == (pool_len <= 2147483647))
{
  return pool_len <= 2147483647U;
}

/* Whether `automaton_counted` qualifies for the plus-runs fast path (`unbounded && min == 1 && count >= 2048`). */
static inline bool femu_rtdb_regex_plus_runs_eligible(bool unbounded, uint32_t min, size_t state_count)
  _ensures(return == (unbounded && min == 1 && state_count >= 2048))
{
  return unbounded && min == 1U && state_count >= 2048U;
}

/* Advances the `(x, y)` edge cursor in `automaton_intersection` to the next pair. */
static inline void femu_rtdb_regex_product_step(uint32_t x, uint32_t y, uint32_t y_count, _out uint32_t *out_x,
                                                _out uint32_t *out_y)
  _requires(y < y_count && x < 4294967295)
  _ensures(y + 1 == y_count ==> (*out_x == x + 1 && *out_y == 0))
  _ensures(y + 1 < y_count ==> (*out_x == x && *out_y == y + 1))
{
  uint32_t ny = y + 1U;
  if (ny == y_count) {
    *out_x = x + 1U;
    *out_y = 0U;
  } else {
    *out_x = x;
    *out_y = ny;
  }
}

/* Initial key entry for `graph_determinize_runs`: uses `state_count` sentinel for nullable plus repetitions. */
static inline uint32_t femu_rtdb_regex_runs_init_state(bool plus, bool initial_accept, uint32_t initial,
                                                       uint32_t state_count)
  _ensures(return == ((plus && initial_accept) ? state_count : initial))
{
  return (plus && initial_accept) ? state_count : initial;
}

/* Whether a `(state, first_copy)` pair in a `KEY_NULLABLE` subset accepts (counted_accepts). */
static inline bool femu_rtdb_regex_counted_nullable_pair_accepts(uint32_t first_copy, uint32_t bound, bool state_accept)
  _ensures(return == (first_copy < bound && state_accept))
{
  return first_copy < bound && state_accept;
}

#endif
