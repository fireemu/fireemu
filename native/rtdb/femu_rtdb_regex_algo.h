#ifndef FEMU_RTDB_REGEX_ALGO_H
#define FEMU_RTDB_REGEX_ALGO_H
/* Proved core algorithm kernels for determinization, radix sort, Hopcroft partition refinement,
 * and dead-state removal in femu_rtdb_rules_regex.c. Fixed-width structs only, so PAL --portable proves arrays. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

typedef struct {
  uint32_t at;     /* unit where the edge starts, or one past where it ends */
  uint32_t target; /* state, and in the low bit whether the edge starts */
} femu_rtdb_regex_event_t;

typedef struct {
  uint32_t source;
  uint16_t lo;
  uint16_t hi;
} femu_rtdb_regex_incoming_t;

typedef struct {
  uint32_t block;
  uint32_t signature;
  uint32_t source;
} femu_rtdb_regex_split_t;

/* --- Determinization and event-sweep kernels --- */

/* Length of the maximal non-decreasing prefix of `events[0..n)` by `at` (events_sort). */
static inline size_t femu_rtdb_regex_events_sorted_prefix(_array const femu_rtdb_regex_event_t *events, size_t n)
  _requires(n >= 1 && events._length == n)
  _ensures(1 <= return && return <= n)
  _ensures(_forall(size_t k, (1 <= k && k < return) ==> events[k - 1].at <= events[k].at))
  _ensures(return < n ==> events[return - 1].at > events[return].at)
{
  size_t i = 1U;
  while (i < n && events[i - 1U].at <= events[i].at)
    _invariant(1 <= i && i <= n && events._length == n)
    _invariant(_forall(size_t k, (1 <= k && k < i) ==> events[k - 1].at <= events[k].at))
    _decreases(n - i)
  {
    i = i + 1U;
  }
  return i;
}

/* Finds the end of the current event batch (`at == lo`) and the start of the next interval (graph_determinize). */
static inline void femu_rtdb_regex_event_step(_array const femu_rtdb_regex_event_t *events, size_t event_count,
                                              size_t next_event, uint32_t lo, _out size_t *batch_end,
                                              _out uint32_t *next_lo)
  _requires(next_event <= event_count && events._length == event_count)
  _ensures(next_event <= *batch_end && *batch_end <= event_count)
  _ensures(_forall(size_t k, (next_event <= k && k < *batch_end) ==> events[k].at == lo))
  _ensures(*batch_end < event_count ==> (events[*batch_end].at != lo && *next_lo == events[*batch_end].at))
  _ensures(*batch_end == event_count ==> *next_lo == 65536)
{
  size_t i = next_event;
  while (i < event_count && events[i].at == lo)
    _invariant(next_event <= i && i <= event_count && events._length == event_count)
    _invariant(_forall(size_t k, (next_event <= k && k < i) ==> events[k].at == lo))
    _decreases(event_count - i)
  {
    i = i + 1U;
  }
  *batch_end = i;
  *next_lo = i < event_count ? events[i].at : 65536U;
}

/* Compacts `active[0..count)` in place, keeping every state `q` with `held[q] != 0` (graph_determinize). */
static inline size_t femu_rtdb_regex_compact_held(_array uint32_t *active, size_t count, _array const uint32_t *held,
                                                  size_t held_len)
  _requires(active._length == count && held._length == held_len)
  _requires(_forall(size_t i, i < count ==> active[i] < held_len))
  _ensures(active._length == count && held._length == held_len)
  _ensures(return <= count)
  _ensures(_forall(size_t k, k < return ==> (active[k] < held_len && held[active[k]] != 0)))
  _ensures(_forall(size_t k, k < return ==> _exists(size_t j, j < count && active[k] == _old(active[j]))))
  _ensures(_forall(size_t j, (j < count && held[_old(active[j])] != 0) ==>
                   _exists(size_t k, k < return && active[k] == _old(active[j]))))
{
  (void)held_len;
  size_t kept = 0U;
  size_t i = 0U;
  while (i < count)
    _invariant(kept <= i && i <= count && active._length == count && held._length == held_len)
    _invariant(_forall(size_t j, j < count ==> _old(active[j]) < held_len))
    _invariant(_forall(size_t j, (j >= i && j < count) ==> active[j] == _old(active[j])))
    _invariant(_forall(size_t k, k < kept ==> (active[k] < held_len && held[active[k]] != 0)))
    _invariant(_forall(size_t k, k < kept ==> _exists(size_t j, j < i && active[k] == _old(active[j]))))
    _invariant(_forall(size_t j, (j < i && held[_old(active[j])] != 0) ==>
                       _exists(size_t k, k < kept && active[k] == _old(active[j]))))
    _decreases(count - i)
  {
    uint32_t q = active[i];
    if (held[q] != 0U) {
      active[kept] = q;
      kept = kept + 1U;
    }
    i = i + 1U;
  }
  return kept;
}

/* Advances `run` to the first run covering `lo` (`starts[r + 1] > lo`) and clips `end` to `starts[r + 1] - 1`
 * (graph_run_targets). */
static inline void femu_rtdb_regex_run_clip(_array const uint32_t *starts, size_t starts_len, size_t run, uint32_t lo,
                                            uint32_t end, _out size_t *out_run, _out uint32_t *out_hi)
  _requires(starts._length == starts_len && starts_len >= 2 && run + 1 < starts_len)
  _requires(lo < starts[starts_len - 1])
  _ensures(run <= *out_run && *out_run + 1 < starts_len)
  _ensures(_forall(size_t k, (run <= k && k < *out_run) ==> starts[k + 1] <= lo))
  _ensures(starts[*out_run + 1] > lo)
  _ensures(*out_hi == (end < starts[*out_run + 1] ? end : starts[*out_run + 1] - 1))
{
  size_t r = run;
  while (r + 2U < starts_len && starts[r + 1U] <= lo)
    _invariant(run <= r && r + 1 < starts_len && starts._length == starts_len)
    _invariant(_forall(size_t k, (run <= k && k < r) ==> starts[k + 1] <= lo))
    _decreases(starts_len - r)
  {
    r = r + 1U;
  }
  *out_run = r;
  uint32_t next_start = starts[r + 1U];
  *out_hi = end < next_start ? end : next_start - 1U;
}

/* Checks whether any radix bucket holds all `n` items (returns true to skip the pass), and otherwise converts
 * `counts[1..256]` into exclusive prefix sums in place (events_sort). */
static inline bool femu_rtdb_regex_radix_prefix(_array uint32_t *counts, uint32_t n)
  _requires(counts._length == 257 && counts[0] == 0 && n <= 10000000)
  _requires(_forall(size_t b, b <= 256 ==> counts[b] <= n))
  _ensures(counts._length == 257)
  _ensures(return == _exists(size_t b, 1 <= b && b <= 256 && _old(counts[b]) == n))
  _ensures(!return ==> _forall(size_t b, (1 <= b && b <= 256) ==>
                               (_specint)counts[b] == (_specint)counts[b - 1] + (_specint)_old(counts[b])))
{
  uint32_t biggest = 0U;
  size_t b = 1U;
  while (b <= 256U)
    _invariant(1 <= b && b <= 257 && counts._length == 257 && counts[0] == 0)
    _invariant(_forall(size_t j, j <= 256 ==> counts[j] == _old(counts[j])))
    _invariant(_forall(size_t j, (1 <= j && j < b) ==> counts[j] <= biggest))
    _invariant(biggest == 0 || _exists(size_t j, 1 <= j && j < b && counts[j] == biggest))
    _decreases(257 - b)
  {
    if (counts[b] > biggest) biggest = counts[b];
    b = b + 1U;
  }
  if (biggest == n) return true;
  size_t p = 1U;
  while (p <= 256U)
    _invariant(1 <= p && p <= 257 && counts._length == 257)
    _invariant(_forall(size_t j, j <= 256 ==> _old(counts[j]) <= n))
    _invariant(_forall(size_t j, (p <= j && j <= 256) ==> counts[j] == _old(counts[j])))
    _invariant((_specint)counts[p - 1] <= (_specint)(p - 1) * (_specint)n)
    _invariant(_forall(size_t j, (1 <= j && j < p) ==>
                       (_specint)counts[j] == (_specint)counts[j - 1] + (_specint)_old(counts[j])))
    _decreases(257 - p)
  {
    counts[p] = counts[p] + counts[p - 1U];
    p = p + 1U;
  }
  return false;
}

/* --- Hopcroft partition refinement kernels --- */

/* Merges consecutive adjoining/overlapping incoming ranges for `gathered[start].source` starting at `start`
 * (graph_refine). */
static inline void femu_rtdb_regex_incoming_run(_array const femu_rtdb_regex_incoming_t *gathered, size_t count,
                                                size_t start, _out uint16_t *out_lo, _out uint16_t *out_hi,
                                                _out size_t *out_next)
  _requires(start < count && gathered._length == count)
  _ensures(start < *out_next && *out_next <= count)
  _ensures(*out_lo == gathered[start].lo)
  _ensures(_forall(size_t k, (start <= k && k < *out_next) ==>
                   (gathered[k].source == gathered[start].source && gathered[k].hi <= *out_hi)))
  _ensures(_exists(size_t k, start <= k && k < *out_next && gathered[k].hi == *out_hi))
  _ensures(*out_next < count ==>
           (gathered[*out_next].source != gathered[start].source ||
            (_specint)gathered[*out_next].lo > (_specint)*out_hi + 1))
{
  uint32_t source = gathered[start].source;
  uint16_t lo = gathered[start].lo;
  uint16_t hi = gathered[start].hi;
  size_t i = start + 1U;
  while (i < count && gathered[i].source == source && (uint32_t)gathered[i].lo <= (uint32_t)hi + 1U)
    _invariant(start < i && i <= count && gathered._length == count)
    _invariant(lo == gathered[start].lo)
    _invariant(_forall(size_t k, (start <= k && k < i) ==> (gathered[k].source == source && gathered[k].hi <= hi)))
    _invariant(_exists(size_t k, start <= k && k < i && gathered[k].hi == hi))
    _decreases(count - i)
  {
    if (gathered[i].hi > hi) hi = gathered[i].hi;
    i = i + 1U;
  }
  *out_lo = lo;
  *out_hi = hi;
  *out_next = i;
}

/* End of the signature group starting at `i` within `splits[0..end)` (graph_refine). */
static inline size_t femu_rtdb_regex_sig_group_end(_array const femu_rtdb_regex_split_t *splits, size_t end, size_t i)
  _requires(i < end && splits._length >= end)
  _ensures(i < return && return <= end)
  _ensures(_forall(size_t k, (i <= k && k < return) ==> splits[k].signature == splits[i].signature))
  _ensures(return < end ==> splits[return].signature != splits[i].signature)
{
  uint32_t sig = splits[i].signature;
  size_t j = i + 1U;
  while (j < end && splits[j].signature == sig)
    _invariant(i < j && j <= end && splits._length >= end)
    _invariant(_forall(size_t k, (i <= k && k < j) ==> splits[k].signature == sig))
    _decreases(end - j)
  {
    j = j + 1U;
  }
  return j;
}

/* Core Hopcroft block-split analysis over `splits[start..split_count)` sorted by (block, signature, source).
 * Finds the block span [start, *out_end), identifies the largest signature group [*out_largest_start, +*out_largest_len),
 * sets *out_rest_stays iff the untouched states strictly outnumber the largest signature group, and returns true iff
 * the block actually splits (graph_refine). */
static inline bool femu_rtdb_regex_split_analyze(_array const femu_rtdb_regex_split_t *splits, size_t split_count,
                                                 size_t start, size_t block_count, _out size_t *out_end,
                                                 _out size_t *out_largest_start, _out size_t *out_largest_len,
                                                 _out bool *out_rest_stays)
  _requires(start < split_count && splits._length == split_count)
  _requires(block_count >= 1)
  _ensures(start < *out_end && *out_end <= split_count)
  _ensures(_forall(size_t k, (start <= k && k < *out_end) ==> splits[k].block == splits[start].block))
  _ensures(*out_end < split_count ==> splits[*out_end].block != splits[start].block)
  _ensures(start <= *out_largest_start && *out_largest_start < *out_end)
  _ensures(1 <= *out_largest_len && (_specint)*out_largest_start + (_specint)*out_largest_len <= (_specint)*out_end)
  _ensures(return == !(*out_largest_len == *out_end - start && *out_end - start == block_count))
  _ensures((return && *out_end - start <= block_count) ==>
           (*out_rest_stays == (block_count - (*out_end - start) > *out_largest_len)))
{
  uint32_t block = splits[start].block;
  size_t end = start + 1U;
  while (end < split_count && splits[end].block == block)
    _invariant(start < end && end <= split_count && splits._length == split_count)
    _invariant(_forall(size_t k, (start <= k && k < end) ==> splits[k].block == block))
    _decreases(split_count - end)
  {
    end = end + 1U;
  }
  size_t largest_start = start;
  size_t largest_len = 0U;
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= split_count && splits._length == split_count)
    _invariant(_forall(size_t k, (start <= k && k < end) ==> splits[k].block == splits[start].block))
    _invariant(end < split_count ==> splits[end].block != splits[start].block)
    _invariant(start <= largest_start && (_specint)largest_start + (_specint)largest_len <= (_specint)i)
    _invariant(i > start ==> (1 <= largest_len && largest_start < end))
    _decreases(end - i)
  {
    size_t j = femu_rtdb_regex_sig_group_end(splits, end, i);
    size_t len = j - i;
    if (len > largest_len) {
      largest_len = len;
      largest_start = i;
    }
    i = j;
  }
  size_t touched = end - start;
  *out_end = end;
  *out_largest_start = largest_start;
  *out_largest_len = largest_len;
  if (largest_len == touched && touched == block_count) {
    *out_rest_stays = false;
    return false;
  }
  *out_rest_stays = touched < block_count && (block_count - touched) > largest_len;
  return true;
}

/* --- Dead-state removal and graph scan kernels --- */

/* In-place prefix sum `heads[i] += heads[i - 1]` for `i = 2..len - 1` (graph_remove_dead, graph_refine).
 * Returns true when no sum overflows uint32_t. */
static inline bool femu_rtdb_regex_prefix_sum(_array uint32_t *heads, size_t len)
  _requires(len >= 2 && heads._length == len)
  _ensures(heads._length == len)
  _ensures(return ==> _forall(size_t i, (2 <= i && i < len) ==> (_specint)heads[i] == (_specint)heads[i - 1] + (_specint)_old(heads[i])))
{
  size_t i = 2U;
  while (i < len)
    _invariant(2 <= i && i <= len && heads._length == len)
    _invariant(_forall(size_t j, (i <= j && j < len) ==> heads[j] == _old(heads[j])))
    _invariant(_forall(size_t j, (2 <= j && j < i) ==> (_specint)heads[j] == (_specint)heads[j - 1] + (_specint)_old(heads[j])))
    _decreases(len - i)
  {
    if (heads[i] > 4294967295U - heads[i - 1U]) return false;
    heads[i] = heads[i] + heads[i - 1U];
    i = i + 1U;
  }
  return true;
}

/* Marks unvisited predecessors in `sources[begin..end)` as live and enqueues them into `queue` (graph_remove_dead). */
static inline size_t femu_rtdb_regex_mark_predecessors(_array const uint32_t *sources, size_t sources_len,
                                                       uint32_t begin, uint32_t end, _array uint8_t *live,
                                                       size_t live_len, _array uint32_t *queue, size_t queue_cap,
                                                       size_t queued)
  _requires(sources._length == sources_len && live._length == live_len && queue._length == queue_cap)
  _requires(begin <= end && end <= sources_len && queued <= queue_cap)
  _requires((_specint)queued + (_specint)(end - begin) <= (_specint)queue_cap)
  _requires(_forall(size_t i, (begin <= i && i < end) ==> sources[i] < live_len))
  _ensures(live._length == live_len && queue._length == queue_cap)
  _ensures(queued <= return && return <= queue_cap)
  _ensures(_forall(size_t i, (begin <= i && i < end) ==> live[sources[i]] != 0))
  _ensures(_forall(size_t k, (queued <= k && k < return) ==> (queue[k] < live_len && live[queue[k]] != 0)))
{
  (void)sources_len;
  (void)live_len;
  (void)queue_cap;
  size_t q_len = queued;
  uint32_t s = begin;
  while (s < end)
    _invariant(begin <= s && s <= end && sources._length == sources_len && live._length == live_len &&
               queue._length == queue_cap)
    _invariant(queued <= q_len && (_specint)q_len + (_specint)(end - s) <= (_specint)queue_cap)
    _invariant(_forall(size_t i, (begin <= i && i < end) ==> sources[i] < live_len))
    _invariant(_forall(size_t i, (begin <= i && i < s) ==> live[sources[i]] != 0))
    _invariant(_forall(size_t k, (queued <= k && k < q_len) ==> (queue[k] < live_len && live[queue[k]] != 0)))
    _decreases(end - s)
  {
    uint32_t pred = sources[s];
    if (live[pred] == 0U) {
      live[pred] = 1U;
      queue[q_len] = pred;
      q_len = q_len + 1U;
    }
    s = s + 1U;
  }
  return q_len;
}

/* Assigns consecutive dense IDs `0..kept-1` to live states in `order[0..order_len)`, and UINT32_MAX to dead states
 * (graph_remove_dead). */
static inline uint32_t femu_rtdb_regex_build_live_map(_array const uint32_t *order, size_t order_len,
                                                      _array const uint8_t *live, _array uint32_t *map, size_t n)
  _requires(order._length == order_len && live._length == n && map._length == n && order_len <= 250000)
  _requires(_forall(size_t i, i < order_len ==> order[i] < n))
  _ensures(map._length == n && return <= order_len)
  _ensures(_forall(size_t i, i < order_len ==> (live[order[i]] != 0 ==> map[order[i]] < return)))
  _ensures(_forall(size_t s, s < n ==> (map[s] == 4294967295 || (map[s] < return && live[s] != 0))))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && map._length == n)
    _invariant(_forall(size_t s, s < i ==> map[s] == 4294967295))
    _decreases(n - i)
  {
    map[i] = 4294967295U;
    i = i + 1U;
  }
  uint32_t kept = 0U;
  size_t k = 0U;
  while (k < order_len)
    _invariant(k <= order_len && kept <= k && order._length == order_len && live._length == n && map._length == n)
    _invariant(_forall(size_t j, j < order_len ==> order[j] < n))
    _invariant(_forall(size_t j, j < k ==> (live[order[j]] != 0 ==> map[order[j]] < kept)))
    _invariant(_forall(size_t s, s < n ==> (map[s] == 4294967295 || (map[s] < kept && live[s] != 0))))
    _decreases(order_len - k)
  {
    uint32_t st = order[k];
    if (live[st] != 0U) {
      map[st] = kept;
      kept = kept + 1U;
    }
    k = k + 1U;
  }
  return kept;
}

/* Whether adding a row run with cumulative edge count `edges` stays within RUN_ROWS (16) and RUN_EDGES (64)
 * (graph_run_starts). */
static inline bool femu_rtdb_regex_run_starts_admit(size_t count, size_t edges)
  _ensures(return == (count < 16 && edges <= 64))
{
  return count < 16U && edges <= 64U;
}

/* Whether edge upper bound `hi` has a strictly greater UTF-16 boundary `hi + 1` in [1..65535] (graph_points). */
static inline bool femu_rtdb_regex_edge_hi_next(uint16_t hi, _out uint32_t *next_unit)
  _ensures(return == (hi < 65535))
  _ensures(return ==> (_specint)*next_unit == (_specint)hi + 1)
  _ensures(!return ==> *next_unit == 0)
{
  if (hi < 65535U) {
    *next_unit = (uint32_t)hi + 1U;
    return true;
  }
  *next_unit = 0U;
  return false;
}

#endif
