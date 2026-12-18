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

/* Exact order-preserving subsequence of `active[0..i)` keeping states `q` with `held[q] != 0`. */
_include_pulse(RtdbRegexCompact,
  module S = FStar.Seq
  module U32 = FStar.UInt32
  let rec kept (a: S.seq U32.t) (h: S.seq U32.t) (i: nat) : Tot (S.seq U32.t) (decreases i) =
    if i = 0 || i > S.length a then S.empty
    else
      let q = S.index a (i - 1) in
      if U32.v q < S.length h && U32.v (S.index h (U32.v q)) <> 0
      then S.snoc (kept a h (i - 1)) q
      else kept a h (i - 1)
  let kept_len (a: S.seq U32.t) (h: S.seq U32.t) (i: nat) : nat = S.length (kept a h i)
  let kept_at (a: S.seq U32.t) (h: S.seq U32.t) (i: nat) (k: nat) : int =
    if k < S.length (kept a h i) then U32.v (S.index (kept a h i) k) else (-1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define REGEX_COMPACT_LEN(a, h, i) \
  ((_specint)_inline_pulse(RtdbRegexCompact.kept_len (reveal val_##a) (reveal val_##h) (SizeT.v $(i))))
#define REGEX_COMPACT_AT(a, h, i, k) \
  ((_specint)_inline_pulse(RtdbRegexCompact.kept_at (reveal val_##a) (reveal val_##h) (SizeT.v $(i)) (SizeT.v $(k))))

/* Compacts `active[0..count)` in place, keeping every state `q` with `held[q] != 0` in original order
 * with no duplicates introduced (graph_determinize). */
static inline size_t femu_rtdb_regex_compact_held(_array uint32_t *active, size_t count, _array const uint32_t *held,
                                                  size_t held_len)
  _requires(active._length == count && held._length == held_len)
  _requires(_forall(size_t i, i < count ==> active[i] < held_len))
  _ensures(active._length == count && held._length == held_len)
  _ensures(return <= count)
  _ensures((_specint)return == REGEX_COMPACT_LEN(active, held, count))
  _ensures(_forall(size_t k, k < return ==> (_specint)active[k] == REGEX_COMPACT_AT(active, held, count, k)))
  _ensures(_forall(size_t k, k < return ==> (active[k] < held_len && held[active[k]] != 0)))
{
  (void)held_len;
  size_t kept = 0U;
  size_t i = 0U;
  while (i < count)
    _invariant(kept <= i && i <= count && active._length == count && held._length == held_len)
    _invariant(_forall(size_t j, j < count ==> _old(active[j]) < held_len))
    _invariant(_forall(size_t j, (j >= i && j < count) ==> active[j] == _old(active[j])))
    _invariant((_specint)kept == REGEX_COMPACT_LEN(active, held, i))
    _invariant(_forall(size_t k, k < kept ==> (_specint)active[k] == REGEX_COMPACT_AT(active, held, i, k)))
    _invariant(_forall(size_t k, k < kept ==> (active[k] < held_len && held[active[k]] != 0)))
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
  _ensures(return ==> _forall(size_t b, b <= 256 ==> counts[b] == _old(counts[b])))
  _ensures(!return ==> counts[0] == 0)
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
    _invariant(1 <= p && p <= 257 && counts._length == 257 && counts[0] == 0)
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
  _ensures(_forall(size_t k, (start < k && k < *out_next) ==>
                   _exists(size_t j, start <= j && j < k && (_specint)gathered[k].lo <= (_specint)gathered[j].hi + 1)))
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
    _invariant(_forall(size_t k, (start < k && k < i) ==>
                       _exists(size_t j, start <= j && j < k && (_specint)gathered[k].lo <= (_specint)gathered[j].hi + 1)))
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

/* First largest maximal equal-signature run in splits[lo..hi) (ties broken by earliest start). */
_include_pulse(RtdbRegexSplit,
  module S = FStar.Seq
  module U32 = FStar.UInt32
  let sp = Struct_femu_rtdb_regex_split_t_anon_1.struct_femu_rtdb_regex_split_t_anon_1
  let sig_of (x: sp) : nat = U32.v x.fld_signature
  let rec run_end (s: S.seq sp) (hi: nat) (i: nat)
    : Tot (r: nat{r >= i /\ (i <= hi ==> r <= hi)}) (decreases (if i < hi then hi - i else 0)) =
    if i >= hi || hi > S.length s then i
    else if i + 1 < hi && sig_of (S.index s (i + 1)) = sig_of (S.index s i) then run_end s hi (i + 1)
    else i + 1
  let rec best_run (s: S.seq sp) (hi: nat) (i: nat) (bs: nat) (bl: nat)
    : Tot (nat & nat) (decreases (if i < hi then hi - i else 0)) =
    if i >= hi || hi > S.length s then (bs, bl)
    else
      let j = run_end s hi i in
      let len = j - i in
      if len > bl then best_run s hi j i len
      else best_run s hi j bs bl
  let best_start (s: S.seq sp) (lo: nat) (hi: nat) : nat = fst (best_run s hi lo lo 0)
  let best_len (s: S.seq sp) (lo: nat) (hi: nat) : nat = snd (best_run s hi lo lo 0)
  let best_start_from (s: S.seq sp) (hi: nat) (i: nat) (bs: nat) (bl: nat) : nat = fst (best_run s hi i bs bl)
  let best_len_from (s: S.seq sp) (hi: nat) (i: nat) (bs: nat) (bl: nat) : nat = snd (best_run s hi i bs bl)
  let rec run_end_eq (s: S.seq sp) (hi: nat) (i: nat) (j: nat)
    : Lemma (requires i < j /\ j <= hi /\ hi <= S.length s /\ FStar.SizeT.fits hi
             /\ (forall (k: FStar.SizeT.t). i <= FStar.SizeT.v k /\ FStar.SizeT.v k < j ==>
                 sig_of (S.index s (FStar.SizeT.v k)) = sig_of (S.index s i))
             /\ (j < hi ==> sig_of (S.index s j) <> sig_of (S.index s i)))
            (ensures run_end s hi i = j /\ sig_of (S.index s (j - 1)) = sig_of (S.index s i)) (decreases (j - i)) =
    if i + 1 = j then ()
    else (
      FStar.SizeT.fits_lte (i + 1) hi;
      let _ = FStar.SizeT.uint_to_t (i + 1) in
      run_end_eq s hi (i + 1) j
    )
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define REGEX_BEST_START(sp, lo, hi) \
  ((_specint)_inline_pulse(RtdbRegexSplit.best_start (reveal val_##sp) (SizeT.v $(lo)) (SizeT.v $(hi))))
#define REGEX_BEST_LEN(sp, lo, hi) \
  ((_specint)_inline_pulse(RtdbRegexSplit.best_len (reveal val_##sp) (SizeT.v $(lo)) (SizeT.v $(hi))))
#define REGEX_BEST_START_FROM(sp, hi, i, bs, bl) \
  ((_specint)_inline_pulse(RtdbRegexSplit.best_start_from (reveal val_##sp) (SizeT.v $(hi)) (SizeT.v $(i)) (SizeT.v $(bs)) (SizeT.v $(bl))))
#define REGEX_BEST_LEN_FROM(sp, hi, i, bs, bl) \
  ((_specint)_inline_pulse(RtdbRegexSplit.best_len_from (reveal val_##sp) (SizeT.v $(hi)) (SizeT.v $(i)) (SizeT.v $(bs)) (SizeT.v $(bl))))

/* Core Hopcroft block-split analysis over `splits[start..split_count)` sorted by (block, signature, source).
 * Finds the block span [start, *out_end), identifies the first largest maximal signature group
 * [*out_largest_start, +*out_largest_len), sets *out_rest_stays iff the block splits and untouched states
 * strictly outnumber the largest signature group, and returns true iff the block actually splits (graph_refine). */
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
  _ensures(_forall(size_t k, (*out_largest_start <= k && k < *out_largest_start + *out_largest_len) ==>
                   splits[k].signature == splits[*out_largest_start].signature))
  _ensures(*out_largest_start > start ==> splits[*out_largest_start - 1].signature != splits[*out_largest_start].signature)
  _ensures(*out_largest_start + *out_largest_len < *out_end ==>
           splits[*out_largest_start + *out_largest_len].signature != splits[*out_largest_start].signature)
  _ensures((_specint)*out_largest_start == REGEX_BEST_START(splits, start, *out_end))
  _ensures((_specint)*out_largest_len == REGEX_BEST_LEN(splits, start, *out_end))
  _ensures(return == !(*out_largest_len == *out_end - start && *out_end - start == block_count))
  _ensures(*out_rest_stays ==
           (return && *out_end - start < block_count && block_count - (*out_end - start) > *out_largest_len))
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
    _invariant((i > start && i < end) ==> splits[i - 1].signature != splits[i].signature)
    _invariant(i > start ==> _forall(size_t k, (largest_start <= k && k < largest_start + largest_len) ==>
                                     splits[k].signature == splits[largest_start].signature))
    _invariant((i > start && largest_start > start) ==>
               splits[largest_start - 1].signature != splits[largest_start].signature)
    _invariant((i > start && largest_start + largest_len < end) ==>
               splits[largest_start + largest_len].signature != splits[largest_start].signature)
    _invariant(REGEX_BEST_START_FROM(splits, end, i, largest_start, largest_len) == REGEX_BEST_START(splits, start, end))
    _invariant(REGEX_BEST_LEN_FROM(splits, end, i, largest_start, largest_len) == REGEX_BEST_LEN(splits, start, end))
    _decreases(end - i)
  {
    size_t j = femu_rtdb_regex_sig_group_end(splits, end, i);
    _ghost_stmt(RtdbRegexSplit.run_end_eq (reveal val_splits) (SizeT.v $(end)) (SizeT.v $(i)) (SizeT.v $(j)));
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

/* Mathematical prefix sum of heads[1..i] for femu_rtdb_regex_prefix_sum. */
_include_pulse(RtdbRegexPrefixSum,
  module S = FStar.Seq
  module U32 = FStar.UInt32
  let rec psum (s: S.seq U32.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i >= S.length s then 0
    else if i = 1 then U32.v (S.index s 1)
    else psum s (i - 1) + U32.v (S.index s i)
  let rec psum_mono (s: S.seq U32.t) (a: nat) (b: nat)
    : Lemma (requires 1 <= a /\ a <= b /\ b < S.length s)
            (ensures psum s a <= psum s b) (decreases (b - a)) =
    if a = b then () else psum_mono s a (b - 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define REGEX_PSUM(h, i) ((_specint)_inline_pulse(RtdbRegexPrefixSum.psum (reveal val_##h) (SizeT.v $(i))))
#define REGEX_PSUM_LAST(h, n) \
  ((_specint)_inline_pulse(RtdbRegexPrefixSum.psum (reveal val_##h) (if SizeT.v $(n) > 0 then SizeT.v $(n) - 1 else 0)))

/* In-place prefix sum `heads[i] += heads[i - 1]` for `i = 2..len - 1` (graph_remove_dead, graph_refine).
 * Returns true iff the total sum fits in uint32_t. */
static inline bool femu_rtdb_regex_prefix_sum(_array uint32_t *heads, size_t len)
  _requires(len >= 2 && heads._length == len)
  _ensures(heads._length == len)
  _ensures(return == (REGEX_PSUM_LAST(heads, len) <= 4294967295))
  _ensures(return ==> (heads[0] == _old(heads[0]) && heads[1] == _old(heads[1])))
  _ensures(return ==> _forall(size_t i, (1 <= i && i < len) ==> (_specint)heads[i] == REGEX_PSUM(heads, i)))
{
  size_t i = 2U;
  while (i < len)
    _invariant(2 <= i && i <= len && heads._length == len)
    _invariant(heads[0] == _old(heads[0]) && heads[1] == _old(heads[1]))
    _invariant((_specint)heads[i - 1] == REGEX_PSUM_LAST(heads, i))
    _invariant(_forall(size_t j, (i <= j && j < len) ==> heads[j] == _old(heads[j])))
    _invariant(_forall(size_t j, (1 <= j && j < i) ==> (_specint)heads[j] == REGEX_PSUM(heads, j)))
    _decreases(len - i)
  {
    if (heads[i] > 4294967295U - heads[i - 1U]) {
      _ghost_stmt(RtdbRegexPrefixSum.psum_mono (reveal val_heads) (SizeT.v $(i)) (SizeT.v $(len) - 1));
      return false;
    }
    heads[i] = heads[i] + heads[i - 1U];
    i = i + 1U;
  }
  return true;
}

/* Marks unvisited predecessors in `sources[begin..end)` as live and enqueues each newly live state
 * exactly once into `queue[queued..return)` (graph_remove_dead). */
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
  _ensures(_forall(size_t s, s < live_len ==> (_old(live[s]) != 0 ==> live[s] == _old(live[s]))))
  _ensures(_forall(size_t s, (s < live_len && live[s] != _old(live[s])) ==>
                   (_old(live[s]) == 0 && live[s] == 1 &&
                    _exists(size_t i, begin <= i && i < end && sources[i] == s))))
  _ensures(_forall(size_t k, k < queued ==> queue[k] == _old(queue[k])))
  _ensures(_forall(size_t k, (queued <= k && k < return) ==>
                   (queue[k] < live_len && live[queue[k]] == 1 &&
                    _exists(size_t st, st == queue[k] && st < live_len && _old(live[st]) == 0))))
  _ensures(_forall(size_t s, (s < live_len && _old(live[s]) == 0 && live[s] != 0) ==>
                   _exists(size_t k, queued <= k && k < return && queue[k] == s)))
  _ensures(_forall(size_t a, _forall(size_t b, (queued <= a && a < b && b < return) ==> queue[a] != queue[b])))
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
    _invariant(_forall(size_t k, k < queued ==> queue[k] == _old(queue[k])))
    _invariant(_forall(size_t k, (queued <= k && k < q_len) ==>
                       (queue[k] < live_len && live[queue[k]] == 1 &&
                        _exists(size_t st, st == queue[k] && st < live_len && _old(live[st]) == 0))))
    _invariant(_forall(size_t st, st < live_len ==>
                       ((_old(live[st]) != 0 ==> live[st] == _old(live[st])) &&
                        ((_old(live[st]) == 0 && live[st] != 0) ==>
                         (live[st] == 1 &&
                          _exists(size_t i, begin <= i && i < s && sources[i] == st) &&
                          _exists(size_t k, queued <= k && k < q_len && queue[k] == st))))))
    _invariant(_forall(size_t a, _forall(size_t b, (queued <= a && a < b && b < q_len) ==> queue[a] != queue[b])))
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

/* Assigns consecutive distinct dense IDs `0..return-1` to live states in `order[0..order_len)` (distinct entries),
 * and UINT32_MAX to dead or unvisited states (graph_remove_dead). */
static inline uint32_t femu_rtdb_regex_build_live_map(_array const uint32_t *order, size_t order_len,
                                                      _array const uint8_t *live, _array uint32_t *map, size_t n)
  _requires(order._length == order_len && live._length == n && map._length == n && order_len <= 250000)
  _requires(_forall(size_t i, i < order_len ==> order[i] < n))
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < order_len) ==> order[i] != order[j])))
  _ensures(map._length == n && return <= order_len)
  _ensures(_forall(size_t i, (i < order_len && live[order[i]] != 0) ==> map[order[i]] < return))
  _ensures(_forall(size_t s, (s < n && live[s] == 0) ==> map[s] == 4294967295))
  _ensures(_forall(size_t s, s < n ==> (map[s] == 4294967295 || (map[s] < return && live[s] != 0))))
  _ensures(_forall(size_t a, _forall(size_t b,
                   (a < b && b < n && map[a] != 4294967295 && map[b] != 4294967295) ==> map[a] != map[b])))
  _ensures(_forall(uint32_t v, v < return ==> _exists(size_t s, s < n && map[s] == v && live[s] != 0)))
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
    _invariant(_forall(size_t j, _forall(size_t m, (j < m && m < order_len) ==> order[j] != order[m])))
    _invariant(_forall(size_t j, (j < k && live[order[j]] != 0) ==> map[order[j]] < kept))
    _invariant(_forall(size_t s, s < n ==>
                       (map[s] == 4294967295 ||
                        (map[s] < kept && live[s] != 0 && _exists(size_t j, j < k && order[j] == s)))))
    _invariant(_forall(size_t a, _forall(size_t b,
                       (a < b && b < n && map[a] != 4294967295 && map[b] != 4294967295) ==> map[a] != map[b])))
    _invariant(_forall(uint32_t v, v < kept ==> _exists(size_t s, s < n && map[s] == v && live[s] != 0)))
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
