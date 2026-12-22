/* Whether the official emulator loads a regular-expression literal of a rule (femu_rtdb_rules_regex_admit).
 *
 * The official emulator turns a literal into a finite automaton as it reads the rules, one operator at a time, and
 * refuses the rules when a determinization visits more than 5,001 subsets ("could not determinize efficiently").
 * Whether a literal is refused therefore depends on the order of those constructions, on which results are kept as
 * a plain string, and on where a result is minimized. This file follows the reference's account of them
 * (fireemu-core-database/src/rules/regex_admission.rs and regex_admission/{reader,ast,symbolic,minimum,minimize}.rs):
 *
 *   reader    the literal as a tree (the grammar, its string joins, the `i` flag by Java 21's case facts)
 *   compile   the tree bottom-up: union, concatenation, `?`, `*`, complement and intersection as the reference
 *             builds them, each result determinized under the guard and minimized
 *   counted   `{n,m}` and `{n,}` (and `+`) without unfolding the copies: the subsets of the unfolded automaton are
 *             walked as (copy, state) sets, so a count of two thousand million costs what a small one costs
 *
 * Admission discards the graph. Evaluation rebuilds it and consumes the subject before release. Where this file would
 * need more memory or steps than its bounds allow it refuses with FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT; it never
 * admits a literal it has not followed to the end.
 *
 * Nothing here recurses: the nesting of a literal is bounded only by the size of the rules file. */

#include "pal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint64_t femu_rtdb_rules_regex_optional_subsets(uint32_t copies)
  _ensures(return == copies + 2)
{
  return (uint64_t)copies + 2U;
}

/* A zero factor leaves the guard inactive. A nullable unbounded repetition has no indexed prefix. */
static uint64_t femu_rtdb_rules_regex_finite_subsets(uint32_t width, uint32_t min, uint32_t max, bool unbounded, bool nullable)
  _ensures(!unbounded ==> return == (uint64_t)width * (uint64_t)max + 2)
  _ensures((unbounded && !nullable) ==> return == (uint64_t)width * (uint64_t)min + 2)
  _ensures((unbounded && nullable) ==> return == 2)
{
  uint32_t copies = unbounded ? (nullable ? 0U : min) : max;
  return (uint64_t)width * copies + 2U;
}

/* A row run preserves every label and either advances to the next state or jumps to a fixed state. */
static uint32_t femu_rtdb_rules_regex_run_target(uint32_t first, uint32_t target, uint32_t row)
  _requires(first < 250000 && row < 250000)
  _ensures(return == (target == first + 1 ? row + 1 : target))
{
  return target == first + 1U ? row + 1U : target;
}

static bool femu_rtdb_rules_regex_run_aligned(uint32_t row, uint32_t previous, uint32_t current)
  _requires(row < 250000)
  _ensures(return == ((previous == row && current == row + 1) ||
                      (previous != row && current != row + 1 && previous == current)))
{
  return previous == row ? current == row + 1U : current != row + 1U && current == previous;
}

/* A nullable child starts at a distinct root. The empty prefix uses UINT32_MAX, outside the child and its root. */
static uint32_t femu_rtdb_rules_regex_tail_source(uint32_t prefix, uint32_t count, uint32_t initial)
  _requires(initial < count && count < 4294967295 && (prefix <= count || prefix == 4294967295))
  _ensures(return == (prefix == count ? initial : prefix))
  _ensures(return < count || return == 4294967295)
{
  return prefix == count ? initial : prefix;
}

static bool femu_rtdb_regex_contains(uint16_t lo, uint16_t hi, uint16_t unit)
  _ensures(return == (lo <= unit && unit <= hi))
{
  return lo <= unit && unit <= hi;
}

/* The value of the decimal digits from `from` to `to` of a pattern, as a function for the contracts below. */
_include_pulse(RtdbRegexCount,
  module S = FStar.Seq
  let rec value (s: S.seq FStar.UInt16.t) (from: nat) (to: nat) : Tot int (decreases (if to > from then to - from else 0)) =
    if to <= from || to > S.length s then 0
    else value s from (to - 1) * 10 + (FStar.UInt16.v (S.index s (to - 1)) - 48)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_RTDB_REGEX_DIGIT(u) ((u) >= 48 && (u) <= 57)

/* A count of `{}` at `at`, as Java's int: its digits and value. False when no digit is there, or when the digits
 * read so far (to `*end`) exceed 2147483647. */
static bool femu_rtdb_rules_regex_count(_array const uint16_t *units, size_t count, size_t at, _out uint32_t *value,
                                        _out size_t *end)
  _requires(at <= count && count == units._length)
  _ensures(at <= *end && *end <= count)
  _ensures(_forall(size_t j, (at <= j && j < *end) ==> FEMU_RTDB_REGEX_DIGIT(units[j])))
  _ensures(return ==> (*end > at && (*end == count || !FEMU_RTDB_REGEX_DIGIT(units[*end]))))
  _ensures(return ==> (_Bool)_inline_pulse(FStar.UInt32.v $(*value) == RtdbRegexCount.value (reveal val_units) (SizeT.v $(at)) (SizeT.v $(*end))))
  _ensures(return ==> *value <= 2147483647)
  _ensures((!return && at < count && FEMU_RTDB_REGEX_DIGIT(units[at])) ==>
           (*end > at && (_Bool)_inline_pulse(RtdbRegexCount.value (reveal val_units) (SizeT.v $(at)) (SizeT.v $(*end)) > 2147483647)))
  _ensures((at == count || !FEMU_RTDB_REGEX_DIGIT(units[at])) ==> (!return && *end == at))
{
  *value = 0U;
  *end = at;
  if (at >= count || units[at] < 48U || units[at] > 57U) return false;
  uint64_t total = 0U;
  size_t i = at;
  while (i < count && units[i] >= 48U && units[i] <= 57U)
    _invariant(at <= i && i <= count && count == units._length && total <= 2147483647)
    _invariant(i == at ==> (at < count && FEMU_RTDB_REGEX_DIGIT(units[at])))
    _invariant(_forall(size_t j, (at <= j && j < i) ==> FEMU_RTDB_REGEX_DIGIT(units[j])))
    _invariant((_Bool)_inline_pulse(FStar.UInt64.v $(total) == RtdbRegexCount.value (reveal val_units) (SizeT.v $(at)) (SizeT.v $(i))))
    _decreases(count - i)
  {
    uint64_t next = total * 10U + (uint64_t)(units[i] - 48U);
    i++;
    if (next > 0x7FFFFFFFU) {
      *end = i;
      return false;
    }
    total = next;
  }
  *value = (uint32_t)total;
  *end = i;
  return true;
}

/* Whether `count` states (or subsets) are more than the reference's guard of 5000 allows: `count - 1 > 5000` in
 * unsigned arithmetic, so 0 is over the guard too. */
static bool guard_exceeded(uint64_t count)
  _ensures(return == (count == 0 || count > 5001))
{
  return count - 1U > 5000U;
}

/* Whether a single-word automaton is longer than the guard allows. */
static bool word_exceeds_guard(bool singleton, size_t unit_count)
  _ensures(return == (singleton && unit_count > 5001))
{
  return singleton && unit_count > 5001U;
}

/* Whether the string at `b_at` (`b_len` units) starts where the one at `a_at` (`a_len` units) ends and ends the pool. */
static bool strings_adjacent_at_end(uint32_t a_at, uint32_t a_len, uint32_t b_at, uint32_t b_len, size_t pool_len)
  _ensures(return == ((_specint)a_at + a_len == b_at && (_specint)b_at + b_len == pool_len))
{
  /* The end is tested by subtracting from pool_len after a guard, not by comparing a uint64_t sum with it: where
   * size_t and uint64_t are one type (Linux), PAL reads that comparison in size_t and must prove the sum fits it. */
  return (uint64_t)a_at + a_len == b_at && pool_len >= b_at && pool_len - b_at == b_len;
}

/* `uniq s i`: the first `i` values of `s` with each run of equal neighbours kept once, which for ascending values is
 * every value once in ascending order. */
_include_pulse(RtdbRegexUnique,
  module S = FStar.Seq
  let rec uniq (s: S.seq FStar.UInt32.t) (i: nat) : Tot (S.seq FStar.UInt32.t) (decreases i) =
    if i = 0 || i > S.length s then S.empty
    else if i = 1 || FStar.UInt32.v (S.index s (i - 1)) <> FStar.UInt32.v (S.index s (i - 2)) then S.snoc (uniq s (i - 1)) (S.index s (i - 1))
    else uniq s (i - 1)
  let rec uniq_last (s: S.seq FStar.UInt32.t) (i: nat)
    : Lemma (requires 1 <= i /\ i <= S.length s)
            (ensures S.length (uniq s i) >= 1 /\ S.length (uniq s i) <= i
                     /\ S.index (uniq s i) (S.length (uniq s i) - 1) == S.index s (i - 1)) (decreases i) =
    if i = 1 then () else uniq_last s (i - 1)
  let uniq_step (s: S.seq FStar.UInt32.t) (i: nat)
    : Lemma (requires 1 <= i /\ i < S.length s)
            (ensures uniq s (i + 1) == (if FStar.UInt32.v (S.index s i) <> FStar.UInt32.v (S.index s (i - 1))
                                        then S.snoc (uniq s i) (S.index s i) else uniq s i)) = ()
  let uniq_len (s: S.seq FStar.UInt32.t) (i: nat) : nat = S.length (uniq s i)
  let uniq_at (s: S.seq FStar.UInt32.t) (i: nat) (k: nat) : int =
    if k < S.length (uniq s i) then FStar.UInt32.v (S.index (uniq s i) k) else (-1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define REGEX_UNIQ_LEN(s, i) ((_specint)_inline_pulse(RtdbRegexUnique.uniq_len (reveal val_##s) (SizeT.v $(i))))
#define REGEX_UNIQ_AT(s, i, k) \
  ((_specint)_inline_pulse(RtdbRegexUnique.uniq_at (reveal val_##s) (SizeT.v $(i)) (SizeT.v $(k))))

/* Drops the repeats of neighbours in `items` in place, as `uniq` says (for ascending values: every value once, in
 * ascending order); the count kept. */
static size_t u32_unique(_array uint32_t *items, size_t count)
  _requires(items._length == count)
  _ensures(items._length == count)
  _ensures((_specint)return == REGEX_UNIQ_LEN(items, count))
  _ensures(_forall(size_t k, k < return ==> (_specint)items[k] == REGEX_UNIQ_AT(items, count, k)))
{
  if (count == 0U) return 0U;
  size_t last = 0U; /* where the last value kept is */
  size_t i = 1U;
  _ghost_stmt(RtdbRegexUnique.uniq_last (reveal val_items) 1);
  while (i < count)
    _invariant(last < i && i <= count && items._length == count)
    _invariant(_forall(size_t j, (j >= i && j < count) ==> items[j] == _old(items[j])))
    _invariant((_specint)last + 1 == REGEX_UNIQ_LEN(items, i))
    _invariant(_forall(size_t k, k <= last ==> (_specint)items[k] == REGEX_UNIQ_AT(items, i, k)))
    _decreases(count - i)
  {
    _ghost_stmt(RtdbRegexUnique.uniq_last (reveal val_items) (SizeT.v $(i));
                RtdbRegexUnique.uniq_step (reveal val_items) (SizeT.v $(i)));
    if (items[i] != items[last]) {
      items[last + 1U] = items[i];
      last = last + 1U;
    }
    i = i + 1U;
  }
  return last + 1U;
}

/* FNV-1a-like hash of a uint32_t key sequence, as a function for hash_words. */
_include_pulse(RtdbRegexHash,
  module S = FStar.Seq
  module U64 = FStar.UInt64
  module U32 = FStar.UInt32
  let step (h: U64.t) (w: U32.t) : U64.t =
    let h1 = U64.logxor h (FStar.Int.Cast.uint32_to_uint64 w) in
    let h2 = Pulse.Lib.C.UInt64.mul_wrap h1 1099511628211UL in
    U64.logxor h2 (U64.shift_right h2 29ul)
  let rec mix_prefix (s: S.seq U32.t) (i: nat) : Tot U64.t (decreases i) =
    if i = 0 || i > S.length s then 14695981039346656037UL
    else step (mix_prefix s (i - 1)) (S.index s (i - 1))
  let finish (h: U64.t) : U64.t =
    U64.logxor h (U64.shift_right h 32ul)
  let hash (s: S.seq U32.t) (n: nat) : U64.t = finish (mix_prefix s n)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

static uint64_t hash_words(_array const uint32_t *key, size_t len)
  _requires(key._length == len)
  _ensures((_Bool)_inline_pulse(($(return) == RtdbRegexHash.hash (reveal val_key) (SizeT.v $(len)))))
{
  uint64_t h = 0xCBF29CE484222325ULL;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && key._length == len)
    _invariant((_Bool)_inline_pulse(($(h) == RtdbRegexHash.mix_prefix (reveal val_key) (SizeT.v $(i)))))
    _decreases(len - i)
  {
    h = h ^ (uint64_t)key[i];
    h = h * 0x100000001B3ULL;
    h = h ^ (h >> 29U);
    i = i + 1U;
  }
  return h ^ (h >> 32U);
}

/* Canonical keys contain the maximal disjoint closed intervals in ascending order. Adjacent intervals merge too.
 * Proved directly in PAL. */
static size_t graph_merge_runs(_array uint32_t *pairs, size_t len)
  _requires(pairs._length == len && len % 2 == 0)
  _requires(_forall(size_t i, (i < len && i % 2 == 1) ==> pairs[i] < 4294967295))
  _ensures(pairs._length == len && return <= len && return % 2 == 0)
  _ensures((len == 0) == (return == 0))
  _ensures(return > 0 ==> pairs[0] == _old(pairs[0]))
  _ensures(return > 0 ==> pairs[return - 1] >= _old(pairs[len - 1]))
  _ensures(_forall(size_t k, (k < return && k % 2 == 1) ==> pairs[k] < 4294967295))
  _ensures(_forall(size_t k, (k >= 2 && k < return && k % 2 == 0) ==> (_specint)pairs[k] > (_specint)pairs[k - 1] + 1))
{
  size_t kept = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(kept <= i && i <= len && i % 2 == 0 && kept % 2 == 0 && pairs._length == len)
    _invariant(_forall(size_t j, (j >= i && j < len) ==> pairs[j] == _old(pairs[j])))
    _invariant(_forall(size_t k, (k < kept && k % 2 == 1) ==> pairs[k] < 4294967295))
    _invariant((i == 0) == (kept == 0))
    _invariant(kept > 0 ==> pairs[0] == _old(pairs[0]))
    _invariant(kept > 0 ==> pairs[kept - 1] >= _old(pairs[i - 1]))
    _invariant(_forall(size_t k, (k >= 2 && k < kept && k % 2 == 0) ==> (_specint)pairs[k] > (_specint)pairs[k - 1] + 1))
    _decreases(len - i)
  {
    uint32_t lo = pairs[i];
    uint32_t hi = pairs[i + 1U];
    if (kept > 0U && lo <= pairs[kept - 1U] + 1U) {
      if (hi > pairs[kept - 1U]) pairs[kept - 1U] = hi;
    } else {
      pairs[kept] = lo;
      pairs[kept + 1U] = hi;
      kept = kept + 2U;
    }
    i = i + 2U;
  }
  return kept;
}

/* Deduplicates sorted (a, b) pairs in `items[0 .. len)` (len even): keeps the first pair of each `a` when `!whole`,
 * or drops only exact `(a, b)` repeats when `whole` (pairs_settle). Returns the kept uint32_t length (even). */
static size_t femu_rtdb_regex_pairs_dedup(_array uint32_t *items, size_t len, bool whole)
  _requires(items._length == len && len % 2 == 0)
  _ensures(items._length == len && return <= len && return % 2 == 0)
  _ensures((len == 0) == (return == 0))
  _ensures(return > 0 ==> (items[0] == _old(items[0]) && items[1] == _old(items[1])))
  _ensures(return > 0 ==> (items[return - 2] == _old(items[len - 2]) && (!whole || items[return - 1] == _old(items[len - 1]))))
  _ensures(_forall(size_t k, (k >= 2 && k < return && k % 2 == 0) ==>
                   (items[k - 2] != items[k] || (whole && items[k - 1] != items[k + 1]))))
{
  size_t kept = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(kept <= i && i <= len && i % 2 == 0 && kept % 2 == 0 && items._length == len)
    _invariant((i == 0) == (kept == 0))
    _invariant(_forall(size_t j, (j >= i && j < len) ==> items[j] == _old(items[j])))
    _invariant(kept > 0 ==> (items[0] == _old(items[0]) && items[1] == _old(items[1])))
    _invariant(kept > 0 ==> (items[kept - 2] == _old(items[i - 2]) && (!whole || items[kept - 1] == _old(items[i - 1]))))
    _invariant(_forall(size_t k, (k >= 2 && k < kept && k % 2 == 0) ==>
                       (items[k - 2] != items[k] || (whole && items[k - 1] != items[k + 1]))))
    _decreases(len - i)
  {
    uint32_t a = items[i];
    uint32_t b = items[i + 1U];
    if (kept == 0U || items[kept - 2U] != a || (whole && items[kept - 1U] != b)) {
      items[kept] = a;
      items[kept + 1U] = b;
      kept = kept + 2U;
    }
    i = i + 2U;
  }
  return kept;
}

/* Parses one repeat operator at `units[at..count)`: '?', '*', '+', '{n}', '{n,}', or '{n,m}' (read_repeat).
 * Returns: 0 = no repeat operator at `at`, 1 = valid repeat (*kind: 1=OPT, 2=STAR, 3=MIN, 4=BOUNDED), 2 = syntax error. */
static uint8_t femu_rtdb_regex_parse_repeat(_array const uint16_t *units, size_t count, size_t at, bool strict,
                                            _out uint8_t *kind, _out uint32_t *min, _out uint32_t *max,
                                            _out size_t *end)
  _requires(at <= count && units._length == count)
  _ensures(return <= 2 && at <= *end && *end <= count)
  _ensures(at == count ==> (return == 0 && *end == at))
  _ensures((at < count && units[at] == 63) ==> (return == 1 && *kind == 1 && *end == at + 1))
  _ensures((at < count && units[at] == 42) ==> (return == 1 && *kind == 2 && *end == at + 1))
  _ensures((at < count && units[at] == 43) ==> (return == 1 && *kind == 3 && *min == 1 && *end == at + 1))
  _ensures((at < count && units[at] != 63 && units[at] != 42 && units[at] != 43 && units[at] != 123) ==>
           (return == 0 && *end == at))
  _ensures((at < count && units[at] == 123) ==> (return == 1 || return == 2))
  _ensures((return == 2) ==> (at < count && units[at] == 123 && *kind == 0 && *min == 0 && *max == 0))
  _ensures((return == 1 && units[at] == 123) ==>
           ((*kind == 3 || *kind == 4) && *end >= at + 3 && units[*end - 1] == 125 &&
            FEMU_RTDB_REGEX_DIGIT(units[at + 1]) && *min <= 2147483647))
  _ensures((return == 1 && units[at] == 123 && *kind == 3) ==>
           (*max == *min && *end >= at + 4 && units[*end - 2] == 44 &&
            (_Bool)_inline_pulse(FStar.UInt32.v $(*min) == RtdbRegexCount.value (reveal val_units) (SizeT.v $(at) + 1) (SizeT.v $(*end) - 2))))
  _ensures((return == 1 && units[at] == 123 && *kind == 4) ==>
           (*max <= 2147483647 && (!strict || *min <= *max) &&
            _exists(size_t p1, at + 1 < p1 && p1 < *end &&
                    (_Bool)_inline_pulse(FStar.UInt32.v $(*min) == RtdbRegexCount.value (reveal val_units) (SizeT.v $(at) + 1) (SizeT.v $(p1))) &&
                    ((p1 + 1 == *end && *max == *min) ||
                     (units[p1] == 44 && p1 + 2 < *end &&
                      (_Bool)_inline_pulse(FStar.UInt32.v $(*max) == RtdbRegexCount.value (reveal val_units) (SizeT.v $(p1) + 1) (SizeT.v $(*end) - 1)))))))
  _ensures((return == 2) ==>
           (at + 1 == count || !FEMU_RTDB_REGEX_DIGIT(units[at + 1]) ||
            _exists(size_t p1, at + 1 < p1 && p1 <= count &&
                    _forall(size_t k, (at + 1 <= k && k < p1) ==> FEMU_RTDB_REGEX_DIGIT(units[k])) &&
                    ((_Bool)_inline_pulse(RtdbRegexCount.value (reveal val_units) (SizeT.v $(at) + 1) (SizeT.v $(p1)) > 2147483647) ||
                     ((p1 == count || !FEMU_RTDB_REGEX_DIGIT(units[p1])) &&
                      (p1 == count || (units[p1] != 125 && units[p1] != 44) ||
                       (units[p1] == 44 &&
                        (p1 + 1 == count || (units[p1 + 1] != 125 && !FEMU_RTDB_REGEX_DIGIT(units[p1 + 1])) ||
                         (FEMU_RTDB_REGEX_DIGIT(units[p1 + 1]) &&
                          _exists(size_t p2, p1 + 1 < p2 && p2 <= count &&
                                  _forall(size_t k, (p1 + 1 <= k && k < p2) ==> FEMU_RTDB_REGEX_DIGIT(units[k])) &&
                                  ((_Bool)_inline_pulse(RtdbRegexCount.value (reveal val_units) (SizeT.v $(p1) + 1) (SizeT.v $(p2)) > 2147483647) ||
                                   ((p2 == count || !FEMU_RTDB_REGEX_DIGIT(units[p2])) &&
                                    (p2 == count || units[p2] != 125 ||
                                     (strict && (_Bool)_inline_pulse(RtdbRegexCount.value (reveal val_units) (SizeT.v $(at) + 1) (SizeT.v $(p1)) > RtdbRegexCount.value (reveal val_units) (SizeT.v $(p1) + 1) (SizeT.v $(p2)))))))))))))))))
{
  *kind = 0U;
  *min = 0U;
  *max = 0U;
  *end = at;
  if (at >= count) return 0U;
  uint16_t u = units[at];
  if (u == 63U) {
    *kind = 1U;
    *end = at + 1U;
    return 1U;
  }
  if (u == 42U) {
    *kind = 2U;
    *end = at + 1U;
    return 1U;
  }
  if (u == 43U) {
    *kind = 3U;
    *min = 1U;
    *end = at + 1U;
    return 1U;
  }
  if (u != 123U) return 0U;
  size_t pos = at + 1U;
  uint32_t lo = 0U;
  if (!femu_rtdb_rules_regex_count(units, count, pos, &lo, &pos)) {
    *end = pos;
    return 2U;
  }
  uint32_t hi = lo;
  bool bounded = true;
  if (pos < count && units[pos] == 44U) {
    pos = pos + 1U;
    if (pos < count && units[pos] >= 48U && units[pos] <= 57U) {
      if (!femu_rtdb_rules_regex_count(units, count, pos, &hi, &pos)) {
        *end = pos;
        return 2U;
      }
    } else {
      bounded = false;
    }
  }
  if (pos >= count || units[pos] != 125U) {
    *end = pos;
    return 2U;
  }
  pos = pos + 1U;
  if (strict && bounded && lo > hi) {
    *end = pos;
    return 2U;
  }
  *kind = bounded ? 4U : 3U;
  *min = lo;
  *max = hi;
  *end = pos;
  return 1U;
}

#ifndef C2PULSE

#include "femu_rtdb_regex_algo.h"
#include "femu_rtdb_regex_alloc.h"
#include "femu_rtdb_regex_cmp.h"
#include "femu_rtdb_regex_edges.h"
#include "femu_rtdb_regex_logic.h"
#include "femu_rtdb_regex_ops.h"
#include "femu_rtdb_regex_steps.h"
#include "femu_rtdb_rules.h"
#include "femu_rtdb_rules_java_case.h"
#include "femu_rtdb_rules_unit_scan.h"

#include <stdlib.h>
#include <string.h>

/* The official emulator's guard: a determinization may visit this many subsets and one more. */
#define GUARD_THRESHOLD 5000U
_Static_assert(GUARD_THRESHOLD == 5000U, "guard_exceeded and word_exceeds_guard spell the guard out");
/* The reference's bound on a product of two automata (regex_admission.rs:11, PROTOTYPE_STATES). */
#define PRODUCT_STATES 20000U
/* The reference's bound on the edges a complement adds (PROTOTYPE_EDGES). */
#define COMPLEMENT_EDGES 2000000U
/* This file's own bounds (the reference shares rows where this file copies them): past them a literal is refused
 * as undecided. A load runs on the server's one thread, so they are set by how long one load may hold it: the
 * steps are counted over all the literals of one rules file (femu_rtdb_rules_regex_begin_load starts the count),
 * a sort's comparisons count eight to a step (ctx_sort, events_sort), and a file built to reach the bounds costs at
 * most about 2 s of CPU and under 200 MiB (measure_regex.py worst, under load: 1.8 s for nested counts of wide
 * classes, which took 6 s before sorts were counted; the 200 MiB is a 4 MB literal word). Every recorded rules file
 * stays far below: the most any of the 84,927 needs is 2,285,551 steps, 5,001 states and 55,316 edges
 * (measure_regex.py table); of the 1,282 hostile and boundary files, a 4,998-unit floating word takes the most,
 * 67,779,068 steps, and still reaches the guard's answer. FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT names
 * these numbers. */
#define MAX_GRAPH_STATES 250000U
#define MAX_GRAPH_EDGES 1000000U
#define MAX_WORK 160000000ULL
_Static_assert(MAX_GRAPH_STATES == 250000U, "femu_rtdb_regex_state_limit_ok spells out MAX_GRAPH_STATES");
_Static_assert(MAX_GRAPH_EDGES == 1000000U, "femu_rtdb_regex_edge_limit_ok spells out MAX_GRAPH_EDGES");
_Static_assert(PRODUCT_STATES == 20000U, "femu_rtdb_regex_product_limit_ok spells out PRODUCT_STATES");
_Static_assert(COMPLEMENT_EDGES == 2000000U, "femu_rtdb_regex_complement_limit_ok spells out COMPLEMENT_EDGES");

#ifdef F_OK
#undef F_OK
#endif
typedef enum {
  F_OK = 0,
  F_RESOURCE,       /* the official emulator's guard */
  F_ALLOCATION,     /* memory ran out here */
  F_NONTERMINATING, /* a case-insensitive range that ends at U+FFFF */
  F_INCONCLUSIVE,   /* a bound of the reference's construction */
  F_SYNTAX,         /* the grammar here disagrees with the shape check that ran before */
  F_UNDECIDED       /* a bound of this file */
} failure_t;

/* --- Memory: every block belongs to the check and is freed with it --- */

typedef struct {
  size_t slot;
  size_t pad;
} block_header_t;

typedef struct {
  failure_t failure;
  uint64_t work;
  void **blocks;
  size_t block_count;
  size_t block_cap;
  size_t *free_slots; /* the slots that are empty (as many entries as `blocks`) */
  size_t free_count;
} ctx_t;

/* Test hook: peak load work and graph sizes on this thread. */
static _Thread_local uint64_t g_peak_work;
static _Thread_local uint64_t g_peak_states;
static _Thread_local uint64_t g_peak_edges;

void femu_rtdb_rules_regex_debug_peaks(uint64_t out[3]) {
  out[0] = g_peak_work;
  out[1] = g_peak_states;
  out[2] = g_peak_edges;
}

static bool fail(ctx_t *ctx, failure_t failure) {
  ctx->failure = (failure_t)femu_rtdb_regex_fail_transition((uint8_t)ctx->failure, (uint8_t)failure);
  return false;
}

static bool failed(const ctx_t *ctx) { return ctx->failure != F_OK; }

/* Counts `steps` of work against the bound. */
/* The steps the earlier literals of this load have taken (a load runs on one thread from end to end). */
static _Thread_local uint64_t t_load_work;

void femu_rtdb_rules_regex_begin_load(void) { t_load_work = 0U; }

uint64_t femu_rtdb_rules_regex_debug_load_work(void) { return t_load_work; }

/* Test hook: the bound on the steps of one load (MAX_WORK unless a test lowers it). Read on the loader's thread, so
 * a test sets it before the load starts. */
static uint64_t g_max_work = MAX_WORK;

void femu_rtdb_rules_regex_debug_max_work(uint64_t steps) { g_max_work = steps == 0U ? MAX_WORK : steps; }

static bool spend(ctx_t *ctx, uint64_t steps) {
  ctx->work += steps;
  return ctx->work <= g_max_work - t_load_work ? true : fail(ctx, F_UNDECIDED);
}

static void *ctx_realloc(ctx_t *ctx, void *ptr, size_t size);
static void ctx_free(ctx_t *ctx, void *ptr);

/* The end of the ascending run of `items` that starts at `from`, counting the comparisons. */
static size_t run_end(const unsigned char *items, size_t from, size_t n, size_t size,
                      int (*cmp)(const void *, const void *), uint64_t *comparisons) {
  size_t end = from + 1U;
  while (end < n) {
    ++*comparisons;
    if (cmp(items + (end - 1U) * size, items + end * size) > 0) break;
    end++;
  }
  return end;
}

/* Sorts `n` items of `size` bytes (stably, by merging ascending runs) and counts its comparisons against the steps,
 * eight to a step (measured: a comparison costs about an eighth of the slowest step). The steps are what bounds the
 * time a load holds the thread, and a pattern of wide classes under nested counts spends most of its time sorting
 * (`.{1,50}{5,570}$` took 1.4 billion comparisons, 5.6 s, when sorts were not counted). The sort is this file's own
 * so that the count does not depend on the C library: qsort compares a different number of times on macOS and
 * glibc, and a literal near the bound would load on one and not the other. A list already in order (most are)
 * costs one pass. When memory runs out or the bound is passed the failure is recorded and the construction stops at
 * its next check. */
static void ctx_sort(ctx_t *ctx, void *base, size_t n, size_t size, int (*cmp)(const void *, const void *)) {
  if (n < 2U || failed(ctx)) return;
  uint64_t comparisons = 0U;
  unsigned char *src = (unsigned char *)base;
  if (run_end(src, 0U, n, size, cmp, &comparisons) == n) {
    (void)spend(ctx, femu_rtdb_regex_sort_work(comparisons));
    return;
  }
  unsigned char *other = (unsigned char *)ctx_realloc(ctx, NULL, n * size);
  if (other == NULL) return;
  unsigned char *dst = other;
  for (;;) {
    size_t runs = 0U;
    for (size_t i = 0U; i < n; runs++) {
      size_t mid = run_end(src, i, n, size, cmp, &comparisons);
      size_t end = mid < n ? run_end(src, mid, n, size, cmp, &comparisons) : n;
      size_t x = i, y = mid, out = i;
      while (x < mid && y < end) {
        comparisons++;
        if (cmp(src + y * size, src + x * size) < 0) {
          memcpy(dst + out * size, src + y * size, size);
          y++;
        } else {
          memcpy(dst + out * size, src + x * size, size);
          x++;
        }
        out++;
      }
      if (x < mid) memcpy(dst + out * size, src + x * size, (mid - x) * size);
      if (y < end) memcpy(dst + out * size + (mid - x) * size, src + y * size, (end - y) * size);
      i = end;
    }
    unsigned char *swap = src;
    src = dst;
    dst = swap;
    if (runs <= 1U) break;
  }
  if (src != (unsigned char *)base) memcpy(base, src, n * size);
  ctx_free(ctx, other);
  (void)spend(ctx, femu_rtdb_regex_sort_work(comparisons));
}

static void *ctx_realloc(ctx_t *ctx, void *ptr, size_t size) {
  if (failed(ctx)) return NULL;
  if (!femu_rtdb_regex_block_size_fits((uint64_t)size, (uint64_t)sizeof(block_header_t), (uint64_t)SIZE_MAX)) {
    fail(ctx, F_ALLOCATION);
    return NULL;
  }
  block_header_t *old = ptr == NULL ? NULL : (block_header_t *)ptr - 1;
  size_t slot;
  if (old != NULL) {
    slot = old->slot;
  } else if (ctx->free_count > 0U) {
    slot = ctx->free_slots[--ctx->free_count];
  } else {
    if (ctx->block_count == ctx->block_cap) {
      size_t cap = (size_t)femu_rtdb_regex_block_next_cap((uint64_t)ctx->block_cap);
      void **grown = (void **)femu_rtdb_rules_realloc(ctx->blocks, cap * sizeof(*grown));
      if (grown != NULL) ctx->blocks = grown;
      size_t *slots = grown == NULL ? NULL : (size_t *)femu_rtdb_rules_realloc(ctx->free_slots, cap * sizeof(*slots));
      if (slots == NULL) {
        fail(ctx, F_ALLOCATION);
        return NULL;
      }
      ctx->free_slots = slots;
      ctx->block_cap = cap;
    }
    slot = ctx->block_count++;
    ctx->blocks[slot] = NULL;
  }
  block_header_t *block = (block_header_t *)femu_rtdb_rules_realloc(old, sizeof(*block) + size);
  if (block == NULL) {
    /* (The old block, if any, is still recorded and is freed with the check.) */
    if (old == NULL) ctx->free_slots[ctx->free_count++] = slot;
    fail(ctx, F_ALLOCATION);
    return NULL;
  }
  block->slot = slot;
  ctx->blocks[slot] = block;
  return block + 1;
}

static void ctx_free(ctx_t *ctx, void *ptr) {
  if (ptr == NULL) return;
  block_header_t *block = (block_header_t *)ptr - 1;
  ctx->blocks[block->slot] = NULL;
  ctx->free_slots[ctx->free_count++] = block->slot;
  free(block);
}

static void ctx_release(ctx_t *ctx) {
  for (size_t i = 0U; i < ctx->block_count; i++) free(ctx->blocks[i]);
  free(ctx->blocks);
  free(ctx->free_slots);
}

/* Makes room for `need` items of `size` bytes in `*items`. */
static bool reserve(ctx_t *ctx, void *items_ptr, size_t *cap, size_t need, size_t size) {
  uint64_t wanted_u64 = 0U;
  uint8_t action = femu_rtdb_regex_reserve_cap((uint64_t)*cap, (uint64_t)need, (uint64_t)size, (uint64_t)SIZE_MAX, &wanted_u64);
  if (action == 0U) return !failed(ctx);
  if (action == 2U) return fail(ctx, F_ALLOCATION);
  size_t wanted = (size_t)wanted_u64;
  /* (`items_ptr` points to a pointer of any object type.) */
  void *items;
  memcpy(&items, items_ptr, sizeof(items));
  void *grown = ctx_realloc(ctx, items, wanted * size);
  if (grown == NULL) return false;
  memcpy(items_ptr, &grown, sizeof(grown));
  *cap = wanted;
  return true;
}

typedef struct {
  uint32_t *items;
  size_t count;
  size_t cap;
} u32s_t;

static bool u32s_push(ctx_t *ctx, u32s_t *list, uint32_t value) {
  if (!reserve(ctx, &list->items, &list->cap, list->count + 1U, sizeof(uint32_t))) return false;
  list->items[list->count++] = value;
  return true;
}

static void u32s_free(ctx_t *ctx, u32s_t *list) {
  ctx_free(ctx, list->items);
  memset(list, 0, sizeof(*list));
}

static int compare_u32(const void *a, const void *b) {
  return femu_rtdb_regex_cmp_u32(*(const uint32_t *)a, *(const uint32_t *)b);
}

/* Sorts `list` and drops its repeats. */
static void u32s_sort_unique(ctx_t *ctx, u32s_t *list) {
  if (list->count < 2U) return;
  ctx_sort(ctx, list->items, list->count, sizeof(uint32_t), compare_u32);
  list->count = u32_unique(list->items, list->count);
}

/* --- Sets of words of uint32_t, each with the number it was given --- */

typedef struct {
  uint32_t *pool;
  size_t pool_len;
  size_t pool_cap;
  size_t *starts; /* count + 1 entries */
  size_t start_cap;
  uint32_t count;
  uint32_t *slots; /* number + 1, or 0 */
  size_t slot_count;
} interner_t;

static void interner_free(ctx_t *ctx, interner_t *set) {
  ctx_free(ctx, set->pool);
  ctx_free(ctx, set->starts);
  ctx_free(ctx, set->slots);
  memset(set, 0, sizeof(*set));
}

static void interner_clear(interner_t *set) {
  set->pool_len = 0U;
  set->count = 0U;
  if (set->slots != NULL) femu_rtdb_regex_zero_u32s(set->slots, set->slot_count);
}

static const uint32_t *interner_key(const interner_t *set, uint32_t number, size_t *len) {
  size_t start = 0U;
  femu_rtdb_regex_interner_span(set->starts, (size_t)set->count + 1U, (size_t)number, &start, len);
  return set->pool + start;
}

/* The number of `key`, or UINT32_MAX when it is not in the set. */
static uint32_t interner_find(const interner_t *set, const uint32_t *key, size_t len) {
  if (set->slot_count == 0U) return UINT32_MAX;
  size_t mask = set->slot_count - 1U;
  size_t slot = (size_t)femu_rtdb_regex_hash_slot(hash_words(key, len), (uint64_t)mask);
  while (set->slots[slot] != 0U) {
    uint32_t number = set->slots[slot] - 1U;
    size_t other_len;
    const uint32_t *other = interner_key(set, number, &other_len);
    if (femu_rtdb_regex_u32_eq(other, other_len, key, len)) return number;
    slot = femu_rtdb_regex_probe_next(slot, set->slot_count);
  }
  return UINT32_MAX;
}

static void interner_place(interner_t *set, uint32_t number) {
  size_t len;
  const uint32_t *key = interner_key(set, number, &len);
  size_t mask = set->slot_count - 1U;
  size_t slot = (size_t)femu_rtdb_regex_hash_slot(hash_words(key, len), (uint64_t)mask);
  while (set->slots[slot] != 0U) slot = femu_rtdb_regex_probe_next(slot, set->slot_count);
  set->slots[slot] = number + 1U;
}

/* Adds `key` (not in the set) and answers its number, or UINT32_MAX on failure. */
static uint32_t interner_add(ctx_t *ctx, interner_t *set, const uint32_t *key, size_t len) {
  uint64_t wanted_u64 = 0U;
  uint8_t grow = femu_rtdb_regex_interner_grow(set->count, (uint64_t)set->slot_count, &wanted_u64);
  if (grow == 2U) {
    fail(ctx, F_ALLOCATION);
    return UINT32_MAX;
  }
  if (!reserve(ctx, &set->pool, &set->pool_cap, set->pool_len + len, sizeof(uint32_t)) ||
      !reserve(ctx, &set->starts, &set->start_cap, (size_t)set->count + 2U, sizeof(size_t))) {
    return UINT32_MAX;
  }
  if (grow == 1U) {
    size_t wanted = (size_t)wanted_u64;
    uint32_t *slots = (uint32_t *)ctx_realloc(ctx, NULL, wanted * sizeof(uint32_t));
    if (slots == NULL) return UINT32_MAX;
    memset(slots, 0, wanted * sizeof(uint32_t));
    ctx_free(ctx, set->slots);
    set->slots = slots;
    set->slot_count = wanted;
    for (uint32_t i = 0U; i < set->count; i++) interner_place(set, i);
  }
  if (len > 0U) memcpy(set->pool + set->pool_len, key, len * sizeof(uint32_t));
  set->starts[set->count] = set->pool_len;
  set->pool_len += len;
  set->starts[set->count + 1U] = set->pool_len;
  interner_place(set, set->count);
  return set->count++;
}

/* --- Automata over UTF-16 units --- */

typedef femu_rtdb_regex_edge_t edge_t;

typedef struct {
  edge_t *edges;
  uint32_t count;
  uint32_t cap;
  bool accept;
} state_t;

typedef struct {
  state_t *states;
  size_t count;
  size_t cap;
  size_t edge_count;
  uint32_t initial;
  bool deterministic; /* what the reference's flag says, which decides whether a guard runs */
} graph_t;

/* A language: one word kept as a word (the reference's `Singleton`), or a graph. */
typedef struct {
  bool singleton;
  uint16_t *units;
  size_t unit_count;
  graph_t graph;
} automaton_t;

static void graph_free(ctx_t *ctx, graph_t *g) {
  for (size_t i = 0U; i < g->count; i++) ctx_free(ctx, g->states[i].edges);
  ctx_free(ctx, g->states);
  memset(g, 0, sizeof(*g));
}

static void automaton_free(ctx_t *ctx, automaton_t *a) {
  ctx_free(ctx, a->units);
  graph_free(ctx, &a->graph);
  memset(a, 0, sizeof(*a));
}

static uint32_t graph_add_state(ctx_t *ctx, graph_t *g, bool accept) {
  if (!femu_rtdb_regex_state_limit_ok(g->count)) {
    fail(ctx, F_UNDECIDED);
    return UINT32_MAX;
  }
  if (g->count + 1U > g_peak_states) g_peak_states = g->count + 1U;
  if (!reserve(ctx, &g->states, &g->cap, g->count + 1U, sizeof(state_t))) return UINT32_MAX;
  state_t *state = &g->states[g->count];
  memset(state, 0, sizeof(*state));
  state->accept = accept;
  return (uint32_t)g->count++;
}

static bool graph_add_edge(ctx_t *ctx, graph_t *g, uint32_t from, uint16_t lo, uint16_t hi, uint32_t to) {
  if (!femu_rtdb_regex_edge_limit_ok(g->edge_count)) return fail(ctx, F_UNDECIDED);
  state_t *state = &g->states[from];
  size_t cap = state->cap;
  if (!reserve(ctx, &state->edges, &cap, (size_t)state->count + 1U, sizeof(edge_t))) return false;
  state->cap = (uint32_t)cap;
  state->edges[state->count++] = (edge_t){lo, hi, to};
  g->edge_count++;
  if (g->edge_count > g_peak_edges) g_peak_edges = g->edge_count;
  return true;
}

/* The automaton of no word: one state, not accepting (`Graph::empty`). */
static bool graph_init_empty(ctx_t *ctx, graph_t *g) {
  memset(g, 0, sizeof(*g));
  g->deterministic = true;
  return graph_add_state(ctx, g, false) != UINT32_MAX;
}

/* The chain that reads `units` and nothing else. */
static bool graph_init_word(ctx_t *ctx, graph_t *g, const uint16_t *units, size_t count) {
  memset(g, 0, sizeof(*g));
  g->deterministic = true;
  bool ok = true;
  for (size_t i = 0U; ok && i <= count; i++) ok = graph_add_state(ctx, g, i == count) != UINT32_MAX;
  for (size_t i = 0U; ok && i < count; i++) ok = graph_add_edge(ctx, g, (uint32_t)i, units[i], units[i], (uint32_t)i + 1U);
  return ok;
}

/* Appends the states of `src` to `dst` and answers where they start, or UINT32_MAX. */
static uint32_t graph_append(ctx_t *ctx, graph_t *dst, const graph_t *src) {
  size_t offset = dst->count;
  bool ok = spend(ctx, src->count + src->edge_count);
  for (size_t i = 0U; ok && i < src->count; i++) {
    uint32_t added = graph_add_state(ctx, dst, src->states[i].accept);
    ok = added != UINT32_MAX;
    for (uint32_t e = 0U; ok && e < src->states[i].count; e++) {
      edge_t edge = src->states[i].edges[e];
      uint32_t shifted = 0U;
      ok = femu_rtdb_regex_shift_edge_target(edge.to, (uint32_t)offset, &shifted) &&
           graph_add_edge(ctx, dst, added, edge.lo, edge.hi, shifted);
    }
  }
  return ok ? (uint32_t)offset : UINT32_MAX;
}

static bool graph_clone(ctx_t *ctx, graph_t *dst, const graph_t *src) {
  memset(dst, 0, sizeof(*dst));
  if (graph_append(ctx, dst, src) == UINT32_MAX) return false;
  dst->initial = src->initial;
  dst->deterministic = src->deterministic;
  return true;
}

/* Gives `from` the edges `to` has now, and its acceptance too (`copy_edges`: an epsilon edge, taken at once). */
static bool graph_copy_edges(ctx_t *ctx, graph_t *g, uint32_t from, uint32_t to) {
  if (from == to) return true;
  uint32_t count = g->states[to].count;
  bool ok = spend(ctx, count);
  for (uint32_t e = 0U; ok && e < count; e++) {
    edge_t edge = g->states[to].edges[e];
    ok = graph_add_edge(ctx, g, from, edge.lo, edge.hi, edge.to);
  }
  if (ok && g->states[to].accept) g->states[from].accept = true;
  return ok;
}

/* The states that can be reached from the initial one, in the order they are found. */
static bool graph_reachable(ctx_t *ctx, const graph_t *g, u32s_t *out) {
  out->count = 0U;
  uint8_t *seen = (uint8_t *)ctx_realloc(ctx, NULL, g->count);
  if (seen == NULL) return false;
  femu_rtdb_regex_init_seen(seen, g->count, g->initial);
  bool ok = u32s_push(ctx, out, g->initial);
  for (size_t cursor = 0U; ok && cursor < out->count; cursor++) {
    const state_t *state = &g->states[out->items[cursor]];
    ok = spend(ctx, (uint64_t)state->count + 1U);
    for (uint32_t e = 0U; ok;) {
      uint32_t to = 0U;
      e = femu_rtdb_regex_next_unseen_edge(state->edges, state->count, e, seen, g->count, &to);
      if (e >= state->count) break;
      ok = u32s_push(ctx, out, to);
      e++;
    }
  }
  ctx_free(ctx, seen);
  return ok;
}

/* The accepting states among the reachable ones. */
static bool graph_accepting(ctx_t *ctx, const graph_t *g, u32s_t *out) {
  if (!graph_reachable(ctx, g, out)) return false;
  size_t kept = 0U;
  for (size_t i = 0U; i < out->count; i++) {
    if (g->states[out->items[i]].accept) out->items[kept++] = out->items[i];
  }
  out->count = kept;
  return true;
}

static int compare_edge_by_target(const void *a, const void *b) {
  const edge_t *x = (const edge_t *)a, *y = (const edge_t *)b;
  return femu_rtdb_regex_cmp_u32_range(x->to, x->lo, x->hi, y->to, y->lo, y->hi);
}

static int compare_edge_by_unit(const void *a, const void *b) {
  const edge_t *x = (const edge_t *)a, *y = (const edge_t *)b;
  return femu_rtdb_regex_cmp_edge_by_unit(x->lo, x->hi, x->to, y->lo, y->hi, y->to);
}

/* Joins the edges of each state that lead to the same state over adjoining units, and orders them by unit. */
static void graph_reduce_edges(ctx_t *ctx, graph_t *g) {
  g->edge_count = 0U;
  for (size_t i = 0U; i < g->count; i++) {
    state_t *state = &g->states[i];
    if (state->count > 1U) {
      ctx_sort(ctx, state->edges, state->count, sizeof(edge_t), compare_edge_by_target);
      state->count = femu_rtdb_regex_edges_merge_sorted(state->edges, state->count);
      ctx_sort(ctx, state->edges, state->count, sizeof(edge_t), compare_edge_by_unit);
    }
    g->edge_count += state->count;
  }
}

/* Drops the states that are not reachable or reach no accepting state (`remove_dead`); the automaton of no word
 * when the initial state is one of them. */
static bool graph_remove_dead(ctx_t *ctx, graph_t *g) {
  size_t n = g->count;
  u32s_t order = {NULL, 0U, 0U};
  uint32_t *heads = NULL, *sources = NULL, *map = NULL, *queue = NULL;
  uint8_t *live = NULL;
  state_t *states = NULL;
  bool ok = graph_reachable(ctx, g, &order);
  /* Who leads to each state. */
  heads = ok ? (uint32_t *)ctx_realloc(ctx, NULL, (n + 2U) * sizeof(uint32_t)) : NULL;
  sources = heads != NULL ? (uint32_t *)ctx_realloc(ctx, NULL, (g->edge_count + 1U) * sizeof(uint32_t)) : NULL;
  live = sources != NULL ? (uint8_t *)ctx_realloc(ctx, NULL, n + 1U) : NULL;
  map = live != NULL ? (uint32_t *)ctx_realloc(ctx, NULL, (n + 1U) * sizeof(uint32_t)) : NULL;
  queue = map != NULL ? (uint32_t *)ctx_realloc(ctx, NULL, (n + 1U) * sizeof(uint32_t)) : NULL;
  ok = ok && queue != NULL && spend(ctx, n + g->edge_count);
  if (ok) {
    memset(heads, 0, (n + 2U) * sizeof(uint32_t));
    for (size_t i = 0U; i < n; i++) {
      femu_rtdb_regex_count_in_edges(g->states[i].edges, g->states[i].count, heads, n + 2U);
    }
    (void)femu_rtdb_regex_prefix_sum(heads, n + 2U);
    for (size_t i = 0U; ok && i < n; i++) {
      ok = femu_rtdb_regex_scatter_sources(g->states[i].edges, g->states[i].count, (uint32_t)i, heads, n + 2U, sources,
                                           g->edge_count + 1U);
    }
    /* (heads[t] .. heads[t + 1] now holds the sources of t.) */
    memset(live, 0, n + 1U);
    size_t queued = 0U;
    for (size_t i = 0U; i < order.count; i++) {
      uint32_t q = order.items[i];
      if (g->states[q].accept) {
        live[q] = 1U;
        queue[queued++] = q;
      }
    }
    for (size_t cursor = 0U; cursor < queued; cursor++) {
      uint32_t q = queue[cursor];
      queued = femu_rtdb_regex_mark_predecessors(sources, g->edge_count + 1U, heads[q], heads[q + 1U], live, n + 1U,
                                                 queue, n + 1U, queued);
    }
  }
  if (ok && live[g->initial] == 0U) {
    graph_free(ctx, g);
    ok = graph_init_empty(ctx, g);
  } else if (ok) {
    uint32_t kept = femu_rtdb_regex_build_live_map(order.items, order.count, live, map, n);
    states = (state_t *)ctx_realloc(ctx, NULL, ((size_t)kept + 1U) * sizeof(state_t));
    ok = states != NULL;
    if (ok) {
      for (size_t i = 0U; i < n; i++) {
        state_t *state = &g->states[i];
        if (map[i] == UINT32_MAX) {
          ctx_free(ctx, state->edges);
          continue;
        }
        state->count = femu_rtdb_regex_remap_edges(state->edges, state->count, map, n);
        states[map[i]] = *state;
      }
      ctx_free(ctx, g->states);
      g->states = states;
      g->count = kept;
      g->cap = (size_t)kept + 1U;
      g->initial = map[g->initial];
      graph_reduce_edges(ctx, g);
    }
  }
  u32s_free(ctx, &order);
  ctx_free(ctx, heads);
  ctx_free(ctx, sources);
  ctx_free(ctx, live);
  ctx_free(ctx, map);
  ctx_free(ctx, queue);
  return ok && !failed(ctx);
}

/* Refuses when `count` subsets is past the guard (`guard_count`). */
static bool guard(ctx_t *ctx, uint64_t count) {
  return guard_exceeded(count) ? fail(ctx, F_RESOURCE) : true;
}

/* A walk over numbered subsets that builds a deterministic graph: the shared part of the determinization and of
 * the counted repeats. */
typedef struct {
  interner_t subsets;
  graph_t out;
} walk_t;

/* The number of the subset `key`, found or added under the guard; UINT32_MAX on a refusal. */
static uint32_t walk_subset(ctx_t *ctx, walk_t *walk, const uint32_t *key, size_t len) {
  uint32_t found = interner_find(&walk->subsets, key, len);
  if (found != UINT32_MAX) return found;
  /* Every subset found is visited later, so the visit's guard is applied now. */
  if (guard_exceeded((uint64_t)walk->subsets.count + 1U)) {
    (void)fail(ctx, F_RESOURCE);
    return UINT32_MAX;
  }
  uint32_t number = interner_add(ctx, &walk->subsets, key, len);
  if (number == UINT32_MAX) return UINT32_MAX;
  return graph_add_state(ctx, &walk->out, false) == UINT32_MAX ? UINT32_MAX : number;
}

/* Adds the edge `lo`..`hi` from `from` to `to`, joined to the one before it when that leads to `to` too. */
static bool walk_edge(ctx_t *ctx, walk_t *walk, uint32_t from, uint32_t lo, uint32_t hi, uint32_t to) {
  state_t *row = &walk->out.states[from];
  if (row->count > 0U &&
      femu_rtdb_regex_edge_can_join(row->edges[row->count - 1U].to, row->edges[row->count - 1U].hi, to, lo)) {
    row->edges[row->count - 1U].hi = (uint16_t)hi;
    return true;
  }
  return graph_add_edge(ctx, &walk->out, from, (uint16_t)lo, (uint16_t)hi, to);
}

typedef femu_rtdb_regex_event_t event_t;

/* Puts the events in order of `at` (stably: a radix sort by the three low bytes, `at` being at most 65536). The
 * subsets of a long word hold thousands of states whose events alternate start and end, which a sort by comparisons
 * takes log n passes over; this takes three, and skips a byte all the events share. Counted like ctx_sort: an item
 * moved or counted is a comparison, eight to a step. */
static void events_sort(ctx_t *ctx, event_t **events, size_t *event_cap, event_t **spare, size_t *spare_cap,
                        size_t n) {
  if (n < 2U || failed(ctx)) return;
  uint64_t work = 0U;
  size_t i = femu_rtdb_regex_events_sorted_prefix(*events, n);
  work += i - 1U;
  if (i < n && reserve(ctx, spare, spare_cap, n, sizeof(event_t))) {
    for (unsigned shift = 0U; shift < 24U; shift += 8U) {
      uint32_t counts[257];
      femu_rtdb_regex_radix_count(*events, n, shift, counts);
      work += n + 256U;
      if (femu_rtdb_regex_radix_prefix(counts, (uint32_t)n)) continue;
      (void)femu_rtdb_regex_radix_scatter(*events, n, shift, counts, *spare);
      work += n;
      event_t *swap = *events;
      *events = *spare;
      *spare = swap;
      size_t cap = *event_cap;
      *event_cap = *spare_cap;
      *spare_cap = cap;
    }
  }
  (void)spend(ctx, femu_rtdb_regex_sort_work(work));
}

static uint32_t graph_target(const graph_t *g, uint32_t state, uint32_t unit);
static int compare_pair(const void *a, const void *b);
static bool pairs_push(ctx_t *ctx, u32s_t *pairs, uint32_t a, uint32_t b);
static bool graph_points(ctx_t *ctx, const graph_t *g, const uint32_t *sources, size_t count, u32s_t *out);

/* Long repeated classes can hold thousands of consecutive states in every subset. Group adjacent rows with the same acceptance and edge patterns.
 * These limits only select the representation. Other graphs still use the event sweep. */
#define RUN_ROWS 16U
#define RUN_EDGES 64U

static bool graph_rows_aligned(const graph_t *g, uint32_t row) {
  const state_t *a = &g->states[row - 1U], *b = &g->states[row];
  if (a->accept != b->accept || a->count != b->count) return false;
  if (a->count == 1U) {
    edge_t x = a->edges[0], y = b->edges[0];
    return x.lo == y.lo && x.hi == y.hi && femu_rtdb_rules_regex_run_aligned(row, x.to, y.to);
  }
  return femu_rtdb_regex_edges_aligned(a->edges, b->edges, a->count, row);
}

static size_t graph_run_starts(const graph_t *g, uint32_t starts[RUN_ROWS + 1U]) {
  size_t count = 0U, edges = 0U;
  for (uint32_t row = 0U; row < g->count; row++) {
    if (row != 0U && graph_rows_aligned(g, row)) continue;
    edges += g->states[row].count;
    if (!femu_rtdb_regex_run_starts_admit(count, edges)) return 0U;
    starts[count++] = row;
  }
  starts[count] = (uint32_t)g->count;
  return count;
}

/* Intersect each source interval with the row runs. A matching edge covers the whole shifted interval or one fixed target.
 * The final entry of starts is the graph size, strictly above every member. */
static bool graph_run_targets(ctx_t *ctx, const graph_t *g, const uint32_t *starts, size_t starts_len,
                              const uint32_t *key, size_t len, uint32_t unit, u32s_t *next, bool *accept) {
  size_t run = 0U;
  next->count = 0U;
  for (size_t i = 0U; i < len; i += 2U) {
    uint32_t lo = key[i], end = key[i + 1U];
    while (lo <= end) {
      uint32_t hi = 0U;
      femu_rtdb_regex_run_clip(starts, starts_len, run, lo, end, &run, &hi);
      const state_t *row = &g->states[lo];
      *accept = *accept || row->accept;
      if (!spend(ctx, 2U + row->count)) return false;
      for (uint32_t j = 0U; j < row->count; j++) {
        edge_t edge = row->edges[j];
        if (unit <= 0xFFFFU && femu_rtdb_regex_contains(edge.lo, edge.hi, (uint16_t)unit) &&
            !pairs_push(ctx, next, edge.to, femu_rtdb_rules_regex_run_target(lo, edge.to, hi))) return false;
      }
      lo = hi + 1U;
    }
  }
  return true;
}

/* minimum.rs uses the first matching edge. To project all matching edges, require disjoint ordered labels on every run. */
static bool graph_run_labels_disjoint(const graph_t *g, const uint32_t *starts, size_t runs) {
  for (size_t i = 0U; i < runs; i++) {
    const state_t *row = &g->states[starts[i]];
    if (!femu_rtdb_regex_edges_disjoint(row->edges, row->count)) return false;
  }
  return true;
}

/* In a minimum-one repetition the prefix contains at most one child state, always in copy zero. Restarts enter only the tail.
 * Its intervals were advanced by graph_run_targets. Add the initial transition once if either part accepts, including at a nullable root. */
static bool graph_tail_step(ctx_t *ctx, const graph_t *g, uint32_t prefix, uint32_t unit, u32s_t *next,
                            bool *accept, uint32_t *successor) {
  uint32_t source = femu_rtdb_rules_regex_tail_source(prefix, (uint32_t)g->count, g->initial);
  *successor = UINT32_MAX;
  if (source != UINT32_MAX) {
    if (!spend(ctx, 1U + g->states[source].count)) return false;
    *accept = *accept || g->states[source].accept;
    *successor = graph_target(g, source, unit);
  }
  if (!*accept) return true;
  if (!spend(ctx, 1U + g->states[g->initial].count)) return false;
  uint32_t restart = graph_target(g, g->initial, unit);
  return restart == UINT32_MAX || pairs_push(ctx, next, restart, restart);
}

static bool graph_determinize_runs(ctx_t *ctx, graph_t *g, const uint32_t *starts, size_t runs, bool plus) {
  walk_t walk = {0};
  u32s_t points = {0}, next = {0};
  uint32_t first[2] = {g->initial, g->initial};
  /* For a plus key the last entry is the prefix, following zero or more intervals of tail states. */
  first[0] = femu_rtdb_regex_runs_init_state(plus, g->states[g->initial].accept, g->initial, (uint32_t)g->count);
  /* Global endpoints may repeat a successor over several adjacent atoms. walk_edge joins those edges. */
  bool ok = graph_points(ctx, g, starts, runs, &points) && walk_subset(ctx, &walk, first, plus ? 1U : 2U) != UINT32_MAX;
  for (uint32_t cursor = 0U; ok && cursor < walk.subsets.count; cursor++) {
    for (size_t i = 0U; ok && i < points.count; i++) {
      uint32_t lo = points.items[i];
      uint32_t hi = femu_rtdb_regex_interval_hi(i, points.count, i + 1U < points.count ? points.items[i + 1U] : 0U);
      /* walk_subset can move both the interner pool and the output states. */
      size_t len;
      const uint32_t *key = interner_key(&walk.subsets, cursor, &len);
      bool *accept = &walk.out.states[cursor].accept;
      uint32_t successor = UINT32_MAX;
      size_t tail_len = plus ? len - 1U : len;
      ok = graph_run_targets(ctx, g, starts, runs + 1U, key, tail_len, lo, &next, accept);
      if (ok && plus) ok = graph_tail_step(ctx, g, key[tail_len], lo, &next, accept, &successor);
      if (!ok || !spend(ctx, runs + 1U + 4U * next.count)) {
        ok = false;
        break;
      }
      ctx_sort(ctx, next.items, next.count / 2U, 2U * sizeof(uint32_t), compare_pair);
      if (failed(ctx)) {
        ok = false;
        break;
      }
      next.count = graph_merge_runs(next.items, next.count);
      if (plus && !u32s_push(ctx, &next, successor)) {
        ok = false;
        break;
      }
      uint32_t to = walk_subset(ctx, &walk, next.items, next.count);
      ok = to != UINT32_MAX && walk_edge(ctx, &walk, cursor, lo, hi, to);
    }
  }
  u32s_free(ctx, &points);
  u32s_free(ctx, &next);
  interner_free(ctx, &walk.subsets);
  if (!ok) {
    graph_free(ctx, &walk.out);
    return false;
  }
  graph_free(ctx, g);
  *g = walk.out;
  g->deterministic = true;
  return graph_remove_dead(ctx, g);
}

/* The subset construction under the guard (`Graph::determinize`); nothing when the graph is flagged
 * deterministic. The subset of no state is a subset like any other, and is dropped afterwards. */
static bool graph_determinize(ctx_t *ctx, graph_t *g) {
  if (g->deterministic) return true;
  /* A leading wildcard keeps earlier starts active. Anchored chains usually have tiny subsets and benefit from local endpoints. */
  const state_t *initial = &g->states[g->initial];
  if (initial->count != 0U &&
      femu_rtdb_regex_leading_wildcard(g->count, initial->count, initial->edges[0].lo, initial->edges[0].hi,
                                       initial->edges[0].to, g->initial)) {
    if (!spend(ctx, g->count + g->edge_count)) return false;
    uint32_t starts[RUN_ROWS + 1U];
    size_t runs = graph_run_starts(g, starts);
    if (runs != 0U) return graph_determinize_runs(ctx, g, starts, runs, false);
  }
  walk_t walk;
  memset(&walk, 0, sizeof(walk));
  event_t *events = NULL, *spare = NULL;
  size_t event_cap = 0U, spare_cap = 0U;
  u32s_t active = {NULL, 0U, 0U};
  uint32_t *held = (uint32_t *)ctx_realloc(ctx, NULL, (g->count + 1U) * sizeof(uint32_t));
  bool ok = held != NULL;
  if (ok) memset(held, 0, (g->count + 1U) * sizeof(uint32_t));
  uint32_t first = g->initial;
  ok = ok && walk_subset(ctx, &walk, &first, 1U) != UINT32_MAX;
  for (uint32_t cursor = 0U; ok && cursor < walk.subsets.count; cursor++) {
    ok = guard(ctx, (uint64_t)cursor + 1U);
    if (!ok) break;
    size_t len;
    const uint32_t *members = interner_key(&walk.subsets, cursor, &len);
    size_t event_count = 0U;
    bool accept = false;
    for (size_t m = 0U; ok && m < len; m++) {
      const state_t *state = &g->states[members[m]];
      accept = accept || state->accept;
      ok = reserve(ctx, &events, &event_cap, event_count + 2U * (size_t)state->count, sizeof(event_t));
      if (ok) event_count = femu_rtdb_regex_emit_events(state->edges, state->count, events, event_cap, event_count);
    }
    ok = ok && spend(ctx, (uint64_t)event_count + len + 1U);
    if (!ok) break;
    walk.out.states[cursor].accept = accept;
    events_sort(ctx, &events, &event_cap, &spare, &spare_cap, event_count);
    /* Between two neighbouring ends of edges the successor is the same: the states held there. */
    active.count = 0U;
    size_t next_event = 0U;
    uint32_t lo = 0U;
    while (ok && lo < 65536U) {
      size_t batch_end = 0U;
      uint32_t end = 0U;
      femu_rtdb_regex_event_step(events, event_count, next_event, lo, &batch_end, &end);
      for (; next_event < batch_end; next_event++) {
        uint32_t target = events[next_event].target >> 1;
        if ((events[next_event].target & 1U) != 0U) {
          if (held[target]++ == 0U) ok = ok && u32s_push(ctx, &active, target);
        } else {
          held[target]--;
        }
      }
      /* (A state held no more is dropped from the list here, and the list put in order.) */
      active.count = femu_rtdb_regex_compact_held(active.items, active.count, held, g->count + 1U);
      u32s_sort_unique(ctx, &active);
      ok = ok && spend(ctx, (uint64_t)active.count + 1U);
      uint32_t to = ok ? walk_subset(ctx, &walk, active.items, active.count) : UINT32_MAX;
      ok = ok && to != UINT32_MAX && walk_edge(ctx, &walk, cursor, lo, end - 1U, to);
      lo = end;
    }
    /* (Every start has met its end by 65536, so nothing is held now.) */
    femu_rtdb_regex_drain_held(events, event_count, next_event, held, g->count + 1U);
  }
  ctx_free(ctx, events);
  ctx_free(ctx, spare);
  ctx_free(ctx, held);
  u32s_free(ctx, &active);
  interner_free(ctx, &walk.subsets);
  if (!ok || failed(ctx)) {
    graph_free(ctx, &walk.out);
    return false;
  }
  graph_free(ctx, g);
  *g = walk.out;
  g->initial = 0U;
  g->deterministic = true;
  return graph_remove_dead(ctx, g);
}

/* --- Minimization (`minimize::refine`): the coarsest partition of a deterministic graph's states, with the
 * missing edges read as edges to one dead state --- */

typedef femu_rtdb_regex_incoming_t incoming_t;
typedef femu_rtdb_regex_split_t split_t;

static int compare_incoming(const void *a, const void *b) {
  const incoming_t *x = (const incoming_t *)a, *y = (const incoming_t *)b;
  return femu_rtdb_regex_cmp_u32_range(x->source, x->lo, x->hi, y->source, y->lo, y->hi);
}

static int compare_split(const void *a, const void *b) {
  const split_t *x = (const split_t *)a, *y = (const split_t *)b;
  return femu_rtdb_regex_cmp_triple(x->block, x->signature, x->source, y->block, y->signature, y->source);
}

typedef struct {
  u32s_t *blocks;
  size_t block_count;
  size_t block_cap;
  uint32_t *membership;
  uint32_t *position; /* of each state in its block's items */
  u32s_t queue;
} partition_t;

/* Appends `q` to `block`, keeping its membership and position. */
static bool partition_push(ctx_t *ctx, partition_t *p, uint32_t block, uint32_t q) {
  p->position[q] = (uint32_t)p->blocks[block].count;
  if (!u32s_push(ctx, &p->blocks[block], q)) return false;
  p->membership[q] = block;
  return true;
}

/* Takes `q` out of its block in constant time (the last item moves into its place). */
static void partition_remove(partition_t *p, uint32_t q) {
  u32s_t *items = &p->blocks[p->membership[q]];
  uint32_t last = items->items[items->count - 1U];
  size_t pos_len = (size_t)(q > last ? q : last) + 1U;
  items->count = femu_rtdb_regex_swap_remove(items->items, items->count, p->position, pos_len, q);
}

static uint32_t partition_new_block(ctx_t *ctx, partition_t *p) {
  if (!reserve(ctx, &p->blocks, &p->block_cap, p->block_count + 1U, sizeof(u32s_t))) return UINT32_MAX;
  memset(&p->blocks[p->block_count], 0, sizeof(u32s_t));
  uint32_t id = (uint32_t)p->block_count++;
  return u32s_push(ctx, &p->queue, id) ? id : UINT32_MAX;
}

/* Expects the edges of every state in order and apart (as graph_remove_dead leaves them). */
static bool graph_refine(ctx_t *ctx, graph_t *g) {
  size_t n = g->count;
  uint32_t dead = (uint32_t)n;
  size_t total = 0U;
  uint32_t *heads = (uint32_t *)ctx_realloc(ctx, NULL, (n + 3U) * sizeof(uint32_t));
  incoming_t *incoming = NULL, *gathered = NULL;
  size_t gathered_cap = 0U, split_cap = 0U;
  split_t *splits = NULL;
  u32s_t signature = {NULL, 0U, 0U}, rest = {NULL, 0U, 0U};
  interner_t signatures;
  partition_t p;
  state_t *states = NULL;
  memset(&signatures, 0, sizeof(signatures));
  memset(&p, 0, sizeof(p));
  bool ok = heads != NULL;
  /* The edges into each state, the gaps of every state as edges into the dead one. */
  for (int pass = 0; ok && pass < 2; pass++) {
    if (pass == 1) {
      (void)femu_rtdb_regex_prefix_sum(heads, n + 3U);
      total = heads[n + 2U];
      incoming = (incoming_t *)ctx_realloc(ctx, NULL, (total + 1U) * sizeof(incoming_t));
      ok = incoming != NULL;
      if (!ok) break;
    } else {
      memset(heads, 0, (n + 3U) * sizeof(uint32_t));
    }
#define INCOMING(target, src, from, upto)                                                    \
  do {                                                                                        \
    if (pass == 0) {                                                                          \
      heads[(target) + 2U]++;                                                                 \
    } else {                                                                                  \
      incoming[heads[(target) + 1U]++] = (incoming_t){(src), (uint16_t)(from), (uint16_t)(upto)}; \
    }                                                                                         \
  } while (0)
    for (size_t i = 0U; i < n; i++) {
      uint32_t cursor = 0U;
      for (uint32_t e = 0U; e < g->states[i].count; e++) {
        edge_t edge = g->states[i].edges[e];
        if (cursor < edge.lo) INCOMING(dead, (uint32_t)i, cursor, (uint32_t)edge.lo - 1U);
        INCOMING(edge.to, (uint32_t)i, edge.lo, edge.hi);
        cursor = (uint32_t)edge.hi + 1U;
      }
      if (cursor < 65536U) INCOMING(dead, (uint32_t)i, cursor, 0xFFFFU);
    }
    INCOMING(dead, dead, 0U, 0xFFFFU);
#undef INCOMING
  }
  ok = ok && spend(ctx, total + n);
  p.membership = ok ? (uint32_t *)ctx_realloc(ctx, NULL, (n + 1U) * sizeof(uint32_t)) : NULL;
  p.position = p.membership != NULL ? (uint32_t *)ctx_realloc(ctx, NULL, (n + 1U) * sizeof(uint32_t)) : NULL;
  ok = ok && p.position != NULL;
  /* The states that do not accept (the dead one among them), and those that do. */
  for (int accepting = 0; ok && accepting < 2; accepting++) {
    uint32_t block = UINT32_MAX;
    for (uint32_t q = 0U; ok && q <= dead; q++) {
      if ((q != dead && g->states[q].accept) != (accepting == 1)) continue;
      if (block == UINT32_MAX) block = partition_new_block(ctx, &p);
      ok = block != UINT32_MAX && partition_push(ctx, &p, block, q);
    }
  }
  for (size_t next = 0U; ok && next < p.queue.count; next++) {
    uint32_t splitter = p.queue.items[next];
    /* Every edge into the splitter, by its source: what tells the sources apart is over which units they lead
     * into it. */
    size_t count = 0U;
    for (size_t m = 0U; ok && m < p.blocks[splitter].count; m++) {
      uint32_t target = p.blocks[splitter].items[m];
      size_t add = heads[target + 1U] - heads[target];
      ok = reserve(ctx, &gathered, &gathered_cap, count + add, sizeof(incoming_t));
      if (ok && add > 0U) memcpy(gathered + count, incoming + heads[target], add * sizeof(incoming_t));
      count += add;
    }
    ok = ok && spend(ctx, 2U * (uint64_t)count + 1U);
    if (!ok) break;
    ctx_sort(ctx, gathered, count, sizeof(incoming_t), compare_incoming);
    interner_clear(&signatures);
    size_t split_count = 0U;
    for (size_t i = 0U; ok && i < count;) {
      uint32_t source = gathered[i].source;
      signature.count = 0U;
      while (ok && i < count && gathered[i].source == source) {
        uint16_t lo = 0U, hi = 0U;
        size_t next_i = 0U;
        femu_rtdb_regex_incoming_run(gathered, count, i, &lo, &hi, &next_i);
        ok = u32s_push(ctx, &signature, femu_rtdb_regex_sig_pack(lo, hi));
        i = next_i;
      }
      if (!ok) break;
      uint32_t id = interner_find(&signatures, signature.items, signature.count);
      if (id == UINT32_MAX) id = interner_add(ctx, &signatures, signature.items, signature.count);
      ok = id != UINT32_MAX && reserve(ctx, &splits, &split_cap, split_count + 1U, sizeof(split_t));
      if (ok) splits[split_count++] = (split_t){p.membership[source], id, source};
    }
    if (!ok) break;
    ctx_sort(ctx, splits, split_count, sizeof(split_t), compare_split);
    for (size_t start = 0U; ok && start < split_count;) {
      uint32_t block = splits[start].block;
      size_t end = 0U, largest_start = 0U, largest_len = 0U;
      bool rest_stays = false;
      if (!femu_rtdb_regex_split_analyze(splits, split_count, start, p.blocks[block].count, &end, &largest_start,
                                         &largest_len, &rest_stays)) {
        start = end;
        continue;
      }
      /* The block falls apart: one piece per signature, and the states with no edge into the splitter. The
       * largest piece stays the block; the others are new blocks, and splitters to come. What it costs is what
       * moves: the touched states leave the block one by one, and the rest is copied only when it is the smaller
       * part (scanning the whole block for each split made twenty long optional runs side by side quadratic). */
      size_t touched = end - start;
      size_t rest_count = p.blocks[block].count - touched;
      ok = spend(ctx, (uint64_t)touched + (rest_stays ? 0U : rest_count) + 1U);
      for (size_t i = start; i < end; i++) partition_remove(&p, splits[i].source);
      rest.count = 0U;
      for (size_t m = 0U; ok && !rest_stays && m < rest_count; m++) {
        ok = u32s_push(ctx, &rest, p.blocks[block].items[m]);
      }
      for (size_t i = start; ok && i < end;) {
        size_t j = femu_rtdb_regex_sig_group_end(splits, end, i);
        if (rest_stays || i != largest_start) {
          uint32_t fresh = partition_new_block(ctx, &p);
          ok = fresh != UINT32_MAX;
          for (size_t k = i; ok && k < j; k++) ok = partition_push(ctx, &p, fresh, splits[k].source);
        }
        i = j;
      }
      if (!ok) break;
      if (!rest_stays) {
        p.blocks[block].count = 0U;
        for (size_t k = largest_start; ok && k < largest_start + largest_len; k++) {
          ok = partition_push(ctx, &p, block, splits[k].source);
        }
        if (ok && rest.count > 0U) {
          uint32_t fresh = partition_new_block(ctx, &p);
          ok = fresh != UINT32_MAX;
          for (size_t m = 0U; ok && m < rest.count; m++) ok = partition_push(ctx, &p, fresh, rest.items[m]);
        }
      }
      start = end;
    }
  }
  /* One state per block, with the edges of any of its states. */
  states = ok ? (state_t *)ctx_realloc(ctx, NULL, (p.block_count + 1U) * sizeof(state_t)) : NULL;
  ok = ok && states != NULL;
  if (ok) {
    size_t edges = 0U;
    for (size_t b = 0U; ok && b < p.block_count; b++) {
      uint32_t member = p.blocks[b].items[0];
      memset(&states[b], 0, sizeof(state_t));
      if (member == dead) continue;
      state_t *source = &g->states[member];
      states[b] = *source;
      source->edges = NULL;
      source->count = 0U;
      femu_rtdb_regex_remap_targets(states[b].edges, states[b].count, p.membership, n + 1U);
      edges += states[b].count;
    }
    uint32_t initial = p.membership[g->initial];
    bool deterministic = g->deterministic;
    graph_free(ctx, g);
    g->states = states;
    g->count = p.block_count;
    g->cap = p.block_count + 1U;
    g->edge_count = edges;
    g->initial = initial;
    g->deterministic = deterministic;
    states = NULL;
  }
  ctx_free(ctx, heads);
  ctx_free(ctx, incoming);
  ctx_free(ctx, gathered);
  ctx_free(ctx, splits);
  ctx_free(ctx, p.position);
  ctx_free(ctx, p.membership);
  for (size_t b = 0U; b < p.block_count; b++) u32s_free(ctx, &p.blocks[b]);
  ctx_free(ctx, p.blocks);
  u32s_free(ctx, &p.queue);
  u32s_free(ctx, &signature);
  u32s_free(ctx, &rest);
  interner_free(ctx, &signatures);
  return ok && !failed(ctx) && graph_remove_dead(ctx, g);
}

/* `Graph::minimize`: determinize under the guard, then the least automaton of the language. */
static bool graph_minimize(ctx_t *ctx, graph_t *g) {
  return graph_determinize(ctx, g) && graph_remove_dead(ctx, g) && graph_refine(ctx, g);
}

/* --- The operations of the tree --- */

/* The graph of `a`, a copy (`Automaton::expanded`). */
static bool automaton_expand(ctx_t *ctx, const automaton_t *a, graph_t *out) {
  return a->singleton ? graph_init_word(ctx, out, a->units, a->unit_count) : graph_clone(ctx, out, &a->graph);
}

/* A word longer than this, once it is a chain inside a graph that must be determinized, is refused by the guard:
 * the subsets met while reading it each hold a state further along the chain than any before. It is refused
 * without building the chain. */
static bool word_passes_guard(ctx_t *ctx, const automaton_t *a) {
  return word_exceeds_guard(a->singleton, a->unit_count) ? fail(ctx, F_RESOURCE) : true;
}

static bool automaton_set_word(ctx_t *ctx, automaton_t *out, const uint16_t *units, size_t count) {
  memset(out, 0, sizeof(*out));
  out->singleton = true;
  out->units = (uint16_t *)ctx_realloc(ctx, NULL, (count + 1U) * sizeof(uint16_t));
  if (out->units == NULL) return false;
  if (count > 0U) memcpy(out->units, units, count * sizeof(uint16_t));
  out->unit_count = count;
  return true;
}

/* `Automaton::range`. */
static bool automaton_set_range(ctx_t *ctx, automaton_t *out, uint16_t lo, uint16_t hi) {
  memset(out, 0, sizeof(*out));
  uint8_t mode = femu_rtdb_regex_range_mode(lo, hi);
  if (mode == 0U) return graph_init_empty(ctx, &out->graph);
  if (mode == 1U) return automaton_set_word(ctx, out, &lo, 1U);
  out->graph.deterministic = true;
  return graph_add_state(ctx, &out->graph, false) != UINT32_MAX &&
         graph_add_state(ctx, &out->graph, true) != UINT32_MAX && graph_add_edge(ctx, &out->graph, 0U, lo, hi, 1U);
}

/* Whether `a` is a graph of no word. */
static bool automaton_is_empty(ctx_t *ctx, const automaton_t *a, bool *empty) {
  *empty = false;
  if (a->singleton) return true;
  u32s_t accepting = {NULL, 0U, 0U};
  bool ok = graph_accepting(ctx, &a->graph, &accepting);
  *empty = ok && accepting.count == 0U;
  u32s_free(ctx, &accepting);
  return ok;
}

/* The minimized automaton of the empty word or one unit from an inclusive range. */
static const edge_t *optional_range(const automaton_t *a) {
  const graph_t *g = &a->graph;
  if (a->singleton || !g->deterministic || g->count != 2U || g->initial >= 2U) return NULL;
  uint32_t terminal = 1U - g->initial;
  const state_t *first = &g->states[g->initial];
  const state_t *last = &g->states[terminal];
  if (first->count != 1U) return NULL;
  const edge_t *edge = &first->edges[0];
  return femu_rtdb_regex_is_optional_range(a->singleton, g->deterministic, g->count, g->initial, first->accept,
                                           first->count, last->accept, last->count, edge->to, edge->lo, edge->hi)
             ? edge
             : NULL;
}

/* The initial subset contains the first operand's initial state. After k matching units (1 <= k <= count),
 * the subset contains the terminal states of operands k through count: each accepting state can skip any
 * subsequent optional operand. A nonmatching unit or a unit beyond the last operand reaches the empty subset.
 * The count + 2 reachable subsets therefore have the exact guard of the explicit concatenation. The accepting
 * subsets form a chain, and the empty subset is represented by missing edges, as after graph_remove_dead. */
static bool concat_optional_range(ctx_t *ctx, uint32_t count, const edge_t *range, graph_t *g) {
  if (!guard(ctx, femu_rtdb_rules_regex_optional_subsets(count))) return false;
  g->deterministic = true;
  uint32_t from = graph_add_state(ctx, g, true);
  if (from == UINT32_MAX) return false;
  for (uint32_t i = 0U; i < count; i++) {
    if (!spend(ctx, 2U)) return false;
    uint32_t to = graph_add_state(ctx, g, true);
    if (to == UINT32_MAX || !graph_add_edge(ctx, g, from, range->lo, range->hi, to)) return false;
    from = to;
  }
  return true;
}

/* `Automaton::concat`: the words of the items one after another. Items that are all words stay a word. */
static bool automaton_concat(ctx_t *ctx, const automaton_t *items, uint32_t count, automaton_t *out) {
  memset(out, 0, sizeof(*out));
  bool words = true;
  uint64_t length = 0U;
  for (size_t i = 0U; i < count; i++) {
    femu_rtdb_regex_concat_words_step(words, length, items[i].singleton, (uint64_t)items[i].unit_count, &words, &length);
  }
  if (words) {
    out->singleton = true;
    out->units = (uint16_t *)ctx_realloc(ctx, NULL, ((size_t)length + 1U) * sizeof(uint16_t));
    if (out->units == NULL) return false;
    for (size_t i = 0U; i < count; i++) {
      if (items[i].unit_count > 0U) {
        out->unit_count = femu_rtdb_regex_copy_units(out->units, (size_t)length + 1U, out->unit_count, items[i].units,
                                                     items[i].unit_count);
      }
    }
    return true;
  }
  for (size_t i = 0U; i < count; i++) {
    bool empty;
    if (!automaton_is_empty(ctx, &items[i], &empty)) return false;
    if (empty) return graph_init_empty(ctx, &out->graph);
  }
  /* Check the shape alongside the existing guard pass. Mixed operands keep their original work accounting. */
  const edge_t *range = optional_range(&items[0]);
  for (uint32_t i = 0U; i < count; i++) {
    if (!word_passes_guard(ctx, &items[i])) return false;
    if (range != NULL && i != 0U) {
      const edge_t *edge = optional_range(&items[i]);
      if (!femu_rtdb_regex_concat_optional_match(true, range->lo, range->hi, edge != NULL,
                                                 edge != NULL ? edge->lo : 0U, edge != NULL ? edge->hi : 0U)) {
        range = NULL;
      }
    }
  }
  if (range != NULL) return concat_optional_range(ctx, count, range, &out->graph);
  graph_t *result = &out->graph;
  u32s_t accepting = {NULL, 0U, 0U}, next = {NULL, 0U, 0U};
  bool ok = automaton_expand(ctx, &items[0], result) && graph_accepting(ctx, result, &accepting);
  for (size_t i = 1U; ok && i < count; i++) {
    graph_t graph;
    ok = automaton_expand(ctx, &items[i], &graph);
    /* (The automaton of the empty word alone adds nothing.) */
    if (ok && !femu_rtdb_regex_is_empty_word_state(graph.states[graph.initial].accept, graph.states[graph.initial].count)) {
      uint32_t offset = graph_append(ctx, result, &graph);
      ok = offset != UINT32_MAX && graph_accepting(ctx, &graph, &next);
      if (ok) femu_rtdb_regex_shift_u32s(next.items, next.count, offset);
      uint32_t initial = graph.initial + offset;
      for (size_t k = 0U; ok && k < accepting.count; k++) {
        uint32_t q = accepting.items[k];
        result->states[q].accept = false;
        ok = graph_copy_edges(ctx, result, q, initial);
        if (ok && result->states[q].accept) ok = u32s_push(ctx, &next, q);
      }
      u32s_t swap = accepting;
      accepting = next;
      next = swap;
    }
    graph_free(ctx, &graph);
  }
  result->deterministic = false;
  u32s_free(ctx, &accepting);
  u32s_free(ctx, &next);
  return ok;
}

/* `Automaton::collection_union`: a new initial state with the edges of every item's. */
static bool automaton_union(ctx_t *ctx, const automaton_t *items, size_t count, automaton_t *out) {
  memset(out, 0, sizeof(*out));
  graph_t *result = &out->graph;
  bool ok = graph_init_empty(ctx, result);
  for (size_t i = 0U; ok && i < count; i++) {
    bool empty = false;
    ok = automaton_is_empty(ctx, &items[i], &empty);
    if (femu_rtdb_regex_union_step_action(ok, empty) != 2U) continue;
    graph_t graph;
    ok = word_passes_guard(ctx, &items[i]) && automaton_expand(ctx, &items[i], &graph);
    if (!ok) break;
    uint32_t offset = graph_append(ctx, result, &graph);
    ok = offset != UINT32_MAX && graph_copy_edges(ctx, result, 0U, graph.initial + offset);
    graph_free(ctx, &graph);
  }
  result->deterministic = false;
  return ok;
}

/* `Automaton::optional` and `Automaton::star`: a new initial state that accepts. */
static bool automaton_optional(ctx_t *ctx, const automaton_t *item, bool star, automaton_t *out) {
  memset(out, 0, sizeof(*out));
  graph_t *graph = &out->graph;
  u32s_t accepting = {NULL, 0U, 0U};
  bool ok = word_passes_guard(ctx, item) && automaton_expand(ctx, item, graph);
  bool collect_accepting = false, init_accept = false;
  femu_rtdb_regex_optional_plan(ok, star, &collect_accepting, &init_accept);
  if (collect_accepting) ok = graph_accepting(ctx, graph, &accepting);
  uint32_t initial = ok ? graph_add_state(ctx, graph, init_accept) : UINT32_MAX;
  ok = ok && initial != UINT32_MAX && graph_copy_edges(ctx, graph, initial, graph->initial);
  if (ok) graph->states[initial].accept = true;
  for (size_t k = 0U; ok && k < accepting.count; k++) ok = graph_copy_edges(ctx, graph, accepting.items[k], initial);
  if (ok) graph->initial = initial;
  graph->deterministic = false;
  u32s_free(ctx, &accepting);
  return ok;
}

/* The ends of the edges of `sources` (and unit 0), in order: between two of them no edge starts or stops. */
static bool graph_points(ctx_t *ctx, const graph_t *g, const uint32_t *sources, size_t count, u32s_t *out) {
  out->count = 0U;
  bool ok = u32s_push(ctx, out, 0U);
  for (size_t i = 0U; ok && i < count; i++) {
    const state_t *state = &g->states[sources[i]];
    ok = spend(ctx, (uint64_t)state->count + 1U);
    for (uint32_t e = 0U; ok && e < state->count; e++) {
      ok = u32s_push(ctx, out, state->edges[e].lo);
      uint32_t next_unit = 0U;
      if (ok && femu_rtdb_regex_edge_hi_next(state->edges[e].hi, &next_unit)) ok = u32s_push(ctx, out, next_unit);
    }
  }
  if (ok) u32s_sort_unique(ctx, out);
  return ok;
}

/* The state `unit` leads to from `state`, or UINT32_MAX (the first edge that holds the unit). */
static uint32_t graph_target(const graph_t *g, uint32_t state, uint32_t unit) {
  const state_t *row = &g->states[state];
  return femu_rtdb_regex_edges_target(row->edges, row->count, unit);
}

/* `Automaton::complement`: every word the item does not hold. */
static bool automaton_complement(ctx_t *ctx, const automaton_t *item, automaton_t *out) {
  memset(out, 0, sizeof(*out));
  graph_t *graph = &out->graph;
  u32s_t reachable = {NULL, 0U, 0U}, points = {NULL, 0U, 0U};
  /* (The item is a class's member or a shorthand: never a long word.) */
  bool ok = automaton_expand(ctx, item, graph) && graph_determinize(ctx, graph);
  ok = ok && graph_reachable(ctx, graph, &reachable) &&
       graph_points(ctx, graph, reachable.items, reachable.count, &points);
  size_t old_count = graph->count;
  uint32_t sink = UINT32_MAX;
  size_t gaps = 0U;
  for (size_t i = 0U; ok && i < old_count; i++) {
    /* (The edges added here lead to the sink, which no point of the old edges is taken from.) */
    uint32_t edge_count = graph->states[i].count;
    ok = spend(ctx, (uint64_t)points.count * ((uint64_t)edge_count + 1U));
    for (size_t n = 0U; ok;) {
      uint16_t lo = 0U, hi = 0U;
      n = femu_rtdb_regex_next_gap(graph->states[i].edges, edge_count, points.items, points.count, n, &lo, &hi);
      if (n >= points.count) break;
      if (!femu_rtdb_regex_complement_limit_ok(++gaps)) {
        ok = fail(ctx, F_INCONCLUSIVE);
        break;
      }
      if (sink == UINT32_MAX) {
        if (!femu_rtdb_regex_product_limit_ok(old_count + 1U)) {
          ok = fail(ctx, F_INCONCLUSIVE);
          break;
        }
        sink = graph_add_state(ctx, graph, false);
        ok = sink != UINT32_MAX && graph_add_edge(ctx, graph, sink, 0U, 0xFFFFU, sink);
        if (!ok) break;
      }
      ok = graph_add_edge(ctx, graph, (uint32_t)i, lo, hi, sink);
      n++;
    }
  }
  for (size_t i = 0U; ok && i < graph->count; i++) graph->states[i].accept = !graph->states[i].accept;
  u32s_free(ctx, &reachable);
  u32s_free(ctx, &points);
  return ok && graph_remove_dead(ctx, graph);
}

/* Whether the deterministic `g` holds the word. */
static bool graph_contains(const graph_t *g, const uint16_t *units, size_t count) {
  uint32_t state = g->initial;
  for (size_t i = 0U; i < count; i++) {
    state = graph_target(g, state, units[i]);
    if (state == UINT32_MAX) return false;
  }
  return g->states[state].accept;
}

/* `Automaton::intersection`: the words both hold. */
static bool automaton_intersection(ctx_t *ctx, const automaton_t *a, const automaton_t *b, automaton_t *out) {
  memset(out, 0, sizeof(*out));
  if (!a->singleton && b->singleton) {
    const automaton_t *swap = a;
    a = b;
    b = swap;
  }
  if (a->singleton) {
    bool held = b->singleton ? femu_rtdb_regex_u16_eq(a->units, a->unit_count, b->units, b->unit_count)
                             : graph_contains(&b->graph, a->units, a->unit_count);
    return held ? automaton_set_word(ctx, out, a->units, a->unit_count) : graph_init_empty(ctx, &out->graph);
  }
  const graph_t *left = &a->graph, *right = &b->graph;
  if (!left->deterministic || !right->deterministic) return fail(ctx, F_INCONCLUSIVE);
  walk_t walk;
  memset(&walk, 0, sizeof(walk));
  uint32_t pair[2] = {left->initial, right->initial};
  bool ok = interner_add(ctx, &walk.subsets, pair, 2U) != UINT32_MAX &&
            graph_add_state(ctx, &walk.out, false) != UINT32_MAX;
  for (uint32_t cursor = 0U; ok && cursor < walk.subsets.count; cursor++) {
    size_t len;
    const uint32_t *at = interner_key(&walk.subsets, cursor, &len);
    uint32_t x_state = at[0], y_state = at[1];
    const state_t *x_row = &left->states[x_state], *y_row = &right->states[y_state];
    walk.out.states[cursor].accept = x_row->accept && y_row->accept;
    ok = spend(ctx, (uint64_t)x_row->count * y_row->count + 1U);
    for (uint32_t x = 0U, y = 0U; ok;) {
      uint16_t lo = 0U, hi = 0U;
      uint32_t to_x = 0U, to_y = 0U;
      if (!femu_rtdb_regex_product_next_overlap(x_row->edges, x_row->count, y_row->edges, y_row->count, x, y, &x, &y,
                                                &lo, &hi, &to_x, &to_y)) {
        break;
      }
      pair[0] = to_x;
      pair[1] = to_y;
      uint32_t to = interner_find(&walk.subsets, pair, 2U);
      if (to == UINT32_MAX) {
        if (!femu_rtdb_regex_product_limit_ok((size_t)walk.subsets.count + 1U)) {
          ok = fail(ctx, F_INCONCLUSIVE);
          break;
        }
        to = interner_add(ctx, &walk.subsets, pair, 2U);
        ok = to != UINT32_MAX && graph_add_state(ctx, &walk.out, false) != UINT32_MAX;
      }
      ok = ok && graph_add_edge(ctx, &walk.out, cursor, lo, hi, to);
      femu_rtdb_regex_product_step(x, y, y_row->count, &x, &y);
    }
  }
  interner_free(ctx, &walk.subsets);
  out->graph = walk.out;
  out->graph.initial = 0U;
  out->graph.deterministic = true;
  return ok && graph_remove_dead(ctx, &out->graph);
}

/* --- Counted repeats, without unfolding (`symbolic::bounded`, `minimum::compile`) ---
 *
 * A subset of the unfolded automaton is written as: its kind, the number of pairs, the pairs, and for `{n,}` the
 * states of the unbounded tail (in order). The pairs are (state, the first copy the state is in) in a nullable
 * item, where a state in copy k is in every later copy too, or (copy, state) otherwise. */

enum { KEY_ROOT = 0, KEY_NONE = 1, KEY_NULLABLE = 2, KEY_INDEXED = 3 };
_Static_assert(KEY_NONE == 1 && KEY_NULLABLE == 2 && KEY_INDEXED == 3,
               "femu_rtdb_regex_counted_root_next spells out KEY_* values");

typedef struct {
  const graph_t *child;
  bool unbounded; /* `{min,}`: copies past `min` are the tail */
  uint32_t min;
  uint32_t max;
  uint32_t bound; /* the copies that are told apart: max, or min when unbounded */
  u32s_t next;    /* the key being built */
  u32s_t pairs;   /* its pairs, as uint64 halves: two entries each */
  u32s_t tail;
  u32s_t sources;
  u32s_t points;
} counted_t;

static int compare_pair(const void *a, const void *b) {
  const uint32_t *x = (const uint32_t *)a, *y = (const uint32_t *)b;
  return femu_rtdb_regex_cmp_pair(x[0], x[1], y[0], y[1]);
}

static bool pairs_push(ctx_t *ctx, u32s_t *pairs, uint32_t a, uint32_t b) {
  return u32s_push(ctx, pairs, a) && u32s_push(ctx, pairs, b);
}

/* Sorts the pairs and keeps, of those with the same first half, only the least (`lower`'s map) or, with
 * `whole`, drops only exact repeats. */
static void pairs_settle(ctx_t *ctx, u32s_t *pairs, bool whole) {
  size_t count = pairs->count / 2U;
  ctx_sort(ctx, pairs->items, count, 2U * sizeof(uint32_t), compare_pair);
  pairs->count = femu_rtdb_regex_pairs_dedup(pairs->items, 2U * count, whole);
}

static bool counted_accepts(const counted_t *c, const uint32_t *key, size_t len) {
  const graph_t *child = c->child;
  uint32_t kind = key[0], pair_count = key[1];
  const uint32_t *pairs = key + 2U;
  for (size_t i = 2U + 2U * (size_t)pair_count; i < len; i++) {
    if (child->states[key[i]].accept) return true;
  }
  bool nullable = child->states[child->initial].accept;
  switch (kind) {
    case KEY_ROOT:
      return femu_rtdb_regex_counted_root_accepts(c->min, nullable);
    case KEY_NULLABLE:
      for (uint32_t i = 0U; i < pair_count; i++) {
        if (femu_rtdb_regex_counted_nullable_pair_accepts(pairs[2U * i + 1U], c->bound,
                                                          child->states[pairs[2U * i]].accept)) {
          return true;
        }
      }
      return false;
    case KEY_INDEXED:
      for (uint32_t i = 0U; i < pair_count; i++) {
        uint32_t copy = pairs[2U * i];
        if (!child->states[pairs[2U * i + 1U]].accept) continue;
        if (femu_rtdb_regex_counted_indexed_accepts(c->unbounded, c->min, copy)) return true;
      }
      return false;
    default:
      return false;
  }
}

/* The states whose edges decide where the key goes. */
static bool counted_points(ctx_t *ctx, counted_t *c, const uint32_t *key, size_t len) {
  uint32_t kind = key[0], pair_count = key[1];
  const uint32_t *pairs = key + 2U;
  c->sources.count = 0U;
  bool ok = u32s_push(ctx, &c->sources, c->child->initial);
  for (size_t i = 2U + 2U * (size_t)pair_count; ok && i < len; i++) ok = u32s_push(ctx, &c->sources, key[i]);
  for (uint32_t i = 0U; ok && i < pair_count; i++) {
    uint32_t state = 0U;
    if (femu_rtdb_regex_counted_pair_source(kind, c->bound, pairs[2U * i], pairs[2U * i + 1U], &state)) {
      ok = u32s_push(ctx, &c->sources, state);
    }
  }
  if (ok) u32s_sort_unique(ctx, &c->sources);
  return ok && graph_points(ctx, c->child, c->sources.items, c->sources.count, &c->points);
}

/* The key reached from `key` over `unit`, into c->next (`Subset::next`, `Key::next`). */
static bool counted_next(ctx_t *ctx, counted_t *c, const uint32_t *key, size_t len, uint32_t unit) {
  const graph_t *child = c->child;
  uint32_t kind = key[0], pair_count = key[1];
  const uint32_t *pairs = key + 2U;
  uint32_t start_target = graph_target(child, child->initial, unit);
  uint32_t next_kind = kind;
  bool ok = spend(ctx, len + 1U);
  c->pairs.count = 0U;
  c->tail.count = 0U;
  for (size_t i = 2U + 2U * (size_t)pair_count; ok && i < len; i++) {
    uint32_t to = graph_target(child, key[i], unit);
    if (to != UINT32_MAX) ok = u32s_push(ctx, &c->tail, to);
    if (ok && child->states[key[i]].accept && start_target != UINT32_MAX) ok = u32s_push(ctx, &c->tail, start_target);
  }
  if (kind == KEY_ROOT && c->unbounded) {
    if (ok && start_target != UINT32_MAX) ok = u32s_push(ctx, &c->tail, start_target);
    next_kind = femu_rtdb_regex_counted_root_next(true, c->min, false);
    if (next_kind == KEY_NULLABLE && ok && start_target != UINT32_MAX) {
      /* (A root with a minimum is the root of a nullable item.) */
      ok = pairs_push(ctx, &c->pairs, start_target, 0U);
    }
  } else if (kind == KEY_ROOT) {
    bool nullable = child->states[child->initial].accept;
    next_kind = femu_rtdb_regex_counted_root_next(false, c->min, nullable);
    if (ok && start_target != UINT32_MAX) {
      ok = nullable ? pairs_push(ctx, &c->pairs, start_target, 0U) : pairs_push(ctx, &c->pairs, 0U, start_target);
    }
  } else if (kind == KEY_NULLABLE) {
    uint32_t first_accept = c->bound;
    for (uint32_t i = 0U; ok && i < pair_count; i++) {
      uint32_t q = pairs[2U * i], first = pairs[2U * i + 1U];
      uint32_t to = graph_target(child, q, unit);
      if (to != UINT32_MAX && first < c->bound) ok = pairs_push(ctx, &c->pairs, to, first);
      if (child->states[q].accept && first < first_accept) first_accept = first;
    }
    bool add_pair = false, add_tail = false;
    uint32_t pair_copy = 0U;
    femu_rtdb_regex_counted_nullable_restart(first_accept, c->bound, c->unbounded, start_target, &add_pair, &pair_copy,
                                             &add_tail);
    if (ok && add_pair) ok = pairs_push(ctx, &c->pairs, start_target, pair_copy);
    if (ok && add_tail) ok = u32s_push(ctx, &c->tail, start_target);
    pairs_settle(ctx, &c->pairs, false);
  } else if (kind == KEY_INDEXED) {
    for (uint32_t i = 0U; ok && i < pair_count; i++) {
      uint32_t copy = pairs[2U * i], q = pairs[2U * i + 1U];
      uint32_t to = graph_target(child, q, unit);
      if (to != UINT32_MAX) ok = pairs_push(ctx, &c->pairs, copy, to);
      if (!ok || !child->states[q].accept || start_target == UINT32_MAX) continue;
      uint8_t act = femu_rtdb_regex_counted_copy_action(copy, c->bound, c->unbounded);
      if (act == 1U) {
        ok = pairs_push(ctx, &c->pairs, copy + 1U, start_target);
      } else if (act == 2U) {
        ok = u32s_push(ctx, &c->tail, start_target);
      }
    }
    pairs_settle(ctx, &c->pairs, true);
  }
  if (!ok) return false;
  u32s_sort_unique(ctx, &c->tail);
  c->next.count = 0U;
  ok = u32s_push(ctx, &c->next, next_kind) && u32s_push(ctx, &c->next, (uint32_t)(c->pairs.count / 2U));
  for (size_t i = 0U; ok && i < c->pairs.count; i++) ok = u32s_push(ctx, &c->next, c->pairs.items[i]);
  for (size_t i = 0U; ok && i < c->tail.count; i++) ok = u32s_push(ctx, &c->next, c->tail.items[i]);
  return ok;
}

static bool graph_has_word(const graph_t *child, const u32s_t *reachable) {
  for (size_t i = 0U; i < reachable->count; i++) {
    if (child->states[reachable->items[i]].accept) return true;
  }
  return false;
}

/* The reachable list starts with the initial state. Require a chain ending at an accepting terminal, allowing shorter accepted prefixes.
 * Zero indicates that this scan proved no positive length. The reachability pass already charged these rows. */
static uint32_t graph_chain_width(const graph_t *child, const u32s_t *reachable) {
  size_t last = reachable->count - 1U;
  const state_t *end = &child->states[reachable->items[last]];
  if (!end->accept || end->count != 0U) return 0U;
  for (size_t i = 0U; i < last; i++) {
    const state_t *row = &child->states[reachable->items[i]];
    if (!femu_rtdb_regex_edges_chain_ok(row->edges, row->count, reachable->items[i + 1U])) return 0U;
  }
  return (uint32_t)last;
}

static bool graph_counted_shape(ctx_t *ctx, const graph_t *child, bool *no_word, uint32_t *width) {
  u32s_t reachable = {NULL, 0U, 0U};
  if (!graph_reachable(ctx, child, &reachable)) return false;
  *no_word = !graph_has_word(child, &reachable);
  *width = graph_chain_width(child, &reachable);
  u32s_free(ctx, &reachable);
  return true;
}

/* After the constructor shortcuts, every prefix of a shortest or longest word reaches a distinct subset. A repeated state would let us cut out a loop or repeat it.
 * For a nonnullable child every required copy consumes at least one unit. A bounded chain has a longest word of exactly width * max units, even if nullable.
 * For an unbounded repetition of a nonnullable chain, follow a longest word once per required copy. In counted_next every indexed pair gains at least one in
 * rank (copy * width + depth) per unit. This path gains exactly one, even when shorter prefixes accept. One further unit empties the indexed part.
 * The tail never adds indexed pairs, so these width * min + 2 keys are distinct before minimization (minimum.rs, Prefix::Indexed). */
static bool counted_guard(ctx_t *ctx, bool no_word, bool nullable, bool unbounded, uint32_t width, uint32_t min, uint32_t max) {
  uint64_t subsets = femu_rtdb_rules_regex_finite_subsets(width, min, max, unbounded, nullable);
  return (femu_rtdb_regex_counted_exceeds_guard(no_word, nullable, unbounded, width, min, max) || guard_exceeded(subsets))
             ? fail(ctx, F_RESOURCE)
             : true;
}

/* `item{min,max}` (or `item{min,}` when `unbounded`), minimized. `child` is the item's graph, taken over. */
static bool automaton_counted(ctx_t *ctx, graph_t *child, bool unbounded, uint32_t min, uint32_t max,
                              automaton_t *out) {
  memset(out, 0, sizeof(*out));
  if (!child->deterministic) return fail(ctx, F_INCONCLUSIVE);
  bool no_word;
  uint32_t width;
  if (!graph_counted_shape(ctx, child, &no_word, &width)) return false;
  uint8_t shortcut = femu_rtdb_regex_counted_shortcut(unbounded, min, max, no_word);
  if (shortcut == 1U) return graph_init_empty(ctx, &out->graph);
  if (shortcut == 2U) return automaton_set_word(ctx, out, NULL, 0U);
  if (shortcut == 3U) {
    out->graph = *child;
    memset(child, 0, sizeof(*child));
    return graph_minimize(ctx, &out->graph);
  }
  if (!counted_guard(ctx, no_word, child->states[child->initial].accept, unbounded, width, min, max)) return false;
  if (femu_rtdb_regex_plus_runs_eligible(unbounded, min, child->count)) {
    if (!spend(ctx, child->count + child->edge_count)) return false;
    uint32_t starts[RUN_ROWS + 1U];
    size_t runs = graph_run_starts(child, starts);
    if (runs != 0U && graph_run_labels_disjoint(child, starts, runs)) {
      out->graph = *child;
      memset(child, 0, sizeof(*child));
      return graph_determinize_runs(ctx, &out->graph, starts, runs, true) && graph_refine(ctx, &out->graph);
    }
  }
  counted_t c;
  memset(&c, 0, sizeof(c));
  c.child = child;
  c.unbounded = unbounded;
  c.min = min;
  c.max = max;
  c.bound = unbounded ? min : max;
  walk_t walk;
  memset(&walk, 0, sizeof(walk));
  uint32_t first[4] = {0U, 0U, 0U, 0U};
  size_t first_len = femu_rtdb_regex_counted_init_key(min, child->states[child->initial].accept, child->initial, first);
  u32s_t current = {NULL, 0U, 0U};
  bool ok = walk_subset(ctx, &walk, first, first_len) != UINT32_MAX;
  for (uint32_t cursor = 0U; ok && cursor < walk.subsets.count; cursor++) {
    ok = guard(ctx, (uint64_t)cursor + 1U);
    if (!ok) break;
    /* (A copy: the set's pool moves as keys are added.) */
    size_t len;
    const uint32_t *stored = interner_key(&walk.subsets, cursor, &len);
    current.count = 0U;
    ok = reserve(ctx, &current.items, &current.cap, len, sizeof(uint32_t));
    if (!ok) break;
    memcpy(current.items, stored, len * sizeof(uint32_t));
    walk.out.states[cursor].accept = counted_accepts(&c, current.items, len);
    ok = counted_points(ctx, &c, current.items, len);
    for (size_t i = 0U; ok && i < c.points.count; i++) {
      uint32_t lo = c.points.items[i];
      ok = counted_next(ctx, &c, current.items, len, lo);
      uint32_t to = ok ? walk_subset(ctx, &walk, c.next.items, c.next.count) : UINT32_MAX;
      uint32_t hi = femu_rtdb_regex_interval_hi(i, c.points.count, i + 1U < c.points.count ? c.points.items[i + 1U] : 0U);
      ok = ok && to != UINT32_MAX && walk_edge(ctx, &walk, cursor, lo, hi, to);
    }
  }
  u32s_free(ctx, &current);
  u32s_free(ctx, &c.next);
  u32s_free(ctx, &c.pairs);
  u32s_free(ctx, &c.tail);
  u32s_free(ctx, &c.sources);
  u32s_free(ctx, &c.points);
  interner_free(ctx, &walk.subsets);
  out->graph = walk.out;
  out->graph.initial = 0U;
  out->graph.deterministic = true;
  return ok && graph_minimize(ctx, &out->graph);
}

/* --- The literal as a tree (`reader.rs`) --- */

typedef enum {
  A_EMPTY,
  A_ANY,
  A_LITERAL,
  A_STRING,
  A_RANGE,
  A_UNION,
  A_CONCAT,
  A_INTERSECTION,
  A_COMPLEMENT,
  A_OPTIONAL,
  A_STAR,
  A_MINIMUM,
  A_BOUNDED
} ast_kind_t;
_Static_assert(A_LITERAL == 2 && A_STRING == 3, "femu_rtdb_regex_ast_is_simple spells out A_LITERAL and A_STRING");

typedef femu_rtdb_regex_ast_t ast_t;

typedef struct {
  uint32_t frame_start;  /* where the frame's branches start on the stack */
  uint32_t concat_start; /* where the items of the branch being read start */
} frame_t;

typedef struct {
  ctx_t *ctx;
  const uint16_t *units;
  size_t count;
  size_t at;
  bool ignore_case;
  bool strict;
  ast_t *nodes;
  size_t node_count;
  size_t node_cap;
  uint16_t *pool;
  size_t pool_len;
  size_t pool_cap;
  u32s_t stack;
  frame_t *frames;
  size_t frame_count;
  size_t frame_cap;
} reader_t;

#define NO_NODE UINT32_MAX

static uint32_t ast_new(reader_t *r, ast_kind_t kind, uint32_t a, uint32_t b) {
  if (!femu_rtdb_regex_ast_can_alloc(r->node_count)) {
    fail(r->ctx, F_ALLOCATION);
    return NO_NODE;
  }
  if (!reserve(r->ctx, &r->nodes, &r->node_cap, r->node_count + 1U, sizeof(ast_t))) return NO_NODE;
  ast_t *node = &r->nodes[r->node_count];
  memset(node, 0, sizeof(*node));
  node->kind = (uint8_t)kind;
  node->a = a;
  node->b = b;
  return (uint32_t)r->node_count++;
}

static uint32_t ast_literal(reader_t *r, uint16_t unit) {
  uint32_t node = ast_new(r, A_LITERAL, 0U, 0U);
  if (node != NO_NODE) femu_rtdb_regex_ast_init_literal(r->nodes, r->node_count, node, unit);
  return node;
}

static uint32_t ast_range(reader_t *r, uint16_t lo, uint16_t hi) {
  uint32_t node = ast_new(r, A_RANGE, 0U, 0U);
  if (node != NO_NODE) femu_rtdb_regex_ast_init_range(r->nodes, r->node_count, node, lo, hi);
  return node;
}

/* A node of two children, NO_NODE when either is. */
static uint32_t ast_pair(reader_t *r, ast_kind_t kind, uint32_t a, uint32_t b) {
  return a == NO_NODE || b == NO_NODE ? NO_NODE : ast_new(r, kind, a, b);
}

static uint32_t ast_one(reader_t *r, ast_kind_t kind, uint32_t a) {
  return a == NO_NODE ? NO_NODE : ast_new(r, kind, a, NO_NODE);
}

static bool java_alphabetic(uint16_t unit) {
  return femu_rtdb_unit_pair_find(kFemuRtdbRulesJavaAlphabetic,
                                  sizeof(kFemuRtdbRulesJavaAlphabetic) / sizeof(kFemuRtdbRulesJavaAlphabetic[0]), unit);
}

/* The last unit of the run of units that are all alphabetic or all not, the run `unit` is in. */
static uint32_t java_alphabetic_run_end(uint16_t unit) {
  return femu_rtdb_unit_run_end(kFemuRtdbRulesJavaAlphabetic,
                                sizeof(kFemuRtdbRulesJavaAlphabetic) / sizeof(kFemuRtdbRulesJavaAlphabetic[0]), unit);
}

static uint16_t java_lower(uint16_t unit) {
  return femu_rtdb_unit_mapped(kFemuRtdbRulesJavaLower,
                               sizeof(kFemuRtdbRulesJavaLower) / sizeof(kFemuRtdbRulesJavaLower[0]), unit);
}

static uint16_t java_upper(uint16_t unit) {
  return femu_rtdb_unit_mapped(kFemuRtdbRulesJavaUpper,
                               sizeof(kFemuRtdbRulesJavaUpper) / sizeof(kFemuRtdbRulesJavaUpper[0]), unit);
}

/* A character of the literal: with `i`, a letter is its lower and its upper case (`Ast::ascii_char`). */
static uint32_t mode_char(reader_t *r, uint16_t unit) {
  if (r->ignore_case && java_alphabetic(unit)) {
    return ast_pair(r, A_UNION, ast_literal(r, java_lower(unit)), ast_literal(r, java_upper(unit)));
  }
  return ast_literal(r, unit);
}

/* A range of a class: with `i`, the runs of letters in it mapped to both cases, each run from the range's first
 * unit, as the official emulator builds it (`Ast::ascii_range`). */
static uint32_t mode_range(reader_t *r, uint16_t lo, uint16_t hi) {
  if (!r->ignore_case) return ast_range(r, lo, hi);
  /* (The official emulator's loop over the units never ends there.) */
  if (hi == 0xFFFFU) {
    fail(r->ctx, F_NONTERMINATING);
    return NO_NODE;
  }
  /* The official emulator walks every unit of the range and closes a part where alphabetic and other units meet,
   * each part starting at `lo` (as it does). The walk here goes from one such meeting to the next through the
   * table, so a wide range costs its parts and not its units (2,000 classes of U+00C0 to U+FFFE took 3.5 s). */
  uint32_t result = ast_new(r, A_EMPTY, NO_NODE, NO_NODE);
  bool alphabetic = java_alphabetic(lo);
  uint32_t unit = lo;
  /* (A range written backwards has no unit, and the walk no part.) */
  while (result != NO_NODE && lo <= hi) {
    uint32_t run = java_alphabetic_run_end((uint16_t)unit);
    uint32_t change = run + 1U;
    uint16_t end = femu_rtdb_regex_mode_range_end(run, hi);
    if (!spend(r->ctx, 1U)) return NO_NODE;
    uint32_t part = alphabetic ? ast_pair(r, A_UNION, ast_range(r, java_lower(lo), java_lower(end)),
                                          ast_range(r, java_upper(lo), java_upper(end)))
                               : ast_range(r, lo, end);
    result = ast_pair(r, A_UNION, result, part);
    if (end == hi) break;
    alphabetic = !alphabetic;
    unit = change;
  }
  return result;
}

static bool pool_push_node(reader_t *r, uint32_t node) {
  const ast_t *from = &r->nodes[node];
  size_t count = from->kind == A_LITERAL ? 1U : from->b;
  if (!reserve(r->ctx, &r->pool, &r->pool_cap, r->pool_len + count + 1U, sizeof(uint16_t))) return false;
  if (from->kind == A_LITERAL) {
    r->pool[r->pool_len++] = from->lo;
  } else {
    memmove(r->pool + r->pool_len, r->pool + from->a, count * sizeof(uint16_t));
    r->pool_len += count;
  }
  return true;
}

/* The units of two simple nodes as one string (`string_join`). */
static uint32_t string_join(reader_t *r, uint32_t a, uint32_t b) {
  if (a == NO_NODE || b == NO_NODE) return NO_NODE;
  if (!femu_rtdb_regex_pool_can_join(r->pool_len)) {
    fail(r->ctx, F_ALLOCATION);
    return NO_NODE;
  }
  if (r->nodes[a].kind == A_STRING && r->nodes[b].kind == A_STRING &&
      strings_adjacent_at_end(r->nodes[a].a, r->nodes[a].b, r->nodes[b].a, r->nodes[b].b, r->pool_len)) {
    /* The right string follows the left one at the end of the pool (a group's string read after the run before
     * it): the left one takes it in place. Copying the left string here made `/aaaa(bc)(bc)…/` quadratic. */
    r->nodes[a].b += r->nodes[b].b;
    return a;
  }
  if (r->nodes[a].kind == A_STRING && femu_rtdb_regex_string_ends_pool(r->nodes[a].a, r->nodes[a].b, r->pool_len)) {
    /* The left string ends the pool: it grows in place. */
    size_t before = r->pool_len;
    if (!pool_push_node(r, b)) return NO_NODE;
    r->nodes[a].b += (uint32_t)(r->pool_len - before);
    return a;
  }
  size_t start = r->pool_len;
  if (!pool_push_node(r, a) || !pool_push_node(r, b)) return NO_NODE;
  uint32_t node = ast_new(r, A_STRING, (uint32_t)start, (uint32_t)(r->pool_len - start));
  return node;
}

/* `concat` of reader.rs: two nodes in a row, strings joined across the edge of a concatenation. */
static uint32_t ast_concat(reader_t *r, uint32_t a, uint32_t b) {
  if (a == NO_NODE || b == NO_NODE) return NO_NODE;
  uint8_t a_kind = r->nodes[a].kind;
  uint8_t b_kind = r->nodes[b].kind;
  uint8_t a_b_kind = a_kind == A_CONCAT ? r->nodes[r->nodes[a].b].kind : 0U;
  uint8_t b_a_kind = b_kind == A_CONCAT ? r->nodes[r->nodes[b].a].kind : 0U;
  uint8_t action = femu_rtdb_regex_ast_concat_action(a_kind, a_b_kind, b_kind, b_a_kind);
  if (action == 0U) return string_join(r, a, b);
  if (action == 1U) {
    uint32_t joined = string_join(r, r->nodes[a].b, b);
    if (joined == NO_NODE) return NO_NODE;
    r->nodes[a].b = joined;
    return a;
  }
  if (action == 2U) {
    uint32_t joined = string_join(r, a, r->nodes[b].a);
    if (joined == NO_NODE) return NO_NODE;
    r->nodes[b].a = joined;
    return b;
  }
  return ast_new(r, A_CONCAT, a, b);
}

static bool peek_is(const reader_t *r, uint16_t unit) {
  return femu_rtdb_regex_peek_is(r->units, r->count, r->at, unit);
}

static bool take(reader_t *r, uint16_t unit) {
  return femu_rtdb_regex_take_unit(r->units, r->count, r->at, unit, &r->at);
}

/* The next unit, or a syntax failure at the end (`*ok` false). */
static uint16_t next_unit(reader_t *r, bool *ok) {
  uint16_t unit = 0U;
  if (!femu_rtdb_regex_next_unit(r->units, r->count, r->at, &unit, &r->at)) {
    *ok = fail(r->ctx, F_SYNTAX);
    return 0U;
  }
  return unit;
}

/* The repeat operators after `tree`. */
static uint32_t read_repeat(reader_t *r, uint32_t tree) {
  while (tree != NO_NODE) {
    uint8_t kind = 0U;
    uint32_t min = 0U, max = 0U;
    size_t end = r->at;
    uint8_t status = femu_rtdb_regex_parse_repeat(r->units, r->count, r->at, r->strict, &kind, &min, &max, &end);
    if (status == 0U) break;
    r->at = end;
    if (status == 2U) {
      fail(r->ctx, F_SYNTAX);
      return NO_NODE;
    }
    if (kind == 1U) {
      tree = ast_one(r, A_OPTIONAL, tree);
    } else if (kind == 2U) {
      tree = ast_one(r, A_STAR, tree);
    } else if (kind == 3U) {
      tree = ast_one(r, A_MINIMUM, tree);
      if (tree != NO_NODE) r->nodes[tree].min = min;
    } else {
      tree = ast_one(r, A_BOUNDED, tree);
      if (tree != NO_NODE) {
        r->nodes[tree].min = min;
        r->nodes[tree].max = max;
      }
    }
  }
  return tree;
}

/* `\d`, `\w` and their complements at the reader's place; `*found` false when the escape is none of them. */
static uint32_t read_shorthand(reader_t *r, bool *found) {
  *found = false;
  if (r->at >= r->count) return NO_NODE;
  uint8_t kind = femu_rtdb_regex_shorthand_kind(r->units[r->at]);
  if (kind == 0U) return NO_NODE;
  if (kind == 5U) {
    /* (The shape check refuses the class of spaces before this.) */
    *found = true;
    fail(r->ctx, F_SYNTAX);
    return NO_NODE;
  }
  uint32_t tree;
  if (kind == 1U || kind == 2U) {
    tree = ast_range(r, '0', '9');
  } else {
    tree = ast_pair(r, A_UNION, ast_pair(r, A_UNION, ast_range(r, '0', '9'), ast_range(r, 'a', 'z')),
                    ast_pair(r, A_UNION, ast_range(r, 'A', 'Z'), ast_literal(r, '_')));
  }
  *found = true;
  r->at++;
  return kind == 2U || kind == 4U ? ast_one(r, A_COMPLEMENT, tree) : tree;
}

static uint16_t read_escaped_char(reader_t *r, bool *ok) {
  (void)take(r, '\\');
  return next_unit(r, ok);
}

static uint32_t read_class_member(reader_t *r) {
  bool ok = true;
  if (take(r, '\\')) {
    bool found;
    uint32_t tree = read_shorthand(r, &found);
    if (found) return tree;
  }
  uint16_t first = read_escaped_char(r, &ok);
  if (!ok) return NO_NODE;
  if (!take(r, '-')) return mode_char(r, first);
  if (peek_is(r, ']')) return ast_pair(r, A_UNION, mode_char(r, first), mode_char(r, '-'));
  uint16_t last = read_escaped_char(r, &ok);
  if (ok && femu_rtdb_regex_class_range_bad(r->strict, r->ignore_case, first, last)) {
    fail(r->ctx, F_SYNTAX);
    return NO_NODE;
  }
  return ok ? mode_range(r, first, last) : NO_NODE;
}

static uint32_t read_class(reader_t *r) {
  bool negate = take(r, '^');
  uint32_t tree = read_class_member(r);
  while (tree != NO_NODE && femu_rtdb_regex_class_step(r->units, r->count, r->at) == 2U) {
    tree = ast_pair(r, A_UNION, tree, read_class_member(r));
  }
  if (tree == NO_NODE) return NO_NODE;
  if (!take(r, ']')) {
    fail(r->ctx, F_SYNTAX);
    return NO_NODE;
  }
  if (!negate) return tree;
  return ast_pair(r, A_INTERSECTION, ast_new(r, A_ANY, NO_NODE, NO_NODE), ast_one(r, A_COMPLEMENT, tree));
}

static uint32_t read_atom(reader_t *r) {
  uint8_t cls = femu_rtdb_regex_classify_atom(r->units, r->count, r->at, r->strict);
  if (cls == 0U) {
    fail(r->ctx, F_SYNTAX);
    return NO_NODE;
  }
  if (cls == 1U) {
    r->at++;
    return ast_new(r, A_ANY, NO_NODE, NO_NODE);
  }
  if (cls == 2U) {
    r->at++;
    return read_class(r);
  }
  if (cls == 3U) {
    r->at++;
    bool found;
    uint32_t tree = read_shorthand(r, &found);
    if (found) return tree;
    bool ok = true;
    uint16_t unit = next_unit(r, &ok);
    return ok ? mode_char(r, unit) : NO_NODE;
  }
  uint16_t unit = r->units[r->at++];
  return mode_char(r, unit);
}

/* Adds an item to the branch being read, joined to the item before it when both are simple (`Frame::push`). */
static bool frame_push(reader_t *r, frame_t *frame, uint32_t tree) {
  if (r->stack.count > frame->concat_start &&
      femu_rtdb_regex_frame_can_join(r->stack.count, frame->concat_start, r->nodes, r->node_count,
                                     r->stack.items[r->stack.count - 1U], tree)) {
    uint32_t joined = string_join(r, r->stack.items[r->stack.count - 1U], tree);
    if (joined == NO_NODE) return false;
    r->stack.items[r->stack.count - 1U] = joined;
    return true;
  }
  return u32s_push(r->ctx, &r->stack, tree);
}

/* Ends the branch being read: its items become one tree, folded from the right (`Frame::branch`). */
static bool frame_branch(reader_t *r, frame_t *frame) {
  uint32_t tree = 0U;
  (void)femu_rtdb_regex_stack_pop(r->stack.items, r->stack.count, 0U, &tree, &r->stack.count);
  uint32_t lhs = 0U;
  while (femu_rtdb_regex_stack_pop(r->stack.items, r->stack.count, frame->concat_start, &lhs, &r->stack.count)) {
    tree = ast_concat(r, lhs, tree);
    if (tree == NO_NODE) return false;
  }
  if (!u32s_push(r->ctx, &r->stack, tree)) return false;
  frame->concat_start = (uint32_t)r->stack.count;
  return true;
}

/* Ends the frame: the union of its branches, folded from the right (`Frame::finish`). */
static uint32_t frame_finish(reader_t *r, frame_t *frame) {
  if (!frame_branch(r, frame)) return NO_NODE;
  uint32_t tree = 0U;
  (void)femu_rtdb_regex_stack_pop(r->stack.items, r->stack.count, 0U, &tree, &r->stack.count);
  uint32_t lhs = 0U;
  while (femu_rtdb_regex_stack_pop(r->stack.items, r->stack.count, frame->frame_start, &lhs, &r->stack.count)) {
    tree = ast_new(r, A_UNION, lhs, tree);
    if (tree == NO_NODE) return NO_NODE;
  }
  return tree;
}

/* The whole literal (`Reader::expression`), with a stack of open groups instead of recursion. */
static uint32_t read_expression(reader_t *r) {
  frame_t frame = {0U, 0U};
  for (;;) {
    uint32_t tree;
    if (take(r, '(')) {
      if (take(r, ')')) {
        tree = ast_new(r, A_STRING, 0U, 0U);
      } else {
        if (!reserve(r->ctx, &r->frames, &r->frame_cap, r->frame_count + 1U, sizeof(frame_t))) return NO_NODE;
        r->frames[r->frame_count++] = frame;
        frame.frame_start = (uint32_t)r->stack.count;
        frame.concat_start = (uint32_t)r->stack.count;
        continue;
      }
    } else {
      tree = read_atom(r);
    }
    for (;;) {
      tree = read_repeat(r, tree);
      if (tree == NO_NODE || !frame_push(r, &frame, tree)) return NO_NODE;
      if (take(r, '|')) {
        if (!frame_branch(r, &frame)) return NO_NODE;
        break;
      }
      if (!femu_rtdb_regex_expr_stops(r->units, r->count, r->at)) break;
      tree = frame_finish(r, &frame);
      if (tree == NO_NODE) return NO_NODE;
      if (r->frame_count == 0U) return tree;
      if (!take(r, ')')) {
        fail(r->ctx, F_SYNTAX);
        return NO_NODE;
      }
      frame = r->frames[--r->frame_count];
    }
  }
}

/* --- The tree as an automaton (`Ast::compile`) --- */

typedef femu_rtdb_regex_task_t task_t;

/* The leaves of a run of nested unions (or concatenations) below `node`, left to right. */
static bool ast_leaves(reader_t *r, uint32_t node, u32s_t *pending, u32s_t *out) {
  uint8_t kind = r->nodes[node].kind;
  pending->count = 0U;
  out->count = 0U;
  bool ok = u32s_push(r->ctx, pending, node);
  uint32_t at = 0U;
  while (ok && femu_rtdb_regex_stack_pop(pending->items, pending->count, 0U, &at, &pending->count)) {
    uint32_t first = 0U, second = 0U;
    if (femu_rtdb_regex_ast_leaf_step(r->nodes, r->node_count, at, kind, &first, &second)) {
      ok = u32s_push(r->ctx, pending, first) && u32s_push(r->ctx, pending, second);
    } else {
      ok = u32s_push(r->ctx, out, first);
    }
  }
  return ok;
}

/* The final graph is minimized. Missing transitions reject the word.
 * Resource exhaustion is an evaluation error even under negation. */
static bool accepts(ctx_t *ctx, const automaton_t *a, const uint16_t *word, size_t n, bool *result) {
  *result = false;
  if (a->singleton) {
    if (!spend(ctx, n)) return false;
    *result = femu_rtdb_regex_u16_eq(a->units, a->unit_count, word, n);
    return true;
  }
  const graph_t *g = &a->graph;
  uint32_t at = g->initial;
  for (size_t i = 0; i < n; i++) {
    if (at >= g->count) return fail(ctx, F_INCONCLUSIVE);
    const state_t *state = &g->states[at];
    if (!spend(ctx, (uint64_t)state->count + 1U)) return false;
    uint32_t next_state = femu_rtdb_regex_edges_target(state->edges, state->count, word[i]);
    if (next_state == UINT32_MAX) return true;
    at = next_state;
  }
  if (at >= g->count) return fail(ctx, F_INCONCLUSIVE);
  *result = g->states[at].accept;
  return true;
}

static bool compile(reader_t *r, uint32_t root, const uint16_t *word, size_t n, bool *result) {
  ctx_t *ctx = r->ctx;
  task_t *tasks = NULL;
  size_t task_count = 0U, task_cap = 0U;
  automaton_t *values = NULL;
  size_t value_count = 0U, value_cap = 0U;
  u32s_t pending = {NULL, 0U, 0U}, leaves = {NULL, 0U, 0U};
  bool ok = reserve(ctx, &tasks, &task_cap, 1U, sizeof(task_t));
  if (ok) tasks[task_count++] = (task_t){root, UINT32_MAX};
  while (ok && task_count > 0U) {
    task_t task = tasks[--task_count];
    const ast_t node = r->nodes[task.node];
    if (task.count == UINT32_MAX) {
      leaves.count = 0U;
      uint8_t arity = femu_rtdb_regex_ast_arity(node.kind);
      if (arity == 3U) {
        ok = ast_leaves(r, task.node, &pending, &leaves);
      } else if (arity == 2U) {
        ok = u32s_push(ctx, &leaves, node.a) && u32s_push(ctx, &leaves, node.b);
      } else if (arity == 1U) {
        ok = u32s_push(ctx, &leaves, node.a);
      }
      ok = ok && spend(ctx, (uint64_t)leaves.count + 1U) &&
           reserve(ctx, &tasks, &task_cap, task_count + leaves.count + 1U, sizeof(task_t));
      if (!ok) break;
      task_count = femu_rtdb_regex_push_compile_tasks(tasks, task_cap, task_count, task.node, leaves.items, leaves.count);
      continue;
    }
    /* A leaf reached before the first value has no children, and C11 leaves NULL + 0 undefined. */
    automaton_t *children = task.count == 0U ? values : values + (value_count - task.count);
    automaton_t value;
    memset(&value, 0, sizeof(value));
    bool minimized = false;
    switch ((ast_kind_t)node.kind) {
      case A_EMPTY:
        ok = graph_init_empty(ctx, &value.graph);
        break;
      case A_ANY:
        ok = automaton_set_range(ctx, &value, 0U, 0xFFFFU);
        break;
      case A_LITERAL:
        ok = automaton_set_word(ctx, &value, &node.lo, 1U);
        break;
      case A_STRING:
        /* The pool is NULL until a string enters it, so an empty string must not offset it. */
        ok = automaton_set_word(ctx, &value, node.b == 0U ? NULL : r->pool + node.a, node.b);
        break;
      case A_RANGE:
        ok = automaton_set_range(ctx, &value, node.lo, node.hi);
        break;
      case A_UNION:
        ok = automaton_union(ctx, children, task.count, &value);
        break;
      case A_CONCAT:
        ok = automaton_concat(ctx, children, task.count, &value);
        break;
      case A_INTERSECTION:
        ok = automaton_intersection(ctx, &children[0], &children[1], &value);
        break;
      case A_COMPLEMENT:
        ok = automaton_complement(ctx, &children[0], &value);
        break;
      case A_OPTIONAL:
      case A_STAR:
        ok = automaton_optional(ctx, &children[0], node.kind == A_STAR, &value);
        break;
      case A_MINIMUM:
      case A_BOUNDED: {
        /* (A word is not unfolded: its chain is as long as the word, which nothing bounds but the file.) */
        graph_t child;
        ok = automaton_expand(ctx, &children[0], &child) &&
             automaton_counted(ctx, &child, node.kind == A_MINIMUM, node.min, node.max, &value);
        if (ok || !failed(ctx)) graph_free(ctx, &child);
        minimized = true;
        break;
      }
    }
    if (ok && !minimized && !value.singleton) ok = graph_minimize(ctx, &value.graph);
    for (uint32_t i = 0U; i < task.count; i++) automaton_free(ctx, &children[i]);
    value_count -= task.count;
    ok = ok && reserve(ctx, &values, &value_cap, value_count + 1U, sizeof(automaton_t));
    if (ok) values[value_count++] = value;
  }
  /* (Whatever is left is freed with the check.) */
  if (ok && result) {
    if (value_count != 1U) return fail(ctx, F_INCONCLUSIVE);
    ok = accepts(ctx, values, word, n, result);
  }
  return ok && !failed(ctx);
}

/* --- The entry --- */

static const char *failure_text(failure_t failure) {
  switch (failure) {
    case F_RESOURCE:
      return "Illegal regular expression, could not determinize efficiently";
    case F_NONTERMINATING:
      return "Could not check regular expression: case-insensitive range ends at U+FFFF";
    case F_INCONCLUSIVE:
      return "Could not check regular expression: admission invariant failed";
    case F_SYNTAX:
      return "Could not check regular expression: admission grammar disagrees with the literal parser";
    case F_UNDECIDED:
      return FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT;
    case F_OK:
    case F_ALLOCATION:
      break;
  }
  return NULL;
}

static const char *regex_run(const uint32_t *pattern, size_t len, bool ignore_case, bool strict, bool *oom,
                             const uint16_t *word, size_t n, bool *result, uint64_t *work) {
  *oom = false;
  ctx_t ctx;
  memset(&ctx, 0, sizeof(ctx));
  /* A pattern that does not start with `^` may start anywhere, and one that does not end with `$` may end
   * anywhere: the official emulator writes `.*` there before it reads the pattern. */
  reader_t reader;
  memset(&reader, 0, sizeof(reader));
  reader.ctx = &ctx;
  reader.ignore_case = ignore_case;
  reader.strict = strict;
  uint16_t *units = NULL;
  if (femu_rtdb_regex_units_buf_fits((uint64_t)len, (uint64_t)SIZE_MAX)) {
    units = (uint16_t *)ctx_realloc(&ctx, NULL, (2U * len + 8U) * sizeof(uint16_t));
  } else {
    fail(&ctx, F_ALLOCATION);
  }
  if (units != NULL) {
    size_t count = femu_rtdb_regex_encode_pattern(pattern, len, units, 2U * len + 8U);
    reader.units = units;
    reader.count = count;
    /* (No unit at all is the empty word, which is no automaton to determinize.) */
    if (count > 0U) {
      uint32_t root = read_expression(&reader);
      if (root != NO_NODE && !failed(&ctx) && reader.at != reader.count) fail(&ctx, F_SYNTAX);
      if (failed(&ctx) || root == NO_NODE || !compile(&reader, root, word, n, result)) fail(&ctx, F_INCONCLUSIVE);
    } else if (result) {
      *result = n == 0U;
    }
  }
  failure_t failure = ctx.failure;
  /* (A literal stops at the first step past the bound, so the sum stays at or below it.) */
  if (work) *work = ctx.work;
  else t_load_work = femu_rtdb_regex_sat_add_work(t_load_work, ctx.work, g_max_work);
  if (t_load_work > g_peak_work) g_peak_work = t_load_work;
  ctx_release(&ctx);
  if (failure == F_ALLOCATION) *oom = true;
  return failure_text(failure);
}

const char *femu_rtdb_rules_regex_admit(const uint32_t *pattern, size_t len, bool ignore_case, bool *oom) {
  return regex_run(pattern, len, ignore_case, false, oom, NULL, 0U, NULL, NULL);
}

bool femu_rtdb_rules_regex_match(const uint32_t *pattern, size_t len, bool ignore_case, bool strict,
                                 const uint16_t *word, size_t n, bool *result, uint64_t *work) {
  uint64_t saved = t_load_work;
  t_load_work = 0;
  bool oom;
  const char *error = regex_run(pattern, len, ignore_case, strict, &oom, word, n, result, work);
  t_load_work = saved;
  return !oom && !error;
}

#endif
