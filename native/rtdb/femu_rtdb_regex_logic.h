#ifndef FEMU_RTDB_REGEX_LOGIC_H
#define FEMU_RTDB_REGEX_LOGIC_H
/* Proved automata, counted-repeat, AST, reader, and pattern-encoding decisions for femu_rtdb_rules_regex.c. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Whether a two-state automaton is an optional single-range automaton (optional_range). */
static inline bool femu_rtdb_regex_is_optional_range(bool singleton, bool deterministic, size_t count, uint32_t initial,
                                                     bool first_accept, uint32_t first_count, bool last_accept,
                                                     uint32_t last_count, uint32_t edge_to, uint16_t edge_lo,
                                                     uint16_t edge_hi)
  _ensures(return == (!singleton && deterministic && count == 2 && initial < 2 && first_accept && last_accept &&
                      first_count == 1 && last_count == 0 && edge_to == 1 - initial && edge_lo <= edge_hi))
{
  if (singleton || !deterministic || count != 2U || initial >= 2U) return false;
  uint32_t terminal = 1U - initial;
  if (!first_accept || !last_accept || first_count != 1U || last_count != 0U) return false;
  return edge_to == terminal && edge_lo <= edge_hi;
}

/* Packs a [lo, hi] UTF-16 range into a signature word: lo * 65536 + hi (graph_refine). */
static inline uint32_t femu_rtdb_regex_sig_pack(uint16_t lo, uint16_t hi)
  _ensures((_specint)return == (_specint)lo * 65536 + (_specint)hi)
{
  return (uint32_t)lo * 65536U + (uint32_t)hi;
}

/* Early shortcut for automaton_counted: 0 = run symbolic walk, 1 = empty graph, 2 = empty word, 3 = minimize child. */
static inline uint8_t femu_rtdb_regex_counted_shortcut(bool unbounded, uint32_t min, uint32_t max, bool no_word)
  _ensures(return <= 3)
  _ensures(unbounded ==> return == ((min > 0 && no_word) ? 1 : 0))
  _ensures(!unbounded ==>
           return == (min > max ? 1 : max == 0 ? 2 : (min == 1 && max == 1) ? 3 : (min > 1 && min == max && no_word) ? 1 : 0))
{
  if (unbounded) {
    if (min > 0U && no_word) return 1U;
    return 0U;
  }
  if (min > max) return 1U;
  if (max == 0U) return 2U;
  if (min == 1U && max == 1U) return 3U;
  if (min > 1U && min == max && no_word) return 1U;
  return 0U;
}

/* Builds the initial counted-repeat subset key into `first[0..4)` and returns its length (2 or 4) (automaton_counted). */
static inline size_t femu_rtdb_regex_counted_init_key(uint32_t min, bool nullable, uint32_t initial,
                                                      _array uint32_t *first)
  _requires(first._length == 4)
  _ensures(first._length == 4)
  _ensures((min == 0 || nullable) ==> (return == 2 && first[0] == 0 && first[1] == 0))
  _ensures((min != 0 && !nullable) ==> (return == 4 && first[0] == 3 && first[1] == 1 && first[2] == 0 && first[3] == initial))
{
  if (min == 0U || nullable) {
    first[0] = 0U;
    first[1] = 0U;
    return 2U;
  }
  first[0] = 3U;
  first[1] = 1U;
  first[2] = 0U;
  first[3] = initial;
  return 4U;
}

/* Whether KEY_ROOT accepts (counted_accepts). */
static inline bool femu_rtdb_regex_counted_root_accepts(uint32_t min, bool nullable)
  _ensures(return == (min == 0 || nullable))
{
  return min == 0U || nullable;
}

/* Whether an accepting state at `copy` in KEY_INDEXED accepts the counted repeat (counted_accepts). */
static inline bool femu_rtdb_regex_counted_indexed_accepts(bool unbounded, uint32_t min, uint32_t copy)
  _requires(copy < 4294967295)
  _ensures(return == (unbounded ? ((_specint)copy + 1 == (_specint)min) : (min == 0 || (_specint)copy + 1 >= (_specint)min)))
{
  if (unbounded) return copy + 1U == min;
  return min == 0U || copy >= min - 1U;
}

/* Next key kind from KEY_ROOT: 1 = KEY_NONE, 2 = KEY_NULLABLE, 3 = KEY_INDEXED (counted_next). */
static inline uint32_t femu_rtdb_regex_counted_root_next(bool unbounded, uint32_t min, bool nullable)
  _ensures(unbounded ==> return == (min == 0 ? 1 : 2))
  _ensures(!unbounded ==> return == (nullable ? 2 : 3))
{
  if (unbounded) return min == 0U ? 1U : 2U;
  return nullable ? 2U : 3U;
}

/* Action when an accepting state at `copy` restarts in KEY_INDEXED: 0 = drop, 1 = next copy, 2 = tail (counted_next). */
static inline uint8_t femu_rtdb_regex_counted_copy_action(uint32_t copy, uint32_t bound, bool unbounded)
  _requires(copy < 4294967295)
  _ensures(return == ((_specint)copy + 1 < (_specint)bound ? 1 : unbounded ? 2 : 0))
{
  if (copy + 1U < bound) return 1U;
  return unbounded ? 2U : 0U;
}

/* Restart decision for KEY_NULLABLE in counted_next: whether to push (start_target, first_accept + 1) and/or tail. */
static inline void femu_rtdb_regex_counted_nullable_restart(uint32_t first_accept, uint32_t bound, bool unbounded,
                                                            uint32_t start_target, _out bool *add_pair,
                                                            _out uint32_t *pair_copy, _out bool *add_tail)
  _ensures(*add_pair == (first_accept < bound && start_target != 4294967295 && (_specint)first_accept + 1 < (_specint)bound))
  _ensures(*add_pair ==> (_specint)*pair_copy == (_specint)first_accept + 1)
  _ensures(!*add_pair ==> *pair_copy == 0)
  _ensures(*add_tail == (first_accept < bound && start_target != 4294967295 && unbounded))
{
  *add_pair = false;
  *pair_copy = 0U;
  *add_tail = false;
  if (first_accept < bound && start_target != 4294967295U) {
    if (first_accept + 1U < bound) {
      *add_pair = true;
      *pair_copy = first_accept + 1U;
    }
    if (unbounded) {
      *add_tail = true;
    }
  }
}

/* Extracts the child source state from a pair (p0, p1) in counted_points. Returns true iff the pair contributes one. */
static inline bool femu_rtdb_regex_counted_pair_source(uint32_t kind, uint32_t bound, uint32_t p0, uint32_t p1,
                                                       _out uint32_t *out_state)
  _ensures(return == ((kind == 2 && p1 < bound) || kind == 3))
  _ensures((kind == 2 && p1 < bound) ==> *out_state == p0)
  _ensures(kind == 3 ==> *out_state == p1)
  _ensures(!return ==> *out_state == 0)
{
  if (kind == 2U && p1 < bound) {
    *out_state = p0;
    return true;
  }
  if (kind == 3U) {
    *out_state = p1;
    return true;
  }
  *out_state = 0U;
  return false;
}

/* End of the current alphabetic/non-alphabetic sub-range in mode_range. */
static inline uint16_t femu_rtdb_regex_mode_range_end(uint32_t run, uint16_t hi)
  _requires(run <= 65535)
  _ensures((_specint)return == ((_specint)run >= (_specint)hi || (_specint)run + 1 == (_specint)hi ? (_specint)hi : (_specint)run))
{
  uint32_t change = run + 1U;
  return run >= hi || change == hi ? hi : (uint16_t)run;
}

/* Whether an AST node kind is A_LITERAL (2) or A_STRING (3) (ast_simple). */
static inline bool femu_rtdb_regex_ast_is_simple(uint8_t kind)
  _ensures(return == (kind == 2 || kind == 3))
{
  return kind == 2U || kind == 3U;
}

/* Dispatch for ast_concat: 0 = join(a, b), 1 = join(a.b, b) into a, 2 = join(a, b.a) into b, 3 = new A_CONCAT. */
static inline uint8_t femu_rtdb_regex_ast_concat_action(uint8_t a_kind, uint8_t a_b_kind, uint8_t b_kind,
                                                        uint8_t b_a_kind)
  _ensures(return <= 3)
  _ensures(((a_kind == 2 || a_kind == 3) && (b_kind == 2 || b_kind == 3)) ==> return == 0)
  _ensures((!((a_kind == 2 || a_kind == 3) && (b_kind == 2 || b_kind == 3)) &&
            a_kind == 6 && (a_b_kind == 2 || a_b_kind == 3) && (b_kind == 2 || b_kind == 3)) ==> return == 1)
  _ensures((!((a_kind == 2 || a_kind == 3) && (b_kind == 2 || b_kind == 3)) &&
            !(a_kind == 6 && (a_b_kind == 2 || a_b_kind == 3) && (b_kind == 2 || b_kind == 3)) &&
            b_kind == 6 && (a_kind == 2 || a_kind == 3) && (b_a_kind == 2 || b_a_kind == 3)) ==> return == 2)
  _ensures((!((a_kind == 2 || a_kind == 3) && (b_kind == 2 || b_kind == 3)) &&
            !(a_kind == 6 && (a_b_kind == 2 || a_b_kind == 3) && (b_kind == 2 || b_kind == 3)) &&
            !(b_kind == 6 && (a_kind == 2 || a_kind == 3) && (b_a_kind == 2 || b_a_kind == 3))) ==> return == 3)
{
  bool a_s = femu_rtdb_regex_ast_is_simple(a_kind);
  bool b_s = femu_rtdb_regex_ast_is_simple(b_kind);
  if (a_s && b_s) return 0U;
  if (a_kind == 6U && femu_rtdb_regex_ast_is_simple(a_b_kind) && b_s) return 1U;
  if (b_kind == 6U && a_s && femu_rtdb_regex_ast_is_simple(b_a_kind)) return 2U;
  return 3U;
}

/* AST node arity for compile's worklist: 0 = leaf, 1 = unary, 2 = binary intersection, 3 = n-ary union/concat. */
static inline uint8_t femu_rtdb_regex_ast_arity(uint8_t kind)
  _ensures(return == ((kind == 5 || kind == 6) ? 3 : kind == 7 ? 2 : (kind >= 8 && kind <= 12) ? 1 : 0))
{
  if (kind == 5U || kind == 6U) return 3U;
  if (kind == 7U) return 2U;
  if (kind >= 8U && kind <= 12U) return 1U;
  return 0U;
}

/* Whether a string at `a_at` of length `a_len` ends right at `pool_len` (string_join). */
static inline bool femu_rtdb_regex_string_ends_pool(uint32_t a_at, uint32_t a_len, size_t pool_len)
  _ensures(return == ((_specint)a_at + a_len == pool_len))
{
  return pool_len >= a_at && pool_len - a_at == a_len;
}

/* Shorthand escape classification: 0=none, 1='d', 2='D', 3='w', 4='W', 5='s'/'S' syntax error (read_shorthand). */
static inline uint8_t femu_rtdb_regex_shorthand_kind(uint16_t unit)
  _ensures(return == (unit == 100 ? 1 : unit == 68 ? 2 : unit == 119 ? 3 : unit == 87 ? 4 : (unit == 115 || unit == 83) ? 5 : 0))
{
  if (unit == 100U) return 1U;
  if (unit == 68U) return 2U;
  if (unit == 119U) return 3U;
  if (unit == 87U) return 4U;
  if (unit == 115U || unit == 83U) return 5U;
  return 0U;
}

/* Whether a character-class range [first-last] is rejected in strict case-sensitive mode (read_class_member). */
static inline bool femu_rtdb_regex_class_range_bad(bool strict, bool ignore_case, uint16_t first, uint16_t last)
  _ensures(return == (strict && !ignore_case && first > last))
{
  return strict && !ignore_case && first > last;
}

/* Classifies the atom at `units[at]` (read_atom):
 * 0 = syntax error (EOF, unescaped anchor '^'/'$', or strict bare metacharacter),
 * 1 = '.' (A_ANY), 2 = '[' (class), 3 = '\\' (escape), 4 = plain literal unit. */
static inline uint8_t femu_rtdb_regex_classify_atom(_array const uint16_t *units, size_t count, size_t at, bool strict)
  _requires(units._length == count)
  _ensures(return <= 4)
  _ensures(at >= count ==> return == 0)
  _ensures(at < count ==>
           return == (units[at] == 46 ? 1 : units[at] == 91 ? 2 : units[at] == 92 ? 3 :
                      (units[at] == 36 || units[at] == 94 ||
                       (strict && (units[at] == 124 || units[at] == 41 || units[at] == 42 ||
                                   units[at] == 43 || units[at] == 63 || units[at] == 123))) ? 0 : 4))
{
  if (at >= count) return 0U;
  uint16_t u = units[at];
  if (u == 46U) return 1U;
  if (u == 91U) return 2U;
  if (u == 92U) return 3U;
  if (u == 36U || u == 94U) return 0U;
  if (strict && (u == 124U || u == 41U || u == 42U || u == 43U || u == 63U || u == 123U)) return 0U;
  return 4U;
}

/* Whether `read_expression` has reached the end of the current group or pattern (`at >= count || units[at] == ')'`). */
static inline bool femu_rtdb_regex_expr_stops(_array const uint16_t *units, size_t count, size_t at)
  _requires(units._length == count)
  _ensures(return == (at >= count || units[at] == 41))
{
  return at >= count || units[at] == 41U;
}

/* Whether `(2 * len + 8) * 2` bytes fit in `limit` without wrapping (regex_run). */
static inline bool femu_rtdb_regex_units_buf_fits(uint64_t len, uint64_t limit)
  _requires(limit >= 16)
  _ensures(return == (len <= (limit / 2 - 8) / 2))
{
  return len <= (limit / 2U - 8U) / 2U;
}

/* Encodes one Unicode scalar value `c <= 0x10FFFF` into 1 or 2 UTF-16 code units at `units[at..]` and returns
 * the number of units written (1 or 2). Called by femu_rtdb_regex_encode_pattern. */
static inline size_t femu_rtdb_regex_encode_scalar(uint32_t c, _array uint16_t *units, size_t at, size_t cap)
  _requires(c <= 1114111 && units._length == cap && at + 2 <= cap)
  _ensures(units._length == cap)
  _ensures(_forall(size_t k, (k < at || k >= at + return) && k < cap ==> units[k] == _old(units[k])))
  _ensures(c < 65536 ==> (return == 1 && (_specint)units[at] == (_specint)c))
  _ensures(c >= 65536 ==>
           (return == 2 && (_specint)units[at] == 55296 + ((_specint)c - 65536) / 1024 &&
            (_specint)units[at + 1] == 56320 + ((_specint)c - 65536) % 1024))
{
  (void)cap;
  if (c >= 65536U) {
    uint32_t v = c - 65536U;
    units[at] = (uint16_t)(55296U + v / 1024U);
    units[at + 1U] = (uint16_t)(56320U + v % 1024U);
    return 2U;
  }
  units[at] = (uint16_t)c;
  return 1U;
}

/* Strips leading '^' and trailing '$' from `pattern[0..len)`, wraps unanchored ends with ".*", and encodes all
 * scalar values into UTF-16 code units in `units[0..cap)`. Returns the exact number of UTF-16 units written (regex_run). */
_include_pulse(RtdbRegexEncode,
  module S = FStar.Seq
  module U16 = FStar.UInt16
  module U32 = FStar.UInt32
  let scalar_units (c: U32.t) : S.seq U16.t =
    let v = U32.v c in
    if v >= 65536 && v <= 1114111 then
      let d = v - 65536 in
      S.cons (U16.uint_to_t (55296 + d / 1024)) (S.cons (U16.uint_to_t (56320 + d % 1024)) S.empty)
    else if v < 65536 then
      S.cons (U16.uint_to_t v) S.empty
    else S.empty
  let rec encoded_seq (p: S.seq U32.t) (from: nat) (to: nat) : Tot (S.seq U16.t) (decreases (if to > from then to - from else 0)) =
    if to <= from || to > S.length p then S.empty
    else S.append (encoded_seq p from (to - 1)) (scalar_units (S.index p (to - 1)))
  let dot_star : S.seq U16.t = S.cons 46us (S.cons 42us S.empty)
  let encoded_total_seq (p: S.seq U32.t) : S.seq U16.t =
    let len = S.length p in
    let s = if len > 0 && U32.v (S.index p 0) = 94 then 1 else 0 in
    let e = if len > s && U32.v (S.index p (len - 1)) = 36 then len - 1 else len in
    let pre = if s = 0 then dot_star else S.empty in
    let mid = encoded_seq p s e in
    let suf = if e = len then dot_star else S.empty in
    S.append (S.append pre mid) suf
  let encoded_len (p: S.seq U32.t) (from: nat) (to: nat) : nat = S.length (encoded_seq p from to)
  let encoded_total (p: S.seq U32.t) : nat = S.length (encoded_total_seq p)
  let encoded_at (p: S.seq U32.t) (from: nat) (to: nat) (k: nat) : int =
    let s = encoded_seq p from to in
    if k < S.length s then U16.v (S.index s k) else (-1)
  let encoded_total_at (p: S.seq U32.t) (k: nat) : int =
    let s = encoded_total_seq p in
    if k < S.length s then U16.v (S.index s k) else (-1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define REGEX_ENC_TOTAL(p) ((_specint)_inline_pulse(RtdbRegexEncode.encoded_total (reveal val_##p)))
#define REGEX_ENC_TOTAL_AT(p, k) ((_specint)_inline_pulse(RtdbRegexEncode.encoded_total_at (reveal val_##p) (SizeT.v $(k))))
#define REGEX_ENC_AT(p, s, i, k, lead) \
  ((_specint)_inline_pulse(RtdbRegexEncode.encoded_at (reveal val_##p) (SizeT.v $(s)) (SizeT.v $(i)) \
    (if SizeT.v $(k) >= (if $(lead) then 2 else 0) then SizeT.v $(k) - (if $(lead) then 2 else 0) else 0)))

static inline size_t femu_rtdb_regex_encode_pattern(_array const uint32_t *pattern, size_t len, _array uint16_t *units,
                                                    size_t cap)
  _requires(pattern._length == len && units._length == cap)
  _requires((_specint)cap >= 2 * (_specint)len + 4)
  _requires(_forall(size_t i, i < len ==> pattern[i] <= 1114111))
  _ensures(units._length == cap && return <= cap)
  _ensures((!(len > 0 && pattern[0] == 94)) ==> (return >= 2 && units[0] == 46 && units[1] == 42))
  _ensures((!(len > ((len > 0 && pattern[0] == 94) ? 1 : 0) && pattern[len - 1] == 36)) ==>
           (return >= 2 && units[return - 2] == 46 && units[return - 1] == 42))
  _ensures((_specint)return == REGEX_ENC_TOTAL(pattern))
  _ensures(_forall(size_t k, k < return ==> (_specint)units[k] == REGEX_ENC_TOTAL_AT(pattern, k)))
{
  size_t start = len > 0U && pattern[0] == 94U ? 1U : 0U;
  size_t end = len > start && pattern[len - 1U] == 36U ? len - 1U : len;
  bool lead = start == 0U;
  bool trail = end == len;
  size_t count = 0U;
  if (lead) {
    units[0] = 46U;
    units[1] = 42U;
    count = 2U;
  } else {
    count = 0U;
  }
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= len && pattern._length == len && units._length == cap)
    _invariant(start == (len > 0 && pattern[0] == 94 ? 1 : 0))
    _invariant(end == (len > start && pattern[len - 1] == 36 ? len - 1 : len))
    _invariant(lead == (start == 0) && trail == (end == len))
    _invariant((_specint)cap >= 2 * (_specint)len + 4)
    _invariant(_forall(size_t k, k < len ==> pattern[k] <= 1114111))
    _invariant((_specint)count <= (lead ? 2 : 0) + 2 * (_specint)(i - start))
    _invariant(lead ==> (count >= 2 && units[0] == 46 && units[1] == 42))
    _invariant((_Bool)_inline_pulse(
      SizeT.v $(count) == (if $(lead) then 2 else 0) + RtdbRegexEncode.encoded_len (reveal val_pattern) (SizeT.v $(start)) (SizeT.v $(i))))
    _invariant(_forall(size_t k, (k >= (lead ? 2 : 0) && k < count) ==>
                       (_specint)units[k] == REGEX_ENC_AT(pattern, start, i, k, lead)))
    _decreases(end - i)
  {
    count = count + femu_rtdb_regex_encode_scalar(pattern[i], units, count, cap);
    i = i + 1U;
  }
  if (trail) {
    units[count] = 46U;
    units[count + 1U] = 42U;
    return count + 2U;
  }
  return count;
}

#endif
