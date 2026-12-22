#ifndef FEMU_RE2_DECIDE_H
#define FEMU_RE2_DECIDE_H
/* Decisions of femu_re2.c (parser dispatch, program layout, assertions, match iteration, replacement and buffer
 * growth) over scalars and code point arrays, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuRe2Decide,
  (* The capacity the replacement buffer grows to: doubling from c until need, or need once doubling would overflow. *)
  let rec grow (c: pos) (need: nat) : Tot nat (decreases (if c >= need then 0 else need - c)) =
    if c >= need then c else if c > 9223372036854775807 then need else grow (2 * c) need
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* An ASCII word character of RE2's `\b`: letters, digits and `_`. */
#define RE2_WORD_CP(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 95)

/* Whether assertion `kind` holds at `pos` of the code points (kinds: 0 text start, 1 text end, 2 line start, 3 line
 * end, 4 word boundary, 5 not a word boundary; any other kind never holds). */
static inline bool re2_assertion_holds(uint16_t kind, _array const uint32_t *cps, size_t len, size_t pos)
  _requires(cps._length == len && pos <= len)
  _ensures(kind == 0 ==> return == (pos == 0))
  _ensures(kind == 1 ==> return == (pos == len))
  _ensures(kind == 2 ==> return == (pos == 0 || cps[pos - 1] == 10))
  _ensures(kind == 3 ==> return == (pos == len || cps[pos] == 10))
  _ensures((kind == 4 || kind == 5) ==>
           return == ((kind == 4) == ((pos > 0 && RE2_WORD_CP(cps[pos - 1])) != (pos < len && RE2_WORD_CP(cps[pos])))))
  _ensures(kind > 5 ==> !return)
{
  bool has_before = pos > 0U;
  bool has_after = pos < len;
  uint32_t before = 0U;
  uint32_t after = 0U;
  if (has_before) before = cps[pos - 1U];
  if (has_after) after = cps[pos];
  if (kind == 0U) return !has_before;
  if (kind == 1U) return !has_after;
  if (kind == 2U) return !has_before || before == 10U;
  if (kind == 3U) return !has_after || after == 10U;
  if (kind > 5U) return false;
  bool wb = has_before && RE2_WORD_CP(before);
  bool wa = has_after && RE2_WORD_CP(after);
  if (kind == 4U) return wb != wa;
  return wb == wa;
}

/* Whether code point `c` is next in the pattern. */
static inline bool re2_cp_is(_array const uint32_t *cps, size_t len, size_t pos, uint32_t c)
  _requires(cps._length == len)
  _ensures(return == (pos < len && cps[pos] == c))
{
  if (pos >= len) return false;
  return cps[pos] == c;
}

/* Whether a sequence ends at `pos`: the pattern ends, or `|` or `)` follows. */
static inline bool re2_seq_end(_array const uint32_t *cps, size_t len, size_t pos)
  _requires(cps._length == len)
  _ensures(return == (pos >= len || cps[pos] == 124 || cps[pos] == 41))
{
  if (pos >= len) return true;
  return cps[pos] == 124U || cps[pos] == 41U;
}

/* What an atom starting with `c` is: 1 `.`, 2 `^`, 3 `$`, 4 a group `(`, 5 nothing to repeat (`)`, `*`, `+`, `?`),
 * 6 a bracket class `[`, 7 an escape `\`, 0 a literal. */
static inline uint8_t re2_atom_kind(uint32_t c)
  _ensures(return == (c == 46 ? 1 : c == 94 ? 2 : c == 36 ? 3 : c == 40 ? 4 :
                      (c == 41 || c == 42 || c == 43 || c == 63) ? 5 : c == 91 ? 6 : c == 92 ? 7 : 0))
{
  if (c == 46U) return 1U;
  if (c == 94U) return 2U;
  if (c == 36U) return 3U;
  if (c == 40U) return 4U;
  if (c == 41U || c == 42U || c == 43U || c == 63U) return 5U;
  if (c == 91U) return 6U;
  if (c == 92U) return 7U;
  return 0U;
}

/* The assertion of `^` (or `$` when `dollar`): of the line in multi-line mode, of the text otherwise. */
static inline uint16_t re2_anchor(bool dollar, bool multi_line)
  _ensures(return == (dollar ? (multi_line ? 3 : 1) : (multi_line ? 2 : 0)))
{
  if (dollar) {
    if (multi_line) return 3U;
    return 1U;
  }
  if (multi_line) return 2U;
  return 0U;
}

/* The instruction of a leaf node: CHAR (1) to op 1, ANY (2) to 2, CLASS (3) to 3, ASSERT (4) to 7; 255 for nodes
 * that are not leaves. */
static inline uint8_t re2_leaf_op(uint32_t kind)
  _ensures(return == (kind == 1 ? 1 : kind == 2 ? 2 : kind == 3 ? 3 : kind == 4 ? 7 : 255))
{
  if (kind >= 1U && kind <= 3U) return (uint8_t)kind;
  if (kind == 4U) return 7U;
  return 255U;
}

/* The capture slot a group saves into: 2g at its start, 2g + 1 at its end. */
static inline uint16_t re2_save_slot(uint32_t group, bool closing)
  _requires(group < 32768)
  _ensures(return == 2 * group + (closing ? 1 : 0))
{
  if (closing) return (uint16_t)(2U * group + 1U);
  return (uint16_t)(2U * group);
}

/* The preferred target of a repetition split: the body when greedy, the continuation when lazy. */
static inline uint32_t re2_split_first(bool greedy, uint32_t body, uint32_t cont)
  _ensures(return == (greedy ? body : cont))
{
  if (greedy) return body;
  return cont;
}

/* The other target of a repetition split. */
static inline uint32_t re2_split_second(bool greedy, uint32_t body, uint32_t cont)
  _ensures(return == (greedy ? cont : body))
{
  if (greedy) return cont;
  return body;
}

/* A Unicode group name: 1 to 31 ASCII code points without NUL. */
static inline bool re2_ascii_name_ok(_array const uint32_t *cps, size_t n)
  _requires(cps._length == n)
  _ensures(return == (n >= 1 && n <= 31 && _forall(size_t j, j < n ==> (cps[j] >= 1 && cps[j] <= 127))))
{
  if (n == 0U || n > 31U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(cps._length == n && i <= n)
    _invariant(_forall(size_t j, j < i ==> (cps[j] >= 1 && cps[j] <= 127)))
    _decreases(n - i)
  {
    if (cps[i] == 0U || cps[i] >= 128U) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether `n` more bytes fit after `len` in a size_t. */
static inline bool re2_append_fits(uint64_t len, uint64_t n)
  _ensures(return == ((_specint)len + (_specint)n <= 18446744073709551615))
{
  return n <= 18446744073709551615ULL - len;
}

/* The capacity a buffer of `cap` grows to for `need` bytes: from 64 (or `cap`) doubling until `need`, or exactly
 * `need` once doubling would overflow. */
static inline uint64_t re2_grow_cap(uint64_t cap, uint64_t need)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuRe2Decide.grow (if UInt64.v $(cap) = 0 then 64 else UInt64.v $(cap))
                                                                          (UInt64.v $(need))))
  _ensures(return >= need)
{
  uint64_t c = cap;
  if (c == 0U) c = 64U;
  while (c < need)
    _invariant(c > 0 && (_specint)_inline_pulse(FemuRe2Decide.grow (UInt64.v $(c)) (UInt64.v $(need))) ==
               (_specint)_inline_pulse(FemuRe2Decide.grow (if UInt64.v $(cap) = 0 then 64 else UInt64.v $(cap))
                                                         (UInt64.v $(need))))
    _decreases(need - c)
  {
    if (c > 9223372036854775807U) return need;
    c = c * 2U;
  }
  return c;
}

/* Whether digit `d` extends the group number `n` of a replacement: only while the longer number still names one of
 * the pattern's `count` groups, so `$10` is group 1 and a literal 0 when there are fewer than ten. */
static inline bool re2_ref_extends(uint32_t n, uint32_t d, uint32_t count)
  _requires(d <= 9)
  _ensures(return == ((_specint)n * 10 + (_specint)d <= (_specint)count))
{
  if (d > count) return false;
  return n <= (count - d) / 10U;
}

/* What `$n` in a replacement inserts: 0 the whole match, 1 recorded group n, 2 an error (the pattern has no such
 * group), 3 a group of the pattern past the `recorded` ones. */
static inline uint8_t re2_group_ref(uint32_t n, uint32_t recorded, uint32_t count)
  _ensures(return == (n == 0 ? 0 : n > count ? 2 : n <= recorded ? 1 : 3))
{
  if (n == 0U) return 0U;
  if (n > count) return 2U;
  if (n <= recorded) return 1U;
  return 3U;
}

/* Whether the digits from `start` up to before `end`, the first of them `first`, are a repeat count: at least one
 * digit and no leading zero. RE2 reads the `{` of any other text as a literal. */
static inline bool re2_count_written(size_t start, size_t end, uint32_t first)
  _requires(start <= end)
  _ensures(return == (end > start && !(end - start >= 2 && first == 48)))
{
  if (end == start) return false;
  return end - start < 2U || first != 48U;
}

/* Where the group name starting at `start` ends: past its last letter, digit or `_`. */
static inline size_t re2_name_end(_array const uint32_t *cps, size_t len, size_t start)
  _requires(cps._length == len && start <= len)
  _ensures(start <= return && return <= len)
  _ensures(_forall(size_t i, (start <= i && i < return) ==> RE2_WORD_CP(cps[i])))
  _ensures(return < len ==> !RE2_WORD_CP(cps[return]))
{
  size_t at = start;
  while (at < len && RE2_WORD_CP(cps[at]))
    _invariant(cps._length == len && start <= at && at <= len)
    _invariant(_forall(size_t i, (start <= i && i < at) ==> RE2_WORD_CP(cps[i])))
    _decreases(len - at)
  {
    at = at + 1U;
  }
  return at;
}

/* The other case of an ASCII letter; any other code point is its own. */
static inline uint32_t re2_ascii_other_case(uint32_t c)
  _ensures(return == ((c >= 65 && c <= 90) ? c + 32 : (c >= 97 && c <= 122) ? c - 32 : c))
{
  if (c >= 65U && c <= 90U) return c + 32U;
  if (c >= 97U && c <= 122U) return c - 32U;
  return c;
}

/* Whether a backslash before `c` only quotes a character with a meaning of its own: \ . + * ? ( ) | [ ] { } ^ $ # & - ~ */
static inline bool re2_meta_cp(uint32_t c)
  _ensures(return == (c == 92 || c == 46 || c == 43 || c == 42 || c == 63 || c == 40 || c == 41 || c == 124 || c == 91 ||
                      c == 93 || c == 123 || c == 125 || c == 94 || c == 36 || c == 35 || c == 38 || c == 45 || c == 126))
{
  if (c >= 40U && c <= 43U) return true;
  if (c >= 91U && c <= 94U) return true;
  if (c >= 123U && c <= 126U) return true;
  return c == 46U || c == 63U || c == 36U || c == 35U || c == 38U || c == 45U;
}

/* Whether a class set operator (`&&`, `--` or `~~`) starts at `pos`. */
static inline bool re2_set_operator(_array const uint32_t *cps, size_t len, size_t pos)
  _requires(cps._length == len && pos <= len)
  _ensures(return == (len - pos >= 2 && cps[pos] == cps[pos + 1] && (cps[pos] == 38 || cps[pos] == 45 || cps[pos] == 126)))
{
  if (len - pos < 2U) return false;
  uint32_t c = cps[pos];
  return c == cps[pos + 1U] && (c == 38U || c == 45U || c == 126U);
}

/* Whether production answered a pipeline pattern with these flags: `letters` flag letters, the last of kind `kind`
 * (re2_flag_kind), after a dash when `negated`. Recorded are `(?i)`, `(?s)`, `(?m)`, `(?U)`, `(?u)`, `(?-i)`, `(?-u)`,
 * `(?:` and `(?i:`. */
static inline bool re2_flags_recorded(bool standalone, uint32_t letters, bool negated, uint32_t kind)
  _ensures(return == (standalone ? (letters == 1 && (kind == 1 || kind == 8 || (!negated && kind >= 2 && kind <= 4)))
                                 : (!negated && (letters == 0 || (letters == 1 && kind == 1)))))
{
  if (!standalone) return !negated && (letters == 0U || (letters == 1U && kind == 1U));
  if (letters != 1U) return false;
  if (kind == 1U || kind == 8U) return true;
  return !negated && kind >= 2U && kind <= 4U;
}

/* Whether production answered a pipeline pattern with the Unicode class of `n` code points from `start`: `\pL` and
 * `\p{Nd}`. */
static inline bool re2_property_recorded(_array const uint32_t *cps, size_t start, size_t n, bool braces)
  _requires(start <= cps._length && n <= cps._length - start)
  _ensures(return == (braces ? (n == 2 && cps[start] == 78 && cps[start + 1] == 100) : (n == 1 && cps[start] == 76)))
{
  if (braces) {
    if (n != 2U) return false;
    return cps[start] == 78U && cps[start + 1U] == 100U;
  }
  if (n != 1U) return false;
  return cps[start] == 76U;
}

/* The nodes the parser may allocate for a pattern of `len` code points: a node per code point, and one more for each
 * operator that adds an empty operand or a sequence. */
static inline uint32_t re2_ast_capacity(size_t len)
  _requires(len <= 1000000)
  _ensures((_specint)return == 2 * (_specint)len + 2)
{
  return (uint32_t)len * 2U + 2U;
}

/* Whether letters fold under `flags` (bit 0 is `(?i)`) for a parser that is `selected`. */
static inline bool re2_folds_when(bool selected, uint32_t flags)
  _ensures(return == (selected && flags % 2 == 1))
{
  return selected && flags % 2U == 1U;
}

/* What a compiled pipeline pattern comes to: 2 or 3 a syntax error, 0 or 1 what the compiler answered. The odd ones hold
 * a construct that no production recording covers. */
static inline uint32_t re2_pipeline_outcome(bool unparsed, bool plain_error, bool refused, bool unrecorded)
  _ensures(return == (unparsed ? (plain_error ? 2 : 3) : refused ? 2 : unrecorded ? 1 : 0))
{
  if (unparsed) return plain_error ? 2U : 3U;
  if (refused) return 2U;
  return unrecorded ? 1U : 0U;
}

/* Copy the code points of a group name, all of them ASCII, as bytes. */
static inline void re2_copy_name(_array const uint32_t *cps, size_t len, _array uint8_t *out)
  _requires(cps._length == len && out._length == len)
  _requires(_forall(size_t i, i < len ==> cps[i] < 128))
  _ensures(out._length == len)
  _ensures(_forall(size_t i, i < len ==> out[i] == cps[i]))
{
  for (size_t at = 0U; at < len; at++)
    _invariant(at <= len && cps._length == len && out._length == len)
    _invariant(_forall(size_t i, i < len ==> cps[i] < 128))
    _invariant(_forall(size_t i, i < at ==> out[i] == cps[i]))
    _decreases(len - at)
  {
    out[at] = (uint8_t)cps[at];
  }
}

/* Whether a capture participated: both ends set, in order. */
static inline bool re2_span_ok(int32_t c0, int32_t c1)
  _ensures(return == (c0 >= 0 && c1 >= c0))
{
  return c0 >= 0 && c1 >= c0;
}

/* Where the next search starts after a match ending at `end` that began at `start`: past an empty match. */
static inline uint64_t re2_next_pos(uint64_t end, uint64_t start)
  _requires(end < 18446744073709551615)
  _ensures(return == (end == start ? end + 1 : end))
{
  if (end == start) return end + 1U;
  return end;
}

/* An empty match right after a nonempty one at the same place is skipped. */
static inline bool re2_match_overlaps(bool after_nonempty, size_t end, size_t pos)
  _ensures(return == (after_nonempty && end == pos))
{
  return after_nonempty && end == pos;
}

/* Whether group bounds `lo` to `limit` lie in the text of `len` code points. */
static inline bool re2_group_span_ok(int32_t lo, size_t limit, size_t len)
  _ensures(return == (lo >= 0 && (_specint)limit >= (_specint)lo && limit <= len))
{
  if (lo < 0) return false;
  return limit >= (size_t)lo && limit <= len;
}

/* The arguments of a match iterator: at most `max_groups` groups and a start within the text. */
static inline bool re2_iter_args_ok(uint32_t num_groups, uint32_t max_groups, size_t start_byte, size_t len)
  _ensures(return == (num_groups <= max_groups && start_byte <= len))
{
  return num_groups <= max_groups && start_byte <= len;
}

/* Whether the compiled program was copied to memory of its own size: the instructions always, the classes only when
 * there are any. */
static inline bool re2_copies_ok(bool insts_ok, uint32_t num_classes, bool classes_ok)
  _ensures(return == (insts_ok && (num_classes == 0 || classes_ok)))
{
  if (!insts_ok) return false;
  return num_classes == 0U || classes_ok;
}

#endif
