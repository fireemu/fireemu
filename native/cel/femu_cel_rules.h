#ifndef FEMU_CEL_RULES_H
#define FEMU_CEL_RULES_H
/* Decisions of the CEL parser, compiler and evaluator in femu_cel.c (equality forms, operators, path segments, the
 * call graph, the match walk and the request's budgets), proved with C-with-PAL (scripts/verify-pal.sh). Value kinds
 * follow femu_cel_val_kind_t: 0 null, 1 bool, 2 int, 3 float, 4 string, 5 fragment, 6 bytes, 7 timestamp, 8 duration,
 * 9 latlng, 10 path, 11 list, 12 set, 13 map, 15 map diff. Token kinds: 0 end, 1 identifier, 2 integer, 3 float,
 * 4 string, 5 punctuation. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* --- Equality and text forms of values --- */

/* How two values are compared for `==`: 0 an int against a float (numerically), 1 two sets (as sets), 2 strictly. */
static inline uint32_t femu_cel_equal_route(uint32_t a, uint32_t b)
  _ensures(return == (((a == 2 && b == 3) || (a == 3 && b == 2)) ? 0 : ((a == 12 && b == 12) ? 1 : 2)))
{
  if ((a == 2U && b == 3U) || (a == 3U && b == 2U)) return 0U;
  if (a == 12U && b == 12U) return 1U;
  return 2U;
}

/* What strict equality compares: 0 different kinds (unequal), 1 nothing (null), 2 the booleans, 3 the integers, 4 the
 * floats, 5 the bytes (strings and bytes), 6 the fragment units, 7 the instants (timestamps and durations), 8 the
 * coordinates, 9 the path segments, 10 the list items, 11 the sets, 12 the map entries, 13 the map diffs, 14 nothing
 * (never equal). */
static inline uint32_t femu_cel_strict_form(uint32_t a, uint32_t b)
  _ensures(return == (a != b ? 0 : (a == 0 ? 1 : (a == 1 ? 2 : (a == 2 ? 3 : (a == 3 ? 4 : ((a == 4 || a == 6) ? 5 :
                      (a == 5 ? 6 : ((a == 7 || a == 8) ? 7 : (a == 9 ? 8 : (a == 10 ? 9 : (a == 11 ? 10 :
                      (a == 12 ? 11 : (a == 13 ? 12 : (a == 15 ? 13 : 14)))))))))))))))
{
  if (a != b) return 0U;
  if (a == 0U) return 1U;
  if (a == 1U) return 2U;
  if (a == 2U) return 3U;
  if (a == 3U) return 4U;
  if (a == 4U || a == 6U) return 5U;
  if (a == 5U) return 6U;
  if (a == 7U || a == 8U) return 7U;
  if (a == 9U) return 8U;
  if (a == 10U) return 9U;
  if (a == 11U) return 10U;
  if (a == 12U) return 11U;
  if (a == 13U) return 12U;
  if (a == 15U) return 13U;
  return 14U;
}

/* How `string(v)` renders a value: 0 itself (a string), 1 `true`/`false`, 2 `null`, 3 decimal digits, 4 a float's
 * text, 5 the canonical path, 6 not at all (a soft error). */
static inline uint32_t femu_cel_stringify_form(uint32_t kind)
  _ensures(return == (kind == 4 ? 0 : (kind == 1 ? 1 : (kind == 0 ? 2 : (kind == 2 ? 3 : (kind == 3 ? 4 :
                      (kind == 10 ? 5 : 6)))))))
{
  if (kind == 4U) return 0U;
  if (kind == 1U) return 1U;
  if (kind == 0U) return 2U;
  if (kind == 2U) return 3U;
  if (kind == 3U) return 4U;
  if (kind == 10U) return 5U;
  return 6U;
}

/* --- Diagnostics --- */

/* Which "expected X, found Y" message a token gets: 0 end of input, 1 punctuation, 2 identifier, 3 string,
 * 4 number. */
static inline uint32_t femu_cel_found_form(uint32_t token_kind)
  _ensures(return == (token_kind == 0 ? 0 : (token_kind == 5 ? 1 : (token_kind == 1 ? 2 : (token_kind == 4 ? 3 : 4)))))
{
  if (token_kind == 0U) return 0U;
  if (token_kind == 5U) return 1U;
  if (token_kind == 1U) return 2U;
  if (token_kind == 4U) return 3U;
  return 4U;
}

/* Whether snprintf's result `n` fit a buffer of `cap` bytes with its terminator. */
static inline bool femu_cel_printed(int32_t n, uint64_t cap)
  _ensures(return == (n >= 0 && (_specint)n < (_specint)cap))
{
  if (n < 0) return false;
  uint64_t written = (uint64_t)n;
  return written < cap;
}

/* Whether `s[0..n)` goes into a report of `cap` bytes: shorter than it and printable ASCII only. */
static inline bool femu_cel_printable(_array const uint8_t *s, size_t n, size_t cap)
  _requires(n <= s._length)
  _ensures(return == (n < cap && _forall(size_t j, j < n ==> (s[j] >= 32 && s[j] <= 126))))
{
  if (n >= cap) return false;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length && n < cap && _forall(size_t j, j < i ==> (s[j] >= 32 && s[j] <= 126)))
    _decreases(n - i)
  {
    if (s[i] < 32U || s[i] > 126U) return false;
  }
  return true;
}

/* --- Parsing --- */

/* Whether one more level of nesting is allowed once counted (at most 128). */
static inline bool femu_cel_nest_ok(uint32_t depth)
  _ensures(return == (depth <= 128))
{
  return depth <= 128U;
}

/* Whether `-` is followed by the integer 2^63, folded into i64's minimum. */
static inline bool femu_cel_min_int_literal(uint32_t token_kind, uint64_t magnitude)
  _ensures(return == (token_kind == 2 && magnitude == 9223372036854775808))
{
  return token_kind == 2U && magnitude == 9223372036854775808ULL;
}

/* The binary operator a token is at precedence `level` (0 `||`, 1 `&&`, 2 equality, 3 relations, 4 additive,
 * 5 multiplicative), from its kind and its first bytes `b0 b1` (`len` of them): 0 none, 15 the `is` test, else the
 * operator plus one (cel_binop_t: or, and, eq, ne, lt, le, gt, ge, in, add, sub, mul, div, mod). */
static inline uint32_t femu_cel_binop_at(uint32_t level, bool punct, bool ident, uint64_t len, uint8_t b0, uint8_t b1)
  _ensures(return == ((level == 0 && punct && len == 2 && b0 == 124 && b1 == 124) ? 1 :
                      ((level == 1 && punct && len == 2 && b0 == 38 && b1 == 38) ? 2 :
                      ((level == 2 && punct && len == 2 && b0 == 61 && b1 == 61) ? 3 :
                      ((level == 2 && punct && len == 2 && b0 == 33 && b1 == 61) ? 4 :
                      ((level == 3 && punct && len == 2 && b0 == 60 && b1 == 61) ? 6 :
                      ((level == 3 && punct && len == 2 && b0 == 62 && b1 == 61) ? 8 :
                      ((level == 3 && punct && len == 1 && b0 == 60) ? 5 :
                      ((level == 3 && punct && len == 1 && b0 == 62) ? 7 :
                      ((level == 3 && ident && len == 2 && b0 == 105 && b1 == 110) ? 9 :
                      ((level == 3 && ident && len == 2 && b0 == 105 && b1 == 115) ? 15 :
                      ((level == 4 && punct && len == 1 && b0 == 43) ? 10 :
                      ((level == 4 && punct && len == 1 && b0 == 45) ? 11 :
                      ((level == 5 && punct && len == 1 && b0 == 42) ? 12 :
                      ((level == 5 && punct && len == 1 && b0 == 47) ? 13 :
                      ((level == 5 && punct && len == 1 && b0 == 37) ? 14 : 0))))))))))))))))
{
  bool two = len == 2U;
  bool one = len == 1U;
  if (level == 0U) return (punct && two && b0 == 124U && b1 == 124U) ? 1U : 0U;
  if (level == 1U) return (punct && two && b0 == 38U && b1 == 38U) ? 2U : 0U;
  if (level == 2U) {
    if (punct && two && b0 == 61U && b1 == 61U) return 3U;
    if (punct && two && b0 == 33U && b1 == 61U) return 4U;
    return 0U;
  }
  if (level == 3U) {
    if (punct && two && b0 == 60U && b1 == 61U) return 6U;
    if (punct && two && b0 == 62U && b1 == 61U) return 8U;
    if (punct && one && b0 == 60U) return 5U;
    if (punct && one && b0 == 62U) return 7U;
    if (ident && two && b0 == 105U && b1 == 110U) return 9U;
    if (ident && two && b0 == 105U && b1 == 115U) return 15U;
    return 0U;
  }
  if (level == 4U) {
    if (punct && one && b0 == 43U) return 10U;
    if (punct && one && b0 == 45U) return 11U;
    return 0U;
  }
  if (level == 5U) {
    if (punct && one && b0 == 42U) return 12U;
    if (punct && one && b0 == 47U) return 13U;
    if (punct && one && b0 == 37U) return 14U;
  }
  return 0U;
}

/* Whether a chain of binary operators at one level may take its `chain`-th operand (at most 500). */
static inline bool femu_cel_chain_ok(uint32_t chain)
  _ensures(return == (chain <= 500))
{
  return chain <= 500U;
}

/* Whether a call may take one more argument (at most 32). */
static inline bool femu_cel_arg_room(uint32_t argc)
  _ensures(return == (argc < 32))
{
  return argc < 32U;
}

/* A literal pattern holding a lone surrogate, probed with the unit standing for one character: 0 accepted (compiled,
 * or a lone unit in a class, judged where it is evaluated), 1 out of memory, 2 an invalid pattern. */
static inline uint32_t femu_cel_probe_verdict(bool compiled, bool oom, bool lone_in_class)
  _ensures(return == (compiled ? 0 : (oom ? 1 : (lone_in_class ? 0 : 2))))
{
  if (compiled) return 0U;
  if (oom) return 1U;
  return lone_in_class ? 0U : 2U;
}

/* A precompiled pattern's slot: 0 registered, 1 out of memory (-2), 2 an invalid pattern (other negatives). */
static inline uint32_t femu_cel_slot_verdict(int32_t slot)
  _ensures(return == (slot >= 0 ? 0 : (slot == -2 ? 1 : 2)))
{
  if (slot >= 0) return 0U;
  return slot == -2 ? 1U : 2U;
}

/* The shape of a match path segment after its `/` at `pos`: 0 a binding `$(`, 1 a capture `{`, 2 a literal. */
static inline uint32_t femu_cel_seg_shape(_array const uint8_t *s, size_t n, size_t pos)
  _requires(pos <= n && n <= s._length)
  _ensures(return == ((pos + 1 < n && s[pos] == 36 && s[pos + 1] == 40) ? 0 : ((pos < n && s[pos] == 123) ? 1 : 2)))
{
  if (n - pos >= 2U && s[pos] == 36U && s[pos + 1U] == 40U) return 0U;
  if (pos < n && s[pos] == 123U) return 1U;
  return 2U;
}

/* Whether `=**` (a recursive wildcard) starts at `pos`. */
static inline bool femu_cel_rec_wildcard(_array const uint8_t *s, size_t n, size_t pos)
  _requires(pos <= n && n <= s._length)
  _ensures(return == (n - pos >= 3 && s[pos] == 61 && s[pos + 1] == 42 && s[pos + 2] == 42))
{
  if (n - pos < 3U) return false;
  return s[pos] == 61U && s[pos + 1U] == 42U && s[pos + 2U] == 42U;
}

/* A byte that ends a literal path segment. */
#define FEMU_CEL_SEG_STOP(c) ((c) == 32 || (c) == 9 || (c) == 10 || (c) == 13 || (c) == 47 || (c) == 123 || \
  (c) == 125 || (c) == 40 || (c) == 41 || (c) == 44 || (c) == 59 || (c) == 91 || (c) == 93)

/* The end of a literal path segment at `pos`: after the `)` of a parenthesized one such as `(default)` (`pos` when
 * it is unclosed), else at the first byte that ends a segment (`n` when none does). An empty segment (`pos`) is a
 * syntax error for the caller either way. */
static inline size_t femu_cel_literal_end(_array const uint8_t *s, size_t n, size_t pos)
  _requires(pos <= n && n <= s._length)
  _ensures(pos <= return && return <= n)
  _ensures((pos < n && s[pos] == 40) ==>
           ((return == pos && _forall(size_t j, (pos < j && j < n) ==> s[j] != 41)) ||
            (return > pos + 1 && s[return - 1] == 41 && _forall(size_t j, (pos < j && j < return - 1) ==> s[j] != 41))))
  _ensures(!(pos < n && s[pos] == 40) ==>
           (_forall(size_t j, (pos <= j && j < return) ==> !FEMU_CEL_SEG_STOP(s[j])) &&
            (return == n || FEMU_CEL_SEG_STOP(s[return]))))
{
  if (pos < n && s[pos] == 40U) {
    size_t k = pos + 1U;
    while (k < n)
      _invariant(pos < k && k <= n && n <= s._length && s[pos] == 40 && _forall(size_t j, (pos < j && j < k) ==> s[j] != 41))
      _decreases(n - k)
    {
      if (s[k] == 41U) return k + 1U;
      k++;
    }
    return pos;
  }
  size_t e = pos;
  while (e < n)
    _invariant(pos <= e && e <= n && n <= s._length && !(pos < n && s[pos] == 40))
    _invariant(_forall(size_t j, (pos <= j && j < e) ==> !FEMU_CEL_SEG_STOP(s[j])))
    _decreases(n - e)
  {
    uint8_t c = s[e];
    if (FEMU_CEL_SEG_STOP(c)) return e;
    e++;
  }
  return e;
}

/* The first `/` at or after `p` in `s[0..n)`, or `n`. */
static inline size_t femu_cel_slash_end(_array const uint8_t *s, size_t n, size_t p)
  _requires(p <= n && n <= s._length)
  _ensures(p <= return && return <= n && (return == n || s[return] == 47))
  _ensures(_forall(size_t j, (p <= j && j < return) ==> s[j] != 47))
{
  size_t e = p;
  while (e < n)
    _invariant(p <= e && e <= n && n <= s._length && _forall(size_t j, (p <= j && j < e) ==> s[j] != 47))
    _decreases(n - e)
  {
    if (s[e] == 47U) return e;
    e++;
  }
  return e;
}

/* The canonical text's length after one more segment of `len` bytes (a `/` and the bytes), or `limit` and above
 * kept at `limit` (the caller then fails the allocation). */
static inline uint64_t femu_cel_path_len_add(uint64_t total, uint64_t len, uint64_t limit)
  _requires(total <= limit)
  _ensures(return == ((_specint)total + len + 1 <= limit ? (_specint)total + len + 1 : limit))
{
  if (len >= limit - total) return limit;
  return total + len + 1U;
}

/* Bytes for `count` elements of `size` bytes, or 0 when that passes `limit`. */
static inline uint64_t femu_cel_array_bytes(uint64_t count, uint64_t size, uint64_t limit)
  _requires(size > 0)
  _ensures(return == ((_specint)count * size <= limit ? (_specint)count * size : 0))
{
  if (count > limit / size) return 0U;
  return count * size;
}

/* --- The call graph --- */

/* The state of a callee in the depth-first search: 0 not yet seen (search it), 1 on the pending component stack,
 * 2 done (use its depth). */
static inline uint32_t femu_cel_visit(uint8_t color)
  _ensures(return == (color == 0 ? 0 : (color == 1 ? 1 : 2)))
{
  if (color == 0U) return 0U;
  return color == 1U ? 1U : 2U;
}

/* The verdict before the cycle search: 0 none yet, 1 out of memory, 2 a call with too many arguments. */
static inline uint32_t femu_cel_graph_verdict(bool oom, bool arity_error)
  _ensures(return == (oom ? 1 : (arity_error ? 2 : 0)))
{
  if (oom) return 1U;
  return arity_error ? 2U : 0U;
}

/* Whether a function a condition can call starts a deeper chain than `deepest`. */
static inline bool femu_cel_deeper_root(bool root, uint32_t depth, uint32_t deepest)
  _ensures(return == (root && depth > deepest))
{
  return root && depth > deepest;
}

/* Whether the callee lies on the deepest chain below the caller (its depth one less). */
static inline bool femu_cel_on_deepest(uint32_t callee_depth, uint32_t caller_depth)
  _ensures(return == ((_specint)callee_depth + 1 == (_specint)caller_depth))
{
  return caller_depth > 0U && callee_depth == caller_depth - 1U;
}

/* Whether `len` more bytes fit after `used` of `cap`. */
static inline bool femu_cel_room(uint64_t used, uint64_t len, uint64_t cap)
  _requires(used <= cap)
  _ensures(return == ((_specint)used + len <= cap))
{
  return len <= cap - used;
}

/* --- The match walk and the request --- */

/* The segments a recursive wildcard at `req_idx` of `count` may take: from 0 (rules_version 2) or 1, to all that are
 * left; false when even the fewest do not fit. */
static inline bool femu_cel_take_bounds(uint32_t rules_version, uint64_t req_idx, uint64_t count, _out uint64_t *least,
                                        _out uint64_t *most)
  _requires(req_idx <= count)
  _ensures(return == ((_specint)req_idx + (rules_version == 2 ? 0 : 1) <= count))
  _ensures(return ==> (*least == (rules_version == 2 ? 0 : 1) && *most == count - req_idx))
{
  uint64_t first = rules_version == 2U ? 0U : 1U;
  *least = first;
  *most = count - req_idx;
  return first <= count - req_idx;
}

/* Whether a match may bind one more capture (at most FEMU_CEL_MAX_PATH_CAPTURES + 4 = 24). */
static inline bool femu_cel_bind_room(uint32_t count)
  _ensures(return == (count < 24))
{
  return count < 24U;
}

/* An allow condition's three-valued result `r4` (3 a hard error): 0 merge it, 1 end the request with a hard error,
 * 2 remember that the document budget ran out and go on. */
static inline uint32_t femu_cel_allow_outcome(uint8_t r4, bool budget_hit)
  _ensures(return == (r4 != 3 ? 0 : (budget_hit ? 2 : 1)))
{
  if (r4 != 3U) return 0U;
  return budget_hit ? 2U : 1U;
}

/* Whether an allow needs code: only a conditional one does. */
static inline bool femu_cel_allow_needs_code(bool unconditional)
  _ensures(return == !unconditional)
{
  return !unconditional;
}

/* A request's budget: its own when set (non-zero), else the default. */
static inline uint32_t femu_cel_budget_or(uint32_t own, uint32_t fallback)
  _ensures(return == (own > 0 ? own : fallback))
{
  return own > 0U ? own : fallback;
}

/* The walk's result after one service: a walk that granted nothing after running out of the document budget is a
 * hard error (3). */
static inline uint8_t femu_cel_service_result(uint8_t agg, bool budget_raised)
  _ensures(return == ((agg != 1 && budget_raised) ? 3 : agg))
{
  if (agg != 1U && budget_raised) return 3U;
  return agg;
}

/* The decision for the walk's result: 1 allow, 3 hard error, 2 soft error, else deny (0). */
static inline uint32_t femu_cel_decision_of(uint8_t agg)
  _ensures(return == ((agg == 1 || agg == 2 || agg == 3) ? agg : 0))
{
  if (agg == 1U || agg == 2U || agg == 3U) return agg;
  return 0U;
}

/* --- `int(string)` --- */

/* Functions for the contract below, on the whole text `s`: `first` is where the digits start (after a sign), `neg`
 * is 1 for a leading `-`, `lim` the largest magnitude i64 holds for that sign, and `value` the magnitude of the digits
 * in `i..e` (once it passes `lim` it is kept). */
_include_pulse(CelIntText,
  module S = FStar.Seq
  let first (s: S.seq FStar.UInt8.t) : int =
    if S.length s > 0 && (FStar.UInt8.v (S.index s 0) = 45 || FStar.UInt8.v (S.index s 0) = 43) then 1 else 0
  let neg (s: S.seq FStar.UInt8.t) : int = if S.length s > 0 && FStar.UInt8.v (S.index s 0) = 45 then 1 else 0
  let lim (s: S.seq FStar.UInt8.t) : int = if neg s = 1 then 9223372036854775808 else 9223372036854775807
  let rec value (s: S.seq FStar.UInt8.t) (i e: nat) (l acc: int) : Tot int (decreases (if i < e then e - i else 0)) =
    if acc > l || i >= e || i >= S.length s then acc
    else value s (i + 1) e l (acc * 10 + FStar.UInt8.v (S.index s i) - 48)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_CEL_DIGIT_AT(s, k) ((s)[k] >= 48 && (s)[k] <= 57)
#define FEMU_CEL_INT_FIRST ((_specint)_inline_pulse(CelIntText.first (reveal val_s)))
#define FEMU_CEL_INT_NEG ((_specint)_inline_pulse(CelIntText.neg (reveal val_s)))
#define FEMU_CEL_INT_LIM ((_specint)_inline_pulse(CelIntText.lim (reveal val_s)))
#define FEMU_CEL_INT_VALUE \
  ((_specint)_inline_pulse(CelIntText.value (reveal val_s) (CelIntText.first (reveal val_s)) (SizeT.v $(n)) (CelIntText.lim (reveal val_s)) 0))

/* Rust's `i64::from_str` on `s[0..n)`: an optional sign, then at least one decimal digit and nothing else, within
 * i64; `*value` is the number. */
static inline bool femu_cel_int_text(_array const uint8_t *s, size_t n, _out int64_t *value)
  _requires(n <= s._length)
  _ensures(return == (n > FEMU_CEL_INT_FIRST &&
                      _forall(size_t j, (FEMU_CEL_INT_FIRST <= j && j < n) ==> FEMU_CEL_DIGIT_AT(s, j)) &&
                      FEMU_CEL_INT_VALUE <= FEMU_CEL_INT_LIM))
  _ensures(return ==> (_specint)*value == (FEMU_CEL_INT_NEG == 1 ? 0 - FEMU_CEL_INT_VALUE : FEMU_CEL_INT_VALUE))
{
  *value = 0;
  if (n == 0U) return false;
  bool neg = s[0] == 45U;
  size_t first = (s[0] == 45U || s[0] == 43U) ? 1U : 0U;
  if (first >= n) return false;
  uint64_t limit = neg ? 9223372036854775808ULL : 9223372036854775807ULL;
  uint64_t acc = 0U;
  size_t i = first;
  while (i < n)
    _invariant(first <= i && i <= n && n <= s._length && first < n && (_specint)first == FEMU_CEL_INT_FIRST)
    _invariant((neg ? 1 : 0) == FEMU_CEL_INT_NEG && (_specint)limit == FEMU_CEL_INT_LIM)
    _invariant(_forall(size_t j, (first <= j && j < i) ==> FEMU_CEL_DIGIT_AT(s, j)))
    _invariant(acc <= limit)
    _invariant(FEMU_CEL_INT_VALUE ==
               (_specint)_inline_pulse(CelIntText.value (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) (UInt64.v $(limit)) (UInt64.v $(acc))))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (c < 48U || c > 57U) return false;
    uint64_t d = (uint64_t)(c - 48U);
    if (acc > (limit - d) / 10U) return false;
    acc = acc * 10U + d;
    i++;
  }
  if (neg) {
    *value = acc == 9223372036854775808ULL ? INT64_MIN : -(int64_t)acc;
  } else {
    *value = (int64_t)acc;
  }
  return true;
}

#endif
