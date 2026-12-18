#ifndef FEMU_RTDB_REGEX_LOGIC_H
#define FEMU_RTDB_REGEX_LOGIC_H
/* Proved automata, minimization, counted-repeat, reader, and UTF-16 decisions for femu_rtdb_rules_regex.c. */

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

/* Whether a block has only one incoming signature covering all its states, so it does not split (graph_refine). */
static inline bool femu_rtdb_regex_split_noop(size_t groups, size_t touched, size_t block_count)
  _ensures(return == (groups == 1 && touched == block_count))
{
  return groups == 1U && touched == block_count;
}

/* Whether the untouched remainder stays as the original block during Hopcroft splitting (graph_refine). */
static inline bool femu_rtdb_regex_split_rest_stays(size_t rest_count, size_t largest_len)
  _ensures(return == (rest_count > largest_len))
{
  return rest_count > largest_len;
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

/* Whether a string at `a_at` of length `a_len` ends right at `pool_len` (string_join). */
static inline bool femu_rtdb_regex_string_ends_pool(uint32_t a_at, uint32_t a_len, size_t pool_len)
  _ensures(return == ((_specint)a_at + a_len == pool_len))
{
  return pool_len >= a_at && pool_len - a_at == a_len;
}

/* Whether `units[at]` exists and equals `unit` (peek_is). */
static inline bool femu_rtdb_regex_peek_is(_array const uint16_t *units, size_t count, size_t at, uint16_t unit)
  _requires(units._length == count)
  _ensures(return == (at < count && units[at] == unit))
{
  return at < count && units[at] == unit;
}

/* Whether `units[at]` exists and is an ASCII decimal digit '0'..'9' (is_digit). */
static inline bool femu_rtdb_regex_is_digit_at(_array const uint16_t *units, size_t count, size_t at)
  _requires(units._length == count)
  _ensures(return == (at < count && units[at] >= 48 && units[at] <= 57))
{
  return at < count && units[at] >= 48U && units[at] <= 57U;
}

/* Whether `{min,max}` bounds are rejected under strict mode (read_repeat). */
static inline bool femu_rtdb_regex_repeat_bounds_bad(bool strict, bool bounded, uint32_t min, uint32_t max)
  _ensures(return == (strict && bounded && min > max))
{
  return strict && bounded && min > max;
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

/* Whether a unit is a disallowed bare metacharacter in strict mode (read_atom). */
static inline bool femu_rtdb_regex_strict_atom_bad(uint16_t unit)
  _ensures(return == (unit == 124 || unit == 41 || unit == 42 || unit == 43 || unit == 63 || unit == 123))
{
  return unit == 124U || unit == 41U || unit == 42U || unit == 43U || unit == 63U || unit == 123U;
}

/* Whether a unit is an unescaped anchor '^' (94) or '$' (36) (read_atom). */
static inline bool femu_rtdb_regex_is_anchor(uint16_t unit)
  _ensures(return == (unit == 36 || unit == 94))
{
  return unit == 36U || unit == 94U;
}

/* Strips leading '^' and trailing '$' from `pattern[0..len)` into `[start, end)` (regex_run). */
static inline void femu_rtdb_regex_anchors(_array const uint32_t *pattern, size_t len, _out size_t *start,
                                           _out size_t *end)
  _requires(pattern._length == len)
  _ensures(*start == ((len > 0 && pattern[0] == 94) ? 1 : 0))
  _ensures(*end == ((len > *start && pattern[len - 1] == 36) ? len - 1 : len))
  _ensures(*start <= *end && *end <= len)
{
  size_t s = len > 0U && pattern[0] == 94U ? 1U : 0U;
  size_t e = len > s && pattern[len - 1U] == 36U ? len - 1U : len;
  *start = s;
  *end = e;
}

/* Whether `(2 * len + 8) * 2` bytes fit in `limit` without wrapping (regex_run). */
static inline bool femu_rtdb_regex_units_buf_fits(uint64_t len, uint64_t limit)
  _requires(limit >= 16)
  _ensures(return == (len <= (limit / 2 - 8) / 2))
{
  return len <= (limit / 2U - 8U) / 2U;
}

/* High surrogate UTF-16 code unit for a supplementary scalar value c in [0x10000, 0x10FFFF] (regex_run). */
static inline uint16_t femu_rtdb_regex_utf16_high(uint32_t c)
  _requires(c >= 65536 && c <= 1114111)
  _ensures((_specint)return == 55296 + ((_specint)c - 65536) / 1024)
  _ensures(return >= 55296 && return <= 56319)
{
  return (uint16_t)(55296U + (c - 65536U) / 1024U);
}

/* Low surrogate UTF-16 code unit for a supplementary scalar value c in [0x10000, 0x10FFFF] (regex_run). */
static inline uint16_t femu_rtdb_regex_utf16_low(uint32_t c)
  _requires(c >= 65536 && c <= 1114111)
  _ensures((_specint)return == 56320 + ((_specint)c - 65536) % 1024)
  _ensures(return >= 56320 && return <= 57343)
{
  return (uint16_t)(56320U + (c - 65536U) % 1024U);
}

#endif
