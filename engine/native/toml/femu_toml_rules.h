#ifndef FEMU_TOML_RULES_H
#define FEMU_TOML_RULES_H
/* The TOML parser's structural decisions (tables, arrays, inline tables, string scanning, value display), proved with
 * C-with-PAL (scripts/verify-pal.sh). The parser in femu_toml.c reads its state and calls these. Node kinds:
 * 0 value, 1 table, 2 array of tables (toml_kind_t); value kinds 5 array and 6 table (toml_value_kind_t). */
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* One step of walking a dotted key down the tree: 0 create the table, 1 descend into it, 2 descend into the last row
 * of an array of tables, 3 duplicate key, 4 cannot extend a value. */
static inline uint32_t femu_toml_walk_step(bool exists, uint32_t kind, bool value_table, bool in_inline, bool dotted,
                                           bool header_defined)
  _ensures(return == (!exists ? 0 : (kind == 0 ? ((in_inline && value_table) ? 3 : 4) :
                      (kind == 2 ? 2 : ((dotted && header_defined) ? 3 : 1)))))
{
  if (!exists) return 0U;
  if (kind == 0U) return (in_inline && value_table) ? 3U : 4U;
  if (kind == 2U) return 2U;
  if (dotted && header_defined) return 3U;
  return 1U;
}

/* A dotted key that ends on a table not made by dotted keys is a duplicate. */
static inline bool femu_toml_dotted_clash(bool dotted, uint64_t count, bool table_dotted)
  _ensures(return == (dotted && count > 0 && !table_dotted))
{
  return dotted && count > 0U && !table_dotted;
}

/* A `[table]` header: 0 create it, 1 define the existing implicit table, 2 duplicate key (a value, an array of tables,
 * a table already defined by a header or made by dotted keys). */
static inline uint32_t femu_toml_define_step(bool exists, uint32_t kind, bool header_defined, bool dotted)
  _ensures(return == (!exists ? 0 : ((kind != 1 || header_defined || dotted) ? 2 : 1)))
{
  if (!exists) return 0U;
  if (kind != 1U || header_defined || dotted) return 2U;
  return 1U;
}

/* A `[[table]]` header: 0 create the array, 1 append a row, 2 duplicate key (the name holds something else). */
static inline uint32_t femu_toml_append_step(bool exists, uint32_t kind)
  _ensures(return == (!exists ? 0 : (kind == 2 ? 1 : 2)))
{
  if (!exists) return 0U;
  return kind == 2U ? 1U : 2U;
}

/* After a line's content and an optional CR, the byte `ch` (-1 at the end): 0 end of input, 1 a line feed to
 * consume, 2 something else (an error). */
static inline uint32_t femu_toml_line_close(int32_t ch)
  _ensures(return == (ch < 0 ? 0 : (ch == 10 ? 1 : 2)))
{
  if (ch < 0) return 0U;
  return ch == 10 ? 1U : 2U;
}

/* A header's closing brackets: `]]` for an array of tables, `]` for a table. */
static inline bool femu_toml_header_close(bool array, int32_t c0, int32_t c1)
  _ensures(return == (array ? (c0 == 93 && c1 == 93) : c0 == 93))
{
  if (array) return c0 == 93 && c1 == 93;
  return c0 == 93;
}

/* Only arrays and tables carry the conversion errors of their children. */
static inline bool femu_toml_resolves(uint32_t value_kind)
  _ensures(return == (value_kind == 5 || value_kind == 6))
{
  return value_kind == 5U || value_kind == 6U;
}

/* The child whose conversion error a table reports: the first one in an array, the least key in a table. */
static inline bool femu_toml_failure_wins(bool has_failed, bool array, bool key_less)
  _ensures(return == (!has_failed || (!array && key_less)))
{
  if (!has_failed) return true;
  return !array && key_less;
}

/* At the start of an array or inline table element, the byte `ch` (-1 at the end): 0 unterminated, 1 the closing
 * bracket, 2 an element. */
static inline uint32_t femu_toml_list_open(int32_t ch, int32_t close)
  _ensures(return == (ch == close ? 1 : (ch < 0 ? 0 : 2)))
{
  if (ch == close) return 1U;
  if (ch < 0) return 0U;
  return 2U;
}

/* After an element: 0 unterminated, 1 a comma to consume, 2 the closing bracket (left for the next round), 3 an
 * error. */
static inline uint32_t femu_toml_list_after(int32_t ch, int32_t close)
  _ensures(return == (ch < 0 ? 0 : (ch == 44 ? 1 : (ch == close ? 2 : 3))))
{
  if (ch < 0) return 0U;
  if (ch == 44) return 1U;
  return ch == close ? 2U : 3U;
}

/* One step of the structural pre-scan of an inline table (`table`) or an array, in state 0 key, 1 assignment,
 * 2 value, 3 comma, at the byte `ch` (-1 at the end; `close` is `}` or `]`). Actions: 0 close, 1 unclosed, 2 extra
 * comma, 3 comma (next: key or value), 4 `=` in an array, 5 extra assignment, 6 assignment (next: value), 7 missing
 * comma between array elements, 8 invalid inline table element, 9 missing opening bracket, 10 scan a value (next:
 * comma), 11 missing assignment, 12 missing key, 13 scan a key (next: assignment), 14 missing comma. */
static inline uint32_t femu_toml_container_step(bool table, uint32_t state, int32_t ch, int32_t close)
  _requires(state <= 3)
  _ensures(return == (ch < 0 ? 1 : (ch == close ? 0 :
                      (ch == 44 ? (state != 3 ? 2 : 3) :
                      (ch == 61 ? (!table ? 4 : ((state != 0 && state != 1) ? 5 : 6)) :
                      ((ch == 125 || ch == 93) ? ((!table && state == 3) ? 7 : ((table && state != 2) ? 8 : 9)) :
                      (state == 2 ? 10 : (state == 1 ? 11 : ((table && (ch == 91 || ch == 123)) ? 12 :
                      (state == 0 ? 13 : 14))))))))))
{
  if (ch < 0) return 1U;
  if (ch == close) return 0U;
  if (ch == 44) return state != 3U ? 2U : 3U;
  if (ch == 61) {
    if (!table) return 4U;
    if (state != 0U && state != 1U) return 5U;
    return 6U;
  }
  if (ch == 125 || ch == 93) {
    if (!table && state == 3U) return 7U;
    if (table && state != 2U) return 8U;
    return 9U;
  }
  if (state == 2U) return 10U;
  if (state == 1U) return 11U;
  if (table && (ch == 91 || ch == 123)) return 12U;
  if (state == 0U) return 13U;
  return 14U;
}

/* One step of skipping a string in the pre-scan, at the byte `c` with `next` after it (-1 at the end): 0 stop before
 * a line feed (single-line strings), 1 a run of quotes (multi-line strings), 2 step past the closing quote and stop,
 * 3 step one byte, 4 step over an escaped quote or backslash (basic strings). */
static inline uint32_t femu_toml_string_skip(bool multi, uint8_t quote, uint8_t c, int32_t next)
  _ensures(return == ((!multi && c == 10) ? 0 : ((multi && c == quote) ? 1 : (c == quote ? 2 :
                      ((quote == 34 && c == 92 && (next == 34 || next == 92)) ? 4 : 3)))))
{
  if (!multi && c == 10U) return 0U;
  if (multi && c == quote) return 1U;
  if (c == quote) return 2U;
  if (quote == 34U && c == 92U && (next == 34 || next == 92)) return 4U;
  return 3U;
}

/* Writing a float in positional notation with the decimal point after `point` digits: the zeros written before the
 * digits (`leading`: `0.` and then -point zeros when point <= 0) or after them (point zeros, when point >= 0). */
static inline uint32_t femu_toml_zero_run(int32_t point, bool leading)
  _requires(point > -1000 && point < 1000)
  _ensures(leading ==> return == (point <= 0 ? -point : 0))
  _ensures(!leading ==> return == (point >= 0 ? point : 0))
{
  if (leading) return point <= 0 ? (uint32_t)(0 - point) : 0U;
  return point >= 0 ? (uint32_t)point : 0U;
}

/* The value kind a field of a private datetime table has: an array of tables is an array, a table a table. */
static inline uint32_t femu_toml_field_kind(uint32_t kind, uint32_t value_kind)
  _ensures(return == (kind == 2 ? 5 : (kind == 1 ? 6 : value_kind)))
{
  if (kind == 2U) return 5U;
  if (kind == 1U) return 6U;
  return value_kind;
}

/* How the private datetime field is reported: 0 a string (parsed as a datetime), 1 a scalar shown with its value
 * (integer 1, float 2, boolean 3), 2 an array or table shown by its type. */
static inline uint32_t femu_toml_private_class(uint32_t value_kind)
  _ensures(return == (value_kind == 0 ? 0 : ((value_kind == 1 || value_kind == 2 || value_kind == 3) ? 1 : 2)))
{
  if (value_kind == 0U) return 0U;
  if (value_kind == 1U || value_kind == 2U || value_kind == 3U) return 1U;
  return 2U;
}

/* The word for a float that has no digits: 0 `NaN`, 1 `-inf`, 2 `inf`, 3 none (written with digits). */
static inline uint32_t femu_toml_float_word(bool is_nan, bool is_inf, bool negative)
  _ensures(return == (is_nan ? 0 : (is_inf ? (negative ? 1 : 2) : 3)))
{
  if (is_nan) return 0U;
  if (is_inf) return negative ? 1U : 2U;
  return 3U;
}

#endif
