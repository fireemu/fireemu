#ifndef FEMU_RTDB_JSON_SCAN_H
#define FEMU_RTDB_JSON_SCAN_H
/* The byte-level decisions of the Realtime Database JSON reader (femu_rtdb_json.c) on what a client sends: the escapes
 * of a string, the UTF-8 the reader writes for them, and the line and column of a place. Each is proved with
 * C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The escapes of a JSON string after the backslash at `at - 1`: the kind (0 bad, 1 a character, 2 a lone surrogate),
 * the character, and where reading goes on. A high surrogate followed by `\u` and a low one is one character; a lone
 * high surrogate leaves what follows it to be read afresh. */
_include_pulse(RtdbJsonEscape,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else (-1)
  let hexv (b: int) : int =
    if 48 <= b && b <= 57 then b - 48 else if 97 <= b && b <= 102 then b - 87 else if 65 <= b && b <= 70 then b - 55 else 16
  let hex4_ok (s: S.seq FStar.UInt8.t) (len a: nat) =
    a + 4 <= len && hexv (ch s a) < 16 && hexv (ch s (a + 1)) < 16 && hexv (ch s (a + 2)) < 16 && hexv (ch s (a + 3)) < 16
  let hex4 (s: S.seq FStar.UInt8.t) (a: nat) : int =
    hexv (ch s a) * 4096 + hexv (ch s (a + 1)) * 256 + hexv (ch s (a + 2)) * 16 + hexv (ch s (a + 3))
  let simple (c: int) : int =
    if c = 34 || c = 92 || c = 47 then c else if c = 98 then 8 else if c = 102 then 12 else if c = 110 then 10
    else if c = 114 then 13 else if c = 116 then 9 else 0
  let low_at (s: S.seq FStar.UInt8.t) (len a: nat) =
    a + 2 <= len && ch s a = 92 && ch s (a + 1) = 117 && hex4_ok s len (a + 2) && 56320 <= hex4 s (a + 2) && hex4 s (a + 2) < 57344
  let escape (s: S.seq FStar.UInt8.t) (len at: nat) : (int & int & nat) =
    if at >= len then (0, 0, at)
    else if ch s at <> 117 then (if simple (ch s at) = 0 then (0, 0, at + 1) else (1, simple (ch s at), at + 1))
    else if not (hex4_ok s len (at + 1)) then (0, 0, at + 1)
    else
      let first = hex4 s (at + 1) in
      if 55296 <= first && first < 56320 then
        (if low_at s len (at + 5) then (1, 65536 + (first - 55296) * 1024 + (hex4 s (at + 7) - 56320), at + 11) else (2, 0, at + 5))
      else if 56320 <= first && first < 57344 then (2, 0, at + 5)
      else (1, first, at + 5)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The value of the hex digit `b`, 16 when it is none. */
static inline uint32_t femu_rtdb_json_hex_digit(uint8_t b)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbJsonEscape.hexv (UInt8.v $(b))))
{
  if (b >= 48U && b <= 57U) return (uint32_t)b - 48U;
  if (b >= 97U && b <= 102U) return (uint32_t)b - 87U;
  if (b >= 65U && b <= 70U) return (uint32_t)b - 55U;
  return 16U;
}

/* The value of the four hex digits at `at` (of `\uXXXX`); false when they are not all there. */
static inline bool femu_rtdb_json_hex4(_array const uint8_t *text, size_t len, size_t at, _out uint32_t *value)
  _requires(text._length == len && at <= len)
  _ensures(return == (_Bool)_inline_pulse(RtdbJsonEscape.hex4_ok (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))))
  _ensures((_Bool)_inline_pulse(not (RtdbJsonEscape.hex4_ok (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))) || UInt32.v $(*value) = RtdbJsonEscape.hex4 (reveal val_text) (SizeT.v $(at))))
  _ensures(*value < 65536)
{
  *value = 0U;
  if (len - at < 4U) return false;
  uint32_t d0 = femu_rtdb_json_hex_digit(text[at]);
  uint32_t d1 = femu_rtdb_json_hex_digit(text[at + 1U]);
  uint32_t d2 = femu_rtdb_json_hex_digit(text[at + 2U]);
  uint32_t d3 = femu_rtdb_json_hex_digit(text[at + 3U]);
  if (d0 >= 16U || d1 >= 16U || d2 >= 16U || d3 >= 16U) return false;
  *value = d0 * 4096U + d1 * 256U + d2 * 16U + d3;
  return true;
}

/* What an escape stands for. */
#define FEMU_RTDB_JSON_ESCAPE_BAD 0
#define FEMU_RTDB_JSON_ESCAPE_CHAR 1
#define FEMU_RTDB_JSON_ESCAPE_LONE 2

/* The character the one-letter escape `c` stands for, 0 when it is none. */
static inline uint32_t femu_rtdb_json_simple_escape(uint8_t c)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbJsonEscape.simple (UInt8.v $(c))))
{
  if (c == 34U || c == 92U || c == 47U) return c;
  if (c == 98U) return 8U;
  if (c == 102U) return 12U;
  if (c == 110U) return 10U;
  if (c == 114U) return 13U;
  if (c == 116U) return 9U;
  return 0U;
}

/* Whether `\u` and a low surrogate stand at `at`; its value in `*second`. */
static inline bool femu_rtdb_json_low_at(_array const uint8_t *text, size_t len, size_t at, _out uint32_t *second)
  _requires(text._length == len && at <= len)
  _ensures(return == (_Bool)_inline_pulse(RtdbJsonEscape.low_at (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))))
  _ensures((_Bool)_inline_pulse(not (RtdbJsonEscape.low_at (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))) || UInt32.v $(*second) = RtdbJsonEscape.hex4 (reveal val_text) (SizeT.v $(at) + 2)))
{
  *second = 0U;
  if (len - at < 2U || text[at] != 92U || text[at + 1U] != 117U) return false;
  uint32_t value;
  if (!femu_rtdb_json_hex4(text, len, at + 2U, &value)) return false;
  if (value < 0xDC00U || value >= 0xE000U) return false;
  *second = value;
  return true;
}

/* What the escape after a backslash at `at - 1` stands for: the kind (FEMU_RTDB_JSON_ESCAPE_*), the character in
 * `*cp` and where reading goes on in `*next`, all as RtdbJsonEscape.escape says. */
static inline int femu_rtdb_json_escape(_array const uint8_t *text, size_t len, size_t at, _out uint32_t *cp,
                                        _out size_t *next)
  _requires(text._length == len && at <= len)
  _ensures((_Bool)_inline_pulse(RtdbJsonEscape.escape (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at)) = (Int32.v $(return), UInt32.v $(*cp), SizeT.v $(*next))))
  _ensures(*next <= len && *cp <= 1114111)
{
  *cp = 0U;
  *next = at;
  if (at == len) return FEMU_RTDB_JSON_ESCAPE_BAD;
  uint8_t c = text[at];
  *next = at + 1U;
  if (c != 117U) {
    uint32_t simple = femu_rtdb_json_simple_escape(c);
    if (simple == 0U) return FEMU_RTDB_JSON_ESCAPE_BAD;
    *cp = simple;
    return FEMU_RTDB_JSON_ESCAPE_CHAR;
  }
  uint32_t first;
  if (!femu_rtdb_json_hex4(text, len, at + 1U, &first)) return FEMU_RTDB_JSON_ESCAPE_BAD;
  *next = at + 5U;
  if (first >= 0xD800U && first < 0xDC00U) {
    uint32_t second;
    if (femu_rtdb_json_low_at(text, len, at + 5U, &second)) {
      *cp = 0x10000U + (first - 0xD800U) * 1024U + (second - 0xDC00U);
      *next = at + 11U;
      return FEMU_RTDB_JSON_ESCAPE_CHAR;
    }
    return FEMU_RTDB_JSON_ESCAPE_LONE;
  }
  if (first >= 0xDC00U && first < 0xE000U) return FEMU_RTDB_JSON_ESCAPE_LONE;
  *cp = first;
  return FEMU_RTDB_JSON_ESCAPE_CHAR;
}

/* The UTF-8 of the scalar value `cp` (or of a surrogate, as three bytes) at the start of `out`; its length. */
static inline size_t femu_rtdb_json_put_scalar(_array uint8_t *out, uint32_t cp)
  _requires(out._length >= 4 && cp <= 1114111)
  _ensures(out._length == _old(out._length))
  _ensures(cp < 128 ==> (return == 1 && out[0] == cp))
  _ensures((cp >= 128 && cp < 2048) ==> (return == 2 && out[0] == 192 + cp / 64 && out[1] == 128 + cp % 64))
  _ensures((cp >= 2048 && cp < 65536) ==>
           (return == 3 && out[0] == 224 + cp / 4096 && out[1] == 128 + (cp / 64) % 64 && out[2] == 128 + cp % 64))
  _ensures(cp >= 65536 ==> (return == 4 && out[0] == 240 + cp / 262144 && out[1] == 128 + (cp / 4096) % 64 &&
                            out[2] == 128 + (cp / 64) % 64 && out[3] == 128 + cp % 64))
  _ensures(_forall(size_t j, (j >= return && j < out._length) ==> out[j] == _old(out[j])))
{
  if (cp < 0x80U) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp < 0x800U) {
    out[0] = (uint8_t)(0xC0U + cp / 64U);
    out[1] = (uint8_t)(0x80U + cp % 64U);
    return 2U;
  }
  if (cp < 0x10000U) {
    out[0] = (uint8_t)(0xE0U + cp / 4096U);
    out[1] = (uint8_t)(0x80U + (cp / 64U) % 64U);
    out[2] = (uint8_t)(0x80U + cp % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U + cp / 262144U);
  out[1] = (uint8_t)(0x80U + (cp / 4096U) % 64U);
  out[2] = (uint8_t)(0x80U + (cp / 64U) % 64U);
  out[3] = (uint8_t)(0x80U + cp % 64U);
  return 4U;
}

/* The line and column of a place, counted on from a known one: how many line feeds the bytes from `from` to `to` hold,
 * and the characters (bytes that are no continuation byte) after the last of them. */
_include_pulse(RtdbJsonPosition,
  module S = FStar.Seq
  let rec line (s: S.seq FStar.UInt8.t) (i to: nat) (acc: nat) : Tot nat (decreases (if i < to then to - i else 0)) =
    if i >= to || i >= S.length s then acc
    else line s (i + 1) to (if FStar.UInt8.v (S.index s i) = 10 then acc + 1 else acc)
  let rec column (s: S.seq FStar.UInt8.t) (i to: nat) (acc: nat) : Tot nat (decreases (if i < to then to - i else 0)) =
    if i >= to || i >= S.length s then acc
    else
      let b = FStar.UInt8.v (S.index s i) in
      column s (i + 1) to (if b = 10 then 1 else if b >= 128 && b < 192 then acc else acc + 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The line and column at `to`, from `line` and `column` at `from`. */
static inline void femu_rtdb_json_position(_array const uint8_t *text, size_t from, size_t to, uint64_t line,
                                           uint64_t column, _out uint64_t *line_at, _out uint64_t *column_at)
  _requires(from <= to && to <= text._length && line + (_specint)(to - from) < UINT64_MAX &&
            column + (_specint)(to - from) < UINT64_MAX)
  _ensures((_Bool)_inline_pulse(UInt64.v $(*line_at) = RtdbJsonPosition.line (reveal val_text) (SizeT.v $(from)) (SizeT.v $(to)) (UInt64.v $(line))))
  _ensures((_Bool)_inline_pulse(UInt64.v $(*column_at) = RtdbJsonPosition.column (reveal val_text) (SizeT.v $(from)) (SizeT.v $(to)) (UInt64.v $(column))))
{
  uint64_t l = line;
  uint64_t c = column;
  *line_at = l;
  *column_at = c;
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to && to <= text._length)
    _invariant(l <= line + (_specint)(i - from) && c <= column + (_specint)(i - from) + 1)
    _invariant((_Bool)_inline_pulse(RtdbJsonPosition.line (reveal val_text) (SizeT.v $(from)) (SizeT.v $(to)) (UInt64.v $(line)) =
                                    RtdbJsonPosition.line (reveal val_text) (SizeT.v $(i)) (SizeT.v $(to)) (UInt64.v $(l))))
    _invariant((_Bool)_inline_pulse(RtdbJsonPosition.column (reveal val_text) (SizeT.v $(from)) (SizeT.v $(to)) (UInt64.v $(column)) =
                                    RtdbJsonPosition.column (reveal val_text) (SizeT.v $(i)) (SizeT.v $(to)) (UInt64.v $(c))))
    _decreases(to - i)
  {
    uint8_t byte = text[i];
    if (byte == 10U) {
      l = l + 1U;
      c = 1U;
    } else if (byte < 128U || byte >= 192U) {
      c = c + 1U;
    }
    i = i + 1U;
  }
  *line_at = l;
  *column_at = c;
}

/* The syntax of a JSON number (RFC 8259): an optional minus, `0` or a digit run not starting with `0`, an optional
 * fraction of at least one digit, an optional exponent with an optional sign and at least one digit. Where the
 * number at `at` ends (-1 when the text there is not a number), and whether it has neither fraction nor exponent. */
_include_pulse(RtdbJsonNumber,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (n: nat) (j: int) : int =
    if j >= 0 && j < n && j < S.length s then FStar.UInt8.v (S.index s j) else (-1)
  let is_digit (c: int) = 48 <= c && c <= 57
  let rec digits_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if n > i then n - i else 0)) =
    if i < n && is_digit (byte s n i) then digits_end s n (i + 1) else i
  let int_end (s: S.seq FStar.UInt8.t) (n: nat) (at: nat) : int =
    let i = if byte s n at = 45 then at + 1 else at in
    if byte s n i = 48 then i + 1 else if is_digit (byte s n i) then digits_end s n i else (-1)
  let frac_end (s: S.seq FStar.UInt8.t) (n: nat) (i: int) : int =
    if i < 0 then (-1)
    else if byte s n i = 46 then (if is_digit (byte s n (i + 1)) then digits_end s n (i + 1) else (-1))
    else i
  let exp_end (s: S.seq FStar.UInt8.t) (n: nat) (i: int) : int =
    if i < 0 then (-1)
    else if byte s n i = 101 || byte s n i = 69 then
      (let j = if byte s n (i + 1) = 43 || byte s n (i + 1) = 45 then i + 2 else i + 1 in
       if is_digit (byte s n j) then digits_end s n j else (-1))
    else i
  let number_end (s: S.seq FStar.UInt8.t) (n: nat) (at: nat) : int = exp_end s n (frac_end s n (int_end s n at))
  let integral (s: S.seq FStar.UInt8.t) (n: nat) (at: nat) =
    let i = int_end s n at in i >= 0 && byte s n i <> 46 && byte s n i <> 101 && byte s n i <> 69
  (* The first double quote from `e` on that no backslash escapes (a backslash takes the byte after it), or a place at or past
   * `n` when there is none. *)
  let rec quote_close (s: S.seq FStar.UInt8.t) (n: nat) (e: nat) : Tot nat (decreases (if e < n then n - e else 0)) =
    if e >= n then e else if byte s n e = 34 then e else if byte s n e = 92 then quote_close s n (e + 2)
    else quote_close s n (e + 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_RTDB_JSON_DIGITS_END(text, len, i) \
  ((_specint)_inline_pulse(RtdbJsonNumber.digits_end (reveal val_##text) (SizeT.v $(len)) (SizeT.v $(i))))
#define FEMU_RTDB_JSON_NUMBER_END(text, len, at) \
  ((_specint)_inline_pulse(RtdbJsonNumber.number_end (reveal val_##text) (SizeT.v $(len)) (SizeT.v $(at))))
#define FEMU_RTDB_JSON_INTEGRAL(text, len, at) \
  ((_Bool)_inline_pulse(RtdbJsonNumber.integral (reveal val_##text) (SizeT.v $(len)) (SizeT.v $(at))))

/* The end of the run of decimal digits from `i`. */
static inline size_t femu_rtdb_json_digits_end(_array const uint8_t *text, size_t len, size_t i)
  _requires(i <= len && len <= text._length)
  _ensures(i <= return && return <= len)
  _ensures((_specint)return == FEMU_RTDB_JSON_DIGITS_END(text, len, i))
{
  size_t j = i;
  while (j < len && text[j] >= 48U && text[j] <= 57U)
    _invariant(i <= j && j <= len && len <= text._length)
    _invariant(FEMU_RTDB_JSON_DIGITS_END(text, len, j) == FEMU_RTDB_JSON_DIGITS_END(text, len, i))
    _decreases(len - j)
  {
    j = j + 1U;
  }
  return j;
}

/* Whether a JSON number starts at `at`; its end in `*end` and whether it has neither fraction nor exponent in
 * `*integral` (both 0 when it is not a number). */
static inline bool femu_rtdb_json_number_scan(_array const uint8_t *text, size_t len, size_t at, _out size_t *end,
                                              _out bool *integral)
  _requires(at <= len && len <= text._length)
  _ensures(return == (FEMU_RTDB_JSON_NUMBER_END(text, len, at) >= 0))
  _ensures(return ==> ((_specint)*end == FEMU_RTDB_JSON_NUMBER_END(text, len, at) && *end <= len &&
                       *integral == FEMU_RTDB_JSON_INTEGRAL(text, len, at)))
  _ensures(!return ==> (*end == 0 && !*integral))
{
  size_t i = at;
  *end = 0U;
  *integral = false;
  if (i < len && text[i] == 45U) i = i + 1U;
  if (i < len && text[i] == 48U) {
    i = i + 1U;
  } else if (i < len && text[i] >= 48U && text[i] <= 57U) {
    i = femu_rtdb_json_digits_end(text, len, i);
  } else {
    return false;
  }
  bool whole = true;
  if (i < len && text[i] == 46U) {
    whole = false;
    if (!(i + 1U < len && text[i + 1U] >= 48U && text[i + 1U] <= 57U)) return false;
    i = femu_rtdb_json_digits_end(text, len, i + 1U);
  }
  if (i < len && (text[i] == 101U || text[i] == 69U)) {
    whole = false;
    size_t j = i + 1U;
    if (j < len && (text[j] == 43U || text[j] == 45U)) j = j + 1U;
    if (!(j < len && text[j] >= 48U && text[j] <= 57U)) return false;
    i = femu_rtdb_json_digits_end(text, len, j);
  }
  *end = i;
  *integral = whole;
  return true;
}

/* Where the string opened by the quote at `at` closes: the first `"` after it that no backslash escapes; `len` when
 * there is none. */
static inline size_t femu_rtdb_json_string_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(at < len && len <= text._length)
  _ensures(at < return && return <= len)
  _ensures(return < len ==> (_specint)return == (_specint)_inline_pulse(RtdbJsonNumber.quote_close (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at) + 1)))
  _ensures(return == len ==> (_specint)_inline_pulse(RtdbJsonNumber.quote_close (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at) + 1)) >= len)
{
  size_t e = at + 1U;
  while (e < len && text[e] != 34U)
    _invariant(at < e && e <= len && len <= text._length)
    _invariant((_Bool)_inline_pulse(RtdbJsonNumber.quote_close (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at) + 1) =
                                    RtdbJsonNumber.quote_close (reveal val_text) (SizeT.v $(len)) (SizeT.v $(e))))
    _decreases(len - e)
  {
    if (text[e] == 92U && len - e < 2U) return len;
    e = e + (text[e] == 92U ? 2U : 1U);
  }
  return e;
}

/* What a lone surrogate escape becomes under the policy `lone` (femu_rtdb_json_lone_t: 0 refuse, 1 replace in values,
 * 2 replace everywhere, 3 as a WebSocket frame reads it): false when the text is refused (always under 0, in a key
 * under 1, inside `d.b.authvar` under 3); else the character in `*cp`: under 3, U+0000 in a key or in the frame's
 * path and `?` elsewhere, otherwise `lone_with`. */
static inline bool femu_rtdb_json_lone_action(uint32_t lone, bool key, bool in_authvar, bool frame_path,
                                              uint32_t lone_with, _out uint32_t *cp)
  _requires(lone <= 3)
  _ensures(return == !(lone == 0 || (lone == 1 && key) || (lone == 3 && in_authvar)))
  _ensures(return ==> *cp == (lone == 3 ? ((key || frame_path) ? 0 : 63) : lone_with))
  _ensures(!return ==> *cp == 0)
{
  *cp = 0U;
  if (lone == 0U || (lone == 1U && key) || (lone == 3U && in_authvar)) return false;
  if (lone == 3U) {
    *cp = key || frame_path ? 0U : 63U;
  } else {
    *cp = lone_with;
  }
  return true;
}

#endif
