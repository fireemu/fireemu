#ifndef FEMU_GSON_SCAN_H
#define FEMU_GSON_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The scans of Gson's lenient reader (`femu_gson_reader.h`), each proved to stay in the text and to stop at the first
 * character that ends it. */

/* A character that may be part of a word without quotes: none of / \ ; # = { } [ ] : , space, tab, LF, FF and CR. */
#define FEMU_GSON_LITERAL(c) \
  ((c) != 47 && (c) != 92 && (c) != 59 && (c) != 35 && (c) != 61 && (c) != 123 && (c) != 125 && (c) != 91 && \
   (c) != 93 && (c) != 58 && (c) != 44 && (c) != 32 && (c) != 9 && (c) != 10 && (c) != 12 && (c) != 13)
#define FEMU_GSON_DIGIT(c) ((c) >= 48 && (c) <= 57)

/* 16 stands for a character that is no hexadecimal digit. */
static inline uint32_t femu_gson_hex(uint8_t c)
  _ensures(return <= 16)
  _ensures(c >= 48 && c <= 57 ==> return == c - 48)
  _ensures(c >= 97 && c <= 102 ==> return == c - 87)
  _ensures(c >= 65 && c <= 70 ==> return == c - 55)
  _ensures((return == 16) == !((c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70)))
{
  if (c >= 48U && c <= 57U) return (uint32_t)c - 48U;
  if (c >= 97U && c <= 102U) return (uint32_t)c - 87U;
  if (c >= 65U && c <= 70U) return (uint32_t)c - 55U;
  return 16U;
}

static inline bool femu_gson_literal(uint8_t c)
  _ensures(return == FEMU_GSON_LITERAL(c))
{
  if (c == 47U || c == 92U || c == 59U || c == 35U || c == 61U) return false;
  if (c == 123U || c == 125U || c == 91U || c == 93U || c == 58U || c == 44U) return false;
  if (c == 32U || c == 9U || c == 10U) return false;
  return c != 12U && c != 13U;
}

static inline size_t femu_gson_word_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(return >= at && return <= len)
  _ensures(_forall(size_t k, at <= k && k < return ==> FEMU_GSON_LITERAL(text[k])))
  _ensures(return < len ==> !FEMU_GSON_LITERAL(text[return]))
{
  size_t i = at;
  while (i < len)
    _invariant(i >= at && i <= len && text._length == len)
    _invariant(_forall(size_t k, at <= k && k < i ==> FEMU_GSON_LITERAL(text[k])))
    _decreases(len - i)
  {
    bool literal = femu_gson_literal(text[i]);
    if (!literal) return i;
    i = i + 1U;
  }
  return len;
}

/* A JSON number has a nonempty integer, an optional nonempty fraction and an optional signed exponent. */
_include_pulse(FemuGsonNumber,
  let byte (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat =
    if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 256

  let rec digits (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases (if i < Seq.length s then Seq.length s - i else 0)) =
    if i < Seq.length s && byte s i >= 48 && byte s i <= 57 then digits s (i + 1) else i

  let digits_step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (ensures digits s i == (if i < Seq.length s && byte s i >= 48 && byte s i <= 57 then digits s (i + 1) else i)) = ()

  let valid (s: Seq.seq FStar.UInt8.t) =
    let n = Seq.length s in
    let first = byte s 0 in
    let valid_first = n <> 0 && (first = 45 || (first >= 48 && first <= 57)) in
    let start = if first = 45 then 1 else 0 in
    let whole = digits s start in
    let dot = byte s whole = 46 in
    let exponent = if dot then digits s (whole + 1) else whole in
    let e = byte s exponent in
    let sign = byte s (exponent + 1) in
    let power = if sign = 43 || sign = 45 then exponent + 2 else exponent + 1 in
    valid_first && whole <> start && (byte s start <> 48 || whole = start + 1) && (not dot || exponent <> whole + 1) &&
    (exponent = n || ((e = 69 || e = 101) && power < n && digits s power = n))
)

#define FEMU_GSON_DIGITS(i) ((_specint)_inline_pulse(FemuGsonNumber.digits (reveal val_text) (SizeT.v $(i))))

static inline size_t femu_gson_digits_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(return >= at && return <= len)
  _ensures(_forall(size_t k, at <= k && k < return ==> FEMU_GSON_DIGIT(text[k])))
  _ensures(return < len ==> !FEMU_GSON_DIGIT(text[return]))
  _ensures((_specint)return == FEMU_GSON_DIGITS(at))
  _ensures(return > at ==> FEMU_GSON_DIGIT(text[at]) && FEMU_GSON_DIGIT(text[return - 1]))
{
  size_t i = at;
  while (i < len && FEMU_GSON_DIGIT(text[i]))
    _invariant(i >= at && i <= len && text._length == len)
    _invariant(_forall(size_t k, at <= k && k < i ==> FEMU_GSON_DIGIT(text[k])))
    _invariant(FEMU_GSON_DIGITS(i) == FEMU_GSON_DIGITS(at))
    _invariant(i > at ==> FEMU_GSON_DIGIT(text[at]) && FEMU_GSON_DIGIT(text[i - 1]))
    _decreases(len - i)
  {
    _ghost_stmt(FemuGsonNumber.digits_step (reveal val_text) (SizeT.v $(i)));
    i = i + 1U;
  }
  _ghost_stmt(FemuGsonNumber.digits_step (reveal val_text) (SizeT.v $(i)));
  return i;
}

/* The position of the first end of a block comment at or after `at`, or `len` when there is none. */
static inline size_t femu_gson_comment_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(return == len || (return >= at && return + 1 < len && text[return] == 42 && text[return + 1] == 47))
  _ensures(_forall(size_t k, at <= k && k < return && k + 1 < len ==> !(text[k] == 42 && text[k + 1] == 47)))
{
  size_t i = at;
  while (i < len)
    _invariant(i >= at && i <= len && text._length == len)
    _invariant(_forall(size_t k, at <= k && k < i && k + 1 < len ==> !(text[k] == 42 && text[k + 1] == 47)))
    _decreases(len - i)
  {
    if (len - i > 1U && text[i] == 42U && text[i + 1U] == 47U) return i;
    i = i + 1U;
  }
  return len;
}

/* After the first LF or CR at or after `at`, or `len`. */
static inline size_t femu_gson_line_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at <= len)
  _ensures(return >= at && return <= len)
  _ensures(at < len ==> return > at)
  _ensures(return < len ==> text[return - 1] == 10 || text[return - 1] == 13)
  _ensures(_forall(size_t k, at <= k && k + 1 < return ==> text[k] != 10 && text[k] != 13))
{
  size_t i = at;
  while (i < len)
    _invariant(i >= at && i <= len && text._length == len)
    _invariant(_forall(size_t k, at <= k && k < i ==> text[k] != 10 && text[k] != 13))
    _decreases(len - i)
  {
    if (text[i] == 10U || text[i] == 13U) return i + 1U;
    i = i + 1U;
  }
  return len;
}

/* Where the line that holds `to` begins, looking back no further than `from`. */
static inline size_t femu_gson_line_start(_array const uint8_t *text, size_t from, size_t to)
  _requires(from <= to && to <= text._length)
  _ensures(return >= from && return <= to)
  _ensures(return == from || text[return - 1] == 10)
  _ensures(_forall(size_t k, return <= k && k < to ==> text[k] != 10))
{
  size_t i = to;
  while (i > from)
    _invariant(i >= from && i <= to && to <= text._length)
    _invariant(_forall(size_t k, i <= k && k < to ==> text[k] != 10))
    _decreases(i)
  {
    if (text[i - 1U] == 10U) return i;
    i = i - 1U;
  }
  return from;
}

_include_pulse(FemuGsonCounts,
  let rec newlines (s: Seq.seq FStar.UInt8.t) (lo hi: nat) : Tot nat (decreases hi) =
    if hi <= lo || hi > Seq.length s then 0
    else newlines s lo (hi - 1) + (if FStar.UInt8.v (Seq.index s (hi - 1)) = 10 then 1 else 0)
  let rec units (s: Seq.seq FStar.UInt8.t) (lo hi: nat) : Tot nat (decreases hi) =
    if hi <= lo || hi > Seq.length s then 0
    else let c = FStar.UInt8.v (Seq.index s (hi - 1)) in
      units s lo (hi - 1) + (if c >= 240 then 2 else if c < 128 || c >= 192 then 1 else 0)

  let advance (s: Seq.seq FStar.UInt8.t) (at: nat) : Tot nat =
    if at >= Seq.length s then Seq.length s
    else let c = FStar.UInt8.v (Seq.index s at) in
         let width = if c < 128 then 1 else if c < 224 then 2 else if c < 240 then 3 else 4 in
         if at + width <= Seq.length s then at + width else Seq.length s

  let rec reached (s: Seq.seq FStar.UInt8.t) (lo hi: nat) : Tot prop (decreases hi) =
    if hi <= lo then hi == lo
    else exists (j: nat{lo <= j /\ j < hi}). reached s lo j /\ units s lo j < 4 /\ advance s j == hi

  let take (s: Seq.seq FStar.UInt8.t) (lo j hi: nat)
    : Lemma (requires lo <= j /\ j < hi /\ reached s lo j /\ units s lo j < 4 /\ advance s j == hi)
            (ensures reached s lo hi) =
    FStar.Classical.exists_intro (fun (a: nat{lo <= a /\ a < hi}) -> reached s lo a /\ units s lo a < 4 /\ advance s a == hi) j
)

#define FEMU_GSON_NEWLINES(lo, hi) ((_specint)_inline_pulse(FemuGsonCounts.newlines (reveal val_text) (SizeT.v $(lo)) (SizeT.v $(hi))))
#define FEMU_GSON_UNITS(lo, hi) ((_specint)_inline_pulse(FemuGsonCounts.units (reveal val_text) (SizeT.v $(lo)) (SizeT.v $(hi))))

static inline size_t femu_gson_newlines(_array const uint8_t *text, size_t from, size_t to)
  _requires(from <= to && to <= text._length)
  _ensures(return <= to - from)
  _ensures((_specint)return == FEMU_GSON_NEWLINES(from, to))
  _ensures(return == 0 ==> _forall(size_t k, from <= k && k < to ==> text[k] != 10))
{
  size_t count = 0U;
  size_t i = from;
  while (i < to)
    _invariant(i >= from && i <= to && count <= i - from && to <= text._length)
    _invariant((_specint)count == FEMU_GSON_NEWLINES(from, i))
    _invariant(count == 0 ==> _forall(size_t k, from <= k && k < i ==> text[k] != 10))
    _decreases(to - i)
  {
    if (text[i] == 10U) count = count + 1U;
    i = i + 1U;
  }
  return count;
}

/* Java counts UTF-16 units: one for each character, and two outside the basic plane. */
static inline size_t femu_gson_units(_array const uint8_t *text, size_t from, size_t to)
  _requires(from <= to && to <= text._length && to <= 2048)
  _ensures(return <= 2 * (to - from))
  _ensures((_specint)return == FEMU_GSON_UNITS(from, to))
  _ensures(_forall(size_t k, from <= k && k < to ==> text[k] < 128) ==> return == to - from)
{
  size_t units = 0U;
  size_t i = from;
  while (i < to)
    _invariant(i >= from && i <= to && units <= 2 * (i - from) && to <= text._length && to <= 2048)
    _invariant((_specint)units == FEMU_GSON_UNITS(from, i))
    _invariant(_forall(size_t k, from <= k && k < i ==> text[k] < 128) ==> units == i - from)
    _decreases(to - i)
  {
    if (text[i] < 128U || text[i] >= 192U) units = units + (text[i] >= 240U ? 2U : 1U);
    i = i + 1U;
  }
  return units;
}

/* Bytes of the UTF-8 character at `at`. A character that the text cuts off ends with it. */
static inline size_t femu_gson_width(_array const uint8_t *text, size_t len, size_t at)
  _requires(text._length == len && at < len)
  _ensures(return >= 1 && return <= 4 && return <= len - at)
  _ensures(text[at] < 128 ==> return == 1)
  _ensures((_Bool)_inline_pulse(FemuGsonCounts.advance (reveal val_text) (SizeT.v $(at)) == SizeT.v $(at) + SizeT.v $(return)))
  _ensures(128 <= text[at] && text[at] < 224 ==> return == (len - at < 2 ? len - at : 2))
  _ensures(224 <= text[at] && text[at] < 240 ==> return == (len - at < 3 ? len - at : 3))
  _ensures(240 <= text[at] ==> return == (len - at < 4 ? len - at : 4))
{
  uint8_t c = text[at];
  size_t width = c < 128U ? 1U : c < 224U ? 2U : c < 240U ? 3U : 4U;
  return width < len - at ? width : len - at;
}

/* The letter after the backslash that Gson writes for a character, or 0 when it has none. */
static inline uint8_t femu_gson_short_escape(uint8_t c)
  _ensures((return == 0) == (c != 8 && c != 9 && c != 10 && c != 12 && c != 13 && c != 34 && c != 92))
  _ensures((c == 34 || c == 92) ==> return == c)
  _ensures((c == 8 ==> return == 98) && (c == 9 ==> return == 116) && (c == 10 ==> return == 110))
  _ensures((c == 12 ==> return == 102) && (c == 13 ==> return == 114))
{
  if (c == 8U) return 98U;
  if (c == 9U) return 116U;
  if (c == 10U) return 110U;
  if (c == 12U) return 102U;
  if (c == 13U) return 114U;
  return c == 34U || c == 92U ? c : 0U;
}

/* What an escape other than \u stands for: `c` follows the backslash. 0 when there is no such escape. */
static inline uint8_t femu_gson_unescape(uint8_t c)
  _ensures((c == 10 || c == 34 || c == 39 || c == 47 || c == 92) ==> return == c)
  _ensures((c == 98 ==> return == 8) && (c == 102 ==> return == 12) && (c == 110 ==> return == 10))
  _ensures((c == 114 ==> return == 13) && (c == 116 ==> return == 9))
  _ensures((c != 10 && c != 34 && c != 39 && c != 47 && c != 92 && c != 98 && c != 102 && c != 110 && c != 114 && c != 116) ==> return == 0)
{
  if (c == 98U) return 8U;
  if (c == 102U) return 12U;
  if (c == 110U) return 10U;
  if (c == 114U) return 13U;
  if (c == 116U) return 9U;
  return c == 10U || c == 34U || c == 39U || c == 47U || c == 92U ? c : 0U;
}

/* Writes a character as UTF-8. A surrogate takes three bytes: the reader refuses one that stays alone. */
static inline size_t femu_gson_encode(uint32_t code, _array uint8_t *out)
  _requires(code <= 0x10FFFF && out._length == 4)
  _preserves_value(out._length)
  _ensures(return == (code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4))
  _ensures(code < 0x80 ==> out[0] == code)
  _ensures(return == 2 ==> out[0] == 192 + code / 64 && out[1] == 128 + code % 64)
  _ensures(return == 3 ==> out[0] == 224 + code / 4096 && out[1] == 128 + code / 64 % 64 && out[2] == 128 + code % 64)
  _ensures(return == 4 ==> out[0] == 240 + code / 262144 && out[1] == 128 + code / 4096 % 64 && out[2] == 128 + code / 64 % 64 && out[3] == 128 + code % 64)
{
  if (code < 0x80U) {
    out[0] = (uint8_t)code;
    return 1U;
  }
  if (code < 0x800U) {
    out[0] = (uint8_t)(0xC0U + code / 64U);
    out[1] = (uint8_t)(0x80U + code % 64U);
    return 2U;
  }
  if (code < 0x10000U) {
    out[0] = (uint8_t)(0xE0U + code / 4096U);
    out[1] = (uint8_t)(0x80U + code / 64U % 64U);
    out[2] = (uint8_t)(0x80U + code % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U + code / 262144U);
  out[1] = (uint8_t)(0x80U + code / 4096U % 64U);
  out[2] = (uint8_t)(0x80U + code / 64U % 64U);
  out[3] = (uint8_t)(0x80U + code % 64U);
  return 4U;
}

/* Whether `c` is the lower-case `letter`, in either case. */
#define FEMU_GSON_LETTER(c, letter) ((c) == (letter) || (c) == (letter) - 32)

/* 1 for true, 2 for false and 3 for null, in any case. 0 for any other word. */
static inline uint32_t femu_gson_keyword(_array const uint8_t *word, size_t len)
  _requires(word._length == len)
  _ensures((return == 1) == (len == 4 && FEMU_GSON_LETTER(word[0], 116) && FEMU_GSON_LETTER(word[1], 114) &&
                             FEMU_GSON_LETTER(word[2], 117) && FEMU_GSON_LETTER(word[3], 101)))
  _ensures((return == 2) == (len == 5 && FEMU_GSON_LETTER(word[0], 102) && FEMU_GSON_LETTER(word[1], 97) &&
                             FEMU_GSON_LETTER(word[2], 108) && FEMU_GSON_LETTER(word[3], 115) && FEMU_GSON_LETTER(word[4], 101)))
  _ensures((return == 3) == (len == 4 && FEMU_GSON_LETTER(word[0], 110) && FEMU_GSON_LETTER(word[1], 117) &&
                             FEMU_GSON_LETTER(word[2], 108) && FEMU_GSON_LETTER(word[3], 108)))
  _ensures(return <= 3)
{
  if (len == 5U) {
    if (FEMU_GSON_LETTER(word[0], 102U) && FEMU_GSON_LETTER(word[1], 97U) && FEMU_GSON_LETTER(word[2], 108U) &&
        FEMU_GSON_LETTER(word[3], 115U) && FEMU_GSON_LETTER(word[4], 101U)) return 2U;
    return 0U;
  }
  if (len != 4U) return 0U;
  if (FEMU_GSON_LETTER(word[0], 116U) && FEMU_GSON_LETTER(word[1], 114U) && FEMU_GSON_LETTER(word[2], 117U) &&
      FEMU_GSON_LETTER(word[3], 101U)) return 1U;
  if (FEMU_GSON_LETTER(word[0], 110U) && FEMU_GSON_LETTER(word[1], 117U) && FEMU_GSON_LETTER(word[2], 108U) &&
      FEMU_GSON_LETTER(word[3], 108U)) return 3U;
  return 0U;
}

/* DEL, the C0 controls other than tab, LF and CR, and the first byte of a C1 control: not for a message or a log. */
#define FEMU_GSON_CONTROL(c) (((c) < 32 && (c) != 9 && (c) != 10 && (c) != 13) || (c) == 127)
#define FEMU_GSON_C1(first, second) ((first) == 194 && (second) >= 128 && (second) < 160)

static inline bool femu_gson_control(uint8_t c)
  _ensures(return == FEMU_GSON_CONTROL(c))
{
  if (c == 127U) return true;
  return c < 32U && c != 9U && c != 10U && c != 13U;
}

/* The first control character, or `len`. */
static inline size_t femu_gson_control_at(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return <= len)
  _ensures(return < len ==> FEMU_GSON_CONTROL(text[return]))
  _ensures(_forall(size_t k, k < return ==> !FEMU_GSON_CONTROL(text[k])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && text._length == len)
    _invariant(_forall(size_t k, k < i ==> !FEMU_GSON_CONTROL(text[k])))
    _decreases(len - i)
  {
    bool control = femu_gson_control(text[i]);
    if (control) return i;
    i = i + 1U;
  }
  return len;
}

/* The first C1 control character, or `len`. */
static inline size_t femu_gson_c1_at(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return <= len)
  _ensures(return < len ==> return + 1 < len && FEMU_GSON_C1(text[return], text[return + 1]))
  _ensures(_forall(size_t k, k < return && k + 1 < len ==> !FEMU_GSON_C1(text[k], text[k + 1])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && text._length == len)
    _invariant(_forall(size_t k, k < i && k + 1 < len ==> !FEMU_GSON_C1(text[k], text[k + 1])))
    _decreases(len - i)
  {
    if (len - i > 1U && text[i] == 194U && text[i + 1U] >= 128U && text[i + 1U] < 160U) return i;
    i = i + 1U;
  }
  return len;
}

static inline bool femu_gson_printable(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(!return ==> (_exists(size_t k, k < len && FEMU_GSON_CONTROL(text[k])) ||
                        _exists(size_t k, k + 1 < len && FEMU_GSON_C1(text[k], text[k + 1]))))
  _ensures(return ==> _forall(size_t k, k < len ==> !FEMU_GSON_CONTROL(text[k])))
  _ensures(return ==> _forall(size_t k, k + 1 < len ==> !FEMU_GSON_C1(text[k], text[k + 1])))
{
  size_t control = femu_gson_control_at(text, len);
  size_t c1 = femu_gson_c1_at(text, len);
  return control == len && c1 == len;
}

/* Whether the whole word is a JSON number. */
static inline bool femu_gson_number(_array const uint8_t *word, size_t len)
  _requires(word._length == len)
  _ensures((_Bool)_inline_pulse($(return) == FemuGsonNumber.valid (reveal val_word)))
  _ensures(return ==> len > 0 && FEMU_GSON_DIGIT(word[len - 1]))
  _ensures(return ==> word[0] == 45 || FEMU_GSON_DIGIT(word[0]))
  _ensures(return && len > 1 && word[0] == 48 ==> !FEMU_GSON_DIGIT(word[1]))
{
  if (len == 0U) return false;
  size_t whole = word[0] == 45U ? 1U : 0U;
  size_t whole_end = femu_gson_digits_end(word, len, whole);
  if (whole_end == whole) return false;
  if (word[whole] == 48U && whole_end - whole > 1U) return false;
  if (whole_end == len) return true;
  size_t exponent = whole_end;
  if (word[whole_end] == 46U) {
    size_t fraction = whole_end + 1U;
    size_t fraction_end = femu_gson_digits_end(word, len, fraction);
    if (fraction_end == fraction) return false;
    if (fraction_end == len) return true;
    exponent = fraction_end;
  }
  if (word[exponent] != 69U && word[exponent] != 101U) return false;
  size_t power = exponent + 1U;
  if (power == len) return false;
  if (word[power] == 43U || word[power] == 45U) power = power + 1U;
  size_t power_end = femu_gson_digits_end(word, len, power);
  return power_end != power && power_end == len;
}

#endif
