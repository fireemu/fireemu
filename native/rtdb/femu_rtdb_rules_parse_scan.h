#ifndef FEMU_RTDB_RULES_PARSE_SCAN_H
#define FEMU_RTDB_RULES_PARSE_SCAN_H
/* Steps of the rules' expression reader (femu_rtdb_rules_parse.c) over the expression's code points: the digits of an escape and of a number, and where an error stands. Proved with
 * C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* First: every spec module defined earlier is opened in the later ones (see femu_rtdb_rules_parse.c). */
#include "femu_rtdb_rules_lex_scan.h"

#include "femu_rtdb_rules.h"
#include "pal.h"

/* Whether an operand of this kind is one `++` and `--` may change (the reader refuses any other): a name, member,
 * index or call. */
static inline bool femu_rtdb_rules_assignable(uint8_t kind)
  _ensures(return == (kind == FEMU_RTDB_RULES_EXPR_NAME || kind == FEMU_RTDB_RULES_EXPR_MEMBER ||
                      kind == FEMU_RTDB_RULES_EXPR_INDEX || kind == FEMU_RTDB_RULES_EXPR_CALL))
{
  return kind == FEMU_RTDB_RULES_EXPR_NAME || kind == FEMU_RTDB_RULES_EXPR_MEMBER ||
         kind == FEMU_RTDB_RULES_EXPR_INDEX || kind == FEMU_RTDB_RULES_EXPR_CALL;
}

/* The value the first `i` digits of `s` spell in `radix`, folded left in a double and rounded at every step. */
_include_pulse(RtdbRadixValue,
  module S = FStar.Seq
  module F = FStar.Float64
  let hex (c: int) : r: int{0 <= r /\ r <= 16} =
    if 48 <= c && c <= 57 then c - 48
    else if 65 <= c && c <= 70 then c - 55
    else if 97 <= c && c <= 102 then c - 87
    else 16
  let rec value (s: S.seq FStar.UInt8.t) (radix: FStar.UInt32.t) (i: nat) : Tot F.t (decreases i) =
    if i = 0 || i > S.length s then F.of_literal "0"
    else
      F.add (F.mul (value s radix (i - 1)) (F.of_int (FStar.Int.Cast.uint32_to_int64 radix)))
            (F.of_int (FStar.Int64.int_to_t (hex (FStar.UInt8.v (S.index s (i - 1))))))
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The value of `len` digits in `radix`, accumulated in a double as the JavaScript reader does. */
static inline double femu_rtdb_rules_radix_value(_array const uint8_t *digits, size_t len, uint32_t radix)
  _requires(digits._length == len)
  _ensures((_Bool)_inline_pulse($(return) == RtdbRadixValue.value (reveal val_digits) $(radix) (SizeT.v $(len))))
{
  double value = 0.0;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && digits._length == len)
    _invariant((_Bool)_inline_pulse($(value) == RtdbRadixValue.value (reveal val_digits) $(radix) (SizeT.v $(i))))
    _decreases(len - i)
  {
    value = value * (double)radix + (double)femu_rtdb_rules_hex_value(digits[i]);
    i++;
  }
  return value;
}

/* The hex digits of an escape read from `at` on, each past format characters: `pos k` is where the reader stands after
 * `k` of them, `place k` where digit `k` would stand, `value k` what the first `k` spell (in 32 bits). */
_include_pulse(RtdbLexHex,
  module S = FStar.Seq
  let hex (c: int) : r: int{0 <= r /\ r <= 16} =
    if 48 <= c && c <= 57 then c - 48
    else if 65 <= c && c <= 70 then c - 55
    else if 97 <= c && c <= 102 then c - 87
    else 16
  let rec pos (s: S.seq FStar.UInt32.t) (n: nat) (at: nat) (k: nat) : Tot nat (decreases k) =
    if k = 0 then at else RtdbRulesLex.past_format s n (pos s n at (k - 1)) + 1
  let place (s: S.seq FStar.UInt32.t) (n: nat) (at: nat) (k: nat) : nat = RtdbRulesLex.past_format s n (pos s n at k)
  let digit (s: S.seq FStar.UInt32.t) (n: nat) (at: nat) (k: nat) : int = hex (RtdbRulesLex.ch s (place s n at k))
  let rec value (s: S.seq FStar.UInt32.t) (n: nat) (at: nat) (k: nat) : Tot nat (decreases k) =
    if k = 0 then 0 else (value s n at (k - 1) * 16 + digit s n at (k - 1)) % 4294967296
  let value_step (s: S.seq FStar.UInt32.t) (n: nat) (at: nat) (k: nat) (spelt: nat) (d: nat)
    : Lemma (requires spelt = value s n at k
                      /\ d = digit s n at k)
            (ensures (((spelt * 16) % 4294967296) + d) % 4294967296 == value s n at (k + 1)) =
    FStar.Math.Lemmas.lemma_mod_plus_distr_l (spelt * 16) d 4294967296
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define LEX_HEX(f, k) RtdbLexHex.f (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(k))

/* The value of the hex digit at `at`, 16 when none stands there. */
static inline uint32_t femu_rtdb_lex_hex_digit(_array const uint32_t *chars, size_t n, size_t at)
  _requires(chars._length == n)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbLexHex.hex (RtdbRulesLex.ch (reveal val_chars) (SizeT.v $(at)))))
{
  if (at >= n) return 16U;
  return femu_rtdb_rules_hex_value(chars[at]);
}

/* Up to `want` hex digits of an escape from `start` on, each read past format characters, into `digits`; whether all
 * were there. `*count` is how many were and `*value` what they spell. The reader goes on at the answer's `*at`: past
 * the last digit, or short of `want` at the character that is no digit (the format characters before it are gone). */
static inline bool femu_rtdb_lex_hex(_array const uint32_t *chars, size_t n, size_t start, size_t want,
                                     _array uint32_t *digits, _out size_t *count, _out uint32_t *value, _out size_t *at)
  _requires(chars._length == n && start <= n && want <= digits._length)
  _ensures(digits._length == _old(digits._length) && *count <= want && *at <= n)
  _ensures(return == (*count == want))
  _ensures(_forall(size_t j, j < *count ==>
                   (_Bool)_inline_pulse(LEX_HEX(digit, j) < 16 && UInt32.v $(digits[j]) = RtdbRulesLex.ch (reveal val_chars) (LEX_HEX(place, j)))))
  _ensures(_forall(size_t j, (*count <= j && j < digits._length) ==> digits[j] == _old(digits[j])))
  _ensures((_Bool)_inline_pulse(UInt32.v $(*value) = LEX_HEX(value, *count)))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*at) = LEX_HEX(pos, *count)))
  _ensures(!return ==> (_Bool)_inline_pulse(LEX_HEX(digit, *count) = 16 && SizeT.v $(*at) = LEX_HEX(place, *count)))
{
  *count = 0U;
  *value = 0U;
  *at = start;
  size_t i = 0U;
  size_t here = start;
  uint32_t spelt = 0U;
  while (i < want)
    _invariant(chars._length == n && digits._length == _old(digits._length) && want <= digits._length)
    _invariant(i <= want && here <= n)
    _invariant((_Bool)_inline_pulse(SizeT.v $(here) = LEX_HEX(pos, i)))
    _invariant((_Bool)_inline_pulse(UInt32.v $(spelt) = LEX_HEX(value, i)))
    _invariant(_forall(size_t j, j < i ==>
                       (_Bool)_inline_pulse(LEX_HEX(digit, j) < 16 && UInt32.v $(digits[j]) = RtdbRulesLex.ch (reveal val_chars) (LEX_HEX(place, j)))))
    _invariant(_forall(size_t j, (i <= j && j < digits._length) ==> digits[j] == _old(digits[j])))
    _decreases(want - i)
  {
    size_t next = femu_rtdb_lex_past_format(chars, n, here);
    uint32_t digit = femu_rtdb_lex_hex_digit(chars, n, next);
    if (digit >= 16U) {
      *count = i;
      *value = spelt;
      *at = next;
      return false;
    }
    digits[i] = chars[next];
    _ghost_stmt(RtdbLexHex.value_step (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(i)) (UInt32.v $(spelt)) (UInt32.v $(digit)));
    spelt = spelt * 16U + digit;
    here = next + 1U;
    i++;
  }
  *count = i;
  *value = spelt;
  *at = here;
  return true;
}

/* Where an error stands in the text `s`: `line_start i` is past the last line terminator before `i` (0 without one),
 * `units a b` the UTF-16 units of the characters from `a` to `b`, and `offset` what the official emulator counts for
 * an error at `at` (at its second unit when `second`), -1 when no line ends before it. */
_include_pulse(RtdbErrorPlace,
  module S = FStar.Seq
  let rec line_start (s: S.seq FStar.UInt32.t) (i: nat) : Tot (r: nat{r <= i}) (decreases i) =
    if i = 0 then 0 else if RtdbRulesLex.line_terminator (RtdbRulesLex.ch s (i - 1)) then i else line_start s (i - 1)
  let width (c: int) : r: nat{1 <= r /\ r <= 2} = if c >= 65536 then 2 else 1
  let rec units (s: S.seq FStar.UInt32.t) (a: nat) (b: nat)
    : Tot (r: nat{b >= a ==> (b - a <= r /\ r <= 2 * (b - a))}) (decreases b) =
    if b <= a then 0 else units s a (b - 1) + width (RtdbRulesLex.ch s (b - 1))
  let rec units_grow (s: S.seq FStar.UInt32.t) (a: nat) (b: nat) (c: nat)
    : Lemma (requires b <= c) (ensures units s a b <= units s a c) (decreases c) =
    if b = c then () else units_grow s a b (c - 1)
  let just_read (s: S.seq FStar.UInt32.t) (at: nat) (second: int) =
    second = 0 && line_start s at = at
  (* Where the terminator that ends at `l` starts: a CR LF is one. *)
  let terminator (s: S.seq FStar.UInt32.t) (l: nat) : nat =
    if l >= 2 && RtdbRulesLex.ch s (l - 2) = 13 && RtdbRulesLex.ch s (l - 1) = 10 then l - 2
    else if l >= 1 then l - 1 else 0
  let counted_from (s: S.seq FStar.UInt32.t) (at: nat) (second: int) : nat =
    let l = line_start s at in
    if just_read s at second then line_start s (terminator s l) else l
  let offset (s: S.seq FStar.UInt32.t) (at: nat) (second: int) : int =
    if line_start s at = 0 then (-1)
    else units s (counted_from s at second) at + second - (if just_read s at second then 1 else 0)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Past the last line terminator before `i`, 0 when there is none. */
static inline size_t femu_rtdb_rules_line_start(_array const uint32_t *chars, size_t n, size_t i)
  _requires(chars._length == n && i <= n)
  _ensures(return <= i)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbErrorPlace.line_start (reveal val_chars) (SizeT.v $(i))))
{
  (void)n; /* read by the contract only */
  size_t at = i;
  while (at > 0U)
    _invariant(chars._length == n && i <= n && at <= i)
    _invariant((_Bool)_inline_pulse(RtdbErrorPlace.line_start (reveal val_chars) (SizeT.v $(i)) =
                                    RtdbErrorPlace.line_start (reveal val_chars) (SizeT.v $(at))))
    _decreases(at)
  {
    if (femu_rtdb_lex_is_line_terminator(chars[at - 1U])) return at;
    at--;
  }
  return 0U;
}

/* Where the line terminator that ends at `line` starts: a CR LF is one. */
static inline size_t femu_rtdb_rules_terminator_start(_array const uint32_t *chars, size_t n, size_t line)
  _requires(chars._length == n && line >= 1 && line <= n)
  _ensures(return < line)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbErrorPlace.terminator (reveal val_chars) (SizeT.v $(line))))
{
  (void)n; /* read by the contract only */
  if (line == 1U) return 0U;
  if (chars[line - 1U] != 10U) return line - 1U;
  if (chars[line - 2U] != 13U) return line - 1U;
  return line - 2U;
}

/* Where the reader's offsets count from on the line that starts at `line`: there, or (`just_read`) from the start of
 * the line before, while the last character read is the terminator. */
static inline size_t femu_rtdb_rules_counted_from(_array const uint32_t *chars, size_t n, size_t line, bool just_read)
  _requires(chars._length == n && line >= 1 && line <= n)
  _ensures(return <= line)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = (if $(just_read) then RtdbErrorPlace.line_start (reveal val_chars)
                                  (RtdbErrorPlace.terminator (reveal val_chars) (SizeT.v $(line))) else SizeT.v $(line))))
{
  if (!just_read) return line;
  size_t sequence = femu_rtdb_rules_terminator_start(chars, n, line);
  return femu_rtdb_rules_line_start(chars, n, sequence);
}

/* The UTF-16 units of the characters from `from` to `to`. */
static inline uint64_t femu_rtdb_rules_units_between(_array const uint32_t *chars, size_t n, size_t from, size_t to)
  _requires(chars._length == n && from <= to && to <= n && n <= 1073741823)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) = RtdbErrorPlace.units (reveal val_chars) (SizeT.v $(from)) (SizeT.v $(to))))
{
  (void)n; /* read by the contract only */
  uint64_t units = 0U;
  size_t i = from;
  while (i < to)
    _invariant(chars._length == n && from <= i && i <= to && to <= n && n <= 1073741823)
    _invariant((_Bool)_inline_pulse(UInt64.v $(units) = RtdbErrorPlace.units (reveal val_chars) (SizeT.v $(from)) (SizeT.v $(i))))
    _decreases(to - i)
  {
    units = units + (uint64_t)femu_rtdb_rules_utf16_len(chars[i]);
    i++;
  }
  return units;
}

#define ERROR_UNITS(k) RtdbErrorPlace.units (reveal val_chars) 0 (SizeT.v $(k))

/* The character UTF-16 unit `offset` of the text belongs to (`n` past its end), and whether it is its second unit. */
static inline size_t femu_rtdb_rules_unit_char(_array const uint32_t *chars, size_t n, uint64_t offset, _out bool *second)
  _requires(chars._length == n && n <= 1073741823)
  _ensures(return <= n)
  _ensures((_Bool)_inline_pulse(ERROR_UNITS(return) <= UInt64.v $(offset)))
  _ensures(return < n ==>
           (_Bool)_inline_pulse(UInt64.v $(offset) <
                                ERROR_UNITS(return) + RtdbErrorPlace.width (RtdbRulesLex.ch (reveal val_chars) (SizeT.v $(return)))))
  _ensures(return < n ==> (_Bool)_inline_pulse(UInt64.v $(offset) < ERROR_UNITS(n)))
  _ensures((_Bool)_inline_pulse($(*second) = (SizeT.v $(return) < SizeT.v $(n) && UInt64.v $(offset) > ERROR_UNITS(return))))
{
  *second = false;
  uint64_t start = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(chars._length == n && n <= 1073741823 && i <= n && !*second)
    _invariant((_Bool)_inline_pulse(UInt64.v $(start) = ERROR_UNITS(i) && UInt64.v $(start) <= UInt64.v $(offset)))
    _decreases(n - i)
  {
    uint64_t end = start + (uint64_t)femu_rtdb_rules_utf16_len(chars[i]);
    if (offset < end) {
      _ghost_stmt(RtdbErrorPlace.units_grow (reveal val_chars) 0 (SizeT.v $(i) + 1) (SizeT.v $(n)));
      *second = offset > start;
      return i;
    }
    start = end;
    i++;
  }
  return n;
}

#define ERROR_OFFSET                                                                                                   \
  RtdbErrorPlace.offset (reveal val_chars)                                                                             \
    (if SizeT.v $(error_at) < SizeT.v $(n) then SizeT.v $(error_at) else SizeT.v $(n)) (if $(second_unit) then 1 else 0)

/* Where an error of the reader stands in the expression, counted as Rhino's reader counts it: from the start of the
 * line it is on (the character after the last line terminator it read, a CR LF being one terminator), in UTF-16
 * units, and one less while the last character it read is that terminator (`TokenStream.getOffset`). The rules check
 * places that offset from the start of the expression, so the answer is the character (and whether its second UTF-16
 * unit) the offset falls on there. An error on the first line, or whose offset is past the text, stays where it is. */
static inline void femu_rtdb_rules_error_place(_array const uint32_t *chars, size_t n, size_t error_at, bool second_unit,
                                               _out size_t *place, _out bool *place_second)
  _requires(chars._length == n && n <= 1073741823)
  _ensures((_Bool)_inline_pulse((ERROR_OFFSET < 0 || ERROR_OFFSET >= ERROR_UNITS(n)) ==>
                                (SizeT.v $(*place) = SizeT.v $(error_at) && $(*place_second) = $(second_unit))))
  _ensures((_Bool)_inline_pulse((0 <= ERROR_OFFSET && ERROR_OFFSET < ERROR_UNITS(n)) ==>
                                (SizeT.v $(*place) < SizeT.v $(n) && ERROR_UNITS(*place) <= ERROR_OFFSET
                                 && ERROR_OFFSET < ERROR_UNITS(*place) + RtdbErrorPlace.width (RtdbRulesLex.ch (reveal val_chars) (SizeT.v $(*place)))
                                 && $(*place_second) = (ERROR_OFFSET > ERROR_UNITS(*place)))))
{
  *place = error_at;
  *place_second = second_unit;
  size_t at = error_at < n ? error_at : n;
  size_t line = femu_rtdb_rules_line_start(chars, n, at);
  if (line == 0U) return;
  /* The reader has read a character of the new line unless it stands at the second unit of a character, or right
   * after the terminator. */
  bool just_read = !second_unit && line == at;
  size_t from = femu_rtdb_rules_counted_from(chars, n, line, just_read);
  uint64_t offset = femu_rtdb_rules_units_between(chars, n, from, at) + (second_unit ? 1U : 0U) - (just_read ? 1U : 0U);
  _assert((_Bool)_inline_pulse(UInt64.v $(offset) = ERROR_OFFSET));
  bool second;
  size_t index = femu_rtdb_rules_unit_char(chars, n, offset, &second);
  if (index == n) return;
  *place = index;
  *place_second = second;
}

#endif
