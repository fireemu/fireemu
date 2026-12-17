#ifndef FEMU_RTDB_RULES_LEX_SCAN_H
#define FEMU_RTDB_RULES_LEX_SCAN_H
/* The character scans of the rules' expression reader (femu_rtdb_rules_parse.c), as pure functions on the expression's
 * code points: white space and comments, the format characters the reader skips, the ends it reports errors at, and
 * the escapes of string literals. Each is proved with C-with-PAL against the functions of RtdbRulesLex below. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* What the reader (Rhino 1.7R4 on Java 21) takes each character for, and where its scans stop, as functions on the
 * text `s` of `n` characters. Characters past the sequence read as -1. (No `bool` or `true`: the C preprocessor would
 * rewrite them.) */
_include_pulse(RtdbRulesLex,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt32.t) (j: nat) : int = if j < S.length s then FStar.UInt32.v (S.index s j) else (-1)
  let within (c lo hi: int) = lo <= c && c <= hi
  (* Java FORMAT characters above U+007F, U+FEFF aside (white space to the reader). *)
  let format (c: int) =
    c = 173 || within c 1536 1541 || c = 1564 || c = 1757 || c = 1807 || within c 2192 2193 || c = 2274 ||
    c = 6158 || within c 8203 8207 || within c 8234 8238 || within c 8288 8292 || within c 8294 8303 ||
    within c 65529 65531
  (* Java SPACE_SEPARATOR characters. *)
  let space_separator (c: int) =
    c = 32 || c = 160 || c = 5760 || within c 8192 8202 || c = 8239 || c = 8287 || c = 12288
  let line_terminator (c: int) = c = 10 || c = 13 || c = 8232 || c = 8233
  let space (c: int) =
    c = 9 || c = 11 || c = 12 || c = 32 || c = 160 || c = 65279 || space_separator c || line_terminator c || format c
  let rec past_format (s: S.seq FStar.UInt32.t) (n: nat) (i: nat)
    : Tot (r: nat{i <= r /\ (i <= n ==> r <= n)}) (decreases (if i < n then n - i else 0)) =
    if i < n && format (ch s i) then past_format s n (i + 1) else i
  let rec line_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat)
    : Tot (r: nat{i <= r /\ (i <= n ==> r <= n)}) (decreases (if i < n then n - i else 0)) =
    if i < n && not (line_terminator (ch s i)) then line_end s n (i + 1) else i
  (* Whether the `*` at `k` closes a block comment: a `/` follows it, format characters between them skipped. *)
  let closes_at (s: S.seq FStar.UInt32.t) (n: nat) (k: nat) =
    ch s k = 42 && (let a = past_format s n (k + 1) in a < n && ch s a = 47)
  (* The first `*` from `i` on that closes a block comment, -1 when there is none. *)
  let rec close_star (s: S.seq FStar.UInt32.t) (n: nat) (i: nat)
    : Tot (r: int{r = -1 \/ (i <= r /\ r < n /\ closes_at s n r)}) (decreases (if i < n then n - i else 0)) =
    if i >= n then (-1) else if closes_at s n i then i else close_star s n (i + 1)
  (* One step of the white space and comments at `at` < n: past a space character or a comment, `at` when neither
     starts there, -1 when a block comment is not closed. *)
  let space_step (s: S.seq FStar.UInt32.t) (n: nat) (at: nat)
    : r: int{r = -1 \/ r = at \/ (at < r /\ (at < n ==> r <= n))} =
    if at >= n then at
    else if space (ch s at) then at + 1
    else
      let second = past_format s n (at + 1) in
      if ch s at <> 47 || second >= n then at
      else if ch s second = 47 then line_end s n second
      else if ch s second = 42 then
        (let k = close_star s n (second + 1) in
         if k < 0 then (-1) else past_format s n (k + 1) + 1)
      else at
  (* 1 when the step at `at` skips a line terminator as white space. *)
  let step_newline (s: S.seq FStar.UInt32.t) (n: nat) (at: nat) : nat =
    if at < n && space (ch s at) && line_terminator (ch s at) then 1 else 0
  (* Where the white space and comments from `at` end; -1 when a block comment is not closed. *)
  let rec space_end (s: S.seq FStar.UInt32.t) (n: nat) (at: nat)
    : Tot int (decreases (if at < n then n - at else 0)) =
    let r = space_step s n at in
    if r < 0 then (-1) else if r = at || at >= n then at else space_end s n r
  (* 1 when a line terminator is among the white space from `at` (outside block comments), else 0. *)
  let rec space_newline (s: S.seq FStar.UInt32.t) (n: nat) (at: nat)
    : Tot nat (decreases (if at < n then n - at else 0)) =
    let r = space_step s n at in
    if r < 0 || r = at || at >= n then 0 else if step_newline s n at = 1 then 1 else space_newline s n r
  (* The first `q` from `e` on outside backslash escapes (a backslash takes the character after it), or a place at
   * or past `n` when there is none. *)
  let rec quote_close (s: S.seq FStar.UInt32.t) (n: nat) (q: int) (e: nat)
    : Tot nat (decreases (if e < n then n - e else 0)) =
    if e >= n then e else if ch s e = q then e else if ch s e = 92 then quote_close s n q (e + 2)
    else quote_close s n q (e + 1)
  (* Where the string literal opened by the quote at `at` ends: past its closing quote, `n` when that is missing. *)
  let quoted_end (s: S.seq FStar.UInt32.t) (n: nat) (at: nat) : nat =
    let e = quote_close s n (ch s at) (at + 1) in if e + 1 < n then e + 1 else n
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_RTDB_LEX_IN(c, lo, hi) ((c) >= (lo) && (c) <= (hi))

/* Java's FORMAT characters above U+007F, U+FEFF aside: kFemuRtdbRulesJavaFormat (femu_rtdb_rules_java_chars.h)
 * without U+FEFF. */
#define FEMU_RTDB_LEX_FORMAT(c)                                                                                       \
  ((c) == 0xADU || FEMU_RTDB_LEX_IN(c, 0x600U, 0x605U) || (c) == 0x61CU || (c) == 0x6DDU || (c) == 0x70FU ||        \
   FEMU_RTDB_LEX_IN(c, 0x890U, 0x891U) || (c) == 0x8E2U || (c) == 0x180EU || FEMU_RTDB_LEX_IN(c, 0x200BU, 0x200FU) || \
   FEMU_RTDB_LEX_IN(c, 0x202AU, 0x202EU) || FEMU_RTDB_LEX_IN(c, 0x2060U, 0x2064U) ||                                \
   FEMU_RTDB_LEX_IN(c, 0x2066U, 0x206FU) || FEMU_RTDB_LEX_IN(c, 0xFFF9U, 0xFFFBU))

/* Java's SPACE_SEPARATOR characters: kFemuRtdbRulesJavaSpaceSeparator. */
#define FEMU_RTDB_LEX_SPACE_SEPARATOR(c)                                                                      \
  ((c) == 0x20U || (c) == 0xA0U || (c) == 0x1680U || FEMU_RTDB_LEX_IN(c, 0x2000U, 0x200AU) || (c) == 0x202FU || \
   (c) == 0x205FU || (c) == 0x3000U)

#define FEMU_RTDB_LEX_LINE_TERMINATOR(c) ((c) == 0x0AU || (c) == 0x0DU || (c) == 0x2028U || (c) == 0x2029U)

/* Whether `c` is a format character the reader drops from names and regular-expression literals and skips between
 * tokens. */
static inline bool femu_rtdb_lex_is_format(uint32_t c)
  _ensures(return == (_Bool)_inline_pulse(RtdbRulesLex.format (FStar.UInt32.v $(c))))
{
  return FEMU_RTDB_LEX_FORMAT(c);
}

/* Whether `c` ends a line (and so a string literal or a `//` comment). */
static inline bool femu_rtdb_lex_is_line_terminator(uint32_t c)
  _ensures(return == (c == 10 || c == 13 || c == 8232 || c == 8233))
  _ensures(return == (_Bool)_inline_pulse(RtdbRulesLex.line_terminator (FStar.UInt32.v $(c))))
{
  return FEMU_RTDB_LEX_LINE_TERMINATOR(c);
}

/* Whether `c` separates tokens: tab, vertical tab, form feed, space, U+00A0, U+FEFF, Java's space separators, the line
 * terminators and the format characters. U+0085 is none of these there (it is part of a name). */
static inline bool femu_rtdb_lex_is_space(uint32_t c)
  _ensures(return == (_Bool)_inline_pulse(RtdbRulesLex.space (FStar.UInt32.v $(c))))
{
  return c == 0x09U || c == 0x0BU || c == 0x0CU || c == 0x20U || c == 0xA0U || c == 0xFEFFU ||
         FEMU_RTDB_LEX_SPACE_SEPARATOR(c) || FEMU_RTDB_LEX_LINE_TERMINATOR(c) || FEMU_RTDB_LEX_FORMAT(c);
}

/* The first index from `i` on that holds no format character (`n` when all do, `i` when `i` is past the text). */
static inline size_t femu_rtdb_lex_past_format(_array const uint32_t *chars, size_t n, size_t i)
  _requires(chars._length == n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbRulesLex.past_format (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i))))
  _ensures(i <= return && (i <= n ==> return <= n))
{
  size_t at = i;
  while (at < n && femu_rtdb_lex_is_format(chars[at]))
    _invariant(i <= at && (i <= n ==> at <= n) && chars._length == n)
    _invariant((_Bool)_inline_pulse(RtdbRulesLex.past_format (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) =
                                    RtdbRulesLex.past_format (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at))))
    _decreases(n - at)
  {
    at++;
  }
  return at;
}

/* The first line terminator from `i` on (`n` when there is none): where a `//` comment ends. */
static inline size_t femu_rtdb_lex_line_end(_array const uint32_t *chars, size_t n, size_t i)
  _requires(chars._length == n && i <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbRulesLex.line_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i))))
  _ensures(i <= return && return <= n)
{
  size_t at = i;
  while (at < n && !femu_rtdb_lex_is_line_terminator(chars[at]))
    _invariant(i <= at && at <= n && chars._length == n)
    _invariant((_Bool)_inline_pulse(RtdbRulesLex.line_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) =
                                    RtdbRulesLex.line_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at))))
    _decreases(n - at)
  {
    at++;
  }
  return at;
}

/* Whether the `*` at `k` closes a block comment: a `/` follows it, format characters between them skipped. */
static inline bool femu_rtdb_lex_closes_at(_array const uint32_t *chars, size_t n, size_t k)
  _requires(chars._length == n && k < n)
  _ensures(return == (_Bool)_inline_pulse(RtdbRulesLex.closes_at (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(k))))
{
  if (chars[k] != 0x2AU) return false;
  size_t after = femu_rtdb_lex_past_format(chars, n, k + 1U);
  return after < n && chars[after] == 0x2FU;
}

/* The first `*` from `i` on that closes a block comment; `*found` false when there is none. */
static inline size_t femu_rtdb_lex_close_star(_array const uint32_t *chars, size_t n, size_t i, _out bool *found)
  _requires(chars._length == n && i <= n)
  _ensures((_Bool)_inline_pulse((if $(*found) then SizeT.v $(return) else (-1)) =
                                RtdbRulesLex.close_star (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i))))
  _ensures(*found ==> (i <= return && return < n))
  _ensures((_Bool)_inline_pulse($(*found) ==> RtdbRulesLex.closes_at (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(return))))
{
  *found = false;
  size_t k = i;
  while (k < n)
    _invariant(i <= k && k <= n && chars._length == n && !*found)
    _invariant((_Bool)_inline_pulse(RtdbRulesLex.close_star (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) =
                                    RtdbRulesLex.close_star (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(k))))
    _decreases(n - k)
  {
    if (femu_rtdb_lex_closes_at(chars, n, k)) {
      *found = true;
      return k;
    }
    k++;
  }
  return k;
}

/* Whether the character at `at`, format characters skipped, is an ASCII digit. */
static inline bool femu_rtdb_lex_digit_ahead(_array const uint32_t *chars, size_t n, size_t at)
  _requires(chars._length == n)
  _ensures(return == (_Bool)_inline_pulse(let a = RtdbRulesLex.past_format (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at)) in
                                          a < SizeT.v $(n) && 48 <= RtdbRulesLex.ch (reveal val_chars) a && RtdbRulesLex.ch (reveal val_chars) a <= 57))
{
  size_t a = femu_rtdb_lex_past_format(chars, n, at);
  return a < n && chars[a] >= 0x30U && chars[a] <= 0x39U;
}

/* Where the reader stands after a token that ends at `end` and needed a character of lookahead to end: one past the
 * next character that is no format character, unless the text ends first. */
static inline size_t femu_rtdb_lex_after_lookahead(_array const uint32_t *chars, size_t n, size_t end)
  _requires(chars._length == n && end <= n)
  _ensures((_Bool)_inline_pulse(let a = RtdbRulesLex.past_format (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(end)) in
                                SizeT.v $(return) = (if a < SizeT.v $(n) then a + 1 else a)))
  _ensures(end <= return && return <= n)
{
  size_t next = femu_rtdb_lex_past_format(chars, n, end);
  return next < n ? next + 1U : next;
}

/* Takes the character at `at`, format characters skipped, when it is `a` or `b`: where the reader stands then, with the
 * character in `*taken`; `at` with `*taken` 0 otherwise. */
static inline size_t femu_rtdb_lex_next_is(_array const uint32_t *chars, size_t n, size_t at, uint32_t a, uint32_t b,
                                           _out uint32_t *taken)
  _requires(chars._length == n && at <= n)
  _ensures((_Bool)_inline_pulse(let p = RtdbRulesLex.past_format (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at)) in
                                let c = RtdbRulesLex.ch (reveal val_chars) p in
                                if p < SizeT.v $(n) && (c = FStar.UInt32.v $(a) || c = FStar.UInt32.v $(b))
                                then FStar.UInt32.v $(*taken) = c && SizeT.v $(return) = p + 1
                                else FStar.UInt32.v $(*taken) = 0 && SizeT.v $(return) = SizeT.v $(at)))
  _ensures(at <= return && return <= n)
{
  size_t p = femu_rtdb_lex_past_format(chars, n, at);
  *taken = 0U;
  if (p < n && (chars[p] == a || chars[p] == b)) {
    *taken = chars[p];
    return p + 1U;
  }
  return at;
}

/* One step of the white space and comments at `i` < `n`: past a space character, a `//` comment (to its line
 * terminator) or a block comment; `i` when none starts there. `*closed` is false when a block comment runs to the end
 * of the text, and `*newline` says whether the step skipped a line terminator as white space. */
static inline size_t femu_rtdb_lex_space_step(_array const uint32_t *chars, size_t n, size_t i, _out bool *newline,
                                              _out bool *closed)
  _requires(chars._length == n && i < n)
  _ensures((_Bool)_inline_pulse((if $(*closed) then SizeT.v $(return) else (-1)) =
                                RtdbRulesLex.space_step (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i))))
  _ensures((_Bool)_inline_pulse((if $(*newline) then 1 else 0) = RtdbRulesLex.step_newline (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i))))
  _ensures(*closed ==> (i <= return && return <= n))
{
  uint32_t c = chars[i];
  *newline = false;
  *closed = true;
  if (femu_rtdb_lex_is_space(c)) {
    *newline = femu_rtdb_lex_is_line_terminator(c);
    return i + 1U;
  }
  size_t second = femu_rtdb_lex_past_format(chars, n, i + 1U);
  uint32_t mark = second < n ? chars[second] : 0U;
  if (c != 0x2FU) return i;
  if (mark == 0x2FU) return femu_rtdb_lex_line_end(chars, n, second);
  if (mark != 0x2AU) return i;
  bool found;
  size_t k = femu_rtdb_lex_close_star(chars, n, second + 1U, &found);
  if (!found) {
    *closed = false;
    return n;
  }
  return femu_rtdb_lex_past_format(chars, n, k + 1U) + 1U;
}

/* Where the white space and comments from `at` end (JavaScript reads `//` to the end of the line and block comments
 * anywhere; format characters are skipped inside the comment marks too). `*closed` is false when a block comment runs
 * to the end of the text, and `*newline` says whether a line terminator was skipped as white space. */
static inline size_t femu_rtdb_lex_space_end(_array const uint32_t *chars, size_t n, size_t at, _out bool *newline,
                                             _out bool *closed)
  _requires(chars._length == n && at <= n)
  _ensures((_Bool)_inline_pulse((if $(*closed) then SizeT.v $(return) else (-1)) =
                                RtdbRulesLex.space_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at))))
  _ensures((_Bool)_inline_pulse($(*closed) ==> ((if $(*newline) then 1 else 0) =
                                                RtdbRulesLex.space_newline (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at)))))
  _ensures(*closed ==> (at <= return && return <= n))
{
  *newline = false;
  *closed = true;
  bool line = false;
  size_t i = at;
  while (i < n)
    _invariant(at <= i && i <= n && chars._length == n)
    _invariant((_Bool)_inline_pulse(RtdbRulesLex.space_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at)) =
                                    RtdbRulesLex.space_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i))))
    _invariant((_Bool)_inline_pulse((RtdbRulesLex.space_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) >= 0 ==>
                                     RtdbRulesLex.space_newline (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at)) =
                                     (if $(line) then 1 else RtdbRulesLex.space_newline (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i))))))
    _decreases(n - i)
  {
    bool step_line;
    bool step_closed;
    size_t next = femu_rtdb_lex_space_step(chars, n, i, &step_line, &step_closed);
    if (!step_closed) {
      *newline = line;
      *closed = false;
      return n;
    }
    if (next == i) {
      *newline = line;
      *closed = true;
      return i;
    }
    line = line || step_line;
    i = next;
  }
  *newline = line;
  *closed = true;
  return i;
}

/* Where the string literal opened by the quote at `at` ends: past its closing quote, `n` when that is missing (the
 * place the official emulator's parser reports an error at a string). */
static inline size_t femu_rtdb_lex_quoted_end(_array const uint32_t *chars, size_t n, size_t at)
  _requires(chars._length == n && at < n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbRulesLex.quoted_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at))))
  _ensures(at < return && return <= n)
{
  uint32_t quote = chars[at];
  size_t e = at + 1U;
  while (e < n && chars[e] != quote)
    _invariant(at < e && e <= n && chars._length == n && quote == chars[at])
    _invariant((_Bool)_inline_pulse(RtdbRulesLex.quote_close (reveal val_chars) (SizeT.v $(n)) (FStar.UInt32.v $(quote)) (SizeT.v $(at) + 1) =
                                    RtdbRulesLex.quote_close (reveal val_chars) (SizeT.v $(n)) (FStar.UInt32.v $(quote)) (SizeT.v $(e))))
    _decreases(n - e)
  {
    if (chars[e] == 92U && n - e < 2U) return n;
    e = e + (chars[e] == 92U ? 2U : 1U);
  }
  return e + 1U < n ? e + 1U : n;
}


#endif
