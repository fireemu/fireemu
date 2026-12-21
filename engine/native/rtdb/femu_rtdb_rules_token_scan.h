#ifndef FEMU_RTDB_RULES_TOKEN_SCAN_H
#define FEMU_RTDB_RULES_TOKEN_SCAN_H
/* Where Rhino's reader stands after a token of a rules expression (femu_rtdb_rules_parse.c), proved with C-with-PAL
 * over the character table passed in. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules_lex_scan.h"
#include "femu_rtdb_rules_punct_scan.h"
#include "femu_rtdb_rules_range_scan.h"
#include "pal.h"

typedef enum { TOK_NUMBER, TOK_STR, TOK_STR_UNITS, TOK_REGEX, TOK_NAME, TOK_PUNCT, TOK_END } tok_kind_t;

/* `part` is 1 when a range of `a` holds the character, `run` where the characters of a number (or of a regular
 * expression's flags) that go on from `i` end: those `part` holds, and the point when `number` is 1. `after` is where
 * femu_rtdb_lex_after_lookahead stands. */
_include_pulse(RtdbTokenEnd,
  module S = FStar.Seq
  open Struct_femu_rtdb_rules_unit_range_t_anon_1
  let ranges = S.seq struct_femu_rtdb_rules_unit_range_t_anon_1
  let holds (a: ranges) (j: nat{j < S.length a}) (c: int) =
    FStar.UInt16.v (S.index a j).fld_lo <= c && c <= FStar.UInt16.v (S.index a j).fld_hi
  let rec part (a: ranges) (c: int) (j: nat) : Tot int (decreases (if j < S.length a then S.length a - j else 0)) =
    if j >= S.length a then 0 else if holds a j c then 1 else part a c (j + 1)
  let goes_on (a: ranges) (number: int) (c: int) = part a c 0 = 1 || (number = 1 && c = 46)
  let rec run (a: ranges) (number: int) (s: S.seq FStar.UInt32.t) (n: nat) (i: nat)
    : Tot (r: nat{i <= r /\ (i <= n ==> r <= n)}) (decreases (if i < n then n - i else 0)) =
    if i < n && goes_on a number (RtdbRulesLex.ch s i) then run a number s n (i + 1) else i
  let after (s: S.seq FStar.UInt32.t) (n: nat) (i: nat) : nat =
    let a = RtdbRulesLex.past_format s n i in if a < n then a + 1 else a
  let sized (n: FStar.SizeT.t) (k: nat)
    : Lemma (requires k < FStar.SizeT.v n) (ensures exists (z: FStar.SizeT.t). FStar.SizeT.v z = k) =
    FStar.SizeT.fits_lte k (FStar.SizeT.v n);
    let z = FStar.SizeT.uint_to_t k in
    FStar.Classical.exists_intro (fun (y: FStar.SizeT.t) -> FStar.SizeT.v y = k) z
  let rec part_hit (a: ranges) (c: int) (j: nat)
    : Lemma (requires part a c j = 1) (ensures exists (k: nat). k < S.length a /\ holds a k c)
            (decreases (if j < S.length a then S.length a - j else 0)) =
    if j >= S.length a then () else if holds a j c then () else part_hit a c (j + 1)
  let rec part_some (a: ranges) (c: int) (j: nat) (k: nat)
    : Lemma (requires j <= k /\ k < S.length a /\ holds a k c) (ensures part a c j = 1) (decreases (k - j)) =
    if holds a j c then () else part_some a c (j + 1) k
  (* From what femu_rtdb_rules_in_ranges answers to `part`. *)
  let part_is (a: ranges) (n: FStar.SizeT.t) (c: int)
    : Lemma (requires S.length a = FStar.SizeT.v n)
            (ensures (exists (k: FStar.SizeT.t). FStar.SizeT.v k < S.length a /\ holds a (FStar.SizeT.v k) c)
                     <==> part a c 0 = 1) =
    let some (k: FStar.SizeT.t)
      : Lemma (requires FStar.SizeT.v k < S.length a /\ holds a (FStar.SizeT.v k) c) (ensures part a c 0 = 1) =
      part_some a c 0 (FStar.SizeT.v k) in
    FStar.Classical.forall_intro (FStar.Classical.move_requires some);
    if part a c 0 = 1 then begin
      part_hit a c 0;
      FStar.Classical.forall_intro (FStar.Classical.move_requires (sized n))
    end
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define TOKEN_TABLE_OK                                                                                                 \
  (parts._length == count && _forall(size_t i, i < count ==> parts[i].lo <= parts[i].hi) &&                          \
   _forall(size_t i, _forall(size_t j, (i < j && j < count) ==> parts[i].hi < parts[j].lo)))
#define TOKEN_RUN(i)                                                                                                   \
  RtdbTokenEnd.run (reveal val_parts) (if $(number) then 1 else 0) (reveal val_chars) (SizeT.v $(n)) (i)
#define TOKEN_AFTER(i) RtdbTokenEnd.after (reveal val_chars) (SizeT.v $(n)) (i)

/* Where the characters of a number or of a regular expression's flags that go on from `from` end. */
static inline size_t femu_rtdb_rules_run_end(_array const uint32_t *chars, size_t n,
                                             _array const femu_rtdb_rules_unit_range_t *parts, size_t count, size_t from,
                                             bool number)
  _requires(chars._length == n && from <= n && TOKEN_TABLE_OK)
  _ensures(from <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = TOKEN_RUN(SizeT.v $(from))))
{
  size_t e = from;
  while (e < n)
    _invariant(chars._length == n && from <= e && e <= n && TOKEN_TABLE_OK)
    _invariant((_Bool)_inline_pulse(TOKEN_RUN(SizeT.v $(from)) = TOKEN_RUN(SizeT.v $(e))))
    _decreases(n - e)
  {
    uint32_t c = chars[e];
    bool part = femu_rtdb_rules_in_ranges(parts, count, c);
    _ghost_stmt(RtdbTokenEnd.part_is (reveal val_parts) $(count) (UInt32.v $(c)));
    if (!part && !(number && c == 46U)) return e;
    e++;
  }
  return n;
}

/* Where Rhino's reader stands after a token of kind `kind` (a tok_kind_t) that starts at `start` and was read up to
 * `end`: its end, and one character of lookahead further when only that ended it. `parts` is the table of Java's
 * identifier part characters. */
static inline size_t femu_rtdb_rules_token_end(_array const uint32_t *chars, size_t n,
                                               _array const femu_rtdb_rules_unit_range_t *parts, size_t count,
                                               uint8_t kind, uint8_t punct, size_t start, size_t end)
  _requires(chars._length == n && start <= n && end <= n && TOKEN_TABLE_OK)
  _requires((kind == TOK_STR || kind == TOK_STR_UNITS || kind == TOK_NUMBER || kind == TOK_REGEX) ==> start < n)
  _ensures(kind == TOK_END ==> return == start)
  _ensures((kind == TOK_PUNCT && FEMU_RTDB_RULES_ENDS_ALONE) || kind > TOK_END ==> return == end)
  _ensures((kind == TOK_NAME || (kind == TOK_PUNCT && !FEMU_RTDB_RULES_ENDS_ALONE)) ==>
           (_Bool)_inline_pulse(SizeT.v $(return) = TOKEN_AFTER(SizeT.v $(end))))
  _ensures((kind == TOK_STR || kind == TOK_STR_UNITS) ==>
           (_Bool)_inline_pulse(SizeT.v $(return) = RtdbRulesLex.quoted_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(start))))
  _ensures((kind == TOK_NUMBER || kind == TOK_REGEX) ==>
           (_Bool)_inline_pulse(SizeT.v $(return) = TOKEN_AFTER(RtdbTokenEnd.run (reveal val_parts)
                                  (if UInt8.v $(kind) = 0 then 1 else 0) (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(start) + 1))))
  _ensures(return <= n)
{
  if (kind == TOK_END) return start;
  if (kind == TOK_PUNCT) {
    if (femu_rtdb_rules_punct_ends_alone(punct)) return end;
    return femu_rtdb_lex_after_lookahead(chars, n, end);
  }
  if (kind == TOK_NAME) return femu_rtdb_lex_after_lookahead(chars, n, end);
  /* The closing quote ends a string. */
  if (kind == TOK_STR || kind == TOK_STR_UNITS) return femu_rtdb_lex_quoted_end(chars, n, start);
  if (kind > TOK_END) return end;
  /* A number runs over its digits, point and exponent. */
  size_t run = femu_rtdb_rules_run_end(chars, n, parts, count, start + 1U, kind == TOK_NUMBER);
  return femu_rtdb_lex_after_lookahead(chars, n, run);
}

#endif
