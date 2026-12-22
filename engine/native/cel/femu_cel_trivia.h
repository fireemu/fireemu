#ifndef FEMU_CEL_TRIVIA_H
#define FEMU_CEL_TRIVIA_H

#include "femu_cel_text.h"

/* A token or EOF is its own offset. An unclosed block comment at i is encoded as n + 1 + i in the mathematical result only. */
_include_pulse(CelTrivia,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let stop (s: S.seq FStar.UInt8.t) (n i: nat) (block: nat) =
    if block = 1 then i + 1 < n && byte s i = 42 && byte s (i + 1) = 47 else byte s i = 10
  let rec last (s: S.seq FStar.UInt8.t) (n i: nat) (block: nat) : Tot (k:nat{k >= i}) (decreases (if i < n then n - i else 0)) =
    if i >= n || stop s n i block then i else last s n (i + 1) block
  let rec last_at (s: S.seq FStar.UInt8.t) (n i k: nat) (block: nat) : Lemma
    (requires i <= k /\ k <= n /\ FStar.SizeT.fits k /\ (k = n \/ stop s n k block)
              /\ (forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < k ==> not (stop s n (FStar.SizeT.v j) block)))
    (ensures last s n i block == k) (decreases (k - i)) =
    if i < k then (FStar.Pervasives.assert_spinoff (not (stop s n (FStar.SizeT.v (FStar.SizeT.uint_to_t i)) block)); last_at s n (i + 1) k block)
  let rec token (s: S.seq FStar.UInt8.t) (n i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n then i else
    let b = byte s i in
    if b = 32 || b = 9 || b = 10 || b = 13 then token s n (i + 1)
    else if b <> 47 || i + 1 >= n then i
    else if byte s (i + 1) = 47 then token s n (last s n (i + 2) 0)
    else if byte s (i + 1) = 42 then
      let e = last s n (i + 2) 1 in
      if e >= n then n + 1 + i else token s n (e + 2)
    else i
  let token_block_step (s: S.seq FStar.UInt8.t) (n start i close: nat) : Lemma
    (requires i + 1 < n /\ byte s i = 47 /\ byte s (i + 1) = 42 /\ last s n (i + 2) 1 == close /\ close < n /\ token s n start == token s n i)
    (ensures token s n start == token s n (close + 2)) = ()
);

#define CEL_TRIVIA_TOKEN(i) ((_specint)_inline_pulse(CelTrivia.token (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i))))

/* Skip an arbitrary sequence of spaces and comments. Report n on success, otherwise the offset of the open comment and the lexer's resume position on error. */
static inline size_t femu_cel_trivia_end(_array const uint8_t *s, size_t n, size_t start, _out size_t *bad)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n && start <= *bad && *bad <= n)
  _ensures(*bad == n ==> (_specint)return == CEL_TRIVIA_TOKEN(start))
  _ensures(*bad < n ==> CEL_TRIVIA_TOKEN(start) == (_specint)n + 1 + *bad)
  _ensures(*bad < n ==> (n - *bad >= 2 && s[*bad] == 47 && s[*bad + 1] == 42 && return == (n > *bad + 2 ? n - 1 : *bad + 2)))
  _ensures(_forall(size_t j, (*bad + 2 <= j && j + 1 < n) ==> !FEMU_CEL_BLOCK_END(s, j)))
{
  size_t at = start;
  *bad = n;
  while (at < n)
    _invariant(start <= at && at <= n && n <= s._length && *bad == n)
    _invariant(CEL_TRIVIA_TOKEN(start) == CEL_TRIVIA_TOKEN(at))
    _decreases(n - at)
  {
    uint8_t kind = femu_cel_trivia_at(s, n, at);
    if (kind == 0U) return at;
    if (kind == 1U) {
      at++;
    } else if (kind == 2U) {
      size_t from = at + 2U;
      size_t end = femu_cel_line_end(s, n, from);
      _ghost_stmt(CelTrivia.last_at (reveal val_s) (SizeT.v $(n)) (SizeT.v $(from)) (SizeT.v $(end)) 0);
      at = end;
    } else {
      size_t cur = at;
      size_t from = cur + 2U;
      size_t close = femu_cel_block_end(s, n, from);
      _ghost_stmt(CelTrivia.last_at (reveal val_s) (SizeT.v $(n)) (SizeT.v $(from)) (SizeT.v $(close)) 1);
      size_t next = femu_cel_block_resume(close, n, cur);
      if (close == n) {
        *bad = cur;
        return next;
      }
      _ghost_stmt(CelTrivia.token_block_step (reveal val_s) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(cur)) (SizeT.v $(close)));
      at = next;
    }
  }
  return n;
}

#undef CEL_TRIVIA_TOKEN
#endif
