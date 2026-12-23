#ifndef FEMU_SLICE_CMP_H
#define FEMU_SLICE_CMP_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pal.h"

/* Arbitrary-length unsigned byte lexicographical comparison matching `FemuOrderSpec.lex_cmp`.
 * Proves the pure C-with-PAL reference implementation (`femu_bytes_cmp_prefix` / `femu_bytes_cmp`).
 * The shipped `femu_slice_cmp` fast path in `femu_slice.h` uses ISO C11 `memcmp` (7.24.4.1) for the
 * shared prefix under the assumption that its sign matches unsigned byte-wise lexicographical order. */
_include_pulse(FemuSliceOrder,
  let ord_to_int (o: FemuOrderSpec.ord) : int =
    match o with
    | FemuOrderSpec.OrdLt -> -1
    | FemuOrderSpec.OrdEq -> 0
    | FemuOrderSpec.OrdGt -> 1

  let rec seq_lex_from (a b: FStar.Seq.seq FStar.UInt8.t) (i: nat)
    : Tot FemuOrderSpec.ord (decreases (if i < FStar.Seq.length a then FStar.Seq.length a - i else 0)) =
    if i >= FStar.Seq.length a then
      (if i >= FStar.Seq.length b then FemuOrderSpec.OrdEq else FemuOrderSpec.OrdLt)
    else if i >= FStar.Seq.length b then
      FemuOrderSpec.OrdGt
    else
      let x = FStar.UInt8.v (FStar.Seq.index a i) in
      let y = FStar.UInt8.v (FStar.Seq.index b i) in
      if x < y then FemuOrderSpec.OrdLt
      else if x > y then FemuOrderSpec.OrdGt
      else seq_lex_from a b (i + 1)

  let lemma_seq_to_list_cons (s: FStar.Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma
      (requires i < FStar.Seq.length s)
      (ensures FStar.Seq.seq_to_list (FStar.Seq.slice s i (FStar.Seq.length s))
            == FStar.Seq.index s i :: FStar.Seq.seq_to_list (FStar.Seq.slice s (i + 1) (FStar.Seq.length s))) =
    let tail = FStar.Seq.slice s i (FStar.Seq.length s) in
    let rest = FStar.Seq.slice s (i + 1) (FStar.Seq.length s) in
    FStar.Seq.lemma_eq_intro tail (FStar.Seq.cons (FStar.Seq.index s i) rest);
    FStar.Seq.lemma_seq_to_list_cons (FStar.Seq.index s i) rest

  let rec lemma_seq_lex_eq_list (a b: FStar.Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma
      (requires i <= FStar.Seq.length a
             /\ i <= FStar.Seq.length b)
      (ensures seq_lex_from a b i == FemuOrderSpec.lex_cmp
        (FStar.Seq.seq_to_list (FStar.Seq.slice a i (FStar.Seq.length a)))
        (FStar.Seq.seq_to_list (FStar.Seq.slice b i (FStar.Seq.length b))))
      (decreases (FStar.Seq.length a - i)) =
    if i = FStar.Seq.length a then begin
      if i = FStar.Seq.length b then ()
      else lemma_seq_to_list_cons b i
    end else if i = FStar.Seq.length b then begin
      lemma_seq_to_list_cons a i
    end else begin
      lemma_seq_to_list_cons a i;
      lemma_seq_to_list_cons b i;
      let x = FStar.UInt8.v (FStar.Seq.index a i) in
      let y = FStar.UInt8.v (FStar.Seq.index b i) in
      if x = y then lemma_seq_lex_eq_list a b (i + 1)
      else ()
    end

  let lemma_seq_lex_full (a b: FStar.Seq.seq FStar.UInt8.t)
    : Lemma
      (ensures seq_lex_from a b 0 == FemuOrderSpec.lex_cmp (FStar.Seq.seq_to_list a) (FStar.Seq.seq_to_list b)) =
    FStar.Seq.lemma_eq_intro (FStar.Seq.slice a 0 (FStar.Seq.length a)) a;
    FStar.Seq.lemma_eq_intro (FStar.Seq.slice b 0 (FStar.Seq.length b)) b;
    lemma_seq_lex_eq_list a b 0

  let rec seq_lex_upto (a b: FStar.Seq.seq FStar.UInt8.t) (n i: nat)
    : Tot FemuOrderSpec.ord (decreases (if i < n then n - i else 0)) =
    if i >= n || i >= FStar.Seq.length a || i >= FStar.Seq.length b then FemuOrderSpec.OrdEq
    else
      let x = FStar.UInt8.v (FStar.Seq.index a i) in
      let y = FStar.UInt8.v (FStar.Seq.index b i) in
      if x < y then FemuOrderSpec.OrdLt
      else if x > y then FemuOrderSpec.OrdGt
      else seq_lex_upto a b n (i + 1)

  let rec lemma_prefix_split (a b: FStar.Seq.seq FStar.UInt8.t) (n i: nat)
    : Lemma
      (requires i <= n
             /\ n <= FStar.Seq.length a
             /\ n <= FStar.Seq.length b)
      (ensures seq_lex_from a b i ==
        (match seq_lex_upto a b n i with
         | FemuOrderSpec.OrdEq -> seq_lex_from a b n
         | c -> c))
      (decreases (n - i)) =
    if i = n then ()
    else begin
      let x = FStar.UInt8.v (FStar.Seq.index a i) in
      let y = FStar.UInt8.v (FStar.Seq.index b i) in
      if x = y then lemma_prefix_split a b n (i + 1)
      else ()
    end
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Compares the first `n` bytes of `a` and `b` in unsigned lexicographical order, returning -1, 0, or 1. */
static inline int32_t femu_bytes_cmp_prefix(_array const uint8_t *a, _array const uint8_t *b, size_t n)
  _requires(n <= a._length && n <= b._length)
  _ensures(return >= -1 && return <= 1)
  _ensures((_specint)return == (_specint)_inline_pulse(
    FemuSliceOrder.ord_to_int (FemuSliceOrder.seq_lex_upto (reveal val_a) (reveal val_b) (SizeT.v $(n)) 0)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= a._length && n <= b._length)
    _invariant((_Bool)_inline_pulse(
      FemuSliceOrder.seq_lex_upto (reveal val_a) (reveal val_b) (SizeT.v $(n)) 0
      == FemuSliceOrder.seq_lex_upto (reveal val_a) (reveal val_b) (SizeT.v $(n)) (SizeT.v $(i))))
    _decreases(n - i)
  {
    uint8_t x = a[i];
    uint8_t y = b[i];
    if (x < y) {
      return -1;
    }
    if (x > y) {
      return 1;
    }
    i = i + 1U;
  }
  return 0;
}

/* Compares arbitrary-length byte arrays `a[0..a_len)` and `b[0..b_len)` against `FemuOrderSpec.lex_cmp`. */
static inline int32_t femu_bytes_cmp(_array const uint8_t *a, size_t a_len,
                                     _array const uint8_t *b, size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return >= -1 && return <= 1)
  _ensures((_specint)return == (_specint)_inline_pulse(
    FemuSliceOrder.ord_to_int (FemuOrderSpec.lex_cmp
      (FStar.Seq.seq_to_list (reveal val_a))
      (FStar.Seq.seq_to_list (reveal val_b)))))
{
  _ghost_stmt(FemuSliceOrder.lemma_seq_lex_full (reveal val_a) (reveal val_b));
  size_t min_len = a_len < b_len ? a_len : b_len;
  _ghost_stmt(FemuSliceOrder.lemma_prefix_split (reveal val_a) (reveal val_b) (SizeT.v $(min_len)) 0);
  if (min_len > 0U) {
    int32_t c = femu_bytes_cmp_prefix(a, b, min_len);
    if (c != 0) {
      return c;
    }
  }
  if (a_len < b_len) {
    return -1;
  }
  if (a_len > b_len) {
    return 1;
  }
  return 0;
}

#endif /* FEMU_SLICE_CMP_H */
