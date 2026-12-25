#ifndef FEMU_BTREE_PREFIX_H
#define FEMU_BTREE_PREFIX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_cow_btree.h"
#include "femu_slice_cmp.h"
#include "pal.h"

/* A node strips the bytes all its keys share and orders its entries by the eight bytes that follow. These kernels
 * carry the byte work; the proofs relate it to the lexicographic order of whole keys (FemuOrderSpec.lex_cmp). */
_include_pulse(FemuBtreePrefixOrder,
  let key_bytes = FStar.Seq.seq FStar.UInt8.t

  let octet (s: key_bytes) (i: nat) : nat =
    if i < FStar.Seq.length s then FStar.UInt8.v (FStar.Seq.index s i) else 0

  let rec be (s: key_bytes) (o n: nat) : Tot nat (decreases n) =
    if n = 0 then 0 else octet s o * pow2 (8 * (n - 1)) + be s (o + 1) (n - 1)

  let rec be_bound (s: key_bytes) (o n: nat) : Lemma (ensures be s o n < pow2 (8 * n)) (decreases n) =
    if n = 0 then ()
    else begin
      be_bound s (o + 1) (n - 1);
      FStar.Math.Lemmas.pow2_plus 8 (8 * (n - 1));
      FStar.Math.Lemmas.lemma_mult_le_right (pow2 (8 * (n - 1))) (octet s o) 255
    end

  let rec be_past_end (s: key_bytes) (o n: nat)
    : Lemma (requires o >= FStar.Seq.length s) (ensures be s o n == 0) (decreases n) =
    if n = 0 then () else be_past_end s (o + 1) (n - 1)

  let be_step (s: key_bytes) (o n: nat)
    : Lemma (be s o (n + 1) == octet s o * pow2 (8 * n) + be s (o + 1) n) = ()

  let be8 (s: key_bytes) (o: nat)
    : Lemma (be s o 8 ==
        octet s o * 72057594037927936 + octet s (o + 1) * 281474976710656 + octet s (o + 2) * 1099511627776
        + octet s (o + 3) * 4294967296 + octet s (o + 4) * 16777216 + octet s (o + 5) * 65536
        + octet s (o + 6) * 256 + octet s (o + 7)) =
    assert_norm (pow2 (8 * 7) == 72057594037927936);
    assert_norm (pow2 (8 * 6) == 281474976710656);
    assert_norm (pow2 (8 * 5) == 1099511627776);
    assert_norm (pow2 (8 * 4) == 4294967296);
    assert_norm (pow2 (8 * 3) == 16777216);
    assert_norm (pow2 (8 * 2) == 65536);
    assert_norm (pow2 (8 * 1) == 256);
    assert_norm (pow2 (8 * 0) == 1);
    be_step s o 7;
    be_step s (o + 1) 6;
    be_step s (o + 2) 5;
    be_step s (o + 3) 4;
    be_step s (o + 4) 3;
    be_step s (o + 5) 2;
    be_step s (o + 6) 1;
    be_step s (o + 7) 0

  let rec be_split (s: key_bytes) (o m n: nat)
    : Lemma (ensures be s o (m + n) == be s o m * pow2 (8 * n) + be s (o + m) n) (decreases m) =
    if m = 0 then ()
    else begin
      be_split s (o + 1) (m - 1) n;
      FStar.Math.Lemmas.pow2_plus (8 * (m - 1)) (8 * n);
      FStar.Math.Lemmas.paren_mul_right (octet s o) (pow2 (8 * (m - 1))) (pow2 (8 * n));
      FStar.Math.Lemmas.distributivity_add_left (octet s o * pow2 (8 * (m - 1))) (be s (o + 1) (m - 1)) (pow2 (8 * n))
    end

  (* Shifting the last eight bytes of a key left by k bytes reads the key k bytes later, padded with zeros. *)
  let be_shift (s: key_bytes) (o k: nat)
    : Lemma (requires o + 8 == FStar.Seq.length s
                   /\ k <= 8)
            (ensures (be s o 8 * pow2 (8 * k)) % pow2 64 == be s (o + k) 8) =
    let head = be s o k in
    let kept = be s (o + k) (8 - k) in
    be_split s o k (8 - k);
    be_split s (o + k) (8 - k) k;
    be_past_end s (o + 8) k;
    be_bound s (o + k) 8;
    FStar.Math.Lemmas.pow2_plus (8 * (8 - k)) (8 * k);
    FStar.Math.Lemmas.distributivity_add_left (head * pow2 (8 * (8 - k))) kept (pow2 (8 * k));
    FStar.Math.Lemmas.paren_mul_right head (pow2 (8 * (8 - k))) (pow2 (8 * k));
    FStar.Math.Lemmas.lemma_mod_plus (kept * pow2 (8 * k)) head (pow2 64);
    FStar.Math.Lemmas.small_mod (be s (o + k) 8) (pow2 64)

  let word_shift (s: key_bytes) (o: nat) (w: FStar.UInt64.t) (k: nat)
    : Lemma (requires o + 8 == FStar.Seq.length s
                   /\ k < 8
                   /\ FStar.UInt64.v w == be s o 8)
            (ensures FStar.UInt.shift_left #64 (FStar.UInt64.v w) (8 * k) == be s (o + k) 8) =
    FStar.UInt.shift_left_value_lemma #64 (FStar.UInt64.v w) (8 * k);
    be_shift s o k

  let lead_order (x y p r q: nat)
    : Lemma (requires x < y
                   /\ r < p)
            (ensures x * p + r < y * p + q) =
    FStar.Math.Lemmas.lemma_mult_le_right p (x + 1) y;
    FStar.Math.Lemmas.distributivity_add_left x 1 p

  (* Packed bytes in strict order put the keys in the same strict order. *)
  let rec be_orders (a b: key_bytes) (o n: nat)
    : Lemma (requires be a o n < be b o n)
            (ensures FemuSliceOrder.seq_lex_from a b o == FemuOrderSpec.OrdLt)
            (decreases n) =
    if n = 0 then ()
    else if o >= FStar.Seq.length b then be_past_end b o n
    else if o >= FStar.Seq.length a then ()
    else begin
      let x = octet a o in
      let y = octet b o in
      be_bound a (o + 1) (n - 1);
      be_bound b (o + 1) (n - 1);
      if x < y then ()
      else if x > y then lead_order y x (pow2 (8 * (n - 1))) (be b (o + 1) (n - 1)) (be a (o + 1) (n - 1))
      else be_orders a b (o + 1) (n - 1)
    end

  let rec lex_flip (a b: key_bytes) (o: nat)
    : Lemma (ensures (FemuSliceOrder.seq_lex_from a b o == FemuOrderSpec.OrdLt)
                 <==> (FemuSliceOrder.seq_lex_from b a o == FemuOrderSpec.OrdGt))
            (decreases (if o < FStar.Seq.length a then FStar.Seq.length a - o else 0)) =
    if o >= FStar.Seq.length a || o >= FStar.Seq.length b then () else lex_flip a b (o + 1)

  (* Keys in order have packed bytes in order, so the packed bytes of a sorted node are sorted. *)
  let be_monotone (a b: key_bytes) (o n: nat)
    : Lemma (requires FemuSliceOrder.seq_lex_from a b o == FemuOrderSpec.OrdLt)
            (ensures be a o n <= be b o n) =
    if be b o n < be a o n then begin
      be_orders b a o n;
      lex_flip a b o
    end else ()

  (* The first c bytes of both keys exist and agree. *)
  let shares (a b: key_bytes) (c: nat) : prop =
    c <= FStar.Seq.length a
    /\ c <= FStar.Seq.length b
    /\ (forall (k: nat). k < c ==> octet a k == octet b k)

  let rec lex_after_shared (a b: key_bytes) (c i: nat)
    : Lemma (requires shares a b c
                   /\ i <= c)
            (ensures FemuSliceOrder.seq_lex_from a b i == FemuSliceOrder.seq_lex_from a b c)
            (decreases (c - i)) =
    if i = c then ()
    else begin
      let same : squash (octet a i == octet b i) = () in
      lex_after_shared a b c (i + 1)
    end

  (* The whole order of two keys that share c bytes, read from the eight bytes at c. *)
  let shared_prefix_order (a b: key_bytes) (c: nat)
    : Lemma (requires shares a b c)
            (ensures (be a c 8 < be b c 8 ==> FemuSliceOrder.seq_lex_from a b 0 == FemuOrderSpec.OrdLt)
                  /\ (be a c 8 > be b c 8 ==> FemuSliceOrder.seq_lex_from a b 0 == FemuOrderSpec.OrdGt)
                  /\ (FemuSliceOrder.seq_lex_from a b 0 == FemuOrderSpec.OrdLt ==> be a c 8 <= be b c 8)) =
    lex_after_shared a b c 0;
    lex_flip a b c;
    lex_flip b a c;
    if be a c 8 < be b c 8 then be_orders a b c 8
    else if be a c 8 > be b c 8 then be_orders b a c 8
    else ()

  (* Equal packed bytes are equal byte by byte. *)
  let rec be_injective (a b: key_bytes) (o p n: nat) (k: nat)
    : Lemma (requires be a o n == be b p n
                   /\ k < n)
            (ensures octet a (o + k) == octet b (p + k))
            (decreases n) =
    let x = octet a o in
    let y = octet b p in
    be_bound a (o + 1) (n - 1);
    be_bound b (p + 1) (n - 1);
    if x < y then lead_order x y (pow2 (8 * (n - 1))) (be a (o + 1) (n - 1)) (be b (p + 1) (n - 1))
    else if y < x then lead_order y x (pow2 (8 * (n - 1))) (be b (p + 1) (n - 1)) (be a (o + 1) (n - 1))
    else if k = 0 then ()
    else be_injective a b (o + 1) (p + 1) (n - 1) (k - 1)

  (* A key between two keys that share c bytes shares them too: a child between two separators needs no new check. *)
  let rec between_step (lo t hi: key_bytes) (c i: nat)
    : Lemma (requires shares lo hi c
                   /\ i < c
                   /\ (forall (k: nat). k < i ==> octet t k == octet lo k)
                   /\ i <= FStar.Seq.length t
                   /\ FemuSliceOrder.seq_lex_from lo t i =!= FemuOrderSpec.OrdGt
                   /\ FemuSliceOrder.seq_lex_from t hi i =!= FemuOrderSpec.OrdGt)
            (ensures shares lo t c)
            (decreases (c - i)) =
    let same : squash (octet lo i == octet hi i) = () in
    if i >= FStar.Seq.length t then ()
    else begin
      let mid : squash (octet t i == octet lo i) = () in
      if i + 1 = c then () else between_step lo t hi c (i + 1)
    end

  let between_shares (lo t hi: key_bytes) (c: nat)
    : Lemma (requires shares lo hi c
                   /\ FemuSliceOrder.seq_lex_from lo t 0 =!= FemuOrderSpec.OrdGt
                   /\ FemuSliceOrder.seq_lex_from t hi 0 =!= FemuOrderSpec.OrdGt)
            (ensures shares lo t c) =
    if c = 0 then () else between_step lo t hi c 0

  (* A target that leaves the shared bytes at d lies on the same side of every key of the node. *)
  let outside_same_side (t k0 k: key_bytes) (c d: nat)
    : Lemma (requires shares k0 k c
                   /\ d < c
                   /\ shares t k0 d
                   /\ (d < FStar.Seq.length t ==> octet t d =!= octet k0 d))
            (ensures FemuSliceOrder.seq_lex_from t k 0 == FemuSliceOrder.seq_lex_from t k0 0
                  /\ (FemuSliceOrder.seq_lex_from t k0 0 == FemuOrderSpec.OrdLt
                      <==> (d >= FStar.Seq.length t || octet t d < octet k0 d))
                  /\ FemuSliceOrder.seq_lex_from t k0 0 =!= FemuOrderSpec.OrdEq) =
    let here : squash (octet k0 d == octet k d) = () in
    lex_after_shared t k0 d 0;
    lex_after_shared t k d 0

  let shares_more (a b: key_bytes) (i: nat)
    : Lemma (requires shares a b i
                   /\ i + 8 <= FStar.Seq.length a
                   /\ i + 8 <= FStar.Seq.length b
                   /\ be a i 8 == be b i 8)
            (ensures shares a b (i + 8)) =
    be_injective a b i i 8 0;
    be_injective a b i i 8 1;
    be_injective a b i i 8 2;
    be_injective a b i i 8 3;
    be_injective a b i i 8 4;
    be_injective a b i i 8 5;
    be_injective a b i i 8 6;
    be_injective a b i i 8 7

  (* What eight equal bytes that end at c prove for a target already known to share the first m bytes. *)
  let tail_ok (t: key_bytes) (m c tail: nat) : prop =
    forall (k0: key_bytes). (c >= 8
                          /\ c <= m + 8
                          /\ c <= FStar.Seq.length k0
                          /\ shares t k0 m
                          /\ be k0 (c - 8) 8 == tail) ==> shares t k0 c

  let tail_shares (t: key_bytes) (m c tail: nat)
    : Lemma (requires c >= 8
                   /\ m <= c
                   /\ c <= FStar.Seq.length t
                   /\ be t (c - 8) 8 == tail)
            (ensures tail_ok t m c tail) =
    let one (k0: key_bytes)
      : Lemma (requires c <= m + 8
                     /\ c <= FStar.Seq.length k0
                     /\ shares t k0 m
                     /\ be k0 (c - 8) 8 == tail)
              (ensures shares t k0 c) =
      let o : nat = c - 8 in
      be_injective t k0 o o 8 0;
      be_injective t k0 o o 8 1;
      be_injective t k0 o o 8 2;
      be_injective t k0 o o 8 3;
      be_injective t k0 o o 8 4;
      be_injective t k0 o o 8 5;
      be_injective t k0 o o 8 6;
      be_injective t k0 o o 8 7
    in
    FStar.Classical.forall_intro (FStar.Classical.move_requires one)

  (* The target compares with every key that agrees with k0 past byte d as it compares with k0. *)
  let same_side (t k0: key_bytes) (d: nat) : prop =
    forall (k: key_bytes). shares k0 k (d + 1) ==>
      FemuSliceOrder.seq_lex_from t k 0 == FemuSliceOrder.seq_lex_from t k0 0

  let outside_all (t k0: key_bytes) (d: nat)
    : Lemma (requires d < FStar.Seq.length k0
                   /\ shares t k0 d
                   /\ (d < FStar.Seq.length t ==> octet t d =!= octet k0 d))
            (ensures same_side t k0 d
                  /\ FemuSliceOrder.seq_lex_from t k0 0 =!= FemuOrderSpec.OrdEq
                  /\ (FemuSliceOrder.seq_lex_from t k0 0 == FemuOrderSpec.OrdLt
                      <==> (d >= FStar.Seq.length t || octet t d < octet k0 d))) =
    let one (k: key_bytes)
      : Lemma (requires shares k0 k (d + 1))
              (ensures FemuSliceOrder.seq_lex_from t k 0 == FemuSliceOrder.seq_lex_from t k0 0) =
      outside_same_side t k0 k (d + 1) d
    in
    FStar.Classical.forall_intro (FStar.Classical.move_requires one);
    outside_same_side t k0 k0 (d + 1) d
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_BTREE_SHARES(a, b, c) \
  ((_Bool)_inline_pulse(FemuBtreePrefixOrder.shares (reveal val_##a) (reveal val_##b) (SizeT.v $(c))))
#define FEMU_BTREE_LEX(a, b) \
  ((_specint)_inline_pulse(FemuSliceOrder.ord_to_int (FemuSliceOrder.seq_lex_from (reveal val_##a) (reveal val_##b) 0)))

/* femu_btree_key_prefix_at_be64 without its byte-by-byte tail: near the end of a key, the last eight bytes shifted. */
static inline uint64_t femu_btree_key_word(_array const uint8_t *key, size_t len, size_t off)
  _requires(key._length == len && off <= len)
  _ensures((_specint)return == FEMU_BTREE_BE64_AT(key, len, off))
{
  if (len - off >= 8U) return femu_btree_load_be64(key, len, off);
  if (len == off) return 0U;
  if (len < 8U) return femu_btree_key_prefix_at_be64(key, len, off);
  size_t from = len - 8U;
  uint32_t past = (uint32_t)(off - from);
  uint64_t word = femu_btree_load_be64(key, len, from);
  _ghost_stmt(FemuBtreePrefixOrder.be8 (reveal val_key) (SizeT.v $(from)));
  _ghost_stmt(FemuBtreePrefixOrder.be8 (reveal val_key) (SizeT.v $(off)));
  _ghost_stmt(FemuBtreePrefixOrder.word_shift (reveal val_key) (SizeT.v $(from)) $(word) (UInt32.v $(past)));
  return word << (8U * past);
}

/* How many whole eight-byte words from the start `a` and `b` share, in bytes. */
static inline size_t femu_btree_shared_words(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return <= a_len && return <= b_len)
  _ensures(FEMU_BTREE_SHARES(a, b, return))
{
  size_t shorter = a_len < b_len ? a_len : b_len;
  size_t i = 0U;
  while (shorter - i >= 8U)
    _invariant(a._length == a_len && b._length == b_len && i <= shorter && shorter <= a_len && shorter <= b_len)
    _invariant(FEMU_BTREE_SHARES(a, b, i))
    _decreases(shorter - i)
  {
    uint64_t wa = femu_btree_load_be64(a, a_len, i);
    uint64_t wb = femu_btree_load_be64(b, b_len, i);
    /* Two order tests, because an equality test makes clang split the loads into bytes again. */
    if (wa < wb) return i;
    if (wa > wb) return i;
    _ghost_stmt(FemuBtreePrefixOrder.be8 (reveal val_a) (SizeT.v $(i)));
    _ghost_stmt(FemuBtreePrefixOrder.be8 (reveal val_b) (SizeT.v $(i)));
    _ghost_stmt(FemuBtreePrefixOrder.shares_more (reveal val_a) (reveal val_b) (SizeT.v $(i)));
    i = i + 8U;
  }
  return i;
}

/* The length of the longest common prefix of `a` and `b`. */
static inline size_t femu_btree_common_prefix_len(_array const uint8_t *a, size_t a_len, _array const uint8_t *b,
                                                  size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return <= a_len && return <= b_len)
  _ensures(FEMU_BTREE_SHARES(a, b, return))
  _ensures((return < a_len && return < b_len) ==> a[return] != b[return])
{
  size_t shorter = a_len < b_len ? a_len : b_len;
  size_t i = femu_btree_shared_words(a, a_len, b, b_len);
  while (i < shorter)
    _invariant(a._length == a_len && b._length == b_len && i <= shorter)
    _invariant(shorter == (a_len < b_len ? a_len : b_len))
    _invariant(FEMU_BTREE_SHARES(a, b, i))
    _decreases(shorter - i)
  {
    if (a[i] != b[i]) return i;
    i = i + 1U;
  }
  return i;
}

/* The order of two whole keys that share their first `off` bytes: the eight bytes at `off` decide it when they differ,
 * and never contradict it. */
static inline int32_t femu_btree_key_order(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len,
                                           size_t off)
  _requires(a._length == a_len && b._length == b_len && off <= a_len && off <= b_len)
  _requires(FEMU_BTREE_SHARES(a, b, off))
  _ensures(return >= -1 && return <= 1)
  _ensures((_specint)return == FEMU_BTREE_LEX(a, b))
  _ensures((_specint)return == (_specint)_inline_pulse(FemuSliceOrder.ord_to_int (FemuOrderSpec.lex_cmp
             (FStar.Seq.seq_to_list (reveal val_a)) (FStar.Seq.seq_to_list (reveal val_b)))))
  _ensures(FEMU_BTREE_BE64_AT(a, a_len, off) < FEMU_BTREE_BE64_AT(b, b_len, off) ==> return < 0)
  _ensures(return < 0 ==> FEMU_BTREE_BE64_AT(a, a_len, off) <= FEMU_BTREE_BE64_AT(b, b_len, off))
{
  _ghost_stmt(FemuBtreePrefixOrder.be8 (reveal val_a) (SizeT.v $(off)));
  _ghost_stmt(FemuBtreePrefixOrder.be8 (reveal val_b) (SizeT.v $(off)));
  _ghost_stmt(FemuBtreePrefixOrder.shared_prefix_order (reveal val_a) (reveal val_b) (SizeT.v $(off)));
  _ghost_stmt(FemuSliceOrder.lemma_seq_lex_full (reveal val_a) (reveal val_b));
  uint64_t pa = femu_btree_key_word(a, a_len, off);
  uint64_t pb = femu_btree_key_word(b, b_len, off);
  if (pa < pb) return -1;
  if (pa > pb) return 1;
  return femu_bytes_cmp(a, a_len, b, b_len);
}

/* Whether a target that leaves the shared bytes of a node at byte `at` sorts before `key`, one of the node's keys. Every
 * other key of the node lies on the same side. */
static inline bool femu_btree_target_before(_array const uint8_t *target, size_t target_len, _array const uint8_t *key,
                                            size_t key_len, size_t at)
  _requires(target._length == target_len && key._length == key_len && at < key_len && at <= target_len)
  _requires(FEMU_BTREE_SHARES(target, key, at))
  _requires(at < target_len ==> target[at] != key[at])
  _ensures((_specint)(return ? -1 : 1) == FEMU_BTREE_LEX(target, key))
  _ensures((_Bool)_inline_pulse(FemuBtreePrefixOrder.same_side (reveal val_target) (reveal val_key) (SizeT.v $(at))))
{
  (void)key_len;
  _ghost_stmt(FemuBtreePrefixOrder.outside_all (reveal val_target) (reveal val_key) (SizeT.v $(at)));
  if (at >= target_len) return true;
  return target[at] < key[at];
}

/* Whether the last eight of a node's `shared` common bytes, packed in `tail`, settle that `target` has them all, given
 * that it is known to have the first `known`. False only means that the bytes themselves must be compared. */
static inline bool femu_btree_tail_matches(_array const uint8_t *target, size_t target_len, size_t known, size_t shared,
                                           uint64_t tail)
  _requires(target._length == target_len && known <= shared)
  _ensures(_forall(size_t o, (shared >= 8 && o == shared - 8) ==>
             (return == (shared - known <= 8 && shared <= target_len &&
                         FEMU_BTREE_BE64_AT(target, target_len, o) == (_specint)tail))))
  _ensures(shared < 8 ==> !return)
  _ensures(return ==> (_Bool)_inline_pulse(FemuBtreePrefixOrder.tail_ok (reveal val_target) (SizeT.v $(known))
                                             (SizeT.v $(shared)) (UInt64.v $(tail))))
{
  if (shared < 8U) return false;
  if (shared - known > 8U) return false;
  if (shared > target_len) return false;
  size_t from = shared - 8U;
  uint64_t have = femu_btree_load_be64(target, target_len, from);
  if (have != tail) return false;
  _ghost_stmt(FemuBtreePrefixOrder.be8 (reveal val_target) (SizeT.v $(from)));
  _ghost_stmt(FemuBtreePrefixOrder.tail_shares (reveal val_target) (SizeT.v $(known)) (SizeT.v $(shared)) (UInt64.v $(tail)));
  return true;
}

#endif /* FEMU_BTREE_PREFIX_H */
