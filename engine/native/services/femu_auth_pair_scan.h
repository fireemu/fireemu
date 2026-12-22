#ifndef FEMU_AUTH_PAIR_SCAN_H
#define FEMU_AUTH_PAIR_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_appcheck_scan.h"

/* Raw query pairs and names as the Auth routes read them, proved with PAL. */

_include_pulse(FemuAuthPairScan,
  let hexv (c: FStar.UInt8.t) : int =
    let v = FStar.UInt8.v c in
    if 48 <= v && v <= 57 then v - 48
    else if 65 <= v && v <= 70 then v - 55
    else if 97 <= v && v <= 102 then v - 87
    else -1

  (* Whether k from i up to klen, its percent escapes decoded, is n from j up to nlen. *)
  let rec dec_eq_int (k: Seq.seq FStar.UInt8.t) (klen: nat) (i: nat) (n: Seq.seq FStar.UInt8.t) (nlen: nat) (j: nat)
    : Tot int (decreases (if j >= nlen then 0 else nlen - j)) =
    if j >= nlen || nlen > Seq.length n || klen > Seq.length k then (if i = klen then 1 else 0)
    else if i >= klen then 0
    else if FStar.UInt8.v (Seq.index k i) = 37 then
      (if i + 3 <= klen && hexv (Seq.index k (i + 1)) >= 0 && hexv (Seq.index k (i + 2)) >= 0 &&
          hexv (Seq.index k (i + 1)) * 16 + hexv (Seq.index k (i + 2)) = FStar.UInt8.v (Seq.index n j)
       then dec_eq_int k klen (i + 3) n nlen (j + 1) else 0)
    else if Seq.index k i = Seq.index n j then dec_eq_int k klen (i + 1) n nlen (j + 1) else 0

  let dec_eq_step (k: Seq.seq FStar.UInt8.t) (klen: nat) (i: nat) (n: Seq.seq FStar.UInt8.t) (nlen: nat) (j: nat)
    : Lemma (requires j < nlen /\ nlen <= Seq.length n /\ klen <= Seq.length k /\ i <= klen)
            (ensures dec_eq_int k klen i n nlen j ==
                     (if i >= klen then 0
                      else if FStar.UInt8.v (Seq.index k i) = 37 then
                        (if i + 3 <= klen && hexv (Seq.index k (i + 1)) >= 0 && hexv (Seq.index k (i + 2)) >= 0 &&
                            hexv (Seq.index k (i + 1)) * 16 + hexv (Seq.index k (i + 2)) = FStar.UInt8.v (Seq.index n j)
                         then dec_eq_int k klen (i + 3) n nlen (j + 1) else 0)
                      else if Seq.index k i = Seq.index n j then dec_eq_int k klen (i + 1) n nlen (j + 1) else 0)) = ()

  (* The first ampersand at or after i, or len. *)
  let rec amp (q: Seq.seq FStar.UInt8.t) (i: nat) (len: nat) : Tot nat (decreases (if i >= len then 0 else len - i)) =
    if i >= len || i >= Seq.length q then len
    else if FStar.UInt8.v (Seq.index q i) = 38 then i else amp q (i + 1) len

  (* Where the name that starts at i stops: the first ampersand or equals sign, or len. *)
  let rec name_end (q: Seq.seq FStar.UInt8.t) (i: nat) (len: nat) : Tot nat (decreases (if i >= len then 0 else len - i)) =
    if i >= len || i >= Seq.length q then len
    else if FStar.UInt8.v (Seq.index q i) = 38 || FStar.UInt8.v (Seq.index q i) = 61 then i
    else name_end q (i + 1) len

  let rec amp_ge (q: Seq.seq FStar.UInt8.t) (i: nat) (len: nat)
    : Lemma (requires i <= len) (ensures amp q i len >= i) (decreases (len - i)) =
    if i < len && i < Seq.length q && FStar.UInt8.v (Seq.index q i) <> 38 then amp_ge q (i + 1) len

  (* The start of the last pair from at on whose decoded name is n, or acc when there is none. *)
  let rec last (q: Seq.seq FStar.UInt8.t) (len: nat) (at: nat) (n: Seq.seq FStar.UInt8.t) (nlen: nat) (acc: nat)
    : Tot nat (decreases (if at >= len then 0 else len - at)) =
    if at >= len then acc
    else (amp_ge q at len;
          last q len (amp q at len + 1) n nlen (if dec_eq_int q (name_end q at len) at n nlen 0 = 1 then at else acc))

  let rec amp_is (q: Seq.seq FStar.UInt8.t) (i: FStar.SizeT.t) (len: FStar.SizeT.t) (e: FStar.SizeT.t)
    : Lemma (requires FStar.SizeT.v i <= FStar.SizeT.v e /\ FStar.SizeT.v e <= FStar.SizeT.v len
                      /\ FStar.SizeT.v len <= Seq.length q
                      /\ (forall (j: FStar.SizeT.t). FStar.SizeT.v i <= FStar.SizeT.v j /\ FStar.SizeT.v j < FStar.SizeT.v e ==>
                        FStar.UInt8.v (Seq.index q (FStar.SizeT.v j)) <> 38)
                      /\ (FStar.SizeT.v e < FStar.SizeT.v len ==> FStar.UInt8.v (Seq.index q (FStar.SizeT.v e)) = 38))
            (ensures amp q (FStar.SizeT.v i) (FStar.SizeT.v len) == FStar.SizeT.v e)
            (decreases (FStar.SizeT.v e - FStar.SizeT.v i)) =
    if FStar.SizeT.v i < FStar.SizeT.v e then
      (FStar.SizeT.fits_lte (FStar.SizeT.v i + 1) (FStar.SizeT.v len);
       amp_is q (FStar.SizeT.uint_to_t (FStar.SizeT.v i + 1)) len e)

  let rec name_end_is (q: Seq.seq FStar.UInt8.t) (i: FStar.SizeT.t) (len: FStar.SizeT.t) (e: FStar.SizeT.t)
    : Lemma (requires FStar.SizeT.v i <= FStar.SizeT.v e /\ FStar.SizeT.v e <= FStar.SizeT.v len
                      /\ FStar.SizeT.v len <= Seq.length q
                      /\ (forall (j: FStar.SizeT.t). FStar.SizeT.v i <= FStar.SizeT.v j /\ FStar.SizeT.v j < FStar.SizeT.v e ==>
                        ~(FStar.UInt8.v (Seq.index q (FStar.SizeT.v j)) == 38)
                        /\ ~(FStar.UInt8.v (Seq.index q (FStar.SizeT.v j)) == 61))
                      /\ (FStar.SizeT.v e < FStar.SizeT.v len ==> (FStar.UInt8.v (Seq.index q (FStar.SizeT.v e)) == 38
                        \/ FStar.UInt8.v (Seq.index q (FStar.SizeT.v e)) == 61)))
            (ensures name_end q (FStar.SizeT.v i) (FStar.SizeT.v len) == FStar.SizeT.v e)
            (decreases (FStar.SizeT.v e - FStar.SizeT.v i)) =
    if FStar.SizeT.v i < FStar.SizeT.v e then
      (FStar.SizeT.fits_lte (FStar.SizeT.v i + 1) (FStar.SizeT.v len);
       name_end_is q (FStar.SizeT.uint_to_t (FStar.SizeT.v i + 1)) len e)
)

#define FEMU_AUTH_DEC_EQ(k, klen, i, n, nlen, j)                                                                 \
  ((_specint)_inline_pulse(FemuAuthPairScan.dec_eq_int (reveal val_##k) $((_specint)(klen)) $((_specint)(i)) (reveal val_##n) \
                $((_specint)(nlen)) $((_specint)(j))) == 1)

/* The `name[=value]` pair of a raw query that starts at `at`: the name runs to the first `&` or `=` (`*key_end`), the
 * value starts past that `=` if there is one (`*value_start`) and runs to the next `&` (`*value_end`). Returns where
 * the next pair starts: past that `&`, or the end. A pair that starts before the end always moves on. */
static inline size_t femu_auth_query_pair(_array const uint8_t *q, size_t at, size_t len, _out size_t *key_end,
                                          _out size_t *value_start, _out size_t *value_end)
  _requires(at <= len && len <= q._length)
  _ensures(at <= *key_end && *key_end <= *value_start && *value_start <= *value_end && *value_end <= len)
  _ensures(_forall(size_t j, (at <= j && j < *key_end) ==> (q[j] != 38 && q[j] != 61)))
  _ensures(*key_end < len ==> (q[*key_end] == 38 || q[*key_end] == 61))
  _ensures(*value_start == ((*key_end < len && q[*key_end] == 61) ? *key_end + 1 : *key_end))
  _ensures(_forall(size_t j, (*value_start <= j && j < *value_end) ==> q[j] != 38))
  _ensures(*value_end < len ==> q[*value_end] == 38)
  _ensures(return == (*value_end < len ? *value_end + 1 : *value_end))
  _ensures(at < len ==> return > at)
{
  size_t k = at;
  while (k < len && q[k] != 38U && q[k] != 61U)
    _invariant(at <= k && k <= len && len <= q._length)
    _invariant(_forall(size_t j, (at <= j && j < k) ==> (q[j] != 38 && q[j] != 61)))
    _decreases(len - k)
  {
    k++;
  }
  *key_end = k;
  size_t v = k < len && q[k] == 61U ? k + 1U : k;
  *value_start = v;
  size_t e = femu_svc_find(q, v, len, 38U);
  *value_end = e;
  return e < len ? e + 1U : e;
}

#define FEMU_AUTH_HEXV(c) ((_specint)_inline_pulse(FemuAuthPairScan.hexv $(c)))

/* The byte that the escape `%XY` at `k[i]` stands for, or 256 when `k[i]` is not `%`, fewer than two bytes follow it
 * before `klen`, or they are not both hex digits. */
static inline uint16_t femu_auth_pct_at(_array const uint8_t *k, size_t klen, size_t i)
  _requires(i < klen && klen <= k._length)
  _ensures(return <= 256)
  _ensures(return < 256 == (k[i] == 37 && klen - i >= 3 && FEMU_AUTH_HEXV(k[i + 1]) >= 0 && FEMU_AUTH_HEXV(k[i + 2]) >= 0))
  _ensures(return < 256 ==> (_specint)return == FEMU_AUTH_HEXV(k[i + 1]) * 16 + FEMU_AUTH_HEXV(k[i + 2]))
{
  if (k[i] != 37U) return 256U;
  if (klen - i < 3U) return 256U;
  uint8_t hi = femu_appcheck_hex_digit(k[i + 1U]);
  uint8_t lo = femu_appcheck_hex_digit(k[i + 2U]);
  if (hi == 16U || lo == 16U) return 256U;
  return (uint16_t)(hi * 16U + lo);
}

/* Whether the raw query name `k`, its percent escapes decoded, is `n`. A `%` without two hex digits after it never
 * matches. */
static inline bool femu_auth_query_name_is(_array const uint8_t *k, size_t lo, size_t klen, _array const uint8_t *n,
                                           size_t nlen)
  _requires(lo <= klen && klen <= k._length && nlen <= n._length)
  _ensures(return == FEMU_AUTH_DEC_EQ(k, klen, lo, n, nlen, 0))
{
  size_t i = lo;
  size_t j = 0U;
  while (j < nlen)
    _invariant(lo <= i && i <= klen && klen <= k._length && j <= nlen && nlen <= n._length)
    _invariant(FEMU_AUTH_DEC_EQ(k, klen, i, n, nlen, j) == FEMU_AUTH_DEC_EQ(k, klen, lo, n, nlen, 0))
    _decreases(nlen - j)
  {
    _ghost_stmt(FemuAuthPairScan.dec_eq_step (reveal val_k) (SizeT.v $(klen)) (SizeT.v $(i)) (reveal val_n)
                (SizeT.v $(nlen)) (SizeT.v $(j)));
    if (i == klen) return false;
    uint8_t c = k[i];
    uint16_t esc = femu_auth_pct_at(k, klen, i);
    if (c == 37U) {
      if (esc == 256U) return false;
      if (esc != n[j]) return false;
      i = i + 3U;
      j = j + 1U;
    } else {
      if (c != n[j]) return false;
      i = i + 1U;
      j = j + 1U;
    }
  }
  return i == klen;
}

#define FEMU_AUTH_QUERY_AMP(q, i, len) \
  ((_specint)_inline_pulse(FemuAuthPairScan.amp (reveal val_##q) $((_specint)(i)) $((_specint)(len))))
#define FEMU_AUTH_QUERY_NAME_END(q, i, len) \
  ((_specint)_inline_pulse(FemuAuthPairScan.name_end (reveal val_##q) $((_specint)(i)) $((_specint)(len))))
#define FEMU_AUTH_QUERY_LAST(q, len, at, n, nlen, acc)                                                             \
  ((_specint)_inline_pulse(FemuAuthPairScan.last (reveal val_##q) $((_specint)(len)) $((_specint)(at)) (reveal val_##n) \
                $((_specint)(nlen)) $((_specint)(acc))))

/* The last pair of the raw query `q` whose name, percent escapes decoded, is `n`: where it starts, or `len` for none.
 * Its raw value is `q[*from .. *to)` (both 0 for none); it is empty when the pair has no `=`. */
static inline size_t femu_auth_query_last(_array const uint8_t *q, size_t len, _array const uint8_t *n, size_t nlen,
                                          _out size_t *from, _out size_t *to)
  _requires(len <= q._length && nlen <= n._length)
  _ensures(return == FEMU_AUTH_QUERY_LAST(q, len, 0, n, nlen, len) && return <= len)
  _ensures(return < len ==> *to == FEMU_AUTH_QUERY_AMP(q, return, len))
  _ensures(return < len ==> *from == (FEMU_AUTH_QUERY_NAME_END(q, return, len) < *to
                                          ? FEMU_AUTH_QUERY_NAME_END(q, return, len) + 1 : *to))
  _ensures(return == len ==> (*from == 0 && *to == 0))
  _ensures(*from <= *to && *to <= len)
{
  *from = 0U;
  *to = 0U;
  size_t found = len;
  size_t at = 0U;
  while (at < len)
    _invariant(at <= len && len <= q._length && nlen <= n._length && found <= len && *from <= *to && *to <= len)
    _invariant(FEMU_AUTH_QUERY_LAST(q, len, at, n, nlen, found) == FEMU_AUTH_QUERY_LAST(q, len, 0, n, nlen, len))
    _invariant(found < len ==> *to == FEMU_AUTH_QUERY_AMP(q, found, len))
    _invariant(found < len ==> *from == (FEMU_AUTH_QUERY_NAME_END(q, found, len) < *to
                                             ? FEMU_AUTH_QUERY_NAME_END(q, found, len) + 1 : *to))
    _invariant(found == len ==> (*from == 0 && *to == 0))
    _decreases(len - at)
  {
    size_t name_end = at;
    size_t start = at;
    size_t end = at;
    size_t next = femu_auth_query_pair(q, at, len, &name_end, &start, &end);
    _ghost_stmt(FemuAuthPairScan.name_end_is (reveal val_q) $(at) $(len) $(name_end));
    _ghost_stmt(FemuAuthPairScan.amp_is (reveal val_q) $(at) $(len) $(end));
    bool hit = femu_auth_query_name_is(q, at, name_end, n, nlen);
    found = hit ? at : found;
    *from = hit ? start : *from;
    *to = hit ? end : *to;
    at = next;
  }
  return found;
}

#endif
