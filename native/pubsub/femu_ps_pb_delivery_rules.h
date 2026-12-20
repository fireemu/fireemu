#ifndef FEMU_PS_PB_DELIVERY_RULES_H
#define FEMU_PS_PB_DELIVERY_RULES_H
/* Pub/Sub protobuf delivery decisions over bytes and scalars (femu_ps_pb_delivery.c): push endpoint shapes, ack id
 * seeds and the clamps of requests and responses, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(PsPbd,
  module S = FStar.Seq
  module U64 = FStar.UInt64
  module U32 = FStar.UInt32
  let at (s: S.seq FStar.UInt8.t) (i: int) : int = if 0 <= i && i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let uri (b: int) = (48 <= b && b <= 57) || (65 <= b && b <= 90) || (97 <= b && b <= 122) || b = 33 || b = 35 || b = 36 ||
    (38 <= b && b <= 47) || b = 58 || b = 59 || b = 61 || b = 63 || b = 64 || b = 91 || b = 93 || b = 95 || b = 126
  let stops (b: int) = b = 47 || b = 63 || b = 35
  let rec stop_at (s: S.seq FStar.UInt8.t) (i n: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n || stops (at s i) then i else stop_at s (i + 1) n
  let rec auth (s: S.seq FStar.UInt8.t) (f i n: nat) (c sb eb pct: int) : Tot int (decreases (if i < n then n - i else 0)) =
    if i >= n || stops (at s i) then (if sb = eb && c <= 1 && not (i > f && at s (i - 1) = 64) && pct = 0 then 1 else 0)
    else let b = at s i in
      if not (uri b) then (if b = 37 then auth s f (i + 1) n c sb eb 1 else 0)
      else if b = 58 then (if c >= 8 then 0 else auth s f (i + 1) n (c + 1) sb eb pct)
      else if b = 91 then (if pct = 1 || sb = 1 then 0 else auth s f (i + 1) n c 1 eb pct)
      else if b = 93 then (if sb = 0 || eb = 1 then 0 else auth s f (i + 1) n 0 sb 1 0)
      else if b = 64 then auth s f (i + 1) n 0 sb eb 0
      else auth s f (i + 1) n c sb eb pct
  let auth_next (s: S.seq FStar.UInt8.t) (f i n: nat) (c sb eb pct: int) : Lemma
    (requires i < n && not (stops (at s i)) && (uri (at s i) || at s i = 37) && not (at s i = 58 && c >= 8) &&
      not (at s i = 91 && (pct = 1 || sb = 1)) && not (at s i = 93 && (sb = 0 || eb = 1)))
    (ensures auth s f i n c sb eb pct == (let b = at s i in let r = (b = 93 || b = 64) in
      auth s f (i + 1) n (if b = 58 then c + 1 else if r then 0 else c) (if b = 91 then 1 else sb) (if b = 93 then 1 else eb)
        (if not (uri b) then 1 else if r then 0 else pct))) = ()
  let auth_bad (s: S.seq FStar.UInt8.t) (f i n: nat) (c sb eb pct: int) : Lemma
    (requires i < n && not (stops (at s i)) && not ((uri (at s i) || at s i = 37) && not (at s i = 58 && c >= 8) &&
      not (at s i = 91 && (pct = 1 || sb = 1)) && not (at s i = 93 && (sb = 0 || eb = 1))))
    (ensures auth s f i n c sb eb pct == 0) = ()
  let auth_stop (s: S.seq FStar.UInt8.t) (f i n: nat) (c sb eb pct: int) : Lemma
    (requires i >= n || stops (at s i))
    (ensures auth s f i n c sb eb pct == (if sb = eb && c <= 1 && not (i > f && at s (i - 1) = 64) && pct = 0 then 1 else 0) &&
      stop_at s i n == i) = ()
  let pvalid (b: int) = b = 33 || (36 <= b && b <= 59) || b = 61 || (64 <= b && b <= 95) || (97 <= b && b <= 122) ||
    b = 124 || b = 126 || b = 34 || b = 123 || b = 125
  let qvalid (b: int) = b = 33 || (36 <= b && b <= 59) || b = 61 || (63 <= b && b <= 126)
  let rec pq (s: S.seq FStar.UInt8.t) (i n: nat) (q: int) : Tot int (decreases (if i < n then n - i else 0)) =
    if i >= n then 1
    else let b = at s i in
      if b = 35 then 1
      else if b >= 128 then pq s (i + 1) n q
      else if q = 0 then (if b = 63 then pq s (i + 1) n 1 else if pvalid b then pq s (i + 1) n 0 else 0)
      else (if qvalid b then pq s (i + 1) n q else 0)
  let pq_next (s: S.seq FStar.UInt8.t) (i n: nat) (q: int) : Lemma (requires i < n && at s i <> 35 &&
      (at s i >= 128 || (if q = 0 then (at s i = 63 || pvalid (at s i)) else qvalid (at s i))))
    (ensures pq s i n q == pq s (i + 1) n (if at s i < 128 && q = 0 && at s i = 63 then 1 else q)) = ()
  let pq_bad (s: S.seq FStar.UInt8.t) (i n: nat) (q: int) : Lemma (requires i < n && at s i <> 35 && at s i < 128 &&
      not (if q = 0 then (at s i = 63 || pvalid (at s i)) else qvalid (at s i)))
    (ensures pq s i n q == 0) = ()
  let lowr (b: int) : int = if 65 <= b && b <= 90 then b + 32 else b
  let http_at (s: S.seq FStar.UInt8.t) = lowr (at s 0) = 104 && lowr (at s 1) = 116 && lowr (at s 2) = 116 && lowr (at s 3) = 112
  let scheme (s: S.seq FStar.UInt8.t) (n: nat) : nat =
    if n >= 7 && http_at s && lowr (at s 4) = 58 && lowr (at s 5) = 47 && lowr (at s 6) = 47 then 7
    else if n >= 8 && http_at s && lowr (at s 4) = 115 && lowr (at s 5) = 58 && lowr (at s 6) = 47 && lowr (at s 7) = 47 then 8
    else 0
  let https (s: S.seq FStar.UInt8.t) (n: nat) =
    n >= 8 && http_at s && lowr (at s 4) = 115 && lowr (at s 5) = 58 && lowr (at s 6) = 47 && lowr (at s 7) = 47
  let http_uri (s: S.seq FStar.UInt8.t) (n: nat) =
    n <= 65534 && (let f = scheme s n in
      f > 0 && f < n && auth s f f n 0 0 0 0 = 1 && stop_at s f n > f && pq s (stop_at s f n) n 0 = 1)
  let rec digs (s: S.seq FStar.UInt8.t) (i n: nat) (v: int) : Tot int (decreases (if i < n then n - i else 0)) =
    if i >= n then 1
    else let b = at s i in
      if b < 48 || b > 57 then 0 else if v * 10 + (b - 48) > 65535 then 0 else digs s (i + 1) n (v * 10 + (b - 48))
  let u16 (s: S.seq FStar.UInt8.t) (f n: nat) : int =
    let st = (if f < n && at s f = 43 then f + 1 else f) in if st >= n then 0 else digs s st n 0
  let lit_127 (s: S.seq FStar.UInt8.t) (k: int) = at s k = 49 && at s (k + 1) = 50 && at s (k + 2) = 55 && at s (k + 3) = 46 && at s (k + 4) = 48 && at s (k + 5) = 46 && at s (k + 6) = 48 && at s (k + 7) = 46 && at s (k + 8) = 49
  let lit_localhost (s: S.seq FStar.UInt8.t) (k: int) = at s k = 108 && at s (k + 1) = 111 && at s (k + 2) = 99 && at s (k + 3) = 97 && at s (k + 4) = 108 && at s (k + 5) = 104 && at s (k + 6) = 111 && at s (k + 7) = 115 && at s (k + 8) = 116
  let lit_v6 (s: S.seq FStar.UInt8.t) (k: int) = at s k = 58 && at s (k + 1) = 58 && at s (k + 2) = 49
  let loop_host (s: S.seq FStar.UInt8.t) (f t: int) =
    (t - f = 9 && (lit_127 s f || lit_localhost s f)) || (t - f = 3 && lit_v6 s f)
  let rec find (s: S.seq FStar.UInt8.t) (i n: nat) (b: int) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n || at s i = b then i else find s (i + 1) n b
  let rec has (s: S.seq FStar.UInt8.t) (i n: nat) (b: int) : Tot _ (decreases (if i < n then n - i else 0)) =
    i < n && (at s i = b || has s (i + 1) n b)
  let rec rlast (s: S.seq FStar.UInt8.t) (lo hi none: nat) (b: int) : Tot nat (decreases hi) =
    if hi <= lo then none else if at s (hi - 1) = b then hi - 1 else rlast s lo (hi - 1) none b
  let blank (b: int) = b = 13 || b = 10 || b = 32 || b = 9
  let rec clean (s: S.seq FStar.UInt8.t) (i n a: nat) : Tot _ (decreases (if i < n then n - i else 0)) =
    i >= n || (not (blank (at s i)) && not (i >= a && at s i = 35) && clean s (i + 1) n a)
  let local_http (s: S.seq FStar.UInt8.t) = at s 0 = 104 && at s 1 = 116 && at s 2 = 116 && at s 3 = 112 && at s 4 = 58 && at s 5 = 47 && at s 6 = 47
  let local_authority (s: S.seq FStar.UInt8.t) (a: nat) =
    if at s 7 = 91 then
      (let c = find s 8 a 93 in c < a && (c + 1 = a || (at s (c + 1) = 58 && u16 s (c + 2) a = 1)) && loop_host s 8 c)
    else
      (let k = rlast s 7 a a 58 in
       if k = a then loop_host s 7 a else not (has s 7 k 58) && u16 s (k + 1) a = 1 && loop_host s 7 k)
  let local (s: S.seq FStar.UInt8.t) (n: nat) =
    n > 7 && local_http s && (let a = find s 7 n 47 in clean s 7 n a && a > 7 && not (has s 7 a 64) && local_authority s a)
  let hexd (b: int) : int = if 48 <= b && b <= 57 then b - 48 else if 97 <= b && b <= 102 then b - 87 else if 65 <= b && b <= 70 then b - 55 else 16
  let rec hexv (s: S.seq FStar.UInt8.t) (i n: nat) (v: int) : Tot int (decreases (if i < n then n - i else 0)) =
    if i >= n then v
    else let d = hexd (at s i) in if d >= 16 || v >= 1152921504606846976 then -1 else hexv s (i + 1) n (v * 16 + d)
  let ack_start (s: S.seq FStar.UInt8.t) (n: nat) : nat = if n > 4 && at s 4 = 43 then 5 else 4
  let ack_seed (s: S.seq FStar.UInt8.t) (n: nat) : int =
    if n >= 4 && at s 0 = 97 && at s 1 = 99 && at s 2 = 107 && at s 3 = 45 && ack_start s n < n then hexv s (ack_start s n) n 0 else -1
  let b64 (b: int) : int =
    if 65 <= b && b <= 90 then b - 65 else if 97 <= b && b <= 122 then b - 71 else if 48 <= b && b <= 57 then b + 4
    else if b = 45 then 62 else if b = 95 then 63 else 255
  let rec wgo (s: S.seq FStar.UInt8.t) (i: nat) (v: int) : Tot int (decreases (if i < 11 then 11 - i else 0)) =
    if i >= 11 then v
    else (let d = b64 (at s i) in if d = 255 then -1 else wgo s (i + 1) (if i < 10 then v * 64 + d else v * 16 + d / 4))
  let labels (s: S.seq FStar.UInt8.t) = at s 0 = 108 && at s 1 = 97 && at s 2 = 98 && at s 3 = 101 && at s 4 = 108 && at s 5 = 115
  let rotl (v: U64.t) (n: nat) : U64.t =
    if n >= 64 then v
    else U64.logor (U64.shift_left v (U32.uint_to_t n)) (U64.shift_right v (U32.rem (Pulse.Lib.C.UInt32.sub_wrap 64ul (U32.uint_to_t n)) 64ul))
  let ack_byte (seed: U64.t) (index: U32.t) compact : FStar.UInt8.t =
    if U32.v index >= 147 then 0uy
    else if U32.v index < 8 then
      FStar.Int.Cast.uint64_to_uint8 (U64.shift_right seed (Pulse.Lib.C.UInt32.sub_wrap 56ul (Pulse.Lib.C.UInt32.mul_wrap 8ul index)))
    else (let k = Pulse.Lib.C.UInt32.sub_wrap index 8ul in
      let r = rotl seed (U32.v (U32.rem k 64ul)) in
      let m = U64.logxor (U64.logxor r (Pulse.Lib.C.UInt64.mul_wrap (FStar.Int.Cast.uint32_to_uint64 k) 11400714819323198485uL))
                         (if compact && U32.eq k 0ul then 128uL else 0uL) in
      FStar.Int.Cast.uint64_to_uint8 (U64.shift_right m (Pulse.Lib.C.UInt32.mul_wrap 8ul (U32.rem k 8ul))))
)

/* --- Bytes --- */

#define FEMU_PS_URI_CHAR(b) ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 33 || \
  b == 35 || b == 36 || (b >= 38 && b <= 47) || b == 58 || b == 59 || b == 61 || b == 63 || b == 64 || b == 91 || \
  b == 93 || b == 95 || b == 126)

/* http 1.5.0 `uri/mod.rs` URI_CHARS: the bytes an authority may hold besides `%`. */
static inline bool femu_ps_uri_char(uint8_t b)
  _ensures(return == FEMU_PS_URI_CHAR(b))
{
  if ((b >= 48U && b <= 57U) || (b >= 65U && b <= 90U) || (b >= 97U && b <= 122U)) return true;
  return b == 33U || b == 35U || b == 36U || (b >= 38U && b <= 47U) || b == 58U || b == 59U || b == 61U ||
         b == 63U || b == 64U || b == 91U || b == 93U || b == 95U || b == 126U;
}

/* Whether `a[0..an)` and `b[0..bn)` hold the same bytes. */
static inline bool femu_ps_bytes_equal(_array const uint8_t *a, size_t an, _array const uint8_t *b, size_t bn)
  _requires(an <= a._length && bn <= b._length)
  _ensures(return == (an == bn && _forall(size_t j, j < an ==> a[j] == b[j])))
{
  if (an != bn) return false;
  size_t i = 0U;
  while (i < an)
    _invariant(i <= an && an == bn && an <= a._length && bn <= b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(an - i)
  {
    if (a[i] != b[i]) return false;
    i++;
  }
  return true;
}

/* The first index in `s[from..to)` that holds `b`, or `to`. */
static inline size_t femu_ps_find_byte(_array const uint8_t *s, size_t from, size_t to, uint8_t b)
  _requires(from <= to && to <= s._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == PsPbd.find (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) (UInt8.v $(b))))
  _ensures(from <= return && return <= to)
{
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to && to <= s._length)
    _invariant((_Bool)_inline_pulse(PsPbd.find (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) (UInt8.v $(b)) ==
                                    PsPbd.find (reveal val_s) (SizeT.v $(i)) (SizeT.v $(to)) (UInt8.v $(b))))
    _decreases(to - i)
  {
    if (s[i] == b) return i;
    i++;
  }
  return to;
}

/* Whether `s[from..to)` holds `b`. */
static inline bool femu_ps_has_byte(_array const uint8_t *s, size_t from, size_t to, uint8_t b)
  _requires(from <= to && to <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.has (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) (UInt8.v $(b))))
{
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to && to <= s._length)
    _invariant((_Bool)_inline_pulse(PsPbd.has (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) (UInt8.v $(b)) ==
                                    PsPbd.has (reveal val_s) (SizeT.v $(i)) (SizeT.v $(to)) (UInt8.v $(b))))
    _decreases(to - i)
  {
    if (s[i] == b) return true;
    i++;
  }
  return false;
}

/* The last index in `s[lo..hi)` that holds `b`, or `hi`. */
static inline size_t femu_ps_last_byte(_array const uint8_t *s, size_t lo, size_t hi, uint8_t b)
  _requires(lo <= hi && hi <= s._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == PsPbd.rlast (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(hi)) (SizeT.v $(hi)) (UInt8.v $(b))))
  _ensures(return == hi || (lo <= return && return < hi))
{
  size_t i = hi;
  while (i > lo)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant((_Bool)_inline_pulse(PsPbd.rlast (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(hi)) (SizeT.v $(hi)) (UInt8.v $(b)) ==
                                    PsPbd.rlast (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(i)) (SizeT.v $(hi)) (UInt8.v $(b))))
    _decreases(i)
  {
    if (s[i - 1U] == b) return i - 1U;
    i--;
  }
  return hi;
}

/* --- Push endpoints --- */

/* `validate_authority_bytes` (http 1.5.0 uri/authority.rs:475) on `s[from..n)`: true when it is a valid authority;
 * then `*stop` is where it ends (the first `/`, `?` or `#`, or `n`). */
static inline bool femu_ps_authority_end(_array const uint8_t *s, size_t from, size_t n, _out size_t *stop)
  _requires(from <= n && n <= s._length)
  _ensures(return == (from < n && (_Bool)_inline_pulse(PsPbd.auth (reveal val_s) (SizeT.v $(from)) (SizeT.v $(from)) (SizeT.v $(n)) 0 0 0 0 == 1)))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*stop) == PsPbd.stop_at (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n))))
  _ensures(return ==> from <= *stop && *stop <= n)
{
  *stop = from;
  if (from >= n) return false;
  uint32_t colons = 0U;
  uint32_t sb = 0U;
  uint32_t eb = 0U;
  uint32_t pct = 0U;
  size_t i = from;
  while (i < n && s[i] != 47U && s[i] != 63U && s[i] != 35U)
    _invariant(from <= i && i <= n && n <= s._length && colons <= 8 && sb <= 1 && eb <= 1 && pct <= 1)
    _invariant((_Bool)_inline_pulse(PsPbd.auth (reveal val_s) (SizeT.v $(from)) (SizeT.v $(from)) (SizeT.v $(n)) 0 0 0 0 ==
      PsPbd.auth (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i)) (SizeT.v $(n)) (UInt32.v $(colons)) (UInt32.v $(sb)) (UInt32.v $(eb)) (UInt32.v $(pct))))
    _invariant((_Bool)_inline_pulse(PsPbd.stop_at (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) ==
                                    PsPbd.stop_at (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n))))
    _decreases(n - i)
  {
    uint8_t b = s[i];
    bool uc = femu_ps_uri_char(b);
    if ((!uc && b != 37U) || (b == 58U && colons >= 8U) || (b == 91U && (pct == 1U || sb == 1U)) ||
        (b == 93U && (sb == 0U || eb == 1U))) {
      _ghost_stmt(PsPbd.auth_bad (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i)) (SizeT.v $(n)) (UInt32.v $(colons))
                                 (UInt32.v $(sb)) (UInt32.v $(eb)) (UInt32.v $(pct)));
      return false;
    }
    _ghost_stmt(PsPbd.auth_next (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i)) (SizeT.v $(n)) (UInt32.v $(colons))
                                (UInt32.v $(sb)) (UInt32.v $(eb)) (UInt32.v $(pct)));
    bool resets = b == 93U || b == 64U;
    colons = b == 58U ? colons + 1U : (resets ? 0U : colons);
    pct = !uc ? 1U : (resets ? 0U : pct);
    sb = b == 91U ? 1U : sb;
    eb = b == 93U ? 1U : eb;
    i++;
  }
  _ghost_stmt(PsPbd.auth_stop (reveal val_s) (SizeT.v $(from)) (SizeT.v $(i)) (SizeT.v $(n)) (UInt32.v $(colons))
                              (UInt32.v $(sb)) (UInt32.v $(eb)) (UInt32.v $(pct)));
  if (sb != eb || colons > 1U || pct != 0U) return false;
  if (i > from && s[i - 1U] == 64U) return false;
  *stop = i;
  return true;
}

/* `scan_path_and_query` (uri/path.rs:467) on `s[from..n)`: bytes after a `#` are not looked at, and bytes of 0x80
 * and above are admitted. */
static inline bool femu_ps_path_query_ok(_array const uint8_t *s, size_t from, size_t n)
  _requires(from <= n && n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (PsPbd.pq (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) 0 = 1)))
{
  uint32_t q = 0U;
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length && q <= 1)
    _invariant((_Bool)_inline_pulse(PsPbd.pq (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) 0 ==
                                    PsPbd.pq (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) (UInt32.v $(q))))
    _decreases(n - i)
  {
    uint8_t b = s[i];
    if (b == 35U) return true;
    bool path_ok = b == 63U || b == 33U || (b >= 36U && b <= 59U) || b == 61U || (b >= 64U && b <= 95U) ||
                   (b >= 97U && b <= 122U) || b == 124U || b == 126U || b == 34U || b == 123U || b == 125U;
    bool query_ok = b == 33U || (b >= 36U && b <= 59U) || b == 61U || (b >= 63U && b <= 126U);
    if (b < 128U && !(q == 0U ? path_ok : query_ok)) {
      _ghost_stmt(PsPbd.pq_bad (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) (UInt32.v $(q)));
      return false;
    }
    _ghost_stmt(PsPbd.pq_next (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) (UInt32.v $(q)));
    q = (b < 128U && q == 0U && b == 63U) ? 1U : q;
    i++;
  }
  return true;
}

#define FEMU_PS_FOLD(c) ((c >= 65 && c <= 90) ? c + 32 : c)

/* The length of a leading `http://` (7) or `https://` (8), letters in any case, or 0. */
static inline size_t femu_ps_push_scheme(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == PsPbd.scheme (reveal val_s) (SizeT.v $(n))))
{
  if (n < 7U) return 0U;
  if (FEMU_PS_FOLD(s[0]) != 104) return 0U;
  if (FEMU_PS_FOLD(s[1]) != 116) return 0U;
  if (FEMU_PS_FOLD(s[2]) != 116) return 0U;
  if (FEMU_PS_FOLD(s[3]) != 112) return 0U;
  if (s[4] == 58U) {
    if (s[5] != 47U) return 0U;
    if (s[6] != 47U) return 0U;
    return 7U;
  }
  if (n < 8U) return 0U;
  if (FEMU_PS_FOLD(s[4]) != 115) return 0U;
  if (s[5] != 58U) return 0U;
  if (s[6] != 47U) return 0U;
  if (s[7] != 47U) return 0U;
  return 8U;
}

/* Whether `s[0..n)` starts with `https://`, letters in any case. */
static inline bool femu_ps_push_is_https(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.https (reveal val_s) (SizeT.v $(n))))
{
  if (n < 8U) return false;
  if (FEMU_PS_FOLD(s[0]) != 104 || FEMU_PS_FOLD(s[1]) != 116) return false;
  if (FEMU_PS_FOLD(s[2]) != 116 || FEMU_PS_FOLD(s[3]) != 112) return false;
  if (FEMU_PS_FOLD(s[4]) != 115) return false;
  if (s[5] != 58U || s[6] != 47U) return false;
  return s[7] == 47U;
}

/* An `http` or `https` URI the way `http::Uri` takes it: at most 65534 bytes, a scheme, a non-empty authority, and a
 * valid path and query. */
static inline bool femu_ps_push_http_uri(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.http_uri (reveal val_s) (SizeT.v $(n))))
{
  if (n > 65534U) return false;
  size_t scheme = femu_ps_push_scheme(s, n);
  if (scheme == 0U || scheme >= n) return false;
  size_t stop = scheme;
  if (!femu_ps_authority_end(s, scheme, n, &stop) || stop == scheme) return false;
  return femu_ps_path_query_ok(s, stop, n);
}

/* `str::parse::<u16>` of `s[from..to)`: an optional `+`, then decimal digits whose value fits. */
static inline bool femu_ps_u16_text(_array const uint8_t *s, size_t from, size_t to)
  _requires(from <= to && to <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (PsPbd.u16 (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to)) = 1)))
{
  size_t i = from;
  if (from < to && s[from] == 43U) i = from + 1U;
  if (i >= to) return false;
  size_t start = i;
  (void)start;
  uint32_t value = 0U;
  while (i < to)
    _invariant(start <= i && i <= to && to <= s._length && value <= 65535)
    _invariant(start == (from < to && s[from] == 43 ? from + 1 : from))
    _invariant((_Bool)_inline_pulse(PsPbd.digs (reveal val_s) (SizeT.v $(start)) (SizeT.v $(to)) 0 ==
                                    PsPbd.digs (reveal val_s) (SizeT.v $(i)) (SizeT.v $(to)) (UInt32.v $(value))))
    _decreases(to - i)
  {
    uint8_t b = s[i];
    if (b < 48U || b > 57U) return false;
    uint32_t next = value * 10U + (uint32_t)(b - 48U);
    if (next > 65535U) return false;
    value = next;
    i++;
  }
  return true;
}

/* Whether `s[from..to)` is `127.0.0.1`, `localhost` or `::1`. */
static inline bool femu_ps_loopback_host(_array const uint8_t *s, size_t from, size_t to)
  _requires(from <= to && to <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.loop_host (reveal val_s) (SizeT.v $(from)) (SizeT.v $(to))))
{
  if (to - from == 9U) {
    if (s[from] == 49U && s[from + 1U] == 50U && s[from + 2U] == 55U && s[from + 3U] == 46U && s[from + 4U] == 48U &&
        s[from + 5U] == 46U && s[from + 6U] == 48U && s[from + 7U] == 46U && s[from + 8U] == 49U) {
      return true;
    }
    return s[from] == 108U && s[from + 1U] == 111U && s[from + 2U] == 99U && s[from + 3U] == 97U &&
           s[from + 4U] == 108U && s[from + 5U] == 104U && s[from + 6U] == 111U && s[from + 7U] == 115U &&
           s[from + 8U] == 116U;
  }
  return to - from == 3U && s[from] == 58U && s[from + 1U] == 58U && s[from + 2U] == 49U;
}

/* Whether `s[from..n)` is free of CR, LF, space and tab, with no `#` at or after `a`. */
static inline bool femu_ps_local_clean(_array const uint8_t *s, size_t from, size_t n, size_t a)
  _requires(from <= n && n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.clean (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) (SizeT.v $(a))))
{
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length)
    _invariant((_Bool)_inline_pulse(PsPbd.clean (reveal val_s) (SizeT.v $(from)) (SizeT.v $(n)) (SizeT.v $(a)) ==
                                    PsPbd.clean (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) (SizeT.v $(a))))
    _decreases(n - i)
  {
    uint8_t b = s[i];
    if (b == 13U || b == 10U || b == 32U || b == 9U) return false;
    if (i >= a && b == 35U) return false;
    i++;
  }
  return true;
}

/* The host and port of the authority `s[7..a)` of a local endpoint: a bracketed host with an optional `:port`, or a
 * host with at most one `:` and then a port; the host must be a loopback name. */
static inline bool femu_ps_local_authority(_array const uint8_t *s, size_t a)
  _requires(7 < a && a <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.local_authority (reveal val_s) (SizeT.v $(a))))
{
  if (s[7] == 91U) {
    size_t close = femu_ps_find_byte(s, 8U, a, 93U);
    if (close >= a) return false;
    if (close + 1U != a && (s[close + 1U] != 58U || !femu_ps_u16_text(s, close + 2U, a))) return false;
    return femu_ps_loopback_host(s, 8U, close);
  }
  size_t colon = femu_ps_last_byte(s, 7U, a, 58U);
  if (colon == a) return femu_ps_loopback_host(s, 7U, a);
  if (femu_ps_has_byte(s, 7U, colon, 58U)) return false;
  return femu_ps_u16_text(s, colon + 1U, a) && femu_ps_loopback_host(s, 7U, colon);
}

/* Strict's plain-http push endpoint: `http://` (lower case), no whitespace, no fragment, no userinfo, and a loopback
 * host with an optional port. */
static inline bool femu_ps_push_local(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.local (reveal val_s) (SizeT.v $(n))))
{
  if (n <= 7U) return false;
  if (s[0] != 104U || s[1] != 116U || s[2] != 116U || s[3] != 112U || s[4] != 58U || s[5] != 47U || s[6] != 47U) {
    return false;
  }
  size_t a = femu_ps_find_byte(s, 7U, n, 47U);
  if (!femu_ps_local_clean(s, 7U, n, a)) return false;
  if (a == 7U || femu_ps_has_byte(s, 7U, a, 64U)) return false;
  return femu_ps_local_authority(s, a);
}

/* A push endpoint a push config may carry: an `http` URI, and under strict either `https` or a loopback `http` one. */
static inline bool femu_ps_push_endpoint_ok(_array const uint8_t *s, size_t n, bool strict)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (PsPbd.http_uri (reveal val_s) (SizeT.v $(n)) &&
    (not $(strict) || PsPbd.https (reveal val_s) (SizeT.v $(n)) || PsPbd.local (reveal val_s) (SizeT.v $(n))))))
{
  if (!femu_ps_push_http_uri(s, n)) return false;
  if (!strict || femu_ps_push_is_https(s, n)) return true;
  return femu_ps_push_local(s, n);
}

/* --- Ack ids --- */

/* The seed of a broker ack id `ack-` + optional `+` + hex digits, refused once a digit would push it past 64 bits. */
static inline bool femu_ps_ack_id_seed(_array const uint8_t *s, size_t n, _out uint64_t *seed)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (PsPbd.ack_seed (reveal val_s) (SizeT.v $(n)) >= 0)))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*seed) == PsPbd.ack_seed (reveal val_s) (SizeT.v $(n))))
{
  *seed = 0U;
  if (n < 4U || s[0] != 97U || s[1] != 99U || s[2] != 107U || s[3] != 45U) return false;
  size_t start = 4U;
  if (n > 4U && s[4] == 43U) start = 5U;
  if (start >= n) return false;
  uint64_t value = 0U;
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length && start == (n > 4 && s[4] == 43 ? 5 : 4))
    _invariant((_Bool)_inline_pulse(PsPbd.hexv (reveal val_s) (SizeT.v $(start)) (SizeT.v $(n)) 0 ==
                                    PsPbd.hexv (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) (UInt64.v $(value))))
    _decreases(n - i)
  {
    uint8_t b = s[i];
    uint64_t digit = 16U;
    if (b >= 48U && b <= 57U) {
      digit = (uint64_t)(b - 48U);
    } else if (b >= 97U && b <= 102U) {
      digit = (uint64_t)(b - 87U);
    } else if (b >= 65U && b <= 70U) {
      digit = (uint64_t)(b - 55U);
    }
    if (digit >= 16U || value >= 1152921504606846976ULL) return false;
    value = value * 16U + digit;
    i++;
  }
  *seed = value;
  return true;
}

#define FEMU_PS_B64URL(c) ((c >= 65 && c <= 90) ? c - 65 : ((c >= 97 && c <= 122) ? c - 71 : \
  ((c >= 48 && c <= 57) ? c + 4 : (c == 45 ? 62 : (c == 95 ? 63 : 255)))))

/* The value of a base64url character, or 255. */
static inline uint8_t femu_ps_b64url_digit(uint8_t c)
  _ensures(return == FEMU_PS_B64URL(c))
{
  if (c >= 65U && c <= 90U) return (uint8_t)(c - 65U);
  if (c >= 97U && c <= 122U) return (uint8_t)(c - 71U);
  if (c >= 48U && c <= 57U) return (uint8_t)(c + 4U);
  if (c == 45U) return 62U;
  if (c == 95U) return 63U;
  return 255U;
}

#define FEMU_PS_P64(i) (i == 0 ? 1 : i == 1 ? 64 : i == 2 ? 4096 : i == 3 ? 262144 : i == 4 ? 16777216 : \
  i == 5 ? 1073741824 : i == 6 ? 68719476736 : i == 7 ? 4398046511104 : i == 8 ? 281474976710656 : \
  i == 9 ? 18014398509481984 : 1152921504606846976)

/* The seed a wire ack id spells in its first eleven base64url characters (ten whole ones and the top four bits of the
 * eleventh); false when one of them is not base64url. */
static inline bool femu_ps_ack_wire_seed(_array const uint8_t *s, size_t n, _out uint64_t *seed)
  _requires(11 <= n && n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (PsPbd.wgo (reveal val_s) 0 0 >= 0)))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*seed) == PsPbd.wgo (reveal val_s) 0 0))
{
  (void)n;
  *seed = 0U;
  uint64_t value = 0U;
  size_t i = 0U;
  while (i < 11U)
    _invariant(i <= 11 && 11 <= n && n <= s._length && (i > 10 || value < FEMU_PS_P64(i)))
    _invariant((_Bool)_inline_pulse(PsPbd.wgo (reveal val_s) 0 0 == PsPbd.wgo (reveal val_s) (SizeT.v $(i)) (UInt64.v $(value))))
    _decreases(11 - i)
  {
    uint8_t d = femu_ps_b64url_digit(s[i]);
    if (d == 255U) return false;
    if (i < 10U) {
      value = value * 64U + (uint64_t)d;
    } else {
      value = value * 16U + (uint64_t)(d / 4U);
    }
    i++;
  }
  *seed = value;
  return true;
}

/* --- Requests and responses --- */

/* `labels` or a `labels.` path, the only paths UpdateSnapshot takes. */
static inline bool femu_ps_labels_path(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (SizeT.v $(n) >= 6 && PsPbd.labels (reveal val_s) &&
                                               (SizeT.v $(n) = 6 || PsPbd.at (reveal val_s) 6 = 46))))
{
  if (n < 6U) return false;
  if (s[0] != 108U || s[1] != 97U || s[2] != 98U || s[3] != 101U || s[4] != 108U || s[5] != 115U) return false;
  return n == 6U || s[6] == 46U;
}

/* A dead-letter policy's `max_delivery_attempts`: negative is refused (false), 0 takes `minimum`, and a positive one
 * is kept in 32 bits. */
static inline bool femu_ps_dead_letter_attempts(int64_t attempts, uint32_t minimum, _out uint32_t *value)
  _ensures(return == (attempts >= 0))
  _ensures(attempts == 0 ==> *value == minimum)
  _ensures(attempts > 0 ==> (_specint)*value == (_specint)attempts % 4294967296)
  _ensures(attempts < 0 ==> *value == 0)
{
  *value = 0U;
  if (attempts < 0) return false;
  if (attempts == 0) {
    *value = minimum;
    return true;
  }
  *value = (uint32_t)((uint64_t)attempts % 4294967296ULL);
  return true;
}

/* A count or seconds kept in 32 bits: a value below `1` becomes 0 (`floor` 1 is `max > 0`, `floor` 0 is `value < 0`
 * clamped to 0). */
static inline uint32_t femu_ps_nonnegative_u32(int64_t value)
  _ensures(value <= 0 ==> return == 0)
  _ensures(value > 0 ==> (_specint)return == (_specint)value % 4294967296)
{
  if (value <= 0) return 0U;
  return (uint32_t)((uint64_t)value % 4294967296ULL);
}

/* How a strict Pull request is admitted: 0 it is, 1 the subscription is a push one (FAILED_PRECONDITION), 2 the count
 * is not positive (INVALID_ARGUMENT). The emulator admits every request here. */
static inline uint32_t femu_ps_pull_admission(bool strict, bool has_push_endpoint, int64_t max_messages)
  _ensures(return == (!strict ? 0 : (has_push_endpoint ? 1 : (max_messages <= 0 ? 2 : 0))))
{
  if (!strict) return 0U;
  if (has_push_endpoint) return 1U;
  return max_messages <= 0 ? 2U : 0U;
}

/* The ack deadline a ModifyAckDeadline takes: strict 0 to 600, the emulator any non-negative one. */
static inline bool femu_ps_modify_deadline_ok(bool strict, int64_t seconds)
  _ensures(return == (strict ? (seconds >= 0 && seconds <= 600) : seconds >= 0))
{
  if (strict) return seconds >= 0 && seconds <= 600;
  return seconds >= 0;
}

/* What an ack id of a request becomes: 0 kept as sent, 1 the broker id it decodes to, 2 refused (strict admission
 * needs every id issued here). */
static inline uint32_t femu_ps_ack_id_action(bool strict, bool required, bool decoded)
  _ensures(return == (!strict ? 0 : (decoded ? 1 : (required ? 2 : 0))))
{
  if (!strict) return 0U;
  if (decoded) return 1U;
  return required ? 2U : 0U;
}

/* The pairs of a StreamingPull frame's ids and deadlines: the shorter list. */
static inline uint32_t femu_ps_frame_pairs(uint32_t ids, uint32_t deadlines)
  _ensures(return == (ids < deadlines ? ids : deadlines))
{
  return ids < deadlines ? ids : deadlines;
}

/* A 32-bit count reported in an `int32` field: past INT32_MAX it is `fallback`. */
static inline int64_t femu_ps_int32_or(uint32_t value, int64_t fallback)
  _ensures(value > 2147483647 ==> return == fallback)
  _ensures(value <= 2147483647 ==> return == value)
{
  if (value > 2147483647U) return fallback;
  return (int64_t)value;
}

/* Strict's resolved retention when none is set: the expiration TTL when there is one shorter than seven days (`cmp`
 * is the TTL's order against the week). */
static inline bool femu_ps_retention_takes_ttl(bool has_policy, bool has_ttl, int32_t cmp)
  _ensures(return == (has_policy && has_ttl && cmp < 0))
{
  return has_policy && has_ttl && cmp < 0;
}

/* Strict unary admission needs at least one ack id. */
static inline bool femu_ps_ack_ids_missing(bool required, uint32_t count)
  _ensures(return == (required && count == 0))
{
  return required && count == 0U;
}

/* A positive limit, or 0 (no limit). */
static inline uint64_t femu_ps_positive_u64(int64_t value)
  _ensures(value <= 0 ==> return == 0)
  _ensures(value > 0 ==> return == value)
{
  if (value <= 0) return 0U;
  return (uint64_t)value;
}

/* A Seek's target: 0 a time, 1 a snapshot, 2 none (refused). */
static inline uint32_t femu_ps_seek_target(bool has_time, bool has_snapshot)
  _ensures(return == (has_time ? 0 : (has_snapshot ? 1 : 2)))
{
  if (has_time) return 0U;
  return has_snapshot ? 1U : 2U;
}

/* A protobuf `bool` field's value. */
static inline int64_t femu_ps_flag_value(bool flag)
  _ensures(return == (flag ? 1 : 0))
{
  return flag ? 1 : 0;
}

/* A subscription keeps its filter text unless the filter parses to nothing (whitespace only). */
static inline bool femu_ps_filter_kept(size_t parsed_len)
  _ensures(return == (parsed_len != 0))
{
  return parsed_len != 0U;
}

/* An update mask without paths, which is judged as the single empty path (subscriber.rs:133). */
static inline bool femu_ps_mask_is_empty(uint32_t paths)
  _ensures(return == (paths == 0))
{
  return paths == 0U;
}

/* A 64-bit left rotation by 0..63 bits (the right shift count is taken mod 64, so a zero count gives v | v). */
static inline uint64_t femu_ps_rotl64(uint64_t v, uint32_t n)
  _requires(n < 64)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.rotl $(v) (UInt32.v $(n))))
{
  return (v << n) | (v >> ((64U - n) % 64U));
}

/* Byte `index` of an ack id's 147-byte payload: the seed big-endian in bytes 0..7, then each byte k taken from the seed
 * rotated by k and mixed with k times the golden-ratio constant. The REST form (`compact`) flips the top bit of byte 8,
 * so a truncated gRPC id is never a valid REST id. */
static inline uint8_t femu_ps_ack_payload_byte(uint64_t seed, uint32_t index, bool compact)
  _requires(index < 147)
  _ensures((_Bool)_inline_pulse($(return) == PsPbd.ack_byte $(seed) $(index) $(compact)))
{
  if (index < 8U) return (uint8_t)(seed >> (56U - 8U * index));
  uint32_t k = index - 8U;
  uint64_t r = femu_ps_rotl64(seed, k % 64U);
  uint64_t flip = (compact && k == 0U) ? 128ULL : 0ULL;
  uint64_t mixed = (r ^ ((uint64_t)k * 0x9e3779b97f4a7c15ULL)) ^ flip;
  return (uint8_t)(mixed >> (8U * (k % 8U)));
}

#endif
