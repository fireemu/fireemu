#ifndef FEMU_FN_CORE_RULES_H
#define FEMU_FN_CORE_RULES_H
/* Decisions of the Cloud Functions core over scalars and bytes, proved with C-with-PAL (scripts/verify-pal.sh): byte
 * classes and keyword comparison of the trigger patterns, dotenv files and schedules (femu_functions.c), decimal and
 * quote scans, calendar arithmetic, the TZif header and transition search, bit masks of cron schedules, saturating
 * times and deadlines, worker log UTF-8 repair (femu_functions_worker_logs.c), ring indices
 * (femu_functions_ui_history.c) and the runtime and version texts of the discovery (femu_functions_discovery.c,
 * femu_functions_python.c). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Event states matching `FemuFunctionsSpec.fst` & `FunctionsOutboxLifecycle.tla`: */
typedef enum {
  FEMU_FN_EV_PENDING = 0,
  FEMU_FN_EV_LEASED = 1,
  FEMU_FN_EV_RUNNING = 2,
  FEMU_FN_EV_RETRY_WAITING = 3,
  FEMU_FN_EV_SUCCEEDED = 4,
  FEMU_FN_EV_DEAD_LETTERED = 5,
  FEMU_FN_EV_CANCELLED = 6,
  FEMU_FN_EV_DISCARDED_STALE_EPOCH = 7
} femu_fn_event_state_t;
#include "femu_svc_decimal.h"
#include "femu_fn_core_ident.h"

_include_pulse(FnCore,
  module S = FStar.Seq
  let at (s: S.seq FStar.UInt8.t) (i: int) : int = if 0 <= i && i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let rec close (s: S.seq FStar.UInt8.t) (i n: nat) (q: int) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n then n else if at s i = 92 then close s (i + 2) n q else if at s i = q then i else close s (i + 1) n q
  let ws (a b c: int) : int =
    if a = 32 || (9 <= a && a <= 13) then 1
    else if a = 194 && b = 160 then 2
    else if a = 225 && b = 154 && c = 128 then 3
    else if a = 226 && b = 128 && ((128 <= c && c <= 138) || c = 168 || c = 169 || c = 175) then 3
    else if a = 226 && b = 129 && c = 159 then 3
    else if a = 227 && b = 128 && c = 128 then 3
    else 0
  let dwidth (s: S.seq FStar.UInt8.t) (i n: nat) : nat =
    if i >= n then 0
    else if n - i >= 3 && at s i = 239 && at s (i + 1) = 187 && at s (i + 2) = 191 then 3
    else (let w = ws (at s i) (if n - i >= 2 then at s (i + 1) else 0) (if n - i >= 3 then at s (i + 2) else 0) in
          if w > n - i then 0 else w)
  let rec dskip (s: S.seq FStar.UInt8.t) (i n: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    let w = dwidth s i n in if w = 0 then i else dskip s (i + w) n
  let bit (m: int) (k: int) : int = if k < 0 then 0 else (m / pow2 k) % 2
  let rec dend (s: S.seq FStar.UInt8.t) (i n: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && 48 <= at s i && at s i <= 57 then dend s (i + 1) n else i
  let plus (s: S.seq FStar.UInt8.t) (n i: nat) : nat = if i < n && at s i = 43 then i + 1 else i
  let part_ok (s: S.seq FStar.UInt8.t) (n a: nat) =
    a < n && 48 <= at s a && at s a <= 57 && FemuSvcDecimal.value s a (dend s a n) <= 4294967295
  let version (s: S.seq FStar.UInt8.t) (n: nat) =
    let a0 = plus s n 0 in let e0 = dend s a0 n in
    part_ok s n a0 && e0 < n && at s e0 = 46 &&
    (let a1 = plus s n (e0 + 1) in let e1 = dend s a1 n in
     part_ok s n a1 && e1 < n && at s e1 = 46 &&
     (let a2 = plus s n (e1 + 1) in let e2 = dend s a2 n in
      part_ok s n a2 && (e2 = n || at s e2 = 45 || at s e2 = 46)))
  let backoff (mn mx: int) (d f: nat) : int =
    if mn = 0 then 0 else if d >= 64 || mn * pow2 d > mx then mx
    else (if mn * pow2 d * (f - d + 1) <= mx then mn * pow2 d * (f - d + 1) else mx)
  let cdays (y m d: int) : int =
    let yr = (if m <= 2 then y - 1 else y) in let yoe = yr % 400 in let mp = (if m > 2 then m - 3 else m + 9) in
    (yr / 400) * 146097 + (yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + d - 1) - 719468
  let next_multiple (a s: int) : int = if s > 0 then (a / s + 1) * s else 0
  let floor_is (a q s: int) : Lemma (requires s > 0 /\ q * s <= a /\ a < q * s + s) (ensures next_multiple a s == q * s + s) =
    FStar.Math.Lemmas.small_div (a - q * s) s; FStar.Math.Lemmas.lemma_div_plus (a - q * s) q s;
    FStar.Math.Lemmas.distributivity_add_left q 1 s
  let leap (y: int) : int = if y % 4 = 0 && (y % 100 <> 0 || y % 400 = 0) then 1 else 0
  let trans_day (kind month week dow day y dim: int) : int =
    if kind = 1 then
      (let first = cdays y month 1 in let d = 1 + (dow + 7 - (first + 4) % 7) % 7 + (week - 1) * 7 in
       first + (if d <= dim then d else d - 7) - 1)
    else if kind = 2 then cdays y 1 1 + day - 1 + (if day > 59 then leap y else 0)
    else cdays y 1 1 + day
  let stream (h: FStar.UInt64.t) : FStar.UInt64.t =
    let a = FStar.UInt64.mul_mod (FStar.UInt64.logxor h (FStar.UInt64.shift_right h 30ul)) 13787848793156543929uL in
    let b = FStar.UInt64.mul_mod (FStar.UInt64.logxor a (FStar.UInt64.shift_right a 27ul)) 10723151780598845931uL in
    FStar.UInt64.logxor b (FStar.UInt64.shift_right b 31ul)
  let ten (d: int) : int =
    if d = 1 then 10 else if d = 2 then 100 else if d = 3 then 1000 else if d = 4 then 10000 else if d = 5 then 100000
    else if d = 6 then 1000000 else if d = 7 then 10000000 else if d = 8 then 100000000 else 1000000000
  let bit_split (m k j: nat) : Lemma (requires m < pow2 k) (ensures bit (m + pow2 k) j == (if j = k then 1 else bit m j)) =
    if j < k then begin
      FStar.Math.Lemmas.pow2_plus (k - j) j; FStar.Math.Lemmas.lemma_div_plus m (pow2 (k - j)) (pow2 j);
      FStar.Math.Lemmas.pow2_plus (k - j - 1) 1; FStar.Math.Lemmas.lemma_mod_plus (m / pow2 j) (pow2 (k - j - 1)) 2 end
    else if j = k then (FStar.Math.Lemmas.small_div m (pow2 k); FStar.Math.Lemmas.lemma_div_plus m 1 (pow2 k))
    else (FStar.Math.Lemmas.pow2_le_compat j (k + 1); FStar.Math.Lemmas.pow2_double_sum k;
          FStar.Math.Lemmas.small_div (m + pow2 k) (pow2 j); FStar.Math.Lemmas.small_div m (pow2 j))
  let set_bit (m k: nat) : Lemma (requires m < pow2 k)
                                 (ensures m + pow2 k < pow2 (k + 1) /\ (forall (j: int). 0 <= j ==> bit (m + pow2 k) j == (if j = k then 1 else bit m j))) =
    FStar.Math.Lemmas.pow2_double_sum k;
    introduce forall (j: int). 0 <= j ==> bit (m + pow2 k) j == (if j = k then 1 else bit m j)
    with introduce _ ==> _ with bit_split m k j
  let cron_at (lo step j: int) = lo <= j && step > 0 && (j - lo) % step = 0
  let rec cron (lo step: int) (k: nat) : Tot nat (decreases k) =
    if k = 0 then 0 else cron lo step (k - 1) + (if cron_at lo step (k - 1) then pow2 (k - 1) else 0)
  let rec cron_bit (lo step: int) (k j: nat) : Lemma (ensures cron lo step k < pow2 k
      /\ bit (cron lo step k) j == (if j < k && cron_at lo step j then 1 else 0)) (decreases k) =
    if k = 0 then FStar.Math.Lemmas.small_div 0 (pow2 j)
    else begin
      cron_bit lo step (k - 1) j; FStar.Math.Lemmas.pow2_double_sum (k - 1);
      if cron_at lo step (k - 1) then bit_split (cron lo step (k - 1)) (k - 1) j end
  let cron_bits (lo step: int) (k: nat) : Lemma (ensures cron lo step k < pow2 k
      /\ (forall (j: int). 0 <= j ==> bit (cron lo step k) j == (if j < k && cron_at lo step j then 1 else 0))) =
    cron_bit lo step k 0;
    introduce forall (j: int). 0 <= j ==> bit (cron lo step k) j == (if j < k && cron_at lo step j then 1 else 0)
    with introduce _ ==> _ with cron_bit lo step k j
  let cron_step (lo step: int) (k: nat) : Lemma (requires k < 63)
      (ensures cron lo step k < pow2 k /\ pow2 (k + 1) == pow2 k * 2 /\ pow2 (k + 1) <= pow2 63
               /\ cron lo step (k + 1) == cron lo step k + (if cron_at lo step k then pow2 k else 0)) =
    cron_bits lo step k; FStar.Math.Lemmas.pow2_double_mult k; FStar.Math.Lemmas.pow2_le_compat 63 (k + 1)
  let cron_is (lo: nat) (step: pos) (hi: nat) (x: int) : Lemma (requires x == cron lo step (hi + 1))
      (ensures forall (j: int). 0 <= j /\ j < 64 ==> (bit x j == 1 <==> lo <= j /\ j <= hi /\ 0 < step /\ (j - lo) % step == 0)) =
    introduce forall (j: int). 0 <= j /\ j < 64 ==> (bit x j == 1 <==> lo <= j /\ j <= hi /\ 0 < step /\ (j - lo) % step == 0)
    with introduce _ ==> _ with cron_bit lo step (hi + 1) j
  let in_era (era yoe: int) : Lemma (requires 0 <= yoe /\ yoe < 400)
                                    (ensures (yoe + era * 400) / 400 == era /\ (yoe + era * 400) % 400 == yoe) =
    FStar.Math.Lemmas.lemma_div_plus yoe era 400; FStar.Math.Lemmas.lemma_mod_plus yoe era 400
  let mday (m d: int) : int = (153 * (if m > 2 then m - 3 else m + 9) + 2) / 5 + d - 1
  let of_era (era yoe y m d: int) : Lemma (requires 0 <= yoe /\ yoe < 400 /\ (if m <= 2 then y - 1 else y) == yoe + era * 400)
                                          (ensures cdays y m d == era * 146097 + (yoe * 365 + yoe / 4 - yoe / 100 + mday m d) - 719468) =
    in_era era yoe
  let in_century (c q r: int) : Lemma (requires 0 <= c /\ c <= 3 /\ 0 <= q /\ q <= 24 /\ 0 <= r /\ r <= 3)
                                      (ensures (100 * c + 4 * q + r) / 100 == c /\ (100 * c + 4 * q + r) / 4 == 25 * c + q) = ()
  let in_year (doy: int) : Lemma (requires 0 <= doy /\ doy <= 365)
                                 (ensures (let mp = (5 * doy + 2) / 153 in let d = doy - (153 * mp + 2) / 5 + 1 in
                                           0 <= mp /\ mp <= 11 /\ 1 <= d /\ d <= 31)) = ()
  let rec retry (cur mx: int) (s steps d: nat) : Tot int (decreases (if s < steps then steps - s else 0)) =
    if s >= steps || cur >= mx then cur
    else (let next = (if s < d then cur * 2 else cur + 2000) in
          retry (if next > mx then mx else next) mx (s + 1) steps d)
  let rec dmax (s: S.seq FStar.UInt8.t) (i n k: nat) : Tot nat (decreases k) =
    if k > 0 && i < n && 48 <= at s i && at s i <= 57 then dmax s (i + 1) n (k - 1) else i
  let two (s: S.seq FStar.UInt8.t) (i n: nat) =
    i + 2 <= n && 48 <= at s i && at s i <= 53 && 48 <= at s (i + 1) && at s (i + 1) <= 57
  let num2 (s: S.seq FStar.UInt8.t) (i: nat) : int = (at s i - 48) * 10 + (at s (i + 1) - 48)
  let tail (s: S.seq FStar.UInt8.t) (e n: nat) : nat & int =
    if not (e < n && at s e = 58) then (e, 0)
    else if not (two s (e + 1) n) then (0, 0)
    else if not (e + 3 < n && at s (e + 3) = 58) then (e + 3, num2 s (e + 1) * 60)
    else if not (two s (e + 4) n) then (0, 0)
    else (e + 6, num2 s (e + 1) * 60 + num2 s (e + 4))
  let hms (s: S.seq FStar.UInt8.t) (i n mx: nat) : nat & int =
    let a = (if i < n && (at s i = 43 || at s i = 45) then i + 1 else i) in
    let e = dmax s a n 4 in
    let h = FemuSvcDecimal.value s a e in
    if e = a || h > mx then (0, 0)
    else let r = tail s e n in
    if fst r = 0 then (0, 0)
    else (fst r, (if at s i = 45 then 0 - (h * 3600 + snd r) else h * 3600 + snd r))
  let rec fnv (s: S.seq FStar.UInt8.t) (i: nat) (h: FStar.UInt64.t) : Tot FStar.UInt64.t (decreases i) =
    if i = 0 || i > S.length s then h
    else FStar.UInt64.mul_mod (FStar.UInt64.logxor (fnv s (i - 1) h) (FStar.Int.Cast.uint8_to_uint64 (S.index s (i - 1)))) 1099511628211uL
  let twice (mn: int) (k: nat) : Lemma (mn * pow2 (k + 1) == (mn * pow2 k) * 2) =
    assert_norm (pow2 (k + 1) == 2 * pow2 k); FStar.Math.Lemmas.paren_mul_right mn (pow2 k) 2
  let above (mn mx: int) (d: nat) : Lemma (requires mn > mx /\ mn > 0) (ensures mn * pow2 d > mx) =
    FStar.Math.Lemmas.pow2_le_compat d 0; FStar.Math.Lemmas.lemma_mult_le_left mn 1 (pow2 d)
  let past (mn mx: int) (k d: nat) : Lemma (requires mn > 0 /\ mx >= 0 /\ k + 1 <= d /\ mn * pow2 k > mx / 2)
                                        (ensures mn * pow2 d > mx) =
    twice mn k; FStar.Math.Lemmas.pow2_le_compat d (k + 1); FStar.Math.Lemmas.lemma_mult_le_left mn (pow2 (k + 1)) (pow2 d)
  let fits (step mx f: int) : Lemma (requires f >= 1 /\ step >= 0 /\ mx >= 0) (ensures (step <= mx / f) == (step * f <= mx)) =
    FStar.Math.Lemmas.lemma_div_mod mx f; FStar.Math.Lemmas.lemma_mod_lt mx f;
    if step <= mx / f then FStar.Math.Lemmas.lemma_mult_le_right f step (mx / f)
    else FStar.Math.Lemmas.lemma_mult_le_right f (mx / f + 1) step
)

/* --- Byte classes (femu_functions.c) --- */

#define FEMU_FN_DOTENV_WS(c) (c == 32 || c == 9 || c == 10 || c == 13 || c == 11 || c == 12)
#define FEMU_FN_LOWER(c) (c >= 65 && c <= 90 ? c + 32 : c)

/* ASCII white space as Rust's `char::is_ascii_whitespace` plus vertical tab: space, tab, LF, CR, VT, FF. */
static inline bool femu_fn_dotenv_ws_byte(uint8_t c)
  _ensures(return == FEMU_FN_DOTENV_WS(c))
{
  return c == 32U || c == 9U || c == 10U || c == 13U || c == 11U || c == 12U;
}

/* A byte of a dotenv key: an ASCII letter, digit, `_`, `.` or `/`. */
static inline bool femu_fn_dotenv_key_byte(uint8_t c)
  _ensures(return == (FEMU_FN_IDENT(c) || c == 46 || c == 47))
{
  return (c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 95U || c == 46U ||
         c == 47U;
}

/* Whether `a[0..a_len)` spells the lower-case keyword `b[0..b_len)` ignoring the case of ASCII letters in `a`. */
static inline bool femu_fn_ascii_ieq(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len <= a._length && b_len <= b._length)
  _ensures(return == (a_len == b_len && _forall(size_t k, k < a_len ==> FEMU_FN_LOWER(a[k]) == b[k])))
{
  if (a_len != b_len) return false;
  size_t i = 0U;
  while (i < a_len)
    _invariant(i <= a_len && a_len == b_len && a_len <= a._length && b_len <= b._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_FN_LOWER(a[k]) == b[k]))
    _decreases(a_len - i)
  {
    uint8_t ca = a[i];
    uint8_t lower = ca >= 65U && ca <= 90U ? (uint8_t)(ca + 32U) : ca;
    if (lower != b[i]) return false;
    i++;
  }
  return true;
}

/* The decimal number of one to nine digits `s[0..len)`; false (and `*value` 0) for an empty or longer text or any
 * other byte. */
static inline bool femu_fn_digits_u32(_array const uint8_t *s, size_t len, _out uint32_t *value)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && len <= 9 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
                      FEMU_SVC_DECIMAL(s, 0, len) <= 999999999))
  _ensures((_specint)*value == (return ? FEMU_SVC_DECIMAL(s, 0, len) : 0))
{
  *value = 0U;
  if (len == 0U || len > 9U) return false;
  uint64_t number = 0U;
  if (!femu_svc_decimal_bounded(s, 0U, len, 999999999U, &number)) return false;
  *value = (uint32_t)number;
  return true;
}

/* The position of the quote `q` closing a dotenv value in `s[0..len)`, where a backslash hides the byte after it; `len`
 * when there is none. */
static inline size_t femu_fn_quote_end(_array const uint8_t *s, size_t len, uint8_t q)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCore.close (reveal val_s) 0 (SizeT.v $(len)) (FStar.UInt8.v $(q))))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant((_Bool)_inline_pulse(FnCore.close (reveal val_s) 0 (SizeT.v $(len)) (FStar.UInt8.v $(q)) ==
                                    FnCore.close (reveal val_s) (SizeT.v $(i)) (SizeT.v $(len)) (FStar.UInt8.v $(q))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c == 92U) {
      i = len - i >= 2U ? i + 2U : len;
    } else {
      if (c == q) return i;
      i++;
    }
  }
  return len;
}

/* --- Calendar and clock arithmetic (femu_functions.c, cron.rs and zone.rs) --- */

/* Floor division by a positive `b`: the `q` with `q * b <= a < q * b + b`. */
static inline int64_t femu_fn_div_euclid(int64_t a, int64_t b)
  _requires(b > 0)
  _ensures((_specint)return * b <= a && a < (_specint)return * b + b)
{
  int64_t q = a / b;
  int64_t r = a % b;
  if (r < 0) return q - 1;
  return q;
}

/* The remainder of the floor division by a positive `b`: in `[0, b)` and `a` minus a multiple of `b`. */
static inline int64_t femu_fn_rem_euclid(int64_t a, int64_t b)
  _requires(b > 0)
  _ensures(return >= 0 && return < b)
  _ensures(return == a % b || (_specint)return - b == a % b)
{
  int64_t r = a % b;
  if (r < 0) return r + b;
  return r;
}

/* The proleptic Gregorian leap year rule. */
static inline bool femu_fn_leap_year(int64_t y)
  _ensures(return == (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)))
{
  if (y % 4 != 0) return false;
  if (y % 100 != 0) return true;
  return y % 400 == 0;
}

/* The days of month `m` (1 to 12) of year `y`; 30 for any other `m`. */
static inline uint32_t femu_fn_days_in_month(int64_t y, uint32_t m)
  _ensures(return == ((m == 1 || m == 3 || m == 5 || m == 7 || m == 8 || m == 10 || m == 12) ? 31 :
                      (m == 2 ? ((y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 29 : 28) : 30)))
{
  if (m == 2U) return femu_fn_leap_year(y) ? 29U : 28U;
  if (m == 1U || m == 3U || m == 5U || m == 7U || m == 8U || m == 10U || m == 12U) return 31U;
  return 30U;
}

/* `a + b` clamped to the int64 range. */
static inline int64_t femu_fn_sat_add(int64_t a, int64_t b)
  _ensures((_specint)a + b > 9223372036854775807 ==> return == 9223372036854775807)
  _ensures((_specint)a + b < -9223372036854775808 ==> return == -9223372036854775808)
  _ensures(((_specint)a + b >= -9223372036854775808 && (_specint)a + b <= 9223372036854775807) ==> return == (_specint)a + b)
{
  if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
  if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
  return a + b;
}

/* `base + offset`, or 2^64 - 1 when that passes it. */
static inline uint64_t femu_fn_saturating_time(uint64_t base, uint64_t offset)
  _ensures((_specint)base + offset <= 18446744073709551615ULL ==> return == (_specint)base + offset)
  _ensures((_specint)base + offset > 18446744073709551615ULL ==> return == 18446744073709551615ULL)
{
  return 18446744073709551615ULL - base >= offset ? base + offset : 18446744073709551615ULL;
}

/* --- Bit masks of cron schedules (femu_functions.c) --- */

/* Bit `k` of `m` read as a number. */
#define FEMU_FN_BIT(m, k) ((_specint)_inline_pulse(FnCore.bit (UInt64.v $(m)) (UInt32.v $(k))) == 1)
#define FEMU_FN_BIT_AT(m, j) ((_specint)_inline_pulse(FnCore.bit (UInt64.v $(m)) $(j)) == 1)

/* Whether bit `k` of `mask` is set. */
static inline bool femu_fn_bit_set(uint64_t mask, uint32_t k)
  _requires(k < 64)
  _ensures(return == FEMU_FN_BIT(mask, k))
{
  _ghost_stmt(FStar.UInt.shift_right_value_lemma #64 (UInt64.v $(mask)) (UInt32.v $(k)));
  return (mask >> k) % 2U == 1U;
}

/* The lowest set bit of `mask` at `from` or above: true with `*bit` at it, or false (and `*bit` 0) when there is
 * none. */
static inline bool femu_fn_bit_next(uint64_t mask, uint32_t from, _out uint32_t *bit)
  _ensures(return ==> (from <= *bit && *bit < 64 && FEMU_FN_BIT(mask, *bit)))
  _ensures(return ==> _forall(_specint j, (from <= j && j < *bit) ==> !FEMU_FN_BIT_AT(mask, j)))
  _ensures(!return ==> (*bit == 0 && _forall(_specint j, (from <= j && j < 64) ==> !FEMU_FN_BIT_AT(mask, j))))
{
  *bit = 0U;
  uint32_t k = from;
  while (k < 64U)
    _invariant(from <= k && *bit == 0)
    _invariant(_forall(_specint j, (from <= j && j < k) ==> !FEMU_FN_BIT_AT(mask, j)))
    _decreases(64 - k)
  {
    if (femu_fn_bit_set(mask, k)) {
      *bit = k;
      return true;
    }
    k++;
  }
  return false;
}

/* Whether a day passes the day-of-month and weekday masks of a schedule. A Groc ordinal-weekday schedule needs the
 * weekday and the week of the month (`(day - 1) / 7 + 1`); a cron schedule needs the restricted fields, either one
 * when both are restricted, and passes every day when neither is. */
static inline bool femu_fn_day_matches(bool groc, uint32_t day, uint32_t weekday, uint64_t dom_mask, uint64_t dow_mask,
                                       uint64_t ord_mask, bool dom_restricted, bool dow_restricted)
  _requires(day >= 1 && day <= 31 && weekday < 7)
  _ensures(groc ==> return == (FEMU_FN_BIT(dow_mask, weekday) &&
                               (_specint)_inline_pulse(FnCore.bit (UInt64.v $(ord_mask)) ((UInt32.v $(day) - 1) / 7 + 1)) == 1))
  _ensures(!groc ==> return == ((dom_restricted && dow_restricted) ? (FEMU_FN_BIT(dom_mask, day) || FEMU_FN_BIT(dow_mask, weekday)) :
                                dom_restricted ? FEMU_FN_BIT(dom_mask, day) :
                                dow_restricted ? FEMU_FN_BIT(dow_mask, weekday) : true))
{
  if (groc) {
    uint32_t nth = (day - 1U) / 7U + 1U;
    bool weekday_set = femu_fn_bit_set(dow_mask, weekday);
    bool nth_set = femu_fn_bit_set(ord_mask, nth);
    return weekday_set && nth_set;
  }
  bool dom = femu_fn_bit_set(dom_mask, day);
  bool dow = femu_fn_bit_set(dow_mask, weekday);
  if (dom_restricted && dow_restricted) return dom || dow;
  if (dom_restricted) return dom;
  if (dow_restricted) return dow;
  return true;
}

/* --- TZif files (RFC 8536) and POSIX TZ rules (femu_functions.c) --- */

#define FEMU_FN_BE32(p, at) ((_specint)p[at] * 16777216 + (_specint)p[at + 1] * 65536 + (_specint)p[at + 2] * 256 + (_specint)p[at + 3])

/* The big-endian unsigned 32-bit number at `p[at..at + 4)`. */
static inline uint32_t femu_fn_be32(_array const uint8_t *p, size_t at)
  _requires(at <= p._length && p._length - at >= 4)
  _ensures(return == FEMU_FN_BE32(p, at))
{
  return (uint32_t)p[at] * 16777216U + (uint32_t)p[at + 1U] * 65536U + (uint32_t)p[at + 2U] * 256U + (uint32_t)p[at + 3U];
}

/* The big-endian two's complement 32-bit number at `p[at..at + 4)`. */
static inline int32_t femu_fn_be32s(_array const uint8_t *p, size_t at)
  _requires(at <= p._length && p._length - at >= 4)
  _ensures(return == (FEMU_FN_BE32(p, at) >= 2147483648 ? FEMU_FN_BE32(p, at) - 4294967296 : FEMU_FN_BE32(p, at)))
{
  uint32_t u = femu_fn_be32(p, at);
  if (u >= 2147483648U) return (int32_t)(u - 2147483648U) - 2147483647 - 1;
  return (int32_t)u;
}

/* The big-endian two's complement 64-bit number at `p[at..at + 8)`. */
static inline int64_t femu_fn_be64s(_array const uint8_t *p, size_t at)
  _requires(at <= p._length && p._length - at >= 8)
  _ensures(return == (FEMU_FN_BE32(p, at) * 4294967296 + FEMU_FN_BE32(p, at + 4) >= 9223372036854775808 ?
                      FEMU_FN_BE32(p, at) * 4294967296 + FEMU_FN_BE32(p, at + 4) - 18446744073709551616 :
                      FEMU_FN_BE32(p, at) * 4294967296 + FEMU_FN_BE32(p, at + 4)))
{
  uint64_t u = (uint64_t)femu_fn_be32(p, at) * 4294967296ULL + (uint64_t)femu_fn_be32(p, at + 4U);
  if (u >= 9223372036854775808ULL) return (int64_t)(u - 9223372036854775808ULL) - 9223372036854775807LL - 1;
  return (int64_t)u;
}

/* The counts of a TZif header that the loader takes: 1 to 512 types, at most 8192 transitions, 16384 abbreviation
 * bytes and 512 leap seconds, and no more standard/wall or UT/local indicators than types. */
static inline bool femu_fn_tzif_counts_ok(uint32_t typecnt, uint32_t timecnt, uint32_t charcnt, uint32_t leapcnt,
                                          uint32_t isstdcnt, uint32_t isutcnt)
  _ensures(return == (typecnt != 0 && typecnt <= 512 && timecnt <= 8192 && charcnt <= 16384 && leapcnt <= 512 &&
                      isstdcnt <= typecnt && isutcnt <= typecnt))
{
  if (typecnt == 0U || typecnt > 512U || timecnt > 8192U || charcnt > 16384U) return false;
  return leapcnt <= 512U && isstdcnt <= typecnt && isutcnt <= typecnt;
}

/* The bytes of a TZif data block after its header: transition times of 4 bytes (8 in version 2 and later) and their
 * type indices, 6-byte type records, abbreviations, leap records of 8 bytes (12) and the indicators. */
static inline uint64_t femu_fn_tzif_block(uint32_t typecnt, uint32_t timecnt, uint32_t charcnt, uint32_t leapcnt,
                                          uint32_t isstdcnt, uint32_t isutcnt, bool wide)
  _requires(typecnt <= 512 && timecnt <= 8192 && charcnt <= 16384 && leapcnt <= 512 && isstdcnt <= typecnt &&
            isutcnt <= typecnt)
  _ensures(return == (_specint)timecnt * (wide ? 9 : 5) + (_specint)typecnt * 6 + charcnt +
                     (_specint)leapcnt * (wide ? 12 : 8) + isstdcnt + isutcnt)
{
  uint64_t time_size = wide ? 9U : 5U;
  uint64_t leap_size = wide ? 12U : 8U;
  return (uint64_t)timecnt * time_size + (uint64_t)typecnt * 6U + (uint64_t)charcnt + (uint64_t)leapcnt * leap_size +
         (uint64_t)isstdcnt + (uint64_t)isutcnt;
}

/* The last transition at or before `q` of `times[0..n)` found by bisection, for `times[0] <= q`: the transition is at or
 * before `q` and the next one (if any) after it, whether or not the table is sorted. */
static inline uint32_t femu_fn_tzif_index(_array const int64_t *times, uint32_t n, int64_t q)
  _requires(n >= 1 && n <= times._length && times[0] <= q)
  _ensures(return < n && times[return] <= q)
  _ensures(return + 1 == n || q < times[return + 1])
{
  uint32_t lo = 0U;
  uint32_t hi = n;
  while (lo + 1U < hi)
    _invariant(lo < hi && hi <= n && n <= times._length && times[lo] <= q)
    _invariant(hi == n || q < times[hi])
    _decreases(hi - lo)
  {
    uint32_t mid = lo + (hi - lo) / 2U;
    if (times[mid] <= q) {
      lo = mid;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/* `q` clamped to the instants jiff can represent (`[-377705023201, 253402207200]` seconds). */
static inline int64_t femu_fn_jiff_clamp(int64_t q)
  _ensures(return == (q < -377705023201 ? -377705023201 : (q > 253402207200 ? 253402207200 : q)))
{
  if (q < -377705023201LL) return -377705023201LL;
  if (q > 253402207200LL) return 253402207200LL;
  return q;
}

/* Whether `q` is in daylight saving time between the year's start and end transitions (a southern rule wraps). */
static inline bool femu_fn_in_dst(int64_t q, int64_t start, int64_t end)
  _ensures(return == (start < end ? (q >= start && q < end) : (q >= start || q < end)))
{
  if (start < end) return q >= start && q < end;
  return q >= start || q < end;
}

/* The day of the month of the `week`th (5 for the last) weekday `dow` of a month of `dim` days whose first day is the
 * weekday `first_weekday` (POSIX `Mm.w.d`). */
static inline uint32_t femu_fn_mwd_day(uint32_t dow, uint32_t week, uint32_t first_weekday, uint32_t dim)
  _requires(dow <= 6 && week >= 1 && week <= 5 && first_weekday <= 6 && dim >= 28 && dim <= 31)
  _ensures(return == (1 + (dow + 7 - first_weekday) % 7 + (week - 1) * 7 <= dim ?
                      1 + (dow + 7 - first_weekday) % 7 + (week - 1) * 7 : 1 + (dow + 7 - first_weekday) % 7 + (week - 2) * 7))
  _ensures(return >= 1 && return <= dim)
{
  uint32_t first = 1U + (dow + 7U - first_weekday) % 7U;
  uint32_t day = first + (week - 1U) * 7U;
  if (day > dim) day -= 7U;
  return day;
}

/* --- Texts of the task queue emulator and schedules (femu_functions.c) --- */

/* The end of `s[0..len)` without its trailing `s` bytes. */
static inline size_t femu_fn_trailing_s_end(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len && (return == 0 || s[return - 1] != 115))
  _ensures(_forall(size_t k, (return <= k && k < len) ==> s[k] == 115))
{
  size_t e = len;
  while (e > 0U)
    _invariant(e <= len && len <= s._length)
    _invariant(_forall(size_t k, (e <= k && k < len) ==> s[k] == 115))
    _decreases(e)
  {
    if (s[e - 1U] != 115U) return e;
    e--;
  }
  return 0U;
}

/* The seconds of a task emulator deadline `s[0..len)` (its trailing `s` bytes already cut): an optional `+` and the
 * decimal digits of a number below 2^64, or 60 for anything else. */
static inline uint64_t femu_fn_deadline_seconds(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((len >= 2 && s[0] == 43 && _forall(size_t j, (1 <= j && j < len) ==> FEMU_SVC_DIGIT(s[j])) &&
            FEMU_SVC_DECIMAL(s, 1, len) <= 18446744073709551615ULL) ==> return == FEMU_SVC_DECIMAL(s, 1, len))
  _ensures((len >= 1 && s[0] == 43 && !(len >= 2 && _forall(size_t j, (1 <= j && j < len) ==> FEMU_SVC_DIGIT(s[j])) &&
            FEMU_SVC_DECIMAL(s, 1, len) <= 18446744073709551615ULL)) ==> return == 60)
  _ensures((len >= 1 && s[0] != 43 && _forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
            FEMU_SVC_DECIMAL(s, 0, len) <= 18446744073709551615ULL) ==> return == FEMU_SVC_DECIMAL(s, 0, len))
  _ensures((len == 0 || (s[0] != 43 && !(_forall(size_t j, j < len ==> FEMU_SVC_DIGIT(s[j])) &&
            FEMU_SVC_DECIMAL(s, 0, len) <= 18446744073709551615ULL))) ==> return == 60)
{
  size_t start = 0U;
  if (len > 0U && s[0] == 43U) start = 1U;
  uint64_t seconds = 0U;
  if (!femu_svc_decimal_bounded(s, start, len, 18446744073709551615ULL, &seconds)) return 60U;
  return seconds;
}

#define FEMU_FN_TASK_ID_BYTE(c) ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95 || c == 45)

/* Whether `s[0..len)` is a strict Cloud Tasks task id: 1 to 500 ASCII letters, digits, `_` or `-`. */
static inline bool femu_fn_task_id_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && len <= 500 && _forall(size_t k, k < len ==> FEMU_FN_TASK_ID_BYTE(s[k]))))
{
  if (len == 0U || len > 500U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_FN_TASK_ID_BYTE(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!((c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 95U || c == 45U)) return false;
    i++;
  }
  return true;
}

#define FEMU_FN_D(c) (c >= 48 && c <= 57)

/* The `H:MM` or `HH:MM` time of a Groc schedule: true with the hour below 24 and minute below 60, else false (and both
 * outputs 0). */
static inline bool femu_fn_groc_time(_array const uint8_t *s, size_t len, _out uint32_t *hour, _out uint32_t *minute)
  _requires(len <= s._length)
  _ensures(return == ((len == 4 && s[1] == 58 && FEMU_FN_D(s[0]) && FEMU_FN_D(s[2]) && FEMU_FN_D(s[3]) &&
                       (_specint)s[2] * 10 + s[3] - 528 < 60) ||
                      (len == 5 && s[2] == 58 && FEMU_FN_D(s[0]) && FEMU_FN_D(s[1]) && FEMU_FN_D(s[3]) && FEMU_FN_D(s[4]) &&
                       (_specint)s[0] * 10 + s[1] - 528 < 24 && (_specint)s[3] * 10 + s[4] - 528 < 60)))
  _ensures((return && len == 4) ==> (*hour == s[0] - 48 && *minute == (_specint)s[2] * 10 + s[3] - 528))
  _ensures((return && len == 5) ==> (*hour == (_specint)s[0] * 10 + s[1] - 528 && *minute == (_specint)s[3] * 10 + s[4] - 528))
  _ensures(!return ==> (*hour == 0 && *minute == 0))
{
  *hour = 0U;
  *minute = 0U;
  if (len == 4U) {
    if (s[1] != 58U) return false;
    uint8_t h = s[0], m1 = s[2], m2 = s[3];
    if (h < 48U || h > 57U || m1 < 48U || m1 > 57U || m2 < 48U || m2 > 57U) return false;
    uint32_t m = (uint32_t)(m1 - 48U) * 10U + (uint32_t)(m2 - 48U);
    if (m >= 60U) return false;
    *hour = (uint32_t)(h - 48U);
    *minute = m;
    return true;
  }
  if (len != 5U || s[2] != 58U) return false;
  uint8_t h1 = s[0], h2 = s[1], n1 = s[3], n2 = s[4];
  if (h1 < 48U || h1 > 57U || h2 < 48U || h2 > 57U || n1 < 48U || n1 > 57U || n2 < 48U || n2 > 57U) return false;
  uint32_t hh = (uint32_t)(h1 - 48U) * 10U + (uint32_t)(h2 - 48U);
  uint32_t mm = (uint32_t)(n1 - 48U) * 10U + (uint32_t)(n2 - 48U);
  if (hh >= 24U || mm >= 60U) return false;
  *hour = hh;
  *minute = mm;
  return true;
}

/* The milliseconds of an App Engine interval `every n minutes` (1 to 1440) or `every n hours` (at least 1), or 0 when
 * `n` is out of that range. */
static inline uint64_t femu_fn_every_ms(uint32_t n, bool hours)
  _ensures(hours ==> return == (n >= 1 ? (_specint)n * 3600000 : 0))
  _ensures(!hours ==> return == ((n >= 1 && n <= 1440) ? (_specint)n * 60000 : 0))
{
  if (n == 0U) return 0U;
  if (hours) return (uint64_t)n * 3600000U;
  if (n > 1440U) return 0U;
  return (uint64_t)n * 60000U;
}

/* --- Worker logs and rings (femu_functions_worker_logs.c, femu_functions_ui_history.c) --- */

#define FEMU_FN_UTF8_MIN(l) (l == 224 ? 160 : (l == 240 ? 144 : 128))
#define FEMU_FN_UTF8_MAX(l) (l == 237 ? 159 : (l == 244 ? 143 : 191))

/* The bytes an ill-formed UTF-8 sequence at `b[0..len)` gives up as one replacement character, as Rust's
 * `from_utf8_lossy`: its lead and the continuation bytes that fit the lead (at most 3). */
static inline size_t femu_fn_bad_utf8_prefix(_array const uint8_t *b, size_t len)
  _requires(len >= 1 && len <= b._length)
  _ensures(return == ((b[0] < 194 || b[0] > 244 || len < 2) ? 1 :
                      ((b[1] < FEMU_FN_UTF8_MIN(b[0]) || b[1] > FEMU_FN_UTF8_MAX(b[0]) || b[0] < 224 || len < 3) ? 1 :
                       ((b[2] < 128 || b[2] > 191 || b[0] < 240 || len < 4) ? 2 : 3))))
{
  uint8_t lead = b[0];
  if (lead < 194U || lead > 244U || len < 2U) return 1U;
  uint8_t lo = lead == 224U ? 160U : (lead == 240U ? 144U : 128U);
  uint8_t hi = lead == 237U ? 159U : (lead == 244U ? 143U : 191U);
  uint8_t second = b[1];
  if (second < lo || second > hi || lead < 224U || len < 3U) return 1U;
  uint8_t third = b[2];
  if (third < 128U || third > 191U || lead < 240U || len < 4U) return 2U;
  return 3U;
}

/* What the dotenv decoder writes for one position: the bytes as they are, a line feed (CRLF and bare CR), or U+FFFD. */
#define FEMU_FN_DOTENV_COPY 0U
#define FEMU_FN_DOTENV_NEWLINE 1U
#define FEMU_FN_DOTENV_REPLACE 2U

/* `step` is the width of the well-formed UTF-8 sequence at `byte` (0: ill-formed) and `bad` the bytes an ill-formed one
 * gives up. `*width` is the input consumed. */
static inline uint32_t femu_fn_dotenv_unit(uint8_t byte, bool lf_follows, size_t step, size_t bad, _out size_t *width)
  _requires(step <= 4 && bad >= 1 && bad <= 3)
  _ensures(return == (byte == 13 ? 1 : step == 0 ? 2 : 0))
  _ensures(*width == (byte == 13 ? (lf_follows ? 2 : 1) : step == 0 ? bad : step))
  _ensures(*width >= 1)
{
  if (byte == 13U) {
    *width = lf_follows ? 2U : 1U;
    return FEMU_FN_DOTENV_NEWLINE;
  }
  if (step == 0U) {
    *width = bad;
    return FEMU_FN_DOTENV_REPLACE;
  }
  *width = step;
  return FEMU_FN_DOTENV_COPY;
}

/* Room for `len` decoded dotenv bytes and a NUL, when each byte may grow to the three of U+FFFD. 0: it does not fit
 * `limit`. */
static inline size_t femu_fn_dotenv_room(size_t len, size_t limit)
  _requires(limit >= 1)
  _ensures(return == (len > (limit - 1) / 3 ? 0 : (_specint)len * 3 + 1))
{
  if (len > (limit - 1U) / 3U) return 0U;
  return len * 3U + 1U;
}

/* The slot `index` places after `head` in a ring of `cap` slots. */
static inline uint64_t femu_fn_ring_at(uint64_t head, uint64_t index, uint64_t cap)
  _requires(cap > 0 && (_specint)head + index <= 18446744073709551615ULL)
  _ensures(return < cap && return == ((_specint)head + index) % cap)
{
  return (head + index) % cap;
}

/* --- Runtimes and paths of the discovery (femu_functions_discovery.c, femu_functions_python.c) --- */

/* Where `dirname` cuts the path `s[0..len)`: after the leading slash when the last slash is the first byte, at the last
 * slash otherwise, and at 0 when there is no slash. */
static inline size_t femu_fn_parent_cut(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len || (return == 1 && len == 0))
  _ensures((return == 0 && _forall(size_t k, k < len ==> s[k] != 47)) ||
           (return == 1 && len >= 1 && s[0] == 47 && _forall(size_t k, (1 <= k && k < len) ==> s[k] != 47)) ||
           (return >= 1 && return < len && s[return] == 47 && _forall(size_t k, (return < k && k < len) ==> s[k] != 47)))
{
  size_t e = len;
  while (e > 0U)
    _invariant(e <= len && len <= s._length)
    _invariant(_forall(size_t k, (e <= k && k < len) ==> s[k] != 47))
    _decreases(e)
  {
    size_t k = e - 1U;
    if (s[k] == 47U) return k == 0U ? 1U : k;
    e = k;
  }
  return 0U;
}

/* Whether `s[0..len)` names a supported Python runtime: `python310` to `python315`. */
static inline bool femu_fn_python_runtime(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 9 && s[0] == 112 && s[1] == 121 && s[2] == 116 && s[3] == 104 && s[4] == 111 &&
                      s[5] == 110 && s[6] == 51 && s[7] == 49 && s[8] >= 48 && s[8] <= 53))
{
  if (len != 9U) return false;
  if (s[0] != 112U || s[1] != 121U || s[2] != 116U || s[3] != 104U) return false;
  if (s[4] != 111U || s[5] != 110U || s[6] != 51U || s[7] != 49U) return false;
  return s[8] >= 48U && s[8] <= 53U;
}

/* Whether `s[0..len)` names a Node.js runtime: `nodejs` and at least one digit, digits only. */
static inline bool femu_fn_node_runtime(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 7 && s[0] == 110 && s[1] == 111 && s[2] == 100 && s[3] == 101 && s[4] == 106 &&
                      s[5] == 115 && _forall(size_t k, (6 <= k && k < len) ==> FEMU_SVC_DIGIT(s[k]))))
{
  if (len < 7U) return false;
  if (s[0] != 110U || s[1] != 111U || s[2] != 100U || s[3] != 101U || s[4] != 106U || s[5] != 115U) return false;
  size_t i = 6U;
  while (i < len)
    _invariant(6 <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (6 <= k && k < i) ==> FEMU_SVC_DIGIT(s[k])))
    _decreases(len - i)
  {
    if (s[i] < 48U || s[i] > 57U) return false;
    i++;
  }
  return true;
}

/* --- HTTP interim responses of the worker (femu_functions.c) --- */

#define FEMU_FN_CRLF2(b, i) (b[i] == 13 && b[i + 1] == 10 && b[i + 2] == 13 && b[i + 3] == 10)

/* Whether `b[at..at + 4)` is CR LF CR LF. */
static inline bool femu_fn_crlf2_at(_array const uint8_t *b, size_t len, size_t at)
  _requires(len <= b._length && at <= len && len - at >= 4)
  _ensures(return == FEMU_FN_CRLF2(b, at))
{
  (void)len;
  if (b[at] != 13U || b[at + 1U] != 10U) return false;
  return b[at + 2U] == 13U && b[at + 3U] == 10U;
}

/* How far a search for a blank line moves from `at`: 0 when it starts there, otherwise the number of positions (1 to 4)
 * where it cannot start. No blank line covers a byte that is neither a CR nor an LF. */
static inline size_t femu_fn_crlf2_step(_array const uint8_t *b, size_t len, size_t at)
  _requires(len <= b._length && at <= len && len - at >= 4)
  _ensures(return <= 4 && (return == 0) == FEMU_FN_CRLF2(b, at))
  _ensures(_forall(size_t k, (at <= k && k < at + return) ==> !FEMU_FN_CRLF2(b, k)))
{
  uint8_t last = b[at + 3U];
  if (last != 10U && last != 13U) return 4U;
  if (femu_fn_crlf2_at(b, len, at)) return 0U;
  return 1U;
}

/* --- Retry backoff of task dispatches (femu_functions.c) --- */

/* The backoff of a task after its `failed`th failure: the minimum doubled `min(failed, doublings)` times, then grown
 * linearly by each further failure, capped at the maximum; 0 without a minimum. */
static inline uint64_t femu_fn_task_backoff(uint64_t minimum, uint64_t maximum, uint32_t doublings, uint32_t failed)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCore.backoff (UInt64.v $(minimum)) (UInt64.v $(maximum))
                                (if UInt32.v $(failed) < UInt32.v $(doublings) then UInt32.v $(failed) else UInt32.v $(doublings))
                                (UInt32.v $(failed))))
{
  uint32_t doubles = failed < doublings ? failed : doublings;
  if (minimum == 0U) return 0U;
  if (doubles >= 64U) return maximum;
  if (minimum > maximum) {
    _ghost_stmt(FnCore.above (UInt64.v $(minimum)) (UInt64.v $(maximum)) (UInt32.v $(doubles)));
    return maximum;
  }
  uint64_t step = minimum;
  uint32_t k = 0U;
  while (k < doubles)
    _invariant(k <= doubles && doubles < 64 && minimum > 0 && step <= maximum)
    _invariant(doubles == (failed < doublings ? failed : doublings))
    _invariant((_specint)step == (_specint)_inline_pulse(UInt64.v $(minimum) * pow2 (UInt32.v $(k))))
    _decreases(doubles - k)
  {
    if (step > maximum / 2U) {
      _ghost_stmt(FnCore.past (UInt64.v $(minimum)) (UInt64.v $(maximum)) (UInt32.v $(k)) (UInt32.v $(doubles)));
      return maximum;
    }
    _ghost_stmt(FnCore.twice (UInt64.v $(minimum)) (UInt32.v $(k)));
    step = step * 2U;
    k++;
  }
  uint64_t factor = (uint64_t)(failed - doubles) + 1U;
  _ghost_stmt(FnCore.fits (UInt64.v $(step)) (UInt64.v $(maximum)) (UInt64.v $(factor)));
  if (step <= maximum / factor) return step * factor;
  return maximum;
}

/* --- Node.js versions (femu_functions_discovery.c) --- */

/* The end of the run of decimal digits of `s[0..len)` that starts at `at`. */
static inline size_t femu_fn_digit_end(_array const uint8_t *s, size_t at, size_t len)
  _requires(at <= len && len <= s._length)
  _ensures(at <= return && return <= len)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCore.dend (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len))))
  _ensures(_forall(size_t k, (at <= k && k < return) ==> FEMU_SVC_DIGIT(s[k])))
  _ensures((at < len && FEMU_SVC_DIGIT(s[at])) ==> return > at)
{
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len <= s._length)
    _invariant((_Bool)_inline_pulse(FnCore.dend (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) ==
                                    FnCore.dend (reveal val_s) (SizeT.v $(i)) (SizeT.v $(len))))
    _invariant(_forall(size_t k, (at <= k && k < i) ==> FEMU_SVC_DIGIT(s[k])))
    _decreases(len - i)
  {
    if (s[i] < 48U || s[i] > 57U) return i;
    i++;
  }
  return len;
}

/* One part of a version at `at`: an optional `+` and digits of a number below 2^32, as `strtoul` reads it after the
 * `isdigit` check; `*end` is where the digits stop (0 when the part is refused). */
static inline bool femu_fn_version_part(_array const uint8_t *s, size_t len, size_t at, _out size_t *end)
  _requires(at <= len && len <= s._length)
  _ensures(return == (bool)_inline_pulse(FnCore.part_ok (reveal val_s) (SizeT.v $(len)) (FnCore.plus (reveal val_s) (SizeT.v $(len)) (SizeT.v $(at)))))
  _ensures(return ==> ((_specint)*end == (_specint)_inline_pulse(FnCore.dend (reveal val_s) (FnCore.plus (reveal val_s) (SizeT.v $(len)) (SizeT.v $(at))) (SizeT.v $(len))) &&
                       *end <= len))
{
  *end = 0U;
  size_t a = at;
  if (a < len && s[a] == 43U) a++;
  if (a >= len || s[a] < 48U || s[a] > 57U) return false;
  size_t e = femu_fn_digit_end(s, a, len);
  uint64_t value = 0U;
  if (!femu_svc_decimal_bounded(s, a, e, 4294967295U, &value)) return false;
  *end = e;
  return true;
}

/* Whether `s[0..len)` is a Node.js version as the runner checks it: three dot-separated parts (each an optional `+`
 * and digits below 2^32) followed by the end, `-` or `.`. */
static inline bool femu_fn_version_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (bool)_inline_pulse(FnCore.version (reveal val_s) (SizeT.v $(len))))
{
  size_t e0 = 0U;
  if (!femu_fn_version_part(s, len, 0U, &e0)) return false;
  if (e0 >= len || s[e0] != 46U) return false;
  size_t e1 = 0U;
  if (!femu_fn_version_part(s, len, e0 + 1U, &e1)) return false;
  if (e1 >= len || s[e1] != 46U) return false;
  size_t e2 = 0U;
  if (!femu_fn_version_part(s, len, e1 + 1U, &e2)) return false;
  if (e2 == len) return true;
  return s[e2] == 45U || s[e2] == 46U;
}

/* --- Paths of the discovery (femu_functions_discovery.c) --- */

/* Whether `s[0..len)` is an absolute path: a leading slash, or on Windows also a leading backslash or a drive letter
 * with a separator (`C:/` or `C:\`). */
static inline bool femu_fn_path_absolute(_array const uint8_t *s, size_t len, bool windows)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && (s[0] == 47 || (windows && (s[0] == 92 ||
                                   (len >= 3 && s[1] == 58 && (s[2] == 47 || s[2] == 92)))))))
{
  if (len == 0U) return false;
  if (s[0] == 47U) return true;
  if (!windows) return false;
  if (s[0] == 92U) return true;
  if (len < 3U || s[1] != 58U) return false;
  return s[2] == 47U || s[2] == 92U;
}

/* --- White space of dotenv files (femu_functions.c, env.rs) --- */

/* The bytes of the white space character at `s[at]` in `s[at..len)`, or 0 for none: Rust's `char::is_whitespace`
 * without U+0085, and the byte order mark U+FEFF. */
static inline size_t femu_fn_dotenv_space(_array const uint8_t *s, size_t at, size_t len)
  _requires(at <= len && len <= s._length)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCore.dwidth (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len))))
  _ensures(return <= len - at)
{
  if (at == len) return 0U;
  size_t left = len - at;
  uint8_t a = s[at];
  uint8_t b = 0U;
  if (left >= 2U) b = s[at + 1U];
  uint8_t c = 0U;
  if (left >= 3U) c = s[at + 2U];
  if (a == 239U && b == 187U && c == 191U) return 3U;
  if (a == 32U || (a >= 9U && a <= 13U)) return 1U;
  if (a == 194U && b == 160U) return 2U;
  if (a == 225U && b == 154U && c == 128U) return 3U;
  if (a == 226U && b == 128U && ((c >= 128U && c <= 138U) || c == 168U || c == 169U || c == 175U)) return 3U;
  if (a == 226U && b == 129U && c == 159U) return 3U;
  if (a == 227U && b == 128U && c == 128U) return 3U;
  return 0U;
}

/* The first position at or after `at` of `s[0..len)` where no white space character starts. */
static inline size_t femu_fn_dotenv_skip(_array const uint8_t *s, size_t at, size_t len)
  _requires(at <= len && len <= s._length)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCore.dskip (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len))))
  _ensures(at <= return && return <= len)
{
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len <= s._length)
    _invariant((_Bool)_inline_pulse(FnCore.dskip (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) ==
                                    FnCore.dskip (reveal val_s) (SizeT.v $(i)) (SizeT.v $(len))))
    _decreases(len - i)
  {
    size_t width = femu_fn_dotenv_space(s, i, len);
    if (width == 0U) return i;
    i = i + width;
  }
  return len;
}

/* --- Segments, fields and words of patterns, dotenv files and schedules (femu_functions.c) --- */

/* The first byte `b` of `s[from..len)`, or `len`. */
static inline size_t femu_fn_find_byte(_array const uint8_t *s, size_t from, size_t len, uint8_t b)
  _requires(from <= len && len <= s._length)
  _ensures(from <= return && return <= len && (return == len || s[return] == b))
  _ensures(_forall(size_t k, (from <= k && k < return) ==> s[k] != b))
{
  size_t i = from;
  while (i < len)
    _invariant(from <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> s[k] != b))
    _decreases(len - i)
  {
    if (s[i] == b) return i;
    i++;
  }
  return len;
}

/* The end of `s[from..len)` without its trailing bytes `b`. */
static inline size_t femu_fn_trim_byte_end(_array const uint8_t *s, size_t from, size_t len, uint8_t b)
  _requires(from <= len && len <= s._length)
  _ensures(from <= return && return <= len && (return == from || s[return - 1] != b))
  _ensures(_forall(size_t k, (return <= k && k < len) ==> s[k] == b))
{
  size_t e = len;
  while (e > from)
    _invariant(from <= e && e <= len && len <= s._length)
    _invariant(_forall(size_t k, (e <= k && k < len) ==> s[k] == b))
    _decreases(e)
  {
    if (s[e - 1U] != b) return e;
    e--;
  }
  return from;
}

#define FEMU_FN_WORD_SPACE(c) (c == 32 || c == 9 || c == 10 || c == 13)

/* The start of the next word of `s[from..len)` after spaces, tabs and line breaks, or `len`. */
static inline size_t femu_fn_word_start(_array const uint8_t *s, size_t from, size_t len)
  _requires(from <= len && len <= s._length)
  _ensures(from <= return && return <= len && (return == len || !FEMU_FN_WORD_SPACE(s[return])))
  _ensures(_forall(size_t k, (from <= k && k < return) ==> FEMU_FN_WORD_SPACE(s[k])))
{
  size_t i = from;
  while (i < len)
    _invariant(from <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> FEMU_FN_WORD_SPACE(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!(c == 32U || c == 9U || c == 10U || c == 13U)) return i;
    i++;
  }
  return len;
}

/* The end of the word of `s[from..len)` that starts at `from`. */
static inline size_t femu_fn_word_end(_array const uint8_t *s, size_t from, size_t len)
  _requires(from <= len && len <= s._length)
  _ensures(from <= return && return <= len && (return == len || FEMU_FN_WORD_SPACE(s[return])))
  _ensures(_forall(size_t k, (from <= k && k < return) ==> !FEMU_FN_WORD_SPACE(s[k])))
{
  size_t i = from;
  while (i < len)
    _invariant(from <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> !FEMU_FN_WORD_SPACE(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c == 32U || c == 9U || c == 10U || c == 13U) return i;
    i++;
  }
  return len;
}

/* Whether a cron range `lo-hi` lies in its field's bounds `[min, max]` and is not reversed. */
static inline bool femu_fn_cron_range_ok(uint32_t lo, uint32_t hi, uint32_t min, uint32_t max)
  _ensures(return == (min <= lo && lo <= hi && hi <= max))
{
  return lo >= min && hi <= max && lo <= hi;
}

/* The bytes of `len` that a text of `cap` bytes with its terminator can hold after `at`: all of them or up to the
 * terminator, and none without room for it. */
static inline size_t femu_fn_text_room(size_t at, size_t len, size_t cap)
  _ensures((cap == 0 || at >= cap - 1) ==> return == 0)
  _ensures((cap > 0 && at < cap - 1) ==> return == (len <= cap - 1 - at ? len : cap - 1 - at))
{
  if (cap == 0U || at >= cap - 1U) return 0U;
  size_t room = cap - 1U - at;
  return len <= room ? len : room;
}

#define FEMU_FN_FIRST_EQ(s, len, e) (1 <= e && e <= len - 1 && (e == len - 1 || s[e] == 61) && \
  _forall(size_t k, (1 <= k && k < e) ==> s[k] != 61))
#define FEMU_FN_NAME_OK(s, e, cap) (e > 1 && e - 1 < cap && _forall(size_t k, (1 <= k && k < e) ==> FEMU_FN_IDENT(s[k])))
#define FEMU_FN_STARS(s, len, e) (len - 1 - e == 3 && s[e + 1] == 42 && s[e + 2] == 42)

/* The kind of a pattern segment `s[0..len)` that opens with `{`: 1 for a capture `{name}`, 2 for a multi-segment
 * capture `{name=**}` and 0 for anything malformed; a name is 1 to `cap - 1` capture bytes, and `*name_len` its
 * length (0 when malformed). */
static inline uint32_t femu_fn_capture_shape(_array const uint8_t *s, size_t len, size_t cap, _out size_t *name_len)
  _requires(len >= 1 && len <= s._length)
  _ensures((len < 3 || s[len - 1] != 125) ==> return == 0)
  _ensures(_forall(size_t e, (len >= 3 && s[len - 1] == 125 && FEMU_FN_FIRST_EQ(s, len, e) && FEMU_FN_NAME_OK(s, e, cap) &&
                              e == len - 1) ==> (return == 1 && *name_len == e - 1)))
  _ensures(_forall(size_t e, (len >= 3 && s[len - 1] == 125 && FEMU_FN_FIRST_EQ(s, len, e) && FEMU_FN_NAME_OK(s, e, cap) &&
                              e < len - 1 && FEMU_FN_STARS(s, len, e)) ==> (return == 2 && *name_len == e - 1)))
  _ensures(_forall(size_t e, (len >= 3 && s[len - 1] == 125 && FEMU_FN_FIRST_EQ(s, len, e) &&
                              (!FEMU_FN_NAME_OK(s, e, cap) || (e < len - 1 && !FEMU_FN_STARS(s, len, e)))) ==> return == 0))
  _ensures(return == 0 ==> *name_len == 0)
{
  *name_len = 0U;
  if (len < 3U) return 0U;
  size_t close = len - 1U;
  if (s[close] != 125U) return 0U;
  size_t e = femu_fn_find_byte(s, 1U, close, 61U);
  if (e < close) {
    if (close - e != 3U) return 0U;
    if (s[e + 1U] != 42U || s[e + 2U] != 42U) return 0U;
  }
  if (e <= 1U || e - 1U >= cap) return 0U;
  if (femu_fn_ident_end(s, 1U, e) != e) return 0U;
  *name_len = e - 1U;
  if (e == close) return 1U;
  return 2U;
}

/* The first byte of `s[from..len)` other than `b`, or `len`. */
static inline size_t femu_fn_skip_byte(_array const uint8_t *s, size_t from, size_t len, uint8_t b)
  _requires(from <= len && len <= s._length)
  _ensures(from <= return && return <= len && (return == len || s[return] != b))
  _ensures(_forall(size_t k, (from <= k && k < return) ==> s[k] == b))
{
  size_t i = from;
  while (i < len)
    _invariant(from <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (from <= k && k < i) ==> s[k] == b))
    _decreases(len - i)
  {
    if (s[i] != b) return i;
    i++;
  }
  return len;
}

/* --- Calendar and time zone steps (femu_functions.c) --- */

#define FEMU_FN_DAYS(y, m, d) \
  ((_specint)_inline_pulse(FnCore.cdays $((_specint)(y)) $((_specint)(m)) $((_specint)(d))))

/* The days from 1970-01-01 to a proleptic Gregorian date (FnCore.cdays). */
static inline int64_t femu_fn_civil_days(int64_t y, uint32_t m, uint32_t d)
  _requires(y >= -400000000000LL && y <= 400000000000LL && m >= 1 && m <= 12 && d >= 1 && d <= 400)
  _ensures((_specint)return == FEMU_FN_DAYS(y, m, d))
  _ensures((y >= -100000000000LL && y <= 100000000000LL) ==> (return >= -40000000000000LL && return <= 40000000000000LL))
{
  int64_t yr = m <= 2U ? y - 1 : y;
  int64_t era = femu_fn_div_euclid(yr, 400);
  int64_t yoe = yr - era * 400;
  int64_t mp = m > 2U ? (int64_t)m - 3 : (int64_t)m + 9;
  int64_t doy = (153 * mp + 2) / 5 + (int64_t)d - 1;
  return era * 146097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719468;
}

/* The year of a 400-year era (March to February years) that holds day `day_of_era`; `*day_of_year` is the day in it. */
static inline int64_t femu_fn_era_year(int64_t day_of_era, _out int64_t *day_of_year)
  _requires(day_of_era >= 0 && day_of_era < 146097)
  _ensures(return >= 0 && return < 400 && *day_of_year >= 0 && *day_of_year <= 365)
  _ensures(return * 365 + return / 4 - return / 100 + *day_of_year == day_of_era)
{
  /* 4 centuries of 36524 days (the last has one more), 25 times 1461 days, then 4 years. */
  int64_t century = day_of_era / 36524;
  if (century > 3) century = 3;
  int64_t in_century = day_of_era - century * 36524;
  int64_t quad = in_century / 1461;
  int64_t in_quad = in_century - quad * 1461;
  int64_t one = in_quad / 365;
  if (one > 3) one = 3;
  *day_of_year = in_quad - one * 365;
  _ghost_stmt(FnCore.in_century (Int64.v $(century)) (Int64.v $(quad)) (Int64.v $(one)));
  return century * 100 + quad * 4 + one;
}

/* The month (1 to 12) and day of month of day `day_of_year` of a year that starts on March 1 (FnCore.mday). */
static inline uint32_t femu_fn_month_day(int64_t day_of_year, _out uint32_t *day)
  _requires(day_of_year >= 0 && day_of_year <= 365)
  _ensures(return >= 1 && return <= 12 && *day >= 1 && *day <= 31)
  _ensures((_specint)_inline_pulse(FnCore.mday $((_specint)(return)) $((_specint)(*day))) == (_specint)day_of_year)
{
  _ghost_stmt(FnCore.in_year (Int64.v $(day_of_year)));
  int64_t mp = (5 * day_of_year + 2) / 153;
  *day = (uint32_t)(day_of_year - (153 * mp + 2) / 5 + 1);
  if (mp < 10) return (uint32_t)(mp + 3);
  return (uint32_t)(mp - 9);
}

/* The date `days` after 1970-01-01: the year, month 1 to 12 and day 1 to 31 that femu_fn_civil_days maps back. */
static inline void femu_fn_civil_date(int64_t days, _out int64_t *year, _out uint32_t *month, _out uint32_t *day)
  _requires(days >= -110000000000000LL && days <= 110000000000000LL)
  _ensures(*month >= 1 && *month <= 12 && *day >= 1 && *day <= 31)
  _ensures(FEMU_FN_DAYS(*year, *month, *day) == (_specint)days)
  _ensures(*year >= -400000000000LL && *year <= 399999999999LL)
{
  int64_t z = days + 719468;
  int64_t era = femu_fn_div_euclid(z, 146097);
  int64_t doy = 0;
  int64_t yoe = femu_fn_era_year(z - era * 146097, &doy);
  uint32_t d = 0U;
  uint32_t m = femu_fn_month_day(doy, &d);
  int64_t y = yoe + era * 400;
  if (m <= 2U) y = y + 1;
  _ghost_stmt(FnCore.of_era (Int64.v $(era)) (Int64.v $(yoe)) (Int64.v $(y)) (UInt32.v $(m)) (UInt32.v $(d)));
  *year = y;
  *month = m;
  *day = d;
}

/* The month after `month` of `year`. */
static inline uint32_t femu_fn_next_month(int64_t year, uint32_t month, _out int64_t *next_year)
  _requires(year < INT64_MAX && month >= 1 && month <= 12)
  _ensures(month < 12 ==> (return == month + 1 && *next_year == year))
  _ensures(month == 12 ==> (return == 1 && *next_year == year + 1))
{
  if (month == 12U) {
    *next_year = year + 1;
    return 1U;
  }
  *next_year = year;
  return month + 1U;
}

/* The UTC second of the local second `local` under the offset `offset`: false when it is no int64. */
static inline bool femu_fn_local_to_utc(int64_t local, int64_t offset, _out int64_t *utc)
  _requires(offset > INT64_MIN)
  _ensures(return == ((_specint)local - offset >= INT64_MIN && (_specint)local - offset <= INT64_MAX))
  _ensures((_specint)*utc == (return ? (_specint)local - offset : 0))
{
  *utc = 0;
  if (offset < 0 && local > INT64_MAX + offset) return false;
  if (offset > 0 && local < INT64_MIN + offset) return false;
  *utc = local - offset;
  return true;
}

/* Whether `offset` is one of `known[0..n)`. */
static inline bool femu_fn_offset_known(_array const int32_t *known, size_t n, int32_t offset)
  _requires(n <= known._length)
  _ensures(return == _exists(size_t k, k < n && known[k] == offset))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= known._length)
    _invariant(_forall(size_t k, k < i ==> known[k] != offset))
    _decreases(n - i)
  {
    if (known[i] == offset) return true;
    i++;
  }
  return false;
}

#define FEMU_FN_NEXT_MULTIPLE(after, seconds) \
  ((_specint)_inline_pulse(FnCore.next_multiple (Int64.v $(after)) $((_specint)(seconds))))

/* The next multiple of a whole-second interval strictly after `after` in seconds: false for an interval under a second
 * or a result that has no int64 milliseconds. */
static inline bool femu_fn_interval_next(int64_t after, uint64_t interval_ms, _out int64_t *next)
  _requires(after >= -9223372036854776LL && after <= 9223372036854775LL)
  _ensures(return == (interval_ms >= 1000 && interval_ms / 1000 <= 9223372036854775LL &&
                      FEMU_FN_NEXT_MULTIPLE(after, interval_ms / 1000) <= 9223372036854775LL))
  _ensures((_specint)*next == (return ? FEMU_FN_NEXT_MULTIPLE(after, interval_ms / 1000) : 0))
  _ensures(return ==> *next > after)
{
  *next = 0;
  uint64_t seconds = interval_ms / 1000U;
  if (seconds == 0U || seconds > 9223372036854775ULL) return false;
  int64_t step = (int64_t)seconds;
  int64_t q = femu_fn_div_euclid(after, step);
  _ghost_stmt(FnCore.floor_is (Int64.v $(after)) (Int64.v $(q)) (Int64.v $(step)));
  int64_t base = q * step;
  if (base > 9223372036854775LL - step) return false;
  *next = base + step;
  return true;
}

/* The cron weekday bits with Sunday written as 7 moved to 0. */
static inline uint64_t femu_fn_sunday_zero(uint64_t days)
  _requires(days <= 255)
  _ensures(return == (days >= 128 ? (days - 128) - days % 2 + 1 : days))
{
  if (days < 128U) return days;
  uint64_t rest = days - 128U;
  return rest - rest % 2U + 1U;
}

/* --- POSIX TZ footers of TZif files (femu_functions.c) --- */

/* The end of at most `most` digits of `s` from `at`. */
static inline size_t femu_fn_few_digits_end(_array const uint8_t *s, size_t at, size_t len, uint32_t most)
  _requires(at <= len && len <= s._length && most <= 9)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCore.dmax (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) (UInt32.v $(most))))
  _ensures(at <= return && return <= len && return - at <= most)
  _ensures(_forall(size_t k, (at <= k && k < return) ==> FEMU_SVC_DIGIT(s[k])))
{
  size_t i = at;
  uint32_t left = most;
  while (i < len && left > 0U)
    _invariant(at <= i && i <= len && len <= s._length && left <= most && most <= 9 && i - at == most - left)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> FEMU_SVC_DIGIT(s[k])))
    _invariant((_Bool)_inline_pulse(FnCore.dmax (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) (UInt32.v $(most)) ==
                                    FnCore.dmax (reveal val_s) (SizeT.v $(i)) (SizeT.v $(len)) (UInt32.v $(left))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c < 48U || c > 57U) return i;
    i++;
    left--;
  }
  return i;
}

/* Two digits of a minute or second (00 to 59) at `at` of `s[0..len)`. */
static inline bool femu_fn_sixty(_array const uint8_t *s, size_t at, size_t len, _out int32_t *value)
  _requires(at <= len && len <= s._length)
  _ensures(return == (bool)_inline_pulse(FnCore.two (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len))))
  _ensures(return ==> (at + 2 <= len && *value >= 0 && *value <= 59))
  _ensures(return ==> (_specint)*value == (_specint)_inline_pulse(FnCore.num2 (reveal val_s) (SizeT.v $(at))))
{
  *value = 0;
  if (len - at < 2U) return false;
  uint8_t tens = s[at];
  uint8_t ones = s[at + 1U];
  if (tens < 48U || tens > 53U || ones < 48U || ones > 57U) return false;
  *value = ((int32_t)tens - 48) * 10 + ((int32_t)ones - 48);
  return true;
}

/* The optional `:MM` and `:SS` of `s[at..len)`, in seconds: where they end (`at` when there is none), or 0 when a colon is
 * not followed by two digits up to 59 (FnCore.tail). */
static inline size_t femu_fn_minutes_seconds(_array const uint8_t *s, size_t at, size_t len, _out int32_t *seconds)
  _requires(at > 0 && at <= len && len <= s._length && len < 4294967295)
  _ensures((_specint)return == (_specint)_inline_pulse(fst (FnCore.tail (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)))))
  _ensures((_specint)*seconds == (_specint)_inline_pulse(snd (FnCore.tail (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)))))
  _ensures(return <= len && (return == 0 || return >= at) && *seconds >= 0 && *seconds <= 3599)
{
  *seconds = 0;
  if (at == len || s[at] != 58U) return at;
  int32_t minutes = 0;
  if (!femu_fn_sixty(s, at + 1U, len, &minutes)) return 0U;
  size_t end = at + 3U;
  if (end == len || s[end] != 58U) {
    *seconds = minutes * 60;
    return end;
  }
  int32_t rest = 0;
  if (!femu_fn_sixty(s, end + 1U, len, &rest)) return 0U;
  *seconds = minutes * 60 + rest;
  return end + 3U;
}

/* A POSIX TZ time `[+|-]h[:mm[:ss]]` at `at` of `s[0..len)` with at most `max_hours` hours: the position after it and
 * its seconds, or 0 when there is none (FnCore.hms). */
static inline size_t femu_fn_posix_hms(_array const uint8_t *s, size_t at, size_t len, uint32_t max_hours, _out int32_t *seconds)
  _requires(at < len && len <= s._length && len < 4294967295 && max_hours <= 167)
  _ensures((_specint)return == (_specint)_inline_pulse(fst (FnCore.hms (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) (UInt32.v $(max_hours)))))
  _ensures((_specint)*seconds == (_specint)_inline_pulse(snd (FnCore.hms (reveal val_s) (SizeT.v $(at)) (SizeT.v $(len)) (UInt32.v $(max_hours)))))
  _ensures(return <= len && (return == 0 || return > at))
{
  *seconds = 0;
  uint8_t sign = s[at];
  size_t from = at;
  if (sign == 45U || sign == 43U) from = at + 1U;
  size_t digits = femu_fn_few_digits_end(s, from, len, 4U);
  uint64_t hours = 0U;
  if (!femu_svc_decimal_bounded(s, from, digits, (uint64_t)max_hours, &hours)) return 0U;
  int32_t rest = 0;
  size_t end = femu_fn_minutes_seconds(s, digits, len, &rest);
  if (end == 0U) return 0U;
  int32_t total = (int32_t)hours * 3600 + rest;
  if (sign == 45U) *seconds = -total;
  else *seconds = total;
  return end;
}

#define FEMU_FN_LETTER(c) ((c >= 65 && c <= 90) || (c >= 97 && c <= 122))

/* The position after a POSIX TZ zone name at `at` of `s[0..len)`: one or more letters, or any bytes in `<` and `>`;
 * 0 when there is none. */
static inline size_t femu_fn_posix_name_end(_array const uint8_t *s, size_t at, size_t len)
  _requires(at < len && len <= s._length)
  _ensures(return <= len && (return == 0 || return > at))
  _ensures((s[at] == 60 && return != 0) ==> (return >= at + 3 && s[return - 1] == 62 &&
           _forall(size_t k, (at + 1 <= k && k < return - 1) ==> s[k] != 62)))
  _ensures((s[at] == 60 && return == 0) ==> ((at + 1 < len && s[at + 1] == 62) ||
           _forall(size_t k, (at + 1 <= k && k < len) ==> s[k] != 62)))
  _ensures((s[at] != 60 && return == 0) ==> !FEMU_FN_LETTER(s[at]))
  _ensures((s[at] != 60 && return != 0) ==> (_forall(size_t k, (at <= k && k < return) ==> FEMU_FN_LETTER(s[k])) &&
           (return == len || !FEMU_FN_LETTER(s[return]))))
{
  if (s[at] == 60U) {
    size_t close = femu_fn_find_byte(s, at + 1U, len, 62U);
    if (close == len || close == at + 1U) return 0U;
    return close + 1U;
  }
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> FEMU_FN_LETTER(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!((c >= 65U && c <= 90U) || (c >= 97U && c <= 122U))) return i == at ? 0U : i;
    i++;
  }
  return len;
}

#define FEMU_FN_DEND(s, at, len) ((_specint)_inline_pulse(FnCore.dend (reveal val_##s) (SizeT.v $(at)) (SizeT.v $(len))))

/* A day of the year, 0 to 365, at `at` of `s[0..len)`: the position after all its digits, or 0 for none or more. */
static inline size_t femu_fn_posix_day(_array const uint8_t *s, size_t at, size_t len, _out uint32_t *day)
  _requires(at < len && len <= s._length)
  _ensures((_specint)return == ((FEMU_SVC_DIGIT(s[at]) && FEMU_SVC_DECIMAL(s, at, FEMU_FN_DEND(s, at, len)) <= 365)
                                ? FEMU_FN_DEND(s, at, len) : 0))
  _ensures((_specint)*day == (return != 0 ? FEMU_SVC_DECIMAL(s, at, return) : 0))
  _ensures(return <= len && (return == 0 || return > at))
{
  *day = 0U;
  if (s[at] < 48U || s[at] > 57U) return 0U;
  size_t end = femu_fn_digit_end(s, at, len);
  uint64_t value = 0U;
  if (!femu_svc_decimal_bounded(s, at, end, 365U, &value)) return 0U;
  *day = (uint32_t)value;
  return end;
}

/* A month rule `m.w.d` at `at` of `s[0..len)`: the position after it, or 0 unless the month is 1 to 12, the week 1 to 5
 * and the weekday 0 to 6. */
static inline size_t femu_fn_posix_month_rule(_array const uint8_t *s, size_t at, size_t len, _out uint32_t *month,
                                              _out uint32_t *week, _out uint32_t *weekday)
  _requires(at < len && len <= s._length)
  _ensures(return != 0 ==> (at + 5 <= return && return <= len && (_specint)return - 4 == FEMU_FN_DEND(s, at, len) &&
                            FEMU_SVC_DECIMAL(s, at, return - 4) == (_specint)*month && *month >= 1 && *month <= 12 &&
                            s[return - 4] == 46 && s[return - 3] == *week + 48 && *week >= 1 && *week <= 5 &&
                            s[return - 2] == 46 && s[return - 1] == *weekday + 48 && *weekday <= 6))
  _ensures(return == 0 ==> _forall(size_t e, ((_specint)e == FEMU_FN_DEND(s, at, len) && e > at && e <= len && len - e >= 4 &&
                                              FEMU_SVC_DECIMAL(s, at, e) >= 1 && FEMU_SVC_DECIMAL(s, at, e) <= 12) ==>
                                             !(s[e] == 46 && s[e + 1] >= 49 && s[e + 1] <= 53 && s[e + 2] == 46 &&
                                               s[e + 3] >= 48 && s[e + 3] <= 54)))
{
  *month = 0U;
  *week = 0U;
  *weekday = 0U;
  size_t end = femu_fn_digit_end(s, at, len);
  uint64_t value = 0U;
  if (!femu_svc_decimal_bounded(s, at, end, 12U, &value)) return 0U;
  if (value == 0U) return 0U;
  if (len - end < 4U) return 0U;
  uint8_t w = s[end + 1U];
  uint8_t d = s[end + 3U];
  if (s[end] != 46U || w < 49U || w > 53U) return 0U;
  if (s[end + 2U] != 46U || d < 48U || d > 54U) return 0U;
  *month = (uint32_t)value;
  *week = (uint32_t)w - 48U;
  *weekday = (uint32_t)d - 48U;
  return end + 4U;
}

/* --- Outbox counters, capacities and retries (femu_functions.c) --- */

/* The delay before an event's next attempt after its `failed`th failure: the minimum (at most the maximum), doubled for
 * the first `doublings` steps, then grown by 2 seconds a step, never past the maximum (FnCore.retry). */
static inline uint64_t femu_fn_event_backoff(uint64_t minimum, uint64_t maximum, uint32_t doublings, uint32_t failed)
  _ensures((_specint)return == (_specint)_inline_pulse(
    FnCore.retry (if UInt64.v $(minimum) <= UInt64.v $(maximum) then UInt64.v $(minimum) else UInt64.v $(maximum))
                 (UInt64.v $(maximum)) 0 (if UInt32.v $(failed) > 1 then UInt32.v $(failed) - 1 else 0) (UInt32.v $(doublings))))
  _ensures(return <= maximum)
{
  uint64_t cur = minimum <= maximum ? minimum : maximum;
  uint32_t steps = failed > 1U ? failed - 1U : 0U;
  uint32_t s = 0U;
  while (s < steps && cur < maximum)
    _invariant(s <= steps && cur <= maximum)
    _invariant(steps == (failed > 1 ? failed - 1 : 0))
    _invariant((_Bool)_inline_pulse(
      FnCore.retry (if UInt64.v $(minimum) <= UInt64.v $(maximum) then UInt64.v $(minimum) else UInt64.v $(maximum))
                   (UInt64.v $(maximum)) 0 (UInt32.v $(steps)) (UInt32.v $(doublings)) ==
      FnCore.retry (UInt64.v $(cur)) (UInt64.v $(maximum)) (UInt32.v $(s)) (UInt32.v $(steps)) (UInt32.v $(doublings))))
    _decreases(steps - s)
  {
    uint64_t grow = s < doublings ? cur : 2000U;
    if (grow > maximum - cur) cur = maximum;
    else cur = cur + grow;
    s++;
  }
  return cur;
}

/* The next capacity of a growing array: `first` when it is empty, else twice as many, at most `limit`. */
static inline size_t femu_fn_next_cap(size_t cap, size_t first, size_t limit)
  _requires(first >= 1 && first <= limit && cap <= limit)
  _ensures(return == (cap == 0 ? first : (cap > limit / 2 ? limit : cap * 2)))
  _ensures(return <= limit && (cap < limit ==> return > cap))
{
  if (cap == 0U) return first;
  if (cap > limit / 2U) return limit;
  return cap * 2U;
}

/* The first capacity of that growth that holds `needed`. */
static inline size_t femu_fn_grown_cap(size_t cap, size_t needed, size_t first, size_t limit)
  _requires(first >= 1 && first <= limit && cap <= limit && needed <= limit)
  _ensures(return >= needed && return <= limit && return >= cap)
  _ensures(return == cap || return == first || return == limit || (return % 2 == 0 && return / 2 < needed))
  _ensures((cap != 0 && needed <= cap) ==> return == cap)
{
  size_t grown = cap == 0U ? first : cap;
  while (grown < needed)
    _invariant(grown >= 1 && grown <= limit && grown >= cap && needed <= limit)
    _invariant((cap != 0 && needed <= cap) ==> grown == cap)
    _invariant(grown == cap || grown == first || grown == limit || (grown % 2 == 0 && grown / 2 < needed))
    _decreases(limit - grown)
  {
    grown = femu_fn_next_cap(grown, first, limit);
  }
  return grown;
}

/* One more, but not past the last value. */
static inline uint64_t femu_fn_total_up(uint64_t total)
  _ensures(return == (total < 18446744073709551615ULL ? total + 1 : total))
{
  return total != 18446744073709551615ULL ? total + 1U : total;
}

/* `total - part`, but not below zero. */
static inline uint64_t femu_fn_sub_floor(uint64_t total, uint64_t part)
  _ensures(return == (part <= total ? total - part : 0))
{
  return total >= part ? total - part : 0U;
}

/* Whether the oldest of `count` log entries of `bytes` in total must go before one of `len` more bytes fits. */
static inline bool femu_fn_log_full(uint32_t count, uint64_t bytes, uint64_t len, uint32_t max_count, uint64_t max_bytes)
  _ensures(return == (count > 0 && (count >= max_count || (_specint)bytes + len > max_bytes)))
{
  if (count == 0U) return false;
  if (count >= max_count) return true;
  return len > max_bytes || bytes > max_bytes - len;
}

/* Whether a task used its last promised attempt and its retry window ended. */
static inline bool femu_fn_task_expired(bool task, uint32_t attempt, uint32_t limit, uint64_t now, uint64_t expiry)
  _ensures(return == (task && attempt != 0 && attempt >= limit && now > expiry))
{
  if (!task || attempt == 0U) return false;
  return attempt >= limit && now > expiry;
}

/* Whether a failed task response counts as an execution: any status but a 5xx. */
static inline bool femu_fn_counts_execution(uint32_t status)
  _ensures(return == !(status >= 500 && status <= 599))
{
  return status < 500U || status >= 600U;
}

/* When a retry is due: at `due`, or already when the retry window of a task past its promised attempts ends. */
static inline uint64_t femu_fn_retry_due(bool extended, uint64_t expiry, uint64_t due)
  _ensures(return == ((extended && expiry < due) ? expiry : due))
{
  if (extended && expiry < due) return expiry;
  return due;
}

/* Whether at least `interval` passed from the 128-bit instant `at` to `now`, both as high and low 64 bits. */
static inline bool femu_fn_stat_expired(uint64_t now_hi, uint64_t now_lo, uint64_t at_hi, uint64_t at_lo, uint64_t interval)
  _ensures(return == (((_specint)now_hi * 18446744073709551616 + now_lo) >= ((_specint)at_hi * 18446744073709551616 + at_lo) &&
                      ((_specint)now_hi * 18446744073709551616 + now_lo) - ((_specint)at_hi * 18446744073709551616 + at_lo) >= interval))
{
  if (now_hi < at_hi) return false;
  uint64_t high = now_hi - at_hi;
  if (now_lo >= at_lo) {
    if (high > 0U) return true;
    return now_lo - at_lo >= interval;
  }
  if (high == 0U) return false;
  if (high > 1U) return true;
  uint64_t low = 18446744073709551615ULL - at_lo + now_lo;
  return low == 18446744073709551615ULL || low + 1U >= interval;
}

/* The first bucket shift of one second divided by the double with `bits`: its biased exponent, 1 for a subnormal. */
static inline uint32_t femu_fn_rate_shift(uint64_t bits)
  _ensures(return == ((bits / 4503599627370496) % 2048 == 0 ? 1 : (bits / 4503599627370496) % 2048))
{
  uint64_t exponent = (bits / 4503599627370496ULL) % 2048U;
  return exponent == 0U ? 1U : (uint32_t)exponent;
}

/* The integer significand of the double with `bits`, with its implicit leading one unless subnormal. */
static inline uint64_t femu_fn_rate_significand(uint64_t bits)
  _ensures(return == bits % 4503599627370496 + ((bits / 4503599627370496) % 2048 == 0 ? 0 : 4503599627370496))
{
  uint64_t fraction = bits % 4503599627370496ULL;
  return (bits / 4503599627370496ULL) % 2048U == 0U ? fraction : fraction + 4503599627370496ULL;
}

/* --- Manifest limits (femu_functions.c) --- */

/* Explicit deployment limits. A missing or zero timeout retains the 60-second default. */
static inline uint32_t femu_fn_timeout_limit(uint32_t generation, bool http, bool scheduled_or_task, bool blocking)
  _ensures(return == (generation == 1 ? 540 : ((http || blocking) ? 3600 : (scheduled_or_task ? 1800 : 540))))
{
  if (generation == 1U) return 540U;
  if (http || blocking) return 3600U;
  if (scheduled_or_task) return 1800U;
  return 540U;
}

static inline bool femu_fn_timeout_invalid(int64_t seconds, uint32_t limit, bool fractional)
  _ensures(return == (fractional || seconds < 0 || seconds > limit))
{
  return fractional || seconds < 0 || seconds > (int64_t)limit;
}

static inline uint32_t femu_fn_timeout_ms(int64_t seconds, uint32_t limit)
  _requires(limit >= 1 && limit <= 3600)
  _ensures(seconds == 0 ==> return == 60000)
  _ensures(seconds < 0 ==> return == 1000)
  _ensures(seconds > limit ==> return == limit * 1000)
  _ensures((seconds >= 1 && seconds <= limit) ==> return == seconds * 1000)
{
  if (seconds == 0) return 60000U;
  if (seconds < 0) return 1000U;
  if (seconds > (int64_t)limit) return limit * 1000U;
  return (uint32_t)seconds * 1000U;
}

/* A concurrency of 1 to 1000, or 0 for anything else. */
static inline uint32_t femu_fn_concurrency(bool given, int64_t value)
  _ensures(return == ((given && value >= 1 && value <= 1000) ? value : 0))
{
  return given && value > 0 && value <= 1000 ? (uint32_t)value : 0U;
}

/* Available memory in MiB as a positive 32-bit number, or 0 for anything else. */
static inline uint32_t femu_fn_memory_mb(bool integer, int64_t value)
  _ensures(return == ((integer && value >= 1 && value <= 4294967295LL) ? value : 0))
{
  return integer && value > 0 && value <= 4294967295LL ? (uint32_t)value : 0U;
}

/* Whether an optional dotenv or runtime config file of `size` bytes is read: up to 4 MiB; a failed size is negative. */
static inline bool femu_fn_config_size_ok(int64_t size)
  _ensures(return == (size >= 0 && size <= 4194304))
{
  return size >= 0 && size <= 4194304;
}

/* --- Text keys (femu_functions.c, femu_functions_discovery.c, femu_functions_python.c) --- */

/* Whether `s[0..len)` starts with `prefix[0..n)`. */
static inline bool femu_fn_starts_with(_array const uint8_t *s, size_t len, _array const uint8_t *prefix, size_t n)
  _requires(len <= s._length && n <= prefix._length)
  _ensures(return == (n <= len && _forall(size_t k, k < n ==> s[k] == prefix[k])))
{
  if (n > len) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= len && len <= s._length && n <= prefix._length)
    _invariant(_forall(size_t k, k < i ==> s[k] == prefix[k]))
    _decreases(n - i)
  {
    if (s[i] != prefix[i]) return false;
    i++;
  }
  return true;
}

/* Whether `a[0..a_len)` and `b[0..b_len)` are the same bytes. */
static inline bool femu_fn_same_text(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len <= a._length && b_len <= b._length)
  _ensures(return == (a_len == b_len && _forall(size_t k, k < b_len ==> a[k] == b[k])))
{
  if (a_len != b_len) return false;
  return femu_fn_starts_with(a, a_len, b, b_len);
}

/* The position of the last byte `b` of `s[0..len)`, or `len`. */
static inline size_t femu_fn_last_byte(_array const uint8_t *s, size_t len, uint8_t b)
  _requires(len <= s._length)
  _ensures(return <= len && (return == len || s[return] == b))
  _ensures(_forall(size_t k, ((return == len || k > return) && k < len) ==> s[k] != b))
{
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, (i <= k && k < len) ==> s[k] != b))
    _decreases(i)
  {
    size_t previous = i - 1U;
    if (s[previous] == b) return previous;
    i = previous;
  }
  return len;
}

/* Where the file name of the path `s[0..len)` starts: after its last slash or backslash. */
static inline size_t femu_fn_base_name(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len && (return == 0 || s[return - 1] == 47 || s[return - 1] == 92))
  _ensures(_forall(size_t k, (return <= k && k < len) ==> (s[k] != 47 && s[k] != 92)))
{
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, (i <= k && k < len) ==> (s[k] != 47 && s[k] != 92)))
    _decreases(i)
  {
    size_t previous = i - 1U;
    if (s[previous] == 47U || s[previous] == 92U) return i;
    i = previous;
  }
  return 0U;
}

/* The ASCII lower case of a byte. */
static inline uint8_t femu_fn_ascii_lower(uint8_t c)
  _ensures(return == FEMU_FN_LOWER(c))
{
  return c >= 65U && c <= 90U ? (uint8_t)(c + 32U) : c;
}

/* --- Deterministic event ids (femu_functions.c) --- */

/* FNV-1a of `s[0..len)` from the state `h`. */
static inline uint64_t femu_fn_fnv(_array const uint8_t *s, size_t len, uint64_t h)
  _requires(len <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == FnCore.fnv (reveal val_s) (SizeT.v $(len)) $(h)))
{
  uint64_t state = h;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant((_Bool)_inline_pulse($(state) == FnCore.fnv (reveal val_s) (SizeT.v $(i)) $(h)))
    _decreases(len - i)
  {
    state = (state ^ (uint64_t)s[i]) * 1099511628211ULL;
    i++;
  }
  return state;
}

/* --- Task durations (femu_functions.c) --- */

/* `fraction`, read from `digits` digits after the point, in billionths. */
static inline uint32_t femu_fn_nanos(uint32_t fraction, size_t digits)
  _requires(digits >= 1 && digits <= 9)
  _requires((_specint)fraction < (_specint)_inline_pulse(FnCore.ten (SizeT.v $(digits))))
  _ensures((_specint)return * (_specint)_inline_pulse(FnCore.ten (SizeT.v $(digits))) == (_specint)fraction * 1000000000)
{
  if (digits == 1U) return fraction * 100000000U;
  if (digits == 2U) return fraction * 10000000U;
  if (digits == 3U) return fraction * 1000000U;
  if (digits == 4U) return fraction * 100000U;
  if (digits == 5U) return fraction * 10000U;
  if (digits == 6U) return fraction * 1000U;
  if (digits == 7U) return fraction * 100U;
  if (digits == 8U) return fraction * 10U;
  return fraction;
}

/* --- Probe clocks (femu_functions_discovery.c, femu_functions_python.c) --- */

/* Whether `limit` seconds passed from the monotonic time `start` to `now`, each as seconds and nanoseconds. */
static inline bool femu_fn_probe_timed_out(int64_t start_s, int64_t start_ns, int64_t now_s, int64_t now_ns, int64_t limit)
  _requires(start_s >= 0 && now_s >= start_s && start_ns >= 0 && start_ns < 1000000000 && now_ns >= 0 && now_ns < 1000000000)
  _requires(limit >= 0 && limit <= 1000)
  _ensures(return == (((_specint)now_s - start_s) * 1000000000 + now_ns - start_ns >= (_specint)limit * 1000000000))
{
  int64_t passed = now_s - start_s;
  if (passed != limit) return passed > limit;
  return now_ns >= start_ns;
}

/* The middle of the binary search range `[lo, hi)`. */
static inline size_t femu_fn_search_mid(size_t lo, size_t hi)
  _requires(lo < hi)
  _ensures(lo <= return && return < hi && (_specint)return == ((_specint)lo + hi) / 2)
{
  return lo + (hi - lo) / 2U;
}

/* Whether an event in `state` runs or is about to run on a worker: leased (1) or running (2). */
static inline bool femu_fn_event_on_worker(uint32_t state)
  _ensures(return == (state == 1 || state == 2))
{
  return state == 1U || state == 2U;
}

/* The clock that an event's retries follow: the task clock for a task, the outbox clock otherwise. */
static inline uint64_t femu_fn_event_clock(bool task, uint64_t task_now, uint64_t now)
  _ensures(return == (task ? task_now : now))
{
  return task ? task_now : now;
}

/* Whether the window `(from, to]` of at most `most` scheduled runs can hold one. */
static inline bool femu_fn_catch_up_window(int64_t from, int64_t to, uint32_t most)
  _ensures(return == (from < to && most > 0))
{
  return to > from && most > 0U;
}

/* Whether the Windows interpreter probe may go on: under 30 seconds and at most 64 KiB in each output file. */
static inline bool femu_fn_probe_within(uint64_t passed_ms, int64_t out_bytes, int64_t err_bytes)
  _ensures(return == (passed_ms < 30000 && out_bytes <= 65536 && err_bytes <= 65536))
{
  return passed_ms < 30000U && out_bytes <= 65536 && err_bytes <= 65536;
}

/* The UTC calendar time `secs` seconds after 1970-01-01, to the minute, with the weekday (0 for Sunday). */
static inline void femu_fn_civil_time(int64_t secs, _out int64_t *year, _out uint32_t *month, _out uint32_t *day,
                                      _out uint32_t *hour, _out uint32_t *minute, _out uint32_t *weekday)
  _ensures(*month >= 1 && *month <= 12 && *day >= 1 && *day <= 31 && *hour <= 23 && *minute <= 59 && *weekday <= 6)
  _ensures(*year >= -400000000000LL && *year <= 399999999999LL)
  _ensures(FEMU_FN_DAYS(*year, *month, *day) == (_specint)_inline_pulse(Int64.v $(secs) / 86400))
  _ensures((_specint)*hour * 60 + *minute == (_specint)_inline_pulse((Int64.v $(secs) % 86400) / 60))
  _ensures((_specint)*weekday == (_specint)_inline_pulse((Int64.v $(secs) / 86400 + 4) % 7))
{
  int64_t days = femu_fn_div_euclid(secs, 86400);
  int64_t rest = femu_fn_rem_euclid(secs, 86400);
  femu_fn_civil_date(days, year, month, day);
  *hour = (uint32_t)(rest / 3600);
  *minute = (uint32_t)((rest % 3600) / 60);
  int64_t shifted = days + 4;
  *weekday = (uint32_t)(shifted - femu_fn_div_euclid(shifted, 7) * 7);
}

/* The UTC second of a local `time` on the day number `days` in a zone `offset` seconds ahead. */
static inline int64_t femu_fn_day_utc(int64_t days, int32_t time, int32_t offset)
  _requires(days >= -41000000000000LL && days <= 41000000000000LL)
  _ensures((_specint)return == (_specint)days * 86400 + time - offset)
{
  return days * 86400 + ((int64_t)time - (int64_t)offset);
}

/* The UTC second of a POSIX transition in year `y`, under the offset `offset` in force before it: rule `kind` 1 is
 * the `week`th weekday `dow` of `month`, 2 is day `day` (1 to 365) without February 29, anything else is the day `day`
 * counted from 0; `time` is the local second of that day (FnCore.trans_day). */
static inline int64_t femu_fn_transition_utc(uint32_t kind, uint32_t month, uint32_t week, uint32_t dow, uint32_t day,
                                             int32_t time, int64_t y, int32_t offset)
  _requires(y >= -100000000000LL && y <= 100000000000LL && day <= 366)
  _requires(kind == 1 ==> (month >= 1 && month <= 12 && week >= 1 && week <= 5 && dow <= 6))
  _ensures(_forall(_specint dim, dim == ((month == 1 || month == 3 || month == 5 || month == 7 || month == 8 || month == 10 || month == 12)
                                 ? 31 : (month == 2 ? 28 + (_specint)_inline_pulse(FnCore.leap (Int64.v $(y))) : 30)) ==>
           (_specint)return - time + offset == 86400 * (_specint)_inline_pulse(
             FnCore.trans_day (UInt32.v $(kind)) (UInt32.v $(month)) (UInt32.v $(week)) (UInt32.v $(dow)) (UInt32.v $(day)) (Int64.v $(y)) $(dim))))
{
  if (kind == 1U) {
    int64_t first = femu_fn_civil_days(y, month, 1U);
    int64_t shifted = first + 4;
    uint32_t weekday = (uint32_t)(shifted - femu_fn_div_euclid(shifted, 7) * 7);
    return femu_fn_day_utc(first + (int64_t)femu_fn_mwd_day(dow, week, weekday, femu_fn_days_in_month(y, month)) - 1, time, offset);
  }
  int64_t days = femu_fn_civil_days(y, 1U, 1U) + (int64_t)day;
  if (kind != 2U) return femu_fn_day_utc(days, time, offset);
  if (day > 59U && femu_fn_leap_year(y)) return femu_fn_day_utc(days, time, offset);
  return femu_fn_day_utc(days - 1, time, offset);
}

/* The state of the event id stream of a seed: FNV-1a of `s[0..len)`, then its length mixed in. */
static inline uint64_t femu_fn_stream_seed(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == FStar.UInt64.logxor (FnCore.fnv (reveal val_s) (SizeT.v $(len)) 14695981039346656037uL)
                                (FStar.UInt64.mul_mod (FStar.UInt64.uint_to_t (SizeT.v $(len) % pow2 64)) 11400714819323198485uL)))
{
  return femu_fn_fnv(s, len, 14695981039346656037ULL) ^ ((uint64_t)len * 11400714819323198485ULL);
}

/* The splitmix64 output for a stream state (FnCore.stream). */
static inline uint64_t femu_fn_stream_mix(uint64_t state)
  _ensures((_Bool)_inline_pulse($(return) == FnCore.stream $(state)))
{
  uint64_t a = (state ^ (state >> 30U)) * 13787848793156543929ULL;
  uint64_t b = (a ^ (a >> 27U)) * 10723151780598845931ULL;
  return b ^ (b >> 31U);
}

/* --- Decisions of the schedule calendar (femu_functions.c) --- */

/* The multiple of `unit` at or below `a`. */
static inline int64_t femu_fn_floor_to(int64_t a, int64_t unit)
  _requires(unit > 0 && a >= -9223372036854775807LL + unit)
  _ensures(return <= a && (_specint)a < (_specint)return + unit)
  _ensures((_specint)return + unit == FEMU_FN_NEXT_MULTIPLE(a, unit))
{
  int64_t q = femu_fn_div_euclid(a, unit);
  _ghost_stmt(FnCore.floor_is (Int64.v $(a)) (Int64.v $(q)) (Int64.v $(unit)));
  return q * unit;
}

/* The start of the minute after `secs`: false for the last minutes of the int64 range. */
static inline bool femu_fn_next_minute(int64_t secs, _out int64_t *next)
  _ensures(return == (FEMU_FN_NEXT_MULTIPLE(secs, 60) <= 9223372036854775740LL))
  _ensures((_specint)*next == (return ? FEMU_FN_NEXT_MULTIPLE(secs, 60) : 0))
{
  *next = 0;
  int64_t minute = femu_fn_div_euclid(secs, 60);
  _ghost_stmt(FnCore.floor_is (Int64.v $(secs)) (Int64.v $(minute)) 60);
  if (minute >= (9223372036854775807LL - 60) / 60) return false;
  *next = (minute + 1) * 60;
  return true;
}

/* Seconds as milliseconds: false when they do not fit an int64. */
static inline bool femu_fn_seconds_ms(int64_t secs, _out int64_t *ms)
  _ensures(return == ((_specint)secs * 1000 >= -9223372036854775807 - 1 && (_specint)secs * 1000 <= 9223372036854775807))
  _ensures((_specint)*ms == (return ? (_specint)secs * 1000 : 0))
{
  *ms = 0;
  if (secs > 9223372036854775LL || secs < -9223372036854775LL) return false;
  *ms = secs * 1000;
  return true;
}

/* Where a TZif zone takes its offset at an instant from: 0 for the zone's first offset, 1 for the footer's standard
 * offset, 2 for the footer's yearly rule, 3 for the transition table. `before` is whether the instant precedes the
 * first of `count` transitions, `after` whether it follows the last. */
static inline uint32_t femu_fn_zone_source(uint32_t count, bool before, bool after, bool footer, bool footer_dst)
  _ensures(count == 0 ==> return == ((footer && !footer_dst) ? 1 : 0))
  _ensures(count > 0 ==> return == (before ? 0 : ((after && footer) ? (footer_dst ? 2 : 1) : 3)))
{
  if (count == 0U) return footer && !footer_dst ? 1U : 0U;
  if (before) return 0U;
  if (after && footer) return footer_dst ? 2U : 1U;
  return 3U;
}

/* `power` when a cron range from `lo` in steps of `step` names `k`, otherwise 0. */
static inline uint64_t femu_fn_cron_bit(uint32_t lo, uint32_t step, uint32_t k, uint64_t power)
  _requires(step > 0)
  _ensures(return == (k >= lo && step > 0 && (k - lo) % step == 0 ? power : 0))
{
  if (k < lo) return 0U;
  if ((k - lo) % step != 0U) return 0U;
  return power;
}

/* The sum of the powers of two the range names below `end` (FnCore.cron). */
static inline uint64_t femu_fn_cron_sum(uint32_t lo, uint32_t step, uint32_t end)
  _requires(step > 0 && end <= 63)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCore.cron (UInt32.v $(lo)) (UInt32.v $(step)) (UInt32.v $(end))))
{
  uint64_t mask = 0U;
  uint64_t power = 1U;
  uint32_t k = 0U;
  while (k < end)
    _invariant(k <= end && end <= 63 && step > 0)
    _invariant((_specint)power == (_specint)_inline_pulse(pow2 (UInt32.v $(k))))
    _invariant((_specint)mask == (_specint)_inline_pulse(FnCore.cron (UInt32.v $(lo)) (UInt32.v $(step)) (UInt32.v $(k))))
    _decreases(end - k)
  {
    _ghost_stmt(FnCore.cron_step (UInt32.v $(lo)) (UInt32.v $(step)) (UInt32.v $(k)));
    mask = mask + femu_fn_cron_bit(lo, step, k, power);
    power = power * 2U;
    k++;
  }
  return mask;
}

/* The mask of every `step`th bit from `lo` to `hi` (a cron range). */
static inline uint64_t femu_fn_cron_mask(uint32_t lo, uint32_t hi, uint32_t step)
  _requires(lo <= hi && hi <= 62 && step > 0)
  _ensures(_forall(_specint j, (0 <= j && j < 64) ==> (FEMU_FN_BIT_AT(return, j) == (lo <= j && j <= hi && step > 0 && (j - lo) % step == 0))))
{
  uint64_t mask = femu_fn_cron_sum(lo, step, hi + 1U);
  _ghost_stmt(FnCore.cron_is (UInt32.v $(lo)) (UInt32.v $(step)) (UInt32.v $(hi)) (UInt64.v $(mask)));
  return mask;
}

/* The retry delays of a schedule in seconds: 5 and 3600 when neither is set, else the set ones with the upper one
 * raised to the lower. */
static inline uint64_t femu_fn_schedule_delays(uint64_t lower, uint64_t upper, _out uint64_t *most)
  _ensures(return == ((lower == 0 && upper == 0) ? 5 : lower))
  _ensures(*most == ((lower == 0 && upper == 0) ? 3600 : (upper < lower ? lower : upper)))
{
  if (lower == 0U && upper == 0U) {
    *most = 3600U;
    return 5U;
  }
  *most = upper < lower ? lower : upper;
  return lower;
}

/* --- Decisions of the outbox (femu_functions.c) --- */

/* Whether a task attempt is past its attempt limit, where only the retry time budget keeps it going. */
static inline bool femu_fn_task_extended(bool task, uint32_t attempt, uint32_t limit)
  _ensures(return == (task && attempt >= limit))
{
  return task && attempt >= limit;
}

/* Whether a failed event runs again: `more` attempts are left and, past a task's attempt limit, its time budget is
 * set and not spent at `now`. */
static inline bool femu_fn_may_retry(bool more, bool extended, uint64_t budget, uint64_t now, uint64_t expiry)
  _ensures(return == (more && (!extended || (budget > 0 && now <= expiry))))
{
  if (!extended) return more;
  return more && budget > 0U && now <= expiry;
}

/* The action that ends an attempt: complete (2), schedule a retry (3) or dead-letter (4) (femu_fn_event_action_t). */
static inline uint8_t femu_fn_completion_action(bool ok, bool retry)
  _ensures(return == (ok ? 2 : (retry ? 3 : 4)))
{
  if (ok) return 2U;
  return retry ? 3U : 4U;
}

/* The total that a retired event of `state` counts in: 1 succeeded events, 2 failed tasks, 3 dead-lettered events,
 * 0 none. */
static inline uint32_t femu_fn_retired_total(uint32_t state, bool task)
  _ensures(return == (state == 4 ? (task ? 0 : 1) : (state == 5 ? (task ? 2 : 3) : 0)))
{
  if (state == 4U) return task ? 0U : 1U;
  if (state == 5U) return task ? 2U : 3U;
  return 0U;
}

/* Whether the event `seq` is the wanted task and never started: pending (0) with no attempt. */
static inline bool femu_fn_task_cancellable(uint64_t seq, uint64_t wanted, bool task, uint32_t state, uint32_t attempt)
  _ensures(return == (seq == wanted && task && state == 0 && attempt == 0))
{
  return seq == wanted && task && state == 0U && attempt == 0U;
}

/* --- Decisions of the manifest (femu_functions.c) --- */

/* The generation of a manifest entry: 2 for the integer 2, else 1. */
static inline uint32_t femu_fn_generation(bool is_int, int64_t value)
  _ensures(return == ((is_int && value == 2) ? 2 : 1))
{
  return is_int && value == 2 ? 2U : 1U;
}

/* The events a function takes at once by default: 80 for a generation 2 function with a whole CPU, else 1. */
static inline uint32_t femu_fn_default_concurrency(uint32_t generation, bool full_cpu)
  _ensures(return == ((generation == 1 || !full_cpu) ? 1 : 80))
{
  return generation == 1U || !full_cpu ? 1U : 80U;
}

/* Why a configured concurrency is refused: 1 for a bad number (0) or generation 1, 2 for more than one event on less
 * than a CPU, 0 when it is accepted. */
static inline uint32_t femu_fn_concurrency_refusal(uint32_t wanted, uint32_t generation, bool full_cpu)
  _ensures(return == ((wanted == 0 || generation == 1) ? 1 : ((!full_cpu && wanted != 1) ? 2 : 0)))
{
  if (wanted == 0U || generation == 1U) return 1U;
  if (!full_cpu && wanted != 1U) return 2U;
  return 0U;
}

/* Whether a callable enforces an App Check option: it is set to true, or an option of the callable is undetermined. */
static inline bool femu_fn_app_check_on(bool is_bool, bool value, bool undetermined)
  _ensures(return == (undetermined || (is_bool && value)))
{
  return undetermined || (is_bool && value);
}

/* The time zone of a schedule: 1 the configured default, 2 US Pacific, 3 the one the trigger names, 0 UTC. */
static inline uint32_t femu_fn_zone_choice(bool unset, bool configured, bool pacific, bool named)
  _ensures(return == ((unset && configured) ? 1 : (pacific ? 2 : (named ? 3 : 0))))
{
  if (unset && configured) return 1U;
  if (pacific) return 2U;
  return named ? 3U : 0U;
}

/* Whether `s[0..len)` is some text before `suffix[0..n)`. */
static inline bool femu_fn_has_suffix(_array const uint8_t *s, size_t len, _array const uint8_t *suffix, size_t n)
  _requires(len <= s._length && n <= suffix._length)
  _ensures(return == (n < len && _forall(size_t k, k < n ==> s[len - n + k] == suffix[k])))
{
  if (n >= len) return false;
  size_t from = len - n;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n < len && from == len - n && len <= s._length && n <= suffix._length)
    _invariant(_forall(size_t k, k < i ==> s[len - n + k] == suffix[k]))
    _decreases(n - i)
  {
    if (s[from + i] != suffix[i]) return false;
    i++;
  }
  return true;
}

/* The kind of the path pattern segment `s[at..end)`: 1 for `*`, 2 for `**`, 3 for a capture, 0 for a literal. */
static inline uint32_t femu_fn_segment_shape(_array const uint8_t *s, size_t at, size_t end)
  _requires(at < end && end <= s._length)
  _ensures(return == ((end - at == 1 && s[at] == 42) ? 1 : ((end - at == 2 && s[at] == 42 && s[at + 1] == 42) ? 2 : (s[at] == 123 ? 3 : 0))))
{
  uint8_t first = s[at];
  if (first == 123U) return 3U;
  if (first != 42U) return 0U;
  if (end - at == 1U) return 1U;
  if (end - at == 2U && s[at + 1U] == 42U) return 2U;
  return 0U;
}

/* Whether a TZif file of `total` bytes and version byte `version` has room for a second header after the first data
 * block of `first` bytes. */
static inline bool femu_fn_tzif_second(uint8_t version, uint64_t first, uint64_t total)
  _ensures(return == (version >= 50 && version <= 52 && (_specint)first + 88 <= total))
{
  return version >= 50U && version <= 52U && total >= 88U && first <= total - 88U;
}

/* --- Retry policies (femu_functions.c, `fireemu-core-events/src/retry.rs`) --- */

typedef struct femu_fn_retry_policy_s {
  uint32_t max_attempts;
  uint64_t min_backoff_ms;
  uint64_t max_backoff_ms;
  uint32_t max_doublings;
} femu_fn_retry_policy_t;

#ifndef FEMU_FN_MAX_PATTERN_SEGS
#define FEMU_FN_MAX_PATTERN_SEGS 64U
#endif

/* 1. Firestore Document Trigger PathPattern (`fireemu-core-functions/src/pattern.rs`) */
typedef enum {
  FEMU_FN_SEG_LITERAL = 0,
  FEMU_FN_SEG_SINGLE_WILDCARD = 1, /* `*` */
  FEMU_FN_SEG_MULTI_WILDCARD = 2,  /* `**` (final segment only) */
  FEMU_FN_SEG_CAPTURE = 3,         /* `{param}` or `{param=*}` */
  FEMU_FN_SEG_MULTI_CAPTURE = 4    /* `{name=**}` (final segment only) */
} femu_fn_seg_kind_t;

typedef struct {
  femu_fn_seg_kind_t kind;
  char text[128]; /* literal value or capture variable name */
} femu_fn_pattern_seg_t;

typedef struct {
  uint32_t seg_count;
  bool ends_with_multi;
  femu_fn_pattern_seg_t segs[FEMU_FN_MAX_PATTERN_SEGS];
} femu_fn_pattern_t;

static inline uint32_t femu_fn_max_instances(
    bool integer, int64_t value)
  _ensures(return ==
    (!integer || value <= 0 ? 0 :
     value > 4294967295LL ? 4294967295LL : value))
{
  if (!integer || value <= 0) return 0U;
  if (value > 4294967295LL) return UINT32_MAX;
  return (uint32_t)value;
}

static inline bool femu_fn_max_instances_refused(
    bool configured, bool present, bool integer, int64_t value)
  _ensures(return ==
    (configured && present && (!integer || value < 0)))
{
  return configured && present && (!integer || value < 0);
}

#endif
