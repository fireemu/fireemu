#include "femu_clock.h"

/* --- C-with-PAL Verified Proleptic Gregorian Calendar Kernels --- */

uint32_t femu_days_in_month_u32(uint32_t year, uint32_t month)
  _requires(year <= 9999U && month >= 1U && month <= 12U)
  _ensures(return >= 28U && return <= 31U)
{
  if (month == 2U) {
    return femu_is_leap_year_u32(year) ? 29U : 28U;
  }
  if (month == 4U || month == 6U || month == 9U || month == 11U) {
    return 30U;
  }
  return 31U;
}

bool femu_valid_rfc3339_fields(uint32_t year,
                               uint32_t month,
                               uint32_t day,
                               uint32_t hour,
                               uint32_t minute,
                               uint32_t second,
                               uint32_t nanos,
                               uint32_t off_hour,
                               uint32_t off_min)
  _ensures(return ==> (year <= 9999U && month >= 1U && month <= 12U &&
                       day >= 1U && day <= 31U && hour <= 23U &&
                       minute <= 59U && second <= 59U && nanos <= 999999999U &&
                       off_hour <= 23U && off_min <= 59U))
{
  if (year > 9999U || month < 1U || month > 12U) {
    return false;
  }
  uint32_t dim = femu_days_in_month_u32(year, month);
  if (day < 1U || day > dim) {
    return false;
  }
  if (hour > 23U || minute > 59U || second > 59U || nanos > 999999999U) {
    return false;
  }
  if (off_hour > 23U || off_min > 59U) {
    return false;
  }
  return true;
}

static inline uint32_t clock_pair(uint8_t tens, uint8_t units)
  _requires(tens >= 48 && tens <= 57 && units >= 48 && units <= 57)
  _ensures(return == (tens - 48) * 10 + (units - 48) && return <= 99)
{
  return ((uint32_t)tens - 48U) * 10U + ((uint32_t)units - 48U);
}

/* Portable unsigned -> two's-complement signed 64-bit bit-reinterpretation */
static int64_t u64_to_i64_bits(uint64_t u)
  _ensures(u <= 9223372036854775807 ==> return == u)
  _ensures(u > 9223372036854775807 ==> return == u - 18446744073709551616)
{
  if (u <= 9223372036854775807ULL) {
    return (int64_t)u;
  }
  return (int64_t)(u - 9223372036854775808ULL) - 9223372036854775807LL - 1LL;
}

/* Floor division and its remainder for a positive divisor: `a == q * b + r` with `0 <= r < b`. */
_include_pulse(FemuClockEuclid,
  (* Total forms of the floor division and remainder of F*, which C contracts can name for any divisor. *)
  let fdiv (a b: int) : int = if b > 0 then a / b else 0
  let fmod (a b: int) : int = if b > 0 then a % b else 0
  let uniq (a b q r: int) : Lemma (requires b > 0 /\ a == q * b + r /\ 0 <= r /\ r < b) (ensures a / b == q /\ a % b == r) =
    FStar.Math.Lemmas.lemma_div_plus r q b; FStar.Math.Lemmas.small_div r b;
    FStar.Math.Lemmas.lemma_mod_plus r q b; FStar.Math.Lemmas.small_mod r b
  (* C division truncates toward zero; one step down from a negative remainder gives the floor. *)
  let split (a b: int) : Lemma (requires b > 0)
      (ensures (let q = FStar.Int.(a /- b) in let r = a - q * b in
                (r + b > 0) /\ (r < b) /\ ((r < 0) ==> ((fdiv a b == q - 1) /\ (fmod a b == r + b)))
                /\ ((r >= 0) ==> ((fdiv a b == q) /\ (fmod a b == r))))) =
    let m = abs a in
    FStar.Math.Lemmas.euclidean_division_definition m b;
    FStar.Math.Lemmas.modulo_range_lemma m b;
    if a >= 0 then uniq a b (m / b) (m % b)
    else if m % b = 0 then uniq a b (- (m / b)) 0
    else uniq a b (- (m / b) - 1) (b - m % b)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

static int64_t div_euclid_i64(int64_t a, int64_t b)
  _requires(b > 0)
  _ensures((_Bool)_inline_pulse(Int64.v $(return) == FemuClockEuclid.fdiv (Int64.v $(a)) (Int64.v $(b))))
{
  _ghost_stmt(FemuClockEuclid.split (Int64.v $(a)) (Int64.v $(b)));
  int64_t q = a / b;
  int64_t r = a % b;
  if (r < 0LL) {
    q -= 1LL;
  }
  return q;
}

static int64_t rem_euclid_i64(int64_t a, int64_t b)
  _requires(b > 0)
  _ensures(return >= 0 && return < b)
  _ensures((_Bool)_inline_pulse(Int64.v $(return) == FemuClockEuclid.fmod (Int64.v $(a)) (Int64.v $(b))))
{
  _ghost_stmt(FemuClockEuclid.split (Int64.v $(a)) (Int64.v $(b)));
  int64_t r = a % b;
  if (r < 0LL) {
    r += b;
  }
  return r;
}

/* The range rule that a two-digit RFC 3339 field starting at `at` failed once its first digit is there: 1 month,
 * 2 day, 3 hour, 4 minute, 5 second; 0 for any other offset. */
static inline uint8_t clock_field_range(size_t at)
  _ensures(return == (at == 5 ? 1 : (at == 8 ? 2 : (at == 11 ? 3 : (at == 14 ? 4 : (at == 17 ? 5 : 0))))))
{
  if (at == 5U) return 1U;
  if (at == 8U) return 2U;
  if (at == 11U) return 3U;
  if (at == 14U) return 4U;
  if (at == 17U) return 5U;
  return 0U;
}

/* What a numeric offset lacks `d` bytes after its sign: 1 the offset hour, 2 the `:`, 3 the offset minute, 4 the
 * range +-23:59 (at the end, from the hour digits `h1` `h2` and the first minute digit `m1`), 0 nothing (end of input). */
static inline uint8_t clock_offset_expect(size_t d, uint8_t h1, uint8_t h2, uint8_t m1)
  _ensures(return == ((d == 1 || d == 2) ? 1 : (d == 3 ? 2 : ((d == 4 || d == 5) ? 3 :
                      ((d == 6 && (h1 > 50 || (h1 == 50 && h2 > 51) || m1 > 53)) ? 4 : 0)))))
{
  if (d == 1U || d == 2U) return 1U;
  if (d == 3U) return 2U;
  if (d == 4U || d == 5U) return 3U;
  if (d == 6U && (h1 > 50U || (h1 == 50U && h2 > 51U) || m1 > 53U)) return 4U;
  return 0U;
}

/* What resuming a virtual clock does: 2 nothing (it follows its source and does not sync to the wall clock), else
 * publish the current reading (0) or the wall instant (1). */
static inline uint8_t clock_resume_target(bool sync_to_wall, bool following)
  _ensures(return == (sync_to_wall ? 1 : (following ? 2 : 0)))
{
  if (sync_to_wall) return 1U;
  if (following) return 2U;
  return 0U;
}

/* Exact 128-bit checked signed addition: false, and zero in `out`, when the sum leaves the signed 128-bit range. */
bool femu_i128_checked_add(femu_i128_t a, femu_i128_t b, femu_i128_t *out)
{
  _ghost_stmt(FemuClockLimbs.add_split (Int64.v $(a.hi)) (UInt64.v $(a.lo)) (Int64.v $(b.hi)) (UInt64.v $(b.lo)));
  _ghost_stmt(FemuClockLimbs.limb_range (Int64.v $(a.hi) + Int64.v $(b.hi) + FemuClockLimbs.carry_of (UInt64.v $(a.lo)) (UInt64.v $(b.lo))) ((UInt64.v $(a.lo) + UInt64.v $(b.lo)) % 18446744073709551616));
  uint64_t sum_lo = a.lo + b.lo;
  int64_t ah = a.hi;
  int64_t bh = b.hi;
  /* Fold the carry out of the low limbs into one high limb; both at the maximum overflow whatever follows. */
  if (b.lo > 18446744073709551615ULL - a.lo) {
    if (bh < 9223372036854775807LL) {
      bh = bh + 1;
    } else if (ah < 9223372036854775807LL) {
      ah = ah + 1;
    } else {
      out->hi = 0;
      out->lo = 0U;
      return false;
    }
  }
  if ((bh > 0 && ah > 9223372036854775807LL - bh) || (bh < 0 && ah < -9223372036854775807LL - 1LL - bh)) {
    out->hi = 0;
    out->lo = 0U;
    return false;
  }
  out->hi = ah + bh;
  out->lo = sum_lo;
  return true;
}

bool femu_i128_checked_sub(femu_i128_t a, femu_i128_t b, femu_i128_t *out)
{
  _ghost_stmt(FemuClockLimbs.sub_split (Int64.v $(a.hi)) (UInt64.v $(a.lo)) (Int64.v $(b.hi)) (UInt64.v $(b.lo)));
  _ghost_stmt(FemuClockLimbs.limb_range (Int64.v $(a.hi) - Int64.v $(b.hi) - FemuClockLimbs.borrow_of (UInt64.v $(a.lo)) (UInt64.v $(b.lo))) ((UInt64.v $(a.lo) - UInt64.v $(b.lo)) % 18446744073709551616));
  uint64_t diff_lo = a.lo - b.lo;
  int64_t ah = a.hi;
  int64_t bh = b.hi;
  /* Fold the borrow from the low limbs into one high limb; the minimum less the maximum less one overflows. */
  if (a.lo < b.lo) {
    if (bh < 9223372036854775807LL) {
      bh = bh + 1;
    } else if (ah > -9223372036854775807LL - 1LL) {
      ah = ah - 1;
    } else {
      out->hi = 0;
      out->lo = 0U;
      return false;
    }
  }
  if ((bh < 0 && ah > 9223372036854775807LL + bh) || (bh > 0 && ah < -9223372036854775807LL - 1LL + bh)) {
    out->hi = 0;
    out->lo = 0U;
    return false;
  }
  out->hi = ah - bh;
  out->lo = diff_lo;
  return true;
}

/* Multiply `uint64_t` by `uint32_t` into exact `femu_u128_t` */
static femu_u128_t u64_mul_u32(uint64_t a, uint32_t b)
  _ensures((_Bool)_inline_pulse(FemuClockLimbs.v128 (UInt64.v $(return.hi)) (UInt64.v $(return.lo)) == UInt64.v $(a) * UInt32.v $(b)))
{
  uint64_t a_lo = a % 4294967296ULL;
  uint64_t a_hi = a / 4294967296ULL;
  _ghost_stmt(FemuClockLimbs.mul_split (UInt64.v $(a_hi)) (UInt64.v $(a_lo)) (UInt32.v $(b)));
  uint64_t p0 = a_lo * (uint64_t)b;
  uint64_t p1 = a_hi * (uint64_t)b;
  _ghost_stmt(FemuClockLimbs.mul_join (UInt64.v $(p1)) (UInt64.v $(p0)));
  uint64_t shifted = (p1 % 4294967296ULL) * 4294967296ULL;
  uint64_t lo = p0 + shifted;
  uint64_t carry = 0U;
  if (shifted > 18446744073709551615ULL - p0) carry = 1U;
  uint64_t hi = p1 / 4294967296ULL + carry;
  femu_u128_t r = {hi, lo};
  return r;
}

/* Reads `count` (2 or 4) decimal digits at `*pos`, the fields of a date, advancing `*pos` past each digit. On a
 * missing digit `*pos` stops at it (the offset the parser reports) and `*out_val` is 0. */
static bool parse_digits_u32(_array const uint8_t *b, size_t len, size_t *pos, size_t count, _out uint32_t *out_val)
  _requires(b._length == len && *pos <= len && (count == 2 || count == 4))
  _ensures(*pos >= _old(*pos) && *pos <= len && (_specint)*pos - (_specint)_old(*pos) <= (_specint)count)
  _ensures(_forall(size_t k, _old(*pos) <= k && k < *pos ==> b[k] >= 48 && b[k] <= 57))
  _ensures(return == ((_specint)*pos - (_specint)_old(*pos) == (_specint)count))
  _ensures(!return ==> (*out_val == 0 && (*pos == len || b[*pos] < 48 || b[*pos] > 57)))
  _ensures(return && count == 2 ==> *out_val == (b[_old(*pos)] - 48) * 10 + (b[_old(*pos) + 1] - 48))
  _ensures(return && count == 4 ==> *out_val == ((b[_old(*pos)] - 48) * 10 + (b[_old(*pos) + 1] - 48)) * 100 +
                                                (b[_old(*pos) + 2] - 48) * 10 + (b[_old(*pos) + 3] - 48))
{
  size_t start = *pos;
  *out_val = 0U;
  size_t i = 0U;
  while (i < count)
    _invariant(b._length == len && start == _old(*pos) && i <= count)
    _invariant((_specint)*pos == (_specint)start + (_specint)i && (_specint)start + (_specint)i <= (_specint)len)
    _invariant(_forall(size_t k, start <= k && k < *pos ==> b[k] >= 48 && b[k] <= 57))
    _invariant(*out_val == 0)
    _decreases(count - i)
  {
    if (*pos >= len) return false;
    uint8_t ch = b[*pos];
    if (ch < 48U || ch > 57U) return false;
    *pos = *pos + 1U;
    i = i + 1U;
  }
  uint32_t pair = clock_pair(b[start], b[start + 1U]);
  if (count == 2U) {
    *out_val = pair;
    return true;
  }
  *out_val = pair * 100U + clock_pair(b[start + 2U], b[start + 3U]);
  return true;
}

/* Consumes byte `want` at `*pos`. */
static bool expect_byte(_array const uint8_t *b, size_t len, size_t *pos, uint8_t want)
  _requires(b._length == len)
  _ensures(return == (_old(*pos) < len && b[_old(*pos)] == want))
  _ensures(return ==> (_specint)*pos == (_specint)_old(*pos) + 1)
  _ensures(!return ==> *pos == _old(*pos))
{
  if (*pos >= len) return false;
  if (b[*pos] != want) return false;
  *pos = *pos + 1U;
  return true;
}

/* Writes the low `width` decimal digits of `v`, most significant first. */
static void write_ndigits(_array uint8_t *dst, uint32_t v, size_t width)
  _requires(width <= dst._length && width <= 10)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(size_t k, k < width ==> (_specint)dst[k] == 48 + (_specint)_inline_pulse(FemuClockLimbs.digit (UInt32.v $(v)) (SizeT.v $(width) - 1 - SizeT.v $(k)))))
  _ensures(_forall(size_t k, width <= k && k < dst._length ==> dst[k] == _old(dst[k])))
{
  uint32_t cur = v;
  size_t i = width;
  while (i > 0U)
    _invariant(dst._length == _old(dst._length) && i <= width && width <= dst._length && width <= 10)
    _invariant((_specint)cur == (_specint)_inline_pulse(UInt32.v $(v) / FemuClockLimbs.pow10 (SizeT.v $(width) - SizeT.v $(i))))
    _invariant(_forall(size_t k, i <= k && k < width ==> (_specint)dst[k] == 48 + (_specint)_inline_pulse(FemuClockLimbs.digit (UInt32.v $(v)) (SizeT.v $(width) - 1 - SizeT.v $(k)))))
    _invariant(_forall(size_t k, width <= k && k < dst._length ==> dst[k] == _old(dst[k])))
    _decreases(i)
  {
    _ghost_stmt(FemuClockLimbs.digit_step (UInt32.v $(v)) (SizeT.v $(width) - SizeT.v $(i)));
    dst[i - 1U] = (uint8_t)(48U + cur % 10U);
    cur = cur / 10U;
    i = i - 1U;
  }
}

/* Writes the low two decimal digits of `v` into `dst[0..1]` as ASCII, leaving the rest of `dst` unchanged. */
static void write_2digits(_array uint8_t *dst, uint32_t v)
  _requires(dst._length >= 2)
  _ensures(dst._length == _old(dst._length))
  _ensures((_specint)dst[0] == 48 + (_specint)((v / 10U) % 10U))
  _ensures((_specint)dst[1] == 48 + (_specint)(v % 10U))
  _ensures(_forall(size_t k, 2 <= k && k < dst._length ==> dst[k] == _old(dst[k])))
{
  dst[0] = (uint8_t)(48U + (v / 10U) % 10U);
  dst[1] = (uint8_t)(48U + (v % 10U));
}

int64_t femu_days_from_civil(int64_t year, uint32_t month, uint32_t day)
{
  if (year < FEMU_CIVIL_MIN_YEAR) year = FEMU_CIVIL_MIN_YEAR;
  if (year > FEMU_CIVIL_MAX_YEAR) year = FEMU_CIVIL_MAX_YEAR;
  if (month < 1U) month = 1U;
  if (month > 12U) month = 12U;
  if (day < 1U) day = 1U;
  if (day > 31U) day = 31U;
  int64_t y = year;
  if (month <= 2U) y = year - 1LL;
  int64_t era = div_euclid_i64(y, 400LL);
  int64_t yoe = rem_euclid_i64(y, 400LL);
  int64_t mp = ((int64_t)month + 9LL) % 12LL;
  int64_t doy = (153LL * mp + 2LL) / 5LL + (int64_t)day - 1LL;
  int64_t doe = yoe * 365LL + yoe / 4LL - yoe / 100LL + doy;
  return era * 146097LL + doe - 719468LL;
}

/* The year of the era (0-399) and the day of that year counted from March 1 (0-365), of a day of the era. */
static int64_t femu_civil_doy(int64_t doe, _out int64_t *yoe_out)
  _requires(doe >= 0 && doe < 146097)
  _ensures((_specint)*yoe_out == (_specint)_inline_pulse(FemuCivil.yoe_d (Int64.v $(doe))))
  _ensures((_specint)return == (_specint)_inline_pulse(FemuCivil.doy_d (Int64.v $(doe))))
  _ensures(*yoe_out >= 0 && *yoe_out <= 399 && return >= 0 && return <= 365)
{
  _ghost_stmt(FemuCivil.doe_bounds (Int64.v $(doe)));
  int64_t yoe = (doe - doe / 1460LL + doe / 36524LL - doe / 146096LL) / 365LL;
  *yoe_out = yoe;
  return doe - (365LL * yoe + yoe / 4LL - yoe / 100LL);
}

/* The month (1-12) and the day of the month (1-31) of a day of the year counted from March 1. */
static uint32_t femu_civil_month_day(int64_t doy, _out uint32_t *day_out)
  _requires(doy >= 0 && doy <= 365)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuCivil.month_d (Int64.v $(doy))))
  _ensures((_specint)*day_out == (_specint)_inline_pulse(FemuCivil.day_d (Int64.v $(doy))))
  _ensures(return >= 1 && return <= 12 && *day_out >= 1 && *day_out <= 31)
{
  _ghost_stmt(FemuCivil.doy_bounds (Int64.v $(doy)));
  int64_t mp = (5LL * doy + 2LL) / 153LL;
  *day_out = (uint32_t)(doy - (153LL * mp + 2LL) / 5LL + 1LL);
  int64_t m = mp - 9LL;
  if (mp < 10LL) m = mp + 3LL;
  return (uint32_t)m;
}

/* The civil date of a day number, clamped into the domain: proleptic Gregorian year, month 1-12, day 1-31. */
static void femu_civil_parts(int64_t days, _out int64_t *out_year, _out uint32_t *out_month, _out uint32_t *out_day)
  _ensures((_specint)*out_year == (_specint)_inline_pulse(FemuCivil.year_of (Int64.v $(days))))
  _ensures((_specint)*out_month == (_specint)_inline_pulse(FemuCivil.month_of (Int64.v $(days))))
  _ensures((_specint)*out_day == (_specint)_inline_pulse(FemuCivil.day_of (Int64.v $(days))))
{
  _ghost_stmt(FemuCivil.era_bounds (Int64.v $(days)));
  int64_t d = days;
  if (d < FEMU_CIVIL_MIN_DAYS) d = FEMU_CIVIL_MIN_DAYS;
  if (d > FEMU_CIVIL_MAX_DAYS) d = FEMU_CIVIL_MAX_DAYS;
  int64_t z = d + 719468LL;
  int64_t era = div_euclid_i64(z, 146097LL);
  int64_t doe = rem_euclid_i64(z, 146097LL);
  int64_t yoe = 0;
  int64_t doy = femu_civil_doy(doe, &yoe);
  uint32_t day = 0U;
  uint32_t month = femu_civil_month_day(doy, &day);
  int64_t y = yoe + era * 400LL;
  if (month <= 2U) y = y + 1LL;
  *out_year = y;
  *out_month = month;
  *out_day = day;
}

/* The (deadline, seq) order of the timer heap: signed high limb, then unsigned low limb, then sequence number. */
static inline bool femu_timer_before(int64_t ahi, uint64_t alo, uint64_t aseq, int64_t bhi, uint64_t blo, uint64_t bseq)
  _ensures(return == (ahi < bhi || (ahi == bhi && (alo < blo || (alo == blo && aseq < bseq)))))
{
  if (ahi != bhi) return ahi < bhi;
  if (alo != blo) return alo < blo;
  return aseq < bseq;
}

/* --- Deterministic `(deadline, seq)` min-heap: the proved operations --- */

void femu_timer_queue_init(femu_timer_queue_t *q) {
  q->count = 0U;
  q->next_seq = 0ULL;
}

femu_clock_err_t femu_timer_queue_schedule(femu_timer_queue_t *q,
                                           femu_i128_t deadline,
                                           uint64_t timer_id,
                                           uint64_t user_tag) {
  if (q->count >= FEMU_TIMER_QUEUE_MAX_ITEMS || q->next_seq == 18446744073709551615ULL) {
    return FEMU_CLOCK_ERR_TIMER_FULL;
  }
  uint32_t idx = q->count;
  femu_timer_entry_t item;
  item.deadline = deadline;
  item.seq = q->next_seq;
  item.timer_id = timer_id;
  item.user_tag = user_tag;
  q->next_seq = q->next_seq + 1U;
  bool moving = idx > 0U;
  while (moving)
    _invariant(idx <= q->count && q->count < FEMU_TIMER_QUEUE_MAX_ITEMS && (moving ==> idx > 0))
    _invariant(q->count == _old(q->count) && (_specint)q->next_seq == (_specint)_old(q->next_seq) + 1)
    _invariant(item.deadline.hi == deadline.hi && item.deadline.lo == deadline.lo && item.seq == _old(q->next_seq))
    _invariant(item.timer_id == timer_id && item.user_tag == user_tag)
    /* The heap order holds away from the hole `idx`, and the children of the hole fit under its parent and the item. */
    _invariant(_forall(uint32_t k, (0 < k && k <= q->count && k != idx && (k - 1) / 2 != idx) ==>
                                     !FEMU_TIMER_LT(q->heap[k], q->heap[(k - 1) / 2])))
    _invariant(_forall(uint32_t k, (0 < k && k <= q->count && k != idx && (k - 1) / 2 == idx) ==>
                                     !FEMU_TIMER_LT(q->heap[k], item)))
    _invariant(_forall(uint32_t k, (0 < k && k <= q->count && k != idx && (k - 1) / 2 == idx && idx > 0) ==>
                                     !FEMU_TIMER_LT(q->heap[k], q->heap[(idx - 1) / 2])))
    _invariant((!moving && idx > 0) ==> !FEMU_TIMER_LT(item, q->heap[(idx - 1) / 2]))
    _decreases(idx + (moving ? 1 : 0))
  {
    uint32_t parent = (idx - 1U) / 2U;
    femu_timer_entry_t above = q->heap[parent];
    if (femu_timer_before(deadline.hi, deadline.lo, item.seq, above.deadline.hi, above.deadline.lo, above.seq)) {
      q->heap[idx] = above;
      idx = parent;
      moving = idx > 0U;
    } else {
      moving = false;
    }
  }
  q->heap[idx] = item;
  q->count = q->count + 1U;
  return FEMU_CLOCK_OK;
}

bool femu_timer_queue_peek_deadline(const femu_timer_queue_t *q, femu_i128_t *out_deadline) {
  if (q->count == 0U) {
    return false;
  }
  *out_deadline = q->heap[0].deadline;
  return true;
}

/* The earlier of the children `left` and `left + 1` (when that one exists) of a heap of `n` timers. */
static uint32_t timer_smaller_child(const femu_timer_queue_t *q, uint32_t left, uint32_t n)
  _requires(left < n && n <= FEMU_TIMER_QUEUE_MAX_ITEMS)
  _ensures(return == left || ((_specint)return == (_specint)left + 1 && return < n))
  _ensures(return < n)
  _ensures((_specint)left + 1 < (_specint)n ==>
           (return != left) == FEMU_TIMER_LT(q->heap[left + 1], q->heap[left]))
{
  if (n - left == 1U) return left;
  femu_timer_entry_t first = q->heap[left];
  femu_timer_entry_t other = q->heap[left + 1U];
  if (femu_timer_before(other.deadline.hi, other.deadline.lo, other.seq, first.deadline.hi, first.deadline.lo,
                        first.seq)) {
    return left + 1U;
  }
  return left;
}

/* x * k for a scale of at most 10^9, exactly: the magnitude product, negated in two's complement when x < 0. */
static femu_i128_t i64_scaled(int64_t x, uint32_t k)
  _requires(k <= 1000000000U)
  _ensures((_Bool)_inline_pulse(FemuClockLimbs.v128 (Int64.v $(return.hi)) (UInt64.v $(return.lo)) == Int64.v $(x) * UInt32.v $(k)))
{
  if (x >= 0) {
    _ghost_stmt(FemuClockLimbs.scale_bound (Int64.v $(x)) (UInt32.v $(k)));
    femu_u128_t mag = u64_mul_u32((uint64_t)x, k);
    femu_i128_t r = {(int64_t)mag.hi, mag.lo};
    return r;
  }
  /* The magnitude without signed negation, which would overflow on INT64_MIN. */
  uint64_t abs_x = 0ULL - (uint64_t)x;
  _ghost_stmt(FemuClockLimbs.scale_bound (UInt64.v $(abs_x)) (UInt32.v $(k)));
  femu_u128_t mag = u64_mul_u32(abs_x, k);
  _ghost_stmt(FemuClockLimbs.neg_limbs (UInt64.v $(mag.hi)) (UInt64.v $(mag.lo)));
  uint64_t nlo = 0ULL - mag.lo;
  uint64_t nhi = 18446744073709551615ULL - mag.hi;
  if (nlo == 0U) nhi = nhi + 1U;
  femu_i128_t r = {u64_to_i64_bits(nhi), nlo};
  return r;
}

femu_i128_t femu_i128_from_sec_nanos(int64_t unix_secs, uint32_t subsec_nanos)
{
  femu_i128_t base = i64_scaled(unix_secs, 1000000000U);
  _ghost_stmt(FemuClockLimbs.scale_bound (if Int64.v $(unix_secs) >= 0 then Int64.v $(unix_secs) else - (Int64.v $(unix_secs))) 1000000000);
  femu_i128_t add_ns = {0LL, (uint64_t)subsec_nanos};
  femu_i128_t res = base;
  (void)femu_i128_checked_add(base, add_ns, &res);
  return res;
}

bool femu_i128_from_millis_checked(int64_t millis, femu_i128_t *out)
{
  *out = i64_scaled(millis, 1000000U);
  return true;
}

#define FEMU_I128_LT(a, b) ((a).hi < (b).hi || ((a).hi == (b).hi && (a).lo < (b).lo))
#define FEMU_I128_SAME(a, b) ((a).hi == (b).hi && (a).lo == (b).lo)

/* Narrow [*lo, *hi] to the range already in force, if any: the later start and the earlier end. True if the result is
 * not empty and holds `cur`. */
static bool vclock_narrow(bool has_range, femu_i128_t range_min, femu_i128_t range_max, femu_i128_t cur,
                          femu_i128_t *lo, femu_i128_t *hi)
  _ensures((has_range && FEMU_I128_LT(_old(*lo), range_min)) ==> FEMU_I128_SAME(*lo, range_min))
  _ensures(!(has_range && FEMU_I128_LT(_old(*lo), range_min)) ==> FEMU_I128_SAME(*lo, _old(*lo)))
  _ensures((has_range && FEMU_I128_LT(range_max, _old(*hi))) ==> FEMU_I128_SAME(*hi, range_max))
  _ensures(!(has_range && FEMU_I128_LT(range_max, _old(*hi))) ==> FEMU_I128_SAME(*hi, _old(*hi)))
  _ensures(return == (!FEMU_I128_LT(*hi, *lo) && !FEMU_I128_LT(cur, *lo) && !FEMU_I128_LT(*hi, cur)))
{
  femu_i128_t a = *lo;
  femu_i128_t b = *hi;
  if (has_range) {
    if (femu_i128_cmp(a, range_min) == -1) a = range_min;
    if (femu_i128_cmp(range_max, b) == -1) b = range_max;
  }
  *lo = a;
  *hi = b;
  if (femu_i128_cmp(b, a) == -1) return false;
  if (femu_i128_cmp(cur, a) == -1) return false;
  return femu_i128_cmp(b, cur) != -1;
}

#ifndef C2PULSE

#include <string.h>
#include <inttypes.h>
#include <stdio.h>





/* Howard Hinnant proleptic Gregorian algorithm (`time.rs:154-195` exact parity) */

void femu_civil_from_days(int64_t days, int64_t *out_year, uint32_t *out_month, uint32_t *out_day) {
  int64_t year = 0;
  uint32_t month = 0U;
  uint32_t day = 0U;
  femu_civil_parts(days, &year, &month, &day);
  if (out_year != NULL) *out_year = year;
  if (out_month != NULL) *out_month = month;
  if (out_day != NULL) *out_day = day;
}

static bool rfc3339_diagnostic_digit(femu_slice_t text, size_t at) {
  return at < text.len && text.ptr[at] >= '0' && text.ptr[at] <= '9';
}

/* The clock parser reports the failing offset. Resolve the expected token for that offset. */
const char *femu_rfc3339_expected(femu_slice_t text, size_t at) {
  static const char *const kSyntax[] = {
      "four-digit year", "four-digit year", "four-digit year", "four-digit year", "'-' after year",
      "two-digit month", "two-digit month", "'-' after month", "two-digit day", "two-digit day",
      "'T' date-time separator", "two-digit hour", "two-digit hour", "':' after hour",
      "two-digit minute", "two-digit minute", "':' after minute", "two-digit second", "two-digit second",
  };
  if (at < sizeof(kSyntax) / sizeof(kSyntax[0])) {
    static const char *const kRange[] = {NULL, "month 01-12", "valid day of month", "hour 00-23", "minute 00-59",
                                         "second 00-59"};
    uint8_t range = clock_field_range(at);
    return range != 0U && rfc3339_diagnostic_digit(text, at) ? kRange[range] : kSyntax[at];
  }
  size_t zone = 19U;
  if (text.len > zone && text.ptr[zone] == '.') {
    zone++;
    if (!rfc3339_diagnostic_digit(text, zone)) return "fractional digits after '.'";
    while (zone < at && rfc3339_diagnostic_digit(text, zone)) zone++;
    if (zone == 29U && rfc3339_diagnostic_digit(text, zone)) return "at most nine fractional digits";
  }
  if (zone == at || zone >= text.len) return "'Z' or numeric offset";
  if (text.ptr[zone] == '+' || text.ptr[zone] == '-') {
    static const char *const kOffset[] = {"end of input", "two-digit offset hour", "':' in offset",
                                          "two-digit offset minute", "offset within +-23:59"};
    size_t d = at - zone;
    bool whole = d == 6U;
    return kOffset[clock_offset_expect(d, whole ? text.ptr[zone + 1U] : 0U, whole ? text.ptr[zone + 2U] : 0U,
                                       whole ? text.ptr[zone + 4U] : 0U)];
  }
  return "end of input";
}

femu_clock_err_t femu_parse_rfc3339(femu_slice_t input,
                                    femu_i128_t *out_instant,
                                    size_t *out_err_offset) {
  if (out_instant == NULL || (input.len > 0U && input.ptr == NULL)) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  *out_instant = femu_i128_zero();
  size_t pos = 0U;
  const uint8_t *b = input.ptr;
  size_t len = input.len;

  uint32_t year = 0U, month = 0U, day = 0U;
  uint32_t hour = 0U, minute = 0U, second = 0U;

  if (!parse_digits_u32(b, len, &pos, 4U, &year) ||
      !expect_byte(b, len, &pos, (uint8_t)'-') ||
      !parse_digits_u32(b, len, &pos, 2U, &month) ||
      !expect_byte(b, len, &pos, (uint8_t)'-') ||
      !parse_digits_u32(b, len, &pos, 2U, &day)) {
    if (out_err_offset != NULL) *out_err_offset = pos;
    return FEMU_CLOCK_ERR_PARSE_RFC3339;
  }

  if (pos >= len || (b[pos] != (uint8_t)'T' && b[pos] != (uint8_t)'t')) {
    if (out_err_offset != NULL) *out_err_offset = pos;
    return FEMU_CLOCK_ERR_PARSE_RFC3339;
  }
  pos += 1U;

  if (!parse_digits_u32(b, len, &pos, 2U, &hour) ||
      !expect_byte(b, len, &pos, (uint8_t)':') ||
      !parse_digits_u32(b, len, &pos, 2U, &minute) ||
      !expect_byte(b, len, &pos, (uint8_t)':') ||
      !parse_digits_u32(b, len, &pos, 2U, &second)) {
    if (out_err_offset != NULL) *out_err_offset = pos;
    return FEMU_CLOCK_ERR_PARSE_RFC3339;
  }

  uint32_t nanos = 0U;
  if (pos < len && b[pos] == (uint8_t)'.') {
    pos += 1U;
    size_t frac_start = pos;
    uint32_t scale = 100000000U;
    while (pos < len && b[pos] >= (uint8_t)'0' && b[pos] <= (uint8_t)'9') {
      if (scale == 0U) {
        if (out_err_offset != NULL) *out_err_offset = pos;
        return FEMU_CLOCK_ERR_PARSE_RFC3339;
      }
      nanos += (uint32_t)(b[pos] - (uint8_t)'0') * scale;
      scale /= 10U;
      pos += 1U;
    }
    if (pos == frac_start) {
      if (out_err_offset != NULL) *out_err_offset = pos;
      return FEMU_CLOCK_ERR_PARSE_RFC3339;
    }
  }

  int64_t offset_secs = 0LL;
  uint32_t oh = 0U, om = 0U;
  if (pos >= len) {
    if (out_err_offset != NULL) *out_err_offset = pos;
    return FEMU_CLOCK_ERR_PARSE_RFC3339;
  }
  if (b[pos] == (uint8_t)'Z' || b[pos] == (uint8_t)'z') {
    pos += 1U;
  } else if (b[pos] == (uint8_t)'+' || b[pos] == (uint8_t)'-') {
    uint8_t sign = b[pos];
    pos += 1U;
    if (!parse_digits_u32(b, len, &pos, 2U, &oh) ||
        !expect_byte(b, len, &pos, (uint8_t)':') ||
        !parse_digits_u32(b, len, &pos, 2U, &om)) {
      if (out_err_offset != NULL) *out_err_offset = pos;
      return FEMU_CLOCK_ERR_PARSE_RFC3339;
    }
    if (oh > 23U || om > 59U) {
      if (out_err_offset != NULL) *out_err_offset = pos;
      return FEMU_CLOCK_ERR_PARSE_RFC3339;
    }
    int64_t secs = (int64_t)oh * 3600LL + (int64_t)om * 60LL;
    offset_secs = sign == (uint8_t)'+' ? secs : -secs;
  } else {
    if (out_err_offset != NULL) *out_err_offset = pos;
    return FEMU_CLOCK_ERR_PARSE_RFC3339;
  }

  if (pos != len) {
    if (out_err_offset != NULL) *out_err_offset = pos;
    return FEMU_CLOCK_ERR_PARSE_RFC3339;
  }

  if (!femu_valid_rfc3339_fields(year, month, day, hour, minute, second, nanos, oh, om)) {
    if (out_err_offset != NULL) {
      if (month < 1U || month > 12U) *out_err_offset = 5U;
      else if (day < 1U || day > femu_days_in_month_u32(year, month)) *out_err_offset = 8U;
      else if (hour > 23U) *out_err_offset = 11U;
      else if (minute > 59U) *out_err_offset = 14U;
      else *out_err_offset = 17U;
    }
    return FEMU_CLOCK_ERR_PARSE_RFC3339;
  }

  int64_t days = femu_days_from_civil((int64_t)year, month, day);
  int64_t local_secs =
      days * 86400LL + (int64_t)hour * 3600LL + (int64_t)minute * 60LL + (int64_t)second;
  int64_t utc_secs = local_secs - offset_secs;
  *out_instant = femu_i128_from_sec_nanos(utc_secs, nanos);
  return FEMU_CLOCK_OK;
}

femu_clock_err_t femu_format_control_instant(femu_i128_t instant, char out[FEMU_RFC3339_MAX_BYTES]) {
  femu_clock_err_t result = femu_format_rfc3339(instant, false, out, NULL);
  if (result != FEMU_CLOCK_ERR_FORMAT_RANGE) return result;
  __int128 value = femu_i128_to_native(instant);
  if (value < 0 || value / 1000000000 > INT64_MAX) return result;
  uint64_t seconds = (uint64_t)(value / 1000000000);
  uint32_t nanos = (uint32_t)(value % 1000000000);
  if (!femu_clock_extended_target(seconds, nanos)) return result;
  /* At most 16 digits of seconds and exactly nine of fractional seconds. */
  int n = snprintf(out, FEMU_RFC3339_MAX_BYTES, "nanos=%" PRIu64 "%09" PRIu32, seconds, nanos);
  return n > 0 && (size_t)n < FEMU_RFC3339_MAX_BYTES ? FEMU_CLOCK_OK : result;
}

femu_clock_err_t femu_format_rfc3339(femu_i128_t instant,
                                     bool protobuf_shortest_fraction,
                                     char out_buf[FEMU_RFC3339_MAX_BYTES],
                                     size_t *out_len) {
  if (out_buf == NULL) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  /* Exact nanosecond bounds for `[0000-01-01T00:00:00Z, 9999-12-31T23:59:59.999999999Z]` */
  const femu_i128_t min_rfc = femu_i128_from_sec_nanos(-62167219200LL, 0U);
  const femu_i128_t max_rfc = femu_i128_from_sec_nanos(253402300799LL, 999999999U);

  if (femu_i128_cmp(instant, min_rfc) < 0 || femu_i128_cmp(instant, max_rfc) > 0) {
    out_buf[0] = '\0';
    if (out_len != NULL) *out_len = 0U;
    return FEMU_CLOCK_ERR_FORMAT_RANGE;
  }

  /* `offset = instant - min_rfc` is non-negative with `offset.hi <= 17` (`3.1557e20 < 18 * 2^64`).
   * Use the exact identity `2^64 = 18446744073 * 10^9 + 709551616` for O(1) 64-bit Euclidean division. */
  femu_i128_t offset;
  (void)femu_i128_checked_sub(instant, min_rfc, &offset);
  uint64_t hi = (uint64_t)offset.hi;
  uint64_t lo = offset.lo;
  uint64_t q_lo = lo / 1000000000ULL;
  uint64_t r_lo = lo % 1000000000ULL;
  uint64_t rem_total = hi * 709551616ULL + r_lo;
  uint64_t secs_since_0000 = hi * 18446744073ULL + q_lo + (rem_total / 1000000000ULL);
  uint32_t nanos = (uint32_t)(rem_total % 1000000000ULL);

  int64_t unix_secs = (int64_t)secs_since_0000 - 62167219200LL;
  int64_t days = div_euclid_i64(unix_secs, 86400LL);
  uint32_t sod = (uint32_t)rem_euclid_i64(unix_secs, 86400LL);

  int64_t year = 0LL;
  uint32_t month = 1U, day = 1U;
  femu_civil_from_days(days, &year, &month, &day);
  if (year < 0LL || year > 9999LL) {
    out_buf[0] = '\0';
    if (out_len != NULL) *out_len = 0U;
    return FEMU_CLOCK_ERR_FORMAT_RANGE;
  }

  uint32_t hour = sod / 3600U;
  uint32_t minute = (sod % 3600U) / 60U;
  uint32_t second = sod % 60U;

  write_ndigits((uint8_t *)out_buf, (uint32_t)year, 4U);
  out_buf[4] = '-';
  write_2digits((uint8_t *)out_buf + 5, month);
  out_buf[7] = '-';
  write_2digits((uint8_t *)out_buf + 8, day);
  out_buf[10] = 'T';
  write_2digits((uint8_t *)out_buf + 11, hour);
  out_buf[13] = ':';
  write_2digits((uint8_t *)out_buf + 14, minute);
  out_buf[16] = ':';
  write_2digits((uint8_t *)out_buf + 17, second);

  size_t pos = 19U;
  if (nanos != 0U) {
    out_buf[pos++] = '.';
    if (protobuf_shortest_fraction && (nanos % 1000000U == 0U)) {
      write_ndigits((uint8_t *)out_buf + pos, nanos / 1000000U, 3U);
      pos += 3U;
    } else if (protobuf_shortest_fraction && (nanos % 1000U == 0U)) {
      write_ndigits((uint8_t *)out_buf + pos, nanos / 1000U, 6U);
      pos += 6U;
    } else {
      write_ndigits((uint8_t *)out_buf + pos, nanos, 9U);
      pos += 9U;
    }
  }
  out_buf[pos++] = 'Z';
  out_buf[pos] = '\0';
  if (out_len != NULL) {
    *out_len = pos;
  }
  return FEMU_CLOCK_OK;
}

/* --- `VirtualClock` (`INV-TIME-001`, `clock.rs` exact parity) --- */

void femu_vclock_init_frozen(femu_vclock_t *vc, femu_i128_t start, bool has_time_source) {
  memset(vc, 0, sizeof(*vc));
  vc->now = start;
  vc->following = false;
  vc->has_time_source = has_time_source;
}

void femu_vclock_init_following(femu_vclock_t *vc, femu_i128_t start, femu_i128_t initial_reading) {
  memset(vc, 0, sizeof(*vc));
  vc->now = start;
  vc->following = true;
  vc->has_time_source = true;
  vc->anchor_reading = initial_reading;
}

/* Compute clamped instant, full source `out_drift` (for `anchor_reading`), and clamped forward
 * `out_counted` (`max(0, instant - vc->now)`, for `elapsed_nanos`) matching `clock.rs:493-500`! */
static bool vclock_compute_sample(femu_vclock_t *vc,
                                  femu_i128_t source_reading,
                                  femu_i128_t *out_instant,
                                  femu_i128_t *out_drift,
                                  femu_i128_t *out_counted) {
  if (!vc->following) {
    *out_instant = vc->now;
    *out_drift = femu_i128_zero();
    *out_counted = femu_i128_zero();
    return true;
  }
  femu_i128_t raw_drift;
  if (!femu_i128_checked_sub(source_reading, vc->anchor_reading, &raw_drift)) {
    raw_drift = vc->peak_drift;
  }
  if (femu_i128_cmp(raw_drift, vc->peak_drift) > 0) {
    vc->peak_drift = raw_drift;
  }
  femu_i128_t eff_drift = vc->peak_drift;
  femu_i128_t max_inst = vc->has_range ? vc->range_max : (femu_i128_t){INT64_MAX, UINT64_MAX};
  femu_i128_t sampled;
  if (!femu_i128_checked_add(vc->now, eff_drift, &sampled) ||
      (vc->has_range && femu_i128_cmp(sampled, max_inst) > 0)) {
    femu_i128_t max_fwd = femu_i128_zero();
    if (femu_i128_cmp(eff_drift, femu_i128_zero()) > 0 &&
        femu_i128_cmp(max_inst, vc->now) >= 0 &&
        femu_i128_checked_sub(max_inst, vc->now, &max_fwd)) {
      *out_instant = max_inst;
      *out_drift = eff_drift;
      *out_counted = max_fwd;
      return true;
    }
    return false;
  }
  *out_instant = sampled;
  *out_drift = eff_drift;
  *out_counted = femu_i128_cmp(eff_drift, femu_i128_zero()) > 0 ? eff_drift : femu_i128_zero();
  return true;
}

femu_i128_t femu_vclock_sample(femu_vclock_t *vc, femu_i128_t source_reading) {
  if (vc == NULL) {
    return femu_i128_zero();
  }
  femu_i128_t inst, drift, counted;
  if (!vclock_compute_sample(vc, source_reading, &inst, &drift, &counted)) {
    return vc->now;
  }
  return inst;
}

femu_u128_t femu_vclock_elapsed_nanos(femu_vclock_t *vc, femu_i128_t source_reading) {
  femu_u128_t zero = {0ULL, 0ULL};
  if (vc == NULL) {
    return zero;
  }
  femu_i128_t inst, drift, counted;
  if (!vclock_compute_sample(vc, source_reading, &inst, &drift, &counted)) {
    return vc->elapsed_nanos;
  }
  if (femu_i128_cmp(counted, femu_i128_zero()) <= 0) {
    return vc->elapsed_nanos;
  }
  femu_u128_t out = vc->elapsed_nanos;
  if (!femu_u128_checked_add_limbs(
          out.hi, out.lo, (uint64_t)counted.hi, counted.lo, &out.hi, &out.lo)) {
    out.hi = UINT64_MAX;
    out.lo = UINT64_MAX;
  }
  return out;
}

static femu_clock_err_t vclock_publish_ex(femu_vclock_t *vc,
                                          femu_i128_t current_sampled,
                                          femu_i128_t sampled_drift,
                                          femu_i128_t sampled_counted,
                                          femu_i128_t target,
                                          bool allow_backwards,
                                          bool next_following,
                                          bool reanchor_to_reading,
                                          femu_i128_t source_reading) {
  int32_t cmp = femu_i128_cmp(target, current_sampled);
  if (cmp < 0 && !allow_backwards) {
    return FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS;
  }
  if (vc->has_range &&
      (femu_i128_cmp(target, vc->range_min) < 0 || femu_i128_cmp(target, vc->range_max) > 0)) {
    return FEMU_CLOCK_ERR_FORMAT_RANGE;
  }
  if (vc->revision == UINT64_MAX) {
    return FEMU_CLOCK_ERR_OVERFLOW;
  }

  /* Total forward movement since last publication = `sampled_counted + max(0, target - current_sampled)` */
  femu_u128_t next_elapsed = vc->elapsed_nanos;
  if (femu_i128_cmp(sampled_counted, femu_i128_zero()) > 0) {
    if (!femu_u128_checked_add_limbs(next_elapsed.hi,
                                     next_elapsed.lo,
                                     (uint64_t)sampled_counted.hi,
                                     sampled_counted.lo,
                                     &next_elapsed.hi,
                                     &next_elapsed.lo)) {
      return FEMU_CLOCK_ERR_OVERFLOW;
    }
  }
  if (cmp > 0) {
    femu_i128_t fwd;
    if (!femu_i128_checked_sub(target, current_sampled, &fwd) || fwd.hi < 0LL) {
      return FEMU_CLOCK_ERR_OVERFLOW;
    }
    if (!femu_u128_checked_add_limbs(next_elapsed.hi,
                                     next_elapsed.lo,
                                     (uint64_t)fwd.hi,
                                     fwd.lo,
                                     &next_elapsed.hi,
                                     &next_elapsed.lo)) {
      return FEMU_CLOCK_ERR_OVERFLOW;
    }
  }

  if (cmp < 0 && vc->backwards_sets < UINT32_MAX) {
    vc->backwards_sets += 1U;
  }
  vc->now = target;
  if (vc->following && next_following && !reanchor_to_reading) {
    femu_i128_t next_anchor;
    if (femu_i128_checked_add(vc->anchor_reading, sampled_drift, &next_anchor)) {
      vc->anchor_reading = next_anchor;
    } else {
      vc->anchor_reading = source_reading;
    }
  } else {
    vc->anchor_reading = source_reading;
  }
  vc->following = next_following;
  vc->peak_drift = femu_i128_zero();
  vc->elapsed_nanos = next_elapsed;
  vc->revision += 1ULL;
  return FEMU_CLOCK_OK;
}

static femu_clock_err_t vclock_publish(femu_vclock_t *vc,
                                       femu_i128_t current_sampled,
                                       femu_i128_t sampled_drift,
                                       femu_i128_t sampled_counted,
                                       femu_i128_t target,
                                       bool allow_backwards,
                                       bool next_following,
                                       femu_i128_t source_reading) {
  return vclock_publish_ex(vc,
                           current_sampled,
                           sampled_drift,
                           sampled_counted,
                           target,
                           allow_backwards,
                           next_following,
                           false,
                           source_reading);
}

femu_clock_err_t femu_vclock_advance(femu_vclock_t *vc,
                                     femu_i128_t delta_ns,
                                     femu_i128_t source_reading) {
  if (vc == NULL) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  if (femu_i128_cmp(delta_ns, femu_i128_zero()) < 0) {
    return FEMU_CLOCK_ERR_NEGATIVE_DURATION;
  }
  femu_i128_t cur, drift, counted;
  if (!vclock_compute_sample(vc, source_reading, &cur, &drift, &counted)) {
    return FEMU_CLOCK_ERR_OVERFLOW;
  }
  femu_i128_t target;
  if (!femu_i128_checked_add(cur, delta_ns, &target)) {
    return FEMU_CLOCK_ERR_OVERFLOW;
  }
  return vclock_publish(vc, cur, drift, counted, target, false, vc->following, source_reading);
}

femu_clock_err_t femu_vclock_advance_to(femu_vclock_t *vc,
                                        femu_i128_t target,
                                        femu_i128_t source_reading) {
  if (vc == NULL) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  femu_i128_t cur, drift, counted;
  if (!vclock_compute_sample(vc, source_reading, &cur, &drift, &counted)) {
    return FEMU_CLOCK_ERR_OVERFLOW;
  }
  return vclock_publish(vc, cur, drift, counted, target, false, vc->following, source_reading);
}

femu_clock_err_t femu_vclock_set(femu_vclock_t *vc,
                                 femu_i128_t target,
                                 bool allow_backwards,
                                 femu_i128_t source_reading) {
  if (vc == NULL) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  femu_i128_t cur, drift, counted;
  if (!vclock_compute_sample(vc, source_reading, &cur, &drift, &counted)) {
    return FEMU_CLOCK_ERR_OVERFLOW;
  }
  return vclock_publish(vc, cur, drift, counted, target, allow_backwards, vc->following, source_reading);
}

femu_clock_err_t femu_vclock_freeze(femu_vclock_t *vc, femu_i128_t source_reading) {
  if (vc == NULL) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  if (!vc->following) {
    return FEMU_CLOCK_OK;
  }
  femu_i128_t cur, drift, counted;
  if (!vclock_compute_sample(vc, source_reading, &cur, &drift, &counted)) {
    return FEMU_CLOCK_ERR_OVERFLOW;
  }
  return vclock_publish(vc, cur, drift, counted, cur, false, false, source_reading);
}

femu_clock_err_t femu_vclock_resume_ex(femu_vclock_t *vc,
                                       bool sync_to_wall,
                                       bool allow_backwards,
                                       femu_i128_t wall_instant,
                                       femu_i128_t source_reading) {
  if (vc == NULL) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  if (!vc->has_time_source) {
    return FEMU_CLOCK_ERR_NO_TIME_SOURCE;
  }
  femu_i128_t cur, drift, counted;
  if (!vclock_compute_sample(vc, source_reading, &cur, &drift, &counted)) {
    return FEMU_CLOCK_ERR_OVERFLOW;
  }
  uint8_t resume = clock_resume_target(sync_to_wall, vc->following);
  if (resume == 2U) {
    return FEMU_CLOCK_OK;
  }
  femu_i128_t target = resume == 1U ? wall_instant : cur;
  return vclock_publish_ex(vc,
                           cur,
                           drift,
                           counted,
                           target,
                           sync_to_wall && allow_backwards,
                           true,
                           sync_to_wall,
                           source_reading);
}

femu_clock_err_t femu_vclock_resume(femu_vclock_t *vc,
                                    bool sync_to_wall,
                                    femu_i128_t wall_instant,
                                    femu_i128_t source_reading) {
  return femu_vclock_resume_ex(vc, sync_to_wall, false, wall_instant, source_reading);
}

femu_clock_err_t femu_vclock_restrict_range(femu_vclock_t *vc,
                                            femu_i128_t min_inst,
                                            femu_i128_t max_inst,
                                            femu_i128_t source_reading) {
  if (vc == NULL) return FEMU_CLOCK_ERR_INVALID_INPUT;
  femu_i128_t lo = min_inst;
  femu_i128_t hi = max_inst;
  femu_i128_t cur = femu_vclock_sample(vc, source_reading);
  if (!vclock_narrow(vc->has_range, vc->range_min, vc->range_max, cur, &lo, &hi)) return FEMU_CLOCK_ERR_FORMAT_RANGE;
  vc->has_range = true;
  vc->range_min = lo;
  vc->range_max = hi;
  return FEMU_CLOCK_OK;
}

femu_clock_err_t femu_vclock_restrict_rfc3339_range(femu_vclock_t *vc, femu_i128_t source_reading) {
  const femu_i128_t min_rfc = femu_i128_from_sec_nanos(-62167219200LL, 0U);
  const femu_i128_t max_rfc = femu_i128_from_sec_nanos(253402300799LL, 999999999U);
  return femu_vclock_restrict_range(vc, min_rfc, max_rfc, source_reading);
}

femu_vclock_checkpoint_t femu_vclock_capture(femu_vclock_t *vc, femu_i128_t source_reading) {
  femu_vclock_checkpoint_t snap = {femu_i128_zero(), false};
  if (vc == NULL) {
    return snap;
  }
  snap.instant = femu_vclock_sample(vc, source_reading);
  snap.following = vc->following;
  return snap;
}

femu_clock_err_t femu_vclock_restore_session_time(femu_vclock_t *vc,
                                                  femu_vclock_checkpoint_t snap,
                                                  femu_i128_t source_reading) {
  if (vc == NULL) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  femu_i128_t cur, drift, counted;
  if (!vclock_compute_sample(vc, source_reading, &cur, &drift, &counted)) {
    return FEMU_CLOCK_ERR_OVERFLOW;
  }
  return vclock_publish(
      vc, cur, drift, counted, snap.instant, true, snap.following && vc->has_time_source, source_reading);
}

/* --- Deterministic `(deadline, seq)` Min-Heap Virtual Timer Queue --- */


bool femu_timer_queue_pop_due(femu_timer_queue_t *q,
                              femu_i128_t now,
                              femu_timer_entry_t *out_entry) {
  if (q == NULL || q->count == 0U) {
    return false;
  }
  if (femu_i128_cmp(q->heap[0].deadline, now) > 0) {
    return false;
  }
  if (out_entry != NULL) {
    *out_entry = q->heap[0];
  }
  q->count = q->count - 1U;
  uint32_t n = q->count;
  if (n > 0U) {
    femu_timer_entry_t last = q->heap[n];
    uint32_t idx = 0U;
    bool moving = true;
    while (moving)
    {
      uint32_t left = 2U * idx + 1U;
      if (left >= n) {
        moving = false;
      } else {
        uint32_t smallest = timer_smaller_child(q, left, n);
        femu_timer_entry_t child = q->heap[smallest];
        if (femu_timer_before(child.deadline.hi, child.deadline.lo, child.seq, last.deadline.hi, last.deadline.lo,
                              last.seq)) {
          q->heap[idx] = child;
          idx = smallest;
        } else {
          moving = false;
        }
      }
    }
    q->heap[idx] = last;
  }
  return true;
}

uint32_t femu_timer_queue_run_due(femu_timer_queue_t *q,
                                  femu_i128_t now,
                                  uint32_t step_budget,
                                  femu_timer_fire_fn on_fire,
                                  void *user_ctx,
                                  bool *out_budget_exhausted) {
  if (out_budget_exhausted != NULL) {
    *out_budget_exhausted = false;
  }
  if (q == NULL || step_budget == 0U) {
    return 0U;
  }
  uint32_t budget = step_budget > FEMU_TIMER_MAX_BUDGET ? FEMU_TIMER_MAX_BUDGET : step_budget;
  uint32_t fired = 0U;
  while (fired < budget) {
    femu_timer_entry_t entry;
    if (!femu_timer_queue_pop_due(q, now, &entry)) {
      return fired;
    }
    fired += 1U;
    if (on_fire != NULL) {
      on_fire(&entry, user_ctx);
    }
  }
  if (out_budget_exhausted != NULL && q->count > 0U &&
      femu_i128_cmp(q->heap[0].deadline, now) <= 0) {
    *out_budget_exhausted = true;
  }
  return fired;
}

#endif /* !C2PULSE */
