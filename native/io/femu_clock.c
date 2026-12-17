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

#ifndef C2PULSE

#include <string.h>
#include <inttypes.h>
#include <stdio.h>

/* Exact 128-bit checked signed addition (proved equivalent to 129-bit `bvadd` in Z3 `QF_BV`) */
bool femu_i128_checked_add(femu_i128_t a, femu_i128_t b, femu_i128_t *out) {
  if (out == NULL) {
    return false;
  }
  uint64_t uhi_a = (uint64_t)a.hi;
  uint64_t uhi_b = (uint64_t)b.hi;
  uint64_t sum_lo = a.lo + b.lo;
  uint64_t carry = sum_lo < a.lo ? 1ULL : 0ULL;
  uint64_t usum_hi = uhi_a + uhi_b + carry;
  uint64_t ovf_mask = (~(uhi_a ^ uhi_b)) & (uhi_a ^ usum_hi);
  if ((ovf_mask >> 63U) != 0ULL) {
    *out = femu_i128_zero();
    return false;
  }
  out->hi = u64_to_i64_bits(usum_hi);
  out->lo = sum_lo;
  return true;
}

/* Exact 128-bit checked signed subtraction (proved equivalent to 129-bit `bvsub` in Z3 `QF_BV`) */
bool femu_i128_checked_sub(femu_i128_t a, femu_i128_t b, femu_i128_t *out) {
  if (out == NULL) {
    return false;
  }
  uint64_t uhi_a = (uint64_t)a.hi;
  uint64_t uhi_b = (uint64_t)b.hi;
  uint64_t borrow = a.lo < b.lo ? 1ULL : 0ULL;
  uint64_t diff_lo = a.lo - b.lo;
  uint64_t udiff_hi = uhi_a - uhi_b - borrow;
  uint64_t ovf_mask = (uhi_a ^ uhi_b) & (uhi_a ^ udiff_hi);
  if ((ovf_mask >> 63U) != 0ULL) {
    *out = femu_i128_zero();
    return false;
  }
  out->hi = u64_to_i64_bits(udiff_hi);
  out->lo = diff_lo;
  return true;
}

/* Multiply `uint64_t` by `uint32_t` into exact `femu_u128_t` */
static femu_u128_t u64_mul_u32(uint64_t a, uint32_t b) {
  uint64_t a_lo = a & 0xFFFFFFFFULL;
  uint64_t a_hi = a >> 32U;
  uint64_t p0 = a_lo * (uint64_t)b;
  uint64_t p1 = a_hi * (uint64_t)b;
  uint64_t lo = p0 + (p1 << 32U);
  uint64_t carry = lo < p0 ? 1ULL : 0ULL;
  uint64_t hi = (p1 >> 32U) + carry;
  femu_u128_t r = {hi, lo};
  return r;
}

femu_i128_t femu_i128_from_sec_nanos(int64_t unix_secs, uint32_t subsec_nanos) {
  femu_i128_t base;
  if (unix_secs >= 0LL) {
    femu_u128_t mag = u64_mul_u32((uint64_t)unix_secs, 1000000000U);
    base.hi = (int64_t)mag.hi;
    base.lo = mag.lo;
  } else {
    /* Magnitude of negative `int64_t` without signed negation UB on `INT64_MIN` */
    uint64_t abs_s = 0ULL - (uint64_t)unix_secs;
    femu_u128_t mag = u64_mul_u32(abs_s, 1000000000U);
    uint64_t nlo = ~mag.lo + 1ULL;
    uint64_t nhi = ~mag.hi + (nlo == 0ULL ? 1ULL : 0ULL);
    base.hi = u64_to_i64_bits(nhi);
    base.lo = nlo;
  }
  femu_i128_t add_ns = {0LL, (uint64_t)subsec_nanos};
  femu_i128_t res = base;
  (void)femu_i128_checked_add(base, add_ns, &res);
  return res;
}

bool femu_i128_from_millis_checked(int64_t millis, femu_i128_t *out) {
  if (out == NULL) {
    return false;
  }
  if (millis >= 0LL) {
    femu_u128_t mag = u64_mul_u32((uint64_t)millis, 1000000U);
    out->hi = (int64_t)mag.hi;
    out->lo = mag.lo;
    return true;
  }
  uint64_t abs_ms = 0ULL - (uint64_t)millis;
  femu_u128_t mag = u64_mul_u32(abs_ms, 1000000U);
  uint64_t nlo = ~mag.lo + 1ULL;
  uint64_t nhi = ~mag.hi + (nlo == 0ULL ? 1ULL : 0ULL);
  out->hi = u64_to_i64_bits(nhi);
  out->lo = nlo;
  return true;
}



/* Howard Hinnant proleptic Gregorian algorithm (`time.rs:154-195` exact parity) */
int64_t femu_days_from_civil(int64_t year, uint32_t month, uint32_t day) {
  if (year < FEMU_CIVIL_MIN_YEAR) year = FEMU_CIVIL_MIN_YEAR;
  if (year > FEMU_CIVIL_MAX_YEAR) year = FEMU_CIVIL_MAX_YEAR;
  if (month < 1U) month = 1U;
  if (month > 12U) month = 12U;
  if (day < 1U) day = 1U;
  if (day > 31U) day = 31U;
  int64_t y = month <= 2U ? (year - 1LL) : year;
  int64_t era = div_euclid_i64(y, 400LL);
  int64_t yoe = rem_euclid_i64(y, 400LL);
  int64_t mp = ((int64_t)month + 9LL) % 12LL;
  int64_t doy = (153LL * mp + 2LL) / 5LL + (int64_t)day - 1LL;
  int64_t doe = yoe * 365LL + yoe / 4LL - yoe / 100LL + doy;
  return era * 146097LL + doe - 719468LL;
}

void femu_civil_from_days(int64_t days, int64_t *out_year, uint32_t *out_month, uint32_t *out_day) {
  if (days < FEMU_CIVIL_MIN_DAYS) days = FEMU_CIVIL_MIN_DAYS;
  if (days > FEMU_CIVIL_MAX_DAYS) days = FEMU_CIVIL_MAX_DAYS;
  int64_t z = days + 719468LL;
  int64_t era = div_euclid_i64(z, 146097LL);
  int64_t doe = rem_euclid_i64(z, 146097LL);
  int64_t yoe = (doe - doe / 1460LL + doe / 36524LL - doe / 146096LL) / 365LL;
  int64_t y = yoe + era * 400LL;
  int64_t doy = doe - (365LL * yoe + yoe / 4LL - yoe / 100LL);
  int64_t mp = (5LL * doy + 2LL) / 153LL;
  int64_t d = doy - (153LL * mp + 2LL) / 5LL + 1LL;
  int64_t m = mp < 10LL ? (mp + 3LL) : (mp - 9LL);
  if (m <= 2LL) {
    y += 1LL;
  }
  if (out_year != NULL) {
    *out_year = y;
  }
  if (out_month != NULL) {
    *out_month = (uint32_t)m;
  }
  if (out_day != NULL) {
    *out_day = (uint32_t)d;
  }
}

/* `count` is 2 or 4: the fields of a date. */
static bool parse_digits_u32(const uint8_t *b,
                             size_t len,
                             size_t *pos,
                             size_t count,
                             uint32_t *out_val) {
  size_t start = *pos;
  for (size_t i = 0U; i < count; i++) {
    if (*pos >= len) {
      return false;
    }
    uint8_t ch = b[*pos];
    if (ch < (uint8_t)'0' || ch > (uint8_t)'9') {
      return false;
    }
    *pos += 1U;
  }
  uint32_t pair = clock_pair(b[start], b[start + 1U]);
  *out_val = count == 2U ? pair : pair * 100U + clock_pair(b[start + 2U], b[start + 3U]);
  return true;
}

static bool expect_byte(const uint8_t *b, size_t len, size_t *pos, uint8_t want) {
  if (*pos >= len || b[*pos] != want) {
    return false;
  }
  *pos += 1U;
  return true;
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
    if (rfc3339_diagnostic_digit(text, at)) {
      switch (at) {
        case 5U: return "month 01-12";
        case 8U: return "valid day of month";
        case 11U: return "hour 00-23";
        case 14U: return "minute 00-59";
        case 17U: return "second 00-59";
        default: break;
      }
    }
    return kSyntax[at];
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
    switch (at - zone) {
      case 1U:
      case 2U: return "two-digit offset hour";
      case 3U: return "':' in offset";
      case 4U:
      case 5U: return "two-digit offset minute";
      case 6U:
        if (text.ptr[zone + 1U] > '2' ||
            (text.ptr[zone + 1U] == '2' && text.ptr[zone + 2U] > '3') ||
            text.ptr[zone + 4U] > '5') return "offset within +-23:59";
        break;
      default: break;
    }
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

static void write_2digits(char *dst, uint32_t v) {
  dst[0] = (char)('0' + (v / 10U) % 10U);
  dst[1] = (char)('0' + (v % 10U));
}

static void write_ndigits(char *dst, uint32_t v, size_t width) {
  for (size_t i = width; i > 0U; i--) {
    dst[i - 1U] = (char)('0' + (v % 10U));
    v /= 10U;
  }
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

  write_ndigits(out_buf, (uint32_t)year, 4U);
  out_buf[4] = '-';
  write_2digits(out_buf + 5, month);
  out_buf[7] = '-';
  write_2digits(out_buf + 8, day);
  out_buf[10] = 'T';
  write_2digits(out_buf + 11, hour);
  out_buf[13] = ':';
  write_2digits(out_buf + 14, minute);
  out_buf[16] = ':';
  write_2digits(out_buf + 17, second);

  size_t pos = 19U;
  if (nanos != 0U) {
    out_buf[pos++] = '.';
    if (protobuf_shortest_fraction && (nanos % 1000000U == 0U)) {
      write_ndigits(out_buf + pos, nanos / 1000000U, 3U);
      pos += 3U;
    } else if (protobuf_shortest_fraction && (nanos % 1000U == 0U)) {
      write_ndigits(out_buf + pos, nanos / 1000U, 6U);
      pos += 6U;
    } else {
      write_ndigits(out_buf + pos, nanos, 9U);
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
  if (vc == NULL) return;
  memset(vc, 0, sizeof(*vc));
  vc->now = start;
  vc->following = false;
  vc->has_time_source = has_time_source;
}

void femu_vclock_init_following(femu_vclock_t *vc, femu_i128_t start, femu_i128_t initial_reading) {
  if (vc == NULL) return;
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
  femu_i128_t target = cur;
  if (sync_to_wall) {
    target = wall_instant;
  } else if (vc->following) {
    return FEMU_CLOCK_OK;
  }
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
  if (vc->has_range) {
    if (femu_i128_cmp(vc->range_min, lo) > 0) lo = vc->range_min;
    if (femu_i128_cmp(vc->range_max, hi) < 0) hi = vc->range_max;
  }
  femu_i128_t cur = femu_vclock_sample(vc, source_reading);
  if (femu_i128_cmp(lo, hi) > 0 || femu_i128_cmp(cur, lo) < 0 || femu_i128_cmp(cur, hi) > 0) {
    return FEMU_CLOCK_ERR_FORMAT_RANGE;
  }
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

static bool timer_entry_lt(const femu_timer_entry_t *a, const femu_timer_entry_t *b) {
  int32_t c = femu_i128_cmp(a->deadline, b->deadline);
  if (c != 0) {
    return c < 0;
  }
  return a->seq < b->seq;
}

void femu_timer_queue_init(femu_timer_queue_t *q) {
  if (q == NULL) return;
  q->count = 0U;
  q->next_seq = 0ULL;
}

femu_clock_err_t femu_timer_queue_schedule(femu_timer_queue_t *q,
                                           femu_i128_t deadline,
                                           uint64_t timer_id,
                                           uint64_t user_tag) {
  if (q == NULL) {
    return FEMU_CLOCK_ERR_INVALID_INPUT;
  }
  if (q->count >= FEMU_TIMER_QUEUE_MAX_ITEMS || q->next_seq == UINT64_MAX) {
    return FEMU_CLOCK_ERR_TIMER_FULL;
  }
  uint32_t idx = q->count;
  femu_timer_entry_t item;
  item.deadline = deadline;
  item.seq = q->next_seq++;
  item.timer_id = timer_id;
  item.user_tag = user_tag;

  while (idx > 0U) {
    uint32_t parent = (idx - 1U) / 2U;
    if (!timer_entry_lt(&item, &q->heap[parent])) {
      break;
    }
    q->heap[idx] = q->heap[parent];
    idx = parent;
  }
  q->heap[idx] = item;
  q->count += 1U;
  return FEMU_CLOCK_OK;
}

bool femu_timer_queue_peek_deadline(const femu_timer_queue_t *q, femu_i128_t *out_deadline) {
  if (q == NULL || q->count == 0U) {
    return false;
  }
  if (out_deadline != NULL) {
    *out_deadline = q->heap[0].deadline;
  }
  return true;
}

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
  q->count -= 1U;
  if (q->count > 0U) {
    femu_timer_entry_t last = q->heap[q->count];
    uint32_t idx = 0U;
    for (;;) {
      uint32_t left = 2U * idx + 1U;
      if (left >= q->count) {
        break;
      }
      uint32_t right = left + 1U;
      uint32_t smallest =
          (right < q->count && timer_entry_lt(&q->heap[right], &q->heap[left])) ? right : left;
      if (!timer_entry_lt(&q->heap[smallest], &last)) {
        break;
      }
      q->heap[idx] = q->heap[smallest];
      idx = smallest;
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
