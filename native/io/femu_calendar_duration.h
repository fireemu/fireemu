#ifndef FEMU_CALENDAR_DURATION_H
#define FEMU_CALENDAR_DURATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_calendar_digit_fits(uint64_t value, uint8_t digit)
  _requires(digit <= 9)
  _ensures(return == (value < 1844674407370955161ULL || (value == 1844674407370955161ULL && digit <= 5)))
{
  return value < 1844674407370955161ULL || (value == 1844674407370955161ULL && digit <= 5U);
}

static inline uint32_t femu_calendar_clamp_day(uint32_t day, uint32_t last)
  _requires(day >= 1 && day <= 31 && last >= 28 && last <= 31)
  _ensures(return >= 1 && return <= last)
  _ensures(return == (day < last ? day : last))
{
  return day < last ? day : last;
}

static inline uint32_t femu_calendar_next_month(uint32_t month)
  _requires(month >= 1 && month <= 12)
  _ensures(return >= 1 && return <= 12)
  _ensures(return == (month == 12 ? 1 : month + 1))
{
  return month == 12U ? 1U : month + 1U;
}

static inline bool femu_calendar_can_rewind(bool forward_only, bool requested)
  _ensures(return == (!forward_only && requested))
{
  return !forward_only && requested;
}

static inline uint8_t femu_clock_delta_unit(bool seconds, bool millis)
  _ensures((return == 1) == seconds)
  _ensures((return == 2) == (!seconds && millis))
  _ensures((return == 0) == (!seconds && !millis))
{
  if (seconds) return 1U;
  return millis ? 2U : 0U;
}

/* The message a calendar move reports for the clock's answer: 0 none (ok), 1 would move backwards, 2 outside the
 * runtime range, 3 overflow (any other error). */
static inline uint8_t femu_calendar_outcome(int32_t result, int32_t ok, int32_t backwards, int32_t range)
  _requires(ok != backwards && ok != range && backwards != range)
  _ensures(return == (result == backwards ? 1 : (result == range ? 2 : (result == ok ? 0 : 3))))
{
  if (result == backwards) return 1U;
  if (result == range) return 2U;
  if (result == ok) return 0U;
  return 3U;
}

_include_pulse(FemuCalendarUnits,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let rec number (s: S.seq FStar.UInt8.t) (n i: nat) (v: int) : Tot (nat & int) (decreases (if i < n then n - i else 0)) =
    let c = byte s i in
    if i >= n || c < 48 || c > 57 then (i,v)
    else let x = 10 * v + c - 48 in
    if x > 18446744073709551615 then (i + 1, -1) else number s n (i + 1) x
  (* Cursors 0..4 belong to the date, 5..8 to the clock. M denotes months before T and minutes after it. *)
  let unit_index (q: nat) (c: int) : nat =
    if q <= 4 then
      if q = 0 && c = 89 then 0 else if q <= 1 && c = 77 then 1 else if q <= 2 && c = 87 then 2 else if q <= 3 && c = 68 then 3 else 7
    else if q = 5 && c = 72 then 4 else if q <= 6 && c = 77 then 5 else if q <= 7 && c = 83 then 6 else 7
  (* One component returns the first error, end position, destination slot and value. *)
  let part (s: S.seq FStar.UInt8.t) (n i q: nat) : (nat & nat & nat & int) =
    let t = q <= 4 && byte s i = 84 in
    let a = if t then i + 1 else i in
    if a >= n then (2,a,7,0)
    else let (j,x) = number s n a 0 in
    if x < 0 then (3,j,7,0) else if j = a then (4,j,7,0) else if j >= n then (5,j,7,0)
    else let k = unit_index (if t then 5 else q) (byte s j) in
    if k = 7 then (6,j,7,0) else (0,j + 1,k,x)
  (* For each unit k, record its value on exit, including partial results before an error. *)
  let rec scan (s: S.seq FStar.UInt8.t) (n i q k: nat) (v: int) : Tot (nat & int) (decreases (if i < n then n - i else 0)) =
    if i >= n then ((if q = 0 then 7 else 0),v)
    else let (err,j,slot,x) = part s n i q in
    if err <> 0 || j <= i then (err,v)
    else scan s n j (if slot < 4 then slot + 1 else slot + 2) k (if k = slot then x else v)
  let parse (s: S.seq FStar.UInt8.t) (n k: nat) (v: int) : (nat & int) =
    let i = if n <> 0 && byte s 0 = 45 then 1 else 0 in
    if i >= n || byte s i <> 80 then (1,v) else scan s n (i + 1) 0 k v
);

/* Read a decimal component and stop after the first digit that overflows. */
static inline bool femu_calendar_number(_array const uint8_t *p, size_t n, size_t start, _out size_t *end, _out uint64_t *value)
  _requires(start <= n && n <= p._length)
  _ensures(start <= *end && *end <= n)
  _ensures(!return ==> *value == 0)
  _ensures((_Bool)_inline_pulse(FemuCalendarUnits.number (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) 0 ==
                                (SizeT.v $(*end), (if $(return) then UInt64.v $(*value) else -1))))
{
  *end = start;
  *value = 0U;
  size_t i = start;
  uint64_t v = 0U;
  while (i < n)
    _invariant(start <= i && i <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuCalendarUnits.number (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) 0 ==
                                    FemuCalendarUnits.number (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (UInt64.v $(v))))
    _decreases(n - i)
  {
    uint8_t c = p[i];
    if (c < 48U || c > 57U) {
      *end = i;
      *value = v;
      return true;
    }
    uint8_t digit = (uint8_t)(c - 48U);
    i = i + 1U;
    if (!femu_calendar_digit_fits(v, digit)) {
      *end = i;
      *value = 0U;
      return false;
    }
    v = v * 10U + digit;
  }
  *end = i;
  *value = v;
  return true;
}

/* Slots 0..3 hold Y, M, W, D and slots 4..6 hold H, M, S. Seven rejects a missing or out-of-order unit. */
static inline uint8_t femu_calendar_unit(uint8_t next, uint8_t c)
  _requires(next <= 8)
  _ensures(return <= 7)
  _ensures((_Bool)_inline_pulse(UInt8.v $(return) == FemuCalendarUnits.unit_index (UInt8.v $(next)) (UInt8.v $(c))))
{
  if (next <= 4U) {
    if (next == 0U && c == 89U) return 0U;
    if (next <= 1U && c == 77U) return 1U;
    if (next <= 2U && c == 87U) return 2U;
    if (next <= 3U && c == 68U) return 3U;
    return 7U;
  }
  if (next == 5U && c == 72U) return 4U;
  if (next <= 6U && c == 77U) return 5U;
  if (next <= 7U && c == 83U) return 6U;
  return 7U;
}

static inline uint8_t femu_calendar_part(_array const uint8_t *p, size_t n, size_t i, uint8_t next, _out size_t *end,
                                         _out uint8_t *slot, _out uint64_t *value)
  _requires(i < n && n <= p._length && next <= 8)
  _ensures(i <= *end && *end <= n)
  _ensures(return == 0 ==> *end > i && *slot < 7)
  _ensures(return == 0 || (return >= 2 && return <= 6))
  _ensures((_Bool)_inline_pulse(FemuCalendarUnits.part (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (UInt8.v $(next)) ==
                                (UInt8.v $(return), SizeT.v $(*end), UInt8.v $(*slot), UInt64.v $(*value))))
{
  bool split = next <= 4U && p[i] == 84U;
  size_t start = split ? i + 1U : i;
  *slot = 7U;
  if (start == n) {
    *end = n;
    *value = 0U;
    return 2U;
  }
  if (!femu_calendar_number(p, n, start, end, value)) return 3U;
  if (*end == start) {
    *value = 0U;
    return 4U;
  }
  if (*end == n) {
    *value = 0U;
    return 5U;
  }
  *slot = femu_calendar_unit(split ? 5U : next, p[*end]);
  if (*slot == 7U) {
    *value = 0U;
    return 6U;
  }
  *end = *end + 1U;
  return 0U;
}

/* Commit each completed component. On failure the remaining slots keep their incoming values. */
static inline uint8_t femu_calendar_scan(_array const uint8_t *p, size_t n, _array uint64_t *units, _out bool *negative)
  _requires(n <= p._length && units._length >= 7)
  _ensures(*negative == (n > 0 && p[0] == 45))
  _ensures(return <= 7 && units._length == _old(units._length))
  _ensures(_forall(size_t k, (7 <= k && k < units._length) ==> units[k] == _old(units[k])))
  _ensures(_forall(size_t k, k < 7 ==>
           (_Bool)_inline_pulse(FemuCalendarUnits.parse (reveal val_p) (SizeT.v $(n)) (SizeT.v $(k)) (UInt64.v $(_old(units[k]))) ==
                               (UInt8.v $(return), UInt64.v $(units[k])))))
{
  *negative = n > 0U && p[0] == 45U;
  size_t prefix = *negative ? 1U : 0U;
  if (prefix == n || p[prefix] != 80U) return 1U;
  size_t i = prefix + 1U;
  uint8_t next = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length && next <= 8)
    _invariant(*negative == (n > 0 && p[0] == 45))
    _invariant(units._length == _old(units._length) && units._length >= 7)
    _invariant(_forall(size_t k, (7 <= k && k < units._length) ==> units[k] == _old(units[k])))
    _invariant(_forall(size_t k, k < 7 ==>
               (_Bool)_inline_pulse(FemuCalendarUnits.parse (reveal val_p) (SizeT.v $(n)) (SizeT.v $(k)) (UInt64.v $(_old(units[k]))) ==
                                   FemuCalendarUnits.scan (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (UInt8.v $(next)) (SizeT.v $(k)) (UInt64.v $(units[k])))))
    _decreases(n - i)
  {
    size_t end;
    uint8_t slot;
    uint64_t value;
    uint8_t code = femu_calendar_part(p, n, i, next, &end, &slot, &value);
    if (code != 0U) return code;
    units[slot] = value;
    next = (uint8_t)(slot < 4U ? slot + 1U : slot + 2U);
    i = end;
  }
  return next == 0U ? 7U : 0U;
}

/* Recognize precisely the seven anchor names accepted by clock:set and clock:advanceTo. */
#define FEMU_CAL_START (p[0] == 115 && p[1] == 116 && p[2] == 97 && p[3] == 114 && p[4] == 116 && p[5] == 79 && p[6] == 102)
#define FEMU_CAL_END (p[0] == 101 && p[1] == 110 && p[2] == 100 && p[3] == 79 && p[4] == 102)
#define FEMU_CAL_DAY(k) (p[k] == 68 && p[k + 1] == 97 && p[k + 2] == 121)
#define FEMU_CAL_MONTH(k) (p[k] == 77 && p[k + 1] == 111 && p[k + 2] == 110 && p[k + 3] == 116 && p[k + 4] == 104)
#define FEMU_CAL_YEAR(k) (p[k] == 89 && p[k + 1] == 101 && p[k + 2] == 97 && p[k + 3] == 114)

static inline uint8_t femu_calendar_anchor(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return <= 7)
  _ensures((return == 1) == (n == 10 && FEMU_CAL_START && FEMU_CAL_DAY(7)))
  _ensures((return == 2) == (n == 8 && FEMU_CAL_END && FEMU_CAL_DAY(5)))
  _ensures((return == 3) == (n == 12 && FEMU_CAL_START && FEMU_CAL_MONTH(7)))
  _ensures((return == 4) == (n == 10 && FEMU_CAL_END && FEMU_CAL_MONTH(5)))
  _ensures((return == 5) == (n == 16 && FEMU_CAL_START && p[7] == 78 && p[8] == 101 && p[9] == 120 && p[10] == 116 && FEMU_CAL_MONTH(11)))
  _ensures((return == 6) == (n == 11 && FEMU_CAL_START && FEMU_CAL_YEAR(7)))
  _ensures((return == 7) == (n == 9 && FEMU_CAL_END && FEMU_CAL_YEAR(5)))
{
  if (n < 8U || n > 16U) return 0U;
  bool start = p[0] == 's' && p[1] == 't' && p[2] == 'a' && p[3] == 'r' && p[4] == 't' && p[5] == 'O' && p[6] == 'f';
  if (!start && !(p[0] == 'e' && p[1] == 'n' && p[2] == 'd' && p[3] == 'O' && p[4] == 'f')) return 0U;
  size_t i = start ? 7U : 5U;
  if (n - i == 3U && p[i] == 'D' && p[i + 1U] == 'a' && p[i + 2U] == 'y') return start ? 1U : 2U;
  if (n - i == 4U && p[i] == 'Y' && p[i + 1U] == 'e' && p[i + 2U] == 'a' && p[i + 3U] == 'r') return start ? 6U : 7U;
  if (start && n == 16U && p[7] == 'N' && p[8] == 'e' && p[9] == 'x' && p[10] == 't') i = 11U;
  if (n - i == 5U && p[i] == 'M' && p[i + 1U] == 'o' && p[i + 2U] == 'n' && p[i + 3U] == 't' && p[i + 4U] == 'h') {
    if (i == 11U) return 5U;
    return start ? 3U : 4U;
  }
  return 0U;
}

#undef FEMU_CAL_START
#undef FEMU_CAL_END
#undef FEMU_CAL_DAY
#undef FEMU_CAL_MONTH
#undef FEMU_CAL_YEAR

#ifndef C2PULSE
#include "femu_slice.h"

enum { CAL_YEARS, CAL_MONTHS, CAL_WEEKS, CAL_DAYS, CAL_HOURS, CAL_MINUTES, CAL_SECONDS, CAL_UNITS };
typedef struct {
  uint64_t units[CAL_UNITS];
  bool negative;
} femu_calendar_duration_t;

static const char *femu_calendar_parse(femu_slice_t text, femu_calendar_duration_t *out) {
  if (text.len > 64U) return "at most 64 characters";
  *out = (femu_calendar_duration_t){0};
  uint8_t code = text.len == 0U ? 1U : femu_calendar_scan(text.ptr, text.len, out->units, &out->negative);
  switch (code) {
    case 0U: return NULL;
    case 1U: return "'P' (or '-P')";
    case 2U: return "a clock component after 'T'";
    case 3U: return "a component that fits in 64 bits";
    case 4U: return "digits before a designator";
    case 5U: return "a designator after the digits";
    case 6U: return "designators Y, M, W, D, then T and H, M, S, each once and in order";
    default: return "at least one component";
  }
}

#include <stdio.h>
#include "femu_calendar_zone.h"
#include "femu_json.h"
#include "femu_ps_error.h"

typedef enum {
  CAL_NONE, CAL_DAY_START, CAL_DAY_END, CAL_MONTH_START, CAL_MONTH_END, CAL_NEXT_MONTH, CAL_YEAR_START, CAL_YEAR_END
} femu_calendar_anchor_t;

_Static_assert(CAL_NONE == 0 && CAL_DAY_START == 1 && CAL_DAY_END == 2 && CAL_MONTH_START == 3 && CAL_MONTH_END == 4 &&
                   CAL_NEXT_MONTH == 5 && CAL_YEAR_START == 6 && CAL_YEAR_END == 7,
               "Calendar anchor codes must agree with the parser.");

/* All sums of seven uint64 components fit signed 128 bits when expressed in months, days or seconds.
 * Only narrow to int64 after the civil range check. Preserve the subsecond remainder before 1970. */
static bool femu_calendar_target(femu_i128_t start, const femu_calendar_duration_t *d,
                                 const femu_fn_schedule_t *zone, femu_calendar_anchor_t anchor, femu_i128_t *target) {
  __int128 nanos = femu_i128_to_native(start);
  __int128 whole = nanos / 1000000000;
  if (whole < -62167219200LL || whole > 9223372036854775LL) return false;
  int64_t utc = (int64_t)whole;
  int32_t fraction = (int32_t)(nanos % 1000000000);
  if (fraction < 0) {
    --utc;
    fraction += 1000000000;
  }
  const uint64_t *v = d->units;
  const int sign = d->negative ? -1 : 1;
  __int128 months = (__int128)v[CAL_YEARS] * 12 + v[CAL_MONTHS];
  __int128 days = (__int128)v[CAL_WEEKS] * 7 + v[CAL_DAYS];
  if (months || days) {
    if (utc > 253433923199LL) return false;
    int64_t local = femu_calendar_local(zone, utc);
    int64_t seconds = local % 86400;
    if (seconds < 0) seconds += 86400;
    int64_t year;
    uint32_t month, day;
    femu_civil_from_days((local - seconds) / 86400, &year, &month, &day);
    if (year < 1 || year > 9999) return false;
    __int128 index = year * 12 + month - 1 + sign * months;
    if (index < 12 || index >= 120000) return false;
    year = (int64_t)(index / 12);
    month = (uint32_t)(index % 12) + 1U;
    day = femu_calendar_clamp_day(day, femu_days_in_month_u32((uint32_t)year, month));
    __int128 date = femu_days_from_civil(year, month, day) + sign * days;
    if (date < femu_days_from_civil(1, 1, 1) || date > femu_days_from_civil(9999, 12, 31)) return false;
    utc = femu_calendar_utc(zone, (int64_t)date * 86400 + seconds);
  }
  __int128 exact = (__int128)v[CAL_HOURS] * 3600 + (__int128)v[CAL_MINUTES] * 60 + v[CAL_SECONDS];
  __int128 result = utc + sign * exact;
  if (anchor != CAL_NONE) {
    /* Apply the complete duration before choosing a boundary in local time. */
    if (result < -62167219200LL || result > 253433923199LL) return false;
    int64_t local = femu_calendar_local(zone, (int64_t)result);
    int64_t year;
    uint32_t month, day;
    femu_civil_from_days(local / 86400 - (local % 86400 < 0), &year, &month, &day);
    if (year < 1 || year > 9999) return false;
    bool end = anchor == CAL_DAY_END || anchor == CAL_MONTH_END || anchor == CAL_YEAR_END;
    if (anchor == CAL_NEXT_MONTH) {
      if (month == 12U && ++year > 9999) return false;
      month = femu_calendar_next_month(month);
    }
    if (anchor == CAL_YEAR_START) month = 1U;
    if (anchor == CAL_YEAR_END) month = 12U;
    if (anchor != CAL_DAY_START && anchor != CAL_DAY_END)
      day = end ? femu_days_in_month_u32((uint32_t)year, month) : 1U;
    result = femu_calendar_utc(zone, femu_days_from_civil(year, month, day) * 86400 + (end ? 86399 : 0));
    fraction = end ? 999999000 : 0;
  }
  if (result < -62135596800LL || result > 253402300799LL) return false;
  *target = femu_i128_from_sec_nanos((int64_t)result, (uint32_t)fraction);
  return true;
}

static const femu_json_val_t *femu_calendar_field(const femu_json_val_t *body, const char *key) {
  const femu_json_val_t *field = femu_json_object_get(body, femu_slice_from_cstr(key));
  return field && field->kind != FEMU_JSON_NULL ? field : NULL;
}

static bool femu_calendar_requested(const femu_json_val_t *body) {
  return femu_calendar_field(body, "duration") || femu_calendar_field(body, "timeZone") || femu_calendar_field(body, "to");
}

static const char *femu_calendar_apply(femu_vclock_t *trial, femu_i128_t reading, femu_i128_t start,
                                       femu_i128_t target, bool rewind, char detail[768]) {
  uint8_t outcome = femu_calendar_outcome(femu_vclock_set(trial, target, rewind, reading), FEMU_CLOCK_OK,
                                          FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS, FEMU_CLOCK_ERR_FORMAT_RANGE);
  if (outcome == 1U) {
    char a[FEMU_RFC3339_MAX_BYTES], b[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_control_instant(start, a) || femu_format_control_instant(target, b)) {
      return "clock instant overflow";
    }
    snprintf(detail, 768, "clock would move backwards from %s to %s", a, b);
    return detail;
  }
  if (outcome == 2U) return "clock instant is outside the configured runtime range";
  return outcome == 0U ? NULL : "clock instant overflow";
}

static const char *femu_calendar_move(const femu_json_val_t *body, const char *fallback, bool advance, bool forward_only,
                                         femu_vclock_t *trial, femu_i128_t reading, char detail[768]) {
  const femu_json_val_t *to = femu_calendar_field(body, "to");
  const femu_json_val_t *duration = femu_calendar_field(body, "duration");
  const femu_json_val_t *zone = femu_calendar_field(body, "timeZone");
  const bool seconds = femu_json_object_get(body, femu_slice_from_cstr("seconds")) != NULL;
  const bool millis = femu_json_object_get(body, femu_slice_from_cstr("millis")) != NULL;
  const bool instant = femu_json_object_get(body, femu_slice_from_cstr("instant")) != NULL;
  if (seconds || millis || instant) {
    snprintf(detail, 768, "%s%s%s%s%s cannot be combined with %s%s%s%s%s",
             seconds ? "seconds" : "", seconds && millis ? " and " : "", millis ? "millis" : "",
             (seconds || millis) && instant ? " and " : "", instant ? "instant" : "",
             to ? "to" : "", to && duration ? " and " : "", duration ? "duration" : "",
             (to || duration) && zone ? " and " : "", zone ? "timeZone" : "");
    return detail;
  }
  femu_calendar_duration_t parsed = {0};
  if (duration) {
    if (duration->kind != FEMU_JSON_STRING) return "duration must be a string ISO 8601 duration such as P1M, PT36H or -P3D";
    const char *expected = femu_calendar_parse(duration->u.str_val, &parsed);
    if (expected) {
      snprintf(detail, 768, "duration must be an ISO 8601 duration such as P1M, PT36H or -P3D: expected %s", expected);
      return detail;
    }
  }
  femu_calendar_anchor_t anchor = CAL_NONE;
  if (advance) {
    if (to) return "to is accepted by clock:set and clock:advanceTo";
    if (!duration) return "duration required";
  } else {
    if (!to) return "duration on clock:set and clock:advanceTo needs to; clock:advance moves by a duration alone";
    if (to->kind == FEMU_JSON_STRING && to->u.str_val.len > 0U) {
      anchor = (femu_calendar_anchor_t)femu_calendar_anchor(to->u.str_val.ptr, to->u.str_val.len);
    }
    if (anchor == CAL_NONE)
      return "to must be one of startOfDay, endOfDay, startOfMonth, endOfMonth, startOfNextMonth, startOfYear, endOfYear";
  }
  if (zone && (zone->kind != FEMU_JSON_STRING || zone->u.str_val.len > 64U)) {
    return "timeZone must be an IANA time zone name of at most 64 bytes";
  }
  femu_slice_t name = zone ? zone->u.str_val : femu_slice_from_cstr(fallback[0] ? fallback : "UTC");
  char text[65];
  if (name.len) memcpy(text, name.ptr, name.len);
  text[name.len] = 0;
  femu_fn_schedule_t rules = {0};
  if (strlen(text) != name.len || !femu_calendar_zone_open(text, &rules)) {
    femu_ps_buf_t quoted;
    femu_ps_buf_init(&quoted);
    femu_ps_buf_debug_str(&quoted, name.ptr, name.len);
    snprintf(detail, 768, "unknown time zone %s", quoted.failed ? "" : quoted.ptr);
    femu_ps_buf_free(&quoted);
    return detail;
  }

  const femu_json_val_t *allow = femu_calendar_field(body, "allowBackwards");
  bool rewind = femu_calendar_can_rewind(forward_only, allow && allow->kind == FEMU_JSON_BOOL && allow->u.bool_val);
  femu_i128_t start = femu_vclock_sample(trial, reading), target;
  if (!femu_calendar_target(start, &parsed, &rules, anchor, &target)) return "the result is outside years 0001 through 9999";
  return femu_calendar_apply(trial, reading, start, target, rewind, detail);
}

/* Both endpoints plan on a private copy. Only a real move publishes the result. */
static const char *femu_clock_plan(femu_slice_t op, const femu_json_val_t *body, bool preview, const char *fallback,
                                   femu_vclock_t *trial, femu_i128_t reading, char detail[768]) {
  const femu_json_val_t *move = body;
  if (preview) {
    const femu_json_val_t *action = femu_calendar_field(body, "action");
    op = action && action->kind == FEMU_JSON_STRING ? action->u.str_val : femu_slice_from_cstr("");
    move = femu_calendar_field(body, "move");
  }
  bool advance = femu_slice_eq(op, femu_slice_from_cstr("advance"));
  bool forward_only = femu_slice_eq(op, femu_slice_from_cstr("advanceTo"));
  if (!advance && !forward_only && !femu_slice_eq(op, femu_slice_from_cstr("set")))
    return "action must be advance, set or advanceTo";
  if (!move || move->kind != FEMU_JSON_OBJECT) return "move must be a JSON object";
  if (femu_calendar_requested(move))
    return femu_calendar_move(move, fallback, advance, forward_only, trial, reading, detail);
  femu_i128_t start = femu_vclock_sample(trial, reading), target;
  if (advance) {
    const femu_json_val_t *seconds = femu_calendar_field(move, "seconds");
    const femu_json_val_t *millis = femu_calendar_field(move, "millis");
    uint8_t unit = femu_clock_delta_unit(seconds && seconds->kind == FEMU_JSON_INT64,
                                        millis && millis->kind == FEMU_JSON_INT64);
    if (!unit) return "seconds or millis required";
    int64_t value = unit == 1U ? seconds->u.int64_val : millis->u.int64_val;
    if (value < 0) return "clock cannot advance by a negative duration";
    femu_i128_t delta;
    if (unit == 1U) delta = femu_i128_from_sec_nanos(value, 0U);
    else if (!femu_i128_from_millis_checked(value, &delta)) return "clock overflow";
    if (!femu_i128_checked_add(start, delta, &target)) return "clock overflow";
    return femu_calendar_apply(trial, reading, start, target, false, detail);
  } else {
    const femu_json_val_t *instant = femu_calendar_field(move, "instant");
    if (!instant || instant->kind != FEMU_JSON_STRING) return "instant required";
    if (femu_parse_rfc3339(instant->u.str_val, &target, NULL) != FEMU_CLOCK_OK) return "instant must be RFC 3339";
  }
  const femu_json_val_t *allow = femu_calendar_field(move, "allowBackwards");
  bool rewind = femu_calendar_can_rewind(forward_only, allow && allow->kind == FEMU_JSON_BOOL && allow->u.bool_val);
  return femu_calendar_apply(trial, reading, start, target, rewind, detail);
}
#endif
#endif
