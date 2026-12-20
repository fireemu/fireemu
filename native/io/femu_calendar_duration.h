#ifndef FEMU_CALENDAR_DURATION_H
#define FEMU_CALENDAR_DURATION_H

#include <stdbool.h>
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

#ifndef C2PULSE
#include "femu_slice.h"

enum { CAL_YEARS, CAL_MONTHS, CAL_WEEKS, CAL_DAYS, CAL_HOURS, CAL_MINUTES, CAL_SECONDS, CAL_UNITS };
typedef struct {
  uint64_t units[CAL_UNITS];
  bool negative;
} femu_calendar_duration_t;

/* Consume units in order. Crossing T switches the meaning of M from months to minutes. */
static const char *femu_calendar_parse(femu_slice_t text, femu_calendar_duration_t *out) {
  if (text.len > 64U) return "at most 64 characters";
  *out = (femu_calendar_duration_t){0};
  out->negative = text.len && text.ptr[0] == '-';
  size_t i = out->negative ? 1U : 0U;
  if (i == text.len || text.ptr[i++] != 'P') return "'P' (or '-P')";
  bool time = false, any = false;
  size_t next = 0U;
  while (i < text.len) {
    if (!time && text.ptr[i] == 'T') {
      time = true;
      next = CAL_HOURS;
      if (++i == text.len) return "a clock component after 'T'";
    }
    const size_t start = i;
    uint64_t value = 0U;
    while (i < text.len && text.ptr[i] >= '0' && text.ptr[i] <= '9') {
      uint8_t digit = text.ptr[i++] - '0';
      if (!femu_calendar_digit_fits(value, digit)) return "a component that fits in 64 bits";
      value = value * 10U + digit;
    }
    if (i == start) return "digits before a designator";
    if (i == text.len) return "a designator after the digits";
    const size_t end = time ? CAL_UNITS : CAL_HOURS;
    while (next < end && "YMWDHMS"[next] != text.ptr[i]) next++;
    if (next == end) return "designators Y, M, W, D, then T and H, M, S, each once and in order";
    out->units[next++] = value;
    any = true;
    i++;
  }
  return any ? NULL : "at least one component";
}

#include <stdio.h>
#include "femu_calendar_zone.h"
#include "femu_json.h"
#include "femu_ps_error.h"

typedef enum {
  CAL_NONE, CAL_DAY_START, CAL_DAY_END, CAL_MONTH_START, CAL_MONTH_END, CAL_NEXT_MONTH, CAL_YEAR_START, CAL_YEAR_END
} femu_calendar_anchor_t;

static femu_calendar_anchor_t femu_calendar_anchor(const femu_json_val_t *to) {
  static const char *const names[] = {
      "startOfDay", "endOfDay", "startOfMonth", "endOfMonth", "startOfNextMonth", "startOfYear", "endOfYear"};
  if (to->kind == FEMU_JSON_STRING) {
    for (size_t i = 0U; i < sizeof(names) / sizeof(names[0]); i++) {
      if (femu_slice_eq(to->u.str_val, femu_slice_from_cstr(names[i]))) return (femu_calendar_anchor_t)(i + 1U);
    }
  }
  return CAL_NONE;
}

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
    anchor = femu_calendar_anchor(to);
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
