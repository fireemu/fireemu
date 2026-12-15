#include "femu_fs_pipeline.h"
#include "femu_pipeline_pal.h"
#include "femu_re2.h"
#include "femu_rtdb_json.h"

#ifdef FEMU_HAVE_ICU
#include <unicode/ubrk.h>
#include <unicode/ucal.h>
#include "femu_calendar_zone.h"
#include <unicode/ucasemap.h>
#include <unicode/unorm2.h>
#include <unicode/ustring.h>
#else
#include <time.h>
typedef int32_t UChar32;
enum { UCAL_SUNDAY = 1 };
static inline bool u_isUWhiteSpace(UChar32 c) {
  return c == 0x20 || (c >= 0x09 && c <= 0x0d) || c == 0x85 || c == 0xa0 || c == 0x1680 ||
         (c >= 0x2000 && c <= 0x200a) || c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f || c == 0x3000;
}
static inline UChar32 femu_u8_next_impl(const uint8_t *s, int32_t *i, int32_t len) {
  uint8_t b = s[(*i)++];
  if (b < 0x80U) return (UChar32)b;
  UChar32 cp = 0;
  int extra = 0;
  if ((b & 0xe0U) == 0xc0U) { cp = b & 0x1fU; extra = 1; }
  else if ((b & 0xf0U) == 0xe0U) { cp = b & 0x0fU; extra = 2; }
  else if ((b & 0xf8U) == 0xf0U) { cp = b & 0x07U; extra = 3; }
  else return -1;
  while (extra-- > 0 && *i < len && (s[*i] & 0xc0U) == 0x80U) cp = (cp << 6) | (s[(*i)++] & 0x3fU);
  return cp;
}
static inline UChar32 femu_u8_prev_impl(const uint8_t *s, int32_t start, int32_t *i) {
  if (*i <= start) return -1;
  int32_t end = *i;
  (*i)--;
  while (*i > start && (s[*i] & 0xc0U) == 0x80U) (*i)--;
  int32_t tmp = *i;
  return femu_u8_next_impl(s, &tmp, end);
}
#define U8_NEXT(s, i, len, c) do { (c) = femu_u8_next_impl((const uint8_t *)(s), &(i), (len)); } while (0)
#define U8_PREV(s, start, i, c) do { (c) = femu_u8_prev_impl((const uint8_t *)(s), (start), &(i)); } while (0)
#endif
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef femu_json_val_t Json;
typedef femu_value_t Value;
typedef femu_fs_doc_t Row;
typedef femu_svc_err_t Error;
typedef femu_pipeline_env_t Env;

#define TRY(call) do { Error rc = (call); if (rc != FEMU_SVC_OK) return rc; } while (0)
#define INVALID FEMU_SVC_ERR_INVALID_ARGUMENT
#define UNSUPPORTED FEMU_SVC_ERR_UNIMPLEMENTED
#define OOM FEMU_SVC_ERR_OOM

static Error invalid(const Env *env, const char *message) {
  if (env->detail) *env->detail = message;
  return INVALID;
}

/* The shared formatter chooses the shortest round-tripping digits, including even ties and the nearest two digits for subnormals. */
static Error int_argument(const Env *env, Value arg) {
  if (arg.kind != FEMU_VAL_DOUBLE || !isfinite(arg.u.double_val)) return FEMU_SVC_OK;
  char text[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
  if (!femu_rtdb_java_double(arg.u.double_val, text)) return OOM;
  char *message = femu_arena_alloc(env->arena, 80);
  if (!message) return OOM;
  snprintf(message, 80, "Cannot coerce Float64 (%s) to Int64", text);
  return invalid(env, message);
}

static Error invalid_suffix(const Env *env, const char *prefix, femu_slice_t suffix) {
  size_t len = strlen(prefix);
  if (suffix.len >= SIZE_MAX - len) return OOM;
  char *message = femu_arena_alloc(env->arena, len + suffix.len + 1);
  if (!message) return OOM;
  memcpy(message, prefix, len);
  if (suffix.len) memcpy(message + len, suffix.ptr, suffix.len);
  message[len + suffix.len] = 0;
  return invalid(env, message);
}

static const Json *get(const Json *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static femu_slice_t str(const Json *obj, const char *key) {
  const Json *v = get(obj, key);
  return v && v->kind == FEMU_JSON_STRING ? v->u.str_val : (femu_slice_t){0};
}

static bool has_options(const Json *fn) {
  const Json *options = get(fn, "options");
  return options && (options->kind != FEMU_JSON_OBJECT || options->u.object_val.count);
}

static bool is(femu_slice_t name, const char *s) {
  return femu_slice_eq(name, femu_slice_from_cstr(s));
}

static size_t length(const Json *args) {
  return args && args->kind == FEMU_JSON_ARRAY ? args->u.array_val.count : 0;
}

static const Json *at(const Json *args, size_t i) {
  return i < length(args) ? &args->u.array_val.items[i] : NULL;
}

static const Json *aliases(const Json *arg) {
  static const Json empty = {.kind = FEMU_JSON_OBJECT};
  const Json *map = get(arg, "mapValue"), *fields = get(map, "fields");
  if (!map || map->kind != FEMU_JSON_OBJECT) return NULL;
  return !fields ? &empty : fields->kind == FEMU_JSON_OBJECT ? fields : NULL;
}

bool femu_pipeline_extended(const Json *stages) {
  for (size_t i = 1; i < length(stages); ++i) {
    const Json *step = at(stages, i);
    femu_slice_t name = str(step, "name");
    if (is(name, "select")) {
      const Json *fields = aliases(at(get(step, "args"), 0));
      if (fields) for (size_t j = 0; j < fields->u.object_val.count; ++j)
        if (!get(fields->u.object_val.members[j].value, "fieldReferenceValue")) return true;
    } else if (is(name, "where") || is(name, "add_fields") || is(name, "aggregate") ||
               is(name, "distinct") || is(name, "unnest") || is(name, "replace_with") ||
               is(name, "sample") || is(name, "union") || is(name, "find_nearest") || is(name, "search")) return true;
  }
  return false;
}

static Value integer(int64_t n) { return (Value){.kind = FEMU_VAL_INT64, .u.int64_val = n}; }
static Value real(double n) { return (Value){.kind = FEMU_VAL_DOUBLE, .u.double_val = n}; }
static Value boolean(bool b) { return (Value){.kind = FEMU_VAL_BOOL, .u.bool_val = b}; }
static bool numeric(Value v) { return v.kind == FEMU_VAL_INT64 || v.kind == FEMU_VAL_DOUBLE; }
static double number(Value v) { return v.kind == FEMU_VAL_INT64 ? (double)v.u.int64_val : v.u.double_val; }

static Error key(const Env *env, const Value *v, femu_slice_t *out) {
  femu_codec_err_t rc = femu_encode_order_key(v, env->arena, out);
  return rc == FEMU_CODEC_OK ? FEMU_SVC_OK : rc == FEMU_CODEC_ERR_OOM ? OOM : INVALID;
}

static Error compare(const Env *env, const Value *a, const Value *b, int *order) {
  femu_slice_t x, y;
  TRY(key(env, a, &x));
  TRY(key(env, b, &y));
  *order = femu_compare_order_keys(x, y);
  return FEMU_SVC_OK;
}

static Error arithmetic(femu_slice_t op, Value a, Value b, Value *out) {
  if (a.kind == FEMU_VAL_INT64 && b.kind == FEMU_VAL_INT64) {
    int64_t x = a.u.int64_val, y = b.u.int64_val, n;
    if (is(op, "divide") || is(op, "mod")) {
      if (!y) return INVALID;
      if (x == INT64_MIN && y == -1) n = is(op, "mod") ? 0 : INT64_MIN;
      else n = is(op, "mod") ? x % y : x / y;
    } else {
      bool overflow = is(op, "add") ? __builtin_add_overflow(x, y, &n) :
                      is(op, "subtract") ? __builtin_sub_overflow(x, y, &n) : __builtin_mul_overflow(x, y, &n);
      if (overflow) return INVALID;
    }
    *out = integer(n);
  } else {
    double x = number(a), y = number(b);
    if (is(op, "add")) *out = real(x + y);
    else if (is(op, "subtract")) *out = real(x - y);
    else if (is(op, "multiply")) *out = real(x * y);
    else if (is(op, "mod")) *out = real(fmod(x, y));
    else if (y == 0) *out = real(x == 0 || isnan(x) ? NAN : signbit(x) == signbit(y) ? INFINITY : -INFINITY);
    else *out = real(x / y);
  }
  return FEMU_SVC_OK;
}

static bool comparable(Value a, Value b) {
  if (numeric(a) && numeric(b)) return !!isnan(number(a)) == !!isnan(number(b));
  return a.kind == b.kind;
}

static Value string_value(femu_slice_t s) {
  return (Value){.kind = FEMU_VAL_STRING, .u.slice_val = s};
}

static int week_start(femu_slice_t unit) {
  static const char *const names[] = {"week(sunday)", "week(monday)", "week(tuesday)", "week(wednesday)",
                                     "week(thursday)", "week(friday)", "week(saturday)"};
  if (is(unit, "week")) return UCAL_SUNDAY;
  for (int i = 0; i < 7; ++i) if (is(unit, names[i])) return UCAL_SUNDAY + i;
  return 0;
}

static bool custom_gmt(femu_slice_t zone) {
  if ((zone.len != 6 && zone.len != 9 && zone.len != 12) || memcmp(zone.ptr, "GMT", 3) ||
      (zone.ptr[3] != '+' && zone.ptr[3] != '-')) return false;
  for (size_t i = 4; i < zone.len; i += 3) {
    int tens = zone.ptr[i] - '0', ones = zone.ptr[i + 1] - '0';
    if ((i > 4 && zone.ptr[i-1] != ':') || tens < 0 || tens > 9 || ones < 0 || ones > 9 ||
        tens * 10 + ones > (i == 4 ? 23 : 59)) return false;
  }
  return true;
}

static Error calendar(const Env *env, bool extract, femu_timestamp_t ts, femu_slice_t unit, femu_slice_t zone, Value *out) {
  if (custom_gmt(zone)) return UNSUPPORTED;
  int start = week_start(unit);
#ifdef FEMU_HAVE_ICU
  char name[256] = {0};
  if (zone.len && zone.len < sizeof(name) && !memchr(zone.ptr, 0, zone.len))
    memcpy(name, zone.ptr, zone.len);
  femu_fn_schedule_t rules = {0};
  if (!femu_calendar_zone_open(name, &rules))
    return invalid(env, extract ? "timestamp_extract(...) given an invalid timezone" : "timestamp_trunc(...) given an invalid timezone");
  /* ICU performs Gregorian arithmetic in UTC. Only the bundled TZif data
   * determines which local date and time the instant represents. */
  const UChar utc[] = {'U', 'T', 'C'};
  UErrorCode status = U_ZERO_ERROR;
  UCalendar *cal = ucal_open(utc, 3, "en_US_POSIX", UCAL_GREGORIAN, &status);
  if (U_FAILURE(status)) return INVALID;
  ucal_setGregorianChange(cal, -8640000000000000.0, &status);
  ucal_setMillis(cal, (double)femu_calendar_local(&rules, ts.seconds) * 1000, &status);
  bool iso = is(unit, "isoweek") || is(unit, "isoyear");
  ucal_setAttribute(cal, UCAL_FIRST_DAY_OF_WEEK, iso ? UCAL_MONDAY : UCAL_SUNDAY);
  ucal_setAttribute(cal, UCAL_MINIMAL_DAYS_IN_FIRST_WEEK, iso ? 4 : 1);
  int month = ucal_get(cal, UCAL_MONTH, &status);
  if (extract) {
    if (start) {
      int day = ucal_get(cal, UCAL_DAY_OF_YEAR, &status);
      int dow = ucal_get(cal, UCAL_DAY_OF_WEEK, &status);
      *out = integer((day + 6 - (dow - start + 7) % 7) / 7);
    } else if (is(unit, "microsecond")) *out = integer(ts.nanos / 1000);
    else if (is(unit, "millisecond")) *out = integer(ts.nanos / 1000000);
    else if (is(unit, "month")) *out = integer(month + 1);
    else if (is(unit, "quarter")) *out = integer(month / 3 + 1);
    else {
      UCalendarDateFields field = is(unit, "year") ? UCAL_YEAR : is(unit, "isoyear") ? UCAL_YEAR_WOY :
          is(unit, "isoweek") ? UCAL_WEEK_OF_YEAR : is(unit, "day") ? UCAL_DATE : is(unit, "dayofweek") ? UCAL_DAY_OF_WEEK :
          is(unit, "dayofyear") ? UCAL_DAY_OF_YEAR : is(unit, "hour") ? UCAL_HOUR_OF_DAY :
          is(unit, "minute") ? UCAL_MINUTE : is(unit, "second") ? UCAL_SECOND : UCAL_FIELD_COUNT;
      if (field == UCAL_FIELD_COUNT) status = U_ILLEGAL_ARGUMENT_ERROR;
      else *out = integer(ucal_get(cal, field, &status));
    }
  } else {
    if (is(unit, "microsecond")) ts.nanos -= ts.nanos % 1000;
    else if (is(unit, "millisecond")) ts.nanos -= ts.nanos % 1000000;
    else {
      ts.nanos = 0;
      if (!is(unit, "second")) {
        int ty = ucal_get(cal, UCAL_EXTENDED_YEAR, &status);
        int tm = ucal_get(cal, UCAL_MONTH, &status);
        int td = ucal_get(cal, UCAL_DATE, &status);
        int th = ucal_get(cal, UCAL_HOUR_OF_DAY, &status);
        int tmin = ucal_get(cal, UCAL_MINUTE, &status);
        int tsec = 0;
        if (!is(unit, "minute")) {
          tmin = 0;
          if (!is(unit, "hour")) {
            th = 0;
            if (is(unit, "month") || is(unit, "quarter") || is(unit, "year")) {
              td = 1;
              if (is(unit, "quarter")) tm = month / 3 * 3;
              if (is(unit, "year")) tm = 0;
            } else if (start || iso) {
              if (is(unit, "isoyear")) {
                int year = ucal_get(cal, UCAL_YEAR_WOY, &status);
                ucal_setDate(cal, year, UCAL_JANUARY, 4, &status);
              }
              int dow = ucal_get(cal, UCAL_DAY_OF_WEEK, &status);
              ucal_add(cal, UCAL_DATE, -((dow - (iso ? UCAL_MONDAY : start) + 7) % 7), &status);
              ty = ucal_get(cal, UCAL_EXTENDED_YEAR, &status);
              tm = ucal_get(cal, UCAL_MONTH, &status);
              td = ucal_get(cal, UCAL_DATE, &status);
            } else if (!is(unit, "day")) status = U_ILLEGAL_ARGUMENT_ERROR;
          }
        }
        if (U_SUCCESS(status)) {
          /* Reject ambiguous (DST fall-back) or skipped (DST spring-forward) local wall times. */
          ucal_clear(cal);
          ucal_setDateTime(cal, ty, tm, td, th, tmin, tsec, &status);
          double millis = ucal_getMillis(cal, &status);
          if (U_FAILURE(status) || !isfinite(millis)) {
            ucal_close(cal);
            return INVALID;
          }
          int64_t local = (int64_t)(millis / 1000.0);
          int64_t seconds = femu_calendar_utc(&rules, local);
          /* Reject gaps and folds as before. The earlier occurrence is
           * ambiguous if the offset after the transition also maps here. */
          int64_t later = seconds + 108000;
          int64_t other = local - (femu_calendar_local(&rules, later) - later);
          if (femu_calendar_local(&rules, seconds) != local ||
              (seconds != other && femu_calendar_local(&rules, other) == local)) {
            ucal_close(cal);
            return UNSUPPORTED;
          }
          if (seconds >= -62135596800LL && seconds <= 253402300799LL) ts.seconds = seconds;
          else status = U_ILLEGAL_ARGUMENT_ERROR;
        }
      }
    }
    *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = ts};
  }
  ucal_close(cal);
  return U_FAILURE(status) ? INVALID : FEMU_SVC_OK;
#else
  (void)start;
  if (!is(zone, "UTC") && !is(zone, "Etc/UTC") && !is(zone, "GMT") && !is(zone, "Z")) {
    return invalid(env, extract ? "timestamp_extract(...) given an invalid timezone" : "timestamp_trunc(...) given an invalid timezone");
  }
  time_t sec = (time_t)ts.seconds;
  struct tm tm_utc;
#ifdef _WIN32
  if (gmtime_s(&tm_utc, &sec) != 0) return INVALID;
#else
  if (gmtime_r(&sec, &tm_utc) == NULL) return INVALID;
#endif
  if (extract) {
    if (is(unit, "microsecond")) *out = integer(ts.nanos / 1000);
    else if (is(unit, "millisecond")) *out = integer(ts.nanos / 1000000);
    else if (is(unit, "second")) *out = integer(tm_utc.tm_sec);
    else if (is(unit, "minute")) *out = integer(tm_utc.tm_min);
    else if (is(unit, "hour")) *out = integer(tm_utc.tm_hour);
    else if (is(unit, "day")) *out = integer(tm_utc.tm_mday);
    else if (is(unit, "month")) *out = integer(tm_utc.tm_mon + 1);
    else if (is(unit, "quarter")) *out = integer(tm_utc.tm_mon / 3 + 1);
    else if (is(unit, "year")) *out = integer(tm_utc.tm_year + 1900);
    else if (is(unit, "dayofweek")) *out = integer(tm_utc.tm_wday + 1);
    else if (is(unit, "dayofyear")) *out = integer(tm_utc.tm_yday + 1);
    else return UNSUPPORTED;
    return FEMU_SVC_OK;
  }
  if (is(unit, "microsecond")) ts.nanos -= ts.nanos % 1000;
  else if (is(unit, "millisecond")) ts.nanos -= ts.nanos % 1000000;
  else if (is(unit, "second")) ts.nanos = 0;
  else if (is(unit, "minute")) { ts.nanos = 0; ts.seconds -= (ts.seconds % 60 + 60) % 60; }
  else if (is(unit, "hour")) { ts.nanos = 0; ts.seconds -= (ts.seconds % 3600 + 3600) % 3600; }
  else if (is(unit, "day")) { ts.nanos = 0; ts.seconds -= (ts.seconds % 86400 + 86400) % 86400; }
  else return UNSUPPORTED;
  *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = ts};
  return FEMU_SVC_OK;
#endif
}

static Error time_math(femu_slice_t op, Value a, Value b, Value c, Value *out) {
  bool diff = is(op, "timestamp_diff");
  if (a.kind != FEMU_VAL_TIMESTAMP || (diff ? b.kind != FEMU_VAL_TIMESTAMP || c.kind != FEMU_VAL_STRING :
      b.kind != FEMU_VAL_STRING || c.kind != FEMU_VAL_INT64)) return INVALID;
  femu_slice_t unit = diff ? c.u.slice_val : b.u.slice_val;
  int64_t scale = is(unit, "day") ? 86400000000LL : is(unit, "hour") ? 3600000000LL :
                  is(unit, "minute") ? 60000000 : is(unit, "second") ? 1000000 :
                  is(unit, "millisecond") ? 1000 : is(unit, "microsecond") ? 1 : 0;
  if (!scale) return INVALID;
  __int128 ns = (__int128)a.u.timestamp_val.seconds * 1000000000 + a.u.timestamp_val.nanos;
  if (diff) {
    ns -= (__int128)b.u.timestamp_val.seconds * 1000000000 + b.u.timestamp_val.nanos;
    *out = integer((int64_t)(ns / (scale * 1000)));
  } else {
    int64_t delta;
    if (__builtin_mul_overflow(scale, c.u.int64_val, &delta)) return INVALID;
    if (is(op, "timestamp_subtract") && __builtin_sub_overflow((int64_t)0, delta, &delta)) return INVALID;
    ns += (__int128)delta * 1000;
    if (ns < (__int128)-62135596800LL * 1000000000 || ns >= (__int128)253402300800LL * 1000000000) return INVALID;
    int64_t rem = (int64_t)(ns % 1000000000);
    if (rem < 0) rem += 1000000000;
    *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = {(int64_t)((ns - rem) / 1000000000), (uint32_t)rem}};
  }
  return FEMU_SVC_OK;
}

static Error change_case(const Env *env, femu_slice_t input, bool upper, Value *out) {
  if (input.len > INT32_MAX) return INVALID;
  if (!input.len) { *out = string_value(input); return FEMU_SVC_OK; }
#ifdef FEMU_HAVE_ICU
  UErrorCode status = U_ZERO_ERROR;
  UCaseMap *map = ucasemap_open("", 0, &status);
  if (U_FAILURE(status)) return INVALID;
  int32_t cap = (int32_t)input.len;
  for (;;) {
    char *p = femu_arena_alloc(env->arena, (size_t)cap);
    if (!p) { ucasemap_close(map); return OOM; }
    int32_t len = upper ? ucasemap_utf8ToUpper(map, p, cap, (const char *)input.ptr, (int32_t)input.len, &status)
                        : ucasemap_utf8ToLower(map, p, cap, (const char *)input.ptr, (int32_t)input.len, &status);
    if (status != U_BUFFER_OVERFLOW_ERROR || len <= cap) {
      ucasemap_close(map);
      if (U_FAILURE(status)) return INVALID;
      *out = string_value(femu_slice_from_bytes((const uint8_t *)p, (size_t)len));
      return FEMU_SVC_OK;
    }
    cap = len;
    status = U_ZERO_ERROR;
  }
#else
  uint8_t *p = femu_arena_alloc(env->arena, input.len);
  if (!p) return OOM;
  for (size_t i = 0; i < input.len; ++i) {
    uint8_t b = input.ptr[i];
    p[i] = upper ? (b >= 'a' && b <= 'z' ? (uint8_t)(b - 32U) : b)
                 : (b >= 'A' && b <= 'Z' ? (uint8_t)(b + 32U) : b);
  }
  *out = string_value(femu_slice_from_bytes(p, input.len));
  return FEMU_SVC_OK;
#endif
}

static Error regex_result(const Env *env, femu_slice_t op, femu_slice_t x, femu_slice_t pattern, Value *out) {
  femu_re2_prog_t re;
  if (femu_re2_compile(pattern, &re) != FEMU_RE2_OK) return invalid(env, "Unsupported regex syntax.");
  Error rc = FEMU_SVC_OK;
  bool all = is(op, "regex_find_all");
  if (is(op, "regex_match")) {
    bool match = false;
    if (femu_re2_is_full_match(&re, x, &match) != FEMU_RE2_OK) rc = INVALID;
    else *out = boolean(match);
  } else if (is(op, "regex_contains")) {
    femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1] = {0};
    *out = boolean(femu_re2_find(&re, x, groups));
  } else if (re.num_groups > 1) rc = invalid(env, "At most one capture group is supported.");
  else {
    size_t count = 0, cap = 0, pos = 0;
    Value *items = NULL;
    for (;;) {
      femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1] = {0};
      if (!femu_re2_find_from(&re, x, pos, groups)) break;
      femu_slice_t capture = groups[re.num_groups];
      Value match = capture.ptr ? string_value(capture) : (Value){.kind = FEMU_VAL_NULL};
      if (!all) { *out = match; break; }
      if (count == cap) {
        cap = cap ? cap * 2 : 8;
        Value *next = femu_arena_calloc(env->arena, cap, sizeof(Value));
        if (!next) { rc = OOM; break; }
        if (count) memcpy(next, items, count * sizeof(Value));
        items = next;
      }
      items[count++] = match;
      size_t end = groups[0].ptr ? (size_t)(groups[0].ptr - x.ptr) + groups[0].len : pos;
      if (!groups[0].len) {
        if (end >= x.len) break;
        do { ++end; } while (end < x.len && (x.ptr[end] & 192U) == 128U);
      }
      pos = end;
    }
    if (all) *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, count}};
  }
  femu_re2_destroy(&re);
  return rc;
}

static int entry_order(const void *a, const void *b) {
  const femu_map_entry_t *x = a, *y = b;
  return femu_slice_cmp(x->key, y->key);
}

static Error map_array(const Env *env, Value map, femu_slice_t op, Value *out) {
  size_t n = map.u.map_val.count;
  femu_map_entry_t *entries = n ? femu_arena_calloc(env->arena, n, sizeof(*entries)) : NULL;
  Value *items = n ? femu_arena_calloc(env->arena, n, sizeof(Value)) : NULL;
  if (n && (!entries || !items)) return OOM;
  if (n) memcpy(entries, map.u.map_val.entries, n * sizeof(*entries));
  if (n > 1) qsort(entries, n, sizeof(*entries), entry_order);
  for (size_t i = 0; i < n; ++i) {
    Value k = string_value(entries[i].key);
    if (is(op, "map_keys")) items[i] = k;
    else if (is(op, "map_values")) items[i] = *entries[i].value;
    else {
      items[i].kind = FEMU_VAL_MAP;
      TRY(env->assign(&items[i], femu_slice_from_cstr("k"), &k, env->arena));
      TRY(env->assign(&items[i], femu_slice_from_cstr("v"), entries[i].value, env->arena));
    }
  }
  *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, n}};
  return FEMU_SVC_OK;
}

static Error concatenate(const Env *env, const Value *args, size_t count, Value *out) {
  size_t total = 0;
  bool array = args[0].kind == FEMU_VAL_ARRAY;
  if (!array && args[0].kind != FEMU_VAL_STRING && args[0].kind != FEMU_VAL_BYTES)
    return args[0].kind == FEMU_VAL_NULL ? FEMU_SVC_OK : INVALID;
  for (size_t i = 0; i < count; ++i) {
    if (args[i].kind == FEMU_VAL_NULL) return FEMU_SVC_OK;
    if (args[i].kind != args[0].kind) return INVALID;
    size_t len = array ? args[i].u.array_val.count : args[i].u.slice_val.len;
    if (!femu_pipeline_rows_fit(total, len, array ? SIZE_MAX / sizeof(Value) : SIZE_MAX)) return OOM;
    total += len;
  }
  size_t width = array ? sizeof(Value) : 1;
  uint8_t *buf = femu_arena_calloc(env->arena, total ? total : 1, width);
  if (!buf) return OOM;
  size_t off = 0;
  for (size_t i = 0; i < count; ++i) {
    size_t len = array ? args[i].u.array_val.count : args[i].u.slice_val.len;
    const void *src = array ? (const void *)args[i].u.array_val.items : (const void *)args[i].u.slice_val.ptr;
    if (len) memcpy(buf + off, src, len * width);
    off += len * width;
  }
  out->kind = args[0].kind;
  if (array) {
    out->u.array_val.items = (const Value *)buf;
    out->u.array_val.count = total;
  } else out->u.slice_val = femu_slice_from_bytes(buf, total);
  return FEMU_SVC_OK;
}

/* Map keys are literals, including keys containing dots. Keep the input immutable. */
static Error edit_map(const Env *env, femu_slice_t op, const Value *args, const bool *missing, size_t n, Value *out) {
  bool merge = is(op, "map_merge"), set = is(op, "map_set");
  if (set && n % 2 == 0) return INVALID;
  size_t cap = merge ? 0 : n / 2;
  for (size_t i = 0; i < (merge ? n : 1); ++i) {
    if (args[i].kind == FEMU_VAL_NULL) return FEMU_SVC_OK;
    if (args[i].kind != FEMU_VAL_MAP) return INVALID;
    if (!femu_pipeline_rows_fit(cap, args[i].u.map_val.count, SIZE_MAX / sizeof(femu_map_entry_t))) return OOM;
    cap += args[i].u.map_val.count;
  }
  femu_map_entry_t *entries = cap ? femu_arena_calloc(env->arena, cap, sizeof(*entries)) : NULL;
  if (cap && !entries) return OOM;
  size_t used = args[0].u.map_val.count;
  if (used) memcpy(entries, args[0].u.map_val.entries, used * sizeof(*entries));
  for (size_t i = 1; i < n; i += set ? 2 : 1) {
    if (!merge && args[i].kind == FEMU_VAL_NULL) return FEMU_SVC_OK;
    if (!merge && args[i].kind != FEMU_VAL_STRING) return INVALID;
    for (size_t j = 0; j < (merge ? args[i].u.map_val.count : 1); ++j) {
      femu_slice_t name = merge ? args[i].u.map_val.entries[j].key : args[i].u.slice_val;
      const Value *value = merge ? args[i].u.map_val.entries[j].value : set && !missing[i+1] ? &args[i+1] : NULL;
      size_t k = 0;
      while (k < used && !femu_slice_eq(entries[k].key, name)) ++k;
      if (value) {
        if (k == used) ++used;
        entries[k] = (femu_map_entry_t){name, value};
      } else if (k < used) {
        --used;
        entries[k] = entries[used];
      }
    }
  }
  if (used > 1) qsort(entries, used, sizeof(*entries), entry_order);
  *out = (Value){.kind = FEMU_VAL_MAP, .u.map_val = {entries, used}};
  return FEMU_SVC_OK;
}

static Error split_text(const Env *env, Value value, femu_slice_t separator, Value *out) {
  femu_slice_t x = value.u.slice_val;
  size_t count = 0;
  Value *items = NULL;
  for (int pass = 0; pass < 2; ++pass) {
    size_t start = 0;
    count = 0;
    for (size_t i = 0; i <= x.len;) {
      if (!separator.len) {
        if (i == x.len) break;
        ++i;
        if (value.kind == FEMU_VAL_STRING) while (i < x.len && (x.ptr[i] & 192U) == 128U) ++i;
      } else if (i < x.len && (separator.len > x.len - i || memcmp(x.ptr + i, separator.ptr, separator.len))) {
        ++i;
        continue;
      }
      if (items) {
        items[count] = value;
        items[count].u.slice_val = femu_slice_from_bytes(x.ptr ? x.ptr + start : NULL, i - start);
      }
      ++count;
      if (i == x.len) break;
      i += separator.len;
      start = i;
    }
    if (!pass && count) {
      items = femu_arena_calloc(env->arena, count, sizeof(Value));
      if (!items) return OOM;
    }
  }
  *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, count}};
  return FEMU_SVC_OK;
}

static Error replace_text(const Env *env, femu_slice_t x, femu_slice_t find, femu_slice_t replacement, bool all, Value *out) {
  if (!find.len) { *out = string_value(x); return FEMU_SVC_OK; }
  size_t bytes = 0;
  uint8_t *buf = NULL;
  for (int pass = 0; pass < 2; ++pass) {
    bytes = 0;
    bool enabled = true;
    for (size_t i = 0; i < x.len;) {
      bool match = enabled && find.len <= x.len - i && !memcmp(x.ptr + i, find.ptr, find.len);
      size_t len = match ? replacement.len : 1;
      if (!femu_pipeline_rows_fit(bytes, len, 1048576)) return UNSUPPORTED;
      if (buf && len) memcpy(buf + bytes, match ? replacement.ptr : x.ptr + i, len);
      bytes += len;
      i += match ? find.len : 1;
      if (match) enabled = all;
    }
    if (!pass) {
      buf = femu_arena_alloc(env->arena, bytes ? bytes : 1);
      if (!buf) return OOM;
    }
  }
  *out = string_value(femu_slice_from_bytes(buf, bytes));
  return FEMU_SVC_OK;
}

static uint64_t splitmix(uint64_t *state) {
  uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}

static uint64_t draw_below(uint64_t *rng, uint64_t bound) {
  uint64_t draw;
  do { draw = splitmix(rng); } while (draw >= UINT64_MAX - UINT64_MAX % bound);
  return draw % bound;
}

typedef struct pipeline_binding {
  femu_slice_t name;
  Value value;
  const struct pipeline_binding *outer;
} Binding;

static const char *type_name(Value value) {
  static const char *const names[] = {
    "null", "boolean", "int64", "float64", "timestamp", "string", "bytes",
    "reference", "geo_point", "array", "vector", "map"
  };
  return names[value.kind];
}

static Error round_to(const Env *env, Value input, int64_t places, Value *out) {
  if (input.kind == FEMU_VAL_INT64) {
    if (places >= 0) { *out = input; return FEMU_SVC_OK; }
    if (places < -18) { *out = integer(0); return FEMU_SVC_OK; }
    int64_t unit = 1;
    while (places++ < 0) unit *= 10;
    int64_t i = input.u.int64_val, rest = i % unit, base = i - rest;
    if (llabs(rest) >= unit / 2 && __builtin_add_overflow(base, i < 0 ? -unit : unit, &base))
      return invalid(env, "round(...) int64 overflow");
    *out = integer(base);
  } else {
    double d = number(input);
    if (places > 308) *out = input;
    else if (places < -308) *out = real(0);
    else {
      double scale = pow(10, fabs((double)places));
      *out = real(places < 0 ? round(d / scale) * scale : isfinite(d * scale) ? round(d * scale) / scale : d);
    }
  }
  return FEMU_SVC_OK;
}

typedef struct {
  const Value *value;
  femu_slice_t key;
} OrderedValue;

static int value_order(const void *a, const void *b) {
  return femu_compare_order_keys(((const OrderedValue *)a)->key, ((const OrderedValue *)b)->key);
}

static Error extrema(const Env *env, Value array, int64_t take, bool maximum, Value *out) {
  if (take < 0) return UNSUPPORTED;
  size_t n = take ? array.u.array_val.count : 0;
  OrderedValue *values = n ? femu_arena_calloc(env->arena, n, sizeof(*values)) : NULL;
  if (n && !values) return OOM;
  size_t used = 0;
  for (size_t i = 0; i < n; ++i) {
    const Value *v = &array.u.array_val.items[i];
    if (v->kind == FEMU_VAL_NULL) continue;
    if (used && v->kind != values[0].value->kind) return UNSUPPORTED;
    values[used].value = v;
    TRY(key(env, v, &values[used].key));
    ++used;
  }
  if (used > 1) qsort(values, used, sizeof(*values), value_order);
  n = (size_t)femu_pipeline_boundary(0, used, (uint64_t)take);
  Value *items = n ? femu_arena_calloc(env->arena, n, sizeof(Value)) : NULL;
  if (n && !items) return OOM;
  for (size_t i = 0; i < n; ++i) items[i] = *values[maximum ? used - 1 - i : i].value;
  *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, n}};
  return FEMU_SVC_OK;
}

static bool strip_char(UChar32 c, const Value *set, bool bytes) {
  if (!set) return bytes ? (c == 32 || (c >= 9 && c <= 13 && c != 11)) : u_isUWhiteSpace(c);
  femu_slice_t chars = set->u.slice_val;
  if (bytes) return chars.len && memchr(chars.ptr, c, chars.len);
  for (int32_t i = 0; i < (int32_t)chars.len;) {
    UChar32 current;
    U8_NEXT(chars.ptr, i, (int32_t)chars.len, current);
    if (current == c) return true;
  }
  return false;
}

static Error trim(femu_slice_t op, Value a, const Value *set, Value *out) {
  bool bytes = a.kind == FEMU_VAL_BYTES;
  if ((!bytes && a.kind != FEMU_VAL_STRING) || (set && set->kind != a.kind)) return INVALID;
  femu_slice_t x = a.u.slice_val;
  if (x.len > INT32_MAX || (set && set->u.slice_val.len > INT32_MAX)) return INVALID;
  int32_t begin = 0, end = (int32_t)x.len;
  while (!is(op, "rtrim") && begin < end) {
    int32_t next = begin;
    UChar32 c;
    if (bytes) c = x.ptr[next++];
    else U8_NEXT(x.ptr, next, end, c);
    if (!strip_char(c, set, bytes)) break;
    begin = next;
  }
  while (!is(op, "ltrim") && begin < end) {
    int32_t prev = end;
    UChar32 c;
    if (bytes) c = x.ptr[--prev];
    else U8_PREV(x.ptr, begin, prev, c);
    if (!strip_char(c, set, bytes)) break;
    end = prev;
  }
  *out = a;
  if (x.len) out->u.slice_val = femu_slice_from_bytes(x.ptr + begin, (size_t)(end - begin));
  return FEMU_SVC_OK;
}

static Error unary_value(const Env *env, femu_slice_t op, Value a, Value *out, bool *missing) {
  if (is(op, "not") && a.kind == FEMU_VAL_BOOL) *out = boolean(!a.u.bool_val);
  else if (is(op, "storage_size") && a.kind == FEMU_VAL_STRING) *out = integer((int64_t)a.u.slice_val.len + 1);
  else if (is(op, "namespace") && a.kind == FEMU_VAL_REFERENCE) *out = string_value(femu_slice_from_cstr(""));
  else if (a.kind == FEMU_VAL_REFERENCE && (is(op, "document_id") || is(op, "collection_id") || is(op, "parent"))) {
    femu_slice_t path = a.u.slice_val;
    size_t doc = femu_pipeline_last_segment(path.ptr, path.len);
    size_t coll = doc ? femu_pipeline_last_segment(path.ptr, doc - 1) : 0;
    if (!coll || doc == path.len || coll == doc - 1) return INVALID;
    if (is(op, "parent")) {
      *out = a;
      out->u.slice_val.len = coll - 1;
    } else *out = string_value(is(op, "document_id") ? femu_slice_from_bytes(path.ptr + doc, path.len - doc) :
                              femu_slice_from_bytes(path.ptr + coll, doc - 1 - coll));
  } else if (is(op, "negate") && numeric(a)) {
    if ((a.kind == FEMU_VAL_INT64 && a.u.int64_val == INT64_MIN) || !isfinite(number(a))) return UNSUPPORTED;
    *out = a.kind == FEMU_VAL_INT64 ? integer(-a.u.int64_val) : real(-number(a));
  } else if (is(op, "array_length") && a.kind == FEMU_VAL_ARRAY) *out = integer((int64_t)a.u.array_val.count);
  else if (is(op, "map_length") && a.kind == FEMU_VAL_MAP) *out = integer((int64_t)a.u.map_val.count);
  else if ((is(op, "array_first") || is(op, "array_last")) && a.kind == FEMU_VAL_ARRAY) {
    if (!a.u.array_val.count) *missing = true;
    else *out = a.u.array_val.items[is(op, "array_first") ? 0 : a.u.array_val.count - 1];
  } else if ((is(op, "map_keys") || is(op, "map_values") || is(op, "map_entries")) && a.kind == FEMU_VAL_MAP) {
    return map_array(env, a, op, out);
  } else if (is(op, "vector_length") && a.kind == FEMU_VAL_VECTOR) *out = integer((int64_t)a.u.vector_val.count);
  else if ((is(op, "timestamp_to_unix_seconds") || is(op, "timestamp_to_unix_millis") || is(op, "timestamp_to_unix_micros")) && a.kind == FEMU_VAL_TIMESTAMP) {
    int64_t scale = is(op, "timestamp_to_unix_seconds") ? 1 : is(op, "timestamp_to_unix_millis") ? 1000 : 1000000;
    *out = integer(a.u.timestamp_val.seconds * scale + a.u.timestamp_val.nanos / (1000000000 / scale));
  } else if ((is(op, "unix_seconds_to_timestamp") || is(op, "unix_millis_to_timestamp") || is(op, "unix_micros_to_timestamp")) && a.kind == FEMU_VAL_INT64) {
    int64_t scale = is(op, "unix_seconds_to_timestamp") ? 1 : is(op, "unix_millis_to_timestamp") ? 1000 : 1000000;
    int64_t sec = a.u.int64_val / scale, rem = a.u.int64_val % scale;
    if (rem < 0) { --sec; rem += scale; }
    if (sec < -62135596800LL || sec > 253402300799LL) return INVALID;
    *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = {sec, (uint32_t)(rem * (1000000000 / scale))}};
  } else if (is(op, "abs") && numeric(a)) {
    if (a.kind == FEMU_VAL_INT64 && a.u.int64_val == INT64_MIN) return invalid(env, "abs(...) cannot be used on minimum Int64 value (-2^63)");
    *out = a.kind == FEMU_VAL_INT64 ? integer(llabs(a.u.int64_val)) : real(fabs(number(a)));
  } else if (is(op, "sqrt") && numeric(a)) {
    if (number(a) < 0) return invalid(env, "sqrt(...) cannot be used on negative numbers");
    *out = real(sqrt(number(a)));
  } else if (is(op, "exp") && numeric(a)) *out = real(exp(number(a)));
  else if ((is(op, "log10") || is(op, "ln") || is(op, "log")) && numeric(a)) {
    if (number(a) <= 0) return INVALID;
    *out = real(is(op, "log10") ? log10(number(a)) : log(number(a)));
  } else if ((is(op, "ceil") || is(op, "floor") || is(op, "trunc") || is(op, "round")) && numeric(a)) {
    double x = number(a);
    *out = a.kind == FEMU_VAL_INT64 ? a : real(is(op, "ceil") ? ceil(x) : is(op, "floor") ? floor(x) : is(op, "round") ? round(x) : trunc(x));
  } else if ((is(op, "to_lower") || is(op, "to_upper")) && a.kind == FEMU_VAL_STRING) {
    return change_case(env, a.u.slice_val, is(op, "to_upper"), out);
  } else if (is(op, "byte_length") && (a.kind == FEMU_VAL_STRING || a.kind == FEMU_VAL_BYTES)) {
    *out = integer((int64_t)a.u.slice_val.len);
  } else if (is(op, "string_reverse") && a.kind == FEMU_VAL_STRING) {
    femu_slice_t x = a.u.slice_val;
    uint8_t *buf = femu_arena_alloc(env->arena, x.len ? x.len : 1);
    if (!buf) return OOM;
    for (size_t i = 0; i < x.len;) {
      size_t begin = i++;
      while (i < x.len && (x.ptr[i] & 192U) == 128U) ++i;
      memcpy(buf + x.len - i, x.ptr + begin, i - begin);
    }
    *out = string_value(femu_slice_from_bytes(buf, x.len));
  } else if (is(op, "char_length") && a.kind == FEMU_VAL_STRING) {
    int64_t chars = 0;
    for (size_t i = 0; i < a.u.slice_val.len; ++i) if ((a.u.slice_val.ptr[i] & 192U) != 128U) ++chars;
    *out = integer(chars);
  } else return UNSUPPORTED;
  return FEMU_SVC_OK;
}

static Error binary_value(const Env *env, femu_slice_t op, Value a, bool absent, Value b, Value *out, bool *missing) {
  if (is(op, "is_type") && b.kind == FEMU_VAL_STRING) {
    if (!absent) *out = boolean(is(b.u.slice_val, type_name(a)) || (is(b.u.slice_val, "number") && numeric(a)));
    return FEMU_SVC_OK;
  }
  if (is(op, "cmp") && a.kind == FEMU_VAL_INT64 && b.kind == FEMU_VAL_INT64) {
    *out = integer((a.u.int64_val > b.u.int64_val) - (a.u.int64_val < b.u.int64_val));
    return FEMU_SVC_OK;
  }
  if ((is(op, "equal_any") || is(op, "not_equal_any")) && b.kind == FEMU_VAL_ARRAY) {
    bool found = false;
    for (size_t i = 0; !absent && i < b.u.array_val.count; ++i) {
      int cmp;
      TRY(compare(env, &a, &b.u.array_val.items[i], &cmp));
      if (!cmp) { found = true; break; }
    }
    *out = boolean(found != is(op, "not_equal_any"));
    return FEMU_SVC_OK;
  }
  if ((is(op, "array_contains_any") || is(op, "array_contains_all")) && a.kind == FEMU_VAL_ARRAY && b.kind == FEMU_VAL_ARRAY) {
    bool all = is(op, "array_contains_all");
    *out = boolean(all);
    for (size_t i = 0; i < b.u.array_val.count; ++i) {
      bool found = false;
      for (size_t j = 0; j < a.u.array_val.count; ++j) {
        int cmp;
        TRY(compare(env, &a.u.array_val.items[j], &b.u.array_val.items[i], &cmp));
        if (!cmp) { found = true; break; }
      }
      if (found != all) { *out = boolean(found); break; }
    }
    return FEMU_SVC_OK;
  }
  if (is(op, "has_ancestor") && a.kind == FEMU_VAL_REFERENCE && b.kind == FEMU_VAL_REFERENCE) {
    femu_slice_t x = a.u.slice_val, y = b.u.slice_val;
    *out = boolean(y.len && y.len < x.len && x.ptr[y.len] == '/' && !memcmp(x.ptr, y.ptr, y.len));
    return FEMU_SVC_OK;
  }
  if (is(op, "replace_document_id") && a.kind == FEMU_VAL_REFERENCE && b.kind == FEMU_VAL_STRING) {
    femu_slice_t path = a.u.slice_val, id = b.u.slice_val;
    size_t prefix = femu_pipeline_last_segment(path.ptr, path.len);
    if (!prefix || !id.len || id.len > 1500 || memchr(id.ptr, '/', id.len) || is(id, ".") || is(id, "..")) return UNSUPPORTED;
    if (!femu_pipeline_rows_fit(prefix, id.len, SIZE_MAX)) return OOM;
    uint8_t *buf = femu_arena_alloc(env->arena, prefix + id.len);
    if (!buf) return OOM;
    memcpy(buf, path.ptr, prefix);
    memcpy(buf + prefix, id.ptr, id.len);
    *out = a;
    out->u.slice_val = femu_slice_from_bytes(buf, prefix + id.len);
    return FEMU_SVC_OK;
  }
  if (is(op, "round") && numeric(a) && b.kind == FEMU_VAL_INT64)
    return round_to(env, a, b.u.int64_val, out);
  if (is(op, "trunc") && numeric(a) && b.kind == FEMU_VAL_INT64 && !b.u.int64_val) {
    *out = a.kind == FEMU_VAL_INT64 ? a : real(trunc(number(a)));
    return FEMU_SVC_OK;
  }
  if ((is(op, "minimum_n") || is(op, "maximum_n")) && a.kind == FEMU_VAL_ARRAY && b.kind == FEMU_VAL_INT64)
    return extrema(env, a, b.u.int64_val, is(op, "maximum_n"), out);
  if ((is(op, "dot_product") || is(op, "euclidean_distance") || is(op, "cosine_distance")) &&
      a.kind == FEMU_VAL_VECTOR && b.kind == FEMU_VAL_VECTOR) {
    if (!a.u.vector_val.count || a.u.vector_val.count != b.u.vector_val.count) return UNSUPPORTED;
    double dot = 0, xx = 0, yy = 0, dist = 0;
    for (size_t i = 0; i < a.u.vector_val.count; ++i) {
      double x = a.u.vector_val.dims[i], y = b.u.vector_val.dims[i];
      dot += x * y;
      xx += x * x;
      yy += y * y;
      dist = hypot(dist, x - y);
    }
    if (is(op, "cosine_distance") && (!isfinite(xx * yy) || xx * yy <= 0)) return UNSUPPORTED;
    double result = is(op, "dot_product") ? dot : is(op, "euclidean_distance") ? dist : 1 - dot / sqrt(xx * yy);
    if (!isfinite(result)) return UNSUPPORTED;
    *out = real(result);
    return FEMU_SVC_OK;
  }
  if (is(op, "equal") || is(op, "not_equal") || is(op, "less_than") || is(op, "less_than_or_equal") ||
      is(op, "greater_than") || is(op, "greater_than_or_equal")) {
    bool unordered = absent != *missing || !comparable(a, b);
    *missing = false;
    if (unordered) {
      *out = boolean(is(op, "not_equal"));
      return FEMU_SVC_OK;
    }
    int c;
    TRY(compare(env, &a, &b, &c));
    *out = boolean(is(op, "equal") ? c == 0 : is(op, "not_equal") ? c != 0 :
                   is(op, "less_than") ? c < 0 : is(op, "less_than_or_equal") ? c <= 0 :
                   is(op, "greater_than") ? c > 0 : c >= 0);
  } else if (absent || *missing) {
    *missing = !is(op, "map_get");
  } else if (is(op, "add") || is(op, "subtract") || is(op, "multiply") || is(op, "divide") || is(op, "mod")) {
    if (numeric(a) && numeric(b)) TRY(arithmetic(op, a, b, out));
  } else if ((is(op, "map_get") || is(op, "get_field")) && a.kind == FEMU_VAL_MAP && b.kind == FEMU_VAL_STRING) {
    *missing = true;
    for (size_t i = 0; i < a.u.map_val.count; ++i) {
      const femu_map_entry_t *entry = &a.u.map_val.entries[i];
      if (femu_slice_eq(entry->key, b.u.slice_val)) {
        *out = *entry->value;
        *missing = false;
        break;
      }
    }
    if (*missing && is(op, "get_field")) return UNSUPPORTED;
  } else if (is(op, "pow") && numeric(a) && numeric(b)) {
    if (number(a) < 0 && isfinite(number(b)) && trunc(number(b)) != number(b))
      return invalid(env, "pow(...) the base cannot be negative when the exponent is not an integer.");
    *out = real(pow(number(a), number(b)));
  } else if (is(op, "log") && numeric(a) && numeric(b)) {
    if (number(a) <= 0 || number(b) <= 0 || number(b) == 1)
      return invalid(env, "log(...) base must be larger than 0 and argument must be larger than 0");
    *out = real(log(number(a)) / log(number(b)));
  } else if ((is(op, "array_get") || is(op, "offset")) && a.kind == FEMU_VAL_ARRAY && b.kind == FEMU_VAL_INT64) {
    int64_t i = b.u.int64_val;
    if (is(op, "offset") && (i < 0 || (uint64_t)i >= a.u.array_val.count)) return UNSUPPORTED;
    if (i < 0) i += (int64_t)a.u.array_val.count;
    if (i < 0 || (uint64_t)i >= a.u.array_val.count) *missing = true;
    else *out = a.u.array_val.items[i];
  } else if (is(op, "array_contains") && a.kind == FEMU_VAL_ARRAY) {
    *out = boolean(false);
    for (size_t i = 0; i < a.u.array_val.count; ++i) {
      int c;
      TRY(compare(env, &a.u.array_val.items[i], &b, &c));
      if (!c) { *out = boolean(true); break; }
    }
  } else if (a.kind == FEMU_VAL_STRING && b.kind == FEMU_VAL_STRING) {
    femu_slice_t x = a.u.slice_val, y = b.u.slice_val;
    if (is(op, "starts_with") || is(op, "ends_with")) {
      *out = boolean(!y.len || (y.len <= x.len && !memcmp(x.ptr + (is(op, "starts_with") ? 0 : x.len - y.len), y.ptr, y.len)));
    } else if (is(op, "string_contains") || is(op, "string_index_of")) {
      int64_t index = y.len ? -1 : 0, chars = 0;
      for (size_t i = 0; y.len && y.len <= x.len - i; ++i) {
        if (!memcmp(x.ptr + i, y.ptr, y.len)) { index = chars; break; }
        if ((x.ptr[i] & 192U) != 128U) ++chars;
      }
      *out = is(op, "string_contains") ? boolean(index >= 0) : integer(index);
    } else if (is(op, "like")) {
      if (y.len > (SIZE_MAX - 4) / 2) return OOM;
      uint8_t *pattern = femu_arena_alloc(env->arena, y.len * 2 + 4);
      if (!pattern) return OOM;
      memcpy(pattern, "(?s)", 4);
      size_t used = 4;
      for (size_t i = 0; i < y.len; ++i) {
        uint8_t c = y.ptr[i];
        if (c == '%') { pattern[used++] = '.'; pattern[used++] = '*'; }
        else if (c == '_') pattern[used++] = '.';
        else {
          if (c == 92) {
            if (++i == y.len) return UNSUPPORTED;
            c = y.ptr[i];
          }
          if (c && strchr("\\.^$|?*+()[]{}", c)) pattern[used++] = 92;
          pattern[used++] = c;
        }
      }
      return regex_result(env, femu_slice_from_cstr("regex_match"), x, femu_slice_from_bytes(pattern, used), out);
    } else if (is(op, "regex_contains") || is(op, "regex_match") || is(op, "regex_find") || is(op, "regex_find_all")) {
      return regex_result(env, op, x, y, out);
    } else return UNSUPPORTED;
  } else return UNSUPPORTED;
  return FEMU_SVC_OK;
}

/* Missing is separate from explicit null, including inside lazy conditional branches. */
static Error eval(const Env *env, const Row *row, const Json *expr, unsigned depth, Value *out, bool *missing) {
  *missing = false;
  *out = (Value){0};
  if (!expr || depth > 32) return INVALID;
  if (get(expr, "variableReferenceValue")) {
    femu_slice_t name = str(expr, "variableReferenceValue");
    for (const Binding *binding = env->binding; binding; binding = binding->outer) {
      if (femu_slice_eq(name, binding->name)) { *out = binding->value; return FEMU_SVC_OK; }
    }
    *missing = true;
    return FEMU_SVC_OK;
  }
  femu_slice_t path = str(expr, "fieldReferenceValue");
  if (path.len) {
    if (is(path, "__name__") && row->name.len) {
      *out = (Value){.kind = FEMU_VAL_REFERENCE, .u.slice_val = row->name};
      return FEMU_SVC_OK;
    }
    const Value *v = env->lookup(&row->fields_map, path);
    if (v) *out = *v;
    else *missing = true;
    return FEMU_SVC_OK;
  }
  const Json *fn = get(expr, "functionValue");
  if (!fn) {
    bool oom = false;
    if (env->literal(expr, env->arena, out, &oom)) return FEMU_SVC_OK;
    return oom ? OOM : INVALID;
  }
  const Json *args = get(fn, "args");
  femu_slice_t op = str(fn, "name");
  size_t n = length(args);
  if (has_options(fn)) return UNSUPPORTED;
  if (is(op, "score")) return invalid(env, "The 'score' function can only be used in the search(...) stage.");
  if (!n && is(op, "current_timestamp")) {
    *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = env->now};
    return FEMU_SVC_OK;
  }
  if (!n && is(op, "current_document")) { *out = row->fields_map; return FEMU_SVC_OK; }
  if (!n && is(op, "rand")) { *out = real((double)(splitmix(env->expression_rng) >> 11) * 0x1p-53); return FEMU_SVC_OK; }
  if (!n && is(op, "autogen_document_id")) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    uint8_t *id = femu_arena_alloc(env->arena, 20);
    if (!id) return OOM;
    for (size_t i = 0; i < 20; ++i) id[i] = (uint8_t)alphabet[draw_below(env->expression_rng, 62)];
    *out = string_value(femu_slice_from_bytes(id, 20));
    return FEMU_SVC_OK;
  }
  if (is(op, "array") || is(op, "map")) {
    bool map = is(op, "map");
    if (map && n % 2) return INVALID;
    Value *values = n ? femu_arena_calloc(env->arena, n, sizeof(Value)) : NULL;
    femu_map_entry_t *entries = map && n ? femu_arena_calloc(env->arena, n / 2, sizeof(*entries)) : NULL;
    if (n && (!values || (map && !entries))) return OOM;
    size_t used = 0;
    for (size_t i = 0; i < n; ++i) {
      bool gone;
      TRY(eval(env, row, at(args, i), depth + 1, &values[i], &gone));
      if (!map || !(i % 2) || gone) continue;
      if (values[i-1].kind != FEMU_VAL_STRING) return INVALID;
      entries[used++] = (femu_map_entry_t){values[i-1].u.slice_val, &values[i]};
    }
    if (used > 1) qsort(entries, used, sizeof(*entries), entry_order);
    for (size_t i = 1; i < used; ++i) if (femu_slice_eq(entries[i-1].key, entries[i].key)) return INVALID;
    *out = map ? (Value){.kind = FEMU_VAL_MAP, .u.map_val = {entries, used}} :
                 (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {values, n}};
    return FEMU_SVC_OK;
  }
  if (!n) return UNSUPPORTED;
  Value a, b = {0};
  bool absent;
  if ((is(op, "is_error") && n == 1) || (is(op, "if_error") && n == 2)) {
    Env inner = *env;
    const char *caught = NULL;
    inner.detail = &caught;
    Error rc = eval(&inner, row, at(args, 0), depth + 1, &a, &absent);
    if (rc != FEMU_SVC_OK && rc != INVALID) return rc;
    if (n == 1) *out = boolean(rc == INVALID);
    else if (rc == INVALID) return eval(env, row, at(args, 1), depth + 1, out, missing);
    else { *out = a; *missing = absent; }
    return FEMU_SVC_OK;
  }
  if (is(op, "coalesce") && n >= 2) {
    for (size_t i = 0; i < n; ++i) {
      TRY(eval(env, row, at(args, i), depth + 1, out, missing));
      if (!*missing && out->kind != FEMU_VAL_NULL) break;
    }
    return FEMU_SVC_OK;
  }
  if (is(op, "switch_on") && n >= 2) {
    for (size_t i = 0; i + 1 < n; i += 2) {
      TRY(eval(env, row, at(args, i), depth + 1, &a, &absent));
      if (a.kind != FEMU_VAL_BOOL) return UNSUPPORTED;
      if (a.u.bool_val) return eval(env, row, at(args, i + 1), depth + 1, out, missing);
    }
    return n % 2 ? eval(env, row, at(args, n - 1), depth + 1, out, missing) : UNSUPPORTED;
  }
  if (n >= 2 && (is(op, "and") || is(op, "or") || is(op, "xor") || is(op, "nor"))) {
    bool unknown = false, parity = false, conjunction = is(op, "and");
    for (size_t i = 0; i < n; ++i) {
      TRY(eval(env, row, at(args, i), depth + 1, &a, &absent));
      if (absent || a.kind == FEMU_VAL_NULL) { unknown = true; continue; }
      if (a.kind != FEMU_VAL_BOOL) return INVALID;
      if (is(op, "xor")) parity ^= a.u.bool_val;
      else if (a.u.bool_val != conjunction) {
        *out = boolean(is(op, "nor") ? false : a.u.bool_val);
        return FEMU_SVC_OK;
      }
    }
    if (!unknown) *out = boolean(is(op, "xor") ? parity : conjunction || is(op, "nor"));
    return FEMU_SVC_OK;
  }
  TRY(eval(env, row, at(args, 0), depth + 1, &a, &absent));
  if (is(op, "minimum") || is(op, "maximum") || is(op, "sum")) {
    bool sum = is(op, "sum"), maximum = is(op, "maximum");
    if ((n == 1 && a.kind != FEMU_VAL_ARRAY) || (sum && n != 1)) return UNSUPPORTED;
    size_t count = n == 1 ? a.u.array_val.count : n;
    for (size_t i = 0; i < count; ++i) {
      Value item = a;
      if (n == 1) item = a.u.array_val.items[i];
      else if (i) TRY(eval(env, row, at(args, i), depth + 1, &item, &absent));
      if (item.kind == FEMU_VAL_NULL || (sum && !numeric(item))) continue;
      if (!numeric(item) || !isfinite(number(item))) return UNSUPPORTED;
      if (out->kind == FEMU_VAL_NULL) *out = item;
      else if (sum) {
        if (arithmetic(femu_slice_from_cstr("add"), *out, item, out) != FEMU_SVC_OK) return UNSUPPORTED;
      } else {
        int cmp;
        TRY(compare(env, &item, out, &cmp));
        if (maximum ? cmp >= 0 : cmp < 0) *out = item;
      }
    }
    return FEMU_SVC_OK;
  }
  if (is(op, "array_transform") || is(op, "array_filter")) {
    bool filter = is(op, "array_filter");
    if (a.kind != FEMU_VAL_ARRAY || (n != 3 && (filter || n != 4))) return UNSUPPORTED;
    femu_slice_t name = str(at(args, 1), "stringValue"), index = str(at(args, 2), "stringValue");
    if (!name.len || (n == 4 && !index.len)) return UNSUPPORTED;
    size_t count = a.u.array_val.count, used = 0;
    Value *items = count ? femu_arena_calloc(env->arena, count, sizeof(Value)) : NULL;
    if (count && !items) return OOM;
    for (size_t i = 0; i < count; ++i) {
      Binding element = {name, a.u.array_val.items[i], env->binding};
      Binding position = {index, integer((int64_t)i), &element};
      Env nested = *env;
      nested.binding = n == 4 ? &position : &element;
      Value result;
      bool gone;
      TRY(eval(&nested, row, at(args, n-1), depth + 1, &result, &gone));
      if (gone || (filter && result.kind != FEMU_VAL_BOOL && result.kind != FEMU_VAL_NULL)) return UNSUPPORTED;
      if (!filter) items[used++] = result;
      else if (result.kind == FEMU_VAL_BOOL && result.u.bool_val) items[used++] = element.value;
    }
    *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, used}};
    return FEMU_SVC_OK;
  }
  if ((n == 1 || n == 2) && (is(op, "trim") || is(op, "ltrim") || is(op, "rtrim"))) {
    if (n == 2) TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    return trim(op, a, n == 2 ? &b : NULL, out);
  }
  if (n == 1 && is(op, "type")) {
    if (!absent) *out = string_value(femu_slice_from_cstr(type_name(a)));
    return FEMU_SVC_OK;
  }
  if (n == 1 && is(op, "length")) {
    op = femu_slice_from_cstr(a.kind == FEMU_VAL_STRING ? "char_length" : a.kind == FEMU_VAL_ARRAY ? "array_length" :
         a.kind == FEMU_VAL_MAP ? "map_length" : a.kind == FEMU_VAL_VECTOR ? "vector_length" : "byte_length");
  }
  if (n == 1 && (is(op, "array_reverse") || is(op, "reverse")) && a.kind == FEMU_VAL_ARRAY) {
    size_t count = a.u.array_val.count;
    Value *items = count ? femu_arena_calloc(env->arena, count, sizeof(Value)) : NULL;
    if (count && !items) return OOM;
    for (size_t i = 0; i < count; ++i) items[i] = a.u.array_val.items[count - i - 1];
    *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, count}};
    return FEMU_SVC_OK;
  }
  if (n == 1 && is(op, "reverse") && a.kind == FEMU_VAL_STRING) op = femu_slice_from_cstr("string_reverse");
  if (n == 1 && is(op, "reverse") && a.kind == FEMU_VAL_BYTES) {
    femu_slice_t x = a.u.slice_val;
    uint8_t *bytes = femu_arena_alloc(env->arena, x.len ? x.len : 1);
    if (!bytes) return OOM;
    for (size_t i = 0; i < x.len; ++i) bytes[i] = x.ptr[x.len - i - 1];
    *out = a;
    out->u.slice_val = femu_slice_from_bytes(bytes, x.len);
    return FEMU_SVC_OK;
  }
  if (n == 3 && is(op, "reference_slice") && a.kind == FEMU_VAL_REFERENCE) {
    Value len;
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    TRY(eval(env, row, at(args, 2), depth + 1, &len, missing));
    if (b.kind != FEMU_VAL_INT64 || b.u.int64_val || len.kind != FEMU_VAL_INT64 || len.u.int64_val <= 0) return UNSUPPORTED;
    femu_slice_t path = a.u.slice_val;
    size_t slashes = 0;
    for (size_t i = 0; i <= path.len; ++i) {
      if (i != path.len && path.ptr[i] != '/') continue;
      if (slashes >= 6 && !(slashes % 2) && (slashes - 4) / 2 == (uint64_t)len.u.int64_val) {
        *out = a;
        out->u.slice_val.len = i;
        return FEMU_SVC_OK;
      }
      ++slashes;
    }
    return UNSUPPORTED;
  }

  if (is(op, "conditional") && n == 3) {
    if (a.kind != FEMU_VAL_BOOL) return FEMU_SVC_OK;
    return eval(env, row, at(args, a.u.bool_val ? 1 : 2), depth + 1, out, missing);
  }
  if ((is(op, "if_null") || is(op, "if_absent")) && n == 2) {
    if (absent || (is(op, "if_null") && a.kind == FEMU_VAL_NULL))
      return eval(env, row, at(args, 1), depth + 1, out, missing);
    *out = a;
    return FEMU_SVC_OK;
  }
  bool map_edit = is(op, "map_merge") || is(op, "map_remove") || is(op, "map_set");
  if (n >= 2 && (map_edit || is(op, "concat") || is(op, "array_concat") || is(op, "string_concat"))) {
    Value *values = femu_arena_calloc(env->arena, n, sizeof(Value));
    bool *absences = femu_arena_calloc(env->arena, n, sizeof(bool));
    if (!values || !absences) return OOM;
    values[0] = a;
    absences[0] = absent;
    for (size_t i = 1; i < n; ++i) TRY(eval(env, row, at(args, i), depth + 1, &values[i], &absences[i]));
    if (map_edit) return edit_map(env, op, values, absences, n, out);
    if (is(op, "array_concat") && a.kind != FEMU_VAL_ARRAY && a.kind != FEMU_VAL_NULL) return INVALID;
    return concatenate(env, values, n, out);
  }
  if ((n == 2 || n == 3) && is(op, "join") && a.kind == FEMU_VAL_ARRAY) {
    Value replacement = {0};
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    if (n == 3) TRY(eval(env, row, at(args, 2), depth + 1, &replacement, missing));
    if (b.kind != FEMU_VAL_STRING || (n == 3 && replacement.kind != FEMU_VAL_STRING)) return UNSUPPORTED;
    size_t count = a.u.array_val.count;
    if (!count) { *out = string_value(femu_slice_from_cstr("")); return FEMU_SVC_OK; }
    Value *parts = femu_arena_calloc(env->arena, count, 2 * sizeof(Value));
    if (!parts) return OOM;
    size_t used = 0;
    for (size_t i = 0; i < count; ++i) {
      Value item = a.u.array_val.items[i];
      if (item.kind == FEMU_VAL_NULL) item = replacement;
      if (item.kind == FEMU_VAL_NULL) continue;
      if (item.kind != FEMU_VAL_STRING) return invalid(env, "Cannot join non-string types.");
      if (used) parts[used++] = b;
      parts[used++] = item;
    }
    if (!used) { *out = string_value(femu_slice_from_cstr("")); return FEMU_SVC_OK; }
    return concatenate(env, parts, used, out);
  }
  if ((n == 2 || n == 3) && a.kind == FEMU_VAL_ARRAY && (is(op, "array_slice") ||
      (n == 2 && (is(op, "array_first_n") || is(op, "array_last_n"))))) {
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    TRY(int_argument(env, b));
    if (b.kind != FEMU_VAL_INT64) return INVALID;
    size_t count = a.u.array_val.count;
    int64_t start = 0, take = INT64_MAX;
    if (is(op, "array_slice")) {
      start = b.u.int64_val;
      if (start < 0) start += (int64_t)count;
      if (n == 3) {
        Value len;
        TRY(eval(env, row, at(args, 2), depth + 1, &len, missing));
        TRY(int_argument(env, len));
        if (len.kind != FEMU_VAL_INT64) return INVALID;
        take = len.u.int64_val;
      }
    } else {
      take = b.u.int64_val;
      if (take >= 0 && is(op, "array_last_n")) start = (int64_t)count - take;
    }
    if (take < 0 && is(op, "array_first_n")) return invalid(env, "The function `array_first_n(...)` requires non-negative count.");
    if (take < 0 && is(op, "array_last_n")) return invalid(env, "The function `array_last_n(...)` requires non-negative count.");
    if (take < 0) return INVALID;
    size_t begin = (size_t)femu_pipeline_boundary(0, count, start < 0 ? 0 : (uint64_t)start);
    size_t end = (size_t)femu_pipeline_boundary(begin, count, (uint64_t)take);
    *out = a;
    if (begin) out->u.array_val.items += begin;
    out->u.array_val.count = end - begin;
    return FEMU_SVC_OK;
  }
  if ((n == 2 && is(op, "array_index_of_all")) || (n == 3 && is(op, "array_index_of"))) {
    if (a.kind != FEMU_VAL_ARRAY) return INVALID;
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    femu_slice_t direction = str(at(args, 2), "stringValue");
    if (n == 3 && !is(direction, "first") && !is(direction, "last")) return INVALID;
    size_t count = a.u.array_val.count, used = 0;
    Value *indices = n == 2 && count ? femu_arena_calloc(env->arena, count, sizeof(Value)) : NULL;
    if (n == 2 && count && !indices) return OOM;
    *out = integer(-1);
    for (size_t i = 0; i < count; ++i) {
      int cmp;
      TRY(compare(env, &a.u.array_val.items[i], &b, &cmp));
      if (cmp) continue;
      if (n == 2) indices[used++] = integer((int64_t)i);
      else {
        *out = integer((int64_t)i);
        if (is(direction, "first")) break;
      }
    }
    if (n == 2) *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {indices, used}};
    return FEMU_SVC_OK;
  }
  if ((n == 1 || n == 2) && is(op, "split") && (a.kind == FEMU_VAL_STRING || a.kind == FEMU_VAL_BYTES)) {
    b = string_value(femu_slice_from_cstr(","));
    if (n == 2) TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    if (a.kind != b.kind) return INVALID;
    return split_text(env, a, b.u.slice_val, out);
  }
  if (n == 3 && (is(op, "string_replace_one") || is(op, "string_replace_all"))) {
    Value replacement;
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    TRY(eval(env, row, at(args, 2), depth + 1, &replacement, missing));
    if (a.kind != FEMU_VAL_STRING || b.kind != FEMU_VAL_STRING || replacement.kind != FEMU_VAL_STRING) return INVALID;
    return replace_text(env, a.u.slice_val, b.u.slice_val, replacement.u.slice_val, is(op, "string_replace_all"), out);
  }
  if (n == 2 && is(op, "string_repeat") && a.kind == FEMU_VAL_STRING) {
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    if (b.kind != FEMU_VAL_INT64) return INVALID;
    if (b.u.int64_val < 0) return invalid(env, "string_repeat(...) repetition must be non-negative");
    size_t len = a.u.slice_val.len;
    if (!len || !b.u.int64_val) { *out = string_value(femu_slice_from_cstr("")); return FEMU_SVC_OK; }
    if ((uint64_t)b.u.int64_val > 1048576 / len) return UNSUPPORTED;
    size_t bytes = len * (size_t)b.u.int64_val;
    uint8_t *buf = femu_arena_alloc(env->arena, bytes);
    if (!buf) return OOM;
    for (size_t i = 0; i < bytes; i += len) memcpy(buf + i, a.u.slice_val.ptr, len);
    *out = string_value(femu_slice_from_bytes(buf, bytes));
    return FEMU_SVC_OK;
  }
  bool calendar_op = is(op, "timestamp_extract") || is(op, "timestamp_trunc");
  bool shift = is(op, "timestamp_diff") || is(op, "timestamp_add") || is(op, "timestamp_subtract");
  if ((calendar_op && (n == 2 || n == 3)) || (shift && n == 3)) {
    Value c = string_value(femu_slice_from_cstr("UTC"));
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    if (n == 3) TRY(eval(env, row, at(args, 2), depth + 1, &c, missing));
    *missing = false;
    if (a.kind == FEMU_VAL_NULL || b.kind == FEMU_VAL_NULL || c.kind == FEMU_VAL_NULL) return FEMU_SVC_OK;
    if (is(op, "timestamp_add") || is(op, "timestamp_subtract")) TRY(int_argument(env, c));
    if (shift) return time_math(op, a, b, c, out);
    if (a.kind != FEMU_VAL_TIMESTAMP || b.kind != FEMU_VAL_STRING || c.kind != FEMU_VAL_STRING) return INVALID;
    return calendar(env, is(op, "timestamp_extract"), a.u.timestamp_val, b.u.slice_val, c.u.slice_val, out);
  }
  if (is(op, "substring") && (n == 2 || n == 3) && (a.kind == FEMU_VAL_STRING || a.kind == FEMU_VAL_BYTES)) {
    Value len = integer(INT64_MAX);
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    if (n == 3) TRY(eval(env, row, at(args, 2), depth + 1, &len, missing));
    TRY(int_argument(env, b));
    TRY(int_argument(env, len));
    if (b.kind != FEMU_VAL_INT64 || len.kind != FEMU_VAL_INT64) return INVALID;
    if (len.u.int64_val < 0) return invalid(env, "substring(...) length must be non-negative");
    femu_slice_t x = a.u.slice_val;
    int64_t pos = b.u.int64_val;
    if (pos < 0) for (size_t i = 0; i < x.len; ++i)
      if (a.kind == FEMU_VAL_BYTES || (x.ptr[i] & 192U) != 128U) ++pos;
    size_t start = 0, end = 0;
    for (size_t i = 0; i < x.len; ++i) {
      if (a.kind == FEMU_VAL_BYTES || (x.ptr[i] & 192U) != 128U) {
        if (pos > 0) { --pos; start = i + 1; }
        else if (!len.u.int64_val) break;
        else --len.u.int64_val;
      } else if (start == i) ++start;
      end = i + 1;
    }
    *out = a;
    if (x.len) out->u.slice_val = femu_slice_from_bytes(x.ptr + start, end - start);
    return FEMU_SVC_OK;
  }
  if (n == 1 && is(op, "exists")) *out = boolean(!absent);
  else if (n == 1 && is(op, "is_absent")) *out = boolean(absent);
  else if (n == 1 && is(op, "is_null")) *out = boolean(!absent && a.kind == FEMU_VAL_NULL);
  else if (absent && n != 2) *missing = true;
  else if (n == 1) {
    if (is(op, "unix_seconds_to_timestamp") || is(op, "unix_millis_to_timestamp") || is(op, "unix_micros_to_timestamp"))
      TRY(int_argument(env, a));
    return unary_value(env, op, a, out, missing);
  }
  else if (n == 2) {
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    if (is(op, "round") || (a.kind == FEMU_VAL_ARRAY && (is(op, "maximum_n") || is(op, "minimum_n"))))
      TRY(int_argument(env, b));
    return binary_value(env, op, a, absent, b, out, missing);
  } else return UNSUPPORTED;
  return FEMU_SVC_OK;
}

static Error project(const Env *env, const Row *row, const Json *fields, bool group, Value *map) {
  if (!fields || fields->u.object_val.count > 64) return INVALID;
  for (size_t j = 0; j < fields->u.object_val.count; ++j) {
    const femu_json_member_t *item = &fields->u.object_val.members[j];
    Value v;
    bool absent;
    TRY(eval(env, row, item->value, 0, &v, &absent));
    TRY(env->assign(map, item->key, absent && !group ? NULL : &v, env->arena));
  }
  return FEMU_SVC_OK;
}

typedef struct {
  femu_slice_t key;
  size_t first, last, next;
} Group;

/* Chain row indices per group so first/last follow the input order. */
static Error reduce(const Env *env, const Row *rows, const size_t *next, size_t first,
                    const Json *acc, Value *result) {
  const Json *fn = get(acc, "functionValue"), *args = get(fn, "args");
  femu_slice_t name = str(fn, "name");
  bool count = is(name, "count"), average = is(name, "average"), sum = is(name, "sum");
  bool low = is(name, "minimum"), high = is(name, "maximum"), predicate = is(name, "count_if");
  bool unique = is(name, "count_distinct") || is(name, "array_agg_distinct");
  bool array = is(name, "array_agg") || is(name, "array_agg_distinct");
  if (!unique && !array && !count && !average && !sum && !low && !high && !predicate && !is(name, "first") && !is(name, "last"))
    return UNSUPPORTED;
  if (length(args) != 1 && !(count && !length(args))) return INVALID;
  size_t capacity = 0, used = 0;
  if (unique || array) for (size_t i = first; i != SIZE_MAX; i = next[i]) ++capacity;
  Value *items = capacity ? femu_arena_calloc(env->arena, capacity, sizeof(*items)) : NULL;
  if (capacity && !items) return OOM;
  size_t hcap = 0;
  size_t *htab = NULL;
  femu_slice_t *keys = NULL;
  if (unique && capacity) {
    hcap = 8;
    while (hcap < capacity * 2U) hcap <<= 1U;
    htab = femu_arena_alloc(env->arena, hcap * sizeof(*htab));
    keys = femu_arena_calloc(env->arena, capacity, sizeof(*keys));
    if (!htab || !keys) return OOM;
    for (size_t h = 0; h < hcap; ++h) htab[h] = SIZE_MAX;
  }
  int64_t seen = 0;
  *result = (Value){0};
  for (size_t i = first; i != SIZE_MAX; i = next[i]) {
    Value v = boolean(true);
    bool missing = false;
    if (length(args)) TRY(eval(env, &rows[i], at(args, 0), 0, &v, &missing));
    if (is(name, "first") || is(name, "last")) {
      *result = v;
      if (is(name, "first")) break;
      continue;
    }
    if (unique || array) {
      if (!array && (missing || v.kind == FEMU_VAL_NULL)) continue;
      if (unique) {
        femu_slice_t k = {0};
        TRY(key(env, &v, &k));
        uint64_t hash = UINT64_C(0xcbf29ce484222325);
        for (size_t b = 0; b < k.len; ++b) hash = (hash ^ k.ptr[b]) * UINT64_C(0x100000001b3);
        size_t mask = hcap - 1U;
        size_t slot = (size_t)hash & mask;
        bool dup = false;
        while (htab[slot] != SIZE_MAX) {
          if (femu_compare_order_keys(keys[htab[slot]], k) == 0) { dup = true; break; }
          slot = (slot + 1U) & mask;
        }
        if (dup) continue;
        if (array && used >= 4096) return UNSUPPORTED;
        keys[used] = k;
        htab[slot] = used;
        items[used++] = v;
        continue;
      }
      if (array && used >= 4096) return UNSUPPORTED;
      items[used++] = v;
      continue;
    }
    if (missing || v.kind == FEMU_VAL_NULL) continue;
    if (predicate && (v.kind != FEMU_VAL_BOOL || !v.u.bool_val)) continue;
    if (sum || average) {
      if (!numeric(v)) continue;
      if (seen) TRY(arithmetic(femu_slice_from_cstr("add"), *result, v, result));
      else *result = v;
    } else if (low || high) {
      int c = 0;
      if (seen) TRY(compare(env, &v, result, &c));
      if (!seen || (low ? c < 0 : c > 0)) *result = v;
    }
    ++seen;
  }
  if (array) *result = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, used}};
  else if (unique) *result = integer((int64_t)used);
  if (count || predicate) *result = integer(seen);
  if (average && seen) *result = real(number(*result) / (double)seen);
  return FEMU_SVC_OK;
}

static Error group_rows(const Env *env, const Json *fields, const Json *acc, Row **rows, size_t *n) {
  if (!fields || (!acc && !fields->u.object_val.count)) return INVALID;
  size_t cap = *n ? *n : 1;
  Group *groups = femu_arena_calloc(env->arena, cap, sizeof(*groups));
  size_t *heads = femu_arena_calloc(env->arena, cap, sizeof(*heads));
  size_t *next = femu_arena_calloc(env->arena, cap, sizeof(*next));
  Row *out = femu_arena_calloc(env->arena, cap, sizeof(*out));
  if (!groups || !heads || !next || !out) return OOM;
  size_t used = 0;
  if (!*n && !fields->u.object_val.count) {
    out[0].fields_map.kind = FEMU_VAL_MAP;
    groups[0].first = SIZE_MAX;
    used = 1;
  }
  for (size_t i = 0; i < *n; ++i) {
    Value map = {.kind = FEMU_VAL_MAP};
    TRY(project(env, &(*rows)[i], fields, true, &map));
    femu_slice_t k;
    TRY(key(env, &map, &k));
    size_t bucket = femu_crc32_ieee(k) % cap;
    size_t g = heads[bucket];
    while (g && !femu_slice_eq(groups[g - 1].key, k)) g = groups[g - 1].next;
    if (!g) {
      out[used].fields_map = map;
      groups[used] = (Group){k, i, i, heads[bucket]};
      heads[bucket] = ++used;
    } else {
      next[groups[g - 1].last] = i;
      groups[g - 1].last = i;
    }
    next[i] = SIZE_MAX;
  }
  for (size_t i = 0; acc && i < used; ++i) {
    for (size_t j = 0; j < acc->u.object_val.count; ++j) {
      const femu_json_member_t *a = &acc->u.object_val.members[j];
      Value value;
      TRY(reduce(env, *rows, next, groups[i].first, a->value, &value));
      TRY(env->assign(&out[i].fields_map, a->key, &value, env->arena));
    }
  }
  *rows = out;
  *n = used;
  return FEMU_SVC_OK;
}

static Error expand(const Env *env, const Json *args, const Json *options, Row **rows, size_t *n) {
  femu_slice_t alias = str(at(args, 1), "fieldReferenceValue");
  femu_slice_t index = str(get(options, "index_field"), "fieldReferenceValue");
  if (!alias.len || length(args) != 2) return INVALID;
  if (!*n) return FEMU_SVC_OK;
  Value *values = femu_arena_calloc(env->arena, *n, sizeof(*values));
  if (!values) return OOM;
  size_t total = 0;
  for (size_t i = 0; i < *n; ++i) {
    bool missing;
    TRY(eval(env, &(*rows)[i], at(args, 0), 0, &values[i], &missing));
    if (values[i].kind != FEMU_VAL_ARRAY && index.len) return UNSUPPORTED;
    if (missing) TRY(env->assign(&(*rows)[i].fields_map, alias, NULL, env->arena));
    else if (values[i].kind != FEMU_VAL_ARRAY) TRY(env->assign(&(*rows)[i].fields_map, alias, values + i, env->arena));
    size_t width = values[i].kind == FEMU_VAL_ARRAY ? values[i].u.array_val.count : 1;
    if (!femu_pipeline_rows_fit(total, width, SIZE_MAX / sizeof(Row))) return OOM;
    total += width;
  }
  Row *out = femu_arena_calloc(env->arena, total ? total : 1, sizeof(*out));
  if (!out) return OOM;
  size_t pos = 0;
  for (size_t i = 0; i < *n; ++i) {
    if (values[i].kind != FEMU_VAL_ARRAY) { out[pos++] = (*rows)[i]; continue; }
    for (size_t j = 0; j < values[i].u.array_val.count; ++j) {
      Row *r = &out[pos++];
      *r = (*rows)[i];
      TRY(env->assign(&r->fields_map, alias, &values[i].u.array_val.items[j], env->arena));
      Value ordinal = integer((int64_t)j);
      if (index.len) TRY(env->assign(&r->fields_map, index, &ordinal, env->arena));
    }
  }
  *rows = out;
  *n = total;
  return FEMU_SVC_OK;
}

static Error literal(const Env *env, const Json *arg, Value *v) {
  bool oom = false;
  if (env->literal(arg, env->arena, v, &oom)) return FEMU_SVC_OK;
  return oom ? OOM : INVALID;
}

static Error amount(const Env *env, const Json *arg, size_t *out) {
  Value v;
  TRY(literal(env, arg, &v));
  if (v.kind != FEMU_VAL_INT64 || v.u.int64_val < 0) return INVALID;
  *out = (uint64_t)v.u.int64_val > SIZE_MAX ? SIZE_MAX : (size_t)v.u.int64_val;
  return FEMU_SVC_OK;
}

static Error sample_type_error(const Env *env, const Json *value, const char *expected) {
  static const struct { const char *key, *name; } kinds[] = {
    {"nullValue", "NULL_VALUE"}, {"booleanValue", "BOOLEAN_VALUE"}, {"integerValue", "INTEGER_VALUE"},
    {"doubleValue", "DOUBLE_VALUE"}, {"stringValue", "STRING_VALUE"}, {"bytesValue", "BYTES_VALUE"},
    {"timestampValue", "TIMESTAMP_VALUE"}, {"referenceValue", "REFERENCE_VALUE"}, {"geoPointValue", "GEO_POINT_VALUE"},
    {"mapValue", "MAP_VALUE"}, {"arrayValue", "ARRAY_VALUE"}, {"fieldReferenceValue", "FIELD_REFERENCE_VALUE"},
    {"variableReferenceValue", "VARIABLE_REFERENCE_VALUE"}, {"functionValue", "FUNCTION_VALUE"}, {"pipelineValue", "PIPELINE_VALUE"}
  };
  const char *actual = "VALUE_TYPE_NOT_SET";
  for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); ++i)
    if (get(value, kinds[i].key)) { actual = kinds[i].name; break; }
  char *message = femu_arena_alloc(env->arena, 128);
  if (!message) return OOM;
  snprintf(message, 128, "Expected %s, but was %s.", expected, actual);
  return invalid(env, message);
}

static Error sample(const Env *env, const Json *args, Row *rows, size_t *n, size_t stage, uint64_t *seed, bool *started) {
  if (length(args) != 2) {
    char *message = femu_arena_alloc(env->arena, 160);
    if (!message) return OOM;
    snprintf(message, 160, "Stage 'sample(size: int64 | double, mode: SampleMode)' takes [2..2] argument(s), received %zu.", length(args));
    return invalid(env, message);
  }
  const Json *arg = at(args, 0), *mode_arg = at(args, 1);
  if (!get(mode_arg, "stringValue")) return sample_type_error(env, mode_arg, "SampleMode to be STRING_VALUE");
  femu_slice_t mode = str(mode_arg, "stringValue");
  bool documents = is(mode, "documents");
  if (!documents && !is(mode, "percent")) return invalid_suffix(env, "Unsupported Sample Mode: ", mode);
  if (!get(arg, "integerValue") && (documents || !get(arg, "doubleValue")))
    return sample_type_error(env, arg, documents ? "size to be INTEGER_VALUE" : "size to be DOUBLE_VALUE");
  Value size;
  TRY(literal(env, arg, &size));
  if (documents) {
    if (size.kind != FEMU_VAL_INT64) return INVALID;
    if (size.u.int64_val < 0) return invalid(env, "The 'size' parameter must be non-negative.");
  } else {
    if (!numeric(size)) return INVALID;
    if (!isfinite(number(size))) return UNSUPPORTED;
    if (number(size) < 0 || number(size) > 1)
      return invalid(env, "The 'size' parameter must be between 0.0 and 1.0.");
  }
  if (!*started) {
    uint64_t state = (env->daemon_seed ^ UINT64_C(0x53414d504c45)) +
                     (*env->sample_requests)++ * UINT64_C(0x9e3779b97f4a7c15);
    *seed = splitmix(&state);
    *started = true;
  }
  uint64_t rng = *seed ^ UINT64_C(0x53414d504c450000) ^ stage;
  if (documents) {
    for (size_t i = *n; i > 1; --i) {
      size_t j = (size_t)draw_below(&rng, i);
      Row tmp = rows[i - 1];
      rows[i - 1] = rows[j];
      rows[j] = tmp;
    }
    if ((uint64_t)size.u.int64_val < *n) *n = (size_t)size.u.int64_val;
  } else if (number(size) < 1) {
    size_t kept = 0;
    double threshold = number(size) * 0x1p53;
    for (size_t i = 0; threshold && i < *n; ++i)
      if ((double)(splitmix(&rng) >> 11) < threshold) rows[kept++] = rows[i];
    *n = kept;
  }
  return FEMU_SVC_OK;
}

typedef struct {
  Row row;
  double rank;
  size_t ordinal;
} Ranked;

static int rank_cmp(const void *a, const void *b) {
  const Ranked *x = a, *y = b;
  if (x->rank != y->rank) return x->rank < y->rank ? -1 : 1;
  return (x->ordinal > y->ordinal) - (x->ordinal < y->ordinal);
}

static Error nearest(const Env *env, const Json *args, const Json *options, Row *rows, size_t *n) {
  Value query;
  size_t limit;
  TRY(literal(env, at(args, 1), &query));
  TRY(amount(env, get(options, "limit"), &limit));
  femu_slice_t alias = str(get(options, "distance_field"), "fieldReferenceValue");
  femu_slice_t measure = str(at(args, 2), "stringValue");
  bool dot = is(measure, "dot_product"), cosine = is(measure, "cosine");
  if (!dot && !cosine && !is(measure, "euclidean")) return UNSUPPORTED;
  if (length(args) != 3 || !alias.len || query.kind != FEMU_VAL_VECTOR) return INVALID;
  if (!*n) return FEMU_SVC_OK;
  Ranked *ranked = femu_arena_calloc(env->arena, *n, sizeof(*ranked));
  if (!ranked) return OOM;
  size_t used = 0;
  for (size_t i = 0; i < *n; ++i) {
    Value v;
    bool missing;
    TRY(eval(env, &rows[i], at(args, 0), 0, &v, &missing));
    if (v.kind != FEMU_VAL_VECTOR || v.u.vector_val.count != query.u.vector_val.count) continue;
    double d = 0, xx = 0, yy = 0;
    bool left = false, right = false;
    for (size_t j = 0; j < v.u.vector_val.count; ++j) {
      double x = v.u.vector_val.dims[j], y = query.u.vector_val.dims[j];
      left |= x != 0;
      right |= y != 0;
      if (dot || cosine) d += x * y;
      else d = hypot(d, x - y);
      if (cosine) { xx += x * x; yy += y * y; }
    }
    if (cosine && (!left || !right)) return UNSUPPORTED;
    if (cosine) {
      if (!isfinite(xx * yy) || xx * yy <= 0) return UNSUPPORTED;
      d = 1 - d / sqrt(xx * yy);
    }
    if (!isfinite(d)) return UNSUPPORTED;
    ranked[used++] = (Ranked){rows[i], dot ? -d : d, i};
  }
  qsort(ranked, used, sizeof(*ranked), rank_cmp);
  *n = used < limit ? used : limit;
  for (size_t i = 0; i < *n; ++i) {
    rows[i] = ranked[i].row;
    Value distance = real(dot ? -ranked[i].rank : ranked[i].rank);
    TRY(env->assign(&rows[i].fields_map, alias, &distance, env->arena));
  }
  return FEMU_SVC_OK;
}

static bool index_scope(const Env *env, femu_slice_t name) {
  const femu_slice_t parts[] = {femu_slice_from_cstr("projects"), env->project, femu_slice_from_cstr("databases"),
                                env->database, femu_slice_from_cstr("collectionGroups"), env->collection,
                                femu_slice_from_cstr("indexes")};
  for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); ++i) {
    size_t n = parts[i].len;
    if (name.len <= n || name.ptr[n] != '/' || memcmp(name.ptr, parts[i].ptr, n)) return false;
    name.ptr += n + 1;
    name.len -= n + 1;
  }
  return name.len && !memchr(name.ptr, '/', name.len);
}

static const Json *search_fields(const Env *env) {
  for (size_t i = 0; i < length(env->indexes); ++i) {
    const Json *entry = at(env->indexes, i), *index = get(entry, "index");
    if (!index) index = entry;
    const Json *local = get(entry, "xFirebaseTestd");
    femu_slice_t state = str(local, "state");
    if (!state.len) state = str(index, "state");
    if (!state.len && is(str(local, "buildPolicy"), "manual")) continue;
    femu_slice_t query_scope = str(index, "queryScope");
    if ((state.len && !is(state, "READY")) || !index_scope(env, str(index, "name")) ||
        (query_scope.len && !is(query_scope, "COLLECTION"))) continue;
    const Json *fields = get(index, "fields");
    for (size_t j = 0; j < length(fields); ++j)
      if (get(get(at(fields, j), "searchConfig"), "textSpec")) return fields;
  }
  return NULL;
}

#ifdef FEMU_HAVE_ICU
/* Indexed text strips precomposed Latin accents before folding. Query text does
 * this afterwards so the separate combining dot in folded U+0130 survives. */
static void latin_base(UChar *s, int32_t n, const UNormalizer2 *nfd) {
  for (int32_t i = 0; i < n; ++i) {
    if (s[i] == ':') s[i] = ' ';
    if (s[i] < 128 || U16_IS_SURROGATE(s[i])) continue;
    UChar parts[16];
    UErrorCode status = U_ZERO_ERROR;
    int32_t len = unorm2_getDecomposition(nfd, s[i], parts, 16, &status);
    if (U_FAILURE(status) || len < 2 || parts[0] >= 128 || !u_isalpha(parts[0])) continue;
    int32_t j = 1;
    while (j < len && (U_GET_GC_MASK(parts[j]) & U_GC_M_MASK)) ++j;
    if (j == len) s[i] = parts[0];
  }
}
#endif

typedef struct {
  femu_slice_t *words;
  size_t count;
} Tokens;

static Error tokenize(const Env *env, femu_slice_t input, bool query, Tokens *tokens) {
  *tokens = (Tokens){0};
  if (!input.len) return FEMU_SVC_OK;
  if (input.len >= INT32_MAX) return INVALID;
#ifdef FEMU_HAVE_ICU
  UErrorCode status = U_ZERO_ERROR;
  const UNormalizer2 *nfkc = unorm2_getNFKCInstance(&status);
  const UNormalizer2 *nfd = unorm2_getNFDInstance(&status);
  UChar *s = femu_arena_calloc(env->arena, input.len + 1, sizeof(UChar));
  if (!s) return OOM;
  int32_t n;
  u_strFromUTF8(s, (int32_t)input.len + 1, &n, (const char *)input.ptr, (int32_t)input.len, &status);
  if (U_FAILURE(status)) return INVALID;
  for (int pass = 0; pass < 3; ++pass) {
    int32_t len = pass == 1 ? u_strFoldCase(NULL, 0, s, n, U_FOLD_CASE_DEFAULT, &status)
                            : unorm2_normalize(nfkc, s, n, NULL, 0, &status);
    if (status != U_BUFFER_OVERFLOW_ERROR || len <= 0 || len == INT32_MAX) return INVALID;
    status = U_ZERO_ERROR;
    UChar *buf = femu_arena_calloc(env->arena, (size_t)len + 1, sizeof(UChar));
    if (!buf) return OOM;
    n = pass == 1 ? u_strFoldCase(buf, len + 1, s, n, U_FOLD_CASE_DEFAULT, &status)
                  : unorm2_normalize(nfkc, s, n, buf, len + 1, &status);
    if (U_FAILURE(status)) return INVALID;
    s = buf;
    if (pass == (query ? 1 : 0)) latin_base(s, n, nfd);
  }
  tokens->words = femu_arena_calloc(env->arena, (size_t)n, sizeof(femu_slice_t));
  if (!tokens->words) return OOM;
  UBreakIterator *it = ubrk_open(UBRK_WORD, "root", s, n, &status);
  if (U_FAILURE(status)) return INVALID;
  /* ICU tailors word boundaries using dictionaries. Undo dictionary breaks
   * inside ALetter/Katakana runs and split alphabetic Other scalars (e.g.
   * Hiragana) per UAX #29. Extend and Format preserve the preceding class. */
  int32_t start = ubrk_first(it), boundary = ubrk_next(it);
  int previous = -1;
  bool word = false, other_letter = false;
  for (int32_t i = 0; i < n;) {
    int32_t pos = i;
    UChar32 c;
    U16_NEXT(s, i, n, c);
    int cls = u_getIntPropertyValue(c, UCHAR_WORD_BREAK);
    bool ignored = cls == U_WB_EXTEND || cls == U_WB_FORMAT || cls == U_WB_ZWJ;
    bool alphabetic = u_hasBinaryProperty(c, UCHAR_ALPHABETIC);
    bool single = cls == U_WB_OTHER && alphabetic;
    bool split = pos == boundary;
    if (split) boundary = ubrk_next(it);
    if (ignored && previous != U_WB_CR && previous != U_WB_LF && previous != U_WB_NEWLINE) split = false;
    if (!ignored) {
      if (cls == previous && (cls == U_WB_ALETTER || cls == U_WB_KATAKANA)) split = false;
      if (single || other_letter) split = true;
      previous = cls;
      other_letter = single;
    }
    bool ideograph = (c >= 0x3400 && c <= 0x4dbf) || (c >= 0x4e00 && c <= 0x9fff) ||
                     (c >= 0xf900 && c <= 0xfaff) || (c >= 0x20000 && c <= 0x323af);
    if (split || ideograph) {
      if (word && start < pos) tokens->words[tokens->count++] = femu_slice_from_bytes((const uint8_t *)(s + start), (size_t)(pos - start) * sizeof(UChar));
      start = pos;
      word = false;
    }
    word |= alphabetic || (U_GET_GC_MASK(c) & U_GC_N_MASK);
    if (ideograph) {
      /* The lexical analyzer splits ideographs after selecting the word.
       * Any following combining marks form a separate token. */
      tokens->words[tokens->count++] = femu_slice_from_bytes((const uint8_t *)(s + pos), (size_t)(i - pos) * sizeof(UChar));
      start = i;
    }
  }
  if (word && start < n) tokens->words[tokens->count++] = femu_slice_from_bytes((const uint8_t *)(s + start), (size_t)(n - start) * sizeof(UChar));
  ubrk_close(it);
  return FEMU_SVC_OK;
#else
  (void)query;
  uint8_t *folded = femu_arena_alloc(env->arena, input.len);
  tokens->words = femu_arena_calloc(env->arena, input.len, sizeof(femu_slice_t));
  if (!folded || !tokens->words) return OOM;
  for (size_t i = 0; i < input.len; ++i) {
    uint8_t b = input.ptr[i];
    folded[i] = (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32U) : b;
  }
  int32_t i = 0, len = (int32_t)input.len;
  while (i < len) {
    while (i < len) {
      int32_t next = i;
      UChar32 cp = 0;
      U8_NEXT(folded, next, len, cp);
      bool sep = (cp < 0) || u_isUWhiteSpace(cp) ||
                 (cp < 128 && !((cp >= 'a' && cp <= 'z') || (cp >= '0' && cp <= '9') || cp == '_'));
      if (!sep) break;
      i = next;
    }
    int32_t start = i;
    while (i < len) {
      int32_t next = i;
      UChar32 cp = 0;
      U8_NEXT(folded, next, len, cp);
      bool sep = (cp < 0) || u_isUWhiteSpace(cp) ||
                 (cp < 128 && !((cp >= 'a' && cp <= 'z') || (cp >= '0' && cp <= '9') || cp == '_'));
      if (sep) break;
      i = next;
    }
    if (i > start) tokens->words[tokens->count++] = femu_slice_from_bytes(folded + start, (size_t)(i - start));
  }
  return FEMU_SVC_OK;
#endif
}

static bool score_call(const Json *value) {
  const Json *fn = get(value, "functionValue"), *opts = get(fn, "options");
  return is(str(fn, "name"), "score") && !length(get(fn, "args")) &&
         (!opts || (opts->kind == FEMU_JSON_OBJECT && !opts->u.object_val.count));
}

static bool language_tag(femu_slice_t tag) {
  size_t start = 0;
  for (size_t i = 0; i <= tag.len; ++i) {
    if (i == tag.len || tag.ptr[i] == '-') {
      size_t n = i - start;
      if (start ? (!n || n > 8) : (n < 2 || n > 3)) return false;
      start = i + 1;
    } else {
      uint8_t c = tag.ptr[i];
      if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(start && c >= '0' && c <= '9')) return false;
    }
  }
  return true;
}

static int newest_first(const void *a, const void *b) {
  const Row *x = a, *y = b;
  if (x->create_time.seconds != y->create_time.seconds) return x->create_time.seconds > y->create_time.seconds ? -1 : 1;
  if (x->create_time.nanos != y->create_time.nanos) return x->create_time.nanos > y->create_time.nanos ? -1 : 1;
  return femu_slice_cmp(x->name, y->name);
}

static int recent_cmp(const void *a, const void *b) {
  return newest_first(&((const Ranked *)a)->row, &((const Ranked *)b)->row);
}

typedef struct {
  femu_slice_t field;
  Tokens tokens;
  bool excluded, connector, matched;
} Clause;

typedef struct {
  Clause clauses[64];
  size_t count, terms;
  bool plain, positive;
} Query;

static bool space_at(femu_slice_t text, size_t i, size_t *next) {
  int32_t end = (int32_t)i;
  UChar32 c;
  U8_NEXT(text.ptr, end, (int32_t)text.len, c);
  *next = (size_t)end;
  return u_isUWhiteSpace(c);
}

static Error parse_search(const Env *env, femu_slice_t text, Query *query) {
  if (text.len > 8192) return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"query byte limit exceeded\")");
  const char *syntax = "FS_TEXT_QUERY: InvalidQuery(\"empty or unsupported query syntax\")";
  const char *bad_or = "FS_TEXT_QUERY: InvalidQuery(\"unsupported OR context\")";
  *query = (Query){.plain = true};
  size_t next, pos = 0;
  while (pos < text.len && space_at(text, pos, &next)) pos = next;
  if (pos < text.len && text.ptr[pos] == '"' && !memchr(text.ptr + pos + 1, '"', text.len - pos - 1)) {
    ++pos;
    query->plain = false;
  }
  while (pos < text.len) {
    if (space_at(text, pos, &next)) { pos = next; continue; }
    if (text.ptr[pos] == ':') { query->plain = false; ++pos; continue; }
    if (query->count == 64) return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"query clause limit exceeded\")");
    Clause *clause = &query->clauses[query->count++];
    if (text.ptr[pos] == '-') { clause->excluded = true; ++pos; }
    size_t start = pos;
    while (pos < text.len && text.ptr[pos] != '"' && text.ptr[pos] != ':' && !space_at(text, pos, &next)) pos = next;
    if (pos + 1 < text.len && text.ptr[pos] == ':' && text.ptr[pos + 1] == '"') {
      clause->field = femu_slice_from_bytes(text.ptr + start, pos - start);
      start = ++pos;
    }
    bool quoted = pos < text.len && text.ptr[pos] == '"';
    size_t end = pos;
    if (quoted) {
      if (pos != start) return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"unexpected quote\")");
      start = ++pos;
      while (pos < text.len && text.ptr[pos] != '"') ++pos;
      if (pos == text.len) return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"unterminated phrase\")");
      end = pos++;
      if (pos < text.len && !space_at(text, pos, &next))
        return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"missing clause separator\")");
    }
    femu_slice_t raw = femu_slice_from_bytes(text.ptr + start, end - start);
    if (!raw.len || (!quoted && (is(raw, "AND") || is(raw, "NOT")))) return invalid(env, syntax);
    for (size_t i = 0; i < raw.len; ++i)
      if (raw.ptr[i] && strchr("()|*\\:", raw.ptr[i])) return invalid(env, syntax);
    clause->connector = !quoted && raw.len == 2 && (raw.ptr[0] | 32) == 'o' && (raw.ptr[1] | 32) == 'r';
    if (clause->connector && clause->excluded) return invalid(env, bad_or);
    if (quoted || clause->excluded || clause->connector) query->plain = false;
    TRY(tokenize(env, raw, true, &clause->tokens));
    if (!clause->tokens.count && (quoted || clause->excluded))
      return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"clause contains no searchable tokens\")");
  }
  for (size_t i = 0; i < query->count; ++i) {
    Clause *clause = &query->clauses[i];
    if (clause->connector && query->count > 1) {
      if (!i || i + 1 == query->count) return invalid(env, bad_or);
      Clause *left = clause - 1, *right = clause + 1;
      if (left->connector || left->excluded || !left->tokens.count || right->connector || right->excluded || !right->tokens.count)
        return invalid(env, bad_or);
      clause->tokens.count = 0;
    }
    query->terms += clause->tokens.count;
    if (clause->tokens.count && !clause->excluded) query->positive = true;
  }
  return FEMU_SVC_OK;
}

static Error search(const Env *env, const Json *options, femu_slice_t text, Row **rows, size_t *n) {
  size_t offset = 0, limit = SIZE_MAX, depth = SIZE_MAX;
  const Json *scores = NULL;
  bool sort = false;
  for (size_t i = 0; i < options->u.object_val.count; ++i) {
    const femu_json_member_t *option = &options->u.object_val.members[i];
    const Json *v = option->value;
    if (is(option->key, "offset") || is(option->key, "limit") || is(option->key, "retrieval_depth")) {
      size_t *target = is(option->key, "offset") ? &offset : is(option->key, "limit") ? &limit : &depth;
      Error rc = amount(env, v, target);
      if (rc == INVALID) return invalid(env, "FS_TEXT_QUERY: offset, limit and retrieval_depth must be nonnegative integers");
      if (rc != FEMU_SVC_OK) return rc;
    } else if (is(option->key, "sort")) {
      if (!get(v, "arrayValue")) return invalid(env, "FS_TEXT_QUERY: sort must be an ordering array");
      const Json *order = get(get(v, "arrayValue"), "values");
      if (length(order) != 1) return UNSUPPORTED;
      const Json *entry = aliases(at(order, 0));
      if (!entry) return invalid(env, "FS_TEXT_QUERY: sort entry must be an ordering map");
      if (entry->u.object_val.count != 2 || !score_call(get(entry, "expression"))) return UNSUPPORTED;
      femu_slice_t dir = str(get(entry, "direction"), "stringValue");
      if (is(dir, "ascending") || is(dir, "ASCENDING"))
        return invalid(env, "search(...) with a document_matches query only supports sorting by score() in descending order.");
      if (!is(dir, "descending") && !is(dir, "DESCENDING")) return UNSUPPORTED;
      sort = true;
    } else if (is(option->key, "add_fields")) {
      scores = aliases(v);
      if (!scores) return invalid(env, "FS_TEXT_QUERY: add_fields must be an alias map");
      if (!scores->u.object_val.count) return invalid(env, "FS_TEXT_QUERY: add_fields must not be empty");
      for (size_t j = 0; j < scores->u.object_val.count; ++j) {
        const femu_json_member_t *m = &scores->u.object_val.members[j];
        if (!m->key.len) return invalid(env, "FS_TEXT_QUERY: invalid score alias");
        if (memchr(m->key.ptr, '.', m->key.len) || (m->key.len >= 2 && !memcmp(m->key.ptr, "__", 2)) ||
            !score_call(m->value)) return UNSUPPORTED;
      }
    } else if (is(option->key, "language_code")) {
      if (!get(v, "stringValue")) return invalid(env, "FS_TEXT_QUERY: language_code must be a language tag");
      if (!language_tag(str(v, "stringValue"))) return invalid_suffix(env, "Unsupported language_code: ", str(v, "stringValue"));
    } else if (is(option->key, "query_enhancement")) {
      if (!is(str(v, "stringValue"), "disabled")) return UNSUPPORTED;
    } else if (!is(option->key, "query")) return UNSUPPORTED;
  }
  if (!depth) return invalid(env, "search(...): 'retrievalDepth' must be at least 1.");
  Query query;
  TRY(parse_search(env, text, &query));
  if (env->production_exact) {
    *env->detail = "FS_TEXT_UNOBSERVED: lexical search and ranking have no recorded production equivalence; productionExact refuses execution";
    return UNSUPPORTED;
  }
  const Json *fields = search_fields(env);
  if (!fields) return FEMU_SVC_ERR_FAILED_PRECONDITION;
  if (!query.positive || !*n) { *n = 0; return FEMU_SVC_OK; }
  size_t bytes = 0;
  for (size_t i = 0; i < query.count; ++i) {
    Clause *c = &query.clauses[i];
    if (c->field.len) {
      size_t j = 0;
      while (j < length(fields) && !femu_slice_eq(str(at(fields, j), "fieldPath"), c->field)) ++j;
      if (j == length(fields)) return FEMU_SVC_ERR_FAILED_PRECONDITION;
    }
    for (size_t j = 0; j < c->tokens.count; ++j) bytes += c->tokens.words[j].len;
  }
  uint8_t *joined = femu_arena_alloc(env->arena, bytes);
  Ranked *ranked = femu_arena_calloc(env->arena, *n, sizeof(*ranked));
  size_t *freq = femu_arena_calloc(env->arena, query.terms, sizeof(size_t));
  size_t *pairs = femu_arena_calloc(env->arena, query.terms, sizeof(size_t));
  if (!joined || !ranked || !freq || !pairs) return OOM;
  bytes = 0;
  for (size_t i = 0; i < query.count; ++i) {
    Tokens tokens = query.clauses[i].tokens;
    for (size_t j = 0; j < tokens.count; ++j) {
      memcpy(joined + bytes, tokens.words[j].ptr, tokens.words[j].len);
      bytes += tokens.words[j].len;
    }
  }
  size_t hits = 0;
  for (size_t i = 0; i < *n; ++i) {
    Row *r = &(*rows)[i];
    memset(freq, 0, query.terms * sizeof(size_t));
    memset(pairs, 0, query.terms * sizeof(size_t));
    for (size_t c = 0; c < query.count; ++c) query.clauses[c].matched = false;
    bool combined = false;
    for (size_t j = 0; j < length(fields); ++j) {
      const Json *field = at(fields, j);
      if (!get(get(field, "searchConfig"), "textSpec")) continue;
      femu_slice_t path = str(field, "fieldPath");
      const Value *v = env->lookup(&r->fields_map, path);
      if (!v || v->kind != FEMU_VAL_STRING || !v->u.slice_val.len) continue;
      /* Token storage is temporary and must not accumulate over the corpus. */
      femu_arena_t scratch;
      if (!femu_arena_init(&scratch, 4096)) return OOM;
      Env local = *env;
      local.arena = &scratch;
      Tokens doc;
      Error rc = tokenize(&local, v->u.slice_val, false, &doc);
      if (rc != FEMU_SVC_OK) { femu_arena_destroy(&scratch); return rc; }
      for (size_t k = 0; k < doc.count; ++k) {
        if (query.plain && query.terms > 1 && femu_slice_eq(doc.words[k], femu_slice_from_bytes(joined, bytes))) combined = true;
        size_t t = 0;
        femu_slice_t previous = {0};
        for (size_t c = 0; c < query.count; ++c) {
          Clause *clause = &query.clauses[c];
          Tokens terms = clause->tokens;
          if (!terms.count) continue;
          if (clause->field.len && !femu_slice_eq(clause->field, path)) {
            previous = (femu_slice_t){0};
            t += terms.count;
            continue;
          }
          bool phrase = terms.count <= doc.count - k;
          for (size_t u = 0; u < terms.count; ++u, ++t) {
            if (phrase && !femu_slice_eq(doc.words[k+u], terms.words[u])) phrase = false;
            if (!clause->excluded && femu_slice_eq(doc.words[k], terms.words[u])) {
              ++freq[t];
              if (previous.len && k && femu_slice_eq(doc.words[k-1], previous)) ++pairs[t];
            }
            previous = clause->excluded ? (femu_slice_t){0} : terms.words[u];
          }
          clause->matched |= phrase;
        }
      }
      femu_arena_destroy(&scratch);
    }
    bool all = true;
    double score = 0;
    if (!query.plain) for (size_t c = 0; c < query.count; ++c) {
      Clause *clause = &query.clauses[c];
      if (clause->tokens.count && clause->matched == clause->excluded) all = false;
    }
    for (size_t t = 0; t < query.terms; ++t) {
      if (query.plain && !freq[t]) all = false;
      score += 0.6 * cbrt((double)freq[t]);
      score += 0.3 * pow((double)pairs[t], 0.75);
    }
    if (all || combined) ranked[hits++] = (Ranked){*r, -score, i};
  }
  qsort(ranked, hits, sizeof(*ranked), recent_cmp);
  hits = (size_t)femu_pipeline_boundary(0, hits, depth);
  if (sort) {
    for (size_t i = 0; i < hits; ++i) ranked[i].ordinal = i;
    qsort(ranked, hits, sizeof(*ranked), rank_cmp);
  }
  offset = (size_t)femu_pipeline_boundary(0, hits, offset);
  *n = (size_t)femu_pipeline_boundary(offset, hits, limit) - offset;
  for (size_t i = 0; i < *n; ++i) {
    Row *row = &(*rows)[i];
    *row = ranked[offset + i].row;
    Value score = real(-ranked[offset + i].rank);
    for (size_t j = 0; scores && j < scores->u.object_val.count; ++j)
      TRY(env->assign(&row->fields_map, scores->u.object_val.members[j].key, &score, env->arena));
  }
  return FEMU_SVC_OK;
}

static Error transform(const Env *env, const Json *stages, Row **rows, size_t *n, bool *derived, unsigned depth);

static Error append_branch(const Env *env, const Json *stages, Row **rows, size_t *n, bool *derived, unsigned depth) {
  const Json *source = at(stages, 0), *args = get(source, "args");
  femu_slice_t ref = str(at(args, 0), "referenceValue");
  if (depth >= 8 || !is(str(source, "name"), "collection") || length(args) != 1 || get(source, "options"))
    return UNSUPPORTED;
  if (ref.len < 2 || ref.ptr[0] != '/' || memchr(ref.ptr + 1, '/', ref.len - 1)) return INVALID;
  Row *other = NULL;
  size_t count = 0;
  bool projected = false;
  TRY(env->scan(env->source, femu_slice_from_bytes(ref.ptr + 1, ref.len - 1), &other, &count));
  TRY(transform(env, stages, &other, &count, &projected, depth + 1));
  if (!count) return FEMU_SVC_OK;
  if (!*n) {
    *rows = other;
    *n = count;
    *derived = projected;
    return FEMU_SVC_OK;
  }
  if (*derived != projected) return UNSUPPORTED;
  if (!femu_pipeline_rows_fit(*n, count, SIZE_MAX / sizeof(Row))) return OOM;
  Row *both = femu_arena_calloc(env->arena, *n + count, sizeof(*both));
  if (!both) return OOM;
  memcpy(both, *rows, *n * sizeof(*both));
  memcpy(both + *n, other, count * sizeof(*both));
  *n += count;
  *rows = both;
  return FEMU_SVC_OK;
}

static Error transform(const Env *env, const Json *stages, Row **rows, size_t *n, bool *derived, unsigned depth) {
  uint64_t seed = 0;
  bool started = false;
  size_t prefix = 1;
  for (size_t s = 1; s < length(stages); ++s) {
    const Json *step = at(stages, s), *args = get(step, "args"), *options = get(step, "options");
    femu_slice_t op = str(step, "name");
    const Json *arg = at(args, 0);
    if (options && options->kind == FEMU_JSON_OBJECT && options->u.object_val.count &&
        !is(op, "search") && !is(op, "find_nearest") && !is(op, "unnest")) return UNSUPPORTED;
    if (is(op, "limit") || is(op, "offset")) {
      size_t v;
      if (length(args) != 1) return INVALID;
      TRY(amount(env, arg, &v));
      size_t cut = (size_t)femu_pipeline_boundary(0, *n, v);
      if (is(op, "limit")) *n = cut;
      else if (cut) { *rows += cut; *n -= cut; }
    } else if (is(op, "sort")) {
      if (!length(args)) return INVALID;
      TRY(env->sort(*rows, *n, args, env->arena));
    } else if (is(op, "aggregate") || is(op, "distinct")) {
      bool aggregate = is(op, "aggregate");
      if (length(args) != (aggregate ? 2U : 1U) || !aliases(arg)) return INVALID;
      TRY(group_rows(env, aliases(at(args, aggregate ? 1 : 0)), aggregate ? aliases(arg) : NULL, rows, n));
      *derived = true;
    } else if (is(op, "union")) {
      if (length(args) != 1) return INVALID;
      TRY(append_branch(env, get(get(arg, "pipelineValue"), "stages"), rows, n, derived, depth));
    } else if (is(op, "sample")) {
      TRY(sample(env, args, *rows, n, s - prefix, &seed, &started));
    } else if (is(op, "find_nearest")) {
      TRY(nearest(env, args, options, *rows, n));
    } else if (is(op, "search")) {
      const Json *fn = get(get(options, "query"), "functionValue");
      if (s != 1 || depth) return UNSUPPORTED;
      if (length(args)) return invalid(env, "FS_TEXT_QUERY: search has no positional arguments");
      if (!get(options, "query")) return invalid(env, "FS_TEXT_QUERY: search requires query");
      if (!is(str(fn, "name"), "document_matches") || has_options(fn) ||
          length(get(fn, "args")) != 1) return UNSUPPORTED;
      if (!get(at(get(fn, "args"), 0), "stringValue")) return invalid(env, "FS_TEXT_QUERY: document_matches requires a string");
      ++prefix;
      TRY(search(env, options, str(at(get(fn, "args"), 0), "stringValue"), rows, n));
    } else if (is(op, "unnest")) {
      TRY(expand(env, args, options, rows, n));
    } else if (is(op, "remove_fields")) {
      if (!length(args)) return INVALID;
      for (size_t k = 0; k < length(args); ++k) {
        femu_slice_t path = str(at(args, k), "fieldReferenceValue");
        if (!path.len) return INVALID;
        for (size_t i = 0; i < *n; ++i) if (!env->remove(&(*rows)[i], path, env->arena)) return INVALID;
      }
    } else if (is(op, "select") || is(op, "add_fields")) {
      bool select = is(op, "select");
      const Json *fields = aliases(arg);
      if (length(args) != 1 || !fields || !fields->u.object_val.count || fields->u.object_val.count > 64) return INVALID;
      for (size_t i = 0; i < *n; ++i) {
        Row *r = &(*rows)[i];
        Value map = select ? (Value){.kind = FEMU_VAL_MAP} : r->fields_map;
        TRY(project(env, r, fields, false, &map));
        if (select) *r = (Row){0};
        r->fields_map = map;
      }
      if (select) *derived = true;
    } else if (is(op, "where")) {
      if (length(args) != 1) return INVALID;
      size_t kept = 0;
      for (size_t i = 0; i < *n; ++i) {
        Value v;
        bool missing;
        TRY(eval(env, &(*rows)[i], arg, 0, &v, &missing));
        if (v.kind == FEMU_VAL_BOOL && v.u.bool_val) (*rows)[kept++] = (*rows)[i];
      }
      *n = kept;
    } else if (is(op, "replace_with")) {
      femu_slice_t mode = str(at(args, 1), "stringValue");
      bool full = length(args) == 1 || is(mode, "full_replace");
      bool keep = is(mode, "merge_keep_existing");
      if (length(args) > 2 || (!full && !keep && !is(mode, "merge_overwrite_existing"))) return UNSUPPORTED;
      for (size_t i = 0; i < *n; ++i) {
        Row *row = &(*rows)[i];
        Value map;
        bool missing;
        TRY(eval(env, row, arg, 0, &map, &missing));
        if (map.kind != FEMU_VAL_MAP) return UNSUPPORTED;
        if (full) *row = (Row){.fields_map = map};
        else for (size_t j = 0; j < map.u.map_val.count; ++j) {
          const femu_map_entry_t *entry = &map.u.map_val.entries[j];
          if (keep && env->lookup(&row->fields_map, entry->key)) continue;
          TRY(env->assign(&row->fields_map, entry->key, entry->value, env->arena));
        }
      }
      if (full) *derived = true;
    } else return UNSUPPORTED;
  }
  return FEMU_SVC_OK;
}

Error femu_pipeline_transform(const Env *env, const Json *stages, Row **rows, size_t *count, bool *derived) {
  uint64_t state = (env->daemon_seed ^ UINT64_C(0x0045585052524e47)) +
                   *env->expression_rng * UINT64_C(0x9e3779b97f4a7c15);
  *env->expression_rng = splitmix(&state);
  return transform(env, stages, rows, count, derived, 0);
}
