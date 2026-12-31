#include "femu_fs_pipeline_dml_rules.h"
#include "femu_fs_scalar.h"
#include "femu_fs_language_tag.h"
#include "femu_fs_aggregation_order.h"
#include "femu_fs_pipeline.h"
#include "femu_pipeline_dml.h"
#include "femu_pipeline_pal.h"
#include "femu_pipeline_alias_decisions.h"
#include "femu_pipeline_arguments_decisions.h"
#include "femu_pipeline_binary_decisions.h"
#include "femu_pipeline_bucket_decisions.h"
#include "femu_pipeline_echo_decisions.h"
#include "femu_pipeline_evaluate_decisions.h"
#include "femu_pipeline_expr_decisions.h"
#include "femu_pipeline_group_decisions.h"
#include "femu_pipeline_lexical_decisions.h"
#include "femu_pipeline_list_decisions.h"
#include "femu_pipeline_logic_decisions.h"
#include "femu_pipeline_match_decisions.h"
#include "femu_pipeline_math_decisions.h"
#include "femu_pipeline_policy_decisions.h"
#include "femu_pipeline_query_decisions.h"
#include "femu_pipeline_geo_decisions.h"
#include "femu_pipeline_remove.h"
#include "femu_pipeline_render_decisions.h"
#include "femu_pipeline_round_decisions.h"
#include "femu_pipeline_sample_decisions.h"
#include "femu_pipeline_seed_impl.h"
#include "femu_pipeline_signature_decisions.h"
#include "femu_pipeline_sort_name.h"
#include "femu_pipeline_spelling_decisions.h"
#include "femu_pipeline_text_decisions.h"
#include "femu_pipeline_time_decisions.h"
#include "femu_pipeline_transform_decisions.h"
#include "femu_pipeline_unary_decisions.h"
#include "femu_pipeline_value_decisions.h"
#include "femu_pipeline_week_decisions.h"
#include "femu_svc_ascii.h"
#include "femu_svc_same.h"
#include "femu_fs_pipeline_args.h"
#include "femu_re2.h"
#include "femu_rtdb_json.h"

#include "femu_unicode.h"
#include "femu_count_power.h"
#include "femu_vector_distance.h"
#include "femu_calendar_zone.h"
#include "femu_clock.h"
#include <float.h>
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

static Error unobserved(const Env *env, const char *message) {
  if (env->detail) *env->detail = message;
  return UNSUPPORTED;
}

/* The shared formatter chooses the shortest round-tripping digits, including even ties and the nearest two digits for subnormals. */
static Error invalid_suffix(const Env *env, const char *prefix, femu_slice_t suffix) {
  const char *message = femu_pipeline_suffix(env->arena, prefix, suffix);
  return message ? invalid(env, message) : OOM;
}

static femu_slice_t str(const Json *obj, const char *key) {
  const Json *v = femu_pipeline_get(obj, key);
  return v && v->kind == FEMU_JSON_STRING ? v->u.str_val : (femu_slice_t){0};
}

static bool has_options(const Json *fn) {
  const Json *options = femu_pipeline_get(fn, "options");
  bool object = options && options->kind == FEMU_JSON_OBJECT;
  return !femu_pipeline_empty_map(!options, object, object ? options->u.object_val.count : 0U);
}

static bool is(femu_slice_t name, const char *s) {
  femu_slice_t word = femu_slice_from_cstr(s);
  return femu_svc_same(name.ptr, name.len, word.ptr, word.len);
}

static size_t length(const Json *args) {
  return args && args->kind == FEMU_JSON_ARRAY ? args->u.array_val.count : 0;
}

static const Json *at(const Json *args, size_t i) {
  if (!femu_alias_argument(args != NULL, args && args->kind == FEMU_JSON_ARRAY, length(args), i)) return NULL;
  return &args->u.array_val.items[i];
}

static const Json *aliases(const Json *arg) {
  static const Json empty = {.kind = FEMU_JSON_OBJECT};
  const Json *map = femu_pipeline_get(arg, "mapValue"), *fields = femu_pipeline_get(map, "fields");
  uint32_t action = femu_expr_fields(map && map->kind == FEMU_JSON_OBJECT, fields != NULL, fields && fields->kind == FEMU_JSON_OBJECT);
  if (!action) return NULL;
  return action == 1U ? &empty : fields;
}

bool femu_pipeline_extended(const Json *stages) {
  bool sorted = false, selected = false, removed = false;
  for (size_t i = 1; i < length(stages); ++i) {
    const Json *step = at(stages, i);
    femu_slice_t name = str(step, "name");
    uint32_t step_kind = is(name, "sort") ? 1U : is(name, "remove_fields") ? 2U : is(name, "select") ? 3U : 0U;
    if (!step_kind && (is(name, "where") || is(name, "let") || is(name, "add_fields") || is(name, "aggregate") ||
                       is(name, "distinct") || is(name, "unnest") || is(name, "replace_with") ||
                       is(name, "sample") || is(name, "union") || is(name, "find_nearest") || is(name, "search"))) return true;
    uint32_t action = femu_expr_stage(step_kind, sorted, selected, removed);
    if (action == 4U) return true;
    if (action == 1U) sorted = true;
    else if (action == 2U) removed = true;
    else if (action == 3U) {
      selected = true;
      const Json *fields = aliases(at(femu_pipeline_get(step, "args"), 0));
      if (fields) for (size_t j = 0; j < fields->u.object_val.count; ++j) {
        const femu_json_member_t *item = &fields->u.object_val.members[j];
        const Json *v = femu_pipeline_get(item->value, "fieldReferenceValue");
        femu_slice_t path = v && v->kind == FEMU_JSON_STRING ? v->u.str_val : (femu_slice_t){0};
        if (is(path, "__create_time__") || is(path, "__update_time__")) return true;
        if (femu_expr_projection(femu_alias_name_kind(item->key.ptr, item->key.len),
                                 femu_alias_name_kind(path.ptr, path.len), v != NULL)) return true;
      }
    }
  }
  return false;
}

static double number(Value v) { return v.kind == FEMU_VAL_INT64 ? (double)v.u.int64_val : v.u.double_val; }

/* Stages can nest a stored value deeper than a document may. */
Error femu_pipeline_value_key(const Env *env, const Value *v, femu_slice_t *out) {
  femu_codec_err_t rc = femu_pipeline_order_key(v, env->arena, out);
  uint32_t fault = femu_expr_key_error(rc == FEMU_CODEC_ERR_KEY_TOO_LARGE, rc == FEMU_CODEC_ERR_NESTING_DEPTH, rc == FEMU_CODEC_OK, rc == FEMU_CODEC_ERR_OOM);
  if (fault == 1U) return unobserved(env, FEMU_PIPELINE_TOO_LARGE);
  if (fault == 2U) return unobserved(env, "comparing a value nested this deeply is unsupported locally");
  return !fault ? FEMU_SVC_OK : fault == 3U ? OOM : INVALID;
}

static Error compare(const Env *env, const Value *a, const Value *b, int *order) {
  femu_slice_t x, y;
  TRY(femu_pipeline_value_key(env, a, &x));
  TRY(femu_pipeline_value_key(env, b, &y));
  *order = femu_compare_order_keys(x, y);
  return FEMU_SVC_OK;
}

static Error arithmetic(femu_slice_t op, Value a, Value b, Value *out) {
  if (a.kind == FEMU_VAL_INT64 && b.kind == FEMU_VAL_INT64) {
    int64_t x = a.u.int64_val, y = b.u.int64_val, n;
    bool mod = is(op, "mod");
    if (is(op, "divide") || mod) {
      uint32_t division = femu_math_division(x, y, mod, &n);
      if (!division) return INVALID;
      if (division == 2U) n = mod ? x % y : x / y;
    } else {
      bool subtract = is(op, "subtract");
      if (subtract || is(op, "add")) {
        if (!femu_math_sum(x, y, subtract, &n)) return INVALID;
      } else if (__builtin_mul_overflow(x, y, &n)) return INVALID;
    }
    *out = integer(n);
  } else {
    double x = number(a), y = number(b);
    if (is(op, "add")) *out = real(x + y);
    else if (is(op, "subtract")) *out = real(x - y);
    else if (is(op, "multiply")) *out = real(x * y);
    else if (is(op, "mod")) *out = real(fmod(x, y));
    else if (y == 0) {
      int32_t sign = femu_math_zero(x == 0, isnan(x), signbit(x), signbit(y));
      *out = real(!sign ? NAN : sign > 0 ? INFINITY : -INFINITY);
    } else *out = real(x / y);
  }
  return FEMU_SVC_OK;
}

static Error calendar(const Env *env, bool extract, femu_timestamp_t ts, femu_slice_t unit, femu_slice_t zone, Value *out) {
  if (femu_fs_gmt_offset(zone.ptr, zone.len)) return UNSUPPORTED;
  uint32_t start = week_start(unit.ptr, unit.len);
  char name[256] = {0};
  if (femu_time_zone(zone.ptr, zone.len, sizeof(name)))
    memcpy(name, zone.ptr, zone.len);
  femu_fn_schedule_t rules = {0};
  if (!femu_calendar_zone_open(name, &rules))
    return invalid(env, extract ? "timestamp_extract(...) given an invalid timezone" : "timestamp_trunc(...) given an invalid timezone");
  int64_t local = femu_calendar_local(&rules, ts.seconds);
  int64_t within = femu_time_remainder(local % 86400, 86400);
  int64_t days = (local - within) / 86400;
  int64_t year;
  uint32_t month, day;
  femu_civil_from_days(days, &year, &month, &day);
  uint32_t weekday = (uint32_t)femu_time_remainder((days + 4) % 7, 7) + 1U;
  uint32_t quarter = femu_time_quarter(month);
  int64_t iso_year = 0, iso_first = 0;
  if (is(unit, "isoweek") || is(unit, "isoyear")) {
    /* Thursday determines the ISO year. Its first week contains January 4. */
    start = 2;
    int64_t thursday = days - femu_pipeline_week_offset(weekday, 2U) + 3;
    femu_civil_from_days(thursday, &iso_year, NULL, NULL);
    int64_t jan4 = femu_days_from_civil(iso_year, 1, 4);
    uint32_t jan4_weekday = (uint32_t)femu_time_remainder((jan4 + 4) % 7, 7) + 1U;
    iso_first = jan4 - femu_pipeline_week_offset(jan4_weekday, 2U);
  }
  if (extract) {
    int64_t ordinal = days - femu_days_from_civil(year, 1, 1) + 1;
    bool micro = is(unit, "microsecond");
    if (micro || is(unit, "millisecond")) *out = integer(femu_time_fraction(ts.nanos, micro, true));
    else if (is(unit, "second")) *out = integer(within % 60);
    else if (is(unit, "minute")) *out = integer(within / 60 % 60);
    else if (is(unit, "hour")) *out = integer(within / 3600);
    else if (is(unit, "day")) *out = integer(day);
    else if (is(unit, "dayofweek")) *out = integer(weekday);
    else if (is(unit, "dayofyear")) *out = integer(ordinal);
    else if (is(unit, "month")) *out = integer(month);
    else if (is(unit, "quarter")) *out = integer(quarter + 1U);
    else if (is(unit, "year")) *out = integer(year);
    else if (is(unit, "isoyear")) *out = integer(iso_year);
    else if (is(unit, "isoweek")) *out = integer((days - iso_first) / 7 + 1);
    else if (start) *out = integer((ordinal + 6 - femu_pipeline_week_offset(weekday, start)) / 7);
    else return INVALID;
    return FEMU_SVC_OK;
  }
  bool micro = is(unit, "microsecond");
  if (micro || is(unit, "millisecond")) ts.nanos = femu_time_fraction(ts.nanos, micro, false);
  else if (is(unit, "second")) ts.nanos = 0;
  else {
    ts.nanos = 0;
    if (is(unit, "minute")) local -= within % 60;
    else if (is(unit, "hour")) local -= within % 3600;
    else {
      if (is(unit, "year")) days = femu_days_from_civil(year, 1, 1);
      else if (is(unit, "quarter")) days = femu_days_from_civil(year, quarter * 3U + 1U, 1);
      else if (is(unit, "month")) days = femu_days_from_civil(year, month, 1);
      else if (is(unit, "isoyear")) days = iso_first;
      else if (start) days -= femu_pipeline_week_offset(weekday, start);
      else if (!is(unit, "day")) return INVALID;
      local = days * 86400;
    }
    int64_t seconds = femu_calendar_utc(&rules, local);
    /* Reject gaps and folds. The earlier occurrence is ambiguous if the offset after the transition also maps here. */
    int64_t later = seconds + 108000;
    int64_t other = local - (femu_calendar_local(&rules, later) - later);
    bool roundtrip = femu_calendar_local(&rules, seconds) == local;
    uint32_t fault = femu_time_utc(seconds, roundtrip, seconds != other, roundtrip && seconds != other && femu_calendar_local(&rules, other) == local);
    if (fault == 1U) return UNSUPPORTED;
    if (fault == 2U) return INVALID;
    ts.seconds = seconds;
  }
  *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = ts};
  return FEMU_SVC_OK;
}

static Error time_math(const Env *env, femu_slice_t op, Value a, Value b, Value c, Value *out) {
  bool diff = is(op, "timestamp_diff");
  if (!femu_time_arguments(diff, a.kind == FEMU_VAL_TIMESTAMP, b.kind == FEMU_VAL_TIMESTAMP, b.kind == FEMU_VAL_STRING,
                           c.kind == FEMU_VAL_STRING, c.kind == FEMU_VAL_INT64)) return INVALID;
  femu_slice_t unit = diff ? c.u.slice_val : b.u.slice_val;
  int64_t scale = femu_time_scale(is(unit, "day"), is(unit, "hour"), is(unit, "minute"),
                                  is(unit, "second"), is(unit, "millisecond"), is(unit, "microsecond"));
  if (!scale) return INVALID;
  __int128 ns = (__int128)a.u.timestamp_val.seconds * 1000000000 + a.u.timestamp_val.nanos;
  if (diff) {
    ns -= (__int128)b.u.timestamp_val.seconds * 1000000000 + b.u.timestamp_val.nanos;
    *out = integer((int64_t)(ns / (scale * 1000)));
  } else {
    int64_t delta;
    bool subtract = is(op, "timestamp_subtract");
    if (__builtin_mul_overflow(scale, c.u.int64_val, &delta) || (subtract && __builtin_sub_overflow((int64_t)0, delta, &delta)))
      return invalid(env, subtract ? "timestamp_subtract(...) result is out of range" : "timestamp_add(...) result is out of range");
    ns += (__int128)delta * 1000;
    if (ns < (__int128)-62135596800LL * 1000000000 || ns >= (__int128)253402300800LL * 1000000000)
      return invalid(env, subtract ? "timestamp_sub(...) received a timestamp value that is out of range." :
                                     "timestamp_add(...) received a timestamp value that is out of range.");
    int64_t rem = femu_time_remainder((int64_t)(ns % 1000000000), 1000000000);
    *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = {(int64_t)((ns - rem) / 1000000000), (uint32_t)rem}};
  }
  return FEMU_SVC_OK;
}

static Error change_case(const Env *env, femu_slice_t input, bool upper, Value *out) {
  uint32_t mode = femu_expr_case(input.len);
  if (mode == 2U) return INVALID;
  if (mode == 1U) { *out = string_value(input); return FEMU_SVC_OK; }
  fu_text t = {femu_arena_calloc(env->arena, input.len, sizeof(uint32_t)), 0};
  if (!t.s) return OOM;
  for (int32_t i = 0; i < (int32_t)input.len;) {
    int32_t cp = fu_next(input.ptr, &i, (int32_t)input.len);
    if (cp < 0) return INVALID;
    t.s[t.n++] = (uint32_t)cp;
  }
  if (!fu_map(env->arena, &t, upper ? FU_UPPER : FU_LOWER)) return OOM;
  uint8_t *buf = femu_arena_calloc(env->arena, t.n, 4);
  if (!buf) return OOM;
  size_t len = 0;
  for (size_t i = 0; i < t.n; ++i) len += fu_encode(t.s[i], buf + len);
  *out = string_value(femu_slice_from_bytes(buf, len));
  return FEMU_SVC_OK;
}

static Error refusal(const Env *env, const char *name, const char *reason);

/* Compiles the pattern of a `regex_*` function, or of the one `like` builds from its own wildcards. */
static Error compile_regex(const Env *env, femu_slice_t op, femu_slice_t pattern, femu_re2_prog_t *re) {
  bool like = is(op, "like"), unobserved_syntax = false;
  femu_re2_err_t err = like ? femu_re2_compile(pattern, re) : femu_re2_compile_pipeline(pattern, re, &unobserved_syntax);
  const char *name = is(op, "regex_match") ? "regex_match" : is(op, "regex_contains") ? "regex_contains" :
                     is(op, "regex_find") ? "regex_find" : is(op, "regex_find_all") ? "regex_find_all" : "like";
  bool limited = err == FEMU_RE2_ERR_PATTERN_TOO_LONG || err == FEMU_RE2_ERR_NESTING_TOO_DEEP || err == FEMU_RE2_ERR_STATE_LIMIT;
  switch (femu_expr_regex_compiled(err == FEMU_RE2_OK, err == FEMU_RE2_ERR_OOM, env->strict && unobserved_syntax, limited)) {
    case 0U: return FEMU_SVC_OK;
    case 1U: return OOM;
    case 2U:
      if (err == FEMU_RE2_OK) femu_re2_destroy(re);
      return refusal(env, name, "a regex construct no production row records");
    case 3U: return refusal(env, name, "regex compilation exceeded local resources");
    default: return invalid(env, "Unsupported regex syntax.");
  }
}

static Error regex_result(const Env *env, femu_slice_t op, femu_slice_t x, femu_slice_t pattern, Value *out) {
  femu_re2_prog_t re;
  Error uncompiled = compile_regex(env, op, pattern, &re);
  if (uncompiled != FEMU_SVC_OK) return uncompiled;
  Error rc = FEMU_SVC_OK;
  uint32_t mode = femu_expr_regex(is(op, "regex_match") || is(op, "like"), is(op, "regex_contains"), is(op, "regex_find_all"), re.num_groups);
  bool all = mode == 4U, contains = mode == 2U;
  if (mode == 1U) {
    bool match = false;
    femu_re2_err_t err = femu_re2_is_full_match(&re, x, &match);
    if (err != FEMU_RE2_OK) rc = err == FEMU_RE2_ERR_OOM ? OOM : INVALID;
    else *out = boolean(match);
  } else if (!mode) rc = invalid(env, "At most one capture group is supported.");
  else {
    size_t count = 0, cap = 0;
    femu_re2_iter_t *it = NULL;
    femu_re2_err_t err = femu_re2_iter_init(&re, x, 0, &it);
    Value *items = NULL;
    for (;;) {
      femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1] = {0};
      bool found;
      if (err == FEMU_RE2_OK) err = femu_re2_iter_next(it, groups, &found);
      if (err != FEMU_RE2_OK) { rc = err == FEMU_RE2_ERR_OOM ? OOM : INVALID; break; }
      if (contains) { *out = boolean(found); break; }
      if (!found) break;
      femu_slice_t capture = groups[re.num_groups];
      Value match = capture.ptr ? string_value(capture) : (Value){.kind = FEMU_VAL_NULL};
      if (!all) { *out = match; break; }
      if (count == cap) {
        cap = femu_expr_grow(cap, SIZE_MAX / sizeof(Value));
        if (!cap) { rc = OOM; break; }
        Value *next = femu_arena_calloc(env->arena, cap, sizeof(Value));
        if (!next) { rc = OOM; break; }
        if (count) memcpy(next, items, count * sizeof(Value));
        items = next;
      }
      items[count++] = match;
    }
    femu_re2_iter_destroy(it);
    if (all) *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, count}};
  }
  femu_re2_destroy(&re);
  return rc;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
femu_svc_err_t femu_test_pipeline_contains(femu_arena_t *arena, femu_value_t *out) {
  const Env env = {.arena = arena};
  return regex_result(&env, femu_slice_from_cstr("regex_contains"), femu_slice_from_cstr("a"), femu_slice_from_cstr("a"), out);
}

femu_svc_err_t femu_test_pipeline_match(femu_arena_t *arena, femu_value_t *out) {
  const Env env = {.arena = arena};
  return regex_result(&env, femu_slice_from_cstr("regex_match"), femu_slice_from_cstr("a"), femu_slice_from_cstr("a"), out);
}

femu_svc_err_t femu_test_pipeline_find_all(femu_arena_t *arena, femu_slice_t text, femu_value_t *out) {
  const Env env = {.arena = arena};
  return regex_result(&env, femu_slice_from_cstr("regex_find_all"), text, femu_slice_from_cstr("a"), out);
}
#endif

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
    uint32_t kind = femu_list_kind(args[i].kind == FEMU_VAL_NULL, args[i].kind == args[0].kind);
    if (kind) return kind == 1U ? FEMU_SVC_OK : INVALID;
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
    uint32_t kind = femu_list_kind(args[i].kind == FEMU_VAL_NULL, args[i].kind == FEMU_VAL_MAP);
    if (kind) return kind == 1U ? FEMU_SVC_OK : INVALID;
    if (!femu_pipeline_rows_fit(cap, args[i].u.map_val.count, SIZE_MAX / sizeof(femu_map_entry_t))) return OOM;
    cap += args[i].u.map_val.count;
  }
  femu_map_entry_t *entries = cap ? femu_arena_calloc(env->arena, cap, sizeof(*entries)) : NULL;
  if (cap && !entries) return OOM;
  size_t used = args[0].u.map_val.count;
  if (used) memcpy(entries, args[0].u.map_val.entries, used * sizeof(*entries));
  for (size_t i = 1; i < n; i += set ? 2 : 1) {
    uint32_t kind = merge ? 0U : femu_list_kind(args[i].kind == FEMU_VAL_NULL, args[i].kind == FEMU_VAL_STRING);
    if (kind) return kind == 1U ? FEMU_SVC_OK : INVALID;
    for (size_t j = 0; j < (merge ? args[i].u.map_val.count : 1); ++j) {
      femu_slice_t name = merge ? args[i].u.map_val.entries[j].key : args[i].u.slice_val;
      const Value *value = merge ? args[i].u.map_val.entries[j].value : set && !missing[i+1] ? &args[i+1] : NULL;
      size_t k = 0;
      while (k < used && !femu_slice_eq(entries[k].key, name)) ++k;
      uint32_t action = femu_list_edit(used, cap, k, value != NULL);
      if (action == 4U) return OOM;
      if (action == 2U || action == 3U) {
        if (action == 3U) ++used;
        entries[k] = (femu_map_entry_t){name, value};
      } else if (action == 1U) {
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
        i = femu_text_next(x.ptr, x.len, i, value.kind == FEMU_VAL_STRING);
      } else if (i < x.len && !femu_text_match(x.ptr, x.len, i, separator.ptr, separator.len)) {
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
      bool match = enabled && femu_text_match(x.ptr, x.len, i, find.ptr, find.len);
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


static uint64_t draw_below(uint64_t *rng, uint64_t bound) {
  for (;;) {
    uint64_t draw = femu_fs_splitmix64(rng), result;
    if (femu_list_sample(draw, bound, &result)) return result;
  }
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
    uint32_t kind = femu_list_kind(v->kind == FEMU_VAL_NULL, !used || v->kind == values[0].value->kind);
    if (kind == 1U) continue;
    if (kind == 2U) return UNSUPPORTED;
    values[used].value = v;
    TRY(femu_pipeline_value_key(env, v, &values[used].key));
    ++used;
  }
  if (used > 1) qsort(values, used, sizeof(*values), value_order);
  n = (size_t)femu_pipeline_boundary(0, used, (uint64_t)take);
  Value *items = n ? femu_arena_calloc(env->arena, n, sizeof(Value)) : NULL;
  if (n && !items) return OOM;
  for (size_t i = 0; i < n; ++i) items[i] = *values[femu_list_rank(used, i, maximum)].value;
  *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, n}};
  return FEMU_SVC_OK;
}

static bool strip_char(int32_t c, const Value *set, bool bytes) {
  if (!set) return femu_text_default(c, bytes, !bytes && (fu_prop(c) & FU_White_Space) != 0);
  femu_slice_t chars = set->u.slice_val;
  if (bytes) return chars.len && memchr(chars.ptr, c, chars.len);
  for (int32_t i = 0; i < (int32_t)chars.len;) {
    int32_t current;
    current = fu_next(chars.ptr, &i, (int32_t)chars.len);
    if (current == c) return true;
  }
  return false;
}

static Error trim(femu_slice_t op, Value a, const Value *set, Value *out) {
  bool bytes = a.kind == FEMU_VAL_BYTES;
  bool text = a.kind == FEMU_VAL_STRING, same = set && set->kind == a.kind;
  femu_slice_t x = bytes || text ? a.u.slice_val : (femu_slice_t){0};
  if (!femu_text_trim(bytes, text, set != NULL, same, x.len, same && (bytes || text) ? set->u.slice_val.len : 0U)) return INVALID;
  int32_t begin = 0, end = (int32_t)x.len;
  while (!is(op, "rtrim") && begin < end) {
    int32_t next = begin;
    int32_t c;
    if (bytes) c = x.ptr[next++];
    else c = fu_next(x.ptr, &next, end);
    if (!strip_char(c, set, bytes)) break;
    begin = next;
  }
  while (!is(op, "ltrim") && begin < end) {
    int32_t prev = end;
    int32_t c;
    if (bytes) c = x.ptr[--prev];
    else {
      prev = begin + (int32_t)femu_operand_cut(x.ptr + begin, (size_t)(end - begin - 1));
      int32_t pos = prev;
      c = fu_next(x.ptr, &pos, end);
    }
    if (!strip_char(c, set, bytes)) break;
    end = prev;
  }
  *out = a;
  if (x.len) out->u.slice_val = femu_slice_from_bytes(x.ptr + begin, (size_t)(end - begin));
  return FEMU_SVC_OK;
}

typedef struct {
  const char *name;
  Policy policy;
  Parameter first, second, third;
  const char *diagnostic;
} Signature;

#define UNARY(name, policy, a) {name, policy, a, ANY_VALUE, ANY_VALUE, NULL}
#define BINARY(name, policy, a, b) {name, policy, a, b, ANY_VALUE, NULL}
#define TERNARY(name, policy, a, b, c) {name, policy, a, b, c, NULL}
static const Signature signatures[] = {
  UNARY("abs", SCALAR, NUMBER),
  BINARY("add", SCALAR, NUMBER, NUMBER),
  BINARY("array_concat", ARRAY_JOIN, ARRAY, ARRAY),
  BINARY("array_contains", LOGIC, ARRAY, ANY_VALUE),
  BINARY("array_contains_all", CONTAINS, ARRAY, ARRAY),
  BINARY("array_contains_any", CONTAINS, ARRAY, ARRAY),
  {"array_first", ACCESS, ARRAY, ANY_VALUE, ANY_VALUE, "first"},
  BINARY("array_first_n", ARRAY_COUNT, ARRAY, INTEGER),
  BINARY("array_get", ACCESS, ARRAY, INTEGER),
  TERNARY("array_index_of", INDEX, ARRAY, ANY_VALUE, TEXT),
  BINARY("array_index_of_all", INDEX_ALL, ARRAY, ANY_VALUE),
  {"array_last", ACCESS, ARRAY, ANY_VALUE, ANY_VALUE, "last"},
  BINARY("array_last_n", ARRAY_COUNT, ARRAY, INTEGER),
  UNARY("array_length", ACCESS, ARRAY),
  UNARY("array_reverse", CONSTANT, ARRAY),
  TERNARY("array_slice", ARRAY_COUNT, ARRAY, INTEGER, INTEGER),
  UNARY("byte_length", RECORDED_STRING, TEXT),
  UNARY("ceil", SCALAR, NUMBER),
  UNARY("char_length", SCALAR, TEXT),
  BINARY("cmp", GENERIC, INTEGER, INTEGER),
  UNARY("collection_id", CONSTANT, REF),
  BINARY("concat", CONCAT, ANY_VALUE, ANY_VALUE),
  UNARY("conditional", CONTROL, FEMU_PIPELINE_BOOL),
  BINARY("cosine_distance", VECTOR_INPUT, VECTOR, VECTOR),
  BINARY("divide", SCALAR, NUMBER, NUMBER),
  UNARY("document_id", CONSTANT, REF),
  BINARY("dot_product", VECTOR_INPUT, VECTOR, VECTOR),
  BINARY("ends_with", STRING_TEST, TEXT, TEXT),
  {"equal_any", LOGIC, ANY_VALUE, ARRAY, ANY_VALUE, "eq_any"},
  BINARY("euclidean_distance", VECTOR_INPUT, VECTOR, VECTOR),
  UNARY("exp", FLOAT_INPUT, NUMBER),
  UNARY("floor", SCALAR, NUMBER),
  BINARY("get_field", GENERIC, MAP, TEXT),
  BINARY("has_ancestor", GENERIC, REF, REF),
  TERNARY("join", JOIN, ARRAY, TEXT, TEXT),
  UNARY("length", GENERIC, SIZED),
  BINARY("like", SCALAR, TEXT, TEXT),
  UNARY("ln", FLOAT_INPUT, NUMBER),
  BINARY("log", FLOAT_INPUT, NUMBER, NUMBER),
  UNARY("log10", FLOAT_INPUT, NUMBER),
  BINARY("ltrim", SCALAR, TEXT_BYTES, TEXT_BYTES),
  UNARY("map_entries", CONSTANT, MAP),
  BINARY("map_get", GET_MAP, MAP, TEXT),
  UNARY("map_keys", CONSTANT, MAP),
  BINARY("map_merge", MERGE, MAP, MAP),
  BINARY("map_remove", REMOVE, MAP, TEXT),
  BINARY("map_set", SET_MAP, MAP, TEXT),
  UNARY("map_values", CONSTANT, MAP),
  UNARY("maximum", EXTREMA, ARRAY),
  BINARY("maximum_n", ARRAY_COUNT, ARRAY, INTEGER),
  UNARY("minimum", EXTREMA, ARRAY),
  BINARY("minimum_n", ARRAY_COUNT, ARRAY, INTEGER),
  BINARY("mod", SCALAR, NUMBER, NUMBER),
  BINARY("multiply", SCALAR, NUMBER, NUMBER),
  UNARY("namespace", GENERIC, REF),
  UNARY("negate", NEGATE, NUMBER),
  UNARY("not", CONSTANT, FEMU_PIPELINE_BOOL),
  {"not_equal_any", LOGIC, ANY_VALUE, ARRAY, ANY_VALUE, "eq_any"},
  BINARY("offset", GENERIC, ARRAY, INTEGER),
  UNARY("parent", CONSTANT, REF),
  BINARY("pow", SCALAR, NUMBER, NUMBER),
  TERNARY("reference_slice", GENERIC, REF, INTEGER, INTEGER),
  BINARY("regex_contains", SCALAR, TEXT, REGEX),
  BINARY("regex_find", SCALAR, TEXT, REGEX),
  BINARY("regex_find_all", SCALAR, TEXT, REGEX),
  BINARY("regex_match", SCALAR, TEXT, REGEX),
  BINARY("replace_document_id", GENERIC, REF, TEXT),
  UNARY("reverse", GENERIC, REVERSIBLE),
  BINARY("round", SCALAR, NUMBER, INTEGER),
  BINARY("rtrim", SCALAR, TEXT_BYTES, TEXT_BYTES),
  BINARY("split", SCALAR, SPLIT_TEXT, SPLIT_TEXT),
  UNARY("sqrt", FLOAT_INPUT, NUMBER),
  BINARY("starts_with", STRING_TEST, TEXT, TEXT),
  UNARY("storage_size", GENERIC, TEXT),
  BINARY("string_concat", GENERIC, TEXT, TEXT),
  BINARY("string_contains", STRING_TEST, TEXT, TEXT),
  BINARY("string_index_of", RECORDED_STRING, TEXT, TEXT),
  BINARY("string_repeat", RECORDED_STRING, TEXT, INTEGER),
  TERNARY("string_replace_all", RECORDED_STRING, TEXT, TEXT, TEXT),
  TERNARY("string_replace_one", RECORDED_STRING, TEXT, TEXT, TEXT),
  UNARY("string_reverse", RECORDED_STRING, TEXT),
  TERNARY("substring", SCALAR, TEXT_BYTES, INTEGER, INTEGER),
  BINARY("subtract", SCALAR, NUMBER, NUMBER),
  UNARY("sum", EXTREMA, ARRAY),
  UNARY("switch_on", CONTROL, FEMU_PIPELINE_BOOL),
  TERNARY("timestamp_add", SHIFT, TIME, TEXT, INTEGER),
  TERNARY("timestamp_diff", FEMU_PIPELINE_DIFFERENCE, TIME, TIME, TEXT),
  TERNARY("timestamp_extract", CALENDAR, TIME, TEXT, TEXT),
  TERNARY("timestamp_subtract", SHIFT, TIME, TEXT, INTEGER),
  UNARY("timestamp_to_unix_micros", SCALAR, TIME),
  UNARY("timestamp_to_unix_millis", SCALAR, TIME),
  UNARY("timestamp_to_unix_seconds", SCALAR, TIME),
  TERNARY("timestamp_trunc", CALENDAR, TIME, TEXT, TEXT),
  UNARY("to_lower", SCALAR, TEXT_BYTES),
  UNARY("to_upper", SCALAR, TEXT_BYTES),
  BINARY("trim", SCALAR, TEXT_BYTES, TEXT_BYTES),
  BINARY("trunc", FLOAT_INPUT, NUMBER, INTEGER),
  UNARY("unix_micros_to_timestamp", SCALAR, INTEGER),
  UNARY("unix_millis_to_timestamp", SCALAR, INTEGER),
  UNARY("unix_seconds_to_timestamp", SCALAR, INTEGER),
  UNARY("vector_length", VECTOR_INPUT, VECTOR),
};
#undef UNARY
#undef BINARY
#undef TERNARY

static const Signature *signature(femu_slice_t op) {
  size_t lo = 0, hi = sizeof(signatures) / sizeof(*signatures);
  while (lo < hi) {
    size_t mid = femu_signature_midpoint(lo, hi);
    int order = femu_slice_cmp(op, femu_slice_from_cstr(signatures[mid].name));
    if (!order) return &signatures[mid];
    if (order < 0) hi = mid;
    else lo = mid + 1;
  }
  return NULL;
}

static Error refusal(const Env *env, const char *name, const char *reason) {
  static const char suffix[] = "; this behavior is not observed locally";
  size_t size = femu_text_size(strlen(name), strlen(reason), sizeof(suffix), SIZE_MAX);
  if (!size) return OOM;
  char *text = femu_arena_alloc(env->arena, size);
  if (!text) return OOM;
  snprintf(text, size, "%s: %s%s", name, reason, suffix);
  return unobserved(env, text);
}

/* The refusal of a double where an integer belongs. */
static Error int_argument(const Env *env, const char *name, Value arg) {
  if (arg.kind != FEMU_VAL_DOUBLE) return FEMU_SVC_OK;
  double d = arg.u.double_val;
  char java[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
  uint32_t format = femu_float_format(isfinite(d), env->strict, isnan(d), d > 0);
  const char *text = format == 3U ? "NaN" : format == 4U ? "inf" : "-inf";
  if (format == 1U) {
    if (!femu_rtdb_java_double(d, java)) return OOM;
    text = java;
  } else if (format == 2U) {
    /* Recorded texts shorten this one name; a refusal of ours gives the function's own. */
    return refusal(env, !strcmp(name, "timestamp_sub") ? "timestamp_subtract" : name, "a double with no recorded text");
  }
  char *message = femu_arena_alloc(env->arena, 80);
  if (!message) return OOM;
  snprintf(message, 80, "Cannot coerce Float64 (%s) to Int64", text);
  return invalid(env, message);
}

static Error exponential(const Env *env, double x, Value *out) {
  double y = exp(x);
  uint32_t fault = femu_float_exp(isfinite(x), isinf(y), y == 0, y < DBL_MIN);
  if (fault == 1U) return invalid(env, "exp(...) overflow or underflow");
  if (fault == 2U) return refusal(env, "exp", "subnormal underflow behavior is unobserved");
  *out = real(y);
  return FEMU_SVC_OK;
}

static Error logarithm(const Env *env, bool decimal, double x, Value *out) {
  uint32_t mode = femu_float_log(x <= 0, isinf(x), isnan(x), x < 0);
  if (mode == 1U) {
    char java[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES], *message = femu_arena_alloc(env->arena, 96);
    if (!message || !femu_rtdb_java_double(x, java)) return OOM;
    snprintf(message, 96, "%s(...) requires a positive number but got %s", decimal ? "log10" : "ln", java);
    return invalid(env, message);
  }
  *out = real(mode == 2U ? NAN : decimal ? log10(x) : log(x));
  return FEMU_SVC_OK;
}

static Error logarithm_of_base(const Env *env, double x, double base, Value *out) {
  bool bad_base = base <= 0 || base == 1, no_number = isnan(x) || (isinf(x) && x < 0);
  bool no_base = isnan(base) || (isinf(base) && base > 0);
  uint32_t mode = femu_float_base(no_number, bad_base, x <= 0, no_base);
  if (mode == 1U) return refusal(env, "log", "mixed special and invalid arguments");
  if (mode == 2U) {
    *out = real(NAN);
    return FEMU_SVC_OK;
  }
  if (mode == 3U) return invalid(env, "log(...) base must be larger than 0 and argument must be larger than 0");
  *out = real(log(x) / log(base));
  return FEMU_SVC_OK;
}

static Error round_to(const Env *env, Value input, int64_t places, Value *out) {
  bool whole = input.kind == FEMU_VAL_INT64;
  uint32_t mode = femu_round_mode(env->strict, whole, whole || isfinite(number(input)), places);
  if (mode == 1U) return refusal(env, "round", "a number that is not finite");
  if (mode == 2U) return refusal(env, "round", "places the rows do not show");
  if (mode == 3U) *out = input;
  else if (mode == 4U) *out = whole ? integer(0) : real(0);
  else if (whole) {
    int64_t unit = femu_round_unit(places);
    int64_t i = input.u.int64_val, rest = i % unit, base = i - rest;
    if (!femu_math_sum(base, femu_round_adjust(rest, unit), false, &base))
      return env->strict ? refusal(env, "round", "an integer that rounds past the largest") : invalid(env, "round(...) int64 overflow");
    *out = integer(base);
  } else {
    double d = number(input);
    double scale = pow(10, fabs((double)places));
    *out = real(places < 0 ? round(d / scale) * scale : isfinite(d * scale) ? round(d * scale) / scale : d);
  }
  return FEMU_SVC_OK;
}

static const char *const parameter_labels[] = {
  NULL, "Number", "Int64", "String", "String | Bytes", "String or Regex", "Array", "Map",
  "Boolean", "Reference", "Timestamp", NULL, NULL, NULL, "String"
};

typedef struct {
  size_t wrong, first;
  bool missing;
  Parameter expected;
} ArgumentIssues;

static Error check_concat(const Env *env, const char *name, const Value *v, size_t n, bool *done) {
  const char *label = NULL;
  femu_val_kind_t kind = FEMU_VAL_NULL;
  for (size_t i = 0; i < n; ++i) if (v[i].kind == FEMU_VAL_NULL) *done = true;
  for (size_t i = 0; i < n; ++i) {
    if (v[i].kind == FEMU_VAL_NULL) continue;
    uint32_t fault = femu_args_concat(label != NULL, accepts(REVERSIBLE, v[i].kind), v[i].kind == kind,
                                      env->strict, kind == FEMU_VAL_STRING, *done);
    if (fault == 1U) return refusal(env, name, "an argument that is no string, bytes or array");
    if (fault == 2U) return femu_pipeline_wrong_type(env, name, "STRING", v[i].kind);
    if (fault == 3U) return refusal(env, name, "an argument of another type than the first");
    if (fault == 4U) return femu_pipeline_wrong_type(env, name, label, v[i].kind);
    if (!label) {
      kind = v[i].kind;
      label = kind == FEMU_VAL_STRING ? "STRING" : kind == FEMU_VAL_ARRAY ? "ARRAY" : "BYTES";
    }
  }
  return FEMU_SVC_OK;
}

static Error check_index_all(const Env *env, const char *name, const Value *v) {
  if (!accepts(ARRAY, v[0].kind) || !accepts(INTEGER, v[1].kind)) return refusal(env, name, "unrecorded argument or element types");
  for (size_t i = 0; i < v[0].u.array_val.count; ++i)
    if (!accepts(INTEGER, v[0].u.array_val.items[i].kind)) return refusal(env, name, "unrecorded argument or element types");
  return FEMU_SVC_OK;
}

static Error check_time_unit(const Env *env, const char *name, Policy policy, const Value *v) {
#define TIME_UNITS "microsecond, millisecond, second, minute, hour, day"
#define CALENDAR_UNITS "week, week(monday), week(tuesday), week(wednesday), week(thursday), week(friday), week(saturday), week(sunday), isoweek, month, quarter, year, isoyear"
  bool extract = !strcmp(name, "timestamp_extract");
  const char *arg = policy != CALENDAR ? "unit" : extract ? "part" : "granularity";
  const char *list = policy != CALENDAR ? TIME_UNITS :
      extract ? TIME_UNITS "ofweek, day, dayofyear, " CALENDAR_UNITS : TIME_UNITS ", " CALENDAR_UNITS;
#undef CALENDAR_UNITS
#undef TIME_UNITS
  Value unit = v[policy == FEMU_PIPELINE_DIFFERENCE ? 2 : 1];
  const uint8_t *bytes = (const uint8_t *)list;
  size_t len = strlen(list);
  for (size_t start = 0; start < len;) {
    size_t next;
    size_t end = femu_args_unit(bytes, len, start, &next);
    if (accepts(TEXT, unit.kind) && femu_svc_same(unit.u.slice_val.ptr, unit.u.slice_val.len, bytes + start, end - start)) return FEMU_SVC_OK;
    start = next;
  }
  char *text = femu_arena_alloc(env->arena, 448);
  if (!text) return OOM;
  snprintf(text, 448, "The argument '%s' for function '%s' must be a literal of type string from the following list: [%s]", arg, name, list);
  return invalid(env, text);
}

static Error scan_arguments(const Env *env, const Signature *sig, const Value *v, const bool *absent, size_t n,
                            ArgumentIssues *issues, bool *done) {
  Policy policy = sig->policy;
  const char *name = sig->name;
  for (size_t i = 0; i < n; ++i) {
    uint32_t position = femu_args_parameter(i, policy == SET_MAP, sig->third != ANY_VALUE);
    if (position == 3U) continue;
    Parameter p = !position ? sig->first : position == 1U ? sig->second : sig->third;
    if (p == ANY_VALUE) {
      if ((policy == INDEX || policy == INDEX_ALL) && absent && absent[i]) issues->missing = true;
      continue;
    }
    uint32_t action = femu_args_null(env->strict, policy == CONTAINS, v[i].kind == FEMU_VAL_NULL, issues->wrong,
                                     i, absent && absent[i], policy == CONTAINS && !strcmp(name, "array_contains_all"));
    if (action) {
      *done = true;
      return action == 2U ? refusal(env, name, "a null array argument") : FEMU_SVC_OK;
    }
    if (v[i].kind == FEMU_VAL_NULL) issues->missing = true;
    else if (!accepts(p, v[i].kind)) {
      if (!issues->wrong) { issues->first = i; issues->expected = p; }
      ++issues->wrong;
    }
  }
  return FEMU_SVC_OK;
}

static Error check_index_or_join(const Env *env, const char *name, Policy policy, const Value *v, size_t n,
                                ArgumentIssues issues, bool *done) {
  size_t wrong = issues.wrong, first = issues.first;
  bool missing = issues.missing;
  if (policy == INDEX && n == 3 && v[2].kind != FEMU_VAL_NULL &&
      (!accepts(TEXT, v[2].kind) || (!is(v[2].u.slice_val, "first") && !is(v[2].u.slice_val, "last")))) {
    uint32_t fault = femu_args_direction(env->strict, missing, wrong, first);
    if (fault == 1U) return refusal(env, name, "ambiguous invalid arguments");
    if (fault == 2U)
      return invalid(env, "The argument 'direction' for function 'array_index_of' must be a literal of type string from the following list: [first, last]");
  }
  if (policy == JOIN) {
    bool invalid_element = false, bytes = false;
    if (accepts(ARRAY, v[0].kind)) for (size_t i = 0; i < v[0].u.array_val.count; ++i) {
      femu_val_kind_t kind = v[0].u.array_val.items[i].kind;
      if (kind != FEMU_VAL_NULL && kind != FEMU_VAL_STRING) invalid_element = true;
      if (kind == FEMU_VAL_BYTES) bytes = true;
    }
    uint32_t fault = femu_args_join(env->strict, missing, wrong, first, invalid_element, bytes);
    if (fault == 1U) return refusal(env, name, "ambiguous invalid arguments");
    if (fault == 2U) { *done = true; return FEMU_SVC_OK; }
    if (fault == 3U) return refusal(env, name, "byte-array joining is unobserved");
    if (fault == 4U) return refusal(env, name, "array argument type is unobserved");
    if (fault == 5U) return refusal(env, name, "delimiter type is unobserved");
    if (fault == 6U) return refusal(env, name, "null replacement type is unobserved");
    if (fault == 7U) return invalid(env, "Cannot join non-string types.");
  }
  return FEMU_SVC_OK;
}

static Error check_value_constraints(const Env *env, const Signature *sig, const Value *v, size_t n) {
  const char *name = sig->name;
  if (!strcmp(name, "get_field")) {
    for (size_t i = 0; i < v[0].u.map_val.count; ++i)
      if (femu_slice_eq(v[0].u.map_val.entries[i].key, v[1].u.slice_val)) return FEMU_SVC_OK;
    return refusal(env, name, "unrecorded argument shape");
  }
  uint32_t pair = femu_args_pair(sig->first == SPLIT_TEXT, sig->first == TEXT_BYTES, n, n && v[0].kind == FEMU_VAL_BYTES,
                                 sig->second == sig->first, n == 2U && v[0].kind == v[1].kind);
  if (pair == 1U)
    return env->strict ? refusal(env, name, "bytes and no delimiter") :
        femu_pipeline_wrong_type(env, name, "String", FEMU_VAL_BYTES);
  if (pair == 2U) {
    if (env->strict) return refusal(env, name, sig->first == SPLIT_TEXT ?
        "an input and a delimiter of another type" : "an input and a set of another type");
    return femu_pipeline_wrong_type(env, name, parameter_labels[sig->second], v[1].kind);
  }
  if (!strcmp(name, "reference_slice") && (v[1].u.int64_val || v[2].u.int64_val <= 0))
    return refusal(env, name, "unrecorded argument shape");
  if (!strcmp(name, "offset") && (v[1].u.int64_val < 0 || (uint64_t)v[1].u.int64_val >= v[0].u.array_val.count))
    return refusal(env, name, "unrecorded argument shape");
  return FEMU_SVC_OK;
}

static Error report_argument_issues(const Env *env, const char *name, Policy policy, const Value *v, size_t n,
                                    ArgumentIssues issues) {
  size_t wrong = issues.wrong, first = issues.first;
  bool missing = issues.missing;
  Parameter expected = issues.expected;
  if (policy == GENERIC || policy == EXTREMA) return refusal(env, name, "unrecorded argument shape");
  if (policy == VECTOR_INPUT) return refusal(env, name, "an unrecorded argument shape");
  if (policy == NEGATE) return refusal(env, name, "unrecorded input values");
  if (policy == CONTROL) return refusal(env, name, "unrecorded control condition or default");
  if (env->strict) {
    if (policy == RECORDED_STRING) return refusal(env, name, "an unrecorded argument type or null");
    if (!strcmp(name, "trunc") && !missing && !(n == 1 && accepts(TEXT, v[0].kind)))
      return refusal(env, name, "argument shape is unobserved");
    if (policy == FLOAT_INPUT && !(n == 1 && (v[0].kind == FEMU_VAL_STRING || v[0].kind == FEMU_VAL_NULL)))
      return refusal(env, name, "argument shape or special value is unobserved");
    if (policy == ACCESS && wrong) {
      if (missing && n == 2 && v[1].kind != FEMU_VAL_NULL && !accepts(INTEGER, v[1].kind))
        return refusal(env, name, "a null beside an argument of an unrecorded type");
      if (!first && (missing || v[0].kind != (!strcmp(name, "array_length") ? FEMU_VAL_STRING : FEMU_VAL_INT64)))
        return refusal(env, name, "an unrecorded array argument");
    }
  }
  uint32_t fault = femu_policy_issue(policy, env->strict, wrong, first, missing, n && v[0].kind == FEMU_VAL_NULL);
  if (fault == 1U) return refusal(env, name, "ambiguous invalid arguments");
  if (fault == 2U) return refusal(env, name, "multiple wrong maps");
  if (fault == 3U) return refusal(env, name, "a null beside a wrong map");
  if (fault == 4U) return refusal(env, name, "mixed null or wrong argument types");
  if (fault == 5U) return refusal(env, name, "a null beside an argument of the wrong type");
  if (fault == 6U) return FEMU_SVC_OK;
  if (fault == 7U && (!env->strict || !env->source || v[first].kind != FEMU_VAL_DOUBLE)) return refusal(env, name, "an unrecorded index type");
  if (fault == 8U) return invalid_suffix(env, "map_set keys must be of type STRING, given type is ",
      femu_slice_from_cstr(femu_pipeline_kind_name(v[first].kind)));
  if (expected == INTEGER && v[first].kind == FEMU_VAL_DOUBLE && policy != RECORDED_STRING && policy != FLOAT_INPUT) return int_argument(env, name, v[first]);
  if (policy == ARRAY_COUNT && first) return refusal(env, name, "unobserved integer argument");
  const char *label = policy == SHIFT && !first ? "Timestamp or BsonTimestamp" : parameter_labels[expected];
  if (policy == FLOAT_INPUT && n == 1 && strcmp(name, "trunc") &&
      (!strcmp(name, "sqrt") || v[0].kind == FEMU_VAL_STRING)) {
    label = "Float";
    if (!strcmp(name, "log")) name = "ln";
  }
  return femu_pipeline_wrong_type(env, name, label, v[first].kind);
}

/* Arity is checked before evaluation. Literal constraints precede argument type errors. */
static Error check_arguments(const Env *env, const Signature *sig, const Value *v, const bool *absent, size_t n, bool *done) {
  const char *name = sig->diagnostic ? sig->diagnostic : sig->name;
  Policy policy = sig->policy;
  *done = false;
  if (policy == CONCAT) return check_concat(env, name, v, n, done);
  if (policy == INDEX_ALL && env->strict) TRY(check_index_all(env, name, v));
  if (policy == CALENDAR || policy == SHIFT || policy == FEMU_PIPELINE_DIFFERENCE) {
    TRY(check_time_unit(env, name, policy, v));
    if (!strcmp(name, "timestamp_subtract")) name = "timestamp_sub";
  }
  ArgumentIssues issues = {0};
  TRY(scan_arguments(env, sig, v, absent, n, &issues, done));
  if (*done) return FEMU_SVC_OK;
  if (policy == INDEX || policy == JOIN) {
    TRY(check_index_or_join(env, name, policy, v, n, issues, done));
    if (*done) return FEMU_SVC_OK;
  }
  bool null_array = policy == LOGIC && n > 1U && !strcmp(sig->name, "equal_any") && v[1].kind == FEMU_VAL_NULL && (!absent || !absent[1]);
  bool null_length = n == 3U && !strcmp(name, "substring") && v[2].kind == FEMU_VAL_NULL;
  uint32_t literal = femu_policy_literal(policy, env->strict, issues.wrong, issues.missing, n && v[0].kind == FEMU_VAL_NULL,
                                        null_array, n && absent && absent[0], null_length);
  if (literal == 1U) return refusal(env, name, "a missing key");
  if (literal == 2U) return refusal(env, name, "a null array argument");
  if (literal == 3U) return refusal(env, name, "argument shape or special value is unobserved");
  if (literal == 4U) return refusal(env, name, "a null length");
  for (size_t i = 0; env->strict && policy == FLOAT_INPUT && i < n; ++i) {
    if (v[i].kind != FEMU_VAL_DOUBLE) continue;
    bool truncates = !strcmp(name, "trunc"), negative_zero = !v[i].u.double_val && signbit(v[i].u.double_val);
    uint32_t fault = femu_args_float(isfinite(v[i].u.double_val), negative_zero, truncates);
    if (fault == 1U) return refusal(env, name, "argument shape or special value is unobserved");
    if (fault == 2U) return refusal(env, name, "argument shape is unobserved");
  }
  *done = issues.wrong || issues.missing;
  if (!*done) return check_value_constraints(env, sig, v, n);
  return report_argument_issues(env, name, policy, v, n, issues);
}

static Error unary_value(const Env *env, femu_slice_t op, Value a, Value *out, bool *missing) {
  if (is(op, "not") && a.kind == FEMU_VAL_BOOL) *out = boolean(!a.u.bool_val);
  else if (is(op, "storage_size") && a.kind == FEMU_VAL_STRING) *out = integer((int64_t)a.u.slice_val.len + 1);
  else if (is(op, "namespace") && a.kind == FEMU_VAL_REFERENCE) *out = string_value(femu_slice_from_cstr(""));
  else if (a.kind == FEMU_VAL_REFERENCE && (is(op, "document_id") || is(op, "collection_id") || is(op, "parent"))) {
    femu_slice_t path = a.u.slice_val;
    size_t doc = femu_pipeline_last_segment(path.ptr, path.len);
    size_t coll = doc ? femu_pipeline_last_segment(path.ptr, doc - 1) : 0;
    bool parent = is(op, "parent");
    size_t slashes;
    femu_pipeline_reference_scan(path.ptr, path.len, &slashes);
    if (slashes == 4U && is(femu_slice_from_bytes(path.ptr + doc, path.len - doc), "documents")) {
      if (parent) { *out = (Value){.kind = FEMU_VAL_NULL}; return FEMU_SVC_OK; }
      return invalid(env, is(op, "document_id") ? "document_id(...) requires a non-empty path." :
                                                 "collection_id(...) requires a non-empty path.");
    }
    size_t start, count;
    if (!femu_unary_reference(doc, coll, path.len, parent, is(op, "document_id"), &start, &count)) return INVALID;
    if (parent) {
      *out = a;
      out->u.slice_val.len = count;
    } else *out = string_value(femu_slice_from_bytes(path.ptr + start, count));
  } else if (is(op, "negate") && numeric(a)) {
    if (a.kind == FEMU_VAL_INT64 && a.u.int64_val == INT64_MIN) return refusal(env, "negate", "integer overflow");
    if (!isfinite(number(a))) return refusal(env, "negate", "unrecorded input values");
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
    int64_t sec, rem = a.u.int64_val % scale;
    if (!femu_unary_seconds(a.u.int64_val / scale, rem < 0, &sec)) return invalid(env,
        scale == 1 ? "unix_seconds_to_timestamp(...) argument out of range" :
        scale == 1000 ? "unix_millis_to_timestamp(...) argument out of range" : "unix_micros_to_timestamp(...) argument out of range");
    rem = femu_time_remainder(rem, scale);
    *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = {sec, (uint32_t)(rem * (1000000000 / scale))}};
  } else if (is(op, "abs") && numeric(a)) {
    if (a.kind == FEMU_VAL_INT64 && a.u.int64_val == INT64_MIN) return invalid(env, "abs(...) cannot be used on minimum Int64 value (-2^63)");
    *out = a.kind == FEMU_VAL_INT64 ? integer(llabs(a.u.int64_val)) : real(fabs(number(a)));
  } else if (is(op, "sqrt") && numeric(a)) {
    if (number(a) < 0) return invalid(env, "sqrt(...) cannot be used on negative numbers");
    *out = real(sqrt(number(a)));
  } else if (is(op, "exp") && numeric(a)) {
    return exponential(env, number(a), out);
  } else if ((is(op, "log10") || is(op, "ln") || is(op, "log")) && numeric(a)) {
    return logarithm(env, is(op, "log10"), number(a), out);
  } else if ((is(op, "ceil") || is(op, "floor") || is(op, "trunc") || is(op, "round")) && numeric(a)) {
    double x = number(a);
    if (env->strict && isinf(x) && (is(op, "ceil") || is(op, "floor")))
      return refusal(env, is(op, "ceil") ? "ceil" : "floor", "an infinite number");
    if (env->strict && !isfinite(x) && is(op, "round")) return refusal(env, "round", "a number that is not finite");
    *out = a.kind == FEMU_VAL_INT64 ? a : real(is(op, "ceil") ? ceil(x) : is(op, "floor") ? floor(x) : is(op, "round") ? round(x) : trunc(x));
  } else if ((is(op, "to_lower") || is(op, "to_upper")) && a.kind == FEMU_VAL_BYTES) {
    femu_slice_t bytes = a.u.slice_val;
    uint8_t *buf = femu_arena_alloc(env->arena, bytes.len ? bytes.len : 1);
    if (!buf) return OOM;
    bool upper = is(op, "to_upper");
    for (size_t i = 0; i < bytes.len; ++i) {
      if (!femu_unary_ascii(bytes.ptr[i], upper, env->strict, &buf[i]))
        return refusal(env, upper ? "to_upper" : "to_lower", "bytes holding ASCII letters");
    }
    *out = a;
    out->u.slice_val = femu_slice_from_bytes(buf, bytes.len);
  } else if ((is(op, "to_lower") || is(op, "to_upper")) && a.kind == FEMU_VAL_STRING) {
    return change_case(env, a.u.slice_val, is(op, "to_upper"), out);
  } else if (is(op, "byte_length") && (a.kind == FEMU_VAL_STRING || a.kind == FEMU_VAL_BYTES)) {
    *out = integer((int64_t)a.u.slice_val.len);
  } else if (is(op, "string_reverse") && a.kind == FEMU_VAL_STRING) {
    femu_slice_t x = a.u.slice_val;
    uint8_t *buf = femu_arena_alloc(env->arena, x.len ? x.len : 1);
    if (!buf) return OOM;
    for (size_t i = 0; i < x.len;) {
      size_t begin = i;
      i = femu_text_next(x.ptr, x.len, i, true);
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

static Error geo_operand(const Env *env, const Json *expr, const Value *value, bool *missing) {
  bool point = value->kind == FEMU_VAL_GEOPOINT;
  bool valid = false;
  if (point) {
    const double degrees[] = {fabs(value->u.geopoint_val.latitude), fabs(value->u.geopoint_val.longitude)};
    uint64_t bits[2];
    _Static_assert(sizeof(bits) == sizeof(degrees) && DBL_MANT_DIG == 53, "binary64 coordinates");
    memcpy(bits, degrees, sizeof(bits));
    valid = femu_geo_point(bits[0], bits[1]);
  }
  uint32_t action = femu_geo_operand(*missing, femu_pipeline_get(expr, "fieldReferenceValue") != NULL, valid);
  if (action == 2U) return invalid(env, point ? "FS_GEO_QUERY: latitude or longitude out of range" :
                                                "FS_GEO_QUERY: geo_distance requires two geoPoint values");
  *missing = action == 1U;
  return FEMU_SVC_OK;
}

static Error distance_value(const Env *env, femu_slice_t op, const Json *args, Value a, bool absent, Value b, Value *out, bool *missing) {
  if (is(op, "geo_distance")) {
    TRY(geo_operand(env, at(args, 0), &a, &absent));
    TRY(geo_operand(env, at(args, 1), &b, missing));
    if (absent || *missing) { *missing = true; return FEMU_SVC_OK; }
    double y = a.u.geopoint_val.latitude, x = a.u.geopoint_val.longitude;
    double v = b.u.geopoint_val.latitude, u = b.u.geopoint_val.longitude;
    /* Mean WGS84 radius in meters. At a pole longitude is immaterial. */
    const double rad = 0.017453292519943295;
    double dy = sin((y - v) * rad / 2), dx = sin(remainder(x - u, 360.0) * rad / 2);
    double h = dy * dy;
    if (fabs(y) != 90 && fabs(v) != 90) h += cos(y * rad) * cos(v * rad) * dx * dx;
    *out = real(2 * 6371008.8 * asin(sqrt(fmin(1.0, h))));
    return FEMU_SVC_OK;
  }
  if (!a.u.vector_val.count || a.u.vector_val.count != b.u.vector_val.count) return UNSUPPORTED;
  const double *x = a.u.vector_val.dims, *y = b.u.vector_val.dims;
  size_t count = a.u.vector_val.count;
  double result;
  if (!(is(op, "dot_product") ? femu_vector_dot(x, y, count, &result)
        : is(op, "euclidean_distance") ? femu_vector_euclidean(x, y, count, &result)
                                       : femu_vector_pipeline_cosine(x, y, count, &result))) return UNSUPPORTED;
  *out = real(result);
  return FEMU_SVC_OK;
}

static Error binary_value(const Env *env, femu_slice_t op, const Json *args, Value a, bool absent, Value b, Value *out, bool *missing) {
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
    *out = boolean(y.len && y.len < x.len && x.ptr[y.len] == '/' && femu_text_match(x.ptr, x.len, 0, y.ptr, y.len));
    return FEMU_SVC_OK;
  }
  if (is(op, "replace_document_id") && a.kind == FEMU_VAL_REFERENCE && b.kind == FEMU_VAL_STRING) {
    femu_slice_t path = a.u.slice_val, id = b.u.slice_val;
    size_t prefix = femu_pipeline_last_segment(path.ptr, path.len);
    if (!prefix || !femu_binary_id(id.ptr, id.len)) return UNSUPPORTED;
    if (!femu_pipeline_rows_fit(prefix, id.len, SIZE_MAX)) return OOM;
    uint8_t *buf = femu_arena_alloc(env->arena, prefix + id.len);
    if (!buf) return OOM;
    memcpy(buf, path.ptr, prefix);
    memcpy(buf + prefix, id.ptr, id.len);
    *out = a;
    out->u.slice_val = femu_slice_from_bytes(buf, prefix + id.len);
    return FEMU_SVC_OK;
  }
  if (env->strict && numeric(a) && numeric(b)) {
    uint32_t fault = femu_binary_mixed(is(op, "round"), is(op, "divide"), is(op, "mod"), a.kind == FEMU_VAL_INT64,
                                       b.kind == FEMU_VAL_INT64, b.kind == FEMU_VAL_INT64 && b.u.int64_val >= 0);
    if (fault == 1U) return refusal(env, "round", "an integer and places of zero or more");
    if (fault == 2U) return refusal(env, "divide", "an integer by a double");
    if (fault == 3U) return refusal(env, "mod", "an integer and a double");
  }
  if (is(op, "round") && numeric(a) && b.kind == FEMU_VAL_INT64)
    return round_to(env, a, b.u.int64_val, out);
  if (is(op, "trunc") && b.kind == FEMU_VAL_INT64 && b.u.int64_val)
    return refusal(env, "trunc", "nonzero decimal precision is unobserved");
  if (is(op, "trunc") && numeric(a) && b.kind == FEMU_VAL_INT64 && !b.u.int64_val) {
    *out = a.kind == FEMU_VAL_INT64 ? a : real(trunc(number(a)));
    return FEMU_SVC_OK;
  }
  if ((is(op, "minimum_n") || is(op, "maximum_n")) && a.kind == FEMU_VAL_ARRAY && b.kind == FEMU_VAL_INT64) {
    if (b.u.int64_val < 0)
      return refusal(env, is(op, "maximum_n") ? "maximum_n" : "minimum_n", "negative count refusal is unobserved");
    return extrema(env, a, b.u.int64_val, is(op, "maximum_n"), out);
  }
  if (is(op, "geo_distance") || ((is(op, "dot_product") || is(op, "euclidean_distance") || is(op, "cosine_distance")) &&
      a.kind == FEMU_VAL_VECTOR && b.kind == FEMU_VAL_VECTOR))
    return distance_value(env, op, args, a, absent, b, out, missing);
  if (is(op, "equal") || is(op, "not_equal") || is(op, "less_than") || is(op, "less_than_or_equal") ||
      is(op, "greater_than") || is(op, "greater_than_or_equal")) {
    bool unordered = absent != *missing || !comparable(numeric(a), numeric(b), a.kind == FEMU_VAL_DOUBLE && isnan(a.u.double_val),
                                                       b.kind == FEMU_VAL_DOUBLE && isnan(b.u.double_val), a.kind == b.kind);
    *missing = false;
    if (unordered) {
      *out = boolean(is(op, "not_equal"));
      return FEMU_SVC_OK;
    }
    int c;
    TRY(compare(env, &a, &b, &c));
    *out = boolean(femu_binary_compare(c, is(op, "equal"), is(op, "not_equal"), is(op, "less_than"),
                                       is(op, "less_than_or_equal"), is(op, "greater_than")));
  } else if (is(op, "array_contains") && *missing) {
    *missing = false;
    *out = boolean(false);
  } else if (absent || *missing) {
    *missing = !is(op, "map_get");
  } else if (is(op, "add") || is(op, "subtract") || is(op, "multiply") || is(op, "divide") || is(op, "mod")) {
    /* Only two integers fail. */
    if (numeric(a) && numeric(b) && arithmetic(op, a, b, out) != FEMU_SVC_OK)
      return invalid(env, is(op, "divide") ? "divide(...) requires a non-zero right operand" :
                          is(op, "mod") ? "mod(...) requires a non-zero divisor" :
                          is(op, "add") ? "add(...) int64 overflow" :
                          is(op, "subtract") ? "subtract(...) int64 overflow" : "multiply(...) overflow error");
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
  } else if (is(op, "pow") && numeric(a) && numeric(b)) {
    if (env->strict && !(isfinite(number(a)) && isfinite(number(b)))) return refusal(env, "pow", "a number that is not finite");
    if (number(a) < 0 && isfinite(number(b)) && trunc(number(b)) != number(b))
      return invalid(env, "pow(...) the base cannot be negative when the exponent is not an integer.");
    *out = real(pow(number(a), number(b)));
  } else if (is(op, "log") && numeric(a) && numeric(b)) {
    return logarithm_of_base(env, number(a), number(b), out);
  } else if ((is(op, "array_get") || is(op, "offset")) && a.kind == FEMU_VAL_ARRAY && b.kind == FEMU_VAL_INT64) {
    size_t i = (size_t)femu_binary_index(b.u.int64_val, a.u.array_val.count, false);
    if (i == a.u.array_val.count) *missing = true;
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
      *out = boolean(!y.len || (y.len <= x.len && femu_text_match(x.ptr, x.len, is(op, "starts_with") ? 0 : x.len - y.len, y.ptr, y.len)));
    } else if (is(op, "string_contains") || is(op, "string_index_of")) {
      int64_t index = y.len ? -1 : 0, chars = 0;
      for (size_t i = 0; y.len && y.len <= x.len - i; ++i) {
        if (femu_text_match(x.ptr, x.len, i, y.ptr, y.len)) { index = chars; break; }
        if ((x.ptr[i] & 192U) != 128U) ++chars;
      }
      *out = is(op, "string_contains") ? boolean(index >= 0) : integer(index);
    } else if (is(op, "like")) {
      size_t capacity = femu_binary_pattern(y.len, SIZE_MAX);
      if (!capacity) return OOM;
      uint8_t *pattern = femu_arena_alloc(env->arena, capacity);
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
      return regex_result(env, op, x, femu_slice_from_bytes(pattern, used), out);
    } else if (is(op, "regex_contains") || is(op, "regex_match") || is(op, "regex_find") || is(op, "regex_find_all")) {
      return regex_result(env, op, x, y, out);
    } else return UNSUPPORTED;
  } else return UNSUPPORTED;
  return FEMU_SVC_OK;
}

/* Missing is separate from explicit null, including inside lazy conditional branches. */
/* A single Value tag rules out the other variants without a schema lookup. */
static const Json *operand_member(const Json *expr, const char *key, const char *alias) {
  if (expr->kind != FEMU_JSON_OBJECT || expr->u.object_val.count != 1) return femu_pipeline_get(expr, key);
  const femu_json_member_t *member = expr->u.object_val.members;
  return femu_eval_member(member->value->kind == FEMU_JSON_NULL, is(member->key, key), is(member->key, alias)) ? member->value : NULL;
}

static Error transform(const Env *env, const Json *stages, Row **rows, size_t *n, unsigned depth);
static Error eval(const Env *env, const Row *row, const Json *expr, unsigned depth, Value *out, bool *missing);

static Error eval_logic(const Env *env, const Row *row, femu_slice_t op, const Json *args, unsigned depth, Value *out) {
  bool conjunction = is(op, "and"), exclusive = is(op, "xor");
  const char *name = conjunction ? "and" : exclusive ? "xor" : is(op, "nor") ? "nor" : "or";
  bool unknown = false, parity = false, decided = false;
  femu_val_kind_t wrong = FEMU_VAL_NULL;
  Error failure = FEMU_SVC_OK;
  Env inner = *env;
  const char *ignored_detail = NULL;
  femu_slice_t ignored_type = {0};
  /* Nested errors precede the left-to-right Boolean type check. Strict mode also needs any deciding operand. */
  for (size_t i = 0; i < length(args); ++i) {
    Value value;
    bool absent;
    Error rc = eval(&inner, row, at(args, i), depth + 1, &value, &absent);
    if (rc != FEMU_SVC_OK) {
      uint32_t action = femu_logic_error(rc == OOM || rc == FEMU_SVC_ERR_RESOURCE_EXHAUSTED, rc == FEMU_SVC_ERR_PERMISSION_DENIED, env->strict, exclusive, failure != FEMU_SVC_OK);
      if (action == 1U) return rc;
      if (action == 2U) failure = rc;
      inner.detail = &ignored_detail;
      inner.wrong_type = &ignored_type;
      continue;
    }
    bool valid = value.kind == FEMU_VAL_BOOL;
    uint32_t action = femu_logic_operand(absent || value.kind == FEMU_VAL_NULL, valid, valid && value.u.bool_val,
                                         decided, wrong != FEMU_VAL_NULL, conjunction, exclusive);
    if (action == 1U) unknown = true;
    else if (action == 2U) wrong = value.kind;
    else if (action == 3U) parity = !parity;
    else if (action == 4U) decided = true;
  }
  uint32_t result = femu_logic_finish(failure != FEMU_SVC_OK, decided, wrong != FEMU_VAL_NULL, unknown);
  if (result == 1U) return failure;
  if (result == 2U) {
    if (env->wrong_type) *env->wrong_type = (femu_slice_t){0};
    return refusal(env, name, "an operand that fails beside one that decides the call");
  }
  if (result == 3U) return femu_pipeline_wrong_type(env, name, "Boolean", wrong);
  if (result != 5U) *out = boolean(femu_logic_result(decided, is(op, "or"), exclusive, parity, conjunction, is(op, "nor")));
  return FEMU_SVC_OK;
}

static Error eval_reference(const Env *env, const Row *row, const Json *variable, const Json *field, Value *out, bool *missing) {
  if (variable) {
    femu_slice_t name = variable->kind == FEMU_JSON_STRING ? variable->u.str_val : (femu_slice_t){0};
    for (const Binding *binding = env->binding; binding; binding = binding->outer) {
      if (femu_slice_eq(name, binding->name)) { *out = binding->value; return FEMU_SVC_OK; }
    }
    for (const Binding *binding = row->pipeline_vars; binding; binding = binding->outer) {
      if (femu_slice_eq(name, binding->name)) { *out = binding->value; return FEMU_SVC_OK; }
    }
    *missing = true;
    return FEMU_SVC_OK;
  }
  femu_slice_t path = field && field->kind == FEMU_JSON_STRING ? field->u.str_val : (femu_slice_t){0};
  if (path.len) {
    if (femu_alias_name_kind(path.ptr, path.len) && row->name.len) {
      *out = (Value){.kind = FEMU_VAL_REFERENCE, .u.slice_val = row->name};
      return FEMU_SVC_OK;
    }
    if (row->name.len && !row->omit_timestamps && (is(path, "__create_time__") || is(path, "__update_time__"))) {
      *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = is(path, "__create_time__") ? row->create_time : row->update_time};
      return FEMU_SVC_OK;
    }
    const Value *v = env->lookup(&row->fields_map, path);
    if (v) *out = *v;
    else *missing = true;
    return FEMU_SVC_OK;
  }
  return INVALID;
}

static Error eval_scalar(const Env *env, const Row *row, const Json *args, bool array, Value *out) {
  if (!env->allow_subquery) return FEMU_SVC_ERR_PERMISSION_DENIED;
  const Json *steps = femu_pipeline_get(femu_pipeline_get(at(args, 0), "pipelineValue"), "stages");
  femu_scalar_plan_t *plan = env->scalars;
  while (plan && plan->stages != steps) plan = plan->next;
  if (!plan || !env->scan || !env->scalar_remaining) return INVALID;
  if (!*env->scalar_remaining) return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  if (!plan->scanned) {
    TRY(env->scan(env->source, at(steps, 0), &plan->source, &plan->count));
    plan->scanned = true;
  }
  size_t count = plan->count;
  if (!femu_group_scalar_fits(*env->scalar_remaining, count)) return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  *env->scalar_remaining -= count + 1U;
  if (count && !plan->work) {
    plan->work = femu_arena_calloc(env->arena, count, sizeof(Row));
    if (!plan->work) return OOM;
  }
  Row *results = plan->work;
  if (count) memcpy(results, plan->source, count * sizeof(Row));
  /* Callback bindings stay in the environment and precede the outer row's let bindings. */
  for (size_t i = 0; i < count; ++i) results[i].pipeline_vars = row->pipeline_vars;
  Env nested = *env;
  nested.allow_subquery = false;
  const struct fs_pipeline_order *cursor = plan->orders;
  nested.sort_cursor = &cursor;
  TRY(transform(&nested, steps, &results, &count, 1));
  if (array) {
    Value *items = count ? femu_arena_calloc(env->arena, count, sizeof(*items)) : NULL;
#ifdef FEMU_TEST_ALLOC_COUNTERS
    extern bool (*const femu_pipeline_test_allocation)(unsigned);
    if (count && femu_pipeline_test_allocation(20)) items = NULL;
#endif
    if (count && !items) return OOM;
    const Json *last = at(steps, length(steps) - 1U);
    const Json *fields = aliases(at(femu_pipeline_get(last, "args"), 0));
    bool unwrap = femu_array_unwrap(fields->u.object_val.count);
    for (size_t i = 0; i < count; ++i) {
      const Row *r = &results[i];
      if (!unwrap) {
        items[i] = r->fields_map;
        if (r->name.len) {
          Value ref = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = r->name};
          if (!femu_pipeline_set_key(&items[i], femu_slice_from_cstr("__name__"), &ref, env->arena)) return OOM;
        }
      }
      else if (r->name.len) items[i] = (Value){.kind = FEMU_VAL_REFERENCE, .u.slice_val = r->name};
      else {
        const Value *value = env->lookup(&r->fields_map, fields->u.object_val.members[0].key);
        items[i] = value ? *value : (Value){.kind = FEMU_VAL_NULL};
      }
    }
    out->kind = FEMU_VAL_ARRAY;
    out->u.array_val.items = items;
    out->u.array_val.count = count;
    return FEMU_SVC_OK;
  }
  if (count > 1) return invalid(env, "Subpipeline returned multiple results.");
  if (count && results->fields_map.u.map_val.count) *out = *results->fields_map.u.map_val.entries[0].value;
  else if (count && results->name.len) *out = (Value){.kind = FEMU_VAL_REFERENCE, .u.slice_val = results->name};
  else out->kind = FEMU_VAL_NULL;
  return FEMU_SVC_OK;
}

static Error eval(const Env *env, const Row *row, const Json *expr, unsigned depth, Value *out, bool *missing) {
  *missing = false;
  *out = (Value){0};
  if (!expr || depth > 32) return INVALID;
  const Json *variable = operand_member(expr, "variableReferenceValue", "variable_reference_value");
  const Json *field = operand_member(expr, "fieldReferenceValue", "field_reference_value");
  if (variable || field) return eval_reference(env, row, variable, field, out, missing);
  const Json *fn = operand_member(expr, "functionValue", "function_value");
  if (!fn) {
    bool oom = false;
    if (env->literal(expr, env->arena, out, &oom)) return FEMU_SVC_OK;
    return oom ? OOM : INVALID;
  }
  const Json *args = femu_pipeline_get(fn, "args");
  femu_slice_t op = str(fn, "name");
  size_t n = length(args);
  bool array_query = is(op, "array") && n == 1U && femu_pipeline_get(at(args, 0), "pipelineValue");
  if (array_query || is(op, "scalar")) return eval_scalar(env, row, args, array_query, out);
  if (is(op, "score")) return invalid(env, "The 'score' function can only be used in the search(...) stage.");
  if (!n && is(op, "current_timestamp")) {
    *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = env->now};
    out->u.timestamp_val.nanos -= out->u.timestamp_val.nanos % 1000;
    return FEMU_SVC_OK;
  }
  if (!n && is(op, "current_document")) {
    *out = row->fields_map;
    if (row->name.len) {
      Value ref = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = row->name};
      Value created = {.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = row->create_time};
      Value updated = {.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = row->update_time};
      TRY(env->assign(out, femu_slice_from_cstr("__name__"), &ref, env->arena));
      TRY(env->assign(out, femu_slice_from_cstr("__create_time__"), &created, env->arena));
      TRY(env->assign(out, femu_slice_from_cstr("__update_time__"), &updated, env->arena));
    }
    return FEMU_SVC_OK;
  }
  if (!n && is(op, "rand")) { *out = real((double)(femu_fs_splitmix64(env->expression_rng) >> 11) * 0x1p-53); return FEMU_SVC_OK; }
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
      if (!map) continue;
      if (!(i % 2)) {
        uint32_t fault = femu_eval_map_key(gone, values[i].kind == FEMU_VAL_STRING, env->strict, values[i].kind == FEMU_VAL_INT64,
                                           values[i].kind == FEMU_VAL_BOOL);
        if (fault == 1U) return refusal(env, "map", "a key is absent");
        if (fault == 2U) return refusal(env, "map", "a key of this type");
        if (fault == 3U) return invalid_suffix(env, "map key must be of type STRING, given type is ",
            femu_slice_from_cstr(femu_pipeline_kind_name(values[i].kind)));
        continue;
      }
      if (gone) continue;
      entries[used++] = (femu_map_entry_t){values[i-1].u.slice_val, &values[i]};
    }
    if (used > 1) qsort(entries, used, sizeof(*entries), entry_order);
    for (size_t i = 1; i < used; ++i) if (femu_slice_eq(entries[i-1].key, entries[i].key))
      return invalid_suffix(env, "map(...) constructor given duplicate key: ", entries[i].key);
    *out = map ? (Value){.kind = FEMU_VAL_MAP, .u.map_val = {entries, used}} :
                 (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {values, n}};
    return FEMU_SVC_OK;
  }
  if (!n) return UNSUPPORTED;
  if (env->strict && is(op, "array_index_of") && n == 3 &&
      (femu_pipeline_get(at(args, 2), "fieldReferenceValue") || femu_pipeline_get(at(args, 2), "functionValue") || femu_pipeline_get(at(args, 2), "variableReferenceValue")))
    return refusal(env, "array_index_of", "a nonliteral direction is unobserved");
  Value a, b = {0};
  bool absent;
  if ((is(op, "is_error") && n == 1) || (is(op, "if_error") && n == 2)) {
    Env inner = *env;
    const char *caught = NULL;
    inner.detail = &caught;
    femu_slice_t ignored = {0};
    inner.wrong_type = &ignored;
    Error rc = eval(&inner, row, at(args, 0), depth + 1, &a, &absent);
    if (rc != FEMU_SVC_OK && rc != INVALID) {
      if (caught && env->detail) *env->detail = caught;
      return rc;
    }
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
      if (a.kind != FEMU_VAL_BOOL) return refusal(env, "switch_on", "unrecorded control condition or default");
      if (a.u.bool_val) return eval(env, row, at(args, i + 1), depth + 1, out, missing);
    }
    return n % 2 ? eval(env, row, at(args, n - 1), depth + 1, out, missing) : refusal(env, "switch_on", "unrecorded control condition or default");
  }
  if (n >= 2 && (is(op, "and") || is(op, "or") || is(op, "xor") || is(op, "nor")))
    return eval_logic(env, row, op, args, depth, out);
  TRY(eval(env, row, at(args, 0), depth + 1, &a, &absent));
  if (n == 1 && (absent || a.kind == FEMU_VAL_NULL) && (is(op, "length") || is(op, "reverse") || is(op, "vector_length"))) {
    out->kind = FEMU_VAL_NULL;
    return FEMU_SVC_OK;
  }
  const Signature *sig = signature(op);
  bool variadic = is(op, "map_set") || is(op, "concat") || is(op, "array_concat") || is(op, "string_concat") || is(op, "map_merge") || is(op, "map_remove");
  Value checked[3] = {a};
  bool absences[3] = {absent};
  bool done = false;
  size_t width = femu_policy_width(sig != NULL, variadic, n, sig ? sig->policy : SCALAR);
  if (width) {
    for (size_t i = 1; i < width; ++i) {
      bool gone;
      TRY(eval(env, row, at(args, i), depth + 1, &checked[i], &gone));
      absences[i] = gone;
      if (i == 1) *missing = gone;
    }
    TRY(check_arguments(env, sig, checked, absences, width, &done));
    if (done) { *missing = false; return FEMU_SVC_OK; }
  }
  if (is(op, "minimum") || is(op, "maximum") || is(op, "sum")) {
    bool sum = is(op, "sum"), maximum = is(op, "maximum");
    const char *name = sum ? "sum" : maximum ? "maximum" : "minimum";
    if ((n == 1 && a.kind != FEMU_VAL_ARRAY) || (sum && n != 1)) return UNSUPPORTED;
    size_t count = n == 1 ? a.u.array_val.count : n;
    for (size_t i = 0; i < count; ++i) {
      Value item = a;
      if (n == 1) item = a.u.array_val.items[i];
      else if (i) TRY(eval(env, row, at(args, i), depth + 1, &item, &absent));
      if (item.kind == FEMU_VAL_NULL || (sum && !numeric(item))) continue;
      if (!numeric(item) || !isfinite(number(item))) return refusal(env, name, "unrecorded input values");
      if (out->kind == FEMU_VAL_NULL) *out = item;
      else if (sum) {
        if (arithmetic(femu_slice_from_cstr("add"), *out, item, out) != FEMU_SVC_OK) return refusal(env, name, "integer overflow");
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
    const char *callback = filter ? "array_filter" : "array_transform";
    if (!femu_eval_callback(a.kind == FEMU_VAL_ARRAY, filter, n)) return refusal(env, callback, "array callback input is unobserved");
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
      if (gone || (filter && result.kind != FEMU_VAL_BOOL && result.kind != FEMU_VAL_NULL)) return refusal(env, callback, "array callback input is unobserved");
      if (!filter) items[used++] = result;
      else if (result.kind == FEMU_VAL_BOOL && result.u.bool_val) items[used++] = element.value;
    }
    *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, used}};
    return FEMU_SVC_OK;
  }
  if ((n == 1 || n == 2) && (is(op, "trim") || is(op, "ltrim") || is(op, "rtrim"))) {
    if (n == 2) b = checked[1];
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
    for (size_t i = 0; i < count; ++i) items[i] = a.u.array_val.items[femu_list_rank(count, i, true)];
    *out = (Value){.kind = FEMU_VAL_ARRAY, .u.array_val = {items, count}};
    return FEMU_SVC_OK;
  }
  if (n == 1 && is(op, "reverse") && a.kind == FEMU_VAL_STRING) op = femu_slice_from_cstr("string_reverse");
  if (n == 1 && is(op, "reverse") && a.kind == FEMU_VAL_BYTES) {
    femu_slice_t x = a.u.slice_val;
    uint8_t *bytes = femu_arena_alloc(env->arena, x.len ? x.len : 1);
    if (!bytes) return OOM;
    for (size_t i = 0; i < x.len; ++i) bytes[i] = x.ptr[femu_list_rank(x.len, i, true)];
    *out = a;
    out->u.slice_val = femu_slice_from_bytes(bytes, x.len);
    return FEMU_SVC_OK;
  }
  if (n == 3 && is(op, "reference_slice") && a.kind == FEMU_VAL_REFERENCE) {
    Value len;
    b = checked[1];
    len = checked[2];
    femu_slice_t path = a.u.slice_val;
    size_t slashes = 0;
    for (size_t i = 0; i <= path.len; ++i) {
      if (i != path.len && path.ptr[i] != '/') continue;
      if (femu_eval_reference(slashes, (uint64_t)len.u.int64_val)) {
        *out = a;
        out->u.slice_val.len = i;
        return FEMU_SVC_OK;
      }
      ++slashes;
    }
    return refusal(env, "reference_slice", "unrecorded argument shape");
  }

  if (is(op, "conditional") && n == 3) {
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
    if (sig) {
      TRY(check_arguments(env, sig, values, absences, n, &done));
      if (done) { *missing = sig->policy == SET_MAP && a.kind == FEMU_VAL_NULL; return FEMU_SVC_OK; }
    }
    if (map_edit) return edit_map(env, op, values, absences, n, out);
    return concatenate(env, values, n, out);
  }
  if ((n == 2 || n == 3) && is(op, "join") && a.kind == FEMU_VAL_ARRAY) {
    Value replacement = checked[2];
    b = checked[1];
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
    b = checked[1];
    TRY(int_argument(env, sig->name, b));
    if (b.kind != FEMU_VAL_INT64) return INVALID;
    size_t count = a.u.array_val.count;
    size_t begin = 0;
    int64_t take = INT64_MAX;
    if (is(op, "array_slice")) {
      begin = (size_t)femu_binary_index(b.u.int64_val, count, true);
      if (n == 3) {
        Value len;
        len = checked[2];
        TRY(int_argument(env, sig->name, len));
        if (len.kind != FEMU_VAL_INT64) return INVALID;
        take = len.u.int64_val;
      }
    } else {
      take = b.u.int64_val;
      if (take >= 0 && is(op, "array_last_n")) begin = count - (size_t)femu_pipeline_boundary(0, count, (uint64_t)take);
    }
    uint32_t fault = femu_eval_take(take, is(op, "array_first_n"), is(op, "array_last_n"));
    if (fault == 1U) return invalid(env, "The function `array_first_n(...)` requires non-negative count.");
    if (fault == 2U) return invalid(env, "The function `array_last_n(...)` requires non-negative count.");
    if (fault == 3U) return refusal(env, "array_slice", "negative length error text is unobserved");
    size_t end = (size_t)femu_pipeline_boundary(begin, count, (uint64_t)take);
    *out = a;
    if (begin) out->u.array_val.items += begin;
    out->u.array_val.count = end - begin;
    return FEMU_SVC_OK;
  }
  if ((n == 2 && is(op, "array_index_of_all")) || (n == 3 && is(op, "array_index_of"))) {
    if (a.kind != FEMU_VAL_ARRAY) return INVALID;
    b = checked[1];
    femu_slice_t direction = checked[2].u.slice_val;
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
    if (n == 2) b = checked[1];
    if (a.kind != b.kind) return INVALID;
    return split_text(env, a, b.u.slice_val, out);
  }
  if (n == 3 && (is(op, "string_replace_one") || is(op, "string_replace_all"))) {
    Value replacement;
    b = checked[1];
    replacement = checked[2];
    return replace_text(env, a.u.slice_val, b.u.slice_val, replacement.u.slice_val, is(op, "string_replace_all"), out);
  }
  if (n == 2 && is(op, "string_repeat") && a.kind == FEMU_VAL_STRING) {
    b = checked[1];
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
    b = checked[1];
    if (n == 3) c = checked[2];
    *missing = false;
    if (a.kind == FEMU_VAL_NULL || b.kind == FEMU_VAL_NULL || c.kind == FEMU_VAL_NULL) return FEMU_SVC_OK;
    if (is(op, "timestamp_add") || is(op, "timestamp_subtract")) TRY(int_argument(env, sig->name, c));
    if (shift) return time_math(env, op, a, b, c, out);
    if (a.kind != FEMU_VAL_TIMESTAMP || b.kind != FEMU_VAL_STRING || c.kind != FEMU_VAL_STRING) return INVALID;
    return calendar(env, is(op, "timestamp_extract"), a.u.timestamp_val, b.u.slice_val, c.u.slice_val, out);
  }
  if (is(op, "substring") && (n == 2 || n == 3) && (a.kind == FEMU_VAL_STRING || a.kind == FEMU_VAL_BYTES)) {
    Value len = integer(INT64_MAX);
    b = checked[1];
    if (n == 3) len = checked[2];
    TRY(int_argument(env, sig->name, b));
    TRY(int_argument(env, sig->name, len));
    if (b.kind != FEMU_VAL_INT64 || len.kind != FEMU_VAL_INT64) return INVALID;
    if (len.u.int64_val < 0) return invalid(env, "substring(...) length must be non-negative");
    femu_slice_t x = a.u.slice_val;
    int64_t pos = b.u.int64_val;
    if (pos < 0) for (size_t i = 0; i < x.len; ++i)
      if (a.kind == FEMU_VAL_BYTES || (x.ptr[i] & 192U) != 128U) ++pos;
    if (pos < 0 && env->strict) return refusal(env, "substring", "a negative position before the start");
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
      TRY(int_argument(env, sig->name, a));
    return unary_value(env, op, a, out, missing);
  }
  else if (n == 2) {
    if (sig) b = checked[1];
    else TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
    if (is(op, "round") || (a.kind == FEMU_VAL_ARRAY && (is(op, "maximum_n") || is(op, "minimum_n"))))
      TRY(int_argument(env, sig->name, b));
    return binary_value(env, op, args, a, absent, b, out, missing);
  } else return UNSUPPORTED;
  return FEMU_SVC_OK;
}

/* A scalar call anywhere in the tree makes the outer call a per-row operation.
 * A field or binding also prevents preflight, even in a branch that will not run. */
static bool constant_operand(const Json *expr, unsigned depth) {
  if (depth > 32 || femu_pipeline_get(expr, "pipelineValue") || femu_pipeline_get(expr, "fieldReferenceValue") || femu_pipeline_get(expr, "variableReferenceValue")) return false;
  const Json *fn = femu_pipeline_get(expr, "functionValue");
  if (!fn) return true;
  femu_slice_t op = str(fn, "name");
  if (is(op, "scalar") || is(op, "current_document") || is(op, "current_timestamp") || is(op, "rand") || is(op, "autogen_document_id") ||
      is(op, "array_filter") || is(op, "array_transform")) return false;
  const Signature *sig = signature(op);
  if (sig && !femu_policy_constant(sig->policy)) return false;
  const Json *args = femu_pipeline_get(fn, "args");
  for (size_t i = 0; i < length(args); ++i)
    if (!constant_operand(at(args, i), depth + 1)) return false;
  return true;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
bool (*const femu_test_constant_operand)(const Json *, unsigned) = constant_operand;
#endif

Error femu_pipeline_constant_error(const Env *env, const Json *expr) {
  if (!constant_operand(expr, 0)) return FEMU_SVC_OK;
  Row empty = {0};
  Value value;
  bool missing;
  Error rc = eval(env, &empty, expr, 0, &value, &missing);
  bool detail = rc != OOM && *env->detail;
  femu_slice_t name = detail ? *env->wrong_type : (femu_slice_t){0};
  bool suppressed = rc == INVALID && detail && (is(name, "and") || is(name, "or") || is(name, "nor") || is(name, "xor") ||
                                                is(name, "array_contains") || is(name, "eq_any"));
  uint32_t action = femu_eval_constant(rc == OOM, detail, rc == INVALID, suppressed);
  if (action == 1U) return rc;
  if (action == 2U) return FEMU_SVC_OK;
  if (action == 3U) {
    *env->wrong_type = (femu_slice_t){0};
    *env->detail = NULL;
    return FEMU_SVC_OK;
  }
  return rc;
}

static bool identity_name(const femu_json_member_t *item) {
  if (!femu_alias_name_kind(item->key.ptr, item->key.len)) return false;
  femu_slice_t path = str(item->value, "fieldReferenceValue");
  return femu_alias_name_kind(path.ptr, path.len) != 0U;
}

/* `group` is the stage whose groups the fields make, or NULL. */
static Error project(const Env *env, const Row *row, const Json *fields, const char *group, bool select, Value *map) {
  if (!femu_group_projection(fields != NULL, fields ? fields->u.object_val.count : 0U)) return INVALID;
  for (size_t j = 0; j < fields->u.object_val.count; ++j) {
    const femu_json_member_t *item = &fields->u.object_val.members[j];
    /* A selected or added document name stays the name of the row. */
    if (!group && identity_name(item)) continue;
    Value v;
    bool absent;
    Error rc = eval(env, row, item->value, 0, &v, &absent);
    if (group && env->strict && rc == INVALID)
      return refusal(env, group, "a refusal inside this stage's expression");
    if (rc == UNSUPPORTED && env->detail && !*env->detail && femu_pipeline_get(item->value, "functionValue")) {
      femu_slice_t op = str(femu_pipeline_get(item->value, "functionValue"), "name");
      return femu_pipeline_unknown_function(env, op);
    }
    if (rc != FEMU_SVC_OK) return rc;
    uint32_t action = femu_group_assign(absent, select, group != NULL);
    if (action == 1U) TRY(femu_pipeline_select_missing(map, item->key, env->arena));
    else TRY(env->assign(map, item->key, action == 2U ? NULL : &v, env->arena));
  }
  return FEMU_SVC_OK;
}

/* Both the destination and every assignment see the same input row. */
Error femu_pipeline_write_row(const Env *env, const Row *row, const Json *id, const Json *fields,
                              femu_slice_t *key, Value *map) {
  if (id) {
    Value value = {0};
    bool missing = false;
    TRY(eval(env, row, id, 0, &value, &missing));
    if (!femu_dml_id_type(missing, value.kind == FEMU_VAL_STRING)) return INVALID;
    *key = value.u.slice_val;
  }
  *map = row->fields_map;
  if (fields && fields->u.object_val.count) return project(env, row, fields, NULL, false, map);
  return FEMU_SVC_OK;
}

typedef struct {
  femu_slice_t key;
  size_t first, last, next;
} Group;

/* Chain row indices per group so first/last follow the input order. */
static Error reduce(const Env *env, const Row *rows, const size_t *next, size_t first,
                    const Json *acc, Value *result) {
  const Json *fn = femu_pipeline_get(acc, "functionValue"), *args = femu_pipeline_get(fn, "args");
  femu_slice_t name = str(fn, "name");
  bool count = is(name, "count"), average = is(name, "average"), sum = is(name, "sum");
  bool low = is(name, "minimum"), high = is(name, "maximum"), predicate = is(name, "count_if");
  bool unique = is(name, "count_distinct") || is(name, "array_agg_distinct");
  bool array = is(name, "array_agg") || is(name, "array_agg_distinct");
  bool supported = unique || array || count || average || sum || low || high || predicate || is(name, "first") || is(name, "last");
  uint32_t arity = femu_group_arity(length(args), supported, count);
  if (arity) return arity == 1U ? UNSUPPORTED : INVALID;
  size_t capacity = 0, used = 0;
  if (unique || array) for (size_t i = first; i != SIZE_MAX; i = next[i]) ++capacity;
  Value *items = capacity ? femu_arena_calloc(env->arena, capacity, sizeof(*items)) : NULL;
  if (capacity && !items) return OOM;
  size_t hcap = 0;
  size_t *htab = NULL;
  femu_slice_t *keys = NULL;
  if (unique && capacity) {
    hcap = femu_bucket_capacity(capacity, SIZE_MAX / sizeof(*htab));
    if (!hcap) return OOM;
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
    if (length(args)) {
      if (sum && env->recorded_array_sum) {
        const Json *inner = femu_pipeline_get(at(args, 0), "functionValue");
        const Json *input = at(femu_pipeline_get(inner, "args"), 0);
        if (input && is(str(inner, "name"), "sum") && femu_pipeline_get(input, "fieldReferenceValue")) {
          const Value *field = env->lookup(&rows[i].fields_map, str(input, "fieldReferenceValue"));
          if (field && field->kind == FEMU_VAL_INT64)
            return femu_pipeline_wrong_type(env, "array_sum", "Array", field->kind);
        }
      }
      Error rc = eval(env, &rows[i], at(args, 0), 0, &v, &missing);
      if (env->strict && rc == INVALID) return refusal(env, "aggregate", "a refusal inside this stage's expression");
      if (rc != FEMU_SVC_OK) return rc;
    }
    if (is(name, "first") || is(name, "last")) {
      *result = v;
      if (is(name, "first")) break;
      continue;
    }
    if (unique || array) {
      uint32_t action = femu_group_unique(array, missing, v.kind == FEMU_VAL_NULL, used);
      if (action == 1U) continue;
      if (unique) {
        femu_slice_t k = {0};
        TRY(femu_pipeline_value_key(env, &v, &k));
        uint64_t hash = UINT64_C(0xcbf29ce484222325);
        for (size_t b = 0; b < k.len; ++b) hash = (hash ^ k.ptr[b]) * UINT64_C(0x100000001b3);
        size_t mask = hcap - 1U;
        size_t slot = (size_t)hash & mask;
        bool dup = false;
        while (htab[slot] != SIZE_MAX) {
          if (femu_compare_order_keys(keys[htab[slot]], k) == 0) { dup = true; break; }
          slot = femu_bucket_next(slot, hcap);
        }
        if (dup) continue;
        if (action == 2U) return UNSUPPORTED;
        keys[used] = k;
        htab[slot] = used;
        items[used++] = v;
        continue;
      }
      if (action == 2U) return UNSUPPORTED;
      items[used++] = v;
      continue;
    }
    if (!femu_group_item(missing, v.kind == FEMU_VAL_NULL, predicate, v.kind == FEMU_VAL_BOOL && v.u.bool_val, sum || average, numeric(v))) continue;
    if (sum || average) {
      if (seen) {
        if (arithmetic(femu_slice_from_cstr("add"), *result, v, result) != FEMU_SVC_OK)
          return invalid(env, "Long overflow");
      } else *result = v;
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
  uint32_t initial = femu_group_initial(fields != NULL, acc != NULL, fields ? fields->u.object_val.count : 0U, *n);
  if (initial == 1U) return INVALID;
  size_t cap = *n ? *n : 1;
  Group *groups = femu_arena_calloc(env->arena, cap, sizeof(*groups));
  size_t *heads = femu_arena_calloc(env->arena, cap, sizeof(*heads));
  size_t *next = femu_arena_calloc(env->arena, cap, sizeof(*next));
  Row *out = femu_arena_calloc(env->arena, cap, sizeof(*out));
  if (!groups || !heads || !next || !out) return OOM;
  size_t used = 0;
  if (initial == 2U) {
    out[0].fields_map.kind = FEMU_VAL_MAP;
    groups[0].first = SIZE_MAX;
    used = 1;
  }
  for (size_t i = 0; i < *n; ++i) {
    Value map = {.kind = FEMU_VAL_MAP};
    TRY(project(env, &(*rows)[i], fields, acc ? "aggregate" : "distinct", false, &map));
    femu_slice_t k;
    TRY(femu_pipeline_value_key(env, &map, &k));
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
  femu_slice_t index = str(femu_pipeline_get(options, "index_field"), "fieldReferenceValue");
  if (femu_pipeline_get(at(args, 1), "stringValue")) return unobserved(env, "unnest alias type is unobserved");
  if (femu_pipeline_get(femu_pipeline_get(options, "index_field"), "stringValue")) return unobserved(env, "unnest index field type is unobserved");
  if (!alias.len || length(args) != 2) return INVALID;
  if (!*n) return FEMU_SVC_OK;
  Value *values = femu_arena_calloc(env->arena, *n, sizeof(*values));
  if (!values) return OOM;
  size_t total = 0;
  for (size_t i = 0; i < *n; ++i) {
    bool missing;
    TRY(eval(env, &(*rows)[i], at(args, 0), 0, &values[i], &missing));
    uint32_t action = femu_group_expand(values[i].kind == FEMU_VAL_ARRAY, index.len != 0U, missing);
    if (action == 1U) {
      Value null_index = {.kind = FEMU_VAL_NULL};
      TRY(env->assign(&(*rows)[i].fields_map, index, &null_index, env->arena));
      action = missing ? 2U : 3U;
    }
    if (action == 2U) TRY(env->assign(&(*rows)[i].fields_map, alias, NULL, env->arena));
    else if (action == 3U) TRY(env->assign(&(*rows)[i].fields_map, alias, values + i, env->arena));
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
  uint64_t count;
  if (!femu_sample_count(v.kind == FEMU_VAL_INT64, v.kind == FEMU_VAL_INT64 ? v.u.int64_val : 0, SIZE_MAX, &count)) return INVALID;
  *out = (size_t)count;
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
    if (femu_pipeline_get(value, kinds[i].key)) { actual = kinds[i].name; break; }
  _Static_assert(sizeof("Expected , but was .") == 21U && sizeof("Expected value to be numeric for size, but received  instead.") == 62U,
                 "The sample error formats must agree with femu_sample_message.");
  size_t size = femu_sample_message(expected != NULL, expected ? strlen(expected) : 0U, strlen(actual), 128U);
  if (!size) return OOM;
  char *message = femu_arena_alloc(env->arena, 128);
  if (!message) return OOM;
  if (expected) snprintf(message, size, "Expected %s, but was %s.", expected, actual);
  else snprintf(message, size, "Expected value to be numeric for size, but received %s instead.", actual);
  return invalid(env, message);
}

Error femu_pipeline_sample_args(const Env *env, const Json *args, Value *result) {
  if (length(args) != 2) return INVALID;
  const Json *arg = at(args, 0), *mode_arg = at(args, 1);
  if (!femu_pipeline_get(mode_arg, "stringValue")) return sample_type_error(env, mode_arg, "SampleMode to be STRING_VALUE");
  femu_slice_t mode = str(mode_arg, "stringValue");
  bool documents = is(mode, "documents");
  uint32_t type = femu_sample_type(documents, is(mode, "percent"), femu_pipeline_get(arg, "integerValue") != NULL,
                                   !documents && femu_pipeline_get(arg, "doubleValue"));
  if (type == 1U) return invalid_suffix(env, "Unsupported Sample Mode: ", mode);
  if (type == 2U) return sample_type_error(env, arg, documents ? "size to be INTEGER_VALUE" : NULL);
  Value size;
  TRY(literal(env, arg, &size));
  bool whole = size.kind == FEMU_VAL_INT64;
  uint32_t fault = femu_sample_value(documents, whole, whole && size.u.int64_val < 0, numeric(size),
                                     !documents && numeric(size) && femu_pipeline_percent_valid(number(size)));
  if (fault == 1U) return INVALID;
  if (fault == 2U) return invalid(env, "The 'size' parameter must be non-negative.");
  if (fault == 3U) return invalid(env, "The 'size' parameter must be between 0.0 and 1.0.");
  *result = size;
  return FEMU_SVC_OK;
}

static Error sample(const Env *env, const Json *args, Row *rows, size_t *n, size_t stage, uint64_t *seed, bool *started) {
  Value size;
  TRY(femu_pipeline_sample_args(env, args, &size));
  bool documents = is(str(at(args, 1), "stringValue"), "documents");
  if (!*started) {
    *seed = femu_sample_seed(env->daemon_seed, (*env->sample_requests)++, false);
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
    *n = (size_t)femu_pipeline_boundary(0, *n, (uint64_t)size.u.int64_val);
  } else if (number(size) < 1) {
    size_t kept = 0;
    double threshold = number(size) * 0x1p53;
    for (size_t i = 0; threshold && i < *n; ++i)
      if ((double)(femu_fs_splitmix64(&rng) >> 11) < threshold) rows[kept++] = rows[i];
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
  int32_t order = x->rank == y->rank ? 0 : x->rank < y->rank ? -1 : 1;
  return femu_pipeline_stable_order(order, false, x->ordinal, y->ordinal);
}

static bool has_direction(const Value *vector) {
  for (size_t i = 0; i < vector->u.vector_val.count; ++i) {
    if (vector->u.vector_val.dims[i] != 0) return true;
  }
  return false;
}

static Error nearest(const Env *env, const Json *args, const Json *options, Row *rows, size_t *n) {
  Value query;
  size_t limit;
  TRY(literal(env, at(args, 1), &query));
  if (query.kind != FEMU_VAL_VECTOR) return unobserved(env, "this nearest vector form is not observed locally");
  limit = *n;
  if (femu_pipeline_get(options, "limit")) TRY(amount(env, femu_pipeline_get(options, "limit"), &limit));
  const Json *distance = femu_pipeline_get(options, "distance_field");
  femu_slice_t alias = str(distance, "fieldReferenceValue");
  if (distance && !alias.len) return INVALID;
  femu_slice_t measure = str(at(args, 2), "stringValue");
  bool dot = is(measure, "dot_product"), cosine = is(measure, "cosine");
  uint32_t fault = femu_sample_measure(dot, cosine, is(measure, "euclidean"), length(args), query.kind == FEMU_VAL_VECTOR);
  if (fault) return fault == 1U ? UNSUPPORTED : INVALID;
  if (!*n) return FEMU_SVC_OK;
  Ranked *ranked = femu_arena_calloc(env->arena, *n, sizeof(*ranked));
  if (!ranked) return OOM;
  size_t used = 0;
  for (size_t i = 0; i < *n; ++i) {
    Value v;
    bool missing;
    TRY(eval(env, &rows[i], at(args, 0), 0, &v, &missing));
    bool vector = v.kind == FEMU_VAL_VECTOR;
    if (!femu_sample_candidate(vector, vector ? v.u.vector_val.count : 0U, query.u.vector_val.count)) continue;
    const double *x = v.u.vector_val.dims, *y = query.u.vector_val.dims;
    double d;
    bool defined = has_direction(&v) && has_direction(&query) &&
                   (dot ? femu_vector_dot(x, y, v.u.vector_val.count, &d)
                    : cosine ? femu_vector_pipeline_cosine(x, y, v.u.vector_val.count, &d)
                             : femu_vector_euclidean(x, y, v.u.vector_val.count, &d));
    if (!defined) {
      return unobserved(env, "find_nearest: non-finite or zero vector distance; this behavior is not observed locally");
    }
    ranked[used++] = (Ranked){rows[i], dot ? -d : d, i};
  }
  qsort(ranked, used, sizeof(*ranked), rank_cmp);
  *n = (size_t)femu_pipeline_boundary(0, used, limit);
  for (size_t i = 0; i < *n; ++i) {
    rows[i] = ranked[i].row;
    Value distance = real(dot ? -ranked[i].rank : ranked[i].rank);
    if (alias.len) TRY(env->assign(&rows[i].fields_map, alias, &distance, env->arena));
  }
  return FEMU_SVC_OK;
}

static bool index_scope(const Env *env, femu_slice_t name) {
  const femu_slice_t parts[] = {femu_slice_from_cstr("projects"), env->project, femu_slice_from_cstr("databases"),
                                env->database, femu_slice_from_cstr("collectionGroups"), env->collection,
                                femu_slice_from_cstr("indexes")};
  for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); ++i) {
    size_t n = parts[i].len;
    if (name.len <= n || name.ptr[n] != '/' || !femu_svc_prefix(name.ptr, name.len, parts[i].ptr, n)) return false;
    name.ptr += n + 1;
    name.len -= n + 1;
  }
  return name.len && femu_svc_find(name.ptr, 0U, name.len, '/') == name.len;
}

static const Json *search_fields(const Env *env, femu_slice_t geo_path) {
  if (!env->collection.len) return NULL; /* a source of no single collection */
  femu_slice_t canonical;
  if (geo_path.len && !femu_services_canonical_field_path(geo_path, env->arena, &canonical)) return NULL;
  for (size_t i = 0; i < length(env->indexes); ++i) {
    const Json *entry = at(env->indexes, i), *index = femu_pipeline_get(entry, "index");
    if (!index) index = entry;
    const Json *local = femu_pipeline_get(entry, "xFirebaseTestd");
    femu_slice_t state = str(local, "state");
    if (!state.len) state = str(index, "state");
    bool manual = !state.len && is(str(local, "buildPolicy"), "manual");
    femu_slice_t query_scope = str(index, "queryScope");
    if (!femu_query_index(state.len != 0, is(state, "READY"), manual, query_scope.len != 0, is(query_scope, "COLLECTION")) ||
        !index_scope(env, str(index, "name"))) continue;
    const Json *fields = femu_pipeline_get(index, "fields");
    for (size_t j = 0; j < length(fields); ++j) {
      const Json *field = at(fields, j);
      if (!femu_pipeline_get(femu_pipeline_get(field, "searchConfig"), geo_path.len ? "geoSpec" : "textSpec")) continue;
      femu_slice_t indexed;
      if (!geo_path.len || (femu_services_canonical_field_path(str(field, "fieldPath"), env->arena, &indexed) &&
                            femu_slice_eq(canonical, indexed))) return fields;
    }
  }
  return NULL;
}

typedef struct {
  femu_slice_t *words;
  size_t count;
} Tokens;

static Error tokenize(const Env *env, femu_slice_t input, bool query, Tokens *tokens) {
  *tokens = (Tokens){0};
  if (!input.len) return FEMU_SVC_OK;
  if (input.len >= INT32_MAX) return INVALID;
  fu_text t = {femu_arena_calloc(env->arena, input.len, sizeof(uint32_t)), 0};
  if (!t.s) return OOM;
  for (int32_t i = 0; i < (int32_t)input.len;) {
    int32_t cp = fu_next(input.ptr, &i, (int32_t)input.len);
    if (cp < 0) return INVALID;
    t.s[t.n++] = (uint32_t)cp;
  }
  /* Index text loses precomposed accents before folding. Query text keeps
   * the separate combining dot introduced by folding U+0130. */
  for (int pass = 0; pass < 3; ++pass) {
    if (!fu_map(env->arena, &t, pass == 1 ? FU_FOLD : FU_NFKC)) return OOM;
    if (pass == (query ? 1 : 0)) {
      for (size_t i = 0; i < t.n; ++i) {
        uint32_t m = FU_GET(fu_latin, t.s[i]);
        if (m) t.s[i] = fu_pool[m >> 5];
      }
    }
  }
  for (size_t i = 0; i < t.n; ++i) if (t.s[i] == ':') t.s[i] = ' ';
  tokens->words = femu_arena_calloc(env->arena, t.n, sizeof(femu_slice_t));
  if (!tokens->words) return OOM;
  fu_break_state state = {0};
  size_t start = 0;
  bool word = false;
  for (size_t i = 0; i <= t.n; ++i) {
    if (i == t.n || fu_break(&state, t, i)) {
      /* Split ideographs only after selecting a word, retaining any marks
       * following the ideograph as a separate token. */
      while (word && start < i) {
        size_t j = femu_lexical_ideograph(t.s, start, i);
        if (start < j) tokens->words[tokens->count++] = femu_slice_from_bytes((const uint8_t *)(t.s + start), (j - start) * sizeof(*t.s));
        if (j < i) tokens->words[tokens->count++] = femu_slice_from_bytes((const uint8_t *)(t.s + j), sizeof(*t.s));
        start = j < i ? j + 1 : i;
      }
      word = false;
      start = i;
    }
    if (i < t.n) word |= (fu_prop(t.s[i]) & (FU_Alphabetic | FU_Number)) != 0;
  }
  return FEMU_SVC_OK;
}

static bool score_call(const Json *value) {
  const Json *fn = femu_pipeline_get(value, "functionValue");
  return femu_query_score(is(str(fn, "name"), "score"), length(femu_pipeline_get(fn, "args")), !has_options(fn));
}

int femu_pipeline_name_cmp(femu_slice_t a, femu_slice_t b) {
  return femu_fs_path_order_bytes(a.ptr, a.len, b.ptr, b.len);
}

Error femu_pipeline_sort_value(const Env *env, const Row *row, const Json *expr, Value *out) {
  bool missing = false;
  Env sort = *env;
  sort.sorting = true;
  Error err = eval(&sort, row, expr, 0, out, &missing);
  if (err == INVALID && env->detail && *env->detail && !strncmp(*env->detail, "FS_GEO_QUERY:", 13)) return err;
  uint32_t action = femu_query_sort(err == INVALID, env->strict, err == FEMU_SVC_OK, missing);
  if (action == 1U)
    return unobserved(env, "sort: a refusal inside this stage's expression; this behavior is not observed locally");
  if (action == 2U) *out = (Value){.kind = FEMU_VAL_NULL};
  return err;
}

static int newest_first(const void *a, const void *b) {
  const Row *x = a, *y = b;
  int tie = x->create_time.seconds == y->create_time.seconds && x->create_time.nanos == y->create_time.nanos
                ? femu_pipeline_name_cmp(x->name, y->name) : 0;
  return femu_query_newest(x->create_time.seconds, y->create_time.seconds, x->create_time.nanos, y->create_time.nanos, tie);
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
  int32_t c;
  c = fu_next(text.ptr, &end, (int32_t)text.len);
  *next = (size_t)end;
  return ((fu_prop(c) & FU_White_Space) != 0);
}

static Error parse_search(const Env *env, femu_slice_t text, Query *query) {
  if (text.len > 8192) return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"query byte limit exceeded\")");
  const char *syntax = "FS_TEXT_QUERY: InvalidQuery(\"empty or unsupported query syntax\")";
  const char *bad_or = "FS_TEXT_QUERY: InvalidQuery(\"unsupported OR context\")";
  *query = (Query){.plain = true};
  size_t next, pos = 0;
  while (pos < text.len && space_at(text, pos, &next)) pos = next;
  if (pos < text.len && text.ptr[pos] == '"' && femu_svc_find(text.ptr, pos + 1, text.len, '"') == text.len) {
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
      pos = femu_svc_find(text.ptr, pos, text.len, '"');
      if (pos == text.len) return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"unterminated phrase\")");
      end = pos++;
      if (pos < text.len && !space_at(text, pos, &next))
        return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"missing clause separator\")");
    }
    femu_slice_t raw = femu_slice_from_bytes(text.ptr + start, end - start);
    uint32_t word = femu_query_word(raw.ptr, raw.len, quoted);
    if (word == 1U) return invalid(env, syntax);
    clause->connector = word == 2U;
    uint32_t empty = femu_query_clause(quoted, clause->excluded, clause->connector, 0U);
    if (empty == 1U) return invalid(env, bad_or);
    if (quoted || clause->excluded || clause->connector) query->plain = false;
    TRY(tokenize(env, raw, true, &clause->tokens));
    if (!clause->tokens.count && empty == 2U)
      return invalid(env, "FS_TEXT_QUERY: InvalidQuery(\"clause contains no searchable tokens\")");
  }
  for (size_t i = 0; i < query->count; ++i) {
    Clause *clause = &query->clauses[i];
    const Clause *left = i ? clause - 1 : NULL, *right = i + 1 < query->count ? clause + 1 : NULL;
    uint32_t context = femu_query_context(clause->connector, query->count, i,
                                          left && !left->connector && !left->excluded && left->tokens.count,
                                          right && !right->connector && !right->excluded && right->tokens.count);
    if (context == 1U) return invalid(env, bad_or);
    if (context == 2U) clause->tokens.count = 0;
    query->terms += clause->tokens.count;
    if (clause->tokens.count && !clause->excluded) query->positive = true;
  }
  return FEMU_SVC_OK;
}

typedef struct {
  size_t offset, limit, depth;
  const Json *scores;
  bool sort;
} SearchOptions;

static Error search_count(const Env *env, const Json *options, bool geo, const char *key, size_t *out) {
  const Json *value = femu_pipeline_get(options, key);
  Error rc = value ? amount(env, value, out) : FEMU_SVC_OK;
  return rc == INVALID ? invalid(env, geo ? "FS_GEO_QUERY: offset, limit and retrieval_depth must be nonnegative integers" :
                                      "FS_TEXT_QUERY: offset, limit and retrieval_depth must be nonnegative integers") : rc;
}

static Error search_order(const Env *env, const Json *value) {
  static const char unsupported[] = "FS_TEXT_UNSUPPORTED: only score().descending() is supported";
  const Json *array = femu_pipeline_get(value, "arrayValue");
  const Json *order = femu_pipeline_get(array, "values");
  size_t count = length(order);
  const Json *entry = count == 1 ? aliases(at(order, 0)) : NULL;
  size_t fields = entry ? entry->u.object_val.count : 0;
  bool score = fields == 2 && score_call(femu_pipeline_get(entry, "expression"));
  femu_slice_t direction = score ? str(femu_pipeline_get(entry, "direction"), "stringValue") : (femu_slice_t){0};
  uint32_t fault = femu_query_order(array != NULL, count, entry != NULL, fields, score,
                                    is(direction, "ascending") || is(direction, "ASCENDING"),
                                    is(direction, "descending") || is(direction, "DESCENDING"));
  if (fault == 1U) return invalid(env, "FS_TEXT_QUERY: sort must be an ordering array");
  if (fault == 2U) return unobserved(env, "FS_TEXT_UNSUPPORTED: only one descending score ordering is supported");
  if (fault == 3U) return invalid(env, "FS_TEXT_QUERY: sort entry must be an ordering map");
  if (fault == 5U) return invalid(env, "search(...) with a document_matches query only supports sorting by score() in descending order.");
  return fault ? unobserved(env, unsupported) : FEMU_SVC_OK;
}

static Error search_scores(const Env *env, const Json *value, const Json **out) {
  const Json *scores = aliases(value);
  if (!scores) return invalid(env, "FS_TEXT_QUERY: add_fields must be an alias map");
  if (!scores->u.object_val.count) return invalid(env, "FS_TEXT_QUERY: add_fields must not be empty");
  for (size_t i = 0; i < scores->u.object_val.count; ++i) {
    const femu_json_member_t *m = &scores->u.object_val.members[i];
    uint32_t alias = femu_query_alias(m->key.ptr, m->key.len);
    if (alias == 1U) return invalid(env, "FS_TEXT_QUERY: invalid score alias");
    if (alias == 2U)
      return unobserved(env, "FS_TEXT_UNSUPPORTED: score aliases must be simple nonreserved top-level fields");
    if (!score_call(m->value)) return unobserved(env, "FS_TEXT_UNSUPPORTED: add_fields supports only score()");
  }
  *out = scores;
  return FEMU_SVC_OK;
}

/* The options after the query, in the order the reference checks them: the first fault is the one reported. */
static Error search_options(const Env *env, const Json *options, SearchOptions *out) {
  *out = (SearchOptions){.limit = SIZE_MAX, .depth = SIZE_MAX};
  TRY(search_count(env, options, false, "offset", &out->offset));
  TRY(search_count(env, options, false, "limit", &out->limit));
  TRY(search_count(env, options, false, "retrieval_depth", &out->depth));
  if (!out->depth) return invalid(env, "search(...): 'retrievalDepth' must be at least 1.");
  const Json *order = femu_pipeline_get(options, "sort"), *scores = femu_pipeline_get(options, "add_fields");
  const Json *language = femu_pipeline_get(options, "language_code"), *enhancement = femu_pipeline_get(options, "query_enhancement");
  if (order) TRY(search_order(env, order));
  out->sort = order != NULL;
  if (scores) TRY(search_scores(env, scores, &out->scores));
  if (language) {
    if (!femu_pipeline_get(language, "stringValue")) return invalid(env, "FS_TEXT_QUERY: language_code must be a language tag");
    femu_slice_t tag = str(language, "stringValue");
    if (!femu_fs_language_tag_ok(tag.ptr, tag.len)) return invalid_suffix(env, "Unsupported language_code: ", tag);
  }
  if (enhancement && !is(str(enhancement, "stringValue"), "disabled"))
    return unobserved(env, "FS_TEXT_UNSUPPORTED: query enhancement is not implemented; use disabled");
  return FEMU_SVC_OK;
}

static Error search_option_names(const Env *env, const Json *options, bool geo) {
  static const char *const known[] = {"query", "offset", "limit", "retrieval_depth", "sort", "add_fields", "language_code", "query_enhancement"};
  for (size_t i = 0; options && i < options->u.object_val.count; ++i) {
    size_t j = 0;
    while (j < sizeof(known) / sizeof(*known) && !is(options->u.object_val.members[i].key, known[j])) ++j;
    uint32_t option = femu_query_option(j < sizeof(known) / sizeof(*known), is(options->u.object_val.members[i].key, "select"));
    if (option)
      return option == 1U ? unobserved(env, geo ? "FS_GEO_UNSUPPORTED: search option \"select\"" :
                                         "FS_TEXT_UNSUPPORTED: search option \"select\"") : UNSUPPORTED;
  }
  return FEMU_SVC_OK;
}

/* Calls and strings of a refused search query, as the recorded text spells them. */
enum { SEARCH_TEXT_MAX = 8192, SEARCH_STRING_MAX = 4096, SEARCH_NAME_MAX = 64, SEARCH_NODES_MAX = 64, SEARCH_DEPTH_MAX = 16 };
typedef struct {
  char *text;
  size_t len;
  uint32_t nodes;
} SearchText;

_Static_assert(SEARCH_NAME_MAX == 64, "The rendering contract uses a 64-byte name limit.");

static bool search_text_value(const Env *env, const Json *value, unsigned depth, SearchText *out) {
  if (!femu_render_node(depth, &out->nodes)) return false;
  const Json *call = femu_pipeline_get(value, "functionValue");
  if (!call) {
    femu_slice_t text = str(value, "stringValue"), quoted;
    return femu_pipeline_get(value, "stringValue") && text.len <= SEARCH_STRING_MAX &&
           femu_json_write_string(text, env->arena, &quoted) == FEMU_JSON_OK && search_text_put((uint8_t *)out->text, SEARCH_TEXT_MAX, &out->len, quoted.ptr, quoted.len);
  }
  femu_slice_t name = str(call, "name");
  if (has_options(call) || !femu_render_name(name.ptr, name.len)) return false;
  if (!search_text_put((uint8_t *)out->text, SEARCH_TEXT_MAX, &out->len, name.ptr, name.len) || !search_text_put((uint8_t *)out->text, SEARCH_TEXT_MAX, &out->len, (const uint8_t *)"(", 1)) return false;
  const Json *args = femu_pipeline_get(call, "args");
  for (size_t i = 0; i < length(args); ++i)
    if ((i && !search_text_put((uint8_t *)out->text, SEARCH_TEXT_MAX, &out->len, (const uint8_t *)", ", 2)) || !search_text_value(env, at(args, i), depth - 1, out)) return false;
  return search_text_put((uint8_t *)out->text, SEARCH_TEXT_MAX, &out->len, (const uint8_t *)")", 1);
}

static Error search_either(const Env *env, const Json *query) {
  static const char head[] = "search(...) only supports 'document_matches' or distance based searches like "
                             "lte(geo_distance(field(STRING), GEO_POINT), NUMBER) but got ";
  char *message = femu_arena_alloc(env->arena, sizeof(head) + SEARCH_TEXT_MAX);
  if (!message) return OOM;
  memcpy(message, head, sizeof(head));
  SearchText out = {message + sizeof(head) - 1U, 0, SEARCH_NODES_MAX};
  if (search_text_value(env, query, SEARCH_DEPTH_MAX, &out)) return invalid(env, message);
  return env->arena->allocation_failed ? OOM : unobserved(env, "FS_TEXT_UNSUPPORTED: query must be document_matches(string) without function options");
}

/* Compile distance leaves once, even for an empty snapshot. A missing indexed field contributes no match. */
typedef struct GeoFilter {
  struct GeoFilter *children;
  size_t count;
  bool conjunction, upper, inclusive;
  const Json *distance;
  double radius;
} GeoFilter;

static Error geo_expression(const Env *env, const Json *expr, bool indexed) {
  const Json *fn = femu_pipeline_get(expr, "functionValue"), *args = femu_pipeline_get(fn, "args");
  femu_slice_t path = str(at(args, 0), "fieldReferenceValue");
  if (!femu_geo_shape(is(str(fn, "name"), "geo_distance"), has_options(fn), length(args), path.len != 0,
                      femu_pipeline_get(at(args, 1), "geoPointValue") != NULL))
    return invalid(env, "FS_GEO_QUERY: expected geo_distance(field, geoPointValue)");
  Value point;
  bool oom = false, missing = false;
  if (!env->literal(at(args, 1), env->arena, &point, &oom))
    return oom ? OOM : invalid(env, "FS_GEO_QUERY: invalid geoPointValue latitude or longitude");
  TRY(geo_operand(env, at(args, 1), &point, &missing));
  if (indexed && env->strict && !search_fields(env, path)) {
    if (env->arena->allocation_failed) return OOM;
    if (env->detail) *env->detail = "FS_GEO_INDEX: a READY collection geoSpec index is required for the searched field";
    return FEMU_SVC_ERR_FAILED_PRECONDITION;
  }
  return FEMU_SVC_OK;
}

static Error geo_filter(const Env *env, const Json *expr, unsigned depth, GeoFilter *filter) {
  const Json *fn = femu_pipeline_get(expr, "functionValue"), *args = femu_pipeline_get(fn, "args");
  femu_slice_t op = str(fn, "name");
  if (depth > 30 || has_options(fn)) return invalid(env, "FS_GEO_QUERY: invalid depth or function options");
  if (is(op, "and") || is(op, "or")) {
    if (length(args) < 2) return invalid(env, "FS_GEO_QUERY: and/or requires at least two predicates");
    filter->conjunction = is(op, "and");
    filter->count = length(args);
    filter->children = femu_arena_calloc(env->arena, filter->count, sizeof(*filter->children));
    if (!filter->children) return OOM;
    for (size_t i = 0; i < filter->count; ++i)
      TRY(geo_filter(env, at(args, i), depth + 1, &filter->children[i]));
    return FEMU_SVC_OK;
  }
  filter->upper = is(op, "lt") || is(op, "lte") || is(op, "less_than") || is(op, "less_than_or_equal");
  filter->inclusive = is(op, "lte") || is(op, "gte") || is(op, "less_than_or_equal") || is(op, "greater_than_or_equal");
  if (length(args) != 2 || !(filter->upper || is(op, "gt") || is(op, "gte") || is(op, "greater_than") || is(op, "greater_than_or_equal")))
    return invalid(env, "FS_GEO_QUERY: expected a distance comparison");
  Value radius;
  bool oom = false;
  bool valid = env->literal(at(args, 1), env->arena, &radius, &oom) && numeric(radius);
  if (oom) return OOM;
  filter->radius = valid ? number(radius) : 0;
  if (!femu_geo_radius(valid, isfinite(filter->radius), filter->radius < 0))
    return invalid(env, "FS_GEO_QUERY: distance must be a finite nonnegative number in meters");
  filter->distance = at(args, 0);
  return geo_expression(env, filter->distance, true);
}

static Error geo_matches(const Env *env, const Row *row, const GeoFilter *filter, bool *hit) {
  if (filter->count) {
    for (size_t i = 0; i < filter->count; ++i) {
      TRY(geo_matches(env, row, &filter->children[i], hit));
      if (*hit != filter->conjunction) break;
    }
    return FEMU_SVC_OK;
  }
  Value distance;
  bool missing;
  TRY(eval(env, row, filter->distance, 0, &distance, &missing));
  if (missing) { *hit = false; return FEMU_SVC_OK; }
  double meters = distance.u.double_val;
  *hit = femu_geo_match((meters > filter->radius) - (meters < filter->radius), filter->upper, filter->inclusive);
  return FEMU_SVC_OK;
}

static Error geo_search(const Env *env, const Json *options, const Json *query, Row *rows, size_t *n) {
  GeoFilter filter = {0};
  TRY(geo_filter(env, query, 0, &filter));
  size_t offset = 0, limit = SIZE_MAX, depth = SIZE_MAX;
  TRY(search_count(env, options, true, "offset", &offset));
  TRY(search_count(env, options, true, "limit", &limit));
  TRY(search_count(env, options, true, "retrieval_depth", &depth));
  if (!depth) return invalid(env, "FS_GEO_QUERY: retrieval_depth must be positive");
  if (femu_pipeline_get(options, "language_code") || femu_pipeline_get(options, "query_enhancement"))
    return unobserved(env, "FS_GEO_UNSUPPORTED: text analysis options on distance search");
  const Json *sort = femu_pipeline_get(options, "sort"), *order = NULL;
  bool descending = false;
  if (sort) {
    const Json *orders = femu_pipeline_get(femu_pipeline_get(sort, "arrayValue"), "values");
    const Json *entry = aliases(at(orders, 0));
    femu_slice_t direction = str(femu_pipeline_get(entry, "direction"), "stringValue");
    descending = is(direction, "descending") || is(direction, "DESCENDING");
    if (length(orders) != 1 || !entry || entry->u.object_val.count != 2 ||
        !(descending || is(direction, "ascending") || is(direction, "ASCENDING")))
      return invalid(env, "FS_GEO_QUERY: expected one ascending or descending distance ordering");
    order = femu_pipeline_get(entry, "expression");
    TRY(geo_expression(env, order, false));
  }
  const Json *add = femu_pipeline_get(options, "add_fields"), *fields = aliases(add);
  if (add) {
    if (!fields || !fields->u.object_val.count) return invalid(env, "FS_GEO_QUERY: expected distance aliases");
    for (size_t i = 0; i < fields->u.object_val.count; ++i) {
      const femu_json_member_t *m = &fields->u.object_val.members[i];
      if (femu_query_alias(m->key.ptr, m->key.len)) return invalid(env, "FS_GEO_QUERY: invalid distance alias");
      TRY(geo_expression(env, m->value, false));
    }
  }
  Ranked *ranked = order && *n ? femu_arena_calloc(env->arena, *n, sizeof(*ranked)) : NULL;
  if (order && *n && !ranked) return OOM;
  size_t hits = 0;
  for (size_t i = 0; i < *n; ++i) {
    bool hit;
    TRY(geo_matches(env, &rows[i], &filter, &hit));
    if (!hit) continue;
    if (order) {
      Value d;
      bool missing;
      TRY(eval(env, &rows[i], order, 0, &d, &missing));
      if (missing) continue;
      ranked[hits] = (Ranked){rows[i], descending ? -d.u.double_val : d.u.double_val, i};
    } else rows[hits] = rows[i];
    ++hits;
  }
  if (order && hits) qsort(ranked, hits, sizeof(*ranked), rank_cmp);
  hits = (size_t)femu_pipeline_boundary(0, hits, depth);
  offset = (size_t)femu_pipeline_boundary(0, hits, offset);
  *n = (size_t)femu_pipeline_boundary(offset, hits, limit) - offset;
  for (size_t i = 0; i < *n; ++i) {
    rows[i] = order ? ranked[offset+i].row : rows[offset+i];
    if (add) {
      Value map = rows[i].fields_map;
      TRY(project(env, &rows[i], fields, NULL, false, &map));
      rows[i].fields_map = map;
    }
  }
  return FEMU_SVC_OK;
}

static Error search(const Env *env, const Json *options, femu_slice_t text, Row **rows, size_t *n) {
  Query query;
  SearchOptions wanted;
  TRY(parse_search(env, text, &query));
  TRY(search_options(env, options, &wanted));
  size_t offset = wanted.offset, limit = wanted.limit, depth = wanted.depth;
  const Json *scores = wanted.scores;
  bool sort = wanted.sort;
  const Json *fields = search_fields(env, (femu_slice_t){0});
  uint32_t ready = femu_match_ready(fields != NULL, query.positive, *n);
  if (ready == 2U) return FEMU_SVC_ERR_FAILED_PRECONDITION;
  if (ready == 3U) { *n = 0; return FEMU_SVC_OK; }
  size_t bytes = 0;
  for (size_t i = 0; i < query.count; ++i) {
    Clause *c = &query.clauses[i];
    if (c->field.len) {
      size_t j = 0;
      while (j < length(fields) && (!femu_slice_eq(str(at(fields, j), "fieldPath"), c->field) ||
             !femu_pipeline_get(femu_pipeline_get(at(fields, j), "searchConfig"), "textSpec"))) ++j;
      if (j == length(fields)) return FEMU_SVC_ERR_FAILED_PRECONDITION;
    }
    for (size_t j = 0; j < c->tokens.count; ++j) {
      if (!femu_pipeline_rows_fit(bytes, c->tokens.words[j].len, SIZE_MAX)) return OOM;
      bytes += c->tokens.words[j].len;
    }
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
      if (!femu_pipeline_get(femu_pipeline_get(field, "searchConfig"), "textSpec")) continue;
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
          bool phrase = femu_match_span(k, doc.count, terms.count);
          for (size_t u = 0; u < terms.count; ++u, ++t) {
            if (phrase && !femu_slice_eq(doc.words[k+u], terms.words[u])) phrase = false;
            bool same = !clause->excluded && femu_slice_eq(doc.words[k], terms.words[u]);
            bool adjacent = same && previous.len && k && femu_slice_eq(doc.words[k-1], previous);
            uint32_t record = femu_match_record(clause->excluded, same, previous.len, k, adjacent);
            if (record) ++freq[t];
            if (record == 2U) ++pairs[t];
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
      if (femu_match_fail(false, clause->tokens.count, clause->matched, clause->excluded)) all = false;
    }
    for (size_t t = 0; t < query.terms; ++t) {
      if (query.plain && femu_match_fail(true, freq[t], false, false)) all = false;
      score += 0.6 * femu_cube_root((uint32_t)freq[t]);
      score += 0.3 * femu_three_quarter_power((uint32_t)pairs[t]);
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

static Error append_branch(const Env *env, const Json *stages, Row **rows, size_t *n, unsigned depth) {
  if (depth >= FEMU_PIPELINE_UNION_DEPTH) return UNSUPPORTED;
  Row *other = NULL;
  size_t count = 0;
  TRY(env->scan(env->source, at(stages, 0), &other, &count));
  TRY(transform(env, stages, &other, &count, depth + 1));
  size_t total;
  uint32_t action = femu_transform_append(*n, count, SIZE_MAX / sizeof(Row), &total);
  if (!action) return FEMU_SVC_OK;
  if (action == 1U) {
    *rows = other;
    *n = total;
    return FEMU_SVC_OK;
  }
  if (action == 3U) return OOM;
  Row *both = femu_arena_calloc(env->arena, total, sizeof(*both));
  if (!both) return OOM;
  memcpy(both, *rows, *n * sizeof(*both));
  memcpy(both + *n, other, count * sizeof(*both));
  *n = total;
  *rows = both;
  return FEMU_SVC_OK;
}

static bool has_key(const Value *map, femu_slice_t key_name) {
  for (size_t i = 0; i < map->u.map_val.count; ++i) {
    femu_slice_t key = map->u.map_val.entries[i].key;
    if (femu_svc_same(key.ptr, key.len, key_name.ptr, key_name.len)) return true;
  }
  return false;
}

/* Classify every Boolean leaf before validating either search language. */
unsigned femu_pipeline_search_kinds(const Json *fn, unsigned depth) {
  if (!depth) {
    if (!is(str(fn, "name"), "search")) return 0;
    const Json *query = femu_pipeline_get(femu_pipeline_get(fn, "options"), "query");
    fn = femu_pipeline_get(query, "functionValue");
  }
  femu_slice_t op = str(fn, "name");
  if (depth < 32 && (is(op, "and") || is(op, "or"))) {
    const Json *args = femu_pipeline_get(fn, "args");
    unsigned kinds = 0;
    for (size_t i = 0; i < length(args); ++i)
      kinds |= femu_pipeline_search_kinds(femu_pipeline_get(at(args, i), "functionValue"), depth + 1);
    return kinds;
  }
  bool distance = is(op, "geo_distance");
  if (is(op, "lte") || is(op, "lt") || is(op, "gt") || is(op, "gte") ||
      is(op, "less_than") || is(op, "less_than_or_equal") || is(op, "greater_than") || is(op, "greater_than_or_equal")) {
    const Json *args = femu_pipeline_get(fn, "args");
    for (size_t i = 0; i < length(args); ++i)
      if (is(str(femu_pipeline_get(at(args, i), "functionValue"), "name"), "geo_distance")) distance = true;
  }
  return femu_geo_leaf(is(op, "document_matches"), distance);
}

static Error search_stage(const Env *env, const Json *step, Row **rows, size_t *n) {
  const Json *options = femu_pipeline_get(step, "options");
  const Json *query = femu_pipeline_get(options, "query"), *fn = femu_pipeline_get(query, "functionValue");
  const Json *operands = femu_pipeline_get(fn, "args"), *operand = at(operands, 0);
  femu_slice_t name = str(fn, "name");
  unsigned kinds = femu_pipeline_search_kinds(step, 0);
  if (kinds & SEARCH_GEO) {
    uint32_t access = femu_geo_access(env->production_exact, env->strict, is(name, "lte") || is(name, "less_than_or_equal"));
    if (access == 1U) return unobserved(env, "FS_GEO_UNOBSERVED: productionExact refuses unobserved geospatial search");
    if (kinds & SEARCH_TEXT) return invalid(env, "FS_GEO_QUERY: mixed text and distance predicates are unsupported");
    TRY(search_option_names(env, options, true));
    if (access == 2U) return invalid(env, "FS_GEO_QUERY: strict requires lte or less_than_or_equal");
    return geo_search(env, options, query, *rows, n);
  }
  TRY(search_option_names(env, options, false));
  uint32_t fault = femu_transform_query(query != NULL, fn != NULL, is(name, "or"), is(name, "document_matches"),
                                        has_options(fn), length(operands), femu_pipeline_get(operand, "stringValue") != NULL);
  if (fault == 1U) return invalid(env, "FS_TEXT_QUERY: search requires query");
  if (fault == 2U) return unobserved(env, "FS_TEXT_UNSUPPORTED: query must be document_matches(string)");
  if (fault == 3U) return search_either(env, query);
  if (fault == 4U) return unobserved(env, "FS_TEXT_UNSUPPORTED: query must be document_matches(string) without function options");
  if (fault == 5U) return invalid(env, "FS_TEXT_QUERY: document_matches requires a string");
  Error rc = search(env, options, str(operand, "stringValue"), rows, n);
  if (rc == FEMU_SVC_ERR_FAILED_PRECONDITION && env->detail) *env->detail = "FS_TEXT_INDEX: a READY collection text index is required";
  if (rc != FEMU_SVC_OK) return rc;
  if (env->lexical_note_pending && *env->lexical_note_pending) {
    *env->lexical_note_pending = false;
    fputs("[firestore] text search uses fireemu-lexical-v1: approximate BM25, language-neutral tokenization; no stemming, synonyms, typo correction or language autodetection\n", stderr);
  }
  return FEMU_SVC_OK;
}

static Error apply_projection(const Env *env, femu_slice_t op, const Json *args, Row *rows, size_t n) {
  const Json *arg = at(args, 0);
  bool select = is(op, "select");
  const Json *fields = aliases(arg);
  size_t width = fields ? fields->u.object_val.count : 0;
  if (length(args) != 1 || !width || !femu_group_projection(fields != NULL, width)) return INVALID;
  /* Evaluate aliases in wire order without changing the parser's sorted lookup table. */
  Json projection = *fields;
  femu_json_member_t ordered[64];
  if (env->source && select && width > 1U && width <= 64U) {
    memcpy(ordered, fields->u.object_val.members, width * sizeof(*ordered));
    qsort(ordered, width, sizeof(*ordered), femu_json_parsed_member_source_cmp);
    projection.u.object_val.members = ordered;
    fields = &projection;
  }
  for (size_t i = 0; i < n; ++i) {
    Row *r = &rows[i];
    if (is(op, "let")) {
      const Binding *head = r->pipeline_vars ? r->pipeline_vars : env->binding;
      for (size_t j = 0; j < fields->u.object_val.count; ++j) {
        const femu_json_member_t *entry = &fields->u.object_val.members[j];
        Binding *binding = femu_arena_calloc(env->arena, 1, sizeof(*binding));
        if (!binding) return OOM;
        bool missing;
        TRY(eval(env, r, entry->value, 0, &binding->value, &missing));
        if (missing) binding->value.kind = FEMU_VAL_NULL;
        binding->name = entry->key;
        binding->outer = head;
        head = binding;
      }
      r->pipeline_vars = head;
      continue;
    }
    Value map = select ? (Value){.kind = FEMU_VAL_MAP} : r->fields_map;
    TRY(project(env, r, fields, NULL, select, &map));
    if (select) {
      femu_slice_t name = {0};
      for (size_t j = 0; j < fields->u.object_val.count; ++j)
        if (identity_name(&fields->u.object_val.members[j])) name = r->name;
      *r = (Row){.name = name, .omit_timestamps = true, .pipeline_vars = r->pipeline_vars};
    }
    r->fields_map = map;
  }
  return FEMU_SVC_OK;
}

static Error transform(const Env *env, const Json *stages, Row **rows, size_t *n, unsigned depth) {
  uint64_t seed = 0;
  bool started = false;
  size_t prefix = 1;
  for (size_t s = 1; s < length(stages); ++s) {
    const Json *step = at(stages, s), *args = femu_pipeline_get(step, "args"), *options = femu_pipeline_get(step, "options");
    femu_slice_t op = str(step, "name");
    const Json *arg = at(args, 0);
    size_t option_count = options && options->kind == FEMU_JSON_OBJECT ? options->u.object_val.count : 0;
    bool searching = is(op, "search"), vector = is(op, "find_nearest"), unnest = is(op, "unnest");
    uint32_t start = femu_transform_start(option_count, unnest, vector, searching, s, depth, length(args));
    if (start == 1U) return UNSUPPORTED;
    if (start == 2U) return invalid(env, "FS_TEXT_QUERY: search has no positional arguments");
    if (is(op, "limit") || is(op, "offset")) {
      size_t v;
      if (length(args) != 1) return INVALID;
      TRY(amount(env, arg, &v));
      size_t cut = (size_t)femu_pipeline_boundary(0, *n, v);
      size_t skip = femu_transform_window(*n, cut, is(op, "limit"), n);
      if (skip) *rows += skip;
    } else if (is(op, "sort")) {
      TRY(env->sort(env, *rows, *n, args));
    } else if (is(op, "aggregate") || is(op, "distinct")) {
      bool aggregate = is(op, "aggregate");
      if (length(args) != (aggregate ? 2U : 1U) || !aliases(arg)) return INVALID;
      TRY(group_rows(env, aliases(at(args, (size_t)aggregate)), aggregate ? aliases(arg) : NULL, rows, n));
    } else if (is(op, "union")) {
      if (length(args) != 1) return INVALID;
      TRY(append_branch(env, femu_pipeline_get(femu_pipeline_get(arg, "pipelineValue"), "stages"), rows, n, depth));
    } else if (is(op, "sample")) {
      TRY(sample(env, args, *rows, n, s - prefix, &seed, &started));
    } else if (vector) {
      TRY(nearest(env, args, options, *rows, n));
    } else if (searching) {
      TRY(search_stage(env, step, rows, n));
      ++prefix;
    } else if (unnest) {
      TRY(expand(env, args, options, rows, n));
    } else if (is(op, "remove_fields")) {
      if (!length(args)) return INVALID;
      for (size_t k = 0; k < length(args); ++k) {
        femu_slice_t path = str(at(args, k), "fieldReferenceValue");
        if (!path.len) return INVALID;
        for (size_t i = 0; i < *n; ++i) if (!env->remove(&(*rows)[i], path, env->arena))
          return env->arena->allocation_failed ? FEMU_SVC_ERR_OOM : INVALID;
      }
    } else if (is(op, "let") || is(op, "select") || is(op, "add_fields")) {
      TRY(apply_projection(env, op, args, *rows, *n));
    } else if (is(op, "where")) {
      if (length(args) != 1) return INVALID;
      size_t kept = 0;
      for (size_t i = 0; i < *n; ++i) {
        Value v;
        bool missing;
        const Signature *condition = signature(str(femu_pipeline_get(arg, "functionValue"), "name"));
        if (env->strict && condition && condition->policy == STRING_TEST)
          return refusal(env, condition->name, "a whole `where` condition");
        Error rc = eval(env, &(*rows)[i], arg, 0, &v, &missing);
        const femu_slice_t *wrong = rc == INVALID && env->strict ? env->wrong_type : NULL;
        if (femu_transform_where(rc == INVALID, env->strict, wrong != NULL, wrong && is(*wrong, "and"), wrong && is(*wrong, "or"),
                                 wrong && is(*wrong, "not"), wrong && is(*wrong, "sqrt")))
          return refusal(env, "where", "a refusal inside a where condition");
        if (rc != FEMU_SVC_OK) return rc;
        bool boolean_value = v.kind == FEMU_VAL_BOOL;
        if (femu_transform_keep(i, *n, &kept, boolean_value, boolean_value && v.u.bool_val)) (*rows)[kept - 1U] = (*rows)[i];
      }
      *n = kept;
    } else if (is(op, "replace_with")) {
      femu_slice_t mode = str(at(args, 1), "stringValue");
      uint32_t replacement = femu_transform_replace(length(args), is(mode, "full_replace"), is(mode, "merge_keep_existing"),
                                                     is(mode, "merge_overwrite_existing"));
      if (!replacement) return UNSUPPORTED;
      for (size_t i = 0; i < *n; ++i) {
        Row *row = &(*rows)[i];
        Value map;
        bool missing;
        TRY(eval(env, row, arg, 0, &map, &missing));
        if (replacement == 1U && (missing || map.kind != FEMU_VAL_MAP)) map = (Value){.kind = FEMU_VAL_MAP};
        if (map.kind != FEMU_VAL_MAP) return unobserved(env, "replace_with: non-map replacement; this behavior is not observed locally");
        if (replacement == 1U) {
          if (!env->preserve_replace_name) *row = (Row){.pipeline_vars = row->pipeline_vars};
          row->fields_map = map;
        }
        else for (size_t j = 0; j < map.u.map_val.count; ++j) {
          const femu_map_entry_t *entry = &map.u.map_val.entries[j];
          if (replacement == 2U && has_key(&row->fields_map, entry->key)) continue;
          if (!femu_pipeline_set_key(&row->fields_map, entry->key, entry->value, env->arena)) return OOM;
        }
      }
    } else return UNSUPPORTED;
  }
  return FEMU_SVC_OK;
}

Error femu_pipeline_transform(const Env *env, const Json *stages, Row **rows, size_t *count) {
  return transform(env, stages, rows, count, 0);
}
