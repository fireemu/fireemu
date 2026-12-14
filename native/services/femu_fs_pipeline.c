#include "femu_fs_pipeline.h"
#include "femu_pipeline_pal.h"
#include "femu_re2.h"

#include <math.h>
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

static const Json *get(const Json *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static femu_slice_t str(const Json *obj, const char *key) {
  const Json *v = get(obj, key);
  return v && v->kind == FEMU_JSON_STRING ? v->u.str_val : (femu_slice_t){0};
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

/* Missing is separate from explicit null, including inside lazy conditional branches. */
static Error eval(const Env *env, const Row *row, const Json *expr, unsigned depth, Value *out, bool *missing) {
  *missing = false;
  *out = (Value){0};
  if (!expr || depth > 32) return INVALID;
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
  if (!n || get(fn, "options")) return UNSUPPORTED;
  Value a, b = {0};
  bool absent;
  TRY(eval(env, row, at(args, 0), depth + 1, &a, &absent));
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
  if (n == 1 && is(op, "exists")) *out = boolean(!absent);
  else if (n == 1 && is(op, "is_absent")) *out = boolean(absent);
  else if (n == 1 && is(op, "is_null")) *out = boolean(!absent && a.kind == FEMU_VAL_NULL);
  else if (absent && n != 2) *missing = true;
  else if (n == 1) {
    if (is(op, "not") && a.kind == FEMU_VAL_BOOL) *out = boolean(!a.u.bool_val);
    else if (is(op, "array_length") && a.kind == FEMU_VAL_ARRAY) *out = integer((int64_t)a.u.array_val.count);
    else if (is(op, "map_length") && a.kind == FEMU_VAL_MAP) *out = integer((int64_t)a.u.map_val.count);
    else if (is(op, "timestamp_to_unix_seconds") && a.kind == FEMU_VAL_TIMESTAMP) *out = integer(a.u.timestamp_val.seconds);
    else if (is(op, "unix_seconds_to_timestamp") && a.kind == FEMU_VAL_INT64) {
      if (a.u.int64_val < -62135596800LL || a.u.int64_val > 253402300799LL) return INVALID;
      *out = (Value){.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val.seconds = a.u.int64_val};
    } else if (is(op, "abs") && numeric(a)) {
      if (a.kind == FEMU_VAL_INT64 && a.u.int64_val != INT64_MIN) *out = integer(llabs(a.u.int64_val));
      else *out = real(fabs(number(a)));
    } else if (is(op, "sqrt") && numeric(a)) *out = real(sqrt(number(a)));
    else if (is(op, "char_length") && a.kind == FEMU_VAL_STRING) {
      int64_t chars = 0;
      for (size_t i = 0; i < a.u.slice_val.len; ++i) if ((a.u.slice_val.ptr[i] & 192U) != 128U) ++chars;
      *out = integer(chars);
    } else return UNSUPPORTED;
  } else if (n == 2) {
    TRY(eval(env, row, at(args, 1), depth + 1, &b, missing));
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
    } else if ((is(op, "and") || is(op, "or")) && a.kind == FEMU_VAL_BOOL && b.kind == FEMU_VAL_BOOL) {
      *out = boolean(is(op, "and") ? a.u.bool_val && b.u.bool_val : a.u.bool_val || b.u.bool_val);
    } else if (is(op, "map_get") && a.kind == FEMU_VAL_MAP && b.kind == FEMU_VAL_STRING) {
      *missing = true;
      for (size_t i = 0; i < a.u.map_val.count; ++i) {
        const femu_map_entry_t *entry = &a.u.map_val.entries[i];
        if (femu_slice_eq(entry->key, b.u.slice_val)) {
          *out = *entry->value;
          *missing = false;
          break;
        }
      }
    } else if (is(op, "array_contains") && a.kind == FEMU_VAL_ARRAY) {
      *out = boolean(false);
      for (size_t i = 0; i < a.u.array_val.count; ++i) {
        int c;
        TRY(compare(env, &a.u.array_val.items[i], &b, &c));
        if (!c) { *out = boolean(true); break; }
      }
    } else if (a.kind == FEMU_VAL_STRING && b.kind == FEMU_VAL_STRING) {
      femu_slice_t x = a.u.slice_val, y = b.u.slice_val;
      if (is(op, "string_concat")) {
        if (x.len > SIZE_MAX - y.len) return OOM;
        uint8_t *p = femu_arena_alloc(env->arena, x.len + y.len + (x.len + y.len == 0));
        if (!p) return OOM;
        if (x.len) memcpy(p, x.ptr, x.len);
        if (y.len) memcpy(p + x.len, y.ptr, y.len);
        *out = (Value){.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_bytes(p, x.len + y.len)};
      } else if (is(op, "regex_contains") || is(op, "regex_match")) {
        femu_re2_prog_t re;
        if (femu_re2_compile(y, &re) != FEMU_RE2_OK) return INVALID;
        bool matched = false;
        femu_re2_err_t err = FEMU_RE2_OK;
        femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1];
        if (is(op, "regex_contains")) matched = femu_re2_find(&re, x, groups);
        else err = femu_re2_is_full_match(&re, x, &matched);
        femu_re2_destroy(&re);
        if (err != FEMU_RE2_OK) return INVALID;
        *out = boolean(matched);
      } else return UNSUPPORTED;
    } else return UNSUPPORTED;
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

static Error sample(const Env *env, const Json *args, Row *rows, size_t *n) {
  if (length(args) != 2) return INVALID;
  femu_slice_t mode = str(at(args, 1), "stringValue");
  if (is(mode, "documents")) {
    size_t take;
    TRY(amount(env, at(args, 0), &take));
    for (size_t i = *n; take && i > 1; --i) {
      uint64_t draw;
      do {
        if (!femu_crypto_random_bytes((uint8_t *)&draw, sizeof(draw))) return OOM;
      } while (draw < (UINT64_MAX - i + 1) % i);
      size_t j = draw % i;
      Row tmp = rows[i - 1];
      rows[i - 1] = rows[j];
      rows[j] = tmp;
    }
    if (take < *n) *n = take;
  } else if (is(mode, "percent")) {
    Value p;
    TRY(literal(env, at(args, 0), &p));
    if (!numeric(p) || !(number(p) >= 0 && number(p) <= 1)) return INVALID;
    size_t kept = 0;
    for (size_t i = 0; i < *n; ++i) {
      uint32_t draw;
      if (!femu_crypto_random_bytes((uint8_t *)&draw, sizeof(draw))) return OOM;
      if (draw / 4294967296.0 < number(p)) rows[kept++] = rows[i];
    }
    *n = kept;
  } else return INVALID;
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
    femu_slice_t state = str(get(entry, "xFirebaseTestd"), "state");
    if (!state.len) state = str(index, "state");
    if ((state.len && !is(state, "READY")) || !index_scope(env, str(index, "name")) ||
        !is(str(index, "queryScope"), "COLLECTION")) continue;
    const Json *fields = get(index, "fields");
    for (size_t j = 0; j < length(fields); ++j)
      if (get(get(at(fields, j), "searchConfig"), "textSpec")) return fields;
  }
  return NULL;
}

static uint8_t fold(uint8_t c) {
  return c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;
}

static bool word(uint8_t c) {
  return (fold(c) >= 'a' && fold(c) <= 'z') || (c >= '0' && c <= '9') || c >= 128;
}

static bool token_matches(femu_slice_t text, femu_slice_t term) {
  for (size_t i = 0; i < text.len;) {
    if (!word(text.ptr[i])) { ++i; continue; }
    size_t start = i;
    while (i < text.len && word(text.ptr[i])) ++i;
    if (i - start != term.len) continue;
    size_t j = 0;
    while (j < term.len && fold(text.ptr[start + j]) == fold(term.ptr[j])) ++j;
    if (j == term.len) return true;
  }
  return false;
}

static bool contains_term(const Env *env, const Row *row, const Json *fields, femu_slice_t term) {
  for (size_t j = 0; j < length(fields); ++j) {
    const Json *field = at(fields, j);
    if (!get(get(field, "searchConfig"), "textSpec")) continue;
    const Value *v = env->lookup(&row->fields_map, str(field, "fieldPath"));
    if (v && v->kind == FEMU_VAL_STRING && token_matches(v->u.slice_val, term)) return true;
  }
  return false;
}

static int newest_first(const void *a, const void *b) {
  const Row *x = a, *y = b;
  if (x->create_time.seconds != y->create_time.seconds) return x->create_time.seconds > y->create_time.seconds ? -1 : 1;
  if (x->create_time.nanos != y->create_time.nanos) return x->create_time.nanos > y->create_time.nanos ? -1 : 1;
  return femu_slice_cmp(x->name, y->name);
}

/* Plain positive terms match across indexed fields, or as one concatenated token. */
static Error search(const Env *env, const Json *options, femu_slice_t text, Row **rows, size_t *n) {
  if (env->production_exact) return UNSUPPORTED;
  const Json *fields = search_fields(env);
  if (!fields) return FEMU_SVC_ERR_FAILED_PRECONDITION;
  size_t offset = 0, limit = SIZE_MAX, depth = SIZE_MAX;
  for (size_t i = 0; i < options->u.object_val.count; ++i) {
    const femu_json_member_t *option = &options->u.object_val.members[i];
    if (is(option->key, "offset")) TRY(amount(env, option->value, &offset));
    else if (is(option->key, "limit")) TRY(amount(env, option->value, &limit));
    else if (is(option->key, "retrieval_depth")) TRY(amount(env, option->value, &depth));
    else if (!is(option->key, "query")) return UNSUPPORTED;
  }
  if (!depth || !text.len) return INVALID;
  uint8_t *joined = femu_arena_alloc(env->arena, text.len);
  if (!joined) return OOM;
  femu_slice_t terms[64];
  size_t count = 0, bytes = 0;
  for (size_t i = 0; i < text.len;) {
    if (text.ptr[i] == ' ') { ++i; continue; }
    if (!word(text.ptr[i]) || count == 64) return UNSUPPORTED;
    size_t start = bytes;
    while (i < text.len && word(text.ptr[i])) joined[bytes++] = text.ptr[i++];
    terms[count++] = femu_slice_from_bytes(joined + start, bytes - start);
  }
  if (!count) return INVALID;
  size_t hits = 0;
  for (size_t i = 0; i < *n; ++i) {
    Row *r = &(*rows)[i];
    size_t j = 0;
    while (j < count && contains_term(env, r, fields, terms[j])) ++j;
    if (j == count || (count > 1 && contains_term(env, r, fields, femu_slice_from_bytes(joined, bytes))))
      (*rows)[hits++] = *r;
  }
  if (hits > 1) qsort(*rows, hits, sizeof(**rows), newest_first);
  if (hits > depth) hits = depth;
  if (offset > hits) offset = hits;
  if (offset) *rows += offset;
  *n = hits - offset < limit ? hits - offset : limit;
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
      TRY(sample(env, args, *rows, n));
    } else if (is(op, "find_nearest")) {
      TRY(nearest(env, args, options, *rows, n));
    } else if (is(op, "search")) {
      const Json *fn = get(get(options, "query"), "functionValue");
      if (s != 1 || depth || length(args) || !is(str(fn, "name"), "document_matches") ||
          length(get(fn, "args")) != 1 || !get(at(get(fn, "args"), 0), "stringValue")) return UNSUPPORTED;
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
  return transform(env, stages, rows, count, derived, 0);
}
