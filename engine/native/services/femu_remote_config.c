#include "femu_remote_config.h"
#include "femu_dec2flt.h"
#include "femu_google_json.h"
#include "femu_format.h"
#include "femu_services_internal.h"
#include "femu_crypto.h"
#include "femu_auth_scan.h"
#include "femu_fs_admin_scalar.h"
#include "femu_fs_admin_text.h"
#include "femu_rc_lifecycle.h"
#include "femu_rc_fields.h"
#include "femu_rc_scan.h"
#include "femu_rc_template.h"
#include "femu_rc_percent.h"
#include "femu_rc_signal.h"
#include "femu_rtdb_rest_scan.h"
#include "femu_svc_text_out.h"
#include <limits.h>
#include <math.h>
#include <strings.h>

_Static_assert(FEMU_RC_LIMIT == 300U && UINT_MAX == UINT32_MAX, "History and reference count limits.");
_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_BOOL == 1 && FEMU_JSON_INT64 == 2 && FEMU_JSON_DOUBLE == 3, "JSON scalar kinds.");
_Static_assert(FEMU_JSON_STRING == 4 && FEMU_JSON_ARRAY == 5 && FEMU_JSON_OBJECT == 6 && FEMU_JSON_UINT64 == 7, "JSON value kinds.");

void femu_rc_release(femu_rc_version_t *v) {
  if (!v) return;
  uint32_t cur = atomic_load_explicit(&v->extra_owners, memory_order_relaxed);
  for (;;) {
    uint32_t next = 0U;
    uint32_t res = femu_rc_ownership(cur, false, &next);
    if (res == RC_LAST_OWNER) {
      /* Last owner: acquire synchronize with prior release decrements before freeing arena. */
      (void)atomic_load_explicit(&v->extra_owners, memory_order_acquire);
      femu_arena_destroy(&v->arena);
      free(v);
      return;
    }
    if (atomic_compare_exchange_weak_explicit(&v->extra_owners, &cur, next,
                                              memory_order_release, memory_order_relaxed)) {
      return;
    }
  }
}

void femu_rc_clear(femu_rc_store_t *stores[2]) {
  for (unsigned ns = 0; ns < 2; ns++) {
    femu_rc_store_t *s = stores[ns];
    if (!s) continue;
    for (unsigned i = 0; i < FEMU_RC_LIMIT; i++) femu_rc_release(s->versions[i]);
    free(s);
    stores[ns] = NULL;
  }
}

void femu_rc_destroy(femu_server_t *srv) {
  femu_rc_clear(srv->remote_config);
  for (size_t i = 0; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) femu_rc_clear(srv->rc_snapshots[i]);
}

femu_rc_store_t *femu_rc_get_store(femu_server_t *srv, bool server) {
  if (srv->remote_config[server]) return srv->remote_config[server];
  uint8_t id[16];
  if (!femu_crypto_random_bytes(id, sizeof(id))) return NULL;
  femu_rc_store_t *store = calloc(1, sizeof(*store));
  if (!store) return NULL;
  _Static_assert(sizeof(store->id) == 2U * sizeof(id) + 1U, "The zeroed ID field includes its terminator.");
  femu_svc_hex(id, sizeof(id), (uint8_t *)store->id);
  srv->remote_config[server] = store;
  return store;
}

/* Even an unpublished template needs a stable identity across restores. */
bool femu_rc_save(femu_rc_store_t *dst[2], femu_server_t *srv) {
  return femu_rc_get_store(srv, false) && femu_rc_get_store(srv, true) &&
         femu_rc_copy(dst, srv->remote_config);
}

/* Published versions are immutable. Each snapshot owns a private ring and shares the version arenas. */
bool femu_rc_copy(femu_rc_store_t *dst[2], femu_rc_store_t *const src[2]) {
  femu_rc_store_t *next[2] = {0};
  for (unsigned ns = 0; ns < 2; ns++) {
    if (!src[ns]) continue;
    next[ns] = malloc(sizeof(*next[ns]));
    if (!next[ns]) {
      femu_rc_clear(next);
      return false;
    }
    *next[ns] = *src[ns];
    for (unsigned i = 0; i < FEMU_RC_LIMIT; i++) {
      femu_rc_version_t *v = next[ns]->versions[i];
      if (!v) continue;
      uint32_t cur = atomic_load_explicit(&v->extra_owners, memory_order_relaxed);
      for (;;) {
        uint32_t owners = 0U;
        if (femu_rc_ownership(cur, true, &owners) == RC_TOO_MANY_OWNERS) {
          /* The suffix was copied but has not yet acquired any references. */
          for (unsigned j = i; j < FEMU_RC_LIMIT; j++) next[ns]->versions[j] = NULL;
          femu_rc_clear(next);
          return false;
        }
        if (atomic_compare_exchange_weak_explicit(&v->extra_owners, &cur, owners,
                                                  memory_order_relaxed, memory_order_relaxed)) {
          break;
        }
      }
    }
  }
  femu_rc_clear(dst);
  memcpy(dst, next, sizeof(next));
  return true;
}

femu_rc_version_t *femu_rc_find(femu_rc_store_t *s, uint64_t n) {
  if (!femu_rc_visible(s->head, n)) return NULL;
  return s->versions[femu_rc_slot(n)];
}

/* The server event loop owns both namespaces. Prepare every fallible operation before replacing the oldest slot. */
void femu_rc_append(femu_rc_store_t *s, femu_rc_version_t *v) {
  uint32_t slot = femu_rc_slot(v->number);
  femu_rc_release(s->versions[slot]);
  s->versions[slot] = v;
  s->head = v->number;
}

/* The reference's `value.parse::<f64>().is_ok_and(f64::is_finite)`: Rust's float grammar at any length. */
static bool numeric(femu_slice_t s, double *out) {
  return femu_parse_f64(s.ptr, s.len, out) && isfinite(*out);
}

static bool literal_ok(femu_arena_t *a, femu_slice_t type, femu_slice_t text) {
  if (rc_eq(type, "BOOLEAN"))
    return femu_svc_ieq(text.ptr, text.len, (const uint8_t *)"true", 4U) ||
           femu_svc_ieq(text.ptr, text.len, (const uint8_t *)"false", 5U);
  double number;
  if (rc_eq(type, "NUMBER")) return numeric(text, &number);
  femu_json_val_t json;
  return !rc_eq(type, "JSON") || femu_json_parse(text, a, &json) == FEMU_JSON_OK;
}

static bool wrong_text(rc_json_t *object, const char *field) {
  rc_json_t *v = rc_get(object, field);
  return femu_rc_optional_kind(v) != RC_MISSING && v->kind != FEMU_JSON_STRING;
}

static bool known(rc_json_t *conditions, size_t end, femu_slice_t name) {
  for (size_t i = 0; i < end; i++)
    if (femu_slice_eq(rc_text(rc_get(&conditions->u.array_val.items[i], "name")), name)) return true;
  return false;
}

#define FAIL(...) return femu_format_bounded(message, size, __VA_ARGS__)
#define INVALID(fmt, ...) FAIL("[VALIDATION_ERROR]: " fmt, __VA_ARGS__)
const char *femu_rc_validate_fields(femu_rc_version_t *v, char *message, size_t size, char field[128]) {
  rc_json_t *root = &v->root, *conditions = rc_get(root, "conditions"), *groups = rc_get(root, "parameterGroups");
  rc_json_t *params = rc_get(root, "parameters"), *version = rc_get(root, "version");
  if (root->kind != FEMU_JSON_OBJECT) return "template must be an object";
  for (size_t i = 0; i < rc_count(root); i++) {
    femu_slice_t k = root->u.object_val.members[i].key;
    if (!rc_eq(k, "version") && !rc_eq(k, "conditions") && !rc_eq(k, "parameters") && !rc_eq(k, "parameterGroups")) {
      strcpy(field, "remote_config");
      return femu_google_format(message, size, FEMU_GOOGLE_UNKNOWN, field, NULL, FEMU_GOOGLE_JSON, k);
    }
  }
  uint32_t shape = femu_rc_template_problem(femu_rc_optional_kind(version), femu_rc_optional_kind(conditions),
                                             femu_rc_optional_kind(params), femu_rc_optional_kind(groups));
  if (shape == RC_BAD_VERSION) return "version must be an object";
  if (shape == RC_BAD_CONDITIONS) return "conditions must be an array";
  if (shape == RC_BAD_PARAMETERS || shape == RC_BAD_GROUPS) {
    strcpy(field, "remote_config");
    const char *detail = shape == RC_BAD_PARAMETERS
        ? "Cannot bind a list to map for field 'parameters'." : "Cannot bind a list to map for field 'parameterGroups'.";
    return femu_google_format(message, size, FEMU_GOOGLE_INVALID, field, "Map", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(detail));
  }
  rc_json_t *description = rc_get(version, "description");
  if (description && description->kind != FEMU_JSON_NULL && description->kind != FEMU_JSON_STRING)
    return "version description must be a string";
  for (size_t i = 0; i < rc_count(conditions); i++) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    uint32_t problem = femu_rc_condition_problem(c->kind == FEMU_JSON_OBJECT, wrong_text(c, "name"),
                                                 wrong_text(c, "expression"), wrong_text(c, "tagColor"));
    if (problem == RC_BAD_CONDITION) return "condition must be an object";
    if (problem == RC_BAD_NAME) return "condition name must be a string";
    if (problem == RC_BAD_EXPRESSION) return "condition expression must be a string";
    if (problem == RC_BAD_COLOR) return "condition tagColor must be a string";
  }
  for (size_t i = 0; i < rc_count(groups); i++) {
    const femu_json_member_t *g = &groups->u.object_val.members[i];
    rc_json_t *map = rc_get(g->value, "parameters");
    if (g->value->kind != FEMU_JSON_OBJECT || (femu_rc_optional_kind(map) != RC_MISSING && map->kind != FEMU_JSON_OBJECT)) return "invalid parameter group";
    if (wrong_text(g->value,"description")) return "parameter group description must be a string";
  }
  for (size_t g = 0; g <= rc_count(groups); g++) {
    rc_json_t *map = g ? rc_get(groups->u.object_val.members[g-1].value, "parameters") : params;
    for (size_t i = 0; i < rc_count(map); i++) {
      const femu_json_member_t *entry = &map->u.object_val.members[i];
      femu_slice_t key = entry->key;
      rc_json_t *p = entry->value, *refs = rc_get(p, "conditionalValues");
      uint32_t problem = femu_rc_parameter_problem(p->kind == FEMU_JSON_OBJECT, femu_rc_optional_kind(refs),
                                                   wrong_text(p, "description"), wrong_text(p, "valueType"));
      if (problem == RC_BAD_PARAM) return "parameter must be an object";
      if (problem == RC_BAD_REFS) FAIL("parameter \"%.*s\" conditionalValues must be an object", RC_FMT(key));
      if (problem == RC_BAD_DESCRIPTION) return "parameter description must be a string";
      if (problem == RC_BAD_TYPE) return "parameter valueType must be a string";
      rc_json_t *kind = rc_get(p, "valueType");
      femu_slice_t t = rc_text(kind);
      uint32_t type = femu_rc_parameter_type(femu_rc_optional_kind(kind) != RC_MISSING, rc_eq(t, "STRING"), rc_eq(t, "PARAMETER_VALUE_TYPE_UNSPECIFIED"),
                                            rc_eq(t, "BOOLEAN"), rc_eq(t, "NUMBER"), rc_eq(t, "JSON"));
      if (type == RC_TYPE_INVALID) {
        if (g) FAIL("parameter \"%.*s\" has an unknown valueType \"%.*s\"", RC_FMT(key), RC_FMT(t));
        femu_google_indexed(field, 128, "remote_config.parameters", i, true, "value_type");
        return femu_google_format(message, size, FEMU_GOOGLE_INVALID, field,
                                  "type.googleapis.com/google.firebase.remoteconfig.v1.RemoteConfigParameter.ParameterValueType", FEMU_GOOGLE_JSON, t);
      }
      for (size_t j = 0; j <= rc_count(refs); j++) {
        rc_json_t *item = j ? refs->u.object_val.members[j-1].value : rc_get(p, "defaultValue");
        rc_json_t *value = rc_get(item, "value"), *use = rc_get(item, "useInAppDefault");
        uint32_t issue = femu_rc_item_problem(j ? item->kind : femu_rc_optional_kind(item), femu_rc_optional_kind(use),
                                             femu_rc_optional_kind(value), g != 0, j != 0);
        if (issue == RC_BAD_ITEM) FAIL("parameter \"%.*s\" value must be an object", RC_FMT(key));
        if (issue == RC_BAD_USE) FAIL("parameter \"%.*s\" useInAppDefault must be a boolean", RC_FMT(key));
        if (issue == RC_BAD_SCALAR || issue == RC_BAD_VALUE) {
          femu_slice_t wire;
          if (issue == RC_BAD_SCALAR && femu_json_write(value, &v->arena, &wire) == FEMU_JSON_OK) {
            femu_google_indexed(field, 128, "remote_config.parameters", i, true, "default_value.value");
            return femu_google_format(message, size, FEMU_GOOGLE_INVALID, field, "TYPE_STRING", FEMU_GOOGLE_LITERAL, wire);
          }
          return "parameter value must be a string";
        }
      }
    }
  }
  return NULL;
}

/* Field types are checked before If-Match. Semantic errors follow the precondition. */
const char *femu_rc_validate(femu_rc_version_t *v, char *message, size_t size) {
  rc_json_t *root = &v->root, *conditions = rc_get(root, "conditions"), *groups = rc_get(root, "parameterGroups");
  rc_json_t *params = rc_get(root, "parameters"), *description = rc_get(rc_get(root, "version"), "description");
  femu_slice_t note = rc_text(description);
  if (femu_auth_utf8_chars(note.ptr, note.len) > 1024)
    return "[VALIDATION_ERROR]: DESCRIPTION_EXCEEDS_MAXIMUM_SIZE Template version description is larger than the maximum size 1024.";
  size_t total = rc_count(params);
  for (size_t i = 0; i < rc_count(groups); i++) {
    const femu_json_member_t *g = &groups->u.object_val.members[i];
    if (femu_auth_utf8_chars(g->key.ptr, g->key.len) > 256) INVALID("KEY_TOO_LONG Group name %.*s is larger than the maximum name size 256", RC_FMT(g->key));
    femu_slice_t about = rc_text(rc_get(g->value, "description"));
    if (!femu_rc_description_fits(about.ptr, about.len, FEMU_RC_DESCRIPTION_MAX))
      INVALID("PARAM_GROUP_DESCRIPTION_EXCEEDS_MAXIMUM_SIZE Group [%.*s] has a description length that is too long. Expected description length should be [0,%u]. Found %zu.",
              RC_FMT(g->key), FEMU_RC_DESCRIPTION_MAX, femu_auth_utf8_chars(about.ptr, about.len));
    rc_json_t *map = rc_get(g->value, "parameters");
    size_t count = rc_count(map);
    if (count > SIZE_MAX - total) return "Out of memory";
    total += count;
  }
  size_t slots;
  uint32_t quota = femu_rc_quotas(total, rc_count(conditions), &slots);
  if (quota == RC_OVER_PARAMETERS) INVALID("PARAM_COUNT_TOO_LARGE The template has %zu parameters. The maximum number allowed is 3000.", total);
  if (quota == RC_OVER_CONDITIONS) INVALID("CONDITION_COUNT_TOO_LARGE The template has %zu conditions. The maximum number allowed is 2000.", rc_count(conditions));
  for (size_t i = 0; i < rc_count(conditions); ++i) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    femu_slice_t name = rc_text(rc_get(c, "name"));
    femu_slice_t expression = rc_text(rc_get(c, "expression"));
    uint32_t text = femu_rc_condition_text(name.len, femu_auth_utf8_chars(name.ptr, name.len),
                                           femu_fs_trim_start(name.ptr, name.len) == name.len,
                                           femu_fs_trim_start(expression.ptr, expression.len) == expression.len);
    if (text == RC_NAME_EMPTY) return "[VALIDATION_ERROR]: INVALID_CONDITION_NAME Invalid condition name: []";
    if (text == RC_NAME_TOO_LONG) INVALID("INVALID_CONDITION_NAME Condition name '%.*s' exceeds the maximum length of 256 characters", RC_FMT(name));
    if (text == RC_NAME_BLANK) return "condition name must be a nonempty string";
    if (text == RC_EXPRESSION_BLANK) return "condition expression must be a nonempty string";
    if (known(conditions, i, name)) INVALID("DUPLICATE_CONDITION_NAME Duplicate condition name: %.*s", RC_FMT(name));
  }
  femu_slice_t *keys = femu_arena_alloc(&v->arena, slots * sizeof(*keys));
  if (!keys) return "Out of memory";
  size_t used = 0;
  for (size_t g = 0; g <= rc_count(groups); ++g) {
    rc_json_t *map = g ? rc_get(groups->u.object_val.members[g-1].value, "parameters") : params;
    for (size_t i = 0; i < rc_count(map); ++i) {
      const femu_json_member_t *entry = &map->u.object_val.members[i];
      femu_slice_t key = entry->key;
      if (femu_auth_utf8_chars(key.ptr, key.len) > 256) INVALID("KEY_TOO_LONG Parameter key %.*s is larger than the maximum key size 256", RC_FMT(key));
      if (!femu_rc_key(key.ptr, key.len)) INVALID("INVALID_KEY Invalid parameter key: [%.*s]", RC_FMT(key));
      for (size_t j = 0; j < used; j++)
        if (femu_slice_eq(keys[j], key)) INVALID("DUPLICATE_KEY Duplicate parameter key: %.*s", RC_FMT(key));
      keys[used++] = key;
      rc_json_t *p = entry->value, *refs = rc_get(p, "conditionalValues");
      femu_slice_t t = rc_text(rc_get(p, "valueType")), about = rc_text(rc_get(p, "description"));
      if (!femu_rc_description_fits(about.ptr, about.len, FEMU_RC_DESCRIPTION_MAX))
        INVALID("DESCRIPTION_EXCEEDS_MAXIMUM_SIZE Parameter [%.*s] has a description length that is too long. Expected description length should be [0,%u]. Found %zu.",
              RC_FMT(key), FEMU_RC_DESCRIPTION_MAX, femu_auth_utf8_chars(about.ptr, about.len));
      for (size_t j = 0; j <= rc_count(refs); j++) {
        const femu_json_member_t *ref = j ? &refs->u.object_val.members[j-1] : NULL;
        if (ref && !known(conditions, rc_count(conditions), ref->key))
          INVALID("[%.*s] are not valid condition names. All keys in all conditional value maps must be valid condition names.", RC_FMT(ref->key));
        rc_json_t *item = ref ? ref->value : rc_get(p, "defaultValue");
        rc_json_t *value = rc_get(item, "value"), *use = rc_get(item, "useInAppDefault");
        size_t fields = femu_rc_value_fields(rc_count(item), value && value->kind == FEMU_JSON_NULL,
                                             use && use->kind == FEMU_JSON_NULL);
        uint32_t action = femu_rc_literal_action(femu_rc_optional_kind(use) != RC_MISSING,
                                                 femu_rc_optional_kind(value) != RC_MISSING, ref != NULL, fields);
        if (action == RC_CONFLICT_REF) FAIL("parameter \"%.*s\" has an invalid value for condition \"%.*s\"", RC_FMT(key), RC_FMT(ref->key));
        if (action == RC_CONFLICT_DEFAULT) FAIL("parameter \"%.*s\" has an invalid defaultValue", RC_FMT(key));
        if (action == RC_VALUE_CHECK && !literal_ok(&v->arena, t, rc_text(value)))
          INVALID("PARAM_VALUE_TYPE_MISMATCH Parameter [%.*s] is of type %.*s, which does not match value [%.*s]", RC_FMT(key), RC_FMT(t), RC_FMT(rc_text(value)));
      }
    }
  }
  return NULL;
}
#undef FAIL
#undef INVALID

static void skip(femu_slice_t *s, size_t n) {
  if (n) s->ptr += n;
  s->len -= n;
}

static bool take(femu_slice_t *s, const char *prefix) {
  size_t at = femu_fs_trim_start(s->ptr, s->len), used;
  bool matched = femu_rc_take_at(s->ptr, s->len, at, (const uint8_t *)prefix, strlen(prefix), &used);
  skip(s, used);
  return matched;
}

static bool quoted(femu_slice_t *s, femu_slice_t *value) {
  if (!take(s, "'")) return false;
  size_t end = femu_svc_find(s->ptr, 0U, s->len, 39U);
  if (end == s->len) return false;
  *value = femu_slice_from_bytes(s->ptr, end);
  skip(s, value->len + 1);
  return true;
}

static bool micro(femu_slice_t *s, uint64_t *value) {
  take(s, "");
  if (!s->len || !FEMU_RC_DIGIT(*s->ptr)) return false;
  uint64_t whole = 0, fraction = 0;
  while (s->len && FEMU_RC_DIGIT(*s->ptr)) {
    if (!femu_rc_whole(whole, (uint8_t)(*s->ptr - '0'), false, &whole)) return false;
    skip(s, 1);
  }
  if (s->len && *s->ptr == '.') {
    skip(s, 1);
    if (!s->len || !FEMU_RC_DIGIT(*s->ptr)) return false;
    uint64_t scale = 1000000ULL;
    while (scale > 1ULL && s->len && FEMU_RC_DIGIT(*s->ptr)) {
      fraction = femu_rc_fraction(fraction, scale, (uint8_t)(*s->ptr - '0'), &scale);
      skip(s, 1);
    }
  }
  return femu_rc_scaled(whole, fraction, value) && *value <= 100000000ULL;
}

static bool percent(femu_slice_t *s, femu_slice_t instance) {
  femu_slice_t seed = {0};
  bool seeded = take(s, "(");
  if (seeded && (!quoted(s, &seed) || !take(s, ")"))) return false;
  femu_sha256_ctx_t hash;
  femu_sha256_init(&hash);
  if (seed.len) {
    femu_sha256_update(&hash, seed.ptr, seed.len);
    femu_sha256_update(&hash, (const uint8_t *)".", 1);
  }
  femu_sha256_update(&hash, instance.ptr, instance.len);
  uint8_t bytes[32];
  femu_sha256_final(&hash, bytes);
  uint64_t at = femu_rc_rollout(bytes, sizeof(bytes)), lo, hi;
  if (take(s, "<=")) return micro(s, &hi) && femu_rc_rollout_match(at, seeded, false, 0U, true, hi);
  if (!seeded) return false;
  if (take(s, ">")) return micro(s, &lo) && femu_rc_rollout_match(at, true, true, lo, false, 0U);
  return take(s, "between") && micro(s, &lo) && take(s, "and") && micro(s, &hi) && femu_rc_rollout_match(at, true, true, lo, true, hi);
}

static bool signal_matches(femu_slice_t *s, rc_json_t *signals, femu_arena_t *arena) {
  femu_slice_t key, target;
  if (!take(s, "app") || !take(s, ".") || !take(s, "customSignal") || !take(s, "[") ||
      !quoted(s, &key) || !take(s, "]") || !signals || signals->kind != FEMU_JSON_OBJECT) return false;
  rc_json_t *signal = femu_json_object_get(signals, key);
  uint32_t action = femu_rc_signal_action(signal ? signal->kind : RC_MISSING);
  if (action == RC_SIGNAL_REJECT) return false;
  femu_slice_t actual = rc_text(signal);
  if (action == RC_SIGNAL_JSON && femu_json_write(signal, arena, &actual)) return false;
  if (take(s, ".")) {
    bool exact = take(s, "exactlyMatches"), negate = !exact && take(s, "notContains");
    if ((!exact && !negate && !take(s, "contains")) || !take(s, "(") || !take(s, "[")) return false;
    bool found = false;
    do {
      if (!quoted(s, &target)) return false;
      if (exact) found |= femu_svc_same(actual.ptr, actual.len, target.ptr, target.len);
      else if (!found) found = femu_rtdb_rest_contains(actual.ptr, actual.len, target.ptr, target.len, false);
    } while (take(s, ","));
    return take(s, "]") && take(s, ")") && found != negate;
  }
  take(s, "");
  size_t consumed;
  uint32_t op = femu_rc_operator(s->len ? s->ptr[0] : 0U, s->len >= 2U ? s->ptr[1] : 0U, &consumed);
  skip(s, consumed);
  take(s, "");
  size_t number = femu_rc_number_end(s->ptr, s->len);
  target = femu_slice_from_bytes(s->ptr, number);
  skip(s, number);
  size_t start = femu_rc_trim_start(actual.ptr, actual.len);
  actual.len = femu_rc_trim_end(actual.ptr, start, actual.len);
  skip(&actual, start);
  double x, y;
  if (op == RC_NO_OPERATOR || !numeric(actual, &x) || !numeric(target, &y)) return false;
  return femu_rc_compare(op, x < y ? -1 : x > y ? 1 : 0);
}

bool femu_rc_matches(femu_slice_t s, rc_json_t *signals, femu_slice_t instance, femu_arena_t *arena) {
  if (femu_svc_find(s.ptr, 0U, s.len, 34U) < s.len || femu_svc_find(s.ptr, 0U, s.len, 92U) < s.len) return false;
  do {
    if (take(&s, "percent") ? !percent(&s, instance) : !signal_matches(&s, signals, arena)) return false;
  } while (take(&s, "&&"));
  return s.len == 0;
}
