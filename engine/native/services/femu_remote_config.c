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
#include "femu_rc_client.h"
#include "femu_re2.h"
#include "femu_calendar_zone.h"
#include "femu_storage_clock_plan.h"
#include "femu_rc_lex.h"
#include "femu_rtdb_rest_scan.h"
#include "femu_svc_text_out.h"
#include "femu_svc_ascii.h"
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
    rc_json_t *color = rc_get(c, "tagColor");
    if (color && color->kind != FEMU_JSON_NULL) {
      static const char *const colors[] = {
          "CONDITION_DISPLAY_COLOR_UNSPECIFIED", "BLUE", "BROWN", "CYAN", "DEEP_ORANGE", "GREEN",
          "INDIGO", "LIME", "ORANGE", "PINK", "PURPLE", "TEAL"};
      if (problem == RC_BAD_COLOR) {
        femu_google_indexed(field, 128, "remote_config.conditions", i, false, "tag_color");
        return "condition tagColor must be a string";
      }
      femu_slice_t value = rc_text(color);
      size_t j = 0;
      while (j < sizeof(colors) / sizeof(colors[0]) &&
             !femu_svc_ieq(value.ptr, value.len, (const uint8_t *)colors[j], strlen(colors[j]))) j++;
      if (j == sizeof(colors) / sizeof(colors[0])) {
        femu_google_indexed(field, 128, "remote_config.conditions", i, false, "tag_color");
        return femu_google_format(message, size, FEMU_GOOGLE_INVALID, field,
                                  "type.googleapis.com/google.firebase.remoteconfig.v1.ConditionDisplayColor", FEMU_GOOGLE_JSON, value);
      }
      /* Canonicalize the parsed version before either validation-only output or publication. */
      ((femu_json_val_t *)color)->u.str_val = femu_slice_from_cstr(colors[j]);
    }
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

static bool percent(femu_slice_t *s, femu_slice_t instance, bool *value) {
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
  if (take(s, "<=")) {
    if (!micro(s, &hi)) return false;
    *value = femu_rc_rollout_match(at, seeded, false, 0U, true, hi);
  } else if (seeded && take(s, ">")) {
    if (!micro(s, &lo)) return false;
    *value = femu_rc_rollout_match(at, true, true, lo, false, 0U);
  } else {
    if (!seeded || !take(s, "between") || !micro(s, &lo) || !take(s, "and") || !micro(s, &hi) || lo > hi) return false;
    *value = femu_rc_rollout_match(at, true, true, lo, true, hi);
  }
  return true;
}

static bool signal_matches(femu_slice_t *s, rc_json_t *signals, femu_arena_t *arena, bool *value) {
  femu_slice_t key, target;
  if (!take(s, "app") || !take(s, ".") || !take(s, "customSignal") || !take(s, "[") ||
      !quoted(s, &key) || !take(s, "]")) return false;
  rc_json_t *signal = signals && signals->kind == FEMU_JSON_OBJECT ? femu_json_object_get(signals, key) : NULL;
  uint32_t action = femu_rc_signal_action(signal ? signal->kind : RC_MISSING);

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
    if (!take(s, "]") || !take(s, ")")) return false;
    *value = action != RC_SIGNAL_REJECT && found != negate;
    return true;
  }
  take(s, "");
  size_t consumed;
  uint32_t op = femu_rc_operator(s->len ? s->ptr[0] : 0U, s->len >= 2U ? s->ptr[1] : 0U, &consumed);
  skip(s, consumed);
  take(s, "");
  size_t number = femu_rc_number_end(s->ptr, s->len);
  target = femu_slice_from_bytes(s->ptr, number);
  skip(s, number);
  double x, y;
  if (op == RC_NO_OPERATOR || !numeric(target, &y)) return false;
  if (action == RC_SIGNAL_REJECT) return true;
  size_t start = femu_rc_trim_start(actual.ptr, actual.len);
  actual.len = femu_rc_trim_end(actual.ptr, start, actual.len);
  skip(&actual, start);
  *value = numeric(actual, &x) && femu_rc_compare(op, x < y ? -1 : x > y ? 1 : 0);
  return true;
}

static bool rc_client_date(femu_slice_t *s, const femu_rc_client_t *client, uint32_t op, bool *value) {
  femu_slice_t target;
  femu_i128_t when;
  if (!take(s, "dateTime") || !take(s, "(") || !quoted(s, &target)) return false;
  rc_json_t *tz = client->input ? rc_get(client->input, "timeZone") : NULL;
  if (!tz && client->input) tz = rc_get(client->input, "time_zone");
  femu_slice_t zone = rc_text(tz);
  bool explicit_zone = take(s, ",");
  if (explicit_zone && (!quoted(s, &zone) || !zone.len)) return false;
  if (!take(s, ")")) return false;
  bool wall_time = femu_parse_rfc3339(target, &when, NULL) != FEMU_CLOCK_OK;
  if (wall_time) {
    char local[48];
    if (!target.len || target.len >= sizeof local) return false;
    memcpy(local, target.ptr, target.len);
    local[target.len] = 'Z';
    if (femu_parse_rfc3339(femu_slice_from_bytes((const uint8_t *)local, target.len + 1), &when, NULL) != FEMU_CLOCK_OK)
      return false;
  }
  /* An explicit zone must exist even when the timestamp already fixes the instant. */
  if (explicit_zone || (wall_time && zone.len)) {
    char name[256];
    if (zone.len >= sizeof name || memchr(zone.ptr, 0, zone.len)) return false;
    memcpy(name, zone.ptr, zone.len);
    name[zone.len] = 0;
    femu_fn_schedule_t rules;
    if (!femu_calendar_zone_open(name, &rules)) return false;
    if (wall_time) {
      int64_t wall = femu_storage_unix_seconds(when.hi, when.lo);
      int64_t delta = femu_calendar_utc(&rules, wall) - wall;
      if (!femu_i128_checked_add(when, femu_i128_from_sec_nanos(delta, 0), &when)) return false;
    }
  }
  *value = femu_rc_compare(op, femu_i128_cmp(client->now, when));
  return true;
}

typedef enum { CLIENT_COUNTRY, CLIENT_LANGUAGE, CLIENT_ID, CLIENT_VERSION, CLIENT_BUILD } rc_client_field_t;

/* Split and validate one operand before comparing. A malformed client value is a miss,
 * while a malformed condition must invalidate even a negated or disjoined branch. */
static bool rc_version_parts(femu_slice_t input, bool version, bool dotted, femu_slice_t *core, femu_slice_t *pre) {
  *core = input;
  *pre = (femu_slice_t){0};
  femu_slice_t metadata = {0};
  if (version) {
    size_t plus = femu_svc_find(input.ptr, 0, input.len, '+');
    if (plus < input.len) {
      if (plus + 1 == input.len) return false;
      metadata = femu_slice_from_bytes(input.ptr + plus + 1, input.len - plus - 1);
    }
    core->len = femu_svc_find(input.ptr, 0, plus, '-');
    if (core->len < plus) {
      if (core->len + 1 == plus) return false;
      *pre = femu_slice_from_bytes(input.ptr + core->len + 1, plus - core->len - 1);
    }
  }
  if (!core->len) return false;
  femu_slice_t parts[] = {*core, *pre, metadata};
  for (unsigned i = 0; i < 3; ++i) {
    femu_slice_t part = parts[i];
    while (part.len) {
      size_t n = i ? femu_rc_word_end(part.ptr, part.len, 0, true) : femu_rc_digits(part.ptr, part.len);
      if (!n || (i && memchr(part.ptr, '_', n))) return false;
      skip(&part, n);
      if (!femu_rc_component_more(dotted, part.len, part.len ? *part.ptr : 0)) return false;
      if (part.len) skip(&part, 1);
    }
  }
  return true;
}

/* Both operands have passed rc_version_parts. Missing core components count as zero. */
static int rc_version_order(femu_slice_t core[2], femu_slice_t pre[2]) {
  int order = 0;
  for (unsigned phase = 0; phase < 2; phase++) {
    femu_slice_t *part = phase ? pre : core;
    bool first = true;
    while (part[0].len || part[1].len) {
      femu_slice_t item[2] = {0};
      bool numeric[2] = {false, false};
      for (size_t i = 0; i < 2; i++) {
        if (!part[i].len) continue;
        size_t n = phase ? femu_rc_word_end(part[i].ptr, part[i].len, 0, true) : femu_rc_digits(part[i].ptr, part[i].len);
        item[i] = femu_slice_from_bytes(part[i].ptr, n);
        numeric[i] = femu_rc_digits(item[i].ptr, n) == n;
        if (!phase) skip(&item[i], femu_rc_zero_prefix(item[i].ptr, n));
        skip(&part[i], n);
        if (part[i].len) skip(&part[i], 1);
      }
      if (!order) {
        int lexical = femu_slice_cmp(item[0], item[1]);
        order = femu_rc_component_order(item[0].len, item[1].len, lexical);
        if (phase) order = femu_rc_prerelease_order(first, item[0].len != 0, item[1].len != 0,
                                                     numeric[0], numeric[1], order, lexical);
      }
      first = false;
    }
  }
  return order;
}

static bool rc_client_field(femu_slice_t *s, const femu_rc_client_t *client, rc_client_field_t kind,
                            uint32_t op, bool list, bool *value) {
  femu_slice_t target;
  bool country = kind == CLIENT_COUNTRY, language = kind == CLIENT_LANGUAGE, id = kind == CLIENT_ID;
  bool version = kind == CLIENT_VERSION, build = kind == CLIENT_BUILD;
  static const char *const keys[][2] = {
    [CLIENT_COUNTRY] = {"countryCode", "country_code"}, [CLIENT_LANGUAGE] = {"languageCode", "language_code"},
    [CLIENT_ID] = {"appId", "app_id"}, [CLIENT_VERSION] = {"appVersion", "app_version"}, [CLIENT_BUILD] = {"appBuild", "app_build"}
  };
  rc_json_t *field = client->input ? rc_get(client->input, keys[kind][0]) : NULL;
  if (!field && client->input) field = rc_get(client->input, keys[kind][1]);
  femu_slice_t actual = rc_text(field);
  if (build || version) {
    if (list) return false;
    if (field && (field->kind == FEMU_JSON_INT64 || field->kind == FEMU_JSON_UINT64) &&
        femu_json_write(field, client->arena, &actual)) return false;
    bool method = op == RC_NO_OPERATOR;
    bool exact = method && take(s, "exactlyMatches");
    bool contains = method && !exact && take(s, "contains");
    bool exclude = method && !exact && !contains && take(s, "notContains");
    bool regex = method && !exact && !contains && !exclude && take(s, "matches");
    bool numeric = !exact && !contains && !exclude && !regex;
    if (method && numeric) {
      size_t used;
      op = femu_rc_operator(s->len ? s->ptr[0] : 0, s->len > 1 ? s->ptr[1] : 0, &used);
      if (op == RC_NO_OPERATOR) return false;
      skip(s, used);
    }
    if (method && (!take(s, "(") || !take(s, "["))) return false;
    bool negate = exclude || op == RC_NE, found = false;
    femu_slice_t left = {0}, prerelease = {0};
    bool valid = numeric ? rc_version_parts(actual, version, version || method, &left, &prerelease) : actual.len != 0;
    do {
      if (!quoted(s, &target)) {
        if (method && !build) return false;
        size_t n = method ? femu_rc_digits(s->ptr, s->len) : femu_rc_numeric_end(s->ptr, 0, s->len);
        if (!n) return false;
        target = femu_slice_from_bytes(s->ptr, n);
        skip(s, n);
      }
      if (regex) {
        femu_re2_prog_t re;
        if (femu_re2_compile(target, &re) != FEMU_RE2_OK) return false;
        femu_re2_iter_t *it = NULL;
        bool match = false;
        femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U] = {0};
        femu_re2_err_t err = FEMU_RE2_OK;
        if (valid) err = femu_re2_iter_init(&re, actual, 0, &it);
        if (it) {
          err = femu_re2_iter_next(it, groups, &match);
          femu_re2_iter_destroy(it);
        }
        femu_re2_destroy(&re);
        if (err != FEMU_RE2_OK) return false;
        found |= match;
      } else if (exact) found |= femu_slice_eq(actual, target);
      else if (contains || exclude) found |= femu_rtdb_rest_contains(actual.ptr, actual.len, target.ptr, target.len, false);
      else {
        femu_slice_t core[2] = {left}, pre[2] = {prerelease};
        if (!rc_version_parts(target, version, version || method, &core[1], &pre[1])) return false;
        if (method && pre[1].len) return false;
        if (!valid) continue;
        int order = rc_version_order(core, pre);
        found |= femu_rc_compare(negate ? RC_EQ : op, order);
      }
    } while (method && take(s, ","));
    if (method && (!take(s, "]") || !take(s, ")"))) return false;
    *value = valid && (found != negate);
  } else {
    if (op != RC_EQ && op != RC_NE) return false;
    if (country && actual.len != 2) actual.len = 0;
    do {
      if (!quoted(s, &target)) return false;
      if (id) *value |= femu_slice_eq(actual, target);
      else if (femu_rc_locale_size(actual.len, target.len, language, actual.len > target.len ? actual.ptr[target.len] : 0))
        *value |= !strncasecmp((const char *)actual.ptr, (const char *)target.ptr, target.len);
    } while (list && take(s, ","));
    if (list && !take(s, "]")) return false;
    *value = actual.len && (*value != (op == RC_NE));
  }
  return true;
}

static bool rc_client_atom(femu_slice_t *cursor, const femu_rc_client_t *client, bool *value) {
  femu_slice_t s = *cursor;
  femu_slice_t start = s;
  bool app = take(&s, "app");
  bool device = !app && take(&s, "device");
  bool date = !app && !device && take(&s, "dateTime");
  if (!date && !take(&s, ".")) return false;
  if (app && take(&s, "customSignal")) {
    s = start;
    if (!signal_matches(&s, client->signals, client->arena, value)) return false;
  } else {
    bool country = device && take(&s, "country");
    bool language = device && !country && take(&s, "language");
    bool id = app && take(&s, "id");
    bool version = app && !id && take(&s, "version");
    bool build = app && !id && !version && take(&s, "build");
    if (!date && !country && !language && !id && !version && !build) return false;
    bool separated = femu_fs_trim_start(s.ptr, s.len) != 0;
    bool method = (version || build) && take(&s, ".");
    bool list = !method && separated && take(&s, "in");
    take(&s, "");
    size_t used = 0;
    uint32_t op = method ? RC_NO_OPERATOR : list ? RC_EQ : femu_rc_operator(s.len ? s.ptr[0] : 0, s.len > 1 ? s.ptr[1] : 0, &used);
    if ((!method && op == RC_NO_OPERATOR) || (list && !take(&s, "["))) return false;
    skip(&s, used);
    if (date) {
      if (list || !rc_client_date(&s, client, op, value)) return false;
    } else {
      rc_client_field_t kind = country ? CLIENT_COUNTRY : language ? CLIENT_LANGUAGE : id ? CLIENT_ID :
                               version ? CLIENT_VERSION : CLIENT_BUILD;
      if (!rc_client_field(&s, client, kind, op, list, value)) return false;
    }
  }
  *cursor = s;
  return true;
}

/* Each frame accumulates an OR of AND terms. Parse both sides even if the left side decides the value. */
bool femu_rc_evaluate(femu_slice_t s, const femu_rc_client_t *client, bool *supported) {
  struct frame { bool any, all, negate; } stack[64] = {{.all = true}};
  size_t depth = 0;
  *supported = false;
  for (;;) {
    struct frame *f = &stack[depth];
    while (take(&s, "!")) f->negate = !f->negate;
    if (take(&s, "(")) {
      if (++depth == sizeof stack / sizeof *stack) return false;
      stack[depth] = (struct frame){.all = true};
      continue;
    }
    bool value = false;
    if (take(&s, "true")) value = true;
    else if (take(&s, "false")) value = false;
    else if (take(&s, "percent")) {
      if (!percent(&s, client->instance, &value)) return false;
    } else if (!rc_client_atom(&s, client, &value)) return false;
    for (;;) {
      f->all = femu_rc_boolean(false, f->all, value != f->negate);
      f->negate = false;
      if (take(&s, "&&")) break;
      f->any = femu_rc_boolean(true, f->any, f->all);
      if (take(&s, "||")) { f->all = true; break; }
      if (!depth) {
        *supported = !s.len;
        return *supported && f->any;
      }
      if (!take(&s, ")")) return false;
      value = f->any;
      f = &stack[--depth];
    }
  }
}

bool femu_rc_matches(femu_slice_t s, rc_json_t *signals, femu_slice_t instance, femu_arena_t *arena) {
  femu_rc_client_t client = {.signals = signals, .instance = instance, .arena = arena};
  bool supported;
  return femu_rc_evaluate(s, &client, &supported);
}
