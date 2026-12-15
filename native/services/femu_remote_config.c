#include "femu_remote_config.h"
#include "femu_google_json.h"
#include "femu_services_internal.h"
#include "femu_crypto.h"
#include <ctype.h>
#include <math.h>
#include <strings.h>

void femu_rc_release(femu_rc_version_t *v) {
  if (v) {
    if (v->extra_owners) {
      v->extra_owners--;
      return;
    }
    femu_arena_destroy(&v->arena);
    free(v);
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
  for (size_t i = 0; i < sizeof(id); i++) snprintf(store->id + 2*i, 3, "%02x", id[i]);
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
      if (v) v->extra_owners++;
    }
  }
  femu_rc_clear(dst);
  memcpy(dst, next, sizeof(next));
  return true;
}

femu_rc_version_t *femu_rc_find(femu_rc_store_t *s, uint64_t n) {
  uint64_t oldest = s->head < FEMU_RC_LIMIT ? 1 : s->head - (FEMU_RC_LIMIT - 1);
  if (n < oldest || n > s->head) return NULL;
  return s->versions[femu_rc_slot(n)];
}

/* The server event loop owns both namespaces. Prepare every fallible operation before replacing the oldest slot. */
void femu_rc_append(femu_rc_store_t *s, femu_rc_version_t *v) {
  uint32_t slot = femu_rc_slot(v->number);
  femu_rc_release(s->versions[slot]);
  s->versions[slot] = v;
  s->head = v->number;
}

static size_t characters(femu_slice_t s) {
  size_t n = 0;
  for (size_t i = 0; i < s.len; i++) n += (s.ptr[i] & 192U) != 128U;
  return n;
}

static bool numeric(femu_slice_t s, double *out) {
  if (!s.len || s.len > 1024 || isspace(s.ptr[0])) return false;
  char buf[1025], *end;
  memcpy(buf, s.ptr, s.len);
  buf[s.len] = 0;
  *out = strtod(buf, &end);
  return end == buf + s.len && isfinite(*out) && !strpbrk(buf, "xX");
}

static bool literal_ok(femu_arena_t *a, femu_slice_t type, femu_slice_t text) {
  if (rc_eq(type, "BOOLEAN"))
    return (text.len == 4 && !strncasecmp((const char *)text.ptr, "true", 4)) ||
           (text.len == 5 && !strncasecmp((const char *)text.ptr, "false", 5));
  double number;
  if (rc_eq(type, "NUMBER")) return numeric(text, &number);
  femu_json_val_t json;
  return !rc_eq(type, "JSON") || femu_json_parse(text, a, &json) == FEMU_JSON_OK;
}

static bool wrong_text(rc_json_t *object, const char *field) {
  rc_json_t *v = rc_get(object,field);
  return v && v->kind != FEMU_JSON_STRING;
}

static bool blank(femu_slice_t s) {
  for (size_t i = 0; i < s.len; ++i) if (!isspace(s.ptr[i])) return false;
  return true;
}

static bool known(rc_json_t *conditions, size_t end, femu_slice_t name) {
  for (size_t i = 0; i < end; i++)
    if (femu_slice_eq(rc_text(rc_get(&conditions->u.array_val.items[i], "name")), name)) return true;
  return false;
}

#define FAIL(...) do { snprintf(message, size, __VA_ARGS__); return message; } while (0)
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
  if (version && version->kind != FEMU_JSON_OBJECT) return "version must be an object";
  if (conditions && conditions->kind != FEMU_JSON_ARRAY) return "conditions must be an array";
  if ((groups && groups->kind != FEMU_JSON_OBJECT) || (params && params->kind != FEMU_JSON_OBJECT)) {
    strcpy(field, "remote_config");
    const char *detail = params && params->kind != FEMU_JSON_OBJECT
        ? "Cannot bind a list to map for field 'parameters'." : "Cannot bind a list to map for field 'parameterGroups'.";
    return femu_google_format(message, size, FEMU_GOOGLE_INVALID, field, "Map", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(detail));
  }
  rc_json_t *description = rc_get(version, "description");
  if (description && description->kind != FEMU_JSON_NULL && description->kind != FEMU_JSON_STRING)
    return "version description must be a string";
  for (size_t i = 0; i < rc_count(conditions); i++) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    if (c->kind != FEMU_JSON_OBJECT) return "condition must be an object";
    if (wrong_text(c,"name")) return "condition name must be a string";
    if (wrong_text(c,"expression")) return "condition expression must be a string";
    if (wrong_text(c,"tagColor")) return "condition tagColor must be a string";
  }
  for (size_t i = 0; i < rc_count(groups); i++) {
    const femu_json_member_t *g = &groups->u.object_val.members[i];
    rc_json_t *map = rc_get(g->value, "parameters");
    if (g->value->kind != FEMU_JSON_OBJECT || (map && map->kind != FEMU_JSON_OBJECT)) return "invalid parameter group";
    if (wrong_text(g->value,"description")) return "parameter group description must be a string";
  }
  for (size_t g = 0; g <= rc_count(groups); g++) {
    rc_json_t *map = g ? rc_get(groups->u.object_val.members[g-1].value, "parameters") : params;
    for (size_t i = 0; i < rc_count(map); i++) {
      const femu_json_member_t *entry = &map->u.object_val.members[i];
      femu_slice_t key = entry->key;
      rc_json_t *p = entry->value, *refs = rc_get(p, "conditionalValues");
      if (p->kind != FEMU_JSON_OBJECT) return "parameter must be an object";
      if (refs && refs->kind != FEMU_JSON_OBJECT) FAIL("parameter \"%.*s\" conditionalValues must be an object", RC_FMT(key));
      if (wrong_text(p,"description")) return "parameter description must be a string";
      if (wrong_text(p,"valueType")) return "parameter valueType must be a string";
      femu_slice_t t = rc_text(rc_get(p, "valueType"));
      if (rc_get(p, "valueType") && !rc_eq(t,"STRING") && !rc_eq(t,"PARAMETER_VALUE_TYPE_UNSPECIFIED") &&
          !rc_eq(t,"BOOLEAN") && !rc_eq(t,"NUMBER") && !rc_eq(t,"JSON")) {
        if (g) FAIL("parameter \"%.*s\" has an unknown valueType \"%.*s\"", RC_FMT(key), RC_FMT(t));
        femu_google_indexed(field, 128, "remote_config.parameters", i, true, "value_type");
        return femu_google_format(message, size, FEMU_GOOGLE_INVALID, field,
                                  "type.googleapis.com/google.firebase.remoteconfig.v1.RemoteConfigParameter.ParameterValueType", FEMU_GOOGLE_JSON, t);
      }
      for (size_t j = 0; j <= rc_count(refs); j++) {
        rc_json_t *item = j ? refs->u.object_val.members[j-1].value : rc_get(p, "defaultValue");
        if (item && item->kind != FEMU_JSON_OBJECT) FAIL("parameter \"%.*s\" value must be an object", RC_FMT(key));
        rc_json_t *value = rc_get(item, "value"), *use = rc_get(item, "useInAppDefault");
        if (use && use->kind != FEMU_JSON_BOOL) FAIL("parameter \"%.*s\" useInAppDefault must be a boolean", RC_FMT(key));
        if (value && value->kind != FEMU_JSON_STRING) {
          femu_slice_t wire;
          bool scalar = value->kind == FEMU_JSON_BOOL || value->kind == FEMU_JSON_INT64 ||
                        value->kind == FEMU_JSON_UINT64 || value->kind == FEMU_JSON_DOUBLE;
          if (!g && !j && scalar && femu_json_write(value, &v->arena, &wire) == FEMU_JSON_OK) {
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
  if (characters(rc_text(description)) > 1024)
    return "[VALIDATION_ERROR]: DESCRIPTION_EXCEEDS_MAXIMUM_SIZE Template version description is larger than the maximum size 1024.";
  size_t total = rc_count(params);
  for (size_t i = 0; i < rc_count(groups); i++) {
    const femu_json_member_t *g = &groups->u.object_val.members[i];
    if (characters(g->key) > 256) INVALID("KEY_TOO_LONG Group name %.*s is larger than the maximum name size 256", RC_FMT(g->key));
    rc_json_t *map = rc_get(g->value, "parameters");
    total += rc_count(map);
  }
  if (total > 3000) INVALID("PARAM_COUNT_TOO_LARGE The template has %zu parameters. The maximum number allowed is 3000.", total);
  if (rc_count(conditions) > 2000) INVALID("CONDITION_COUNT_TOO_LARGE The template has %zu conditions. The maximum number allowed is 2000.", rc_count(conditions));
  for (size_t i = 0; i < rc_count(conditions); ++i) {
    rc_json_t *c = &conditions->u.array_val.items[i];
    femu_slice_t name = rc_text(rc_get(c, "name"));
    if (!name.len) return "[VALIDATION_ERROR]: INVALID_CONDITION_NAME Invalid condition name: []";
    if (characters(name) > 256) INVALID("INVALID_CONDITION_NAME Condition name '%.*s' exceeds the maximum length of 256 characters", RC_FMT(name));
    if (blank(name)) return "condition name must be a nonempty string";
    if (blank(rc_text(rc_get(c, "expression")))) return "condition expression must be a nonempty string";
    if (known(conditions, i, name)) INVALID("DUPLICATE_CONDITION_NAME Duplicate condition name: %.*s", RC_FMT(name));
  }
  femu_slice_t *keys = femu_arena_alloc(&v->arena, (total + 1) * sizeof(*keys));
  if (!keys) return "Out of memory";
  size_t used = 0;
  for (size_t g = 0; g <= rc_count(groups); ++g) {
    rc_json_t *map = g ? rc_get(groups->u.object_val.members[g-1].value, "parameters") : params;
    for (size_t i = 0; i < rc_count(map); ++i) {
      const femu_json_member_t *entry = &map->u.object_val.members[i];
      femu_slice_t key = entry->key;
      if (characters(key) > 256) INVALID("KEY_TOO_LONG Parameter key %.*s is larger than the maximum key size 256", RC_FMT(key));
      bool valid = key.len > 0;
      for (size_t j = 0; j < key.len; j++)
        valid &= key.ptr[j] == '_' || isalpha(key.ptr[j]) || (j && isdigit(key.ptr[j]));
      if (!valid) INVALID("INVALID_KEY Invalid parameter key: [%.*s]", RC_FMT(key));
      for (size_t j = 0; j < used; j++)
        if (femu_slice_eq(keys[j], key)) INVALID("DUPLICATE_KEY Duplicate parameter key: %.*s", RC_FMT(key));
      keys[used++] = key;
      rc_json_t *p = entry->value, *refs = rc_get(p, "conditionalValues");
      femu_slice_t t = rc_text(rc_get(p, "valueType"));
      for (size_t j = 0; j <= rc_count(refs); j++) {
        const femu_json_member_t *ref = j ? &refs->u.object_val.members[j-1] : NULL;
        if (ref && !known(conditions, rc_count(conditions), ref->key))
          INVALID("[%.*s] are not valid condition names. All keys in all conditional value maps must be valid condition names.", RC_FMT(ref->key));
        rc_json_t *item = ref ? ref->value : rc_get(p, "defaultValue");
        rc_json_t *value = rc_get(item, "value"), *use = rc_get(item, "useInAppDefault");
        if (use && value && ref) FAIL("parameter \"%.*s\" has an invalid value for condition \"%.*s\"", RC_FMT(key), RC_FMT(ref->key));
        if (use && value) FAIL("parameter \"%.*s\" has an invalid defaultValue", RC_FMT(key));
        if ((value || (!j && !rc_count(item))) && !literal_ok(&v->arena, t, rc_text(value)))
          INVALID("PARAM_VALUE_TYPE_MISMATCH Parameter [%.*s] is of type %.*s, which does not match value [%.*s]", RC_FMT(key), RC_FMT(t), RC_FMT(rc_text(value)));
      }
    }
  }
  return NULL;
}
#undef FAIL
#undef INVALID

static void skip(femu_slice_t *s, size_t n) {
  s->ptr += n;
  s->len -= n;
}

static bool take(femu_slice_t *s, const char *prefix) {
  while (s->len && isspace(*s->ptr)) skip(s, 1);
  size_t n = strlen(prefix);
  if (s->len < n || memcmp(s->ptr, prefix, n)) return false;
  skip(s, n);
  return true;
}

static bool quoted(femu_slice_t *s, femu_slice_t *value) {
  if (!take(s, "'")) return false;
  const uint8_t *end = memchr(s->ptr, '\'', s->len);
  if (!end) return false;
  *value = femu_slice_from_bytes(s->ptr, (size_t)(end - s->ptr));
  skip(s, value->len + 1);
  return true;
}

static bool micro(femu_slice_t *s, uint64_t *value) {
  take(s, "");
  if (!s->len || !isdigit(*s->ptr)) return false;
  uint64_t n = 0;
  while (s->len && isdigit(*s->ptr)) {
    n = n * 10 + *s->ptr - '0';
    if (n > 100) return false;
    skip(s, 1);
  }
  n *= 1000000;
  if (s->len && *s->ptr == '.') {
    skip(s, 1);
    if (!s->len || !isdigit(*s->ptr)) return false;
    for (unsigned scale = 100000; scale && s->len && isdigit(*s->ptr); scale /= 10) {
      n += (*s->ptr - '0') * scale;
      skip(s, 1);
    }
  }
  *value = n;
  return n <= 100000000;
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
  uint64_t at = 0, lo, hi;
  for (unsigned i = 0; i < 32; i++) at = (at * 256 + bytes[i]) % 100000000;
  if (take(s, "<=")) return micro(s, &hi) && at <= hi;
  if (!seeded) return false;
  if (take(s, ">")) return micro(s, &lo) && at > lo;
  return take(s, "between") && micro(s, &lo) && take(s, "and") && micro(s, &hi) && at > lo && at <= hi;
}

/* Unicode White_Space in UTF-8, matching Rust str::trim for numeric signals. */
static size_t signal_space_width(const uint8_t *text, size_t len, size_t at) {
  uint8_t b = text[at];
  if ((b >= 0x09U && b <= 0x0DU) || b == 0x20U) return 1U;
  if (b == 0xC2U && len - at >= 2U && (text[at + 1U] == 0x85U || text[at + 1U] == 0xA0U)) return 2U;
  if (len - at < 3U) return 0U;
  uint8_t c = text[at + 1U], d = text[at + 2U];
  if (b == 0xE1U && c == 0x9AU && d == 0x80U) return 3U;                             /* U+1680 */
  if (b == 0xE2U && c == 0x80U && ((d >= 0x80U && d <= 0x8AU) || d == 0xA8U || d == 0xA9U || d == 0xAFU)) return 3U;
  if (b == 0xE2U && c == 0x81U && d == 0x9FU) return 3U;                             /* U+205F */
  if (b == 0xE3U && c == 0x80U && d == 0x80U) return 3U;                             /* U+3000 */
  return 0U;
}

static femu_slice_t trim_numeric_signal(femu_slice_t s) {
  size_t start = 0, width;
  while (start < s.len && (width = signal_space_width(s.ptr, s.len, start))) start += width;
  skip(&s, start);
  while (s.len) {
    size_t at = s.len - 1;
    while (at && (s.ptr[at] & 0xc0) == 0x80) at--;
    if (signal_space_width(s.ptr, s.len, at) != s.len - at) break;
    s.len = at;
  }
  return s;
}

static bool signal_matches(femu_slice_t *s, rc_json_t *signals, femu_arena_t *arena) {
  femu_slice_t key, target;
  if (!take(s, "app") || !take(s, ".") || !take(s, "customSignal") || !take(s, "[") ||
      !quoted(s, &key) || !take(s, "]") || !signals || signals->kind != FEMU_JSON_OBJECT) return false;
  rc_json_t *signal = femu_json_object_get(signals, key);
  if (!signal || signal->kind == FEMU_JSON_NULL || signal->kind == FEMU_JSON_OBJECT || signal->kind == FEMU_JSON_ARRAY) return false;
  femu_slice_t actual = rc_text(signal);
  if (signal->kind != FEMU_JSON_STRING && femu_json_write(signal, arena, &actual)) return false;
  if (take(s, ".")) {
    bool exact = take(s, "exactlyMatches"), negate = !exact && take(s, "notContains");
    if ((!exact && !negate && !take(s, "contains")) || !take(s, "(") || !take(s, "[")) return false;
    bool found = false;
    do {
      if (!quoted(s, &target)) return false;
      if (exact) found |= femu_slice_eq(actual, target);
      else if (target.len <= actual.len)
        for (size_t i = 0; !found && i <= actual.len - target.len; i++)
          found = !memcmp(actual.ptr + i, target.ptr, target.len);
    } while (take(s, ","));
    return take(s, "]") && take(s, ")") && found != negate;
  }
  const char *ops[] = {"<=", ">=", "==", "!=", "<", ">"};
  unsigned op = 0;
  while (op < 6 && !take(s, ops[op])) op++;
  take(s, "");
  size_t digits = 0;
  while (digits < s->len && isdigit(s->ptr[digits])) digits++;
  target = femu_slice_from_bytes(s->ptr, digits);
  skip(s, digits);
  actual = trim_numeric_signal(actual);
  double x, y;
  if (op == 6 || !numeric(actual, &x) || !numeric(target, &y)) return false;
  return (bool[]){x <= y, x >= y, x == y, x != y, x < y, x > y}[op];
}

bool femu_rc_matches(femu_slice_t s, rc_json_t *signals, femu_slice_t instance, femu_arena_t *arena) {
  if (memchr(s.ptr, '"', s.len) || memchr(s.ptr, '\\', s.len)) return false;
  do {
    if (take(&s, "percent") ? !percent(&s, instance) : !signal_matches(&s, signals, arena)) return false;
  } while (take(&s, "&&"));
  return s.len == 0;
}
