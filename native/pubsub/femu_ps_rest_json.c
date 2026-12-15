#include "femu_ps_rest_json.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- Values --- */

static femu_ps_jv_t *jv_new(femu_arena_t *arena, femu_ps_jv_kind_t kind) {
  femu_ps_jv_t *v = (femu_ps_jv_t *)femu_arena_calloc(arena, 1U, sizeof(femu_ps_jv_t));
  if (v != NULL) v->kind = kind;
  return v;
}

femu_ps_jv_t *femu_ps_jv_obj(femu_arena_t *arena) { return jv_new(arena, FEMU_PS_JV_OBJ); }

femu_ps_jv_t *femu_ps_jv_arr(femu_arena_t *arena) { return jv_new(arena, FEMU_PS_JV_ARR); }

femu_ps_jv_t *femu_ps_jv_str(femu_arena_t *arena, femu_slice_t s) {
  femu_ps_jv_t *v = jv_new(arena, FEMU_PS_JV_STR);
  if (v != NULL) v->s = s;
  return v;
}

femu_ps_jv_t *femu_ps_jv_cstr(femu_arena_t *arena, const char *s) {
  return femu_ps_jv_str(arena, femu_slice_from_cstr(s));
}

femu_ps_jv_t *femu_ps_jv_int(femu_arena_t *arena, int64_t i) {
  femu_ps_jv_t *v = jv_new(arena, FEMU_PS_JV_INT);
  if (v != NULL) v->i = i;
  return v;
}

femu_ps_jv_t *femu_ps_jv_bool(femu_arena_t *arena, bool b) {
  femu_ps_jv_t *v = jv_new(arena, FEMU_PS_JV_BOOL);
  if (v != NULL) v->b = b;
  return v;
}

femu_slice_t femu_ps_jv_copy(femu_arena_t *arena, femu_slice_t s) {
  if (s.len == 0U) return femu_slice_from_bytes((const uint8_t *)"", 0U);
  uint8_t *p = (uint8_t *)femu_arena_alloc_aligned(arena, s.len, 1U);
  if (p == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(p, s.ptr, s.len);
  return femu_slice_from_bytes(p, s.len);
}

bool femu_ps_jv_put_slice(femu_ps_jv_t *obj, femu_slice_t key, femu_ps_jv_t *value) {
  if (obj == NULL || value == NULL || obj->kind != FEMU_PS_JV_OBJ) return false;
  value->key = key;
  femu_ps_jv_t *prev = NULL;
  for (femu_ps_jv_t *m = obj->first; m != NULL; prev = m, m = m->next) {
    if (!femu_slice_eq(m->key, key)) continue;
    value->next = m->next;
    if (prev == NULL) {
      obj->first = value;
    } else {
      prev->next = value;
    }
    if (obj->last == m) obj->last = value;
    return true;
  }
  value->next = NULL;
  if (obj->last == NULL) {
    obj->first = value;
  } else {
    obj->last->next = value;
  }
  obj->last = value;
  obj->count++;
  return true;
}

bool femu_ps_jv_put(femu_ps_jv_t *obj, const char *key, femu_ps_jv_t *value) {
  return femu_ps_jv_put_slice(obj, femu_slice_from_cstr(key), value);
}

bool femu_ps_jv_push(femu_ps_jv_t *arr, femu_ps_jv_t *value) {
  if (arr == NULL || value == NULL || arr->kind != FEMU_PS_JV_ARR) return false;
  value->next = NULL;
  if (arr->last == NULL) {
    arr->first = value;
  } else {
    arr->last->next = value;
  }
  arr->last = value;
  arr->count++;
  return true;
}

femu_ps_jv_t *femu_ps_jv_get(const femu_ps_jv_t *obj, const char *key) {
  if (obj == NULL || obj->kind != FEMU_PS_JV_OBJ) return NULL;
  femu_slice_t k = femu_slice_from_cstr(key);
  for (femu_ps_jv_t *m = obj->first; m != NULL; m = m->next) {
    if (femu_slice_eq(m->key, k)) return m;
  }
  return NULL;
}

femu_ps_jv_t *femu_ps_jv_obj_at(femu_arena_t *arena, femu_ps_jv_t *obj, const char *key) {
  femu_ps_jv_t *v = femu_ps_jv_get(obj, key);
  if (v != NULL && v->kind == FEMU_PS_JV_OBJ) return v;
  v = femu_ps_jv_obj(arena);
  return femu_ps_jv_put(obj, key, v) ? v : NULL;
}

/* --- Writing --- */

/* `Schema::fields`. */
static const char *const *schema_fields(femu_ps_schema_t schema, size_t *count) {
  static const char *const policy[] = {"version", "bindings", "etag"};
  static const char *const binding[] = {"role", "members"};
  static const char *const topic[] = {"name", "labels", "messageRetentionDuration"};
  static const char *const subscription[] = {"name",
                                             "topic",
                                             "pushConfig",
                                             "ackDeadlineSeconds",
                                             "retainAckedMessages",
                                             "messageRetentionDuration",
                                             "labels",
                                             "enableMessageOrdering",
                                             "expirationPolicy",
                                             "filter",
                                             "deadLetterPolicy",
                                             "retryPolicy",
                                             "state"};
  static const char *const snapshot[] = {"name", "topic", "expireTime", "labels"};
  static const char *const topics[] = {"topics", "nextPageToken"};
  static const char *const subscriptions[] = {"subscriptions", "nextPageToken"};
  static const char *const snapshots[] = {"snapshots", "nextPageToken"};
  static const char *const publish[] = {"messageIds"};
  static const char *const pull[] = {"receivedMessages"};
  static const char *const received[] = {"ackId", "message", "deliveryAttempt"};
  static const char *const message[] = {"data", "attributes", "messageId", "publishTime", "orderingKey"};
  static const char *const push[] = {"pushEndpoint", "attributes"};
  static const char *const expiration[] = {"ttl"};
  static const char *const dead_letter[] = {"deadLetterTopic", "maxDeliveryAttempts"};
  static const char *const retry[] = {"minimumBackoff", "maximumBackoff"};
  static const char *const envelope[] = {"error"};
  static const char *const error[] = {"code", "message", "status", "details"};
  static const char *const detail[] = {"@type", "reason", "domain", "metadata", "fieldViolations"};
  static const char *const violation[] = {"field", "description"};
#define PS_FIELDS(a)                         \
  do {                                       \
    *count = sizeof(a) / sizeof((a)[0]);     \
    return a;                                \
  } while (0)
  switch (schema) {
    case FEMU_PS_SCHEMA_POLICY: PS_FIELDS(policy);
    case FEMU_PS_SCHEMA_POLICY_BINDING: PS_FIELDS(binding);
    case FEMU_PS_SCHEMA_TOPIC: PS_FIELDS(topic);
    case FEMU_PS_SCHEMA_SUBSCRIPTION: PS_FIELDS(subscription);
    case FEMU_PS_SCHEMA_SNAPSHOT: PS_FIELDS(snapshot);
    case FEMU_PS_SCHEMA_TOPICS: PS_FIELDS(topics);
    case FEMU_PS_SCHEMA_SUBSCRIPTIONS: PS_FIELDS(subscriptions);
    case FEMU_PS_SCHEMA_SNAPSHOTS: PS_FIELDS(snapshots);
    case FEMU_PS_SCHEMA_PUBLISH: PS_FIELDS(publish);
    case FEMU_PS_SCHEMA_PULL: PS_FIELDS(pull);
    case FEMU_PS_SCHEMA_RECEIVED_MESSAGE: PS_FIELDS(received);
    case FEMU_PS_SCHEMA_MESSAGE: PS_FIELDS(message);
    case FEMU_PS_SCHEMA_PUSH_CONFIG: PS_FIELDS(push);
    case FEMU_PS_SCHEMA_EXPIRATION_POLICY: PS_FIELDS(expiration);
    case FEMU_PS_SCHEMA_DEAD_LETTER_POLICY: PS_FIELDS(dead_letter);
    case FEMU_PS_SCHEMA_RETRY_POLICY: PS_FIELDS(retry);
    case FEMU_PS_SCHEMA_ERROR_ENVELOPE: PS_FIELDS(envelope);
    case FEMU_PS_SCHEMA_ERROR: PS_FIELDS(error);
    case FEMU_PS_SCHEMA_ERROR_DETAIL: PS_FIELDS(detail);
    case FEMU_PS_SCHEMA_FIELD_VIOLATION: PS_FIELDS(violation);
    case FEMU_PS_SCHEMA_MAP:
    default:
      *count = 0U;
      return NULL;
  }
#undef PS_FIELDS
}

/* `Schema::child`. */
static femu_ps_schema_t schema_child(femu_ps_schema_t schema, femu_slice_t field) {
  static const struct {
    femu_ps_schema_t parent;
    const char *field;
    femu_ps_schema_t child;
  } k_children[] = {
      {FEMU_PS_SCHEMA_POLICY, "bindings", FEMU_PS_SCHEMA_POLICY_BINDING},
      {FEMU_PS_SCHEMA_TOPICS, "topics", FEMU_PS_SCHEMA_TOPIC},
      {FEMU_PS_SCHEMA_SUBSCRIPTIONS, "subscriptions", FEMU_PS_SCHEMA_SUBSCRIPTION},
      {FEMU_PS_SCHEMA_SNAPSHOTS, "snapshots", FEMU_PS_SCHEMA_SNAPSHOT},
      {FEMU_PS_SCHEMA_SUBSCRIPTION, "pushConfig", FEMU_PS_SCHEMA_PUSH_CONFIG},
      {FEMU_PS_SCHEMA_SUBSCRIPTION, "expirationPolicy", FEMU_PS_SCHEMA_EXPIRATION_POLICY},
      {FEMU_PS_SCHEMA_SUBSCRIPTION, "deadLetterPolicy", FEMU_PS_SCHEMA_DEAD_LETTER_POLICY},
      {FEMU_PS_SCHEMA_SUBSCRIPTION, "retryPolicy", FEMU_PS_SCHEMA_RETRY_POLICY},
      {FEMU_PS_SCHEMA_PULL, "receivedMessages", FEMU_PS_SCHEMA_RECEIVED_MESSAGE},
      {FEMU_PS_SCHEMA_RECEIVED_MESSAGE, "message", FEMU_PS_SCHEMA_MESSAGE},
      {FEMU_PS_SCHEMA_ERROR_ENVELOPE, "error", FEMU_PS_SCHEMA_ERROR},
      {FEMU_PS_SCHEMA_ERROR, "details", FEMU_PS_SCHEMA_ERROR_DETAIL},
      {FEMU_PS_SCHEMA_ERROR_DETAIL, "fieldViolations", FEMU_PS_SCHEMA_FIELD_VIOLATION},
  };
  for (size_t i = 0U; i < sizeof(k_children) / sizeof(k_children[0]); i++) {
    if (k_children[i].parent == schema && femu_slice_eq(field, femu_slice_from_cstr(k_children[i].field))) {
      return k_children[i].child;
    }
  }
  return FEMU_PS_SCHEMA_MAP;
}

static void write_string(femu_ps_buf_t *out, femu_slice_t s) {
  static const char k_hex[] = "0123456789abcdef";
  femu_ps_buf_bytes(out, "\"", 1U);
  size_t start = 0U;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    const char *esc = NULL;
    char u[6];
    switch (c) {
      case '"': esc = "\\\""; break;
      case '\\': esc = "\\\\"; break;
      case 0x08: esc = "\\b"; break;
      case 0x0C: esc = "\\f"; break;
      case '\n': esc = "\\n"; break;
      case '\r': esc = "\\r"; break;
      case '\t': esc = "\\t"; break;
      default:
        if (c < 0x20U) {
          u[0] = '\\';
          u[1] = 'u';
          u[2] = '0';
          u[3] = '0';
          u[4] = k_hex[c >> 4];
          u[5] = k_hex[c & 15U];
        } else {
          continue;
        }
    }
    if (i > start) femu_ps_buf_bytes(out, s.ptr + start, i - start);
    if (esc != NULL) {
      femu_ps_buf_str(out, esc);
    } else {
      femu_ps_buf_bytes(out, u, 6U);
    }
    start = i + 1U;
  }
  if (s.len > start) femu_ps_buf_bytes(out, s.ptr + start, s.len - start);
  femu_ps_buf_bytes(out, "\"", 1U);
}

/* The members of an object in writing order: the schema's fields present, then the rest in byte order (`fields`
 * empty: all in byte order). `order` has room for `obj->count`. */
static size_t member_order(const femu_ps_jv_t *obj, femu_ps_schema_t schema, bool use_schema,
                           const femu_ps_jv_t **order) {
  size_t n = 0U;
  size_t field_count = 0U;
  const char *const *fields = use_schema ? schema_fields(schema, &field_count) : NULL;
  for (size_t f = 0U; f < field_count; f++) {
    for (const femu_ps_jv_t *m = obj->first; m != NULL; m = m->next) {
      if (femu_slice_eq(m->key, femu_slice_from_cstr(fields[f]))) {
        order[n++] = m;
        break;
      }
    }
  }
  size_t tail = n;
  for (const femu_ps_jv_t *m = obj->first; m != NULL; m = m->next) {
    bool named = false;
    for (size_t f = 0U; f < field_count && !named; f++) {
      named = femu_slice_eq(m->key, femu_slice_from_cstr(fields[f]));
    }
    if (!named) order[n++] = m;
  }
  /* Insertion sort of the tail by key bytes (objects are small). */
  for (size_t i = tail + 1U; i < n; i++) {
    const femu_ps_jv_t *v = order[i];
    size_t j = i;
    while (j > tail && femu_slice_cmp(order[j - 1U]->key, v->key) > 0) {
      order[j] = order[j - 1U];
      j--;
    }
    order[j] = v;
  }
  return n;
}

static void write_indent(femu_ps_buf_t *out, size_t depth) {
  for (size_t i = 0U; i < depth; i++) femu_ps_buf_bytes(out, "  ", 2U);
}

static bool write_value(const femu_ps_jv_t *v, bool pretty, femu_ps_schema_t schema, size_t depth,
                        femu_ps_buf_t *out) {
  if (depth > 64U) return false;
  switch (v->kind) {
    case FEMU_PS_JV_NULL: femu_ps_buf_str(out, "null"); return true;
    case FEMU_PS_JV_BOOL: femu_ps_buf_str(out, v->b ? "true" : "false"); return true;
    case FEMU_PS_JV_INT: {
      char num[24];
      int n = snprintf(num, sizeof(num), "%lld", (long long)v->i);
      femu_ps_buf_bytes(out, num, (size_t)n);
      return true;
    }
    case FEMU_PS_JV_STR: write_string(out, v->s); return true;
    case FEMU_PS_JV_ARR: {
      femu_ps_buf_bytes(out, "[", 1U);
      bool first = true;
      for (const femu_ps_jv_t *m = v->first; m != NULL; m = m->next) {
        if (!first) femu_ps_buf_bytes(out, ",", 1U);
        if (pretty) {
          femu_ps_buf_bytes(out, "\n", 1U);
          write_indent(out, depth + 1U);
        }
        if (!write_value(m, pretty, schema, depth + 1U, out)) return false;
        first = false;
      }
      if (pretty && !first) {
        femu_ps_buf_bytes(out, "\n", 1U);
        write_indent(out, depth);
      }
      femu_ps_buf_bytes(out, "]", 1U);
      return true;
    }
    case FEMU_PS_JV_OBJ: {
      const femu_ps_jv_t *stack_order[32];
      const femu_ps_jv_t **order = stack_order;
      if (v->count > 32U) {
        order = (const femu_ps_jv_t **)malloc(v->count * sizeof(*order));
        if (order == NULL) return false;
      }
      size_t n = member_order(v, schema, pretty, order);
      femu_ps_buf_bytes(out, "{", 1U);
      bool ok = true;
      for (size_t i = 0U; i < n && ok; i++) {
        if (i > 0U) femu_ps_buf_bytes(out, ",", 1U);
        if (pretty) {
          femu_ps_buf_bytes(out, "\n", 1U);
          write_indent(out, depth + 1U);
        }
        write_string(out, order[i]->key);
        femu_ps_buf_bytes(out, pretty ? ": " : ":", pretty ? 2U : 1U);
        ok = write_value(order[i], pretty, pretty ? schema_child(schema, order[i]->key) : schema, depth + 1U, out);
      }
      if (pretty && n > 0U) {
        femu_ps_buf_bytes(out, "\n", 1U);
        write_indent(out, depth);
      }
      femu_ps_buf_bytes(out, "}", 1U);
      if (order != stack_order) free((void *)order);
      return ok;
    }
  }
  return false;
}

bool femu_ps_jv_write(const femu_ps_jv_t *value, bool strict, femu_ps_schema_t schema, femu_ps_buf_t *out) {
  if (value == NULL) return false;
  bool ok = write_value(value, strict, schema, 0U, out);
  if (strict) femu_ps_buf_bytes(out, "\n", 1U);
  return ok && !out->failed;
}

/* --- Base64 --- */

static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void femu_ps_base64_std(const uint8_t *bytes, size_t len, femu_ps_buf_t *out) {
  char quad[4];
  size_t i = 0U;
  for (; i + 3U <= len; i += 3U) {
    uint32_t n = ((uint32_t)bytes[i] << 16) | ((uint32_t)bytes[i + 1U] << 8) | bytes[i + 2U];
    quad[0] = k_b64[(n >> 18) & 63U];
    quad[1] = k_b64[(n >> 12) & 63U];
    quad[2] = k_b64[(n >> 6) & 63U];
    quad[3] = k_b64[n & 63U];
    femu_ps_buf_bytes(out, quad, 4U);
  }
  size_t rest = len - i;
  if (rest > 0U) {
    uint32_t n = (uint32_t)bytes[i] << 16;
    if (rest == 2U) n |= (uint32_t)bytes[i + 1U] << 8;
    quad[0] = k_b64[(n >> 18) & 63U];
    quad[1] = k_b64[(n >> 12) & 63U];
    quad[2] = rest == 2U ? k_b64[(n >> 6) & 63U] : '=';
    quad[3] = '=';
    femu_ps_buf_bytes(out, quad, 4U);
  }
}

static int b64_value(uint8_t c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

static bool b64_fail(femu_ps_buf_t *err, const char *kind, size_t a, size_t b) {
  char text[96];
  int n;
  if (strcmp(kind, "byte") == 0) {
    n = snprintf(text, sizeof(text), "Invalid symbol %zu, offset %zu.", b, a);
  } else if (strcmp(kind, "length") == 0) {
    n = snprintf(text, sizeof(text), "Invalid input length: %zu", a);
  } else if (strcmp(kind, "last") == 0) {
    n = snprintf(text, sizeof(text), "Invalid last symbol %zu, offset %zu.", b, a);
  } else {
    n = snprintf(text, sizeof(text), "Invalid padding");
  }
  femu_ps_buf_bytes(err, text, (size_t)n);
  return false;
}

/* base64 0.22.1 `decode_helper`: the complete non-terminal quads left to right, then `decode_suffix` on the last one
 * to four bytes, so the first offending byte from the left is the one reported. */
bool femu_ps_base64_std_decode(femu_arena_t *arena, femu_slice_t text, femu_slice_t *out, femu_ps_buf_t *out_err) {
  size_t len = text.len;
  const uint8_t *in = text.ptr;
  size_t rem = len % 4U;
  if (rem == 1U) {
    uint8_t last = in[len - 1U];
    if (last != '=' && b64_value(last) < 0) return b64_fail(out_err, "byte", len - 1U, last);
  }
  size_t quads = len;
  quads = quads >= rem ? quads - rem : 0U;
  quads = rem == 0U ? (quads >= 4U ? quads - 4U : 0U) : quads;
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, len / 4U * 3U + 3U, 1U);
  if (dst == NULL) return false;
  size_t o = 0U;
  for (size_t q = 0U; q < quads; q += 4U) {
    uint32_t n = 0U;
    for (size_t k = 0U; k < 4U; k++) {
      int v = b64_value(in[q + k]);
      if (v < 0) return b64_fail(out_err, "byte", q + k, in[q + k]);
      n = (n << 6) | (uint32_t)v;
    }
    dst[o++] = (uint8_t)(n >> 16);
    dst[o++] = (uint8_t)(n >> 8);
    dst[o++] = (uint8_t)n;
  }
  size_t morsels = 0U, padding = 0U, first_pad = 0U;
  uint8_t last_symbol = 0U;
  uint32_t m[4] = {0U, 0U, 0U, 0U};
  for (size_t k = 0U; quads + k < len; k++) {
    uint8_t c = in[quads + k];
    if (c == '=') {
      if (k < 2U) return b64_fail(out_err, "byte", quads + k, c);
      if (padding == 0U) first_pad = k;
      padding++;
      continue;
    }
    if (padding > 0U) return b64_fail(out_err, "byte", quads + first_pad, '=');
    last_symbol = c;
    int v = b64_value(c);
    if (v < 0) return b64_fail(out_err, "byte", quads + k, c);
    m[morsels++] = (uint32_t)v;
  }
  if (len > 0U && morsels < 2U) return b64_fail(out_err, "length", quads + morsels, 0U);
  if ((padding + morsels) % 4U != 0U) return b64_fail(out_err, "padding", 0U, 0U);
  size_t append = morsels * 6U / 8U;
  uint32_t num = (m[0] << 26) | (m[1] << 20) | (m[2] << 14) | (m[3] << 8);
  uint32_t mask = append >= 4U ? 0U : (0xFFFFFFFFU >> (append * 8U));
  if ((num & mask) != 0U) return b64_fail(out_err, "last", quads + morsels - 1U, last_symbol);
  for (size_t k = 0U; k < append; k++) {
    dst[o++] = (uint8_t)(num >> 24);
    num <<= 8;
  }
  *out = femu_slice_from_bytes(dst, o);
  return true;
}

/* --- Durations and timestamps --- */

static size_t fraction_text(int32_t fraction, char *out) {
  if (fraction == 0) return 0U;
  if (fraction % 1000000 == 0) return (size_t)snprintf(out, 12, ".%03d", fraction / 1000000);
  if (fraction % 1000 == 0) return (size_t)snprintf(out, 12, ".%06d", fraction / 1000);
  return (size_t)snprintf(out, 12, ".%09d", fraction);
}

size_t femu_ps_duration_text(int64_t seconds, int32_t nanos, char out[FEMU_PS_DURATION_TEXT_MAX]) {
  /* `nanos.div_euclid(10^9)` on the whole count: a negative duration carries its fraction upward. */
  int64_t s = seconds;
  int32_t f = nanos;
  while (f < 0) {
    f += 1000000000;
    s--;
  }
  while (f >= 1000000000) {
    f -= 1000000000;
    s++;
  }
  int n = snprintf(out, FEMU_PS_DURATION_TEXT_MAX, "%lld", (long long)s);
  size_t len = (size_t)n;
  len += fraction_text(f, out + len);
  out[len++] = 's';
  out[len] = '\0';
  return len;
}

size_t femu_ps_timestamp_text(int64_t nanos, char out[FEMU_PS_TIMESTAMP_TEXT_MAX]) {
  int64_t seconds = nanos / 1000000000LL;
  int64_t fraction = nanos % 1000000000LL;
  if (fraction < 0) {
    fraction += 1000000000LL;
    seconds--;
  }
  int64_t days = seconds / 86400LL;
  int64_t day_seconds = seconds % 86400LL;
  if (day_seconds < 0) {
    day_seconds += 86400LL;
    days--;
  }
  /* Howard Hinnant's `civil_from_days`, as `timestamp_json` computes it. */
  int64_t z = days + 719468LL;
  int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
  int64_t doe = z - era * 146097LL;
  int64_t yoe = (doe - doe / 1460LL + doe / 36524LL - doe / 146096LL) / 365LL;
  int64_t year = yoe + era * 400LL;
  int64_t doy = doe - (365LL * yoe + yoe / 4LL - yoe / 100LL);
  int64_t mp = (5LL * doy + 2LL) / 153LL;
  int64_t day = doy - (153LL * mp + 2LL) / 5LL + 1LL;
  int64_t month = mp + (mp < 10LL ? 3LL : -9LL);
  if (month <= 2LL) year++;
  int n = snprintf(out, FEMU_PS_TIMESTAMP_TEXT_MAX, "%04lld-%02lld-%02lldT%02lld:%02lld:%02lld", (long long)year,
                   (long long)month, (long long)day, (long long)(day_seconds / 3600LL),
                   (long long)(day_seconds % 3600LL / 60LL), (long long)(day_seconds % 60LL));
  size_t len = (size_t)n;
  len += fraction_text((int32_t)fraction, out + len);
  out[len++] = 'Z';
  out[len] = '\0';
  return len;
}

bool femu_ps_serde_json_check(femu_slice_t text, femu_ps_buf_t *out) {
  char message[FEMU_SERDE_MESSAGE_SIZE];
  if (femu_serde_json_check(text, message)) return true;
  femu_ps_buf_str(out, message);
  return false;
}
