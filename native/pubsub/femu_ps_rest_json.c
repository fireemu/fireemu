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

/* --- serde_json's verdict --- */

typedef struct {
  const uint8_t *p;
  size_t n;
  size_t i;
  const char *msg; /* the first error */
  size_t at;       /* its byte position */
} sj_t;

/* `error`: the position is what was consumed. */
static bool sj_error(sj_t *s, const char *msg) {
  s->msg = msg;
  s->at = s->i;
  return false;
}

/* `peek_error`: the position includes the byte peeked at, if there is one. */
static bool sj_peek_error(sj_t *s, const char *msg) {
  s->msg = msg;
  s->at = s->i < s->n ? s->i + 1U : s->n;
  return false;
}

static void sj_ws(sj_t *s) {
  while (s->i < s->n && (s->p[s->i] == ' ' || s->p[s->i] == '\n' || s->p[s->i] == '\t' || s->p[s->i] == '\r')) s->i++;
}

static bool sj_digit(const sj_t *s) { return s->i < s->n && s->p[s->i] >= '0' && s->p[s->i] <= '9'; }

static bool sj_value(sj_t *s, uint32_t depth);

static bool sj_ident(sj_t *s, const char *rest) {
  for (; *rest != '\0'; rest++) {
    if (s->i >= s->n) return sj_error(s, "EOF while parsing a value");
    uint8_t ch = s->p[s->i++];
    if (ch != (uint8_t)*rest) return sj_error(s, "expected ident");
  }
  return true;
}

/* Whether the number text overflows an f64 (serde_json's NumberOutOfRange). */
static bool sj_out_of_range(const uint8_t *text, size_t len) {
  char small[64];
  char *copy = len < sizeof(small) ? small : (char *)malloc(len + 1U);
  if (copy == NULL) return false;
  memcpy(copy, text, len);
  copy[len] = '\0';
  double v = strtod(copy, NULL);
  if (copy != small) free(copy);
  return v == HUGE_VAL || v == -HUGE_VAL;
}

/* `parse_any_number` from its first byte (after a `-`). */
static bool sj_number(sj_t *s, size_t start) {
  if (s->i >= s->n) return sj_error(s, "EOF while parsing a value"); /* `-` at the end */
  uint8_t c = s->p[s->i++];
  bool zero_significand = c == '0';
  if (c == '0') {
    if (sj_digit(s)) return sj_peek_error(s, "invalid number");
  } else if (c >= '1' && c <= '9') {
    while (sj_digit(s)) s->i++;
  } else {
    return sj_error(s, "invalid number");
  }
  if (s->i < s->n && s->p[s->i] == '.') {
    s->i++;
    bool any = false;
    while (sj_digit(s)) {
      if (s->p[s->i] != '0') zero_significand = false;
      s->i++;
      any = true;
    }
    if (!any) return sj_peek_error(s, s->i < s->n ? "invalid number" : "EOF while parsing a value");
  }
  if (s->i < s->n && (s->p[s->i] == 'e' || s->p[s->i] == 'E')) {
    s->i++;
    bool positive_exp = true;
    if (s->i < s->n && (s->p[s->i] == '+' || s->p[s->i] == '-')) positive_exp = s->p[s->i++] == '+';
    if (s->i >= s->n) return sj_error(s, "EOF while parsing a value");
    uint8_t first = s->p[s->i++];
    if (first < '0' || first > '9') return sj_error(s, "invalid number");
    int64_t exp = first - '0';
    while (sj_digit(s)) {
      int64_t digit = s->p[s->i++] - '0';
      if (exp > (INT32_MAX - digit) / 10) {
        /* `parse_exponent_overflow`: past i32, a non-zero number with a positive exponent is out of range. */
        if (!zero_significand && positive_exp) return sj_error(s, "number out of range");
        while (sj_digit(s)) s->i++;
        return true;
      }
      exp = exp * 10 + digit;
    }
  }
  if (sj_out_of_range(s->p + start, s->i - start)) return sj_error(s, "number out of range");
  return true;
}

static int sj_hex(uint8_t ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

/* `SliceRead::decode_hex_escape`: fewer than four bytes left is EOF (at the end); otherwise all four are consumed
 * before a bad digit is reported. */
static bool sj_hex4(sj_t *s, uint32_t *out) {
  if (s->n - s->i < 4U) {
    s->i = s->n;
    return sj_error(s, "EOF while parsing a string");
  }
  uint32_t v = 0U;
  bool bad = false;
  for (int k = 0; k < 4; k++) {
    int h = sj_hex(s->p[s->i++]);
    bad |= h < 0;
    v = v * 16U + (uint32_t)(h < 0 ? 0 : h);
  }
  if (bad) return sj_error(s, "invalid escape");
  *out = v;
  return true;
}

/* `str::from_utf8(..).valid_up_to()`: the length of the longest prefix that is whole, valid UTF-8 (no overlong forms,
 * no surrogates, nothing above U+10FFFF). */
static size_t sj_utf8_valid_up_to(const uint8_t *p, size_t n) {
  size_t i = 0U;
  while (i < n) {
    uint8_t b = p[i];
    size_t w;
    uint8_t lo = 0x80U, hi = 0xBFU; /* the allowed range of the second byte */
    if (b < 0x80U) {
      i++;
      continue;
    } else if (b >= 0xC2U && b <= 0xDFU) {
      w = 2U;
    } else if (b >= 0xE0U && b <= 0xEFU) {
      w = 3U;
      if (b == 0xE0U) lo = 0xA0U;
      if (b == 0xEDU) hi = 0x9FU;
    } else if (b >= 0xF0U && b <= 0xF4U) {
      w = 4U;
      if (b == 0xF0U) lo = 0x90U;
      if (b == 0xF4U) hi = 0x8FU;
    } else {
      return i;
    }
    if (n - i < w || p[i + 1U] < lo || p[i + 1U] > hi) return i;
    for (size_t k = 2U; k < w; k++) {
      if ((p[i + k] & 0xC0U) != 0x80U) return i;
    }
    i += w;
  }
  return n;
}

/* `parse_str` after the opening quote. serde_json copies the raw runs and the decoded escapes into one buffer and checks
 * it as UTF-8 when the string closes; the error points at the first invalid byte by stepping back from the closing
 * quote by the buffer's length after that byte (`as_str`, approximate when escapes follow it). */
static bool sj_string(sj_t *s) {
  size_t run = s->i;     /* the raw run since the last escape */
  size_t decoded = 0U;   /* bytes in serde_json's buffer before `run` */
  size_t bad = SIZE_MAX; /* the buffer offset of the first invalid byte */
  for (;;) {
    if (s->i >= s->n) return sj_error(s, "EOF while parsing a string");
    uint8_t ch = s->p[s->i];
    if (ch == '"' || ch == '\\') {
      size_t len = s->i - run;
      if (bad == SIZE_MAX) {
        size_t ok = sj_utf8_valid_up_to(s->p + run, len);
        if (ok < len) bad = decoded + ok;
      }
      decoded += len;
    }
    if (ch == '"') {
      s->i++;
      if (bad == SIZE_MAX) return true;
      sj_error(s, "invalid unicode code point");
      size_t tail = decoded - bad;
      size_t line_start = s->at;
      while (line_start > 0U && s->p[line_start - 1U] != '\n') line_start--;
      s->at = s->at - line_start > tail ? s->at - tail : line_start; /* `column.saturating_sub` */
      return false;
    }
    if (ch == '\\') {
      s->i++;
      if (s->i >= s->n) return sj_error(s, "EOF while parsing a string");
      uint8_t e = s->p[s->i++];
      if (e == 'u') {
        uint32_t v;
        if (!sj_hex4(s, &v)) return false;
        if (v >= 0xDC00U && v <= 0xDFFFU) return sj_error(s, "lone leading surrogate in hex escape");
        if (v >= 0xD800U && v <= 0xDBFFU) {
          if (s->i >= s->n) return sj_error(s, "EOF while parsing a string");
          if (s->p[s->i++] != '\\') return sj_error(s, "unexpected end of hex escape");
          if (s->i >= s->n) return sj_error(s, "EOF while parsing a string");
          if (s->p[s->i++] != 'u') return sj_error(s, "unexpected end of hex escape");
          uint32_t low;
          if (!sj_hex4(s, &low)) return false;
          if (low < 0xDC00U || low > 0xDFFFU) return sj_error(s, "lone leading surrogate in hex escape");
          decoded += 4U;
        } else {
          decoded += v < 0x80U ? 1U : v < 0x800U ? 2U : 3U;
        }
      } else if (e != '"' && e != '\\' && e != '/' && e != 'b' && e != 'f' && e != 'n' && e != 'r' && e != 't') {
        return sj_error(s, "invalid escape");
      } else {
        decoded += 1U;
      }
      run = s->i;
      continue;
    }
    s->i++;
    if (ch < 0x20U) return sj_error(s, "control character (\\u0000-\\u001F) found while parsing a string");
  }
}

/* `visit_seq` with `has_next_element`. */
static bool sj_array(sj_t *s, uint32_t depth) {
  bool first = true;
  for (;;) {
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing a list");
    uint8_t peek = s->p[s->i];
    if (peek == ']') {
      s->i++;
      return true;
    }
    if (first) {
      first = false;
    } else if (peek == ',') {
      s->i++;
      sj_ws(s);
      if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing a value");
      if (s->p[s->i] == ']') return sj_peek_error(s, "trailing comma");
    } else {
      return sj_peek_error(s, "expected `,` or `]`");
    }
    if (!sj_value(s, depth)) return false;
  }
}

/* `visit_map` with `has_next_key` and `parse_object_colon`. */
static bool sj_object(sj_t *s, uint32_t depth) {
  bool first = true;
  for (;;) {
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing an object");
    uint8_t peek = s->p[s->i];
    if (peek == '}') {
      s->i++;
      return true;
    }
    if (first) {
      first = false;
      if (peek != '"') return sj_peek_error(s, "key must be a string");
    } else if (peek == ',') {
      s->i++;
      sj_ws(s);
      if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing a value");
      if (s->p[s->i] == '}') return sj_peek_error(s, "trailing comma");
      if (s->p[s->i] != '"') return sj_peek_error(s, "key must be a string");
    } else {
      return sj_peek_error(s, "expected `,` or `}`");
    }
    s->i++;
    if (!sj_string(s)) return false;
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing an object");
    if (s->p[s->i] != ':') return sj_peek_error(s, "expected `:`");
    s->i++;
    if (!sj_value(s, depth)) return false;
  }
}

/* `deserialize_any`; `depth` is serde_json's `remaining_depth`. */
static bool sj_value(sj_t *s, uint32_t depth) {
  sj_ws(s);
  if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing a value");
  size_t start = s->i;
  uint8_t c = s->p[s->i];
  switch (c) {
    case 'n': s->i++; return sj_ident(s, "ull");
    case 't': s->i++; return sj_ident(s, "rue");
    case 'f': s->i++; return sj_ident(s, "alse");
    case '-': s->i++; return sj_number(s, start);
    case '"': s->i++; return sj_string(s);
    case '[':
    case '{':
      if (depth <= 1U) return sj_peek_error(s, "recursion limit exceeded");
      s->i++;
      return c == '[' ? sj_array(s, depth - 1U) : sj_object(s, depth - 1U);
    default:
      if (c >= '0' && c <= '9') return sj_number(s, start);
      return sj_peek_error(s, "expected value");
  }
}

bool femu_ps_serde_json_check(femu_slice_t text, femu_ps_buf_t *out) {
  sj_t s = {text.ptr, text.len, 0U, NULL, 0U};
  bool ok = sj_value(&s, FEMU_PS_SERDE_MAX_DEPTH + 1U);
  if (ok) {
    sj_ws(&s);
    if (s.i < s.n) ok = sj_peek_error(&s, "trailing characters");
  }
  if (ok) return true;
  /* `position_of_index`: lines count the newlines before the position; the column is the bytes since the last one. */
  size_t line = 1U, line_start = 0U;
  for (size_t k = 0U; k < s.at; k++) {
    if (text.ptr[k] == '\n') {
      line++;
      line_start = k + 1U;
    }
  }
  char tail[80];
  int n = snprintf(tail, sizeof(tail), " at line %zu column %zu", line, s.at - line_start);
  femu_ps_buf_str(out, s.msg);
  if (n > 0) femu_ps_buf_bytes(out, tail, (size_t)n);
  return false;
}
