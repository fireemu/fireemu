#include "femu_control_sessions.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_clock.h"
#include "femu_json.h"
#include "femu_services.h"

/* --- The registry --- */

typedef struct {
  char name[FEMU_SESSION_ID_MAX + 1U];
  char project[FEMU_SESSION_ID_MAX + 1U];
  char **buckets; /* a sorted set, as the reference's `BTreeSet` */
  size_t bucket_count;
  char **api_keys;
  size_t api_key_count;
} session_t;

struct femu_session_registry {
  char default_project[FEMU_SESSION_ID_MAX + 1U];
  bool require_demo_prefix;
  session_t rows[FEMU_SESSIONS_MAX]; /* sorted by name, as the reference's `BTreeMap` */
  size_t count;
};

static const char k_default_session[] = "default";

static bool slice_is(femu_slice_t s, const char *text) {
  size_t n = strlen(text);
  return s.len == n && (n == 0U || memcmp(s.ptr, text, n) == 0);
}

static void free_strings(char **items, size_t count) {
  for (size_t i = 0U; i < count; i++) free(items[i]);
  free(items);
}

static void session_release(session_t *s) {
  free_strings(s->buckets, s->bucket_count);
  free_strings(s->api_keys, s->api_key_count);
  memset(s, 0, sizeof(*s));
}

femu_session_registry_t *femu_sessions_create(const char *default_project, bool require_demo_prefix) {
  size_t n = default_project != NULL ? strlen(default_project) : 0U;
  if (n > FEMU_SESSION_ID_MAX) return NULL;
  femu_session_registry_t *reg = (femu_session_registry_t *)calloc(1U, sizeof(*reg));
  if (reg == NULL) return NULL;
  if (n > 0U) memcpy(reg->default_project, default_project, n);
  reg->require_demo_prefix = require_demo_prefix;
  memcpy(reg->rows[0].name, k_default_session, sizeof(k_default_session));
  memcpy(reg->rows[0].project, reg->default_project, n + 1U);
  reg->count = 1U;
  return reg;
}

void femu_sessions_destroy(femu_session_registry_t *reg) {
  if (reg == NULL) return;
  for (size_t i = 0U; i < reg->count; i++) session_release(&reg->rows[i]);
  free(reg);
}

size_t femu_sessions_count(const femu_session_registry_t *reg) {
  return reg->count;
}

static const session_t *find_session(const femu_session_registry_t *reg, femu_slice_t name) {
  for (size_t i = 0U; i < reg->count; i++) {
    if (slice_is(name, reg->rows[i].name)) return &reg->rows[i];
  }
  return NULL;
}

static const session_t *find_project(const femu_session_registry_t *reg, femu_slice_t project) {
  for (size_t i = 0U; i < reg->count; i++) {
    if (slice_is(project, reg->rows[i].project)) return &reg->rows[i];
  }
  return NULL;
}

const char *femu_sessions_project(const femu_session_registry_t *reg, femu_slice_t name) {
  const session_t *s = find_session(reg, name);
  return s != NULL ? s->project : NULL;
}

bool femu_sessions_has_project(const femu_session_registry_t *reg, femu_slice_t project) {
  for (size_t i = 0U; i < reg->count; i++) {
    if (slice_is(project, reg->rows[i].project)) return true;
  }
  return false;
}

const char *femu_sessions_project_of_api_key(const femu_session_registry_t *reg, femu_slice_t key) {
  for (size_t i = 0U; i < reg->count; i++) {
    for (size_t k = 0U; k < reg->rows[i].api_key_count; k++) {
      if (slice_is(key, reg->rows[i].api_keys[k])) return reg->rows[i].project;
    }
  }
  return NULL;
}

/* `conventional_bucket_project`: the project a default bucket's name carries (empty: not such a name). */
static femu_slice_t conventional_bucket_project(femu_slice_t bucket) {
  static const char *const k_suffixes[] = {".appspot.com", ".firebasestorage.app"};
  for (size_t i = 0U; i < sizeof(k_suffixes) / sizeof(k_suffixes[0]); i++) {
    size_t n = strlen(k_suffixes[i]);
    if (bucket.len > n && memcmp(bucket.ptr + bucket.len - n, k_suffixes[i], n) == 0) {
      return femu_slice_from_bytes(bucket.ptr, bucket.len - n);
    }
  }
  return femu_slice_from_bytes(NULL, 0U);
}

const char *femu_sessions_project_of_bucket(const femu_session_registry_t *reg, femu_slice_t bucket) {
  femu_slice_t conventional = conventional_bucket_project(bucket);
  if (conventional.len > 0U) {
    const session_t *owner = find_project(reg, conventional);
    if (owner != NULL) return owner->project;
  }
  for (size_t i = 0U; i < reg->count; i++) {
    for (size_t k = 0U; k < reg->rows[i].bucket_count; k++) {
      if (slice_is(bucket, reg->rows[i].buckets[k])) return reg->rows[i].project;
    }
  }
  return reg->default_project;
}

/* --- Creation --- */

static uint16_t refuse(char *message, size_t cap, uint16_t status, const char *fmt, ...) {
  if (message != NULL && cap > 0U) {
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(message, cap, fmt, ap);
    va_end(ap);
  }
  return status;
}

/* The reference's `valid_id`: 1 to 63 lowercase letters, digits and dashes, not starting with a dash. */
static bool valid_id(femu_slice_t s) {
  if (s.len < 1U || s.len > FEMU_SESSION_ID_MAX || s.ptr[0] == '-') return false;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) return false;
  }
  return true;
}

/* `BucketName::try_new`: why `bucket` is not a name (`NULL`: it is one). */
static const char *bucket_name_error(femu_slice_t bucket) {
  if (bucket.len == 0U) return "name is empty";
  if (bucket.len > FEMU_SESSION_BUCKET_MAX) return "name is too long";
  for (size_t i = 0U; i < bucket.len; i++) {
    uint8_t ch = bucket.ptr[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.')) {
      return "bucket name contains an invalid character";
    }
  }
  return NULL;
}

static bool valid_api_key(femu_slice_t key) {
  if (key.len < 1U || key.len > FEMU_SESSION_API_KEY_MAX) return false;
  for (size_t i = 0U; i < key.len; i++) {
    uint8_t ch = key.ptr[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
          ch == '.')) {
      return false;
    }
  }
  return true;
}

/* The refusal for a session name or project that is already taken (`conflicting_session`); 0 when neither is. */
static uint16_t conflicting_session(const femu_session_registry_t *reg, femu_slice_t name, femu_slice_t project,
                                    char *message, size_t cap) {
  if (find_session(reg, name) != NULL) {
    return refuse(message, cap, 409U, "ALREADY_EXISTS : session \"%.*s\"", (int)name.len, (const char *)name.ptr);
  }
  if (find_project(reg, project) != NULL) {
    return refuse(message, cap, 409U, "ALREADY_EXISTS : project \"%.*s\" already has a session", (int)project.len,
                  (const char *)project.ptr);
  }
  return 0U;
}

static char *copy_string(femu_slice_t s) {
  char *copy = (char *)malloc(s.len + 1U);
  if (copy == NULL) return NULL;
  if (s.len > 0U) memcpy(copy, s.ptr, s.len);
  copy[s.len] = '\0';
  return copy;
}

/* The sorted set of `items` (duplicates dropped) as owned strings; `false` when out of memory. */
static bool copy_sorted_set(const femu_slice_t *items, size_t count, char ***out, size_t *out_count) {
  *out = NULL;
  *out_count = 0U;
  if (count == 0U) return true;
  char **set = (char **)calloc(count, sizeof(*set));
  if (set == NULL) return false;
  size_t n = 0U;
  for (size_t i = 0U; i < count; i++) {
    size_t at = 0U;
    bool present = false;
    for (; at < n; at++) {
      size_t len = strlen(set[at]);
      size_t common = len < items[i].len ? len : items[i].len;
      int order = common > 0U ? memcmp(set[at], items[i].ptr, common) : 0;
      if (order == 0) order = len < items[i].len ? -1 : (len > items[i].len ? 1 : 0);
      if (order == 0) present = true;
      if (order >= 0) break;
    }
    if (present) continue;
    char *copy = copy_string(items[i]);
    if (copy == NULL) {
      free_strings(set, n);
      return false;
    }
    memmove(&set[at + 1U], &set[at], (n - at) * sizeof(*set));
    set[at] = copy;
    n++;
  }
  *out = set;
  *out_count = n;
  return true;
}

uint16_t femu_sessions_add(femu_session_registry_t *reg, const femu_session_request_t *request, char *message,
                           size_t message_cap) {
  if (!request->has_project) return refuse(message, message_cap, 400U, "INVALID_ARGUMENT : project is required");
  femu_slice_t project = request->project;
  if (!valid_id(project)) {
    return refuse(message, message_cap, 400U,
                  "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)");
  }
  if (reg->require_demo_prefix && (project.len < 5U || memcmp(project.ptr, "demo-", 5U) != 0)) {
    return refuse(message, message_cap, 400U,
                  "INVALID_ARGUMENT : projects must start with demo- (projects.requireDemoPrefix)");
  }
  femu_slice_t name = request->has_name ? request->name : project;
  if (!valid_id(name)) {
    return refuse(message, message_cap, 400U,
                  "INVALID_ARGUMENT : name must be lowercase letters, digits and dashes (1..=63)");
  }
  uint16_t taken = conflicting_session(reg, name, project, message, message_cap);
  if (taken != 0U) return taken;
  for (size_t i = 0U; i < request->bucket_count; i++) {
    if (!request->bucket_is_string[i]) {
      return refuse(message, message_cap, 400U, "INVALID_ARGUMENT : buckets[%zu] must be a string", i);
    }
    const char *why = bucket_name_error(request->buckets[i]);
    if (why != NULL) return refuse(message, message_cap, 400U, "INVALID_ARGUMENT : buckets[%zu]: %s", i, why);
  }
  for (size_t i = 0U; i < request->api_key_count; i++) {
    if (!request->api_key_is_string[i] || !valid_api_key(request->api_keys[i])) {
      return refuse(message, message_cap, 400U, "INVALID_ARGUMENT : apiKeys[%zu] must be 1..=128 of [A-Za-z0-9._-]", i);
    }
  }
  /* This build's bounds, after the reference's own checks so its messages come first. */
  if (request->bucket_count > FEMU_SESSION_MAX_BUCKETS) {
    return refuse(message, message_cap, 400U, "INVALID_ARGUMENT : femu_cli takes at most %u buckets per session",
                  FEMU_SESSION_MAX_BUCKETS);
  }
  if (request->api_key_count > FEMU_SESSION_MAX_API_KEYS) {
    return refuse(message, message_cap, 400U, "INVALID_ARGUMENT : femu_cli takes at most %u apiKeys per session",
                  FEMU_SESSION_MAX_API_KEYS);
  }
  /* `Tenancy::register`: a bucket or a key that belongs elsewhere refuses the whole registration. */
  for (size_t i = 0U; i < request->bucket_count; i++) {
    femu_slice_t bucket = request->buckets[i];
    const char *owner = femu_sessions_project_of_bucket(reg, bucket);
    if (strcmp(owner, reg->default_project) != 0 && !slice_is(project, owner)) {
      return refuse(message, message_cap, 409U, "ALREADY_EXISTS : bucket \"%.*s\" belongs to project \"%s\"",
                    (int)bucket.len, (const char *)bucket.ptr, owner);
    }
    femu_slice_t conventional = conventional_bucket_project(bucket);
    if (conventional.len > 0U && !femu_slice_eq(conventional, project)) {
      return refuse(message, message_cap, 409U, "ALREADY_EXISTS : bucket \"%.*s\" is another project's default bucket",
                    (int)bucket.len, (const char *)bucket.ptr);
    }
  }
  for (size_t i = 0U; i < request->api_key_count; i++) {
    const char *owner = femu_sessions_project_of_api_key(reg, request->api_keys[i]);
    if (owner != NULL) {
      return refuse(message, message_cap, 409U, "ALREADY_EXISTS : API key \"%.*s\" belongs to project \"%s\"",
                    (int)request->api_keys[i].len, (const char *)request->api_keys[i].ptr, owner);
    }
  }
  if (reg->count >= FEMU_SESSIONS_MAX) {
    return refuse(message, message_cap, 429U, "RESOURCE_EXHAUSTED : femu_cli holds at most %u sessions",
                  FEMU_SESSIONS_MAX);
  }
  /* Everything is checked: build the row aside, then insert it in name order. Nothing changes on a failure. */
  session_t row;
  memset(&row, 0, sizeof(row));
  memcpy(row.name, name.ptr, name.len);
  memcpy(row.project, project.ptr, project.len);
  if (!copy_sorted_set(request->buckets, request->bucket_count, &row.buckets, &row.bucket_count) ||
      !copy_sorted_set(request->api_keys, request->api_key_count, &row.api_keys, &row.api_key_count)) {
    session_release(&row);
    return refuse(message, message_cap, 500U, "INTERNAL");
  }
  size_t at = 0U;
  while (at < reg->count && strcmp(reg->rows[at].name, row.name) < 0) at++;
  memmove(&reg->rows[at + 1U], &reg->rows[at], (reg->count - at) * sizeof(reg->rows[0]));
  reg->rows[at] = row;
  reg->count++;
  return 200U;
}

uint16_t femu_sessions_remove(femu_session_registry_t *reg, femu_slice_t name) {
  const session_t *found = find_session(reg, name);
  if (found == NULL) return 404U;
  /* The reference tells the default session by its project, which no other session can have. */
  if (strcmp(found->project, reg->default_project) == 0) return 400U;
  size_t at = (size_t)(found - reg->rows);
  session_release(&reg->rows[at]);
  memmove(&reg->rows[at], &reg->rows[at + 1U], (reg->count - at - 1U) * sizeof(reg->rows[0]));
  reg->count--;
  memset(&reg->rows[reg->count], 0, sizeof(reg->rows[0]));
  return 200U;
}

bool femu_sessions_consistent(const femu_session_registry_t *reg) {
  if (reg->count < 1U || reg->count > FEMU_SESSIONS_MAX) return false;
  bool has_default = false;
  for (size_t i = 0U; i < reg->count; i++) {
    const session_t *s = &reg->rows[i];
    if (strcmp(s->name, k_default_session) == 0) {
      has_default = strcmp(s->project, reg->default_project) == 0;
    } else if (strcmp(s->project, reg->default_project) == 0) {
      return false;
    }
    if (i > 0U && strcmp(reg->rows[i - 1U].name, s->name) >= 0) return false; /* sorted, so unique */
    for (size_t j = 0U; j < i; j++) {
      if (strcmp(reg->rows[j].project, s->project) == 0) return false;
      for (size_t a = 0U; a < s->bucket_count; a++) {
        for (size_t b = 0U; b < reg->rows[j].bucket_count; b++) {
          if (strcmp(s->buckets[a], reg->rows[j].buckets[b]) == 0) return false;
        }
      }
      for (size_t a = 0U; a < s->api_key_count; a++) {
        for (size_t b = 0U; b < reg->rows[j].api_key_count; b++) {
          if (strcmp(s->api_keys[a], reg->rows[j].api_keys[b]) == 0) return false;
        }
      }
    }
    for (size_t a = 1U; a < s->bucket_count; a++) {
      if (strcmp(s->buckets[a - 1U], s->buckets[a]) >= 0) return false;
    }
    for (size_t a = 1U; a < s->api_key_count; a++) {
      if (strcmp(s->api_keys[a - 1U], s->api_keys[a]) >= 0) return false;
    }
  }
  return has_default;
}

/* --- The routes --- */

/* A JSON text built in the request's scratch arena. Every string written is made of characters JSON does not
 * escape (validated names), or goes through `out_quoted`. */
typedef struct {
  char *buf;
  size_t cap;
  size_t len;
  bool overflow;
} out_t;

static bool out_init(out_t *o, femu_arena_t *arena, size_t cap) {
  o->buf = (char *)femu_arena_alloc(arena, cap);
  o->cap = cap;
  o->len = 0U;
  o->overflow = o->buf == NULL;
  return !o->overflow;
}

static void out_put(out_t *o, const char *text, size_t n) {
  if (o->overflow || n > o->cap - o->len) {
    o->overflow = true;
    return;
  }
  memcpy(o->buf + o->len, text, n);
  o->len += n;
}

static void out_puts(out_t *o, const char *text) {
  out_put(o, text, strlen(text));
}

static bool route_reply(femu_server_route_reply_t *reply, uint16_t status, const out_t *o) {
  reply->content_type = "application/json";
  if (o->overflow) {
    reply->status = 500U;
    reply->reason = "Internal Server Error";
    reply->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    return true;
  }
  reply->status = status;
  reply->reason = status == 200U   ? "OK"
                  : status == 400U ? "Bad Request"
                  : status == 404U ? "Not Found"
                  : status == 409U ? "Conflict"
                  : status == 429U ? "Too Many Requests"
                                   : "Internal Server Error";
  reply->body = femu_slice_from_bytes((const uint8_t *)o->buf, o->len);
  return true;
}

/* The reference's error body (`api_error::firebase_minimal`). `message` holds only printable ASCII; `"` and `\`
 * are escaped. */
static bool route_error(femu_server_t *srv, femu_server_route_reply_t *reply, uint16_t status, const char *message) {
  out_t o;
  size_t n = strlen(message);
  (void)out_init(&o, &srv->scratch_arena, 2U * n + 64U);
  char head[48];
  (void)snprintf(head, sizeof(head), "{\"error\":{\"code\":%u,\"message\":\"", (unsigned)status);
  out_puts(&o, head);
  for (size_t i = 0U; i < n; i++) {
    if (message[i] == '"' || message[i] == '\\') out_put(&o, "\\", 1U);
    out_put(&o, &message[i], 1U);
  }
  out_puts(&o, "\"}}");
  return route_reply(reply, status, &o);
}

static femu_session_registry_t *registry_of(femu_server_t *srv) {
  if (srv->sessions == NULL) srv->sessions = femu_sessions_create(srv->project_id, !srv->sessions_allow_non_demo_projects);
  srv->services.profile.auth_sessions = srv->sessions; /* Auth serves the registered projects (femu_auth_project.c) */
  return srv->sessions;
}

/* `GET /v1/sessions/{name}` (reference `clock_route` and `clock_json`): every session reads the one clock. */
static bool reply_session_clock(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session,
                                const femu_session_registry_t *reg, femu_i128_t now) {
  char rfc[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(now, false, rfc, NULL) != FEMU_CLOCK_OK) memcpy(rfc, "out-of-range", 13U);
  out_t o;
  (void)out_init(&o, &srv->scratch_arena, 256U + FEMU_RFC3339_MAX_BYTES);
  char text[192 + FEMU_RFC3339_MAX_BYTES];
  (void)snprintf(text, sizeof(text),
                 "{\"clock\":{\"backwardsSets\":%u,\"clock\":\"%s\",\"running\":%s},\"edition\":\"standard\","
                 "\"requireDemoPrefix\":%s,\"session\":\"",
                 (unsigned)srv->clock.backwards_sets, rfc, srv->clock.following ? "true" : "false",
                 reg->require_demo_prefix ? "true" : "false");
  out_puts(&o, text);
  out_put(&o, (const char *)session.ptr, session.len);
  out_puts(&o, "\"}");
  return route_reply(reply, 200U, &o);
}

static void out_string_array(out_t *o, char *const *items, size_t count) {
  out_puts(o, "[");
  for (size_t i = 0U; i < count; i++) {
    out_puts(o, i == 0U ? "\"" : ",\"");
    out_puts(o, items[i]);
    out_puts(o, "\"");
  }
  out_puts(o, "]");
}

static bool reply_session_list(femu_server_t *srv, femu_server_route_reply_t *reply, const femu_session_registry_t *reg) {
  size_t cap = 32U;
  for (size_t i = 0U; i < reg->count; i++) {
    cap += 64U + 2U * (FEMU_SESSION_ID_MAX + 1U);
    for (size_t k = 0U; k < reg->rows[i].bucket_count; k++) cap += strlen(reg->rows[i].buckets[k]) + 3U;
  }
  out_t o;
  (void)out_init(&o, &srv->scratch_arena, cap);
  out_puts(&o, "{\"sessions\":[");
  for (size_t i = 0U; i < reg->count; i++) {
    const session_t *s = &reg->rows[i];
    out_puts(&o, i == 0U ? "{\"buckets\":" : ",{\"buckets\":");
    out_string_array(&o, s->buckets, s->bucket_count);
    out_puts(&o, ",\"name\":\"");
    out_puts(&o, s->name);
    out_puts(&o, "\",\"project\":\"");
    out_puts(&o, s->project);
    out_puts(&o, "\"}");
  }
  out_puts(&o, "]}");
  return route_reply(reply, 200U, &o);
}

/* Takes `key` out of the body when it is an array (anything else counts as absent, as the reference reads it). */
static bool read_string_list(femu_arena_t *arena, const femu_json_val_t *body, const char *key, const femu_slice_t **items,
                             const bool **is_string, size_t *count) {
  *items = NULL;
  *is_string = NULL;
  *count = 0U;
  const femu_json_val_t *v = body != NULL ? femu_json_object_get(body, femu_slice_from_cstr(key)) : NULL;
  if (v == NULL || v->kind != FEMU_JSON_ARRAY || v->u.array_val.count == 0U) return true;
  size_t n = v->u.array_val.count;
  femu_slice_t *slices = (femu_slice_t *)femu_arena_alloc(arena, n * sizeof(*slices));
  bool *flags = (bool *)femu_arena_alloc(arena, n * sizeof(*flags));
  if (slices == NULL || flags == NULL) return false;
  for (size_t i = 0U; i < n; i++) {
    const femu_json_val_t *item = &v->u.array_val.items[i];
    flags[i] = item->kind == FEMU_JSON_STRING;
    slices[i] = flags[i] ? item->u.str_val : femu_slice_from_bytes(NULL, 0U);
  }
  *items = slices;
  *is_string = flags;
  *count = n;
  return true;
}

static bool create_session(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply,
                           femu_session_registry_t *reg) {
  femu_arena_t *arena = &srv->scratch_arena;
  femu_json_val_t parsed;
  const femu_json_val_t *body = NULL;
  if (req->body.len > 0U) {
    if (femu_json_parse(req->body, arena, &parsed) != FEMU_JSON_OK) {
      return route_error(srv, reply, 400U, "INVALID_JSON_PAYLOAD");
    }
    if (parsed.kind == FEMU_JSON_OBJECT) body = &parsed;
  }
  femu_session_request_t request;
  memset(&request, 0, sizeof(request));
  const femu_json_val_t *project = body != NULL ? femu_json_object_get(body, femu_slice_from_cstr("project")) : NULL;
  if (project != NULL && project->kind == FEMU_JSON_STRING) {
    request.has_project = true;
    request.project = project->u.str_val;
  }
  const femu_json_val_t *name = body != NULL ? femu_json_object_get(body, femu_slice_from_cstr("name")) : NULL;
  if (name != NULL && name->kind == FEMU_JSON_STRING) {
    request.has_name = true;
    request.name = name->u.str_val;
  }
  if (!read_string_list(arena, body, "buckets", &request.buckets, &request.bucket_is_string, &request.bucket_count) ||
      !read_string_list(arena, body, "apiKeys", &request.api_keys, &request.api_key_is_string, &request.api_key_count)) {
    return route_error(srv, reply, 500U, "INTERNAL");
  }
  char message[512];
  uint16_t status = femu_sessions_add(reg, &request, message, sizeof(message));
  if (status != 200U) return route_error(srv, reply, status, message);
  /* The answer repeats `buckets` as they were sent (order and repeats), the registry keeps the set. */
  size_t cap = 96U + 2U * (FEMU_SESSION_ID_MAX + 1U);
  for (size_t i = 0U; i < request.bucket_count; i++) cap += request.buckets[i].len + 3U;
  femu_slice_t session = request.has_name ? request.name : request.project;
  out_t o;
  (void)out_init(&o, arena, cap);
  out_puts(&o, "{\"buckets\":[");
  for (size_t i = 0U; i < request.bucket_count; i++) {
    out_puts(&o, i == 0U ? "\"" : ",\"");
    out_put(&o, (const char *)request.buckets[i].ptr, request.buckets[i].len);
    out_puts(&o, "\"");
  }
  out_puts(&o, "],\"created\":true,\"name\":\"");
  out_put(&o, (const char *)session.ptr, session.len);
  out_puts(&o, "\",\"project\":\"");
  out_put(&o, (const char *)request.project.ptr, request.project.len);
  out_puts(&o, "\"}");
  return route_reply(reply, 200U, &o);
}

/* `NOT_FOUND : no session "<name>" (POST /v1/sessions creates one)`. The name comes from the request path, so it is
 * repeated only when it is short printable ASCII (Rust's `{:?}` then only escapes `"` and `\`). */
static bool reply_no_session(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session) {
  char message[2U * 128U + 96U];
  size_t n = 0U;
  bool repeat = session.len <= 128U;
  for (size_t i = 0U; repeat && i < session.len; i++) repeat = session.ptr[i] >= 0x20U && session.ptr[i] < 0x7FU;
  if (!repeat) return route_error(srv, reply, 404U, "NOT_FOUND");
  n = (size_t)snprintf(message, sizeof(message), "NOT_FOUND : no session \"");
  for (size_t i = 0U; i < session.len; i++) {
    if (session.ptr[i] == '"' || session.ptr[i] == '\\') message[n++] = '\\';
    message[n++] = (char)session.ptr[i];
  }
  (void)snprintf(message + n, sizeof(message) - n, "\" (POST /v1/sessions creates one)");
  return route_error(srv, reply, 404U, message);
}

static bool path_ends_with(femu_slice_t path, const char *suffix) {
  size_t n = strlen(suffix);
  return path.len >= n && memcmp(path.ptr + path.len - n, suffix, n) == 0;
}

bool femu_control_sessions_route(femu_server_t *srv,
                                 const femu_http1_req_t *req,
                                 bool control_token_ok,
                                 femu_i128_t now,
                                 femu_server_route_reply_t *reply) {
  (void)control_token_ok; /* the server's admission already required it where the reference does */
  femu_slice_t m = req->method;
  femu_slice_t p = req->path_raw;

  if (slice_is(p, "/v1/rules")) {
    if (!slice_is(m, "DELETE")) return false; /* PUT is the server's; nothing else is served */
    /* Reference `RulesetSlot::clear`: the body is not read, and deleting twice answers the same. */
    (void)femu_services_set_rules(&srv->services, femu_slice_from_bytes(NULL, 0U), NULL, NULL);
    reply->status = 200U;
    reply->reason = "OK";
    reply->content_type = "application/json";
    reply->body = femu_slice_from_cstr("{\"loaded\":false}");
    reply->notify_listeners = true; /* a listener's query is decided again without the ruleset */
    return true;
  }

  static const char k_collection[] = "/v1/sessions";
  size_t cn = sizeof(k_collection) - 1U;
  if (p.len < cn || memcmp(p.ptr, k_collection, cn) != 0) return false;
  if (p.len > cn && p.ptr[cn] != '/') return false;
  femu_session_registry_t *reg = registry_of(srv);
  if (reg == NULL) return route_error(srv, reply, 500U, "INTERNAL");

  if (p.len == cn) {
    if (slice_is(m, "GET")) return reply_session_list(srv, reply, reg);
    if (slice_is(m, "POST")) return create_session(srv, req, reply, reg);
    return route_error(srv, reply, 404U, "NOT_FOUND");
  }

  /* `/v1/sessions/{name}[/{action}]` (reference `session_route`). Routes of the default session and App Check's
   * observations, which checks the control token itself, stay with the server. */
  if (path_ends_with(p, "/appCheck/observations")) return false;
  femu_slice_t rest = femu_slice_from_bytes(p.ptr + cn + 1U, p.len - cn - 1U);
  /* The name ends at `/` (a sub-route; a lone trailing slash names the session itself) or at `:` (a custom verb
   * such as `default:awaitIdle`). */
  size_t name_len = 0U;
  while (name_len < rest.len && rest.ptr[name_len] != '/' && rest.ptr[name_len] != ':') name_len++;
  femu_slice_t session = femu_slice_from_bytes(rest.ptr, name_len);
  size_t action_len = rest.len - name_len;
  if (action_len == 1U && rest.ptr[name_len] == '/') action_len = 0U;
  if (session.len == 0U) return route_error(srv, reply, 404U, "NOT_FOUND");
  const char *project = femu_sessions_project(reg, session);
  if (project == NULL) return reply_no_session(srv, reply, session);
  if (action_len > 0U) {
    if (slice_is(session, k_default_session)) return false; /* the server's own routes */
    return route_error(srv, reply, 404U, "NOT_FOUND : femu_cli serves this route for the default session only");
  }
  if (slice_is(m, "GET")) return reply_session_clock(srv, reply, session, reg, now);
  if (slice_is(m, "DELETE")) {
    char body[96U + 2U * (FEMU_SESSION_ID_MAX + 1U)];
    char project_copy[FEMU_SESSION_ID_MAX + 1U];
    memcpy(project_copy, project, strlen(project) + 1U);
    uint16_t status = femu_sessions_remove(reg, session);
    if (status == 400U) {
      return route_error(srv, reply, 400U, "INVALID_ARGUMENT : the default session cannot be deleted; reset it");
    }
    out_t o;
    (void)out_init(&o, &srv->scratch_arena, sizeof(body));
    (void)snprintf(body, sizeof(body), "{\"deleted\":true,\"project\":\"%s\",\"session\":\"%.*s\"}", project_copy,
                   (int)session.len, (const char *)session.ptr);
    out_puts(&o, body);
    return route_reply(reply, 200U, &o);
  }
  return route_error(srv, reply, 404U, "NOT_FOUND");
}
