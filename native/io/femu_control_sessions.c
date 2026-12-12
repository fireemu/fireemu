#include "femu_control_sessions.h"
#include "femu_control_diagnostics.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_appcheck.h"
#include "femu_clock.h"
#include "femu_json.h"
#include "femu_functions_runtime.h"
#include "femu_ps_port.h"
#include "femu_services.h"
#include "femu_session_pubsub.h"
#include "femu_services_internal.h"

/* --- The registry --- */

typedef struct {
  char name[FEMU_SESSION_ID_MAX + 1U];
  char project[FEMU_SESSION_ID_MAX + 1U];
  char **buckets; /* a sorted set, as the reference's `BTreeSet` */
  size_t bucket_count;
  char **api_keys;
  size_t api_key_count;
  /* The lifecycle serial of a named session (0 for the default one): drawn from the registry's counter when the
   * session is registered and at each reset and restore (`femu_session_scope.h`). */
  uint64_t serial;
  femu_session_snapshots_t snapshots;
  /* The Auth store of a named session (empty for the default one, whose store is the daemon's): a request for the
   * project and a verification of its tokens work on a fork view of it (`femu_auth_project.c`). */
  femu_cow_btree_t auth;
} session_t;

struct femu_session_registry {
  char default_project[FEMU_SESSION_ID_MAX + 1U];
  bool require_demo_prefix;
  session_t rows[FEMU_SESSIONS_MAX]; /* sorted by name, as the reference's `BTreeMap` */
  size_t count;
  uint64_t last_serial; /* daemon-wide (reference `next_lifecycle_serial`): a value is never drawn twice */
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
  femu_session_snapshots_clear(&s->snapshots);
  femu_btree_destroy(&s->auth); /* a fork view a verification still holds keeps its nodes */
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
  femu_btree_init(&reg->rows[0].auth);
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

const char *femu_sessions_default_project(const femu_session_registry_t *reg) {
  return reg->default_project;
}

const char *femu_sessions_project_at(const femu_session_registry_t *reg, size_t i) {
  return i < reg->count ? reg->rows[i].project : NULL;
}

/* The row of a named session (not the default one) by its name. */
static session_t *find_named(femu_session_registry_t *reg, femu_slice_t name) {
  session_t *s = (session_t *)find_session(reg, name);
  return s != NULL && strcmp(s->project, reg->default_project) != 0 ? s : NULL;
}

bool femu_sessions_named_serial(const femu_session_registry_t *reg, femu_slice_t project, uint64_t *out_serial) {
  if (femu_slice_eq(project, femu_slice_from_cstr(reg->default_project))) return false;
  const session_t *s = find_project(reg, project);
  if (s == NULL) return false;
  *out_serial = s->serial;
  return true;
}

bool femu_sessions_advance(femu_session_registry_t *reg, femu_slice_t name) {
  session_t *s = find_named(reg, name);
  if (s == NULL) return false;
  s->serial = ++reg->last_serial;
  return true;
}

femu_cow_btree_t *femu_sessions_auth_store(femu_session_registry_t *reg, femu_slice_t project) {
  if (femu_slice_eq(project, femu_slice_from_cstr(reg->default_project))) return NULL;
  session_t *s = (session_t *)(uintptr_t)find_project(reg, project);
  return s != NULL ? &s->auth : NULL;
}

femu_session_snapshots_t *femu_sessions_snapshots(femu_session_registry_t *reg, femu_slice_t name) {
  session_t *s = find_named(reg, name);
  return s != NULL ? &s->snapshots : NULL;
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
  static const char appspot[] = ".appspot.com";
  static const char storage[] = ".firebasestorage.app";
  static const struct {
    const char *text;
    size_t length;
  } suffixes[] = {{appspot, sizeof(appspot) - 1U}, {storage, sizeof(storage) - 1U}};
  for (size_t i = 0U; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
    size_t n = suffixes[i].length;
    if (bucket.len > n && memcmp(bucket.ptr + bucket.len - n, suffixes[i].text, n) == 0) {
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

static uint16_t sessions_add(femu_session_registry_t *reg, const femu_session_request_t *request,
                             const femu_services_t *services, char *message, size_t message_cap) {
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
  femu_btree_init(&row.auth);
  if (!copy_sorted_set(request->buckets, request->bucket_count, &row.buckets, &row.bucket_count) ||
      !copy_sorted_set(request->api_keys, request->api_key_count, &row.api_keys, &row.api_key_count) ||
      (services != NULL && !femu_auth_seed_session_config(services, &row.auth))) {
    session_release(&row);
    return refuse(message, message_cap, 500U, "INTERNAL");
  }
  femu_appcheck_t *appcheck = services != NULL ? services->appcheck : NULL;
  femu_appcheck_project_restore_t *prepared;
  if (!femu_appcheck_prepare_session_transition(appcheck, project, &prepared)) {
    session_release(&row);
    return refuse(message, message_cap, 500U, "INTERNAL");
  }
  row.serial = ++reg->last_serial;
  size_t at = 0U;
  while (at < reg->count && strcmp(reg->rows[at].name, row.name) < 0) at++;
  memmove(&reg->rows[at + 1U], &reg->rows[at], (reg->count - at) * sizeof(reg->rows[0]));
  reg->rows[at] = row;
  reg->count++;
  femu_appcheck_commit_session_refresh(appcheck, prepared);
  return 200U;
}

uint16_t femu_sessions_add(femu_session_registry_t *reg, const femu_session_request_t *request, char *message,
                           size_t message_cap) {
  return sessions_add(reg, request, NULL, message, message_cap);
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
  uint16_t status = sessions_add(reg, &request, &srv->services, message, sizeof(message));
  if (status != 200U) return route_error(srv, reply, status, message);
  femu_ps_port_reset_scope(srv, &request.project);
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

/* For printable ASCII session names, a JSON string uses the same escaping as Rust's debug formatter. */
bool femu_control_session_not_found(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session) {
  bool repeat = session.len > 0U && session.len < FEMU_HTTP1_MAX_HEADER_BYTES;
  for (size_t i = 0U; repeat && i < session.len; i++) {
    repeat = session.ptr[i] >= 0x20U && session.ptr[i] < 0x7FU && session.ptr[i] != '/';
  }
  if (!repeat) return route_error(srv, reply, 404U, "NOT_FOUND");

  femu_sbuf_t message;
  femu_sbuf_init(&message, &srv->scratch_arena, 0U);
  (void)femu_sbuf_puts(&message, "NOT_FOUND : no session ");
  (void)femu_sbuf_put_json_str(&message, session);
  (void)femu_sbuf_puts(&message, " (POST /v1/sessions creates one)");
  femu_slice_t text;
  if (!femu_sbuf_finish_arena(&message, &text)) return route_error(srv, reply, 404U, "NOT_FOUND");
  return route_error(srv, reply, 404U, (const char *)text.ptr);
}

static void append_resource_gauge(femu_sbuf_t *buf, const char *id, const char *measure,
                                  const char *unit, uint64_t current, uint64_t limit) {
  char gauge[256];
  snprintf(gauge, sizeof(gauge),
           "{\"id\":\"%s\",\"measure\":\"%s\",\"unit\":\"%s\",\"current\":%" PRIu64
           ",\"limit\":%" PRIu64 ",\"reclaimable\":0}", id, measure, unit, current, limit);
  (void)femu_sbuf_puts(buf, gauge);
}

static int resource_snapshot_order(const void *left, const void *right) {
  return femu_slice_cmp(*(const femu_slice_t *)left, *(const femu_slice_t *)right);
}

static void append_snapshot_resources(femu_sbuf_t *buf, const femu_cow_btree_t *store,
                                      const femu_session_snapshots_t *named) {
  femu_slice_t names[FEMU_BTREE_MAX_SNAPSHOTS];
  size_t count = named != NULL ? named->count : 0U;
  if (store != NULL) {
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      const femu_btree_snapshot_t *snap = &store->snapshots[i];
      if (snap->valid) names[count++] = femu_slice_from_bytes((const uint8_t *)snap->name, snap->name_len);
    }
    qsort(names, count, sizeof(names[0]), resource_snapshot_order);
  }

  (void)femu_sbuf_puts(buf, "{\"service\":\"snapshots\",\"gauges\":[");
  append_resource_gauge(buf, "snapshots.retained", "logical", "count", count,
                        store != NULL ? FEMU_BTREE_MAX_SNAPSHOTS : FEMU_SESSION_SNAPSHOTS_MAX);
  if (named != NULL || count == 0U) {
    (void)femu_sbuf_put_byte(buf, ',');
    append_resource_gauge(buf, "snapshots.retained_bytes", "estimate", "bytes",
                          named != NULL ? femu_session_snapshots_bytes(named) : 0U,
                          FEMU_SESSION_SNAPSHOT_BYTES_MAX);
  }
  char number[128];
  snprintf(number, sizeof(number), "],\"refusals\":[],\"roots\":{\"total\":%zu,\"truncated\":false,\"items\":[", count);
  (void)femu_sbuf_puts(buf, number);
  for (size_t i = 0U; i < count; i++) {
    const femu_session_snap_t *snap = named != NULL ? named->items[i] : NULL;
    if (i != 0U) (void)femu_sbuf_put_byte(buf, ',');
    (void)femu_sbuf_puts(buf, "{\"kind\":\"snapshot\",\"id\":");
    (void)femu_sbuf_put_json_str(buf, snap != NULL ? femu_session_snap_name(snap) : names[i]);
    if (snap != NULL) {
      snprintf(number, sizeof(number), ",\"count\":%u,\"bytes\":%" PRIu64,
               3U + (unsigned)femu_session_snap_has_appcheck(snap), femu_session_snap_bytes(snap));
      (void)femu_sbuf_puts(buf, number);
    } else {
      (void)femu_sbuf_puts(buf, ",\"count\":null,\"bytes\":null");
    }
    (void)femu_sbuf_puts(buf, ",\"outstanding\":false}");
  }
  (void)femu_sbuf_puts(buf, "]}}");
}

void femu_control_resources(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session, bool get) {
  const bool is_default = slice_is(session, "default");
  const char *project = is_default ? srv->project_id :
                        srv->sessions != NULL ? femu_sessions_project(srv->sessions, session) : NULL;
  if (project == NULL) {
    (void)femu_control_session_not_found(srv, reply, session);
    return;
  }
  if (!get) {
    (void)route_error(srv, reply, 404U, "NOT_FOUND");
    return;
  }
  femu_sbuf_t buf;
  femu_sbuf_init(&buf, &srv->scratch_arena, 1024U);
  (void)femu_sbuf_puts(&buf, "{\"schemaVersion\":1,\"session\":");
  (void)femu_sbuf_put_json_str(&buf, session);
  (void)femu_sbuf_puts(&buf, ",\"project\":");
  (void)femu_sbuf_put_json_str(&buf, femu_slice_from_cstr(project));
  (void)femu_sbuf_puts(&buf, ",\"complete\":false,\"rootBudget\":64,\"services\":[");
  const femu_session_snapshots_t *named = is_default ? NULL : femu_session_scope_snapshots(srv->sessions, session);
  append_snapshot_resources(&buf, is_default ? &srv->store : NULL, named);
  if (srv->fn_rt != NULL) {
    if (is_default) {
      char *functions = femu_fn_runtime_resource_service(srv->fn_rt);
      if (functions == NULL) buf.oom = true;
      else {
        (void)femu_sbuf_put_byte(&buf, ',');
        (void)femu_sbuf_puts(&buf, functions);
        free(functions);
      }
    } else {
      (void)femu_sbuf_puts(&buf, ",{\"service\":\"functions\",\"gauges\":[],\"refusals\":[],"
                              "\"roots\":{\"total\":0,\"truncated\":false,\"items\":[]}}");
    }
  }
  (void)femu_sbuf_puts(&buf, "],\"errors\":[{\"service\":\"resources\","
                          "\"message\":\"Some service collectors and default snapshot estimates are unavailable\"}]}");
  if (!femu_sbuf_finish_arena(&buf, &reply->body)) {
    (void)route_error(srv, reply, 500U, "INTERNAL");
    return;
  }
  reply->status = 200U;
  reply->reason = "OK";
  reply->content_type = "application/json";
}

/* --- The routes of a named session (reference control.rs `session_route` 1892-2060, `reset_session` 2063-2100,
 * `snapshot_route` 2870-3060). Its snapshots are its own: a name the daemon's session or another session holds is
 * not found here. --- */

/* The parts a snapshot names (the reference's list, whatever this build holds of them). */
#define NAMED_SNAPSHOT_PARTS "\"firestore\",\"firestore field config\",\"storage\",\"database\",\"auth\",\"faults\",\"text indexes\",\"pubsub\""
static const char kSnapshotParts[] = "[" NAMED_SNAPSHOT_PARTS "]";
static const char kSnapshotPartsWithAppCheck[] = "[" NAMED_SNAPSHOT_PARTS ",\"app check\"]";
#undef NAMED_SNAPSHOT_PARTS
#define SNAPSHOT_PART_COUNT 8U

static const char kSnapshotNameRequired[] = "INVALID_ARGUMENT : name ([A-Za-z0-9._-], at most 64 characters) is required";

static bool reply_json(femu_server_t *srv, femu_server_route_reply_t *reply, uint16_t status, const char *text) {
  out_t o;
  (void)out_init(&o, &srv->scratch_arena, strlen(text) + 1U);
  out_puts(&o, text);
  return route_reply(reply, status, &o);
}

/* `NOT_FOUND : no snapshot "<name>"`; the name is repeated only when it is one (path text otherwise). */
static bool reply_no_snapshot(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t name) {
  if (!femu_session_snap_name_ok(name)) return route_error(srv, reply, 404U, "NOT_FOUND");
  char message[96U + FEMU_SESSION_SNAPSHOT_NAME_MAX];
  (void)snprintf(message, sizeof(message), "NOT_FOUND : no snapshot \"%.*s\"", (int)name.len, (const char *)name.ptr);
  return route_error(srv, reply, 404U, message);
}

static bool reply_session_reset(femu_server_t *srv, femu_server_route_reply_t *reply, femu_session_registry_t *reg,
                                femu_slice_t session, const char *project) {
  uint16_t st = femu_session_scope_reset(&srv->services, reg, session);
  if (st != 200U) return route_error(srv, reply, st, st == 404U ? "NOT_FOUND" : "INTERNAL");
  femu_slice_t owner = femu_slice_from_cstr(project);
  femu_ps_port_reset_scope(srv, &owner);
  char body[96U + 4U * (FEMU_SESSION_ID_MAX + 1U)];
  (void)snprintf(body, sizeof(body), "{\"project\":\"%s\",\"reset\":true,\"scope\":\"project\",\"session\":\"%.*s\"}", project,
                 (int)session.len, (const char *)session.ptr);
  return reply_json(srv, reply, 200U, body);
}

static bool reply_snapshot_list(femu_server_t *srv, femu_server_route_reply_t *reply, const femu_session_snapshots_t *snaps,
                                femu_slice_t session) {
  uint64_t retained_bytes = femu_session_snapshots_bytes(snaps);
  uint64_t remaining_bytes = retained_bytes < FEMU_SESSION_SNAPSHOT_BYTES_MAX ? FEMU_SESSION_SNAPSHOT_BYTES_MAX - retained_bytes : 0U;
  out_t o;
  (void)out_init(&o, &srv->scratch_arena, 512U + snaps->count * (192U + FEMU_SESSION_SNAPSHOT_NAME_MAX));
  char head[384];
  (void)snprintf(head, sizeof(head),
                 "{\"byteLimit\":%llu,\"limit\":%u,\"remaining\":%u,\"remainingBytes\":%llu,\"retained\":%u,\"retainedBytes\":%llu,"
                 "\"session\":\"%.*s\",\"snapshots\":[",
                 (unsigned long long)FEMU_SESSION_SNAPSHOT_BYTES_MAX, (unsigned)FEMU_SESSION_SNAPSHOTS_MAX,
                 (unsigned)(FEMU_SESSION_SNAPSHOTS_MAX - snaps->count), (unsigned long long)remaining_bytes, (unsigned)snaps->count,
                 (unsigned long long)retained_bytes, (int)session.len, (const char *)session.ptr);
  out_puts(&o, head);
  for (size_t i = 0U; i < snaps->count; i++) {
    const femu_session_snap_t *snap = snaps->items[i];
    femu_slice_t name = femu_session_snap_name(snap);
    char item[192U + FEMU_SESSION_SNAPSHOT_NAME_MAX];
    (void)snprintf(item, sizeof(item), "%s{\"bytes\":%llu,\"clock\":\"%s\",\"name\":\"%.*s\",\"parts\":%u}", i == 0U ? "" : ",",
                   (unsigned long long)femu_session_snap_bytes(snap), femu_session_snap_clock(snap), (int)name.len,
                   (const char *)name.ptr, SNAPSHOT_PART_COUNT + (unsigned)femu_session_snap_has_appcheck(snap));
    out_puts(&o, item);
  }
  out_puts(&o, "]}");
  return route_reply(reply, 200U, &o);
}

/* Refuses what the session's budget refuses (`snapshot_budget_refusal`). */
static bool reply_snapshot_budget(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session, size_t retained) {
  char message[256U + FEMU_SESSION_ID_MAX];
  (void)snprintf(message, sizeof(message),
                 "RESOURCE_EXHAUSTED : session \"%.*s\" already retains %u snapshots (the per-session budget); delete one or capture "
                 "over a name it already holds",
                 (int)session.len, (const char *)session.ptr, (unsigned)retained);
  return route_error(srv, reply, 429U, message);
}

static bool reply_snapshot_byte_budget(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session,
                                       uint64_t projected) {
  char message[280U + FEMU_SESSION_ID_MAX];
  (void)snprintf(message, sizeof(message),
                 "RESOURCE_EXHAUSTED : session \"%.*s\" would retain about %llu bytes across its snapshots "
                 "(the per-session byte budget is %llu bytes); delete or reduce a retained snapshot",
                 (int)session.len, (const char *)session.ptr, (unsigned long long)projected,
                 (unsigned long long)FEMU_SESSION_SNAPSHOT_BYTES_MAX);
  return route_error(srv, reply, 429U, message);
}

static bool reply_snapshot_pubsub_error(femu_server_t *srv, femu_server_route_reply_t *reply,
                                        const femu_ps_error_t *error, bool restore) {
  const char *detail = error->message != NULL ? error->message : "out of memory";
  size_t size = strlen(detail) + 80U;
  char *message = femu_arena_alloc(&srv->scratch_arena, size);
  if (message == NULL) return route_error(srv, reply, 500U, "INTERNAL : Pub/Sub snapshot transition failed");
  (void)snprintf(message, size, restore ? "INTERNAL : restoring pubsub: %s; nothing was restored"
                                        : "INTERNAL : capturing pubsub: %s", detail);
  return route_error(srv, reply, 500U, message);
}

static bool reply_snapshot_capture(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply,
                                   femu_session_registry_t *reg, femu_slice_t session, femu_i128_t now) {
  femu_json_val_t body;
  const femu_json_val_t *name = NULL;
  if (femu_json_parse(req->body, &srv->scratch_arena, &body) == FEMU_JSON_OK && body.kind == FEMU_JSON_OBJECT) {
    name = femu_json_object_get(&body, femu_slice_from_cstr("name"));
  }
  if (name == NULL || name->kind != FEMU_JSON_STRING || !femu_session_snap_name_ok(name->u.str_val)) {
    return route_error(srv, reply, 400U, kSnapshotNameRequired);
  }
  char clock[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(now, false, clock, NULL) != FEMU_CLOCK_OK) memcpy(clock, "out-of-range", 13U);
  bool replaced = false;
  size_t retained = 0U;
  uint64_t projected = 0U;
  femu_ps_service_t *pubsub = femu_ps_port_service(srv);
  femu_ps_error_t ps_error;
  femu_ps_error_init(&ps_error);
  uint16_t st = femu_session_scope_capture_with_pubsub(&srv->services, reg, session, name->u.str_val, clock,
                                                       pubsub != NULL ? pubsub->reg : NULL, &ps_error, &replaced,
                                                       &retained, &projected);
  if (ps_error.code != FEMU_PS_OK || ps_error.out_of_memory) {
    bool replied = reply_snapshot_pubsub_error(srv, reply, &ps_error, false);
    femu_ps_error_reset(&ps_error);
    return replied;
  }
  if (projected != 0U) return reply_snapshot_byte_budget(srv, reply, session, projected);
  const femu_session_snapshots_t *snaps = femu_session_scope_snapshots(reg, session);
  if (st == 429U) return reply_snapshot_budget(srv, reply, session, snaps != NULL ? snaps->count : 0U);
  if (st != 200U || snaps == NULL) return route_error(srv, reply, st == 200U ? 500U : st, st == 400U ? kSnapshotNameRequired : "INTERNAL");
  uint64_t bytes = 0U;
  bool has_appcheck = false;
  for (size_t i = 0U; i < snaps->count; i++) {
    const femu_session_snap_t *snap = snaps->items[i];
    if (femu_slice_eq(femu_session_snap_name(snap), name->u.str_val)) {
      bytes = femu_session_snap_bytes(snap);
      has_appcheck = femu_session_snap_has_appcheck(snap);
      break;
    }
  }
  char text[640U + FEMU_SESSION_SNAPSHOT_NAME_MAX + FEMU_SESSION_ID_MAX];
  (void)snprintf(text, sizeof(text),
                 "{\"byteLimit\":%llu,\"bytes\":%llu,\"clock\":\"%s\",\"limit\":%u,\"name\":\"%.*s\",\"parts\":%s,\"replaced\":%s,"
                 "\"retained\":%u,\"retainedBytes\":%llu,\"session\":\"%.*s\"}",
                 (unsigned long long)FEMU_SESSION_SNAPSHOT_BYTES_MAX, (unsigned long long)bytes, clock, (unsigned)FEMU_SESSION_SNAPSHOTS_MAX,
                 (int)name->u.str_val.len, (const char *)name->u.str_val.ptr, has_appcheck ? kSnapshotPartsWithAppCheck : kSnapshotParts, replaced ? "true" : "false",
                 (unsigned)retained, (unsigned long long)femu_session_snapshots_bytes(snaps), (int)session.len,
                 (const char *)session.ptr);
  return reply_json(srv, reply, 200U, text);
}

static bool reply_snapshot_restore(femu_server_t *srv, femu_server_route_reply_t *reply, femu_session_registry_t *reg,
                                   femu_slice_t session, femu_slice_t name) {
  const char *clock = NULL;
  if (!femu_session_snap_name_ok(name)) return reply_no_snapshot(srv, reply, name);
  femu_ps_service_t *pubsub = femu_ps_port_service(srv);
  femu_ps_error_t ps_error;
  femu_ps_error_init(&ps_error);
  uint16_t st = femu_session_scope_restore_with_pubsub(&srv->services, reg, session, name, pubsub != NULL ? pubsub->reg : NULL,
                                                       &ps_error, &clock);
  if (ps_error.code != FEMU_PS_OK || ps_error.out_of_memory) {
    bool replied = reply_snapshot_pubsub_error(srv, reply, &ps_error, true);
    femu_ps_error_reset(&ps_error);
    return replied;
  }
  if (st == 404U) return reply_no_snapshot(srv, reply, name);
  if (st != 200U) return route_error(srv, reply, st, "INTERNAL");
  if (pubsub != NULL) femu_ps_port_invalidate_delivery(srv);
  char text[256U + FEMU_SESSION_SNAPSHOT_NAME_MAX + FEMU_SESSION_ID_MAX];
  (void)snprintf(text, sizeof(text), "{\"clock\":\"%s\",\"name\":\"%.*s\",\"restored\":true,\"session\":\"%.*s\"}", clock,
                 (int)name.len, (const char *)name.ptr, (int)session.len, (const char *)session.ptr);
  return reply_json(srv, reply, 200U, text);
}

static bool reply_snapshot_drop(femu_server_t *srv, femu_server_route_reply_t *reply, femu_session_registry_t *reg,
                                femu_slice_t session, femu_slice_t name) {
  size_t retained = 0U;
  uint16_t st = femu_session_snap_name_ok(name) ? femu_session_scope_drop(reg, session, name, &retained) : 404U;
  if (st == 404U) return reply_no_snapshot(srv, reply, name);
  if (st != 200U) return route_error(srv, reply, st, "INTERNAL");
  const femu_session_snapshots_t *snaps = femu_session_scope_snapshots(reg, session);
  char text[384U + FEMU_SESSION_SNAPSHOT_NAME_MAX + FEMU_SESSION_ID_MAX];
  (void)snprintf(text, sizeof(text),
                 "{\"byteLimit\":%llu,\"deleted\":true,\"limit\":%u,\"name\":\"%.*s\",\"retained\":%u,\"retainedBytes\":%llu,"
                 "\"session\":\"%.*s\"}",
                 (unsigned long long)FEMU_SESSION_SNAPSHOT_BYTES_MAX, (unsigned)FEMU_SESSION_SNAPSHOTS_MAX, (int)name.len,
                 (const char *)name.ptr, (unsigned)retained,
                 (unsigned long long)(snaps != NULL ? femu_session_snapshots_bytes(snaps) : 0U), (int)session.len,
                 (const char *)session.ptr);
  return reply_json(srv, reply, 200U, text);
}

/* `action` is what follows the session's name in the path (`/reset`, `/snapshots`, `/snapshots/{name}[:restore]`). */
static bool reply_named_clock_advance(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply) {
  femu_json_val_t body;
  if (req->body.len == 0U) {
    return route_error(srv, reply, 400U, "INVALID_ARGUMENT : seconds or millis required");
  }
  if (femu_json_parse(req->body, &srv->scratch_arena, &body) != FEMU_JSON_OK) {
    return route_error(srv, reply, 400U, "INVALID_JSON_PAYLOAD");
  }
  static const char *const calendar_fields[] = {"to", "duration", "timeZone"};
  for (size_t i = 0U; i < sizeof(calendar_fields) / sizeof(calendar_fields[0]); i++) {
    const femu_json_val_t *field = femu_json_object_get(&body, femu_slice_from_cstr(calendar_fields[i]));
    if (field != NULL && field->kind != FEMU_JSON_NULL) {
      return route_error(srv, reply, 400U, "INVALID_ARGUMENT : calendar clock advances are unavailable");
    }
  }
  const femu_json_val_t *seconds = femu_json_object_get(&body, femu_slice_from_cstr("seconds"));
  const femu_json_val_t *millis = femu_json_object_get(&body, femu_slice_from_cstr("millis"));
  femu_i128_t delta;
  if (seconds != NULL && seconds->kind == FEMU_JSON_INT64) {
    delta = femu_i128_from_sec_nanos(seconds->u.int64_val, 0U);
  } else if (millis == NULL || millis->kind != FEMU_JSON_INT64 ||
             !femu_i128_from_millis_checked(millis->u.int64_val, &delta)) {
    return route_error(srv, reply, 400U, "INVALID_ARGUMENT : seconds or millis required");
  }

  char rfc[FEMU_RFC3339_MAX_BYTES];
  /* Relative advances preserve these fields. Notification may dispatch another clock command. */
  const unsigned backwards_sets = srv->clock.backwards_sets;
  const bool running = srv->clock.following;
  femu_clock_err_t result = femu_server_advance_clock(srv, delta, rfc);
  if (result != FEMU_CLOCK_OK) {
    const char *message = result == FEMU_CLOCK_ERR_NEGATIVE_DURATION ? "INVALID_ARGUMENT : clock cannot advance by a negative duration"
                          : result == FEMU_CLOCK_ERR_FORMAT_RANGE ? "OUT_OF_RANGE : clock instant outside RFC 3339 years 0000-9999"
                          : "INVALID_ARGUMENT : clock overflow";
    return route_error(srv, reply, 400U, message);
  }
  int length = snprintf(reply->clock_body, sizeof(reply->clock_body),
                        "{\"backwardsSets\":%u,\"clock\":\"%s\",\"running\":%s}",
                        backwards_sets, rfc, running ? "true" : "false");
  if (length < 0 || (size_t)length >= sizeof(reply->clock_body)) {
    return route_error(srv, reply, 500U, "INTERNAL");
  }
  reply->status = 200U;
  reply->reason = "OK";
  reply->content_type = "application/json";
  reply->body = femu_slice_from_bytes((const uint8_t *)reply->clock_body, (size_t)length);
  return true;
}

static bool named_session_route(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply,
                                femu_session_registry_t *reg, femu_slice_t session, const char *project, femu_slice_t action,
                                femu_i128_t now) {
  femu_slice_t m = req->method;
  if (slice_is(action, "/clock:advance")) {
    if (!slice_is(m, "POST")) return route_error(srv, reply, 404U, "NOT_FOUND");
    return reply_named_clock_advance(srv, req, reply);
  }
  if (slice_is(action, "/reset")) {
    if (!slice_is(m, "POST")) return route_error(srv, reply, 404U, "NOT_FOUND");
    return reply_session_reset(srv, reply, reg, session, project);
  }
  if (slice_is(action, "/snapshots")) {
    if (slice_is(m, "GET")) return reply_snapshot_list(srv, reply, femu_session_scope_snapshots(reg, session), session);
    if (slice_is(m, "POST")) return reply_snapshot_capture(srv, req, reply, reg, session, now);
    return route_error(srv, reply, 404U, "NOT_FOUND");
  }
  static const char kItem[] = "/snapshots/";
  size_t n = sizeof(kItem) - 1U;
  if (action.len > n && memcmp(action.ptr, kItem, n) == 0) {
    femu_slice_t name = femu_slice_from_bytes(action.ptr + n, action.len - n);
    static const char kRestore[] = ":restore";
    size_t r = sizeof(kRestore) - 1U;
    if (name.len > r && memcmp(name.ptr + name.len - r, kRestore, r) == 0) {
      if (!slice_is(m, "POST")) return route_error(srv, reply, 404U, "NOT_FOUND");
      return reply_snapshot_restore(srv, reply, reg, session, femu_slice_from_bytes(name.ptr, name.len - r));
    }
    if (slice_is(m, "DELETE")) return reply_snapshot_drop(srv, reply, reg, session, name);
    return route_error(srv, reply, 404U, "NOT_FOUND");
  }
  /* Custom verbs (`:awaitIdle`) and the other routes of a session are served for the default session only. */
  return route_error(srv, reply, 404U, "NOT_FOUND : femu_cli serves this route for the default session only");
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
  if (project == NULL) return femu_control_session_not_found(srv, reply, session);
  if (action_len > 0U) {
    bool is_default = strcmp(project, reg->default_project) == 0;
    static const char functions[] = "/functions";
    if (action_len >= sizeof(functions) - 1U && memcmp(rest.ptr + name_len, functions, sizeof(functions) - 1U) == 0) {
      uint32_t status = femu_control_function_action(is_default, srv->fn_rt != NULL);
      if (status == 400U)
        return route_error(srv, reply, 400U, "FAILED_PRECONDITION : functions and Pub/Sub topics belong to the default session; use /v1/sessions/default/...");
      if (status == 404U)
        return route_error(srv, reply, 404U, "NOT_FOUND : no functions runtime is configured");
    }
    if (is_default) return false; /* the server's own routes */
    return named_session_route(srv, req, reply, reg, session, project,
                               femu_slice_from_bytes(rest.ptr + name_len, rest.len - name_len), now);
  }
  if (slice_is(m, "GET")) return reply_session_clock(srv, reply, session, reg, now);
  if (slice_is(m, "DELETE")) {
    char body[96U + 2U * (FEMU_SESSION_ID_MAX + 1U)];
    char project_copy[FEMU_SESSION_ID_MAX + 1U];
    memcpy(project_copy, project, strlen(project) + 1U);
    if (strcmp(project, reg->default_project) == 0) {
      return route_error(srv, reply, 400U, "INVALID_ARGUMENT : the default session cannot be deleted; reset it");
    }
    /* What the session owns goes with it (sessions.rs `remove`). */
    uint16_t status = femu_session_scope_remove(&srv->services, reg, session);
    if (status != 200U) return route_error(srv, reply, status, "INTERNAL");
    femu_slice_t owner = femu_slice_from_cstr(project_copy);
    femu_ps_port_reset_scope(srv, &owner);
    out_t o;
    (void)out_init(&o, &srv->scratch_arena, sizeof(body));
    (void)snprintf(body, sizeof(body), "{\"deleted\":true,\"project\":\"%s\",\"session\":\"%.*s\"}", project_copy,
                   (int)session.len, (const char *)session.ptr);
    out_puts(&o, body);
    return route_reply(reply, 200U, &o);
  }
  return route_error(srv, reply, 404U, "NOT_FOUND");
}
