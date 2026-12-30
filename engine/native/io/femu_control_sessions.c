#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_control_decide.h"

/* Session, project and bucket names: lowercase letters and digits, plus '-' (IDs), '-', '_' and '.' (buckets), or
 * letters of both cases, digits, '-', '_' and '.' (API keys). */
#define FEMU_SESSION_ID_BYTE(c) (((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57) || (c) == 45)
#define FEMU_SESSION_BUCKET_BYTE(c) (FEMU_SESSION_ID_BYTE(c) || (c) == 95 || (c) == 46)
#define FEMU_SESSION_KEY_BYTE(c) (FEMU_SESSION_BUCKET_BYTE(c) || ((c) >= 65 && (c) <= 90))

/* Whether `s[0..len)` is an ID: 1 to `max` ID bytes, not starting with '-'. */
static bool session_id_ok(_array const uint8_t *s, size_t len, size_t max)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && len <= max && s[0] != 45 && !_exists(size_t j, j < len && !FEMU_SESSION_ID_BYTE(s[j]))))
{
  if (len < 1U || len > max || s[0] == 45U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(!_exists(size_t j, j < i && !FEMU_SESSION_ID_BYTE(s[j])))
    _decreases(len - i)
  {
    if (!FEMU_SESSION_ID_BYTE(s[i])) return false;
    i++;
  }
  return true;
}

/* Whether `s[0..len)` is an API key: 1 to `max` key bytes. */
static bool session_api_key_ok(_array const uint8_t *s, size_t len, size_t max)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && len <= max && !_exists(size_t j, j < len && !FEMU_SESSION_KEY_BYTE(s[j]))))
{
  if (len < 1U || len > max) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(!_exists(size_t j, j < i && !FEMU_SESSION_KEY_BYTE(s[j])))
    _decreases(len - i)
  {
    if (!FEMU_SESSION_KEY_BYTE(s[i])) return false;
    i++;
  }
  return true;
}

/* The first byte of `s[0..len)` that a bucket name may not hold, or `len`. */
static size_t session_bucket_bad_at(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return < len ==> !FEMU_SESSION_BUCKET_BYTE(s[return]))
  _ensures(_forall(size_t j, j < return ==> FEMU_SESSION_BUCKET_BYTE(s[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_SESSION_BUCKET_BYTE(s[j])))
    _decreases(len - i)
  {
    if (!FEMU_SESSION_BUCKET_BYTE(s[i])) return i;
    i++;
  }
  return i;
}

#ifndef C2PULSE
#include "femu_control_sessions.h"
#include "femu_config.h"
#include "femu_fs_collection_scan.h"
#include "femu_storage_bytes_order.h"
#include "femu_text_catalog.h"
#include "femu_text_control.h"
#include "femu_control_diagnostics.h"

#include <stdarg.h>
#include <stdio.h>
#include "femu_format.h"
#include <stdlib.h>
#include <string.h>

#include "femu_appcheck.h"
#include "femu_clock.h"
#include "femu_json.h"
#include "femu_functions_runtime.h"
#include "femu_ps_port.h"
#include "femu_ps_delivery.h"
#include "femu_ps_name.h"
#include "femu_ps_snapshot.h"
#include "femu_remote_config.h"
#include "femu_storage_quota.h"
#include "femu_rtdb_rest.h"
#include "femu_services.h"
#include "femu_firestore_admin.h"
#include "femu_session_pubsub.h"
#include "femu_services_internal.h"

#include "femu_session_lookup.inc"
#include "femu_fault_plan.h"
#include <strings.h>

/* The saturating byte and capacity sums (femu_u64_sat_add) work in uint64_t and are stored in size_t. */
_Static_assert(sizeof(size_t) == sizeof(uint64_t), "size_t is 64 bits");

femu_fault_plan_t *femu_fault_lookup(femu_session_registry_t *reg, femu_slice_t project) {
  if (!reg) return NULL;
  const session_t *row = find_project(reg, project);
  if (!row) row = find_project(reg, femu_slice_from_cstr(reg->default_project));
  return row ? row->fault_plan : NULL;
}

/* --- The registry --- */

static const char k_default_session[] = "default";

static void free_strings(char **items, size_t count) {
  for (size_t i = 0U; i < count; i++) free(items[i]);
  free(items);
}

static void session_release(session_t *s) {
  femu_fault_destroy(s->fault_plan);
  free_strings(s->buckets, s->bucket_count);
  free_strings(s->api_keys, s->api_key_count);
  femu_session_snapshots_clear(&s->snapshots);
  femu_btree_destroy(&s->auth); /* a fork view a verification still holds keeps its nodes */
  memset(s, 0, sizeof(*s));
}

femu_session_registry_t *femu_sessions_create(const char *default_project, bool require_demo_prefix) {
  size_t n = default_project != NULL ? strlen(default_project) : 0U;
  if (!femu_u64_within(n, 0U, FEMU_SESSION_ID_MAX)) return NULL;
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

static bool copy_strings(char *const *items, size_t count, char ***out, size_t *out_count) {
  if (count == 0U) return true;
  *out = (char **)calloc(count, sizeof(**out));
  while (*out != NULL && *out_count < count) {
    if (((*out)[*out_count] = strdup(items[*out_count])) == NULL) return false;
    (*out_count)++;
  }
  return *out != NULL;
}

femu_session_registry_t *femu_sessions_clone(const femu_session_registry_t *reg) {
  femu_session_registry_t *copy = (femu_session_registry_t *)calloc(1U, sizeof(*copy));
  if (copy == NULL) return NULL;
  memcpy(copy->default_project, reg->default_project, sizeof(copy->default_project));
  copy->require_demo_prefix = reg->require_demo_prefix;
  copy->last_serial = reg->last_serial;
  while (copy->count < reg->count) {
    const session_t *from = &reg->rows[copy->count];
    session_t *to = &copy->rows[copy->count++]; /* counted first, so a half-made row is released with the others */
    memcpy(to->name, from->name, sizeof(to->name));
    memcpy(to->project, from->project, sizeof(to->project));
    to->serial = from->serial;
    to->restored_serial = from->restored_serial;
    femu_btree_fork_view(&from->auth, &to->auth);
    if (!femu_fault_clone(from->fault_plan, &to->fault_plan) ||
        !copy_strings(from->buckets, from->bucket_count, &to->buckets, &to->bucket_count) ||
        !copy_strings(from->api_keys, from->api_key_count, &to->api_keys, &to->api_key_count)) {
      femu_sessions_destroy(copy);
      return NULL;
    }
  }
  return copy;
}

void femu_sessions_destroy(femu_session_registry_t *reg) {
  if (reg == NULL) return;
  for (size_t i = 0U; i < reg->count; i++) session_release(&reg->rows[i]);
  free(reg);
}

static const session_t *find_session(const femu_session_registry_t *reg, femu_slice_t name) {
  for (size_t i = 0U; i < reg->count; i++) {
    if (slice_is(name, reg->rows[i].name)) return &reg->rows[i];
  }
  return NULL;
}

void femu_fault_replace(femu_session_registry_t *reg, femu_slice_t name, femu_fault_plan_t *owned) {
  session_t *row = reg != NULL ? (session_t *)find_session(reg, name) : NULL;
  if (row != NULL) {
    femu_fault_destroy(row->fault_plan);
    row->fault_plan = owned;
  } else femu_fault_destroy(owned);
}

void femu_sessions_clear_plan(femu_session_registry_t *reg, femu_slice_t name) {
  femu_fault_replace(reg, name, NULL);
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

bool femu_sessions_advance(femu_session_registry_t *reg, femu_slice_t name, uint64_t restored_serial) {
  session_t *s = find_named(reg, name);
  if (s == NULL) return false;
  s->serial = ++reg->last_serial;
  s->restored_serial = restored_serial;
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

/* --- Creation --- */

#define refuse(message, cap, status, ...) \
  ((void)femu_format_bounded((message), (message) != NULL ? (cap) : 0U, __VA_ARGS__), (status))

/* The reference's `valid_id`: 1 to 63 lowercase letters, digits and dashes, not starting with a dash. */
static bool valid_id(femu_slice_t s) {
  return session_id_ok(s.ptr, s.len, FEMU_SESSION_ID_MAX);
}

/* `BucketName::try_new`: why `bucket` is not a name (`NULL`: it is one). */
static const char *bucket_name_error(femu_slice_t bucket) {
  if (bucket.len == 0U) return "name is empty";
  if (bucket.len > FEMU_SESSION_BUCKET_MAX) return "name is too long";
  if (session_bucket_bad_at(bucket.ptr, bucket.len) < bucket.len) return "bucket name contains an invalid character";
  return NULL;
}

static bool valid_api_key(femu_slice_t key) {
  return session_api_key_ok(key.ptr, key.len, FEMU_SESSION_API_KEY_MAX);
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
      const uint8_t *held = (const uint8_t *)set[at];
      size_t len = strlen(set[at]);
      size_t k = femu_bytes_common(held, len, items[i].ptr, items[i].len);
      int order = femu_bytes_order(k, len, items[i].len, k < len ? held[k] : 0U, k < items[i].len ? items[i].ptr[k] : 0U);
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
                             femu_services_t *services, char *message, size_t message_cap) {
  if (!request->has_project) return refuse(message, message_cap, 400U, "INVALID_ARGUMENT : project is required");
  femu_slice_t project = request->project;
  if (!valid_id(project)) {
    return refuse(message, message_cap, 400U,
                  "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)");
  }
  if (reg->require_demo_prefix && !femu_bytes_prefix(project.ptr, project.len, (const uint8_t *)"demo-", 5U, 0U)) {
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
      (services != NULL && !femu_auth_seed_session_config_for(services, project, &row.auth))) {
    session_release(&row);
    return refuse(message, message_cap, 500U, "INTERNAL");
  }
  if (!services) row.serial = ++reg->last_serial;
  size_t at = 0U;
  while (at < reg->count && strcmp(reg->rows[at].name, row.name) < 0) at++;
  memmove(&reg->rows[at + 1U], &reg->rows[at], (reg->count - at) * sizeof(reg->rows[0]));
  reg->rows[at] = row;
  reg->count++;
  /* The staged reset needs the new bucket mappings and Auth store. Publish the serial only on success. */
  if (services && femu_session_scope_reset(services, reg, name) != 200U) {
    (void)femu_sessions_remove(reg, name);
    return refuse(message, message_cap, 500U, "INTERNAL");
  }
  if (services) fs_db_rulesets_destroy(services, &request->project);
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
  if (!femu_u64_within(reg->count, 1U, FEMU_SESSIONS_MAX)) return false;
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
  static const char *const reasons[] = {"OK", "Bad Request", "Not Found", "Method Not Allowed", "Conflict",
                                        "Too Many Requests", "Not Implemented", "Internal Server Error"};
  reply->reason = reasons[femu_ctl_reason(status)];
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
  if (femu_format_control_instant(now, rfc) != FEMU_CLOCK_OK) memcpy(rfc, "out-of-range", 13U);
  out_t o;
  (void)out_init(&o, &srv->scratch_arena, 256U + FEMU_RFC3339_MAX_BYTES);
  static const char *const flags[] = {"false", "true"}, *const editions[] = {"standard", "enterprise"};
  char text[192 + FEMU_RFC3339_MAX_BYTES];
  (void)snprintf(text, sizeof(text),
                 "{\"clock\":{\"backwardsSets\":%u,\"clock\":\"%s\",\"running\":%s},\"edition\":\"%s\","
                 "\"requireDemoPrefix\":%s,\"session\":\"",
                 (unsigned)srv->clock.backwards_sets, rfc, flags[srv->clock.following != 0],
                 editions[srv->services.profile.firestore_enterprise != 0], flags[reg->require_demo_prefix != 0]);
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
    cap = femu_u64_sat_add(cap, 64U + 2U * (FEMU_SESSION_ID_MAX + 1U));
    for (size_t k = 0U; k < reg->rows[i].bucket_count; k++) cap = femu_u64_sat_add(cap, strlen(reg->rows[i].buckets[k]) + 3U);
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
  if (!femu_ctl_list_present(v != NULL, v != NULL && v->kind == FEMU_JSON_ARRAY,
                             v != NULL && v->kind == FEMU_JSON_ARRAY ? v->u.array_val.count : 0U)) return true;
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

static void reset_rtdb_scope(femu_server_t *srv, femu_slice_t project, bool deleting) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_rtdb_product_ops && srv->product_ctx[i] != NULL) {
      femu_rtdb_server_reset_scope(srv->product_ctx[i], project, deleting);
    }
  }
}

/* Gives a new session's default database the rules the daemon's own started with. False when that failed. */
static bool inherit_rtdb_rules(femu_server_t *srv, femu_slice_t project) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_rtdb_product_ops && srv->product_ctx[i] != NULL &&
        !femu_rtdb_server_inherit_rules(srv->product_ctx[i], project)) {
      return false;
    }
  }
  return true;
}

enum { SESSION_ANSWER_PROJECT, SESSION_ANSWER_NAME, SESSION_ANSWER_BUCKETS };

/* The project, the name and the buckets of `request` in one block of their own, or NULL without memory. Closing a
 * connection can recycle the arena that holds the request. */
static femu_slice_t *copy_session_answer(const femu_session_request_t *request) {
  size_t count = SESSION_ANSWER_BUCKETS + request->bucket_count;
  femu_slice_t name = request->has_name ? request->name : request->project;
  size_t size = femu_u64_sat_add(count * sizeof(femu_slice_t), femu_u64_sat_add(request->project.len, name.len));
  for (size_t i = 0U; i < request->bucket_count; i++) size = femu_u64_sat_add(size, request->buckets[i].len);
  femu_slice_t *copy = (femu_slice_t *)malloc(size);
  if (copy == NULL) return NULL;
  uint8_t *at = (uint8_t *)(copy + count);
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t from = i == SESSION_ANSWER_PROJECT ? request->project
                        : i == SESSION_ANSWER_NAME  ? name
                                                    : request->buckets[i - SESSION_ANSWER_BUCKETS];
    if (from.len > 0U) memcpy(at, from.ptr, from.len);
    copy[i] = femu_slice_from_bytes(at, from.len);
    at += from.len;
  }
  return copy;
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
  femu_slice_t *answer = copy_session_answer(&request);
  if (answer == NULL) return route_error(srv, reply, 500U, "INTERNAL");
  char message[512];
  uint16_t status = sessions_add(reg, &request, &srv->services, message, sizeof(message));
  if (status != 200U) {
    free(answer);
    return route_error(srv, reply, status, message);
  }
  const size_t bucket_count = request.bucket_count;
  const femu_slice_t created = answer[SESSION_ANSWER_PROJECT], session = answer[SESSION_ANSWER_NAME];
  const femu_slice_t *buckets = answer + SESSION_ANSWER_BUCKETS;
  /* From here on only `answer` is read: these close connections. */
  femu_ps_port_reset_scope(srv, &created);
  (void)femu_rtdb_server_snapshot_restore(femu_server_rtdb_ctx(srv), &femu_rtdb_empty_data, &created);
  reply->notify_listeners = true;
  /* A session whose database would lack the rules is not created: without rules every request may be allowed. */
  if (!inherit_rtdb_rules(srv, created)) {
    (void)femu_sessions_remove(reg, session);
    free(answer);
    return route_error(srv, reply, 500U, "INTERNAL");
  }
  /* The answer repeats `buckets` as they were sent (order and repeats), the registry keeps the set. */
  size_t cap = 96U + 2U * (FEMU_SESSION_ID_MAX + 1U);
  for (size_t i = 0U; i < bucket_count; i++) cap = femu_u64_sat_add(cap, buckets[i].len + 3U);
  out_t o;
  (void)out_init(&o, arena, cap);
  out_puts(&o, "{\"buckets\":[");
  for (size_t i = 0U; i < bucket_count; i++) {
    out_puts(&o, i == 0U ? "\"" : ",\"");
    out_put(&o, (const char *)buckets[i].ptr, buckets[i].len);
    out_puts(&o, "\"");
  }
  out_puts(&o, "],\"created\":true,\"name\":\"");
  out_put(&o, (const char *)session.ptr, session.len);
  out_puts(&o, "\",\"project\":\"");
  out_put(&o, (const char *)created.ptr, created.len);
  out_puts(&o, "\"}");
  free(answer);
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

#define SNAPSHOT_PART_COUNT 8U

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
  uint64_t limit = 0U;
  bool bytes_gauge = femu_ctl_snapshot_gauges(store != NULL, named != NULL, count, FEMU_BTREE_MAX_SNAPSHOTS,
                                              FEMU_SESSION_SNAPSHOTS_MAX, &limit);
  append_resource_gauge(buf, "snapshots.retained", "logical", "count", count, limit);
  if (bytes_gauge) {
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
               SNAPSHOT_PART_COUNT + (unsigned)femu_session_snap_has_appcheck(snap), femu_session_snap_bytes(snap));
      (void)femu_sbuf_puts(buf, number);
    } else {
      (void)femu_sbuf_puts(buf, ",\"count\":null,\"bytes\":null");
    }
    (void)femu_sbuf_puts(buf, ",\"outstanding\":false}");
  }
  (void)femu_sbuf_puts(buf, "]}}");
}

typedef struct {
  femu_sbuf_t items, gauges;
  size_t total;
} resource_roots_t;

static void add_root(resource_roots_t *roots, const char *kind, femu_slice_t id, size_t count, uint64_t bytes, bool outstanding) {
  if (roots->total++ >= 64U) return;
  femu_sbuf_t *b = &roots->items;
  if (roots->total > 1) femu_sbuf_put_byte(b, ',');
  femu_sbuf_puts(b, "{\"kind\":");
  femu_sbuf_put_json_str(b, femu_slice_from_cstr(kind));
  femu_sbuf_puts(b, ",\"id\":");
  femu_sbuf_put_json_str(b, id);
  char text[128];
  snprintf(text, sizeof(text), ",\"count\":%zu,\"bytes\":%" PRIu64 ",\"outstanding\":%s}", count, bytes, outstanding ? "true" : "false");
  femu_sbuf_puts(b, text);
}

static void finish_service(femu_sbuf_t *buf, const char *service, resource_roots_t *roots) {
  char prefix[256];
  snprintf(prefix, sizeof(prefix), ",{\"service\":\"%s\",\"gauges\":[", service);
  femu_sbuf_puts(buf, prefix);
  if (roots->gauges.oom) buf->oom = true;
  femu_sbuf_put(buf, roots->gauges.buf, roots->gauges.len);
  femu_sbuf_free(&roots->gauges);
  snprintf(prefix, sizeof(prefix), "],\"refusals\":[],\"roots\":{\"total\":%zu,\"truncated\":%s,\"items\":[",
           roots->total, roots->total > 64 ? "true" : "false");
  femu_sbuf_puts(buf, prefix);
  if (roots->items.oom) buf->oom = true;
  femu_sbuf_put(buf, roots->items.buf, roots->items.len);
  femu_sbuf_puts(buf, "]}}");
  femu_sbuf_free(&roots->items);
}

typedef struct {
  resource_roots_t *roots;
  femu_slice_t scope;
  bool is_default;
  const femu_session_registry_t *sessions;
  uint64_t sse, listens;
} database_roots_t;

static bool owns_namespace(const database_roots_t *db, femu_slice_t ns) {
  static const char suffix[] = "-default-rtdb";
  size_t len = sizeof(suffix) - 1;
  const session_t *owner = NULL;
  if (db->sessions && ns.len > len && !memcmp(ns.ptr + ns.len - len, suffix, len))
    owner = find_project(db->sessions, femu_slice_from_bytes(ns.ptr, ns.len - len));
  return owner ? slice_is(db->scope, owner->project) : db->is_default;
}

static void database_root(void *context, femu_slice_t ns, uint64_t client, size_t count, bool sse) {
  database_roots_t *db = context;
  if (!owns_namespace(db, ns)) return;
  if (sse) db->sse++;
  else db->listens++;
  char id[FEMU_RTDB_NAMESPACE_MAX_BYTES + 32];
  snprintf(id, sizeof(id), "%.*s:%" PRIu64, (int)ns.len, (const char *)ns.ptr, client);
  add_root(db->roots, sse ? "sse_subscription" : "realtime_listen", femu_slice_from_cstr(id), count, 0, true);
}

static bool owns_pubsub(const femu_server_t *srv, femu_slice_t scope, bool is_default, const char *collection, femu_slice_t subscription) {
  femu_slice_t project, name;
  if (!femu_ps_name_split(subscription, collection, &project, &name)) return is_default;
  if (!srv->sessions || !find_project(srv->sessions, project)) return is_default;
  return femu_slice_eq(project, scope);
}

static void resource_usage(resource_roots_t *roots, const char *id, uint64_t value, bool estimate, bool bytes,
                           uint64_t reclaimable) {
  char text[256];
  snprintf(text, sizeof(text), "%s{\"id\":\"%s\",\"measure\":\"%s\",\"unit\":\"%s\",\"current\":%" PRIu64
           ",\"limit\":null,\"reclaimable\":%" PRIu64 "}", roots->gauges.len ? "," : "", id,
           estimate ? "estimate" : "logical", bytes ? "bytes" : "count", value, reclaimable);
  femu_sbuf_puts(&roots->gauges, text);
}

static void config_resources(femu_server_t *srv, resource_roots_t *rc) {
  static const char empty[] = "{\"conditions\":[],\"parameters\":{},\"parameterGroups\":{}}";
  static const char *const fields[] = {"conditions", "parameters", "parameterGroups"};
  uint64_t bytes = 0;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096)) { rc->items.oom = true; return; }
  for (size_t i = 0; i < 2; i++) {
    const femu_rc_store_t *store = srv->remote_config[i];
    size_t count = 0;
    if (store) for (size_t j = 0; j < FEMU_RC_LIMIT; j++) {
      const femu_rc_version_t *v = store->versions[j];
      if (!v) continue;
      count++;
      bytes = femu_u64_sat_add(bytes, sizeof(empty) - 1 + 128);
      femu_arena_reset_state(&arena);
      for (size_t k = 0; k < 3; k++) {
        const femu_json_val_t *field = femu_json_object_get(&v->root, femu_slice_from_cstr(fields[k]));
        if (!field || field->kind == FEMU_JSON_NULL) continue;
        femu_slice_t json;
        if (femu_json_write(field, &arena, &json) != FEMU_JSON_OK) rc->items.oom = true;
        else bytes = femu_u64_sat_add(bytes, json.len - 2);
      }
      const femu_json_val_t *version = femu_json_object_get(&v->root, femu_slice_from_cstr("version"));
      const femu_json_val_t *desc = femu_json_object_get(version, femu_slice_from_cstr("description"));
      if (desc && desc->kind == FEMU_JSON_STRING) bytes = femu_u64_sat_add(bytes, desc->u.str_val.len);
    }
    if (!count) bytes = femu_u64_sat_add(bytes, sizeof(empty) - 1 + 128);
    if (i) femu_sbuf_put_byte(&rc->gauges, ',');
    append_resource_gauge(&rc->gauges, i ? "server.versions" : "client.versions", "logical", "count", count, FEMU_RC_LIMIT);
  }
  femu_arena_destroy(&arena);
  resource_usage(rc, "retained.bytes", bytes, true, true, 0);
}

typedef struct {
  femu_arena_t arena;
  const femu_cow_btree_t *views[FEMU_TX_HISTORY_SLOTS];
  size_t index, count, versions;
  uint64_t live, historical, overhead;
  bool failed;
} history_usage_t;

static uint64_t document_bytes(history_usage_t *usage, femu_slice_t key, femu_slice_t value) {
  femu_value_t fields;
  femu_arena_reset_state(&usage->arena);
  if (!femu_fs_managed_decode_doc(key, value, &usage->arena, &fields)) {
    usage->failed = true;
    return 0;
  }
  return femu_fs_document_name_size(key) + 32 + femu_fs_field_value_size(&fields);
}

/* Consecutive views share unchanged versions. Charge the path once and one tombstone per deletion. */
static bool history_document(femu_slice_t key, femu_slice_t value, void *context) {
  history_usage_t *usage = context;
  size_t i = usage->index;
  femu_slice_t other;
  bool next = i + 1 < usage->count && femu_btree_get(usage->views[i + 1], key, &other);
  if (next && femu_slice_eq(value, other)) return true;
  if (!next && i + 1 < usage->count) {
    usage->versions++;
    usage->overhead += 17;
  }
  usage->versions++;
  usage->overhead += 16;
  uint64_t size = document_bytes(usage, key, value);
  if (i + 1 == usage->count) usage->live += size;
  else usage->historical += size;
  for (size_t j = i + 1; j < usage->count; j++)
    if (femu_btree_get(usage->views[j], key, &other)) return !usage->failed;
  usage->overhead = femu_u64_sat_add(usage->overhead, femu_ctl_history_overhead(key.len, i + 1 == usage->count));
  return !usage->failed;
}

static uint64_t transaction_bytes(history_usage_t *usage, const femu_tx_entry_t *tx) {
  uint64_t total = 0;
  if (tx->state == FEMU_TX_SLOT_ACTIVE_RW) for (size_t i = 0; i < tx->read_key_count; i++) {
    femu_slice_t key = femu_slice_from_bytes((const uint8_t *)tx->read_keys[i], tx->read_key_lens[i]), value;
    total += femu_btree_get(&tx->pinned_tree, key, &value) ? document_bytes(usage, key, value) : key.len + 32;
  }
  return total;
}

typedef struct {
  femu_slice_t name;
  size_t count;
  uint64_t bytes;
} bucket_resource_t;

typedef struct {
  const femu_session_registry_t *sessions;
  femu_slice_t scope;
  resource_roots_t *roots;
  bucket_resource_t *buckets;
  size_t capacity;
  size_t count, live, archived;
  uint64_t bytes;
} bucket_usage_t;

static bool bucket_object(femu_slice_t key, femu_slice_t value, void *context) {
  bucket_usage_t *usage = context;
  size_t name_end = 4U;
  uint8_t key_kind = femu_ctl_bucket_key(key.ptr, key.len, &name_end);
  if (key_kind == 0U) return true;
  bool live = key_kind == 1U;
  femu_slice_t name = femu_slice_from_bytes(key.ptr + 4, name_end - 4U);
  if (usage->sessions && !slice_is(usage->scope, femu_sessions_project_of_bucket(usage->sessions, name))) return true;
  uint64_t bytes = femu_storage_quota_record_size(value);
  usage->bytes += bytes;
  if (live) usage->live++;
  else usage->archived++;
  size_t i = 0, high = usage->count;
  while (i < high) {
    size_t mid = i + (high - i) / 2;
    if (femu_slice_cmp(usage->buckets[mid].name, name) < 0) i = mid + 1;
    else high = mid;
  }
  if (i == usage->count || !femu_slice_eq(usage->buckets[i].name, name)) {
    if (usage->count == usage->capacity) {
      size_t capacity = usage->capacity ? usage->capacity * 2 : 8;
      bucket_resource_t *grown = capacity <= SIZE_MAX / sizeof(*grown) ?
          realloc(usage->buckets, capacity * sizeof(*grown)) : NULL;
      if (!grown) { usage->roots->items.oom = true; return false; }
      usage->buckets = grown;
      usage->capacity = capacity;
    }
    memmove(usage->buckets + i + 1, usage->buckets + i, (usage->count - i) * sizeof(*usage->buckets));
    usage->buckets[i] = (bucket_resource_t){.name = name};
    usage->count++;
  }
  usage->buckets[i].bytes += bytes;
  if (live) usage->buckets[i].count++;
  return true;
}

static void collect_resources(femu_server_t *srv, femu_sbuf_t *buf, const char *project, bool is_default) {
  resource_roots_t auth = {0}, fs = {0}, storage = {0}, ps = {0}, db = {0}, rc = {0};
  auth.items.arena = fs.items.arena = storage.items.arena = ps.items.arena = db.items.arena = rc.items.arena = buf->arena;
  femu_slice_t scope = femu_slice_from_cstr(project);
  uint64_t transactions = 0, uploads = 0, received = 0, pending = 0, unacked = 0, acked = 0;
  uint8_t hash[32];
  femu_sha256(scope, hash);
  bool *seen = femu_arena_calloc(buf->arena, srv->services.tx_capacity, sizeof(*seen));
  if (!seen && srv->services.tx_capacity) { buf->oom = true; return; }
  char id[2 * FEMU_MAX_PROJECT_DB_ID_BYTES + 64];
  history_usage_t history = {0};
  if (!femu_arena_init(&history.arena, 4096)) { buf->oom = true; return; }
  for (size_t i = 0; i < srv->services.tx_capacity; i++) {
    const femu_tx_entry_t *tx = &srv->services.txs[i];
    if (seen[i] || tx->project_hash64 != femu_tx_unpack_u64_be(hash) ||
        (tx->state != FEMU_TX_SLOT_ACTIVE_RW && tx->state != FEMU_TX_SLOT_ACTIVE_RO)) continue;
    size_t count = 1;
    uint64_t ledger = transaction_bytes(&history, tx);
    for (size_t j = i + 1; j < srv->services.tx_capacity; j++) {
      const femu_tx_entry_t *other = &srv->services.txs[j];
      if (other->db_hash64 == tx->db_hash64 && other->project_hash64 == tx->project_hash64 &&
          (other->state == FEMU_TX_SLOT_ACTIVE_RW || other->state == FEMU_TX_SLOT_ACTIVE_RO)) {
        ledger += transaction_bytes(&history, other);
        seen[j] = true;
        count++;
      }
    }
    snprintf(id, sizeof(id), "%s/%s", project, tx->database);
    transactions += count;
    add_root(&fs, "transactions", femu_slice_from_cstr(id), count, ledger, true);
  }
  uint64_t live = 0, historical = 0, session_bytes = 0;
  for (const femu_fs_timeline_t *item = srv->services.fs_timelines; item;) {
    femu_slice_t owner, db_name;
    item = femu_fs_timeline_resources(item, &owner, &db_name, history.views, &history.count);
    if (srv->sessions && find_project(srv->sessions, owner) ? !femu_slice_eq(owner, scope) : !is_default) continue;
    int len = snprintf(id, sizeof(id), "projects/%.*s/databases/%.*s/documents/", (int)owner.len,
                       (const char *)owner.ptr, (int)db_name.len, (const char *)db_name.ptr);
    if (len <= 0 || (size_t)len >= sizeof(id)) { buf->oom = true; break; }
    char upper[sizeof(id)];
    memcpy(upper, id, (size_t)len);
    upper[len - 1] = '0';
    femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(id)};
    femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)upper, (size_t)len)};
    history.versions = history.live = history.historical = 0;
    history.overhead = history.count ? (history.count - 1) * 24 : 0;
    for (history.index = 0; history.index < history.count; history.index++)
      femu_btree_range_scan(history.views[history.index], from, to, false, 0, 0, history_document, &history);
    session_bytes += history.live + history.historical + history.overhead;
    live += history.live;
    historical += history.historical;
    snprintf(id, sizeof(id), "%.*s/%.*s", (int)owner.len, (const char *)owner.ptr, (int)db_name.len, (const char *)db_name.ptr);
    add_root(&fs, "database", femu_slice_from_cstr(id), history.versions,
             history.live + history.historical + history.overhead, false);
  }
  resource_usage(&fs, "history.session_bytes", session_bytes, false, true, 0);
  resource_usage(&fs, "history.live_document_bytes", live, false, true, 0);
  resource_usage(&fs, "history.historical_document_bytes", historical, false, true, 0);
  if (history.failed) buf->oom = true;
  femu_arena_destroy(&history.arena);
  for (size_t i = 0; i < srv->services.upload_capacity; i++) {
    const femu_storage_upload_t *u = &srv->services.uploads[i];
    if (u->state != FEMU_ST_UPLOAD_ACTIVE) continue;
    const char *owner = srv->sessions ? femu_sessions_project_of_bucket(srv->sessions,
        femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len)) : NULL;
    if (owner ? strcmp(project, owner) != 0 : !is_default) continue;
    femu_sha256(femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len), hash);
    femu_slice_t encoded;
    if (femu_base64url_encode(femu_slice_from_bytes(hash, 12), buf->arena, &encoded) != FEMU_CRYPTO_OK) buf->oom = true;
    else add_root(&storage, "upload", encoded, 1, u->received, true);
    uploads++;
    received += u->received;
  }
  bucket_usage_t buckets = {.sessions = srv->sessions, .scope = scope, .roots = &storage};
  femu_range_bound_t all = {FEMU_BOUND_UNBOUNDED, {0}};
  femu_btree_range_scan(&srv->services.storage_store, all, all, false, 0, 0, bucket_object, &buckets);
  for (size_t i = 0; i < buckets.count; i++)
    add_root(&storage, "bucket", buckets.buckets[i].name, buckets.buckets[i].count, buckets.buckets[i].bytes, false);
  free(buckets.buckets);
  resource_usage(&storage, "objects.count", buckets.live, false, false, 0);
  resource_usage(&storage, "objects.noncurrent", buckets.archived, false, false, 0);
  resource_usage(&storage, "objects.bytes", buckets.bytes, false, true, 0);
  femu_ps_service_t *pub = femu_ps_port_service(srv);
  uint64_t topics = 0, subscriptions = 0, snapshots = 0;
  if (pub) for (size_t i = 0; i < femu_ps_registry_topic_count(pub->reg); i++) {
    if (owns_pubsub(srv, scope, is_default, "topics", femu_ps_registry_topic_name_at(pub->reg, i))) topics++;
  }
  if (pub) for (size_t i = 0; i < femu_ps_registry_subscription_count(pub->reg); i++) {
    femu_ps_sub_ref_t sub;
    femu_ps_registry_sub_ref_at(pub->reg, i, &sub);
    if (!owns_pubsub(srv, scope, is_default, "subscriptions", sub.config->name)) continue;
    size_t count;
    uint64_t bytes, retained;
    femu_ps_sub_retention_accounting(sub.state, &count, &bytes, &retained);
    subscriptions++;
    pending += count;
    unacked += bytes;
    acked += retained;
    if (count) add_root(&ps, "unacked", sub.config->name, count, bytes, true);
  }
  if (pub) for (size_t i = 0; i < femu_ps_registry_snapshot_count(pub->reg); i++) {
    size_t count;
    uint64_t bytes;
    femu_slice_t name = femu_ps_snapshot_resource_at(pub->reg, i, &count, &bytes);
    if (!owns_pubsub(srv, scope, is_default, "snapshots", name)) continue;
    snapshots++;
    add_root(&ps, "snapshot", name, count, bytes, false);
  }
  database_roots_t database = {&db, scope, is_default, srv->sessions, 0, 0};
  uint64_t namespaces = 0, retained = 0;
  for (size_t i = 0; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] != &femu_rtdb_product_ops || !srv->product_ctx[i]) continue;
    femu_rtdb_visit_resources(srv->product_ctx[i], database_root, &database);
    const femu_rtdb_db_t *data = femu_rtdb_server_db(srv->product_ctx[i]);
    if (!data) continue;
    for (size_t j = 0; j < femu_rtdb_db_namespace_count(data); j++) {
      femu_slice_t ns = femu_rtdb_db_namespace_at(data, j);
      if (!owns_namespace(&database, ns)) continue;
      namespaces++;
      retained += ns.len + femu_rtdb_tree_retained_bytes(femu_rtdb_db_tree(data, ns), &(femu_rtdb_path_t){0});
    }
  }
  resource_usage(&fs, "transactions.active", transactions, false, false, 0);
  resource_usage(&storage, "uploads.active", uploads, false, false, 0);
  resource_usage(&storage, "uploads.bytes", received, false, true, 0);
  append_resource_gauge(&ps.gauges, "topics", "logical", "count", topics, FEMU_PS_MAX_TOPICS);
  femu_sbuf_put_byte(&ps.gauges, ',');
  append_resource_gauge(&ps.gauges, "subscriptions", "logical", "count", subscriptions, FEMU_PS_MAX_SUBSCRIPTIONS);
  resource_usage(&ps, "unacked.messages", pending, false, false, 0);
  resource_usage(&ps, "unacked.bytes", unacked, false, true, 0);
  resource_usage(&ps, "retained.bytes", unacked + acked, false, true, acked);
  femu_sbuf_put_byte(&ps.gauges, ',');
  append_resource_gauge(&ps.gauges, "snapshots.retained", "logical", "count", snapshots, FEMU_PS_MAX_SNAPSHOTS);
  if (is_default && pub) {
    femu_sbuf_put_byte(&ps.gauges, ',');
    append_resource_gauge(&ps.gauges, "snapshots.retained_bytes", "logical", "bytes",
                          femu_ps_snapshot_retained_bytes(pub->reg), FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES);
  }
  resource_usage(&db, "namespaces", namespaces, false, false, 0);
  resource_usage(&db, "retained.bytes", retained, true, true, 0);
  resource_usage(&db, "sse.subscriptions", database.sse, false, false, 0);
  resource_usage(&db, "realtime.listens", database.listens, false, false, 0);
  if (is_default) config_resources(srv, &rc);
  const femu_cow_btree_t *users = is_default ? &srv->services.auth_store : femu_sessions_auth_store(srv->sessions, scope);
  femu_range_bound_t first_uid = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")};
  femu_range_bound_t past_uid = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")};
  size_t count = users ? femu_btree_range_scan(users, first_uid, past_uid, false, 0, 0, NULL, NULL) : 0;
  resource_usage(&auth, "users.count", count, false, false, 0);
  finish_service(buf, "auth", &auth);
  finish_service(buf, "firestore", &fs);
  finish_service(buf, "storage", &storage);
  finish_service(buf, "pubsub", &ps);
  finish_service(buf, "database", &db);
  finish_service(buf, "remote_config", &rc);
}

void femu_control_resources(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session, bool get) {
  const bool is_default = femu_bytes_eq(session.ptr, session.len, (const uint8_t *)"default", 7U);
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
  (void)femu_sbuf_puts(&buf, ",\"complete\":true,\"rootBudget\":64,\"services\":[");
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
  collect_resources(srv, &buf, project, is_default);
  femu_sbuf_puts(&buf, "],\"errors\":[]}");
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

/* The parts a named-session snapshot captures (including RTDB). */
#define NAMED_SNAPSHOT_PARTS "\"firestore\",\"firestore field config\",\"storage\",\"auth\",\"faults\",\"text indexes\",\"pubsub\",\"database\""
static const char kSnapshotParts[] = "[" NAMED_SNAPSHOT_PARTS "]";
static const char kSnapshotPartsWithAppCheck[] = "[" NAMED_SNAPSHOT_PARTS ",\"app check\"]";
#undef NAMED_SNAPSHOT_PARTS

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
  femu_format_bounded(message, sizeof(message), "NOT_FOUND : no snapshot \"%.*s\"", (int)name.len, (const char *)name.ptr);
  return route_error(srv, reply, 404U, message);
}

static bool reply_session_reset(femu_server_t *srv, femu_server_route_reply_t *reply, femu_session_registry_t *reg,
                                femu_slice_t session, const char *project) {
  uint16_t st = femu_session_scope_reset(&srv->services, reg, session);
  if (st != 200U) return route_error(srv, reply, st, st == 404U ? "NOT_FOUND" : "INTERNAL");
  reply->notify_listeners = true;
  femu_slice_t owner = femu_slice_from_cstr(project);
  femu_sessions_clear_plan(reg, session);
  femu_ps_port_reset_scope(srv, &owner);
  reset_rtdb_scope(srv, owner, false);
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
  femu_format_bounded(message, sizeof(message),
                 "RESOURCE_EXHAUSTED : session \"%.*s\" already retains %u snapshots (the per-session budget); delete one or capture "
                 "over a name it already holds",
                 (int)session.len, (const char *)session.ptr, (unsigned)retained);
  return route_error(srv, reply, 429U, message);
}

static bool reply_snapshot_byte_budget(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t session,
                                       uint64_t projected) {
  char message[280U + FEMU_SESSION_ID_MAX];
  femu_format_bounded(message, sizeof(message),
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
  if (femu_format_rfc3339(now, false, clock, NULL) != FEMU_CLOCK_OK) clock[0] = 0;
  bool replaced = false;
  size_t retained = 0U;
  uint64_t projected = 0U;
  femu_ps_service_t *pubsub = femu_ps_port_service(srv);
  /* The Realtime Database's part goes first: a capture that cannot hold it is refused before a snapshot is stored. */
  void *database = femu_server_rtdb_ctx(srv);
  const char *project_str = femu_sessions_project(reg, session);
  femu_rtdb_snapshot_t *rsnap = NULL;
  if (database != NULL && project_str != NULL) {
    femu_slice_t project = femu_slice_from_cstr(project_str);
    rsnap = femu_rtdb_server_snapshot_capture(database, &project);
    if (rsnap == NULL) return route_error(srv, reply, 500U, "INTERNAL : capturing the Realtime Database failed");
  }
  femu_ps_error_t ps_error;
  femu_ps_error_init(&ps_error);
  uint16_t st = femu_session_scope_capture_with_pubsub(&srv->services, reg, session, name->u.str_val, clock,
                                                       pubsub != NULL ? pubsub->reg : NULL, &ps_error, &replaced,
                                                       &retained, rsnap ? femu_rtdb_snapshot_bytes(rsnap) : 0U, &projected);
  if (ps_error.code != FEMU_PS_OK || ps_error.out_of_memory) {
    femu_rtdb_snapshot_destroy(rsnap);
    bool replied = reply_snapshot_pubsub_error(srv, reply, &ps_error, false);
    femu_ps_error_reset(&ps_error);
    return replied;
  }
  if (projected != 0U) {
    femu_rtdb_snapshot_destroy(rsnap);
    return reply_snapshot_byte_budget(srv, reply, session, projected);
  }
  const femu_session_snapshots_t *snaps = femu_session_scope_snapshots(reg, session);
  uint32_t reply_status = st;
  uint8_t outcome = femu_ctl_snapshot_outcome(st, true, snaps != NULL, &reply_status);
  if (outcome != 0U) femu_rtdb_snapshot_destroy(rsnap);
  if (outcome == 2U) return reply_snapshot_budget(srv, reply, session, snaps != NULL ? snaps->count : 0U);
  if (outcome != 0U) return route_error(srv, reply, (uint16_t)reply_status, st == 400U ? kSnapshotNameRequired : "INTERNAL");
  uint64_t bytes = 0U;
  bool has_appcheck = false;
  femu_session_snap_t *captured_snap = NULL;
  for (size_t i = 0U; i < snaps->count; i++) {
    femu_session_snap_t *snap = snaps->items[i];
    if (femu_slice_eq(femu_session_snap_name(snap), name->u.str_val)) {
      captured_snap = snap;
      has_appcheck = femu_session_snap_has_appcheck(snap);
      break;
    }
  }
  if (captured_snap == NULL) {
    femu_rtdb_snapshot_destroy(rsnap);
    return route_error(srv, reply, 500U, "INTERNAL");
  }
  if (rsnap != NULL) femu_session_snap_attach_rtdb(captured_snap, rsnap, femu_rtdb_snapshot_bytes(rsnap));
  bytes = femu_session_snap_bytes(captured_snap);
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
  /* The Realtime Database allocates before the other products change, so its commit below cannot fail. */
  void *database = femu_server_rtdb_ctx(srv);
  const char *project_str = femu_sessions_project(reg, session);
  femu_slice_t project = femu_slice_from_cstr(project_str != NULL ? project_str : "");
  const femu_session_snapshots_t *snaps = femu_session_scope_snapshots(reg, session);
  femu_rtdb_snapshot_t *rsnap = NULL;
  for (size_t i = 0U; database != NULL && project_str != NULL && snaps != NULL && i < snaps->count; i++) {
    if (femu_slice_eq(femu_session_snap_name(snaps->items[i]), name)) rsnap = femu_session_snap_rtdb(snaps->items[i]);
  }
  if (rsnap != NULL && !femu_rtdb_server_snapshot_reserve(database, rsnap, &project)) {
    return route_error(srv, reply, 500U, "INTERNAL : restoring the Realtime Database failed; nothing was restored");
  }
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
  uint32_t reply_status = st;
  uint8_t outcome = femu_ctl_snapshot_outcome(st, false, true, &reply_status);
  if (outcome == 1U) return reply_no_snapshot(srv, reply, name);
  if (outcome != 0U) return route_error(srv, reply, (uint16_t)reply_status, "INTERNAL");
  reply->notify_listeners = true;
  if (pubsub != NULL) femu_ps_port_invalidate_delivery(srv);
  if (rsnap != NULL && !femu_rtdb_server_snapshot_restore(database, rsnap, &project)) {
    return route_error(srv, reply, 500U, "INTERNAL : restoring the Realtime Database failed");
  }
  char text[256U + FEMU_SESSION_SNAPSHOT_NAME_MAX + FEMU_SESSION_ID_MAX];
  (void)snprintf(text, sizeof(text), "{\"clock\":\"%s\",\"name\":\"%.*s\",\"restored\":true,\"session\":\"%.*s\"}", clock,
                 (int)name.len, (const char *)name.ptr, (int)session.len, (const char *)session.ptr);
  return reply_json(srv, reply, 200U, text);
}

static bool reply_snapshot_drop(femu_server_t *srv, femu_server_route_reply_t *reply, femu_session_registry_t *reg,
                                femu_slice_t session, femu_slice_t name) {
  size_t retained = 0U;
  uint16_t st = femu_session_snap_name_ok(name) ? femu_session_scope_drop(reg, session, name, &retained) : 404U;
  uint32_t reply_status = st;
  uint8_t outcome = femu_ctl_snapshot_outcome(st, false, true, &reply_status);
  if (outcome == 1U) return reply_no_snapshot(srv, reply, name);
  if (outcome != 0U) return route_error(srv, reply, (uint16_t)reply_status, "INTERNAL");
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

static bool named_session_route(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply,
                                femu_session_registry_t *reg, femu_slice_t session, const char *project, femu_slice_t action,
                                femu_i128_t now) {
  uint8_t verb = femu_ctl_method(req->method.ptr, req->method.len);
  if (femu_bytes_eq(action.ptr, action.len, (const uint8_t *)"/reset", 6U)) {
    if (verb != FEMU_CTL_POST) return route_error(srv, reply, 404U, "NOT_FOUND");
    return reply_session_reset(srv, reply, reg, session, project);
  }
  if (femu_bytes_eq(action.ptr, action.len, (const uint8_t *)"/snapshots", 10U)) {
    if (verb == FEMU_CTL_GET) return reply_snapshot_list(srv, reply, femu_session_scope_snapshots(reg, session), session);
    if (verb == FEMU_CTL_POST) return reply_snapshot_capture(srv, req, reply, reg, session, now);
    return route_error(srv, reply, 404U, "NOT_FOUND");
  }
  static const char kItem[] = "/snapshots/";
  size_t n = sizeof(kItem) - 1U;
  if (femu_bytes_prefix(action.ptr, action.len, (const uint8_t *)kItem, n, 1U)) {
    femu_slice_t name = femu_slice_from_bytes(action.ptr + n, action.len - n);
    static const char kRestore[] = ":restore";
    size_t r = sizeof(kRestore) - 1U;
    if (femu_bytes_suffix(name.ptr, name.len, (const uint8_t *)kRestore, r, 1U)) {
      if (verb != FEMU_CTL_POST) return route_error(srv, reply, 404U, "NOT_FOUND");
      return reply_snapshot_restore(srv, reply, reg, session, femu_slice_from_bytes(name.ptr, name.len - r));
    }
    if (verb == FEMU_CTL_DELETE) return reply_snapshot_drop(srv, reply, reg, session, name);
    return route_error(srv, reply, 404U, "NOT_FOUND");
  }
  /* The asynchronous wait route is handled before dispatch to this table. */
  return route_error(srv, reply, 404U, "NOT_FOUND : femu_cli serves this route for the default session only");
}

static bool path_ends_with(femu_slice_t path, const char *suffix) {
  size_t n = strlen(suffix);
  return path.len >= n && memcmp(path.ptr + path.len - n, suffix, n) == 0;
}

static const femu_json_val_t *control_field(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static femu_slice_t control_string(const femu_json_val_t *obj, const char *key) {
  const femu_json_val_t *v = control_field(obj, key);
  return v != NULL && v->kind == FEMU_JSON_STRING ? v->u.str_val : femu_slice_from_bytes(NULL, 0U);
}

static bool control_uint(const femu_json_val_t *v, uint64_t *out) {
  if (v != NULL && v->kind == FEMU_JSON_INT64 && v->u.int64_val >= 0) *out = (uint64_t)v->u.int64_val;
  else if (v != NULL && v->kind == FEMU_JSON_UINT64) *out = v->u.uint64_val;
  else return false;
  return true;
}

static void put_uint(femu_sbuf_t *buf, uint64_t value) {
  char text[32];
  snprintf(text, sizeof(text), "%" PRIu64, value);
  (void)femu_sbuf_puts(buf, text);
}

static void put_optional_string(femu_sbuf_t *buf, const femu_json_val_t *obj, const char *key) {
  const femu_json_val_t *v = control_field(obj, key);
  if (v != NULL && v->kind == FEMU_JSON_STRING) (void)femu_sbuf_put_json_str(buf, v->u.str_val);
  else (void)femu_sbuf_puts(buf, "null");
}

/* Validate and normalize each rule before publishing any part of the new plan. */
static const char *put_fault_rule(femu_sbuf_t *buf, const femu_json_val_t *rule) {
  static const char *const operations[] = {
      "firestore.commit", "firestore.read", "firestore.beginTransaction", "storage.upload", "storage.read",
      "storage.delete", "storage.list", "storage.request", "functions.invoke", "functions.deliver"};
  const femu_json_val_t *match = control_field(rule, "match");
  if (match == NULL) return ".match is required";
  if (match->kind != FEMU_JSON_OBJECT) return ".match must be an object";
  for (size_t i = 0; i < match->u.object_val.count; i++) {
    femu_slice_t key = match->u.object_val.members[i].key;
    if (!slice_is(key, "operation") && !slice_is(key, "nth") && !slice_is(key, "function") && !slice_is(key, "eventType"))
      return ".match contains an unknown key; supported keys: operation, nth, function, eventType";
  }
  femu_slice_t op = control_string(match, "operation");
  const femu_json_val_t *event = control_field(match, "eventType");
  if (control_field(match, "operation") == NULL && event != NULL && event->kind == FEMU_JSON_STRING)
    op = femu_slice_from_cstr("functions.deliver");
  bool known = false;
  for (size_t i = 0U; i < sizeof(operations) / sizeof(*operations); i++) known |= slice_is(op, operations[i]);
  if (!known) return ".match.operation must be one of firestore.commit, firestore.read, firestore.beginTransaction, storage.upload, storage.read, storage.delete, storage.list, storage.request, functions.invoke, functions.deliver";
  const femu_json_val_t *nth = control_field(match, "nth");
  uint64_t n;
  (void)femu_sbuf_puts(buf, "{\"match\":{\"operation\":");
  (void)femu_sbuf_put_json_str(buf, op);
  (void)femu_sbuf_puts(buf, ",\"nth\":");
  if (nth == NULL || nth->kind == FEMU_JSON_NULL) (void)femu_sbuf_puts(buf, "null");
  else if (!control_uint(nth, &n) || n == 0U) return ".match.nth must be a positive integer";
  else put_uint(buf, n);
  (void)femu_sbuf_puts(buf, ",\"function\":");
  put_optional_string(buf, match, "function");
  (void)femu_sbuf_puts(buf, ",\"eventType\":");
  put_optional_string(buf, match, "eventType");

  const femu_json_val_t *action = control_field(rule, "action");
  femu_slice_t type = control_string(action, "type");
  (void)femu_sbuf_puts(buf, "},\"action\":{\"type\":");
  (void)femu_sbuf_put_json_str(buf, type);
  if (slice_is(type, "returnError")) {
    femu_slice_t code = control_string(action, "code");
    if (code.len == 0U) return ".action.code is required";
    bool valid = false;
    for (size_t i = 1U; i < sizeof(femu_fault_codes) / sizeof(*femu_fault_codes); i++)
      if (code.len == strlen(femu_fault_codes[i]) && !strncasecmp((const char *)code.ptr, femu_fault_codes[i], code.len))
        valid = true;
    bool http = slice_is(op, "functions.invoke") || (op.len >= 8U && !memcmp(op.ptr, "storage.", 8U));
    if (http && code.len == 3U && (code.ptr[0] == '4' || code.ptr[0] == '5') &&
        code.ptr[1] >= '0' && code.ptr[1] <= '9' && code.ptr[2] >= '0' && code.ptr[2] <= '9') valid = true;
    if (!valid) return ".action.code must be one of CANCELLED, UNKNOWN, INVALID_ARGUMENT, DEADLINE_EXCEEDED, NOT_FOUND, ALREADY_EXISTS, PERMISSION_DENIED, RESOURCE_EXHAUSTED, FAILED_PRECONDITION, ABORTED, OUT_OF_RANGE, UNIMPLEMENTED, INTERNAL, UNAVAILABLE, DATA_LOSS, UNAUTHENTICATED or HTTP 400-599 for storage and functions.invoke";
    (void)femu_sbuf_puts(buf, ",\"code\":");
    (void)femu_sbuf_put_json_str(buf, code);
  } else if (slice_is(type, "delay")) {
    if (!control_uint(control_field(action, "seconds"), &n) || n > 31622400U) return ".action.seconds must be 0..=31622400";
    (void)femu_sbuf_puts(buf, ",\"seconds\":");
    put_uint(buf, n);
  } else if (slice_is(type, "duplicate")) {
    if (!control_uint(control_field(action, "count"), &n) || n == 0U || n > 100U) return ".action.count must be 1..=100";
    (void)femu_sbuf_puts(buf, ",\"count\":");
    put_uint(buf, n);
  } else if (!slice_is(type, "crashRunner") && !slice_is(type, "timeout") && !slice_is(type, "deadLetter") &&
             !slice_is(type, "transactionConflict") && !slice_is(type, "dropConnection")) {
    return ".action.type must be one of returnError, delay, duplicate, crashRunner, timeout, deadLetter, transactionConflict, dropConnection";
  }
  if (!femu_fault_action_allowed(slice_is(op, "functions.deliver"), slice_is(op, "functions.invoke"),
                                 slice_is(op, "firestore.commit") || slice_is(op, "storage.upload"),
                                 slice_is(type, "duplicate"), slice_is(type, "crashRunner") || slice_is(type, "deadLetter"),
                                 slice_is(type, "transactionConflict"))) {
    if (slice_is(type, "duplicate")) return ": action does not apply to operation; supported operations: functions.deliver";
    if (slice_is(type, "transactionConflict")) return ": action does not apply to operation; supported operations: firestore.commit, storage.upload";
    if (slice_is(type, "crashRunner") || slice_is(type, "deadLetter"))
      return ": action does not apply to operation; supported operations: functions.invoke";
    return ": action does not apply to operation; supported operations: firestore.commit, firestore.read, firestore.beginTransaction, storage.upload, storage.read, storage.delete, storage.list, storage.request, functions.invoke";
  }
  (void)femu_sbuf_puts(buf, "}}");
  return NULL;
}

static bool fault_plan_route(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply,
                             session_t *row) {
  char text[384];
  uint8_t verb = femu_ctl_method(req->method.ptr, req->method.len);
  if (verb == FEMU_CTL_GET) {
    femu_sbuf_t buf;
    femu_sbuf_init(&buf, &srv->scratch_arena, 256U);
    (void)femu_sbuf_puts(&buf, "{\"session\":");
    (void)femu_sbuf_put_json_str(&buf, femu_slice_from_cstr(row->name));
    (void)femu_sbuf_puts(&buf, ",\"plan\":");
    femu_fault_report(row->fault_plan, &buf);
    if (!femu_sbuf_finish_arena(&buf, &reply->body)) return route_error(srv, reply, 500U, "INTERNAL");
    reply->status = 200U;
    reply->reason = "OK";
    reply->content_type = "application/json";
    return true;
  }
  femu_fault_plan_t *next = NULL;
  if (verb == FEMU_CTL_PUT) {
    femu_json_val_t body = {.kind = FEMU_JSON_OBJECT};
    if (req->body.len != 0U && femu_json_parse_preserve_number_kinds(req->body, &srv->scratch_arena, &body) != FEMU_JSON_OK)
      return route_error(srv, reply, 400U, "INVALID_JSON_PAYLOAD");
    const femu_json_val_t *rules = control_field(&body, "rules");
    if (rules == NULL || rules->kind != FEMU_JSON_ARRAY) return route_error(srv, reply, 400U, "INVALID_ARGUMENT : rules must be an array");
    uint64_t seed = 0U;
    (void)control_uint(control_field(&body, "seed"), &seed);
    femu_sbuf_t buf;
    femu_sbuf_init(&buf, &srv->scratch_arena, 256U);
    (void)femu_sbuf_puts(&buf, "{\"seed\":");
    put_uint(&buf, seed);
    (void)femu_sbuf_puts(&buf, ",\"rules\":[");
    for (size_t i = 0U; i < rules->u.array_val.count; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(&buf, ',');
      const char *error = put_fault_rule(&buf, &rules->u.array_val.items[i]);
      if (error != NULL) {
        femu_sbuf_free(&buf);
        snprintf(text, sizeof(text), "INVALID_ARGUMENT : rules[%zu]%s", i, error);
        return route_error(srv, reply, 400U, text);
      }
    }
    if (!femu_sbuf_put(&buf, "]}", 3U)) {
      femu_sbuf_free(&buf);
      return route_error(srv, reply, 500U, "INTERNAL");
    }
    next = femu_fault_create((char *)buf.buf);
    femu_sbuf_free(&buf);
    if (!next) return route_error(srv, reply, 500U, "INTERNAL");
    snprintf(text, sizeof(text), "{\"session\":\"%s\",\"installed\":true,\"rules\":%zu}", row->name, rules->u.array_val.count);
  } else if (verb == FEMU_CTL_DELETE) {
    snprintf(text, sizeof(text), "{\"session\":\"%s\",\"installed\":false}", row->name);
  } else return route_error(srv, reply, 405U, "METHOD_NOT_ALLOWED");
  (void)reply_json(srv, reply, 200U, text);
  if (reply->status == 200U) {
    femu_fault_destroy(row->fault_plan);
    row->fault_plan = next;
  } else femu_fault_destroy(next);
  return true;
}

static bool resource_assert(femu_server_t *srv, femu_slice_t session, const femu_http1_req_t *req, femu_server_route_reply_t *reply) {
  femu_json_val_t body = {0};
  if (req->body.len != 0U && femu_json_parse(req->body, &srv->scratch_arena, &body) != FEMU_JSON_OK)
    return route_error(srv, reply, 400U, "INVALID_JSON_PAYLOAD");
  const femu_json_val_t *allow = control_field(&body, "allow");
  if (allow != NULL && allow->kind != FEMU_JSON_NULL) {
    if (allow->kind != FEMU_JSON_ARRAY)
      return route_error(srv, reply, 400U, "INVALID_ARGUMENT : allow must be an array of {service, kind, id, reason}");
    if (allow->u.array_val.count > 64U)
      return route_error(srv, reply, 400U, "INVALID_ARGUMENT : allow may list at most 64 roots");
    static const char *const keys[] = {"service", "kind", "id", "reason"};
    for (size_t i = 0U; i < allow->u.array_val.count; i++) {
      for (size_t k = 0U; k < sizeof(keys) / sizeof(*keys); k++) {
        const femu_json_val_t *value = control_field(&allow->u.array_val.items[i], keys[k]);
        const char *error = NULL;
        if (value == NULL || value->kind != FEMU_JSON_STRING) error = " (string) is required";
        else if (value->u.str_val.len == 0U || value->u.str_val.len > 256U) error = " must be 1 to 256 bytes";
        else if (!femu_ctl_text_ok(value->u.str_val.ptr, value->u.str_val.len))
          error = " must not contain control or bidi formatting characters";
        if (error != NULL) {
          char message[160];
          snprintf(message, sizeof(message), "INVALID_ARGUMENT : allow[].%s%s", keys[k], error);
          return route_error(srv, reply, 400U, message);
        }
      }
    }
  }
  femu_control_resources(srv, reply, session, true);
  if (reply->status != 200) return true;
  femu_json_val_t report;
  if (femu_json_parse(reply->body, &srv->scratch_arena, &report) != FEMU_JSON_OK)
    return route_error(srv, reply, 500, "INTERNAL");
  const femu_json_val_t *services = control_field(&report, "services");
  if (!services || services->kind != FEMU_JSON_ARRAY) return route_error(srv, reply, 500, "INTERNAL");
  bool used[64] = {0};
  size_t n = allow && allow->kind == FEMU_JSON_ARRAY ? allow->u.array_val.count : 0;
  femu_sbuf_t buf, truncated;
  femu_sbuf_init(&buf, &srv->scratch_arena, 512);
  femu_sbuf_init(&truncated, &srv->scratch_arena, 0);
  femu_sbuf_puts(&buf, "{\"quiescent\":false,\"session\":");
  femu_sbuf_put_json_str(&buf, session);
  femu_sbuf_puts(&buf, ",\"leaks\":[");
  size_t leaks = 0, stale = 0;
  for (size_t i = 0; i < services->u.array_val.count; i++) {
    const femu_json_val_t *service = &services->u.array_val.items[i];
    femu_slice_t name = control_string(service, "service");
    const femu_json_val_t *roots = control_field(service, "roots"), *items = control_field(roots, "items");
    const femu_json_val_t *cut = control_field(roots, "truncated");
    if (!cut || !items || items->kind != FEMU_JSON_ARRAY) { buf.oom = true; break; }
    if (cut->u.bool_val) {
      if (truncated.len) femu_sbuf_put_byte(&truncated, ',');
      femu_sbuf_put_json_str(&truncated, name);
    }
    for (size_t j = 0; j < items->u.array_val.count; j++) {
      const femu_json_val_t *root = &items->u.array_val.items[j];
      const femu_json_val_t *active = control_field(root, "outstanding");
      if (!active) { buf.oom = true; break; }
      if (!active->u.bool_val) continue;
      size_t k = 0;
      for (; k < n; k++) {
        const femu_json_val_t *a = &allow->u.array_val.items[k];
        if (femu_slice_eq(name, control_string(a, "service")) &&
            femu_slice_eq(control_string(root, "kind"), control_string(a, "kind")) &&
            femu_slice_eq(control_string(root, "id"), control_string(a, "id"))) break;
      }
      if (k < n) { used[k] = true; continue; }
      if (leaks++) femu_sbuf_put_byte(&buf, ',');
      femu_sbuf_puts(&buf, "{\"service\":");
      femu_sbuf_put_json_str(&buf, name);
      const char *fields[] = {"kind", "id", "count", "bytes"};
      for (size_t f = 0; f < 4; f++) {
        femu_slice_t value;
        const femu_json_val_t *v = control_field(root, fields[f]);
        if (!v || femu_json_write(v, buf.arena, &value) != FEMU_JSON_OK) { buf.oom = true; break; }
        femu_sbuf_puts(&buf, ",\"");
        femu_sbuf_puts(&buf, fields[f]);
        femu_sbuf_puts(&buf, "\":");
        femu_sbuf_put(&buf, value.ptr, value.len);
      }
      femu_sbuf_put_byte(&buf, '}');
    }
  }
  femu_sbuf_puts(&buf, "],\"staleAllowances\":[");
  for (size_t k = 0; k < n; k++) if (!used[k]) {
    femu_slice_t value;
    if (femu_json_write(&allow->u.array_val.items[k], buf.arena, &value) != FEMU_JSON_OK) { buf.oom = true; break; }
    if (stale++) femu_sbuf_put_byte(&buf, ',');
    femu_sbuf_put(&buf, value.ptr, value.len);
  }
  bool quiet = femu_resources_quiet(leaks, stale, truncated.len);
  femu_sbuf_puts(&buf, "],\"truncatedServices\":[");
  if (truncated.oom) buf.oom = true;
  femu_sbuf_put(&buf, truncated.buf, truncated.len);
  femu_sbuf_free(&truncated);
  femu_sbuf_puts(&buf, "]}");
  if (quiet && !buf.oom) {
    buf.len = 0;
    femu_sbuf_puts(&buf, "{\"quiescent\":true,\"session\":");
    femu_sbuf_put_json_str(&buf, session);
    femu_sbuf_puts(&buf, ",\"allowed\":");
    put_uint(&buf, n);
    femu_sbuf_put_byte(&buf, '}');
  }
  if (!femu_sbuf_finish_arena(&buf, &reply->body)) return route_error(srv, reply, 500, "INTERNAL");
  reply->status = quiet ? 200 : 409;
  reply->reason = quiet ? "OK" : "Conflict";
  return true;
}

static bool same_database(const femu_missing_report_t *a, const femu_missing_report_t *b) {
  return b->dropped == 0U && strcmp(a->project, b->project) == 0 && strcmp(a->database, b->database) == 0;
}

/* Each override has a common prefix through the three collection modes. Combine its distinct group modes. */
static bool same_override(const femu_missing_report_t *a, const femu_missing_report_t *b) {
  return a->override_offset == b->override_offset && same_database(a, b) &&
         memcmp(a->fragment, b->fragment, a->override_offset) == 0;
}

static void put_database_name(femu_sbuf_t *buf, const femu_missing_report_t *r) {
  char name[32U + FEMU_MAX_PROJECT_DB_ID_BYTES * 2U];
  snprintf(name, sizeof(name), "projects/%s/databases/%s", r->project, r->database);
  (void)femu_sbuf_put_json_str(buf, femu_slice_from_cstr(name));
}

/* One text index of the catalog a request sees, or that it adds. */
typedef struct {
  femu_text_item_t item;
  femu_text_name_t name;
  femu_slice_t shape; /* What makes two definitions the same index, for a new one and its neighbours */
  bool owned;
} text_view_t;

static femu_slice_t text_view_state(const text_view_t *v) {
  return v->item.state.len ? v->item.state : femu_text_index_state(v->item.entry);
}

/* `out` is "disabled", "implicit", or the canonical path of an explicit field (`*explicit_field`). */
static bool text_language_override(const text_view_t *v, femu_arena_t *arena, bool *explicit_field, femu_slice_t *out) {
  const femu_json_val_t *field = control_field(control_field(femu_text_index_of(v->item.entry), "searchIndexOptions"),
                                               "textLanguageOverrideFieldPath");
  *explicit_field = field && field->kind == FEMU_JSON_STRING && field->u.str_val.len;
  if (*explicit_field) return femu_services_canonical_field_path(field->u.str_val, arena, out);
  bool disabled = field || slice_is(control_string(control_field(v->item.entry, "xFirebaseTestd"), "languageOverride"), "disabled");
  *out = femu_slice_from_cstr(disabled ? "disabled" : "implicit");
  return true;
}

typedef struct {
  femu_slice_t collection_scope, api_scope, language;
} text_options_t;

static text_options_t text_options(const text_view_t *v) {
  const femu_json_val_t *index = femu_text_index_of(v->item.entry);
  femu_slice_t query = control_string(index, "queryScope"), api = control_string(index, "apiScope");
  femu_slice_t language = control_string(control_field(index, "searchIndexOptions"), "textLanguage");
  return (text_options_t){query.len ? query : femu_slice_from_cstr("COLLECTION"),
                          api.len ? api : femu_slice_from_cstr("ANY_API"),
                          language.len ? language : femu_slice_from_cstr("auto")};
}

typedef struct { femu_slice_t path; char kind[4]; } text_shape_field_t;

/* Everything but the names and the state: two definitions with equal shapes serve the same searches. The order of the
 * fields does not matter. No text of a valid definition holds the NUL that separates the parts. */
static bool text_shape(text_view_t *v, femu_arena_t *arena) {
  const femu_json_val_t *fields = control_field(femu_text_index_of(v->item.entry), "fields");
  text_shape_field_t sorted[FEMU_TEXT_INDEX_MAX_FIELDS];
  if (!fields || fields->kind != FEMU_JSON_ARRAY || fields->u.array_val.count > FEMU_TEXT_INDEX_MAX_FIELDS) return false;
  for (size_t i = 0; i < fields->u.array_val.count; ++i) {
    const femu_json_val_t *field = &fields->u.array_val.items[i], *config = control_field(field, "searchConfig");
    const femu_json_val_t *geo = control_field(config, "geoSpec"), *flat = control_field(geo, "geoJsonIndexingDisabled");
    text_shape_field_t next = {.kind = {control_field(config, "textSpec") ? 'T' : '-', geo ? 'G' : '-',
                                        flat && flat->u.bool_val ? 'D' : '-', 0}};
    if (!femu_services_canonical_field_path(control_string(field, "fieldPath"), arena, &next.path)) return false;
    size_t at = i;
    for (; at && femu_storage_bytes_cmp(sorted[at - 1U].path.ptr, sorted[at - 1U].path.len, next.path.ptr, next.path.len) > 0; --at)
      sorted[at] = sorted[at - 1U];
    sorted[at] = next;
  }
  text_options_t o = text_options(v);
  bool explicit_field;
  femu_slice_t override;
  if (!text_language_override(v, arena, &explicit_field, &override)) return false;
  femu_slice_t parts[] = {v->name.project, v->name.database, v->name.group, o.collection_scope, o.api_scope, o.language,
                          femu_slice_from_cstr(explicit_field ? "field" : "policy"), override};
  femu_sbuf_t buf;
  femu_sbuf_init(&buf, arena, 256U);
  for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); ++i) {
    femu_sbuf_put(&buf, parts[i].ptr, parts[i].len);
    femu_sbuf_put_byte(&buf, '\0');
  }
  for (size_t i = 0; i < fields->u.array_val.count; ++i) {
    femu_sbuf_put(&buf, sorted[i].path.ptr, sorted[i].path.len);
    femu_sbuf_put_byte(&buf, '\0');
    femu_sbuf_puts(&buf, sorted[i].kind);
  }
  return femu_sbuf_finish_arena(&buf, &v->shape);
}

static bool text_duplicates_earlier(const text_view_t *views, size_t at) {
  for (size_t i = 0; i < at; ++i) if (femu_slice_eq(views[i].shape, views[at].shape)) return true;
  return false;
}

/* A field names the search types it serves: only a `textSpec` is tokenized, and a `geoSpec` is echoed. */
static bool text_reply_field(femu_sbuf_t *buf, const femu_json_val_t *field, bool first) {
  static const char open[] = ",{\"fieldPath\":";
  const femu_json_val_t *config = control_field(field, "searchConfig"), *geo = control_field(config, "geoSpec");
  femu_slice_t path, encoded;
  if (!femu_services_canonical_field_path(control_string(field, "fieldPath"), buf->arena, &path) ||
      (geo && femu_json_write(geo, buf->arena, &encoded) != FEMU_JSON_OK)) return false;
  femu_sbuf_puts(buf, open + first);
  femu_sbuf_put_json_str(buf, path);
  if (control_field(config, "textSpec")) femu_sbuf_puts(buf, ",\"indexType\":\"TOKENIZED\",\"matchType\":\"MATCH_GLOBALLY\"");
  if (geo) {
    femu_sbuf_puts(buf, ",\"geoSpec\":");
    femu_sbuf_put(buf, encoded.ptr, encoded.len);
  }
  return femu_sbuf_put_byte(buf, '}');
}

static bool text_reply_fields(femu_sbuf_t *buf, const text_view_t *v) {
  const femu_json_val_t *fields = control_field(femu_text_index_of(v->item.entry), "fields");
  if (!fields || fields->kind != FEMU_JSON_ARRAY) return false;
  for (size_t i = 0; i < fields->u.array_val.count; ++i) {
    if (!text_reply_field(buf, &fields->u.array_val.items[i], i == 0U)) return false;
  }
  return true;
}

static void text_reply_build(femu_sbuf_t *buf, const femu_text_build_t *b) {
  femu_sbuf_puts(buf, ",\"fidelity\":\"fireemu-lexical-v1\",\"build\":{\"generation\":");
  put_uint(buf, b->generation);
  femu_sbuf_puts(buf, ",\"processedDocuments\":");
  put_uint(buf, b->processed);
  femu_sbuf_puts(buf, ",\"indexedDocuments\":");
  put_uint(buf, b->failure.len ? 0U : b->processed);
  femu_sbuf_puts(buf, ",\"totalDocuments\":");
  if (b->captured) put_uint(buf, b->total);
  else femu_sbuf_puts(buf, "null");
  femu_sbuf_puts(buf, ",\"failure\":");
  if (b->failure.len) femu_sbuf_put_json_str(buf, b->failure);
  else femu_sbuf_puts(buf, "null");
  femu_sbuf_put_byte(buf, '}');
}

static void text_reply_entry(femu_sbuf_t *buf, const text_view_t *views, size_t at, uint8_t route) {
  const text_view_t *v = &views[at];
  femu_sbuf_puts(buf, "{\"id\":");
  femu_sbuf_put_json_str(buf, v->name.id);
  femu_sbuf_puts(buf, ",\"project\":");
  femu_sbuf_put_json_str(buf, v->name.project);
  femu_sbuf_puts(buf, ",\"database\":");
  femu_sbuf_put_json_str(buf, v->name.database);
  if (text_short_reply(route)) {
    if (route == 5U) femu_sbuf_puts(buf, ",\"deleted\":true}");
    else femu_sbuf_puts(buf, text_duplicates_earlier(views, at) ? ",\"warnings\":[\"FS_TEXT_DUPLICATE_INDEX_DEFINITION\"]}"
                                                               : ",\"warnings\":[]}");
    return;
  }
  text_options_t o = text_options(v);
  femu_sbuf_puts(buf, ",\"name\":");
  femu_sbuf_put_json_str(buf, control_string(femu_text_index_of(v->item.entry), "name"));
  femu_sbuf_puts(buf, ",\"collectionGroup\":");
  femu_sbuf_put_json_str(buf, v->name.group);
  femu_sbuf_puts(buf, ",\"queryScope\":");
  femu_sbuf_put_json_str(buf, o.collection_scope);
  femu_sbuf_puts(buf, ",\"apiScope\":");
  femu_sbuf_put_json_str(buf, o.api_scope);
  femu_sbuf_puts(buf, ",\"fields\":[");
  bool explicit_field;
  femu_slice_t override;
  if (!text_reply_fields(buf, v) || !text_language_override(v, buf->arena, &explicit_field, &override)) {
    buf->oom = true;
    return;
  }
  femu_sbuf_puts(buf, "],\"textLanguage\":");
  femu_sbuf_put_json_str(buf, o.language);
  femu_sbuf_puts(buf, explicit_field ? ",\"languageOverride\":{\"field\":" : ",\"languageOverride\":");
  femu_sbuf_put_json_str(buf, override);
  femu_sbuf_puts(buf, explicit_field ? "},\"state\":" : ",\"state\":");
  femu_sbuf_put_json_str(buf, text_view_state(v));
  text_reply_build(buf, &v->item.build);
  femu_sbuf_put_byte(buf, '}');
}

static void text_reply_entries(femu_sbuf_t *buf, const text_view_t *views, size_t start, size_t count, uint8_t route) {
  bool comma = false;
  for (size_t i = start; i < count; ++i) {
    if (!views[i].owned) continue;
    if (comma) femu_sbuf_put_byte(buf, ',');
    text_reply_entry(buf, views, i, route);
    comma = true;
  }
}

typedef struct { size_t prefix; femu_slice_t group; uint64_t count; } text_scan_t;

static bool text_count_document(femu_slice_t key, femu_slice_t value, void *ctx) {
  (void)value;
  text_scan_t *scan = ctx;
  size_t lo, hi;
  if (key.len > scan->prefix && femu_fs_last_collection(key.ptr + scan->prefix, key.len - scan->prefix, &lo, &hi) &&
      femu_slice_eq(scan->group, femu_slice_from_bytes(key.ptr + scan->prefix + lo, hi - lo))) ++scan->count;
  return true;
}

/* The documents an index covers now. `false`: there is no document source. */
static bool text_count_source(const femu_services_t *svc, const femu_text_name_t *name, uint64_t *total) {
  char prefix[1024], upper[1024];
  int len = snprintf(prefix, sizeof(prefix), "projects/%.*s/databases/%.*s/documents/", (int)name->project.len,
                     (const char *)name->project.ptr, (int)name->database.len, (const char *)name->database.ptr);
  if (len <= 0 || (size_t)len >= sizeof(prefix) || !svc->firestore_store) return false;
  memcpy(upper, prefix, (size_t)len);
  upper[len - 1] = '0';
  text_scan_t scan = {(size_t)len, name->group, 0U};
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)prefix, (size_t)len)};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)upper, (size_t)len)};
  femu_btree_range_scan(svc->firestore_store, from, to, false, 0, 0, text_count_document, &scan);
  *total = scan.count;
  return true;
}

typedef struct { bool fail, repair, advance, complete; } text_action_t;

static text_action_t text_action(femu_slice_t op) {
  return (text_action_t){slice_is(op, ":failBuild"), slice_is(op, ":repair"), slice_is(op, ":advanceBackfill"),
                         slice_is(op, ":completeBackfill")};
}

typedef struct { uint64_t generation, batch; femu_slice_t reason; } text_lifecycle_options_t;

static const char *text_lifecycle_options(const femu_json_val_t *body, text_action_t action, text_lifecycle_options_t *out) {
  for (size_t i = 0; i < body->u.object_val.count; ++i) {
    femu_slice_t key = body->u.object_val.members[i].key;
    if (slice_is(key, "project") || slice_is(key, "database") || slice_is(key, "generation") ||
        (action.advance && slice_is(key, "batchSize")) || (action.fail && slice_is(key, "reason"))) continue;
    return "INVALID_ARGUMENT : unknown lifecycle option";
  }
  const femu_json_val_t *g = control_field(body, "generation"), *n = control_field(body, "batchSize");
  if (g && (!control_uint(g, &out->generation) || !out->generation))
    return "INVALID_ARGUMENT : generation must be a positive integer";
  if (n && (!control_uint(n, &out->batch) || !out->batch || out->batch > 10000U))
    return "INVALID_ARGUMENT : batchSize must be an integer between 1 and 10000";
  if (!control_field(body, "reason")) return NULL;
  out->reason = control_string(body, "reason");
  if (!out->reason.len || out->reason.len > 1024U) return "INVALID_ARGUMENT : reason must be a nonempty string of at most 1024 bytes";
  if (!femu_ctl_text_ok(out->reason.ptr, out->reason.len))
    return "INVALID_ARGUMENT : reason must not hold control or invisible formatting characters";
  return NULL;
}

/* Changes `v` alone. The caller publishes it, or drops it with the refusal. */
static const char *text_lifecycle(const femu_services_t *svc, text_view_t *v, const femu_json_val_t *body, femu_slice_t op,
                                  uint64_t *serial, uint16_t *status) {
  text_action_t action = text_action(op);
  femu_text_build_t *build = &v->item.build;
  *status = 404U;
  if (!action.fail && !action.repair && !action.advance && !action.complete) return "NOT_FOUND";
  *status = 400U;
  text_lifecycle_options_t options = {.generation = build->generation, .batch = 100U};
  const char *why = text_lifecycle_options(body, action, &options);
  if (why) return why;
  *status = 409U;
  if (options.generation != build->generation) return "ABORTED : text index generation has changed";
  femu_slice_t state = text_view_state(v);
  bool failed = slice_is(state, "NEEDS_REPAIR"), creating = slice_is(state, "CREATING");
  if (!text_build_allowed(failed, creating, action.fail, action.repair))
    return "FAILED_PRECONDITION : text index state does not allow this build operation";
  /* A reset gives an index file's definition the state it declared. */
  if (build->file && !build->declared) build->declared = failed ? "NEEDS_REPAIR" : creating ? "CREATING" : "READY";
  if (action.fail) {
    v->item.state = femu_slice_from_cstr("NEEDS_REPAIR");
    build->failure = options.reason.len ? options.reason : femu_slice_from_cstr("injected build failure");
    return NULL;
  }
  if (action.repair) {
    if (*serial == UINT64_MAX) { *status = 429U; return "RESOURCE_EXHAUSTED"; }
    v->item.state = femu_slice_from_cstr("CREATING");
    *build = (femu_text_build_t){.generation = ++*serial, .file = build->file, .declared = build->declared};
    return NULL;
  }
  /* Search reconstructs postings from the query snapshot. Freeze the source count on first advance. */
  if (!build->captured || action.complete) {
    *status = 500U;
    if (!text_count_source(svc, &v->name, &build->total)) return "INTERNAL : no document source";
    build->captured = true;
  }
  build->processed = action.complete ? build->total : text_build_progress(build->processed, build->total, options.batch);
  v->item.state = femu_slice_from_cstr(action.complete ? "READY" : "CREATING");
  return NULL;
}

/* The catalog a request leaves behind: without the entry it deletes. */
static bool text_publish(femu_services_t *svc, const text_view_t *views, size_t count, size_t target, uint8_t route,
                         uint64_t serial) {
  femu_text_item_t *items = calloc(count ? count : 1U, sizeof(*items));
  if (!items) return false;
  size_t kept = 0;
  for (size_t i = 0; i < count; ++i) if (text_entry_change(route, i == target) != 1U) items[kept++] = views[i].item;
  femu_fs_text_catalog_t *next = femu_text_catalog_make(items, kept, serial, femu_text_catalog_file_loads(svc));
  free(items);
  femu_text_catalog_publish(svc, next);
  return next != NULL;
}

/* Refuses the entries a request adds, with the index that an entry has in the request. `route` 2 adds only one. */
static bool text_refuse_entry(femu_server_t *srv, femu_server_route_reply_t *reply, uint8_t route, size_t at, const char *why) {
  char message[512];
  if (route == 3U) snprintf(message, sizeof(message), "INVALID_ARGUMENT : indexes[%zu]: %.440s", at, why);
  else snprintf(message, sizeof(message), "INVALID_ARGUMENT : %.480s", why);
  return route_error(srv, reply, 400U, message);
}

/* `project` and `database` select among indexes of one ID. A selector of another type must not select everything. */
static const char *text_selector_problem(const femu_json_val_t *body) {
  if (body->kind != FEMU_JSON_OBJECT) return "INVALID_ARGUMENT : body must be an object";
  static const char *const keys[] = {"project", "database"};
  for (size_t i = 0; i < 2U; ++i) {
    const femu_json_val_t *v = control_field(body, keys[i]);
    if (v && v->kind != FEMU_JSON_STRING) return "INVALID_ARGUMENT : project and database must be strings";
  }
  return NULL;
}

typedef struct {
  text_view_t *views;
  size_t before, count, owned, target; /* `target` is `count` when no entry was selected */
  uint64_t serial;
} text_request_t;

/* The live entries, with the ones the request selects by ID. */
static bool text_view_live(femu_services_t *svc, text_request_t *r, const char *project, bool is_default, bool item,
                           femu_slice_t id, const femu_json_val_t *body, bool *ambiguous) {
  femu_slice_t p = control_string(body, "project"), db = control_string(body, "database");
  r->target = r->count;
  for (size_t i = 0; i < r->before; ++i) {
    text_view_t *v = &r->views[i];
    v->item = femu_text_catalog_at(svc, i);
    if (!femu_text_index_name(v->item.entry, &v->name)) return false;
    v->owned = is_default ? femu_session_default_owns(svc, v->name.project) : slice_is(v->name.project, project);
    if (!v->owned) continue;
    ++r->owned;
    if (!text_target(item, femu_slice_eq(v->name.id, id), control_field(body, "project") != NULL, femu_slice_eq(p, v->name.project),
                     control_field(body, "database") != NULL, femu_slice_eq(db, v->name.database))) continue;
    if (r->target != r->count) *ambiguous = true;
    r->target = i;
  }
  return true;
}

/* Appends the entries a request adds. `false`: it was answered. */
static bool text_view_added(femu_server_t *srv, femu_server_route_reply_t *reply, text_request_t *r, const femu_json_val_t *added,
                            const char *project, bool is_default, uint8_t route) {
  femu_services_t *svc = &srv->services;
  femu_arena_t *arena = &srv->scratch_arena;
  char nul_path[64];
  if (r->serial > UINT64_MAX - (r->count - r->before)) return route_error(srv, reply, 429U, "RESOURCE_EXHAUSTED"), false;
  for (size_t i = r->before; i < r->count; ++i) {
    const femu_json_val_t *entry = &added[text_request_index(i, r->before)];
    r->views[i].item = (femu_text_item_t){.entry = entry, .build = {.generation = ++r->serial}};
    if (femu_config_nul_at(entry, nul_path, sizeof(nul_path), 0U))
      return text_refuse_entry(srv, reply, route, text_request_index(i, r->before), "a text holds U+0000"), false;
    /* Before the check of duplicates, which would tell about another session's indexes. A bad name is refused there. */
    text_view_t *v = &r->views[i];
    if (!femu_text_index_name(entry, &v->name)) continue;
    v->owned = is_default ? femu_session_default_owns(svc, v->name.project) : slice_is(v->name.project, project);
    if (!v->owned)
      return text_refuse_entry(srv, reply, route, text_request_index(i, r->before), "session does not own index project"), false;
    ++r->owned;
  }
  femu_json_val_t *all = femu_arena_calloc(arena, r->count, sizeof(*all));
  if (r->count && !all) return route_error(srv, reply, 500U, "INTERNAL"), false;
  for (size_t i = 0; i < r->count; ++i) all[i] = *r->views[i].item.entry;
  size_t at;
  const char *why = femu_config_text_entries(all, r->count, r->before, arena, &at);
  if (why && at == SIZE_MAX) return route_error(srv, reply, 500U, "INTERNAL"), false;
  if (why) return text_refuse_entry(srv, reply, route, text_request_index(at, r->before), why), false;
  for (size_t i = 0; i < r->count; ++i)
    if ((i >= r->before && !r->views[i].owned) || !text_shape(&r->views[i], arena))
      return route_error(srv, reply, 500U, "INTERNAL"), false;
  return true;
}

static bool text_indexes_route(femu_server_t *srv, const femu_http1_req_t *req, femu_server_route_reply_t *reply,
                               femu_slice_t session, const char *project, bool is_default, femu_slice_t rest) {
  femu_services_t *svc = &srv->services;
  femu_arena_t *arena = &srv->scratch_arena;
  if (!svc->profile.firestore_enterprise)
    return route_error(srv, reply, 400U, "FAILED_PRECONDITION : text indexes need firestore.edition = enterprise");
  bool item = rest.len > 1U && rest.ptr[0] == '/';
  size_t cut = item ? femu_ctl_name_end(rest.ptr + 1U, rest.len - 1U) + 1U : rest.len;
  femu_slice_t id = item ? femu_slice_from_bytes(rest.ptr + 1U, cut - 1U) : (femu_slice_t){0};
  femu_slice_t op = femu_slice_from_bytes(rest.ptr + cut, rest.len - cut);
  uint8_t route = text_control_route(femu_ctl_method(req->method.ptr, req->method.len), !rest.len,
                                     slice_is(rest, ":load"), id.len != 0U, op.len != 0U);
  if (!route) return route_error(srv, reply, 404U, "NOT_FOUND");
  femu_json_val_t body = {.kind = FEMU_JSON_OBJECT};
  femu_json_err_t parsed = req->body.len ? femu_json_parse(req->body, arena, &body) : FEMU_JSON_OK;
  if (parsed == FEMU_JSON_ERR_OOM) return route_error(srv, reply, 500U, "INTERNAL");
  if (parsed != FEMU_JSON_OK) return route_error(srv, reply, 400U, "INVALID_ARGUMENT : invalid JSON");
  const char *why = item ? text_selector_problem(&body) : NULL;
  if (why) return route_error(srv, reply, 400U, why);

  const femu_json_val_t *added = &body;
  size_t add = route == 2U ? 1U : 0U;
  if (route == 3U) {
    const femu_json_val_t *array = control_field(&body, "indexes");
    if (!array || array->kind != FEMU_JSON_ARRAY)
      return route_error(srv, reply, 400U, "INVALID_ARGUMENT : body.indexes is required");
    added = array->u.array_val.items;
    add = array->u.array_val.count;
  }
  text_request_t r = {.before = femu_text_catalog_count(svc), .serial = femu_text_catalog_generation(svc)};
  if (add > SIZE_MAX - r.before) goto failed;
  r.count = r.before + add;
  r.views = femu_arena_calloc(arena, r.count, sizeof(*r.views));
  bool ambiguous = false;
  if ((r.count && !r.views) || !text_view_live(svc, &r, project, is_default, item, id, &body, &ambiguous)) goto failed;
  if (ambiguous) return route_error(srv, reply, 409U, "ALREADY_EXISTS : pass body.project and body.database");
  if (item && r.target == r.count) return route_error(srv, reply, 404U, "NOT_FOUND : no text index");
  if (add && !text_view_added(srv, reply, &r, added, project, is_default, route)) return true;
  if (route == 6U) {
    uint16_t status;
    why = text_lifecycle(svc, &r.views[r.target], &body, op, &r.serial, &status);
    if (why) return route_error(srv, reply, status, why);
  }
  femu_sbuf_t buf;
  femu_sbuf_init(&buf, arena, 512U);
  if (route == 1U || route == 3U) {
    femu_sbuf_puts(&buf, "{\"session\":");
    femu_sbuf_put_json_str(&buf, session);
    femu_sbuf_puts(&buf, route == 1U ? ",\"indexes\":[" : ",\"loaded\":[");
    text_reply_entries(&buf, r.views, route == 1U ? 0U : r.before, r.count, route);
    femu_sbuf_put_byte(&buf, ']');
    if (route == 3U) { femu_sbuf_puts(&buf, ",\"total\":"); put_uint(&buf, r.owned); }
    femu_sbuf_put_byte(&buf, '}');
  } else text_reply_entry(&buf, r.views, route == 2U ? r.before : r.target, route);
  if (!femu_sbuf_finish_arena(&buf, &reply->body)) goto failed;
  if (route != 1U && route != 4U && !text_publish(svc, r.views, r.count, r.target, route, r.serial)) goto failed;
  reply->status = 200U;
  reply->reason = "OK";
  reply->content_type = "application/json";
  return true;
failed:
  return route_error(srv, reply, 500U, "INTERNAL");
}

static bool missing_indexes_route(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t method,
                                  const char *project) {
  char text[256];
  uint8_t verb = femu_ctl_method(method.ptr, method.len);
  if (verb == FEMU_CTL_DELETE) {
    size_t cleared = femu_services_clear_missing(&srv->services, project);
    snprintf(text, sizeof(text), "{\"cleared\":%zu}", cleared);
    return reply_json(srv, reply, 200U, text);
  }
  if (verb != FEMU_CTL_GET) {
    reply->headers[0] = (femu_http_header_t){femu_slice_from_cstr("Allow"), femu_slice_from_cstr("GET, DELETE")};
    reply->header_count = 1U;
    return route_error(srv, reply, 405U, "METHOD_NOT_ALLOWED");
  }
  if (srv->services.profile.kind != FEMU_PROFILE_STRICT || srv->bound_firestore_port == 0U)
    return route_error(srv, reply, 409U, "FAILED_PRECONDITION : missing composite indexes (firestore.missingIndexes) are reported only under the strict profile with Firestore selected; the emulator profile assumes every index, and nothing is reported when Firestore is not selected");
  femu_sbuf_t buf;
  femu_sbuf_init(&buf, &srv->scratch_arena, 512U);
  (void)femu_sbuf_puts(&buf, "{\"missingIndexes\":[");
  size_t count = 0U;
  uint64_t dropped = 0U;
  const femu_missing_report_t *head = srv->services.missing_reports;
  for (const femu_missing_report_t *r = head; r != NULL; r = r->next) {
    if (project != NULL && strcmp(r->project, project) != 0) continue;
    if (r->dropped > 0U) {
      dropped = femu_u64_sat_add(dropped, r->dropped);
      continue;
    }
    if (count++ > 0U) (void)femu_sbuf_put_byte(&buf, ',');
    (void)femu_sbuf_puts(&buf, "{\"project\":");
    (void)femu_sbuf_put_json_str(&buf, femu_slice_from_cstr(r->project));
    (void)femu_sbuf_puts(&buf, ",\"database\":");
    (void)femu_sbuf_put_json_str(&buf, femu_slice_from_cstr(r->database));
    (void)femu_sbuf_puts(&buf, ",\"name\":");
    put_database_name(&buf, r);
    (void)femu_sbuf_puts(&buf, ",\"index\":");
    (void)femu_sbuf_puts(&buf, r->fragment);
    (void)femu_sbuf_puts(&buf, ",\"message\":");
    (void)femu_sbuf_put_json_str(&buf, femu_slice_from_cstr(r->message));
    (void)femu_sbuf_put_byte(&buf, '}');
  }
  if (count == 0U && dropped > 0U) {
    femu_sbuf_free(&buf);
    snprintf(text, sizeof(text), "FAILED_PRECONDITION : %" PRIu64 " quer%s of this project were served with a missing composite index that is not listed, because the list is full; the list is incomplete, not empty. DELETE it and run again", dropped, dropped == 1U ? "y" : "ies");
    return route_error(srv, reply, 409U, text);
  }
  snprintf(text, sizeof(text), "],\"count\":%zu,\"dropped\":%" PRIu64 ",\"truncated\":%s,\"indexesJson\":{", count, dropped, dropped != 0U ? "true" : "false");
  (void)femu_sbuf_puts(&buf, text);
  bool first = true;
  for (const femu_missing_report_t *r = head; r != NULL; r = r->next) {
    if (r->dropped != 0U || (project != NULL && strcmp(r->project, project) != 0)) continue;
    const femu_missing_report_t *prior = head;
    while (prior != r && !same_database(r, prior)) prior = prior->next;
    if (prior != r) continue;
    if (!first) (void)femu_sbuf_put_byte(&buf, ',');
    first = false;
    put_database_name(&buf, r);
    (void)femu_sbuf_puts(&buf, ":{\"indexes\":[");
    for (unsigned single = 0U; single <= 1U; single++) {
      bool comma = false;
      for (const femu_missing_report_t *item = r; item != NULL; item = item->next) {
        if ((item->override_offset != 0U) != (single != 0U) || !same_database(r, item)) continue;
        if (single) {
          const femu_missing_report_t *prev = r;
          while (prev != item && !same_override(item, prev)) prev = prev->next;
          if (prev != item) continue;
        }
        if (comma) (void)femu_sbuf_put_byte(&buf, ',');
        else if (single) (void)femu_sbuf_puts(&buf, "],\"fieldOverrides\":[");
        if (!single) {
          (void)femu_sbuf_puts(&buf, item->fragment);
        } else {
          (void)femu_sbuf_put(&buf, item->fragment, strlen(item->fragment) - 2U);
          for (const femu_missing_report_t *more = item->next; more != NULL; more = more->next) {
            if (!same_override(item, more)) continue;
            const char *mode = more->fragment + more->override_offset;
            (void)femu_sbuf_put_byte(&buf, ',');
            (void)femu_sbuf_put(&buf, mode, strlen(mode) - 2U);
          }
          (void)femu_sbuf_puts(&buf, "]}");
        }
        comma = true;
      }
    }
    (void)femu_sbuf_puts(&buf, "]}");
  }
  (void)femu_sbuf_puts(&buf, "}}");
  if (!femu_sbuf_finish_arena(&buf, &reply->body)) return route_error(srv, reply, 500U, "INTERNAL");
  reply->status = 200U;
  reply->reason = "OK";
  reply->content_type = "application/json";
  return true;
}

static bool ttl_sweep_route(femu_server_t *srv, femu_server_route_reply_t *reply, femu_slice_t method,
                            const char *project, femu_i128_t now) {
  if (!slice_is(method, "POST")) {
    reply->headers[0] = (femu_http_header_t){femu_slice_from_cstr("Allow"), femu_slice_from_cstr("POST")};
    reply->header_count = 1U;
    return route_error(srv, reply, 405U, "METHOD_NOT_ALLOWED");
  }
  if (!srv->bound_firestore_port)
    return route_error(srv, reply, 400U, "FAILED_PRECONDITION : this daemon serves no Firestore backend");
  srv->services.profile.auth_sessions = srv->sessions;
  size_t deleted;
  bool ok = femu_fs_admin_ttl_sweep(&srv->services, femu_slice_from_cstr(project), now, &deleted);
  reply->notify_listeners = deleted != 0;
  if (!ok) return route_error(srv, reply, 500U, "INTERNAL");
  char text[64];
  snprintf(text, sizeof(text), "{\"deletedDocumentCount\":%zu}", deleted);
  return reply_json(srv, reply, 200U, text);
}

bool femu_control_sessions_route(femu_server_t *srv,
                                 const femu_http1_req_t *req,
                                 bool control_token_ok,
                                 femu_i128_t now,
                                 femu_server_route_reply_t *reply) {
  (void)control_token_ok; /* the server's admission already required it where the reference does */
  femu_slice_t m = req->method;
  femu_slice_t p = req->path_raw;

  uint8_t method = femu_ctl_method(m.ptr, m.len);
  const char *allow = NULL;
  if (slice_is(p, "/v1/firestore/ttl:sweep")) return ttl_sweep_route(srv, reply, m, srv->project_id, now);
  if (slice_is(p, "/v1/firestore/missingIndexes")) return missing_indexes_route(srv, reply, m, NULL);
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
    allow = "GET, POST";
    goto method_error;
  }

  /* `/v1/sessions/{name}[/{action}]` (reference `session_route`). Routes of the default session and App Check's
   * observations, which checks the control token itself, stay with the server. */
  if (path_ends_with(p, "/appCheck/observations")) return false;
  femu_slice_t rest = femu_slice_from_bytes(p.ptr + cn + 1U, p.len - cn - 1U);
  /* The name ends at `/` (a sub-route; a lone trailing slash names the session itself) or at `:` (a custom verb
   * such as `default:awaitIdle`). */
  size_t name_len = femu_ctl_name_end(rest.ptr, rest.len);
  femu_slice_t session = femu_slice_from_bytes(rest.ptr, name_len);
  size_t action_len = rest.len - name_len;
  if (action_len == 1U && rest.ptr[name_len] == '/') action_len = 0U;
  if (session.len == 0U) return route_error(srv, reply, 404U, "NOT_FOUND");
  const char *project = femu_sessions_project(reg, session);
  if (project == NULL) return femu_control_session_not_found(srv, reply, session);
  if (action_len > 0U) {
    bool is_default = strcmp(project, reg->default_project) == 0;
    static const char functions[] = "/functions";
    static const char topics[] = "/pubsub/topics/";
    if ((action_len >= sizeof(functions) - 1U && memcmp(rest.ptr + name_len, functions, sizeof(functions) - 1U) == 0) ||
        (action_len >= sizeof(topics) - 1U && memcmp(rest.ptr + name_len, topics, sizeof(topics) - 1U) == 0)) {
      uint32_t status = femu_control_function_action(is_default, srv->fn_rt != NULL);
      if (status == 400U)
        return route_error(srv, reply, 400U, "FAILED_PRECONDITION : functions and Pub/Sub topics belong to the default session; use /v1/sessions/default/...");
      if (status == 404U)
        return route_error(srv, reply, 404U, "NOT_FOUND : no functions runtime is configured");
    }
    femu_slice_t action = femu_slice_from_bytes(rest.ptr + name_len, action_len);
    if (slice_is(action, "/snapshots") && !femu_ctl_allowed(method, FEMU_CTL_GET, FEMU_CTL_POST, 0))
      allow = "GET, POST";
    else if ((slice_is(action, "/reset") || slice_is(action, ":awaitIdle") ||
              slice_is(action, "/resources:assertQuiescent")) &&
             method != FEMU_CTL_POST)
      allow = "POST";
    else if (slice_is(action, "/faultPlan") && !femu_ctl_allowed(method, FEMU_CTL_GET, FEMU_CTL_PUT, FEMU_CTL_DELETE))
      allow = "GET, PUT, DELETE";
    else if (femu_bytes_prefix(action.ptr, action.len, (const uint8_t *)"/snapshots/", 11U, 1U) &&
             !memchr(action.ptr + 11U, '/', action.len - 11U)) {
      if (action.len > 19U && path_ends_with(action, ":restore")) {
        if (method != FEMU_CTL_POST) allow = "POST";
      } else if (!memchr(action.ptr + 11U, ':', action.len - 11U) && method != FEMU_CTL_DELETE) {
        allow = "DELETE";
      }
    }
    if (allow) goto method_error;
    static const char text_path[] = "/firestore/text-indexes";
    const size_t base = sizeof(text_path) - 1U;
    if (femu_svc_prefix(action.ptr, action.len, (const uint8_t *)text_path, base) &&
        (action.len == base || action.ptr[base] == '/' || action.ptr[base] == ':'))
      return text_indexes_route(srv, req, reply, session, project, is_default,
                                femu_slice_from_bytes(action.ptr + base, action.len - base));
    if (slice_is(action, "/firestore/ttl:sweep")) return ttl_sweep_route(srv, reply, m, project, now);
    if (slice_is(action, "/firestore/missingIndexes")) return missing_indexes_route(srv, reply, m, project);
    if (slice_is(action, "/faultPlan")) return fault_plan_route(srv, req, reply, (session_t *)find_session(reg, session));
    if (slice_is(action, "/resources:assertQuiescent") && slice_is(m, "POST")) return resource_assert(srv, session, req, reply);
    if (femu_control_clock_action(action)) {
      if (femu_control_runtime_due(srv->fn_rt != NULL, m, action)) return false;
      const size_t prefix = sizeof("/clock:") - 1U;
      femu_slice_t op = femu_slice_from_bytes(action.ptr + prefix, femu_control_suffix_offset(action.len, prefix));
      femu_server_clock_command(srv, req, op, reply);
      return true;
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
    reply->notify_listeners = true;
    femu_slice_t owner = femu_slice_from_cstr(project_copy);
    (void)femu_services_clear_missing(&srv->services, project_copy);
    femu_services_auth_quota_drop_project(&srv->services, owner);
    femu_ps_port_reset_scope(srv, &owner);
    reset_rtdb_scope(srv, owner, true);
    out_t o;
    (void)out_init(&o, &srv->scratch_arena, sizeof(body));
    (void)snprintf(body, sizeof(body), "{\"deleted\":true,\"project\":\"%s\",\"session\":\"%.*s\"}", project_copy,
                   (int)session.len, (const char *)session.ptr);
    out_puts(&o, body);
    return route_reply(reply, 200U, &o);
  }
  allow = "GET, DELETE";
method_error:
  reply->headers[0] = (femu_http_header_t){femu_slice_from_cstr("Allow"), femu_slice_from_cstr(allow)};
  reply->header_count = 1U;
  return route_error(srv, reply, 405U, "METHOD_NOT_ALLOWED");
}

#endif /* !C2PULSE */
