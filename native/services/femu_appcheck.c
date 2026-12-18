#define _POSIX_C_SOURCE 200809L
#include "femu_appcheck.h"
#include "femu_auth_token_scan.h"
#include "femu_auth_text_scan.h"
#include "femu_appcheck_fields.h"
#include "femu_appcheck_text.h"
#include "femu_appcheck_metadata_pal.h"
#include "femu_appcheck_runtime_id.h"

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_crypto.h"
#include "femu_json.h"
#include "femu_services_internal.h"

/* --- State --- */

#define AC_EPOCH_BYTES 16U
#define AC_DIGEST_BYTES 32U
#define AC_UNKNOWN_LABEL "unknown"
#define AC_ISSUER_PREFIX "https://firebaseappcheck.googleapis.com/"
#define AC_HEADER_NAME "x-firebase-appcheck"
#define AC_MAX_HEADER_VALUES 4U

typedef struct {
  char id[FEMU_APPCHECK_MAX_PROJECT_ID_BYTES + 1U];
  uint8_t id_len;
  char number[FEMU_APPCHECK_MAX_PROJECT_NUMBER_BYTES + 1U];
  uint8_t epoch[AC_EPOCH_BYTES]; /* Session epoch: rotated by reset and restore */
  uint64_t jti_counter;          /* Per epoch */
  uint64_t generation;           /* Non-secret policy generation */
} ac_project_t;

/* A debug token registered through the management route. Only its digest is kept. */
typedef struct {
  uint8_t digest[AC_DIGEST_BYTES];
  uint64_t seq;
  char display_name[FEMU_APPCHECK_MAX_DISPLAY_NAME_BYTES + 1U];
  femu_i128_t created_at;
} ac_dynamic_token_t;

typedef struct {
  size_t project; /* Index into `projects` */
  char *app_id;
  size_t app_id_len;
  bool enabled;
  uint8_t *static_digests; /* `static_count` digests of 32 bytes, from the configuration */
  size_t static_count;
  ac_dynamic_token_t *dynamic;
  size_t dynamic_count;
} ac_app_t;

typedef struct {
  ac_project_t *projects;
  size_t project_count;
  size_t project_cap;
  ac_app_t *apps;
  size_t app_count;
  size_t app_cap;
  uint64_t next_debug_token_seq; /* Registry-wide; snapshots only restore registrations. */
  bool enabled;
  bool enabled_named;
  bool metadata_only; /* Set only on the temporary configuration view. */
  bool has_block;
  int64_t ttl_seconds;
  femu_appcheck_mode_t modes[3]; /* auth, firestore, storage */
  bool open_exchange;            /* `debugTokens: "any"` */
  bool storage_loopback;         /* `storageServerRequests: "loopback"` */
} ac_registry_t;

typedef struct {
  uint8_t service;
  uint8_t mode;
  uint8_t category;
  uint8_t failure;
  bool admitted;
  const char *transport;
  char operation[FEMU_APPCHECK_MAX_OPERATION_BYTES + 1U];
  char app_id[FEMU_APPCHECK_MAX_APP_ID_BYTES + 1U];
  femu_i128_t at;
  uint64_t generation;
} ac_observation_t;

typedef struct {
  uint8_t service;
  uint8_t category;
  bool admitted;
  bool has_function;
  char app_id[FEMU_APPCHECK_MAX_APP_ID_BYTES + 1U];
  char function[FEMU_APPCHECK_MAX_OPERATION_BYTES + 1U];
  uint64_t count;
} ac_counter_t;

typedef struct {
  char project[FEMU_APPCHECK_MAX_PROJECT_ID_BYTES + 1U];
  uint64_t touched;
  ac_observation_t *ring; /* `FEMU_APPCHECK_MAX_OBSERVATIONS_PER_PROJECT` slots */
  size_t head;
  size_t count;
  ac_counter_t *counters;
  size_t counter_count;
  size_t counter_cap;
} ac_observed_project_t;

/* The services snapshot slot is the capture slot. */
_Static_assert(FEMU_APPCHECK_MAX_CAPTURES == FEMU_BTREE_MAX_SNAPSHOTS, "one App Check capture per services snapshot slot");

/* One app's dynamic debug tokens in a snapshot, named by its project and app ID. */
typedef struct {
  char project[FEMU_APPCHECK_MAX_PROJECT_ID_BYTES + 1U];
  char *app_id;
  size_t app_id_len;
  ac_dynamic_token_t *tokens;
  size_t count;
} ac_captured_app_t;

/* A snapshot's dynamic debug tokens (reference `DynamicDebugTokens`). Process memory only, never serialized. */
typedef struct {
  bool valid;
  ac_captured_app_t *apps;
  size_t app_count;
} ac_capture_t;

struct femu_appcheck_project_snapshot {
  char project[FEMU_APPCHECK_MAX_PROJECT_ID_BYTES + 1U];
  ac_capture_t data;
};

struct femu_appcheck_project_restore {
  femu_appcheck_project_snapshot_t copy;
  bool rotate;
  uint8_t epoch[AC_EPOCH_BYTES];
};

typedef enum { AC_KEY_EMPTY, AC_KEY_PREPARING, AC_KEY_READY, AC_KEY_FAILED } ac_key_state_t;

struct femu_appcheck {
  ac_registry_t reg;
  ac_capture_t captures[FEMU_APPCHECK_MAX_CAPTURES];
  unsigned targets;
  bool served;
  /* The instance signing key. Never serialized, logged or returned; wiped on destroy. */
  femu_rsa2048_key_t key;
  atomic_int key_state;
  atomic_bool cancel_key;
  pthread_t key_worker;
  bool key_worker_joinable; /* Reactor-owned. The worker only touches key material and the atomics. */
  uint8_t modulus[FEMU_RSA2048_BYTES];
  char kid[40];
  ac_observed_project_t *observed;
  size_t observed_count;
  uint64_t next_touch;
  /* `Basic base64("fireemu:" + capability)`, the Storage capability's whole `Authorization` value; wiped on change
   * and destroy, never logged. */
  uint8_t *storage_capability_auth;
  size_t storage_capability_auth_len;
};

/* --- Small helpers --- */



static femu_slice_t ac_tail(femu_slice_t s, size_t from) {
  return femu_slice_from_bytes(s.ptr + from, s.len - from);
}


/* Dynamic registrations, observation labels and display names exclude control characters. */
static bool ac_text_ok(femu_slice_t s, size_t max_bytes) {
  if (s.len == 0U || s.len > max_bytes) return false;
  if (!femu_utf8_validate(s.ptr, s.len)) return false;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c < 0x20U || c == 0x7FU) return false;
    if (c == 0xC2U && i + 1U < s.len && s.ptr[i + 1U] >= 0x80U && s.ptr[i + 1U] <= 0x9FU) return false;
  }
  return true;
}

static void ac_hex(const uint8_t *bytes, size_t len, char *out) {
  static const char k_hex[] = "0123456789abcdef";
  for (size_t i = 0U; i < len; i++) {
    out[2U * i] = k_hex[bytes[i] >> 4U];
    out[2U * i + 1U] = k_hex[bytes[i] & 15U];
  }
  out[2U * len] = '\0';
}

static void ac_split_instant(femu_i128_t instant, int64_t *out_seconds, uint32_t *out_nanos) {
  __int128 v = femu_i128_to_native(instant);
  __int128 s = v / 1000000000;
  __int128 r = v % 1000000000;
  if (r < 0) {
    r += 1000000000;
    s -= 1;
  }
  *out_seconds = (int64_t)s;
  *out_nanos = (uint32_t)r;
}

static const char *ac_service_label(uint8_t service) {
  switch ((femu_appcheck_service_t)service) {
    case FEMU_APPCHECK_SVC_AUTH: return "auth";
    case FEMU_APPCHECK_SVC_FIRESTORE: return "firestore";
    case FEMU_APPCHECK_SVC_STORAGE: return "storage";
    case FEMU_APPCHECK_SVC_FUNCTIONS: return "functions";
    case FEMU_APPCHECK_SVC_EXCHANGE: return "app-check";
    default: return "unknown";
  }
}

static const char *ac_mode_label(uint8_t mode) {
  switch ((femu_appcheck_mode_t)mode) {
    case FEMU_APPCHECK_MODE_UNENFORCED: return "unenforced";
    case FEMU_APPCHECK_MODE_ENFORCED: return "enforced";
    default: return "off";
  }
}

static const char *ac_category_label(uint8_t category) {
  switch ((femu_appcheck_category_t)category) {
    case FEMU_APPCHECK_CRED_BYPASS: return "bypass";
    case FEMU_APPCHECK_CRED_MISSING: return "missing";
    case FEMU_APPCHECK_CRED_VALID: return "valid";
    default: return "invalid";
  }
}

const char *femu_appcheck_failure_code(femu_appcheck_failure_t failure) {
  switch (failure) {
    case FEMU_APPCHECK_FAIL_NONE: return "";
    case FEMU_APPCHECK_FAIL_MALFORMED:
    case FEMU_APPCHECK_FAIL_UNSUPPORTED_ALGORITHM:
    case FEMU_APPCHECK_FAIL_UNKNOWN_KEY_ID: return "APP_CHECK_MALFORMED";
    case FEMU_APPCHECK_FAIL_BAD_SIGNATURE: return "APP_CHECK_BAD_SIGNATURE";
    case FEMU_APPCHECK_FAIL_NOT_YET_VALID:
    case FEMU_APPCHECK_FAIL_EXPIRED: return "APP_CHECK_EXPIRED";
    case FEMU_APPCHECK_FAIL_WRONG_ISSUER:
    case FEMU_APPCHECK_FAIL_WRONG_AUDIENCE:
    case FEMU_APPCHECK_FAIL_WRONG_PROJECT: return "APP_CHECK_WRONG_PROJECT";
    case FEMU_APPCHECK_FAIL_UNKNOWN_APP:
    case FEMU_APPCHECK_FAIL_APP_DISABLED: return "APP_CHECK_UNKNOWN_APP";
    case FEMU_APPCHECK_FAIL_WRONG_EPOCH: return "APP_CHECK_WRONG_EPOCH";
  }
  return "APP_CHECK_MALFORMED";
}

/* --- Registry --- */

static void ac_registry_init(ac_registry_t *reg) {
  memset(reg, 0, sizeof(*reg));
  reg->ttl_seconds = FEMU_APPCHECK_DEFAULT_TOKEN_TTL_SECONDS;
  reg->next_debug_token_seq = 1U;
  reg->storage_loopback = true;
}

static void ac_registry_free(ac_registry_t *reg) {
  for (size_t i = 0U; i < reg->app_count; i++) {
    free(reg->apps[i].app_id);
    free(reg->apps[i].static_digests);
    free(reg->apps[i].dynamic);
  }
  free(reg->apps);
  free(reg->projects);
  ac_registry_init(reg);
}

static ac_project_t *ac_project_by_id(const ac_registry_t *reg, femu_slice_t id) {
  for (size_t i = 0U; i < reg->project_count; i++) {
    ac_project_t *project = &reg->projects[i];
    if (femu_slice_eq(id, femu_slice_from_bytes((const uint8_t *)project->id, project->id_len))) return project;
  }
  return NULL;
}

static ac_project_t *ac_project_by_number(const ac_registry_t *reg, femu_slice_t number) {
  for (size_t i = 0U; i < reg->project_count; i++) {
    if (femu_auth_text_is(number.ptr, number.len, (const uint8_t *)reg->projects[i].number, strlen(reg->projects[i].number))) return &reg->projects[i];
  }
  return NULL;
}

/* A project selector is a project ID or a project number. */
static ac_project_t *ac_resolve_project(const ac_registry_t *reg, femu_slice_t selector) {
  ac_project_t *p = ac_project_by_id(reg, selector);
  return p != NULL ? p : ac_project_by_number(reg, selector);
}

static ac_app_t *ac_find_app(const ac_registry_t *reg, const ac_project_t *project, femu_slice_t app_id) {
  size_t pidx = (size_t)(project - reg->projects);
  for (size_t i = 0U; i < reg->app_count; i++) {
    ac_app_t *app = &reg->apps[i];
    if (app->project == pidx && app->app_id_len == app_id.len && memcmp(app->app_id, app_id.ptr, app_id.len) == 0) {
      return app;
    }
  }
  return NULL;
}

static bool ac_app_known_anywhere(const ac_registry_t *reg, femu_slice_t app_id) {
  for (size_t i = 0U; i < reg->app_count; i++) {
    const ac_app_t *app = &reg->apps[i];
    if (app->app_id_len == app_id.len && memcmp(app->app_id, app_id.ptr, app_id.len) == 0) return true;
  }
  return false;
}

_Static_assert(FEMU_APPCHECK_MAX_PROJECT_ID_BYTES == 63U && FEMU_APPCHECK_MAX_APP_ID_BYTES == 256U,
               "App Check metadata bounds must agree with the registry");

/* The display registry carries byte lengths. The live registry also feeds C-string consumers. */
static bool ac_registration_id_ok(const ac_registry_t *reg, femu_slice_t id, bool project) {
  return femu_appcheck_metadata_size(id.len, project) && femu_utf8_validate(id.ptr, id.len) &&
         (reg->metadata_only || femu_appcheck_id_zero(id.ptr, id.len) == id.len);
}

typedef enum { AC_FROM_CONFIG, AC_FROM_EXCHANGE, AC_FROM_TEST_MINT } ac_registration_source_t;

static bool ac_source_id_ok(const ac_registry_t *reg, ac_registration_source_t source, femu_slice_t id, bool project) {
  if (source == AC_FROM_CONFIG) return ac_registration_id_ok(reg, id, project);
  return ac_text_ok(id, project ? FEMU_APPCHECK_MAX_PROJECT_ID_BYTES : FEMU_APPCHECK_MAX_APP_ID_BYTES);
}

/* The control plane's test mint allows an app ID without the project number or one already present in another project. A refusal leaves the registry unchanged. */
static const char *ac_register_app(ac_registry_t *reg,
                                   femu_slice_t project_id,
                                   femu_slice_t project_number,
                                   femu_slice_t app_id,
                                   bool enabled,
                                   const uint8_t *digests,
                                   size_t digest_count,
                                   ac_registration_source_t source,
                                   ac_app_t **out_app) {
  bool relaxed = source == AC_FROM_TEST_MINT;
  if (!ac_source_id_ok(reg, source, project_id, true)) return "invalid projectId";
  if (!femu_appcheck_project_number_ok(project_number)) return "invalid projectNumber";
  if (!ac_source_id_ok(reg, source, app_id, false)) return "invalid appId";
  if (digest_count > FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP) return "too many debug tokens for one app";
  femu_slice_t embedded;
  if (!relaxed && femu_appcheck_embedded_project_number(app_id, &embedded) && !femu_slice_eq(embedded, project_number)) {
    return "the project number inside appId is not projectNumber";
  }
  if (reg->app_count >= FEMU_APPCHECK_MAX_APPS) return "too many apps";
  ac_project_t *project = ac_project_by_id(reg, project_id);
  ac_project_t *numbered = ac_project_by_number(reg, project_number);
  uint32_t conflict = femu_appcheck_binding_problem(project != NULL && ac_find_app(reg, project, app_id) != NULL,
                                                    project != NULL && !femu_auth_text_is(project_number.ptr, project_number.len, (const uint8_t *)project->number, strlen(project->number)),
                                                    numbered != NULL && numbered != project,
                                                    !relaxed && ac_app_known_anywhere(reg, app_id));
  if (conflict == 1U) return "duplicate app";
  if (conflict == 2U) return "one project with two project numbers";
  if (conflict == 3U) return "one project number for two projects";
  if (conflict == 4U) return "one appId in two projects";

  if (reg->app_count == reg->app_cap) {
    size_t cap = reg->app_cap == 0U ? 8U : reg->app_cap * 2U;
    ac_app_t *grown = (ac_app_t *)realloc(reg->apps, cap * sizeof(ac_app_t));
    if (grown == NULL) return "out of memory";
    reg->apps = grown;
    reg->app_cap = cap;
  }
  if (project == NULL && reg->project_count == reg->project_cap) {
    size_t cap = reg->project_cap == 0U ? 4U : reg->project_cap * 2U;
    ac_project_t *grown = (ac_project_t *)realloc(reg->projects, cap * sizeof(ac_project_t));
    if (grown == NULL) return "out of memory";
    reg->projects = grown;
    reg->project_cap = cap;
  }
  char *id_copy = (char *)malloc(app_id.len + 1U);
  uint8_t *digest_copy = digest_count > 0U ? (uint8_t *)malloc(digest_count * AC_DIGEST_BYTES) : NULL;
  uint8_t epoch[AC_EPOCH_BYTES];
  if (id_copy == NULL || (digest_count > 0U && digest_copy == NULL) ||
      (project == NULL && !femu_crypto_random_bytes(epoch, sizeof(epoch)))) {
    free(id_copy);
    free(digest_copy);
    // tmt:ignore[comparison-negation] reached only on an allocation or entropy failure
    return project == NULL && id_copy != NULL ? "no entropy for the project epoch" : "out of memory";
  }
  if (project == NULL) {
    project = &reg->projects[reg->project_count++];
    memset(project, 0, sizeof(*project));
    memcpy(project->id, project_id.ptr, project_id.len);
    project->id_len = (uint8_t)project_id.len;
    memcpy(project->number, project_number.ptr, project_number.len);
    memcpy(project->epoch, epoch, sizeof(epoch));
    project->generation = 1U;
  }
  memcpy(id_copy, app_id.ptr, app_id.len);
  id_copy[app_id.len] = '\0';
  if (digest_count > 0U) memcpy(digest_copy, digests, digest_count * AC_DIGEST_BYTES);
  ac_app_t *app = &reg->apps[reg->app_count++];
  memset(app, 0, sizeof(*app));
  app->project = (size_t)(project - reg->projects);
  app->app_id = id_copy;
  app->app_id_len = app_id.len;
  app->enabled = enabled;
  app->static_digests = digest_copy;
  app->static_count = digest_count;
  if (out_app != NULL) *out_app = app;
  return NULL;
}

/* --- Lifecycle --- */

femu_appcheck_t *femu_appcheck_create(void) {
  femu_appcheck_t *ac = (femu_appcheck_t *)calloc(1U, sizeof(femu_appcheck_t));
  if (ac == NULL) return NULL;
  ac_registry_init(&ac->reg);
  atomic_init(&ac->key_state, AC_KEY_EMPTY);
  atomic_init(&ac->cancel_key, false);
  ac->targets = FEMU_APPCHECK_TARGET_ALL;
  return ac;
}

static void ac_observations_clear(femu_appcheck_t *ac) {
  for (size_t i = 0U; i < ac->observed_count; i++) {
    free(ac->observed[i].ring);
    free(ac->observed[i].counters);
  }
  free(ac->observed);
  ac->observed = NULL;
  ac->observed_count = 0U;
}

static void ac_capture_free(ac_capture_t *capture) {
  for (size_t i = 0U; i < capture->app_count; i++) {
    free(capture->apps[i].app_id);
    if (capture->apps[i].tokens != NULL) {
      memset(capture->apps[i].tokens, 0, capture->apps[i].count * sizeof(ac_dynamic_token_t)); /* Digests */
      free(capture->apps[i].tokens);
    }
  }
  free(capture->apps);
  memset(capture, 0, sizeof(*capture));
}

static bool ac_capture_app(ac_captured_app_t *out, femu_slice_t project, femu_slice_t app_id,
                           const ac_dynamic_token_t *tokens, size_t count) {
  memcpy(out->project, project.ptr, project.len);
  out->app_id = (char *)malloc(app_id.len + 1U);
  out->tokens = count > 0U ? (ac_dynamic_token_t *)malloc(count * sizeof(*out->tokens)) : NULL;
  if (out->app_id == NULL || (count > 0U && out->tokens == NULL)) return false;
  memcpy(out->app_id, app_id.ptr, app_id.len);
  out->app_id[app_id.len] = '\0';
  out->app_id_len = app_id.len;
  if (count > 0U) memcpy(out->tokens, tokens, count * sizeof(*out->tokens));
  out->count = count;
  return true;
}

static bool ac_capture_read(const femu_appcheck_t *ac, const femu_slice_t *filter, ac_capture_t *out) {
  size_t count = 0U;
  for (size_t i = 0U; i < ac->reg.app_count; i++) {
    const char *project = ac->reg.projects[ac->reg.apps[i].project].id;
    if (filter == NULL || femu_auth_text_is((*filter).ptr, (*filter).len, (const uint8_t *)project, strlen(project))) count++;
  }
  if (count > 0U) {
    out->apps = (ac_captured_app_t *)calloc(count, sizeof(*out->apps));
    if (out->apps == NULL) return false;
  }
  for (size_t i = 0U; i < ac->reg.app_count; i++) {
    const ac_app_t *app = &ac->reg.apps[i];
    const char *project = ac->reg.projects[app->project].id;
    if (filter != NULL && !femu_auth_text_is((*filter).ptr, (*filter).len, (const uint8_t *)project, strlen(project))) continue;
    if (!ac_capture_app(&out->apps[out->app_count++], femu_slice_from_cstr(project),
                        femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len),
                        app->dynamic, app->dynamic_count)) return false;
  }
  out->valid = true;
  return true;
}

bool femu_appcheck_capture_dynamic_tokens(femu_appcheck_t *ac, size_t slot) {
  if (ac == NULL) return true;
  if (slot >= FEMU_APPCHECK_MAX_CAPTURES) return false;
  ac_capture_t next = {0};
  if (!ac_capture_read(ac, NULL, &next)) {
    ac_capture_free(&next);
    return false;
  }
  ac_capture_free(&ac->captures[slot]);
  ac->captures[slot] = next;
  return true;
}

bool femu_appcheck_capture_project(femu_appcheck_t *ac, femu_slice_t project, femu_appcheck_project_snapshot_t **out) {
  *out = NULL;
  if (!femu_appcheck_is_served(ac)) return true;
  if (project.len == 0U || project.len > FEMU_APPCHECK_MAX_PROJECT_ID_BYTES) return false;
  femu_appcheck_project_snapshot_t *snapshot = calloc(1U, sizeof(*snapshot));
  if (snapshot == NULL) return false;
  memcpy(snapshot->project, project.ptr, project.len);
  if (!ac_capture_read(ac, &project, &snapshot->data)) {
    femu_appcheck_project_snapshot_destroy(snapshot);
    return false;
  }
  *out = snapshot;
  return true;
}

uint64_t femu_appcheck_project_snapshot_bytes(const femu_appcheck_project_snapshot_t *snapshot) {
  if (snapshot == NULL) return 0U;
  uint64_t bytes = sizeof(*snapshot);
  for (size_t i = 0U; i < snapshot->data.app_count; i++) {
    const ac_captured_app_t *app = &snapshot->data.apps[i];
    bytes += sizeof(*app) + app->app_id_len + 1U + app->count * sizeof(*app->tokens);
  }
  return bytes;
}

void femu_appcheck_project_snapshot_destroy(femu_appcheck_project_snapshot_t *snapshot) {
  if (snapshot == NULL) return;
  ac_capture_free(&snapshot->data);
  free(snapshot);
}

bool femu_appcheck_restore_dynamic_tokens(femu_appcheck_t *ac, size_t slot) {
  if (ac == NULL) return true;
  if (slot >= FEMU_APPCHECK_MAX_CAPTURES || !ac->captures[slot].valid) return false;
  const ac_capture_t *capture = &ac->captures[slot];
  /* Every allocation first, so a failure leaves the registry as it was. */
  ac_dynamic_token_t **replacement = NULL;
  size_t *counts = NULL;
  if (ac->reg.app_count > 0U) {
    replacement = (ac_dynamic_token_t **)calloc(ac->reg.app_count, sizeof(ac_dynamic_token_t *));
    counts = (size_t *)calloc(ac->reg.app_count, sizeof(size_t));
    if (replacement == NULL || counts == NULL) {
      free(replacement);
      free(counts);
      return false;
    }
  }
  bool ok = true;
  for (size_t i = 0U; ok && i < ac->reg.app_count; i++) {
    const ac_app_t *app = &ac->reg.apps[i];
    const char *project = ac->reg.projects[app->project].id;
    for (size_t j = 0U; j < capture->app_count; j++) {
      const ac_captured_app_t *c = &capture->apps[j];
      if (c->app_id_len != app->app_id_len || memcmp(c->app_id, app->app_id, app->app_id_len) != 0 ||
          strcmp(c->project, project) != 0) {
        continue;
      }
      if (c->count > 0U) {
        replacement[i] = (ac_dynamic_token_t *)malloc(c->count * sizeof(ac_dynamic_token_t));
        if (replacement[i] == NULL) {
          ok = false;
          break;
        }
        memcpy(replacement[i], c->tokens, c->count * sizeof(ac_dynamic_token_t));
      }
      counts[i] = c->count;
      break;
    }
  }
  if (!ok) {
    for (size_t i = 0U; i < ac->reg.app_count; i++) free(replacement[i]);
    free(replacement);
    free(counts);
    return false;
  }
  /* Replace, never merge: a registration made after the capture disappears, one deleted after it returns, and an app
   * the capture does not name has none. The sequence of the next registration is kept, so no ID is reused. */
  for (size_t i = 0U; i < ac->reg.app_count; i++) {
    ac_app_t *app = &ac->reg.apps[i];
    if (app->dynamic != NULL) memset(app->dynamic, 0, app->dynamic_count * sizeof(ac_dynamic_token_t));
    free(app->dynamic);
    app->dynamic = replacement[i];
    app->dynamic_count = counts[i];
  }
  free(replacement);
  free(counts);
  return true;
}

void femu_appcheck_drop_dynamic_tokens_capture(femu_appcheck_t *ac, size_t slot) {
  if (ac == NULL || slot >= FEMU_APPCHECK_MAX_CAPTURES) return;
  ac_capture_free(&ac->captures[slot]);
}

static void ac_join_key_worker(femu_appcheck_t *ac) {
  if (!ac->key_worker_joinable) return;
  /* The only joiner is the reactor, which owns this joinable handle. */
  if (pthread_join(ac->key_worker, NULL) != 0) abort();
  ac->key_worker_joinable = false;
}

void femu_appcheck_destroy(femu_appcheck_t *ac) {
  if (ac == NULL) return;
  atomic_store_explicit(&ac->cancel_key, true, memory_order_relaxed);
  ac_join_key_worker(ac);
  for (size_t i = 0U; i < FEMU_APPCHECK_MAX_CAPTURES; i++) ac_capture_free(&ac->captures[i]);
  ac_registry_free(&ac->reg);
  ac_observations_clear(ac);
  femu_rsa2048_wipe(&ac->key);
  (void)femu_appcheck_set_storage_capability(ac, femu_slice_from_bytes(NULL, 0U));
  free(ac);
}

bool femu_appcheck_is_served(const femu_appcheck_t *ac) {
  return ac != NULL && ac->served;
}

bool femu_appcheck_is_implicit(const femu_appcheck_t *ac) {
  return femu_appcheck_is_served(ac) && !ac->reg.enabled;
}

void femu_appcheck_select(femu_appcheck_t *ac, unsigned targets, bool profile_implicit) {
  ac->targets = targets;
  if (!ac->reg.has_block) ac->reg.open_exchange = profile_implicit;
  bool implicit = !ac->reg.enabled_named && ac->reg.open_exchange;
  bool selected = (targets & (FEMU_APPCHECK_TARGET_APPCHECK | FEMU_APPCHECK_TARGET_FUNCTIONS)) != 0U;
  for (unsigned svc = 0U; svc < 3U; svc++) {
    if (ac->reg.enabled && (targets & (1U << svc)) != 0U && ac->reg.modes[svc] != FEMU_APPCHECK_MODE_OFF) {
      selected = true;
    }
  }
  ac->served = selected && (ac->reg.enabled || implicit);
}

femu_appcheck_mode_t femu_appcheck_service_mode(const femu_appcheck_t *ac, femu_appcheck_service_t service) {
  if (ac == NULL) return FEMU_APPCHECK_MODE_OFF;
  switch (service) {
    case FEMU_APPCHECK_SVC_AUTH:
    case FEMU_APPCHECK_SVC_FIRESTORE:
    case FEMU_APPCHECK_SVC_STORAGE:
      return ac->reg.enabled ? ac->reg.modes[(size_t)service] : FEMU_APPCHECK_MODE_OFF;
    case FEMU_APPCHECK_SVC_FUNCTIONS: return FEMU_APPCHECK_MODE_UNENFORCED;
    default: return FEMU_APPCHECK_MODE_OFF;
  }
}

femu_appcheck_mode_t femu_appcheck_selected_mode(const femu_appcheck_t *ac, femu_appcheck_service_t service) {
  if (!femu_appcheck_is_served(ac) || (unsigned)service >= FEMU_APPCHECK_SVC_COUNT ||
      (ac->targets & (1U << (unsigned)service)) == 0U) return FEMU_APPCHECK_MODE_OFF;
  return femu_appcheck_service_mode(ac, service);
}

static ac_key_state_t ac_key_state(const femu_appcheck_t *ac) {
  return (ac_key_state_t)atomic_load_explicit(&ac->key_state, memory_order_acquire);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
bool femu_appcheck_debug_key_started(const femu_appcheck_t *ac) {
  return ac_key_state(ac) != AC_KEY_EMPTY;
}
#endif

femu_appcheck_summary_t femu_appcheck_summary(const femu_appcheck_t *ac) {
  if (ac == NULL) return (femu_appcheck_summary_t){0};
  return (femu_appcheck_summary_t){
      .kid = ac_key_state(ac) == AC_KEY_READY ? ac->kid : NULL,
      .app_count = ac->reg.app_count, .token_ttl_seconds = ac->reg.ttl_seconds};
}

bool femu_appcheck_app_summary(const femu_appcheck_t *ac, size_t index, femu_appcheck_app_summary_t *out) {
  if (ac == NULL || out == NULL || index >= ac->reg.app_count) return false;
  const ac_app_t *app = &ac->reg.apps[index];
  const ac_project_t *project = &ac->reg.projects[app->project];
  *out = (femu_appcheck_app_summary_t){.app_id = app->app_id,
                                    .project_id = project->id,
                                    .project_id_len = project->id_len,
                                    .app_id_len = app->app_id_len,
                                    .project_number = project->number,
                                    .enabled = app->enabled,
                                    .static_digest_count = app->static_count,
                                    .dynamic_token_count = app->dynamic_count};
  return true;
}

static void ac_install_project_epoch(ac_project_t *project, const uint8_t fresh[AC_EPOCH_BYTES]) {
  memcpy(project->epoch, fresh, AC_EPOCH_BYTES);
  project->jti_counter = 0U;
  project->generation += 1U;
}

static void ac_clear_project_observations(femu_appcheck_t *ac, femu_slice_t project);

struct femu_appcheck_pending_epoch {
  uint8_t bytes[AC_EPOCH_BYTES];
  bool included;
};

bool femu_appcheck_prepare_scoped_reset(femu_appcheck_t *ac, femu_appcheck_project_filter_t includes,
                                        const void *ctx, femu_appcheck_pending_epoch_t **out) {
  *out = NULL;
  /* The callable verifier can hold registrations even with the exchange listener disabled. */
  if (ac == NULL) return true;

  femu_appcheck_pending_epoch_t *epochs = NULL;
  for (size_t i = 0U; i < ac->reg.project_count; i++) {
    if (!includes(ctx, femu_slice_from_cstr(ac->reg.projects[i].id))) continue;
    if (epochs == NULL) {
      epochs = calloc(ac->reg.project_count, sizeof(*epochs));
      if (epochs == NULL) return false;
    }
    if (!femu_crypto_random_bytes(epochs[i].bytes, sizeof(epochs[i].bytes))) {
      free(epochs);
      return false;
    }
    epochs[i].included = true;
  }
  *out = epochs;
  return true;
}

void femu_appcheck_commit_scoped_reset(femu_appcheck_t *ac, femu_appcheck_project_filter_t includes,
                                       const void *ctx, femu_appcheck_pending_epoch_t *epochs) {
  if (ac == NULL) return;
  if (epochs != NULL) {
    for (size_t i = 0U; i < ac->reg.project_count; i++) {
      if (epochs[i].included) ac_install_project_epoch(&ac->reg.projects[i], epochs[i].bytes);
    }
    free(epochs);
  }
  for (size_t i = 0U; i < ac->observed_count;) {
    femu_slice_t project = femu_slice_from_cstr(ac->observed[i].project);
    if (includes(ctx, project)) ac_clear_project_observations(ac, project);
    else i++;
  }
}

void femu_appcheck_rotate_epochs(femu_appcheck_t *ac) {
  if (ac == NULL) return;
  for (size_t i = 0U; i < ac->reg.project_count; i++) {
    ac_project_t *p = &ac->reg.projects[i];
    uint8_t fresh[AC_EPOCH_BYTES];
    if (!femu_crypto_random_bytes(fresh, sizeof(fresh))) {
      /* An already committed restore cannot retain the old epoch. */
      uint8_t digest[AC_DIGEST_BYTES];
      femu_sha256(femu_slice_from_bytes(p->epoch, sizeof(p->epoch)), digest);
      memcpy(fresh, digest, sizeof(fresh));
    }
    ac_install_project_epoch(p, fresh);
  }
  ac_observations_clear(ac);
}

bool femu_appcheck_prepare_project_restore(femu_appcheck_t *ac, const femu_appcheck_project_snapshot_t *snapshot,
                                          femu_appcheck_project_restore_t **out) {
  *out = NULL;
  if (snapshot == NULL) return true;
  femu_appcheck_project_restore_t *restore = calloc(1U, sizeof(*restore));
  if (restore == NULL) return false;
  memcpy(restore->copy.project, snapshot->project, sizeof(restore->copy.project));
  femu_slice_t project = femu_slice_from_cstr(snapshot->project);
  restore->rotate = ac_project_by_id(&ac->reg, project) != NULL;
  if (restore->rotate && !femu_crypto_random_bytes(restore->epoch, sizeof(restore->epoch))) {
    free(restore);
    return false;
  }
  ac_capture_t *copy = &restore->copy.data;
  if (snapshot->data.app_count > 0U) {
    copy->apps = calloc(snapshot->data.app_count, sizeof(*copy->apps));
    if (copy->apps == NULL) {
      free(restore);
      return false;
    }
  }
  for (size_t i = 0U; i < snapshot->data.app_count; i++) {
    const ac_captured_app_t *app = &snapshot->data.apps[i];
    if (!ac_capture_app(&copy->apps[copy->app_count++], project,
                        femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len), app->tokens, app->count)) {
      femu_appcheck_project_restore_destroy(restore);
      return false;
    }
  }
  *out = restore;
  return true;
}

void femu_appcheck_project_restore_destroy(femu_appcheck_project_restore_t *restore) {
  if (restore == NULL) return;
  ac_capture_free(&restore->copy.data);
  free(restore);
}

static ac_observed_project_t *ac_observed_find(femu_appcheck_t *ac, femu_slice_t project);

static void ac_clear_project_observations(femu_appcheck_t *ac, femu_slice_t project) {
  for (size_t i = 0U; i < ac->observed_count; i++) {
    ac_observed_project_t *entry = &ac->observed[i];
    if (!femu_auth_text_is(project.ptr, project.len, (const uint8_t *)entry->project, strlen(entry->project))) continue;
    free(entry->ring);
    free(entry->counters);
    memmove(entry, entry + 1U, (ac->observed_count - i - 1U) * sizeof(*entry));
    memset(&ac->observed[--ac->observed_count], 0, sizeof(*entry));
    return;
  }
}

bool femu_appcheck_prepare_session_transition(femu_appcheck_t *ac, femu_slice_t project,
                                             femu_appcheck_project_restore_t **out) {
  *out = NULL;
  if (!femu_appcheck_is_served(ac)) return true;
  if (project.len == 0U || project.len > FEMU_APPCHECK_MAX_PROJECT_ID_BYTES) return false;
  if (ac_project_by_id(&ac->reg, project) == NULL && ac_observed_find(ac, project) == NULL) return true;
  femu_appcheck_project_snapshot_t empty = {0};
  memcpy(empty.project, project.ptr, project.len);
  return femu_appcheck_prepare_project_restore(ac, &empty, out);
}

void femu_appcheck_commit_session_refresh(femu_appcheck_t *ac, femu_appcheck_project_restore_t *prepared) {
  if (prepared == NULL) return;
  femu_slice_t project = femu_slice_from_cstr(prepared->copy.project);
  if (prepared->rotate) ac_install_project_epoch(ac_project_by_id(&ac->reg, project), prepared->epoch);
  ac_clear_project_observations(ac, project);
  femu_appcheck_project_restore_destroy(prepared);
}

void femu_appcheck_commit_project_restore(femu_appcheck_t *ac, femu_appcheck_project_restore_t *restore) {
  if (restore == NULL) return;
  femu_slice_t project = femu_slice_from_cstr(restore->copy.project);
  ac_project_t *owner = ac_project_by_id(&ac->reg, project);
  for (size_t i = 0U; i < ac->reg.app_count; i++) {
    ac_app_t *app = &ac->reg.apps[i];
    if (&ac->reg.projects[app->project] != owner) continue;
    if (app->dynamic != NULL) memset(app->dynamic, 0, app->dynamic_count * sizeof(*app->dynamic));
    free(app->dynamic);
    app->dynamic = NULL;
    app->dynamic_count = 0U;
    for (size_t j = 0U; j < restore->copy.data.app_count; j++) {
      ac_captured_app_t *captured = &restore->copy.data.apps[j];
      if (captured->app_id_len != app->app_id_len || memcmp(captured->app_id, app->app_id, app->app_id_len) != 0) continue;
      app->dynamic = captured->tokens;
      app->dynamic_count = captured->count;
      captured->tokens = NULL;
      break;
    }
  }
  if (restore->rotate) ac_install_project_epoch(owner, restore->epoch);
  ac_clear_project_observations(ac, project);
  femu_appcheck_project_restore_destroy(restore);
}

bool femu_appcheck_project_epoch_text(const femu_appcheck_t *ac, femu_slice_t project_id, char out[33]) {
  if (ac == NULL) return false;
  const ac_project_t *p = ac_project_by_id(&ac->reg, project_id);
  if (p == NULL) return false;
  ac_hex(p->epoch, AC_EPOCH_BYTES, out);
  return true;
}

/* --- Configuration --- */

static bool ac_fail(char *err, size_t err_cap, const char *message) {
  if (err != NULL && err_cap > 0U) snprintf(err, err_cap, "appCheck: %s", message);
  return false;
}

static bool ac_parse_digest(femu_slice_t hex, uint8_t out[AC_DIGEST_BYTES]) {
  if (hex.len != 2U * AC_DIGEST_BYTES) return false;
  for (size_t i = 0U; i < hex.len; i++) {
    uint8_t v = femu_appcheck_hex_value(hex.ptr[i]);
    if (v == 16U) return false;
    if ((i & 1U) == 0U) out[i / 2U] = (uint8_t)(v << 4U);
    else out[i / 2U] |= v;
  }
  return true;
}

static const char *ac_configure_app(ac_registry_t *reg, const femu_json_val_t *entry) {
  if (entry->kind != FEMU_JSON_OBJECT) return "apps entries must be objects";
  femu_slice_t project_id = femu_slice_from_cstr("");
  femu_slice_t project_number = project_id;
  femu_slice_t app_id = project_id;
  bool has_project = false, has_number = false, has_app = false, enabled = true;
  const femu_json_val_t *digests = NULL;
  for (size_t i = 0U; i < entry->u.object_val.count; i++) {
    femu_slice_t key = entry->u.object_val.members[i].key;
    const femu_json_val_t *v = entry->u.object_val.members[i].value;
    if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"projectId", sizeof("projectId") - 1U) && v->kind == FEMU_JSON_STRING) {
      project_id = v->u.str_val;
      has_project = true;
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"projectNumber", sizeof("projectNumber") - 1U) && v->kind == FEMU_JSON_STRING) {
      project_number = v->u.str_val;
      has_number = true;
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"appId", sizeof("appId") - 1U) && v->kind == FEMU_JSON_STRING) {
      app_id = v->u.str_val;
      has_app = true;
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"enabled", sizeof("enabled") - 1U) && v->kind == FEMU_JSON_BOOL) {
      enabled = v->u.bool_val;
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"debugTokenSha256", sizeof("debugTokenSha256") - 1U) && v->kind == FEMU_JSON_ARRAY) {
      digests = v;
    } else {
      return "an apps entry has an unknown key or a value of the wrong type";
    }
  }
  if (!has_project || !has_number || !has_app) return "an apps entry needs projectId, projectNumber and appId";
  size_t count = digests != NULL ? digests->u.array_val.count : 0U;
  if (count > FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP) return "too many debugTokenSha256 entries";
  uint8_t *raw = count > 0U ? (uint8_t *)malloc(count * AC_DIGEST_BYTES) : NULL;
  if (count > 0U && raw == NULL) return "out of memory";
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *d = &digests->u.array_val.items[i];
    if (d->kind != FEMU_JSON_STRING || !ac_parse_digest(d->u.str_val, raw + i * AC_DIGEST_BYTES)) {
      free(raw);
      return "debugTokenSha256 entries are 64 lowercase hexadecimal characters";
    }
  }
  const char *refusal = ac_register_app(reg, project_id, project_number, app_id, enabled, raw, count, AC_FROM_CONFIG, NULL);
  free(raw);
  return refusal;
}

static const char *ac_configure_section(ac_registry_t *reg, const femu_json_val_t *section) {
  if (section->kind != FEMU_JSON_OBJECT) return "the section must be an object";
  reg->has_block = true;
  for (size_t i = 0U; i < section->u.object_val.count; i++) {
    femu_slice_t key = section->u.object_val.members[i].key;
    const femu_json_val_t *v = section->u.object_val.members[i].value;
    if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"enabled", sizeof("enabled") - 1U)) {
      if (v->kind != FEMU_JSON_BOOL) return "enabled must be a boolean";
      reg->enabled = v->u.bool_val;
      reg->enabled_named = true;
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"tokenSigning", sizeof("tokenSigning") - 1U)) {
      if (v->kind != FEMU_JSON_STRING || !femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"instance-rsa", sizeof("instance-rsa") - 1U)) {
        return "tokenSigning supports only \"instance-rsa\"";
      }
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"tokenTtlSeconds", sizeof("tokenTtlSeconds") - 1U)) {
      if (v->kind != FEMU_JSON_INT64 || !femu_appcheck_ttl_valid(v->u.int64_val)) {
        return "tokenTtlSeconds must be an integer from 1800 to 604800";
      }
      reg->ttl_seconds = v->u.int64_val;
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"debugTokens", sizeof("debugTokens") - 1U)) {
      if (v->kind == FEMU_JSON_STRING && femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"any", sizeof("any") - 1U)) reg->open_exchange = true;
      else if (v->kind == FEMU_JSON_STRING && femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"registered", sizeof("registered") - 1U)) reg->open_exchange = false;
      else return "debugTokens must be \"any\" or \"registered\"";
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"storageServerRequests", sizeof("storageServerRequests") - 1U)) {
      if (v->kind == FEMU_JSON_STRING && femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"loopback", sizeof("loopback") - 1U)) reg->storage_loopback = true;
      else if (v->kind == FEMU_JSON_STRING && femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"capability", sizeof("capability") - 1U)) reg->storage_loopback = false;
      else return "storageServerRequests must be \"loopback\" or \"capability\"";
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"services", sizeof("services") - 1U)) {
      if (v->kind != FEMU_JSON_OBJECT) return "services must be an object";
      for (size_t j = 0U; j < v->u.object_val.count; j++) {
        femu_slice_t name = v->u.object_val.members[j].key;
        size_t slot;
        if (femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"auth", sizeof("auth") - 1U)) slot = (size_t)FEMU_APPCHECK_SVC_AUTH;
        else if (femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"firestore", sizeof("firestore") - 1U)) slot = (size_t)FEMU_APPCHECK_SVC_FIRESTORE;
        else if (femu_auth_text_is(name.ptr, name.len, (const uint8_t *)"storage", sizeof("storage") - 1U)) slot = (size_t)FEMU_APPCHECK_SVC_STORAGE;
        else return "services knows auth, firestore and storage";
        if (!femu_appcheck_parse_mode(v->u.object_val.members[j].value, &reg->modes[slot])) {
          return "a service mode is \"off\", \"unenforced\" or \"enforced\"";
        }
      }
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"apps", sizeof("apps") - 1U)) {
      if (v->kind != FEMU_JSON_ARRAY) return "apps must be an array";
      for (size_t j = 0U; j < v->u.array_val.count; j++) {
        const char *refusal = ac_configure_app(reg, &v->u.array_val.items[j]);
        if (refusal != NULL) return refusal;
      }
    } else {
      return "unknown key";
    }
  }
  if (!reg->enabled) {
    for (size_t i = 0U; i < 3U; i++) {
      if (reg->modes[i] != FEMU_APPCHECK_MODE_OFF) {
        return "a service mode other than \"off\" needs enabled: true";
      }
    }
  }
  return NULL;
}

bool femu_appcheck_inspect_config(const femu_json_val_t *section, unsigned targets, bool implicit,
                                  femu_appcheck_config_visitor_t visit, void *context, char *err, size_t err_cap) {
  if (visit == NULL) return ac_fail(err, err_cap, "missing configuration visitor");
  femu_appcheck_t *view = femu_appcheck_create();
  if (view == NULL) return ac_fail(err, err_cap, "out of memory");
  view->reg.metadata_only = true;
  const char *refusal = section == NULL ? NULL : ac_configure_section(&view->reg, section);
  bool ok = false;
  if (refusal != NULL) {
    (void)ac_fail(err, err_cap, refusal);
  } else {
    femu_appcheck_select(view, targets, implicit);
    ok = visit(view, context);
  }
  femu_appcheck_destroy(view);
  return ok;
}

bool femu_appcheck_configure(femu_appcheck_t *ac, femu_slice_t config_json, char *err, size_t err_cap) {
  if (ac == NULL) return ac_fail(err, err_cap, "no App Check state");
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1U << 14U)) return ac_fail(err, err_cap, "out of memory");
  femu_json_val_t doc;
  ac_registry_t fresh;
  ac_registry_init(&fresh);
  const char *refusal = NULL;
  if (femu_json_parse(config_json, &arena, &doc) != FEMU_JSON_OK || doc.kind != FEMU_JSON_OBJECT) {
    refusal = "the configuration must be one JSON object";
  } else {
    const femu_json_val_t *section = femu_json_object_get(&doc, femu_slice_from_cstr("appCheck"));
    if (section == NULL && doc.u.object_val.count > 0U &&
        femu_json_object_get(&doc, femu_slice_from_cstr("schemaVersion")) == NULL) {
      section = &doc; /* The bare section */
    }
    if (section != NULL) refusal = ac_configure_section(&fresh, section);
  }
  femu_arena_destroy(&arena);
  if (refusal != NULL) {
    ac_registry_free(&fresh);
    return ac_fail(err, err_cap, refusal);
  }
  ac_registry_free(&ac->reg);
  ac->reg = fresh;
  femu_appcheck_select(ac, FEMU_APPCHECK_TARGET_ALL, false);
  ac_observations_clear(ac);
  return true;
}

/* --- Observations --- */

static void ac_copy_label(char *dst, size_t cap, femu_slice_t src) {
  size_t n = src.len < cap - 1U ? src.len : cap - 1U;
  for (size_t i = 0U; i < n; i++) {
    uint8_t c = src.ptr[i];
    bool plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                 c == '-' || c == ':';
    dst[i] = plain ? (char)c : '_'; /* A request-chosen label never carries control or markup bytes */
  }
  dst[n] = '\0';
}

static ac_observed_project_t *ac_observed_find(femu_appcheck_t *ac, femu_slice_t project) {
  for (size_t i = 0U; i < ac->observed_count; i++) {
    if (femu_auth_text_is(project.ptr, project.len, (const uint8_t *)ac->observed[i].project, strlen(ac->observed[i].project))) return &ac->observed[i];
  }
  return NULL;
}

/* The ring of one project, created on first use. The table is bounded: when it is full, a project the
 * registry knows displaces the least recently used ring of one it does not, and anything else is dropped. */
static ac_observed_project_t *ac_observed_open(femu_appcheck_t *ac, femu_slice_t project) {
  if (project.len == 0U || project.len > FEMU_APPCHECK_MAX_PROJECT_ID_BYTES || !ac_text_ok(project, project.len)) {
    return NULL;
  }
  ac_observed_project_t *entry = ac_observed_find(ac, project);
  if (entry != NULL) return entry;
  if (ac->observed == NULL) {
    ac->observed = (ac_observed_project_t *)calloc(FEMU_APPCHECK_MAX_OBSERVED_PROJECTS, sizeof(ac_observed_project_t));
    if (ac->observed == NULL) return NULL;
  }
  ac_observation_t *ring =
      (ac_observation_t *)calloc(FEMU_APPCHECK_MAX_OBSERVATIONS_PER_PROJECT, sizeof(ac_observation_t));
  if (ring == NULL) return NULL;
  if (ac->observed_count < FEMU_APPCHECK_MAX_OBSERVED_PROJECTS) {
    entry = &ac->observed[ac->observed_count++];
  } else {
    for (size_t i = 0U; i < ac->observed_count; i++) {
      ac_observed_project_t *candidate = &ac->observed[i];
      if (ac_project_by_id(&ac->reg, femu_slice_from_cstr(candidate->project)) != NULL) continue;
      if (entry == NULL || candidate->touched < entry->touched) entry = candidate;
    }
    if (entry == NULL) {
      free(ring);
      return NULL;
    }
    free(entry->ring);
    free(entry->counters);
  }
  memset(entry, 0, sizeof(*entry));
  memcpy(entry->project, project.ptr, project.len);
  entry->ring = ring;
  return entry;
}

static ac_counter_t *ac_counter_find(ac_observed_project_t *entry, const ac_counter_t *key) {
  for (size_t i = 0U; i < entry->counter_count; i++) {
    ac_counter_t *c = &entry->counters[i];
    if (c->service == key->service && c->category == key->category && c->admitted == key->admitted &&
        c->has_function == key->has_function && strcmp(c->app_id, key->app_id) == 0 &&
        strcmp(c->function, key->function) == 0) {
      return c;
    }
  }
  return NULL;
}

static bool ac_counter_insert(ac_observed_project_t *entry, const ac_counter_t *key) {
  if (entry->counter_count >= FEMU_APPCHECK_MAX_COUNTER_KEYS_PER_PROJECT) return false;
  if (entry->counter_count == entry->counter_cap) {
    size_t cap = entry->counter_cap == 0U ? 8U : entry->counter_cap * 2U;
    ac_counter_t *grown = (ac_counter_t *)realloc(entry->counters, cap * sizeof(ac_counter_t));
    if (grown == NULL) return false;
    entry->counters = grown;
    entry->counter_cap = cap;
  }
  entry->counters[entry->counter_count] = *key;
  entry->counters[entry->counter_count].count = 1U;
  entry->counter_count++;
  return true;
}

static void ac_count(ac_observed_project_t *entry, const ac_observation_t *obs) {
  ac_counter_t key;
  memset(&key, 0, sizeof(key));
  key.service = obs->service;
  key.category = obs->category;
  key.admitted = obs->admitted;
  memcpy(key.app_id, obs->app_id, sizeof(key.app_id));
  if (obs->service == (uint8_t)FEMU_APPCHECK_SVC_FUNCTIONS) {
    key.has_function = true;
    memcpy(key.function, obs->operation, sizeof(key.function));
  }
  ac_counter_t *found = ac_counter_find(entry, &key);
  if (found == NULL && !ac_counter_insert(entry, &key)) {
    /* The label space is full: fold into the key that carries no identity. */
    memset(key.app_id, 0, sizeof(key.app_id));
    memcpy(key.app_id, AC_UNKNOWN_LABEL, sizeof(AC_UNKNOWN_LABEL));
    memset(key.function, 0, sizeof(key.function));
    key.has_function = false;
    found = ac_counter_find(entry, &key);
    // tmt:ignore[comparison-negation] the fold key is tried only once the table is full, so its insertion fails either way
    if (found == NULL) (void)ac_counter_insert(entry, &key);
  }
  if (found != NULL && found->count < UINT64_MAX) found->count++;
}

static void ac_record(femu_appcheck_t *ac,
                      femu_slice_t project,
                      femu_appcheck_service_t service,
                      const char *transport,
                      femu_slice_t operation,
                      femu_appcheck_mode_t mode,
                      femu_appcheck_category_t category,
                      femu_appcheck_failure_t failure,
                      femu_slice_t app_id,
                      bool admitted,
                      femu_i128_t at) {
  ac_observed_project_t *entry = ac_observed_open(ac, project);
  if (entry == NULL) return;
  ac_observation_t obs;
  memset(&obs, 0, sizeof(obs));
  obs.service = (uint8_t)service;
  obs.mode = (uint8_t)mode;
  obs.category = (uint8_t)category;
  obs.failure = (uint8_t)failure;
  obs.admitted = admitted;
  obs.transport = transport;
  ac_copy_label(obs.operation, sizeof(obs.operation), operation);
  if (app_id.len > 0U && app_id.len <= FEMU_APPCHECK_MAX_APP_ID_BYTES) {
    memcpy(obs.app_id, app_id.ptr, app_id.len);
  } else {
    memcpy(obs.app_id, AC_UNKNOWN_LABEL, sizeof(AC_UNKNOWN_LABEL));
  }
  obs.at = at;
  const ac_project_t *known = ac_project_by_id(&ac->reg, project);
  obs.generation = known != NULL ? known->generation : 0U;
  entry->touched = ++ac->next_touch;
  ac_count(entry, &obs);
  size_t cap = FEMU_APPCHECK_MAX_OBSERVATIONS_PER_PROJECT;
  if (entry->count < cap) {
    entry->ring[(entry->head + entry->count) % cap] = obs;
    entry->count++;
  } else {
    entry->ring[entry->head] = obs;
    entry->head = (entry->head + 1U) % cap;
  }
}

static int ac_counter_cmp(const void *a, const void *b) {
  const ac_counter_t *x = (const ac_counter_t *)a;
  const ac_counter_t *y = (const ac_counter_t *)b;
  int c = strcmp(ac_service_label(x->service), ac_service_label(y->service));
  if (c != 0) return c;
  c = strcmp(x->app_id, y->app_id);
  if (c != 0) return c;
  if (x->has_function != y->has_function) return x->has_function ? 1 : -1;
  c = strcmp(x->function, y->function);
  if (c != 0) return c;
  if (x->category != y->category) return x->category < y->category ? -1 : 1;
  // tmt:ignore[comparison-negation] the outcome follows from the mode and the category, and reconfiguring clears the counters, so it never differs alone
  if (x->admitted != y->admitted) return x->admitted ? 1 : -1;
  return 0;
}

static void ac_put_u64(femu_sbuf_t *b, uint64_t v) {
  char text[24];
  snprintf(text, sizeof(text), "%llu", (unsigned long long)v);
  (void)femu_sbuf_puts(b, text);
}

bool femu_appcheck_observations_json(femu_appcheck_t *ac,
                                     femu_slice_t session,
                                     femu_slice_t project_id,
                                     femu_arena_t *arena,
                                     femu_slice_t *out_json) {
  if (ac == NULL) return false;
  const ac_project_t *known = ac_project_by_id(&ac->reg, project_id);
  ac_observed_project_t *entry = ac_observed_find(ac, project_id);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 1024U);
  (void)femu_sbuf_puts(&b, "{\"session\":");
  (void)femu_sbuf_put_json_str(&b, session);
  (void)femu_sbuf_puts(&b, ",\"project\":");
  (void)femu_sbuf_put_json_str(&b, project_id);
  (void)femu_sbuf_puts(&b, ",\"policyGeneration\":");
  ac_put_u64(&b, known != NULL ? known->generation : 0U);
  (void)femu_sbuf_puts(&b, ",\"counters\":[");
  if (entry != NULL && entry->counter_count > 0U) {
    qsort(entry->counters, entry->counter_count, sizeof(ac_counter_t), ac_counter_cmp);
    for (size_t i = 0U; i < entry->counter_count; i++) {
      const ac_counter_t *c = &entry->counters[i];
      if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_puts(&b, "{\"service\":\"");
      (void)femu_sbuf_puts(&b, ac_service_label(c->service));
      (void)femu_sbuf_puts(&b, "\",\"appId\":");
      (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(c->app_id));
      (void)femu_sbuf_puts(&b, ",\"function\":");
      if (c->has_function) (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(c->function));
      else (void)femu_sbuf_puts(&b, "null");
      (void)femu_sbuf_puts(&b, ",\"category\":\"");
      (void)femu_sbuf_puts(&b, ac_category_label(c->category));
      (void)femu_sbuf_puts(&b, c->admitted ? "\",\"outcome\":\"admitted\",\"count\":" : "\",\"outcome\":\"denied\",\"count\":");
      ac_put_u64(&b, c->count);
      (void)femu_sbuf_put_byte(&b, '}');
    }
  }
  (void)femu_sbuf_puts(&b, "],\"observations\":[");
  for (size_t i = 0U; entry != NULL && i < entry->count; i++) {
    const ac_observation_t *o = &entry->ring[(entry->head + i) % FEMU_APPCHECK_MAX_OBSERVATIONS_PER_PROJECT];
    char at[FEMU_RFC3339_MAX_BYTES];
    (void)femu_format_rfc3339(o->at, false, at, NULL);
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_puts(&b, "{\"service\":\"");
    (void)femu_sbuf_puts(&b, ac_service_label(o->service));
    (void)femu_sbuf_puts(&b, "\",\"transport\":\"");
    (void)femu_sbuf_puts(&b, o->transport != NULL ? o->transport : "http");
    (void)femu_sbuf_puts(&b, "\",\"operation\":");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(o->operation));
    (void)femu_sbuf_puts(&b, ",\"mode\":\"");
    (void)femu_sbuf_puts(&b, ac_mode_label(o->mode));
    (void)femu_sbuf_puts(&b, "\",\"category\":\"");
    (void)femu_sbuf_puts(&b, ac_category_label(o->category));
    (void)femu_sbuf_puts(&b, "\",\"reason\":");
    if (o->failure != (uint8_t)FEMU_APPCHECK_FAIL_NONE) {
      (void)femu_sbuf_put_byte(&b, '"');
      (void)femu_sbuf_puts(&b, femu_appcheck_failure_code((femu_appcheck_failure_t)o->failure));
      (void)femu_sbuf_put_byte(&b, '"');
    } else {
      (void)femu_sbuf_puts(&b, "null");
    }
    (void)femu_sbuf_puts(&b, ",\"appId\":");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(o->app_id));
    (void)femu_sbuf_puts(&b, ",\"at\":\"");
    (void)femu_sbuf_puts(&b, at);
    (void)femu_sbuf_puts(&b, "\",\"policyGeneration\":");
    ac_put_u64(&b, o->generation);
    (void)femu_sbuf_puts(&b, o->admitted ? ",\"admitted\":true}" : ",\"admitted\":false}");
  }
  (void)femu_sbuf_puts(&b, "]}");
  return femu_sbuf_finish_arena(&b, out_json);
}

/* --- Signing --- */

static bool ac_key_cancelled(const void *ctx) {
  const femu_appcheck_t *ac = ctx;
  return atomic_load_explicit(&ac->cancel_key, memory_order_relaxed);
}

static bool ac_generate_key(femu_appcheck_t *ac) {
  if (!femu_rsa2048_generate_cancellable(&ac->key, ac_key_cancelled, ac)) {
    atomic_store_explicit(&ac->key_state, AC_KEY_FAILED, memory_order_release);
    return false;
  }
  femu_rsa2048_public_modulus(&ac->key, ac->modulus);
  uint8_t digest[AC_DIGEST_BYTES];
  femu_sha256(femu_slice_from_bytes(ac->modulus, sizeof(ac->modulus)), digest);
  memcpy(ac->kid, "fireemu-app-check-", 18U);
  ac_hex(digest, 8U, ac->kid + 18U);
  atomic_store_explicit(&ac->key_state, AC_KEY_READY, memory_order_release);
  return true;
}

static void *ac_prewarm_key(void *ctx) {
  (void)ac_generate_key(ctx);
  return NULL;
}

bool femu_appcheck_prewarm(femu_appcheck_t *ac) {
  ac_key_state_t state = ac_key_state(ac);
  if (state != AC_KEY_EMPTY) return state != AC_KEY_FAILED;
#ifndef _WIN32
  /* Inherit a mask that leaves daemon shutdown signals on the reactor. */
  sigset_t shutdown_signals, previous_mask;
  (void)sigemptyset(&shutdown_signals);
  (void)sigaddset(&shutdown_signals, SIGINT);
  (void)sigaddset(&shutdown_signals, SIGTERM);
  if (pthread_sigmask(SIG_BLOCK, &shutdown_signals, &previous_mask) != 0) return false;
#endif
  atomic_store_explicit(&ac->key_state, AC_KEY_PREPARING, memory_order_relaxed);
  int started = pthread_create(&ac->key_worker, NULL, ac_prewarm_key, ac);
#ifndef _WIN32
  if (pthread_sigmask(SIG_SETMASK, &previous_mask, NULL) != 0) abort();
#endif
  if (started != 0) {
    atomic_store_explicit(&ac->key_state, AC_KEY_FAILED, memory_order_release);
    return false;
  }
  ac->key_worker_joinable = true;
  return true;
}

static bool ac_ensure_key(femu_appcheck_t *ac) {
  ac_join_key_worker(ac);
  ac_key_state_t state = ac_key_state(ac);
  return state == AC_KEY_EMPTY ? ac_generate_key(ac) : state == AC_KEY_READY;
}

const char *femu_appcheck_key_id(femu_appcheck_t *ac) {
  return ac != NULL && ac_ensure_key(ac) ? ac->kid : NULL;
}

bool femu_appcheck_sign_payload(femu_appcheck_t *ac,
                                femu_slice_t payload_json,
                                femu_arena_t *arena,
                                femu_slice_t *out_token) {
  if (ac == NULL || !ac_ensure_key(ac)) return false;
  char header[96];
  int hn = snprintf(header, sizeof(header), "{\"alg\":\"RS256\",\"kid\":\"%s\",\"typ\":\"JWT\"}", ac->kid);
  if (hn <= 0 || (size_t)hn >= sizeof(header)) return false;
  femu_slice_t h64, p64, s64;
  if (femu_base64url_encode(femu_slice_from_bytes((const uint8_t *)header, (size_t)hn), arena, &h64) != FEMU_CRYPTO_OK ||
      femu_base64url_encode(payload_json, arena, &p64) != FEMU_CRYPTO_OK) {
    return false;
  }
  size_t signed_len = h64.len + 1U + p64.len;
  size_t cap = signed_len + 1U + 344U + 1U; /* 256 bytes are 342 unpadded characters */
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, cap);
  if (buf == NULL) return false;
  memcpy(buf, h64.ptr, h64.len);
  buf[h64.len] = '.';
  memcpy(buf + h64.len + 1U, p64.ptr, p64.len);
  uint8_t sig[FEMU_RSA2048_BYTES];
  if (!femu_rsa2048_sign_pkcs1_sha256(&ac->key, femu_slice_from_bytes(buf, signed_len), sig) ||
      femu_base64url_encode(femu_slice_from_bytes(sig, sizeof(sig)), arena, &s64) != FEMU_CRYPTO_OK ||
      s64.len > 344U) {
    return false;
  }
  buf[signed_len] = '.';
  memcpy(buf + signed_len + 1U, s64.ptr, s64.len);
  *out_token = femu_slice_from_bytes(buf, signed_len + 1U + s64.len);
  return true;
}

/* Issues the session token of one app: the reference's seven claims in canonical (sorted) order. */
static bool ac_issue(femu_appcheck_t *ac,
                     ac_project_t *project,
                     const ac_app_t *app,
                     int64_t iat,
                     int64_t exp,
                     femu_arena_t *arena,
                     femu_slice_t *out_token) {
  char epoch[2U * AC_EPOCH_BYTES + 1U];
  ac_hex(project->epoch, AC_EPOCH_BYTES, epoch);
  uint64_t counter = project->jti_counter + 1U;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  char text[160];
  (void)femu_sbuf_puts(&b, "{\"aud\":[\"projects/");
  (void)femu_sbuf_puts(&b, project->number);
  (void)femu_sbuf_puts(&b, "\",");
  {
    /* Project and app IDs are validated text; the JSON writer still escapes them. */
    femu_sbuf_t aud;
    femu_sbuf_init(&aud, arena, 96U);
    (void)femu_sbuf_puts(&aud, "projects/");
    (void)femu_sbuf_puts(&aud, project->id);
    if (aud.oom) {
      femu_sbuf_free(&aud);
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_bytes(aud.buf, aud.len));
    femu_sbuf_free(&aud);
  }
  snprintf(text, sizeof(text), "],\"exp\":%lld,\"fireemu_epoch\":\"%s\",\"iat\":%lld,\"iss\":\"" AC_ISSUER_PREFIX "%s\",",
           (long long)exp, epoch, (long long)iat, project->number);
  (void)femu_sbuf_puts(&b, text);
  snprintf(text, sizeof(text), "\"jti\":\"%s-%llu\",\"sub\":", epoch, (unsigned long long)counter);
  (void)femu_sbuf_puts(&b, text);
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len));
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t payload;
  if (!femu_sbuf_finish_arena(&b, &payload)) return false;
  if (!femu_appcheck_sign_payload(ac, payload, arena, out_token)) return false;
  project->jti_counter = counter;
  return true;
}

bool femu_appcheck_mint_test_token(femu_appcheck_t *ac,
                                   femu_slice_t project_id,
                                   femu_slice_t app_id,
                                   int64_t iat_seconds,
                                   int64_t exp_seconds,
                                   femu_arena_t *arena,
                                   femu_slice_t *out_token) {
  if (ac == NULL) return false;
  ac_project_t *project = ac_project_by_id(&ac->reg, project_id);
  ac_app_t *app = project != NULL ? ac_find_app(&ac->reg, project, app_id) : NULL;
  if (app == NULL) {
    char number[24];
    femu_slice_t number_slice;
    if (project != NULL) {
      number_slice = femu_slice_from_cstr(project->number);
    } else {
      /* A project the configuration does not name gets a synthetic number of its own. */
      uint8_t digest[AC_DIGEST_BYTES];
      femu_sha256(project_id, digest);
      uint64_t v = 0U;
      for (size_t i = 0U; i < 8U; i++) v = (v << 8U) | digest[i];
      snprintf(number, sizeof(number), "%llu", (unsigned long long)(v == 0U ? 1U : v));
      number_slice = femu_slice_from_cstr(number);
    }
    if (ac_register_app(&ac->reg, project_id, number_slice, app_id, true, NULL, 0U, AC_FROM_TEST_MINT, &app) != NULL) return false;
    project = &ac->reg.projects[app->project];
  }
  return ac_issue(ac, project, app, iat_seconds, exp_seconds, arena, out_token);
}

/* --- Verification --- */

static const femu_json_val_t *ac_member(const femu_json_val_t *obj, const char *key, femu_json_kind_t kind) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  return v != NULL && v->kind == kind ? v : NULL;
}

static bool ac_array_has_string(const femu_json_val_t *array, const char *prefix, const char *suffix) {
  size_t pn = strlen(prefix);
  size_t sn = strlen(suffix);
  for (size_t i = 0U; i < array->u.array_val.count; i++) {
    const femu_json_val_t *item = &array->u.array_val.items[i];
    if (item->kind != FEMU_JSON_STRING || item->u.str_val.len != pn + sn) continue;
    if (memcmp(item->u.str_val.ptr, prefix, pn) == 0 && memcmp(item->u.str_val.ptr + pn, suffix, sn) == 0) return true;
  }
  return false;
}

/* The one verifier. `allow_future_iat` is the Admin SDK policy (reference `AdminPolicy::OWNER_RULINGS`, `D3`): a
 * token issued after the clock verifies, as production does not compare `iat` with the clock. */
static femu_appcheck_failure_t ac_verify_token_with(femu_appcheck_t *ac,
                                                    femu_slice_t token,
                                                    femu_slice_t project_id,
                                                    femu_i128_t now,
                                                    bool allow_future_iat,
                                                    femu_arena_t *arena,
                                                    femu_slice_t *out_app_id,
                                                    femu_slice_t *out_claims_json) {
  if (ac == NULL || token.len == 0U || token.len > FEMU_APPCHECK_MAX_TOKEN_BYTES) return FEMU_APPCHECK_FAIL_MALFORMED;
  /* Framing: exactly three non-empty segments. */
  size_t dots[2];
  size_t dot_count = 0U;
  for (size_t i = 0U; i < token.len; i++) {
    if (token.ptr[i] != '.') continue;
    if (dot_count == 2U) return FEMU_APPCHECK_FAIL_MALFORMED;
    dots[dot_count++] = i;
  }
  if (dot_count != 2U) return FEMU_APPCHECK_FAIL_MALFORMED;
  femu_slice_t h64 = femu_slice_from_bytes(token.ptr, dots[0]);
  femu_slice_t p64 = femu_slice_from_bytes(token.ptr + dots[0] + 1U, dots[1] - dots[0] - 1U);
  femu_slice_t s64 = ac_tail(token, dots[1] + 1U);
  if (h64.len == 0U || p64.len == 0U || s64.len == 0U) return FEMU_APPCHECK_FAIL_MALFORMED;

  /* Header: the algorithm is fixed before any key is touched, so neither `none` nor a symmetric
   * algorithm keyed with the public key can be selected by the token. */
  femu_slice_t header_raw;
  femu_json_val_t header;
  if (femu_base64url_decode(h64, arena, &header_raw) != FEMU_CRYPTO_OK ||
      femu_json_parse(header_raw, arena, &header) != FEMU_JSON_OK || header.kind != FEMU_JSON_OBJECT) {
    return FEMU_APPCHECK_FAIL_MALFORMED;
  }
  const femu_json_val_t *alg = ac_member(&header, "alg", FEMU_JSON_STRING);
  if (alg == NULL) return FEMU_APPCHECK_FAIL_MALFORMED;
  if (!femu_auth_text_is(alg->u.str_val.ptr, alg->u.str_val.len, (const uint8_t *)"RS256", sizeof("RS256") - 1U)) return FEMU_APPCHECK_FAIL_UNSUPPORTED_ALGORITHM;
  const femu_json_val_t *typ = ac_member(&header, "typ", FEMU_JSON_STRING);
  if (typ == NULL || !femu_auth_text_is(typ->u.str_val.ptr, typ->u.str_val.len, (const uint8_t *)"JWT", sizeof("JWT") - 1U)) return FEMU_APPCHECK_FAIL_UNSUPPORTED_ALGORITHM;
  if (!ac_ensure_key(ac)) return FEMU_APPCHECK_FAIL_UNKNOWN_KEY_ID;
  const femu_json_val_t *kid = ac_member(&header, "kid", FEMU_JSON_STRING);
  if (kid == NULL || !femu_auth_text_is(kid->u.str_val.ptr, kid->u.str_val.len, (const uint8_t *)ac->kid, strlen(ac->kid))) return FEMU_APPCHECK_FAIL_UNKNOWN_KEY_ID;

  /* Signature, over the bytes as presented. No claim is read before it holds. */
  femu_slice_t sig;
  if (femu_base64url_decode(s64, arena, &sig) != FEMU_CRYPTO_OK || sig.len != FEMU_RSA2048_BYTES ||
      !femu_rsa2048_verify_pkcs1_sha256(ac->modulus, femu_slice_from_bytes(token.ptr, dots[1]), sig)) {
    return FEMU_APPCHECK_FAIL_BAD_SIGNATURE;
  }

  femu_slice_t payload_raw;
  femu_json_val_t claims;
  if (femu_base64url_decode(p64, arena, &payload_raw) != FEMU_CRYPTO_OK ||
      femu_json_parse(payload_raw, arena, &claims) != FEMU_JSON_OK || claims.kind != FEMU_JSON_OBJECT) {
    return FEMU_APPCHECK_FAIL_MALFORMED;
  }
  const femu_json_val_t *iat = ac_member(&claims, "iat", FEMU_JSON_INT64);
  const femu_json_val_t *exp = ac_member(&claims, "exp", FEMU_JSON_INT64);
  if (iat == NULL || exp == NULL || exp->u.int64_val <= iat->u.int64_val) return FEMU_APPCHECK_FAIL_MALFORMED;
  int64_t now_seconds;
  uint32_t now_nanos;
  ac_split_instant(now, &now_seconds, &now_nanos);
  if (!allow_future_iat && now_seconds < iat->u.int64_val) return FEMU_APPCHECK_FAIL_NOT_YET_VALID;
  if (now_seconds >= exp->u.int64_val) return FEMU_APPCHECK_FAIL_EXPIRED;

  const ac_project_t *project = ac_project_by_id(&ac->reg, project_id);
  if (project == NULL) return FEMU_APPCHECK_FAIL_WRONG_PROJECT;
  const femu_json_val_t *iss = ac_member(&claims, "iss", FEMU_JSON_STRING);
  if (iss == NULL || !femu_svc_prefix(iss->u.str_val.ptr, iss->u.str_val.len, (const uint8_t *)AC_ISSUER_PREFIX, strlen(AC_ISSUER_PREFIX))) return FEMU_APPCHECK_FAIL_WRONG_ISSUER;
  femu_slice_t issuer_number = ac_tail(iss->u.str_val, sizeof(AC_ISSUER_PREFIX) - 1U);
  if (!femu_auth_text_is(issuer_number.ptr, issuer_number.len, (const uint8_t *)project->number, strlen(project->number))) {
    return ac_project_by_number(&ac->reg, issuer_number) != NULL ? FEMU_APPCHECK_FAIL_WRONG_PROJECT
                                                                : FEMU_APPCHECK_FAIL_WRONG_ISSUER;
  }
  const femu_json_val_t *aud = ac_member(&claims, "aud", FEMU_JSON_ARRAY);
  if (aud == NULL) return FEMU_APPCHECK_FAIL_MALFORMED;
  if (!ac_array_has_string(aud, "projects/", project->number) || !ac_array_has_string(aud, "projects/", project->id)) {
    return FEMU_APPCHECK_FAIL_WRONG_AUDIENCE;
  }
  const femu_json_val_t *sub = ac_member(&claims, "sub", FEMU_JSON_STRING);
  if (sub == NULL || sub->u.str_val.len == 0U) return FEMU_APPCHECK_FAIL_MALFORMED;
  const ac_app_t *app = ac_find_app(&ac->reg, project, sub->u.str_val);
  if (app == NULL) {
    return ac_app_known_anywhere(&ac->reg, sub->u.str_val) ? FEMU_APPCHECK_FAIL_WRONG_PROJECT
                                                           : FEMU_APPCHECK_FAIL_UNKNOWN_APP;
  }
  if (!app->enabled) return FEMU_APPCHECK_FAIL_APP_DISABLED;
  char epoch[2U * AC_EPOCH_BYTES + 1U];
  ac_hex(project->epoch, AC_EPOCH_BYTES, epoch);
  const femu_json_val_t *claimed_epoch = ac_member(&claims, "fireemu_epoch", FEMU_JSON_STRING);
  if (claimed_epoch == NULL || !femu_ct_slice_eq(claimed_epoch->u.str_val, femu_slice_from_cstr(epoch))) {
    return FEMU_APPCHECK_FAIL_WRONG_EPOCH;
  }
  const femu_json_val_t *jti = ac_member(&claims, "jti", FEMU_JSON_STRING);
  if (jti == NULL || jti->u.str_val.len == 0U) return FEMU_APPCHECK_FAIL_MALFORMED;
  if (out_app_id != NULL) *out_app_id = femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len);
  if (out_claims_json != NULL) *out_claims_json = payload_raw;
  return FEMU_APPCHECK_FAIL_NONE;
}

femu_appcheck_failure_t femu_appcheck_verify_token(femu_appcheck_t *ac,
                                                   femu_slice_t token,
                                                   femu_slice_t project_id,
                                                   femu_i128_t now,
                                                   femu_arena_t *arena,
                                                   femu_slice_t *out_app_id,
                                                   femu_slice_t *out_claims_json) {
  return ac_verify_token_with(ac, token, project_id, now, false, arena, out_app_id, out_claims_json);
}

/* --- Admin SDK verification (reference `fireemu-core-app-check/src/admin.rs` and
 * `fireemu-adapter-functions/src/admin_app_check.rs`) --- */

const char *femu_appcheck_admin_rejection(femu_appcheck_failure_t failure) {
  switch (failure) {
    case FEMU_APPCHECK_FAIL_NONE:
      return NULL;
    case FEMU_APPCHECK_FAIL_UNKNOWN_KEY_ID:
    case FEMU_APPCHECK_FAIL_WRONG_EPOCH:
      return "no-matching-kid";
    case FEMU_APPCHECK_FAIL_BAD_SIGNATURE:
      return "invalid-signature";
    case FEMU_APPCHECK_FAIL_EXPIRED:
      return "token-expired";
    case FEMU_APPCHECK_FAIL_NOT_YET_VALID:
      return "not-yet-valid";
    case FEMU_APPCHECK_FAIL_WRONG_ISSUER:
    case FEMU_APPCHECK_FAIL_WRONG_AUDIENCE:
    case FEMU_APPCHECK_FAIL_WRONG_PROJECT:
      return "claims";
    case FEMU_APPCHECK_FAIL_UNKNOWN_APP:
    case FEMU_APPCHECK_FAIL_APP_DISABLED:
      return "unknown-app";
    case FEMU_APPCHECK_FAIL_MALFORMED:
    case FEMU_APPCHECK_FAIL_UNSUPPORTED_ALGORITHM:
    default:
      return "malformed";
  }
}

const char *femu_appcheck_verify_for_admin(femu_appcheck_t *ac,
                                           femu_slice_t runner_project,
                                           femu_slice_t project_id,
                                           femu_slice_t token,
                                           femu_i128_t now,
                                           femu_arena_t *arena) {
  if (ac == NULL || !femu_appcheck_is_served(ac)) return FEMU_APPCHECK_ADMIN_UNAVAILABLE;
  /* The runner belongs to one project: another one is a key this daemon does not hold, and its state is not read. */
  if (!femu_slice_eq(project_id, runner_project)) return "no-matching-kid";
  femu_slice_t app_id = femu_slice_from_cstr("");
  femu_appcheck_failure_t failure = ac_verify_token_with(ac, token, project_id, now, true, arena, &app_id, NULL);
  bool accepted = failure == FEMU_APPCHECK_FAIL_NONE;
  ac_record(ac, project_id, FEMU_APPCHECK_SVC_FUNCTIONS, "http", femu_slice_from_cstr("verifyToken"),
            FEMU_APPCHECK_MODE_UNENFORCED, accepted ? FEMU_APPCHECK_CRED_VALID : FEMU_APPCHECK_CRED_INVALID, failure,
            app_id, accepted, now);
  return femu_appcheck_admin_rejection(failure);
}

static const femu_json_val_t *ac_frame_string(const femu_json_val_t *frame, const char *name) {
  const femu_json_val_t *v = femu_json_object_get(frame, femu_slice_from_cstr(name));
  return v != NULL && v->kind == FEMU_JSON_STRING ? v : NULL;
}

bool femu_appcheck_answer_admin_frame(femu_appcheck_t *ac,
                                      femu_slice_t runner_project,
                                      const femu_json_val_t *frame,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_reply) {
  if (frame == NULL || frame->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *id = ac_frame_string(frame, "requestId");
  if (id == NULL || id->u.str_val.len == 0U || id->u.str_val.len > FEMU_APPCHECK_ADMIN_MAX_REQUEST_ID_BYTES) {
    return false; /* Nothing to answer: the runner's own deadline fails the call */
  }
  const femu_json_val_t *project = ac_frame_string(frame, "projectId");
  const femu_json_val_t *token = ac_frame_string(frame, "token");
  const char *reason;
  if (project == NULL || project->u.str_val.len == 0U ||
      project->u.str_val.len > FEMU_APPCHECK_ADMIN_MAX_PROJECT_ID_BYTES || token == NULL ||
      token->u.str_val.len > FEMU_APPCHECK_MAX_TOKEN_BYTES) {
    reason = "malformed";
  } else {
    reason = femu_appcheck_verify_for_admin(ac, runner_project, project->u.str_val, token->u.str_val, now, arena);
  }
  /* The members in key order, as the JSON writer keeps an object: `ok`, `reason`, `requestId`, `type`. */
  femu_json_val_t values[4];
  femu_json_member_t members[4];
  size_t n = 0U;
  values[0].kind = FEMU_JSON_BOOL;
  values[0].u.bool_val = reason == NULL;
  members[n].key = femu_slice_from_cstr("ok");
  members[n].value = &values[0];
  n++;
  if (reason != NULL) {
    values[1].kind = FEMU_JSON_STRING;
    values[1].u.str_val = femu_slice_from_cstr(reason);
    members[n].key = femu_slice_from_cstr("reason");
    members[n].value = &values[1];
    n++;
  }
  members[n].key = femu_slice_from_cstr("requestId");
  members[n].value = id;
  n++;
  values[3].kind = FEMU_JSON_STRING;
  values[3].u.str_val = femu_slice_from_cstr("appCheck:verdict");
  members[n].key = femu_slice_from_cstr("type");
  members[n].value = &values[3];
  n++;
  femu_json_val_t reply;
  memset(&reply, 0, sizeof(reply));
  reply.kind = FEMU_JSON_OBJECT;
  reply.u.object_val.members = members;
  reply.u.object_val.count = n;
  return femu_json_write(&reply, arena, out_reply) == FEMU_JSON_OK;
}

/* --- Admission --- */


void femu_appcheck_admit(femu_appcheck_t *ac,
                         femu_appcheck_service_t service,
                         femu_slice_t project_id,
                         const char *transport,
                         femu_slice_t operation,
                         femu_appcheck_bypass_t bypass,
                         const femu_slice_t *header_values,
                         size_t header_value_count,
                         femu_i128_t now,
                         femu_arena_t *arena,
                         femu_appcheck_decision_t *out_decision) {
  femu_appcheck_decision_t d;
  memset(&d, 0, sizeof(d));
  d.allowed = true;
  d.category = FEMU_APPCHECK_CRED_MISSING;
  d.app_id = femu_slice_from_cstr("");
  d.token = d.app_id;
  d.claims_json = d.app_id;
  d.mode = femu_appcheck_service_mode(ac, service);
  if (ac == NULL || d.mode == FEMU_APPCHECK_MODE_OFF) {
    *out_decision = d;
    return;
  }
  if (bypass != FEMU_APPCHECK_BYPASS_NONE) {
    d.category = FEMU_APPCHECK_CRED_BYPASS; /* The presented value is not even parsed */
  } else if (header_value_count == 0U) {
    d.category = FEMU_APPCHECK_CRED_MISSING;
  } else if (header_value_count != 1U || !femu_appcheck_header_value_ok(header_values[0].ptr, header_values[0].len, FEMU_APPCHECK_MAX_TOKEN_BYTES)) {
    d.category = FEMU_APPCHECK_CRED_INVALID;
    d.failure = FEMU_APPCHECK_FAIL_MALFORMED;
  } else {
    femu_slice_t app_id = femu_slice_from_cstr("");
    femu_slice_t claims = app_id;
    d.failure = femu_appcheck_verify_token(ac, header_values[0], project_id, now, arena, &app_id, &claims);
    if (d.failure == FEMU_APPCHECK_FAIL_NONE) {
      d.category = FEMU_APPCHECK_CRED_VALID;
      d.has_identity = true;
      d.app_id = app_id;
      d.token = header_values[0];
      d.claims_json = claims;
    } else {
      d.category = FEMU_APPCHECK_CRED_INVALID;
    }
  }
  if (d.mode == FEMU_APPCHECK_MODE_ENFORCED) {
    if (d.category == FEMU_APPCHECK_CRED_MISSING) {
      d.allowed = false;
      d.public_reason = "APP_CHECK_REQUIRED";
    } else if (d.category == FEMU_APPCHECK_CRED_INVALID) {
      d.allowed = false;
      d.public_reason = "APP_CHECK_INVALID";
    }
  }
  ac_record(ac, project_id, service, transport, operation, d.mode, d.category, d.failure, d.app_id, d.allowed, now);
  *out_decision = d;
}

void femu_appcheck_admit_http1(femu_appcheck_t *ac,
                               femu_appcheck_service_t service,
                               femu_slice_t project_id,
                               femu_slice_t operation,
                               femu_appcheck_bypass_t bypass,
                               const femu_http1_req_t *req,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               femu_appcheck_decision_t *out_decision) {
  femu_slice_t values[AC_MAX_HEADER_VALUES];
  size_t count = 0U;
  if (ac != NULL && femu_appcheck_service_mode(ac, service) != FEMU_APPCHECK_MODE_OFF) {
    for (size_t i = 0U; i < req->header_count; i++) {
      if (!femu_svc_ieq(req->headers[i].name.ptr, req->headers[i].name.len, (const uint8_t *)AC_HEADER_NAME, strlen(AC_HEADER_NAME))) continue;
      if (count < AC_MAX_HEADER_VALUES) values[count] = req->headers[i].value;
      if (count < AC_MAX_HEADER_VALUES) count++;
    }
  }
  femu_appcheck_admit(ac, service, project_id, "http", operation, bypass, values, count, now, arena, out_decision);
}

/* --- Denial shapes and product gates --- */

static bool ac_required(const femu_appcheck_decision_t *d) {
  return d->category == FEMU_APPCHECK_CRED_MISSING;
}

static bool ac_deny_http(const femu_appcheck_decision_t *d,
                         const char *required_message,
                         int shape, /* 0 Firestore, 1 Identity Toolkit, 2 Storage (Firebase), 3 Storage (JSON API) */
                         femu_arena_t *arena,
                         uint16_t *out_status,
                         const char **out_reason,
                         const char **out_content_type,
                         femu_slice_t *out_body) {
  const char *message = ac_required(d) ? required_message : "App Check token is invalid.";
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 384U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":403,\"message\":\"");
  (void)femu_sbuf_puts(&b, message);
  (void)femu_sbuf_put_byte(&b, '"');
  if (shape != 3) (void)femu_sbuf_puts(&b, ",\"status\":\"PERMISSION_DENIED\"");
  if (shape != 0) {
    (void)femu_sbuf_puts(&b, ",\"reason\":\"");
    (void)femu_sbuf_puts(&b, d->public_reason);
    (void)femu_sbuf_put_byte(&b, '"');
  }
  if (shape == 1 || shape == 3) {
    (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":\"");
    (void)femu_sbuf_puts(&b, message);
    (void)femu_sbuf_puts(&b, "\",\"domain\":\"global\",\"reason\":\"forbidden\"}]");
  }
  (void)femu_sbuf_puts(&b, "}}");
  *out_status = 403U;
  *out_reason = "Forbidden";
  *out_content_type = "application/json";
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\"}}");
  }
  return false;
}

static femu_slice_t ac_firestore_rest_operation(femu_slice_t method, femu_slice_t custom_method) {
  if (custom_method.len > 0U) return custom_method;
  if (femu_slice_eq(method, femu_slice_from_cstr("GET"))) return femu_slice_from_cstr("get");
  if (femu_slice_eq(method, femu_slice_from_cstr("POST"))) return femu_slice_from_cstr("create");
  if (femu_slice_eq(method, femu_slice_from_cstr("PATCH"))) return femu_slice_from_cstr("patch");
  if (femu_slice_eq(method, femu_slice_from_cstr("DELETE"))) return femu_slice_from_cstr("delete");
  return femu_slice_from_cstr("request");
}

bool femu_appcheck_gate_firestore_http1(femu_appcheck_t *ac,
                                        const femu_http1_req_t *req,
                                        femu_slice_t project_id,
                                        femu_slice_t custom_method,
                                        bool owner,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body) {
  if (femu_appcheck_service_mode(ac, FEMU_APPCHECK_SVC_FIRESTORE) == FEMU_APPCHECK_MODE_OFF) return true;
  femu_appcheck_decision_t d;
  femu_appcheck_admit_http1(ac, FEMU_APPCHECK_SVC_FIRESTORE, project_id,
                            ac_firestore_rest_operation(req->method, custom_method),
                            owner ? FEMU_APPCHECK_BYPASS_FIRESTORE_OWNER : FEMU_APPCHECK_BYPASS_NONE, req, now, arena, &d);
  if (d.allowed) return true;
  return ac_deny_http(&d, "App Check token is required by this project's Cloud Firestore enforcement.", 0, arena,
                      out_status, out_reason, out_content_type, out_body);
}

bool femu_appcheck_gate_firestore_grpc_with_reason(femu_appcheck_t *ac,
                                       femu_slice_t project_id,
                                       bool owner,
                                       const char *operation,
                                       const femu_slice_t *header_values,
                                       size_t header_value_count,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg,
                                       const char **out_public_reason) {
  *out_public_reason = NULL;
  if (femu_appcheck_service_mode(ac, FEMU_APPCHECK_SVC_FIRESTORE) == FEMU_APPCHECK_MODE_OFF) return true;
  femu_appcheck_decision_t d;
  femu_appcheck_admit(ac, FEMU_APPCHECK_SVC_FIRESTORE, project_id, "grpc", femu_slice_from_cstr(operation),
                      owner ? FEMU_APPCHECK_BYPASS_FIRESTORE_OWNER : FEMU_APPCHECK_BYPASS_NONE, header_values,
                      header_values != NULL ? header_value_count : 0U, now, arena, &d);
  if (d.allowed) return true;
  *out_public_reason = d.public_reason;
  *out_grpc_status = 7U; /* PERMISSION_DENIED */
  *out_grpc_msg = ac_required(&d) ? "App Check token is required by this project's Cloud Firestore enforcement."
                                  : "App Check token is invalid.";
  return false;
}

bool femu_appcheck_gate_firestore_grpc(femu_appcheck_t *ac,
                                       femu_slice_t project_id,
                                       bool owner,
                                       const char *operation,
                                       const femu_slice_t *header_values,
                                       size_t header_value_count,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg) {
  const char *public_reason;
  return femu_appcheck_gate_firestore_grpc_with_reason(ac, project_id, owner, operation, header_values,
      header_value_count, now, arena, out_grpc_status, out_grpc_msg, &public_reason);
}

bool femu_appcheck_gate_auth_http1(femu_appcheck_t *ac,
                                   const femu_http1_req_t *req,
                                   const femu_rest_path_t *path,
                                   femu_slice_t default_project_id,
                                   bool admin_bypass,
                                   femu_i128_t now,
                                   femu_arena_t *arena,
                                   uint16_t *out_status,
                                   const char **out_reason,
                                   const char **out_content_type,
                                   femu_slice_t *out_body) {
  if (femu_appcheck_service_mode(ac, FEMU_APPCHECK_SVC_AUTH) == FEMU_APPCHECK_MODE_OFF) return true;
  const femu_slice_t *seg = path->segments;
  size_t n = path->segment_count;
  femu_slice_t project = default_project_id;
  femu_appcheck_bypass_t bypass = FEMU_APPCHECK_BYPASS_NONE;
  if (n >= 5U && femu_auth_text_is(seg[0].ptr, seg[0].len, (const uint8_t *)"emulator", sizeof("emulator") - 1U) && femu_auth_text_is(seg[1].ptr, seg[1].len, (const uint8_t *)"v1", sizeof("v1") - 1U) && femu_auth_text_is(seg[2].ptr, seg[2].len, (const uint8_t *)"projects", sizeof("projects") - 1U)) {
    /* Emulator inspection routes: a bypass only for the caller that presented the privileged credential. */
    project = seg[3];
    if (admin_bypass) bypass = FEMU_APPCHECK_BYPASS_CONTROL_API;
  } else {
    if (n > 0U && (femu_auth_text_is(seg[0].ptr, seg[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) || femu_auth_text_is(seg[0].ptr, seg[0].len, (const uint8_t *)"securetoken.googleapis.com", sizeof("securetoken.googleapis.com") - 1U))) {
      seg++;
      n--;
    }
    bool versioned = n >= 2U && (femu_auth_text_is(seg[0].ptr, seg[0].len, (const uint8_t *)"v1", sizeof("v1") - 1U) || femu_auth_text_is(seg[0].ptr, seg[0].len, (const uint8_t *)"v2", sizeof("v2") - 1U));
    if (versioned && femu_auth_text_is(seg[1].ptr, seg[1].len, (const uint8_t *)"projects", sizeof("projects") - 1U) && n >= 3U &&
        ((n >= 4U && femu_auth_text_is(seg[3].ptr, seg[3].len, (const uint8_t *)"accounts", sizeof("accounts") - 1U)) || femu_auth_text_is(path->custom_method.ptr, path->custom_method.len, (const uint8_t *)"queryAccounts", sizeof("queryAccounts") - 1U))) {
      /* Admin SDK routes: a bypass only once the owner credential was presented. */
      project = seg[2];
      if (admin_bypass) bypass = FEMU_APPCHECK_BYPASS_IDENTITY_TOOLKIT_ADMIN;
    } else if (!(versioned && (femu_auth_text_is(seg[1].ptr, seg[1].len, (const uint8_t *)"accounts", sizeof("accounts") - 1U) || femu_auth_text_is(seg[1].ptr, seg[1].len, (const uint8_t *)"token", sizeof("token") - 1U)))) {
      return true; /* Not an Auth route */
    }
  }
  femu_appcheck_decision_t d;
  femu_appcheck_admit_http1(ac, FEMU_APPCHECK_SVC_AUTH, project,
                            path->custom_method.len > 0U ? path->custom_method : seg[n - 1U], bypass, req, now, arena, &d);
  if (d.allowed) return true;
  return ac_deny_http(&d, "App Check token is required by this project's Firebase Authentication enforcement.", 1, arena,
                      out_status, out_reason, out_content_type, out_body);
}

static bool ac_header(const femu_http1_req_t *req, const char *lower_name, femu_slice_t *out_value, size_t *out_count) {
  size_t count = 0U;
  for (size_t i = 0U; i < req->header_count; i++) {
    if (!femu_svc_ieq(req->headers[i].name.ptr, req->headers[i].name.len, (const uint8_t *)lower_name, strlen(lower_name))) continue;
    if (count == 0U) *out_value = req->headers[i].value;
    count++;
  }
  if (out_count != NULL) *out_count = count;
  return count > 0U;
}


/* One dotted IPv4 address as Rust's `Ipv4Addr::from_str` reads it (four decimal octets, no leading zero). */
static bool ac_parse_ipv4(femu_slice_t s, uint8_t out[4]) {
  size_t i = 0U;
  for (size_t octet = 0U; octet < 4U; octet++) {
    if (octet > 0U) {
      if (i == s.len || s.ptr[i] != '.') return false;
      i++;
    }
    size_t st = i;
    unsigned value = 0U;
    while (i < s.len && s.ptr[i] >= '0' && s.ptr[i] <= '9' && i - st < 3U) value = value * 10U + (unsigned)(s.ptr[i++] - '0');
    if (i == st || value > 255U || (s.ptr[st] == '0' && i - st > 1U)) return false;
    out[octet] = (uint8_t)value;
  }
  return i == s.len;
}

static int ac_hex_digit(uint8_t ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

/* Rust's `Ipv6Addr::from_str` followed by `is_loopback`: the address is `::1` however it is spelled (groups of one to
 * four hexadecimal digits, at most one `::`, an optional dotted IPv4 tail). */
static bool ac_ipv6_is_loopback(femu_slice_t s) {
  uint16_t groups[8] = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
  size_t count = 0U, gap = SIZE_MAX, i = 0U;
  if (s.len >= 2U && s.ptr[0] == ':' && s.ptr[1] == ':') {
    gap = 0U;
    i = 2U;
  } else if (s.len == 0U || s.ptr[0] == ':') {
    return false;
  }
  while (i < s.len) {
    if (count == 8U) return false;
    size_t st = i;
    uint32_t value = 0U;
    while (i < s.len && i - st < 4U && ac_hex_digit(s.ptr[i]) >= 0) value = value * 16U + (uint32_t)ac_hex_digit(s.ptr[i++]);
    if (i < s.len && s.ptr[i] == '.') {
      uint8_t v4[4];
      if (count > 6U || !ac_parse_ipv4(ac_tail(s, st), v4)) return false;
      groups[count++] = (uint16_t)((unsigned)v4[0] << 8U | v4[1]);
      groups[count++] = (uint16_t)((unsigned)v4[2] << 8U | v4[3]);
      break;
    }
    if (i == st) return false;
    groups[count++] = (uint16_t)value;
    if (i == s.len) break;
    if (s.ptr[i] != ':') return false;
    i++;
    if (i < s.len && s.ptr[i] == ':') {
      if (gap != SIZE_MAX) return false;
      gap = count;
      i++;
    } else if (i == s.len) {
      return false;
    }
  }
  if (gap == SIZE_MAX ? count != 8U : count > 7U) return false;
  uint16_t full[8] = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
  size_t head = gap == SIZE_MAX ? count : gap;
  for (size_t k = 0U; k < head; k++) full[k] = groups[k];
  for (size_t k = head; k < count; k++) full[8U - (count - k)] = groups[k];
  for (size_t k = 0U; k < 7U; k++) {
    if (full[k] != 0U) return false;
  }
  return full[7] == 1U;
}

/* Reference `loopback::authority_is_loopback`: `localhost` (any case), an address in 127.0.0.0/8 or the bracketed IPv6
 * loopback, with an optional port Rust reads as a `u16`; never with a `@`. */
static bool ac_authority_is_loopback(femu_slice_t authority) {
  if (authority.len == 0U || memchr(authority.ptr, '@', authority.len) != NULL) return false;
  if (authority.ptr[0] == '[') {
    const uint8_t *close = (const uint8_t *)memchr(authority.ptr, ']', authority.len);
    if (close == NULL) return false;
    size_t at = (size_t)(close - authority.ptr);
    femu_slice_t suffix = ac_tail(authority, at + 1U);
    if (suffix.len > 0U && (suffix.ptr[0] != ':' || !femu_appcheck_port_ok((ac_tail(suffix, 1U)).ptr, (ac_tail(suffix, 1U)).len))) return false;
    return ac_ipv6_is_loopback(femu_slice_from_bytes(authority.ptr + 1U, at - 1U));
  }
  femu_slice_t host = authority;
  const uint8_t *colon = (const uint8_t *)memchr(authority.ptr, ':', authority.len);
  if (colon != NULL) {
    size_t at = (size_t)(colon - authority.ptr);
    host = femu_slice_from_bytes(authority.ptr, at);
    if (!femu_appcheck_port_ok((ac_tail(authority, at + 1U)).ptr, (ac_tail(authority, at + 1U)).len)) return false;
  }
  uint8_t v4[4];
  return femu_svc_ieq(host.ptr, host.len, (const uint8_t *)"localhost", sizeof("localhost") - 1U) || (ac_parse_ipv4(host, v4) && v4[0] == 127U);
}

/* Server-side JSON API traffic (the Admin SDK, `gcloud`): a loopback `Host`, no browser evidence and no
 * `Firebase` client credential. The listener itself accepts loopback peers only. */
/* Reference `carries_browser_evidence`: a browser metadata field (`Sec-Fetch-Mode` is not one: Node's `fetch` sends
 * it) that is present and non-empty, or present more than once. */
static bool ac_browser_evidence(const femu_http1_req_t *req) {
  static const char *const k_browser[] = {"origin", "sec-fetch-site", "sec-fetch-dest", "referer", "cookie"};
  femu_slice_t value = {NULL, 0U};
  size_t count = 0U;
  for (size_t i = 0U; i < sizeof(k_browser) / sizeof(k_browser[0]); i++) {
    if (ac_header(req, k_browser[i], &value, &count) && (count > 1U || value.len > 0U)) return true;
  }
  return false;
}

static bool ac_storage_server_side_shape(const femu_http1_req_t *req) {
  femu_slice_t value = {NULL, 0U};
  size_t count = 0U;
  if (!ac_header(req, "host", &value, &count) || count != 1U || !ac_authority_is_loopback(value)) return false;
  if (ac_browser_evidence(req)) return false;
  if (ac_header(req, "authorization", &value, &count)) {
    if (count > 1U) return false;
    size_t start = 0U;
    while (start < value.len && (value.ptr[start] == ' ' || value.ptr[start] == '\t')) start++;
    size_t end = start;
    while (end < value.len && value.ptr[end] != ' ' && value.ptr[end] != '\t') end++;
    if (femu_svc_ieq((femu_slice_from_bytes(value.ptr + start, end - start)).ptr, (femu_slice_from_bytes(value.ptr + start, end - start)).len, (const uint8_t *)"firebase", sizeof("firebase") - 1U)) return false;
  }
  return true;
}

bool femu_appcheck_gate_storage_http1(femu_appcheck_t *ac,
                                      const femu_http1_req_t *req,
                                      femu_slice_t project_id,
                                      bool json_api,
                                      bool owner,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body) {
  femu_appcheck_mode_t mode = femu_appcheck_service_mode(ac, FEMU_APPCHECK_SVC_STORAGE);
  if (mode == FEMU_APPCHECK_MODE_OFF) return true;
  femu_appcheck_bypass_t bypass = FEMU_APPCHECK_BYPASS_NONE;
  if (json_api && owner) {
    bypass = FEMU_APPCHECK_BYPASS_STORAGE_JSON_API;
  } else if (json_api && (mode != FEMU_APPCHECK_MODE_ENFORCED || ac->reg.storage_loopback) &&
             ac_storage_server_side_shape(req)) {
    bypass = FEMU_APPCHECK_BYPASS_STORAGE_JSON_API;
  }
  femu_appcheck_decision_t d;
  femu_appcheck_admit_http1(ac, FEMU_APPCHECK_SVC_STORAGE, project_id, req->method, bypass, req, now, arena, &d);
  if (d.allowed) return true;
  return ac_deny_http(&d, "App Check token is required by this project's Cloud Storage enforcement.", json_api ? 3 : 2,
                      arena, out_status, out_reason, out_content_type, out_body);
}

static void ac_wipe(void *p, size_t n) {
  volatile uint8_t *vp = (volatile uint8_t *)p;
  for (size_t i = 0U; i < n; i++) vp[i] = 0U;
}

bool femu_appcheck_set_storage_capability(femu_appcheck_t *ac, femu_slice_t capability) {
  if (ac == NULL || capability.len > 256U) return false;
  uint8_t *auth = NULL;
  size_t auth_len = 0U;
  if (capability.len > 0U) {
    /* `Basic ` and the standard base64 of `fireemu:` + capability, built without an arena so nothing outlives it.
     * The plain text is followed by zero bytes, so every group reads three bytes and the bytes a short last group
     * lacks are the zero bits base64 pads with. */
    static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t plain[8U + 256U + 3U] = {0};
    memcpy(plain, "fireemu:", 8U);
    memcpy(plain + 8U, capability.ptr, capability.len);
    size_t n = 8U + capability.len;
    auth_len = 6U + 4U * ((n + 2U) / 3U);
    auth = (uint8_t *)malloc(auth_len);
    if (auth == NULL) {
      ac_wipe(plain, sizeof(plain));
      return false;
    }
    memcpy(auth, "Basic ", 6U);
    size_t o = 6U;
    for (size_t i = 0U; i < n; i += 3U) {
      uint32_t v = ((uint32_t)plain[i] << 16U) | ((uint32_t)plain[i + 1U] << 8U) | plain[i + 2U];
      auth[o++] = (uint8_t)k_b64[(v >> 18U) & 63U];
      auth[o++] = (uint8_t)k_b64[(v >> 12U) & 63U];
      auth[o++] = i + 1U < n ? (uint8_t)k_b64[(v >> 6U) & 63U] : (uint8_t)'=';
      auth[o++] = i + 2U < n ? (uint8_t)k_b64[v & 63U] : (uint8_t)'=';
    }
    ac_wipe(plain, sizeof(plain));
    /* The encoder fills the allocation exactly; anything else is no capability. */
    if (o != auth_len) {
      free(auth);
      return false;
    }
  }
  /* The previous value is wiped before it is released (nothing to do when there is none). */
  ac_wipe(ac->storage_capability_auth, ac->storage_capability_auth_len);
  free(ac->storage_capability_auth);
  ac->storage_capability_auth = auth;
  ac->storage_capability_auth_len = auth_len;
  return true;
}

/* Reference `admin_storage_authenticated`: exactly one `Authorization`, equal in constant time to the capability's,
 * on a request without browser evidence. */
static bool ac_storage_capability_presented(const femu_appcheck_t *ac, const femu_http1_req_t *req) {
  if (ac->storage_capability_auth == NULL) return false;
  femu_slice_t value = {NULL, 0U};
  size_t count = 0U;
  if (!ac_header(req, "authorization", &value, &count) || count != 1U || ac_browser_evidence(req)) return false;
  return femu_ct_slice_eq(value, femu_slice_from_bytes(ac->storage_capability_auth, ac->storage_capability_auth_len));
}

bool femu_appcheck_gate_storage_request(femu_appcheck_t *ac,
                                        const femu_http1_req_t *req,
                                        femu_slice_t project_id,
                                        const femu_appcheck_storage_request_t *request,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        femu_appcheck_storage_admission_t *out_admitted,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body) {
  memset(out_admitted, 0, sizeof(*out_admitted));
  femu_appcheck_mode_t mode = femu_appcheck_service_mode(ac, FEMU_APPCHECK_SVC_STORAGE);
  if (mode == FEMU_APPCHECK_MODE_OFF) return true;
  femu_appcheck_bypass_t bypass = FEMU_APPCHECK_BYPASS_NONE;
  bool authenticated = request->json_api && (request->owner || ac_storage_capability_presented(ac, req));
  bool server_side = request->json_api_route && !request->remote_peer &&
                     (mode != FEMU_APPCHECK_MODE_ENFORCED || ac->reg.storage_loopback) &&
                     ac_storage_server_side_shape(req);
  if (authenticated || server_side) {
    bypass = FEMU_APPCHECK_BYPASS_STORAGE_JSON_API;
  } else if (request->download_token) {
    bypass = FEMU_APPCHECK_BYPASS_STORAGE_DOWNLOAD_TOKEN;
  }
  femu_appcheck_decision_t d;
  femu_appcheck_admit_http1(ac, FEMU_APPCHECK_SVC_STORAGE, project_id, request->operation, bypass, req, now, arena, &d);
  if (!d.allowed) {
    return ac_deny_http(&d, "App Check token is required by this project's Cloud Storage enforcement.",
                        request->json_api ? 3 : 2, arena, out_status, out_reason, out_content_type, out_body);
  }
  out_admitted->privileged = bypass != FEMU_APPCHECK_BYPASS_NONE;
  /* Only an `enforced` admission on a verified token binds a session: under `unenforced` a client may stop presenting
   * a token mid-upload. The epoch is the project's current one, the one the verified token carried. */
  if (mode == FEMU_APPCHECK_MODE_ENFORCED && d.has_identity && d.app_id.len <= FEMU_APPCHECK_MAX_APP_ID_BYTES &&
      femu_appcheck_project_epoch_text(ac, project_id, out_admitted->epoch)) {
    memcpy(out_admitted->app_id, d.app_id.ptr, d.app_id.len);
    out_admitted->app_id[d.app_id.len] = '\0';
    out_admitted->bound = true;
  }
  return true;
}

bool femu_appcheck_storage_may_continue(const femu_appcheck_storage_admission_t *admitted,
                                        bool bound,
                                        const char *app_id,
                                        const char *epoch) {
  if (!bound || admitted->privileged) return true;
  return admitted->bound && strcmp(admitted->app_id, app_id) == 0 && strcmp(admitted->epoch, epoch) == 0;
}

bool femu_appcheck_storage_foreign_session(bool json_api,
                                           femu_arena_t *arena,
                                           uint16_t *out_status,
                                           const char **out_reason,
                                           const char **out_content_type,
                                           femu_slice_t *out_body) {
  *out_status = 403U;
  *out_reason = "Forbidden";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr("{\"error\":{\"code\":403,\"reason\":\"APP_CHECK_INVALID\"}}");
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":403,\"message\":\"this resumable upload belongs to another app\"");
  if (!json_api) (void)femu_sbuf_puts(&b, ",\"status\":\"PERMISSION_DENIED\"");
  (void)femu_sbuf_puts(&b, ",\"reason\":\"APP_CHECK_INVALID\"");
  if (json_api) {
    (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":\"this resumable upload belongs to another app\",\"domain\":"
                             "\"global\",\"reason\":\"forbidden\"}]");
  }
  (void)femu_sbuf_puts(&b, "}}");
  (void)femu_sbuf_finish_arena(&b, out_body);
  return false;
}

/* --- HTTP routes --- */

typedef enum { AC_ROUTE_NONE = 0, AC_ROUTE_JWKS, AC_ROUTE_EXCHANGE, AC_ROUTE_DEBUG_TOKENS } ac_route_kind_t;

typedef struct {
  ac_route_kind_t kind;
  femu_slice_t project; /* Raw (still percent-encoded) path segments */
  femu_slice_t app;
  femu_slice_t token_id;
  bool has_token_id;
} ac_route_t;

static bool ac_take_segment(femu_slice_t *rest, femu_slice_t *out_segment) {
  size_t i = 0U;
  while (i < rest->len && rest->ptr[i] != '/') i++;
  if (i == 0U || i == rest->len) return false;
  *out_segment = femu_slice_from_bytes(rest->ptr, i);
  *rest = ac_tail(*rest, i + 1U);
  return true;
}

static bool ac_has_slash(femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] == '/') return true;
  }
  return false;
}

static bool ac_parse_route(femu_slice_t path, ac_route_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t rest;
  if (femu_svc_prefix(path.ptr, path.len, (const uint8_t *)"/emulator/v1/projects/", sizeof("/emulator/v1/projects/") - 1U)) {
    rest = ac_tail(path, strlen("/emulator/v1/projects/"));
    if (!ac_take_segment(&rest, &out->project) || !femu_svc_prefix(rest.ptr, rest.len, (const uint8_t *)"apps/", sizeof("apps/") - 1U)) return false;
    rest = ac_tail(rest, 5U);
    size_t i = 0U;
    while (i < rest.len && rest.ptr[i] != '/') i++;
    if (i == 0U || i == rest.len) return false;
    out->app = femu_slice_from_bytes(rest.ptr, i);
    rest = ac_tail(rest, i + 1U);
    if (femu_auth_text_is(rest.ptr, rest.len, (const uint8_t *)"debugTokens", sizeof("debugTokens") - 1U)) {
      out->kind = AC_ROUTE_DEBUG_TOKENS;
      return true;
    }
    if (!femu_svc_prefix(rest.ptr, rest.len, (const uint8_t *)"debugTokens/", sizeof("debugTokens/") - 1U)) return false;
    out->token_id = ac_tail(rest, strlen("debugTokens/"));
    if (out->token_id.len == 0U || ac_has_slash(out->token_id)) return false;
    out->has_token_id = true;
    out->kind = AC_ROUTE_DEBUG_TOKENS;
    return true;
  }
  if (femu_svc_prefix(path.ptr, path.len, (const uint8_t *)"/v1/", sizeof("/v1/") - 1U)) rest = ac_tail(path, 4U);
  else if (femu_svc_prefix(path.ptr, path.len, (const uint8_t *)"/v1beta/", sizeof("/v1beta/") - 1U)) rest = ac_tail(path, 8U);
  else return false;
  if (femu_auth_text_is(rest.ptr, rest.len, (const uint8_t *)"jwks", sizeof("jwks") - 1U)) {
    out->kind = AC_ROUTE_JWKS;
    return true;
  }
  if (!femu_svc_prefix(rest.ptr, rest.len, (const uint8_t *)"projects/", sizeof("projects/") - 1U)) return false;
  rest = ac_tail(rest, 9U);
  if (!ac_take_segment(&rest, &out->project) || !femu_svc_prefix(rest.ptr, rest.len, (const uint8_t *)"apps/", sizeof("apps/") - 1U)) return false;
  rest = ac_tail(rest, 5U);
  if (ac_has_slash(rest)) return false;
  /* App IDs contain colons, so the verb is whatever follows the last one. */
  size_t colon = rest.len;
  while (colon > 0U && rest.ptr[colon - 1U] != ':') colon--;
  if (colon <= 1U || !femu_auth_text_is((ac_tail(rest, colon)).ptr, (ac_tail(rest, colon)).len, (const uint8_t *)"exchangeDebugToken", sizeof("exchangeDebugToken") - 1U)) return false;
  out->app = femu_slice_from_bytes(rest.ptr, colon - 1U);
  out->kind = AC_ROUTE_EXCHANGE;
  return true;
}

bool femu_appcheck_is_route(femu_slice_t path) {
  ac_route_t route;
  return ac_parse_route(path, &route);
}

/* Percent-decodes one path segment (`+` stays a plus). `false` for a malformed escape. */
static bool ac_percent_decode(femu_slice_t raw, femu_arena_t *arena, femu_slice_t *out) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, raw.len + 1U);
  if (buf == NULL) return false;
  size_t n = 0U;
  for (size_t i = 0U; i < raw.len; i++) {
    uint8_t c = raw.ptr[i];
    if (c == '%') {
      if (i + 2U >= raw.len) return false;
      uint8_t v = 0U;
      for (size_t k = 1U; k <= 2U; k++) {
        uint8_t h = raw.ptr[i + k];
        if (h >= '0' && h <= '9') v = (uint8_t)((v << 4U) | (h - '0'));
        else if (h >= 'a' && h <= 'f') v = (uint8_t)((v << 4U) | (h - 'a' + 10U));
        else if (h >= 'A' && h <= 'F') v = (uint8_t)((v << 4U) | (h - 'A' + 10U));
        else return false;
      }
      c = v;
      i += 2U;
    }
    buf[n++] = c;
  }
  *out = femu_slice_from_bytes(buf, n);
  return true;
}

static const char *ac_http_reason(uint16_t status) {
  switch (status) {
    case 200U: return "OK";
    case 400U: return "Bad Request";
    case 403U: return "Forbidden";
    case 404U: return "Not Found";
    case 405U: return "Method Not Allowed";
    case 429U: return "Too Many Requests";
    case 501U: return "Not Implemented";
    default: return "Internal Server Error";
  }
}

static bool ac_reply_error_slice(femu_arena_t *arena,
                           uint16_t status,
                           const char *status_name,
                           femu_slice_t message,
                           const char *reason_code,
                           uint16_t *out_status,
                           const char **out_reason,
                           femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  char code[48];
  snprintf(code, sizeof(code), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_puts(&b, code);
  (void)femu_sbuf_put_json_str(&b, message);
  if (reason_code != NULL) {
    (void)femu_sbuf_puts(&b, ",\"reason\":\"");
    (void)femu_sbuf_puts(&b, reason_code);
    (void)femu_sbuf_put_byte(&b, '"');
  }
  (void)femu_sbuf_puts(&b, ",\"status\":\"");
  (void)femu_sbuf_puts(&b, status_name);
  (void)femu_sbuf_puts(&b, "\"}}");
  *out_status = status;
  *out_reason = ac_http_reason(status);
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    *out_status = 500U;
    *out_reason = ac_http_reason(500U);
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}");
  }
  return true;
}

static bool ac_reply_error(femu_arena_t *arena,
                           uint16_t status,
                           const char *status_name,
                           const char *message,
                           const char *reason_code,
                           uint16_t *out_status,
                           const char **out_reason,
                           femu_slice_t *out_body) {
  return ac_reply_error_slice(arena, status, status_name, femu_slice_from_cstr(message), reason_code,
                              out_status, out_reason, out_body);
}

#define AC_INVALID(msg) ac_reply_error(arena, 400U, "INVALID_ARGUMENT", (msg), NULL, out_status, out_reason, out_body)

/* A canonical UUIDv4 in lower case into `out` (36 characters and a NUL), or `false`. */
static bool ac_canonical_debug_token(femu_slice_t token, char out[37]) {
  if (token.len != 36U) return false;
  for (size_t i = 0U; i < 36U; i++) {
    uint8_t c = token.ptr[i];
    if (i == 8U || i == 13U || i == 18U || i == 23U) {
      if (c != '-') return false;
    } else if (c >= 'A' && c <= 'F') {
      c = (uint8_t)(c + 32U);
    } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
      return false;
    }
    out[i] = (char)c;
  }
  out[36] = '\0';
  return out[14] == '4' && (out[19] == '8' || out[19] == '9' || out[19] == 'a' || out[19] == 'b');
}

/* Whether `digest` is one of the app's debug-token digests. Every comparison is constant-time and the
 * number of comparisons does not depend on the app or on where a match is. */
static bool ac_digest_registered(const ac_app_t *app, const uint8_t digest[AC_DIGEST_BYTES]) {
  static const uint8_t k_never[AC_DIGEST_BYTES] = {0};
  femu_slice_t presented = femu_slice_from_bytes(digest, AC_DIGEST_BYTES);
  size_t matched = 0U;
  for (size_t slot = 0U; slot < FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP; slot++) {
    const uint8_t *candidate = NULL;
    if (app != NULL && slot < app->static_count) candidate = app->static_digests + slot * AC_DIGEST_BYTES;
    else if (app != NULL && slot - app->static_count < app->dynamic_count) candidate = app->dynamic[slot - app->static_count].digest;
    bool real = candidate != NULL;
    bool equal = femu_ct_slice_eq(presented, femu_slice_from_bytes(real ? candidate : k_never, AC_DIGEST_BYTES));
    matched += (size_t)(real & equal);
  }
  return matched > 0U;
}

/* The exchange under `debugTokens: "any"`: registers a standard app ID of the served project on first use.
 * `NULL` leaves the request to the registered exchange, which refuses it. */
static ac_app_t *ac_open_exchange_app(femu_appcheck_t *ac,
                                      femu_slice_t default_project,
                                      femu_slice_t selector,
                                      femu_slice_t app_id) {
  femu_slice_t number;
  if (!femu_appcheck_embedded_project_number(app_id, &number)) return NULL;
  femu_slice_t project_id;
  ac_project_t *project = ac_resolve_project(&ac->reg, selector);
  if (project != NULL) {
    project_id = femu_slice_from_cstr(project->id);
  } else if (femu_slice_eq(selector, number)) {
    project_id = default_project;
  } else if (femu_slice_eq(selector, default_project) && !femu_appcheck_project_number_ok(selector)) {
    project_id = selector;
  } else {
    return NULL;
  }
  ac_project_t *target = ac_project_by_id(&ac->reg, project_id);
  ac_app_t *app = target != NULL ? ac_find_app(&ac->reg, target, app_id) : NULL;
  if (app == NULL && ac_register_app(&ac->reg, project_id, number, app_id, true, NULL, 0U, AC_FROM_EXCHANGE, &app) != NULL) {
    return NULL;
  }
  return app;
}

static bool ac_unknown_field(femu_arena_t *arena, femu_slice_t key, uint16_t *out_status,
                             const char **out_reason, femu_slice_t *out_body) {
  static const char prefix[] = "unknown request field ";
  size_t prefix_len = sizeof(prefix) - 1U;
  size_t len = prefix_len + key.len;
  uint8_t *msg = femu_arena_alloc(arena, len);
  if (msg == NULL) {
    return ac_reply_error(arena, 500U, "INTERNAL", "out of memory", NULL, out_status, out_reason, out_body);
  }
  memcpy(msg, prefix, prefix_len);
  if (key.len != 0U) memcpy(msg + prefix_len, key.ptr, key.len);
  return ac_reply_error_slice(arena, 400U, "INVALID_ARGUMENT", femu_slice_from_bytes(msg, len), NULL,
                              out_status, out_reason, out_body);
}

static bool ac_handle_exchange(femu_appcheck_t *ac,
                               const femu_http1_req_t *req,
                               const ac_route_t *route,
                               femu_slice_t default_project,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               femu_slice_t *out_body) {
  if (!femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U)) {
    return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", "exchangeDebugToken accepts POST only", NULL, out_status,
                          out_reason, out_body);
  }
  if (req->body.len > FEMU_APPCHECK_MAX_EXCHANGE_BODY_BYTES) return AC_INVALID("the exchange body is limited to 16 KiB");
  femu_json_val_t body;
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) {
    return AC_INVALID("the request body must be one JSON object");
  }
  for (size_t i = 0U; i < body.u.object_val.count; i++) {
    femu_slice_t key = body.u.object_val.members[i].key;
    if (!femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"debugToken", sizeof("debugToken") - 1U) && !femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"debug_token", sizeof("debug_token") - 1U) && !femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"limitedUse", sizeof("limitedUse") - 1U) &&
        !femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"limited_use", sizeof("limited_use") - 1U)) {
      return ac_unknown_field(arena, key, out_status, out_reason, out_body);
    }
  }
  const femu_json_val_t *token = femu_json_object_get(&body, femu_slice_from_cstr("debugToken"));
  const femu_json_val_t *token_proto = femu_json_object_get(&body, femu_slice_from_cstr("debug_token"));
  if (token != NULL && token_proto != NULL && !femu_json_value_eq(token, token_proto)) {
    return AC_INVALID("conflicting debugToken and debug_token");
  }
  if (token == NULL) token = token_proto;
  if (token == NULL || token->kind != FEMU_JSON_STRING) return AC_INVALID("debugToken is required and must be a string");
  const femu_json_val_t *limited = femu_json_object_get(&body, femu_slice_from_cstr("limitedUse"));
  const femu_json_val_t *limited_proto = femu_json_object_get(&body, femu_slice_from_cstr("limited_use"));
  if (limited != NULL && limited_proto != NULL && !femu_json_value_eq(limited, limited_proto)) {
    return AC_INVALID("conflicting limitedUse and limited_use");
  }
  if (limited == NULL) limited = limited_proto;
  if (limited != NULL && limited->kind != FEMU_JSON_BOOL) return AC_INVALID("limitedUse must be a boolean");
  bool limited_use = limited != NULL && limited->u.bool_val;

  femu_slice_t selector = femu_slice_from_cstr("");
  femu_slice_t app_id = selector;
  bool path_ok = ac_percent_decode(route->project, arena, &selector) && ac_percent_decode(route->app, arena, &app_id) &&
                 ac_text_ok(selector, FEMU_APPCHECK_MAX_PROJECT_ID_BYTES) &&
                 ac_text_ok(app_id, FEMU_APPCHECK_MAX_APP_ID_BYTES);
  char canonical[37];
  bool well_formed = ac_canonical_debug_token(token->u.str_val, canonical);
  ac_app_t *app = NULL;
  bool attested = false;
  if (path_ok && !limited_use) {
    if (well_formed && ac->reg.open_exchange) {
      app = ac_open_exchange_app(ac, default_project, selector, app_id);
      attested = app != NULL;
    }
    if (app == NULL) {
      ac_project_t *p = ac_resolve_project(&ac->reg, selector);
      app = p != NULL ? ac_find_app(&ac->reg, p, app_id) : NULL;
      /* The digest work is done whatever the project, the app and the shape of the secret were. */
      uint8_t digest[AC_DIGEST_BYTES];
      femu_sha256(well_formed ? femu_slice_from_bytes((const uint8_t *)canonical, 36U) : token->u.str_val, digest);
      attested = ac_digest_registered(app, digest) && well_formed && app != NULL;
    }
    attested = attested && app->enabled;
  }
  ac_project_t *project = path_ok ? ac_resolve_project(&ac->reg, selector) : NULL;
  femu_slice_t observed_project = femu_slice_from_cstr(project != NULL ? project->id : AC_UNKNOWN_LABEL);
  femu_slice_t operation = femu_slice_from_cstr("exchangeDebugToken");
  if (limited_use) {
    ac_record(ac, observed_project, FEMU_APPCHECK_SVC_EXCHANGE, "http", operation, FEMU_APPCHECK_MODE_OFF,
              FEMU_APPCHECK_CRED_INVALID, FEMU_APPCHECK_FAIL_MALFORMED, femu_slice_from_cstr(""), false, now);
    return ac_reply_error(arena, 501U, "UNIMPLEMENTED",
                          "limited-use App Check tokens need replay protection (APPCHECK-REPLAY-1), which this runtime "
                          "does not implement",
                          "APP_CHECK_REPLAY_UNSUPPORTED", out_status, out_reason, out_body);
  }
  femu_slice_t issued = femu_slice_from_cstr("");
  if (attested) {
    int64_t iat;
    uint32_t nanos;
    ac_split_instant(now, &iat, &nanos);
    project = &ac->reg.projects[app->project];
    if (!ac_issue(ac, project, app, iat, iat + ac->reg.ttl_seconds, arena, &issued)) {
      return ac_reply_error(arena, 500U, "INTERNAL", "the App Check signing key is unavailable", NULL, out_status,
                            out_reason, out_body);
    }
  }
  if (!attested) {
    ac_record(ac, observed_project, FEMU_APPCHECK_SVC_EXCHANGE, "http", operation, FEMU_APPCHECK_MODE_OFF,
              FEMU_APPCHECK_CRED_INVALID, FEMU_APPCHECK_FAIL_UNKNOWN_APP, femu_slice_from_cstr(""), false, now);
    return ac_reply_error(arena, 403U, "PERMISSION_DENIED", "App attestation failed.", NULL, out_status, out_reason,
                          out_body);
  }
  ac_record(ac, femu_slice_from_cstr(project->id), FEMU_APPCHECK_SVC_EXCHANGE, "http", operation, FEMU_APPCHECK_MODE_OFF,
            FEMU_APPCHECK_CRED_VALID, FEMU_APPCHECK_FAIL_NONE,
            femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len), true, now);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, issued.len + 64U);
  char ttl[48];
  snprintf(ttl, sizeof(ttl), "\",\"ttl\":\"%llds\"}", (long long)ac->reg.ttl_seconds);
  (void)femu_sbuf_puts(&b, "{\"token\":\"");
  (void)femu_sbuf_put(&b, issued.ptr, issued.len);
  (void)femu_sbuf_puts(&b, ttl);
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    return ac_reply_error(arena, 500U, "INTERNAL", "out of memory", NULL, out_status, out_reason, out_body);
  }
  *out_status = 200U;
  *out_reason = ac_http_reason(200U);
  return true;
}

static bool ac_handle_jwks(femu_appcheck_t *ac,
                           const femu_http1_req_t *req,
                           femu_arena_t *arena,
                           uint16_t *out_status,
                           const char **out_reason,
                           femu_slice_t *out_body) {
  if (!femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U)) {
    return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", "the JWKS endpoint is read-only", NULL, out_status,
                          out_reason, out_body);
  }
  femu_slice_t n64;
  if (!ac_ensure_key(ac)) {
    *out_status = 200U;
    *out_reason = ac_http_reason(200U);
    *out_body = femu_slice_from_cstr("{\"keys\":[]}");
    return true;
  }
  if (femu_base64url_encode(femu_slice_from_bytes(ac->modulus, sizeof(ac->modulus)), arena, &n64) != FEMU_CRYPTO_OK) {
    return ac_reply_error(arena, 500U, "INTERNAL", "the App Check signing key is unavailable", NULL, out_status,
                          out_reason, out_body);
  }
  /* The public half only: modulus and the fixed exponent 65537. */
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"");
  (void)femu_sbuf_puts(&b, ac->kid);
  (void)femu_sbuf_puts(&b, "\",\"n\":\"");
  (void)femu_sbuf_put(&b, n64.ptr, n64.len);
  (void)femu_sbuf_puts(&b, "\",\"e\":\"AQAB\"}]}");
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    return ac_reply_error(arena, 500U, "INTERNAL", "out of memory", NULL, out_status, out_reason, out_body);
  }
  *out_status = 200U;
  *out_reason = ac_http_reason(200U);
  return true;
}

static void ac_put_debug_token(femu_sbuf_t *b, const ac_dynamic_token_t *t, const char *secret) {
  char text[64];
  char at[FEMU_RFC3339_MAX_BYTES];
  char prefix[9];
  /* The Rust record uses the canonical logical instant, or an empty string outside RFC 3339 range. */
  (void)femu_format_rfc3339(t->created_at, false, at, NULL);
  ac_hex(t->digest, 4U, prefix);
  snprintf(text, sizeof(text), "{\"tokenId\":\"dbg-%llu\",\"displayName\":", (unsigned long long)t->seq);
  (void)femu_sbuf_puts(b, text);
  (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(t->display_name));
  (void)femu_sbuf_puts(b, ",\"createdAt\":\"");
  (void)femu_sbuf_puts(b, at);
  (void)femu_sbuf_puts(b, "\",\"digestPrefix\":\"");
  (void)femu_sbuf_puts(b, prefix);
  (void)femu_sbuf_put_byte(b, '"');
  if (secret != NULL) {
    /* The raw secret leaves the process exactly once, in the answer to the call that created it. */
    (void)femu_sbuf_puts(b, ",\"debugToken\":\"");
    (void)femu_sbuf_puts(b, secret);
    (void)femu_sbuf_put_byte(b, '"');
  }
  (void)femu_sbuf_put_byte(b, '}');
}

static bool ac_debug_token_app_missing(femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       femu_slice_t *out_body) {
  return ac_reply_error(arena, 404U, "NOT_FOUND", "no such App Check app in this project's static configuration", NULL,
                        out_status, out_reason, out_body);
}

static bool ac_create_debug_token(ac_registry_t *reg,
                                  ac_app_t *app,
                                  const femu_http1_req_t *req,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  femu_slice_t *out_body) {
  if (req->body.len > FEMU_APPCHECK_MAX_EXCHANGE_BODY_BYTES) {
    return AC_INVALID("the request body is limited to 16 KiB");
  }
  femu_json_val_t body;
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) {
    return AC_INVALID("the request body must be one JSON object");
  }
  const femu_json_val_t *name_field = NULL;
  const femu_json_val_t *supplied = NULL;
  const femu_json_val_t *generate_field = NULL;
  /* Object members are sorted by key. Reject unknown keys before validating any field values. */
  for (size_t i = 0U; i < body.u.object_val.count; i++) {
    femu_slice_t key = body.u.object_val.members[i].key;
    const femu_json_val_t *v = body.u.object_val.members[i].value;
    if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"displayName", sizeof("displayName") - 1U)) {
      name_field = v;
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"debugToken", sizeof("debugToken") - 1U)) {
      supplied = v->kind == FEMU_JSON_STRING ? v : NULL;
    } else if (femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"generate", sizeof("generate") - 1U)) {
      generate_field = v;
    } else {
      return ac_unknown_field(arena, key, out_status, out_reason, out_body);
    }
  }
  femu_slice_t display_name = femu_slice_from_cstr("debug token");
  if (name_field != NULL && name_field->kind == FEMU_JSON_STRING) {
    display_name = name_field->u.str_val;
    if (!ac_text_ok(display_name, FEMU_APPCHECK_MAX_DISPLAY_NAME_BYTES)) {
      return AC_INVALID("the display name must be non-empty and at most 128 UTF-8 bytes");
    }
  }
  bool generate = false;
  if (generate_field != NULL) {
    if (generate_field->kind != FEMU_JSON_BOOL) return AC_INVALID("generate must be a boolean");
    generate = generate_field->u.bool_val;
  }
  if (generate && supplied != NULL) return AC_INVALID("pass either debugToken or generate, not both");
  char secret[37];
  if (supplied != NULL) {
    if (!ac_canonical_debug_token(supplied->u.str_val, secret)) return AC_INVALID("debugToken must be a canonical UUIDv4");
  } else if (generate) {
    uint8_t raw[16];
    if (!femu_crypto_random_bytes(raw, sizeof(raw))) {
      return ac_reply_error(arena, 500U, "INTERNAL", "no entropy for a debug token", NULL, out_status, out_reason, out_body);
    }
    raw[6] = (uint8_t)((raw[6] & 0x0FU) | 0x40U);
    raw[8] = (uint8_t)((raw[8] & 0x3FU) | 0x80U);
    char hex[33];
    ac_hex(raw, sizeof(raw), hex);
    snprintf(secret, sizeof(secret), "%.8s-%.4s-%.4s-%.4s-%.12s", hex, hex + 8, hex + 12, hex + 16, hex + 20);
    memset(raw, 0, sizeof(raw));
  } else {
    return AC_INVALID("pass a debugToken or ask for generate: true");
  }
  if (app == NULL) {
    memset(secret, 0, sizeof(secret));
    return ac_debug_token_app_missing(arena, out_status, out_reason, out_body);
  }
  /* A valid attempt consumes a number even if the app is already at capacity. */
  uint64_t seq = reg->next_debug_token_seq++;
  if (app->static_count + app->dynamic_count >= FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP) {
    return ac_reply_error(arena, 429U, "RESOURCE_EXHAUSTED", "this app already has 128 debug tokens", NULL, out_status,
                          out_reason, out_body);
  }
  ac_dynamic_token_t *grown =
      (ac_dynamic_token_t *)realloc(app->dynamic, (app->dynamic_count + 1U) * sizeof(ac_dynamic_token_t));
  if (grown == NULL) {
    return ac_reply_error(arena, 500U, "INTERNAL", "out of memory", NULL, out_status, out_reason, out_body);
  }
  app->dynamic = grown;
  ac_dynamic_token_t *t = &app->dynamic[app->dynamic_count++];
  memset(t, 0, sizeof(*t));
  femu_sha256(femu_slice_from_bytes((const uint8_t *)secret, 36U), t->digest);
  t->seq = seq;
  memcpy(t->display_name, display_name.ptr, display_name.len);
  t->created_at = now;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  ac_put_debug_token(&b, t, secret);
  memset(secret, 0, sizeof(secret));
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    return ac_reply_error(arena, 500U, "INTERNAL", "out of memory", NULL, out_status, out_reason, out_body);
  }
  *out_status = 200U;
  *out_reason = ac_http_reason(200U);
  return true;
}

static bool ac_handle_debug_tokens(femu_appcheck_t *ac,
                                   const femu_http1_req_t *req,
                                   const ac_route_t *route,
                                   bool control_token_ok,
                                   femu_i128_t now,
                                   femu_arena_t *arena,
                                   uint16_t *out_status,
                                   const char **out_reason,
                                   femu_slice_t *out_body) {
  /* The guard comes first and holds for every method: these routes mint and list attestation secrets. */
  if (!control_token_ok) {
    return ac_reply_error(arena, 403U, "PERMISSION_DENIED",
                          "CONTROL_TOKEN_REQUIRED : App Check debug-token management needs Authorization: Bearer "
                          "<control token>",
                          NULL, out_status, out_reason, out_body);
  }
  const bool deleting = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U);
  const bool creating = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U);
  /* Rust dispatches by method and route shape before looking up the app. */
  if (route->has_token_id) {
    if (!deleting) {
      return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", "only DELETE applies to one debug token", NULL,
                            out_status, out_reason, out_body);
    }
  } else if (deleting) {
    return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", "DELETE needs a debug-token identifier", NULL,
                          out_status, out_reason, out_body);
  } else if (!creating && !femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U)) {
    return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", "debugTokens accepts GET, POST and DELETE", NULL,
                          out_status, out_reason, out_body);
  }

  femu_slice_t selector, app_id, token_id = femu_slice_from_cstr("");
  ac_app_t *app = NULL;
  bool decoded = ac_percent_decode(route->project, arena, &selector) && ac_percent_decode(route->app, arena, &app_id) &&
                 (!route->has_token_id || ac_percent_decode(route->token_id, arena, &token_id));
  if (decoded) {
    ac_project_t *project = ac_resolve_project(&ac->reg, selector);
    app = project != NULL ? ac_find_app(&ac->reg, project, app_id) : NULL;
    /* A POST validates its body before returning NOT_FOUND for an unregistered app. */
    if (creating) {
      return ac_create_debug_token(&ac->reg, app, req, now, arena, out_status, out_reason, out_body);
    }
  }
  if (app == NULL) return ac_debug_token_app_missing(arena, out_status, out_reason, out_body);
  if (route->has_token_id) {
    for (size_t i = 0U; i < app->dynamic_count; i++) {
      char id[32];
      snprintf(id, sizeof(id), "dbg-%llu", (unsigned long long)app->dynamic[i].seq);
      if (!femu_auth_text_is(token_id.ptr, token_id.len, (const uint8_t *)id, strlen(id))) continue;
      memmove(&app->dynamic[i], &app->dynamic[i + 1U], (app->dynamic_count - i - 1U) * sizeof(ac_dynamic_token_t));
      app->dynamic_count--;
      femu_sbuf_t b;
      femu_sbuf_init(&b, arena, 64U);
      (void)femu_sbuf_puts(&b, "{\"deleted\":true,\"tokenId\":\"");
      (void)femu_sbuf_puts(&b, id);
      (void)femu_sbuf_puts(&b, "\"}");
      if (!femu_sbuf_finish_arena(&b, out_body)) break;
      *out_status = 200U;
      *out_reason = ac_http_reason(200U);
      return true;
    }
    return ac_reply_error(arena, 404U, "NOT_FOUND", "no such debug token", NULL, out_status, out_reason, out_body);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"debugTokens\":[");
  for (size_t i = 0U; i < app->dynamic_count; i++) {
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    ac_put_debug_token(&b, &app->dynamic[i], NULL);
  }
  (void)femu_sbuf_puts(&b, "]}");
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    return ac_reply_error(arena, 500U, "INTERNAL", "out of memory", NULL, out_status, out_reason, out_body);
  }
  *out_status = 200U;
  *out_reason = ac_http_reason(200U);
  return true;
}

bool femu_appcheck_handle_http1(femu_appcheck_t *ac,
                                const femu_http1_req_t *req,
                                bool control_token_ok,
                                femu_slice_t default_project_id,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                uint16_t *out_status,
                                const char **out_reason,
                                femu_slice_t *out_body) {
  ac_route_t route;
  if (!femu_appcheck_is_served(ac) || !ac_parse_route(req->path_raw, &route)) return false;
  switch (route.kind) {
    case AC_ROUTE_JWKS: return ac_handle_jwks(ac, req, arena, out_status, out_reason, out_body);
    case AC_ROUTE_EXCHANGE:
      return ac_handle_exchange(ac, req, &route, default_project_id, now, arena, out_status, out_reason, out_body);
    case AC_ROUTE_DEBUG_TOKENS:
      return ac_handle_debug_tokens(ac, req, &route, control_token_ok, now, arena, out_status, out_reason, out_body);
    default: return false;
  }
}
