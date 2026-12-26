#define _POSIX_C_SOURCE 200809L
#include "femu_appcheck.h"
#include "femu_auth_token_scan.h"
#include "femu_auth_text_scan.h"
#include "femu_appcheck_scan.h"
#include "femu_appcheck_text_out.h"
#include "femu_appcheck_labels.h"
#include "femu_appcheck_fields.h"
#include "femu_appcheck_text.h"
#include "femu_appcheck_metadata_pal.h"
#include "femu_appcheck_runtime_id.h"
#include "femu_authcfg_ac_number.h"
#include "femu_authcfg_ac_ids.h"
#include "femu_authcfg_ac_registration.h"
#include "femu_authcfg_ac_register_text.h"
#include "femu_authcfg_ac_storage.h"
#include "femu_authcfg_ac_selection.h"
#include "femu_authcfg_ac_config.h"
#include "femu_authcfg_ac_fields.h"
#include "femu_authcfg_ac_field_text.h"
#include "femu_authcfg_ac_errors.h"
#include "femu_authcfg_ac_capture.h"
#include "femu_authcfg_ac_restore.h"
#include "femu_authcfg_ac_epoch.h"
#include "femu_authcfg_ac_compact.h"
#include "femu_authcfg_ac_observation.h"
#include "femu_authcfg_ac_counter.h"
#include "femu_authcfg_ac_order.h"
#include "femu_authcfg_ac_decimal.h"
#include "femu_authcfg_ac_admission.h"
#include "femu_authcfg_ac_auth_route.h"
#include "femu_authcfg_ac_http_fields.h"
#include "femu_authcfg_ac_gate_text.h"
#include "femu_authcfg_ac_loopback.h"
#include "femu_authcfg_ac_storage_gate.h"
#include "femu_authcfg_ac_jwt.h"
#include "femu_authcfg_ac_admin.h"
#include "femu_authcfg_ac_key.h"
#include "femu_authcfg_ac_route.h"
#include "femu_authcfg_ac_endpoints.h"
#include "femu_auth_signup_quota.h"

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_crypto.h"
#include "femu_json.h"
#include "femu_services_internal.h"
#include "femu_auth_name_scan.h"

/* The numbers in femu_appcheck_labels.h. */
_Static_assert(FEMU_APPCHECK_SVC_AUTH == 0 && FEMU_APPCHECK_SVC_FIRESTORE == 1 && FEMU_APPCHECK_SVC_STORAGE == 2 &&
                   FEMU_APPCHECK_SVC_FUNCTIONS == 3 && FEMU_APPCHECK_SVC_EXCHANGE == 4 && FEMU_APPCHECK_SVC_DATABASE == 5, "service labels");
_Static_assert(FEMU_APPCHECK_FAIL_NONE == 0 && FEMU_APPCHECK_FAIL_MALFORMED == 1 && FEMU_APPCHECK_FAIL_UNSUPPORTED_ALGORITHM == 2 &&
                   FEMU_APPCHECK_FAIL_UNKNOWN_KEY_ID == 3 && FEMU_APPCHECK_FAIL_BAD_SIGNATURE == 4 &&
                   FEMU_APPCHECK_FAIL_NOT_YET_VALID == 5 && FEMU_APPCHECK_FAIL_EXPIRED == 6 && FEMU_APPCHECK_FAIL_WRONG_ISSUER == 7 &&
                   FEMU_APPCHECK_FAIL_WRONG_AUDIENCE == 8 && FEMU_APPCHECK_FAIL_UNKNOWN_APP == 9 && FEMU_APPCHECK_FAIL_APP_DISABLED == 10 &&
                   FEMU_APPCHECK_FAIL_WRONG_PROJECT == 11 && FEMU_APPCHECK_FAIL_WRONG_EPOCH == 12, "failure codes");
_Static_assert(FEMU_APPCHECK_MODE_UNENFORCED == 1 && FEMU_APPCHECK_MODE_ENFORCED == 2, "mode labels");
_Static_assert(FEMU_APPCHECK_CRED_BYPASS == 0 && FEMU_APPCHECK_CRED_MISSING == 1 && FEMU_APPCHECK_CRED_VALID == 2 &&
                   FEMU_APPCHECK_CRED_INVALID == 3,
               "category labels");
_Static_assert(FEMU_APPCHECK_BYPASS_NONE == 0 && FEMU_APPCHECK_BYPASS_IDENTITY_TOOLKIT_ADMIN == 2 &&
               FEMU_APPCHECK_BYPASS_CONTROL_API == 5, "Auth route privileges");

/* --- State --- */

#define AC_DIGEST_BYTES 32U
#define AC_UNKNOWN_LABEL "unknown"
#define AC_ISSUER_PREFIX "https://firebaseappcheck.googleapis.com/"
#define AC_HEADER_NAME "x-firebase-appcheck"
#define AC_MAX_HEADER_VALUES 4U

_Static_assert(FEMU_APPCHECK_MAX_APPS == 1024U && FEMU_APPCHECK_MAX_PROJECT_NUMBER_BYTES == 32U &&
               FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP == 128U && AC_DIGEST_BYTES == 32U, "App Check registry bounds");
_Static_assert(FEMU_APPCHECK_SVC_COUNT == 6 && FEMU_APPCHECK_TARGET_APPCHECK + FEMU_APPCHECK_TARGET_FUNCTIONS == 24U,
               "App Check service mask");
_Static_assert(FEMU_JSON_BOOL == 1 && FEMU_JSON_INT64 == 2 && FEMU_JSON_STRING == 4 && FEMU_JSON_ARRAY == 5 && FEMU_JSON_OBJECT == 6,
               "App Check configuration field types");

/* A debug token registered through the management route. Only its digest is kept. */
typedef struct {
  uint8_t digest[AC_DIGEST_BYTES];
  uint64_t seq;
  char display_name[FEMU_APPCHECK_MAX_DISPLAY_NAME_BYTES + 1U];
  femu_i128_t created_at;
} ac_dynamic_token_t;

/* Bound live registrations per app. Hash the signed payload, including jti, so alternate
 * encodings of a signature cannot create another consumption record. */
#define AC_REPLAY_LIMIT 1024U
typedef struct {
  uint8_t digest[AC_DIGEST_BYTES];
  int64_t expiry;
  bool occupied;
  bool used;
} ac_replay_t;

typedef struct {
  ac_replay_t slots[AC_REPLAY_LIMIT];
} ac_replay_table_t;

typedef struct {
  ac_replay_table_t replay;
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
  femu_appcheck_mode_t modes[4]; /* auth, firestore, storage, database */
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

_Static_assert(FEMU_APPCHECK_MAX_OBSERVATIONS_PER_PROJECT == 256U && FEMU_APPCHECK_MAX_OBSERVED_PROJECTS == 256U &&
               FEMU_APPCHECK_MAX_OPERATION_BYTES == 96U, "App Check observation and label bounds");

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
  ac_replay_table_t *replay;
  ac_dynamic_token_t *tokens;
  size_t count;
} ac_captured_app_t;

_Static_assert(FEMU_APPCHECK_MAX_CAPTURES == 16U && sizeof(ac_captured_app_t) <= 256U && sizeof(ac_dynamic_token_t) <= 256U,
               "App Check snapshot accounting limits");

/* A snapshot's dynamic debug tokens (reference `DynamicDebugTokens`). Process memory only, never serialized. */
typedef struct {
  bool valid;
  ac_captured_app_t *apps;
  size_t app_count;
} ac_capture_t;

struct femu_appcheck_project_snapshot {
  char kid[40];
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
    if (femu_auth_text_is(id.ptr, id.len, (const uint8_t *)project->id, project->id_len)) return project;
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
    if (femu_authcfg_ac_same_app(false, pidx, app->project, (const uint8_t *)app->app_id, app->app_id_len, app_id.ptr, app_id.len)) return app;
  }
  return NULL;
}

static bool ac_app_known_anywhere(const ac_registry_t *reg, femu_slice_t app_id) {
  for (size_t i = 0U; i < reg->app_count; i++) {
    const ac_app_t *app = &reg->apps[i];
    if (femu_authcfg_ac_same_app(true, 0U, app->project, (const uint8_t *)app->app_id, app->app_id_len, app_id.ptr, app_id.len)) return true;
  }
  return false;
}

_Static_assert(FEMU_APPCHECK_MAX_PROJECT_ID_BYTES == 63U && FEMU_APPCHECK_MAX_APP_ID_BYTES == 256U,
               "App Check metadata bounds must agree with the registry");

static bool ac_registration_id_ok(const ac_registry_t *reg, femu_slice_t id, bool project) {
  bool utf8 = femu_appcheck_metadata_size(id.len, project) && femu_utf8_validate(id.ptr, id.len);
  return femu_authcfg_ac_registration_id_ok(id.ptr, id.len, project, reg != NULL && reg->metadata_only, utf8);
}

static bool ac_source_id_ok(const ac_registry_t *reg, ac_registration_source_t source, femu_slice_t id, bool project) {
  if (source == AC_FROM_CONFIG) return ac_registration_id_ok(reg, id, project);
  bool utf8 = femu_utf8_validate(id.ptr, id.len);
  return femu_authcfg_ac_source_id_ok(id.ptr, id.len, project, reg != NULL && reg->metadata_only, utf8, source);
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
  bool project_ok = ac_source_id_ok(reg, source, project_id, true);
  bool number_ok = project_ok && femu_authcfg_ac_project_number(project_number.ptr, project_number.len);
  bool app_ok = number_ok && ac_source_id_ok(reg, source, app_id, false);
  femu_authcfg_ac_segments_t segments = {0};
  if (app_ok && !relaxed && digest_count <= FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP) {
    segments = femu_authcfg_ac_segments(app_id.ptr, app_id.len);
  }
  bool same = segments.valid && femu_auth_text_is(app_id.ptr + 2U, segments.number - 2U, project_number.ptr, project_number.len);
  femu_authcfg_ac_registration_t status = femu_authcfg_ac_registration(project_ok, number_ok, app_ok, digest_count, relaxed,
                                                                      segments.valid, same, reg->app_count);
  if (status != FEMU_AUTHCFG_AC_REGISTER) return femu_authcfg_ac_registration_error((uint32_t)status);
  ac_project_t *project = ac_project_by_id(reg, project_id);
  ac_project_t *numbered = ac_project_by_number(reg, project_number);
  uint32_t conflict = femu_appcheck_binding_problem(project != NULL && ac_find_app(reg, project, app_id) != NULL,
                                                    project != NULL && !femu_auth_text_is(project_number.ptr, project_number.len, (const uint8_t *)project->number, strlen(project->number)),
                                                    numbered != NULL && numbered != project,
                                                    !relaxed && ac_app_known_anywhere(reg, app_id));
  if (conflict != 0U) return femu_authcfg_ac_binding_error(conflict);

  size_t app_cap = femu_authcfg_ac_capacity(reg->app_count, reg->app_cap, 8U, SIZE_MAX / sizeof(ac_app_t));
  if (app_cap == 0U) return "out of memory";
  if (app_cap != reg->app_cap) {
    ac_app_t *grown = (ac_app_t *)realloc(reg->apps, app_cap * sizeof(ac_app_t));
    if (grown == NULL) return "out of memory";
    reg->apps = grown;
    reg->app_cap = app_cap;
  }
  if (project == NULL) {
    size_t cap = femu_authcfg_ac_capacity(reg->project_count, reg->project_cap, 4U, SIZE_MAX / sizeof(ac_project_t));
    if (cap == 0U) return "out of memory";
    if (cap != reg->project_cap) {
      ac_project_t *grown = (ac_project_t *)realloc(reg->projects, cap * sizeof(ac_project_t));
      if (grown == NULL) return "out of memory";
      reg->projects = grown;
      reg->project_cap = cap;
    }
  }
  char *id_copy = (char *)malloc(app_id.len + 1U);
  size_t bytes = femu_authcfg_ac_extent(digest_count, AC_DIGEST_BYTES, SIZE_MAX);
  uint8_t *digest_copy = bytes != 0U ? (uint8_t *)malloc(bytes) : NULL;
  uint8_t epoch[AC_EPOCH_BYTES];
  bool records = digest_count == 0U || digest_copy != NULL;
  bool random = project == NULL && id_copy != NULL && records && femu_crypto_random_bytes(epoch, sizeof(epoch));
  femu_authcfg_ac_prepare_t prepared = femu_authcfg_ac_prepared(project == NULL, id_copy != NULL, records, random);
  if (prepared != FEMU_AUTHCFG_AC_READY) {
    free(id_copy);
    free(digest_copy);
    return prepared == FEMU_AUTHCFG_AC_ENTROPY ? "no entropy for the project epoch" : "out of memory";
  }
  if (project == NULL) {
    project = &reg->projects[reg->project_count++];
    memset(project, 0, sizeof(*project));
    femu_authcfg_ac_copy_id((uint8_t *)project->id, project_id.ptr, project_id.len);
    project->id_len = (uint8_t)project_id.len;
    femu_authcfg_ac_copy_id((uint8_t *)project->number, project_number.ptr, project_number.len);
    memcpy(project->epoch, epoch, sizeof(epoch));
    project->generation = 1U;
  }
  femu_authcfg_ac_copy_id((uint8_t *)id_copy, app_id.ptr, app_id.len);
  if (bytes != 0U) memcpy(digest_copy, digests, bytes);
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
    free(capture->apps[i].replay);
    free(capture->apps[i].app_id);
    if (capture->apps[i].tokens != NULL) {
      memset(capture->apps[i].tokens, 0, femu_authcfg_ac_extent(capture->apps[i].count, sizeof(ac_dynamic_token_t), SIZE_MAX)); /* Digests */
      free(capture->apps[i].tokens);
    }
  }
  free(capture->apps);
  memset(capture, 0, sizeof(*capture));
}

static bool ac_capture_app(ac_captured_app_t *out, femu_slice_t project, femu_slice_t app_id,
                           const ac_dynamic_token_t *tokens, size_t count, const ac_replay_table_t *replay) {
  for (size_t i = 0; replay != NULL && i < AC_REPLAY_LIMIT; i++) {
    if (!replay->slots[i].occupied) continue;
    out->replay = malloc(sizeof(*out->replay));
    if (out->replay == NULL) return false;
    *out->replay = *replay;
    break;
  }
  femu_authcfg_ac_copy_size_t size = femu_authcfg_ac_copy_size(project.len, app_id.len, count, sizeof(*out->tokens), SIZE_MAX);
  if (!size.valid) return false;
  femu_authcfg_ac_copy_id((uint8_t *)out->project, project.ptr, project.len);
  out->app_id = (char *)malloc(size.name_bytes);
  out->tokens = size.token_bytes != 0U ? (ac_dynamic_token_t *)malloc(size.token_bytes) : NULL;
  if (out->app_id == NULL || (size.token_bytes != 0U && out->tokens == NULL)) return false;
  femu_authcfg_ac_copy_id((uint8_t *)out->app_id, app_id.ptr, app_id.len);
  out->app_id_len = app_id.len;
  if (size.token_bytes != 0U) memcpy(out->tokens, tokens, size.token_bytes);
  out->count = count;
  return true;
}

static bool ac_capture_read(const femu_appcheck_t *ac, const femu_slice_t *filter, ac_capture_t *out) {
  const uint8_t *needle = filter == NULL ? (const uint8_t *)"" : filter->ptr;
  size_t len = filter == NULL ? 0U : filter->len;
  size_t count = 0U;
  for (size_t i = 0U; i < ac->reg.app_count; i++) {
    const char *project = ac->reg.projects[ac->reg.apps[i].project].id;
    femu_authcfg_ac_capture_step_t step = femu_authcfg_ac_capture_step(filter != NULL, needle, len, (const uint8_t *)project,
                                                                      strlen(project), count, ac->reg.app_count);
    if (!step.valid) return false;
    count = step.next;
  }
  if (count > 0U) {
    out->apps = (ac_captured_app_t *)calloc(count, sizeof(*out->apps));
    if (out->apps == NULL) return false;
  }
  for (size_t i = 0U; i < ac->reg.app_count; i++) {
    const ac_app_t *app = &ac->reg.apps[i];
    const char *project = ac->reg.projects[app->project].id;
    size_t project_len = strlen(project);
    femu_authcfg_ac_capture_step_t step = femu_authcfg_ac_capture_step(filter != NULL, needle, len, (const uint8_t *)project,
                                                                      project_len, out->app_count, count);
    if (!step.valid) return false;
    if (!step.copy) continue;
    size_t index = out->app_count;
    out->app_count = step.next; /* A partial copy also belongs to the capture and must be freed on failure. */
    if (!ac_capture_app(&out->apps[index], femu_slice_from_bytes((const uint8_t *)project, project_len),
                        femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len),
                        app->dynamic, app->dynamic_count, &app->replay)) return false;
  }
  out->valid = true;
  return true;
}

bool femu_appcheck_capture_dynamic_tokens(femu_appcheck_t *ac, size_t slot) {
  femu_authcfg_ac_action_t action = femu_authcfg_ac_capture_action(ac != NULL, false, slot);
  if (action != FEMU_AUTHCFG_AC_CAPTURE) return action == FEMU_AUTHCFG_AC_NO_CAPTURE;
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
  femu_authcfg_ac_action_t action = femu_authcfg_ac_capture_action(femu_appcheck_is_served(ac), true, project.len);
  if (action != FEMU_AUTHCFG_AC_CAPTURE) return action == FEMU_AUTHCFG_AC_NO_CAPTURE;
  femu_appcheck_project_snapshot_t *snapshot = calloc(1U, sizeof(*snapshot));
  if (snapshot == NULL) return false;
  const char *kid = femu_appcheck_summary(ac).kid;
  if (kid != NULL) memcpy(snapshot->kid, kid, sizeof(snapshot->kid));
  femu_authcfg_ac_copy_id((uint8_t *)snapshot->project, project.ptr, project.len);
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
    /* The registration charge includes one terminator byte, absent from this fixed table. */
    if (app->replay != NULL && bytes != UINT64_MAX)
      bytes = femu_authcfg_ac_snapshot_charge(bytes - 1U, 0U, 0U, AC_REPLAY_LIMIT, sizeof(ac_replay_t));
    bytes = femu_authcfg_ac_snapshot_charge(bytes, sizeof(*app), app->app_id_len, app->count, sizeof(*app->tokens));
  }
  return bytes;
}

void femu_appcheck_project_snapshot_destroy(femu_appcheck_project_snapshot_t *snapshot) {
  if (snapshot == NULL) return;
  ac_capture_free(&snapshot->data);
  free(snapshot);
}

bool femu_appcheck_restore_dynamic_tokens(femu_appcheck_t *ac, size_t slot) {
  femu_authcfg_ac_action_t action = femu_authcfg_ac_capture_action(ac != NULL, false, slot);
  if (action != FEMU_AUTHCFG_AC_CAPTURE) return action == FEMU_AUTHCFG_AC_NO_CAPTURE;
  if (!ac->captures[slot].valid) return false;
  const ac_capture_t *capture = &ac->captures[slot];
  /* Every allocation first, so a failure leaves the registry as it was. */
  ac_dynamic_token_t **replacement = NULL;
  const ac_captured_app_t **matches = NULL;
  if (ac->reg.app_count > 0U) {
    replacement = (ac_dynamic_token_t **)calloc(ac->reg.app_count, sizeof(ac_dynamic_token_t *));
    matches = calloc(ac->reg.app_count, sizeof(*matches));
    if (replacement == NULL || matches == NULL) {
      free(replacement);
      free(matches);
      return false;
    }
  }
  bool ok = true;
  for (size_t i = 0U; ok && i < ac->reg.app_count; i++) {
    const ac_app_t *app = &ac->reg.apps[i];
    const char *project = ac->reg.projects[app->project].id;
    size_t project_len = strlen(project);
    for (size_t j = 0U; j < capture->app_count; j++) {
      const ac_captured_app_t *c = &capture->apps[j];
      if (!femu_authcfg_ac_restore_match((const uint8_t *)app->app_id, app->app_id_len, (const uint8_t *)c->app_id, c->app_id_len,
                                         (const uint8_t *)project, project_len, (const uint8_t *)c->project, strlen(c->project))) continue;
      if (c->count > 0U) {
        size_t bytes = femu_authcfg_ac_extent(c->count, sizeof(ac_dynamic_token_t), SIZE_MAX);
        replacement[i] = bytes != 0U ? (ac_dynamic_token_t *)malloc(bytes) : NULL;
        if (replacement[i] == NULL) {
          ok = false;
          break;
        }
        memcpy(replacement[i], c->tokens, bytes);
      }
      matches[i] = c;
      break;
    }
  }
  if (!ok) {
    for (size_t i = 0U; i < ac->reg.app_count; i++) free(replacement[i]);
    free(replacement);
    free(matches);
    return false;
  }
  /* Replace, never merge: a registration made after the capture disappears, one deleted after it returns, and an app
   * the capture does not name has none. The sequence of the next registration is kept, so no ID is reused. */
  for (size_t i = 0U; i < ac->reg.app_count; i++) {
    ac_app_t *app = &ac->reg.apps[i];
    if (app->dynamic != NULL) memset(app->dynamic, 0, femu_authcfg_ac_extent(app->dynamic_count, sizeof(*app->dynamic), SIZE_MAX));
    free(app->dynamic);
    app->dynamic = replacement[i];
    app->dynamic_count = matches[i] != NULL ? matches[i]->count : 0U;
    if (matches[i] != NULL && matches[i]->replay != NULL) app->replay = *matches[i]->replay;
    else memset(&app->replay, 0, sizeof(app->replay));
  }
  free(replacement);
  free(matches);
  return true;
}

void femu_appcheck_drop_dynamic_tokens_capture(femu_appcheck_t *ac, size_t slot) {
  if (femu_authcfg_ac_capture_action(ac != NULL, false, slot) != FEMU_AUTHCFG_AC_CAPTURE) return;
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
  femu_authcfg_ac_modes_t modes = femu_authcfg_ac_modes(ac->reg.enabled, ac->reg.modes[0] != FEMU_APPCHECK_MODE_OFF,
      ac->reg.modes[1] != FEMU_APPCHECK_MODE_OFF, ac->reg.modes[2] != FEMU_APPCHECK_MODE_OFF,
      ac->reg.modes[3] != FEMU_APPCHECK_MODE_OFF);
  femu_authcfg_ac_selection_t selection = femu_authcfg_ac_selection(ac->reg.has_block, ac->reg.open_exchange, profile_implicit,
      ac->reg.enabled_named, ac->reg.enabled, modes.active, targets);
  ac->targets = targets;
  ac->reg.open_exchange = selection.open_exchange;
  ac->served = selection.served;
}

femu_appcheck_mode_t femu_appcheck_service_mode(const femu_appcheck_t *ac, femu_appcheck_service_t service) {
  if (ac == NULL) return FEMU_APPCHECK_MODE_OFF;
  const uint8_t configured = service == FEMU_APPCHECK_SVC_DATABASE ? (uint8_t)ac->reg.modes[3] :
      (unsigned)service <= (unsigned)FEMU_APPCHECK_SVC_STORAGE ? (uint8_t)ac->reg.modes[(size_t)service] : 0U;
  return (femu_appcheck_mode_t)femu_appcheck_effective_mode((uint8_t)service, ac->reg.enabled, configured);
}

femu_appcheck_mode_t femu_appcheck_selected_mode(const femu_appcheck_t *ac, femu_appcheck_service_t service) {
  bool served = femu_appcheck_is_served(ac);
  uint8_t mode = served && (unsigned)service < FEMU_APPCHECK_SVC_COUNT ? (uint8_t)femu_appcheck_service_mode(ac, service) : 0U;
  return (femu_appcheck_mode_t)femu_authcfg_ac_selected_mode(served, served ? ac->targets : 0U, (uint32_t)service, mode);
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
    bool included = includes(ctx, femu_slice_from_cstr(ac->reg.projects[i].id));
    femu_authcfg_ac_reset_task_t task = femu_authcfg_ac_reset_task(included, epochs != NULL, ac->reg.project_count,
                                                                  sizeof(*epochs), SIZE_MAX);
    if (task == FEMU_AUTHCFG_AC_EXCLUDED) continue;
    if (task == FEMU_AUTHCFG_AC_NO_ROOM) return false;
    if (task == FEMU_AUTHCFG_AC_RESERVE) {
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
    for (size_t i = 0; i < ac->reg.app_count; i++) {
      ac_app_t *app = &ac->reg.apps[i];
      if (epochs[app->project].included) memset(&app->replay, 0, sizeof(app->replay));
    }
    free(epochs);
  }
  for (size_t i = 0U; i < ac->observed_count;) {
    femu_slice_t project = femu_slice_from_cstr(ac->observed[i].project);
    size_t before = ac->observed_count;
    if (includes(ctx, project)) ac_clear_project_observations(ac, project);
    i = femu_authcfg_ac_reset_next(i, before, ac->observed_count);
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
  /* A world clone has its own key. Parent registrations cannot be consumed there
   * and must not occupy the child's limited-token capacity. */
  const char *kid = femu_appcheck_summary(ac).kid;
  bool same_key = kid != NULL && strcmp(kid, snapshot->kid) == 0;
  ac_capture_t *copy = &restore->copy.data;
  if (snapshot->data.app_count > 0U) {
    size_t bytes = femu_authcfg_ac_extent(snapshot->data.app_count, sizeof(*copy->apps), SIZE_MAX);
    copy->apps = bytes != 0U ? calloc(1U, bytes) : NULL;
    if (copy->apps == NULL) {
      free(restore);
      return false;
    }
  }
  for (size_t i = 0U; i < snapshot->data.app_count; i++) {
    const ac_captured_app_t *app = &snapshot->data.apps[i];
    if (!ac_capture_app(&copy->apps[copy->app_count++], project,
                        femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len), app->tokens, app->count, same_key ? app->replay : NULL)) {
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
    femu_authcfg_ac_removal_t removal = femu_authcfg_ac_removal(i, ac->observed_count, sizeof(*entry), SIZE_MAX);
    if (!removal.valid) return;
    free(entry->ring);
    free(entry->counters);
    memmove(entry, entry + 1U, removal.move);
    ac->observed_count = removal.count;
    memset(&ac->observed[removal.count], 0, sizeof(*entry));
    return;
  }
}

bool femu_appcheck_prepare_session_transition(femu_appcheck_t *ac, femu_slice_t project,
                                             femu_appcheck_project_restore_t **out) {
  *out = NULL;
  femu_authcfg_ac_action_t action = femu_authcfg_ac_capture_action(femu_appcheck_is_served(ac), true, project.len);
  if (action != FEMU_AUTHCFG_AC_CAPTURE) return action == FEMU_AUTHCFG_AC_NO_CAPTURE;
  if (ac_project_by_id(&ac->reg, project) == NULL && ac_observed_find(ac, project) == NULL) return true;
  femu_appcheck_project_snapshot_t empty = {0};
  femu_authcfg_ac_copy_id((uint8_t *)empty.project, project.ptr, project.len);
  return femu_appcheck_prepare_project_restore(ac, &empty, out);
}

void femu_appcheck_commit_session_refresh(femu_appcheck_t *ac, femu_appcheck_project_restore_t *prepared) {
  if (prepared == NULL) return;
  femu_slice_t project = femu_slice_from_cstr(prepared->copy.project);
  if (prepared->rotate) {
    ac_project_t *owner = ac_project_by_id(&ac->reg, project);
    ac_install_project_epoch(owner, prepared->epoch);
    for (size_t i = 0; i < ac->reg.app_count; i++) {
      ac_app_t *app = &ac->reg.apps[i];
      if (&ac->reg.projects[app->project] == owner) memset(&app->replay, 0, sizeof(app->replay));
    }
  }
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
    if (app->dynamic != NULL) memset(app->dynamic, 0, femu_authcfg_ac_extent(app->dynamic_count, sizeof(*app->dynamic), SIZE_MAX));
    free(app->dynamic);
    app->dynamic = NULL;
    app->dynamic_count = 0U;
    memset(&app->replay, 0, sizeof(app->replay));
    for (size_t j = 0U; j < restore->copy.data.app_count; j++) {
      ac_captured_app_t *captured = &restore->copy.data.apps[j];
      if (!femu_auth_text_is((const uint8_t *)captured->app_id, captured->app_id_len,
                              (const uint8_t *)app->app_id, app->app_id_len)) continue;
      if (captured->replay != NULL) app->replay = *captured->replay;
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
  femu_appcheck_hex(p->epoch, AC_EPOCH_BYTES, (uint8_t *)out, 33U);
  return true;
}

/* --- Configuration --- */

static bool ac_fail(char *err, size_t err_cap, const char *message) {
  if (err != NULL && err_cap > 0U) {
    const uint8_t *prefix = (const uint8_t *)"appCheck: ";
    size_t used = femu_authcfg_ac_diagnostic_part((uint8_t *)err, err_cap, 0U, prefix, sizeof("appCheck: ") - 1U);
    (void)femu_authcfg_ac_diagnostic_part((uint8_t *)err, err_cap, used, (const uint8_t *)message, strlen(message));
  }
  return false;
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
    femu_authcfg_ac_app_field_t field = femu_authcfg_ac_app_field((uint32_t)v->kind,
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"projectId", sizeof("projectId") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"projectNumber", sizeof("projectNumber") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"appId", sizeof("appId") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"enabled", sizeof("enabled") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"debugTokenSha256", sizeof("debugTokenSha256") - 1U));
    if (field == FEMU_AUTHCFG_AC_PROJECT_ID) {
      project_id = v->u.str_val;
      has_project = true;
    } else if (field == FEMU_AUTHCFG_AC_PROJECT_NUMBER) {
      project_number = v->u.str_val;
      has_number = true;
    } else if (field == FEMU_AUTHCFG_AC_APP_ID) {
      app_id = v->u.str_val;
      has_app = true;
    } else if (field == FEMU_AUTHCFG_AC_APP_ENABLED) {
      enabled = v->u.bool_val;
    } else if (field == FEMU_AUTHCFG_AC_DIGESTS) {
      digests = v;
    } else {
      return "an apps entry has an unknown key or a value of the wrong type";
    }
  }
  size_t count = digests != NULL ? digests->u.array_val.count : 0U;
  const char *problem = femu_authcfg_ac_row_error(has_project, has_number, has_app, count);
  if (problem != NULL) return problem;
  size_t bytes = femu_authcfg_ac_extent(count, AC_DIGEST_BYTES, SIZE_MAX);
  uint8_t *raw = bytes != 0U ? (uint8_t *)malloc(bytes) : NULL;
  if (count > 0U && raw == NULL) return "out of memory";
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *d = &digests->u.array_val.items[i];
    size_t offset = femu_authcfg_ac_digest_offset(i, count);
    if (d->kind != FEMU_JSON_STRING || offset >= bytes ||
        !femu_appcheck_digest(d->u.str_val.ptr, d->u.str_val.len, raw + offset, AC_DIGEST_BYTES)) {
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
    femu_authcfg_ac_section_t item = femu_authcfg_ac_section((uint32_t)v->kind,
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"enabled", sizeof("enabled") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"tokenSigning", sizeof("tokenSigning") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"tokenTtlSeconds", sizeof("tokenTtlSeconds") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"debugTokens", sizeof("debugTokens") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"storageServerRequests", sizeof("storageServerRequests") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"services", sizeof("services") - 1U),
        femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"apps", sizeof("apps") - 1U));
    if (!item.valid) return femu_authcfg_ac_field_error((uint32_t)item.field);
    if (item.field == FEMU_AUTHCFG_AC_ENABLED) {
      reg->enabled = v->u.bool_val;
      reg->enabled_named = true;
    } else if (item.field == FEMU_AUTHCFG_AC_SIGNING) {
      if (!femu_auth_text_is(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"instance-rsa", sizeof("instance-rsa") - 1U)) {
        return femu_authcfg_ac_field_error((uint32_t)item.field);
      }
    } else if (item.field == FEMU_AUTHCFG_AC_TTL) {
      if (!femu_appcheck_ttl_valid(v->u.int64_val)) return femu_authcfg_ac_field_error((uint32_t)item.field);
      reg->ttl_seconds = v->u.int64_val;
    } else if (item.field == FEMU_AUTHCFG_AC_DEBUG || item.field == FEMU_AUTHCFG_AC_STORAGE) {
      bool storage = item.field == FEMU_AUTHCFG_AC_STORAGE;
      uint8_t setting = femu_authcfg_ac_setting(v->u.str_val.ptr, v->u.str_val.len, storage);
      if (setting > 1U) return femu_authcfg_ac_field_error((uint32_t)item.field);
      if (storage) reg->storage_loopback = setting != 0U;
      else reg->open_exchange = setting != 0U;
    } else if (item.field == FEMU_AUTHCFG_AC_SERVICES) {
      for (size_t j = 0U; j < v->u.object_val.count; j++) {
        const femu_json_member_t *member = &v->u.object_val.members[j];
        uint8_t slot = femu_authcfg_ac_service_slot(member->key.ptr, member->key.len);
        if (slot >= 3U && !femu_slice_eq(member->key, femu_slice_from_cstr("database")))
          return "services knows auth, firestore, storage and database";
        const femu_json_val_t *mode = member->value;
        uint8_t value = mode->kind == FEMU_JSON_STRING ? femu_authcfg_ac_service_mode(mode->u.str_val.ptr, mode->u.str_val.len) : 3U;
        if (slot == 3U && mode->kind == FEMU_JSON_STRING) {
          femu_slice_t text = mode->u.str_val;
          value = femu_database_mode(femu_slice_eq(text, femu_slice_from_cstr("off")),
                                            femu_slice_eq(text, femu_slice_from_cstr("metrics")),
                                            femu_slice_eq(text, femu_slice_from_cstr("enforced")));
          if (value >= 3U) return "database mode must be off, metrics or enforced";
        }
        if (value >= 3U) return "a service mode is \"off\", \"unenforced\" or \"enforced\"";
        reg->modes[slot] = (femu_appcheck_mode_t)value;
      }
    } else if (item.field == FEMU_AUTHCFG_AC_APPS) {
      for (size_t j = 0U; j < v->u.array_val.count; j++) {
        const char *refusal = ac_configure_app(reg, &v->u.array_val.items[j]);
        if (refusal != NULL) return refusal;
      }
    }
  }
  femu_authcfg_ac_modes_t modes = femu_authcfg_ac_modes(reg->enabled, reg->modes[0] != FEMU_APPCHECK_MODE_OFF,
      reg->modes[1] != FEMU_APPCHECK_MODE_OFF, reg->modes[2] != FEMU_APPCHECK_MODE_OFF,
      reg->modes[3] != FEMU_APPCHECK_MODE_OFF);
  return modes.valid ? NULL : "a service mode other than \"off\" needs enabled: true";
}

bool femu_appcheck_inspect_config(const femu_json_val_t *section, unsigned targets, bool implicit,
                                  femu_appcheck_config_visitor_t visit, void *context, char *err, size_t err_cap) {
  femu_appcheck_t *view = visit == NULL ? NULL : femu_appcheck_create();
  const char *error = femu_authcfg_ac_view_error(visit != NULL, view != NULL);
  if (error != NULL) return ac_fail(err, err_cap, error);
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
  bool object = femu_json_parse(config_json, &arena, &doc) == FEMU_JSON_OK && doc.kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *section = object ? femu_json_object_get(&doc, femu_slice_from_cstr("appCheck")) : NULL;
  bool schema = object && section == NULL && femu_json_object_get(&doc, femu_slice_from_cstr("schemaVersion")) != NULL;
  femu_authcfg_ac_root_t root = femu_authcfg_ac_root(object, section != NULL, object ? doc.u.object_val.count : 0U, schema);
  if (root == FEMU_AUTHCFG_AC_INVALID_DOC) refusal = "the configuration must be one JSON object";
  else if (root == FEMU_AUTHCFG_AC_BARE) refusal = ac_configure_section(&fresh, &doc);
  else if (root == FEMU_AUTHCFG_AC_WRAPPED) refusal = ac_configure_section(&fresh, section);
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


static ac_observed_project_t *ac_observed_find(femu_appcheck_t *ac, femu_slice_t project) {
  for (size_t i = 0U; i < ac->observed_count; i++) {
    if (femu_auth_text_is(project.ptr, project.len, (const uint8_t *)ac->observed[i].project, strlen(ac->observed[i].project))) return &ac->observed[i];
  }
  return NULL;
}

/* A full table evicts the oldest unregistered project. Registered projects keep their rings. */
static ac_observed_project_t *ac_observed_open(femu_appcheck_t *ac, femu_slice_t project) {
  if (!femu_appcheck_metadata_size(project.len, true) ||
      !femu_appcheck_text_ok(project.ptr, project.len, project.len, femu_utf8_validate(project.ptr, project.len))) {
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
    uint64_t touch[FEMU_APPCHECK_MAX_OBSERVED_PROJECTS];
    uint8_t known[FEMU_APPCHECK_MAX_OBSERVED_PROJECTS];
    for (size_t i = 0U; i < FEMU_APPCHECK_MAX_OBSERVED_PROJECTS; i++) {
      touch[i] = ac->observed[i].touched;
      known[i] = ac_project_by_id(&ac->reg, femu_slice_from_cstr(ac->observed[i].project)) != NULL;
    }
    size_t victim = femu_authcfg_ac_lru(touch, known, FEMU_APPCHECK_MAX_OBSERVED_PROJECTS);
    if (victim == FEMU_APPCHECK_MAX_OBSERVED_PROJECTS) {
      free(ring);
      return NULL;
    }
    entry = &ac->observed[victim];
    free(entry->ring);
    free(entry->counters);
  }
  memset(entry, 0, sizeof(*entry));
  femu_authcfg_ac_copy_id((uint8_t *)entry->project, project.ptr, project.len);
  entry->ring = ring;
  return entry;
}

static bool ac_counter_insert(ac_observed_project_t *entry, const ac_counter_t *key) {
  size_t cap = femu_authcfg_ac_capacity(entry->counter_count, entry->counter_cap, 8U, FEMU_APPCHECK_MAX_COUNTER_KEYS_PER_PROJECT);
  if (cap == 0U) return false;
  if (cap != entry->counter_cap) {
    size_t bytes = femu_authcfg_ac_extent(cap, sizeof(*entry->counters), SIZE_MAX);
    ac_counter_t *grown = bytes != 0U ? (ac_counter_t *)realloc(entry->counters, bytes) : NULL;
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
  size_t index = entry->counter_count == 0U ? 0U : ac_counter_find(entry->counters, entry->counter_count, &key);
  if (index == entry->counter_count) {
    if (ac_counter_insert(entry, &key)) return;
    /* A full table or an allocation failure folds the observation into the key without an identity. */
    memset(key.app_id, 0, sizeof(key.app_id));
    femu_authcfg_ac_app_label((uint8_t *)key.app_id, (const uint8_t *)"", 0U);
    memset(key.function, 0, sizeof(key.function));
    key.has_function = false;
    index = entry->counter_count == 0U ? 0U : ac_counter_find(entry->counters, entry->counter_count, &key);
    if (index == entry->counter_count) {
      (void)ac_counter_insert(entry, &key);
      return;
    }
  }
  entry->counters[index].count = femu_auth_quota_sat_inc(entry->counters[index].count);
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
  (void)femu_appcheck_copy_label(operation.ptr, operation.len, (uint8_t *)obs.operation, sizeof(obs.operation));
  femu_authcfg_ac_app_label((uint8_t *)obs.app_id, app_id.len == 0U ? (const uint8_t *)"" : app_id.ptr, app_id.len);
  obs.at = at;
  const ac_project_t *known = ac_project_by_id(&ac->reg, project);
  obs.generation = known != NULL ? known->generation : 0U;
  femu_authcfg_ac_ring_t next = femu_authcfg_ac_ring_append(entry->head, entry->count, ac->next_touch);
  ac->next_touch = next.touch;
  entry->touched = next.touch;
  ac_count(entry, &obs);
  entry->ring[next.slot] = obs;
  entry->count = next.count;
  entry->head = next.head;
}

static int ac_counter_cmp(const void *a, const void *b) {
  const ac_counter_t *x = (const ac_counter_t *)a;
  const ac_counter_t *y = (const ac_counter_t *)b;
  uint8_t first = femu_authcfg_ac_service_rank(x->service);
  uint8_t second = femu_authcfg_ac_service_rank(y->service);
  size_t at;
  int32_t app = first == second ? femu_authcfg_ac_label_order((const uint8_t *)x->app_id, (const uint8_t *)y->app_id,
                                                             sizeof(x->app_id), &at) : 0;
  int32_t name = first == second && app == 0 && x->has_function == y->has_function
                     ? femu_authcfg_ac_label_order((const uint8_t *)x->function, (const uint8_t *)y->function, sizeof(x->function), &at)
                     : 0;
  return femu_authcfg_ac_counter_order(first, second, app, x->has_function, y->has_function, name, x->category, y->category,
                                       x->admitted, y->admitted);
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
  uint8_t decimal[20] = {0};
  size_t start = ac_put_u64(decimal, known != NULL ? known->generation : 0U);
  (void)femu_sbuf_put(&b, decimal + start, sizeof(decimal) - start);
  (void)femu_sbuf_puts(&b, ",\"counters\":[");
  if (entry != NULL && entry->counter_count > 0U) {
    qsort(entry->counters, entry->counter_count, sizeof(ac_counter_t), ac_counter_cmp);
    for (size_t i = 0U; i < entry->counter_count; i++) {
      const ac_counter_t *c = &entry->counters[i];
      if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_puts(&b, "{\"service\":\"");
      (void)femu_sbuf_puts(&b, femu_appcheck_service_label(c->service));
      (void)femu_sbuf_puts(&b, "\",\"appId\":");
      (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(c->app_id));
      (void)femu_sbuf_puts(&b, ",\"function\":");
      if (c->has_function) (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(c->function));
      else (void)femu_sbuf_puts(&b, "null");
      (void)femu_sbuf_puts(&b, ",\"category\":\"");
      (void)femu_sbuf_puts(&b, femu_appcheck_category_label(c->category));
      (void)femu_sbuf_puts(&b, c->admitted ? "\",\"outcome\":\"admitted\",\"count\":" : "\",\"outcome\":\"denied\",\"count\":");
      start = ac_put_u64(decimal, c->count);
      (void)femu_sbuf_put(&b, decimal + start, sizeof(decimal) - start);
      (void)femu_sbuf_put_byte(&b, '}');
    }
  }
  (void)femu_sbuf_puts(&b, "],\"observations\":[");
  for (size_t i = 0U; entry != NULL && i < entry->count; i++) {
    const ac_observation_t *o = &entry->ring[femu_authcfg_ac_ring_at(entry->head, i)];
    char at[FEMU_RFC3339_MAX_BYTES];
    (void)femu_format_rfc3339(o->at, false, at, NULL);
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_puts(&b, "{\"service\":\"");
    (void)femu_sbuf_puts(&b, femu_appcheck_service_label(o->service));
    (void)femu_sbuf_puts(&b, "\",\"transport\":\"");
    (void)femu_sbuf_puts(&b, o->transport != NULL ? o->transport : "http");
    (void)femu_sbuf_puts(&b, "\",\"operation\":");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(o->operation));
    (void)femu_sbuf_puts(&b, ",\"mode\":\"");
    (void)femu_sbuf_puts(&b, o->service == FEMU_APPCHECK_SVC_DATABASE && o->mode == 1U ? "metrics" : femu_appcheck_mode_label(o->mode));
    (void)femu_sbuf_puts(&b, "\",\"category\":\"");
    (void)femu_sbuf_puts(&b, femu_appcheck_category_label(o->category));
    (void)femu_sbuf_puts(&b, "\",\"reason\":");
    if (o->failure != (uint8_t)FEMU_APPCHECK_FAIL_NONE) {
      (void)femu_sbuf_put_byte(&b, '"');
      (void)femu_sbuf_puts(&b, femu_appcheck_failure_code((uint8_t)o->failure));
      (void)femu_sbuf_put_byte(&b, '"');
    } else {
      (void)femu_sbuf_puts(&b, "null");
    }
    (void)femu_sbuf_puts(&b, ",\"appId\":");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(o->app_id));
    (void)femu_sbuf_puts(&b, ",\"at\":\"");
    (void)femu_sbuf_puts(&b, at);
    (void)femu_sbuf_puts(&b, "\",\"policyGeneration\":");
    start = ac_put_u64(decimal, o->generation);
    (void)femu_sbuf_put(&b, decimal + start, sizeof(decimal) - start);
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
  femu_appcheck_hex(digest, 8U, (uint8_t *)ac->kid + 18U, sizeof(ac->kid) - 18U);
  atomic_store_explicit(&ac->key_state, AC_KEY_READY, memory_order_release);
  return true;
}

static void *ac_prewarm_key(void *ctx) {
  (void)ac_generate_key(ctx);
  return NULL;
}

bool femu_appcheck_prewarm(femu_appcheck_t *ac) {
  uint32_t action = femu_authcfg_ac_prewarm_action((uint8_t)ac_key_state(ac));
  if (action != 0U) return action == 1U;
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
  uint32_t action = femu_authcfg_ac_ensure_key_action((uint8_t)ac_key_state(ac));
  return action == 0U ? ac_generate_key(ac) : action == 1U;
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
  size_t cap = femu_authcfg_ac_sign_buf_cap(h64.len, p64.len);
  if (cap == 0U) return false;
  size_t signed_len = h64.len + 1U + p64.len;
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
                     ac_replay_t *registration,
                     femu_arena_t *arena,
                     femu_slice_t *out_token) {
  char epoch[2U * AC_EPOCH_BYTES + 1U];
  femu_appcheck_hex(project->epoch, AC_EPOCH_BYTES, (uint8_t *)epoch, sizeof(epoch));
  if (project->jti_counter == UINT64_MAX) return false;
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
  if (registration != NULL) (void)femu_sbuf_puts(&b, "\"limitedUse\":true,");
  snprintf(text, sizeof(text), "\"jti\":\"%s-%llu\",\"sub\":", epoch, (unsigned long long)counter);
  (void)femu_sbuf_puts(&b, text);
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len));
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t payload;
  if (!femu_sbuf_finish_arena(&b, &payload)) return false;
  if (!femu_appcheck_sign_payload(ac, payload, arena, out_token)) return false;
  if (registration != NULL) {
    femu_sha256(payload, registration->digest);
    registration->expiry = exp;
    registration->occupied = true;
  }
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
      uint64_t v = femu_authcfg_ac_synthetic_project_num(digest);
      snprintf(number, sizeof(number), "%llu", (unsigned long long)v);
      number_slice = femu_slice_from_cstr(number);
    }
    if (ac_register_app(&ac->reg, project_id, number_slice, app_id, true, NULL, 0U, AC_FROM_TEST_MINT, &app) != NULL) return false;
    project = &ac->reg.projects[app->project];
  }
  return ac_issue(ac, project, app, iat_seconds, exp_seconds, NULL, arena, out_token);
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
    if (item->kind != FEMU_JSON_STRING) continue;
    if (femu_authcfg_ac_concat_eq(item->u.str_val.ptr, item->u.str_val.len,
                                  (const uint8_t *)prefix, pn, (const uint8_t *)suffix, sn)) {
      return true;
    }
  }
  return false;
}

/* The one verifier. `allow_future_iat` is the Admin SDK policy (reference `AdminPolicy::OWNER_RULINGS`, `D3`): a
 * token issued after the clock verifies, as production does not compare `iat` with the clock. */
static femu_appcheck_failure_t ac_verify_token_with(femu_appcheck_t *ac,
                                                    femu_slice_t token,
                                                    femu_slice_t project_id,
                                                    femu_i128_t now,
                                                    bool allow_future_iat, bool **consumption,
                                                    femu_arena_t *arena,
                                                    femu_slice_t *out_app_id,
                                                    femu_slice_t *out_claims_json) {
  size_t dot0 = 0U, dot1 = 0U;
  if (ac == NULL || !femu_authcfg_ac_jwt_dots(token.ptr, token.len, &dot0, &dot1)) return FEMU_APPCHECK_FAIL_MALFORMED;
  femu_slice_t h64 = femu_slice_from_bytes(token.ptr, dot0);
  femu_slice_t p64 = femu_slice_from_bytes(token.ptr + dot0 + 1U, dot1 - dot0 - 1U);
  femu_slice_t s64 = ac_tail(token, dot1 + 1U);

  /* Header: the algorithm is fixed before any key is touched, so neither `none` nor a symmetric
   * algorithm keyed with the public key can be selected by the token. */
  femu_slice_t header_raw;
  femu_json_val_t header;
  if (femu_base64url_decode(h64, arena, &header_raw) != FEMU_CRYPTO_OK ||
      femu_json_parse(header_raw, arena, &header) != FEMU_JSON_OK || header.kind != FEMU_JSON_OBJECT) {
    return FEMU_APPCHECK_FAIL_MALFORMED;
  }
  const femu_json_val_t *alg = ac_member(&header, "alg", FEMU_JSON_STRING);
  bool alg_ok = alg != NULL && femu_auth_text_is(alg->u.str_val.ptr, alg->u.str_val.len, (const uint8_t *)"RS256", sizeof("RS256") - 1U);
  const femu_json_val_t *typ = alg_ok ? ac_member(&header, "typ", FEMU_JSON_STRING) : NULL;
  bool typ_ok = typ != NULL && femu_auth_text_is(typ->u.str_val.ptr, typ->u.str_val.len, (const uint8_t *)"JWT", sizeof("JWT") - 1U);
  bool key_ok = alg_ok && typ_ok && ac_ensure_key(ac);
  const femu_json_val_t *kid = key_ok ? ac_member(&header, "kid", FEMU_JSON_STRING) : NULL;
  bool kid_ok = kid != NULL && femu_auth_text_is(kid->u.str_val.ptr, kid->u.str_val.len, (const uint8_t *)ac->kid, strlen(ac->kid));
  uint32_t hdr_fail = femu_authcfg_ac_jwt_header_check(alg != NULL, alg_ok, typ != NULL, typ_ok, key_ok, kid != NULL, kid_ok);
  if (hdr_fail != 0U) return (femu_appcheck_failure_t)hdr_fail;

  /* Signature, over the bytes as presented. No claim is read before it holds. */
  femu_slice_t sig;
  if (femu_base64url_decode(s64, arena, &sig) != FEMU_CRYPTO_OK || sig.len != FEMU_RSA2048_BYTES ||
      !femu_rsa2048_verify_pkcs1_sha256(ac->modulus, femu_slice_from_bytes(token.ptr, dot1), sig)) {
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
  const int64_t now_seconds = femu_services_i128_to_ts(now).seconds;
  uint32_t time_fail = femu_authcfg_ac_jwt_time_check(iat != NULL, exp != NULL,
                                                      iat != NULL ? iat->u.int64_val : 0,
                                                      exp != NULL ? exp->u.int64_val : 0,
                                                      now_seconds, allow_future_iat);
  if (time_fail != 0U) return (femu_appcheck_failure_t)time_fail;

  const ac_project_t *project = ac_project_by_id(&ac->reg, project_id);
  const femu_json_val_t *iss = project != NULL ? ac_member(&claims, "iss", FEMU_JSON_STRING) : NULL;
  bool has_iss_prefix = iss != NULL && femu_svc_prefix(iss->u.str_val.ptr, iss->u.str_val.len, (const uint8_t *)AC_ISSUER_PREFIX, strlen(AC_ISSUER_PREFIX));
  femu_slice_t issuer_number = has_iss_prefix ? ac_tail(iss->u.str_val, sizeof(AC_ISSUER_PREFIX) - 1U) : femu_slice_from_bytes(NULL, 0U);
  bool number_eq = has_iss_prefix && femu_auth_text_is(issuer_number.ptr, issuer_number.len, (const uint8_t *)project->number, strlen(project->number));
  bool known_number = has_iss_prefix && !number_eq && ac_project_by_number(&ac->reg, issuer_number) != NULL;
  uint32_t iss_fail = femu_authcfg_ac_jwt_issuer_check(project != NULL, iss != NULL, has_iss_prefix, number_eq, known_number);
  if (iss_fail != 0U) return (femu_appcheck_failure_t)iss_fail;

  const femu_json_val_t *aud = ac_member(&claims, "aud", FEMU_JSON_ARRAY);
  bool aud_ok = aud != NULL && ac_array_has_string(aud, "projects/", project->number) && ac_array_has_string(aud, "projects/", project->id);
  const femu_json_val_t *sub = aud_ok ? ac_member(&claims, "sub", FEMU_JSON_STRING) : NULL;
  ac_app_t *app = (sub != NULL && sub->u.str_val.len > 0U) ? ac_find_app(&ac->reg, project, sub->u.str_val) : NULL;
  bool known_anywhere = (sub != NULL && sub->u.str_val.len > 0U && app == NULL) && ac_app_known_anywhere(&ac->reg, sub->u.str_val);
  bool epoch_ok = false;
  if (app != NULL && app->enabled) {
    char epoch[2U * AC_EPOCH_BYTES + 1U];
    femu_appcheck_hex(project->epoch, AC_EPOCH_BYTES, (uint8_t *)epoch, sizeof(epoch));
    const femu_json_val_t *claimed_epoch = ac_member(&claims, "fireemu_epoch", FEMU_JSON_STRING);
    epoch_ok = claimed_epoch != NULL && femu_ct_slice_eq(claimed_epoch->u.str_val, femu_slice_from_cstr(epoch));
  }
  bool *used = NULL;
  const femu_json_val_t *limited = ac_member(&claims, "limitedUse", FEMU_JSON_BOOL);
  bool single = limited != NULL && limited->u.bool_val;
  if (single && app != NULL && app->enabled) {
    uint8_t digest[AC_DIGEST_BYTES];
    femu_sha256(payload_raw, digest);
    for (size_t i = 0; i < AC_REPLAY_LIMIT; i++) {
      ac_replay_t *slot = &app->replay.slots[i];
      if (slot->occupied && memcmp(slot->digest, digest, sizeof(digest)) == 0) {
        used = &slot->used;
        break;
      }
    }
  }
  /* A restored limited token is bound to its exact captured payload across epoch rotation. */
  epoch_ok = femu_authcfg_ac_replay_valid(single, used != NULL, epoch_ok);
  const femu_json_val_t *jti = epoch_ok ? ac_member(&claims, "jti", FEMU_JSON_STRING) : NULL;
  uint32_t app_fail = femu_authcfg_ac_jwt_app_check(aud != NULL, aud_ok, sub != NULL, sub != NULL ? sub->u.str_val.len : 0U,
                                                    app != NULL, known_anywhere, app != NULL && app->enabled, epoch_ok,
                                                    jti != NULL, jti != NULL ? jti->u.str_val.len : 0U);
  if (app_fail != 0U) return (femu_appcheck_failure_t)app_fail;
  if (consumption != NULL) *consumption = used;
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
  return ac_verify_token_with(ac, token, project_id, now, false, NULL, arena, out_app_id, out_claims_json);
}

/* --- Admin SDK verification (reference `fireemu-core-app-check/src/admin.rs` and
 * `fireemu-adapter-functions/src/admin_app_check.rs`) --- */

const char *femu_appcheck_verify_for_admin(femu_appcheck_t *ac,
                                           femu_slice_t runner_project,
                                           femu_slice_t project_id,
                                           femu_slice_t token,
                                           femu_i128_t now,
                                           femu_arena_t *arena, bool **consumption) {
  uint32_t pre = femu_authcfg_ac_admin_verify_precheck(femu_appcheck_is_served(ac), femu_slice_eq(project_id, runner_project));
  if (pre == 1U) return FEMU_APPCHECK_ADMIN_UNAVAILABLE;
  if (pre == 2U) return "no-matching-kid";
  femu_slice_t app_id = femu_slice_from_cstr("");
  femu_appcheck_failure_t failure = ac_verify_token_with(ac, token, project_id, now, true, consumption, arena, &app_id, NULL);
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
  const femu_json_val_t *id = (frame != NULL && frame->kind == FEMU_JSON_OBJECT) ? ac_frame_string(frame, "requestId") : NULL;
  const femu_json_val_t *project = id != NULL ? ac_frame_string(frame, "projectId") : NULL;
  const femu_json_val_t *token = id != NULL ? ac_frame_string(frame, "token") : NULL;
  uint32_t action = femu_authcfg_ac_admin_frame_check(frame != NULL && frame->kind == FEMU_JSON_OBJECT,
                                                      id != NULL, id != NULL ? id->u.str_val.len : 0U,
                                                      project != NULL, project != NULL ? project->u.str_val.len : 0U,
                                                      token != NULL, token != NULL ? token->u.str_val.len : 0U);
  if (action == 0U) return false; /* Nothing to answer: the runner's own deadline fails the call */
  bool *used = NULL;
  const femu_json_val_t *consume = id != NULL ? ac_member(frame, "consume", FEMU_JSON_BOOL) : NULL;
  const char *reason = action == 1U ? "malformed"
                                    : femu_appcheck_verify_for_admin(ac, runner_project, project->u.str_val, token->u.str_val, now, arena, &used);
  /* The members in key order, as the JSON writer keeps an object: `ok`, `reason`, `requestId`, `type`. */
  femu_json_val_t values[4];
  femu_json_member_t members[4];
  size_t n = 0U;
  if (reason == NULL && consume != NULL && consume->u.bool_val) {
    values[2].kind = FEMU_JSON_BOOL;
    values[2].u.bool_val = used != NULL && *used;
    members[n].key = femu_slice_from_cstr("alreadyConsumed");
    members[n++].value = &values[2];
  }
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
  if (femu_json_write(&reply, arena, out_reply) != FEMU_JSON_OK) return false;
  if (reason == NULL && consume != NULL && consume->u.bool_val && used != NULL) (void)femu_authcfg_ac_consume(used);
  return true;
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
  femu_authcfg_ac_check_t check = femu_authcfg_ac_header_check(ac != NULL && d.mode != FEMU_APPCHECK_MODE_OFF,
                                                               bypass != FEMU_APPCHECK_BYPASS_NONE, header_value_count);
  if (check == FEMU_AUTHCFG_AC_DISABLED) {
    *out_decision = d;
    return;
  }
  femu_slice_t app_id = d.app_id;
  femu_slice_t claims = d.claims_json;
  if (check == FEMU_AUTHCFG_AC_VERIFY) {
    if (!femu_appcheck_header_value_ok(header_values[0].ptr, header_values[0].len, FEMU_APPCHECK_MAX_TOKEN_BYTES)) {
      check = FEMU_AUTHCFG_AC_MALFORMED;
    } else {
      d.failure = ac_verify_token_with(ac, header_values[0], project_id, now, false, &d.consumption, arena, &app_id, &claims);
    }
  }
  femu_authcfg_ac_result_t result = femu_authcfg_ac_admission(d.mode == FEMU_APPCHECK_MODE_ENFORCED, check, (uint32_t)d.failure);
  d.allowed = result.allowed;
  d.failure = (femu_appcheck_failure_t)result.failure;
  d.category = (femu_appcheck_category_t)result.category;
  d.public_reason = femu_authcfg_ac_public_reason(d.allowed, result.category);
  if (result.identity) {
    d.has_identity = true;
    d.app_id = app_id;
    d.token = header_values[0];
    d.claims_json = claims;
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
      femu_slice_t name = req->headers[i].name;
      femu_authcfg_ac_header_t next = femu_authcfg_ac_header_step(name.ptr, name.len, (const uint8_t *)AC_HEADER_NAME,
                                                                 sizeof(AC_HEADER_NAME) - 1U, count, AC_MAX_HEADER_VALUES);
      if (next.count > count) values[count] = req->headers[i].value;
      count = next.count;
    }
  }
  femu_appcheck_admit(ac, service, project_id, "http", operation, bypass, values, count, now, arena, out_decision);
}

/* --- Denial shapes and product gates --- */

static bool ac_deny_http(const femu_appcheck_decision_t *d,
                         uint32_t shape, /* 0 Firestore, 1 Identity Toolkit, 2 Storage (Firebase), 3 Storage (JSON API) */
                         femu_arena_t *arena,
                         uint16_t *out_status,
                         const char **out_reason,
                         const char **out_content_type,
                         femu_slice_t *out_body) {
  const char *message = femu_authcfg_ac_denial_text(shape, (uint32_t)d->category);
  femu_authcfg_ac_error_fields_t fields = femu_authcfg_ac_error_fields(shape);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 384U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":403,\"message\":\"");
  (void)femu_sbuf_puts(&b, message);
  (void)femu_sbuf_put_byte(&b, '"');
  if (fields.status) (void)femu_sbuf_puts(&b, ",\"status\":\"PERMISSION_DENIED\"");
  if (fields.reason) {
    (void)femu_sbuf_puts(&b, ",\"reason\":\"");
    (void)femu_sbuf_puts(&b, d->public_reason);
    (void)femu_sbuf_put_byte(&b, '"');
  }
  if (fields.details) {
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
  uint32_t operation = femu_appcheck_rest_operation(req->method.ptr, req->method.len, custom_method.len > 0U);
  femu_appcheck_admit_http1(ac, FEMU_APPCHECK_SVC_FIRESTORE, project_id,
                            operation == 0U ? custom_method : femu_slice_from_cstr(femu_authcfg_ac_rest_label(operation)),
                            owner ? FEMU_APPCHECK_BYPASS_FIRESTORE_OWNER : FEMU_APPCHECK_BYPASS_NONE, req, now, arena, &d);
  if (d.allowed) return true;
  return ac_deny_http(&d, 0U, arena,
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
  *out_grpc_msg = femu_authcfg_ac_denial_text(0U, (uint32_t)d.category);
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
  bool host = n > 0U && (femu_auth_text_is(seg[0].ptr, seg[0].len, (const uint8_t *)"identitytoolkit.googleapis.com",
                                           sizeof("identitytoolkit.googleapis.com") - 1U) ||
                         femu_auth_text_is(seg[0].ptr, seg[0].len, (const uint8_t *)"securetoken.googleapis.com",
                                           sizeof("securetoken.googleapis.com") - 1U));
  bool query = femu_auth_text_is(path->custom_method.ptr, path->custom_method.len, (const uint8_t *)"queryAccounts",
                                 sizeof("queryAccounts") - 1U);
  uint8_t parts[5] = {0};
  for (size_t i = 0U; i < n && i < sizeof(parts); i++) parts[i] = femu_authcfg_ac_auth_word(seg[i].ptr, seg[i].len);
  femu_authcfg_ac_auth_gate_t gate = femu_authcfg_ac_auth_gate(parts, n, host, query, admin_bypass);
  if (!gate.active) return true;
  femu_slice_t project = gate.project < n && gate.project < sizeof(parts) ? seg[gate.project] : default_project_id;
  femu_appcheck_bypass_t bypass = (femu_appcheck_bypass_t)gate.privilege;
  femu_appcheck_decision_t d;
  femu_appcheck_admit_http1(ac, FEMU_APPCHECK_SVC_AUTH, project,
                            path->custom_method.len > 0U ? path->custom_method : seg[n - 1U], bypass, req, now, arena, &d);
  if (d.allowed) return true;
  return ac_deny_http(&d, 1U, arena,
                      out_status, out_reason, out_content_type, out_body);
}

static bool ac_header(const femu_http1_req_t *req, const char *lower_name, femu_slice_t *out_value, size_t *out_count) {
  size_t count = 0U;
  size_t size = strlen(lower_name);
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t name = req->headers[i].name;
    femu_authcfg_ac_header_t next = femu_authcfg_ac_header_step(name.ptr, name.len, (const uint8_t *)lower_name,
                                                               size, count, req->header_count);
    if (next.first) *out_value = req->headers[i].value;
    count = next.count;
  }
  if (out_count != NULL) *out_count = count;
  return count > 0U;
}


/* Rust's `Ipv6Addr::from_str` followed by `is_loopback`: the address is `::1` however it is spelled (groups of one to
 * four hexadecimal digits, at most one `::`, an optional dotted IPv4 tail). */
static bool ac_ipv6_is_loopback(femu_slice_t s) {
  uint16_t groups[8] = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
  size_t count = 0U, gap = 9U, i = 0U;
  if (s.len >= 2U && s.ptr[0] == ':' && s.ptr[1] == ':') {
    gap = 0U;
    i = 2U;
  } else if (s.len == 0U || s.ptr[0] == ':') {
    return false;
  }
  while (i < s.len) {
    if (count == 8U) return false;
    size_t st = i;
    i = femu_authcfg_ac_ipv6_group_end(s.ptr, st, s.len);
    if (i < s.len && s.ptr[i] == '.') {
      uint8_t v4[4];
      size_t d1 = 0U, d2 = 0U, d3 = 0U;
      if (count > 6U || !femu_appcheck_ipv4(s.ptr, st, s.len, v4, &d1, &d2, &d3)) return false;
      groups[count++] = (uint16_t)((unsigned)v4[0] << 8U | v4[1]);
      groups[count++] = (uint16_t)((unsigned)v4[2] << 8U | v4[3]);
      break;
    }
    if (i == st) return false;
    groups[count++] = femu_authcfg_ac_ipv6_group_val(s.ptr, st, i);
    if (i == s.len) break;
    if (s.ptr[i] != ':') return false;
    i++;
    if (i < s.len && s.ptr[i] == ':') {
      if (gap <= 8U) return false;
      gap = count;
      i++;
    } else if (i == s.len) {
      return false;
    }
  }
  return femu_authcfg_ac_ipv6_expand_loopback(groups, count, gap);
}

/* Reference `loopback::authority_is_loopback`: `localhost` (any case), an address in 127.0.0.0/8 or the bracketed IPv6
 * loopback, with an optional port Rust reads as a `u16`; never with a `@`. */
static bool ac_authority_is_loopback(femu_slice_t authority) {
  femu_authcfg_ac_authority_t split = femu_authcfg_ac_authority_split(authority.ptr, authority.len);
  if (!split.valid) return false;
  femu_slice_t host = femu_slice_from_bytes(authority.ptr + split.host_start, split.host_len);
  if (split.bracketed) return ac_ipv6_is_loopback(host);
  uint8_t v4[4];
  size_t d1 = 0U, d2 = 0U, d3 = 0U;
  return femu_svc_ieq(host.ptr, host.len, (const uint8_t *)"localhost", sizeof("localhost") - 1U) ||
         (femu_appcheck_ipv4(host.ptr, 0U, host.len, v4, &d1, &d2, &d3) && v4[0] == 127U);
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
    bool present = ac_header(req, k_browser[i], &value, &count);
    if (femu_authcfg_ac_browser_evidence_hit(present, count, value.len)) return true;
  }
  return false;
}

static bool ac_storage_server_side_shape(const femu_http1_req_t *req) {
  femu_slice_t host_val = {NULL, 0U};
  size_t host_count = 0U;
  bool has_host = ac_header(req, "host", &host_val, &host_count);
  bool host_loopback = has_host && host_count == 1U && ac_authority_is_loopback(host_val);
  bool browser = host_loopback && ac_browser_evidence(req);
  femu_slice_t auth_val = {NULL, 0U};
  size_t auth_count = 0U;
  bool has_auth = host_loopback && !browser && ac_header(req, "authorization", &auth_val, &auth_count);
  bool auth_firebase = has_auth && auth_count <= 1U && femu_authcfg_ac_auth_scheme_firebase(auth_val.ptr, auth_val.len);
  return femu_authcfg_ac_storage_server_shape(has_host, host_count, host_loopback, browser, has_auth, auth_count, auth_firebase);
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
  bool server_shape = json_api && !owner && (mode != FEMU_APPCHECK_MODE_ENFORCED || ac->reg.storage_loopback) &&
                      ac_storage_server_side_shape(req);
  uint8_t bypass_code = femu_authcfg_ac_storage_http1_bypass((uint8_t)mode, json_api, owner, ac->reg.storage_loopback, server_shape);
  femu_appcheck_bypass_t bypass = bypass_code == 1U ? FEMU_APPCHECK_BYPASS_STORAGE_JSON_API : FEMU_APPCHECK_BYPASS_NONE;
  femu_appcheck_decision_t d;
  femu_appcheck_admit_http1(ac, FEMU_APPCHECK_SVC_STORAGE, project_id, req->method, bypass, req, now, arena, &d);
  if (d.allowed) return true;
  return ac_deny_http(&d, json_api ? 3U : 2U, arena, out_status, out_reason, out_content_type, out_body);
}

bool femu_appcheck_set_storage_capability(femu_appcheck_t *ac, femu_slice_t capability) {
  if (ac == NULL || capability.len > 256U) return false;
  uint8_t *auth = NULL;
  size_t auth_len = femu_authcfg_ac_capability_auth_len(capability.len);
  if (auth_len > 0U) {
    /* `Basic ` and the standard base64 of `fireemu:` + capability, built without an arena so nothing outlives it.
     * The plain text is followed by zero bytes, so every group reads three bytes and the bytes a short last group
     * lacks are the zero bits base64 pads with. */
    uint8_t plain[8U + 256U + 3U] = {0};
    memcpy(plain, "fireemu:", 8U);
    memcpy(plain + 8U, capability.ptr, capability.len);
    size_t n = 8U + capability.len;
    auth = (uint8_t *)malloc(auth_len);
    if (auth == NULL) {
      femu_auth_wipe(plain, sizeof(plain), sizeof(plain));
      return false;
    }
    memcpy(auth, "Basic ", 6U);
    size_t o = 6U;
    for (size_t i = 0U; i < n; i += 3U) {
      uint32_t v = ((uint32_t)plain[i] << 16U) | ((uint32_t)plain[i + 1U] << 8U) | plain[i + 2U];
      auth[o++] = femu_authcfg_ac_b64_digit((uint8_t)((v >> 18U) & 63U));
      auth[o++] = femu_authcfg_ac_b64_digit((uint8_t)((v >> 12U) & 63U));
      auth[o++] = i + 1U < n ? femu_authcfg_ac_b64_digit((uint8_t)((v >> 6U) & 63U)) : (uint8_t)'=';
      auth[o++] = i + 2U < n ? femu_authcfg_ac_b64_digit((uint8_t)(v & 63U)) : (uint8_t)'=';
    }
    femu_auth_wipe(plain, sizeof(plain), sizeof(plain));
    /* The encoder fills the allocation exactly; anything else is no capability. */
    if (o != auth_len) {
      free(auth);
      return false;
    }
  }
  /* The previous value is wiped before it is released (nothing to do when there is none). */
  femu_auth_wipe(ac->storage_capability_auth, ac->storage_capability_auth_len, ac->storage_capability_auth_len);
  free(ac->storage_capability_auth);
  ac->storage_capability_auth = auth;
  ac->storage_capability_auth_len = auth_len;
  return true;
}

/* Reference `admin_storage_authenticated`: exactly one `Authorization`, equal in constant time to the capability's,
 * on a request without browser evidence. */
static bool ac_storage_capability_presented(const femu_appcheck_t *ac, const femu_http1_req_t *req) {
  bool has_cap = ac->storage_capability_auth != NULL;
  femu_slice_t value = {NULL, 0U};
  size_t count = 0U;
  bool has_auth = has_cap && ac_header(req, "authorization", &value, &count);
  bool browser = has_auth && count == 1U && ac_browser_evidence(req);
  bool ct_eq = has_auth && count == 1U && !browser &&
               femu_ct_slice_eq(value, femu_slice_from_bytes(ac->storage_capability_auth, ac->storage_capability_auth_len));
  return femu_authcfg_ac_capability_check(has_cap, has_auth, count, browser, ct_eq);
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
  bool cap_presented = request->json_api && !request->owner && ac_storage_capability_presented(ac, req);
  bool server_shape = request->json_api_route && !request->remote_peer &&
                      (mode != FEMU_APPCHECK_MODE_ENFORCED || ac->reg.storage_loopback) &&
                      ac_storage_server_side_shape(req);
  uint8_t bypass_code = femu_authcfg_ac_storage_req_bypass((uint8_t)mode, request->json_api, request->owner, cap_presented,
                                                           request->json_api_route, request->remote_peer,
                                                           ac->reg.storage_loopback, server_shape, request->download_token);
  femu_appcheck_bypass_t bypass = bypass_code == 1U ? FEMU_APPCHECK_BYPASS_STORAGE_JSON_API :
                                  (bypass_code == 2U ? FEMU_APPCHECK_BYPASS_STORAGE_DOWNLOAD_TOKEN : FEMU_APPCHECK_BYPASS_NONE);
  femu_appcheck_decision_t d;
  femu_appcheck_admit_http1(ac, FEMU_APPCHECK_SVC_STORAGE, project_id, request->operation, bypass, req, now, arena, &d);
  if (!d.allowed) {
    return ac_deny_http(&d, request->json_api ? 3U : 2U, arena, out_status, out_reason, out_content_type, out_body);
  }
  out_admitted->privileged = bypass != FEMU_APPCHECK_BYPASS_NONE;
  /* Only an `enforced` admission on a verified token binds a session: under `unenforced` a client may stop presenting
   * a token mid-upload. The epoch is the project's current one, the one the verified token carried. */
  bool has_epoch = mode == FEMU_APPCHECK_MODE_ENFORCED && d.has_identity && d.app_id.len <= FEMU_APPCHECK_MAX_APP_ID_BYTES &&
                   femu_appcheck_project_epoch_text(ac, project_id, out_admitted->epoch);
  if (femu_authcfg_ac_storage_should_bind((uint8_t)mode, d.has_identity, d.app_id.len, has_epoch)) {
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
  bool check_ids = bound && !admitted->privileged && admitted->bound;
  bool same_app = check_ids && strcmp(admitted->app_id, app_id) == 0;
  bool same_epoch = same_app && strcmp(admitted->epoch, epoch) == 0;
  return femu_authcfg_ac_storage_may_continue(bound, admitted->privileged, admitted->bound, same_app, same_epoch);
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
  femu_authcfg_ac_error_fields_t fields = femu_authcfg_ac_error_fields(json_api ? 3U : 2U);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":403,\"message\":\"this resumable upload belongs to another app\"");
  if (fields.status) (void)femu_sbuf_puts(&b, ",\"status\":\"PERMISSION_DENIED\"");
  (void)femu_sbuf_puts(&b, ",\"reason\":\"APP_CHECK_INVALID\"");
  if (fields.details) {
    (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":\"this resumable upload belongs to another app\",\"domain\":"
                             "\"global\",\"reason\":\"forbidden\"}]");
  }
  (void)femu_sbuf_puts(&b, "}}");
  (void)femu_sbuf_finish_arena(&b, out_body);
  return false;
}

/* --- HTTP routes --- */

typedef enum { AC_ROUTE_NONE = 0, AC_ROUTE_JWKS, AC_ROUTE_EXCHANGE, AC_ROUTE_VERIFY, AC_ROUTE_DEBUG_TOKENS } ac_route_kind_t;

typedef struct {
  ac_route_kind_t kind;
  femu_slice_t project; /* Raw (still percent-encoded) path segments */
  femu_slice_t app;
  femu_slice_t token_id;
  bool has_token_id;
} ac_route_t;

static bool ac_parse_route(femu_slice_t path, ac_route_t *out) {
  memset(out, 0, sizeof(*out));
  uint32_t prefix = femu_authcfg_ac_route_prefix(path.ptr, path.len);
  if (prefix == 1U) {
    femu_slice_t rest = ac_tail(path, 22U);
    femu_authcfg_ac_emu_route_t parsed = femu_authcfg_ac_parse_emulator_route(rest.ptr, rest.len);
    if (!parsed.valid) return false;
    out->project = femu_slice_from_bytes(rest.ptr, parsed.proj_len);
    out->app = femu_slice_from_bytes(rest.ptr + parsed.app_off, parsed.app_len);
    if (parsed.has_token_id) {
      out->token_id = femu_slice_from_bytes(rest.ptr + parsed.tok_off, parsed.tok_len);
      out->has_token_id = true;
    }
    out->kind = AC_ROUTE_DEBUG_TOKENS;
    return true;
  }
  if (prefix != 2U && prefix != 3U) return false;
  femu_slice_t rest = ac_tail(path, prefix == 2U ? 4U : 8U);
  femu_authcfg_ac_v1_route_t parsed = femu_authcfg_ac_parse_v1_route(rest.ptr, rest.len);
  if (parsed.kind == 1U) {
    out->kind = AC_ROUTE_JWKS;
    return true;
  }
  if (parsed.kind == 0U && femu_svc_prefix(rest.ptr, rest.len, (const uint8_t *)"projects/", 9U)) {
    size_t method = femu_authcfg_ac_last_colon(rest.ptr, rest.len);
    if (method <= 10U || femu_svc_find(rest.ptr, 9U, method, '/') != method ||
        !femu_auth_text_is(rest.ptr + method, rest.len - method, (const uint8_t *)"verifyAppCheckToken",
                           sizeof("verifyAppCheckToken") - 1U)) return false;
    out->kind = AC_ROUTE_VERIFY;
    out->project = femu_slice_from_bytes(rest.ptr + 9U, method - 10U);
    return true;
  }
  if (parsed.kind != 2U) return false;
  out->project = femu_slice_from_bytes(rest.ptr + parsed.proj_off, parsed.proj_len);
  out->app = femu_slice_from_bytes(rest.ptr + parsed.app_off, parsed.app_len);
  out->kind = AC_ROUTE_EXCHANGE;
  return true;
}

bool femu_appcheck_is_route(femu_slice_t path) {
  ac_route_t route;
  return ac_parse_route(path, &route);
}

/* Percent-decodes one path segment (`+` stays a plus). `false` for a malformed escape. */
static bool ac_percent_decode(femu_slice_t raw, femu_arena_t *arena, femu_slice_t *out) {
  /* A path segment is far below 1 GiB (the request head is bounded); the bound is the kernel's. */
  if (raw.len >= 1073741824U || femu_appcheck_bad_escape(raw.ptr, raw.len) != raw.len) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, raw.len + 1U);
  if (buf == NULL) return false;
  size_t n = 0U;
  for (size_t i = 0U; i < raw.len; i++) {
    uint8_t c = raw.ptr[i];
    if (c == '%') {
      /* Every escape has its two digits (femu_appcheck_bad_escape). */
      c = (uint8_t)(femu_appcheck_hex_digit(raw.ptr[i + 1U]) * 16U + femu_appcheck_hex_digit(raw.ptr[i + 2U]));
      i += 2U;
    }
    buf[n++] = c;
  }
  *out = femu_slice_from_bytes(buf, n);
  return true;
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
  *out_reason = femu_appcheck_http_reason(status);
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    *out_status = 500U;
    *out_reason = femu_appcheck_http_reason(500U);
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


/* Whether `digest` is one of the app's debug-token digests. Every comparison is constant-time and the
 * number of comparisons does not depend on the app or on where a match is. */
static bool ac_digest_registered(const ac_app_t *app, const uint8_t digest[AC_DIGEST_BYTES]) {
  static const uint8_t k_never[AC_DIGEST_BYTES] = {0};
  femu_slice_t presented = femu_slice_from_bytes(digest, AC_DIGEST_BYTES);
  size_t matched = 0U;
  size_t static_count = app != NULL ? app->static_count : 0U;
  size_t dynamic_count = app != NULL ? app->dynamic_count : 0U;
  for (size_t slot = 0U; slot < FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP; slot++) {
    uint32_t kind = femu_authcfg_ac_digest_slot_kind(app != NULL, slot, static_count, dynamic_count);
    const uint8_t *candidate = kind == 1U ? app->static_digests + slot * AC_DIGEST_BYTES :
                               (kind == 2U ? app->dynamic[slot - static_count].digest : NULL);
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
  femu_authcfg_ac_segments_t segments = femu_authcfg_ac_segments(app_id.ptr, app_id.len);
  if (!segments.valid) return NULL;
  femu_slice_t number = femu_slice_from_bytes(app_id.ptr + 2U, segments.number - 2U);
  ac_project_t *project = ac_resolve_project(&ac->reg, selector);
  bool fallback = project == NULL && femu_slice_eq(selector, default_project);
  femu_authcfg_ac_owner_t owner = femu_authcfg_ac_owner(project != NULL, femu_slice_eq(selector, number), fallback,
                                                       fallback && femu_authcfg_ac_project_number(selector.ptr, selector.len));
  if (owner == FEMU_AUTHCFG_AC_REJECT) return NULL;
  femu_slice_t project_id = owner == FEMU_AUTHCFG_AC_EXISTING ? femu_slice_from_cstr(project->id) :
                            (owner == FEMU_AUTHCFG_AC_USE_DEFAULT ? default_project : selector);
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
  size_t len = femu_authcfg_ac_unknown_msg_len(prefix_len, key.len);
  uint8_t *msg = len != 0U ? femu_arena_alloc(arena, len) : NULL;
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
    return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", route->kind == AC_ROUTE_VERIFY ? "verifyAppCheckToken accepts POST only" : "exchangeDebugToken accepts POST only", NULL, out_status,
                          out_reason, out_body);
  }
  if (route->kind == AC_ROUTE_EXCHANGE && req->body.len > FEMU_APPCHECK_MAX_EXCHANGE_BODY_BYTES) return AC_INVALID("the exchange body is limited to 16 KiB");
  if (req->body.len > FEMU_APPCHECK_MAX_TOKEN_BYTES + 128U) return AC_INVALID("request too large");
  femu_json_val_t body;
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) {
    return AC_INVALID("the request body must be one JSON object");
  }
  if (route->kind == AC_ROUTE_VERIFY) {
    const femu_json_val_t *jwt = ac_frame_string(&body, "appCheckToken");
    if (jwt == NULL) jwt = ac_frame_string(&body, "app_check_token");
    femu_slice_t selector;
    if (body.u.object_val.count != 1U || jwt == NULL || jwt->u.str_val.len > FEMU_APPCHECK_MAX_TOKEN_BYTES ||
        !ac_percent_decode(route->project, arena, &selector)) return AC_INVALID("expected one appCheckToken");
    ac_project_t *project = ac_resolve_project(&ac->reg, selector);
    bool *used = NULL;
    femu_slice_t project_id = femu_slice_from_cstr(project != NULL ? project->id : AC_UNKNOWN_LABEL);
    femu_slice_t app_id = femu_slice_from_cstr("");
    femu_appcheck_failure_t failure = project == NULL ? FEMU_APPCHECK_FAIL_WRONG_PROJECT
        : ac_verify_token_with(ac, jwt->u.str_val, project_id, now, false, &used, arena, &app_id, NULL);
    bool accepted = failure == FEMU_APPCHECK_FAIL_NONE;
    ac_record(ac, project_id, FEMU_APPCHECK_SVC_EXCHANGE, "http", femu_slice_from_cstr("verifyAppCheckToken"),
              FEMU_APPCHECK_MODE_OFF, accepted ? FEMU_APPCHECK_CRED_VALID : FEMU_APPCHECK_CRED_INVALID,
              failure, app_id, accepted, now);
    if (!accepted)
      return ac_reply_error(arena, 403U, "PERMISSION_DENIED", "invalid App Check token", NULL, out_status, out_reason, out_body);
    bool replay = used != NULL && femu_authcfg_ac_consume(used);
    *out_body = femu_slice_from_cstr(replay ? "{\"alreadyConsumed\":true}" : "{}");
    *out_status = 200U;
    *out_reason = femu_appcheck_http_reason(200U);
    return true;
  }
  for (size_t i = 0U; i < body.u.object_val.count; i++) {
    femu_slice_t key = body.u.object_val.members[i].key;
    if (!femu_authcfg_ac_exchange_key_ok(key.ptr, key.len)) {
      return ac_unknown_field(arena, key, out_status, out_reason, out_body);
    }
  }
  const femu_json_val_t *token = femu_json_object_get(&body, femu_slice_from_cstr("debugToken"));
  const femu_json_val_t *token_proto = femu_json_object_get(&body, femu_slice_from_cstr("debug_token"));
  const femu_json_val_t *token_val = token != NULL ? token : token_proto;
  uint32_t token_chk = femu_authcfg_ac_exchange_field_check(token != NULL, token_proto != NULL,
                                                            token != NULL && token_proto != NULL && femu_json_value_eq(token, token_proto),
                                                            token_val != NULL && token_val->kind == FEMU_JSON_STRING, true);
  if (token_chk == 1U) return AC_INVALID("conflicting debugToken and debug_token");
  if (token_chk == 2U) return AC_INVALID("debugToken is required and must be a string");
  token = token_val;
  const femu_json_val_t *limited = femu_json_object_get(&body, femu_slice_from_cstr("limitedUse"));
  const femu_json_val_t *limited_proto = femu_json_object_get(&body, femu_slice_from_cstr("limited_use"));
  const femu_json_val_t *limited_val = limited != NULL ? limited : limited_proto;
  uint32_t limited_chk = femu_authcfg_ac_exchange_field_check(limited != NULL, limited_proto != NULL,
                                                              limited != NULL && limited_proto != NULL && femu_json_value_eq(limited, limited_proto),
                                                              limited_val != NULL && limited_val->kind == FEMU_JSON_BOOL, false);
  if (limited_chk == 1U) return AC_INVALID("conflicting limitedUse and limited_use");
  if (limited_chk == 2U) return AC_INVALID("limitedUse must be a boolean");
  bool limited_use = limited_val != NULL && limited_val->u.bool_val;

  femu_slice_t selector = femu_slice_from_cstr("");
  femu_slice_t app_id = selector;
  bool path_ok = ac_percent_decode(route->project, arena, &selector) && ac_percent_decode(route->app, arena, &app_id) &&
                 femu_appcheck_text_ok(selector.ptr, selector.len, FEMU_APPCHECK_MAX_PROJECT_ID_BYTES, femu_utf8_validate(selector.ptr, selector.len)) &&
                 femu_appcheck_text_ok(app_id.ptr, app_id.len, FEMU_APPCHECK_MAX_APP_ID_BYTES, femu_utf8_validate(app_id.ptr, app_id.len));
  char canonical[37];
  bool well_formed = femu_appcheck_debug_token(token->u.str_val.ptr, token->u.str_val.len, (uint8_t *)canonical);
  ac_app_t *app = NULL;
  bool attested = false;
  if (path_ok) {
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
  femu_slice_t issued = femu_slice_from_cstr("");
  bool issue_ok = false;
  ac_replay_t staged = {0};
  ac_replay_t *available = NULL;
  if (attested) {
    const int64_t iat = femu_services_i128_to_ts(now).seconds;
    project = &ac->reg.projects[app->project];
    if (limited_use) {
      for (size_t i = 0; i < AC_REPLAY_LIMIT; i++) {
        ac_replay_t *slot = &app->replay.slots[i];
        if (!slot->occupied || slot->expiry <= iat) {
          available = slot;
          break;
        }
      }
      if (available == NULL) {
        ac_record(ac, femu_slice_from_cstr(project->id), FEMU_APPCHECK_SVC_EXCHANGE, "http", operation, FEMU_APPCHECK_MODE_OFF,
                  FEMU_APPCHECK_CRED_VALID, FEMU_APPCHECK_FAIL_NONE,
                  femu_slice_from_bytes((const uint8_t *)app->app_id, app->app_id_len), false, now);
        return ac_reply_error(arena, 429U, "RESOURCE_EXHAUSTED", "too many live limited-use tokens", NULL, out_status, out_reason, out_body);
      }
    }
    issue_ok = ac_issue(ac, project, app, iat, iat + ac->reg.ttl_seconds, limited_use ? &staged : NULL, arena, &issued);
  }
  uint16_t outcome = femu_authcfg_ac_exchange_outcome(attested, issue_ok);
  if (outcome == 500U) {
    return ac_reply_error(arena, 500U, "INTERNAL", "the App Check signing key is unavailable", NULL, out_status,
                          out_reason, out_body);
  }
  if (outcome == 403U) {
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
  if (available != NULL) *available = staged;
  *out_status = 200U;
  *out_reason = femu_appcheck_http_reason(200U);
  return true;
}

static bool ac_handle_jwks(femu_appcheck_t *ac,
                           const femu_http1_req_t *req,
                           femu_arena_t *arena,
                           uint16_t *out_status,
                           const char **out_reason,
                           femu_slice_t *out_body) {
  bool is_get = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U);
  bool key_ok = is_get && ac_ensure_key(ac);
  femu_slice_t n64 = {NULL, 0U};
  bool encode_ok = key_ok && femu_base64url_encode(femu_slice_from_bytes(ac->modulus, sizeof(ac->modulus)), arena, &n64) == FEMU_CRYPTO_OK;
  uint16_t action = femu_authcfg_ac_jwks_action(is_get, key_ok, encode_ok);
  if (action == 405U) {
    return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", "the JWKS endpoint is read-only", NULL, out_status,
                          out_reason, out_body);
  }
  if (action == 201U) {
    *out_status = 200U;
    *out_reason = femu_appcheck_http_reason(200U);
    *out_body = femu_slice_from_cstr("{\"keys\":[]}");
    return true;
  }
  if (action == 500U) {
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
  *out_reason = femu_appcheck_http_reason(200U);
  return true;
}

static void ac_put_debug_token(femu_sbuf_t *b, const ac_dynamic_token_t *t, const char *secret) {
  char text[64];
  char at[FEMU_RFC3339_MAX_BYTES];
  char prefix[9];
  /* The Rust record uses the canonical logical instant, or an empty string outside RFC 3339 range. */
  (void)femu_format_rfc3339(t->created_at, false, at, NULL);
  femu_appcheck_hex(t->digest, 4U, (uint8_t *)prefix, sizeof(prefix));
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
    uint32_t kind = femu_authcfg_ac_create_key_kind(key.ptr, key.len);
    if (kind == 1U) {
      name_field = v;
    } else if (kind == 2U) {
      supplied = v->kind == FEMU_JSON_STRING ? v : NULL;
    } else if (kind == 3U) {
      generate_field = v;
    } else {
      return ac_unknown_field(arena, key, out_status, out_reason, out_body);
    }
  }
  femu_slice_t display_name = femu_slice_from_cstr("debug token");
  if (name_field != NULL && name_field->kind == FEMU_JSON_STRING) {
    display_name = name_field->u.str_val;
    if (!femu_appcheck_text_ok(display_name.ptr, display_name.len, FEMU_APPCHECK_MAX_DISPLAY_NAME_BYTES, femu_utf8_validate(display_name.ptr, display_name.len))) {
      return AC_INVALID("the display name must be non-empty and at most 128 UTF-8 bytes");
    }
  }
  bool generate = false;
  if (generate_field != NULL) {
    if (generate_field->kind != FEMU_JSON_BOOL) return AC_INVALID("generate must be a boolean");
    generate = generate_field->u.bool_val;
  }
  uint32_t mode = femu_authcfg_ac_create_mode(supplied != NULL, generate);
  if (mode == 3U) return AC_INVALID("pass either debugToken or generate, not both");
  char secret[37];
  if (mode == 1U) {
    if (!femu_appcheck_debug_token(supplied->u.str_val.ptr, supplied->u.str_val.len, (uint8_t *)secret)) return AC_INVALID("debugToken must be a canonical UUIDv4");
  } else if (mode == 2U) {
    uint8_t raw[16];
    if (!femu_crypto_random_bytes(raw, sizeof(raw))) {
      return ac_reply_error(arena, 500U, "INTERNAL", "no entropy for a debug token", NULL, out_status, out_reason, out_body);
    }
    femu_authcfg_ac_uuidv4_stamp(raw);
    char hex[33];
    femu_appcheck_hex(raw, sizeof(raw), (uint8_t *)hex, sizeof(hex));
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
  if (!femu_authcfg_ac_token_capacity_ok(app->static_count, app->dynamic_count)) {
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
  *out_reason = femu_appcheck_http_reason(200U);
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
  const bool is_delete = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U);
  const bool creating = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U);
  const bool is_get = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U);
  uint32_t dispatch = femu_authcfg_ac_debug_tokens_method(control_token_ok, route->has_token_id, is_get, creating, is_delete);
  if (dispatch == 403U) {
    return ac_reply_error(arena, 403U, "PERMISSION_DENIED",
                          "CONTROL_TOKEN_REQUIRED : App Check debug-token management needs Authorization: Bearer "
                          "<control token>",
                          NULL, out_status, out_reason, out_body);
  }
  if (dispatch == 451U) {
    return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", "only DELETE applies to one debug token", NULL,
                          out_status, out_reason, out_body);
  }
  if (dispatch == 452U) {
    return ac_reply_error(arena, 405U, "FAILED_PRECONDITION", "DELETE needs a debug-token identifier", NULL,
                          out_status, out_reason, out_body);
  }
  if (dispatch == 453U) {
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
      *out_reason = femu_appcheck_http_reason(200U);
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
  *out_reason = femu_appcheck_http_reason(200U);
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
    case AC_ROUTE_VERIFY:
    case AC_ROUTE_EXCHANGE:
      return ac_handle_exchange(ac, req, &route, default_project_id, now, arena, out_status, out_reason, out_body);
    case AC_ROUTE_DEBUG_TOKENS:
      return ac_handle_debug_tokens(ac, req, &route, control_token_ok, now, arena, out_status, out_reason, out_body);
    default: return false;
  }
}
