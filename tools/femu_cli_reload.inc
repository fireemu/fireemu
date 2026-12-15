#include <errno.h>
#include "femu_cli_reload.h"
/* Poll only on the outer event loop, between requests. Each source retains its own retry history. */
typedef enum { WATCH_FIRESTORE, WATCH_STORAGE, WATCH_INDEX } watch_kind_t;
typedef struct {
  const char *path;
  const char *database;
  femu_cel_ruleset_t **target;
  watch_kind_t kind;
  uint8_t digest[32];
  uint8_t last_reason[32];
  int last_error;
  uint32_t delay_ms;
  uint64_t next_ms;
} up_watch_t;

static bool up_apply_watch(femu_server_t *srv, up_watch_t *watch, femu_slice_t source, char reason[640]) {
  femu_services_t *svc = &srv->services;
  if (watch->kind == WATCH_INDEX)
    return femu_fs_admin_configure_indexes(svc, femu_slice_from_cstr(watch->database), source,
                                            watch->path, reason, 640U);
  if (!source.len) return false;
  uint32_t line = 0, column = 0;
  bool production = svc->profile.lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION;
  femu_cel_err_t status;
  if (watch->target) {
    femu_cel_ruleset_t *next = NULL;
    status = femu_cel_compile_lone(source, production, &next, &line, &column);
    if (status == FEMU_CEL_OK) {
      femu_cel_destroy(*watch->target);
      *watch->target = next;
    }
  } else if (watch->kind == WATCH_STORAGE) {
    status = femu_services_set_storage_rules(svc, source, &line, &column);
  } else if (strcmp(watch->database, "(default)") == 0) {
    status = femu_services_set_rules(svc, source, &line, &column);
  } else {
    status = femu_services_set_database_rules(svc, femu_slice_from_cstr(watch->database), source, &line, &column);
  }
  if (status == FEMU_CEL_OK) return true;
  /* Obtain parser context only on failure. Never print source-derived messages. */
  femu_cel_report_t report = {0};
  femu_cel_ruleset_t *unused = NULL;
  if (status != FEMU_CEL_ERR_OOM) {
    (void)femu_cel_compile_report(source, production, &unused, &report);
    femu_cel_destroy(unused);
  }
  snprintf(reason, 640U, "%d:%u:%u:%s", (int)status, (unsigned)line, (unsigned)column, report.message);
  return false;
}

static void up_poll_watch(femu_server_t *srv, up_watch_t *watch, uint64_t now) {
  if (!watch->path || !*watch->path || now < watch->next_ms) return;
  struct stat info;
  int failure = 0;
  char reason[640] = {0};
  char *text = NULL;
  if (stat(watch->path, &info)) failure = errno;
  else if (!S_ISREG(info.st_mode)) failure = EINVAL;
  else {
    errno = 0;
    text = read_appcheck_config(watch->path);
    if (!text) failure = errno ? errno : EINVAL;
  }
  if (text) {
    femu_slice_t source = femu_slice_from_cstr(text);
    uint8_t digest[32];
    femu_sha256(source, digest);
    if (memcmp(watch->digest, digest, sizeof digest)) {
      if (up_apply_watch(srv, watch, source, reason)) {
        memcpy(watch->digest, digest, sizeof digest);
      } else failure = -1;
    }
    free(text);
  }
  uint8_t signature[32] = {0};
  if (failure < 0) femu_sha256(femu_slice_from_cstr(reason), signature);
  bool same = failure == watch->last_error && !memcmp(signature, watch->last_reason, sizeof signature);
  if (femu_reload_warn(failure != 0, same)) {
    const char *label = watch->kind == WATCH_STORAGE ? "Storage rules" :
                        watch->kind == WATCH_INDEX ? "Firestore index" : "Firestore rules";
    if (failure < 0) fprintf(stderr, "warning: %s reload failed; keeping the last-known-good %s\n",
                             label, watch->kind == WATCH_INDEX ? "indexes" : "rules");
    else fprintf(stderr, "warning: %s reload scan failed: %s\n", label, strerror(failure));
  }
  watch->delay_ms = femu_reload_delay(watch->delay_ms, failure && watch->last_error);
  memcpy(watch->last_reason, signature, sizeof signature);
  watch->last_error = failure;
  watch->next_ms = now + watch->delay_ms;
}

static int up_run_watched(femu_server_t *srv, const femu_server_config_t *cfg, up_owned_t *owned) {
  up_watch_t files[2U * FEMU_FIREBASE_JSON_MAX_DATABASES + FEMU_STORAGE_RULE_TARGETS + 3U] = {0};
  size_t count = 0;
  const femu_firebase_json_t *fb = &owned->firebase_json;
  if (!cfg->firestore_disabled) {
    const uint8_t *index_digest = owned->config_index_digest;
    const char *rules = owned->config.rules_source;
    for (size_t i = 0; i < fb->database_count; ++i) {
      const femu_firebase_json_database_t *db = &fb->databases[i];
      if (strcmp(db->database, "(default)") == 0) {
        if (*db->indexes) index_digest = owned->index_digest[i];
        if (*db->rules) rules = db->rules;
        continue;
      }
      if (*db->rules) {
        files[count] = (up_watch_t){.path = db->rules, .database = db->database};
        memcpy(files[count++].digest, owned->database_digest[i], 32U);
      }
      if (*db->indexes) {
        files[count] = (up_watch_t){.path = db->indexes, .database = db->database, .kind = WATCH_INDEX};
        memcpy(files[count++].digest, owned->index_digest[i], 32U);
      }
    }
    if (owned->firestore_rules) {
      files[count] = (up_watch_t){.path = rules, .database = "(default)"};
      femu_sha256(cfg->firestore_rules, files[count++].digest);
    }
    if (srv->firestore_index_file) {
      files[count] = (up_watch_t){.path = srv->firestore_index_file, .database = "(default)", .kind = WATCH_INDEX};
      memcpy(files[count++].digest, index_digest, 32U);
    }
  }
  if (!cfg->storage_disabled && cfg->storage_targets) {
    for (size_t i = 0; i < fb->storage_count; ++i) {
      files[count] = (up_watch_t){.path = fb->storage[i].rules, .kind = WATCH_STORAGE, .target = &owned->storage_targets->rules[i]};
      memcpy(files[count++].digest, owned->storage_digest[i], 32U);
    }
  } else if (!cfg->storage_disabled && owned->storage_rules) {
    const char *path = fb->storage_count ? fb->storage[0].rules : owned->config.storage_rules;
    files[count] = (up_watch_t){.path = path, .kind = WATCH_STORAGE};
    femu_sha256(cfg->storage_rules, files[count++].digest);
  }
  if (count) {
    uint64_t first = monotonic_ns() / 1000000U + femu_reload_delay(0U, false);
    for (size_t i = 0; i < count; ++i) files[i].next_ms = first;
    do {
      uint64_t now = monotonic_ns() / 1000000U;
      for (size_t i = 0; i < count; ++i) up_poll_watch(srv, &files[i], now);
    } while (femu_server_step(srv, 100));
  }
  /* Capture the terminating signal and the same exit status as an unwatched server. */
  return femu_server_run(srv);
}
