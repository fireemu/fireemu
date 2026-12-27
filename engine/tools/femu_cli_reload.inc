#include <errno.h>
#include "femu_cli_reload.h"
#include "femu_cli_watch_policy.h"
#include "femu_serde_json.h"

static bool up_install_indexes(femu_services_t *svc, femu_slice_t db, femu_slice_t source, const char *path,
                               char *reason, size_t cap) {
  size_t searches = 0;
  bool installed = femu_fs_admin_configure_indexes_counted(svc, db, source, path, reason, cap, &searches);
  int note = cli_search_note(installed, searches);
  if (note < 0) return false;
  if (note) {
    fputs("note: ", stderr);
    femu_diagnostic_text(stderr, path);
    fprintf(stderr, ": %zu search %s (searchConfig) loaded outside ordinary query planning: Enterprise supports local text and GeoPoint distance searches\n",
            searches, note == 1 ? "index" : "indexes");
  }
  return true;
}

/* Prepare the complete text catalog before touching the admin state. The publication below
 * cannot fail and runs between requests. Other databases retain their own generation arenas. */
static int up_configure_indexes(femu_services_t *svc, up_owned_t *owner, size_t slot, const char *database,
                                 femu_slice_t source, const char *path, char *reason, size_t cap) {
  femu_slice_t db = femu_slice_from_cstr(database);
  if (!svc->profile.firestore_enterprise)
    return up_install_indexes(svc, db, source, path, reason, cap) ? 0 : 1;
  up_text_file_t next = {0};
  char diagnostic[128] = {0};
  const char *why = "out of memory";
  if (femu_arena_init(&next.arena, 65536U))
    why = femu_config_file_text_indexes(source, svc->project_id, database, svc->profile.production_exact,
                                        &next.arena, &next.entries, diagnostic);
  const femu_json_val_t *parts[FEMU_FIREBASE_JSON_MAX_DATABASES + 2U] = {owner->text_indexes};
  size_t count = owner->text_indexes ? owner->text_indexes->u.array_val.count : 0;
  for (size_t i = 0; i <= FEMU_FIREBASE_JSON_MAX_DATABASES; ++i) {
    parts[i + 1U] = i == slot ? &next.entries : &owner->text_files[i].entries;
    size_t total;
    if (!cli_catalog_total(count, parts[i + 1U]->u.array_val.count, SIZE_MAX / sizeof(femu_json_val_t), &total)) {
      if (!why) why = "out of memory";
      break;
    }
    count = total;
  }
  femu_json_val_t *items = !why && count ? femu_arena_calloc(&next.arena, count, sizeof(*items)) : NULL;
  if (!why && count && !items) why = "out of memory";
  if (why) {
    if (diagnostic[0]) snprintf(reason, cap, "%s", why);
    else snprintf(reason, cap, "%s: %s", path, why);
    femu_arena_destroy(&next.arena);
    return diagnostic[0] ? 1 : 2;
  }
  size_t offset = 0;
  for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); ++i) {
    if (!parts[i] || !parts[i]->u.array_val.count) continue;
    memcpy(items + offset, parts[i]->u.array_val.items, parts[i]->u.array_val.count * sizeof(*items));
    offset += parts[i]->u.array_val.count;
  }
  /* Publish an immutable, self-contained reference-counted catalog snapshot so live Test Worlds
   * retain their own generation without UAF when the parent reloads an index file. */
  femu_json_val_t tmp_catalog = {.kind = FEMU_JSON_ARRAY, .u.array_val = {items, count}};
  femu_fs_text_catalog_t *cat = calloc(1U, sizeof(*cat));
  bool cat_ok = false;
  if (cat != NULL && femu_arena_init(&cat->arena, 65536U)) {
    femu_ref_init(&cat->refs, 1U);
    if (count == 0U) {
      cat->catalog = (femu_json_val_t){.kind = FEMU_JSON_ARRAY, .u.array_val = {NULL, 0U}};
      cat_ok = true;
    } else {
      femu_slice_t serialized = {0};
      cat_ok = femu_json_write(&tmp_catalog, &cat->arena, &serialized) == FEMU_JSON_OK &&
               femu_json_parse(serialized, &cat->arena, &cat->catalog) == FEMU_JSON_OK;
    }
  }
  if (!cat_ok) {
    if (cat != NULL) {
      femu_arena_destroy(&cat->arena);
      free(cat);
    }
    snprintf(reason, cap, "%s: out of memory", path);
    femu_arena_destroy(&next.arena);
    return 2;
  }
  if (!up_install_indexes(svc, db, source, path, reason, cap)) {
    femu_fs_text_catalog_release(cat);
    femu_arena_destroy(&next.arena);
    return 1;
  }
  femu_arena_destroy(&owner->text_files[slot].arena);
  owner->text_files[slot] = next;
  owner->catalog = cat->catalog;
  femu_fs_text_catalog_t *prev_cat = svc->fs_text_catalog;
  svc->fs_text_catalog = cat;
  svc->fs_text_indexes = &cat->catalog;
  femu_fs_text_catalog_release(prev_cat);
  return 0;
}

/* Poll only on the outer event loop, between requests. Each source retains its own retry history. */
typedef enum { WATCH_FIRESTORE, WATCH_STORAGE, WATCH_RTDB, WATCH_INDEX } watch_kind_t;
typedef struct {
  const char *path;
  const char *database;
  femu_cel_ruleset_t **target;
  watch_kind_t kind;
  up_owned_t *owner;
  size_t slot;
  bool confirming;
  struct timespec candidate_time;
  off_t candidate_length;
  uint8_t candidate_digest[32];
  uint8_t digest[32];
  uint8_t last_reason[32];
  int last_error;
  uint32_t delay_ms;
  uint64_t next_ms;
} up_watch_t;

static bool up_apply_watch(femu_server_t *srv, up_watch_t *watch, femu_slice_t source, char *reason, size_t cap) {
  femu_services_t *svc = &srv->services;
  if (watch->kind == WATCH_RTDB) {
    char *detail = NULL;
    size_t len = 0U;
    bool ok = femu_rtdb_server_load_startup_rules(srv->product_ctx[FEMU_PRODUCT_DATABASE],
                                                   femu_slice_from_cstr(watch->database), source, &detail, &len);
    if (ok) femu_diagnostic_line("Realtime Database rules reloaded: %s (%s)", watch->path, watch->database);
    else if (detail) snprintf(reason, cap, "%s: %.*s", watch->path, (int)cli_trim_trailing_newlines((const uint8_t *)detail, len), detail);
    else snprintf(reason, cap, "%s: cannot load rules", watch->path);
    free(detail);
    return ok;
  }
  uint32_t destination = cli_watch_destination(watch->kind == WATCH_INDEX, source.len, watch->target != NULL,
                                                watch->kind == WATCH_STORAGE, watch->database && !strcmp(watch->database, "(default)"));
  if (destination == CLI_WATCH_INDEX) {
    char detail[FEMU_SERDE_MESSAGE_SIZE];
    if (!femu_serde_json_check(source, detail)) {
      snprintf(reason, cap, "%s: %s", watch->path, detail);
      return false;
    }
    return up_configure_indexes(svc, watch->owner, watch->slot, watch->database, source, watch->path, reason, cap) == 0;
  }
  uint32_t line = 0, column = 0;
  bool production = svc->profile.lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION;
  femu_cel_err_t status;
  if (destination == CLI_WATCH_EMPTY_RULES) {
    /* The setters interpret an empty slice as clearing rules. A watched file must compile. */
    status = FEMU_CEL_ERR_SYNTAX;
  } else if (destination == CLI_WATCH_TARGET) {
    femu_cel_ruleset_t *next = NULL;
    status = femu_cel_compile_lone(source, production, &next, &line, &column);
    if (status == FEMU_CEL_OK) {
      femu_cel_destroy(*watch->target);
      *watch->target = next;
    }
  } else if (destination == CLI_WATCH_BUCKET) {
    status = femu_services_set_storage_rules(svc, source, &line, &column);
  } else if (destination == CLI_WATCH_DEFAULT) {
    status = femu_services_set_rules(svc, source, &line, &column);
  } else {
    status = femu_services_set_database_rules(svc, femu_slice_from_cstr(watch->database), source, &line, &column);
  }
  if (status == FEMU_CEL_OK) return true;
  /* Obtain parser context only on failure. Use the same bounded diagnostic as the Rules compiler. */
  femu_cel_report_t report = {0};
  femu_cel_ruleset_t *unused = NULL;
  if (status != FEMU_CEL_ERR_OOM) {
    (void)femu_cel_compile_report(source, production, &unused, &report);
    femu_cel_destroy(unused);
  }
  if (!femu_cel_render_report(&report, false, reason, cap))
    snprintf(reason, cap, "%u:%u: cannot compile rules", (unsigned)line, (unsigned)column);
  return false;
}

static void up_poll_watch(femu_server_t *srv, up_watch_t *watch, uint64_t now) {
  if (!cli_watch_due(watch->path && *watch->path, watch->next_ms, now)) return;
  bool confirming = watch->confirming;
  watch->confirming = false;
  struct stat info;
  int failure = 0;
  char fallback[UP_REASON_CAP];
  char *reason = fallback;
  size_t cap = sizeof(fallback);
  reason[0] = '\0';
  errno = 0;
  char *text = read_regular_config(watch->path, &info, FEMU_CONFIG_MAX_BYTES);
  if (!text) failure = errno ? errno : EINVAL;
  if (!failure) {
    femu_slice_t source = femu_slice_from_cstr(text);
    uint8_t digest[32];
    femu_sha256(source, digest);
#if defined(__APPLE__)
    struct timespec modified = info.st_mtimespec;
#elif defined(_WIN32)
    /* The Windows CRT reports whole seconds. Confirmation also compares length and digest. */
    struct timespec modified = {.tv_sec = info.st_mtime, .tv_nsec = 0};
#else
    struct timespec modified = info.st_mtim;
#endif
    if (!confirming) {
      watch->candidate_time = modified;
      watch->candidate_length = info.st_size;
      memcpy(watch->candidate_digest, digest, sizeof digest);
      watch->confirming = true;
      watch->next_ms = cli_watch_after(monotonic_ns(), 250U);
      free(text);
      return;
    }
    bool same_time = watch->candidate_time.tv_sec == modified.tv_sec && watch->candidate_time.tv_nsec == modified.tv_nsec;
    if (!femu_reload_stable(same_time, watch->candidate_length == info.st_size,
                            !memcmp(watch->candidate_digest, digest, sizeof digest))) {
      watch->next_ms = cli_watch_after(monotonic_ns(), watch->delay_ms);
      free(text);
      return;
    }
    if (memcmp(watch->digest, digest, sizeof digest)) {
      if (watch->kind == WATCH_INDEX) reason = up_index_reason(source, watch->path, fallback, &cap);
      if (up_apply_watch(srv, watch, source, reason, cap)) memcpy(watch->digest, digest, sizeof digest);
      else failure = -1;
    }
  }
  free(text);
  uint8_t signature[32] = {0};
  if (failure < 0) femu_sha256(femu_slice_from_cstr(reason), signature);
  bool same = cli_watch_same_error(failure, watch->last_error, !memcmp(signature, watch->last_reason, sizeof signature));
  if (femu_reload_warn(failure != 0, same)) {
    const char *label = watch->kind == WATCH_RTDB ? "Realtime Database rules" :
                        watch->kind == WATCH_STORAGE ? "Storage rules" :
                        watch->kind == WATCH_INDEX ? "Firestore index" : "Firestore rules";
    if (confirming) fprintf(stderr, "warning: %s reload failed; keeping the last-known-good %s: ",
                            label, watch->kind == WATCH_INDEX ? "indexes" : "rules");
    else fprintf(stderr, "warning: %s reload scan failed: ", label);
    if (failure < 0) femu_diagnostic_text(stderr, reason);
    else {
      femu_diagnostic_text(stderr, watch->path);
      fprintf(stderr, ": %s (os error %d)", strerror(failure), failure);
    }
    fputc('\n', stderr);
  }
  if (reason != fallback) free(reason);
  watch->delay_ms = femu_reload_delay(watch->delay_ms, failure && watch->last_error);
  memcpy(watch->last_reason, signature, sizeof signature);
  watch->last_error = failure;
  watch->next_ms = cli_watch_after(monotonic_ns(), watch->delay_ms);
}

static int up_run_watched(femu_server_t *srv, const femu_server_config_t *cfg, up_owned_t *owned) {
  up_watch_t *files = calloc(2U * owned->firebase_json.database_count + owned->firebase_json.storage_count + owned->rtdb.count + 3U, sizeof(*files));
  if (!files) {
    femu_diagnostic_line("femu_cli up: out of memory");
    return 1;
  }
  size_t count = 0;
  const femu_firebase_json_t *fb = &owned->firebase_json;
  if (cfg->product_ports[FEMU_PRODUCT_DATABASE].enabled) {
    for (size_t i = 0; i < owned->rtdb.count; ++i) {
      files[count] = (up_watch_t){.path = owned->rtdb.items[i].path, .database = owned->rtdb.items[i].instance,
                                  .kind = WATCH_RTDB};
      femu_sha256(femu_slice_from_cstr(owned->rtdb_rules_text[i]), files[count++].digest);
    }
  }
  if (!cfg->firestore_disabled) {
    size_t default_slot = FEMU_FIREBASE_JSON_MAX_DATABASES;
    const uint8_t *index_digest = owned->config_index_digest;
    const char *rules = owned->config.rules_source;
    for (size_t i = 0; i < fb->database_count; ++i) {
      const femu_firebase_json_database_t *db = &fb->databases[i];
      if (strcmp(db->database, "(default)") == 0) {
        if (*db->indexes) { default_slot = i; index_digest = owned->index_digest[i]; }
        if (*db->rules) rules = db->rules;
        continue;
      }
      if (*db->rules) {
        files[count] = (up_watch_t){.path = db->rules, .database = db->database};
        memcpy(files[count++].digest, owned->database_digest[i], 32U);
      }
      if (*db->indexes) {
        files[count] = (up_watch_t){.path = db->indexes, .database = db->database, .kind = WATCH_INDEX, .owner = owned, .slot = i};
        memcpy(files[count++].digest, owned->index_digest[i], 32U);
      }
    }
    if (owned->firestore_rules) {
      files[count] = (up_watch_t){.path = rules, .database = "(default)"};
      femu_sha256(cfg->firestore_rules, files[count++].digest);
    }
    if (srv->firestore_index_file) {
      files[count] = (up_watch_t){.path = srv->firestore_index_file, .database = "(default)", .kind = WATCH_INDEX, .owner = owned, .slot = default_slot};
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
    uint64_t first = cli_watch_after(monotonic_ns(), femu_reload_delay(0U, false));
    for (size_t i = 0; i < count; ++i) {
      files[i].delay_ms = femu_reload_delay(0U, false);
      files[i].next_ms = first;
    }
    int timeout;
    do {
      uint64_t now = up_now_ms(monotonic_ns()), deadline = now + 100U;
      for (size_t i = 0; i < count; ++i) {
        up_poll_watch(srv, &files[i], now);
        /* A watch without a path never advances next_ms; skipping it keeps the loop from spinning. */
        deadline = cli_watch_deadline(files[i].path && *files[i].path, files[i].next_ms, deadline);
      }
      now = up_now_ms(monotonic_ns());
      timeout = (int)cli_watch_remaining(deadline, now);
    } while (femu_server_step(srv, timeout));
  }
  /* Capture the terminating signal and the same exit status as an unwatched server. */
  free(files);
  return femu_server_run(srv);
}
