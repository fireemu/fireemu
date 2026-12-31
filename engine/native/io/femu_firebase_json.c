#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "femu_firebase_json.h"
#include "femu_config.h"
#include "femu_format.h"
#include "femu_firebase_json_decide.h"
#include "femu_bytes_decide.h"
#include "femu_hosting_config.h"
#include "femu_hosting_scan.h"
#include "femu_regular_file.h"
#include "femu_source_display.h"

#ifndef _WIN32
#include <arpa/inet.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include "femu_capacity.h"
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "femu_fs_rest_json_syntax.h"
#include "femu_fs_ids.h"
#include "femu_json.h"
#include "femu_config_port_source.h"
#include "femu_cli_port_parser.h"
#include "femu_project_selection.h"
#include "femu_ps_error.h"
#include "femu_ps_rest_json.h"

/* Reference `crates/fireemu/src/config.rs`: `FIRESTORE_ENTRY_KEYS` (3227), `apply_firebase_json` (3956),
 * `apply_firestore` (4172), `apply_functions` (4543); `main.rs` `firebase_json_document` (2340) and `project_dir`
 * (2360); `daemon.rs` 2532-2545 (the strict id check); `fireemu-adapter-grpc/src/admin/rest.rs` `valid_database_id`. */

typedef struct {
  femu_firebase_json_t *out;
  const char *base_dir;
  char *err;
  size_t err_cap;
  femu_firebase_json_note_fn_t note;
  void *note_ctx;
} fbj_ctx_t;

/* The refusal in the caller's buffer, when it gave one. Always false. */
#define fbj_fail(c, ...) (femu_format_bounded((c)->err, (c)->err != NULL ? (c)->err_cap : 0U, __VA_ARGS__), false)

static void fbj_note(fbj_ctx_t *c, const char *fmt, ...) {
  if (c->note == NULL) return;
  char text[1400];
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(text, sizeof(text), fmt, ap);
  va_end(ap);
  c->note(c->note_ctx, text);
}

static const femu_json_val_t *fbj_member(const femu_json_val_t *obj, const char *name) {
  return femu_json_object_get(obj, femu_slice_from_cstr(name));
}

/* `base.join(value)` (`Path::join`): an absolute value stands; otherwise it follows `base` and one separator. */
static bool fbj_join(const char *base, femu_slice_t value, char *out, size_t cap) {
  bool absolute = value.len > 0U && value.ptr[0] == '/';
  size_t bl = absolute ? 0U : strlen(base);
  size_t at = 0U;
  if (!femu_fbj_join(absolute, bl, bl > 0U && base[bl - 1U] == '/', value.len, cap, &at)) return false;
  if (!absolute) {
    memcpy(out, base, bl);
    if (at > bl) out[bl] = '/';
  }
  if (value.len > 0U) memcpy(out + at, value.ptr, value.len);
  out[at + value.len] = '\0';
  return true;
}

/* A path an entry names (`{key}` labels it): a string without control characters that fits once joined. */
static bool fbj_path(fbj_ctx_t *c, const femu_json_val_t *v, const char *key, char out[FEMU_FIREBASE_JSON_MAX_PATH]) {
  if (v->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: %s must be a string", key);
  if (femu_bytes_has_control(v->u.str_val.ptr, v->u.str_val.len)) return fbj_fail(c, "firebase.json: %s must be a path without control characters", key);
  if (!fbj_join(c->base_dir, v->u.str_val, out, FEMU_FIREBASE_JSON_MAX_PATH)) {
    return fbj_fail(c, "firebase.json: %s is longer than %u bytes", key, FEMU_FIREBASE_JSON_MAX_PATH - 1U);
  }
  return true;
}

static bool fbj_remote_template(fbj_ctx_t *c, const femu_json_val_t *section) {
  const femu_json_val_t *file = section && section->kind == FEMU_JSON_OBJECT ? fbj_member(section, "template") : NULL;
  if (!file) {
    if (section) fbj_note(c, "remoteconfig in firebase.json is not read by fireemu and is ignored");
    return true;
  }
  if (!fbj_path(c, file, "remoteconfig.template", c->out->remote_template)) return false;
  femu_slice_t path = file->u.str_val;
  if (!femu_fbj_relative_template(path.ptr, path.len))
    return fbj_fail(c, "firebase.json: remoteconfig.template must be a relative path without '..' components");
  /* The joined relative path already fit in a buffer of the same size. */
  strcpy(c->out->remote_base, c->base_dir);
  return true;
}

#define FBJ_UNKNOWN() do { \
  int width = (int)(key.len > 200U ? 200U : key.len); \
  if (c->out->strict_keys) return fbj_fail(c, "firebase.json: unknown key %s.%.*s", label, width, (const char *)key.ptr); \
  fbj_note(c, "warning: unknown key %s.%.*s ignored", label, width, (const char *)key.ptr); \
} while (0)

#define FBJ_EDITION(path, apply) do { \
  const femu_json_val_t *edition = fbj_member(entry, "edition"); \
  if (edition) { \
    bool enterprise = edition->kind == FEMU_JSON_STRING && femu_slice_eq(edition->u.str_val, femu_slice_from_cstr("enterprise")); \
    if (!enterprise && (edition->kind != FEMU_JSON_STRING || !femu_slice_eq(edition->u.str_val, femu_slice_from_cstr("standard")))) \
      return fbj_fail(c, "firebase.json: %s.edition must be enterprise or standard", path); \
    if (!(apply)) break; \
    c->out->has_edition = true; \
    c->out->enterprise = enterprise; \
  } \
} while (0)

static const char *const k_firestore_entry_keys[] = {"database", "rules", "indexes", "index", "location", "edition", "dataAccessMode", "target", "predeploy", "postdeploy",
                                                      NULL};

static bool fbj_firestore_entry(fbj_ctx_t *c, const femu_json_val_t *entry, const char *label) {
  for (size_t i = 0U; i < entry->u.object_val.count; i++) {
    femu_slice_t key = entry->u.object_val.members[i].key;
    bool known = false;
    for (const char *const *k = k_firestore_entry_keys; *k != NULL; k++) {
      if (femu_slice_eq(key, femu_slice_from_cstr(*k))) known = true;
    }
    if (!known) FBJ_UNKNOWN();
  }
  femu_firebase_json_database_t db;
  memset(&db, 0, sizeof(db));
  const femu_json_val_t *name = fbj_member(entry, "database");
  if (name == NULL) {
    memcpy(db.database, "(default)", sizeof("(default)"));
  } else {
    if (name->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: %s.database must be a string", label);
    femu_slice_t s = name->u.str_val;
    if (s.len == 0U) return fbj_fail(c, "firebase.json: %s.database must not be empty", label);
    if (femu_bytes_has_control(s.ptr, s.len)) return fbj_fail(c, "firebase.json: %s.database must be a name without control characters", label);
    if (!femu_u64_within(s.len, 1U, FEMU_FIREBASE_JSON_DATABASE_MAX - 1U)) {
      return fbj_fail(c, "firebase.json: %s.database is longer than %u bytes", label, FEMU_FIREBASE_JSON_DATABASE_MAX - 1U);
    }
    memcpy(db.database, s.ptr, s.len);
    db.database[s.len] = '\0';
  }
  /* The runtime profile is shared. Validate every edition, but only the default database sets it. */
  FBJ_EDITION(label, strcmp(db.database, "(default)") == 0);
  if (femu_firebase_json_database(c->out, db.database) != NULL) {
    return fbj_fail(c, "firebase.json: firestore declares the database %s twice", db.database);
  }
  char key[96];
  const femu_json_val_t *rules = fbj_member(entry, "rules");
  if (rules != NULL) {
    (void)snprintf(key, sizeof(key), "%s.rules", label);
    if (!fbj_path(c, rules, key, db.rules)) return false;
  }
  const femu_json_val_t *indexes = fbj_member(entry, "indexes");
  if (indexes == NULL) indexes = fbj_member(entry, "index");
  if (indexes != NULL) {
    (void)snprintf(key, sizeof(key), "%s.indexes", label);
    if (!fbj_path(c, indexes, key, db.indexes)) return false;
  }
  if (c->out->database_count >= FEMU_FIREBASE_JSON_MAX_DATABASES) {
    return fbj_fail(c, "firebase.json: firestore declares more than %u databases, more than femu_cli holds",
                    FEMU_FIREBASE_JSON_MAX_DATABASES);
  }
  if (c->out->database_count == c->out->database_capacity) {
    size_t next = femu_capacity_next(c->out->database_capacity, FEMU_FIREBASE_JSON_MAX_DATABASES);
    femu_firebase_json_database_t *entries = realloc(c->out->databases, next * sizeof(*entries));
    if (!entries) return fbj_fail(c, "firebase.json: out of memory");
    c->out->databases = entries;
    c->out->database_capacity = next;
  }
  c->out->databases[c->out->database_count++] = db;
  return true;
}

static bool fbj_firestore(fbj_ctx_t *c, const femu_json_val_t *section) {
  uint8_t shape = femu_fbj_section(section != NULL, section != NULL ? (uint32_t)section->kind : 0U);
  if (shape == 0U) return true;
  if (shape == 1U) return fbj_firestore_entry(c, section, "firestore");
  if (shape == 3U) return fbj_fail(c, "firebase.json: firestore must be an object or an array");
  c->out->firestore_array = true;
  /* The reference checks every element's shape before it reads any entry. */
  for (size_t i = 0U; i < section->u.array_val.count; i++) {
    if (section->u.array_val.items[i].kind != FEMU_JSON_OBJECT) {
      return fbj_fail(c, "firebase.json: firestore[%zu] must be an object", i);
    }
  }
  for (size_t i = 0U; i < section->u.array_val.count; i++) {
    char label[32];
    (void)snprintf(label, sizeof(label), "firestore[%zu]", i);
    if (!fbj_firestore_entry(c, &section->u.array_val.items[i], label)) return false;
  }
  return true;
}

static bool fbj_storage(fbj_ctx_t *c, const femu_json_val_t *section) {
  uint8_t shape = femu_fbj_section(section != NULL, section != NULL ? (uint32_t)section->kind : 0U);
  if (shape == 0U) return true;
  bool array = shape == 2U;
  if (shape == 3U) return fbj_fail(c, "firebase.json: storage must be an object or an array");
  size_t count = array ? section->u.array_val.count : 1U;
  if (count == 0U) return fbj_fail(c, "firebase.json: storage must contain at least one target");
  if (!femu_u64_within(count, 1U, FEMU_STORAGE_RULE_TARGETS)) {
    return fbj_fail(c, "firebase.json has %zu Storage rules targets, exceeding fireemu's local safety budget of %u",
                    count, FEMU_STORAGE_RULE_TARGETS);
  }
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *entry = array ? &section->u.array_val.items[i] : section;
    if (entry->kind != FEMU_JSON_OBJECT) return fbj_fail(c, "firebase.json: storage[%zu] must be an object", i);
    char label[32] = "storage", field[48];
    if (array) (void)snprintf(label, sizeof(label), "storage[%zu]", i);
    for (size_t j = 0U; j < entry->u.object_val.count; j++) {
      femu_slice_t key = entry->u.object_val.members[j].key;
      if (!femu_slice_eq(key, femu_slice_from_cstr("rules")) && !femu_slice_eq(key, femu_slice_from_cstr("target")) &&
          !femu_slice_eq(key, femu_slice_from_cstr("predeploy")) && !femu_slice_eq(key, femu_slice_from_cstr("postdeploy"))) {
        FBJ_UNKNOWN();
      }
    }
    femu_firebase_storage_entry_t *dest = &c->out->storage[i];
    const femu_json_val_t *rules = fbj_member(entry, "rules");
    if (rules == NULL) return fbj_fail(c, "firebase.json: %s.rules is required", label);
    (void)snprintf(field, sizeof(field), "%s.rules", label);
    if (!fbj_path(c, rules, field, dest->rules)) return false;
    const femu_json_val_t *target = fbj_member(entry, "target");
    if (!array) {
      if (target != NULL) return fbj_fail(c, "firebase.json: storage.target is valid only when storage is an array");
      continue;
    }
    if (target == NULL || target->kind != FEMU_JSON_STRING || target->u.str_val.len == 0U) {
      return fbj_fail(c, "firebase.json: %s.target is required and must be a non-empty string", label);
    }
    femu_slice_t name = target->u.str_val;
    if (!femu_fbj_scope_name(name.ptr, name.len, sizeof(dest->target), true)) return fbj_fail(c, "firebase.json: invalid %s.target", label);
    memcpy(dest->target, name.ptr, name.len);
    dest->target[name.len] = '\0';
    for (size_t prior = 0U; prior < i; prior++) {
      if (strcmp(c->out->storage[prior].target, dest->target) == 0) {
        return fbj_fail(c, "firebase.json: storage declares target \"%s\" twice", dest->target);
      }
    }
  }
  c->out->storage_count = count;
  return true;
}

static int fbj_binding_cmp(const void *a, const void *b) {
  return femu_slice_cmp(femu_storage_binding_name(a), femu_storage_binding_name(b));
}

static bool fbj_select_project(fbj_ctx_t *c, const femu_json_val_t *root, const char *requested,
                               femu_slice_t configured, char *project, size_t cap) {
  const femu_json_val_t *projects = fbj_member(root, "projects");
  if (projects != NULL && projects->kind != FEMU_JSON_OBJECT) return fbj_fail(c, ".firebaserc: projects must be an object");
  const char *alias = requested == NULL ? "default" : requested;
  const femu_json_val_t *resolved = fbj_member(projects, alias);
  if (resolved != NULL && resolved->kind != FEMU_JSON_STRING) {
    return fbj_fail(c, ".firebaserc: projects.%s must be a string", alias);
  }
  femu_slice_t id;
  switch (femu_project_source(configured.ptr != NULL, requested != NULL, resolved != NULL)) {
    case FEMU_PROJECT_ALIAS: id = resolved->u.str_val; break;
    case FEMU_PROJECT_LITERAL: id = femu_slice_from_cstr(requested); break;
    case FEMU_PROJECT_CONFIG: id = configured; break;
    default: id = femu_slice_from_cstr("demo-app"); break;
  }
  if (!femu_project_fits(id.len, cap) || femu_bytes_has_control(id.ptr, id.len)) return fbj_fail(c, "invalid project id");
  memcpy(project, id.ptr, id.len);
  project[id.len] = '\0';
  return true;
}

static bool fbj_bind_storage(fbj_ctx_t *c, const femu_firebase_json_t *fb, const femu_json_val_t *root,
                             const char *project, femu_storage_targets_t *out) {
  if (root == NULL) return fbj_fail(c, "firebase.json declares Storage targets but the project has no .firebaserc");
  const femu_json_val_t *targets = fbj_member(root, "targets");
  if (targets == NULL || targets->kind != FEMU_JSON_OBJECT) return fbj_fail(c, ".firebaserc: targets must be an object");
  const femu_json_val_t *scope = fbj_member(targets, project);
  if (scope == NULL || scope->kind != FEMU_JSON_OBJECT) {
    return fbj_fail(c, ".firebaserc: targets.%s.storage is required by firebase.json", project);
  }
  const femu_json_val_t *storage = fbj_member(scope, "storage");
  if (storage == NULL || storage->kind != FEMU_JSON_OBJECT) {
    return fbj_fail(c, ".firebaserc: targets.%s.storage must be an object", project);
  }
  for (size_t i = 0U; i < fb->storage_count; i++) {
    const char *target = fb->storage[i].target;
    const femu_json_val_t *names = fbj_member(storage, target);
    if (names == NULL || names->kind != FEMU_JSON_ARRAY || names->u.array_val.count == 0U) {
      return fbj_fail(c, ".firebaserc: targets.%s.storage.%s must be a non-empty array", project, target);
    }
    for (size_t j = 0U; j < names->u.array_val.count; j++) {
      const femu_json_val_t *value = &names->u.array_val.items[j];
      if (value->kind != FEMU_JSON_STRING || value->u.str_val.len == 0U) {
        return fbj_fail(c, ".firebaserc: targets.%s.storage.%s[%zu] must be a non-empty string", project, target, j);
      }
      femu_slice_t bucket = value->u.str_val;
      const char *why = femu_storage_bucket_violation(bucket);
      if (why != NULL) {
        return fbj_fail(c, ".firebaserc: targets.%s.storage.%s[%zu] is not a valid bucket name: %s", project, target, j, why);
      }
      if (!femu_u64_within(out->count, 0U, FEMU_STORAGE_RULE_BUCKETS - 1U)) {
        return fbj_fail(c, ".firebaserc has more than %u Storage buckets selected for project %s", FEMU_STORAGE_RULE_BUCKETS,
                        project);
      }
      femu_storage_binding_t *binding = &out->bindings[out->count++];
      memcpy(binding->name, bucket.ptr, bucket.len);
      binding->len = bucket.len;
      binding->target = i;
    }
  }
  qsort(out->bindings, out->count, sizeof(out->bindings[0]), fbj_binding_cmp);
  for (size_t i = 1U; i < out->count; i++) {
    if (fbj_binding_cmp(&out->bindings[i - 1U], &out->bindings[i]) == 0) {
      femu_slice_t name = femu_storage_binding_name(&out->bindings[i]);
      return fbj_fail(c, ".firebaserc: Storage bucket \"%.*s\" belongs to more than one target", (int)name.len,
                      (const char *)name.ptr);
    }
  }
  return true;
}

/* The general discovery pass skips a writable working directory before looking for configuration files.
 * The separate alias lookup then reports its own refusal if a regular .firebaserc exists. */
static void fbj_discovery_warning(const char *directory, uint32_t action) {
  uint8_t wording = femu_fbj_discovery(action, femu_bytes_eq((const uint8_t *)directory, strlen(directory), (const uint8_t *)"/", 1U));
  bool alias = (wording & 1U) != 0U;
  const char *suffix = alias ? ((wording & 2U) != 0U ? "/.firebaserc" : ".firebaserc") : "";
  fprintf(stderr, "warning: config discovery skipped %s%s: it ", directory, suffix);
  static const char *const reasons[] = {"can be written by any user, so it is not searched",
                                        "is in a directory that cannot be inspected", NULL, "can be written by any user"};
  if (wording / 4U == 2U) fprintf(stderr, "is in %s, which can be written by any user", directory);
  else fputs(reasons[wording / 4U], stderr);
  const char *instead = alias ? "the project is not taken from it (pass --project)" : "the built-in defaults apply";
  fprintf(stderr, ", so it may have been put there by someone else; %s. Load a file explicitly with --config or --firebase-json, or pass --no-config-discovery to silence this warning\n", instead);
}

/* Match config_discovery::open. Follow ordinary links, inspect the opened handle and keep it for the read. */
static FILE *fbj_open_project_file(const char *path, bool discovered) {
  char cwd[FEMU_FIREBASE_JSON_MAX_PATH + 1U];
  const char *slash = strrchr(path, '/');
  size_t n = slash == path ? 1U : slash ? (size_t)(slash - path) : 0U;
  if (n >= sizeof(cwd)) return NULL;
  if (n) {
    memcpy(cwd, path, n);
    cwd[n] = 0;
  } else {
    strcpy(cwd, ".");
  }
  struct stat directory, file;
  bool inspected = discovered && stat(cwd, &directory) == 0;
  bool writable = inspected && (directory.st_mode & S_IWOTH) != 0;
  bool working = strcmp(cwd, ".") == 0;
  if (discovered && ((working && !getcwd(cwd, sizeof(cwd))) || femu_utf8_has_control_char(femu_slice_from_cstr(cwd)))) {
    strcpy(cwd, ".");
  }
  if (writable && working) fbj_discovery_warning(cwd, FEMU_PROJECT_FILE_ABSENT);
  int fd = femu_open_nonblocking(path);
  if (fd < 0) return NULL;
  bool regular = fstat(fd, &file) == 0 && S_ISREG(file.st_mode);
  uint32_t action = femu_project_file_action(regular, discovered, inspected, writable, regular && (file.st_mode & S_IWOTH) != 0);
  FILE *fp = NULL;
  if (action == FEMU_PROJECT_FILE_READ) fp = femu_regular_stream(fd);
  else if (action != FEMU_PROJECT_FILE_ABSENT) fbj_discovery_warning(cwd, action);
  if (fp == NULL) close(fd);
  return fp;
}

/* Rust reports the first invalid scalar, distinguishing an unfinished final sequence from a bad byte. */
static bool fbj_discovered_utf8_error(fbj_ctx_t *c, const char *path, const uint8_t *text, size_t n) {
  size_t at = 0U;
  while (at < n) {
    size_t width = femu_utf8_step(text, n, at);
    if (width == 0U) {
      size_t bytes = femu_fs_json_invalid_utf8_prefix(text, n, at);
      if (bytes == n - at && text[at] >= 0xc2U && text[at] <= 0xf4U) {
        return fbj_fail(c, "cannot read %s: incomplete utf-8 byte sequence from index %zu", path, at);
      }
      return fbj_fail(c, "cannot read %s: invalid utf-8 sequence of %zu bytes from index %zu", path, bytes, at);
    }
    at += width;
  }
  return fbj_fail(c, "cannot read %s: invalid utf-8", path);
}

static bool fbj_check_hosting_targets(fbj_ctx_t *c, femu_hosting_config_t *config, const femu_json_val_t *rc,
                                       const char *project) {
  if (!config) return true;
  const femu_json_val_t *hosting = config->sites;
  const femu_json_val_t *scope = fbj_member(fbj_member(rc, "targets"), project);
  const femu_json_val_t *targets = fbj_member(scope, "hosting");
  bool array = hosting->kind == FEMU_JSON_ARRAY;
  size_t count = array ? hosting->u.array_val.count : 1U;
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *site = array ? &hosting->u.array_val.items[i] : hosting;
    const femu_json_val_t *target = fbj_member(site, "target");
    if (!target || target->kind != FEMU_JSON_STRING) continue;
    femu_slice_t key = target->u.str_val;
    const femu_json_val_t *matches = femu_json_object_get(targets, key);
    char text[256];
    femu_hosting_display(key, text, sizeof(text));
    bool linked = matches != NULL && matches->kind == FEMU_JSON_ARRAY;
    size_t links = linked ? matches->u.array_val.count : 0U;
    const femu_json_val_t *name = links == 1U ? matches->u.array_val.items : NULL;
    uint8_t link = femu_fbj_target_link(linked, links, name != NULL && name->kind == FEMU_JSON_STRING,
                                        name != NULL && name->kind == FEMU_JSON_STRING ? name->u.str_val.len : 0U);
    if (link == 1U)
      return fbj_fail(c, "Deploy target %s not configured for project %s. Configure with:\n\n  firebase target:apply hosting %s <site>",
                      text, project, text);
    if (link == 2U)
      return fbj_fail(c, "Hosting target %s is linked to %zu sites; exactly one is required", text, matches->u.array_val.count);
    if (link == 3U)
      return fbj_fail(c, ".firebaserc: targets.%s.hosting.%s[0] must be a non-empty string", project, text);
    if (!config->resolved) config->resolved = femu_arena_calloc(&config->arena, count, sizeof(*name));
    uint8_t *bytes = femu_arena_alloc(&config->arena, name->u.str_val.len);
    if (!config->resolved || !bytes) return fbj_fail(c, "hosting: out of memory");
    memcpy(bytes, name->u.str_val.ptr, name->u.str_val.len);
    config->resolved[i] = *name;
    config->resolved[i].u.str_val.ptr = bytes;
  }
  return true;
}

static bool fbj_bind_rtdb(fbj_ctx_t *c, const femu_firebase_json_t *fb, const femu_json_val_t *root,
                          const char *project, femu_rtdb_bindings_t *out) {
  out->count = 0U;
  const femu_json_val_t *scope = fbj_member(fbj_member(fbj_member(root, "targets"), project), "database");
  for (size_t i = 0U; i < fb->rtdb_count; i++) {
    const femu_firebase_rtdb_entry_t *entry = &fb->rtdb[i];
    const femu_json_val_t *names = entry->target ? fbj_member(scope, entry->name) : NULL;
    if (entry->target && (!names || names->kind != FEMU_JSON_ARRAY || !names->u.array_val.count))
      return fbj_fail(c, "Deploy target %s not configured for project %s. Configure with:\n\n  firebase target:apply database %s <resources...>",
                      entry->name, project, entry->name);
    size_t count = names ? names->u.array_val.count : 1U;
    for (size_t j = 0U; j < count; j++) {
      if (!femu_u64_within(out->count, 0U, FEMU_RTDB_RULE_BINDINGS - 1U)) return fbj_fail(c, "too many database rules bindings");
      char *instance = out->items[out->count].instance;
      size_t cap = sizeof(out->items[out->count].instance);
      if (entry->use_default) {
        if (snprintf(instance, cap, "%s-default-rtdb", project) >= (int)cap) return fbj_fail(c, "database instance too long");
      } else {
        femu_slice_t name = femu_slice_from_cstr(entry->name);
        if (names) {
          const femu_json_val_t *item = &names->u.array_val.items[j];
          if (item->kind != FEMU_JSON_STRING)
            return fbj_fail(c, ".firebaserc: targets.%s.database.%s[%zu] must be a string", project, entry->name, j);
          name = item->u.str_val;
        }
        if (!femu_fbj_scope_name(name.ptr, name.len, cap, false)) return fbj_fail(c, "invalid database instance");
        memcpy(instance, name.ptr, name.len);
        instance[name.len] = '\0';
      }
      out->items[out->count++].path = entry->rules;
    }
  }
  return true;
}

static bool resolve_project(const char *firebase_path, const femu_firebase_json_t *fb, bool discovered,
                            const char *requested, femu_slice_t configured, char *project, size_t project_cap,
                            femu_storage_targets_t *targets,
                            bool inspect, femu_rtdb_bindings_t *bindings, char *err, size_t err_cap) {
  fbj_ctx_t c = {NULL, NULL, err, err_cap, NULL, NULL};
  if (targets != NULL) targets->count = 0U;
  /* A valid Firebase file name can be shorter than the sibling name. Keep room for the full directory and both the separator and terminator. */
  static const char rc_name[] = ".firebaserc";
  char path[FEMU_FIREBASE_JSON_MAX_PATH + sizeof(rc_name)];
  if (!femu_firebase_json_join(firebase_path != NULL ? firebase_path : ".", rc_name, path, sizeof(path))) {
    return fbj_fail(&c, "the .firebaserc path is too long");
  }
  FILE *fp = fbj_open_project_file(path, discovered);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) {
    if (fp != NULL) fclose(fp);
    return fbj_fail(&c, ".firebaserc: out of memory");
  }
  femu_json_val_t document;
  char nul_path[256];
  const femu_json_val_t *root = NULL;
  bool ok = true;
  if (fp != NULL) {
    const size_t limit = discovered ? 16U * 1024U * 1024U : FEMU_FIREBASE_JSON_MAX_BYTES;
    uint8_t *text = (uint8_t *)femu_arena_alloc(&arena, limit + 1U);
    size_t n = text == NULL ? 0U : femu_read_regular(text, limit + 1U, fp);
    int read_error = ferror(fp) ? errno : 0;
    fclose(fp);
    if (text == NULL) ok = fbj_fail(&c, ".firebaserc: out of memory");
    else if (read_error != 0) {
      if (discovered) ok = fbj_fail(&c, "cannot read %s: %s (os error %d)", path, strerror(read_error), read_error);
    } else if (n > limit) {
      if (discovered) ok = fbj_fail(&c, "cannot read %s: it is larger than 16 MiB, the most a discovered configuration file may hold", path);
      else ok = fbj_fail(&c, ".firebaserc is larger than %u bytes", FEMU_FIREBASE_JSON_MAX_BYTES);
    } else if (!femu_utf8_validate(text, n)) {
      if (discovered) ok = fbj_discovered_utf8_error(&c, path, text, n);
    } else {
      femu_slice_t json = femu_slice_from_bytes(text, n);
      if (femu_json_parse_unsigned(json, &arena, (femu_json_parse_opts_t){127U, false}, &document) != FEMU_JSON_OK) {
        if (!inspect) ok = fbj_fail(&c, "%s does not parse", path);
        else {
          femu_ps_buf_t why;
          femu_ps_buf_init(&why);
          (void)femu_ps_serde_json_check(json, &why);
          ok = fbj_fail(&c, "%s does not parse: %s", path, why.failed || !why.ptr ? "invalid JSON" : why.ptr);
          femu_ps_buf_free(&why);
        }
      } else if (femu_config_nul_at(&document, nul_path, sizeof(nul_path), 0U)) {
        ok = fbj_fail(&c, ".firebaserc: %s must not contain U+0000", nul_path);
      } else {
        root = &document;
      }
    }
  }
  if (ok) ok = fbj_select_project(&c, root, requested, configured, project, project_cap);
  if (ok && targets != NULL) {
    ok = fbj_bind_storage(&c, fb, root, project, targets);
    if (!ok) targets->count = 0U;
  }
  if (ok && bindings) ok = fbj_bind_rtdb(&c, fb, root, project, bindings);
  if (ok && fb && fb->hosting) {
    ok = fbj_check_hosting_targets(&c, fb->hosting, root, project);
    fb->hosting->target_error = !ok;
  }
  femu_arena_destroy(&arena);
  return ok;
}

bool femu_firebase_json_resolve_startup(const char *firebase_path, const femu_firebase_json_t *fb, bool discovered,
                                        const char *requested, femu_slice_t configured, char *project, size_t project_cap,
                                        femu_storage_targets_t *targets, femu_rtdb_bindings_t *bindings, char *err, size_t err_cap) {
  return resolve_project(firebase_path, fb, discovered, requested, configured, project, project_cap, targets, false, bindings, err, err_cap);
}

bool femu_firebase_json_resolve_project(const char *firebase_path, const femu_firebase_json_t *fb, bool discovered,
                                        const char *requested, femu_slice_t configured, char *project, size_t project_cap,
                                        femu_storage_targets_t *targets, char *err, size_t err_cap) {
  return resolve_project(firebase_path, fb, discovered, requested, configured, project, project_cap, targets, false, NULL, err, err_cap);
}

bool femu_firebase_json_inspect_project(const char *path, const femu_firebase_json_t *fb, bool discovered,
                                         const char *requested, femu_slice_t configured,
                                         char *err, size_t err_cap) {
  char project[FEMU_MAX_PROJECT_DB_ID_BYTES + 1U];
  bool targeted = fb->storage_count && fb->storage[0].target[0];
  femu_storage_targets_t *targets = targeted ? calloc(1, sizeof(*targets)) : NULL;
  if (targeted && !targets) {
    snprintf(err, err_cap, "out of memory");
    return false;
  }
  bool ok = resolve_project(path, fb, discovered, requested, configured, project, sizeof(project), targets, true, NULL, err, err_cap);
  free(targets);
  return ok;
}

static bool fbj_function_entry(fbj_ctx_t *c, const femu_json_val_t *chosen, const char *label, femu_fn_codebase_t *base) {
  static const char *const keys[] = {"source", "codebase", "runtime", "ignore", "kit", "instances", "sourcePackage", "port", "predeploy", "postdeploy"};
  if (chosen->kind != FEMU_JSON_OBJECT) return fbj_fail(c, "firebase.json: %s must be an object", label);
  for (size_t i = 0; i < chosen->u.object_val.count; ++i) {
    femu_slice_t key = chosen->u.object_val.members[i].key;
    if (femu_slice_eq(key, femu_slice_from_cstr("disallowLegacyRuntimeConfig"))) {
      if (chosen->u.object_val.members[i].value->kind != FEMU_JSON_BOOL)
        return fbj_fail(c, "firebase.json: %s.disallowLegacyRuntimeConfig must be a boolean", label);
      fbj_note(c, "%s.disallowLegacyRuntimeConfig in firebase.json is not read by fireemu and is ignored", label);
      continue;
    }
    bool known = false;
    for (size_t j = 0; j < sizeof keys / sizeof *keys; ++j)
      if (femu_slice_eq(key, femu_slice_from_cstr(keys[j]))) known = true;
    if (!known) FBJ_UNKNOWN();
    /* A deploy reads these three, so ignoring them in silence hides functions that never run locally. */
    if (femu_slice_eq(key, femu_slice_from_cstr("kit")) || femu_slice_eq(key, femu_slice_from_cstr("instances")) ||
        femu_slice_eq(key, femu_slice_from_cstr("sourcePackage"))) {
      fbj_note(c, "warning: %s.%.*s is ignored: fireemu does not load function kits, so the functions "
                  "they declare do not run locally", label, (int)key.len, (const char *)key.ptr);
    }
  }
  const femu_json_val_t *cb = fbj_member(chosen, "codebase");
  if (cb && cb->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: %s.codebase must be a string", label);
  femu_slice_t name = cb ? cb->u.str_val : femu_slice_from_cstr("default");
  bool valid = name.len > 0 && name.len < sizeof base->name;
  for (size_t i = 0; valid && i < name.len; ++i) valid = femu_codebase_byte(name.ptr[i]);
  if (!valid)
    return fbj_fail(c, "firebase.json: %s.codebase must be 1 to 63 characters of lowercase letters, digits, underscores or dashes", label);
  memcpy(base->name, name.ptr, name.len);
  base->name[name.len] = 0;
  const femu_json_val_t *runtime = fbj_member(chosen, "runtime");
  if (runtime) {
    if (runtime->kind != FEMU_JSON_STRING || !runtime->u.str_val.len ||
        runtime->u.str_val.len >= sizeof(base->runtime) || femu_bytes_has_control(runtime->u.str_val.ptr, runtime->u.str_val.len))
      return fbj_fail(c, "firebase.json: %s.runtime must be a runtime name", label);
    memcpy(base->runtime, runtime->u.str_val.ptr, runtime->u.str_val.len);
    base->runtime[runtime->u.str_val.len] = 0;
  }
  const femu_json_val_t *ignore = fbj_member(chosen, "ignore");
  if (ignore) {
    if (ignore->kind != FEMU_JSON_ARRAY) return fbj_fail(c, "firebase.json: %s.ignore must be an array", label);
    for (size_t i = 0; i < ignore->u.array_val.count; ++i)
      if (ignore->u.array_val.items[i].kind != FEMU_JSON_STRING)
        return fbj_fail(c, "firebase.json: %s.ignore must contain strings", label);
    femu_arena_t arena;
    femu_slice_t json;
    if (!femu_arena_init(&arena, 8192U)) return fbj_fail(c, "out of memory");
    bool ok = femu_json_write(ignore, &arena, &json) == FEMU_JSON_OK && json.len < sizeof base->ignore;
    if (ok) {
      memcpy(base->ignore, json.ptr, json.len);
      base->ignore[json.len] = 0;
    }
    femu_arena_destroy(&arena);
    if (!ok) return fbj_fail(c, "firebase.json: %s.ignore is too large", label);
  }
  const femu_json_val_t *source = fbj_member(chosen, "source");
  if (!source) {
    base->default_source = true;
    if (fbj_join(c->base_dir, femu_slice_from_cstr("functions"), base->source, sizeof base->source)) return true;
    return fbj_fail(c, "firebase.json: %s.source path is too long", label);
  }
  char key[64];
  (void)snprintf(key, sizeof(key), "%s.source", label);
  return fbj_path(c, source, key, base->source);
}

bool femu_firebase_select_functions(const femu_firebase_json_t *fb, femu_slice_t only,
                                    const femu_fn_codebase_t **bases, size_t *count, char *error, size_t cap) {
  *bases = fb->codebases;
  *count = fb->codebase_count;
  if (only.len) {
    for (size_t i = 0; i < fb->codebase_count; ++i) {
      const char *codebase = fb->codebases[i].name;
      if (!femu_bytes_eq(only.ptr, only.len, (const uint8_t *)codebase, strlen(codebase))) continue;
      *bases = &fb->codebases[i];
      *count = 1;
      return true;
    }
    snprintf(error, cap, "--only functions:%.*s: firebase.json declares no such codebase", (int)only.len, (const char *)only.ptr);
    return false;
  }
  if (!femu_u64_within(*count, 0U, FEMU_FN_CODEBASE_LIMIT)) {
    snprintf(error, cap, "firebase.json has %zu selected Functions codebases, exceeding fireemu's local safety budget of %u; use --only functions:<codebase> to start one runner", *count, FEMU_FN_CODEBASE_LIMIT);
    return false;
  }
  return true;
}

static bool fbj_functions(fbj_ctx_t *c, const femu_json_val_t *section) {
  if (!section) return true;
  femu_firebase_json_t *fb = c->out;
  fb->has_functions = true;
  uint8_t shape = femu_fbj_section(true, (uint32_t)section->kind);
  bool array = shape == 2U;
  if (shape == 3U)
    return fbj_fail(c, "firebase.json: functions must be an object or an array");
  size_t count = array ? section->u.array_val.count : 1U;
  if (!femu_u64_within(count, 0U, sizeof fb->codebases / sizeof *fb->codebases))
    return fbj_fail(c, "firebase.json: too many Functions declarations");
  for (size_t i = 0; i < count; ++i) {
    char label[40] = "functions";
    if (array) snprintf(label, sizeof label, "functions[%zu]", i);
    femu_fn_codebase_t *base = &fb->codebases[i];
    if (!fbj_function_entry(c, array ? &section->u.array_val.items[i] : section, label, base)) return false;
    for (size_t j = 0; j < i; ++j)
      if (!strcmp(base->name, fb->codebases[j].name))
        return fbj_fail(c, "firebase.json: functions declares the codebase \"%s\" twice", base->name);
    if (!i || femu_bytes_eq((const uint8_t *)base->name, strlen(base->name), (const uint8_t *)"default", 7U)) {
      strcpy(fb->functions_source, base->source);
      strcpy(fb->functions_runtime, base->runtime);
      strcpy(fb->functions_ignore, base->ignore);
    }
  }
  fb->codebase_count = count;
  return true;
}

/* Some libc implementations accept leading zeroes in dotted IPv4, including the tail of an IPv6 literal. */
static bool fbj_ipv4_spelling(const char *host) {
  if (strchr(host, '.') == NULL) return true;
  const char *colon = strrchr(host, ':');
  const char *tail = colon ? colon + 1 : host;
  struct in_addr ip;
  char canonical[INET_ADDRSTRLEN];
  return inet_pton(AF_INET, tail, &ip) == 1 && inet_ntop(AF_INET, &ip, canonical, sizeof(canonical)) != NULL &&
         strcmp(tail, canonical) == 0;
}

/* Match emulator_host before applying any port override. Never resolve arbitrary DNS names. */
static bool fbj_host(fbj_ctx_t *c, const femu_json_val_t *entry, const char *name, bool allow, char *dest) {
  const femu_json_val_t *host = fbj_member(entry, "host");
  if (host == NULL) return true;
  if (host->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: emulators.%s.host must be a string", name);
  femu_slice_t value = host->u.str_val;
  uint8_t loopback = femu_fbj_loopback(value.ptr, value.len);
  if (loopback != 0U) {
    static const char *const bound[] = {"", "127.0.0.1", "::1", ""}; /* `localhost` is the empty default */
    strcpy(dest, bound[loopback]);
    return true;
  }
  size_t name_len = strlen(name);
  bool product = femu_fbj_product((const uint8_t *)name, name_len);
  char key[512];
  femu_ps_buf_t quoted;
  femu_ps_buf_init(&quoted);
  femu_ps_buf_debug_str(&quoted, value.ptr, value.len);
  snprintf(key, sizeof(key), "firebase.json: emulators.%s.host %s", name, quoted.failed ? "" : quoted.ptr);
  femu_ps_buf_free(&quoted);
  if (!allow) {
    return fbj_fail(c, "%s: only loopback hosts are accepted (127.0.0.1, localhost, ::1); fireemu serves without a credential on loopback, so a routable host such as 0.0.0.0 or :: is refused rather than exposing the suite to the network%s",
                    key, product ? "; to serve a container or another host, set network.allowNonLoopbackHosts to true in fireemu.toml (the control API stays on loopback)" : "");
  }
  if (!product) {
    return fbj_fail(c, "%s: the %s emulator stays on loopback even with network.allowNonLoopbackHosts; only the product emulators (firestore, auth, storage, functions, eventarc, tasks, pubsub, database) may listen on another address", key, name);
  }
  struct in6_addr ip6;
  struct in_addr ip4;
  size_t from = 0U, len = 0U;
  if (femu_fbj_host_text(value.ptr, value.len, sizeof(femu_bind_host_t), &from, &len)) {
    memcpy(dest, value.ptr + from, len);
    dest[len] = 0;
    bool v4 = inet_pton(AF_INET, dest, &ip4) == 1;
    if ((v4 || inet_pton(AF_INET6, dest, &ip6) == 1) && fbj_ipv4_spelling(dest)) {
      bool auth = femu_bytes_eq((const uint8_t *)name, name_len, (const uint8_t *)"auth", 4U);
      if (femu_fbj_bind_ok(auth, v4, v4 && ip4.s_addr == 0U, !v4 && IN6_IS_ADDR_UNSPECIFIED(&ip6))) return true;
      return fbj_fail(c, "%s: the Auth port also serves the control API, which answers loopback peers only, so Auth listens on loopback or on every interface (0.0.0.0 or ::), not on one other address", key);
    }
  }
  return fbj_fail(c, "%s: with network.allowNonLoopbackHosts a host must be localhost or an IP address (for example 0.0.0.0 or ::)", key);
}

/* One `emulators.<name>` entry of a product with its own port (`emulator_addr`). */
static bool fbj_emulator_port(fbj_ctx_t *c, const femu_json_val_t *entry, const char *name, bool *has_port,
                              uint16_t *port) {
  if (entry->kind != FEMU_JSON_OBJECT) return fbj_fail(c, "firebase.json: emulators.%s must be an object", name);
  const femu_json_val_t *p = fbj_member(entry, "port");
  if (p != NULL) {
    if (p->kind == FEMU_JSON_INT64 && p->u.int64_val >= 0 && p->u.int64_val <= 65535) {
      *port = (uint16_t)p->u.int64_val;
    } else if (p->kind != FEMU_JSON_STRING || !p->u.str_val.len || p->u.str_val.ptr[0] == '+' ||
               !femu_cli_port_bytes(p->u.str_val.ptr, p->u.str_val.len, port)) {
      return fbj_fail(c, "firebase.json: emulators.%s.port must be an integer from 0 to 65535", name);
    }
    *has_port = true;
  }
  return true;
}

static bool fbj_emulators(fbj_ctx_t *c, const femu_json_val_t *section, bool allow) {
  if (section == NULL) return true;
  if (section->kind != FEMU_JSON_OBJECT) return fbj_fail(c, "firebase.json: emulators must be an object");
  for (size_t i = 0U; i < section->u.object_val.count; i++) {
    femu_slice_t key = section->u.object_val.members[i].key;
    const femu_json_val_t *entry = section->u.object_val.members[i].value;
    static const char *const names[] = {"hosting", "auth", "firestore", "functions", "storage", "database",
                                        "pubsub", "tasks", "eventarc", "hub", "ui", "logging"};
    enum { HOSTING, AUTH, FIRESTORE, FUNCTIONS, STORAGE, DATABASE, PUBSUB, TASKS, EVENTARC, HUB, UI, LOGGING, OTHER };
    size_t which = OTHER;
    for (size_t j = 0U; j < OTHER; j++) {
      if (femu_bytes_eq(key.ptr, key.len, (const uint8_t *)names[j], strlen(names[j]))) {
        which = j;
        break;
      }
    }
    bool single_project = femu_slice_eq(key, femu_slice_from_cstr("singleProjectMode"));
    if (which == OTHER && c->out->strict_keys && !single_project &&
        !femu_slice_eq(key, femu_slice_from_cstr("dataconnect")) &&
        !femu_slice_eq(key, femu_slice_from_cstr("apphosting")))
      return fbj_fail(c, "firebase.json: unknown key emulators.%.*s", (int)(key.len > 200U ? 200U : key.len), (const char *)key.ptr);
    if (which != OTHER && entry->kind == FEMU_JSON_OBJECT) {
      for (size_t j = 0; j < entry->u.object_val.count; ++j) {
        femu_slice_t field = entry->u.object_val.members[j].key;
        if (femu_slice_eq(field, femu_slice_from_cstr("host")) || femu_slice_eq(field, femu_slice_from_cstr("port")) ||
            (which == UI && femu_slice_eq(field, femu_slice_from_cstr("enabled"))) ||
            (which == FIRESTORE && (femu_slice_eq(field, femu_slice_from_cstr("edition")) ||
                                    femu_slice_eq(field, femu_slice_from_cstr("websocketPort")))) ||
            (which == FUNCTIONS && femu_slice_eq(field, femu_slice_from_cstr("debugPort")))) continue;
        int width = (int)(field.len > 200U ? 200U : field.len);
        if (c->out->strict_keys)
          return fbj_fail(c, "firebase.json: unknown key emulators.%s.%.*s", names[which], width, (const char *)field.ptr);
        fbj_note(c, "warning: unknown key emulators.%s.%.*s ignored", names[which], width, (const char *)field.ptr);
      }
    }
    if (which == HOSTING || single_project) continue;
    femu_bind_hosts_t *hosts = &c->out->hosts;
    char *const host_dest[] = {NULL, hosts->auth, hosts->firestore, hosts->functions, hosts->storage, hosts->database,
                               hosts->pubsub, hosts->tasks, hosts->eventarc, hosts->hub, hosts->ui, c->out->logging_host};
    if (which != OTHER && entry->kind == FEMU_JSON_OBJECT && !fbj_host(c, entry, names[which], allow, host_dest[which])) {
      return false;
    }
    if (which == AUTH) {
      if (!fbj_emulator_port(c, entry, "auth", &c->out->has_http_port, &c->out->http_port)) return false;
    } else if (which == FIRESTORE) {
      c->out->firestore_emulator = true;
      if (entry->kind == FEMU_JSON_OBJECT) FBJ_EDITION("emulators.firestore", true);
      if (!fbj_emulator_port(c, entry, "firestore", &c->out->has_firestore_port, &c->out->firestore_port)) return false;
    } else if (which == FUNCTIONS) {
      c->out->functions_emulator = true;
      if (!fbj_emulator_port(c, entry, "functions", &c->out->has_functions_port, &c->out->functions_port)) return false;
    } else if (which == DATABASE) {
      if (!fbj_emulator_port(c, entry, "database", &c->out->has_database_port,
                             &c->out->database_port)) {
        return false;
      }
      c->out->has_database = true;
    } else if (which == PUBSUB) {
      if (!fbj_emulator_port(c, entry, "pubsub", &c->out->has_pubsub_port, &c->out->pubsub_port)) {
        return false;
      }
      c->out->has_pubsub = true;
    } else if (which == STORAGE) {
      if (!fbj_emulator_port(c, entry, "storage", &c->out->has_storage_port,
                             &c->out->storage_port)) {
        return false;
      }
      c->out->has_storage = true;
    } else if (which == TASKS) {
      if (!fbj_emulator_port(c, entry, "tasks", &c->out->has_tasks_port, &c->out->tasks_port)) {
        return false;
      }
      c->out->has_tasks = true;
    } else if (which == EVENTARC) {
      if (!fbj_emulator_port(c, entry, "eventarc", &c->out->has_eventarc_port, &c->out->eventarc_port)) {
        return false;
      }
      c->out->has_eventarc = true;
    } else if (which == LOGGING) {
      if (!fbj_emulator_port(c, entry, "logging", &c->out->has_logging_port, &c->out->logging_port)) return false;
      c->out->has_logging = true;
    } else if (which == HUB) {
      if (!fbj_emulator_port(c, entry, "hub", &c->out->has_hub_port, &c->out->hub_port)) return false;
      c->out->has_hub = true;
    } else if (which == UI) {
      if (!fbj_emulator_port(c, entry, "ui", &c->out->has_ui_port, &c->out->ui_port)) {
        return false;
      }
      const femu_json_val_t *en = femu_json_object_get(entry, femu_slice_from_cstr("enabled"));
      if (en != NULL) {
        if (en->kind != FEMU_JSON_BOOL) {
          return fbj_fail(c, "firebase.json: emulators.ui.enabled must be a boolean");
        }
        c->out->has_ui_enabled = true;
        c->out->ui_enabled = en->u.bool_val;
      }
      c->out->has_ui = true;
    } else {
      fbj_note(c, "emulators.%.*s in firebase.json is not read by fireemu and is ignored",
               (int)(key.len > 200U ? 200U : key.len), (const char *)key.ptr);
    }
  }
  return true;
}

void femu_firebase_json_storage_port(const femu_firebase_json_t *fb, bool has_flag, uint16_t flag,
                                     bool *dedicated, uint16_t *port) {
  *port = femu_storage_configured_port(*dedicated, *port, fb->has_storage_port, fb->storage_port, has_flag, flag);
  *dedicated = true;
}

/* Rust treats auth.providers as deployment data when schemaVersion is absent. */
bool femu_firebase_json_check_keys(const femu_json_val_t *root, const char *label, char *err, size_t err_cap) {
  fbj_ctx_t c = {NULL, NULL, err, err_cap, NULL, NULL};
  static const char *const keys[] = {
    "firebaseJson", "profile", "productionExact", "bind", "projects", "limits", "rules",
    "appCheck", "events", "eventarc", "scheduler", "trace", "daemon"};
  static const char *const auth_keys[] = {
    "enabled", "apiKeys", "requireClientApiKey", "projectIssuer", "idTokenSigning", "customTokenSigners",
    "allowUnsignedCustomTokens", "allowUnsignedIdTokens", "allowCrossProjectIdTokens", "idpSigners", "idpAssertions", "totp", "mfa",
    "authorizedDomains", "multiTenant", "tenants", "tenantIdFormat", "secretMaterialization",
    "forwardInboundCredentials", "improvedEmailPrivacy", "logActionCodes", "passwordPolicy",
    "passwordPolicyOverrides", "signIn", "client", "configOverrides", "blockingFunctions", "quota",
    "quotaSimulation"};
  const femu_json_val_t *auth = fbj_member(root, "auth");
  const char *key = NULL, *prefix = "";
  _Static_assert(sizeof(keys) <= sizeof(auth_keys), "present holds a flag for every key");
  uint8_t present[sizeof(auth_keys) / sizeof(auth_keys[0])];
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) present[i] = fbj_member(root, keys[i]) != NULL;
  size_t first = femu_bytes_first_set(present, sizeof(keys) / sizeof(keys[0]));
  if (first < sizeof(keys) / sizeof(keys[0])) key = keys[first];
  if (!key && auth && auth->kind == FEMU_JSON_OBJECT) {
    prefix = "auth.";
    for (size_t i = 0; i < sizeof(auth_keys) / sizeof(auth_keys[0]); ++i) present[i] = fbj_member(auth, auth_keys[i]) != NULL;
    first = femu_bytes_first_set(present, sizeof(auth_keys) / sizeof(auth_keys[0]));
    if (first < sizeof(auth_keys) / sizeof(auth_keys[0])) key = auth_keys[first];
  }
  return !key || fbj_fail(&c, "%s: %s%s requires a fireemu canonical configuration; add \"schemaVersion\": 1 and pass it with --config", label, prefix, key);
}

static bool fbj_database(fbj_ctx_t *c, const femu_json_val_t *section) {
  uint8_t shape = femu_fbj_section(section != NULL, section != NULL ? (uint32_t)section->kind : 0U);
  if (shape == 0U) return true;
  bool array = shape == 2U;
  if (shape == 3U) return fbj_fail(c, "firebase.json: database must be an object or an array");
  size_t count = array ? section->u.array_val.count : 1U;
  for (size_t i = 0; array && i < count; ++i)
    if (section->u.array_val.items[i].kind != FEMU_JSON_OBJECT)
      return fbj_fail(c, "firebase.json: database[%zu] must be an object", i);
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *entry = array ? &section->u.array_val.items[i] : section;
    char label[32] = "database";
    if (array) snprintf(label, sizeof(label), "database[%zu]", i);
    for (size_t j = 0; j < entry->u.object_val.count; ++j) {
      femu_slice_t key = entry->u.object_val.members[j].key;
      if (!femu_slice_eq(key, femu_slice_from_cstr("rules")) && !femu_slice_eq(key, femu_slice_from_cstr("instance")) &&
          !femu_slice_eq(key, femu_slice_from_cstr("target")) && !femu_slice_eq(key, femu_slice_from_cstr("predeploy")) &&
          !femu_slice_eq(key, femu_slice_from_cstr("postdeploy")))
        FBJ_UNKNOWN();
    }
    const femu_json_val_t *rules = fbj_member(entry, "rules");
    if (rules && rules->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: %s.rules must be a string", label);
    if (!rules && array) return fbj_fail(c, "firebase.json: %s.rules is required", label);
    const femu_json_val_t *instance = fbj_member(entry, "instance"), *target = fbj_member(entry, "target");
    if (instance && instance->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: %s.instance must be a string", label);
    if (target && target->kind != FEMU_JSON_STRING) return fbj_fail(c, "firebase.json: %s.target must be a string", label);
    if (array && !instance && !target) return fbj_fail(c, "firebase.json: %s must name an instance or a target", label);
    if (!rules) continue;
    if (!femu_u64_within(c->out->rtdb_count, 0U, FEMU_RTDB_RULE_FILES - 1U)) return fbj_fail(c, "firebase.json: too many database rules files");
    femu_firebase_rtdb_entry_t *dest = &c->out->rtdb[c->out->rtdb_count++];
    char key[48];
    snprintf(key, sizeof(key), "%s.rules", label);
    if (femu_bytes_has_control(rules->u.str_val.ptr, rules->u.str_val.len)) return fbj_fail(c, "firebase.json: %s must be a path without control characters", key);
    if (!fbj_join(c->base_dir, rules->u.str_val, dest->rules, FEMU_FIREBASE_JSON_MAX_PATH)) {
      return fbj_fail(c, "firebase.json: %s is longer than %u bytes", key, FEMU_FIREBASE_JSON_MAX_PATH - 1U);
    }
    c->out->has_database = true;
    dest->use_default = !array;
    if (array) {
      dest->target = target != NULL;
      femu_slice_t name = (target ? target : instance)->u.str_val;
      if (!femu_fbj_scope_name(name.ptr, name.len, sizeof(dest->name), true)) return fbj_fail(c, "firebase.json: invalid %s scope", label);
      if (name.len) memcpy(dest->name, name.ptr, name.len);
      dest->name[name.len] = '\0';
    }
  }
  return true;
}

static bool fbj_hosting(fbj_ctx_t *c, const femu_json_val_t *root, bool allow, femu_hosting_config_t *selected) {
  bool given = selected && selected->given;
  bool named = selected && selected->named;
  if (!femu_hosting_action(given, named, false)) return true;
  femu_firebase_json_t *out = c->out;
  const femu_json_val_t *sites = fbj_member(root, "hosting");
  const femu_json_val_t *entry = fbj_member(fbj_member(root, "emulators"), "hosting");
  char message[sizeof(out->hosting_reason)];
  bool oom = false;
  const char *reason = femu_hosting_validate(sites, message, sizeof(message), &oom);
  fbj_ctx_t address = {out, ".", message, sizeof(message), NULL, NULL};
  femu_bind_host_t host = {0};
  if (!reason && entry && (!fbj_host(&address, entry, "hosting", allow, host) ||
      !fbj_emulator_port(&address, entry, "hosting", &out->has_hosting_port, &out->hosting_port))) reason = message;
  if (reason) {
    if (oom || femu_hosting_action(given, named, true) == 3) {
      if (selected) selected->invalid = true;
      return fbj_fail(c, "%s", reason);
    }
    snprintf(out->hosting_reason, sizeof(out->hosting_reason), "%s", reason);
    return true;
  }
  memcpy(out->hosts.hosting, host, sizeof(host));
  out->has_hosting = sites != NULL;
  if (selected && sites) {
    selected->sites = sites;
    out->hosting = selected;
  }
  return true;
}

bool femu_firebase_json_parse_selected(bool allow, femu_hosting_config_t *selected, femu_slice_t text, const char *label,
                                   const char *base_dir, femu_firebase_json_t *out, femu_firebase_json_note_fn_t note,
                                   void *note_ctx, char *err, size_t err_cap) {
  memset(out, 0, sizeof(*out));
  out->strict_keys = selected && selected->strict_keys;
  if (selected) {
    femu_arena_destroy(&selected->arena);
    *selected = (femu_hosting_config_t){.given = selected->given, .named = selected->named};
  }
  fbj_ctx_t c = {out, base_dir, err, err_cap, note, note_ctx};
  if (text.len > FEMU_FIREBASE_JSON_MAX_BYTES) {
    return fbj_fail(&c, "%s: is larger than %u bytes", label, FEMU_FIREBASE_JSON_MAX_BYTES);
  }
  if (text.len > 0U && memchr(text.ptr, '\0', text.len) != NULL) return fbj_fail(&c, "%s: holds a NUL byte", label);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return fbj_fail(&c, "%s: out of memory", label);
  femu_json_val_t root;
  char nul_path[256];
  femu_json_parse_opts_t opts = {32U, false};
  bool ok = true;
  if (text.len) {
    uint8_t *copy = femu_arena_alloc(&arena, text.len);
    if (!copy) {
      femu_arena_destroy(&arena);
      return fbj_fail(&c, "%s: out of memory", label);
    }
    memcpy(copy, text.ptr, text.len);
    uint8_t state = femu_fbj_mask(copy, text.len);
    if (state >= 4 && state <= 6) {
      femu_arena_destroy(&arena);
      return fbj_fail(&c, "%s: unterminated comment; add */", label);
    }
    text.ptr = copy;
  }
  /* Numeric emulator ports must be unsigned JSON integers. Serde treats a bare -0 as a float. */
  if (femu_json_parse_preserve_number_kinds_ex(text, &arena, opts, &root) != FEMU_JSON_OK) {
    size_t pos = 0, line = 1;
    (void)femu_json_parse_ex(text, &arena, opts, &root, &pos);
    for (size_t i = 0; i < pos && i < text.len; ++i) line += text.ptr[i] == '\n';
    ok = fbj_fail(&c, "%s: firebase.json does not parse at line %zu; check commas and quotes", label, line);
  } else if (root.kind == FEMU_JSON_OBJECT && fbj_member(&root, "schemaVersion") != NULL) {
    ok = fbj_fail(&c,
                  "%s: this is a fireemu canonical configuration (it has schemaVersion), not a firebase.json; pass it "
                  "with --config",
                  label);
  } else if (root.kind != FEMU_JSON_OBJECT) {
    ok = fbj_fail(&c, "%s: firebase.json must be an object", label);
  } else {
    ok = femu_firebase_json_check_keys(&root, label, err, err_cap);
    char issue[1400];
    c.err = issue;
    c.err_cap = sizeof issue;
    static const char *const names[] = {"firestore", "storage", "database", "functions", "hosting", "emulators", "remoteconfig"};
    for (size_t part = 0; part < sizeof names / sizeof *names; ++part) {
      const femu_json_val_t *section = fbj_member(&root, names[part]);
      issue[0] = 0;
      bool valid;
      switch (part) {
        case 0: valid = fbj_firestore(&c, section); break;
        case 1: valid = fbj_storage(&c, section); break;
        case 2: valid = fbj_database(&c, section); break;
        case 3: valid = fbj_functions(&c, section); break;
        case 4: valid = fbj_hosting(&c, &root, allow, selected); break;
        case 5: valid = fbj_emulators(&c, section, allow); break;
        default: valid = fbj_remote_template(&c, section); break;
      }
      if (valid) continue;
      size_t line = 1;
      for (size_t j = 0; j < root.u.object_val.count; ++j) {
        femu_slice_t key = root.u.object_val.members[j].key;
        if (!femu_slice_eq(key, femu_slice_from_cstr(names[part]))) continue;
        size_t k = 0;
        for (; k < text.len && text.ptr + k != key.ptr; ++k) line += text.ptr[k] == '\n';
        if (k == text.len) line = 0;
        break;
      }
      size_t used = ok || !err || !err_cap ? 0 : strlen(err);
      if (err && used < err_cap) {
        snprintf(err + used, err_cap - used, "%s%s", used ? "; " : "", issue);
        used = strlen(err);
        if (line > 1 || (line && selected)) snprintf(err + used, err_cap - used, " (section at line %zu)", line);
      }
      ok = false;
    }
    c.err = err;
    c.err_cap = err_cap;
    /* A NUL that no reader refused in its own words: the copies of the text would end there. */
    if (ok && femu_config_nul_at(&root, nul_path, sizeof(nul_path), 0U)) {
      ok = fbj_fail(&c, "firebase.json: %s must not contain U+0000", nul_path);
    }
    for (size_t i = 0U; ok && i < root.u.object_val.count; i++) {
      femu_slice_t key = root.u.object_val.members[i].key;
      bool handled = false;
      for (size_t j = 0; j < sizeof names / sizeof *names; ++j)
        handled |= femu_slice_eq(key, femu_slice_from_cstr(names[j]));
      if (handled) continue;
      if (femu_slice_eq(key, femu_slice_from_cstr("extensions"))) {
        const femu_json_val_t *extensions = root.u.object_val.members[i].value;
        if (extensions->kind == FEMU_JSON_OBJECT && !extensions->u.object_val.count) continue;
        fbj_note(&c, "extensions in firebase.json are not started locally. Load the extension source with --functions <ext>/functions and put parameters in functions/.env");
        continue;
      }
      static const char *const deployment[] = {"$schema", "auth", "remoteConfig", "dataconnect", "apphosting", "appdistribution", "flutter", "genkit"};
      bool known = false;
      for (size_t j = 0; j < sizeof deployment / sizeof *deployment; ++j)
        known |= femu_slice_eq(key, femu_slice_from_cstr(deployment[j]));
      if (!known && out->strict_keys) {
        ok = fbj_fail(&c, "firebase.json: unknown key %.*s", (int)femu_u64_min(key.len, 200U), (const char *)key.ptr);
        break;
      }
      fbj_note(&c, "%.*s in firebase.json is not read by fireemu and is ignored", (int)femu_u64_min(key.len, 200U),
               (const char *)key.ptr);
    }
  }
  if (ok && out->hosting) selected->arena = arena;
  else femu_arena_destroy(&arena);
  if (!ok && selected) selected->sites = NULL;
  if (!ok) {
    free(out->databases);
    memset(out, 0, sizeof(*out));
  }
  return ok;
}

bool femu_firebase_json_parse_network(bool allow, femu_slice_t text, const char *label, const char *base_dir,
                                      femu_firebase_json_t *out, femu_firebase_json_note_fn_t note, void *note_ctx,
                                      char *err, size_t err_cap) {
  return femu_firebase_json_parse_selected(allow, NULL, text, label, base_dir, out, note, note_ctx, err, err_cap);
}

bool femu_firebase_json_parse(femu_slice_t text, const char *label, const char *base_dir, femu_firebase_json_t *out,
                              femu_firebase_json_note_fn_t note, void *note_ctx, char *err, size_t err_cap) {
  return femu_firebase_json_parse_network(false, text, label, base_dir, out, note, note_ctx, err, err_cap);
}

bool femu_firebase_json_load(const char *path, femu_firebase_json_t *out, femu_firebase_json_note_fn_t note,
                             void *note_ctx, char *err, size_t err_cap) {
  return femu_firebase_json_load_network(path, false, out, note, note_ctx, err, err_cap);
}

bool femu_firebase_json_load_network(const char *path, bool allow, femu_firebase_json_t *out,
                                     femu_firebase_json_note_fn_t note, void *note_ctx, char *err, size_t err_cap) {
  return femu_firebase_json_load_selected(path, allow, NULL, out, note, note_ctx, err, err_cap);
}

bool femu_firebase_json_load_selected(const char *path, bool allow, femu_hosting_config_t *selected, femu_firebase_json_t *out,
                                      femu_firebase_json_note_fn_t note, void *note_ctx, char *err, size_t err_cap) {
  memset(out, 0, sizeof(*out));
  fbj_ctx_t c = {out, ".", err, err_cap, note, note_ctx};
  char base[FEMU_FIREBASE_JSON_MAX_PATH];
  const char *slash = strrchr(path, '/');
  if (slash == NULL) {
    memcpy(base, ".", 2U);
  } else {
    size_t n = slash == path ? 1U : (size_t)(slash - path);
    if (n >= sizeof(base)) return fbj_fail(&c, "%s: the path is too long", path);
    memcpy(base, path, n);
    base[n] = '\0';
  }
  struct stat info;
  FILE *fp = femu_open_regular(path, &info);
  if (fp == NULL) return fbj_fail(&c, "%s: cannot read: %s", path, strerror(errno));
  char *buf = (char *)malloc((size_t)FEMU_FIREBASE_JSON_MAX_BYTES + 1U);
  if (buf == NULL) {
    fclose(fp);
    return fbj_fail(&c, "%s: out of memory", path);
  }
  size_t n = femu_read_regular(buf, (size_t)FEMU_FIREBASE_JSON_MAX_BYTES + 1U, fp);
  bool read_failed = ferror(fp) != 0;
  fclose(fp);
  bool ok = read_failed ? fbj_fail(&c, "%s: cannot read: I/O error", path)
                        : femu_firebase_json_parse_selected(allow, selected, femu_slice_from_bytes((const uint8_t *)buf, n), path, base, out, note,
                                                   note_ctx, err, err_cap);
  free(buf);
  return ok;
}

bool femu_firestore_database_id_creatable(femu_slice_t id) { return femu_fs_database_id_creatable(id); }

bool femu_firebase_json_check_profile(const femu_firebase_json_t *fb,
                                      femu_profile_kind_t profile,
                                      char *err,
                                      size_t err_cap) {
  if (profile != FEMU_PROFILE_STRICT) return true;
  for (size_t i = 0U; i < fb->database_count; i++) {
    const char *db = fb->databases[i].database;
    if (!femu_fs_creatable_database_id((const uint8_t *)db, strlen(db))) {
      /* The name holds no control character or quote-breaking byte that matters here: the parser refused control
       * characters, and `"`/`\` cannot pass the id rule, so the quoting is Rust's `{:?}`. */
      if (err != NULL && err_cap > 0U) {
        (void)snprintf(err, err_cap, "firebase.json: the Firestore database \"%s\" cannot exist in production: %s", db,
                       FEMU_FIRESTORE_DATABASE_ID_RULE);
      }
      return false;
    }
  }
  return true;
}

bool femu_firebase_json_declare(const femu_firebase_json_t *fb, femu_services_t *svc, char *err, size_t err_cap) {
  for (size_t i = 0U; i < fb->database_count; i++) {
    const char *db = fb->databases[i].database;
    if (femu_bytes_eq((const uint8_t *)db, strlen(db), (const uint8_t *)"(default)", 9U)) continue;
    if (!femu_services_declare_database(svc, femu_slice_from_cstr(db))) {
      if (err != NULL && err_cap > 0U) {
        (void)snprintf(err, err_cap,
                       "firebase.json: the Firestore database \"%s\" cannot be declared: femu_cli takes database ids of "
                       "1-63 characters of [a-z0-9-] without a leading or trailing hyphen",
                       db);
      }
      return false;
    }
  }
  return true;
}

const femu_firebase_json_database_t *femu_firebase_json_database(const femu_firebase_json_t *fb, const char *database) {
  for (size_t i = 0U; i < fb->database_count; i++) {
    if (strcmp(fb->databases[i].database, database) == 0) return &fb->databases[i];
  }
  return NULL;
}

bool femu_firebase_json_join(const char *config_path, const char *reference, char *out, size_t cap) {
  char base[FEMU_FIREBASE_JSON_MAX_PATH];
  const char *slash = strrchr(config_path, '/');
  if (slash == NULL) {
    memcpy(base, ".", 2U);
  } else {
    size_t n = slash == config_path ? 1U : (size_t)(slash - config_path);
    if (n >= sizeof(base)) return false;
    memcpy(base, config_path, n);
    base[n] = '\0';
  }
  return fbj_join(base, femu_slice_from_cstr(reference), out, cap);
}
