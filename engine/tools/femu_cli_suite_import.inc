/* The root remains pinned from Auth preparation until all selected products have been restored. */
#include "femu_storage_targets.h"
#include "femu_storage_store_plan.h"
#include "femu_storage_answers.h"
#include "femu_fs_ids.h"
#include "femu_svc_ascii.h"
#include "femu_import_limits.h"
#include <limits.h>

typedef struct {
  int root;
  artifact_tenants_t tenants;
  const char *source_path;
  bool diagnosed;
  unsigned selected;
  femu_json_val_t manifest;
  femu_arena_t arena;
  femu_server_t *srv;
  femu_slice_t project;
  size_t remaining;
  const char *product; /* the section being restored, for diagnostics */
  uint32_t budget;     /* the import limit `remaining` counts down */
} suite_import_t;

_Static_assert(FEMU_IMPORT_MAX_OBJECTS == 1000000U, "suite_file_action refuses the same object count");

/* Names the limit that ended the import: `error: --import <dir>: <product>: <subject> exceeds the <limit>`. */
static void suite_over_limit(suite_import_t *s, const char *subject, uint32_t kind) {
  char limit[96];
  femu_import_limit_text(kind, limit, sizeof(limit));
  femu_diagnostic_line("error: --import %s: %s: %s exceeds the %s", s->source_path, s->product, subject, limit);
  s->diagnosed = true;
}

static void suite_over_file(suite_import_t *s, const char *file, uint64_t limit) {
  femu_diagnostic_line("error: --import %s: %s exceeds the %" PRIu64 " byte per-file import limit", s->source_path, file, limit);
  s->diagnosed = true;
}

static const femu_json_val_t *suite_get(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static femu_slice_t suite_string(const femu_json_val_t *obj, const char *key) {
  const femu_json_val_t *v = suite_get(obj, key);
  return v && v->kind == FEMU_JSON_STRING ? v->u.str_val : (femu_slice_t){0};
}

/* Resolve each component separately so O_NOFOLLOW covers intermediate directories too. */
static int suite_dir(int root, femu_slice_t path) {
  if (!path.len || !suite_path_bytes(path.ptr, path.len, PATH_MAX - 1)) return -1;
  char text[PATH_MAX];
  memcpy(text, path.ptr, path.len);
  text[path.len] = 0;
  int fd = fcntl(root, F_DUPFD_CLOEXEC, 0);
  for (char *part = text; fd >= 0;) {
    char *slash = strchr(part, '/');
    if (slash) *slash = 0;
    size_t len = slash ? (size_t)(slash - part) : strlen(part);
    int next = !len || femu_fs_dot_name((const uint8_t *)part, len) ? -1 :
        openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(fd);
    fd = next;
    if (!slash) break;
    part = slash + 1;
  }
  return fd;
}

/* Read at most `limit` bytes into the arena. A larger file fails with EFBIG. */
static bool suite_read_limited(suite_import_t *s, int dir, femu_slice_t path, size_t limit, femu_slice_t *out) {
  errno = 0;
  if (!path.len || !suite_path_bytes(path.ptr, path.len, SIZE_MAX)) return false;
  size_t pos = femu_svc_after_last(path.ptr, 0, path.len, '/');
  if (!suite_leaf_fits(path.len, pos, NAME_MAX)) return false;
  char name[NAME_MAX + 1];
  memcpy(name, path.ptr + pos, path.len - pos);
  name[path.len - pos] = 0;
  int parent = pos ? suite_dir(dir, femu_slice_from_bytes(path.ptr, pos - 1)) : dir;
  if (parent < 0) return false;
  femu_slice_t raw = {0};
  char *data = artifact_read_limited(parent, name, &raw, limit);
  bool oversized = !data && errno == EFBIG;
  if (pos) close(parent);
  errno = oversized ? EFBIG : 0;
  if (!data) return false;
  *out = femu_ps_jv_copy(&s->arena, raw);
  free(data);
  return out->ptr != NULL;
}

/* Read a file against the section's budget and charge it. */
static bool suite_read(suite_import_t *s, int dir, femu_slice_t path, femu_slice_t *out) {
  if (!suite_read_limited(s, dir, path, s->remaining, out)) {
    if (errno == EFBIG && s->srv) suite_over_limit(s, "the section", s->budget);
    return false;
  }
  s->remaining -= out->len;
  return true;
}

static bool suite_json(suite_import_t *s, int dir, const char *name, femu_json_val_t *out) {
  femu_slice_t text;
  return suite_read(s, dir, femu_slice_from_cstr(name), &text) &&
         femu_json_parse(text, &s->arena, out) == FEMU_JSON_OK && out->kind == FEMU_JSON_OBJECT;
}

static void suite_close(suite_import_t *s) {
  if (s->root >= 0) close(s->root);
  femu_arena_destroy(&s->arena);
}

static bool suite_valid_section(const femu_json_val_t *section) {
  femu_slice_t path = suite_string(section, "path");
  if (!path.len || !suite_relative(path.ptr, path.len)) return false;
  const femu_json_val_t *metadata = suite_get(section, "metadata_file");
  if (!metadata) return true;
  return metadata->kind == FEMU_JSON_STRING && metadata->u.str_val.len &&
         suite_relative(metadata->u.str_val.ptr, metadata->u.str_val.len);
}

static bool suite_manifest(const femu_json_val_t *doc) {
  const femu_json_val_t *version = suite_get(doc, "version"), *extension = suite_get(doc, "fireemu");
  if (!suite_manifest_shape(version && version->kind == FEMU_JSON_STRING, suite_get(doc, "dataconnect") != NULL,
                            extension != NULL, extension && extension->kind == FEMU_JSON_OBJECT)) return false;
  const char *names[] = {"auth", "storage", "database", "firestore"};
  for (size_t i = 0; i < 4; ++i) {
    const femu_json_val_t *section = suite_get(doc, names[i]);
    if (section && !suite_valid_section(section)) return false;
  }
  const femu_json_val_t *named = suite_get(extension, "firestoreDatabases");
  bool array = named && named->kind == FEMU_JSON_ARRAY;
  size_t count;
  if (!suite_named_count(named != NULL, array, array ? named->u.array_val.count : 0, &count)) return false;
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *item = &named->u.array_val.items[i];
    femu_slice_t db = suite_string(item, "database");
    if (!db.len || femu_fs_default_database(db.ptr, db.len) || !suite_valid_section(item)) return false;
  }
  return true;
}

/* An empty source is a first run. A missing source is a first run only when the exit export names it. */
static bool suite_prepare(suite_import_t *s, const char *path, const char *project, const artifact_destination_t *target,
                          femu_slice_t *accounts, char **data, artifact_auth_config_t *config) {
  s->source_path = path;
  char name[NAME_MAX + 1U], missing[PATH_MAX];
  int parent = artifact_open_parent(path, name, missing, NULL);
  if (parent < 0) return false;
  int root = missing[0] == '\0' ? openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
  if (missing[0] != '\0') errno = ENOENT;
  bool allowed = false;
  if (root >= 0) {
    allowed = artifact_entries_known(root, NULL, NULL, NULL, NULL);
    if (!allowed) {
      s->root = root;
      s->selected = target->sections;
      s->remaining = FEMU_IMPORT_MAX_MANIFEST_BYTES;
      if (!femu_arena_init(&s->arena, 4096) || !suite_json(s, root, k_artifact_manifest, &s->manifest) ||
          !suite_manifest(&s->manifest)) {
        if (errno == EFBIG) suite_over_file(s, k_artifact_manifest, FEMU_IMPORT_MAX_MANIFEST_BYTES);
        close(parent);
        return false;
      }
      const femu_json_val_t *section = suite_get(&s->manifest, "auth");
      allowed = true;
      if (section && (s->selected & ART_AUTH)) {
        int auth = suite_dir(root, suite_string(section, "path"));
        const char *file = k_artifact_config;
        uint64_t limit = AUTH_ARTIFACT_MAX_FILE;
        s->tenants.arena = &s->arena;
        s->tenants.remaining = FEMU_IMPORT_MAX_ACCOUNT_BYTES;
        errno = 0;
        allowed = auth >= 0 && femu_arena_init(&config->arena, 4096) &&
                  artifact_entries_known(auth, k_artifact_accounts, k_artifact_config, k_artifact_settings, &s->tenants) &&
                  artifact_load_config_at(auth, &config->arena, config);
        if (allowed) {
          file = k_artifact_settings;
          allowed = artifact_load_settings_at(auth, project, &config->arena, &config->project);
        }
        if (allowed) {
          file = k_artifact_accounts;
          limit = FEMU_IMPORT_MAX_ACCOUNT_BYTES;
          allowed = (*data = artifact_read_limited(auth, file, accounts, s->tenants.remaining)) != NULL;
        }
        if (!allowed && errno == EFBIG) {
          if (s->tenants.oversized[0]) {
            femu_diagnostic_line("error: --import %s: %s exceeds the %" PRIu64 " byte total Auth account import limit",
                                 path, s->tenants.oversized, (uint64_t)FEMU_IMPORT_MAX_ACCOUNT_BYTES);
            s->diagnosed = true;
          } else suite_over_file(s, file, limit);
        }
        if (auth >= 0) close(auth);
      }
    } else close(root);
  } else if (suite_first_run(errno == ENOENT, target->parent >= 0, target->present,
                             !strcmp(name, target->name), !strcmp(missing, target->missing_parents))) {
    allowed = artifact_same_directory(parent, target->parent);
  }
  (void)close(parent);
  return allowed;
}

static bool suite_output(suite_import_t *s, int dir, femu_slice_t file, femu_slice_t database,
                         uint64_t *documents, uint64_t *payload, uint64_t *framed) {
  femu_slice_t bytes;
  femu_fs_managed_doc_t *docs;
  size_t count;
  uint64_t total;
  const char *error = NULL;
  if (!suite_read(s, dir, file, &bytes)) return false;
  femu_fs_import_err_t outcome =
      femu_fs_managed_read_output(bytes, FEMU_IMPORT_MAX_DOCUMENTS, &s->arena, &docs, &count, &total, &error);
  if (outcome == FEMU_FS_IMP_LIMIT) suite_over_limit(s, "an output file", FEMU_IMPORT_DOCUMENTS);
  if (outcome != FEMU_FS_IMP_OK) return false;
  if (!suite_add_totals(documents, payload, framed, count, total, bytes.len)) return false;
  if (!count) return true;
  femu_slice_t *projects = femu_arena_calloc(&s->arena, count, sizeof(*projects));
  femu_slice_t *databases = femu_arena_calloc(&s->arena, count, sizeof(*databases));
  femu_slice_t *paths = femu_arena_calloc(&s->arena, count, sizeof(*paths));
  femu_value_t *maps = femu_arena_calloc(&s->arena, count, sizeof(*maps));
  if (!projects || !databases || !paths || !maps) return false;
  for (size_t i = 0; i < count; ++i) {
    projects[i] = docs[i].project;
    databases[i] = docs[i].database;
    paths[i] = docs[i].rel_path;
    maps[i] = docs[i].fields_map;
  }
  for (size_t first = 0; first < count;) {
    size_t end = first + 1;
    while (end < count && femu_slice_eq(projects[first], projects[end])) ++end;
    femu_cow_btree_t staged;
    femu_i128_t commit;
    femu_slice_t message;
    if (!projects[first].len || femu_fs_managed_stage_import(&s->srv->services, projects[first], database,
        projects + first, databases + first, paths + first, maps + first, end - first, s->srv->clock.now,
        &s->arena, &staged, &commit, &message) != FEMU_SVC_OK) return false;
    femu_fs_managed_commit_delete(&s->srv->services, projects[first], database, &staged, commit);
    first = end;
  }
  return true;
}

static bool suite_admin(suite_import_t *s, const char *method, const char *path, const char *query, const char *body) {
  uint16_t status;
  femu_slice_t response;
  bool mutated;
  return femu_fs_admin_http1(&s->srv->services, femu_slice_from_cstr(method), femu_slice_from_cstr(path),
      femu_slice_from_cstr(query), femu_slice_from_cstr(body), femu_slice_from_cstr("Bearer owner"),
      s->srv->clock.now, &s->arena, &status, &response, &mutated) && suite_reply(status, false) == 1;
}

static bool suite_firestore(suite_import_t *s, int dir, const femu_json_val_t *section, femu_slice_t db) {
  if (!db.len) return false;
  if (!femu_fs_default_database(db.ptr, db.len) &&
      femu_fs_admin_database_state(&s->srv->services, s->project, db) == FEMU_FS_ADMIN_DB_UNKNOWN) {
    char path[512], query[512];
    femu_slice_t encoded;
    if (!femu_svc_percent_encode(db, &s->arena, &encoded) || encoded.len > 480) return false;
    snprintf(path, sizeof(path), "/v1/projects/%s/databases", s->srv->project_id);
    snprintf(query, sizeof(query), "databaseId=%.*s", (int)encoded.len, encoded.ptr);
    if (!suite_admin(s, "POST", path, query, "{\"locationId\":\"nam5\",\"type\":\"FIRESTORE_NATIVE\"}")) return false;
  }
  femu_slice_t file = suite_string(section, "metadata_file"), bytes;
  femu_fs_overall_entry_t *parts;
  size_t count;
  const char *error;
  if (!suite_read(s, file.len ? s->root : dir, file.len ? file :
                  femu_slice_from_cstr("firestore_export.overall_export_metadata"), &bytes) ||
      femu_fs_managed_read_overall(bytes, &s->arena, &parts, &count, &error) != FEMU_FS_IMP_OK) return false;
  for (size_t i = 0; i < count; ++i) {
    femu_slice_t metadata = parts[i].metadata_file, *outputs;
    size_t n;
    if (!suite_read(s, dir, metadata, &bytes) ||
        femu_fs_managed_read_partition_outputs(bytes, &s->arena, &outputs, &n, &error) != FEMU_FS_IMP_OK) return false;
    size_t pos = femu_svc_after_last(metadata.ptr, 0, metadata.len, '/');
    int parent = pos ? suite_dir(dir, femu_slice_from_bytes(metadata.ptr, pos - 1)) : dir;
    uint64_t documents = 0, payload = 0, framed = 0;
    bool ok = parent >= 0;
    for (size_t j = 0; ok && j < n; ++j) ok = suite_output(s, parent, outputs[j], db, &documents, &payload, &framed);
    if (pos && parent >= 0) close(parent);
    if (!ok || !suite_partition_matches(documents, payload, framed, parts[i].documents, parts[i].bytes)) return false;
  }
  return true;
}

static bool suite_fields(suite_import_t *s) {
  const char *file = "fireemu-firestore-field-config.json";
  struct stat st;
  if (fstatat(s->root, file, &st, AT_SYMLINK_NOFOLLOW)) return errno == ENOENT;
  femu_json_val_t doc;
  if (!suite_json(s, s->root, file, &doc)) return false;
  const femu_json_val_t *dbs = suite_get(&doc, "databases"), *version = suite_get(&doc, "version");
  bool integer_version = version && version->kind == FEMU_JSON_INT64;
  int64_t schema = integer_version ? version->u.int64_val : 0;
  if (!suite_fields_supported(dbs && dbs->kind == FEMU_JSON_ARRAY, integer_version, schema)) return false;
  for (size_t i = 0; i < dbs->u.array_val.count; ++i) {
    const femu_json_val_t *entry = &dbs->u.array_val.items[i], *fields = suite_get(entry, "ttlFields");
    femu_slice_t db = suite_string(entry, "database"), project = suite_string(entry, "project");
    if (!project.len || !femu_svc_percent_encode(project, &s->arena, &project)) return false;
    if (!fields || fields->kind != FEMU_JSON_ARRAY || !db.len || !femu_svc_percent_encode(db, &s->arena, &db)) return false;
    for (size_t j = 0; j < fields->u.array_val.count; ++j) {
      const femu_json_val_t *item = &fields->u.array_val.items[j];
      femu_slice_t group = suite_string(item, "collectionGroup"), field = suite_string(item, "field");
      if (!group.len || !field.len || !femu_svc_percent_encode(group, &s->arena, &group) ||
          !femu_svc_percent_encode(field, &s->arena, &field)) return false;
      const femu_json_val_t *duration = suite_get(item, "expirationOffset");
      bool include_offset = duration && duration->kind != FEMU_JSON_NULL;
      femu_slice_t offset = duration && duration->kind == FEMU_JSON_STRING ? duration->u.str_val : (femu_slice_t){0};
      if (include_offset && (!offset.len || !suite_ttl_offset(offset.ptr, offset.len, schema))) return false;
      char path[12000], body[80] = "{\"ttlConfig\":{}}";
      if (!suite_field_path_fits(project.len, db.len, group.len, field.len, sizeof(path))) return false;
      int n = snprintf(path, sizeof(path), "/v1/projects/%.*s/databases/%.*s/collectionGroups/%.*s/fields/%.*s",
                       (int)project.len, project.ptr, (int)db.len, db.ptr, (int)group.len, group.ptr,
                       (int)field.len, field.ptr);
      if (include_offset) {
        snprintf(body, sizeof(body), "{\"ttlConfig\":{\"expirationOffset\":\"%.*s\"}}", (int)offset.len, offset.ptr);
      }
      if (n < 0 || (size_t)n >= sizeof(path) || !suite_admin(s, "PATCH", path, "updateMask=ttlConfig", body)) return false;
    }
  }
  return true;
}

static bool suite_object(suite_import_t *s, int metadata, int blobs, const char *file, femu_slice_t id) {
  femu_json_val_t doc;
  femu_slice_t body;
  if (!suite_json(s, metadata, file, &doc)) return false;
  const femu_json_val_t *size = suite_get(&doc, "size");
  if (!size || size->kind != FEMU_JSON_INT64) return false;
  uint64_t object_limit = femu_storage_object_limit(&s->srv->services.profile);
  if (!suite_object_fits(size->u.int64_val, object_limit, s->remaining)) {
    if (size->u.int64_val >= 0 && (uint64_t)size->u.int64_val > object_limit) {
      femu_diagnostic_line("error: --import %s: storage: the object of metadata/%s holds %" PRId64 " bytes, which exceeds the %"
                           PRIu64 " byte object limit", s->source_path, file, size->u.int64_val, object_limit);
      s->diagnosed = true;
    } else if (size->u.int64_val >= 0) suite_over_limit(s, "the section", s->budget);
    return false;
  }
  size_t declared = (size_t)size->u.int64_val, left;
  bool read = suite_read_limited(s, blobs, id, declared, &body);
  if ((!read && errno == EFBIG) || (read && body.len != declared)) {
    femu_diagnostic_line("error: --import %s: storage: the blob of metadata/%s does not have the size its metadata records",
                         s->source_path, file);
    s->diagnosed = true;
  }
  if (!read || !suite_charge_blob(s->remaining, declared, body.len, &left)) return false;
  s->remaining = left;
  femu_slice_t bucket = suite_string(&doc, "bucket"), name = suite_string(&doc, "name");
  if (!bucket.len || !name.len) return false;
  return femu_storage_restore_object(&s->srv->services, s->project, bucket, name, body, &doc, s->srv->clock.now, &s->arena);
}

static bool suite_namespace(suite_import_t *s, int dir, const char *file, femu_slice_t ns) {
  femu_slice_t body;
  for (size_t i = 0; i < ns.len; ++i)
    if (!femu_rtdb_namespace_byte_ok(ns.ptr[i], i == 0)) return false;
  if (!suite_read(s, dir, femu_slice_from_cstr(file), &body)) return false;
  char target[NAME_MAX + 32];
  snprintf(target, sizeof(target), "/.json?ns=%.*s&print=silent", (int)ns.len, ns.ptr);
  femu_rtdb_header_t owner = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_rtdb_request_t request = {femu_slice_from_cstr("PUT"), femu_slice_from_cstr(target), &owner, 1, body};
  femu_rtdb_response_t response = {0};
  femu_rtdb_db_t *db = femu_rtdb_server_db(s->srv->product_ctx[FEMU_PRODUCT_DATABASE]);
  if (!db) return false;
  femu_rtdb_rest_handle(db, &request, (int64_t)(femu_i128_to_native(s->srv->clock.now) / 1000000), false, &response);
  uint32_t reply = suite_reply(response.status, true);
  if (reply == 2) {
    femu_json_val_t refusal;
    femu_slice_t raw = femu_slice_from_bytes(response.body.bytes, response.body.len);
    if (femu_json_parse(raw, &s->arena, &refusal) == FEMU_JSON_OK) {
      femu_slice_t reason = suite_string(&refusal, "error");
      femu_slice_t section = suite_string(suite_get(&s->manifest, "database"), "path");
      if (reason.len && reason.len <= INT_MAX) {
        size_t len = strlen(s->source_path);
        const char *separator = len && s->source_path[len - 1] == '/' ? "" : "/";
        femu_diagnostic_line("error: --import %s: database: %s%s%.*s/%s: %.*s", s->source_path, s->source_path,
                separator, (int)section.len, section.ptr, file, (int)reason.len, reason.ptr);
        s->diagnosed = true;
      }
    }
  }
  femu_rtdb_response_free(&response);
  return reply == 1;
}

static bool suite_files(suite_import_t *s, int dir, int blobs) {
  int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return false;
  DIR *stream = fdopendir(fd);
  if (!stream) { close(fd); return false; }
  size_t count = 0;
  bool ok = femu_arena_checkpoint(&s->arena, 1);
  while (ok) {
    errno = 0;
    struct dirent *entry = readdir(stream);
    if (!entry) { ok = errno == 0; break; }
    const char *name = entry->d_name;
    size_t len = strlen(name);
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) || S_ISLNK(st.st_mode)) { ok = false; break; }
    uint32_t action = suite_file_action((const uint8_t *)name, len, blobs >= 0, count);
    if (action == 0) continue;
    if (action >= 2) {
      if (action == 3) suite_over_limit(s, "the section", FEMU_IMPORT_OBJECTS);
      ok = false;
      break;
    }
    if (blobs >= 0) ++count;
    femu_slice_t id = femu_slice_from_bytes((const uint8_t *)name, len - 5);
    ok = blobs >= 0 ? suite_object(s, dir, blobs, name, id) : suite_namespace(s, dir, name, id);
    if (ok) ok = femu_arena_restore(&s->arena, 1);
  }
  closedir(stream);
  return ok;
}

static bool suite_storage(suite_import_t *s, int dir) {
  femu_json_val_t doc;
  femu_slice_t text;
  /* The manifest object and buckets array enclose each depth-limited bucket. */
  femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH + 2U, false};
  if (!suite_read(s, dir, femu_slice_from_cstr("buckets.json"), &text) ||
      femu_json_parse_ex(text, &s->arena, opts, &doc, NULL) != FEMU_JSON_OK || doc.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *buckets = suite_get(&doc, "buckets");
  if (!buckets || buckets->kind != FEMU_JSON_ARRAY) return false;
  for (size_t i = 0; i < buckets->u.array_val.count; ++i) {
    const femu_json_val_t *item = &buckets->u.array_val.items[i], *uniform = suite_get(item, "uniformBucketLevelAccess");
    femu_slice_t bucket = suite_string(item, "id"), key, value;
    femu_st_bucket_conf_t conf;
    femu_st_bucket_conf_init(&conf);
    bool boolean = uniform && uniform->kind == FEMU_JSON_BOOL;
    int32_t mode = suite_bucket_mode(bucket.len, bucket.len && femu_storage_bucket_violation(bucket),
                                     uniform != NULL, boolean, boolean && uniform->u.bool_val);
    if (mode < 0) return false;
    conf.uniform_access = mode;
    conf.created = suite_string(item, "timeCreated");
    conf.updated = suite_string(item, "updated");
    conf.storage_class = suite_string(item, "storageClass");
    if (suite_get(item, "storageClass") &&
        !femu_storage_bucket_class(femu_slice_eq(conf.storage_class, femu_slice_from_cstr("STANDARD")),
                                   femu_slice_eq(conf.storage_class, femu_slice_from_cstr("NEARLINE")),
                                   femu_slice_eq(conf.storage_class, femu_slice_from_cstr("COLDLINE")),
                                   femu_slice_eq(conf.storage_class, femu_slice_from_cstr("ARCHIVE")),
                                   femu_slice_eq(conf.storage_class, femu_slice_from_cstr("MULTI_REGIONAL")),
                                   femu_slice_eq(conf.storage_class, femu_slice_from_cstr("REGIONAL")),
                                   femu_slice_eq(conf.storage_class, femu_slice_from_cstr("DURABLE_REDUCED_AVAILABILITY")))) return false;
    const femu_json_val_t *hold = suite_get(item, "defaultEventBasedHold");
    if (hold && hold->kind != FEMU_JSON_BOOL) return false;
    conf.default_hold = hold && hold->u.bool_val;
    conf.lifecycle = suite_get(item, "lifecycle");
    conf.website = suite_get(item, "website");
    if ((conf.lifecycle && conf.lifecycle->kind != FEMU_JSON_OBJECT) ||
        (conf.website && conf.website->kind != FEMU_JSON_OBJECT)) return false;
    const femu_json_val_t *retention = suite_get(item, "retentionPolicy");
    if (retention) {
      uint64_t seconds;
      conf.retention_period = suite_string(retention, "retentionPeriod");
      if (!femu_svc_parse_u64_strict(conf.retention_period, &seconds)) return false;
      conf.retention_time = suite_string(retention, "effectiveTime");
    }
    const femu_json_val_t *soft = suite_get(item, "softDeletePolicy");
    if (soft) {
      if (!femu_svc_parse_u64_strict(suite_string(soft, "retentionDurationSeconds"), &conf.retention_seconds) ||
          (conf.retention_seconds && !femu_storage_retention_period(conf.retention_seconds))) return false;
      conf.soft_time = suite_string(soft, "effectiveTime");
    }
    if (!femu_st_bucket_conf_key(bucket, &s->arena, &key) || !femu_st_bucket_conf_write(&conf, &s->arena, &value) ||
        femu_btree_upsert(&s->srv->services.storage_store, key, value, NULL) != FEMU_STORE_OK) return false;
  }
  int metadata = suite_dir(dir, femu_slice_from_cstr("metadata"));
  if (metadata < 0) return errno == ENOENT;
  int blobs = suite_dir(dir, femu_slice_from_cstr("blobs"));
  bool ok = blobs >= 0 && suite_files(s, metadata, blobs);
  close(metadata);
  if (blobs >= 0) close(blobs);
  return ok;
}

static bool suite_section(suite_import_t *s, unsigned product, const femu_json_val_t *section, femu_slice_t db) {
  int dir = suite_dir(s->root, suite_string(section, "path"));
  if (dir < 0) return false;
  bool ok = product == ART_STORAGE ? suite_storage(s, dir) :
            product == ART_DATABASE ? suite_files(s, dir, -1) : suite_firestore(s, dir, section, db);
  close(dir);
  return ok;
}

static bool suite_named_and_fields(suite_import_t *s) {
  const femu_json_val_t *named = suite_get(suite_get(&s->manifest, "fireemu"), "firestoreDatabases");
  bool array = named && named->kind == FEMU_JSON_ARRAY;
  size_t count;
  if (!suite_named_count(named != NULL, array, array ? named->u.array_val.count : 0, &count)) return false;
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *item = &named->u.array_val.items[i];
    if (!suite_section(s, ART_FIRESTORE, item, suite_string(item, "database"))) return false;
  }
  return suite_fields(s);
}

static bool suite_restore(femu_server_t *srv, void *context) {
  suite_import_t *s = context;
  s->srv = srv;
  s->project = femu_slice_from_cstr(srv->project_id);
  for (artifact_tenant_t *t = s->tenants.head; t; t = t->next) {
    femu_arena_reset_state(&srv->scratch_arena);
    if (!femu_auth_artifact_import_tenant(&srv->services, t->id, t->document, &srv->scratch_arena)) {
      femu_diagnostic_line("--import: cannot restore Auth accounts for tenant %.*s", (int)t->id.len, t->id.ptr);
      return false;
    }
  }
  const char *keys[] = {"firestore", "storage", "database"};
  const uint32_t budgets[] = {FEMU_IMPORT_FIRESTORE_BYTES, FEMU_IMPORT_STORAGE_BYTES, FEMU_IMPORT_DATABASE_BYTES};
  for (size_t i = 0; i < 3; ++i) {
    unsigned product = suite_selected_product(s->selected, i);
    if (!product) continue;
    s->remaining = FEMU_IMPORT_MAX_SECTION_BYTES;
    s->product = keys[i];
    s->budget = budgets[i];
    const femu_json_val_t *section = suite_get(&s->manifest, keys[i]);
    if (!section) continue;
    if (!suite_section(s, product, section, femu_slice_from_cstr("(default)")) ||
        (product == ART_FIRESTORE && !suite_named_and_fields(s))) {
      if (!s->diagnosed) femu_diagnostic_line("--import: cannot restore %s", keys[i]);
      return false;
    }
  }
  return true;
}
