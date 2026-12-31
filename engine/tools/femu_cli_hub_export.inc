/* Hub exports use the CLI artifact writer's private parent descriptors and atomic publication. */
#include "femu_fs_managed_export_codec.h"
#include "femu_services_internal.h"
#include "femu_storage_versions.h"
#include "femu_rtdb_rest.h"
#include "femu_ps_rest_json.h"
#include "femu_snapshot_bytes.h"
#include "femu_svc_ascii.h"
#include "femu_cli_export_policy.h"
#include "femu_cli_export_blob.h"

typedef struct {
  femu_arena_t arena;
  femu_fs_managed_doc_t *docs;
  size_t count, capacity;
  bool failed;
  uint64_t written; /* bytes of the files written since the section began */
  femu_hub_omissions_t *lost;
} hub_stage_t;

static int hub_dir(int parent, const char *name) {
  if (!hub_entry_name((const uint8_t *)name, strlen(name), true) || mkdirat(parent, name, 0700)) return -1;
  return openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static bool hub_file(hub_stage_t *stage, int parent, const char *name, femu_slice_t data) {
  stage->written = scope_bytes_add(stage->written, data.len);
  return hub_entry_name((const uint8_t *)name, strlen(name), false) && artifact_write_at(parent, name, data);
}

static const char *hub_auth(hub_stage_t *stage, int root, const femu_services_t *svc) {
  femu_auth_artifact_project_t project;
  femu_slice_t accounts;
  char config[256];
  const char *error = femu_auth_artifact_export_project(svc, &stage->arena, &project);
  if (error) return error;
  if (project.omit_mfa || project.omit_domains || project.omit_policy)
    fprintf(stderr, "warning: omitted Auth settings from export:%s%s%s\n",
            project.omit_mfa ? " multiFactorConfig" : "", project.omit_domains ? " authorizedDomains" : "",
            project.omit_policy ? " passwordPolicyConfig" : "");
  uint32_t sidecar = hub_auth_sidecar(project.sidecar.len, AUTH_ARTIFACT_MAX_FILE);
  if (sidecar == HUB_SIDECAR_TOO_LARGE) return "Auth project settings exceed the supported file size";
  femu_auth_artifact_omissions_t omitted;
  error = femu_auth_artifact_export_accounts(svc, &stage->arena, &accounts, &omitted);
  if (error) return error;
  femu_hub_omissions_t *lost = stage->lost;
  lost->auth_tenants = omitted.tenants;
  lost->auth_oidc = omitted.oidc;
  lost->auth_saml = omitted.saml;
  lost->auth_default_idps = omitted.default_idps;
  lost->measured[FEMU_IMPORT_ACCOUNT_BYTES] = accounts.len;
  int auth = hub_dir(root, k_artifact_auth);
  if (auth < 0) return "cannot create the Auth export directory";
  bool ok = artifact_write_project_json(&project, config, sizeof(config)) &&
            hub_file(stage, auth, k_artifact_accounts, accounts) &&
            hub_file(stage, auth, k_artifact_config, femu_slice_from_cstr(config)) &&
            (sidecar == HUB_SKIP_SIDECAR || hub_file(stage, auth, k_artifact_settings, project.sidecar));
  close(auth);
  return ok ? NULL : "cannot write Auth artifacts";
}

typedef struct {
  femu_server_t *srv;
  femu_hub_omissions_t *lost;
} hub_export_ctx_t;

static const char *hub_write_auth_only(int root, void *ctx) {
  hub_export_ctx_t *export = ctx;
  femu_server_t *srv = export->srv;
  hub_stage_t stage = {.lost = export->lost};
  if (!femu_arena_init(&stage.arena, 4096)) return "out of memory";
  const char *error = hub_auth(&stage, root, &srv->services);
  if (!error && !hub_file(&stage, root, k_artifact_manifest, femu_slice_from_cstr(k_artifact_manifest_json)))
    error = "cannot write the export manifest";
  femu_arena_destroy(&stage.arena);
  return error;
}

static bool hub_collect_doc(femu_slice_t key, femu_slice_t value, void *ctx) {
  hub_stage_t *stage = ctx;
  if (key.len < 10 || memcmp(key.ptr, "projects/", 9)) return true;
  size_t slash = femu_svc_find(key.ptr, 9, key.len, '/');
  stage->failed = true;
  size_t app_len;
  size_t db = hub_database_start(key.len, slash, &app_len);
  if (db == key.len || memcmp(key.ptr + slash, "/databases/", 11)) return false;
  size_t docs = femu_svc_find(key.ptr, db, key.len, '/');
  size_t prefix = hub_document_start(key.len, db, docs, stage->count, stage->capacity);
  if (prefix == key.len || memcmp(key.ptr + docs, "/documents/", 11)) return false;
  femu_fs_managed_doc_t *doc = &stage->docs[stage->count++];
  uint8_t *app = femu_arena_alloc(&stage->arena, app_len);
  if (!app) return false;
  memcpy(app, "dev~", 4);
  memcpy(app + 4, key.ptr + 9, app_len - 4);
  doc->project = femu_slice_from_bytes(app, app_len);
  doc->database = femu_slice_from_bytes(key.ptr + db, docs - db);
  doc->rel_path = femu_slice_from_bytes(key.ptr + prefix, key.len - prefix);
  stage->failed = !femu_fs_managed_decode_doc(key, value, &stage->arena, &doc->fields_map);
  return !stage->failed;
}

static int hub_doc_cmp(const void *a, const void *b) {
  const femu_fs_managed_doc_t *x = a, *y = b;
  int order = femu_slice_cmp(x->database, y->database);
  if (!order) order = femu_slice_cmp(x->project, y->project);
  return order ? order : femu_slice_cmp(x->rel_path, y->rel_path);
}

static bool hub_section(hub_stage_t *stage, int root, femu_slice_t db, const femu_fs_managed_doc_t *docs,
                        size_t n, uint64_t micros, femu_ps_jv_t *named) {
  femu_arena_t *arena = &stage->arena;
  char path[NAME_MAX + 1] = "firestore_export";
  if (named) {
    size_t len = strlen(path);
    path[len++] = '_';
    for (size_t i = 0; i < db.len; ++i) {
      int32_t c = hub_named_step(db.ptr[i], len, NAME_MAX);
      if (c < 0) return false;
      if (c) path[len++] = (char)c;
    }
    path[len] = 0;
    char metadata[NAME_MAX + 64];
    snprintf(metadata, sizeof(metadata), "%s/firestore_export.overall_export_metadata", path);
    femu_ps_jv_t *item = femu_ps_jv_obj(arena);
    femu_slice_t dir = femu_ps_jv_copy(arena, femu_slice_from_cstr(path));
    femu_slice_t file = femu_ps_jv_copy(arena, femu_slice_from_cstr(metadata));
    if (!dir.len || !file.len || !femu_ps_jv_put(item, "database", femu_ps_jv_str(arena, db)) ||
        !femu_ps_jv_put(item, "path", femu_ps_jv_str(arena, dir)) ||
        !femu_ps_jv_put(item, "metadata_file", femu_ps_jv_str(arena, file)) ||
        !femu_ps_jv_push(named, item)) return false;
  }
  femu_fs_managed_file_t *files;
  size_t count;
  uint64_t documents, bytes;
  /* Emulator sections carry the database in the manifest. Suppress the managed key's database field. */
  /* Hub suite exports record the framed LevelDB output file length in overall_export_metadata field 4. */
  if (!femu_fs_managed_encode_export(femu_slice_from_cstr("firestore_export"), femu_slice_from_cstr("(default)"),
      NULL, 0, NULL, 0,
      micros, micros, docs, n, true, arena, &files, &count, &documents, &bytes) ||
      !hub_section_shape(count, documents, n)) return false;
  uint64_t *largest = &stage->lost->measured[FEMU_IMPORT_DOCUMENTS];
  if (documents > *largest) *largest = documents;
  int fs = hub_dir(root, path);
  int ns = fs < 0 ? -1 : hub_dir(fs, "all_namespaces");
  int kinds = ns < 0 ? -1 : hub_dir(ns, "all_kinds");
  bool ok = kinds >= 0 && hub_file(stage, fs, "firestore_export.overall_export_metadata", files[0].bytes) &&
            hub_file(stage, kinds, "all_namespaces_all_kinds.export_metadata", files[1].bytes) &&
            hub_file(stage, kinds, "output-0", files[2].bytes);
  if (kinds >= 0) close(kinds);
  if (ns >= 0) close(ns);
  if (fs >= 0) close(fs);
  return ok;
}

static int hub_name_cmp(const void *a, const void *b) {
  return femu_slice_cmp(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

static bool hub_firestore(hub_stage_t *stage, int root, femu_server_t *srv, femu_ps_jv_t *named) {
  const femu_cow_btree_t *tree = srv->services.firestore_store;
  stage->capacity = tree->entry_count;
  stage->docs = femu_arena_calloc(&stage->arena, stage->capacity, sizeof(*stage->docs));
  if (stage->capacity && !stage->docs) return false;
  femu_range_bound_t all = {0};
  femu_btree_range_scan(tree, all, all, false, 0, SIZE_MAX, hub_collect_doc, stage);
  if (stage->failed || !named) return false;
  if (stage->count > 1) qsort(stage->docs, stage->count, sizeof(*stage->docs), hub_doc_cmp);
  __int128 time = femu_i128_to_native(srv->clock.now) / 1000;
  uint64_t micros = time > 0 && time <= UINT64_MAX ? (uint64_t)time : 0;
  femu_slice_t def = femu_slice_from_cstr("(default)");
  size_t cursor = 0;
  femu_slice_t db;
  while (femu_fs_admin_next_database(&srv->services, &cursor, &db)) {}
  size_t slots = hub_name_slots(cursor, stage->count, SIZE_MAX);
  if (!slots) return false;
  femu_slice_t *names = femu_arena_calloc(&stage->arena, slots, sizeof(*names));
  if (!names) return false;
  size_t count = 0;
  names[count++] = def;
  cursor = 0;
  while (femu_fs_admin_next_database(&srv->services, &cursor, &db)) names[count++] = db;
  for (size_t i = 0; i < stage->count; ++i)
    if (!i || !femu_slice_eq(stage->docs[i].database, stage->docs[i - 1].database))
      names[count++] = stage->docs[i].database;
  qsort(names, count, sizeof(*names), hub_name_cmp);
  size_t doc = 0;
  for (size_t i = 0; i < count; ++i) {
    db = names[i];
    if (i && femu_slice_eq(db, names[i - 1])) continue;
    size_t start = doc;
    while (doc < stage->count && femu_slice_eq(stage->docs[doc].database, db)) ++doc;
    if (!hub_section(stage, root, db, start == doc ? NULL : stage->docs + start, doc - start, micros,
                     femu_slice_eq(db, def) ? NULL : named)) return false;
  }
  return true;
}

static bool hub_database(hub_stage_t *stage, int dir, const femu_rtdb_db_t *db) {
  if (!db) return false;
  for (size_t i = 0; i < femu_rtdb_db_namespace_count(db); ++i) {
    femu_slice_t name = femu_rtdb_db_namespace_at(db, i);
    const femu_rtdb_tree_t *tree = femu_rtdb_db_tree(db, name);
    const femu_rtdb_json_t *json;
    femu_rtdb_path_t path = {0};
    femu_rtdb_text_t text = {0};
    char file[NAME_MAX + 1];
    if (!tree || (name.len && !suite_path_bytes(name.ptr, name.len, NAME_MAX - 5))) return false;
    snprintf(file, sizeof(file), "%.*s.json", (int)name.len, (const char *)name.ptr);
    bool ok = femu_rtdb_json_output(tree, &path, FEMU_RTDB_FORMAT_EXPORT, &stage->arena, &json) == FEMU_RTDB_OK &&
              femu_rtdb_json_render(json, FEMU_RTDB_JSON_COMPACT, &text) &&
              ((text.len && hub_null_namespace(text.bytes, text.len)) ||
               hub_file(stage, dir, file, femu_slice_from_bytes(text.bytes, text.len)));
    femu_rtdb_text_free(&text);
    if (!ok) return false;
  }
  return true;
}

typedef struct {
  hub_stage_t *stage;
  femu_server_t *srv;
  int blobs, metadata;
  femu_slice_t *names;
  size_t count;
  bool failed;
} hub_storage_t;

/* The reference's blob_id hashes each zero-terminated name and the little-endian generation. */
static void hub_blob_id(char id[33], femu_slice_t bucket, femu_slice_t name, uint64_t generation) {
  const uint8_t *b = bucket.len ? bucket.ptr : (const uint8_t *)"";
  const uint8_t *n = name.len ? name.ptr : (const uint8_t *)"";
  uint64_t first = hub_blob_value(UINT64_C(0xcbf29ce484222325), b, bucket.len, n, name.len, generation);
  uint64_t second = hub_blob_value(UINT64_C(0x9e3779b97f4a7c15), b, bucket.len, n, name.len, generation);
  snprintf(id, 33, "%016" PRIx64 "%016" PRIx64, first, second);
}

static bool hub_json_file(hub_stage_t *stage, int dir, const char *name, const femu_ps_jv_t *json) {
  femu_ps_buf_t buf;
  femu_ps_buf_init(&buf);
  bool ok = femu_ps_jv_write(json, false, FEMU_PS_SCHEMA_MAP, &buf) &&
            hub_file(stage, dir, name, femu_slice_from_bytes((const uint8_t *)buf.ptr, buf.len));
  femu_ps_buf_free(&buf);
  return ok;
}

static bool hub_field_config(hub_stage_t *stage, int root, const femu_services_t *svc) {
  const femu_fs_ttl_catalog_t *catalog = femu_fs_admin_ttl_catalogs(svc);
  if (!catalog) return true;
  femu_arena_t *arena = &stage->arena;
  femu_ps_jv_t *doc = femu_ps_jv_obj(arena), *databases = femu_ps_jv_arr(arena);
  if (!doc || !databases) return false;
  int version = 1;
  for (; catalog; catalog = catalog->next) {
    if (!catalog->count) continue;
    femu_ps_jv_t *db = femu_ps_jv_obj(arena), *fields = femu_ps_jv_arr(arena);
    if (!femu_ps_jv_put(db, "project", femu_ps_jv_cstr(arena, catalog->project)) ||
        !femu_ps_jv_put(db, "database", femu_ps_jv_cstr(arena, catalog->database)) ||
        !femu_ps_jv_put(db, "ttlFields", fields) || !femu_ps_jv_push(databases, db)) return false;
    for (size_t i = 0; i < catalog->count; ++i) {
      const femu_fs_ttl_field_t *field = &catalog->fields[i];
      femu_ps_jv_t *item = femu_ps_jv_obj(arena);
      if (!femu_ps_jv_put(item, "collectionGroup", femu_ps_jv_cstr(arena, field->group)) ||
          !femu_ps_jv_put(item, "field", femu_ps_jv_cstr(arena, field->field)) || !femu_ps_jv_push(fields, item)) return false;
      version = hub_ttl_version(version, *field->offset != 0);
      if (*field->offset) {
        if (!femu_ps_jv_put(item, "expirationOffset", femu_ps_jv_cstr(arena, field->offset))) return false;
      }
    }
  }
  return !databases->count || (femu_ps_jv_put(doc, "version", femu_ps_jv_int(arena, version)) &&
      femu_ps_jv_put(doc, "databases", databases) && hub_json_file(stage, root, "fireemu-firestore-field-config.json", doc));
}

static bool hub_save_object(hub_storage_t *store, femu_slice_t key, femu_slice_t record, femu_arena_t *arena) {
  if (key.len < 4) return false;
  size_t slash = femu_svc_find(key.ptr, 4, key.len, '/'), bucket_len, name_len;
  if (!hub_object_parts(key.len, slash, &bucket_len, &name_len)) return false;
  femu_slice_t bucket = femu_slice_from_bytes(key.ptr + 4, bucket_len);
  femu_slice_t name = femu_slice_from_bytes(key.ptr + slash + 1, name_len);
  store->names[store->count++] = bucket;
  femu_json_val_t root;
  femu_slice_t bytes;
  bool found;
  if (femu_json_parse(record, arena, &root) != FEMU_JSON_OK ||
      !femu_storage_managed_get(&store->srv->services, femu_slice_from_cstr(store->srv->project_id), bucket,
                                name, 0, arena, &bytes, &found, NULL) || !found) return false;
  const femu_json_val_t *acl = femu_json_object_get(&root, femu_slice_from_cstr("publicRead"));
  if (acl && acl->kind == FEMU_JSON_BOOL && acl->u.bool_val) ++store->stage->lost->public_read;
  femu_ps_jv_t *obj = femu_ps_jv_obj(arena), *tokens = femu_ps_jv_arr(arena);
  ++store->stage->lost->measured[FEMU_IMPORT_OBJECTS];
  const femu_json_val_t *class = femu_json_object_get(&root, femu_slice_from_cstr("storageClass"));
  bool classed = class && class->kind == FEMU_JSON_STRING && class->u.str_val.len;
  femu_ps_jv_t *storage_class = classed ? femu_ps_jv_str(arena, class->u.str_val) : femu_ps_jv_cstr(arena, "STANDARD");
  if (!femu_ps_jv_put(obj, "storageClass", storage_class) ||
      !femu_ps_jv_put(obj, "downloadTokens", tokens)) return false;
  const char *fields[] = {"name", "bucket", "contentType", "cacheControl", "contentDisposition",
                          "contentEncoding", "contentLanguage", "etag", "timeCreated", "updated", "eventHoldReleased", "md5Hash"};
  for (size_t i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i) {
    const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr(fields[i]));
    if (v && (v->kind != FEMU_JSON_STRING || !femu_ps_jv_put(obj, fields[i], femu_ps_jv_str(arena, v->u.str_val)))) return false;
  }
  const femu_json_val_t *count = femu_json_object_get(&root, femu_slice_from_cstr("componentCount"));
  if (count && (count->kind != FEMU_JSON_INT64 || !femu_ps_jv_put(obj, "componentCount", femu_ps_jv_int(arena, count->u.int64_val)))) return false;
  const char *holds[] = {"temporaryHold", "eventBasedHold"};
  for (size_t i = 0; i < 2; ++i) {
    const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr(holds[i]));
    if (v && (v->kind != FEMU_JSON_BOOL || !femu_ps_jv_put(obj, holds[i], femu_ps_jv_bool(arena, v->u.bool_val)))) return false;
  }
  const char *numbers[] = {"generation", "metageneration", "size"};
  uint64_t generation = 0;
  for (size_t i = 0; i < 3; ++i) {
    const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr(numbers[i]));
    uint64_t number;
    if (!v || v->kind != FEMU_JSON_STRING || !femu_svc_parse_u64_strict(v->u.str_val, &number)) return false;
    uint32_t action = hub_object_number(i, number, bytes.len);
    if (action == HUB_NUMBER_INVALID || !femu_ps_jv_put(obj, numbers[i], femu_ps_jv_int(arena, (int64_t)number)) ||
        action == HUB_SIZE_MISMATCH) return false;
    if (!i) generation = number;
  }
  const femu_json_val_t *list = femu_json_object_get(&root, femu_slice_from_cstr("downloadTokens"));
  if (list && list->kind == FEMU_JSON_STRING) {
    femu_slice_t s = list->u.str_val;
    while (s.len) {
      size_t n = femu_svc_find(s.ptr, 0, s.len, ',');
      if (!femu_ps_jv_push(tokens, femu_ps_jv_str(arena, femu_slice_from_bytes(s.ptr, n)))) return false;
      if (n == s.len) break;
      s = femu_slice_from_bytes(s.ptr + n + 1, s.len - n - 1);
    }
  }
  const femu_json_val_t *meta = femu_json_object_get(&root, femu_slice_from_cstr("metadata"));
  if (meta && meta->kind == FEMU_JSON_OBJECT && meta->u.object_val.count) {
    femu_ps_jv_t *custom = femu_ps_jv_obj(arena);
    for (size_t i = 0; i < meta->u.object_val.count; ++i) {
      const femu_json_member_t *member = &meta->u.object_val.members[i];
      if (member->value->kind != FEMU_JSON_STRING ||
          !femu_ps_jv_put_slice(custom, member->key, femu_ps_jv_str(arena, member->value->u.str_val))) return false;
    }
    if (!femu_ps_jv_put(obj, "customMetadata", custom)) return false;
  }
  char crc[16], id[33], file[38];
  snprintf(crc, sizeof(crc), "%" PRIu32, femu_crc32c(bytes));
  hub_blob_id(id, bucket, name, generation);
  snprintf(file, sizeof(file), "%s.json", id);
  return femu_ps_jv_put(obj, "crc32c", femu_ps_jv_cstr(arena, crc)) &&
         hub_file(store->stage, store->blobs, id, bytes) && hub_json_file(store->stage, store->metadata, file, obj);
}

static bool hub_storage_visit(femu_slice_t key, femu_slice_t value, void *ctx) {
  hub_storage_t *store = ctx;
  if (key.len <= 4) return true;
  femu_hub_omissions_t *lost = store->stage->lost;
  uint32_t kind = hub_entry_kind(key.ptr, key.len);
  if (kind == HUB_ENTRY_VERSION) {
    ++lost->noncurrent;
  } else if (kind == HUB_ENTRY_BUCKET) {
    femu_st_bucket_conf_t conf;
    if (!femu_st_bucket_conf_parse(value, &store->stage->arena, &conf)) {
      store->failed = true;
      return false;
    }
    bool versioned, labeled;
    bool include = hub_bucket_action(conf.versioning, conf.label_count, conf.metageneration, conf.uniform_access,
                                     conf.created.len, &versioned, &labeled);
    if (versioned) ++lost->versioned;
    if (labeled) ++lost->labeled;
    if (include) store->names[store->count++] = femu_slice_from_bytes(key.ptr + 4, key.len - 4);
  } else if (kind == HUB_ENTRY_OBJECT) {
    femu_arena_t arena = {0};
    store->failed = !femu_arena_init(&arena, 4096) || !hub_save_object(store, key, value, &arena);
    femu_arena_destroy(&arena);
  }
  return !store->failed;
}

static bool hub_storage(hub_stage_t *stage, int dir, femu_server_t *srv) {
  femu_arena_t *arena = &stage->arena;
  const femu_cow_btree_t *tree = &srv->services.storage_store;
  char bucket[sizeof(srv->project_id) + sizeof(".firebasestorage.app")];
  snprintf(bucket, sizeof(bucket), "%s.%s", srv->project_id,
           femu_storage_default_suffix(srv->services.storage_settings));
  hub_storage_t store = {.srv = srv, .stage = stage, .metadata = hub_dir(dir, "metadata"), .blobs = hub_dir(dir, "blobs")};
  size_t slots = hub_name_slots(0, tree->entry_count, SIZE_MAX);
  store.names = slots ? femu_arena_calloc(arena, slots, sizeof(*store.names)) : NULL;
  if (store.names && store.metadata >= 0 && store.blobs >= 0) {
    store.names[store.count++] = femu_slice_from_cstr(bucket);
    femu_range_bound_t all = {0};
    femu_btree_range_scan(tree, all, all, false, 0, SIZE_MAX, hub_storage_visit, &store);
  } else store.failed = true;
  if (store.metadata >= 0) close(store.metadata);
  if (store.blobs >= 0) close(store.blobs);
  if (store.failed) return false;
  qsort(store.names, store.count, sizeof(*store.names), hub_name_cmp);
  femu_sbuf_t buf;
  femu_sbuf_init(&buf, arena, 256U);
  (void)femu_sbuf_puts(&buf, "{\"buckets\":[");
  for (size_t i = 0; i < store.count; ++i) {
    femu_slice_t name = store.names[i], key, stored;
    if (i && femu_slice_eq(store.names[i - 1], name)) continue;
    femu_st_bucket_conf_t conf;
    femu_st_bucket_conf_init(&conf);
    if (!femu_st_bucket_conf_key(name, arena, &key) ||
        (femu_btree_get(tree, key, &stored) && !femu_st_bucket_conf_parse(stored, arena, &conf))) return false;
    (void)femu_sbuf_puts(&buf, i ? ",{\"id\":" : "{\"id\":");
    (void)femu_sbuf_put_json_str(&buf, name);
    (void)femu_sbuf_puts(&buf, ",\"uniformBucketLevelAccess\":");
    (void)femu_sbuf_puts(&buf, conf.uniform_access > 0 ? "true" : "false");
    const char *keys[] = {"storageClass", "timeCreated", "updated"};
    femu_slice_t values[] = {conf.storage_class, conf.created, conf.updated};
    for (size_t j = 0; j < 3; ++j) {
      if (!values[j].len) continue;
      (void)femu_sbuf_put_byte(&buf, ',');
      (void)femu_sbuf_put_json_str(&buf, femu_slice_from_cstr(keys[j]));
      (void)femu_sbuf_put_byte(&buf, ':');
      (void)femu_sbuf_put_json_str(&buf, values[j]);
    }
    if (conf.created.len || conf.default_hold)
      (void)femu_sbuf_puts(&buf, conf.default_hold ? ",\"defaultEventBasedHold\":true" : ",\"defaultEventBasedHold\":false");
    const femu_json_val_t *objects[] = {conf.lifecycle, conf.website};
    for (size_t j = 0; j < 2; ++j) {
      if (!objects[j]) continue;
      femu_slice_t json;
      if (femu_json_write(objects[j], arena, &json) != FEMU_JSON_OK) return false;
      (void)femu_sbuf_puts(&buf, j ? ",\"website\":" : ",\"lifecycle\":");
      (void)femu_sbuf_put(&buf, json.ptr, json.len);
    }
    if (conf.retention_period.len) {
      (void)femu_sbuf_puts(&buf, ",\"retentionPolicy\":{\"retentionPeriod\":");
      (void)femu_sbuf_put_json_str(&buf, conf.retention_period);
      (void)femu_sbuf_puts(&buf, ",\"effectiveTime\":");
      (void)femu_sbuf_put_json_str(&buf, conf.retention_time);
      (void)femu_sbuf_put_byte(&buf, '}');
    }
    if (conf.soft_time.len || conf.retention_seconds != 604800ULL) {
      char seconds[32];
      snprintf(seconds, sizeof(seconds), "%" PRIu64, conf.retention_seconds);
      (void)femu_sbuf_puts(&buf, ",\"softDeletePolicy\":{\"retentionDurationSeconds\":");
      (void)femu_sbuf_put_json_str(&buf, femu_slice_from_cstr(seconds));
      if (conf.soft_time.len) {
        (void)femu_sbuf_puts(&buf, ",\"effectiveTime\":");
        (void)femu_sbuf_put_json_str(&buf, conf.soft_time);
      }
      (void)femu_sbuf_put_byte(&buf, '}');
    }
    (void)femu_sbuf_put_byte(&buf, '}');
  }
  femu_slice_t json;
  return femu_sbuf_puts(&buf, "]}") && femu_sbuf_finish_arena(&buf, &json) && hub_file(stage, dir, "buckets.json", json);
}

static const char *hub_write_suite(int root, void *ctx) {
  hub_export_ctx_t *export = ctx;
  femu_server_t *srv = export->srv;
  uint32_t selected = hub_sections(srv->auth_disabled, srv->bound_firestore_port != 0, srv->services.storage_disabled,
                                   srv->bound_product_port[FEMU_PRODUCT_DATABASE] != 0);
  if (selected == ART_AUTH) return hub_write_auth_only(root, ctx);
  bool fs = (selected & ART_FIRESTORE) != 0, auth = (selected & ART_AUTH) != 0;
  bool storage = (selected & ART_STORAGE) != 0, db = (selected & ART_DATABASE) != 0;
  hub_stage_t stage = {.lost = export->lost};
  if (!femu_arena_init(&stage.arena, 4096)) return "out of memory";
  femu_ps_jv_t *named = femu_ps_jv_arr(&stage.arena);
  const char *error = NULL;
  if (fs && !hub_firestore(&stage, root, srv, named)) error = "cannot write Firestore artifacts";
  if (!error && fs && !hub_field_config(&stage, root, &srv->services)) error = "cannot write Firestore TTL policies";
  export->lost->measured[FEMU_IMPORT_FIRESTORE_BYTES] = stage.written;
  if (!error && auth) error = hub_auth(&stage, root, &srv->services);
  stage.written = 0U;
  if (!error && storage) {
    int dir = hub_dir(root, "storage_export");
    if (dir < 0 || !hub_storage(&stage, dir, srv)) error = "cannot write Storage artifacts";
    if (dir >= 0) close(dir);
    export->lost->measured[FEMU_IMPORT_STORAGE_BYTES] = stage.written;
    stage.written = 0U;
  }
  if (!error && db) {
    int dir = hub_dir(root, "database_export");
    if (dir < 0 || !hub_database(&stage, dir, femu_rtdb_server_db(srv->product_ctx[FEMU_PRODUCT_DATABASE])))
      error = "cannot write Realtime Database artifacts";
    if (dir >= 0) close(dir);
    export->lost->measured[FEMU_IMPORT_DATABASE_BYTES] = stage.written;
  }
  femu_ps_buf_t manifest;
  femu_ps_buf_init(&manifest);
  femu_ps_buf_str(&manifest, "{\"version\":\"16.0.1\"");
  if (fs) femu_ps_buf_str(&manifest, ",\"firestore\":{\"version\":\"1.23.0\",\"path\":\"firestore_export\","
                           "\"metadata_file\":\"firestore_export/firestore_export.overall_export_metadata\"}");
  if (auth) femu_ps_buf_str(&manifest, ",\"auth\":{\"path\":\"auth_export\",\"version\":\"16.0.1\"}");
  if (storage) femu_ps_buf_str(&manifest, ",\"storage\":{\"path\":\"storage_export\",\"version\":\"16.0.1\"}");
  if (db) femu_ps_buf_str(&manifest, ",\"database\":{\"path\":\"database_export\",\"version\":\"4.11.2\"}");
  if (!error && named && named->count) {
    femu_ps_buf_str(&manifest, ",\"fireemu\":{\"version\":\"" FEMU_VERSION "\",\"firestoreDatabases\":");
    if (!femu_ps_jv_write(named, false, FEMU_PS_SCHEMA_MAP, &manifest)) error = "cannot encode the Firestore manifest";
    femu_ps_buf_str(&manifest, "}");
  }
  femu_ps_buf_str(&manifest, "}");
  if (!error && (manifest.failed || !hub_file(&stage, root, k_artifact_manifest,
      femu_slice_from_bytes((const uint8_t *)manifest.ptr, manifest.len)))) error = "cannot write the export manifest";
  femu_ps_buf_free(&manifest);
  femu_arena_destroy(&stage.arena);
  return error;
}

typedef struct {
  femu_hub_export_fn run; /* The Hub dispatches through the first member. */
  artifact_destination_t *on_exit;
} hub_export_settings_t;

static const char *hub_export(femu_server_t *srv, const char *path, femu_hub_omissions_t *lost) {
  const hub_export_settings_t *settings = srv->product_settings[FEMU_HUB_SLOT];
  artifact_destination_t target = {.parent = -1};
  target.sections = hub_sections(srv->auth_disabled, srv->bound_firestore_port != 0, srv->services.storage_disabled,
                                 srv->bound_product_port[FEMU_PRODUCT_DATABASE] != 0);
  hub_export_ctx_t ctx = {srv, lost};
  const char *error;
  if (artifact_prepare_destination(&target, path)) error = artifact_publish(&target, hub_write_suite, &ctx, settings->on_exit);
  else {
    int cause = errno;
    switch (hub_export_error(target.present, target.present && S_ISLNK(target.expected.st_mode),
                             cause == ENOTDIR, cause == EACCES, cause == EEXIST)) {
      case HUB_TARGET_LINK: error = "the export target is a symlink, which an export never follows"; break;
      case HUB_TARGET_FILE: error = "the export target is not a directory"; break;
      case HUB_TARGET_UNTRUSTED: error = "the export directory or its parent is not trusted"; break;
      case HUB_TARGET_OCCUPIED: error = "the export directory is not empty and holds no firebase-export-metadata.json"; break;
      default: error = cause == ENOTSUP ? k_tenant_refusal : "cannot prepare the export destination"; break;
    }
  }
  if (target.parent >= 0) close(target.parent);
  return error;
}
