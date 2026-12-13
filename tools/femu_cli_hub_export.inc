/* Hub exports use the CLI artifact writer's private parent descriptors and atomic publication. */
#include "femu_fs_managed_export_codec.h"
#include "femu_services_internal.h"
#include "femu_rtdb_rest.h"
#include "femu_ps_rest_json.h"

typedef struct hub_entry {
  struct hub_entry *previous;
  int parent, directory;
  char name[NAME_MAX + 1U];
} hub_entry_t;

typedef struct {
  femu_arena_t arena;
  hub_entry_t *entries;
  femu_fs_managed_doc_t *docs;
  size_t count, capacity;
  bool failed;
} hub_stage_t;

/* Record the exact entries made so a failed export can unwind them in reverse order. */
static hub_entry_t *hub_entry(hub_stage_t *stage, int parent, const char *name) {
  if (!*name || strchr(name, '/') || strlen(name) > NAME_MAX || !strcmp(name, ".") || !strcmp(name, "..")) return NULL;
  hub_entry_t *entry = femu_arena_alloc(&stage->arena, sizeof(*entry));
  if (!entry) return NULL;
  entry->parent = parent;
  entry->directory = -1;
  strcpy(entry->name, name);
  entry->previous = stage->entries;
  return entry;
}

static int hub_dir(hub_stage_t *stage, int parent, const char *name) {
  hub_entry_t *entry = hub_entry(stage, parent, name);
  if (!entry || mkdirat(parent, name, 0700) != 0) return -1;
  entry->directory = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (entry->directory < 0) {
    (void)unlinkat(parent, name, AT_REMOVEDIR);
    return -1;
  }
  stage->entries = entry;
  return entry->directory;
}

static bool hub_file(hub_stage_t *stage, int parent, const char *name, femu_slice_t data) {
  hub_entry_t *entry = hub_entry(stage, parent, name);
  if (!entry) return false;
  stage->entries = entry;
  return artifact_write_at(parent, name, data);
}

static bool hub_auth(hub_stage_t *stage, int root, const femu_services_t *svc) {
  femu_auth_artifact_project_t project;
  femu_slice_t accounts;
  char config[256];
  int auth = hub_dir(stage, root, "auth_export");
  return auth >= 0 && !femu_auth_artifact_export_project(svc, &stage->arena, &project) &&
         !femu_auth_artifact_export_accounts(svc, &stage->arena, &accounts) &&
         artifact_write_project_json(&project, config, sizeof(config)) &&
         hub_file(stage, auth, k_artifact_accounts, accounts) &&
         hub_file(stage, auth, k_artifact_config, femu_slice_from_cstr(config)) &&
         (!project.sidecar.len || hub_file(stage, auth, k_artifact_settings, project.sidecar));
}

static bool hub_collect_doc(femu_slice_t key, femu_slice_t value, void *ctx) {
  hub_stage_t *stage = ctx;
  if (key.len < 10 || memcmp(key.ptr, "projects/", 9)) return true;
  const uint8_t *slash = memchr(key.ptr + 9, '/', key.len - 9);
  const char suffix[] = "/databases/(default)/documents/";
  size_t prefix = slash ? (size_t)(slash - key.ptr) : key.len;
  if (key.len - prefix <= sizeof(suffix) - 1 || memcmp(slash, suffix, sizeof(suffix) - 1) || stage->count >= stage->capacity) {
    stage->failed = true;
    return false;
  }
  femu_fs_managed_doc_t *doc = &stage->docs[stage->count++];
  doc->project = femu_slice_from_bytes(key.ptr + 9, prefix - 9);
  doc->database = femu_slice_from_cstr("(default)");
  prefix += sizeof(suffix) - 1;
  doc->rel_path = femu_slice_from_bytes(key.ptr + prefix, key.len - prefix);
  stage->failed = !femu_fs_managed_decode_doc(key, value, &stage->arena, &doc->fields_map);
  return !stage->failed;
}

static bool hub_firestore(hub_stage_t *stage, int root, femu_server_t *srv) {
  const femu_cow_btree_t *tree = srv->services.firestore_store;
  stage->capacity = tree->entry_count;
  stage->docs = femu_arena_calloc(&stage->arena, stage->capacity, sizeof(*stage->docs));
  if (stage->capacity && !stage->docs) return false;
  femu_range_bound_t all = {0};
  femu_btree_range_scan(tree, all, all, false, 0, SIZE_MAX, hub_collect_doc, stage);
  femu_fs_managed_file_t *files;
  size_t count;
  uint64_t documents, bytes;
  __int128 time = femu_i128_to_native(srv->clock.now) / 1000;
  uint64_t micros = time > 0 && time <= UINT64_MAX ? (uint64_t)time : 0;
  if (stage->failed || !femu_fs_managed_encode_export(femu_slice_from_cstr("firestore_export"), femu_slice_from_cstr("(default)"),
      NULL, 0, NULL, 0, micros, micros, stage->docs, stage->count, &stage->arena, &files, &count, &documents, &bytes) ||
      count != 3 || documents != stage->count) return false;
  int fs = hub_dir(stage, root, "firestore_export");
  int ns = fs < 0 ? -1 : hub_dir(stage, fs, "all_namespaces");
  int kinds = ns < 0 ? -1 : hub_dir(stage, ns, "all_kinds");
  return kinds >= 0 && hub_file(stage, fs, "firestore_export.overall_export_metadata", files[0].bytes) &&
         hub_file(stage, kinds, "all_namespaces_all_kinds.export_metadata", files[1].bytes) &&
         hub_file(stage, kinds, "output-0", files[2].bytes);
}

static bool hub_database(hub_stage_t *stage, int root, const femu_rtdb_db_t *db) {
  int dir = hub_dir(stage, root, "database_export");
  if (dir < 0 || !db) return false;
  for (size_t i = 0; i < femu_rtdb_db_namespace_count(db); ++i) {
    femu_slice_t name = femu_rtdb_db_namespace_at(db, i);
    const femu_rtdb_tree_t *tree = femu_rtdb_db_tree(db, name);
    const femu_rtdb_json_t *json;
    femu_rtdb_path_t path = {0};
    femu_rtdb_text_t text = {0};
    char file[NAME_MAX + 1];
    if (!tree || name.len > NAME_MAX - 5 || memchr(name.ptr, 0, name.len)) return false;
    snprintf(file, sizeof(file), "%.*s.json", (int)name.len, (const char *)name.ptr);
    bool ok = femu_rtdb_json_output(tree, &path, FEMU_RTDB_FORMAT_EXPORT, &stage->arena, &json) == FEMU_RTDB_OK &&
              femu_rtdb_json_render(json, FEMU_RTDB_JSON_COMPACT, &text) &&
              ((text.len == 4 && !memcmp(text.bytes, "null", 4)) ||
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
  femu_ps_jv_t *buckets;
  femu_slice_t last_bucket, project_bucket;
  bool failed;
} hub_storage_t;

static bool hub_bucket(hub_storage_t *store, femu_slice_t name) {
  if (femu_slice_eq(store->last_bucket, name)) return true;
  femu_arena_t *arena = &store->stage->arena;
  femu_ps_jv_t *item = femu_ps_jv_obj(arena);
  store->last_bucket = name;
  return femu_ps_jv_put(item, "id", femu_ps_jv_str(arena, name)) &&
         femu_ps_jv_put(item, "uniformBucketLevelAccess", femu_ps_jv_bool(arena, false)) &&
         femu_ps_jv_push(store->buckets, item);
}

/* The reference's blob_id hashes each zero-terminated name and the little-endian generation. */
static void hub_blob_id(char id[33], femu_slice_t bucket, femu_slice_t name, uint64_t generation) {
  uint64_t hashes[] = {UINT64_C(0xcbf29ce484222325), UINT64_C(0x9e3779b97f4a7c15)};
  femu_slice_t parts[] = {bucket, name};
  for (size_t i = 0; i < 2; ++i) {
    for (size_t j = 0; j < 2; ++j) {
      for (size_t k = 0; k < parts[j].len; ++k)
        hashes[i] = (hashes[i] ^ parts[j].ptr[k]) * UINT64_C(0x100000001b3);
      hashes[i] *= UINT64_C(0x100000001b3);
    }
    for (unsigned shift = 0; shift < 64; shift += 8)
      hashes[i] = (hashes[i] ^ (uint8_t)(generation >> shift)) * UINT64_C(0x100000001b3);
  }
  snprintf(id, 33, "%016" PRIx64 "%016" PRIx64, hashes[0], hashes[1]);
}

static bool hub_json_file(hub_stage_t *stage, int dir, const char *name, const femu_ps_jv_t *json) {
  femu_ps_buf_t buf;
  femu_ps_buf_init(&buf);
  bool ok = femu_ps_jv_write(json, false, FEMU_PS_SCHEMA_MAP, &buf) &&
            hub_file(stage, dir, name, femu_slice_from_bytes((const uint8_t *)buf.ptr, buf.len));
  femu_ps_buf_free(&buf);
  return ok;
}

static bool hub_save_object(hub_storage_t *store, femu_slice_t key, femu_slice_t record, femu_arena_t *arena) {
  const uint8_t *slash = memchr(key.ptr + 4, '/', key.len - 4);
  if (!slash) return false;
  femu_slice_t bucket = femu_slice_from_bytes(key.ptr + 4, (size_t)(slash - key.ptr) - 4);
  femu_slice_t name = femu_slice_from_bytes(slash + 1, key.len - bucket.len - 5);
  if (store->project_bucket.len && femu_slice_cmp(store->project_bucket, bucket) <= 0) {
    if (!hub_bucket(store, store->project_bucket)) return false;
    store->project_bucket.len = 0;
  }
  if (!hub_bucket(store, bucket)) return false;
  femu_json_val_t root;
  femu_slice_t bytes;
  bool found;
  if (femu_json_parse(record, arena, &root) != FEMU_JSON_OK ||
      !femu_storage_managed_get(&store->srv->services, femu_slice_from_cstr(store->srv->project_id), bucket,
                                name, 0, arena, &bytes, &found, NULL) || !found) return false;
  femu_ps_jv_t *obj = femu_ps_jv_obj(arena), *tokens = femu_ps_jv_arr(arena);
  if (!femu_ps_jv_put(obj, "storageClass", femu_ps_jv_cstr(arena, "STANDARD")) ||
      !femu_ps_jv_put(obj, "downloadTokens", tokens)) return false;
  const char *fields[] = {"name", "bucket", "contentType", "cacheControl", "contentDisposition",
                          "contentEncoding", "contentLanguage", "etag", "timeCreated", "updated", "md5Hash"};
  for (size_t i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i) {
    const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr(fields[i]));
    if (v && (v->kind != FEMU_JSON_STRING || !femu_ps_jv_put(obj, fields[i], femu_ps_jv_str(arena, v->u.str_val)))) return false;
  }
  const char *numbers[] = {"generation", "metageneration", "size"};
  uint64_t generation = 0;
  for (size_t i = 0; i < 3; ++i) {
    const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr(numbers[i]));
    uint64_t number;
    if (!v || v->kind != FEMU_JSON_STRING || !femu_svc_parse_u64_strict(v->u.str_val, &number) || number > INT64_MAX ||
        !femu_ps_jv_put(obj, numbers[i], femu_ps_jv_int(arena, (int64_t)number))) return false;
    if (!i) generation = number;
    if (i == 2 && number != bytes.len) return false;
  }
  const femu_json_val_t *list = femu_json_object_get(&root, femu_slice_from_cstr("downloadTokens"));
  if (list && list->kind == FEMU_JSON_STRING) {
    femu_slice_t s = list->u.str_val;
    while (s.len) {
      const uint8_t *comma = memchr(s.ptr, ',', s.len);
      size_t n = comma ? (size_t)(comma - s.ptr) : s.len;
      if (!femu_ps_jv_push(tokens, femu_ps_jv_str(arena, femu_slice_from_bytes(s.ptr, n)))) return false;
      if (!comma) break;
      s = femu_slice_from_bytes(comma + 1, s.len - n - 1);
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
  femu_arena_t arena = {0};
  store->failed = !femu_arena_init(&arena, 4096) || !hub_save_object(store, key, value, &arena);
  femu_arena_destroy(&arena);
  return !store->failed;
}

static bool hub_storage(hub_stage_t *stage, int root, femu_server_t *srv) {
  int dir = hub_dir(stage, root, "storage_export");
  if (dir < 0) return false;
  char bucket[sizeof(srv->project_id) + 16];
  snprintf(bucket, sizeof(bucket), "%s.appspot.com", srv->project_id);
  hub_storage_t store = {.srv = srv, .stage = stage, .metadata = hub_dir(stage, dir, "metadata"),
                          .blobs = hub_dir(stage, dir, "blobs"), .buckets = femu_ps_jv_arr(&stage->arena),
                          .project_bucket = femu_slice_from_cstr(bucket)};
  if (store.metadata < 0 || store.blobs < 0) return false;
  femu_range_bound_t start = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr("obj/")};
  femu_range_bound_t end = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("obj0")};
  femu_btree_range_scan(&srv->services.storage_store, start, end, false, 0, SIZE_MAX, hub_storage_visit, &store);
  femu_ps_jv_t *doc = femu_ps_jv_obj(&stage->arena);
  return !store.failed && (!store.project_bucket.len || hub_bucket(&store, store.project_bucket)) &&
         femu_ps_jv_put(doc, "buckets", store.buckets) && hub_json_file(stage, dir, "buckets.json", doc);
}

static bool hub_write_suite(hub_stage_t *stage, int root, femu_server_t *srv) {
  bool fs = srv->bound_firestore_port != 0, auth = !srv->auth_disabled;
  bool storage = !srv->services.storage_disabled, db = srv->bound_product_port[FEMU_PRODUCT_DATABASE] != 0;
  if ((fs && !hub_firestore(stage, root, srv)) || (auth && !hub_auth(stage, root, &srv->services)) ||
      (storage && !hub_storage(stage, root, srv)) ||
      (db && !hub_database(stage, root, femu_rtdb_server_db(srv->product_ctx[FEMU_PRODUCT_DATABASE])))) return false;
  char manifest[640];
  snprintf(manifest, sizeof(manifest), "{\"version\":\"15.28.2\"%s%s%s%s}",
           fs ? ",\"firestore\":{\"version\":\"1.22.0\",\"path\":\"firestore_export\",\"metadata_file\":\"firestore_export/firestore_export.overall_export_metadata\"}" : "",
           auth ? ",\"auth\":{\"path\":\"auth_export\",\"version\":\"15.28.2\"}" : "",
           storage ? ",\"storage\":{\"path\":\"storage_export\",\"version\":\"15.28.2\"}" : "",
           db ? ",\"database\":{\"path\":\"database_export\",\"version\":\"4.11.2\"}" : "");
  return hub_file(stage, root, k_artifact_manifest, femu_slice_from_cstr(manifest));
}

static bool hub_export(femu_server_t *srv, const char *path) {
  artifact_destination_t target = {.parent = -1};
  bool ok = artifact_prepare_destination(&target, path, srv->project_id);
  if (!ok && target.present && S_ISLNK(target.expected.st_mode)) errno = ELOOP;
  if (ok && !srv->auth_disabled && !srv->bound_firestore_port && srv->services.storage_disabled &&
      !srv->bound_product_port[FEMU_PRODUCT_DATABASE]) {
    ok = artifact_export_auth(srv, &target, path);
  } else if (ok) {
    hub_stage_t stage = {0};
    uint64_t nonce;
    char name[64];
    int parent = artifact_make_parents(target.parent, target.missing_parents);
    ok = parent >= 0 && femu_arena_init(&stage.arena, 4096) &&
         femu_crypto_random_bytes((uint8_t *)&nonce, sizeof(nonce));
    if (ok) {
      snprintf(name, sizeof(name), ".femu-hub-%016" PRIx64, nonce);
      int root = hub_dir(&stage, parent, name);
      ok = root >= 0 && hub_write_suite(&stage, root, srv);
      if (ok && target.present) {
        /* POSIX rename replaces only an empty destination directory. */
        ok = artifact_open_same_identity(parent, target.name, &target.expected) &&
             renameat(parent, name, parent, target.name) == 0;
      } else if (ok) {
        ok = artifact_atomic_publish(parent, name, target.name, false);
      }
    }
    int failure = errno;
    for (hub_entry_t *e = stage.entries; e; e = e->previous) {
      if (e->directory >= 0) close(e->directory);
      if (!ok) (void)unlinkat(e->parent, e->name, e->directory >= 0 ? AT_REMOVEDIR : 0);
    }
    femu_arena_destroy(&stage.arena);
    if (parent >= 0) close(parent);
    errno = failure;
  }
  int failure = errno;
  if (target.parent >= 0) close(target.parent);
  errno = failure;
  return ok;
}
