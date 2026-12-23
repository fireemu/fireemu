/* Unit and integration coverage suites for `native/services/femu_fs_managed_export.c`
 * and pure PAL kernels in `native/services/femu_fs_managed_export.h`. */

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "femu_crypto.h"
#include "femu_firestore_admin.h"
#include "femu_fs_managed_decide.h"
#include "femu_fs_managed_export.h"
#include "femu_fs_managed_export_codec.h"
#include "femu_fs_managed_values.h"
#include "femu_fs_managed_wire.h"
#include "femu_storage_varint.h"

#define FEMU_TEST_SUITES_COV_MANAGED_EXPORT(X) \
  X(test_cov_managed_export_pal_and_framing) \
  X(test_cov_managed_export_types_roundtrip) \
  X(test_cov_managed_export_filters_and_merge) \
  X(test_cov_managed_export_dbs_projects_namespaces) \
  X(test_cov_managed_export_corrupt_inputs) \
  X(test_cov_managed_export_oom_and_bounds)

/* --- Minimal self-contained helpers (prefixed `cme_`) --- */

typedef struct {
  uint8_t *p;
  size_t len;
  size_t cap;
} cme_buf_t;

static void cme_buf_free(cme_buf_t *b) {
  free(b->p);
  b->p = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static void cme_buf_push(cme_buf_t *b, const void *src, size_t n) {
  if (n == 0U) return;
  if (b->len + n > b->cap) {
    size_t ncap = b->cap == 0U ? 256U : b->cap * 2U;
    while (ncap < b->len + n) ncap *= 2U;
    uint8_t *np = (uint8_t *)realloc(b->p, ncap);
    CHECK(np != NULL);
    b->p = np;
    b->cap = ncap;
  }
  memcpy(b->p + b->len, src, n);
  b->len += n;
}

static void cme_buf_zero(cme_buf_t *b, size_t n) {
  for (size_t i = 0U; i < n; i++) {
    uint8_t z = 0U;
    cme_buf_push(b, &z, 1U);
  }
}

static void cme_pb_varint(cme_buf_t *b, uint64_t v) {
  uint8_t tmp[10] = {0};
  size_t n = femu_storage_varint_put(v, tmp, 0U);
  cme_buf_push(b, tmp, n);
}

static void cme_pb_tag(cme_buf_t *b, uint32_t field, uint32_t wire) {
  cme_pb_varint(b, ((uint64_t)field << 3U) | (uint64_t)wire);
}

static void cme_pb_delim(cme_buf_t *b, uint32_t field, const void *data, size_t n) {
  cme_pb_tag(b, field, 2U);
  cme_pb_varint(b, (uint64_t)n);
  cme_buf_push(b, data, n);
}

static void cme_pb_str(cme_buf_t *b, uint32_t field, const char *s) {
  cme_pb_delim(b, field, s, strlen(s));
}

static void cme_pb_u64(cme_buf_t *b, uint32_t field, uint64_t v) {
  cme_pb_tag(b, field, 0U);
  cme_pb_varint(b, v);
}

static void cme_pb_f64(cme_buf_t *b, uint32_t field, double d) {
  uint64_t bits = 0ULL;
  uint8_t out[8] = {0};
  memcpy(&bits, &d, sizeof(bits));
  femu_fs_managed_put64(out, bits);
  cme_pb_tag(b, field, 1U);
  cme_buf_push(b, out, sizeof(out));
}

static void cme_pb_raw_hdr(cme_buf_t *b, uint32_t crc, uint16_t len, uint8_t kind) {
  uint8_t hdr[FEMU_LEVELDB_HEADER_SIZE] = {0};
  femu_fs_journal_header(hdr, crc, len, kind);
  cme_buf_push(b, hdr, sizeof(hdr));
}

static void cme_log_raw_rec(cme_buf_t *out, uint8_t kind, const void *payload, size_t len) {
  uint32_t crc = femu_crc32c_update(0U, &kind, 1U);
  if (len > 0U) crc = femu_crc32c_update(crc, (const uint8_t *)payload, len);
  cme_pb_raw_hdr(out, femu_leveldb_mask_crc(crc), (uint16_t)len, kind);
  if (len > 0U) cme_buf_push(out, payload, len);
}

static void cme_log_push(cme_buf_t *out, const uint8_t *payload, size_t len) {
  size_t off = 0U;
  bool first = true;
  for (;;) {
    size_t room = femu_fs_journal_room(out->len);
    if (room < FEMU_LEVELDB_HEADER_SIZE) {
      cme_buf_zero(out, room);
      room = FEMU_LEVELDB_BLOCK_SIZE;
    }
    size_t rem = len - off;
    size_t take = femu_fs_journal_payload(room, rem);
    bool last = (take == rem);
    uint8_t kind = femu_fs_journal_kind(first, last);
    cme_log_raw_rec(out, kind, take > 0U ? payload + off : NULL, take);
    off += take;
    first = false;
    if (last) break;
  }
}

static void cme_mk_overall(cme_buf_t *out, bool include_prefix, const uint8_t *rec_bytes, size_t rec_len) {
  if (include_prefix) {
    uint8_t prefix = 0x33U;
    cme_log_push(out, &prefix, 1U);
  }
  if (rec_len > 0U) cme_log_push(out, rec_bytes, rec_len);
}

static void cme_mk_overall_entry(cme_buf_t *rec, uint64_t kmode, const char *kind, uint64_t nmode, const char *ns,
                                 const char *meta_file, uint64_t docs, uint64_t bytes) {
  cme_buf_t okey = {0}, oentry = {0};
  if (kmode != UINT64_MAX) cme_pb_u64(&okey, 1U, kmode);
  if (kind != NULL) cme_pb_str(&okey, 2U, kind);
  if (nmode != UINT64_MAX) cme_pb_u64(&okey, 3U, nmode);
  if (ns != NULL) cme_pb_str(&okey, 4U, ns);
  cme_pb_delim(&oentry, 1U, okey.p, okey.len);
  if (meta_file != NULL) cme_pb_str(&oentry, 2U, meta_file);
  cme_pb_u64(&oentry, 3U, docs);
  cme_pb_u64(&oentry, 4U, bytes);
  cme_pb_delim(rec, 1U, oentry.p, oentry.len);
  cme_buf_free(&okey);
  cme_buf_free(&oentry);
}

static void cme_mk_entity_key(cme_buf_t *out, const char *proj, const char *db, const char *col, const char *str_id,
                              bool use_num_id, int64_t num_id) {
  cme_buf_t path = {0}, key = {0};
  if (col != NULL) {
    cme_pb_tag(&path, 1U, 3U);
    cme_pb_str(&path, 2U, col);
    if (use_num_id) cme_pb_u64(&path, 3U, (uint64_t)num_id);
    else if (str_id != NULL) cme_pb_str(&path, 4U, str_id);
    cme_pb_tag(&path, 1U, 4U);
  }
  if (proj != NULL) cme_pb_str(&key, 13U, proj);
  if (path.len > 0U) cme_pb_delim(&key, 14U, path.p, path.len);
  if (db != NULL) cme_pb_str(&key, 23U, db);
  cme_pb_delim(out, 13U, key.p, key.len);
  cme_buf_free(&path);
  cme_buf_free(&key);
}

static void cme_mk_prop_raw(cme_buf_t *ent, uint32_t ent_field, uint64_t meaning, const char *name, bool multiple,
                            const uint8_t *pv, size_t pv_len, bool has_pv) {
  cme_buf_t prop = {0};
  if (meaning != 0ULL) cme_pb_u64(&prop, 1U, meaning);
  if (name != NULL) cme_pb_str(&prop, 3U, name);
  cme_pb_u64(&prop, 4U, multiple ? 1ULL : 0ULL);
  if (has_pv) cme_pb_delim(&prop, 5U, pv, pv_len);
  cme_pb_delim(ent, ent_field, prop.p, prop.len);
  cme_buf_free(&prop);
}

static void cme_mkdir_p(const char *path) {
  char tmp[PATH_MAX];
  size_t n = strlen(path);
  CHECK(n > 0U && n < sizeof(tmp));
  memcpy(tmp, path, n + 1U);
  for (char *p = tmp + 1U; *p != '\0'; p++) {
    if (*p == '/') {
      *p = '\0';
      CHECK(mkdir(tmp, 0700) == 0 || errno == EEXIST);
      *p = '/';
    }
  }
  CHECK(mkdir(tmp, 0700) == 0 || errno == EEXIST);
}

static void cme_write_file(const char *root, femu_slice_t rel_name, femu_slice_t data) {
  char full[PATH_MAX];
  int wn = snprintf(full, sizeof(full), "%s/%.*s", root, (int)rel_name.len, (const char *)rel_name.ptr);
  CHECK(wn > 0 && (size_t)wn < sizeof(full));
  char *slash = strrchr(full, '/');
  if (slash != NULL && slash != full) {
    *slash = '\0';
    cme_mkdir_p(full);
    *slash = '/';
  }
  FILE *fp = fopen(full, "wb");
  CHECK(fp != NULL);
  if (data.len > 0U) CHECK(fwrite(data.ptr, 1U, data.len, fp) == data.len);
  CHECK(fclose(fp) == 0);
}

static femu_slice_t cme_read_file(const char *root, femu_slice_t rel_name, femu_arena_t *arena) {
  char full[PATH_MAX];
  int wn = snprintf(full, sizeof(full), "%s/%.*s", root, (int)rel_name.len, (const char *)rel_name.ptr);
  CHECK(wn > 0 && (size_t)wn < sizeof(full));
  FILE *fp = fopen(full, "rb");
  CHECK(fp != NULL);
  CHECK(fseek(fp, 0, SEEK_END) == 0);
  long sz = ftell(fp);
  CHECK(sz >= 0);
  CHECK(fseek(fp, 0, SEEK_SET) == 0);
  size_t len = (size_t)sz;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, len > 0U ? len : 1U);
  CHECK(buf != NULL);
  if (len > 0U) CHECK(fread(buf, 1U, len, fp) == len);
  CHECK(fclose(fp) == 0);
  return femu_slice_from_bytes(buf, len);
}

static void cme_rmrf(const char *path) {
  struct stat st;
  if (lstat(path, &st) != 0) return;
  if (S_ISDIR(st.st_mode)) {
    DIR *d = opendir(path);
    if (d != NULL) {
      struct dirent *de;
      while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int wn = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (wn > 0 && (size_t)wn < sizeof(child)) cme_rmrf(child);
      }
      closedir(d);
    }
    (void)rmdir(path);
  } else {
    (void)unlink(path);
  }
}

typedef struct {
  femu_cow_btree_t tree;
  femu_services_t svc;
  femu_arena_t arena;
  femu_i128_t now;
} cme_ctx_t;

static void cme_open(cme_ctx_t *c) {
  femu_btree_init(&c->tree);
  CHECK(femu_services_init(&c->svc, &c->tree));
  femu_profile_set(&c->svc.profile, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&c->svc.profile, false);
  CHECK(femu_arena_init(&c->arena, 262144U));
  c->now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
}

static void cme_close(cme_ctx_t *c) {
  femu_arena_destroy(&c->arena);
  femu_services_destroy(&c->svc);
  femu_btree_destroy(&c->tree);
}

static uint16_t cme_admin(cme_ctx_t *c, const char *path, const char *body, femu_slice_t *out) {
  uint16_t status = 0U;
  bool mutated = false;
  *out = femu_slice_from_bytes(NULL, 0U);
  bool matched = femu_fs_admin_http1(&c->svc, femu_slice_from_cstr("POST"), femu_slice_from_cstr(path),
                                     femu_slice_from_cstr(""), femu_slice_from_cstr(body),
                                     femu_slice_from_cstr("Bearer owner"), c->now, &c->arena, &status, out, &mutated);
  CHECK(matched);
  return status;
}

static void cme_seed_docs(cme_ctx_t *c, const char *proj, const char *db, const femu_fs_managed_doc_t *docs,
                          size_t count) {
  femu_slice_t *src_projs = (femu_slice_t *)femu_arena_alloc(&c->arena, count * sizeof(femu_slice_t));
  femu_slice_t *src_dbs = (femu_slice_t *)femu_arena_alloc(&c->arena, count * sizeof(femu_slice_t));
  femu_slice_t *rel_paths = (femu_slice_t *)femu_arena_alloc(&c->arena, count * sizeof(femu_slice_t));
  femu_value_t *fmaps = (femu_value_t *)femu_arena_alloc(&c->arena, count * sizeof(femu_value_t));
  CHECK(src_projs != NULL && src_dbs != NULL && rel_paths != NULL && fmaps != NULL);
  for (size_t i = 0U; i < count; i++) {
    src_projs[i] = docs[i].project;
    src_dbs[i] = docs[i].database;
    rel_paths[i] = docs[i].rel_path;
    fmaps[i] = docs[i].fields_map;
  }
  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  femu_i128_t commit_ns = c->now;
  femu_slice_t err_msg = {0};
  femu_svc_err_t err =
      femu_fs_managed_stage_import(&c->svc, femu_slice_from_cstr(proj), femu_slice_from_cstr(db), src_projs, src_dbs,
                                   rel_paths, fmaps, count, c->now, &c->arena, &staged, &commit_ns, &err_msg);
  CHECK(err == FEMU_SVC_OK);
  femu_fs_managed_commit_delete(&c->svc, femu_slice_from_cstr(proj), femu_slice_from_cstr(db), &staged, commit_ns);
  c->now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1LL, 0U);
}

typedef struct {
  femu_arena_t *arena;
  size_t prefix_len;
  femu_slice_t *keys;
  femu_slice_t *vals;
  size_t count;
  size_t cap;
} cme_kv_list_t;

static bool cme_collect_kv(femu_slice_t k, femu_slice_t v, void *ctx) {
  cme_kv_list_t *l = (cme_kv_list_t *)ctx;
  if (k.len <= l->prefix_len) return true;
  if (l->count == l->cap) {
    size_t ncap = l->cap == 0U ? 16U : l->cap * 2U;
    femu_slice_t *nk = (femu_slice_t *)femu_arena_alloc(l->arena, ncap * sizeof(*nk));
    femu_slice_t *nv = (femu_slice_t *)femu_arena_alloc(l->arena, ncap * sizeof(*nv));
    CHECK(nk != NULL && nv != NULL);
    if (l->count > 0U) {
      memcpy(nk, l->keys, l->count * sizeof(*nk));
      memcpy(nv, l->vals, l->count * sizeof(*nv));
    }
    l->keys = nk;
    l->vals = nv;
    l->cap = ncap;
  }
  l->keys[l->count] = k;
  l->vals[l->count] = v;
  l->count++;
  return true;
}

static size_t cme_list_db_docs(cme_ctx_t *c, const char *proj, const char *db, cme_kv_list_t *out) {
  char lo[256], hi[256];
  int n = snprintf(lo, sizeof(lo), "projects/%s/databases/%s/documents/", proj, db);
  CHECK(n > 0 && (size_t)n < sizeof(lo));
  memcpy(hi, lo, (size_t)n);
  hi[n - 1] = (char)((unsigned char)lo[n - 1] + 1U);
  memset(out, 0, sizeof(*out));
  out->arena = &c->arena;
  out->prefix_len = (size_t)n;
  femu_range_bound_t blo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, (size_t)n)};
  femu_range_bound_t bhi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, (size_t)n)};
  (void)femu_btree_range_scan(c->svc.firestore_store, blo, bhi, false, 0U, SIZE_MAX, cme_collect_kv, out);
  return out->count;
}

static const femu_value_t *cme_map_get(const femu_value_t *map, const char *key) {
  CHECK(map != NULL && map->kind == FEMU_VAL_MAP);
  femu_slice_t ks = femu_slice_from_cstr(key);
  for (size_t i = 0U; i < map->u.map_val.count; i++) {
    if (femu_slice_eq(map->u.map_val.entries[i].key, ks)) return map->u.map_val.entries[i].value;
  }
  return NULL;
}

static bool cme_find_doc(const femu_fs_managed_doc_t *docs, size_t count, const char *rel_path,
                         const femu_fs_managed_doc_t **out) {
  femu_slice_t target = femu_slice_from_cstr(rel_path);
  for (size_t i = 0U; i < count; i++) {
    if (femu_slice_eq(docs[i].rel_path, target)) {
      *out = &docs[i];
      return true;
    }
  }
  return false;
}

static femu_slice_t cme_dup_cstr(femu_arena_t *arena, const char *s) {
  size_t n = strlen(s);
  uint8_t *p = (uint8_t *)femu_arena_alloc(arena, n > 0U ? n : 1U);
  CHECK(p != NULL);
  if (n > 0U) memcpy(p, s, n);
  return femu_slice_from_bytes(p, n);
}

static bool cme_slice_contains(femu_slice_t hay, const char *needle) {
  size_t nlen = strlen(needle);
  if (nlen == 0U) return true;
  if (hay.len < nlen) return false;
  for (size_t i = 0U; i + nlen <= hay.len; i++) {
    if (memcmp(hay.ptr + i, needle, nlen) == 0) return true;
  }
  return false;
}

/* --- Suite 1: PAL kernels and LevelDB block framing/splitting --- */

static FEMU_TEST_NOINLINE void test_cov_managed_export_pal_and_framing(void) {
  /* CRC masking matches LevelDB formula. */
  CHECK(femu_leveldb_mask_crc(0U) == FEMU_LEVELDB_MASK_DELTA);
  uint32_t sample_crc = 0x12345678U;
  CHECK(femu_leveldb_mask_crc(sample_crc) ==
        (((sample_crc >> 15U) | (sample_crc << 17U)) + FEMU_LEVELDB_MASK_DELTA));

  /* collectionIds limit kernel. */
  CHECK(femu_fs_managed_collection_limit_ok(0U));
  CHECK(femu_fs_managed_collection_limit_ok(1U));
  CHECK(femu_fs_managed_collection_limit_ok(FEMU_FS_MANAGED_MAX_COLLECTION_FILTERS));
  CHECK(!femu_fs_managed_collection_limit_ok(FEMU_FS_MANAGED_MAX_COLLECTION_FILTERS + 1U));

  /* GCS URI parser kernel. */
  size_t bo = 0U, bl = 0U, po = 0U, pl = 0U;
  const char *u1 = "gs://my-bucket";
  CHECK(femu_fs_managed_parse_gcs((const uint8_t *)u1, strlen(u1), &bo, &bl, &po, &pl));
  CHECK(bo == 5U && bl == 9U && po == 0U && pl == 0U);
  const char *u2 = "gs://my-bucket/exp/run///";
  CHECK(femu_fs_managed_parse_gcs((const uint8_t *)u2, strlen(u2), &bo, &bl, &po, &pl));
  CHECK(bo == 5U && bl == 9U && po == 15U && pl == 7U);
  CHECK(memcmp(u2 + po, "exp/run", pl) == 0);
  const char *u3 = "gs://my-bucket/";
  CHECK(femu_fs_managed_parse_gcs((const uint8_t *)u3, strlen(u3), &bo, &bl, &po, &pl));
  CHECK(bo == 5U && bl == 9U && pl == 0U);
  const char *bad_uris[] = {"", "gs://", "gs:///p", "http://bucket/p", "GS://bucket", "gs:/a"};
  for (size_t i = 0U; i < sizeof(bad_uris) / sizeof(bad_uris[0]); i++) {
    CHECK(!femu_fs_managed_parse_gcs((const uint8_t *)bad_uris[i], strlen(bad_uris[i]), &bo, &bl, &po, &pl));
  }

  /* Output file name locality kernel. */
  const char *good_names[] = {"output-0", "a", "..foo", "foo..", "part_1.bin"};
  for (size_t i = 0U; i < sizeof(good_names) / sizeof(good_names[0]); i++) {
    CHECK(femu_fs_managed_output_name_local((const uint8_t *)good_names[i], strlen(good_names[i])));
  }
  const char *bad_names[] = {"", ".", "..", "a/b", "a\\b", "a\nb", "a\x7f"};
  for (size_t i = 0U; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
    CHECK(!femu_fs_managed_output_name_local((const uint8_t *)bad_names[i], strlen(bad_names[i])));
  }

  /* Large record splitting across multiple 32 KiB LevelDB blocks. */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  const size_t big_len = 70000U;
  uint8_t *big_str = (uint8_t *)femu_arena_alloc(&arena, big_len);
  CHECK(big_str != NULL);
  for (size_t i = 0U; i < big_len; i++) big_str[i] = (uint8_t)('A' + (i % 26U));

  /* Also construct a doc that leaves a < 7 byte trailer before a 32 KiB boundary when followed by big doc. */
  const size_t pad_len = 32700U;
  uint8_t *pad_str = (uint8_t *)femu_arena_alloc(&arena, pad_len);
  CHECK(pad_str != NULL);
  memset(pad_str, 'Z', pad_len);

  femu_value_t v_big = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_bytes(big_str, big_len)};
  femu_value_t v_pad = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_bytes(pad_str, pad_len)};
  femu_value_t v_tiny = {.kind = FEMU_VAL_INT64, .u.int64_val = 42};
  femu_map_entry_t e_pad[] = {{femu_slice_from_cstr("blob"), &v_pad}};
  femu_map_entry_t e_big[] = {{femu_slice_from_cstr("blob"), &v_big}};
  femu_map_entry_t e_tiny[] = {{femu_slice_from_cstr("n"), &v_tiny}};
  femu_fs_managed_doc_t docs[] = {
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("items/pad"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {e_pad, 1U}}},
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("items/big"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {e_big, 1U}}},
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("items/tiny"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {e_tiny, 1U}}},
  };

  /* Verify framed_partition_bytes=false vs true in overall metadata. */
  femu_fs_managed_file_t *files_raw = NULL, *files_framed = NULL;
  size_t fc_raw = 0U, fc_framed = 0U;
  uint64_t dc_raw = 0ULL, bc_raw = 0ULL, dc_framed = 0ULL, bc_framed = 0ULL;
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("split"), femu_slice_from_cstr("(default)"), NULL, 0U, NULL,
                                      0U, 100ULL, 200ULL, docs, 3U, false, &arena, &files_raw, &fc_raw, &dc_raw,
                                      &bc_raw));
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("split"), femu_slice_from_cstr("(default)"), NULL, 0U, NULL,
                                      0U, 100ULL, 200ULL, docs, 3U, true, &arena, &files_framed, &fc_framed, &dc_framed,
                                      &bc_framed));
  CHECK(fc_raw == 3U && dc_raw == 3ULL && fc_framed == 3U && dc_framed == 3ULL);
  CHECK(files_raw[2].bytes.len > 2U * FEMU_LEVELDB_BLOCK_SIZE);

  femu_fs_overall_entry_t *ov_raw = NULL, *ov_framed = NULL;
  size_t ovc_raw = 0U, ovc_framed = 0U;
  const char *err = NULL;
  CHECK(femu_fs_managed_read_overall(files_raw[0].bytes, &arena, &ov_raw, &ovc_raw, &err) == FEMU_FS_IMP_OK);
  CHECK(femu_fs_managed_read_overall(files_framed[0].bytes, &arena, &ov_framed, &ovc_framed, &err) == FEMU_FS_IMP_OK);
  CHECK(ovc_raw == 1U && ovc_framed == 1U);
  CHECK(ov_raw[0].documents == 3ULL && ov_raw[0].bytes == bc_raw);
  CHECK(ov_framed[0].documents == 3ULL && ov_framed[0].bytes == files_framed[2].bytes.len);
  CHECK(ov_framed[0].bytes > ov_raw[0].bytes);

  femu_fs_managed_doc_t *decoded = NULL;
  size_t dec_count = 0U;
  uint64_t dec_bytes = 0ULL;
  CHECK(femu_fs_managed_read_output(files_raw[2].bytes, 100U, &arena, &decoded, &dec_count, &dec_bytes, &err) ==
        FEMU_FS_IMP_OK);
  CHECK(dec_count == 3U && dec_bytes == bc_raw);
  const femu_value_t *got_big = cme_map_get(&decoded[1].fields_map, "blob");
  CHECK(got_big != NULL && got_big->kind == FEMU_VAL_STRING && got_big->u.slice_val.len == big_len);
  CHECK(memcmp(got_big->u.slice_val.ptr, big_str, big_len) == 0);
  const femu_value_t *got_tiny = cme_map_get(&decoded[2].fields_map, "n");
  CHECK(got_tiny != NULL && got_tiny->kind == FEMU_VAL_INT64 && got_tiny->u.int64_val == 42);

  /* Check exact trailer zero-padding (< 7 bytes left in block) by building a valid entity filling up to block - 4. */
  cme_buf_t trailer_log = {0}, filler_ent = {0}, filler_pv = {0};
  cme_mk_entity_key(&filler_ent, "p1", NULL, "c", "fill", false, 0);
  size_t need_room = FEMU_LEVELDB_BLOCK_SIZE - FEMU_LEVELDB_HEADER_SIZE - 4U;
  /* Compute exact string length so filler_ent hits `need_room` bytes. */
  size_t base_ent_len = filler_ent.len;
  size_t slen = need_room - base_ent_len - 20U;
  while (slen < need_room) {
    cme_buf_free(&filler_ent);
    cme_buf_free(&filler_pv);
    cme_mk_entity_key(&filler_ent, "p1", NULL, "c", "fill", false, 0);
    uint8_t *fill = (uint8_t *)femu_arena_alloc(&arena, slen);
    CHECK(fill != NULL);
    memset(fill, 'x', slen);
    cme_pb_delim(&filler_pv, 3U, fill, slen);
    cme_mk_prop_raw(&filler_ent, 15U, 0ULL, "p", false, filler_pv.p, filler_pv.len, true);
    if (filler_ent.len == need_room) break;
    slen += (need_room - filler_ent.len);
  }
  CHECK(filler_ent.len == need_room);
  cme_log_push(&trailer_log, filler_ent.p, filler_ent.len);
  CHECK(trailer_log.len == FEMU_LEVELDB_BLOCK_SIZE - 4U);
  cme_buf_t ent = {0};
  cme_mk_entity_key(&ent, "p1", NULL, "c", "d1", false, 0);
  cme_log_push(&trailer_log, ent.p, ent.len);
  CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(trailer_log.p, trailer_log.len), 10U, &arena, &decoded,
                                    &dec_count, &dec_bytes, &err) == FEMU_FS_IMP_OK);
  CHECK(dec_count == 2U && femu_slice_eq(decoded[0].rel_path, femu_slice_from_cstr("c/fill")) &&
        femu_slice_eq(decoded[1].rel_path, femu_slice_from_cstr("c/d1")));
  cme_buf_free(&filler_pv);
  cme_buf_free(&filler_ent);
  cme_buf_free(&ent);
  cme_buf_free(&trailer_log);
  femu_arena_destroy(&arena);
}

/* --- Suite 2: Rich Firestore value types round-trip (disk temp dir + fresh femu_services_t) --- */

static FEMU_TEST_NOINLINE void test_cov_managed_export_types_roundtrip(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));

  /* Construct every supported Firestore value type. */
  femu_value_t v_null = {.kind = FEMU_VAL_NULL};
  femu_value_t v_true = {.kind = FEMU_VAL_BOOL, .u.bool_val = true};
  femu_value_t v_false = {.kind = FEMU_VAL_BOOL, .u.bool_val = false};
  femu_value_t v_i0 = {.kind = FEMU_VAL_INT64, .u.int64_val = 0};
  femu_value_t v_ipos = {.kind = FEMU_VAL_INT64, .u.int64_val = INT64_MAX};
  femu_value_t v_ineg = {.kind = FEMU_VAL_INT64, .u.int64_val = INT64_MIN};
  femu_value_t v_dbl = {.kind = FEMU_VAL_DOUBLE, .u.double_val = -3.141592653589793};
  femu_value_t v_str_empty = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("")};
  femu_value_t v_str_utf8 = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("hello-\xE3\x81\x82-\xF0\x9F\x9A\x80")};
  static const uint8_t raw_bytes[] = {0x00U, 0x01U, 0x7fU, 0x80U, 0xfeU, 0xffU};
  femu_value_t v_bytes = {.kind = FEMU_VAL_BYTES, .u.slice_val = femu_slice_from_bytes(raw_bytes, sizeof(raw_bytes))};
  femu_value_t v_bytes_empty = {.kind = FEMU_VAL_BYTES, .u.slice_val = femu_slice_from_bytes(NULL, 0U)};
  femu_value_t v_ts_pos = {.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = {1700000000LL, 123456000U}};
  femu_value_t v_ts_neg = {.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = {-100LL, 250000000U}};
  femu_value_t v_ts_zero = {.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = {0LL, 0U}};
  femu_value_t v_geo = {.kind = FEMU_VAL_GEOPOINT, .u.geopoint_val = {35.6762, 139.6503}};
  femu_value_t v_geo_edge = {.kind = FEMU_VAL_GEOPOINT, .u.geopoint_val = {-90.0, 180.0}};
  femu_value_t v_ref_def = {
      .kind = FEMU_VAL_REFERENCE,
      .u.slice_val = femu_slice_from_cstr("projects/proj-a/databases/(default)/documents/users/alice/posts/p1")};
  femu_value_t v_ref_named = {
      .kind = FEMU_VAL_REFERENCE,
      .u.slice_val = femu_slice_from_cstr("projects/proj-b/databases/analytics/documents/events/e1")};
  femu_value_t v_arr_empty = {.kind = FEMU_VAL_ARRAY, .u.array_val = {NULL, 0U}};
  femu_value_t inner_map_item = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("inside")};
  femu_map_entry_t inner_entries[] = {{femu_slice_from_cstr("k"), &inner_map_item}};
  femu_value_t v_inner_map = {.kind = FEMU_VAL_MAP, .u.map_val = {inner_entries, 1U}};
  femu_value_t arr_items[] = {v_i0, v_ipos, v_dbl, v_str_utf8, v_bytes, v_ts_pos, v_geo, v_ref_def, v_inner_map, v_null};
  femu_value_t v_arr = {.kind = FEMU_VAL_ARRAY, .u.array_val = {arr_items, sizeof(arr_items) / sizeof(arr_items[0])}};

  femu_value_t v_empty_map = {.kind = FEMU_VAL_MAP, .u.map_val = {NULL, 0U}};
  femu_value_t nested_z = {.kind = FEMU_VAL_BOOL, .u.bool_val = true};
  femu_value_t nested_a = {.kind = FEMU_VAL_INT64, .u.int64_val = 99};
  femu_map_entry_t nested_entries[] = {
      {femu_slice_from_cstr("z_key"), &nested_z},
      {femu_slice_from_cstr("a_key"), &nested_a},
      {femu_slice_from_cstr("deep"), &v_inner_map},
  };
  femu_value_t v_nested_map = {.kind = FEMU_VAL_MAP, .u.map_val = {nested_entries, 3U}};

  double vec_dims[] = {1.0, -2.5, 3.25};
  femu_value_t v_vec = {.kind = FEMU_VAL_VECTOR, .u.vector_val = {vec_dims, 3U}};
  femu_value_t v_vec_empty = {.kind = FEMU_VAL_VECTOR, .u.vector_val = {NULL, 0U}};

  /* Intentionally unsorted keys to verify decoder sorts them. */
  femu_map_entry_t doc1_entries[] = {
      {femu_slice_from_cstr("z_vec"), &v_vec},
      {femu_slice_from_cstr("vec_empty"), &v_vec_empty},
      {femu_slice_from_cstr("ts_zero"), &v_ts_zero},
      {femu_slice_from_cstr("ts_pos"), &v_ts_pos},
      {femu_slice_from_cstr("ts_neg"), &v_ts_neg},
      {femu_slice_from_cstr("str_utf8"), &v_str_utf8},
      {femu_slice_from_cstr("str_empty"), &v_str_empty},
      {femu_slice_from_cstr("ref_named"), &v_ref_named},
      {femu_slice_from_cstr("ref_def"), &v_ref_def},
      {femu_slice_from_cstr("null_v"), &v_null},
      {femu_slice_from_cstr("nested_map"), &v_nested_map},
      {femu_slice_from_cstr("int_pos"), &v_ipos},
      {femu_slice_from_cstr("int_neg"), &v_ineg},
      {femu_slice_from_cstr("int_zero"), &v_i0},
      {femu_slice_from_cstr("geo_edge"), &v_geo_edge},
      {femu_slice_from_cstr("geo"), &v_geo},
      {femu_slice_from_cstr("empty_map"), &v_empty_map},
      {femu_slice_from_cstr("dbl"), &v_dbl},
      {femu_slice_from_cstr("bytes_empty"), &v_bytes_empty},
      {femu_slice_from_cstr("bytes"), &v_bytes},
      {femu_slice_from_cstr("bool_t"), &v_true},
      {femu_slice_from_cstr("bool_f"), &v_false},
      {femu_slice_from_cstr("arr_empty"), &v_arr_empty},
      {femu_slice_from_cstr("arr"), &v_arr},
  };
  femu_value_t doc1_map = {
      .kind = FEMU_VAL_MAP,
      .u.map_val = {doc1_entries, sizeof(doc1_entries) / sizeof(doc1_entries[0])}};

  femu_value_t sub_body = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("sub-comment")};
  femu_map_entry_t doc2_entries[] = {{femu_slice_from_cstr("body"), &sub_body}};
  femu_value_t doc2_map = {.kind = FEMU_VAL_MAP, .u.map_val = {doc2_entries, 1U}};

  femu_fs_managed_doc_t docs[] = {
      {femu_slice_from_cstr("proj-a"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("rich/d1"), doc1_map},
      {femu_slice_from_cstr("proj-a"), femu_slice_from_cstr("(default)"),
       femu_slice_from_cstr("rich/d1/comments/c1"), doc2_map},
  };

  /* Encode export with collection_ids so schema observer walks every value kind. */
  femu_slice_t cols[] = {femu_slice_from_cstr("rich"), femu_slice_from_cstr("comments")};
  femu_fs_managed_file_t *files = NULL;
  size_t file_count = 0U;
  uint64_t exp_docs = 0ULL, exp_bytes = 0ULL;
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("typesrun"), femu_slice_from_cstr("(default)"), cols, 2U,
                                      NULL, 0U, 10ULL, 20ULL, docs, 2U, false, &arena, &files, &file_count, &exp_docs,
                                      &exp_bytes));
  CHECK(file_count == 5U && exp_docs == 2ULL && exp_bytes > 0ULL);

  /* Also encode an ALL_KINDS export and persist it into a temporary directory via mkdtemp. */
  femu_fs_managed_file_t *all_files = NULL;
  size_t all_fc = 0U;
  uint64_t all_dc = 0ULL, all_bc = 0ULL;
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("allrun"), femu_slice_from_cstr("(default)"), NULL, 0U, NULL,
                                      0U, 10ULL, 20ULL, docs, 2U, false, &arena, &all_files, &all_fc, &all_dc,
                                      &all_bc));
  CHECK(all_fc == 3U && all_dc == 2ULL);

  char tmpl[] = "/tmp/femu_me_XXXXXX";
  char *tmpdir = mkdtemp(tmpl);
  CHECK(tmpdir != NULL);
  for (size_t i = 0U; i < all_fc; i++) cme_write_file(tmpdir, all_files[i].name, all_files[i].bytes);

  /* Read metadata and output back from disk. */
  femu_slice_t ov_bytes = cme_read_file(tmpdir, all_files[0].name, &arena);
  femu_fs_overall_entry_t *entries = NULL;
  size_t entry_count = 0U;
  const char *err = NULL;
  CHECK(femu_fs_managed_read_overall(ov_bytes, &arena, &entries, &entry_count, &err) == FEMU_FS_IMP_OK);
  CHECK(entry_count == 1U && entries[0].kind == FEMU_FS_PART_ALL_KINDS && entries[0].documents == 2ULL);
  femu_slice_t pm_bytes = cme_read_file(tmpdir, entries[0].metadata_file, &arena);
  femu_slice_t *out_names = NULL;
  size_t out_name_count = 0U;
  CHECK(femu_fs_managed_read_partition_outputs(pm_bytes, &arena, &out_names, &out_name_count, &err) == FEMU_FS_IMP_OK);
  CHECK(out_name_count == 1U && femu_slice_eq(out_names[0], femu_slice_from_cstr("output-0")));
  femu_slice_t out_bytes = cme_read_file(tmpdir, femu_slice_from_cstr("all_namespaces/all_kinds/output-0"), &arena);
  cme_rmrf(tmpdir);

  femu_fs_managed_doc_t *imp_docs = NULL;
  size_t imp_count = 0U;
  uint64_t imp_bytes = 0ULL;
  CHECK(femu_fs_managed_read_output(out_bytes, 100U, &arena, &imp_docs, &imp_count, &imp_bytes, &err) ==
        FEMU_FS_IMP_OK);
  CHECK(imp_count == 2U && imp_bytes == all_bc);

  /* Import decoded documents into a fresh femu_services_t and verify every field round-trips. */
  cme_ctx_t dst;
  cme_open(&dst);
  cme_seed_docs(&dst, "proj-a", "(default)", imp_docs, imp_count);
  cme_kv_list_t kvs;
  CHECK(cme_list_db_docs(&dst, "proj-a", "(default)", &kvs) == 2U);

  femu_value_t d1 = {0}, d2 = {0};
  for (size_t i = 0U; i < kvs.count; i++) {
    femu_slice_t rel = femu_slice_from_bytes(kvs.keys[i].ptr + kvs.prefix_len, kvs.keys[i].len - kvs.prefix_len);
    if (femu_slice_eq(rel, femu_slice_from_cstr("rich/d1"))) {
      CHECK(femu_fs_managed_decode_doc(kvs.keys[i], kvs.vals[i], &dst.arena, &d1));
    } else if (femu_slice_eq(rel, femu_slice_from_cstr("rich/d1/comments/c1"))) {
      CHECK(femu_fs_managed_decode_doc(kvs.keys[i], kvs.vals[i], &dst.arena, &d2));
    }
  }
  CHECK(d1.kind == FEMU_VAL_MAP && d2.kind == FEMU_VAL_MAP);

  /* Check decoded doc map directly (sorted keys). */
  const femu_fs_managed_doc_t *r1 = NULL;
  CHECK(cme_find_doc(imp_docs, imp_count, "rich/d1", &r1));
  CHECK(femu_slice_eq(r1->project, femu_slice_from_cstr("proj-a")));
  CHECK(femu_slice_eq(r1->database, femu_slice_from_cstr("(default)")));
  for (size_t i = 1U; i < r1->fields_map.u.map_val.count; i++) {
    CHECK(femu_slice_cmp(r1->fields_map.u.map_val.entries[i - 1U].key, r1->fields_map.u.map_val.entries[i].key) < 0);
  }
  CHECK(cme_map_get(&r1->fields_map, "null_v")->kind == FEMU_VAL_NULL);
  CHECK(cme_map_get(&r1->fields_map, "bool_t")->u.bool_val == true);
  CHECK(cme_map_get(&r1->fields_map, "bool_f")->u.bool_val == false);
  CHECK(cme_map_get(&r1->fields_map, "int_zero")->u.int64_val == 0);
  CHECK(cme_map_get(&r1->fields_map, "int_pos")->u.int64_val == INT64_MAX);
  CHECK(cme_map_get(&r1->fields_map, "int_neg")->u.int64_val == INT64_MIN);
  CHECK(cme_map_get(&r1->fields_map, "dbl")->u.double_val == -3.141592653589793);
  CHECK(cme_map_get(&r1->fields_map, "str_empty")->u.slice_val.len == 0U);
  CHECK(femu_slice_eq(cme_map_get(&r1->fields_map, "str_utf8")->u.slice_val, v_str_utf8.u.slice_val));
  CHECK(femu_slice_eq(cme_map_get(&r1->fields_map, "bytes")->u.slice_val, v_bytes.u.slice_val));
  CHECK(cme_map_get(&r1->fields_map, "bytes_empty")->u.slice_val.len == 0U);
  const femu_value_t *got_tsp = cme_map_get(&r1->fields_map, "ts_pos");
  CHECK(got_tsp->kind == FEMU_VAL_TIMESTAMP && got_tsp->u.timestamp_val.seconds == 1700000000LL &&
        got_tsp->u.timestamp_val.nanos == 123456000U);
  const femu_value_t *got_tsn = cme_map_get(&r1->fields_map, "ts_neg");
  CHECK(got_tsn->kind == FEMU_VAL_TIMESTAMP && got_tsn->u.timestamp_val.seconds == -100LL &&
        got_tsn->u.timestamp_val.nanos == 250000000U);
  const femu_value_t *got_tsz = cme_map_get(&r1->fields_map, "ts_zero");
  CHECK(got_tsz->kind == FEMU_VAL_TIMESTAMP && got_tsz->u.timestamp_val.seconds == 0LL &&
        got_tsz->u.timestamp_val.nanos == 0U);
  const femu_value_t *got_geo = cme_map_get(&r1->fields_map, "geo");
  CHECK(got_geo->kind == FEMU_VAL_GEOPOINT && got_geo->u.geopoint_val.latitude == 35.6762 &&
        got_geo->u.geopoint_val.longitude == 139.6503);
  const femu_value_t *got_geoe = cme_map_get(&r1->fields_map, "geo_edge");
  CHECK(got_geoe->kind == FEMU_VAL_GEOPOINT && got_geoe->u.geopoint_val.latitude == -90.0 &&
        got_geoe->u.geopoint_val.longitude == 180.0);
  CHECK(femu_slice_eq(cme_map_get(&r1->fields_map, "ref_def")->u.slice_val, v_ref_def.u.slice_val));
  CHECK(femu_slice_eq(cme_map_get(&r1->fields_map, "ref_named")->u.slice_val, v_ref_named.u.slice_val));
  CHECK(cme_map_get(&r1->fields_map, "arr_empty")->kind == FEMU_VAL_ARRAY &&
        cme_map_get(&r1->fields_map, "arr_empty")->u.array_val.count == 0U);
  const femu_value_t *got_arr = cme_map_get(&r1->fields_map, "arr");
  CHECK(got_arr->kind == FEMU_VAL_ARRAY && got_arr->u.array_val.count == 10U);
  CHECK(got_arr->u.array_val.items[8].kind == FEMU_VAL_MAP);
  const femu_value_t *got_nm = cme_map_get(&r1->fields_map, "nested_map");
  CHECK(got_nm->kind == FEMU_VAL_MAP && got_nm->u.map_val.count == 3U);
  CHECK(cme_map_get(&r1->fields_map, "empty_map")->kind == FEMU_VAL_MAP &&
        cme_map_get(&r1->fields_map, "empty_map")->u.map_val.count == 0U);
  const femu_value_t *got_vec = cme_map_get(&r1->fields_map, "z_vec");
  CHECK(got_vec->kind == FEMU_VAL_VECTOR && got_vec->u.vector_val.count == 3U &&
        got_vec->u.vector_val.dims[0] == 1.0 && got_vec->u.vector_val.dims[1] == -2.5 &&
        got_vec->u.vector_val.dims[2] == 3.25);
  /* Empty 0-D vector encodes as an empty nested entity, so it currently decodes as an empty map. */
  CHECK(cme_map_get(&r1->fields_map, "vec_empty")->kind == FEMU_VAL_MAP &&
        cme_map_get(&r1->fields_map, "vec_empty")->u.map_val.count == 0U);

  /* Check stored doc in fresh femu_services_t matches key values and subcollection. */
  CHECK(cme_map_get(&d1, "str_utf8") != NULL &&
        femu_slice_eq(cme_map_get(&d1, "str_utf8")->u.slice_val, v_str_utf8.u.slice_val));
  CHECK(cme_map_get(&d1, "z_vec")->kind == FEMU_VAL_VECTOR && cme_map_get(&d1, "z_vec")->u.vector_val.count == 3U);
  CHECK(femu_slice_eq(cme_map_get(&d2, "body")->u.slice_val, femu_slice_from_cstr("sub-comment")));

  cme_close(&dst);
  femu_arena_destroy(&arena);
}

/* --- Suite 3: collection_ids filtering, empty DB export/import, overwrite/merge, admin errors --- */

static FEMU_TEST_NOINLINE void test_cov_managed_export_filters_and_merge(void) {
  cme_ctx_t src, dst;
  cme_open(&src);
  cme_open(&dst);
  femu_slice_t rb;

  /* 1. Empty database export and import via Admin REST. */
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments",
                  "{\"outputUriPrefix\":\"gs://p1.appspot.com/empty_exp\"}", &rb) == 200U);
  CHECK(cme_slice_contains(rb, "PROCESSING"));
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):importDocuments",
                  "{\"inputUriPrefix\":\"gs://p1.appspot.com/empty_exp\"}", &rb) == 200U);
  cme_kv_list_t kvs;
  CHECK(cme_list_db_docs(&src, "p1", "(default)", &kvs) == 0U);

  /* 2. Seed source DB with multiple collections and a subcollection. */
  femu_value_t vu1 = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("alice-v1")};
  femu_value_t vo1 = {.kind = FEMU_VAL_INT64, .u.int64_val = 10};
  femu_value_t vs1 = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("note-1")};
  femu_map_entry_t eu1[] = {{femu_slice_from_cstr("name"), &vu1}};
  femu_map_entry_t eo1[] = {{femu_slice_from_cstr("total"), &vo1}};
  femu_map_entry_t es1[] = {{femu_slice_from_cstr("text"), &vs1}};
  femu_fs_managed_doc_t seed_docs[] = {
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("users/u1"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {eu1, 1U}}},
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("orders/o1"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {eo1, 1U}}},
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("users/u1/notes/n1"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {es1, 1U}}},
  };
  cme_seed_docs(&src, "p1", "(default)", seed_docs, 3U);

  /* Export filtered collectionIds with duplicate "users" and an empty collection "ghost". */
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments",
                  "{\"outputUriPrefix\":\"gs://p1.appspot.com/col_exp\","
                  "\"collectionIds\":[\"users\",\"orders\",\"users\",\"ghost\"]}",
                  &rb) == 200U);

  /* Copy exported storage objects from src to dst via storage managed get/put_batch. */
  const char *obj_paths[] = {
      "col_exp/col_exp.overall_export_metadata",
      "col_exp/all_namespaces/kind_users/all_namespaces_kind_users.export_metadata",
      "col_exp/all_namespaces/kind_users/output-0",
      "col_exp/all_namespaces/kind_orders/all_namespaces_kind_orders.export_metadata",
      "col_exp/all_namespaces/kind_orders/output-1",
      "col_exp/all_namespaces/kind_ghost/all_namespaces_kind_ghost.export_metadata",
      "col_exp/all_namespaces/kind_ghost/output-2",
  };
  femu_slice_t names[7], bodies[7];
  for (size_t i = 0U; i < 7U; i++) {
    names[i] = femu_slice_from_cstr(obj_paths[i]);
    bool found = false;
    CHECK(femu_storage_managed_get(&src.svc, femu_slice_from_cstr("p1"), femu_slice_from_cstr("p1.appspot.com"),
                                   names[i], 0U, &src.arena, &bodies[i], &found, NULL));
    CHECK(found);
  }
  CHECK(femu_storage_managed_put_batch(&dst.svc, femu_slice_from_cstr("p1"), femu_slice_from_cstr("p1.appspot.com"),
                                       names, bodies, 7U, dst.now, &dst.arena));

  /* Verify duplicate collectionIds were deduplicated in overall metadata (3 partitions, not 4). */
  femu_fs_overall_entry_t *ov = NULL;
  size_t ovc = 0U;
  const char *err = NULL;
  CHECK(femu_fs_managed_read_overall(bodies[0], &src.arena, &ov, &ovc, &err) == FEMU_FS_IMP_OK);
  CHECK(ovc == 3U);
  CHECK(femu_slice_eq(ov[0].value, femu_slice_from_cstr("users")) && ov[0].documents == 1ULL);
  CHECK(femu_slice_eq(ov[1].value, femu_slice_from_cstr("orders")) && ov[1].documents == 1ULL);
  CHECK(femu_slice_eq(ov[2].value, femu_slice_from_cstr("ghost")) && ov[2].documents == 0ULL);

  /* Seed dst with an unrelated doc (should survive) and an existing users/u1 (should be overwritten). */
  femu_value_t v_old = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("old-name")};
  femu_value_t v_extra = {.kind = FEMU_VAL_BOOL, .u.bool_val = true};
  femu_value_t v_keep = {.kind = FEMU_VAL_INT64, .u.int64_val = 777};
  femu_map_entry_t e_old_u[] = {{femu_slice_from_cstr("name"), &v_old}, {femu_slice_from_cstr("extra"), &v_extra}};
  femu_map_entry_t e_keep[] = {{femu_slice_from_cstr("keep"), &v_keep}};
  femu_fs_managed_doc_t dst_seed[] = {
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("users/u1"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {e_old_u, 2U}}},
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("unrelated/k1"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {e_keep, 1U}}},
  };
  cme_seed_docs(&dst, "p1", "(default)", dst_seed, 2U);

  /* Import only "users" into dst: orders/o1 must NOT be imported, unrelated/k1 stays, users/u1 overwritten. */
  CHECK(cme_admin(&dst, "/v1/projects/p1/databases/(default):importDocuments",
                  "{\"inputUriPrefix\":\"gs://p1.appspot.com/col_exp\",\"collectionIds\":[\"users\"]}", &rb) == 200U);
  CHECK(cme_list_db_docs(&dst, "p1", "(default)", &kvs) == 2U);
  bool saw_u1 = false, saw_k1 = false;
  for (size_t i = 0U; i < kvs.count; i++) {
    femu_slice_t rel = femu_slice_from_bytes(kvs.keys[i].ptr + kvs.prefix_len, kvs.keys[i].len - kvs.prefix_len);
    femu_value_t fmap = {0};
    CHECK(femu_fs_managed_decode_doc(kvs.keys[i], kvs.vals[i], &dst.arena, &fmap));
    if (femu_slice_eq(rel, femu_slice_from_cstr("users/u1"))) {
      saw_u1 = true;
      CHECK(femu_slice_eq(cme_map_get(&fmap, "name")->u.slice_val, femu_slice_from_cstr("alice-v1")));
      CHECK(cme_map_get(&fmap, "extra") == NULL);
    } else if (femu_slice_eq(rel, femu_slice_from_cstr("unrelated/k1"))) {
      saw_k1 = true;
      CHECK(cme_map_get(&fmap, "keep")->u.int64_val == 777);
    }
  }
  CHECK(saw_u1 && saw_k1);

  /* An export in another project's default bucket reads as absent, whichever of the two names the bucket has. */
  static const char *const k_buckets[] = {"p1.appspot.com", "p1.firebasestorage.app"};
  for (size_t i = 0U; i < 2U; i++) {
    char body[128];
    snprintf(body, sizeof(body), "{\"outputUriPrefix\":\"gs://%s/owned\",\"collectionIds\":[\"users\"]}", k_buckets[i]);
    CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments", body, &rb) == 200U);
    CHECK(cme_admin(&src, "/v1/projects/p2/databases/(default):exportDocuments", body, &rb) == 404U);
    snprintf(body, sizeof(body), "{\"inputUriPrefix\":\"gs://%s/owned\"}", k_buckets[i]);
    CHECK(cme_admin(&src, "/v1/projects/p2/databases/(default):importDocuments", body, &rb) == 404U);
    CHECK(cme_slice_contains(rb, "file does not exist"));
    CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):importDocuments", body, &rb) == 200U);
  }

  /* Requesting unavailable collection on import returns 400. */
  CHECK(cme_admin(&dst, "/v1/projects/p1/databases/(default):importDocuments",
                  "{\"inputUriPrefix\":\"gs://p1.appspot.com/col_exp\",\"collectionIds\":[\"missing_col\"]}",
                  &rb) == 400U);
  CHECK(cme_slice_contains(rb, "not available"));

  /* Admin validation error paths. */
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments", "{}", &rb) == 400U);
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments",
                  "{\"outputUriPrefix\":\"http://bad/p\"}", &rb) == 400U);
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments",
                  "{\"outputUriPrefix\":\"gs://no-such-bucket/p\"}", &rb) == 404U);
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments",
                  "{\"outputUriPrefix\":\"gs://p1.appspot.com/bad\",\"collectionIds\":\"nope\"}", &rb) == 400U);
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments",
                  "{\"outputUriPrefix\":\"gs://p1.appspot.com/bad\",\"collectionIds\":[123]}", &rb) == 400U);
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):importDocuments", "{}", &rb) == 400U);
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):importDocuments",
                  "{\"inputUriPrefix\":\"gs://p1.appspot.com/does_not_exist\"}", &rb) == 404U);

  /* > 100 collectionIds refused on both export and import. */
  cme_buf_t over_cols = {0};
  const char *hdr_exp = "{\"outputUriPrefix\":\"gs://p1.appspot.com/x\",\"collectionIds\":[";
  cme_buf_push(&over_cols, hdr_exp, strlen(hdr_exp));
  for (int i = 0; i < 101; i++) {
    char elem[16];
    int en = snprintf(elem, sizeof(elem), "%s\"c%d\"", i ? "," : "", i);
    cme_buf_push(&over_cols, elem, (size_t)en);
  }
  cme_buf_push(&over_cols, "]}\0", 3U);
  CHECK(cme_admin(&src, "/v1/projects/p1/databases/(default):exportDocuments", (const char *)over_cols.p, &rb) == 400U);
  cme_buf_free(&over_cols);

  cme_close(&dst);
  cme_close(&src);
}

/* --- Suite 4: Multiple databases/projects/namespaces, legacy prefixes, numeric IDs, large batch --- */

static FEMU_TEST_NOINLINE void test_cov_managed_export_dbs_projects_namespaces(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 524288U));

  /* Multi-DB export for named database "analytics". */
  femu_value_t v_cnt = {.kind = FEMU_VAL_INT64, .u.int64_val = 5};
  femu_map_entry_t e_cnt[] = {{femu_slice_from_cstr("count"), &v_cnt}};
  femu_fs_managed_doc_t db_docs[] = {
      {femu_slice_from_cstr("proj-x"), femu_slice_from_cstr("analytics"), femu_slice_from_cstr("metrics/m1"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {e_cnt, 1U}}},
  };
  femu_fs_managed_file_t *files = NULL;
  size_t fc = 0U;
  uint64_t dc = 0ULL, bc = 0ULL;
  const char *err = NULL;
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("named"), femu_slice_from_cstr("analytics"), NULL, 0U, NULL,
                                      0U, 1ULL, 2ULL, db_docs, 1U, false, &arena, &files, &fc, &dc, &bc));
  CHECK(fc == 3U && dc == 1ULL);
  femu_fs_managed_doc_t *dec = NULL;
  size_t dec_n = 0U;
  uint64_t dec_b = 0ULL;
  CHECK(femu_fs_managed_read_output(files[2].bytes, 10U, &arena, &dec, &dec_n, &dec_b, &err) == FEMU_FS_IMP_OK);
  CHECK(dec_n == 1U);
  CHECK(femu_slice_eq(dec[0].project, femu_slice_from_cstr("proj-x")));
  CHECK(femu_slice_eq(dec[0].database, femu_slice_from_cstr("analytics")));
  CHECK(femu_slice_eq(dec[0].rel_path, femu_slice_from_cstr("metrics/m1")));

  /* Namespace filtering: non-empty namespaces (deduplicated) emit namespace_* partitions with 0 docs. */
  femu_slice_t nss[] = {femu_slice_from_cstr("tenant-a"), femu_slice_from_cstr("tenant-a"),
                        femu_slice_from_cstr("tenant-b")};
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("nsexp"), femu_slice_from_cstr("(default)"), NULL, 0U, nss,
                                      3U, 1ULL, 2ULL, db_docs, 1U, false, &arena, &files, &fc, &dc, &bc));
  CHECK(fc == 5U && dc == 0ULL);
  femu_fs_overall_entry_t *ov = NULL;
  size_t ovc = 0U;
  CHECK(femu_fs_managed_read_overall(files[0].bytes, &arena, &ov, &ovc, &err) == FEMU_FS_IMP_OK);
  CHECK(ovc == 2U);
  CHECK(ov[0].kind == FEMU_FS_PART_NAMESPACE && femu_slice_eq(ov[0].value, femu_slice_from_cstr("tenant-a")));
  CHECK(ov[1].kind == FEMU_FS_PART_NAMESPACE && femu_slice_eq(ov[1].value, femu_slice_from_cstr("tenant-b")));

  /* Blank namespace "" requests ALL_KINDS even when collection_ids are provided. */
  femu_slice_t blank_ns[] = {femu_slice_from_cstr("")};
  femu_slice_t cols[] = {femu_slice_from_cstr("other")};
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("blankns"), femu_slice_from_cstr("(default)"), cols, 1U,
                                      blank_ns, 1U, 1ULL, 2ULL, db_docs, 1U, false, &arena, &files, &fc, &dc, &bc));
  CHECK(fc == 3U && dc == 1ULL);
  CHECK(femu_fs_managed_read_overall(files[0].bytes, &arena, &ov, &ovc, &err) == FEMU_FS_IMP_OK);
  CHECK(ovc == 1U && ov[0].kind == FEMU_FS_PART_ALL_KINDS && ov[0].documents == 1ULL);

  /* Legacy App Engine project prefixes (dev~, s~, e~) and numeric IDs in keys and references (incl. db field 20). */
  const char *prefixes[] = {"dev~palpha", "s~pbeta", "e~pgamma"};
  for (size_t pi = 0U; pi < 3U; pi++) {
    cme_buf_t ent = {0}, pv = {0}, refg = {0}, pe = {0}, log = {0};
    cme_mk_entity_key(&ent, prefixes[pi], "customdb", "items", NULL, true, (int64_t)(100 + pi));
    cme_pb_str(&refg, 13U, prefixes[pi]);
    cme_pb_str(&pe, 15U, "targets");
    cme_pb_u64(&pe, 16U, 9876ULL);
    cme_pb_tag(&refg, 14U, 3U);
    cme_buf_push(&refg, pe.p, pe.len);
    cme_pb_tag(&refg, 14U, 4U);
    cme_pb_str(&refg, 20U, "refdb20");
    cme_pb_tag(&pv, 12U, 3U);
    cme_buf_push(&pv, refg.p, refg.len);
    cme_pb_tag(&pv, 12U, 4U);
    cme_mk_prop_raw(&ent, 15U, 0ULL, "lnk", false, pv.p, pv.len, true);
    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &dec, &dec_n, &dec_b, &err) ==
          FEMU_FS_IMP_OK);
    CHECK(dec_n == 1U);
    const char *stripped = strchr(prefixes[pi], '~') + 1;
    CHECK(femu_slice_eq(dec[0].project, femu_slice_from_cstr(stripped)));
    CHECK(femu_slice_eq(dec[0].database, femu_slice_from_cstr("customdb")));
    char want_path[64], want_ref[128];
    snprintf(want_path, sizeof(want_path), "items/%zu", 100U + pi);
    snprintf(want_ref, sizeof(want_ref), "projects/%s/databases/refdb20/documents/targets/9876", stripped);
    CHECK(femu_slice_eq(dec[0].rel_path, femu_slice_from_cstr(want_path)));
    CHECK(femu_slice_eq(cme_map_get(&dec[0].fields_map, "lnk")->u.slice_val, femu_slice_from_cstr(want_ref)));
    cme_buf_free(&ent);
    cme_buf_free(&pv);
    cme_buf_free(&refg);
    cme_buf_free(&pe);
    cme_buf_free(&log);
  }

  /* Large multi-record batch across 32 KiB LevelDB blocks (60 docs x ~1 KiB each > 60 KiB). */
  const size_t batch_n = 60U;
  femu_fs_managed_doc_t *batch =
      (femu_fs_managed_doc_t *)femu_arena_alloc(&arena, batch_n * sizeof(femu_fs_managed_doc_t));
  CHECK(batch != NULL);
  uint8_t payload[1024];
  memset(payload, 'M', sizeof(payload));
  for (size_t i = 0U; i < batch_n; i++) {
    char pbuf[64];
    snprintf(pbuf, sizeof(pbuf), "batch_%zu/doc_%zu", i % 3U, i);
    femu_value_t *vp = (femu_value_t *)femu_arena_alloc(&arena, sizeof(*vp));
    femu_value_t *vi = (femu_value_t *)femu_arena_alloc(&arena, sizeof(*vi));
    femu_map_entry_t *es = (femu_map_entry_t *)femu_arena_alloc(&arena, 2U * sizeof(*es));
    CHECK(vp != NULL && vi != NULL && es != NULL);
    vp->kind = FEMU_VAL_STRING;
    vp->u.slice_val = femu_slice_from_bytes(payload, sizeof(payload));
    vi->kind = FEMU_VAL_INT64;
    vi->u.int64_val = (int64_t)i;
    es[0].key = femu_slice_from_cstr("idx");
    es[0].value = vi;
    es[1].key = femu_slice_from_cstr("data");
    es[1].value = vp;
    batch[i].project = femu_slice_from_cstr("proj-batch");
    batch[i].database = femu_slice_from_cstr("(default)");
    batch[i].rel_path = cme_dup_cstr(&arena, pbuf);
    batch[i].fields_map.kind = FEMU_VAL_MAP;
    batch[i].fields_map.u.map_val.entries = es;
    batch[i].fields_map.u.map_val.count = 2U;
  }
  femu_slice_t bcols[] = {femu_slice_from_cstr("batch_0"), femu_slice_from_cstr("batch_1"),
                          femu_slice_from_cstr("batch_2")};
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("bigbatch"), femu_slice_from_cstr("(default)"), bcols, 3U,
                                      NULL, 0U, 10ULL, 20ULL, batch, batch_n, false, &arena, &files, &fc, &dc, &bc));
  CHECK(fc == 7U && dc == batch_n);
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("bigall"), femu_slice_from_cstr("(default)"), NULL, 0U, NULL,
                                      0U, 10ULL, 20ULL, batch, batch_n, false, &arena, &files, &fc, &dc, &bc));
  CHECK(fc == 3U && dc == batch_n && files[2].bytes.len > FEMU_LEVELDB_BLOCK_SIZE);
  CHECK(femu_fs_managed_read_output(files[2].bytes, batch_n, &arena, &dec, &dec_n, &dec_b, &err) == FEMU_FS_IMP_OK);
  CHECK(dec_n == batch_n && dec_b == bc);
  CHECK(cme_map_get(&dec[batch_n - 1U].fields_map, "idx")->u.int64_val == (int64_t)(batch_n - 1U));
  /* max_docs = batch_n - 1 must return FEMU_FS_IMP_LIMIT. */
  CHECK(femu_fs_managed_read_output(files[2].bytes, batch_n - 1U, &arena, &dec, &dec_n, &dec_b, &err) ==
        FEMU_FS_IMP_LIMIT);

  femu_arena_destroy(&arena);
}

/* --- Suite 5: Corrupt inputs (LevelDB framing, overall/partition metadata, EntityProto) --- */

static FEMU_TEST_NOINLINE void test_cov_managed_export_corrupt_inputs(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 262144U));
  femu_fs_overall_entry_t *ov = NULL;
  femu_slice_t *names = NULL;
  femu_fs_managed_doc_t *docs = NULL;
  size_t count = 0U;
  uint64_t bytes = 0ULL;
  const char *err = NULL;

  /* 1. LevelDB log framing errors. */
  {
    /* Truncated header (< 7 bytes when block_rem >= 7). */
    const uint8_t trunc_hdr[] = {1U, 2U, 3U};
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(trunc_hdr, sizeof(trunc_hdr)), 10U, &arena, &docs, &count,
                                      &bytes, &err) == FEMU_FS_IMP_MALFORMED);

    /* Non-zero zero-header block padding. */
    cme_buf_t b = {0};
    cme_buf_zero(&b, 10U);
    b.p[9] = 0x55U;
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(b.p, b.len), 10U, &arena, &docs, &count, &bytes, &err) ==
          FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&b);

    /* Valid zero-header padding skipping rest of block 0 into valid record at block 1. */
    cme_buf_t zp = {0}, ent = {0};
    cme_buf_zero(&zp, FEMU_LEVELDB_BLOCK_SIZE);
    cme_mk_entity_key(&ent, "p", NULL, "c", "afterpad", false, 0);
    cme_log_push(&zp, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(zp.p, zp.len), 10U, &arena, &docs, &count, &bytes, &err) ==
          FEMU_FS_IMP_OK);
    CHECK(count == 1U && femu_slice_eq(docs[0].rel_path, femu_slice_from_cstr("c/afterpad")));
    cme_buf_free(&ent);
    cme_buf_free(&zp);

    /* Unknown record type (5) and truncated payload. */
    cme_buf_t unk = {0}, trp = {0}, crcbad = {0};
    cme_log_raw_rec(&unk, 5U, "x", 1U);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(unk.p, unk.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_pb_raw_hdr(&trp, 0x11111111U, 100U, 1U);
    cme_buf_push(&trp, "abc", 3U);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(trp.p, trp.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_log_raw_rec(&crcbad, 1U, "hello", 5U);
    crcbad.p[0] ^= 0xFFU;
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(crcbad.p, crcbad.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&unk);
    cme_buf_free(&trp);
    cme_buf_free(&crcbad);

    /* Fragment order errors: MIDDLE without FIRST, LAST without FIRST, FIRST then FULL, dangling FIRST. */
    cme_buf_t fm = {0}, fl = {0}, ff = {0}, fd = {0};
    cme_log_raw_rec(&fm, 3U, "m", 1U);
    cme_log_raw_rec(&fl, 4U, "l", 1U);
    cme_log_raw_rec(&ff, 2U, "a", 1U);
    cme_log_raw_rec(&ff, 1U, "b", 1U);
    cme_log_raw_rec(&fd, 2U, "d", 1U);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(fm.p, fm.len), 10U, &arena, &docs, &count, &bytes, &err) ==
          FEMU_FS_IMP_MALFORMED);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(fl.p, fl.len), 10U, &arena, &docs, &count, &bytes, &err) ==
          FEMU_FS_IMP_MALFORMED);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(ff.p, ff.len), 10U, &arena, &docs, &count, &bytes, &err) ==
          FEMU_FS_IMP_MALFORMED);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(fd.p, fd.len), 10U, &arena, &docs, &count, &bytes, &err) ==
          FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&fm);
    cme_buf_free(&fl);
    cme_buf_free(&ff);
    cme_buf_free(&fd);
  }

  /* 2. Overall metadata errors and unknown-field skipping. */
  {
    /* Empty overall metadata. */
    CHECK(femu_fs_managed_read_overall(femu_slice_from_bytes(NULL, 0U), &arena, &ov, &count, &err) ==
          FEMU_FS_IMP_MALFORMED);
    /* Bad prefix byte (0x34). */
    cme_buf_t bp = {0};
    uint8_t bad_pref = 0x34U;
    cme_log_push(&bp, &bad_pref, 1U);
    CHECK(femu_fs_managed_read_overall(femu_slice_from_bytes(bp.p, bp.len), &arena, &ov, &count, &err) ==
          FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&bp);

    /* Invalid paths: empty, leading '/', '..', '../a', 'a/..', 'a/../b', duplicate metadata_file. */
    const char *bad_paths[] = {"", "/abs", "..", "../a", "a/..", "a/../b"};
    for (size_t i = 0U; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
      cme_buf_t rec = {0}, log = {0};
      cme_mk_overall_entry(&rec, 2ULL, NULL, 3ULL, NULL, bad_paths[i], 0ULL, 0ULL);
      cme_mk_overall(&log, true, rec.p, rec.len);
      CHECK(femu_fs_managed_read_overall(femu_slice_from_bytes(log.p, log.len), &arena, &ov, &count, &err) ==
            FEMU_FS_IMP_MALFORMED);
      cme_buf_free(&rec);
      cme_buf_free(&log);
    }

    cme_buf_t dup_rec = {0}, dup_log = {0};
    cme_mk_overall_entry(&dup_rec, 2ULL, NULL, 3ULL, NULL, "dir/m", 0ULL, 0ULL);
    cme_mk_overall_entry(&dup_rec, 2ULL, NULL, 3ULL, NULL, "dir/m", 1ULL, 2ULL);
    cme_mk_overall(&dup_log, true, dup_rec.p, dup_rec.len);
    CHECK(femu_fs_managed_read_overall(femu_slice_from_bytes(dup_log.p, dup_log.len), &arena, &ov, &count, &err) ==
          FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&dup_rec);
    cme_buf_free(&dup_log);

    /* Unknown fields across wire types 0, 1, 2, 3/4, 5 are skipped cleanly. */
    cme_buf_t skip_rec = {0}, skip_log = {0};
    cme_pb_u64(&skip_rec, 9U, 123ULL);
    cme_pb_f64(&skip_rec, 10U, 1.5);
    cme_pb_str(&skip_rec, 11U, "skipme");
    cme_pb_tag(&skip_rec, 12U, 3U);
    cme_pb_u64(&skip_rec, 1U, 7ULL);
    cme_pb_tag(&skip_rec, 12U, 4U);
    cme_pb_tag(&skip_rec, 13U, 5U);
    uint8_t f32[4] = {1U, 2U, 3U, 4U};
    cme_buf_push(&skip_rec, f32, 4U);
    cme_mk_overall_entry(&skip_rec, 1ULL, "users", 3ULL, NULL, "all_namespaces/kind_users/m", 5ULL, 50ULL);
    cme_mk_overall(&skip_log, true, skip_rec.p, skip_rec.len);
    CHECK(femu_fs_managed_read_overall(femu_slice_from_bytes(skip_log.p, skip_log.len), &arena, &ov, &count, &err) ==
          FEMU_FS_IMP_OK);
    CHECK(count == 1U && ov[0].kind == FEMU_FS_PART_KIND && femu_slice_eq(ov[0].value, femu_slice_from_cstr("users")));
    cme_buf_free(&skip_rec);
    cme_buf_free(&skip_log);

    /* Reserved wire type 6, field 0, truncated varint, unclosed unknown group, wrong end group. */
    const uint8_t bad_pb[][4] = {{0x06U, 0x00U, 0x00U, 0x00U}, {0x00U, 0x00U, 0x00U, 0x00U}, {0x80U, 0x80U, 0x80U, 0x80U},
                                 {0x1BU, 0x08U, 0x01U, 0x00U}, {0x1BU, 0x24U, 0x00U, 0x00U}};
    const size_t bad_pb_len[] = {1U, 1U, 4U, 3U, 2U};
    for (size_t i = 0U; i < 5U; i++) {
      cme_buf_t log = {0};
      cme_mk_overall(&log, true, bad_pb[i], bad_pb_len[i]);
      CHECK(femu_fs_managed_read_overall(femu_slice_from_bytes(log.p, log.len), &arena, &ov, &count, &err) ==
            FEMU_FS_IMP_MALFORMED);
      cme_buf_free(&log);
    }
  }

  /* 3. Partition metadata errors. */
  {
    /* Empty partition metadata (no output files). */
    CHECK(femu_fs_managed_read_partition_outputs(femu_slice_from_bytes(NULL, 0U), &arena, &names, &count, &err) ==
          FEMU_FS_IMP_MALFORMED);

    /* Invalid output file names. */
    const char *bad_out[] = {"", ".", "..", "sub/out", "sub\\out", "bad\x01name", "bad\x7fname"};
    for (size_t i = 0U; i < sizeof(bad_out) / sizeof(bad_out[0]); i++) {
      cme_buf_t pm = {0}, body = {0};
      cme_pb_str(&body, 2U, bad_out[i]);
      cme_pb_delim(&pm, 2U, body.p, body.len);
      CHECK(femu_fs_managed_read_partition_outputs(femu_slice_from_bytes(pm.p, pm.len), &arena, &names, &count, &err) ==
            FEMU_FS_IMP_MALFORMED);
      cme_buf_free(&body);
      cme_buf_free(&pm);
    }

    /* Truncated length-delimited field and unknown field with invalid wire type. */
    const uint8_t trunc_pm[] = {0x12U, 0x20U, 0x01U};
    CHECK(femu_fs_managed_read_partition_outputs(femu_slice_from_bytes(trunc_pm, sizeof(trunc_pm)), &arena, &names,
                                                 &count, &err) == FEMU_FS_IMP_MALFORMED);
    const uint8_t bad_inner[] = {0x12U, 0x02U, 0x0EU, 0x00U};
    CHECK(femu_fs_managed_read_partition_outputs(femu_slice_from_bytes(bad_inner, sizeof(bad_inner)), &arena, &names,
                                                 &count, &err) == FEMU_FS_IMP_MALFORMED);
  }

  /* 4. EntityProto document corruption and edge cases. */
  {
    /* Empty entity record (missing document path). */
    cme_buf_t log = {0};
    cme_log_push(&log, NULL, 0U);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&log);

    /* Invalid UTF-8 property name. */
    cme_buf_t ent = {0}, prop = {0}, pv = {0};
    cme_mk_entity_key(&ent, "p", NULL, "c", "d1", false, 0);
    cme_pb_delim(&prop, 3U, "\xff\xfe", 2U);
    cme_pb_delim(&ent, 15U, prop.p, prop.len);
    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&ent);
    cme_buf_free(&prop);
    cme_buf_free(&log);

    /* Invalid UTF-8 string value. */
    cme_mk_entity_key(&ent, "p", NULL, "c", "d1", false, 0);
    cme_pb_delim(&pv, 3U, "\x80\x80", 2U);
    cme_mk_prop_raw(&ent, 15U, 0ULL, "s", false, pv.p, pv.len, true);
    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&ent);
    cme_buf_free(&pv);
    cme_buf_free(&log);

    /* Out-of-range geopoints (lat > 90, lng < -180, NaN) and unclosed geopoint group. */
    const double bad_lats[] = {91.0, -91.0, 0.0, NAN};
    const double bad_lngs[] = {0.0, 0.0, -181.0, 0.0};
    for (size_t i = 0U; i < 4U; i++) {
      cme_mk_entity_key(&ent, "p", NULL, "c", "d1", false, 0);
      cme_pb_tag(&pv, 5U, 3U);
      cme_pb_f64(&pv, 6U, bad_lats[i]);
      cme_pb_f64(&pv, 7U, bad_lngs[i]);
      cme_pb_tag(&pv, 5U, 4U);
      cme_mk_prop_raw(&ent, 15U, 9ULL, "g", false, pv.p, pv.len, true);
      cme_log_push(&log, ent.p, ent.len);
      CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                        &err) == FEMU_FS_IMP_MALFORMED);
      cme_buf_free(&ent);
      cme_buf_free(&pv);
      cme_buf_free(&log);
    }

    cme_mk_entity_key(&ent, "p", NULL, "c", "d1", false, 0);
    cme_pb_tag(&pv, 5U, 3U);
    cme_pb_f64(&pv, 6U, 10.0);
    cme_mk_prop_raw(&ent, 15U, 9ULL, "g", false, pv.p, pv.len, true);
    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&ent);
    cme_buf_free(&pv);
    cme_buf_free(&log);

    /* Incomplete reference (no path elements) and bad key segments ("a/b", empty). */
    cme_mk_entity_key(&ent, "p", NULL, "c", "d1", false, 0);
    cme_pb_tag(&pv, 12U, 3U);
    cme_pb_str(&pv, 13U, "p");
    cme_pb_tag(&pv, 12U, 4U);
    cme_mk_prop_raw(&ent, 15U, 0ULL, "r", false, pv.p, pv.len, true);
    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&ent);
    cme_buf_free(&pv);
    cme_buf_free(&log);

    cme_mk_entity_key(&ent, "p", NULL, "c", "a/b", false, 0);
    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&ent);
    cme_buf_free(&log);

    cme_mk_entity_key(&ent, "p", NULL, "c", "", false, 0);
    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&ent);
    cme_buf_free(&log);

    /* Nested entity deeper than 60 levels rejected cleanly. */
    cme_buf_t nested = {0};
    for (int d = 0; d < 62; d++) {
      cme_buf_t wrap = {0}, wpv = {0};
      cme_pb_delim(&wpv, 3U, nested.p, nested.len);
      cme_mk_prop_raw(&wrap, 15U, 19ULL, "n", false, wpv.p, wpv.len, true);
      cme_buf_free(&nested);
      cme_buf_free(&wpv);
      nested = wrap;
    }
    cme_mk_entity_key(&ent, "p", NULL, "c", "deep", false, 0);
    cme_buf_push(&ent, nested.p, nested.len);
    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_MALFORMED);
    cme_buf_free(&nested);
    cme_buf_free(&ent);
    cme_buf_free(&log);

    /* Duplicate scalar replacement, multiple/scalar mixing, unknown prop/pv fields, and legacy vector sentinel. */
    cme_mk_entity_key(&ent, "p", NULL, "c", "quirks", false, 0);
    cme_pb_u64(&pv, 1U, 1ULL);
    cme_mk_prop_raw(&ent, 15U, 0ULL, "dup", false, pv.p, pv.len, true);
    cme_buf_free(&pv);
    cme_pb_u64(&pv, 1U, 2ULL);
    cme_mk_prop_raw(&ent, 15U, 0ULL, "dup", false, pv.p, pv.len, true);
    cme_buf_free(&pv);
    cme_pb_u64(&pv, 1U, 10ULL);
    cme_mk_prop_raw(&ent, 15U, 0ULL, "mix", true, pv.p, pv.len, true);
    cme_mk_prop_raw(&ent, 15U, 0ULL, "mix", true, pv.p, pv.len, true);
    cme_buf_free(&pv);
    /* Legacy vector sentinel: __type__="__vector__", value=[1, 2.5]. */
    cme_buf_t lvec = {0}, lpv = {0};
    cme_pb_str(&lpv, 3U, "__vector__");
    cme_mk_prop_raw(&lvec, 15U, 0ULL, "__type__", false, lpv.p, lpv.len, true);
    cme_buf_free(&lpv);
    cme_pb_u64(&lpv, 1U, 1ULL);
    cme_mk_prop_raw(&lvec, 15U, 0ULL, "value", true, lpv.p, lpv.len, true);
    cme_buf_free(&lpv);
    cme_pb_f64(&lpv, 4U, 2.5);
    cme_mk_prop_raw(&lvec, 15U, 0ULL, "value", true, lpv.p, lpv.len, true);
    cme_buf_free(&lpv);
    cme_pb_delim(&pv, 3U, lvec.p, lvec.len);
    cme_mk_prop_raw(&ent, 15U, 19ULL, "lvec", false, pv.p, pv.len, true);
    cme_buf_free(&lvec);
    cme_buf_free(&pv);
    /* Non-numeric vector sentinel falls back to ordinary map. */
    cme_pb_str(&lpv, 3U, "not-a-number");
    cme_mk_prop_raw(&lvec, 15U, 0ULL, "__vector__", true, lpv.p, lpv.len, true);
    cme_buf_free(&lpv);
    cme_pb_delim(&pv, 3U, lvec.p, lvec.len);
    cme_mk_prop_raw(&ent, 15U, 19ULL, "badvec", false, pv.p, pv.len, true);
    cme_buf_free(&lvec);
    cme_buf_free(&pv);

    cme_log_push(&log, ent.p, ent.len);
    CHECK(femu_fs_managed_read_output(femu_slice_from_bytes(log.p, log.len), 10U, &arena, &docs, &count, &bytes,
                                      &err) == FEMU_FS_IMP_OK);
    CHECK(count == 1U);
    CHECK(cme_map_get(&docs[0].fields_map, "dup")->u.int64_val == 2);
    CHECK(cme_map_get(&docs[0].fields_map, "mix")->kind == FEMU_VAL_ARRAY &&
          cme_map_get(&docs[0].fields_map, "mix")->u.array_val.count == 2U);
    const femu_value_t *got_lvec = cme_map_get(&docs[0].fields_map, "lvec");
    CHECK(got_lvec->kind == FEMU_VAL_VECTOR && got_lvec->u.vector_val.count == 2U &&
          got_lvec->u.vector_val.dims[0] == 1.0 && got_lvec->u.vector_val.dims[1] == 2.5);
    CHECK(cme_map_get(&docs[0].fields_map, "badvec")->kind == FEMU_VAL_MAP);
    cme_buf_free(&ent);
    cme_buf_free(&log);
  }

  femu_arena_destroy(&arena);
}

/* --- Suite 6: Bounded-arena OOM, overflow guards, and deep nesting --- */

static FEMU_TEST_NOINLINE void test_cov_managed_export_oom_and_bounds(void) {
  femu_arena_t full;
  CHECK(femu_arena_init(&full, 262144U));

  /* Overflow guard on huge col_count / ns_count. */
  femu_fs_managed_file_t *files = NULL;
  size_t fc = 0U;
  uint64_t dc = 0ULL, bc = 0ULL;
  CHECK(!femu_fs_managed_encode_export(femu_slice_from_cstr("ovf"), femu_slice_from_cstr("(default)"), NULL,
                                       SIZE_MAX / sizeof(femu_slice_t) + 1U, NULL, 0U, 0ULL, 0ULL, NULL, 0U, false,
                                       &full, &files, &fc, &dc, &bc));
  CHECK(!femu_fs_managed_encode_export(femu_slice_from_cstr("ovf"), femu_slice_from_cstr("(default)"), NULL, 0U, NULL,
                                       SIZE_MAX / sizeof(femu_slice_t) + 1U, 0ULL, 0ULL, NULL, 0U, false, &full, &files,
                                       &fc, &dc, &bc));

  /* Encode a small valid multi-collection export to drive OOM sweeps on readers. */
  femu_value_t v1 = {.kind = FEMU_VAL_STRING, .u.slice_val = femu_slice_from_cstr("hello")};
  femu_map_entry_t e1[] = {{femu_slice_from_cstr("msg"), &v1}};
  femu_fs_managed_doc_t docs[] = {
      {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"), femu_slice_from_cstr("c1/d1"),
       {.kind = FEMU_VAL_MAP, .u.map_val = {e1, 1U}}},
  };
  femu_slice_t cols[] = {femu_slice_from_cstr("c1")};
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("oom"), femu_slice_from_cstr("(default)"), cols, 1U, NULL, 0U,
                                      1ULL, 2ULL, docs, 1U, false, &full, &files, &fc, &dc, &bc));
  CHECK(fc == 3U && dc == 1ULL);

  /* Tight bounded-arena OOM sweeps. */
  for (size_t cap = 16U; cap <= 256U; cap += 48U) {
    femu_arena_t tight;
    CHECK(femu_arena_init_bounded(&tight, cap, cap));
    femu_fs_managed_file_t *tf = NULL;
    size_t tfc = 0U;
    uint64_t tdc = 0ULL, tbc = 0ULL;
    CHECK(!femu_fs_managed_encode_export(femu_slice_from_cstr("oom"), femu_slice_from_cstr("(default)"), cols, 1U, NULL,
                                         0U, 1ULL, 2ULL, docs, 1U, false, &tight, &tf, &tfc, &tdc, &tbc));
    femu_arena_destroy(&tight);
  }

  const char *err = NULL;
  for (size_t cap = 8U; cap <= 64U; cap += 16U) {
    femu_arena_t tight;
    CHECK(femu_arena_init_bounded(&tight, cap, cap));
    femu_fs_overall_entry_t *ov = NULL;
    femu_slice_t *names = NULL;
    femu_fs_managed_doc_t *od = NULL;
    size_t n = 0U;
    uint64_t b = 0ULL;
    CHECK(femu_fs_managed_read_overall(files[0].bytes, &tight, &ov, &n, &err) == FEMU_FS_IMP_OOM);
    femu_arena_reset_state(&tight);
    CHECK(femu_fs_managed_read_partition_outputs(files[1].bytes, &tight, &names, &n, &err) == FEMU_FS_IMP_OOM);
    femu_arena_reset_state(&tight);
    CHECK(femu_fs_managed_read_output(files[2].bytes, 10U, &tight, &od, &n, &b, &err) == FEMU_FS_IMP_OOM);
    femu_arena_destroy(&tight);
  }

  /* Deeply nested map (> 64 levels) safely stops writing during both encode and schema walk. */
  femu_value_t deep_val = {.kind = FEMU_VAL_INT64, .u.int64_val = 7};
  for (int d = 0; d < 70; d++) {
    femu_value_t *child = (femu_value_t *)femu_arena_alloc(&full, sizeof(*child));
    femu_map_entry_t *me = (femu_map_entry_t *)femu_arena_alloc(&full, sizeof(*me));
    CHECK(child != NULL && me != NULL);
    *child = deep_val;
    me->key = femu_slice_from_cstr("x");
    me->value = child;
    deep_val.kind = FEMU_VAL_MAP;
    deep_val.u.map_val.entries = me;
    deep_val.u.map_val.count = 1U;
  }
  femu_fs_managed_doc_t deep_doc = {femu_slice_from_cstr("p1"), femu_slice_from_cstr("(default)"),
                                    femu_slice_from_cstr("c1/deep"), deep_val};
  CHECK(femu_fs_managed_encode_export(femu_slice_from_cstr("deep"), femu_slice_from_cstr("(default)"), cols, 1U, NULL,
                                      0U, 1ULL, 2ULL, &deep_doc, 1U, false, &full, &files, &fc, &dc, &bc));
  CHECK(fc == 3U && dc == 1ULL);

  femu_arena_destroy(&full);
}
