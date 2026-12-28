/* Bounds and round trips that must hold for a whole run: the HPACK dynamic table, the life of Storage uploads and Auth
   codes, and what a named session's reset, snapshot and restore cover.

   test/test_main.c includes this file after test_base_scale.inc and the strict Auth and Storage files, whose helpers it
   shares; each suite is listed in FEMU_TEST_SUITES_RC9_STABILITY and in test/suites/138-rc9-stability.suite. */

#include <dirent.h>

#include "femu_firestore_admin.h"
#include "femu_hub.h"

#define FEMU_TEST_SUITES_RC9_STABILITY(X)     \
  X(test_hpack_ring_matches_model)            \
  X(test_storage_uploads_expire)              \
  X(test_storage_uploads_follow_their_session) \
  X(test_session_snapshot_field_config)       \
  X(test_default_snapshot_admin_catalog)      \
  X(test_auth_codes_are_bounded)              \
  X(test_auth_enrollment_codes_are_bounded)   \
  X(test_storage_class_restores)              \
  X(test_storage_spill_directory)             \
  X(test_hub_export_warnings)

/* --- HPACK --- */

#define R9_HPACK_ENTRIES 128U

typedef struct {
  char name[40], value[80];
} r9_field_t;

/* The dynamic table as a plain list, newest first. */
typedef struct {
  r9_field_t rows[R9_HPACK_ENTRIES + 1U];
  size_t count, bytes, limit;
} r9_model_t;

static size_t r9_field_size(const r9_field_t *f) { return strlen(f->name) + strlen(f->value) + 32U; }

static void r9_model_evict(r9_model_t *m, size_t room) {
  while (m->count > 0U && (m->bytes + room > m->limit || m->count == R9_HPACK_ENTRIES + (room == 0U ? 1U : 0U))) {
    m->bytes -= r9_field_size(&m->rows[--m->count]);
  }
}

static void r9_model_insert(r9_model_t *m, const r9_field_t *f) {
  size_t size = r9_field_size(f);
  r9_model_evict(m, size);
  if (size > m->limit) return;
  memmove(&m->rows[1], &m->rows[0], m->count * sizeof(m->rows[0]));
  m->rows[0] = *f;
  m->count++;
  m->bytes += size;
}

typedef struct {
  r9_field_t got;
  size_t calls;
} r9_sink_t;

static bool r9_hpack_field(void *ctx, femu_slice_t name, femu_slice_t value) {
  r9_sink_t *sink = ctx;
  sink->calls++;
  snprintf(sink->got.name, sizeof(sink->got.name), "%.*s", (int)name.len, (const char *)name.ptr);
  snprintf(sink->got.value, sizeof(sink->got.value), "%.*s", (int)value.len, (const char *)value.ptr);
  return true;
}

static femu_wire_err_t r9_decode(const bs_text_t *block, femu_hpack_table_t *table, femu_arena_t *arena, r9_sink_t *sink) {
  bool rejected = false;
  memset(sink, 0, sizeof(*sink));
  return femu_hpack_decode_fields(femu_slice_from_bytes(block->bytes, block->len), table, arena, false, r9_hpack_field, sink, &rejected);
}

static uint32_t r9_random(uint32_t *state) {
  *state = *state * 1664525U + 1013904223U;
  return *state >> 8;
}

/* Every index answers what a table that shifts its rows would, over insertions, evictions and size updates that take
   the ring round many times, and an insertion writes one row and leaves the others where they are. */
static FEMU_TEST_NOINLINE void test_hpack_ring_matches_model(void) {
  femu_arena_t arena = bs_arena();
  femu_hpack_table_t *table = malloc(sizeof(*table)), *before = malloc(sizeof(*before));
  r9_model_t *model = calloc(1U, sizeof(*model));
  CHECK(table != NULL && before != NULL && model != NULL);
  femu_hpack_table_init(table, 4096U);
  model->limit = 4096U;
  uint8_t bytes[256];
  uint32_t seed = 9U;
  size_t most = 0U, evictions = 0U;
  for (unsigned step = 0U; step < 3000U; step++) {
    femu_arena_reset_state(&arena);
    bs_text_t block = {bytes, 0U, sizeof(bytes)};
    if (step % 500U == 499U) { /* a dynamic table size update opens the block */
      model->limit = step % 1000U == 499U ? 200U : 4096U;
      bs_hpack_int(&block, 0x20U, 5U, model->limit);
      r9_model_evict(model, 0U);
    }
    /* Small fields first, so that the table holds as many rows as its size allows, then mixed ones. */
    r9_field_t field;
    size_t pad = step < 600U ? 0U : r9_random(&seed) % 60U;
    snprintf(field.name, sizeof(field.name), "%c", 'a' + (int)(step % 26U));
    if (step >= 300U) snprintf(field.name, sizeof(field.name), "n%u", step);
    memset(field.value, 'v', pad);
    field.value[pad] = '\0';
    bs_hpack_int(&block, 0x40U, 6U, 0U);
    bs_hpack_int(&block, 0x00U, 7U, strlen(field.name));
    bs_put(&block, field.name);
    bs_hpack_int(&block, 0x00U, 7U, pad);
    bs_put(&block, field.value);
    memcpy(before, table, sizeof(*before));
    r9_sink_t sink;
    CHECK(r9_decode(&block, table, &arena, &sink) == FEMU_WIRE_OK && sink.calls == 1U);
    CHECK(strcmp(sink.got.name, field.name) == 0 && strcmp(sink.got.value, field.value) == 0);
    size_t held = model->count;
    r9_model_insert(model, &field);
    if (model->count <= held) evictions++;
    if (model->count > most) most = model->count;
    size_t written = 0U;
    for (size_t i = 0U; i < R9_HPACK_ENTRIES; i++) {
      written += memcmp(&before->entries[i], &table->entries[i], sizeof(table->entries[i])) != 0 ? 1U : 0U;
    }
    CHECK(written <= 1U);
    for (size_t i = 0U; i <= model->count; i++) {
      block.len = 0U;
      bs_hpack_int(&block, 0x80U, 7U, 62U + i);
      femu_wire_err_t err = r9_decode(&block, table, &arena, &sink);
      if (i == model->count) {
        CHECK(err == FEMU_WIRE_ERR_HPACK);
      } else {
        CHECK(err == FEMU_WIRE_OK && sink.calls == 1U);
        CHECK(strcmp(sink.got.name, model->rows[i].name) == 0 && strcmp(sink.got.value, model->rows[i].value) == 0);
      }
    }
  }
  CHECK(most > 100U && evictions > 1000U);
  free(model);
  free(before);
  free(table);
  femu_arena_destroy(&arena);
}

/* --- Storage uploads --- */

#define R9_WEEK 604800LL

/* A request to a storage port at `now`, with one optional header besides the owner's credential. */
static uint16_t r9_storage(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, const char *method, const char *target,
                           const char *header, const char *value, const char *body, char *location, size_t cap) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  const char *q = strchr(target, '?');
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_bytes((const uint8_t *)target, q != NULL ? (size_t)(q - target) : strlen(target));
  req.query_raw = femu_slice_from_cstr(q != NULL ? q + 1 : "");
  req.body = femu_slice_from_cstr(body);
  req.headers[req.header_count++] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr("127.0.0.1:9199")};
  req.headers[req.header_count++] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  if (header != NULL) req.headers[req.header_count++] = (femu_http_header_t){femu_slice_from_cstr(header), femu_slice_from_cstr(value)};
  uint16_t status = 0U;
  const char *reason = NULL, *type = NULL;
  femu_http_header_t out[S2_MAX_HEADERS];
  size_t count = 0U;
  femu_slice_t answer;
  CHECK(femu_test_storage_serve(svc, &req, femu_slice_from_cstr("p1"), now, arena, &status, &reason, &type, out,
                                S2_MAX_HEADERS, &count, &answer, true));
  if (location != NULL) {
    location[0] = '\0';
    for (size_t i = 0U; i < count; i++) {
      const char *url = strncasecmp((const char *)out[i].name.ptr, "location", 8U) == 0 && out[i].name.len == 8U
                            ? (const char *)memmem(out[i].value.ptr, out[i].value.len, "/upload/", 8U) : NULL;
      if (url != NULL) snprintf(location, cap, "%.*s", (int)(out[i].value.len - (size_t)(url - (const char *)out[i].value.ptr)), url);
    }
  }
  return status;
}

static femu_i128_t r9_at(int64_t seconds, uint32_t nanos) { return femu_i128_from_sec_nanos(S2_START + seconds, nanos); }

static uint16_t r9_start(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, const char *bucket, const char *name,
                         char *session, size_t cap) {
  char target[256];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/%s/o?uploadType=resumable&name=%s", bucket, name);
  return r9_storage(svc, arena, now, "POST", target, "Content-Type", "application/json", "{}", session, cap);
}

static uint16_t r9_finish(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, const char *session) {
  return r9_storage(svc, arena, now, "PUT", session, "Content-Range", "bytes 0-3/4", "abcd", NULL, 0U);
}

static FEMU_TEST_NOINLINE void test_storage_uploads_expire(void) {
  for (int strict = 0; strict < 2; strict++) {
    s2_env_t s;
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    femu_services_t *svc = &s.e.svc;
    femu_arena_t *arena = &s.e.arena;
    char kept[512], late[512], done[512], newer[512], last[512];
    CHECK(r9_start(svc, arena, r9_at(0, 0U), SS_BUCKET, "kept", kept, sizeof(kept)) == 200U && kept[0] != '\0');
    CHECK(r9_start(svc, arena, r9_at(0, 0U), SS_BUCKET, "late", late, sizeof(late)) == 200U);
    CHECK(r9_start(svc, arena, r9_at(0, 0U), SS_BUCKET, "done", done, sizeof(done)) == 200U);
    CHECK(r9_finish(svc, arena, r9_at(1, 0U), done) == 200U);
    CHECK(r9_start(svc, arena, r9_at(60, 0U), SS_BUCKET, "newer", newer, sizeof(newer)) == 200U);
    CHECK(r9_start(svc, arena, r9_at(60, 0U), SS_BUCKET, "last", last, sizeof(last)) == 200U);
    /* Seven days to the nanosecond are within the lifetime; one more is not, for a finished session too. */
    CHECK(r9_finish(svc, arena, r9_at(R9_WEEK, 0U), kept) == 200U);
    CHECK(r9_finish(svc, arena, r9_at(R9_WEEK, 1U), late) == 404U);
    CHECK(r9_finish(svc, arena, r9_at(R9_WEEK, 1U), done) == 404U);
    CHECK(r9_finish(svc, arena, r9_at(R9_WEEK + 60, 0U), newer) == 200U);
    CHECK(r9_finish(svc, arena, r9_at(R9_WEEK + 60, 1U), last) == 404U);
    CHECK(r9_storage(svc, arena, r9_at(R9_WEEK + 60, 0U), "GET", "/storage/v1/b/" SS_BUCKET "/o/late", NULL, NULL, "", NULL, 0U) == 404U);
    s2_close(&s);

    /* Abandoned sessions fill the table and give it back a week later, bytes included. A clock set back expires none. */
    s5_open(&s, strict != 0, SS_ALLOW_ALL);
    for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
      femu_arena_reset_state(arena);
      CHECK(r9_start(svc, arena, r9_at(0, 0U), SS_BUCKET, "full", kept, sizeof(kept)) == 200U);
    }
    CHECK(svc->retained_upload_bytes > 0U);
    CHECK(r9_start(svc, arena, r9_at(R9_WEEK, 0U), SS_BUCKET, "more", late, sizeof(late)) == 429U);
    CHECK(r9_start(svc, arena, r9_at(-R9_WEEK, 0U), SS_BUCKET, "more", late, sizeof(late)) == 429U);
    CHECK(r9_finish(svc, arena, r9_at(-R9_WEEK, 0U), kept) == 200U);
    CHECK(r9_start(svc, arena, r9_at(R9_WEEK, 1U), SS_BUCKET, "more", late, sizeof(late)) == 200U);
    size_t open = 0U;
    for (size_t i = 0U; i < svc->upload_capacity; i++) open += svc->uploads[i].state != FEMU_ST_UPLOAD_FREE ? 1U : 0U;
    CHECK(open == 1U && svc->retained_upload_bytes == strlen("{}"));
    CHECK(r9_finish(svc, arena, r9_at(R9_WEEK, 1U), late) == 200U);
    s2_close(&s);
  }

  /* An XML multipart upload has no lifetime of its own. */
  s2_env_t s;
  s5_open(&s, false, SS_ALLOW_ALL);
  CHECK(r9_storage(&s.e.svc, &s.e.arena, r9_at(0, 0U), "POST", "/" SS_BUCKET "/parts.bin?uploads", NULL, NULL, "", NULL, 0U) == 200U);
  const femu_storage_upload_t *u = s.e.svc.uploads;
  CHECK(u != NULL && u->upload_id[0] == 'x');
  char part[256];
  snprintf(part, sizeof(part), "/" SS_BUCKET "/parts.bin?partNumber=1&uploadId=%s", u->upload_id);
  CHECK(r9_storage(&s.e.svc, &s.e.arena, r9_at(2 * R9_WEEK, 0U), "PUT", part, NULL, NULL, "abcd", NULL, 0U) == 200U);
  s2_close(&s);
}

typedef enum { R9_DEFAULT_RESET, R9_DEFAULT_RESTORE, R9_NAMED_RESET, R9_NAMED_RESTORE, R9_NAMED_REMOVE, R9_CHANGES } r9_change_t;

/* An upload is dropped with the world it began in, and with no other: its id commits nothing afterwards. */
static FEMU_TEST_NOINLINE void test_storage_uploads_follow_their_session(void) {
  for (int change = 0; change < R9_CHANGES; change++) {
    a7_env_t a;
    a7_open(&a, false, false, true);
    femu_services_t *svc = &a.x.e.svc;
    femu_arena_t *arena = &a.x.e.arena;
    femu_slice_t p = femu_slice_from_cstr(A7_P), snap = femu_slice_from_cstr("s1");
    CHECK(femu_services_checkpoint(svc, snap) == FEMU_STORE_OK);
    CHECK(femu_session_scope_capture(svc, a.reg, p, snap, "c", NULL, NULL) == 200U);
    static const char *const buckets[] = {"p1.appspot.com", A7_P ".appspot.com", A7_Q ".appspot.com"};
    char sessions[3][512];
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(r9_start(svc, arena, a.x.e.c.now, buckets[i], "up.bin", sessions[i], sizeof(sessions[i])) == 200U);
    }
    if (change == R9_DEFAULT_RESET) CHECK(femu_services_reset_all(svc));
    if (change == R9_DEFAULT_RESTORE) CHECK(femu_services_restore(svc, snap, NULL) == FEMU_STORE_OK);
    if (change == R9_NAMED_RESET) CHECK(femu_session_scope_reset(svc, a.reg, p) == 200U);
    if (change == R9_NAMED_RESTORE) CHECK(femu_session_scope_restore(svc, a.reg, p, snap, NULL) == 200U);
    if (change == R9_NAMED_REMOVE) CHECK(femu_session_scope_remove(svc, a.reg, p) == 200U);
    size_t replaced = change <= R9_DEFAULT_RESTORE ? 0U : 1U;
    for (size_t i = 0U; i < 3U; i++) {
      uint16_t want = i == replaced ? 404U : 200U;
      CHECK(r9_finish(svc, arena, a.x.e.c.now, sessions[i]) == want);
      char object[128];
      snprintf(object, sizeof(object), "/storage/v1/b/%s/o/up.bin", buckets[i]);
      CHECK(r9_storage(svc, arena, a.x.e.c.now, "GET", object, NULL, NULL, "", NULL, 0U) == want);
    }
    a7_close(&a);
  }
}

/* --- The Firestore Admin catalog in a named session's snapshot --- */

static const char *r9_admin(a7_env_t *a, const char *method, const char *project, const char *path, const char *body, uint16_t want) {
  char target[512];
  snprintf(target, sizeof(target), "/v1/projects/%s/%s", project, path);
  char *q = strchr(target, '?');
  if (q != NULL) *q = '\0';
  uint16_t status = 0U;
  femu_slice_t out = {0};
  bool mutated = false;
  CHECK(femu_fs_admin_http1(&a->x.e.svc, femu_slice_from_cstr(method), femu_slice_from_cstr(target),
                            femu_slice_from_cstr(q != NULL ? q + 1 : ""), femu_slice_from_cstr(body),
                            femu_slice_from_cstr("Bearer owner"), a->x.e.c.now, &a->x.e.arena, &status, &out, &mutated));
  if (status != want) fprintf(stderr, "%s %s: want %u, got %u %.*s\n", method, target, want, status, (int)out.len, (const char *)out.ptr);
  CHECK(status == want);
  return a7_fmt(a, "%s%s", sa2_cstr(&a->x.e.arena, out), "");
}

#define R9_DB "databases/(default)"

/* Everything the Admin API lists for `project`, as one text. */
static const char *r9_catalog(a7_env_t *a, const char *project) {
  static const char *const lists[] = {
      "databases?showDeleted=true",
      R9_DB "/collectionGroups/-/indexes",
      R9_DB "/collectionGroups/-/fields?filter=indexConfig.usesAncestorConfig:false",
      R9_DB "/collectionGroups/-/fields?filter=ttlConfig:*",
      R9_DB "/collectionGroups/c/fields/expireAt",
      R9_DB "/operations",
  };
  const char *text = "";
  for (size_t i = 0U; i < sizeof(lists) / sizeof(lists[0]); i++) {
    text = a7_fmt(a, "%s\n%s", text, r9_admin(a, "GET", project, lists[i], "", 200U));
  }
  return text;
}

static void r9_index(a7_env_t *a, const char *project, const char *group) {
  r9_admin(a, "POST", project, a7_fmt(a, R9_DB "/collectionGroups/%s/indexes%s", group, ""),
           "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"x\",\"order\":\"ASCENDING\"},"
           "{\"fieldPath\":\"y\",\"order\":\"DESCENDING\"}]}", 200U);
}

static void r9_field(a7_env_t *a, const char *project, const char *field, const char *mask, const char *body) {
  r9_admin(a, "PATCH", project, a7_fmt(a, R9_DB "/collectionGroups/c/fields/%s?updateMask=%s", field, mask), body, 200U);
}

#define R9_SINGLE "{\"indexConfig\":{\"indexes\":[{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"tag\",\"order\":\"%s\"}]}]}}"

/* The databases, indexes, single-field overrides, TTL policies and operations of a session are part of its snapshot, and
   a restore puts them back without touching another project's or giving an id out twice. */
static FEMU_TEST_NOINLINE void test_session_snapshot_field_config(void) {
  a7_env_t a;
  a7_open(&a, false, false, true);
  femu_services_t *svc = &a.x.e.svc;
  femu_slice_t p = femu_slice_from_cstr(A7_P), q = femu_slice_from_cstr(A7_Q);
  /* A session that has never used the Admin API restores to that. */
  CHECK(svc->fs_admin == NULL);
  CHECK(femu_session_scope_capture(svc, a.reg, p, femu_slice_from_cstr("empty"), "c", NULL, NULL) == 200U);
  uint64_t empty_bytes = femu_session_snapshots_bytes(femu_session_scope_snapshots(a.reg, p));

  static const char *const projects[] = {"p1", A7_P, A7_Q};
  for (size_t i = 0U; i < 3U; i++) {
    r9_index(&a, projects[i], "c");
    r9_field(&a, projects[i], "expireAt", "ttlConfig", "{\"ttlConfig\":{}}");
    r9_field(&a, projects[i], "tag", "indexConfig", a7_fmt(&a, R9_SINGLE "%s", "ASCENDING", ""));
  }
  r9_admin(&a, "POST", A7_P, "databases?databaseId=first", "{\"type\":\"FIRESTORE_NATIVE\",\"locationId\":\"nam5\"}", 200U);
  a.x.e.c.now = femu_i128_from_sec_nanos(1700005000LL, 0U);
  /* An override changed while the one before it is in place, whose modes the operation still answers. */
  r9_field(&a, A7_P, "tag", "indexConfig", a7_fmt(&a, R9_SINGLE "%s", "DESCENDING", ""));
  const char *default_before = r9_catalog(&a, "p1"), *before = r9_catalog(&a, A7_P);
  CHECK(strstr(before, "expireAt") != NULL && strstr(before, "DESCENDING") != NULL && strstr(before, "databases/first") != NULL);
  CHECK(femu_session_scope_capture(svc, a.reg, p, femu_slice_from_cstr("full"), "c", NULL, NULL) == 200U);
  CHECK(femu_session_snapshots_bytes(femu_session_scope_snapshots(a.reg, p)) > 2U * empty_bytes);
  CHECK(strcmp(r9_catalog(&a, A7_P), before) == 0);

  /* After it, everything changes in the session, and something in another. */
  r9_field(&a, A7_P, "expireAt", "ttlConfig", "{}");
  r9_field(&a, A7_P, "other", "ttlConfig", "{\"ttlConfig\":{}}");
  r9_field(&a, A7_P, "tag", "indexConfig", "{\"indexConfig\":{\"indexes\":[]}}");
  r9_index(&a, A7_P, "later");
  r9_admin(&a, "DELETE", A7_P, "databases/first", "", 200U);
  r9_admin(&a, "POST", A7_P, "databases?databaseId=second", "{\"type\":\"FIRESTORE_NATIVE\",\"locationId\":\"nam5\"}", 200U);
  const char *later = r9_admin(&a, "GET", A7_P, R9_DB "/collectionGroups/later/indexes", "", 200U);
  r9_index(&a, A7_Q, "later");
  const char *sibling = r9_catalog(&a, A7_Q);
  CHECK(strcmp(r9_catalog(&a, A7_P), before) != 0);

  for (int round = 0; round < 2; round++) { /* the snapshot can be used again */
    CHECK(femu_session_scope_restore(svc, a.reg, p, femu_slice_from_cstr("full"), NULL) == 200U);
    CHECK(strcmp(r9_catalog(&a, A7_P), before) == 0);
    CHECK(strcmp(r9_catalog(&a, "p1"), default_before) == 0 && strcmp(r9_catalog(&a, A7_Q), sibling) == 0);
  }
  /* A policy is still found by its place in the list, and a new index takes a new id. */
  r9_field(&a, A7_P, "expireAt", "ttlConfig", "{}");
  CHECK(strstr(r9_admin(&a, "GET", A7_P, R9_DB "/collectionGroups/c/fields/expireAt", "", 200U), "ttlConfig") == NULL);
  CHECK(strstr(r9_admin(&a, "GET", A7_Q, R9_DB "/collectionGroups/c/fields/expireAt", "", 200U), "ttlConfig") != NULL);
  r9_index(&a, A7_P, "later");
  CHECK(strcmp(r9_admin(&a, "GET", A7_P, R9_DB "/collectionGroups/later/indexes", "", 200U), later) != 0);

  /* The empty snapshot takes everything away, and a removed session's snapshots are freed with it. */
  CHECK(femu_session_scope_restore(svc, a.reg, p, femu_slice_from_cstr("empty"), NULL) == 200U);
  const char *cleared = r9_catalog(&a, A7_P);
  CHECK(strstr(cleared, "/indexes/") == NULL && strstr(cleared, "ttlConfig") == NULL && strstr(cleared, "/operations/") == NULL);
  CHECK(strcmp(r9_catalog(&a, A7_Q), sibling) == 0);
  CHECK(femu_session_scope_remove(svc, a.reg, q) == 200U);
  a7_close(&a);
}

/* The same for the daemon's own snapshots (`world.checkpoint()` and `restore()`, `fireemu snapshot`): a restore brings back
   the databases, their settings and the ids a deletion keeps taken, for every project but those of the named sessions. */
static FEMU_TEST_NOINLINE void test_default_snapshot_admin_catalog(void) {
  static const char k_native[] = "{\"type\":\"FIRESTORE_NATIVE\",\"locationId\":\"nam5\"}";
  a7_env_t a;
  a7_open(&a, false, false, true);
  femu_services_t *svc = &a.x.e.svc;
  femu_slice_t p = femu_slice_from_cstr(A7_P), empty = femu_slice_from_cstr("empty"), full = femu_slice_from_cstr("full");
  CHECK(svc->fs_admin == NULL);
  CHECK(femu_services_checkpoint(svc, empty) == FEMU_STORE_OK);
  /* Around the named session's project in the order of the policies' list, and right before it. */
  static const char *const own[] = {"p1", "another-project", "demo-seconc"};
  for (size_t i = 0U; i < 3U; i++) {
    r9_admin(&a, "POST", own[i], "databases?databaseId=kept", k_native, 200U);
    r9_admin(&a, "POST", own[i], "databases?databaseId=gone", k_native, 200U);
    r9_admin(&a, "DELETE", own[i], "databases/gone", "", 200U);
    r9_index(&a, own[i], "c");
    r9_field(&a, own[i], "expireAt", "ttlConfig", "{\"ttlConfig\":{}}");
    r9_field(&a, own[i], "tag", "indexConfig", a7_fmt(&a, R9_SINGLE "%s", "ASCENDING", ""));
  }
  r9_index(&a, A7_P, "c");
  r9_field(&a, A7_P, "expireAt", "ttlConfig", "{\"ttlConfig\":{}}");
  const char *before[3] = {r9_catalog(&a, own[0]), r9_catalog(&a, own[1]), r9_catalog(&a, own[2])};
  CHECK(strstr(before[0], "databases/kept") != NULL && strstr(before[0], "expireAt") != NULL);
  CHECK(femu_services_checkpoint(svc, full) == FEMU_STORE_OK);
  /* A snapshot changes nothing, and one of the same name replaces it. */
  CHECK(femu_services_checkpoint(svc, full) == FEMU_STORE_OK);
  CHECK(strcmp(r9_catalog(&a, own[0]), before[0]) == 0);

  for (int round = 0; round < 2; round++) { /* the snapshot can be used again */
    for (size_t i = 0U; i < 3U; i++) {
      /* A setting, a deletion, a creation, and the rows below a database. */
      r9_admin(&a, "PATCH", own[i], "databases/kept?updateMask=deleteProtectionState",
               "{\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\"}", 200U);
      r9_admin(&a, "DELETE", own[i], "databases/kept", "", 400U);
      r9_admin(&a, "PATCH", own[i], "databases/kept?updateMask=deleteProtectionState",
               "{\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\"}", 200U);
      r9_admin(&a, "DELETE", own[i], "databases/kept", "", 200U);
      r9_admin(&a, "POST", own[i], "databases?databaseId=late", k_native, 200U);
      r9_index(&a, own[i], "later");
      r9_field(&a, own[i], "expireAt", "ttlConfig", "{}");
      r9_field(&a, own[i], "tag", "indexConfig", "{\"indexConfig\":{\"indexes\":[]}}");
    }
    r9_index(&a, A7_P, round == 0 ? "later" : "last");
    const char *named = r9_catalog(&a, A7_P);
    CHECK(femu_services_restore(svc, full, NULL) == FEMU_STORE_OK);
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(strcmp(r9_catalog(&a, own[i]), before[i]) == 0);
      r9_admin(&a, "GET", own[i], "databases/late", "", 404U);
      /* The id deleted before the snapshot is still taken, the one deleted after it was never deleted. */
      CHECK(strstr(r9_admin(&a, "POST", own[i], "databases?databaseId=gone", k_native, 400U), "retry") != NULL);
      r9_admin(&a, "POST", own[i], "databases?databaseId=kept", k_native, 409U);
    }
    CHECK(strcmp(r9_catalog(&a, A7_P), named) == 0);
  }

  /* The empty snapshot frees every id and takes every row away; the named session keeps its own. */
  const char *named = r9_catalog(&a, A7_P);
  CHECK(femu_services_restore(svc, empty, NULL) == FEMU_STORE_OK);
  for (size_t i = 0U; i < 3U; i++) {
    const char *cleared = r9_catalog(&a, own[i]);
    CHECK(strstr(cleared, "/indexes/") == NULL && strstr(cleared, "ttlConfig") == NULL && strstr(cleared, "/operations/") == NULL);
    r9_admin(&a, "GET", own[i], "databases/kept", "", 404U);
    r9_admin(&a, "POST", own[i], "databases?databaseId=gone", k_native, 200U);
  }
  CHECK(strcmp(r9_catalog(&a, A7_P), named) == 0);
  /* A policy of any project is found by its place in the list after the rows came back. */
  CHECK(femu_services_restore(svc, full, NULL) == FEMU_STORE_OK);
  for (size_t i = 0U; i < 3U; i++) {
    /* It is changed in place: the two operations take less than a second row for the project would. */
    uint64_t bytes = femu_fs_admin_captured_bytes(svc->fs_admin);
    r9_field(&a, own[i], "expireAt", "ttlConfig", "{\"ttlConfig\":{}}");
    r9_field(&a, own[i], "expireAt", "ttlConfig", "{}");
    CHECK(femu_fs_admin_captured_bytes(svc->fs_admin) - bytes < sizeof(femu_fs_ttl_catalog_t));
    CHECK(strstr(r9_admin(&a, "GET", own[i], R9_DB "/collectionGroups/c/fields/expireAt", "", 200U), "ttlConfig") == NULL);
  }
  CHECK(strstr(r9_admin(&a, "GET", A7_P, R9_DB "/collectionGroups/c/fields/expireAt", "", 200U), "ttlConfig") != NULL);
  /* A deleted snapshot is gone, and one kept until the end is freed with the service. */
  CHECK(femu_services_delete_checkpoint(svc, empty) == FEMU_STORE_OK);
  CHECK(femu_services_restore(svc, empty, NULL) == FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND);
  /* A reset frees the ids too, without a snapshot. */
  r9_admin(&a, "DELETE", "p1", "databases/kept", "", 200U);
  CHECK(femu_services_reset_all(svc));
  r9_admin(&a, "POST", "p1", "databases?databaseId=kept", k_native, 200U);
  CHECK(femu_services_checkpoint(svc, full) == FEMU_STORE_OK);
  CHECK(femu_session_scope_remove(svc, a.reg, p) == 200U);
  a7_close(&a);
}

/* --- Auth codes --- */

#define R9_CODES 1000U
static const char kR9Full[] = "QUOTA_EXCEEDED : too many outstanding codes; consume or expire some first";
static const char kR9Codes[] = "/emulator/v1/projects/p1/oobCodes";
static const char kR9Phones[] = "/emulator/v1/projects/p1/verificationCodes";

static uint16_t r9_oob(sac_env_t *e, const char *type, const char *email) {
  return sac_owner_post(e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:sendOobCode",
                        sa5_fmt(e, "{\"requestType\":\"%s\",\"email\":\"%s\",\"returnOobLink\":true,\"continueUrl\":\"http://localhost/x\"}",
                                type, email));
}

static uint16_t r9_sms(sac_env_t *e, unsigned n) {
  return sac_client(e, "sendVerificationCode", sa5_fmt(e, "{\"phoneNumber\":\"+1650%07u\"}", 5550000U + n));
}

/* How many codes the emulator's list at `path` holds. */
static size_t r9_listed(sac_env_t *e, const char *path, const char *member) {
  CHECK(sac_owner(e, "GET", path, "", "") == 200U);
  size_t count = 0U;
  for (const char *at = sa2_cstr(&e->arena, e->c.body); (at = strstr(at, member)) != NULL; at++) count++;
  return count;
}

static FEMU_TEST_NOINLINE void test_auth_codes_are_bounded(void) {
  for (int profile = SAC_EMULATOR; profile <= SAC_STRICT; profile++) {
    bool strict = profile == SAC_STRICT;
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn", "{\"signIn\":{\"email\":{\"enabled\":true,\"passwordRequired\":false},"
                                                                  "\"phoneNumber\":{\"enabled\":true}}}") == 200U);
    const int64_t start = 1700004000LL;
    /* Phone codes: the list holds a thousand, and refuses the next without storing it. */
    for (unsigned n = 0U; n < R9_CODES; n++) {
      if (n % 50U == 0U) femu_arena_reset_state(&e.arena);
      CHECK(sa5_ok(&e, r9_sms(&e, n)));
    }
    CHECK(sac_is(&e, r9_sms(&e, R9_CODES), 400U, kR9Full));
    CHECK(r9_listed(&e, kR9Phones, "\"sessionInfo\"") == R9_CODES);
    /* Email codes are counted apart from them. */
    CHECK(sa5_ok(&e, r9_oob(&e, "EMAIL_SIGNIN", "u0@example.com")));
    const char *first = sa2_member(&e, "oobCode");
    char first_code[128];
    snprintf(first_code, sizeof(first_code), "%s", first);
    for (unsigned n = 1U; n < R9_CODES; n++) {
      if (n % 50U == 0U) femu_arena_reset_state(&e.arena);
      CHECK(sa5_ok(&e, r9_oob(&e, "EMAIL_SIGNIN", sa5_fmt(&e, "u%u@example.com", n))));
    }
    CHECK(sac_is(&e, r9_oob(&e, "EMAIL_SIGNIN", "last@example.com"), 400U, kR9Full));
    CHECK(r9_listed(&e, kR9Codes, "\"oobCode\"") == R9_CODES);

    /* Ten minutes later, to the second, the phone codes still count; after it none does. */
    sa2_at(&e, start + 600LL, 0U);
    CHECK(sac_is(&e, r9_sms(&e, R9_CODES), 400U, kR9Full));
    sa2_at(&e, start + 600LL, 1U);
    CHECK(r9_listed(&e, kR9Phones, "\"sessionInfo\"") == 0U);
    CHECK(sa5_ok(&e, r9_sms(&e, R9_CODES)));
    CHECK(r9_listed(&e, kR9Phones, "\"sessionInfo\"") == 1U);

    sa2_at(&e, start + 3600LL, 0U);
    CHECK(sac_is(&e, r9_oob(&e, "EMAIL_SIGNIN", "last@example.com"), 400U, kR9Full));
    sa2_at(&e, start + 3600LL, 1U);
    const char *sign_in = sa5_fmt(&e, "{\"email\":\"u0@example.com\",\"oobCode\":\"%s\"}", first_code);
    if (!strict) {
      /* An hour old, a code is unknown wherever it is read, and leaves with the next one made. */
      CHECK(r9_listed(&e, kR9Codes, "\"oobCode\"") == 0U);
      CHECK(sac_is(&e, sac_client(&e, "signInWithEmailLink", sign_in), 400U, "INVALID_OOB_CODE"));
      CHECK(sac_is(&e, sac_client(&e, "resetPassword", sa5_fmt(&e, "{\"oobCode\":\"%s\"}", first_code)), 400U, "INVALID_OOB_CODE"));
      CHECK(sa5_ok(&e, r9_oob(&e, "EMAIL_SIGNIN", "last@example.com")));
      CHECK(r9_listed(&e, kR9Codes, "\"oobCode\"") == 1U);
    } else {
      /* Production's email links have no known end: only at the cap, and past the age they were seen to work at, does
         the oldest give way, one for each new code. */
      CHECK(sac_is(&e, r9_oob(&e, "EMAIL_SIGNIN", "last@example.com"), 400U, kR9Full));
      sa2_at(&e, start + 3900LL, 1U);
      CHECK(sa5_ok(&e, r9_oob(&e, "EMAIL_SIGNIN", "last@example.com")));
      CHECK(r9_listed(&e, kR9Codes, "\"oobCode\"") == R9_CODES);
      CHECK(sac_is(&e, sac_client(&e, "signInWithEmailLink", sign_in), 400U, "INVALID_OOB_CODE"));
    }
    sac_close(&e);
  }

  /* Strict answers an expired password reset as expired for a day more, unless a full list needs its place. */
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  for (unsigned n = 0U; n < R9_CODES; n++) {
    if (n % 50U == 0U) femu_arena_reset_state(&e.arena);
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                                    sa5_fmt(&e, "{\"localId\":\"r%u\",\"email\":\"r%u@example.com\",\"emailVerified\":true}", n, n))));
  }
  CHECK(sa5_ok(&e, r9_oob(&e, "PASSWORD_RESET", "r0@example.com")));
  const char *reset = sa5_fmt(&e, "{\"oobCode\":\"%s\"}", sa2_member(&e, "oobCode"));
  char reset_body[192];
  snprintf(reset_body, sizeof(reset_body), "%s", reset);
  sa2_at(&e, 1700004000LL + 3601LL, 0U);
  CHECK(sa5_ok(&e, r9_oob(&e, "PASSWORD_RESET", "r1@example.com")));
  CHECK(sac_is(&e, sac_client(&e, "resetPassword", reset_body), 400U, "EXPIRED_OOB_CODE"));
  for (unsigned n = 2U; n < R9_CODES; n++) {
    if (n % 50U == 0U) femu_arena_reset_state(&e.arena);
    CHECK(sa5_ok(&e, r9_oob(&e, "PASSWORD_RESET", sa5_fmt(&e, "r%u@example.com", n))));
  }
  CHECK(sac_is(&e, sac_client(&e, "resetPassword", reset_body), 400U, "EXPIRED_OOB_CODE"));
  CHECK(sa5_ok(&e, r9_oob(&e, "VERIFY_EMAIL", "r1@example.com")));
  CHECK(sac_is(&e, sac_client(&e, "resetPassword", reset_body), 400U, "INVALID_OOB_CODE"));
  CHECK(sac_is(&e, r9_oob(&e, "VERIFY_EMAIL", "r2@example.com"), 400U, kR9Full));
  sa2_at(&e, 1700004000LL + 3601LL + 90001LL, 0U);
  CHECK(sa5_ok(&e, r9_oob(&e, "VERIFY_EMAIL", "r2@example.com")));
  CHECK(r9_listed(&e, kR9Codes, "\"oobCode\"") == 2U);
  sac_close(&e);
}

/* Under production's rules a phone enrollment session has no end: an account holds 32, and past the age production was
   seen to accept, its own oldest one makes room. */
static FEMU_TEST_NOINLINE void test_auth_enrollment_codes_are_bounded(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  e.svc.profile.auth_mfa_configured = FEMU_MFA_STATE_ENABLED;
  sa2_at(&e, 1700004000LL, 0U);
  CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber", "{\"signIn\":{\"phoneNumber\":{\"enabled\":true}}}") == 200U);
  const char *tokens[2];
  static const char *const uids[] = {"one", "two"};
  for (size_t i = 0U; i < 2U; i++) {
    tokens[i] = sa5_account(&e, uids[i], sa5_fmt(&e, "%s@example.com", uids[i]));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_fmt(&e, "{\"localId\":\"%s\",\"emailVerified\":true}", uids[i]))));
  }
#define R9_ENROLL(who) \
  sa5_v2(&e, kSa5MfaEnrollStart, sa5_fmt(&e, "{\"idToken\":\"%s\",\"phoneEnrollmentInfo\":{\"phoneNumber\":\"+16505550100\"}}", tokens[who]))
  for (unsigned n = 0U; n < 32U; n++) CHECK(sa5_ok(&e, R9_ENROLL(0)));
  CHECK(sac_is(&e, R9_ENROLL(0), 400U, kR9Full));
  CHECK(sa5_ok(&e, R9_ENROLL(1)));
  sa2_at(&e, 1700004000LL + 1805LL, 0U);
  CHECK(sac_is(&e, R9_ENROLL(0), 400U, kR9Full));
  sa2_at(&e, 1700004000LL + 1805LL, 1U);
  CHECK(sa5_ok(&e, R9_ENROLL(0)));
  CHECK(r9_listed(&e, kR9Phones, "\"sessionInfo\"") == 33U);
#undef R9_ENROLL
  sac_close(&e);
}

/* --- Import and export --- */

static FEMU_TEST_NOINLINE void test_storage_class_restores(void) {
  static const struct {
    const char *class, *answered;
  } rows[] = {{"\"NEARLINE\"", "NEARLINE"},   {"\"MULTI_REGIONAL\"", "MULTI_REGIONAL"}, {"\"STANDARD\"", "STANDARD"},
              {"\"\"", "STANDARD"},           {"\"nearline\"", "STANDARD"},             {"\"A\\r\\nX: y\"", "STANDARD"},
              {"7", "STANDARD"},              {"\"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEF\"", "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEF"},
              {"\"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFG\"", "STANDARD"}};
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    s2_env_t s;
    s5_open(&s, true, SS_ALLOW_ALL);
    char metadata[256], want[96];
    snprintf(metadata, sizeof(metadata), "{\"contentType\":\"text/plain\",\"storageClass\":%s}", rows[i].class);
    femu_json_val_t parsed;
    CHECK(femu_json_parse(femu_slice_from_cstr(metadata), &s.e.arena, &parsed) == FEMU_JSON_OK);
    CHECK(femu_storage_restore_object(&s.e.svc, femu_slice_from_cstr("p1"), femu_slice_from_cstr(SS_BUCKET), femu_slice_from_cstr("o.txt"),
                                      femu_slice_from_cstr("abcd"), &parsed, r9_at(0, 0U), &s.e.arena));
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/o.txt", S5_NONE, "") == 200U);
    snprintf(want, sizeof(want), "\"storageClass\": \"%s\"", rows[i].answered);
    CHECK(s2_body_has(want));
    s2_close(&s);
  }
}

/* Spilled objects go to the directory `femu_hub_temp_dir` names, the one rule every system has. */
static FEMU_TEST_NOINLINE void test_storage_spill_directory(void) {
  const char *was = getenv("TMPDIR");
  char saved[1024] = "";
  if (was != NULL) snprintf(saved, sizeof(saved), "%s", was);
  char dir[] = "/tmp/femu-rc9-spill-XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  const char *const roots[] = {dir, "/nonexistent-femu-rc9", NULL};
  for (size_t i = 0U; i < 3U; i++) {
    if (roots[i] != NULL) CHECK(setenv("TMPDIR", roots[i], 1) == 0);
    else CHECK(unsetenv("TMPDIR") == 0);
    char buffer[PATH_MAX];
    const char *root = femu_hub_temp_dir(buffer, sizeof(buffer));
    CHECK(access(root, W_OK) == (i == 1U ? -1 : 0));
    s2_env_t s;
    s5_open(&s, false, SS_ALLOW_ALL);
    s.e.svc.profile.storage_spill_object_bytes = 2U;
    uint16_t status = s5_req(&s, "POST", "/v0/b/" SS_BUCKET "/o?name=spilled.bin", S5_NONE, "abcd");
    CHECK(status == (i == 1U ? 503U : 200U));
    if (i == 1U) CHECK(s2_header_is("retry-after", "1"));
    if (i == 0U) {
      DIR *files = opendir(dir);
      size_t blobs = 0U;
      CHECK(files != NULL);
      for (struct dirent *entry; (entry = readdir(files)) != NULL;) blobs += strncmp(entry->d_name, "femu-storage-blob.", 18U) == 0 ? 1U : 0U;
      closedir(files);
      CHECK(blobs == 1U);
    }
    s2_close(&s);
  }
  CHECK(rmdir(dir) == 0); /* the objects took their files with them */
  if (was != NULL) CHECK(setenv("TMPDIR", saved, 1) == 0);
  else CHECK(unsetenv("TMPDIR") == 0);
}

/* The warnings `--export-on-exit` prints: one for each thing left out, and one for each import limit that is passed. */
static FEMU_TEST_NOINLINE void test_hub_export_warnings(void) {
  static const uint64_t limits[FEMU_IMPORT_LIMIT_COUNT] = {1000000U, 1073741824U, 1000000U, 1073741824U, 1073741824U, 67108864U};
  static const char *const texts[FEMU_IMPORT_LIMIT_COUNT] = {
      "a Firestore output file holds 1000001, which exceeds the 1000000 document per-file import limit",
      "the Firestore export holds 1073741825, which exceeds the 1073741824 byte cumulative import limit",
      "the Storage export holds 1000001, which exceeds the 1000000 object import limit",
      "the Storage export holds 1073741825, which exceeds the 1073741824 byte cumulative import limit",
      "the Realtime Database export holds 1073741825, which exceeds the 1073741824 byte cumulative import limit",
      "accounts.json holds 67108865, which exceeds the 67108864 byte per-file import limit"};
  char text[512];
  femu_hub_omissions_t lost = {0};
  uint32_t cursor = 0U;
  for (size_t i = 0U; i < FEMU_IMPORT_LIMIT_COUNT; i++) lost.measured[i] = limits[i];
  CHECK(!femu_hub_export_warning(&lost, &cursor, text, sizeof(text))); /* at a limit is within it */

  lost.public_read = 4U;
  lost.auth_saml = 2U;
  lost.auth_default_idps = 1U;
  for (size_t i = 0U; i < FEMU_IMPORT_LIMIT_COUNT; i++) lost.measured[i] = limits[i] + 1U;
  cursor = 0U;
  CHECK(femu_hub_export_warning(&lost, &cursor, text, sizeof(text)));
  CHECK(strstr(text, "omitted 4 publicRead object(s) (") != NULL);
  CHECK(femu_hub_export_warning(&lost, &cursor, text, sizeof(text)));
  CHECK(strstr(text, "(0 OIDC, 2 SAML, 1 default provider(s))") != NULL);
  for (size_t i = 0U; i < FEMU_IMPORT_LIMIT_COUNT; i++) {
    CHECK(femu_hub_export_warning(&lost, &cursor, text, sizeof(text)));
    CHECK(strncmp(text, texts[i], strlen(texts[i])) == 0);
  }
  CHECK(!femu_hub_export_warning(&lost, &cursor, text, sizeof(text)));

  lost = (femu_hub_omissions_t){.auth_tenants = true};
  cursor = 0U;
  CHECK(femu_hub_export_warning(&lost, &cursor, text, sizeof(text)) && strstr(text, "Auth tenants") != NULL);
  CHECK(!femu_hub_export_warning(&lost, &cursor, text, sizeof(text)));
}
