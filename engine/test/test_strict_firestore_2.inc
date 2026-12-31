/* Compatibility regressions for the second strict Firestore unit: `firebase.json` (named databases, rules and index
   files), the Firestore Admin API (databases, indexes, operations) and the Standard edition's limits with production's
   words. test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE_2 and in
   test/suites/45-strict-firestore-2.suite. */

#include "femu_firebase_json.h"

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_2(X) \
  X(test_strict_firestore_2_firebase_json_shapes) \
  X(test_strict_firestore_2_firebase_json_refusals) \
  X(test_strict_firestore_2_firebase_json_profile) \
  X(test_strict_firestore_2_firebase_json_declares) \
  X(test_strict_firestore_2_admin_database_read) \
  X(test_strict_firestore_2_admin_database_create) \
  X(test_strict_firestore_2_admin_database_lifecycle) \
  X(test_strict_firestore_2_admin_indexes) \
  X(test_strict_firestore_2_admin_configured_indexes) \
  X(test_strict_firestore_2_admin_data_plane) \
  X(test_strict_firestore_2_admin_server_route) \
  X(test_strict_firestore_2_query_refusal_texts) \
  X(test_strict_firestore_2_mask_refusal_texts) \
  X(test_strict_firestore_2_config_projects_and_cooldown) \
  X(test_strict_firestore_2_admin_cooldown_setting) \
  X(test_strict_firestore_2_firebase_json_edges) \
  X(test_strict_firestore_2_admin_hostile_input) \
  X(test_strict_firestore_2_admin_pict) \
  X(test_strict_firestore_2_firebase_json_small_buffers) \
  X(test_strict_firestore_2_query_refusal_edges) \
  X(test_strict_firestore_2_admin_edges) \
  X(test_strict_firestore_2_collection_id_1500) \
  X(test_strict_firestore_2_configured_index_edges) \
  X(test_strict_firestore_2_cli_firebase_json) \
  X(test_strict_firestore_2_configured_index_fields)

/* Collects notes, one per line. */
static void sf2_collect_note(void *ctx, const char *text) {
  char *buf = (char *)ctx;
  size_t n = strlen(buf);
  (void)snprintf(buf + n, 4096U - n, "%s\n", text);
}

static bool sf2_parse(const char *doc, const char *base, femu_firebase_json_t *fb, char *notes, char *err, size_t cap) {
  return femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", base, fb, sf2_collect_note, notes, err, cap);
}

/* Reference `config.rs` `apply_firestore` (4172): the object form names the default database; the array form names
 * one database per entry; `index` stands for `indexes`; paths join the file's directory unless absolute; the deploy
 * hooks are accepted. `functions` gives the default codebase's source. Unsupported sections and skipped Hosting sites are reported. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_firebase_json_shapes(void) {
  femu_firebase_json_t fb;
  char err[512] = {0}, notes[4096] = {0};
  CHECK(sf2_parse("{\"remoteconfig\":{\"template\":\"./sub/v..1.json\"}}", "/p/", &fb, notes, err, sizeof(err)));
  CHECK(!strcmp(fb.remote_template, "/p/./sub/v..1.json") && !strcmp(fb.remote_base, "/p/") && !notes[0]);
  free(fb.databases);
  CHECK(sf2_parse("{\"remoteconfig\":{}}", "/p", &fb, notes, err, sizeof(err)));
  CHECK(!fb.remote_template[0] && strstr(notes, "remoteconfig") != NULL);
  free(fb.databases);
  notes[0] = 0;
  CHECK(sf2_parse("{\"firestore\":{\"rules\":\"firestore.rules\",\"indexes\":\"firestore.indexes.json\","
                  "\"predeploy\":[\"x\"],\"postdeploy\":\"y\"}}",
                  "/p", &fb, notes, err, sizeof(err)));
  CHECK(fb.database_count == 1U);
  CHECK(strcmp(fb.databases[0].database, "(default)") == 0);
  CHECK(strcmp(fb.databases[0].rules, "/p/firestore.rules") == 0);
  CHECK(strcmp(fb.databases[0].indexes, "/p/firestore.indexes.json") == 0);
  CHECK(fb.functions_source[0] == '\0' && notes[0] == '\0');

  /* `index` is read where `indexes` is absent; `indexes` wins when both are there. An absolute path stands. */
  free(fb.databases);
  CHECK(sf2_parse("{\"firestore\":{\"index\":\"/abs/i.json\"}}", ".", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].indexes, "/abs/i.json") == 0 && fb.databases[0].rules[0] == '\0');
  free(fb.databases);
  CHECK(sf2_parse("{\"firestore\":{\"index\":\"a.json\",\"indexes\":\"b.json\"}}", ".", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].indexes, "./b.json") == 0);
  free(fb.databases);
  /* A base with a trailing slash is not doubled. */
  CHECK(sf2_parse("{\"firestore\":{\"rules\":\"r\"}}", "/p/", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].rules, "/p/r") == 0);
  free(fb.databases);

  /* The array form: each entry declares its database with its own rules and index file. */
  notes[0] = '\0';
  CHECK(sf2_parse("{\"firestore\":[{\"database\":\"(default)\",\"rules\":\"d.rules\"},"
                  "{\"database\":\"txn-0123456789abcdef0123456789abcdef\",\"rules\":\"n.rules\",\"indexes\":\"n.json\"},"
                  "{\"database\":\"other\"}]}",
                  "/w", &fb, notes, err, sizeof(err)));
  CHECK(fb.database_count == 3U);
  CHECK(strcmp(fb.databases[0].rules, "/w/d.rules") == 0);
  CHECK(strcmp(fb.databases[1].database, "txn-0123456789abcdef0123456789abcdef") == 0);
  CHECK(strcmp(fb.databases[1].indexes, "/w/n.json") == 0 && strcmp(fb.databases[1].rules, "/w/n.rules") == 0);
  CHECK(strcmp(fb.databases[2].database, "other") == 0 && fb.databases[2].indexes[0] == '\0');
  CHECK(femu_firebase_json_database(&fb, "other") == &fb.databases[2]);
  CHECK(femu_firebase_json_database(&fb, "absent") == NULL);
  CHECK(strcmp(notes, "") == 0); /* a named entry's rules are its database's own (`femu_cli up` loads them) */
  free(fb.databases);
  /* An entry without `database` is the default database; an empty array declares nothing. */
  CHECK(sf2_parse("{\"firestore\":[{\"rules\":\"r\"}]}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(fb.database_count == 1U && strcmp(fb.databases[0].database, "(default)") == 0);
  free(fb.databases);
  CHECK(sf2_parse("{\"firestore\":[]}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(fb.database_count == 0U);

  /* `functions`: the object's source, or the default codebase's in the array form, else the first entry's. */
  CHECK(sf2_parse("{\"functions\":{\"source\":\"fn\"}}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.functions_source, "/w/fn") == 0 && fb.database_count == 0U);
  CHECK(sf2_parse("{\"functions\":[{\"codebase\":\"x\",\"source\":\"a\"},{\"source\":\"b\"}]}", "/w", &fb, notes, err,
                  sizeof(err)));
  CHECK(strcmp(fb.functions_source, "/w/b") == 0);
  CHECK(sf2_parse("{\"functions\":[{\"codebase\":\"x\",\"source\":\"a\"},{\"codebase\":\"default\",\"source\":\"c\"}]}", "/w",
                  &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.functions_source, "/w/c") == 0);
  CHECK(sf2_parse("{\"functions\":[{\"codebase\":\"x\",\"source\":\"a\"}]}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.functions_source, "/w/a") == 0);

  /* Every other section is named once, in key order. */
  notes[0] = '\0';
  CHECK(sf2_parse("{\"storage\":{\"rules\":\"s\"},\"emulators\":{},\"hosting\":{},\"extensions\":{\"example\":\"local\"}}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(notes, "extensions in firebase.json are not started locally. Load the extension source with --functions <ext>/functions and put parameters in functions/.env\n") == 0);
  CHECK(strcmp(fb.hosting_reason, "hosting.public must be a string") == 0 && !fb.has_hosting);
  CHECK(fb.storage_count == 1U && fb.storage[0].target[0] == '\0' && strcmp(fb.storage[0].rules, "/w/s") == 0);

  /* `firebaseJson` names a file beside the configuration (reference `main.rs` 2733). */
  char joined[64];
  CHECK(femu_firebase_json_join("/a/b/fireemu.json", "fb.json", joined, sizeof(joined)));
  CHECK(strcmp(joined, "/a/b/fb.json") == 0);
  CHECK(femu_firebase_json_join("fireemu.json", "fb.json", joined, sizeof(joined)));
  CHECK(strcmp(joined, "./fb.json") == 0);
  CHECK(femu_firebase_json_join("/a/fireemu.json", "/abs/fb.json", joined, sizeof(joined)));
  CHECK(strcmp(joined, "/abs/fb.json") == 0);
  CHECK(femu_firebase_json_join("/fireemu.json", "fb.json", joined, sizeof(joined)));
  CHECK(strcmp(joined, "/fb.json") == 0);
  CHECK(!femu_firebase_json_join("/a/fireemu.json", "0123456789", joined, 12U));
}

/* The reference's refusals of a malformed `firebase.json`, in its words. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_firebase_json_refusals(void) {
  static const struct {
    const char *doc;
    const char *want;
  } k_cases[] = {
      {"[]", "f.json: firebase.json must be an object"},
      {"{\"schemaVersion\":1}",
       "f.json: this is a fireemu canonical configuration (it has schemaVersion), not a firebase.json; pass it with --config"},
      {"{", "f.json: firebase.json does not parse at line 1; check commas and quotes"},
      {"{\"firestore\":3}", "firebase.json: firestore must be an object or an array"},
      {"{\"firestore\":\"x\"}", "firebase.json: firestore must be an object or an array"},
      {"{\"firestore\":[{},1]}", "firebase.json: firestore[1] must be an object"},
      {"{\"firestore\":[{\"database\":7}]}", "firebase.json: firestore[0].database must be a string"},
      {"{\"firestore\":[{\"database\":\"abcd\"},{\"database\":\"abcd\"}]}",
       "firebase.json: firestore declares the database abcd twice"},
      {"{\"firestore\":[{},{\"database\":\"(default)\"}]}", "firebase.json: firestore declares the database (default) twice"},
      {"{\"firestore\":{\"rules\":1}}", "firebase.json: firestore.rules must be a string"},
      {"{\"firestore\":[{\"indexes\":true}]}", "firebase.json: firestore[0].indexes must be a string"},
      {"{\"firestore\":{\"index\":null}}", "firebase.json: firestore.indexes must be a string"},
      /* Beyond the reference: what this build cannot hold safely. */
      {"{\"firestore\":{\"rules\":\"a\\u0000b\"}}", "firebase.json: firestore.rules must be a path without control characters"},
      {"{\"firestore\":{\"rules\":\"a\\nb\"}}", "firebase.json: firestore.rules must be a path without control characters"},
      {"{\"firestore\":[{\"database\":\"a\\u0001\"}]}",
       "firebase.json: firestore[0].database must be a name without control characters"},
      {"{\"firestore\":[{\"database\":\"\"}]}", "firebase.json: firestore[0].database must not be empty"},
      {"{\"firestore\":[{\"database\":\"abcdefghij0123456789abcdefghij0123456789abcdefghij0123456789abcd\"}]}",
       "firebase.json: firestore[0].database is longer than 63 bytes"},
      {"{\"functions\":{\"source\":2}}", "firebase.json: functions.source must be a string"},
      {"{\"remoteconfig\":{\"template\":7}}", "firebase.json: remoteconfig.template must be a string"},
      {"{\"remoteconfig\":{\"template\":\"\"}}", "firebase.json: remoteconfig.template must be a relative path without '..' components"},
      {"{\"remoteconfig\":{\"template\":\"/root\"}}", "firebase.json: remoteconfig.template must be a relative path without '..' components"},
      {"{\"remoteconfig\":{\"template\":\"..\"}}", "firebase.json: remoteconfig.template must be a relative path without '..' components"},
      {"{\"remoteconfig\":{\"template\":\"../f\"}}", "firebase.json: remoteconfig.template must be a relative path without '..' components"},
      {"{\"remoteconfig\":{\"template\":\"a/..\"}}", "firebase.json: remoteconfig.template must be a relative path without '..' components"},
      {"{\"remoteconfig\":{\"template\":\"a/../b\"}}", "firebase.json: remoteconfig.template must be a relative path without '..' components"},
      {"{\"remoteconfig\":{\"template\":\"C:/f\"}}", "firebase.json: remoteconfig.template must be a relative path without '..' components"},
      {"{\"remoteconfig\":{\"template\":\"a\\\\b\"}}", "firebase.json: remoteconfig.template must be a relative path without '..' components"},
      {"{\"functions\":7}", "firebase.json: functions must be an object or an array"},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    char dir[] = "/tmp/femu-sf2-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[96];
    snprintf(path, sizeof(path), "%s/f.json", dir);
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL);
    /* `\u0000` and friends are written as JSON escapes, so the file holds no raw control byte. */
    fputs(k_cases[i].doc, fp);
    fclose(fp);
    femu_firebase_json_t fb;
    char err[512] = {0};
    CHECK(!femu_firebase_json_load(path, &fb, NULL, NULL, err, sizeof(err)));
    char want[512];
    if (strncmp(k_cases[i].want, "f.json: ", 8U) == 0) {
      snprintf(want, sizeof(want), "%s: %s", path, k_cases[i].want + 8);
    } else {
      snprintf(want, sizeof(want), "%s", k_cases[i].want);
    }
    if (strcmp(err, want) != 0) fprintf(stderr, "case %zu: got '%s', want '%s'\n", i, err, want);
    CHECK(strcmp(err, want) == 0);
    CHECK(fb.database_count == 0U);
    unlink(path);
    rmdir(dir);
  }
  /* A raw NUL byte or an oversized document is refused before parsing; a missing file says so. */
  {
    femu_firebase_json_t fb;
    char err[256] = {0};
    static const char k_nul[] = {'{', '}', '\0', ' '};
    CHECK(!femu_firebase_json_parse(femu_slice_from_bytes((const uint8_t *)k_nul, sizeof(k_nul)), "firebase.json", "/w", &fb, NULL, NULL, err,
                                    sizeof(err)));
    CHECK(strcmp(err, "firebase.json: holds a NUL byte") == 0);
    CHECK(!femu_firebase_json_load("/nonexistent-femu-sf2/firebase.json", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(strncmp(err, "/nonexistent-femu-sf2/firebase.json: cannot read: ", 50U) == 0);
    size_t big = (size_t)FEMU_FIREBASE_JSON_MAX_BYTES + 1U;
    char *doc = (char *)malloc(big);
    CHECK(doc != NULL);
    memset(doc, ' ', big);
    doc[0] = '{';
    doc[big - 1U] = '}';
    CHECK(!femu_firebase_json_parse(femu_slice_from_bytes((const uint8_t *)doc, big), "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "firebase.json: is larger than 1048576 bytes") == 0);
    doc[big - 2U] = '}';
    CHECK(femu_firebase_json_parse(femu_slice_from_bytes((const uint8_t *)doc, big - 1U), "firebase.json", "/w", &fb, NULL, NULL, err,
                                   sizeof(err)));
    free(doc);
  }
  /* A joined path that does not fit, and more databases than the services hold. */
  {
    femu_firebase_json_t fb;
    char err[256] = {0};
    char doc[4096];
    char longname[1100];
    memset(longname, 'a', 1020U);
    longname[1020] = '\0';
    snprintf(doc, sizeof(doc), "{\"firestore\":{\"rules\":\"%s\"}}", longname);
    CHECK(femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/", &fb, NULL, NULL, err, sizeof(err)));
    free(fb.databases);
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/abcd", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "firebase.json: firestore.rules is longer than 1023 bytes") == 0);
    size_t n = (size_t)snprintf(doc, sizeof(doc), "{\"firestore\":[{}");
    for (unsigned i = 1U; i < FEMU_FIREBASE_JSON_MAX_DATABASES; i++) n += (size_t)snprintf(doc + n, sizeof(doc) - n, ",{\"database\":\"db-%u\"}", i);
    snprintf(doc + n, sizeof(doc) - n, "]}");
    CHECK(femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(fb.database_count == FEMU_FIREBASE_JSON_MAX_DATABASES);
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    CHECK(femu_firebase_json_declare(&fb, &c.svc, err, sizeof(err)));
    CHECK(c.svc.fs_declared_db_count == 100U);
    sf_close(&c);
    free(fb.databases);
    snprintf(doc + n, sizeof(doc) - n, ",{\"database\":\"db-101\"}]}");
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "firebase.json: firestore declares more than 101 databases, more than femu_cli holds") == 0);
  }
}

/* Reference `daemon.rs` 2532-2545: under the strict profile a database `firebase.json` declares must have an id
 * production could create; the emulator profile takes any name. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_firebase_json_profile(void) {
  static const struct {
    const char *id;
    bool creatable;
  } k_ids[] = {
      {"(default)", true}, {"abcd", true}, {"abc", false}, {"a-1-", false}, {"1abc", false}, {"-abc", false},
      {"Bad_Id", false},   {"ab-9", true}, {"abcdefghij0123456789abcdefghij0123456789abcdefghij0123456789abc", true},
      {"(DEFAULT)", false}, {"zzzz", true}, {"aaa{", false}, {"aaa`", false}, {"aa/a", false}, {"aa:a", false},
  };
  for (size_t i = 0U; i < sizeof(k_ids) / sizeof(k_ids[0]); i++) {
    CHECK(femu_firestore_database_id_creatable(femu_slice_from_cstr(k_ids[i].id)) == k_ids[i].creatable);
    char doc[256];
    snprintf(doc, sizeof(doc), "{\"firestore\":[{\"database\":\"%s\"}]}", k_ids[i].id);
    femu_firebase_json_t fb;
    char err[512] = {0};
    CHECK(femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(femu_firebase_json_check_profile(&fb, FEMU_PROFILE_EMULATOR, err, sizeof(err)));
    CHECK(femu_firebase_json_check_profile(&fb, FEMU_PROFILE_STRICT, err, sizeof(err)) == k_ids[i].creatable);
    if (!k_ids[i].creatable) {
      char want[300];
      snprintf(want, sizeof(want),
               "firebase.json: the Firestore database \"%s\" cannot exist in production: database_id should be 4-63 "
               "characters, and valid characters are /[a-z][0-9]-/",
               k_ids[i].id);
      CHECK(strcmp(err, want) == 0);
    }
    free(fb.databases);
  }
  CHECK(!femu_firestore_database_id_creatable(femu_slice_from_cstr("")));
  CHECK(!femu_firestore_database_id_creatable(
      femu_slice_from_cstr("abcdefghij0123456789abcdefghij0123456789abcdefghij0123456789abcd")));
  /* The first refused entry is named, after the creatable ones. */
  femu_firebase_json_t fb;
  char err[512] = {0};
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":[{},{\"database\":\"good\"},{\"database\":\"No\"},"
                                                      "{\"database\":\"x\"}]}"), "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_check_profile(&fb, FEMU_PROFILE_STRICT, err, sizeof(err)));
  CHECK(strstr(err, "database \"No\" cannot") != NULL);
  free(fb.databases);
}

/* The declared databases exist before anything writes to them (reference `daemon.rs` 2604
 * `with_declared_databases`): under the strict profile a named database `firebase.json` declares is served, any
 * other is still NOT_FOUND; the emulator profile serves both. The `(default)` entry declares nothing new. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_firebase_json_declares(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_firebase_json_t fb;
    char err[512] = {0};
    CHECK(femu_firebase_json_parse(
        femu_slice_from_cstr("{\"firestore\":[{\"database\":\"(default)\"},{\"database\":\"txn-0123\"}]}"), "firebase.json", "/w", &fb,
        NULL, NULL, err, sizeof(err)));
    CHECK(femu_firebase_json_declare(&fb, &c.svc, err, sizeof(err)));
    CHECK(c.svc.fs_declared_db_count == 1U);
    free(fb.databases);
    const char *msg = NULL;
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", "/v1/projects/p1/databases/txn-0123/documents/c/a", "", "owner",
                  "{\"fields\":{}}", &rb) == 200U);
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/txn-0123/documents/c/a", &msg) == 0U);
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/txn-0124/documents/c/a", &msg) == 5U);
    CHECK((msg != NULL && strncmp(msg, "The database txn-0124 does not exist", 36U) == 0) == (strict != 0));
    sf_close(&c);
  }
  /* A name the services cannot hold is refused under the emulator profile too (the strict check refuses it first). */
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    femu_firebase_json_t fb;
    char err[512] = {0};
    CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":[{\"database\":\"Bad_Id\"}]}"), "firebase.json", "/w", &fb, NULL,
                                   NULL, err, sizeof(err)));
    CHECK(!femu_firebase_json_declare(&fb, &c.svc, err, sizeof(err)));
    CHECK(strcmp(err, "firebase.json: the Firestore database \"Bad_Id\" cannot be declared: femu_cli takes database ids of "
                      "1-63 characters of [a-z0-9-] without a leading or trailing hyphen") == 0);
    free(fb.databases);
    sf_close(&c);
  }
}

/* --- Firestore Admin API (REST) --- */

#include "femu_firestore_admin.h"

/* One Admin request; the status, with the body in `*out` (0: not an Admin route). */
static uint16_t sf2_admin(sf_ctx_t *c, const char *method, const char *path, const char *query, const char *bearer,
                          const char *body, femu_slice_t *out) {
  char auth[1024] = {0};
  if (bearer != NULL) snprintf(auth, sizeof(auth), "Bearer %s", bearer);
  uint16_t status = 0U;
  bool mutated = false;
  *out = femu_slice_from_bytes(NULL, 0U);
  if (!femu_fs_admin_http1(&c->svc, femu_slice_from_cstr(method), femu_slice_from_cstr(path),
                           femu_slice_from_cstr(query != NULL ? query : ""), femu_slice_from_cstr(body != NULL ? body : ""),
                           femu_slice_from_cstr(auth), c->now, &c->arena, &status, out, &mutated)) {
    return 0U;
  }
  return status;
}

/* The string value of `key` in the JSON object `body` (top level, or one level down through `outer`). */
static bool sf2_json_str(femu_slice_t body, const char *outer, const char *key, femu_arena_t *arena, char *out, size_t cap) {
  femu_json_val_t root;
  if (femu_json_parse(body, arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *obj = &root;
  if (outer != NULL) {
    obj = femu_json_object_get(&root, femu_slice_from_cstr(outer));
    if (obj == NULL || obj->kind != FEMU_JSON_OBJECT) return false;
  }
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  if (v == NULL || v->kind != FEMU_JSON_STRING || v->u.str_val.len >= cap) return false;
  memcpy(out, v->u.str_val.ptr, v->u.str_val.len);
  out[v->u.str_val.len] = '\0';
  return true;
}

/* `{"error":{"code":<code>,"message":<message>,"status":<status>}}`, the reference's envelope (`rest/mod.rs`
 * `error_response`). */
static bool sf2_is_error(femu_slice_t body, unsigned code, const char *status, const char *message) {
  char want[1200];
  char quoted[1000];
  size_t q = 0U;
  for (const char *p = message; *p != '\0' && q + 3U < sizeof(quoted); p++) {
    if (*p == '"' || *p == '\\') quoted[q++] = '\\';
    quoted[q++] = *p;
  }
  quoted[q] = '\0';
  snprintf(want, sizeof(want), "{\"error\":{\"code\":%u,\"message\":\"%s\",\"status\":\"%s\"}}", code, quoted, status);
  if (!fsc_is(body, want)) fprintf(stderr, "got  %.*s\nwant %s\n", (int)body.len, (const char *)body.ptr, want);
  return fsc_is(body, want);
}

static void sf2_advance(sf_ctx_t *c, int64_t nanos) {
  femu_i128_t next;
  CHECK(femu_i128_checked_add(c->now, femu_i128_from_i64(nanos), &next));
  c->now = next;
}

#define SF2_DBS "/v1/projects/p1/databases"
#define SF2_NATIVE "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\"}"

/* Reference `admin/rest.rs` `route`, `get_database`, `list_databases`, `database_json` and `catalog.rs`: `(default)` and
 * the declared databases exist without a create; every route is the owner's. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_database_read(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    char text[256];
    /* Not an Admin route: declined. */
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/documents/c/a", NULL, "owner", NULL, &rb) == 0U);
    CHECK(sf2_admin(&c, "GET", "/v1/projects/p1/other", NULL, "owner", NULL, &rb) == 0U);
    CHECK(sf2_admin(&c, "GET", "/v2/projects/p1/databases", NULL, "owner", NULL, &rb) == 0U);
    CHECK(sf2_admin(&c, "POST", SF2_DBS "/(default)/documents:runQuery", NULL, "owner", "{}", &rb) == 0U);
    /* Every route requires the owner. */
    CHECK(sf2_admin(&c, "GET", SF2_DBS, NULL, NULL, NULL, &rb) == 403U);
    CHECK(sf2_is_error(rb, 403U, "PERMISSION_DENIED", "Admin database inventory requires owner credentials"));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)", NULL, sf_user(&c, "alice"), NULL, &rb) == 403U);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner2", SF2_NATIVE, &rb) == 403U);

    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)", NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_json_str(rb, NULL, "name", &c.arena, text, sizeof(text)) && strcmp(text, "projects/p1/databases/(default)") == 0);
    CHECK(sf2_json_str(rb, NULL, "uid", &c.arena, text, sizeof(text)) && strlen(text) == 36U && text[14] == '4');
    CHECK(sf2_json_str(rb, NULL, "etag", &c.arena, text, sizeof(text)) && strlen(text) == 24U);
    CHECK(fsc_has(rb, "\"locationId\":\"us-central1\""));
    CHECK(fsc_has(rb, "\"type\":\"FIRESTORE_NATIVE\""));
    CHECK(fsc_has(rb, "\"concurrencyMode\":\"PESSIMISTIC\""));
    CHECK(fsc_has(rb, "\"versionRetentionPeriod\":\"3600s\""));
    CHECK(fsc_has(rb, "\"appEngineIntegrationMode\":\"DISABLED\""));
    CHECK(fsc_has(rb, "\"pointInTimeRecoveryEnablement\":\"POINT_IN_TIME_RECOVERY_DISABLED\""));
    CHECK(fsc_has(rb, "\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\""));
    CHECK(fsc_has(rb, "\"databaseEdition\":\"STANDARD\""));
    CHECK(fsc_has(rb, "\"freeTier\":true"));
    CHECK(fsc_has(rb, "\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_ENABLED\""));
    CHECK(fsc_has(rb, "\"enhancedTextSearchQueryMode\":\"ENHANCED_QUERY_MODE_ENABLED\""));
    CHECK(!fsc_has(rb, "deleteTime") && !fsc_has(rb, "previousId"));
    /* The create time is the catalog's start; the earliest version time is at most an hour back. */
    CHECK(fsc_has(rb, "\"createTime\":\"2026-") && fsc_has(rb, "\"earliestVersionTime\":\""));
    /* The same database answers the same uid on every read; a second database has another. */
    char uid[64];
    CHECK(sf2_json_str(rb, NULL, "uid", &c.arena, uid, sizeof(uid)));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)", NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_json_str(rb, NULL, "uid", &c.arena, text, sizeof(text)) && strcmp(text, uid) == 0);

    /* A database nothing created is missing; a declared one exists (without the free tier). */
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/zzzz", NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_is_error(rb, 404U, "NOT_FOUND", "Project 'p1' or database 'zzzz' does not exist."));
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("named")));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/named", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"freeTier\":false") && fsc_has(rb, "\"name\":\"projects/p1/databases/named\""));
    CHECK(sf2_json_str(rb, NULL, "uid", &c.arena, text, sizeof(text)) && strcmp(text, uid) != 0);

    /* The list: the project's databases, `{}` for none; `showDeleted` must be a boolean; no paging. */
    CHECK(sf2_admin(&c, "GET", SF2_DBS, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "{\"databases\":[{") && fsc_has(rb, "databases/(default)\"") && fsc_has(rb, "databases/named\""));
    CHECK(sf2_admin(&c, "GET", SF2_DBS, "showDeleted=false", "owner", NULL, &rb) == 200U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS, "showDeleted=yes", "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "showDeleted must be true or false"));
    CHECK(sf2_admin(&c, "GET", SF2_DBS, "pageSize=2", "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "pageSize and pageToken are not supported"));
    CHECK(sf2_admin(&c, "GET", SF2_DBS, "pageToken=x", "owner", NULL, &rb) == 400U);
    /* Another project has its own `(default)` and the declared databases, none of the first project's records. */
    CHECK(sf2_admin(&c, "GET", "/v1/projects/p2/databases", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "projects/p2/databases/(default)") && !fsc_has(rb, "projects/p1/"));

    /* The managed-infrastructure surfaces are not served; Enterprise-only collections refuse a Standard database. */
    CHECK(sf2_admin(&c, "POST", SF2_DBS ":restore", NULL, "owner", "{}", &rb) == 501U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/backupSchedules", NULL, "owner", NULL, &rb) == 501U);
    CHECK(sf2_admin(&c, "GET", "/v1/projects/p1/locations/us-central1/backups", NULL, "owner", NULL, &rb) == 501U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/changeStreams", NULL, "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "FAILED_PRECONDITION", "This operation requires an Enterprise database."));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/zzzz/userCreds/u1", NULL, "owner", NULL, &rb) == 404U);
    /* An empty segment is refused. */
    CHECK(sf2_admin(&c, "GET", SF2_DBS "//operations", NULL, "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "database resource must be projects/{project}/databases/{database}"));
    sf_close(&c);
  }
}

/* Reference `admin/rest.rs` `parse_create` (production's order of refusals), `create_database`, `operations.rs`
 * `record` (a finished operation with a 62-character id) and `catalog.rs` `create`. A created database is served by
 * the data plane under the strict profile. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_database_create(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    char text[512];
    static const char k_rule[] = "database_id should be 4-63 characters, and valid characters are /[a-z][0-9]-/";
    static const char *const k_bad_ids[] = {NULL, "", "Bad_Id", "ab", "abc-", "-abc", "1abc",
                                            "abcdefghij0123456789abcdefghij0123456789abcdefghij0123456789abcd"};
    for (size_t i = 0U; i < sizeof(k_bad_ids) / sizeof(k_bad_ids[0]); i++) {
      char q[128] = {0};
      if (k_bad_ids[i] != NULL) snprintf(q, sizeof(q), "databaseId=%s", k_bad_ids[i]);
      CHECK(sf2_admin(&c, "POST", SF2_DBS, q, "owner", SF2_NATIVE, &rb) == 400U);
      CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", k_rule));
    }
    /* `(default)` passes the id rule and already exists. */
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcdef01-2345-6789-abcd-ef0123456789", "owner", SF2_NATIVE, &rb) == 400U);
    CHECK(fsc_has(rb, "database_id must not be UUID"));
    CHECK(femu_fs_database_id_creatable(femu_slice_from_cstr("abcdef01-2345-6789-abcd-ef012345678g")));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=(default)", "owner", SF2_NATIVE, &rb) == 409U);
    CHECK(sf2_is_error(rb, 409U, "ALREADY_EXISTS", "Database already exists. Please use another database_id"));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner", "{\"type\":\"FIRESTORE_NATIVE\"}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "location_id must be specified when creating a database."));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner", "{\"locationId\":\"\",\"type\":\"FIRESTORE_NATIVE\"}",
                    &rb) == 400U);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner", "{\"locationId\":\"us-central1\"}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "database type must be set."));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"DATABASE_TYPE_UNSPECIFIED\"}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "database type must be set."));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"nowhere-1\",\"type\":\"FIRESTORE_NATIVE\"}", &rb) == 403U);
    CHECK(sf2_is_error(rb, 403U, "PERMISSION_DENIED", "Permission denied on 'locations/nowhere-1' (or it may not exist)."));
    /* An enum value production does not know names the field, with a BadRequest detail. */
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"databaseEdition\":\"PREMIUM\"}",
                    &rb) == 400U);
    CHECK(fsc_is(rb, "{\"error\":{\"code\":400,\"message\":\"Invalid value at 'database.database_edition' "
                     "(type.googleapis.com/google.firestore.admin.v1.Database.DatabaseEdition), \\\"PREMIUM\\\"\","
                     "\"status\":\"INVALID_ARGUMENT\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\","
                     "\"fieldViolations\":[{\"field\":\"database.database_edition\",\"description\":\"Invalid value at "
                     "'database.database_edition' (type.googleapis.com/google.firestore.admin.v1.Database.DatabaseEdition), "
                     "\\\"PREMIUM\\\"\"}]}]}}"));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"SPANNER\"}", &rb) == 400U);
    CHECK(fsc_has(rb, "Invalid value at 'database.type' (type.googleapis.com/google.firestore.admin.v1.Database.DatabaseType), "
                      "\\\"SPANNER\\\""));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"concurrencyMode\":\"NOPE\"}", &rb) == 400U);
    CHECK(fsc_has(rb, "'database.concurrency_mode'") && fsc_has(rb, "Database.ConcurrencyMode), \\\"NOPE\\\""));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"deleteProtectionState\":7}", &rb) == 400U);
    CHECK(fsc_has(rb, "Database.DeleteProtectionState), 7\""));
    /* A customer-managed key and resource tags cannot be satisfied locally. */
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"cmekConfig\":{\"kmsKeyName\":\"k\"}}",
                    &rb) == 429U);
    CHECK(fsc_has(rb, "\"status\":\"RESOURCE_EXHAUSTED\"") && fsc_has(rb, "google.rpc.QuotaFailure"));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"tags\":{\"tagKeys/1\":\"tagValues/1\"}}",
                    &rb) == 400U);
    CHECK(fsc_has(rb, "INVALID_ARGUMENT: field [tags.tagKey] has issue"));
    /* Empty tags and a null key are no binding. */
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner",
                    "{\"locationId\":\"nam5\",\"type\":\"FIRESTORE_NATIVE\",\"tags\":{},\"cmekConfig\":null,"
                    "\"concurrencyMode\":\"OPTIMISTIC\",\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\"}",
                    &rb) == 200U);
    CHECK(sf2_json_str(rb, NULL, "name", &c.arena, text, sizeof(text)));
    CHECK(strncmp(text, "projects/p1/databases/abcd/operations/", 38U) == 0 && strlen(text) == 38U + 62U);
    CHECK(fsc_has(rb, "\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.CreateDatabaseMetadata\"}"));
    CHECK(fsc_has(rb, "\"done\":true"));
    CHECK(fsc_has(rb, "\"response\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.Database\",\"name\":"
                      "\"projects/p1/databases/abcd\""));
    CHECK(fsc_has(rb, "\"locationId\":\"nam5\"") && fsc_has(rb, "\"concurrencyMode\":\"OPTIMISTIC\""));
    CHECK(fsc_has(rb, "\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\""));
    /* The operation reads back as it was answered. */
    char op[200];
    snprintf(op, sizeof(op), "/v1/%s", text);
    CHECK(sf2_admin(&c, "GET", op, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"done\":true") && fsc_has(rb, "CreateDatabaseMetadata"));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner", SF2_NATIVE, &rb) == 409U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/abcd", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"freeTier\":false"));
    /* Datastore mode and Enterprise editions are recorded as asked. */
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=dsmode", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"DATASTORE_MODE\"}", &rb) == 200U);
    CHECK(fsc_has(rb, "\"type\":\"DATASTORE_MODE\"") && fsc_has(rb, "\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_DISABLED\""));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=ent1", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"databaseEdition\":\"ENTERPRISE\"}",
                    &rb) == 200U);
    CHECK(fsc_has(rb, "\"databaseEdition\":\"ENTERPRISE\"") && fsc_has(rb, "\"concurrencyMode\":\"OPTIMISTIC\""));
    CHECK(fsc_has(rb, "\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_DISABLED\""));
    CHECK(fsc_has(rb, "\"mongodbCompatibleDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\""));
    /* The data plane serves a created Native database under either profile. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF2_DBS "/abcd/documents/c/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
    const char *msg = NULL;
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/abcd/documents/c/a", &msg) == 0U);
    /* Another project does not see it. */
    CHECK(sf2_admin(&c, "GET", "/v1/projects/p2/databases/abcd", NULL, "owner", NULL, &rb) == 404U);
    sf_close(&c);
  }
}

/* Reference `admin/rest.rs` `patch_database` / `update_mask` and `delete_database`, `operations.rs` (a delete is an
 * operation that never finishes, with a long and a short name), `catalog.rs` `delete` (the tombstone, the 300-second
 * cooldown of the id). Deleting a database removes its documents. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_database_lifecycle(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    char text[512];
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=life",  "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"deleteProtectionState\":"
                    "\"DELETE_PROTECTION_ENABLED\"}",
                    &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", SF2_DBS "/life/documents/c/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
    /* Protected: refused. */
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/life", NULL, "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "FAILED_PRECONDITION",
                       "Cannot delete the database because delete protection state is set to DELETE_PROTECTION_ENABLED."));
    /* The update mask: the paths production updates, refusals in its words. */
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/life", "updateMask=locationId", "owner", "{\"locationId\":\"us-east1\"}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Changing database location is not supported."));
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/life", "updateMask=databaseEdition", "owner", "{}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Changing the edition of a database is not supported."));
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/life", "updateMask=foo", "owner", "{}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Invalid updateMask for database proto."));
    sf_ctx_t pc;
    sf_open(&pc, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    const char *pitr[] = {"BOGUS", "POINT_IN_TIME_RECOVERY_ENABLED", "POINT_IN_TIME_RECOVERY_DISABLED",
                          "POINT_IN_TIME_RECOVERY_ENABLEMENT_UNSPECIFIED"};
    for (unsigned i = 0; i < 4; ++i) {
      char body[256];
      snprintf(body, sizeof(body), "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"pointInTimeRecoveryEnablement\":\"%s\"}", pitr[i]);
      unsigned expected = i == 0 ? 400 : i == 1 ? 501 : 200;
      CHECK(sf2_admin(&pc, "POST", SF2_DBS, i == 3 ? "databaseId=pitru" : "databaseId=pitr", "owner", body, &rb) == expected);
      CHECK(fsc_has(rb, i == 0 ? "database.point_in_time_recovery_enablement" : i == 1 ? "UNIMPLEMENTED" : "\"done\":true"));
      CHECK(sf2_admin(&pc, "PATCH", SF2_DBS "/(default)", "updateMask=pointInTimeRecoveryEnablement", "owner", body, &rb) == expected);
      CHECK(fsc_has(rb, i == 0 ? "INVALID_ARGUMENT" : i == 1 ? "UNIMPLEMENTED" : "\"done\":true"));
    }
    const char *numbers[] = {"0", "1", "2", "3", "1.5", "true", "-1"};
    for (unsigned i = 0; i < sizeof(numbers) / sizeof(numbers[0]); ++i) {
      char body[256], query[48];
      snprintf(query, sizeof(query), "databaseId=pitrnum%u", i);
      snprintf(body, sizeof(body), "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"pointInTimeRecoveryEnablement\":%s}", numbers[i]);
      unsigned expected = i > 2 ? 400 : i == 1 ? 501 : 200;
      const char *result = i > 2 ? "INVALID_ARGUMENT" : i == 1 ? "UNIMPLEMENTED" : "\"done\":true";
      CHECK(sf2_admin(&pc, "POST", SF2_DBS, query, "owner", body, &rb) == expected);
      CHECK(fsc_has(rb, result));
      CHECK(sf2_admin(&pc, "PATCH", SF2_DBS "/(default)", "updateMask=pointInTimeRecoveryEnablement", "owner", body, &rb) == expected);
      CHECK(fsc_has(rb, result));
    }
    CHECK(sf2_admin(&pc, "PATCH", SF2_DBS "/(default)", "updateMask=pointInTimeRecoveryEnablement", "owner", "{}", &rb) == 200U);
    CHECK(fsc_has(rb, "\"done\":true"));
    char prior[64], updated[64];
    CHECK(sf2_admin(&pc, "GET", SF2_DBS "/pitr", NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_json_str(rb, NULL, "updateTime", &pc.arena, prior, sizeof(prior)));
    sf2_advance(&pc, 1000000000LL);
    const char *enabled = "{\"pointInTimeRecoveryEnablement\":\"POINT_IN_TIME_RECOVERY_ENABLED\"}";
    CHECK(sf2_admin(&pc, "PATCH", SF2_DBS "/pitr", NULL, "owner", enabled, &rb) == 501U);
    CHECK(sf2_admin(&pc, "PATCH", SF2_DBS "/pitr", "updateMask=pointInTimeRecoveryEnablement,type", "owner", enabled, &rb) == 501U);
    CHECK(sf2_admin(&pc, "PATCH", SF2_DBS "/pitr", "updateMask=point_in_time_recovery_enablement", "owner",
                    "{\"pointInTimeRecoveryEnablement\":\"POINT_IN_TIME_RECOVERY_DISABLED\"}", &rb) == 200U);
    CHECK(sf2_json_str(rb, "response", "updateTime", &pc.arena, updated, sizeof(updated)) && strcmp(prior, updated) == 0);
    CHECK(fsc_has(rb, "\"pointInTimeRecoveryEnablement\":\"POINT_IN_TIME_RECOVERY_DISABLED\""));
    const char *masks[] = {"updateMask=pointInTimeRecoveryEnablement,type",
                           "updateMask=pointInTimeRecoveryEnablement,deleteProtectionState",
                           "updateMask=pointInTimeRecoveryEnablement,concurrencyMode",
                           "updateMask=pointInTimeRecoveryEnablement,realtimeUpdatesMode", "updateMask=type"};
    for (size_t j = 0; j < sizeof(masks) / sizeof(masks[0]); ++j) {
      sf2_advance(&pc, 1000000000LL);
      CHECK(sf2_admin(&pc, "PATCH", SF2_DBS "/pitr", masks[j], "owner", j == 4 ? enabled : "{}", &rb) == 200U);
      CHECK(sf2_json_str(rb, "response", "updateTime", &pc.arena, updated, sizeof(updated)) && strcmp(prior, updated) != 0);
      strcpy(prior, updated);
    }
    sf2_advance(&pc, 1000000000LL);
    CHECK(sf2_admin(&pc, "PATCH", SF2_DBS "/pitr", NULL, "owner", "{\"concurrencyMode\":\"OPTIMISTIC\"}", &rb) == 200U);
    CHECK(sf2_json_str(rb, "response", "updateTime", &pc.arena, updated, sizeof(updated)) && strcmp(prior, updated) != 0);
    sf_close(&pc);
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/zzzz", "updateMask=deleteProtectionState", "owner",
                    "{\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\"}", &rb) == 404U);
    CHECK(sf2_is_error(rb, 404U, "NOT_FOUND", "Requested database was not found."));
    /* A type change needs an empty database. */
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/life", "updateMask=type", "owner", "{\"type\":\"DATASTORE_MODE\"}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "FAILED_PRECONDITION",
                       "A document with key '/c/a' exists in the database. The database must be empty to make this change. "
                       "Delete this document and try again."));
    sf2_advance(&c, 5000000000LL);
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/life", "updateMask=deleteProtectionState,concurrency_mode", "owner",
                    "{\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\",\"concurrencyMode\":\"OPTIMISTIC\"}",
                    &rb) == 200U);
    CHECK(fsc_has(rb, "UpdateDatabaseMetadata") && fsc_has(rb, "\"done\":true"));
    CHECK(fsc_has(rb, "\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\"") && fsc_has(rb, "\"concurrencyMode\":\"OPTIMISTIC\""));
    uint8_t request[128];
    size_t len = fsc_pb_str(request, 0U, 1U, "projects/p1/databases/life");
    const char *message = NULL;
    CHECK(sf_grpc(&c, "BeginTransaction", "Bearer owner", request, len, &message) == 0U);
    CHECK(c.svc.txs[0].optimistic);
    const uint8_t options[] = {0x12, 4, 0x1a, 2, 0x10, 2};
    memcpy(request + len, options, sizeof(options));
    CHECK(sf_grpc(&c, "BeginTransaction", "Bearer owner", request, len + sizeof(options), &message) == 0U);
    CHECK(!c.svc.txs[1].optimistic);
    /* Without a mask every field given applies. */
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/life", NULL, "owner", "{\"concurrencyMode\":\"PESSIMISTIC\"}", &rb) == 200U);
    CHECK(c.svc.txs[0].optimistic);
    request[len + sizeof(options) - 1U] = 1U;
    CHECK(sf_grpc(&c, "BeginTransaction", "Bearer owner", request, len + sizeof(options), &message) == 0U);
    CHECK(c.svc.txs[2].optimistic);
    CHECK(sf_grpc(&c, "BeginTransaction", "Bearer owner", request, len, &message) == 0U);
    CHECK(!c.svc.txs[3].optimistic);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/life", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"concurrencyMode\":\"PESSIMISTIC\""));
    CHECK(fsc_has(rb, "\"updateTime\":\"2026-") && !fsc_has(rb, "deleteTime"));
    char uid[64], etag[64];
    CHECK(sf2_json_str(rb, NULL, "uid", &c.arena, uid, sizeof(uid)));
    CHECK(sf2_json_str(rb, NULL, "etag", &c.arena, etag, sizeof(etag)));
    /* An etag: malformed is INTERNAL, a well-formed one of a live database is stale (ABORTED). */
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/life", "etag=abc", "owner", NULL, &rb) == 500U);
    CHECK(sf2_is_error(rb, 500U, "INTERNAL", "Internal error encountered."));
    char q[128];
    snprintf(q, sizeof(q), "etag=%s", etag);
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/life", q, "owner", NULL, &rb) == 409U);
    CHECK(sf2_is_error(rb, 409U, "ABORTED", "There are concurrent database changes, please try again."));

    /* The delete: an unfinished operation whose answer carries the tombstone. */
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/life", NULL, "owner", NULL, &rb) == 200U);
    CHECK(!fsc_has(rb, "\"done\""));
    CHECK(fsc_has(rb, "DeleteDatabaseMetadata") && fsc_has(rb, "\"deleteTime\":\"") && fsc_has(rb, "\"previousId\":\"life\""));
    CHECK(sf2_json_str(rb, NULL, "name", &c.arena, text, sizeof(text)));
    CHECK(strncmp(text, "projects/p1/databases/life/operations/", 38U) == 0 && strlen(text) == 38U + 42U);
    char long_op[200], short_op[200];
    snprintf(long_op, sizeof(long_op), "/v1/%s", text);
    snprintf(short_op, sizeof(short_op), "/v1/%.*s", (int)(strlen(text) - 18U), text);
    /* Read back, it names the short id and its response only the type. */
    CHECK(sf2_admin(&c, "GET", long_op, NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_json_str(rb, NULL, "name", &c.arena, text, sizeof(text)) && strcmp(text, short_op + 4) == 0);
    CHECK(fsc_has(rb, "\"response\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.Database\"}"));
    CHECK(sf2_admin(&c, "GET", short_op, NULL, "owner", NULL, &rb) == 200U);
    /* Gone: get, patch and delete again are NOT_FOUND; the documents are gone with it. */
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/life", NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_is_error(rb, 404U, "NOT_FOUND", "Requested database was not found."));
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/life", NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_is_error(rb, 404U, "NOT_FOUND", "Requested database was not found."));
    const char *msg = NULL;
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/life/documents/c/a", &msg) == 5U);
    /* Listed under its uid with `showDeleted=true` only. */
    CHECK(sf2_admin(&c, "GET", SF2_DBS, NULL, "owner", NULL, &rb) == 200U);
    CHECK(!fsc_has(rb, "databases/life"));
    CHECK(sf2_admin(&c, "GET", SF2_DBS, "showDeleted=true", "owner", NULL, &rb) == 200U);
    snprintf(text, sizeof(text), "\"name\":\"projects/p1/databases/%s\"", uid);
    CHECK(fsc_has(rb, text) && fsc_has(rb, "\"previousId\":\"life\"") && fsc_has(rb, "\"freeTier\":false"));
    /* The id cools down for 300 seconds. */
    sf2_advance(&c, 100000000000LL);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=life", "owner", SF2_NATIVE, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "FAILED_PRECONDITION",
                       "Database ID 'life' is not available in project 'p1'. Please retry in 200 seconds."));
    sf2_advance(&c, 200000000000LL);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=life", "owner", SF2_NATIVE, &rb) == 200U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/life", NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_json_str(rb, NULL, "uid", &c.arena, text, sizeof(text)) && strcmp(text, uid) != 0);
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/life/documents/c/a", &msg) == 5U);
    CHECK(msg != NULL && strstr(msg, "not found") != NULL);
    /* `(default)` can be deleted too; the data plane then refuses it under either profile. */
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/(default)", NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf_grpc_get(&c, "Bearer owner", FSC_NAME "/c/a", &msg) == 5U);
    CHECK(msg != NULL && strstr(msg, "does not exist") != NULL);
    sf_close(&c);
  }
}

#define SF2_IDX SF2_DBS "/(default)/collectionGroups/items/indexes"
#define SF2_COMPOSITE                                                                                                   \
  "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\","   \
  "\"order\":\"DESCENDING\"}]}"

/* The id of the index an index operation names (`metadata.index`), and the operation's path. */
static void sf2_index_of(sf_ctx_t *c, femu_slice_t op, char *index_path, size_t icap, char *op_path, size_t ocap) {
  char text[600];
  CHECK(sf2_json_str(op, "metadata", "index", &c->arena, text, sizeof(text)));
  CHECK((size_t)snprintf(index_path, icap, "/v1/%s", text) < icap);
  CHECK(sf2_json_str(op, NULL, "name", &c->arena, text, sizeof(text)));
  CHECK((size_t)snprintf(op_path, ocap, "/v1/%s", text) < ocap);
}

/* Reference `admin/index_rest.rs` (`parse_index`, `create_index`, `route`, `operation_json`) and `indexes.rs` (the
 * registry, the 1.5-second build, `with_implied_name`, `is_index_id`): an index builds, then serves; its operation
 * follows it. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_indexes(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    char text[600], index_path[600], op_path[600], first_id[64];
    CHECK(sf2_admin(&c, "GET", SF2_IDX, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_is(rb, "{}"));
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner", SF2_COMPOSITE, &rb) == 200U);
    CHECK(!fsc_has(rb, "\"done\""));
    CHECK(fsc_has(rb, "\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.IndexOperationMetadata\","
                      "\"startTime\":\""));
    CHECK(fsc_has(rb, "\"state\":\"INITIALIZING\""));
    sf2_index_of(&c, rb, index_path, sizeof(index_path), op_path, sizeof(op_path));
    CHECK(strncmp(index_path, "/v1/projects/p1/databases/(default)/collectionGroups/items/indexes/", 67U) == 0);
    CHECK((size_t)snprintf(first_id, sizeof(first_id), "%s", index_path + 67) < sizeof(first_id));
    CHECK(strlen(first_id) == 12U && first_id[0] == 'C');
    CHECK(strncmp(op_path, "/v1/projects/p1/databases/(default)/operations/", 47U) == 0 && strlen(op_path) == 47U + 88U);
    /* The same definition again names the existing index. */
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner", SF2_COMPOSITE, &rb) == 409U);
    snprintf(text, sizeof(text), "index already exists with index ID = %s", first_id);
    CHECK(sf2_is_error(rb, 409U, "ALREADY_EXISTS", text));
    /* Production's refusals of a definition. */
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                    "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"}]}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "this index is not necessary, configure using single field index controls"));
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                    "{\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"ASCENDING\"}]}",
                    &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "query_scope must be specified."));
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner", "{\"queryScope\":\"DATABASE\",\"fields\":[]}", &rb) == 400U);
    CHECK(fsc_has(rb, "Invalid value at 'index.query_scope' (type.googleapis.com/google.firestore.admin.v1.Index.QueryScope), "
                      "\\\"DATABASE\\\"") && fsc_has(rb, "google.rpc.BadRequest"));
    /* The admin endpoint caps only the echoed scope, before adding the closing quote. */
    for (size_t len = 199; len <= 201; len++) {
      char scope[202], request[256], expected[256];
      memset(scope, 'x', len);
      scope[len] = 0;
      snprintf(request, sizeof(request), "{\"queryScope\":\"%s\",\"fields\":[]}", scope);
      CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner", request, &rb) == 400U);
      scope[200] = 0;
      snprintf(expected, sizeof(expected), "Index.QueryScope), \\\"%s\\\"", scope);
      CHECK(fsc_has(rb, expected));
    }
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                    "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\",\"arrayConfig\":"
                    "\"CONTAINS\"},{\"fieldPath\":\"b\",\"order\":\"ASCENDING\"}]}",
                    &rb) == 400U);
    CHECK(fsc_has(rb, "\"message\":\"Invalid value at 'index.fields[0]' (oneof), oneof field 'value_mode' is already set. "
                      "Cannot set 'arrayConfig'\""));
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                    "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\"},{\"fieldPath\":\"b\",\"order\":\"ASCENDING\"}]}",
                    &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "index field value_mode must be specified."));
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                    "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a.\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\","
                    "\"order\":\"ASCENDING\"}]}",
                    &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Invalid field path: a."));
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                    "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\",\"arrayConfig\":\"CONTAINS\"},"
                    "{\"fieldPath\":\"b\",\"arrayConfig\":\"CONTAINS\"}]}",
                    &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "a composite index may contain only one array field"));
    CHECK(sf2_admin(&c, "POST", SF2_DBS "/(default)/collectionGroups/__bad__/indexes", NULL, "owner", SF2_COMPOSITE, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Invalid collection group id."));
    /* A collection-group array index and a vector index (one field is enough for a vector). */
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                    "{\"queryScope\":\"COLLECTION_GROUP\",\"fields\":[{\"fieldPath\":\"tags\",\"arrayConfig\":\"CONTAINS\"},"
                    "{\"fieldPath\":\"b\",\"order\":\"ASCENDING\"}]}",
                    &rb) == 200U);
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                    "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"v\",\"vectorConfig\":{\"dimension\":2,"
                    "\"flat\":{}}}]}",
                    &rb) == 200U);

    /* While it builds: CREATING, with the implied `__name__` in the direction of the last field. */
    CHECK(sf2_admin(&c, "GET", index_path, NULL, "owner", NULL, &rb) == 200U);
    snprintf(text, sizeof(text),
             "{\"name\":\"projects/p1/databases/(default)/collectionGroups/items/indexes/%s\",\"queryScope\":\"COLLECTION\","
             "\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"DESCENDING\"},"
             "{\"fieldPath\":\"__name__\",\"order\":\"DESCENDING\"}],\"state\":\"CREATING\",\"density\":\"SPARSE_ALL\"}",
             first_id);
    if (!fsc_is(rb, text)) fprintf(stderr, "got %.*s\n", (int)rb.len, (const char *)rb.ptr);
    CHECK(fsc_is(rb, text));
    CHECK(sf2_admin(&c, "GET", SF2_IDX, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "{\"indexes\":[{") && fsc_has(rb, "\"fieldPath\":\"tags\",\"arrayConfig\":\"CONTAINS\""));
    CHECK(fsc_has(rb, "\"queryScope\":\"COLLECTION_GROUP\""));
    CHECK(fsc_has(rb, "{\"fieldPath\":\"__name__\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"v\",\"vectorConfig\":{\"dimension\":2,"
                      "\"flat\":{}}}"));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/collectionGroups/-/indexes", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, first_id));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/collectionGroups/other/indexes", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_is(rb, "{}"));
    CHECK(sf2_admin(&c, "GET", op_path, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"state\":\"INITIALIZING\"") && !fsc_has(rb, "\"done\""));
    /* Index operations cannot be cancelled; a running one cannot be deleted. */
    snprintf(text, sizeof(text), "%s:cancel", op_path);
    CHECK(sf2_admin(&c, "POST", text, NULL, "owner", "{}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "CancelOperation is not supported for operation type BUILD_INDEX."));
    CHECK(sf2_admin(&c, "DELETE", op_path, NULL, "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "FAILED_PRECONDITION", "Precondition check failed."));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=done%3Dfalse", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "{\"operations\":[{"));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=done=true", "owner", NULL, &rb) == 200U);
    CHECK(fsc_is(rb, "{}"));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=state=x", "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Error evaluating filter: Unsupported filter state=x."));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=done", "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Error evaluating filter: Filtering does not support GLOBAL comparator done."));

    /* After the build: READY, and the operation is done with the index as its response. */
    sf2_advance(&c, 1500000000LL);
    CHECK(sf2_admin(&c, "GET", index_path, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"state\":\"READY\""));
    CHECK(sf2_admin(&c, "GET", op_path, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"state\":\"SUCCESSFUL\"") && fsc_has(rb, "\"done\":true") && fsc_has(rb, "\"endTime\":\""));
    CHECK(fsc_has(rb, "\"progressDocuments\":{}"));
    CHECK(fsc_has(rb, "\"response\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.Index\""));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=done=true", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "{\"operations\":[{"));
    /* A finished operation can be deleted (then it is gone), and cannot be cancelled. */
    CHECK(sf2_admin(&c, "DELETE", op_path, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_is(rb, "{}"));
    CHECK(sf2_admin(&c, "GET", op_path, NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_is_error(rb, 404U, "NOT_FOUND", "Requested entity was not found."));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations/nothing", NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_is_error(rb, 404U, "NOT_FOUND", "Operation does not exist"));
    CHECK(sf2_admin(&c, "POST", SF2_DBS "/(default)/operations/nothing:cancel", NULL, "owner", "{}", &rb) == 404U);
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/(default)/operations/nothing", NULL, "owner", NULL, &rb) == 404U);

    /* Get and delete by id: a malformed id, the wrong group, a deleted index. */
    CHECK(sf2_admin(&c, "GET", SF2_IDX "/not-an-index", NULL, "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Invalid index resource id \"not-an-index\"."));
    snprintf(text, sizeof(text), SF2_DBS "/(default)/collectionGroups/other/indexes/%s", first_id);
    CHECK(sf2_admin(&c, "GET", text, NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_is_error(rb, 404U, "NOT_FOUND", "index not found."));
    snprintf(text, sizeof(text), SF2_DBS "/(default)/collectionGroups/-/indexes/%s", first_id);
    CHECK(sf2_admin(&c, "GET", text, NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_admin(&c, "DELETE", index_path, NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_is(rb, "{}"));
    CHECK(sf2_admin(&c, "GET", index_path, NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_admin(&c, "DELETE", index_path, NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/collectionGroups/-/indexes", NULL, "owner", NULL, &rb) == 200U);
    CHECK(!fsc_has(rb, first_id));
    /* Created again, it is a new index. */
    CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner", SF2_COMPOSITE, &rb) == 200U);
    sf2_index_of(&c, rb, index_path, sizeof(index_path), op_path, sizeof(op_path));
    CHECK(strcmp(index_path + 67, first_id) != 0);

    /* A database that does not exist has no indexes and no operations. */
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/zzzz/collectionGroups/-/indexes", NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_is_error(rb, 404U, "NOT_FOUND", "Project 'p1' or database 'zzzz' does not exist."));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/zzzz/operations", NULL, "owner", NULL, &rb) == 404U);
    CHECK(sf2_admin(&c, "POST", SF2_DBS "/zzzz/collectionGroups/items/indexes", NULL, "owner", SF2_COMPOSITE, &rb) == 404U);
    /* Deleting the database drops its indexes. */
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("idxdb")));
    CHECK(sf2_admin(&c, "POST", SF2_DBS "/idxdb/collectionGroups/items/indexes", NULL, "owner", SF2_COMPOSITE, &rb) == 200U);
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/idxdb", NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/idxdb/collectionGroups/-/indexes", NULL, "owner", NULL, &rb) == 404U);
    sf_close(&c);
  }
}

/* The composite indexes of a `firestore.indexes.json` are the database's from the start, READY (reference `daemon.rs`
 * 2561 `load_index_file`, `indexes.rs` `configured_view`); deleting one withdraws it. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_configured_indexes(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  char err[512] = {0};
  static const char k_file[] =
      "{\"indexes\":[{\"collectionGroup\":\"items\",\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\","
      "\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"DESCENDING\"}]},"
      "{\"collectionId\":\"tags\",\"fields\":[{\"fieldPath\":\"t\",\"arrayConfig\":\"CONTAINS\"},{\"fieldPath\":\"n\","
      "\"order\":\"ASCENDING\"}]}],\"fieldOverrides\":[]}";
  CHECK(femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(k_file),
                                        "firestore.indexes.json", err, sizeof(err)));
  const femu_fs_index_def_t *defs = NULL;
  CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("(default)"), &defs) == 2U);
  CHECK(strcmp(defs[0].collection_group, "items") == 0 && !defs[0].collection_group_scope && defs[0].field_count == 2U);
  CHECK(strcmp(defs[0].fields[1].path, "b") == 0 && defs[0].fields[1].mode == FEMU_FS_INDEX_DESCENDING);
  CHECK(strcmp(defs[1].collection_group, "tags") == 0 && defs[1].fields[0].mode == FEMU_FS_INDEX_CONTAINS);
  CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("other"), &defs) == 0U);
  femu_slice_t rb;
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/collectionGroups/-/indexes", NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "\"state\":\"READY\"") && !fsc_has(rb, "CREATING"));
  CHECK(fsc_has(rb, "collectionGroups/items/indexes/") && fsc_has(rb, "collectionGroups/tags/indexes/"));
  /* The same definition through the Admin API names the configured index. */
  CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner", SF2_COMPOSITE, &rb) == 409U);
  CHECK(fsc_has(rb, "index already exists with index ID = C"));
  char text[600];
  CHECK(sf2_admin(&c, "GET", SF2_IDX, NULL, "owner", NULL, &rb) == 200U);
  CHECK(sf2_json_str(rb, NULL, "indexes", &c.arena, text, sizeof(text)) == false);
  /* Withdrawn by a delete. */
  {
    femu_json_val_t root;
    CHECK(femu_json_parse(rb, &c.arena, &root) == FEMU_JSON_OK);
    const femu_json_val_t *list = femu_json_object_get(&root, femu_slice_from_cstr("indexes"));
    CHECK(list != NULL && list->kind == FEMU_JSON_ARRAY && list->u.array_val.count == 1U);
    const femu_json_val_t *name = femu_json_object_get(&list->u.array_val.items[0], femu_slice_from_cstr("name"));
    CHECK(name != NULL && name->kind == FEMU_JSON_STRING);
    snprintf(text, sizeof(text), "/v1/%.*s", (int)name->u.str_val.len, (const char *)name->u.str_val.ptr);
  }
  CHECK(sf2_admin(&c, "DELETE", text, NULL, "owner", NULL, &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_IDX, NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_is(rb, "{}"));
  /* The file's refusals. */
  static const struct {
    const char *text;
    const char *want;
  } k_bad[] = {
      {"[", "i.json: the file does not parse as JSON at line 1; check commas, quotes and comments"},
      {"{\n\n]", "i.json: the file does not parse as JSON at line 3; check commas, quotes and comments"},
      {"[]", "i.json: the file must hold a JSON object"},
      {"{\"indexes\":[{\"fields\":[]}]}", "index without collectionGroup"},
      {"{\"indexes\":[{\"collectionGroup\":\"\",\"fields\":[]}]}", "index without collectionGroup"},
      {"{\"indexes\":[{\"collectionGroup\":\"g\",\"queryScope\":\"DATABASE\"}]}", "unsupported queryScope DATABASE"},
      {"{\"indexes\":[{\"collectionGroup\":\"g\",\"fields\":[{\"order\":\"ASCENDING\"}]}]}", "index field without fieldPath"},
      {"{\"indexes\":[{\"collectionGroup\":\"g\",\"fields\":[{\"fieldPath\":\"a\",\"arrayConfig\":\"CONTAINS\"},"
       "{\"fieldPath\":\"b\",\"arrayConfig\":\"CONTAINS\"}]}]}",
       "i.json: a composite index may contain only one array field"},
  };
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    CHECK(!femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(k_bad[i].text),
                                           "i.json", err, sizeof(err)));
    if (strcmp(err, k_bad[i].want) != 0) fprintf(stderr, "case %zu: %s\n", i, err);
    CHECK(strcmp(err, k_bad[i].want) == 0);
  }
  /* A short fallback buffer must retain the cause even when the field cannot fit. */
  {
    char field[20001], doc[20200];
    memset(field, 'x', sizeof(field) - 1);
    field[sizeof(field) - 1] = 0;
    snprintf(doc, sizeof(doc), "{\"fieldOverrides\":[{\"collectionGroup\":\"g\",\"fieldPath\":\"%s\",\"ttl\":true}]}", field);
    CHECK(!femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(doc),
                                           "i.json", err, sizeof(err)));
    CHECK(strstr(err, "Must contain \"indexes\"") != NULL);
    sf_ctx_t emulator;
    sf_open(&emulator, FEMU_PROFILE_EMULATOR);
    CHECK(!femu_fs_admin_configure_indexes(&emulator.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(doc),
                                           "i.json", err, sizeof(err)));
    CHECK(strstr(err, "segment 0 is 20000 bytes, maximum is 1500") != NULL);
    sf_close(&emulator);
  }
  /* A failed load keeps the earlier configuration. */
  CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("(default)"), &defs) == 2U);
  sf_close(&c);
  /* Large projects can load distinct composite indexes in either profile. */
  size_t cap = 1024U * 160U + 64U;
  char *big = (char *)malloc(cap);
  CHECK(big != NULL);
  size_t n = (size_t)snprintf(big, cap, "{\"indexes\":[");
  for (unsigned i = 0U; i < 1024U; i++) {
    n += (size_t)snprintf(big + n, cap - n, "%s{\"collectionGroup\":\"g%u\",\"fields\":[{\"fieldPath\":\"a\","
                         "\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"DESCENDING\"}]}", i == 0U ? "" : ",", i);
    CHECK(n < cap - 2U);
  }
  snprintf(big + n, cap - n, "]}");
  for (int strict = 0; strict < 2; strict++) {
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    CHECK(femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(big),
                                          "firestore.indexes.json", err, sizeof(err)));
    CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("(default)"), &defs) == 1024U);
    femu_slice_t db = femu_slice_from_cstr("(default)");
    const char *bad[] = {"", ",\"feilds\":[]", ",\"fields\":{}", ",\"fields\":null"};
    for (size_t i = 0; i < sizeof(bad)/sizeof(*bad); ++i) {
      char invalid[128];
      snprintf(invalid, sizeof(invalid), "{\"indexes\":[{\"collectionGroup\":\"notes\"%s}]}", bad[i]);
      CHECK(!femu_fs_admin_configure_indexes(&c.svc, db, femu_slice_from_cstr(invalid), "i.json", err, sizeof(err)));
      CHECK(strstr(err, "Must contain \"fields\""));
      CHECK(femu_fs_admin_configured_indexes(&c.svc, db, &defs) == 1024U);
    }
    const char *single = "{\"indexes\":[{\"collectionGroup\":\"notes\",\"queryScope\":\"COLLECTION_GROUP\","
                         "\"fields\":[{\"fieldPath\":\"owner\",\"order\":\"ASCENDING\"}]}]}";
    CHECK(femu_fs_admin_configure_indexes(&c.svc, db, femu_slice_from_cstr(single), "i.json", err, sizeof(err)) == !strict);
    if (strict) CHECK(strstr(err, "this index is not necessary, configure using single field index controls"));
    CHECK(femu_fs_admin_configured_indexes(&c.svc, db, &defs) == (strict ? 1024U : 1U));
    const char *search = "{\"indexes\":[{\"collectionGroup\":\"notes\",\"fields\":[{\"fieldPath\":\"title\","
                         "\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}]}]}";
    CHECK(femu_fs_admin_configure_indexes(&c.svc, db, femu_slice_from_cstr(search), "i.json", err, sizeof(err)));
    CHECK(femu_fs_admin_configured_indexes(&c.svc, db, &defs) == 0U);
    sf_close(&c);
  }
  free(big);
}

/* Reference `local.rs` `admin_refusal`: the data plane refuses a Datastore-mode database and an Enterprise database
 * without Firestore data access, in production's words; a deleted database that existed without a create is
 * NOT_FOUND under either profile. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_data_plane(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    const char *msg = NULL;
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=dsdb", "owner", "{\"locationId\":\"us-central1\",\"type\":\"DATASTORE_MODE\"}",
                    &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", SF2_DBS "/dsdb/documents/c/d", "", "owner", NULL, &rb) == 400U);
    CHECK(fsc_has(rb, "The Cloud Firestore API is not available for Firestore in Datastore Mode database "
                      "projects/p1/databases/dsdb."));
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/dsdb/documents/c/d", &msg) == 9U);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=entdb", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"databaseEdition\":\"ENTERPRISE\"}", &rb) == 200U);
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/entdb/documents/c/d", &msg) == 9U);
    CHECK(msg != NULL && strncmp(msg, "Access to this database via the Firestore in Native mode API is disabled.", 73U) == 0);
    /* A declared database, deleted. */
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("decl")));
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/decl/documents/c/d", &msg) == 5U);
    CHECK(msg != NULL && strstr(msg, "not found") != NULL);
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/decl", NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/decl/documents/c/d", &msg) == 5U);
    CHECK(msg != NULL && strncmp(msg, "The database decl does not exist for project p1", 47U) == 0);
    /* Another project's `decl` is untouched. */
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p2/databases/decl/documents/c/d", &msg) == 5U);
    CHECK(msg != NULL && strstr(msg, "not found") != NULL);
    sf_close(&c);
  }
}

/* The Admin API on the data port: the server's extra HTTP/1 route table carries it (`femu_server.h` "Extra Routes"),
 * before the Firestore REST routes, with the data port's CORS headers. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_server_route(void) {
  for (int strict = 0; strict <= 1; strict++) {
    femu_profile_t prof;
    femu_profile_init(&prof);
    femu_profile_set(&prof, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_profile_set_production_exact(&prof, false);
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "p1";
    cfg.pinned_clock = true;
    cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    cfg.profile = &prof;
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    const uint16_t fport = srv.bound_firestore_port;
    uint8_t resp[16384];
    sf_owner_http(&srv, fport, "GET", "/v1/projects/p1/databases/(default)", "", resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "200 OK") != NULL);
    CHECK(strstr((const char *)resp, "\"name\":\"projects/p1/databases/(default)\"") != NULL);
    CHECK(strstr((const char *)resp, "Content-Type: application/json") != NULL);
    sf_owner_http(&srv, fport, "POST", "/v1/projects/p1/databases?databaseId=srvdb", SF2_NATIVE, resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "200 OK") != NULL && strstr((const char *)resp, "CreateDatabaseMetadata") != NULL);
    sf_owner_http(&srv, fport, "PATCH", "/v1/projects/p1/databases/srvdb/documents/c/a", "{\"fields\":{}}", resp,
                  sizeof(resp));
    CHECK(strstr((const char *)resp, "200 OK") != NULL);
    sf_owner_http(&srv, fport, "POST", "/v1/projects/p1/databases/srvdb/collectionGroups/c/indexes", SF2_COMPOSITE, resp,
                  sizeof(resp));
    CHECK(strstr((const char *)resp, "200 OK") != NULL && strstr((const char *)resp, "INITIALIZING") != NULL);
    /* A refusal keeps production's status line. */
    sf_owner_http(&srv, fport, "GET", "/v1/projects/p1/databases/nope", "", resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "404 Not Found") != NULL);
    CHECK(strstr((const char *)resp, "Project 'p1' or database 'nope' does not exist.") != NULL);
    /* Without the owner: refused. */
    uint8_t anon[4096];
    fsw_http(&srv, fport, "GET", "/v1/projects/p1/databases", "", anon, sizeof(anon));
    CHECK(strstr((const char *)anon, "403 Forbidden") != NULL);
    /* The delete removes the database and its documents. */
    sf_owner_http(&srv, fport, "DELETE", "/v1/projects/p1/databases/srvdb", "", resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "200 OK") != NULL && strstr((const char *)resp, "DeleteDatabaseMetadata") != NULL);
    sf_owner_http(&srv, fport, "GET", "/v1/projects/p1/databases/srvdb/documents/c/a", "", resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "404 Not Found") != NULL);
    /* The document routes still answer as before. */
    sf_owner_http(&srv, fport, "GET", "/v1/projects/p1/databases/(default)/documents/c/none", "", resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "404 Not Found") != NULL);
    femu_server_destroy(&srv);
  }
}

/* --- Query refusals in production's words (reference `query_messages.rs`, `query.rs` `check_standard_limits`) --- */

/* `runQuery` of `where_json` (a filter, or NULL) with `extra` members, on `(default)`; the reply body. */
static uint16_t sf2_run_query(sf_ctx_t *c, const char *query_json, femu_slice_t *rb) {
  char body[8192];
  snprintf(body, sizeof(body), "{\"structuredQuery\":%s}", query_json);
  return fsc_req(&c->svc, &c->arena, c->now, "POST", SF2_DBS "/(default)/documents:runQuery", "", "owner", body, rb);
}

/* The message of the first element of a `runQuery` refusal (`[{"error":{...}}]`). */
static bool sf2_query_refused_with(sf_ctx_t *c, const char *query_json, const char *message) {
  femu_slice_t rb;
  uint16_t st = sf2_run_query(c, query_json, &rb);
  char want[2048];
  char quoted[1800];
  size_t q = 0U;
  for (const char *p = message; *p != '\0' && q + 3U < sizeof(quoted); p++) {
    if (*p == '"' || *p == '\\') quoted[q++] = '\\';
    quoted[q++] = *p;
  }
  quoted[q] = '\0';
  snprintf(want, sizeof(want), "\"message\":\"%s\"", quoted);
  bool ok = st == 400U && fsc_has(rb, want);
  if (!ok) fprintf(stderr, "status %u body %.*s\nwant %s\n", (unsigned)st, (int)rb.len, (const char *)rb.ptr, want);
  return ok;
}

#define SF2_FROM "\"from\":[{\"collectionId\":\"c\"}]"
#define SF2_FF(path, op, value) \
  "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" path "\"},\"op\":\"" op "\",\"value\":" value "}}"

static FEMU_TEST_NOINLINE void test_strict_firestore_2_query_refusal_texts(void) {
  static const struct {
    const char *query;
    const char *message;
  } k_cases[] = {
      {"{" SF2_FROM ",\"where\":" SF2_FF("", "EQUAL", "{\"integerValue\":\"1\"}") "}", "Invalid empty property path string."},
      {"{" SF2_FROM ",\"where\":" SF2_FF("a..b", "EQUAL", "{\"integerValue\":\"1\"}") "}",
       "Invalid property path \"a..b\". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), and quoted "
       "property paths must match regex (`(?:[^`\\\\]|(?:\\\\.))+`)"},
      {"{" SF2_FROM ",\"where\":" SF2_FF("a.", "EQUAL", "{\"integerValue\":\"1\"}") "}",
       "Invalid property path \"a.\". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), and quoted "
       "property paths must match regex (`(?:[^`\\\\]|(?:\\\\.))+`)"},
      {"{" SF2_FROM ",\"where\":" SF2_FF("a[0]", "EQUAL", "{\"integerValue\":\"1\"}") "}", "Invalid property path"},
      {"{" SF2_FROM ",\"where\":" SF2_FF("a.__x__", "EQUAL", "{\"integerValue\":\"1\"}") "}",
       "Invalid reserved name in field path __x__"},
      {"{" SF2_FROM ",\"orderBy\":[{\"field\":{\"fieldPath\":\"__y__\"}}]}", "Invalid reserved name in field path __y__"},
      {"{" SF2_FROM ",\"select\":{\"fields\":[{\"fieldPath\":\"a..b\"}]}}",
       "Invalid property path \"a..b\". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), and quoted "
       "property paths must match regex (`(?:[^`\\\\]|(?:\\\\.))+`)"},
      {"{\"from\":[{\"collectionId\":\"__bad__\"}]}", "Collection id \"__bad__\" is invalid because it is reserved."},
      {"{\"from\":[{\"collectionId\":\"a/b\"}]}", "Collection id \"a/b\" is invalid because it contains \"/\"."},
      {"{" SF2_FROM ",\"where\":" SF2_FF("a", "IN", "{\"integerValue\":\"1\"}") "}", "'IN' requires an ArrayValue."},
      {"{" SF2_FROM ",\"where\":" SF2_FF("a", "NOT_IN", "{\"arrayValue\":{}}") "}", "'NOT_IN' requires an non-empty ArrayValue."},
      {"{" SF2_FROM ",\"where\":" SF2_FF("a", "ARRAY_CONTAINS_ANY", "{\"integerValue\":\"1\"}") "}",
       "'ARRAY_CONTAINS_ANY' requires an ArrayValue."},
      {"{" SF2_FROM ",\"where\":" SF2_FF("__name__", "EQUAL", "{\"integerValue\":\"1\"}") "}",
       "__key__ filter value must be a Key"},
      {"{" SF2_FROM ",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" SF2_FF("a", "NOT_EQUAL",
                                                                                          "{\"integerValue\":\"1\"}") "," SF2_FF("b", "NOT_EQUAL", "{\"integerValue\":\"1\"}") "]}}}",
       "Only a single 'NOT_EQUAL', 'NOT_IN', 'IS_NOT_NAN', or 'IS_NOT_NULL' filter allowed per query."},
      {"{" SF2_FROM ",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" SF2_FF("a", "NOT_IN",
                                                                                          "{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}}") "," SF2_FF("b", "IN", "{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}}") "]}}}",
       "'NOT_IN' cannot be used in the same query with 'IN', 'ARRAY_CONTAINS_ANY' or 'OR'."},
      {"{" SF2_FROM ",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" SF2_FF("a", "ARRAY_CONTAINS",
                                                                                          "{\"integerValue\":\"1\"}") "," SF2_FF("b", "ARRAY_CONTAINS", "{\"integerValue\":\"1\"}") "]}}}",
       "A maximum of 1 'ARRAY_CONTAINS' filter is allowed per disjunction."},
  };
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
      if (!sf2_query_refused_with(&c, k_cases[i].query, k_cases[i].message)) {
        fprintf(stderr, "case %zu (strict=%d)\n", i, strict);
        CHECK(false);
      }
    }
    /* IN with 31 values names the operator; 6 x 6 disjunctions name the count. */
    char values[2048];
    size_t n = (size_t)snprintf(values, sizeof(values), "{\"arrayValue\":{\"values\":[");
    for (int k = 0; k < 31; k++) n += (size_t)snprintf(values + n, sizeof(values) - n, "%s{\"integerValue\":\"%d\"}", k ? "," : "", k);
    snprintf(values + n, sizeof(values) - n, "]}}");
    char query[4096];
    snprintf(query, sizeof(query),
             "{" SF2_FROM ",\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":\"IN\",\"value\":%s}}}", values);
    CHECK(sf2_query_refused_with(&c, query, "'IN' supports up to 30 comparison values."));
    static const char k_six[] =
        "{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"},{\"integerValue\":\"2\"},{\"integerValue\":\"3\"},"
        "{\"integerValue\":\"4\"},{\"integerValue\":\"5\"},{\"integerValue\":\"6\"}]}}";
    snprintf(query, sizeof(query),
             "{" SF2_FROM ",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":["
             "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":\"IN\",\"value\":%s}},"
             "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"b\"},\"op\":\"IN\",\"value\":%s}}]}}}",
             k_six, k_six);
    CHECK(sf2_query_refused_with(&c, query,
                                 "Too many disjunctions after normalization. Result had 36 disjunctions which is more than the maximum of 30"));
    sf_close(&c);
  }
}

/* REST mask diagnostics are shared across profiles. gRPC ListDocuments has its own profile-specific response. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_mask_refusal_texts(void) {
  static const char k_grammar[] =
      "Invalid property path \\\"a..b\\\". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), and quoted "
      "property paths must match regex (`(?:[^`\\\\\\\\]|(?:\\\\\\\\.))+`)";
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", SF2_DBS "/(default)/documents/c", "mask.fieldPaths=a..b", "owner", NULL,
                  &rb) == 400U);
    CHECK(fsc_has(rb, k_grammar));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", SF2_DBS "/(default)/documents/c", "mask.fieldPaths=", "owner", NULL,
                  &rb) == 400U);
    CHECK(fsc_has(rb, "Invalid empty property path string."));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", SF2_DBS "/(default)/documents/c/d", "mask.fieldPaths=a..b", "owner",
                  NULL, &rb) == 400U);
    CHECK(fsc_has(rb, k_grammar));
    /* gRPC ListDocuments with `mask` (7) `{field_paths: "a..b"}`. */
    uint8_t pb[256], mask[32];
    size_t mn = fsc_pb_str(mask, 0U, 1U, "a..b");
    size_t n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
    n = fsc_pb_str(pb, n, 2U, "c");
    pb[n++] = (uint8_t)((7U << 3) | 2U);
    pb[n++] = (uint8_t)mn;
    memcpy(pb + n, mask, mn);
    n += mn;
    const char *msg = NULL;
    CHECK(sf_grpc(&c, "ListDocuments", "Bearer owner", pb, n, &msg) == 3U);
    CHECK(msg != NULL && strcmp(msg, strict ? "Invalid property path \"a..b\". Unquoted property paths must match regex "
                                              "([a-zA-Z_][a-zA-Z_0-9]*), and quoted property paths must match regex "
                                              "(`(?:[^`\\\\]|(?:\\\\.))+`)"
                                            : "Malformed ListDocumentsRequest") == 0);
    sf_close(&c);
  }
}

/* Reference `config.rs` 6651 (`projects.unknownProjects`) and 6608 (`firestore.deletedDatabaseIdCooldownSeconds`). */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_config_projects_and_cooldown(void) {
  static const struct {
    const char *doc;
    bool ok;
    bool refuse;
    bool has_cooldown;
    int64_t cooldown;
    const char *text; /* the error, or the notes */
  } k_rows[] = {
      {"{\"schemaVersion\":1}", true, false, false, 0, ""},
      {"{\"schemaVersion\":1,\"projects\":{\"unknownProjects\":\"refuse\"}}", true, true, false, 0, ""},
      {"{\"schemaVersion\":1,\"projects\":{\"unknownProjects\":\"serve\"}}", true, false, false, 0, ""},
      {"{\"schemaVersion\":1,\"projects\":{\"unknownProjects\":\"refuse\",\"requireDemoPrefix\":false}}", true, true,
       false, 0, ""}, /* `requireDemoPrefix` is read now (test_infra_s3.inc) */
      {"{\"schemaVersion\":1,\"projects\":{\"unknownProjects\":\"Refuse\"}}", false, false, false, 0,
       "projects.unknownProjects must be \"serve\" or \"refuse\""},
      {"{\"schemaVersion\":1,\"projects\":{\"unknownProjects\":true}}", false, false, false, 0,
       "projects.unknownProjects must be \"serve\" or \"refuse\""},
      {"{\"schemaVersion\":1,\"firestore\":{\"deletedDatabaseIdCooldownSeconds\":5}}", true, false, true, 5, ""},
      {"{\"schemaVersion\":1,\"firestore\":{\"deletedDatabaseIdCooldownSeconds\":0}}", true, false, true, 0, ""},
      {"{\"schemaVersion\":1,\"firestore\":{\"deletedDatabaseIdCooldownSeconds\":300}}", true, false, true, 300, ""},
      {"{\"schemaVersion\":1,\"firestore\":{\"deletedDatabaseIdCooldownSeconds\":301}}", false, false, false, 0,
       "firestore.deletedDatabaseIdCooldownSeconds must be a whole number of seconds from 0 to production's 300"},
      {"{\"schemaVersion\":1,\"firestore\":{\"deletedDatabaseIdCooldownSeconds\":-1}}", false, false, false, 0,
       "firestore.deletedDatabaseIdCooldownSeconds must be a whole number of seconds from 0 to production's 300"},
      {"{\"schemaVersion\":1,\"firestore\":{\"deletedDatabaseIdCooldownSeconds\":\"5\"}}", false, false, false, 0,
       "firestore.deletedDatabaseIdCooldownSeconds must be a whole number of seconds from 0 to production's 300"},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    femu_config_t cfg;
    char err[512] = {0}, notes[4096] = {0};
    bool ok = femu_config_parse(femu_slice_from_cstr(k_rows[i].doc), false, "t.json", &cfg, sf2_collect_note, notes, err,
                                sizeof(err));
    if (ok != k_rows[i].ok) fprintf(stderr, "row %zu: %s\n", i, err);
    CHECK(ok == k_rows[i].ok);
    if (!ok) {
      CHECK(strcmp(err, k_rows[i].text) == 0);
      continue;
    }
    CHECK(cfg.profile.refuse_unknown_projects == k_rows[i].refuse);
    CHECK(cfg.has_deleted_database_id_cooldown == k_rows[i].has_cooldown);
    CHECK(cfg.deleted_database_id_cooldown_seconds == k_rows[i].cooldown);
    if (strcmp(notes, k_rows[i].text) != 0) fprintf(stderr, "row %zu notes: %s", i, notes);
    CHECK(strcmp(notes, k_rows[i].text) == 0);
    femu_config_destroy(&cfg);
  }
  /* A profile written after `projects` does not undo it. */
  femu_config_t cfg;
  char err[256] = {0};
  CHECK(femu_config_parse(femu_slice_from_cstr("{\"projects\":{\"unknownProjects\":\"refuse\"},\"schemaVersion\":1,"
                                               "\"profile\":\"strict\"}"),
                          false, "t.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.kind == FEMU_PROFILE_STRICT && cfg.profile.refuse_unknown_projects);
  femu_config_destroy(&cfg);
}

/* The Admin catalog's cooldown of a deleted database id is the configuration's (reference `catalog.rs`
 * `set_deleted_id_cooldown`). */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_cooldown_setting(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  femu_fs_admin_set_deleted_id_cooldown(&c.svc, 5);
  femu_slice_t rb;
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=cool", "owner", SF2_NATIVE, &rb) == 200U);
  CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/cool", NULL, "owner", NULL, &rb) == 200U);
  sf2_advance(&c, 1000000000LL);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=cool", "owner", SF2_NATIVE, &rb) == 400U);
  CHECK(sf2_is_error(rb, 400U, "FAILED_PRECONDITION",
                     "Database ID 'cool' is not available in project 'p1'. Please retry in 4 seconds."));
  sf2_advance(&c, 4000000000LL);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=cool", "owner", SF2_NATIVE, &rb) == 200U);
  /* Zero: the id is free at once; a reset keeps the setting. */
  femu_fs_admin_set_deleted_id_cooldown(&c.svc, 0);
  CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/cool", NULL, "owner", NULL, &rb) == 200U);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=cool", "owner", SF2_NATIVE, &rb) == 200U);
  femu_services_reset_all(&c.svc);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=cool", "owner", SF2_NATIVE, &rb) == 200U);
  CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/cool", NULL, "owner", NULL, &rb) == 200U);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=cool", "owner", SF2_NATIVE, &rb) == 200U);
  sf_close(&c);
}

/* The edges of the firebase.json reader: the error buffer's size, the control-character range, path joining at the
 * buffer's capacity, the truncation of echoed keys, the directory a loaded file's paths follow, the functions
 * codebase choice and the lookup of a database no entry names. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_firebase_json_edges(void) {
  femu_firebase_json_t fb;
  char err[2048] = {0};
  char notes[4096] = {0};
  /* An error buffer of one byte holds the empty string. */
  {
    char one[1] = {'X'};
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("[]"), "firebase.json", "/w", &fb, NULL, NULL, one, 1U));
    CHECK(one[0] == '\0');
  }
  /* A one-byte document that is a NUL byte is refused as such. */
  {
    static const char k_nul[] = {'\0'};
    CHECK(!femu_firebase_json_parse(femu_slice_from_bytes((const uint8_t *)k_nul, 1U), "firebase.json", "/w", &fb, NULL,
                                    NULL, err, sizeof(err)));
    CHECK(strcmp(err, "firebase.json: holds a NUL byte") == 0);
  }
  /* A space is no control character; 0x1F is. */
  CHECK(sf2_parse("{\"firestore\":{\"rules\":\"my rules.rules\"}}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].rules, "/w/my rules.rules") == 0);
  free(fb.databases);
  CHECK(sf2_parse("{\"firestore\":{\"rules\":\" \"}}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].rules, "/w/ ") == 0);
  free(fb.databases);
  CHECK(!sf2_parse("{\"firestore\":{\"rules\":\"a\\u001fb\"}}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(err, "firebase.json: firestore.rules must be a path without control characters") == 0);
  /* An empty base leaves a relative path as written. */
  CHECK(sf2_parse("{\"firestore\":{\"rules\":\"r.rules\"}}", "", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].rules, "r.rules") == 0);
  free(fb.databases);
  /* Joining at the capacity: the result and its NUL must fit. */
  {
    char out[8];
    CHECK(femu_firebase_json_join("dir/x.json", "r", out, 6U) && strcmp(out, "dir/r") == 0);
    memset(out, 'Z', sizeof(out));
    CHECK(!femu_firebase_json_join("dir/x.json", "r", out, 5U));
    CHECK(femu_firebase_json_join("dir/x.json", "", out, 5U) && strcmp(out, "dir/") == 0);
    CHECK(!femu_firebase_json_join("dir/x.json", "", out, 4U));
    CHECK(femu_firebase_json_join("/x.json", "", out, 2U) && strcmp(out, "/") == 0);
    CHECK(!femu_firebase_json_join("/x.json", "", out, 1U));
    CHECK(femu_firebase_json_join("/x.json", "r", out, 3U) && strcmp(out, "/r") == 0);
    CHECK(!femu_firebase_json_join("/x.json", "r", out, 2U));
    CHECK(femu_firebase_json_join("x.json", "r", out, 4U) && strcmp(out, "./r") == 0);
    CHECK(femu_firebase_json_join("dir/x.json", "/abs", out, 5U) && strcmp(out, "/abs") == 0);
    CHECK(!femu_firebase_json_join("dir/x.json", "/abs", out, 4U));
  }
  /* A configuration whose directory is 1023 bytes is joined; one of 1024 is refused. */
  {
    static char path[1100], out[2100];
    memset(path, 'a', 1023U);
    memcpy(path + 1023, "/x.json", 8U);
    CHECK(femu_firebase_json_join(path, "r", out, sizeof(out)));
    CHECK(strlen(out) == 1025U && out[1023] == '/' && out[1024] == 'r');
    memset(path, 'a', 1024U);
    memcpy(path + 1024, "/x.json", 8U);
    CHECK(!femu_firebase_json_join(path, "r", out, sizeof(out)));
    /* The loader: the same directory lengths, as "too long" and as a file that is not there. */
    memset(path, 'a', 1024U);
    memcpy(path + 1024, "/x.json", 8U);
    CHECK(!femu_firebase_json_load(path, &fb, NULL, NULL, err, sizeof(err)));
    CHECK(strstr(err, ": the path is too long") != NULL);
    memset(path, 'a', 1023U);
    memcpy(path + 1023, "/x.json", 8U);
    CHECK(!femu_firebase_json_load(path, &fb, NULL, NULL, err, sizeof(err)));
    CHECK(strstr(err, ": cannot read: ") != NULL);
  }
  /* An unknown key is echoed up to 200 bytes, in a firestore entry and at the top level. */
  {
    static char doc[600];
    char key[202];
    for (size_t len = 199U; len <= 201U; len++) {
      notes[0] = 0;
      memset(key, 'k', len);
      key[len] = '\0';
      snprintf(doc, sizeof(doc), "{\"firestore\":{\"%s\":1}}", key);
      CHECK(sf2_parse(doc, "/w", &fb, notes, err, sizeof(err)));
      free(fb.databases);
      char want[300];
      snprintf(want, sizeof(want), "warning: unknown key firestore.%.*s ignored\n", (int)(len > 200U ? 200U : len), key);
      CHECK(strcmp(notes, want) == 0);
      notes[0] = '\0';
      snprintf(doc, sizeof(doc), "{\"%s\":1}", key);
      CHECK(sf2_parse(doc, "/w", &fb, notes, err, sizeof(err)));
      snprintf(want, sizeof(want), "%.*s in firebase.json is not read by fireemu and is ignored\n",
               (int)(len > 200U ? 200U : len), key);
      CHECK(strcmp(notes, want) == 0);
    }
  }
  /* Every known entry key is accepted, alone. */
  static const char *const k_known[] = {"database", "rules", "indexes", "index", "predeploy", "postdeploy"};
  for (size_t i = 0U; i < sizeof(k_known) / sizeof(k_known[0]); i++) {
    char doc[128];
    snprintf(doc, sizeof(doc), "{\"firestore\":[{\"%s\":\"x\"}]}", k_known[i]);
    CHECK(sf2_parse(doc, "/w", &fb, notes, err, sizeof(err)));
  }
  /* A database no entry names, the empty name included, is not found. */
  CHECK(sf2_parse("{\"firestore\":[{\"database\":\"a\"}]}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(femu_firebase_json_database(&fb, "a") != NULL);
  CHECK(femu_firebase_json_database(&fb, "") == NULL);
  CHECK(femu_firebase_json_database(&fb, "(default)") == NULL);
  /* Functions: two entries of the default codebase are refused (reference `config.rs` 4622). */
  CHECK(!sf2_parse("{\"functions\":[{\"source\":\"a\"},{\"source\":\"b\"}]}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(err, "firebase.json: functions declares the codebase \"default\" twice") == 0);
  CHECK(!sf2_parse("{\"functions\":[{\"source\":\"a\"},{\"codebase\":\"default\",\"source\":\"b\"}]}", "/w", &fb, notes,
                   err, sizeof(err)));
  CHECK(strcmp(err, "firebase.json: functions declares the codebase \"default\" twice") == 0);
  CHECK(sf2_parse("{\"functions\":[{\"codebase\":\"x\",\"source\":\"a\"},{\"codebase\":\"y\",\"source\":\"b\"}]}", "/w",
                  &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.functions_source, "/w/a") == 0);
  /* A loaded file's relative paths follow the file's directory. */
  {
    char dir[] = "/tmp/femu-sf2e-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[96], want[128];
    snprintf(path, sizeof(path), "%s/f.json", dir);
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL);
    fputs("{\"firestore\":{\"rules\":\"r.rules\"}}", fp);
    fclose(fp);
    CHECK(femu_firebase_json_load(path, &fb, NULL, NULL, err, sizeof(err)));
    snprintf(want, sizeof(want), "%s/r.rules", dir);
    CHECK(strcmp(fb.databases[0].rules, want) == 0);
    free(fb.databases);
    unlink(path);
    rmdir(dir);
  }
}

/* Hostile input on the Admin API and in the echoed refusal texts: control characters and NUL in ids and paths, a
 * huge body, another project's records (IDOR), and callers that are not the owner. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_hostile_input(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  femu_slice_t rb;
  /* Control characters and NUL in the id: refused by the id rule, nothing is created. */
  static const char *const k_ids[] = {"databaseId=a%01b", "databaseId=ab%00cd", "databaseId=ab%0Acd", "databaseId=%7F"};
  for (size_t i = 0U; i < sizeof(k_ids) / sizeof(k_ids[0]); i++) {
    CHECK(sf2_admin(&c, "POST", SF2_DBS, k_ids[i], "owner", SF2_NATIVE, &rb) == 400U);
    CHECK(fsc_has(rb, "\"status\":\"INVALID_ARGUMENT\""));
  }
  CHECK(sf2_admin(&c, "GET", SF2_DBS, NULL, "owner", NULL, &rb) == 200U);
  CHECK(!fsc_has(rb, "databases/a") && !fsc_has(rb, "\\u"));
  /* A huge id and a huge body. */
  {
    static char query[70000];
    memcpy(query, "databaseId=", 11U);
    memset(query + 11, 'a', 65536U);
    query[11 + 65536] = '\0';
    CHECK(sf2_admin(&c, "POST", SF2_DBS, query, "owner", SF2_NATIVE, &rb) == 400U);
    size_t big = 4U * 1024U * 1024U;
    char *body = (char *)malloc(big + 64U);
    CHECK(body != NULL);
    if (body != NULL) {
      int n = snprintf(body, 64U, "{\"type\":\"FIRESTORE_NATIVE\",\"locationId\":\"");
      memset(body + n, 'x', big);
      memcpy(body + n + big, "\"}", 3U);
      uint16_t st = sf2_admin(&c, "POST", SF2_DBS, "databaseId=big", "owner", body, &rb);
      CHECK(st == 400U);
      free(body);
    }
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/big", NULL, "owner", NULL, &rb) == 404U);
  }
  /* A control character in a path segment: not found (the record cannot exist), and the reply escapes it. */
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/a\x01" "b", NULL, "owner", NULL, &rb) >= 400U);
  for (size_t i = 0U; i < rb.len; i++) CHECK(rb.ptr[i] >= 0x20U || rb.ptr[i] == '\n');
  /* IDOR: p1's database, its indexes and operations are not reachable through p2, and p2's owner call cannot
   * delete them. */
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=mine", "owner", SF2_NATIVE, &rb) == 200U);
  CHECK(sf2_admin(&c, "POST", SF2_DBS "/mine/collectionGroups/c/indexes", NULL, "owner", SF2_COMPOSITE, &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", "/v1/projects/p2/databases/mine", NULL, "owner", NULL, &rb) == 404U);
  CHECK(sf2_admin(&c, "DELETE", "/v1/projects/p2/databases/mine", NULL, "owner", NULL, &rb) == 404U);
  CHECK(sf2_admin(&c, "GET", "/v1/projects/p2/databases/mine/collectionGroups/-/indexes", NULL, "owner", NULL, &rb) ==
        404U);
  CHECK(sf2_admin(&c, "GET", "/v1/projects/p2/databases/mine/operations", NULL, "owner", NULL, &rb) == 404U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/mine", NULL, "owner", NULL, &rb) == 200U);
  /* Callers that are not the owner: a user's token, a forged "owner"-like token, none. Nothing changes. */
  const char *bearers[] = {sf_user(&c, "alice"), "owner2", "Owner", ""};
  for (size_t i = 0U; i < sizeof(bearers) / sizeof(bearers[0]); i++) {
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/mine", NULL, bearers[i], NULL, &rb) == 403U);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=theirs", bearers[i], SF2_NATIVE, &rb) == 403U);
  }
  CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/mine", NULL, NULL, NULL, &rb) == 403U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/mine", NULL, "owner", NULL, &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/theirs", NULL, "owner", NULL, &rb) == 404U);
  sf_close(&c);

  /* A field path with a control character is echoed in the refusal; the JSON reply escapes it. */
  sf_open(&c, FEMU_PROFILE_STRICT);
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", SF2_DBS "/(default)/documents/c", "mask.fieldPaths=a%01.b", "owner",
                NULL, &rb) == 400U);
  CHECK(fsc_has(rb, "Invalid property path \\\"a\\u0001.b\\\""));
  for (size_t i = 0U; i < rb.len; i++) CHECK(rb.ptr[i] >= 0x20U || rb.ptr[i] == '\n');
  sf_close(&c);
}

/* --- The Admin API over the PICT table (Profile x Caller x Target x Operation; scratch ledger
 * `pict/admin.pict`, required rows `admin.seed.tsv`) --- */

typedef struct {
  const char *profile, *caller, *target, *operation;
} sf2_pict_row_t;

static const sf2_pict_row_t k_sf2_admin_pict[] = {
    {"strict", "owner", "default", "dbGet"},
    {"strict", "owner", "deleted", "dbGet"},
    {"strict", "owner", "created", "dbDelete"},
    {"strict", "owner", "deleted", "dbCreate"},
    {"emulator", "owner", "declared", "idxCreate"},
    {"strict", "user", "created", "dbList"},
    {"emulator", "owner", "default", "dbGet"},
    {"emulator", "anonymous", "created", "idxList"},
    {"emulator", "anonymous", "default", "dbList"},
    {"strict", "anonymous", "declared", "dbGet"},
    {"strict", "user", "missing", "idxList"},
    {"emulator", "user", "missing", "dbGet"},
    {"strict", "user", "deleted", "idxCreate"},
    {"emulator", "user", "default", "dbPatch"},
    {"emulator", "user", "created", "dbCreate"},
    {"emulator", "anonymous", "default", "idxCreate"},
    {"emulator", "anonymous", "missing", "idxCreate"},
    {"emulator", "owner", "missing", "dbList"},
    {"strict", "user", "declared", "opGet"},
    {"strict", "anonymous", "created", "dbGet"},
    {"emulator", "anonymous", "deleted", "opGet"},
    {"strict", "owner", "deleted", "dbPatch"},
    {"emulator", "user", "deleted", "dbDelete"},
    {"strict", "anonymous", "missing", "dbDelete"},
    {"strict", "anonymous", "missing", "dbPatch"},
    {"emulator", "owner", "missing", "opGet"},
    {"strict", "anonymous", "declared", "dbPatch"},
    {"strict", "anonymous", "missing", "dbCreate"},
    {"emulator", "owner", "declared", "idxList"},
    {"strict", "owner", "declared", "dbList"},
    {"strict", "owner", "created", "opGet"},
    {"emulator", "owner", "default", "dbCreate"},
    {"strict", "anonymous", "deleted", "idxList"},
    {"strict", "owner", "deleted", "dbList"},
    {"strict", "owner", "created", "dbPatch"},
    {"strict", "anonymous", "default", "opGet"},
    {"emulator", "user", "created", "idxCreate"},
    {"strict", "anonymous", "default", "idxList"},
    {"strict", "user", "declared", "dbDelete"},
    {"strict", "user", "default", "dbDelete"},
    {"emulator", "owner", "declared", "dbCreate"},
};

/* The database id a target names, set up in `c`: `(default)`, a declared one, one the Admin API created, one it
 * deleted, one nothing made. */
static const char *sf2_pict_target(sf_ctx_t *c, const char *target) {
  femu_slice_t rb;
  if (strcmp(target, "default") == 0) return "(default)";
  if (strcmp(target, "declared") == 0) {
    CHECK(femu_services_declare_database(&c->svc, femu_slice_from_cstr("decl")));
    return "decl";
  }
  if (strcmp(target, "created") == 0) {
    CHECK(sf2_admin(c, "POST", SF2_DBS, "databaseId=made", "owner", SF2_NATIVE, &rb) == 200U);
    return "made";
  }
  if (strcmp(target, "deleted") == 0) {
    CHECK(sf2_admin(c, "POST", SF2_DBS, "databaseId=gone", "owner", SF2_NATIVE, &rb) == 200U);
    CHECK(sf2_admin(c, "DELETE", SF2_DBS "/gone", NULL, "owner", NULL, &rb) == 200U);
    return "gone";
  }
  return "nope";
}

static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_pict(void) {
  for (size_t i = 0U; i < sizeof(k_sf2_admin_pict) / sizeof(k_sf2_admin_pict[0]); i++) {
    const sf2_pict_row_t *row = &k_sf2_admin_pict[i];
    sf_ctx_t c;
    sf_open(&c, strcmp(row->profile, "strict") == 0 ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    const char *db = sf2_pict_target(&c, row->target);
    bool exists = strcmp(row->target, "deleted") != 0 && strcmp(row->target, "missing") != 0;
    const char *bearer = strcmp(row->caller, "owner") == 0 ? "owner" : strcmp(row->caller, "user") == 0 ? sf_user(&c, "alice") : NULL;
    char path[256], query[128];
    snprintf(path, sizeof(path), SF2_DBS "/%s", db);
    femu_slice_t rb;
    uint16_t st = 0U, want = 0U;
    const char *want_message = NULL;
    const char *op = row->operation;
    if (strcmp(op, "dbGet") == 0) {
      st = sf2_admin(&c, "GET", path, NULL, bearer, NULL, &rb);
      want = exists ? 200U : 404U;
      if (strcmp(row->target, "deleted") == 0) want_message = "Requested database was not found.";
    } else if (strcmp(op, "dbList") == 0) {
      st = sf2_admin(&c, "GET", SF2_DBS, NULL, bearer, NULL, &rb);
      want = 200U;
    } else if (strcmp(op, "dbCreate") == 0) {
      snprintf(query, sizeof(query), "databaseId=%s", db);
      st = sf2_admin(&c, "POST", SF2_DBS, query, bearer, SF2_NATIVE, &rb);
      want = exists ? 409U : strcmp(row->target, "deleted") == 0 ? 400U : 200U;
    } else if (strcmp(op, "dbPatch") == 0) {
      st = sf2_admin(&c, "PATCH", path, "updateMask=deleteProtectionState", bearer,
                     "{\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\"}", &rb);
      want = exists ? 200U : 404U;
      if (!exists) want_message = "Requested database was not found.";
    } else if (strcmp(op, "dbDelete") == 0) {
      st = sf2_admin(&c, "DELETE", path, NULL, bearer, NULL, &rb);
      want = exists ? 200U : 404U;
      if (!exists) want_message = "Requested database was not found.";
    } else if (strcmp(op, "idxCreate") == 0) {
      snprintf(path, sizeof(path), SF2_DBS "/%s/collectionGroups/c/indexes", db);
      st = sf2_admin(&c, "POST", path, NULL, bearer, SF2_COMPOSITE, &rb);
      want = exists ? 200U : 404U;
    } else if (strcmp(op, "idxList") == 0) {
      snprintf(path, sizeof(path), SF2_DBS "/%s/collectionGroups/-/indexes", db);
      st = sf2_admin(&c, "GET", path, NULL, bearer, NULL, &rb);
      want = exists ? 200U : 404U;
    } else {
      snprintf(path, sizeof(path), SF2_DBS "/%s/operations/nothing", db);
      st = sf2_admin(&c, "GET", path, NULL, bearer, NULL, &rb);
      want = 404U;
      want_message = "Operation does not exist";
    }
    if (bearer == NULL || strcmp(bearer, "owner") != 0) {
      want = 403U;
      want_message = "Admin database inventory requires owner credentials";
    }
    bool ok = st == want;
    if (ok && want_message != NULL) {
      char needle[256];
      snprintf(needle, sizeof(needle), "\"message\":\"%s\"", want_message);
      ok = fsc_has(rb, needle);
    }
    if (!ok) {
      fprintf(stderr, "pict row %zu (%s %s %s %s): %u %.*s\n", i, row->profile, row->caller, row->target, op,
              (unsigned)st, (int)rb.len, (const char *)rb.ptr);
    }
    CHECK(ok);
    /* The data plane follows the catalog: a database that exists after the step serves documents. */
    sf_close(&c);
  }
}

/* One-byte error buffers on the profile check and the declaration, and an empty functions array. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_firebase_json_small_buffers(void) {
  femu_firebase_json_t fb;
  char err[512] = {0}, notes[4096] = {0};
  CHECK(sf2_parse("{\"firestore\":[{\"database\":\"Bad_Name\"}]}", "/w", &fb, notes, err, sizeof(err)));
  char one[1] = {'X'};
  CHECK(!femu_firebase_json_check_profile(&fb, FEMU_PROFILE_STRICT, one, 1U));
  CHECK(one[0] == '\0');
  CHECK(!femu_firebase_json_check_profile(&fb, FEMU_PROFILE_STRICT, NULL, 0U));
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  one[0] = 'X';
  CHECK(!femu_firebase_json_declare(&fb, &c.svc, one, 1U));
  CHECK(one[0] == '\0');
  CHECK(!femu_firebase_json_declare(&fb, &c.svc, NULL, 0U));
  sf_close(&c);
  free(fb.databases);
  CHECK(sf2_parse("{\"functions\":[]}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(fb.functions_source[0] == '\0');
}

/* The edges of the query refusal texts (strict): the 1024-byte echo and its cut at a character boundary, an unquoted
 * `[` at the end, collection ids at 1500 bytes and the dot names, an overfull IN inside a composite filter, and a
 * valid mask beside a malformed precondition. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_query_refusal_edges(void) {
  static const char k_grammar_tail[] =
      ". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), and quoted property paths must match "
      "regex (`(?:[^`\\\\]|(?:\\\\.))+`)";
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  static char path[1100], query[6000], want[1400];
  /* 1024 bytes are echoed whole; 1025 are cut to 1024 and marked. */
  for (size_t len = 1023U; len <= 1025U; len++) {
    memset(path, 'a', len - 3U);
    memcpy(path + len - 3U, "..b", 4U);
    snprintf(query, sizeof(query), "{" SF2_FROM ",\"where\":" SF2_FF("%s", "EQUAL", "{\"integerValue\":\"1\"}") "}", path);
    snprintf(want, sizeof(want), "Invalid property path \"%.*s%s\"%s", (int)(len > 1024U ? 1024U : len), path,
             len > 1024U ? "..." : "", k_grammar_tail);
    CHECK(sf2_query_refused_with(&c, query, want));
  }
  /* A two-byte character across the 1024th byte is left out whole. */
  memset(path, 'a', 1023U);
  memcpy(path + 1023, "\xc3\xa9", 3U);
  snprintf(query, sizeof(query), "{" SF2_FROM ",\"where\":" SF2_FF("%s", "EQUAL", "{\"integerValue\":\"1\"}") "}", path);
  snprintf(want, sizeof(want), "Invalid property path \"%.*s...\"%s", 1023, path, k_grammar_tail);
  CHECK(sf2_query_refused_with(&c, query, want));
  /* An unquoted `[`, last or alone, is refused without the grammar. */
  CHECK(sf2_query_refused_with(&c, "{" SF2_FROM ",\"where\":" SF2_FF("a[", "EQUAL", "{\"integerValue\":\"1\"}") "}",
                               "Invalid property path"));
  CHECK(sf2_query_refused_with(&c, "{" SF2_FROM ",\"where\":" SF2_FF("[", "EQUAL", "{\"integerValue\":\"1\"}") "}",
                               "Invalid property path"));
  /* Collection ids: 1500 bytes run, 1501 are refused; `.` and `..` are reserved, other short names are not. */
  femu_slice_t rb;
  static char id[1600];
  memset(id, 'c', 1500U);
  id[1500] = '\0';
  snprintf(query, sizeof(query), "{\"from\":[{\"collectionId\":\"%s\"}]}", id);
  CHECK(sf2_run_query(&c, query, &rb) == 200U);
  /* Below a parent whose id is 1500 bytes too (the scan prefix is not bounded by a fixed buffer). */
  {
    static char url[2000], body[2000];
    snprintf(url, sizeof(url), SF2_DBS "/(default)/documents/p/%s:runQuery", id);
    snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"%s\"}]}}", id);
    uint16_t st = fsc_req(&c.svc, &c.arena, c.now, "POST", url, "", "owner", body, &rb);
    if (st != 200U) fprintf(stderr, "deep: %u %.*s\n", (unsigned)st, (int)(rb.len > 300U ? 300U : rb.len), (const char *)rb.ptr);
    CHECK(st == 200U);
  }
  id[1500] = 'c';
  id[1501] = '\0';
  snprintf(query, sizeof(query), "{\"from\":[{\"collectionId\":\"%s\"}]}", id);
  CHECK(sf2_query_refused_with(&c, query, "The query kind is longer than 1500 bytes."));
  CHECK(sf2_query_refused_with(&c, "{\"from\":[{\"collectionId\":\".\"}]}",
                               "Collection id \".\" is invalid because it is reserved."));
  CHECK(sf2_query_refused_with(&c, "{\"from\":[{\"collectionId\":\"..\"}]}",
                               "Collection id \"..\" is invalid because it is reserved."));
  static const char *const k_fine[] = {"a", "ab", ".a", "a.", "..."};
  for (size_t i = 0U; i < sizeof(k_fine) / sizeof(k_fine[0]); i++) {
    snprintf(query, sizeof(query), "{\"from\":[{\"collectionId\":\"%s\"}]}", k_fine[i]);
    uint16_t st = sf2_run_query(&c, query, &rb);
    if (st != 200U) fprintf(stderr, "collection %s: %u %.*s\n", k_fine[i], (unsigned)st, (int)rb.len, (const char *)rb.ptr);
    CHECK(st == 200U);
  }
  /* An IN of 31 values as the second filter of an AND. */
  char values[2048];
  size_t n = (size_t)snprintf(values, sizeof(values), "{\"arrayValue\":{\"values\":[");
  for (int k = 0; k < 31; k++) n += (size_t)snprintf(values + n, sizeof(values) - n, "%s{\"integerValue\":\"%d\"}", k ? "," : "", k);
  snprintf(values + n, sizeof(values) - n, "]}}");
  snprintf(query, sizeof(query),
           "{" SF2_FROM ",\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" SF2_FF("b", "EQUAL",
                                                                                            "{\"integerValue\":\"1\"}") ","
           "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":\"ARRAY_CONTAINS_ANY\",\"value\":%s}}]}}}",
           values);
  CHECK(sf2_query_refused_with(&c, query, "'ARRAY_CONTAINS_ANY' supports up to 30 comparison values."));
  /* A valid mask beside a malformed precondition: the generic refusal, no property-path text. */
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", SF2_DBS "/(default)/documents/c",
                "mask.fieldPaths=a&mask.fieldPaths=b&currentDocument.exists=maybe", "owner", NULL, &rb) == 400U);
  CHECK(!fsc_has(rb, "property path"));
  /* gRPC ListDocuments: valid mask paths do not hide the wire error. */
  {
    uint8_t pb[256], mask[32];
    size_t mn = fsc_pb_str(mask, 0U, 1U, "a");
    mn = fsc_pb_str(mask, mn, 1U, "b");
    size_t pn = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
    pn = fsc_pb_str(pb, pn, 2U, "c");
    pb[pn++] = (uint8_t)((7U << 3) | 2U);
    pb[pn++] = (uint8_t)mn;
    memcpy(pb + pn, mask, mn);
    pn += mn;
    pn = fsc_pb_str(pb, pn, 3U, "not-a-varint");
    const char *msg = NULL;
    CHECK(sf_grpc(&c, "ListDocuments", "Bearer owner", pb, pn, &msg) == FEMU_GRPC_INTERNAL);
    CHECK(msg != NULL && strcmp(msg, "failed to decode Protobuf message: ListDocumentsRequest.page_size: invalid wire type: LengthDelimited (expected Varint)") == 0);
  }
  sf_close(&c);
}

/* The Admin API's edges, from the mutation survivors: generated names against the reference's algorithms (ported
 * independently in the scratch `golden_ids.py`), index ids and their characters, the patch mask, the operations
 * filter, the operations a database keeps, the cooldown's clamp, the etag's characters, enum values at index zero,
 * the path forms and the location list's paging. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_admin_edges(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  femu_slice_t rb;
  char text[512];
  /* Names: `opaque_id` of the operation seeds and `encode_index_id` of the index seed. */
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=abcd", "owner", SF2_NATIVE, &rb) == 200U);
  CHECK(fsc_has(rb, "\"name\":\"projects/p1/databases/abcd/operations/"
                    "o0q3YmwRXcZr_rh_drMHCMQUS6jIUTdKgd16vZokyJcw_nAupmE41tZjUk7Wj1\""));
  CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/abcd", NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "\"name\":\"projects/p1/databases/abcd/operations/ifSuM1qj1WKzV7cR-GYc0Epq8DbUBmQlDue4k1CZIT\""));
  CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner", SF2_COMPOSITE, &rb) == 200U);
  CHECK(fsc_has(rb, "operations/ltJc0J4jRAUXbboPE3nHV5wT46V5dEB7Eo3TMPAym1U7Xr-iGb-qmjUzCjDNgarqCCrRX8tUM8meJpjlWCuks8qX\""));
  CHECK(fsc_has(rb, "indexes/COar7JCai8Z1\""));
  CHECK(sf2_admin(&c, "POST", SF2_IDX, NULL, "owner",
                  "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"x\",\"order\":\"ASCENDING\"},"
                  "{\"fieldPath\":\"y\",\"order\":\"ASCENDING\"}]}",
                  &rb) == 200U);
  CHECK(fsc_has(rb, "indexes/CITQtN2XgKR9\""));
  CHECK(sf2_admin(&c, "GET", SF2_IDX "/COar7JCai8Z1", NULL, "owner", NULL, &rb) == 200U);

  /* Index ids (`is_index_id`): base64url of 0x08 and a terminated varint, of any length. */
  static const char *const k_valid[] = {"CAA",  "CIAZ", "CIAa", "CIAz", "CA0", "CIA9",
                                        "CIA-", "CIA_", "CAAA", "CAB",  "CNyL7fXbp9hfAAAA"};
  for (size_t i = 0U; i < sizeof(k_valid) / sizeof(k_valid[0]); i++) {
    char path[160];
    snprintf(path, sizeof(path), SF2_IDX "/%s", k_valid[i]);
    uint16_t st = sf2_admin(&c, "GET", path, NULL, "owner", NULL, &rb);
    if (st != 404U) fprintf(stderr, "valid id %s: %u\n", k_valid[i], (unsigned)st);
    CHECK(st == 404U);
  }
  static const char *const k_invalid[] = {"CA",  "CAAAA", "CIA", "CICA", "CA@", "CA[", "CA`",
                                          "CA{", "CA.",   "CA%3A", "CA+",  "CA=", "CA%5C"};
  for (size_t i = 0U; i < sizeof(k_invalid) / sizeof(k_invalid[0]); i++) {
    char path[160], want[200];
    snprintf(path, sizeof(path), SF2_IDX "/%s", k_invalid[i]);
    CHECK(sf2_admin(&c, "GET", path, NULL, "owner", NULL, &rb) == 400U);
    snprintf(want, sizeof(want), "Invalid index resource id \"%s\".",
             strcmp(k_invalid[i], "CA%5C") == 0 ? "CA\\" : strcmp(k_invalid[i], "CA%3A") == 0 ? "CA:" : k_invalid[i]);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", want));
  }
  /* The id is echoed whole. */
  {
    static char path[600], want[600];
    char id[302];
    memset(id, 'x', 301U);
    id[0] = '@';
    id[301] = '\0';
    snprintf(path, sizeof(path), SF2_IDX "/%s", id);
    CHECK(sf2_admin(&c, "GET", path, NULL, "owner", NULL, &rb) == 400U);
    snprintf(want, sizeof(want), "Invalid index resource id \"%s\".", id);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", want));
  }

  /* The patch mask: a path repeated past 16 entries does not hide the next one; whitespace and empty entries. */
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=mask", "owner", SF2_NATIVE, &rb) == 200U);
  {
    char mask[400] = "updateMask=";
    for (int k = 0; k < 17; k++) strcat(mask, "type,");
    strcat(mask, "deleteProtectionState");
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/mask", mask, "owner",
                    "{\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\"}", &rb) == 200U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/mask", NULL, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\""));
  }
  /* A mask of only commas and blanks names nothing: every field of the body applies. */
  CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/mask", "updateMask=%20,%09,", "owner",
                  "{\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\",\"concurrencyMode\":\"OPTIMISTIC\"}",
                  &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/mask", NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\"") &&
        fsc_has(rb, "\"concurrencyMode\":\"OPTIMISTIC\""));
  /* A tab-padded path names one field: the other field of the body is left alone. */
  CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/mask", "updateMask=%09concurrencyMode%20", "owner",
                  "{\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\",\"concurrencyMode\":\"PESSIMISTIC\"}",
                  &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/mask", NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "\"deleteProtectionState\":\"DELETE_PROTECTION_DISABLED\"") &&
        fsc_has(rb, "\"concurrencyMode\":\"PESSIMISTIC\""));
  /* Fields the body leaves out keep their values. */
  CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/mask", NULL, "owner", "{\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\"}",
                  &rb) == 200U);
  CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/mask", NULL, "owner", "{}", &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/mask", NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "\"deleteProtectionState\":\"DELETE_PROTECTION_ENABLED\"") &&
        fsc_has(rb, "\"concurrencyMode\":\"PESSIMISTIC\"") && fsc_has(rb, "\"type\":\"FIRESTORE_NATIVE\""));
  static const struct {
    const char *mask;
    const char *status;
    const char *message;
  } k_masks[] = {
      {"updateMask=bogus", "INVALID_ARGUMENT", "Invalid updateMask for database proto."},
      {"updateMask=type,bogus", "INVALID_ARGUMENT", "Invalid updateMask for database proto."},
      {"updateMask=location_id", "INVALID_ARGUMENT", "Changing database location is not supported."},
      {"updateMask=databaseEdition", "INVALID_ARGUMENT", "Changing the edition of a database is not supported."},
  };
  for (size_t i = 0U; i < sizeof(k_masks) / sizeof(k_masks[0]); i++) {
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/mask", k_masks[i].mask, "owner", "{}", &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, k_masks[i].status, k_masks[i].message));
  }
  /* The first value of an enum: PESSIMISTIC on an Enterprise database, FIRESTORE_NATIVE over DATASTORE_MODE, and
   * DELETE_PROTECTION_DISABLED. */
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=entp", "owner",
                  "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"databaseEdition\":\"ENTERPRISE\","
                  "\"concurrencyMode\":\"PESSIMISTIC\"}",
                  &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/entp", NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "\"concurrencyMode\":\"PESSIMISTIC\""));
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=dsmode", "owner",
                  "{\"locationId\":\"us-central1\",\"type\":\"DATASTORE_MODE\"}", &rb) == 200U);
  CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/dsmode", "updateMask=type", "owner", "{\"type\":\"FIRESTORE_NATIVE\"}", &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/dsmode", NULL, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "\"type\":\"FIRESTORE_NATIVE\""));

  /* Operations: the filter is trimmed and echoed whole; a database keeps its 128 newest operations. */
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=%09done%20=%20true%0A", "owner", NULL, &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=done=false", "owner", NULL, &rb) == 200U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=%20", "owner", NULL, &rb) == 200U);
  {
    static char query[700], want[700];
    char tail[302];
    memset(tail, 'q', 301U);
    tail[301] = '\0';
    snprintf(query, sizeof(query), "filter=%s", tail);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", query, "owner", NULL, &rb) == 400U);
    snprintf(want, sizeof(want), "Error evaluating filter: Filtering does not support GLOBAL comparator %s.", tail);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", want));
    snprintf(query, sizeof(query), "filter=done=%s", tail);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", query, "owner", NULL, &rb) == 400U);
    snprintf(want, sizeof(want), "Error evaluating filter: Unsupported filter done=%s.", tail);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", want));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=x=true", "owner", NULL, &rb) == 400U);
    CHECK(sf2_is_error(rb, 400U, "INVALID_ARGUMENT", "Error evaluating filter: Unsupported filter x=true."));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter=done=", "owner", NULL, &rb) == 400U);
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/operations", "filter==true", "owner", NULL, &rb) == 400U);
  }
  {
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=opsx", "owner", SF2_NATIVE, &rb) == 200U);
    CHECK(sf2_json_str(rb, NULL, "name", &c.arena, text, sizeof(text)));
    char first[600];
    snprintf(first, sizeof(first), "/v1/%s", text);
    for (int k = 0; k < 127; k++) {
      CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/opsx", NULL, "owner", "{}", &rb) == 200U);
    }
    CHECK(sf2_admin(&c, "GET", first, NULL, "owner", NULL, &rb) == 200U);
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/opsx", NULL, "owner", "{}", &rb) == 200U);
    CHECK(sf2_admin(&c, "GET", first, NULL, "owner", NULL, &rb) == 404U);
  }

  /* The cooldown is clamped to production's 300 seconds. */
  femu_fs_admin_set_deleted_id_cooldown(&c.svc, 301);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=clmp", "owner", SF2_NATIVE, &rb) == 200U);
  CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/clmp", NULL, "owner", NULL, &rb) == 200U);
  sf2_advance(&c, 1000000000LL);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=clmp", "owner", SF2_NATIVE, &rb) == 400U);
  CHECK(sf2_is_error(rb, 400U, "FAILED_PRECONDITION",
                     "Database ID 'clmp' is not available in project 'p1'. Please retry in 299 seconds."));
  femu_fs_admin_set_deleted_id_cooldown(&c.svc, -5);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=clmp", "owner", SF2_NATIVE, &rb) == 200U);

  /* The etag's alphabet: base64 characters are well formed (stale: ABORTED), others are not (INTERNAL). */
  static const char *const k_etags[] = {"AZaz", "09+/", "-_==", "AAAA"};
  for (size_t i = 0U; i < sizeof(k_etags) / sizeof(k_etags[0]); i++) {
    char q[64];
    /* `+` and `/` travel percent-encoded. */
    snprintf(q, sizeof(q), "etag=%s", strcmp(k_etags[i], "09+/") == 0 ? "09%2B%2F" : k_etags[i]);
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/clmp", q, "owner", NULL, &rb) == 409U);
  }
  static const char *const k_bad_etags[] = {"@AAA", "[AAA", "`AAA", "{AAA", "/AA.", "AA:A", "AAA", "AAAAA"};
  for (size_t i = 0U; i < sizeof(k_bad_etags) / sizeof(k_bad_etags[0]); i++) {
    char q[64];
    snprintf(q, sizeof(q), "etag=%s", k_bad_etags[i]);
    CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/clmp", q, "owner", NULL, &rb) == 500U);
  }

  /* Path forms: the prefix alone is not the Admin API's; an empty segment is refused; export actions are on a
   * database, not the collection. */
  CHECK(sf2_admin(&c, "GET", "/v1/projects/", NULL, "owner", NULL, &rb) == 0U);
  CHECK(sf2_admin(&c, "GET", "/v1/projects/p1/databases/", NULL, "owner", NULL, &rb) == 400U);
  CHECK(sf2_admin(&c, "POST", "/v1/projects/p1/databases:exportDocuments", NULL, "owner", "{}", &rb) == 0U);
  CHECK(sf2_admin(&c, "POST", SF2_DBS "/(default):exportDocuments", NULL, "owner", "{}", &rb) == 400U);
  CHECK(sf2_admin(&c, "POST", SF2_DBS ":restore", NULL, "owner", "{}", &rb) == 501U);
  CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)/backupSchedules", NULL, "owner", NULL, &rb) == 501U);
  /* A one-byte body that does not parse is no body. */
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=onebyte", "owner", "x", &rb) == 400U);
  /* A 63-byte id is a database id; 64 bytes are none. */
  {
    char id[65], path[160];
    memset(id, 'a', 63U);
    id[63] = '\0';
    snprintf(path, sizeof(path), "databaseId=%s", id);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, path, "owner", SF2_NATIVE, &rb) == 200U);
    snprintf(path, sizeof(path), SF2_DBS "/%s", id);
    CHECK(sf2_admin(&c, "GET", path, NULL, "owner", NULL, &rb) == 200U);
    snprintf(path, sizeof(path), SF2_DBS "/%s/collectionGroups/-/indexes", id);
    CHECK(sf2_admin(&c, "GET", path, NULL, "owner", NULL, &rb) == 200U);
  }
  /* 本番のロケーション一覧はpageSizeを指定しても全件を返す。 */
  CHECK(sf2_admin(&c, "GET", "/v1/projects/p1/locations", "pageSize=2", "owner", NULL, &rb) == 200U);
  size_t two = 0U;
  for (size_t i = 0U; i + 12U <= rb.len; i++) two += memcmp(rb.ptr + i, "\"locationId\"", 12U) == 0 ? 1U : 0U;
  CHECK(two >= 40U);
  CHECK(sf2_admin(&c, "GET", "/v1/projects/p1/locations", "pageSize=0", "owner", NULL, &rb) == 200U);
  size_t all = 0U;
  for (size_t i = 0U; i + 12U <= rb.len; i++) all += memcmp(rb.ptr + i, "\"locationId\"", 12U) == 0 ? 1U : 0U;
  CHECK(all == two);
  char page[32];
  snprintf(page, sizeof(page), "pageSize=%zu", all - 1U);
  CHECK(sf2_admin(&c, "GET", "/v1/projects/p1/locations", page, "owner", NULL, &rb) == 200U);
  size_t less = 0U;
  for (size_t i = 0U; i + 12U <= rb.len; i++) less += memcmp(rb.ptr + i, "\"locationId\"", 12U) == 0 ? 1U : 0U;
  CHECK(less == all);
  snprintf(page, sizeof(page), "pageSize=%zu", all);
  CHECK(sf2_admin(&c, "GET", "/v1/projects/p1/locations", page, "owner", NULL, &rb) == 200U);
  /* A location that does not exist is echoed whole. */
  {
    static char body[700], want[700];
    char loc[302];
    memset(loc, 'l', 301U);
    loc[301] = '\0';
    snprintf(body, sizeof(body), "{\"locationId\":\"%s\",\"type\":\"FIRESTORE_NATIVE\"}", loc);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=faraway", "owner", body, &rb) == 403U);
    snprintf(want, sizeof(want), "Permission denied on 'locations/%s' (or it may not exist).", loc);
    CHECK(sf2_is_error(rb, 403U, "PERMISSION_DENIED", want));
  }
  sf_close(&c);

  /* Another project under `refuseUnknownProjects` is refused under strict only. */
  for (int strict = 0; strict <= 1; strict++) {
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    c.svc.project_id = femu_slice_from_cstr("p1");
    c.svc.profile.refuse_unknown_projects = true;
    CHECK(sf2_admin(&c, "GET", "/v1/projects/p2/databases", NULL, "owner", NULL, &rb) == (strict ? 403U : 200U));
    CHECK(sf2_admin(&c, "GET", SF2_DBS, NULL, "owner", NULL, &rb) == 200U);
    sf_close(&c);
  }
}

/* A 1500-byte collection id with a slash is refused for the slash, not the length (strict). */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_collection_id_1500(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  static char id[1600], query[2000], want[1200];
  memset(id, 'c', 1500U);
  id[10] = '/';
  id[1500] = '\0';
  snprintf(query, sizeof(query), "{\"from\":[{\"collectionId\":\"%s\"}]}", id);
  snprintf(want, sizeof(want), "Collection id \"%.*s...\" is invalid because it contains \"/\".", 1024, id);
  CHECK(sf2_query_refused_with(&c, query, want));
  sf_close(&c);
}

/* The configured index files' edges: fieldOverrides, the files held, a file read again for the
 * same database, the 63-byte database id, an empty scope, `collectionId` after an empty `collectionGroup`, the first
 * truthy mode, the v1beta1 `mode`, vector dimensions and the cut of an echoed scope. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_configured_index_edges(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  char err[1024] = {0};
  const femu_fs_index_def_t *defs = NULL;
  static char doc[200000];
  static const char k_entry[] =
      "{\"collectionGroup\":\"g%zu\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\","
      "\"order\":\"ASCENDING\"}]}";
  for (int list = 0; list < 2; list++) {
    for (size_t want = 200U; want <= 205U; want += 5U) {
      size_t n = (size_t)snprintf(doc, sizeof(doc), "{\"%s\":[", list == 0 ? "indexes" : "fieldOverrides");
      for (size_t i = 0U; i < want; i++) {
        if (i) doc[n++] = ',';
        if (list == 0) n += (size_t)snprintf(doc + n, sizeof(doc) - n, k_entry, i);
        else n += (size_t)snprintf(doc + n, sizeof(doc) - n,
                                   "{\"collectionGroup\":\"tasks\",\"fieldPath\":\"a%zu\",\"indexes\":[]}", i);
      }
      snprintf(doc + n, sizeof(doc) - n, "]}");
      bool ok = femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(doc), "f.json",
                                                err, sizeof(err));
      CHECK(ok);
      if (list == 0 && want == 205U) {
        CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("(default)"), &defs) == want);
        femu_slice_t rb;
        CHECK(sf2_admin(&c, "POST", SF2_DBS "/(default)/collectionGroups/items/indexes", NULL, "owner", SF2_COMPOSITE, &rb) == 200U);
      }
    }
  }
  /* Read again for the same database: the new file replaces the old one. */
  CHECK(femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"),
                                        femu_slice_from_cstr("{\"indexes\":[" "{\"collectionGroup\":\"g\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"ASCENDING\"}]}" "]}"),
                                        "f.json", err, sizeof(err)));
  CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("(default)"), &defs) == 1U);
  /* 各データベースのファイルを上限まで登録し、上書きと超過を検査する。 */
  for (int i = 0; i < 101; i++) {
    char db[16];
    snprintf(db, sizeof(db), "db%02d", i);
    bool ok = femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr(i == 0 ? "(default)" : db),
                                              femu_slice_from_cstr("{}"), "f.json", err, sizeof(err));
    CHECK(ok);
  }
  CHECK(femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("db100"), femu_slice_from_cstr("{}"), "f.json", err,
                                        sizeof(err)));
  CHECK(!femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("db101"), femu_slice_from_cstr("{}"), "f.json", err,
                                         sizeof(err)));
  CHECK(strcmp(err, "f.json: more index files than femu_cli holds") == 0);
  sf_close(&c);

  sf_open(&c, FEMU_PROFILE_STRICT);
  /* A 63-byte database id is taken; 64 bytes are refused. */
  char id[65];
  memset(id, 'd', 64U);
  id[64] = '\0';
  CHECK(!femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr(id), femu_slice_from_cstr("{}"), "f.json", err,
                                         sizeof(err)));
  CHECK(strcmp(err, "f.json: the database id is too long") == 0);
  id[63] = '\0';
  CHECK(femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr(id), femu_slice_from_cstr("{}"), "f.json", err,
                                        sizeof(err)));
  /* Shapes of one file. */
  static const char k_shapes[] =
      "{\"indexes\":["
      /* an empty scope is COLLECTION; an empty collectionGroup gives way to collectionId */
      "{\"collectionGroup\":\"\",\"collectionId\":\"cid\",\"queryScope\":\"\",\"fields\":[{\"fieldPath\":\"a\","
      "\"order\":\"\",\"arrayConfig\":\"CONTAINS\"},{\"fieldPath\":\"b\",\"mode\":\"DESCENDING\"}]},"
      /* v1beta1 `mode` and ARRAY_CONTAINS, falsy values passed over */
      "{\"collectionGroup\":\"m\",\"queryScope\":\"COLLECTION_GROUP\",\"fields\":[{\"fieldPath\":\"a\",\"order\":null,"
      "\"arrayConfig\":0,\"vectorConfig\":false,\"mode\":\"ARRAY_CONTAINS\"},{\"fieldPath\":\"b\",\"order\":\"ASCENDING\"}]},"
      /* vector dimensions */
      "{\"collectionGroup\":\"v\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"e\","
      "\"vectorConfig\":{\"dimension\":4294967295,\"flat\":{}}}]},"
      "{\"collectionGroup\":\"w\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"e\","
      "\"vectorConfig\":{\"dimension\":\"7\",\"flat\":{}}}]},"
      "{\"collectionGroup\":\"x\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"e\","
      "\"vectorConfig\":{\"dimension\":4294967296,\"flat\":{}}}]},"
      "{\"collectionGroup\":\"y\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"e\","
      "\"vectorConfig\":{\"dimension\":-1,\"flat\":{}}}]},"
      "{\"collectionGroup\":\"z\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"e\","
      "\"vectorConfig\":{\"dimension\":0,\"flat\":{}}}]}"
      "]}";
  CHECK(femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(k_shapes), "f.json",
                                        err, sizeof(err)));
  CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("(default)"), &defs) == 7U);
  CHECK(strcmp(defs[0].collection_group, "cid") == 0 && !defs[0].collection_group_scope);
  CHECK(defs[0].fields[0].mode == FEMU_FS_INDEX_CONTAINS && defs[0].fields[1].mode == FEMU_FS_INDEX_DESCENDING);
  CHECK(defs[1].collection_group_scope && defs[1].fields[0].mode == FEMU_FS_INDEX_CONTAINS);
  CHECK(defs[2].fields[1].mode == FEMU_FS_INDEX_VECTOR && defs[2].fields[1].dimension == 4294967295U);
  CHECK(defs[3].fields[1].dimension == 7U);
  CHECK(defs[4].fields[1].dimension == 0U && defs[5].fields[1].dimension == 0U && defs[6].fields[1].dimension == 0U);
  /* An unknown scope is echoed in full. */
  {
    char scope[202];
    memset(scope, 'S', 201U);
    scope[201] = '\0';
    snprintf(doc, sizeof(doc),
             "{\"indexes\":[{\"collectionGroup\":\"g\",\"queryScope\":\"%s\",\"fields\":[{\"fieldPath\":\"a\","
             "\"order\":\"ASCENDING\"}]}]}",
             scope);
    CHECK(!femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(doc), "f.json", err,
                                           sizeof(err)));
    char expect[300];
    snprintf(expect, sizeof(expect), "unsupported queryScope %s", scope);
    CHECK(strcmp(err, expect) == 0);
  }
  sf_close(&c);
}

/* Writes `text` to `dir/name` and returns the path in `out`. */
static void sf2_write(const char *dir, const char *name, const char *text, char *out, size_t cap) {
  snprintf(out, cap, "%s/%s", dir, name);
  FILE *fp = fopen(out, "wb");
  CHECK(fp != NULL && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

/* `femu_cli up` with a firebase.json (`--firebase-json`, or the configuration's `firebaseJson` relative to the
 * configuration's directory): the (default) database's rules replace `rules.source`, every database's index file is
 * read and checked, strict refuses ids production could not create, the flag wins over the configuration, and a
 * second flag or an over-long path is refused. The daemon starts and stops at once (stdin is /dev/null). */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_cli_firebase_json(void) {
  static char out[8192], errout[8192];
  char dir[] = "/tmp/femu-sf2cli-XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  char sub[96];
  snprintf(sub, sizeof(sub), "%s/proj", dir);
  CHECK(mkdir(sub, 0700) == 0);
  char bad_rules[160], good_rules[160], bad_idx[160], good_idx[160], fb_bad_rules[160], fb_good[160], fb_bad_idx[160],
      fb_missing_idx[160], fb_strict[160], cfg_rel[160], cfg_rel_good[160], cfg_plain[160], cfg_strict[160],
      cfg_emulator[160], ready[160];
  sf2_write(sub, "bad.rules", "rules_version = '2';\nservice cloud.firestore { nope", bad_rules, sizeof(bad_rules));
  sf2_write(sub, "good.rules", "rules_version = '2';\nservice cloud.firestore { match /{d=**} { allow read; } }\n", good_rules,
            sizeof(good_rules));
  sf2_write(sub, "bad.indexes.json", "{\"indexes\":[{\"fields\":[]}]}", bad_idx, sizeof(bad_idx));
  sf2_write(sub, "good.indexes.json",
            "{\"indexes\":[{\"collectionGroup\":\"g\",\"fields\":[{\"fieldPath\":\"a\",\"order\":\"ASCENDING\"},"
            "{\"fieldPath\":\"b\",\"order\":\"ASCENDING\"}]}]}",
            good_idx, sizeof(good_idx));
  sf2_write(sub, "fb-bad-rules.json", "{\"firestore\":{\"rules\":\"bad.rules\"}}", fb_bad_rules, sizeof(fb_bad_rules));
  sf2_write(sub, "fb-good.json",
            "{\"firestore\":[{\"rules\":\"good.rules\",\"indexes\":\"good.indexes.json\"},{\"database\":\"named\","
            "\"indexes\":\"good.indexes.json\"},{\"database\":\"plain\"}]}",
            fb_good, sizeof(fb_good));
  sf2_write(sub, "fb-bad-idx.json",
            "{\"firestore\":[{\"database\":\"plain\"},{\"database\":\"named\",\"indexes\":\"bad.indexes.json\"}]}",
            fb_bad_idx, sizeof(fb_bad_idx));
  sf2_write(sub, "fb-missing-idx.json", "{\"firestore\":{\"indexes\":\"missing.indexes.json\"}}", fb_missing_idx,
            sizeof(fb_missing_idx));
  sf2_write(sub, "fb-strict.json", "{\"firestore\":[{\"database\":\"Bad_Name\"}]}", fb_strict, sizeof(fb_strict));
  sf2_write(dir, "rel.json", "{\"schemaVersion\":1,\"firebaseJson\":\"proj/fb-bad-rules.json\"}", cfg_rel, sizeof(cfg_rel));
  sf2_write(dir, "rel-good.json", "{\"schemaVersion\":1,\"firebaseJson\":\"proj/fb-good.json\"}", cfg_rel_good,
            sizeof(cfg_rel_good));
  sf2_write(dir, "plain.json", "{\"schemaVersion\":1}", cfg_plain, sizeof(cfg_plain));
  sf2_write(dir, "strict.json", "{\"schemaVersion\":1,\"profile\":\"strict\"}", cfg_strict, sizeof(cfg_strict));
  sf2_write(dir, "emulator.json", "{\"schemaVersion\":1,\"profile\":\"emulator\"}", cfg_emulator, sizeof(cfg_emulator));
  snprintf(ready, sizeof(ready), "%s/ready.json", dir);
#define SF2_UP(...) \
  { "femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--owner-stdin", __VA_ARGS__, NULL }
  /* The (default) database's rules are compiled: a broken file stops the start; a good one starts. */
  {
    const char *const a[] = SF2_UP("--firebase-json", fb_bad_rules);
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 1);
    CHECK(strstr(errout, "does not compile") != NULL);
  }
  {
    const char *const a[] = SF2_UP("--firebase-json", fb_good, "--ready-file", ready);
    int rc = ci_run_cli(a, out, sizeof(out), errout, sizeof(errout));
    if (rc != 0) fprintf(stderr, "good: %s", errout);
    CHECK(rc == 0);
    unlink(ready);
  }
  /* Through the configuration's `firebaseJson`, relative to the configuration's directory. */
  {
    const char *const a[] = SF2_UP("--config", cfg_rel);
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 1);
    CHECK(strstr(errout, "does not compile") != NULL);
  }
  {
    const char *const a[] = SF2_UP("--config", cfg_rel_good);
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 0);
  }
  /* The flag wins over the configuration's `firebaseJson`, whichever comes first. */
  {
    const char *const a[] = SF2_UP("--config", cfg_rel, "--firebase-json", fb_good);
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 0);
    const char *const b[] = SF2_UP("--firebase-json", fb_good, "--config", cfg_rel);
    CHECK(ci_run_cli(b, out, sizeof(out), errout, sizeof(errout)) == 0);
  }
  /* A configuration without `firebaseJson` reads none. */
  {
    const char *const a[] = SF2_UP("--config", cfg_plain);
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 0);
  }
  /* Index files: a refused definition (of a database after the first) and a missing file stop the start. */
  {
    const char *const a[] = SF2_UP("--config", cfg_emulator, "--firebase-json", fb_bad_idx);
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 1);
    char want[300];
    snprintf(want, sizeof want, "error: %s: index without collectionGroup\n", bad_idx);
    CHECK(strcmp(errout, want) == 0);
    const char *const b[] = SF2_UP("--config", cfg_strict, "--firebase-json", fb_missing_idx);
    CHECK(ci_run_cli(b, out, sizeof(out), errout, sizeof(errout)) == 2);
    snprintf(want, sizeof(want), "error: %s/missing.indexes.json: cannot read the index file; create {\"indexes\":[],\"fieldOverrides\":[]} or pass --write-missing-indexes\n", sub);
    CHECK(strcmp(errout, want) == 0);
  }
  /* Strict refuses a database id production could not create; the emulator profile takes it as a declaration
   * error of its own. */
  {
    const char *const a[] = SF2_UP("--config", cfg_strict, "--firebase-json", fb_strict);
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 1);
    CHECK(strstr(errout, "error: firebase.json: the Firestore database \"Bad_Name\" cannot exist in production: ") == errout);
    const char *const b[] = SF2_UP("--firebase-json", fb_strict);
    CHECK(ci_run_cli(b, out, sizeof(out), errout, sizeof(errout)) == 1);
    CHECK(strstr(errout, "error: firebase.json: the Firestore database \"Bad_Name\" cannot exist in production: ") == errout);
    const char *const c[] = SF2_UP("--config", cfg_emulator, "--firebase-json", fb_strict);
    CHECK(ci_run_cli(c, out, sizeof(out), errout, sizeof(errout)) == 2);
    CHECK(strstr(errout, "cannot be declared") != NULL);
  }
  /* Twice, missing, too long. */
  {
    const char *const a[] = SF2_UP("--firebase-json", fb_bad_rules, "--firebase-json", fb_good);
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 0);
    static char longp[1100];
    memset(longp, 'a', 1024U);
    longp[0] = '/';
    longp[1024] = '\0';
    const char *const b[] = SF2_UP("--firebase-json", longp);
    CHECK(ci_run_cli(b, out, sizeof(out), errout, sizeof(errout)) == 1);
    char want[1200];
    snprintf(want, sizeof(want), "error: %s: the path is too long\n", longp);
    CHECK(strcmp(errout, want) == 0);
    longp[1023] = '\0';
    const char *const c2[] = SF2_UP("--firebase-json", longp);
    CHECK(ci_run_cli(c2, out, sizeof(out), errout, sizeof(errout)) == 1);
    CHECK(strstr(errout, "the path is too long") == NULL);
  }
  /* A flag without its value, as the last argument. */
  {
    const char *const a[] = SF2_UP("--config");
    CHECK(ci_run_cli(a, out, sizeof(out), errout, sizeof(errout)) == 2);
    CHECK(strcmp(errout, "error: --config needs a value\n") == 0);
    const char *const b[] = SF2_UP("--firebase-json");
    CHECK(ci_run_cli(b, out, sizeof(out), errout, sizeof(errout)) == 2);
    CHECK(strcmp(errout, "error: --firebase-json needs a value\n") == 0);
  }
#undef SF2_UP
  static const char *const k_names[] = {"bad.rules", "good.rules", "bad.indexes.json", "good.indexes.json",
                                        "fb-bad-rules.json", "fb-good.json", "fb-bad-idx.json", "fb-missing-idx.json",
                                        "fb-strict.json"};
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    char p[200];
    snprintf(p, sizeof(p), "%s/%s", sub, k_names[i]);
    unlink(p);
  }
  unlink(cfg_rel);
  unlink(cfg_rel_good);
  unlink(cfg_plain);
  unlink(cfg_strict);
  unlink(cfg_emulator);
  rmdir(sub);
  rmdir(dir);
}

/* One configured index on `g` whose first field is `first_field` and whose second is `z` ascending, so the shape
 * check passes once the first field is taken. */
static bool sf2_cfg_one(sf_ctx_t *c, const char *first_field, char *err, size_t cap) {
  static char doc[4096];
  snprintf(doc, sizeof(doc), "{\"indexes\":[{\"collectionGroup\":\"g\",\"fields\":[%s,{\"fieldPath\":\"z\",\"order\":\"ASCENDING\"}]}]}",
           first_field);
  return femu_fs_admin_configure_indexes(&c->svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(doc), "f.json", err,
                                         cap);
}

/* Refusals of one configured index field and the modes chosen (`control.rs` `parse_index_field`). */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_configured_index_fields(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  char err[1024] = {0};
  const femu_fs_index_def_t *defs = NULL;
  femu_slice_t db = femu_slice_from_cstr("(default)");
  const char *valid_ttl = "{\"indexes\":[],\"fieldOverrides\":[{\"collectionGroup\":\"items\",\"fieldPath\":\"expires\",\"ttl\":true,\"indexes\":[]}]}";
  const char *invalid_ttl = "{\"indexes\":[],\"fieldOverrides\":[{\"collectionGroup\":\"items\",\"fieldPath\":\"__name__\",\"ttl\":true,\"indexes\":[]}]}";
  CHECK(femu_fs_admin_configure_indexes(&c.svc, db, femu_slice_from_cstr(valid_ttl), "indexes.json", err, sizeof(err)));
  CHECK(!femu_fs_admin_configure_indexes(&c.svc, db, femu_slice_from_cstr(invalid_ttl), "indexes.json", err, sizeof(err)));
  CHECK(strcmp(err, "indexes.json: fieldOverride items.__name__: __name__ is the document name and can never hold a timestamp") == 0);
  /* Check the complete service diagnostic independently of the CLI. */
  {
    char long_name[1502], document[4096], actual[4096], expected[4096];
    memset(long_name, 'x', 1501U);
    long_name[1501] = 0;
    const char *causes[] = {"identifier is 1501 UTF-8 bytes, maximum is 1500", "segment 0 is 1501 bytes, maximum is 1500",
                            "field path is 1501 bytes, maximum is 1500"};
    sf_ctx_t emulator;
    sf_open(&emulator, FEMU_PROFILE_EMULATOR);
    for (size_t i = 0; i < 3; ++i) {
      if (i == 2) long_name[1] = '.';
      const char *group = i == 0 ? long_name : "items";
      const char *field = i == 0 ? "end" : long_name;
      snprintf(document, sizeof(document), "{\"fieldOverrides\":[{\"collectionGroup\":\"%s\",\"fieldPath\":\"%s\",\"ttl\":true}]}", group, field);
      snprintf(expected, sizeof(expected), "indexes.json: fieldOverride %s.%s: %s", group, field, causes[i]);
      CHECK(!femu_fs_admin_configure_indexes(&emulator.svc, db, femu_slice_from_cstr(document), "indexes.json", actual, sizeof(actual)));
      CHECK(strcmp(actual, expected) == 0);
    }
    sf_close(&emulator);
  }
  /* No mode at all. */
  CHECK(!sf2_cfg_one(&c, "{\"fieldPath\":\"a\"}", err, sizeof(err)));
  CHECK(strcmp(err, "index field a has no mode") == 0);
  /* A one-character order is truthy, and so is a fractional number: the first truthy key is the mode. */
  CHECK(!sf2_cfg_one(&c, "{\"fieldPath\":\"a\",\"order\":\"X\",\"arrayConfig\":\"CONTAINS\"}", err, sizeof(err)));
  CHECK(strcmp(err, "index field a: unsupported order") == 0);
  CHECK(!sf2_cfg_one(&c, "{\"fieldPath\":\"a\",\"order\":1.5,\"arrayConfig\":\"CONTAINS\"}", err, sizeof(err)));
  CHECK(strcmp(err, "index field a: unsupported order") == 0);
  CHECK(sf2_cfg_one(&c, "{\"fieldPath\":\"a\",\"order\":0.0,\"arrayConfig\":\"CONTAINS\"}", err, sizeof(err)));
  /* The v1beta1 `mode` ASCENDING. */
  CHECK(sf2_cfg_one(&c, "{\"fieldPath\":\"a\",\"mode\":\"ASCENDING\"}", err, sizeof(err)));
  CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("(default)"), &defs) == 1U);
  CHECK(defs[0].fields[0].mode == FEMU_FS_INDEX_ASCENDING);
  /* A string dimension at the 32-bit limit. */
  CHECK(sf2_cfg_one(&c, "{\"fieldPath\":\"e\",\"vectorConfig\":{\"dimension\":\"4294967295\",\"flat\":{}}}", err, sizeof(err)));
  CHECK(femu_fs_admin_configured_indexes(&c.svc, femu_slice_from_cstr("(default)"), &defs) == 1U);
  CHECK(defs[0].fields[0].mode == FEMU_FS_INDEX_VECTOR && defs[0].fields[0].dimension == 4294967295U);
  /* An invalid field path, echoed up to 400 bytes. */
  CHECK(!sf2_cfg_one(&c, "{\"fieldPath\":\"a..b\",\"order\":\"ASCENDING\"}", err, sizeof(err)));
  CHECK(strcmp(err, "Invalid field path: a..b") == 0);
  {
    char path[402], field[480], want[440];
    memset(path, 'p', 401U);
    path[0] = '1';
    path[401] = '\0';
    snprintf(field, sizeof(field), "{\"fieldPath\":\"%s\",\"order\":\"ASCENDING\"}", path);
    CHECK(!sf2_cfg_one(&c, field, err, sizeof(err)));
    snprintf(want, sizeof(want), "Invalid field path: %.*s", 400, path);
    CHECK(strcmp(err, want) == 0);
  }
  /* A one-character scope is a scope, and refused. */
  CHECK(!femu_fs_admin_configure_indexes(
      &c.svc, femu_slice_from_cstr("(default)"),
      femu_slice_from_cstr("{\"indexes\":[{\"collectionGroup\":\"g\",\"queryScope\":\"X\",\"fields\":[{\"fieldPath\":\"a\","
                           "\"order\":\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"ASCENDING\"}]}]}"),
      "f.json", err, sizeof(err)));
  CHECK(strcmp(err, "unsupported queryScope X") == 0);
  /* 100 fields are taken, 101 refused by the shape check. */
  for (size_t want = 100U; want <= 101U; want++) {
    static char doc[8192];
    size_t n = (size_t)snprintf(doc, sizeof(doc), "{\"indexes\":[{\"collectionGroup\":\"g\",\"fields\":[");
    for (size_t i = 0U; i < want; i++) {
      n += (size_t)snprintf(doc + n, sizeof(doc) - n, "%s{\"fieldPath\":\"f%zu\",\"order\":\"ASCENDING\"}", i > 0U ? "," : "", i);
    }
    snprintf(doc + n, sizeof(doc) - n, "]}]}");
    bool ok = femu_fs_admin_configure_indexes(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(doc), "f.json",
                                              err, sizeof(err));
    CHECK(ok == (want == 100U));
    if (!ok) CHECK(strcmp(err, "f.json: FS-LIMIT-FIELDS-PER-COMPOSITE-INDEX: maximum 100 fields") == 0);
  }
  sf_close(&c);
}
