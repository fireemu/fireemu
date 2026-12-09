/* Compatibility regressions for the second strict Firestore unit: `firebase.json` (named databases, rules and index
   files), the Firestore Admin API (databases, indexes, operations) and the Standard edition's limits with production's
   words. test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE_2 and in
   test/suites/45-strict-firestore-2.suite. */

#include "femu_firebase_json.h"

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_2(X) \
  X(test_strict_firestore_2_firebase_json_shapes) \
  X(test_strict_firestore_2_firebase_json_refusals) \
  X(test_strict_firestore_2_firebase_json_profile) \
  X(test_strict_firestore_2_firebase_json_declares)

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
 * hooks are accepted. `functions` gives the default codebase's source; every other section is reported. */
static FEMU_TEST_NOINLINE void test_strict_firestore_2_firebase_json_shapes(void) {
  femu_firebase_json_t fb;
  char err[512] = {0}, notes[4096] = {0};
  CHECK(sf2_parse("{\"firestore\":{\"rules\":\"firestore.rules\",\"indexes\":\"firestore.indexes.json\","
                  "\"predeploy\":[\"x\"],\"postdeploy\":\"y\"}}",
                  "/p", &fb, notes, err, sizeof(err)));
  CHECK(fb.database_count == 1U);
  CHECK(strcmp(fb.databases[0].database, "(default)") == 0);
  CHECK(strcmp(fb.databases[0].rules, "/p/firestore.rules") == 0);
  CHECK(strcmp(fb.databases[0].indexes, "/p/firestore.indexes.json") == 0);
  CHECK(fb.functions_source[0] == '\0' && notes[0] == '\0');

  /* `index` is read where `indexes` is absent; `indexes` wins when both are there. An absolute path stands. */
  CHECK(sf2_parse("{\"firestore\":{\"index\":\"/abs/i.json\"}}", ".", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].indexes, "/abs/i.json") == 0 && fb.databases[0].rules[0] == '\0');
  CHECK(sf2_parse("{\"firestore\":{\"index\":\"a.json\",\"indexes\":\"b.json\"}}", ".", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].indexes, "./b.json") == 0);
  /* A base with a trailing slash is not doubled. */
  CHECK(sf2_parse("{\"firestore\":{\"rules\":\"r\"}}", "/p/", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(fb.databases[0].rules, "/p/r") == 0);

  /* The array form: each entry declares its database; a named entry's rules are reported (one ruleset here). */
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
  CHECK(strcmp(notes, "firestore[1].rules (database txn-0123456789abcdef0123456789abcdef) is not read: femu_cli holds one "
                      "Firestore ruleset, the (default) database's\n") == 0);
  /* An entry without `database` is the default database; an empty array declares nothing. */
  CHECK(sf2_parse("{\"firestore\":[{\"rules\":\"r\"}]}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(fb.database_count == 1U && strcmp(fb.databases[0].database, "(default)") == 0);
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
  CHECK(sf2_parse("{\"storage\":{\"rules\":\"s\"},\"emulators\":{},\"hosting\":{}}", "/w", &fb, notes, err, sizeof(err)));
  CHECK(strcmp(notes, "emulators in firebase.json is not read by femu_cli and is ignored\n"
                      "hosting in firebase.json is not read by femu_cli and is ignored\n"
                      "storage in firebase.json is not read by femu_cli and is ignored\n") == 0);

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
      {"{", "f.json: firebase.json does not parse"},
      {"{\"firestore\":3}", "firebase.json: firestore must be an object or an array"},
      {"{\"firestore\":\"x\"}", "firebase.json: firestore must be an object or an array"},
      {"{\"firestore\":[{},1]}", "firebase.json: firestore[1] must be an object"},
      {"{\"firestore\":{\"rulez\":\"x\"}}", "firebase.json: unknown key firestore.rulez"},
      {"{\"firestore\":[{\"database\":\"a\",\"zzz\":1}]}", "firebase.json: unknown key firestore[0].zzz"},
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
    char doc[2400];
    char longname[1100];
    memset(longname, 'a', 1020U);
    longname[1020] = '\0';
    snprintf(doc, sizeof(doc), "{\"firestore\":{\"rules\":\"%s\"}}", longname);
    CHECK(femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/abcd", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "firebase.json: firestore.rules is longer than 1023 bytes") == 0);
    size_t n = (size_t)snprintf(doc, sizeof(doc), "{\"firestore\":[{}");
    for (unsigned i = 1U; i < FEMU_FIREBASE_JSON_MAX_DATABASES; i++) n += (size_t)snprintf(doc + n, sizeof(doc) - n, ",{\"database\":\"db-%u\"}", i);
    snprintf(doc + n, sizeof(doc) - n, "]}");
    CHECK(femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(fb.database_count == FEMU_FIREBASE_JSON_MAX_DATABASES);
    snprintf(doc + n, sizeof(doc) - n, ",{\"database\":\"db-99\"}]}");
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/", &fb, NULL, NULL, err, sizeof(err)));
    CHECK(strcmp(err, "firebase.json: firestore declares more than 17 databases, more than femu_cli holds") == 0);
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
    sf_close(&c);
  }
}
