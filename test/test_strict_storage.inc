/* Compatibility regressions for Cloud Storage under the strict profile.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_STORAGE and in
   test/suites/57-strict-storage.suite, so the main table and the shared files need no edit to add one.

   The reference's Rust tests (`crates/fireemu-adapter-http/tests/storage*.rs`) build their state with
   `TokenAcceptance::Verified` for the strict profile; each test here names the one it ports. The bucket is the
   reference tests' `demo-app.appspot.com`, a default bucket of the project. */

#define FEMU_TEST_SUITES_STRICT_STORAGE(X)     \
  X(test_strict_storage_no_ruleset_and_denials) \
  X(test_strict_storage_framing)                \
  X(test_strict_storage_guards)                 \
  X(test_strict_storage_guard_values)

#define SS_BUCKET "demo-app.appspot.com"
#define SS_ALLOW_ALL \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if true; } } }"
#define SS_DENY_ALL \
  "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read, write: if false; } } }"

static const char kSsDeniedBody[] = "{\n  \"error\": {\n    \"code\": 403,\n    \"message\": \"Permission denied.\"\n  }\n}";

typedef struct {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
} ss_env_t;

/* A storage port under the strict profile (`productionExact` as given), with `rules` loaded unless NULL. */
static void ss_open(ss_env_t *e, bool production_exact, const char *rules) {
  sp_world_init(&e->w, &e->svc, &e->arena, &e->fs_store);
  femu_profile_set(&e->svc.profile, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&e->svc.profile, production_exact);
  e->w.project = "demo-app";
  if (rules != NULL) CHECK(femu_services_set_storage_rules(&e->svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
}

static void ss_close(ss_env_t *e) {
  femu_services_destroy(&e->svc);
  femu_btree_destroy(&e->fs_store);
  femu_arena_destroy(&e->arena);
}

static bool ss_body_is(const sp_world_t *w, const char *want) {
  return femu_slice_eq(w->body, femu_slice_from_cstr(want));
}

static bool ss_body_starts(const sp_world_t *w, const char *want) {
  size_t n = strlen(want);
  return w->body.len >= n && memcmp(w->body.ptr, want, n) == 0;
}

static bool ss_body_ends(const sp_world_t *w, const char *want) {
  size_t n = strlen(want);
  return w->body.len >= n && memcmp(w->body.ptr + w->body.len - n, want, n) == 0;
}

/* A top-level string member of the JSON answer, copied into `out` (empty when absent). */
static const char *ss_field(sp_world_t *w, const char *key, char *out, size_t cap) {
  femu_json_val_t root;
  out[0] = '\0';
  femu_slice_t copy = femu_svc_arena_dup(w->arena, w->body);
  if (copy.ptr == NULL || femu_json_parse(copy, w->arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    return out;
  }
  const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr(key));
  if (v != NULL && v->kind == FEMU_JSON_STRING) snprintf(out, cap, "%.*s", (int)v->u.str_val.len, (const char *)v->u.str_val.ptr);
  return out;
}

/* How many headers named `name` the answer carries. */
static size_t ss_header_count(const sp_world_t *w, const char *name) {
  size_t n = 0U;
  for (size_t i = 0U; i < w->xhc; i++) n += femu_slice_eq(w->xh[i].name, femu_slice_from_cstr(name)) ? 1U : 0U;
  return n;
}

static uint16_t ss_owner(sp_world_t *w, const char *method, const char *path, const char *query, const char *ct,
                         const char *body) {
  return sp_text(w, method, path, query, "Bearer owner", ct, body);
}

/* Ports `strict_refusals_carry_production_bytes_and_the_emulator_profile_the_official_wording` (storage.rs:2433) and
 * the strict half of the no-release refusal (`no_release_refusal`, storage.rs:2622). */
static FEMU_TEST_NOINLINE void test_strict_storage_no_ruleset_and_denials(void) {
  ss_env_t e;
  char path[160];
  snprintf(path, sizeof(path), "/v0/b/%s/o", SS_BUCKET);

  /* No ruleset: production's 400 naming the bucket's project, even for a `demo-` project (the emulator profile
   * admits a `demo-` project instead). */
  ss_open(&e, false, NULL);
  CHECK(sp_text(&e.w, "POST", path, "name=o.txt&uploadType=media", NULL, "text/plain", "hello") == 400U);
  CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8"));
  CHECK(ss_body_is(&e.w,
                   "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Your bucket has not been set up properly for "
                   "Firebase Storage. Please visit 'https://console.firebase.google.com/project/demo-app/storage/rules' to "
                   "set up security rules.\"\n  }\n}"));
  CHECK(sp_text(&e.w, "GET", path, "", NULL, NULL, NULL) == 400U);
  CHECK(sp_body_has(&e.w, "project/demo-app/storage/rules"));
  /* The owner credential is unaffected. */
  CHECK(sp_text(&e.w, "POST", path, "name=o.txt&uploadType=media", "Bearer owner", "text/plain", "hello") == 200U);
  ss_close(&e);

  /* A rules refusal: production's exact bytes, whatever the operation. */
  ss_open(&e, false, SS_DENY_ALL);
  CHECK(sp_text(&e.w, "POST", path, "name=o.txt&uploadType=media", NULL, "text/plain", "hello") == 403U);
  CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8") && ss_body_is(&e.w, kSsDeniedBody));
  CHECK(sp_text(&e.w, "GET", path, "", NULL, NULL, NULL) == 403U);
  CHECK(ss_body_is(&e.w, kSsDeniedBody));
  ss_close(&e);

  /* A metadata PATCH of an absent object under allow-all rules is the same refusal. */
  ss_open(&e, false, SS_ALLOW_ALL);
  snprintf(path, sizeof(path), "/v0/b/%s/o/absent.txt", SS_BUCKET);
  CHECK(sp_text(&e.w, "PATCH", path, "", NULL, "application/json", "{}") == 403U);
  CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8") && ss_body_is(&e.w, kSsDeniedBody));
  ss_close(&e);

  /* A list under rules_version 1: production's layout of the refusal. */
  ss_open(&e, false, "service firebase.storage { match /b/{bucket}/o { match /{allPaths=**} { allow read; } } }");
  snprintf(path, sizeof(path), "/v0/b/%s/o", SS_BUCKET);
  CHECK(sp_text(&e.w, "GET", path, "", NULL, NULL, NULL) == 400U);
  CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8"));
  CHECK(ss_body_is(&e.w,
                   "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Listing objects in a bucket is disallowed for "
                   "rules_version = \\\"1\\\".\\nPlease update storage security rules to rules_version = \\\"2\\\" to use "
                   "list.\"\n  }\n}"));
  ss_close(&e);
}

static const char kSs412Body[] =
    "{\n  \"error\": {\n    \"code\": 412,\n    \"message\": \"At least one of the pre-conditions you specified did not "
    "hold.\",\n    \"errors\": [\n      {\n        \"message\": \"At least one of the pre-conditions you specified did "
    "not hold.\",\n        \"domain\": \"global\",\n        \"reason\": \"conditionNotMet\",\n        \"locationType\": "
    "\"header\",\n        \"location\": \"If-Match\"\n      }\n    ]\n  }\n}\n";

/* Ports `strict_frames_json_answers_as_production_does_and_the_emulator_profile_as_the_official_one`
 * (storage.rs:3741): an upper-case charset on both dialects, the JSON API's error in its pretty layout with a final
 * line feed, a bare `application/json` on its 204, the 308 left as text, and the object resource laid out. */
static FEMU_TEST_NOINLINE void test_strict_storage_framing(void) {
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
  CHECK(sp_text(&e.w, "POST", "/v0/b/" SS_BUCKET "/o", "name=f.txt&uploadType=media", NULL, "text/plain", "hello") ==
        200U);
  CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/absent.txt", "", NULL, NULL) == 404U);
  CHECK(ss_body_is(&e.w,
                   "{\n  \"error\": {\n    \"code\": 404,\n    \"message\": \"No such object: " SS_BUCKET
                   "/absent.txt\",\n    \"errors\": [\n      {\n        \"message\": \"No such object: " SS_BUCKET
                   "/absent.txt\",\n        \"domain\": \"global\",\n        \"reason\": \"notFound\"\n      }\n    ]\n  "
                   "}\n}\n"));
  CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8"));
  CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/f.txt", "", NULL, NULL) == 200U);
  CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8"));
  CHECK(ss_body_starts(&e.w, "{\n  \"kind\": \"storage#object\",\n  \"id\"") && ss_body_ends(&e.w, "}\n"));
  /* `strict_json_api_answers_carry_exactly_the_recorded_header_names` (storage.rs:8436): the metadata read. */
  char hv[256], etag[64];
  CHECK(e.w.xhc == 5U && ss_header_count(&e.w, "vary") == 2U);
  CHECK(strcmp(sp_header(&e.w, "cache-control", hv, sizeof(hv)), "private, max-age=0, must-revalidate, no-transform") == 0);
  CHECK(strcmp(sp_header(&e.w, "expires", hv, sizeof(hv)), "Tue, 14 Nov 2023 22:46:40 GMT") == 0);
  CHECK(strcmp(sp_header(&e.w, "etag", hv, sizeof(hv)), ss_field(&e.w, "etag", etag, sizeof(etag))) == 0);
  CHECK(sp_text(&e.w, "GET", "/v0/b/" SS_BUCKET "/o/f.txt", "", NULL, NULL, NULL) == 200U);
  CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8") && ss_body_starts(&e.w, "{\n  \"name\": \"f.txt\",\n"));
  CHECK(!ss_body_ends(&e.w, "\n"));
  CHECK(ss_owner(&e.w, "DELETE", "/storage/v1/b/" SS_BUCKET "/o/f.txt", "", NULL, NULL) == 204U);
  CHECK(sp_ct_is(&e.w, "application/json") && e.w.body.len == 0U);

  /* Only the 204 gains a content type: a resumable status query answers 308 as text. */
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=resumable&name=r.bin", NULL, "") ==
        200U);
  char loc[512];
  CHECK(sp_header(&e.w, "location", loc, sizeof(loc)) != NULL);
  const char *q = strchr(loc, '?');
  CHECK(q != NULL);
  femu_http_header_t h[2] = {{femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
                             {femu_slice_from_cstr("Content-Range"), femu_slice_from_cstr("bytes */4")}};
  CHECK(sp_call(&e.w, "PUT", "/upload/storage/v1/b/" SS_BUCKET "/o", q + 1, h, 2U, femu_slice_from_cstr("")) == 308U);
  CHECK(sp_ct_is(&e.w, "text/plain; charset=utf-8"));
  ss_close(&e);

  /* The emulator profile keeps the official framing: lower-case charset, compact bodies, no type on the 204. */
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  w.project = "demo-app";
  CHECK(femu_services_set_storage_rules(&svc, femu_slice_from_cstr(SS_ALLOW_ALL), NULL, NULL) == FEMU_CEL_OK);
  CHECK(sp_text(&w, "POST", "/v0/b/" SS_BUCKET "/o", "name=f.txt&uploadType=media", NULL, "text/plain", "hello") == 200U);
  CHECK(sp_ct_is(&w, "application/json; charset=utf-8") && w.body.len > 0U && w.body.ptr[1] != '\n');
  CHECK(sp_text(&w, "GET", "/storage/v1/b/" SS_BUCKET "/o/absent.txt", "", "Bearer owner", NULL, NULL) == 404U);
  CHECK(sp_ct_is(&w, "application/json; charset=utf-8") && w.body.len < 200U);
  CHECK(sp_text(&w, "DELETE", "/storage/v1/b/" SS_BUCKET "/o/f.txt", "", "Bearer owner", NULL, NULL) == 204U);
  CHECK(w.ct == NULL);
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}

static uint16_t ss_guard_call(sp_world_t *w, const char *method, const char *object, const char *query,
                              const char *body) {
  char path[256];
  snprintf(path, sizeof(path), "/storage/v1/b/" SS_BUCKET "/o/%s", object);
  return ss_owner(w, method, path, query, "application/json", body);
}

static uint16_t ss_guard_upload(sp_world_t *w, const char *name, const char *extra_query) {
  char query[256];
  snprintf(query, sizeof(query), "uploadType=media&name=%s%s", name, extra_query);
  return ss_owner(w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", query, "application/octet-stream", "hello");
}

/* Ports `json_api_object_guards_and_put_answer_as_recorded` (storage.rs:3941): a not-match guard naming the current
 * value is 304 with no body on every method (a media read says octet-stream), a match guard that fails is the
 * recorded 412 (a media read answers the sentence as HTML), and a negative not-match guard holds. */
static FEMU_TEST_NOINLINE void test_strict_storage_guards(void) {
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
  char gen[64], q[256], tmp[128];
  CHECK(ss_guard_upload(&e.w, "g.bin", "&ifGenerationMatch=0") == 200U);
  CHECK(ss_field(&e.w, "generation", gen, sizeof(gen))[0] != '\0');
  /* A second upload guarded by `ifGenerationMatch=0` fails: the object exists. */
  CHECK(ss_guard_upload(&e.w, "g.bin", "&ifGenerationMatch=0") == 412U);
  CHECK(ss_body_is(&e.w, kSs412Body));
  const char *body = "{\"contentType\":\"application/octet-stream\",\"metadata\":{\"marker\":\"subject-update\"}}";
  static const char *const k_writes[] = {"PATCH", "PUT"};
  for (size_t i = 0U; i < 2U; i++) {
    snprintf(q, sizeof(q), "ifGenerationNotMatch=%s", gen);
    CHECK(ss_guard_call(&e.w, k_writes[i], "g.bin", q, body) == 304U);
    CHECK(e.w.body.len == 0U && sp_ct_is(&e.w, "application/json"));
    snprintf(q, sizeof(q), "ifGenerationMatch=%s&ifMetagenerationNotMatch=1", gen);
    CHECK(ss_guard_call(&e.w, k_writes[i], "g.bin", q, body) == 304U);
  }
  snprintf(q, sizeof(q), "&ifGenerationNotMatch=%s", gen);
  CHECK(ss_guard_upload(&e.w, "g.bin", q) == 304U);
  CHECK(e.w.body.len == 0U && sp_ct_is(&e.w, "application/json"));
  snprintf(q, sizeof(q), "ifGenerationNotMatch=%s", gen);
  CHECK(ss_guard_call(&e.w, "DELETE", "g.bin", q, "") == 304U);
  CHECK(e.w.body.len == 0U && sp_ct_is(&e.w, "application/json"));
  CHECK(ss_guard_call(&e.w, "GET", "g.bin", q, "") == 304U);
  CHECK(sp_ct_is(&e.w, "application/json"));
  snprintf(q, sizeof(q), "alt=media&ifGenerationNotMatch=%s", gen);
  CHECK(ss_guard_call(&e.w, "GET", "g.bin", q, "") == 304U);
  CHECK(sp_ct_is(&e.w, "application/octet-stream") && e.w.body.len == 0U);

  /* 412: a match guard that does not hold; a negative match guard never holds. */
  char q412[5][128];
  snprintf(q412[0], sizeof(q412[0]), "ifGenerationMatch=999999");
  snprintf(q412[1], sizeof(q412[1]), "ifGenerationMatch=%s&ifMetagenerationMatch=-1", gen);
  snprintf(q412[2], sizeof(q412[2]), "ifGenerationMatch=%s&ifMetagenerationMatch=-1", gen);
  snprintf(q412[3], sizeof(q412[3]), "ifGenerationMatch=%s&ifMetagenerationMatch=-1", gen);
  snprintf(q412[4], sizeof(q412[4]), "ifGenerationMatch=999999");
  static const char *const k_412_methods[] = {"PATCH", "PUT", "DELETE", "GET", "GET"};
  for (size_t i = 0U; i < 5U; i++) {
    CHECK(ss_guard_call(&e.w, k_412_methods[i], "g.bin", q412[i], body) == 412U);
    CHECK(ss_body_is(&e.w, kSs412Body) && sp_ct_is(&e.w, "application/json; charset=UTF-8"));
  }
  CHECK(ss_guard_call(&e.w, "GET", "g.bin", "alt=media&ifGenerationMatch=999999", "") == 412U);
  CHECK(ss_body_is(&e.w, "At least one of the pre-conditions you specified did not hold."));
  CHECK(sp_ct_is(&e.w, "text/html; charset=UTF-8"));

  /* A negative not-match guard holds: PUT updates and the metageneration moves. */
  snprintf(q, sizeof(q), "ifGenerationMatch=%s&ifMetagenerationNotMatch=-1", gen);
  CHECK(ss_guard_call(&e.w, "PUT", "g.bin", q, body) == 200U);
  CHECK(strcmp(ss_field(&e.w, "kind", tmp, sizeof(tmp)), "storage#object") == 0);
  CHECK(strcmp(ss_field(&e.w, "metageneration", tmp, sizeof(tmp)), "2") == 0);
  CHECK(strcmp(ss_field(&e.w, "generation", tmp, sizeof(tmp)), gen) == 0);
  CHECK(sp_body_has(&e.w, "\"marker\": \"subject-update\""));
  CHECK(ss_guard_call(&e.w, "DELETE", "g.bin", q, "") == 204U);
  CHECK(ss_guard_call(&e.w, "GET", "g.bin", "", "") == 404U);
  ss_close(&e);
}

/* The recorded 400 for a guard value that is no `long`. */
static const char *ss_invalid_long(char *out, size_t cap, const char *value, const char *key) {
  snprintf(out, cap,
           "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Invalid long value: '%s'.\",\n    \"errors\": [\n  "
           "    {\n        \"message\": \"Invalid long value: '%s'.\",\n        \"domain\": \"global\",\n        "
           "\"reason\": \"invalidParameter\",\n        \"locationType\": \"parameter\",\n        \"location\": \"%s\"\n "
           "     }\n    ]\n  }\n}\n",
           value, value, key);
  return out;
}

/* Ports `strict_guard_values_that_are_no_long_answer_the_recorded_400` (storage.rs:4076) and the guard half of
 * `json_api_preconditions_generations_and_ranges_are_strict` (storage.rs:4677): the recorded lengths, a generation
 * guard read by the same parser, a refused write that changes nothing, the mutually exclusive pair, and a generation
 * selector that names no generation. */
static FEMU_TEST_NOINLINE void test_strict_storage_guard_values(void) {
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
  char gen[64], q[256], want[1024], tmp[64];
  CHECK(ss_guard_upload(&e.w, "l.bin", "") == 200U);
  CHECK(ss_field(&e.w, "generation", gen, sizeof(gen))[0] != '\0');
  static const struct {
    const char *value, *key;
    size_t len;
  } k_rows[] = {{"", "ifMetagenerationMatch", 311U},          {"", "ifMetagenerationNotMatch", 314U},
                {"1.5", "ifMetagenerationMatch", 317U},       {"1.5", "ifMetagenerationNotMatch", 320U},
                {"not-a-number", "ifMetagenerationMatch", 335U}, {"not-a-number", "ifMetagenerationNotMatch", 338U}};
  static const char *const k_methods[] = {"PATCH", "PUT", "DELETE"};
  for (size_t m = 0U; m < 3U; m++) {
    for (size_t r = 0U; r < sizeof(k_rows) / sizeof(k_rows[0]); r++) {
      snprintf(q, sizeof(q), "ifGenerationMatch=%s&%s=%s", gen, k_rows[r].key, k_rows[r].value);
      CHECK(ss_guard_call(&e.w, k_methods[m], "l.bin", q, "{\"metadata\":{\"k\":\"v\"}}") == 400U);
      CHECK(e.w.body.len == k_rows[r].len);
      CHECK(ss_body_is(&e.w, ss_invalid_long(want, sizeof(want), k_rows[r].value, k_rows[r].key)));
      CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8"));
    }
    CHECK(ss_guard_call(&e.w, k_methods[m], "l.bin", "ifGenerationNotMatch=abc", "{\"metadata\":{\"k\":\"v\"}}") == 400U);
    CHECK(ss_body_is(&e.w, ss_invalid_long(want, sizeof(want), "abc", "ifGenerationNotMatch")));
    CHECK(ss_guard_call(&e.w, "GET", "l.bin", "", "") == 200U);
    CHECK(strcmp(ss_field(&e.w, "metageneration", tmp, sizeof(tmp)), "1") == 0);
  }
  /* A GET reads the guards with the same parser. */
  CHECK(ss_guard_call(&e.w, "GET", "l.bin", "ifGenerationMatch=garbage", "") == 400U);
  CHECK(ss_body_is(&e.w, ss_invalid_long(want, sizeof(want), "garbage", "ifGenerationMatch")));
  /* A match and a not-match guard on the same field are refused. */
  CHECK(ss_guard_call(&e.w, "GET", "l.bin", "ifGenerationMatch=1&ifGenerationNotMatch=2", "") == 400U);
  CHECK(sp_body_has(&e.w, "if...Match and if...NotMatch on the same field are mutually exclusive"));
  CHECK(ss_guard_call(&e.w, "PATCH", "l.bin", "ifMetagenerationMatch=1&ifMetagenerationNotMatch=2", "{}") == 400U);
  /* A generation selector that names no generation is not found, on a read, a patch and a delete. */
  CHECK(ss_guard_call(&e.w, "DELETE", "l.bin", "generation=99999", "") == 404U);
  CHECK(sp_body_has(&e.w, "\"reason\": \"notFound\""));
  CHECK(ss_guard_call(&e.w, "PATCH", "l.bin", "generation=99999", "{}") == 404U);
  CHECK(ss_guard_call(&e.w, "GET", "l.bin", "generation=99999", "") == 404U);
  snprintf(q, sizeof(q), "generation=%s", gen);
  CHECK(ss_guard_call(&e.w, "GET", "l.bin", q, "") == 200U);
  /* A negative value is a number: it fails a match guard and holds a not-match guard. */
  CHECK(ss_guard_call(&e.w, "PATCH", "l.bin", "ifMetagenerationMatch=-1", "{\"metadata\":{\"k\":\"v\"}}") == 412U);
  CHECK(ss_guard_call(&e.w, "PATCH", "l.bin", "ifMetagenerationNotMatch=-1", "{\"metadata\":{\"k\":\"v\"}}") == 200U);
  CHECK(ss_guard_call(&e.w, "DELETE", "l.bin", "ifMetagenerationNotMatch=-1", "") == 204U);
  CHECK(ss_guard_call(&e.w, "GET", "l.bin", "", "") == 404U);
  ss_close(&e);

  /* The emulator profile reads no guard (`the_emulator_profile_ignores_every_json_api_guard`, storage.rs:4297). */
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  sp_world_t w;
  sp_world_init(&w, &svc, &arena, &fs_store);
  w.project = "demo-app";
  CHECK(ss_guard_upload(&w, "l.bin", "&ifGenerationMatch=abc") == 200U);
  CHECK(ss_guard_upload(&w, "l.bin", "&ifGenerationMatch=0") == 200U);
  CHECK(ss_guard_call(&w, "GET", "l.bin", "ifGenerationMatch=999", "") == 200U);
  CHECK(ss_guard_call(&w, "PATCH", "l.bin", "ifMetagenerationMatch=abc", "{}") == 200U);
  CHECK(ss_guard_call(&w, "DELETE", "l.bin", "ifGenerationMatch=999", "") == 204U);
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);
  femu_arena_destroy(&arena);
}
