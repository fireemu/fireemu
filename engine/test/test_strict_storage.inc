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
  X(test_strict_storage_guard_values)           \
  X(test_strict_storage_media_headers)          \
  X(test_strict_storage_ranges)                 \
  X(test_strict_storage_list_page_size)         \
  X(test_strict_storage_malformed_bearer)       \
  X(test_strict_storage_id_token_bearer)        \
  X(test_strict_storage_put_replaces)           \
  X(test_strict_storage_generations)            \
  X(test_strict_storage_undeclared_notes)       \
  X(test_strict_storage_refuse_missing_buckets) \
  X(test_strict_storage_invalid_bucket_names)   \
  X(test_strict_storage_upload_names)           \
  X(test_strict_storage_guard_matrix)           \
  X(test_strict_storage_production_helpers)     \
  X(test_strict_storage_value_edges)            \
  X(test_strict_storage_recorded_header_names)  \
  X(test_strict_storage_media_metadata)

#include "femu_storage_production.h"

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

static void ss_discard_note(void *ctx, femu_slice_t line) {
  (void)ctx;
  (void)line;
}

/* A storage port under the strict profile (`productionExact` as given), with `rules` loaded unless NULL. Notes are
 * dropped unless a test collects them. */
static void ss_open(ss_env_t *e, bool production_exact, const char *rules) {
  sp_world_init(&e->w, &e->svc, &e->arena, &e->fs_store);
  e->svc.on_storage_note = ss_discard_note;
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
  CHECK((size_t)snprintf(query, sizeof(query), "uploadType=media&name=%s%s", name, extra_query) < sizeof(query));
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
  char tag[64], quoted[80], weak[88];
  CHECK(ss_field(&e.w, "etag", tag, sizeof(tag))[0] != '\0');
  snprintf(quoted, sizeof(quoted), "\"%s\"", tag);
  snprintf(weak, sizeof(weak), "W/%s", quoted);
  const char *validators[] = {tag, quoted, weak, "*", "different"};
  for (unsigned media = 0; media < 2; media++) {
    const char *path = media ? "/download/storage/v1/b/" SS_BUCKET "/o/g.bin" : "/storage/v1/b/" SS_BUCKET "/o/g.bin";
    for (unsigned i = 0; i < 5; i++) {
      femu_http_header_t headers[] = {{femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
                                      {femu_slice_from_cstr("If-None-Match"), femu_slice_from_cstr(validators[i])}};
      CHECK(sp_call(&e.w, "GET", path, media ? "alt=media" : "", headers, 2U, femu_slice_from_cstr("")) ==
            (i == 4 ? 200U : 304U));
      CHECK(i == 4 ? (media ? ss_body_is(&e.w, "hello") : e.w.body.len > 0U) : e.w.body.len == 0U);
    }
  }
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

/* Ports `the_firebase_list_refuses_max_results_zero_only_under_strict_and_keeps_its_key_set` (storage.rs:3903) and
 * `the_json_api_list_with_max_results_zero_is_the_bare_kind_only_under_strict` (storage.rs:4398), with the strict
 * refusal of a page size or a page token it cannot read (reference `fb_list`, UNRECORDED wording reused). */
static FEMU_TEST_NOINLINE void test_strict_storage_list_page_size(void) {
  static const char k_positive[] =
      "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Expect maxResults to be a positive number.\"\n  }\n}";
  for (int strict = 0; strict < 2; strict++) {
    ss_env_t e;
    ss_open(&e, false, SS_ALLOW_ALL);
    if (strict == 0) femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
    const char *fb = "/v0/b/" SS_BUCKET "/o";
    CHECK(sp_text(&e.w, "GET", fb, "maxResults=2", NULL, NULL, NULL) == 200U);
    CHECK(sp_body_has(&e.w, "\"prefixes\"") && sp_body_has(&e.w, "\"items\""));
    CHECK(sp_text(&e.w, "GET", fb, "maxResults=0", NULL, NULL, NULL) == (strict ? 400U : 200U));
    if (strict == 1) {
      CHECK(ss_body_is(&e.w, k_positive) && e.w.body.len == 97U);
      CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8"));
      static const char *const k_unread[] = {"maxResults=abc", "maxResults=", "maxResults=-1", "maxResults=1.5"};
      for (size_t i = 0U; i < 4U; i++) {
        CHECK(sp_text(&e.w, "GET", fb, k_unread[i], NULL, NULL, NULL) == 400U);
        CHECK(ss_body_is(&e.w, k_positive));
      }
      /* Read before the rules: a denied list says the page size is wrong first. */
      CHECK(femu_services_set_storage_rules(&e.svc, femu_slice_from_cstr(SS_DENY_ALL), NULL, NULL) == FEMU_CEL_OK);
      CHECK(sp_text(&e.w, "GET", fb, "maxResults=x", NULL, NULL, NULL) == 400U);
      CHECK(sp_text(&e.w, "GET", fb, "maxResults=0", NULL, NULL, NULL) == 403U);
      CHECK(sp_text(&e.w, "GET", fb, "pageToken=YQ", NULL, NULL, NULL) == 403U);
      CHECK(sp_text(&e.w, "GET", fb, "pageToken=%25", NULL, NULL, NULL) == 400U);
      CHECK(sp_text(&e.w, "GET", fb, "pageToken=*", NULL, NULL, NULL) == 400U);
      CHECK(femu_services_set_storage_rules(&e.svc, femu_slice_from_cstr(SS_ALLOW_ALL), NULL, NULL) == FEMU_CEL_OK);
      CHECK(sp_text(&e.w, "GET", fb, "maxResults=%2B1", NULL, NULL, NULL) == 200U);
      CHECK(sp_text(&e.w, "GET", fb, "pageToken=*", NULL, NULL, NULL) == 400U);
      CHECK(ss_body_is(&e.w, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Invalid pageToken.\"\n  }\n}"));
      /* `/w==` decodes to 0xFF and `Y-_a` to `c` 0xEF 0xDA, which are no UTF-8; `YQ==`, `YQ`, `Pz8-`, `Pz8_`, a
       * percent-encoded plus and an empty token read. A literal plus becomes an invalid space. */
      CHECK(sp_text(&e.w, "GET", fb, "pageToken=%2Fw%3D%3D", NULL, NULL, NULL) == 400U);
      CHECK(sp_text(&e.w, "GET", fb, "pageToken=Y-_a", NULL, NULL, NULL) == 400U);
      CHECK(sp_text(&e.w, "GET", fb, "pageToken=Pz8+", NULL, NULL, NULL) == 400U);
      static const char *const k_tokens[] = {"pageToken=YQ%3D%3D", "pageToken=YQ", "pageToken=", "pageToken=Pz8-",
                                             "pageToken=Pz8_",     "pageToken=Pz8%2B", "pageToken=YQ=*"};
      for (size_t i = 0U; i < sizeof(k_tokens) / sizeof(k_tokens[0]); i++) {
        CHECK(sp_text(&e.w, "GET", fb, k_tokens[i], NULL, NULL, NULL) == 200U);
      }
    } else {
      CHECK(sp_text(&e.w, "GET", fb, "maxResults=abc", NULL, NULL, NULL) == 200U);
      CHECK(sp_text(&e.w, "GET", fb, "pageToken=*", NULL, NULL, NULL) == 200U);
    }
    CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=l.txt", "text/plain",
                   "x") == 200U);
    CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o", "maxResults=0", NULL, NULL) == 200U);
    if (strict == 1) {
      CHECK(ss_body_is(&e.w, "{\n  \"kind\": \"storage#objects\"\n}\n") && e.w.body.len == 32U);
      CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8"));
    } else {
      char tok[64];
      CHECK(strcmp(ss_field(&e.w, "nextPageToken", tok, sizeof(tok)), "l.txt") == 0);
    }
    CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o", "maxResults=1", NULL, NULL) == 200U);
    CHECK(sp_body_has(&e.w, "l.txt"));
    CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=z.txt", "text/plain",
                   "x") == 200U);
    CHECK(sp_text(&e.w, "GET", fb, "maxResults=%2B1", NULL, NULL, NULL) == 200U);
    CHECK(sp_body_has(&e.w, "l.txt") && !sp_body_has(&e.w, "z.txt") && sp_body_has(&e.w, "bC50eHQ="));
    CHECK(sp_text(&e.w, "GET", fb, "pageToken=bC50eHQ=*", NULL, NULL, NULL) == 200U);
    CHECK(!sp_body_has(&e.w, "l.txt") && sp_body_has(&e.w, "z.txt"));
    ss_close(&e);
  }
}

static const char kSsInvalidCredentials[] =
    "{\n  \"error\": {\n    \"code\": 401,\n    \"message\": \"Invalid Credentials\",\n    \"errors\": [\n      {\n        "
    "\"message\": \"Invalid Credentials\",\n        \"domain\": \"global\",\n        \"reason\": \"authError\",\n        "
    "\"locationType\": \"header\",\n        \"location\": \"Authorization\"\n      }\n    ]\n  }\n}\n";

/* `Bearer <header>.<payload>.<signature>` with `payload` encoded as unpadded Base64url (the tests' `jwt`). */
static const char *ss_bearer_jwt(femu_arena_t *arena, const char *payload) {
  femu_slice_t h, p, s;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"alg\":\"RS256\",\"kid\":\"k\",\"typ\":\"JWT\"}"), arena, &h) ==
        FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr(payload), arena, &p) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr("signature"), arena, &s) == FEMU_CRYPTO_OK);
  size_t n = 7U + h.len + 1U + p.len + 1U + s.len + 1U;
  char *out = (char *)femu_arena_alloc(arena, n);
  CHECK(out != NULL);
  snprintf(out, n, "Bearer %.*s.%.*s.%.*s", (int)h.len, (const char *)h.ptr, (int)p.len, (const char *)p.ptr,
           (int)s.len, (const char *)s.ptr);
  return out;
}

static bool ss_is_invalid_credentials(const sp_world_t *w) {
  char buf[96];
  return w->status == 401U && ss_body_is(w, kSsInvalidCredentials) && sp_ct_is(w, "application/json; charset=UTF-8") &&
         ss_header_count(w, "vary") == 2U &&
         strcmp(sp_header(w, "cache-control", buf, sizeof(buf)), "no-cache, no-store, max-age=0, must-revalidate") == 0 &&
         strcmp(sp_header(w, "expires", buf, sizeof(buf)), "Mon, 01 Jan 1990 00:00:00 GMT") == 0;
}

/* Ports `strict_refuses_a_malformed_bearer_on_the_json_api_patch_as_production_does` (storage.rs:2527): any `Bearer`
 * but the owner's on the JSON API object PATCH is the recorded 401, before the body or the object is read; the
 * short spelling, other methods and an absent credential are not refused, nor is anything under the emulator
 * profile. */
static FEMU_TEST_NOINLINE void test_strict_storage_malformed_bearer(void) {
  CHECK(strlen(kSsInvalidCredentials) == 285U);
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
  const char *malformed = "Bearer ya29.abcdefghijklmnopqrstuvwx";
  CHECK(sp_text(&e.w, "POST", "/v0/b/" SS_BUCKET "/o", "name=present.txt&uploadType=media", NULL, "text/plain",
                "hello") == 200U);
  static const char *const k_names[] = {"present.txt", "present.txt", "absent.txt", "absent.txt"};
  static const char *const k_bodies[] = {"{\"cacheControl\": \"no-store\"}", "{not json",
                                         "{\"cacheControl\": \"no-store\"}", "{not json"};
  for (size_t i = 0U; i < 4U; i++) {
    char path[128];
    snprintf(path, sizeof(path), "/storage/v1/b/" SS_BUCKET "/o/%s", k_names[i]);
    (void)sp_text(&e.w, "PATCH", path, "", malformed, "application/json", k_bodies[i]);
    CHECK(ss_is_invalid_credentials(&e.w));
  }
  /* `Bearer` alone, and a value with a control character, are refused the same way. */
  CHECK(sp_text(&e.w, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/present.txt", "", "Bearer ", "application/json", "{}") ==
        401U);
  CHECK(sp_text(&e.w, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/present.txt", "", "Bearer owner\x01", "application/json",
                "{}") == 401U);
  CHECK(ss_owner(&e.w, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/present.txt", "", "application/json",
                 "{\"cacheControl\": \"no-store\"}") == 200U);
  char tmp[64];
  CHECK(strcmp(ss_field(&e.w, "cacheControl", tmp, sizeof(tmp)), "no-store") == 0);
  CHECK(strcmp(ss_field(&e.w, "metageneration", tmp, sizeof(tmp)), "2") == 0);
  CHECK(sp_text(&e.w, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/present.txt", "", NULL, "application/json", "{}") != 401U);
  CHECK(sp_text(&e.w, "PATCH", "/b/" SS_BUCKET "/o/present.txt", "", malformed, "application/json", "{}") != 401U);
  CHECK(sp_text(&e.w, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/present.txt", "", "Basic abc", "application/json", "{}") !=
        401U);
  CHECK(sp_text(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/present.txt", "", malformed, NULL, NULL) == 200U);
  ss_close(&e);

  ss_open(&e, false, SS_ALLOW_ALL);
  femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
  CHECK(sp_text(&e.w, "POST", "/v0/b/" SS_BUCKET "/o", "name=present.txt&uploadType=media", NULL, "text/plain",
                "hello") == 200U);
  CHECK(sp_text(&e.w, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/present.txt", "", malformed, "application/json",
                "{\"cacheControl\": \"no-store\"}") == 200U);
  ss_close(&e);
}

/* Ports the ID-token half of storage_permissive_gaps.rs (888-1048): a Firebase ID token presented as an OAuth bearer
 * is the 401 on every JSON API route under strict and changes nothing; any other bearer is served; either claim makes
 * a token an ID token; the emulator profile and the Firebase dialect do not refuse it. The ACL route is not served
 * by the C port (501), so it is not among the routes. */
static FEMU_TEST_NOINLINE void test_strict_storage_id_token_bearer(void) {
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=a.txt", "text/plain",
                 "hello") == 200U);
  /* Copied out of the arena: the emulator-profile half below opens another environment. */
  char id_token[1024];
  snprintf(id_token, sizeof(id_token), "%s",
           ss_bearer_jwt(&e.arena,
                         "{\"iss\":\"https://securetoken.google.com/demo-app\",\"aud\":\"demo-app\","
                         "\"sub\":\"alice\",\"firebase\":{\"sign_in_provider\":\"password\",\"identities\":{}}}"));
  static const struct {
    const char *method, *path, *query, *body;
  } k_routes[] = {
      {"GET", "/storage/v1/b/" SS_BUCKET "/o/a.txt", "alt=media", ""},
      {"GET", "/storage/v1/b/" SS_BUCKET "/o", "", ""},
      {"GET", "/b/" SS_BUCKET "/o", "", ""},
      {"DELETE", "/storage/v1/b/" SS_BUCKET "/o/a.txt", "", ""},
      {"POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=b.txt", "x"},
      {"POST", "/storage/v1/b/" SS_BUCKET "/o/a.txt/copyTo/b/" SS_BUCKET "/o/c.txt", "", ""},
      {"GET", "/" SS_BUCKET "/a.txt", "", ""},
      {"GET", "/download/storage/v1/b/" SS_BUCKET "/o/a.txt", "", ""},
      {"PATCH", "/storage/v1/b/" SS_BUCKET "/o/a.txt", "", "{}"},
  };
  for (size_t i = 0U; i < sizeof(k_routes) / sizeof(k_routes[0]); i++) {
    (void)sp_text(&e.w, k_routes[i].method, k_routes[i].path, k_routes[i].query, id_token, "application/json",
                  k_routes[i].body);
    /* The framing still applies its header plan to the routes it covers (a read is `private`), as the reference's
     * `handle_framed` does after `handle_request`. */
    CHECK(e.w.status == 401U && ss_body_is(&e.w, kSsInvalidCredentials));
    /* The XML-style read is no shape the framing covers (`production_shape`), so the server stamps it as well:
     * `vary: Origin` joins the refusal's own two (reference `storage_server::serve`). */
    size_t want_vary = strcmp(k_routes[i].path, "/" SS_BUCKET "/a.txt") == 0 ? 3U : 2U;
    CHECK(sp_ct_is(&e.w, "application/json; charset=UTF-8") && ss_header_count(&e.w, "vary") == want_vary);
  }
  /* Nothing changed. */
  CHECK(ss_owner(&e.w, "GET", "/" SS_BUCKET "/a.txt", "", NULL, NULL) == 200U && ss_body_is(&e.w, "hello"));
  CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/b.txt", "", NULL, NULL) == 404U);
  CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/c.txt", "", NULL, NULL) == 404U);

  const char *served[] = {
      "Bearer owner",
      "Bearer ya29.a0AfH6SMBx",
      "Bearer opaque",
      ss_bearer_jwt(&e.arena, "{\"iss\":\"sa@demo-app.iam.gserviceaccount.com\",\"aud\":\"https://storage.googleapis.com/\"}"),
      ss_bearer_jwt(&e.arena, "{\"iss\":\"https://example.com/securetoken.google.com/\",\"sub\":\"x\"}"),
      ss_bearer_jwt(&e.arena, "{\"iss\":\"https://example.com/\",\"firebase\":\"yes\"}"),
      ss_bearer_jwt(&e.arena, "[\"firebase\",{}]"),
      ss_bearer_jwt(&e.arena, "{\"iss\":7}"),
      ss_bearer_jwt(&e.arena, "{\"iss\":\"https://securetoken.google.com"),
      "Bearer a.b.c",
      "Bearer one.two",
      "Bearer a.b.c.d",
      "Bearer a..c",
      "Bearer a.e30=.c",
  };
  for (size_t i = 0U; i < sizeof(served) / sizeof(served[0]); i++) {
    CHECK(sp_text(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/a.txt", "", served[i], NULL, NULL) == 200U);
  }
  const char *refused[] = {
      ss_bearer_jwt(&e.arena, "{\"iss\":\"https://example.com/\",\"firebase\":{\"sign_in_provider\":\"custom\"}}"),
      ss_bearer_jwt(&e.arena, "{\"iss\":\"https://securetoken.google.com/demo-app\",\"sub\":\"alice\"}"),
      ss_bearer_jwt(&e.arena, "{\"iss\":\"https://securetoken.google.com/\"}"),
  };
  for (size_t i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    CHECK(sp_text(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/a.txt", "", refused[i], NULL, NULL) == 401U);
  }
  /* The Firebase dialect reads the same token as an end user's credential, not as this refusal (the reference asserts
     only the message: an RS256 token on a session that does not sign is its own 401, `unsupported token algorithm`). */
  char firebase[1024];
  CHECK((size_t)snprintf(firebase, sizeof(firebase), "Firebase %s", id_token + 7) < sizeof(firebase));
  (void)sp_text(&e.w, "GET", "/v0/b/" SS_BUCKET "/o/a.txt", "", firebase, NULL, NULL);
  CHECK(!sp_body_has(&e.w, "Invalid Credentials"));
  ss_close(&e);

  ss_open(&e, false, SS_ALLOW_ALL);
  femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=a.txt", "text/plain",
                 "hello") == 200U);
  CHECK(sp_text(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/a.txt", "", id_token, NULL, NULL) == 200U);
  ss_close(&e);
}

/* Ports `a_put_replaces_the_custom_metadata_and_the_download_tokens` (storage.rs:4159) and
 * `a_read_of_a_name_with_a_line_feed_is_not_found` (storage.rs:4271), both profiles. */
static FEMU_TEST_NOINLINE void test_strict_storage_put_replaces(void) {
  for (int strict = 0; strict < 2; strict++) {
    ss_env_t e;
    ss_open(&e, false, SS_ALLOW_ALL);
    if (strict == 0) femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
    const char *object = "/storage/v1/b/" SS_BUCKET "/o/r.bin";
    CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=r.bin",
                   "application/octet-stream", "hello") == 200U);
    CHECK(ss_owner(&e.w, "POST", "/v0/b/" SS_BUCKET "/o/r.bin", "create_token=true", "application/json", "") == 200U);
    char token[96], tmp[96];
    CHECK(ss_field(&e.w, "downloadTokens", token, sizeof(token))[0] != '\0');
    CHECK(ss_owner(&e.w, "PATCH", object, "", "application/json", "{\"metadata\":{\"marker\":\"advanced\",\"keep\":\"1\"}}") ==
          200U);
    CHECK(sp_body_has(&e.w, token) && sp_body_has(&e.w, "\"keep\""));
    uint64_t before = strtoull(ss_field(&e.w, "metageneration", tmp, sizeof(tmp)), NULL, 10);
    CHECK(ss_owner(&e.w, "PUT", object, "", "application/json", "{\"metadata\":{\"marker\":\"subject-update\"}}") == 200U);
    CHECK(!sp_body_has(&e.w, token) && !sp_body_has(&e.w, "\"keep\"") && sp_body_has(&e.w, "subject-update"));
    CHECK(strtoull(ss_field(&e.w, "metageneration", tmp, sizeof(tmp)), NULL, 10) == before + 1U);
    CHECK(ss_owner(&e.w, "GET", object, "", NULL, NULL) == 200U);
    CHECK(!sp_body_has(&e.w, token) && !sp_body_has(&e.w, "\"keep\"") && sp_body_has(&e.w, "subject-update"));
    CHECK(ss_owner(&e.w, "GET", "/v0/b/" SS_BUCKET "/o/r.bin", "", NULL, NULL) == 200U);
    CHECK(strcmp(ss_field(&e.w, "downloadTokens", tmp, sizeof(tmp)), token) != 0 && tmp[0] != '\0');
    CHECK(ss_owner(&e.w, "PUT", object, "", "application/json", "{\"metadata\":{}}") == 200U);
    CHECK(!sp_body_has(&e.w, "\"metadata\""));

    static const struct {
      const char *path, *query;
      bool json;
    } k_reads[] = {{"/v0/b/" SS_BUCKET "/o/a%0Ab.txt", "", true},
                   {"/v0/b/" SS_BUCKET "/o/a%0Ab.txt", "alt=media", true},
                   {"/storage/v1/b/" SS_BUCKET "/o/a%0Ab.txt", "", true},
                   {"/storage/v1/b/" SS_BUCKET "/o/a%0Ab.txt", "alt=media", false}};
    for (size_t i = 0U; i < 4U; i++) {
      CHECK(ss_owner(&e.w, "GET", k_reads[i].path, k_reads[i].query, NULL, NULL) == 404U);
      CHECK((e.w.ct != NULL && strncmp(e.w.ct, "application/json", 16U) == 0) == k_reads[i].json);
      if (i == 2U) CHECK(sp_body_has(&e.w, "No such object"));
    }
    ss_close(&e);
  }
}

/* Ports `strict_generations_are_timestamps_and_tokens_are_newest_first` (storage.rs:10542): strict draws microsecond
 * timestamps that never repeat or run backwards and carry production's etag, and lists a minted token first; the
 * emulator profile counts from 1 and appends. */
static FEMU_TEST_NOINLINE void test_strict_storage_generations(void) {
  for (int strict = 0; strict < 2; strict++) {
    ss_env_t e;
    ss_open(&e, false, SS_ALLOW_ALL);
    if (strict == 0) femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
    char tmp[96], etag[64], first_token[96], tokens[256];
    uint64_t gens[3];
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", i == 2U ? "uploadType=media&name=h.bin"
                                                                                  : "uploadType=media&name=g.bin",
                     "text/plain", "second") == 200U);
      gens[i] = strtoull(ss_field(&e.w, "generation", tmp, sizeof(tmp)), NULL, 10);
      if (strict == 1) {
        (void)femu_storage_production_etag(gens[i], 1U, etag, sizeof(etag));
        CHECK(strcmp(ss_field(&e.w, "etag", tmp, sizeof(tmp)), etag) == 0);
      }
    }
    CHECK(gens[1] > gens[0] && gens[2] > gens[1]);
    if (strict == 1) {
      CHECK(gens[0] == 1700002000000000ULL && gens[1] == gens[0] + 1U && gens[2] == gens[0] + 2U);
    } else {
      CHECK(gens[0] < 1000U);
    }
    CHECK(ss_owner(&e.w, "POST", "/v0/b/" SS_BUCKET "/o/g.bin", "create_token=true", NULL, NULL) == 200U);
    CHECK(ss_field(&e.w, "downloadTokens", first_token, sizeof(first_token))[0] != '\0');
    CHECK(strchr(first_token, ',') == NULL);
    CHECK(ss_owner(&e.w, "POST", "/v0/b/" SS_BUCKET "/o/g.bin", "create_token=true", NULL, NULL) == 200U);
    CHECK(ss_field(&e.w, "downloadTokens", tokens, sizeof(tokens))[0] != '\0');
    const char *comma = strchr(tokens, ',');
    CHECK(comma != NULL && strchr(comma + 1, ',') == NULL);
    if (strict == 1) {
      CHECK(strcmp(comma + 1, first_token) == 0);
    } else {
      CHECK(strncmp(tokens, first_token, (size_t)(comma - tokens)) == 0 && strlen(first_token) == (size_t)(comma - tokens));
    }
    ss_close(&e);
  }
}

/* --- Undeclared and invalid buckets (storage_permissive_gaps.rs) --- */

typedef struct {
  size_t count;
  char buckets[48][64]; /* The bucket each note names, or `<suppressed>` */
} ss_notes_t;

static void ss_note_sink(void *ctx, femu_slice_t line) {
  ss_notes_t *n = (ss_notes_t *)ctx;
  static const char k_first[] = "note: storage: an object was written to bucket \"";
  static const char k_tail[] =
      "\", which is not a default bucket of the project, a firebase.json storage target, imported data or listed in "
      "storage.buckets. Production would answer 404 unless that bucket exists, so check the name; list it in "
      "storage.buckets to silence this note, or set storage.undeclaredBuckets to \"refuse\" to answer 404 for such a "
      "bucket as production does. Reported once per bucket.";
  CHECK(n->count < 48U);
  if (femu_slice_eq(line, femu_slice_from_cstr("note: storage: further undeclared-bucket notes are suppressed (32 "
                                                "buckets were reported)"))) {
    snprintf(n->buckets[n->count++], 64U, "<suppressed>");
    return;
  }
  size_t head = sizeof(k_first) - 1U, tail = sizeof(k_tail) - 1U;
  CHECK(line.len > head + tail && memcmp(line.ptr, k_first, head) == 0 &&
        memcmp(line.ptr + line.len - tail, k_tail, tail) == 0);
  snprintf(n->buckets[n->count++], 64U, "%.*s", (int)(line.len - head - tail), (const char *)line.ptr + head);
}

static void ss_noting(ss_env_t *e, ss_notes_t *n) {
  memset(n, 0, sizeof(*n));
  e->svc.on_storage_note = ss_note_sink;
  e->svc.storage_note_ctx = n;
}

/* The object requests of storage_permissive_gaps.rs `object_requests` the C port serves (not the ACL route). */
typedef struct {
  const char *label, *method, *path, *query, *ct, *body;
} ss_req_t;

static size_t ss_object_requests(const char *bucket, ss_req_t out[14], char paths[14][192]) {
  static const ss_req_t k_templates[] = {
      {"firebase upload", "POST", "/v0/b/%s/o", "name=a.txt&uploadType=media", "text/plain", "hello"},
      {"firebase get", "GET", "/v0/b/%s/o/a.txt", "", NULL, NULL},
      {"firebase media get", "GET", "/v0/b/%s/o/a.txt", "alt=media", NULL, NULL},
      {"firebase list", "GET", "/v0/b/%s/o", "", NULL, NULL},
      {"firebase delete", "DELETE", "/v0/b/%s/o/a.txt", "", NULL, NULL},
      {"json upload", "POST", "/upload/storage/v1/b/%s/o", "uploadType=media&name=a.txt", "text/plain", "hello"},
      {"json get", "GET", "/storage/v1/b/%s/o/a.txt", "", NULL, NULL},
      {"json media get", "GET", "/storage/v1/b/%s/o/a.txt", "alt=media", NULL, NULL},
      {"json list", "GET", "/storage/v1/b/%s/o", "", NULL, NULL},
      {"json delete", "DELETE", "/storage/v1/b/%s/o/a.txt", "", NULL, NULL},
      {"json copy source", "POST", "/storage/v1/b/%s/o/a.txt/copyTo/b/" SS_BUCKET "/o/b.txt", "", NULL, ""},
      {"json copy destination", "POST", "/storage/v1/b/" SS_BUCKET "/o/a.txt/copyTo/b/%s/o/b.txt", "", NULL, ""},
      {"json rewrite destination", "POST", "/storage/v1/b/" SS_BUCKET "/o/a.txt/rewriteTo/b/%s/o/b.txt", "", NULL, ""},
      {"xml-style get", "GET", "/%s/a.txt", "", NULL, NULL},
  };
  for (size_t i = 0U; i < 14U; i++) {
    out[i] = k_templates[i];
    snprintf(paths[i], 192U, k_templates[i].path, bucket);
    out[i].path = paths[i];
  }
  return 14U;
}

static bool ss_is_write(const char *label) {
  return strcmp(label, "firebase upload") == 0 || strcmp(label, "json upload") == 0 ||
         strcmp(label, "json copy destination") == 0 || strcmp(label, "json rewrite destination") == 0;
}

static uint16_t ss_send(sp_world_t *w, const ss_req_t *r) {
  return ss_owner(w, r->method, r->path, r->query, r->ct, r->body);
}

/* Whether the store holds an object in `bucket` (`has_bucket`). */
static bool ss_has_bucket(ss_env_t *e, const char *bucket) {
  femu_profile_t saved = e->svc.profile;
  femu_profile_set(&e->svc.profile, FEMU_PROFILE_EMULATOR);
  char path[160];
  snprintf(path, sizeof(path), "/storage/v1/b/%s/o", bucket);
  bool any = ss_owner(&e->w, "GET", path, "", NULL, NULL) == 200U && sp_body_has(&e->w, "\"items\"");
  e->svc.profile = saved;
  return any;
}

/* Seeds `bucket/name` through the emulator profile, which creates any bucket. */
static void ss_seed(ss_env_t *e, const char *bucket, const char *name) {
  femu_profile_t saved = e->svc.profile;
  femu_profile_set(&e->svc.profile, FEMU_PROFILE_EMULATOR);
  char path[160], query[96];
  snprintf(path, sizeof(path), "/upload/storage/v1/b/%s/o", bucket);
  snprintf(query, sizeof(query), "uploadType=media&name=%s", name);
  CHECK(ss_owner(&e->w, "POST", path, query, "text/plain", "hello") == 200U);
  e->svc.profile = saved;
}

/* Ports `an_undeclared_bucket_is_created_by_a_write_and_noted_once_under_strict` (gaps:279),
 * `reads_and_other_routes_on_an_undeclared_bucket_are_not_noted` (gaps:329), the default and imported half of
 * `a_declared_default_trigger_imported_or_public_bucket_is_not_noted` (gaps:363),
 * `the_emulator_profile_creates_a_bucket_on_first_use_without_a_note` (gaps:398),
 * `a_resumable_continuation_is_not_noted_and_the_start_is` (gaps:415),
 * `the_notes_are_bounded_then_suppressed_once` (gaps:444) and the non-form half of
 * `a_refused_write_to_an_undeclared_bucket_is_not_noted` (gaps:1882). */
static FEMU_TEST_NOINLINE void test_strict_storage_undeclared_notes(void) {
  static const char *const k_writes[] = {"firebase upload", "json upload", "json copy destination",
                                         "json rewrite destination"};
  ss_req_t reqs[14];
  char paths[14][192];
  for (size_t w = 0U; w < 4U; w++) {
    ss_env_t e;
    ss_notes_t notes;
    ss_open(&e, false, SS_ALLOW_ALL);
    CHECK(e.svc.profile.undeclared_buckets == FEMU_UNDECLARED_BUCKETS_WARN);
    ss_seed(&e, SS_BUCKET, "a.txt");
    ss_noting(&e, &notes);
    static const char *const k_order[] = {"typo-bucket", "typo-bucket", "other-typo"};
    for (size_t k = 0U; k < 3U; k++) {
      size_t n = ss_object_requests(k_order[k], reqs, paths);
      for (size_t i = 0U; i < n; i++) {
        if (strcmp(reqs[i].label, k_writes[w]) == 0) CHECK(ss_send(&e.w, &reqs[i]) == 200U);
      }
      if (k == 0U) CHECK(ss_has_bucket(&e, "typo-bucket"));
    }
    CHECK(notes.count == 2U && strcmp(notes.buckets[0], "typo-bucket") == 0 &&
          strcmp(notes.buckets[1], "other-typo") == 0);
    ss_close(&e);
  }

  /* Reads and other routes are not noted. */
  ss_env_t e;
  ss_notes_t notes;
  ss_open(&e, false, SS_ALLOW_ALL);
  ss_noting(&e, &notes);
  size_t n = ss_object_requests("typo-bucket", reqs, paths);
  for (size_t i = 0U; i < n; i++) {
    if (!ss_is_write(reqs[i].label)) (void)ss_send(&e.w, &reqs[i]);
  }
  CHECK(ss_owner(&e.w, "DELETE", "/upload/storage/v1/b/typo-bucket/o", "", NULL, NULL) == 400U);
  static const char *const k_methods[] = {"GET", "PATCH", "DELETE"};
  for (size_t i = 0U; i < 3U; i++) {
    (void)ss_owner(&e.w, k_methods[i], "/v0/b/typo-bucket/o/a.txt", "", "application/json", "{}");
  }
  CHECK(notes.count == 0U);

  /* Once per bucket by its whole name: a bucket that vanished with its last object and is written again is not noted
   * a second time, and a name that is a prefix of a noted one is its own bucket. */
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/gone-bucket-2/o", "uploadType=media&name=a.txt", "text/plain",
                 "x") == 200U);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/gone-bucket/o", "uploadType=media&name=a.txt", "text/plain", "x") ==
        200U);
  CHECK(ss_owner(&e.w, "DELETE", "/storage/v1/b/gone-bucket/o/a.txt", "", NULL, NULL) == 204U);
  CHECK(!ss_has_bucket(&e, "gone-bucket"));
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/gone-bucket/o", "uploadType=media&name=a.txt", "text/plain", "x") ==
        200U);
  CHECK(notes.count == 2U && strcmp(notes.buckets[0], "gone-bucket-2") == 0 &&
        strcmp(notes.buckets[1], "gone-bucket") == 0);
  notes.count = 0U;

  /* Default and imported buckets are not noted. */
  ss_seed(&e, "imported-bucket", "seed.txt");
  static const char *const k_known[] = {SS_BUCKET, "demo-app.firebasestorage.app", "imported-bucket"};
  for (size_t b = 0U; b < 3U; b++) {
    n = ss_object_requests(k_known[b], reqs, paths);
    for (size_t i = 0U; i < n; i++) {
      if (strcmp(reqs[i].label, "json upload") == 0 || strcmp(reqs[i].label, "firebase upload") == 0) {
        CHECK(ss_send(&e.w, &reqs[i]) == 200U);
      }
    }
  }
  CHECK(notes.count == 0U);

  /* A refused write is not noted: rules that deny it, a copy whose source is missing; then a write succeeds. */
  CHECK(femu_services_set_storage_rules(&e.svc,
                                        femu_slice_from_cstr("rules_version = '2'; service firebase.storage { match "
                                                             "/b/{bucket}/o { match /{path=**} { allow read: if true; "
                                                             "allow write: if false; } } }"),
                                        NULL, NULL) == FEMU_CEL_OK);
  CHECK(sp_text(&e.w, "POST", "/v0/b/typo-bucket/o", "name=a.txt&uploadType=media", NULL, "text/plain", "x") == 403U);
  CHECK(ss_owner(&e.w, "POST", "/storage/v1/b/" SS_BUCKET "/o/none.txt/copyTo/b/typo-bucket/o/b.txt", "", NULL, "") ==
        404U);
  CHECK(notes.count == 0U);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/typo-bucket/o", "uploadType=media&name=a.txt", "text/plain", "x") ==
        200U);
  CHECK(notes.count == 1U && strcmp(notes.buckets[0], "typo-bucket") == 0);
  ss_close(&e);

  /* A resumable start is noted, its continuation is not checked again. */
  ss_open(&e, false, SS_ALLOW_ALL);
  ss_noting(&e, &notes);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/typo-bucket/o", "uploadType=resumable&name=r.txt",
                 "application/json", "{}") == 200U);
  CHECK(notes.count == 1U);
  char loc[512];
  CHECK(sp_header(&e.w, "location", loc, sizeof(loc)) != NULL);
  const char *q = strchr(loc, '?');
  CHECK(q != NULL);
  CHECK(ss_owner(&e.w, "PUT", "/upload/storage/v1/b/typo-bucket/o", q + 1, NULL, "hello") == 200U);
  CHECK(notes.count == 1U);
  ss_close(&e);

  /* Bounded, then one suppression line. */
  ss_open(&e, false, SS_ALLOW_ALL);
  ss_noting(&e, &notes);
  for (unsigned i = 0U; i < 40U; i++) {
    char path[96];
    snprintf(path, sizeof(path), "/upload/storage/v1/b/typo-%u-bucket/o", i);
    CHECK(ss_owner(&e.w, "POST", path, "uploadType=media&name=a.txt", "text/plain", "x") == 200U);
  }
  CHECK(notes.count == 33U && strcmp(notes.buckets[32], "<suppressed>") == 0);
  CHECK(strcmp(notes.buckets[0], "typo-0-bucket") == 0 && strcmp(notes.buckets[31], "typo-31-bucket") == 0);
  ss_close(&e);

  /* The emulator profile creates buckets on first use without a note; so does `undeclaredBuckets: "create"`. */
  for (int create = 0; create < 2; create++) {
    ss_open(&e, false, SS_ALLOW_ALL);
    if (create == 0) {
      femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
    } else {
      e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_CREATE;
    }
    ss_seed(&e, SS_BUCKET, "a.txt");
    ss_noting(&e, &notes);
    static const char *const k_implicit[] = {"implicit-bucket", "another-implicit"};
    for (size_t b = 0U; b < 2U; b++) {
      n = ss_object_requests(k_implicit[b], reqs, paths);
      for (size_t i = 0U; i < n; i++) {
        if (ss_is_write(reqs[i].label)) CHECK(ss_send(&e.w, &reqs[i]) == 200U);
      }
      CHECK(ss_has_bucket(&e, k_implicit[b]));
    }
    CHECK(notes.count == 0U);
    ss_close(&e);
  }
}

/* Ports `refuse_answers_a_missing_bucket_on_every_object_route_without_creating_it` (gaps:2058) and
 * `upload_id_does_not_bypass_bucket_checks_on_normal_requests` (gaps:2098). */
static FEMU_TEST_NOINLINE void test_strict_storage_refuse_missing_buckets(void) {
  ss_req_t reqs[14];
  char paths[14][192];
  size_t n = ss_object_requests("typo-bucket", reqs, paths);
  for (size_t i = 0U; i < n; i++) {
    ss_env_t e;
    ss_open(&e, true, SS_ALLOW_ALL);
    /* `productionExact` refuses undeclared buckets by default (reference `config.rs` 5072-5090). */
    CHECK(e.svc.profile.undeclared_buckets == FEMU_UNDECLARED_BUCKETS_REFUSE);
    ss_seed(&e, SS_BUCKET, "a.txt");
    CHECK(ss_send(&e.w, &reqs[i]) == 404U);
    if (strncmp(reqs[i].label, "firebase", 8U) == 0) {
      CHECK(ss_body_is(&e.w, "{\n  \"error\": {\n    \"code\": 404,\n    \"message\": \"Not Found.\"\n  }\n}"));
    } else if (strcmp(reqs[i].label, "json media get") == 0) {
      CHECK(ss_body_is(&e.w, "The specified bucket does not exist.") && sp_ct_is(&e.w, "text/html; charset=UTF-8"));
    } else if (strcmp(reqs[i].label, "xml-style get") == 0) {
      CHECK(sp_body_has(&e.w, "<Code>NoSuchBucket</Code>"));
    } else {
      CHECK(sp_body_has(&e.w, "\"message\": \"The specified bucket does not exist.\""));
      CHECK(sp_body_has(&e.w, "\"reason\": \"notFound\""));
    }
    CHECK(!ss_has_bucket(&e, "typo-bucket"));
    ss_close(&e);
  }
  ss_env_t e;
  ss_open(&e, true, SS_ALLOW_ALL);
  e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_REFUSE;
  ss_seed(&e, SS_BUCKET, "a.txt");
  static const char *const k_paths[] = {"/upload/storage/v1/b/typo-bucket/o",
                                        "/storage/v1/b/" SS_BUCKET "/o/a.txt/copyTo/b/typo-bucket/o/b.txt",
                                        "/storage/v1/b/typo-bucket/o/a.txt/rewriteTo/b/" SS_BUCKET "/o/b.txt"};
  static const char *const k_queries[] = {"uploadType=media&name=a.txt&upload_id=anything", "upload_id=anything",
                                          "upload_id=anything"};
  for (size_t i = 0U; i < 3U; i++) {
    CHECK(ss_owner(&e.w, "POST", k_paths[i], k_queries[i], "text/plain", "hello") == 404U);
    CHECK(sp_body_has(&e.w, "The specified bucket does not exist."));
  }
  /* A PUT naming a session of another bucket is checked as well. */
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=resumable&name=r.txt",
                 "application/json", "{}") == 200U);
  char loc[512];
  CHECK(sp_header(&e.w, "location", loc, sizeof(loc)) != NULL);
  CHECK(ss_owner(&e.w, "PUT", "/upload/storage/v1/b/typo-bucket/o", strchr(loc, '?') + 1, NULL, "hello") == 404U);
  CHECK(sp_body_has(&e.w, "\"message\": \"The specified bucket does not exist.\""));
  /* An upload id that names no session is no continuation either, on both dialects. */
  CHECK(ss_owner(&e.w, "PUT", "/upload/storage/v1/b/typo-bucket/o", "upload_id=bogus", NULL, "hello") == 404U);
  CHECK(sp_body_has(&e.w, "\"message\": \"The specified bucket does not exist.\""));
  femu_http_header_t upload[1] = {{femu_slice_from_cstr("X-Goog-Upload-Command"), femu_slice_from_cstr("upload, finalize")}};
  CHECK(sp_call(&e.w, "POST", "/v0/b/typo-bucket/o", "name=r.txt&upload_id=bogus", upload, 1U,
                femu_slice_from_cstr("hello")) == 404U);
  CHECK(ss_body_is(&e.w, "{\n  \"error\": {\n    \"code\": 404,\n    \"message\": \"Not Found.\"\n  }\n}"));
  CHECK(ss_owner(&e.w, "PUT", "/upload/storage/v1/b/" SS_BUCKET "/o", strchr(loc, '?') + 1, NULL, "hello") == 200U);
  CHECK(!ss_has_bucket(&e, "typo-bucket"));
  /* Existing and default buckets are served; the emulator profile ignores the mode. */
  CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/demo-app.firebasestorage.app/o", "", NULL, NULL) == 200U);
  CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o/a.txt", "", NULL, NULL) == 200U);
  femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
  CHECK(ss_owner(&e.w, "GET", "/storage/v1/b/typo-bucket/o", "", NULL, NULL) == 200U);
  ss_close(&e);
}

/* Ports `strict_refuses_a_bucket_name_cloud_storage_never_accepts_unless_such_a_bucket_exists` (gaps:1951). */
static FEMU_TEST_NOINLINE void test_strict_storage_invalid_bucket_names(void) {
#define SS_A16 "aaaaaaaaaaaaaaaa"
  static const char *const k_names[] = {"ab",   "goog-x", "1.2.3.4", "a..b", "-abc", "abc-", "my-google-bucket",
                                        "abc.", ".abc",   "x." SS_A16 SS_A16 SS_A16 SS_A16, "255.0.0.001", "+1.2.3.4x"};
#undef SS_A16
  for (size_t k = 0U; k < sizeof(k_names) / sizeof(k_names[0]); k++) {
    const char *name = k_names[k];
    char path[256], want[128];
    ss_env_t e;
    ss_open(&e, false, SS_ALLOW_ALL);
    snprintf(path, sizeof(path), "/upload/storage/v1/b/%s/o", name);
    uint16_t status = ss_owner(&e.w, "POST", path, "uploadType=media&name=a.txt", "text/plain", "x");
    if (strcmp(name, "+1.2.3.4x") == 0) {
      /* `+` is outside the store's own alphabet: the handlers' 400 as before. */
      CHECK(status == 400U && !sp_body_has(&e.w, "Invalid bucket name"));
      ss_close(&e);
      continue;
    }
    CHECK(status == 400U);
    snprintf(want, sizeof(want), "\"message\": \"Invalid bucket name: '%s'\"", name);
    CHECK(sp_body_has(&e.w, want) && sp_body_has(&e.w, "\"reason\": \"invalid\""));
    snprintf(path, sizeof(path), "/storage/v1/b/%s/o/a.txt", name);
    CHECK(ss_owner(&e.w, "GET", path, "", NULL, NULL) == 400U);
    snprintf(path, sizeof(path), "/v0/b/%s/o/a.txt", name);
    CHECK(ss_owner(&e.w, "GET", path, "", NULL, NULL) == 404U);
    snprintf(want, sizeof(want), "Not Found. Could not access bucket %s", name);
    CHECK(sp_body_has(&e.w, want));
    snprintf(path, sizeof(path), "/v0/b/%s/o", name);
    CHECK(sp_text(&e.w, "GET", path, "", NULL, NULL, NULL) == 404U && sp_body_has(&e.w, want));
    ss_seed(&e, SS_BUCKET, "src.txt");
    snprintf(path, sizeof(path), "/storage/v1/b/" SS_BUCKET "/o/src.txt/copyTo/b/%s/o/b.txt", name);
    CHECK(ss_owner(&e.w, "POST", path, "", NULL, "") == 400U);
    snprintf(path, sizeof(path), "/storage/v1/b/%s/o/src.txt/copyTo/b/" SS_BUCKET "/o/b.txt", name);
    CHECK(ss_owner(&e.w, "POST", path, "", NULL, "") == 400U);
    snprintf(path, sizeof(path), "/%s/a.txt", name);
    CHECK(ss_owner(&e.w, "GET", path, "", NULL, NULL) == 400U && sp_body_has(&e.w, "<Code>InvalidBucketName</Code>"));
    CHECK(!ss_has_bucket(&e, name));
    ss_close(&e);

    /* The emulator profile creates it; under strict a bucket that exists is never refused for its name. */
    ss_open(&e, false, SS_ALLOW_ALL);
    femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
    snprintf(path, sizeof(path), "/upload/storage/v1/b/%s/o", name);
    CHECK(ss_owner(&e.w, "POST", path, "uploadType=media&name=a.txt", "text/plain", "x") == 200U);
    femu_profile_set(&e.svc.profile, FEMU_PROFILE_STRICT);
    femu_profile_set_production_exact(&e.svc.profile, false);
    snprintf(path, sizeof(path), "/storage/v1/b/%s/o/a.txt", name);
    CHECK(ss_owner(&e.w, "GET", path, "", NULL, NULL) == 200U);
    ss_close(&e);
  }
  /* Names Cloud Storage accepts are served. */
  /* Components need not start with a letter or a digit, only the whole name does (`a.-b`). */
  static const char *const k_valid[] = {"valid-name", "a_b", "abc", "1.2.3", "1.2.3.256", "x.y.z.w", "0ab9", "a.-b",
                                        "1.2.3.4.5", "1.2.3.-4"};
  for (size_t k = 0U; k < sizeof(k_valid) / sizeof(k_valid[0]); k++) {
    ss_env_t e;
    ss_open(&e, false, SS_ALLOW_ALL);
    char path[128];
    snprintf(path, sizeof(path), "/upload/storage/v1/b/%s/o", k_valid[k]);
    CHECK(ss_owner(&e.w, "POST", path, "uploadType=media&name=a.txt", "text/plain", "x") == 200U);
    ss_close(&e);
  }
}

/* Ports `strict_json_api_upload_names_are_refused_with_the_recorded_bytes` (storage.rs:8688) and the name row of
 * `strict_answers_that_follow_single_recorded_rows` (storage.rs:9487). */
static FEMU_TEST_NOINLINE void test_strict_storage_upload_names(void) {
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
  static const char k_scope[] = "storage-object/9d4b0726ac89c07f3d89/errors/object-name/gcs-";
  char query[1400], name[1100];
  snprintf(query, sizeof(query), "uploadType=media&name=%sline%%0Abreak.bin", k_scope);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", query, NULL, "x") == 400U);
  CHECK(e.w.body.len == 432U && sp_ct_is(&e.w, "text/html; charset=UTF-8"));
  CHECK(sp_body_has(&e.w, "Disallowed unicode characters present in object name"));
  CHECK(ss_body_starts(&e.w, "{\n  \"error\": {\n    \"code\": 400,\n") && ss_body_ends(&e.w, "}\n"));
  snprintf(query, sizeof(query), "uploadType=media&name=%sline%%0Dbreak.bin", k_scope);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", query, NULL, "x") == 400U);
  CHECK(sp_body_has(&e.w, "Disallowed unicode characters"));
  size_t scope_len = sizeof(k_scope) - 1U;
  memcpy(name, k_scope, scope_len);
  memset(name + scope_len, 'x', 1025U - scope_len);
  name[1025] = '\0';
  snprintf(query, sizeof(query), "uploadType=media&name=%s", name);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", query, NULL, "x") == 400U);
  CHECK(e.w.body.len == 504U);
  CHECK(sp_body_has(&e.w, "The maximum object length is 1024 characters, but got a name with 1025 characters: '"));
  char shown[96];
  snprintf(shown, sizeof(shown), "%.77s...'", name);
  CHECK(sp_body_has(&e.w, shown));
  /* 1,024 bytes are accepted; a multi-byte name counts UTF-16 units and cuts after 77 characters. */
  name[1024] = '\0';
  snprintf(query, sizeof(query), "uploadType=media&name=%s", name);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", query, NULL, "x") == 200U);
  static char wide[4096], wide_query[4200];
  size_t w = 0U;
  for (size_t i = 0U; i < 520U; i++) {
    memcpy(wide + w, "%C3%A9", 6U); /* U+00E9: two bytes, one UTF-16 unit */
    w += 6U;
  }
  wide[w] = '\0';
  snprintf(wide_query, sizeof(wide_query), "uploadType=media&name=%s", wide);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", wide_query, NULL, "x") == 400U);
  /* 520 units over the 1,024-byte limit of the store: the store's own refusal, as before. */
  CHECK(!sp_body_has(&e.w, "The maximum object length"));
  /* 80 two-byte characters, then 945 ASCII ones: 1,025 units in 1,105 bytes. */
  static char mixed[2048], mixed_query[2100];
  w = 0U;
  for (size_t i = 0U; i < 80U; i++) {
    memcpy(mixed + w, "%C3%A9", 6U);
    w += 6U;
  }
  memset(mixed + w, 'y', 945U);
  w += 945U;
  mixed[w] = '\0';
  snprintf(mixed_query, sizeof(mixed_query), "uploadType=media&name=%s", mixed);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", mixed_query, NULL, "x") == 400U);
  CHECK(sp_body_has(&e.w, "but got a name with 1025 characters: '"));
  char want[200];
  size_t wn = 0U;
  for (size_t i = 0U; i < 77U; i++) {
    want[wn++] = (char)0xC3;
    want[wn++] = (char)0xA9;
  }
  memcpy(want + wn, "...'", 5U);
  CHECK(sp_body_has(&e.w, want));

  /* The Firebase dialect: the bare `Bad Request.`. */
  CHECK(ss_owner(&e.w, "POST", "/v0/b/" SS_BUCKET "/o", "name=a%0Ab.bin", NULL, "x") == 400U);
  CHECK(ss_body_is(&e.w, "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Bad Request.\"\n  }\n}"));
  CHECK(ss_owner(&e.w, "POST", "/v0/b/" SS_BUCKET "/o", "name=a%00b.bin", NULL, "x") == 400U);
  CHECK(sp_body_has(&e.w, "Bad Request."));
  ss_close(&e);

  /* The emulator profile names the reason. */
  ss_open(&e, false, SS_ALLOW_ALL);
  femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=a%0Ab", NULL, "x") == 400U);
  CHECK(sp_body_has(&e.w, "invalid object name") && !sp_body_has(&e.w, "Disallowed"));
  CHECK(ss_owner(&e.w, "POST", "/v0/b/" SS_BUCKET "/o", "name=a%0Ab.bin", NULL, "x") == 400U);
  CHECK(sp_body_has(&e.w, "invalid object name"));
  ss_close(&e);
}

/* The query a guard row names, for an object whose generation is `gen` (metageneration 1). */
static void ss_guard_query(const char *guard, uint64_t gen, char *out, size_t cap) {
  const uint64_t other = gen + 7U;
  if (strcmp(guard, "None") == 0) snprintf(out, cap, "%s", "");
  else if (strcmp(guard, "GenMatchHolds") == 0) snprintf(out, cap, "ifGenerationMatch=%" PRIu64, gen);
  else if (strcmp(guard, "GenMatchFails") == 0) snprintf(out, cap, "ifGenerationMatch=%" PRIu64, other);
  else if (strcmp(guard, "GenNotMatchCurrent") == 0) snprintf(out, cap, "ifGenerationNotMatch=%" PRIu64, gen);
  else if (strcmp(guard, "GenNotMatchOther") == 0) snprintf(out, cap, "ifGenerationNotMatch=%" PRIu64, other);
  else if (strcmp(guard, "MetaMatchHolds") == 0) snprintf(out, cap, "ifMetagenerationMatch=1");
  else if (strcmp(guard, "MetaMatchFails") == 0) snprintf(out, cap, "ifMetagenerationMatch=9");
  else if (strcmp(guard, "MetaNotMatchCurrent") == 0) snprintf(out, cap, "ifMetagenerationNotMatch=1");
  else if (strcmp(guard, "NegativeMatch") == 0) snprintf(out, cap, "ifMetagenerationMatch=-1");
  else if (strcmp(guard, "NegativeNotMatch") == 0) snprintf(out, cap, "ifMetagenerationNotMatch=-1");
  else if (strcmp(guard, "NotLong") == 0) snprintf(out, cap, "ifGenerationMatch=abc");
  else if (strcmp(guard, "MutualPair") == 0) {
    snprintf(out, cap, "ifGenerationMatch=%" PRIu64 "&ifGenerationNotMatch=%" PRIu64, gen, other);
  } else {
    CHECK(strcmp(guard, "ZeroGenMatch") == 0);
    snprintf(out, cap, "ifGenerationMatch=0");
  }
}

/* The reference's answer to a guard row (`Precondition::check` and each method's order of checks). */
static uint16_t ss_guard_expected(const char *method, const char *guard, bool present, bool strict) {
  bool get = strncmp(method, "Get", 3U) == 0, upload = strcmp(method, "Upload") == 0;
  uint16_t ok = strcmp(method, "Delete") == 0 ? 204U : 200U;
  if (!strict) return (present || upload) ? ok : 404U;
  bool unparsable = strcmp(guard, "NotLong") == 0 || strcmp(guard, "MutualPair") == 0;
  if (get && !present) return 404U; /* A read looks for the object before it reads the guards */
  if (unparsable) return 400U;
  if (!present && !upload) return 404U;
  if (!present) {
    return (strcmp(guard, "None") == 0 || strcmp(guard, "ZeroGenMatch") == 0 || strcmp(guard, "NegativeNotMatch") == 0)
               ? ok
               : 412U;
  }
  if (strcmp(guard, "GenMatchFails") == 0 || strcmp(guard, "MetaMatchFails") == 0 ||
      strcmp(guard, "NegativeMatch") == 0 || strcmp(guard, "ZeroGenMatch") == 0) {
    return 412U;
  }
  if (strcmp(guard, "GenNotMatchCurrent") == 0 || strcmp(guard, "MetaNotMatchCurrent") == 0) return 304U;
  return ok;
}

/* Runs every row of verification/pict/storage-strict-guards.tsv (seeded with the recorded rows). */
static FEMU_TEST_NOINLINE void test_strict_storage_guard_matrix(void) {
  FILE *fp = fopen("verification/pict/storage-strict-guards.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  CHECK(fgets(line, sizeof(line), fp) != NULL); /* The header */
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    char method[32], guard[32], object[32], profile[32];
    if (sscanf(line, "%31s %31s %31s %31s", method, guard, object, profile) != 4) continue;
    bool present = strcmp(object, "Present") == 0, strict = strcmp(profile, "Emulator") != 0;
    ss_env_t e;
    ss_open(&e, strcmp(profile, "StrictExact") == 0, SS_ALLOW_ALL);
    if (!strict) femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
    uint64_t gen = 12345U;
    char tmp[64], query[192], guard_query[160];
    if (present) {
      CHECK(ss_guard_upload(&e.w, "g.bin", "") == 200U);
      gen = strtoull(ss_field(&e.w, "generation", tmp, sizeof(tmp)), NULL, 10);
    }
    ss_guard_query(guard, gen, guard_query, sizeof(guard_query));
    uint16_t got;
    if (strcmp(method, "Upload") == 0) {
      snprintf(query, sizeof(query), "%s%s", guard_query[0] != '\0' ? "&" : "", guard_query);
      got = ss_guard_upload(&e.w, "g.bin", query);
    } else if (strcmp(method, "GetMedia") == 0) {
      snprintf(query, sizeof(query), "alt=media%s%s", guard_query[0] != '\0' ? "&" : "", guard_query);
      got = ss_guard_call(&e.w, "GET", "g.bin", query, "");
    } else {
      const char *verb = strcmp(method, "Get") == 0 ? "GET" : strcmp(method, "Patch") == 0 ? "PATCH"
                         : strcmp(method, "Put") == 0 ? "PUT" : "DELETE";
      got = ss_guard_call(&e.w, verb, "g.bin", guard_query, strcmp(verb, "PATCH") == 0 || strcmp(verb, "PUT") == 0
                                                                 ? "{\"metadata\":{\"k\":\"v\"}}"
                                                                 : "");
    }
    uint16_t want = ss_guard_expected(method, guard, present, strict);
    if (got != want) fprintf(stderr, "guard row %s %s %s %s: got %u, want %u\n", method, guard, object, profile, got, want);
    CHECK(got == want);
    /* A refused write changes nothing. */
    if (present && want != 200U && want != 204U) {
      CHECK(ss_guard_call(&e.w, "GET", "g.bin", "", "") == 200U);
      CHECK(strcmp(ss_field(&e.w, "metageneration", tmp, sizeof(tmp)), "1") == 0);
      CHECK(strtoull(ss_field(&e.w, "generation", tmp, sizeof(tmp)), NULL, 10) == gen);
    }
    ss_close(&e);
    rows++;
  }
  fclose(fp);
  CHECK(rows >= 79U);
}

/* A storage answer with room for production's media header set, which passes the 16 headers `sp_world_t` keeps. */
typedef struct {
  uint16_t status;
  const char *ct;
  femu_http_header_t xh[32];
  size_t xhc;
  femu_slice_t body;
} ss_wide_t;

static uint16_t ss_wide(sp_world_t *w, ss_wide_t *out, const char *path, const char *query, const char *auth,
                        const char *range) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  memset(out, 0, sizeof(*out));
  req.method = femu_slice_from_cstr("GET");
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query);
  if (auth != NULL) {
    req.headers[req.header_count++] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(auth)};
  }
  if (range != NULL) {
    req.headers[req.header_count++] = (femu_http_header_t){femu_slice_from_cstr("Range"), femu_slice_from_cstr(range)};
  }
  const char *rsn = NULL;
  CHECK(femu_test_storage_serve(w->svc, &req, femu_slice_from_cstr(w->project),
                                 femu_i128_from_sec_nanos(1700002000LL, 0U), w->arena, &out->status, &rsn, &out->ct,
                                 out->xh, 32U, &out->xhc, &out->body, true));
  return out->status;
}

/* The value of the header `name` (NULL when absent); `count` receives how many carry the name. */
static const char *ss_wide_header(const ss_wide_t *r, const char *name, char *buf, size_t cap, size_t *count) {
  const char *found = NULL;
  size_t n = 0U;
  for (size_t i = 0U; i < r->xhc; i++) {
    if (femu_slice_eq(r->xh[i].name, femu_slice_from_cstr(name))) {
      if (n++ == 0U) {
        snprintf(buf, cap, "%.*s", (int)r->xh[i].value.len, (const char *)r->xh[i].value.ptr);
        found = buf;
      }
    }
  }
  if (count != NULL) *count = n;
  return found;
}

static bool ss_wide_is(const ss_wide_t *r, const char *name, const char *want) {
  char buf[256];
  const char *got = ss_wide_header(r, name, buf, sizeof(buf), NULL);
  return want == NULL ? got == NULL : got != NULL && strcmp(got, want) == 0;
}

static const char kSsMultipart[] =
    "--ssb\r\nContent-Type: application/json\r\n\r\n"
    "{\"contentType\":\"text/plain\",\"metadata\":{\"color\":\"red\"}}\r\n"
    "--ssb\r\nContent-Type: text/plain\r\n\r\nhello\r\n--ssb--";

/* Ports `media_headers_follow_production_only_under_strict` (storage.rs:4429): production's header set on a media
 * read in each dialect under strict, the official emulator's under the emulator profile. */
static FEMU_TEST_NOINLINE void test_strict_storage_media_headers(void) {
  for (int strict = 0; strict < 2; strict++) {
    ss_env_t e;
    ss_open(&e, false, SS_ALLOW_ALL);
    if (strict == 0) femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
    femu_http_header_t h[2] = {
        {femu_slice_from_cstr("Content-Type"), femu_slice_from_cstr("multipart/related; boundary=ssb")},
        {femu_slice_from_cstr("X-Goog-Upload-Protocol"), femu_slice_from_cstr("multipart")}};
    CHECK(sp_call(&e.w, "POST", "/v0/b/" SS_BUCKET "/o", "name=fb.txt&uploadType=multipart", h, 2U,
                  femu_slice_from_cstr(kSsMultipart)) == 200U);
    char token[128];
    CHECK(ss_field(&e.w, "downloadTokens", token, sizeof(token))[0] != '\0');
    CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=g.txt", "text/plain",
                   "hello") == 200U);
    ss_wide_t v0, gcs;
    CHECK(ss_wide(&e.w, &v0, "/v0/b/" SS_BUCKET "/o/fb.txt", "alt=media", NULL, NULL) == 200U);
    CHECK(ss_wide(&e.w, &gcs, "/storage/v1/b/" SS_BUCKET "/o/g.txt", "alt=media", "Bearer owner", NULL) == 200U);
    CHECK(femu_slice_eq(v0.body, femu_slice_from_cstr("hello")) && femu_slice_eq(gcs.body, femu_slice_from_cstr("hello")));
    if (strict == 1) {
      CHECK(ss_wide_is(&v0, "x-goog-metageneration", "1"));
      CHECK(ss_wide_is(&v0, "x-goog-stored-content-encoding", "identity"));
      CHECK(ss_wide_is(&v0, "x-goog-stored-content-length", "5"));
      CHECK(ss_wide_is(&v0, "x-goog-meta-color", "red"));
      CHECK(ss_wide_is(&v0, "x-goog-meta-firebasestoragedownloadtokens", token));
      CHECK(ss_wide_is(&v0, "accept-ranges", "bytes"));
      CHECK(ss_wide_is(&v0, "pragma", "no-cache"));
      CHECK(ss_wide_is(&v0, "content-encoding", NULL));
      CHECK(ss_wide_is(&v0, "x-goog-metadatageneration", NULL));
      CHECK(ss_wide_is(&v0, "vary", NULL));
      CHECK(ss_wide_is(&v0, "content-disposition", "inline; filename*=utf-8''fb.txt"));
      CHECK(ss_wide_is(&v0, "x-goog-hash", "crc32c=mnG7TA==, md5=XUFAKrxLKna5cZ2REBfFkg=="));
      CHECK(ss_wide_is(&v0, "etag", "\"5d41402abc4b2a76b9719d911017c592\""));
      CHECK(ss_wide_is(&v0, "last-modified", "Tue, 14 Nov 2023 22:46:40 GMT"));
      CHECK(ss_wide_is(&gcs, "content-disposition", "attachment"));
      char buf[64];
      size_t varies = 0U;
      (void)ss_wide_header(&gcs, "vary", buf, sizeof(buf), &varies);
      CHECK(varies == 2U && strcmp(buf, "Origin") == 0);
      CHECK(ss_wide_is(&gcs, "accept-ranges", NULL));
      CHECK(ss_wide_is(&gcs, "x-goog-hash", "crc32c=mnG7TA==,md5=XUFAKrxLKna5cZ2REBfFkg=="));
      CHECK(ss_wide_is(&gcs, "cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
      CHECK(ss_wide_is(&gcs, "x-goog-meta-color", NULL));
      CHECK(ss_wide_is(&gcs, "pragma", "no-cache"));

      /* JSONメタデータと同じキーを含んでいても、ダウンロードでは保存したバイト列をそのまま返す。 */
      static const char json[] = " {\"kind\":\"storage#object\",\"etag\":\"user\",\"a\":1}\n";
      static const uint8_t compressed[] = {
          0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0x53, 0xa8, 0x56, 0xca, 0xce, 0xcc,
          0x4b, 0x51, 0xb2, 0x52, 0x2a, 0x2e, 0xc9, 0x2f, 0x4a, 0x4c, 0x4f, 0x55, 0xce, 0x4f, 0xca, 0x4a,
          0x4d, 0x2e, 0x51, 0xd2, 0x51, 0x4a, 0x2d, 0x49, 0x4c, 0x07, 0x8a, 0x97, 0x16, 0xa7, 0x16, 0x01,
          0x79, 0x89, 0x4a, 0x56, 0x86, 0xb5, 0x5c, 0x00, 0x97, 0xde, 0xe3, 0x35, 0x2f, 0x00, 0x00, 0x00};
      static const char *const paths[] = {"/download/storage/v1/b/" SS_BUCKET "/o/data.json",
                                          "/storage/v1/b/" SS_BUCKET "/o/data.json",
                                          "/v0/b/" SS_BUCKET "/o/data.json"};
      femu_http_header_t upload[] = {
          {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
          {femu_slice_from_cstr("Content-Type"), femu_slice_from_cstr("application/json")}};
      for (int gzip = 0; gzip < 2; gzip++) {
        femu_slice_t bytes = gzip ? femu_slice_from_bytes(compressed, sizeof(compressed)) : femu_slice_from_cstr(json);
        CHECK(sp_call(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=data.json",
                      upload, 2U, bytes) == 200U);
        if (gzip) {
          CHECK(ss_owner(&e.w, "PATCH", paths[1], "", "application/json", "{\"contentEncoding\":\"gzip\"}") == 200U);
        }
        char length[32];
        snprintf(length, sizeof(length), "%zu", bytes.len);
        for (size_t i = 0U; i < sizeof(paths) / sizeof(paths[0]); i++) {
          ss_wide_t r;
          CHECK(ss_wide(&e.w, &r, paths[i], "alt=media", "Bearer owner", NULL) == 200U);
          CHECK(femu_slice_eq(r.body, bytes));
          CHECK(ss_wide_is(&r, "x-goog-stored-content-length", length));
          CHECK(ss_wide_is(&r, "content-encoding", gzip ? "gzip" : NULL));
          size_t count = 0U;
          CHECK(ss_wide_header(&r, "etag", buf, sizeof(buf), &count) != NULL && count == 1U && strcmp(buf, "user") != 0);
          /* 先頭の空白だけを除いた範囲も有効なJSONになる。 */
          CHECK(ss_wide(&e.w, &r, paths[i], "alt=media", "Bearer owner", "bytes=1-") == 206U);
          CHECK(femu_slice_eq(r.body, femu_slice_from_bytes(bytes.ptr + 1U, bytes.len - 1U)));
        }
      }
    } else {
      CHECK(ss_wide_is(&v0, "x-goog-metadatageneration", "1"));
      CHECK(ss_wide_is(&v0, "content-encoding", ""));
      CHECK(ss_wide_is(&v0, "x-goog-meta-color", NULL));
      CHECK(ss_wide_is(&gcs, "accept-ranges", "bytes"));
      CHECK(ss_wide_is(&gcs, "x-goog-stored-content-length", NULL));
    }
    ss_close(&e);
  }
}

/* Ports the range half of `json_api_preconditions_generations_and_ranges_are_strict` (storage.rs:4677) and
 * `an_empty_object_with_a_nonzero_suffix_range_is_an_empty_206_only_under_strict` (storage.rs:4870). */
static FEMU_TEST_NOINLINE void test_strict_storage_ranges(void) {
  for (int strict = 0; strict < 2; strict++) {
    ss_env_t e;
    ss_open(&e, false, SS_ALLOW_ALL);
    if (strict == 0) femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
    CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=g.bin",
                   "application/octet-stream", "0123456789") == 200U);
    CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=empty.bin",
                   "application/octet-stream", "") == 200U);
    const char *object = "/storage/v1/b/" SS_BUCKET "/o/g.bin";
    ss_wide_t r;
    CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", "bytes=-3") == 206U);
    CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("789")) && ss_wide_is(&r, "content-range", "bytes 7-9/10"));
    /* The JSON API's partial answer carries no checksum of the whole object under strict. */
    CHECK(ss_wide_is(&r, "x-goog-hash", NULL) == (strict == 1));
    CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", "bytes=8-") == 206U);
    CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("89")));
    CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", "bytes=2-4") == 206U);
    CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("234")));
    CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", " bytes=2-40 ") == 206U);
    CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("23456789")) && ss_wide_is(&r, "content-range", "bytes 2-9/10"));
    CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", "bytes=-40") == 206U);
    CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("0123456789")));
    /* Ranges no answer honours: several, reversed, malformed. */
    static const char *const k_ignored[] = {"bytes=0-1,3-4", "bytes=5-2", "bytes=a-", "bytes=-x",
                                            "bytes=",        "items=0-1", "bytes=3",  "bytes=1-x"};
    for (size_t i = 0U; i < sizeof(k_ignored) / sizeof(k_ignored[0]); i++) {
      CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", k_ignored[i]) == 200U);
      CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("0123456789")));
    }
    if (strict == 1) {
      CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", "bytes=10-") == 416U);
      CHECK(ss_wide_is(&r, "content-range", "bytes */10"));
      CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("Request range not satisfiable")));
      CHECK(r.ct != NULL && strcmp(r.ct, "text/html; charset=UTF-8") == 0);
      CHECK(ss_wide(&e.w, &r, "/v0/b/" SS_BUCKET "/o/g.bin", "alt=media", "Bearer owner", "bytes=10-<&>") == 200U);
      CHECK(ss_wide(&e.w, &r, "/v0/b/" SS_BUCKET "/o/g.bin", "alt=media", "Bearer owner", " bytes=10- ") == 416U);
      CHECK(ss_wide_is(&r, "content-range", NULL));
      CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("<?xml version='1.0' encoding='UTF-8'?><Error><Code>InvalidRange"
                                                       "</Code><Message>The requested range cannot be satisfied."
                                                       "</Message><Details>bytes=10-</Details></Error>")));
      CHECK(r.ct != NULL && strcmp(r.ct, "application/xml; charset=UTF-8") == 0);
      CHECK(ss_wide_is(&r, "x-goog-generation", NULL) == false && ss_wide_is(&r, "accept-ranges", "bytes"));
      CHECK(ss_wide_is(&r, "x-goog-stored-content-length", "10"));
      /* The Firebase dialect keeps its checksum on a partial answer. */
      CHECK(ss_wide(&e.w, &r, "/v0/b/" SS_BUCKET "/o/g.bin", "alt=media", "Bearer owner", "bytes=0-1") == 206U);
      CHECK(ss_wide_is(&r, "x-goog-hash", NULL) == false && femu_slice_eq(r.body, femu_slice_from_cstr("01")));
    } else {
      CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", "bytes=10-") == 200U);
      CHECK(femu_slice_eq(r.body, femu_slice_from_cstr("0123456789")));
      CHECK(ss_wide(&e.w, &r, "/v0/b/" SS_BUCKET "/o/g.bin", "alt=media", "Bearer owner", "bytes=10-") == 200U);
    }
    const char *empty = "/storage/v1/b/" SS_BUCKET "/o/empty.bin";
    CHECK(ss_wide(&e.w, &r, empty, "alt=media", "Bearer owner", "bytes=-5") == (strict ? 206U : 200U));
    CHECK(r.body.len == 0U);
    if (strict == 1) {
      CHECK(ss_wide_is(&r, "content-range", "bytes 0-0/0") && ss_wide_is(&r, "x-goog-hash", "crc32c=AAAAAA=="));
    }
    static const char *const k_empty_unsatisfiable[] = {"bytes=0-", "bytes=0-0", "bytes=-0"};
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(ss_wide(&e.w, &r, empty, "alt=media", "Bearer owner", k_empty_unsatisfiable[i]) == (strict ? 416U : 200U));
    }
    ss_close(&e);
  }
}

/* --- The framing module's own vectors (femu_storage_production.c) --- */

static bool ss_slice_is(femu_slice_t s, const char *want) { return femu_slice_eq(s, femu_slice_from_cstr(want)); }

static bool ss_etag_is(uint64_t generation, uint64_t metageneration, size_t cap, const char *want) {
  char out[64];
  memset(out, '#', sizeof(out));
  size_t n = femu_storage_production_etag(generation, metageneration, out, cap);
  return n == strlen(want) && strcmp(out, want) == 0 && out[sizeof(out) - 1U] == '#';
}

static bool ss_date_is(int64_t unix_seconds, const char *want) {
  char out[32];
  femu_storage_http_date(unix_seconds, out);
  return strcmp(out, want) == 0;
}

/* `true` when `body` lays out on `wire` to exactly `want`; `want == NULL` asks that it is left alone. */
static bool ss_layout_is(femu_arena_t *arena, femu_st_wire_t wire, const char *body, const char *want) {
  femu_slice_t out = femu_slice_from_cstr("untouched");
  bool laid = femu_storage_layout_json(wire, femu_slice_from_cstr(body), arena, &out);
  if (want == NULL) return !laid && femu_slice_eq(out, femu_slice_from_cstr("untouched"));
  return laid && femu_slice_eq(out, femu_slice_from_cstr(want));
}

/* The etag an object resource with this `generation` text is laid out with (`x` when it is not a u64). */
static bool ss_rewritten_etag_is(femu_arena_t *arena, const char *generation, const char *want) {
  char body[256], needle[96];
  snprintf(body, sizeof(body), "{\"kind\":\"storage#object\",\"etag\":\"x\",\"generation\":\"%s\",\"metageneration\":\"1\"}",
           generation);
  snprintf(needle, sizeof(needle), "\"etag\": \"%s\"", want);
  femu_slice_t out;
  if (!femu_storage_layout_json(FEMU_ST_WIRE_GCS, femu_slice_from_cstr(body), arena, &out)) return false;
  char *text = (char *)malloc(out.len + 1U);
  if (text == NULL) return false;
  memcpy(text, out.ptr, out.len);
  text[out.len] = '\0';
  bool found = strstr(text, needle) != NULL;
  free(text);
  return found;
}

typedef struct {
  uint16_t status;
  const char *ct;
  femu_http_header_t hdrs[16];
  size_t count;
  femu_slice_t body;
} ss_answer_t;

static void ss_answer(ss_answer_t *r, uint16_t status, const char *ct, const char *body) {
  memset(r, 0, sizeof(*r));
  r->status = status;
  r->ct = ct;
  r->body = femu_slice_from_cstr(body);
}

static void ss_answer_add(ss_answer_t *r, const char *name, const char *value) {
  r->hdrs[r->count].name = femu_slice_from_cstr(name);
  r->hdrs[r->count].value = femu_slice_from_cstr(value);
  r->count++;
}

static bool ss_name_is(femu_slice_t name, const char *want) {
  size_t n = strlen(want);
  return name.len == n && strncasecmp((const char *)name.ptr, want, n) == 0;
}

static size_t ss_answer_count(const ss_answer_t *r, const char *name) {
  size_t n = 0U;
  for (size_t i = 0U; i < r->count; i++) n += ss_name_is(r->hdrs[i].name, name) ? 1U : 0U;
  return n;
}

/* The first header `name` equals `want`; `want == NULL` asks that the answer has none. */
static bool ss_answer_is(const ss_answer_t *r, const char *name, const char *want) {
  for (size_t i = 0U; i < r->count; i++) {
    if (ss_name_is(r->hdrs[i].name, name)) return want != NULL && femu_slice_eq(r->hdrs[i].value, femu_slice_from_cstr(want));
  }
  return want == NULL;
}

static femu_st_shape_t ss_shape(femu_st_wire_t wire, const char *method, bool media, bool object_read, bool end_user,
                                const char *origin) {
  femu_st_shape_t s;
  memset(&s, 0, sizeof(s));
  s.wire = wire;
  s.method = femu_slice_from_cstr(method);
  s.media = media;
  s.object_read = object_read;
  s.end_user_read = end_user;
  s.has_origin = origin != NULL;
  s.origin = femu_slice_from_cstr(origin != NULL ? origin : "");
  s.now_unix_seconds = 1700002000;
  return s;
}

static bool ss_frame(const femu_st_shape_t *shape, ss_answer_t *r, size_t cap, femu_arena_t *arena) {
  femu_st_answer_t a = {&r->status, &r->ct, r->hdrs, &r->count, cap, &r->body};
  return femu_storage_production_frame(shape, &a, arena);
}

static void ss_charset(bool gcs, ss_answer_t *r, femu_arena_t *arena) {
  femu_st_answer_t a = {&r->status, &r->ct, r->hdrs, &r->count, 16U, &r->body};
  femu_storage_production_charset(gcs, &a, arena);
}

#define SS_LAID_ERROR                                                                                                  \
  "{\n  \"error\": {\n    \"code\": 404,\n    \"message\": \"m\",\n    \"errors\": [\n      {\n        \"message\": "  \
  "\"i\",\n        \"domain\": \"d\",\n        \"reason\": \"r\"\n      }\n    ]\n  }\n}\n"

/* A JSON API error body laid out by `production_framing` (`google_error_layout`, storage.rs), or left alone. */
static bool ss_error_laid(femu_arena_t *arena, const char *body, const char *want) {
  ss_answer_t r;
  ss_answer(&r, 404U, "application/json; charset=utf-8", body);
  ss_charset(true, &r, arena);
  if (!ss_slice_is(r.body, want != NULL ? want : body)) return false;
  return strcmp(r.ct, "application/json; charset=UTF-8") == 0;
}

/* `production_etag`, `http_date`, `layout_json`, `production_framing` and `frame` on direct vectors: the base64 groups
 * and their padding, the varint's continuation boundary, calendar edges (the epoch, before it, the first day of the
 * era, leap days, a year's end), member ranking and stability, and each framing plan the recordings name
 * (storage_production.rs `plan`). */
static FEMU_TEST_NOINLINE void test_strict_storage_production_helpers(void) {
  /* Etags: a 4-, 5- and 6-byte message (two, one and no `=`), the varint's 127/128/129 boundary, and u64 max. */
  CHECK(ss_etag_is(1U, 1U, 40U, "CAEQAQ=="));
  CHECK(ss_etag_is(127U, 1U, 40U, "CH8QAQ=="));
  CHECK(ss_etag_is(128U, 1U, 40U, "CIABEAE="));
  CHECK(ss_etag_is(129U, 1U, 40U, "CIEBEAE="));
  CHECK(ss_etag_is(128U, 128U, 40U, "CIABEIAB"));
  CHECK(ss_etag_is(UINT64_MAX, 1U, 40U, "CP///////////wEQAQ=="));
  /* The output capacity holds whole groups and the terminator: 9 bytes hold two groups, 8 only one. */
  CHECK(ss_etag_is(128U, 128U, 9U, "CIABEIAB"));
  CHECK(ss_etag_is(128U, 128U, 8U, "CIAB"));

  CHECK(ss_date_is(0, "Thu, 01 Jan 1970 00:00:00 GMT"));
  CHECK(ss_date_is(-1, "Wed, 31 Dec 1969 23:59:59 GMT"));
  CHECK(ss_date_is(1704067199, "Sun, 31 Dec 2023 23:59:59 GMT"));
  CHECK(ss_date_is(1704067200, "Mon, 01 Jan 2024 00:00:00 GMT"));
  CHECK(ss_date_is(951782400, "Tue, 29 Feb 2000 00:00:00 GMT"));
  CHECK(ss_date_is(951868800, "Wed, 01 Mar 2000 00:00:00 GMT"));
  CHECK(ss_date_is(-62135596800LL, "Mon, 01 Jan 0001 00:00:00 GMT"));
  /* The day count's era boundary: 0000-03-01 is day zero of the algorithm, the leap day before it the last of era -1. */
  CHECK(ss_date_is(-719468LL * 86400LL, "Wed, 01 Mar 0000 00:00:00 GMT"));
  CHECK(ss_date_is(-719469LL * 86400LL, "Tue, 29 Feb 0000 00:00:00 GMT"));

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));

  /* The etag rewrite reads `generation` as a u64 of at most 20 digits. */
  CHECK(ss_rewritten_etag_is(&arena, "9", "CAkQAQ=="));
  CHECK(ss_rewritten_etag_is(&arena, "18446744073709551615", "CP///////////wEQAQ=="));
  CHECK(ss_rewritten_etag_is(&arena, "10000000000000000000", "CICAoM/I4MjjigEQAQ=="));
  static const char *const k_not_u64[] = {"18446744073709551616", "000000000000000000001", ":", "/", "", "1a"};
  for (size_t i = 0U; i < sizeof(k_not_u64) / sizeof(k_not_u64[0]); i++) {
    CHECK(ss_rewritten_etag_is(&arena, k_not_u64[i], "x"));
  }

  /* Ranking: the last named member (`location`) precedes an unknown one; unknown members keep their sorted order. */
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_GCS, "{\"aaa\":1,\"location\":\"l\"}",
                     "{\n  \"location\": \"l\",\n  \"aaa\": 1\n}\n"));
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_GCS, "{\"bbb\":2,\"aaa\":1}", "{\n  \"aaa\": 1,\n  \"bbb\": 2\n}\n"));
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_GCS, "{\"items\":[1,2],\"kind\":\"k\"}",
                     "{\n  \"kind\": \"k\",\n  \"items\": [\n    1,\n    2\n  ]\n}\n"));
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_GCS, "[1]", "[\n  1\n]\n"));
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_FIREBASE, "{\"bucket\":\"b\",\"name\":\"n\"}",
                     "{\n  \"name\": \"n\",\n  \"bucket\": \"b\"\n}"));
  /* Left alone: a scalar, a body already laid out, and the XML wire. */
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_GCS, "5", NULL));
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_GCS, "{\n  \"a\": 1\n}", NULL));
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_GCS, "[\n  1\n]", NULL));
  CHECK(ss_layout_is(&arena, FEMU_ST_WIRE_XML, "{\"a\":1}", NULL));

  /* `google_error_layout`: the envelope, a zero code, and each shape it leaves alone. */
  CHECK(ss_error_laid(&arena,
                      "{\"error\":{\"code\":404,\"message\":\"m\",\"errors\":[{\"message\":\"i\",\"domain\":\"d\","
                      "\"reason\":\"r\"}]}}",
                      SS_LAID_ERROR));
  CHECK(ss_error_laid(&arena,
                      "{\"error\":{\"code\":0,\"message\":\"m\",\"errors\":[{\"message\":\"i\",\"domain\":\"d\","
                      "\"reason\":\"r\"}]}}",
                      "{\n  \"error\": {\n    \"code\": 0,\n    \"message\": \"m\",\n    \"errors\": [\n      {\n        "
                      "\"message\": \"i\",\n        \"domain\": \"d\",\n        \"reason\": \"r\"\n      }\n    ]\n  }\n}\n"));
  static const char *const k_other_shapes[] = {
      "[1]",
      "{\"error\":\"e\"}",
      "{\"error\":{\"code\":404,\"message\":\"m\"}}",
      "{\"error\":{\"code\":404,\"message\":\"m\",\"errors\":1}}",
      "{\"error\":{\"code\":404,\"message\":\"m\",\"errors\":[]}}",
      "{\"error\":{\"code\":404,\"message\":\"m\",\"errors\":[1]}}",
      "{\"error\":{\"message\":\"m\",\"errors\":[{\"message\":\"i\",\"domain\":\"d\",\"reason\":\"r\"}]}}",
      "{\"error\":{\"code\":\"404\",\"message\":\"m\",\"errors\":[{\"message\":\"i\",\"domain\":\"d\",\"reason\":\"r\"}]}}",
      "{\"error\":{\"code\":-1,\"message\":\"m\",\"errors\":[{\"message\":\"i\",\"domain\":\"d\",\"reason\":\"r\"}]}}",
  };
  for (size_t i = 0U; i < sizeof(k_other_shapes) / sizeof(k_other_shapes[0]); i++) {
    CHECK(ss_error_laid(&arena, k_other_shapes[i], NULL));
  }
  ss_answer_t r;
  ss_answer(&r, 404U, "text/html; charset=utf-8",
            "{\"error\":{\"code\":404,\"message\":\"m\",\"errors\":[{\"message\":\"i\",\"domain\":\"d\",\"reason\":\"r\"}]}}");
  ss_charset(false, &r, &arena);
  CHECK(strcmp(r.ct, "text/html; charset=UTF-8") == 0 && r.body.ptr[1] != '\n');
  ss_answer(&r, 204U, NULL, "");
  ss_charset(true, &r, &arena);
  CHECK(r.ct != NULL && strcmp(r.ct, "application/json") == 0);

  /* `plan`: a JSON API 206 media read keeps its disposition and is not cached. */
  femu_st_shape_t s = ss_shape(FEMU_ST_WIRE_GCS, "GET", true, true, false, NULL);
  ss_answer(&r, 206U, "application/octet-stream", "ab");
  ss_answer_add(&r, "content-disposition", "attachment");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_is(&r, "content-disposition", "attachment"));
  CHECK(ss_answer_is(&r, "cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  CHECK(ss_answer_is(&r, "expires", "Mon, 01 Jan 1990 00:00:00 GMT") && ss_answer_is(&r, "pragma", "no-cache"));
  CHECK(ss_answer_count(&r, "vary") == 2U);
  /* A JSON API 304 of an object read is cached like the read. */
  s = ss_shape(FEMU_ST_WIRE_GCS, "GET", false, true, false, NULL);
  ss_answer(&r, 304U, NULL, "");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_is(&r, "cache-control", "private, max-age=0, must-revalidate, no-transform"));
  CHECK(ss_answer_is(&r, "expires", "Tue, 14 Nov 2023 22:46:40 GMT"));
  /* Firebase media: an end user's 200 is private, the owner's 206 no-cache, a 416 private; none carries CORS. */
  s = ss_shape(FEMU_ST_WIRE_FIREBASE, "GET", true, true, true, NULL);
  ss_answer(&r, 200U, "text/plain", "ab");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_is(&r, "cache-control", "private, max-age=0") && ss_answer_is(&r, "access-control-allow-origin", NULL));
  s = ss_shape(FEMU_ST_WIRE_FIREBASE, "GET", true, true, false, NULL);
  ss_answer(&r, 206U, "text/plain", "ab");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_is(&r, "cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  ss_answer(&r, 416U, "application/xml", "<Error/>");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_is(&r, "cache-control", "private, max-age=0") && ss_answer_is(&r, "x-content-type-options", NULL));
  /* Firebase metadata: a DELETE's 204 gains CORS without `nosniff`; a GET's JSON gains both; a POST is not cached. */
  s = ss_shape(FEMU_ST_WIRE_FIREBASE, "DELETE", false, false, false, NULL);
  ss_answer(&r, 204U, NULL, "");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_is(&r, "access-control-allow-origin", "*") && ss_answer_is(&r, "x-content-type-options", NULL));
  CHECK(ss_answer_is(&r, "access-control-expose-headers", "Content-Range, X-Firebase-Storage-XSRF"));
  CHECK(ss_answer_is(&r, "cache-control", "private, max-age=0"));
  s = ss_shape(FEMU_ST_WIRE_FIREBASE, "GET", false, true, false, NULL);
  ss_answer(&r, 200U, "application/json; charset=UTF-8", "{\"name\":\"n\"}");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_is(&r, "x-content-type-options", "nosniff") && ss_answer_is(&r, "access-control-allow-origin", "*"));
  s = ss_shape(FEMU_ST_WIRE_FIREBASE, "POST", false, false, false, NULL);
  ss_answer(&r, 200U, "application/json; charset=UTF-8", "{\"name\":\"n\"}");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_is(&r, "cache-control", NULL) && ss_answer_is(&r, "access-control-allow-origin", "*"));
  /* The XML API's 204 has no content type. */
  s = ss_shape(FEMU_ST_WIRE_XML, "DELETE", false, false, false, NULL);
  ss_answer(&r, 204U, "application/xml", "");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(r.ct == NULL && ss_answer_is(&r, "cache-control", "private, max-age=0") && ss_answer_count(&r, "vary") == 1U);

  /* Replaced headers, matched without regard to case; others stay. */
  s = ss_shape(FEMU_ST_WIRE_GCS, "GET", false, true, false, NULL);
  ss_answer(&r, 200U, "application/json; charset=UTF-8", "{\"kind\":\"k\"}");
  ss_answer_add(&r, "X-GUpload-UploadID", "u");
  ss_answer_add(&r, "Access-Control-", "x");
  ss_answer_add(&r, "Content-Language", "en");
  ss_answer_add(&r, "x-keep", "k");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_count(&r, "x-gupload-uploadid") == 0U && ss_answer_count(&r, "access-control-") == 0U);
  CHECK(ss_answer_count(&r, "content-language") == 0U && ss_answer_is(&r, "x-keep", "k"));
  /* The header capacity bounds what the frame adds. */
  ss_answer(&r, 200U, "application/json; charset=UTF-8", "{\"kind\":\"k\"}");
  CHECK(ss_frame(&s, &r, 2U, &arena));
  CHECK(r.count == 2U && r.hdrs[2].name.ptr == NULL);

  /* `reflect_origin`: the request's origin replaces any CORS header; `Vary: Origin` only when no `Vary` is set. */
  s = ss_shape(FEMU_ST_WIRE_GCS, "PUT", false, false, false, "https://app.example");
  ss_answer(&r, 308U, "text/plain; charset=utf-8", "");
  ss_answer_add(&r, "Access-Control-", "x");
  ss_answer_add(&r, "Access-Control-Allow-Origin", "*");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_count(&r, "access-control-") == 0U && ss_answer_count(&r, "access-control-allow-origin") == 1U);
  CHECK(ss_answer_is(&r, "access-control-allow-origin", "https://app.example"));
  CHECK(ss_answer_is(&r, "access-control-expose-headers", FEMU_STORAGE_EXPOSED_HEADERS));
  CHECK(ss_answer_count(&r, "vary") == 1U && ss_answer_is(&r, "vary", "Origin"));
  s = ss_shape(FEMU_ST_WIRE_GCS, "GET", false, true, false, "https://app.example");
  ss_answer(&r, 200U, "application/json; charset=UTF-8", "{\"kind\":\"k\"}");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_count(&r, "vary") == 2U && ss_answer_is(&r, "access-control-allow-origin", "https://app.example"));
  /* A 14-byte name is not an `access-control-` header, whatever byte follows it in memory. */
  femu_slice_t short_name = femu_slice_from_bytes((const uint8_t *)"access-control-x", 14U);
  for (size_t with_origin = 0U; with_origin < 2U; with_origin++) {
    s = ss_shape(FEMU_ST_WIRE_GCS, "GET", false, true, false, with_origin == 1U ? "https://app.example" : NULL);
    ss_answer(&r, 200U, "application/json; charset=UTF-8", "{\"kind\":\"k\"}");
    r.hdrs[0].name = short_name;
    r.hdrs[0].value = femu_slice_from_cstr("v");
    r.count = 1U;
    CHECK(ss_frame(&s, &r, 16U, &arena));
    CHECK(femu_slice_eq(r.hdrs[0].name, short_name));
  }
  /* The `Vary` search reads only live headers: a removed `vary` left past the count does not stop `Vary: Origin`. */
  s = ss_shape(FEMU_ST_WIRE_FIREBASE, "GET", false, true, false, "https://app.example");
  ss_answer(&r, 200U, "application/json; charset=UTF-8", "{\"name\":\"n\"}");
  static const char *const k_replaced[] = {"a1", "vary", "pragma", "expires", "cache-control", "x-content-type-options",
                                           "vary"};
  for (size_t i = 0U; i < sizeof(k_replaced) / sizeof(k_replaced[0]); i++) ss_answer_add(&r, k_replaced[i], "old");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_answer_count(&r, "vary") == 1U && ss_answer_is(&r, "vary", "Origin"));

  /* The content type is read without regard to case, whole, and may be exactly `application/json`. */
  s = ss_shape(FEMU_ST_WIRE_GCS, "GET", false, true, false, NULL);
  static const char *const k_json_types[] = {"Application/JSON; charset=UTF-8", "application/json"};
  for (size_t i = 0U; i < 2U; i++) {
    ss_answer(&r, 200U, k_json_types[i], "{\"kind\":\"k\"}");
    CHECK(ss_frame(&s, &r, 16U, &arena));
    CHECK(ss_slice_is(r.body, "{\n  \"kind\": \"k\"\n}\n"));
  }
  ss_answer(&r, 200U, "application/jsox", "{\"kind\":\"k\"}");
  CHECK(ss_frame(&s, &r, 16U, &arena));
  CHECK(ss_slice_is(r.body, "{\"kind\":\"k\"}"));
  femu_arena_destroy(&arena);
}

/* Whether strict refuses `bucket` for its name (`Invalid bucket name`) on a JSON API read. */
static bool ss_bucket_name_refused(ss_env_t *e, const char *bucket) {
  char path[320];
  snprintf(path, sizeof(path), "/storage/v1/b/%s/o/a.txt", bucket);
  uint16_t status = ss_owner(&e->w, "GET", path, "", NULL, NULL);
  bool refused = status == 400U && sp_body_has(&e->w, "Invalid bucket name");
  CHECK(refused || status == 404U);
  return refused;
}

/* Whether the strict Firebase list refuses `token` as a page token. */
static bool ss_page_token_refused(ss_env_t *e, const char *token) {
  char query[96];
  snprintf(query, sizeof(query), "pageToken=%s", token);
  uint16_t status = sp_text(&e->w, "GET", "/v0/b/" SS_BUCKET "/o", query, NULL, NULL, NULL);
  bool refused = status == 400U && sp_body_has(&e->w, "Invalid pageToken.");
  CHECK(refused || status == 200U);
  return refused;
}

/* The boundary values of the strict parsers: bucket names (`name::bucket_name_violation`; the store's own alphabet and
 * length refuse every other byte first), the Firebase page token (lenient Base64 of UTF-8), the guards' `i64`, and the
 * ID-token shape of a `Bearer`. */
static FEMU_TEST_NOINLINE void test_strict_storage_value_edges(void) {
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
#define SS_A63 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  static const char *const k_valid[] = {"9ab", "zab", "bca", "abz", "ab0", SS_A63, SS_A63 ".b", "agoogl"};
  for (size_t i = 0U; i < sizeof(k_valid) / sizeof(k_valid[0]); i++) CHECK(!ss_bucket_name_refused(&e, k_valid[i]));
  static const char *const k_invalid[] = {"goog", "xgoogle", SS_A63 "a", "b." SS_A63 "a"};
#undef SS_A63
  for (size_t i = 0U; i < sizeof(k_invalid) / sizeof(k_invalid[0]); i++) CHECK(ss_bucket_name_refused(&e, k_invalid[i]));
  /* A copy's destination is checked even when its name is one byte. */
  ss_seed(&e, SS_BUCKET, "src.txt");
  CHECK(ss_owner(&e.w, "POST", "/storage/v1/b/" SS_BUCKET "/o/src.txt/copyTo/b/x/o/b.txt", "", NULL, "") == 400U);
  CHECK(sp_body_has(&e.w, "Invalid bucket name: 'x'"));

  /* Page tokens: each end of each Base64 range is read; a byte outside them, a `/` read as 63 (`A/A` decodes to
   * 0x03 0xF0, a truncated sequence) and a fourth character that completes a lone continuation byte are refused. */
  static const char *const k_tokens_ok[] = {"A", "Z", "a", "z", "0", "9", "AAAA"};
  for (size_t i = 0U; i < sizeof(k_tokens_ok) / sizeof(k_tokens_ok[0]); i++) CHECK(!ss_page_token_refused(&e, k_tokens_ok[i]));
  static const char *const k_tokens_bad[] = {"@", "[", "`", "{", ":", "A/A", "AACA"};
  for (size_t i = 0U; i < sizeof(k_tokens_bad) / sizeof(k_tokens_bad[0]); i++) CHECK(ss_page_token_refused(&e, k_tokens_bad[i]));

  /* Guards read Rust's `i64`: its extremes are numbers, one past them and the bytes beside the digits are not. */
  char want[512];
  CHECK(ss_guard_upload(&e.w, "l.bin", "") == 200U);
  static const char *const k_not_long[] = {"/", ":", "9223372036854775808", "-9223372036854775809"};
  for (size_t i = 0U; i < 4U; i++) {
    char q[96];
    snprintf(q, sizeof(q), "ifGenerationMatch=%s", k_not_long[i]);
    CHECK(ss_guard_call(&e.w, "GET", "l.bin", q, "") == 400U);
    CHECK(ss_body_is(&e.w, ss_invalid_long(want, sizeof(want), k_not_long[i], "ifGenerationMatch")));
  }
  CHECK(ss_guard_call(&e.w, "GET", "l.bin", "ifGenerationMatch=9223372036854775807", "") == 412U);
  CHECK(ss_guard_call(&e.w, "GET", "l.bin", "ifGenerationMatch=-9223372036854775808", "") == 412U);
  CHECK(ss_guard_call(&e.w, "GET", "l.bin", "ifGenerationNotMatch=-9223372036854775808", "") == 200U);

  /* An ID token whose signature part is empty still has three parts. */
  femu_slice_t h, p;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"alg\":\"RS256\"}"), &e.arena, &h) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"firebase\":{}}"), &e.arena, &p) == FEMU_CRYPTO_OK);
  char bearer[256];
  snprintf(bearer, sizeof(bearer), "Bearer %.*s.%.*s.", (int)h.len, (const char *)h.ptr, (int)p.len, (const char *)p.ptr);
  CHECK(sp_text(&e.w, "GET", "/storage/v1/b/" SS_BUCKET "/o", "", bearer, NULL, NULL) == 401U);
  ss_close(&e);
}

/* The sorted, distinct header names of an answer (the tests' `header_names`), `content-type` included. */
static const char *ss_wide_names(const ss_wide_t *r, char *out, size_t cap) {
  const char *names[40];
  size_t n = 0U;
  if (r->ct != NULL) names[n++] = "content-type";
  char lowered[32][64];
  for (size_t i = 0U; i < r->xhc && i < 32U; i++) {
    size_t len = r->xh[i].name.len < 63U ? r->xh[i].name.len : 63U;
    for (size_t k = 0U; k < len; k++) {
      char ch = (char)r->xh[i].name.ptr[k];
      lowered[i][k] = (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch;
    }
    lowered[i][len] = '\0';
    /* A header without a name (a slot past the count copied in) is listed, so it cannot hide. */
    names[n++] = len == 0U ? "<empty>" : lowered[i];
  }
  for (size_t i = 1U; i < n; i++) {
    for (size_t j = i; j > 0U && strcmp(names[j - 1U], names[j]) > 0; j--) {
      const char *t = names[j];
      names[j] = names[j - 1U];
      names[j - 1U] = t;
    }
  }
  size_t o = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < n; i++) {
    if (i > 0U && strcmp(names[i], names[i - 1U]) == 0) continue;
    o += (size_t)snprintf(out + o, cap - o, "%s%s", o == 0U ? "" : ",", names[i]);
  }
  return out;
}

/* Ports `strict_json_api_answers_carry_exactly_the_recorded_header_names` (storage.rs:8436, without the 204's
 * `content-length`, which the server adds when it writes the answer) and
 * `strict_firebase_answers_carry_exactly_the_recorded_header_names` (storage.rs:8513). */
static FEMU_TEST_NOINLINE void test_strict_storage_recorded_header_names(void) {
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=g.bin",
                 "application/octet-stream", "hello") == 200U);
  ss_wide_t r;
  char names[1024];
  const char *object = "/storage/v1/b/" SS_BUCKET "/o/g.bin";
  CHECK(ss_wide(&e.w, &r, object, "", "Bearer owner", NULL) == 200U);
  CHECK(strcmp(ss_wide_names(&r, names, sizeof(names)), "cache-control,content-type,etag,expires,vary") == 0);
  CHECK(ss_wide(&e.w, &r, object, "alt=media", "Bearer owner", NULL) == 200U);
  CHECK(strcmp(ss_wide_names(&r, names, sizeof(names)),
               "cache-control,content-disposition,content-type,etag,expires,last-modified,pragma,vary,x-goog-generation,"
               "x-goog-hash,x-goog-metageneration,x-goog-storage-class,x-goog-stored-content-encoding,"
               "x-goog-stored-content-length") == 0);
  CHECK(ss_wide_is(&r, "content-disposition", "attachment") && ss_wide_is(&r, "expires", "Mon, 01 Jan 1990 00:00:00 GMT"));
  CHECK(ss_wide(&e.w, &r, "/storage/v1/b/" SS_BUCKET "/o/absent.bin", "alt=media", "Bearer owner", NULL) == 404U);
  CHECK(strcmp(ss_wide_names(&r, names, sizeof(names)), "cache-control,content-type,expires,vary") == 0);
  CHECK(ss_wide_is(&r, "cache-control", "private, max-age=0"));

  const char *fb = "/v0/b/" SS_BUCKET "/o/g.bin";
  CHECK(ss_wide(&e.w, &r, fb, "", "Bearer owner", NULL) == 200U);
  CHECK(strcmp(ss_wide_names(&r, names, sizeof(names)),
               "access-control-allow-origin,access-control-expose-headers,cache-control,content-type,expires,"
               "x-content-type-options") == 0);
  CHECK(ss_wide(&e.w, &r, fb, "alt=media", "Bearer owner", NULL) == 200U);
  CHECK(strcmp(ss_wide_names(&r, names, sizeof(names)),
               "accept-ranges,cache-control,content-type,etag,expires,last-modified,pragma,x-goog-generation,x-goog-hash,"
               "x-goog-meta-firebasestoragedownloadtokens,x-goog-metageneration,x-goog-storage-class,"
               "x-goog-stored-content-encoding,x-goog-stored-content-length") == 0);
  CHECK(ss_wide_is(&r, "etag", "\"5d41402abc4b2a76b9719d911017c592\""));
  CHECK(ss_wide(&e.w, &r, fb, "alt=media", "Bearer owner", "bytes=50-60") == 416U);
  CHECK(ss_wide_is(&r, "cache-control", "private, max-age=0") && ss_wide_is(&r, "pragma", NULL));
  CHECK(ss_wide_is(&r, "content-disposition", NULL));

  ss_close(&e);
}

/* A Firebase media read's stored metadata of one byte each, an object without a disposition or tokens, and the
 * end user's private caching (a download token, or a `Firebase` ID token other than the owner's). */
static FEMU_TEST_NOINLINE void test_strict_storage_media_metadata(void) {
  ss_env_t e;
  ss_open(&e, false, SS_ALLOW_ALL);
  CHECK(ss_owner(&e.w, "POST", "/storage/v1/b", "project=demo-app", "application/json", "") == 400U);
  CHECK(sp_body_has(&e.w, "metadata JSON: EOF while parsing a value at line 1 column 0"));
  CHECK(ss_owner(&e.w, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o", "uploadType=media&name=plain.txt", "text/plain",
                 "hello") == 200U);
  ss_wide_t r;
  const char *fb = "/v0/b/" SS_BUCKET "/o/plain.txt";
  CHECK(ss_wide(&e.w, &r, fb, "alt=media", "Bearer owner", NULL) == 200U);
  CHECK(ss_wide_is(&r, "content-disposition", NULL) && ss_wide_is(&r, "x-goog-meta-firebasestoragedownloadtokens", NULL));
  CHECK(ss_wide_is(&r, "cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  CHECK(ss_owner(&e.w, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/plain.txt", "", "application/json",
                 "{\"cacheControl\":\"a\",\"contentDisposition\":\"b\",\"contentEncoding\":\"c\","
                 "\"metadata\":{\"firebaseStorageDownloadTokens\":\"d\"}}") == 200U);
  CHECK(ss_wide(&e.w, &r, fb, "alt=media", "Bearer owner", NULL) == 200U);
  CHECK(ss_wide_is(&r, "content-disposition", "b") && ss_wide_is(&r, "x-goog-stored-content-encoding", "c"));
  CHECK(ss_wide_is(&r, "x-goog-meta-firebasestoragedownloadtokens", "d"));
  /* The framing sets the caching of every media answer: the stored `cacheControl` is not sent. */
  CHECK(ss_wide_is(&r, "cache-control", "no-cache, no-store, max-age=0, must-revalidate"));

  /* The owner's read is not cached; a token's read and a non-owner `Firebase` credential's read are private. */
  CHECK(ss_wide(&e.w, &r, fb, "alt=media", "Firebase owner", NULL) == 200U);
  CHECK(ss_wide_is(&r, "cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  CHECK(ss_wide(&e.w, &r, fb, "alt=media&token=d", NULL, NULL) == 200U);
  CHECK(ss_wide_is(&r, "cache-control", "private, max-age=0") && ss_wide_is(&r, "pragma", NULL));
  /* A credential of the recorded anonymous shape (a session that does not sign refuses an RS256 token outright,
     `decode_token` without a signer, so a made-up signed token no longer reaches the read). */
  CHECK(ss_wide(&e.w, &r, fb, "alt=media", "Firebase 0123456789abcdef0123456789abcdef", NULL) == 200U);
  CHECK(ss_wide_is(&r, "cache-control", "private, max-age=0"));
  /* The JSON API's media read has no end user: a token does not make it private. */
  CHECK(ss_wide(&e.w, &r, "/storage/v1/b/" SS_BUCKET "/o/plain.txt", "alt=media&token=d", "Bearer owner", NULL) == 200U);
  CHECK(ss_wide_is(&r, "cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  ss_close(&e);
}
