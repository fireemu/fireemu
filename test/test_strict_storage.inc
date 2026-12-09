/* Compatibility regressions for Cloud Storage under the strict profile.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_STORAGE and in
   test/suites/57-strict-storage.suite, so the main table and the shared files need no edit to add one.

   The reference's Rust tests (`crates/fireemu-adapter-http/tests/storage*.rs`) build their state with
   `TokenAcceptance::Verified` for the strict profile; each test here names the one it ports. The bucket is the
   reference tests' `demo-app.appspot.com`, a default bucket of the project. */

#define FEMU_TEST_SUITES_STRICT_STORAGE(X) \
  X(test_strict_storage_no_ruleset_and_denials)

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
