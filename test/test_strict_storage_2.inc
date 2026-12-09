/* Cloud Storage under the strict profile, second part: the configuration's `storage` settings (`storage.buckets`,
   `storage.publicBuckets`, `storage.defaultBucket`, `storage.cors`, `storage.signedUrlKeys`) and what reads them.
   test/test_main.c includes this file after test_strict_storage.inc (whose `ss_` helpers it uses); each suite here is
   listed in FEMU_TEST_SUITES_STRICT_STORAGE_2 and in test/suites/58-strict-storage-2.suite.

   Each test names the reference test it ports (`crates/fireemu/src/config.rs`,
   `crates/fireemu-adapter-http/tests/storage_permissive_gaps.rs`, `storage_cors.rs`,
   `storage_signed_url_signature.rs`). No test prints key material. */

#define FEMU_TEST_SUITES_STRICT_STORAGE_2(X) \
  X(test_strict_storage2_config_bucket_lists) \
  X(test_strict_storage2_config_default_bucket) \
  X(test_strict_storage2_config_cors)         \
  X(test_strict_storage2_config_signed_url_keys) \
  X(test_strict_storage2_default_buckets)     \
  X(test_strict_storage2_declared_buckets)    \
  X(test_strict_storage2_cors_route)          \
  X(test_strict_storage2_cors_rules)          \
  X(test_strict_storage2_cors_unlisted)       \
  X(test_strict_storage2_cors_base)           \
  X(test_strict_storage2_cors_json_api)

#include "femu_config.h"
#include "femu_storage_config.h"
#include "femu_storage_xml.h"

#define S2_NEW_BUCKET "demo-app.firebasestorage.app"

/* Parses `json` as a configuration; on a refusal `err` holds the message. */
static bool s2_config(const char *json, femu_config_t *cfg, char *err, size_t cap) {
  err[0] = '\0';
  return femu_config_parse(femu_slice_from_cstr(json), false, "t.json", cfg, NULL, NULL, err, cap);
}

/* The configuration must be refused with a message holding `needle`. */
static void s2_config_refused(const char *json, const char *needle) {
  femu_config_t cfg;
  char err[512];
  bool ok = s2_config(json, &cfg, err, sizeof(err));
  if (ok) femu_config_destroy(&cfg);
  CHECK(!ok);
  if (strstr(err, needle) == NULL) fprintf(stderr, "config refusal: got \"%s\", want \"%s\"\n", err, needle);
  CHECK(strstr(err, needle) != NULL);
}

static bool s2_names_are(const femu_storage_names_t *names, const char *const *want, size_t count) {
  if (names->count != count) return false;
  for (size_t i = 0U; i < count; i++) {
    if (!femu_slice_eq(names->items[i], femu_slice_from_cstr(want[i]))) return false;
  }
  return true;
}

/* Ports `storage_bucket_lists_declare_only_names_cloud_storage_accepts` (config.rs:9073). */
static FEMU_TEST_NOINLINE void test_strict_storage2_config_bucket_lists(void) {
  static const char *const k_keys[] = {"buckets", "publicBuckets"};
  femu_config_t cfg;
  char err[512], doc[512];
  CHECK(s2_config("{\"schemaVersion\":1}", &cfg, err, sizeof(err)));
  CHECK(cfg.storage_settings == NULL);
  femu_config_destroy(&cfg);
  for (size_t k = 0U; k < 2U; k++) {
    snprintf(doc, sizeof(doc),
             "{\"schemaVersion\":1,\"storage\":{\"%s\":[\"extra-bucket\",\"media.example.com\",\"extra-bucket\"]}}",
             k_keys[k]);
    CHECK(s2_config(doc, &cfg, err, sizeof(err)));
    CHECK(cfg.storage_settings != NULL);
    static const char *const k_want[] = {"extra-bucket", "media.example.com"};
    const femu_storage_names_t *got = k == 0U ? &cfg.storage_settings->buckets : &cfg.storage_settings->public_buckets;
    const femu_storage_names_t *other = k == 0U ? &cfg.storage_settings->public_buckets : &cfg.storage_settings->buckets;
    CHECK(s2_names_are(got, k_want, 2U) && other->count == 0U);
    femu_config_destroy(&cfg);
    static const char *const k_bad[] = {"\"extra-bucket\"", "null",          "[5]",           "[null]",
                                        "[\"\"]",           "[\"ab\"]",      "[\"Has-Upper\"]", "[\"-leading\"]",
                                        "[\"goog-bucket\"]", "[\"1.2.3.4\"]", "[\"fine-bucket\",\"bad bucket\"]"};
    char needle[64];
    snprintf(needle, sizeof(needle), "storage.%s", k_keys[k]);
    for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
      snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"storage\":{\"%s\":%s}}", k_keys[k], k_bad[i]);
      s2_config_refused(doc, needle);
    }
  }
  /* The exact wording (config.rs:3336-3358), the name quoted as Rust's `{:?}` does. */
  s2_config_refused("{\"schemaVersion\":1,\"storage\":{\"buckets\":{}}}", "storage.buckets must be an array of bucket names");
  s2_config_refused("{\"schemaVersion\":1,\"storage\":{\"publicBuckets\":[\"ok-bucket\",7]}}",
                    "storage.publicBuckets[1] must be a bucket name string");
  s2_config_refused("{\"schemaVersion\":1,\"storage\":{\"buckets\":[\"Has-Upper\"]}}",
                    "storage.buckets[0] \"Has-Upper\" is not a bucket name Cloud Storage accepts: ");
  /* A control character in a refused name is escaped, never written raw. */
  femu_config_t bad;
  CHECK(!s2_config("{\"schemaVersion\":1,\"storage\":{\"buckets\":[\"a\\u0001b\"]}}", &bad, err, sizeof(err)));
  CHECK(strstr(err, "\"a\\u{1}b\"") != NULL && strchr(err, '\x01') == NULL);
}

/* Ports `storage_default_bucket_names_one_of_the_two_default_buckets` (config.rs:9041). */
static FEMU_TEST_NOINLINE void test_strict_storage2_config_default_bucket(void) {
  femu_config_t cfg;
  char err[256], doc[256];
  CHECK(femu_storage_settings_default_buckets(NULL) == FEMU_STORAGE_DEFAULT_BUCKETS_BOTH);
  static const struct {
    const char *text;
    femu_storage_default_buckets_t want;
  } k_ok[] = {{"both", FEMU_STORAGE_DEFAULT_BUCKETS_BOTH},
              {"firebasestorage.app", FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP},
              {"appspot.com", FEMU_STORAGE_DEFAULT_BUCKETS_APPSPOT_COM}};
  for (size_t i = 0U; i < 3U; i++) {
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"storage\":{\"defaultBucket\":\"%s\"}}", k_ok[i].text);
    CHECK(s2_config(doc, &cfg, err, sizeof(err)));
    CHECK(femu_storage_settings_default_buckets(cfg.storage_settings) == k_ok[i].want);
    femu_config_destroy(&cfg);
  }
  static const char *const k_bad[] = {"\"demo-app.appspot.com\"", "null", "true", "\"\"", "\"Both\"", "\"both \""};
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"storage\":{\"defaultBucket\":%s}}", k_bad[i]);
    s2_config_refused(doc,
                      "storage.defaultBucket must be \"both\", \"firebasestorage.app\" or \"appspot.com\"");
  }
}

/* Ports `storage_cors_is_validated_per_bucket_and_needs_the_strict_profile` (config.rs:8891) and the rule checks of
 * `BucketCors::from_json` (storage_cors.rs). */
static FEMU_TEST_NOINLINE void test_strict_storage2_config_cors(void) {
  femu_config_t cfg;
  char err[512];
  CHECK(s2_config("{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"cors\":{\"demo-app.appspot.com\":[{"
                  "\"origin\":[\"http://localhost:3000\"],\"method\":[\"GET\"]}],\"other-bucket\":[]}}}",
                  &cfg, err, sizeof(err)));
  CHECK(cfg.storage_settings != NULL && cfg.storage_settings->cors_count == 2U);
  const femu_storage_bucket_cors_t *other =
      femu_storage_settings_cors(cfg.storage_settings, femu_slice_from_cstr("other-bucket"));
  CHECK(other != NULL && other->rule_count == 0U);
  const femu_storage_bucket_cors_t *demo =
      femu_storage_settings_cors(cfg.storage_settings, femu_slice_from_cstr("demo-app.appspot.com"));
  CHECK(demo != NULL && demo->rule_count == 1U);
  CHECK(femu_storage_settings_cors(cfg.storage_settings, femu_slice_from_cstr("unlisted-bucket")) == NULL);
  femu_config_destroy(&cfg);
  CHECK(femu_storage_settings_cors(NULL, femu_slice_from_cstr("other-bucket")) == NULL);
  /* An empty object configures nothing and both profiles accept it. */
  CHECK(s2_config("{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"cors\":{}}}", &cfg, err, sizeof(err)));
  CHECK(cfg.storage_settings == NULL || cfg.storage_settings->cors_count == 0U);
  femu_config_destroy(&cfg);
  s2_config_refused("{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"cors\":{\"demo-app.appspot.com\":[{"
                    "\"origin\":[\"http://localhost:3000\"],\"method\":[\"GET\"]}]}}}",
                    "storage.cors requires the strict profile");
  static const struct {
    const char *cors, *needle;
  } k_bad[] = {
      {"[]", "storage.cors must be an object from bucket name to CORS rules"},
      {"{\"AB\":[]}", "storage.cors names \"AB\", which is not a bucket name Cloud Storage accepts: "},
      {"{\"valid-bucket\":{}}", "storage.cors[\"valid-bucket\"] must be an array of CORS rules"},
      {"{\"valid-bucket\":[{\"origins\":[\"*\"]}]}",
       "storage.cors[\"valid-bucket\"] [0]: has an unknown key \"origins\" (expected origin, method, responseHeader, "
       "maxAgeSeconds)"},
      {"{\"valid-bucket\":[{\"origin\":[\"*\"]},5]}", "storage.cors[\"valid-bucket\"] [1]: must be an object"},
      {"{\"valid-bucket\":[{\"origin\":\"*\"}]}", "[0]: origin must be an array of strings"},
      {"{\"valid-bucket\":[{\"method\":[\"GET\",1]}]}", "[0]: method holds an entry that is not valid"},
      {"{\"valid-bucket\":[{\"method\":{}}]}", "[0]: method must be an array of strings"},
      {"{\"valid-bucket\":[{\"responseHeader\":null}]}", "[0]: responseHeader must be an array of strings"},
      {"{\"valid-bucket\":[{\"method\":[\"G T\"]}]}", "[0]: method holds an entry that is not valid"},
      {"{\"valid-bucket\":[{\"origin\":[\"http://a\\u0000b\"]}]}", "[0]: origin holds an entry that is not valid"},
      {"{\"valid-bucket\":[{\"origin\":[\"http://a\\nb\"]}]}", "[0]: origin holds an entry that is not valid"},
      {"{\"valid-bucket\":[{\"responseHeader\":[\"x y\"]}]}", "[0]: responseHeader holds an entry that is not valid"},
      {"{\"valid-bucket\":[{\"maxAgeSeconds\":-1}]}", "[0]: maxAgeSeconds must be a non-negative whole number"},
      {"{\"valid-bucket\":[{\"maxAgeSeconds\":1.5}]}", "[0]: maxAgeSeconds must be a non-negative whole number"},
      {"{\"valid-bucket\":[{\"maxAgeSeconds\":\"3600\"}]}", "[0]: maxAgeSeconds must be a non-negative whole number"},
  };
  char doc[1024];
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"cors\":%s}}", k_bad[i].cors);
    s2_config_refused(doc, k_bad[i].needle);
  }
  /* The limits: 100 rules and 100 entries a field are accepted, one more is not; an entry of 512 bytes is accepted. */
  femu_sbuf_t b;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20));
  for (size_t over = 0U; over < 2U; over++) {
    femu_sbuf_init(&b, &arena, 4096U);
    (void)femu_sbuf_puts(&b, "{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"cors\":{\"valid-bucket\":[");
    for (size_t i = 0U; i < 100U + over; i++) (void)femu_sbuf_puts(&b, i == 0U ? "{}" : ",{}");
    (void)femu_sbuf_puts(&b, "]}}}");
    femu_slice_t text;
    CHECK(femu_sbuf_finish_arena(&b, &text));
    bool ok = femu_config_parse(text, false, "t.json", &cfg, NULL, NULL, err, sizeof(err));
    if (ok) femu_config_destroy(&cfg);
    CHECK(ok == (over == 0U));
    if (over == 1U) CHECK(strstr(err, "has more than 100 CORS rules") != NULL);
    femu_sbuf_init(&b, &arena, 4096U);
    (void)femu_sbuf_puts(&b,
                         "{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"cors\":{\"valid-bucket\":[{\"method\":[");
    for (size_t i = 0U; i < 100U + over; i++) (void)femu_sbuf_puts(&b, i == 0U ? "\"GET\"" : ",\"GET\"");
    (void)femu_sbuf_puts(&b, "]}]}}}");
    CHECK(femu_sbuf_finish_arena(&b, &text));
    ok = femu_config_parse(text, false, "t.json", &cfg, NULL, NULL, err, sizeof(err));
    if (ok) femu_config_destroy(&cfg);
    CHECK(ok == (over == 0U));
    if (over == 1U) CHECK(strstr(err, "[0]: method has more than 100 entries") != NULL);
    femu_sbuf_init(&b, &arena, 4096U);
    (void)femu_sbuf_puts(&b, "{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"cors\":{\"valid-bucket\":[{"
                             "\"responseHeader\":[\"");
    for (size_t i = 0U; i < 512U + over; i++) (void)femu_sbuf_put_byte(&b, 'h');
    (void)femu_sbuf_puts(&b, "\"]}]}}}");
    CHECK(femu_sbuf_finish_arena(&b, &text));
    ok = femu_config_parse(text, false, "t.json", &cfg, NULL, NULL, err, sizeof(err));
    if (ok) femu_config_destroy(&cfg);
    CHECK(ok == (over == 0U));
    if (over == 1U) CHECK(strstr(err, "[0]: responseHeader holds an entry that is not valid") != NULL);
  }
  femu_arena_destroy(&arena);
}

/* Ports `storage_signed_url_keys_are_file_paths_for_the_strict_profile` (config.rs:8957). */
static FEMU_TEST_NOINLINE void test_strict_storage2_config_signed_url_keys(void) {
  femu_config_t cfg;
  char err[512];
  CHECK(s2_config("{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"signedUrlKeys\":[\"a.pem\",\"b.json\","
                  "\"a.pem\"]}}",
                  &cfg, err, sizeof(err)));
  static const char *const k_want[] = {"a.pem", "b.json"};
  CHECK(cfg.storage_settings != NULL && s2_names_are(&cfg.storage_settings->signed_url_key_paths, k_want, 2U));
  CHECK(cfg.storage_settings->key_count == 0U);
  femu_config_destroy(&cfg);
  CHECK(s2_config("{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"signedUrlKeys\":[]}}", &cfg, err,
                  sizeof(err)));
  CHECK(cfg.storage_settings == NULL || cfg.storage_settings->signed_url_key_paths.count == 0U);
  femu_config_destroy(&cfg);
  s2_config_refused("{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"signedUrlKeys\":[\"a.pem\"]}}",
                    "storage.signedUrlKeys requires the strict profile");
  static const char *const k_bad[] = {"\"a.pem\"", "[1]", "[\"\"]", "[\"a\\u0000b\"]", "[null]"};
  char doc[256];
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"signedUrlKeys\":%s}}", k_bad[i]);
    s2_config_refused(doc, "storage.signedUrlKeys");
  }
  s2_config_refused("{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"signedUrlKeys\":[\"a\",\"\"]}}",
                    "storage.signedUrlKeys[1] must be a non-empty file path string");
  /* 32 files are accepted, 33 are not. */
  for (size_t over = 0U; over < 2U; over++) {
    char big[2048];
    size_t at = (size_t)snprintf(big, sizeof(big), "{\"schemaVersion\":1,\"profile\":\"strict\",\"storage\":{\"signedUrlKeys\":[");
    for (size_t i = 0U; i < FEMU_STORAGE_SIGNER_MAX_KEYS + over; i++) {
      at += (size_t)snprintf(big + at, sizeof(big) - at, "%s\"k%zu.pem\"", i == 0U ? "" : ",", i);
    }
    (void)snprintf(big + at, sizeof(big) - at, "]}}");
    bool ok = s2_config(big, &cfg, err, sizeof(err));
    if (ok) {
      CHECK(cfg.storage_settings->signed_url_key_paths.count == FEMU_STORAGE_SIGNER_MAX_KEYS);
      femu_config_destroy(&cfg);
    }
    CHECK(ok == (over == 0U));
    if (over == 1U) CHECK(strstr(err, "storage.signedUrlKeys lists more than 32 files") != NULL);
  }
}

/* --- Which buckets exist (storage_permissive_gaps.rs) --- */

typedef struct {
  ss_env_t e;
  femu_storage_settings_t *settings;
} s2_env_t;

/* A strict storage port (`productionExact` as given) reading `settings` (owned by the environment). */
static void s2_open(s2_env_t *s, bool production_exact, const char *rules) {
  ss_open(&s->e, production_exact, rules);
  s->settings = femu_storage_settings_new();
  CHECK(s->settings != NULL);
  s->e.svc.storage_settings = s->settings;
}

static void s2_close(s2_env_t *s) {
  ss_close(&s->e);
  femu_storage_settings_free(s->settings);
}

static void s2_list(s2_env_t *s, femu_storage_list_t list, const char *name) {
  CHECK(femu_storage_settings_add(s->settings, list, femu_slice_from_cstr(name)));
}

/* The first bucket `GET /b` names. */
static const char *s2_listed_first(s2_env_t *s, char *out, size_t cap) {
  out[0] = '\0';
  CHECK(ss_owner(&s->e.w, "GET", "/b", "", NULL, NULL) == 200U);
  static const char k_name[] = "\"name\":\"";
  for (size_t i = 0U; i + sizeof(k_name) - 1U <= s->e.w.body.len; i++) {
    if (memcmp(s->e.w.body.ptr + i, k_name, sizeof(k_name) - 1U) != 0) continue;
    size_t st = i + sizeof(k_name) - 1U, en = st;
    while (en < s->e.w.body.len && s->e.w.body.ptr[en] != '"') en++;
    snprintf(out, cap, "%.*s", (int)(en - st), (const char *)s->e.w.body.ptr + st);
    return out;
  }
  return out;
}

/* A JSON API listing of `bucket` as the owner: 200 when it exists, 404 under `refuse` when it does not. */
static uint16_t s2_bucket_status(s2_env_t *s, const char *bucket) {
  char path[192];
  snprintf(path, sizeof(path), "/storage/v1/b/%s/o", bucket);
  return ss_owner(&s->e.w, "GET", path, "", NULL, NULL);
}

static uint16_t s2_owner_write(s2_env_t *s, const char *bucket) {
  char path[192];
  snprintf(path, sizeof(path), "/upload/storage/v1/b/%s/o", bucket);
  return ss_owner(&s->e.w, "POST", path, "uploadType=media&name=a.txt", "text/plain", "x");
}

/* Ports `both_default_bucket_names_exist_unless_one_is_chosen` (gaps:1430). The C port serves no bucket resource
 * (`GET /storage/v1/b/{bucket}`), so whether a bucket exists is read through `refuse` (a missing bucket's listing is
 * a 404), the undeclared-bucket note and the bucket listing. */
static FEMU_TEST_NOINLINE void test_strict_storage2_default_buckets(void) {
  char first[128];
  s2_env_t s;
  ss_notes_t notes;
  /* Both names exist by default. */
  s2_open(&s, false, SS_ALLOW_ALL);
  s.e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_REFUSE;
  CHECK(s2_bucket_status(&s, SS_BUCKET) == 200U && s2_bucket_status(&s, S2_NEW_BUCKET) == 200U);
  CHECK(strcmp(s2_listed_first(&s, first, sizeof(first)), SS_BUCKET) == 0);
  s2_close(&s);
  s2_open(&s, false, SS_ALLOW_ALL);
  ss_noting(&s.e, &notes);
  CHECK(s2_owner_write(&s, SS_BUCKET) == 200U && s2_owner_write(&s, S2_NEW_BUCKET) == 200U);
  CHECK(notes.count == 0U);
  s2_close(&s);

  /* The new name only: the legacy name becomes an undeclared bucket, which `warn` still serves and notes. */
  s2_open(&s, false, SS_ALLOW_ALL);
  s.settings->default_buckets = FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP;
  s.e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_REFUSE;
  CHECK(s2_bucket_status(&s, SS_BUCKET) == 404U && s2_bucket_status(&s, S2_NEW_BUCKET) == 200U);
  CHECK(strcmp(s2_listed_first(&s, first, sizeof(first)), S2_NEW_BUCKET) == 0);
  s.e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_WARN;
  ss_noting(&s.e, &notes);
  CHECK(s2_owner_write(&s, S2_NEW_BUCKET) == 200U && notes.count == 0U);
  CHECK(s2_owner_write(&s, SS_BUCKET) == 200U);
  CHECK(notes.count == 1U && strcmp(notes.buckets[0], SS_BUCKET) == 0);
  s2_close(&s);

  /* The legacy name only. */
  s2_open(&s, false, SS_ALLOW_ALL);
  s.settings->default_buckets = FEMU_STORAGE_DEFAULT_BUCKETS_APPSPOT_COM;
  s.e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_REFUSE;
  CHECK(s2_bucket_status(&s, SS_BUCKET) == 200U && s2_bucket_status(&s, S2_NEW_BUCKET) == 404U);
  CHECK(strcmp(s2_listed_first(&s, first, sizeof(first)), SS_BUCKET) == 0);
  s2_close(&s);

  /* A declared bucket of either name still exists. */
  s2_open(&s, false, SS_ALLOW_ALL);
  s.settings->default_buckets = FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP;
  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, SS_BUCKET);
  s.e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_REFUSE;
  CHECK(s2_bucket_status(&s, SS_BUCKET) == 200U);
  s2_close(&s);

  /* The emulator profile ignores the choice. */
  s2_open(&s, false, SS_ALLOW_ALL);
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
  s.settings->default_buckets = FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP;
  CHECK(strcmp(s2_listed_first(&s, first, sizeof(first)), SS_BUCKET) == 0);
  s2_close(&s);
}

/* Whether `GET /b` names `bucket`. */
static bool s2_listed(s2_env_t *s, const char *bucket) {
  char want[160];
  snprintf(want, sizeof(want), "\"name\": \"%s\"", bucket);
  CHECK(ss_owner(&s->e.w, "GET", "/b", "", NULL, NULL) == 200U);
  if (sp_body_has(&s->e.w, want)) return true;
  snprintf(want, sizeof(want), "\"name\":\"%s\"", bucket);
  return sp_body_has(&s->e.w, want);
}

/* Ports `the_emulator_profile_ignores_the_bucket_lists` (gaps:1844) and the declared and public halves of
 * `a_declared_default_trigger_imported_or_public_bucket_is_not_noted` (gaps:363). */
static FEMU_TEST_NOINLINE void test_strict_storage2_declared_buckets(void) {
  for (size_t strict = 0U; strict < 2U; strict++) {
    s2_env_t s;
    s2_open(&s, false, SS_ALLOW_ALL);
    if (strict == 0U) femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
    s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "listed-bucket");
    s2_list(&s, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, "public-bucket");
    s.e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_REFUSE;
    if (strict == 1U) {
      CHECK(s2_bucket_status(&s, "listed-bucket") == 200U && s2_bucket_status(&s, "public-bucket") == 200U);
      CHECK(s2_bucket_status(&s, "unlisted-bucket") == 404U);
    }
    CHECK(s2_listed(&s, "listed-bucket") == (strict == 1U));
    CHECK(s2_listed(&s, "public-bucket") == (strict == 1U));
    CHECK(s2_listed(&s, SS_BUCKET));
    CHECK(!s2_listed(&s, "unlisted-bucket"));
    s2_close(&s);
  }
  /* Declared buckets are listed in name order after the ones holding objects, each once. */
  s2_env_t s;
  s2_open(&s, false, SS_ALLOW_ALL);
  s2_list(&s, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, "zz-public");
  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "mm-listed");
  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "zz-public");
  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "aa-listed");
  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, SS_BUCKET);
  ss_seed(&s.e, "mm-listed", "a.txt");
  CHECK(ss_owner(&s.e.w, "GET", "/b", "", NULL, NULL) == 200U);
  char body[2048];
  snprintf(body, sizeof(body), "%.*s", (int)s.e.w.body.len, (const char *)s.e.w.body.ptr);
  const char *d = strstr(body, "\"name\":\"" SS_BUCKET "\""), *m = strstr(body, "\"name\":\"mm-listed\""),
             *a = strstr(body, "\"name\":\"aa-listed\""), *z = strstr(body, "\"name\":\"zz-public\"");
  CHECK(d != NULL && m != NULL && a != NULL && z != NULL && d < m && m < a && a < z);
  CHECK(strstr(m + 1, "\"name\":\"mm-listed\"") == NULL && strstr(z + 1, "\"name\":\"zz-public\"") == NULL &&
        strstr(d + 1, "\"name\":\"" SS_BUCKET "\"") == NULL);
  s2_close(&s);

  /* A write to a declared or public bucket is not noted; an undeclared one is. */
  s2_open(&s, false, SS_ALLOW_ALL);
  s2_list(&s, FEMU_STORAGE_LIST_BUCKETS, "listed-bucket");
  s2_list(&s, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, "public-bucket");
  ss_notes_t notes;
  ss_noting(&s.e, &notes);
  CHECK(s2_owner_write(&s, "listed-bucket") == 200U && s2_owner_write(&s, "public-bucket") == 200U);
  CHECK(notes.count == 0U);
  CHECK(s2_owner_write(&s, "typo-bucket") == 200U);
  CHECK(notes.count == 1U && strcmp(notes.buckets[0], "typo-bucket") == 0);
  s2_close(&s);
}

/* --- Requests with their own headers (storage_cors.rs `send`) --- */

#define S2_ORIGIN "http://localhost:3000"
#define S2_OTHER_ORIGIN "http://localhost:4000"
/* The reference tests' clock (`START`, 2026-08-29T12:01:00Z). */
#define S2_START 1788004860LL

typedef struct {
  const char *name, *value;
} s2_hdr_t;

typedef struct {
  uint16_t status;
  const char *ct;
  femu_http_header_t h[40];
  size_t n;
  femu_slice_t body;
} s2_answer_t;

static s2_answer_t g_s2;

static bool s2_ieq(femu_slice_t s, const char *lit) {
  size_t n = strlen(lit);
  return s.len == n && strncasecmp((const char *)s.ptr, lit, n) == 0;
}

/* Sends `method target` (`target` holds the query after `?`) with `extra` headers, the owner's credential unless
 * `extra` names an `Authorization`, at `now` (unix seconds). */
static uint16_t s2_send_at(s2_env_t *s, int64_t now, const char *method, const char *target, const s2_hdr_t *extra,
                           size_t extra_count) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  const char *q = strchr(target, '?');
  req.path_raw = q != NULL ? femu_slice_from_bytes((const uint8_t *)target, (size_t)(q - target))
                           : femu_slice_from_cstr(target);
  req.query_raw = femu_slice_from_cstr(q != NULL ? q + 1 : "");
  size_t n = 0U;
  req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr("127.0.0.1:9199")};
  bool auth = false;
  for (size_t i = 0U; i < extra_count; i++) auth = auth || strcasecmp(extra[i].name, "authorization") == 0;
  if (!auth) req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  for (size_t i = 0U; i < extra_count; i++) {
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr(extra[i].name), femu_slice_from_cstr(extra[i].value)};
  }
  req.header_count = n;
  const char *reason = NULL;
  memset(&g_s2, 0, sizeof(g_s2));
  CHECK(femu_storage_serve_http1(&s->e.svc, &req, femu_slice_from_cstr("demo-app"), femu_i128_from_sec_nanos(now, 0U),
                                 &s->e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, 40U, &g_s2.n, &g_s2.body));
  CHECK(reason != NULL);
  return g_s2.status;
}

static uint16_t s2_send(s2_env_t *s, const char *method, const char *target, const s2_hdr_t *extra, size_t extra_count) {
  return s2_send_at(s, S2_START, method, target, extra, extra_count);
}

/* The last answer's `name` header (several joined with ", " as the reference's `header` reads the first; NULL when
 * absent). */
static const char *s2_header(const char *name) {
  static char buf[1024];
  size_t at = 0U;
  bool found = false;
  buf[0] = '\0';
  for (size_t i = 0U; i < g_s2.n; i++) {
    if (!s2_ieq(g_s2.h[i].name, name)) continue;
    at += (size_t)snprintf(buf + at, sizeof(buf) - at, "%s%.*s", found ? ", " : "", (int)g_s2.h[i].value.len,
                           (const char *)g_s2.h[i].value.ptr);
    found = true;
    if (at >= sizeof(buf)) at = sizeof(buf) - 1U;
  }
  return found ? buf : NULL;
}

static bool s2_header_is(const char *name, const char *want) {
  const char *got = s2_header(name);
  if (want == NULL) return got == NULL;
  return got != NULL && strcmp(got, want) == 0;
}

/* How many `access-control-*` headers the last answer carries. */
static size_t s2_cors_count(void) {
  size_t n = 0U;
  for (size_t i = 0U; i < g_s2.n; i++) {
    femu_slice_t name = g_s2.h[i].name;
    n += name.len >= 15U && s2_ieq(femu_slice_from_bytes(name.ptr, 15U), "access-control-") ? 1U : 0U;
  }
  return n;
}

/* The last answer's headers other than CORS, `vary` and `date`, as sorted `name: value` lines. */
static void s2_non_cors(char *out, size_t cap) {
  const char *lines[40];
  char store[40][256];
  size_t count = 0U;
  for (size_t i = 0U; i < g_s2.n; i++) {
    femu_slice_t name = g_s2.h[i].name;
    if ((name.len >= 15U && s2_ieq(femu_slice_from_bytes(name.ptr, 15U), "access-control-")) ||
        s2_ieq(name, "vary") || s2_ieq(name, "date")) {
      continue;
    }
    snprintf(store[count], 256U, "%.*s: %.*s", (int)name.len, (const char *)name.ptr, (int)g_s2.h[i].value.len,
             (const char *)g_s2.h[i].value.ptr);
    lines[count] = store[count];
    count++;
  }
  for (size_t i = 1U; i < count; i++) {
    for (size_t j = i; j > 0U && strcmp(lines[j - 1U], lines[j]) > 0; j--) {
      const char *t = lines[j];
      lines[j] = lines[j - 1U];
      lines[j - 1U] = t;
    }
  }
  size_t at = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < count && at < cap; i++) at += (size_t)snprintf(out + at, cap - at, "%s\n", lines[i]);
}

/* --- Bucket CORS (storage_cors.rs) --- */

static const char kS2Rule[] =
    "[{\"origin\":[\"" S2_ORIGIN "\"],\"method\":[\"GET\",\"PUT\"],\"responseHeader\":[\"Content-Type\","
    "\"x-goog-content-length-range\"],\"maxAgeSeconds\":600}]";

static void s2_set_cors(s2_env_t *s, const char *bucket, const char *rules_json) {
  femu_json_val_t rules;
  femu_slice_t copy = femu_svc_arena_dup(&s->e.arena, femu_slice_from_cstr(rules_json));
  CHECK(femu_json_parse(copy, &s->e.arena, &rules) == FEMU_JSON_OK);
  char err[256];
  CHECK(femu_storage_settings_set_cors(s->settings, femu_slice_from_cstr(bucket), &rules, err, sizeof(err)));
}

/* `configured`: a strict port with an object in both default buckets and `rules_json` for `demo-app.appspot.com`
 * (`NULL`: none). */
static void s2_configured(s2_env_t *s, bool production_exact, const char *rules_json) {
  s2_open(s, production_exact, SS_ALLOW_ALL);
  s->e.svc.profile.undeclared_buckets = FEMU_UNDECLARED_BUCKETS_CREATE;
  ss_seed(&s->e, SS_BUCKET, "a.txt");
  ss_seed(&s->e, S2_NEW_BUCKET, "a.txt");
  if (rules_json != NULL) s2_set_cors(s, SS_BUCKET, rules_json);
}

/* The object routes the bucket configuration governs: XML and Firebase media reads. */
static void s2_reads(const char *bucket, char out[2][160]) {
  snprintf(out[0], 160U, "/%s/a.txt", bucket);
  snprintf(out[1], 160U, "/v0/b/%s/o/a.txt?alt=media", bucket);
}

/* Ports `a_configured_bucket_answers_a_matching_preflight_with_its_rule` (storage_cors.rs:211),
 * `a_preflight_no_rule_matches_is_answered_200_without_any_cors_header` (265) and
 * `actual_reads_carry_the_rule_headers_only_for_a_matching_origin_and_method` (297). */
static FEMU_TEST_NOINLINE void test_strict_storage2_cors_rules(void) {
  s2_env_t s;
  s2_configured(&s, false, kS2Rule);
  char paths[3][160];
  s2_reads(SS_BUCKET, paths);
  snprintf(paths[2], 160U, "/%s", SS_BUCKET);
  for (size_t i = 0U; i < 3U; i++) {
    bool fb = strncmp(paths[i], "/v0/", 4U) == 0;
    const s2_hdr_t h[] = {{"Origin", S2_ORIGIN},
                          {"Access-Control-Request-Method", "PUT"},
                          {"Access-Control-Request-Headers", "content-type, x-goog-content-length-range"}};
    CHECK(s2_send(&s, "OPTIONS", paths[i], h, 3U) == 200U);
    CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
    CHECK(s2_header_is("access-control-allow-methods", fb ? "PUT" : "GET,PUT"));
    CHECK(s2_header_is("access-control-allow-headers",
                       fb ? "content-type, x-goog-content-length-range" : "Content-Type,x-goog-content-length-range"));
    CHECK(s2_header_is("access-control-max-age", "600"));
    CHECK(s2_header_is("vary", "Origin"));
    CHECK(s2_header_is("cache-control", "private, max-age=0"));
    CHECK(g_s2.ct != NULL && strcmp(g_s2.ct, "text/html; charset=UTF-8") == 0 && g_s2.body.len == 0U);
  }
  /* No rule matches: another origin, a method not listed, a header not listed. */
  static const char *const k_miss[3][3] = {{"http://localhost:3001", "PUT", "content-type"},
                                           {S2_ORIGIN, "DELETE", "content-type"},
                                           {S2_ORIGIN, "PUT", "authorization"}};
  for (size_t i = 0U; i < 3U; i++) {
    const s2_hdr_t h[] = {{"Origin", k_miss[i][0]},
                          {"Access-Control-Request-Method", k_miss[i][1]},
                          {"Access-Control-Request-Headers", k_miss[i][2]}};
    CHECK(s2_send(&s, "OPTIONS", "/" SS_BUCKET "/a.txt", h, 3U) == 200U);
    CHECK(s2_cors_count() == 0U);
    CHECK(s2_header_is("vary", "Origin"));
  }
  /* Actual reads. */
  for (size_t i = 0U; i < 2U; i++) {
    const s2_hdr_t hit[] = {{"Origin", S2_ORIGIN}};
    CHECK(s2_send(&s, "GET", paths[i], hit, 1U) == 200U);
    CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
    CHECK(s2_header_is("access-control-expose-headers", "Content-Type,x-goog-content-length-range"));
    CHECK(g_s2.body.len == 5U && memcmp(g_s2.body.ptr, "hello", 5U) == 0);
    const s2_hdr_t other[] = {{"Origin", "http://localhost:3001"}};
    CHECK(s2_send(&s, "GET", paths[i], other, 1U) == 200U);
    CHECK(s2_cors_count() == 0U);
    CHECK(s2_send(&s, "GET", paths[i], NULL, 0U) == 200U);
    CHECK(s2_cors_count() == 0U);
    /* A method the rule does not list (DELETE on the XML route answers the object; only the CORS is judged). */
  }
  s2_close(&s);
  /* A wildcard origin answers `*` and no `Vary` of its own. */
  s2_configured(&s, false, "[{\"origin\":[\"*\"],\"method\":[\"GET\"],\"responseHeader\":[\"*\"]}]");
  const s2_hdr_t any[] = {{"Origin", S2_OTHER_ORIGIN}};
  CHECK(s2_send(&s, "GET", "/" SS_BUCKET "/a.txt", any, 1U) == 200U);
  CHECK(s2_header_is("access-control-allow-origin", "*"));
  CHECK(s2_header_is("access-control-expose-headers",
                     "*, Content-Length, Date, Server, Transfer-Encoding, X-GUploader-UploadID, X-Google-Trace"));
  CHECK(s2_send(&s, "GET", "/v0/b/" SS_BUCKET "/o/a.txt?alt=media", any, 1U) == 200U);
  CHECK(s2_header_is("access-control-allow-origin", "*") && s2_header_is("access-control-expose-headers", "*"));
  const s2_hdr_t pre[] = {{"Origin", S2_OTHER_ORIGIN},
                          {"Access-Control-Request-Method", "GET"},
                          {"Access-Control-Request-Headers", "x-one, X-Two"}};
  CHECK(s2_send(&s, "OPTIONS", "/" SS_BUCKET "/a.txt", pre, 3U) == 200U);
  CHECK(s2_header_is("access-control-allow-origin", "*") && s2_header_is("access-control-allow-headers", "x-one, X-Two"));
  CHECK(s2_header_is("vary", NULL) && s2_header_is("access-control-max-age", "3600"));
  s2_close(&s);
}

/* Ports `an_empty_configuration_is_a_bucket_with_no_cors_at_all` (storage_cors.rs:327),
 * `encoded_firebase_media_queries_use_bucket_cors` (347), `a_bucket_without_a_configuration_keeps_the_permissive_answer`
 * (363), `unlisted_bucket_cors_can_default_to_none` (390), `emulator_ignores_unlisted_bucket_cors_default` (435),
 * `the_emulator_profile_ignores_the_configuration` (464) and
 * `the_firebase_api_metadata_answers_keep_the_firebase_api_own_cors` (478). */
static FEMU_TEST_NOINLINE void test_strict_storage2_cors_unlisted(void) {
  s2_env_t s;
  char paths[2][160];
  const s2_hdr_t origin[] = {{"Origin", S2_ORIGIN}};
  const s2_hdr_t pre[] = {{"Origin", S2_ORIGIN}, {"Access-Control-Request-Method", "GET"}};
  s2_configured(&s, false, "[]");
  s2_reads(SS_BUCKET, paths);
  for (size_t i = 0U; i < 2U; i++) {
    CHECK(s2_send(&s, "GET", paths[i], origin, 1U) == 200U && s2_cors_count() == 0U);
    CHECK(s2_send(&s, "OPTIONS", paths[i], pre, 2U) == 200U && s2_cors_count() == 0U);
    /* An empty list has no rule to miss, so no `Vary` either (R3 has no Vary after removing all rules). */
    CHECK(s2_header_is("vary", NULL));
  }
  /* The Firebase metadata read keeps the Firebase API's own CORS. */
  CHECK(s2_send(&s, "GET", "/v0/b/" SS_BUCKET "/o/a.txt", origin, 1U) == 200U);
  CHECK(s2_header("access-control-allow-origin") != NULL);
  s2_close(&s);

  s2_configured(&s, false, "[]");
  s.e.svc.profile.storage_cors_unlisted_none = true;
  static const char *const k_queries[] = {"alt=%6Dedia", "%61lt=media", "alt=other&alt=media"};
  static const char *const k_buckets[] = {SS_BUCKET, S2_NEW_BUCKET};
  for (size_t b = 0U; b < 2U; b++) {
    for (size_t q = 0U; q < 3U; q++) {
      char target[192];
      snprintf(target, sizeof(target), "/v0/b/%s/o/a.txt?%s", k_buckets[b], k_queries[q]);
      CHECK(s2_send(&s, "GET", target, origin, 1U) == 200U);
      CHECK(s2_cors_count() == 0U);
    }
  }
  s2_close(&s);

  /* A bucket without a configuration keeps the permissive answer. */
  s2_configured(&s, false, kS2Rule);
  s2_reads(S2_NEW_BUCKET, paths);
  for (size_t i = 0U; i < 2U; i++) {
    CHECK(s2_send(&s, "GET", paths[i], origin, 1U) == 200U);
    CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
  }
  const s2_hdr_t pre_put[] = {{"Origin", S2_ORIGIN}, {"Access-Control-Request-Method", "PUT"}};
  CHECK(s2_send(&s, "OPTIONS", "/" S2_NEW_BUCKET "/a.txt", pre_put, 2U) == 204U);
  CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
  s2_close(&s);

  /* `productionExact`'s default: an unlisted bucket has no CORS; a listed one keeps its rules. */
  s2_configured(&s, true, kS2Rule);
  CHECK(s.e.svc.profile.storage_cors_unlisted_none);
  s2_set_cors(&s, "empty-bucket", "[]");
  ss_seed(&s.e, "empty-bucket", "a.txt");
  static const char *const k_three[] = {S2_NEW_BUCKET, "empty-bucket", SS_BUCKET};
  for (size_t b = 0U; b < 3U; b++) {
    s2_reads(k_three[b], paths);
    bool listed = b == 2U;
    for (size_t i = 0U; i < 2U; i++) {
      CHECK(s2_send(&s, "GET", paths[i], origin, 1U) == 200U);
      CHECK(listed ? s2_header_is("access-control-allow-origin", S2_ORIGIN) : s2_cors_count() == 0U);
      CHECK(s2_send(&s, "OPTIONS", paths[i], pre, 2U) == 200U);
      CHECK(listed ? s2_header_is("access-control-allow-origin", S2_ORIGIN) : s2_cors_count() == 0U);
    }
  }
  s2_close(&s);

  /* The emulator profile ignores both the default and the configuration. */
  for (size_t round = 0U; round < 2U; round++) {
    s2_configured(&s, false, round == 0U ? kS2Rule : "[]");
    femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
    s.e.svc.profile.storage_cors_unlisted_none = true;
    s2_reads(round == 0U ? S2_NEW_BUCKET : SS_BUCKET, paths);
    for (size_t i = 0U; i < 2U; i++) {
      CHECK(s2_send(&s, "GET", paths[i], origin, 1U) == 200U);
      CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
      CHECK(s2_send(&s, "OPTIONS", paths[i], pre, 2U) == 204U);
      CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
    }
    s2_close(&s);
  }
}

/* Ports `a_non_local_origin_is_still_refused_whatever_the_rule_lists` (storage_cors.rs:499) and
 * `absent_and_empty_cors_keep_base_behavior_for_xml_and_firebase` (517). */
static FEMU_TEST_NOINLINE void test_strict_storage2_cors_base(void) {
  s2_env_t s;
  s2_configured(&s, false, "[{\"origin\":[\"*\"],\"method\":[\"*\"]}]");
  static const char *const k_paths[] = {"/" SS_BUCKET "/a.txt", "/storage/v1/b/" SS_BUCKET "/o/a.txt"};
  static const char *const k_evil[] = {"https://evil.example", "http://localhost.evil.example", "null",
                                       "http://127.0.0.1.evil.example:3000"};
  for (size_t p = 0U; p < 2U; p++) {
    for (size_t e = 0U; e < sizeof(k_evil) / sizeof(k_evil[0]); e++) {
      const s2_hdr_t h[] = {{"Origin", k_evil[e]}, {"Access-Control-Request-Method", "GET"}};
      CHECK(s2_send(&s, "GET", k_paths[p], h, 1U) == 403U && s2_cors_count() == 0U);
      CHECK(s2_send(&s, "OPTIONS", k_paths[p], h, 2U) == 403U && s2_cors_count() == 0U);
    }
    /* Two `Origin` headers are refused outright. */
    const s2_hdr_t twice[] = {{"Origin", S2_ORIGIN}, {"Origin", S2_OTHER_ORIGIN}};
    CHECK(s2_send(&s, "GET", k_paths[p], twice, 2U) == 403U && s2_cors_count() == 0U);
  }
  s2_close(&s);

  static const char k_exposed[] =
      "content-type,x-firebase-storage-version,X-Goog-Upload-Size-Received,x-goog-upload-url,x-goog-upload-command,"
      "x-gupload-uploadid,x-goog-upload-header-content-length,x-goog-upload-header-content-type,x-goog-upload-protocol,"
      "x-goog-upload-status,x-goog-upload-chunk-granularity,x-goog-upload-control-url";
  for (size_t exact = 0U; exact < 2U; exact++) {
    for (size_t empty = 0U; empty < 2U; empty++) {
      s2_open(&s, false, SS_ALLOW_ALL);
      ss_seed(&s.e, SS_BUCKET, "a.txt");
      s.e.svc.profile.storage_cors_unlisted_none = exact == 1U;
      if (empty == 1U) s2_set_cors(&s, SS_BUCKET, "[]");
      static const char *const k_three[] = {"/" SS_BUCKET "/a.txt", "/v0/b/" SS_BUCKET "/o/a.txt?alt=media",
                                            "/v0/b/" SS_BUCKET "/o/a.txt"};
      for (size_t p = 0U; p < 3U; p++) {
        bool fb_metadata = p == 2U;
        bool no_cors = !fb_metadata && (empty == 1U || exact == 1U);
        for (size_t m = 0U; m < 2U; m++) {
          const char *method = m == 0U ? "GET" : "OPTIONS";
          const s2_hdr_t h[] = {{"Origin", S2_ORIGIN}, {"Access-Control-Request-Method", "GET"}};
          CHECK(s2_send(&s, method, k_three[p], h, 2U) == (m == 1U && !no_cors ? 204U : 200U));
          if (no_cors) {
            CHECK(s2_cors_count() == 0U);
            continue;
          }
          CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
          CHECK(s2_header_is("access-control-allow-credentials", NULL));
          if (!(fb_metadata && m == 0U)) CHECK(s2_header_is("access-control-expose-headers", k_exposed));
          if (m == 1U) {
            CHECK(s2_header_is("access-control-allow-methods", "GET,HEAD,PUT,PATCH,POST,DELETE"));
            CHECK(s2_header_is("access-control-max-age", NULL));
            CHECK(s2_header_is("vary", "Origin, Access-Control-Request-Headers"));
          }
        }
      }
      s2_close(&s);
    }
  }
}

/* The JSON API's own CORS answer to an actual request (`respond`): the origin, credentials, `Vary` and an expose list
 * that holds `name` when `holds`. */
static bool s2_exposes(const char *name) {
  const char *list = s2_header("access-control-expose-headers");
  if (list == NULL) return false;
  size_t n = strlen(name);
  for (const char *p = list; *p != '\0';) {
    while (*p == ' ' || *p == ',') p++;
    const char *e = p;
    while (*e != '\0' && *e != ',') e++;
    const char *t = e;
    while (t > p && t[-1] == ' ') t--;
    if ((size_t)(t - p) == n && strncasecmp(p, name, n) == 0) return true;
    p = e;
  }
  return false;
}

/* Ports `json_api_routes_use_api_cors_and_keep_non_cors_framing` (storage_cors.rs:589),
 * `json_api_cors_is_independent_of_bucket_configuration` (635, its 21 PICT rows and the upload half),
 * `canonical_json_namespaces_keep_json_cors_for_methods_that_fall_back_to_xml` (808),
 * `json_resumable_upload_exposes_location_independently_of_bucket_cors` (866),
 * `json_cors_exposes_location_only_for_resumable_upload_posts` (930),
 * `xml_fallback_paths_that_resemble_json_namespaces_keep_bucket_cors` (972) and
 * `strict_v3_preflight_preserves_requested_spelling_without_separator_spaces` (1500, its local case). */
static FEMU_TEST_NOINLINE void test_strict_storage2_cors_json_api(void) {
  s2_env_t s;
  for (size_t exact = 0U; exact < 2U; exact++) {
    s2_configured(&s, false, kS2Rule);
    s.e.svc.profile.storage_cors_unlisted_none = exact == 1U;
    static const char *const k_routes[][2] = {{"GET", "/storage/v1/b/" SS_BUCKET},
                                              {"GET", "/b/" SS_BUCKET},
                                              {"GET", "/b"},
                                              {"POST", "/storage/v1/b/" SS_BUCKET "/o/a.txt/acl"},
                                              {"DELETE", "/storage/v1/b/" SS_BUCKET "/o/a.txt/acl/allUsers"},
                                              {"GET", "/storage/v1/b/" SS_BUCKET "/o"},
                                              {"GET", "/storage/v1/b/" SS_BUCKET "/o/a.txt"},
                                              {"GET", "/download/storage/v1/b/" SS_BUCKET "/o/a.txt?alt=media"}};
    for (size_t r = 0U; r < sizeof(k_routes) / sizeof(k_routes[0]); r++) {
      char bare_headers[4096], browser_headers[4096];
      uint16_t bare = s2_send(&s, k_routes[r][0], k_routes[r][1], NULL, 0U);
      femu_slice_t bare_body = femu_svc_arena_dup(&s.e.arena, g_s2.body);
      s2_non_cors(bare_headers, sizeof(bare_headers));
      const s2_hdr_t h[] = {{"Origin", S2_ORIGIN}};
      CHECK(s2_send(&s, k_routes[r][0], k_routes[r][1], h, 1U) == bare);
      CHECK(femu_slice_eq(g_s2.body, bare_body));
      s2_non_cors(browser_headers, sizeof(browser_headers));
      CHECK(strcmp(bare_headers, browser_headers) == 0);
      CHECK(s2_header_is("access-control-allow-credentials", "true"));
      CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
      CHECK(s2_header_is("vary", "Origin, X-Origin"));
    }
    s2_close(&s);
  }

  /* The PICT rows of `cors.tsv`: apiFamily bucketConfig requestMode requestOrigin productionExact. */
  static const char *const k_rows[] = {
      "json omitted normal matching false",   "json empty normal matching false",
      "json empty preflight matching false",  "json omitted normal matching true",
      "json omitted preflight matching true", "json rule normal nonMatching true",
      "json rule preflight nonMatching true", "json rule normal matching true",
      "json rule preflight matching true",    "xml empty normal matching false",
      "xml empty preflight matching false",   "xml omitted normal matching true",
      "xml omitted preflight matching true",  "xml rule normal nonMatching true",
      "xml rule preflight nonMatching true",  "xml rule normal matching true",
      "xml rule preflight matching true",     "xml empty normal nonMatching false",
      "xml rule preflight nonMatching false", "xml empty normal nonMatching true",
      "json omitted normal nonMatching false"};
  for (size_t r = 0U; r < sizeof(k_rows) / sizeof(k_rows[0]); r++) {
    char family[8], config[8], mode[12], relation[12], exact[8];
    CHECK(sscanf(k_rows[r], "%7s %7s %11s %11s %7s", family, config, mode, relation, exact) == 5);
    s2_open(&s, false, SS_ALLOW_ALL);
    ss_seed(&s.e, SS_BUCKET, "a.txt");
    s.e.svc.profile.storage_cors_unlisted_none = strcmp(exact, "true") == 0;
    if (strcmp(config, "empty") == 0) s2_set_cors(&s, SS_BUCKET, "[]");
    if (strcmp(config, "rule") == 0) s2_set_cors(&s, SS_BUCKET, kS2Rule);
    const char *origin = strcmp(relation, "matching") == 0 ? S2_ORIGIN : S2_OTHER_ORIGIN;
    bool json = strcmp(family, "json") == 0, preflight = strcmp(mode, "preflight") == 0;
    const s2_hdr_t h[] = {{"Origin", origin},
                          {"Access-Control-Request-Method", "GET"},
                          {"Access-Control-Request-Headers", "x-goog-content-length-range"}};
    CHECK(s2_send(&s, preflight ? "OPTIONS" : "GET",
                  json ? "/storage/v1/b/" SS_BUCKET "/o/a.txt?alt=media" : "/" SS_BUCKET "/a.txt", h, 3U) == 200U);
    if (json) {
      CHECK(s2_header_is("access-control-allow-origin", origin));
      CHECK(s2_header_is("access-control-allow-credentials", "true"));
      CHECK(s2_header_is("vary", "Origin, X-Origin"));
      if (preflight) {
        CHECK(s2_header_is("access-control-allow-methods", "DELETE,GET,HEAD,PATCH,POST,PUT"));
        CHECK(s2_header_is("access-control-allow-headers", "x-goog-content-length-range"));
        CHECK(s2_header_is("access-control-max-age", "3600"));
        CHECK(g_s2.ct != NULL && strcmp(g_s2.ct, "application/octet-stream") == 0 && g_s2.body.len == 0U);
      } else {
        /* A media read exposes the media headers. */
        CHECK(s2_exposes("Content-Disposition") && s2_exposes("X-Goog-Hash") && s2_exposes("ETag") &&
              !s2_exposes("Location"));
      }
    } else {
      bool should_match = strcmp(config, "rule") == 0   ? strcmp(relation, "matching") == 0
                          : strcmp(config, "empty") == 0 ? false
                                                         : strcmp(exact, "true") != 0;
      CHECK(should_match ? s2_header_is("access-control-allow-origin", origin)
                         : s2_header_is("access-control-allow-origin", NULL));
      CHECK(s2_header_is("access-control-allow-credentials", NULL));
    }
    s2_close(&s);
  }
  s2_configured(&s, false, kS2Rule);
  const s2_hdr_t up_pre[] = {{"Origin", S2_OTHER_ORIGIN},
                             {"Access-Control-Request-Method", "POST"},
                             {"Access-Control-Request-Headers", "content-type"}};
  CHECK(s2_send(&s, "OPTIONS", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=upload.txt", up_pre, 3U) ==
        200U);
  CHECK(s2_header_is("access-control-allow-origin", S2_OTHER_ORIGIN));
  CHECK(s2_header_is("access-control-allow-methods", "DELETE,GET,HEAD,PATCH,POST,PUT"));
  const s2_hdr_t up[] = {{"Origin", S2_OTHER_ORIGIN}, {"Content-Type", "text/plain"}};
  CHECK(s2_send(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=upload.txt", up, 2U) == 200U);
  CHECK(s2_header_is("access-control-allow-origin", S2_OTHER_ORIGIN) && s2_exposes("ETag"));
  /* The requested header names keep their spelling, joined without spaces. */
  const s2_hdr_t spelled[] = {{"Origin", S2_ORIGIN},
                              {"Access-Control-Request-Method", "POST"},
                              {"Access-Control-Request-Headers", "Content-Type, X-Custom"}};
  CHECK(s2_send(&s, "OPTIONS", "/upload/storage/v1/b/" SS_BUCKET "/o", spelled, 3U) == 200U);
  CHECK(s2_header_is("access-control-allow-headers", "Content-Type,X-Custom"));
  /* Without an Origin the preflight names no origin. */
  const s2_hdr_t no_origin[] = {{"Access-Control-Request-Method", "POST"}};
  CHECK(s2_send(&s, "OPTIONS", "/upload/storage/v1/b/" SS_BUCKET "/o", no_origin, 1U) == 200U);
  CHECK(s2_header_is("access-control-allow-origin", NULL) && s2_header_is("access-control-allow-credentials", "true"));
  s2_close(&s);

  /* Canonical JSON API namespaces keep the JSON API policy even for a method that falls back to the XML route; a
   * path outside them (`/storage/v10`, the short `/b/foo` PUT) keeps the bucket policy. */
  s2_open(&s, false, SS_ALLOW_ALL);
  ss_seed(&s.e, "storage", "a.txt");
  s2_set_cors(&s, "storage", "[]");
  static const char *const k_canon[][2] = {{"HEAD", "/storage/v1/b/storage/o/a.txt"},
                                           {"GET", "/storage/v1/b/storage/o/a.txt/acl"}};
  for (size_t r = 0U; r < 2U; r++) {
    char bare_headers[4096], browser_headers[4096];
    uint16_t bare = s2_send(&s, k_canon[r][0], k_canon[r][1], NULL, 0U);
    s2_non_cors(bare_headers, sizeof(bare_headers));
    const s2_hdr_t h[] = {{"Origin", S2_ORIGIN}};
    CHECK(s2_send(&s, k_canon[r][0], k_canon[r][1], h, 1U) == bare);
    s2_non_cors(browser_headers, sizeof(browser_headers));
    CHECK(strcmp(bare_headers, browser_headers) == 0);
    CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
    CHECK(s2_header_is("access-control-allow-credentials", "true"));
  }
  static const char *const k_xml[][2] = {{"GET", "/storage/v10/b/storage/o/a.txt"}, {"PUT", "/b/foo"}};
  for (size_t r = 0U; r < 2U; r++) {
    const s2_hdr_t h[] = {{"Origin", S2_ORIGIN}};
    (void)s2_send(&s, k_xml[r][0], k_xml[r][1], h, 1U);
    CHECK(s2_header_is("access-control-allow-credentials", NULL));
  }
  s2_close(&s);

  /* A resumable start exposes `Location` whatever the bucket's own rules say. */
  static const char *const k_configs[] = {
      "[]", "[{\"origin\":[\"" S2_ORIGIN "\"],\"method\":[\"POST\"],\"responseHeader\":[\"Location\"]}]",
      "[{\"origin\":[\"" S2_OTHER_ORIGIN "\"],\"method\":[\"POST\"],\"responseHeader\":[\"Location\"]}]"};
  for (size_t c = 0U; c < 3U; c++) {
    s2_open(&s, false, SS_ALLOW_ALL);
    ss_seed(&s.e, SS_BUCKET, "a.txt");
    s2_set_cors(&s, SS_BUCKET, k_configs[c]);
    const s2_hdr_t h[] = {{"Origin", S2_ORIGIN}};
    CHECK(s2_send(&s, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=resume.txt", h, 1U) ==
          200U);
    CHECK(s2_header("location") != NULL && s2_header("location")[0] != '\0');
    CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
    CHECK(s2_header_is("access-control-allow-credentials", "true"));
    CHECK(s2_exposes("Location") && !s2_exposes("X-Goog-Gcs-Base-Ts"));
    s2_close(&s);
  }
  static const struct {
    const char *method, *ns, *type;
    bool location;
  } k_location[] = {{"GET", "/storage/v1", "media", false},         {"POST", "/upload/storage/v1", "resumable", true},
                    {"GET", "/upload/storage/v1", "resumable", false}, {"POST", "/storage/v1", "resumable", false},
                    {"POST", "/upload/storage/v1", "media", false},    {"POST", "/storage/v1", "media", false},
                    {"GET", "/storage/v1", "resumable", false},        {"GET", "/upload/storage/v1", "media", false}};
  for (size_t r = 0U; r < sizeof(k_location) / sizeof(k_location[0]); r++) {
    s2_configured(&s, false, "[]");
    char target[192];
    snprintf(target, sizeof(target), "%s/b/%s/o?uploadType=%s&name=location.txt", k_location[r].ns, SS_BUCKET,
             k_location[r].type);
    const s2_hdr_t h[] = {{"Origin", S2_ORIGIN}};
    (void)s2_send(&s, k_location[r].method, target, h, 1U);
    CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
    CHECK(s2_header_is("access-control-allow-credentials", "true"));
    CHECK(s2_header("access-control-expose-headers") != NULL);
    CHECK(s2_exposes("Location") == k_location[r].location);
    s2_close(&s);
  }

  /* XML paths that resemble the JSON API's namespaces keep the bucket policy. */
  for (size_t c = 0U; c < 2U; c++) {
    s2_open(&s, false, SS_ALLOW_ALL);
    ss_seed(&s.e, "storage", "v1/a.txt");
    ss_seed(&s.e, "upload", "storage/v1/a.txt");
    s2_set_cors(&s, "storage", c == 0U ? "[]" : kS2Rule);
    s2_set_cors(&s, "upload", c == 0U ? "[]" : kS2Rule);
    static const char *const k_like[] = {"/storage/v1/a.txt", "/upload/storage/v1/a.txt"};
    for (size_t p = 0U; p < 2U; p++) {
      const s2_hdr_t h[] = {{"Origin", S2_ORIGIN}};
      CHECK(s2_send(&s, "GET", k_like[p], h, 1U) == 200U);
      CHECK(g_s2.body.len == 5U && memcmp(g_s2.body.ptr, "hello", 5U) == 0);
      CHECK(s2_header_is("access-control-allow-origin", c == 1U ? S2_ORIGIN : NULL));
      CHECK(s2_header_is("access-control-allow-credentials", NULL));
      const s2_hdr_t pre[] = {{"Origin", S2_ORIGIN}, {"Access-Control-Request-Method", "GET"}};
      CHECK(s2_send(&s, "OPTIONS", k_like[p], pre, 2U) == 200U);
      CHECK(s2_header_is("access-control-allow-origin", c == 1U ? S2_ORIGIN : NULL));
    }
    s2_close(&s);
  }
}

/* Direct vectors for the CORS route classifier (`storage.rs` `route`, `is_json_api_endpoint`, `cors_bucket`). */
static FEMU_TEST_NOINLINE void test_strict_storage2_cors_route(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  static const struct {
    const char *method, *path;
    bool json_api_endpoint, has_bucket;
    const char *bucket;
    bool firebase, json_api_route;
  } k_cases[] = {
      {"GET", "/storage/v1/b", true, true, "storage", false, false},
      {"OPTIONS", "//storage/v1/b//", true, true, "storage", false, false},
      {"GET", "/b", true, false, NULL, false, false},
      {"GET", "/b/bk", true, true, "bk", false, true},
      {"GET", "/b/bk/o", true, true, "bk", false, true},
      {"GET", "/b/bk/o/a.txt", true, true, "bk", false, true},
      {"PUT", "/b/foo", false, true, "b", false, false},
      {"OPTIONS", "/b/foo", true, true, "foo", false, true},
      {"GET", "/storage/v1/b/bk/o/a.txt", true, true, "bk", false, true},
      {"GET", "/storage/v1/b/bk/o/a.txt/acl", true, true, "storage", false, false},
      {"HEAD", "/storage/v1/b/bk/o/a.txt", true, false, NULL, false, false},
      {"GET", "/storage/v10/b/bk/o/a.txt", false, true, "storage", false, false},
      {"GET", "/download/storage/v1/b/bk/o/a.txt", true, true, "bk", false, true},
      {"OPTIONS", "/upload/storage/v1/b/bk/o", true, true, "bk", false, true},
      {"POST", "/storage/v1/b/bk/o/a.txt/copyTo/b/d/o/b.txt", true, true, "bk", false, true},
      {"POST", "/b/bk/o/a.txt/rewriteTo/b/d/o/b.txt", true, true, "bk", false, true},
      {"DELETE", "/b/bk/o/a.txt/acl/allUsers", true, true, "bk", false, true},
      {"POST", "/bk", false, true, "bk", false, false},
      {"OPTIONS", "/bk", false, true, "bk", false, false},
      {"GET", "/bk/a/b/c", false, true, "bk", false, false},
      {"GET", "/b%20k/a.txt", false, true, "b k", false, false},
      {"GET", "/bk/a%zz", false, false, NULL, false, false},
      {"GET", "/bk/a%2", false, false, NULL, false, false},
      {"GET", "/bk/a%ff", false, false, NULL, false, false},
      {"GET", "/bk/a+b", false, true, "bk", false, false},
      {"GET", "/v0", false, false, NULL, false, false},
      {"GET", "/v0/b/bk/o", false, true, "bk", true, false},
      {"OPTIONS", "/v0/b/bk/o/a.txt", false, true, "bk", true, false},
      {"PUT", "/v0/b/bk/o/a.txt/x", false, false, NULL, false, false},
      {"GET", "/v0/b/bk/o/a.txt/x", false, true, "v0", true, false},
      {"PUT", "/internal/setRules", false, false, NULL, false, false},
      {"DELETE", "/download/storage/v1/b/bk/o/a.txt", true, false, NULL, false, false},
      {"PUT", "/bk/dir/", false, true, "bk", false, false},
      {"GET", "/bk/", false, false, NULL, false, false},
      {"GET", "/", false, false, NULL, false, false},
      {"GET", "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o", false, true, "a", false, false},
      {"GET", "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/%zz", false, false, NULL, false, false},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    femu_storage_cors_route_t r;
    CHECK(femu_storage_cors_route(femu_slice_from_cstr(k_cases[i].method), femu_slice_from_cstr(k_cases[i].path),
                                  &arena, &r));
    bool ok = r.json_api_endpoint == k_cases[i].json_api_endpoint && r.has_bucket == k_cases[i].has_bucket &&
              (!r.has_bucket || (femu_slice_eq(r.bucket, femu_slice_from_cstr(k_cases[i].bucket)) &&
                                 r.firebase == k_cases[i].firebase && r.json_api_route == k_cases[i].json_api_route));
    if (!ok) {
      fprintf(stderr, "cors route %s %s: json %d bucket %d %.*s fb %d jr %d\n", k_cases[i].method, k_cases[i].path,
              r.json_api_endpoint, r.has_bucket, (int)r.bucket.len, r.bucket.ptr != NULL ? (const char *)r.bucket.ptr : "",
              r.firebase, r.json_api_route);
    }
    CHECK(ok);
  }
  femu_arena_destroy(&arena);
}
