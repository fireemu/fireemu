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
  X(test_strict_storage2_declared_buckets)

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
