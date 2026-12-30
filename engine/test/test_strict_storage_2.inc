/* Cloud Storage under the strict profile, second part: the configuration's `storage` settings (`storage.buckets`,
   `storage.publicBuckets`, `storage.defaultBucket`, `storage.cors`, `storage.signedUrlKeys`) and what reads them.
   test/test_main.c includes this file after test_strict_storage.inc (whose `ss_` helpers it uses); each suite here is
   listed in FEMU_TEST_SUITES_STRICT_STORAGE_2 and in test/suites/58-strict-storage-2.suite.

   Each test names the reference test it ports (`crates/fireemu/src/config.rs`,
   `crates/fireemu-adapter-http/tests/storage_permissive_gaps.rs`, `storage_cors.rs`,
   `storage_signed_url_signature.rs`). No test prints key material. */

#include "femu_storage_xml_plan.h"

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
  X(test_strict_storage2_cors_json_api)       \
  X(test_strict_storage2_signed_url_accepts)  \
  X(test_strict_storage2_signed_url_mismatch) \
  X(test_strict_storage2_signed_url_scope)    \
  X(test_strict_storage2_signed_url_account)  \
  X(test_strict_storage2_xml_put_refusals)    \
  X(test_strict_storage2_xml_put_shapes)      \
  X(test_strict_storage2_xml_put_stores)      \
  X(test_strict_storage2_xml_read_admission)  \
  X(test_strict_storage2_xml_signed_read)     \
  X(test_strict_storage2_xml_caller_times)    \
  X(test_strict_storage2_signing_keys)        \
  X(test_strict_storage2_xml_signed_delete)   \
  X(test_strict_storage2_xml_put_range_and_type) \
  X(test_strict_storage2_cors_exposed_lists)  \
  X(test_strict_storage2_cors_vary_once)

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

  /* エミュレータでも明示したバケットを先頭に返す。 */
  s2_open(&s, false, SS_ALLOW_ALL);
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
  s.settings->default_buckets = FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP;
  CHECK(strcmp(s2_listed_first(&s, first, sizeof(first)), S2_NEW_BUCKET) == 0);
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

#define S2_MAX_HEADERS 80U

typedef struct {
  uint16_t status;
  const char *ct;
  femu_http_header_t h[S2_MAX_HEADERS];
  size_t n;
  femu_slice_t body;
} s2_answer_t;

static s2_answer_t g_s2;

static bool s2_ieq(femu_slice_t s, const char *lit) {
  size_t n = strlen(lit);
  return s.len == n && strncasecmp((const char *)s.ptr, lit, n) == 0;
}

/* Sends `method target` (`target` holds the query after `?`) with `extra` headers and `body`, the owner's credential
 * unless `extra` names an `Authorization` (one whose value is NULL is left out: an anonymous caller), at `now` (unix
 * seconds). */
static uint16_t s2_send_body(s2_env_t *s, int64_t now, const char *method, const char *target, const s2_hdr_t *extra,
                             size_t extra_count, const char *body, size_t body_len) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.body = femu_slice_from_bytes((const uint8_t *)body, body_len);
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
    if (extra[i].value == NULL) continue;
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr(extra[i].name), femu_slice_from_cstr(extra[i].value)};
  }
  req.header_count = n;
  const char *reason = NULL;
  memset(&g_s2, 0, sizeof(g_s2));
  CHECK(femu_test_storage_serve(&s->e.svc, &req, femu_slice_from_cstr("demo-app"), femu_i128_from_sec_nanos(now, 0U),
                                 &s->e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, S2_MAX_HEADERS, &g_s2.n, &g_s2.body, true));
  CHECK(reason != NULL);
  if (g_s2.status == 402U) CHECK(strcmp(reason, "Payment Required") == 0);
  if (g_s2.status == 409U) CHECK(strcmp(reason, "Conflict") == 0);
  if (g_s2.status == 416U) CHECK(strcmp(reason, "Range Not Satisfiable") == 0);
  if (g_s2.status == 503U) CHECK(strcmp(reason, "Service Unavailable") == 0);
  return g_s2.status;
}

static uint16_t s2_send_at(s2_env_t *s, int64_t now, const char *method, const char *target, const s2_hdr_t *extra,
                           size_t extra_count) {
  return s2_send_body(s, now, method, target, extra, extra_count, "", 0U);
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
  const char *lines[S2_MAX_HEADERS];
  char store[S2_MAX_HEADERS][256];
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
#include "femu_storage_versions.h"
static bool s2_body_has(const char *needle);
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
  const char *bucket = "/storage/v1/b/" SS_BUCKET;
  const char *rules = "{\"cors\":[{\"origin\":[\"http://localhost:3002\"],\"method\":[\"POST\"]},{\"origin\":[\"" S2_ORIGIN "\"],\"method\":[\"GET\"],\"responseHeader\":[\"Content-Type\"],\"maxAgeSeconds\":3600}]}";
  /* A failed serialization must never publish a truncated configuration. */
  femu_st_bucket_conf_t conf;
  CHECK(femu_st_bucket_conf_parse(femu_slice_from_cstr(rules), &s.e.arena, &conf) && conf.cors != NULL);
  bool failed = false, succeeded = false;
  for (size_t cap = 128U; cap <= 4096U; cap *= 2U) {
    femu_arena_t small;
    CHECK(femu_arena_init_bounded(&small, cap, cap));
    femu_slice_t stored;
    if (femu_st_bucket_conf_write(&conf, &small, &stored)) {
      femu_st_bucket_conf_t read;
      CHECK(!small.allocation_failed && femu_st_bucket_conf_parse(stored, &s.e.arena, &read));
      CHECK(read.cors && read.cors->kind == FEMU_JSON_ARRAY && read.cors->u.array_val.count == 2U);
      succeeded = true;
    } else {
      CHECK(small.allocation_failed);
      failed = true;
    }
    femu_arena_destroy(&small);
  }
  CHECK(failed && succeeded);
  const s2_hdr_t requested[] = {pre[0], pre[1], {"Access-Control-Request-Headers", "Content-Type"}};
  s2_set_cors(&s, SS_BUCKET, kS2Rule);
  s2_set_cors(&s, S2_NEW_BUCKET, "[]");
  CHECK(s2_send_body(&s, S2_START, "PUT", bucket, NULL, 0, rules, strlen(rules)) == 501U);
  for (unsigned use_null = 0; use_null < 2; ++use_null) {
    CHECK(s2_send_body(&s, S2_START, "PATCH", bucket, NULL, 0, rules, strlen(rules)) == 200U);
    CHECK(s2_body_has("\"cors\": ["));
    CHECK(s2_send(&s, "GET", bucket, NULL, 0) == 200U && s2_body_has("\"maxAgeSeconds\": 3600"));
    const char *invalid[] = {"{\"cors\":{}}", "{\"cors\":[1]}", "{\"cors\":[{\"maxAgeSeconds\":-1}]}", "{\"cors\":[{\"origin\":1}]}"};
    for (size_t j = 0; j < 4; ++j)
      CHECK(s2_send_body(&s, S2_START, "PATCH", bucket, NULL, 0, invalid[j], strlen(invalid[j])) == 400U);
    const s2_hdr_t first[] = {{"Origin", "http://localhost:3002"}, {"Access-Control-Request-Method", "POST"}};
    CHECK(s2_send(&s, "OPTIONS", paths[0], first, 2) == 200U && s2_header_is("access-control-allow-methods", "POST"));
    CHECK(s2_send(&s, "OPTIONS", paths[0], requested, 3) == 200U);
    CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
    CHECK(s2_header_is("access-control-allow-methods", "GET"));
    CHECK(s2_header_is("access-control-max-age", "3600"));
    CHECK(s2_header_is("access-control-allow-headers", "Content-Type"));
    CHECK(s2_send(&s, "OPTIONS", "/" S2_NEW_BUCKET "/a.txt", pre, 2) == 200U && s2_cors_count() == 0U);
    if (use_null) CHECK(femu_services_checkpoint(&s.e.svc, femu_slice_from_cstr("cors")) == FEMU_STORE_OK);
    CHECK(s2_send(&s, "GET", paths[1], origin, 1) == 200U && s2_header_is("access-control-allow-origin", S2_ORIGIN));
    const char *clear = use_null ? "{\"cors\":null}" : "{\"cors\":[]}";
    CHECK(s2_send_body(&s, S2_START, "PATCH", bucket, NULL, 0, clear, strlen(clear)) == 200U);
    CHECK(s2_body_has("\"cors\": []"));
    CHECK(s2_send(&s, "OPTIONS", paths[0], pre, 2) == 200U && s2_cors_count() == 0U);
  }
  /* The Firebase metadata read keeps the Firebase API's own CORS. */
  CHECK(s2_send(&s, "GET", "/v0/b/" SS_BUCKET "/o/a.txt", origin, 1U) == 200U);
  CHECK(s2_header("access-control-allow-origin") != NULL);
  CHECK(femu_services_restore(&s.e.svc, femu_slice_from_cstr("cors"), NULL) == FEMU_STORE_OK);
  CHECK(s2_send(&s, "OPTIONS", paths[0], pre, 2) == 200U && s2_header_is("access-control-max-age", "3600"));
  CHECK(femu_services_reset_all(&s.e.svc));
  CHECK(s2_send(&s, "OPTIONS", paths[0], pre, 2) == 200U && s2_header_is("access-control-max-age", "600"));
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
      {"GET", "/storage/v1/b/bk/o/a.txt/acl", true, true, "bk", false, true},
      {"GET", "/storage/v1/b/bk/o/a.txt/acl/allUsers", true, true, "bk", false, true},
      {"PUT", "/storage/v1/b/bk/o/a.txt/acl/allUsers", true, true, "bk", false, true},
      {"PATCH", "/storage/v1/b/bk/o/a.txt/acl/allUsers", true, true, "bk", false, true},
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

/* --- Signed URLs (storage_signed_url_signature.rs, storage.rs) ---
 *
 * The keys are generated here and are never real credentials; no test prints them, a signature or a PEM. */

#define S2_HOST "127.0.0.1:9199"
#define S2_EMAIL "signer@demo-app.iam.gserviceaccount.com"
#define S2_DATE "20260829T120000Z"

static femu_rsa2048_key_t g_s2_key, g_s2_other_key;
static bool g_s2_keys_made;

static void s2_make_keys(void) {
  if (g_s2_keys_made) return;
  CHECK(femu_rsa2048_generate(&g_s2_key));
  CHECK(femu_rsa2048_generate(&g_s2_other_key));
  g_s2_keys_made = true;
}

/* A DER element: `tag`, its length and `content` at `out`; the size written. */
static size_t s2_der(uint8_t *out, uint8_t tag, const uint8_t *content, size_t len) {
  size_t at = 0U;
  out[at++] = tag;
  if (len < 0x80U) {
    out[at++] = (uint8_t)len;
  } else {
    out[at++] = 0x82U;
    out[at++] = (uint8_t)(len >> 8U);
    out[at++] = (uint8_t)len;
  }
  memmove(out + at, content, len);
  return at + len;
}

/* `INTEGER n, INTEGER 65537` of `key` at `out`; the size written. */
static size_t s2_der_n_e(const femu_rsa2048_key_t *key, uint8_t *out) {
  uint8_t n[1U + FEMU_RSA2048_BYTES];
  n[0] = 0U;
  femu_rsa2048_public_modulus(key, n + 1);
  static const uint8_t k_e[] = {0x01U, 0x00U, 0x01U};
  size_t at = s2_der(out, 0x02U, n, sizeof(n));
  return at + s2_der(out + at, 0x02U, k_e, sizeof(k_e));
}

static const uint8_t k_s2_rsa_alg[] = {0x30U, 0x0DU, 0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U,
                                        0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U, 0x05U, 0x00U};

/* `-----BEGIN <label>-----` around `der` in Base64, with `newline` between the lines. */
static void s2_pem(femu_slice_t der, const char *label, const char *newline, char *out, size_t cap) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 8192U));
  femu_slice_t b64;
  CHECK(femu_base64_std_encode(der, &arena, &b64) == FEMU_CRYPTO_OK);
  size_t at = (size_t)snprintf(out, cap, "-----BEGIN %s-----%s", label, newline);
  for (size_t i = 0U; i < b64.len; i += 64U) {
    size_t n = b64.len - i < 64U ? b64.len - i : 64U;
    at += (size_t)snprintf(out + at, cap - at, "%.*s%s", (int)n, (const char *)b64.ptr + i, newline);
  }
  (void)snprintf(out + at, cap - at, "-----END %s-----%s", label, newline);
  femu_arena_destroy(&arena);
}

/* `key`'s public half as a PEM `SubjectPublicKeyInfo`. */
static void s2_public_pem(const femu_rsa2048_key_t *key, char *out, size_t cap) {
  uint8_t ne[300], rsa[320], bits[330], body[360], spki[380];
  size_t n = s2_der_n_e(key, ne);
  size_t r = s2_der(rsa, 0x30U, ne, n);
  bits[0] = 0U;
  memcpy(bits + 1, rsa, r);
  size_t b = s2_der(body + sizeof(k_s2_rsa_alg), 0x03U, bits, r + 1U);
  memcpy(body, k_s2_rsa_alg, sizeof(k_s2_rsa_alg));
  size_t total = s2_der(spki, 0x30U, body, sizeof(k_s2_rsa_alg) + b);
  s2_pem(femu_slice_from_bytes(spki, total), "PUBLIC KEY", "\n", out, cap);
}

/* A service-account file naming `email`, whose `private_key` is a PKCS #8 `PRIVATE KEY` carrying `key`'s modulus and
 * exponent (the only fields a verifier reads). */
static void s2_service_account(const femu_rsa2048_key_t *key, const char *email, char *out, size_t cap) {
  uint8_t inner[300], rsa[320], octets[330], body[360], pkcs8[380];
  static const uint8_t k_version[] = {0x02U, 0x01U, 0x00U};
  memcpy(inner, k_version, sizeof(k_version));
  size_t n = sizeof(k_version) + s2_der_n_e(key, inner + sizeof(k_version));
  size_t r = s2_der(rsa, 0x30U, inner, n);
  memcpy(body, k_version, sizeof(k_version));
  memcpy(body + sizeof(k_version), k_s2_rsa_alg, sizeof(k_s2_rsa_alg));
  size_t o = s2_der(octets, 0x04U, rsa, r);
  memcpy(body + sizeof(k_version) + sizeof(k_s2_rsa_alg), octets, o);
  size_t total = s2_der(pkcs8, 0x30U, body, sizeof(k_version) + sizeof(k_s2_rsa_alg) + o);
  char pem[1024];
  s2_pem(femu_slice_from_bytes(pkcs8, total), "PRIVATE KEY", "\\n", pem, sizeof(pem));
  (void)snprintf(out, cap, "{\"client_email\":\"%s\",\"private_key\":\"%s\"}", email, pem);
}

/* `encode`: every byte but the unreserved ones as `%XX`. */
static size_t s2_encode(const char *text, char *out, size_t cap) {
  size_t at = 0U;
  for (const char *p = text; *p != '\0' && at + 4U < cap; p++) {
    unsigned char ch = (unsigned char)*p;
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '~') {
      out[at++] = (char)ch;
    } else {
      at += (size_t)snprintf(out + at, cap - at, "%%%02X", ch);
    }
  }
  out[at] = '\0';
  return at;
}

typedef struct {
  char path[512];
  char query[2048];
  char target[2600];
} s2_url_t;

static void s2_url_target(s2_url_t *u) { (void)snprintf(u->target, sizeof(u->target), "%s?%s", u->path, u->query); }

/* One V4 signed URL as `@google-cloud/storage` builds it (the reference test's `sign`): the canonical request is
 * assembled from the documented layout here, not shared with the server. */
static void s2_sign(s2_url_t *u, const femu_rsa2048_key_t *key, const char *email, const char *method, const char *object,
                    const char *date, const char *expires, const s2_hdr_t *headers, size_t header_count) {
  size_t at = (size_t)snprintf(u->path, sizeof(u->path), "/%s/", SS_BUCKET);
  char segment[256];
  const char *p = object;
  for (;;) {
    const char *slash = strchr(p, '/');
    size_t len = slash != NULL ? (size_t)(slash - p) : strlen(p);
    char raw[256];
    (void)snprintf(raw, sizeof(raw), "%.*s", (int)len, p);
    (void)s2_encode(raw, segment, sizeof(segment));
    at += (size_t)snprintf(u->path + at, sizeof(u->path) - at, "%s%s", segment, slash != NULL ? "/" : "");
    if (slash == NULL) break;
    p = slash + 1;
  }
  char names[256] = "", scope[96], credential[256], enc_cred[384], enc_names[384];
  size_t nat = 0U;
  for (size_t i = 0U; i < header_count; i++) {
    nat += (size_t)snprintf(names + nat, sizeof(names) - nat, "%s%s", i == 0U ? "" : ";", headers[i].name);
  }
  (void)snprintf(scope, sizeof(scope), "%.8s/auto/storage/goog4_request", date);
  (void)snprintf(credential, sizeof(credential), "%s/%s", email, scope);
  (void)s2_encode(credential, enc_cred, sizeof(enc_cred));
  (void)s2_encode(names, enc_names, sizeof(enc_names));
  char query[1024];
  (void)snprintf(query, sizeof(query),
                 "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=%s&X-Goog-Date=%s&X-Goog-Expires=%s"
                 "&X-Goog-SignedHeaders=%s",
                 enc_cred, date, expires, enc_names);
  char canonical[2048];
  const char *payload = "UNSIGNED-PAYLOAD";
  size_t cat = (size_t)snprintf(canonical, sizeof(canonical), "%s\n%s\n%s\n", method, u->path, query);
  for (size_t i = 0U; i < header_count; i++) {
    if (!strcmp(headers[i].name, "x-goog-content-sha256")) payload = headers[i].value;
    cat += (size_t)snprintf(canonical + cat, sizeof(canonical) - cat, "%s:%s\n", headers[i].name, headers[i].value);
  }
  (void)snprintf(canonical + cat, sizeof(canonical) - cat, "\n%s\n%s", names, payload);
  uint8_t digest[FEMU_SHA256_DIGEST_BYTES];
  femu_sha256(femu_slice_from_cstr(canonical), digest);
  char to_sign[512];
  size_t tat = (size_t)snprintf(to_sign, sizeof(to_sign), "GOOG4-RSA-SHA256\n%s\n%s\n", date, scope);
  for (size_t i = 0U; i < sizeof(digest); i++) tat += (size_t)snprintf(to_sign + tat, sizeof(to_sign) - tat, "%02x", digest[i]);
  uint8_t sig[FEMU_RSA2048_BYTES];
  CHECK(femu_rsa2048_sign_pkcs1_sha256(key, femu_slice_from_cstr(to_sign), sig));
  size_t qat = (size_t)snprintf(u->query, sizeof(u->query), "%s&X-Goog-Signature=", query);
  for (size_t i = 0U; i < sizeof(sig); i++) qat += (size_t)snprintf(u->query + qat, sizeof(u->query) - qat, "%02x", sig[i]);
  s2_url_target(u);
}

static const s2_hdr_t k_s2_signed[] = {
    {"content-type", "image/png"}, {"host", S2_HOST}, {"x-goog-content-length-range", "0,10"}};
/* What the uploads send (no credential: a signed URL is its own). */
static const s2_hdr_t k_s2_sent[] = {
    {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "0,10"}};
static const s2_hdr_t k_s2_anonymous[] = {{"authorization", NULL}};

static void s2_signed_put(s2_url_t *u, const char *object) {
  s2_sign(u, &g_s2_key, S2_EMAIL, "PUT", object, S2_DATE, "3600", k_s2_signed, 3U);
}

/* A strict port with `pems` registered (none: no `storage.signedUrlKeys`). */
static void s2_open_keys(s2_env_t *s, const char *const *files, size_t count) {
  s2_open(s, false, SS_ALLOW_ALL);
  for (size_t i = 0U; i < count; i++) {
    char err[256];
    CHECK(femu_storage_settings_add_key(s->settings, femu_slice_from_cstr(files[i]), err, sizeof(err)));
  }
}

static void s2_open_with_key(s2_env_t *s) {
  static char pem[1024];
  s2_public_pem(&g_s2_key, pem, sizeof(pem));
  const char *files[] = {pem};
  s2_open_keys(s, files, 1U);
}

static uint16_t s2_put(s2_env_t *s, const char *target, const s2_hdr_t *headers, size_t count, const char *body) {
  return s2_send_body(s, S2_START, "PUT", target, headers, count, body, strlen(body));
}

/* Whether `object` (as its URL spells it) is stored in the default bucket, read by its owner. */
static bool s2_exists(s2_env_t *s, const char *encoded_object) {
  s2_answer_t saved = g_s2;
  char target[512];
  CHECK((size_t)snprintf(target, sizeof(target), "/%s/%s", SS_BUCKET, encoded_object) < sizeof(target));
  uint16_t status = s2_send(s, "GET", target, NULL, 0U);
  g_s2 = saved;
  return status == 200U;
}

static bool s2_body_has(const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0U; i + n <= g_s2.body.len; i++) {
    if (memcmp(g_s2.body.ptr + i, needle, n) == 0) return true;
  }
  return false;
}

static bool s2_body_is(const char *want) {
  return g_s2.body.len == strlen(want) && memcmp(g_s2.body.ptr, want, g_s2.body.len) == 0;
}

static const char *s2_copy_project(const void *ctx, femu_slice_t bucket) {
  (void)ctx;
  return femu_slice_eq(bucket, femu_slice_from_cstr("other-bucket")) ? "other" : "demo-app";
}

/* Ports `a_correctly_signed_upload_is_stored`, `a_host_signed_without_its_port_is_accepted_as_the_admin_sdk_signs_it`
 * and `an_object_name_with_reserved_characters_verifies` (storage_signed_url_signature.rs:229-266). */
static FEMU_TEST_NOINLINE void test_strict_storage2_signed_url_accepts(void) {
  s2_make_keys();
  s2_env_t s;
  s2_url_t u;
  s2_open_with_key(&s);
  const s2_hdr_t hashes[] = {{"content-md5", "XUFAKrxLKna5cZ2REBfFkg=="}, {"x-goog-hash", "crc32c=mnG7TA=="},
                             {"x-goog-hash", "md5=XUFAKrxLKna5cZ2REBfFkg=="}};
  for (unsigned i = 0; i < 3; i++) {
    const s2_hdr_t host = {"host", S2_HOST};
    const s2_hdr_t signed_headers[] = {i == 0 ? hashes[i] : host, i == 0 ? host : hashes[i]};
    const s2_hdr_t sent[] = {{"authorization", NULL}, hashes[i]};
    const char *name = i == 0 ? "md5" : i == 1 ? "crc" : "goog-md5";
    s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", name, S2_DATE, "3600", signed_headers, 2U);
    CHECK(s2_put(&s, u.target, sent, 2U, "world") == 400U);
    CHECK(s2_body_has("<Code>BadDigest</Code>") && !s2_exists(&s, name));
    CHECK(s2_put(&s, u.target, sent, 2U, "hello") == 200U);
  }
  const s2_hdr_t host_only[] = {{"host", S2_HOST}};
  const s2_hdr_t signed_copy[] = {host_only[0], {"x-goog-copy-source", "/" SS_BUCKET "/md5"}};
  const s2_hdr_t sent_copy[] = {k_s2_anonymous[0], signed_copy[1]};
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "copied", S2_DATE, "3600", host_only, 1U);
  CHECK(s2_put(&s, u.target, sent_copy, 2U, "") == 400U && s2_body_has("MalformedSecurityHeader"));
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "copied", S2_DATE, "3600", signed_copy, 2U);
  CHECK(s2_put(&s, u.target, sent_copy, 2U, "") == 200U && s2_body_has("CopyObjectResult"));
  s.e.svc.storage_bucket_project = s2_copy_project;
  const s2_hdr_t cross[] = {host_only[0], {"x-goog-copy-source", "/other-bucket/missing"}};
  const s2_hdr_t sent_cross[] = {k_s2_anonymous[0], cross[1]};
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "copied", S2_DATE, "3600", cross, 2U);
  CHECK(s2_put(&s, u.target, sent_cross, 2U, "") == 403U && s2_body_has("AccessDenied"));
  CHECK(s2_send(&s, "GET", "/" SS_BUCKET "/copied", NULL, 0U) == 200U && s2_body_is("hello"));
  s.e.svc.storage_bucket_project = NULL;
  const s2_hdr_t split[] = {{"authorization", NULL}, hashes[1], {"x-goog-hash", "md5=AAAAAAAAAAAAAAAAAAAAAA=="}};
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "split", S2_DATE, "3600", host_only, 1U);
  CHECK(s2_put(&s, u.target, split, 3U, "hello") == 400U);
  CHECK(s2_body_has("<Code>BadDigest</Code>") && !s2_exists(&s, "split"));
  const s2_hdr_t malformed[] = {{"host", S2_HOST}, {"x-goog-hash", "crc32c=bad"}};
  const s2_hdr_t bad_sent[] = {{"authorization", NULL}, malformed[1]};
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "bad-crc", S2_DATE, "3600", malformed, 2U);
  CHECK(s2_put(&s, u.target, bad_sent, 2U, "hello") == 400U);
  CHECK(s2_body_has("<Code>BadDigest</Code>") && !s2_exists(&s, "bad-crc"));
  const s2_hdr_t head_host[] = {{"host", S2_HOST}};
  s2_sign(&u, &g_s2_key, S2_EMAIL, "HEAD", "md5", S2_DATE, "3600", head_host, 1U);
  CHECK(s2_send(&s, "HEAD", u.target, k_s2_anonymous, 1U) == 200U);
  CHECK(s2_send(&s, "GET", u.target, k_s2_anonymous, 1U) == 403U);
  s2_signed_put(&u, "up/a.png");
  CHECK(s2_put(&s, u.target, k_s2_sent, 3U, "png!") == 200U);
  CHECK(s2_exists(&s, "up/a.png"));
  static const s2_hdr_t k_port_less[] = {
      {"content-type", "image/png"}, {"host", "127.0.0.1"}, {"x-goog-content-length-range", "0,10"}};
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "up/sdk.png", S2_DATE, "3600", k_port_less, 3U);
  CHECK(s2_put(&s, u.target, k_s2_sent, 3U, "png!") == 200U);
  static const s2_hdr_t k_other_host[] = {
      {"content-type", "image/png"}, {"host", "localhost"}, {"x-goog-content-length-range", "0,10"}};
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "up/other.png", S2_DATE, "3600", k_other_host, 3U);
  CHECK(s2_put(&s, u.target, k_s2_sent, 3U, "png!") == 403U);
  CHECK(!s2_exists(&s, "up/other.png"));
  s2_signed_put(&u, "signed put/a # image (1).png");
  CHECK(s2_put(&s, u.target, k_s2_sent, 3U, "png!") == 200U);
  CHECK(s2_exists(&s, "signed%20put%2Fa%20%23%20image%20%281%29.png"));
  const char *hash = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
  char canonical[67];
  (void)snprintf(canonical, sizeof(canonical), "x\n%s", hash);
  for (size_t i = 2U; i < sizeof(canonical) - 1U; i++) {
    canonical[i] ^= 1;
    CHECK(!femu_storage_v4_body_matches(femu_slice_from_cstr(canonical), femu_slice_from_cstr("hello")));
    canonical[i] ^= 1;
  }
  const s2_hdr_t signed_hash[] = {{"host", S2_HOST}, {"x-goog-content-sha256", hash}};
  const s2_hdr_t sent_hash[] = {{"authorization", NULL}, {"x-goog-content-sha256", hash}};
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "up/hash", S2_DATE, "3600", signed_hash, 2U);
  CHECK(s2_put(&s, u.target, sent_hash, 2U, "other") == 403U);
  CHECK(s2_body_has("<Code>SignatureDoesNotMatch</Code><Message>Access denied.</Message>"));
  CHECK(!s2_exists(&s, "up/hash"));
  CHECK(s2_put(&s, u.target, sent_hash, 2U, "hello") == 200U);
  CHECK(s2_put(&s, u.target, sent_hash, 2U, "other") == 403U);
  CHECK(s2_send(&s, "GET", "/" SS_BUCKET "/up/hash", NULL, 0U) == 200U);
  CHECK(s2_body_is("hello"));
  s2_close(&s);
}

/* Ports `each_recorded_cause_of_a_mismatch_is_a_403_signature_does_not_match`,
 * `the_mismatch_body_shows_the_canonical_request_the_server_calculated`, `a_signature_made_with_another_key_is_refused`
 * and `malformed_query_cannot_hide_an_encoded_signature` (storage_signed_url_signature.rs:268-475). */
static FEMU_TEST_NOINLINE void test_strict_storage2_signed_url_mismatch(void) {
  s2_make_keys();
  s2_url_t url, changed;
  s2_signed_put(&url, "up/a.png");
  static const s2_hdr_t k_text[] = {
      {"authorization", NULL}, {"content-type", "text/plain"}, {"x-goog-content-length-range", "0,10"}};
  static const s2_hdr_t k_narrow[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "0,3"}};
  for (int c = 0; c < 5; c++) {
    s2_env_t s;
    s2_open_with_key(&s);
    changed = url;
    const char *method = "PUT";
    const s2_hdr_t *headers = k_s2_sent;
    if (c == 0) {
      size_t len = strlen(changed.query);
      changed.query[len - 1U] = changed.query[len - 1U] == '0' ? '1' : '0';
    } else if (c == 1) {
      headers = k_text;
    } else if (c == 2) {
      headers = k_narrow;
    } else if (c == 3) {
      (void)snprintf(changed.path, sizeof(changed.path), "/%s/up/other.png", SS_BUCKET);
    } else {
      method = "GET";
    }
    s2_url_target(&changed);
    uint16_t status = s2_send_body(&s, S2_START, method, changed.target, headers, 3U, "png!", c == 4 ? 0U : 4U);
    if (status != 403U) fprintf(stderr, "mismatch case %d: %u\n", c, (unsigned)status);
    CHECK(status == 403U);
    static const char k_head[] =
        "<?xml version='1.0' encoding='UTF-8'?><Error><Code>SignatureDoesNotMatch</Code><Message>Access denied."
        "</Message><Details>The request signature we calculated does not match the signature you provided. Check your "
        "Google secret key and signing method.</Details><StringToSign>GOOG4-RSA-SHA256\n20260829T120000Z\n"
        "20260829/auto/storage/goog4_request\n";
    static const char k_tail[] = "\nUNSIGNED-PAYLOAD</CanonicalRequest></Error>";
    CHECK(g_s2.body.len > sizeof(k_head) && memcmp(g_s2.body.ptr, k_head, sizeof(k_head) - 1U) == 0);
    CHECK(memcmp(g_s2.body.ptr + g_s2.body.len - (sizeof(k_tail) - 1U), k_tail, sizeof(k_tail) - 1U) == 0);
    CHECK(s2_body_has("</StringToSign><CanonicalRequest>"));
    CHECK(s2_body_has("X-Goog-SignedHeaders=content-type%3Bhost%3Bx-goog-content-length-range\n"));
    CHECK(g_s2.ct != NULL && strcmp(g_s2.ct, "application/xml; charset=UTF-8") == 0);
    CHECK(!s2_exists(&s, "up/a.png") && !s2_exists(&s, "up/other.png"));
    s2_close(&s);
  }
  /* The canonical request the server calculated, as production shows it. */
  s2_env_t s;
  s2_open_with_key(&s);
  CHECK(s2_put(&s, url.target, k_text, 3U, "x") == 403U);
  CHECK(s2_body_has(
      "<CanonicalRequest>PUT\n/demo-app.appspot.com/up/a.png\nX-Goog-Algorithm=GOOG4-RSA-SHA256&amp;X-Goog-Credential="
      "signer%40demo-app.iam.gserviceaccount.com%2F20260829%2Fauto%2Fstorage%2Fgoog4_request&amp;X-Goog-Date="
      "20260829T120000Z&amp;X-Goog-Expires=3600&amp;X-Goog-SignedHeaders=content-type%3Bhost%3Bx-goog-content-length-"
      "range\ncontent-type:text/plain\nhost:127.0.0.1:9199\nx-goog-content-length-range:0,10\n\ncontent-type;host;"
      "x-goog-content-length-range\nUNSIGNED-PAYLOAD</CanonicalRequest>"));
  /* Signed with another key. */
  s2_sign(&changed, &g_s2_other_key, S2_EMAIL, "PUT", "up/a.png", S2_DATE, "3600", k_s2_signed, 3U);
  CHECK(s2_put(&s, changed.target, k_s2_sent, 3U, "png!") == 403U);
  /* A percent-encoded signature parameter and an undecodable one cannot hide the signature. */
  changed = url;
  char *sig = strstr(changed.query, "&X-Goog-Signature=");
  CHECK(sig != NULL);
  (void)snprintf(sig, sizeof(changed.query) - (size_t)(sig - changed.query), "&X-Goog-%%53ignature=00&junk=%%ZZ");
  s2_url_target(&changed);
  CHECK(s2_put(&s, changed.target, k_s2_sent, 3U, "png!") == 403U);
  CHECK(s2_body_has("SignatureDoesNotMatch"));
  CHECK(!s2_exists(&s, "up/a.png"));
  s2_close(&s);
}

/* Ports `without_a_registered_key_every_signature_is_accepted_as_before`, `the_emulator_profile_ignores_the_keys`
 * (storage_signed_url_signature.rs:363-406; the C emulator profile answers the XML PUT 501 as the official emulator
 * does, so its half reads the object back with a tampered signed GET) and `a_signed_read_is_verified_too` (408). */
static FEMU_TEST_NOINLINE void test_strict_storage2_signed_url_scope(void) {
  s2_make_keys();
  s2_url_t url;
  s2_signed_put(&url, "up/a.png");
  size_t len = strlen(url.query);
  url.query[len - 1U] = url.query[len - 1U] == '0' ? '1' : '0';
  s2_url_target(&url);
  for (int keys = 0; keys < 2; keys++) {
    s2_env_t s;
    s2_open_keys(&s, NULL, 0U);
    if (keys == 1) s2_list(&s, FEMU_STORAGE_LIST_KEY_PATHS, "unread.pem");
    CHECK(s2_put(&s, url.target, k_s2_sent, 3U, "png!") == 200U);
    s2_close(&s);
  }
  s2_env_t s;
  s2_open_with_key(&s);
  ss_seed(&s.e, SS_BUCKET, "r.txt");
  static const s2_hdr_t k_host_only[] = {{"host", S2_HOST}};
  s2_url_t read;
  s2_sign(&read, &g_s2_key, S2_EMAIL, "GET", "r.txt", S2_DATE, "3600", k_host_only, 1U);
  CHECK(s2_send(&s, "GET", read.target, k_s2_anonymous, 1U) == 200U);
  s2_url_t other = read;
  (void)snprintf(other.path, sizeof(other.path), "/%s/r2.txt", SS_BUCKET);
  s2_url_target(&other);
  CHECK(s2_send(&s, "GET", other.target, k_s2_anonymous, 1U) == 403U);
  CHECK(s2_body_has("<Code>SignatureDoesNotMatch</Code>"));
  /* Another bucket under the same signature. */
  (void)snprintf(other.path, sizeof(other.path), "/other-bucket/r.txt");
  s2_url_target(&other);
  CHECK(s2_send(&s, "GET", other.target, k_s2_anonymous, 1U) == 403U);
  CHECK(s2_body_has("<Code>SignatureDoesNotMatch</Code>"));
  /* The emulator profile reads the object whatever the signature is worth. */
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
  size_t rl = strlen(read.query);
  read.query[rl - 1U] = read.query[rl - 1U] == '0' ? '1' : '0';
  s2_url_target(&read);
  CHECK(s2_send(&s, "GET", read.target, k_s2_anonymous, 1U) == 200U);
  s2_close(&s);
}

/* Ports `a_service_account_file_ties_its_key_to_its_client_email` (storage_signed_url_signature.rs:446) and
 * `expiry_and_missing_signed_headers_keep_their_own_answers`, `an_unsigned_or_signature_less_request_is_judged_as_before`
 * (488-534). */
static FEMU_TEST_NOINLINE void test_strict_storage2_signed_url_account(void) {
  s2_make_keys();
  static char account[2048];
  s2_service_account(&g_s2_key, S2_EMAIL, account, sizeof(account));
  const char *files[] = {account};
  s2_env_t s;
  s2_open_keys(&s, files, 1U);
  s2_url_t u;
  s2_signed_put(&u, "up/a.png");
  CHECK(s2_put(&s, u.target, k_s2_sent, 3U, "png!") == 200U);
  s2_sign(&u, &g_s2_key, "other@demo-app.iam.gserviceaccount.com", "PUT", "up/b.png", S2_DATE, "3600", k_s2_signed,
          3U);
  CHECK(s2_put(&s, u.target, k_s2_sent, 3U, "png!") == 403U);
  CHECK(!s2_exists(&s, "up/b.png"));
  s2_close(&s);

  s2_open_with_key(&s);
  s2_sign(&u, &g_s2_key, S2_EMAIL, "PUT", "up/a.png", "20260829T100000Z", "60", k_s2_signed, 3U);
  (void)strncat(u.target, "0", sizeof(u.target) - strlen(u.target) - 1U);
  CHECK(s2_put(&s, u.target, k_s2_sent, 3U, "png!") == 400U);
  CHECK(s2_body_has("<Code>ExpiredToken</Code>"));
  static const s2_hdr_t k_range_only[] = {{"authorization", NULL}, {"x-goog-content-length-range", "0,10"}};
  s2_signed_put(&u, "up/a.png");
  CHECK(s2_put(&s, u.target, k_range_only, 2U, "png!") == 400U);
  CHECK(s2_body_has("<Code>MalformedSecurityHeader</Code>"));
  CHECK(s2_put(&s,
               "/" SS_BUCKET "/up/a.png?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=signer%40demo-app.iam."
               "gserviceaccount.com%2F20260829%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20260829T120000Z&"
               "X-Goog-Expires=3600&X-Goog-SignedHeaders=host",
               k_s2_sent, 3U, "png!") == 400U);
  CHECK(s2_body_has("MissingSecurityHeader"));
  CHECK(!s2_exists(&s, "up/a.png"));
  s2_close(&s);
}

/* --- The signed XML upload (storage.rs) --- */

/* The reference's `v4_url` (storage.rs:11640): a V4 URL with every signing parameter and, unless `signature` is false,
 * a signature the port has no key to check. */
static void s2_v4_url(char *out, size_t cap, const char *name, const char *date, unsigned expires, const char *signed_names,
                      bool signature) {
  (void)snprintf(out, cap,
                 "/%s/%s?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=signer%%40demo-app.iam.gserviceaccount.com"
                 "%%2F%.8s%%2Fauto%%2Fstorage%%2Fgoog4_request&X-Goog-Date=%s&X-Goog-Expires=%u"
                 "&X-Goog-SignedHeaders=%s%s",
                 SS_BUCKET, name, date, date, expires, signed_names, signature ? "&X-Goog-Signature=0123abcd0123abcd" : "");
}

#define S2_SIGNED_ALL "content-type%3Bhost%3Bx-goog-content-length-range"
#define S2_SIGNED_NO_RANGE "content-type%3Bhost"
#define S2_XML_HEAD "<?xml version='1.0' encoding='UTF-8'?><Error><Code>"

static bool s2_owner_status_is(s2_env_t *s, const char *path, uint16_t want) {
  s2_answer_t saved = g_s2;
  uint16_t got = s2_send(s, "GET", path, NULL, 0U);
  g_s2 = saved;
  return got == want;
}

/* Ports `signed_xml_put_refusals_have_the_production_body_in_both_profiles` (storage.rs:11675; the C emulator profile
 * keeps the official emulator's 501, so only strict answers in production's shape). */
static FEMU_TEST_NOINLINE void test_strict_storage2_xml_put_refusals(void) {
  s2_env_t s;
  s2_open(&s, false, SS_ALLOW_ALL);
  s.e.svc.profile.caller_times_clock = true;
  static const s2_hdr_t k_no_type[] = {{"authorization", NULL}, {"x-goog-content-length-range", "0,10485760"}};
  static const s2_hdr_t k_no_range[] = {{"authorization", NULL}, {"content-type", "image/png"}};
  static const s2_hdr_t k_narrow[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "5,8"}};
  static const s2_hdr_t k_wide[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "0,10485760"}};
  static const struct {
    const char *name, *date;
    unsigned expires;
    const s2_hdr_t *headers;
    size_t header_count;
    const char *body, *want;
  } k_cases[] = {
      {"a.png", "20260829T120000Z", 300U, k_no_type, 2U, "\x89PNG",
       S2_XML_HEAD "MalformedSecurityHeader</Code><Message>Invalid argument.</Message><Details>Your request has a "
                   "malformed header. Header was included in signedheaders, but not in the request.</Details>"
                   "<ParameterName>content-type</ParameterName></Error>"},
      {"b.png", "20260829T120000Z", 300U, k_no_range, 2U, "\x89PNG",
       S2_XML_HEAD "MalformedSecurityHeader</Code><Message>Invalid argument.</Message><Details>Your request has a "
                   "malformed header. Header was included in signedheaders, but not in the request.</Details>"
                   "<ParameterName>x-goog-content-length-range</ParameterName></Error>"},
      {"c.png", "20260829T120000Z", 300U, k_narrow, 3U, "AAAAAAAAA",
       S2_XML_HEAD "EntityTooLarge</Code><Message>Your proposed upload is larger than the maximum object size "
                   "specified in your Policy Document.</Message><Details>Content-length exceeds upper bound on "
                   "range</Details></Error>"},
      {"d.png", "20260829T120000Z", 300U, k_narrow, 3U, "AAAA",
       S2_XML_HEAD "EntityTooSmall</Code><Message>Your proposed upload is smaller than the minimum object size "
                   "specified in your Policy Document.</Message><Details>Content-length smaller than lower bound on "
                   "range</Details></Error>"},
      {"e.png", "20260829T110000Z", 1U, k_wide, 3U, "\x89PNG",
       S2_XML_HEAD "ExpiredToken</Code><Message>Invalid argument.</Message><Details>The provided token has expired. "
                   "Request signature expired at: 2026-08-29T11:00:01+00:00</Details></Error>"},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    char target[512];
    s2_v4_url(target, sizeof(target), k_cases[i].name, k_cases[i].date, k_cases[i].expires, S2_SIGNED_ALL, true);
    CHECK(s2_put(&s, target, k_cases[i].headers, k_cases[i].header_count, k_cases[i].body) == 400U);
    if (!s2_body_is(k_cases[i].want)) fprintf(stderr, "xml put %s: %.*s\n", k_cases[i].name, (int)g_s2.body.len, g_s2.body.ptr);
    CHECK(s2_body_is(k_cases[i].want));
    CHECK(g_s2.ct != NULL && strcmp(g_s2.ct, "application/xml; charset=UTF-8") == 0);
    char path[128];
    (void)snprintf(path, sizeof(path), "/%s/%s", SS_BUCKET, k_cases[i].name);
    CHECK(s2_owner_status_is(&s, path, 404U));
  }
  /* The emulator profile serves the XML upload too (reference `fallthrough`, `xml_style_put`): no signature check. */
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
  char target[512];
  s2_v4_url(target, sizeof(target), "f.png", "20260829T120000Z", 300U, S2_SIGNED_ALL, true);
  CHECK(s2_put(&s, target, k_wide, 3U, "\x89PNG") == 200U);
  s2_close(&s);
}

/* Ports `signed_xml_put_unsigned_range_and_missing_signature_follow_the_profile` (storage.rs:11781, strict half),
 * `signed_xml_put_refuses_only_the_recorded_unsigned_and_missing_shapes` (11842) and
 * `signed_xml_put_does_not_verify_the_signature_a_documented_divergence` (11868: with no key registered). */
static FEMU_TEST_NOINLINE void test_strict_storage2_xml_put_shapes(void) {
  s2_env_t s;
  s2_open(&s, false, SS_ALLOW_ALL);
  static const s2_hdr_t k_range[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "0,10"}};
  static const s2_hdr_t k_all[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "0,10485760"}};
  char target[512];
  s2_v4_url(target, sizeof(target), "u.png", "20260829T120000Z", 300U, S2_SIGNED_NO_RANGE, true);
  CHECK(s2_put(&s, target, k_range, 3U, "\x89PNG") == 400U);
  CHECK(s2_body_is(S2_XML_HEAD "MalformedSecurityHeader</Code><Message>Invalid argument.</Message><Details>Your "
                               "request has a malformed header. Header must be signed.</Details><ParameterName>"
                               "x-goog-content-length-range</ParameterName></Error>"));
  s2_v4_url(target, sizeof(target), "n.png", "20260829T120000Z", 300U, S2_SIGNED_ALL, false);
  CHECK(s2_put(&s, target, k_all, 3U, "\x89PNG") == 400U);
  CHECK(s2_body_is(S2_XML_HEAD "MissingSecurityHeader</Code><Message>Invalid argument.</Message><Details>Your "
                               "request was missing a required header. Missing headers: x-goog-signature</Details>"
                               "</Error>"));
  CHECK(s2_owner_status_is(&s, "/" SS_BUCKET "/u.png", 404U));
  CHECK(s2_owner_status_is(&s, "/" SS_BUCKET "/n.png", 404U));
  /* No X-Goog-SignedHeaders at all: nothing says the range header must be signed. */
  CHECK(s2_put(&s, "/" SS_BUCKET "/p.png?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600",
               k_range, 3U, "\x89PNG") == 200U);
  /* A V4 URL missing the credential as well as the signature is not the recorded shape. */
  CHECK(s2_put(&s,
               "/" SS_BUCKET "/q.png?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=20260829T120000Z&X-Goog-Expires=300"
               "&X-Goog-SignedHeaders=" S2_SIGNED_ALL,
               k_range, 3U, "\x89PNG") == 403U);
  CHECK(s2_body_is(S2_XML_HEAD "AccessDenied</Code><Message>Access denied.</Message></Error>"));
  /* Another x-goog-* header sent unsigned is not refused. */
  static const s2_hdr_t k_meta[] = {{"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-meta-a", "b"}};
  s2_v4_url(target, sizeof(target), "r.png", "20260829T120000Z", 300U, S2_SIGNED_NO_RANGE, true);
  CHECK(s2_put(&s, target, k_meta, 3U, "\x89PNG") == 200U);
  /* With no key registered the signature and the signed values are not checked. */
  static const s2_hdr_t k_different[] = {
      {"authorization", NULL}, {"content-type", "text/plain"}, {"x-goog-content-length-range", "0,10"}};
  s2_v4_url(target, sizeof(target), "v.png", "20260829T120000Z", 300U, S2_SIGNED_ALL, true);
  CHECK(s2_put(&s, target, k_different, 3U, "\x89PNG") == 200U);
  char *sig = strstr(target, "0123abcd0123abcd");
  CHECK(sig != NULL);
  sig[15] = 'e';
  CHECK(s2_put(&s, target, k_range, 3U, "\x89PNG") == 200U);
  /* w3a_04_xml_bearer_put and w3a_01_xml_copy. The harness supplies Bearer owner by default. */
  const uint8_t slash[] = {'/'};
  CHECK(femu_storage_xml_start(slash, 0U) == 0U);
  CHECK(femu_storage_xml_start(slash, 1U) == 1U);
  CHECK(!femu_storage_xml_source(0U, 1U, 1U, 2U));
  const s2_hdr_t bad_class[] = {{"x-goog-storage-class", "INVALID"}};
  CHECK(s2_send(&s, "POST", "/" SS_BUCKET "/bad?uploads", bad_class, 1U) == 400U);
  const s2_hdr_t bad_language[] = {{"content-language", "en\x01"}};
  CHECK(s2_put(&s, "/" SS_BUCKET "/bad", bad_language, 1U, "") == 400U);
  const char *src = "/" SS_BUCKET "/a%20b/c";
  const char *dst = "/" SS_BUCKET "/copy";
  const s2_hdr_t create[] = {{"x-goog-if-generation-match", "0"}, {"X-Goog-Meta-Origin", "arrow"}};
  CHECK(s2_put(&s, src, k_s2_anonymous, 1U, "abc") == 403U);
  const s2_hdr_t foreign[] = {{"origin", "https://example.org"}};
  CHECK(s2_put(&s, src, foreign, 1U, "abc") == 403U);
  const s2_hdr_t blank[] = {{"authorization", "Bearer  "}};
  CHECK(s2_put(&s, src, blank, 1U, "abc") == 403U);
  const s2_hdr_t bogus[] = {{"authorization", "Bearer bogus"}};
  CHECK(s2_put(&s, src, bogus, 1U, "abc") == 401U);
  CHECK(s2_send(&s, "POST", "/" SS_BUCKET "/bad?uploads", bogus, 1U) == 401U);
  CHECK(s2_put(&s, src, create, 2U, "abc") == 200U);
  CHECK(s2_put(&s, src, create, 2U, "bad") == 412U && s2_body_has("PreconditionFailed"));
  const s2_hdr_t invalid_token[] = {{"authorization", "Bearer invalid-token"},
                                    {"x-goog-copy-source", "/" SS_BUCKET "/a%20b/c"}};
  for (size_t n = 1U; n <= 2U; n++) {
    uint16_t status = s2_put(&s, dst, invalid_token, n, "");
    CHECK(status == 401U || status == 403U);
  }
  femu_http1_req_t signup = {0};
  signup.method = femu_slice_from_cstr("POST");
  signup.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:signUp");
  signup.query_raw = femu_slice_from_cstr("key=fake-api-key");
  signup.body = femu_slice_from_cstr("{}");
  sp_world_t *w = &s.e.w;
  s.e.svc.project_id = femu_slice_from_cstr(w->project);
  const char *reason = NULL;
  CHECK(femu_services_dispatch_http1(&s.e.svc, &signup, femu_slice_from_cstr(w->project),
                                     femu_i128_from_sec_nanos(S2_START, 0U), &s.e.arena, &w->status, &reason,
                                     &w->ct, w->xh, &w->xhc, &w->body) && w->status == 200U);
  char bearer[4096] = "Bearer ";
  CHECK(*ss_field(w, "idToken", bearer + 7, sizeof(bearer) - 7U));
  const s2_hdr_t user_copy[] = {{"authorization", bearer}, {"x-goog-copy-source", src}};
  femu_cel_auth_t user = {0};
  bool admin = false;
  CHECK(femu_auth_extract_bearer(&s.e.svc, femu_slice_from_cstr(bearer), femu_i128_from_sec_nanos(S2_START, 0U),
                                 &s.e.arena, &user, &admin) && user.present && !admin);
  CHECK(s2_put(&s, dst, user_copy, 1U, "") == 401U);
  CHECK(s2_put(&s, dst, user_copy, 2U, "") == 403U && s2_body_has("<Code>AccessDenied</Code>"));
  CHECK(s2_owner_status_is(&s, dst, 404U));
  const s2_hdr_t copy[] = {{"x-goog-copy-source", SS_BUCKET "/a%20b%2Fc"}, {"x-goog-if-generation-match", "0"}};
  CHECK(s2_put(&s, "/" SS_BUCKET "/copy?uploadId=missing&partNumber=1", copy, 1U, "") == 501U &&
        s2_body_has("<Code>NotImplemented</Code>"));
  uint64_t old_limit = s.e.svc.profile.storage_max_object_bytes;
  s.e.svc.profile.storage_max_object_bytes = 2U;
  CHECK(s2_put(&s, dst, copy, 1U, "") == 413U);
  s.e.svc.profile.storage_max_object_bytes = 3U;
  CHECK(s2_put(&s, dst, copy, 2U, "") == 200U && s2_body_has("<CopyObjectResult>"));
  s.e.svc.profile.storage_max_object_bytes = old_limit;
  CHECK(s2_body_has("<LastModified>") && s2_body_has("<ETag>"));
  CHECK(s2_put(&s, dst, copy, 2U, "") == 412U);
  CHECK(s2_put(&s, src, copy, 1U, "") == 200U);
  const s2_hdr_t absent[] = {{"x-goog-copy-source", "/" SS_BUCKET "/absent"}};
  CHECK(s2_put(&s, dst, absent, 1U, "") == 404U && s2_body_has("NoSuchKey"));
  CHECK(s2_send(&s, "GET", src, NULL, 0U) == 200U && s2_body_is("abc"));
  CHECK(s2_send(&s, "GET", dst, NULL, 0U) == 200U && s2_body_is("abc"));
  CHECK(s2_header_is("cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  CHECK(s2_header_is("x-goog-meta-origin", "arrow") && s2_header_is("x-goog-stored-content-length", "3"));
  CHECK(s2_header_is("x-goog-metageneration", "1") && s2_header("last-modified") != NULL);
  const s2_hdr_t range[] = {{"range", "bytes=3-4"}};
  CHECK(s2_send(&s, "GET", dst, range, 1U) == 416U && s2_body_has("<Code>InvalidRange</Code>"));
  CHECK(s2_header_is("content-range", "bytes */3"));
  const s2_hdr_t cached[] = {{"if-none-match", "\"900150983cd24fb0d6963f7d28e17f72\""}};
  CHECK(s2_send(&s, "GET", dst, cached, 1U) == 304U && g_s2.body.len == 0U);
  CHECK(s2_header_is("cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  const s2_hdr_t stale[] = {{"if-match", "\"stale\""}};
  CHECK(s2_send(&s, "GET", dst, stale, 1U) == 412U && s2_body_has("PreconditionFailed"));
  const s2_hdr_t weak[] = {{"if-none-match", "\"stale\", W/\"900150983cd24fb0d6963f7d28e17f72\""}};
  CHECK(s2_send(&s, "HEAD", dst, weak, 1U) == 304U);
  const s2_hdr_t strong[] = {{"if-match", "W/\"900150983cd24fb0d6963f7d28e17f72\""}};
  CHECK(s2_send(&s, "HEAD", dst, strong, 1U) == 412U);
  const s2_hdr_t star[] = {{"if-match", "*"}, {"if-none-match", "\"other\""}};
  CHECK(s2_send(&s, "GET", dst, star, 2U) == 200U && s2_body_is("abc"));
  const char *invalid[] = {"", "/", "//a", "bucket", "/bucket/", "/bucket/a%2", "/bucket/%FF", "/bucket/a\x01",
                           "/" SS_BUCKET "/a b/c", "/" SS_BUCKET "/a\tb/c"};
  for (size_t i = 0U; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    const s2_hdr_t bad[] = {{"x-goog-copy-source", invalid[i]}};
    CHECK(s2_put(&s, dst, bad, 1U, "") == 400U && s2_body_has("InvalidArgument"));
  }
  const s2_hdr_t attrs[] = {{"content-disposition", "inline"}, {"cache-control", "max-age=120"},
                            {"content-encoding", "identity"}, {"content-language", "en"},
                            {"x-goog-storage-class", "NEARLINE"}, {"x-goog-meta-z", "last"},
                            {"x-goog-meta-a", "first"}, {"x-goog-meta-A", "updated"},
                            {"x-goog-meta-b", "second"}};
  CHECK(s2_put(&s, src, attrs, 9U, "xyz") == 200U);
  const s2_hdr_t replace[] = {{"x-goog-copy-source", "/" SS_BUCKET "/a%20b/c"}};
  CHECK(s2_put(&s, dst, replace, 1U, "") == 200U);
  CHECK(s2_send(&s, "GET", dst, NULL, 0U) == 200U && s2_body_is("xyz"));
  CHECK(s2_header_is("content-language", "en") && s2_header_is("content-encoding", "identity"));
  CHECK(s2_header_is("content-disposition", "inline") && s2_header_is("cache-control", "max-age=120"));
  CHECK(s2_header_is("x-goog-meta-z", "last") && s2_header_is("x-goog-meta-a", "updated"));
  CHECK(s2_header_is("x-goog-storage-class", "NEARLINE"));
  const s2_hdr_t repeated[] = {stale[0], {"If-Match", "*"}, {"If-None-Match", "other"}, {"if-none-match", "*"}};
  const s2_hdr_t single[] = {{"if-none-match", "*"}};
  CHECK(s2_send(&s, "GET", dst, single, 1U) == 304U && s2_header_is("cache-control", "max-age=120"));
  CHECK(s2_send(&s, "GET", dst, repeated, 4U) == 304U && s2_header_is("cache-control", "max-age=120"));
  CHECK(s2_header_is("etag", "\"d16fb36f0911f878998c136191af705e\""));
  CHECK(s2_put(&s, "/" SS_BUCKET "/copy?X-Goog-Date=20260829T120000Z&X-Goog-Expires=300&X-Goog-Signature=abcd",
               replace, 1U, "") == 400U && s2_body_has("MalformedSecurityHeader"));
  const s2_hdr_t duplicate[] = {replace[0], replace[0]};
  CHECK(s2_put(&s, dst, duplicate, 2U, "") == 400U);
  const s2_hdr_t modifiers[] = {{"x-goog-copy-source-generation", "2"}, {"X-Goog-Copy-Source-If-Match", "tag"}};
  for (size_t j = 0; j < 2; j++) {
    const s2_hdr_t unsupported[] = {copy[0], modifiers[j]};
    CHECK(s2_put(&s, dst, unsupported, 2U, "") == 501U && s2_body_has("NotImplemented"));
  }
  const s2_hdr_t unknown[] = {copy[0], {"x-goog-metadata-directive", "invalid"}};
  CHECK(s2_put(&s, dst, unknown, 2U, "") == 400U && s2_body_has("InvalidArgument"));
  char large[8193];
  memset(large, 'a', sizeof(large) - 1U);
  large[8192] = 0;
  const s2_hdr_t over[] = {{"x-goog-meta-k", large}};
  CHECK(s2_put(&s, dst, over, 1U, "bad") == 400U && s2_body_has("MetadataTooLarge"));
  CHECK(s2_send(&s, "GET", dst, NULL, 0U) == 200U && s2_header_is("x-goog-meta-z", "last"));
  large[8191] = 0;
  CHECK(s2_put(&s, "/" SS_BUCKET "/limit", over, 1U, "ok") == 200U);
  const s2_hdr_t fresh[] = {replace[0], {"x-goog-metadata-directive", "RePlAcE"}, {"x-goog-meta-new", "yes"}};
  CHECK(s2_put(&s, dst, fresh, 3U, "") == 200U);
  CHECK(s2_send(&s, "GET", dst, NULL, 0U) == 200U && s2_body_is("xyz"));
  CHECK(s2_header_is("x-goog-meta-new", "yes") && !s2_header("x-goog-meta-z") && !s2_header("content-language"));
  /* Check the shared map before JSON readback can normalize duplicate keys or their order. */
  CHECK(s2_send(&s, "POST", "/" SS_BUCKET "/sorted?uploads", attrs + 5, 4U) == 200U);
  const char expected_map[] = "{\"metadata\":{\"a\":\"updated\",\"b\":\"second\",\"z\":\"last\"}}";
  CHECK(s.e.svc.uploads[0].meta_json_len == sizeof(expected_map) - 1U);
  CHECK(memcmp(s.e.svc.uploads[0].meta_json, expected_map, sizeof(expected_map) - 1U) == 0);
  femu_storage_clear_uploads(&s.e.svc);
  s2_close(&s);

  /* Exhaust the request arena during key normalization and during map growth. */
  char long_key[8193] = "x-goog-meta-";
  memset(long_key + 12, 'x', sizeof(long_key) - 13U);
  const s2_hdr_t huge_key[] = {{long_key, "v"}};
  for (unsigned i = 0; i < 2U; i++) {
    s2_open(&s, false, SS_ALLOW_ALL);
    s.e.arena.max_total_bytes = s.e.arena.total_used + 4096U;
    CHECK(s2_put(&s, dst, huge_key, 1U, "") == 500U);
    CHECK(s.e.arena.allocation_failed);
    if (i == 0U) {
      /* Leave room for alignment and the key alone on the second request. */
      size_t remaining = s.e.arena.max_total_bytes - s.e.arena.total_used;
      CHECK(remaining > 16U && remaining <= 4096U);
      long_key[12U + remaining - 15U] = '\0';
    }
    s2_close(&s);
  }
}

/* Ports `signed_xml_put_success_carries_the_production_headers` (storage.rs:11893),
 * `signed_xml_put_checks_range_and_preserves_existing_object_on_refusal` (11506),
 * `signed_xml_put_refuses_invalid_requests_before_overwrite` (11528) and
 * `signed_xml_put_preserves_a_trailing_slash_in_the_object_name` (11552). */
static FEMU_TEST_NOINLINE void test_strict_storage2_xml_put_stores(void) {
  s2_env_t s;
  s2_open(&s, false, SS_ALLOW_ALL);
  static const s2_hdr_t k_wide[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "0,10485760"}};
  char target[512];
  s2_v4_url(target, sizeof(target), "ok.png", "20260829T120000Z", 300U, S2_SIGNED_ALL, true);
  CHECK(s2_put(&s, target, k_wide, 3U, "\x89PNG") == 200U);
  CHECK(g_s2.body.len == 0U);
  CHECK(g_s2.ct != NULL && strcmp(g_s2.ct, "text/html; charset=UTF-8") == 0);
  CHECK(s2_header_is("etag", "\"3bdaf5969285188ac756c339f69f5c79\""));
  CHECK(s2_header_is("x-goog-hash", "crc32c=GHybLA==, md5=O9r1lpKFGIrHVsM59p9ceQ=="));
  CHECK(s2_header_is("x-goog-metageneration", "1"));
  CHECK(s2_header_is("x-goog-stored-content-encoding", "identity"));
  CHECK(s2_header_is("x-goog-stored-content-length", "4"));
  char generation[32];
  const char *g = s2_header("x-goog-generation");
  CHECK(g != NULL && g[0] != '\0' && strspn(g, "0123456789") == strlen(g));
  (void)snprintf(generation, sizeof(generation), "%s", g != NULL ? g : "");
  CHECK(s2_put(&s, target, k_wide, 3U, "\x89PNG") == 200U);
  CHECK(!s2_header_is("x-goog-generation", generation));
  CHECK(s2_header_is("x-goog-hash", "crc32c=GHybLA==, md5=O9r1lpKFGIrHVsM59p9ceQ=="));

  /* The range is checked, and a refused upload leaves the stored object as it was. */
  static const char k_signed[] =
      "?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600&X-Goog-SignedHeaders=" S2_SIGNED_ALL;
  static const s2_hdr_t k_four[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "0,4"}};
  (void)snprintf(target, sizeof(target), "/%s/dir%%2Fimage.png%s", SS_BUCKET, k_signed);
  CHECK(s2_put(&s, target, k_four, 3U, "\x89PNG") == 200U);
  CHECK(s2_send(&s, "GET", target, k_s2_anonymous, 1U) == 200U && s2_body_is("\x89PNG"));
  CHECK(s2_header_is("content-type", "image/png") || (g_s2.ct != NULL && strcmp(g_s2.ct, "image/png") == 0));
  CHECK(s2_put(&s, target, k_four, 3U, "new!") == 200U);
  CHECK(s2_send(&s, "GET", target, k_s2_anonymous, 1U) == 200U && s2_body_is("new!"));
  CHECK(s2_put(&s, target, k_four, 3U, "\x01\x02\x03\x04\x05") == 400U);
  CHECK(s2_send(&s, "GET", target, k_s2_anonymous, 1U) == 200U && s2_body_is("new!"));

  (void)snprintf(target, sizeof(target), "/%s/existing%s", SS_BUCKET, k_signed);
  static const s2_hdr_t k_exact[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "4,4"}};
  static const s2_hdr_t k_reversed[] = {
      {"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "5,4"}};
  static const s2_hdr_t k_untyped[] = {{"authorization", NULL}, {"x-goog-content-length-range", "4,4"}};
  CHECK(s2_put(&s, target, k_exact, 3U, "old!") == 200U);
  static const struct {
    const char *target;
    const s2_hdr_t *headers;
    size_t count;
    const char *body;
    uint16_t status;
  } k_refusals[] = {
      {NULL, k_reversed, 3U, "new!", 400U},
      {NULL, k_exact, 3U, "large", 400U},
      {NULL, k_untyped, 2U, "new!", 400U},
      {"/" SS_BUCKET "/existing?X-Goog-Signature=test&X-Goog-Date=20260829T100000Z&X-Goog-Expires=60", k_s2_anonymous,
       1U, "new!", 400U},
      {"/" SS_BUCKET "/existing", k_s2_anonymous, 1U, "new!", 403U},
  };
  for (size_t i = 0U; i < sizeof(k_refusals) / sizeof(k_refusals[0]); i++) {
    const char *t = k_refusals[i].target != NULL ? k_refusals[i].target : target;
    CHECK(s2_put(&s, t, k_refusals[i].headers, k_refusals[i].count, k_refusals[i].body) == k_refusals[i].status);
    CHECK(s2_send(&s, "GET", target, k_s2_anonymous, 1U) == 200U && s2_body_is("old!"));
  }
  /* A trailing slash stays part of the object name. */
  static const char k_query[] = "?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600";
  CHECK(s2_put(&s, "/" SS_BUCKET "/dir/" "?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600",
               k_s2_anonymous, 1U, "slash") == 200U);
  (void)snprintf(target, sizeof(target), "/%s/dir%%2F%s", SS_BUCKET, k_query);
  CHECK(s2_send(&s, "GET", target, k_s2_anonymous, 1U) == 200U && s2_body_is("slash"));
  s2_close(&s);
}

/* --- The anonymous XML read (storage_permissive_gaps.rs) --- */

static int64_t g_s2_wall_seconds = S2_START;
static int64_t s2_wall_nanos(void) { return g_s2_wall_seconds * 1000000000LL; }

static uint16_t s2_anonymous_get(s2_env_t *s, const char *bucket, const char *name) {
  char target[256];
  (void)snprintf(target, sizeof(target), "/%s/%s", bucket, name);
  return s2_send(s, "GET", target, k_s2_anonymous, 1U);
}

/* Ports `strict_refuses_an_anonymous_read_of_a_private_object_by_its_public_url` (gaps:547),
 * `the_emulator_profile_serves_the_public_url_to_anyone` (571), `a_public_bucket_serves_every_object_to_a_credential_
 * less_read` (835), `the_refusal_names_both_ways_to_make_an_object_public` (853),
 * `a_google_client_library_read_without_credentials_is_admitted_and_a_plain_fetch_is_not` (1526) and
 * `only_a_non_empty_bearer_counts_as_a_credential_on_the_public_url` (1604). */
static FEMU_TEST_NOINLINE void test_strict_storage2_xml_read_admission(void) {
  s2_env_t s;
  s2_open(&s, false, SS_ALLOW_ALL);
  ss_seed(&s.e, SS_BUCKET, "a.txt");
  CHECK(s2_anonymous_get(&s, SS_BUCKET, "a.txt") == 403U);
  CHECK(s2_body_is(
      S2_XML_HEAD "AccessDenied</Code><Message>Access denied.</Message><Details>Anonymous caller does not have "
                  "storage.objects.get access to the Google Cloud Storage object. Permission 'storage.objects.get"
                  "' denied on resource (or it may not exist). Fireemu: make the object public (file.makePublic(), "
                  "predefinedAcl=publicRead or an allUsers READER ACL entry) or list the bucket \""
                  "demo-app.appspot.com\" in storage.publicBuckets, which stands for a bucket whose IAM grants "
                  "allUsers the object viewer role.</Details></Error>"));
  CHECK(s2_body_has("<Code>AccessDenied</Code>") && s2_body_has("storage.objects.get") && s2_body_has("makePublic") &&
        s2_body_has(SS_BUCKET) && !s2_body_has("hello"));
  CHECK(g_s2.ct != NULL && strncmp(g_s2.ct, "application/xml", 15U) == 0);
  /* The permission check comes before the lookup. */
  CHECK(s2_anonymous_get(&s, SS_BUCKET, "missing.txt") == 403U);
  CHECK(s2_send(&s, "GET", "/" SS_BUCKET "/a.txt", NULL, 0U) == 200U && s2_body_is("hello"));
  /* A client library's marker admits the read; a blank one proves nothing. */
  static const s2_hdr_t k_library[] = {{"authorization", NULL},
                                       {"x-goog-api-client", "gl-go/1.22 gccl/1.50.0 gccl-invocation-id/x"}};
  CHECK(s2_send(&s, "GET", "/" SS_BUCKET "/a.txt", k_library, 2U) == 200U && s2_body_is("hello"));
  static const s2_hdr_t k_blank[] = {{"authorization", NULL}, {"x-goog-api-client", " "}};
  CHECK(s2_send(&s, "GET", "/" SS_BUCKET "/a.txt", k_blank, 2U) == 403U);
  /* Only a non-empty bearer counts. */
  static const char *const k_served[] = {"Bearer owner", "Bearer ya29.a0AfH6", "Bearer x"};
  for (size_t i = 0U; i < sizeof(k_served) / sizeof(k_served[0]); i++) {
    s2_hdr_t h = {"authorization", k_served[i]};
    uint16_t got = s2_send(&s, "GET", "/" SS_BUCKET "/a.txt", &h, 1U);
    if (got != 200U) fprintf(stderr, "bearer form %zu: %u\n", i, (unsigned)got);
    CHECK(got == 200U);
  }
  static const char *const k_refused[] = {"", "Bearer", "Bearer ", "Basic dXNlcjpwdw==", "Firebase abc.def.ghi",
                                          "bearer x"};
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    s2_hdr_t h = {"authorization", k_refused[i]};
    uint16_t got = s2_send(&s, "GET", "/" SS_BUCKET "/a.txt", &h, 1U);
    if (got != 403U) fprintf(stderr, "refused bearer form %zu: %u\n", i, (unsigned)got);
    CHECK(got == 403U);
  }
  /* A public bucket serves every object; another bucket stays private; a missing object there is a 404. */
  s2_list(&s, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, SS_BUCKET);
  ss_seed(&s.e, S2_NEW_BUCKET, "a.txt");
  CHECK(s2_anonymous_get(&s, SS_BUCKET, "a.txt") == 200U && s2_body_is("hello"));
  CHECK(s2_anonymous_get(&s, S2_NEW_BUCKET, "a.txt") == 403U);
  CHECK(s2_anonymous_get(&s, SS_BUCKET, "missing.txt") == 404U);
  /* The emulator profile serves the public URL to anyone. */
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
  CHECK(s2_anonymous_get(&s, S2_NEW_BUCKET, "a.txt") == 200U && s2_body_is("hello"));
  s2_close(&s);
}

static uint16_t s2_signed_get(s2_env_t *s, int64_t now, const char *date, const char *expires) {
  char target[512];
  (void)snprintf(target, sizeof(target),
                 "/%s/a.txt?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=sa%%40demo-app.iam.gserviceaccount.com"
                 "%%2F20260829%%2Fauto%%2Fstorage%%2Fgoog4_request&X-Goog-Date=%s&X-Goog-Expires=%s"
                 "&X-Goog-SignedHeaders=host&X-Goog-Signature=0123abcd",
                 SS_BUCKET, date, expires);
  return s2_send_at(s, now, "GET", target, k_s2_anonymous, 1U);
}

/* Ports `a_signed_url_reads_a_private_object_until_it_expires` (gaps:1054), `a_signed_url_follows_the_virtual_clock`
 * (1076), `a_v2_signed_url_expires_at_its_unix_time` (1091) and `the_emulator_profile_ignores_a_signed_urls_expiry`
 * (1112). */
static FEMU_TEST_NOINLINE void test_strict_storage2_xml_signed_read(void) {
  int64_t (*saved_wall)(void) = femu_storage_wall_nanos;
  femu_storage_wall_nanos = s2_wall_nanos;
  g_s2_wall_seconds = S2_START;
  s2_env_t s;
  s2_open(&s, false, SS_ALLOW_ALL);
  ss_seed(&s.e, SS_BUCKET, "a.txt");
  static const char *const urls[] = {
      "/storage/v1/b/" SS_BUCKET "/o/a.txt",
      "/storage/v1/b/" SS_BUCKET "/o/a.txt?alt=media",
      "/download/storage/v1/b/" SS_BUCKET "/o/a.txt?alt=media",
      "/" SS_BUCKET "/a.txt",
      "/" SS_BUCKET "/a.txt?GoogleAccessId=sa%40demo-app.iam.gserviceaccount.com&Expires=1788004860&Signature=abc",
      "/v0/b/" SS_BUCKET "/o/a.txt?alt=media"};
  for (unsigned profile = 0; profile < 2; profile++) {
    femu_profile_set(&s.e.svc.profile, profile ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT);
    for (size_t i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
      for (unsigned range = 0; range < 2; range++) {
        const s2_hdr_t hdr[] = {{"range", "bytes=1-2"}, {"authorization", NULL}};
        const s2_hdr_t *h = hdr + (1U - range);
        size_t count = range + (i == 4U);
        uint16_t status = s2_send(&s, "GET", urls[i], h, count);
        CHECK(status == 200U || status == 206U);
        s2_answer_t get = g_s2;
        CHECK(s2_send(&s, "HEAD", urls[i], h, count) == status);
        /* The transport suppresses the body after computing Content-Length. */
        CHECK(g_s2.body.len == get.body.len && g_s2.n == get.n);
        CHECK(g_s2.ct && get.ct && strcmp(g_s2.ct, get.ct) == 0);
        for (size_t j = 0; j < get.n; j++) {
          CHECK(femu_slice_eq(g_s2.h[j].name, get.h[j].name));
          CHECK(femu_slice_eq(g_s2.h[j].value, get.h[j].value));
        }
      }
    }
  }
  CHECK(s2_send_body(&s, S2_START, "PATCH", "/v0/b/" SS_BUCKET "/o/missing", NULL, 0, "{}", 2) == 404U);
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_STRICT);
  CHECK(s2_send(&s, "HEAD", "/storage/v1/b/" SS_BUCKET "/o/missing", NULL, 0) == 404U);
  CHECK(s2_send(&s, "HEAD", "/storage/v1/b/" SS_BUCKET "/o/a.txt?ifGenerationMatch=0", NULL, 0) == 412U);
  CHECK(s2_send(&s, "HEAD", "/" SS_BUCKET "/a.txt", k_s2_anonymous, 1U) == 403U);
  CHECK(s2_send(&s, "HEAD", "/v0", NULL, 0) == 501U);
  CHECK(s2_send(&s, "HEAD", "/v0/b/" SS_BUCKET "/o", NULL, 0) == 501U);
  CHECK(s2_send(&s, "HEAD", "/storage/v1/b/" SS_BUCKET "/o", NULL, 0) == 501U);
  CHECK(s2_send(&s, "HEAD", "/storage/v1/b/" SS_BUCKET "/o/a.txt/acl", NULL, 0) == 501U);
  CHECK(s2_send(&s, "HEAD", "/b/" SS_BUCKET "/o/a.txt", NULL, 0) == 200U);
  const s2_hdr_t browser[] = {{"origin", S2_ORIGIN}};
  s.e.svc.profile.storage_cors_unlisted_none = true;
  CHECK(s2_send(&s, "HEAD", urls[5], browser, 1U) == 200U && s2_cors_count() == 0U);
  s.e.svc.profile.storage_cors_unlisted_none = false;
  s2_set_cors(&s, SS_BUCKET, "[{\"origin\":[\"*\"],\"method\":[\"HEAD\"]}]");
  CHECK(s2_send(&s, "HEAD", urls[3], browser, 1U) == 200U && s2_cors_count() > 0U);
  s2_set_cors(&s, SS_BUCKET, "[{\"origin\":[\"*\"],\"method\":[\"GET\"]}]");
  CHECK(s2_send(&s, "HEAD", urls[3], browser, 1U) == 200U && s2_cors_count() == 0U);
  femu_arena_t original = s.e.arena;
  CHECK(femu_arena_init_bounded(&s.e.arena, 4096U, 4096U));
  CHECK(s2_send(&s, "HEAD", urls[0], NULL, 0U) == 500U && s.e.arena.allocation_failed);
  femu_arena_destroy(&s.e.arena);
  s.e.arena = original;
  const char *attrs = "{\"metadata\":{\"old\":\"source-only\",\"firebaseStorageDownloadTokens\":\"old-token\"},\"cacheControl\":\"private\"}";
  CHECK(s2_send_body(&s, S2_START, "PATCH", "/storage/v1/b/" SS_BUCKET "/o/a.txt", NULL, 0, attrs, strlen(attrs)) == 200U);
  const s2_hdr_t xml_copy[] = {{"x-goog-copy-source", "/" SS_BUCKET "/a.txt"}, {"x-goog-metadata-directive", "COPY"}};
  CHECK(s2_put(&s, "/" SS_BUCKET "/xml-copy", xml_copy, 2U, "") == 200U);
  CHECK(s2_send(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/xml-copy", NULL, 0U) == 200U);
  CHECK(s2_body_has("source-only") && !s2_body_has("old-token"));
  const char *copies[] = {"", "{}", "{\"contentType\":\"text/plain\"}", "{\"metadata\":{}}", "{\"metadata\":{\"new\":\"yes\"}}"};
  for (unsigned rewrite = 0; rewrite < 2; rewrite++) {
    const char *url = rewrite ? "/storage/v1/b/" SS_BUCKET "/o/a.txt/rewriteTo/b/" SS_BUCKET "/o/dst"
                              : "/storage/v1/b/" SS_BUCKET "/o/a.txt/copyTo/b/" SS_BUCKET "/o/dst";
    CHECK(s2_send_body(&s, S2_START, "POST", url, NULL, 0, "{", 1) == 200U);
    CHECK(s2_body_has("source-only") && s2_body_has("old-token"));
    for (size_t i = 0; i < sizeof(copies) / sizeof(copies[0]); i++) {
      CHECK(s2_send_body(&s, S2_START, "POST", url, NULL, 0, copies[i], strlen(copies[i])) == 200U);
      CHECK(s2_body_has("source-only") == (i < 2));
      CHECK(s2_body_has("old-token") == (i < 2));
      CHECK(s2_body_has("\"yes\"") == (i == 4));
    }
  }
  const char *buckets[] = {
      "{\"name\":\"go-one\",\"lifecycle\":{}}", "{\"name\":\"go-two\",\"lifecycle\":{\"rule\":[]}}",
      "{\"name\":\"go-bad\",\"lifecycle\":{\"rule\":[{}]}}", "{\"name\":\"go-null\",\"lifecycle\":{\"rule\":null}}",
      "{\"name\":\"go-extra\",\"lifecycle\":{\"rule\":[],\"other\":true}}", "{\"name\":\"go-other\",\"lifecycle\":{\"other\":[]}}",
      "{\"name\":\"go-unknown\",\"unknown\":{}}", "{\"name\":\"go-array\",\"lifecycle\":[]}"};
  for (size_t i = 0; i < sizeof(buckets) / sizeof(buckets[0]); i++)
    CHECK(s2_send_body(&s, S2_START, "POST", "/storage/v1/b?project=demo-app", NULL, 0, buckets[i], strlen(buckets[i])) == (i < 2 ? 200U : 400U));
  CHECK(s2_send_body(&s, S2_START, "POST", "/storage/v1/b?project=demo-app", NULL, 0, buckets[0], strlen(buckets[0])) == 409U);
  const s2_hdr_t beyond[] = {{"range", "bytes=100-200"}};
  CHECK(s2_send(&s, "HEAD", urls[1], beyond, 1U) == 416U);
  femu_http1_req_t shared = {0};
  shared.method = femu_slice_from_cstr("HEAD");
  const char *paths[] = {urls[0], "/v0/b/" SS_BUCKET "/o/a.txt", "/download/storage/v1/b/" SS_BUCKET "/o/a.txt",
                         "/storage/v1/b/" SS_BUCKET "/o", "/upload/storage/v1/b/" SS_BUCKET "/o/a.txt", "/v0"};
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
    shared.path_raw = femu_slice_from_cstr(paths[i]);
    CHECK(femu_storage_request_needs_storage_handler(&s.e.svc, &shared, &s.e.arena) == (i < 3));
  }
  static const char payload[512 * 1024] = {0};
  s.e.svc.profile.storage_spill_object_bytes = 0;
  CHECK(s2_send_body(&s, S2_START, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=bulky",
                     NULL, 0, payload, sizeof(payload)) == 200U);
  size_t before = s.e.arena.total_used;
  CHECK(s2_send(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o?prefix=bulky", NULL, 0) == 200U);
  CHECK(s2_body_has("bulky") && s.e.arena.total_used - before < sizeof(payload));
  char large[8300];
  memset(large, 'a', sizeof(large));
  memcpy(large, "{\"metadata\":{\"k\":\"", 18);
  memcpy(large + sizeof(large) - 4, "\"}}", 4);
  CHECK(s2_send_body(&s, S2_START, "POST", "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=resumable&name=big",
                     NULL, 0, large, strlen(large)) == 400U);
  CHECK(s2_signed_get(&s, S2_START, "20260829T120000Z", "3600") == 200U && s2_body_is("hello"));
  CHECK(s2_signed_get(&s, S2_START, "20260829T100000Z", "60") == 400U);
  CHECK(s2_body_has("<Code>ExpiredToken</Code>") && !s2_body_has("hello"));
  CHECK(s2_signed_get(&s, S2_START, "20260829T120000Z", "9999999") == 400U);
  CHECK(s2_body_has("<Code>InvalidArgument</Code>"));
  /* The virtual clock decides: two minutes later a two-minute URL has expired. */
  CHECK(s2_signed_get(&s, S2_START, "20260829T120000Z", "120") == 200U);
  g_s2_wall_seconds = S2_START + 120;
  CHECK(s2_signed_get(&s, S2_START + 120, "20260829T120000Z", "120") == 400U);
  g_s2_wall_seconds = S2_START;
  /* A V2 URL holds up to its `Expires` second. */
  CHECK(s2_send(&s, "GET", "/" SS_BUCKET "/a.txt?GoogleAccessId=sa%40demo-app.iam.gserviceaccount.com&Expires=1788004860&Signature=abc",
               k_s2_anonymous, 1U) == 200U);
  CHECK(s2_send(&s, "GET", "/" SS_BUCKET "/a.txt?GoogleAccessId=sa%40demo-app.iam.gserviceaccount.com&Expires=1788004859&Signature=abc",
               k_s2_anonymous, 1U) == 400U);
  /* A repeated lifetime with another value is refused (storage.rs:12485). */
  CHECK(s2_send(&s, "GET",
                "/" SS_BUCKET "/a.txt?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600"
                "&X-Goog-Expires=60",
                k_s2_anonymous, 1U) == 400U);
  CHECK(s2_body_has("A signed URL parameter is given more than once with different values."));
  /* The emulator profile ignores the expiry. */
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
  CHECK(s2_signed_get(&s, S2_START, "20260829T100000Z", "60") == 200U);
  s2_close(&s);
  femu_storage_wall_nanos = saved_wall;
}

/* Ports `a_signed_url_minted_on_wall_time_is_accepted_on_a_pinned_clock` and
 * `signed_url_refusals_follow_caller_times_and_name_the_clock` (storage.rs:13150-13250), with wall time fixed at
 * 2026-01-31T00:00:00Z and the clock pinned at 2026-01-01T00:00:00Z. */
static FEMU_TEST_NOINLINE void test_strict_storage2_xml_caller_times(void) {
  int64_t (*saved_wall)(void) = femu_storage_wall_nanos;
  femu_storage_wall_nanos = s2_wall_nanos;
  const int64_t pinned = 1767225600LL, wall = 1769817600LL, ahead = wall + 365LL * 86400LL;
  g_s2_wall_seconds = wall;
  s2_env_t s;
  s2_open(&s, false, SS_ALLOW_ALL);
  static const char k_wall_query[] = "?X-Goog-Signature=test&X-Goog-Date=20260131T000000Z&X-Goog-Expires=900";
  CHECK(s2_send_body(&s, pinned, "PUT", "/" SS_BUCKET "/wall.txt?X-Goog-Signature=test&X-Goog-Date=20260131T000000Z"
                                        "&X-Goog-Expires=900",
                     k_s2_anonymous, 1U, "wall", 4U) == 200U);
  CHECK(s2_send_at(&s, pinned, "GET", "/" SS_BUCKET "/wall.txt?X-Goog-Signature=test&X-Goog-Date=20260131T000000Z"
                                      "&X-Goog-Expires=900",
                   k_s2_anonymous, 1U) == 200U && s2_body_is("wall"));
  CHECK(s2_send_at(&s, pinned, "GET",
                   "/" SS_BUCKET "/wall.txt?Signature=test&GoogleAccessId=x&Expires=1769818500", k_s2_anonymous,
                   1U) == 200U);
  char target[256];
  (void)snprintf(target, sizeof(target), "/%s/wall.txt%s", SS_BUCKET, k_wall_query);
  CHECK(s2_send_at(&s, pinned, "DELETE", target, k_s2_anonymous, 1U) == 204U);
  CHECK(s2_header_is("content-length", "0"));
  CHECK(s2_send_at(&s, pinned, "DELETE", target, k_s2_anonymous, 1U) == 404U);
  CHECK(s2_body_is(S2_XML_HEAD "NoSuchKey</Code><Message>The specified key does not exist.</Message><Details>No such "
                               "object: demo-app.appspot.com/wall.txt</Details></Error>"));
  /* Signed an hour after wall time: in the future of both times, with the note naming them. */
  CHECK(s2_send_at(&s, pinned, "GET",
                   "/" SS_BUCKET "/none.txt?X-Goog-Signature=test&X-Goog-Date=20260131T010000Z&X-Goog-Expires=900",
                   k_s2_anonymous, 1U) == 400U);
  CHECK(s2_body_has("<Details>X-Goog-Date is more than 15 minutes in the future. Fireemu: judged against the emulator "
                    "clock (2026-01-01T00:00:00Z) and wall time (2026-01-31T00:00:00Z).</Details>"));
  /* Fourteen minutes ahead of wall time is within the skew allowance. */
  CHECK(s2_send_at(&s, pinned, "GET",
                   "/" SS_BUCKET "/none.txt?X-Goog-Signature=test&X-Goog-Date=20260131T001400Z&X-Goog-Expires=900",
                   k_s2_anonymous, 1U) == 404U);
  /* A shape refusal is not about time and carries no note. */
  (void)s2_send_at(&s, pinned, "GET",
                   "/" SS_BUCKET "/none.txt?X-Goog-Signature=test&X-Goog-Date=20260131T000000Z&X-Goog-Expires=0",
                   k_s2_anonymous, 1U);
  CHECK(!s2_body_has("Fireemu"));
  /* A clock pinned a year ahead: the wall-minted URL holds at wall time; one expired at both times is noted. */
  CHECK(s2_send_at(&s, ahead, "GET",
                   "/" SS_BUCKET "/none.txt?X-Goog-Signature=test&X-Goog-Date=20260131T000000Z&X-Goog-Expires=900",
                   k_s2_anonymous, 1U) == 404U);
  CHECK(s2_send_at(&s, ahead, "GET",
                   "/" SS_BUCKET "/none.txt?X-Goog-Signature=test&X-Goog-Date=20260130T234459Z&X-Goog-Expires=900",
                   k_s2_anonymous, 1U) == 400U);
  CHECK(s2_body_has("Request has expired. Fireemu:"));
  /* `callerTimes: clock` judges at the clock alone, with production's text. */
  s.e.svc.profile.caller_times_clock = true;
  CHECK(s2_send_at(&s, pinned, "GET",
                   "/" SS_BUCKET "/none.txt?X-Goog-Signature=test&X-Goog-Date=20260131T000000Z&X-Goog-Expires=900",
                   k_s2_anonymous, 1U) == 400U);
  CHECK(s2_body_has("<Details>X-Goog-Date is more than 15 minutes in the future.</Details>"));
  CHECK(s2_send_at(&s, ahead, "GET",
                   "/" SS_BUCKET "/none.txt?X-Goog-Signature=test&X-Goog-Date=20260131T000000Z&X-Goog-Expires=900",
                   k_s2_anonymous, 1U) == 400U);
  CHECK(s2_body_has("<Details>Request has expired.</Details>"));
  s2_close(&s);
  femu_storage_wall_nanos = saved_wall;
}

/* --- Registering signing keys (storage_signature.rs unit tests, main.rs `load_signer_keys`) --- */

/* `true` when `err` holds `want` and no 16-byte run of `secret`. */
static bool s2_key_error_is(const char *err, const char *want, const char *secret) {
  if (strcmp(err, want) != 0) {
    fprintf(stderr, "key error: got \"%s\", want \"%s\"\n", err, want);
    return false;
  }
  size_t n = strlen(secret);
  for (size_t i = 0U; i + 16U <= n; i += 16U) {
    char run[17];
    memcpy(run, secret + i, 16U);
    run[16] = '\0';
    if (strstr(err, run) != NULL) return false;
  }
  return true;
}

static void s2_list_into(femu_storage_settings_t *s, const char *path) {
  CHECK(femu_storage_settings_add(s, FEMU_STORAGE_LIST_KEY_PATHS, femu_slice_from_cstr(path)));
}

static bool s2_add_key(femu_storage_settings_t *s, const void *contents, size_t len, char *err, size_t cap) {
  err[0] = '\0';
  return femu_storage_settings_add_key(s, femu_slice_from_bytes((const uint8_t *)contents, len), err, cap);
}

/* Ports `the_file_size_and_key_size_limits_are_exact` and `key_files_in_every_supported_form_register_and_junk_does_not`
 * (storage_signature.rs:976, 1131): each form registers the same key, which verifies a signed read; junk, a short key,
 * one more key than the limit and one more byte than the file limit are refused, and no refusal quotes the file. */
static FEMU_TEST_NOINLINE void test_strict_storage2_signing_keys(void) {
  s2_make_keys();
  static char pem[1024], account[2048], jwk[1024];
  s2_public_pem(&g_s2_key, pem, sizeof(pem));
  s2_service_account(&g_s2_key, S2_EMAIL, account, sizeof(account));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&g_s2_key, n_be);
  femu_slice_t n64;
  CHECK(femu_base64url_encode(femu_slice_from_bytes(n_be, sizeof(n_be)), &arena, &n64) == FEMU_CRYPTO_OK);
  (void)snprintf(jwk, sizeof(jwk), "{\"kty\":\"RSA\",\"n\":\"%.*s\",\"e\":\"AQAB\"}", (int)n64.len, (const char *)n64.ptr);
  char err[256];
  const char *forms[] = {pem, account, jwk};
  for (size_t f = 0U; f < 3U; f++) {
    femu_storage_settings_t *one = femu_storage_settings_new();
    CHECK(one != NULL && s2_add_key(one, forms[f], strlen(forms[f]), err, sizeof(err)));
    CHECK(one->key_count == 1U && memcmp(one->keys[0].n_be, n_be, sizeof(n_be)) == 0);
    CHECK(one->keys[0].has_email == (f == 1U));
    femu_storage_settings_free(one);
  }
  /* A signed read verifies against the JWK form. */
  s2_env_t s;
  const char *jwk_file[] = {jwk};
  s2_open_keys(&s, jwk_file, 1U);
  ss_seed(&s.e, SS_BUCKET, "r.txt");
  static const s2_hdr_t k_host_only[] = {{"host", S2_HOST}};
  s2_url_t read;
  s2_sign(&read, &g_s2_key, S2_EMAIL, "GET", "r.txt", S2_DATE, "3600", k_host_only, 1U);
  CHECK(s2_send(&s, "GET", read.target, k_s2_anonymous, 1U) == 200U && s2_body_is("hello"));
  s2_close(&s);

  static const char k_not_a_key[] =
      "a signing key file is not an RSA public or private key in PEM form, a service-account JSON or an RSA JWK";
  static const char k_bad_json[] = "a signing key JSON is neither a service account nor an RSA JWK";
  static const struct {
    const char *contents;
    size_t len;
    const char *want;
  } k_junk[] = {
      {"", 0U, k_not_a_key},
      {"not a key", 9U, k_not_a_key},
      {"{}", 2U, k_bad_json},
      {"{\"kty\":\"EC\"}", 12U, k_bad_json},
      {"{\"kty\":\"RSA\",\"n\":\"AQ\",\"e\":\"AQAB\"}", 33U, "a signing key is shorter than 2048 bits"},
      {"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", 56U, k_not_a_key},
      {"\xff\xfe\x00", 3U, "a signing key file is not UTF-8 text"},
  };
  for (size_t i = 0U; i < sizeof(k_junk) / sizeof(k_junk[0]); i++) {
    femu_storage_settings_t *one = femu_storage_settings_new();
    CHECK(one != NULL && !s2_add_key(one, k_junk[i].contents, k_junk[i].len, err, sizeof(err)));
    CHECK(one->key_count == 0U);
    CHECK(s2_key_error_is(err, k_junk[i].want, ""));
    femu_storage_settings_free(one);
  }
  /* A 1024-bit modulus is short; another exponent is not a key this build verifies. */
  uint8_t short_n[129];
  short_n[0] = 0U;
  memcpy(short_n + 1, n_be, 128U);
  femu_slice_t short64;
  CHECK(femu_base64url_encode(femu_slice_from_bytes(short_n + 1, 128U), &arena, &short64) == FEMU_CRYPTO_OK);
  char short_jwk[512];
  (void)snprintf(short_jwk, sizeof(short_jwk), "{\"kty\":\"RSA\",\"n\":\"%.*s\",\"e\":\"AQAB\"}", (int)short64.len,
                 (const char *)short64.ptr);
  femu_storage_settings_t *keys = femu_storage_settings_new();
  CHECK(keys != NULL && !s2_add_key(keys, short_jwk, strlen(short_jwk), err, sizeof(err)));
  CHECK(s2_key_error_is(err, "a signing key is shorter than 2048 bits", short_jwk));
  char e3[1024];
  (void)snprintf(e3, sizeof(e3), "{\"kty\":\"RSA\",\"n\":\"%.*s\",\"e\":\"Aw\"}", (int)n64.len, (const char *)n64.ptr);
  CHECK(!s2_add_key(keys, e3, strlen(e3), err, sizeof(err)));
  CHECK(s2_key_error_is(err,
                        "a signing key is not a 2048-bit RSA key with exponent 65537, the only kind femu_cli verifies",
                        e3));
  /* The file limit is exact. */
  static char padded[FEMU_STORAGE_SIGNER_MAX_FILE_BYTES + 1U];
  size_t pem_len = strlen(pem);
  memcpy(padded, pem, pem_len);
  memset(padded + pem_len, ' ', sizeof(padded) - pem_len);
  CHECK(s2_add_key(keys, padded, FEMU_STORAGE_SIGNER_MAX_FILE_BYTES, err, sizeof(err)));
  CHECK(!s2_add_key(keys, padded, sizeof(padded), err, sizeof(err)));
  CHECK(s2_key_error_is(err, "a signing key file is too large", pem));
  /* The list holds 32 keys, no more. */
  while (keys->key_count < FEMU_STORAGE_SIGNER_MAX_KEYS) CHECK(s2_add_key(keys, pem, pem_len, err, sizeof(err)));
  CHECK(!s2_add_key(keys, pem, pem_len, err, sizeof(err)));
  CHECK(s2_key_error_is(err, "more than 32 signing keys", pem));
  CHECK(keys->key_count == FEMU_STORAGE_SIGNER_MAX_KEYS);
  femu_storage_settings_free(keys);

  /* `storage.signedUrlKeys` read from files: the index and path name the failing file, never its contents. */
  char dir[] = "/tmp/femu-s2-keys-XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  char good[96], bad[96], missing[96];
  (void)snprintf(good, sizeof(good), "%s/good.pem", dir);
  (void)snprintf(bad, sizeof(bad), "%s/bad.pem", dir);
  (void)snprintf(missing, sizeof(missing), "%s/missing.pem", dir);
  FILE *fp = fopen(good, "wb");
  CHECK(fp != NULL && fwrite(pem, 1U, pem_len, fp) == pem_len && fclose(fp) == 0);
  fp = fopen(bad, "wb");
  CHECK(fp != NULL && fwrite("not a key", 1U, 9U, fp) == 9U && fclose(fp) == 0);
  const struct {
    const char *const *paths;
    size_t count;
    const char *want_suffix; /* NULL: loads */
  } k_loads[] = {
      {(const char *const[]){good}, 1U, NULL},
      {(const char *const[]){good, bad}, 2U, k_not_a_key},
      {(const char *const[]){missing}, 1U, "entity not found"},
      {(const char *const[]){dir}, 1U, "is a directory"},
  };
  for (size_t i = 0U; i < sizeof(k_loads) / sizeof(k_loads[0]); i++) {
    keys = femu_storage_settings_new();
    CHECK(keys != NULL);
    for (size_t p = 0U; p < k_loads[i].count; p++) s2_list_into(keys, k_loads[i].paths[p]);
    err[0] = '\0';
    bool ok = femu_storage_settings_load_keys(keys, err, sizeof(err));
    CHECK(ok == (k_loads[i].want_suffix == NULL));
    if (k_loads[i].want_suffix != NULL) {
      char want[256];
      size_t failing = k_loads[i].count - 1U;
      (void)snprintf(want, sizeof(want), "storage.signedUrlKeys[%zu] %s: %s", failing, k_loads[i].paths[failing],
                     k_loads[i].want_suffix);
      CHECK(s2_key_error_is(err, want, pem));
    } else {
      CHECK(keys->key_count == 1U);
    }
    femu_storage_settings_free(keys);
  }
  CHECK(remove(good) == 0 && remove(bad) == 0 && rmdir(dir) == 0);
  femu_arena_destroy(&arena);
}

/* --- What the mutation run showed untested (XML signed requests, CORS answers) --- */

/* A signed DELETE is verified like a signed upload (reference `xml_style_delete`: `Valid` → `verify_signed_url`), header
 * names match whatever their case, a repeated header reads as empty, and a name Cloud Storage cannot hold is a 404
 * before any permission check (`xml_style_get`). */
static FEMU_TEST_NOINLINE void test_strict_storage2_xml_signed_delete(void) {
  s2_make_keys();
  s2_env_t s;
  s2_open_with_key(&s);
  ss_seed(&s.e, SS_BUCKET, "d.txt");
  static const s2_hdr_t k_host_only[] = {{"host", S2_HOST}};
  s2_url_t del, tampered, other;
  s2_sign(&del, &g_s2_key, S2_EMAIL, "DELETE", "d.txt", S2_DATE, "3600", k_host_only, 1U);
  tampered = del;
  size_t len = strlen(tampered.query);
  tampered.query[len - 1U] = tampered.query[len - 1U] == '0' ? '1' : '0';
  s2_url_target(&tampered);
  CHECK(s2_send(&s, "DELETE", tampered.target, k_s2_anonymous, 1U) == 403U);
  CHECK(s2_body_has("<Code>SignatureDoesNotMatch</Code>"));
  other = del;
  (void)snprintf(other.path, sizeof(other.path), "/%s/e.txt", SS_BUCKET);
  s2_url_target(&other);
  CHECK(s2_send(&s, "DELETE", other.target, k_s2_anonymous, 1U) == 403U);
  /* A GET under the DELETE signature is another method. */
  CHECK(s2_send(&s, "GET", del.target, k_s2_anonymous, 1U) == 403U);
  CHECK(s2_exists(&s, "d.txt"));
  CHECK(s2_send(&s, "DELETE", del.target, k_s2_anonymous, 1U) == 204U);
  CHECK(!s2_exists(&s, "d.txt"));
  /* No signed URL: a bearer or a client library deletes, nobody else. */
  ss_seed(&s.e, SS_BUCKET, "e.txt");
  CHECK(s2_send(&s, "DELETE", "/" SS_BUCKET "/e.txt", k_s2_anonymous, 1U) == 403U);
  CHECK(s2_body_is(S2_XML_HEAD "AccessDenied</Code><Message>Access denied.</Message></Error>"));
  static const s2_hdr_t k_library[] = {{"authorization", NULL}, {"x-goog-api-client", "gl-go/1.22"}};
  CHECK(s2_send(&s, "DELETE", "/" SS_BUCKET "/e.txt", k_library, 2U) == 204U);
  CHECK(s2_send(&s, "DELETE", "/" SS_BUCKET "/e.txt", NULL, 0U) == 404U);
  CHECK(s2_body_has("<Code>NoSuchKey</Code>"));

  /* Header names in any case; a header sent twice reads as empty, so the signature no longer matches. */
  s2_url_t put;
  s2_signed_put(&put, "case.png");
  static const s2_hdr_t k_upper[] = {
      {"authorization", NULL}, {"CONTENT-TYPE", "image/png"}, {"X-Goog-Content-Length-Range", "0,10"}};
  CHECK(s2_put(&s, put.target, k_upper, 3U, "png!") == 200U);
  static const s2_hdr_t k_twice[] = {{"authorization", NULL},
                                     {"content-type", "image/png"},
                                     {"Content-Type", "image/png"},
                                     {"x-goog-content-length-range", "0,10"}};
  s2_signed_put(&put, "twice.png");
  CHECK(s2_put(&s, put.target, k_twice, 4U, "png!") == 403U);
  CHECK(s2_body_has("content-type:\nhost:"));
  CHECK(!s2_exists(&s, "twice.png"));

  /* A bucket or object name Cloud Storage cannot hold is not found, before the anonymous caller is refused. */
  CHECK(s2_anonymous_get(&s, "Bad_Bucket", "a.txt") == 404U);
  CHECK(s2_anonymous_get(&s, SS_BUCKET, "a%0Ab") == 404U);
  CHECK(s2_anonymous_get(&s, SS_BUCKET, "fine.txt") == 403U);
  s2_close(&s);
}

/* `check_content_length_range` and the stored content type of a signed upload (no key registered). */
static FEMU_TEST_NOINLINE void test_strict_storage2_xml_put_range_and_type(void) {
  s2_env_t s;
  s2_open(&s, false, SS_ALLOW_ALL);
  static const char k_target[] =
      "/" SS_BUCKET "/r.png?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600"
      "&X-Goog-SignedHeaders=content-type%3Bhost%3Bx-goog-content-length-range";
  static const struct {
    const char *range;
    uint16_t status;
  } k_ranges[] = {
      {"0,4", 200U},      {" 0 , 4 ", 200U}, {"+0,+4", 200U},  {"4,4", 200U},     {"5,4", 400U},
      {"a,4", 400U},      {"4", 400U},       {"0,", 400U},     {",4", 400U},      {"-1,4", 400U},
      {"0,4x", 400U},     {"0,18446744073709551615", 200U},    {"0,18446744073709551616", 400U},
      {"0,99999999999999999999", 400U},
  };
  for (size_t i = 0U; i < sizeof(k_ranges) / sizeof(k_ranges[0]); i++) {
    s2_hdr_t h[3] = {{"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", k_ranges[i].range}};
    uint16_t got = s2_put(&s, k_target, h, 3U, "png!");
    if (got != k_ranges[i].status) fprintf(stderr, "range \"%s\": %u\n", k_ranges[i].range, (unsigned)got);
    CHECK(got == k_ranges[i].status);
    if (got == 400U) {
      CHECK(s2_body_is(S2_XML_HEAD "InvalidArgument</Code><Message>Invalid content length range.</Message></Error>"));
    }
  }
  /* The bounds are inclusive. */
  static const s2_hdr_t k_five[] = {{"authorization", NULL}, {"content-type", "image/png"}, {"x-goog-content-length-range", "5,9"}};
  CHECK(s2_put(&s, k_target, k_five, 3U, "12345") == 200U);
  CHECK(s2_put(&s, k_target, k_five, 3U, "1234") == 400U && s2_body_has("EntityTooSmall"));
  CHECK(s2_put(&s, k_target, k_five, 3U, "123456789") == 200U);
  CHECK(s2_put(&s, k_target, k_five, 3U, "1234567890") == 400U && s2_body_has("EntityTooLarge"));
  /* Strict reads every spelling of X-Goog-SignedHeaders in the byte order of the spellings, whatever the URL's order:
   * the canonical spelling sorts first, so its missing header is the one named. */
  static const s2_hdr_t k_range_only[] = {{"authorization", NULL}, {"x-goog-content-length-range", "0,10"}};
  CHECK(s2_put(&s,
               "/" SS_BUCKET "/s.png?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600"
               "&x-goog-signedheaders=x-foo%3Bhost%3Bx-goog-content-length-range"
               "&X-Goog-SignedHeaders=content-type%3Bhost%3Bx-goog-content-length-range",
               k_range_only, 2U, "png!") == 400U);
  CHECK(s2_body_has("<ParameterName>content-type</ParameterName>"));
  /* A signed header list naming an empty header. */
  CHECK(s2_put(&s,
               "/" SS_BUCKET "/s.png?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600"
               "&X-Goog-SignedHeaders=host%3B%3Bx-goog-content-length-range",
               k_range_only, 2U, "png!") == 400U);
  CHECK(s2_body_is(S2_XML_HEAD "InvalidArgument</Code><Message>Missing signed header.</Message></Error>"));
  /* The content type is the request's, as sent: none stores the default, an empty one is stored empty and a long one
   * whole, as the reference stores them (`req.header("content-type")`). */
  static const char k_plain[] = "/" SS_BUCKET "/t.bin?X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600";
  char type255[256], type256[257];
  memset(type255, 'a', sizeof(type255));
  memcpy(type255, "text/", 5U);
  type255[255] = '\0';
  memcpy(type256, type255, 255U);
  type256[255] = 'a';
  type256[256] = '\0';
  const struct {
    const char *type;
    const char *stored;
  } k_types[] = {{NULL, "application/octet-stream"},
                 {"", ""},
                 {"x", "x"},
                 {type255, type255},
                 {type256, type256}};
  for (size_t i = 0U; i < sizeof(k_types) / sizeof(k_types[0]); i++) {
    s2_hdr_t h[2] = {{"authorization", NULL}, {"content-type", k_types[i].type}};
    CHECK(s2_put(&s, k_plain, h, 2U, "bytes") == 200U);
    CHECK(s2_send(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/t.bin", NULL, 0U) == 200U);
    char want[320];
    (void)snprintf(want, sizeof(want), "\"contentType\": \"%s\"", k_types[i].stored);
    if (!s2_body_has(want)) fprintf(stderr, "content type %zu: %.*s\n", i, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
    CHECK(s2_body_has(want));
  }
  s2_close(&s);
}

/* The JSON API's exposed headers, whole, for the answers production recorded (storage_server.rs:796-840): a metadata
 * read (an `etag` in the body), a missing object (`Pragma`, no `ETag`), a media read and a media read of a missing
 * object (no longer media). */
static FEMU_TEST_NOINLINE void test_strict_storage2_cors_exposed_lists(void) {
  s2_env_t s;
  s2_configured(&s, false, NULL);
  static const s2_hdr_t k_origin[] = {{"origin", S2_ORIGIN}};
  static const struct {
    const char *target;
    uint16_t status;
    const char *exposed;
  } k_cases[] = {
      {"/storage/v1/b/" SS_BUCKET "/o/a.txt", 200U,
       "Cache-Control, Content-Length, Content-Type, Date, ETag, Expires, Server, Transfer-Encoding, Vary, "
       "X-GUploader-UploadID, X-Goog-Gcs-Base-Ts, X-Google-Trace"},
      {"/storage/v1/b/" SS_BUCKET "/o/missing.txt", 404U,
       "Cache-Control, Content-Length, Content-Type, Date, Expires, Pragma, Server, Transfer-Encoding, Vary, "
       "X-GUploader-UploadID, X-Goog-Gcs-Base-Ts, X-Google-Trace"},
      {"/storage/v1/b/" SS_BUCKET "/o/missing.txt?alt=media", 404U,
       "Cache-Control, Content-Length, Content-Type, Date, Expires, Pragma, Server, Transfer-Encoding, Vary, "
       "X-GUploader-UploadID, X-Goog-Gcs-Base-Ts, X-Google-Trace"},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    CHECK(s2_send(&s, "GET", k_cases[i].target, k_origin, 1U) == k_cases[i].status);
    const char *got = s2_header("access-control-expose-headers");
    if (got == NULL || strcmp(got, k_cases[i].exposed) != 0) fprintf(stderr, "exposed %zu: %s\n", i, got != NULL ? got : "(none)");
    CHECK(got != NULL && strcmp(got, k_cases[i].exposed) == 0);
    CHECK(s2_header_is("vary", "Origin, X-Origin"));
  }
  /* A media read exposes its object headers; `ETag` follows the answer's own header. */
  CHECK(s2_send(&s, "GET", "/storage/v1/b/" SS_BUCKET "/o/a.txt?alt=media", k_origin, 1U) == 200U);
  CHECK(s2_exposes("Content-Disposition") && s2_exposes("Last-Modified") && s2_exposes("Pragma") &&
        s2_exposes("X-Goog-Generation") && s2_exposes("X-Goog-Hash") && s2_exposes("X-Goog-Metageneration") &&
        s2_exposes("X-Goog-Gcs-Base-Ts") && !s2_exposes("Location"));
  CHECK(s2_exposes("ETag") == (s2_header("etag") != NULL));
  /* A refusal (a bucket name Cloud Storage refuses) is no media read and exposes `Pragma`. */
  CHECK(s2_send(&s, "GET", "/storage/v1/b/Bad_Bucket/o/a.txt?alt=media", k_origin, 1U) >= 400U);
  CHECK(!s2_exposes("Content-Disposition") && !s2_exposes("X-Goog-Hash") && s2_exposes("Pragma") && !s2_exposes("ETag"));
  /* A media read under another method is not one. */
  CHECK(s2_send(&s, "DELETE", "/storage/v1/b/" SS_BUCKET "/o/missing.txt?alt=media", k_origin, 1U) == 404U);
  CHECK(!s2_exposes("Content-Disposition") && s2_exposes("Pragma"));
  s2_close(&s);
}

/* `with_bucket_cors`: a configured rule's `Vary: Origin` is added once, never next to an answer's own `Vary` that names
 * `Origin` already. */
static FEMU_TEST_NOINLINE void test_strict_storage2_cors_vary_once(void) {
  s2_env_t s;
  s2_configured(&s, false, kS2Rule);
  static const s2_hdr_t k_origin[] = {{"origin", S2_ORIGIN}};
  char reads[2][160];
  s2_reads(SS_BUCKET, reads);
  for (size_t r = 0U; r < 2U; r++) {
    CHECK(s2_send(&s, "GET", reads[r], k_origin, 1U) == 200U);
    size_t naming = 0U;
    for (size_t i = 0U; i < g_s2.n; i++) {
      if (!s2_ieq(g_s2.h[i].name, "vary")) continue;
      femu_slice_t v = g_s2.h[i].value;
      for (size_t k = 0U; k + 6U <= v.len; k++) {
        if (memcmp(v.ptr + k, "Origin", 6U) == 0 && (k + 6U == v.len || v.ptr[k + 6U] == ',')) naming++;
      }
    }
    if (naming != 1U) fprintf(stderr, "vary on read %zu names Origin %zu times\n", r, naming);
    CHECK(naming == 1U);
    CHECK(s2_header_is("access-control-allow-origin", S2_ORIGIN));
  }
  s2_close(&s);
}
