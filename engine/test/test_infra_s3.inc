/* S3: the configuration, the CLI and the conformance adapter for the Realtime Database and Pub/Sub ports, and the
   control API's rules deletion, session registry and session clock. test/test_main.c includes this file; each suite
   here is listed in FEMU_TEST_SUITES_INFRA_S3 and in test/suites/16-infra-s3.suite. */

#include "femu_config.h"
#include "femu_control_sessions.h"
#include "femu_firebase_json.h"
#include "femu_product_registry.h"
#include "test_hub_policy.inc"

#define FEMU_TEST_SUITES_INFRA_S3(X)        \
  X(test_hub_policy)                        \
  X(test_infra_s3_config_ports)             \
  X(test_infra_s3_config_database)          \
  X(test_infra_s3_config_pubsub)            \
  X(test_infra_s3_config_refusals)          \
  X(test_infra_s3_firebase_json_emulators)  \
  X(test_infra_s3_selection)                \
  X(test_infra_s3_placeholder_ports)        \
  X(test_infra_s3_ready_file)               \
  X(test_infra_s3_rules_delete)             \
  X(test_infra_s3_session_clock)            \
  X(test_infra_s3_sessions_create)          \
  X(test_infra_s3_sessions_conflicts)       \
  X(test_infra_s3_sessions_delete)          \
  X(test_infra_s3_sessions_capacity)        \
  X(test_infra_s3_sessions_pict)            \
  X(test_infra_s3_control_admission)        \
  X(test_infra_s3_control_hostile)          \
  X(test_infra_s3_edges)                    \
  X(test_infra_s3_cli)

/* --- The configuration --- */

static bool s3_parse(const char *doc, femu_config_t *cfg, char *err, size_t err_cap, char *notes) {
  if (notes != NULL) notes[0] = '\0';
  err[0] = '\0';
  return femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", cfg, notes != NULL ? ci_collect_note : NULL, notes,
                           err, err_cap);
}

/* `daemon.databasePort` and `daemon.pubsubPort` (reference `config.rs` 5450-5457): naming one sets and enables it;
 * the bounds and the messages are those of every daemon port. */
static FEMU_TEST_NOINLINE void test_infra_s3_config_ports(void) {
  femu_config_t cfg;
  char err[256], notes[4096];
  CHECK(s3_parse("{\"schemaVersion\":1}", &cfg, err, sizeof(err), notes));
  CHECK(!cfg.has_database_port && !cfg.has_pubsub_port && cfg.database_port == 0U && cfg.pubsub_port == 0U);
  CHECK(notes[0] == '\0');
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"daemon\":{\"databasePort\":9001,\"pubsubPort\":8086}}", &cfg, err, sizeof(err),
                 notes));
  CHECK(cfg.has_database_port && cfg.database_port == 9001U && cfg.has_pubsub_port && cfg.pubsub_port == 8086U);
  CHECK(!cfg.has_http_port && !cfg.has_firestore_port && !cfg.has_storage_port && !cfg.has_functions_port);
  CHECK(notes[0] == '\0'); /* read, so no longer noted as ignored */
  femu_config_destroy(&cfg);
  /* One without the other, and the two ends of the range (0 asks the OS for a port and still enables). */
  CHECK(s3_parse("{\"schemaVersion\":1,\"daemon\":{\"databasePort\":0}}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.has_database_port && cfg.database_port == 0U && !cfg.has_pubsub_port);
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"daemon\":{\"pubsubPort\":65535}}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.has_pubsub_port && cfg.pubsub_port == 65535U && !cfg.has_database_port);
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"daemon\":{\"databasePort\":65535,\"pubsubPort\":0}}", &cfg, err, sizeof(err),
                 notes));
  CHECK(cfg.database_port == 65535U && cfg.has_pubsub_port && cfg.pubsub_port == 0U);
  femu_config_destroy(&cfg);
  /* The other daemon ports keep their own fields. */
  CHECK(s3_parse("{\"schemaVersion\":1,\"daemon\":{\"httpPort\":1,\"firestorePort\":2,\"storagePort\":3,"
                 "\"functionsPort\":4,\"pubsubPort\":5,\"databasePort\":6}}",
                 &cfg, err, sizeof(err), notes));
  CHECK(cfg.http_port == 1U && cfg.firestore_port == 2U && cfg.storage_port == 3U && cfg.functions_port == 4U &&
        cfg.pubsub_port == 5U && cfg.database_port == 6U);
  femu_config_destroy(&cfg);

  static const struct {
    const char *doc;
    const char *error;
  } k_bad[] = {
      {"{\"schemaVersion\":1,\"daemon\":{\"databasePort\":\"x\"}}", "daemon.databasePort must be an integer, found a string"},
      {"{\"schemaVersion\":1,\"daemon\":{\"databasePort\":-1}}", "daemon.databasePort must be at least 0"},
      {"{\"schemaVersion\":1,\"daemon\":{\"databasePort\":65536}}", "daemon.databasePort must be at most 65535"},
      {"{\"schemaVersion\":1,\"daemon\":{\"pubsubPort\":1.5}}", "daemon.pubsubPort must be an integer, found a number"},
      {"{\"schemaVersion\":1,\"daemon\":{\"pubsubPort\":65536}}", "daemon.pubsubPort must be at most 65535"},
      {"{\"schemaVersion\":1,\"daemon\":{\"pubsubPort\":-1}}", "daemon.pubsubPort must be at least 0"},
      {"{\"schemaVersion\":1,\"daemon\":{\"pubsubPort\":null}}", "daemon.pubsubPort must be an integer, found null"},
      /* The reference checks integer bounds in schema key order. */
      {"{\"schemaVersion\":1,\"daemon\":{\"pubsubPort\":-1,\"databasePort\":65536}}", "daemon.databasePort must be at most 65535"},
      {"{\"schemaVersion\":1,\"daemon\":{\"functionsPort\":-1,\"pubsubPort\":-1}}", "daemon.functionsPort must be at least 0"},
  };
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    CHECK(!s3_parse(k_bad[i].doc, &cfg, err, sizeof(err), NULL));
    if (strcmp(err, k_bad[i].error) != 0) fprintf(stderr, "ports %zu: %s\n", i, err);
    CHECK(strcmp(err, k_bad[i].error) == 0);
  }
  CHECK(!s3_parse("{\"schemaVersion\":1,\"daemon\":{\"httpPort\":65536},\"functions\":{\"isolation\":\"codebase\"}}",
                  &cfg, err, sizeof(err), notes));
  CHECK(strcmp(err, "daemon.httpPort must be at most 65535") == 0 && notes[0] == '\0');
  /* TOML reads the same keys. */
  err[0] = '\0';
  CHECK(femu_config_parse(femu_slice_from_cstr("schemaVersion = 1\n[daemon]\ndatabasePort = 9100\npubsubPort = 8185\n"),
                          true, "t.toml", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.has_database_port && cfg.database_port == 9100U && cfg.has_pubsub_port && cfg.pubsub_port == 8185U);
  femu_config_destroy(&cfg);
}

/* `database.defaultAccess` (reference `parse_database` 5789-5815) and how the capability manifest reports it. */
static FEMU_TEST_NOINLINE void test_infra_s3_config_database(void) {
  femu_config_t cfg;
  char err[256], notes[4096];
  const uint32_t bit = 1U << (unsigned)FEMU_DEVDEF_DATABASE_DEFAULT_ACCESS;
  CHECK(s3_parse("{\"schemaVersion\":1,\"database\":{}}", &cfg, err, sizeof(err), notes));
  CHECK(!cfg.profile.database_default_access_locked && (cfg.profile.explicit_keys & bit) == 0U && notes[0] == '\0');
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"profile\":\"emulator\",\"database\":{\"defaultAccess\":\"open\"}}", &cfg, err,
                 sizeof(err), notes));
  CHECK(!cfg.profile.database_default_access_locked && cfg.profile.explicit_keys == bit && notes[0] == '\0');
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"profile\":\"strict\",\"database\":{\"defaultAccess\":\"locked\"}}", &cfg, err,
                 sizeof(err), notes));
  CHECK(cfg.profile.database_default_access_locked && cfg.profile.explicit_keys == bit);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  femu_slice_t manifest;
  CHECK(femu_profile_development_defaults_json(&cfg.profile, &arena, &manifest));
  static const char k_locked[] = "{\"key\":\"database.defaultAccess\",\"source\":\"explicit\",\"value\":\"locked\"}";
  CHECK(memmem(manifest.ptr, manifest.len, k_locked, sizeof(k_locked) - 1U) != NULL);
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"locked\"}}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.profile.kind == FEMU_PROFILE_STRICT && cfg.profile.database_default_access_locked);
  femu_config_destroy(&cfg);

  /* `productionExact` locks it; an explicit `open` wins over that. */
  CHECK(s3_parse("{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.profile.database_default_access_locked && (cfg.profile.explicit_keys & bit) == 0U);
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,\"database\":{\"defaultAccess\":"
                 "\"open\"}}",
                 &cfg, err, sizeof(err), notes));
  CHECK(!cfg.profile.database_default_access_locked && (cfg.profile.explicit_keys & bit) != 0U);
  femu_arena_reset_state(&arena);
  CHECK(femu_profile_development_defaults_json(&cfg.profile, &arena, &manifest));
  static const char k_open[] = "{\"key\":\"database.defaultAccess\",\"source\":\"explicit\",\"value\":\"open\"}";
  CHECK(memmem(manifest.ptr, manifest.len, k_open, sizeof(k_open) - 1U) != NULL);
  femu_config_destroy(&cfg);
  femu_arena_destroy(&arena);

  static const struct {
    const char *doc;
    const char *error;
  } k_bad[] = {
      {"{\"schemaVersion\":1,\"database\":1}", "database must be an object"},
      {"{\"schemaVersion\":1,\"database\":[]}", "database must be an object"},
      {"{\"schemaVersion\":1,\"database\":null}", "database must be an object"},
      {"{\"schemaVersion\":1,\"database\":{\"other\":1}}", "database: unknown key \"other\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"open\",\"x\":1}}", "database: unknown key \"x\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccesss\":\"open\"}}", "database: unknown key \"defaultAccesss\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAcces\":\"open\"}}", "database: unknown key \"defaultAcces\""},
      {"{\"schemaVersion\":1,\"database\":{\"a\\u0001b\":1}}", "database: unknown key \"a\\u{1}b\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"closed\"}}", "database.defaultAccess must be \"open\" or \"locked\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"Open\"}}", "database.defaultAccess must be \"open\" or \"locked\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"lockedd\"}}", "database.defaultAccess must be \"open\" or \"locked\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"\"}}", "database.defaultAccess must be \"open\" or \"locked\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccess\":1}}", "database.defaultAccess must be \"open\" or \"locked\""},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccess\":null}}", "database.defaultAccess must be \"open\" or \"locked\""},
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"database\":{\"defaultAccess\":\"locked\"}}",
       "database.defaultAccess \"locked\" requires the strict profile"},
  };
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    CHECK(!s3_parse(k_bad[i].doc, &cfg, err, sizeof(err), NULL));
    if (strcmp(err, k_bad[i].error) != 0) fprintf(stderr, "database %zu: %s\n", i, err);
    CHECK(strcmp(err, k_bad[i].error) == 0);
  }
}

/* The `pubsub` section (reference `parse_pubsub` 5841-5927). */
static FEMU_TEST_NOINLINE void test_infra_s3_config_pubsub(void) {
  femu_config_t cfg;
  char err[256], notes[4096];
  const uint32_t bit = 1U << (unsigned)FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION;
  CHECK(s3_parse("{\"schemaVersion\":1}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.pubsub_push_minimum_redelivery_interval_millis == 0 && !cfg.pubsub_rest_negative_cache_production);
  CHECK(cfg.pubsub_local_bearer_token == NULL && cfg.pubsub_project_numbers == NULL &&
        cfg.pubsub_project_number_count == 0U && cfg.pubsub_storage == NULL);
  CHECK(!cfg.profile.pubsub_dead_letter_iam && !cfg.profile.pubsub_dead_letter_from_project_numbers);
  CHECK(cfg.require_demo_prefix && !cfg.has_require_demo_prefix);
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"pubsub\":{}}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.pubsub_storage == NULL && notes[0] == '\0');
  femu_config_destroy(&cfg);

  /* Everything at once, under the strict profile. */
  CHECK(s3_parse("{\"schemaVersion\":1,\"profile\":\"strict\",\"pubsub\":{\"authentication\":{\"localBearerToken\":"
                 "\"fixture-token\"},\"deadLetterAuthorization\":\"implicit\",\"restNegativeCache\":\"production\","
                 "\"projectNumbers\":{\"demo-b\":\"12345678901234567890\",\"Demo/..\":\"7\",\"a\":\"1\"},"
                 "\"pushMinimumRedeliveryIntervalMillis\":600000}}",
                 &cfg, err, sizeof(err), notes) == false);
  CHECK(strcmp(err, "pubsub.projectNumbers contains an invalid project ID") == 0);
  CHECK(cfg.pubsub_storage == NULL && cfg.pubsub_local_bearer_token == NULL); /* a failed parse owns nothing */
  CHECK(s3_parse("{\"schemaVersion\":1,\"profile\":\"strict\",\"pubsub\":{\"authentication\":{\"localBearerToken\":"
                 "\"fixture-token\"},\"deadLetterAuthorization\":\"implicit\",\"restNegativeCache\":\"production\","
                 "\"projectNumbers\":{\"demo-b\":\"12345678901234567890\",\"Demo\":\"7\",\"a\":\"1\"},"
                 "\"pushMinimumRedeliveryIntervalMillis\":600000}}",
                 &cfg, err, sizeof(err), notes));
  CHECK(notes[0] == '\0');
  CHECK(cfg.pubsub_local_bearer_token != NULL && strcmp(cfg.pubsub_local_bearer_token, "fixture-token") == 0);
  CHECK(cfg.pubsub_rest_negative_cache_production && cfg.pubsub_push_minimum_redelivery_interval_millis == 600000);
  /* Explicit `implicit` wins over the numbers. */
  CHECK(!cfg.profile.pubsub_dead_letter_iam && !cfg.profile.pubsub_dead_letter_from_project_numbers &&
        cfg.profile.explicit_keys == bit);
  CHECK(cfg.pubsub_project_number_count == 3U);
  /* Sorted by project, as the reference's map keeps them; values as written. */
  CHECK(femu_slice_eq(cfg.pubsub_project_numbers[0].project, femu_slice_from_cstr("Demo")) &&
        femu_slice_eq(cfg.pubsub_project_numbers[0].number, femu_slice_from_cstr("7")));
  CHECK(femu_slice_eq(cfg.pubsub_project_numbers[1].project, femu_slice_from_cstr("a")) &&
        femu_slice_eq(cfg.pubsub_project_numbers[1].number, femu_slice_from_cstr("1")));
  CHECK(femu_slice_eq(cfg.pubsub_project_numbers[2].project, femu_slice_from_cstr("demo-b")) &&
        femu_slice_eq(cfg.pubsub_project_numbers[2].number, femu_slice_from_cstr("12345678901234567890")));
  femu_config_destroy(&cfg);
  CHECK(cfg.pubsub_storage == NULL && cfg.pubsub_local_bearer_token == NULL && cfg.pubsub_project_numbers == NULL &&
        cfg.pubsub_project_number_count == 0U);

  /* `deadLetterAuthorization`: explicit, derived from the numbers (strict only, non-empty only), or the profile's. */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  femu_slice_t manifest;
  static const struct {
    const char *doc;
    bool iam;
    bool derived;
    bool is_explicit;
    const char *row;
  } k_dead[] = {
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"pubsub\":{\"deadLetterAuthorization\":\"iam\"}}", true, false, true,
       "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"explicit\",\"value\":\"iam\"}"},
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"pubsub\":{\"deadLetterAuthorization\":\"implicit\"}}", false, false,
       true, "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"explicit\",\"value\":\"implicit\"}"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"123456789\"}}}", true,
       true, false,
       "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"derived from pubsub.projectNumbers\",\"value\":\"iam\"}"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"pubsub\":{\"projectNumbers\":{}}}", false, false, false,
       "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"}"},
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"123456789\"}}}", false,
       false, false, "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"default\",\"value\":\"implicit\"}"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"1\"},"
       "\"deadLetterAuthorization\":\"implicit\"}}",
       false, false, true, "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"explicit\",\"value\":\"implicit\"}"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true}", true, false, false,
       "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"productionExact\",\"value\":\"iam\"}"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,\"pubsub\":{\"projectNumbers\":{\"p\":\"1\"}}}",
       true, true, false,
       "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"derived from pubsub.projectNumbers\",\"value\":\"iam\"}"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,\"pubsub\":{\"deadLetterAuthorization\":"
       "\"implicit\"}}",
       false, false, true, "{\"key\":\"pubsub.deadLetterAuthorization\",\"source\":\"explicit\",\"value\":\"implicit\"}"},
  };
  for (size_t i = 0U; i < sizeof(k_dead) / sizeof(k_dead[0]); i++) {
    CHECK(s3_parse(k_dead[i].doc, &cfg, err, sizeof(err), notes));
    if (cfg.profile.pubsub_dead_letter_iam != k_dead[i].iam) fprintf(stderr, "dead letter %zu\n", i);
    CHECK(cfg.profile.pubsub_dead_letter_iam == k_dead[i].iam);
    CHECK(cfg.profile.pubsub_dead_letter_from_project_numbers == k_dead[i].derived);
    CHECK(((cfg.profile.explicit_keys & bit) != 0U) == k_dead[i].is_explicit);
    femu_arena_reset_state(&arena);
    CHECK(femu_profile_development_defaults_json(&cfg.profile, &arena, &manifest));
    if (memmem(manifest.ptr, manifest.len, k_dead[i].row, strlen(k_dead[i].row)) == NULL) {
      fprintf(stderr, "dead letter row %zu: %.*s\n", i, (int)manifest.len, (const char *)manifest.ptr);
    }
    CHECK(memmem(manifest.ptr, manifest.len, k_dead[i].row, strlen(k_dead[i].row)) != NULL);
    femu_config_destroy(&cfg);
  }
  femu_arena_destroy(&arena);

  /* The redelivery interval: 0 and the largest are taken. */
  CHECK(s3_parse("{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":0}}", &cfg, err, sizeof(err),
                 notes));
  CHECK(cfg.pubsub_push_minimum_redelivery_interval_millis == 0);
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":2500}}", &cfg, err,
                 sizeof(err), notes));
  CHECK(cfg.pubsub_push_minimum_redelivery_interval_millis == 2500);
  femu_config_destroy(&cfg);
  /* `restNegativeCache` `off` is accepted under either profile and stays off. */
  CHECK(s3_parse("{\"schemaVersion\":1,\"pubsub\":{\"restNegativeCache\":\"off\"}}", &cfg, err, sizeof(err), notes));
  CHECK(!cfg.pubsub_rest_negative_cache_production);
  femu_config_destroy(&cfg);
  /* The project number: 1 and 20 digits are the ends. */
  CHECK(s3_parse("{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"p\":\"9\"}}}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.pubsub_project_number_count == 1U &&
        femu_slice_eq(cfg.pubsub_project_numbers[0].number, femu_slice_from_cstr("9")));
  femu_config_destroy(&cfg);
  /* A 255-byte project ID is the longest Pub/Sub takes. */
  char doc[640];
  size_t n = (size_t)snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"");
  memset(doc + n, 'p', 255U);
  n += 255U;
  memcpy(doc + n, "\":\"1\"}}}", 9U);
  CHECK(s3_parse(doc, &cfg, err, sizeof(err), notes));
  CHECK(cfg.pubsub_project_numbers[0].project.len == 255U);
  femu_config_destroy(&cfg);
  n = (size_t)snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"");
  memset(doc + n, 'p', 256U);
  n += 256U;
  memcpy(doc + n, "\":\"1\"}}}", 9U);
  CHECK(!s3_parse(doc, &cfg, err, sizeof(err), notes));
  CHECK(strcmp(err, "pubsub.projectNumbers contains an invalid project ID") == 0);

  /* `projects.requireDemoPrefix`. */
  CHECK(s3_parse("{\"schemaVersion\":1,\"projects\":{\"requireDemoPrefix\":false}}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.has_require_demo_prefix && !cfg.require_demo_prefix && notes[0] == '\0');
  femu_config_destroy(&cfg);
  CHECK(s3_parse("{\"schemaVersion\":1,\"projects\":{\"requireDemoPrefix\":true}}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.has_require_demo_prefix && cfg.require_demo_prefix);
  femu_config_destroy(&cfg);
  CHECK(!s3_parse("{\"schemaVersion\":1,\"projects\":{\"requireDemoPrefix\":1}}", &cfg, err, sizeof(err), notes));
  CHECK(strcmp(err, "projects.requireDemoPrefix must be a boolean, found an integer") == 0);
  CHECK(!s3_parse("{\"schemaVersion\":1,\"projects\":{\"requireDemoPrefix\":\"true\"}}", &cfg, err, sizeof(err), notes));
  CHECK(strcmp(err, "projects.requireDemoPrefix must be a boolean, found a string") == 0);
}

/* The refusals of the `pubsub` section, with the reference's wording and reading order (`fireemu capabilities
 * --config`, 0.79.0). The bearer token is never repeated in a message. */
static FEMU_TEST_NOINLINE void test_infra_s3_config_refusals(void) {
  static const struct {
    const char *doc;
    const char *error;
  } k_bad[] = {
      {"{\"schemaVersion\":1,\"pubsub\":1}", "pubsub must be an object, found an integer"},
      {"{\"schemaVersion\":1,\"pubsub\":[]}", "pubsub must be an object, found an array"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"x\":1}}", "unknown config key pubsub.x"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":1}}", "pubsub.authentication must be an object"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":[]}}", "pubsub.authentication must be an object"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{}}}",
       "pubsub.authentication.localBearerToken must be a nonempty string"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"x\":1}}}", "unknown config key pubsub.authentication.x"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":\"\"}}}",
       "pubsub.authentication.localBearerToken must be a nonempty string"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":7}}}",
       "pubsub.authentication.localBearerToken must be a nonempty string"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":\"s3-secret\",\"unknown\":true}}}",
       "unknown config key pubsub.authentication.unknown"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"deadLetterAuthorization\":\"x\"}}",
       "pubsub.deadLetterAuthorization must be \"implicit\" or \"iam\""},
      {"{\"schemaVersion\":1,\"pubsub\":{\"deadLetterAuthorization\":\"IAM\"}}",
       "pubsub.deadLetterAuthorization must be \"implicit\" or \"iam\""},
      {"{\"schemaVersion\":1,\"pubsub\":{\"deadLetterAuthorization\":1}}",
       "pubsub.deadLetterAuthorization must be \"implicit\" or \"iam\""},
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"pubsub\":{\"deadLetterAuthorization\":\"iam\"}}",
       "pubsub.deadLetterAuthorization \"iam\" requires the strict profile"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"restNegativeCache\":\"invalid\"}}",
       "pubsub.restNegativeCache must be \"off\" or \"production\""},
      {"{\"schemaVersion\":1,\"pubsub\":{\"restNegativeCache\":null}}",
       "pubsub.restNegativeCache must be \"off\" or \"production\""},
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"pubsub\":{\"restNegativeCache\":\"production\"}}",
       "pubsub.restNegativeCache \"production\" requires the strict profile"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":[]}}", "pubsub.projectNumbers must be an object"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"bad/project\":\"123\"}}}",
       "pubsub.projectNumbers contains an invalid project ID"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"\":\"12\"}}}",
       "pubsub.projectNumbers contains an invalid project ID"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"a\\u0001b\":\"12\"}}}",
       "pubsub.projectNumbers contains an invalid project ID"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"a\\nb\":\"12\"}}}",
       "pubsub.projectNumbers contains an invalid project ID"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"0123\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"0\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":123}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"123456789012345678901\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"12a\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"1/\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"1:\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-iam\":\"+1\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"ok\":\"1\",\"zz\":\"1\\u0000\"}}}",
       "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":-1}}",
       "pubsub.pushMinimumRedeliveryIntervalMillis must be a non-negative integer"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":\"100\"}}",
       "pubsub.pushMinimumRedeliveryIntervalMillis must be a non-negative integer"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":1.5}}",
       "pubsub.pushMinimumRedeliveryIntervalMillis must be a non-negative integer"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":600001}}",
       "pubsub.pushMinimumRedeliveryIntervalMillis must not exceed 600000"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":9223372036854775807}}",
       "pubsub.pushMinimumRedeliveryIntervalMillis must not exceed 600000"},
      /* The reading order: authentication, deadLetterAuthorization, restNegativeCache, projectNumbers, the interval;
       * `pubsub` before `database`, both after `eventarc` and before `hosting`. */
      {"{\"schemaVersion\":1,\"pubsub\":{\"deadLetterAuthorization\":\"x\",\"restNegativeCache\":\"y\","
       "\"authentication\":1,\"projectNumbers\":1,\"pushMinimumRedeliveryIntervalMillis\":-1}}",
       "pubsub.authentication must be an object"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"deadLetterAuthorization\":\"x\",\"restNegativeCache\":\"y\","
       "\"projectNumbers\":1,\"pushMinimumRedeliveryIntervalMillis\":-1}}",
       "pubsub.deadLetterAuthorization must be \"implicit\" or \"iam\""},
      {"{\"schemaVersion\":1,\"pubsub\":{\"restNegativeCache\":\"y\",\"projectNumbers\":1,"
       "\"pushMinimumRedeliveryIntervalMillis\":-1}}",
       "pubsub.restNegativeCache must be \"off\" or \"production\""},
      {"{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":1,\"pushMinimumRedeliveryIntervalMillis\":-1}}",
       "pubsub.projectNumbers must be an object"},
      {"{\"schemaVersion\":1,\"pubsub\":{\"x\":1},\"database\":1}", "unknown config key pubsub.x"},
      {"{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"closed\"},\"pubsub\":{\"restNegativeCache\":\"y\"}}",
       "pubsub.restNegativeCache must be \"off\" or \"production\""},
      {"{\"schemaVersion\":1,\"eventarc\":{\"zz\":1},\"pubsub\":{\"restNegativeCache\":\"y\"}}",
       "unknown config key eventarc.zz"},
      {"{\"schemaVersion\":1,\"hosting\":{\"zz\":1},\"database\":{\"defaultAccess\":\"zz\"}}",
       "database.defaultAccess must be \"open\" or \"locked\""},
      {"{\"schemaVersion\":1,\"hosting\":{\"zz\":1},\"database\":{}}", "hosting: unknown key \"zz\""},
  };
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    femu_config_t cfg;
    char err[256];
    CHECK(!s3_parse(k_bad[i].doc, &cfg, err, sizeof(err), NULL));
    if (strcmp(err, k_bad[i].error) != 0) fprintf(stderr, "pubsub %zu: %s\n", i, err);
    CHECK(strcmp(err, k_bad[i].error) == 0);
    CHECK(strstr(err, "s3-secret") == NULL);
    CHECK(cfg.pubsub_storage == NULL && cfg.pubsub_local_bearer_token == NULL && cfg.pubsub_project_numbers == NULL);
  }
  /* Only unimplemented settings are noted. */
  femu_config_t cfg;
  char err[256], notes[4096];
  CHECK(!s3_parse("{\"schemaVersion\":1,\"eventarc\":{\"authentication\":1}}", &cfg, err, sizeof(err), NULL));
  CHECK(s3_parse("{\"schemaVersion\":1,\"eventarc\":{\"authentication\":\"production\"},\"hosting\":{\"cacheControl\":\"production\"},"
                 "\"pubsub\":{},\"database\":{},\"trace\":{\"enabled\":true}}",
                 &cfg, err, sizeof(err), notes));
  CHECK(cfg.profile.eventarc_authentication_production);
  CHECK(cfg.profile.hosting_cache_control_production);
  CHECK(strcmp(notes, "trace.enabled is not implemented by fireemu and is ignored\n") == 0);
  femu_config_destroy(&cfg);
}

/* --- firebase.json `emulators` --- */

static FEMU_TEST_NOINLINE void test_infra_s3_firebase_json_emulators(void) {
  static femu_firebase_json_t fb;
  char err[256] = {0}, notes[4096] = {0};
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{}"), "firebase.json", "/w", &fb, ci_collect_note, notes, err,
                                 sizeof(err)));
  CHECK(!fb.has_database && !fb.has_pubsub && !fb.has_database_port && !fb.has_pubsub_port);
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{}}"), "firebase.json", "/w", &fb,
                                 ci_collect_note, notes, err, sizeof(err)));
  CHECK(!fb.has_database && !fb.has_pubsub && notes[0] == '\0');
  CHECK(!femu_firebase_json_parse(
      femu_slice_from_cstr("{\"emulators\":{\"auth\":{\"host\":\"0.0.0.0\"}}}"),
      "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "only loopback hosts are accepted") != NULL);
  CHECK(femu_firebase_json_parse(
      femu_slice_from_cstr("{\"emulators\":{\"database\":{\"port\":9123,\"host\":\"127.0.0.1\"},\"pubsub\":{}}}"),
      "firebase.json", "/w", &fb, ci_collect_note, notes, err, sizeof(err)));
  CHECK(fb.has_database && fb.has_database_port && fb.database_port == 9123U);
  CHECK(strcmp(fb.hosts.database, "127.0.0.1") == 0);
  CHECK(fb.has_pubsub && !fb.has_pubsub_port && fb.pubsub_port == 0U && notes[0] == '\0');
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"pubsub\":{\"port\":65535}}}"), "firebase.json",
                                 "/w", &fb, ci_collect_note, notes, err, sizeof(err)));
  CHECK(!fb.has_database && fb.has_pubsub && fb.has_pubsub_port && fb.pubsub_port == 65535U);
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"database\":{\"port\":0}}}"), "firebase.json",
                                 "/w", &fb, ci_collect_note, notes, err, sizeof(err)));
  CHECK(fb.has_database && fb.has_database_port && fb.database_port == 0U && !fb.has_pubsub);
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"hub\":{\"host\":\"::1\",\"port\":4401}}}"),
                                 "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.has_hub && fb.has_hub_port && fb.hub_port == 4401U && !strcmp(fb.hosts.hub, "::1"));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":[{\"rules\":\"a.json\",\"instance\":\"alpha\"},"
                                                     "{\"rules\":\"/b.json\",\"instance\":\"ignored\",\"target\":\"blue\"}],"
                                                     "\"emulators\":{\"ui\":{\"host\":\"::1\"}}}"),
                                 "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!strcmp(fb.hosts.ui, "::1") && fb.rtdb_count == 2U);
  CHECK(!strcmp(fb.rtdb[0].rules, "/w/a.json") && !strcmp(fb.rtdb[0].name, "alpha") && !fb.rtdb[0].target);
  CHECK(!strcmp(fb.rtdb[1].rules, "/b.json") && !strcmp(fb.rtdb[1].name, "blue") && fb.rtdb[1].target);
  char directory[] = "/tmp/femu-rtdb-XXXXXX", rc[128], json[128], project[64];
  CHECK(mkdtemp(directory));
  snprintf(rc, sizeof(rc), "%s/.firebaserc", directory);
  snprintf(json, sizeof(json), "%s/firebase.json", directory);
  static femu_rtdb_bindings_t bindings;
  femu_slice_t empty = femu_slice_from_cstr("");
  CHECK(!femu_firebase_json_resolve_startup(json, &fb, false, "demo-test", empty, project, sizeof(project), NULL,
                                            &bindings, err, sizeof(err)));
  CHECK(strstr(err, "Deploy target blue not configured"));
  FILE *fp = fopen(rc, "w");
  CHECK(fp && fputs("{\"targets\":{\"demo-test\":{\"database\":{\"blue\":[\"alpha\",\"beta\"]}}}}", fp) >= 0 && fclose(fp) == 0);
  CHECK(femu_firebase_json_resolve_startup(json, &fb, false, "demo-test", empty, project, sizeof(project), NULL,
                                           &bindings, err, sizeof(err)));
  CHECK(bindings.count == 3U && !strcmp(bindings.items[0].instance, "alpha") && !strcmp(bindings.items[0].path, "/w/a.json"));
  CHECK(!strcmp(bindings.items[1].instance, "alpha") && !strcmp(bindings.items[1].path, "/b.json"));
  CHECK(!strcmp(bindings.items[2].instance, "beta") && !strcmp(bindings.items[2].path, "/b.json"));
  CHECK(unlink(rc) == 0 && rmdir(directory) == 0);
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":{\"rules\":\"db.json\",\"instance\":\"ignored\"}}"),
                                 "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.has_database && !fb.has_database_port);
  CHECK(fb.rtdb_count == 1U && fb.rtdb[0].use_default && !strcmp(fb.rtdb[0].rules, "/w/db.json"));
  CHECK(femu_firebase_json_resolve_startup(json, &fb, false, "demo-test", empty, project, sizeof(project), NULL,
                                           &bindings, err, sizeof(err)));
  CHECK(bindings.count == 1U && !strcmp(bindings.items[0].instance, "demo-test-default-rtdb"));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"hub\":{\"host\":\"0.0.0.0\"}}}"),
                                  "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
  /* The other entries are named once each, in key order. */
  notes[0] = '\0';
  CHECK(femu_firebase_json_parse(
      femu_slice_from_cstr("{\"emulators\":{\"ui\":{\"enabled\":true},\"firestore\":{\"port\":8080},\"database\":{},"
                           "\"singleProjectMode\":true}}"),
      "firebase.json", "/w", &fb, ci_collect_note, notes, err, sizeof(err)));
  CHECK(fb.has_firestore_port && fb.firestore_port == 8080U);
  CHECK(fb.has_ui && fb.has_ui_enabled && fb.ui_enabled);
  CHECK(notes[0] == '\0');
  CHECK(fb.has_database && !fb.has_database_port);
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"unknownProduct\":true}}"),
                                 "firebase.json", "/w", &fb, ci_collect_note, notes, err, sizeof(err)));
  CHECK(strstr(notes, "emulators.unknownProduct") != NULL);

  CHECK(femu_firebase_json_parse(
      femu_slice_from_cstr("{\"emulators\":{\"auth\":{\"port\":0},\"firestore\":{\"host\":\"localhost\"},"
                           "\"functions\":{\"port\":65535},\"database\":{\"port\":\"9000\"}}}"),
      "firebase.json", "/w", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.has_http_port && fb.http_port == 0U);
  CHECK(!fb.has_firestore_port && fb.has_functions_port && fb.functions_port == 65535U);
  CHECK(fb.has_database_port && fb.database_port == 9000U);

  static const struct {
    const char *doc;
    const char *error;
  } k_bad[] = {
      {"{\"emulators\":1}", "firebase.json: emulators must be an object"},
      {"{\"emulators\":[]}", "firebase.json: emulators must be an object"},
      {"{\"emulators\":{\"database\":1}}", "firebase.json: emulators.database must be an object"},
      {"{\"emulators\":{\"pubsub\":[]}}", "firebase.json: emulators.pubsub must be an object"},
      {"{\"emulators\":{\"database\":{\"host\":1}}}", "firebase.json: emulators.database.host must be a string"},
      {"{\"emulators\":{\"pubsub\":{\"host\":null,\"port\":1}}}", "firebase.json: emulators.pubsub.host must be a string"},
      {"{\"emulators\":{\"database\":{\"port\":\"9000x\"}}}",
       "firebase.json: emulators.database.port must be an integer from 0 to 65535"},
      {"{\"emulators\":{\"database\":{\"port\":\"+9000\"}}}",
       "firebase.json: emulators.database.port must be an integer from 0 to 65535"},
      {"{\"emulators\":{\"database\":{\"port\":\"65536\"}}}",
       "firebase.json: emulators.database.port must be an integer from 0 to 65535"},
      {"{\"emulators\":{\"database\":{\"port\":-1}}}",
       "firebase.json: emulators.database.port must be an integer from 0 to 65535"},
      {"{\"emulators\":{\"database\":{\"port\":65536}}}",
       "firebase.json: emulators.database.port must be an integer from 0 to 65535"},
      {"{\"emulators\":{\"pubsub\":{\"port\":1.5}}}",
       "firebase.json: emulators.pubsub.port must be an integer from 0 to 65535"},
      {"{\"emulators\":{\"pubsub\":{\"port\":65536}}}",
       "firebase.json: emulators.pubsub.port must be an integer from 0 to 65535"},
      {"{\"emulators\":{\"pubsub\":{\"port\":-1}}}",
       "firebase.json: emulators.pubsub.port must be an integer from 0 to 65535"},
      {"{\"emulators\":{\"pubsub\":{\"port\":99999999999999999999}}}",
       "firebase.json: emulators.pubsub.port must be an integer from 0 to 65535"},
      /* `database` is read before `pubsub` (key order). */
      {"{\"emulators\":{\"pubsub\":1,\"database\":2}}", "firebase.json: emulators.database must be an object"},
  };
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    memset(&fb, 0xA5, sizeof(fb));
    CHECK(!femu_firebase_json_parse(femu_slice_from_cstr(k_bad[i].doc), "firebase.json", "/w", &fb, NULL, NULL, err,
                                    sizeof(err)));
    if (strcmp(err, k_bad[i].error) != 0) fprintf(stderr, "emulators %zu: %s\n", i, err);
    CHECK(strcmp(err, k_bad[i].error) == 0);
    CHECK(!fb.has_database && !fb.has_pubsub && !fb.has_database_port && !fb.has_pubsub_port); /* cleared */
  }
}

/* --- Which products start --- */

static FEMU_TEST_NOINLINE void test_infra_s3_selection(void) {
  CHECK(strcmp(femu_product_name(FEMU_PRODUCT_DATABASE), "database") == 0);
  CHECK(strcmp(femu_product_name(FEMU_PRODUCT_PUBSUB), "pubsub") == 0);
  CHECK(strcmp(femu_product_name(FEMU_PRODUCT_TASKS), "tasks") == 0);
  CHECK(femu_product_default_port(FEMU_PRODUCT_TASKS) == 9499U);
  CHECK(strcmp(femu_product_env_name(FEMU_PRODUCT_TASKS), "CLOUD_TASKS_EMULATOR_HOST") == 0);
  CHECK(femu_product_name(FEMU_PRODUCT_COUNT) == NULL && femu_product_name((femu_product_id_t)-1) == NULL);
  CHECK(femu_product_default_port(FEMU_PRODUCT_DATABASE) == 9000U && femu_product_default_port(FEMU_PRODUCT_PUBSUB) == 8085U);
  CHECK(femu_product_default_port(FEMU_PRODUCT_COUNT) == 0U);
  CHECK(strcmp(femu_product_env_name(FEMU_PRODUCT_DATABASE), "FIREBASE_DATABASE_EMULATOR_HOST") == 0);
  CHECK(strcmp(femu_product_env_name(FEMU_PRODUCT_PUBSUB), "PUBSUB_EMULATOR_HOST") == 0);
  CHECK(femu_product_env_name(FEMU_PRODUCT_COUNT) == NULL);
  CHECK(femu_product_ops(FEMU_PRODUCT_COUNT) == NULL && !femu_product_is_placeholder(FEMU_PRODUCT_COUNT));
  for (int id = 0; id < (int)FEMU_PRODUCT_COUNT; id++) {
    const femu_product_ops_t *ops = femu_product_ops((femu_product_id_t)id);
    CHECK(ops != NULL && strcmp(ops->name, femu_product_name((femu_product_id_t)id)) == 0);
  }
  CHECK(strcmp(femu_product_unimplemented_database_ops.name, "database") == 0);
  CHECK(strcmp(femu_product_unimplemented_pubsub_ops.name, "pubsub") == 0);

  /* `--only`. */
  static const struct {
    const char *only;
    bool given, database, pubsub;
  } k_only[] = {
      {NULL, false, false, false},
      {"", true, false, false},
      {"database", true, true, false},
      {"pubsub", true, false, true},
      {"database,pubsub", true, true, true},
      {"pubsub,database", true, true, true},
      {"firestore,auth", true, false, false},
      {" database ,\tpubsub\n", true, true, true},
      {"firestore,,database,", true, true, false},
      {"functions:api,storage:main,pubsub", true, false, true},
      {",", true, false, false},
  };
  for (size_t i = 0U; i < sizeof(k_only) / sizeof(k_only[0]); i++) {
    femu_product_selection_t sel;
    char err[256] = "untouched";
    memset(&sel, 0xA5, sizeof(sel));
    CHECK(femu_product_selection_parse(k_only[i].only, &sel, err, sizeof(err)));
    if (sel.named[FEMU_PRODUCT_DATABASE] != k_only[i].database || sel.named[FEMU_PRODUCT_PUBSUB] != k_only[i].pubsub) {
      fprintf(stderr, "only %zu\n", i);
    }
    CHECK(sel.given == k_only[i].given && sel.named[FEMU_PRODUCT_DATABASE] == k_only[i].database &&
          sel.named[FEMU_PRODUCT_PUBSUB] == k_only[i].pubsub);
    CHECK(strcmp(err, "untouched") == 0);
  }
  static const char *const unknown[] = {"databases", "databas", "pubsu", "pubsubs", "Database", "data base"};
  femu_product_selection_t sel;
  char err[256];
  for (size_t i = 0U; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
    char list[128], expected[256];
    (void)snprintf(list, sizeof(list), "auth,database,pubsub,tasks,%s", unknown[i]);
    (void)snprintf(expected, sizeof(expected), "--only: unknown service \"%s\" (auth, firestore, storage, functions, eventarc, tasks, pubsub, database, appcheck, hosting)", unknown[i]);
    CHECK(!femu_product_selection_parse(list, &sel, err, sizeof(err)));
    CHECK(strcmp(err, expected) == 0);
    CHECK(!sel.given && sel.appcheck_targets == 0U);
    for (size_t j = 0U; j < FEMU_PRODUCT_COUNT; j++) CHECK(!sel.named[j]);
  }
  /* A qualifier on one of these products is refused (reference `Selection::parse`). */
  CHECK(!femu_product_selection_parse("firestore,database:main", &sel, err, sizeof(err)));
  CHECK(strcmp(err, "--only: \"database\" takes no `:main` qualifier; only `functions:<codebase>` and `storage:<target>` do") == 0);
  CHECK(!sel.given && !sel.named[FEMU_PRODUCT_DATABASE] && !sel.named[FEMU_PRODUCT_PUBSUB]);
  CHECK(!femu_product_selection_parse("pubsub: x ,database", &sel, err, sizeof(err)));
  CHECK(strcmp(err, "--only: \"pubsub\" takes no `: x` qualifier; only `functions:<codebase>` and `storage:<target>` do") == 0);
  CHECK(!femu_product_selection_parse("pubsub:", &sel, err, sizeof(err)));
  CHECK(strcmp(err, "--only: \"pubsub\" takes no `:` qualifier; only `functions:<codebase>` and `storage:<target>` do") == 0);
  CHECK(!femu_product_selection_parse("pubsub:a", &sel, NULL, 0U)); /* no room for the message */
  char tiny[12];
  CHECK(!femu_product_selection_parse("pubsub:a", &sel, tiny, sizeof(tiny)) && strcmp(tiny, "--only: \"pu") == 0);

  /* The port request: weakest source first, a source without a port keeps the port. */
  femu_product_port_request_t r;
  femu_product_port_request_init(&r, FEMU_PRODUCT_DATABASE);
  CHECK(!r.configured && r.port == 9000U);
  femu_product_port_request_set(&r, false, 77U);
  CHECK(r.configured && r.port == 9000U);
  femu_product_port_request_set(&r, true, 9001U);
  CHECK(r.configured && r.port == 9001U);
  femu_product_port_request_set(&r, false, 5U);
  CHECK(r.port == 9001U);
  femu_product_port_request_set(&r, true, 0U);
  CHECK(r.configured && r.port == 0U);
  femu_product_port_request_init(&r, FEMU_PRODUCT_PUBSUB);
  CHECK(!r.configured && r.port == 8085U);

  /* Starts: without `--only` when configured; with it when named. */
  femu_product_selection_t none, only_db, only_other;
  CHECK(femu_product_selection_parse(NULL, &none, NULL, 0U));
  CHECK(femu_product_selection_parse("database", &only_db, NULL, 0U));
  CHECK(femu_product_selection_parse("firestore", &only_other, NULL, 0U));
  femu_product_port_request_t off, on;
  femu_product_port_request_init(&off, FEMU_PRODUCT_DATABASE);
  femu_product_port_request_init(&on, FEMU_PRODUCT_DATABASE);
  femu_product_port_request_set(&on, true, 1234U);
  CHECK(!femu_product_starts(&none, FEMU_PRODUCT_DATABASE, &off) && femu_product_starts(&none, FEMU_PRODUCT_DATABASE, &on));
  CHECK(femu_product_starts(&only_db, FEMU_PRODUCT_DATABASE, &off) && femu_product_starts(&only_db, FEMU_PRODUCT_DATABASE, &on));
  CHECK(!femu_product_starts(&only_db, FEMU_PRODUCT_PUBSUB, &on) && !femu_product_starts(&only_other, FEMU_PRODUCT_DATABASE, &on));
  CHECK(!femu_product_starts(&none, FEMU_PRODUCT_COUNT, &on) && !femu_product_starts(&only_db, (femu_product_id_t)-1, &on));

  /* Applying fills only the products that start, and clears what was there. */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled = true;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].port = 1U;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops = &femu_product_unimplemented_database_ops;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].ready_env = "STALE";
  femu_product_port_request_t requests[FEMU_PRODUCT_COUNT];
  femu_product_port_request_init(&requests[FEMU_PRODUCT_DATABASE], FEMU_PRODUCT_DATABASE);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_PUBSUB], FEMU_PRODUCT_PUBSUB);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_TASKS], FEMU_PRODUCT_TASKS);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_EVENTARC], FEMU_PRODUCT_EVENTARC);
  femu_product_port_request_set(&requests[FEMU_PRODUCT_DATABASE], true, 4321U);
  femu_product_ports_apply(&cfg, &none, requests);
  CHECK(cfg.product_ports[FEMU_PRODUCT_DATABASE].enabled && cfg.product_ports[FEMU_PRODUCT_DATABASE].port == 4321U);
  CHECK(cfg.product_ports[FEMU_PRODUCT_DATABASE].ops == femu_product_ops(FEMU_PRODUCT_DATABASE));
  CHECK(strcmp(cfg.product_ports[FEMU_PRODUCT_DATABASE].ready_env, "FIREBASE_DATABASE_EMULATOR_HOST") == 0);
  CHECK(!cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled && cfg.product_ports[FEMU_PRODUCT_PUBSUB].port == 8085U &&
        cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops == NULL && cfg.product_ports[FEMU_PRODUCT_PUBSUB].ready_env == NULL);
  CHECK(!cfg.product_ports[2].enabled && !cfg.product_ports[3].enabled);
  femu_product_selection_t only_ps;
  CHECK(femu_product_selection_parse("pubsub", &only_ps, NULL, 0U));
  femu_product_ports_apply(&cfg, &only_ps, requests);
  CHECK(!cfg.product_ports[FEMU_PRODUCT_DATABASE].enabled && cfg.product_ports[FEMU_PRODUCT_DATABASE].ops == NULL);
  CHECK(cfg.product_ports[FEMU_PRODUCT_DATABASE].port == 4321U);
  CHECK(cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled && cfg.product_ports[FEMU_PRODUCT_PUBSUB].port == 8085U &&
        cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops == femu_product_ops(FEMU_PRODUCT_PUBSUB));
  CHECK(strcmp(cfg.product_ports[FEMU_PRODUCT_PUBSUB].ready_env, "PUBSUB_EMULATOR_HOST") == 0);
}

/* --- A daemon with the two product ports --- */

static void s3_config(femu_server_config_t *cfg, bool database, bool pubsub) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->project_id = "demo-test";
  cfg->pinned_clock = true;
  cfg->clock_start = femu_i128_from_sec_nanos(1700003000LL, 123456789U);
  femu_product_selection_t sel;
  CHECK(femu_product_selection_parse(NULL, &sel, NULL, 0U));
  femu_product_port_request_t requests[FEMU_PRODUCT_COUNT];
  femu_product_port_request_init(&requests[FEMU_PRODUCT_DATABASE], FEMU_PRODUCT_DATABASE);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_PUBSUB], FEMU_PRODUCT_PUBSUB);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_TASKS], FEMU_PRODUCT_TASKS);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_EVENTARC], FEMU_PRODUCT_EVENTARC);
  if (database) femu_product_port_request_set(&requests[FEMU_PRODUCT_DATABASE], true, 0U);
  if (pubsub) femu_product_port_request_set(&requests[FEMU_PRODUCT_PUBSUB], true, 0U);
  femu_product_ports_apply(cfg, &sel, requests);
}

/* One request to `port` on a fresh connection; the response text. */
static const char *s3_send(femu_server_t *srv, uint16_t port, const char *method, const char *path, const char *headers,
                           const void *body, size_t body_len, char *resp, size_t cap) {
  static char req[400000];
  int n = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n%sContent-Length: %zu\r\n\r\n",
                   method, path, (unsigned)port, headers != NULL ? headers : "", body_len);
  CHECK(n > 0 && (size_t)n + body_len < sizeof(req));
  if (body_len > 0U) memcpy(req + n, body, body_len);
  size_t got = loopback_exchange(srv, port, (const uint8_t *)req, (size_t)n + body_len, (uint8_t *)resp, cap);
  resp[got] = '\0';
  return resp;
}

/* The same on the control port, with a JSON text (or no) body. */
static const char *s3_ctl(femu_server_t *srv, const char *method, const char *path, const char *headers, const char *body,
                          char *resp, size_t cap) {
  return s3_send(srv, srv->bound_http_port, method, path, headers, body, body != NULL ? strlen(body) : 0U, resp, cap);
}

/* Whether `resp` is `status` with exactly `body`. */
static bool s3_is(const char *resp, unsigned status, const char *body) {
  char line[32];
  snprintf(line, sizeof(line), "HTTP/1.1 %u ", status);
  const char *sep = strstr(resp, "\r\n\r\n");
  bool ok = strncmp(resp, line, strlen(line)) == 0 && sep != NULL && strcmp(sep + 4, body) == 0;
  if (!ok) fprintf(stderr, "want %u %s\n got %.600s\n", status, body, resp);
  return ok;
}

static const char *s3_bearer(const femu_server_t *srv, char out[128]) {
  snprintf(out, 128U, "Authorization: Bearer %s\r\n", srv->control_token);
  return out;
}

#define S3_DB_501                                                                                                       \
  "{\"error\":{\"code\":501,\"message\":\"UNIMPLEMENTED : femu_cli does not serve the Realtime Database yet\",\"status\":" \
  "\"UNIMPLEMENTED\"}}"
#define S3_PS_501 \
  "{\"error\":{\"code\":501,\"message\":\"UNIMPLEMENTED : femu_cli does not serve Pub/Sub yet\",\"status\":\"UNIMPLEMENTED\"}}"

/* The placeholder ports: every HTTP/1 request is answered 501 with the product's JSON error, a gRPC method is
 * UNIMPLEMENTED, and the product port's own guards (a foreign `Origin`, a foreign `Host`) still come first. */
static FEMU_TEST_NOINLINE void test_infra_s3_placeholder_ports(void) {
  static char resp[8192];
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, true, true);
  /* The Realtime Database (RTDB-5) and Pub/Sub (PS-7) have their own ops now; the placeholders are still what a
   * product without ops gets, and they are the ones checked here. */
  cfg.product_ports[FEMU_PRODUCT_DATABASE].ops = &femu_product_unimplemented_database_ops;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops = &femu_product_unimplemented_pubsub_ops;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t db = srv.bound_product_port[FEMU_PRODUCT_DATABASE], ps = srv.bound_product_port[FEMU_PRODUCT_PUBSUB];
  CHECK(db != 0U && ps != 0U && db != ps && db != srv.bound_http_port && ps != srv.bound_firestore_port);
  CHECK(srv.bound_product_port[2] == 0U && srv.bound_product_port[3] == 0U);

  CHECK(s3_is(s3_send(&srv, db, "GET", "/.json?ns=demo-test", NULL, NULL, 0U, resp, sizeof(resp)), 501U, S3_DB_501));
  CHECK(strstr(resp, "HTTP/1.1 501 Not Implemented\r\n") == resp && strstr(resp, "Content-Type: application/json\r\n") != NULL);
  CHECK(s3_is(s3_send(&srv, db, "PUT", "/a/b.json", NULL, "{\"x\":1}", 7U, resp, sizeof(resp)), 501U, S3_DB_501));
  CHECK(s3_is(s3_send(&srv, db, "DELETE", "/", NULL, NULL, 0U, resp, sizeof(resp)), 501U, S3_DB_501));
  CHECK(s3_is(s3_send(&srv, ps, "GET", "/v1/projects/demo-test/topics", NULL, NULL, 0U, resp, sizeof(resp)), 501U, S3_PS_501));
  CHECK(s3_is(s3_send(&srv, ps, "POST", "/v1/projects/demo-test/topics/t:publish", NULL, "{}", 2U, resp, sizeof(resp)),
              501U, S3_PS_501));
  /* A WebSocket upgrade is answered as any other request: no 101. */
  CHECK(s3_is(s3_send(&srv, db, "GET", "/.ws?v=5&ns=demo-test",
                      "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                      NULL, 0U, resp, sizeof(resp)),
              501U, S3_DB_501));
  /* Keep-alive: two requests on one connection are both answered. */
  {
    char two[512];
    int n = snprintf(two, sizeof(two),
                     "GET /a HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\nGET /b HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                     (unsigned)ps, (unsigned)ps);
    int fd = m7_connect_loopback(ps);
    m7_send_all(&srv, fd, two, (size_t)n);
    bool closed = false;
    size_t got = si_read_until(&srv, fd, (uint8_t *)resp, sizeof(resp), 0U, NULL, &closed);
    CHECK(closed && si_count((const uint8_t *)resp, got, "HTTP/1.1 501 Not Implemented\r\n") == 2U);
    CHECK(si_count((const uint8_t *)resp, got, S3_PS_501) == 2U);
    close(fd);
  }
  /* The port's guards come before the placeholder. */
  s3_send(&srv, db, "GET", "/.json", "Origin: https://evil.example\r\n", NULL, 0U, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 403 Forbidden\r\n") == resp && strstr(resp, "forbidden origin") != NULL &&
        strstr(resp, "UNIMPLEMENTED") == NULL);
  s3_send(&srv, ps, "GET", "/v1/projects/p/topics", "Origin: https://evil.example\r\n", NULL, 0U, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 403 Forbidden\r\n") == resp && strstr(resp, "UNIMPLEMENTED") == NULL);
  CHECK(s3_is(s3_send(&srv, db, "GET", "/.json", "Origin: http://localhost:5000\r\n", NULL, 0U, resp, sizeof(resp)), 501U,
              S3_DB_501));
  {
    static const char k_rebind[] = "GET /.json HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n";
    size_t got = loopback_exchange(&srv, db, (const uint8_t *)k_rebind, sizeof(k_rebind) - 1U, (uint8_t *)resp, sizeof(resp));
    resp[got] = '\0';
    CHECK(strstr(resp, "HTTP/1.1 403 Forbidden\r\n") == resp && strstr(resp, "DNS rebinding") != NULL);
  }

  /* gRPC: every method of either port is UNIMPLEMENTED (status 12). */
  for (int which = 0; which < 2; which++) {
    static uint8_t out[4096], concat[4096];
    static fws_rx_t rx;
    size_t offs[4][2];
    bool ended = false;
    int status = -1;
    memset(&rx, 0, sizeof(rx));
    size_t op = si_h2_preface(out);
    op += si_h2_call(out + op, 1U, which == 0 ? "/google.pubsub.v1.Publisher/CreateTopic" : "/any.Service/Method", true,
                     "application/grpc", NULL, false);
    op += si_h2_msg(out + op, 1U, "x", true);
    int fd = m7_connect_loopback(which == 0 ? ps : db);
    for (int i = 0; i < 5; i++) (void)femu_server_step(&srv, 1);
    m7_send_all(&srv, fd, (const char *)out, op);
    fws_pump(&srv, fd, &rx, 1U, 0U, 1000);
    size_t mc = fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 4U, &ended, &status);
    CHECK(mc == 0U && ended && status == 12);
    close(fd);
  }
  femu_server_destroy(&srv);

  /* Only the product asked for is opened. */
  s3_config(&cfg, false, true);
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.bound_product_port[FEMU_PRODUCT_DATABASE] == 0U && srv.bound_product_port[FEMU_PRODUCT_PUBSUB] != 0U);
  femu_server_destroy(&srv);
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.bound_product_port[FEMU_PRODUCT_DATABASE] == 0U && srv.bound_product_port[FEMU_PRODUCT_PUBSUB] == 0U);
  femu_server_destroy(&srv);
}

static size_t s3_read_file(const char *path, char *out, size_t cap) {
  FILE *fp = fopen(path, "rb");
  CHECK(fp != NULL);
  size_t n = fread(out, 1U, cap - 1U, fp);
  fclose(fp);
  out[n] = '\0';
  return n;
}

/* `ready.json`: an open product port adds its variable to `environment` (a bare `host:port`, reference `main.rs`
 * 3388-3398); a product that did not start adds nothing; a name that would need escaping is refused. */
static FEMU_TEST_NOINLINE void test_infra_s3_ready_file(void) {
  static char text[4096];
  char path[128], want[256];
  snprintf(path, sizeof(path), "build/s3_ready_%ld.json", (long)getpid());
  (void)unlink(path);
  femu_server_t srv;
  femu_server_config_t cfg;

  for (int enabled = 0; enabled < 4; ++enabled) {
    s3_config(&cfg, (enabled & 1) != 0, (enabled & 2) != 0);
    cfg.ready_file = path;
    CHECK(femu_server_init(&srv, &cfg));
    size_t n = s3_read_file(path, text, sizeof(text));
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 16384U));
    femu_json_val_t doc;
    CHECK(femu_json_parse(femu_slice_from_bytes((const uint8_t *)text, n), &arena, &doc) == FEMU_JSON_OK &&
          doc.kind == FEMU_JSON_OBJECT);
    const femu_json_val_t *env = femu_json_object_get(&doc, femu_slice_from_cstr("environment"));
    CHECK(env != NULL && env->kind == FEMU_JSON_OBJECT);
    const char *keys[] = {"STORAGE_EMULATOR_HOST", "FIREBASE_DATABASE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST",
                          "FIREEMU_CONTROL_TOKEN", "FIREEMU_CONTROL_URL"};
    unsigned ports[] = {srv.bound_firestore_port, srv.bound_product_port[FEMU_PRODUCT_DATABASE],
                        srv.bound_product_port[FEMU_PRODUCT_PUBSUB]};
    for (size_t i = 0; i < 5; ++i) {
      const femu_json_val_t *value = femu_json_object_get(env, femu_slice_from_cstr(keys[i]));
      if ((i == 1 || i == 2) && !(enabled & (int)i)) {
        CHECK(value == NULL);
        continue;
      }
      CHECK(value && value->kind == FEMU_JSON_STRING && value->u.str_val.len);
      if (i < 3) {
        snprintf(want, sizeof(want), "%s127.0.0.1:%u", i == 0 ? "http://" : "", ports[i]);
        CHECK(femu_slice_eq(value->u.str_val, femu_slice_from_cstr(want)));
      }
    }
    const char *project_keys[] = {"GCLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT"};
    for (size_t i = 0U; i < 2U; ++i) {
      const femu_json_val_t *id = femu_json_object_get(env, femu_slice_from_cstr(project_keys[i]));
      CHECK(id != NULL && id->kind == FEMU_JSON_STRING && femu_slice_eq(id->u.str_val, femu_slice_from_cstr(cfg.project_id)));
    }
    snprintf(want, sizeof(want), "\"FIREBASE_FIRESTORE_EMULATOR_ADDRESS\":\"127.0.0.1:%u\"", (unsigned)srv.bound_firestore_port);
    CHECK(strstr(text, want) != NULL);
    snprintf(want, sizeof(want), "\"FIRESTORE_EMULATOR_HOST\":\"127.0.0.1:%u\"", (unsigned)srv.bound_firestore_port);
    CHECK(strstr(text, want) != NULL);
    snprintf(want, sizeof(want), "\"FIREBASE_AUTH_EMULATOR_HOST\":\"127.0.0.1:%u\"", (unsigned)srv.bound_http_port);
    CHECK(strstr(text, want) != NULL);
    CHECK(femu_json_object_get(&doc, femu_slice_from_cstr("controlToken")) != NULL);
    femu_arena_destroy(&arena);
    femu_server_destroy(&srv);
  }
  CHECK(access(path, F_OK) != 0);

  /* A port without a variable adds nothing; the names `[A-Z0-9_]` are written, any other stops the start. */
  s3_config(&cfg, true, false);
  cfg.ready_file = path;
  cfg.product_ports[FEMU_PRODUCT_DATABASE].ready_env = NULL;
  CHECK(femu_server_init(&srv, &cfg));
  s3_read_file(path, text, sizeof(text));
  CHECK(strstr(text, "DATABASE") == NULL);
  femu_server_destroy(&srv);
  s3_config(&cfg, true, false);
  cfg.ready_file = path;
  cfg.product_ports[FEMU_PRODUCT_DATABASE].ready_env = "AZ_09";
  CHECK(femu_server_init(&srv, &cfg));
  s3_read_file(path, text, sizeof(text));
  snprintf(want, sizeof(want), ",\"AZ_09\":\"127.0.0.1:%u\"", (unsigned)srv.bound_product_port[FEMU_PRODUCT_DATABASE]);
  CHECK(strstr(text, want) != NULL);
  femu_server_destroy(&srv);
  static const char *const k_refused[] = {"", "A\"B", "a", "A B", "A\\", "A-B", "A@", "A[", "A/", "A:", "A`", "A{"};
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    s3_config(&cfg, true, false);
    cfg.ready_file = path;
    cfg.product_ports[FEMU_PRODUCT_DATABASE].ready_env = k_refused[i];
    if (femu_server_init(&srv, &cfg)) {
      fprintf(stderr, "ready env %zu accepted\n", i);
      CHECK(false);
    }
    CHECK(access(path, F_OK) != 0);
  }
  /* A disabled port's variable is not looked at. */
  s3_config(&cfg, false, false);
  cfg.ready_file = path;
  cfg.product_ports[FEMU_PRODUCT_DATABASE].ready_env = "bad name";
  CHECK(femu_server_init(&srv, &cfg));
  femu_server_destroy(&srv);
  /* All ports can fill their formatting budget even when App Check publishes its discovery entries. */
  static const struct {
    bool appcheck;
    size_t extra;
  } cases[] = {{false, 0U}, {false, 1U}, {true, 0U}, {true, 1U}};
  char long_name[FEMU_SERVER_MAX_PRODUCT_PORTS][96];
  for (size_t c = 0U; c < sizeof(cases) / sizeof(cases[0]); c++) {
    s3_config(&cfg, false, false);
    cfg.ready_file = path;
    if (cases[c].appcheck) cfg.appcheck_config_json = "{\"appCheck\":{\"debugTokens\":\"any\"}}";
    for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
      /* `,"NAME":"127.0.0.1:NNNNN"` is 21 bytes around the name (28 for Eventarc's `http://` URL prefix);
       * the combined buffers hold the text and its NUL. */
      size_t overhead = (i == FEMU_PRODUCT_EVENTARC) ? 28U : 21U;
      size_t len = 96U - overhead - (i + 1U == FEMU_SERVER_MAX_PRODUCT_PORTS ? 1U - cases[c].extra : 0U);
      memset(long_name[i], 'A' + (int)i, len);
      long_name[i][len] = '\0';
      cfg.product_ports[i].enabled = true;
      cfg.product_ports[i].port = 0U; /* The placeholders must not bind the default product ports. */
      cfg.product_ports[i].ops = &femu_product_unimplemented_pubsub_ops;
      cfg.product_ports[i].ready_env = long_name[i];
    }
    bool ok = femu_server_init(&srv, &cfg);
    if (ok) {
      bool five = true;
      for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) five = five && srv.bound_product_port[i] >= 10000U;
      /* The arithmetic above assumes 5-digit ports, which the OS gives in practice. */
      if (five) CHECK(cases[c].extra == 0U);
      size_t n = s3_read_file(path, text, sizeof(text));
      CHECK(n > 0U && text[n - 1U] == '}' && strstr(text, long_name[FEMU_SERVER_MAX_PRODUCT_PORTS - 1U]) != NULL);
      if (cases[c].appcheck) {
        char discovery[160];
        unsigned port = (unsigned)srv.bound_http_port;
        int dn = snprintf(discovery, sizeof(discovery),
                          "\"FIREEMU_APP_CHECK_EMULATOR_HOST\":\"127.0.0.1:%u\","
                          "\"FIREEMU_APP_CHECK_JWKS_URL\":\"http://127.0.0.1:%u/v1/jwks\"", port, port);
        CHECK(dn > 0 && (size_t)dn < sizeof(discovery) && strstr(text, discovery) != NULL);
      } else {
        CHECK(strstr(text, "FIREEMU_APP_CHECK_EMULATOR_HOST") == NULL);
        CHECK(strstr(text, "FIREEMU_APP_CHECK_JWKS_URL") == NULL);
      }
      femu_server_destroy(&srv);
    } else {
      CHECK(cases[c].extra == 1U);
    }
    CHECK(access(path, F_OK) != 0);
  }
}

/* --- The control API --- */

#define S3_ALLOW_ALL_RULES \
  "{\"source\":\"rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read, write: if true; } }\"}"

/* `DELETE /v1/rules` (reference `control.rs` 1131, R4): unloads the ruleset and answers `{"loaded":false}`, whatever
 * the body and whether or not one was loaded. */
static FEMU_TEST_NOINLINE void test_infra_s3_rules_delete(void) {
  static char resp[8192];
  char auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  CHECK(srv.services.active_rules == NULL);
  /* Nothing loaded: the same answer. */
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/rules", NULL, NULL, resp, sizeof(resp)), 200U, "{\"loaded\":false}"));
  CHECK(strstr(resp, "Content-Type: application/json\r\n") != NULL && srv.services.active_rules == NULL);
  s3_ctl(&srv, "PUT", "/v1/rules", auth, S3_ALLOW_ALL_RULES, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && srv.services.active_rules != NULL);
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/rules", auth, NULL, resp, sizeof(resp)), 200U, "{\"loaded\":false}"));
  CHECK(srv.services.active_rules == NULL);
  /* Twice, with a body that is not JSON, and with a query string. */
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/rules", auth, "not json \x01", resp, sizeof(resp)), 200U, "{\"loaded\":false}"));
  s3_ctl(&srv, "PUT", "/v1/rules", auth, S3_ALLOW_ALL_RULES, resp, sizeof(resp));
  CHECK(srv.services.active_rules != NULL);
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/rules?x=1", auth, "{\"source\":\"x\"}", resp, sizeof(resp)), 200U,
              "{\"loaded\":false}"));
  CHECK(srv.services.active_rules == NULL);
  /* Rules can be loaded again afterwards. */
  s3_ctl(&srv, "PUT", "/v1/rules", auth, S3_ALLOW_ALL_RULES, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && srv.services.active_rules != NULL);
  /* Other methods and nearby paths are not this route: the ruleset stays. */
  s3_ctl(&srv, "POST", "/v1/rules", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") != resp && srv.services.active_rules != NULL);
  s3_ctl(&srv, "DELETE", "/v1/rules/", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "{\"loaded\":false}") == NULL && srv.services.active_rules != NULL);
  s3_ctl(&srv, "DELETE", "/v1/rule", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "{\"loaded\":false}") == NULL && srv.services.active_rules != NULL);
  s3_ctl(&srv, "DELETE", "/v1/ruless", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "{\"loaded\":false}") == NULL && srv.services.active_rules != NULL);
  /* The data port does not serve it. */
  s3_send(&srv, srv.bound_firestore_port, "DELETE", "/v1/rules", auth, NULL, 0U, resp, sizeof(resp));
  CHECK(strstr(resp, "{\"loaded\":false}") == NULL && srv.services.active_rules != NULL);
  femu_server_destroy(&srv);
}

/* `GET /v1/sessions/{name}` (reference `clock_json`, R13): the clock sits under `clock.clock`, with nine fraction
 * digits; `running` is whether it follows the wall clock. */
static FEMU_TEST_NOINLINE void test_infra_s3_session_clock(void) {
  static char resp[8192];
  char auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;
  /* File timestamps and the instant at which the server installs the accounts are independent. */
  static const char accounts[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
      "{\"localId\":\"earlier\",\"createdAt\":\"-1001\"},"
      "{\"localId\":\"fraction\",\"createdAt\":\"1234\"},"
      "{\"localId\":\"equal\",\"createdAt\":\"-1001\",\"validSince\":\"-2\"},"
      "{\"localId\":\"later\",\"createdAt\":\"1000\",\"validSince\":\"251\"}]}";
  const int64_t starts[] = {-2, 1700003000};
  for (size_t i = 0U; i < sizeof(starts) / sizeof(starts[0]); i++) {
    s3_config(&cfg, false, false);
    cfg.clock_start = femu_i128_from_sec_nanos(starts[i], 999999999U);
    CHECK(femu_server_init_with_auth_import(&srv, &cfg, femu_slice_from_cstr(accounts), NULL));
    femu_slice_t earlier, later;
    CHECK(femu_btree_get(&srv.services.auth_store, femu_slice_from_cstr("uid/earlier"), &earlier));
    CHECK(femu_btree_get(&srv.services.auth_store, femu_slice_from_cstr("uid/later"), &later));
    CHECK(fsc_has(earlier, "\"validSince\":\"-1\"") && fsc_has(later, "\"validSince\":\"251\""));
    char installed[64];
    snprintf(installed, sizeof(installed), "\"emulatorValidSince\":%" PRId64 ",", starts[i]);
    CHECK(fsc_has(earlier, installed) && fsc_has(later, installed));
    femu_slice_t fraction, equal;
    CHECK(femu_btree_get(&srv.services.auth_store, femu_slice_from_cstr("uid/fraction"), &fraction));
    CHECK(femu_btree_get(&srv.services.auth_store, femu_slice_from_cstr("uid/equal"), &equal));
    CHECK(fsc_has(fraction, installed) && fsc_has(equal, installed));
    CHECK(fsc_has(fraction, "\"tokensRevoked\":true") && fsc_has(earlier, "\"tokensRevoked\":true"));
    CHECK(fsc_has(later, "\"tokensRevoked\":true") && !fsc_has(equal, "\"tokensRevoked\":true"));
    /* A store-only import has no server clock override. */
    static const char more[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
        "{\"localId\":\"whole\",\"createdAt\":\"1000\"},"
        "{\"localId\":\"negative\",\"createdAt\":\"-1001\"},"
        "{\"localId\":\"specified\",\"createdAt\":\"1000\",\"validSince\":\"21\"}]}";
    CHECK(femu_auth_artifact_import_accounts(&srv.services, femu_slice_from_cstr(more), &srv.scratch_arena) == NULL);
    femu_slice_t whole, negative, specified;
    CHECK(femu_btree_get(&srv.services.auth_store, femu_slice_from_cstr("uid/whole"), &whole));
    CHECK(femu_btree_get(&srv.services.auth_store, femu_slice_from_cstr("uid/negative"), &negative));
    CHECK(femu_btree_get(&srv.services.auth_store, femu_slice_from_cstr("uid/specified"), &specified));
    CHECK(!fsc_has(whole, "\"tokensRevoked\":true") && fsc_has(whole, "\"emulatorValidSince\":1,"));
    CHECK(fsc_has(negative, "\"emulatorValidSince\":-2,") && fsc_has(negative, "\"validSince\":\"-1\""));
    CHECK(fsc_has(specified, "\"emulatorValidSince\":21,"));
    femu_server_destroy(&srv);
  }
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  const char *broken = "{\n\"x\":}";
  const char *invalid = "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}";
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/default/reset", auth, broken, resp, sizeof(resp)), 400U, invalid));
  CHECK(strstr(resp, "Content-Type: application/json; charset=utf-8\r\n") != NULL);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", NULL, broken, resp, sizeof(resp)), 400U, invalid));
  CHECK(strstr(resp, "Content-Type: application/json; charset=utf-8\r\n") != NULL);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start", NULL, broken, resp, sizeof(resp)), 400U,
              "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received.\",\"status\":\"INVALID_ARGUMENT\"}}"));
  static const char k_frozen[] =
      "{\"clock\":{\"backwardsSets\":0,\"clock\":\"2023-11-14T23:03:20.123456789Z\",\"running\":false},\"edition\":"
      "\"standard\",\"requireDemoPrefix\":true,\"session\":\"default\"}";
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/default", NULL, NULL, resp, sizeof(resp)), 200U, k_frozen));
  CHECK(strstr(resp, "Content-Type: application/json\r\n") != NULL);
  /* A trailing slash and a query string name the same session. */
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/default/", NULL, NULL, resp, sizeof(resp)), 200U, k_frozen));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/default?x=1", NULL, NULL, resp, sizeof(resp)), 200U, k_frozen));
  /* A registered session reads the same clock under its own name. */
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-two\",\"name\":\"two\"}", resp, sizeof(resp)),
              200U, "{\"buckets\":[],\"created\":true,\"name\":\"two\",\"project\":\"demo-two\"}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/two", NULL, NULL, resp, sizeof(resp)), 200U,
              "{\"clock\":{\"backwardsSets\":0,\"clock\":\"2023-11-14T23:03:20.123456789Z\",\"running\":false},\"edition\":"
              "\"standard\",\"requireDemoPrefix\":true,\"session\":\"two\"}"));
  /* Unknown names, with the name repeated only when it is short printable ASCII. */
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/nope", NULL, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session \\\"nope\\\" (POST /v1/sessions creates one)\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/defaul", NULL, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session \\\"defaul\\\" (POST /v1/sessions creates one)\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/defaults", NULL, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session \\\"defaults\\\" (POST /v1/sessions creates one)\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/a\"b\\c", NULL, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session \\\"a\\\\\\\"b\\\\\\\\c\\\" (POST /v1/sessions creates one)\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/nope/reset", NULL, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session \\\"nope\\\" (POST /v1/sessions creates one)\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/", NULL, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions//x", NULL, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/default/clock", auth, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}"));
  /* A known session advertises its supported methods. */
  CHECK(s3_is(s3_ctl(&srv, "PATCH", "/v1/sessions/default", auth, "{}", resp, sizeof(resp)), 405U,
              "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/default", auth, "{}", resp, sizeof(resp)), 405U,
              "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "PUT", "/v1/sessions/two", auth, "{}", resp, sizeof(resp)), 405U,
              "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  /* A named session has its own reset and can advance the shared clock. */
  s3_ctl(&srv, "POST", "/v1/sessions/two/reset", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"reset\":true,\"scope\":\"project\",\"session\":\"two\"}") != NULL);
  femu_i128_t due;
  CHECK(femu_i128_checked_add(cfg.clock_start, femu_i128_from_sec_nanos(1, 0), &due));
  CHECK(femu_timer_queue_schedule(&srv.timers, due, 12U, 0U) == FEMU_CLOCK_OK);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/two/clock:advance", auth, "{}", resp, sizeof(resp)), 400U,
              "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : seconds or millis required\"}}"));
  CHECK(srv.fired_timers_total == 0U);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/two/clock:advance", auth, "{\"seconds\":1}", resp, sizeof(resp)), 200U,
              "{\"backwardsSets\":0,\"clock\":\"2023-11-14T23:03:21.123456789Z\",\"running\":false}"));
  CHECK(srv.fired_timers_total == 1U);
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/default", NULL, NULL, resp, sizeof(resp)), 200U,
              "{\"clock\":{\"backwardsSets\":0,\"clock\":\"2023-11-14T23:03:21.123456789Z\",\"running\":false},\"edition\":"
              "\"standard\",\"requireDemoPrefix\":true,\"session\":\"default\"}"));
  s3_ctl(&srv, "GET", "/v1/sessions/two/snapshots", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"session\":\"two\",\"snapshots\":[]") != NULL);
  /* A successful clock reply remains owned by its dispatch frame across worker notifications. */
  femu_http1_req_t advance = {0};
  advance.method = femu_slice_from_cstr("POST");
  advance.path_raw = femu_slice_from_cstr("/v1/sessions/two/clock:advance");
  advance.body = femu_slice_from_cstr("{\"millis\":0}");
  femu_server_route_reply_t owned = {0};
  CHECK(femu_control_sessions_route(&srv, &advance, true, due, &owned));
  CHECK(owned.status == 200U);
  uintptr_t body_addr = (uintptr_t)owned.body.ptr;
  uintptr_t frame_addr = (uintptr_t)&owned;
  CHECK(body_addr >= frame_addr && body_addr - frame_addr < sizeof(owned));
  CHECK(owned.body.len <= sizeof(owned) - (body_addr - frame_addr));
  /* Even a rejected method is handled here, before the outer router can substitute its own 404. */
  femu_http1_req_t get = advance;
  get.method = femu_slice_from_cstr("GET");
  get.body = femu_slice_from_cstr("");
  femu_server_route_reply_t rejected = {0};
  CHECK(femu_control_sessions_route(&srv, &get, true, due, &rejected));
  CHECK(rejected.status == 405U);
  CHECK(femu_slice_eq(rejected.body, femu_slice_from_cstr("{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}")));
  const char *paths[] = {"/v1/firestore/ttl:sweep", "/v1/firestore/missingIndexes",
                         "/v1/sessions/two/firestore/ttl:sweep", "/v1/sessions/two/firestore/missingIndexes"};
  for (size_t i = 0; i < 4; ++i) {
    s3_ctl(&srv, "PUT", paths[i], auth, "{}", resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 405 ") == resp);
    CHECK(strstr(resp, i % 2 ? "Allow: GET, DELETE\r\n" : "Allow: POST\r\n") != NULL);
  }
  s3_ctl(&srv, "GET", "/v1/sessions/default/snapshots/:restore", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 404 ") == resp);
  /* Without Functions the session router owns runDue, even for the default session. */
  femu_http1_req_t due_request = advance;
  due_request.path_raw = femu_slice_from_cstr("/v1/sessions/default/clock:runDue");
  due_request.body = femu_slice_from_cstr("{}");
  femu_server_route_reply_t unavailable = {0};
  CHECK(femu_control_sessions_route(&srv, &due_request, true, due, &unavailable));
  CHECK(unavailable.status == 400U);
  CHECK(memmem(unavailable.body.ptr, unavailable.body.len, "functions.clock.timers", 22U));
  /* The quoted zone makes the error exactly fill the frame buffer, then exceed it by one byte. */
  for (size_t extra = 0; extra <= 1U; extra++) {
    char zone[38], body[128], expected[160];
    memset(zone, 'X', 36U + extra);
    zone[36U + extra] = '\0';
    snprintf(body, sizeof(body), "{\"duration\":\"P1D\",\"timeZone\":\"%s\"}", zone);
    snprintf(expected, sizeof(expected), "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : unknown time zone \\\"%s\\\"\"}}", zone);
    advance.body = femu_slice_from_cstr(body);
    femu_server_route_reply_t error = {0};
    CHECK(femu_control_sessions_route(&srv, &advance, true, due, &error));
    CHECK(error.status == 400U && error.body.len == sizeof(error.clock_body) + extra);
    if (extra == 0U) {
      CHECK(error.body.ptr == (const uint8_t *)error.clock_body);
    } else {
      uintptr_t addr = (uintptr_t)error.body.ptr;
      CHECK(addr < (uintptr_t)&error || addr - (uintptr_t)&error >= sizeof(error));
    }
    CHECK(femu_slice_eq(error.body, femu_slice_from_cstr(expected)));
  }
  CHECK(femu_slice_eq(owned.body, femu_slice_from_cstr(
      "{\"backwardsSets\":0,\"clock\":\"2023-11-14T23:03:21.123456789Z\",\"running\":false}")));
  /* A custom verb belongs to the session it names. */
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/two:awaitIdle", auth, "{}", resp, sizeof(resp)), 200U,
              "{\"idle\":true,\"scope\":\"all\",\"note\":\"no functions runtime is configured\"}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/nope:awaitIdle", auth, "{}", resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : unknown session \\\"nope\\\"\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/:x", NULL, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}"));
  s3_ctl(&srv, "POST", "/v1/sessions/default:awaitIdle", auth, "{}", resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"idle\":true") != NULL);
  /* The default session's own routes still reach the server (`/v1/sessionsX` is not this route either). */
  s3_ctl(&srv, "GET", "/v1/sessions/default/reset", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 405 Method Not Allowed") == resp);
  s3_ctl(&srv, "POST", "/v1/sessions/default/reset", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
  /* The unversioned alias still reports its local store epoch. */
  s3_ctl(&srv, "POST", "/reset", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp &&
        strstr(resp, "{\"reset\":true,\"clock\":\"2023-11-14T23:03:21.123456789Z\",\"epoch\":") != NULL);
  s3_ctl(&srv, "GET", "/v1/sessionsx", NULL, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 404 ") == resp && strstr(resp, "sessions\":[") == NULL);
  s3_ctl(&srv, "GET", "/v1/session", NULL, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 404 ") == resp && strstr(resp, "sessions\":[") == NULL);
  femu_server_destroy(&srv);

  /* A following clock is `running`, and `projects.requireDemoPrefix` false is reported. */
  s3_config(&cfg, false, false);
  cfg.pinned_clock = false;
  cfg.sessions_allow_non_demo_projects = true;
  CHECK(femu_server_init(&srv, &cfg));
  s3_ctl(&srv, "GET", "/v1/sessions/default", NULL, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"running\":true},\"edition\":\"standard\",\"requireDemoPrefix\":false,"
                                                              "\"session\":\"default\"}") != NULL);
  const char *clock = strstr(resp, "{\"clock\":{\"backwardsSets\":0,\"clock\":\"");
  CHECK(clock != NULL);
  clock += strlen("{\"clock\":{\"backwardsSets\":0,\"clock\":\"");
  /* `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`. */
  CHECK(strlen(clock) > 30U && clock[4] == '-' && clock[10] == 'T' && clock[19] == '.' && clock[29] == 'Z' && clock[30] == '"');
  femu_server_destroy(&srv);
}

#define S3_ERR(code, message) "{\"error\":{\"code\":" #code ",\"message\":\"" message "\"}}"

/* `POST /v1/sessions` (reference `create_session`, R18) and `GET /v1/sessions`: the answers and the order of the
 * checks. */
static FEMU_TEST_NOINLINE void test_infra_s3_sessions_create(void) {
  static char resp[16384];
  char auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  CHECK(srv.sessions == NULL); /* made on first use */
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions", NULL, NULL, resp, sizeof(resp)), 200U,
              "{\"sessions\":[{\"buckets\":[],\"name\":\"default\",\"project\":\"demo-test\"}]}"));
  CHECK(srv.sessions != NULL && femu_sessions_count(srv.sessions) == 1U && femu_sessions_consistent(srv.sessions));

  static const struct {
    const char *body;
    unsigned status;
    const char *answer;
  } k_rows[] = {
      {"{", 400U, S3_ERR(400, "INVALID_JSON_PAYLOAD")},
      {"nope", 400U, S3_ERR(400, "INVALID_JSON_PAYLOAD")},
      {NULL, 400U, S3_ERR(400, "INVALID_ARGUMENT : project is required")},
      {"[]", 400U, S3_ERR(400, "INVALID_ARGUMENT : project is required")},
      {"\"demo-a\"", 400U, S3_ERR(400, "INVALID_ARGUMENT : project is required")},
      {"{}", 400U, S3_ERR(400, "INVALID_ARGUMENT : project is required")},
      {"{\"project\":7}", 400U, S3_ERR(400, "INVALID_ARGUMENT : project is required")},
      {"{\"project\":null,\"name\":\"x\"}", 400U, S3_ERR(400, "INVALID_ARGUMENT : project is required")},
      {"{\"project\":\"\"}", 400U, S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"-demo\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-A\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo_a\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-a/b\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-`\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-{\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-:\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-\\u0000\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-\\u00e9\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      /* 64 bytes. */
      {"{\"project\":\"demo-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"plain\"}", 400U, S3_ERR(400, "INVALID_ARGUMENT : projects must start with demo- (projects.requireDemoPrefix)")},
      {"{\"project\":\"demo\"}", 400U, S3_ERR(400, "INVALID_ARGUMENT : projects must start with demo- (projects.requireDemoPrefix)")},
      {"{\"project\":\"demox-a\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : projects must start with demo- (projects.requireDemoPrefix)")},
      {"{\"project\":\"xdemo-a\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : projects must start with demo- (projects.requireDemoPrefix)")},
      /* The project is checked before the name, the name before the conflicts. */
      {"{\"project\":\"plain\",\"name\":\"-x\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : projects must start with demo- (projects.requireDemoPrefix)")},
      {"{\"project\":\"demo-a\",\"name\":\"\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : name must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-a\",\"name\":\"-x\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : name must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-a\",\"name\":\"X\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : name must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-test\",\"name\":\"a b\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : name must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-a\",\"name\":\"nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn\"}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : name must be lowercase letters, digits and dashes (1..=63)")},
      {"{\"project\":\"demo-a\",\"name\":\"default\",\"buckets\":[1]}", 409U, S3_ERR(409, "ALREADY_EXISTS : session \\\"default\\\"")},
      {"{\"project\":\"demo-test\",\"name\":\"other\",\"buckets\":[1]}", 409U,
       S3_ERR(409, "ALREADY_EXISTS : project \\\"demo-test\\\" already has a session")},
      /* Both taken: the name is reported. */
      {"{\"project\":\"demo-test\",\"name\":\"default\"}", 409U, S3_ERR(409, "ALREADY_EXISTS : session \\\"default\\\"")},
      /* Buckets, in order, before the API keys. */
      {"{\"project\":\"demo-a\",\"buckets\":[\"ok\",2],\"apiKeys\":[1]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[1] must be a string")},
      {"{\"project\":\"demo-a\",\"buckets\":[null]}", 400U, S3_ERR(400, "INVALID_ARGUMENT : buckets[0] must be a string")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"\"]}", 400U, S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: name is empty")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"a\",\"b\",\"Up\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[2]: bucket name contains an invalid character")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"a b\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: bucket name contains an invalid character")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"a/b\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: bucket name contains an invalid character")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"a\\u0000\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: bucket name contains an invalid character")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"a`\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: bucket name contains an invalid character")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"a{\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: bucket name contains an invalid character")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"a:\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: bucket name contains an invalid character")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"a,\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: bucket name contains an invalid character")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"k\",3]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[1] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a b\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a/\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a:\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a@\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a[\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a`\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a{\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a\\u0000\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-a\",\"apiKeys\":[\"a\\\"\"]}", 400U,
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      /* A conventional default bucket of another project. */
      {"{\"project\":\"demo-a\",\"buckets\":[\"demo-zz.appspot.com\"]}", 409U,
       S3_ERR(409, "ALREADY_EXISTS : bucket \\\"demo-zz.appspot.com\\\" is another project's default bucket")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"demo-zz.firebasestorage.app\"]}", 409U,
       S3_ERR(409, "ALREADY_EXISTS : bucket \\\"demo-zz.firebasestorage.app\\\" is another project's default bucket")},
      {"{\"project\":\"demo-a\",\"buckets\":[\"demo-test.appspot.com\"]}", 409U,
       S3_ERR(409, "ALREADY_EXISTS : bucket \\\"demo-test.appspot.com\\\" is another project's default bucket")},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    s3_ctl(&srv, "POST", "/v1/sessions", auth, k_rows[i].body, resp, sizeof(resp));
    if (!s3_is(resp, k_rows[i].status, k_rows[i].answer)) {
      fprintf(stderr, "create row %zu\n", i);
      CHECK(false);
    }
    CHECK(femu_sessions_count(srv.sessions) == 1U && femu_sessions_consistent(srv.sessions)); /* nothing registered */
  }

  /* Accepted: the name defaults to the project; a name that is not a string does too; values that are not arrays
   * count as absent; the answer repeats `buckets` as sent, the list shows the set. */
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions?x=1", auth, "{\"project\":\"demo-a\"}", resp, sizeof(resp)), 200U,
              "{\"buckets\":[],\"created\":true,\"name\":\"demo-a\",\"project\":\"demo-a\"}"));
  CHECK(strstr(resp, "Content-Type: application/json\r\n") != NULL);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth,
                     "{\"project\":\"demo-b\",\"name\":7,\"buckets\":\"x\",\"apiKeys\":{\"a\":1},\"extra\":true}", resp,
                     sizeof(resp)),
              200U, "{\"buckets\":[],\"created\":true,\"name\":\"demo-b\",\"project\":\"demo-b\"}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth,
                     "{\"project\":\"demo-c\",\"name\":\"aa\",\"buckets\":[\"zeta\",\"alpha_1.x-y\",\"zeta\",\"demo-c.appspot.com\","
                     "\".appspot.com\"],\"apiKeys\":[\"Key.A_1-z\",\"Key.A_1-z\",\"k2\"]}",
                     resp, sizeof(resp)),
              200U,
              "{\"buckets\":[\"zeta\",\"alpha_1.x-y\",\"zeta\",\"demo-c.appspot.com\",\".appspot.com\"],\"created\":true,"
              "\"name\":\"aa\",\"project\":\"demo-c\"}"));
  /* The longest id, bucket name and API key. */
  char id63[64], bucket222[223], key128[129];
  memset(id63, 'z', 63U);
  memcpy(id63, "demo-", 5U);
  id63[63] = '\0';
  memset(bucket222, 'b', 222U);
  bucket222[222] = '\0';
  memset(key128, 'K', 128U);
  key128[128] = '\0';
  static char body[2048], want[2048];
  snprintf(body, sizeof(body), "{\"project\":\"%s\",\"buckets\":[\"%s\"],\"apiKeys\":[\"%s\"]}", id63, bucket222, key128);
  snprintf(want, sizeof(want), "{\"buckets\":[\"%s\"],\"created\":true,\"name\":\"%s\",\"project\":\"%s\"}", bucket222, id63, id63);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, body, resp, sizeof(resp)), 200U, want));
  CHECK(strcmp(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr(key128)), id63) == 0);
  /* One byte more of each is refused. */
  snprintf(body, sizeof(body), "{\"project\":\"demo-d\",\"buckets\":[\"%sb\"]}", bucket222);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, body, resp, sizeof(resp)), 400U,
              S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: name is too long")));
  snprintf(body, sizeof(body), "{\"project\":\"demo-d\",\"apiKeys\":[\"%sK\"]}", key128);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, body, resp, sizeof(resp)), 400U,
              S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")));
  CHECK(femu_sessions_count(srv.sessions) == 5U && femu_sessions_consistent(srv.sessions));

  /* The list is in name order; a session's buckets are the sorted set. */
  snprintf(want, sizeof(want),
           "{\"sessions\":[{\"buckets\":[\".appspot.com\",\"alpha_1.x-y\",\"demo-c.appspot.com\",\"zeta\"],\"name\":\"aa\","
           "\"project\":\"demo-c\"},{\"buckets\":[],\"name\":\"default\",\"project\":\"demo-test\"},{\"buckets\":[],\"name\":"
           "\"demo-a\",\"project\":\"demo-a\"},{\"buckets\":[],\"name\":\"demo-b\",\"project\":\"demo-b\"},{\"buckets\":[\"%s\"],"
           "\"name\":\"%s\",\"project\":\"%s\"}]}",
           bucket222, id63, id63);
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions", NULL, NULL, resp, sizeof(resp)), 200U, want));
  /* The API keys are never listed. */
  CHECK(strstr(resp, "Key.A_1-z") == NULL && strstr(resp, key128) == NULL);
  /* What the registry answers for the products. */
  CHECK(strcmp(femu_sessions_project(srv.sessions, femu_slice_from_cstr("aa")), "demo-c") == 0);
  CHECK(strcmp(femu_sessions_project(srv.sessions, femu_slice_from_cstr("default")), "demo-test") == 0);
  CHECK(femu_sessions_project(srv.sessions, femu_slice_from_cstr("demo-c")) == NULL);
  CHECK(femu_sessions_project(srv.sessions, femu_slice_from_cstr("")) == NULL);
  CHECK(strcmp(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("Key.A_1-z")), "demo-c") == 0);
  CHECK(strcmp(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("k2")), "demo-c") == 0);
  CHECK(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("k")) == NULL);
  CHECK(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("k22")) == NULL);
  CHECK(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("")) == NULL);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("zeta")), "demo-c") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("zet")), "demo-test") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("zetaa")), "demo-test") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("demo-a.appspot.com")), "demo-a") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("demo-b.firebasestorage.app")), "demo-b") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("demo-zz.appspot.com")), "demo-test") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr(".appspot.com")), "demo-c") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("demo-a.appspot.co")), "demo-test") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("")), "demo-test") == 0);
  /* Other methods on the collection. */
  CHECK(s3_is(s3_ctl(&srv, "PUT", "/v1/sessions", auth, "{}", resp, sizeof(resp)), 405U, S3_ERR(405, "METHOD_NOT_ALLOWED")));
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions", auth, NULL, resp, sizeof(resp)), 405U, S3_ERR(405, "METHOD_NOT_ALLOWED")));
  femu_server_destroy(&srv);

  /* `projects.requireDemoPrefix` false: any valid project is taken. */
  s3_config(&cfg, false, false);
  cfg.sessions_allow_non_demo_projects = true;
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"plain\"}", resp, sizeof(resp)), 200U,
              "{\"buckets\":[],\"created\":true,\"name\":\"plain\",\"project\":\"plain\"}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"0\"}", resp, sizeof(resp)), 200U,
              "{\"buckets\":[],\"created\":true,\"name\":\"0\",\"project\":\"0\"}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"-x\"}", resp, sizeof(resp)), 400U,
              S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")));
  femu_server_destroy(&srv);
}

/* Tenancy (reference `Tenancy::register`): a bucket or an API key belongs to one project; a refusal registers
 * nothing; a deleted session frees what it declared. */
static FEMU_TEST_NOINLINE void test_infra_s3_sessions_conflicts(void) {
  static char resp[8192];
  char auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth,
                     "{\"project\":\"demo-one\",\"name\":\"one\",\"buckets\":[\"shared\",\"mine\"],\"apiKeys\":[\"key-one\",\"key-b\"]}",
                     resp, sizeof(resp)),
              200U, "{\"buckets\":[\"shared\",\"mine\"],\"created\":true,\"name\":\"one\",\"project\":\"demo-one\"}"));
  static const struct {
    const char *body;
    const char *answer;
  } k_refused[] = {
      {"{\"project\":\"demo-two\",\"name\":\"one\"}", S3_ERR(409, "ALREADY_EXISTS : session \\\"one\\\"")},
      {"{\"project\":\"demo-one\",\"name\":\"two\"}", S3_ERR(409, "ALREADY_EXISTS : project \\\"demo-one\\\" already has a session")},
      {"{\"project\":\"demo-one\"}", S3_ERR(409, "ALREADY_EXISTS : project \\\"demo-one\\\" already has a session")},
      {"{\"project\":\"demo-two\",\"buckets\":[\"fresh\",\"shared\"]}",
       S3_ERR(409, "ALREADY_EXISTS : bucket \\\"shared\\\" belongs to project \\\"demo-one\\\"")},
      {"{\"project\":\"demo-two\",\"buckets\":[\"mine\"],\"apiKeys\":[\"key-one\"]}",
       S3_ERR(409, "ALREADY_EXISTS : bucket \\\"mine\\\" belongs to project \\\"demo-one\\\"")},
      /* A registered project's conventional bucket names belong to it. */
      {"{\"project\":\"demo-two\",\"buckets\":[\"demo-one.appspot.com\"]}",
       S3_ERR(409, "ALREADY_EXISTS : bucket \\\"demo-one.appspot.com\\\" belongs to project \\\"demo-one\\\"")},
      {"{\"project\":\"demo-two\",\"buckets\":[\"demo-one.firebasestorage.app\"]}",
       S3_ERR(409, "ALREADY_EXISTS : bucket \\\"demo-one.firebasestorage.app\\\" belongs to project \\\"demo-one\\\"")},
      {"{\"project\":\"demo-two\",\"buckets\":[\"fresh\"],\"apiKeys\":[\"new\",\"key-b\"]}",
       S3_ERR(409, "ALREADY_EXISTS : API key \\\"key-b\\\" belongs to project \\\"demo-one\\\"")},
      {"{\"project\":\"demo-two\",\"apiKeys\":[\"key-one\"]}",
       S3_ERR(409, "ALREADY_EXISTS : API key \\\"key-one\\\" belongs to project \\\"demo-one\\\"")},
      /* Validation of every entry comes before any ownership check. */
      {"{\"project\":\"demo-two\",\"buckets\":[\"shared\"],\"apiKeys\":[\"bad key\"]}",
       S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")},
      {"{\"project\":\"demo-two\",\"buckets\":[\"shared\",\"Bad\"]}",
       S3_ERR(400, "INVALID_ARGUMENT : buckets[1]: bucket name contains an invalid character")},
  };
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    s3_ctl(&srv, "POST", "/v1/sessions", auth, k_refused[i].body, resp, sizeof(resp));
    unsigned status = strstr(k_refused[i].answer, "\"code\":409") != NULL ? 409U : 400U;
    if (!s3_is(resp, status, k_refused[i].answer)) {
      fprintf(stderr, "conflict row %zu\n", i);
      CHECK(false);
    }
    CHECK(femu_sessions_count(srv.sessions) == 2U && femu_sessions_consistent(srv.sessions));
    /* Nothing of the refused request was kept. */
    CHECK(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("new")) == NULL);
    CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("fresh")), "demo-test") == 0);
    CHECK(femu_sessions_project(srv.sessions, femu_slice_from_cstr("demo-two")) == NULL);
  }
  /* Deleting the owner frees the bucket and the key for another project. */
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/one", auth, NULL, resp, sizeof(resp)), 200U,
              "{\"deleted\":true,\"project\":\"demo-one\",\"session\":\"one\"}"));
  CHECK(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("key-one")) == NULL);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth,
                     "{\"project\":\"demo-two\",\"name\":\"one\",\"buckets\":[\"shared\",\"demo-one.appspot.com\"],\"apiKeys\":[\"key-one\"]}",
                     resp, sizeof(resp)),
              409U, S3_ERR(409, "ALREADY_EXISTS : bucket \\\"demo-one.appspot.com\\\" is another project's default bucket")));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth,
                     "{\"project\":\"demo-two\",\"name\":\"one\",\"buckets\":[\"shared\"],\"apiKeys\":[\"key-one\"]}", resp,
                     sizeof(resp)),
              200U, "{\"buckets\":[\"shared\"],\"created\":true,\"name\":\"one\",\"project\":\"demo-two\"}"));
  CHECK(strcmp(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("key-one")), "demo-two") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("shared")), "demo-two") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("mine")), "demo-test") == 0);
  CHECK(femu_sessions_consistent(srv.sessions));
  femu_server_destroy(&srv);
}

/* `DELETE /v1/sessions/{name}` (reference `session_route` 1907-1933). */
static FEMU_TEST_NOINLINE void test_infra_s3_sessions_delete(void) {
  static char resp[8192];
  char auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/default", auth, NULL, resp, sizeof(resp)), 400U,
              S3_ERR(400, "INVALID_ARGUMENT : the default session cannot be deleted; reset it")));
  CHECK(femu_sessions_count(srv.sessions) == 1U);
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/gone", auth, NULL, resp, sizeof(resp)), 404U,
              S3_ERR(404, "NOT_FOUND : no session \\\"gone\\\" (POST /v1/sessions creates one)")));
  for (int i = 0; i < 3; i++) {
    char body[64];
    snprintf(body, sizeof(body), "{\"project\":\"demo-p%d\",\"name\":\"s%d\"}", i, i);
    s3_ctl(&srv, "POST", "/v1/sessions", auth, body, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
  }
  /* The middle one goes; the others stay in order. A second delete finds nothing. */
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/s1/", auth, NULL, resp, sizeof(resp)), 200U,
              "{\"deleted\":true,\"project\":\"demo-p1\",\"session\":\"s1\"}"));
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/s1", auth, NULL, resp, sizeof(resp)), 404U,
              S3_ERR(404, "NOT_FOUND : no session \\\"s1\\\" (POST /v1/sessions creates one)")));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions", NULL, NULL, resp, sizeof(resp)), 200U,
              "{\"sessions\":[{\"buckets\":[],\"name\":\"default\",\"project\":\"demo-test\"},{\"buckets\":[],\"name\":\"s0\","
              "\"project\":\"demo-p0\"},{\"buckets\":[],\"name\":\"s2\",\"project\":\"demo-p2\"}]}"));
  CHECK(femu_sessions_consistent(srv.sessions));
  /* The last and the first of the rest. */
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/s2", auth, NULL, resp, sizeof(resp)), 200U,
              "{\"deleted\":true,\"project\":\"demo-p2\",\"session\":\"s2\"}"));
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/s0?x", auth, "ignored", resp, sizeof(resp)), 200U,
              "{\"deleted\":true,\"project\":\"demo-p0\",\"session\":\"s0\"}"));
  CHECK(femu_sessions_count(srv.sessions) == 1U && femu_sessions_consistent(srv.sessions));
  /* The freed name and project register again. */
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-p1\",\"name\":\"s1\"}", resp, sizeof(resp)), 200U,
              "{\"buckets\":[],\"created\":true,\"name\":\"s1\",\"project\":\"demo-p1\"}"));
  femu_server_destroy(&srv);
  /* Unit level: the statuses of `femu_sessions_remove`. */
  femu_session_registry_t *reg = femu_sessions_create("demo-x", true);
  CHECK(reg != NULL && femu_sessions_count(reg) == 1U && femu_sessions_consistent(reg));
  CHECK(femu_sessions_remove(reg, femu_slice_from_cstr("default")) == 400U && femu_sessions_count(reg) == 1U);
  CHECK(femu_sessions_remove(reg, femu_slice_from_cstr("x")) == 404U);
  CHECK(femu_sessions_remove(reg, femu_slice_from_cstr("")) == 404U);
  femu_sessions_destroy(reg);
  femu_sessions_destroy(NULL);
  /* A default project of 63 bytes is held; a longer one is refused. */
  char p64[65];
  memset(p64, 'p', 64U);
  p64[64] = '\0';
  CHECK(femu_sessions_create(p64, true) == NULL);
  p64[63] = '\0';
  reg = femu_sessions_create(p64, true);
  CHECK(reg != NULL && strcmp(femu_sessions_project(reg, femu_slice_from_cstr("default")), p64) == 0);
  femu_sessions_destroy(reg);
  reg = femu_sessions_create(NULL, false);
  CHECK(reg != NULL && strcmp(femu_sessions_project(reg, femu_slice_from_cstr("default")), "") == 0);
  femu_sessions_destroy(reg);
}

/* This build's bounds: 64 sessions, 64 buckets and 64 API keys per session. */
static FEMU_TEST_NOINLINE void test_infra_s3_sessions_capacity(void) {
  femu_session_registry_t *reg = femu_sessions_create("demo-x", true);
  CHECK(reg != NULL);
  char message[256];
  femu_session_request_t rq;
  char project[32];
  for (unsigned i = 1U; i < FEMU_SESSIONS_MAX; i++) {
    memset(&rq, 0, sizeof(rq));
    /* Descending names, so each insert goes to the front of the sorted rows. */
    snprintf(project, sizeof(project), "demo-%03u", 999U - i);
    rq.has_project = true;
    rq.project = femu_slice_from_cstr(project);
    message[0] = '\0';
    CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 200U && message[0] == '\0');
  }
  CHECK(femu_sessions_count(reg) == FEMU_SESSIONS_MAX && femu_sessions_consistent(reg));
  memset(&rq, 0, sizeof(rq));
  rq.has_project = true;
  rq.project = femu_slice_from_cstr("demo-one-more");
  CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 429U);
  CHECK(strcmp(message, "RESOURCE_EXHAUSTED : femu_cli holds at most 64 sessions") == 0);
  CHECK(femu_sessions_count(reg) == FEMU_SESSIONS_MAX && femu_sessions_consistent(reg));
  /* A request that is wrong anyway is told so first. */
  rq.project = femu_slice_from_cstr("demo-936");
  CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 409U);
  /* Room again after a delete. */
  CHECK(femu_sessions_remove(reg, femu_slice_from_cstr("demo-936")) == 200U);
  CHECK(femu_sessions_count(reg) == FEMU_SESSIONS_MAX - 1U && femu_sessions_consistent(reg));
  rq.project = femu_slice_from_cstr("demo-one-more");
  CHECK(femu_sessions_add(reg, &rq, NULL, 0U) == 200U && femu_sessions_count(reg) == FEMU_SESSIONS_MAX);
  femu_sessions_destroy(reg);

  /* 64 entries of each list are taken, 65 are not. */
  static char names[FEMU_SESSION_MAX_BUCKETS + 1U][16];
  static femu_slice_t items[FEMU_SESSION_MAX_BUCKETS + 1U];
  static bool is_string[FEMU_SESSION_MAX_BUCKETS + 1U];
  for (size_t i = 0U; i <= FEMU_SESSION_MAX_BUCKETS; i++) {
    snprintf(names[i], sizeof(names[i]), "item-%02zu", 99U - i);
    items[i] = femu_slice_from_cstr(names[i]);
    is_string[i] = true;
  }
  reg = femu_sessions_create("demo-x", true);
  memset(&rq, 0, sizeof(rq));
  rq.has_project = true;
  rq.project = femu_slice_from_cstr("demo-a");
  rq.buckets = items;
  rq.bucket_is_string = is_string;
  rq.bucket_count = FEMU_SESSION_MAX_BUCKETS + 1U;
  CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 400U);
  CHECK(strcmp(message, "INVALID_ARGUMENT : femu_cli takes at most 64 buckets per session") == 0);
  rq.bucket_count = 0U;
  rq.api_keys = items;
  rq.api_key_is_string = is_string;
  rq.api_key_count = FEMU_SESSION_MAX_API_KEYS + 1U;
  CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 400U);
  CHECK(strcmp(message, "INVALID_ARGUMENT : femu_cli takes at most 64 apiKeys per session") == 0);
  CHECK(femu_sessions_count(reg) == 1U);
  rq.bucket_count = FEMU_SESSION_MAX_BUCKETS;
  rq.api_key_count = FEMU_SESSION_MAX_API_KEYS;
  CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 200U && femu_sessions_consistent(reg));
  for (size_t i = 0U; i < FEMU_SESSION_MAX_BUCKETS; i++) {
    CHECK(strcmp(femu_sessions_project_of_bucket(reg, items[i]), "demo-a") == 0);
    CHECK(strcmp(femu_sessions_project_of_api_key(reg, items[i]), "demo-a") == 0);
  }
  CHECK(strcmp(femu_sessions_project_of_bucket(reg, items[FEMU_SESSION_MAX_BUCKETS]), "demo-x") == 0);
  CHECK(femu_sessions_project_of_api_key(reg, items[FEMU_SESSION_MAX_API_KEYS]) == NULL);
  /* A second session may declare a bucket and a key of its own beside them, never one of the first's. */
  femu_slice_t one = femu_slice_from_cstr("item-00");
  femu_slice_t taken = items[FEMU_SESSION_MAX_BUCKETS - 1U];
  rq.project = femu_slice_from_cstr("demo-b");
  rq.buckets = &one;
  rq.bucket_count = 1U;
  rq.api_keys = &taken;
  rq.api_key_count = 1U;
  CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 409U);
  rq.api_keys = &one;
  CHECK(femu_sessions_add(reg, &rq, message, sizeof(message)) == 200U && femu_sessions_consistent(reg));
  /* A short message buffer is cut, never overrun. */
  char tiny[10];
  rq.has_project = false;
  CHECK(femu_sessions_add(reg, &rq, tiny, sizeof(tiny)) == 400U && strcmp(tiny, "INVALID_A") == 0);
  femu_sessions_destroy(reg);
}

static int s3_pick(const char *value, const char *const *names, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(value, names[i]) == 0) return (int)i;
  }
  CHECK(false);
  return -1;
}

/* `POST /v1/sessions` over the pairwise table `verification/pict/control-sessions.tsv`: who calls, the demo prefix
 * rule, and what the body carries; the expected answer is worked out here from the reference's order of checks. */
static FEMU_TEST_NOINLINE void test_infra_s3_sessions_pict(void) {
  static const char *const k_callers[] = {"token", "no_token", "wrong_token", "loopback_origin_token",
                                          "loopback_origin_no_token", "foreign_origin"};
  static const char *const k_prefix[] = {"required", "not_required"};
  static const char *const k_projects[] = {"demo_new", "plain_new", "missing", "not_string", "invalid", "held", "default_project"};
  static const char *const k_project_json[] = {"\"demo-new\"", "\"plain-new\"", NULL, "7", "\"Demo_X\"", "\"demo-held\"", "\"demo-test\""};
  static const char *const k_project_text[] = {"demo-new", "plain-new", NULL, NULL, NULL, "demo-held", "demo-test"};
  static const char *const k_names[] = {"absent", "valid", "not_string", "invalid", "held", "default_name"};
  static const char *const k_name_json[] = {NULL, "\"sess-1\"", "5", "\"-bad\"", "\"held\"", "\"default\""};
  static const char *const k_name_text[] = {NULL, "sess-1", NULL, "-bad", "held", "default"};
  static const char *const k_buckets[] = {"absent", "not_array", "empty", "valid", "own_default", "not_string", "invalid",
                                          "held", "other_default"};
  static const char *const k_keys[] = {"absent", "not_array", "empty", "valid", "not_string", "invalid", "held"};
  static const char *const k_key_json[] = {NULL, "{\"a\":1}", "[]", "[\"NewKey_1.x-\"]", "[true]", "[\"bad key\"]", "[\"held-key\"]"};

  FILE *fp = fopen("verification/pict/control-sessions.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  char *cols[8];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, created = 0U, refused_by_caller = 0U;
  static char resp[8192], body[1024], want[1024], headers[512];
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 8U) == 6U);
    int caller = s3_pick(cols[0], k_callers, 6U), prefix = s3_pick(cols[1], k_prefix, 2U);
    int project = s3_pick(cols[2], k_projects, 7U), name = s3_pick(cols[3], k_names, 6U);
    int buckets = s3_pick(cols[4], k_buckets, 9U), keys = s3_pick(cols[5], k_keys, 7U);
    rows++;

    femu_server_t srv;
    femu_server_config_t cfg;
    s3_config(&cfg, false, false);
    cfg.require_control_auth = true;
    cfg.sessions_allow_non_demo_projects = prefix == 1;
    CHECK(femu_server_init(&srv, &cfg));
    char auth[128];
    s3_bearer(&srv, auth);
    s3_ctl(&srv, "POST", "/v1/sessions", auth,
           "{\"project\":\"demo-held\",\"name\":\"held\",\"buckets\":[\"held-bucket\"],\"apiKeys\":[\"held-key\"]}", resp,
           sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && femu_sessions_count(srv.sessions) == 2U);

    /* The body. */
    const char *own = k_project_text[project] != NULL ? k_project_text[project] : "demo-new";
    char bucket_json[128];
    const char *bj = NULL;
    switch (buckets) {
      case 1: bj = "\"x\""; break;
      case 2: bj = "[]"; break;
      case 3: bj = "[\"new-bucket\"]"; break;
      case 4:
        snprintf(bucket_json, sizeof(bucket_json), "[\"%s.appspot.com\"]", own);
        bj = bucket_json;
        break;
      case 5: bj = "[1]"; break;
      case 6: bj = "[\"Bad Bucket\"]"; break;
      case 7: bj = "[\"held-bucket\"]"; break;
      case 8: bj = "[\"demo-elsewhere.appspot.com\"]"; break;
      default: break;
    }
    size_t bn = (size_t)snprintf(body, sizeof(body), "{\"x\":0");
    if (k_project_json[project] != NULL) bn += (size_t)snprintf(body + bn, sizeof(body) - bn, ",\"project\":%s", k_project_json[project]);
    if (k_name_json[name] != NULL) bn += (size_t)snprintf(body + bn, sizeof(body) - bn, ",\"name\":%s", k_name_json[name]);
    if (bj != NULL) bn += (size_t)snprintf(body + bn, sizeof(body) - bn, ",\"buckets\":%s", bj);
    if (k_key_json[keys] != NULL) bn += (size_t)snprintf(body + bn, sizeof(body) - bn, ",\"apiKeys\":%s", k_key_json[keys]);
    snprintf(body + bn, sizeof(body) - bn, "}");

    /* The caller. */
    char wrong[65];
    memcpy(wrong, srv.control_token, 65U);
    wrong[63] = wrong[63] == '0' ? '1' : '0';
    headers[0] = '\0';
    if (caller == 0 || caller == 3) snprintf(headers, sizeof(headers), "%s", auth);
    if (caller == 2) snprintf(headers, sizeof(headers), "Authorization: Bearer %s\r\n", wrong);
    if (caller == 3 || caller == 4) strcat(headers, "Origin: http://localhost:3000\r\n");
    if (caller == 5) snprintf(headers, sizeof(headers), "%sOrigin: https://evil.example\r\n", auth);

    /* The expected answer. */
    unsigned status = 200U;
    const char *session = NULL;
    if (caller == 5) {
      status = 403U;
      snprintf(want, sizeof(want), "forbidden origin");
    } else if (caller == 1 || caller == 2 || caller == 4) {
      status = 401U;
      snprintf(want, sizeof(want), "{\"error\":{\"code\":401,\"message\":\"UNAUTHENTICATED\",\"status\":\"UNAUTHENTICATED\"}}");
    } else if (project == 2 || project == 3) {
      status = 400U;
      snprintf(want, sizeof(want), S3_ERR(400, "INVALID_ARGUMENT : project is required"));
    } else if (project == 4) {
      status = 400U;
      snprintf(want, sizeof(want), S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)"));
    } else if (prefix == 0 && project == 1) {
      status = 400U;
      snprintf(want, sizeof(want), S3_ERR(400, "INVALID_ARGUMENT : projects must start with demo- (projects.requireDemoPrefix)"));
    } else {
      session = k_name_text[name] != NULL ? k_name_text[name] : k_project_text[project];
      if (name == 3) {
        status = 400U;
        snprintf(want, sizeof(want), S3_ERR(400, "INVALID_ARGUMENT : name must be lowercase letters, digits and dashes (1..=63)"));
      } else if (strcmp(session, "held") == 0 || strcmp(session, "default") == 0) {
        status = 409U;
        snprintf(want, sizeof(want), "{\"error\":{\"code\":409,\"message\":\"ALREADY_EXISTS : session \\\"%s\\\"\"}}", session);
      } else if (project == 5 || project == 6) {
        status = 409U;
        snprintf(want, sizeof(want), "{\"error\":{\"code\":409,\"message\":\"ALREADY_EXISTS : project \\\"%s\\\" already has a session\"}}",
                 k_project_text[project]);
      } else if (buckets == 5) {
        status = 400U;
        snprintf(want, sizeof(want), S3_ERR(400, "INVALID_ARGUMENT : buckets[0] must be a string"));
      } else if (buckets == 6) {
        status = 400U;
        snprintf(want, sizeof(want), S3_ERR(400, "INVALID_ARGUMENT : buckets[0]: bucket name contains an invalid character"));
      } else if (keys == 4 || keys == 5) {
        status = 400U;
        snprintf(want, sizeof(want), S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]"));
      } else if (buckets == 7) {
        status = 409U;
        snprintf(want, sizeof(want), S3_ERR(409, "ALREADY_EXISTS : bucket \\\"held-bucket\\\" belongs to project \\\"demo-held\\\""));
      } else if (buckets == 8) {
        status = 409U;
        snprintf(want, sizeof(want),
                 S3_ERR(409, "ALREADY_EXISTS : bucket \\\"demo-elsewhere.appspot.com\\\" is another project's default bucket"));
      } else if (keys == 6) {
        status = 409U;
        snprintf(want, sizeof(want), S3_ERR(409, "ALREADY_EXISTS : API key \\\"held-key\\\" belongs to project \\\"demo-held\\\""));
      } else {
        snprintf(want, sizeof(want), "{\"buckets\":%s,\"created\":true,\"name\":\"%s\",\"project\":\"%s\"}",
                 buckets >= 3 ? bj : "[]", session, k_project_text[project]);
      }
    }

    s3_ctl(&srv, "POST", "/v1/sessions", headers, body, resp, sizeof(resp));
    if (!s3_is(resp, status, want)) {
      fprintf(stderr, "pict row %zu: %s\n", rows, body);
      CHECK(false);
    }
    CHECK(femu_sessions_consistent(srv.sessions));
    if (status == 200U) {
      created++;
      CHECK(femu_sessions_count(srv.sessions) == 3U);
      CHECK(strcmp(femu_sessions_project(srv.sessions, femu_slice_from_cstr(session)), k_project_text[project]) == 0);
      const char *key_owner = femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("NewKey_1.x-"));
      CHECK(keys == 3 ? (key_owner != NULL && strcmp(key_owner, k_project_text[project]) == 0) : key_owner == NULL);
      const char *bucket_owner = femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("new-bucket"));
      CHECK(strcmp(bucket_owner, buckets == 3 ? k_project_text[project] : "demo-test") == 0);
    } else {
      if (status == 401U || status == 403U) refused_by_caller++;
      CHECK(femu_sessions_count(srv.sessions) == 2U);
      CHECK(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("NewKey_1.x-")) == NULL);
      CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("new-bucket")), "demo-test") == 0);
    }
    /* What the held session declared is still its own. */
    CHECK(strcmp(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("held-key")), "demo-held") == 0);
    CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("held-bucket")), "demo-held") == 0);
    femu_server_destroy(&srv);
  }
  fclose(fp);
  CHECK(rows >= 70U && created >= 5U && refused_by_caller >= 10U);
}

#define S3_ORIGIN_403 "forbidden origin"
#define S3_BROWSER_403                                                                                               \
  "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"CONTROL_TOKEN_REQUIRED : browser requests need " \
  "Authorization: Bearer <control token>\"}}"
#define S3_TOKEN_401 "{\"error\":{\"code\":401,\"message\":\"UNAUTHENTICATED\",\"status\":\"UNAUTHENTICATED\"}}"

/* The new routes sit behind the control port's admission: who is let in and who is not, and that a refused request
 * changes nothing. */
static FEMU_TEST_NOINLINE void test_infra_s3_control_admission(void) {
  static char resp[8192], headers[512];
  char auth[128], wrong_auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;

  for (int require = 0; require < 2; require++) {
    s3_config(&cfg, false, false);
    cfg.require_control_auth = require == 1;
    CHECK(femu_server_init(&srv, &cfg));
    s3_bearer(&srv, auth);
    memcpy(wrong_auth, auth, sizeof(auth));
    char *last = wrong_auth + strlen("Authorization: Bearer ") + 63U;
    *last = *last == 'f' ? 'e' : 'f';
    s3_ctl(&srv, "PUT", "/v1/rules", auth, S3_ALLOW_ALL_RULES, resp, sizeof(resp));
    CHECK(srv.services.active_rules != NULL);
    s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-kept\",\"name\":\"kept\"}", resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && femu_sessions_count(srv.sessions) == 2U);

    static const struct {
      const char *method, *path, *body;
    } k_writes[] = {
        {"DELETE", "/v1/rules", NULL},
        {"POST", "/v1/sessions", "{\"project\":\"demo-new\"}"},
        {"DELETE", "/v1/sessions/kept", NULL},
    };
    static const char *const k_reads[] = {"/v1/sessions", "/v1/sessions/default", "/v1/sessions/kept"};
    /* A page on another site is refused on every route, with or without the token; several `Origin`s too. */
    static const char *const k_foreign[] = {
        "Origin: https://evil.example\r\n",
        "Origin: http://127.0.0.1.evil.example\r\n",
        "Origin: null\r\n",
        "Origin: http://localhost\r\nOrigin: http://localhost\r\n",
    };
    for (size_t f = 0U; f < sizeof(k_foreign) / sizeof(k_foreign[0]); f++) {
      for (int with_token = 0; with_token < 2; with_token++) {
        snprintf(headers, sizeof(headers), "%s%s", with_token == 1 ? auth : "", k_foreign[f]);
        for (size_t i = 0U; i < 3U; i++) {
          CHECK(s3_is(s3_ctl(&srv, k_writes[i].method, k_writes[i].path, headers, k_writes[i].body, resp, sizeof(resp)), 403U,
                      S3_ORIGIN_403));
          CHECK(s3_is(s3_ctl(&srv, "GET", k_reads[i], headers, NULL, resp, sizeof(resp)), 403U, S3_ORIGIN_403));
        }
      }
    }
    CHECK(srv.services.active_rules != NULL && femu_sessions_count(srv.sessions) == 2U);

    /* Without the token, or with a wrong one. */
    static const char *const k_bad_tokens[] = {
        "",
        NULL, /* the token with its last digit changed */
        "Authorization: Bearer \r\n",
        "Authorization: Bearer 0000000000000000000000000000000000000000000000000000000000000000\r\n",
        "Authorization: Basic dXNlcjpwYXNz\r\n",
        "Authorization: bearer-is-not-this\r\n",
    };
    for (size_t t = 0U; t < sizeof(k_bad_tokens) / sizeof(k_bad_tokens[0]); t++) {
      const char *token = k_bad_tokens[t] != NULL ? k_bad_tokens[t] : wrong_auth;
      for (int browser = 0; browser < 2; browser++) {
        snprintf(headers, sizeof(headers), "%s%s", token, browser == 1 ? "Origin: http://localhost:3000\r\n" : "");
        for (size_t i = 0U; i < 3U; i++) {
          s3_ctl(&srv, k_writes[i].method, k_writes[i].path, headers, k_writes[i].body, resp, sizeof(resp));
          if (require == 1) {
            CHECK(s3_is(resp, 401U, S3_TOKEN_401));
          } else if (browser == 1) {
            CHECK(s3_is(resp, 403U, S3_BROWSER_403));
          } else {
            /* A local process without a token is let in when the daemon does not require one: undo what it did. */
            CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
            if (i == 0U) {
              CHECK(srv.services.active_rules == NULL);
              s3_ctl(&srv, "PUT", "/v1/rules", auth, S3_ALLOW_ALL_RULES, resp, sizeof(resp));
            } else if (i == 1U) {
              CHECK(femu_sessions_count(srv.sessions) == 3U);
              CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/demo-new", auth, NULL, resp, sizeof(resp)), 200U,
                          "{\"deleted\":true,\"project\":\"demo-new\",\"session\":\"demo-new\"}"));
            } else {
              CHECK(femu_sessions_count(srv.sessions) == 1U);
              s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-kept\",\"name\":\"kept\"}", resp, sizeof(resp));
            }
          }
          CHECK(srv.services.active_rules != NULL && femu_sessions_count(srv.sessions) == 2U);
          /* Reads: refused only where the daemon requires the token. */
          s3_ctl(&srv, "GET", k_reads[i], headers, NULL, resp, sizeof(resp));
          if (require == 1) {
            CHECK(s3_is(resp, 401U, S3_TOKEN_401));
          } else {
            CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
          }
        }
      }
    }
    /* Other marks of a browser count as one too. */
    if (require == 0) {
      static const char *const k_browser[] = {"Sec-Fetch-Site: same-origin\r\n", "Referer: http://localhost/\r\n", "Cookie: a=b\r\n",
                                              "Sec-Fetch-Dest: empty\r\n"};
      for (size_t b = 0U; b < 4U; b++) {
        for (size_t i = 0U; i < 3U; i++) {
          CHECK(s3_is(s3_ctl(&srv, k_writes[i].method, k_writes[i].path, k_browser[b], k_writes[i].body, resp, sizeof(resp)),
                      403U, S3_BROWSER_403));
        }
      }
      CHECK(srv.services.active_rules != NULL && femu_sessions_count(srv.sessions) == 2U);
    }

    /* With the token: a local process and a page on loopback are both let in. */
    for (int browser = 0; browser < 2; browser++) {
      snprintf(headers, sizeof(headers), "%s%s", auth, browser == 1 ? "Origin: http://127.0.0.1:5173\r\n" : "");
      for (size_t i = 0U; i < 3U; i++) {
        s3_ctl(&srv, "GET", k_reads[i], headers, NULL, resp, sizeof(resp));
        CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
      }
      CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/rules", headers, NULL, resp, sizeof(resp)), 200U, "{\"loaded\":false}"));
      CHECK(srv.services.active_rules == NULL);
      CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", headers, "{\"project\":\"demo-new\"}", resp, sizeof(resp)), 200U,
                  "{\"buckets\":[],\"created\":true,\"name\":\"demo-new\",\"project\":\"demo-new\"}"));
      CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/demo-new", headers, NULL, resp, sizeof(resp)), 200U,
                  "{\"deleted\":true,\"project\":\"demo-new\",\"session\":\"demo-new\"}"));
      s3_ctl(&srv, "PUT", "/v1/rules", auth, S3_ALLOW_ALL_RULES, resp, sizeof(resp));
      CHECK(srv.services.active_rules != NULL && femu_sessions_count(srv.sessions) == 2U);
    }
    /* No answer ever repeats the control token. */
    s3_ctl(&srv, "GET", "/v1/sessions", auth, NULL, resp, sizeof(resp));
    CHECK(strstr(resp, srv.control_token) == NULL);
    s3_ctl(&srv, "POST", "/v1/sessions", wrong_auth, "{}", resp, sizeof(resp));
    CHECK(strstr(resp, srv.control_token) == NULL && strstr(resp, wrong_auth + 22) == NULL);
    femu_server_destroy(&srv);
  }
}

/* Hostile input: NUL and control bytes, oversized names, lists and bodies. Nothing is registered, nothing hostile is
 * repeated in an answer. */
static FEMU_TEST_NOINLINE void test_infra_s3_control_hostile(void) {
  static char resp[16384];
  static char big[300000];
  char auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  s3_ctl(&srv, "GET", "/v1/sessions", NULL, NULL, resp, sizeof(resp));

  /* A raw NUL or control byte in the body is not JSON. */
  static const char k_nul_body[] = "{\"project\":\"demo-a\0b\"}";
  s3_send(&srv, srv.bound_http_port, "POST", "/v1/sessions", auth, k_nul_body, sizeof(k_nul_body) - 1U, resp, sizeof(resp));
  CHECK(s3_is(resp, 400U, S3_ERR(400, "INVALID_JSON_PAYLOAD")));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-a\x01\"}", resp, sizeof(resp)), 400U,
              S3_ERR(400, "INVALID_JSON_PAYLOAD")));
  /* Escaped ones reach the validation and are refused there, in every field. */
  static const char *const k_escaped[] = {
      "{\"project\":\"demo-a\\u0000\"}",
      "{\"project\":\"demo-a\\n\"}",
      "{\"project\":\"demo-a\\u007f\"}",
      "{\"project\":\"demo-a\",\"name\":\"n\\u0000\"}",
      "{\"project\":\"demo-a\",\"name\":\"n\\r\\nX-Injected: 1\"}",
      "{\"project\":\"demo-a\",\"buckets\":[\"b\\u0000\"]}",
      "{\"project\":\"demo-a\",\"buckets\":[\"b\\u001b[31m\"]}",
      "{\"project\":\"demo-a\",\"apiKeys\":[\"k\\u0000\"]}",
      "{\"project\":\"demo-a\",\"apiKeys\":[\"k\\t\"]}",
      "{\"project\":\"demo-a\",\"apiKeys\":[\"k\\u2028\"]}",
  };
  for (size_t i = 0U; i < sizeof(k_escaped) / sizeof(k_escaped[0]); i++) {
    s3_ctl(&srv, "POST", "/v1/sessions", auth, k_escaped[i], resp, sizeof(resp));
    const char *sep = strstr(resp, "\r\n\r\n");
    CHECK(strstr(resp, "HTTP/1.1 400 ") == resp && sep != NULL && strstr(sep, "INVALID_ARGUMENT : ") != NULL);
    CHECK(strstr(resp, "X-Injected") == NULL && strstr(sep, "[31m") == NULL);
    for (const char *ch = sep + 4; *ch != '\0'; ch++) CHECK((unsigned char)*ch >= 0x20U && (unsigned char)*ch < 0x7FU);
    CHECK(femu_sessions_count(srv.sessions) == 1U);
  }

  /* Oversized values. */
  size_t n = (size_t)snprintf(big, sizeof(big), "{\"project\":\"demo-");
  memset(big + n, 'a', 100000U);
  n += 100000U;
  memcpy(big + n, "\"}", 3U);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, big, resp, sizeof(resp)), 400U,
              S3_ERR(400, "INVALID_ARGUMENT : project must be lowercase letters, digits and dashes (1..=63)")));
  n = (size_t)snprintf(big, sizeof(big), "{\"project\":\"demo-a\",\"apiKeys\":[\"");
  memset(big + n, 'K', 100000U);
  n += 100000U;
  memcpy(big + n, "\"]}", 4U);
  s3_ctl(&srv, "POST", "/v1/sessions", auth, big, resp, sizeof(resp));
  CHECK(s3_is(resp, 400U, S3_ERR(400, "INVALID_ARGUMENT : apiKeys[0] must be 1..=128 of [A-Za-z0-9._-]")));
  CHECK(strstr(resp, "KKKKKKKK") == NULL);
  /* More entries than a session holds: each is valid, the list is too long. */
  for (int which = 0; which < 2; which++) {
    n = (size_t)snprintf(big, sizeof(big), "{\"project\":\"demo-a\",\"%s\":[", which == 0 ? "buckets" : "apiKeys");
    for (int i = 0; i < 65; i++) n += (size_t)snprintf(big + n, sizeof(big) - n, "%s\"e%d\"", i == 0 ? "" : ",", i);
    snprintf(big + n, sizeof(big) - n, "]}");
    CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, big, resp, sizeof(resp)), 400U,
                which == 0 ? S3_ERR(400, "INVALID_ARGUMENT : femu_cli takes at most 64 buckets per session")
                           : S3_ERR(400, "INVALID_ARGUMENT : femu_cli takes at most 64 apiKeys per session")));
  }
  /* A body over the control port's limit is refused before it is read as a request. */
  memset(big, ' ', sizeof(big) - 1U);
  memcpy(big, "{\"project\":\"demo-a\"", 19U);
  big[sizeof(big) - 2U] = '}';
  big[sizeof(big) - 1U] = '\0';
  s3_ctl(&srv, "POST", "/v1/sessions", auth, big, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 413 ") == resp);
  CHECK(femu_sessions_count(srv.sessions) == 1U && femu_sessions_consistent(srv.sessions));
  /* Deeply nested JSON is not JSON this build reads. */
  memset(big, '[', 5000U);
  big[5000] = '\0';
  s3_ctl(&srv, "POST", "/v1/sessions", auth, big, resp, sizeof(resp));
  CHECK(s3_is(resp, 400U, S3_ERR(400, "INVALID_JSON_PAYLOAD")));

  /* An unknown session's printable name appears in the complete 404 message. */
  static const size_t name_lengths[] = {1U, 128U, 129U, 1500U};
  static char path[2048], expected[2048];
  n = (size_t)snprintf(path, sizeof(path), "/v1/sessions/");
  CHECK(s3_is(s3_ctl(&srv, "GET", path, NULL, NULL, resp, sizeof(resp)), 404U, S3_ERR(404, "NOT_FOUND")));
  for (size_t i = 0U; i < sizeof(name_lengths) / sizeof(name_lengths[0]); i++) {
    memset(path + n, 'x', name_lengths[i]);
    path[n + name_lengths[i]] = '\0';
    int body_len = snprintf(expected, sizeof(expected),
                            S3_ERR(404, "NOT_FOUND : no session \\\"%s\\\" (POST /v1/sessions creates one)"),
                            path + n);
    CHECK(body_len > 0 && (size_t)body_len < sizeof(expected));
    CHECK(s3_is(s3_ctl(&srv, "GET", path, NULL, NULL, resp, sizeof(resp)), 404U, expected));
    CHECK(s3_is(s3_ctl(&srv, "DELETE", path, auth, NULL, resp, sizeof(resp)), 404U, expected));
  }
  /* Control bytes and non-ASCII bytes never reach the response body. */
  static const char *const k_paths[] = {"/v1/sessions/a\x01-b", "/v1/sessions/a\x7f", "/v1/sessions/\xc3\xa9", "/v1/sessions/a\x1b[31m"};
  for (size_t i = 0U; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
    for (int del = 0; del < 2; del++) {
      s3_ctl(&srv, del == 1 ? "DELETE" : "GET", k_paths[i], auth, NULL, resp, sizeof(resp));
      const char *sep = strstr(resp, "\r\n\r\n");
      CHECK(strstr(resp, "HTTP/1.1 4") == resp && sep != NULL);
      for (const char *ch = sep + 4; *ch != '\0'; ch++) CHECK((unsigned char)*ch >= 0x20U && (unsigned char)*ch < 0x7FU);
    }
  }
  /* Percent-escapes are not decoded into the answer. */
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/a%00b", NULL, NULL, resp, sizeof(resp)), 404U,
              S3_ERR(404, "NOT_FOUND : no session \\\"a%00b\\\" (POST /v1/sessions creates one)")));
  CHECK(femu_sessions_count(srv.sessions) == 1U && femu_sessions_consistent(srv.sessions));
  femu_server_destroy(&srv);
}

/* Boundaries the first mutation run left: reason phrases, one-character projects, the ends of the API key
 * alphabet, the order of the kept sets, the 64th session over HTTP, and the smallest message buffers. */
static FEMU_TEST_NOINLINE void test_infra_s3_edges(void) {
  static char resp[16384];
  char auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.sessions_allow_non_demo_projects = true;
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  /* The reason phrases. */
  CHECK(strstr(s3_ctl(&srv, "GET", "/v1/sessions", NULL, NULL, resp, sizeof(resp)), "HTTP/1.1 200 OK\r\n") == resp);
  CHECK(strstr(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{}", resp, sizeof(resp)), "HTTP/1.1 400 Bad Request\r\n") == resp);
  CHECK(strstr(s3_ctl(&srv, "GET", "/v1/sessions/nope", NULL, NULL, resp, sizeof(resp)), "HTTP/1.1 404 Not Found\r\n") == resp);
  CHECK(strstr(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-test\"}", resp, sizeof(resp)),
               "HTTP/1.1 409 Conflict\r\n") == resp);
  /* A one-character project owns its conventional bucket names. */
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"0\",\"apiKeys\":[\"azAZ09._-\",\"a\",\"Z\",\"z\",\"A\"]}", resp,
                     sizeof(resp)),
              200U, "{\"buckets\":[],\"created\":true,\"name\":\"0\",\"project\":\"0\"}"));
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("0.appspot.com")), "0") == 0);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("0.firebasestorage.app")), "0") == 0);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"1\",\"buckets\":[\"0.appspot.com\"]}", resp, sizeof(resp)),
              409U, S3_ERR(409, "ALREADY_EXISTS : bucket \\\"0.appspot.com\\\" belongs to project \\\"0\\\"")));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"1\",\"buckets\":[\"2.appspot.com\"]}", resp, sizeof(resp)),
              409U, S3_ERR(409, "ALREADY_EXISTS : bucket \\\"2.appspot.com\\\" is another project's default bucket")));
  /* The kept set is in byte order, a prefix before the longer name, adjacent letters in order. */
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth,
                     "{\"project\":\"1\",\"buckets\":[\"ab\",\"a\",\"abc\",\"b\",\"a\",\"c\",\"b\",\"aa\"],\"apiKeys\":[\"b\",\"c\",\"ab\"]}",
                     resp, sizeof(resp)),
              200U, "{\"buckets\":[\"ab\",\"a\",\"abc\",\"b\",\"a\",\"c\",\"b\",\"aa\"],\"created\":true,\"name\":\"1\",\"project\":\"1\"}"));
  CHECK(femu_sessions_consistent(srv.sessions));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions", NULL, NULL, resp, sizeof(resp)), 200U,
              "{\"sessions\":[{\"buckets\":[],\"name\":\"0\",\"project\":\"0\"},{\"buckets\":[\"a\",\"aa\",\"ab\",\"abc\",\"b\",\"c\"],"
              "\"name\":\"1\",\"project\":\"1\"},{\"buckets\":[],\"name\":\"default\",\"project\":\"demo-test\"}]}"));
  /* A lone `:` after a session's name is an action, not the session. */
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/1:", NULL, NULL, resp, sizeof(resp)), 404U,
              S3_ERR(404, "NOT_FOUND : femu_cli serves this route for the default session only")));
  /* Printable names are repeated up to `~`; a name whose last byte is not ASCII is not. */
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/sessions/a~b!", NULL, NULL, resp, sizeof(resp)), 404U,
              S3_ERR(404, "NOT_FOUND : no session \\\"a~b!\\\" (POST /v1/sessions creates one)")));
  s3_ctl(&srv, "GET", "/v1/sessions/a\xe9", NULL, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 4") == resp && strstr(resp, "no session") == NULL);
  femu_server_destroy(&srv);

  /* `demo-` alone is a project with the prefix. The 64th session over HTTP is refused with 429. */
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-\"}", resp, sizeof(resp)), 200U,
              "{\"buckets\":[],\"created\":true,\"name\":\"demo-\",\"project\":\"demo-\"}"));
  for (unsigned i = 2U; i < FEMU_SESSIONS_MAX; i++) {
    char body[64];
    snprintf(body, sizeof(body), "{\"project\":\"demo-%02u\"}", i);
    CHECK(strstr(s3_ctl(&srv, "POST", "/v1/sessions", auth, body, resp, sizeof(resp)), "HTTP/1.1 200 OK\r\n") == resp);
  }
  CHECK(femu_sessions_count(srv.sessions) == FEMU_SESSIONS_MAX);
  s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-more\",\"apiKeys\":[\"k\"],\"buckets\":[\"b\"]}", resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 429 Too Many Requests\r\n") == resp &&
        s3_is(resp, 429U, S3_ERR(429, "RESOURCE_EXHAUSTED : femu_cli holds at most 64 sessions")));
  /* The lookups walk exactly the registered rows of a full registry. */
  CHECK(femu_sessions_project_of_api_key(srv.sessions, femu_slice_from_cstr("k")) == NULL);
  CHECK(strcmp(femu_sessions_project_of_bucket(srv.sessions, femu_slice_from_cstr("b")), "demo-test") == 0);
  CHECK(femu_sessions_project(srv.sessions, femu_slice_from_cstr("demo-more")) == NULL);
  CHECK(femu_sessions_consistent(srv.sessions));
  femu_server_destroy(&srv);

  /* A one-byte message buffer holds the terminator only. */
  femu_session_registry_t *reg = femu_sessions_create("demo-x", true);
  femu_session_request_t rq;
  memset(&rq, 0, sizeof(rq));
  char one[2] = {'x', 'y'};
  CHECK(femu_sessions_add(reg, &rq, one, 1U) == 400U && one[0] == '\0' && one[1] == 'y');
  femu_sessions_destroy(reg);
  femu_product_selection_t sel;
  one[0] = 'x';
  CHECK(!femu_product_selection_parse("pubsub:a", &sel, one, 1U) && one[0] == '\0' && one[1] == 'y');
  /* Applying touches only the products' own slots. */
  femu_server_config_t pc;
  memset(&pc, 0, sizeof(pc));
  pc.product_ports[FEMU_PRODUCT_COUNT].enabled = true;
  pc.product_ports[FEMU_PRODUCT_COUNT].port = 7U;
  pc.product_ports[FEMU_PRODUCT_COUNT].ready_env = "KEPT";
  femu_product_port_request_t requests[FEMU_PRODUCT_COUNT + 1U];
  memset(requests, 0, sizeof(requests));
  CHECK(femu_product_selection_parse(NULL, &sel, NULL, 0U));
  femu_product_ports_apply(&pc, &sel, requests);
  CHECK(pc.product_ports[FEMU_PRODUCT_COUNT].enabled && pc.product_ports[FEMU_PRODUCT_COUNT].port == 7U && strcmp(pc.product_ports[FEMU_PRODUCT_COUNT].ready_env, "KEPT") == 0);

  /* A long unknown `emulators` entry is named by its first 200 bytes. */
  static femu_firebase_json_t fb;
  static char doc[1024], notes[4096], want[512];
  char err[256];
  for (size_t len = 199U; len <= 201U; len++) {
    size_t n = (size_t)snprintf(doc, sizeof(doc), "{\"emulators\":{\"");
    memset(doc + n, 'k', len);
    n += len;
    memcpy(doc + n, "\":1}}", 6U);
    notes[0] = '\0';
    CHECK(femu_firebase_json_parse(femu_slice_from_cstr(doc), "firebase.json", "/w", &fb, ci_collect_note, notes, err, sizeof(err)));
    n = (size_t)snprintf(want, sizeof(want), "emulators.");
    memset(want + n, 'k', len < 200U ? len : 200U);
    n += len < 200U ? len : 200U;
    snprintf(want + n, sizeof(want) - n, " in firebase.json is not read by fireemu and is ignored\n");
    CHECK(strcmp(notes, want) == 0);
  }
}

/* --- femu_cli --- */

/* Starts `./build/femu_cli` with `args` and a pipe as stdin, waits for `ready`, copies it to `text`, sends one
 * `GET /` to each `ports[i]` named by `vars[i]` in the ready file's environment (0 when absent) and keeps the status
 * line in `status[i]`; then closes stdin and reaps the daemon. Returns its exit code. */
static int s3_cli_live(const char *const *args, const char *ready, char *text, size_t text_cap, const char *const *vars,
                       unsigned *ports, char status[][64], size_t var_count) {
  int in[2];
  CHECK(pipe(in) == 0);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull < 0 || dup2(in[0], 0) < 0 || dup2(devnull, 1) < 0 || dup2(devnull, 2) < 0) _exit(127);
    close(in[1]);
    execv("./build/femu_cli", (char *const *)(uintptr_t)args);
    _exit(127);
  }
  close(in[0]);
  bool up = false;
  for (int spin = 0; spin < 2000 && !up; spin++) {
    int wstatus = 0;
    if (waitpid(pid, &wstatus, WNOHANG) == pid) {
      close(in[1]);
      text[0] = '\0';
      return WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
    }
    up = access(ready, F_OK) == 0;
    if (!up) usleep(5000);
  }
  CHECK(up);
  s3_read_file(ready, text, text_cap);
  for (size_t i = 0U; i < var_count; i++) {
    char needle[96];
    snprintf(needle, sizeof(needle), "\"%s\":\"127.0.0.1:", vars[i]);
    const char *at = strstr(text, needle);
    ports[i] = at != NULL ? (unsigned)strtoul(at + strlen(needle), NULL, 10) : 0U;
    status[i][0] = '\0';
    if (ports[i] == 0U) continue;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)ports[i]);
    CHECK(connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0);
    char req[128];
    int rn = snprintf(req, sizeof(req), "GET / HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n", ports[i]);
    CHECK(write(fd, req, (size_t)rn) == rn);
    size_t got = 0U;
    for (;;) {
      ssize_t r = read(fd, status[i] + got, 63U - got);
      if (r <= 0 || (got += (size_t)r) >= 63U) break;
    }
    status[i][got] = '\0';
    close(fd);
  }
  close(in[1]);
  int wstatus = 0;
  CHECK(waitpid(pid, &wstatus, 0) == pid && WIFEXITED(wstatus));
  return WEXITSTATUS(wstatus);
}

/* `femu_cli up`: `--database-port`, `--pubsub-port`, `--only`, the configuration's `daemon.*Port` and
 * `firebase.json`'s `emulators`, through to `ready.json` and the open port. */
static FEMU_TEST_NOINLINE void test_infra_s3_cli(void) {
  static char out[8192], errout[8192], text[4096];
  static const char *const k_vars[] = {"FIREBASE_DATABASE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST"};
  static const char k_db_note[] =
      "note: femu_cli opens the database port but does not implement the product yet (every request is answered 501)\n";
  static const char k_ps_note[] =
      "note: femu_cli opens the pubsub port but does not implement the product yet (every request is answered 501)\n";
  unsigned ports[2];
  char status[2][64];
  char dir[] = "/tmp/femu_s3_cli_XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  char ready[128], conf[128], fbj[128], badconf[128];
  snprintf(ready, sizeof(ready), "%s/ready.json", dir);
  snprintf(conf, sizeof(conf), "%s/fireemu.json", dir);
  snprintf(fbj, sizeof(fbj), "%s/firebase.json", dir);
  snprintf(badconf, sizeof(badconf), "%s/bad.json", dir);

  /* Neither flag: neither port, neither variable. */
  const char *const k_plain[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--functions-port", "0",
                                 "--ready-file", ready, "--owner-stdin", NULL};
  CHECK(s3_cli_live(k_plain, ready, text, sizeof(text), k_vars, ports, status, 2U) == 0);
  CHECK(ports[0] == 0U && ports[1] == 0U && strstr(text, "\"FIRESTORE_EMULATOR_HOST\"") != NULL);
  CHECK(ci_run_cli(k_plain, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(errout, "does not implement the product") == NULL);

  /* Both flags. */
  const char *const k_both[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--functions-port", "0",
                                "--database-port", "0", "--pubsub-port", "0", "--ready-file", ready, "--owner-stdin", NULL};
  CHECK(s3_cli_live(k_both, ready, text, sizeof(text), k_vars, ports, status, 2U) == 0);
  CHECK(ports[0] != 0U && ports[1] != 0U && ports[0] != ports[1]);
  /* The Realtime Database serves REST (RTDB-5): `GET /` lacks `.json` (400). Pub/Sub is served since PS-7: `/` is
   * outside its REST surface (404). Neither placeholder note is printed. */
  CHECK(strncmp(status[0], "HTTP/1.1 400 Bad Request\r\n", 26U) == 0 && strncmp(status[1], "HTTP/1.1 404 Not Found\r\n", 24U) == 0);
  CHECK(ci_run_cli(k_both, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(errout, k_db_note) == NULL && strstr(errout, k_ps_note) == NULL);
  /* One flag. */
  const char *const k_db[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--functions-port", "0",
                              "--database-port", "0", "--ready-file", ready, "--owner-stdin", NULL};
  CHECK(s3_cli_live(k_db, ready, text, sizeof(text), k_vars, ports, status, 2U) == 0);
  CHECK(ports[0] != 0U && ports[1] == 0U);
  const char *const k_ps[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--functions-port", "0",
                              "--pubsub-port", "0", "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_ps, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(errout, k_db_note) == NULL && strstr(errout, k_ps_note) == NULL);

  /* `--only` decides: a product it leaves out does not start even with its flag. */
  const char *const k_only_ps[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--functions-port", "0",
                                   "--database-port", "0", "--pubsub-port", "0", "--only", "firestore,pubsub",
                                   "--ready-file", ready, "--owner-stdin", NULL};
  CHECK(s3_cli_live(k_only_ps, ready, text, sizeof(text), k_vars, ports, status, 2U) == 0);
  CHECK(ports[0] == 0U && ports[1] != 0U);
  const char *const k_only_none[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--functions-port", "0",
                                     "--database-port", "0", "--pubsub-port", "0", "--only", "firestore,auth", "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_only_none, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(errout, "does not implement the product") == NULL);
  const char *const k_only_qualified[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--only",
                                          "database:main", "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_only_qualified, out, sizeof(out), errout, sizeof(errout)) == 2);
  CHECK(strcmp(errout, "error: --only: \"database\" takes no `:main` qualifier; only `functions:<codebase>` and "
                       "`storage:<target>` do\n") == 0);

  /* A single positive sign and arbitrary leading zeroes are valid even on a shadowed flag. */
  const char *const k_decimal[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0",
                                   "--database-port", "+1", "--pubsub-port", "+0000065535", "--tasks-port", "0000000",
                                   "--database-port", "+000000", "--pubsub-port", "+0", "--ui-port", "+0000000",
                                   "--only", "database,pubsub", "--ready-file", ready, "--owner-stdin", NULL};
  CHECK(s3_cli_live(k_decimal, ready, text, sizeof(text), k_vars, ports, status, 2U) == 0);
  CHECK(ports[0] != 0U && ports[1] != 0U && ports[0] != ports[1]);

  /* A port that is not a port stops the start. */
  static const char *const k_bad_ports[] = {"", "x", "-1", "65536", "1.5", " 1", "1 ", "+", "++1", "-0", "+00065536", "0x10", "999999", "12a"};
  for (size_t i = 0U; i < sizeof(k_bad_ports) / sizeof(k_bad_ports[0]); i++) {
    for (int which = 0; which < 2; which++) {
      const char *flag = which == 0 ? "--database-port" : "--pubsub-port";
      const char *const k_args[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", flag, k_bad_ports[i],
                                    "--owner-stdin", NULL};
      char want[128];
      CHECK(ci_run_cli(k_args, out, sizeof(out), errout, sizeof(errout)) == 2);
      const char *reason = i == 0 ? "cannot parse integer from empty string" :
                           i == 3 || i == 10 || i == 12 ? "number too large to fit in target type" : "invalid digit found in string";
      snprintf(want, sizeof(want), "error: %s: %s\n", flag, reason);
      if (strcmp(errout, want) != 0) fprintf(stderr, "bad port %zu: %s", i, errout);
      CHECK(strcmp(errout, want) == 0 && out[0] == '\0');
    }
  }
  /* The flag without a value is incomplete, as every other flag. */
  const char *const k_missing[] = {"femu_cli", "up", "--pubsub-port", NULL};
  CHECK(ci_run_cli(k_missing, out, sizeof(out), errout, sizeof(errout)) == 2);
  CHECK(strcmp(errout, "error: --pubsub-port needs a value\n") == 0);
  /* The ends of the range are ports. (65535 may be taken on this machine; only the parse is checked: no usage
   * error.) */
  const char *const k_max[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--functions-port", "0",
                               "--pubsub-port", "65535", "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_max, out, sizeof(out), errout, sizeof(errout)) != 2);

  /* The configuration's `daemon.databasePort` starts the product; `--only` without it does not. */
  FILE *fp = fopen(conf, "wb");
  CHECK(fp != NULL && fputs("{\"schemaVersion\":1,\"daemon\":{\"databasePort\":0}}", fp) >= 0 && fclose(fp) == 0);
  const char *const k_conf[] = {"femu_cli", "up", "--config", conf, "--http-port", "0", "--firestore-port", "0", "--storage-port", "0",
                                "--functions-port", "0", "--ready-file", ready, "--owner-stdin", NULL};
  CHECK(s3_cli_live(k_conf, ready, text, sizeof(text), k_vars, ports, status, 2U) == 0);
  CHECK(ports[0] != 0U && ports[1] == 0U && strncmp(status[0], "HTTP/1.1 400 ", 13U) == 0);
  const char *const k_conf_only[] = {"femu_cli", "up", "--config", conf, "--http-port", "0", "--firestore-port", "0",
                                     "--functions-port", "0", "--pubsub-port", "0", "--only", "firestore", "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_conf_only, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(errout, "does not implement the product") == NULL);
  /* `--only database` starts it without any port named (the default port; only the note is checked, the port may
   * be taken). */
  const char *const k_only_default[] = {"femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--functions-port",
                                        "0", "--only", "pubsub", "--pubsub-port", "0", "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_only_default, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(errout, k_ps_note) == NULL && strstr(errout, k_db_note) == NULL);

  /* `firebase.json`'s `emulators.pubsub` starts Pub/Sub; the flag's port wins over the file's. */
  fp = fopen(fbj, "wb");
  CHECK(fp != NULL && fputs("{\"emulators\":{\"pubsub\":{\"port\":0},\"database\":{\"port\":1}}}", fp) >= 0 && fclose(fp) == 0);
  const char *const k_fbj[] = {"femu_cli", "up", "--firebase-json", fbj, "--http-port", "0", "--firestore-port", "0", "--storage-port", "0",
                               "--functions-port", "0", "--database-port", "0", "--ready-file", ready, "--owner-stdin", NULL};
  CHECK(s3_cli_live(k_fbj, ready, text, sizeof(text), k_vars, ports, status, 2U) == 0);
  CHECK(ports[0] != 0U && ports[0] != 1U && ports[1] != 0U);
  fp = fopen(fbj, "wb");
  CHECK(fp != NULL && fputs("{\"emulators\":{\"pubsub\":{\"port\":70000}}}", fp) >= 0 && fclose(fp) == 0);
  CHECK(ci_run_cli(k_fbj, out, sizeof(out), errout, sizeof(errout)) == 1);
  CHECK(strstr(errout, "firebase.json: emulators.pubsub.port must be an integer from 0 to 65535") != NULL);

  /* Startup reads the rules file relative to firebase.json, only for a selected database. */
  fp = fopen(fbj, "wb");
  CHECK(fp && fputs("{\"database\":{\"rules\":\"bad.json\"}}", fp) >= 0 && fclose(fp) == 0);
  const char *const db_rules[] = {"femu_cli", "up", "--firebase-json", fbj, "-P", "demo-rules", "--only", "database",
                                  "--database-port", "0", "--http-port", "0", "--clock-start", "1970-01-01T00:00:00Z",
                                  "--log-verbosity", "silent", "--owner-stdin", NULL};
  CHECK(ci_run_cli(db_rules, out, sizeof(out), errout, sizeof(errout)) == 1);
  CHECK(strstr(errout, "Failed to load initial Realtime Database rules") && strstr(errout, badconf));
  fp = fopen(badconf, "wb");
  CHECK(fp && fputs("{\"rules\":{\".read\":1+}}", fp) >= 0 && fclose(fp) == 0);
  CHECK(ci_run_cli(db_rules, out, sizeof(out), errout, sizeof(errout)) == 1);
  CHECK(strstr(errout, "Failed to load initial Realtime Database rules"));
  fp = fopen(badconf, "wb");
  CHECK(fp && fputs("{\"rules\":{\".read\":true}}", fp) >= 0 && fclose(fp) == 0);
  CHECK(ci_run_cli(db_rules, out, sizeof(out), errout, sizeof(errout)) == 0);

  /* A configuration error in the new keys stops the start with the reference's line. */
  fp = fopen(badconf, "wb");
  CHECK(fp != NULL && fputs("{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"locked\"},\"profile\":\"emulator\"}", fp) >= 0 &&
        fclose(fp) == 0);
  const char *const k_badconf[] = {"femu_cli", "up", "--config", badconf, "--http-port", "0", "--firestore-port", "0", NULL};
  CHECK(ci_run_cli(k_badconf, out, sizeof(out), errout, sizeof(errout)) == 1);
  char want[256];
  snprintf(want, sizeof(want), "error: %s: database.defaultAccess \"locked\" requires the strict profile\n", badconf);
  CHECK(strcmp(errout, want) == 0);
  /* The Pub/Sub bearer token of a configuration never reaches the output. */
  fp = fopen(badconf, "wb");
  CHECK(fp != NULL &&
        fputs("{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":\"s3-cli-secret\"}},\"daemon\":{\"pubsubPort\":0}}",
              fp) >= 0 &&
        fclose(fp) == 0);
  const char *const k_secret[] = {"femu_cli", "up", "--config", badconf, "--http-port", "0", "--firestore-port", "0", "--storage-port", "0",
                                  "--functions-port", "0", "--owner-stdin", NULL};
  CHECK(ci_run_cli(k_secret, out, sizeof(out), errout, sizeof(errout)) == 0);
  CHECK(strstr(out, "s3-cli-secret") == NULL && strstr(errout, "s3-cli-secret") == NULL && strstr(errout, k_ps_note) == NULL);

  (void)unlink(ready);
  (void)unlink(conf);
  (void)unlink(fbj);
  (void)unlink(badconf);
  (void)rmdir(dir);
}
