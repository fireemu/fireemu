/* Coverage expansion tests for native/io/femu_config.c and native/io/femu_firebase_json.c. */

#include "femu_config.h"
#include "femu_firebase_json.h"
#include "femu_hosting_config.h"
#include "femu_storage_config.h"

#define FEMU_TEST_SUITES_COV_CONFIG(X) \
  X(test_cov_config_toml_and_cli_entrypoints) \
  X(test_cov_config_firestore_limits_rules_hosting_scheduler) \
  X(test_cov_config_daemon_storage_functions_events_pubsub_db) \
  X(test_cov_config_auth_and_appcheck) \
  X(test_cov_fbj_sections_and_errors) \
  X(test_cov_fbj_emulators_hosts_and_hosting) \
  X(test_cov_fbj_files_firebaserc_and_profile)

typedef struct {
  size_t count;
  char items[32][512];
} cov_cfg_notes_t;

static void cov_cfg_note_cb(void *ctx, const char *text) {
  cov_cfg_notes_t *notes = (cov_cfg_notes_t *)ctx;
  if (notes->count < 32U) {
    (void)snprintf(notes->items[notes->count], sizeof(notes->items[notes->count]), "%s", text);
  }
  notes->count++;
}

static bool cov_cfg_notes_has(const cov_cfg_notes_t *notes, const char *needle) {
  size_t limit = notes->count < 32U ? notes->count : 32U;
  for (size_t i = 0U; i < limit; i++) {
    if (strstr(notes->items[i], needle) != NULL) return true;
  }
  return false;
}

static bool cov_cfg_parse_json(const char *text, femu_config_t *cfg, cov_cfg_notes_t *notes, char *err, size_t err_cap) {
  if (notes != NULL) memset(notes, 0, sizeof(*notes));
  if (err != NULL && err_cap > 0U) err[0] = '\0';
  return femu_config_parse(femu_slice_from_cstr(text), false, "fireemu.json", cfg,
                           notes != NULL ? cov_cfg_note_cb : NULL, notes, err, err_cap);
}

static bool cov_cfg_parse_toml(const char *text, femu_config_t *cfg, cov_cfg_notes_t *notes, char *err, size_t err_cap) {
  if (notes != NULL) memset(notes, 0, sizeof(*notes));
  if (err != NULL && err_cap > 0U) err[0] = '\0';
  return femu_config_parse(femu_slice_from_cstr(text), true, "fireemu.toml", cfg,
                           notes != NULL ? cov_cfg_note_cb : NULL, notes, err, err_cap);
}

static void cov_cfg_write_file(const char *path, const void *data, size_t len) {
  FILE *fp = fopen(path, "wb");
  CHECK(fp != NULL);
  if (len > 0U) CHECK(fwrite(data, 1U, len, fp) == len);
  CHECK(fclose(fp) == 0);
}

static void cov_cfg_tmpdir(char *out, size_t cap, const char *tag) {
  (void)snprintf(out, cap, "/tmp/femu_cov_cfg_%s_%ld", tag, (long)getpid());
  (void)rmdir(out);
  CHECK(mkdir(out, 0755) == 0);
}

static void cov_cfg_make_rsa_n_b64(femu_arena_t *arena, size_t len, uint8_t msb, uint8_t lsb, femu_slice_t *out) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, len);
  CHECK(buf != NULL);
  memset(buf, 0, len);
  buf[0] = msb;
  buf[len - 1U] = lsb;
  CHECK(femu_base64url_encode(femu_slice_from_bytes(buf, len), arena, out) == FEMU_CRYPTO_OK);
}

static void cov_cfg_redirect_stderr_start(int *saved_fd, int *devnull_fd) {
  fflush(stderr);
  *saved_fd = dup(STDERR_FILENO);
  CHECK(*saved_fd >= 0);
  *devnull_fd = open("/dev/null", O_WRONLY);
  CHECK(*devnull_fd >= 0);
  CHECK(dup2(*devnull_fd, STDERR_FILENO) >= 0);
}

static void cov_cfg_redirect_stderr_end(int saved_fd, int devnull_fd) {
  fflush(stderr);
  CHECK(dup2(saved_fd, STDERR_FILENO) >= 0);
  close(saved_fd);
  close(devnull_fd);
}

static FEMU_TEST_NOINLINE void test_cov_config_toml_and_cli_entrypoints(void) {
  femu_config_t cfg;
  cov_cfg_notes_t notes;
  char err[512];
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));

  /* femu_config_release_number */
  static const char *const valid_releases[] = {"1.0.0", "1.0.0-rc.1", "1.0.0-beta.2", "0.80.5-alpha.1", "1.2.3-A-b.0", "1.0.0-AZaz09.01b"};
  static const char *const invalid_releases[] = {
    "1.0", "1.0.0.0", "1.0-rc", "1.0.-rc", "1.0.0-", "1.0.0-.1", "1.0.0-rc..1", "1.0.0-rc/1",
    "1.0.0-rc.1.", "1.0.0-rc.01", "1.0.0-rc_1", "1.0.0-rc\n", "1.0.0-../x", "1.0.0-rc+build",
    "1.0.0-09", "1.0.0-:", "1.0.0-@", "1.0.0-[", "1.0.0-`", "1.0.0-{", "1.0./", "1.0.:"
  };
  for (size_t i = 0; i < sizeof(valid_releases) / sizeof(valid_releases[0]); ++i)
    CHECK(femu_config_release_number((const uint8_t *)valid_releases[i], strlen(valid_releases[i])));
  for (size_t i = 0; i < sizeof(invalid_releases) / sizeof(invalid_releases[0]); ++i)
    CHECK(!femu_config_release_number((const uint8_t *)invalid_releases[i], strlen(invalid_releases[i])));
  CHECK(femu_config_release_number((const uint8_t *)"0.0.1", 5U));
  CHECK(femu_config_release_number((const uint8_t *)"1.23.456", 8U));
  CHECK(!femu_config_release_number((const uint8_t *)"1.2", 3U));
  CHECK(!femu_config_release_number((const uint8_t *)"1.2.", 4U));
  CHECK(!femu_config_release_number((const uint8_t *)"01.2.3", 6U));
  CHECK(!femu_config_release_number((const uint8_t *)"1.02.3", 6U));
  CHECK(!femu_config_release_number((const uint8_t *)"1.2.3.4", 7U));
  CHECK(!femu_config_release_number((const uint8_t *)"1.2.a", 5U));
  CHECK(!femu_config_release_number((const uint8_t *)".1.2.3", 6U));
  CHECK(!femu_config_release_number((const uint8_t *)"1.2.3.", 6U));

  /* femu_config_display_path: control escapes and invalid UTF-8 bytes */
  const uint8_t raw_path[] = {'a', '\n', '\r', '\t', 0x01U, 0xC2U, 0x85U, 0xFFU, 'z', '\0'};
  char *disp = femu_config_display_path((const char *)raw_path);
  CHECK(disp != NULL);
  CHECK(strstr(disp, "\\n") != NULL && strstr(disp, "\\r") != NULL && strstr(disp, "\\t") != NULL);
  CHECK(strstr(disp, "\\u{1}") != NULL && strstr(disp, "\\u{85}") != NULL);
  free(disp);

  /* TOML conversion and policy errors */
  femu_slice_t out_json;
  const uint8_t bad_utf8[] = {'a', ' ', '=', ' ', 0xFFU, 0xFEU};
  CHECK(!femu_config_toml_to_json(femu_slice_from_bytes(bad_utf8, sizeof(bad_utf8)), "bad.toml",
                                  &arena, &out_json, err, sizeof(err)));
  CHECK(strstr(err, "not UTF-8") != NULL);

  CHECK(cov_cfg_parse_toml("schemaVersion = 1\n[limits.firestorePlan]\nbillingEnabled = true\n", &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.firestore_billing_enabled);
  femu_config_destroy(&cfg);
  CHECK(!cov_cfg_parse_toml("schemaVersion = [", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "fireemu.toml:") != NULL);

  CHECK(!cov_cfg_parse_toml("profile = \"strict\"\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "must set schemaVersion = 1") != NULL);

  CHECK(!cov_cfg_parse_toml("schemaVersion = 2\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "schemaVersion must be 1") == 0);

  CHECK(!cov_cfg_parse_toml("schemaVersion = \"1\"\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "schemaVersion must be 1") == 0);

  /* Non-finite floats & datetimes: without schemaVersion reports missing schemaVersion first */
  CHECK(!cov_cfg_parse_toml("x = inf\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "must set schemaVersion = 1") != NULL);

  CHECK(!cov_cfg_parse_toml("schemaVersion = 1\nx = nan\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "non-finite TOML numbers") != NULL);

  CHECK(!cov_cfg_parse_toml("schemaVersion = 1\nwhen = 2025-01-02T03:04:05Z\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "TOML datetime values") != NULL);

  /* Exercise toml_path_string styles: single quotes, backslashes, newlines, triple quotes, control escapes */
  CHECK(!cov_cfg_parse_toml("schemaVersion = 1\n[\"a'b\\\\c\"]\nval = [inf]\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "non-finite TOML numbers") != NULL && strstr(err, "[0]") != NULL);

  CHECK(!cov_cfg_parse_toml("schemaVersion = 1\n[\"a'\\\"\\b\\t\\f\\r\\u0001\\n\"]\nval = -inf\n",
                            &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "non-finite TOML numbers") != NULL);

  CHECK(!cov_cfg_parse_toml("schemaVersion = 1\n[\"a'''b\\\"\\\"\\\"c\"]\nd = 2025-05-06\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "TOML datetime values") != NULL);

  CHECK(!cov_cfg_parse_toml("schemaVersion = 1\n[\"z\\nline\"]\nd = 2025-05-06\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "TOML datetime values") != NULL);

  CHECK(!cov_cfg_parse_toml("schemaVersion = 1\n[\"'''\"]\n\"\\\"\\\"\\\"x\\\"\\\"\\\"\" = inf\n", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "non-finite TOML numbers") != NULL);

  /* TOML containing raw NUL byte */
  const uint8_t toml_nul[] = "schemaVersion = 1\n# \0 comment\n";
  CHECK(!femu_config_parse(femu_slice_from_bytes(toml_nul, sizeof(toml_nul) - 1U), true, "nul.toml",
                           &cfg, NULL, NULL, err, sizeof(err)));

  /* JSON top-level checks: size cap, NUL, non-object, unknown key, $schema, firebaseJson, profile, bind */
  {
    size_t big_len = (size_t)FEMU_CONFIG_MAX_BYTES + 1U;
    uint8_t *big = (uint8_t *)malloc(big_len);
    CHECK(big != NULL);
    memset(big, ' ', big_len);
    CHECK(!femu_config_parse(femu_slice_from_bytes(big, big_len), false, "big.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(strstr(err, "larger than") != NULL);
    free(big);
  }
  const uint8_t json_nul[] = "{\"schemaVersion\":1}\0";
  CHECK(!femu_config_parse(femu_slice_from_bytes(json_nul, sizeof(json_nul)), false, "n.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "NUL byte") != NULL);

  CHECK(!cov_cfg_parse_json("{bad", &cfg, NULL, err, sizeof(err)));
  CHECK(strcmp(err, "config does not parse") == 0);
  CHECK(!cov_cfg_parse_json("[]", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "JSON object") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"bad\\nkey\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "unknown config key") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"$schema\":123}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"$schema\":\"https://example.com/s.json\"}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"$schema\":\"https://raw.githubusercontent.com/fireemu/fireemu/main/spec/config/fireemu.schema.json\"}",
                           &cfg, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"$schema\":\"https://raw.githubusercontent.com/fireemu/fireemu/v1.0.0-rc.1/spec/config/fireemu.schema.json\"}",
                           &cfg, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);
  CHECK(cov_cfg_parse_toml("schemaVersion = 1\n\"$schema\" = \"https://raw.githubusercontent.com/fireemu/fireemu/v1.0.0-rc.1/spec/config/fireemu.schema.json\"\n",
                           &cfg, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"$schema\":\"https://fireemu.dev/spec/config/fireemu.schema.json\"}",
                           &cfg, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"$schema\":\"https://raw.githubusercontent.com/fireemu/fireemu/v0.79.0/spec/config/fireemu.schema.json\"}",
                           &cfg, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);

  /* firebaseJson reference */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firebaseJson\":7}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firebaseJson\":\"\"}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firebaseJson\":\"a\\u0000b\"}", &cfg, NULL, err, sizeof(err)));
  {
    char long_fb[FEMU_CONFIG_MAX_PATH + 64];
    memset(long_fb, 'a', FEMU_CONFIG_MAX_PATH + 10U);
    long_fb[FEMU_CONFIG_MAX_PATH + 10U] = '\0';
    char doc[FEMU_CONFIG_MAX_PATH + 128];
    (void)snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"firebaseJson\":\"%s\"}", long_fb);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    CHECK(strstr(err, "longer than") != NULL);
  }
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"firebaseJson\":\"sub/firebase.json\"}", &cfg, NULL, err, sizeof(err)));
  CHECK(strcmp(cfg.firebase_json, "sub/firebase.json") == 0);
  femu_config_destroy(&cfg);

  /* profile, productionExact, bind, notes suppression on invalid vs delivery on valid */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"firebase\"}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "renamed to \"emulator\"") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"other\\t1\"}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "unknown profile") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"productionExact\":\"yes\"}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"productionExact\":true}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "requires the strict profile") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"bind\":123}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"bind\":\"0.0.0.0\"}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "only loopback hosts") != NULL);

  /* Invalid document suppresses notes emitted by earlier sections */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"bind\":\"127.0.0.1\",\"trace\":{\"enabled\":true},\"firestore\":{\"rules\":\"r\"},\"unknownX\":1}",
                            &cfg, &notes, err, sizeof(err)));
  CHECK(notes.count == 0U);
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"bind\":\"127.0.0.1\",\"trace\":{\"enabled\":true},\"firestore\":{\"rules\":\"r\",\"explain\":\"off\"}}",
                           &cfg, &notes, err, sizeof(err)));
  CHECK(cfg.ineffective_count == 1U && strcmp(cfg.ineffective[0], "bind") == 0);
  CHECK(cov_cfg_notes_has(&notes, "trace.enabled"));
  CHECK(cov_cfg_notes_has(&notes, "firestore.rules"));
  CHECK(cov_cfg_notes_has(&notes, "firestore.explain"));
  CHECK(cov_cfg_notes_has(&notes, "bind"));
  femu_config_destroy(&cfg);

  /* Schema number diagnostics: low, high, float hint, wrong kind */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"httpPort\":8080.0}}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "write 8080") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"httpPort\":-1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "at least 0") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"httpPort\":70000}}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "at most 65535") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"httpPort\":\"8080\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "found a string") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"maxGlobalConcurrency\":0}}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "at least 1") != NULL);

  /* File-based loaders & CLI entrypoints */
  char dir[128], p_json[192], p_toml[192], p_bad[192], p_missing[192];
  cov_cfg_tmpdir(dir, sizeof(dir), "cli");
  (void)snprintf(p_json, sizeof(p_json), "%s/fireemu.json", dir);
  (void)snprintf(p_toml, sizeof(p_toml), "%s/fireemu.TOML", dir);
  (void)snprintf(p_bad, sizeof(p_bad), "%s/bad.json", dir);
  (void)snprintf(p_missing, sizeof(p_missing), "%s/missing.json", dir);

  const char good_json[] = "{\"schemaVersion\":1,\"profile\":\"strict\"}";
  const char good_toml[] = "schemaVersion = 1\nprofile = \"strict\"\n";
  cov_cfg_write_file(p_json, good_json, strlen(good_json));
  cov_cfg_write_file(p_toml, good_toml, strlen(good_toml));
  cov_cfg_write_file(p_bad, "{", 1U);

  CHECK(femu_config_load(p_json, &cfg, NULL, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);
  CHECK(femu_config_load(p_toml, &cfg, NULL, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);
  CHECK(!femu_config_load(p_missing, &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "cannot read:") != NULL);
  CHECK(!femu_config_load(dir, &cfg, NULL, NULL, err, sizeof(err)));

  femu_arena_t show_arena;
  femu_json_val_t show_doc;
  CHECK(femu_arena_init(&show_arena, 16384U));
  CHECK(femu_config_load_for_show(p_json, &cfg, &show_arena, &show_doc, err, sizeof(err)));
  CHECK(show_doc.kind == FEMU_JSON_OBJECT);
  femu_config_destroy(&cfg);
  femu_arena_destroy(&show_arena);

  int saved_err = -1, dn = -1;
  cov_cfg_redirect_stderr_start(&saved_err, &dn);
  CHECK(femu_arena_init(&show_arena, 16384U));
  CHECK(femu_config_read_raw_cli(p_json, &show_arena, &show_doc));
  femu_arena_destroy(&show_arena);
  CHECK(femu_arena_init(&show_arena, 16384U));
  CHECK(femu_config_load_cli(p_toml, &cfg, NULL, NULL, &show_arena, &show_doc));
  femu_config_destroy(&cfg);
  femu_arena_destroy(&show_arena);
  CHECK(femu_arena_init(&show_arena, 16384U));
  CHECK(!femu_config_load_cli(p_bad, &cfg, NULL, NULL, &show_arena, &show_doc));
  femu_arena_destroy(&show_arena);
  CHECK(femu_arena_init(&show_arena, 16384U));
  CHECK(femu_config_inspect_text(p_json, femu_slice_from_cstr(good_json), &cfg, &show_arena, &show_doc, ""));
  femu_config_destroy(&cfg);
  femu_arena_destroy(&show_arena);
  CHECK(femu_arena_init(&show_arena, 16384U));
  CHECK(!femu_config_inspect_text(p_toml, femu_slice_from_cstr("schemaVersion = ["), &cfg, &show_arena, &show_doc, " (hint)"));
  femu_arena_destroy(&show_arena);
  cov_cfg_redirect_stderr_end(saved_err, dn);

  /* Also exercise CLI detail diagnostic formatting with control chars */
  cov_cfg_redirect_stderr_start(&saved_err, &dn);
  CHECK(femu_arena_init(&show_arena, 16384U));
  CHECK(!femu_config_inspect_text(p_json, femu_slice_from_cstr("{\"schemaVersion\":1,\"bad\\tkey\":1}"),
                                  &cfg, &show_arena, &show_doc, ""));
  femu_arena_destroy(&show_arena);
  CHECK(femu_arena_init(&show_arena, 16384U));
  CHECK(!femu_config_inspect_text(p_json, femu_slice_from_cstr("{\"schemaVersion\":1,\"scheduler\":{\"defaultTimeZone\":\"Bad\\nZone\"}}"),
                                  &cfg, &show_arena, &show_doc, ""));
  femu_arena_destroy(&show_arena);
  cov_cfg_redirect_stderr_end(saved_err, dn);

  (void)unlink(p_json);
  (void)unlink(p_toml);
  (void)unlink(p_bad);
  (void)rmdir(dir);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_cov_config_firestore_limits_rules_hosting_scheduler(void) {
  femu_config_t cfg;
  cov_cfg_notes_t notes;
  char err[512];

  /* Firestore section errors and valid values */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"nope\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"edition\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"edition\":\"pro\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"apiMode\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"apiMode\":\"sql\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"apiMode\":\"mongodb-compatible\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "standard edition cannot use") != NULL);
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"edition\":\"enterprise\",\"apiMode\":\"mongodb-compatible\","
                           "\"textIndexDefinitionFile\":\"\",\"history\":{\"maxVersionsPerPath\":10,\"maxBytes\":1048576},"
                           "\"ttlSweepIntervalSeconds\":60,\"databaseCreateTime\":\"2024-01-02T03:04:05Z\","
                           "\"deletedDatabaseIdCooldownSeconds\":300,\"indexFile\":\"firestore.indexes.json\","
                           "\"location\":\"nam5\",\"missingIndexes\":\"refuse\",\"listenStreamLifetime\":\"oneHour\","
                           "\"enforceLimits\":true,\"pipeline\":{\"unknownStagePolicy\":\"reject\",\"writeStagePolicy\":\"reject-unimplemented\"}}}",
                           &cfg, &notes, err, sizeof(err)));
  CHECK(cfg.firestore_mongodb && cfg.profile.firestore_enterprise && cfg.has_text_index_file);
  CHECK(cfg.history_versions == 10U && cfg.history_bytes == 1048576U && cfg.ttl_sweep_seconds == 60U);
  CHECK(cfg.has_firestore_create_time && cfg.has_deleted_database_id_cooldown && cfg.deleted_database_id_cooldown_seconds == 300);
  CHECK(cfg.profile.missing_indexes == FEMU_MISSING_INDEXES_REFUSE && cfg.profile.listen_stream_lifetime_one_hour);
  CHECK(cfg.profile.enforce_limits && cov_cfg_notes_has(&notes, "firestore.pipeline"));
  femu_config_destroy(&cfg);

  /* Firestore history, ttl, rules, createTime, cooldown, indexFile, location, pipeline error paths */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"history\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"history\":{\"x\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"history\":{\"maxVersionsPerPath\":0}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"history\":{\"maxBytes\":100}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"ttlSweepIntervalSeconds\":\"x\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"ttlSweepIntervalSeconds\":0}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"ttlSweepIntervalSeconds\":259201}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"rules\":5}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"databaseCreateTime\":\"nope\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"deletedDatabaseIdCooldownSeconds\":301}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"indexFile\":\"\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"location\":\"us central1\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"location\":\"us\\u00a0central1\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"firestore\":{\"missingIndexes\":\"refuse\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"firestore\":{\"listenStreamLifetime\":\"oneHour\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"enforceLimits\":\"yes\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"pipeline\":{\"unknownStagePolicy\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"pipeline\":{\"unknownStagePolicy\":\"allow\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"pipeline\":{\"writeStagePolicy\":\"allow\"}}}", &cfg, NULL, err, sizeof(err)));

  /* Text index definitions and loader */
  {
    femu_arena_t ta;
    CHECK(femu_arena_init(&ta, 131072U));
    const femu_json_val_t *out = NULL;
    char diag[128];
    femu_json_val_t fout;

    CHECK(strstr(femu_config_text_indexes(femu_slice_from_cstr("{"), &ta, &out), "invalid JSON") != NULL);
    CHECK(strstr(femu_config_text_indexes(femu_slice_from_cstr("{\"schemaVersion\":1,\"indexes\":[\"\\u0000\"]}"), &ta, &out), "U+0000") != NULL);
    CHECK(strstr(femu_config_text_indexes(femu_slice_from_cstr("{\"schemaVersion\":2,\"indexes\":[]}"), &ta, &out), "schemaVersion 1") != NULL);
    CHECK(strstr(femu_config_text_indexes(femu_slice_from_cstr("{\"schemaVersion\":1,\"indexes\":{}}"), &ta, &out), "array") != NULL);

    static const char k_good_ti[] =
      "{\"schemaVersion\":1,\"indexes\":[{\"index\":{"
      "\"name\":\"projects/demo-p/databases/(default)/collectionGroups/posts/indexes/idx_1\","
      "\"queryScope\":\"COLLECTION\",\"apiScope\":\"ANY_API\","
      "\"fields\":[{\"fieldPath\":\"title\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\",\"matchType\":\"MATCH_GLOBALLY\"}]}}}],"
      "\"searchIndexOptions\":{\"textLanguage\":\"zh-Hant-TW\",\"textLanguageOverrideFieldPath\":\"lang\"}},"
      "\"xFirebaseTestd\":{\"state\":\"READY\",\"buildPolicy\":\"synchronous\"}}]}";
    {
      static char many[205U * sizeof(k_good_ti)];
      const char *entry = strchr(k_good_ti, '[') + 1;
      const char *suffix = strstr(entry, "idx_1") + 5;
      size_t used = (size_t)snprintf(many, sizeof(many), "{\"schemaVersion\":1,\"indexes\":[");
      for (unsigned i = 0; i < 205; i++)
        used += (size_t)snprintf(many + used, sizeof(many) - used, "%s%.*s%u%.*s", i ? "," : "",
                                 (int)(suffix - entry - 1), entry, i, (int)strlen(suffix) - 2, suffix);
      strcpy(many + used, "]}");
      CHECK(femu_config_text_indexes(femu_slice_from_cstr(many), &ta, &out) == NULL && out && out->u.array_val.count == 205U);
    }
    CHECK(femu_config_text_indexes(femu_slice_from_cstr(k_good_ti), &ta, &out) == NULL && out != NULL);

    /* SearchConfig has two independent optional specs. */
    const char *mixed_search = "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/posts/indexes/mixed\",\"fields\":[{\"fieldPath\":\"place\",\"searchConfig\":{\"geoSpec\":{},\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}]}]}";
    CHECK(!femu_config_text_indexes(femu_slice_from_cstr(mixed_search), &ta, &out) && out->u.array_val.count == 1U);

    static const char *const k_bad_ti[] = {
      "{\"schemaVersion\":1,\"indexes\":[{\"index\":{},\"extra\":1}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"extra\":1}]}",
      "{\"schemaVersion\":1,\"indexes\":[{}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/p/databases/(default)/collectionGroups/c/indexes/i\"}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"wrong/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[]}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/bad$id\",\"fields\":[]}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"queryScope\":\"BAD\",\"fields\":[]}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"apiScope\":\"BAD\",\"fields\":[]}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[]}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[]}}}]}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"RAW\"}]}}}]}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}},{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}]}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}],\"searchIndexOptions\":{\"textLanguage\":\"e\"}}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}],\"searchIndexOptions\":{\"textLanguage\":\"en-123456789\"}}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}],\"searchIndexOptions\":{\"extra\":1}}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"index\":{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}]},\"xFirebaseTestd\":{\"state\":\"BROKEN\"}}]}",
      "{\"schemaVersion\":1,\"indexes\":[{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}]},{\"name\":\"projects/demo-p/databases/(default)/collectionGroups/c/indexes/i\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}]}]}"
    };
    for (size_t i = 0U; i < sizeof(k_bad_ti) / sizeof(k_bad_ti[0]); i++) {
      CHECK(femu_config_text_indexes(femu_slice_from_cstr(k_bad_ti[i]), &ta, &out) != NULL);
    }

    /* femu_config_file_text_indexes */
    CHECK(femu_config_file_text_indexes(femu_slice_from_cstr(""), femu_slice_from_cstr("demo-p"), "(default)", true, &ta, &fout, diag) != NULL);
    CHECK(femu_config_file_text_indexes(femu_slice_from_cstr("{"), femu_slice_from_cstr("demo-p"), "(default)", true, &ta, &fout, diag) != NULL);
    CHECK(femu_config_file_text_indexes(femu_slice_from_cstr("{\"indexes\":[\"\\u0000\"]}"), femu_slice_from_cstr("demo-p"), "(default)", true, &ta, &fout, diag) != NULL);
    CHECK(femu_config_file_text_indexes(femu_slice_from_cstr("{\"indexes\":[{\"fields\":[{\"searchConfig\":{\"textSpec\":{}}}]}]}"),
                                        femu_slice_from_cstr("demo-p"), "(default)", true, &ta, &fout, diag) != NULL);
    CHECK(femu_config_file_text_indexes(femu_slice_from_cstr("{\"indexes\":[{\"collectionGroup\":\"__bad__\",\"fields\":[{\"fieldPath\":\"a\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}]}]}"),
                                        femu_slice_from_cstr("demo-p"), "(default)", true, &ta, &fout, diag) != NULL);
    CHECK(diag[0] != '\0');
    static const char k_file_ti[] =
      "{\"indexes\":["
      "{\"collectionGroup\":\"plain\",\"fields\":[{\"fieldPath\":\"x\"}]},"
      "{\"collectionId\":\"posts\",\"fields\":[{\"fieldPath\":\"body\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{\"indexType\":\"TOKENIZED\"}]}}}]},"
      "{\"collectionId\":\"bad\",\"fields\":[{\"fieldPath\":\"body\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[]}}}]}"
      "]}";
    CHECK(femu_config_file_text_indexes(femu_slice_from_cstr(k_file_ti), femu_slice_from_cstr("demo-p"), "(default)", true, &ta, &fout, diag) != NULL);
    CHECK(femu_config_file_text_indexes(femu_slice_from_cstr(k_file_ti), femu_slice_from_cstr("demo-p"), "(default)", false, &ta, &fout, diag) == NULL);
    CHECK(fout.u.array_val.count == 1U);

    /* femu_config_load_text_indexes */
    char dir[128], ti_path[192], detail[128];
    cov_cfg_tmpdir(dir, sizeof(dir), "ti");
    (void)snprintf(ti_path, sizeof(ti_path), "%s/text.json", dir);
    cov_cfg_write_file(ti_path, k_good_ti, strlen(k_good_ti));
    memset(&cfg, 0, sizeof(cfg));
    CHECK(strstr(femu_config_load_text_indexes(&cfg, &ta, &out, detail, sizeof(detail)), "enterprise") != NULL);
    cfg.profile.firestore_enterprise = true;
    (void)snprintf(cfg.firestore_text_index_file, sizeof(cfg.firestore_text_index_file), "%s", ti_path);
    CHECK(femu_config_load_text_indexes(&cfg, &ta, &out, detail, sizeof(detail)) == NULL);
    (void)snprintf(cfg.firestore_text_index_file, sizeof(cfg.firestore_text_index_file), "%s", dir);
    CHECK(strstr(femu_config_load_text_indexes(&cfg, &ta, &out, detail, sizeof(detail)), "not a regular file") != NULL);
    (void)snprintf(cfg.firestore_text_index_file, sizeof(cfg.firestore_text_index_file), "%s/nope.json", dir);
    CHECK(strstr(femu_config_load_text_indexes(&cfg, &ta, &out, detail, sizeof(detail)), "os error") != NULL);
    (void)unlink(ti_path);
    (void)rmdir(dir);
    femu_arena_destroy(&ta);
  }

  /* Limits section and edition/catalog cross-checks */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"bad\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"catalog\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"catalog\":\"wrong-2025-01-01\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"enforcement\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"enforcement\":\"strict\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"enforcement\":\"weird\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"warningThresholds\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"warningThresholds\":[1]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"warningThresholds\":[{\"bad\":1}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"warningThresholds\":[{\"basisPoints\":0,\"severity\":\"warning\"}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"warningThresholds\":[{\"basisPoints\":5000,\"severity\":\"bad\"}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"warningThresholds\":[{\"basisPoints\":5000,\"severity\":\"warning\"}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"perLimitWarningThresholds\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"perLimitWarningThresholds\":{\"bad id\":[]}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"perLimitWarningThresholds\":{\"firestore.doc_size\":[{\"basisPoints\":100,\"severity\":\"notice\"}]}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"warningsAsErrors\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"warningsAsErrors\":[\"critical\"]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"quotaAccounting\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"quotaAccounting\":\"enforce\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"quotaAccounting\":\"other\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"firestorePlan\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"firestorePlan\":{\"bad\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"firestorePlan\":{\"billingEnabled\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"firestorePlan\":{\"billingEnabled\":true}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.firestore_billing_enabled);
  femu_config_destroy(&cfg);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"firestorePlan\":{\"compositeIndexLimitOverride\":\"x\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"limits\":{\"firestorePlan\":{\"compositeIndexLimitOverride\":10}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"edition\":\"standard\"},\"limits\":{\"catalog\":\"firestore-enterprise-native-2025-01-01\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"edition\":\"standard\"},\"limits\":{\"queryCatalog\":null}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"edition\":\"enterprise\"},\"limits\":{\"queryCatalog\":\"firestore-standard-query-2025-01-01\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"firestore\":{\"edition\":\"enterprise\"},\"limits\":{\"catalog\":\"firestore-enterprise-native-2025-01-01\",\"queryCatalog\":null,\"rulesCatalog\":\"firebase-rules-2025-01-01\",\"enforcement\":\"observe\",\"warningThresholds\":[],\"perLimitWarningThresholds\":{},\"warningsAsErrors\":[],\"quotaAccounting\":\"off\",\"firestorePlan\":{\"billingEnabled\":false,\"compositeIndexLimitOverride\":null}}}",
                           &cfg, &notes, err, sizeof(err)));
  CHECK(!cfg.firestore_billing_enabled);
  CHECK(cfg.ineffective_count == 4U);
  femu_config_destroy(&cfg);

  /* Rules, Hosting, Remote Config, Scheduler, Trace, Projects, Network */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"rules\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"rules\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"rules\":{\"source\":\"\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"rules\":{\"source\":\"a\\nb\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"rules\":{\"denialLog\":\"verbose\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"rules\":{\"executionMode\":\"interpreted\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"rules\":{\"source\":\"firestore.rules\",\"denialLog\":\"summary\",\"executionMode\":\"disabled\",\"diagnostics\":\"full\"}}",
                           &cfg, &notes, err, sizeof(err)));
  CHECK(cfg.rules_disabled && cfg.profile.rules_denial_log && cov_cfg_notes_has(&notes, "rules.diagnostics"));
  femu_config_destroy(&cfg);

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"hosting\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"hosting\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"hosting\":{\"cacheControl\":\"bad\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"hosting\":{\"cacheControl\":\"production\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"hosting\":{\"cacheControl\":\"production\",\"clientCountry\":\"ignored\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.hosting_cache_control_production && cfg.profile.hosting_client_country_ignored);
  femu_config_destroy(&cfg);

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"remoteConfig\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"remoteConfig\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"remoteConfig\":{\"updateUser\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"remoteConfig\":{\"updateUser\":{\"x\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"remoteConfig\":{\"updateUser\":{}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"remoteConfig\":{\"updateUser\":{\"email\":\"no-at\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"remoteConfig\":{\"updateUser\":{\"email\":\"a\\nb@c.com\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"remoteConfig\":{\"updateUser\":{\"email\":\"u@e.com\",\"name\":\"U\",\"imageUrl\":\"https://e.com/i.png\"}}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(strcmp(cfg.profile.remote_update_user[0], "u@e.com") == 0);
  femu_config_destroy(&cfg);

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"overlap\":\"bad\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"catchUp\":\"bad\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"clock\":\"wall\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"clock\":\"mars\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"maxCatchUpRuns\":0}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"defaultTimeZone\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"defaultTimeZone\":\"Factory\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"defaultTimeZone\":\"Nope/Zone\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"scheduler\":{\"overlap\":\"skip-in-flight\",\"catchUp\":\"latest\",\"clock\":\"virtual\",\"maxCatchUpRuns\":50,\"defaultTimeZone\":\"UTC\"}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.scheduler.max_catch_up_runs == 50U && strcmp(cfg.scheduler.default_time_zone, "UTC") == 0);
  femu_config_destroy(&cfg);

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"trace\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"trace\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"projects\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"projects\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"projects\":{\"unknownProjects\":\"maybe\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"projects\":{\"requireDemoPrefix\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"projects\":{\"unknownProjects\":\"refuse\",\"requireDemoPrefix\":false}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.refuse_unknown_projects && cfg.has_require_demo_prefix && !cfg.require_demo_prefix);
  femu_config_destroy(&cfg);

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"network\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"network\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"network\":{\"allowedHosts\":[1]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"network\":{\"allowedHosts\":[\"127.0.0.1\"]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(strstr(err, "IP address") != NULL);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"network\":{\"allowedHosts\":[\"http://bad\"]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"network\":{\"allowNonLoopbackHosts\":true,\"allowedHosts\":[\"example.test\",\".sub.test\",\"*\"]}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.allow_non_loopback_hosts && cfg.host_policy.count == 3U);
  femu_config_destroy(&cfg);
}

static FEMU_TEST_NOINLINE void test_cov_config_daemon_storage_functions_events_pubsub_db(void) {
  femu_config_t cfg;
  cov_cfg_notes_t notes;
  char err[512];

  CHECK(cov_cfg_parse_toml("schemaVersion = 1\n[daemon]\nmaxConnections = 16384\nh2MaxConcurrentStreams = 4096\nmaxActiveTransactions = 1\n", &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.max_connections == 16384U && cfg.h2_max_concurrent_streams == 4096U && cfg.max_active_transactions == 1U);
  femu_config_destroy(&cfg);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"maxConnections\":16385}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"h2MaxConcurrentStreams\":4097}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"maxActiveTransactions\":0}}", &cfg, NULL, err, sizeof(err)));
  /* Daemon */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"callerTimes\":\"bad\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"clockStart\":\"nope\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"authProject\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"Bad_ID\":\"1\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"demo-p\":\"01\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"clock\":\"fast\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"daemon\":{\"callerTimes\":\"clock\",\"clockStart\":\"2024-01-01T00:00:00Z\",\"clock\":\"realtime\","
                           "\"authProject\":\"demo-p\",\"authProjectNumbers\":{\"demo-p\":\"123456\"},"
                           "\"databasePort\":9000,\"firestorePort\":8080,\"hostingPort\":5000,\"functionsPort\":5001,"
                           "\"httpPort\":9099,\"pubsubPort\":8085,\"storagePort\":9199,\"tasksPort\":9499,"
                           "\"eventarcPort\":9299,\"loggingPort\":4500,\"hubPort\":4400,\"uiPort\":4000,\"seed\":42}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.has_clock_start && cfg.clock_realtime && !cfg.clock_frozen && cfg.task_clock_only_caller_times);
  CHECK(cfg.profile.caller_times_clock && (cfg.profile.explicit_keys & (1U << FEMU_DEVDEF_DAEMON_CALLER_TIMES)) != 0U);
  CHECK(cfg.has_functions_seed && cfg.functions_seed == 42U && cfg.database_port == 9000U && cfg.ui_port == 4000U);
  CHECK(cfg.profile.auth_project_number_count == 1U && cfg.profile.auth_project_numbers[0].number == 123456ULL);
  femu_config_destroy(&cfg);
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,\"daemon\":{\"callerTimes\":\"clockOrWall\"}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(!cfg.task_clock_only_caller_times && !cfg.profile.caller_times_clock &&
        (cfg.profile.explicit_keys & (1U << FEMU_DEVDEF_DAEMON_CALLER_TIMES)) != 0U);
  femu_config_destroy(&cfg);

  /* Storage */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"maxObjectBytes\":0}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"buckets\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"buckets\":[1]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"buckets\":[\"BAD\"]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"defaultBucket\":\"none\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"cors\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"cors\":{\"BAD\":[]}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"cors\":{\"good-bucket\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"cors\":{\"good-bucket\":[]}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"signedUrlKeys\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"signedUrlKeys\":[\"\"]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"signedUrlKeys\":[\"k.json\"]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"storage\":{\"undeclaredBuckets\":\"refuse\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"mode\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"mode\":\"other\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"objectNameNormalization\":\"nfc\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"storage\":{\"maxObjectBytes\":1024,\"bufferedBodyBudgetBytes\":2048,"
                           "\"maxStoredBytes\":4096,\"spillObjectBytes\":512,\"buckets\":[\"my-bucket\"],"
                           "\"publicBuckets\":[\"my-bucket\"],\"defaultBucket\":\"appspot.com\","
                           "\"cors\":{\"my-bucket\":[{\"origin\":[\"*\"],\"method\":[\"GET\"]}]},"
                           "\"signedUrlKeys\":[\"key.json\"],\"undeclaredBuckets\":\"warn\","
                           "\"mode\":\"native\",\"objectNameNormalization\":\"preserve\",\"rules\":\"storage.rules\",\"persistence\":\"memory\"}}",
                           &cfg, &notes, err, sizeof(err)));
  CHECK(cfg.storage_settings != NULL && cov_cfg_notes_has(&notes, "storage.persistence"));
  femu_config_destroy(&cfg);

  /* Functions */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"taskNameReuse\":\"bad\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"functions\":{\"taskNameReuse\":\"production\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"manifest\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"runner\":[]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"runner\":[1]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"runner\":[\"a\\u0000b\"]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"runner\":[\"node\"],\"isolation\":\"function\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"clock\":{\"date\":\"bad\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"clock\":{\"bad\":\"real\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"clock\":{\"timers\":\"virtual\",\"date\":\"real\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"taskDispatchDeadlineSeconds\":14}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"functions\":{\"taskDispatchDeadlineSeconds\":30}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"functions\":{\"source\":\"functions\",\"manifest\":\"\",\"runner\":[\"node\",\"run.js\"],"
                           "\"taskNameReuse\":\"production\",\"authBlockingToken\":\"production\",\"unservedTriggers\":\"report\","
                           "\"isolation\":\"codebase\",\"clock\":{\"date\":\"virtual\",\"tasks\":\"virtual\",\"timers\":\"virtual\"},"
                           "\"passthroughEnv\":[\"MY_FLAG\"],\"taskDispatchDeadlineSeconds\":60,\"taskRetryDefaults\":\"production\",\"taskRetryBackoff\":\"production\"}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(strcmp(cfg.profile.functions_passthrough_env, "MY_FLAG") == 0);
  CHECK(cfg.has_functions_manifest && cfg.functions_runner != NULL && strcmp(cfg.functions_runner[0], "node") == 0);
  CHECK(cfg.functions_date_virtual && cfg.functions_tasks_virtual && cfg.functions_timers_virtual && cfg.functions_task_deadline_seconds == 60U);
  femu_config_destroy(&cfg);

  /* Events, Eventarc, PubSub, Database */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"events\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"events\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"events\":{\"delivery\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"events\":{\"delivery\":\"chaos\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"events\":{\"maxAttempts\":0}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"events\":{\"delivery\":\"exactly-once-test\",\"maxAttempts\":999}}", &cfg, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);

  static const char k_sha[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"eventarc\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"eventarc\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"eventarc\":{\"authentication\":\"permissive\",\"oauthCredentials\":{}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"eventarc\":{\"oauthCredentials\":1}}", &cfg, NULL, err, sizeof(err)));
  {
    char doc[512];
    (void)snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"eventarc\":{\"oauthCredentials\":{\"%s\":{\"scopes\":[\"s1\",\"s1\"]}}}}", k_sha);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    (void)snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"eventarc\":{\"oauthCredentials\":{\"%s\":{\"scopes\":[\"\"]}}}}", k_sha);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    (void)snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"eventarc\":{\"oauthCredentials\":{\"bad\":{\"scopes\":[]}}}}");
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    (void)snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"eventarc\":{\"oauthCredentials\":{\"%s\":{\"scopes\":[\"https://www.googleapis.com/auth/cloud-platform\",\"s2\"]}}}}", k_sha);
    CHECK(cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    CHECK(cfg.profile.eventarc_from_credentials && cfg.profile.eventarc_oauth_count == 1U && cfg.profile.eventarc_oauth_creds[0].has_cloud_platform);
    femu_config_destroy(&cfg);
  }

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"authentication\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"x\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":\"\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"bad/id\":\"1\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"projectNumbers\":{\"demo-p\":\"0\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":-1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":600001}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"pushMinimumRedeliveryIntervalMillis\":1.5}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"pubsub\":{\"authentication\":{\"localBearerToken\":\"tok\"},"
                           "\"restNegativeCache\":\"production\",\"projectNumbers\":{\"demo-p\":\"12345678901234567890\"},"
                           "\"pushMinimumRedeliveryIntervalMillis\":600000}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.pubsub_local_bearer_token != NULL && strcmp(cfg.pubsub_local_bearer_token, "tok") == 0);
  CHECK(cfg.pubsub_rest_negative_cache_production && cfg.profile.pubsub_dead_letter_from_project_numbers);
  CHECK(cfg.pubsub_push_minimum_redelivery_interval_millis == 600000);
  femu_config_destroy(&cfg);

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"database\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"database\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"maybe\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"profile\":\"emulator\",\"database\":{\"defaultAccess\":\"locked\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"database\":{\"defaultAccess\":\"locked\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.database_default_access_locked);
  femu_config_destroy(&cfg);
}

static FEMU_TEST_NOINLINE void test_cov_config_auth_and_appcheck(void) {
  femu_config_t cfg;
  char err[512];
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_slice_t n256, n513;
  cov_cfg_make_rsa_n_b64(&arena, 256U, 0x80U, 0x01U, &n256);
  cov_cfg_make_rsa_n_b64(&arena, 513U, 0x80U, 0x01U, &n513);

  /* Auth idpSigners, customTokenSigners, idpAssertions */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"idTokenSigning\":\"bogus\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"apiKeys\":[]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"not-sa\":{\"keys\":[]}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[]}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"http://bad\":{\"keys\":[]}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[]}}}}", &cfg, NULL, err, sizeof(err)));
  {
    char doc[2048];
    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"ES256\",\"n\":\"%.*s\",\"e\":\"AQAB\"}]}}}}",
                   (int)n256.len, (const char *)n256.ptr);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    CHECK(strstr(err, "RS256") != NULL);

    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[{\"kty\":\"RSA\",\"d\":\"AA\",\"n\":\"%.*s\",\"e\":\"AQAB\"}]}}}}",
                   (int)n256.len, (const char *)n256.ptr);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    CHECK(strstr(err, "private members") != NULL);

    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"n\":\"%.*s\",\"e\":\"AQAB\"}]}}}}",
                   (int)n256.len, (const char *)n256.ptr);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    CHECK(strstr(err, "needs a kid") != NULL);

    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"%.*s\",\"e\":\"AQAB\"},{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"%.*s\",\"e\":\"AQAB\"}]}}}}",
                   (int)n256.len, (const char *)n256.ptr, (int)n256.len, (const char *)n256.ptr);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    CHECK(strstr(err, "repeated") != NULL);

    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"%.*s\",\"e\":\"AQAB\"}],\"authorization_endpoint\":\"http://bad\"}}}}",
                   (int)n256.len, (const char *)n256.ptr);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));

    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"%.*s\",\"e\":\"AQAB\"}],\"scopes_supported\":[]}}}}",
                   (int)n256.len, (const char *)n256.ptr);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));

    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"%.*s\",\"e\":\"AQAB\"}],\"authorization_endpoint\":\"https://iss.test/auth\",\"scopes_supported\":[\"openid\",\"email\"]}}}}",
                   (int)n256.len, (const char *)n256.ptr);
    CHECK(cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    CHECK(cfg.profile.auth_idp_assertions_signed && cfg.profile.auth_idp_assertions_from_signers);
    CHECK(cfg.profile.auth_idp_issuers[0].has_scopes && cfg.profile.auth_idp_issuers[0].scope_count == 2U);
    femu_config_destroy(&cfg);

    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"%.*s\",\"e\":\"AQAB\"}]}},\"idpAssertions\":\"fixture\"}}",
                   (int)n256.len, (const char *)n256.ptr);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));

    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{\"https://iss.test\":{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k1\",\"n\":\"%.*s\",\"e\":\"AQAB\"}]}}}}",
                   (int)n513.len, (const char *)n513.ptr);
    CHECK(!cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
  }

  /* signIn.phoneNumber.testPhoneNumbers, configOverrides, passwordPolicy, passwordPolicyOverrides */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"bad\":\"123456\"}}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"+15555550100\":123}}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"configOverrides\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"configOverrides\":[{\"projectId\":\"p1\",\"config\":{}}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"improvedEmailPrivacy\":true,\"configOverrides\":[{\"projectId\":\"demo-app\",\"config\":{\"improvedEmailPrivacy\":false}}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"configOverrides\":[{\"projectId\":\"p1\",\"config\":{\"improvedEmailPrivacy\":true}},{\"projectId\":\"p1\",\"config\":{\"improvedEmailPrivacy\":false}}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicy\":null}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicy\":{\"enforcementState\":\"BAD\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicy\":{\"enforcementState\":\"ENFORCE\",\"forceUpgradeOnSignin\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicy\":{\"enforcementState\":\"ENFORCE\",\"constraints\":{\"minLength\":5}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicy\":{\"enforcementState\":\"ENFORCE\",\"constraints\":{\"minLength\":8,\"maxLength\":7}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicy\":{\"enforcementState\":\"ENFORCE\",\"constraints\":{\"requireUppercase\":1}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicy\":{\"enforcementState\":\"OFF\"},\"passwordPolicyOverrides\":[{\"projectId\":\"demo-app\",\"passwordPolicy\":{\"enforcementState\":\"OFF\"}}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicyOverrides\":[{\"projectId\":\"p1\"}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"passwordPolicyOverrides\":[{\"projectId\":\"p1\",\"tenantId\":\"t1\",\"passwordPolicy\":{\"enforcementState\":\"ENFORCE\",\"forceUpgradeOnSignin\":true,\"constraints\":{\"minLength\":8,\"maxLength\":64,\"requireUppercase\":true,\"requireLowercase\":true,\"requireNumeric\":true,\"requireNonAlphanumeric\":true}}}]}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_pw_override_count == 1U);
  femu_config_destroy(&cfg);

  /* totp, quota, quotaSimulation, blockingFunctions, multiTenant */
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"x\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"revealCodes\":1}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"periodSeconds\":0}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"periodSeconds\":4294967296}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"digits\":5}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"windowSteps\":11}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"enrollmentSessionTtlSeconds\":0}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"enrollmentSessionTtlSeconds\":9223372036854775808}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"revealCodes\":true}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cfg.profile.auth_totp_configured && cfg.profile.auth_totp_reveal_codes);
  femu_config_destroy(&cfg);
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"totp\":{\"periodSeconds\":60,\"digits\":8,\"windowSteps\":2,\"enrollmentSessionTtlSeconds\":300}}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_totp_configured && cfg.profile.auth_totp_digits == 8U);
  femu_config_destroy(&cfg);

  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quota\":{\"signUpQuotaConfig\":null}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_signup_quota_explicit && !cfg.profile.auth_signup_quota_present);
  femu_config_destroy(&cfg);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quota\":{\"signUpQuotaConfig\":{\"quota\":\"abc\"}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quota\":{\"signUpQuotaConfig\":{\"quota\":\"10\",\"startTime\":\"bad\",\"quotaDuration\":\"10s\"}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quota\":{\"signUpQuotaConfig\":{\"quota\":\"10\",\"startTime\":\"2024-01-01T00:00:00Z\"}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quota\":{\"signUpQuotaConfig\":{\"quota\":\"10\",\"startTime\":\"2024-01-01T00:00:00Z\",\"quotaDuration\":\"0s\"}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quota\":{\"signUpQuotaConfig\":{\"quota\":\"10\",\"startTime\":\"2024-01-01T00:00:00Z\",\"quotaDuration\":\"-1s\"}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quota\":{\"signUpQuotaConfig\":{\"quota\":\"10\",\"startTime\":\"2024-01-01T00:00:00Z\",\"quotaDuration\":\"1.s\"}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quota\":{\"signUpQuotaConfig\":{\"quota\":\"10\",\"startTime\":\"2024-01-01T00:00:00Z\",\"quotaDuration\":\"86400.25s\"}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_signup_quota_present);
  femu_config_destroy(&cfg);

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quotaSimulation\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quotaSimulation\":{\"mode\":\"bad\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quotaSimulation\":{\"algorithm\":\"bad\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quotaSimulation\":{\"defaultQuotaPerHour\":1000001}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quotaSimulation\":{\"maxTrackedBuckets\":0}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"quotaSimulation\":{\"mode\":\"enforce\",\"algorithm\":\"fixed-window-v1\",\"defaultQuotaPerHour\":50,\"maxTrackedBuckets\":1024}}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_quota_sim_mode == 2U && cfg.profile.auth_quota_sim_max_buckets == 1024ULL);
  femu_config_destroy(&cfg);

  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"blockingFunctions\":{\"forwardInboundCredentials\":{\"idToken\":true}}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"forwardInboundCredentials\":true,\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{\"function\":\"bc\",\"region\":\"us-central1\"},\"beforeSignIn\":null},\"forwardInboundCredentials\":{\"idToken\":true,\"accessToken\":false,\"refreshToken\":true}}}}",
                           &cfg, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_blocking_before_create_present && cfg.profile.auth_blocking_forward_refresh_token);
  femu_config_destroy(&cfg);
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"multiTenant\":{\"bad\\nkey\":true}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(cov_cfg_parse_json("{\"schemaVersion\":1,\"auth\":{\"multiTenant\":{\"allowTenants\":true}}}", &cfg, NULL, err, sizeof(err)));
  femu_config_destroy(&cfg);

  /* The database mode vocabulary differs from the other services. */
  const char *database_modes[] = {"\"off\"", "\"metrics\"", "\"enforced\"", "\"unenforced\"", "true", "null", "1", "\"\""};
  for (size_t i = 0U; i < sizeof(database_modes) / sizeof(database_modes[0]); ++i) {
    char doc[160];
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"appCheck\":{\"enabled\":true,\"services\":{\"database\":%s}}}", database_modes[i]);
    CHECK(cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)) == (i < 3U));
    if (i < 3U) femu_config_destroy(&cfg);
    else CHECK(strstr(err, "appCheck.services.database") != NULL);
  }
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"services\":{\"database\":\"metrics\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"enabled\":true,\"services\":{\"storage\":\"metrics\"}}}", &cfg, NULL, err, sizeof(err)));

  /* appCheck */
  static const char k_dg[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":1}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"x\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"enabled\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"debugTokens\":\"bad\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"storageServerRequests\":\"bad\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"tokenSigning\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"tokenSigning\":\"hs256\"}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"tokenTtlSeconds\":1799}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"tokenTtlSeconds\":604801}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"apps\":1}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"apps\":[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"1:1:web:a\",\"debugTokenSha256\":[\"UPPER\"]}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"apps\":[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"1:2:web:a\"}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"apps\":[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"1:1:web:a\"},{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"1:1:web:a\"}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"apps\":[{\"projectId\":\"p\",\"projectNumber\":\"1\",\"appId\":\"1:1:web:a\"},{\"projectId\":\"p\",\"projectNumber\":\"2\",\"appId\":\"1:2:web:b\"}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"apps\":[{\"projectId\":\"p1\",\"projectNumber\":\"1\",\"appId\":\"1:1:web:a\"},{\"projectId\":\"p2\",\"projectNumber\":\"1\",\"appId\":\"1:1:web:b\"}]}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"enabled\":false,\"services\":{\"firestore\":\"enforced\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"enabled\":true,\"services\":{\"bogus\":\"off\"}}}", &cfg, NULL, err, sizeof(err)));
  CHECK(!cov_cfg_parse_json("{\"schemaVersion\":1,\"appCheck\":{\"enabled\":true,\"services\":{\"auth\":\"maybe\"}}}", &cfg, NULL, err, sizeof(err)));
  {
    char doc[512];
    (void)snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"appCheck\":{\"enabled\":true,\"tokenSigning\":\"instance-rsa\",\"tokenTtlSeconds\":3600,"
                   "\"debugTokens\":\"any\",\"storageServerRequests\":\"capability\",\"services\":{\"auth\":\"enforced\",\"storage\":\"unenforced\"},"
                   "\"apps\":[{\"enabled\":true,\"projectId\":\"demo-p\",\"projectNumber\":\"123\",\"appId\":\"1:123:web:abc\",\"debugTokenSha256\":[\"%s\"]}]}}",
                   k_dg);
    CHECK(cov_cfg_parse_json(doc, &cfg, NULL, err, sizeof(err)));
    CHECK(cfg.appcheck_json != NULL && strstr(cfg.appcheck_json, "instance-rsa") != NULL);
    femu_config_destroy(&cfg);
  }
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_cov_fbj_sections_and_errors(void) {
  femu_firebase_json_t fb;
  cov_cfg_notes_t notes;
  char err[512];

  /* Document-level refusals */
  {
    size_t big_len = (size_t)FEMU_FIREBASE_JSON_MAX_BYTES + 1U;
    uint8_t *big = (uint8_t *)malloc(big_len);
    CHECK(big != NULL);
    memset(big, ' ', big_len);
    CHECK(!femu_firebase_json_parse(femu_slice_from_bytes(big, big_len), "big.json", ".", &fb, NULL, NULL, err, sizeof(err)));
    free(big);
  }
  const uint8_t fb_nul[] = "{}\0";
  CHECK(!femu_firebase_json_parse(femu_slice_from_bytes(fb_nul, sizeof(fb_nul)), "n.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("[]"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"schemaVersion\":1}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "canonical configuration") != NULL);
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"profile\":\"strict\"}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "requires a fireemu canonical configuration") != NULL);
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"auth\":{\"passwordPolicy\":{}}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "auth.passwordPolicy") != NULL);

  /* An empty extensions map has nothing to start. */
  memset(&notes, 0, sizeof(notes));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":{},\"extensions\":{},\"hosting\":{}}"),
                                  "firebase.json", ".", &fb, cov_cfg_note_cb, &notes, err, sizeof(err)));
  CHECK(notes.count == 0U);
  free(fb.databases);

  /* Firestore section */
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":1}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":[1]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":{\"x\":1}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  free(fb.databases);
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":{\"database\":\"\"}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":{\"database\":\"a\\nb\"}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":{\"database\":1}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":[{\"database\":\"dup\"},{\"database\":\"dup\"}]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":[{\"rules\":\"a.rules\",\"index\":\"a.idx\",\"predeploy\":[]},{\"database\":\"db-two\",\"rules\":\"/abs/b.rules\",\"indexes\":\"b.idx\"}]}"),
                                  "firebase.json", "/proj", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.database_count == 2U);
  CHECK(strcmp(femu_firebase_json_database(&fb, "(default)")->rules, "/proj/a.rules") == 0);
  CHECK(strcmp(femu_firebase_json_database(&fb, "(default)")->indexes, "/proj/a.idx") == 0);
  CHECK(strcmp(femu_firebase_json_database(&fb, "db-two")->rules, "/abs/b.rules") == 0);
  CHECK(femu_firebase_json_database(&fb, "missing") == NULL);
  free(fb.databases);

  /* Storage section */
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":1}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":[]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":[1]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":{\"x\":1}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":{}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":{\"rules\":\"s.rules\",\"target\":\"t\"}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":[{\"rules\":\"s.rules\"}]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":[{\"rules\":\"a\",\"target\":\"t1\"},{\"rules\":\"b\",\"target\":\"t1\"}]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"storage\":[{\"rules\":\"a.rules\",\"target\":\"t1\"},{\"rules\":\"b.rules\",\"target\":\"t2\"}]}"), "firebase.json", "dir", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.storage_count == 2U && strcmp(fb.storage[0].rules, "dir/a.rules") == 0);

  /* RTDB database section */
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":1}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":[1]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":{\"x\":1}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":{\"rules\":1}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":[{\"instance\":\"i\"}]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":[{\"rules\":\"r\"}]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":[{\"rules\":\"r\\nb\",\"instance\":\"i\"}]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":[{\"rules\":\"i.rules\",\"instance\":\"inst-1\"},{\"rules\":\"t.rules\",\"target\":\"db-target\"}]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.rtdb_count == 2U && !fb.rtdb[0].target && fb.rtdb[1].target);
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":{\"rules\":\"default.rules\"}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.rtdb_count == 1U && fb.rtdb[0].use_default);

  /* Functions section & femu_firebase_select_functions */
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":1}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":[1]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":{\"x\":1}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":{\"source\":\"f\",\"codebase\":\"BAD!\"}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":{\"source\":\"f\",\"runtime\":\"\"}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":{\"source\":\"f\",\"ignore\":1}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":{\"source\":\"f\",\"ignore\":[1]}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":{}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":[{\"source\":\"a\",\"codebase\":\"dup\"},{\"source\":\"b\",\"codebase\":\"dup\"}]}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"functions\":[{\"source\":\"fn-a\",\"codebase\":\"alpha\",\"runtime\":\"nodejs20\",\"ignore\":[\"node_modules\"]},{\"source\":\"fn-d\",\"codebase\":\"default\"}]}"),
                                  "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.codebase_count == 2U && strcmp(fb.functions_source, "./fn-d") == 0);
  const femu_fn_codebase_t *sel = NULL;
  size_t sel_count = 0U;
  CHECK(femu_firebase_select_functions(&fb, femu_slice_from_cstr("alpha"), &sel, &sel_count, err, sizeof(err)));
  CHECK(sel_count == 1U && strcmp(sel[0].name, "alpha") == 0);
  CHECK(!femu_firebase_select_functions(&fb, femu_slice_from_cstr("missing"), &sel, &sel_count, err, sizeof(err)));
  CHECK(femu_firebase_select_functions(&fb, femu_slice_from_cstr(""), &sel, &sel_count, err, sizeof(err)) && sel_count == 2U);
  fb.codebase_count = FEMU_FN_CODEBASE_LIMIT + 1U;
  CHECK(!femu_firebase_select_functions(&fb, femu_slice_from_cstr(""), &sel, &sel_count, err, sizeof(err)));
  CHECK(strstr(err, "safety budget") != NULL);

  /* NUL inside JSON string caught by femu_config_nul_at */
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"other\":\"a\\u0000b\"}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "U+0000") != NULL);
}

static FEMU_TEST_NOINLINE void test_cov_fbj_emulators_hosts_and_hosting(void) {
  femu_firebase_json_t fb;
  cov_cfg_notes_t notes;
  char err[512];

  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":1}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"auth\":1}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"auth\":{\"port\":-1}}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"auth\":{\"port\":65536}}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"auth\":{\"port\":-0}}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"auth\":{\"host\":123}}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"auth\":{\"host\":\"0.0.0.0\"}}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "only loopback hosts") != NULL);
  CHECK(!femu_firebase_json_parse(femu_slice_from_cstr("{\"emulators\":{\"ui\":{\"enabled\":\"yes\"}}}"), "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));

  /* Network allowed: product vs non-product, Auth restricted to loopback or unspecified, leading zero IPv4 */
  CHECK(!femu_firebase_json_parse_network(true, femu_slice_from_cstr("{\"emulators\":{\"hub\":{\"host\":\"0.0.0.0\"}}}"),
                                          "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "stays on loopback") != NULL);
  CHECK(!femu_firebase_json_parse_network(true, femu_slice_from_cstr("{\"emulators\":{\"auth\":{\"host\":\"10.0.0.1\"}}}"),
                                          "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(strstr(err, "0.0.0.0 or ::") != NULL);
  CHECK(!femu_firebase_json_parse_network(true, femu_slice_from_cstr("{\"emulators\":{\"firestore\":{\"host\":\"010.0.0.1\"}}}"),
                                          "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!femu_firebase_json_parse_network(true, femu_slice_from_cstr("{\"emulators\":{\"firestore\":{\"host\":\"bad.example\"}}}"),
                                          "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));

  memset(&notes, 0, sizeof(notes));
  CHECK(femu_firebase_json_parse_network(
            true,
            femu_slice_from_cstr(
                "{\"emulators\":{"
                "\"auth\":{\"host\":\"0.0.0.0\",\"port\":9099},"
                "\"firestore\":{\"host\":\"10.0.0.1\",\"port\":8080},"
                "\"functions\":{\"host\":\"::\",\"port\":5001},"
                "\"storage\":{\"host\":\"127.0.0.1\",\"port\":9199},"
                "\"database\":{\"host\":\"localhost\",\"port\":9000},"
                "\"pubsub\":{\"host\":\"::1\",\"port\":8085},"
                "\"tasks\":{\"port\":9499},"
                "\"eventarc\":{\"port\":9299},"
                "\"hub\":{\"port\":4400},"
                "\"ui\":{\"port\":4000,\"enabled\":false},"
                "\"logging\":{\"port\":4500},"
                "\"apphosting\":{\"port\":5002}}}"),
            "firebase.json", ".", &fb, cov_cfg_note_cb, &notes, err, sizeof(err)));
  CHECK(fb.has_http_port && fb.http_port == 9099U && fb.has_firestore_port && fb.has_functions_port);
  CHECK(fb.has_storage && fb.storage_port == 9199U && fb.has_database && fb.has_pubsub);
  CHECK(fb.has_tasks && fb.has_eventarc && fb.has_hub && fb.has_ui && fb.has_ui_enabled && !fb.ui_enabled && fb.has_logging);
  CHECK(cov_cfg_notes_has(&notes, "emulators.apphosting"));

  /* femu_firebase_json_storage_port */
  bool dedicated = false;
  uint16_t port = 0U;
  femu_firebase_json_storage_port(&fb, false, 0U, &dedicated, &port);
  CHECK(dedicated && port == 9199U);
  femu_firebase_json_storage_port(&fb, true, 9200U, &dedicated, &port);
  CHECK(dedicated && port == 9200U);

  /* Hosting selection modes */
  femu_hosting_config_t sel;
  memset(&sel, 0, sizeof(sel));
  sel.given = true;
  sel.named = false;
  CHECK(femu_firebase_json_parse_selected(false, &sel, femu_slice_from_cstr("{\"hosting\":123}"),
                                           "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(!fb.has_hosting && fb.hosting == NULL);

  memset(&sel, 0, sizeof(sel));
  sel.given = false;
  sel.named = false;
  CHECK(femu_firebase_json_parse_selected(false, &sel, femu_slice_from_cstr("{\"hosting\":123}"),
                                           "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.hosting_reason[0] != '\0' && fb.hosting == NULL);
  femu_arena_destroy(&sel.arena);

  memset(&sel, 0, sizeof(sel));
  sel.given = true;
  sel.named = true;
  CHECK(!femu_firebase_json_parse_selected(false, &sel, femu_slice_from_cstr("{\"hosting\":123}"),
                                            "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(sel.invalid);
  femu_arena_destroy(&sel.arena);

  memset(&sel, 0, sizeof(sel));
  sel.given = true;
  sel.named = true;
  CHECK(femu_firebase_json_parse_selected(false, &sel,
                                           femu_slice_from_cstr("{\"hosting\":{\"public\":\"public\",\"target\":\"web\"},\"emulators\":{\"hosting\":{\"host\":\"127.0.0.1\",\"port\":5005}}}"),
                                           "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(fb.has_hosting && fb.hosting == &sel && fb.has_hosting_port && fb.hosting_port == 5005U);
  femu_arena_destroy(&sel.arena);
}

static FEMU_TEST_NOINLINE void test_cov_fbj_files_firebaserc_and_profile(void) {
  femu_firebase_json_t fb;
  char err[512];
  char dir[128], fb_path[192], rc_path[192], proj[FEMU_MAX_PROJECT_DB_ID_BYTES + 1U];
  cov_cfg_tmpdir(dir, sizeof(dir), "rc");
  (void)snprintf(fb_path, sizeof(fb_path), "%s/firebase.json", dir);
  (void)snprintf(rc_path, sizeof(rc_path), "%s/.firebaserc", dir);

  /* Join & profile checks & database declarations */
  char joined[256];
  CHECK(femu_firebase_json_join("a/b/c.json", "r.rules", joined, sizeof(joined)) && strcmp(joined, "a/b/r.rules") == 0);
  CHECK(femu_firebase_json_join("c.json", "r.rules", joined, sizeof(joined)) && strcmp(joined, "./r.rules") == 0);
  CHECK(femu_firebase_json_join("/c.json", "r.rules", joined, sizeof(joined)) && strcmp(joined, "/r.rules") == 0);
  CHECK(femu_firestore_database_id_creatable(femu_slice_from_cstr("(default)")));
  CHECK(femu_firestore_database_id_creatable(femu_slice_from_cstr("valid-db")));
  CHECK(!femu_firestore_database_id_creatable(femu_slice_from_cstr("ab")));

  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":[{\"database\":\"(default)\"},{\"database\":\"bad!\"}]}"),
                                  "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_check_profile(&fb, FEMU_PROFILE_EMULATOR, err, sizeof(err)));
  CHECK(!femu_firebase_json_check_profile(&fb, FEMU_PROFILE_STRICT, err, sizeof(err)));
  CHECK(strstr(err, "cannot exist in production") != NULL);

  femu_cow_btree_t fs_store;
  femu_btree_init(&fs_store);
  femu_services_t svc;
  CHECK(femu_services_init(&svc, &fs_store));
  CHECK(!femu_firebase_json_declare(&fb, &svc, err, sizeof(err)));
  free(fb.databases);
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"firestore\":[{\"database\":\"(default)\"},{\"database\":\"good-db\"}]}"),
                                  "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_check_profile(&fb, FEMU_PROFILE_STRICT, err, sizeof(err)));
  CHECK(femu_firebase_json_declare(&fb, &svc, err, sizeof(err)));
  free(fb.databases);
  femu_services_destroy(&svc);
  femu_btree_destroy(&fs_store);

  /* File loading */
  const char fb_full[] =
    "{\"storage\":[{\"target\":\"s1\",\"rules\":\"s1.rules\"},{\"target\":\"s2\",\"rules\":\"s2.rules\"}],"
    "\"database\":[{\"target\":\"d1\",\"rules\":\"d1.rules\"}],"
    "\"hosting\":[{\"public\":\"pub\",\"target\":\"h1\"}]}";
  cov_cfg_write_file(fb_path, fb_full, strlen(fb_full));
  CHECK(!femu_firebase_json_load(dir, &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_load_network(fb_path, false, &fb, NULL, NULL, err, sizeof(err)));

  /* Missing .firebaserc */
  femu_storage_targets_t *targets = (femu_storage_targets_t *)calloc(1U, sizeof(*targets));
  CHECK(targets != NULL);
  CHECK(!femu_firebase_json_resolve_project(fb_path, &fb, false, NULL, femu_slice_from_bytes(NULL, 0U),
                                             proj, sizeof(proj), targets, err, sizeof(err)));
  CHECK(strstr(err, "no .firebaserc") != NULL);

  /* Invalid JSON in .firebaserc: inspect_project gives detailed reason */
  cov_cfg_write_file(rc_path, "{", 1U);
  CHECK(!femu_firebase_json_resolve_project(fb_path, &fb, false, NULL, femu_slice_from_bytes(NULL, 0U),
                                             proj, sizeof(proj), NULL, err, sizeof(err)));
  CHECK(strstr(err, "does not parse") != NULL);
  CHECK(!femu_firebase_json_inspect_project(fb_path, &fb, false, NULL, femu_slice_from_bytes(NULL, 0U), err, sizeof(err)));
  CHECK(strstr(err, "does not parse:") != NULL);

  /* Invalid UTF-8 in discovered .firebaserc: incomplete vs invalid sequence */
  const uint8_t inc_utf8[] = {'{', 0xE2U, 0x82U};
  cov_cfg_write_file(rc_path, inc_utf8, sizeof(inc_utf8));
  CHECK(!femu_firebase_json_resolve_project(fb_path, &fb, true, NULL, femu_slice_from_bytes(NULL, 0U),
                                             proj, sizeof(proj), NULL, err, sizeof(err)));
  CHECK(strstr(err, "incomplete utf-8") != NULL);
  const uint8_t inv_utf8[] = {'{', 0xFFU, '}'};
  cov_cfg_write_file(rc_path, inv_utf8, sizeof(inv_utf8));
  CHECK(!femu_firebase_json_resolve_project(fb_path, &fb, true, NULL, femu_slice_from_bytes(NULL, 0U),
                                             proj, sizeof(proj), NULL, err, sizeof(err)));
  CHECK(strstr(err, "invalid utf-8 sequence") != NULL);

  /* NUL in .firebaserc */
  const char rc_nul[] = "{\"projects\":{\"default\":\"a\\u0000b\"}}";
  cov_cfg_write_file(rc_path, rc_nul, strlen(rc_nul));
  CHECK(!femu_firebase_json_resolve_project(fb_path, &fb, false, NULL, femu_slice_from_bytes(NULL, 0U),
                                             proj, sizeof(proj), NULL, err, sizeof(err)));
  CHECK(strstr(err, "U+0000") != NULL);

  /* Duplicate bucket across storage targets */
  const char rc_dup_b[] =
    "{\"projects\":{\"default\":\"demo-p\"},\"targets\":{\"demo-p\":{\"storage\":{\"s1\":[\"b-one\"],\"s2\":[\"b-one\"]}}}}";
  cov_cfg_write_file(rc_path, rc_dup_b, strlen(rc_dup_b));
  CHECK(!femu_firebase_json_resolve_project(fb_path, &fb, false, NULL, femu_slice_from_bytes(NULL, 0U),
                                             proj, sizeof(proj), targets, err, sizeof(err)));
  CHECK(strstr(err, "belongs to more than one target") != NULL);

  /* Valid multi-target resolution with storage + RTDB + hosting */
  femu_hosting_config_t hsel;
  memset(&hsel, 0, sizeof(hsel));
  hsel.given = true;
  hsel.named = true;
  CHECK(femu_firebase_json_load_selected(fb_path, false, &hsel, &fb, NULL, NULL, err, sizeof(err)));

  const char rc_ok[] =
    "{\"projects\":{\"default\":\"demo-p\"},\"targets\":{\"demo-p\":{"
    "\"storage\":{\"s1\":[\"b-two\"],\"s2\":[\"b-one\"]},"
    "\"database\":{\"d1\":[\"inst-a\",\"inst-b\"]},"
    "\"hosting\":{\"h1\":[\"my-site\"]}}}}";
  cov_cfg_write_file(rc_path, rc_ok, strlen(rc_ok));
  femu_rtdb_bindings_t bindings;
  CHECK(femu_firebase_json_resolve_startup(fb_path, &fb, false, NULL, femu_slice_from_bytes(NULL, 0U),
                                            proj, sizeof(proj), targets, &bindings, err, sizeof(err)));
  CHECK(strcmp(proj, "demo-p") == 0);
  CHECK(targets->count == 2U && memcmp(targets->bindings[0].name, "b-one", 5U) == 0);
  CHECK(bindings.count == 2U && strcmp(bindings.items[0].instance, "inst-a") == 0);
  CHECK(hsel.resolved != NULL && femu_slice_eq(hsel.resolved[0].u.str_val, femu_slice_from_cstr("my-site")));
  CHECK(femu_firebase_json_inspect_project(fb_path, &fb, false, NULL, femu_slice_from_bytes(NULL, 0U), err, sizeof(err)));

  /* Hosting target linked to two sites fails */
  const char rc_h2[] =
    "{\"projects\":{\"default\":\"demo-p\"},\"targets\":{\"demo-p\":{\"hosting\":{\"h1\":[\"a\",\"b\"]}}}}";
  cov_cfg_write_file(rc_path, rc_h2, strlen(rc_h2));
  CHECK(!femu_firebase_json_resolve_project(fb_path, &fb, false, NULL, femu_slice_from_bytes(NULL, 0U),
                                             proj, sizeof(proj), NULL, err, sizeof(err)));
  CHECK(strstr(err, "linked to 2 sites") != NULL && hsel.target_error);
  femu_arena_destroy(&hsel.arena);
  fb.hosting = NULL;

  /* World-writable directory triggers discovery warning and falls back to defaults */
  int saved_err = -1, dn = -1;
  CHECK(chmod(dir, 0777) == 0);
  cov_cfg_redirect_stderr_start(&saved_err, &dn);
  bool disc_ok = femu_firebase_json_resolve_project(fb_path, &fb, true, NULL, femu_slice_from_cstr("cfg-proj"),
                                                    proj, sizeof(proj), NULL, err, sizeof(err));
  cov_cfg_redirect_stderr_end(saved_err, dn);
  CHECK(chmod(dir, 0755) == 0);
  CHECK(disc_ok);
  CHECK(strcmp(proj, "cfg-proj") == 0);

  /* RTDB default instance binding */
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"database\":{\"rules\":\"default.rules\"}}"),
                                  "firebase.json", ".", &fb, NULL, NULL, err, sizeof(err)));
  CHECK(femu_firebase_json_resolve_startup(fb_path, &fb, false, "override-proj", femu_slice_from_bytes(NULL, 0U),
                                            proj, sizeof(proj), NULL, &bindings, err, sizeof(err)));
  CHECK(bindings.count == 1U && strcmp(bindings.items[0].instance, "override-proj-default-rtdb") == 0);

  free(targets);
  (void)unlink(rc_path);
  (void)unlink(fb_path);
  (void)rmdir(dir);
}
