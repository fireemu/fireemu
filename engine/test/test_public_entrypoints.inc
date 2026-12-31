#include "femu_auth_internal.h"
#include "femu_config.h"
#include "femu_fn_await_scope.h"
#include "femu_functions_task_lookup.h"
#include "femu_grpc_diag.h"
#include "femu_storage_targets.h"

static FEMU_TEST_NOINLINE void test_public_vclock(void) {
  const femu_i128_t zero = femu_i128_zero();
  const femu_i128_t start = femu_i128_from_i64(10);
  const femu_i128_t target = femu_i128_from_i64(20);
  const femu_i128_t reading = femu_i128_from_i64(5);
  femu_vclock_t clock;
  CHECK(femu_vclock_advance_to(NULL, target, reading) == FEMU_CLOCK_ERR_INVALID_INPUT);
  CHECK(femu_vclock_resume(NULL, true, target, reading) == FEMU_CLOCK_ERR_INVALID_INPUT);

  /* The source has moved the sampled instant to 15, even though the last publication was at 10. */
  femu_vclock_init_following(&clock, start, zero);
  CHECK(femu_vclock_advance_to(&clock, femu_i128_from_i64(14), reading) == FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS);
  CHECK(clock.revision == 0U && femu_i128_eq(clock.now, start) && clock.elapsed_nanos.lo == 0U);
  CHECK(femu_vclock_advance_to(&clock, target, reading) == FEMU_CLOCK_OK);
  CHECK(clock.following && clock.revision == 1U && femu_i128_eq(clock.now, target));
  CHECK(clock.elapsed_nanos.hi == 0U && clock.elapsed_nanos.lo == 10U);
  CHECK(femu_i128_eq(femu_vclock_sample(&clock, reading), target));
  CHECK(femu_vclock_restrict_range(&clock, zero, target, reading) == FEMU_CLOCK_OK);
  CHECK(femu_vclock_advance_to(&clock, femu_i128_from_i64(21), reading) == FEMU_CLOCK_ERR_FORMAT_RANGE);
  CHECK(clock.revision == 1U && femu_i128_eq(clock.now, target) && clock.elapsed_nanos.lo == 10U);

  FILE *fp = fopen("verification/pict/public-entrypoints.tsv", "r");
  CHECK(fp != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  CHECK(strncmp(line, "State\tSync\tTime\tRange", strlen("State\tSync\tTime\tRange")) == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    char state[16], sync[16], time[16], range[16], extra;
    CHECK(sscanf(line, "%15s%15s%15s%15s %c", state, sync, time, range, &extra) == 4);
    bool following = strcmp(state, "Following") == 0;
    bool missing = strcmp(state, "Missing") == 0;
    bool wall = strcmp(sync, "Wall") == 0;
    bool capped = strcmp(range, "Capped") == 0;
    int offset = strcmp(time, "After") == 0 ? 1 : strcmp(time, "Before") == 0 ? -1 : 0;
    CHECK(following || missing || strcmp(state, "Frozen") == 0);
    CHECK(wall || strcmp(sync, "Local") == 0);
    CHECK(capped || strcmp(range, "Open") == 0);
    CHECK(offset != 0 || strcmp(time, "Equal") == 0);
    if (following) femu_vclock_init_following(&clock, start, zero);
    else femu_vclock_init_frozen(&clock, start, !missing);
    if (capped) CHECK(femu_vclock_restrict_range(&clock, zero, start, zero) == FEMU_CLOCK_OK);

    femu_clock_err_t expected = FEMU_CLOCK_OK;
    if (missing) expected = FEMU_CLOCK_ERR_NO_TIME_SOURCE;
    else if (wall && offset < 0) expected = FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS;
    else if (wall && offset > 0 && capped) expected = FEMU_CLOCK_ERR_FORMAT_RANGE;
    bool publish = expected == FEMU_CLOCK_OK && (wall || !following);
    bool advance = publish && wall && offset > 0;
    CHECK(femu_vclock_resume(&clock, wall, femu_i128_from_i64(10 + offset), zero) == expected);
    CHECK(clock.following == (following || publish) && clock.revision == (publish ? 1U : 0U));
    CHECK(femu_i128_eq(clock.now, femu_i128_from_i64(advance ? 11 : 10)));
    CHECK(clock.elapsed_nanos.hi == 0U && clock.elapsed_nanos.lo == (advance ? 1U : 0U));
    CHECK(clock.backwards_sets == 0U);
    rows++;
  }
  CHECK(rows != 0U && !ferror(fp));
  CHECK(fclose(fp) == 0);
}

static FEMU_TEST_NOINLINE void test_public_server_clock(void) {
  /* Keep the clock and timer queue isolated from live connections and product callbacks. */
  femu_server_t *server = calloc(1U, sizeof(*server));
  CHECK(server != NULL);
  femu_vclock_init_frozen(&server->clock, femu_i128_zero(), true);
  femu_timer_queue_init(&server->timers);
  femu_i128_t second = femu_i128_from_sec_nanos(1, 0U);
  CHECK(femu_timer_queue_schedule(&server->timers, second, 1U, 0U) == FEMU_CLOCK_OK);
  CHECK(femu_timer_queue_schedule(&server->timers, femu_i128_from_sec_nanos(2, 0U), 2U, 0U) == FEMU_CLOCK_OK);
  char text[FEMU_RFC3339_MAX_BYTES] = {0};
  CHECK(femu_server_advance_clock(server, femu_i128_from_i64(-1), text) == FEMU_CLOCK_ERR_NEGATIVE_DURATION);
  CHECK(femu_server_advance_clock(server, (femu_i128_t){INT64_MAX, UINT64_MAX}, text) == FEMU_CLOCK_ERR_FORMAT_RANGE);
  CHECK(server->clock.revision == 0U && femu_i128_eq(server->clock.now, femu_i128_zero()));
  CHECK(server->fired_timers_total == 0U && server->timers.count == 2U);
  CHECK(femu_server_advance_clock(server, second, text) == FEMU_CLOCK_OK);
  CHECK(strcmp(text, "1970-01-01T00:00:01Z") == 0 && femu_i128_eq(server->clock.now, second));
  CHECK(server->clock.revision == 1U && server->fired_timers_total == 1U);
  CHECK(server->timers.count == 1U && server->timers.heap[0].timer_id == 2U);
  free(server);
}

static FEMU_TEST_NOINLINE void test_public_functions_manifest(void) {
  const struct { const char *trigger; int limit; } timeouts[] = {
    {"\"type\":\"http\"", 3600},
    {"\"type\":\"http\",\"callable\":true", 3600},
    {"\"type\":\"schedule\",\"schedule\":\"every 5 minutes\"", 1800},
    {"\"type\":\"tasks\"", 1800},
    {"\"type\":\"pubsub\",\"topic\":\"t\"", 540},
    {"\"type\":\"blockingAuth\",\"eventType\":\"beforeCreate\"", 3600},
    {"\"type\":\"eventarc\",\"eventType\":\"custom\",\"channel\":\"custom\",\"filters\":{\"key\":\"value\"}", 540},
  };
  for (int generation = 1; generation <= 2; ++generation) {
    for (size_t i = 0; i < sizeof timeouts / sizeof *timeouts; ++i) {
      int limit = generation == 1 ? 540 : timeouts[i].limit;
      int values[] = {0, 1, 60, limit, limit + 1, 9999, -1};
      for (size_t j = 0; j < sizeof values / sizeof *values; ++j) {
        int seconds = values[j];
        char doc[512], why[512], maximum[32];
        snprintf(maximum, sizeof maximum, "1..%d", limit);
        snprintf(doc, sizeof doc, "{\"functions\":[{\"name\":\"timed\",\"generation\":%d,\"timeoutSeconds\":%d,\"trigger\":{%s}}]}",
                 generation, seconds, timeouts[i].trigger);
        for (int mode = 0; mode < 2; ++mode) {
          femu_fn_registry_t jobs;
          femu_fn_registry_init(&jobs);
          bool refused = mode && (seconds < 0 || seconds > limit);
          bool loaded = femu_fn_registry_load_worker(&jobs, false, false, mode != 0, NULL, doc, strlen(doc), NULL, 0, why, sizeof why);
          CHECK(loaded == !refused);
          if (loaded) {
            int expected = seconds == 0 ? 60 : seconds < 0 ? 1 : seconds > limit ? limit : seconds;
            CHECK(jobs.count == 1 && jobs.defs[0].timeout_ms == (uint32_t)expected * 1000U);
            CHECK(jobs.defs[0].base_timeout_ms == jobs.defs[0].timeout_ms);
          } else {
            CHECK(strstr(why, "timed") && strstr(why, "timeoutSeconds") && strstr(why, maximum));
          }
          femu_fn_registry_destroy(&jobs);
        }
      }
    }
  }
  const struct { const char *number; uint32_t expected; } numbers[] = {
    {"540.5", 540}, {"3601.0", 540}, {"4e3", 540}, {"1e30", 540}, {"18446744073709551615", 540},
    {"-1", 1}, {"0.5", 1}, {"12.5", 12}, {"0.0", 60}, {"5e1", 50}
  };
  for (size_t i = 0; i < sizeof numbers / sizeof *numbers; ++i) {
    char doc[256], why[256];
    snprintf(doc, sizeof doc, "{\"functions\":[{\"name\":\"numeric\",\"trigger\":{\"type\":\"http\"},\"timeoutSeconds\":%s}]}",
             numbers[i].number);
    femu_fn_registry_t jobs;
    femu_fn_registry_init(&jobs);
    bool valid = numbers[i].expected == 60 || numbers[i].expected == 50;
    CHECK(femu_fn_registry_load_worker(&jobs, false, false, true, NULL, doc, strlen(doc), NULL, 0, why, sizeof why) == valid);
    if (!valid) CHECK(strstr(why, "timeoutSeconds"));
    CHECK(femu_fn_registry_load_manifest_json(&jobs, doc, strlen(doc), NULL, 0, why, sizeof why));
    CHECK(jobs.count == 1 && jobs.defs[0].timeout_ms == numbers[i].expected * 1000U);
    femu_fn_registry_destroy(&jobs);
  }
  {
    const char doc[] = "{\"functions\":[{\"name\":\"slow\",\"generation\":2,\"trigger\":{\"type\":\"tasks\"},\"timeoutSeconds\":9999},"
                       "{\"name\":\"unset\",\"trigger\":{\"type\":\"http\"},\"timeoutSeconds\":true}]}";
    femu_fn_registry_t jobs;
    femu_fn_registry_init(&jobs);
    char why[256], warning[512] = {0};
    FILE *log = tmpfile();
    int saved = dup(STDERR_FILENO);
    CHECK(log && saved >= 0 && fflush(stderr) == 0 && dup2(fileno(log), STDERR_FILENO) >= 0);
    bool loaded = femu_fn_registry_load_manifest_json(&jobs, doc, sizeof doc - 1U, NULL, 0, why, sizeof why);
    CHECK(fflush(stderr) == 0 && dup2(saved, STDERR_FILENO) >= 0 && close(saved) == 0);
    rewind(log);
    CHECK(fread(warning, 1, sizeof warning - 1U, log) > 0);
    CHECK(fclose(log) == 0);
    CHECK(loaded && jobs.count == 2 && jobs.defs[1].timeout_ms == 60000U);
    CHECK(strcmp(warning, "warning: function slow (tasks) timeoutSeconds=9999 outside 1..1800, clamped to 1800 seconds\n") == 0);
    femu_fn_registry_destroy(&jobs);
  }
  static const char valid[] =
      "{\"functions\":[{\"name\":\"edge\",\"generation\":2,\"concurrency\":1000,\"trigger\":{\"type\":\"http\"}}]}";
  static const char invalid[] =
      "{\"functions\":[{\"name\":\"first\",\"trigger\":{\"type\":\"http\"}},"
      "{\"name\":\"bad\",\"generation\":2,\"concurrency\":1001,\"trigger\":{\"type\":\"http\"}}]}";
  femu_fn_registry_t registry;
  femu_fn_registry_init(&registry);
  char error[128] = {0};
  CHECK(femu_fn_registry_load_configured_manifest_json(&registry, valid, sizeof(valid) - 1U, NULL, 0, error, sizeof(error)));
  const femu_fn_def_t *def = femu_fn_registry_find(&registry, "edge", NULL);
  CHECK(def != NULL && def->configured_concurrency == 1000U && def->event_concurrency == 1000U);
  CHECK(!femu_fn_registry_load_configured_manifest_json(&registry, invalid, sizeof(invalid) - 1U, NULL, 0, error, sizeof(error)));
  CHECK(strcmp(error, "function bad concurrency must be 1 to 1000 for generation 2") == 0);
  CHECK(registry.count == 0U && registry.defs == NULL);
  const char *values[] = {"true", "false", "\"enabled\"", "\"disabled\"", "\"undetermined\"", "null", "\"other\""};
  for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
    for (size_t k = 0; k < 2; ++k) {
      char manifest[256];
      snprintf(manifest, sizeof(manifest),
               "{\"functions\":[{\"name\":\"edge\",\"trigger\":{\"type\":\"http\",\"callable\":true,\"%s\":%s}}]}",
               k ? "consumeAppCheckToken" : "enforceAppCheck", values[i]);
      CHECK(femu_fn_registry_load_manifest_json(&registry, manifest, strlen(manifest), NULL, 0, error, sizeof(error)));
      def = femu_fn_registry_find(&registry, "edge", NULL);
      bool enabled = i == 0 || i == 2;
      CHECK(def && def->app_check_undetermined == (i >= 4));
      CHECK(def->enforce_app_check == (i >= 4 || (!k && enabled)));
      CHECK(def->consume_app_check_token == (i >= 4 || (k && enabled)));
      femu_fn_registry_destroy(&registry);
      femu_fn_registry_init(&registry);
    }
  }
  femu_fn_registry_destroy(&registry);
}

static FEMU_TEST_NOINLINE void test_public_event_states(void) {
  static const struct {
    femu_fn_event_state_t state;
    const char *name;
  } cases[] = {
      {FEMU_FN_EV_PENDING, "pending"},
      {FEMU_FN_EV_LEASED, "leased"},
      {FEMU_FN_EV_RUNNING, "running"},
      {FEMU_FN_EV_RETRY_WAITING, "retry_waiting"},
      {FEMU_FN_EV_SUCCEEDED, "succeeded"},
      {FEMU_FN_EV_DEAD_LETTERED, "dead_lettered"},
      {FEMU_FN_EV_CANCELLED, "cancelled"},
      {FEMU_FN_EV_DISCARDED_STALE_EPOCH, "discarded_stale_epoch"},
      {(femu_fn_event_state_t)99, "unknown"},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *name = femu_fn_event_state_name(cases[i].state);
    CHECK(name != NULL && strcmp(name, cases[i].name) == 0);
  }
}

static FEMU_TEST_NOINLINE void test_public_config_show(void) {
  char path[] = "build/inspect-config-XXXXXX";
  const char input[] = "{\"schemaVersion\":1,\"daemon\":{\"httpPort\":8100},\"functions\":{\"source\":\"./worker\"},"
                       "\"network\":{\"allowedHosts\":[\".Example.INVALID\"]}}";
  int fd = mkstemp(path);
  CHECK(fd >= 0);
  CHECK(write(fd, input, sizeof(input) - 1U) == (ssize_t)(sizeof(input) - 1U));
  CHECK(close(fd) == 0);

  femu_config_t config;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  char error[256] = {0};
  femu_json_val_t document;
  CHECK(femu_config_load_for_show(path, &config, &arena, &document, error, sizeof(error)));
  CHECK(config.has_http_port && config.http_port == 8100U);
  CHECK(config.functions_source[0] == '\0');
  CHECK(config.host_policy.count == 1U && config.host_policy.entries[0].kind == FEMU_HOST_SUFFIX);
  CHECK(femu_host_policy_admits_name(&config.host_policy, "example.invalid", strlen("example.invalid")));
  CHECK(femu_host_policy_admits_name(&config.host_policy, "app.example.invalid", strlen("app.example.invalid")));
  CHECK(!femu_host_policy_admits_name(&config.host_policy, "notexample.invalid", strlen("notexample.invalid")));
  femu_config_destroy(&config);

  /* A failed inspection must leave the previous document in the caller's arena intact. */
  CHECK(truncate(path, 0) == 0);
  CHECK(!femu_config_load_for_show(path, &config, &arena, &document, error, sizeof(error)));
  CHECK(strcmp(error, "config does not parse") == 0);
  const char indexes[] = "{\"schemaVersion\":1,\"indexes\":[]}";
  fd = open(path, O_WRONLY);
  CHECK(fd >= 0 && write(fd, indexes, sizeof(indexes) - 1U) == (ssize_t)(sizeof(indexes) - 1U));
  CHECK(close(fd) == 0);
  const femu_json_val_t *entries = NULL;
  memcpy(config.firestore_text_index_file, path, sizeof(path));
  config.profile.firestore_enterprise = false;
  const char *why = femu_config_load_text_indexes(&config, &arena, &entries, error, sizeof(error));
  CHECK(why != NULL && strcmp(why, "text indexes need firestore.edition = enterprise") == 0);
  config.profile.firestore_enterprise = true;
  CHECK(femu_config_load_text_indexes(&config, &arena, &entries, error, sizeof(error)) == NULL);
  CHECK(entries != NULL && entries->kind == FEMU_JSON_ARRAY && entries->u.array_val.count == 0U);
  CHECK(unlink(path) == 0);
  CHECK(femu_config_load_text_indexes(&config, &arena, &entries, error, sizeof(error)) == error);
  CHECK(strstr(error, "(os error ") != NULL);
  CHECK(!femu_config_load_for_show(path, &config, &arena, &document, error, sizeof(error)));
  CHECK(strncmp(error, "cannot read: ", sizeof("cannot read: ") - 1U) == 0);
  const femu_json_val_t *functions = femu_json_object_get(&document, femu_slice_from_cstr("functions"));
  CHECK(functions != NULL && functions->kind == FEMU_JSON_OBJECT);
  const femu_json_val_t *source = femu_json_object_get(functions, femu_slice_from_cstr("source"));
  CHECK(source != NULL && source->kind == FEMU_JSON_STRING);
  CHECK(femu_slice_eq(source->u.str_val, femu_slice_from_cstr("./worker")));
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_public_regex_storage(void) {
  femu_re2_inst_t instructions[32];
  femu_re2_class_t classes[1];
  femu_re2_prog_t prog;
  femu_slice_t pattern = femu_slice_from_cstr("[a-c]+");
  CHECK(femu_re2_compile_into(pattern, instructions, 32U, classes, 1U, &prog) == FEMU_RE2_OK);
  CHECK(!prog.heap_owned && prog.insts == instructions && prog.classes == classes && prog.num_classes == 1U);
  uint32_t states = prog.num_states;
  CHECK(states > 1U && states <= 32U);
  bool matched = false;
  CHECK(femu_re2_is_full_match(&prog, femu_slice_from_cstr("cab"), &matched) == FEMU_RE2_OK && matched);
  CHECK(femu_re2_is_full_match(&prog, femu_slice_from_cstr("cad"), &matched) == FEMU_RE2_OK && !matched);
  uint32_t dense[32] = {0}, sparse[32], current[32], next[32], pc[96], slot[96];
  uint8_t kind[96], blocked[32] = {0};
  int32_t values[96], captures[32 * FEMU_RE2_MAX_CAPTURE_SLOTS], next_captures[32 * FEMU_RE2_MAX_CAPTURE_SLOTS];
  femu_re2_scratch_t scratch = {
      states, dense, sparse, current, next, pc, kind, slot, values, blocked, captures, next_captures};
  CHECK(femu_re2_is_full_match_with_scratch(&prog, femu_slice_from_cstr("cab"), &scratch, &matched) == FEMU_RE2_OK && matched);
  CHECK(femu_re2_is_full_match_with_scratch(&prog, femu_slice_from_cstr("cad"), &scratch, &matched) == FEMU_RE2_OK && !matched);
  scratch.cap_states = states - 1U;
  CHECK(femu_re2_is_full_match_with_scratch(&prog, femu_slice_from_cstr("cab"), &scratch, &matched) == FEMU_RE2_ERR_SYNTAX);
  femu_re2_destroy(&prog);
  CHECK(femu_re2_compile_into(pattern, instructions, states, classes, 1U, &prog) == FEMU_RE2_OK);
  femu_re2_destroy(&prog);
  CHECK(femu_re2_compile_into(pattern, instructions, states - 1U, classes, 1U, &prog) == FEMU_RE2_ERR_STATE_LIMIT);
  CHECK(femu_re2_compile_into(pattern, instructions, states, classes, 0U, &prog) == FEMU_RE2_ERR_STATE_LIMIT);
  femu_slice_t surrogate = femu_slice_from_cstr("\xed\xa0\x80");
  CHECK(femu_re2_compile_into(surrogate, instructions, 32U, classes, 1U, &prog) == FEMU_RE2_ERR_INVALID_UTF8);
  femu_re2_diagnostic_t detail;
  CHECK(femu_re2_compile_diagnostic(femu_slice_from_cstr("\\q"), false, &prog, &detail) == FEMU_RE2_ERR_SYNTAX);
  CHECK(strcmp(detail.category, "syntax") == 0 && strcmp(detail.prefix, "unknown escape \\") == 0);
  CHECK(detail.length == 1U && detail.argument[0] == 'q' && detail.suffix[0] == '\0');
  CHECK(femu_re2_compile_diagnostic(surrogate, false, &prog, &detail) == FEMU_RE2_ERR_INVALID_UTF8);
  CHECK(strcmp(detail.category, "encoding") == 0 && detail.length == 0U);
}

static FEMU_TEST_NOINLINE void test_public_auth_lookup(void) {
  femu_http1_req_t request = {0};
  CHECK(auth_config_origin_is_local(&request));
  request.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Origin"), femu_slice_from_cstr("http://localhost:8080")};
  request.headers[1] = (femu_http_header_t){femu_slice_from_cstr("ORiGiN"), femu_slice_from_cstr("https://[::1]")};
  request.header_count = 2U;
  CHECK(auth_config_origin_is_local(&request));
  request.headers[1].value = femu_slice_from_cstr("https://localhost.example");
  CHECK(!auth_config_origin_is_local(&request));
  request.headers[1].name = femu_slice_from_cstr("X-Origin");
  CHECK(auth_config_origin_is_local(&request));

  femu_services_t services = {0};
  const femu_profile_idp_issuer_t issuers[] = {
      {.issuer = femu_slice_from_cstr("https://idp.example/one")},
      {.issuer = femu_slice_from_cstr("https://idp.example/two")},
  };
  CHECK(auth_oidc_issuer(&services, issuers[0].issuer) == NULL);
  services.profile.auth_idp_issuers = issuers;
  services.profile.auth_idp_issuer_count = 2U;
  CHECK(auth_oidc_issuer(&services, issuers[0].issuer) == &issuers[0]);
  CHECK(auth_oidc_issuer(&services, issuers[1].issuer) == &issuers[1]);
  CHECK(auth_oidc_issuer(&services, femu_slice_from_cstr("https://idp.example/")) == NULL);
  CHECK(auth_oidc_issuer(&services, femu_slice_from_cstr("https://idp.example/one/")) == NULL);
}

static FEMU_TEST_NOINLINE void test_public_listeners(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_cow_btree_t store;
  femu_btree_init(&store);
  femu_services_t services;
  CHECK(femu_services_init(&services, &store));
  femu_slice_t p1 = femu_slice_from_cstr("p1");
  femu_slice_t p2 = femu_slice_from_cstr("p2");
  services.project_id = p1;
  CHECK(femu_services_active_listeners(&services, p1) == 0U);
  femu_grpc_listen_stream_t *streams[3];
  for (size_t i = 0; i < 3U; i++) {
    streams[i] = femu_services_listen_stream_create(&services);
    CHECK(streams[i] != NULL);
    CHECK(femu_services_active_listeners(&services, femu_slice_from_cstr("")) == 0U);
    const char *db = i == 1U ? "projects/p2/databases/(default)" : "projects/p1/databases/(default)";
    const char *doc = i == 1U ? "projects/p2/databases/(default)/documents/c/d" : "projects/p1/databases/(default)/documents/c/d";
    uint8_t request[512];
    size_t len = sf_listen_request_in(request, db, doc);
    uint32_t status = 99U;
    const char *message = NULL;
    uint8_t *reply = NULL;
    size_t size = 0U;
    CHECK(femu_services_listen_stream_step(&services, streams[i], femu_slice_from_cstr("Bearer owner"),
                                           femu_slice_from_bytes(request, len), femu_i128_from_sec_nanos(1700004000, 0U),
                                           &arena, &status, &message, &reply, &size));
    CHECK(status == 0U && size > 0U);
    free(reply);
  }
  CHECK(femu_services_active_listeners(&services, p1) == 2U);
  CHECK(femu_services_active_listeners(&services, p2) == 1U);
  CHECK(femu_services_active_listeners(&services, femu_slice_from_cstr("p")) == 0U);
  femu_services_listen_stream_destroy(streams[1]);
  CHECK(femu_services_active_listeners(&services, p2) == 0U);
  CHECK(femu_services_active_listeners(&services, p1) == 2U);
  femu_services_listen_stream_destroy(streams[0]);
  CHECK(femu_services_active_listeners(&services, p1) == 1U);
  femu_services_listen_stream_destroy(streams[2]);
  CHECK(femu_services_active_listeners(&services, p1) == 0U);
  femu_services_destroy(&services);
  femu_btree_destroy(&store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_public_grpc_frames(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1024U));
  femu_slice_t wire;
  CHECK(!femu_grpc_encode_response_headers(&arena, 0U, &wire));
  CHECK(!femu_grpc_encode_response_headers(&arena, 2U, &wire));
  CHECK(femu_grpc_encode_response_headers(&arena, 3U, &wire));
  femu_h2_frame_hdr_t header;
  CHECK(femu_h2_parse_frame_header(wire, &header) == FEMU_WIRE_OK);
  CHECK(header.stream_id == 3U && header.type == FEMU_H2_FRAME_HEADERS && header.flags == FEMU_H2_FLAG_END_HEADERS);
  /* HPACK static :status 200 and a literal value for the indexed content-type name. */
  static const char expected[] = "\x88\x0f\x10\x10" "application/grpc"
#ifndef FEMU_NO_ZLIB
                                 "\x00\x14grpc-accept-encoding\x0didentity,gzip"
#endif
                                 ;
  CHECK(header.length == sizeof(expected) - 1U && wire.len == 9U + header.length);
  CHECK(memcmp(wire.ptr + 9U, expected, sizeof(expected) - 1U) == 0);
  femu_arena_destroy(&arena);

  const uint8_t partial[] = {0, 0, 0, 0, 2, 'x'};
  femu_slice_t body = femu_slice_from_bytes(partial, sizeof(partial));
  femu_grpc_status_t raw, normalized;
  femu_grpc_diag_t diag = femu_grpc_diagnose(body, NULL, false);
  CHECK(diag.cause == FEMU_GRPC_DIAG_PENDING && !femu_grpc_render(diag, &raw, &normalized));
  diag = femu_grpc_diagnose(body, NULL, true);
  CHECK(diag.cause == FEMU_GRPC_DIAG_EOF && diag.declared == 2U && diag.received == 1U);
  CHECK(femu_grpc_render(diag, &raw, &normalized));
  CHECK(raw.code == FEMU_GRPC_INTERNAL && normalized.code == raw.code);
  CHECK(strcmp(raw.message, "Unexpected EOF decoding stream.") == 0 && strcmp(normalized.message, raw.message) == 0);
  const uint8_t oversized[] = {0, 0x7f, 0xff, 0xff, 0xff};
  diag = femu_grpc_diagnose(femu_slice_from_bytes(oversized, sizeof(oversized)), NULL, false);
  CHECK(diag.cause == FEMU_GRPC_DIAG_LIMIT && diag.declared == INT32_MAX);
  CHECK(femu_grpc_render(diag, &raw, &normalized));
  CHECK(raw.code == FEMU_GRPC_OUT_OF_RANGE && normalized.code == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strstr(normalized.message, "Request payload size exceeds the limit") != NULL);
}

static FEMU_TEST_NOINLINE void test_public_storage_bindings(void) {
  static const char source[] =
      "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read: if true; } } }";
  femu_cel_ruleset_t *rules[2];
  CHECK(femu_cel_compile(femu_slice_from_cstr(source), &rules[0], NULL, NULL) == FEMU_CEL_OK);
  CHECK(femu_cel_compile(femu_slice_from_cstr(source), &rules[1], NULL, NULL) == FEMU_CEL_OK);
  CHECK(rules[0] != NULL && rules[1] != NULL && rules[0] != rules[1]);
  const femu_storage_binding_t bindings[] = {
      {.name = "alpha", .len = 5U, .target = 1U},
      {.name = "zulu", .len = 4U, .target = 0U},
  };
  femu_slice_t first = femu_slice_from_cstr("alpha");
  CHECK(femu_slice_eq(femu_storage_binding_name(&bindings[0]), first));
  CHECK(femu_storage_lookup_rules(bindings, 0U, rules, first) == NULL);
  CHECK(femu_storage_lookup_rules(bindings, 2U, rules, first) == rules[1]);
  CHECK(femu_storage_lookup_rules(bindings, 2U, rules, femu_slice_from_cstr("zulu")) == rules[0]);
  CHECK(femu_storage_lookup_rules(bindings, 2U, rules, femu_slice_from_cstr("alph")) == NULL);
  CHECK(femu_storage_lookup_rules(bindings, 2U, rules, femu_slice_from_cstr("alpha2")) == NULL);
  femu_cel_destroy(rules[0]);
  femu_cel_destroy(rules[1]);
}

static FEMU_TEST_NOINLINE void test_public_await_projects(void) {
  femu_await_project_t rows[2];
  size_t count = 0U;
  uint8_t name[FEMU_SESSION_ID_MAX + 1U];
  memset(name, 'a', sizeof(name));
  CHECK(!femu_fn_await_append(rows, 2U, &count, femu_slice_from_bytes(name, sizeof(name))));
  CHECK(count == 0U);
  CHECK(femu_fn_await_append(rows, 2U, &count, femu_slice_from_bytes(name, FEMU_SESSION_ID_MAX)));
  name[0] = 'b';
  CHECK(rows[0].len == FEMU_SESSION_ID_MAX && rows[0].bytes[0] == 'a');
  femu_slice_t own = femu_slice_from_cstr("owned");
  femu_slice_t other = femu_slice_from_cstr("other");
  CHECK(femu_fn_await_append(rows, 2U, &count, own));
  CHECK(!femu_fn_await_append(rows, 2U, &count, other) && count == 2U);
  CHECK(femu_fn_await_has_project(rows, count, true, own));
  CHECK(!femu_fn_await_has_project(rows, count, true, other));
  CHECK(!femu_fn_await_has_project(rows, count, false, own));
  CHECK(femu_fn_await_has_project(rows, count, false, other));
}

static FEMU_TEST_NOINLINE void test_public_firestore_values(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_slice_t result;
  const femu_value_t integer = {.kind = FEMU_VAL_INT64, .u.int64_val = 9007199254740993LL};
  const femu_value_t boolean = {.kind = FEMU_VAL_BOOL, .u.bool_val = true};
  CHECK(femu_fs_value_to_json(&integer, &arena, &result));
  CHECK(femu_slice_eq(result, femu_slice_from_cstr("{\"integerValue\":\"9007199254740993\"}")));
  CHECK(femu_fs_value_to_json(&boolean, &arena, &result));
  CHECK(femu_slice_eq(result, femu_slice_from_cstr("{\"booleanValue\":true}")));

  /* An array containing both values, followed by a separate message with competing oneof alternatives. */
  const uint8_t array[] = {0x4a, 15, 0x0a, 9, 0x10, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x10, 0x0a, 2, 8, 1};
  femu_slice_t wire = femu_slice_from_bytes(array, sizeof(array));
  CHECK(femu_fs_roundtrip_pb_value(wire, &arena, &result));
  CHECK(femu_slice_eq(result, wire));
  const uint8_t oneof[] = {0x10, 42, 8, 1};
  CHECK(femu_fs_roundtrip_pb_value(femu_slice_from_bytes(oneof, sizeof(oneof)), &arena, &result));
  CHECK(femu_slice_eq(result, femu_slice_from_bytes(oneof + 2U, 2U)));

  /* PipelineValue contains one stage. A corrupt UTF-8 stage name must fail before re-encoding. */
  uint8_t pipeline[] = {0xaa, 1, 5, 0x0a, 3, 0x0a, 1, 'f'};
  wire = femu_slice_from_bytes(pipeline, sizeof(pipeline));
  CHECK(femu_fs_roundtrip_pb_value(wire, &arena, &result));
  CHECK(femu_slice_eq(result, wire));
  pipeline[sizeof(pipeline) - 1U] = 0xff;
  CHECK(!femu_fs_roundtrip_pb_value(wire, &arena, &result));
  uint8_t function[] = {0xa2, 1, 3, 0x0a, 1, 'f'};
  wire = femu_slice_from_bytes(function, sizeof(function));
  CHECK(femu_fs_roundtrip_pb_value(wire, &arena, &result));
  CHECK(femu_slice_eq(result, wire));
  function[sizeof(function) - 1U] = 0xff;
  CHECK(!femu_fs_roundtrip_pb_value(wire, &arena, &result));
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_public_remote_event_ids(void) {
  /* Historical collision pairs from the reference adapter. */
  const uint32_t pairs[][2] = {{2740, 56384}, {8184, 44818}, {65536, 65537}};
  char left[32], right[32];
  for (size_t i = 0U; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
    femu_fn_remote_event_id("demo-config", pairs[i][0], left);
    femu_fn_remote_event_id("demo-config", pairs[i][1], right);
    CHECK(strcmp(left, right) != 0);
  }
  const uint32_t edge[] = {INT32_MAX, 0x80000000U, UINT32_MAX};
  for (size_t i = 0U; i < sizeof(edge) / sizeof(edge[0]); i++) {
    femu_fn_remote_event_id("demo-config", edge[i], left);
    char *end;
    long long id = strtoll(left, &end, 10);
    CHECK(*end == '\0' && id != 0 && id >= INT32_MIN && id <= INT32_MAX);
  }
  char project[100];
  memset(project, 'x', sizeof(project));
  project[sizeof(project) - 1U] = '\0';
  femu_fn_remote_event_id(project, 7U, left);
  /* The 95 bytes available to the seed include 14 bytes of prefix. */
  project[81] = 'a';
  femu_fn_remote_event_id(project, 7U, right);
  CHECK(strcmp(left, right) == 0);
  project[80] = 'b';
  femu_fn_remote_event_id(project, 7U, right);
  CHECK(strcmp(left, right) != 0);
  femu_fn_remote_event_id("demo-config", 4294967296ULL, left);
  CHECK(strcmp(left, "v4294967296") == 0);
  femu_fn_remote_event_id("demo-config", UINT64_MAX, left);
  CHECK(strcmp(left, "v18446744073709551615") == 0);
}

static FEMU_TEST_NOINLINE void test_public_task_release(void) {
  femu_fn_outbox_t outbox;
  femu_fn_outbox_init(&outbox);
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 1U, (femu_slice_t){0}) == 0U);
  CHECK(femu_fn_task_key_name((femu_mut_slice_t){0}).ptr == NULL);
  femu_fn_def_t def = {.schedule_tz = "Pacific/Auckland"};
  CHECK(femu_fn_inventory_schedule_zone(&def) == NULL);
  def.has_schedule_tz = true;
  CHECK(femu_fn_inventory_schedule_zone(&def) == def.schedule_tz);
  def.schedule_tz[0] = '\0';
  CHECK(femu_fn_inventory_schedule_zone(&def) == def.schedule_tz);
  const char *ids[] = {"first", "second", "third"};
  for (uint32_t i = 0U; i < 3U; i++) {
    uint64_t seq = 0U;
    CHECK(femu_fn_outbox_enqueue(&outbox, &def, "tasks", ids[i], "{}", 2U, NULL, 0U, 100U, &seq));
    CHECK(seq != 0U && outbox.active_count == i + 1U);
    femu_fn_event_record_t *record = &outbox.active[i];
    record->task_dispatch = true;
    record->task_queue_index = i == 2U ? 2U : 1U;
    const char *queue = i == 2U ? "peer" : "jobs";
    const char *prefix = i == 2U ? "queues/peer/tasks/" : "queues/jobs/tasks/";
    record->task_emulator_key = femu_fn_task_new_key(queue, prefix, femu_slice_from_cstr(ids[i]));
    CHECK(record->task_emulator_key.ptr != NULL);
  }
  CHECK(femu_slice_eq(femu_fn_task_key_name(outbox.active[0].task_emulator_key), femu_slice_from_cstr("queues/jobs/tasks/first")));
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 1U, femu_slice_from_cstr("")) == 0U);
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 2U, femu_slice_from_cstr("first")) == 0U);
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 1U, femu_slice_from_bytes((const uint8_t *)"first", sizeof("first"))) == 0U);
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 1U, femu_slice_from_cstr("first")) == 1U);
  CHECK(outbox.active[0].task_run_now && !outbox.active[1].task_run_now && !outbox.active[2].task_run_now);
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 1U, femu_slice_from_cstr("first")) == 0U);
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 1U, femu_slice_from_cstr("queues/jobs/tasks/second")) == 1U);
  CHECK(outbox.active[1].task_run_now && !outbox.active[2].task_run_now);
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 2U, (femu_slice_t){0}) == 1U);
  CHECK(outbox.active[2].task_run_now && outbox.active_count == 3U);
  CHECK(femu_fn_outbox_run_tasks_now(&outbox, 2U, (femu_slice_t){0}) == 0U);
  femu_fn_outbox_destroy(&outbox);
}
