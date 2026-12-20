#include "femu_auth_internal.h"
#include "femu_config.h"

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
  char text[FEMU_RFC3339_MAX_BYTES];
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
  static const char valid[] =
      "{\"functions\":[{\"name\":\"edge\",\"generation\":2,\"concurrency\":1000,\"trigger\":{\"type\":\"http\"}}]}";
  static const char invalid[] =
      "{\"functions\":[{\"name\":\"first\",\"trigger\":{\"type\":\"http\"}},"
      "{\"name\":\"bad\",\"generation\":2,\"concurrency\":1001,\"trigger\":{\"type\":\"http\"}}]}";
  femu_fn_registry_t registry;
  femu_fn_registry_init(&registry);
  char error[128] = {0};
  CHECK(femu_fn_registry_load_configured_manifest_json(&registry, valid, sizeof(valid) - 1U, NULL, 0, error, sizeof(error)));
  const femu_fn_def_t *def = femu_fn_registry_find(&registry, "edge");
  CHECK(def != NULL && def->configured_concurrency == 1000U && def->event_concurrency == 1000U);
  CHECK(!femu_fn_registry_load_configured_manifest_json(&registry, invalid, sizeof(invalid) - 1U, NULL, 0, error, sizeof(error)));
  CHECK(strcmp(error, "function bad concurrency must be 1 to 1000 for generation 2") == 0);
  CHECK(registry.count == 0U && registry.defs == NULL);
  femu_fn_registry_destroy(&registry);
}

static FEMU_TEST_NOINLINE void test_public_event_states(void) {
  CHECK(strcmp(femu_fn_event_state_name(FEMU_FN_EV_PENDING), "pending") == 0);
  CHECK(strcmp(femu_fn_event_state_name(FEMU_FN_EV_LEASED), "leased") == 0);
  CHECK(strcmp(femu_fn_event_state_name(FEMU_FN_EV_RUNNING), "running") == 0);
  CHECK(strcmp(femu_fn_event_state_name(FEMU_FN_EV_RETRY_WAITING), "retry_waiting") == 0);
  CHECK(strcmp(femu_fn_event_state_name(FEMU_FN_EV_SUCCEEDED), "succeeded") == 0);
  CHECK(strcmp(femu_fn_event_state_name(FEMU_FN_EV_DEAD_LETTERED), "dead_lettered") == 0);
  CHECK(strcmp(femu_fn_event_state_name(FEMU_FN_EV_CANCELLED), "cancelled") == 0);
  CHECK(strcmp(femu_fn_event_state_name(FEMU_FN_EV_DISCARDED_STALE_EPOCH), "discarded_stale_epoch") == 0);
  CHECK(strcmp(femu_fn_event_state_name((femu_fn_event_state_t)99), "unknown") == 0);
}

static FEMU_TEST_NOINLINE void test_public_config_show(void) {
  char path[] = "build/inspect-config-XXXXXX";
  const char input[] = "{\"schemaVersion\":1,\"daemon\":{\"httpPort\":8100},\"functions\":{\"source\":\"./worker\"}}";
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
  femu_config_destroy(&config);

  /* A failed inspection must leave the previous document in the caller's arena intact. */
  CHECK(truncate(path, 0) == 0);
  CHECK(!femu_config_load_for_show(path, &config, &arena, &document, error, sizeof(error)));
  CHECK(strcmp(error, "config does not parse") == 0);
  CHECK(unlink(path) == 0);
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
  femu_re2_destroy(&prog);
  CHECK(femu_re2_compile_into(pattern, instructions, states, classes, 1U, &prog) == FEMU_RE2_OK);
  femu_re2_destroy(&prog);
  CHECK(femu_re2_compile_into(pattern, instructions, states - 1U, classes, 1U, &prog) == FEMU_RE2_ERR_STATE_LIMIT);
  CHECK(femu_re2_compile_into(pattern, instructions, states, classes, 0U, &prog) == FEMU_RE2_ERR_STATE_LIMIT);
  femu_slice_t surrogate = femu_slice_from_cstr("\xed\xa0\x80");
  CHECK(femu_re2_compile_into(surrogate, instructions, 32U, classes, 1U, &prog) == FEMU_RE2_ERR_INVALID_UTF8);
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
