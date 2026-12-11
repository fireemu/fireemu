static void auth_last_refresh_pict_values(const char *kind, bool strict, const char **input, const char **expected) {
  static const struct {
    const char *kind;
    const char *input;
    const char *expected;
  } values[] = {
      {"Missing", "", NULL},
      {"Null", ",\"lastRefreshAt\":null", NULL},
      {"Number", ",\"lastRefreshAt\":1741064767890", NULL},
      {"Invalid", ",\"lastRefreshAt\":\"not a timestamp\"", NULL},
      {"Utc", ",\"lastRefreshAt\":\"2025-03-04T05:06:07.890Z\"", "2025-03-04T05:06:07.890Z"},
      {"Offset", ",\"lastRefreshAt\":\"2025-03-04T14:06:07.890+09:00\"", "2025-03-04T05:06:07.890Z"},
      {"Whole", ",\"lastRefreshAt\":\"2025-03-04T05:06:07Z\"", "2025-03-04T05:06:07.000Z"},
      {"Precise", ",\"lastRefreshAt\":\"2025-03-04T05:06:07.890123Z\"", "2025-03-04T05:06:07.890Z"},
      {"PreEpoch", ",\"lastRefreshAt\":\"1969-12-31T23:59:59.999999999Z\"", "1969-12-31T23:59:59.999Z"},
  };
  size_t i = 0U;
  while (i < sizeof(values) / sizeof(values[0]) && strcmp(kind, values[i].kind) != 0) i++;
  CHECK(i < sizeof(values) / sizeof(values[0]));
  *input = values[i].input;
  *expected = strict && strcmp(kind, "Whole") == 0 ? "2025-03-04T05:06:07Z" : values[i].expected;
}

static void auth_last_refresh_pict_row(const char *profile, const char *kind, const char *operation) {
  bool strict = strcmp(profile, "Strict") == 0;
  bool duplicate = strcmp(operation, "Duplicate") == 0;
  bool overwrite = strcmp(operation, "Overwrite") == 0;
  bool retained = duplicate && !strict;
  const char *input, *expected;
  auth_last_refresh_pict_values(kind, strict, &input, &expected);
  static const char prior[] = "2024-02-29T01:02:03.123Z";
  if (retained) expected = prior;

  femu_arena_t arena;
  femu_cow_btree_t store;
  femu_services_t svc;
  CHECK(femu_arena_init(&arena, 32768U));
  femu_btree_init(&store);
  CHECK(femu_services_init(&svc, &store));
  femu_profile_set(&svc.profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
  femu_i128_t first = femu_i128_from_sec_nanos(1770000000LL, 0U);
  femu_i128_t later = femu_i128_from_sec_nanos(1770000010LL, 0U);
  femu_http_header_t owner = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_http_header_t headers[12];
  size_t count;
  femu_slice_t response;
  static const char upload[] = "/v1/projects/p1/accounts:batchCreate";
  if (duplicate || overwrite) {
    char body[192];
    (void)snprintf(body, sizeof(body), "{\"users\":[{\"localId\":\"imported\",\"displayName\":\"Prior\",\"lastRefreshAt\":\"%s\"}]}", prior);
    CHECK(m6_dispatch_req(&svc, &arena, first, "POST", upload, "", &owner, 1U,
                          femu_slice_from_cstr(body), headers, &count, &response) == 200U);
    CHECK(!fsc_has(response, "\"error\""));
  }
  char body[240];
  (void)snprintf(body, sizeof(body), "{\"users\":[{\"localId\":\"imported\",\"displayName\":\"Incoming\"%s}],\"allowOverwrite\":%s}",
                 input, overwrite ? "true" : "false");
  CHECK(m6_dispatch_req(&svc, &arena, later, "POST", upload, "", &owner, 1U, femu_slice_from_cstr(body),
                        headers, &count, &response) == 200U);
  CHECK(fsc_has(response, "\"error\"") == retained);

  for (unsigned lookup = 0U; lookup < 2U; lookup++) {
    CHECK(m6_dispatch_req(&svc, &arena, later, lookup ? "POST" : "GET",
                          lookup ? "/v1/projects/p1/accounts:lookup" : "/v1/projects/p1/accounts:batchGet", "",
                          &owner, 1U, femu_slice_from_cstr(lookup ? "{\"localId\":[\"imported\"]}" : ""),
                          headers, &count, &response) == 200U);
    CHECK(fsc_has(response, "\"localId\":\"imported\""));
    CHECK(fsc_has(response, retained ? "\"displayName\":\"Prior\"" : "\"displayName\":\"Incoming\""));
    char refresh[48];
    bool has_refresh = fsc_json_str(response, "lastRefreshAt", refresh, sizeof(refresh));
    bool matches = expected == NULL ? !has_refresh : has_refresh && strcmp(expected, refresh) == 0;
    if (!matches) fprintf(stderr, "Auth import lastRefreshAt %s %s %s lookup=%u: %.*s\n",
                          profile, kind, operation, lookup, (int)response.len, response.ptr);
    CHECK(matches);
  }
  femu_services_destroy(&svc);
  femu_btree_destroy(&store);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_auth_import_last_refresh_pict(void) {
  FILE *table = fopen("verification/pict/auth-import-last-refresh.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tTimestamp\tOperation\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], kind[16], operation[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, kind, operation) == 3);
    auth_last_refresh_pict_row(profile, kind, operation);
    rows++;
  }
  CHECK(feof(table) && rows >= 36U && fclose(table) == 0);
}

static FEMU_TEST_NOINLINE void test_auth_last_refresh_display_precision(void) {
  for (unsigned strict = 0U; strict < 2U; strict++) {
    for (unsigned fraction = 0U; fraction < 2U; fraction++) {
      femu_arena_t arena;
      femu_cow_btree_t store;
      femu_services_t svc;
      CHECK(femu_arena_init(&arena, 32768U));
      femu_btree_init(&store);
      CHECK(femu_services_init(&svc, &store));
      femu_profile_set(&svc.profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      femu_i128_t now = femu_i128_from_sec_nanos(1741064767LL, fraction ? 125678901U : 0U);
      femu_http_header_t owner = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
      femu_http_header_t headers[12];
      size_t count;
      femu_slice_t response;
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", "/v1/accounts:signUp", "key=k", NULL, 0U,
                            femu_slice_from_cstr("{\"returnSecureToken\":true}"), headers, &count, &response) == 200U);
      char uid[128], body[160];
      CHECK(fsc_json_str(response, "localId", uid, sizeof(uid)));
      (void)snprintf(body, sizeof(body), "{\"localId\":[\"%s\"]}", uid);
      const char *expected = fraction ? "2025-03-04T05:06:07.125Z"
                                     : strict ? "2025-03-04T05:06:07Z" : "2025-03-04T05:06:07.000Z";
      for (unsigned lookup = 0U; lookup < 2U; lookup++) {
        CHECK(m6_dispatch_req(&svc, &arena, now, lookup ? "POST" : "GET",
                              lookup ? "/v1/projects/p1/accounts:lookup" : "/v1/projects/p1/accounts:batchGet", "",
                              &owner, 1U, femu_slice_from_cstr(lookup ? body : ""),
                              headers, &count, &response) == 200U);
        char refresh[48];
        CHECK(fsc_json_str(response, "lastRefreshAt", refresh, sizeof(refresh)));
        CHECK(strcmp(expected, refresh) == 0);
      }
      femu_services_destroy(&svc);
      femu_btree_destroy(&store);
      femu_arena_destroy(&arena);
    }
  }
}
