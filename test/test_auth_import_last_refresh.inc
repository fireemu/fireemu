#include "femu_auth_internal.h"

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
      {"BelowDisplay", ",\"lastRefreshAt\":\"0000-01-01T00:00:00+00:01\"", ""},
      {"AboveDisplay", ",\"lastRefreshAt\":\"9999-12-31T23:59:00-00:01\"", ""},
      {"LowestDisplay", ",\"lastRefreshAt\":\"0000-01-01T00:01:00+00:01\"", "0000-01-01T00:00:00.000Z"},
      {"HighestDisplay", ",\"lastRefreshAt\":\"9999-12-31T23:58:59.999-00:01\"", "9999-12-31T23:59:59.999Z"},
  };
  size_t i = 0U;
  while (i < sizeof(values) / sizeof(values[0]) && strcmp(kind, values[i].kind) != 0) i++;
  CHECK(i < sizeof(values) / sizeof(values[0]));
  *input = values[i].input;
  *expected = values[i].expected;
  if (strict && strcmp(kind, "Whole") == 0) *expected = "2025-03-04T05:06:07Z";
  if (strict && strcmp(kind, "LowestDisplay") == 0) *expected = "0000-01-01T00:00:00Z";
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
  CHECK(feof(table) && rows >= 54U && fclose(table) == 0);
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
      auth_user_rec_t account;
      bool found;
      femu_slice_t stored;
      CHECK(load_user_by_uid(&svc.auth_store, femu_slice_from_cstr(uid), &arena, &found, &account, &stored));
      CHECK(found && account.has_last_refresh_at);
      char stored_refresh[48];
      CHECK(fsc_json_str(stored, "lastRefreshAt", stored_refresh, sizeof(stored_refresh)));
      CHECK(strcmp(stored_refresh, fraction ? "2025-03-04T05:06:07.125678901Z" : "2025-03-04T05:06:07.000Z") == 0);
      CHECK(account.last_refresh_at_ms == 1741064767000LL + (fraction ? 125LL : 0LL));
      CHECK(account.last_refresh_sub_ms_ns == (fraction ? 678901U : 0U));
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

static FEMU_TEST_NOINLINE void test_auth_import_last_refresh_utc_roundtrip(void) {
  static const struct {
    const char *text;
    int64_t millis;
  } boundaries[] = {
      {"0000-01-01T00:00:00+00:01", -INT64_C(62167219260000)},
      {"9999-12-31T23:59:00-00:01", INT64_C(253402300800000)},
  };
  static const char upload[] = "/v1/projects/p1/accounts:batchCreate";
  static const char update[] = "/v1/projects/p1/accounts:update";
  femu_i128_t now = femu_i128_from_sec_nanos(1770000000LL, 0U);
  for (unsigned strict = 0U; strict < 2U; strict++) {
    for (size_t i = 0U; i < sizeof(boundaries) / sizeof(boundaries[0]); i++) {
      femu_arena_t arena;
      femu_cow_btree_t store;
      femu_services_t svc;
      CHECK(femu_arena_init(&arena, 32768U));
      femu_btree_init(&store);
      CHECK(femu_services_init(&svc, &store));
      femu_profile_set(&svc.profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      femu_http_header_t owner = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
      femu_http_header_t headers[12];
      size_t count;
      femu_slice_t response;
      char body[192];
      (void)snprintf(body, sizeof(body), "{\"users\":[{\"localId\":\"boundary\",\"lastRefreshAt\":\"%s\"}]}", boundaries[i].text);
      CHECK(m6_dispatch_req(&svc, &arena, now, "POST", upload, "", &owner, 1U, femu_slice_from_cstr(body),
                            headers, &count, &response) == 200U);
      CHECK(!fsc_has(response, "\"error\""));
      for (unsigned updated = 0U; updated < 2U; updated++) {
        if (updated != 0U) {
          CHECK(m6_dispatch_req(&svc, &arena, now, "POST", update, "", &owner, 1U,
                                femu_slice_from_cstr("{\"localId\":\"boundary\",\"displayName\":\"Saved again\"}"),
                                headers, &count, &response) == 200U);
        }
        auth_user_rec_t account;
        bool found;
        CHECK(load_user_by_uid(&svc.auth_store, femu_slice_from_cstr("boundary"), &arena, &found, &account, NULL));
        CHECK(found && account.has_last_refresh_at && account.last_refresh_at_ms == boundaries[i].millis);
      }
      femu_services_destroy(&svc);
      femu_btree_destroy(&store);
      femu_arena_destroy(&arena);
    }
  }
}
