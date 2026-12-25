/* Strict signed OIDC attributes belong to the individual refresh session. */
#define FEMU_TEST_SUITES_OIDC_REFRESH_ATTRIBUTES(X) \
  X(test_oidc_refresh_attributes_same_second)      \
  X(test_oidc_refresh_attributes_pict)             \
  X(test_oidc_refresh_attributes_lifecycle)        \
  X(test_oidc_refresh_attributes_budget)           \
  X(test_oidc_refresh_attributes_signed_time)      \
  X(test_oidc_refresh_attributes_depth)            \
  X(test_oidc_refresh_attributes_deleted_tenant)   \
  X(test_oidc_refresh_attributes_delete_oom)

static void ora_check_token(a8_env_t *x, const char *token, const char *attributes, int64_t began) {
  femu_json_val_t payload, expected;
  femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH + 2U, false};
  CHECK(femu_json_parse_ex(femu_slice_from_cstr(sa2_jwt(&x->e.arena, token).claims), &x->e.arena, opts, &payload, NULL) == FEMU_JSON_OK);
  const femu_json_val_t *firebase = femu_json_object_get(&payload, femu_slice_from_cstr("firebase"));
  CHECK(firebase != NULL);
  const femu_json_val_t *provider = femu_json_object_get(firebase, femu_slice_from_cstr("sign_in_provider"));
  CHECK(provider != NULL && provider->kind == FEMU_JSON_STRING &&
        femu_slice_eq(provider->u.str_val, femu_slice_from_cstr(A8_PROVIDER)));
  const femu_json_val_t *actual = femu_json_object_get(firebase, femu_slice_from_cstr("sign_in_attributes"));
  if (attributes == NULL) CHECK(actual == NULL);
  else {
    CHECK(femu_json_parse(femu_slice_from_cstr(attributes), &x->e.arena, &expected) == FEMU_JSON_OK);
    CHECK(actual != NULL && femu_json_value_eq(actual, &expected));
  }
  const femu_json_val_t *start = femu_json_object_get(&payload, femu_slice_from_cstr("auth_time"));
  CHECK(start != NULL && start->kind == FEMU_JSON_INT64 && start->u.int64_val == began);
}

static const char *ora_sign_in(a8_env_t *x, const char *extra) {
  const char *assertion = a8_token(x, a8_claims(x, extra));
  CHECK(a8_sign_in(x, a8_body(x, A8_PROVIDER, assertion, "", "")) == 200U);
  CHECK(sac_has(&x->e, "\"idToken\":"));
  return sa2_member(&x->e, "refreshToken");
}

static femu_slice_t ora_session_epoch(a8_env_t *x, const char *token) {
  femu_json_val_t claims;
  CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&x->e.arena, token).claims), &x->e.arena, &claims) == FEMU_JSON_OK);
  const femu_json_val_t *firebase = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  CHECK(firebase != NULL);
  const femu_json_val_t *epoch = femu_json_object_get(firebase, femu_slice_from_cstr("fireemu_session_epoch"));
  CHECK(epoch != NULL && epoch->kind == FEMU_JSON_STRING);
  return epoch->u.str_val;
}

static uint16_t ora_redeem(a8_env_t *x, const char *query, const char *refresh) {
  return sac_req(&x->e, "POST", "/securetoken.googleapis.com/v1/token", query, NULL, sa2_refresh_body(&x->e, refresh));
}

static void ora_expect_refresh_refusal(a8_env_t *x, const char *query, const char *refresh, const char *reason) {
  CHECK(ora_redeem(x, query, refresh) == 400U);
  CHECK(sac_body_is(&x->e, sa5_fmt(&x->e, "{\"error\":{\"code\":400,\"message\":\"%s\",\"status\":\"INVALID_ARGUMENT\"}}", reason)));
}

static const char *ora_refresh(a8_env_t *x, const char *query, const char *refresh, const char *attributes, int64_t began) {
  CHECK(ora_redeem(x, query, refresh) == 200U);
  CHECK(strcmp(sa2_member(&x->e, "refresh_token"), refresh) == 0);
  const char *id = sa2_member(&x->e, "id_token");
  CHECK(strcmp(id, sa2_member(&x->e, "access_token")) == 0);
  ora_check_token(x, id, attributes, began);
  return id;
}

static FEMU_TEST_NOINLINE void test_oidc_refresh_attributes_same_second(void) {
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  const char *first = ora_sign_in(&x, ",\"department\":\"engineering\"");
  ora_check_token(&x, sa2_member(&x.e, "idToken"), "{\"department\":\"engineering\"}", A8_NOW);
  const char *uid = sa2_member(&x.e, "localId");
  const char *second = ora_sign_in(&x, ",\"roles\":[\"reader\",null,{\"active\":true}]");
  CHECK(strcmp(uid, sa2_member(&x.e, "localId")) == 0);
  CHECK(strcmp(first, second) != 0);

  sa2_at(&x.e, A8_NOW + 11, 0U);
  (void)ora_refresh(&x, "key=fake-api-key", first, "{\"department\":\"engineering\"}", A8_NOW);
  const char *id = ora_refresh(&x, "key=fake-api-key", second, "{\"roles\":[\"reader\",null,{\"active\":true}]}", A8_NOW);
  const char *cookie_request = sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"validDuration\":\"3600\"}", id);
  CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie", cookie_request) == 200U);
  ora_check_token(&x, sa2_member(&x.e, "sessionCookie"), "{\"roles\":[\"reader\",null,{\"active\":true}]}", A8_NOW);
  sac_close(&x.e);
}

static void ora_pict_row(const char *scope, const char *claims, const char *surface) {
  bool named = strcmp(scope, "named") == 0, tenant_scope = strcmp(scope, "tenant") == 0;
  bool empty = strcmp(claims, "empty") == 0, scalar = strcmp(claims, "scalar") == 0;
  bool initial = strcmp(surface, "initial") == 0, cookie = strcmp(surface, "cookie") == 0;
  CHECK(named || tenant_scope || strcmp(scope, "project") == 0);
  CHECK(empty || scalar || strcmp(claims, "nested") == 0);
  CHECK(initial || cookie || strcmp(surface, "refresh") == 0);
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  const char *active_query = named ? "key=second-key" : "key=fake-api-key";
  const char *other_query = named ? "key=fake-api-key" : "key=second-key";
  femu_session_registry_t *registry = femu_sessions_create("p1", false);
  CHECK(registry != NULL);
  a7_register(registry, A7_P, "second-key");
  static const femu_slice_t k_ora_default_key = {(const uint8_t *)"fake-api-key", 12U};
  x.e.svc.profile.auth_sessions = registry;
  x.e.svc.profile.auth_api_keys = &k_ora_default_key;
  x.e.svc.profile.auth_api_key_count = 1U;
  if (named) {
    CHECK(sac_owner(&x.e, "POST", "/identitytoolkit.googleapis.com/v2/projects/" A7_P "/oauthIdpConfigs",
                    "oauthIdpConfigId=" A8_PROVIDER,
                    "{\"clientId\":\"" A8_CLIENT "\",\"issuer\":\"" A8_ISSUER "\",\"enabled\":true,\"responseType\":{\"idToken\":true}}") == 200U);
  }
  const char *tenant = tenant_scope ? sat_create(&x.e, "{\"displayName\":\"refresh-scope\"}") : NULL;
  if (tenant != NULL) CHECK(a8_provider(&x, tenant, A8_PROVIDER, A8_ISSUER, true) == 200U);
  const char *extra = empty ? "" : scalar ? ",\"department\":\"engineering\"" : ",\"permissions\":{\"roles\":[\"reader\",null],\"write\":false}";
  const char *expected = empty ? NULL : sa5_fmt(&x.e, "{%s}", extra + 1U);
  const char *body = a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, extra)), "",
                           tenant != NULL ? sa5_fmt(&x.e, ",\"tenantId\":\"%s\"", tenant) : "");
  CHECK(sac_req(&x.e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp", active_query, NULL, body) == 200U);
  const char *token = sa2_member(&x.e, "idToken"), *refresh = sa2_member(&x.e, "refreshToken");
  if (!initial) {
    ora_expect_refresh_refusal(&x, other_query, refresh, "INVALID_REFRESH_TOKEN");
    femu_slice_t old_epoch = femu_slice_from_bytes(NULL, 0U);
    if (named) {
      old_epoch = ora_session_epoch(&x, token);
      femu_slice_t session = femu_slice_from_cstr(A7_P), checkpoint = femu_slice_from_cstr("oidc-refresh-pict");
      CHECK(femu_session_scope_capture(&x.e.svc, registry, session, checkpoint, "clock", NULL, NULL) == 200U);
      CHECK(sac_req(&x.e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp", active_query, NULL, body) == 200U);
      const char *newer = sa2_member(&x.e, "refreshToken");
      CHECK(femu_session_scope_restore(&x.e.svc, registry, session, checkpoint, NULL) == 200U);
      ora_expect_refresh_refusal(&x, active_query, newer, "INVALID_REFRESH_TOKEN");
    }
    token = ora_refresh(&x, active_query, refresh, expected, A8_NOW);
    if (named) CHECK(femu_slice_eq(old_epoch, ora_session_epoch(&x, token)));
  }
  if (cookie) {
    const char *path = tenant != NULL
        ? sa5_fmt(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/tenants/%s:createSessionCookie", tenant)
        : named ? "/identitytoolkit.googleapis.com/v1/projects/" A7_P ":createSessionCookie"
                : "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie";
    body = sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"validDuration\":\"3600\"}", token);
    CHECK(sac_owner_post(&x.e, path, body) == 200U);
    token = sa2_member(&x.e, "sessionCookie");
  }
  ora_check_token(&x, token, expected, A8_NOW);
  x.e.svc.profile.auth_sessions = NULL;
  femu_sessions_destroy(registry);
  sac_close(&x.e);
}

static FEMU_TEST_NOINLINE void test_oidc_refresh_attributes_pict(void) {
  FILE *table = fopen("verification/pict/auth-oidc-refresh-attributes.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Scope\tClaims\tSurface\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char scope[16], claims[16], surface[16];
    CHECK(sscanf(line, "%15s %15s %15s", scope, claims, surface) == 3);
    ora_pict_row(scope, claims, surface);
    rows++;
  }
  CHECK(feof(table) && rows >= 4U);
  CHECK(fclose(table) == 0);
}

static FEMU_TEST_NOINLINE void test_oidc_refresh_attributes_lifecycle(void) {
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  static const char *const update = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update";
  static const char *const query = "key=fake-api-key";
  const char *old_claims = "{\"session\":\"captured\"}";
  femu_slice_t checkpoint = femu_slice_from_cstr("oidc-refresh");
  const char *first = ora_sign_in(&x, ",\"session\":\"captured\"");
  const char *uid = sa2_member(&x.e, "localId");
  CHECK(femu_services_checkpoint(&x.e.svc, checkpoint) == FEMU_STORE_OK);
  const char *second = ora_sign_in(&x, ",\"session\":\"newer\"");
  sa2_at(&x.e, A8_NOW + 10, 0U);
  CHECK(sac_owner_post(&x.e, update, sa5_fmt(&x.e, "{\"localId\":\"%s\",\"validSince\":\"%lld\",\"disableUser\":true}", uid, A8_NOW + 1LL)) == 200U);
  ora_expect_refresh_refusal(&x, query, first, "USER_DISABLED");
  CHECK(sac_owner_post(&x.e, update, sa5_fmt(&x.e, "{\"localId\":\"%s\",\"disableUser\":false}", uid)) == 200U);
  ora_expect_refresh_refusal(&x, query, first, "TOKEN_EXPIRED");
  CHECK(sac_owner_post(&x.e, update, sa5_fmt(&x.e, "{\"localId\":\"%s\",\"validSince\":\"%lld\"}", uid, A8_NOW)) == 200U);
  (void)ora_refresh(&x, query, first, old_claims, A8_NOW);
  CHECK(sac_owner_post(&x.e, update, sa5_fmt(&x.e, "{\"localId\":\"%s\",\"password\":\"new-password\"}", uid)) == 200U);
  ora_expect_refresh_refusal(&x, query, first, "TOKEN_EXPIRED");
  CHECK(sac_owner_post(&x.e, update, sa5_fmt(&x.e, "{\"localId\":\"%s\",\"validSince\":\"%lld\"}", uid, A8_NOW)) == 200U);
  (void)ora_refresh(&x, query, first, old_claims, A8_NOW);
  CHECK(femu_services_restore(&x.e.svc, checkpoint, NULL) == FEMU_STORE_OK);
  (void)ora_refresh(&x, query, first, old_claims, A8_NOW);
  ora_expect_refresh_refusal(&x, query, second, "INVALID_REFRESH_TOKEN");

  const char *target = sa5_fmt(&x.e, "{\"localId\":\"%s\"}", uid);
  CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", target) == 200U);
  ora_expect_refresh_refusal(&x, query, first, "USER_NOT_FOUND");
  CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts", target) == 200U);
  ora_expect_refresh_refusal(&x, query, first, "TOKEN_EXPIRED");
  CHECK(femu_services_reset_all(&x.e.svc));
  ora_expect_refresh_refusal(&x, query, first, "INVALID_REFRESH_TOKEN");
  sac_close(&x.e);
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
void femu_auth_test_oidc_refresh_limits(uint64_t rows, uint64_t bytes, unsigned fail_in);

static uint16_t ora_sign_in_subject(a8_env_t *x, const char *subject, const char *member) {
  const char *claims = sa5_fmt(&x->e, "{\"sub\":\"%s\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\","
                                      "\"iat\":%lld,\"exp\":%lld,\"fixture\":%s}",
                              subject, A8_NOW, A8_NOW + 60LL, member);
  return a8_sign_in(x, a8_body(x, A8_PROVIDER, a8_token(x, claims), "", ""));
}

static uint64_t ora_charge(a8_env_t *x, uint64_t expected_rows) {
  femu_slice_t counter;
  CHECK(femu_btree_get(&x->e.svc.auth_store, femu_slice_from_cstr("or#budget"), &counter) && counter.len == 16U);
  CHECK(femu_tx_unpack_u64_be(counter.ptr) == expected_rows);
  return femu_tx_unpack_u64_be(counter.ptr + 8U);
}
#endif

static FEMU_TEST_NOINLINE void test_oidc_refresh_attributes_budget(void) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  femu_auth_test_oidc_refresh_limits(2ULL, 33554432ULL, 0U);
  char long_value[703];
  memset(long_value, 'a', sizeof(long_value));
  long_value[0] = long_value[sizeof(long_value) - 2U] = '"';
  long_value[sizeof(long_value) - 1U] = '\0';
  CHECK(ora_sign_in_subject(&x, "first", long_value) == 200U);
  const char *deleted_uid = sa2_member(&x.e, "localId");
  const char *deleted_refresh = sa2_member(&x.e, "refreshToken");
  uint64_t first_charge = ora_charge(&x, 1ULL);
  CHECK(ora_sign_in_subject(&x, "second", "\"x\"") == 200U);
  const char *still_live = sa2_member(&x.e, "refreshToken");
  uint64_t before_delete = ora_charge(&x, 2ULL), small_charge = before_delete - first_charge;
  CHECK(small_charge > 0ULL);
  CHECK(ora_sign_in_subject(&x, "third", "\"x\"") == 429U);
  CHECK(ora_charge(&x, 2ULL) == before_delete);
  const char *delete_body = sa5_fmt(&x.e, "{\"localId\":\"%s\"}", deleted_uid);
  CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", delete_body) == 200U);
  uint64_t after_delete = ora_charge(&x, 2ULL);
  CHECK(after_delete == small_charge + 229ULL && after_delete < before_delete);
  ora_expect_refresh_refusal(&x, "key=fake-api-key", deleted_refresh, "USER_NOT_FOUND");
  CHECK(ora_sign_in_subject(&x, "third", "\"x\"") == 429U);

  uint64_t exact = after_delete + small_charge;
  femu_auth_test_oidc_refresh_limits(3ULL, exact - 1ULL, 0U);
  CHECK(ora_sign_in_subject(&x, "third", "\"x\"") == 429U);
  CHECK(ora_charge(&x, 2ULL) == after_delete);
  uint64_t before_version = x.e.svc.auth_store.commit_version;
  size_t before_count = x.e.svc.auth_store.entry_count;
  femu_auth_test_oidc_refresh_limits(3ULL, exact, 2U);
  CHECK(ora_sign_in_subject(&x, "third", "\"x\"") == 500U);
  CHECK(!sac_has(&x.e, "\"refreshToken\"") && !sac_has(&x.e, "\"idToken\""));
  CHECK(x.e.svc.auth_store.commit_version == before_version && x.e.svc.auth_store.entry_count == before_count);
  CHECK(ora_charge(&x, 2ULL) == after_delete && a8_users(&x) == 1L);
  (void)ora_refresh(&x, "key=fake-api-key", still_live, "{\"fixture\":\"x\"}", A8_NOW);
  CHECK(ora_sign_in_subject(&x, "third", "\"x\"") == 200U);
  CHECK(ora_charge(&x, 3ULL) == exact);
  femu_auth_test_oidc_refresh_limits(16384ULL, 33554432ULL, 0U);
  sac_close(&x.e);
#endif
}

static FEMU_TEST_NOINLINE void test_oidc_refresh_attributes_signed_time(void) {
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  sa2_at(&x.e, -2, 500000000U);
  const char *assertion = a8_token(&x, "{\"sub\":\"earlier-sign-in\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\","
                                       "\"iat\":-2,\"exp\":60,\"department\":\"engineering\"}");
  CHECK(a8_sign_in(&x, a8_body(&x, A8_PROVIDER, assertion, "", "")) == 200U);
  const char *refresh = sa2_member(&x.e, "refreshToken");
  const char *attributes = "{\"department\":\"engineering\"}";
  ora_check_token(&x, sa2_member(&x.e, "idToken"), attributes, -2);
  sa2_at(&x.e, 1, 0U);
  (void)ora_refresh(&x, "key=fake-api-key", refresh, attributes, -2);
  const char *uid = sa2_member(&x.e, "user_id");
  const char *update = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update";
  CHECK(sac_owner_post(&x.e, update, sa5_fmt(&x.e, "{\"localId\":\"%s\",\"validSince\":\"-1\"}", uid)) == 400U);
  CHECK(sac_owner_post(&x.e, update, sa5_fmt(&x.e, "{\"localId\":\"%s\",\"validSince\":\"0\"}", uid)) == 200U);
  ora_expect_refresh_refusal(&x, "key=fake-api-key", refresh, "TOKEN_EXPIRED");
  sac_close(&x.e);
}

/* The input depth and the shared ID-token verification depth are distinct boundaries. */
static FEMU_TEST_NOINLINE void test_oidc_refresh_attributes_depth(void) {
  for (size_t depth = 61U; depth <= 64U; depth++) {
    a8_env_t x;
    a8_open(&x, SAC_EXACT);
    char nested[130];
    memset(nested, '[', depth);
    nested[depth] = '1';
    memset(nested + depth + 1U, ']', depth);
    nested[2U * depth + 1U] = '\0';
    const char *extra = sa5_fmt(&x.e, ",\"nested\":%s", nested);
    const char *assertion = a8_token(&x, a8_claims(&x, extra));
    uint16_t status = a8_sign_in(&x, a8_body(&x, A8_PROVIDER, assertion, "", ""));
    CHECK(status == (depth == 64U ? 400U : 200U));
    if (status == 200U) {
      const char *refresh = sa2_member(&x.e, "refreshToken");
      const char *id = ora_refresh(&x, "key=fake-api-key", refresh, sa5_fmt(&x.e, "{\"nested\":%s}", nested), A8_NOW);
      const char *body = sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"validDuration\":\"3600\"}", id);
      CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie", body) ==
            (depth == 61U ? 200U : 400U));
    }
    sac_close(&x.e);
  }
}

static FEMU_TEST_NOINLINE void test_oidc_refresh_attributes_deleted_tenant(void) {
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  femu_session_registry_t *registry = femu_sessions_create("p1", false);
  CHECK(registry != NULL);
  a7_register(registry, A7_P, "second-key");
  static const femu_slice_t k_ora_default_key = {(const uint8_t *)"fake-api-key", 12U};
  x.e.svc.profile.auth_sessions = registry;
  x.e.svc.profile.auth_api_keys = &k_ora_default_key;
  x.e.svc.profile.auth_api_key_count = 1U;
  const char *tenant_doc = "{\"displayName\":\"refresh-tenant\"}";
  const char *tenant = sat_create(&x.e, tenant_doc);
  CHECK(sac_owner(&x.e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/" A7_P "/config",
                  "updateMask=multiTenant.allowTenants", "{\"multiTenant\":{\"allowTenants\":true}}") == 200U);
  CHECK(sac_owner(&x.e, "POST", "/identitytoolkit.googleapis.com/v2/projects/" A7_P "/tenants", "", tenant_doc) == 200U);
  const char *named_tenant = strrchr(sa2_member(&x.e, "name"), '/');
  CHECK(named_tenant != NULL && strcmp(named_tenant + 1U, tenant) == 0);
  CHECK(a8_provider(&x, tenant, A8_PROVIDER, A8_ISSUER, true) == 200U);
  const char *named_provider = sa5_fmt(&x.e, "/identitytoolkit.googleapis.com/v2/projects/" A7_P "/tenants/%s/oauthIdpConfigs", tenant);
  CHECK(sac_owner(&x.e, "POST", named_provider, "oauthIdpConfigId=" A8_PROVIDER,
                  "{\"clientId\":\"" A8_CLIENT "\",\"issuer\":\"" A8_ISSUER "\",\"enabled\":true,\"responseType\":{\"idToken\":true}}") == 200U);
  const char *body = a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"session\":\"tenant\"")), "",
                           sa5_fmt(&x.e, ",\"tenantId\":\"%s\"", tenant));
  static const char sign_in[] = "/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp";
  const char *default_query = "key=fake-api-key", *named_query = "key=second-key";
  CHECK(sac_req(&x.e, "POST", sign_in, default_query, NULL, body) == 200U);
  const char *deleted = sa2_member(&x.e, "refreshToken");
  CHECK(sac_req(&x.e, "POST", sign_in, named_query, NULL, body) == 200U);
  const char *live = sa2_member(&x.e, "refreshToken");
  CHECK(sac_owner(&x.e, "DELETE", sat_path(&x.e, "/identitytoolkit.googleapis.com/v2/projects/p1", tenant, ""), "", "") == 200U);
  ora_expect_refresh_refusal(&x, default_query, deleted, "TENANT_DELETED");
  ora_expect_refresh_refusal(&x, default_query, live, "INVALID_REFRESH_TOKEN");
  (void)ora_refresh(&x, named_query, live, "{\"session\":\"tenant\"}", A8_NOW);
  x.e.svc.profile.auth_sessions = NULL;
  femu_sessions_destroy(registry);
  sac_close(&x.e);
}

static FEMU_TEST_NOINLINE void test_oidc_refresh_attributes_delete_oom(void) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  const char *first = ora_sign_in(&x, ",\"fixture\":\"first\"");
  const char *uid = sa2_member(&x.e, "localId");
  const char *second = ora_sign_in(&x, ",\"fixture\":\"second\"");
  CHECK(strcmp(sa2_member(&x.e, "localId"), uid) == 0);
  const char *body = sa5_fmt(&x.e, "{\"localId\":\"%s\"}", uid);
  const char *route = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete";
  const char *query = "key=fake-api-key";
  uint64_t charged = ora_charge(&x, 2ULL);
  /* The first write succeeded on the fork. Fail the second marker, then fail the accounting row. */
  for (unsigned fail_in = 2U; fail_in <= 3U; fail_in++) {
    const femu_btree_node_t *root = x.e.svc.auth_store.root;
    uint64_t version = x.e.svc.auth_store.commit_version;
    size_t entries = x.e.svc.auth_store.entry_count;
    femu_auth_test_oidc_refresh_limits(16384ULL, 33554432ULL, fail_in);
    uint16_t status = sac_owner_post(&x.e, route, body);
    femu_auth_test_oidc_refresh_limits(16384ULL, 33554432ULL, 0U);
    CHECK(status == 500U);
    CHECK(x.e.svc.auth_store.root == root);
    CHECK(x.e.svc.auth_store.commit_version == version && x.e.svc.auth_store.entry_count == entries);
    CHECK(ora_charge(&x, 2ULL) == charged && a8_users(&x) == 1L);
    (void)ora_refresh(&x, query, first, "{\"fixture\":\"first\"}", A8_NOW);
    (void)ora_refresh(&x, query, second, "{\"fixture\":\"second\"}", A8_NOW);
  }
  CHECK(sac_owner_post(&x.e, route, body) == 200U);
  CHECK(ora_charge(&x, 2ULL) == 2ULL * 229ULL && a8_users(&x) == 0L);
  ora_expect_refresh_refusal(&x, query, first, "USER_NOT_FOUND");
  ora_expect_refresh_refusal(&x, query, second, "USER_NOT_FOUND");
  sac_close(&x.e);
#endif
}
