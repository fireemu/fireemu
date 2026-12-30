/* Strict inbound SAML management, with the recorded production response and Rust provider configuration as oracles. */

#define FEMU_TEST_SUITES_STRICT_SAML_CONFIG(X) \
  X(test_strict_saml_config_pict)              \
  X(test_strict_saml_config_lifecycle)         \
  X(test_strict_saml_config_certificate_limits) \
  X(test_strict_saml_config_named_reset)       \
  X(test_strict_saml_config_project_dispatch)  \
  X(test_strict_saml_config_state_transitions)  \
  X(test_strict_saml_config_tenant_selector)  \
  X(test_strict_saml_config_tenant_snapshot)  \
  X(test_strict_saml_config_management_query)  \
  X(test_strict_saml_config_signed_selector)  \
  X(test_strict_saml_config_admin_caller) \
  X(test_strict_saml_config_parent_switch) \
  X(test_strict_provider_config_order)

#define SAMLC_PATH "/identitytoolkit.googleapis.com/v2/projects/p1/inboundSamlConfigs"
#define SAMLC_IDP "\"idpEntityId\":\"tenant-independent-id\",\"ssoUrl\":\"https://idp.example.test/sso\""
#define SAMLC_SP "\"spEntityId\":\"sp-id\",\"callbackUri\":\"https://app.example.test/return\""
static const char kSamlcValid[] =
    "{\"idpConfig\":{" SAMLC_IDP ",\"idpCertificates\":[{\"x509Certificate\":\"opaque-certificate-text\"}]},"
    "\"spConfig\":{" SAMLC_SP "},\"enabled\":true}";
static const char kSamlcEmptyCertificate[] =
    "{\"idpConfig\":{" SAMLC_IDP ",\"idpCertificates\":[{\"x509Certificate\":\"\"}]},\"spConfig\":{" SAMLC_SP "}}";
static const char kSamlcInvalidUrl[] =
    "{\"idpConfig\":{" SAMLC_IDP ",\"idpCertificates\":[{\"x509Certificate\":\"certificate\"}]},"
    "\"spConfig\":{\"spEntityId\":\"sp-id\",\"callbackUri\":\"/relative\"}}";

static uint16_t samlc_create(sac_env_t *e, const char *collection, const char *id, const char *body) {
  return sac_owner(e, "POST", collection, sa5_fmt(e, "inboundSamlConfigId=%s", id), body);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_pict(void) {
  FILE *table = fopen("verification/pict/auth-saml-config.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Scope\tOperation\tInput\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char scope[24], operation[24], input[24];
    CHECK(sscanf(line, "%23s %23s %23s", scope, operation, input) == 3);
    bool tenant = strcmp(scope, "tenant") == 0;
    bool patch = strcmp(operation, "patch") == 0;
    bool valid = strcmp(input, "valid") == 0;
    bool type = strcmp(input, "wrong_type") == 0;
    bool empty = strcmp(input, "empty_certificate") == 0;
    bool bad_url = strcmp(input, "invalid_url") == 0;
    bool bad_mask = strcmp(input, "invalid_mask") == 0;
    CHECK(tenant || strcmp(scope, "project") == 0);
    CHECK(patch || strcmp(operation, "create") == 0);
    CHECK(valid || type || empty || bad_url || bad_mask);

    sac_env_t e;
    sat_open(&e, SAC_EXACT);
    const char *tenant_id = tenant ? sat_create(&e, "{\"displayName\":\"SAML-scope\"}") : NULL;
    const char *collection = tenant
        ? sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", tenant_id, "inboundSamlConfigs")
        : SAMLC_PATH;
    const char *resource = sa5_fmt(&e, "%s/saml.pict", collection);
    uint16_t status;
    const char *prior = NULL;
    if (patch) {
      CHECK(samlc_create(&e, collection, "saml.pict", kSamlcValid) == 200U);
      prior = sa2_cstr(&e.arena, e.c.body);
      const char *mask = type ? "enabled" : empty ? "idpConfig.idpCertificates" : bad_url ? "spConfig.callbackUri"
                            : bad_mask ? "idpConfig.signRequest,idpConfig.signRequest" : "idpConfig.signRequest";
      const char *body = type ? "{\"enabled\":\"true\"}" : empty ? "{\"idpConfig\":{\"idpCertificates\":[]}}"
                           : bad_url ? "{\"spConfig\":{\"callbackUri\":\"/relative\"}}"
                           : "{\"idpConfig\":{\"signRequest\":true},\"enabled\":false}";
      status = sac_owner(&e, "PATCH", resource, sa5_fmt(&e, "updateMask=%s", mask), body);
    } else {
      const char *body = type ? "{\"idpConfig\":[],\"spConfig\":{}}" : empty ? kSamlcEmptyCertificate
                           : bad_url ? kSamlcInvalidUrl : kSamlcValid;
      status = samlc_create(&e, collection, "saml.pict", body);
    }
    if (valid) {
      CHECK(status == 200U);
      CHECK(sac_has(&e, "\"enabled\":true"));
      CHECK(sac_has(&e, "\"x509Certificate\":\"opaque-certificate-text\""));
      CHECK(sac_has(&e, "\"signRequest\":true") == patch);
      const char *name = tenant ? sa5_fmt(&e, "projects/123456789012/tenants/%s/inboundSamlConfigs/saml.pict", tenant_id)
                                : "projects/123456789012/inboundSamlConfigs/saml.pict";
      CHECK(strcmp(sa2_member(&e, "name"), name) == 0);
      const char *answer = sa2_cstr(&e.arena, e.c.body);
      CHECK(sac_owner(&e, "GET", resource, "", "") == 200U && sac_body_is(&e, answer));
    } else {
      CHECK(status == 400U && sac_has(&e, "\"status\":\"INVALID_ARGUMENT\""));
      if (patch) {
        CHECK(sac_owner(&e, "GET", resource, "", "") == 200U && sac_body_is(&e, prior));
      } else {
        CHECK(sac_owner(&e, "GET", resource, "", "") == 404U);
      }
    }
    sac_close(&e);
    rows++;
  }
  CHECK(feof(table));
  CHECK(fclose(table) == 0);
  CHECK(rows >= 4U);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_lifecycle(void) {
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  const char *tenant = sat_create(&e, "{\"displayName\":\"Tenant\"}");
  const char *tenant_coll = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", tenant, "inboundSamlConfigs");
  const char *project_item = SAMLC_PATH "/saml.z-first";
  const char *tenant_item = sa5_fmt(&e, "%s/saml.z-first", tenant_coll);
  CHECK(sac_req(&e, "POST", SAMLC_PATH, "inboundSamlConfigId=saml.z-first", NULL, kSamlcValid) != 200U);
  CHECK(sac_owner(&e, "GET", SAMLC_PATH, "", "") == 200U && sac_body_is(&e, "{}"));
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.z-first", kSamlcValid) == 200U);
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.z-first", kSamlcValid) == 409U);
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.z-first", kSamlcInvalidUrl) == 400U);
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.a-second", kSamlcValid) == 200U);
  CHECK(sac_owner(&e, "GET", SAMLC_PATH, "pageSize=1", "") == 200U);
  /* The order of the IDs, not of the creations. */
  CHECK(strcmp(sa2_member(&e, "nextPageToken"), "saml.a-second") == 0);
  CHECK(sac_has(&e, "/saml.a-second") && !sac_has(&e, "/saml.z-first"));
  CHECK(sac_owner(&e, "GET", SAMLC_PATH, "pageSize=1&pageToken=saml.a-second", "") == 200U);
  CHECK(sac_has(&e, "/saml.z-first") && !sac_has(&e, "\"nextPageToken\""));
  CHECK(sac_owner(&e, "GET", SAMLC_PATH, "pageToken=saml.absent", "") == 400U);
  CHECK(sac_body_is(&e, "{\"error\":\"INVALID_ARGUMENT\"}"));

  CHECK(sac_owner(&e, "GET", tenant_item, "", "") == 404U);
  CHECK(samlc_create(&e, tenant_coll, "saml.z-first", kSamlcValid) == 200U);
  CHECK(sac_owner(&e, "PATCH", tenant_item, "updateMask=idpConfig.signRequest,enabled", "{\"idpConfig\":{\"signRequest\":true}}") == 200U);
  CHECK(sac_has(&e, "\"signRequest\":true") && !sac_has(&e, "\"enabled\"") && !sac_has(&e, "\"spCertificates\""));
  CHECK(sac_owner(&e, "GET", project_item, "", "") == 200U);
  CHECK(!sac_has(&e, "\"signRequest\"") && sac_has(&e, "\"enabled\":true"));
  CHECK(sac_owner(&e, "PATCH", tenant_item, "updateMask=idpConfig.signRequest", "{}") == 200U);
  CHECK(!sac_has(&e, "\"signRequest\""));
  CHECK(sac_owner(&e, "PATCH", project_item, "updateMask=enabled,", "{\"enabled\":false}") == 400U);
  CHECK(sac_owner(&e, "PATCH", project_item, "updateMask=enabled&unknown=%GG", "{\"enabled\":false}") == 400U);
  CHECK(sac_owner(&e, "PATCH", project_item, "", "{\"enabled\":false}") == 200U && sac_has(&e, "\"enabled\":true"));
  CHECK(sac_owner(&e, "DELETE", project_item, "", "") == 200U && sac_body_is(&e, "{}"));
  CHECK(sac_owner(&e, "GET", project_item, "", "") == 404U && sac_has(&e, "CONFIGURATION_NOT_FOUND"));
  CHECK(sac_owner(&e, "GET", tenant_item, "", "") == 200U);
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.z-first", kSamlcValid) == 200U);
  CHECK(sac_owner(&e, "GET", SAMLC_PATH, "pageSize=1", "") == 200U && sac_has(&e, "/saml.a-second"));
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_certificate_limits(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *doc = "{\"idpConfig\":{" SAMLC_IDP ",\"idpCertificates\":[{\"x509Certificate\":\"PEM\\r\\nline\\n\"}]},"
                    "\"spConfig\":{" SAMLC_SP "}}";
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.lines", doc) == 200U);
  CHECK(sac_has(&e, "PEM\\r\\nline\\n"));
  const char *control = "{\"idpConfig\":{" SAMLC_IDP ",\"idpCertificates\":[{\"x509Certificate\":\"a\\u0000b\"}]},"
                        "\"spConfig\":{" SAMLC_SP "}}";
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.control", control) == 400U);
  char cert[16386];
  memset(cert, 'c', sizeof(cert) - 1U);
  cert[sizeof(cert) - 1U] = '\0';
  const char *format = "{\"idpConfig\":{" SAMLC_IDP ",\"idpCertificates\":[{\"x509Certificate\":\"%s\"}]},"
                       "\"spConfig\":{" SAMLC_SP "}}";
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.over", sa5_fmt(&e, format, cert)) == 400U);
  cert[sizeof(cert) - 2U] = '\0';
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.at", sa5_fmt(&e, format, cert)) == 200U);
  static const char *const many[] = {
      "{\"x509Certificate\":\"a\"}", "{\"x509Certificate\":\"b\"}", "{\"x509Certificate\":\"c\"}",
      "{\"x509Certificate\":\"d\"}", "{\"x509Certificate\":\"e\"}", "{\"x509Certificate\":\"f\"}",
      "{\"x509Certificate\":\"g\"}", "{\"x509Certificate\":\"h\"}", "{\"x509Certificate\":\"i\"}",
  };
  const char *items = many[0];
  for (size_t i = 1U; i < 8U; i++) items = sa5_fmt(&e, "%s,%s", items, many[i]);
  const char *array_format = "{\"idpConfig\":{" SAMLC_IDP ",\"idpCertificates\":[%s]},\"spConfig\":{" SAMLC_SP "}}";
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.eight", sa5_fmt(&e, array_format, items)) == 200U);
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.nine", sa5_fmt(&e, array_format, sa5_fmt(&e, "%s,%s", items, many[8]))) == 400U);
  const char *item = SAMLC_PATH "/saml.at";
  const char *sp_mask = "updateMask=spConfig.callbackUri";
  CHECK(sac_owner(&e, "PATCH", item, sp_mask, "{\"spConfig\":{\"callbackUri\":\"https://例.example.test/return\"}}") == 200U);
  CHECK(sac_owner(&e, "PATCH", item, sp_mask, "{\"spConfig\":{\"callbackUri\":\"https://app.example.test/\\u00a0return\"}}") == 400U);
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_named_reset(void) {
  /* Transferring a provider family includes its sequence but excludes its upper bound and adjacent account keys. */
  static const char *const keys[] = {
      "oidc/oidc.one", "oidcseq", "didp/google.com", "didpseq", "saml/saml.one", "samlseq",
      "tn/red/oidc/oidc.one", "tn/red/oidcseq", "tn/red/didp/google.com", "tn/red/didpseq", "tn/red/saml/saml.one", "tn/red/samlseq",
      "oidc0", "didp0", "saml0", "tn/red/oidc0", "tn/red/didp0", "tn/red/saml0", "tn/red/uid/alice", "tn/blue/oidc/oidc.one"};
  femu_cow_btree_t source, staged;
  femu_btree_init(&source);
  const size_t count = sizeof(keys) / sizeof(keys[0]);
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t key = femu_slice_from_cstr(keys[i]);
    CHECK(femu_btree_upsert(&source, key, key, NULL) == FEMU_STORE_OK);
  }
  femu_btree_fork_view(&source, &staged);
  femu_slice_t prefix = femu_slice_from_cstr("tn/red/");
  CHECK(auth_oidc_and_didp_config_drop(&staged));
  CHECK(auth_saml_config_drop(&staged));
  CHECK(auth_provider_transfer_prefixed(&source, &staged, prefix, true));
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t key = femu_slice_from_cstr(keys[i]), value;
    CHECK(femu_btree_get(&source, key, &value) && femu_slice_eq(key, value));
    CHECK(femu_btree_get(&staged, key, &value) == (i >= 12U));
  }
  CHECK(auth_oidc_and_didp_config_copy(&source, &staged));
  CHECK(auth_saml_config_copy(&source, &staged));
  CHECK(auth_provider_transfer_prefixed(&source, &staged, prefix, false));
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t key = femu_slice_from_cstr(keys[i]), value;
    CHECK(femu_btree_get(&staged, key, &value) && femu_slice_eq(key, value));
  }
  femu_btree_destroy(&staged);
  femu_btree_destroy(&source);

  a7_env_t a;
  a7_open(&a, true, false, false);
  const char *named = "/identitytoolkit.googleapis.com/v2/projects/" A7_P "/inboundSamlConfigs";
  CHECK(samlc_create(&a.x.e, named, "saml.only", kSamlcValid) == 200U);
  CHECK(sac_owner(&a.x.e, "GET", SAMLC_PATH, "", "") == 200U && sac_body_is(&a.x.e, "{}"));
  CHECK(femu_session_scope_reset(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P)) == 200U);
  const char *item = sa5_fmt(&a.x.e, "%s/saml.only", named);
  CHECK(sac_owner(&a.x.e, "GET", item, "", "") == 200U);
  CHECK(sac_has(&a.x.e, "opaque-certificate-text"));
  a7_close(&a);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_project_dispatch(void) {
  a7_env_t a;
  a7_open(&a, true, false, false);
  sac_env_t *e = &a.x.e;
  const char *named = "/identitytoolkit.googleapis.com/v2/projects/" A7_P "/inboundSamlConfigs";
  const char *named_item = "/identitytoolkit.googleapis.com/v2/projects/" A7_P "/inboundSamlConfigs/saml.shared";
  const char *unregistered = "/identitytoolkit.googleapis.com/v2/projects/unregistered/inboundSamlConfigs";
  const char *unregistered_item = "/identitytoolkit.googleapis.com/v2/projects/unregistered/inboundSamlConfigs/saml.shared";
  CHECK(samlc_create(e, SAMLC_PATH, "saml.shared", kSamlcValid) == 200U);
  CHECK(sac_owner(e, "GET", named_item, "", "") == 404U);
  CHECK(samlc_create(e, named, "saml.shared", kSamlcValid) == 200U);
  CHECK(sac_owner(e, "PATCH", named_item, "updateMask=enabled", "{\"enabled\":false}") == 200U);
  CHECK(sac_owner(e, "GET", named_item, "", "") == 200U && !sac_has(e, "\"enabled\""));
  const char *invalid = "INVALID_PROJECT_ID : this runtime serves project p1";
  CHECK(sac_owner(e, "GET", unregistered_item, "", "") == 400U && sac_has(e, invalid));
  CHECK(sac_owner(e, "GET", unregistered, "", "") == 400U && sac_has(e, invalid));
  CHECK(samlc_create(e, unregistered, "saml.unregistered", kSamlcValid) == 400U && sac_has(e, invalid));
  CHECK(sac_owner(e, "GET", SAMLC_PATH "/saml.shared", "", "") == 200U && sac_has(e, "\"enabled\":true"));
  CHECK(sac_owner(e, "GET", SAMLC_PATH "/saml.unregistered", "", "") == 404U);
  a7_close(&a);
}

static void samlc_transition_row(const char *operation, const char *change, bool saved_account) {
  a7_env_t a;
  a7_open(&a, true, false, false);
  sac_env_t *e = &a.x.e;
  bool named = strcmp(operation, "named_restore") == 0;
  bool daemon_restore = strcmp(operation, "daemon_restore") == 0;
  bool restore = named || daemon_restore;
  bool wipe = strcmp(operation, "wipe") == 0;
  CHECK(restore || wipe || strcmp(operation, "daemon_reset") == 0);
  const char *project = named ? A7_P : "p1";
  const char *base = sa5_fmt(e, "/identitytoolkit.googleapis.com/v2/projects/%s", project);
  const char *collection = sa5_fmt(e, "%s/inboundSamlConfigs", base);
  const char *item = sa5_fmt(e, "%s/saml.original", collection);
  const char *replacement = sa5_fmt(e, "%s/saml.replacement", collection);
  femu_slice_t scope = femu_slice_from_cstr(project), snapshot = femu_slice_from_cstr("saml-capture");
  if (saved_account) CHECK(a7_create_u1(&a, project, NULL) == 200U);
  uint64_t capture_bytes = 0U;
  if (named) {
    CHECK(femu_session_scope_capture(&e->svc, a.reg, scope, femu_slice_from_cstr("without-saml"), "c", NULL, NULL) == 200U);
    capture_bytes = femu_session_snapshots_bytes(femu_session_scope_snapshots(a.reg, scope));
  }
  CHECK(samlc_create(e, collection, "saml.original", kSamlcValid) == 200U);
  if (named) {
    CHECK(femu_session_scope_capture(&e->svc, a.reg, scope, snapshot, "c", NULL, NULL) == 200U);
    CHECK(femu_session_snapshots_bytes(femu_session_scope_snapshots(a.reg, scope)) == 2U * capture_bytes);
  } else if (daemon_restore) {
    CHECK(femu_services_checkpoint(&e->svc, snapshot) == FEMU_STORE_OK);
  }
  CHECK(sac_owner_post(e, a7_accounts(&a, project, NULL, "accounts"), "{\"localId\":\"u2\",\"email\":\"u2@example.com\"}") == 200U);
  bool updated = strcmp(change, "updated") == 0;
  bool replaced = strcmp(change, "replaced") == 0;
  CHECK(updated || replaced || strcmp(change, "deleted") == 0);
  if (updated) {
    CHECK(sac_owner(e, "PATCH", item, "updateMask=enabled", "{\"enabled\":false}") == 200U);
  } else {
    CHECK(sac_owner(e, "DELETE", item, "", "") == 200U);
    if (replaced) CHECK(samlc_create(e, collection, "saml.replacement", kSamlcValid) == 200U);
  }
  CHECK(samlc_create(e, collection, "saml.z-anchor", kSamlcValid) == 200U);
  if (named) {
    CHECK(femu_session_scope_restore(&e->svc, a.reg, scope, snapshot, NULL) == 200U);
  } else if (daemon_restore) {
    CHECK(femu_services_restore(&e->svc, snapshot, NULL) == FEMU_STORE_OK);
  } else if (wipe) {
    CHECK(sac_owner(e, "DELETE", "/emulator/v1/projects/p1/accounts", "", "") == 200U);
  } else {
    CHECK(femu_services_reset_all(&e->svc));
  }
  CHECK(sac_owner(e, "GET", item, "", "") == (updated ? 200U : 404U));
  if (updated) CHECK(!sac_has(e, "\"enabled\""));
  CHECK(sac_owner(e, "GET", replacement, "", "") == (replaced ? 200U : 404U));
  CHECK(samlc_create(e, collection, "saml.a-new", kSamlcValid) == 200U);
  CHECK(sac_owner(e, "GET", collection, "pageSize=1", "") == 200U);
  CHECK(sac_has(e, "/saml.a-new") && sac_has(e, "\"nextPageToken\":\"saml.a-new\""));
  CHECK(sac_owner(e, "GET", collection, "pageToken=saml.a-new", "") == 200U);
  CHECK(sac_has(e, "/saml.z-anchor") && !sac_has(e, "\"nextPageToken\""));
  CHECK(sac_owner_post(e, a7_accounts(&a, project, NULL, "accounts:lookup"), "{\"localId\":[\"u1\",\"u2\"]}") == 200U);
  CHECK(sac_has(e, "u1@example.com") == (restore && saved_account));
  CHECK(!sac_has(e, "u2@example.com"));
  a7_close(&a);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_state_transitions(void) {
  FILE *table = fopen("verification/pict/auth-saml-lifecycle.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Operation\tLiveState\tSavedAccount\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char operation[24], change[24], account[24];
    CHECK(sscanf(line, "%23s %23s %23s", operation, change, account) == 3);
    CHECK(strcmp(account, "present") == 0 || strcmp(account, "absent") == 0);
    samlc_transition_row(operation, change, strcmp(account, "present") == 0);
    rows++;
  }
  CHECK(feof(table) && rows >= 4U);
  CHECK(fclose(table) == 0);
}

static void samlc_selector_row(const char *path, const char *selector, const char *body_selector, const char *operation) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *first = sat_create(&e, "{\"displayName\":\"First\"}");
  const char *second = sat_create(&e, "{\"displayName\":\"Second\"}");
  const char *collections[] = {
      SAMLC_PATH,
      sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", first, "inboundSamlConfigs"),
      sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", second, "inboundSamlConfigs"),
  };
  bool create = strcmp(operation, "create") == 0;
  bool patch = strcmp(operation, "patch") == 0;
  bool list = strcmp(operation, "list") == 0;
  CHECK(create || patch || list || strcmp(operation, "get") == 0);
  const char *items[3];
  for (size_t scope = 0U; scope < 3U; scope++) {
    items[scope] = sa5_fmt(&e, "%s/saml.selector", collections[scope]);
    if (!create) CHECK(samlc_create(&e, collections[scope], "saml.selector", kSamlcValid) == 200U);
  }
  size_t path_scope = strcmp(path, "tenant") == 0 ? 1U : 0U;
  size_t body_scope = strcmp(body_selector, "first") == 0 ? 1U : strcmp(body_selector, "second") == 0 ? 2U : 0U;
  const char *query_id = "";
  size_t query_scope = 0U;
  const char *error = NULL;
  uint16_t expected = 200U;
  if (strcmp(selector, "first") == 0 || strcmp(selector, "encoded") == 0) {
    query_id = sa5_fmt(&e, "%s=%s", strcmp(selector, "encoded") == 0 ? "tenant%49d" : "tenantId", first);
    query_scope = 1U;
  } else if (strcmp(selector, "second") == 0) {
    query_id = sa5_fmt(&e, "tenantId=%s", second);
    query_scope = 2U;
  } else if (strcmp(selector, "missing") == 0 || strcmp(selector, "lossy") == 0) {
    query_id = strcmp(selector, "lossy") == 0 ? "tenantId=%FF" : "tenantId=unregistered";
    query_scope = 3U;
  } else if (strcmp(selector, "absent") != 0) {
    query_id = strcmp(selector, "bare") == 0 ? "tenantId" : strcmp(selector, "empty") == 0 ? "tenantId="
                                    : strcmp(selector, "malformed") == 0 ? "tenantId=%"
                                    : sa5_fmt(&e, "tenantId=%s&tenant%%49d=%s", first, first);
    expected = 400U;
    error = "INVALID_ARGUMENT";
  }
  size_t selected = query_scope != 0U ? query_scope : path_scope;
  if (expected == 200U) {
    if ((path_scope != 0U && selected != path_scope) ||
        (body_scope != 0U && (query_scope != 0U || path_scope != 0U) && body_scope != selected)) {
      expected = 400U;
      error = "TENANT_ID_MISMATCH";
    } else if (selected == 3U) {
      expected = 404U;
      error = "CONFIGURATION_NOT_FOUND";
    } else if (body_scope != 0U && body_scope != selected) {
      expected = 400U;
      error = "TENANT_ID_MISMATCH";
    }
  }
  const char *params = create ? "inboundSamlConfigId=saml.selector" : patch ? "updateMask=enabled" : "";
  if (query_id[0] != '\0') params = params[0] == '\0' ? query_id : sa5_fmt(&e, "%s&%s", params, query_id);
  const char *body = create ? kSamlcValid : patch ? "{\"enabled\":false}" : "";
  if (body_scope != 0U) body = sa5_fmt(&e, "{\"tenantId\":\"%s\",%s", body_scope == 1U ? first : second, body + 1U);
  const char *method = create ? "POST" : patch ? "PATCH" : "GET";
  CHECK(sac_owner(&e, method, (create || list) ? collections[path_scope] : items[path_scope], params, body) == expected);
  if (error != NULL) {
    CHECK(sac_has(&e, error));
  } else if (path_scope != 0U) {
    CHECK(sac_has(&e, sa5_fmt(&e, "/tenants/%s/", first)));
  } else {
    CHECK(!sac_has(&e, "/tenants/"));
  }
  if (list && error == NULL) CHECK(sac_has(&e, "/saml.selector"));
  for (size_t scope = 0U; scope < 3U; scope++) {
    bool changed = expected == 200U && scope == selected;
    CHECK(sac_owner(&e, "GET", items[scope], "", "") == (create && !changed ? 404U : 200U));
    if (patch) CHECK(sac_has(&e, "\"enabled\":true") == !changed);
  }
  sac_close(&e);
}

static void samlc_key_row(const char *selector, const char *value, const char *operation) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *name = strcmp(selector, "key") == 0 ? "key" :
                     strcmp(selector, "api_key") == 0 ? "apiKey" : "k%65y";
  bool valid = strcmp(value, "valid") == 0;
  const char *query;
  if (strcmp(value, "bare") == 0) {
    query = name;
  } else if (strcmp(value, "duplicate") == 0) {
    query = sa5_fmt(&e, "%s=one&%s=one", name, name);
  } else if (strcmp(value, "mixed_duplicate") == 0) {
    const char *other = strcmp(selector, "api_key") == 0 ? "key" : "apiKey";
    query = sa5_fmt(&e, "%s=one&%s=one", name, other);
  } else {
    query = sa5_fmt(&e, "%s=%s", name, valid ? "one" : strcmp(value, "empty") == 0 ? "" : "%");
  }
  uint16_t expected = valid ? 200U : 400U;
  if (strcmp(operation, "project_get") == 0) {
    CHECK(sac_owner(&e, "GET", SAMLC_PATH, query, "") == expected);
    CHECK(sac_has(&e, "INVALID_ARGUMENT") == !valid);
  } else if (strcmp(operation, "project_create") == 0) {
    CHECK(sac_owner(&e, "POST", SAMLC_PATH, sa5_fmt(&e, "%s&inboundSamlConfigId=saml.key", query), kSamlcValid) == expected);
    CHECK(sac_has(&e, "INVALID_ARGUMENT") == !valid);
    CHECK(sac_owner(&e, "GET", SAMLC_PATH "/saml.key", "", "") == (valid ? 200U : 404U));
  } else {
    const char *tenant = sat_create(&e, "{\"displayName\":\"First\"}");
    const char *collection = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", tenant, "inboundSamlConfigs");
    CHECK(samlc_create(&e, collection, "saml.key", kSamlcValid) == 200U);
    const char *item = sa5_fmt(&e, "%s/saml.key", collection);
    CHECK(sac_owner(&e, "PATCH", item, sa5_fmt(&e, "%s&updateMask=enabled", query), "{\"enabled\":false}") == expected);
    CHECK(sac_has(&e, "INVALID_ARGUMENT") == !valid);
    CHECK(sac_owner(&e, "GET", item, "", "") == 200U && sac_has(&e, "\"enabled\":true") == !valid);
  }
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_tenant_selector(void) {
  FILE *table = fopen("verification/pict/auth-saml-tenant-selector.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Path\tQuery\tBody\tMethod\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char path[24], query[24], body[24], operation[24];
    CHECK(sscanf(line, "%23s %23s %23s %23s", path, query, body, operation) == 4);
    samlc_selector_row(path, query, body, operation);
    rows++;
  }
  CHECK(feof(table) && rows >= 10U);
  CHECK(fclose(table) == 0);

  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sac_owner(&e, "PUT", SAMLC_PATH "/saml.unknown", "", "{}") == 404U);
  CHECK(sac_has(&e, "<title>Error 404 (Not Found)</title>"));
  FILE *keys = fopen("verification/pict/auth-saml-key-selector.tsv", "r");
  CHECK(keys != NULL);
  CHECK(fgets(line, sizeof(line), keys) != NULL && strcmp(line, "Selector\tValue\tOperation\n") == 0);
  size_t key_rows = 0U;
  while (fgets(line, sizeof(line), keys) != NULL) {
    char selector[24], value[24], operation[24];
    CHECK(sscanf(line, "%23s %23s %23s", selector, value, operation) == 3);
    samlc_key_row(selector, value, operation);
    key_rows++;
  }
  CHECK(feof(keys) && key_rows >= 7U);
  CHECK(fclose(keys) == 0);
  femu_slice_t declared = femu_slice_from_cstr("declared");
  e.svc.profile.auth_api_keys = &declared;
  e.svc.profile.auth_api_key_count = 1U;
  CHECK(sac_owner(&e, "GET", SAMLC_PATH, "key=%", "") == 400U && sac_has(&e, "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "GET", SAMLC_PATH, "key=declared", "") == 200U);
  const char *absent = "/identitytoolkit.googleapis.com/v2/projects/p1/tenants/unregistered/inboundSamlConfigs/saml.unknown";
  CHECK(sac_owner(&e, "PUT", absent, "", "{}") == 404U);
  CHECK(sac_has(&e, "TENANT_NOT_FOUND") && sac_has(&e, "\"errors\""));
  CHECK(sac_owner(&e, "GET", SAMLC_PATH, "", "") == 200U && sac_body_is(&e, "{}"));
  sac_close(&e);
}

static void samlc_tenant_snapshot_row(bool named, const char *membership, const char *settings) {
  a7_env_t a;
  a7_open(&a, true, false, false);
  sac_env_t *e = &a.x.e;
  const char *project = named ? A7_P : "p1";
  const char *base = a7_idtk(&a, project, 2);
  const char *project_collection = sa5_fmt(e, "%s/inboundSamlConfigs", base);
  const char *tenant = NULL;
  const char *collection = NULL;
  const char *item = NULL;
  bool retained = strcmp(membership, "retained") == 0;
  bool recreated = strcmp(membership, "recreated") == 0;
  bool discarded = strcmp(membership, "discarded") == 0;
  CHECK(retained || recreated || discarded);
  femu_slice_t scope = femu_slice_from_cstr(project), capture = femu_slice_from_cstr("tenant-saml");
  bool replaced = strcmp(settings, "replaced") == 0;
  bool edited = strcmp(settings, "edited") == 0;
  CHECK(retained ? (replaced || edited || strcmp(settings, "removed") == 0) : strcmp(settings, "present") == 0);

  /* The project's same provider is independent of the tenant's membership. */
  CHECK(samlc_create(e, project_collection, "saml.tenant", kSamlcValid) == 200U);
  uint64_t before_size = 0U;
  if (!discarded) {
    tenant = a7_tenant(&a, project);
    collection = sat_path(e, base, tenant, "inboundSamlConfigs");
    item = sa5_fmt(e, "%s/saml.tenant", collection);
    CHECK(a7_create_u1(&a, project, tenant) == 200U);
    if (named) {
      CHECK(femu_session_scope_capture(&e->svc, a.reg, scope, femu_slice_from_cstr("before-tenant-provider"),
                                       "c", NULL, NULL) == 200U);
      before_size = femu_session_snapshots_bytes(femu_session_scope_snapshots(a.reg, scope));
    }
    CHECK(samlc_create(e, collection, "saml.tenant", kSamlcValid) == 200U);
  }
  if (named) {
    CHECK(femu_session_scope_capture(&e->svc, a.reg, scope, capture, "c", NULL, NULL) == 200U);
  } else {
    CHECK(femu_services_checkpoint(&e->svc, capture) == FEMU_STORE_OK);
  }
  if (discarded) {
    tenant = a7_tenant(&a, project);
    collection = sat_path(e, base, tenant, "inboundSamlConfigs");
    item = sa5_fmt(e, "%s/saml.tenant", collection);
    CHECK(samlc_create(e, collection, "saml.tenant", kSamlcValid) == 200U);
  } else if (recreated) {
    CHECK(sac_owner(e, "DELETE", sat_path(e, base, tenant, ""), "", "") == 200U);
  } else {
    if (edited) {
      CHECK(sac_owner(e, "PATCH", item, "updateMask=enabled", "{\"enabled\":false}") == 200U);
    } else {
      CHECK(sac_owner(e, "DELETE", item, "", "") == 200U);
      if (replaced) CHECK(samlc_create(e, collection, "saml.replacement", kSamlcValid) == 200U);
    }
    CHECK(samlc_create(e, collection, "saml.z-anchor", kSamlcValid) == 200U);
  }
  if (named) {
    CHECK(femu_session_scope_restore(&e->svc, a.reg, scope, capture, NULL) == 200U);
  } else {
    CHECK(femu_services_restore(&e->svc, capture, NULL) == FEMU_STORE_OK);
  }
  CHECK(sac_owner(e, "GET", sa5_fmt(e, "%s/saml.tenant", project_collection), "", "") == 200U);
  CHECK(sac_owner(e, "GET", item, "", "") == (edited ? 200U : 404U));
  if (edited) CHECK(!sac_has(e, "\"enabled\""));
  const char *replacement = sa5_fmt(e, "%s/saml.replacement", collection);
  CHECK(sac_owner(e, "GET", replacement, "", "") == (replaced ? 200U : 404U));
  if (retained) {
    CHECK(samlc_create(e, collection, "saml.a-new", kSamlcValid) == 200U);
    CHECK(sac_owner(e, "GET", collection, "pageSize=1", "") == 200U);
    CHECK(sac_has(e, "/saml.a-new") && sac_has(e, "\"nextPageToken\":\"saml.a-new\""));
    CHECK(sac_owner(e, "GET", collection, "pageToken=saml.a-new", "") == 200U);
    CHECK(sac_has(e, "/saml.z-anchor") && !sac_has(e, "\"nextPageToken\""));
  }
  if (!discarded) {
    CHECK(sac_owner_post(e, a7_accounts(&a, project, tenant, "accounts:lookup"), "{\"localId\":[\"u1\"]}") == 200U);
    CHECK(sac_has(e, "u1@example.com"));
    if (named) CHECK(femu_session_snapshots_bytes(femu_session_scope_snapshots(a.reg, scope)) == 2U * before_size);
  }
  a7_close(&a);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_tenant_snapshot(void) {
  FILE *table = fopen("verification/pict/auth-saml-tenant-snapshot.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Restore\tMembership\tLiveSettings\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char restore[24], membership[24], settings[24];
    CHECK(sscanf(line, "%23s %23s %23s", restore, membership, settings) == 3);
    CHECK(strcmp(restore, "named") == 0 || strcmp(restore, "daemon") == 0);
    samlc_tenant_snapshot_row(strcmp(restore, "named") == 0, membership, settings);
    rows++;
  }
  CHECK(feof(table) && rows >= 8U);
  CHECK(fclose(table) == 0);
}

static void samlc_management_query_row(const char *operation, bool long_query, const char *parameter) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  bool duplicate = strcmp(parameter, "single") != 0;
  bool encoded = strcmp(parameter, "encoded_duplicate") == 0;
  const char *prefix = "";
  if (long_query) {
    for (size_t i = 0U; i < 32U; i++) prefix = sa5_fmt(&e, "%signored=1&", prefix);
  }
  if (strcmp(operation, "create") == 0) {
    const char *extra = duplicate ? "inboundSamlConfigId=saml.first&" : "";
    const char *name = encoded ? "inboundSamlConfig%49d" : "inboundSamlConfigId";
    const char *query = sa5_fmt(&e, "%s%s%s=saml.last", prefix, extra, name);
    CHECK(sac_owner(&e, "POST", SAMLC_PATH, query, kSamlcValid) == 200U && sac_has(&e, "/saml.last"));
    CHECK(sac_owner(&e, "GET", SAMLC_PATH "/saml.first", "", "") == 404U);
    sac_close(&e);
    return;
  }
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.first", kSamlcValid) == 200U);
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.second", kSamlcValid) == 200U);
  CHECK(samlc_create(&e, SAMLC_PATH, "saml.third", kSamlcValid) == 200U);
  if (strcmp(operation, "list_size") == 0) {
    const char *first = duplicate ? "pageSize=1&" : "";
    const char *name = encoded ? "page%53ize" : "pageSize";
    const char *query = sa5_fmt(&e, "%s%s%s=2", prefix, first, name);
    CHECK(sac_owner(&e, "GET", SAMLC_PATH, query, "") == 200U);
    CHECK(sac_has(&e, "/saml.first") && sac_has(&e, "/saml.second") && !sac_has(&e, "/saml.third"));
    CHECK(sac_has(&e, "\"nextPageToken\":\"saml.second\""));
  } else if (strcmp(operation, "list_token") == 0) {
    const char *first = duplicate ? "pageToken=saml.first&" : "";
    const char *name = encoded ? "page%54oken" : "pageToken";
    const char *query = sa5_fmt(&e, "%s%s%s=saml.second", prefix, first, name);
    CHECK(sac_owner(&e, "GET", SAMLC_PATH, query, "") == 200U);
    CHECK(!sac_has(&e, "/saml.first") && !sac_has(&e, "/saml.second") && sac_has(&e, "/saml.third"));
  } else {
    CHECK(strcmp(operation, "patch") == 0);
    const char *first = duplicate ? "updateMask=displayName&" : "";
    const char *name = encoded ? "update%4Dask" : "updateMask";
    const char *query = sa5_fmt(&e, "%s%s%s=enabled", prefix, first, name);
    const char *item = SAMLC_PATH "/saml.first";
    CHECK(sac_owner(&e, "PATCH", item, query, "{\"enabled\":false}") == (duplicate ? 400U : 200U));
    CHECK(sac_owner(&e, "GET", item, "", "") == 200U && sac_has(&e, "\"enabled\":true") == duplicate);
  }
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_management_query(void) {
  FILE *table = fopen("verification/pict/auth-saml-management-query.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Operation\tPairs\tParameter\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char operation[24], pairs[24], parameter[24];
    CHECK(sscanf(line, "%23s %23s %23s", operation, pairs, parameter) == 3);
    CHECK(strcmp(pairs, "small") == 0 || strcmp(pairs, "after_32") == 0);
    samlc_management_query_row(operation, strcmp(pairs, "after_32") == 0, parameter);
    rows++;
  }
  CHECK(feof(table) && rows >= 6U);
  CHECK(fclose(table) == 0);
}

static size_t samlc_scope_index(const char *label) {
  if (strcmp(label, "project") == 0) return 0U;
  if (strcmp(label, "first") == 0) return 1U;
  CHECK(strcmp(label, "second") == 0);
  return 2U;
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_signed_selector(void) {
  a7_env_t a;
  a7_open(&a, true, true, false);
  sac_env_t *e = &a.x.e;
  const char *tenants[] = {NULL, a7_tenant(&a, "p1"), a7_tenant(&a, "p1")};
  const char *items[3];
  const char *tokens[3];
  for (size_t i = 0U; i < 3U; i++) {
    const char *collection = tenants[i] == NULL ? SAMLC_PATH :
      sat_path(e, "/identitytoolkit.googleapis.com/v2/projects/p1", tenants[i], "inboundSamlConfigs");
    items[i] = sa5_fmt(e, "%s/saml.token", collection);
    CHECK(samlc_create(e, collection, "saml.token", kSamlcValid) == 200U);
    CHECK(a7_create_u1(&a, "p1", tenants[i]) == 200U);
    tokens[i] = a7_sign_in(&a, "p1", tenants[i]);
    CHECK(tokens[i] != NULL);
  }

  FILE *table = fopen("verification/pict/auth-saml-signed-selector.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Path\tQuery\tToken\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char path[24], query[24], token[24];
    CHECK(sscanf(line, "%23s %23s %23s", path, query, token) == 3);
    size_t path_scope = samlc_scope_index(path);
    bool has_query = strcmp(query, "omitted") != 0;
    bool has_token = strcmp(token, "omitted") != 0;
    size_t selected = has_query ? samlc_scope_index(query) : path_scope;
    size_t token_scope = has_token ? samlc_scope_index(token) : 0U;
    bool refused = has_query && ((path_scope != 0U && path_scope != selected) || (has_token && selected != token_scope));
    const char *params = has_query ? sa5_fmt(e, "updateMask=enabled&tenantId=%s", tenants[selected]) : "updateMask=enabled";
    const char *body = has_token ? sa5_fmt(e, "{\"enabled\":false,\"idToken\":\"%s\"}", tokens[token_scope]) :
                                   "{\"enabled\":false}";
    CHECK(sac_owner(e, "PATCH", items[path_scope], params, body) == (refused ? 400U : 200U));
    if (refused) CHECK(sac_has(e, "TENANT_ID_MISMATCH"));
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(sac_owner(e, "GET", items[i], "", "") == 200U);
      CHECK(sac_has(e, "\"enabled\":true") == (refused || selected != i));
    }
    if (!refused) CHECK(sac_owner(e, "PATCH", items[selected], "updateMask=enabled", "{\"enabled\":true}") == 200U);
    rows++;
  }
  CHECK(feof(table) && rows >= 7U);
  CHECK(fclose(table) == 0);
  a7_close(&a);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_admin_caller(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *project = "/identitytoolkit.googleapis.com/admin/v2/projects/p1/inboundSamlConfigs";
  const char *tenant_id = sat_create(&e, "{\"displayName\":\"Admin-caller\"}");
  const char *tenant = sat_path(&e, "/identitytoolkit.googleapis.com/admin/v2/projects/p1", tenant_id, "inboundSamlConfigs");
  CHECK(samlc_create(&e, project, "saml.admin", kSamlcValid) == 200U);
  CHECK(samlc_create(&e, tenant, "saml.admin", kSamlcValid) == 200U);
  FILE *table = fopen("verification/pict/auth-saml-admin-caller.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Scope\tMethod\tCaller\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char scope[24], method[24], caller[24];
    CHECK(sscanf(line, "%23s %23s %23s", scope, method, caller) == 3);
    const char *collection = strcmp(scope, "tenant") == 0 ? tenant : project;
    const char *item = sa5_fmt(&e, "%s/saml.admin", collection);
    bool get = strcmp(method, "get") == 0;
    bool owner = strcmp(caller, "owner") == 0;
    uint16_t expected = owner ? (get ? 200U : 404U) : 403U;
    CHECK(sac_req(&e, get ? "GET" : "PUT", item, "", owner ? "Bearer owner" : NULL, get ? "" : "{}") == expected);
    if (!owner) CHECK(sac_has(&e, "unregistered callers"));
    if (owner && !get) CHECK(sac_has(&e, "<title>Error 404 (Not Found)</title>"));
    CHECK(sac_owner(&e, "GET", item, "", "") == 200U && sac_has(&e, "\"enabled\":true"));
    rows++;
  }
  CHECK(feof(table) && rows >= 4U);
  CHECK(fclose(table) == 0);
  sac_close(&e);
}

static void samlc_set_parent_tenants(sac_env_t *env, bool allowed) {
  const char *body = allowed ? "{\"multiTenant\":{\"allowTenants\":true}}" : "{\"multiTenant\":{\"allowTenants\":false}}";
  CHECK(sac_owner(env, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config",
                  "updateMask=multiTenant.allowTenants", body) == 200U);
}

static FEMU_TEST_NOINLINE void test_strict_saml_config_parent_switch(void) {
  FILE *table = fopen("verification/pict/auth-saml-parent-switch.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Scope\tParent\tOperation\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char scope[12], parent[12], operation[12];
    CHECK(sscanf(line, "%11s %11s %11s", scope, parent, operation) == 3);
    bool path = strcmp(scope, "path") == 0;
    bool query = strcmp(scope, "query") == 0;
    bool enabled = strcmp(parent, "on") == 0;
    bool create = strcmp(operation, "create") == 0;
    bool patch = strcmp(operation, "patch") == 0;
    bool remove = strcmp(operation, "delete") == 0;
    bool unmatched = strcmp(operation, "unmatched") == 0;
    CHECK(path || query || strcmp(scope, "project") == 0);
    CHECK(enabled || strcmp(parent, "off") == 0);
    CHECK(create || patch || remove || unmatched || strcmp(operation, "read") == 0);

    sac_env_t env;
    sat_open(&env, SAC_EXACT);
    const char *tenant_id = sat_create(&env, "{\"displayName\":\"Saml-parent-switch\"}");
    const char *tenant = sat_path(&env, "/identitytoolkit.googleapis.com/v2/projects/p1", tenant_id, "inboundSamlConfigs");
    const char *collection = path ? tenant : SAMLC_PATH;
    const char *stored = path || query ? tenant : SAMLC_PATH;
    const char *item = sa5_fmt(&env, "%s/saml.flag", stored);
    if (!create) CHECK(samlc_create(&env, stored, "saml.flag", kSamlcValid) == 200U);
    if (!enabled) samlc_set_parent_tenants(&env, false);

    const char *route = create ? collection : sa5_fmt(&env, "%s/saml.flag", collection);
    const char *params = create ? "inboundSamlConfigId=saml.flag" : patch ? "updateMask=enabled" : "";
    if (query) params = sa5_fmt(&env, "tenantId=%s%s%s", tenant_id, params[0] == '\0' ? "" : "&", params);
    const char *method = create ? "POST" : patch ? "PATCH" : remove ? "DELETE" : unmatched ? "PUT" : "GET";
    const char *body = create ? kSamlcValid : patch ? "{\"enabled\":false}" : unmatched ? "{}" : "";
    bool refused = !enabled && (path || query);
    uint16_t expected = refused || unmatched ? 404U : 200U;
    CHECK(sac_owner(&env, method, route, params, body) == expected);
    if (refused) CHECK(sac_has(&env, unmatched ? "TENANT_NOT_FOUND" : "CONFIGURATION_NOT_FOUND"));
    if (!refused && unmatched) CHECK(sac_has(&env, "<title>Error 404 (Not Found)</title>"));

    if (!enabled) samlc_set_parent_tenants(&env, true);
    bool missing = (refused && create) || (!refused && remove);
    CHECK(sac_owner(&env, "GET", item, "", "") == (missing ? 404U : 200U));
    if (!missing) CHECK(sac_has(&env, "\"enabled\":true") == (refused || !patch));
    if (path || query) CHECK(sac_owner(&env, "GET", SAMLC_PATH "/saml.flag", "", "") == 404U);
    sac_close(&env);
    rows++;
  }
  CHECK(feof(table) && rows >= 10U);
  CHECK(fclose(table) == 0);
}

static int provider_order_compare(const void *left, const void *right) {
  return strcmp(*(const char *const *)left, *(const char *const *)right);
}

/* OIDC and SAML lists follow the bytes of the IDs for any creation order, deletion and page size, and the pages join
   without a repeat or a gap. */
static FEMU_TEST_NOINLINE void test_strict_provider_config_order(void) {
  static const char *const kTails[] = {"zeta", "alpha", "a", "ab", "a-b", "a.b", "a_b", "A1", "m10", "m2", "Zz", "0a"};
  enum { TAILS = sizeof(kTails) / sizeof(kTails[0]) };
  uint64_t rng = 0x0DDC0FFEEULL;
  for (int round = 0; round < 24; round++) {
    bool saml = round % 2 != 0, tenant = round % 4 >= 2;
    sac_env_t e;
    sat_open(&e, round % 3 == 0 ? SAC_EMULATOR : round % 3 == 1 ? SAC_STRICT : SAC_EXACT);
    const char *scope = tenant ? sat_create(&e, "{\"displayName\":\"Tenant\"}") : NULL;
    const char *collection = !saml ? sa5_idp_path(&e, scope, NULL)
        : tenant ? sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", scope, "inboundSamlConfigs") : SAMLC_PATH;
    const char *ids[TAILS];
    for (size_t i = 0U; i < TAILS; i++) ids[i] = sa5_fmt(&e, "%s.%s", saml ? "saml" : "oidc", kTails[i]);
    for (size_t i = TAILS - 1U; i > 0U; i--) {
      rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
      size_t j = (size_t)(rng >> 33U) % (i + 1U);
      const char *swap = ids[i];
      ids[i] = ids[j];
      ids[j] = swap;
    }
    for (size_t i = 0U; i < TAILS; i++)
      CHECK(sac_owner(&e, "POST", collection, sa5_fmt(&e, "%s=%s", saml ? "inboundSamlConfigId" : "oauthIdpConfigId", ids[i]),
                      saml ? kSamlcValid : kSa5Oidc) == 200U);
    if (round == 0) {
      /* The list cannot allocate its initial block of sixteen rows. */
      femu_arena_t tight;
      CHECK(femu_arena_init_bounded(&tight, 1024U, 1024U));
      femu_http_header_t auth = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
      uint16_t status = m6_dispatch_req(&e.svc, &tight, e.c.now, "GET", collection, "", &auth, 1U, femu_slice_from_cstr(""),
                                        e.c.xh, &e.c.xhc, &e.c.body);
      CHECK(tight.allocation_failed && status == 500U);
      femu_arena_destroy(&tight);
    }
    size_t kept = TAILS - 2U;
    for (size_t i = kept; i < TAILS; i++) CHECK(sac_owner(&e, "DELETE", sa5_fmt(&e, "%s/%s", collection, ids[i]), "", "") == 200U);
    qsort(ids, kept, sizeof(ids[0]), provider_order_compare);
    size_t page = 1U + (size_t)round % (kept + 1U), at = 0U;
    const char *token = "";
    while (at < kept) {
      CHECK(sac_owner(&e, "GET", collection, sa5_fmt(&e, "pageSize=%zu%s%s", page, *token ? "&pageToken=" : "", token), "") == 200U);
      const char *body = sa2_cstr(&e.arena, e.c.body);
      size_t shown = 0U;
      for (const char *p = body; (p = strstr(p, "\"name\":")) != NULL; p++, shown++) {
        CHECK(shown < kept - at);
        const char *want = sa5_fmt(&e, "/%s/%s\"", saml ? "inboundSamlConfigs" : "oauthIdpConfigs", ids[at + shown]);
        const char *found = strstr(p, want);
        const char *end = strchr(p, ',');
        CHECK(found && end && found < end);
      }
      CHECK(shown == (kept - at < page ? kept - at : page));
      at += shown;
      token = ids[at - 1U];
      CHECK(sac_has(&e, sa5_fmt(&e, "\"nextPageToken\":\"%s\"", token)) == (at < kept));
      CHECK(sac_has(&e, "nextPageToken") == (at < kept));
    }
    sac_close(&e);
  }
}
