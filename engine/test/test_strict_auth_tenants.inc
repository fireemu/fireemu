/* Strict-profile compatibility of Identity Platform multi-tenancy: the tenant management routes
   (`v2/projects/{p}/tenants[/{t}]`), the account and token routes in a tenant, the boundary between tenants, and
   what Firestore's verifier asks Auth about a token's tenant. test/test_main.c includes this file after
   test_strict_auth_2.inc, whose `sac_*` and `sa2_*` helpers it shares; each suite is listed in
   FEMU_TEST_SUITES_STRICT_AUTH_TENANTS and in test/suites/64-strict-auth-tenants.suite.

   The expected answers are production's (the AUTH-TENANT-BLOCKING sandbox recordings of 2026-09-27: manage,
   selection, credentials, custom-token, deletion, settings and switch-off programs) as the reference implementation
   reproduces them (identity_toolkit.rs `tenant_management` 9121-9440, `strict_named_tenant` 4215-4300,
   `select_store` 9650-9900, `tenant_policy_denial_with_metadata` 9459). */

#define FEMU_TEST_SUITES_STRICT_AUTH_TENANTS(X) \
  X(test_strict_auth_tenants_switch)            \
  X(test_strict_auth_tenants_manage)            \
  X(test_strict_auth_tenants_admin_only)        \
  X(test_strict_auth_tenants_accounts)          \
  X(test_strict_auth_tenants_boundary)          \
  X(test_strict_auth_tenants_refresh)           \
  X(test_strict_auth_tenants_deletion)          \
  X(test_strict_auth_tenants_hostile)           \
  X(test_strict_auth_tenants_custom_token)      \
  X(test_strict_auth_tenants_settings)          \
  X(test_strict_auth_tenants_emulator)          \
  X(test_strict_auth_tenants_token_claim)       \
  X(test_strict_auth_tenants_selection_matrix)  \
  X(test_strict_auth_tenants_document_edges)    \
  X(test_strict_auth_tenants_list_edges)        \
  X(test_strict_auth_tenants_list_duplicates)   \
  X(test_strict_auth_tenants_route_edges)       \
  X(test_strict_auth_tenants_store_edges)

/* Declared in native/services/femu_auth_internal.h, which the tests do not include. */
bool femu_auth_token_tenant_admitted(const femu_services_t *svc, const femu_json_val_t *claims, femu_arena_t *arena);

static const char kSatTenants[] = "/identitytoolkit.googleapis.com/v2/projects/p1/tenants";

/* A strict environment with multi-tenancy switched on, as the harness switches it (`updateMask=multiTenant.allowTenants`). */
static void sat_open(sac_env_t *e, sac_profile_t profile) {
  sac_open(e, profile);
  e->svc.profile.auth_project_numbers = kSa2ProjectNumbers;
  e->svc.profile.auth_project_number_count = 1U;
  if (profile == SAC_EMULATOR) return;
  CHECK(sac_owner(e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config",
                  "updateMask=multiTenant.allowTenants", "{\"multiTenant\":{\"allowTenants\":true}}") == 200U);
}

/* The path of tenant `id` below `kSatTenants`, or of its accounts route `suffix` (`"accounts:lookup"`). */
static const char *sat_path(sac_env_t *e, const char *prefix, const char *id, const char *suffix) {
  size_t cap = strlen(prefix) + strlen(id) + strlen(suffix) + 64U;
  char *out = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "%s/tenants/%s%s%s", prefix, id, suffix[0] != '\0' ? "/" : "", suffix);
  return out;
}

/* Creates a tenant with `body` and returns its ID (the last segment of `name`). */
static const char *sat_create(sac_env_t *e, const char *body) {
  uint16_t st = sac_owner(e, "POST", kSatTenants, "", body);
  if (st != 200U) fprintf(stderr, "tenant create: %u %.*s\n", (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  CHECK(st == 200U);
  const char *name = sa2_member(e, "name");
  const char *slash = strrchr(name, '/');
  CHECK(slash != NULL && strncmp(name, "projects/123456789012/tenants/", 30U) == 0);
  return slash + 1;
}

/* `{"email":"<email>","password":"password123","returnSecureToken":true[,"tenantId":"<t>"]}`. */
static const char *sat_password_body(sac_env_t *e, const char *email, const char *tenant) {
  char *out = (char *)femu_arena_alloc(&e->arena, 512U);
  CHECK(out != NULL);
  snprintf(out, 512U, "{\"email\":\"%s\",\"password\":\"password123\",\"returnSecureToken\":true%s%s%s}", email,
           tenant != NULL ? ",\"tenantId\":\"" : "", tenant != NULL ? tenant : "", tenant != NULL ? "\"" : "");
  return out;
}

/* `{"idToken":"<tok>"[,"tenantId":"<t>"]}`. */
static const char *sat_token_body(sac_env_t *e, const char *id_token, const char *tenant) {
  size_t cap = strlen(id_token) + 256U;
  char *out = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "{\"idToken\":\"%s\"%s%s%s}", id_token, tenant != NULL ? ",\"tenantId\":\"" : "",
           tenant != NULL ? tenant : "", tenant != NULL ? "\"" : "");
  return out;
}

/* The `firebase.tenant` claim of ID token `tok` ("" when none). */
static const char *sat_token_tenant(sac_env_t *e, const char *tok) {
  sa2_jwt_t jwt = sa2_jwt(&e->arena, tok);
  femu_json_val_t claims;
  CHECK(femu_json_parse(femu_slice_from_cstr(jwt.claims), &e->arena, &claims) == FEMU_JSON_OK);
  const femu_json_val_t *fb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *t = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? femu_json_object_get(fb, femu_slice_from_cstr("tenant")) : NULL;
  return t != NULL && t->kind == FEMU_JSON_STRING ? sa2_cstr(&e->arena, t->u.str_val) : "";
}

/* Production's v2 refusal (`{"error":{"code":<c>,"message":<m>,"status":<s>}}`). */
static bool sat_v2_refusal(sac_env_t *e, uint16_t st, uint16_t want, const char *message, const char *status) {
  char body[256];
  snprintf(body, sizeof(body), "{\"error\":{\"code\":%u,\"message\":\"%s\",\"status\":\"%s\"}}", (unsigned)want, message, status);
  if (st == want && sac_body_is(e, body)) return true;
  fprintf(stderr, "want %u %s, got %u %.*s\n", (unsigned)want, body, (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  return false;
}

/* Signs `email` up in `tenant` (NULL: the project) and returns the answer's ID token. */
static const char *sat_sign_up(sac_env_t *e, const char *email, const char *tenant, const char **out_refresh) {
  uint16_t st = sac_client(e, "signUp", sat_password_body(e, email, tenant));
  if (st != 200U) fprintf(stderr, "signUp: %u %.*s\n", (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  CHECK(st == 200U);
  if (out_refresh != NULL) *out_refresh = sa2_member(e, "refreshToken");
  return sa2_member(e, "idToken");
}

/* Multi-tenancy switched off answers every management route INVALID_PROJECT_ID in the v2 shape (switch-off#list-off,
   get-unknown-off, create-off); a client request naming a tenant is INVALID_TENANT_ID (sign-up-unknown-tenant-off). */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_switch(void) {
  sac_env_t e;
  sac_open(&e, SAC_EXACT);
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "GET", kSatTenants, "", ""), 400U, "INVALID_PROJECT_ID", "INVALID_ARGUMENT"));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "GET", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", "x-1", ""), "", ""),
                       400U, "INVALID_PROJECT_ID", "INVALID_ARGUMENT"));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"fsr-tenant\"}"), 400U,
                       "INVALID_PROJECT_ID", "INVALID_ARGUMENT"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", sat_password_body(&e, "a@example.com", "nope-1")), "INVALID_TENANT_ID"));
  /* Another project is never this one's. */
  CHECK(sac_owner(&e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config", "updateMask=multiTenant.allowTenants",
                  "{\"multiTenant\":{\"allowTenants\":true}}") == 200U);
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v2/projects/p2/tenants", "", ""), 400U,
                       "INVALID_PROJECT_ID", "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "GET", kSatTenants, "", "") == 200U && sac_body_is(&e, "{}"));
  /* The strict profile outside production-exact seeds the switch on. */
  sac_close(&e);
  sac_open(&e, SAC_STRICT);
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"fsr-tenant\"}") == 200U);
  sac_close(&e);
}

/* Create, read, list, update and delete (manage program). */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_manage(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"atb-man-min\"}") == 200U);
  const char *min = sa2_member(&e, "name");
  CHECK(strncmp(min, "projects/123456789012/tenants/atb-man-min-", 42U) == 0 && strlen(min) == 47U);
  for (size_t i = 42U; i < 47U; i++) CHECK((min[i] >= 'a' && min[i] <= 'z') || (min[i] >= '0' && min[i] <= '9'));
  const char *min_id = strrchr(min, '/') + 1;
  char want[512];
  snprintf(want, sizeof(want), "{\"name\":\"%s\",\"displayName\":\"atb-man-min\",\"inheritance\":{}}", min);
  CHECK(sac_body_is(&e, want));
  /* A read adds the hash configuration. */
  uint16_t st = sac_owner(&e, "GET", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", min_id, ""), "", "");
  CHECK(sac_is(&e, st, 200U, "\"hashConfig\":{\"algorithm\":\"SCRYPT\"") && sac_is(&e, st, 200U, "\"rounds\":8,\"memoryCost\":14}"));
  CHECK(sac_has(&e, "\"inheritance\":{}"));
  /* Only true switches are answered; a value of the wrong JSON type is read as the field's type (create-bad-type). */
  CHECK(sac_owner(&e, "POST", kSatTenants, "",
                  "{\"displayName\":\"atb-man-open\",\"allowPasswordSignup\":true,\"enableEmailLinkSignin\":true,"
                  "\"enableAnonymousUser\":true,\"disableAuth\":false}") == 200U);
  const char *open_id = strrchr(sa2_member(&e, "name"), '/') + 1;
  CHECK(sac_has(&e, "\"allowPasswordSignup\":true") && sac_has(&e, "\"enableEmailLinkSignin\":true") &&
        sac_has(&e, "\"enableAnonymousUser\":true") && !sac_has(&e, "disableAuth"));
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"atb-man-type\",\"allowPasswordSignup\":\"yes\"}") == 200U);
  CHECK(sac_has(&e, "\"allowPasswordSignup\":true"));
  /* Settings members are kept as written. */
  CHECK(sac_owner(&e, "POST", kSatTenants, "",
                  "{\"displayName\":\"atb-man-set\",\"inheritance\":{\"emailSendingConfig\":true},"
                  "\"monitoring\":{\"requestLogging\":{\"enabled\":true}},\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":true},"
                  "\"client\":{\"permissions\":{\"disabledUserSignup\":true,\"disabledUserDeletion\":true}}}") == 200U);
  CHECK(sac_has(&e, "\"inheritance\":{\"emailSendingConfig\":true}") && sac_has(&e, "\"monitoring\":{\"requestLogging\":{\"enabled\":true}}"));
  CHECK(sac_has(&e, "\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":true}"));
  CHECK(sac_has(&e, "\"permissions\":{\"disabledUserDeletion\":true,\"disabledUserSignup\":true}") ||
        sac_has(&e, "\"permissions\":{\"disabledUserSignup\":true,\"disabledUserDeletion\":true}"));
  CHECK(sac_owner(&e, "POST", kSatTenants, "",
                  "{\"displayName\":\"atb-man-phones\",\"testPhoneNumbers\":{\"+16505550101\":\"123456\"},"
                  "\"smsRegionConfig\":{\"allowByDefault\":{\"disallowedRegions\":[]}}}") == 200U);
  CHECK(sac_has(&e, "\"testPhoneNumbers\":{\"+16505550101\":\"123456\"}") && sac_has(&e, "\"smsRegionConfig\":{\"allowByDefault\":{}}"));
  CHECK(sac_owner(&e, "POST", kSatTenants, "",
                  "{\"displayName\":\"atb-man-mfa\",\"mfaConfig\":{\"state\":\"ENABLED\",\"enabledProviders\":[\"PHONE_SMS\"],"
                  "\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":5}}]}}") == 200U);
  CHECK(sac_has(&e, "\"mfaConfig\":{") && sac_has(&e, "\"PHONE_SMS\"") && sac_has(&e, "\"adjacentIntervals\":5"));
  /* Refusals (create-unknown-field, create-name-*, create-no-name). */
  static const char kBadName[] =
      "INVALID_DISPLAY_NAME : display_name should start with a letter and only consist of letters, digits and hyphens with 4-20 characters.";
  static const char *const kBadNames[] = {"abc", "1abc", "ab_cd", "abcdefghijklmnopqrstu", "", "ab cd", "\\u00e9abc"};
  for (size_t i = 0U; i < sizeof(kBadNames) / sizeof(kBadNames[0]); i++) {
    char body[128];
    snprintf(body, sizeof(body), "{\"displayName\":\"%s\"}", kBadNames[i]);
    uint16_t st = sac_owner(&e, "POST", kSatTenants, "", body);
    CHECK(kBadNames[i][0] == '\0' ? sat_v2_refusal(&e, st, 400U, "MISSING_DISPLAY_NAME : Missing tenant with valid display_name.", "INVALID_ARGUMENT")
                                  : sat_v2_refusal(&e, st, 400U, kBadName, "INVALID_ARGUMENT"));
  }
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", kSatTenants, "", "{}"), 400U,
                       "MISSING_DISPLAY_NAME : Missing tenant with valid display_name.", "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"atb-x\",\"notAField\":1}") == 400U);
  CHECK(sac_has(&e, "Invalid JSON payload received. Unknown name \\\"notAField\\\" at 'tenant': Cannot find field.") &&
        sac_has(&e, "\"field\":\"tenant\""));
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"Atb-Upper\"}") == 200U);
  /* A list is in ID order (bytes), two to a page, and a token fireemu did not issue lists nothing. */
  CHECK(sac_owner(&e, "GET", kSatTenants, "pageSize=2", "") == 200U);
  CHECK(sac_has(&e, "tenants/Atb-Upper-") && sac_has(&e, "tenants/atb-man-mfa-") && sac_has(&e, "\"nextPageToken\":\""));
  const char *token = sa2_member(&e, "nextPageToken");
  char query[256];
  snprintf(query, sizeof(query), "pageSize=2&pageToken=%s", token);
  CHECK(sac_owner(&e, "GET", kSatTenants, query, "") == 200U && sac_has(&e, "atb-man-min-") && sac_has(&e, "atb-man-open-") &&
        !sac_has(&e, "atb-man-mfa-"));
  CHECK(!sac_has(&e, "hashConfig"));
  CHECK(sac_owner(&e, "GET", kSatTenants, "pageToken=bogus", "") == 200U && sac_body_is(&e, "{}"));
  CHECK(sac_owner(&e, "GET", kSatTenants, "pageSize=0", "") == 200U && sac_has(&e, "atb-man-type-") && !sac_has(&e, "nextPageToken"));
  /* Update: a masked name, no mask, an unknown mask path, a masked member the body leaves out. */
  const char *min_path = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", min_id, "");
  CHECK(sac_owner(&e, "PATCH", min_path, "updateMask=displayName", "{\"displayName\":\"atb-man-min2\"}") == 200U);
  CHECK(sac_has(&e, "\"displayName\":\"atb-man-min2\"") && sac_has(&e, min_id));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "PATCH", min_path, "", "{\"allowPasswordSignup\":true}"), 400U,
                       "MISSING_DISPLAY_NAME : Missing tenant with valid display_name.", "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "PATCH", min_path, "updateMask=notAField", "{\"displayName\":\"zzzz\"}") == 200U &&
        sac_has(&e, "\"displayName\":\"atb-man-min2\""));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "PATCH", min_path, "updateMask=displayName", "{\"displayName\":\"1x\"}"), 400U, kBadName,
                       "INVALID_ARGUMENT"));
  const char *open_path = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", open_id, "");
  CHECK(sac_owner(&e, "PATCH", open_path, "updateMask=enableAnonymousUser", "{}") == 200U);
  CHECK(sac_has(&e, "\"allowPasswordSignup\":true") && !sac_has(&e, "enableAnonymousUser"));
  /* Unknown and deleted tenants. */
  const char *unknown = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", "nope-12345", "");
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "GET", unknown, "", ""), 404U, "TENANT_NOT_FOUND", "NOT_FOUND"));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "PATCH", unknown, "updateMask=displayName", "{\"displayName\":\"abcd\"}"), 404U,
                       "TENANT_NOT_FOUND", "NOT_FOUND"));
  CHECK(sac_owner(&e, "DELETE", min_path, "", "") == 200U && sac_body_is(&e, "{}"));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "GET", min_path, "", ""), 404U, "TENANT_NOT_FOUND", "NOT_FOUND"));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "DELETE", min_path, "", ""), 404U, "TENANT_NOT_FOUND", "NOT_FOUND"));
  CHECK(sac_owner(&e, "GET", kSatTenants, "pageSize=100", "") == 200U && !sac_has(&e, min_id));
  /* The admin/v2 prefix and the bare v2 path are the same routes. */
  CHECK(sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/tenants", "", "") == 200U && sac_has(&e, open_id));
  CHECK(sac_owner(&e, "GET", "/v2/projects/p1/tenants", "", "") == 200U && sac_has(&e, open_id));
  sac_close(&e);
}

/* Only the owner manages tenants: no credential, an API key alone, and an end user's ID token are refused, and
   nothing is created. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_admin_only(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *id_token = sat_sign_up(&e, "user@example.com", NULL, NULL);
  char bearer[4096];
  snprintf(bearer, sizeof(bearer), "Bearer %s", id_token);
  const char *creds[] = {NULL, "Bearer not-owner", bearer};
  const char *queries[] = {"", "key=fake-api-key"};
  for (size_t c = 0U; c < 3U; c++) {
    for (size_t q = 0U; q < 2U; q++) {
      uint16_t st = sac_req(&e, "POST", kSatTenants, queries[q], creds[c], "{\"displayName\":\"evil-tenant\"}");
      CHECK(st == 400U || st == 401U || st == 403U);
      st = sac_req(&e, "GET", kSatTenants, queries[q], creds[c], "");
      CHECK(st == 400U || st == 401U || st == 403U);
    }
  }
  const char *id = sat_create(&e, "{\"displayName\":\"good-tenant\"}");
  const char *path = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", id, "");
  CHECK(sac_req(&e, "DELETE", path, "key=fake-api-key", NULL, "") != 200U);
  CHECK(sac_req(&e, "PATCH", path, "updateMask=displayName", bearer, "{\"displayName\":\"evil\"}") != 200U);
  CHECK(sac_req(&e, "GET", path, "", bearer, "") != 200U);
  CHECK(sac_owner(&e, "GET", kSatTenants, "", "") == 200U && sac_has(&e, "good-tenant") && !sac_has(&e, "evil"));
  /* The tenant's accounts route needs the owner too. */
  CHECK(sac_req(&e, "POST", sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", id, "accounts"), "key=fake-api-key", NULL,
                "{\"email\":\"x@example.com\",\"password\":\"password123\"}") != 200U);
  sac_close(&e);
}

/* A tenant's accounts: a client sign-up names the tenant, the ID token carries it, a lookup reports it, and the
   Admin routes on the tenant's path reach the same account (fs-rules session: signUp, accounts:update, refresh,
   accounts:delete). */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_accounts(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *a = sat_create(&e, "{\"displayName\":\"fsr-tenant\",\"allowPasswordSignup\":true}");
  const char *rt = NULL;
  const char *tok = sat_sign_up(&e, "p@example.com", a, &rt);
  CHECK(strcmp(sat_token_tenant(&e, tok), a) == 0);
  const char *uid = sa2_member(&e, "localId");
  /* A lookup with the token alone is in the token's tenant. */
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)) == 200U);
  char tenant_member[128];
  snprintf(tenant_member, sizeof(tenant_member), "\"tenantId\":\"%s\"", a);
  CHECK(sac_has(&e, tenant_member) && sac_has(&e, "p@example.com"));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok, a)) == 200U && sac_has(&e, tenant_member));
  /* The Admin update on the tenant's path. */
  char upd[256];
  snprintf(upd, sizeof(upd), "{\"localId\":\"%s\",\"emailVerified\":true,\"customAttributes\":\"{\\\"role\\\":\\\"admin\\\"}\"}", uid);
  const char *tenant_accounts = sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts:update");
  CHECK(sac_owner_post(&e, tenant_accounts, upd) == 200U);
  /* The refresh renews the session in the tenant with the new claims. */
  CHECK(sa2_token(&e, sa2_refresh_body(&e, rt)) == 200U);
  const char *renewed = sa2_member(&e, "id_token");
  CHECK(strcmp(sat_token_tenant(&e, renewed), a) == 0);
  CHECK(strstr(sa2_jwt(&e.arena, renewed).claims, "\"role\":\"admin\"") != NULL);
  CHECK(strstr(sa2_jwt(&e.arena, renewed).claims, "\"email_verified\":true") != NULL);
  /* Sign-in in the tenant; the Admin create there; the Admin lookup on the project path with the body's tenantId. */
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "p@example.com", a)) == 200U);
  CHECK(strcmp(sat_token_tenant(&e, sa2_member(&e, "idToken")), a) == 0);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts"),
                       "{\"localId\":\"adm-1\",\"email\":\"adm@example.com\",\"password\":\"password123\"}") == 200U);
  /* An empty tenantId names the project, which has no such account. */
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup",
                       "{\"localId\":[\"adm-1\"],\"tenantId\":\"\"}") == 200U && !sac_has(&e, "adm@example.com"));
  char lookup[256];
  snprintf(lookup, sizeof(lookup), "{\"localId\":[\"adm-1\"],\"tenantId\":\"%s\"}", a);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", lookup) == 200U &&
        sac_has(&e, "adm@example.com") && sac_has(&e, tenant_member));
  /* The Admin delete on the tenant's path. */
  char del[128];
  snprintf(del, sizeof(del), "{\"localId\":\"%s\"}", uid);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts:delete"), del) == 200U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)), "USER_NOT_FOUND"));
  sac_close(&e);
}

/* IDOR: tenant A's account, token and codes are not B's or the project's, and the project's are not a tenant's
   (selection, credentials and actions programs). */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_boundary(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *a = sat_create(&e, "{\"displayName\":\"atb-sel-a\",\"allowPasswordSignup\":true}");
  const char *b = sat_create(&e, "{\"displayName\":\"atb-sel-b\",\"allowPasswordSignup\":true}");
  const char *tok_a = sat_sign_up(&e, "a1@example.com", a, NULL);
  const char *uid_a = sa2_member(&e, "localId");
  const char *tok_p = sat_sign_up(&e, "p1@example.com", NULL, NULL);
  CHECK(strcmp(sat_token_tenant(&e, tok_p), "") == 0);
  /* Sign-in elsewhere does not find the account. */
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "a1@example.com", b)), "EMAIL_NOT_FOUND"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "a1@example.com", NULL)),
                         "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "a1@example.com", "")),
                         "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "p1@example.com", a)), "EMAIL_NOT_FOUND"));
  /* A's token naming B, or a tenant that does not exist, is a mismatch before anything is read. */
  static const char kMismatch[] = "TENANT_ID_MISMATCH : Specified tenant ID mismatches with the ID token.";
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok_a, b)), kMismatch));
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok_a, "nope-12345")), kMismatch));
  CHECK(sa2_refused_with(&e, sac_client(&e, "delete", sat_token_body(&e, tok_a, b)), kMismatch));
  /* The project's token named into A is no token of A's store (jwt.rs `TenantRule::Store`). */
  uint64_t expired_before = e.svc.strict_divergences.auth_expired_token;
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok_p, a)), "INVALID_ID_TOKEN"));
  CHECK(e.svc.strict_divergences.auth_expired_token == expired_before);
  femu_i128_t issued = e.c.now;
  e.c.now = femu_i128_from_sec_nanos(femu_services_i128_to_ts(issued).seconds + 3901, 0U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok_p, NULL)), "INVALID_ID_TOKEN"));
  CHECK(e.svc.strict_divergences.auth_expired_token == expired_before + 1U);
  e.c.now = issued;
  /* The project token with no tenant stays in the project; A's account is still there. */
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_p, NULL)) == 200U && sac_has(&e, "p1@example.com") && !sac_has(&e, "tenantId"));
  /* The Admin routes of B and of the project do not see A's account; B's path refuses A's token. */
  char by_id[128];
  snprintf(by_id, sizeof(by_id), "{\"localId\":[\"%s\"]}", uid_a);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", b, "accounts:lookup"), by_id) == 200U &&
        sac_body_is(&e, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\"}"));
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", by_id) == 200U &&
        sac_body_is(&e, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\"}"));
  char upd[256];
  snprintf(upd, sizeof(upd), "{\"localId\":\"%s\",\"disabled\":true}", uid_a);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", b, "accounts:update"), upd) == 400U);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", upd) == 400U);
  char del[128];
  snprintf(del, sizeof(del), "{\"localId\":\"%s\"}", uid_a);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", b, "accounts:delete"), del) == 400U);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", b, "accounts:lookup"),
                       sat_token_body(&e, tok_a, NULL)) == 400U && sac_has(&e, "TENANT_ID_MISMATCH"));
  /* A body tenant other than the path's is a mismatch, except for the Admin create, which takes the path's. */
  char named[256];
  snprintf(named, sizeof(named), "{\"localId\":[\"%s\"],\"tenantId\":\"%s\"}", uid_a, b);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts:lookup"), named) == 400U &&
        sac_has(&e, "TENANT_ID_MISMATCH"));
  char create_b[256];
  snprintf(create_b, sizeof(create_b), "{\"localId\":\"in-a\",\"email\":\"in-a@example.com\",\"tenantId\":\"%s\"}", b);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts"), create_b) == 200U);
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts:lookup"),
                       "{\"localId\":[\"in-a\"]}") == 200U && sac_has(&e, "in-a@example.com"));
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", b, "accounts:lookup"),
                       "{\"localId\":[\"in-a\"]}") == 200U && !sac_has(&e, "in-a@example.com"));
  /* The same address is a different account in each tenant. */
  const char *tok_b = sat_sign_up(&e, "a1@example.com", b, NULL);
  CHECK(strcmp(sa2_member(&e, "localId"), uid_a) != 0 && strcmp(sat_token_tenant(&e, tok_b), b) == 0);
  /* A's account still answers A's token after everything above. */
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_a, NULL)) == 200U && sac_has(&e, uid_a) && !sac_has(&e, "\"disabled\":true"));
  /* An out-of-band code of A is unknown to B and to the project (actions#verify-in-b, verify-no-tenant). */
  char oob[256];
  snprintf(oob, sizeof(oob), "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a1@example.com\",\"returnOobLink\":true}");
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts:sendOobCode"), oob) == 200U);
  const char *code = sa2_member(&e, "oobCode");
  CHECK(code[0] != '\0');
  char reset[256];
  snprintf(reset, sizeof(reset), "{\"oobCode\":\"%s\",\"tenantId\":\"%s\"}", code, b);
  CHECK(sa2_refused_with(&e, sac_client(&e, "resetPassword", reset), "INVALID_OOB_CODE"));
  snprintf(reset, sizeof(reset), "{\"oobCode\":\"%s\"}", code);
  CHECK(sa2_refused_with(&e, sac_client(&e, "resetPassword", reset), "INVALID_OOB_CODE"));
  snprintf(reset, sizeof(reset), "{\"oobCode\":\"%s\",\"tenantId\":\"%s\"}", code, a);
  CHECK(sac_client(&e, "resetPassword", reset) == 200U);
  sac_close(&e);
}

/* A tenant's refresh token renews only in that tenant: its `tenantId` field is ignored (selection#refresh-a1-tenant-b),
   and a token edited to name another tenant, or the project, is not this emulator's. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_refresh(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *a = sat_create(&e, "{\"displayName\":\"atb-ref-a\",\"allowPasswordSignup\":true}");
  const char *b = sat_create(&e, "{\"displayName\":\"atb-ref-b\",\"allowPasswordSignup\":true}");
  const char *rt = NULL;
  (void)sat_sign_up(&e, "r@example.com", a, &rt);
  char body[1024];
  snprintf(body, sizeof(body), "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"%s\",\"tenantId\":\"%s\"}", rt, b);
  CHECK(sa2_token(&e, body) == 200U && strcmp(sat_token_tenant(&e, sa2_member(&e, "id_token")), a) == 0);
  /* The same token rewritten to name B: refused. */
  const char *at = strstr(rt, a);
  CHECK(at != NULL || strncmp(rt, "t.", 2U) == 0);
  char forged[1024];
  size_t prefix_end = 0U;
  {
    /* `t.<b64 tenant>.<incarnation>.rt....`: replace the tenant segment with B's. */
    const char *dot = strchr(rt + 2, '.');
    CHECK(dot != NULL);
    prefix_end = (size_t)(dot - rt);
    femu_slice_t b64;
    CHECK(femu_base64url_encode(femu_slice_from_cstr(b), &e.arena, &b64) == FEMU_CRYPTO_OK);
    snprintf(forged, sizeof(forged), "t.%.*s%s", (int)b64.len, (const char *)b64.ptr, rt + prefix_end);
  }
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), "INVALID_REFRESH_TOKEN"));
  /* Without the tenant prefix the token is the project's, and no project account has it. */
  const char *inner = strstr(rt, ".rt.");
  CHECK(inner != NULL);
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, inner + 1)), "INVALID_REFRESH_TOKEN"));
  /* A project token given a tenant prefix is not taken either. */
  const char *rt_p = NULL;
  (void)sat_sign_up(&e, "rp@example.com", NULL, &rt_p);
  CHECK(strncmp(rt_p, "rt.", 3U) == 0);
  femu_slice_t b64a;
  CHECK(femu_base64url_encode(femu_slice_from_cstr(a), &e.arena, &b64a) == FEMU_CRYPTO_OK);
  snprintf(forged, sizeof(forged), "t.%.*s.1.%s", (int)b64a.len, (const char *)b64a.ptr, rt_p);
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), "INVALID_REFRESH_TOKEN"));
  snprintf(forged, sizeof(forged), "t.%.*s", (int)b64a.len, (const char *)b64a.ptr);
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), "INVALID_REFRESH_TOKEN"));
  sac_close(&e);
}

/* A deleted tenant: its token, refresh token and name are TENANT_DELETED; a tenant made again later with the same
   display name is another one, empty (deletion program). */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_deletion(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *d = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *rt = NULL;
  const char *tok = sat_sign_up(&e, "d1@example.com", d, &rt);
  const char *uid = sa2_member(&e, "localId");
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", d, ""), "", "") == 200U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok, d)), "TENANT_DELETED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)), "TENANT_DELETED"));
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, rt)), "TENANT_DELETED"));
  char lookup[256];
  snprintf(lookup, sizeof(lookup), "{\"localId\":[\"%s\"],\"tenantId\":\"%s\"}", uid, d);
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", lookup),
                         "TENANT_DELETED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "d1@example.com", d)), "TENANT_DELETED"));
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", d, "accounts:lookup"),
                                            "{\"localId\":[\"x\"]}"),
                         "TENANT_DELETED"));
  /* The project does not inherit the account. */
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "d1@example.com", NULL)),
                         "INVALID_LOGIN_CREDENTIALS"));
  /* Made again: a new, empty tenant. */
  const char *again = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  CHECK(strcmp(again, d) != 0);
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "d1@example.com", again)), "EMAIL_NOT_FOUND"));
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, rt)), "TENANT_DELETED"));
  /* A tenant never made is INVALID_TENANT_ID; a tenantId that is not a string too. */
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "d1@example.com", "nope-12345")),
                         "INVALID_TENANT_ID"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword",
                                        "{\"email\":\"d1@example.com\",\"password\":\"password123\",\"tenantId\":7}"),
                         "INVALID_TENANT_ID"));
  sac_close(&e);
}

/* Names no tenant can have (NUL and other control characters, a slash, a very long one) are unknown tenants, and
   nothing of them is stored; a display name with a control character is refused. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_hostile(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *a = sat_create(&e, "{\"displayName\":\"atb-hos-a\",\"allowPasswordSignup\":true}");
  char slash[128];
  snprintf(slash, sizeof(slash), "%s/x", a);
  char long_name[2100];
  memset(long_name, 'a', sizeof(long_name) - 1U);
  long_name[sizeof(long_name) - 1U] = '\0';
  const char *names[] = {"a\\u0000b", "a\\u0001b", "a\\nb", slash, "../x", long_name};
  for (size_t i = 0U; i < sizeof(names) / sizeof(names[0]); i++) {
    size_t cap = strlen(names[i]) + 256U;
    char *body = (char *)femu_arena_alloc(&e.arena, cap);
    CHECK(body != NULL);
    snprintf(body, cap, "{\"email\":\"h@example.com\",\"password\":\"password123\",\"tenantId\":\"%s\"}", names[i]);
    CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", body), "INVALID_TENANT_ID"));
  }
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"ab\\u0000cd\"}") == 400U && sac_has(&e, "INVALID_DISPLAY_NAME"));
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"abcd\\u0007\"}") == 400U && sac_has(&e, "INVALID_DISPLAY_NAME"));
  /* A tenant path whose ID is not of the generated form reaches no tenant (a NUL byte stops before Auth). */
  static const char *const kOddPaths[] = {"a.b", "a%20b", "a%01b", "%2E%2E"};
  for (size_t i = 0U; i < sizeof(kOddPaths) / sizeof(kOddPaths[0]); i++) {
    char path[160];
    snprintf(path, sizeof(path), "/identitytoolkit.googleapis.com/v2/projects/p1/tenants/%s", kOddPaths[i]);
    CHECK(sat_v2_refusal(&e, sac_owner(&e, "GET", path, "", ""), 404U, "TENANT_NOT_FOUND", "NOT_FOUND"));
  }
  CHECK(sac_owner(&e, "GET", kSatTenants, "pageSize=100", "") == 200U && sac_has(&e, a));
  /* Only the one tenant exists. */
  CHECK(!sac_has(&e, "h@example.com"));
  sac_close(&e);
}

/* A custom token's `tenant_id` must be the tenant it is exchanged in; a token without one is a backend error in a
   tenant, and one with a tenant is a mismatch in the project (custom-token program). */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_custom_token(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  sa2_trust_signers(&e);
  const char *a = sat_create(&e, "{\"displayName\":\"atb-ct-a\"}");
  const char *b = sat_create(&e, "{\"displayName\":\"atb-ct-b\"}");
  int64_t now = femu_services_i128_to_ts(e.c.now).seconds;
  char extra[128];
  snprintf(extra, sizeof(extra), ",\"tenant_id\":\"%s\"", a);
  const char *tok_a = sa2_make_jwt(&e.arena, kSa2Rs256, sa2_ct_claims(&e, kSa2OwnSigner, "\"ct1\"", now, 3600, extra), &kSa2TestSigner);
  const char *plain = sa2_make_jwt(&e.arena, kSa2Rs256, sa2_ct_claims(&e, kSa2OwnSigner, "\"ct2\"", now, 3600, ""), &kSa2TestSigner);
  static const char kMismatch[] = "TENANT_ID_MISMATCH : Specified tenant ID does not match the custom token.";
  char body[4096];
  snprintf(body, sizeof(body), "{\"token\":\"%s\",\"returnSecureToken\":true,\"tenantId\":\"%s\"}", tok_a, a);
  CHECK(sac_client(&e, "signInWithCustomToken", body) == 200U);
  CHECK(strcmp(sat_token_tenant(&e, sa2_member(&e, "idToken")), a) == 0);
  snprintf(body, sizeof(body), "{\"token\":\"%s\",\"returnSecureToken\":true,\"tenantId\":\"%s\"}", tok_a, b);
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithCustomToken", body), kMismatch));
  CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, tok_a), kMismatch));
  snprintf(body, sizeof(body), "{\"token\":\"%s\",\"returnSecureToken\":true,\"tenantId\":\"%s\"}", plain, a);
  CHECK(sac_client(&e, "signInWithCustomToken", body) == 500U && sac_has(&e, "\"reason\":\"backendError\""));
  CHECK(sa2_custom_sign_in(&e, plain) == 200U && strcmp(sat_token_tenant(&e, sa2_member(&e, "idToken")), "") == 0);
  /* The account the tenant token made is A's alone. */
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts:lookup"),
                       "{\"localId\":[\"ct1\"]}") == 200U && sac_has(&e, "\"customAuth\":true"));
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "{\"localId\":[\"ct1\"]}") == 200U &&
        !sac_has(&e, "ct1\""));
  sac_close(&e);
}

/* A tenant's own switches (settings program): authentication off, password sign-in off, anonymous sign-up off. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_settings(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *closed = sat_create(&e, "{\"displayName\":\"atb-set-closed\"}");
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", closed, "accounts"),
                       "{\"localId\":\"c1\",\"email\":\"c1@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", sat_password_body(&e, "new@example.com", closed)), "OPERATION_NOT_ALLOWED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "c1@example.com", closed)),
                         "PASSWORD_LOGIN_DISABLED"));
  char anon[128];
  snprintf(anon, sizeof(anon), "{\"returnSecureToken\":true,\"tenantId\":\"%s\"}", closed);
  CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", anon), "ADMIN_ONLY_OPERATION"));
  const char *open = sat_create(&e, "{\"displayName\":\"atb-set-open\",\"allowPasswordSignup\":true,\"enableAnonymousUser\":true}");
  snprintf(anon, sizeof(anon), "{\"returnSecureToken\":true,\"tenantId\":\"%s\"}", open);
  CHECK(sac_client(&e, "signUp", anon) == 200U && strcmp(sat_token_tenant(&e, sa2_member(&e, "idToken")), open) == 0);
  const char *tok = sat_sign_up(&e, "o@example.com", open, NULL);
  CHECK(sac_owner(&e, "PATCH", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", open, ""), "updateMask=disableAuth",
                  "{\"disableAuth\":true}") == 200U && sac_has(&e, "\"disableAuth\":true"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "o@example.com", open)), "TENANT_DISABLED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)), "TOKEN_EXPIRED"));
  /* The project's own switches do not reach the tenant, nor the tenant's the project. */
  (void)sat_sign_up(&e, "proj@example.com", NULL, NULL);
  /* Sign-up while the tenant forbids it (client.permissions.disabledUserSignup). */
  const char *locked = sat_create(&e, "{\"displayName\":\"atb-set-lock\",\"allowPasswordSignup\":true,"
                                      "\"client\":{\"permissions\":{\"disabledUserSignup\":true}}}");
  CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", sat_password_body(&e, "l@example.com", locked)), "ADMIN_ONLY_OPERATION"));
  sac_close(&e);
}

/* The emulator profile: tenants are managed without the switch, and a tenant's accounts are kept apart. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_emulator(void) {
  sac_env_t e;
  sat_open(&e, SAC_EMULATOR);
  const char *a = sat_create(&e, "{\"displayName\":\"emu-a\",\"allowPasswordSignup\":true}");
  const char *tok = sat_sign_up(&e, "e@example.com", a, NULL);
  CHECK(strcmp(sat_token_tenant(&e, tok), a) == 0);
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "e@example.com", NULL)) == 400U);
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "e@example.com", a)) == 200U);
  char phone[256];
  snprintf(phone, sizeof(phone), "{\"tenantId\":\"%s\",\"phoneNumber\":\"+16505550101\"}", a);
  CHECK(sa2_refused_with(&e, sac_client(&e, "sendVerificationCode", phone), "UNSUPPORTED_TENANT_OPERATION"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPhoneNumber", phone), "UNSUPPORTED_TENANT_OPERATION"));

  const char *other = sat_create(&e, "{\"displayName\":\"emu-other\"}");
  char custom[512];
  snprintf(custom, sizeof(custom), "{\"tenantId\":\"%s\",\"token\":\"{\\\"uid\\\":\\\"ct1\\\",\\\"tenant_id\\\":\\\"%s\\\"}\"}", a, other);
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithCustomToken", custom),
                         "TENANT_ID_MISMATCH : Specified tenant ID does not match the custom token."));
  snprintf(custom, sizeof(custom), "{\"tenantId\":\"%s\",\"token\":\"{\\\"uid\\\":\\\"ct1\\\",\\\"tenant_id\\\":\\\"%s\\\"}\"}", a, a);
  CHECK(sac_client(&e, "signInWithCustomToken", custom) == 200U);
  CHECK(strcmp(sat_token_tenant(&e, sa2_member(&e, "idToken")), a) == 0);

  /* Linking an anonymous project user preserves the UID and consumes the code once. */
  CHECK(sac_client(&e, "signUp", "{}") == 200U);
  const char *anon = sa2_member(&e, "localId");
  const char *id = sa2_member(&e, "idToken");
  CHECK(anon[0] && id[0]);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode",
                       "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"upgrade@example.com\",\"returnOobLink\":true}") == 200U);
  char link[4096];
  snprintf(link, sizeof(link), "{\"email\":\"upgrade@example.com\",\"oobCode\":\"%s\",\"idToken\":\"%s\"}", sa2_member(&e, "oobCode"), id);
  CHECK(sac_client(&e, "signInWithEmailLink", link) == 200U);
  CHECK(strcmp(sa2_member(&e, "localId"), anon) == 0 && sac_has(&e, "\"isNewUser\":false"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithEmailLink", link), "INVALID_OOB_CODE"));
  /* The project's account of the same address stays the project's. */
  (void)sat_sign_up(&e, "p@example.com", NULL, NULL);
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", a, ""), "", "") == 200U);
  /* A tenant deleted in this run is refused, never read as the project: clearing it on the emulator's own routes
     leaves the project's accounts, its codes are not listed, and a client call naming it makes nothing. */
  CHECK(sac_req(&e, "DELETE", sat_path(&e, "/emulator/v1/projects/p1", a, "accounts"), "", NULL, "") == 404U &&
        sac_has(&e, "TENANT_NOT_FOUND"));
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "p@example.com", NULL)) == 200U);
  CHECK(sac_client(&e, "sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"p@example.com\"}") == 200U);
  CHECK(sac_req(&e, "GET", sat_path(&e, "/emulator/v1/projects/p1", a, "oobCodes"), "", NULL, "") == 404U && !sac_has(&e, "p@example.com"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", sat_password_body(&e, "n@example.com", a)), "TENANT_DELETED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "p@example.com", a)), "TENANT_DELETED"));
  CHECK(sac_owner_post(&e, sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts:lookup"), "{\"localId\":[\"x\"]}") == 404U &&
        sac_has(&e, "TENANT_NOT_FOUND"));
  /* An Admin operation on the project's path with a body tenant acts in that tenant only (`official_admin_account_handler`). */
  const char *b = sat_create(&e, "{\"displayName\":\"emu-b\"}");
  char create[256];
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts", "{\"localId\":\"same-1\",\"email\":\"sp@example.com\"}") == 200U);
  snprintf(create, sizeof(create), "{\"localId\":\"same-1\",\"email\":\"sb@example.com\",\"tenantId\":\"%s\"}", b);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts", create) == 200U);
  char batch[256];
  snprintf(batch, sizeof(batch), "{\"localIds\":[\"same-1\"],\"force\":true,\"tenantId\":\"%s\"}", b);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchDelete", batch) == 200U);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "{\"localId\":[\"same-1\"]}") == 200U &&
        sac_has(&e, "sp@example.com"));
  snprintf(batch, sizeof(batch), "{\"localId\":[\"same-1\"],\"tenantId\":\"%s\"}", b);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", batch) == 200U && !sac_has(&e, "sb@example.com"));
  sac_close(&e);
  /* Under strict an unknown tenant on the emulator's routes is not found (it is never made). */
  sat_open(&e, SAC_EXACT);
  (void)sat_sign_up(&e, "p@example.com", NULL, NULL);
  CHECK(sac_req(&e, "DELETE", sat_path(&e, "/emulator/v1/projects/p1", "ghost-1", "accounts"), "", NULL, "") == 404U &&
        sac_has(&e, "TENANT_NOT_FOUND"));
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "p@example.com", NULL)) == 200U);
  sac_close(&e);
}

/* What Firestore's verifier asks Auth (`femu_auth_token_tenant_admitted`): no tenant claim, or one naming a tenant that
   exists or was deleted in this run (jwt.rs `verify_firestore_rules_token_of_removed_tenant`), is taken; a tenant
   that never existed, or a claim that is not a string, is not. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_token_claim(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *a = sat_create(&e, "{\"displayName\":\"atb-fs-a\",\"allowPasswordSignup\":true}");
  const char *gone = sat_create(&e, "{\"displayName\":\"atb-fs-gone\",\"allowPasswordSignup\":true}");
  /* The tokens are the tenants' own, and name their tenant. */
  const char *a_tok = sat_sign_up(&e, "fs-a@example.com", a, NULL);
  const char *gone_tok = sat_sign_up(&e, "fs-gone@example.com", gone, NULL);
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", gone, ""), "", "") == 200U);
  femu_json_val_t claims;
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"sub\":\"u\"}"), &e.arena, &claims) == FEMU_JSON_OK);
  CHECK(femu_auth_token_tenant_admitted(&e.svc, &claims, &e.arena));
  CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&e.arena, a_tok).claims), &e.arena, &claims) == FEMU_JSON_OK);
  CHECK(femu_auth_token_tenant_admitted(&e.svc, &claims, &e.arena));
  CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&e.arena, gone_tok).claims), &e.arena, &claims) == FEMU_JSON_OK);
  CHECK(femu_auth_token_tenant_admitted(&e.svc, &claims, &e.arena));
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"sub\":\"u\",\"firebase\":{\"tenant\":\"never-12345\"}}"), &e.arena, &claims) == FEMU_JSON_OK);
  CHECK(!femu_auth_token_tenant_admitted(&e.svc, &claims, &e.arena));
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"sub\":\"u\",\"firebase\":{\"tenant\":7}}"), &e.arena, &claims) == FEMU_JSON_OK);
  CHECK(!femu_auth_token_tenant_admitted(&e.svc, &claims, &e.arena));
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"sub\":\"u\",\"firebase\":{\"tenant\":\"\"}}"), &e.arena, &claims) == FEMU_JSON_OK);
  CHECK(femu_auth_token_tenant_admitted(&e.svc, &claims, &e.arena));
  sac_close(&e);
}

/* Which store a lookup runs in, for every route, body tenantId and ID token (the reference's order: `strict_named_tenant`
   reads a non-string tenantId, then a tenant the token disagrees with, then a named tenant that does not exist;
   `select_store` then refuses a body tenant other than the path's, and the store's token check one of another tenant
   (jwt.rs `TenantRule::Store`)). Every combination is run; the PICT table of the coverage ledger is a subset. */
typedef enum { SAT_R_CLIENT, SAT_R_TENANT_PATH, SAT_R_PROJECT_ADMIN, SAT_R_COUNT } sat_route_t;
typedef enum { SAT_B_ABSENT, SAT_B_EMPTY, SAT_B_A, SAT_B_B, SAT_B_UNKNOWN, SAT_B_DELETED, SAT_B_NUMBER, SAT_B_COUNT } sat_body_t;
typedef enum { SAT_T_PROJECT, SAT_T_A, SAT_T_B, SAT_T_DELETED, SAT_T_COUNT } sat_tok_t;

/* The tenant a value names: 0 the project, 1 a, 2 b, 3 unknown, 4 deleted; -1 none. */
static int sat_body_names(sat_body_t b) {
  static const int kNames[SAT_B_COUNT] = {-1, -1, 1, 2, 3, 4, -1};
  return kNames[b];
}

static int sat_token_names(sat_tok_t t) {
  static const int kNames[SAT_T_COUNT] = {0, 1, 2, 4};
  return kNames[t];
}

/* The refusal message, or NULL for a lookup that finds the token's account. */
static const char *sat_selection_oracle(sat_route_t r, sat_body_t b, sat_tok_t t) {
  if (b == SAT_B_NUMBER) return "INVALID_TENANT_ID";
  int body = sat_body_names(b);
  int token = sat_token_names(t);
  int named = body >= 0 ? body : (r == SAT_R_TENANT_PATH ? 1 : -1);
  if (named >= 0 && token != 0 && named != token) return "TENANT_ID_MISMATCH : Specified tenant ID mismatches with the ID token.";
  if (named < 0 && token != 0 && r == SAT_R_CLIENT) named = token;
  if (named == 3) return "INVALID_TENANT_ID";
  if (named == 4) return "TENANT_DELETED";
  int store;
  if (r == SAT_R_TENANT_PATH) {
    if (body >= 0 && body != 1) return "TENANT_ID_MISMATCH";
    store = 1;
  } else if (r == SAT_R_CLIENT) {
    store = named >= 0 ? named : 0;
  } else {
    store = body >= 0 ? body : 0;
  }
  return store == token ? NULL : "INVALID_ID_TOKEN";
}

static FEMU_TEST_NOINLINE void test_strict_auth_tenants_selection_matrix(void) {
  static const sac_profile_t kProfiles[] = {SAC_STRICT, SAC_EXACT};
  for (size_t p = 0U; p < sizeof(kProfiles) / sizeof(kProfiles[0]); p++) {
    sac_env_t e;
    sat_open(&e, kProfiles[p]);
    const char *ids[5] = {"", NULL, NULL, "nope-12345", NULL};
    ids[1] = sat_create(&e, "{\"displayName\":\"atb-mx-a\",\"allowPasswordSignup\":true}");
    ids[2] = sat_create(&e, "{\"displayName\":\"atb-mx-b\",\"allowPasswordSignup\":true}");
    ids[4] = sat_create(&e, "{\"displayName\":\"atb-mx-d\",\"allowPasswordSignup\":true}");
    static const char *const kEmails[5] = {"mx-p@example.com", "mx-a@example.com", "mx-b@example.com", "", "mx-d@example.com"};
    const char *tokens[5] = {NULL, NULL, NULL, NULL, NULL};
    for (int i = 0; i < 5; i++) {
      if (i != 3) tokens[i] = sat_sign_up(&e, kEmails[i], i == 0 ? NULL : ids[i], NULL);
    }
    CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", ids[4], ""), "", "") == 200U);
    const char *tenant_lookup = sat_path(&e, "/identitytoolkit.googleapis.com/v1/projects/p1", ids[1], "accounts:lookup");
    for (int r = 0; r < SAT_R_COUNT; r++) {
      for (int b = 0; b < SAT_B_COUNT; b++) {
        for (int t = 0; t < SAT_T_COUNT; t++) {
          const char *tok = tokens[sat_token_names((sat_tok_t)t)];
          char body[4096];
          int n = snprintf(body, sizeof(body), "{\"idToken\":\"%s\"", tok);
          int named = sat_body_names((sat_body_t)b);
          if (b == SAT_B_EMPTY) n += snprintf(body + n, sizeof(body) - (size_t)n, ",\"tenantId\":\"\"");
          if (b == SAT_B_NUMBER) n += snprintf(body + n, sizeof(body) - (size_t)n, ",\"tenantId\":7");
          if (named >= 0) n += snprintf(body + n, sizeof(body) - (size_t)n, ",\"tenantId\":\"%s\"", ids[named]);
          (void)snprintf(body + n, sizeof(body) - (size_t)n, "}");
          uint16_t st = r == SAT_R_CLIENT        ? sac_client(&e, "lookup", body)
                        : r == SAT_R_TENANT_PATH ? sac_owner_post(&e, tenant_lookup, body)
                                                 : sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", body);
          const char *want = sat_selection_oracle((sat_route_t)r, (sat_body_t)b, (sat_tok_t)t);
          bool ok = want != NULL ? sa2_refused_with(&e, st, want) : sac_is(&e, st, 200U, kEmails[sat_token_names((sat_tok_t)t)]);
          if (!ok) fprintf(stderr, "selection profile=%zu route=%d body=%d token=%d\n", p, r, b, t);
          CHECK(ok);
        }
      }
    }
    sac_close(&e);
  }
}

/* The tenant's document at its edges (manage program; tenant_document.rs): the password policy written whole and
   answered with its time and the options named, the display name's character classes at each end, an empty or
   one-byte body, a whole replacement without a mask, and each kind of masked path. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_document_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  /* The policy (manage#create-policy, get-policy), and the tenant's sign-up enforcing it. */
  const char *pol = sat_create(&e,
                               "{\"displayName\":\"atb-man-policy\",\"allowPasswordSignup\":true,\"passwordPolicyConfig\":{"
                               "\"passwordPolicyEnforcementState\":\"ENFORCE\",\"passwordPolicyVersions\":[{\"customStrengthOptions\":{"
                               "\"minPasswordLength\":8,\"containsLowercaseCharacter\":true}}]}}");
  /* Member order is not compared (the harness reads both answers in canonical key order). */
  CHECK(sac_has(&e, "\"passwordPolicyConfig\":{") && sac_has(&e, "\"passwordPolicyEnforcementState\":\"ENFORCE\""));
  CHECK(sac_has(&e, "\"minPasswordLength\":8") && sac_has(&e, "\"containsLowercaseCharacter\":true") &&
        !sac_has(&e, "containsUppercaseCharacter") && sac_has(&e, "\"schemaVersion\":1") && sac_has(&e, "\"lastUpdateTime\":\""));
  CHECK(sac_owner(&e, "GET", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", pol, ""), "", "") == 200U);
  CHECK(sac_has(&e, "\"containsLowercaseCharacter\":true") && sac_has(&e, "\"lastUpdateTime\":\""));
  char su[256];
  snprintf(su, sizeof(su), "{\"email\":\"short@example.com\",\"password\":\"ABCDEFGH1\",\"tenantId\":\"%s\"}", pol);
  CHECK(sac_client(&e, "signUp", su) == 400U && sac_has(&e, "PASSWORD_DOES_NOT_MEET_REQUIREMENTS"));
  snprintf(su, sizeof(su), "{\"email\":\"short@example.com\",\"password\":\"abcdefgh1\",\"tenantId\":\"%s\"}", pol);
  CHECK(sac_client(&e, "signUp", su) == 200U);
  /* The project's own sign-up is not the tenant's policy. */
  CHECK(sac_client(&e, "signUp", "{\"email\":\"proj@example.com\",\"password\":\"ABCDEFGH1\"}") == 200U);
  /* Display names at each end of each character class. */
  static const char *const kGood[] = {"abcd", "abcdefghijklmnopqrst", "zZaA09-x", "Zabc", "Aa-0", "a9-z"};
  for (size_t i = 0U; i < sizeof(kGood) / sizeof(kGood[0]); i++) {
    char body[96];
    snprintf(body, sizeof(body), "{\"displayName\":\"%s\"}", kGood[i]);
    uint16_t st = sac_owner(&e, "POST", kSatTenants, "", body);
    CHECK(sac_is(&e, st, 200U, kGood[i]));
  }
  static const char *const kBad[] = {"abc`", "abc{", "abc@", "abc[", "abc/", "abc:", "`abc", "{abc", "@abc", "[abc", "0abc", "9abc"};
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    char body[96];
    snprintf(body, sizeof(body), "{\"displayName\":\"%s\"}", kBad[i]);
    uint16_t st = sac_owner(&e, "POST", kSatTenants, "", body);
    CHECK(sac_is(&e, st, 400U, "INVALID_DISPLAY_NAME"));
  }
  /* An empty body is an empty tenant (no name); a body of one byte is read, and is no message. */
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", kSatTenants, "", ""), 400U, "MISSING_DISPLAY_NAME : Missing tenant with valid display_name.",
                       "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "7") == 400U && sac_has(&e, "Root element must be a message"));
  /* No phone numbers answers none. */
  CHECK(sac_owner(&e, "POST", kSatTenants, "", "{\"displayName\":\"atb-no-phones\",\"testPhoneNumbers\":{}}") == 200U &&
        !sac_has(&e, "testPhoneNumbers"));
  /* Without a mask the strict update replaces the tenant whole, given a valid name (manage#patch-no-mask). */
  const char *whole = sat_create(&e, "{\"displayName\":\"atb-whole\",\"allowPasswordSignup\":true,\"monitoring\":{\"requestLogging\":{\"enabled\":true}}}");
  const char *whole_path = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", whole, "");
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "PATCH", whole_path, "", "{\"enableAnonymousUser\":true}"), 400U,
                       "MISSING_DISPLAY_NAME : Missing tenant with valid display_name.", "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "PATCH", whole_path, "", "{\"displayName\":\"atb-whole2\",\"enableAnonymousUser\":true}") == 200U);
  CHECK(sac_has(&e, "\"displayName\":\"atb-whole2\"") && sac_has(&e, "\"enableAnonymousUser\":true") &&
        !sac_has(&e, "allowPasswordSignup") && !sac_has(&e, "monitoring"));
  /* Masked paths: into a message, a map and an opaque member are written; an unknown leaf, a path below a scalar
     and a read-only member are not. */
  CHECK(sac_owner(&e, "PATCH", whole_path, "updateMask=monitoring.requestLogging.enabled",
                  "{\"monitoring\":{\"requestLogging\":{\"enabled\":true}}}") == 200U);
  CHECK(sac_has(&e, "\"monitoring\":{\"requestLogging\":{\"enabled\":true}}"));
  /* A phone number is no field-mask segment (the project's mask reading). */
  CHECK(sat_v2_refusal(&e,
                       sac_owner(&e, "PATCH", whole_path, "updateMask=testPhoneNumbers.%2B16505550102",
                                 "{\"testPhoneNumbers\":{\"+16505550102\":\"654321\"}}"),
                       400U, "INVALID_ARGUMENT", "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "PATCH", whole_path, "updateMask=mfaConfig.state", "{\"mfaConfig\":{\"state\":\"ENABLED\"}}") == 200U);
  CHECK(sac_is(&e, 200U, 200U, "\"mfaConfig\":{\"state\":\"ENABLED\"}"));
  CHECK(sac_owner(&e, "PATCH", whole_path, "updateMask=displayName.x", "{\"displayName\":\"atb-other\"}") == 200U &&
        sac_has(&e, "\"displayName\":\"atb-whole2\""));
  CHECK(sac_owner(&e, "PATCH", whole_path, "updateMask=monitoring.nope", "{\"monitoring\":{}}") == 200U &&
        sac_has(&e, "\"monitoring\":{\"requestLogging\":{\"enabled\":true}}"));
  CHECK(sac_owner(&e, "PATCH", whole_path, "updateMask=name,displayName", "{\"name\":\"projects/x/tenants/y\",\"displayName\":\"atb-whole3\"}") ==
        200U);
  CHECK(sac_has(&e, "\"displayName\":\"atb-whole3\"") && sac_has(&e, whole));
  sac_close(&e);
}

/* The number of tenants a list answer holds (the answer must be JSON), and its `nextPageToken` in `*out_token`. */
static int sat_list(sac_env_t *e, const char *query, const char **out_token) {
  uint16_t st = sac_owner(e, "GET", kSatTenants, query, "");
  CHECK(st == 200U);
  femu_json_val_t v;
  if (femu_json_parse(e->c.body, &e->arena, &v) != FEMU_JSON_OK || v.kind != FEMU_JSON_OBJECT) return -1;
  const femu_json_val_t *list = femu_json_object_get(&v, femu_slice_from_cstr("tenants"));
  const femu_json_val_t *next = femu_json_object_get(&v, femu_slice_from_cstr("nextPageToken"));
  if (out_token != NULL) *out_token = next != NULL && next->kind == FEMU_JSON_STRING ? sa2_cstr(&e->arena, next->u.str_val) : NULL;
  if (list == NULL) return 0;
  return list->kind == FEMU_JSON_ARRAY ? (int)list->u.array_val.count : -1;
}

/* Generated IDs (store.rs `generated_tenant_id`), page sizes and page tokens. The emulator profile takes any display
   name, so it shows which names give a name-based ID; 1001 tenants show the page size's bounds. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_list_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_EMULATOR);
  static const struct {
    const char *display;
    bool named;
  } kIds[] = {{"abc", false}, {"abcd", true}, {"abcdefghijklmnopqrst", true}, {"abcdefghijklmnopqrstu", false}, {"1abc", false},
              {"a0b9", true},  {"zZaA", true}, {"abc{", false}, {"abc`", false}, {"abc@", false}, {"abc[", false},
              {"abc/", false}, {"abc:", false}, {"a-09", true}, {"Zz-z", true}};
  for (size_t i = 0U; i < sizeof(kIds) / sizeof(kIds[0]); i++) {
    char body[96], want[96];
    snprintf(body, sizeof(body), "{\"displayName\":\"%s\"}", kIds[i].display);
    const char *id = sat_create(&e, body);
    if (kIds[i].named) {
      snprintf(want, sizeof(want), "%s-", kIds[i].display);
      CHECK(strncmp(id, want, strlen(want)) == 0 && strlen(id) == strlen(want) + 5U);
    } else {
      snprintf(want, sizeof(want), "fireemu-%020zu", i + 1U);
      CHECK(strcmp(id, want) == 0);
    }
    /* Every generated ID reads back. */
    CHECK(sac_owner(&e, "GET", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", id, ""), "", "") == 200U);
  }
  const size_t made = sizeof(kIds) / sizeof(kIds[0]);
  for (size_t i = made; i < 1001U; i++) (void)sat_create(&e, "{}");
  static const struct {
    const char *query;
    int count;
  } kSizes[] = {{"pageSize=1", 1},
                {"pageSize=9", 9},
                {"pageSize=10", 10},
                {"pageSize=19", 19},
                {"pageSize=999", 999},
                {"pageSize=1000", 1000},
                {"pageSize=1001", 1000},
                {"pageSize=0", 20},
                {"pageSize=-1", 20},
                {"pageSize=5x", 20},
                {"pageSize=%2B5", 5},
                {"pageSize=+5", 20},
                {"pageSize=5%20", 20},
                {"pageSize=9223372036854775807", 1000},
                {"pageSize=9223372036854775808", 20},
                {"pageSize=18446744073709551615", 20},
                {"pageSize=18446744073709551616", 20},
                {"pageSize=00000000000000000005", 5},
                {"pageSize=000000000000000000005", 5},
                {"", 20}};
  for (size_t i = 0U; i < sizeof(kSizes) / sizeof(kSizes[0]); i++) {
    int n = sat_list(&e, kSizes[i].query, NULL);
    if (n != kSizes[i].count) fprintf(stderr, "list %s: %d, want %d\n", kSizes[i].query, n, kSizes[i].count);
    CHECK(n == kSizes[i].count);
  }
  /* The token names the last ID listed, as hex. */
  const char *token = NULL;
  CHECK(sat_list(&e, "pageSize=2", &token) == 2 && token != NULL);
  femu_json_val_t page;
  CHECK(femu_json_parse(e.c.body, &e.arena, &page) == FEMU_JSON_OK);
  const femu_json_val_t *second = &femu_json_object_get(&page, femu_slice_from_cstr("tenants"))->u.array_val.items[1];
  femu_slice_t name = femu_json_object_get(second, femu_slice_from_cstr("name"))->u.str_val;
  const char *last = strrchr(sa2_cstr(&e.arena, name), '/') + 1;
  char want_token[128] = "t";
  for (size_t i = 0U; last[i] != '\0' && 2U * i + 3U < sizeof(want_token); i++) {
    snprintf(want_token + 1U + 2U * i, 3U, "%02x", (unsigned)(uint8_t)last[i]);
  }
  CHECK(strcmp(token, want_token) == 0);
  sac_close(&e);

  /* Page tokens under strict: hex digits at each end of their classes are read, anything else lists nothing. */
  sat_open(&e, SAC_EXACT);
  (void)sat_create(&e, "{\"displayName\":\"Atb-Tok\"}");
  (void)sat_create(&e, "{\"displayName\":\"atb-tok\"}");
  static const struct {
    const char *token;
    int count;
  } kTokens[] = {{"t4a", 1}, {"t00", 2}, {"t0a", 2}, {"t417G", 0}, {"t30", 2}, {"t40", 2}, {"t39", 2}, {"t3f", 2}, {"t4f", 1}, {"t4g", 0}, {"t4/", 0}, {"t4:", 0}, {"t4`", 0}, {"t", 2}};
  for (size_t i = 0U; i < sizeof(kTokens) / sizeof(kTokens[0]); i++) {
    char query[64];
    snprintf(query, sizeof(query), "pageToken=%s", kTokens[i].token);
    int n = sat_list(&e, query, NULL);
    if (n != kTokens[i].count) fprintf(stderr, "token %s: %d, want %d\n", kTokens[i].token, n, kTokens[i].count);
    CHECK(n == kTokens[i].count);
  }
  /* Two pages of one: the second starts after the first's last ID exactly. */
  CHECK(sat_list(&e, "pageSize=%2B1", &token) == 1 && token != NULL && sac_has(&e, "tenants/Atb-Tok-"));
  char query[160];
  snprintf(query, sizeof(query), "pageSize=000000000000000000001&pageToken=%s", token);
  CHECK(sat_list(&e, query, &token) == 1 && sac_has(&e, "tenants/atb-tok-") && token == NULL);
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_strict_auth_tenants_list_duplicates(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sac_env_t e;
    sat_open(&e, strict ? SAC_EXACT : SAC_EMULATOR);
    (void)sat_create(&e, "{\"displayName\":\"Aaa-tenant\"}");
    (void)sat_create(&e, "{\"displayName\":\"Bbb-tenant\"}");
    (void)sat_create(&e, "{\"displayName\":\"Ccc-tenant\"}");
    const char *first = NULL;
    CHECK(sat_list(&e, "pageSize=1&pageSize=2", &first) == 2 && first != NULL);
    CHECK(sac_has(&e, "tenants/Aaa-tenant-") && sac_has(&e, "tenants/Bbb-tenant-"));
    CHECK(sat_list(&e, "pageSize=1&%70ageSize=2&pageSize", NULL) == 3);
    CHECK(sat_list(&e, "pageSize=1&pageSize=bogus", NULL) == 3);
    CHECK(sat_list(&e, "pageSize=1&pageSiz%", NULL) == 1);
    CHECK(sat_list(&e, "pageSize=1&pageSiz%65=2&", NULL) == 2);
    CHECK(sat_list(&e, "pageSize=1&pageSiz%6", NULL) == 1);
    CHECK(sat_list(&e, "pageSize=1&pageSize=2&", NULL) == 2);

    const char *second = NULL;
    CHECK(sat_list(&e, "pageSize=1", &second) == 1 && second != NULL);
    char query[448];
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%s&%%70ageToken=%s", second, first);
    CHECK(sat_list(&e, query, NULL) == 1 && sac_has(&e, "tenants/Ccc-tenant-"));
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%s&pageToken=", first);
    CHECK(sat_list(&e, query, NULL) == 1 && sac_has(&e, "tenants/Aaa-tenant-"));
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%s&pageT%%7Gken=", first);
    CHECK(sat_list(&e, query, NULL) == 1 && sac_has(&e, "tenants/Ccc-tenant-"));
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%s&pageToken=zzzz", second);
    CHECK(sat_list(&e, query, NULL) == 0);
    CHECK(sat_list(&e, "pageToken=%7A%", NULL) == 0);
    CHECK(sat_list(&e, "pageToken=%FF", NULL) == 0);
    CHECK(sat_list(&e, "pageToken=%E2%82%", NULL) == 0);
    CHECK(sat_list(&e, "pageToken=%G0%7A", NULL) == (strict ? 0 : 3));
    snprintf(query, sizeof(query), "pageToken=%s&pageToken=%%7A%%G0", second);
    CHECK(sat_list(&e, query, NULL) == 0);
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%%74%s", first + 1U);
    CHECK(sat_list(&e, query, NULL) == 1 && sac_has(&e, "tenants/Ccc-tenant-"));
    char uppercase[128], mixed[128];
    size_t first_len = strlen(first);
    CHECK(first_len < sizeof(uppercase));
    memcpy(uppercase, first, first_len + 1U);
    memcpy(mixed, first, first_len + 1U);
    size_t letters = 0U;
    for (size_t i = 1U; i < first_len; i++) {
      if (first[i] < 'a' || first[i] > 'f') continue;
      uppercase[i] = (char)(first[i] - ('a' - 'A'));
      if (letters++ == 0U) mixed[i] = uppercase[i];
    }
    CHECK(letters >= 2U);
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%s", uppercase);
    CHECK(sat_list(&e, query, NULL) == 1 && sac_has(&e, "tenants/Ccc-tenant-"));
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%s&pageToken=%s", second, mixed);
    CHECK(sat_list(&e, query, NULL) == 1 && sac_has(&e, "tenants/Ccc-tenant-"));
    uppercase[0] = 'T';
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%s", uppercase);
    CHECK(sat_list(&e, query, NULL) == 0);

#define SAT_DUP_FILL "&x=1&x=1&x=1&x=1&x=1&x=1&x=1&x=1"
    snprintf(query, sizeof(query), "pageSize=1&pageToken=%s"
             SAT_DUP_FILL SAT_DUP_FILL SAT_DUP_FILL SAT_DUP_FILL
             "&pageToken&pageSize=2", first);
#undef SAT_DUP_FILL
    CHECK(sat_list(&e, query, NULL) == 2 && sac_has(&e, "tenants/Aaa-tenant-") && sac_has(&e, "tenants/Bbb-tenant-"));
    sac_close(&e);
  }
}

/* The route forms that carry a tenant (identity_toolkit.rs `select_store`): the legacy relying party, the host-less
   Secure Token path, the v2 MFA routes, the session cookie on the project's and the tenant's path, and the client's
   password policy. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_route_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *a = sat_create(&e, "{\"displayName\":\"atb-route-a\",\"allowPasswordSignup\":true,\"passwordPolicyConfig\":{"
                                 "\"passwordPolicyEnforcementState\":\"ENFORCE\",\"passwordPolicyVersions\":[{\"customStrengthOptions\":{"
                                 "\"minPasswordLength\":9}}]}}");
  const char *rt = NULL;
  const char *tok = sat_sign_up(&e, "r@example.com", a, &rt);
  /* A v2 MFA route with the tenant's token runs in the tenant (its token is not refused as another tenant's). */
  char mfa[4096];
  snprintf(mfa, sizeof(mfa), "{\"idToken\":\"%s\",\"phoneEnrollmentInfo\":{\"phoneNumber\":\"+16505550101\"}}", tok);
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start", "key=fake-api-key", NULL, mfa) != 0U);
  CHECK(!sac_has(&e, "INVALID_ID_TOKEN"));
  /* The session cookie: on the project's path in the ID token's tenant (credentials#cookie-in-project), and on the
     tenant's path. */
  char cookie[4096];
  snprintf(cookie, sizeof(cookie), "{\"idToken\":\"%s\",\"validDuration\":\"3600\"}", tok);
  uint16_t st = sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie", cookie);
  CHECK(sac_is(&e, st, 200U, "\"sessionCookie\":\""));
  char tenant_cookie[160];
  snprintf(tenant_cookie, sizeof(tenant_cookie), "/identitytoolkit.googleapis.com/v1/projects/p1/tenants/%s:createSessionCookie", a);
  st = sac_owner_post(&e, tenant_cookie, cookie);
  CHECK(sac_is(&e, st, 200U, "\"sessionCookie\":\""));
  static const char *const roots[] = {"/identitytoolkit.googleapis.com/v1/projects/p1", "/v1/projects/p1"};
  for (size_t i = 0U; i < 2U; i++) {
    char path[160];
    snprintf(path, sizeof(path), "%s/:createSessionCookie", roots[i]);
    CHECK(sac_is(&e, sac_owner_post(&e, path, cookie), 200U, "\"sessionCookie\":\""));
    CHECK(sac_is(&e, sac_owner_post(&e, sat_path(&e, roots[i], a, ":createSessionCookie"), cookie), 200U, "\"sessionCookie\":\""));
  }
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/projects/p1/:createSessionCookie", "key=k", NULL, cookie) == 401U);
  /* The client's password policy of the tenant, and of a tenant that does not exist (the v2 shape). */
  char q[160];
  snprintf(q, sizeof(q), "key=fake-api-key&tenantId=%s", a);
  st = sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/passwordPolicy", q, NULL, "");
  CHECK(sac_is(&e, st, 200U, "\"minPasswordLength\":9"));
  CHECK(sat_v2_refusal(&e, sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/passwordPolicy", "key=fake-api-key&tenantId=nope-12345", NULL, ""),
                       400U, "INVALID_TENANT_ID", "INVALID_ARGUMENT"));
  /* A tenantId of one character names a tenant (that does not exist). */
  CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", sat_password_body(&e, "one@example.com", "x")), "INVALID_TENANT_ID"));
  /* The tenant's switches: a disabled tenant refuses a refresh in the Secure Token's shape, a sign-in in the Identity
     Toolkit's, and the v2 MFA finalize; email-link sign-in off refuses the link. */
  CHECK(sac_owner(&e, "PATCH", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", a, ""), "updateMask=disableAuth",
                  "{\"disableAuth\":true}") == 200U);
  CHECK(sat_v2_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, rt)), 400U, "TENANT_DISABLED", "INVALID_ARGUMENT"));
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "r@example.com", a)) == 400U && sac_has(&e, "\"errors\":[") &&
        sac_has(&e, "TENANT_DISABLED"));
  char fin[256];
  snprintf(fin, sizeof(fin), "{\"mfaPendingCredential\":\"x\",\"phoneVerificationInfo\":{\"sessionInfo\":\"s\",\"code\":\"1\"},\"tenantId\":\"%s\"}", a);
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize", "key=fake-api-key", NULL, fin) == 400U &&
        sac_has(&e, "TENANT_DISABLED"));
  const char *nolink = sat_create(&e, "{\"displayName\":\"atb-nolink\",\"allowPasswordSignup\":true}");
  snprintf(fin, sizeof(fin), "{\"email\":\"l@example.com\",\"oobCode\":\"x\",\"tenantId\":\"%s\"}", nolink);
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithEmailLink", fin), "OPERATION_NOT_ALLOWED"));
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "nobody@example.com", nolink)) == 400U && sac_has(&e, "\"errors\":["));
  sac_close(&e);

  /* The emulator profile's session cookie on the project's path takes the body's tenant (`official_admin_account_handler`). */
  sat_open(&e, SAC_EMULATOR);
  const char *b = sat_create(&e, "{\"displayName\":\"emu-route-b\",\"allowPasswordSignup\":true}");
  const char *rt_b = NULL;
  const char *tok_b = sat_sign_up(&e, "eb@example.com", b, &rt_b);
  /* The host-less Secure Token path (served by the emulator profile) renews in the tenant of the token. */
  st = sac_req(&e, "POST", "/v1/token", "key=fake-api-key", NULL, sa2_refresh_body(&e, rt_b));
  CHECK(sac_is(&e, st, 200U, "\"id_token\""));
  snprintf(cookie, sizeof(cookie), "{\"idToken\":\"%s\",\"validDuration\":\"3600\",\"tenantId\":\"%s\"}", tok_b, b);
  st = sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie", cookie);
  CHECK(sac_is(&e, st, 200U, "\"sessionCookie\":\""));
  sac_close(&e);
}

/* What the tenants keep in the project's store: a tenant's own keys never include its configuration, a tenant of
   many accounts keeps them all, the project's wipe keeps every tenant and the creation sequence, and incarnations of
   two digits renew. */
static FEMU_TEST_NOINLINE void test_strict_auth_tenants_store_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *a = sat_create(&e, "{\"displayName\":\"atb-store-a\",\"allowPasswordSignup\":true}");
  for (int i = 0; i < 12; i++) {
    char email[64];
    snprintf(email, sizeof(email), "s%d@example.com", i);
    (void)sat_sign_up(&e, email, a, NULL);
  }
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "s0@example.com", a)) == 200U);
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "s11@example.com", a)) == 200U);
  static const char *const kConfigKeys[] = {"cfg/doc", "cfg/project", "cfg/mfa"};
  for (size_t i = 0U; i < sizeof(kConfigKeys) / sizeof(kConfigKeys[0]); i++) {
    char key[128];
    snprintf(key, sizeof(key), "tn/%s/%s", a, kConfigKeys[i]);
    femu_slice_t v;
    CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr(key), &v));
  }
  /* The project's wipe (the emulator's account reset) keeps the tenants, their accounts and the sequence. */
  CHECK(sac_req(&e, "DELETE", "/emulator/v1/projects/p1/accounts", "", NULL, "") == 200U);
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "s5@example.com", a)) == 200U);
  CHECK(sac_owner(&e, "GET", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", a, ""), "", "") == 200U);
  for (int i = 2; i <= 19; i++) {
    char body[64];
    snprintf(body, sizeof(body), "{\"displayName\":\"atb-seq-%d\",\"allowPasswordSignup\":true}", i);
    const char *id = sat_create(&e, body);
    if (i != 10 && i != 19) continue;
    femu_slice_t tenant = femu_slice_from_cstr(id);
    CHECK(auth_tenant_live_matches(&e.svc.auth_store, tenant, (uint64_t)i));
    CHECK(!auth_tenant_live_matches(&e.svc.auth_store, tenant, (uint64_t)i - 1U));
    /* Incarnations 10 and 19 (their digits at each end of the class) renew in their tenant. */
    const char *rt = NULL;
    char email[64];
    snprintf(email, sizeof(email), "seq%d@example.com", i);
    (void)sat_sign_up(&e, email, id, &rt);
    char inc[16];
    snprintf(inc, sizeof(inc), ".%d.rt.", i);
    CHECK(strstr(rt, inc) != NULL);
    CHECK(sa2_token(&e, sa2_refresh_body(&e, rt)) == 200U);
  }
  sac_close(&e);
}
