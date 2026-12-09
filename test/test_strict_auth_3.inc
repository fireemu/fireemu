/* Strict-profile compatibility of Auth, third unit: tenant bookkeeping across a reset and a restore, imported
   password hashes (`accounts:batchCreate` with a `hashAlgorithm`), and the remaining AUTH-ACCOUNT rows.
   test/test_main.c includes this file after test_strict_auth_tenants.inc, whose `sac_*`, `sa2_*` and `sat_*` helpers
   it shares; each suite is listed in FEMU_TEST_SUITES_STRICT_AUTH_3 and in test/suites/65-strict-auth-3.suite. */

#define FEMU_TEST_SUITES_STRICT_AUTH_3(X) \
  X(test_strict_auth_3_reset_keeps_tenant_history) \
  X(test_strict_auth_3_restore_keeps_tenant_history)

static const char kSa3Project[] = "/identitytoolkit.googleapis.com/v1/projects/p1";

static void sa3_allow_tenants(sac_env_t *e) {
  CHECK(sac_owner(e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config",
                  "updateMask=multiTenant.allowTenants", "{\"multiTenant\":{\"allowTenants\":true}}") == 200U);
}

/* An account `uid` with a password in `tenant`, made by the owner; returns its ID token after a sign-in. */
static const char *sa3_victim(sac_env_t *e, const char *tenant, const char *uid, const char *email, const char **out_refresh) {
  char body[256];
  snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"email\":\"%s\",\"password\":\"password123\"}", uid, email);
  uint16_t st = sac_owner_post(e, sat_path(e, kSa3Project, tenant, "accounts"), body);
  if (st != 200U) fprintf(stderr, "admin create: %u %.*s\n", (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  CHECK(st == 200U);
  CHECK(sac_client(e, "signInWithPassword", sat_password_body(e, email, tenant)) == 200U);
  if (out_refresh != NULL) *out_refresh = sa2_member(e, "refreshToken");
  return sa2_member(e, "idToken");
}

/* A reset forgets tenants but neither the creation sequence nor the tenants deleted in this run (the reference's
   `apply_default_scope_reset` retains `next_tenant_id` and `deleted_tenants`, store.rs 7460-7560): an ID is never
   handed out twice, so a token of an earlier tenant never names a later one. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_reset_keeps_tenant_history(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *gone = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *live = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *gone_rt = NULL, *live_rt = NULL;
  const char *gone_tok = sa3_victim(&e, gone, "victim", "v@example.com", &gone_rt);
  const char *live_tok = sa3_victim(&e, live, "victim", "v@example.com", &live_rt);
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", gone, ""), "", "") == 200U);

  femu_services_reset_all(&e.svc);
  sa3_allow_tenants(&e);
  CHECK(sac_owner(&e, "GET", kSatTenants, "", "") == 200U && sac_body_is(&e, "{}"));

  /* The same display name twice more: neither earlier ID comes back, and the same account is made in both. */
  for (int i = 0; i < 2; i++) {
    const char *fresh = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
    CHECK(strcmp(fresh, gone) != 0 && strcmp(fresh, live) != 0);
    (void)sa3_victim(&e, fresh, "victim", "v@example.com", NULL);
  }
  /* The tenant deleted before the reset is still a deleted one; the one the reset removed is unknown. */
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, NULL)), "TENANT_DELETED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, gone)), "TENANT_DELETED"));
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, gone_rt)), "TENANT_DELETED"));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, live_tok, NULL)) == 400U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, live_tok, live)), "INVALID_TENANT_ID"));
  CHECK(sa2_token(&e, sa2_refresh_body(&e, live_rt)) == 400U);
  sac_close(&e);

  /* The emulator profile's generated IDs are the sequence itself. */
  sat_open(&e, SAC_EMULATOR);
  const char *first = sat_create(&e, "{}");
  CHECK(strcmp(first, "fireemu-00000000000000000001") == 0);
  femu_services_reset_all(&e.svc);
  CHECK(strcmp(sat_create(&e, "{}"), "fireemu-00000000000000000002") == 0);
  femu_services_reset_all(&e.svc);
  femu_services_reset_all(&e.svc);
  CHECK(strcmp(sat_create(&e, "{}"), "fireemu-00000000000000000003") == 0);
  sac_close(&e);
}

/* A restore brings back the tenants of the checkpoint, and likewise neither rewinds the sequence nor forgets a
   deletion: a tenant made and deleted after the checkpoint stays deleted, and its ID is not made again. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_restore_keeps_tenant_history(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *kept = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *kept_rt = NULL;
  const char *kept_tok = sa3_victim(&e, kept, "victim", "v@example.com", &kept_rt);
  CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  const char *gone = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *late = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *gone_rt = NULL, *late_rt = NULL;
  const char *gone_tok = sa3_victim(&e, gone, "victim", "v@example.com", &gone_rt);
  const char *late_tok = sa3_victim(&e, late, "victim", "v@example.com", &late_rt);
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", gone, ""), "", "") == 200U);
  /* The checkpoint's tenant is deleted after it too: the restore revives it with the checkpoint's accounts. */
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", kept, ""), "", "") == 200U);

  CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  for (int i = 0; i < 2; i++) {
    const char *fresh = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
    CHECK(strcmp(fresh, gone) != 0 && strcmp(fresh, late) != 0 && strcmp(fresh, kept) != 0);
    (void)sa3_victim(&e, fresh, "victim", "v@example.com", NULL);
  }
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, NULL)), "TENANT_DELETED"));
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, gone_rt)), "TENANT_DELETED"));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, late_tok, NULL)) == 400U);
  CHECK(sa2_token(&e, sa2_refresh_body(&e, late_rt)) == 400U);
  /* The revived tenant is the checkpoint's incarnation: its own tokens work again. */
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, kept_tok, NULL)) == 200U);
  CHECK(sa2_token(&e, sa2_refresh_body(&e, kept_rt)) == 200U);
  sac_close(&e);
}
