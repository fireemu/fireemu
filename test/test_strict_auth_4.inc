/* Strict-profile compatibility of Auth, fourth unit: the findings of the security review of the third unit (the
   tenant history when a write of it fails, a tenant deleted after a checkpoint and restored, the work of one imported
   hash, refresh token tampering, batchCreate's tenant boundary, imported keys in answers).
   test/test_main.c includes this file after test_strict_auth_3.inc, whose `sac_*`, `sa2_*`, `sat_*` and `sa3_*`
   helpers it shares; each suite is listed in FEMU_TEST_SUITES_STRICT_AUTH_4 and in
   test/suites/64-strict-auth-4.suite. */

#define FEMU_TEST_SUITES_STRICT_AUTH_4(X) \
  X(test_strict_auth_4_history_write_failure) \
  X(test_strict_auth_4_session_epoch)         \
  X(test_strict_auth_4_restore_revives_tenant)

/* Declared in native/services/femu_auth_tenant.c for test builds: the n-th write of the tenant history from now and
   every one after it fail, as allocations do once memory is out (0: none). */
void femu_auth_tenant_debug_fail_history_write(size_t nth);

static const char kSa4Tenant[] = "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}";
static const char kSa4TenantsV2[] = "/identitytoolkit.googleapis.com/v2/projects/p1";

static void sa4_delete_tenant(sac_env_t *e, const char *id) {
  CHECK(sac_owner(e, "DELETE", sat_path(e, kSa4TenantsV2, id, ""), "", "") == 200U);
}

/* Whether `id` is none of the `count` IDs in `seen`; it is added to them. */
static bool sa4_fresh_id(const char **seen, size_t *count, const char *id) {
  for (size_t i = 0U; i < *count; i++) {
    if (strcmp(seen[i], id) == 0) return false;
  }
  seen[(*count)++] = id;
  return true;
}

/* S1 of the review: a reset or a restore whose history cannot be written changes nothing and says so, at whichever
   write memory runs out (the sequence, a deletion, a tenant that disappears, one an earlier reset removed). No ID
   comes back afterwards and no earlier token is taken. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_history_write_failure(void) {
  sac_env_t e;
  /* The emulator profile's IDs are the sequence itself: a sequence that went back would repeat one. */
  sat_open(&e, SAC_EMULATOR);
  const char *first = sat_create(&e, "{}");
  CHECK(strcmp(first, "fireemu-00000000000000000001") == 0);
  femu_auth_tenant_debug_fail_history_write(1U);
  CHECK(!femu_services_reset_all(&e.svc));
  femu_auth_tenant_debug_fail_history_write(0U);
  CHECK(strcmp(sat_create(&e, "{}"), "fireemu-00000000000000000002") == 0);
  CHECK(femu_services_reset_all(&e.svc));
  CHECK(strcmp(sat_create(&e, "{}"), "fireemu-00000000000000000003") == 0);
  sac_close(&e);

  for (int restore = 0; restore < 2; restore++) {
    sat_open(&e, SAC_EXACT);
    const char *seen[64];
    size_t seen_count = 0U;
    /* A tenant an earlier reset removed, so that every kind of record is in the history. */
    const char *earlier = sat_create(&e, kSa4Tenant);
    CHECK(sa4_fresh_id(seen, &seen_count, earlier));
    CHECK(femu_services_reset_all(&e.svc));
    sa3_allow_tenants(&e);
    if (restore) CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    const char *gone = sat_create(&e, kSa4Tenant);
    const char *live = sat_create(&e, kSa4Tenant);
    CHECK(sa4_fresh_id(seen, &seen_count, gone) && sa4_fresh_id(seen, &seen_count, live));
    const char *gone_rt = NULL, *live_rt = NULL;
    const char *gone_tok = sa3_victim(&e, gone, "victim", "v@example.com", &gone_rt);
    const char *live_tok = sa3_victim(&e, live, "victim", "v@example.com", &live_rt);
    sa4_delete_tenant(&e, gone);

    /* Memory runs out at the first write, then at the second, ...: every attempt before the one that has enough
       fails whole. */
    size_t failures = 0U;
    bool done = false;
    for (size_t nth = 1U; nth <= 16U && !done; nth++) {
      femu_auth_tenant_debug_fail_history_write(nth);
      done = restore ? femu_services_restore(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK : femu_services_reset_all(&e.svc);
      femu_auth_tenant_debug_fail_history_write(0U);
      if (done) break;
      failures++;
      /* Nothing changed: the tenant and its sessions are as they were, the deleted one is still deleted, and the
         next ID is a new one. */
      CHECK(sac_client(&e, "lookup", sat_token_body(&e, live_tok, NULL)) == 200U);
      CHECK(sa2_token(&e, sa2_refresh_body(&e, live_rt)) == 200U);
      CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, NULL)), "TENANT_DELETED"));
      if (failures > 2U) continue; /* (each one adds a record, so the writes would outrun `nth`) */
      const char *between = sat_create(&e, kSa4Tenant);
      CHECK(sa4_fresh_id(seen, &seen_count, between));
      sa4_delete_tenant(&e, between);
    }
    CHECK(done);
    /* The sequence, the deletion, the tenant that disappears, the earlier one and the two made in between: a failure
       at each. */
    CHECK(failures == 6U);
    if (!restore) sa3_allow_tenants(&e);
    for (int i = 0; i < 3; i++) {
      const char *fresh = sat_create(&e, kSa4Tenant);
      CHECK(sa4_fresh_id(seen, &seen_count, fresh));
      (void)sa3_victim(&e, fresh, "victim", "v@example.com", NULL);
    }
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, NULL)), "TENANT_DELETED"));
    CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, gone_rt)), "TENANT_DELETED"));
    CHECK(sac_client(&e, "lookup", sat_token_body(&e, live_tok, NULL)) == 400U);
    CHECK(sac_client(&e, "lookup", sat_token_body(&e, live_tok, live)) == 400U);
    CHECK(sa2_token(&e, sa2_refresh_body(&e, live_rt)) == 400U);
    sac_close(&e);
  }

  /* A restore of a checkpoint that is not there fails before anything is staged. */
  sat_open(&e, SAC_EXACT);
  const char *kept = sat_create(&e, kSa4Tenant);
  CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("none")) == FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND);
  CHECK(sac_owner(&e, "GET", sat_path(&e, kSa4TenantsV2, kept, ""), "", "") == 200U);
  sac_close(&e);
}

/* The `firebase.fireemu_session_epoch` of ID token `tok` (NULL when it has none). */
static const char *sa4_token_epoch(sac_env_t *e, const char *tok) {
  femu_json_val_t claims;
  CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&e->arena, tok).claims), &e->arena, &claims) == FEMU_JSON_OK);
  const femu_json_val_t *fb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *v = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? femu_json_object_get(fb, femu_slice_from_cstr("fireemu_session_epoch")) : NULL;
  return v != NULL && v->kind == FEMU_JSON_STRING ? sa2_cstr(&e->arena, v->u.str_val) : NULL;
}

/* `tok`'s claims with the first occurrence of `from` replaced by `to`, as an unsigned token. */
static const char *sa4_retoken(sac_env_t *e, const char *tok, const char *from, const char *to) {
  const char *claims = sa2_jwt(&e->arena, tok).claims;
  const char *at = strstr(claims, from);
  CHECK(at != NULL);
  size_t cap = strlen(claims) + strlen(to) + 1U;
  char *out = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "%.*s%s%s", (int)(at - claims), claims, to, at + strlen(from));
  return sa2_make_jwt(&e->arena, "{\"alg\":\"none\",\"typ\":\"JWT\"}", out, NULL);
}

static bool sa4_callable(sac_env_t *e, const char *tok) {
  femu_slice_t uid;
  femu_json_val_t claims;
  return femu_auth_verify_callable_token(&e->svc, femu_slice_from_cstr("p1"), femu_slice_from_cstr(tok), e->c.now, &e->arena, &uid, &claims);
}

static bool sa4_admitted(sac_env_t *e, const char *tok) {
  femu_json_val_t claims;
  CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&e->arena, tok).claims), &e->arena, &claims) == FEMU_JSON_OK);
  return femu_auth_token_tenant_admitted(&e->svc, &claims, &e->arena);
}

static void sa4_admin_create(sac_env_t *e, const char *tenant, const char *uid, const char *email) {
  char body[256];
  snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"email\":\"%s\",\"password\":\"password123\"}", uid, email);
  CHECK(sac_owner_post(e, tenant != NULL ? sat_path(e, kSa3Project, tenant, "accounts") : "/identitytoolkit.googleapis.com/v1/projects/p1/accounts", body) == 200U);
}

/* A strict ID token names the session epoch it was issued in (jwt.rs `validate_token_claims`, `WrongSessionEpoch`;
   store.rs `clear` and `restore_into` start another): after a reset or a restore it is refused although its account
   is there again, by Identity Toolkit, by the callable verifier and for Firestore's tenant check. The epochs of the
   project, of a tenant and of another tenant differ. The emulator profile's tokens carry no epoch. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_session_epoch(void) {
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  const char *a = sat_create(&e, kSa4Tenant);
  const char *b = sat_create(&e, kSa4Tenant);
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  const char *tok = sa2_member(&e, "idToken");
  const char *a_tok = sa3_victim(&e, a, "victim", "v@example.com", NULL);
  const char *b_tok = sa3_victim(&e, b, "victim", "v@example.com", NULL);
  const char *epoch = sa4_token_epoch(&e, tok);
  const char *a_epoch = sa4_token_epoch(&e, a_tok);
  const char *b_epoch = sa4_token_epoch(&e, b_tok);
  CHECK(epoch != NULL && a_epoch != NULL && b_epoch != NULL);
  CHECK(strlen(epoch) == 64U && strspn(epoch, "0123456789abcdef") == 64U);
  CHECK(strcmp(epoch, a_epoch) != 0 && strcmp(epoch, b_epoch) != 0 && strcmp(a_epoch, b_epoch) != 0);
  /* The same session issues the same epoch again. */
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  CHECK(strcmp(sa4_token_epoch(&e, sa2_member(&e, "idToken")), epoch) == 0);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)) == 200U && sa4_callable(&e, tok));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, a_tok, NULL)) == 200U && sa4_admitted(&e, a_tok));

  /* A token without the epoch, with another tenant's, or with one that differs in its last or first digit. */
  char changed[65];
  const char *forged[4];
  forged[0] = sa4_retoken(&e, tok, ",\"fireemu_session_epoch\":\"", ",\"other\":\"");
  forged[1] = sa4_retoken(&e, tok, epoch, a_epoch);
  memcpy(changed, epoch, 65U);
  changed[63] = changed[63] == '0' ? '1' : '0';
  forged[2] = sa4_retoken(&e, tok, epoch, changed);
  memcpy(changed, epoch, 65U);
  changed[0] = changed[0] == '0' ? '1' : '0';
  forged[3] = sa4_retoken(&e, tok, epoch, changed);
  for (size_t i = 0U; i < 4U; i++) {
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, forged[i], NULL)), "INVALID_ID_TOKEN"));
    CHECK(!sa4_callable(&e, forged[i]));
  }
  /* The same token re-encoded unchanged is taken (the refusals above are the epoch's, not the re-encoding's). */
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, sa4_retoken(&e, tok, epoch, epoch), NULL)) == 200U);
  /* An epoch that is no string, or of another length. */
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, sa4_retoken(&e, tok, "\"fireemu_session_epoch\":\"", "\"fireemu_session_epoch\":7,\"x\":\""), NULL)), "INVALID_ID_TOKEN"));
  snprintf(changed, sizeof(changed), "%.63s", epoch);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, sa4_retoken(&e, tok, epoch, changed), NULL)), "INVALID_ID_TOKEN"));
  /* A tenant's token with the project's epoch, or without one, does not stand for Firestore. */
  CHECK(!sa4_admitted(&e, sa4_retoken(&e, a_tok, a_epoch, epoch)));
  CHECK(!sa4_admitted(&e, sa4_retoken(&e, a_tok, a_epoch, b_epoch)));
  CHECK(!sa4_admitted(&e, sa4_retoken(&e, a_tok, ",\"fireemu_session_epoch\":\"", ",\"other\":\"")));

  /* A restore: the account is the checkpoint's, the epoch is not. */
  CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)) == 200U);
  CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)), "INVALID_ID_TOKEN"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, a_tok, NULL)), "INVALID_ID_TOKEN"));
  CHECK(!sa4_callable(&e, tok) && !sa4_admitted(&e, a_tok));
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  const char *tok2 = sa2_member(&e, "idToken");
  const char *epoch2 = sa4_token_epoch(&e, tok2);
  CHECK(epoch2 != NULL && strcmp(epoch2, epoch) != 0);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok2, NULL)) == 200U && sa4_callable(&e, tok2));

  /* A reset, and the same account made again: neither earlier token is the new account's. */
  CHECK(femu_services_reset_all(&e.svc));
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)), "INVALID_ID_TOKEN"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok2, NULL)), "INVALID_ID_TOKEN"));
  CHECK(!sa4_callable(&e, tok) && !sa4_callable(&e, tok2));
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  const char *tok3 = sa2_member(&e, "idToken");
  CHECK(strcmp(sa4_token_epoch(&e, tok3), epoch) != 0 && strcmp(sa4_token_epoch(&e, tok3), epoch2) != 0);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok3, NULL)) == 200U);
  sac_close(&e);

  /* Another session's epoch for the same counters differs (it is keyed on the session's secret). */
  sat_open(&e, SAC_STRICT);
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  CHECK(strcmp(sa4_token_epoch(&e, sa2_member(&e, "idToken")), epoch) != 0);
  sac_close(&e);

  /* The emulator profile: no epoch in the token, and a token made elsewhere without one is taken as before; one that
     names an epoch must name this session's. */
  sat_open(&e, SAC_EMULATOR);
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  const char *plain = sa2_member(&e, "idToken");
  CHECK(sa4_token_epoch(&e, plain) == NULL);
  CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, plain, NULL)) == 200U);
  const char *named = sa4_retoken(&e, plain, "\"sign_in_provider\":", "\"fireemu_session_epoch\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"sign_in_provider\":");
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, named, NULL)), "INVALID_ID_TOKEN"));
  sac_close(&e);
}

/* S2 of the review: a tenant deleted after a checkpoint comes back with the checkpoint's accounts when the checkpoint
   is restored (the reference's `restore_tenants_snapshot`, store.rs 8513-8598: "A captured tenant deleted since is
   published again under a fresh lifecycle epoch"; snapshots.rs 2337, "a tenant deleted later comes back with its
   users"). The ID tokens it issued before the restore are refused (the fresh epoch); the refresh token the checkpoint
   held is redeemed again (store.rs 10473, "a same-namespace snapshot intentionally restores its captured refresh
   credential") and gives an ID token of the new epoch. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_restore_revives_tenant(void) {
  for (int exact = 0; exact < 2; exact++) {
    sac_env_t e;
    sat_open(&e, exact ? SAC_EXACT : SAC_STRICT);
    const char *kept = sat_create(&e, kSa4Tenant);
    const char *held_rt = NULL;
    const char *before_tok = sa3_victim(&e, kept, "victim", "v@example.com", &held_rt);
    CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    /* After the checkpoint: another session of the same account, another account, then the deletion. */
    CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", kept)) == 200U);
    const char *after_tok = sa2_member(&e, "idToken");
    sa4_admin_create(&e, kept, "later", "later@example.com");
    CHECK(sac_client(&e, "lookup", sat_token_body(&e, before_tok, NULL)) == 200U);
    CHECK(sac_client(&e, "lookup", sat_token_body(&e, after_tok, NULL)) == 200U);
    sa4_delete_tenant(&e, kept);
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, before_tok, NULL)), "TENANT_DELETED"));
    CHECK(sa4_admitted(&e, before_tok));

    CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    /* The tenant is there again with the checkpoint's account and without the later one. */
    CHECK(sac_owner(&e, "GET", sat_path(&e, kSa4TenantsV2, kept, ""), "", "") == 200U);
    CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, kept, "accounts:lookup"), "{\"localId\":[\"victim\",\"later\"]}") == 200U);
    CHECK(sac_has(&e, "v@example.com") && !sac_has(&e, "later@example.com"));
    /* Neither ID token from before the restore is taken, with or without the tenant named, nor for Firestore. */
    const char *stale[2] = {before_tok, after_tok};
    for (size_t i = 0U; i < 2U; i++) {
      CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, stale[i], NULL)), "INVALID_ID_TOKEN"));
      CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, stale[i], kept)), "INVALID_ID_TOKEN"));
      CHECK(sac_client(&e, "update", sat_token_body(&e, stale[i], NULL)) == 400U);
      CHECK(!sa4_admitted(&e, stale[i]));
    }
    /* The refresh token the checkpoint held renews into the new epoch. */
    CHECK(sa2_token(&e, sa2_refresh_body(&e, held_rt)) == 200U);
    const char *renewed = sa2_member(&e, "id_token");
    CHECK(strcmp(sa4_token_epoch(&e, renewed), sa4_token_epoch(&e, before_tok)) != 0);
    CHECK(sac_client(&e, "lookup", sat_token_body(&e, renewed, NULL)) == 200U && sa4_admitted(&e, renewed));
    /* Deleted again, it is a deleted tenant again. */
    sa4_delete_tenant(&e, kept);
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, renewed, NULL)), "TENANT_DELETED"));
    CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, held_rt)), "TENANT_DELETED"));
    sac_close(&e);
  }
}
