/* Strict-profile compatibility of Auth, fourth unit: the findings of the security review of the third unit (the
   tenant history when a write of it fails, a tenant deleted after a checkpoint and restored, the work of one imported
   hash, refresh token tampering, batchCreate's tenant boundary, imported keys in answers).
   test/test_main.c includes this file after test_strict_auth_3.inc, whose `sac_*`, `sa2_*`, `sat_*` and `sa3_*`
   helpers it shares; each suite is listed in FEMU_TEST_SUITES_STRICT_AUTH_4 and in
   test/suites/64-strict-auth-4.suite. */

#define FEMU_TEST_SUITES_STRICT_AUTH_4(X) \
  X(test_strict_auth_4_history_write_failure) \
  X(test_strict_auth_4_session_epoch)         \
  X(test_strict_auth_4_restore_revives_tenant) \
  X(test_strict_auth_4_session_epoch_signed)  \
  X(test_strict_auth_4_one_derivation)        \
  X(test_strict_auth_4_refresh_tampering)     \
  X(test_strict_auth_4_refresh_tampering_table) \
  X(test_strict_auth_4_batch_create_scope)    \
  X(test_strict_auth_4_batch_create_size)     \
  X(test_strict_auth_4_imported_key_secrecy)

/* Declared in native/services/femu_auth_tenant.c for test builds: the n-th write of the tenant history from now and
   every one after it fail, as allocations do once memory is out (0: none). */
void femu_auth_tenant_debug_fail_history_write(size_t nth);
/* Declared in native/services/femu_auth_import.c for test builds: how many imported hashes were derived so far. */
size_t femu_auth_import_debug_derivations(void);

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
  char first_epoch[65];
  snprintf(first_epoch, sizeof(first_epoch), "%s", epoch);
  sac_close(&e);

  /* Another session's epoch for the same counters differs (it is keyed on the session's secret). */
  sat_open(&e, SAC_STRICT);
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  CHECK(strlen(first_epoch) == 64U && strcmp(sa4_token_epoch(&e, sa2_member(&e, "idToken")), first_epoch) != 0);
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

/* The `kid` of a signed token's header (16 hex digits), copied out of the arena. */
static void sa4_kid(sac_env_t *e, const char *tok, char out[17]) {
  const char *header = sa2_jwt(&e->arena, tok).header;
  const char *at = strstr(header, "\"kid\":\"");
  CHECK(at != NULL && strlen(at + 7) >= 17U && at[7 + 16] == '"');
  memcpy(out, at + 7, 16U);
  out[16] = '\0';
}

/* A session that signs its tokens (`auth.idTokenSigning: session-rsa`) writes production's claims and nothing more:
   no `fireemu_session_epoch` (the reference's `exec` sessions omit it too, claims.rs 347; the strict comparisons
   AUTH-CREDENTIAL and AUTH-TENANT-BLOCKING compare every claim), and its `kid` is the key's (signing.rs `RsaSigner`).
   What ends with a reset or a restore is the key: the next request draws another, so a token from before either no
   longer verifies, exactly as under the unsigned strict profile. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_session_epoch_signed(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  e.svc.profile.id_token_signing_session_rsa = true;
  const char *a = sat_create(&e, kSa4Tenant);
  const char *b = sat_create(&e, kSa4Tenant);
  const char *rt_p = NULL, *rt_a = NULL;
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  const char *tok_p = sa2_member(&e, "idToken");
  rt_p = sa2_member(&e, "refreshToken");
  const char *tok_a = sa3_victim(&e, a, "victim", "v@example.com", &rt_a);
  const char *tok_b = sa3_victim(&e, b, "victim", "v@example.com", NULL);
  /* Production's claims only, RS256, and the key's 16-digit kid in every scope. */
  CHECK(strstr(sa2_jwt(&e.arena, tok_p).claims, "fireemu") == NULL && strstr(sa2_jwt(&e.arena, tok_a).claims, "fireemu") == NULL);
  CHECK(strstr(sa2_jwt(&e.arena, tok_p).header, "\"alg\":\"RS256\"") != NULL);
  CHECK(strstr(sa2_jwt(&e.arena, tok_p).header, "fireemu") == NULL && strstr(sa2_jwt(&e.arena, tok_p).header, "epoch") == NULL);
  char kid_p[17], kid_a[17], kid_b[17], kid_next[17];
  sa4_kid(&e, tok_p, kid_p);
  sa4_kid(&e, tok_a, kid_a);
  sa4_kid(&e, tok_b, kid_b);
  CHECK(strcmp(kid_p, kid_a) == 0 && strcmp(kid_p, kid_b) == 0 && strcmp(kid_p, e.svc.auth_session_kid) == 0);
  CHECK(strspn(kid_p, "0123456789abcdef") == 16U);
  /* Another token of the same scope carries the same kid. */
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", a)) == 200U);
  sa4_kid(&e, sa2_member(&e, "idToken"), kid_next);
  CHECK(strcmp(kid_next, kid_a) == 0);
  /* Each is taken in its own scope; the callable verifier takes the project's (never a tenant's). */
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_p, NULL)) == 200U && sa4_callable(&e, tok_p));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_a, a)) == 200U && !sa4_callable(&e, tok_a));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_b, b)) == 200U);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_a, b)) == 400U);
  /* A changed header no longer verifies (the signature covers it). */
  {
    const char *dot = strchr(tok_p, '.');
    char header[160];
    snprintf(header, sizeof(header), "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"%s\"}", kid_a);
    femu_slice_t b64;
    CHECK(femu_base64url_encode(femu_slice_from_cstr(header), &e.arena, &b64) == FEMU_CRYPTO_OK);
    char *swapped = (char *)femu_arena_alloc(&e.arena, b64.len + strlen(dot) + 1U);
    CHECK(swapped != NULL);
    memcpy(swapped, b64.ptr, b64.len);
    memcpy(swapped + b64.len, dot, strlen(dot) + 1U);
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, swapped, NULL)), "INVALID_ID_TOKEN"));
  }
  /* A restore of this very state: the accounts are the same, the tokens from before it are refused, the refresh
     tokens the checkpoint held renew, and the new tokens carry another kid. */
  CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_p, NULL)) == 200U);
  CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok_p, NULL)), "INVALID_ID_TOKEN"));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_a, a)) == 400U && !sac_has(&e, "localId"));
  CHECK(!sa4_callable(&e, tok_p) && !sa4_callable(&e, tok_a));
  CHECK(sa2_token(&e, sa2_refresh_body(&e, rt_p)) == 200U);
  const char *tok_p2 = sa2_member(&e, "id_token");
  sa4_kid(&e, tok_p2, kid_next);
  CHECK(strcmp(kid_next, kid_p) != 0 && strcmp(kid_next, e.svc.auth_session_kid) == 0);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_p2, NULL)) == 200U && sa4_callable(&e, tok_p2));
  CHECK(sa2_token(&e, sa2_refresh_body(&e, rt_a)) == 200U);
  const char *tok_a2 = sa2_member(&e, "id_token");
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_a2, a)) == 200U);
  /* A deleted tenant's token is no token of the project or of another tenant. */
  sa4_delete_tenant(&e, a);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_a2, NULL)) == 400U && !sac_has(&e, "localId"));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok_a2, b)) == 400U && !sac_has(&e, "localId"));
  /* A reset, and the same account made again: the earlier token is not the new account's. */
  CHECK(femu_services_reset_all(&e.svc));
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, tok_p2, NULL)), "INVALID_ID_TOKEN"));
  CHECK(!sa4_callable(&e, tok_p2));
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, sa2_member(&e, "idToken"), NULL)) == 200U);
  sac_close(&e);

  /* The emulator profile's signing session retires its key at a reset too (daemon.rs 2420, jwt.rs
     `validate_token_claims` `WrongSessionEpoch`; with a signer `mock_fallback` offers no unsigned path): the next
     token names another kid, and the token of before is refused. */
  sat_open(&e, SAC_EMULATOR);
  e.svc.profile.id_token_signing_session_rsa = true;
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  const char *emulator_before = sa2_member(&e, "idToken");
  sa4_kid(&e, emulator_before, kid_p);
  CHECK(strcmp(kid_p, e.svc.auth_session_kid) == 0);
  CHECK(femu_services_reset_all(&e.svc));
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  sa4_kid(&e, sa2_member(&e, "idToken"), kid_a);
  CHECK(strcmp(kid_a, kid_p) != 0 && strcmp(kid_a, e.svc.auth_session_kid) == 0);
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, emulator_before, NULL)) == 400U && !sac_has(&e, "localId"));
  sac_close(&e);
}

/* --- S3: The Work of One Request --- */

/* The corpus vector named `name` (test_strict_auth_3.inc). */
static size_t sa4_vector(const char *name) {
  for (size_t i = 0U; i < sizeof(kSa3Vectors) / sizeof(kSa3Vectors[0]); i++) {
    if (strcmp(kSa3Vectors[i].name, name) == 0) return i;
  }
  CHECK(false);
  return 0U;
}

/* S3 of the review. The service runs on one thread, so a derivation holds every other request for its duration (the
   reference derives on worker threads, two at a time: password_hash.rs 239-310). What one request can cost is
   therefore bounded here: a request derives at most one imported hash, only for an account that exists and is
   enabled, never for a spec outside the work bounds, and a sign-in that succeeded once derives no more. The bounds
   themselves are the reference's (password_hash.rs 573-593; test_strict_auth_3_pwhash_work_bounds). */
static FEMU_TEST_NOINLINE void test_strict_auth_4_one_derivation(void) {
  for (int emulator = 0; emulator < 2; emulator++) {
    sac_env_t e;
    sat_open(&e, emulator ? SAC_EMULATOR : SAC_EXACT);
    size_t v = sa4_vector("SHA256-r1");
    CHECK(sa3_import(&e, kSa3BatchCreate, kSa3Vectors[v].options, "kdf", kSa3Vectors[v].user) == 200U);
    CHECK(sa3_import(&e, kSa3BatchCreate, kSa3Vectors[v].options, "off", kSa3Vectors[v].user) == 200U);
    CHECK(sac_owner_post(&e, kSa3Update, "{\"localId\":\"off\",\"disableUser\":true}") == 200U);
    size_t before = femu_auth_import_debug_derivations();
    /* Nothing is derived for an import, a lookup, an update, an account that is not there or is disabled, or a
       request without a password. */
    CHECK(sac_owner_post(&e, kSa3Lookup, "{\"localId\":[\"kdf\",\"off\"]}") == 200U);
    CHECK(sac_owner_post(&e, kSa3Update, "{\"localId\":\"kdf\",\"displayName\":\"K\"}") == 200U);
    CHECK(sa3_sign_in(&e, "nobody", "password123", NULL) == 400U);
    CHECK(sa3_sign_in(&e, "off", "password123", NULL) == 400U);
    CHECK(sa3_sign_in(&e, "off", "password124", NULL) == 400U);
    CHECK(sac_client(&e, "signInWithPassword", "{\"email\":\"kdf@example.com\"}") == 400U);
    CHECK(sac_client(&e, "signInWithPassword", "{\"email\":\"kdf@example.com\",\"password\":\"\"}") == 400U);
    CHECK(femu_auth_import_debug_derivations() == before);
    /* A wrong password: one derivation each time it is tried (strict). The emulator profile, like the official
       emulator, evaluates no imported hash at all. */
    for (size_t i = 1U; i <= 3U; i++) {
      CHECK(sa3_sign_in(&e, "kdf", "password124", NULL) == 400U);
      CHECK(femu_auth_import_debug_derivations() == before + (emulator ? 0U : i));
    }
    if (emulator) {
      CHECK(sa3_sign_in(&e, "kdf", "password123", NULL) == 400U);
      CHECK(femu_auth_import_debug_derivations() == before);
    }
    /* The right one: one derivation, and none from then on, right or wrong (the hash is the emulator's digest now). */
    if (!emulator) {
      CHECK(sa3_sign_in(&e, "kdf", "password123", NULL) == 200U);
      CHECK(femu_auth_import_debug_derivations() == before + 4U);
      CHECK(sa3_sign_in(&e, "kdf", "password123", NULL) == 200U);
      CHECK(sa3_sign_in(&e, "kdf", "password124", NULL) == 400U);
      CHECK(femu_auth_import_debug_derivations() == before + 4U);
    }
    /* Outside the work bounds (bcrypt cost 17) and a spec that cannot run (HMAC without a key): none. */
    before = femu_auth_import_debug_derivations();
    CHECK(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"BCRYPT\"", "over",
                     "\"passwordHash\":\"JDJhJDE3JGFiY2RlZmdoaWprbG1ub3BxcnN0dXUwU1lxOHR3cGN0aFMxMHV4UTI2cnYwczNPYmo4VWZ1\"") == 200U);
    CHECK(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"HMAC_SHA512\"", "no-key", "\"passwordHash\":\"aGFzaA==\"") == 200U);
    (void)sa3_sign_in(&e, "over", "password123", NULL);
    (void)sa3_sign_in(&e, "no-key", "password123", NULL);
    CHECK(femu_auth_import_debug_derivations() == before);
    sac_close(&e);
  }
}

/* --- Refresh Token Tampering --- */

typedef struct {
  const char *part[10];
  size_t count;
} sa4_parts_t;

/* `token` cut at its dots. */
static sa4_parts_t sa4_split(sac_env_t *e, const char *token) {
  sa4_parts_t out;
  memset(&out, 0, sizeof(out));
  char *copy = (char *)sa2_cstr(&e->arena, femu_slice_from_cstr(token));
  out.part[out.count++] = copy;
  for (char *c = copy; *c != '\0'; c++) {
    if (*c != '.') continue;
    *c = '\0';
    CHECK(out.count < 10U);
    out.part[out.count++] = c + 1;
  }
  return out;
}

static const char *sa4_join(sac_env_t *e, const sa4_parts_t *parts) {
  size_t cap = 1U;
  for (size_t i = 0U; i < parts->count; i++) cap += strlen(parts->part[i]) + 1U;
  char *out = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(out != NULL);
  size_t at = 0U;
  for (size_t i = 0U; i < parts->count; i++) {
    size_t len = strlen(parts->part[i]);
    if (i > 0U) out[at++] = '.';
    memcpy(out + at, parts->part[i], len);
    at += len;
  }
  CHECK(at < cap);
  out[at] = '\0';
  return out;
}

/* `token` with part `index` replaced by `with` (NULL: the part and its dot removed). */
static const char *sa4_with_part(sac_env_t *e, const char *token, size_t index, const char *with) {
  sa4_parts_t parts = sa4_split(e, token);
  CHECK(index < parts.count);
  if (with != NULL) {
    parts.part[index] = with;
  } else {
    for (size_t i = index; i + 1U < parts.count; i++) parts.part[i] = parts.part[i + 1U];
    parts.count--;
  }
  return sa4_join(e, &parts);
}

/* `text` with its character at `at` changed to another of the base64url alphabet. */
static const char *sa4_flip(sac_env_t *e, const char *text, size_t at) {
  char *out = (char *)sa2_cstr(&e->arena, femu_slice_from_cstr(text));
  CHECK(at < strlen(out));
  out[at] = out[at] == 'A' ? 'B' : 'A';
  return out;
}

/* A refresh that is refused and issues nothing. */
static bool sa4_refresh_refused(sac_env_t *e, const char *rt) {
  uint16_t st = sa2_token(e, sa2_refresh_body(e, rt));
  if (st == 400U && !sac_has(e, "id_token")) return true;
  fprintf(stderr, "refresh with a changed token: %u %.*s\n", (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  return false;
}

/* The review's open points on refresh tokens (`auth_compute_refresh_mac`, `auth_compute_refresh_session_mac`): a
   token moved to another tenant, to the project, to another incarnation or to another account is refused; so is one
   whose epoch, issue time, session claims or MAC changed by a character, whose MAC is cut short, or whose session
   part is removed. The untouched tokens renew before and after. Two renewals of a custom-token session in a row keep
   `sign_in_provider: custom` and the developer claims (`RefreshSession.provider` / `.claims`). */
static FEMU_TEST_NOINLINE void test_strict_auth_4_refresh_tampering(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  sa2_trust_signers(&e);
  const char *a = sat_create(&e, kSa4Tenant);
  const char *b = sat_create(&e, kSa4Tenant);
  const char *rt_a = NULL, *rt_b = NULL, *rt_other = NULL;
  (void)sa3_victim(&e, a, "victim", "v@example.com", &rt_a);
  (void)sa3_victim(&e, b, "victim", "v@example.com", &rt_b);
  (void)sa3_victim(&e, a, "other", "o@example.com", &rt_other);
  sa4_admin_create(&e, NULL, "victim", "v@example.com");
  sa4_admin_create(&e, NULL, "other", "o@example.com");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
  const char *rt_p = sa2_member(&e, "refreshToken");
  CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "o@example.com", NULL)) == 200U);
  const char *rt_p_other = sa2_member(&e, "refreshToken");
  int64_t now = femu_services_i128_to_ts(e.c.now).seconds;
  const char *custom = sa2_make_jwt(&e.arena, kSa2Rs256,
                                    sa2_ct_claims(&e, kSa2OwnSigner, "\"victim\"", now, 3600, ",\"claims\":{\"role\":\"session\",\"level\":3}"),
                                    &kSa2TestSigner);
  CHECK(sa2_custom_sign_in(&e, custom) == 200U);
  const char *rt_c = sa2_member(&e, "refreshToken");
  const char *custom2 = sa2_make_jwt(&e.arena, kSa2Rs256,
                                     sa2_ct_claims(&e, kSa2OwnSigner, "\"victim\"", now, 3600, ",\"claims\":{\"role\":\"admin\",\"level\":9}"),
                                     &kSa2TestSigner);
  CHECK(sa2_custom_sign_in(&e, custom2) == 200U);
  const char *rt_c2 = sa2_member(&e, "refreshToken");

  /* The shapes this test cuts: `t.<tenant>.<incarnation>.rt.<uid>.<epoch>.<issued>.<mac>`,
     `rt.<uid>.<epoch>.<issued>.<mac>` and `rt.<uid>.<epoch>.<issued>.<claims>.<session mac>`. */
  sa4_parts_t pa = sa4_split(&e, rt_a), pb = sa4_split(&e, rt_b), po = sa4_split(&e, rt_other);
  sa4_parts_t pp = sa4_split(&e, rt_p), ppo = sa4_split(&e, rt_p_other), pc = sa4_split(&e, rt_c), pc2 = sa4_split(&e, rt_c2);
  CHECK(pa.count == 8U && pb.count == 8U && po.count == 8U && pp.count == 5U && ppo.count == 5U && pc.count == 6U && pc2.count == 6U);
  CHECK(strcmp(pa.part[0], "t") == 0 && strcmp(pa.part[3], "rt") == 0 && strcmp(pp.part[0], "rt") == 0);
  CHECK(strcmp(pa.part[1], pb.part[1]) != 0 && strcmp(pa.part[4], po.part[4]) != 0);

  const char *changed[64];
  size_t n = 0U;
  char number[32];
  /* Another tenant: its name, its name and incarnation, the incarnation alone. */
  changed[n++] = sa4_with_part(&e, rt_a, 1U, pb.part[1]);
  changed[n++] = sa4_with_part(&e, sa4_with_part(&e, rt_a, 1U, pb.part[1]), 2U, pb.part[2]);
  changed[n++] = sa4_with_part(&e, rt_a, 2U, pb.part[2]);
  snprintf(number, sizeof(number), "%s0", pa.part[2]);
  changed[n++] = sa4_with_part(&e, rt_a, 2U, sa2_cstr(&e.arena, femu_slice_from_cstr(number)));
  /* The tenant's token in the project (its prefix cut), and the project's in the tenant (the prefix put on). */
  changed[n++] = strstr(rt_a, ".rt.") + 1;
  {
    char *prefixed = (char *)femu_arena_alloc(&e.arena, 4096U);
    CHECK(prefixed != NULL);
    snprintf(prefixed, 4096U, "t.%s.%s.%s", pa.part[1], pa.part[2], rt_p);
    changed[n++] = prefixed;
  }
  /* Another account of the same tenant, and of the project. */
  changed[n++] = sa4_with_part(&e, rt_a, 4U, po.part[4]);
  changed[n++] = sa4_with_part(&e, rt_p, 1U, ppo.part[1]);
  changed[n++] = sa4_with_part(&e, rt_c, 1U, ppo.part[1]);
  /* The account's epoch and the issue time. */
  snprintf(number, sizeof(number), "%s1", pp.part[2]);
  changed[n++] = sa4_with_part(&e, rt_p, 2U, sa2_cstr(&e.arena, femu_slice_from_cstr(number)));
  snprintf(number, sizeof(number), "%lld", atoll(pp.part[3]) + 1LL);
  changed[n++] = sa4_with_part(&e, rt_p, 3U, sa2_cstr(&e.arena, femu_slice_from_cstr(number)));
  snprintf(number, sizeof(number), "%lld", atoll(pa.part[6]) - 1LL);
  changed[n++] = sa4_with_part(&e, rt_a, 6U, sa2_cstr(&e.arena, femu_slice_from_cstr(number)));
  snprintf(number, sizeof(number), "%lld", atoll(pc.part[3]) + 1LL);
  changed[n++] = sa4_with_part(&e, rt_c, 3U, sa2_cstr(&e.arena, femu_slice_from_cstr(number)));
  /* The MAC: a character changed at either end, cut by one character, by all but one, to nothing, removed with
     its dot, a character added, and another token's. */
  const char *tokens[3] = {rt_p, rt_a, rt_c};
  for (size_t t = 0U; t < 3U; t++) {
    sa4_parts_t parts = sa4_split(&e, tokens[t]);
    size_t last = parts.count - 1U;
    const char *mac = parts.part[last];
    size_t len = strlen(mac);
    CHECK(len == 22U);
    changed[n++] = sa4_with_part(&e, tokens[t], last, sa4_flip(&e, mac, 0U));
    changed[n++] = sa4_with_part(&e, tokens[t], last, sa4_flip(&e, mac, len - 2U));
    char *cut = (char *)sa2_cstr(&e.arena, femu_slice_from_cstr(mac));
    cut[len - 1U] = '\0';
    changed[n++] = sa4_with_part(&e, tokens[t], last, cut);
    char *one = (char *)sa2_cstr(&e.arena, femu_slice_from_cstr(mac));
    one[1] = '\0';
    changed[n++] = sa4_with_part(&e, tokens[t], last, one);
    changed[n++] = sa4_with_part(&e, tokens[t], last, "");
    changed[n++] = sa4_with_part(&e, tokens[t], last, NULL);
    char *longer = (char *)femu_arena_alloc(&e.arena, 4096U);
    CHECK(longer != NULL);
    snprintf(longer, 4096U, "%sA", mac);
    changed[n++] = sa4_with_part(&e, tokens[t], last, longer);
  }
  changed[n++] = sa4_with_part(&e, rt_p, 4U, ppo.part[4]);
  changed[n++] = sa4_with_part(&e, rt_a, 7U, po.part[7]);
  /* The session part of a custom-token session: a character of the claims changed, the claims emptied, removed,
     replaced by another session's (with and without its MAC), and the session MAC used as a plain token's. (The
     plain MAC of the same account, epoch and second is a password session's token: only its holder has it.) */
  changed[n++] = sa4_with_part(&e, rt_c, 4U, sa4_flip(&e, pc.part[4], 3U));
  changed[n++] = sa4_with_part(&e, rt_c, 4U, sa4_flip(&e, pc.part[4], strlen(pc.part[4]) - 1U));
  changed[n++] = sa4_with_part(&e, rt_c, 4U, "");
  changed[n++] = sa4_with_part(&e, rt_c, 4U, NULL);
  changed[n++] = sa4_with_part(&e, rt_c, 4U, pc2.part[4]);
  changed[n++] = sa4_with_part(&e, rt_c, 5U, pc2.part[5]);
  changed[n++] = sa4_with_part(&e, sa4_with_part(&e, rt_c, 5U, NULL), 4U, NULL);
  /* Another account's password session given this session's part (the same account's, issued in the same second,
     would be the custom session's own token). */
  {
    char *grown = (char *)femu_arena_alloc(&e.arena, 4096U);
    CHECK(grown != NULL);
    snprintf(grown, 4096U, "rt.%s.%s.%s.%s.%s", ppo.part[1], ppo.part[2], ppo.part[3], pc.part[4], pc.part[5]);
    changed[n++] = grown;
    grown = (char *)femu_arena_alloc(&e.arena, 4096U);
    CHECK(grown != NULL);
    snprintf(grown, 4096U, "rt.%s.%s.%s.%s.%s", ppo.part[1], ppo.part[2], ppo.part[3], pc.part[4], ppo.part[4]);
    changed[n++] = grown;
  }
  CHECK(n <= sizeof(changed) / sizeof(changed[0]));
  for (size_t i = 0U; i < n; i++) {
    if (!sa4_refresh_refused(&e, changed[i])) fprintf(stderr, "changed token %zu\n", i);
    CHECK(sa4_refresh_refused(&e, changed[i]));
  }
  /* The untouched tokens renew, each in its own scope. */
  CHECK(sa2_token(&e, sa2_refresh_body(&e, rt_p)) == 200U && strcmp(sa2_member(&e, "user_id"), "victim") == 0);
  CHECK(sat_token_tenant(&e, sa2_member(&e, "id_token"))[0] == '\0');
  CHECK(sa2_token(&e, sa2_refresh_body(&e, rt_a)) == 200U);
  CHECK(strcmp(sat_token_tenant(&e, sa2_member(&e, "id_token")), a) == 0);
  CHECK(sa2_token(&e, sa2_refresh_body(&e, rt_b)) == 200U);
  CHECK(strcmp(sat_token_tenant(&e, sa2_member(&e, "id_token")), b) == 0);
  CHECK(sa2_token(&e, sa2_refresh_body(&e, rt_other)) == 200U && strcmp(sa2_member(&e, "user_id"), "other") == 0);

  /* Two renewals in a row of each custom-token session: the provider and the session's own claims both times. */
  for (int round = 0; round < 2; round++) {
    const char *claims = sa3_refreshed_claims(&e, rt_c);
    CHECK(claims != NULL && strstr(claims, "\"sign_in_provider\":\"custom\"") != NULL);
    CHECK(strstr(claims, "\"role\":\"session\"") != NULL && strstr(claims, "\"level\":3") != NULL);
    CHECK(strcmp(sa2_member(&e, "refresh_token"), rt_c) == 0);
    claims = sa3_refreshed_claims(&e, rt_c2);
    CHECK(claims != NULL && strstr(claims, "\"sign_in_provider\":\"custom\"") != NULL);
    CHECK(strstr(claims, "\"role\":\"admin\"") != NULL && strstr(claims, "\"level\":9") != NULL);
    sa2_at(&e, now + 60 * (round + 1), 0U);
  }
  /* The token a renewal answers renews again the same way. */
  CHECK(sa2_token(&e, sa2_refresh_body(&e, rt_c)) == 200U);
  const char *again = sa2_member(&e, "refresh_token");
  const char *claims = sa3_refreshed_claims(&e, again);
  CHECK(claims != NULL && strstr(claims, "\"sign_in_provider\":\"custom\"") != NULL && strstr(claims, "\"role\":\"session\"") != NULL);
  sac_close(&e);
}

/* The rows of verification/pict/auth-refresh-tampering.tsv (`sh scripts/verify-pict.sh` keeps the file; the test
   below checks the count). */
static const struct {
  const char *profile, *scope, *part, *change, *clock;
} kSa4TamperRows[] = {
    {"exact", "project", "mac", "flip", "same"},
    {"exact", "tenant", "tenant", "other", "same"},
    {"exact", "tenant", "incarnation", "other", "later"},
    {"exact", "project", "uid", "other", "same"},
    {"exact", "tenant", "uid", "other", "same"},
    {"exact", "custom", "claims", "flip", "same"},
    {"exact", "custom", "claims", "remove", "later"},
    {"exact", "custom", "claims", "other", "same"},
    {"exact", "project", "mac", "cut", "same"},
    {"exact", "tenant", "mac", "empty", "same"},
    {"strict", "custom", "mac", "remove", "same"},
    {"strict", "tenant", "tenant", "remove", "same"},
    {"strict", "project", "mac", "other", "later"},
    {"strict", "tenant", "epoch", "flip", "later"},
    {"strict", "custom", "uid", "grow", "later"},
    {"strict", "custom", "claims", "empty", "later"},
    {"exact", "project", "epoch", "remove", "same"},
    {"strict", "custom", "epoch", "cut", "later"},
    {"strict", "tenant", "issued", "other", "later"},
    {"strict", "project", "epoch", "empty", "later"},
    {"exact", "project", "issued", "grow", "same"},
    {"strict", "tenant", "tenant", "cut", "later"},
    {"exact", "tenant", "tenant", "empty", "later"},
    {"exact", "custom", "issued", "remove", "same"},
    {"strict", "tenant", "incarnation", "cut", "same"},
    {"exact", "tenant", "uid", "cut", "later"},
    {"strict", "custom", "claims", "grow", "later"},
    {"exact", "tenant", "issued", "cut", "later"},
    {"strict", "tenant", "epoch", "grow", "same"},
    {"exact", "project", "mac", "grow", "later"},
    {"strict", "tenant", "tenant", "flip", "same"},
    {"exact", "project", "epoch", "other", "same"},
    {"exact", "project", "uid", "empty", "later"},
    {"strict", "custom", "issued", "flip", "later"},
    {"exact", "tenant", "issued", "empty", "same"},
    {"exact", "tenant", "incarnation", "grow", "same"},
    {"exact", "tenant", "tenant", "grow", "later"},
    {"strict", "tenant", "incarnation", "empty", "later"},
    {"strict", "custom", "claims", "cut", "later"},
    {"exact", "project", "uid", "remove", "same"},
    {"strict", "custom", "uid", "flip", "later"},
    {"strict", "tenant", "incarnation", "flip", "later"},
    {"exact", "tenant", "incarnation", "remove", "later"},
};

/* Where `part` sits in a token of `scope` (see the shapes in test_strict_auth_4_refresh_tampering). */
static size_t sa4_part_index(const char *scope, const char *part) {
  static const char *const kProject[] = {"rt", "uid", "epoch", "issued", "mac"};
  static const char *const kTenantShape[] = {"t", "tenant", "incarnation", "rt", "uid", "epoch", "issued", "mac"};
  static const char *const kCustom[] = {"rt", "uid", "epoch", "issued", "claims", "mac"};
  const char *const *shape = scope[0] == 'p' ? kProject : scope[0] == 't' ? kTenantShape : kCustom;
  size_t count = scope[0] == 'p' ? 5U : scope[0] == 't' ? 8U : 6U;
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(shape[i], part) == 0) return i;
  }
  CHECK(false);
  return 0U;
}

/* Every row of the pairwise table over profile x token scope x part x change x clock: the changed token is refused
   and the untouched one still renews. `other` takes the part from a second token of the same shape whose every part
   differs; `flip` changes the part's first character, `cut` drops its last, `grow` adds one (a digit to a number),
   `empty` leaves the dots, `remove` takes the part and its dot away. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_refresh_tampering_table(void) {
  const size_t rows = sizeof(kSa4TamperRows) / sizeof(kSa4TamperRows[0]);
  CHECK(rows == 43U);
  for (size_t r = 0U; r < rows; r++) {
    const char *scope = kSa4TamperRows[r].scope, *part = kSa4TamperRows[r].part, *change = kSa4TamperRows[r].change;
    sac_env_t e;
    sat_open(&e, strcmp(kSa4TamperRows[r].profile, "exact") == 0 ? SAC_EXACT : SAC_STRICT);
    sa2_trust_signers(&e);
    int64_t now = femu_services_i128_to_ts(e.c.now).seconds;
    const char *mine = NULL, *other = NULL;
    if (scope[0] == 't') {
      const char *a = sat_create(&e, kSa4Tenant);
      const char *b = sat_create(&e, kSa4Tenant);
      (void)sa3_victim(&e, a, "victim", "v@example.com", &mine);
      sa2_at(&e, now + 7, 0U);
      sa4_admin_create(&e, b, "other", "o@example.com");
      CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, b, "accounts:update"), "{\"localId\":\"other\",\"password\":\"password123\"}") == 200U);
      CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "o@example.com", b)) == 200U);
      other = sa2_member(&e, "refreshToken");
    } else {
      sa4_admin_create(&e, NULL, "victim", "v@example.com");
      sa4_admin_create(&e, NULL, "other", "o@example.com");
      CHECK(sac_owner_post(&e, kSa3Update, "{\"localId\":\"other\",\"password\":\"password123\"}") == 200U);
      if (scope[0] == 'p') {
        CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "v@example.com", NULL)) == 200U);
        mine = sa2_member(&e, "refreshToken");
        sa2_at(&e, now + 7, 0U);
        CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "o@example.com", NULL)) == 200U);
        other = sa2_member(&e, "refreshToken");
      } else {
        CHECK(sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, kSa2Rs256,
                                                  sa2_ct_claims(&e, kSa2OwnSigner, "\"victim\"", now, 3600, ",\"claims\":{\"role\":\"session\"}"),
                                                  &kSa2TestSigner)) == 200U);
        mine = sa2_member(&e, "refreshToken");
        sa2_at(&e, now + 7, 0U);
        CHECK(sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, kSa2Rs256,
                                                  sa2_ct_claims(&e, kSa2OwnSigner, "\"other\"", now + 7, 3600, ",\"claims\":{\"role\":\"admin\"}"),
                                                  &kSa2TestSigner)) == 200U);
        other = sa2_member(&e, "refreshToken");
      }
    }
    sa2_at(&e, now, 0U);
    size_t at = sa4_part_index(scope, part);
    sa4_parts_t pm = sa4_split(&e, mine), po = sa4_split(&e, other);
    CHECK(pm.count == po.count && at < pm.count);
    const char *was = pm.part[at];
    size_t len = strlen(was);
    bool number = strcmp(part, "incarnation") == 0 || strcmp(part, "epoch") == 0 || strcmp(part, "issued") == 0;
    const char *changed = NULL;
    if (strcmp(change, "other") == 0) {
      CHECK(strcmp(was, po.part[at]) != 0);
      changed = sa4_with_part(&e, mine, at, po.part[at]);
    } else if (strcmp(change, "flip") == 0) {
      changed = sa4_with_part(&e, mine, at, sa4_flip(&e, was, 0U));
    } else if (strcmp(change, "cut") == 0) {
      char *cut = (char *)sa2_cstr(&e.arena, femu_slice_from_cstr(was));
      CHECK(len > 0U);
      cut[len - 1U] = '\0';
      changed = sa4_with_part(&e, mine, at, cut);
    } else if (strcmp(change, "grow") == 0) {
      char *grown = (char *)femu_arena_alloc(&e.arena, 4096U);
      CHECK(grown != NULL);
      snprintf(grown, len + 2U, "%s%c", was, number ? '0' : 'A');
      changed = sa4_with_part(&e, mine, at, grown);
    } else if (strcmp(change, "empty") == 0) {
      changed = sa4_with_part(&e, mine, at, "");
    } else {
      CHECK(strcmp(change, "remove") == 0);
      changed = sa4_with_part(&e, mine, at, NULL);
    }
    CHECK(strcmp(changed, mine) != 0);
    if (strcmp(kSa4TamperRows[r].clock, "later") == 0) sa2_at(&e, now + 60, 0U);
    bool refused = sa4_refresh_refused(&e, changed);
    if (!refused) fprintf(stderr, "row %zu: %s %s %s\n", r, scope, part, change);
    CHECK(refused);
    CHECK(sa2_token(&e, sa2_refresh_body(&e, mine)) == 200U && strcmp(sa2_member(&e, "user_id"), "victim") == 0);
    CHECK(sa2_token(&e, sa2_refresh_body(&e, other)) == 200U && strcmp(sa2_member(&e, "user_id"), "other") == 0);
    sac_close(&e);
  }
}

/* --- batchCreate: Whose Store a Row Is Written To --- */

static bool sa4_account_in(sac_env_t *e, const char *tenant, const char *uid) {
  char body[96];
  snprintf(body, sizeof(body), "{\"localId\":[\"%s\"]}", uid);
  CHECK(sac_owner_post(e, tenant != NULL ? sat_path(e, kSa3Project, tenant, "accounts:lookup") : kSa3Lookup, body) == 200U);
  char needle[96];
  snprintf(needle, sizeof(needle), "\"localId\":\"%s\"", uid);
  return sac_has(e, needle);
}

static uint16_t sa4_batch(sac_env_t *e, const char *path_tenant, const char *body_tenant, const char *uid, bool owner) {
  char body[384];
  snprintf(body, sizeof(body), "{%s%s%s\"users\":[{\"localId\":\"%s\",\"email\":\"%s@example.com\",\"rawPassword\":\"password123\"}]}",
           body_tenant != NULL ? "\"tenantId\":\"" : "", body_tenant != NULL ? body_tenant : "", body_tenant != NULL ? "\"," : "", uid, uid);
  const char *path = path_tenant != NULL ? sat_path(e, kSa3Project, path_tenant, "accounts:batchCreate") : kSa3BatchCreate;
  return sac_req(e, "POST", path, "", owner ? "Bearer owner" : NULL, body);
}

/* The review's open point on `accounts:batchCreate`: the rows of a request are written to the store the request is
   for and to no other. On a tenant's path that is the tenant (another tenant and the project do not get the row, and
   the row's account signs in there only); a body `tenantId` other than the path's is refused; a tenant that does not
   exist, or was deleted, gets nothing; without the administrator's credential nothing is written anywhere. On the
   project's path strict writes to the project whatever tenant the body names (identity_toolkit.rs `select_store`
   9783-9815: only an Admin lookup is scoped by the body under strict), the emulator profile to the body's tenant. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_batch_create_scope(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *a = sat_create(&e, kSa4Tenant);
  const char *b = sat_create(&e, kSa4Tenant);
  const char *gone = sat_create(&e, kSa4Tenant);
  sa4_delete_tenant(&e, gone);
  /* The same tenant: written, and only there. */
  CHECK(sa4_batch(&e, a, NULL, "in-a", true) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(sa4_account_in(&e, a, "in-a") && !sa4_account_in(&e, b, "in-a") && !sa4_account_in(&e, NULL, "in-a"));
  CHECK(sa3_sign_in(&e, "in-a", "password123", a) == 200U);
  CHECK(strcmp(sat_token_tenant(&e, sa2_member(&e, "idToken")), a) == 0);
  CHECK(sa3_sign_in(&e, "in-a", "password123", b) == 400U);
  CHECK(sa3_sign_in(&e, "in-a", "password123", NULL) == 400U);
  CHECK(sa4_batch(&e, a, a, "in-a-named", true) == 200U && sa4_account_in(&e, a, "in-a-named") && !sa4_account_in(&e, b, "in-a-named"));
  /* Another tenant named in the body: refused, nothing written. */
  CHECK(sa2_refused_with(&e, sa4_batch(&e, a, b, "crossed", true), "TENANT_ID_MISMATCH"));
  CHECK(!sa4_account_in(&e, a, "crossed") && !sa4_account_in(&e, b, "crossed") && !sa4_account_in(&e, NULL, "crossed"));
  /* A row cannot overwrite the same uid of another tenant: each tenant has its own `in-a`. */
  CHECK(sa4_batch(&e, b, NULL, "in-a", true) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, b, "accounts:update"), "{\"localId\":\"in-a\",\"displayName\":\"of-b\"}") == 200U);
  CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, a, "accounts:lookup"), "{\"localId\":[\"in-a\"]}") == 200U && !sac_has(&e, "of-b"));
  /* No such tenant and a deleted one. */
  CHECK(sa4_batch(&e, "ghost-12345", NULL, "ghost", true) >= 400U);
  CHECK(sa4_batch(&e, gone, NULL, "ghost", true) >= 400U);
  CHECK(sa4_batch(&e, NULL, "ghost-12345", "ghost", true) >= 400U);
  CHECK(!sa4_account_in(&e, a, "ghost") && !sa4_account_in(&e, b, "ghost") && !sa4_account_in(&e, NULL, "ghost"));
  /* Without the administrator's credential: nothing, on either path. */
  CHECK(sa4_batch(&e, a, NULL, "unauth", false) == 403U);
  CHECK(sa4_batch(&e, NULL, NULL, "unauth", false) == 403U);
  CHECK(sa4_batch(&e, NULL, a, "unauth", false) == 403U);
  CHECK(!sa4_account_in(&e, a, "unauth") && !sa4_account_in(&e, NULL, "unauth"));
  /* The project's path: the project's store, also when the body names a tenant (strict). */
  CHECK(sa4_batch(&e, NULL, NULL, "in-p", true) == 200U);
  CHECK(sa4_account_in(&e, NULL, "in-p") && !sa4_account_in(&e, a, "in-p") && !sa4_account_in(&e, b, "in-p"));
  CHECK(sa4_batch(&e, NULL, b, "body-b", true) == 200U);
  CHECK(sa4_account_in(&e, NULL, "body-b") && !sa4_account_in(&e, a, "body-b") && !sa4_account_in(&e, b, "body-b"));
  /* A `tenantId` inside a row names nothing: the row goes where the request goes. */
  CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, a, "accounts:batchCreate"),
                       sa2_cstr(&e.arena, femu_slice_from_cstr("{\"users\":[{\"localId\":\"row-t\",\"email\":\"row-t@example.com\",\"tenantId\":\"x\"}]}"))) == 200U);
  CHECK(!sa4_account_in(&e, b, "row-t") && !sa4_account_in(&e, NULL, "row-t"));
  sac_close(&e);

  /* The emulator profile scopes the project's path by the body's tenant. */
  sat_open(&e, SAC_EMULATOR);
  const char *ea = sat_create(&e, "{}");
  const char *eb = sat_create(&e, "{}");
  CHECK(sa4_batch(&e, NULL, eb, "body-b", true) == 200U);
  CHECK(sa4_account_in(&e, eb, "body-b") && !sa4_account_in(&e, ea, "body-b") && !sa4_account_in(&e, NULL, "body-b"));
  CHECK(sa4_batch(&e, ea, NULL, "in-a", true) == 200U);
  CHECK(sa4_account_in(&e, ea, "in-a") && !sa4_account_in(&e, eb, "in-a") && !sa4_account_in(&e, NULL, "in-a"));
  CHECK(sa4_batch(&e, ea, eb, "crossed", true) == 400U);
  CHECK(!sa4_account_in(&e, ea, "crossed") && !sa4_account_in(&e, eb, "crossed") && !sa4_account_in(&e, NULL, "crossed"));
  CHECK(sa4_batch(&e, ea, NULL, "unauth", false) == 403U && !sa4_account_in(&e, ea, "unauth"));
  sac_close(&e);
}

/* The size of one strict `accounts:batchCreate`. Production takes more than 1000 rows and the reference has no row
   limit (identity_toolkit.rs `admin_batch_create` 13014, `production_batch_request_refusal` 13125); what bounds the
   request there is the body, 256 KiB for every HTTP route (server.rs 55 `MAX_BODY_BYTES`, 270-275: 413
   `PAYLOAD_TOO_LARGE`). The same bound holds here for this route, whatever the port's own limit is. The emulator
   profile keeps its 1000 rows. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_batch_create_size(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  /* 1001 rows in a body under the bound: taken. */
  femu_sbuf_t b;
  femu_sbuf_init(&b, &e.arena, 64U * 1024U);
  (void)femu_sbuf_puts(&b, "{\"users\":[");
  for (int i = 0; i < 1001; i++) {
    char row[64];
    int n = snprintf(row, sizeof(row), "%s{\"localId\":\"bulk-%04d\"}", i > 0 ? "," : "", i);
    (void)femu_sbuf_put(&b, row, (size_t)n);
  }
  (void)femu_sbuf_puts(&b, "]}");
  femu_slice_t text;
  CHECK(femu_sbuf_finish_arena(&b, &text) && text.len < 256U * 1024U);
  CHECK(sac_owner_post(&e, kSa3BatchCreate, sa2_cstr(&e.arena, text)) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(sa4_account_in(&e, NULL, "bulk-1000"));
  /* A body of exactly the bound is read; one byte more is refused before any row. */
  for (size_t extra = 0U; extra < 2U; extra++) {
    size_t want = 256U * 1024U + extra;
    char *body = (char *)femu_arena_alloc(&e.arena, want + 1U);
    CHECK(body != NULL);
    int n = snprintf(body, want + 1U, "{\"users\":[{\"localId\":\"edge-%zu\"}]}", extra);
    memset(body + n, ' ', want - (size_t)n);
    body[want] = '\0';
    CHECK(strlen(body) == want);
    uint16_t st = sac_owner_post(&e, kSa3BatchCreate, body);
    if (extra == 0U) {
      CHECK(st == 200U);
      CHECK(sa4_account_in(&e, NULL, "edge-0"));
    } else {
      CHECK(st == 413U && sac_body_is(&e, "{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}"));
      CHECK(!sa4_account_in(&e, NULL, "edge-1"));
    }
  }
  /* The emulator profile: 1000 rows are taken, 1001 are not (unchanged). The rows outlive the first arena. */
  char *rows = (char *)malloc(text.len + 1U);
  CHECK(rows != NULL);
  memcpy(rows, text.ptr, text.len);
  rows[text.len] = '\0';
  sac_close(&e);
  sat_open(&e, SAC_EMULATOR);
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa3BatchCreate, rows), "INVALID_ARGUMENT : at most 1000 users can be imported at once"));
  sac_close(&e);
  free(rows);
}

/* --- The Keys of an Import Stay Inside --- */

/* Whether the last answer holds any of `needles`. */
static bool sa4_answer_holds(const sac_env_t *e, const char *const *needles, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    size_t len = strlen(needles[i]);
    for (size_t at = 0U; at + len <= e->c.body.len; at++) {
      if (memcmp(e->c.body.ptr + at, needles[i], len) == 0) {
        fprintf(stderr, "the answer holds %zu\n", i);
        return true;
      }
    }
  }
  return false;
}

/* The review's last open point: the `signerKey` and `saltSeparator` of an import (an HMAC key, Firebase scrypt's key)
   are kept with the account to check its password and appear in no answer, error message or log line: not in the
   import's own answer or its refusals, not in a lookup, a download, a query, a sign-in that succeeds, fails or cannot
   be evaluated, an update, a tenant's or the project's configuration, and not on the standard streams. The stored
   hash itself is answered redacted. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_imported_key_secrecy(void) {
  /* The corpus key (test_strict_auth_3.inc) as given, as its bytes and as hex; the stored hashes as given and as
     base64url; and the names the stored form keeps the key and the separator under. (`signerKey` itself is no
     needle: the project's configuration answers its own `hashConfig.signerKey`, which is another key.) */
  static const char kKey[] = "ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=";
  static const char *const kSecrets[] = {
      "ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXk", "fireemu-test-signer-key", "66697265656d752d746573742d7369676e65722d6b6579",
      "8VgjOzrpgL/hh8e7rOukk+Gsnf+Fhf96", "8VgjOzrpgL_hh8e7rOukk-Gsnf-Fhf96", "kpTohCD16EXInbtG8sZ026wT5qRpnJow",
      "\"key\":", "\"sep\":",
  };
  const size_t kSecretCount = sizeof(kSecrets) / sizeof(kSecrets[0]);
  const char *hmac_options = kSa3Vectors[sa4_vector("HMAC_SHA256-default")].options;
  const char *scrypt_options = kSa3Vectors[sa4_vector("SCRYPT")].options;
  const char *kHmacUser = kSa3Vectors[sa4_vector("HMAC_SHA256-default")].user;
  const char *kScryptUser = kSa3Vectors[sa4_vector("SCRYPT")].user;
  CHECK(strstr(hmac_options, kKey) != NULL && strstr(scrypt_options, kKey) != NULL);

  /* The standard streams are files for the length of the test. */
  fflush(stdout);
  fflush(stderr);
  int saved_out = dup(STDOUT_FILENO), saved_err = dup(STDERR_FILENO);
  FILE *capture = tmpfile();
  CHECK(saved_out >= 0 && saved_err >= 0 && capture != NULL);
  CHECK(dup2(fileno(capture), STDOUT_FILENO) >= 0 && dup2(fileno(capture), STDERR_FILENO) >= 0);
  bool leaked = false;
#define SA4_QUIET(call)                                    \
  do {                                                     \
    (void)(call);                                          \
    leaked = leaked || sa4_answer_holds(&e, kSecrets, kSecretCount); \
  } while (0)

  for (int profile = 0; profile < 2; profile++) {
    sac_env_t e;
    sat_open(&e, profile ? SAC_EMULATOR : SAC_EXACT);
    const char *tenant = sat_create(&e, profile ? "{}" : kSa4Tenant);
    const char *tenant_batch = sat_path(&e, kSa3Project, tenant, "accounts:batchCreate");
    /* The imports, in the project and in a tenant. */
    SA4_QUIET(sa3_import(&e, kSa3BatchCreate, hmac_options, "hmac", kHmacUser));
    SA4_QUIET(sa3_import(&e, kSa3BatchCreate, scrypt_options, "scrypt", kScryptUser));
    SA4_QUIET(sa3_import(&e, tenant_batch, hmac_options, "hmac", kHmacUser));
    /* Refused imports: a hash that is no base64, a salt that is none, a row error, parameters out of range, an
       unknown algorithm, a key that is no base64, and a request that is no JSON at all. */
    SA4_QUIET(sa3_import(&e, kSa3BatchCreate, hmac_options, "bad-hash", "\"passwordHash\":\"***\""));
    SA4_QUIET(sa3_import(&e, kSa3BatchCreate, hmac_options, "bad-salt", "\"passwordHash\":\"aGFzaA==\",\"salt\":\"***\""));
    SA4_QUIET(sa3_import(&e, kSa3BatchCreate, hmac_options, "bad row id \\u0001", kHmacUser));
    SA4_QUIET(sa3_import(&e, kSa3BatchCreate, hmac_options, "hmac", "\"email\":7"));
    {
      char options[320];
      snprintf(options, sizeof(options), "\"hashAlgorithm\":\"SCRYPT\",\"memoryCost\":99,\"rounds\":8,\"signerKey\":\"%s\"", kKey);
      SA4_QUIET(sa3_import(&e, kSa3BatchCreate, options, "over", kScryptUser));
      snprintf(options, sizeof(options), "\"hashAlgorithm\":\"NO_SUCH\",\"signerKey\":\"%s\"", kKey);
      SA4_QUIET(sa3_import(&e, kSa3BatchCreate, options, "unknown", kHmacUser));
      snprintf(options, sizeof(options), "\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":\"%s***\"", kKey);
      SA4_QUIET(sa3_import(&e, kSa3BatchCreate, options, "bad-key", kHmacUser));
      snprintf(options, sizeof(options), "{\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":\"%s\",\"users\":", kKey);
      SA4_QUIET(sac_owner_post(&e, kSa3BatchCreate, sa2_cstr(&e.arena, femu_slice_from_cstr(options))));
      snprintf(options, sizeof(options), "\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":\"%s\",\"allowOverwrite\":7", kKey);
      SA4_QUIET(sa3_import(&e, kSa3BatchCreate, options, "bad-flag", kHmacUser));
    }
    /* What the administrator reads back. */
    SA4_QUIET(sac_owner_post(&e, kSa3Lookup, "{\"localId\":[\"hmac\",\"scrypt\"]}"));
    SA4_QUIET(sac_owner_post(&e, kSa3Lookup, "{\"email\":[\"hmac@example.com\"]}"));
    SA4_QUIET(sac_owner_post(&e, sat_path(&e, kSa3Project, tenant, "accounts:lookup"), "{\"localId\":[\"hmac\"]}"));
    SA4_QUIET(sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "maxResults=100", ""));
    SA4_QUIET(sac_owner(&e, "GET", sat_path(&e, kSa3Project, tenant, "accounts:batchGet"), "", ""));
    SA4_QUIET(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:query", "{}"));
    SA4_QUIET(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:query", "{\"returnUserInfo\":true,\"expression\":[{\"email\":\"hmac@example.com\"}]}"));
    SA4_QUIET(sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config", "", ""));
    SA4_QUIET(sac_owner(&e, "GET", sat_path(&e, kSa4TenantsV2, tenant, ""), "", ""));
    SA4_QUIET(sac_owner(&e, "GET", kSatTenants, "", ""));
    SA4_QUIET(sac_owner(&e, "GET", "/emulator/v1/projects/p1/config", "", ""));
    SA4_QUIET(sac_owner(&e, "GET", "/emulator/v1/projects/p1/oobCodes", "", ""));
    SA4_QUIET(sac_owner_post(&e, kSa3Update, "{\"localId\":\"scrypt\",\"displayName\":\"S\"}"));
    /* The sign-ins: wrong, right (the answer and its ID token's claims), and after the hash was replaced. */
    SA4_QUIET(sa3_sign_in(&e, "hmac", "password124", NULL));
    SA4_QUIET(sa3_sign_in(&e, "scrypt", "password124", NULL));
    SA4_QUIET(sa3_sign_in(&e, "hmac", "password124", tenant));
    SA4_QUIET(sa3_sign_in(&e, "scrypt", "password123", NULL));
    uint16_t signed_in = sa3_sign_in(&e, "hmac", "password123", NULL);
    leaked = leaked || sa4_answer_holds(&e, kSecrets, kSecretCount);
    if (!profile && signed_in == 200U) {
      const char *tok = sa2_member(&e, "idToken");
      const char *claims = sa2_jwt(&e.arena, tok).claims;
      for (size_t i = 0U; i < kSecretCount; i++) leaked = leaked || strstr(claims, kSecrets[i]) != NULL;
      SA4_QUIET(sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)));
      SA4_QUIET(sac_client(&e, "update", sa2_password_update(&e, tok, "another-password")));
    }
    SA4_QUIET(sac_owner_post(&e, kSa3Lookup, "{\"localId\":[\"hmac\",\"scrypt\"]}"));
    /* An account whose stored spec cannot be evaluated. */
    SA4_QUIET(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"HMAC_SHA512\"", "no-key", kHmacUser));
    SA4_QUIET(sa3_sign_in(&e, "no-key", "password123", NULL));
    /* The account is deleted; the wipe and a reset. */
    SA4_QUIET(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", "{\"localId\":\"scrypt\"}"));
    SA4_QUIET(sac_owner(&e, "DELETE", "/emulator/v1/projects/p1/accounts", "", ""));
    (void)femu_services_reset_all(&e.svc);
    sac_close(&e);
  }
#undef SA4_QUIET

  fflush(stdout);
  fflush(stderr);
  CHECK(dup2(saved_out, STDOUT_FILENO) >= 0 && dup2(saved_err, STDERR_FILENO) >= 0);
  close(saved_out);
  close(saved_err);
  CHECK(!leaked);
  CHECK(femu_auth_import_debug_derivations() > 0U);
  /* Nothing of it reached the streams either. */
  rewind(capture);
  static char logged[65536];
  size_t got = fread(logged, 1U, sizeof(logged) - 1U, capture);
  logged[got] = '\0';
  fclose(capture);
  for (size_t i = 0U; i < kSecretCount; i++) CHECK(strstr(logged, kSecrets[i]) == NULL);
}
