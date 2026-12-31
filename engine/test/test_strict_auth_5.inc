/* Strict-profile compatibility of Auth, fifth unit: what the production recordings still answered differently
   (the session's own update and its administrative fields, linked identities, profile values, legacy Identity
   Toolkit tokens, an API key's project).
   test/test_main.c includes this file after test_strict_auth_4.inc, whose `sac_*`, `sa2_*`, `sat_*`, `sa3_*` and
   `sa4_*` helpers it shares; each suite is listed in FEMU_TEST_SUITES_STRICT_AUTH_5 and in
   test/suites/65-strict-auth-5.suite. */

#define FEMU_TEST_SUITES_STRICT_AUTH_5(X) \
  X(test_strict_auth_5_admin_update_keeps_verified) \
  X(test_strict_auth_5_client_update_privileges) \
  X(test_strict_auth_5_link_provider) \
  X(test_strict_auth_5_profile_values) \
  X(test_strict_auth_5_body_tenant_writes) \
  X(test_strict_auth_5_batch_get_tenant) \
  X(test_strict_auth_5_batch_get_selectors) \
  X(test_strict_auth_5_batch_get_refusal) \
  X(test_strict_auth_5_batch_get_body_oom) \
  X(test_strict_auth_5_query_singleton) \
  X(test_strict_auth_5_query_sorted) \
  X(test_strict_auth_5_batch_get) \
  X(test_strict_auth_5_batch_get_body_pict) \
  X(test_strict_auth_5_admin_without_credential) \
  X(test_strict_auth_5_sign_up_display_name) \
  X(test_strict_auth_5_temporary_proof) \
  X(test_strict_auth_5_legacy_token_issue) \
  X(test_strict_auth_5_legacy_token_edges) \
  X(test_strict_auth_5_legacy_token_pict) \
  X(test_strict_auth_5_legacy_token_routes) \
  X(test_strict_auth_5_session_cookie_duration) \
  X(test_strict_auth_5_mfa_refusal_shape) \
  X(test_strict_auth_5_mfa_display_pict) \
  X(test_strict_auth_5_mfa_display_six_import) \
  X(test_strict_auth_5_mfa_import_limit_pict) \
  X(test_strict_auth_5_mfa_import_duplicate_pict) \
  X(test_strict_auth_5_mfa_import_display) \
  X(test_strict_auth_5_mfa_import_shape_pict) \
  X(test_strict_auth_5_mfa_import_generated_id_pict) \
  X(test_strict_auth_5_mfa_import_long_id_pict) \
  X(test_strict_auth_5_mfa_import_totp) \
  X(test_strict_auth_5_cli_phone_owners) \
  X(test_strict_auth_5_cli_multi_atomic) \
  X(test_strict_auth_5_wipe_starts_epoch) \
  X(test_strict_auth_5_disabled_tenant_admin_lookup) \
  X(test_strict_auth_5_reset_password_policy) \
  X(test_strict_auth_5_verify_email_answer) \
  X(test_strict_auth_5_tenant_second_factors) \
  X(test_strict_auth_5_oidc_provider_configs) \
  X(test_strict_auth_5_session_project) \
  X(test_strict_auth_5_batch_get_refused_key) \
  X(test_strict_auth_5_import_hash_pict) \
  X(test_strict_auth_5_query_edges) \
  X(test_strict_auth_5_default_idp_configs) \
  X(test_strict_auth_5_link_edges) \
  X(test_strict_auth_5_second_factor_edges) \
  X(test_strict_auth_5_default_idp_edges) \
  X(test_strict_auth_5_oidc_edges) \
  X(test_strict_auth_5_session_project_edges) \
  X(test_strict_auth_5_session_key_lifecycle)

static const char kSa5Accounts[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts";
static const char kSa5Update[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update";
static const char kSa5Lookup[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup";

/* A body from a format, in the arena. */
static const char *sa5_fmt(sac_env_t *e, const char *fmt, ...) {
  va_list ap, ap2;
  va_start(ap, fmt);
  va_copy(ap2, ap);
  int n = vsnprintf(NULL, 0U, fmt, ap);
  va_end(ap);
  CHECK(n >= 0);
  char *out = (char *)femu_arena_alloc(&e->arena, (size_t)n + 1U);
  CHECK(out != NULL);
  vsnprintf(out, (size_t)n + 1U, fmt, ap2);
  va_end(ap2);
  return out;
}

/* The status is 200; otherwise the answer is shown. */
static bool sa5_ok(const sac_env_t *e, uint16_t st) {
  if (st == 200U) return true;
  fprintf(stderr, "want 200, got %u %.*s\n", (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  return false;
}

/* The administrator's lookup of `uid` holds `needle`. */
static bool sa5_lookup_has(sac_env_t *e, const char *uid, const char *needle) {
  uint16_t st = sac_owner_post(e, kSa5Lookup, sa5_fmt(e, "{\"localId\":[\"%s\"]}", uid));
  return sac_is(e, st, 200U, needle);
}

static bool sa5_lookup_lacks(sac_env_t *e, const char *uid, const char *needle) {
  uint16_t st = sac_owner_post(e, kSa5Lookup, sa5_fmt(e, "{\"localId\":[\"%s\"]}", uid));
  if (st == 200U && !sac_has(e, needle)) return true;
  fprintf(stderr, "want 200 without %s, got %u %.*s\n", needle, (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  return false;
}

/* An account `uid` with an address and a password, made by the owner; returns its ID token after a sign-in. */
static const char *sa5_account(sac_env_t *e, const char *uid, const char *email) {
  CHECK(sa5_ok(e, sac_owner_post(e, kSa5Accounts, sa5_fmt(e, "{\"localId\":\"%s\",\"email\":\"%s\",\"password\":\"password123\"}", uid, email))));
  CHECK(sa5_ok(e, sac_client(e, "signInWithPassword", sat_password_body(e, email, NULL))));
  return sa2_member(e, "idToken");
}

/* Production keeps `emailVerified` through an administrator's address change (`update`, identity_toolkit.rs
   11961-11967: only a session's own change starts unverified; recording admin/update#change-email), and through
   the address's removal. The emulator profile's change starts unverified, as before. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_admin_update_keeps_verified(void) {
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    bool strict = profile != (int)SAC_EMULATOR;
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"up\",\"email\":\"up@example.com\",\"password\":\"password123\"}")));
    CHECK(sac_is(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"up\",\"emailVerified\":true}"), 200U, "\"emailVerified\":true"));
    uint16_t st = sac_owner_post(&e, kSa5Update, "{\"localId\":\"up\",\"email\":\"up-new@example.com\"}");
    CHECK(sac_is(&e, st, 200U, strict ? "\"emailVerified\":true" : "\"emailVerified\":false"));
    CHECK(sa5_lookup_has(&e, "up", strict ? "\"emailVerified\":true" : "\"emailVerified\":false"));
    /* The same address in another case is no change in either profile. */
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"up\",\"emailVerified\":true}")));
    CHECK(sac_is(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"up\",\"email\":\"UP-new@example.com\"}"), 200U, "\"emailVerified\":true"));
    /* A request that changes the address and states the verification is taken at its word. */
    st = sac_owner_post(&e, kSa5Update, "{\"localId\":\"up\",\"email\":\"up-3@example.com\",\"emailVerified\":false}");
    CHECK(sac_is(&e, st, 200U, "\"emailVerified\":false"));
    sac_close(&e);
  }
}

/* The session's own update (`update`, identity_toolkit.rs 11674-11810, recordings privilege/valid-token-admin-fields
   and privilege/tampered-token): the session is verified first, so a token that does not verify is INVALID_ID_TOKEN
   whatever else the request carries; then `customAttributes` is INSUFFICIENT_PERMISSION, `linkProviderUserInfo`
   UNEXPECTED_PARAMETER, `mfa` and `disableUser` OPERATION_NOT_ALLOWED; `emailVerified` is dropped and a `localId`
   is no selector: the update lands on the session's account and never on the one named. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_client_update_privileges(void) {
  for (int profile = 1; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    const char *tok = sa5_account(&e, "me", "me@example.com");
    (void)sa5_account(&e, "victim", "victim@example.com");

    CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"customAttributes\":\"{\\\"role\\\":\\\"admin\\\"}\"}", tok)),
                           "INSUFFICIENT_PERMISSION"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"customAttributes\":\"\"}", tok)),
                           "INSUFFICIENT_PERMISSION"));
    CHECK(sa5_lookup_lacks(&e, "me", "customAttributes"));
    /* The token is judged before the field. */
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", "{\"idToken\":\"not.a.token\",\"customAttributes\":\"{}\"}"), "INVALID_ID_TOKEN"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", "{\"idToken\":\"not.a.token\",\"disableUser\":true}"), "INVALID_ID_TOKEN"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", "{\"idToken\":\"not.a.token\",\"linkProviderUserInfo\":{}}"), "INVALID_ID_TOKEN"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", "{\"customAttributes\":\"{}\"}"), "MISSING_ID_TOKEN"));
    /* A null `customAttributes` is no field. */
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"customAttributes\":null,\"displayName\":\"Mine\"}", tok))));
    CHECK(sa5_lookup_has(&e, "me", "\"displayName\":\"Mine\""));

    /* `emailVerified` is dropped, true or false. */
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"emailVerified\":true}", tok))));
    CHECK(sa5_lookup_has(&e, "me", "\"emailVerified\":false"));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"me\",\"emailVerified\":true}")));
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"emailVerified\":false}", tok))));
    CHECK(sa5_lookup_has(&e, "me", "\"emailVerified\":true"));

    uint16_t st = sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"linkProviderUserInfo\":{\"providerId\":\"google.com\",\"rawId\":\"raw-priv\"}}", tok));
    CHECK(sa2_refused_with(&e, st, "UNEXPECTED_PARAMETER : link_provider_user_info is not allowed with ID token."));
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"linkProviderUserInfo\":null}", tok)),
                           "UNEXPECTED_PARAMETER : link_provider_user_info is not allowed with ID token."));
    CHECK(sa5_lookup_lacks(&e, "me", "google.com"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"mfa\":{}}", tok)), "OPERATION_NOT_ALLOWED"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"disableUser\":true}", tok)), "OPERATION_NOT_ALLOWED"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"disableUser\":false}", tok)), "OPERATION_NOT_ALLOWED"));
    CHECK(sa5_lookup_lacks(&e, "me", "\"disabled\":true"));
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"disableUser\":null}", tok))));

    /* Another account's `localId` beside the session: the session's account changes, the named one does not. */
    st = sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"localId\":\"victim\",\"displayName\":\"Hijacked\"}", tok));
    CHECK(sac_is(&e, st, 200U, "\"localId\":\"me\""));
    CHECK(sa5_lookup_has(&e, "me", "\"displayName\":\"Hijacked\""));
    CHECK(sa5_lookup_lacks(&e, "victim", "Hijacked"));
    st = sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"localId\":\"nobody\",\"photoUrl\":\"https://example.com/p.png\"}", tok));
    CHECK(sac_is(&e, st, 200U, "\"localId\":\"me\""));
    /* Without a session the named account is not reached either. */
    CHECK(sac_client(&e, "update", "{\"localId\":\"victim\",\"photoUrl\":\"https://example.com/x.png\"}") == 400U);
    CHECK(sa5_lookup_lacks(&e, "victim", "x.png"));
    sac_close(&e);
  }

  /* The emulator profile refuses each of them as before. */
  sac_env_t e;
  sac_open(&e, SAC_EMULATOR);
  const char *tok = sa5_account(&e, "me", "me@example.com");
  (void)sa5_account(&e, "victim", "victim@example.com");
  CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"customAttributes\":\"{}\"}", tok)), "OPERATION_NOT_ALLOWED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"emailVerified\":true}", tok)), "OPERATION_NOT_ALLOWED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"localId\":\"victim\",\"displayName\":\"Hijacked\"}", tok)),
                         "OPERATION_NOT_ALLOWED"));
  CHECK(sa5_lookup_lacks(&e, "victim", "Hijacked"));
  sac_close(&e);
}

static const char *sa5_link(sac_env_t *e, const char *uid, const char *identity) {
  return sa5_fmt(e, "{\"localId\":\"%s\",\"linkProviderUserInfo\":%s}", uid, identity);
}

static bool sa5_federated_lookup_finds(sac_env_t *e, const char *provider, const char *raw_id, const char *uid) {
  uint16_t st = sac_owner_post(e, kSa5Lookup, sa5_fmt(e, "{\"federatedUserId\":[{\"providerId\":\"%s\",\"rawId\":\"%s\"}]}", provider, raw_id));
  if (uid == NULL) return st == 200U && !sac_has(e, "\"localId\"");
  return sac_is(e, st, 200U, sa5_fmt(e, "\"localId\":\"%s\"", uid));
}

/* The administrator's `linkProviderUserInfo` (`parse_identity` 11251-11281, `update` 11896-11903, 11936-11945;
   store.rs `link_federated` 4462-4500, `unlink_federated`; recording auth-account/provider): the identity replaces
   the account's identity at that provider and is listed after the phone and before the password; one another account
   holds is FEDERATED_USER_ID_ALREADY_LINKED; a missing `providerId` or `rawId` is MISSING_IDENTIFIER; `password`,
   `phone` and `emailLink` are INVALID_PROVIDER_ID; a control character is refused. `federatedUserId` looks an
   account up by it, and the index follows an unlink, a replacement and the account's deletion. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_link_provider(void) {
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    const char *tok = sa5_account(&e, "pv", "pv@example.com");
    (void)sa5_account(&e, "other", "other@example.com");
    uint16_t st = sac_owner_post(&e, kSa5Update,
                                 sa5_link(&e, "pv", "{\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\",\"displayName\":\"G User\",\"email\":\"pv@example.com\"}"));
    CHECK(sac_is(&e, st, 200U, "{\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\",\"federatedId\":\"raw-google-1\",\"email\":\"pv@example.com\",\"displayName\":\"G User\"},{\"providerId\":\"password\""));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "pv", "{\"providerId\":\"oidc.fireemu-test\",\"rawId\":\"raw-oidc-1\"}"))));
    CHECK(sa5_lookup_has(&e, "pv", "\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\""));
    CHECK(sa5_lookup_has(&e, "pv", "},{\"providerId\":\"oidc.fireemu-test\",\"rawId\":\"raw-oidc-1\",\"federatedId\":\"raw-oidc-1\"},{\"providerId\":\"password\""));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-1", "pv"));
    CHECK(sa5_federated_lookup_finds(&e, "oidc.fireemu-test", "raw-oidc-1", "pv"));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-oidc-1", NULL));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-2", NULL));

    /* Another account cannot take the identity; the account's own may state it again. */
    CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "other", "{\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\"}")),
                           "FEDERATED_USER_ID_ALREADY_LINKED"));
    CHECK(sa5_lookup_lacks(&e, "other", "google.com"));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-1", "pv"));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "pv", "{\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\",\"displayName\":\"G User\"}"))));
    /* A refused request applies none of itself. */
    st = sac_owner_post(&e, kSa5Update, "{\"localId\":\"other\",\"displayName\":\"Half\",\"linkProviderUserInfo\":{\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\"}}");
    CHECK(sa2_refused_with(&e, st, "FEDERATED_USER_ID_ALREADY_LINKED"));
    CHECK(sa5_lookup_lacks(&e, "other", "Half"));

    static const char *const kMissing[] = {"{\"providerId\":\"google.com\"}", "{\"rawId\":\"r\"}", "{}", "{\"providerId\":\"\",\"rawId\":\"r\"}",
                                           "{\"providerId\":\"google.com\",\"rawId\":\"\"}", "{\"providerId\":\"google.com\",\"rawId\":null}"};
    for (size_t i = 0U; i < sizeof(kMissing) / sizeof(kMissing[0]); i++) {
      CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "other", kMissing[i])),
                             "MISSING_IDENTIFIER : providerId & rawId are both required for provider linking"));
    }
    /* Only `providerId` and `rawId` are required: an empty email is no refusal. */
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "other", "{\"providerId\":\"github.com\",\"rawId\":\"raw-gh\",\"email\":\"\"}"))));
    CHECK(sa5_lookup_has(&e, "other", "\"providerId\":\"github.com\",\"rawId\":\"raw-gh\""));
    static const char *const kReserved[] = {"password", "phone", "emailLink"};
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "other", sa5_fmt(&e, "{\"providerId\":\"%s\",\"rawId\":\"r\"}", kReserved[i]))),
                             "INVALID_PROVIDER_ID"));
    }
    /* NUL and other control characters, and a member of the wrong type. */
    static const char *const kControl[][2] = {
        {"{\"providerId\":\"goo\\u0000gle.com\",\"rawId\":\"r\"}", "providerId"},
        {"{\"providerId\":\"google.com\",\"rawId\":\"r\\u0001\"}", "rawId"},
        {"{\"providerId\":\"google.com\",\"rawId\":\"r\",\"email\":\"a\\u007fb\"}", "email"},
        {"{\"providerId\":\"google.com\",\"rawId\":\"r\",\"displayName\":\"a\\nb\"}", "displayName"},
        {"{\"providerId\":\"google.com\",\"rawId\":\"r\",\"photoUrl\":\"a\\u0085b\"}", "photoUrl"}};
    for (size_t i = 0U; i < sizeof(kControl) / sizeof(kControl[0]); i++) {
      CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "other", kControl[i][0])),
                             sa5_fmt(&e, "INVALID_ARGUMENT : %s must not contain control characters", kControl[i][1])));
    }
    CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "other", "{\"providerId\":7,\"rawId\":\"r\"}")),
                           "INVALID_ARGUMENT : providerId must be a string"));
    CHECK(sa5_lookup_lacks(&e, "other", "providerUserInfo\":[{\"providerId\":\"google.com\""));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "r", NULL));

    /* A second identity at the provider replaces the first, and the first is free again. */
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "pv", "{\"providerId\":\"google.com\",\"rawId\":\"raw-google-2\"}"))));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-1", NULL));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-2", "pv"));
    CHECK(sa5_lookup_lacks(&e, "pv", "raw-google-1"));
    /* The replacement is listed last among the federated identities (`retain` then `push`). */
    CHECK(sa5_lookup_has(&e, "pv", "{\"providerId\":\"oidc.fireemu-test\",\"rawId\":\"raw-oidc-1\",\"federatedId\":\"raw-oidc-1\"},{\"providerId\":\"google.com\",\"rawId\":\"raw-google-2\""));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "other", "{\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\"}"))));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-1", "other"));

    /* The session unlinks its own identity; the index follows. */
    st = sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"deleteProvider\":[\"google.com\"]}", tok));
    CHECK(sac_is(&e, st, 200U, "\"providerUserInfo\":[{\"providerId\":\"oidc.fireemu-test\""));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-2", NULL));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-1", "other"));
    /* A deleted account's identity is free. */
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", "{\"localId\":\"other\"}")));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-1", NULL));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "pv", "{\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\"}"))));
    CHECK(sa5_federated_lookup_finds(&e, "google.com", "raw-google-1", "pv"));

    /* `federatedUserId` of another shape is refused. */
    CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Lookup, "{\"federatedUserId\":{\"providerId\":\"google.com\",\"rawId\":\"raw-google-1\"}}"),
                           "INVALID_ARGUMENT : federatedUserId must be an array of {providerId, rawId}"));
    CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Lookup, "{\"federatedUserId\":[\"google.com\"]}"),
                           "INVALID_ARGUMENT : federatedUserId must be an array of {providerId, rawId}"));
    CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Lookup, "{\"federatedUserId\":[{\"providerId\":\"google.com\"}]}"),
                           "INVALID_ARGUMENT : federatedUserId items require string providerId and rawId"));
    CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Lookup, "{\"federatedUserId\":[{\"providerId\":1,\"rawId\":\"raw-google-1\"}]}"),
                           "INVALID_ARGUMENT : federatedUserId items require string providerId and rawId"));
    sac_close(&e);
  }
}

/* A body `{"idToken":<tok>,"<member>":"<count copies of unit>"}`. */
static const char *sa5_repeat_update(sac_env_t *e, const char *tok, const char *member, const char *unit, size_t count) {
  size_t ul = strlen(unit);
  size_t cap = strlen(tok) + strlen(member) + ul * count + 64U;
  char *out = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(out != NULL);
  int n = snprintf(out, cap, "{\"idToken\":\"%s\",\"%s\":\"", tok, member);
  for (size_t i = 0U; i < count; i++) {
    memcpy(out + n, unit, ul);
    n += (int)ul;
  }
  memcpy(out + n, "\"}", 3U);
  return out;
}

/* Profile values (`parse_update` 11507-11529, `user_json`; recording auth-account/values): a display name is at most
   256 UTF-16 units (INVALID_PROFILE_ATTRIBUTE : Display name too long.); a name or a photo URL set to the empty
   string is reported as the empty string, in the account and in its password provider, until it is deleted. The
   emulator profile takes any length and reports no empty member. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_profile_values(void) {
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    bool strict = profile != (int)SAC_EMULATOR;
    const char *tok = sa5_account(&e, "v", "v@example.com");
    static const char kTooLong[] = "INVALID_PROFILE_ATTRIBUTE : Display name too long.";
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_repeat_update(&e, tok, "displayName", "n", 256U))));
    uint16_t st = sac_client(&e, "update", sa5_repeat_update(&e, tok, "displayName", "n", 257U));
    CHECK(strict ? sa2_refused_with(&e, st, kTooLong) : sa5_ok(&e, st));
    /* U+1D49C is two units: 128 of them fit, 129 do not; U+00E9 is one. */
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_repeat_update(&e, tok, "displayName", "\xF0\x9D\x92\x9C", 128U))));
    st = sac_client(&e, "update", sa5_repeat_update(&e, tok, "displayName", "\xF0\x9D\x92\x9C", 129U));
    CHECK(strict ? sa2_refused_with(&e, st, kTooLong) : sa5_ok(&e, st));
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_repeat_update(&e, tok, "displayName", "\xC3\xA9", 256U))));
    st = sac_client(&e, "update", sa5_repeat_update(&e, tok, "displayName", "\xC3\xA9", 257U));
    CHECK(strict ? sa2_refused_with(&e, st, kTooLong) : sa5_ok(&e, st));
    /* The administrator's update is held to the same length. */
    st = sac_owner_post(&e, kSa5Update, sa5_fmt(&e, "{\"localId\":\"v\",\"displayName\":\"%s\"}", sa2_cstr(&e.arena, sa3_repeat(&e.arena, 'n', 257U))));
    CHECK(strict ? sa2_refused_with(&e, st, kTooLong) : sa5_ok(&e, st));
    if (strict) CHECK(sa5_lookup_lacks(&e, "v", "nnnn"));

    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"displayName\":\"Zed\",\"photoUrl\":\"https://example.com/p.png\"}", tok))));
    st = sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"displayName\":\"\"}", tok));
    CHECK(sa5_ok(&e, st));
    CHECK(sac_has(&e, "\"displayName\":\"\"") == strict);
    CHECK(!sac_has(&e, "Zed"));
    if (strict) {
      CHECK(sac_has(&e, "\"email\":\"v@example.com\",\"displayName\":\"\",\"photoUrl\":\"https://example.com/p.png\"}]"));
      CHECK(sa5_lookup_has(&e, "v", "\"displayName\":\"\",\"photoUrl\":\"https://example.com/p.png\""));
    } else {
      CHECK(sa5_lookup_lacks(&e, "v", "displayName"));
    }
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"photoUrl\":\"\"}", tok))));
    CHECK(sac_has(&e, "\"photoUrl\":\"\"") == strict);
    CHECK(!sac_has(&e, "p.png"));
    if (strict) CHECK(sa5_lookup_has(&e, "v", "\"email\":\"v@example.com\",\"displayName\":\"\",\"photoUrl\":\"\"}]"));
    /* A deletion removes the member; a new value replaces the empty one. */
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"deleteAttribute\":[\"DISPLAY_NAME\"]}", tok))));
    CHECK(sa5_lookup_lacks(&e, "v", "displayName"));
    CHECK(sa5_lookup_has(&e, "v", strict ? "\"photoUrl\":\"\"" : "\"localId\":\"v\""));
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"photoUrl\":\"https://example.com/q.png\"}", tok))));
    CHECK(sa5_lookup_lacks(&e, "v", "\"photoUrl\":\"\""));
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"photoUrl\":\"\"}", tok))));
    CHECK(sa5_ok(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"deleteAttribute\":[\"PHOTO_URL\"]}", tok))));
    CHECK(sa5_lookup_lacks(&e, "v", "photoUrl"));
    sac_close(&e);
  }
}

/* Whether the last answer names the accounts of `order` (comma-separated local IDs), each once, in that order, and
   no other of `q1`..`q5`. */
static bool sa5_order(sac_env_t *e, uint16_t st, const char *order) {
  bool ok = st == 200U;
  const char *body = sa2_cstr(&e->arena, e->c.body);
  const char *at = body;
  size_t named = 0U;
  for (const char *p = order; ok && *p != '\0';) {
    const char *comma = strchr(p, ',');
    size_t len = comma != NULL ? (size_t)(comma - p) : strlen(p);
    const char *needle = sa5_fmt(e, "\"localId\":\"%.*s\"", (int)len, p);
    const char *hit = strstr(at, needle);
    ok = hit != NULL && strstr(hit + 1, needle) == NULL;
    if (ok) at = hit + 1;
    named++;
    p += len + (comma != NULL ? 1U : 0U);
  }
  size_t listed = 0U;
  for (const char *p = body; (p = strstr(p, "\"localId\":\"q")) != NULL; p++) listed++;
  if (ok && listed == named) return true;
  fprintf(stderr, "want %s, got %u %s\n", order, (unsigned)st, body);
  return false;
}

static uint16_t sa5_query(sac_env_t *e, const char *body) {
  return sac_owner_post(e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:query", body);
}

/* Five accounts made a second apart: names Carol, alice, Bob, none, Bob; q3 and q4 with a phone number. */
static void sa5_query_fixture(sac_env_t *e) {
  static const char *const kRows[] = {
      "{\"localId\":\"q1\",\"email\":\"q-carol@example.com\",\"displayName\":\"Carol\"}",
      "{\"localId\":\"q2\",\"email\":\"q-alice@example.com\",\"displayName\":\"alice\"}",
      "{\"localId\":\"q3\",\"email\":\"q-bob@example.com\",\"displayName\":\"Bob\",\"phoneNumber\":\"+16505550106\"}",
      "{\"localId\":\"q4\",\"phoneNumber\":\"+16505550102\"}",
      "{\"localId\":\"q5\",\"email\":\"q-dave@example.com\",\"displayName\":\"Bob\"}"};
  for (size_t i = 0U; i < 5U; i++) {
    sa2_at(e, 1700004000LL + (int64_t)i, 0U);
    CHECK(sa5_ok(e, sac_owner_post(e, kSa5Accounts, kRows[i])));
  }
}

/* Project and tenant may own the same UID. Check each store independently after each write. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_body_tenant_writes(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)p);
    const char *a = sat_create(&e, kSa4Tenant);
    const char *b = sat_create(&e, kSa4Tenant);
    const char *del = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete";
    const char *create = sa5_fmt(&e, "{\"localId\":\"same\",\"email\":\"tenant@example.com\",\"tenantId\":\"%s\"}", a);
    CHECK(sac_owner_post(&e, kSa5Accounts, create) == 200U);
    CHECK(sa4_account_in(&e, a, "same") && !sa4_account_in(&e, NULL, "same"));
    CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"same\",\"displayName\":\"project-original\"}") == 200U);
    const char *update = sa5_fmt(&e, "{\"localId\":\"same\",\"tenantId\":\"%s\",\"displayName\":\"tenant-updated\"}", a);
    const char *remove = sa5_fmt(&e, "{\"localId\":\"same\",\"tenantId\":\"%s\"}", a);
    CHECK(sa2_refused_with(&e, sac_owner_post(&e, sat_path(&e, kSa3Project, b, "accounts:update"), update), "TENANT_ID_MISMATCH"));
    CHECK(sac_req(&e, "POST", kSa5Update, "", NULL, update) != 200U);
    CHECK(sac_req(&e, "POST", del, "", NULL, remove) != 200U);
    CHECK(sa4_account_in(&e, a, "same") && !sac_has(&e, "tenant-updated"));
    CHECK(sac_owner_post(&e, kSa5Update, update) == 200U);
    CHECK(sa4_account_in(&e, a, "same") && sac_has(&e, "tenant-updated"));
    CHECK(sa4_account_in(&e, NULL, "same") && sac_has(&e, "project-original"));
    CHECK(sa5_query(&e, sa5_fmt(&e, "{\"tenantId\":\"%s\"}", a)) == 200U && sac_has(&e, "tenant-updated") && !sac_has(&e, "project-original"));
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:sendOobCode",
                         sa5_fmt(&e, "{\"requestType\":\"PASSWORD_RESET\",\"returnOobLink\":true,\"email\":\"tenant@example.com\",\"tenantId\":\"%s\"}", a)) == 200U);
    CHECK(sac_has(&e, "tenantId="));
    CHECK(sac_owner_post(&e, del, remove) == 200U);
    CHECK(!sa4_account_in(&e, a, "same") && !sa4_account_in(&e, b, "same"));
    CHECK(sa4_account_in(&e, NULL, "same") && sac_has(&e, "project-original"));
    CHECK(sac_owner_post(&e, kSa5Accounts, create) == 200U);
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchDelete",
                         sa5_fmt(&e, "{\"localIds\":[\"same\"],\"force\":true,\"tenantId\":\"%s\"}", a)) == 200U);
    CHECK(!sa4_account_in(&e, a, "same") && sa4_account_in(&e, NULL, "same"));
    if (p != SAC_EMULATOR) {
      CHECK(sa2_refused_with(&e, sac_owner_post(&e, del, "{\"localId\":\"same\",\"tenantId\":\"ghost-12345\"}"), "INVALID_TENANT_ID"));
      CHECK(sa4_account_in(&e, NULL, "same"));
    } else {
      /* Only strict lets a create name another existing tenant. The emulator refuses it and creates the tenant that both selectors name. */
      CHECK(sa2_refused_with(&e, sac_owner_post(&e, sat_path(&e, kSa3Project, b, "accounts"), create), "TENANT_ID_MISMATCH"));
      CHECK(!sa4_account_in(&e, a, "same") && !sa4_account_in(&e, b, "same"));
      CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, "ghost-12345", "accounts"), "{\"localId\":\"same\",\"tenantId\":\"ghost-12345\"}") == 200U);
      CHECK(sa4_account_in(&e, "ghost-12345", "same"));
    }
    sac_close(&e);
  }
}

static FEMU_TEST_NOINLINE void test_strict_auth_5_batch_get_tenant(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)p);
    const char *a = sat_create(&e, kSa4Tenant);
    const char *b = sat_create(&e, kSa4Tenant);
    const char *path = sat_path(&e, kSa3Project, a, "accounts:batchGet");
    const char *project = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet";
    const char *query = sa5_fmt(&e, "maxResults=10&tenantId=%s", a);
    const char *body = sa5_fmt(&e, "{\"tenantId\":\"%s\"}", a);
    CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"project-user\"}") == 200U);
    CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, a, "accounts"), "{\"localId\":\"tenant-user\"}") == 200U);
    const char *other = sa5_fmt(&e, "{\"tenantId\":\"%s\"}", b);
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", project, query, other), "TENANT_ID_MISMATCH"));
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", path, query, other), "TENANT_ID_MISMATCH"));
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", project, "tenantId=ghost-12345", body), "TENANT_ID_MISMATCH"));
    const char *token = sat_sign_up(&e, "other@example.com", b, NULL);
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", project, query, sat_token_body(&e, token, NULL)),
                           "TENANT_ID_MISMATCH : Specified tenant ID mismatches with the ID token."));
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", path, "", sat_token_body(&e, token, NULL)),
                           "TENANT_ID_MISMATCH : Specified tenant ID mismatches with the ID token."));
    /* A download names its tenant with tenantId or the path. An ID token alone never selects a store. */
    CHECK(sac_owner(&e, "GET", project, "", sat_token_body(&e, token, NULL)) == 200U);
    CHECK(sac_has(&e, "project-user") && !sac_has(&e, "other@example.com"));
    /* A null or empty body tenantId names the project. Only the strict profiles refuse another type. */
    CHECK(sac_owner(&e, "GET", project, "", "{\"tenantId\":null}") == 200U && sac_has(&e, "project-user"));
    uint16_t numeric = sac_owner(&e, "GET", project, "", "{\"tenantId\":7}");
    CHECK(p == SAC_EMULATOR ? numeric == 200U && sac_has(&e, "project-user") : sa2_refused_with(&e, numeric, "INVALID_TENANT_ID"));
    CHECK(sac_owner(&e, "GET", project, "", "{\"tenantId\":\"\"}") == 200U && sac_has(&e, "project-user"));
    /* Without the owner credential the refusal does not depend on the tenant selectors. */
    uint16_t refused = sac_req(&e, "GET", project, "", NULL, "");
    const char *refusal = sa2_cstr(&e.arena, e.c.body);
    CHECK(refused != 200U);
    CHECK(sac_req(&e, "GET", project, query, NULL, "") == refused && sac_body_is(&e, refusal));
    CHECK(sac_req(&e, "GET", project, "tenantId=ghost-12345", NULL, "") == refused && sac_body_is(&e, refusal));
    /* All 24 combinations of profile, path, body and query. */
    for (unsigned mask = 0U; mask < 8U; mask++) {
      CHECK(sac_owner(&e, "GET", mask & 1U ? path : project, mask & 2U ? query : "", mask & 4U ? body : "") == 200U);
      CHECK(sac_has(&e, "tenant-user") == (mask != 0U));
      CHECK(sac_has(&e, "project-user") == (mask == 0U));
    }
    const char *prefix = "a&a&a&a&a&a&a&a&" "a&a&a&a&a&a&a&a&" "a&a&a&a&a&a&a&a&" "a&a&a&a&a&a&a&";
    const char *last = sa5_fmt(&e, "%stenantId=%s&&", prefix, a);
    CHECK(sac_owner(&e, "GET", project, last, "") == 200U && sac_has(&e, "tenant-user") && !sac_has(&e, "project-user"));
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", project, sa5_fmt(&e, "a&%s", last), ""), "INVALID_ARGUMENT"));
    CHECK(!sac_has(&e, "project-user"));
    const char *unknown = sat_path(&e, kSa3Project, "ghost-12345", "accounts:batchGet");
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", unknown, "", ""), "INVALID_TENANT_ID"));
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", project, "tenantId=ghost-12345", ""), "INVALID_TENANT_ID"));
    /* A project named "accounts" still needs a collection. The dispatcher leaves the shorter path unhandled. */
    femu_http1_req_t req = {0};
    req.method = femu_slice_from_cstr("GET");
    req.headers[0] = kFixtureOwner;
    req.header_count = 1U;
    req.query_raw = femu_slice_from_cstr("tenantId=ghost-12345");
    req.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/projects/accounts:batchGet");
    uint16_t status = 0U;
    const char *reason = NULL, *type = NULL;
    CHECK(!femu_services_dispatch_http1(&e.svc, &req, femu_slice_from_cstr("accounts"), e.c.now, &e.arena,
                                         &status, &reason, &type, e.c.xh, &e.c.xhc, &e.c.body));
    req.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/projects/accounts/accounts:batchGet");
    CHECK(femu_services_dispatch_http1(&e.svc, &req, femu_slice_from_cstr("accounts"), e.c.now, &e.arena,
                                        &status, &reason, &type, e.c.xh, &e.c.xhc, &e.c.body));
    CHECK(sa2_refused_with(&e, status, "INVALID_TENANT_ID"));
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", path, sa5_fmt(&e, "tenantId=%s", b), ""), "TENANT_ID_MISMATCH"));
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", path, "tenantId=ghost-12345", ""), "TENANT_ID_MISMATCH"));
    CHECK(sac_req(&e, "GET", project, query, NULL, "") != 200U && !sac_has(&e, "tenant-user"));
    if (p == SAC_EMULATOR) {
      /* The emulator still allows an Admin write to create the named tenant. */
      CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"new-user\",\"tenantId\":\"ghost-12345\"}") == 200U);
      CHECK(sac_owner(&e, "GET", project, "tenantId=ghost-12345", "") == 200U && sac_has(&e, "new-user"));
    }
    sac_close(&e);
  }
}

/* A download reads every tenantId of the query. A repeated one is ambiguous, and one that disagrees with the path or
   the body is refused even when it is empty. No refusal returns an account. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_batch_get_selectors(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)p);
    const char *a = sat_create(&e, kSa4Tenant);
    const char *b = sat_create(&e, kSa4Tenant);
    const char *project = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet";
    const char *path = sat_path(&e, kSa3Project, a, "accounts:batchGet");
    CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"project-user\"}") == 200U);
    CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, a, "accounts"), "{\"localId\":\"a-user\"}") == 200U);
    CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, b, "accounts"), "{\"localId\":\"b-user\"}") == 200U);
    const char *const repeated[] = {
        sa5_fmt(&e, "tenantId=%s&tenantId=%s", a, b),
        sa5_fmt(&e, "tenantId=%s&tenantId=%s", a, a),
        sa5_fmt(&e, "tenantId=&tenantId=%s", b),
        sa5_fmt(&e, "tenantId=%s&tenantId=", a),
        sa5_fmt(&e, "tenantId&tenantId=%s", a),
        "tenantId=&tenantId=",
        sa5_fmt(&e, "tenantId=%s&maxResults=10&&tenant%%49d=%s", a, b),
        sa5_fmt(&e, "maxResults=10&%%74enantId=%s&tenantId=%s&x=1", a, b),
    };
    for (size_t i = 0U; i < sizeof(repeated) / sizeof(repeated[0]); i++) {
      CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", project, repeated[i], ""), "INVALID_ARGUMENT"));
      CHECK(!sac_has(&e, "-user"));
      CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", path, repeated[i], ""), "INVALID_ARGUMENT"));
      CHECK(!sac_has(&e, "-user"));
    }
    /* An empty value names the project, so it contradicts a tenant path or a tenant in the body. */
    static const char *const empty[] = {"tenantId=", "tenantId", "maxResults=10&tenantId=", "tenant%49d=&maxResults=10"};
    for (size_t i = 0U; i < sizeof(empty) / sizeof(empty[0]); i++) {
      CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", path, empty[i], ""), "TENANT_ID_MISMATCH"));
      CHECK(!sac_has(&e, "-user"));
      CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", project, empty[i], sa5_fmt(&e, "{\"tenantId\":\"%s\"}", a)), "TENANT_ID_MISMATCH"));
      CHECK(!sac_has(&e, "-user"));
      CHECK(sac_owner(&e, "GET", project, empty[i], "") == 200U);
      CHECK(sac_has(&e, "project-user") && !sac_has(&e, "a-user") && !sac_has(&e, "b-user"));
    }
    /* A body that is not one JSON document names no tenant, even when a complete object precedes the error. */
    CHECK(sac_owner(&e, "GET", project, "", sa5_fmt(&e, "{\"tenantId\":\"%s\"} x", a)) == 200U);
    CHECK(sac_has(&e, "project-user") && !sac_has(&e, "a-user"));
    /* One occurrence still selects its tenant, escaped or not. Similar names and values are not occurrences. */
    const char *const single[] = {
        sa5_fmt(&e, "tenantId=%s", a),
        sa5_fmt(&e, "tenant%%49d=%s&maxResults=10", a),
        sa5_fmt(&e, "xtenantId=%s&tenantId=%s&tenantIds=%s&tenantid=%s", b, a, b, b),
        sa5_fmt(&e, "x=tenantId&tenantId=%s&y=tenantId=%s", a, b),
    };
    for (size_t i = 0U; i < sizeof(single) / sizeof(single[0]); i++) {
      for (int scoped = 0; scoped < 2; scoped++) {
        CHECK(sac_owner(&e, "GET", scoped ? path : project, single[i], "") == 200U);
        CHECK(sac_has(&e, "a-user") && !sac_has(&e, "b-user") && !sac_has(&e, "project-user"));
      }
    }
    sac_close(&e);
  }
}

/* Without the owner credential a download gets one refusal, byte for byte, whatever tenant the path, the query or the
   body names and whether or not it exists. The request creates no tenant. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_batch_get_refusal(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)p);
    const char *a = sat_create(&e, kSa4Tenant);
    const char *deleted = sat_create(&e, kSa4Tenant);
    CHECK(sac_owner(&e, "DELETE", sa5_fmt(&e, "%s/%s", kSatTenants, deleted), "", "") == 200U);
    const char *project = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet";
    const char *const paths[] = {project, sat_path(&e, kSa3Project, a, "accounts:batchGet"),
                                 sat_path(&e, kSa3Project, "ghost-12345", "accounts:batchGet"),
                                 sat_path(&e, kSa3Project, deleted, "accounts:batchGet")};
    const char *const queries[] = {"", sa5_fmt(&e, "tenantId=%s", a), "tenantId=ghost-12345", "tenantId=",
                                   sa5_fmt(&e, "tenantId=%s&tenantId=ghost-12345", a)};
    const char *const bodies[] = {"", "{\"tenantId\":7}", "{\"tenantId\":\"ghost-12345\"}", "{\"tenantId\":{}}", "{",
                                  sa5_fmt(&e, "{\"tenantId\":\"%s\"}", a), sa5_fmt(&e, "{\"tenantId\":\"%s\"}", deleted)};
    /* No credential, one that is no token, and the ID token of an account, which is not the owner credential. */
    const char *const callers[] = {NULL, "Bearer not-the-owner", sa5_fmt(&e, "Bearer %s", sat_sign_up(&e, "member@example.com", a, NULL))};
    for (size_t c = 0U; c < sizeof(callers) / sizeof(callers[0]); c++) {
      uint16_t refused = sac_req(&e, "GET", project, "", callers[c], "");
      const char *refusal = sa2_cstr(&e.arena, e.c.body);
      CHECK(refused == 403U || refused == 401U);
      for (size_t i = 0U; i < sizeof(paths) / sizeof(paths[0]); i++) {
        for (size_t q = 0U; q < sizeof(queries) / sizeof(queries[0]); q++) {
          for (size_t b = 0U; b < sizeof(bodies) / sizeof(bodies[0]); b++) {
            uint16_t status = sac_req(&e, "GET", paths[i], queries[q], callers[c], bodies[b]);
            if (status != refused || !sac_body_is(&e, refusal)) {
              fprintf(stderr, "profile %d caller %zu path %zu query %zu body %zu: %u %.*s\n", p, c, i, q, b, (unsigned)status,
                      (int)e.c.body.len, (const char *)e.c.body.ptr);
            }
            CHECK(status == refused && sac_body_is(&e, refusal));
          }
        }
      }
    }
    CHECK(sa2_refused_with(&e, sac_owner(&e, "GET", paths[2], "", ""), "INVALID_TENANT_ID"));
    sac_close(&e);
  }
}

/* A body the arena cannot hold is a 500. It must not be read as `{}`, which would drop its tenantId and answer from the
   project's store. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_batch_get_body_oom(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)p);
    const char *a = sat_create(&e, kSa4Tenant);
    CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"project-user\"}") == 200U);
    CHECK(sac_owner_post(&e, sat_path(&e, kSa3Project, a, "accounts"), "{\"localId\":\"tenant-user\"}") == 200U);
    /* An escaped string is copied into the arena, so this one needs more room than the rest of the request. */
    char pad[16385];
    memset(pad, 'x', sizeof(pad) - 1U);
    pad[0] = '\\';
    pad[1] = 'n';
    pad[sizeof(pad) - 1U] = '\0';
    size_t body_cap = sizeof(pad) + 256U;
    char *body = (char *)femu_arena_alloc(&e.arena, body_cap);
    CHECK(body != NULL);
    snprintf(body, body_cap, "{\"tenantId\":\"%s\",\"pad\":\"%s\"}", a, pad);
    size_t failures = 0U, successes = 0U;
    for (size_t cap = 4096U; cap <= 262144U; cap += cap < 32768U ? 1024U : 32768U) {
      femu_arena_t tight;
      CHECK(femu_arena_init_bounded(&tight, cap, cap));
      femu_http1_req_t req = {0};
      req.method = femu_slice_from_cstr("GET");
      req.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet");
      req.headers[0] = kFixtureOwner;
      req.header_count = 1U;
      req.body = femu_slice_from_cstr(body);
      uint16_t status = 0U;
      const char *reason = NULL, *type = NULL;
      CHECK(femu_services_dispatch_http1(&e.svc, &req, femu_slice_from_cstr("p1"), e.c.now, &tight, &status, &reason, &type,
                                         e.c.xh, &e.c.xhc, &e.c.body));
      CHECK(!sac_has(&e, "project-user"));
      if (status == 200U) {
        CHECK(sac_has(&e, "tenant-user"));
        successes++;
      } else {
        CHECK(status == 500U && tight.allocation_failed);
        failures++;
      }
      femu_arena_destroy(&tight);
    }
    CHECK(failures > 0U && successes > 0U);
    sac_close(&e);
  }
}

/* All 24 combinations of profile, shape, match and response mode, including byte-for-byte equivalence. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_query_singleton(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    sa5_query_fixture(&e);
    for (int hit = 0; hit < 2; hit++) {
      for (int list = 0; list < 2; list++) {
        const char *clause = hit ? "{\"email\":\"Q-BOB@example.com\"}" : "{\"email\":\"missing@example.com\"}";
        const char *info = list ? "\"returnUserInfo\":true,\"limit\":5" : "\"returnUserInfo\":false";
        CHECK(sa5_query(&e, sa5_fmt(&e, "{%s,\"expression\":%s}", info, clause)) == 200U);
        CHECK(sac_has(&e, hit ? "\"recordsCount\":\"1\"" : "\"recordsCount\":\"0\""));
        CHECK(sac_has(&e, "\"localId\":\"q3\"") == (list && hit));
        CHECK(!sac_has(&e, "\"localId\":\"q1\""));
        const char *expected = sa2_cstr(&e.arena, e.c.body);
        CHECK(sa5_query(&e, sa5_fmt(&e, "{%s,\"expression\":[%s]}", info, clause)) == 200U && sac_body_is(&e, expected));
      }
    }
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":{\"phoneNumber\":\"+16505550102\"}}"), "q4"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":{\"userId\":\"q2\"}}"), "q2"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":{}}"), "q1,q2,q3,q4,q5"));
    CHECK(sa5_query(&e, "{\"expression\":42}") == 400U);
    CHECK(sa5_query(&e, "{\"expression\":\"bad\"}") == 400U);
    CHECK(sa5_query(&e, "{\"expression\":{\"email\":42}}") == 400U);
    sac_close(&e);
  }
}

/* The administrator's query under strict (`admin_query` 12354-12414, `production_admin_query_page` 12471-12505,
   `validate_production_admin_query_enums`, `parse_admin_query_expressions`; store.rs `matching_page` 3347-3380;
   recording auth-account/admin/query): a page sorted by the named field, an account without the field first, ties in
   ascending ID order in both directions; `recordsCount` counts the page and an empty page has no `userInfo`; only the
   first expression is evaluated; a negative offset is production's internal error; an unknown `sortBy` is the proto
   decoder's refusal. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_query_sorted(void) {
  for (int profile = 1; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    sa5_query_fixture(&e);
    CHECK(sa5_order(&e, sa5_query(&e, "{}"), "q1,q2,q3,q4,q5"));
    CHECK(sac_has(&e, "{\"recordsCount\":\"5\","));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"USER_ID\",\"order\":\"DESC\",\"limit\":\"10\"}"), "q5,q4,q3,q2,q1"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"SORT_BY_FIELD_UNSPECIFIED\",\"order\":\"ORDER_UNSPECIFIED\"}"), "q1,q2,q3,q4,q5"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"NAME\",\"order\":\"ASC\",\"limit\":\"10\"}"), "q4,q3,q5,q1,q2"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"NAME\",\"order\":\"DESC\",\"limit\":\"10\"}"), "q2,q1,q3,q5,q4"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"USER_EMAIL\",\"order\":\"ASC\"}"), "q4,q2,q3,q1,q5"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"USER_EMAIL\",\"order\":\"DESC\"}"), "q5,q1,q3,q2,q4"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"CREATED_AT\",\"order\":\"ASC\"}"), "q1,q2,q3,q4,q5"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"CREATED_AT\",\"order\":\"DESC\"}"), "q5,q4,q3,q2,q1"));
    /* Nobody signed in: every account ties, so both directions are the ID order. */
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"LAST_LOGIN_AT\",\"order\":\"DESC\"}"), "q1,q2,q3,q4,q5"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"LAST_LOGIN_AT\",\"order\":\"ASC\"}"), "q1,q2,q3,q4,q5"));
    /* An account that signed in is after those that never did, and first when descending. */
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"q3\",\"password\":\"password123\"}")));
    CHECK(sa5_ok(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "q-bob@example.com", NULL))));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"LAST_LOGIN_AT\",\"order\":\"ASC\"}"), "q1,q2,q4,q5,q3"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"LAST_LOGIN_AT\",\"order\":\"DESC\"}"), "q3,q1,q2,q4,q5"));

    /* The page: `recordsCount` is its size. */
    CHECK(sa5_query(&e, "{\"limit\":\"0\"}") == 200U && sac_body_is(&e, "{\"recordsCount\":\"0\"}"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"limit\":\"2\",\"offset\":\"1\",\"sortBy\":\"USER_ID\",\"order\":\"ASC\"}"), "q2,q3"));
    CHECK(sac_has(&e, "{\"recordsCount\":\"2\","));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"limit\":2,\"offset\":4}"), "q5"));
    CHECK(sa5_query(&e, "{\"offset\":\"5\"}") == 200U && sac_body_is(&e, "{\"recordsCount\":\"0\"}"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"limit\":\"10000\"}"), "q1,q2,q3,q4,q5"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"limit\":\"10001\"}"), "INVALID_ARGUMENT : invalid limit"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"limit\":\"-1\"}"), "INVALID_ARGUMENT : invalid limit"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"limit\":\"ten\"}"), "INVALID_ARGUMENT : invalid limit"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"limit\":true}"), "INVALID_ARGUMENT : invalid limit"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"offset\":\"x\"}"), "INVALID_ARGUMENT : invalid offset"));
    CHECK(sa3_backend_error(&e, sa5_query(&e, "{\"offset\":\"-1\"}")));
    CHECK(sa3_backend_error(&e, sa5_query(&e, "{\"offset\":-1}")));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"limit\":null,\"offset\":null}"), "q1,q2,q3,q4,q5"));

    /* Only the first expression is read; each is still typed. */
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":[{\"userId\":\"q2\"},{\"userId\":\"q3\"}]}"), "q2"));
    CHECK(sac_has(&e, "{\"recordsCount\":\"1\","));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":[{\"email\":\"Q-BOB@example.com\"}]}"), "q3"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":[{\"phoneNumber\":\"+16505550102\"}]}"), "q4"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":[{\"userId\":\"q2\",\"email\":\"q-bob@example.com\"}]}"), "q3"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":[{}]}"), "q1,q2,q3,q4,q5"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":[{\"email\":\"\"}]}"), "q1,q2,q3,q4,q5"));
    CHECK(sa5_query(&e, "{\"expression\":[{\"email\":\"nobody@example.com\"}]}") == 200U && sac_body_is(&e, "{\"recordsCount\":\"0\"}"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"expression\":[{\"userId\":\"q2\"},{\"userId\":7}]}"), "INVALID_ARGUMENT : invalid expression selector"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"expression\":[{\"userId\":\"q\\u00002\"}]}"), "INVALID_ARGUMENT : invalid expression selector"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"expression\":[{\"uid\":\"q2\"}]}"), "INVALID_ARGUMENT : unknown expression field"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"expression\":[\"q2\"]}"), "INVALID_ARGUMENT : expression must be an object"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":{}}"), "q1,q2,q3,q4,q5"));

    /* The enums. */
    uint16_t st = sa5_query(&e, "{\"sortBy\":\"NOT_A_FIELD\"}");
    CHECK(st == 400U && sac_body_is(&e,
        "{\"error\":{\"code\":400,\"message\":\"Invalid value at 'sort_by' (type.googleapis.com/google.cloud.identitytoolkit.v1.QueryUserInfoRequest.SortByField), \\\"NOT_A_FIELD\\\"\","
        "\"errors\":[{\"message\":\"Invalid value at 'sort_by' (type.googleapis.com/google.cloud.identitytoolkit.v1.QueryUserInfoRequest.SortByField), \\\"NOT_A_FIELD\\\"\",\"reason\":\"invalid\"}],"
        "\"status\":\"INVALID_ARGUMENT\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":\"sort_by\","
        "\"description\":\"Invalid value at 'sort_by' (type.googleapis.com/google.cloud.identitytoolkit.v1.QueryUserInfoRequest.SortByField), \\\"NOT_A_FIELD\\\"\"}]}]}}"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"sortBy\":7}"), "INVALID_ARGUMENT : invalid sortBy"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"order\":\"UP\"}"), "INVALID_ARGUMENT : invalid order"));
    CHECK(sa5_order(&e, sa5_query(&e, "{\"order\":1}"), "q1,q2,q3,q4,q5"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"order\":3}"), "INVALID_ARGUMENT : invalid order"));
    /* The count alone: of the matching accounts, and it takes no page. */
    CHECK(sa5_query(&e, "{\"returnUserInfo\":false}") == 200U && sac_body_is(&e, "{\"recordsCount\":\"5\"}"));
    CHECK(sa5_query(&e, "{\"returnUserInfo\":false,\"expression\":[{\"userId\":\"q2\"}]}") == 200U && sac_body_is(&e, "{\"recordsCount\":\"1\"}"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"returnUserInfo\":false,\"limit\":\"1\"}"), "INVALID_ARGUMENT : limit and offset require returnUserInfo"));
    CHECK(sac_is(&e, sa5_query(&e, "{\"returnUserInfo\":false,\"sortBy\":\"NOPE\"}"), 400U, "Invalid value at 'sort_by'"));
    CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"returnUserInfo\":\"no\"}"), "INVALID_ARGUMENT : returnUserInfo must be a boolean"));
    /* Without the owner's credential nothing is listed. */
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:query", "key=fake-api-key", NULL, "{}") != 200U);
    CHECK(!sac_has(&e, "q-carol"));
    sac_close(&e);
  }
  /* The emulator profile ignores sort fields and page selection and rejects multiple expressions. */
  sac_env_t e;
  sac_open(&e, SAC_EMULATOR);
  sa5_query_fixture(&e);
  CHECK(sa5_order(&e, sa5_query(&e, "{\"limit\":\"0\"}"), "q1,q2,q3,q4,q5"));
  CHECK(sac_has(&e, "\"recordsCount\":\"5\""));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"NOT_A_FIELD\"}"), "q1,q2,q3,q4,q5"));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"USER_EMAIL\",\"order\":\"DESC\",\"offset\":1}"), "q5,q4,q3,q2,q1"));
  CHECK(sa5_query(&e, "{\"expression\":[{\"userId\":\"q2\"},{\"userId\":\"q3\"}]}") == 501U);
  CHECK(sac_body_is(&e, "{\"error\":{\"code\":501,\"errors\":[{\"message\":\"expression is not implemented.\",\"reason\":\"unimplemented\"}],"
                        "\"message\":\"expression is not implemented.\",\"status\":\"NOT_IMPLEMENTED\"}}"));
  sac_close(&e);
}

static uint16_t sa5_batch_get(sac_env_t *e, const char *query) {
  return sac_owner(e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", query, "");
}

/* The text of member `name` of the user `uid` in a download answer ("" when absent). */
static const char *sa5_download_member(sac_env_t *e, const char *uid, const char *name) {
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(&e->arena, e->c.body);
  CHECK(femu_json_parse(copy, &e->arena, &root) == FEMU_JSON_OK);
  const femu_json_val_t *users = femu_json_object_get(&root, femu_slice_from_cstr("users"));
  for (size_t i = 0U; users != NULL && users->kind == FEMU_JSON_ARRAY && i < users->u.array_val.count; i++) {
    const femu_json_val_t *u = &users->u.array_val.items[i];
    const femu_json_val_t *id = femu_json_object_get(u, femu_slice_from_cstr("localId"));
    const femu_json_val_t *v = femu_json_object_get(u, femu_slice_from_cstr(name));
    if (id != NULL && id->kind == FEMU_JSON_STRING && femu_slice_eq(id->u.str_val, femu_slice_from_cstr(uid))) {
      return v != NULL && v->kind == FEMU_JSON_STRING ? sa2_cstr(&e->arena, v->u.str_val) : "";
    }
  }
  return "";
}

/* The administrator's download under strict (`admin_batch_get` 13234-13294; recording auth-account/admin/batch-get):
   `maxResults` 0 answers no user and anything above 1000 is 1000; a page without a user has no `users`; any string
   is read as the last ID of the page before; an account with a password carries `passwordHash`, `salt` and
   `version` 0. The reference sends its stored digest; here the two are keyed digests of it, so that nothing a
   password could be tested against leaves the store (the imported-key review of the fourth unit). */
static FEMU_TEST_NOINLINE void test_strict_auth_5_batch_get(void) {
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    bool strict = profile != (int)SAC_EMULATOR;
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"g1\",\"email\":\"g1@example.com\",\"password\":\"password123\"}")));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"g2\",\"email\":\"g2@example.com\",\"disabled\":true}")));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"g3\",\"phoneNumber\":\"+16505550104\"}")));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"g4\",\"email\":\"g4@example.com\",\"password\":\"password123\"}")));
    femu_slice_t stored;
    CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/g1"), &stored));
    femu_json_val_t rec;
    CHECK(femu_json_parse(femu_svc_arena_dup(&e.arena, stored), &e.arena, &rec) == FEMU_JSON_OK);
    const char *stored_hash = sa2_cstr(&e.arena, femu_json_object_get(&rec, femu_slice_from_cstr("passwordHash"))->u.str_val);
    CHECK(strlen(stored_hash) == 64U);

    CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=1000")));
    CHECK(!sac_has(&e, stored_hash));
    const char *hash1 = sa5_download_member(&e, "g1", "passwordHash");
    const char *salt1 = sa5_download_member(&e, "g1", "salt");
    const char *hash4 = sa5_download_member(&e, "g4", "passwordHash");
    if (strict) {
      /* 32 and 16 bytes in standard Base64; the same password on two accounts shows two values. */
      CHECK(strlen(hash1) == 44U && strlen(salt1) == 24U && strcmp(hash1, "UkVEQUNURUQ=") != 0);
      CHECK(strcmp(hash1, hash4) != 0 && strcmp(salt1, sa5_download_member(&e, "g4", "salt")) != 0);
      /* One-character IDs are as much of the material. */
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"a\",\"email\":\"a@example.com\",\"password\":\"password123\"}")));
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"b\",\"email\":\"b@example.com\",\"password\":\"password123\"}")));
      CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=1000")));
      CHECK(strcmp(sa5_download_member(&e, "a", "salt"), sa5_download_member(&e, "b", "salt")) != 0);
      CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchDelete", "{\"localIds\":[\"a\",\"b\"],\"force\":true}")));
      CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=1000")));
      CHECK(sac_has(&e, "\"version\":0"));
      CHECK(strcmp(sa5_download_member(&e, "g2", "passwordHash"), "") == 0 && strcmp(sa5_download_member(&e, "g2", "salt"), "") == 0);
      /* It is not the stored digest in another alphabet. */
      femu_slice_t raw;
      CHECK(femu_base64_std_decode(femu_slice_from_cstr(hash1), &e.arena, &raw) == FEMU_CRYPTO_OK && raw.len == 32U);
      char raw_hex[65];
      sac_hex(raw.ptr, raw_hex);
      CHECK(strcmp(raw_hex, stored_hash) != 0);
      /* Stable from one download to the next, and no other answer carries it. */
      CHECK(sa5_ok(&e, sa5_batch_get(&e, "")));
      CHECK(strcmp(hash1, sa5_download_member(&e, "g1", "passwordHash")) == 0 && strcmp(salt1, sa5_download_member(&e, "g1", "salt")) == 0);
      CHECK(sa5_lookup_has(&e, "g1", "\"passwordHash\":\"UkVEQUNURUQ=\""));
      CHECK(!sac_has(&e, "salt") && !sac_has(&e, hash1));
    } else {
      CHECK(strcmp(hash1, "UkVEQUNURUQ=") == 0 && strcmp(salt1, "") == 0 && !sac_has(&e, "version"));
    }

    /* A strict download reads page controls from a GET body when the query omits them. */
    uint16_t body_st = sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "", "{\"maxResults\":1,\"nextPageToken\":\"g1\"}");
    CHECK(sa5_ok(&e, body_st));
    if (strict) CHECK(sac_has(&e, "\"localId\":\"g2\"") && !sac_has(&e, "\"localId\":\"g3\"") && sac_has(&e, "\"nextPageToken\":\"g2\""));
    else CHECK(sac_has(&e, "\"localId\":\"g1\"") && sac_has(&e, "\"localId\":\"g4\""));
    body_st = sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "", "{\"maxResults\":\"+1\"}");
    CHECK(sa5_ok(&e, body_st));
    if (strict) CHECK(sac_has(&e, "\"nextPageToken\":\"g1\"") && !sac_has(&e, "\"localId\":\"g2\""));
    else CHECK(sac_has(&e, "\"localId\":\"g4\""));
    body_st = sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "", "{\"maxResults\":\"bad\"}");
    if (strict) CHECK(sa2_refused_with(&e, body_st, "INVALID_ARGUMENT : maxResults must be a number"));
    else CHECK(sa5_ok(&e, body_st));
    body_st = sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "maxResults=2&nextPageToken=g2", "{\"maxResults\":1,\"nextPageToken\":\"g1\"}");
    CHECK(sa5_ok(&e, body_st) && sac_has(&e, "\"localId\":\"g3\"") && sac_has(&e, "\"localId\":\"g4\"") && !sac_has(&e, "\"localId\":\"g2\""));

    uint16_t st = sa5_batch_get(&e, "maxResults=0");
    CHECK(st == 200U && sac_body_is(&e, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\"}"));
    CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=%2B1")) && sac_has(&e, "\"nextPageToken\":\"g1\""));
    CHECK(sa2_refused_with(&e, sa5_batch_get(&e, "maxResults=+1"), "INVALID_ARGUMENT : maxResults must be a number"));
    CHECK(sa2_refused_with(&e, sa5_batch_get(&e, "maxResults="), "INVALID_ARGUMENT : maxResults must be a number"));
    body_st = sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "", "{\"maxResults\":\"\"}");
    if (strict) CHECK(sa2_refused_with(&e, body_st, "INVALID_ARGUMENT : maxResults must be a number"));
    else CHECK(sa5_ok(&e, body_st));
    CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=1001")));
    CHECK(sac_has(&e, "\"localId\":\"g1\"") && sac_has(&e, "\"localId\":\"g4\"") && !sac_has(&e, "nextPageToken"));
    CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=2")));
    CHECK(sac_has(&e, "\"localId\":\"g2\"") && !sac_has(&e, "\"localId\":\"g3\"") && sac_has(&e, "\"nextPageToken\":\"g2\""));
    CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=2&nextPageToken=g2")));
    CHECK(sac_has(&e, "\"localId\":\"g3\"") && sac_has(&e, "\"localId\":\"g4\"") && !sac_has(&e, "nextPageToken") && !sac_has(&e, "\"localId\":\"g2\""));
    /* Any string is a place in the ID order. */
    CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=2&nextPageToken=not-a-token")));
    CHECK(sac_body_is(&e, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\"}"));
    CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=2&nextPageToken=a")));
    CHECK(sac_has(&e, "\"localId\":\"g1\""));
    CHECK(sa5_ok(&e, sa5_batch_get(&e, "nextPageToken=h")));
    CHECK(sac_body_is(&e, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\"}"));
    st = sa5_batch_get(&e, "maxResults=two");
    CHECK(sa2_refused_with(&e, st, "INVALID_ARGUMENT : maxResults must be a number"));
    CHECK(sa2_refused_with(&e, sa5_batch_get(&e, "maxResults=-1"), "INVALID_ARGUMENT : maxResults must be a number"));
    /* Not without the owner's credential. */
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "key=fake-api-key", NULL, "") != 200U);
    CHECK(!sac_has(&e, "g1@example.com"));
    sac_close(&e);
  }
}

/* An administrative route without an `Authorization` header under strict (`caller_identity_check` 5418-5465,
   `admin_request_guard` 1735-1752, `session_management_credentials_missing` 1666-1691; recording
   auth-account/privilege/credentials, auth-credential/session-cookie/sessions#client-api-key): an API key names a
   caller but cannot address a project, no key at all is an unregistered caller, and session management has its own
   refusal of a key. Nothing is read or written either way. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_admin_without_credential(void) {
  static const char kNoProject[] =
      "{\"error\":{\"code\":400,\"message\":\"INSUFFICIENT_PERMISSION : Only authenticated requests can specify target_project_id.\","
      "\"errors\":[{\"message\":\"INSUFFICIENT_PERMISSION : Only authenticated requests can specify target_project_id.\","
      "\"domain\":\"global\",\"reason\":\"invalid\"}]}}";
  static const char kUnregistered[] =
      "{\"error\":{\"code\":403,\"message\":\"Method doesn't allow unregistered callers (callers without established identity). "
      "Please use API Key or other form of API consumer identity to call this API.\",\"errors\":[{\"message\":\"Method doesn't allow "
      "unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to "
      "call this API.\",\"domain\":\"global\",\"reason\":\"forbidden\"}],\"status\":\"PERMISSION_DENIED\"}}";
  static const char *const kPosts[] = {
      "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
      "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup",
      "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
      "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:query",
      "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete",
      "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate",
      "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchDelete",
      "/identitytoolkit.googleapis.com/v1/projects/other/accounts:lookup",
      "/identitytoolkit.googleapis.com/v1/projects/p1/tenants/t1/accounts:lookup",
      "/identitytoolkit.googleapis.com/v2/projects/p1/tenants"};
  static const char kBody[] = "{\"localId\":\"w1\",\"email\":\"taken@example.com\",\"force\":true,\"localIds\":[\"w1\"],\"users\":[{\"localId\":\"w2\"}]}";
  for (int profile = 1; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"w1\",\"email\":\"w1@example.com\"}")));
    for (size_t i = 0U; i < sizeof(kPosts) / sizeof(kPosts[0]); i++) {
      CHECK(sac_req(&e, "POST", kPosts[i], "key=fake-api-key", NULL, kBody) == 400U && sac_body_is(&e, kNoProject));
      CHECK(sac_req(&e, "POST", kPosts[i], "", NULL, kBody) == 403U && sac_body_is(&e, kUnregistered));
    }
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "key=fake-api-key", NULL, "") == 400U &&
          sac_body_is(&e, kNoProject));
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", "", NULL, "") == 403U &&
          sac_body_is(&e, kUnregistered));
    /* Session management names the credential it wanted. */
    uint16_t st = sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie", "key=fake-api-key", NULL,
                          "{\"idToken\":\"x\",\"validDuration\":\"300\"}");
    CHECK(st == 401U && sac_body_is(&e,
        "{\"error\":{\"code\":401,\"message\":\"API keys are not supported by this API. Expected OAuth2 access token or other "
        "authentication credentials that assert a principal. See https://cloud.google.com/docs/authentication\","
        "\"errors\":[{\"message\":\"Login Required.\",\"domain\":\"global\",\"reason\":\"required\",\"location\":\"Authorization\","
        "\"locationType\":\"header\"}],\"status\":\"UNAUTHENTICATED\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\","
        "\"reason\":\"CREDENTIALS_MISSING\",\"domain\":\"googleapis.com\",\"metadata\":{\"method\":"
        "\"google.cloud.identitytoolkit.v1.SessionManagementService.CreateSessionCookie\",\"service\":\"identitytoolkit.googleapis.com\"}}]}}"));
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie", "", NULL, "{}") == 403U &&
          sac_body_is(&e, kUnregistered));
    /* The account is as it was, and no other was made. */
    CHECK(sa5_lookup_has(&e, "w1", "\"email\":\"w1@example.com\""));
    CHECK(sa5_lookup_lacks(&e, "w2", "\"localId\""));
    /* A client route keeps its own judgement, and the owner's credential still works. */
    CHECK(sac_client(&e, "signUp", "{\"email\":\"w3@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}") == 200U);
    sac_close(&e);
  }
  /* The emulator profile keeps its refusal. */
  sac_env_t e;
  sac_open(&e, SAC_EMULATOR);
  uint16_t st = sac_req(&e, "POST", kPosts[1], "key=fake-api-key", NULL, kBody);
  CHECK(st != 200U && !sac_has(&e, "target_project_id") && !sac_has(&e, "unregistered callers"));
  sac_close(&e);
}

/* The sign-up answer names the account's display name under strict (`sign_up` 10251-10266; recording
   auth-account/values#sign-up-ignored-fields), also when an anonymous account takes an address; an account without
   one has no such member. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_sign_up_display_name(void) {
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    bool strict = profile != (int)SAC_EMULATOR;
    uint16_t st = sac_client(&e, "signUp", "{\"email\":\"n1@example.com\",\"password\":\"password123\",\"displayName\":\"Zed \\\"Q\\\"\",\"returnSecureToken\":true}");
    CHECK(st == 200U && sac_has(&e, "\"displayName\":\"Zed \\\"Q\\\"\"") == strict);
    CHECK(sac_client(&e, "signUp", "{\"email\":\"n2@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}") == 200U);
    CHECK(!sac_has(&e, "displayName"));
    CHECK(sac_client(&e, "signUp", "{\"returnSecureToken\":true}") == 200U && !sac_has(&e, "displayName"));
    const char *anonymous = sa2_member(&e, "idToken");
    st = sac_client(&e, "signUp", sa5_fmt(&e, "{\"idToken\":\"%s\",\"email\":\"n3@example.com\",\"password\":\"password123\",\"displayName\":\"Yan\",\"returnSecureToken\":true}", anonymous));
    CHECK(st == 200U && sac_has(&e, "\"displayName\":\"Yan\"") == strict);
    sac_close(&e);
  }
}

/* Sends a code to the test number `phone` (configured code 123456) and returns its session. */
static const char *sa5_phone_session(sac_env_t *e, const char *phone) {
  CHECK(sac_client(e, "sendVerificationCode", sa5_fmt(e, "{\"phoneNumber\":\"%s\"}", phone)) == 200U);
  return sa2_member(e, "sessionInfo");
}

static uint16_t sa5_proof_sign_in(sac_env_t *e, const char *proof, const char *phone) {
  return sac_client(e, "signInWithPhoneNumber", sa5_fmt(e, "{\"temporaryProof\":\"%s\",\"phoneNumber\":\"%s\"}", proof, phone));
}

/* A link to a number another account holds, under strict (`sign_in_with_phone_number` 15017-15040,
   `sign_in_with_temporary_proof` 15089-15110; store.rs `issue_temporary_proof` 4305, `check_temporary_proof` 4322,
   TEMPORARY_PROOF_TTL_SECONDS; recording auth-account/phone#link-taken-phone and the two sign-ins after it): the code
   is spent and the answer is a proof of the verified number, which signs in to the number's owner until it expires,
   more than once. The proof is a credential: it is for one number, it is not a code session, no listing shows it,
   and anything else is refused without a session. An unknown code session is INVALID_SESSION_INFO. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_temporary_proof(void) {
  static const char kTestNumbers[] =
      "{\"signIn\":{\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550101\":\"123456\",\"+16505550102\":\"123456\"}}}}";
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    bool strict = profile != (int)SAC_EMULATOR;
    sa2_at(&e, 1700005000LL, 0U);
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber", kTestNumbers) == 200U);
    /* The owner of the number, and another account with a session. */
    const char *session = sa5_phone_session(&e, "+16505550101");
    CHECK(sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"sessionInfo\":\"%s\",\"code\":\"123456\"}", session)) == 200U);
    const char *owner = sa2_member(&e, "localId");
    CHECK(strlen(owner) > 0U);
    const char *other_token = sa5_account(&e, "tp-other", "tp-other@example.com");

    CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPhoneNumber", "{\"sessionInfo\":\"vsess-999-00000000\",\"code\":\"123456\"}"),
                           "INVALID_SESSION_INFO"));

    session = sa5_phone_session(&e, "+16505550101");
    uint16_t st = sac_client(&e, "signInWithPhoneNumber",
                             sa5_fmt(&e, "{\"sessionInfo\":\"%s\",\"code\":\"123456\",\"idToken\":\"%s\"}", session, other_token));
    if (!strict) {
      CHECK(sa2_refused_with(&e, st, "PHONE_NUMBER_EXISTS"));
      /* The emulator profile reads no proof. */
      CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, "proof-1", "+16505550101"), "MISSING_CODE"));
      sac_close(&e);
      continue;
    }
    CHECK(st == 200U && sac_has(&e, "\"phoneNumber\":\"+16505550101\"") && sac_has(&e, "\"temporaryProofExpiresIn\":\"3600\""));
    CHECK(!sac_has(&e, "idToken") && !sac_has(&e, "refreshToken") && !sac_has(&e, "localId"));
    const char *proof = sa2_member(&e, "temporaryProof");
    /* 128 bits that the code session does not show. */
    CHECK(strlen(proof) >= 38U && strstr(proof, session) == NULL);
    /* `proof-<n>-` and 32 hex digits. */
    const char *mac_hex = strrchr(proof, '-');
    CHECK(strncmp(proof, "proof-", 6U) == 0 && mac_hex != NULL && strlen(mac_hex + 1) == 32U && strspn(mac_hex + 1, "0123456789abcdef") == 32U);
    /* The code is spent, and the linking account has no number. */
    CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"sessionInfo\":\"%s\",\"code\":\"123456\"}", session)),
                           "INVALID_SESSION_INFO"));
    CHECK(sa5_lookup_lacks(&e, "tp-other", "phoneNumber"));
    /* No listing shows the proof. */
    CHECK(sac_req(&e, "GET", "/emulator/v1/projects/p1/verificationCodes", "", NULL, "") == 200U && !sac_has(&e, "proof"));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Lookup, sa5_fmt(&e, "{\"localId\":[\"%s\",\"tp-other\"]}", owner))) && !sac_has(&e, "proof"));

    /* It signs in to the owner, twice. */
    for (int round = 0; round < 2; round++) {
      st = sa5_proof_sign_in(&e, proof, "+16505550101");
      CHECK(st == 200U && sac_has(&e, "\"isNewUser\":false") && sac_has(&e, "\"phoneNumber\":\"+16505550101\""));
      CHECK(strcmp(sa2_member(&e, "localId"), owner) == 0 && strlen(sa2_member(&e, "idToken")) > 0U);
      CHECK(strstr(sa2_jwt(&e.arena, sa2_member(&e, "idToken")).claims, "\"sign_in_provider\":\"phone\"") != NULL);
    }
    /* Only for its number, only whole, and only as a proof. */
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, proof, "+16505550102"), "INVALID_TEMPORARY_PROOF"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"temporaryProof\":\"%s\"}", proof)), "MISSING_PHONE_NUMBER"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"temporaryProof\":\"%s\",\"phoneNumber\":7}", proof)),
                           "MISSING_PHONE_NUMBER"));
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, "", "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, "proof-1", "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, sa5_fmt(&e, "%.*s", (int)strlen(proof) - 1, proof), "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, sa5_fmt(&e, "%sA", proof), "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, sa5_fmt(&e, "%s\\u0000", proof), "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, sa5_fmt(&e, "../uid/%s", owner), "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    char *huge = (char *)femu_arena_alloc(&e.arena, 5001U);
    CHECK(huge != NULL);
    memset(huge, 'p', 5000U);
    huge[5000] = '\0';
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, huge, "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    /* A live code session is no proof, and the proof is no code session. */
    session = sa5_phone_session(&e, "+16505550101");
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, session, "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    st = sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"sessionInfo\":\"%s\",\"code\":\"123456\"}", proof));
    CHECK(st == 400U && !sac_has(&e, "idToken"));
    st = sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"sessionInfo\":\"%s\",\"code\":\"\"}", proof));
    CHECK(st == 400U && !sac_has(&e, "idToken"));
    /* The refusals spent nothing. */
    CHECK(sa5_proof_sign_in(&e, proof, "+16505550101") == 200U);

    /* A disabled owner is not signed in. */
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_fmt(&e, "{\"localId\":\"%s\",\"disableUser\":true}", owner))));
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, proof, "+16505550101"), "USER_DISABLED"));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_fmt(&e, "{\"localId\":\"%s\",\"disableUser\":false}", owner))));
    /* It lives an hour. */
    sa2_at(&e, 1700005000LL + 3600LL, 0U);
    CHECK(sa5_proof_sign_in(&e, proof, "+16505550101") == 200U);
    sa2_at(&e, 1700005000LL + 3600LL, 1000000U);
    CHECK(sa2_refused_with(&e, sa5_proof_sign_in(&e, proof, "+16505550101"), "INVALID_TEMPORARY_PROOF"));
    sac_close(&e);
  }
}

/* --- The legacy Identity Toolkit token (jwt.rs `legacy_token_payload` 914-952, `verify_legacy_token` 956-1024;
   identity_toolkit.rs `wants_legacy_token` 10605, `legacy_sign_in_token` 10612, `verify_session_accepting_with_leeway`
   1497-1522; recording auth-credential/id-token/without-return-secure-token) --- */

static const char kSa5LegacyIssuer[] = "https://identitytoolkit.google.com/";
#define SA5_LEGACY_T0 1700006000LL
#define SA5_LEGACY_TTL 1209600LL

/* Signs the holder in without `returnSecureToken` and returns the answer's token ("" when it carries none). */
static const char *sa5_legacy_sign_in(sac_env_t *e, const char *email) {
  uint16_t st = sac_client(e, "signInWithPassword", sa5_fmt(e, "{\"email\":\"%s\",\"password\":\"password123\"}", email));
  if (st != 200U) fprintf(stderr, "legacy sign-in: %u\n", (unsigned)st);
  CHECK(st == 200U);
  return sa2_member(e, "idToken");
}

static bool sa5_claims_have(sac_env_t *e, const char *tok, const char *needle) {
  return strstr(sa2_jwt(&e->arena, tok).claims, needle) != NULL;
}

/* What production answers a sign-in that does not ask for a secure token: a two-week token of Identity Toolkit's own
   issuer with the provider at the top level and no session behind it. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_legacy_token_issue(void) {
  for (int signing = 0; signing < 2; signing++) {
    sac_env_t e;
    sat_open(&e, SAC_STRICT);
    e.svc.profile.id_token_signing_session_rsa = signing == 1;
    sa2_at(&e, SA5_LEGACY_T0, 0U);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"lg1\",\"email\":\"lg1@example.com\",\"password\":\"password123\",\"emailVerified\":true}")));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"lg2\",\"email\":\"lg2@example.com\",\"password\":\"password123\"}")));
    static const char *const kAsks[] = {"", ",\"returnSecureToken\":false", ",\"returnSecureToken\":\"true\"", ",\"returnSecureToken\":null",
                                        ",\"returnSecureToken\":1"};
    for (size_t i = 0U; i < sizeof(kAsks) / sizeof(kAsks[0]); i++) {
      uint16_t st = sac_client(&e, "signInWithPassword", sa5_fmt(&e, "{\"email\":\"lg1@example.com\",\"password\":\"password123\"%s}", kAsks[i]));
      CHECK(st == 200U && !sac_has(&e, "refreshToken") && !sac_has(&e, "expiresIn"));
      CHECK(sac_has(&e, "\"kind\":\"identitytoolkit#VerifyPasswordResponse\"") && sac_has(&e, "\"registered\":true") &&
            sac_has(&e, "\"localId\":\"lg1\"") && sac_has(&e, "\"email\":\"lg1@example.com\"") && sac_has(&e, "\"displayName\":\"\""));
      const char *tok = sa2_member(&e, "idToken");
      sa2_jwt_t jwt = sa2_jwt(&e.arena, tok);
      CHECK(strstr(jwt.header, "typ") == NULL);
      CHECK(strstr(jwt.header, signing == 1 ? "\"alg\":\"RS256\"" : "\"alg\":\"none\"") != NULL);
      CHECK(sa5_claims_have(&e, tok, "\"iss\":\"https://identitytoolkit.google.com/\"") && sa5_claims_have(&e, tok, "\"aud\":\"p1\""));
      CHECK(sa5_claims_have(&e, tok, "\"iat\":1700006000") && sa5_claims_have(&e, tok, "\"exp\":1701215600"));
      CHECK(sa5_claims_have(&e, tok, "\"user_id\":\"lg1\"") && sa5_claims_have(&e, tok, "\"sign_in_provider\":\"password\""));
      CHECK(sa5_claims_have(&e, tok, "\"email\":\"lg1@example.com\"") && sa5_claims_have(&e, tok, "\"verified\":true"));
      CHECK(!sa5_claims_have(&e, tok, "\"sub\"") && !sa5_claims_have(&e, tok, "auth_time") && !sa5_claims_have(&e, tok, "firebase") &&
            !sa5_claims_have(&e, tok, "extra_claims") && !sa5_claims_have(&e, tok, "tenant") && !sa5_claims_have(&e, tok, "email_verified"));
      /* No session epoch, signed or not: the project's store has none (store.rs 7009-7021, `legacy_token_payload`
         1828-1839 writes `lifecycle_epoch_claim()`, then `None`). */
      CHECK(!sa5_claims_have(&e, tok, "fireemu_session_epoch"));
    }
    CHECK(sa5_claims_have(&e, sa5_legacy_sign_in(&e, "lg2@example.com"), "\"verified\":false"));
    /* A sign-in, and no token issuance: `lastLoginAt` moves and `lastRefreshAt` does not. */
    CHECK(sa5_lookup_has(&e, "lg1", "\"lastLoginAt\":\"1700006000000\""));
    CHECK(!sac_has(&e, "lastRefreshAt"));
    /* Asked for, the secure token and its session. */
    uint16_t st = sac_client(&e, "signInWithPassword", "{\"email\":\"lg1@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}");
    CHECK(st == 200U && sac_has(&e, "\"refreshToken\":\"") && sac_has(&e, "\"expiresIn\":\"3600\""));
    CHECK(sa5_claims_have(&e, sa2_member(&e, "idToken"), "\"iss\":\"https://securetoken.google.com/p1\""));
    /* A wrong password answers no token of either kind. */
    CHECK(sac_client(&e, "signInWithPassword", "{\"email\":\"lg1@example.com\",\"password\":\"password124\"}") == 400U && !sac_has(&e, "idToken"));

    /* A custom token: the developer's claims under `extra_claims`, absent when it has none. */
    sa2_trust_signers(&e);
    const char *with_claims = sa2_make_jwt(&e.arena, kSa2Rs256, sa2_ct_claims(&e, kSa2OwnSigner, "\"lgc\"", SA5_LEGACY_T0, 3600,
                                                                              ",\"claims\":{\"role\":\"developer\"}"), &kSa2TestSigner);
    const char *bare = sa2_make_jwt(&e.arena, kSa2Rs256, sa2_ct_claims(&e, kSa2OwnSigner, "\"lgc\"", SA5_LEGACY_T0, 3600, ""), &kSa2TestSigner);
    st = sac_client(&e, "signInWithCustomToken", sa5_fmt(&e, "{\"token\":\"%s\"}", with_claims));
    CHECK(st == 200U && sac_has(&e, "\"kind\":\"identitytoolkit#VerifyCustomTokenResponse\"") && sac_has(&e, "\"isNewUser\":true") &&
          !sac_has(&e, "refreshToken") && !sac_has(&e, "expiresIn"));
    const char *custom = sa2_member(&e, "idToken");
    CHECK(sa5_claims_have(&e, custom, "\"sign_in_provider\":\"custom\"") && sa5_claims_have(&e, custom, "\"extra_claims\":{\"role\":\"developer\"}") &&
          sa5_claims_have(&e, custom, "\"user_id\":\"lgc\"") && !sa5_claims_have(&e, custom, "\"email\"") && !sa5_claims_have(&e, custom, "verified") &&
          sa5_claims_have(&e, custom, "\"exp\":1701215600") && sa5_claims_have(&e, custom, kSa5LegacyIssuer));
    st = sac_client(&e, "signInWithCustomToken", sa5_fmt(&e, "{\"token\":\"%s\",\"returnSecureToken\":false}", bare));
    CHECK(st == 200U && sac_has(&e, "\"isNewUser\":false") && !sac_has(&e, "refreshToken"));
    CHECK(!sa5_claims_have(&e, sa2_member(&e, "idToken"), "extra_claims"));
    /* Claims that are an empty object are none. */
    const char *empty_claims = sa2_make_jwt(&e.arena, kSa2Rs256, sa2_ct_claims(&e, kSa2OwnSigner, "\"lgc\"", SA5_LEGACY_T0, 3600, ",\"claims\":{}"),
                                            &kSa2TestSigner);
    CHECK(sac_client(&e, "signInWithCustomToken", sa5_fmt(&e, "{\"token\":\"%s\"}", empty_claims)) == 200U);
    CHECK(!sa5_claims_have(&e, sa2_member(&e, "idToken"), "extra_claims") && sa5_claims_have(&e, sa2_member(&e, "idToken"), "\"user_id\":\"lgc\""));
    CHECK(sa5_lookup_lacks(&e, "lgc", "lastRefreshAt"));
    /* The legacy token of a custom sign-in is the account's on lookup. */
    CHECK(sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", custom)) == 200U && sac_has(&e, "\"localId\":\"lgc\""));
    st = sac_client(&e, "signInWithCustomToken", sa5_fmt(&e, "{\"token\":\"%s\",\"returnSecureToken\":true}", bare));
    CHECK(st == 200U && sac_has(&e, "\"refreshToken\":\"") && sac_has(&e, "\"expiresIn\":\"3600\""));

    /* A tenant's sign-in keeps the secure token (`wants_legacy_token`: `tenant_id().is_none()`). */
    sa3_allow_tenants(&e);
    const char *tenant = sat_create(&e, "{\"displayName\":\"lg-tenant\",\"allowPasswordSignup\":true}");
    CHECK(sa5_ok(&e, sac_owner_post(&e, sat_path(&e, kSa3Project, tenant, "accounts"), "{\"localId\":\"lg1\",\"email\":\"lgt@example.com\",\"password\":\"password123\"}")));
    st = sac_client(&e, "signInWithPassword", sa5_fmt(&e, "{\"email\":\"lgt@example.com\",\"password\":\"password123\",\"tenantId\":\"%s\"}", tenant));
    CHECK(st == 200U && sac_has(&e, "\"refreshToken\":\""));
    const char *tenant_token = sa2_member(&e, "idToken");
    CHECK(sa5_claims_have(&e, tenant_token, "\"iss\":\"https://securetoken.google.com/p1\""));
    /* Its password change without `returnSecureToken` answers a legacy token naming the tenant, and no session
       (`update` 12074-12091; recording atb/tenant/settings#password-off-update-password). */
    sa2_at(&e, SA5_LEGACY_T0 + 5LL, 0U);
    st = sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"password\":\"password456\",\"tenantId\":\"%s\"}", tenant_token, tenant));
    CHECK(st == 200U && !sac_has(&e, "refreshToken") && !sac_has(&e, "expiresIn"));
    const char *tenant_legacy = sa2_member(&e, "idToken");
    CHECK(sa5_claims_have(&e, tenant_legacy, "\"iss\":\"https://identitytoolkit.google.com/\"") &&
          sa5_claims_have(&e, tenant_legacy, sa5_fmt(&e, "\"tenant\":\"%s\"", tenant)) && sa5_claims_have(&e, tenant_legacy, "\"user_id\":\"lg1\"") &&
          sa5_claims_have(&e, tenant_legacy, "\"sign_in_provider\":\"password\"") && sa5_claims_have(&e, tenant_legacy, "\"exp\":1701215605"));
    /* No store takes it: the tenant honours no legacy token, and the project none that names a tenant. */
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\",\"tenantId\":\"%s\"}", tenant_legacy, tenant)), "INVALID_ID_TOKEN"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tenant_legacy)), "INVALID_ID_TOKEN"));
    /* With `returnSecureToken` the tenant's change answers the secure token. */
    st = sac_client(&e, "signInWithPassword", sa5_fmt(&e, "{\"email\":\"lgt@example.com\",\"password\":\"password456\",\"returnSecureToken\":true,\"tenantId\":\"%s\"}", tenant));
    CHECK(st == 200U);
    st = sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"password\":\"password789\",\"returnSecureToken\":true,\"tenantId\":\"%s\"}",
                                          sa2_member(&e, "idToken"), tenant));
    CHECK(st == 200U && sac_has(&e, "\"refreshToken\":\"") && sa5_claims_have(&e, sa2_member(&e, "idToken"), "\"iss\":\"https://securetoken.google.com/p1\""));
    sac_close(&e);
  }
  /* The emulator profile issues no legacy token and honours none. */
  sac_env_t e;
  sac_open(&e, SAC_EMULATOR);
  sa2_at(&e, SA5_LEGACY_T0, 0U);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"lg1\",\"email\":\"lg1@example.com\",\"password\":\"password123\"}")));
  CHECK(sac_client(&e, "signInWithPassword", "{\"email\":\"lg1@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(sac_has(&e, "\"refreshToken\":\"") && sa5_claims_have(&e, sa2_member(&e, "idToken"), "\"iss\":\"https://securetoken.google.com/p1\""));
  const char *forged = sa2_make_jwt(&e.arena, "{\"alg\":\"none\"}",
                                    "{\"iss\":\"https://identitytoolkit.google.com/\",\"aud\":\"p1\",\"iat\":1700006000,\"exp\":1701215600,"
                                    "\"user_id\":\"lg1\",\"sign_in_provider\":\"password\"}", NULL);
  CHECK(sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", forged)) == 400U && !sac_has(&e, "lg1@example.com"));
  sac_close(&e);
}

/* The edges of what a legacy token is honoured for: its two weeks and Identity Toolkit's 300 seconds, the second it
   was issued in against `validSince`, a store that issued none, and the routes beside lookup, update and delete. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_legacy_token_edges(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  sa2_at(&e, SA5_LEGACY_T0, 0U);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"lg1\",\"email\":\"lg1@example.com\",\"password\":\"password123\"}")));
  /* Before the store issued one, a token in the right shape is still not honoured (`legacy_tokens_issued`). */
  CHECK(sac_client(&e, "signInWithPassword", "{\"email\":\"lg1@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}") == 200U);
  CHECK(sa4_token_epoch(&e, sa2_member(&e, "idToken")) == NULL);
  const char *early = sa2_make_jwt(&e.arena, "{\"alg\":\"none\"}",
                                   sa5_fmt(&e, "{\"iss\":\"%s\",\"aud\":\"p1\",\"iat\":1700006000,\"exp\":1701215600,\"user_id\":\"lg1\","
                                               "\"sign_in_provider\":\"password\"}", kSa5LegacyIssuer), NULL);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", early)), "INVALID_ID_TOKEN"));
  const char *tok = sa5_legacy_sign_in(&e, "lg1@example.com");
  CHECK(sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", early)) == 200U);

  /* Honoured up to 300 seconds past `exp`, not at them. */
  sa2_at(&e, SA5_LEGACY_T0 + SA5_LEGACY_TTL + 299LL, 999999999U);
  CHECK(sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)) == 200U && sac_has(&e, "\"localId\":\"lg1\""));
  sa2_at(&e, SA5_LEGACY_T0 + SA5_LEGACY_TTL + 300LL, 0U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)), "INVALID_ID_TOKEN"));
  /* Issued in the second the clock shows is not early; a second before is. */
  sa2_at(&e, SA5_LEGACY_T0, 0U);
  CHECK(sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)) == 200U);
  sa2_at(&e, SA5_LEGACY_T0 - 1LL, 999999999U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)), "INVALID_ID_TOKEN"));
  sa2_at(&e, SA5_LEGACY_T0, 0U);
  /* Claims of the wrong type are no token: a text `exp` or `iat`, a missing `exp`, a number for the account. */
  static const char *const kBad[][2] = {{"\"exp\":1701215600", "\"exp\":\"1701215600\""}, {"\"exp\":1701215600", "\"ex\":1701215600"},
                                        {"\"iat\":1700006000", "\"iat\":\"1700006000\""}, {"\"iat\":1700006000", "\"iat\":1700006000.5"},
                                        {"\"user_id\":\"lg1\"", "\"user_id\":1"},         {"\"user_id\":\"lg1\"", "\"sub\":\"lg1\""},
                                        {"\"aud\":\"p1\"", "\"aud\":[\"p1\"]"},           {"\"aud\":\"p1\"", "\"aud\":\"p1x\""},
                                        {"\"aud\":\"p1\"", "\"aud\":\"p\""}};
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    const char *bad = sa4_retoken(&e, tok, kBad[i][0], kBad[i][1]);
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", bad)), "INVALID_ID_TOKEN"));
  }
  /* The account's own password change in the same second keeps the token; one a second later ends it. */
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"lg1\",\"password\":\"password456\"}")));
  CHECK(sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)) == 200U);
  sa2_at(&e, SA5_LEGACY_T0 + 1LL, 0U);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"lg1\",\"password\":\"password789\"}")));
  uint64_t expired_before = e.svc.strict_divergences.auth_expired_token;
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)), "TOKEN_EXPIRED"));
  CHECK(e.svc.strict_divergences.auth_expired_token == expired_before + 1U);

  /* Where only an ID token stands: the secure token exchange knows no legacy token, and neither do the routes that
     were not observed to honour one. */
  sa2_at(&e, SA5_LEGACY_T0 + 2LL, 0U);
  CHECK(sac_client(&e, "signInWithPassword", "{\"email\":\"lg1@example.com\",\"password\":\"password789\"}") == 200U);
  tok = sa2_member(&e, "idToken");
  CHECK(sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)) == 200U);
  CHECK(sac_req(&e, "POST", "/securetoken.googleapis.com/v1/token", "key=fake-api-key", NULL, sa2_refresh_body(&e, tok)) == 400U);
  CHECK(!sac_has(&e, "\"id_token\"") && !sac_has(&e, "\"access_token\""));
  CHECK(sac_client(&e, "signInWithIdp", sa5_fmt(&e, "{\"idToken\":\"%s\",\"postBody\":\"providerId=google.com&id_token=%%7B%%22sub%%22%%3A%%22g1%%22%%7D\",\"requestUri\":\"http://localhost\"}", tok)) != 200U);
  CHECK(sa5_lookup_lacks(&e, "lg1", "google.com"));
  sac_close(&e);
}

typedef enum { LR_LOOKUP, LR_UPDATE, LR_DELETE, LR_COOKIE, LR_CALLABLE } sa5_legacy_route_t;
typedef enum {
  LT_ISSUED, LT_OTHER_ACCOUNT, LT_CUT, LT_UNSIGNED_COPY, LT_EXPIRED, LT_EARLY, LT_DELETED, LT_DISABLED, LT_REVOKED,
  LT_TENANT, LT_RESET, LT_RESTORED, LT_AUDIENCE, LT_EPOCH_CLAIM, LT_ISSUER
} sa5_legacy_token_t;
typedef struct {
  sa5_legacy_route_t route;
  sa5_legacy_token_t token;
  bool signing;
} sa5_legacy_row_t;

static void sa5_legacy_fixture(sac_env_t *e) {
  CHECK(sa5_ok(e, sac_owner_post(e, kSa5Accounts, "{\"localId\":\"lg-holder\",\"email\":\"h@example.com\",\"password\":\"password123\",\"displayName\":\"Holder\"}")));
  CHECK(sa5_ok(e, sac_owner_post(e, kSa5Accounts, "{\"localId\":\"lg-victim\",\"email\":\"v@example.com\",\"password\":\"password123\",\"displayName\":\"Victim\"}")));
}

/* One row of the table: `true` when the request did what the row allows and nothing else. */
static bool sa5_legacy_row(const sa5_legacy_row_t *row) {
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  e.svc.profile.id_token_signing_session_rsa = row->signing;
  sa2_at(&e, SA5_LEGACY_T0, 0U);
  sa5_legacy_fixture(&e);
  if (row->token == LT_RESTORED) CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  const char *tok = sa5_legacy_sign_in(&e, "h@example.com");
  bool holder_gone = false;
  switch (row->token) {
    case LT_ISSUED:
    case LT_OTHER_ACCOUNT:
      break;
    case LT_CUT: {
      const char *second = strchr(strchr(tok, '.') + 1, '.');
      tok = sa5_fmt(&e, "%.*s%s", (int)(second - tok) - 2, tok, second);
      break;
    }
    case LT_UNSIGNED_COPY:
      tok = sa4_retoken(&e, tok, "lg-holder", "lg-victim");
      break;
    case LT_EXPIRED:
      sa2_at(&e, SA5_LEGACY_T0 + SA5_LEGACY_TTL + 300LL, 0U);
      break;
    case LT_EARLY:
      sa2_at(&e, SA5_LEGACY_T0 - 1LL, 0U);
      break;
    case LT_DELETED:
      CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", "{\"localId\":\"lg-holder\"}")));
      holder_gone = true;
      break;
    case LT_DISABLED:
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"lg-holder\",\"disableUser\":true}")));
      break;
    case LT_REVOKED:
      sa2_at(&e, SA5_LEGACY_T0 + 1LL, 0U);
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"lg-holder\",\"password\":\"password456\"}")));
      break;
    case LT_TENANT: {
      /* The same local ID in a tenant, whose password change answers a legacy token naming the tenant. */
      sa3_allow_tenants(&e);
      const char *tenant = sat_create(&e, "{\"displayName\":\"lg-tenant\",\"allowPasswordSignup\":true}");
      const char *secure = sa3_victim(&e, tenant, "lg-holder", "ht@example.com", NULL);
      CHECK(sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"password\":\"password456\",\"tenantId\":\"%s\"}", secure, tenant)) == 200U);
      tok = sa2_member(&e, "idToken");
      CHECK(sa5_claims_have(&e, tok, kSa5LegacyIssuer) && sa5_claims_have(&e, tok, "\"tenant\":\""));
      break;
    }
    case LT_RESET:
    case LT_RESTORED:
      if (row->token == LT_RESET) {
        CHECK(femu_services_reset_all(&e.svc));
        sa5_legacy_fixture(&e);
      } else {
        CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp"), NULL) == FEMU_STORE_OK);
      }
      /* The store after it has issued a legacy token of its own. */
      CHECK(strlen(sa5_legacy_sign_in(&e, "h@example.com")) > 0U);
      break;
    case LT_AUDIENCE:
      tok = sa4_retoken(&e, tok, "\"aud\":\"p1\"", "\"aud\":\"p2\"");
      break;
    case LT_EPOCH_CLAIM:
      tok = sa4_retoken(&e, tok, "\"sign_in_provider\":", "\"fireemu_session_epoch\":\"x\",\"sign_in_provider\":");
      break;
    case LT_ISSUER:
      tok = sa4_retoken(&e, tok, kSa5LegacyIssuer, "https://identitytoolkit.google.com");
      break;
  }
  bool honoured = row->route == LR_LOOKUP || row->route == LR_UPDATE || row->route == LR_DELETE;
  /* A reset or a restore does not end a legacy token by itself, nor does a session epoch claim it carries: the
     project's store has no lifecycle epoch (store.rs 7009-7021; `verify_legacy_token` 977-982 compares only
     `Some`), so the holder, there again, decides. */
  bool allowed = honoured && (row->token == LT_ISSUED || row->token == LT_OTHER_ACCOUNT || row->token == LT_RESET ||
                              row->token == LT_RESTORED || row->token == LT_EPOCH_CLAIM);
  const char *beside = row->token == LT_OTHER_ACCOUNT ? ",\"localId\":\"lg-victim\"" : "";
  bool ok = true;
  uint16_t st = 0U;
  switch (row->route) {
    case LR_LOOKUP:
      st = sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"%s}", tok, beside));
      ok = allowed ? st == 200U && sac_has(&e, "\"localId\":\"lg-holder\"") && !sac_has(&e, "lg-victim") : st == 400U && !sac_has(&e, "example.com");
      break;
    case LR_UPDATE:
      st = sac_client(&e, "update", sa5_fmt(&e, "{\"idToken\":\"%s\",\"displayName\":\"Changed\"%s}", tok, beside));
      ok = allowed ? st == 200U && sac_has(&e, "\"localId\":\"lg-holder\"") : st == 400U;
      break;
    case LR_DELETE:
      st = sac_client(&e, "delete", sa5_fmt(&e, "{\"idToken\":\"%s\"%s}", tok, beside));
      ok = allowed ? st == 200U : st == 400U;
      break;
    case LR_COOKIE:
      st = sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie",
                          sa5_fmt(&e, "{\"idToken\":\"%s\",\"validDuration\":\"300\"}", tok));
      ok = st == 400U && !sac_has(&e, "sessionCookie");
      break;
    case LR_CALLABLE:
      ok = !sa4_callable(&e, tok);
      break;
  }
  /* The refusal names what the reference names. */
  if (ok && honoured && !allowed) {
    const char *want = row->token == LT_DELETED ? "USER_NOT_FOUND" : row->token == LT_DISABLED ? "USER_DISABLED"
                     : row->token == LT_REVOKED ? "TOKEN_EXPIRED" : "INVALID_ID_TOKEN";
    ok = sac_has(&e, sa5_fmt(&e, "\"message\":\"%s\"", want));
  }
  /* The state: the other account untouched, the holder changed only by an allowed update or delete. */
  sa2_at(&e, SA5_LEGACY_T0 + 2LL, 0U);
  ok = ok && sa5_lookup_has(&e, "lg-victim", "\"displayName\":\"Victim\"");
  bool holder_changed = allowed && row->route == LR_UPDATE;
  if (allowed && row->route == LR_DELETE) holder_gone = true;
  if (holder_gone) ok = ok && sa5_lookup_lacks(&e, "lg-holder", "\"localId\"");
  else ok = ok && sa5_lookup_has(&e, "lg-holder", holder_changed ? "\"displayName\":\"Changed\"" : "\"displayName\":\"Holder\"");
  if (!ok) fprintf(stderr, "legacy row route=%d token=%d signing=%d: status %u\n", (int)row->route, (int)row->token, (int)row->signing, (unsigned)st);
  sac_close(&e);
  return ok;
}

/* The rows of verification/pict/auth-legacy-token.tsv (`sh scripts/verify-pict.sh` keeps the file; pict-check: every
   required case present). */
static FEMU_TEST_NOINLINE void test_strict_auth_5_legacy_token_pict(void) {
  static const sa5_legacy_row_t kRows[] = {
    {LR_LOOKUP, LT_ISSUED, false},
    {LR_UPDATE, LT_ISSUED, false},
    {LR_DELETE, LT_ISSUED, false},
    {LR_COOKIE, LT_ISSUED, false},
    {LR_CALLABLE, LT_ISSUED, false},
    {LR_LOOKUP, LT_ISSUED, true},
    {LR_UPDATE, LT_ISSUED, true},
    {LR_DELETE, LT_ISSUED, true},
    {LR_COOKIE, LT_ISSUED, true},
    {LR_CALLABLE, LT_ISSUED, true},
    {LR_UPDATE, LT_OTHER_ACCOUNT, true},
    {LR_DELETE, LT_OTHER_ACCOUNT, false},
    {LR_LOOKUP, LT_TENANT, true},
    {LR_UPDATE, LT_TENANT, false},
    {LR_LOOKUP, LT_RESET, false},
    {LR_UPDATE, LT_RESET, true},
    {LR_DELETE, LT_RESTORED, true},
    {LR_DELETE, LT_UNSIGNED_COPY, true},
    {LR_UPDATE, LT_EXPIRED, true},
    {LR_LOOKUP, LT_REVOKED, false},
    {LR_CALLABLE, LT_DISABLED, false},
    {LR_CALLABLE, LT_REVOKED, true},
    {LR_DELETE, LT_REVOKED, true},
    {LR_CALLABLE, LT_DELETED, true},
    {LR_LOOKUP, LT_DISABLED, true},
    {LR_LOOKUP, LT_OTHER_ACCOUNT, true},
    {LR_COOKIE, LT_OTHER_ACCOUNT, false},
    {LR_COOKIE, LT_AUDIENCE, false},
    {LR_COOKIE, LT_UNSIGNED_COPY, true},
    {LR_CALLABLE, LT_EPOCH_CLAIM, false},
    {LR_LOOKUP, LT_EARLY, false},
    {LR_LOOKUP, LT_CUT, false},
    {LR_DELETE, LT_AUDIENCE, false},
    {LR_COOKIE, LT_EARLY, true},
    {LR_UPDATE, LT_AUDIENCE, false},
    {LR_CALLABLE, LT_EXPIRED, false},
    {LR_COOKIE, LT_REVOKED, true},
    {LR_LOOKUP, LT_UNSIGNED_COPY, true},
    {LR_UPDATE, LT_REVOKED, true},
    {LR_DELETE, LT_CUT, true},
    {LR_DELETE, LT_EXPIRED, true},
    {LR_CALLABLE, LT_RESET, true},
    {LR_COOKIE, LT_DELETED, false},
    {LR_UPDATE, LT_ISSUER, false},
    {LR_UPDATE, LT_DISABLED, true},
    {LR_LOOKUP, LT_EXPIRED, true},
    {LR_CALLABLE, LT_EARLY, false},
    {LR_COOKIE, LT_CUT, true},
    {LR_COOKIE, LT_RESET, true},
    {LR_CALLABLE, LT_CUT, false},
    {LR_LOOKUP, LT_RESTORED, false},
    {LR_COOKIE, LT_EPOCH_CLAIM, false},
    {LR_COOKIE, LT_TENANT, true},
    {LR_DELETE, LT_TENANT, true},
    {LR_UPDATE, LT_DELETED, false},
    {LR_CALLABLE, LT_UNSIGNED_COPY, true},
    {LR_UPDATE, LT_RESTORED, false},
    {LR_DELETE, LT_ISSUER, false},
    {LR_CALLABLE, LT_AUDIENCE, false},
    {LR_UPDATE, LT_CUT, false},
    {LR_LOOKUP, LT_EPOCH_CLAIM, false},
    {LR_LOOKUP, LT_ISSUER, false},
    {LR_CALLABLE, LT_RESTORED, false},
    {LR_CALLABLE, LT_OTHER_ACCOUNT, true},
    {LR_CALLABLE, LT_ISSUER, false},
    {LR_DELETE, LT_RESET, false},
    {LR_UPDATE, LT_EARLY, false},
    {LR_DELETE, LT_DELETED, false},
    {LR_DELETE, LT_EARLY, true},
    {LR_CALLABLE, LT_TENANT, false},
    {LR_COOKIE, LT_EXPIRED, true},
    {LR_DELETE, LT_DISABLED, false},
    {LR_DELETE, LT_EPOCH_CLAIM, false},
    {LR_COOKIE, LT_DISABLED, false},
    {LR_LOOKUP, LT_DELETED, false},
    {LR_COOKIE, LT_ISSUER, false},
    {LR_LOOKUP, LT_AUDIENCE, false},
    {LR_COOKIE, LT_RESTORED, true},
    {LR_UPDATE, LT_EPOCH_CLAIM, false},
    {LR_UPDATE, LT_UNSIGNED_COPY, true},
  };
  for (size_t i = 0U; i < sizeof(kRows) / sizeof(kRows[0]); i++) CHECK(sa5_legacy_row(&kRows[i]));
}

/* The other routes production was observed to honour the legacy token on (`LegacyTokens`, identity_toolkit.rs
   1462-1471: a verification mail, a sign-up upgrade, phone linking; recording
   auth-credential/id-token/without-return-secure-token): each answers a secure session, and none takes a legacy token
   that names another audience. Linking an identity provider refuses it. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_legacy_token_routes(void) {
  static const char kTestNumbers[] = "{\"signIn\":{\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550105\":\"123456\"}}}}";
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  sa2_at(&e, SA5_LEGACY_T0, 0U);
  CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber", kTestNumbers) == 200U);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"lr1\",\"email\":\"lr1@example.com\",\"password\":\"password123\"}")));
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"lr2\"}")));
  const char *tok = sa5_legacy_sign_in(&e, "lr1@example.com");
  const char *foreign = sa4_retoken(&e, tok, "\"aud\":\"p1\"", "\"aud\":\"p2\"");
  /* An account without a credential, named by a legacy token of the same epoch (unsigned, as a custom sign-in's). */
  const char *bare = sa4_retoken(&e, tok, "\"user_id\":\"lr1\"", "\"user_id\":\"lr2\"");

  /* A verification mail. */
  CHECK(sa2_refused_with(&e, sac_client(&e, "sendOobCode", sa5_fmt(&e, "{\"requestType\":\"VERIFY_EMAIL\",\"idToken\":\"%s\"}", foreign)), "INVALID_ID_TOKEN"));
  uint16_t st = sac_client(&e, "sendOobCode", sa5_fmt(&e, "{\"requestType\":\"VERIFY_EMAIL\",\"idToken\":\"%s\"}", tok));
  CHECK(st == 200U && sac_has(&e, "\"email\":\"lr1@example.com\""));

  /* Phone linking: the number is the account's and the answer a secure session. */
  const char *session = sa5_phone_session(&e, "+16505550105");
  CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"sessionInfo\":\"%s\",\"code\":\"123456\",\"idToken\":\"%s\"}", session, foreign)),
                         "INVALID_ID_TOKEN"));
  CHECK(sa5_lookup_lacks(&e, "lr1", "phoneNumber"));
  st = sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"sessionInfo\":\"%s\",\"code\":\"123456\",\"idToken\":\"%s\"}", session, tok));
  CHECK(st == 200U && sac_has(&e, "\"localId\":\"lr1\"") && sac_has(&e, "\"refreshToken\":\"") && sac_has(&e, "\"isNewUser\":false"));
  CHECK(sa5_claims_have(&e, sa2_member(&e, "idToken"), "\"iss\":\"https://securetoken.google.com/p1\""));
  CHECK(sa5_lookup_has(&e, "lr1", "\"phoneNumber\":\"+16505550105\""));

  /* A sign-up upgrade: the account takes the address and password, and from the next second the legacy token is
     before its `validSince`. */
  sa2_at(&e, SA5_LEGACY_T0 + 1LL, 0U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", sa5_fmt(&e, "{\"idToken\":\"%s\",\"email\":\"lr2@example.com\",\"password\":\"password123\"}", foreign)),
                         "INVALID_ID_TOKEN"));
  CHECK(sa5_lookup_lacks(&e, "lr2", "lr2@example.com"));
  st = sac_client(&e, "signUp", sa5_fmt(&e, "{\"idToken\":\"%s\",\"email\":\"lr2@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}", bare));
  CHECK(st == 200U && sac_has(&e, "\"localId\":\"lr2\"") && sac_has(&e, "\"refreshToken\":\"") && sac_has(&e, "\"email\":\"lr2@example.com\""));
  CHECK(sa2_refused_with(&e, sac_client(&e, "delete", sa5_fmt(&e, "{\"idToken\":\"%s\"}", bare)), "TOKEN_EXPIRED"));
  CHECK(sa5_lookup_has(&e, "lr2", "\"email\":\"lr2@example.com\""));

  /* Linking an identity provider takes an ID token only. */
  st = sac_client(&e, "signInWithIdp", sa5_fmt(&e, "{\"idToken\":\"%s\",\"postBody\":\"providerId=google.com&id_token=%%7B%%22sub%%22%%3A%%22g1%%22%%7D\",\"requestUri\":\"http://localhost\"}", tok));
  CHECK(st != 200U);
  CHECK(sa5_lookup_lacks(&e, "lr1", "google.com"));
  sac_close(&e);
}

/* `validDuration` of a session cookie under strict (`create_session_cookie` 12559-12586; recording
   auth-credential/session-cookie/durations): an int64 decoded with the request, whose refusal is the proto decoder's
   and comes before the token is read; omitted it is two weeks, and any decoded value, zero included, must lie in
   300..=1209600. The emulator profile keeps `Number(v) || two weeks`. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_session_cookie_duration(void) {
  static const char kCookie[] = "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie";
  static const struct {
    const char *value;   /* the JSON of `validDuration` */
    const char *shown;   /* how the decoder's refusal shows it (JSON-escaped); NULL: decoded */
    bool in_bounds;
  } kCases[] = {
      {"\"300\"", NULL, true},      {"300", NULL, true},          {"\"1209600\"", NULL, true},  {"1209600", NULL, true},
      {"\"+300\"", NULL, true},     {"299", NULL, false},         {"\"299\"", NULL, false},     {"1209601", NULL, false},
      {"0", NULL, false},           {"\"0\"", NULL, false},       {"-300", NULL, false},        {"\"-300\"", NULL, false},
      {"9223372036854775807", NULL, false},
      {"3600.5", "3600.5", false},  {"\"3600.5\"", "\\\"3600.5\\\"", false},
      {"\"an hour\"", "\\\"an hour\\\"", false},                  {"\"\"", "\\\"\\\"", false},
      {"\" 300\"", "\\\" 300\\\"", false},                        {"true", "true", false},
      {"[300]", "[300]", false},    {"{}", "{}", false},          {"\"9223372036854775808\"", "\\\"9223372036854775808\\\"", false},
      {"\"0x12c\"", "\\\"0x12c\\\"", false}};
  for (int profile = 1; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    const char *tok = sa5_account(&e, "sc1", "sc1@example.com");
    for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
      uint16_t st = sac_owner_post(&e, kCookie, sa5_fmt(&e, "{\"idToken\":\"%s\",\"validDuration\":%s}", tok, kCases[i].value));
      if (kCases[i].shown != NULL) {
        const char *message = sa5_fmt(&e, "Invalid value at 'valid_duration' (TYPE_INT64), %s", kCases[i].shown);
        CHECK(st == 400U && sac_body_is(&e, sa5_fmt(&e,
            "{\"error\":{\"code\":400,\"message\":\"%s\",\"errors\":[{\"message\":\"%s\",\"reason\":\"invalid\"}],\"status\":\"INVALID_ARGUMENT\","
            "\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":\"valid_duration\","
            "\"description\":\"%s\"}]}]}}", message, message, message)));
        /* Before the token: the same answer without one. */
        st = sac_owner_post(&e, kCookie, sa5_fmt(&e, "{\"validDuration\":%s}", kCases[i].value));
        CHECK(st == 400U && sac_has(&e, "valid_duration"));
      } else if (kCases[i].in_bounds) {
        CHECK(st == 200U && sac_has(&e, "\"sessionCookie\":\""));
      } else {
        CHECK(sa2_refused_with(&e, st, "INVALID_DURATION"));
        /* After the token's presence: without one the token is what is missing. */
        CHECK(sa2_refused_with(&e, sac_owner_post(&e, kCookie, sa5_fmt(&e, "{\"validDuration\":%s}", kCases[i].value)), "MISSING_ID_TOKEN"));
      }
    }
    /* Omitted or null: two weeks. */
    sa2_at(&e, 1700007000LL, 0U);
    tok = sa5_account(&e, "sc2", "sc2@example.com");
    CHECK(sac_owner_post(&e, kCookie, sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)) == 200U);
    CHECK(sa5_claims_have(&e, sa2_member(&e, "sessionCookie"), "\"exp\":1701216600"));
    CHECK(sac_owner_post(&e, kCookie, sa5_fmt(&e, "{\"idToken\":\"%s\",\"validDuration\":null}", tok)) == 200U);
    CHECK(sa5_claims_have(&e, sa2_member(&e, "sessionCookie"), "\"exp\":1701216600"));
    CHECK(sac_owner_post(&e, kCookie, sa5_fmt(&e, "{\"idToken\":\"%s\",\"validDuration\":\"301\"}", tok)) == 200U);
    CHECK(sa5_claims_have(&e, sa2_member(&e, "sessionCookie"), "\"exp\":1700007301"));
    /* The cookie names no session epoch, as the ID token it was made from names none. */
    CHECK(!sa5_claims_have(&e, sa2_member(&e, "sessionCookie"), "fireemu_session_epoch") && sa4_token_epoch(&e, tok) == NULL);
    sac_close(&e);
  }
  /* The emulator profile: zero and text that is no number are two weeks, a fraction is cut. */
  sac_env_t e;
  sac_open(&e, SAC_EMULATOR);
  sa2_at(&e, 1700007000LL, 0U);
  const char *tok = sa5_account(&e, "sc1", "sc1@example.com");
  static const char *const kLenient[][2] = {{"0", "\"exp\":1701216600"}, {"\"an hour\"", "\"exp\":1701216600"}, {"3600.5", "\"exp\":1700010600"}};
  for (size_t i = 0U; i < 3U; i++) {
    CHECK(sac_owner_post(&e, kCookie, sa5_fmt(&e, "{\"idToken\":\"%s\",\"validDuration\":%s}", tok, kLenient[i][0])) == 200U);
    CHECK(sa5_claims_have(&e, sa2_member(&e, "sessionCookie"), kLenient[i][1]));
  }
  sac_close(&e);
}

/* The second-factor routes answer a refusal in the v2 API's shape under strict (`v2_error_shape` 10583-10589 around
   every MFA handler, 5717-5749), and a TOTP enrollment while the project does not enable TOTP is production's
   refusal (`mfa_enrollment_start` 13443-13452; recording
   auth-credential/id-token/without-return-secure-token#mfa-start-with-legacy-token and #mfa-withdraw-with-legacy-token).
   The session may be a legacy token. The emulator profile keeps the official emulator's answers. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_refusal_shape(void) {
  static const char kStart[] = "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start";
  static const char kWithdraw[] = "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:withdraw";
  static const char kSignInStart[] = "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:start";
  static const char kSignInFinalize[] = "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize";
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    bool strict = profile != (int)SAC_EMULATOR;
    /* Existing callers can set a state without the newer file-seed fields. */
    e.svc.profile.auth_mfa_configured = FEMU_MFA_STATE_MANDATORY;
    CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U);
    CHECK(sac_has(&e, "\"enabledProviders\":[\"PHONE_SMS\"]") && sac_has(&e, "\"totpProviderConfig\":{}"));
    femu_config_t config;
    char error[256] = {0};
    CHECK(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"mfa\":{\"state\":\"ENABLED\",\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":2}}]}}}"),
                            false, "test.json", &config, NULL, NULL, error, sizeof(error)));
    e.svc.profile = config.profile;
    femu_config_destroy(&config);
    CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"mfa\":{\"state\":2}}}"),
                             false, "test.json", &config, NULL, NULL, error, sizeof(error)));
    CHECK(strstr(error, "the value is not an Identity Platform mfa config") != NULL);
    CHECK(!femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"mfa\":{\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":11}}]}}}"),
                             false, "test.json", &config, NULL, NULL, error, sizeof(error)));
    CHECK(strstr(error, "INVALID_ADJACENT_INTERVAL_RANGE") != NULL);
    CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U);
    CHECK(sac_has(&e, "\"state\":\"ENABLED\"") && sac_has(&e, "\"adjacentIntervals\":2"));
    CHECK(!sac_has(&e, "\"enabledProviders\""));
    e.svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    const char *secure = sa5_account(&e, "mf1", "mf1@example.com");
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"mf1\",\"emailVerified\":true}")));
    const char *tok = strict ? sa5_legacy_sign_in(&e, "mf1@example.com") : secure;
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mfa", "{\"mfa\":{\"state\":\"DISABLED\"}}") == 200U);
    uint16_t st = sac_req(&e, "POST", kStart, "key=fake-api-key", NULL, sa5_fmt(&e, "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", tok));
    if (strict) CHECK(sat_v2_refusal(&e, st, 400U, "OPERATION_NOT_ALLOWED : TOTP based MFA not enabled.", "INVALID_ARGUMENT"));
    else CHECK(sa2_refused_with(&e, st, "INVALID_ARGUMENT : ((Missing phoneEnrollmentInfo.))"));
    st = sac_req(&e, "POST", kWithdraw, "key=fake-api-key", NULL, sa5_fmt(&e, "{\"idToken\":\"%s\",\"mfaEnrollmentId\":\"nope\"}", tok));
    if (strict) CHECK(sat_v2_refusal(&e, st, 400U, "MFA_ENROLLMENT_NOT_FOUND", "INVALID_ARGUMENT"));
    else CHECK(sa2_refused_with(&e, st, "MFA_ENROLLMENT_NOT_FOUND"));
    /* Every route of the family, and a message that needs escaping stays one JSON string. */
    static const char *const kPaths[] = {kStart, kWithdraw, kSignInStart, kSignInFinalize};
    for (size_t i = 0U; i < 4U; i++) {
      st = sac_req(&e, "POST", kPaths[i], "key=fake-api-key", NULL, "{\"idToken\":\"x\",\"mfaPendingCredential\":\"x\\\"y\",\"mfaEnrollmentId\":\"z\"}");
      CHECK(st == 400U && sac_has(&e, "\"errors\":[") == !strict && sac_has(&e, "\"status\":\"INVALID_ARGUMENT\"") == strict);
      femu_json_val_t answer;
      CHECK(femu_json_parse(femu_svc_arena_dup(&e.arena, e.c.body), &e.arena, &answer) == FEMU_JSON_OK);
      st = sac_req(&e, "POST", kPaths[i], "key=fake-api-key", NULL, "{");
      CHECK(st == 400U && sac_has(&e, "\"status\":\"INVALID_ARGUMENT\"") == strict);
    }
    /* A success is not reshaped. */
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mfa",
                    "{\"mfa\":{\"state\":\"ENABLED\",\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":1}}]}}") == 200U);
    st = sac_req(&e, "POST", kStart, "key=fake-api-key", NULL, sa5_fmt(&e, "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", tok));
    CHECK(st == 200U && sac_has(&e, "\"totpSessionInfo\":{"));
    if (profile == (int)SAC_STRICT) {
      /* Fill all 32 live slots. After the TTL, strict retains the expired entries but evicts the earliest one to make room. */
      const char *request = sa5_fmt(&e, "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", tok);
      for (size_t i = 1U; i < 32U; i++) {
        sa2_at(&e, 1700004000LL, (uint32_t)i);
        CHECK(sac_req(&e, "POST", kStart, "key=fake-api-key", NULL, request) == 200U);
      }
      CHECK(sac_req(&e, "POST", kStart, "key=fake-api-key", NULL, request) == 400U && sac_has(&e, "QUOTA_EXCEEDED"));
      sa2_at(&e, 1700004901LL, 0U);
      CHECK(sac_req(&e, "POST", kStart, "key=fake-api-key", NULL, request) == 200U);
    }
    sac_close(&e);
  }
}

/* The project's account wipe empties its accounts and nothing more: the project's store has no lifecycle epoch
   (store.rs 7009-7021; `clear` 2235-2250 moves one only when there is one), so a token issued before it names the
   account made again under the same local ID, whether an ID token or a legacy token, in either profile, and names
   nobody while that account is not there. The project's tenants are other stores and keep their accounts. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_wipe_starts_epoch(void) {
  static const char kWipe[] = "/emulator/v1/projects/p1/accounts";
  static const char kAccount[] = "{\"localId\":\"wp1\",\"email\":\"wp1@example.com\",\"password\":\"password123\"}";
  for (int profile = 0; profile < 2; profile++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)profile);
    bool strict = profile == (int)SAC_STRICT;
    sa2_at(&e, SA5_LEGACY_T0, 0U);
    sa3_allow_tenants(&e);
    const char *tenant = sat_create(&e, "{\"displayName\":\"wp-tenant\",\"allowPasswordSignup\":true}");
    const char *tenant_token = sa3_victim(&e, tenant, "wp1", "wpt@example.com", NULL);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, kAccount)));
    CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "wp1@example.com", NULL)) == 200U);
    const char *secure = sa2_member(&e, "idToken");
    CHECK(sa4_token_epoch(&e, secure) == NULL);
    const char *legacy = strict ? sa5_legacy_sign_in(&e, "wp1@example.com") : secure;
    CHECK(sac_client(&e, "lookup", sat_token_body(&e, secure, NULL)) == 200U);

    for (int wipe = 0; wipe < 2; wipe++) {
      CHECK(sac_req(&e, "DELETE", kWipe, "", NULL, "") == 200U);
      CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, secure, NULL)), "USER_NOT_FOUND"));
      CHECK(!sac_has(&e, "wp1@example.com"));
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, kAccount)));
      CHECK(sac_client(&e, "lookup", sat_token_body(&e, secure, NULL)) == 200U && sac_has(&e, "\"localId\":\"wp1\""));
      if (strict) {
        /* The store honours legacy tokens again once it issues one, the earlier one included. */
        const char *again = sa5_legacy_sign_in(&e, "wp1@example.com");
        CHECK(sac_client(&e, "lookup", sat_token_body(&e, again, NULL)) == 200U);
        CHECK(sac_client(&e, "lookup", sat_token_body(&e, legacy, NULL)) == 200U);
        /* Another audience stays refused. */
        const char *foreign = sa4_retoken(&e, legacy, "\"aud\":\"p1\"", "\"aud\":\"p2\"");
        CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, foreign, NULL)), "INVALID_ID_TOKEN"));
      }
      /* The tenant's session is the tenant's, and names no project account. */
      CHECK(sac_client(&e, "lookup", sat_token_body(&e, tenant_token, tenant)) == 200U && sac_has(&e, "wpt@example.com"));
      CHECK(!sac_has(&e, "\"wp1@example.com\""));
    }
    /* A reset after wipes: the account gone, then made again. */
    CHECK(femu_services_reset_all(&e.svc));
    CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, secure, NULL)), "USER_NOT_FOUND"));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, kAccount)));
    CHECK(sac_client(&e, "lookup", sat_token_body(&e, secure, NULL)) == 200U);
    sac_close(&e);
  }
}

/* A disabled tenant refuses its administrators' lookups too under strict (identity_toolkit.rs 4956-4964,
   settings#auth-off-admin-lookup), by the tenant's path and by `tenantId` in the body. Other administrative
   routes, another tenant and the project still answer, and the emulator profile's lookup is not refused. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_disabled_tenant_admin_lookup(void) {
  static const char kProject[] = "/identitytoolkit.googleapis.com/v1/projects/p1";
  static const char kLookup[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup";
  for (int profile = 0; profile < 2; profile++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)profile);
    bool strict = profile == (int)SAC_STRICT;
    sa3_allow_tenants(&e);
    const char *off = sat_create(&e, "{\"displayName\":\"dt-off\",\"allowPasswordSignup\":true}");
    const char *on = sat_create(&e, "{\"displayName\":\"dt-on\",\"allowPasswordSignup\":true}");
    (void)sa3_victim(&e, off, "dt1", "dt1@example.com", NULL);
    (void)sa3_victim(&e, on, "dt1", "dt1-on@example.com", NULL);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"dt1\",\"email\":\"dt1-p@example.com\",\"password\":\"password123\"}")));
    const char *by_path = sat_path(&e, kProject, off, "accounts:lookup");
    const char *by_body = sa5_fmt(&e, "{\"localId\":[\"dt1\"],\"tenantId\":\"%s\"}", off);
    CHECK(sac_owner_post(&e, by_path, "{\"localId\":[\"dt1\"]}") == 200U && sac_has(&e, "dt1@example.com"));
    CHECK(sac_owner_post(&e, kLookup, by_body) == 200U && sac_has(&e, "dt1@example.com"));
    CHECK(sac_owner(&e, "PATCH", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", off, ""), "updateMask=disableAuth",
                    "{\"disableAuth\":true}") == 200U);
    uint16_t st = sac_owner_post(&e, by_path, "{\"localId\":[\"dt1\"]}");
    if (strict) CHECK(sa2_refused_with(&e, st, "TENANT_DISABLED") && !sac_has(&e, "dt1@example.com"));
    else CHECK(st == 200U && sac_has(&e, "dt1@example.com"));
    st = sac_owner_post(&e, kLookup, by_body);
    if (strict) CHECK(sa2_refused_with(&e, st, "TENANT_DISABLED") && !sac_has(&e, "dt1@example.com"));
    else CHECK(st == 200U && sac_has(&e, "dt1@example.com"));
    /* Without the owner's credential the refusal is the caller's, not the tenant's state. */
    if (strict) {
      st = sac_req(&e, "POST", by_path, "", "", "{\"localId\":[\"dt1\"]}");
      CHECK(st != 200U && !sac_has(&e, "TENANT_DISABLED") && !sac_has(&e, "dt1@example.com"));
    }
    /* The administrator still updates the tenant's account; the other tenant and the project answer. */
    CHECK(sac_owner_post(&e, sat_path(&e, kProject, off, "accounts:update"), "{\"localId\":\"dt1\",\"displayName\":\"kept\"}") == 200U);
    CHECK(sac_owner_post(&e, sat_path(&e, kProject, on, "accounts:lookup"), "{\"localId\":[\"dt1\"]}") == 200U && sac_has(&e, "dt1-on@example.com"));
    CHECK(sac_owner_post(&e, kLookup, "{\"localId\":[\"dt1\"]}") == 200U && sac_has(&e, "dt1-p@example.com"));
    /* Enabled again, the lookup answers. */
    CHECK(sac_owner(&e, "PATCH", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", off, ""), "updateMask=disableAuth",
                    "{\"disableAuth\":false}") == 200U);
    CHECK(sac_owner_post(&e, by_path, "{\"localId\":[\"dt1\"]}") == 200U && sac_has(&e, "\"displayName\":\"kept\""));
    sac_close(&e);
  }
}

/* A password reset judges the new password as a registration does and by the project's policy (`reset_password`
   14274-14302: `validate_password_for(Operation::Reset)`), after the code's address is looked up and before the
   code is spent: the refusal leaves the code usable and the old password in place. Without an enforced policy a
   seven-character password is taken. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_reset_password_policy(void) {
  static const char kCodes[] = "/emulator/v1/projects/p1/oobCodes";
  static const char kShort[] = "PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Missing password requirements: [Password must contain at least 8 characters";
  for (int enforced = 0; enforced < 2; enforced++) {
    sac_env_t e;
    sat_open(&e, SAC_STRICT);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"rp1\",\"email\":\"rp1@example.com\",\"password\":\"password123\"}")));
    if (enforced != 0) sa2_set_policy(&e, false);
    CHECK(sac_client(&e, "sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"rp1@example.com\"}") == 200U);
    CHECK(sac_owner(&e, "GET", kCodes, "", "") == 200U);
    /* The one code in the list. */
    static const char kMark[] = "\"oobCode\":\"";
    const char *listed = (const char *)sa2_cstr(&e.arena, e.c.body);
    const char *at = strstr(listed, kMark);
    CHECK(at != NULL);
    at += sizeof(kMark) - 1U;
    const char *code = sa5_fmt(&e, "%.*s", (int)strcspn(at, "\""), at);
    CHECK(code[0] != '\0');
    /* Under six characters, a control character and an over-long password are refused whatever the policy. */
    CHECK(sa2_refused_with(&e, sac_client(&e, "resetPassword", sa5_fmt(&e, "{\"oobCode\":\"%s\",\"newPassword\":\"Ab1!x\"}", code)),
                           "WEAK_PASSWORD : Password should be at least 6 characters"));
    CHECK(sa2_refused_with(&e, sac_client(&e, "resetPassword", sa5_fmt(&e, "{\"oobCode\":\"%s\",\"newPassword\":\"Ab1!xy\\u0000z9\"}", code)),
                           "WEAK_PASSWORD : Password should be at least 6 characters"));
    uint16_t st = sac_client(&e, "resetPassword", sa5_fmt(&e, "{\"oobCode\":\"%s\",\"newPassword\":\"Ab1!xyz\"}", code));
    if (enforced != 0) {
      CHECK(st == 400U && sac_has(&e, kShort));
      /* Long enough, but without the digit the policy asks for. */
      st = sac_client(&e, "resetPassword", sa5_fmt(&e, "{\"oobCode\":\"%s\",\"newPassword\":\"Abc!wxyz\"}", code));
      CHECK(st == 400U && sac_has(&e, "Password must contain a numeric character"));
      /* Nothing was changed and the code is still good. */
      CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "rp1@example.com", NULL)) == 200U);
      CHECK(sac_client(&e, "resetPassword", sa5_fmt(&e, "{\"oobCode\":\"%s\",\"newPassword\":\"Ab1!wxyz\"}", code)) == 200U);
      CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithPassword", sat_password_body(&e, "rp1@example.com", NULL)), "INVALID_LOGIN_CREDENTIALS"));
    } else {
      CHECK(st == 200U);
    }
    /* Spent by the reset that held. */
    CHECK(sa2_refused_with(&e, sac_client(&e, "resetPassword", sa5_fmt(&e, "{\"oobCode\":\"%s\",\"newPassword\":\"Ab1!wxyz\"}", code)),
                           "INVALID_OOB_CODE"));
    sac_close(&e);
  }
}

/* Applying a verification code answers production's SetAccountInfoResponse under strict (`account_update_answer`
   14462-14487): the account's providers and the redacted password hash with the address, never the stored digest.
   The emulator profile keeps the official emulator's three members. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_verify_email_answer(void) {
  static const char kCodes[] = "/emulator/v1/projects/p1/oobCodes";
  static const char kMark[] = "\"oobCode\":\"";
  for (int profile = 0; profile < 2; profile++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)profile);
    bool strict = profile == (int)SAC_STRICT;
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"ve1\",\"email\":\"ve1@example.com\",\"password\":\"password123\","
                                                      "\"displayName\":\"Vera\"}")));
    CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "ve1@example.com", NULL)) == 200U);
    const char *tok = sa2_member(&e, "idToken");
    CHECK(sac_client(&e, "sendOobCode", sa5_fmt(&e, "{\"requestType\":\"VERIFY_EMAIL\",\"idToken\":\"%s\"}", tok)) == 200U);
    CHECK(sac_owner(&e, "GET", kCodes, "", "") == 200U);
    const char *at = strstr((const char *)sa2_cstr(&e.arena, e.c.body), kMark);
    CHECK(at != NULL);
    at += sizeof(kMark) - 1U;
    const char *code = sa5_fmt(&e, "%.*s", (int)strcspn(at, "\""), at);
    CHECK(sac_client(&e, "update", sa5_fmt(&e, "{\"oobCode\":\"%s\"}", code)) == 200U);
    CHECK(sac_has(&e, "\"localId\":\"ve1\"") && sac_has(&e, "\"email\":\"ve1@example.com\"") && sac_has(&e, "\"emailVerified\":true"));
    if (strict) {
      CHECK(sac_has(&e, "\"providerUserInfo\":[{\"providerId\":\"password\"") && sac_has(&e, "\"passwordHash\":\"UkVEQUNURUQ=\""));
      CHECK(sac_has(&e, "\"displayName\":\"Vera\"") && !sac_has(&e, "\"salt\"") && !sac_has(&e, "idToken"));
    } else {
      CHECK(!sac_has(&e, "providerUserInfo") && !sac_has(&e, "passwordHash") && !sac_has(&e, "displayName"));
    }
    /* The code is spent. */
    CHECK(sa2_refused_with(&e, sac_client(&e, "update", sa5_fmt(&e, "{\"oobCode\":\"%s\"}", code)), "INVALID_OOB_CODE"));
    CHECK(sac_client(&e, "signUp", "{\"email\":\"link@example.com\",\"password\":\"password123\"}") == 200U);
    tok = sa2_member(&e, "idToken");
    CHECK(sac_client(&e, "sendOobCode", sa5_fmt(&e, "{\"requestType\":\"VERIFY_EMAIL\",\"idToken\":\"%s\"}", tok)) == 200U);
    CHECK(sac_owner(&e, "GET", kCodes, "", "") == 200U);
    const char *link = strstr(sa2_cstr(&e.arena, e.c.body), "/emulator/action?");
    CHECK(link != NULL);
    link += sizeof("/emulator/action?") - 1U;
    const char *query = sa5_fmt(&e, "%.*s", (int)strcspn(link, "\""), link);
    CHECK(sac_req(&e, "GET", "/emulator/action", query, NULL, "") == 200U);
    CHECK(sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", tok)) == 200U && sac_has(&e, "\"emailVerified\":true"));
    CHECK(sac_req(&e, "GET", "/emulator/action", query, NULL, "") == 400U);
    sac_close(&e);
  }
}

/* --- Second factors under production's rules --- */

static const char kSa5MfaEnrollStart[] = "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start";
static const char kSa5MfaEnrollFinalize[] = "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:finalize";
static const char kSa5MfaSignInStart[] = "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:start";
static const char kSa5MfaSignInFinalize[] = "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize";
static const char kSa5SmsOff[] = "OPERATION_NOT_ALLOWED : SMS based MFA not enabled.";

static uint16_t sa5_v2(sac_env_t *e, const char *path, const char *body) {
  return sac_req(e, "POST", path, "key=fake-api-key", NULL, body);
}

/* String member `name` (the first one, at any depth) of the last answer. */
static const char *sa5_field(sac_env_t *e, const char *name) {
  char *out = (char *)femu_arena_alloc(&e->arena, 4096U);
  CHECK(out != NULL);
  CHECK(m6_json_extract_string_field(sa2_cstr(&e->arena, e->c.body), name, out, 4096U));
  return out;
}

/* A version-4 UUID in lower case (store.rs `new_enrollment_id` 5826-5850). */
static bool sa5_is_uuid4(const char *s) {
  if (strlen(s) != 36U) return false;
  for (size_t i = 0U; i < 36U; i++) {
    bool dash = i == 8U || i == 13U || i == 18U || i == 23U;
    if (dash ? s[i] != '-' : !((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
  }
  return s[14] == '4' && (s[19] == '8' || s[19] == '9' || s[19] == 'a' || s[19] == 'b');
}

/* `email` signs in to `tenant` (NULL: the project) with the password of `sa5_account`. */
static uint16_t sa5_sign_in(sac_env_t *e, const char *email, const char *tenant) {
  return sac_client(e, "signInWithPassword", sat_password_body(e, email, tenant));
}

/* Production's second factors (store.rs `second_factor_rules_are_production` 4036-4043, the strict profile): a
   tenant's follow its own MFA configuration, not the project's. A phone factor needs the scope's SMS second factors
   (`mfa_enrollment_start` 13408-13414; recording atb/tenant/inheritance#phone-enroll-in-tenant, mfa#phone-start-n1),
   and a tenant's phone sign-in finalize checks them before the session (13666-13672, mfa#sms-finalize-m1-in-n).
   Enrollment IDs are version-4 UUIDs (`new_enrollment_id` 5826), a user's factor time is kept in microseconds and an
   administrator's in milliseconds, written as a protobuf Timestamp (`factor_time` 5803, `mfa_info` 13799). The TOTP
   enrollment answer names `totpAuthInfo` (13575-13581). A sign-in asks for a factor only while the scope's MFA is on,
   except that a project account with a TOTP factor is still asked (`second_factor_required_for` 4026-4034;
   mfa#sign-in-n1-with-factor, sign-in-m1-mfa-off), and the pending answer keeps the password sign-in's displayName
   (identity_toolkit.rs 10800-10812, mfa#second-factor-m1). The emulator profile keeps the official emulator's rules. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_tenant_second_factors(void) {
  static const char kV1[] = "/identitytoolkit.googleapis.com/v1/projects/p1";
  const sac_profile_t profiles[] = {SAC_STRICT, SAC_STRICT, SAC_EXACT};
  for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); ++i) {
    sac_profile_t profile = profiles[i];
    sac_env_t e;
    sat_open(&e, (sac_profile_t)profile);
    e.c.now = femu_i128_from_sec_nanos(1700004000LL, 123456789U);
    const char *m = sat_create(&e, "{\"displayName\":\"mfa-m\",\"allowPasswordSignup\":true,\"mfaConfig\":{\"state\":\"ENABLED\",\"enabledProviders\":[\"PHONE_SMS\"],"
                                   "\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":1}}]},"
                                   "\"testPhoneNumbers\":{\"+16505550100\":\"123456\"}}");
    const char *n = sat_create(&e, "{\"displayName\":\"mfa-n\",\"allowPasswordSignup\":true,\"testPhoneNumbers\":{\"+16505550101\":\"123456\"}}");
    CHECK(sa5_ok(&e, sac_owner_post(&e, sat_path(&e, kV1, m, "accounts"),
                                    "{\"localId\":\"m1\",\"email\":\"m1@example.com\",\"emailVerified\":true,\"password\":\"password123\"}")));
    CHECK(sa5_ok(&e, sac_owner_post(&e, sat_path(&e, kV1, n, "accounts"),
                                    "{\"localId\":\"n1\",\"email\":\"n1@example.com\",\"emailVerified\":true,\"password\":\"password123\"}")));

    /* Tenant N has no MFA configuration of its own: no phone factor, whatever the project enables; nothing is kept. */
    CHECK(sa5_ok(&e, sa5_sign_in(&e, "n1@example.com", n)));
    const char *n_tok = sa2_member(&e, "idToken");
    CHECK(sat_v2_refusal(&e, sa5_v2(&e, kSa5MfaEnrollStart, sa5_fmt(&e, "{\"idToken\":\"%s\",\"phoneEnrollmentInfo\":{\"phoneNumber\":"
                                                                         "\"+16505550101\"},\"tenantId\":\"%s\"}", n_tok, n)),
                         400U, kSa5SmsOff, "INVALID_ARGUMENT"));
    CHECK(sac_owner_post(&e, sat_path(&e, kV1, n, "accounts:lookup"), "{\"localId\":[\"n1\"]}") == 200U && !sac_has(&e, "mfaInfo"));

    /* Tenant M enables them: the factor's ID is a UUID and its time is in microseconds. */
    CHECK(sa5_ok(&e, sa5_sign_in(&e, "m1@example.com", m)));
    const char *m_tok = sa2_member(&e, "idToken");
    r3_blocking_stub_t sms = {.reject_kind = 3};
    e.svc.trigger_ctx = &sms;
    e.svc.on_auth_blocking = r3_blocking_stub;
    const char *tenant_field = sa5_fmt(&e, "\"tenantId\":\"%s\"", m);
    if (profile == SAC_STRICT) {
      if (i == 0U) {
        CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=blockingFunctions.triggers.beforeSendSms",
                        "{\"blockingFunctions\":{\"triggers\":{\"beforeSendSms\":{\"functionUri\":\"fireemu://functions/p1/us-central1/sms\"}}}}") == 200U);
      } else {
        e.svc.on_auth_blocking_policy = sac_sms_policy;
      }
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber.enabled",
                      "{\"signIn\":{\"phoneNumber\":{\"enabled\":true}}}") == 200U);
      const char *phone = sa5_fmt(&e, "{\"phoneNumber\":\"+16505550101\",\"tenantId\":\"%s\"}", n);
      CHECK(sac_is(&e, sac_client(&e, "sendVerificationCode", phone), 400U, "UNSUPPORTED_TENANT_OPERATION"));
      CHECK(sms.calls[3] == 0U);
      CHECK(sac_is(&e, sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550101\"}"), 400U, "refused by policy"));
      CHECK(strstr(sms.sms_context, "\"smsType\":\"SIGN_IN_OR_SIGN_UP\"") && strstr(sms.sms_context, "\"phoneNumber\":\"+16505550101\""));
      CHECK(!strstr(sms.sms_context, "tenantId") && !strcmp(sms.sms_user, "{}"));
    }
    const char *start_enroll = sa5_fmt(&e, "{\"idToken\":\"%s\",\"phoneEnrollmentInfo\":{\"phoneNumber\":"
                                                                 "\"+16505550100\"},\"tenantId\":\"%s\"}", m_tok, m);
    if (profile == SAC_STRICT) {
      const char *tenant = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", m, "");
      sms.reject_kind = 3;
      CHECK(sa5_v2(&e, kSa5MfaEnrollStart, start_enroll) == 200U && sac_has(&e, "sessionInfo"));
      CHECK(sms.calls[3] == 1U);
      CHECK(sac_owner(&e, "PATCH", tenant, "updateMask=testPhoneNumbers", "{}") == 200U);
      uint64_t seq = e.svc.next_oob_seq;
      CHECK(sa5_v2(&e, kSa5MfaEnrollStart, start_enroll) == 400U && sac_has(&e, "refused by policy"));
      CHECK(e.svc.next_oob_seq == seq && !sac_has(&e, "sessionInfo"));
      CHECK(strstr(sms.sms_context, "\"smsType\":\"MULTI_FACTOR_ENROLLMENT\"") && strstr(sms.sms_context, tenant_field));
      CHECK(strstr(sms.sms_context, "\"phoneNumber\":\"+16505550100\"") && strstr(sms.sms_user, "\"uid\":\"m1\""));
      CHECK(strstr(sms.sms_user, tenant_field));
      sms.reject_kind = -1;
      CHECK(sa5_v2(&e, kSa5MfaEnrollStart, start_enroll) == 200U && sms.calls[3] == 3U);
      CHECK(sac_owner(&e, "PATCH", tenant, "updateMask=testPhoneNumbers",
                      "{\"testPhoneNumbers\":{\"+16505550100\":\"123456\"}}") == 200U);
    }
    sms.reject_kind = -1;
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollStart, start_enroll)));
    CHECK(sms.calls[3] == (profile == SAC_STRICT ? 3U : 0U));
    const char *session = sa5_field(&e, "sessionInfo");
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollFinalize, sa5_fmt(&e, "{\"idToken\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\","
                                                                    "\"code\":\"123456\"},\"displayName\":\"Phone\",\"tenantId\":\"%s\"}",
                                                                    m_tok, session, m))));
    const char *enrollment_refresh = sa2_member(&e, "refreshToken");
    const char *claims = sa2_jwt(&e.arena, sa2_member(&e, "idToken")).claims;
    CHECK(sac_owner_post(&e, sat_path(&e, kV1, m, "accounts:lookup"), "{\"localId\":[\"m1\"]}") == 200U);
    const char *phone_id = sa5_field(&e, "mfaEnrollmentId");
    CHECK(sa5_is_uuid4(phone_id) && strstr(claims, sa5_fmt(&e, "\"second_factor_identifier\":\"%s\"", phone_id)) != NULL);
    CHECK(sac_has(&e, "\"enrolledAt\":\"2023-11-14T23:20:00.123456Z\""));

    CHECK(sa5_ok(&e, sa2_token(&e, sa2_refresh_body(&e, enrollment_refresh))));
    const char *renewed = sa2_jwt(&e.arena, sa2_member(&e, "id_token")).claims;
    CHECK(strstr(renewed, "\"sign_in_second_factor\":\"phone\"") != NULL);
    CHECK(strstr(renewed, sa5_fmt(&e, "\"second_factor_identifier\":\"%s\"", phone_id)) != NULL);

    /* The pending answer keeps the display name; the phone finalize in tenant N is refused before its session. */
    CHECK(sa5_ok(&e, sa5_sign_in(&e, "m1@example.com", m)));
    CHECK(sac_has(&e, "\"mfaPendingCredential\"") && sac_has(&e, "\"displayName\":\"\"") && !sac_has(&e, "idToken"));
    const char *pending = sa2_member(&e, "mfaPendingCredential");
    const char *start_signin = sa5_fmt(&e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\","
                                                                 "\"phoneSignInInfo\":{},\"tenantId\":\"%s\"}", pending, phone_id, m);
    if (profile == SAC_STRICT) {
      const char *tenant = sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", m, "");
      sms.reject_kind = 3;
      CHECK(sa5_v2(&e, kSa5MfaSignInStart, start_signin) == 200U && sac_has(&e, "sessionInfo"));
      CHECK(sms.calls[3] == 3U);
      CHECK(sac_owner(&e, "PATCH", tenant, "updateMask=testPhoneNumbers", "{}") == 200U);
      uint64_t seq = e.svc.next_oob_seq;
      const char *invalid[] = {"null", "\"text\"", "[]", "42", "false"};
      for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        const char *bad = sa5_fmt(&e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\","
                                     "\"phoneSignInInfo\":%s,\"tenantId\":\"%s\"}", pending, phone_id, invalid[i], m);
        CHECK(sa5_v2(&e, kSa5MfaSignInStart, bad) == 400U && sac_has(&e, "INVALID_ARGUMENT"));
        CHECK(sms.calls[3] == 3U && e.svc.next_oob_seq == seq);
      }
      CHECK(sa5_v2(&e, kSa5MfaSignInStart, start_signin) == 400U && sac_has(&e, "refused by policy"));
      CHECK(e.svc.next_oob_seq == seq && !sac_has(&e, "sessionInfo"));
      CHECK(strstr(sms.sms_context, "\"smsType\":\"MULTI_FACTOR_SIGN_IN\"") && strstr(sms.sms_context, tenant_field));
      CHECK(strstr(sms.sms_context, "\"phoneNumber\":\"+16505550100\"") && strstr(sms.sms_user, "\"uid\":\"m1\""));
      CHECK(strstr(sms.sms_user, tenant_field));
      sms.reject_kind = -1;
      CHECK(sa5_v2(&e, kSa5MfaSignInStart, start_signin) == 200U && sms.calls[3] == 5U);
      CHECK(sac_owner(&e, "PATCH", tenant, "updateMask=testPhoneNumbers",
                      "{\"testPhoneNumbers\":{\"+16505550100\":\"123456\"}}") == 200U);
    }
    sms.reject_kind = -1;
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaSignInStart, start_signin)));
    CHECK(sms.calls[3] == (profile == SAC_STRICT ? 5U : 0U));
    e.svc.on_auth_blocking = NULL;
    e.svc.on_auth_blocking_policy = NULL;
    e.svc.trigger_ctx = NULL;
    const char *sign_in_session = sa5_field(&e, "sessionInfo");
    const char *finalize = "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\","
                           "\"code\":\"123456\"},\"tenantId\":\"%s\"}";
    CHECK(sat_v2_refusal(&e, sa5_v2(&e, kSa5MfaSignInFinalize, sa5_fmt(&e, finalize, pending, phone_id, sign_in_session, n)), 400U,
                         kSa5SmsOff, "INVALID_ARGUMENT"));
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaSignInFinalize, sa5_fmt(&e, finalize, pending, phone_id, sign_in_session, m))));
    m_tok = sa2_member(&e, "idToken");

    /* A TOTP factor: a UUID, and the answer names its kind. */
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollStart, sa5_fmt(&e, "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{},\"tenantId\":\"%s\"}", m_tok, m))));
    const char *secret = sa5_field(&e, "sharedSecretKey");
    session = sa5_field(&e, "sessionInfo");
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollFinalize,
                            sa5_fmt(&e, "{\"idToken\":\"%s\",\"totpVerificationInfo\":{\"sessionInfo\":\"%s\",\"verificationCode\":\"%s\"},"
                                        "\"displayName\":\"Authenticator\",\"tenantId\":\"%s\"}",
                                    m_tok, session, mf_totp_code(secret, 1700004000LL), m))));
    CHECK(sac_has(&e, "\"totpAuthInfo\":{}") && sac_has(&e, "\"idToken\""));
    claims = sa2_jwt(&e.arena, sa2_member(&e, "idToken")).claims;
    const char *totp_at = strstr(claims, "\"second_factor_identifier\":\"");
    CHECK(totp_at != NULL);
    CHECK(sa5_is_uuid4(sa5_fmt(&e, "%.36s", totp_at + strlen("\"second_factor_identifier\":\""))));

    /* An administrator's factor in tenant N: a UUID and milliseconds; N's MFA is off, so the sign-in is not asked
       for it. */
    CHECK(sa5_ok(&e, sac_owner_post(&e, sat_path(&e, kV1, n, "accounts:update"),
                                    "{\"localId\":\"n1\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+16505550101\",\"displayName\":\"Phone\"}]}}")));
    CHECK(sac_owner_post(&e, sat_path(&e, kV1, n, "accounts:lookup"), "{\"localId\":[\"n1\"]}") == 200U);
    CHECK(sa5_is_uuid4(sa5_field(&e, "mfaEnrollmentId")) && sac_has(&e, "\"enrolledAt\":\"2023-11-14T23:20:00.123Z\""));
    CHECK(sa5_ok(&e, sa5_sign_in(&e, "n1@example.com", n)));
    CHECK(sac_has(&e, "\"idToken\"") && !sac_has(&e, "mfaPendingCredential"));
    CHECK(strcmp(sat_token_tenant(&e, sa2_member(&e, "idToken")), n) == 0);

    /* Tenant M switched off: its accounts sign in without a factor, TOTP included. */
    CHECK(sac_owner(&e, "PATCH", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", m, ""), "updateMask=mfaConfig", "{\"mfaConfig\":{\"state\":\"DISABLED\"}}") == 200U);
    CHECK(sa5_ok(&e, sa5_sign_in(&e, "m1@example.com", m)));
    CHECK(sac_has(&e, "\"idToken\"") && !sac_has(&e, "mfaPendingCredential"));
    sac_close(&e);
  }

  /* The project, MFA off: a phone factor alone is not asked for under strict, a TOTP factor still is; the emulator
     profile asks for any factor. */
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    bool strict = profile != (int)SAC_EMULATOR;
    e.c.now = femu_i128_from_sec_nanos(1700004000LL, 123456789U);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"pp\",\"email\":\"pp@example.com\",\"emailVerified\":true,\"password\":\"password123\"}")));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"pp\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+16505550102\"}]}}")));
    CHECK(sa5_lookup_has(&e, "pp", "\"mfaEnrollmentId\""));
    const char *pp_id = sa5_field(&e, "mfaEnrollmentId");
    CHECK(sa5_is_uuid4(pp_id) == strict && (strict || strlen(pp_id) == 28U));
    CHECK(sac_has(&e, strict ? "\"enrolledAt\":\"2023-11-14T23:20:00.123Z\"" : "\"enrolledAt\":\"2023-11-14T23:20:00.123456789Z\""));
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mfa",
                    "{\"mfa\":{\"state\":\"ENABLED\",\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":1}}]}}") == 200U);
    const char *tt_tok = sa5_account(&e, "tt", "tt@example.com");
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"tt\",\"emailVerified\":true}")));
    CHECK(sa5_ok(&e, sa5_sign_in(&e, "tt@example.com", NULL)));
    tt_tok = sa2_member(&e, "idToken");
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollStart, sa5_fmt(&e, "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", tt_tok))));
    const char *secret = sa5_field(&e, "sharedSecretKey");
    const char *session = sa5_field(&e, "sessionInfo");
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollFinalize,
                            sa5_fmt(&e, "{\"idToken\":\"%s\",\"displayName\":\"Authenticator\",\"totpVerificationInfo\":{\"sessionInfo\":\"%s\",\"verificationCode\":\"%s\"}}",
                                    tt_tok, session, mf_totp_code(secret, 1700004000LL)))));
    CHECK(sac_has(&e, "\"totpAuthInfo\":{}") == strict);
    CHECK(sa5_lookup_has(&e, "tt", "\"mfaEnrollmentId\""));
    CHECK(sac_has(&e, strict ? "\"enrolledAt\":\"2023-11-14T23:20:00.123456Z\"" : "\"enrolledAt\":\"2023-11-14T23:20:00.123456789Z\""));
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mfa", "{\"mfa\":{\"state\":\"DISABLED\"}}") == 200U);
    CHECK(sa5_ok(&e, sa5_sign_in(&e, "pp@example.com", NULL)));
    CHECK(sac_has(&e, "mfaPendingCredential") == !strict && sac_has(&e, "\"idToken\"") == strict);
    CHECK(sa5_ok(&e, sa5_sign_in(&e, "tt@example.com", NULL)));
    CHECK(sac_has(&e, "mfaPendingCredential") && !sac_has(&e, "\"idToken\""));
    CHECK(sac_has(&e, "\"registered\":true,\"displayName\":\"\"") == strict);
    sac_close(&e);
  }
}

/* --- OIDC provider configurations (Identity Platform Admin v2) --- */

/* `.../v2/projects/p1[/tenants/<t>]/oauthIdpConfigs[/<id>]`. */
static const char *sa5_idp_path(sac_env_t *e, const char *tenant, const char *id) {
  return sa5_fmt(e, "/identitytoolkit.googleapis.com/v2/projects/p1%s%s/oauthIdpConfigs%s%s", tenant != NULL ? "/tenants/" : "",
                 tenant != NULL ? tenant : "", id != NULL ? "/" : "", id != NULL ? id : "");
}

static const char kSa5Oidc[] = "{\"displayName\":\"atb provider\",\"enabled\":true,\"clientId\":\"atb-client\",\"issuer\":"
                               "\"https://accounts.google.com\",\"responseType\":{\"idToken\":true}}";

static bool sa5_not_found(sac_env_t *e, uint16_t st) {
  return sat_v2_refusal(e, st, 404U, "CONFIGURATION_NOT_FOUND", "NOT_FOUND");
}

/* OIDC provider configurations of the project and of each tenant (`provider_config_management` 7783-7960,
   `parse_oidc` 8359, `patch_oidc` 8527, `oidc_json` 8692), as production answers them under strict
   (`management_answer` 3277-3380: the project by number, `responseType` with its true members, a false `enabled`
   left out, an empty list `{}`, a configuration missing from the addressed scope CONFIGURATION_NOT_FOUND;
   `strict_oidc_create_refusal` 8040-8110; recording atb/tenant/providers). A tenant's configurations are its own:
   another tenant and the project neither see nor delete them. Only the owner's credential reaches them. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_oidc_provider_configs(void) {
  for (int profile = SAC_STRICT; profile <= SAC_EXACT; profile++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)profile);
    const char *a = sat_create(&e, "{\"displayName\":\"prov-a\"}");
    const char *b = sat_create(&e, "{\"displayName\":\"prov-b\"}");
    CHECK(sa5_ok(&e, sac_owner(&e, "POST", sa5_idp_path(&e, a, NULL), "oauthIdpConfigId=oidc.atb-a", kSa5Oidc)));
    const char *want = sa5_fmt(&e, "{\"name\":\"projects/123456789012/tenants/%s/oauthIdpConfigs/oidc.atb-a\",\"enabled\":true,"
                                   "\"clientId\":\"atb-client\",\"issuer\":\"https://accounts.google.com\",\"responseType\":{\"idToken\":true},"
                                   "\"displayName\":\"atb provider\"}", a);
    CHECK(sac_body_is(&e, want));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, a, "oidc.atb-a"), "", "") == 200U && sac_body_is(&e, want));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, a, NULL), "", "") == 200U &&
          sac_body_is(&e, sa5_fmt(&e, "{\"oauthIdpConfigs\":[%s]}", want)));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, b, NULL), "", "") == 200U && sac_body_is(&e, "{}"));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "", "") == 200U && sac_body_is(&e, "{}"));
    CHECK(sa5_not_found(&e, sac_owner(&e, "GET", sa5_idp_path(&e, b, "oidc.atb-a"), "", "")));
    CHECK(sa5_not_found(&e, sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "oidc.atb-a"), "", "")));
    CHECK(sa5_not_found(&e, sac_owner(&e, "DELETE", sa5_idp_path(&e, b, "oidc.atb-a"), "", "")));
    CHECK(sa5_not_found(&e, sac_owner(&e, "DELETE", sa5_idp_path(&e, NULL, "oidc.atb-a"), "", "")));
    /* Without the owner's credential nothing is read, written or deleted. */
    CHECK(sac_req(&e, "GET", sa5_idp_path(&e, a, NULL), "key=fake-api-key", NULL, "") != 200U && !sac_has(&e, "atb-client"));
    CHECK(sac_req(&e, "GET", sa5_idp_path(&e, a, "oidc.atb-a"), "", "Bearer not-the-owner", "") != 200U && !sac_has(&e, "atb-client"));
    CHECK(sac_req(&e, "DELETE", sa5_idp_path(&e, a, "oidc.atb-a"), "key=fake-api-key", NULL, "") != 200U);
    CHECK(sac_req(&e, "POST", sa5_idp_path(&e, NULL, NULL), "key=fake-api-key&oauthIdpConfigId=oidc.sneak", NULL, kSa5Oidc) != 200U);
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, a, "oidc.atb-a"), "", "") == 200U);
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "", "") == 200U && sac_body_is(&e, "{}"));
    CHECK(sa5_ok(&e, sac_owner(&e, "DELETE", sa5_idp_path(&e, a, "oidc.atb-a"), "", "")) && sac_body_is(&e, "{}"));
    CHECK(sa5_not_found(&e, sac_owner(&e, "GET", sa5_idp_path(&e, a, "oidc.atb-a"), "", "")));
    /* An unknown tenant holds none and gets none. */
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, "nope-1", NULL), "oauthIdpConfigId=oidc.atb-a", kSa5Oidc) != 200U);
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "", "") == 200U && sac_body_is(&e, "{}"));

    /* Production's refusals of a creation; nothing is made. */
    static const struct {
      const char *id;
      const char *body;
      uint16_t status;
      const char *message;
    } kRefusals[] = {
        {"oidc.", kSa5Oidc, 400U, "INVALID_CONFIG_ID : Oauth_idp_config_id must start with 'oidc.' and can only have alphanumeric characters, hyphens, underscores or periods. The part after 'oidc.' must also start with a lowercase letter, end with an alphanumeric character, and have at least 2 characters."},
        {"saml.x1", kSa5Oidc, 400U, NULL},
        {"oidc.a%20b", kSa5Oidc, 400U, NULL},
        {"oidc.x1", "{\"issuer\":\"https://accounts.google.com\"}", 400U, "MISSING_OAUTH_CLIENT_ID : Client_id in OAuthIdpConfig cannot be empty."},
        {"oidc.x1", "{\"clientId\":\"c\",\"issuer\":\"http://accounts.google.com\"}", 400U, "INVALID_ISSUER : Issuer in OAuthIdpConfig should be a valid URL."},
        {"oidc.x1", "{\"clientId\":\"c\",\"issuer\":\"https://\"}", 400U, "INVALID_ISSUER : Issuer in OAuthIdpConfig should be a valid URL."},
        {"oidc.x1", "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"responseType\":{\"idToken\":true,\"code\":true}}", 400U,
         "INVALID_CONFIG : response_type should have exactly one of 'idToken' and 'code' being true. Setting both types to be true ('{code: true, idToken: true}') is not yet supported."},
        {"oidc.x1", "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"responseType\":{\"code\":true}}", 400U,
         "INVALID_CONFIG : client_secret cannot be empty for code flow."},
        {"oidc.x1", "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"responseType\":{\"token\":true}}", 400U, "INVALID_ARGUMENT"},
        {"oidc.x1", "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"enabled\":\"yes\"}", 400U, "INVALID_ARGUMENT"},
        {"oidc.x1", "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"displayName\":7}", 400U, "INVALID_ARGUMENT"},
        {"oidc.x1", "{\"clientId\":\"c\\u0000d\",\"issuer\":\"https://a.example\"}", 400U, "INVALID_ARGUMENT"},
        {"oidc.x1", "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"displayName\":\"a\\nb\"}", 400U, "INVALID_ARGUMENT"},
        {"oidc.x1", "[]", 400U, NULL},
        {NULL, kSa5Oidc, 400U, NULL},
    };
    for (size_t i = 0U; i < sizeof(kRefusals) / sizeof(kRefusals[0]); i++) {
      const char *query = kRefusals[i].id != NULL ? sa5_fmt(&e, "oauthIdpConfigId=%s", kRefusals[i].id) : "";
      uint16_t st = sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), query, kRefusals[i].body);
      if (kRefusals[i].message != NULL && strlen(kRefusals[i].message) > 160U) {
        /* Longer than `sat_v2_refusal`'s buffer. */
        CHECK(st == kRefusals[i].status && sac_body_is(&e, sa5_fmt(&e, "{\"error\":{\"code\":400,\"message\":\"%s\",\"status\":"
                                                                         "\"INVALID_ARGUMENT\"}}", kRefusals[i].message)));
      } else if (kRefusals[i].message != NULL) {
        CHECK(sat_v2_refusal(&e, st, kRefusals[i].status, kRefusals[i].message, "INVALID_ARGUMENT"));
      } else {
        CHECK(st == kRefusals[i].status && sac_has(&e, "\"status\":\"INVALID_ARGUMENT\""));
      }
    }
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "", "") == 200U && sac_body_is(&e, "{}"));
    /* A long member is bounded. */
    size_t big = 9000U;
    char *long_id = (char *)femu_arena_alloc(&e.arena, big + 1U);
    CHECK(long_id != NULL);
    memset(long_id, 'c', big);
    long_id[big] = '\0';
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.big",
                    sa5_fmt(&e, "{\"clientId\":\"%s\",\"issuer\":\"https://a.example\"}", long_id)) == 400U);

    /* The project's own: a code-flow configuration keeps its secret; the list pages in the order of the IDs. */
    CHECK(sa5_ok(&e, sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.zz",
                               "{\"clientId\":\"c1\",\"issuer\":\"https://a.example\",\"clientSecret\":\"s1\",\"responseType\":{\"code\":true}}")));
    CHECK(sac_body_is(&e, "{\"name\":\"projects/123456789012/oauthIdpConfigs/oidc.zz\",\"clientId\":\"c1\",\"issuer\":\"https://a.example\","
                          "\"responseType\":{\"code\":true},\"clientSecret\":\"s1\"}"));
    CHECK(sa5_ok(&e, sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.aa", kSa5Oidc)));
    CHECK(sa5_ok(&e, sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.mm", kSa5Oidc)));
    CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.mm", kSa5Oidc), 409U,
                         "CONFIGURATION_EXISTS : The OAuthIdpConfig already exists with config_id: oidc.mm", "ALREADY_EXISTS"));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=2", "") == 200U);
    const char *page = sa2_cstr(&e.arena, e.c.body);
    CHECK(strstr(page, "oidc.aa") != NULL && strstr(page, "oidc.mm") != NULL && strstr(page, "oidc.zz") == NULL &&
          strstr(page, "oidc.aa") < strstr(page, "oidc.mm") && sac_has(&e, "\"nextPageToken\":\"oidc.mm\""));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=2&pageToken=oidc.mm", "") == 200U);
    CHECK(sac_has(&e, "oidc.zz") && !sac_has(&e, "oidc.aa") && !sac_has(&e, "nextPageToken"));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageToken=oidc.none", "") == 400U);
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=0", "") == 200U && sac_has(&e, "oidc.aa") &&
          !sac_has(&e, "oidc.zz") && sac_has(&e, "\"nextPageToken\":\"oidc.aa\""));
    /* An update by mask: a false `enabled` is left out; an unknown path, or a type a response cannot have, changes
       nothing. */
    CHECK(sa5_ok(&e, sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.aa"), "updateMask=displayName,enabled",
                               "{\"displayName\":\"renamed\",\"enabled\":false}")));
    CHECK(sac_has(&e, "\"displayName\":\"renamed\"") && !sac_has(&e, "\"enabled\""));
    CHECK(sat_v2_refusal(&e, sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageToken=bogus", ""), 400U,
                         "INVALID_PAGE_SELECTION", "INVALID_ARGUMENT"));
    CHECK(sat_v2_refusal(&e, sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.aa"), "", "{\"displayName\":\"lost\"}"), 400U,
                         "MISSING_ISSUER : Issuer in OAuthIdpConfig cannot be empty.", "INVALID_ARGUMENT"));
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.aa"), "updateMask=bogus", "{\"displayName\":\"ignored\"}") == 200U &&
          sac_has(&e, "\"displayName\":\"renamed\""));
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.mm"), "updateMask=display_name,client_id,client_secret,response_type",
                    "{\"displayName\":\"z\",\"clientId\":\"new\",\"clientSecret\":\"secret\",\"responseType\":{\"code\":true}}") == 200U &&
          sac_has(&e, "\"displayName\":\"z\"") && sac_has(&e, "\"clientId\":\"new\"") && sac_has(&e, "\"clientSecret\":\"secret\"") && sac_has(&e, "\"code\":true"));
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.mm"), "", "{\"issuer\":\"https://new.example\",\"clientId\":\"full\"}") == 200U &&
          sac_has(&e, "\"clientId\":\"full\"") && !sac_has(&e, "displayName") && !sac_has(&e, "clientSecret") && !sac_has(&e, "\"code\":true"));
    CHECK(sat_v2_refusal(&e, sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.aa"), "updateMask=responseType.code",
                                       "{\"responseType\":{\"code\":true}}"),
                         400U, "INVALID_ARGUMENT", "INVALID_ARGUMENT"));
    CHECK(sa5_ok(&e, sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.aa"), "updateMask=responseType.idToken,responseType.code,clientSecret",
                               "{\"responseType\":{\"idToken\":false,\"code\":true},\"clientSecret\":\"s2\"}")));
    CHECK(sac_has(&e, "\"responseType\":{\"code\":true}") && sac_has(&e, "\"clientSecret\":\"s2\""));
    CHECK(sa5_not_found(&e, sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.none"), "updateMask=displayName", "{\"displayName\":\"x\"}")));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "oidc.aa"), "", "") == 200U && sac_has(&e, "\"displayName\":\"renamed\"") &&
          sac_has(&e, "\"clientSecret\":\"s2\""));
    sac_close(&e);
  }
  sac_env_t e;
  sac_open(&e, SAC_EMULATOR);
  const char *path = sa5_idp_path(&e, NULL, NULL);
  CHECK(sac_owner(&e, "GET", path, "", "") == 200U && sac_body_is(&e, "{\"oauthIdpConfigs\":[]}"));
  CHECK(sac_owner(&e, "POST", path, "oauthIdpConfigId=oidc.atb-a", kSa5Oidc) == 200U);
  CHECK(sac_has(&e, "\"code\":false") && sac_has(&e, "\"token\":false"));
  CHECK(sac_owner(&e, "GET", path, "", "") == 200U && sac_has(&e, "projects/p1/oauthIdpConfigs/oidc.atb-a"));
  sac_close(&e);
}

/* --- Another project served by the daemon (a session of the control API) --- */

/* A registry with the session of `demo-other` and its key `other-key`. */
static femu_session_registry_t *sa5_other_session(void) {
  femu_session_registry_t *reg = femu_sessions_create("p1", false);
  CHECK(reg != NULL);
  static const femu_slice_t kKeys[1] = {{(const uint8_t *)"other-key", 9U}};
  static const bool kIsString[1] = {true};
  femu_session_request_t rq;
  memset(&rq, 0, sizeof(rq));
  rq.has_project = true;
  rq.project = femu_slice_from_cstr("demo-other");
  rq.api_keys = kKeys;
  rq.api_key_is_string = kIsString;
  rq.api_key_count = 1U;
  CHECK(femu_sessions_add(reg, &rq, NULL, 0U) == 200U);
  return reg;
}

/* An API key that no session declared keeps its own refusal, whatever tenant a download without a credential names. Only a
   tenant path with an empty ID gets that far, because the other project paths leave the key to the project they name. The
   strict profiles refuse a key in place of a credential before they look at it. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_batch_get_refused_key(void) {
  static const char kPath[] = "/identitytoolkit.googleapis.com/v1/projects/p1/tenants//accounts:batchGet";
  sac_env_t e;
  sat_open(&e, SAC_EMULATOR);
  const char *a = sat_create(&e, kSa4Tenant);
  femu_session_registry_t *reg = sa5_other_session();
  e.svc.profile.auth_sessions = reg;
  CHECK(sac_req(&e, "GET", kPath, "key=nobody-key", NULL, "") == 400U && sac_has(&e, "API_KEY_INVALID"));
  const char *refusal = sa2_cstr(&e.arena, e.c.body);
  const char *const queries[] = {sa5_fmt(&e, "key=nobody-key&tenantId=%s", a), "key=nobody-key&tenantId=ghost-12345"};
  for (size_t i = 0U; i < sizeof(queries) / sizeof(queries[0]); i++) {
    CHECK(sac_req(&e, "GET", kPath, queries[i], NULL, "") == 400U && sac_body_is(&e, refusal));
  }
  e.svc.profile.auth_sessions = NULL;
  femu_sessions_destroy(reg);
  sac_close(&e);
}

/* An API key a session declared selects that session's project, whose accounts are its own (identity_toolkit.rs
   `request_project` 3388-3411, `api_key_project` 3477-3501; R18 auth-fs-cross `foreignToken`): its sign-up is an
   account of that project with a token for it, which the daemon's project neither lists nor accepts, and the path
   of either project reaches only its own accounts. A key no session declared is refused where the configuration
   declares keys, and stays refused once its session is gone; it never writes to the daemon's project. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_session_project(void) {
  static const char kOtherLookup[] = "/identitytoolkit.googleapis.com/v1/projects/demo-other/accounts:lookup";
  static const char kOtherDelete[] = "/identitytoolkit.googleapis.com/v1/projects/demo-other/accounts:delete";
  static const femu_slice_t kDeclared[1] = {{(const uint8_t *)"fake-api-key", 12U}};
  for (int profile = 0; profile < 3; profile++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)profile);
    e.svc.profile.auth_api_keys = kDeclared;
    e.svc.profile.auth_api_key_count = 1U;
    femu_session_registry_t *reg = sa5_other_session();
    /* Before the server hands the registry over, the session's key is unknown. */
    const char *sign_up = "{\"email\":\"far@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}";
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=other-key", NULL, sign_up) == 400U &&
          sac_has(&e, "API_KEY_INVALID"));
    e.svc.profile.auth_sessions = reg;
    CHECK(sa5_ok(&e, sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=other-key", NULL, sign_up)));
    const char *tok = sa2_member(&e, "idToken");
    const char *uid = sa2_member(&e, "localId");
    const char *claims = sa2_jwt(&e.arena, tok).claims;
    CHECK(strstr(claims, "\"aud\":\"demo-other\"") != NULL && strstr(claims, "securetoken.google.com/demo-other\"") != NULL);
    /* The session's own: its key and its path find the account; the daemon's project does not. */
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "key=other-key", NULL, sat_token_body(&e, tok, NULL)) == 200U &&
          sac_has(&e, uid));
    CHECK(sac_owner_post(&e, kOtherLookup, "{\"email\":[\"far@example.com\"]}") == 200U && sac_has(&e, uid));
    CHECK(sac_owner_post(&e, kSa5Lookup, "{\"email\":[\"far@example.com\"]}") == 200U && !sac_has(&e, uid));
    CHECK(sac_client(&e, "lookup", sat_token_body(&e, tok, NULL)) == 400U && !sac_has(&e, uid));
    CHECK(sac_client(&e, "signInWithPassword", sat_password_body(&e, "far@example.com", NULL)) == 400U);
    /* The daemon's accounts are not the session's either. */
    const char *home = sa5_account(&e, "home1", "home1@example.com");
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "key=other-key", NULL, sat_token_body(&e, home, NULL)) == 400U &&
          !sac_has(&e, "home1"));
    CHECK(sac_owner_post(&e, kOtherLookup, "{\"localId\":[\"home1\"]}") == 200U && !sac_has(&e, "home1"));
    CHECK(sac_owner_post(&e, kOtherDelete, "{\"localId\":\"home1\"}") != 200U || !sac_has(&e, "home1"));
    CHECK(sa5_lookup_has(&e, "home1", "home1@example.com"));
    /* A key nobody declared writes nowhere. */
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=nobody-key", NULL,
                  "{\"email\":\"stray@example.com\",\"password\":\"password123\"}") == 400U && sac_has(&e, "API_KEY_INVALID"));
    CHECK(sac_owner_post(&e, kSa5Lookup, "{\"email\":[\"stray@example.com\"]}") == 200U && !sac_has(&e, "stray"));
    CHECK(sac_owner_post(&e, kOtherLookup, "{\"email\":[\"stray@example.com\"]}") == 200U && !sac_has(&e, "stray"));
    /* The session's account is deleted on its own path, and reads back as gone. */
    CHECK(sa5_ok(&e, sac_owner_post(&e, kOtherDelete, sa5_fmt(&e, "{\"localId\":\"%s\"}", uid))));
    CHECK(sac_owner_post(&e, kOtherLookup, sa5_fmt(&e, "{\"localId\":[\"%s\"]}", uid)) == 200U && !sac_has(&e, uid));
    CHECK(sa5_lookup_has(&e, "home1", "home1@example.com"));
    /* Its session gone, the key is refused again. */
    CHECK(femu_sessions_remove(reg, femu_slice_from_cstr("demo-other")) == 200U);
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=other-key", NULL, sign_up) == 400U &&
          sac_has(&e, "API_KEY_INVALID"));
    e.svc.profile.auth_sessions = NULL;
    femu_sessions_destroy(reg);
    sac_close(&e);
  }
}

/* --- The import-hash table of the third unit (verification/pict/auth-import-hash.tsv) --- */

typedef enum { IA_none, IA_MD5, IA_SHA256, IA_HMAC_SHA256, IA_PBKDF2_SHA256, IA_SCRYPT, IA_STANDARD_SCRYPT, IA_BCRYPT, IA_ARGON2, IA_unknown } sa5_ih_alg_t;
typedef enum { IP_VALID, IP_MISSING, IP_OVER_BOUND, IP_WRONG_TYPE } sa5_ih_params_t;
typedef enum { IH_BASE64, IH_BASE64URL, IH_NOT_BASE64, IH_EMPTY, IH_FAKE_HASH } sa5_ih_hash_t;
typedef enum { IS_NONE, IS_BASE64, IS_NOT_BASE64 } sa5_ih_salt_t;
typedef enum { IR_HASH_ONLY, IR_RAW_PASSWORD, IR_NONE } sa5_ih_row_t;

typedef struct {
  sac_profile_t profile;
  sa5_ih_alg_t alg;
  sa5_ih_params_t params;
  sa5_ih_hash_t hash;
  sa5_ih_salt_t salt;
  sa5_ih_row_t row;
  bool right;
} sa5_ih_case_t;

/* Per algorithm: the vector of `kSa3Vectors` (a hash of `password123`), and how each kind of bad parameter is
   written (`options` with the member replaced) with the refusal production gives it (test_strict_auth_3
   `import_hash_options`, identity_toolkit.rs `spec_from_options`). `missing_ok`: without the parameter the request
   is still accepted (MD5 and SHA rounds default to 0). */
static const struct {
  const char *vector;
  const char *missing, *over_bound, *wrong_type; /* the options for each bad parameter */
  const char *refusal;
  bool missing_ok;
} kSa5Ih[] = {
    [IA_none] = {NULL, NULL, NULL, NULL, NULL, false},
    [IA_MD5] = {"MD5-r1", "\"hashAlgorithm\":\"MD5\"", "\"hashAlgorithm\":\"MD5\",\"rounds\":8193", "\"hashAlgorithm\":\"MD5\",\"rounds\":\"1\"",
                "INVALID_HASH_ROUNDS", true},
    [IA_SHA256] = {"SHA256-r1", "\"hashAlgorithm\":\"SHA256\"", "\"hashAlgorithm\":\"SHA256\",\"rounds\":8193",
                   "\"hashAlgorithm\":\"SHA256\",\"rounds\":\"1\"", "INVALID_HASH_ROUNDS", true},
    [IA_HMAC_SHA256] = {"HMAC_SHA256-default", "\"hashAlgorithm\":\"HMAC_SHA256\"", "\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":\"!!\"",
                        "\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":7", "EMPTY_HASH_KEY", false},
    [IA_PBKDF2_SHA256] = {"PBKDF2_SHA256", "\"hashAlgorithm\":\"PBKDF2_SHA256\"", "\"hashAlgorithm\":\"PBKDF2_SHA256\",\"rounds\":120001",
                          "\"hashAlgorithm\":\"PBKDF2_SHA256\",\"rounds\":\"1000\"", "INVALID_HASH_ROUNDS", false},
    [IA_SCRYPT] = {"SCRYPT", "\"hashAlgorithm\":\"SCRYPT\",\"memoryCost\":14", "\"hashAlgorithm\":\"SCRYPT\",\"rounds\":9,\"memoryCost\":14",
                   "\"hashAlgorithm\":\"SCRYPT\",\"rounds\":\"8\",\"memoryCost\":14", "INVALID_HASH_ROUNDS", false},
    [IA_STANDARD_SCRYPT] = {"STANDARD_SCRYPT", "\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":8,\"parallelization\":1",
                            "\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":65536,\"blockSize\":8,\"parallelization\":1,\"dkLen\":64",
                            "\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":8,\"parallelization\":1,\"dkLen\":\"64\"",
                            "INVALID_HASH_PARAMETER", false},
    [IA_BCRYPT] = {"BCRYPT", NULL, NULL, NULL, NULL, false},
    [IA_ARGON2] = {"ARGON2-ARGON2_ID", "\"hashAlgorithm\":\"ARGON2\"",
                   "\"hashAlgorithm\":\"ARGON2\",\"argon2Parameters\":{\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\",\"iterations\":2,"
                   "\"memoryCostKib\":32769,\"parallelism\":1}",
                   "\"hashAlgorithm\":\"ARGON2\",\"argon2Parameters\":{\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\",\"iterations\":2,"
                   "\"memoryCostKib\":\"1024\",\"parallelism\":1}",
                   "INVALID_ARGON2_MEMORY_COST", false},
    [IA_unknown] = {NULL, NULL, NULL, NULL, NULL, false},
};

/* The member `name` ("passwordHash", "salt") of a vector's user members, or NULL. */
static const char *sa5_ih_member(sac_env_t *e, const char *user, const char *name) {
  const char *at = strstr(user, sa5_fmt(e, "\"%s\":\"", name));
  if (at == NULL) return NULL;
  at += strlen(name) + 4U;
  return sa5_fmt(e, "%.*s", (int)strcspn(at, "\""), at);
}

/* One row: the import is judged as production judges its options, an account imported from a bad row never signs
   in with a wrong password, a genuine vector signs in with the right one, nothing answers 5xx but production's
   backend error, and a refused request leaves no account. Under the emulator profile only the invariants hold. */
static bool sa5_ih_row(size_t index, const sa5_ih_case_t *c) {
  sac_env_t e;
  sat_open(&e, c->profile);
  bool strict = c->profile != SAC_EMULATOR;
  size_t vector = SIZE_MAX;
  for (size_t i = 0U; kSa5Ih[c->alg].vector != NULL && i < sizeof(kSa3Vectors) / sizeof(kSa3Vectors[0]); i++) {
    if (strcmp(kSa3Vectors[i].name, kSa5Ih[c->alg].vector) == 0) vector = i;
  }
  CHECK(kSa5Ih[c->alg].vector == NULL || vector != SIZE_MAX);
  /* A known algorithm without its own vector borrows MD5's bytes. */
  const char *user = kSa3Vectors[vector != SIZE_MAX ? vector : 0U].user;
  const char *options = "";
  if (c->alg == IA_unknown) options = "\"hashAlgorithm\":\"NOT_A_HASH\"";
  if (vector != SIZE_MAX) {
    options = kSa3Vectors[vector].options;
    if (c->params == IP_MISSING) options = kSa5Ih[c->alg].missing;
    if (c->params == IP_OVER_BOUND) options = kSa5Ih[c->alg].over_bound;
    if (c->params == IP_WRONG_TYPE) options = kSa5Ih[c->alg].wrong_type;
  }
  const char *hash = sa5_ih_member(&e, user, "passwordHash");
  const char *salt = sa5_ih_member(&e, user, "salt");
  if (c->alg == IA_none || c->alg == IA_unknown) hash = "aGFzaA==";
  char *h = (char *)sa5_fmt(&e, "%s", hash);
  if (c->hash == IH_BASE64URL) {
    for (char *p = h; *p != '\0'; p++) *p = *p == '+' ? '-' : *p == '/' ? '_' : *p;
  }
  if (c->hash == IH_NOT_BASE64) h = (char *)"!!not-base64!!";
  if (c->hash == IH_EMPTY) h = (char *)"";
  if (c->hash == IH_FAKE_HASH) h = (char *)"fakeHash:salt=c2FsdA==:password=password123";
  const char *members = "";
  if (c->row != IR_NONE) members = sa5_fmt(&e, "\"passwordHash\":\"%s\"", h);
  if (c->row == IR_RAW_PASSWORD) members = sa5_fmt(&e, "%s%s\"rawPassword\":\"password123\"", members, members[0] != '\0' ? "," : "");
  if (c->salt == IS_BASE64) {
    members = sa5_fmt(&e, "%s%s\"salt\":\"%s\"", members, members[0] != '\0' ? "," : "", salt != NULL ? salt : "c2FsdA==");
  } else if (c->salt == IS_NOT_BASE64) {
    members = sa5_fmt(&e, "%s%s\"salt\":\"!!\"", members, members[0] != '\0' ? "," : "");
  }
  char uid[32];
  snprintf(uid, sizeof(uid), "ih-%zu", index);
  uint16_t st = sa3_import(&e, kSa3BatchCreate, options, uid, members);
  bool ok = st == 200U || st == 400U || sa3_backend_error(&e, st);
  bool imported = st == 200U && sac_body_is(&e, kSa3Imported);
  bool bad_params = c->params != IP_VALID && kSa5Ih[c->alg].refusal != NULL && !(c->params == IP_MISSING && kSa5Ih[c->alg].missing_ok);
  /* Bytes that are not base64 fail the request's decoding before its options are read (production's proto
     decoding: `Base64 decoding failed`). */
  bool undecodable = (c->row != IR_NONE && c->hash == IH_NOT_BASE64) || c->salt == IS_NOT_BASE64;
  if (strict && undecodable) ok = ok && st == 400U && sac_has(&e, "Base64 decoding failed");
  if (strict && !undecodable && c->hash != IH_BASE64URL && bad_params) ok = ok && sa2_refused_with(&e, st, kSa5Ih[c->alg].refusal);
  if (strict && !undecodable && c->hash != IH_BASE64URL && c->alg == IA_unknown) ok = ok && sa2_refused_with(&e, st, "INVALID_HASH_ALGORITHM");
  char body[96];
  snprintf(body, sizeof(body), "{\"localId\":[\"%s\"]}", uid);
  bool exists = sac_owner_post(&e, kSa3Lookup, body) == 200U && sac_has(&e, uid);
  if (!imported && st != 200U) ok = ok && !exists;
  /* A wrong password never signs in. */
  if (exists) ok = ok && sa3_sign_in(&e, uid, "password124", NULL) != 200U;
  /* A genuine vector signs in with the right password. */
  bool genuine = vector != SIZE_MAX && c->params == IP_VALID && c->hash == IH_BASE64 && c->row == IR_HASH_ONLY &&
                 (c->alg == IA_BCRYPT ? c->salt == IS_NONE : c->salt == IS_BASE64);
  if (strict && genuine) ok = ok && imported && sa3_sign_in(&e, uid, "password123", NULL) == 200U;
  if (exists && c->right && !genuine) (void)sa3_sign_in(&e, uid, "password123", NULL);
  if (!ok) {
    fprintf(stderr, "import-hash row %zu (alg %d params %d hash %d salt %d row %d): %u %.*s\n", index, (int)c->alg, (int)c->params,
            (int)c->hash, (int)c->salt, (int)c->row, (unsigned)st, (int)e.c.body.len, (const char *)e.c.body.ptr);
  }
  sac_close(&e);
  return ok;
}

/* Every row of verification/pict/auth-import-hash.tsv (the third unit's model; `sh scripts/verify-pict.sh` keeps the
   file, pict-check: 53 rows, 324 pairs, the 10 required cases), run as written. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_import_hash_pict(void) {
  static const sa5_ih_case_t kRows[] = {
    {SAC_STRICT, IA_SCRYPT, IP_VALID, IH_BASE64, IS_BASE64, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_BCRYPT, IP_VALID, IH_BASE64, IS_NONE, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_STANDARD_SCRYPT, IP_OVER_BOUND, IH_BASE64, IS_BASE64, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_none, IP_VALID, IH_BASE64, IS_NONE, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_SHA256, IP_VALID, IH_NOT_BASE64, IS_NONE, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_MD5, IP_VALID, IH_BASE64, IS_NOT_BASE64, IR_RAW_PASSWORD, true},
    {SAC_STRICT, IA_HMAC_SHA256, IP_MISSING, IH_BASE64, IS_BASE64, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_PBKDF2_SHA256, IP_VALID, IH_FAKE_HASH, IS_NONE, IR_HASH_ONLY, false},
    {SAC_EMULATOR, IA_SCRYPT, IP_VALID, IH_BASE64, IS_BASE64, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_ARGON2, IP_VALID, IH_BASE64URL, IS_BASE64, IR_HASH_ONLY, false},
    {SAC_EMULATOR, IA_SCRYPT, IP_WRONG_TYPE, IH_EMPTY, IS_NOT_BASE64, IR_NONE, false},
    {SAC_EMULATOR, IA_PBKDF2_SHA256, IP_WRONG_TYPE, IH_BASE64, IS_BASE64, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_SHA256, IP_OVER_BOUND, IH_BASE64URL, IS_NONE, IR_RAW_PASSWORD, true},
    {SAC_EMULATOR, IA_STANDARD_SCRYPT, IP_MISSING, IH_BASE64URL, IS_NOT_BASE64, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_BCRYPT, IP_VALID, IH_NOT_BASE64, IS_NOT_BASE64, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_ARGON2, IP_WRONG_TYPE, IH_BASE64, IS_NONE, IR_RAW_PASSWORD, true},
    {SAC_EMULATOR, IA_MD5, IP_WRONG_TYPE, IH_FAKE_HASH, IS_NOT_BASE64, IR_HASH_ONLY, true},
    {SAC_EMULATOR, IA_HMAC_SHA256, IP_OVER_BOUND, IH_NOT_BASE64, IS_NONE, IR_RAW_PASSWORD, false},
    {SAC_STRICT, IA_none, IP_VALID, IH_EMPTY, IS_BASE64, IR_NONE, true},
    {SAC_EMULATOR, IA_PBKDF2_SHA256, IP_MISSING, IH_EMPTY, IS_NONE, IR_NONE, true},
    {SAC_EMULATOR, IA_none, IP_VALID, IH_FAKE_HASH, IS_NOT_BASE64, IR_RAW_PASSWORD, false},
    {SAC_STRICT, IA_SCRYPT, IP_WRONG_TYPE, IH_BASE64URL, IS_NONE, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_none, IP_VALID, IH_NOT_BASE64, IS_BASE64, IR_RAW_PASSWORD, true},
    {SAC_EMULATOR, IA_SHA256, IP_OVER_BOUND, IH_EMPTY, IS_NOT_BASE64, IR_NONE, false},
    {SAC_EMULATOR, IA_ARGON2, IP_MISSING, IH_NOT_BASE64, IS_NOT_BASE64, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_STANDARD_SCRYPT, IP_VALID, IH_FAKE_HASH, IS_BASE64, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_PBKDF2_SHA256, IP_OVER_BOUND, IH_NOT_BASE64, IS_NOT_BASE64, IR_RAW_PASSWORD, true},
    {SAC_STRICT, IA_MD5, IP_OVER_BOUND, IH_EMPTY, IS_BASE64, IR_HASH_ONLY, false},
    {SAC_STRICT, IA_BCRYPT, IP_VALID, IH_BASE64URL, IS_BASE64, IR_RAW_PASSWORD, false},
    {SAC_STRICT, IA_HMAC_SHA256, IP_VALID, IH_BASE64URL, IS_NOT_BASE64, IR_RAW_PASSWORD, true},
    {SAC_EMULATOR, IA_STANDARD_SCRYPT, IP_WRONG_TYPE, IH_NOT_BASE64, IS_NONE, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_BCRYPT, IP_VALID, IH_EMPTY, IS_NOT_BASE64, IR_NONE, false},
    {SAC_EMULATOR, IA_MD5, IP_MISSING, IH_BASE64URL, IS_NONE, IR_RAW_PASSWORD, true},
    {SAC_STRICT, IA_HMAC_SHA256, IP_WRONG_TYPE, IH_EMPTY, IS_NONE, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_BCRYPT, IP_VALID, IH_FAKE_HASH, IS_BASE64, IR_RAW_PASSWORD, false},
    {SAC_STRICT, IA_unknown, IP_VALID, IH_EMPTY, IS_NOT_BASE64, IR_NONE, true},
    {SAC_STRICT, IA_HMAC_SHA256, IP_OVER_BOUND, IH_FAKE_HASH, IS_NONE, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_ARGON2, IP_OVER_BOUND, IH_EMPTY, IS_NONE, IR_NONE, true},
    {SAC_EMULATOR, IA_PBKDF2_SHA256, IP_WRONG_TYPE, IH_BASE64URL, IS_NONE, IR_RAW_PASSWORD, true},
    {SAC_EMULATOR, IA_unknown, IP_VALID, IH_FAKE_HASH, IS_BASE64, IR_HASH_ONLY, false},
    {SAC_EMULATOR, IA_STANDARD_SCRYPT, IP_OVER_BOUND, IH_EMPTY, IS_NONE, IR_NONE, false},
    {SAC_STRICT, IA_SCRYPT, IP_OVER_BOUND, IH_NOT_BASE64, IS_NOT_BASE64, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_MD5, IP_MISSING, IH_NOT_BASE64, IS_NOT_BASE64, IR_HASH_ONLY, true},
    {SAC_STRICT, IA_SCRYPT, IP_MISSING, IH_FAKE_HASH, IS_NOT_BASE64, IR_HASH_ONLY, false},
    {SAC_EMULATOR, IA_unknown, IP_VALID, IH_BASE64, IS_NONE, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_unknown, IP_VALID, IH_NOT_BASE64, IS_NOT_BASE64, IR_RAW_PASSWORD, false},
    {SAC_EMULATOR, IA_SHA256, IP_WRONG_TYPE, IH_FAKE_HASH, IS_BASE64, IR_RAW_PASSWORD, true},
    {SAC_EMULATOR, IA_SHA256, IP_MISSING, IH_BASE64, IS_BASE64, IR_RAW_PASSWORD, true},
    {SAC_EMULATOR, IA_ARGON2, IP_VALID, IH_FAKE_HASH, IS_NOT_BASE64, IR_RAW_PASSWORD, true},
    {SAC_STRICT, IA_unknown, IP_VALID, IH_BASE64URL, IS_NONE, IR_RAW_PASSWORD, true},
    {SAC_STRICT, IA_HMAC_SHA256, IP_MISSING, IH_EMPTY, IS_BASE64, IR_NONE, true},
    {SAC_EMULATOR, IA_MD5, IP_VALID, IH_EMPTY, IS_NOT_BASE64, IR_NONE, true},
    {SAC_STRICT, IA_none, IP_VALID, IH_BASE64URL, IS_BASE64, IR_RAW_PASSWORD, false},
  };
  CHECK(sizeof(kRows) / sizeof(kRows[0]) == 53U);
  for (size_t i = 0U; i < sizeof(kRows) / sizeof(kRows[0]); i++) CHECK(sa5_ih_row(i, &kRows[i]));
}

/* `{"expression":[<count> times {}]}`. */
static const char *sa5_query_expressions(sac_env_t *e, size_t count) {
  size_t cap = 32U + count * 3U;
  char *body = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(body != NULL);
  size_t n = (size_t)snprintf(body, cap, "{\"expression\":[");
  for (size_t i = 0U; i < count; i++) n += (size_t)snprintf(body + n, cap - n, "%s{}", i > 0U ? "," : "");
  snprintf(body + n, cap - n, "]}");
  return body;
}

/* The edges of the strict query (`parse_admin_query_expressions`, `production_admin_query_page`): 128 expressions
   and a 4096-byte selector are the most taken; every member of an item is judged, the last one too; a one-character
   selector selects; the offset is an integer up to INT64_MAX, signed, of digits only; a page that ends exactly at the
   last account, one that starts at it and one past it; two accounts are sorted; accounts created in the same
   millisecond tie (ID order both ways) and a millisecond apart do not; an account with a one-character name is after
   one without a name. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_query_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  sa2_at(&e, 1700004000LL, 5000000U);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"q2\",\"email\":\"q-two@example.com\",\"displayName\":\"A\"}")));
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"q1\",\"email\":\"q-one@example.com\"}")));
  /* Two accounts. */
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"USER_ID\",\"order\":\"DESC\"}"), "q2,q1"));
  CHECK(sac_has(&e, "\"userInfo\":[{") && sac_has(&e, "},{\"localId\":\"q1\""));
  /* A one-character name is a name, after none. */
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"NAME\",\"order\":\"ASC\"}"), "q1,q2"));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"NAME\",\"order\":\"DESC\"}"), "q2,q1"));
  /* The same millisecond: a tie, in ID order both ways. */
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"CREATED_AT\",\"order\":\"ASC\"}"), "q1,q2"));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"CREATED_AT\",\"order\":\"DESC\"}"), "q1,q2"));
  /* One millisecond later. */
  sa2_at(&e, 1700004000LL, 6000000U);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"q0\",\"email\":\"q-zero@example.com\",\"displayName\":\"Z\"}")));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"CREATED_AT\",\"order\":\"ASC\"}"), "q1,q2,q0"));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"CREATED_AT\",\"order\":\"DESC\"}"), "q0,q1,q2"));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"sortBy\":\"NAME\",\"order\":\"ASC\"}"), "q1,q2,q0"));
  /* The page's edges over three accounts. */
  CHECK(sa5_order(&e, sa5_query(&e, "{\"limit\":\"2\",\"offset\":\"1\"}"), "q1,q2"));
  CHECK(sac_has(&e, "{\"recordsCount\":\"2\","));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"limit\":\"3\"}"), "q0,q1,q2"));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"offset\":\"2\"}"), "q2"));
  CHECK(sa5_query(&e, "{\"offset\":\"3\"}") == 200U && sac_body_is(&e, "{\"recordsCount\":\"0\"}"));
  CHECK(sa5_query(&e, "{\"offset\":\"9223372036854775807\"}") == 200U && sac_body_is(&e, "{\"recordsCount\":\"0\"}"));
  CHECK(sa5_query(&e, "{\"offset\":\"922337203685477580\"}") == 200U && sac_body_is(&e, "{\"recordsCount\":\"0\"}"));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"offset\":\"+1\"}"), "q1,q2"));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"offset\":\"-0\"}"), "q0,q1,q2"));
  static const char *const kBadOffsets[] = {"9223372036854775808", "1/", "1:", "/", ":", "", "-", "+", " 1", "1 "};
  for (size_t i = 0U; i < sizeof(kBadOffsets) / sizeof(kBadOffsets[0]); i++) {
    CHECK(sa2_refused_with(&e, sa5_query(&e, sa5_fmt(&e, "{\"offset\":\"%s\"}", kBadOffsets[i])), "INVALID_ARGUMENT : invalid offset"));
  }
  /* Expressions: 128 taken, 129 not. */
  CHECK(sa5_order(&e, sa5_query(&e, sa5_query_expressions(&e, 128U)), "q0,q1,q2"));
  CHECK(sa2_refused_with(&e, sa5_query(&e, sa5_query_expressions(&e, 129U)), "INVALID_ARGUMENT : invalid expression array"));
  /* A selector of 4096 bytes is judged (and matches nobody); 4097 is refused. */
  char *selector = (char *)femu_arena_alloc(&e.arena, 4098U);
  CHECK(selector != NULL);
  memset(selector, 'u', 4097U);
  selector[4097] = '\0';
  CHECK(sa2_refused_with(&e, sa5_query(&e, sa5_fmt(&e, "{\"expression\":[{\"userId\":\"%s\"}]}", selector)),
                         "INVALID_ARGUMENT : invalid expression selector"));
  selector[4096] = '\0';
  CHECK(sa5_query(&e, sa5_fmt(&e, "{\"expression\":[{\"userId\":\"%s\"}]}", selector)) == 200U && sac_body_is(&e, "{\"recordsCount\":\"0\"}"));
  /* The last member of an item is judged as the first. */
  CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"expression\":[{\"userId\":\"q1\",\"uid\":\"q2\"}]}"), "INVALID_ARGUMENT : unknown expression field"));
  CHECK(sa2_refused_with(&e, sa5_query(&e, "{\"expression\":[{\"userId\":\"q1\",\"email\":7}]}"), "INVALID_ARGUMENT : invalid expression selector"));
  /* A one-character selector selects. */
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"q\",\"email\":\"q@example.com\"}")));
  CHECK(sa5_order(&e, sa5_query(&e, "{\"expression\":[{\"userId\":\"q\"}]}"), "q"));
  CHECK(sac_has(&e, "{\"recordsCount\":\"1\","));
  sac_close(&e);
}

/* --- Default identity provider configurations (Identity Platform Admin v2) --- */

/* `.../admin/v2/projects/p1[/tenants/<t>]/defaultSupportedIdpConfigs[/<id>]`. */
static const char *sa5_didp_path(sac_env_t *e, const char *tenant, const char *id) {
  return sa5_fmt(e, "/identitytoolkit.googleapis.com/admin/v2/projects/p1%s%s/defaultSupportedIdpConfigs%s%s", tenant != NULL ? "/tenants/" : "",
                 tenant != NULL ? tenant : "", id != NULL ? "/" : "", id != NULL ? id : "");
}

/* `defaultSupportedIdpConfigs` of the project and of each tenant (`default_idp_config_management` 8107-8170,
   `patch_default_idp`, `default_idp_json`, `supported_idps` 4175) as production answered them (AUTH-FEDERATION
   record-oidc `provider-config/default-supported`): the list of the IdPs one may name; an empty list `{}`; the project
   by number; a false `enabled` left out; a deleted one CONFIGURATION_NOT_FOUND. The `admin/` prefix of the Admin
   SDK's paths reaches the OIDC collection too. A tenant's are its own; only the owner's credential reaches them; bad
   IDs, members of the wrong type, control characters and unknown mask paths are refused and write nothing. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_default_idp_configs(void) {
  static const char kWant[] = "{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/facebook.com\",\"clientId\":\"fireemu-client\","
                              "\"clientSecret\":\"fireemu-secret\"}";
  static const char kBody[] = "{\"enabled\":false,\"clientId\":\"fireemu-client\",\"clientSecret\":\"fireemu-secret\"}";
  for (int profile = SAC_STRICT; profile <= SAC_EXACT; profile++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)profile);
    CHECK(sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/admin/v2/defaultSupportedIdps", "", "") == 200U &&
          sac_body_is(&e, "{\"defaultSupportedIdps\":[{\"idpId\":\"apple.com\"},{\"idpId\":\"facebook.com\"},{\"idpId\":\"gc.apple.com\"},"
                          "{\"idpId\":\"github.com\"},{\"idpId\":\"google.com\"},{\"idpId\":\"linkedin.com\"},{\"idpId\":\"microsoft.com\"},"
                          "{\"idpId\":\"playgames.google.com\"},{\"idpId\":\"twitter.com\"},{\"idpId\":\"yahoo.com\"}]}"));
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "", "") == 200U && sac_body_is(&e, "{}"));
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=facebook.com", kBody) == 200U && sac_body_is(&e, kWant));
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "facebook.com"), "", "") == 200U && sac_body_is(&e, kWant));
    CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=facebook.com", kBody), 409U, "CONFIGURATION_EXISTS", "ALREADY_EXISTS"));
    CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "facebook.com"), "updateMask=enabled", "{\"enabled\":true}") == 200U &&
          sac_body_is(&e, "{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/facebook.com\",\"enabled\":true,\"clientId\":\"fireemu-client\","
                          "\"clientSecret\":\"fireemu-secret\"}"));
    /* Members the mask does not name stay; a named one absent from the body is cleared. */
    CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "facebook.com"), "updateMask=clientSecret,appleSignInConfig.codeFlowConfig",
                    "{\"clientId\":\"ignored\",\"appleSignInConfig\":{\"bundleIds\":[\"com.example\"]}}") == 200U &&
          sac_body_is(&e, "{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/facebook.com\",\"enabled\":true,\"clientId\":\"fireemu-client\","
                          "\"appleSignInConfig\":{\"bundleIds\":[\"com.example\"]}}"));
    static const char *const invalid_ids[] = {"idpId=x.com", "idpId=gamecenter.apple.com", "idpId=a%2Fb"};
    for (size_t i = 0; i < sizeof(invalid_ids) / sizeof(invalid_ids[0]); i++) {
      CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), invalid_ids[i], kBody), 400U,
                           "INVALID_PROVIDER_ID : Invalid Idp name", "INVALID_ARGUMENT"));
    }
    CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=google.com", "{}"), 400U,
                         "MISSING_CONFIG : DefaultSupportedIdpConfig should be set in the request.", "INVALID_ARGUMENT"));
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=google.com", "{\"enabled\":false}") == 200U &&
          sac_body_is(&e, "{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/google.com\"}"));
    /* The list in creation order, and its pages. */
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageSize=1", "") == 200U &&
          sac_has(&e, "facebook.com\"") && !sac_has(&e, "google.com\"") && sac_has(&e, "\"nextPageToken\":\"facebook.com\""));
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageToken=facebook.com", "") == 200U &&
          sac_body_is(&e, "{\"defaultSupportedIdpConfigs\":[{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/google.com\"}]}"));
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageToken=nope.com", "") == 400U);
    /* Refusals write nothing. */
    static const struct {
      const char *method, *id, *query, *body;
    } kRefused[] = {
        {"POST", NULL, "", "{}"},
        {"POST", NULL, "idpId=", "{}"},
        {"POST", NULL, "idpId=github.com", "[]"},
        {"POST", NULL, "idpId=github.com", "{\"enabled\":\"yes\"}"},
        {"POST", NULL, "idpId=github.com", "{\"clientId\":7}"},
        {"POST", NULL, "idpId=github.com", "{\"clientId\":\"a\\u0000b\"}"},
        {"POST", NULL, "idpId=github.com", "{\"clientSecret\":\"a\\nb\"}"},
        {"POST", NULL, "idpId=github.com", "{\"appleSignInConfig\":\"x\"}"},
        {"PATCH", "facebook.com", "updateMask=issuer", "{\"issuer\":\"https://x\"}"},
        {"PATCH", "facebook.com", "updateMask=enabled", "{\"enabled\":1}"},
        {"PATCH", "facebook.com", "updateMask=clientId", "{\"clientId\":\"\\u0001\"}"},
        {"PATCH", "facebook.com", "updateMask=appleSignInConfigX", "{}"},
        {"PATCH", "facebook.com", "", "[]"},
        {"GET", "bad id", "", ""},
    };
    for (size_t i = 0U; i < sizeof(kRefused) / sizeof(kRefused[0]); i++) {
      uint16_t st = sac_owner(&e, kRefused[i].method, sa5_didp_path(&e, NULL, kRefused[i].id), kRefused[i].query, kRefused[i].body);
      if (!sat_v2_refusal(&e, st, 400U, "INVALID_ARGUMENT", "INVALID_ARGUMENT")) fprintf(stderr, "default IdP refusal %zu\n", i);
      CHECK(sat_v2_refusal(&e, st, 400U, "INVALID_ARGUMENT", "INVALID_ARGUMENT"));
    }
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "x.com"), "", "") == 404U);
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "facebook.com"), "", "") == 200U && sac_has(&e, "\"enabled\":true,\"clientId\":\"fireemu-client\""));
    /* A tenant's are its own. */
    const char *t = sat_create(&e, "{\"displayName\":\"didp-t\"}");
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, t, NULL), "", "") == 200U && sac_body_is(&e, "{}"));
    CHECK(sa5_not_found(&e, sac_owner(&e, "GET", sa5_didp_path(&e, t, "facebook.com"), "", "")));
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, t, NULL), "idpId=github.com", "{\"enabled\":true}") == 200U &&
          sac_body_is(&e, sa5_fmt(&e, "{\"name\":\"projects/123456789012/tenants/%s/defaultSupportedIdpConfigs/github.com\",\"enabled\":true}", t)));
    CHECK(sa5_not_found(&e, sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "github.com"), "", "")));
    CHECK(sa5_not_found(&e, sac_owner(&e, "DELETE", sa5_didp_path(&e, NULL, "github.com"), "", "")));
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, t, "github.com"), "", "") == 200U);
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, "nope-1", NULL), "idpId=github.com", "{}") != 200U);
    /* Without the owner's credential nothing is read, written or deleted. */
    CHECK(sac_req(&e, "GET", sa5_didp_path(&e, NULL, "facebook.com"), "key=fake-api-key", NULL, "") != 200U && !sac_has(&e, "fireemu-client"));
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/admin/v2/defaultSupportedIdps", "key=fake-api-key", NULL, "") != 200U);
    CHECK(sac_req(&e, "DELETE", sa5_didp_path(&e, NULL, "facebook.com"), "", "Bearer not-the-owner", "") != 200U);
    CHECK(sac_req(&e, "POST", sa5_didp_path(&e, NULL, NULL), "key=fake-api-key&idpId=apple.com", NULL, "{}") != 200U);
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "apple.com"), "", "") == 404U);
    /* Facebook and Google were created above. */
    static const char *const remaining[] = {"apple.com", "gc.apple.com", "github.com", "linkedin.com", "microsoft.com",
                                            "playgames.google.com", "twitter.com", "yahoo.com"};
    for (size_t i = 0; i < sizeof(remaining) / sizeof(remaining[0]); i++) {
      CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), sa5_fmt(&e, "idpId=%s", remaining[i]), kBody) == 200U);
      CHECK(sac_owner(&e, "DELETE", sa5_didp_path(&e, NULL, remaining[i]), "", "") == 200U);
    }
    /* Deleted. */
    CHECK(sac_owner(&e, "DELETE", sa5_didp_path(&e, NULL, "facebook.com"), "", "") == 200U && sac_body_is(&e, "{}"));
    CHECK(sa5_not_found(&e, sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "facebook.com"), "", "")));
    if (profile == SAC_STRICT) {
      const char *login = "{\"requestUri\":\"http://localhost\",\"postBody\":\"providerId=facebook.com&id_token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJpZHAxIn0.\"}";
      const char *tenant_login = sa5_fmt(&e, "{\"tenantId\":\"%s\",%s", t, login + 1);
      const char *facebook = sa5_didp_path(&e, NULL, "facebook.com");
      CHECK(sac_client(&e, "signInWithIdp", login) == 200U);
      CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=facebook.com", "{\"clientId\":\"c\",\"clientSecret\":\"s\"}") == 200U);
      CHECK(sac_client(&e, "signInWithIdp", login) == 200U);
      CHECK(sac_owner(&e, "PATCH", facebook, "updateMask=enabled", "{\"enabled\":false}") == 200U);
      CHECK(sac_client(&e, "signInWithIdp", login) == 400U && sac_has(&e, "OPERATION_NOT_ALLOWED"));
      CHECK(sac_client(&e, "createAuthUri", "{\"providerId\":\"facebook.com\"}") == 400U && sac_has(&e, "\"message\":\"OPERATION_NOT_ALLOWED\""));
      CHECK(sac_client(&e, "signInWithIdp", tenant_login) == 200U);
      CHECK(sac_owner(&e, "PATCH", facebook, "updateMask=enabled", "{\"enabled\":true}") == 200U);
      CHECK(sac_client(&e, "signInWithIdp", login) == 200U);
      CHECK(sac_client(&e, "createAuthUri", "{\"providerId\":\"facebook.com\"}") == 400U && sac_has(&e, "identity provider configuration is not found"));
      CHECK(sac_owner(&e, "PATCH", facebook, "updateMask=enabled", "{\"enabled\":false}") == 200U);
      CHECK(sac_client(&e, "signInWithIdp", login) == 400U && sac_has(&e, "OPERATION_NOT_ALLOWED"));
      CHECK(sac_owner(&e, "PATCH", facebook, "updateMask=enabled", "{}") == 200U);
      CHECK(sac_client(&e, "signInWithIdp", login) == 200U);
      CHECK(sac_owner(&e, "PATCH", facebook, "updateMask=enabled", "{\"enabled\":false}") == 200U);
      CHECK(sac_owner(&e, "DELETE", facebook, "", "") == 200U);
      CHECK(sac_client(&e, "signInWithIdp", login) == 200U);
      CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, t, NULL), "idpId=facebook.com", kBody) == 200U);
      CHECK(sac_client(&e, "signInWithIdp", tenant_login) == 400U && sac_has(&e, "OPERATION_NOT_ALLOWED"));
      CHECK(sac_client(&e, "signInWithIdp", login) == 200U);
    }
    /* The OIDC collection under the `admin/` prefix. */
    CHECK(sa5_ok(&e, sac_owner(&e, "POST", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/oauthIdpConfigs", "oauthIdpConfigId=oidc.adm-a", kSa5Oidc)));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "oidc.adm-a"), "", "") == 200U && sac_has(&e, "oauthIdpConfigs/oidc.adm-a\""));
    CHECK(sa5_ok(&e, sac_owner(&e, "GET", sa5_fmt(&e, "/identitytoolkit.googleapis.com/admin/v2/projects/p1/tenants/%s/oauthIdpConfigs", t), "", "")) &&
          sac_body_is(&e, "{}"));
    sac_close(&e);
  }
  sac_env_t e;
  sat_open(&e, SAC_EMULATOR);
  CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=facebook.com", kBody) == 200U);
  CHECK(sac_has(&e, "projects/p1/defaultSupportedIdpConfigs/facebook.com") && sac_has(&e, "\"enabled\":false"));
  sac_close(&e);
}

/* The edges the mutation of the predecessor's update and lookup lines left open (`update` 11896-11945,
   `federated_identifiers` 11014, `sign_in_with_phone_number` 15017): an account holds 16 identities and a 17th is
   refused without a write; an identity linked to an account that has no other one is found by `federatedUserId`;
   two `federatedUserId` items of two accounts list both; an empty `idToken` on a phone sign-in is no token. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_link_edges(void) {
  static const char kNumbers[] = "{\"signIn\":{\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550111\":\"123456\"}}}}";
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"bare\"}")));
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "bare", "{\"providerId\":\"github.com\",\"rawId\":\"gh-bare\"}"))));
  CHECK(sa5_federated_lookup_finds(&e, "github.com", "gh-bare", "bare"));
  /* Sixteen identities, then a refusal that writes nothing. */
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"many\"}")));
  for (int i = 0; i < 16; i++) {
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "many", sa5_fmt(&e, "{\"providerId\":\"oidc.p%02d\",\"rawId\":\"r%02d\"}", i, i)))));
  }
  CHECK(sa5_federated_lookup_finds(&e, "oidc.p15", "r15", "many"));
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "many", "{\"providerId\":\"oidc.p16\",\"rawId\":\"r16\"}")),
                         "INVALID_ARGUMENT : too many linked identities"));
  CHECK(sa5_federated_lookup_finds(&e, "oidc.p16", "r16", NULL));
  /* Restating one of the sixteen is a replacement, not a seventeenth. */
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_link(&e, "many", "{\"providerId\":\"oidc.p03\",\"rawId\":\"r03b\"}"))));
  CHECK(sa5_federated_lookup_finds(&e, "oidc.p03", "r03b", "many") && sa5_federated_lookup_finds(&e, "oidc.p03", "r03", NULL));
  /* Two items naming two accounts. */
  uint16_t st = sac_owner_post(&e, kSa5Lookup, "{\"federatedUserId\":[{\"providerId\":\"github.com\",\"rawId\":\"gh-bare\"},"
                                                "{\"providerId\":\"oidc.p00\",\"rawId\":\"r00\"}]}");
  CHECK(sac_is(&e, st, 200U, "\"localId\":\"bare\"") && sac_has(&e, "},{\"localId\":\"many\""));
  /* An empty `idToken` is no token: the code signs in. */
  CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber", kNumbers) == 200U);
  const char *session = sa5_phone_session(&e, "+16505550111");
  CHECK(sa5_ok(&e, sac_client(&e, "signInWithPhoneNumber", sa5_fmt(&e, "{\"sessionInfo\":\"%s\",\"code\":\"123456\",\"idToken\":\"\"}", session))));
  CHECK(sac_has(&e, "\"phoneNumber\":\"+16505550111\"") && sac_has(&e, "\"idToken\":\"ey"));
  sac_close(&e);
}

/* Edges this writer's mutation left open: an imported second factor keeps the ID the row gives and gets a UUID only
   without one (`batch_create` `mfaInfo`); the refusal of SMS second factors that are off is a tenant's, so the
   project's sign-in finalize goes on to judge its pending credential (13666-13672). */
static FEMU_TEST_NOINLINE void test_strict_auth_5_second_factor_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate",
                                  "{\"users\":[{\"localId\":\"mi1\",\"email\":\"mi1@example.com\",\"emailVerified\":true,\"mfaInfo\":["
                                  "{\"phoneInfo\":\"+16505550121\",\"mfaEnrollmentId\":\"given-1\"},{\"phoneInfo\":\"+16505550122\"}]}]}")));
  CHECK(sac_body_is(&e, "{\"kind\":\"identitytoolkit#UploadAccountResponse\"}"));
  CHECK(sac_owner_post(&e, kSa5Lookup, "{\"localId\":[\"mi1\"]}") == 200U);
  CHECK(sac_has(&e, "\"mfaEnrollmentId\":\"given-1\""));
  const char *second = strstr((const char *)e.c.body.ptr, "+16505550122");
  CHECK(second != NULL);
  const char *id_at = strstr(second, "\"mfaEnrollmentId\":\"");
  if (id_at == NULL) {
    /* The member may precede the phone number. */
    const char *last = NULL;
    for (const char *p = (const char *)e.c.body.ptr; (p = strstr(p, "\"mfaEnrollmentId\":\"")) != NULL; p++) last = p;
    id_at = last;
  }
  CHECK(id_at != NULL && sa5_is_uuid4(sa5_fmt(&e, "%.36s", id_at + strlen("\"mfaEnrollmentId\":\""))));
  uint16_t st = sa5_v2(&e, kSa5MfaSignInFinalize,
                       "{\"mfaPendingCredential\":\"not-a-credential\",\"phoneVerificationInfo\":{\"sessionInfo\":\"s\",\"code\":\"123456\"}}");
  CHECK(st == 400U && !sac_has(&e, kSa5SmsOff));
  sac_close(&e);
}

static bool sa5_didp_create(sac_env_t *e, const char *id) {
  /* Populate synthetic IDs through the permissive emulator before testing strict reads and limits. */
  e->svc.profile.kind = FEMU_PROFILE_EMULATOR;
  bool created = sac_owner(e, "POST", sa5_didp_path(e, NULL, NULL), sa5_fmt(e, "idpId=%s", id), "{}") == 200U;
  e->svc.profile.kind = FEMU_PROFILE_STRICT;
  return created;
}

/* The edges of the default IdP collection its mutation left open: the ID's characters at each range's ends; an
   `appleSignInConfig` of 4096 bytes as written and one of 4097; the list in creation order whatever the IDs' order,
   past the first growth of the scan, its page ends and a token naming the last; a mask with a trailing comma and
   one a character short of `appleSignInConfig`; 1000 configurations and a refused 1001st, in each collection. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_default_idp_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  static const char *const kValid[] = {"A", "Z", "a", "z", "0", "9", "Az09._-"};
  for (size_t i = 0U; i < sizeof(kValid) / sizeof(kValid[0]); i++) CHECK(sa5_didp_create(&e, kValid[i]));
  static const char *const kInvalid[] = {"a%40b", "a%5Bb", "a%60b", "a%7Bb", "a%2Fb", "a:b", "ab%21", "%40"};
  for (size_t i = 0U; i < sizeof(kInvalid) / sizeof(kInvalid[0]); i++) {
    CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), sa5_fmt(&e, "idpId=%s", kInvalid[i]), "{}"), 400U,
                         "INVALID_PROVIDER_ID : Invalid Idp name", "INVALID_ARGUMENT"));
  }
  /* The list: creation order, not the IDs' order. */
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageSize=3", "") == 200U &&
        sac_body_is(&e, "{\"defaultSupportedIdpConfigs\":[{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/A\"},"
                        "{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/Z\"},"
                        "{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/a\"}],\"nextPageToken\":\"a\"}"));
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageToken=0&pageSize=2", "") == 200U &&
        sac_body_is(&e, "{\"defaultSupportedIdpConfigs\":[{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/9\"},"
                        "{\"name\":\"projects/123456789012/defaultSupportedIdpConfigs/Az09._-\"}]}"));
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageToken=Az09._-", "") == 200U && sac_body_is(&e, "{}"));
  /* Past sixteen, still in creation order. */
  for (int i = 30; i > 10; i--) CHECK(sa5_didp_create(&e, sa5_fmt(&e, "g%02d", i)));
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageSize=1000", "") == 200U);
  const char *body = sa2_cstr(&e.arena, e.c.body);
  const char *at = strstr(body, "/Az09._-\"");
  for (int i = 30; i > 10 && at != NULL; i--) at = strstr(at, sa5_fmt(&e, "/g%02d\"", i));
  CHECK(at != NULL && strstr(body, "nextPageToken") == NULL);
  /* `appleSignInConfig` as written: 4096 bytes taken, 4097 not. */
  char *filler = (char *)femu_arena_alloc(&e.arena, 4097U);
  CHECK(filler != NULL);
  memset(filler, 'x', 4096U);
  filler[4088] = '\0';
  CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "A"), "updateMask=appleSignInConfig", sa5_fmt(&e, "{\"appleSignInConfig\":{\"k\":\"%s\"}}", filler)) == 200U &&
        sac_has(&e, "\"appleSignInConfig\":{\"k\":\"xxx"));
  filler[4088] = 'x';
  filler[4089] = '\0';
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "Z"), "updateMask=appleSignInConfig",
                                     sa5_fmt(&e, "{\"appleSignInConfig\":{\"k\":\"%s\"}}", filler)), 400U, "INVALID_ARGUMENT", "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "Z"), "", "") == 200U && !sac_has(&e, "appleSignInConfig"));
  /* Masks. */
  CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "Z"), "updateMask=enabled,clientId,", "{\"enabled\":true,\"clientId\":\"c\"}") == 200U &&
        sac_has(&e, "\"enabled\":true,\"clientId\":\"c\""));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "Z"), "updateMask=appleSignInConfi", "{}"), 400U, "INVALID_ARGUMENT",
                       "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "Z"), "updateMask=appleSignInConfig", "{\"appleSignInConfig\":{}}") == 200U &&
        sac_has(&e, "\"appleSignInConfig\":{}"));
  /* 1000 in the scope; the 1001st is refused and not made. */
  for (int i = 27; i < 1000; i++) CHECK(sa5_didp_create(&e, sa5_fmt(&e, "n%04d", i)));
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=apple.com", "{\"enabled\":true}"), 400U,
                       "QUOTA_EXCEEDED : too many provider configurations", "INVALID_ARGUMENT"));
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "apple.com"), "", "") == 404U);
  CHECK(sac_owner(&e, "DELETE", sa5_didp_path(&e, NULL, "n0999"), "", "") == 200U);
  CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=apple.com", "{\"enabled\":true}") == 200U);
  /* The OIDC collection's bound is the same, and counted apart. */
  for (int i = 0; i < 1000; i++) {
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), sa5_fmt(&e, "oauthIdpConfigId=oidc.n%04d", i), kSa5Oidc) == 200U);
  }
  CHECK(sat_v2_refusal(&e, sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.last", kSa5Oidc), 400U,
                       "QUOTA_EXCEEDED : too many provider configurations", "INVALID_ARGUMENT"));
  CHECK(sa5_not_found(&e, sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "oidc.last"), "", "")));
  CHECK(sac_owner(&e, "DELETE", sa5_idp_path(&e, NULL, "oidc.n0999"), "", "") == 200U);
  CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.last", kSa5Oidc) == 200U);
  sac_close(&e);
}

static uint16_t sa5_oidc_create(sac_env_t *e, const char *id, const char *body) {
  return sac_owner(e, "POST", sa5_idp_path(e, NULL, NULL), sa5_fmt(e, "oauthIdpConfigId=%s", id), body);
}

static bool sa5_oidc_invalid(sac_env_t *e, uint16_t st) {
  return sat_v2_refusal(e, st, 400U, "INVALID_ARGUMENT", "INVALID_ARGUMENT");
}

/* The edges of the OIDC collection its mutation left open (`valid_provider_id`, `valid_url`, `parse_response_type`,
   `paged_provider_list`, `patch_oidc`): the ID's length and characters at each range's ends, the issuer's scheme
   and host characters, a member's bound and control characters at its end, a `token` response type of the wrong
   type, a custom method on the path, the page size's digits and clamps over 1000 configurations, page ends, and a
   mask with a trailing comma. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_oidc_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  char long_id[160];
  memcpy(long_id, "oidc.", 5U);
  memset(long_id + 5, 'a', 123U);
  long_id[128] = '\0';
  const char *const valid[] = {"oidc.a", "oidc.AZaz09._-", "oidc.Z", "oidc.0", "oidc.9", long_id};
  for (size_t i = 0U; i < sizeof(valid) / sizeof(valid[0]); i++) {
    uint16_t st = sa5_oidc_create(&e, valid[i], kSa5Oidc);
    if (st != 200U) fprintf(stderr, "valid OIDC ID %s: %u\n", valid[i], (unsigned)st);
    CHECK(st == 200U);
  }
  long_id[128] = 'a';
  long_id[129] = '\0';
  static const char *const kInvalid[] = {"oidc", "oidc.a%60", "oidc.a%7B", "oidc.a%40", "oidc.a%5B", "oidc.a%2F", "oidc.a:", "oidc.ab%21"};
  for (size_t i = 0U; i < sizeof(kInvalid) / sizeof(kInvalid[0]); i++) CHECK(sa5_oidc_create(&e, kInvalid[i], kSa5Oidc) == 400U);
  CHECK(sa5_oidc_create(&e, long_id, kSa5Oidc) == 400U);
  /* A custom method is another route. */
  {
    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    req.method = femu_slice_from_cstr("GET");
    req.path_raw = femu_slice_from_cstr(sa5_idp_path(&e, NULL, "oidc.a:x"));
    req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
    req.header_count = 1U;
    uint16_t st = 500U;
    const char *rsn = NULL, *ct = NULL;
    bool answered = femu_services_dispatch_http1(&e.svc, &req, femu_slice_from_cstr("p1"), e.c.now, &e.arena, &st, &rsn, &ct, e.c.xh,
                                                 &e.c.xhc, &e.c.body);
    CHECK(!answered || st != 200U);
  }
  /* Both creation and update require HTTPS and a host of visible characters. */
  static const char *const kBadIssuers[] = {"http://h", "http://", "http:/h", "https://", "https://a b", "https://a ", "https://a\\u001f", "ftp://a", "https:/a"};
  for (size_t i = 0U; i < sizeof(kBadIssuers) / sizeof(kBadIssuers[0]); i++) {
    uint16_t st = sa5_oidc_create(&e, "oidc.iss", sa5_fmt(&e, "{\"clientId\":\"c\",\"issuer\":\"%s\"}", kBadIssuers[i]));
    CHECK(st == 400U && sac_has(&e, "INVALID_ISSUER"));
  }
  CHECK(sa5_oidc_create(&e, "oidc.iss", "{\"clientId\":\"c\",\"issuer\":\"https://a!b\"}") == 200U);
  for (size_t i = 0U; i < sizeof(kBadIssuers) / sizeof(kBadIssuers[0]); i++) {
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.iss"), "updateMask=issuer",
                    sa5_fmt(&e, "{\"issuer\":\"%s\"}", kBadIssuers[i])) == 400U && sac_has(&e, "INVALID_ISSUER"));
  }
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "oidc.iss"), "", "") == 200U && sac_has(&e, "https://a!b"));
  CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.iss"), "updateMask=issuer", "{\"issuer\":\"https://h\"}") == 200U &&
        sac_has(&e, "\"issuer\":\"https://h\""));
  /* Members: 4096 bytes taken, 4097 not; a control character at the end refused; a space taken. */
  char *text = (char *)femu_arena_alloc(&e.arena, 4098U);
  CHECK(text != NULL);
  memset(text, 'd', 4097U);
  text[4096] = '\0';
  CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.iss"), "updateMask=displayName", sa5_fmt(&e, "{\"displayName\":\"%s\"}", text)) == 200U);
  text[4096] = 'd';
  text[4097] = '\0';
  CHECK(sa5_oidc_invalid(&e, sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.iss"), "updateMask=displayName", sa5_fmt(&e, "{\"displayName\":\"%s\"}", text))));
  CHECK(sa5_oidc_invalid(&e, sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.iss"), "updateMask=displayName", "{\"displayName\":\"ab\\u001f\"}")));
  CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.iss"), "updateMask=displayName,", "{\"displayName\":\"a b\"}") == 200U &&
        sac_has(&e, "\"displayName\":\"a b\""));
  /* `responseType.token` of the wrong type. */
  CHECK(sa5_oidc_invalid(&e, sa5_oidc_create(&e, "oidc.tok", "{\"clientId\":\"c\",\"issuer\":\"https://a\",\"responseType\":{\"idToken\":true,\"token\":\"x\"}}")));
  /* Pages: two on a page in the byte order of the IDs, a token naming the last. */
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=2", "") == 200U && sac_has(&e, "[{\"name\":\"projects/123456789012/oauthIdpConfigs/oidc.0\"") &&
        sac_has(&e, "},{\"name\":\"projects/123456789012/oauthIdpConfigs/oidc.9\"") && sac_has(&e, "\"nextPageToken\":\"oidc.9\""));
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=2&pageToken=oidc.9", "") == 200U && sac_has(&e, "[{\"name\":\"projects/123456789012/oauthIdpConfigs/oidc.AZaz09._-\"") &&
        sac_has(&e, "},{\"name\":\"projects/123456789012/oauthIdpConfigs/oidc.Z\"") && sac_has(&e, "\"nextPageToken\":\"oidc.Z\""));
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageToken=oidc.iss", "") == 200U && sac_body_is(&e, "{}"));
  /* Up to 1000: the page size's clamp and digits. */
  for (int i = 0; i < 993; i++) CHECK(sa5_oidc_create(&e, sa5_fmt(&e, "oidc.m%04d", i), kSa5Oidc) == 200U);
  static const struct {
    const char *size;
    bool more;
    size_t items;
  } kSizes[] = {{"999", true, 999U}, {"1000", false, 1000U}, {"1001", false, 1000U}, {"0", true, 1U}, {"1", true, 1U},
                {"0000000000000000002", true, 2U}, {"00000000000000000002", true, 2U}, {"%2B5", true, 5U},
                /* `usize::from_str`: any number of leading zeros, one `+`, and the default past u64. */
                {"18446744073709551615", false, 1000U}, {"18446744073709551616", true, 20U}, {"%2B", true, 20U}, {"%2B%2B5", true, 20U}, {"2/", true, 20U}, {"2:", true, 20U}, {"", true, 20U}};
  for (size_t i = 0U; i < sizeof(kSizes) / sizeof(kSizes[0]); i++) {
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), sa5_fmt(&e, "pageSize=%s", kSizes[i].size), "") == 200U);
    size_t items = 0U;
    for (const char *p = sa2_cstr(&e.arena, e.c.body); (p = strstr(p, "\"name\":")) != NULL; p++) items++;
    if (items != kSizes[i].items || sac_has(&e, "nextPageToken") != kSizes[i].more) {
      fprintf(stderr, "pageSize=%s: %zu items\n", kSizes[i].size, items);
    }
    CHECK(items == kSizes[i].items && sac_has(&e, "nextPageToken") == kSizes[i].more);
  }
  sac_close(&e);
}

/* The edges of the session project's store its mutation left open: the `admin/v2` path selects the project as the
   `v1` path does; the project's own configuration, once changed, is not overwritten by the daemon's on the next
   request; and a store past the first growth of the write-back still drops a deleted account and keeps the rest. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_session_project_edges(void) {
  static const char kOtherAdmin[] = "/identitytoolkit.googleapis.com/admin/v2/projects/demo-other/defaultSupportedIdpConfigs";
  static const char kOtherConfig[] = "/identitytoolkit.googleapis.com/admin/v2/projects/demo-other/config";
  static const char kOtherDelete[] = "/identitytoolkit.googleapis.com/v1/projects/demo-other/accounts:delete";
  static const char kOtherLookup[] = "/identitytoolkit.googleapis.com/v1/projects/demo-other/accounts:lookup";
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  femu_session_registry_t *reg = sa5_other_session();
  static const femu_slice_t k_sa5_default_key = {(const uint8_t *)"fake-api-key", 12U};
  e.svc.profile.auth_sessions = reg;
  e.svc.profile.auth_api_keys = &k_sa5_default_key;
  e.svc.profile.auth_api_key_count = 1U;
  /* `admin/v2/projects/demo-other/...` is the session's. */
  CHECK(sac_owner(&e, "POST", kOtherAdmin, "idpId=github.com", "{\"enabled\":true}") == 200U);
  CHECK(sac_owner(&e, "GET", sa5_fmt(&e, "%s/github.com", kOtherAdmin), "", "") == 200U);
  CHECK(sa5_not_found(&e, sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "github.com"), "", "")));
  /* The session's configuration is its own and stays. */
  CHECK(sac_owner(&e, "PATCH", kOtherConfig, "updateMask=signIn.email.enabled", "{\"signIn\":{\"email\":{\"enabled\":false}}}") == 200U);
  const char *sign_up = "{\"email\":\"off@example.com\",\"password\":\"password123\"}";
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=other-key", NULL, sign_up) == 400U);
  CHECK(sa5_ok(&e, sac_client(&e, "signUp", sign_up)));
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=other-key", NULL, sign_up) == 400U);
  CHECK(sac_owner(&e, "PATCH", kOtherConfig, "updateMask=signIn.email.enabled", "{\"signIn\":{\"email\":{\"enabled\":true}}}") == 200U);
  /* Twenty accounts, one deleted. */
  for (int i = 0; i < 20; i++) {
    CHECK(sa5_ok(&e, sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=other-key", NULL,
                             sa5_fmt(&e, "{\"email\":\"far%02d@example.com\",\"password\":\"password123\"}", i))));
  }
  CHECK(sac_owner_post(&e, kOtherLookup, "{\"email\":[\"far07@example.com\"]}") == 200U);
  const char *uid = sa5_field(&e, "localId");
  CHECK(uid[0] != '\0');
  CHECK(sa5_ok(&e, sac_owner_post(&e, kOtherDelete, sa5_fmt(&e, "{\"localId\":\"%s\"}", uid))));
  CHECK(sac_owner_post(&e, kOtherLookup, "{\"email\":[\"far07@example.com\"]}") == 200U && !sac_has(&e, "far07"));
  for (int i = 0; i < 20; i++) {
    if (i == 7) continue;
    CHECK(sac_owner_post(&e, kOtherLookup, sa5_fmt(&e, "{\"email\":[\"far%02d@example.com\"]}", i)) == 200U &&
          sac_has(&e, sa5_fmt(&e, "far%02d@example.com", i)));
  }
  e.svc.profile.auth_sessions = NULL;
  femu_sessions_destroy(reg);
  sac_close(&e);
}

/* --- The session key through a reset or a restore --- */

/* One Storage read of `/v0/b/p1.appspot.com/o/sk.txt` with `Bearer <token>`. */
static uint16_t sa5_storage_read(sac_env_t *e, const char *token) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("GET");
  req.path_raw = femu_slice_from_cstr("/v0/b/p1.appspot.com/o/sk.txt");
  const char *authz = sa5_fmt(e, "Bearer %s", token);
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(authz)};
  req.header_count = 1U;
  const char *reason = NULL, *ct = NULL;
  femu_http_header_t xh[40];
  size_t xhc = 0U;
  uint16_t st = 0U;
  femu_slice_t body;
  CHECK(femu_test_storage_serve(&e->svc, &req, femu_slice_from_cstr("p1"), e->c.now, &e->arena, &st, &reason, &ct, xh, 40U, &xhc, &body, true));
  return st;
}

/* A reset or a restore in either profile, signing or not: the session key is process state (store.rs `restore_into`
   6403-6405) and the project's store has no lifecycle epoch (7009-7021), so a token of before stands on Firestore
   and Storage while its account is there again, as the reference answered (`fireemu exec` probe of 2026-12-10,
   tools/conformance/epoch-probe). With the account gone Storage refuses it (`principal_or_message` reads the
   account), except the emulator profile's unsigned session, which reads a mock token; Firestore does not read the
   account. Another project's audience stays refused throughout. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_session_key_lifecycle(void) {
  for (int cfg = 0; cfg < 8; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0, restore = (cfg & 4) != 0;
    sac_env_t e;
    sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    e.svc.project_id = femu_slice_from_cstr("p1");
    e.svc.profile.auth_project_numbers = kSa2ProjectNumbers;
    e.svc.profile.auth_project_number_count = 1U;
    e.svc.profile.id_token_signing_session_rsa = signing;
    CHECK(femu_services_set_rules(&e.svc,
                                  femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} "
                                                       "{ allow read: if request.auth != null && request.auth.uid == 'sk1'; } }"),
                                  NULL, NULL) == FEMU_CEL_OK);
    CHECK(femu_services_set_storage_rules(&e.svc,
                                          femu_slice_from_cstr("rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
                                                               "    match /{all=**} { allow read: if request.auth != null && request.auth.uid == 'sk1'; }\n  }\n}\n"),
                                          NULL, NULL) == FEMU_CEL_OK);
    if (restore) CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp-sk")) == FEMU_STORE_OK);
    CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"sk1\",\"email\":\"sk1@example.com\",\"password\":\"password123\"}") == 200U);
    CHECK(sa5_ok(&e, sac_client(&e, "signInWithPassword", "{\"email\":\"sk1@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}")));
    const char *before = sa2_member(&e, "idToken");
    if (restore) {
      CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp-sk"), NULL) == FEMU_STORE_OK);
    } else {
      CHECK(femu_services_reset_all(&e.svc));
    }
    /* The document, the object and the account exist after either. */
    CHECK(sac_req(&e, "PATCH", "/v1/projects/p1/databases/(default)/documents/c/sk", "", "Bearer owner", "{\"fields\":{}}") == 200U);
    {
      femu_http1_req_t req;
      memset(&req, 0, sizeof(req));
      req.method = femu_slice_from_cstr("POST");
      req.path_raw = femu_slice_from_cstr("/v0/b/p1.appspot.com/o");
      req.query_raw = femu_slice_from_cstr("name=sk.txt");
      req.body = femu_slice_from_cstr("x");
      req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
      req.header_count = 1U;
      const char *reason = NULL, *ct = NULL;
      femu_http_header_t xh[40];
      size_t xhc = 0U;
      uint16_t st = 0U;
      femu_slice_t body;
      CHECK(femu_test_storage_serve(&e.svc, &req, femu_slice_from_cstr("p1"), e.c.now, &e.arena, &st, &reason, &ct, xh, 40U, &xhc, &body, true) &&
            st == 200U);
    }
    if (!restore) {
      CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"sk1\",\"email\":\"sk1@example.com\",\"password\":\"password123\"}") == 200U);
    } else {
      CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"sk1\",\"email\":\"sk1@example.com\",\"password\":\"password123\"}") == 200U ||
            sac_has(&e, "DUPLICATE_LOCAL_ID"));
    }
    uint16_t doc = sac_req(&e, "GET", "/v1/projects/p1/databases/(default)/documents/c/sk", "", sa5_fmt(&e, "Bearer %s", before), "");
    uint16_t obj = sa5_storage_read(&e, before);
    if (doc != 200U || obj != 200U) fprintf(stderr, "session key cfg %d: doc %u object %u\n", cfg, doc, obj);
    CHECK(doc == 200U && obj == 200U);
    /* Another project's audience in an unsigned session (a signing session's copy would carry no valid signature).
       Strict: 403 on both, as production answers a foreign audience. The emulator profile's Storage admits it as a
       mock token of that audience, as the reference does (storage.rs 2753-2760, measured with
       tools/conformance/epoch-probe/aud-run.sh, reference/aud-emulator.jsonl); its Firestore refuses it with 401. */
    if (!signing) {
      sa2_jwt_t jwt = sa2_jwt(&e.arena, before);
      const char *at = strstr(jwt.claims, "\"aud\":\"p1\"");
      CHECK(at != NULL);
      const char *foreign = sa2_make_jwt(&e.arena, jwt.header,
                                         sa5_fmt(&e, "%.*s\"aud\":\"p2\"%s", (int)(at - jwt.claims), jwt.claims, at + strlen("\"aud\":\"p1\"")), NULL);
      CHECK(sa5_storage_read(&e, foreign) == (strict ? 403U : 200U));
      CHECK(sac_req(&e, "GET", "/v1/projects/p1/databases/(default)/documents/c/sk", "", sa5_fmt(&e, "Bearer %s", foreign), "") ==
            (strict ? 403U : 401U));
    }
    /* The account deleted: Storage refuses the token (the emulator profile's unsigned session reads a mock token);
       Firestore does not read the account. */
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", "{\"localId\":\"sk1\"}") == 200U);
    CHECK(sa5_storage_read(&e, before) == (!strict && !signing ? 200U : 401U));
    CHECK(sac_req(&e, "GET", "/v1/projects/p1/databases/(default)/documents/c/sk", "", sa5_fmt(&e, "Bearer %s", before), "") == 200U);
    CHECK(sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"sk1\",\"email\":\"sk1@example.com\",\"password\":\"password123\"}") == 200U);
    /* A new sign-in's token stands. */
    CHECK(sa5_ok(&e, sac_client(&e, "signInWithPassword", "{\"email\":\"sk1@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}")));
    const char *after = sa2_member(&e, "idToken");
    CHECK(sac_req(&e, "GET", "/v1/projects/p1/databases/(default)/documents/c/sk", "", sa5_fmt(&e, "Bearer %s", after), "") == 200U);
    CHECK(sa5_storage_read(&e, after) == 200U);
    sac_close(&e);
  }
}

/* Every PICT row enrolls a phone and TOTP through the client APIs, then inspects the requested display surface. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_display_pict(void) {
  FILE *table = fopen("verification/pict/auth-mfa-display.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Timing\tSurface\tName\tCount\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char timing[16], surface[16], name[16], count[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", timing, surface, name, count) == 4);
    bool backward = strcmp(timing, "backward") == 0, forward = strcmp(timing, "forward") == 0;
    bool pending = strcmp(surface, "pending") == 0, list = strcmp(surface, "list") == 0;
    bool named = strcmp(name, "present") == 0, five = strcmp(count, "five") == 0;
    CHECK(five || strcmp(count, "two") == 0);
    CHECK(backward || forward || strcmp(timing, "same") == 0);
    CHECK(pending || list || strcmp(surface, "lookup") == 0);
    CHECK(named || strcmp(name, "omitted") == 0);
    sac_env_t e;
    sac_open(&e, SAC_STRICT);
    sa2_at(&e, 1700004000LL, 0U);
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber", "{\"signIn\":{\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550100\":\"123456\",\"+16505550101\":\"123456\",\"+16505550102\":\"123456\",\"+16505550103\":\"123456\"}}}}") == 200U);
    const char *token = sa5_account(&e, "display", "display@example.test");
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"display\",\"emailVerified\":true}")));
    size_t phones = five ? 4U : 1U;
    const char *session;
    for (size_t n = 0U; n < phones; n++) {
      CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollStart, sa5_fmt(&e, "{\"idToken\":\"%s\",\"phoneEnrollmentInfo\":{\"phoneNumber\":\"+1650555010%zu\"}}", token, n))));
      session = sa5_field(&e, "sessionInfo");
      CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollFinalize, sa5_fmt(&e, "{\"idToken\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}%s}", token, session, named ? ",\"displayName\":\"Phone\"" : ""))));
      token = sa2_member(&e, "idToken");
    }
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mfa", "{\"mfa\":{\"state\":\"ENABLED\",\"enabledProviders\":[\"PHONE_SMS\"],\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":1}}]}}") == 200U);
    int64_t at = 1700004000LL + (forward ? 30 : backward ? -30 : 0);
    if (backward) {
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mfa", "{\"mfa\":{\"state\":\"DISABLED\"}}") == 200U);
      sa2_at(&e, at, 0U);
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"display\",\"validSince\":\"1699990000\"}")));
      CHECK(sa5_ok(&e, sa5_sign_in(&e, "display@example.test", NULL)));
      token = sa2_member(&e, "idToken");
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mfa", "{\"mfa\":{\"state\":\"ENABLED\",\"enabledProviders\":[\"PHONE_SMS\"],\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":1}}]}}") == 200U);
    } else sa2_at(&e, at, 0U);
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollStart, sa5_fmt(&e, "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", token))));
    const char *secret = sa5_field(&e, "sharedSecretKey");
    session = sa5_field(&e, "sessionInfo");
    CHECK(sa5_ok(&e, sa5_v2(&e, kSa5MfaEnrollFinalize, sa5_fmt(&e, "{\"idToken\":\"%s\",\"displayName\":\"Authenticator\",\"totpVerificationInfo\":{\"sessionInfo\":\"%s\",\"verificationCode\":\"%s\"}}", token, session, mf_totp_code(secret, at)))));
    token = sa2_member(&e, "idToken");
    femu_slice_t exported;
    CHECK(femu_auth_artifact_export_accounts(&e.svc, &e.arena, &exported, NULL) == NULL && exported.len > 0U);
    if (pending) CHECK(sa5_ok(&e, sa5_sign_in(&e, "display@example.test", NULL)));
    else if (list) CHECK(sa5_ok(&e, sa5_batch_get(&e, "maxResults=100")));
    else CHECK(sa5_ok(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", token))));
    femu_json_val_t result;
    CHECK(femu_json_parse(femu_svc_arena_dup(&e.arena, e.c.body), &e.arena, &result) == FEMU_JSON_OK);
    const femu_json_val_t *user = &result;
    if (!pending) {
      const femu_json_val_t *users = femu_json_object_get(&result, femu_slice_from_cstr("users"));
      CHECK(users != NULL && users->kind == FEMU_JSON_ARRAY && users->u.array_val.count == 1U);
      user = &users->u.array_val.items[0];
    }
    const femu_json_val_t *factors = femu_json_object_get(user, femu_slice_from_cstr("mfaInfo"));
    CHECK(factors != NULL && factors->kind == FEMU_JSON_ARRAY && factors->u.array_val.count == phones + 1U);
    const femu_json_val_t *totp = &factors->u.array_val.items[forward ? phones : 0U];
    CHECK(femu_json_object_get(totp, femu_slice_from_cstr("totpInfo")) != NULL);
    CHECK(femu_json_object_get(totp, femu_slice_from_cstr("totpSecret")) == NULL);
    for (size_t n = 0U; n < phones; n++) {
      const femu_json_val_t *phone = &factors->u.array_val.items[n + (forward ? 0U : 1U)];
      const femu_json_val_t *number = femu_json_object_get(phone, femu_slice_from_cstr("phoneInfo"));
      CHECK(number != NULL && number->kind == FEMU_JSON_STRING);
      CHECK(femu_slice_eq(number->u.str_val, femu_slice_from_cstr(sa5_fmt(&e, pending ? "+*******010%zu" : "+1650555010%zu", n))));
      const femu_json_val_t *display = femu_json_object_get(phone, femu_slice_from_cstr("displayName"));
      CHECK(named ? display != NULL && display->kind == FEMU_JSON_STRING && femu_slice_eq(display->u.str_val, femu_slice_from_cstr("Phone")) : display == NULL);
    }
    if (!pending) {
      const femu_json_val_t *uid = femu_json_object_get(totp, femu_slice_from_cstr("mfaEnrollmentId"));
      CHECK(uid && uid->kind == FEMU_JSON_STRING);
      const char *id = sa5_fmt(&e, "%.*s", (int)uid->u.str_val.len, uid->u.str_val.ptr);
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_fmt(&e, "{\"localId\":\"display\",\"mfa\":{\"enrollments\":["
          "{\"phoneInfo\":\"+16505550109\",\"mfaEnrollmentId\":\"mobile\",\"enrolledAt\":\"2020-01-02T03:04:05.123Z\"},"
          "{\"totpInfo\":{},\"mfaEnrollmentId\":\"%s\",\"enrolledAt\":\"2021-02-03T04:05:06.456Z\"}]}}", id))));
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, sa5_fmt(&e, "{\"localId\":\"display\",\"mfa\":{\"enrollments\":[{\"totpInfo\":{},\"mfaEnrollmentId\":\"%s\"},{\"phoneInfo\":\"+16505550109\",\"mfaEnrollmentId\":\"mobile\"}]}}", id))));
      CHECK(sa5_lookup_has(&e, "display", "\"mfaEnrollmentId\":\"mobile\",\"enrolledAt\":\"2020-01-02T03:04:05.123Z\""));
      CHECK(sac_has(&e, "\"enrolledAt\":\"2021-02-03T04:05:06.456Z\",\"totpInfo\":{}"));
      const char *withdraw = "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:withdraw";
      const char *removed = list ? "mobile" : id;
      const char *kept = list ? id : "mobile";
      CHECK(sa5_ok(&e, sa5_v2(&e, withdraw, sa5_fmt(&e, "{\"idToken\":\"%s\",\"mfaEnrollmentId\":\"%s\"}", token, removed))));
      token = sa2_member(&e, "idToken");
      CHECK(sa5_v2(&e, withdraw, sa5_fmt(&e, "{\"idToken\":\"%s\",\"mfaEnrollmentId\":\"%s\"}", token, removed)) == 400U);
      CHECK(sac_has(&e, "MFA_ENROLLMENT_NOT_FOUND"));
      CHECK(sa5_lookup_has(&e, "display", kept) && !sac_has(&e, removed));
      CHECK(sa5_ok(&e, sa5_v2(&e, withdraw, sa5_fmt(&e, "{\"idToken\":\"%s\",\"mfaEnrollmentId\":\"%s\"}", token, kept))));
      CHECK(sa5_ok(&e, sac_client(&e, "lookup", sa5_fmt(&e, "{\"idToken\":\"%s\"}", sa2_member(&e, "idToken")))));
      CHECK(!sac_has(&e, "mfaEnrollmentId"));
    }
    sac_close(&e);
    rows++;
  }
  CHECK(feof(table) && fclose(table) == 0 && rows == 12U);
}

/* A legacy import can contain more than the ordinary enrollment limit; its entire stored list remains visible. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_display_six_import(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  const char *body = "{\"users\":[{\"localId\":\"six\",\"email\":\"six@example.test\",\"emailVerified\":true,\"mfaInfo\":["
                     "{\"mfaEnrollmentId\":\"f0\",\"phoneInfo\":\"+16505550100\"},"
                     "{\"mfaEnrollmentId\":\"f1\",\"phoneInfo\":\"+16505550101\"},"
                     "{\"mfaEnrollmentId\":\"f2\",\"phoneInfo\":\"+16505550102\"},"
                     "{\"mfaEnrollmentId\":\"f3\",\"phoneInfo\":\"+16505550103\"},"
                     "{\"mfaEnrollmentId\":\"f4\",\"phoneInfo\":\"+16505550104\"}]}]}";
  CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate", body)));
  CHECK(!sac_has(&e, "\"error\""));
  /* Recreate an already-stored legacy record without using the current import admission path. */
  femu_slice_t key = femu_slice_from_cstr("uid/six"), stored;
  CHECK(femu_btree_get(&e.svc.auth_store, key, &stored));
  const char *record = sa5_fmt(&e, "%.*s", (int)stored.len, (const char *)stored.ptr);
  const char *field = strstr(record, "\"mfaFactors\":[");
  CHECK(field != NULL);
  const char *end = strchr(field, ']');
  CHECK(end != NULL);
  const char *legacy = sa5_fmt(&e, "%.*s,{\"mfaEnrollmentId\":\"f5\",\"enrolledAt\":\"2023-11-14T23:20:00Z\",\"phoneInfo\":\"+16505550105\"}%s",
                               (int)(end - record), record, end);
  CHECK(femu_btree_upsert(&e.svc.auth_store, key, femu_slice_from_cstr(legacy), NULL) == FEMU_STORE_OK);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Lookup, "{\"localId\":[\"six\"]}")));
  femu_json_val_t result;
  CHECK(femu_json_parse(femu_svc_arena_dup(&e.arena, e.c.body), &e.arena, &result) == FEMU_JSON_OK);
  const femu_json_val_t *users = femu_json_object_get(&result, femu_slice_from_cstr("users"));
  CHECK(users != NULL && users->kind == FEMU_JSON_ARRAY && users->u.array_val.count == 1U);
  const femu_json_val_t *factors = femu_json_object_get(&users->u.array_val.items[0], femu_slice_from_cstr("mfaInfo"));
  CHECK(factors != NULL && factors->kind == FEMU_JSON_ARRAY && factors->u.array_val.count == 6U);
  for (size_t i = 0U; i < 6U; i++) {
    const femu_json_val_t *id = femu_json_object_get(&factors->u.array_val.items[i], femu_slice_from_cstr("mfaEnrollmentId"));
    CHECK(id != NULL && id->kind == FEMU_JSON_STRING && femu_slice_eq(id->u.str_val, femu_slice_from_cstr(sa5_fmt(&e, "f%zu", i))));
  }
  sac_close(&e);
}

/* Every PICT row tests the per-row import limit, error precedence and overwrite isolation through public APIs. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_import_limit_pict(void) {
  FILE *table = fopen("verification/pict/auth-mfa-import-limit.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tCount\tAccount\tInput\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], count[16], account[16], input[24];
    CHECK(sscanf(line, "%15s %15s %15s %23s", profile, count, account, input) == 4);
    bool strict = strcmp(profile, "strict") == 0, overwrite = strcmp(account, "overwrite") == 0;
    bool six = strcmp(count, "six") == 0, five = strcmp(count, "five") == 0;
    bool missing = strcmp(input, "missing_email") == 0, unverified = strcmp(input, "unverified") == 0;
    bool invalid = strcmp(input, "invalid_phone") == 0;
    CHECK(strict || strcmp(profile, "emulator") == 0);
    CHECK(overwrite || strcmp(account, "new") == 0);
    CHECK(six || five || strcmp(count, "four") == 0);
    CHECK(missing || unverified || invalid || strcmp(input, "valid") == 0);
    size_t n = six ? 6U : five ? 5U : 4U;
    sac_env_t e;
    sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    if (overwrite) CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"target\",\"email\":\"old@example.test\"}")));
    char factors[2048];
    size_t used = 0U;
    factors[used++] = '[';
    for (size_t i = 0U; i < n; i++) {
      int written = snprintf(factors + used, sizeof(factors) - used, "%s{\"mfaEnrollmentId\":\"f%zu\",\"phoneInfo\":\"%s\"}",
                             i > 0U ? "," : "", i, invalid && i + 1U == n ? "bad" : sa5_fmt(&e, "+1650555010%zu", i));
      CHECK(written > 0 && (size_t)written < sizeof(factors) - used);
      used += (size_t)written;
    }
    factors[used++] = ']';
    factors[used] = '\0';
    const char *target = sa5_fmt(&e, "{\"localId\":\"target\",%s\"emailVerified\":%s,\"mfaInfo\":%s}",
                                  missing ? "" : "\"email\":\"new@example.test\",", unverified ? "false" : "true", factors);
    const char *body = sa5_fmt(&e, "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"before\"},%s,{\"localId\":\"after\"}]}", target);
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate", body)));
    bool refused = missing || unverified || invalid || six;
    const char *message = missing ? "Second factor account requires email to be presented." :
                          unverified ? "Second factor account requires email to be verified." :
                          invalid ? "Phone number format is invalid" : "an imported account has more than 5 second factors";
    if (refused) CHECK(sac_has(&e, sa5_fmt(&e, "\"index\":1,\"message\":\"%s\"", message)));
    else CHECK(!sac_has(&e, "\"error\""));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Lookup, "{\"localId\":[\"before\",\"target\",\"after\"]}")));
    CHECK(sac_has(&e, "\"localId\":\"before\"") && sac_has(&e, "\"localId\":\"after\""));
    if (refused && !overwrite) CHECK(!sac_has(&e, "\"localId\":\"target\""));
    else {
      CHECK(sac_has(&e, "\"localId\":\"target\""));
      CHECK(sac_has(&e, refused ? "old@example.test" : "new@example.test"));
      femu_json_val_t decoded;
      CHECK(femu_json_parse(femu_svc_arena_dup(&e.arena, e.c.body), &e.arena, &decoded) == FEMU_JSON_OK);
      const femu_json_val_t *users = femu_json_object_get(&decoded, femu_slice_from_cstr("users"));
      CHECK(users != NULL && users->kind == FEMU_JSON_ARRAY);
      const femu_json_val_t *target_user = NULL;
      for (size_t i = 0U; i < users->u.array_val.count; i++) {
        const femu_json_val_t *candidate = &users->u.array_val.items[i];
        const femu_json_val_t *uid = femu_json_object_get(candidate, femu_slice_from_cstr("localId"));
        if (uid != NULL && uid->kind == FEMU_JSON_STRING && femu_slice_eq(uid->u.str_val, femu_slice_from_cstr("target"))) target_user = candidate;
      }
      CHECK(target_user != NULL);
      const femu_json_val_t *saved_factors = femu_json_object_get(target_user, femu_slice_from_cstr("mfaInfo"));
      if (refused) CHECK(saved_factors == NULL);
      else CHECK(saved_factors != NULL && saved_factors->kind == FEMU_JSON_ARRAY && saved_factors->u.array_val.count == n);
    }
    sac_close(&e);
    rows++;
  }
  CHECK(feof(table) && fclose(table) == 0 && rows == 13U);
}

/* The table drives page-control sources through the administrative GET route. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_batch_get_body_pict(void) {
  FILE *table = fopen("verification/pict/auth-batchget-body.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tMax\tToken\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], max[20], token[20];
    CHECK(sscanf(line, "%15s %19s %19s", profile, max, token) == 3);
    bool strict = strcmp(profile, "strict") == 0;
    CHECK(strict || strcmp(profile, "emulator") == 0);
    bool numeric = strcmp(max, "body_number") == 0, string = strcmp(max, "body_string") == 0;
    bool invalid = strcmp(max, "body_bad") == 0, max_query = strcmp(max, "query_wins") == 0;
    bool token_body = strcmp(token, "body") == 0, token_query = strcmp(token, "query_wins") == 0;
    CHECK(numeric || string || invalid || max_query || strcmp(max, "absent") == 0);
    CHECK(token_body || token_query || strcmp(token, "absent") == 0);
    sac_env_t e; sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"g1\"}")));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"g2\"}")));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"g3\"}")));
    const char *body_max = numeric ? "1" : string ? "\"1\"" : invalid ? "\"bad\"" : max_query ? "1" : "null";
    const char *body_token = token_body ? "g1" : token_query ? "g1" : "";
    const char *body = sa5_fmt(&e, "{\"nextPageToken\":\"%s\"%s%s%s}", body_token, (numeric || string || invalid || max_query) ? ",\"maxResults\":" : "", (numeric || string || invalid || max_query) ? body_max : "", "");
    const char *query = max_query ? (token_query ? "maxResults=2&nextPageToken=g2" : "maxResults=2") : (token_query ? "nextPageToken=g2" : "");
    uint16_t st = sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchGet", query, body);
    if (strict && invalid) CHECK(sa2_refused_with(&e, st, "INVALID_ARGUMENT : maxResults must be a number"));
    else {
      CHECK(sa5_ok(&e, st));
      size_t start = token_query ? 2U : strict && token_body ? 1U : 0U;
      size_t limit = max_query ? 2U : strict && (numeric || string) ? 1U : 3U;
      for (size_t i = 0U; i < 3U; i++) {
        const char *needle = sa5_fmt(&e, "\"localId\":\"g%zu\"", i + 1U);
        CHECK(sac_has(&e, needle) == (i >= start && i - start < limit));
      }
      CHECK(sac_has(&e, "nextPageToken") == (start + limit < 3U));
    }
    sac_close(&e); rows++;
  }
  CHECK(fclose(table) == 0 && rows == 16U);
}

/* Every row exercises enrollment ID uniqueness and per-row batch isolation. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_import_duplicate_pict(void) {
  FILE *table = fopen("verification/pict/auth-mfa-import-duplicate.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tIdentity\tAccount\tPosition\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], identity[16], account[16], position[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", profile, identity, account, position) == 4);
    bool strict = strcmp(profile, "strict") == 0, duplicate = strcmp(identity, "duplicate") == 0;
    bool overwrite = strcmp(account, "overwrite") == 0, separated = strcmp(position, "separated") == 0;
    CHECK(strict || strcmp(profile, "emulator") == 0);
    CHECK(duplicate || strcmp(identity, "distinct") == 0 || strcmp(identity, "case") == 0);
    CHECK(overwrite || strcmp(account, "new") == 0);
    CHECK(separated || strcmp(position, "adjacent") == 0);
    sac_env_t e; sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    if (overwrite) CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"target\",\"email\":\"old@example.test\"}")));
    const char *other = duplicate ? "same" : strcmp(identity, "case") == 0 ? "Same" : "different";
    const char *middle = separated ? "{\"mfaEnrollmentId\":\"middle\",\"phoneInfo\":\"+16505550103\"}," : "";
    const char *body = sa5_fmt(&e, "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"before\"},{\"localId\":\"target\",\"email\":\"new@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"mfaEnrollmentId\":\"same\",\"phoneInfo\":\"+16505550101\"},%s{\"mfaEnrollmentId\":\"%s\",\"phoneInfo\":\"+16505550102\"}]},{\"localId\":\"after\"}]}", middle, other);
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate", body)));
    CHECK(sac_has(&e, "an imported second factor has an empty enrollment id, or two share one") == duplicate);
    if (duplicate) CHECK(sac_has(&e, "\"index\":1"));
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "{\"localId\":[\"before\",\"target\",\"after\"]}")));
    CHECK(sac_has(&e, "\"localId\":\"before\"") && sac_has(&e, "\"localId\":\"after\""));
    CHECK(sac_has(&e, "\"localId\":\"target\"") == (!duplicate || overwrite));
    CHECK(sac_has(&e, "old@example.test") == (duplicate && overwrite));
    CHECK(sac_has(&e, "new@example.test") == !duplicate);
    sac_close(&e); rows++;
  }
  CHECK(fclose(table) == 0 && rows == 7U);
  for (int profile = 0; profile < 2; profile++) {
    bool strict = profile == 0;
    sac_env_t e; sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    const char *body = "{\"users\":[{\"localId\":\"gen\",\"email\":\"g@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550101\"},{\"mfaEnrollmentId\":\"gen-mfa-0\",\"phoneInfo\":\"+16505550102\"}]},{\"localId\":\"many\",\"email\":\"m@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"mfaEnrollmentId\":\"x\",\"phoneInfo\":\"+16505550100\"},{\"mfaEnrollmentId\":\"x\",\"phoneInfo\":\"+16505550101\"},{\"mfaEnrollmentId\":\"x\",\"phoneInfo\":\"+16505550102\"},{\"mfaEnrollmentId\":\"x\",\"phoneInfo\":\"+16505550103\"},{\"mfaEnrollmentId\":\"x\",\"phoneInfo\":\"+16505550104\"},{\"mfaEnrollmentId\":\"x\",\"phoneInfo\":\"+16505550105\"}]},{\"localId\":\"invalid\",\"email\":\"i@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"mfaEnrollmentId\":\"x\",\"phoneInfo\":\"+16505550101\"},{\"mfaEnrollmentId\":\"x\",\"phoneInfo\":\"bad\"}]}]}";
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate", body)));
    CHECK(sac_has(&e, "an imported account has more than 5 second factors"));
    CHECK(sac_has(&e, "Phone number format is invalid"));
    CHECK(sac_has(&e, "an imported second factor has an empty enrollment id, or two share one") == !strict);
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "{\"localId\":[\"gen\",\"many\",\"invalid\"]}")));
    CHECK(sac_has(&e, "\"localId\":\"gen\"") == strict);
    CHECK(!sac_has(&e, "\"localId\":\"many\"") && !sac_has(&e, "\"localId\":\"invalid\""));
    sac_close(&e);
  }
}

/* Import treats absent, null and empty MFA arrays as no factors and rejects other types per row. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_import_shape_pict(void) {
  FILE *table = fopen("verification/pict/auth-mfa-import-shape.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tShape\tAccount\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], shape[16], account[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, shape, account) == 3);
    bool strict = strcmp(profile, "strict") == 0, overwrite = strcmp(account, "overwrite") == 0;
    CHECK(strict || strcmp(profile, "emulator") == 0);
    CHECK(overwrite || strcmp(account, "new") == 0);
    const char *mfa = strcmp(shape, "absent") == 0 ? "" : strcmp(shape, "null") == 0 ? ",\"mfaInfo\":null" :
      strcmp(shape, "empty") == 0 ? ",\"mfaInfo\":[]" : strcmp(shape, "string") == 0 ? ",\"mfaInfo\":\"x\"" :
      strcmp(shape, "number") == 0 ? ",\"mfaInfo\":4" : strcmp(shape, "bool") == 0 ? ",\"mfaInfo\":true" : ",\"mfaInfo\":{}";
    bool invalid = strcmp(shape, "string") == 0 || strcmp(shape, "number") == 0 || strcmp(shape, "bool") == 0 || strcmp(shape, "object") == 0;
    CHECK(invalid || strcmp(shape, "absent") == 0 || strcmp(shape, "null") == 0 || strcmp(shape, "empty") == 0);
    sac_env_t e; sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    if (overwrite) CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"target\",\"email\":\"old@example.test\"}")));
    const char *body = sa5_fmt(&e, "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"before\"},{\"localId\":\"target\",\"email\":\"new@example.test\"%s},{\"localId\":\"after\"}]}", mfa);
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate", body)));
    CHECK(sac_has(&e, "INVALID_ARGUMENT : mfaInfo must be an array") == invalid);
    if (invalid) CHECK(sac_has(&e, "\"index\":1"));
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "{\"localId\":[\"before\",\"target\",\"after\"]}")));
    CHECK(sac_has(&e, "\"localId\":\"before\"") && sac_has(&e, "\"localId\":\"after\""));
    CHECK(sac_has(&e, "\"localId\":\"target\"") == (!invalid || overwrite));
    CHECK(sac_has(&e, "old@example.test") == (invalid && overwrite));
    CHECK(sac_has(&e, "new@example.test") == !invalid);
    sac_close(&e); rows++;
  }
  CHECK(fclose(table) == 0 && rows == 14U);
  for (int profile = 0; profile < 2; profile++) {
    sac_env_t e; sac_open(&e, profile == 0 ? SAC_STRICT : SAC_EMULATOR);
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate", "{\"users\":[{\"mfaInfo\":\"bad\",\"email\":\"invalid\"}]}")));
    CHECK(sac_has(&e, "INVALID_ARGUMENT : mfaInfo must be an array"));
    CHECK(!sac_has(&e, "localId is missing") && !sac_has(&e, "email is invalid"));
    sac_close(&e);
  }
}

/* Generated imported IDs are fresh in strict and derived from UID and position in emulator. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_import_generated_id_pict(void) {
  FILE *table = fopen("verification/pict/auth-mfa-import-generated-id.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tRepeat\tFactors\tExplicit\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], repeat[16], factors[16], explicit_id[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", profile, repeat, factors, explicit_id) == 4);
    bool strict = strcmp(profile, "strict") == 0, again = strcmp(repeat, "overwrite") == 0;
    bool two = strcmp(factors, "two") == 0, prior = strcmp(explicit_id, "prior") == 0;
    CHECK(strict || strcmp(profile, "emulator") == 0);
    CHECK(again || strcmp(repeat, "once") == 0);
    CHECK(two || strcmp(factors, "one") == 0);
    CHECK(prior || strcmp(explicit_id, "none") == 0);
    sac_env_t e; sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    uint64_t seq = e.svc.next_oob_seq;
    const char *extra = two ? ",{\"phoneInfo\":\"+16505550102\"}" : "";
    const char *body = sa5_fmt(&e, "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"u\",\"email\":\"u@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550101\"}%s]}]}", extra);
    const char *path = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate";
    const char *lookup = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup";
    CHECK(sa5_ok(&e, sac_owner_post(&e, path, body)) && !sac_has(&e, "\"error\""));
    CHECK(e.svc.next_oob_seq == seq + (strict ? (two ? 2U : 1U) : 0U));
    CHECK(sa5_ok(&e, sac_owner_post(&e, lookup, "{\"localId\":[\"u\"]}")));
    const char *first = sa5_field(&e, "mfaEnrollmentId");
    if (strict) CHECK(sa5_is_uuid4(first)); else CHECK(strcmp(first, "u-mfa-0") == 0);
    if (again) {
      const char *next = prior ? sa5_fmt(&e, "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"u\",\"email\":\"u@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550101\"},{\"phoneInfo\":\"+16505550103\",\"mfaEnrollmentId\":\"%s\"}]}]}", first) : body;
      CHECK(sa5_ok(&e, sac_owner_post(&e, path, next)));
      CHECK(e.svc.next_oob_seq == seq + (strict ? (two ? 2U : 1U) + (prior ? 2U : two ? 2U : 1U) : 0U));
      CHECK(sac_has(&e, "an imported second factor has an empty enrollment id, or two share one") == (prior && !strict));
      CHECK(sa5_ok(&e, sac_owner_post(&e, lookup, "{\"localId\":[\"u\"]}")));
      const char *after = sa5_field(&e, "mfaEnrollmentId");
      CHECK((strcmp(first, after) != 0) == strict);
      if (strict) CHECK(sa5_is_uuid4(after));
    }
    sac_close(&e); rows++;
  }
  CHECK(fclose(table) == 0 && rows == 6U);

  /* Admin enrollment and imported enrollments draw from the same sequence. */
  sac_env_t e; sac_open(&e, SAC_STRICT);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"admin\",\"email\":\"admin@example.test\",\"emailVerified\":true}")));
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"admin\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+16505550101\"}]}}")));
  CHECK(sa5_lookup_has(&e, "admin", "\"mfaEnrollmentId\""));
  const char *admin_id = sa5_field(&e, "mfaEnrollmentId");
  CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate", "{\"users\":[{\"localId\":\"imported\",\"email\":\"imported@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550102\"}]}]}")));
  CHECK(sa5_lookup_has(&e, "imported", "\"mfaEnrollmentId\""));
  const char *imported_id = sa5_field(&e, "mfaEnrollmentId");
  CHECK(sa5_is_uuid4(admin_id) && sa5_is_uuid4(imported_id) && strcmp(admin_id, imported_id) != 0);
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"admin\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+16505550103\"}]}}")));
  CHECK(sa5_lookup_has(&e, "admin", "\"mfaEnrollmentId\""));
  const char *next_admin_id = sa5_field(&e, "mfaEnrollmentId");
  CHECK(strcmp(next_admin_id, admin_id) != 0 && strcmp(next_admin_id, imported_id) != 0);
  CHECK(sa5_lookup_has(&e, "admin", "\"enrolledAt\""));
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"admin\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+16505550103\",\"mfaEnrollmentId\":\"keep\",\"enrolledAt\":\"2020-01-02T03:04:05.123Z\"}]}}")));
  CHECK(sa5_lookup_has(&e, "admin", "\"mfaEnrollmentId\":\"keep\""));
  CHECK(sac_has(&e, "2020-01-02T03:04:05.123Z"));
  uint64_t seq = e.svc.next_oob_seq;
  CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate", "{\"users\":[{\"localId\":\"bad\",\"email\":\"bad@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"mfaEnrollmentId\":\"same\",\"phoneInfo\":\"+16505550101\"},{\"mfaEnrollmentId\":\"same\",\"phoneInfo\":\"+16505550102\"}]},{\"localId\":\"after\",\"email\":\"after@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550103\"}]}]}")));
  CHECK(sac_has(&e, "an imported second factor has an empty enrollment id, or two share one"));
  CHECK(e.svc.next_oob_seq == seq + 3U);
  CHECK(sa5_lookup_has(&e, "after", "\"mfaEnrollmentId\""));
  const char *after_id = sa5_field(&e, "mfaEnrollmentId");
  CHECK(strcmp(after_id, imported_id) != 0 && strcmp(after_id, next_admin_id) != 0);
  sac_close(&e);

  /* Vary request-arena capacity across parsing, ID allocation and publication. */
  for (int run = 0; run < 4; run++) {
    bool strict = run < 2, long_uid = (run % 2) != 0;
    size_t failures = 0U, successes = 0U;
    for (size_t cap = 256U; cap <= 65536U; cap *= 2U) {
      sac_env_t x; sac_open(&x, strict ? SAC_STRICT : SAC_EMULATOR);
      CHECK(sa5_ok(&x, sac_owner_post(&x, kSa5Accounts, "{\"localId\":\"old\",\"email\":\"old@example.test\"}")));
      uint64_t before_seq = x.svc.next_oob_seq;
      femu_slice_t old_record;
      CHECK(femu_btree_get(&x.svc.auth_store, femu_slice_from_cstr("uid/old"), &old_record));
      femu_slice_t old_copy = femu_svc_arena_dup(&x.arena, old_record);
      CHECK(old_copy.ptr != NULL);
      char long_name[257]; memset(long_name, 'u', sizeof(long_name) - 1U); long_name[256] = '\0';
      const char *later_uid = long_uid ? long_name : "later";
      const char *later_key = sa5_fmt(&x, "uid/%s", later_uid);
      const char *request_body = sa5_fmt(&x, "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"old\",\"email\":\"new@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550101\"}]},{\"localId\":\"%s\",\"email\":\"later@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550102\"}]}]}", later_uid);
      femu_arena_t tight; CHECK(femu_arena_init_bounded(&tight, cap, cap));
      femu_http1_req_t req; memset(&req, 0, sizeof(req));
      req.method = femu_slice_from_cstr("POST");
      req.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate");
      req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
      req.header_count = 1U;
      req.body = femu_slice_from_cstr(request_body);
      uint16_t status = 500U; const char *reason = NULL, *ct = NULL;
      femu_http_header_t headers[16]; size_t header_count = 0U; femu_slice_t response;
      bool handled = femu_services_dispatch_http1(&x.svc, &req, femu_slice_from_cstr("p1"), x.c.now, &tight, &status, &reason, &ct, headers, &header_count, &response);
      if (tight.allocation_failed && (!handled || status != 200U)) {
        femu_slice_t current, later;
        CHECK(x.svc.next_oob_seq == before_seq);
        CHECK(femu_btree_get(&x.svc.auth_store, femu_slice_from_cstr("uid/old"), &current) && femu_slice_eq(current, old_copy));
        CHECK(!femu_btree_get(&x.svc.auth_store, femu_slice_from_cstr(later_key), &later));
        failures++;
      } else if (handled && status == 200U) {
        CHECK(!tight.allocation_failed);
        CHECK(x.svc.next_oob_seq == before_seq + (strict ? 2U : 0U));
        successes++;
      }
      femu_arena_destroy(&tight); sac_close(&x);
    }
    CHECK(failures > 0U && successes > 0U);
  }
}

/* A failed multi-user artifact load leaves every live account and the issuance sequence intact. */
static void sa5_cli_phone_provider_artifacts(void) {
  static const char row[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
      "{\"localId\":\"%s\",\"phoneNumber\":\"+15550100101\",\"createdAt\":\"0\",\"validSince\":\"0\",\"providerUserInfo\":%s}]}";
  static const char metadata[] = "[{\"providerId\":\"phone\",\"rawId\":\"+15550100202\",\"phoneNumber\":\"+15550100202\"}]";
  static const char *const invalid[] = {
      "{}", "[null]", "[{\"rawId\":\"profile\"}]", "[{\"providerId\":\"phone\"},{\"providerId\":\"phone\",\"rawId\":null}]",
      "[{\"providerId\":\"phone\",\"rawId\":123}]", "[{\"providerId\":\"phone\",\"rawId\":\"bad\\ntext\"}]"};
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  const char *input = sa5_fmt(&e, row, "phone-user", metadata);
  CHECK(femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(input), &e.arena) == NULL);
  femu_slice_t published;
  CHECK(femu_auth_artifact_export_accounts(&e.svc, &e.arena, &published, NULL) == NULL);
  CHECK(fsc_has(published, "\"providerUserInfo\":[{\"providerId\":\"phone\",\"rawId\":\"+15550100101\",\"phoneNumber\":\"+15550100101\"}]"));
  CHECK(!fsc_has(published, "+15550100202"));

  sac_env_t restored;
  sac_open(&restored, SAC_STRICT);
  CHECK(femu_auth_artifact_import_accounts(&restored.svc, published, &restored.arena) == NULL);
  uint64_t version = restored.svc.next_token_version;
  femu_slice_t output;
  CHECK(femu_auth_artifact_export_accounts(&restored.svc, &restored.arena, &output, NULL) == NULL);
  CHECK(femu_slice_eq(output, published));
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    const char *bad = sa5_fmt(&restored, row, "invalid-user", invalid[i]);
    CHECK(femu_auth_artifact_import_accounts(&restored.svc, femu_slice_from_cstr(bad), &restored.arena) != NULL);
    CHECK(restored.svc.next_token_version == version);
    CHECK(femu_auth_artifact_export_accounts(&restored.svc, &restored.arena, &output, NULL) == NULL);
    CHECK(femu_slice_eq(output, published));
  }
  CHECK(sa5_ok(&restored, sac_owner_post(&restored, kSa5Update, "{\"localId\":\"phone-user\",\"deleteProvider\":[\"phone\"]}")));
  CHECK(femu_auth_artifact_export_accounts(&restored.svc, &restored.arena, &output, NULL) == NULL);
  CHECK(!fsc_has(output, "\"providerUserInfo\"") && !fsc_has(output, "\"phoneNumber\""));
  femu_slice_t index;
  CHECK(!femu_btree_get(&restored.svc.auth_store, femu_slice_from_cstr("phone/"), &index));
  CHECK(sa5_ok(&restored, sac_owner_post(&restored, kSa5Update, "{\"localId\":\"phone-user\",\"phoneNumber\":\"+15550100303\"}")));
  CHECK(femu_btree_get(&restored.svc.auth_store, femu_slice_from_cstr("phone/+15550100303"), &index));
  CHECK(femu_slice_eq(index, femu_slice_from_cstr("phone-user")));
  sac_close(&restored);
  sac_close(&e);
}

/* A duplicate local ID makes the next validation step observable even if little space remains. */
static void sa5_attribute_limits(void) {
  sac_env_t e;
  sac_open(&e, SAC_EMULATOR);
  CHECK(sa5_ok(&e, sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate",
      "{\"users\":[{\"localId\":\"x\",\"customAttributes\":\"{\\\"x\\\":\\\"\\\\b\\\\f\\\"}\"}]}")));
  const char *expected = "\"customAttributes\":\"{\\\"x\\\":\\\"\\\\b\\\\f\\\"}\"";
  CHECK(sa5_lookup_has(&e, "x", expected));
  uint64_t before = e.svc.next_token_version;
  femu_slice_t row = femu_slice_from_cstr("{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
                                        "{\"localId\":\"x\",\"customAttributes\":\"{\\\"p\\\":[1,2]}\"}]}");
  femu_arena_t measure;
  CHECK(femu_arena_init(&measure, 4096U));
  femu_json_val_t outer;
  CHECK(femu_json_parse(row, &measure, &outer) == FEMU_JSON_OK);
  /* Leave space for an index lookup, first before allocating the attribute object and then before parsing it. */
  size_t outer_bytes = measure.total_used;
  CHECK(femu_arena_alloc(&measure, sizeof(femu_json_val_t)) != NULL);
  size_t caps[] = {outer_bytes + 8U, measure.total_used + 8U};
  femu_arena_destroy(&measure);
  for (size_t i = 0U; i < sizeof(caps) / sizeof(caps[0]); i++) {
    femu_arena_t tight;
    CHECK(femu_arena_init_bounded(&tight, caps[i], caps[i]));
    const char *error = femu_auth_artifact_import_accounts(&e.svc, row, &tight);
    CHECK(tight.allocation_failed && error != NULL && strcmp(error, "out of memory") == 0);
    femu_arena_destroy(&tight);
  }
  const char *duplicate = femu_auth_artifact_import_accounts(&e.svc, row, &e.arena);
  CHECK(duplicate != NULL && strcmp(duplicate, "duplicate Auth account localId") == 0);
  CHECK(e.svc.next_token_version == before);
  CHECK(sa5_lookup_has(&e, "x", expected));
  sac_close(&e);
}

#include "femu_auth_artifact_import.h"

static void sa5_cli_attribute_files(void) {
  {
    sac_env_t tenant_env;
    sac_open(&tenant_env, SAC_STRICT);
    const char *ids[] = {"123", "\"beta\"", "\"alpha\""};
    for (size_t i = 0; i < 3U; i++) {
      const char *text = sa5_fmt(&tenant_env, "{\"users\":[{\"localId\":\"uid\",\"tenantId\":%s}]}", ids[i]);
      femu_slice_t doc = femu_slice_from_cstr(text);
      CHECK(femu_auth_artifact_check_accounts(doc, &tenant_env.arena) != NULL);
      CHECK(femu_auth_artifact_import_tenant(&tenant_env.svc, femu_slice_from_cstr("alpha"), doc, &tenant_env.arena) == (i == 2U));
    }
    sac_close(&tenant_env);
  }
  const char *format = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
      "{\"localId\":\"first\"},{\"localId\":\"second\",\"emailLinkSignin\":true,\"initialEmail\":\"first@example.com\",\"customAttributes\":\"%s\"}]}";
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  const char *wrong_types[] = {"\"initialEmail\":false", "\"emailLinkSignin\":\"true\""};
  for (size_t i = 0; i < sizeof(wrong_types) / sizeof(wrong_types[0]); ++i) {
    const char *bad_row = sa5_fmt(&e, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[{\"localId\":\"bad\",%s}]}", wrong_types[i]);
    CHECK(femu_auth_artifact_check_accounts(femu_slice_from_cstr(bad_row), &e.arena) != NULL);
  }
  uint64_t before = e.svc.next_token_version;
  static const char *const bad[] = {"[]", "false", "{", "{}x", "{\\\"\\\":true}", "{\\\"a\\\":1,\\\"aud\\\":0}"};
  for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    const char *doc = sa5_fmt(&e, format, bad[i]);
    const char *err = femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(doc), &e.arena);
    CHECK(err != NULL && strcmp(err, "invalid ordinary Auth account artifact") == 0);
    CHECK(e.svc.next_token_version == before);
    femu_slice_t ignored;
    CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/first"), &ignored));
  }
  const char *doc = sa5_fmt(&e, format, " {\\\"z\\\":1e20, \\\"b\\\":\\\"\\\\b\\\\f\\\",\\\"a\\\":[1e-5,1e-4]} ");
  CHECK(femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(doc), &e.arena) == NULL);
  /* A writer that runs out of space while encoding the attributes must discard the entire export. */
  bool failed_during_write = false;
  for (size_t cap = 256U; cap <= 65536U; cap += 64U) {
    femu_arena_t tight;
    CHECK(femu_arena_init_bounded(&tight, cap, cap));
    femu_slice_t partial = {0};
    const char *error = femu_auth_artifact_export_accounts(&e.svc, &tight, &partial, NULL);
    if (error != NULL) {
      CHECK(tight.allocation_failed && partial.ptr == NULL);
      failed_during_write = strcmp(error, "could not serialize the Auth account or its MFA factors") == 0;
    }
    femu_arena_destroy(&tight);
    if (failed_during_write || error == NULL) break;
  }
  CHECK(failed_during_write);
  femu_slice_t saved, again;
  CHECK(femu_auth_artifact_export_accounts(&e.svc, &e.arena, &saved, NULL) == NULL);
  CHECK(fsc_has(saved, "\"emailLinkSignin\":true") && fsc_has(saved, "\"initialEmail\":\"first@example.com\""));
  const char *keys[] = {"oob/x", "vcode/x", "legacy/issued", "or/x", "cfg/future", "or#budget", "tenant/x", "tn/x", "tseq", "tgone/x", "tpast/x"};
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i)
    CHECK(femu_btree_upsert(&e.svc.auth_store, femu_slice_from_cstr(keys[i]), femu_slice_from_cstr("x"), NULL) == FEMU_STORE_OK);
  for (size_t i = 0; i < 3U; ++i) {
    static const char *const providers[] = {"oidc/one", "saml/one", "didp/google.com"};
    CHECK(femu_btree_upsert(&e.svc.auth_store, femu_slice_from_cstr(providers[i]), femu_slice_from_cstr("x"), NULL) == FEMU_STORE_OK);
  }
  femu_auth_artifact_omissions_t omitted = {0};
  CHECK(femu_auth_artifact_export_accounts(&e.svc, &e.arena, &again, &omitted) == NULL && femu_slice_eq(saved, again));
  CHECK(omitted.tenants && omitted.oidc == 1U && omitted.saml == 1U && omitted.default_idps == 1U);
  CHECK(fsc_has(saved, "\"customAttributes\":\"{\\\"a\\\":[1e-5,0.0001],\\\"b\\\":\\\"\\\\u0008\\\\u000c\\\",\\\"z\\\":1e20}\""));
  sac_env_t restored;
  sac_open(&restored, SAC_STRICT);
  CHECK(femu_auth_artifact_import_accounts(&restored.svc, saved, &restored.arena) == NULL);
  CHECK(femu_auth_artifact_export_accounts(&restored.svc, &restored.arena, &again, NULL) == NULL);
  CHECK(femu_slice_eq(saved, again));
  sac_close(&restored);
  sac_close(&e);
}

/* The ordinary file cannot represent every stored account. Do not silently omit a field or publish a partial file. */
static void sa5_cli_provider_file_boundaries(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  static const char unsupported[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
      "{\"localId\":\"early\"},{\"localId\":\"late\",\"providerUserInfo\":["
      "{\"providerId\":\"oidc.example\",\"rawId\":\"profile\"},{\"providerId\":\"emailLink\"}]}]}";
  uint64_t version = e.svc.next_token_version;
  const char *error = femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(unsupported), &e.arena);
  CHECK(error != NULL && strcmp(error, "invalid ordinary Auth account artifact") == 0);
  CHECK(e.svc.next_token_version == version);
  femu_slice_t ignored;
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/early"), &ignored));
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/late"), &ignored));

  static const char ordinary[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[{\"localId\":\"first\"}]}";
  CHECK(femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(ordinary), &e.arena) == NULL);
  /* Supply a synthetic stored row for each independent reason that an export must fail. */
  static const char *const fields[] = {
      "\"validSince\":\"0\"",
      "\"createdAt\":\"0\"",
  };
  femu_slice_t key = femu_slice_from_cstr("uid/last");
  for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]); i++) {
    const char *row = sa5_fmt(&e, "{\"localId\":\"last\",%s}", fields[i]);
    CHECK(femu_btree_upsert(&e.svc.auth_store, key, femu_slice_from_cstr(row), NULL) == FEMU_STORE_OK);
    femu_slice_t partial = {0};
    error = femu_auth_artifact_export_accounts(&e.svc, &e.arena, &partial, NULL);
    CHECK(error != NULL && strcmp(error, "unsupported Auth account fields") == 0);
    CHECK(partial.ptr == NULL && partial.len == 0U);
  }
  femu_slice_t supported = femu_slice_from_cstr("{\"localId\":\"last\",\"createdAt\":\"0\",\"validSince\":\"0\",\"customAuth\":true,\"passwordUpdatedAt\":1234}");
  CHECK(femu_btree_upsert(&e.svc.auth_store, key, supported, NULL) == FEMU_STORE_OK);
  /* Sign up an ordinary email/password user, export, re-import into a fresh service with a different secret,
   * and verify signInWithPassword works with the right password and rejects a wrong password. */
  CHECK(sa5_ok(&e, sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
      "{\"email\":\"pw-export@example.com\",\"password\":\"S3cretPass!\",\"returnSecureToken\":true}")));
  femu_slice_t saved;
  CHECK(femu_auth_artifact_export_accounts(&e.svc, &e.arena, &saved, NULL) == NULL);
  CHECK(fsc_has(saved, "\"localId\":\"first\"") && fsc_has(saved, "\"localId\":\"last\""));
  CHECK(fsc_has(saved, "\"femuHmacSha256:") && fsc_has(saved, "\"customAuth\":true"));

  CHECK(femu_btree_upsert(&e.svc.auth_store, femu_slice_from_cstr("unknown/x"), femu_slice_from_cstr("x"), NULL) == FEMU_STORE_OK);
  femu_slice_t rejected = {0};
  CHECK(femu_auth_artifact_export_accounts(&e.svc, &e.arena, &rejected, NULL) != NULL && rejected.ptr == NULL);

  sac_env_t fresh;
  sac_open(&fresh, SAC_EMULATOR);
  CHECK(femu_auth_artifact_import_accounts(&fresh.svc, saved, &fresh.arena) == NULL);
  CHECK(sa5_ok(&fresh, sac_req(&fresh, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", "key=k", NULL,
      "{\"email\":\"pw-export@example.com\",\"password\":\"S3cretPass!\",\"returnSecureToken\":true}")));
  CHECK(sac_req(&fresh, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", "key=k", NULL,
      "{\"email\":\"pw-export@example.com\",\"password\":\"WrongPass!\",\"returnSecureToken\":true}") == 400U);
  /* Official Firebase Emulator fakeHash convention imports and signs in cleanly. */
  static const char fake_doc[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[{"
      "\"localId\":\"fake-pw\",\"email\":\"fake@example.com\",\"createdAt\":\"0\",\"validSince\":\"0\","
      "\"passwordHash\":\"fakeHash:salt=fakeSalt1:password=emuSecret99\",\"salt\":\"fakeSalt1\"}]}";
  CHECK(femu_auth_artifact_import_accounts(&fresh.svc, femu_slice_from_cstr(fake_doc), &fresh.arena) == NULL);
  CHECK(sa5_ok(&fresh, sac_req(&fresh, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", "key=k", NULL,
      "{\"email\":\"fake@example.com\",\"password\":\"emuSecret99\",\"returnSecureToken\":true}")));
  /* Unrecognized passwordHash format is still rejected on import. */
  static const char bad_pw[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[{"
      "\"localId\":\"bad-pw\",\"createdAt\":\"0\",\"validSince\":\"0\",\"passwordHash\":\"synthetic-unsupported-field\"}]}";
  CHECK(femu_auth_artifact_import_accounts(&fresh.svc, femu_slice_from_cstr(bad_pw), &fresh.arena) != NULL);
  sac_close(&fresh);
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_strict_auth_5_cli_phone_owners(void) {
  sa5_cli_provider_file_boundaries();
  sa5_attribute_limits();
  sa5_cli_attribute_files();
  sa5_cli_phone_provider_artifacts();
  static const char doc[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
      "{\"localId\":\"zulu\",\"phoneNumber\":\"+1234567\",\"createdAt\":\"0\",\"validSince\":\"0\"},"
      "{\"localId\":\"alpha\",\"phoneNumber\":\"+1234567\",\"createdAt\":\"0\",\"validSince\":\"0\"},"
      "{\"localId\":\"middle\",\"phoneNumber\":\"+1234567\",\"createdAt\":\"0\",\"validSince\":\"0\"}]}";
  static const char *const drop[] = {"middle", "alpha", "zulu"};
  static const char *const owner[] = {"alpha", "alpha", "zulu"};
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  CHECK(femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(doc), &e.arena) == NULL);
  static const char invalid[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
      "{\"localId\":\"aaa\",\"phoneNumber\":\"+1234567\",\"createdAt\":\"0\",\"validSince\":\"0\"},"
      "{\"localId\":\"bad\",\"phoneNumber\":\"1234567\",\"createdAt\":\"0\",\"validSince\":\"0\"}]}";
  CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"zulu\",\"displayName\":\"Nonprimary\"}")));
  CHECK(sa5_lookup_has(&e, "zulu", "Nonprimary"));
  CHECK(sac_is(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"alpha\",\"phoneNumber\":\"+1234567\"}"),
               400U, "PHONE_NUMBER_EXISTS"));
  uint64_t version = e.svc.next_token_version;
  CHECK(femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(invalid), &e.arena) != NULL);
  CHECK(e.svc.next_token_version == version);
  femu_slice_t discarded;
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/aaa"), &discarded));
  for (size_t i = 0; i < 3; i++) {
    femu_slice_t index;
    CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("phone/+1234567"), &index));
    CHECK(femu_slice_eq(index, femu_slice_from_cstr(owner[i])));
    CHECK(sa5_ok(&e, sac_owner_post(&e, "/v1/projects/p1/accounts:delete", sa5_fmt(&e, "{\"localId\":\"%s\"}", drop[i]))));
  }
  femu_slice_t remaining;
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("phone/+1234567"), &remaining));
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_strict_auth_5_cli_multi_atomic(void) {
  /* Check-only mode validates the same factor encoding without publishing any account. */
  {
    static const char valid[] = "{\"users\":[{\"localId\":\"artifact\",\"email\":\"artifact@example.test\",\"emailVerified\":true,"
        "\"createdAt\":\"100000\",\"validSince\":\"100\",\"lastLoginAt\":\"123456\","
        "\"providerUserInfo\":[{\"providerId\":\"oidc.test\",\"rawId\":\"subject\"}],"
        "\"mfaInfo\":[{\"totpInfo\":{\"sharedSecretKey\":\"aaaaaaaaaaaaaaaa=aaaaaaaaaaaaaaaa\"}},"
        "{\"mfaEnrollmentId\":\"p\",\"phoneInfo\":\"+16505550100\"}]}]}";
    static const char short_key[] = "{\"users\":[{\"localId\":\"bad\",\"mfaInfo\":[{\"totpInfo\":{\"sharedSecretKey\":\"AAAA\"}}]}]}";
    femu_arena_t checked;
    CHECK(femu_arena_init(&checked, 16384U));
    CHECK(femu_auth_artifact_check_accounts(femu_slice_from_cstr(valid), &checked) == NULL);
    CHECK(femu_auth_artifact_check_accounts(femu_slice_from_cstr(short_key), &checked) != NULL);
    CHECK(femu_auth_artifact_check_accounts(femu_slice_from_cstr("{\"users\":[{\"localId\":\"x\"},{\"localId\":\"x\"}]}"), &checked) != NULL);
    femu_arena_destroy(&checked);
  }
  static const char document[] = "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":["
      "{\"localId\":\"zulu\",\"email\":\"zulu@example.test\",\"createdAt\":\"100000\",\"validSince\":\"100\"},"
      "{\"localId\":\"alpha\",\"email\":\"alpha@example.test\",\"createdAt\":\"100000\",\"validSince\":\"100\"}]}";
  static const char *const invalid[] = {
      "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[{\"localId\":\"zulu\",\"createdAt\":\"100000\",\"validSince\":\"100\"},{\"localId\":\"zulu\",\"createdAt\":\"100000\",\"validSince\":\"100\"}]}",
      "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[{\"localId\":\"zulu\",\"createdAt\":\"100000\",\"validSince\":\"100\"},{\"localId\":\"alpha\",\"email\":\"bad\",\"createdAt\":\"100000\",\"validSince\":\"100\"}]}"};
  for (size_t i = 0U; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    sac_env_t e; sac_open(&e, SAC_STRICT);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"old\",\"email\":\"old@example.test\"}")));
    uint64_t version = e.svc.next_token_version;
    CHECK(femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(invalid[i]), &e.arena) != NULL);
    femu_slice_t value;
    CHECK(e.svc.next_token_version == version);
    CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/old"), &value));
    CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/zulu"), &value));
    CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/alpha"), &value));
    sac_close(&e);
  }
  /* A credential change revokes tokens but preserves the creation epoch used by export ordering. */
  {
    sac_env_t e; sac_open(&e, SAC_STRICT);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"first\",\"email\":\"first@example.test\"}")));
    femu_slice_t before, after;
    CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/first"), &before));
    before = femu_svc_arena_dup(&e.arena, before);
    CHECK(before.ptr != NULL);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Update, "{\"localId\":\"first\",\"password\":\"password123\"}")));
    CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/first"), &after));
    femu_json_val_t original, changed;
    CHECK(femu_json_parse(before, &e.arena, &original) == FEMU_JSON_OK);
    CHECK(femu_json_parse(after, &e.arena, &changed) == FEMU_JSON_OK);
    const femu_json_val_t *old_epoch = femu_json_object_get(&original, femu_slice_from_cstr("refreshEpoch"));
    const femu_json_val_t *new_epoch = femu_json_object_get(&changed, femu_slice_from_cstr("refreshEpoch"));
    const femu_json_val_t *old_version = femu_json_object_get(&original, femu_slice_from_cstr("tokenVersion"));
    const femu_json_val_t *new_version = femu_json_object_get(&changed, femu_slice_from_cstr("tokenVersion"));
    CHECK(old_epoch != NULL && new_epoch != NULL && old_version != NULL && new_version != NULL);
    CHECK(old_epoch->u.int64_val == new_epoch->u.int64_val && old_version->u.int64_val != new_version->u.int64_val);
    sac_close(&e);
  }
  size_t failures = 0U, successes = 0U;
  for (size_t cap = 256U; cap <= 65536U; cap *= 2U) {
    sac_env_t e; sac_open(&e, SAC_STRICT);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"old\",\"email\":\"old@example.test\"}")));
    uint64_t version = e.svc.next_token_version;
    femu_slice_t old, preserved, value;
    CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/old"), &old));
    preserved = femu_svc_arena_dup(&e.arena, old);
    CHECK(preserved.ptr != NULL);
    femu_arena_t tight; CHECK(femu_arena_init_bounded(&tight, cap, cap));
    const char *error = femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(document), &tight);
    CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/old"), &value) && femu_slice_eq(value, preserved));
    if (error != NULL) {
      CHECK(e.svc.next_token_version == version);
      CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/zulu"), &value));
      CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/alpha"), &value));
      failures++;
    } else {
      CHECK(e.svc.next_token_version == version + 2U);
      CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/zulu"), &value));
      CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/alpha"), &value));
      femu_slice_t exported;
      CHECK(femu_auth_artifact_export_accounts(&e.svc, &e.arena, &exported, NULL) == NULL);
      const char *text = sa2_cstr(&e.arena, exported);
      const char *old_at = strstr(text, "\"localId\":\"old\"");
      const char *zulu_at = strstr(text, "\"localId\":\"zulu\"");
      const char *alpha_at = strstr(text, "\"localId\":\"alpha\"");
      CHECK(old_at != NULL && zulu_at != NULL && alpha_at != NULL && old_at < zulu_at && zulu_at < alpha_at);
      successes++;
    }
    femu_arena_destroy(&tight); sac_close(&e);
  }
  CHECK(failures > 0U && successes > 0U);
}

/* Import preserves long user and factor IDs across readback and reimport. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_import_long_id_pict(void) {
  FILE *table = fopen("verification/pict/auth-mfa-import-long-id.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tUid\tFactor\tRound\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], uid_part[16], factor[16], round[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", profile, uid_part, factor, round) == 4);
    bool strict = strcmp(profile, "strict") == 0, unicode = strcmp(uid_part, "utf256") == 0;
    bool astral = strcmp(uid_part, "astral256") == 0;
    bool invalid_uid = strcmp(uid_part, "n257") == 0, automatic = strcmp(factor, "auto") == 0;
    bool repeat = strcmp(round, "repeat") == 0;
    CHECK(strict || strcmp(profile, "emulator") == 0);
    CHECK(repeat || strcmp(round, "initial") == 0);
    size_t units = strcmp(uid_part, "n128") == 0 ? 128U : strcmp(uid_part, "n129") == 0 ? 129U : invalid_uid ? 257U : 256U;
    CHECK(unicode || astral || invalid_uid || strcmp(uid_part, "n128") == 0 || strcmp(uid_part, "n129") == 0 || strcmp(uid_part, "n256") == 0);
    size_t factor_len = strcmp(factor, "n128") == 0 ? 128U : strcmp(factor, "n129") == 0 ? 129U : 512U;
    CHECK(automatic || strcmp(factor, "n128") == 0 || strcmp(factor, "n129") == 0 || strcmp(factor, "n512") == 0);
    char uid[800], fid[513]; size_t pos = 0U;
    for (size_t i = 0U; i < (astral ? units / 2U : units); i++) {
      if (unicode) { uid[pos++] = (char)0xe7; uid[pos++] = (char)0x95; uid[pos++] = (char)0x8c; }
      else if (astral) { uid[pos++] = (char)0xf0; uid[pos++] = (char)0x9f; uid[pos++] = (char)0x98; uid[pos++] = (char)0x80; }
      else uid[pos++] = 'a';
    }
    uid[pos] = '\0'; memset(fid, 'x', factor_len); fid[factor_len] = '\0';
    sac_env_t e; sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    const char *f = automatic ? "" : sa5_fmt(&e, ",\"mfaEnrollmentId\":\"%s\"", fid);
    const char *body = sa5_fmt(&e, "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"%s\",\"email\":\"long@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550101\"%s}]}]}", uid, f);
    const char *path = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate";
    CHECK(sa5_ok(&e, sac_owner_post(&e, path, body)));
    if (invalid_uid) CHECK(sac_has(&e, "invalid local id"));
    else {
      CHECK(!sac_has(&e, "\"error\""));
      CHECK(sa5_lookup_has(&e, uid, "\"mfaEnrollmentId\""));
      const char *first = sa5_field(&e, "mfaEnrollmentId");
      if (!automatic) CHECK(strcmp(first, fid) == 0);
      else if (strict) CHECK(sa5_is_uuid4(first));
      else CHECK(strcmp(first, sa5_fmt(&e, "%s-mfa-0", uid)) == 0);
      if (repeat) {
        CHECK(sa5_ok(&e, sac_owner_post(&e, path, body)) && !sac_has(&e, "\"error\""));
        CHECK(sa5_lookup_has(&e, uid, "\"mfaEnrollmentId\""));
        const char *second = sa5_field(&e, "mfaEnrollmentId");
        CHECK((strcmp(first, second) != 0) == (automatic && strict));
      }
    }
    sac_close(&e); rows++;
  }
  CHECK(fclose(table) == 0 && rows == 24U);
  for (int profile = 0; profile < 2; profile++) {
    sac_env_t e; sac_open(&e, profile == 0 ? SAC_STRICT : SAC_EMULATOR);
    const char *path = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate";
    const char *body = "{\"users\":[{\"localId\":\"absent\",\"email\":\"a@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550101\"}]},{\"localId\":\"invalid\",\"email\":\"i@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550102\",\"enrolledAt\":\"bad\"}]},{\"localId\":\"valid\",\"email\":\"v@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+16505550103\",\"enrolledAt\":\"2020-01-02T03:04:05Z\"}]}]}";
    CHECK(sa5_ok(&e, sac_owner_post(&e, path, body)) && !sac_has(&e, "\"error\""));
    CHECK(sa5_lookup_has(&e, "absent", "\"enrolledAt\""));
    const char *absent = sa5_field(&e, "enrolledAt");
    CHECK(sa5_lookup_has(&e, "invalid", "\"enrolledAt\""));
    CHECK(strcmp(absent, sa5_field(&e, "enrolledAt")) == 0);
    CHECK(sa5_lookup_has(&e, "valid", "\"enrolledAt\""));
    CHECK(strcmp(sa5_field(&e, "enrolledAt"), "2020-01-02T03:04:05Z") == 0);
    sac_close(&e);
  }
}


/* Public TOTP imports keep mixed-factor metadata and reject a redacted export as input. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_import_totp(void) {
  const char *batch = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate";
  const char *lookup = "{\"localId\":[\"target\"]}";
  for (int profile = 0; profile < 2; profile++) {
    bool strict = profile == 0;
    sac_env_t e;
    sac_open(&e, strict ? SAC_STRICT : SAC_EMULATOR);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"target\",\"email\":\"old@example.test\"}")));
    const char *input =
        "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"target\",\"email\":\"new@example.test\",\"emailVerified\":true,\"mfaInfo\":["
        "{\"mfaEnrollmentId\":\"phone\",\"phoneInfo\":\"+16505550101\",\"enrolledAt\":\"2020-01-02T03:04:05.123456789Z\"},"
        "{\"displayName\":\"\",\"enrolledAt\":\"2020-01-02T12:04:05.123456789+09:00\",\"totpInfo\":{\"sharedSecretKey\":\"my======\"}}]},"
        "{\"localId\":\"neighbor\"}]}";
    CHECK(sa5_ok(&e, sac_owner_post(&e, batch, input)));
    CHECK(sac_has(&e, "Importing TOTP MFA is not supported.") == strict);
    CHECK(sac_has(&e, "\"error\"") == strict);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Lookup, lookup)));
    CHECK(sac_has(&e, "old@example.test") == strict);
    if (!strict) {
      CHECK(sac_has(&e, "new@example.test"));
      CHECK(sac_has(&e, "\"mfaInfo\":[{\"mfaEnrollmentId\":\"target-mfa-1\",\"displayName\":\"\","
                        "\"enrolledAt\":\"2020-01-02T03:04:05.123456789Z\",\"totpInfo\":{}},{\"mfaEnrollmentId\":\"phone\""));
      CHECK(!sac_has(&e, "sharedSecretKey") && !sac_has(&e, "totpSecret") && !sac_has(&e, "lastStep"));
      femu_slice_t stored;
      CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("uid/target"), &stored));
      const char *record = sa5_fmt(&e, "%.*s", (int)stored.len, (const char *)stored.ptr);
      CHECK(strstr(record, "\"totpSecret\":\"MY\"") != NULL);
      CHECK(strstr(record, "\"lastStep\"") == NULL);
    }
    const char *secrets[] = {"{}", "{\"sharedSecretKey\":\"0!\"}"};
    for (size_t i = 0U; i < sizeof(secrets) / sizeof(secrets[0]); i++) {
      const char *invalid = sa5_fmt(&e, "{\"allowOverwrite\":true,\"users\":[{\"localId\":\"target\","
          "\"email\":\"replacement@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"totpInfo\":%s}]}]}", secrets[i]);
      CHECK(sa5_ok(&e, sac_owner_post(&e, batch, invalid)));
      CHECK(sac_has(&e, strict ? "Importing TOTP MFA is not supported." :
                        i == 0U ? "Second factor not supported." : "totpInfo.sharedSecretKey is not base32"));
      CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Lookup, lookup)));
      CHECK(sac_has(&e, strict ? "old@example.test" : "new@example.test"));
      CHECK(!sac_has(&e, "replacement@example.test"));
    }
    sac_close(&e);
  }
}

/* All four optional strings are checked in reference order, even after staging a valid factor. */
static FEMU_TEST_NOINLINE void test_strict_auth_5_mfa_import_display(void) {
  static const char *const batch = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate";
  static const char *const input =
      "{\"allowOverwrite\":true,\"users\":["
      "{\"localId\":\"before\",\"email\":\"before@example.test\",\"emailVerified\":true,\"mfaInfo\":["
      "{\"mfaEnrollmentId\":\"first\",\"displayName\":null,\"phoneInfo\":\"+16505550101\"}]},"
      "{\"localId\":\"id\",\"email\":\"id@example.test\",\"emailVerified\":true,\"mfaInfo\":["
      "{\"mfaEnrollmentId\":[],\"displayName\":false,\"enrolledAt\":{},\"phoneInfo\":7}]},"
      "{\"localId\":\"old\",\"email\":\"new@example.test\",\"emailVerified\":true,\"mfaInfo\":["
      "{\"phoneInfo\":\"+16505550102\"},{\"displayName\":7,\"enrolledAt\":true,\"phoneInfo\":false}]},"
      "{\"localId\":\"time\",\"email\":\"time@example.test\",\"emailVerified\":true,\"mfaInfo\":["
      "{\"enrolledAt\":{},\"phoneInfo\":7}]},"
      "{\"localId\":\"phone\",\"email\":\"phone@example.test\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":false}]},"
      "{\"localId\":\"after\",\"email\":\"after@example.test\",\"emailVerified\":true,\"mfaInfo\":["
      "{\"mfaEnrollmentId\":\"last\",\"displayName\":\"\",\"enrolledAt\":null,\"phoneInfo\":\"+16505550103\"}]}]}";
  for (int mode = 0; mode < 2; mode++) {
    sac_env_t e;
    sac_open(&e, mode == 0 ? SAC_STRICT : SAC_EMULATOR);
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Accounts, "{\"localId\":\"old\",\"email\":\"old@example.test\"}")));
    uint64_t seq = e.svc.next_oob_seq;
    CHECK(sa5_ok(&e, sac_owner_post(&e, batch, input)));
    CHECK(sac_has(&e, "\"error\":["
                      "{\"index\":1,\"message\":\"INVALID_ARGUMENT : mfaEnrollmentId must be a string\"},"
                      "{\"index\":2,\"message\":\"INVALID_ARGUMENT : displayName must be a string\"},"
                      "{\"index\":3,\"message\":\"INVALID_ARGUMENT : enrolledAt must be a string\"},"
                      "{\"index\":4,\"message\":\"INVALID_ARGUMENT : phoneInfo must be a string\"}]"));
    CHECK(e.svc.next_oob_seq == seq + (mode == 0 ? 7U : 0U));
    CHECK(sa5_ok(&e, sac_owner_post(&e, kSa5Lookup, "{\"localId\":[\"before\",\"id\",\"old\",\"time\",\"phone\",\"after\"]}")));
    CHECK(sac_has(&e, "\"mfaEnrollmentId\":\"first\",\"enrolledAt\":"));
    CHECK(sac_has(&e, "\"mfaEnrollmentId\":\"last\",\"displayName\":\"\""));
    CHECK(sac_has(&e, "old@example.test") && !sac_has(&e, "new@example.test") && !sac_has(&e, "+16505550102"));
    CHECK(!sac_has(&e, "\"localId\":\"id\"") && !sac_has(&e, "\"localId\":\"time\"") && !sac_has(&e, "\"localId\":\"phone\""));
    sac_close(&e);
  }
}
