/* Strict-profile compatibility of Auth, fifth unit: what the production recordings still answered differently
   (the session's own update and its administrative fields, linked identities, profile values, legacy Identity
   Toolkit tokens, an API key's project).
   test/test_main.c includes this file after test_strict_auth_4.inc, whose `sac_*`, `sa2_*`, `sat_*`, `sa3_*` and
   `sa4_*` helpers it shares; each suite is listed in FEMU_TEST_SUITES_STRICT_AUTH_5 and in
   test/suites/65-strict-auth-5.suite. */

#define FEMU_TEST_SUITES_STRICT_AUTH_5(X) \
  X(test_strict_auth_5_admin_update_keeps_verified) \
  X(test_strict_auth_5_client_update_privileges)    \
  X(test_strict_auth_5_link_provider)               \
  X(test_strict_auth_5_profile_values)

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
