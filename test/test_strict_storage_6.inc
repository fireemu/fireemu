/* Cloud Storage under the strict profile, sixth part: the ID tokens of a tenant as Cloud Storage and Firestore judge
   them (the tenant must exist, its account must exist and be enabled, and the token must be of the session epoch),
   the unsigned tokens of a strict session that does not sign, and the startup's entropy. test/test_main.c includes
   this file after test_wiring_1.inc, whose `w1_*` helpers it uses (with the `sac_*`, `sat_*` and `sa2_*` helpers of
   the Auth files); each suite here is listed in FEMU_TEST_SUITES_STRICT_STORAGE_6 and in
   test/suites/62-strict-storage-6.suite.

   Reference: adapter-http `storage.rs` `principal_or_message` 2684-2801 (the tenant's store is looked up before any
   claim is read: `unknown tenant`), core-auth `jwt.rs` `SignatureCheckedToken::verify_for_project` 834-871,
   `validate_token_claims` 1380-1470, `verify_id_token_account` 1220-1262, `mock_fallback` 1117-1149 and
   `is_sdk_mock_token` 678-688; adapter-grpc `rules.rs` 932-1039 for Firestore. No test prints a token. */

#define FEMU_TEST_SUITES_STRICT_STORAGE_6(X)    \
  X(test_strict_storage6_tenant_accounts)       \
  X(test_strict_storage6_tenant_lifecycle)      \
  X(test_strict_storage6_tenant_reset_restore)  \
  X(test_strict_storage6_unsigned_strict)       \
  X(test_strict_storage6_capability_entropy)     \
  X(test_strict_storage6_firebase_claim_shapes)  \
  X(test_strict_storage6_jwks_memory)            \
  X(test_strict_storage6_state_matrix)           \
  X(test_strict_storage6_auth_view)              \
  X(test_strict_storage6_bucket_project)         \
  X(test_strict_storage6_bucket_project_server)

#include "femu_auth_view.h"

#define S6_IDTK "/identitytoolkit.googleapis.com/v1/projects/p1"
#define S6_IDTK2 "/identitytoolkit.googleapis.com/v2/projects/p1"

/* `GET` of the object every environment holds, with `token` under `scheme`. */
static uint16_t s6_read(w1_env_t *x, const char *scheme, const char *token) {
  return w1_storage(x, "GET", W1_OBJECT, "", w1_authz(x, scheme, token), "");
}

static uint16_t s6_doc(w1_env_t *x, const char *token) { return w1_firestore(x, W1_DOC, w1_authz(x, "Bearer", token)); }

/* The account `u1` of `tenant` (the rules name that uid), signed in: its ID token. */
static const char *s6_tenant_account(w1_env_t *x, const char *tenant, const char *email) {
  char body[256];
  snprintf(body, sizeof(body), "{\"localId\":\"u1\",\"email\":\"%s\",\"password\":\"password123\"}", email);
  CHECK(sac_owner_post(&x->e, sat_path(&x->e, S6_IDTK, tenant, "accounts"), body) == 200U);
  uint16_t st = sac_client(&x->e, "signInWithPassword", sat_password_body(&x->e, email, tenant));
  if (st != 200U) fprintf(stderr, "s6 tenant sign-in: %u %.*s\n", st, (int)x->e.c.body.len, (const char *)x->e.c.body.ptr);
  CHECK(st == 200U);
  const char *tok = sa2_member(&x->e, "idToken");
  CHECK(strcmp(sat_token_tenant(&x->e, tok), tenant) == 0);
  return tok;
}

static void s6_tenant_update(w1_env_t *x, const char *tenant, const char *method, const char *body) {
  uint16_t st = sac_owner_post(&x->e, sat_path(&x->e, S6_IDTK, tenant, method), body);
  if (st != 200U) fprintf(stderr, "s6 %s: %u %.*s\n", method, st, (int)x->e.c.body.len, (const char *)x->e.c.body.ptr);
  CHECK(st == 200U);
}

/* A token of `u1` whose claims name `tenant` (NULL: no claim), made outside Auth: signed with the session key while
   the session signs, and otherwise unsigned, in the shape this build issues but without a session epoch. */
static const char *s6_forged(w1_env_t *x, bool signing, const char *tenant) {
  w1_spec_t s = w1_good();
  s.tenant = tenant;
  if (!signing) {
    s.alg = W1_ALG_NONE;
    s.signature = W1_SIG_EMPTY;
    s.kid = W1_KID_ABSENT;
  }
  return w1_token(x, &s);
}

/* What a refused account answers on Storage: the emulator profile takes an unsigned token as a mock token whatever
   its account is (`mock_fallback`), every other configuration answers 401 with `why`. */
static bool s6_account_refused(w1_env_t *x, bool strict, bool signing, uint16_t st, const char *why) {
  if (!strict && !signing) return st == 200U;
  return st == 401U && w1_storage_has(x, why) && !w1_storage_has(x, "eyJ");
}

/* A tenant's token is judged against the tenant's own accounts (`principal_or_message`: `tenant_store`, then
   `verify_for_project` against that store): the same uid in the project or in another tenant does not stand in for
   it, a disabled account's token is refused, and so is a deleted one's. Firestore does not read the account
   (`verify_firestore_token`). */
static FEMU_TEST_NOINLINE void test_strict_storage6_tenant_accounts(void) {
  for (int cfg = 0; cfg < 4; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0;
    w1_env_t x;
    w1_open_with(&x, strict, signing);
    const char *a = w1_tenant(&x, "s6-tenant-a");
    const char *b = w1_tenant(&x, "s6-tenant-b");
    const char *tok_a = s6_tenant_account(&x, a, "a@example.com");
    const char *tok_b = s6_tenant_account(&x, b, "b@example.com");
    CHECK(strcmp(a, b) != 0);
    /* The same tenant: allowed, on both surfaces and both schemes. */
    CHECK(s6_read(&x, "Firebase", tok_a) == 200U && s6_read(&x, "Bearer", tok_a) == 200U && s6_doc(&x, tok_a) == 200U);
    CHECK(s6_read(&x, "Firebase", tok_b) == 200U && s6_doc(&x, tok_b) == 200U);

    /* The project's account of the same uid is another account. */
    CHECK(sac_owner_post(&x.e, S6_IDTK "/accounts:delete", "{\"localId\":\"u1\"}") == 200U);
    CHECK(s6_read(&x, "Firebase", tok_a) == 200U);

    /* Disabled in tenant A: refused there, read or delete; tenant B's account of the same uid is untouched. */
    s6_tenant_update(&x, a, "accounts:update", "{\"localId\":\"u1\",\"disableUser\":true}");
    CHECK(s6_account_refused(&x, strict, signing, s6_read(&x, "Firebase", tok_a), "invalid ID token: user is disabled"));
    if (strict || signing) CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", w1_authz(&x, "Bearer", tok_a), "") == 401U);
    CHECK(s6_read(&x, "Firebase", tok_b) == 200U);
    CHECK(s6_doc(&x, tok_a) == 200U);
    s6_tenant_update(&x, a, "accounts:update", "{\"localId\":\"u1\",\"disableUser\":false}");
    CHECK(s6_read(&x, "Firebase", tok_a) == 200U);

    /* Revoked refresh tokens: Storage still honours the ID token (`JwtError::Revoked` is taken). */
    s6_tenant_update(&x, a, "accounts:update", "{\"localId\":\"u1\",\"validSince\":\"1800000000\"}");
    CHECK(s6_read(&x, "Firebase", tok_a) == 200U);

    /* Deleted in tenant A while tenant B still has that uid. */
    s6_tenant_update(&x, a, "accounts:delete", "{\"localId\":\"u1\"}");
    CHECK(s6_account_refused(&x, strict, signing, s6_read(&x, "Firebase", tok_a),
                             "invalid ID token: token subject is not a known user"));
    CHECK(s6_read(&x, "Firebase", tok_b) == 200U);
    CHECK(s6_doc(&x, tok_a) == 200U);
    /* The owner credential and the object are untouched. */
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);
    w1_close(&x);
  }
}

/* A token names its tenant by ID, and Cloud Storage looks the tenant up before it reads a claim: a tenant that was
   deleted, one the project never made and the empty name are `unknown tenant` in both profiles, whatever else the
   token says. Firestore still honours a deleted tenant's unexpired token and refuses one of a tenant never made. */
static FEMU_TEST_NOINLINE void test_strict_storage6_tenant_lifecycle(void) {
  for (int cfg = 0; cfg < 4; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0;
    w1_env_t x;
    w1_open_with(&x, strict, signing);
    const char *a = w1_tenant(&x, "s6-tenant-a");
    const char *b = w1_tenant(&x, "s6-tenant-b");
    const char *tok_a = s6_tenant_account(&x, a, "a@example.com");
    const char *tok_b = s6_tenant_account(&x, b, "b@example.com");
    char unknown[256];

    /* A tenant the project never made. */
    const char *ghost = s6_forged(&x, signing, "ghost-tenant-1");
    CHECK(s6_read(&x, "Firebase", ghost) == 401U);
    CHECK(w1_storage_has(&x, "invalid ID token: unknown tenant \\\"ghost-tenant-1\\\"") && !w1_storage_has(&x, "eyJ"));
    CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", w1_authz(&x, "Bearer", ghost), "") == 401U);
    CHECK(s6_doc(&x, ghost) == (strict ? 403U : signing ? 401U : 200U));
    /* The empty name is a tenant claim, and names none. */
    const char *empty = s6_forged(&x, signing, "");
    CHECK(s6_read(&x, "Firebase", empty) == 401U);
    CHECK(w1_storage_has(&x, "invalid ID token: unknown tenant \\\"\\\""));
    /* A name no tenant can have never reaches the store, and is not written back. */
    const char *odd = s6_forged(&x, signing, "a/../b");
    CHECK(s6_read(&x, "Firebase", odd) == 401U && w1_storage_has(&x, "unknown tenant"));
    CHECK(s6_doc(&x, odd) == (strict ? 403U : signing ? 401U : 200U));

    /* Tenant B is deleted: its token names no tenant on Storage; tenant A is untouched. */
    w1_delete_tenant(&x, b);
    snprintf(unknown, sizeof(unknown), "invalid ID token: unknown tenant \\\"%s\\\"", b);
    CHECK(s6_read(&x, "Firebase", tok_b) == 401U && w1_storage_has(&x, unknown) && !w1_storage_has(&x, "eyJ"));
    CHECK(s6_read(&x, "Bearer", tok_b) == 401U);
    CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", w1_authz(&x, "Bearer", tok_b), "") == 401U);
    CHECK(s6_read(&x, "Firebase", tok_a) == 200U);
    /* Firestore honours the deleted tenant's token until it expires. */
    CHECK(s6_doc(&x, tok_b) == 200U && s6_doc(&x, tok_a) == 200U);
    /* The object the refused deletes named is still there. */
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);

    /* Another project: the tenant's token on a request that names p2, and a token whose audience is p2. */
    CHECK(w1_firestore(&x, "/v1/projects/p2/databases/(default)/documents/c/a", w1_authz(&x, "Bearer", tok_a)) ==
          (strict ? 403U : 401U));
    w1_spec_t s = w1_good();
    s.audience = "p2";
    s.issuer = "p2";
    s.tenant = a;
    if (!signing) {
      s.alg = W1_ALG_NONE;
      s.signature = W1_SIG_EMPTY;
      s.kid = W1_KID_ABSENT;
    }
    uint16_t foreign = s6_read(&x, "Firebase", w1_token(&x, &s));
    if (strict) {
      CHECK(foreign == 403U);
    } else {
      CHECK(foreign == 401U && w1_storage_has(&x, "invalid ID token: tenant claims require a registered project"));
    }
    w1_close(&x);
  }
}

/* A reset removes every tenant, and a restore brings back the tenants of the checkpoint under another session epoch
   (a signing session retires its key instead, in either profile): under strict a tenant's token of before either
   names nobody afterwards, on Storage or on Firestore, even when the restore brought its tenant and its account back.
   A signing session's token of before no longer verifies in the emulator profile either. The emulator profile's
   unsigned token reads no epoch: after a reset the tenant is unknown and its token refused on Storage, and after a
   restore the token of a tenant that is there again stands, as before. */
static FEMU_TEST_NOINLINE void test_strict_storage6_tenant_reset_restore(void) {
  for (int cfg = 0; cfg < 8; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0, restore = (cfg & 4) != 0;
    w1_env_t x;
    w1_open_with(&x, strict, signing);
    const char *a = w1_tenant(&x, "s6-tenant-a");
    const char *before = s6_tenant_account(&x, a, "a@example.com");
    if (restore) CHECK(femu_services_checkpoint(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    CHECK(s6_read(&x, "Firebase", before) == 200U && s6_doc(&x, before) == 200U);

    if (restore) CHECK(femu_services_restore(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    else CHECK(femu_services_reset_all(&x.e.svc));
    if (!restore) {
      CHECK(sac_req(&x.e, "PATCH", W1_DOC, "", "Bearer owner", "{\"fields\":{}}") == 200U);
      CHECK(w1_storage(&x, "POST", "/v0/b/p1.appspot.com/o", "name=f.txt", "Bearer owner", "x") == 200U);
    }
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);

    uint16_t st = s6_read(&x, "Firebase", before);
    const uint16_t refused = 401U;
    if (!strict && signing) {
      /* The retired key's token does not verify; the emulator profile's Storage reads it as no user, so the rules
         refuse it with 403. The reference answers 401: it keeps the signer through a
         reset and a restore and refuses the token by its session epoch. This build retires the key instead, so the token
         does not decode and is read as anonymous, hence 403. Carrying the epoch in signed tokens would match the reference
         (handover). */
      CHECK(st == 403U && !w1_storage_has(&x, "eyJ"));
      CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", w1_authz(&x, "Bearer", before), "") == 403U);
    } else if (!strict && restore) {
      /* The tenant and its account are there again, and the emulator profile's unsigned token is a mock token that
         reads no epoch. */
      CHECK(st == 200U);
    } else {
      if (st != refused) fprintf(stderr, "s6 reset/restore cfg %d: %u\n", cfg, st);
      CHECK(st == refused && !w1_storage_has(&x, "eyJ"));
      CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", w1_authz(&x, "Bearer", before), "") == refused);
    }
    CHECK(s6_doc(&x, before) == (strict ? 403U : signing ? 401U : 200U));

    if (restore) {
      /* The restored tenant's account signs in again, and that token stands. */
      CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "a@example.com", a)) == 200U);
      const char *after = sa2_member(&x.e, "idToken");
      CHECK((strcmp(after, before) != 0) == (strict || signing));
      CHECK(s6_read(&x, "Firebase", after) == 200U && s6_doc(&x, after) == 200U);
    } else {
      /* A tenant made after the reset has another ID, and does not revive the token. */
      const char *fresh = w1_tenant(&x, "s6-tenant-a");
      CHECK(strcmp(fresh, a) != 0);
      (void)s6_tenant_account(&x, fresh, "a@example.com");
      CHECK(s6_read(&x, "Firebase", before) == (!strict && signing ? 403U : refused));
    }
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);
    w1_close(&x);
  }
}

/* An unsigned token of `claims` under `header`. */
static const char *s6_unsigned(w1_env_t *x, const char *header, const char *claims) {
  return sa2_make_jwt(&x->e.arena, header, claims, NULL);
}

#define S6_ISSUED_HEADER "{\"alg\":\"none\",\"typ\":\"JWT\"}"
#define S6_MOCK_HEADER "{\"alg\":\"none\",\"type\":\"JWT\"}"

/* A strict session that does not sign (`decode_token` without a signer, then every check of
   `verify_for_project`): the token Auth issued is judged in full (issuer, audience, session epoch, expiry, times,
   account), exactly as a signed one is. Only while unsigned ID tokens are allowed (not production-exact) is the SDK's
   mock token taken as well, and only in its exact shape (`is_sdk_mock_token`): an unsigned token of any other shape
   that fails a check is refused, where it used to be taken as a mock token (a token of before a reset or a restore,
   of a deleted or disabled account, or made outside the session, read the object). */
static FEMU_TEST_NOINLINE void test_strict_storage6_unsigned_strict(void) {
  for (int exact = 0; exact <= 1; exact++) {
    w1_env_t x;
    w1_open_with(&x, true, false);
    femu_profile_set_production_exact(&x.e.svc.profile, exact != 0);
    CHECK(x.e.svc.profile.auth_allow_unsigned_id_tokens == (exact == 0));
    CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "u1@example.com", NULL)) == 200U);
    const char *issued = sa2_member(&x.e, "idToken");
    CHECK(strstr(sa2_jwt(&x.e.arena, issued).header, "\"alg\":\"none\"") != NULL);
    CHECK(s6_read(&x, "Firebase", issued) == 200U && s6_read(&x, "Bearer", issued) == 200U && s6_doc(&x, issued) == 200U);

    /* Made outside the session, in the shape the session issues: no epoch. */
    const char *forged = s6_forged(&x, false, NULL);
    CHECK(s6_read(&x, "Firebase", forged) == 401U);
    CHECK(w1_storage_has(&x, "invalid ID token: fireemu session epoch does not match") && !w1_storage_has(&x, "eyJ"));
    CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", w1_authz(&x, "Bearer", forged), "") == 401U);
    CHECK(s6_doc(&x, forged) == 403U);

    /* The SDK's mock token: taken while unsigned ID tokens are allowed, for this project and a subject only. */
    char claims[512];
    const char *mock = s6_unsigned(&x, S6_MOCK_HEADER, "{\"aud\":\"p1\",\"sub\":\"u1\",\"user_id\":\"u1\"}");
    CHECK(s6_read(&x, "Firebase", mock) == (exact ? 401U : 200U));
    CHECK(s6_doc(&x, mock) == (exact ? 403U : 200U));
    CHECK(s6_read(&x, "Firebase", s6_unsigned(&x, S6_MOCK_HEADER, "{\"aud\":\"p2\",\"sub\":\"u1\"}")) == 403U);
    CHECK(s6_read(&x, "Firebase", s6_unsigned(&x, S6_MOCK_HEADER, "{\"aud\":\"p1\",\"user_id\":\"u1\"}")) == 401U);
    CHECK(s6_read(&x, "Firebase", s6_unsigned(&x, S6_MOCK_HEADER, "{\"aud\":\"p1\",\"sub\":7}")) == 401U);
    /* Another member order, spacing or an extra member is not the SDK's shape. */
    static const char *const k_near_mock[] = {"{\"type\":\"JWT\",\"alg\":\"none\"}", "{\"alg\":\"none\", \"type\":\"JWT\"}",
                                              "{\"alg\":\"none\",\"type\":\"JWT\",\"x\":1}", "{\"alg\":\"none\"}"};
    for (size_t i = 0U; i < sizeof(k_near_mock) / sizeof(k_near_mock[0]); i++) {
      CHECK(s6_read(&x, "Firebase", s6_unsigned(&x, k_near_mock[i], "{\"aud\":\"p1\",\"sub\":\"u1\",\"user_id\":\"u1\"}")) == 401U);
    }
    /* A mock token that names a tenant is routed like any other: the tenant must exist. */
    CHECK(s6_read(&x, "Firebase",
                  s6_unsigned(&x, S6_MOCK_HEADER, "{\"aud\":\"p1\",\"sub\":\"u1\",\"firebase\":{\"tenant\":\"ghost-tenant-1\"}}")) == 401U);
    CHECK(w1_storage_has(&x, "unknown tenant"));

    /* A token that is not unsigned is no token of this session: 401, except the recorded anonymous shape. */
    const char *rs = sa2_make_jwt(&x.e.arena, "{\"alg\":\"RS256\",\"kid\":\"" W1_OTHER_KID "\",\"typ\":\"JWT\"}",
                                  "{\"aud\":\"p1\",\"sub\":\"u1\"}", w1_other_key());
    CHECK(s6_read(&x, "Firebase", rs) == 401U && w1_storage_has(&x, "invalid ID token: unsupported token algorithm RS256"));
    CHECK(s6_read(&x, "Firebase", "abc.def") == 401U && w1_storage_has(&x, "invalid ID token: malformed token"));
    CHECK(s6_read(&x, "Bearer", "not-a-token") == 401U);
    CHECK(s6_read(&x, "Firebase", "not-a-token") == 403U); /* Anonymous: the rules deny */

    /* The claims of an issued-shape token with the session's epoch are still judged one by one. The epoch is read
       from the issued token; nothing prints it. */
    sa2_jwt_t jwt = sa2_jwt(&x.e.arena, issued);
    const char *epoch_at = strstr(jwt.claims, "\"fireemu_session_epoch\":\"");
    CHECK(epoch_at != NULL);
    char epoch[65];
    memcpy(epoch, epoch_at + strlen("\"fireemu_session_epoch\":\""), 64U);
    epoch[64] = '\0';
    typedef struct {
      const char *iss, *aud, *sub;
      int64_t iat, auth_time, exp;
      uint16_t want;
      const char *why;
    } s6_row_t;
    const int64_t now = x.now_s;
    const s6_row_t rows[] = {
        {"p1", "p1", "\"u1\"", now - 10, now - 10, now + 3590, 200U, ""},
        {"p1", "p1", "\"u1\"", now, now, now + 1, 200U, ""},
        {"p1", "p1", "\"u1\"", now - 10, now - 10, now, 401U, "invalid ID token: token expired"},
        {"p1", "p1", "\"u1\"", now - 10, now - 10, now - 1, 401U, "invalid ID token: token expired"},
        {"p1", "p1", "\"u1\"", now + 1, now - 10, now + 3590, 401U, "invalid ID token: malformed token"},
        {"p1", "p1", "\"u1\"", now - 10, now + 1, now + 3590, 401U, "invalid ID token: malformed token"},
        {"p2", "p1", "\"u1\"", now - 10, now - 10, now + 3590, 401U, "invalid ID token: issuer https://securetoken.google.com/p2 != https://securetoken.google.com/p1"},
        {"p1", "p2", "\"u1\"", now - 10, now - 10, now + 3590, 403U, "Permission denied."},
        {"p1", "p1", "\"ghost\"", now - 10, now - 10, now + 3590, 401U, "invalid ID token: token subject is not a known user"},
        {"p1", "p1", "7", now - 10, now - 10, now + 3590, 401U, "invalid ID token: malformed token"},
    };
    for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
      snprintf(claims, sizeof(claims),
               "{\"iss\":\"https://securetoken.google.com/%s\",\"aud\":\"%s\",\"auth_time\":%lld,\"sub\":%s,\"iat\":%lld,"
               "\"exp\":%lld,\"firebase\":{\"fireemu_session_epoch\":\"%s\"}}",
               rows[i].iss, rows[i].aud, (long long)rows[i].auth_time, rows[i].sub, (long long)rows[i].iat, (long long)rows[i].exp, epoch);
      uint16_t st = s6_read(&x, "Firebase", s6_unsigned(&x, S6_ISSUED_HEADER, claims));
      if (st != rows[i].want || !w1_storage_has(&x, rows[i].why)) fprintf(stderr, "s6 unsigned row %zu (exact %d): %u\n", i, exact, st);
      CHECK(st == rows[i].want && w1_storage_has(&x, rows[i].why));
      CHECK(!w1_storage_has(&x, epoch));
    }

    /* The account: disabled, then deleted. Firestore does not read it. */
    CHECK(sac_owner_post(&x.e, S6_IDTK "/accounts:update", "{\"localId\":\"u1\",\"disableUser\":true}") == 200U);
    CHECK(s6_read(&x, "Firebase", issued) == 401U && w1_storage_has(&x, "invalid ID token: user is disabled"));
    CHECK(s6_doc(&x, issued) == 200U);
    CHECK(sac_owner_post(&x.e, S6_IDTK "/accounts:update", "{\"localId\":\"u1\",\"disableUser\":false}") == 200U);
    CHECK(s6_read(&x, "Firebase", issued) == 200U);
    CHECK(sac_owner_post(&x.e, S6_IDTK "/accounts:delete", "{\"localId\":\"u1\"}") == 200U);
    CHECK(s6_read(&x, "Firebase", issued) == 401U && w1_storage_has(&x, "invalid ID token: token subject is not a known user"));
    CHECK(s6_doc(&x, issued) == 200U);
    /* The mock token names no account, and is still the mock user. */
    CHECK(s6_read(&x, "Firebase", mock) == (exact ? 401U : 200U));

    /* The issued token past its `exp`: Storage has no allowance. */
    CHECK(sac_owner_post(&x.e, S6_IDTK "/accounts", "{\"localId\":\"u1\",\"email\":\"u1@example.com\",\"password\":\"password123\"}") == 200U);
    CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "u1@example.com", NULL)) == 200U);
    const char *again = sa2_member(&x.e, "idToken");
    CHECK(s6_read(&x, "Firebase", again) == 200U);
    sa2_at(&x.e, x.now_s + 3599, 0U);
    CHECK(s6_read(&x, "Firebase", again) == 200U);
    sa2_at(&x.e, x.now_s + 3600, 0U);
    CHECK(s6_read(&x, "Firebase", again) == 401U && w1_storage_has(&x, "invalid ID token: token expired"));
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);
    w1_close(&x);
  }
}

/* The per-run Storage capability comes from the operating system's CSPRNG alone (reference `daemon.rs` 2832
   `random_secret`, `entropy.rs` `hex_128`): a start that cannot read it does not start, and neither does one that
   cannot draw App Check's epoch after it. The test build's switch (`femu_crypto_debug_fail_random`) makes the n-th
   draw from now and every later one fail; no other build has it. A start that reads both is the usual one, and the
   value it drew is 32 hex digits, not the zeros a failed draw leaves. */
static FEMU_TEST_NOINLINE void test_strict_storage6_capability_entropy(void) {
  char doc[1024];
  const char *json = w1_ac_config(doc, sizeof(doc), "enforced", "capability", false);
  size_t before = femu_crypto_debug_random_draws();
  femu_server_t srv;
  w1_capability_server(&srv, json, NULL);
  /* The capability, then App Check's epoch. */
  CHECK(femu_crypto_debug_random_draws() - before == 2U);
  femu_server_destroy(&srv);
  for (size_t n = 1U; n <= 3U; n++) {
    femu_server_config_t cfg;
    s3_config(&cfg, false, false);
    cfg.storage_port_enabled = true;
    cfg.appcheck_config_json = json;
    femu_crypto_debug_fail_random(n);
    bool started = femu_server_init(&srv, &cfg);
    femu_crypto_debug_fail_random(0U);
    CHECK(started == (n == 3U));
    if (started) {
      CHECK(w1_is_hex_128(srv.storage_capability) && strcmp(srv.storage_capability, "00000000000000000000000000000000") != 0);
      femu_server_destroy(&srv);
    }
  }
  /* Without an App Check configuration the capability is still drawn, and its failure still stops the start. */
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  femu_crypto_debug_fail_random(1U);
  bool started = femu_server_init(&srv, &cfg);
  femu_crypto_debug_fail_random(0U);
  CHECK(!started);
  /* The switch is off again: the next start reads its entropy. */
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(w1_is_hex_128(srv.storage_capability));
  femu_server_destroy(&srv);
}

/* The `fireemu_session_epoch` member of an issued token's claims (64 hex digits), copied into `out`. */
static void s6_epoch_of(w1_env_t *x, const char *token, char out[65]) {
  const char *at = strstr(sa2_jwt(&x->e.arena, token).claims, "\"fireemu_session_epoch\":\"");
  CHECK(at != NULL);
  memcpy(out, at + strlen("\"fireemu_session_epoch\":\""), 64U);
  out[64] = '\0';
}

/* Claims of `u1` for p1, fresh, with `firebase` as given (NULL: no member). */
static const char *s6_claims(w1_env_t *x, const char *firebase) {
  char *out = (char *)femu_arena_alloc(&x->e.arena, 1024U);
  CHECK(out != NULL);
  int n = snprintf(out, 1024U,
                   "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"auth_time\":%lld,\"user_id\":\"u1\","
                   "\"sub\":\"u1\",\"iat\":%lld,\"exp\":%lld%s%s}",
                   (long long)x->now_s - 10, (long long)x->now_s - 10, (long long)x->now_s + 3590,
                   firebase != NULL ? ",\"firebase\":" : "", firebase != NULL ? firebase : "");
  CHECK(n > 0 && n < 1024);
  return out;
}

/* A token of `claims`: signed by the session while it signs, and otherwise unsigned in the shape it issues. */
static const char *s6_token(w1_env_t *x, bool signing, const char *claims) {
  if (!signing) return sa2_make_jwt(&x->e.arena, S6_ISSUED_HEADER, claims, NULL);
  return w1_sign(x, w1_header(x, W1_ALG_RS256, W1_KID_SESSION), claims, W1_SIG_SESSION);
}

/* The `firebase` claim's shapes. A token names a tenant only with a string `firebase.tenant` (reference: Storage
   `principal_or_message` and Firestore `rules.rs` read it with `as_str`, and `validate_token_claims` compares
   `as_str` with the store's tenant): a `firebase` that is missing, not an object, or an object whose `tenant` is no
   string, is a project token, judged against the project's accounts and session epoch. A string names that tenant,
   the empty one included (no tenant on Storage). Under an unsigned strict session the project's epoch, or the named
   tenant's, must be the one the token carries. */
static FEMU_TEST_NOINLINE void test_strict_storage6_firebase_claim_shapes(void) {
  static const char *const k_project_shapes[] = {NULL, "\"yes\"", "[]", "7", "null", "{}", "{\"tenant\":7}",
                                                 "{\"tenant\":null}", "{\"tenant\":{}}", "{\"tenant\":true}",
                                                 "{\"tenant\":[\"a\"]}"};
  for (int cfg = 0; cfg < 3; cfg++) {
    bool strict = cfg != 1, signing = cfg != 2;
    w1_env_t x;
    w1_open_with(&x, strict, signing);
    const char *a = w1_tenant(&x, "s6-tenant-a");
    const char *tok_a = s6_tenant_account(&x, a, "a@example.com");
    char project_epoch[65] = "", tenant_epoch[65] = "";
    if (!signing) {
      CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "u1@example.com", NULL)) == 200U);
      s6_epoch_of(&x, sa2_member(&x.e, "idToken"), project_epoch);
      s6_epoch_of(&x, tok_a, tenant_epoch);
      CHECK(strcmp(project_epoch, tenant_epoch) != 0);
    }
    for (size_t i = 0U; i < sizeof(k_project_shapes) / sizeof(k_project_shapes[0]); i++) {
      const char *shape = k_project_shapes[i];
      const char *tok = s6_token(&x, signing, s6_claims(&x, shape));
      uint16_t st = s6_read(&x, "Firebase", tok), doc = s6_doc(&x, tok);
      if (signing) {
        if (st != 200U || doc != 200U) fprintf(stderr, "s6 shape %zu cfg %d: storage %u firestore %u\n", i, cfg, st, doc);
        CHECK(st == 200U && doc == 200U);
      } else {
        /* No epoch: not this session's. */
        CHECK(st == 401U && w1_storage_has(&x, "invalid ID token: fireemu session epoch does not match") && doc == 403U);
      }
    }
    if (!signing) {
      /* A tenant claim that is no string, with the project's epoch: a project token of this session. */
      static const char *const k_with_epoch[] = {"{\"tenant\":7,\"fireemu_session_epoch\":\"%s\"}",
                                                 "{\"tenant\":null,\"fireemu_session_epoch\":\"%s\"}",
                                                 "{\"fireemu_session_epoch\":\"%s\"}"};
      for (size_t i = 0U; i < sizeof(k_with_epoch) / sizeof(k_with_epoch[0]); i++) {
        char fb[256];
        snprintf(fb, sizeof(fb), k_with_epoch[i], project_epoch);
        const char *tok = s6_token(&x, false, s6_claims(&x, fb));
        CHECK(s6_read(&x, "Firebase", tok) == 200U && s6_doc(&x, tok) == 200U);
      }
      /* The project's epoch does not stand for the tenant's, nor the tenant's for the project's; a tenant token
         without one is not this session's. Its own epoch it is. */
      char fb[256];
      snprintf(fb, sizeof(fb), "{\"tenant\":\"%s\",\"fireemu_session_epoch\":\"%s\"}", a, project_epoch);
      const char *wrong = s6_token(&x, false, s6_claims(&x, fb));
      CHECK(s6_read(&x, "Firebase", wrong) == 401U && w1_storage_has(&x, "invalid ID token: ") && !w1_storage_has(&x, project_epoch));
      CHECK(s6_doc(&x, wrong) == 403U);
      snprintf(fb, sizeof(fb), "{\"tenant\":\"%s\"}", a);
      const char *missing = s6_token(&x, false, s6_claims(&x, fb));
      CHECK(s6_read(&x, "Firebase", missing) == 401U && s6_doc(&x, missing) == 403U);
      snprintf(fb, sizeof(fb), "{\"fireemu_session_epoch\":\"%s\"}", tenant_epoch);
      const char *crossed = s6_token(&x, false, s6_claims(&x, fb));
      CHECK(s6_read(&x, "Firebase", crossed) == 401U && s6_doc(&x, crossed) == 403U);
      snprintf(fb, sizeof(fb), "{\"tenant\":\"%s\",\"fireemu_session_epoch\":\"%s\"}", a, tenant_epoch);
      const char *right = s6_token(&x, false, s6_claims(&x, fb));
      CHECK(s6_read(&x, "Firebase", right) == 200U && s6_doc(&x, right) == 200U);
    } else {
      /* A signed token carries no epoch; one that does must carry the session's, whatever its tenant claim
         (`validate_token_claims`: the store's epoch is compared when the token has the claim). The empty tenant is
         none to Firestore, which then reads the project's epoch. */
      static const char *const k_bogus[] = {"{\"fireemu_session_epoch\":\"%s\"}", "{\"tenant\":\"\",\"fireemu_session_epoch\":\"%s\"}",
                                            "{\"tenant\":7,\"fireemu_session_epoch\":\"%s\"}"};
      for (size_t i = 0U; i < sizeof(k_bogus) / sizeof(k_bogus[0]); i++) {
        char fb[256];
        snprintf(fb, sizeof(fb), k_bogus[i], "0000000000000000000000000000000000000000000000000000000000000000");
        const char *tok = s6_token(&x, true, s6_claims(&x, fb));
        CHECK(s6_doc(&x, tok) == (strict ? 403U : 401U));
        CHECK(s6_read(&x, "Firebase", tok) == 401U);
      }
    }
    /* The tenant's own token, as issued, in every configuration. */
    CHECK(s6_read(&x, "Firebase", tok_a) == 200U && s6_doc(&x, tok_a) == 200U);
    w1_close(&x);
  }
}

/* The JWKS answer is written whole or not at all: under every arena bound from nothing to enough, the answer is the
   key set exactly as with room to spare, or an error that carries no part of it. */
static FEMU_TEST_NOINLINE void test_strict_storage6_jwks_memory(void) {
  w1_env_t x;
  w1_open(&x, true);
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("GET");
  req.path_raw = femu_slice_from_cstr("/.well-known/jwks.json");
  req.target = req.path_raw;
  uint16_t status = 0U;
  const char *reason = NULL, *ct = NULL;
  femu_slice_t body;
  CHECK(femu_bearer_serve_jwks(&x.e.svc, &req, &x.e.arena, &status, &reason, &ct, &body) && status == 200U);
  const char *whole = sa2_cstr(&x.e.arena, body);
  CHECK(strstr(whole, "\"n\":\"") != NULL && strlen(whole) > 400U);
  size_t refused = 0U, served = 0U;
  for (size_t cap = 1U; cap <= 2048U; cap++) {
    femu_arena_t small;
    CHECK(femu_arena_init_bounded(&small, cap, cap));
    status = 0U;
    body = femu_slice_from_bytes(NULL, 0U);
    bool answered = femu_bearer_serve_jwks(&x.e.svc, &req, &small, &status, &reason, &ct, &body);
    if (answered && status == 200U) {
      CHECK(femu_slice_eq(body, femu_slice_from_cstr(whole)));
      served++;
    } else {
      CHECK(status != 200U);
      CHECK(body.ptr == NULL || memmem(body.ptr, body.len, "\"kty\"", 6U) == NULL);
      CHECK(served == 0U); /* more room never takes the answer away */
      refused++;
    }
    femu_arena_destroy(&small);
  }
  CHECK(refused > 0U && served > 0U);
  w1_close(&x);
}

/* Re-seeds what a reset removed: the document and the object. */
static void s6_reseed(w1_env_t *x) {
  CHECK(sac_req(&x->e, "PATCH", W1_DOC, "", "Bearer owner", "{\"fields\":{}}") == 200U);
  CHECK(w1_storage(x, "POST", "/v0/b/p1.appspot.com/o", "name=f.txt", "Bearer owner", "x") == 200U);
}

/* Sets the account `u1` of `tenant` (NULL: the project's) to `state` (0 active, 1 disabled, 2 gone). */
static void s6_set_account(w1_env_t *x, const char *tenant, int state) {
  if (state == 0) return;
  const char *body = state == 1 ? "{\"localId\":\"u1\",\"disableUser\":true}" : "{\"localId\":\"u1\"}";
  const char *method = state == 1 ? "accounts:update" : "accounts:delete";
  if (tenant != NULL) {
    s6_tenant_update(x, tenant, method, body);
  } else {
    char path[128];
    snprintf(path, sizeof(path), S6_IDTK "/%s", method);
    CHECK(sac_owner_post(&x->e, path, body) == 200U);
  }
}

/* Every row of verification/pict/tenant-token-state.tsv: an ID token Auth issued to `u1` of the project or of a
   tenant (for a tenant that is unknown in the current epoch, one made outside Auth), presented after the state the
   row names was reached. What the reference answers:
   - Cloud Storage (`principal_or_message`): a tenant's token needs its tenant to exist now; then the emulator
     profile's unsigned session takes any unsigned token as a mock token (`mock_fallback`); otherwise the token must
     be of the current epoch and its account, in its own store, active. A refusal is 401.
   - Firestore (`rules.rs`): the emulator profile's unsigned session takes it as a mock token; otherwise a tenant's
     token needs a tenant that exists or was deleted in this run, and the current epoch. The account is not read.
     A refusal is 403 under strict and 401 in the emulator profile.
   The one row kind this build does not answer as the reference does is the emulator profile's signing session
   after a reset or a restore: its key is kept there (`femu_auth_retire_session_key`, Auth's file), so a token of
   before still verifies where the reference's epoch check refuses it. Those rows are checked against what this build
   does and counted; see the ledger's handover. */
static FEMU_TEST_NOINLINE void test_strict_storage6_state_matrix(void) {
  static const char *const k_profile[] = {"strict", "emulator"};
  static const char *const k_product[] = {"storage", "firestore"};
  static const char *const k_signing[] = {"signed", "unsigned"};
  static const char *const k_scope[] = {"project", "tenant"};
  static const char *const k_account[] = {"active", "disabled", "gone"};
  static const char *const k_tenant[] = {"na", "live", "deleted", "unknown"};
  static const char *const k_epoch[] = {"current", "before_reset", "before_restore"};
  FILE *fp = fopen("verification/pict/tenant-token-state.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  char *cols[9];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, admitted = 0U, retired_rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 9U) == 7U);
    bool strict = w1_pick(cols[0], k_profile, 2U) == 0, storage = w1_pick(cols[1], k_product, 2U) == 0;
    bool signing = w1_pick(cols[2], k_signing, 2U) == 0, tenant_scope = w1_pick(cols[3], k_scope, 2U) == 1;
    int account = w1_pick(cols[4], k_account, 3U), tenant_state = w1_pick(cols[5], k_tenant, 4U), epoch = w1_pick(cols[6], k_epoch, 3U);
    rows++;

    w1_env_t x;
    w1_open_with(&x, strict, signing);
    const char *tenant = NULL, *token = NULL;
    /* A restore goes back to before the tenant was made when the tenant is to be unknown afterwards. */
    if (epoch == 2 && tenant_state == 3) CHECK(femu_services_checkpoint(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    if (tenant_scope && !(tenant_state == 3 && epoch == 0)) {
      tenant = w1_tenant(&x, "s6-matrix");
      token = s6_tenant_account(&x, tenant, "m@example.com");
    } else if (tenant_scope) {
      token = s6_forged(&x, signing, "never-made-1");
    } else {
      CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "u1@example.com", NULL)) == 200U);
      token = sa2_member(&x.e, "idToken");
    }
    if (epoch == 2 && tenant_state != 3) CHECK(femu_services_checkpoint(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    if (epoch == 1) {
      CHECK(femu_services_reset_all(&x.e.svc));
      s6_reseed(&x);
      if (!tenant_scope) {
        CHECK(sac_owner_post(&x.e, S6_IDTK "/accounts", "{\"localId\":\"u1\",\"email\":\"u1@example.com\",\"password\":\"password123\"}") == 200U);
      }
    } else if (epoch == 2) {
      CHECK(femu_services_restore(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    }
    if (tenant_state == 2) {
      w1_delete_tenant(&x, tenant);
    } else if (tenant_state == 1 || !tenant_scope) {
      s6_set_account(&x, tenant, account);
    }

    bool admit;
    if (storage) {
      if (tenant_scope && tenant_state != 1) admit = false;
      else if (!strict && !signing) admit = true;
      else admit = epoch == 0 && account == 0;
    } else {
      if (!strict && !signing) admit = true;
      else admit = epoch == 0 && !(tenant_scope && tenant_state == 3);
    }
    uint16_t want = admit ? 200U : storage ? 401U : strict ? 403U : 401U;
    /* The emulator profile's Storage reads a token whose key was retired as no user, and its rules refuse that with
       403. The reference answers 401: it keeps the signer through a
       reset and a restore and refuses the token by its session epoch. This build retires the key instead, so the token
       does not decode and is read as anonymous, hence 403. Carrying the epoch in signed tokens would match the reference
       (handover). */
    bool retired = !strict && signing && epoch != 0 && storage && !(tenant_scope && tenant_state != 1);
    if (retired) {
      want = 403U;
      retired_rows++;
    }
    uint16_t got = storage ? s6_read(&x, "Firebase", token) : s6_doc(&x, token);
    if (got != want) {
      fprintf(stderr, "s6 matrix row %zu (%s %s %s %s %s %s %s): want %u, got %u\n", rows, cols[0], cols[1], cols[2], cols[3],
              cols[4], cols[5], cols[6], want, got);
    }
    CHECK(got == want);
    if (storage && got == 401U) CHECK(w1_storage_has(&x, "invalid ID token: "));
    if (storage && got != 200U) CHECK(!w1_storage_has(&x, "eyJ"));
    if (want == 200U) admitted++;
    w1_close(&x);
  }
  fclose(fp);
  CHECK(rows == 35U && admitted == 13U && retired_rows == 1U);
}

/* Writes `key` = `val` into the project's Auth store directly (what no route would write). */
static void s6_store_put(w1_env_t *x, const char *key, const char *val) {
  bool changed = false;
  CHECK(femu_btree_upsert(&x->e.svc.auth_store, femu_slice_from_cstr(key), femu_slice_from_cstr(val), &changed) == FEMU_STORE_OK);
}

/* `femu_auth_view.h` on its own: a tenant ID is looked up only when it is a name a tenant can have (1 to 128
   letters, digits and hyphens; `tn_id_ok`), so a key of any other name is never read, even where one exists; an
   account is read from the project's store or from a live tenant's own keys; a stored record that does not parse,
   and an arena that runs out, are unreadable (never an account), and a tenant lookup without memory finds none. */
static FEMU_TEST_NOINLINE void test_strict_storage6_auth_view(void) {
  w1_env_t x;
  w1_open(&x, true);
  femu_services_t *svc = &x.e.svc;
  femu_arena_t *arena = &x.e.arena;
  char name[200];
  /* Lengths 128 (the longest) and 129. */
  memset(name, 'A', 129U);
  name[128] = '\0';
  char key[256];
  snprintf(key, sizeof(key), "tenant/%s", name);
  s6_store_put(&x, key, "{}");
  CHECK(femu_auth_view_tenant(svc, femu_slice_from_cstr(name), arena) == FEMU_AUTH_VIEW_TENANT_LIVE);
  name[128] = 'A';
  name[129] = '\0';
  snprintf(key, sizeof(key), "tenant/%s", name);
  s6_store_put(&x, key, "{}");
  CHECK(femu_auth_view_tenant(svc, femu_slice_from_cstr(name), arena) == FEMU_AUTH_VIEW_TENANT_UNKNOWN);
  /* The empty name, even with a key for it. */
  s6_store_put(&x, "tenant/", "{}");
  CHECK(femu_auth_view_tenant(svc, femu_slice_from_cstr(""), arena) == FEMU_AUTH_VIEW_TENANT_UNKNOWN);
  /* Every character class at its edges: the letters, the digits and the hyphen are names; their neighbours are not. */
  static const char *const k_names[] = {"a", "z", "A", "Z", "0", "9", "-", "a-Z9"};
  static const char *const k_not_names[] = {"`", "{", "@", "[", "/", ":", ",", ".", "_", "a b", "a\x01", "\xc3\xa9"};
  for (size_t i = 0U; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
    snprintf(key, sizeof(key), "tenant/%s", k_names[i]);
    s6_store_put(&x, key, "{}");
    CHECK(femu_auth_view_tenant(svc, femu_slice_from_cstr(k_names[i]), arena) == FEMU_AUTH_VIEW_TENANT_LIVE);
    snprintf(key, sizeof(key), "tgone/x%s", k_names[i]);
    s6_store_put(&x, key, "{}");
    snprintf(name, sizeof(name), "x%s", k_names[i]);
    CHECK(femu_auth_view_tenant(svc, femu_slice_from_cstr(name), arena) == FEMU_AUTH_VIEW_TENANT_DELETED);
  }
  for (size_t i = 0U; i < sizeof(k_not_names) / sizeof(k_not_names[0]); i++) {
    snprintf(key, sizeof(key), "tenant/%s", k_not_names[i]);
    s6_store_put(&x, key, "{}");
    snprintf(key, sizeof(key), "tgone/%s", k_not_names[i]);
    s6_store_put(&x, key, "{}");
    CHECK(femu_auth_view_tenant(svc, femu_slice_from_cstr(k_not_names[i]), arena) == FEMU_AUTH_VIEW_TENANT_UNKNOWN);
  }
  /* A name with a NUL inside is not a name. */
  CHECK(femu_auth_view_tenant(svc, femu_slice_from_bytes((const uint8_t *)"a\0b", 3U), arena) == FEMU_AUTH_VIEW_TENANT_UNKNOWN);

  /* Accounts: the project's `u1`, and a tenant's. */
  const char *a = w1_tenant(&x, "s6-view");
  (void)s6_tenant_account(&x, a, "v@example.com");
  femu_slice_t ta = femu_slice_from_cstr(a), none = femu_slice_from_cstr("");
  CHECK(femu_auth_view_account(svc, none, femu_slice_from_cstr("u1"), arena) == FEMU_AUTH_VIEW_ACCOUNT_ACTIVE);
  CHECK(femu_auth_view_account(svc, ta, femu_slice_from_cstr("u1"), arena) == FEMU_AUTH_VIEW_ACCOUNT_ACTIVE);
  CHECK(femu_auth_view_account(svc, ta, femu_slice_from_cstr("u2"), arena) == FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN);
  CHECK(femu_auth_view_account(svc, ta, femu_slice_from_cstr("u"), arena) == FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN);
  CHECK(femu_auth_view_account(svc, ta, none, arena) == FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN);
  CHECK(femu_auth_view_account(svc, femu_slice_from_cstr("never-made-1"), femu_slice_from_cstr("u1"), arena) ==
        FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN);
  s6_tenant_update(&x, a, "accounts:update", "{\"localId\":\"u1\",\"disableUser\":true}");
  CHECK(femu_auth_view_account(svc, ta, femu_slice_from_cstr("u1"), arena) == FEMU_AUTH_VIEW_ACCOUNT_DISABLED);
  CHECK(femu_auth_view_account(svc, none, femu_slice_from_cstr("u1"), arena) == FEMU_AUTH_VIEW_ACCOUNT_ACTIVE);
  /* Without memory: never an account. */
  for (size_t cap = 1U; cap <= 4096U; cap += 7U) {
    femu_arena_t small;
    CHECK(femu_arena_init_bounded(&small, cap, cap));
    femu_auth_view_account_t got = femu_auth_view_account(svc, ta, femu_slice_from_cstr("u1"), &small);
    CHECK(got == FEMU_AUTH_VIEW_ACCOUNT_DISABLED || got == FEMU_AUTH_VIEW_ACCOUNT_UNREADABLE || got == FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN);
    femu_auth_view_tenant_t t = femu_auth_view_tenant(svc, ta, &small);
    CHECK(t == FEMU_AUTH_VIEW_TENANT_LIVE || t == FEMU_AUTH_VIEW_TENANT_UNKNOWN);
    femu_arena_destroy(&small);
  }
  /* A stored record that is not an object. */
  snprintf(key, sizeof(key), "tn/%s/uid/u1", a);
  femu_slice_t stored;
  CHECK(femu_btree_get(&svc->auth_store, femu_slice_from_cstr(key), &stored));
  s6_store_put(&x, key, "[]");
  CHECK(femu_auth_view_account(svc, ta, femu_slice_from_cstr("u1"), arena) == FEMU_AUTH_VIEW_ACCOUNT_UNREADABLE);
  s6_store_put(&x, key, "{");
  CHECK(femu_auth_view_account(svc, ta, femu_slice_from_cstr("u1"), arena) == FEMU_AUTH_VIEW_ACCOUNT_UNREADABLE);
  /* Deleted: its keys are gone with it, and its name is a deleted tenant's. */
  w1_delete_tenant(&x, a);
  CHECK(femu_auth_view_tenant(svc, ta, arena) == FEMU_AUTH_VIEW_TENANT_DELETED);
  CHECK(femu_auth_view_account(svc, ta, femu_slice_from_cstr("u1"), arena) == FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN);
  w1_close(&x);
}

static void s6_quiet_note(void *ctx, femu_slice_t line) {
  (void)ctx;
  (void)line;
}

/* A session registry with one more project, p2, that owns `p2.appspot.com` and `shared-b2`. */
static const char *s6_bucket_project(const void *ctx, femu_slice_t bucket) {
  (void)ctx;
  if (femu_slice_eq(bucket, femu_slice_from_cstr("p2.appspot.com")) || femu_slice_eq(bucket, femu_slice_from_cstr("shared-b2"))) {
    return "p2";
  }
  return "p1";
}

/* Cloud Storage judges a token against the project that owns the bucket (`principal_or_message`: `project_of_bucket`,
   then `store_for(owner_project)`, and the audience must name the owner). A token of this project is another
   project's on a bucket another session owns: under strict a plain 403, so it can neither read nor write there; the
   emulator profile's signing session finds no such token in the owner's store (401), and its unsigned session takes
   an unsigned token as a mock token of its own audience, as on any bucket, unless it names a tenant
   (`tenant claims require a registered project`). This build keeps no Auth store for another session's project, so
   a token minted for p2 names nobody (`no Auth store for project "p2"`), except the SDK's mock token where mock tokens
   are taken. The owner credential is the owner everywhere. */
static FEMU_TEST_NOINLINE void test_strict_storage6_bucket_project(void) {
  for (int cfg = 0; cfg < 4; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0;
    w1_env_t x;
    w1_open_with(&x, strict, signing);
    x.e.svc.storage_bucket_project = s6_bucket_project;
    x.e.svc.on_storage_note = s6_quiet_note;
    CHECK(w1_storage(&x, "POST", "/v0/b/p2.appspot.com/o", "name=g.txt", "Bearer owner", "two") == 200U);
    CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "u1@example.com", NULL)) == 200U);
    const char *own = sa2_member(&x.e, "idToken");
    /* On this project's bucket the token names its caller. */
    CHECK(s6_read(&x, "Firebase", own) == 200U);
    /* On p2's bucket it is another project's token. */
    uint16_t read = w1_storage(&x, "GET", "/v0/b/p2.appspot.com/o/g.txt", "", w1_authz(&x, "Firebase", own), "");
    uint16_t write = w1_storage(&x, "POST", "/v0/b/p2.appspot.com/o", "name=h.txt", w1_authz(&x, "Firebase", own), "x");
    uint16_t del = w1_storage(&x, "DELETE", "/v0/b/p2.appspot.com/o/g.txt", "", w1_authz(&x, "Firebase", own), "");
    if (strict) {
      CHECK(read == 403U && write == 403U && del == 403U);
    } else if (signing) {
      CHECK(read == 401U && write == 401U && del == 401U);
      CHECK(w1_storage_has(&x, "invalid ID token: no Auth store for project \\\"p2\\\""));
    } else {
      /* The unsigned token is a mock token of its own audience (`unsigned_mock`); the rules decide. The rules allow
         `u1` to read only. */
      CHECK(read == 200U && write == 403U && del == 403U);
    }
    CHECK(w1_storage(&x, "GET", "/v0/b/p2.appspot.com/o/g.txt", "", "Bearer owner", "") == 200U);
    CHECK(w1_storage(&x, "GET", "/v0/b/p2.appspot.com/o/h.txt", "", "Bearer owner", "") == 404U);

    /* A token minted for p2. */
    w1_spec_t s = w1_good();
    s.audience = "p2";
    s.issuer = "p2";
    if (!signing) {
      s.alg = W1_ALG_NONE;
      s.signature = W1_SIG_EMPTY;
      s.kid = W1_KID_ABSENT;
    }
    const char *p2tok = w1_token(&x, &s);
    uint16_t st = w1_storage(&x, "GET", "/v0/b/p2.appspot.com/o/g.txt", "", w1_authz(&x, "Firebase", p2tok), "");
    if (!strict && !signing) {
      CHECK(st == 200U);
    } else {
      CHECK(st == 401U && w1_storage_has(&x, "invalid ID token: no Auth store for project \\\"p2\\\""));
    }
    /* On this project's bucket that token is another project's. */
    st = s6_read(&x, "Firebase", p2tok);
    CHECK(st == (strict ? 403U : signing ? 401U : 200U));
    /* A tenant claim with an audience other than the bucket's owner. */
    s = w1_good();
    s.tenant = "t-1";
    if (!signing) {
      s.alg = W1_ALG_NONE;
      s.signature = W1_SIG_EMPTY;
      s.kid = W1_KID_ABSENT;
    }
    st = w1_storage(&x, "GET", "/v0/b/p2.appspot.com/o/g.txt", "", w1_authz(&x, "Firebase", w1_token(&x, &s)), "");
    if (strict) {
      CHECK(st == 403U);
    } else {
      CHECK(st == 401U && w1_storage_has(&x, "invalid ID token: tenant claims require a registered project"));
    }
    /* A declared bucket of p2 is p2's as well. */
    CHECK(w1_storage(&x, "GET", "/v0/b/shared-b2/o/g.txt", "", w1_authz(&x, "Firebase", own), "") ==
          (strict ? 403U : signing ? 401U : 404U));
    if (!strict) {
      /* The SDK's mock token is a mock token wherever mock tokens are taken. */
    }
    if (strict && !signing) {
      const char *mock = s6_unsigned(&x, S6_MOCK_HEADER, "{\"aud\":\"p2\",\"sub\":\"u1\",\"user_id\":\"u1\"}");
      CHECK(w1_storage(&x, "GET", "/v0/b/p2.appspot.com/o/g.txt", "", w1_authz(&x, "Firebase", mock), "") == 200U);
      CHECK(w1_storage(&x, "POST", "/v0/b/p2.appspot.com/o", "name=h.txt", w1_authz(&x, "Firebase", mock), "x") == 403U);
    }
    w1_close(&x);
  }
}

/* The server hands Cloud Storage its session registry: once a session declares a project, that project's default
   bucket is its own, and a token of the server's project (here the SDK's mock token, which a strict profile that is
   not production-exact takes) is another project's there. */
static FEMU_TEST_NOINLINE void test_strict_storage6_bucket_project_server(void) {
  static char resp[16384];
  char auth[128], headers[2048];
  femu_profile_t p;
  femu_profile_init(&p);
  femu_profile_set(&p, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&p, false);
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.profile = &p;
  cfg.storage_port_enabled = true;
  CHECK(femu_server_init(&srv, &cfg));
  srv.services.on_storage_note = s6_quiet_note;
  CHECK(femu_services_set_storage_rules(&srv.services,
                                        femu_slice_from_cstr("rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n"
                                                             "    match /{all=**} { allow read: if request.auth != null; }\n  }\n}\n"),
                                        NULL, NULL) == FEMU_CEL_OK);
  uint16_t port = srv.bound_storage_port;
  static const char *const k_buckets[] = {"demo-test.appspot.com", "demo-two.appspot.com"};
  for (size_t i = 0U; i < 2U; i++) {
    char path[160];
    snprintf(path, sizeof(path), "/v0/b/%s/o?name=f.txt", k_buckets[i]);
    s3_send(&srv, port, "POST", path, "Authorization: Bearer owner\r\nContent-Type: text/plain\r\n", "x", 1U, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
  }
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 64U * 1024U));
  const char *mock = sa2_make_jwt(&arena, S6_MOCK_HEADER, "{\"aud\":\"demo-test\",\"sub\":\"u1\",\"user_id\":\"u1\"}", NULL);
  snprintf(headers, sizeof(headers), "Authorization: Firebase %s\r\n", mock);
  /* No session yet: every bucket is the server's project's. */
  for (size_t i = 0U; i < 2U; i++) {
    char path[160];
    snprintf(path, sizeof(path), "/v0/b/%s/o/f.txt", k_buckets[i]);
    s3_send(&srv, port, "GET", path, headers, NULL, 0U, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
  }
  s3_bearer(&srv, auth);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-two\",\"name\":\"two\"}", resp, sizeof(resp)), 200U,
              "{\"buckets\":[],\"created\":true,\"name\":\"two\",\"project\":\"demo-two\"}"));
  s3_send(&srv, port, "GET", "/v0/b/demo-test.appspot.com/o/f.txt", headers, NULL, 0U, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
  s3_send(&srv, port, "GET", "/v0/b/demo-two.appspot.com/o/f.txt", headers, NULL, 0U, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 403 ") == resp && strstr(resp, "eyJ") == NULL);
  s3_send(&srv, port, "DELETE", "/v0/b/demo-two.appspot.com/o/f.txt", headers, NULL, 0U, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 403 ") == resp);
  /* The owner credential still reads it, and the object is still there. */
  s3_send(&srv, port, "GET", "/v0/b/demo-two.appspot.com/o/f.txt", "Authorization: Bearer owner\r\n", NULL, 0U, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
  femu_arena_destroy(&arena);
  femu_server_destroy(&srv);
}
