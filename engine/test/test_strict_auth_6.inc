/* Strict-profile compatibility of Auth, sixth unit: what a token issued before a reset or a restore answers
   afterwards, as the reference daemon answers it. The project's store has no lifecycle epoch (store.rs 7009-7021
   gives the default project none; a tenant has one only when its parent does, 8285-8311), and the session key is
   process state (6403-6405), so a token names no epoch, its `kid` stays, and its account decides. The rows are the
   default project's and its tenant's rows of the differential probe tools/conformance/epoch-probe (the reference's
   `fireemu exec` against this build's); the named-session rows of that probe have no counterpart here (this build has
   no named sessions). test/test_main.c includes this file after test_strict_storage_6.inc, whose `s6_*` helpers (and
   the `w1_*`, `sac_*`, `sa2_*`, `sat_*`, `sa4_*` and `sa5_*` helpers before it) it shares; each suite is listed in
   FEMU_TEST_SUITES_STRICT_AUTH_6 and in test/suites/67-strict-auth-6.suite. */

#define FEMU_TEST_SUITES_STRICT_AUTH_6(X) \
  X(test_strict_auth_6_probe_rows)        \
  X(test_strict_auth_6_probe_pict)        \
  X(test_strict_auth_6_refusals_kept)     \
  X(test_strict_auth_6_shared_email)      \
  X(test_strict_auth_6_shared_email_idp)

/* `tok`'s claims with the first occurrence of `from` replaced by `to` (no replacement when `from` is NULL), signed
   again with the session key under the session's `kid`: what only a holder of the key could make. */
static const char *a6_resign(w1_env_t *x, const char *tok, const char *from, const char *to) {
  const char *claims = sa2_jwt(&x->e.arena, tok).claims;
  const char *out = claims;
  if (from != NULL) {
    const char *at = strstr(claims, from);
    CHECK(at != NULL);
    size_t cap = strlen(claims) + strlen(to) + 1U;
    char *buf = (char *)femu_arena_alloc(&x->e.arena, cap);
    CHECK(buf != NULL);
    snprintf(buf, cap, "%.*s%s%s", (int)(at - claims), claims, to, at + strlen(from));
    out = buf;
  }
  return w1_sign(x, w1_header(x, W1_ALG_RS256, W1_KID_SESSION), out, W1_SIG_SESSION);
}

static void a6_create_u1(w1_env_t *x, const char *tenant) {
  const char *path = tenant != NULL ? sat_path(&x->e, S6_IDTK, tenant, "accounts") : S6_IDTK "/accounts";
  CHECK(sac_owner_post(&x->e, path, "{\"localId\":\"u1\",\"email\":\"u1@example.com\",\"password\":\"password123\"}") == 200U);
}

static void a6_delete_u1(w1_env_t *x, const char *tenant) {
  const char *path = tenant != NULL ? sat_path(&x->e, S6_IDTK, tenant, "accounts:delete") : S6_IDTK "/accounts:delete";
  CHECK(sac_owner_post(&x->e, path, "{\"localId\":\"u1\"}") == 200U);
}

/* `u1` of `tenant` (NULL: the project) signed in: its ID token. */
static const char *a6_sign_in(w1_env_t *x, const char *tenant) {
  CHECK(sac_client(&x->e, "signInWithPassword", sat_password_body(&x->e, "u1@example.com", tenant)) == 200U);
  return sa2_member(&x->e, "idToken");
}

/* What the three surfaces answer `tok`: lookup (200, or the error's message), Firestore, Cloud Storage. */
typedef struct {
  const char *lookup;
  uint16_t firestore, storage;
} a6_answer_t;

static a6_answer_t a6_surfaces(w1_env_t *x, const char *tenant, const char *tok) {
  a6_answer_t a;
  uint16_t st = sac_client(&x->e, "lookup", sat_token_body(&x->e, tok, tenant));
  if (st == 200U) {
    CHECK(sac_has(&x->e, "\"localId\":\"u1\""));
    a.lookup = "200";
  } else {
    CHECK(st == 400U && !sac_has(&x->e, "u1@example.com"));
    static const char *const k_messages[] = {"USER_NOT_FOUND", "INVALID_TENANT_ID", "INVALID_ID_TOKEN", "TENANT_DELETED", "USER_DISABLED"};
    a.lookup = "other";
    for (size_t i = 0U; i < sizeof(k_messages) / sizeof(k_messages[0]); i++) {
      if (sa2_refused_with(&x->e, st, k_messages[i])) a.lookup = k_messages[i];
    }
  }
  a.firestore = s6_doc(x, tok);
  a.storage = s6_read(x, "Firebase", tok);
  if (a.storage != 200U) CHECK(!w1_storage_has(x, "eyJ"));
  return a;
}

/* One row of the probe: the profile (strict or emulator), whether the session signs, the default project or its
   tenant, a reset or a restore, and whether the account is there afterwards. */
typedef struct {
  bool strict, signing, tenant, restore, recreate;
} a6_row_t;

/* What the reference answered the row (the probe's `after`, 2026-12-10), with the two emulator-profile rows this
   build answers otherwise marked in the ledger: a tenant gone by a reset is made again on the way by the reference's
   emulator profile (`emulator_creates_named_tenant`), so its lookup is USER_NOT_FOUND there and the unsigned
   session's Storage reads a mock token; this build keeps its earlier emulator reading (INVALID_ID_TOKEN, 401). */
static a6_answer_t a6_expected(const a6_row_t *r) {
  bool mock = !r->strict && !r->signing;
  a6_answer_t a = {"200", 200U, 200U};
  if (r->tenant && !r->restore) {
    a.lookup = r->strict ? "INVALID_TENANT_ID" : "INVALID_ID_TOKEN";
    a.storage = 401U;
    return a;
  }
  if (!r->recreate) {
    a.lookup = "USER_NOT_FOUND";
    a.storage = mock ? 200U : 401U;
  }
  return a;
}

static void a6_run_row(const a6_row_t *r) {
  w1_env_t x;
  w1_open_with(&x, r->strict, r->signing);
  char kid[17] = "";
  if (r->signing) memcpy(kid, x.e.svc.auth_session_kid, sizeof(kid));
  const char *tenant = NULL;
  if (r->tenant) {
    tenant = w1_tenant(&x, "a6-tenant");
    a6_create_u1(&x, tenant);
  }
  if (r->restore) CHECK(femu_services_checkpoint(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  const char *before = a6_sign_in(&x, tenant);
  /* No epoch in the token, signed or not. */
  CHECK(sa4_token_epoch(&x.e, before) == NULL && strstr(sa2_jwt(&x.e.arena, before).claims, "fireemu") == NULL);
  a6_answer_t was = a6_surfaces(&x, tenant, before);
  CHECK(strcmp(was.lookup, "200") == 0 && was.firestore == 200U && was.storage == 200U);

  if (r->restore) {
    CHECK(femu_services_restore(&x.e.svc, femu_slice_from_cstr("cp"), NULL) == FEMU_STORE_OK);
    if (!r->recreate) a6_delete_u1(&x, tenant);
  } else {
    CHECK(femu_services_reset_all(&x.e.svc));
    s6_reseed(&x);
    if (r->recreate) a6_create_u1(&x, NULL);
  }
  /* The key and its `kid` stay. */
  if (r->signing) CHECK(x.e.svc.auth_session_key_ready && strcmp(x.e.svc.auth_session_kid, kid) == 0);
  a6_answer_t got = a6_surfaces(&x, tenant, before);
  a6_answer_t want = a6_expected(r);
  if (strcmp(got.lookup, want.lookup) != 0 || got.firestore != want.firestore || got.storage != want.storage) {
    fprintf(stderr, "a6 row strict=%d signing=%d tenant=%d restore=%d recreate=%d: got %s/%u/%u want %s/%u/%u\n", r->strict, r->signing,
            r->tenant, r->restore, r->recreate, got.lookup, got.firestore, got.storage, want.lookup, want.firestore, want.storage);
  }
  CHECK(strcmp(got.lookup, want.lookup) == 0 && got.firestore == want.firestore && got.storage == want.storage);

  /* A sign-in afterwards (where the tenant is there) has the same `kid` and stands everywhere. */
  if (r->restore || !r->tenant) {
    if (!r->recreate) a6_create_u1(&x, r->restore ? tenant : NULL);
    const char *fresh = a6_sign_in(&x, tenant);
    if (r->signing) {
      char kid_after[17];
      sa4_kid(&x.e, fresh, kid_after);
      CHECK(strcmp(kid_after, kid) == 0);
    }
    a6_answer_t now = a6_surfaces(&x, tenant, fresh);
    CHECK(strcmp(now.lookup, "200") == 0 && now.firestore == 200U && now.storage == 200U);
  }
  w1_close(&x);
}

/* Every default-project and default-tenant row of the probe: the whole product of its five factors (32 rows), so
   every row of the PICT table verification/pict/auth-epoch-probe.tsv is among them. */
static FEMU_TEST_NOINLINE void test_strict_auth_6_probe_rows(void) {
  for (int i = 0; i < 32; i++) {
    a6_row_t r = {(i & 1) != 0, (i & 2) != 0, (i & 4) != 0, (i & 8) != 0, (i & 16) != 0};
    a6_run_row(&r);
  }
}

/* The rows of verification/pict/auth-epoch-probe.tsv (`sh scripts/verify-pict.sh` keeps it; the seed rows
   default+signed+reset and session+signed+reset are in it). A named-session row has no counterpart in this build and
   is counted, not run; tools/conformance/epoch-probe runs it against the reference. */
static FEMU_TEST_NOINLINE void test_strict_auth_6_probe_pict(void) {
  FILE *f = fopen("verification/pict/auth-epoch-probe.tsv", "r");
  CHECK(f != NULL);
  char line[256];
  size_t rows = 0U, run = 0U, named = 0U;
  bool header = true, seed_default = false, seed_session = false;
  while (fgets(line, sizeof(line), f) != NULL) {
    if (header) {
      CHECK(strcmp(line, "Profile\tSigning\tScope\tOp\tAccount\n") == 0);
      header = false;
      continue;
    }
    char profile[32], signing[32], scope[32], op[32], account[32];
    CHECK(sscanf(line, "%31[^\t]\t%31[^\t]\t%31[^\t]\t%31[^\t]\t%31[^\t\n]", profile, signing, scope, op, account) == 5);
    rows++;
    bool is_signed = strcmp(signing, "signed") == 0, is_reset = strcmp(op, "reset") == 0;
    if (strcmp(scope, "default") == 0 && is_signed && is_reset) seed_default = true;
    if (strcmp(scope, "session") == 0 && is_signed && is_reset) seed_session = true;
    if (strncmp(scope, "session", 7U) == 0) {
      named++;
      continue;
    }
    CHECK(strcmp(scope, "default") == 0 || strcmp(scope, "default_tenant") == 0);
    a6_row_t r = {strcmp(profile, "strict") == 0, is_signed, strcmp(scope, "default_tenant") == 0, !is_reset, strcmp(account, "recreate") == 0};
    a6_run_row(&r);
    run++;
  }
  fclose(f);
  CHECK(rows >= 8U && run + named == rows && run > 0U && named > 0U && seed_default && seed_session);
}

/* No refusal loosens with the epoch gone, before or after a reset or a restore, signed or not, in either profile:
   another project's audience, a tenant's account named under another tenant, a disabled account and a deleted one
   are refused; the same token unchanged stands (the positive control). */
static FEMU_TEST_NOINLINE void test_strict_auth_6_refusals_kept(void) {
  for (int cfg = 0; cfg < 8; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0, restore = (cfg & 4) != 0;
    w1_env_t x;
    w1_open_with(&x, strict, signing);
    const char *a = w1_tenant(&x, "a6-a");
    const char *b = w1_tenant(&x, "a6-b");
    a6_create_u1(&x, a);
    if (restore) CHECK(femu_services_checkpoint(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    const char *tok = a6_sign_in(&x, NULL);
    const char *a_tok = a6_sign_in(&x, a);
    for (int phase = 0; phase < 2; phase++) {
      if (phase == 1) {
        if (restore) {
          CHECK(femu_services_restore(&x.e.svc, femu_slice_from_cstr("cp"), NULL) == FEMU_STORE_OK);
        } else {
          CHECK(femu_services_reset_all(&x.e.svc));
          s6_reseed(&x);
          a6_create_u1(&x, NULL);
          sa3_allow_tenants(&x.e);
          a = w1_tenant(&x, "a6-a");
          b = w1_tenant(&x, "a6-b");
          a6_create_u1(&x, a);
          a_tok = a6_sign_in(&x, a);
        }
      }
      /* The positive controls. */
      a6_answer_t ok = a6_surfaces(&x, NULL, tok);
      CHECK(strcmp(ok.lookup, "200") == 0 && ok.firestore == 200U && ok.storage == 200U && sa4_callable(&x.e, tok));
      ok = a6_surfaces(&x, a, a_tok);
      CHECK(strcmp(ok.lookup, "200") == 0 && ok.firestore == 200U && ok.storage == 200U);
      /* Another project's audience: the copy is signed with the session key when the session signs. */
      const char *foreign = signing ? a6_resign(&x, tok, "\"aud\":\"p1\"", "\"aud\":\"p2\"") : sa4_retoken(&x.e, tok, "\"aud\":\"p1\"", "\"aud\":\"p2\"");
      CHECK(sac_client(&x.e, "lookup", sat_token_body(&x.e, foreign, NULL)) == 400U && !sac_has(&x.e, "u1@example.com"));
      CHECK(!sa4_callable(&x.e, foreign));
      CHECK(s6_doc(&x, foreign) != 200U);
      if (strict || signing) CHECK(s6_read(&x, "Firebase", foreign) != 200U);
      /* Tenant a's token named under tenant b (whose store has no `u1`), or with its claim moved to b. */
      CHECK(sac_client(&x.e, "lookup", sat_token_body(&x.e, a_tok, b)) == 400U && !sac_has(&x.e, "u1@example.com"));
      char claim_a[128], claim_b[128];
      snprintf(claim_a, sizeof(claim_a), "\"tenant\":\"%s\"", a);
      snprintf(claim_b, sizeof(claim_b), "\"tenant\":\"%s\"", b);
      const char *moved = signing ? a6_resign(&x, a_tok, claim_a, claim_b) : sa4_retoken(&x.e, a_tok, claim_a, claim_b);
      CHECK(sac_client(&x.e, "lookup", sat_token_body(&x.e, moved, NULL)) == 400U && !sac_has(&x.e, "u1@example.com"));
      if (strict || signing) CHECK(s6_read(&x, "Firebase", moved) == 401U);
      CHECK(sa4_callable(&x.e, a_tok) && !sa4_callable(&x.e, moved));
    }
    /* The project's account disabled, then deleted: refused by lookup, Storage and callables, in every configuration
       but the emulator profile's unsigned Storage (a mock token). Firestore does not read the account. */
    CHECK(sac_owner_post(&x.e, S6_IDTK "/accounts:update", "{\"localId\":\"u1\",\"disableUser\":true}") == 200U);
    a6_answer_t off = a6_surfaces(&x, NULL, tok);
    CHECK(strcmp(off.lookup, "USER_DISABLED") == 0 && off.storage == (!strict && !signing ? 200U : 401U) && !sa4_callable(&x.e, tok));
    a6_delete_u1(&x, NULL);
    a6_answer_t gone = a6_surfaces(&x, NULL, tok);
    CHECK(strcmp(gone.lookup, "USER_NOT_FOUND") == 0 && gone.storage == (!strict && !signing ? 200U : 401U) && !sa4_callable(&x.e, tok));
    w1_close(&x);
  }
}

/* --- An Address Several Accounts Hold (Strict Import) --- */

static const char kA6Accounts[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts";
static const char kA6Update[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update";
static const char kA6Delete[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete";

/* Imports one row into the project (`tenant` NULL) or tenant `tenant`: `uid` with `email`, a password when `password`. */
static uint16_t a6_import(sac_env_t *e, const char *tenant, const char *uid, const char *email, const char *password) {
  char body[512];
  snprintf(body, sizeof(body), "{\"users\":[{\"localId\":\"%s\",\"email\":\"%s\"%s%s%s}]}", uid, email,
           password != NULL ? ",\"rawPassword\":\"" : "", password != NULL ? password : "", password != NULL ? "\"" : "");
  return sac_owner_post(e, tenant != NULL ? sat_path(e, kSa3Project, tenant, "accounts:batchCreate") : kSa3BatchCreate, body);
}

/* The uids an administrator's lookup of `email` reports, in the answer's order, as `"a,b,"` (empty: none). */
static const char *a6_owners(sac_env_t *e, const char *tenant, const char *email) {
  char body[256];
  snprintf(body, sizeof(body), "{\"email\":[\"%s\"]}", email);
  CHECK(sac_owner_post(e, tenant != NULL ? sat_path(e, kSa3Project, tenant, "accounts:lookup") : kSa3Lookup, body) == 200U);
  char *out = (char *)femu_arena_alloc(&e->arena, e->c.body.len + 1U);
  CHECK(out != NULL);
  size_t n = 0U;
  const char *text = sa2_cstr(&e->arena, e->c.body);
  /* The answer parses: one comma between accounts, none before the first. */
  femu_json_val_t parsed;
  CHECK(femu_json_parse(femu_slice_from_cstr(text), &e->arena, &parsed) == FEMU_JSON_OK && parsed.kind == FEMU_JSON_OBJECT);
  CHECK(strstr(text, "[,") == NULL && strstr(text, ",,") == NULL && strstr(text, "}{") == NULL);
  for (const char *p = strstr(text, "\"localId\":\""); p != NULL; p = strstr(p, "\"localId\":\"")) {
    p += 11;
    const char *end = strchr(p, '"');
    CHECK(end != NULL);
    memcpy(out + n, p, (size_t)(end - p));
    n += (size_t)(end - p);
    out[n++] = ',';
  }
  out[n] = '\0';
  return out;
}

/* Signs in with `email` and `password`; the status, and in `*uid` the account reached (NULL when refused). */
static uint16_t a6_password_sign_in(sac_env_t *e, const char *tenant, const char *email, const char *password, const char **uid) {
  char body[384];
  snprintf(body, sizeof(body), "{\"email\":\"%s\",\"password\":\"%s\",\"returnSecureToken\":true%s%s%s}", email, password,
           tenant != NULL ? ",\"tenantId\":\"" : "", tenant != NULL ? tenant : "", tenant != NULL ? "\"" : "");
  uint16_t st = sac_client(e, "signInWithPassword", body);
  *uid = st == 200U ? sa2_member(e, "localId") : NULL;
  return st;
}

/* Production's import takes an address another account holds (identity_toolkit.rs 12904 `allow_shared_email`);
   every holder answers a lookup of the address in creation order (11134, store.rs 5282 `users_by_email`); a password
   sign-in reaches the earliest holder with a password while the last one written holds the lookup (store.rs 5299);
   creating an account or moving an account onto the address is still refused (store.rs 2009). Removing a holder
   leaves the others in the lookup and ends password sign-in to the address (store.rs 2036-2051). Another tenant's
   holder of the address is no holder here, and the emulator profile refuses the import with its own message. */
static FEMU_TEST_NOINLINE void test_strict_auth_6_shared_email(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *ta = sat_create(&e, kSa4Tenant);
  const char *uid = NULL;
  CHECK(sac_owner_post(&e, kA6Accounts, "{\"localId\":\"first\",\"email\":\"shared@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(a6_import(&e, NULL, "other", "other@example.com", "password789") == 200U && sac_body_is(&e, kSa3Imported));
  /* Allowed: the import shares the address (case aside), and both hold it, earliest first. */
  CHECK(a6_import(&e, NULL, "second", "Shared@Example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "first,second,") == 0);
  CHECK(strcmp(a6_owners(&e, NULL, "SHARED@example.com"), "first,second,") == 0);
  CHECK(a6_import(&e, NULL, "third", "shared@example.com", "password456") == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "first,second,third,") == 0);
  /* An account named twice is reported once. */
  CHECK(sac_owner_post(&e, kSa3Lookup, "{\"localId\":[\"third\"],\"email\":[\"shared@example.com\"]}") == 200U);
  CHECK(strstr(strstr(sa2_cstr(&e.arena, e.c.body), "\"localId\":\"third\"") + 1, "\"localId\":\"third\"") == NULL);
  /* The password sign-in: the earliest holder with a password, whichever password is given. */
  CHECK(a6_password_sign_in(&e, NULL, "shared@example.com", "password123", &uid) == 200U && strcmp(uid, "first") == 0);
  CHECK(a6_password_sign_in(&e, NULL, "shared@example.com", "password456", &uid) == 400U && uid == NULL);
  CHECK(a6_password_sign_in(&e, NULL, "shared@example.com", "wrong-password", &uid) == 400U && uid == NULL);
  /* Denied: a new account or another account's move onto the address. */
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kA6Accounts, "{\"localId\":\"fourth\",\"email\":\"shared@example.com\"}"), "EMAIL_EXISTS"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", "{\"email\":\"shared@example.com\",\"password\":\"password321\"}"), "EMAIL_EXISTS"));
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kA6Update, "{\"localId\":\"other\",\"email\":\"shared@example.com\"}"), "EMAIL_EXISTS"));
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "first,second,third,") == 0);
  /* Naming the address again is refused even to a holder while others hold it (`validate_email_update`, store.rs
     3079-3081 asks `email_owned_by_other` over every holder); an update without it is not. */
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kA6Update, "{\"localId\":\"first\",\"email\":\"shared@example.com\"}"), "EMAIL_EXISTS"));
  CHECK(sac_owner_post(&e, kA6Update, "{\"localId\":\"first\",\"displayName\":\"kept\"}") == 200U);
  /* Control characters and NUL in a shared row are refused as in any row; nothing joins the holders. */
  CHECK(sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"ctl\",\"email\":\"shared\\u0000@example.com\"}]}") == 200U &&
        sac_has(&e, "\"error\""));
  CHECK(sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"ctl\",\"email\":\"shared@example.com\\u0001\"}]}") == 200U &&
        sac_has(&e, "\"error\""));
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "first,second,third,") == 0);
  /* Another tenant: its own holder of the address is no holder of the project's, and the reverse. */
  CHECK(a6_import(&e, ta, "in-tenant", "shared@example.com", "password123") == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(strcmp(a6_owners(&e, ta, "shared@example.com"), "in-tenant,") == 0);
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "first,second,third,") == 0);
  CHECK(a6_password_sign_in(&e, ta, "shared@example.com", "password123", &uid) == 200U && strcmp(uid, "in-tenant") == 0);
  /* Removing a holder: the others still answer the lookup; the address's password sign-in ends. */
  CHECK(sac_owner_post(&e, kA6Delete, "{\"localId\":\"second\"}") == 200U);
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "first,third,") == 0);
  CHECK(a6_password_sign_in(&e, NULL, "shared@example.com", "password123", &uid) == 400U && uid == NULL);
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kA6Accounts, "{\"localId\":\"fifth\",\"email\":\"shared@example.com\"}"), "EMAIL_EXISTS"));
  /* A holder naming the address again while the last holder remains is refused too. */
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kA6Update, "{\"localId\":\"first\",\"email\":\"shared@example.com\"}"), "EMAIL_EXISTS"));
  /* Moving a holder away: it no longer answers; the last one leaving frees the address. */
  CHECK(sac_owner_post(&e, kA6Update, "{\"localId\":\"third\",\"email\":\"moved@example.com\"}") == 200U);
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "first,") == 0);
  CHECK(sac_owner_post(&e, kA6Delete, "{\"localId\":\"first\"}") == 200U);
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "") == 0);
  CHECK(sac_owner_post(&e, kA6Accounts, "{\"localId\":\"sixth\",\"email\":\"shared@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "sixth,") == 0);
  CHECK(a6_password_sign_in(&e, NULL, "shared@example.com", "password123", &uid) == 200U && strcmp(uid, "sixth") == 0);
  /* A recreated uid elsewhere is no holder: an old record of `second` does not bring it back. */
  CHECK(a6_import(&e, NULL, "second", "elsewhere@example.com", NULL) == 200U);
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "sixth,") == 0);
  /* Imported again onto the address, it is the newest holder, not where its old record put it. */
  CHECK(sac_owner_post(&e, kA6Delete, "{\"localId\":\"second\"}") == 200U);
  CHECK(a6_import(&e, NULL, "second", "shared@example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "sixth,second,") == 0);
  CHECK(a6_password_sign_in(&e, NULL, "shared@example.com", "password123", &uid) == 200U && strcmp(uid, "sixth") == 0);
  /* The earliest holder has no password: the sign-in reaches the earliest one that has. A one-letter uid is a holder
     like any other, and an address of many holders reports each of them in order. */
  CHECK(sac_owner_post(&e, kA6Accounts, "{\"localId\":\"nopw\",\"email\":\"many@example.com\"}") == 200U);
  CHECK(a6_import(&e, NULL, "k", "many@example.com", "password111") == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(a6_import(&e, NULL, "m3", "many@example.com", "password333") == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(a6_import(&e, NULL, "m4", "many@example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(a6_import(&e, NULL, "m5", "many@example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(a6_import(&e, NULL, "m6", "many@example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(strcmp(a6_owners(&e, NULL, "many@example.com"), "nopw,k,m3,m4,m5,m6,") == 0);
  /* The answer is one well-formed list: each account once, separated by one comma, also when named by its uid as
     well (more accounts than the request names). */
  CHECK(sac_owner_post(&e, kSa3Lookup, "{\"localId\":[\"m5\"],\"email\":[\"many@example.com\"]}") == 200U);
  {
    const char *text = sa2_cstr(&e.arena, e.c.body);
    femu_json_val_t parsed;
    CHECK(femu_json_parse(femu_slice_from_cstr(text), &e.arena, &parsed) == FEMU_JSON_OK && parsed.kind == FEMU_JSON_OBJECT);
    const femu_json_val_t *users = femu_json_object_get(&parsed, femu_slice_from_cstr("users"));
    CHECK(users != NULL && users->kind == FEMU_JSON_ARRAY && users->u.array_val.count == 6U);
    size_t n = 0U;
    for (const char *p = strstr(text, "\"localId\":\"m5\""); p != NULL; p = strstr(p + 1, "\"localId\":\"m5\"")) n++;
    CHECK(n == 1U);
    CHECK(strstr(text, "[,") == NULL && strstr(text, ",,") == NULL && strstr(text, "}{") == NULL);
  }
  CHECK(strcmp(a6_owners(&e, NULL, "many@example.com"), "nopw,k,m3,m4,m5,m6,") == 0);
  CHECK(a6_password_sign_in(&e, NULL, "many@example.com", "password111", &uid) == 200U && strcmp(uid, "k") == 0);
  CHECK(a6_password_sign_in(&e, NULL, "many@example.com", "password333", &uid) == 400U && uid == NULL);
  sac_close(&e);

  /* The emulator profile: the import is refused, and only the first holder answers. */
  sat_open(&e, SAC_EMULATOR);
  CHECK(sac_owner_post(&e, kA6Accounts, "{\"localId\":\"first\",\"email\":\"shared@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(a6_import(&e, NULL, "second", "shared@example.com", NULL) == 200U &&
        sac_has(&e, "Auth Emulator does not support importing duplicate email"));
  CHECK(strcmp(a6_owners(&e, NULL, "shared@example.com"), "first,") == 0);
  sac_close(&e);
}

/* `accounts:signInWithIdp` for google.com with the assertion `{"sub":sub,"email":email,"email_verified":true}` (the
   token percent-encoded into `postBody`), for tenant `tenant` (NULL: the project), linking to the session of
   `id_token` when it is not NULL. */
static uint16_t a6_idp(sac_env_t *e, const char *tenant, const char *sub, const char *email, const char *id_token) {
  char claims[256];
  snprintf(claims, sizeof(claims), "{\"sub\":\"%s\",\"email\":\"%s\",\"email_verified\":true}", sub, email);
  char encoded[768];
  size_t n = 0U;
  for (const char *p = claims; *p != '\0'; p++) {
    unsigned char c = (unsigned char)*p;
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
      encoded[n++] = (char)c;
    } else {
      n += (size_t)snprintf(encoded + n, sizeof(encoded) - n, "%%%02X", c);
    }
  }
  encoded[n] = '\0';
  /* The fixture IdP: productionExact verifies signed OIDC tokens instead (`auth.idpAssertions` "signed", Auth strict
     8), so this unsigned assertion is sent as under `"idpAssertions":"fixture"`. */
  e->svc.profile.auth_idp_assertions_signed = false;
  return sac_client(e, "signInWithIdp",
                    sa5_fmt(e, "{%s%s%s%s%s\"postBody\":\"providerId=google.com&id_token=%s&access_token=fixture-access\",\"requestUri\":\"http://localhost\","
                               "\"returnSecureToken\":true}",
                            id_token != NULL ? "\"idToken\":\"" : "", id_token != NULL ? id_token : "", id_token != NULL ? "\"," : "",
                            tenant != NULL ? "\"tenantId\":\"" : "", tenant != NULL ? sa5_fmt(e, "%s\",", tenant) : "", encoded));
}

/* An identity provider's sign-in or link onto an address that accounts share after a strict import, as the reference
   decides it (store.rs `sign_in_with_idp_as` 4560-4650; identity_toolkit.rs 15736-15760 and `link_idp_identity`
   15828-15855). A sign-in whose address has a lookup owner signs that owner in. Without one, a new account would hold
   an address other accounts hold, and google.com's new account is refused with EMAIL_EXISTS (`create_user`, store.rs
   3719, `email_owned_by_other` over every holder). An address nobody holds, or only another tenant's account holds,
   makes a new account with it. A link (`idToken`) never gives the session's account the address (`link_federated`
   sets no email), so it cannot add a holder. */
static FEMU_TEST_NOINLINE void test_strict_auth_6_shared_email_idp(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sa5_ok(&e, sac_client(&e, "signUp", "{\"email\":\"linked@example.com\",\"password\":\"Pass123456!\",\"returnSecureToken\":true}")));
  const char *password_rt = sa2_member(&e, "refreshToken");
  CHECK(sa5_ok(&e, a6_idp(&e, NULL, "linked", "linked@example.com", sa2_member(&e, "idToken"))));
  CHECK(strstr(sa2_jwt(&e.arena, sa2_member(&e, "idToken")).claims, "\"sign_in_provider\":\"google.com\"") != NULL);
  CHECK(sa5_ok(&e, sa2_token(&e, sa2_refresh_body(&e, sa2_member(&e, "refreshToken")))));
  CHECK(strstr(sa2_jwt(&e.arena, sa2_member(&e, "id_token")).claims, "\"sign_in_provider\":\"google.com\"") != NULL);
  CHECK(sa5_ok(&e, sa2_token(&e, sa2_refresh_body(&e, password_rt))));
  CHECK(strstr(sa2_jwt(&e.arena, sa2_member(&e, "id_token")).claims, "\"sign_in_provider\":\"password\"") != NULL);
  const char *ta = sat_create(&e, kSa4Tenant);
  /* `gone@`: holders g-a and g-b; g-b, the lookup owner, is deleted, so g-a holds it without being the lookup's. */
  CHECK(sac_owner_post(&e, kA6Accounts, "{\"localId\":\"g-a\",\"email\":\"gone@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(a6_import(&e, NULL, "g-b", "gone@example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(sac_owner_post(&e, kA6Delete, "{\"localId\":\"g-b\"}") == 200U);
  CHECK(strcmp(a6_owners(&e, NULL, "gone@example.com"), "g-a,") == 0);
  /* Denied: a new account onto an address another account holds; nothing is created. */
  CHECK(sa2_refused_with(&e, a6_idp(&e, NULL, "sub-gone", "gone@example.com", NULL), "EMAIL_EXISTS"));
  CHECK(strcmp(a6_owners(&e, NULL, "gone@example.com"), "g-a,") == 0);
  CHECK(sac_owner_post(&e, kSa3Lookup, "{\"federatedUserId\":[{\"providerId\":\"google.com\",\"rawId\":\"sub-gone\"}]}") == 200U &&
        !sac_has(&e, "\"localId\""));
  /* Allowed: an address nobody holds makes a new account holding it. */
  CHECK(a6_idp(&e, NULL, "sub-solo", "solo@example.com", NULL) == 200U && sac_has(&e, "\"isNewUser\":true"));
  const char *solo = sa2_member(&e, "localId");
  CHECK(strcmp(a6_owners(&e, NULL, "solo@example.com"), sa5_fmt(&e, "%s,", solo)) == 0);
  /* Signing in again with the account's own address: the same account, not a new one. */
  CHECK(a6_idp(&e, NULL, "sub-solo", "solo@example.com", NULL) == 200U && strcmp(sa2_member(&e, "localId"), solo) == 0);
  /* The address's lookup owner is signed in by a new identity carrying it (step 2 of `sign_in_with_idp_as`). */
  CHECK(sac_owner_post(&e, kA6Accounts, "{\"localId\":\"s-a\",\"email\":\"pair@example.com\",\"emailVerified\":true}") == 200U);
  CHECK(a6_import(&e, NULL, "s-b", "pair@example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(a6_idp(&e, NULL, "sub-pair", "pair@example.com", NULL) == 200U && strcmp(sa2_member(&e, "localId"), "s-b") == 0 &&
        sac_has(&e, "\"isNewUser\":false"));
  CHECK(strcmp(a6_owners(&e, NULL, "pair@example.com"), "s-a,s-b,") == 0);
  /* Another tenant: its holder does not count for the project, and the project's does not count for the tenant. */
  CHECK(a6_import(&e, ta, "t-a", "tenant-only@example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(a6_idp(&e, NULL, "sub-p", "tenant-only@example.com", NULL) == 200U && sac_has(&e, "\"isNewUser\":true"));
  CHECK(strcmp(a6_owners(&e, ta, "tenant-only@example.com"), "t-a,") == 0);
  CHECK(a6_idp(&e, ta, "sub-t", "gone@example.com", NULL) == 200U && sac_has(&e, "\"isNewUser\":true"));
  CHECK(sac_has(&e, "\"tenantId\":") && !strcmp(sa2_member(&e, "tenantId"), ta));
  const char *in_tenant = sa2_member(&e, "localId");
  CHECK(strcmp(a6_owners(&e, NULL, "gone@example.com"), "g-a,") == 0);
  CHECK(strcmp(a6_owners(&e, ta, "gone@example.com"), sa5_fmt(&e, "%s,", in_tenant)) == 0);
  /* A link onto an address the session's account alone holds: allowed, and it stays the only holder. */
  CHECK(sac_owner_post(&e, kA6Accounts, "{\"localId\":\"own\",\"email\":\"own@example.com\",\"password\":\"password123\"}") == 200U);
  const char *uid = NULL;
  CHECK(a6_password_sign_in(&e, NULL, "own@example.com", "password123", &uid) == 200U && strcmp(uid, "own") == 0);
  const char *own_tok = sa2_member(&e, "idToken");
  CHECK(a6_idp(&e, NULL, "sub-own", "own@example.com", own_tok) == 200U && strcmp(sa2_member(&e, "localId"), "own") == 0);
  CHECK(sac_has(&e, "rawUserInfo") && sac_has(&e, "oauthIdToken") && sac_has(&e, "oauthExpireIn"));
  CHECK(strcmp(sa2_member(&e, "oauthAccessToken"), "fixture-access") == 0);
  CHECK(strcmp(a6_owners(&e, NULL, "own@example.com"), "own,") == 0);
  /* A refused link leaves both accounts unchanged. */
  CHECK(sac_client(&e, "signUp", "{\"returnSecureToken\":true}") == 200U);
  const char *anon = sa2_member(&e, "localId");
  const char *anon_tok = sa2_member(&e, "idToken");
  CHECK(a6_idp(&e, NULL, "sub-link", "gone@example.com", anon_tok) == 400U && sac_has(&e, "EMAIL_EXISTS"));
  CHECK(strcmp(a6_owners(&e, NULL, "gone@example.com"), "g-a,") == 0);
  /* The anonymous account still has no email. */
  CHECK(sac_owner_post(&e, kSa3Lookup, sa5_fmt(&e, "{\"localId\":[\"%s\"]}", anon)) == 200U &&
        sac_has(&e, sa5_fmt(&e, "\"localId\":\"%s\"", anon)) && !sac_has(&e, sa5_fmt(&e, "\"localId\":\"%s\",\"email\"", anon)));
  sac_close(&e);
}
