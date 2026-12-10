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
  X(test_strict_auth_6_refusals_kept)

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
    CHECK(femu_services_restore(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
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
          CHECK(femu_services_restore(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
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
      CHECK(!sa4_callable(&x.e, a_tok) && !sa4_callable(&x.e, moved));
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
