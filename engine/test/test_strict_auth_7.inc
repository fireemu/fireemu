/* Auth strict 7: the Auth store of a named session of the control API, and its lifecycle epoch.

   A session registered for another project (`POST /v1/sessions {"project":"demo-second"}`) has its own Auth store
   (accounts, tenants, configuration), and the ID tokens issued there name the session's lifecycle epoch
   (`firebase.fireemu_session_epoch`). Reset and re-registration invalidate earlier tokens. Strict restore
   recovers the snapshot's ID token epoch and checks restored accounts. Firestore and Cloud Storage
   verify a token against the store of the token's project (`store_for`), never another session's.

   Reference: core-auth store.rs `AuthLifecycleEpoch` 1290-1311, `clear` 2222-2248, `restore_into` 6409-6413,
   `store_for` 7090-7095, `register_session` 7803-7880, `build_tenant_store` 8285-8311; jwt.rs
   `validate_token_claims` 1418-1430; claims.rs `write_firebase` 408-413; fireemu sessions.rs 170-331; adapter-http
   control.rs `session_route` 1892-2060, `reset_session` 2063-2100, `snapshot_route` 2870-3060. The reference daemon
   was measured with tools/conformance/epoch-probe (the `session` and `session_tenant` rows, 2026-12-10).

   test/test_main.c includes this file after test_strict_auth_6.inc, whose helpers it shares; each suite is listed in
   FEMU_TEST_SUITES_STRICT_AUTH_7 and in test/suites/68-strict-auth-7.suite. */

#include "femu_session_scope.h"

#define FEMU_TEST_SUITES_STRICT_AUTH_7(X)        \
  X(test_strict_auth_7_epoch_claim)              \
  X(test_strict_auth_7_probe_pict)               \
  X(test_strict_auth_7_cross_session)            \
  X(test_strict_auth_7_epoch_forged)             \
  X(test_strict_auth_7_recreated_session)        \
  X(test_strict_auth_7_reset_scope)              \
  X(test_strict_auth_7_default_keeps_sessions)   \
  X(test_strict_auth_7_session_snapshots)        \
  X(test_strict_auth_7_store_for)                \
  X(test_strict_auth_7_store_view)               \
  X(test_strict_auth_7_control_routes)           \
  X(test_strict_auth_7_mfa_link_shared_email)

#define A7_P "demo-second"
#define A7_Q "demo-third"
#define A7_IDTK "/identitytoolkit.googleapis.com/v1/projects/" A7_P
#define A7_IDTK2 "/identitytoolkit.googleapis.com/v2/projects/" A7_P
#define A7_DOC "/v1/projects/" A7_P "/databases/(default)/documents/c/a"
#define A7_BUCKET "/v0/b/" A7_P ".appspot.com/o"
#define A7_OBJECT A7_BUCKET "/f.txt"
#define A7_KEY "key=second-key"

/* An environment of project p1 (the daemon's, `w1_open_with`) and a session of project demo-second declaring the API
   key `second-key` (and, with `third`, one of demo-third declaring `third-key`). */
typedef struct {
  w1_env_t x;
  femu_session_registry_t *reg;
} a7_env_t;

static const char *a7_bucket_project(const void *ctx, femu_slice_t bucket) {
  return femu_sessions_project_of_bucket((const femu_session_registry_t *)ctx, bucket);
}

static void a7_register(femu_session_registry_t *reg, const char *project, const char *key) {
  static bool is_string[1] = {true};
  femu_slice_t keys[1] = {femu_slice_from_cstr(key)};
  femu_session_request_t rq;
  memset(&rq, 0, sizeof(rq));
  rq.has_project = true;
  rq.project = femu_slice_from_cstr(project);
  rq.api_keys = keys;
  rq.api_key_is_string = is_string;
  rq.api_key_count = 1U;
  CHECK(femu_sessions_add(reg, &rq, NULL, 0U) == 200U);
}

/* The document and the object of `project`, made by the owner. */
static void a7_seed(a7_env_t *a, const char *project) {
  char doc[160], bucket[160];
  snprintf(doc, sizeof(doc), "/v1/projects/%s/databases/(default)/documents/c/a", project);
  snprintf(bucket, sizeof(bucket), "/v0/b/%s.appspot.com/o", project);
  CHECK(sac_req(&a->x.e, "PATCH", doc, "", "Bearer owner", "{\"fields\":{}}") == 200U);
  CHECK(w1_storage(&a->x, "POST", bucket, "name=f.txt", "Bearer owner", "x") == 200U);
}

static void a7_delete_u1(a7_env_t *a, const char *project, const char *tenant);

/* Every project starts without an account: the daemon's u1 of `w1_open_with` is deleted, and each test makes the
   accounts it reads. */
static void a7_open(a7_env_t *a, bool strict, bool signing, bool third) {
  w1_open_with(&a->x, strict, signing);
  a7_delete_u1(a, "p1", NULL);
  a->reg = femu_sessions_create("p1", false);
  CHECK(a->reg != NULL);
  a7_register(a->reg, A7_P, "second-key");
  if (third) a7_register(a->reg, A7_Q, "third-key");
  static const femu_slice_t k_a7_default_key = {(const uint8_t *)"fake-api-key", 12U};
  a->x.e.svc.profile.auth_sessions = a->reg;
  a->x.e.svc.profile.auth_api_keys = &k_a7_default_key;
  a->x.e.svc.profile.auth_api_key_count = 1U;
  a->x.e.svc.storage_bucket_project = a7_bucket_project;
  a->x.e.svc.storage_bucket_project_ctx = a->reg;
  a7_seed(a, A7_P);
  if (third) a7_seed(a, A7_Q);
}

static void a7_close(a7_env_t *a) {
  a->x.e.svc.profile.auth_sessions = NULL;
  a->x.e.svc.storage_bucket_project = NULL;
  femu_sessions_destroy(a->reg);
  w1_close(&a->x);
}

static const char *a7_fmt(a7_env_t *a, const char *fmt, const char *s1, const char *s2) {
  size_t cap = strlen(fmt) + strlen(s1) + (s2 != NULL ? strlen(s2) : 0U) + 1U;
  char *out = (char *)femu_arena_alloc(&a->x.e.arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, fmt, s1, s2 != NULL ? s2 : "");
  return out;
}

/* The Identity Toolkit prefix of `project` (v1 or v2). */
static const char *a7_idtk(a7_env_t *a, const char *project, int version) {
  return a7_fmt(a, version == 2 ? "/identitytoolkit.googleapis.com/v2/projects/%s%s" : "/identitytoolkit.googleapis.com/v1/projects/%s%s",
                project, "");
}

static const char *a7_key_of(const char *project) {
  return strcmp(project, A7_P) == 0 ? "key=second-key" : strcmp(project, A7_Q) == 0 ? "key=third-key" : "key=fake-api-key";
}

static void a7_allow_tenants(a7_env_t *a, const char *project) {
  CHECK(sac_owner(&a->x.e, "PATCH", a7_fmt(a, "/identitytoolkit.googleapis.com/admin/v2/projects/%s/config%s", project, ""),
                  "updateMask=multiTenant.allowTenants", "{\"multiTenant\":{\"allowTenants\":true}}") == 200U);
}

/* A tenant of `project` made by the owner: its ID. */
static const char *a7_tenant(a7_env_t *a, const char *project) {
  a7_allow_tenants(a, project);
  uint16_t st = sac_owner(&a->x.e, "POST", a7_fmt(a, "%s/tenants%s", a7_idtk(a, project, 2), ""), "",
                          "{\"displayName\":\"probe\",\"allowPasswordSignup\":true}");
  if (st != 200U) fprintf(stderr, "a7 tenant: %u %.*s\n", st, (int)a->x.e.c.body.len, (const char *)a->x.e.c.body.ptr);
  CHECK(st == 200U);
  const char *name = sa2_member(&a->x.e, "name");
  const char *slash = strrchr(name, '/');
  CHECK(slash != NULL);
  return slash + 1;
}

/* The account path of `project` (and `tenant`, NULL for the project) with `suffix`. */
static const char *a7_accounts(a7_env_t *a, const char *project, const char *tenant, const char *suffix) {
  const char *base = a7_idtk(a, project, 1);
  return tenant != NULL ? sat_path(&a->x.e, base, tenant, suffix) : a7_fmt(a, "%s/%s", base, suffix);
}

/* Creates u1 in `project`/`tenant`; the status. */
static uint16_t a7_create_u1(a7_env_t *a, const char *project, const char *tenant) {
  return sac_owner_post(&a->x.e, a7_accounts(a, project, tenant, "accounts"),
                        "{\"localId\":\"u1\",\"email\":\"u1@example.com\",\"password\":\"password123\"}");
}

static void a7_delete_u1(a7_env_t *a, const char *project, const char *tenant) {
  CHECK(sac_owner_post(&a->x.e, a7_accounts(a, project, tenant, "accounts:delete"), "{\"localId\":\"u1\"}") == 200U);
}

/* u1 of `project`/`tenant` signed in through the project's API key: its ID token (NULL when refused). */
static const char *a7_sign_in(a7_env_t *a, const char *project, const char *tenant) {
  uint16_t st = sac_req(&a->x.e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", a7_key_of(project), NULL,
                        sat_password_body(&a->x.e, "u1@example.com", tenant));
  return st == 200U ? sa2_member(&a->x.e, "idToken") : NULL;
}

/* What `project`'s three surfaces answer `tok`: lookup (200 or the error's message), Firestore, Cloud Storage. */
typedef struct {
  const char *lookup;
  uint16_t firestore, storage;
} a7_answer_t;

static a7_answer_t a7_surfaces(a7_env_t *a, const char *project, const char *tenant, const char *tok) {
  a7_answer_t r;
  uint16_t st = sac_req(&a->x.e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", a7_key_of(project), NULL,
                        sat_token_body(&a->x.e, tok, tenant));
  if (st == 200U) {
    CHECK(sac_has(&a->x.e, "\"localId\":\"u1\""));
    r.lookup = "200";
  } else {
    CHECK(st == 400U && !sac_has(&a->x.e, "u1@example.com"));
    static const char *const k_messages[] = {"USER_NOT_FOUND", "INVALID_TENANT_ID", "INVALID_ID_TOKEN", "TENANT_DELETED",
                                             "USER_DISABLED", "TENANT_ID_MISMATCH"};
    r.lookup = "other";
    for (size_t i = 0U; i < sizeof(k_messages) / sizeof(k_messages[0]); i++) {
      if (sac_has(&a->x.e, k_messages[i])) r.lookup = k_messages[i];
    }
  }
  r.firestore = w1_firestore(&a->x, a7_fmt(a, "/v1/projects/%s/databases/(default)/documents/c/a%s", project, ""),
                             w1_authz(&a->x, "Bearer", tok));
  r.storage = w1_storage(&a->x, "GET", a7_fmt(a, "/v0/b/%s.appspot.com/o/f.txt%s", project, ""), "",
                         w1_authz(&a->x, "Firebase", tok), "");
  if (r.storage != 200U) CHECK(!w1_storage_has(&a->x, "eyJ"));
  return r;
}

static bool a7_all_ok(a7_answer_t r) {
  bool ok = strcmp(r.lookup, "200") == 0 && r.firestore == 200U && r.storage == 200U;
  if (!ok) fprintf(stderr, "a7 surfaces: %s/%u/%u\n", r.lookup, (unsigned)r.firestore, (unsigned)r.storage);
  return ok;
}

/* The `firebase` member of a token's claims (NULL: none). */
static const femu_json_val_t *a7_firebase(a7_env_t *a, const char *tok, femu_json_val_t *claims) {
  CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&a->x.e.arena, tok).claims), &a->x.e.arena, claims) == FEMU_JSON_OK);
  return femu_json_object_get(claims, femu_slice_from_cstr("firebase"));
}

/* The token's `firebase.fireemu_session_epoch` ("" when none). */
static const char *a7_epoch(a7_env_t *a, const char *tok) {
  femu_json_val_t claims;
  const femu_json_val_t *fb = a7_firebase(a, tok, &claims);
  const femu_json_val_t *e = fb != NULL && fb->kind == FEMU_JSON_OBJECT ? femu_json_object_get(fb, femu_slice_from_cstr("fireemu_session_epoch")) : NULL;
  if (e == NULL) return "";
  CHECK(e->kind == FEMU_JSON_STRING);
  return sa2_cstr(&a->x.e.arena, e->u.str_val);
}

static bool a7_is_epoch(const char *epoch) {
  if (strlen(epoch) != FEMU_SESSION_EPOCH_HEX) return false;
  for (size_t i = 0U; epoch[i] != '\0'; i++) {
    if (!((epoch[i] >= '0' && epoch[i] <= '9') || (epoch[i] >= 'a' && epoch[i] <= 'f'))) return false;
  }
  return true;
}

/* A session's tokens name its epoch as the first member of `firebase` (claims.rs `write_firebase`), in both
   profiles, signed or not; a tenant's epoch is its own; the daemon's project names none, and neither does the
   project's tenant. Reset rotates the epoch. Sign-in preserves it. */
static FEMU_TEST_NOINLINE void test_strict_auth_7_epoch_claim(void) {
  for (int cfg = 0; cfg < 4; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0;
    a7_env_t a;
    a7_open(&a, strict, signing, false);
    CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
    const char *tok = a7_sign_in(&a, A7_P, NULL);
    CHECK(tok != NULL);
    const char *epoch = a7_epoch(&a, tok);
    CHECK(a7_is_epoch(epoch));
    CHECK(strstr(sa2_jwt(&a.x.e.arena, tok).claims, "\"firebase\":{\"fireemu_session_epoch\":") != NULL);
    CHECK(strstr(sa2_jwt(&a.x.e.arena, tok).claims, "\"aud\":\"demo-second\"") != NULL);
    const char *again = a7_sign_in(&a, A7_P, NULL);
    CHECK(again != NULL && strcmp(a7_epoch(&a, again), epoch) == 0);
    /* The daemon's project: no epoch. */
    CHECK(a7_create_u1(&a, "p1", NULL) == 200U);
    const char *home = a7_sign_in(&a, "p1", NULL);
    CHECK(home != NULL && strcmp(a7_epoch(&a, home), "") == 0);
    /* A tenant of the session: an epoch of its own. */
    const char *t = a7_tenant(&a, A7_P);
    CHECK(a7_create_u1(&a, A7_P, t) == 200U);
    const char *t_tok = a7_sign_in(&a, A7_P, t);
    CHECK(t_tok != NULL && a7_is_epoch(a7_epoch(&a, t_tok)) && strcmp(a7_epoch(&a, t_tok), epoch) != 0);
    CHECK(strcmp(sat_token_tenant(&a.x.e, t_tok), t) == 0);
    /* A tenant of the daemon's project: none. */
    sa3_allow_tenants(&a.x.e);
    const char *home_t = w1_tenant(&a.x, "a7-home");
    CHECK(a7_create_u1(&a, "p1", home_t) == 200U);
    const char *home_t_tok = a7_sign_in(&a, "p1", home_t);
    CHECK(home_t_tok != NULL && strcmp(a7_epoch(&a, home_t_tok), "") == 0);
    /* A reset moves the epoch on; a refresh after it is refused (the account is gone). */
    CHECK(femu_session_scope_reset(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P)) == 200U);
    CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
    const char *after = a7_sign_in(&a, A7_P, NULL);
    CHECK(after != NULL && a7_is_epoch(a7_epoch(&a, after)) && strcmp(a7_epoch(&a, after), epoch) != 0);
    /* The daemon's tokens still name none. */
    CHECK(strcmp(a7_epoch(&a, a7_sign_in(&a, "p1", NULL)), "") == 0);
    a7_close(&a);
  }
}

/* --- The probe's session rows, as verification/pict/auth-session-store.tsv combines them --- */

typedef struct {
  bool strict, signing, tenant;
  int op; /* 0 reset, 1 restore, 2 the session deleted and registered again */
  bool recreate;
} a7_row_t;

/* What the reference answered a token of before the transition (tools/conformance/epoch-probe/reference), except the
   emulator profile's tenant gone by a reset: the reference makes a named tenant again on the way
   (`emulator_creates_named_tenant`), so its lookup is USER_NOT_FOUND and the unsigned session's Storage reads a mock
   token; this build keeps the reading it has for the daemon's own tenants (test_strict_auth_6.inc `a6_expected`):
   INVALID_ID_TOKEN, and 401. */
static a7_answer_t a7_expected_after(const a7_row_t *r) {
  if (r->strict && r->op == 1)
    return r->recreate ? (a7_answer_t){"200", 200U, 200U} : (a7_answer_t){"USER_NOT_FOUND", 403U, 401U};
  a7_answer_t want;
  bool tenant_gone = r->tenant && r->op != 1;
  want.lookup = tenant_gone && r->strict ? "INVALID_TENANT_ID" : "INVALID_ID_TOKEN";
  want.firestore = r->strict ? 403U : (r->signing ? 401U : 200U);
  want.storage = (r->signing || r->strict || tenant_gone) ? 401U : 200U;
  return want;
}

static void a7_run_row(const a7_row_t *r) {
  a7_env_t a;
  a7_open(&a, r->strict, r->signing, false);
  const char *tenant = r->tenant ? a7_tenant(&a, A7_P) : NULL;
  CHECK(a7_create_u1(&a, A7_P, tenant) == 200U);
  /* The daemon's project has an account u1 too: a session's token never reads it. */
  CHECK(a7_create_u1(&a, "p1", NULL) == 200U);
  const char *tok = a7_sign_in(&a, A7_P, tenant);
  CHECK(tok != NULL);
  CHECK(a7_all_ok(a7_surfaces(&a, A7_P, tenant, tok)));
  if (r->op == 1) {
    CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P), femu_slice_from_cstr("snap0"),
                                     "2023-11-14T22:40:00Z", NULL, NULL) == 200U);
    CHECK(femu_session_scope_restore(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P), femu_slice_from_cstr("snap0"), NULL) == 200U);
    if (!r->recreate) a7_delete_u1(&a, A7_P, tenant);
  } else {
    if (r->op == 0) {
      CHECK(femu_session_scope_reset(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P)) == 200U);
    } else {
      CHECK(femu_session_scope_remove(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P)) == 200U);
      a7_register(a.reg, A7_P, "second-key");
    }
    a7_seed(&a, A7_P);
    /* The tenant is gone: the account is made again in the project. */
    if (r->recreate) CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
  }
  a7_answer_t got = a7_surfaces(&a, A7_P, tenant, tok);
  a7_answer_t want = a7_expected_after(r);
  if (strcmp(got.lookup, want.lookup) != 0 || got.firestore != want.firestore || got.storage != want.storage) {
    fprintf(stderr, "a7 row strict=%d signing=%d tenant=%d op=%d recreate=%d: got %s/%u/%u want %s/%u/%u\n", r->strict, r->signing,
            r->tenant, r->op, r->recreate, got.lookup, got.firestore, got.storage, want.lookup, want.firestore, want.storage);
  }
  CHECK(strcmp(got.lookup, want.lookup) == 0 && got.firestore == want.firestore && got.storage == want.storage);
  /* A token issued now stands (where the scope still exists). */
  if (!(r->tenant && r->op != 1)) {
    if (a7_create_u1(&a, A7_P, tenant) != 200U) CHECK(sac_has(&a.x.e, "DUPLICATE_LOCAL_ID"));
    const char *fresh = a7_sign_in(&a, A7_P, tenant);
    CHECK(fresh != NULL && (strcmp(a7_epoch(&a, fresh), a7_epoch(&a, tok)) == 0) == (r->strict && r->op == 1));
    CHECK(a7_all_ok(a7_surfaces(&a, A7_P, tenant, fresh)));
  }
  /* The daemon's u1 was never touched. */
  const char *home = a7_sign_in(&a, "p1", NULL);
  CHECK(home != NULL && a7_all_ok(a7_surfaces(&a, "p1", NULL, home)));
  a7_close(&a);
}

static FEMU_TEST_NOINLINE void test_strict_auth_7_probe_pict(void) {
  FILE *f = fopen("verification/pict/auth-session-store.tsv", "r");
  CHECK(f != NULL);
  char line[256];
  size_t rows = 0U;
  bool header = true, seed_reset = false, seed_restore = false;
  while (fgets(line, sizeof(line), f) != NULL) {
    if (header) {
      CHECK(strcmp(line, "Profile\tSigning\tScope\tOp\tAccount\n") == 0);
      header = false;
      continue;
    }
    char profile[32], signing[32], scope[32], op[32], account[32];
    CHECK(sscanf(line, "%31[^\t]\t%31[^\t]\t%31[^\t]\t%31[^\t]\t%31[^\t\n]", profile, signing, scope, op, account) == 5);
    a7_row_t r = {strcmp(profile, "strict") == 0, strcmp(signing, "signed") == 0, strcmp(scope, "tenant") == 0,
                  strcmp(op, "reset") == 0 ? 0 : strcmp(op, "restore") == 0 ? 1 : 2, strcmp(account, "recreate") == 0};
    CHECK(strcmp(op, "reset") == 0 || strcmp(op, "restore") == 0 || strcmp(op, "recreate_session") == 0);
    if (r.strict && r.signing && !r.tenant && r.op == 0) seed_reset = true;
    if (!r.strict && !r.signing && r.op == 1) seed_restore = true;
    a7_run_row(&r);
    rows++;
  }
  fclose(f);
  CHECK(rows >= 8U && seed_reset && seed_restore);
}

/* IDOR: a token of one session is no caller of another session, nor of the daemon's project, nor the other way
   round, though every project has an account u1 the rules admit. The audience refuses it first; a token re-signed
   with the other project's audience (what only a holder of the session key makes) is refused by the epoch. */
static FEMU_TEST_NOINLINE void test_strict_auth_7_cross_session(void) {
  for (int cfg = 0; cfg < 4; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0;
    a7_env_t a;
    a7_open(&a, strict, signing, true);
    if (strict) {
      sac_env_t *e = &a.x.e;
      const char *config = "/identitytoolkit.googleapis.com/admin/v2/projects/" A7_P "/config";
      const char *send = "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode";
      const char *sms = "{\"phoneNumber\":\"+16505550109\"}";
      r3_blocking_stub_t stub = {.reject_kind = -1};
      e->svc.trigger_ctx = &stub;
      e->svc.on_auth_blocking = r3_blocking_stub;
      CHECK(sac_owner(e, "PATCH", config, "updateMask=signIn.phoneNumber.enabled",
                      "{\"signIn\":{\"phoneNumber\":{\"enabled\":true}}}") == 200U);
      CHECK(sac_is(e, sac_req(e, "POST", send, A7_KEY, NULL, sms), 200U, "sessionInfo"));
      CHECK(sac_owner(e, "PATCH", config, "updateMask=blockingFunctions.triggers.beforeSendSms",
                      "{\"blockingFunctions\":{\"triggers\":{\"beforeSendSms\":{\"functionUri\":\"fireemu://functions/" A7_P "/us-central1/sms\"}}}}") == 200U);
      uint64_t seq = e->svc.next_oob_seq;
      CHECK(sac_is(e, sac_req(e, "POST", send, A7_KEY, NULL, sms), 400U,
                   "BLOCKING_FUNCTION_ERROR_RESPONSE : SMS handler unavailable"));
      CHECK(!sac_has(e, "sessionInfo") && stub.calls[3] == 0U && e->svc.next_oob_seq == seq);
      e->svc.on_auth_blocking = NULL;
      e->svc.trigger_ctx = NULL;
    }
    static const char *const k_projects[] = {"p1", A7_P, A7_Q};
    const char *toks[3];
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(a7_create_u1(&a, k_projects[i], NULL) == 200U);
      toks[i] = a7_sign_in(&a, k_projects[i], NULL);
      CHECK(toks[i] != NULL);
      CHECK(a7_all_ok(a7_surfaces(&a, k_projects[i], NULL, toks[i])));
    }
    for (size_t from = 0U; from < 3U; from++) {
      for (size_t to = 0U; to < 3U; to++) {
        if (from == to) continue;
        a7_answer_t r = a7_surfaces(&a, k_projects[to], NULL, toks[from]);
        CHECK(strcmp(r.lookup, "INVALID_ID_TOKEN") == 0);
        /* The emulator profile's unsigned session takes any unsigned token on Firestore and Storage, as the
           official emulator does; every other session refuses another project's token. */
        if (strict || signing) CHECK(r.firestore != 200U && r.storage != 200U);
      }
    }
    if (signing) {
      /* The audience and issuer rewritten to the other session's: the epoch is the first session's. */
      const char *forged = a6_resign(&a.x, toks[1], "demo-second", "demo-third");
      forged = a6_resign(&a.x, forged, "demo-second", "demo-third");
      a7_answer_t r = a7_surfaces(&a, A7_Q, NULL, forged);
      CHECK(strcmp(r.lookup, "INVALID_ID_TOKEN") == 0 && r.firestore != 200U && r.storage != 200U);
      /* The daemon's token rewritten to a session's project: it names no epoch. */
      const char *bare = a6_resign(&a.x, toks[0], "/p1\"", "/demo-second\"");
      bare = a6_resign(&a.x, bare, "\"aud\":\"p1\"", "\"aud\":\"demo-second\"");
      r = a7_surfaces(&a, A7_P, NULL, bare);
      CHECK(strcmp(r.lookup, "INVALID_ID_TOKEN") == 0 && r.firestore != 200U && r.storage != 200U);
      /* A session's token rewritten to the daemon's project carries an epoch the daemon does not judge, as the
         reference does not (its store has none): the daemon's account answers, as for its own token. */
      const char *up = a6_resign(&a.x, toks[1], "/demo-second\"", "/p1\"");
      up = a6_resign(&a.x, up, "\"aud\":\"demo-second\"", "\"aud\":\"p1\"");
      CHECK(a7_all_ok(a7_surfaces(&a, "p1", NULL, up)));
    }
    a7_close(&a);
  }
}

/* A token whose epoch was changed, removed, or emptied (what only a holder of the session key makes) is refused on
   every surface, as is one whose epoch is another tenant's. The unchanged token stands. */
static FEMU_TEST_NOINLINE void test_strict_auth_7_epoch_forged(void) {
  for (int strict = 0; strict <= 1; strict++) {
    a7_env_t a;
    a7_open(&a, strict != 0, true, false);
    CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
    const char *tok = a7_sign_in(&a, A7_P, NULL);
    CHECK(tok != NULL);
    CHECK(a7_all_ok(a7_surfaces(&a, A7_P, NULL, a6_resign(&a.x, tok, NULL, NULL))));
    const char *epoch = a7_epoch(&a, tok);
    char from[96], to[96];
    snprintf(from, sizeof(from), "\"fireemu_session_epoch\":\"%s\",", epoch);
    const char *variants[4];
    variants[0] = a6_resign(&a.x, tok, from, "");
    snprintf(to, sizeof(to), "\"fireemu_session_epoch\":\"\",");
    variants[1] = a6_resign(&a.x, tok, from, to);
    char flipped[FEMU_SESSION_EPOCH_HEX + 1U];
    memcpy(flipped, epoch, sizeof(flipped));
    flipped[0] = flipped[0] == '0' ? '1' : '0';
    snprintf(to, sizeof(to), "\"fireemu_session_epoch\":\"%s\",", flipped);
    variants[2] = a6_resign(&a.x, tok, from, to);
    snprintf(to, sizeof(to), "\"fireemu_session_epoch\":7,");
    variants[3] = a6_resign(&a.x, tok, from, to);
    for (size_t i = 0U; i < 4U; i++) {
      a7_answer_t r = a7_surfaces(&a, A7_P, NULL, variants[i]);
      CHECK(strcmp(r.lookup, "INVALID_ID_TOKEN") == 0 && r.firestore == (strict ? 403U : 401U) && r.storage == 401U);
    }
    /* A tenant's epoch on the project's token. */
    const char *t = a7_tenant(&a, A7_P);
    CHECK(a7_create_u1(&a, A7_P, t) == 200U);
    const char *t_tok = a7_sign_in(&a, A7_P, t);
    snprintf(to, sizeof(to), "\"fireemu_session_epoch\":\"%s\",", a7_epoch(&a, t_tok));
    a7_answer_t r = a7_surfaces(&a, A7_P, NULL, a6_resign(&a.x, tok, from, to));
    CHECK(strcmp(r.lookup, "INVALID_ID_TOKEN") == 0 && r.firestore != 200U && r.storage == 401U);
    a7_close(&a);
  }
}

/* A session deleted and registered again under the same project starts empty with a new epoch: a token of the first
   one is refused even once an account u1 exists again, and the deleted session's token is refused while the project
   has no session at all (it reaches no store, and never the daemon's account u1). */
static FEMU_TEST_NOINLINE void test_strict_auth_7_recreated_session(void) {
  for (int cfg = 0; cfg < 4; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0;
    a7_env_t a;
    a7_open(&a, strict, signing, false);
    CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
    CHECK(a7_create_u1(&a, "p1", NULL) == 200U);
    const char *tok = a7_sign_in(&a, A7_P, NULL);
    CHECK(femu_session_scope_remove(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P)) == 200U);
    CHECK(femu_session_scope_remove(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P)) == 404U);
    /* No session: the key is unknown, and the token reads nothing. */
    CHECK(sac_req(&a.x.e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", A7_KEY, NULL, sat_token_body(&a.x.e, tok, NULL)) == 400U &&
          !sac_has(&a.x.e, "u1@example.com"));
    /* The project's path without its key: refused (403 under strict, which asks for a credential there). */
    uint16_t gone_st = sac_req(&a.x.e, "POST", A7_IDTK "/accounts:lookup", "", NULL, sat_token_body(&a.x.e, tok, NULL));
    CHECK((gone_st == 400U || gone_st == 403U) && !sac_has(&a.x.e, "u1@example.com"));
    if (strict || signing) {
      CHECK(w1_storage(&a.x, "GET", A7_OBJECT, "", w1_authz(&a.x, "Firebase", tok), "") != 200U);
      CHECK(w1_firestore(&a.x, A7_DOC, w1_authz(&a.x, "Bearer", tok)) != 200U);
    }
    /* Its data went with it. */
    CHECK(sac_req(&a.x.e, "GET", A7_DOC, "", "Bearer owner", "") == 404U);
    CHECK(w1_storage(&a.x, "GET", A7_OBJECT, "", "Bearer owner", "") == 404U);
    a7_register(a.reg, A7_P, "second-key");
    a7_seed(&a, A7_P);
    CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
    a7_answer_t r = a7_surfaces(&a, A7_P, NULL, tok);
    a7_row_t row = {strict, signing, false, 2, true};
    a7_answer_t want = a7_expected_after(&row);
    CHECK(strcmp(r.lookup, want.lookup) == 0 && r.firestore == want.firestore && r.storage == want.storage);
    const char *fresh = a7_sign_in(&a, A7_P, NULL);
    CHECK(fresh != NULL && a7_all_ok(a7_surfaces(&a, A7_P, NULL, fresh)));
    a7_close(&a);
  }
}

/* A session's reset wipes its accounts, tenants, documents and objects and nothing of another session's or the
   daemon's; its snapshots stay. The daemon's session cannot be reset here (its routes are the server's), and an
   unknown session is 404. */
static FEMU_TEST_NOINLINE void test_strict_auth_7_reset_scope(void) {
  a7_env_t a;
  a7_open(&a, true, true, true);
  static const char *const k_projects[] = {"p1", A7_P, A7_Q};
  for (size_t i = 0U; i < 3U; i++) CHECK(a7_create_u1(&a, k_projects[i], NULL) == 200U);
  const char *t = a7_tenant(&a, A7_P);
  CHECK(a7_create_u1(&a, A7_P, t) == 200U);
  const char *q_tok = a7_sign_in(&a, A7_Q, NULL);
  const char *home = a7_sign_in(&a, "p1", NULL);
  CHECK(sac_owner(&a.x.e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/" A7_P "/config",
                  "updateMask=signIn.allowDuplicateEmails", "{\"signIn\":{\"allowDuplicateEmails\":true}}") == 200U);
  CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P), femu_slice_from_cstr("kept"), "c", NULL, NULL) == 200U);
  CHECK(femu_session_scope_reset(&a.x.e.svc, a.reg, femu_slice_from_cstr(A7_P)) == 200U);
  /* Its own: gone. */
  CHECK(sac_owner_post(&a.x.e, A7_IDTK "/accounts:lookup", "{\"localId\":[\"u1\"]}") == 200U && !sac_has(&a.x.e, "u1@example.com"));
  CHECK(sac_owner(&a.x.e, "GET", A7_IDTK2 "/tenants", "", "") == 200U && !sac_has(&a.x.e, t));
  CHECK(sac_req(&a.x.e, "GET", A7_DOC, "", "Bearer owner", "") == 404U);
  CHECK(w1_storage(&a.x, "GET", A7_OBJECT, "", "Bearer owner", "") == 404U);
  /* The others': as they were, and their tokens still stand. */
  CHECK(a7_all_ok(a7_surfaces(&a, A7_Q, NULL, q_tok)));
  CHECK(a7_all_ok(a7_surfaces(&a, "p1", NULL, home)));
  /* Its configuration stays (store.rs `clear` keeps it): what only the session set (before the reset, below) is still
     set, tenants are still allowed and a new one is made without allowing them again; the daemon's configuration
     never had it. */
  CHECK(sac_owner(&a.x.e, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/" A7_P "/config", "", "") == 200U &&
        sac_has(&a.x.e, "\"allowDuplicateEmails\":true"));
  CHECK(sac_owner(&a.x.e, "POST", A7_IDTK2 "/tenants", "", "{\"displayName\":\"again\"}") == 200U);
  CHECK(sac_owner(&a.x.e, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config", "", "") == 200U &&
        !sac_has(&a.x.e, "\"allowDuplicateEmails\":true"));
  /* The snapshot stays. */
  const femu_session_snapshots_t *snaps = femu_session_scope_snapshots(a.reg, femu_slice_from_cstr(A7_P));
  CHECK(snaps != NULL && snaps->count == 1U);
  CHECK(femu_session_scope_reset(&a.x.e.svc, a.reg, femu_slice_from_cstr("default")) == 400U);
  CHECK(femu_session_scope_reset(&a.x.e.svc, a.reg, femu_slice_from_cstr("nobody")) == 404U);
  a7_close(&a);
}

/* The daemon's reset and restore are the default session's (`Scope::AllExcept`): a named session's accounts,
   documents, objects and epoch are as they were, and its tokens still stand. */
static FEMU_TEST_NOINLINE void test_strict_auth_7_default_keeps_sessions(void) {
  for (int restore = 0; restore <= 1; restore++) {
    a7_env_t a;
    a7_open(&a, true, true, false);
    CHECK(a7_create_u1(&a, "p1", NULL) == 200U);
    if (restore) CHECK(femu_services_checkpoint(&a.x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
    CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
    const char *tok = a7_sign_in(&a, A7_P, NULL);
    CHECK(sac_req(&a.x.e, "PATCH", "/v1/projects/" A7_P "/databases/(default)/documents/c/b", "", "Bearer owner", "{\"fields\":{}}") == 200U);
    if (restore) {
      CHECK(femu_services_restore(&a.x.e.svc, femu_slice_from_cstr("cp"), NULL) == FEMU_STORE_OK);
    } else {
      CHECK(femu_services_reset_all(&a.x.e.svc));
    }
    CHECK(a7_all_ok(a7_surfaces(&a, A7_P, NULL, tok)));
    CHECK(sac_req(&a.x.e, "GET", "/v1/projects/" A7_P "/databases/(default)/documents/c/b", "", "Bearer owner", "") == 200U);
    /* The daemon's own went back. */
    CHECK(sac_owner_post(&a.x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "{\"localId\":[\"u1\"]}") == 200U);
    CHECK(sac_has(&a.x.e, "u1@example.com") == (restore != 0));
    a7_close(&a);
  }
}

/* A session's snapshots: captured and restored for that session alone (another session's and the daemon's state do
   not move back), a name of 1 to 64 of `[A-Za-z0-9._-]`, at most 16 (a capture over a held name replaces it), a name
   another session holds or none holds is 404, and a deleted snapshot is gone. */
static FEMU_TEST_NOINLINE void test_strict_auth_7_session_snapshots(void) {
  a7_env_t a;
  a7_open(&a, false, true, true);
  femu_slice_t p = femu_slice_from_cstr(A7_P), q = femu_slice_from_cstr(A7_Q);
  CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
  bool replaced = true;
  size_t retained = 0U;
  CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_cstr("s1"), "2023-11-14T22:40:00Z", &replaced, &retained) == 200U);
  CHECK(!replaced && retained == 1U);
  /* After the capture: an account in each project, a second document in the session. */
  CHECK(sac_owner_post(&a.x.e, A7_IDTK "/accounts", "{\"localId\":\"u2\",\"email\":\"u2@example.com\"}") == 200U);
  CHECK(a7_create_u1(&a, A7_Q, NULL) == 200U);
  CHECK(a7_create_u1(&a, "p1", NULL) == 200U);
  CHECK(sac_req(&a.x.e, "PATCH", "/v1/projects/" A7_P "/databases/(default)/documents/c/b", "", "Bearer owner", "{\"fields\":{}}") == 200U);
  CHECK(w1_storage(&a.x, "POST", A7_BUCKET, "name=g.txt", "Bearer owner", "y") == 200U);
  const char *clock = NULL;
  CHECK(femu_session_scope_restore(&a.x.e.svc, a.reg, p, femu_slice_from_cstr("s1"), &clock) == 200U);
  CHECK(clock != NULL && strcmp(clock, "2023-11-14T22:40:00Z") == 0);
  CHECK(sac_owner_post(&a.x.e, A7_IDTK "/accounts:lookup", "{\"localId\":[\"u1\",\"u2\"]}") == 200U && sac_has(&a.x.e, "u1@example.com") &&
        !sac_has(&a.x.e, "u2@example.com"));
  CHECK(sac_req(&a.x.e, "GET", "/v1/projects/" A7_P "/databases/(default)/documents/c/b", "", "Bearer owner", "") == 404U);
  CHECK(sac_req(&a.x.e, "GET", A7_DOC, "", "Bearer owner", "") == 200U);
  CHECK(w1_storage(&a.x, "GET", A7_BUCKET "/g.txt", "", "Bearer owner", "") == 404U);
  CHECK(w1_storage(&a.x, "GET", A7_OBJECT, "", "Bearer owner", "") == 200U);
  /* The others kept what they made after the capture. */
  CHECK(sac_owner_post(&a.x.e, "/identitytoolkit.googleapis.com/v1/projects/" A7_Q "/accounts:lookup", "{\"localId\":[\"u1\"]}") == 200U &&
        sac_has(&a.x.e, "u1@example.com"));
  CHECK(sac_owner_post(&a.x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "{\"localId\":[\"u1\"]}") == 200U &&
        sac_has(&a.x.e, "u1@example.com"));
  /* Names. */
  static const char *const k_bad[] = {"", "bad name", "a/b", "x\x01", "\xc3\xa9"};
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_cstr(k_bad[i]), "c", NULL, NULL) == 400U);
  }
  CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_bytes((const uint8_t *)"a\0b", 3U), "c", NULL, NULL) == 400U);
  char long_name[66];
  memset(long_name, 'n', 65U);
  long_name[65] = '\0';
  CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_cstr(long_name), "c", NULL, NULL) == 400U);
  long_name[64] = '\0';
  CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_cstr(long_name), "c", NULL, NULL) == 200U);
  CHECK(femu_session_scope_drop(a.reg, p, femu_slice_from_cstr(long_name), &retained) == 200U && retained == 1U);
  /* Another session's name is not this one's. */
  CHECK(femu_session_scope_restore(&a.x.e.svc, a.reg, q, femu_slice_from_cstr("s1"), NULL) == 404U);
  CHECK(femu_session_scope_drop(a.reg, q, femu_slice_from_cstr("s1"), NULL) == 404U);
  CHECK(femu_session_scope_restore(&a.x.e.svc, a.reg, p, femu_slice_from_cstr("nope"), NULL) == 404U);
  /* The budget: 16, and a held name is replaced. */
  for (int i = 2; i <= 16; i++) {
    char name[8];
    snprintf(name, sizeof(name), "s%d", i);
    CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_cstr(name), "c", &replaced, &retained) == 200U);
    CHECK(!replaced && retained == (size_t)i);
  }
  CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_cstr("s17"), "c", NULL, NULL) == 429U);
  CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_cstr("s1"), "d", &replaced, &retained) == 200U);
  CHECK(replaced && retained == 16U);
  const femu_session_snapshots_t *snaps = femu_session_scope_snapshots(a.reg, p);
  CHECK(snaps != NULL && snaps->count == 16U);
  for (size_t i = 1U; i < snaps->count; i++) {
    femu_slice_t x = femu_session_snap_name(snaps->items[i - 1U]), y = femu_session_snap_name(snaps->items[i]);
    CHECK(femu_slice_cmp(x, y) < 0);
  }
  CHECK(femu_session_scope_drop(a.reg, p, femu_slice_from_cstr("s1"), &retained) == 200U && retained == 15U);
  CHECK(femu_session_scope_drop(a.reg, p, femu_slice_from_cstr("s1"), NULL) == 404U);
  CHECK(femu_session_scope_restore(&a.x.e.svc, a.reg, p, femu_slice_from_cstr("s1"), NULL) == 404U);
  CHECK(femu_session_scope_snapshots(a.reg, femu_slice_from_cstr("default")) == NULL);
  a7_close(&a);
}

/* Firestore and Cloud Storage judge a session's token, its tenant's included, against the session's own store: the
   account and the tenant must be the session's (a disabled or deleted account is refused by Storage, a tenant must
   exist), whatever the daemon's store holds. */
static FEMU_TEST_NOINLINE void test_strict_auth_7_store_for(void) {
  for (int cfg = 0; cfg < 4; cfg++) {
    bool strict = (cfg & 1) != 0, signing = (cfg & 2) != 0;
    a7_env_t a;
    a7_open(&a, strict, signing, false);
    /* Registry lookups select the named store only for its own key or path. */
    extern const femu_cow_btree_t *auth_project_store_for_api_key(const femu_services_t *, femu_slice_t);
    femu_services_t *svc = &a.x.e.svc;
    femu_slice_t key = femu_slice_from_cstr("second-key");
    femu_slice_t unknown = femu_slice_from_cstr("unregistered");
    femu_slice_t named = femu_slice_from_cstr(A7_P);
    femu_slice_t daemon = femu_slice_from_cstr("p1");
    CHECK(auth_project_has_named_sessions(svc));
    CHECK(auth_project_api_key_registered(svc, key));
    CHECK(!auth_project_api_key_registered(svc, unknown));
    CHECK(auth_project_store_for_api_key(svc, key) == femu_sessions_auth_store(a.reg, named));
    CHECK(auth_project_store_for_api_key(svc, unknown) == &svc->auth_store);
    femu_rest_path_t path = {.segment_count = 2U, .segments = {femu_slice_from_cstr("projects"), named}};
    femu_http1_req_t req = {0};
    femu_qparams_t params = {0};
    CHECK(femu_slice_eq(auth_project_resolve_target(svc, &req, &path, &params, daemon, &a.x.e.arena), named));
    path.segments[1] = unknown;
    CHECK(femu_slice_eq(auth_project_resolve_target(svc, &req, &path, &params, daemon, &a.x.e.arena), daemon));
    const char *t = a7_tenant(&a, A7_P);
    CHECK(a7_create_u1(&a, A7_P, t) == 200U);
    const char *t_tok = a7_sign_in(&a, A7_P, t);
    CHECK(t_tok != NULL);
    CHECK(a7_all_ok(a7_surfaces(&a, A7_P, t, t_tok)));
    CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
    {
      CHECK(sac_owner_post(&a.x.e, "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword",
                           "{\"targetProjectId\":\"" A7_P "\",\"email\":\"u1@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}") == 200U);
      const char *target_token = sa2_member(&a.x.e, "idToken");
      CHECK(target_token != NULL);
      femu_json_val_t claims;
      CHECK(a7_firebase(&a, target_token, &claims) != NULL);
      const femu_json_val_t *aud = femu_json_object_get(&claims, femu_slice_from_cstr("aud"));
      CHECK(aud != NULL && aud->kind == FEMU_JSON_STRING && femu_slice_eq(aud->u.str_val, named));
      const femu_json_val_t *iss = femu_json_object_get(&claims, femu_slice_from_cstr("iss"));
      CHECK(iss && iss->kind == FEMU_JSON_STRING &&
            femu_slice_eq(iss->u.str_val, femu_slice_from_cstr("https://securetoken.google.com/" A7_P)));
    }
    const char *tok = a7_sign_in(&a, A7_P, NULL);
    CHECK(a7_all_ok(a7_surfaces(&a, A7_P, NULL, tok)));
    /* The daemon has no such tenant and no account u1: neither matters. */
    CHECK(sac_owner_post(&a.x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "{\"localId\":[\"u1\"]}") == 200U &&
          !sac_has(&a.x.e, "u1@example.com"));
    /* The session's account disabled: Storage refuses where it verifies, Firestore reads no account. */
    CHECK(sac_owner_post(&a.x.e, A7_IDTK "/accounts:update", "{\"localId\":\"u1\",\"disableUser\":true}") == 200U);
    if (strict || signing) CHECK(w1_storage(&a.x, "GET", A7_OBJECT, "", w1_authz(&a.x, "Firebase", tok), "") == 401U);
    CHECK(w1_firestore(&a.x, A7_DOC, w1_authz(&a.x, "Bearer", tok)) == 200U);
    /* The daemon's u1, enabled, does not stand in for it. */
    CHECK(a7_create_u1(&a, "p1", NULL) == 200U);
    if (strict || signing) CHECK(w1_storage(&a.x, "GET", A7_OBJECT, "", w1_authz(&a.x, "Firebase", tok), "") == 401U);
    /* The tenant deleted: Storage refuses its token, Firestore honours it (the tenant was made in this run). */
    CHECK(sac_owner(&a.x.e, "DELETE", sat_path(&a.x.e, A7_IDTK2, t, ""), "", "") == 200U);
    CHECK(w1_storage(&a.x, "GET", A7_OBJECT, "", w1_authz(&a.x, "Firebase", t_tok), "") == 401U);
    CHECK(w1_firestore(&a.x, A7_DOC, w1_authz(&a.x, "Bearer", t_tok)) == 200U);
    a7_close(&a);
  }
}

/* `store_for` takes the session's store by reference: entering it allocates no node of the B+tree whatever the
   session holds (the cost of a verification does not grow with the session), and a session deleted, reset or
   restored while a verification holds its store leaves that store readable until the verification leaves (under
   ASan: no read of a released node, no double release). */
static FEMU_TEST_NOINLINE void test_strict_auth_7_store_view(void) {
  for (int change = 0; change < 3; change++) {
    a7_env_t a;
    a7_open(&a, true, true, false);
    femu_slice_t p = femu_slice_from_cstr(A7_P);
    for (int i = 0; i < 40; i++) {
      CHECK(sac_owner_post(&a.x.e, A7_IDTK "/accounts", sa5_fmt(&a.x.e, "{\"localId\":\"m%d\",\"email\":\"m%d@example.com\"}", i, i)) ==
            200U);
    }
    CHECK(a7_create_u1(&a, A7_P, NULL) == 200U);
    if (change == 2) {
      CHECK(femu_session_scope_capture(&a.x.e.svc, a.reg, p, femu_slice_from_cstr("s"), "c", NULL, NULL) == 200U);
    }
    size_t nodes_before = femu_btree_debug_live_nodes();
    femu_session_store_scope_t store;
    CHECK(femu_session_store_enter(&a.x.e.svc, p, &a.x.e.arena, &store) && store.active);
    CHECK(femu_btree_debug_live_nodes() == nodes_before);
    CHECK(femu_auth_view_account(&a.x.e.svc, femu_slice_from_bytes(NULL, 0U), femu_slice_from_cstr("u1"), NULL, &a.x.e.arena) ==
          FEMU_AUTH_VIEW_ACCOUNT_ACTIVE);
    /* The session changes under the verification: removed, reset, or restored to a snapshot taken before u1 left. */
    if (change == 0) CHECK(femu_session_scope_remove(&a.x.e.svc, a.reg, p) == 200U);
    if (change == 1) CHECK(femu_session_scope_reset(&a.x.e.svc, a.reg, p) == 200U);
    if (change == 2) CHECK(femu_session_scope_restore(&a.x.e.svc, a.reg, p, femu_slice_from_cstr("s"), NULL) == 200U);
    /* The verification still reads the store it took. */
    CHECK(femu_auth_view_account(&a.x.e.svc, femu_slice_from_bytes(NULL, 0U), femu_slice_from_cstr("m39"), NULL, &a.x.e.arena) ==
          FEMU_AUTH_VIEW_ACCOUNT_ACTIVE);
    femu_session_store_leave(&a.x.e.svc, &store);
    /* The daemon's store is back: no account of the session is read through it. */
    CHECK(femu_auth_view_account(&a.x.e.svc, femu_slice_from_bytes(NULL, 0U), femu_slice_from_cstr("m39"), NULL, &a.x.e.arena) ==
          FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN);
    a7_close(&a);
  }
}

/* The control routes of a named session through the server (control.rs `session_route`, `reset_session`,
   `snapshot_route`, `delete_session`), with the reference daemon's answers (2026-12-10). */
static FEMU_TEST_NOINLINE void test_strict_auth_7_control_routes(void) {
  static char resp[16384];
  char auth[128];
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-second\",\"apiKeys\":[\"second-key\"]}", resp, sizeof(resp)),
              200U, "{\"buckets\":[],\"created\":true,\"name\":\"demo-second\",\"project\":\"demo-second\"}"));
  s3_ctl(&srv, "POST", "/v1/sessions/demo-second/snapshots", auth, "{\"name\":\"s1\"}", resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"replaced\":false,\"retained\":1") != NULL &&
        strstr(resp, "\"name\":\"s1\"") != NULL && strstr(resp, "\"session\":\"demo-second\"") != NULL &&
        strstr(resp, "\"limit\":16") != NULL && strstr(resp, "\"byteLimit\":1073741824") != NULL);
  s3_ctl(&srv, "POST", "/v1/sessions/demo-second/snapshots", auth, "{\"name\":\"s1\"}", resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"replaced\":true,\"retained\":1") != NULL);
  s3_ctl(&srv, "GET", "/v1/sessions/demo-second/snapshots", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"remaining\":15") != NULL && strstr(resp, "\"name\":\"s1\"") != NULL &&
        strstr(resp, "\"session\":\"demo-second\",\"snapshots\":[{") != NULL);
  s3_ctl(&srv, "POST", "/v1/sessions/demo-second/snapshots/s1:restore", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"name\":\"s1\",\"restored\":true,\"session\":\"demo-second\"}") != NULL);
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/demo-second/snapshots/nope:restore", auth, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no snapshot \\\"nope\\\"\"}}"));
  static const char *const k_bad_bodies[] = {"{\"name\":\"bad name\"}", "{}", "{\"name\":7}", "{\"name\":\"a\\u0000b\"}",
                                             "{\"name\":\"x\\u0001\"}"};
  for (size_t i = 0U; i < sizeof(k_bad_bodies) / sizeof(k_bad_bodies[0]); i++) {
    CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/demo-second/snapshots", auth, k_bad_bodies[i], resp, sizeof(resp)), 400U,
                "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : name ([A-Za-z0-9._-], at most 64 characters) is required\"}}"));
  }
  CHECK(s3_is(s3_ctl(&srv, "PUT", "/v1/sessions/demo-second/snapshots", auth, NULL, resp, sizeof(resp)), 405U,
              "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/demo-second/snapshots/s1", auth, NULL, resp, sizeof(resp)), 405U,
              "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/default/snapshots/s1:restore", auth, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no snapshot \\\"s1\\\"\"}}"));
  s3_ctl(&srv, "DELETE", "/v1/sessions/demo-second/snapshots/s1", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"deleted\":true,\"limit\":16,\"name\":\"s1\",\"retained\":0") != NULL);
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/demo-second/snapshots/s1", auth, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no snapshot \\\"s1\\\"\"}}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/demo-second/reset", auth, NULL, resp, sizeof(resp)), 200U,
              "{\"project\":\"demo-second\",\"reset\":true,\"scope\":\"project\",\"session\":\"demo-second\"}"));
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/sessions/demo-second", auth, NULL, resp, sizeof(resp)), 200U,
              "{\"deleted\":true,\"project\":\"demo-second\",\"session\":\"demo-second\"}"));
  CHECK(s3_is(s3_ctl(&srv, "POST", "/v1/sessions/demo-second/reset", auth, NULL, resp, sizeof(resp)), 404U,
              "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session \\\"demo-second\\\" (POST /v1/sessions creates one)\"}}"));
  /* Without the control token: refused before any route. */
  s3_ctl(&srv, "POST", "/v1/sessions/demo-second/reset", "", NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") != resp);
  femu_server_destroy(&srv);
}

/* --- An identity provider linked onto a shared address by an account with a second factor (femu_auth.c, the link
   path's `auth_email_taken`; reference store.rs `link_federated` 4462-4500 sets no address) --- */

/* A `signInWithIdp` of `provider` for subject `sub` asserting `email` (verified). */
static uint16_t a7_idp(sac_env_t *e, const char *provider, const char *sub, const char *email) {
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
                    sa5_fmt(e, "{\"postBody\":\"providerId=%s&id_token=%s\",\"requestUri\":\"http://localhost\",\"returnSecureToken\":true}",
                            provider, encoded));
}

/* An account without an address, found by its own github identity, with a second factor (the project enables
   multi-factor sign-in, so its phone factor gates): the identity asserts an address. The gate writes the link before
   the second step (femu_auth.c, the existing-account branch of `signInWithIdp`). An address two accounts hold after a
   strict import is not given to it (`link_federated` sets no address, store.rs 4462-4500): the answer asks for the
   second factor, and the address keeps exactly its two holders. An address nobody holds is taken by the same path. */
static FEMU_TEST_NOINLINE void test_strict_auth_7_mfa_link_shared_email(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sac_owner(&e, "PATCH", "/identitytoolkit.googleapis.com/v2/projects/p1/config", "updateMask=mfa",
                  "{\"mfa\":{\"state\":\"ENABLED\",\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":1}}]}}") ==
        200U);
  CHECK(sac_owner_post(&e, kA6Accounts, "{\"localId\":\"s-a\",\"email\":\"pair@example.com\",\"emailVerified\":true}") == 200U);
  CHECK(a6_import(&e, NULL, "s-b", "pair@example.com", NULL) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(strcmp(a6_owners(&e, NULL, "pair@example.com"), "s-a,s-b,") == 0);
  static const char *const k_users[2][3] = {{"kim", "gh-kim", "pair@example.com"}, {"lou", "gh-lou", "fresh@example.com"}};
  for (size_t i = 0U; i < 2U; i++) {
    const char *uid = k_users[i][0], *sub = k_users[i][1], *email = k_users[i][2];
    CHECK(sac_owner_post(&e, kSa3BatchCreate,
                         sa5_fmt(&e, "{\"users\":[{\"localId\":\"%s\",\"providerUserInfo\":[{\"providerId\":\"github.com\",\"rawId\":\"%s\"}]}]}",
                                 uid, sub)) == 200U &&
          sac_body_is(&e, kSa3Imported));
    CHECK(sac_owner_post(&e, kA6Update,
                         sa5_fmt(&e, "{\"localId\":\"%s\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+1555555019%zu\"}]}}", uid, i)) == 200U);
    /* The sign-in reaches the account by its identity and stops at the second factor. */
    CHECK(a7_idp(&e, "github.com", sub, email) == 200U);
    CHECK(sac_has(&e, "mfaPendingCredential") && sac_has(&e, "\"isNewUser\":false") && !sac_has(&e, "\"idToken\""));
    CHECK(sac_owner_post(&e, kSa3Lookup, sa5_fmt(&e, "{\"localId\":[\"%s\"]}", uid)) == 200U);
    /* The account's own address (the identity keeps the asserted one in its provider entry either way). */
    bool took = sac_has(&e, sa5_fmt(&e, "\"localId\":\"%s\",\"email\":\"%s\"", uid, email));
    if (i == 0U) {
      /* Denied: the shared address is not given, and it keeps exactly its two holders. */
      CHECK(!took);
      CHECK(strcmp(a6_owners(&e, NULL, email), "s-a,s-b,") == 0);
    } else {
      /* Allowed: an address nobody holds is the account's, and the account is its only holder. */
      CHECK(took);
      CHECK(strcmp(a6_owners(&e, NULL, email), "lou,") == 0);
    }
  }
  sac_close(&e);
}
