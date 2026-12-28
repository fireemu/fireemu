/* The joins between products that no product owned: the ID tokens of a session that signs them
   (`auth.idTokenSigning: session-rsa`) as Firestore and Cloud Storage read them, the session's JWKS, the per-run
   Storage capability the server draws at startup, and the control API's rules routes. test/test_main.c includes this
   file after test_infra_s3.inc, whose `s3_*` helpers it shares with the `sac_*`, `sa2_*` and `sat_*` helpers of the
   Auth files; each suite is listed in FEMU_TEST_SUITES_WIRING_1 and in test/suites/70-wiring-1.suite.

   Reference: core-auth `jwt.rs` (`decode_token` 726-778, `validate_token_claims` 1380-1470, `mock_fallback`
   1117-1149), adapter-grpc `rules.rs` `principal_from_authorization_with_project` 932-1039, adapter-http `storage.rs`
   `principal_or_message` 2684-2801, `identity_toolkit.rs` `JWKS_PATHS` 1884-1887 and `Handler::Jwks` 5603-5619,
   `fireemu/src/main.rs` `child_environment` 3330-3372 and `daemon.rs` 2832. */

#include "femu_bearer.h"
#include "femu_auth_keys.h"

#define FEMU_TEST_SUITES_WIRING_1(X)       \
  X(test_wiring_1_issued_tokens)           \
  X(test_wiring_1_token_matrix)            \
  X(test_wiring_1_tenants_and_projects)    \
  X(test_wiring_1_decode_agrees_with_auth) \
  X(test_wiring_1_claims)                  \
  X(test_wiring_1_edges)                   \
  X(test_wiring_1_storage_refusals)        \
  X(test_wiring_1_storage_accounts)        \
  X(test_wiring_1_unsigned_sessions_keep)  \
  X(test_wiring_1_jwks)                    \
  X(test_wiring_1_capability_published)    \
  X(test_wiring_1_capability_withheld)     \
  X(test_wiring_1_capability_cli)          \
  X(test_wiring_1_rules_routes)            \
  X(test_wiring_1_reset_restore_whole)     \
  X(test_wiring_1_unsigned_epoch)

/* Declared in native/services/femu_auth_internal.h, which the tests do not include. */
bool auth_decode_session_jwt(const femu_services_t *svc, femu_slice_t tok, femu_arena_t *arena, femu_json_val_t *out_claims);

#define W1_DOC "/v1/projects/p1/databases/(default)/documents/c/a"
#define W1_OBJECT "/v0/b/p1.appspot.com/o/f.txt"
#define W1_OTHER_KID "00112233aabbccdd"

/* An Auth, Firestore and Storage environment of project p1 whose session signs its tokens. Firestore and Storage
   Rules let only uid `u1` read; one document and one object exist. */
typedef struct {
  sac_env_t e;
  char kid[17];
  int64_t now_s;
  uint16_t st_status;
  femu_slice_t st_body;
} w1_env_t;

/* Another RSA key, drawn once: what a token forged outside the session is signed with. */
static const femu_rsa2048_key_t *w1_other_key(void) {
  static femu_rsa2048_key_t key;
  static bool drawn = false;
  if (!drawn) {
    CHECK(femu_rsa2048_generate(&key));
    drawn = true;
  }
  return &key;
}

/* One request on the Storage port with the whole `Authorization` value `authz` (none when NULL). */
static uint16_t w1_storage(w1_env_t *x, const char *method, const char *path, const char *query, const char *authz,
                           const char *body) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query);
  req.body = femu_slice_from_cstr(body);
  if (authz != NULL) {
    req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(authz)};
    req.header_count = 1U;
  }
  const char *reason = NULL, *ct = NULL;
  femu_http_header_t xh[40];
  size_t xhc = 0U;
  x->st_status = 0U;
  CHECK(femu_test_storage_serve(&x->e.svc, &req, femu_slice_from_cstr("p1"), x->e.c.now, &x->e.arena, &x->st_status,
                                 &reason, &ct, xh, 40U, &xhc, &x->st_body, true));
  return x->st_status;
}

static bool w1_storage_has(const w1_env_t *x, const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0U; i + n <= x->st_body.len; i++) {
    if (memcmp(x->st_body.ptr + i, needle, n) == 0) return true;
  }
  return false;
}

/* A Firestore REST GET of `path` with the whole `Authorization` value. */
static uint16_t w1_firestore(w1_env_t *x, const char *path, const char *authz) {
  return sac_req(&x->e, "GET", path, "", authz, "");
}

static void w1_open_with(w1_env_t *x, bool strict, bool signing) {
  memset(x, 0, sizeof(*x));
  sac_open(&x->e, strict ? SAC_STRICT : SAC_EMULATOR);
  x->e.svc.project_id = femu_slice_from_cstr("p1");
  x->e.svc.profile.auth_project_numbers = kSa2ProjectNumbers;
  x->e.svc.profile.auth_project_number_count = 1U;
  x->e.svc.profile.id_token_signing_session_rsa = signing;
  x->now_s = femu_services_i128_to_ts(x->e.c.now).seconds;
  CHECK(femu_services_set_rules(&x->e.svc,
                                femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match "
                                                     "/databases/{db}/documents/{p=**} { allow read: if request.auth != "
                                                     "null && request.auth.uid == 'u1'; } }"),
                                NULL, NULL) == FEMU_CEL_OK);
  CHECK(femu_services_set_storage_rules(&x->e.svc,
                                        femu_slice_from_cstr("rules_version = '2';\nservice firebase.storage {\n  match "
                                                             "/b/{bucket}/o {\n    match /{all=**} { allow read: if "
                                                             "request.auth != null && request.auth.uid == 'u1'; }\n  }\n}\n"),
                                        NULL, NULL) == FEMU_CEL_OK);
  CHECK(sac_req(&x->e, "PATCH", W1_DOC, "", "Bearer owner", "{\"fields\":{}}") == 200U);
  uint16_t st = w1_storage(x, "POST", "/v0/b/p1.appspot.com/o", "name=f.txt", "Bearer owner", "x");
  if (st != 200U) fprintf(stderr, "w1 seed object: %u %.*s\n", st, (int)x->st_body.len, (const char *)x->st_body.ptr);
  CHECK(st == 200U);
  /* The first Auth request draws the session key. Only the administrator's sign-up chooses the uid the rules name;
     Cloud Storage takes a token only while its account exists. */
  CHECK(sac_owner_post(&x->e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                       "{\"localId\":\"u1\",\"email\":\"u1@example.com\",\"password\":\"password123\"}") == 200U);
  if (signing) {
    uint8_t n_be[FEMU_RSA2048_BYTES];
    CHECK(x->e.svc.auth_session_key_ready);
    sa2_session_kid(&x->e, x->kid, n_be);
    CHECK(strcmp(x->kid, x->e.svc.auth_session_kid) == 0);
  }
}

static void w1_open(w1_env_t *x, bool strict) { w1_open_with(x, strict, true); }

static void w1_close(w1_env_t *x) { sac_close(&x->e); }

typedef enum { W1_ALG_RS256, W1_ALG_NONE, W1_ALG_HS256 } w1_alg_t;
typedef enum { W1_SIG_SESSION, W1_SIG_OTHER, W1_SIG_BROKEN, W1_SIG_EMPTY } w1_sig_t;
typedef enum { W1_KID_SESSION, W1_KID_OTHER, W1_KID_ABSENT } w1_kid_t;
typedef enum { W1_EXP_FRESH, W1_EXP_LEEWAY, W1_EXP_EXPIRED } w1_exp_t;

typedef struct {
  w1_alg_t alg;
  w1_sig_t signature;
  w1_kid_t kid;
  w1_exp_t expiry;
  const char *audience; /* the `aud` claim */
  const char *issuer;   /* the project of the `iss` claim */
  const char *tenant;   /* `firebase.tenant` (NULL: none) */
  const char *uid;
} w1_spec_t;

/* The token an account of the session would carry, unless a field says otherwise. */
static w1_spec_t w1_good(void) {
  w1_spec_t s = {W1_ALG_RS256, W1_SIG_SESSION, W1_KID_SESSION, W1_EXP_FRESH, "p1", "p1", NULL, "u1"};
  return s;
}

/* The claims text of `s` at the environment's clock: signed in and issued 10 s ago for an hour (fresh), expired 10 s
   ago (inside Firestore's 30 s allowance), or expired exactly 30 s ago. */
static const char *w1_claims(w1_env_t *x, const w1_spec_t *s) {
  int64_t exp = s->expiry == W1_EXP_FRESH ? x->now_s + 3590 : s->expiry == W1_EXP_LEEWAY ? x->now_s - 10 : x->now_s - 30;
  char tenant[128] = "";
  if (s->tenant != NULL) snprintf(tenant, sizeof(tenant), ",\"tenant\":\"%s\"", s->tenant);
  char *out = (char *)femu_arena_alloc(&x->e.arena, 768U);
  CHECK(out != NULL);
  int n = snprintf(out, 768U,
                   "{\"iss\":\"https://securetoken.google.com/%s\",\"aud\":\"%s\",\"auth_time\":%lld,\"user_id\":\"%s\","
                   "\"sub\":\"%s\",\"iat\":%lld,\"exp\":%lld,\"firebase\":{\"identities\":{},\"sign_in_provider\":"
                   "\"password\"%s}}",
                   s->issuer, s->audience, (long long)(exp - 3600), s->uid, s->uid, (long long)(exp - 3600), (long long)exp,
                   tenant);
  CHECK(n > 0 && n < 768);
  return out;
}

/* A token of `header` and `claims` signed as `signature` says. */
static const char *w1_sign(w1_env_t *x, const char *header, const char *claims, w1_sig_t signature) {
  const femu_rsa2048_key_t *key =
      signature == W1_SIG_EMPTY ? NULL : signature == W1_SIG_OTHER ? w1_other_key() : &x->e.svc.auth_session_key;
  const char *made = sa2_make_jwt(&x->e.arena, header, claims, key);
  if (signature != W1_SIG_BROKEN) return made;
  /* One character of the session's own signature changed. */
  size_t len = strlen(made);
  char *broken = (char *)femu_arena_alloc(&x->e.arena, len + 1U);
  CHECK(broken != NULL);
  memcpy(broken, made, len + 1U);
  broken[len - 100U] = broken[len - 100U] == 'A' ? 'B' : 'A';
  return broken;
}

static const char *w1_header(w1_env_t *x, w1_alg_t alg, w1_kid_t kid) {
  static const char *const k_alg[] = {"RS256", "none", "HS256"};
  char *out = (char *)femu_arena_alloc(&x->e.arena, 128U);
  CHECK(out != NULL);
  if (kid == W1_KID_ABSENT) {
    snprintf(out, 128U, "{\"alg\":\"%s\",\"typ\":\"JWT\"}", k_alg[alg]);
  } else {
    snprintf(out, 128U, "{\"alg\":\"%s\",\"kid\":\"%s\",\"typ\":\"JWT\"}", k_alg[alg], kid == W1_KID_SESSION ? x->kid : W1_OTHER_KID);
  }
  return out;
}

static const char *w1_token(w1_env_t *x, const w1_spec_t *s) {
  return w1_sign(x, w1_header(x, s->alg, s->kid), w1_claims(x, s), s->signature);
}

/* `<scheme> <token>` in the arena. */
static const char *w1_authz(w1_env_t *x, const char *scheme, const char *token) {
  size_t cap = strlen(scheme) + strlen(token) + 2U;
  char *out = (char *)femu_arena_alloc(&x->e.arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "%s %s", scheme, token);
  return out;
}

static const char *w1_bearer(w1_env_t *x, const w1_spec_t *s) { return w1_authz(x, "Bearer", w1_token(x, s)); }

/* Creates a tenant and returns its ID. */
static const char *w1_tenant(w1_env_t *x, const char *display_name) {
  char body[128];
  snprintf(body, sizeof(body), "{\"displayName\":\"%s\",\"allowPasswordSignup\":true}", display_name);
  return sat_create(&x->e, body);
}

static void w1_delete_tenant(w1_env_t *x, const char *tenant) {
  CHECK(sac_owner(&x->e, "DELETE", sat_path(&x->e, "/identitytoolkit.googleapis.com/v2/projects/p1", tenant, ""), "", "") == 200U);
}

/* The token Auth issues is the token Firestore and Storage take: a sign-up's RS256 ID token reads the document and
   the object its uid may read, in both profiles, and the next account's token does not. Before this wiring Firestore
   took only `alg: none` and refused every token a signing session issued. */
static FEMU_TEST_NOINLINE void test_wiring_1_issued_tokens(void) {
  for (int strict = 0; strict <= 1; strict++) {
    w1_env_t x;
    w1_open(&x, strict != 0);
    CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "u1@example.com", NULL)) == 200U);
    const char *mine = sa2_member(&x.e, "idToken");
    const char *other = sat_sign_up(&x.e, "other@example.com", NULL, NULL);
    sa2_jwt_t jwt = sa2_jwt(&x.e.arena, mine);
    CHECK(strstr(jwt.header, "\"alg\":\"RS256\"") != NULL && strstr(jwt.header, x.kid) != NULL);

    CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", mine)) == 200U);
    CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", other)) == 403U);
    CHECK(w1_firestore(&x, W1_DOC, NULL) == 403U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", mine), "") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Bearer", mine), "") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", other), "") == 403U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", NULL, "") == 403U);
    /* The owner credential is untouched. */
    CHECK(w1_firestore(&x, W1_DOC, "Bearer owner") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);

    /* A signing session takes no unsigned token: neither the shape it would issue without signing nor the SDK's mock
       token (`mock_fallback`: a store with a signer has no mock path). */
    w1_spec_t unsigned_spec = w1_good();
    unsigned_spec.alg = W1_ALG_NONE;
    unsigned_spec.signature = W1_SIG_EMPTY;
    unsigned_spec.kid = W1_KID_ABSENT;
    CHECK(w1_firestore(&x, W1_DOC, w1_bearer(&x, &unsigned_spec)) == (strict ? 403U : 401U));
    const char *mock = sa2_make_jwt(&x.e.arena, "{\"alg\":\"none\",\"type\":\"JWT\"}", "{\"aud\":\"p1\",\"sub\":\"u1\",\"user_id\":\"u1\"}", NULL);
    CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", mock)) == (strict ? 403U : 401U));
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", mock), "") == 403U);
    w1_close(&x);
  }
}

static int w1_pick(const char *value, const char *const *names, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(value, names[i]) == 0) return (int)i;
  }
  fprintf(stderr, "w1: unknown table value %s\n", value);
  CHECK(false);
  return -1;
}

/* The pairwise table `verification/pict/bearer-session-token.tsv` (profile x surface x alg x signature x kid x expiry
   x audience x issuer x tenant). A row is admitted only when the session key signed an RS256 token naming the session
   `kid`, for this project's issuer and audience, not expired (Firestore honours 30 s past `exp`), of no tenant or of
   one this project made. The refusal is each surface's: Firestore answers PERMISSION_DENIED under strict (an expired
   token that is otherwise good UNAUTHENTICATED) and UNAUTHENTICATED in the emulator profile; Storage answers 401, a
   plain 403 for another project's audience under strict, and in the emulator profile treats a token whose signature
   does not stand as no caller at all (the rules then deny). */
static FEMU_TEST_NOINLINE void test_wiring_1_token_matrix(void) {
  static const char *const k_profile[] = {"strict", "emulator"};
  static const char *const k_surface[] = {"firestore", "storage"};
  static const char *const k_alg[] = {"RS256", "none", "HS256"};
  static const char *const k_sig[] = {"session_key", "other_key", "broken", "empty"};
  static const char *const k_kid[] = {"session", "other", "absent"};
  static const char *const k_exp[] = {"fresh", "within_firestore_leeway", "expired"};
  static const char *const k_project[] = {"own_project", "other_project"};
  static const char *const k_tenant[] = {"none", "live", "deleted", "never_made"};
  w1_env_t env[2];
  const char *live[2], *gone[2];
  for (int p = 0; p < 2; p++) {
    w1_open(&env[p], p == 0);
    live[p] = w1_tenant(&env[p], "w1-live");
    /* Cloud Storage judges a tenant's token against the tenant's own accounts (`principal_or_message`). */
    CHECK(sac_owner_post(&env[p].e, sat_path(&env[p].e, "/identitytoolkit.googleapis.com/v1/projects/p1", live[p], "accounts"),
                         "{\"localId\":\"u1\",\"email\":\"m@example.com\",\"password\":\"password123\"}") == 200U);
    gone[p] = w1_tenant(&env[p], "w1-gone");
    w1_delete_tenant(&env[p], gone[p]);
  }
  FILE *fp = fopen("verification/pict/bearer-session-token.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  char *cols[10];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, admitted = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 10U) == 9U);
    int profile = w1_pick(cols[0], k_profile, 2U), surface = w1_pick(cols[1], k_surface, 2U);
    int audience = w1_pick(cols[6], k_project, 2U), issuer = w1_pick(cols[7], k_project, 2U);
    int tenant = w1_pick(cols[8], k_tenant, 4U);
    w1_env_t *x = &env[profile];
    bool strict = profile == 0, firestore = surface == 0;
    w1_spec_t s = w1_good();
    s.alg = (w1_alg_t)w1_pick(cols[2], k_alg, 3U);
    s.signature = (w1_sig_t)w1_pick(cols[3], k_sig, 4U);
    s.kid = (w1_kid_t)w1_pick(cols[4], k_kid, 3U);
    s.expiry = (w1_exp_t)w1_pick(cols[5], k_exp, 3U);
    s.audience = audience == 0 ? "p1" : "p2";
    s.issuer = issuer == 0 ? "p1" : "p2";
    s.tenant = tenant == 0 ? NULL : tenant == 1 ? live[profile] : tenant == 2 ? gone[profile] : "never-made-1";
    rows++;

    bool signed_ok = s.alg == W1_ALG_RS256 && s.signature == W1_SIG_SESSION && s.kid == W1_KID_SESSION;
    bool named_ok = audience == 0 && issuer == 0 && tenant != 3;
    bool unexpired = s.expiry == W1_EXP_FRESH || (s.expiry == W1_EXP_LEEWAY && firestore);
    uint16_t want = 200U;
    if (firestore) {
      if (!signed_ok || !named_ok) want = strict ? 403U : 401U;
      else if (!unexpired) want = 401U;
    } else if (!signed_ok) {
      want = 403U;
    } else if (strict && audience != 0) {
      want = 403U;
    } else if (!named_ok || !unexpired) {
      want = 401U;
    }
    if (want == 200U) admitted++;
    uint16_t got = firestore ? w1_firestore(x, W1_DOC, w1_bearer(x, &s))
                             : w1_storage(x, "GET", W1_OBJECT, "", w1_authz(x, "Firebase", w1_token(x, &s)), "");
    if (got != want) {
      fprintf(stderr, "w1 matrix row %zu (%s %s %s %s %s %s %s %s %s): want %u, got %u\n", rows, cols[0], cols[1], cols[2],
              cols[3], cols[4], cols[5], cols[6], cols[7], cols[8], want, got);
    }
    CHECK(got == want);
    if (firestore && strict && want == 401U) CHECK(sac_has(&x->e, "Missing or invalid authentication."));
    if (firestore && strict && want == 403U) CHECK(sac_has(&x->e, "Missing or insufficient permissions."));
  }
  fclose(fp);
  CHECK(rows == 40U && admitted >= 6U && admitted < rows);
  for (int p = 0; p < 2; p++) w1_close(&env[p]);
}

/* The tenant and project boundaries with tokens Auth issued. A tenant's account reads as its uid while its tenant
   exists, and on Firestore after the tenant is deleted (the reference honours it there until it expires,
   `verify_firestore_rules_token_of_removed_tenant`); a token naming a tenant this project never made is refused even
   with the session's signature; a token of this project names nobody in a request for another project. */
static FEMU_TEST_NOINLINE void test_wiring_1_tenants_and_projects(void) {
  w1_env_t x;
  w1_open(&x, true);
  const char *a = w1_tenant(&x, "w1-tenant-a");
  CHECK(sac_owner_post(&x.e, sat_path(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1", a, "accounts"),
                       "{\"localId\":\"u1\",\"email\":\"t@example.com\",\"password\":\"password123\"}") == 200U);
  uint16_t signed_in = sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "t@example.com", a));
  if (signed_in != 200U) fprintf(stderr, "w1 tenant sign-in: %u %.*s\n", signed_in, (int)x.e.c.body.len, (const char *)x.e.c.body.ptr);
  CHECK(signed_in == 200U);
  const char *tok = sa2_member(&x.e, "idToken");
  CHECK(strcmp(sat_token_tenant(&x.e, tok), a) == 0);
  const char *authz = w1_authz(&x, "Bearer", tok);
  CHECK(w1_firestore(&x, W1_DOC, authz) == 200U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", tok), "") == 200U);

  /* The tenant's account is its own: with the project's account of the same uid gone, the tenant's token still
     names its caller. An empty tenant claim is none for Firestore, but Cloud Storage looks the empty name up as a
     tenant (`tenant_store(project, "")`) and finds none. */
  CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", "{\"localId\":\"u1\"}") == 200U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", tok), "") == 200U);
  w1_spec_t untenanted = w1_good();
  untenanted.tenant = "";
  CHECK(w1_firestore(&x, W1_DOC, w1_bearer(&x, &untenanted)) == 200U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &untenanted), "") == 401U);
  CHECK(w1_storage_has(&x, "invalid ID token: unknown tenant \\\"\\\""));

  /* Another project: the same token, a request that names p2. */
  CHECK(w1_firestore(&x, "/v1/projects/p2/databases/(default)/documents/c/a", authz) == 403U);
  /* A token whose audience is another project, signed by this session. */
  w1_spec_t s = w1_good();
  s.audience = "p2";
  s.issuer = "p2";
  CHECK(w1_firestore(&x, W1_DOC, w1_bearer(&x, &s)) == 403U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == 403U);

  /* Another tenant: one this project never made (a tenant of another project, or an invented one). */
  s = w1_good();
  s.tenant = "other-proj-tenant-1";
  CHECK(w1_firestore(&x, W1_DOC, w1_bearer(&x, &s)) == 403U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == 401U);
  CHECK(w1_storage_has(&x, "invalid ID token: unknown tenant \\\"other-proj-tenant-1\\\""));
  /* A tenant claim that is not a string names no tenant at all (`as_str` in `rules.rs`, `storage.rs` and
     `validate_token_claims`): the token is the project's, and the project's `u1` was deleted above, which Firestore
     does not read and Cloud Storage does. */
  const char *odd = w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_SESSION),
                            sa2_cstr(&x.e.arena, femu_slice_from_cstr("{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\","
                                                                      "\"auth_time\":1700003990,\"sub\":\"u1\",\"iat\":1700003990,"
                                                                      "\"exp\":1700007590,\"firebase\":{\"tenant\":7}}")),
                            W1_SIG_SESSION);
  CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", odd)) == 200U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Bearer", odd), "") == 401U);
  CHECK(w1_storage_has(&x, "invalid ID token: token subject is not a known user"));

  /* `disableAuth` closes the tenant's sign-in, not the tokens it already issued: the reference reads the setting only
     on the Auth routes (`store.rs` `disable_auth`; neither `rules.rs` nor `storage.rs` looks at it), so an unexpired
     token keeps naming its account while no new one can be had. */
  CHECK(sac_owner(&x.e, "PATCH", sat_path(&x.e, "/identitytoolkit.googleapis.com/v2/projects/p1", a, ""), "updateMask=disableAuth",
                  "{\"disableAuth\":true}") == 200U);
  CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "t@example.com", a)) != 200U);
  CHECK(w1_firestore(&x, W1_DOC, authz) == 200U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", tok), "") == 200U);

  /* The tenant is deleted: Firestore still takes its unexpired token. */
  w1_delete_tenant(&x, a);
  CHECK(w1_firestore(&x, W1_DOC, authz) == 200U);
  w1_close(&x);
}

/* `femu_bearer_decode` and Auth's own reader (`auth_decode_session_jwt`) agree on every token: what one takes the
   other takes. The refusal names what the reference names (`JwtError`), in its order: the algorithm, the key, the
   signature. Hostile shapes are refused without reading past them. */
static FEMU_TEST_NOINLINE void test_wiring_1_decode_agrees_with_auth(void) {
  w1_env_t x;
  w1_open(&x, true);
  w1_spec_t good = w1_good();
  const char *claims = w1_claims(&x, &good);
  const char *good_token = w1_token(&x, &good);
  char *with_nul = (char *)sa2_cstr(&x.e.arena, femu_slice_from_cstr(good_token));
  size_t good_len = strlen(good_token);
  char *long_token = (char *)femu_arena_alloc(&x.e.arena, 9000U);
  CHECK(long_token != NULL);
  memset(long_token, 'A', 8999U);
  long_token[8999] = '\0';
  long_token[10] = '.';
  long_token[20] = '.';
  const struct {
    femu_slice_t token;
    femu_bearer_verdict_t want;
    const char *text;
  } rows[] = {
      {femu_slice_from_cstr(good_token), FEMU_BEARER_OK, "malformed token"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_NONE, W1_KID_ABSENT), claims, W1_SIG_EMPTY)), FEMU_BEARER_ALGORITHM,
       "unsupported token algorithm none"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_NONE, W1_KID_SESSION), claims, W1_SIG_SESSION)), FEMU_BEARER_ALGORITHM,
       "unsupported token algorithm none"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_HS256, W1_KID_SESSION), claims, W1_SIG_SESSION)), FEMU_BEARER_ALGORITHM,
       "unsupported token algorithm HS256"},
      {femu_slice_from_cstr(w1_sign(&x, "{\"alg\":\"rs256\",\"kid\":\"x\"}", claims, W1_SIG_SESSION)), FEMU_BEARER_ALGORITHM,
       "unsupported token algorithm rs256"},
      {femu_slice_from_cstr(w1_sign(&x, "{\"alg\":\"RS256\\n\",\"kid\":\"x\"}", claims, W1_SIG_SESSION)), FEMU_BEARER_ALGORITHM,
       "malformed token"},
      {femu_slice_from_cstr(w1_sign(&x, "{\"alg\":7}", claims, W1_SIG_SESSION)), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr(w1_sign(&x, "{\"kid\":\"x\"}", claims, W1_SIG_SESSION)), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr(w1_sign(&x, "[\"RS256\"]", claims, W1_SIG_SESSION)), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_OTHER), claims, W1_SIG_SESSION)), FEMU_BEARER_KEY_ID,
       "token kid does not name the session key"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_ABSENT), claims, W1_SIG_SESSION)), FEMU_BEARER_KEY_ID,
       "token kid does not name the session key"},
      {femu_slice_from_cstr(w1_sign(&x, "{\"alg\":\"RS256\",\"kid\":5}", claims, W1_SIG_SESSION)), FEMU_BEARER_KEY_ID,
       "token kid does not name the session key"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_OTHER), claims, W1_SIG_OTHER)), FEMU_BEARER_KEY_ID,
       "token kid does not name the session key"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_SESSION), claims, W1_SIG_OTHER)), FEMU_BEARER_SIGNATURE,
       "token signature does not verify"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_SESSION), claims, W1_SIG_BROKEN)), FEMU_BEARER_SIGNATURE,
       "token signature does not verify"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_SESSION), claims, W1_SIG_EMPTY)), FEMU_BEARER_SIGNATURE,
       "token signature does not verify"},
      /* The signature is over the header and the claims as sent: another claims segment under the same signature. */
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_SESSION), "[1]", W1_SIG_SESSION)), FEMU_BEARER_MALFORMED,
       "malformed token"},
      {femu_slice_from_cstr(w1_sign(&x, w1_header(&x, W1_ALG_RS256, W1_KID_SESSION), "{\"a\":", W1_SIG_SESSION)), FEMU_BEARER_MALFORMED,
       "malformed token"},
      {femu_slice_from_cstr(""), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr("abc"), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr("a.b"), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr(".."), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr("a.b.c.d"), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr("!!!.e30.AAAA"), FEMU_BEARER_MALFORMED, "malformed token"},
      /* A NUL inside the token ends nothing early: the bytes after it are still part of a token that is refused. */
      {femu_slice_from_bytes((const uint8_t *)with_nul, good_len), FEMU_BEARER_MALFORMED, "malformed token"},
      {femu_slice_from_cstr(long_token), FEMU_BEARER_MALFORMED, "malformed token"},
  };
  with_nul[5] = '\0';
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    femu_bearer_result_t r;
    femu_json_val_t auth_claims;
    femu_bearer_verdict_t got = femu_bearer_decode(&x.e.svc, rows[i].token, &x.e.arena, &r);
    bool auth_takes = auth_decode_session_jwt(&x.e.svc, rows[i].token, &x.e.arena, &auth_claims);
    femu_slice_t text = femu_bearer_refusal_text(&r, &x.e.arena);
    if (got != rows[i].want || auth_takes != (got == FEMU_BEARER_OK)) {
      fprintf(stderr, "w1 decode row %zu: verdict %d (want %d), Auth takes %d\n", i, (int)got, (int)rows[i].want, (int)auth_takes);
    }
    CHECK(got == rows[i].want && r.verdict == got && r.decoded == (got == FEMU_BEARER_OK));
    CHECK(auth_takes == (got == FEMU_BEARER_OK));
    CHECK(femu_slice_eq(text, femu_slice_from_cstr(rows[i].text)));
  }
  /* A token of exactly the longest length is read (and refused for what it is, not for its length). */
  long_token[8192] = '\0';
  femu_bearer_result_t r;
  CHECK(femu_bearer_decode(&x.e.svc, femu_slice_from_cstr(long_token), &x.e.arena, &r) == FEMU_BEARER_MALFORMED);
  CHECK(strlen(long_token) == 8192U);
  /* The claims of a token that was not decoded are never judged. */
  femu_bearer_policy_t policy = {femu_slice_from_cstr("p1"), x.now_s, 0, true};
  CHECK(femu_bearer_check_claims(&x.e.svc, &policy, &x.e.arena, &r) == FEMU_BEARER_MALFORMED);
  /* A session whose key is not drawn has issued nothing and takes nothing, whatever the header says. */
  CHECK(femu_bearer_verify(&x.e.svc, femu_slice_from_cstr(good_token), &policy, &x.e.arena, &r) == FEMU_BEARER_OK);
  bool ready = x.e.svc.auth_session_key_ready;
  x.e.svc.auth_session_key_ready = false;
  CHECK(femu_bearer_decode(&x.e.svc, femu_slice_from_cstr(good_token), &x.e.arena, &r) == FEMU_BEARER_KEY_ID);
  x.e.svc.auth_session_key_ready = ready;
  w1_close(&x);
}

/* A token of `claims_json` signed by the session. */
static femu_slice_t w1_signed_claims(w1_env_t *x, const char *claims_json) {
  return femu_slice_from_cstr(w1_sign(x, w1_header(x, W1_ALG_RS256, W1_KID_SESSION),
                                      sa2_cstr(&x->e.arena, femu_slice_from_cstr(claims_json)), W1_SIG_SESSION));
}

/* The claims of a signed token (`validate_token_claims`, `check_auth_time`): the issuer, then the audience, then the
   tenant, then the expiry with the surface's allowance, the issue time, the subject and the sign-in time. The strict
   profile needs the three times as whole numbers not in the future; otherwise only `exp` is read. */
static FEMU_TEST_NOINLINE void test_wiring_1_claims(void) {
  w1_env_t x;
  w1_open(&x, true);
  long long now = (long long)x.now_s;
  char text[512];
#define W1_CLAIMS(...) (snprintf(text, sizeof(text), __VA_ARGS__), w1_signed_claims(&x, text))
#define W1_HEAD "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"u1\""
  const struct {
    femu_slice_t token;
    int64_t leeway;
    femu_bearer_verdict_t strict, lenient;
    const char *strict_text;
  } rows[] = {
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 1), 0, FEMU_BEARER_OK, FEMU_BEARER_OK, "malformed token"},
      /* `exp` is refused from `exp + leeway`. */
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now), 0, FEMU_BEARER_EXPIRED, FEMU_BEARER_EXPIRED, "token expired"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now - 29), 30, FEMU_BEARER_OK, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now - 30), 30, FEMU_BEARER_EXPIRED, FEMU_BEARER_EXPIRED, "token expired"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":9223372036854775807}", now, now), 30, FEMU_BEARER_OK, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld}", now, now), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":\"%lld\"}", now, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_MALFORMED, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld.5}", now, now, now), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld.5}", now, now, now - 1), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_EXPIRED, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld.5}", now, now, now - 30), 30, FEMU_BEARER_MALFORMED, FEMU_BEARER_OK, "malformed token"},
      /* The issue and sign-in times: this second is not the future, the next one is. */
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now + 1, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now + 1, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"auth_time\":%lld,\"exp\":%lld}", now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"exp\":%lld}", now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":\"%lld\",\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_OK, "malformed token"},
      /* The names. */
      {W1_CLAIMS("{\"aud\":\"p1\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_MALFORMED, "malformed token"},
      {W1_CLAIMS("{\"iss\":7,\"aud\":\"p1\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_MALFORMED, "malformed token"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p2\",\"aud\":\"p2\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0,
       FEMU_BEARER_ISSUER, FEMU_BEARER_ISSUER, "issuer https://securetoken.google.com/p2 != https://securetoken.google.com/p1"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p\",\"aud\":\"p1\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0,
       FEMU_BEARER_ISSUER, FEMU_BEARER_ISSUER, "issuer https://securetoken.google.com/p != https://securetoken.google.com/p1"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p12\",\"aud\":\"p1\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0,
       FEMU_BEARER_ISSUER, FEMU_BEARER_ISSUER, "issuer https://securetoken.google.com/p12 != https://securetoken.google.com/p1"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.org/p1\",\"aud\":\"p1\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0,
       FEMU_BEARER_ISSUER, FEMU_BEARER_ISSUER, "issuer https://securetoken.google.org/p1 != https://securetoken.google.com/p1"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p\\\"1\",\"aud\":\"p1\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0,
       FEMU_BEARER_ISSUER, FEMU_BEARER_ISSUER, "malformed token"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p1\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_MALFORMED, "malformed token"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":[\"p1\"],\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_MALFORMED, "malformed token"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p2\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0,
       FEMU_BEARER_AUDIENCE, FEMU_BEARER_AUDIENCE, "audience p2 != p1"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p\\u00011\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0,
       FEMU_BEARER_AUDIENCE, FEMU_BEARER_AUDIENCE, "malformed token"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_MALFORMED, "malformed token"},
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":1,\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now + 9), 0, FEMU_BEARER_MALFORMED, FEMU_BEARER_MALFORMED, "malformed token"},
      /* The order: the issuer before the audience, the tenant before the expiry, the expiry before the times. */
      {W1_CLAIMS("{\"iss\":\"https://securetoken.google.com/p2\",\"aud\":\"p3\",\"sub\":\"u1\",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now, now, now - 99), 0,
       FEMU_BEARER_ISSUER, FEMU_BEARER_ISSUER, "issuer https://securetoken.google.com/p2 != https://securetoken.google.com/p1"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld,\"firebase\":{\"tenant\":\"never-1\"}}", now, now, now - 99), 0,
       FEMU_BEARER_TENANT, FEMU_BEARER_TENANT, "unknown tenant \"never-1\""},
      /* A tenant claim that is no string names no tenant (`as_str`): the project's token. */
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld,\"firebase\":{\"tenant\":[1]}}", now, now, now + 9), 0,
       FEMU_BEARER_OK, FEMU_BEARER_OK, "malformed token"},
      {W1_CLAIMS(W1_HEAD ",\"iat\":%lld,\"auth_time\":%lld,\"exp\":%lld}", now + 5, now + 5, now - 99), 0, FEMU_BEARER_EXPIRED, FEMU_BEARER_EXPIRED, "token expired"},
  };
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    for (int strict = 0; strict <= 1; strict++) {
      femu_bearer_policy_t policy = {femu_slice_from_cstr("p1"), x.now_s, rows[i].leeway, strict != 0};
      femu_bearer_result_t r;
      femu_bearer_verdict_t want = strict ? rows[i].strict : rows[i].lenient;
      femu_bearer_verdict_t got = femu_bearer_verify(&x.e.svc, rows[i].token, &policy, &x.e.arena, &r);
      if (got != want) fprintf(stderr, "w1 claims row %zu strict %d: verdict %d, want %d\n", i, strict, (int)got, (int)want);
      CHECK(got == want && r.verdict == got && r.decoded);
      femu_slice_t said = femu_bearer_refusal_text(&r, &x.e.arena);
      if (strict && !femu_slice_eq(said, femu_slice_from_cstr(rows[i].strict_text))) {
        fprintf(stderr, "w1 claims row %zu: said %.*s\n", i, (int)said.len, (const char *)said.ptr);
        CHECK(false);
      }
    }
  }
  /* A request that names no project matches no token. */
  femu_bearer_policy_t none = {femu_slice_from_cstr(""), x.now_s, 0, true};
  femu_bearer_result_t r;
  CHECK(femu_bearer_verify(&x.e.svc, rows[0].token, &none, &x.e.arena, &r) == FEMU_BEARER_ISSUER);
  CHECK(femu_slice_eq(femu_bearer_refusal_text(&r, &x.e.arena), femu_slice_from_cstr("malformed token")));
#undef W1_CLAIMS
#undef W1_HEAD
  w1_close(&x);
}

/* `out` filled with `count` copies of `ch`. */
static const char *w1_run(femu_arena_t *arena, char ch, size_t count) {
  char *out = (char *)femu_arena_alloc(arena, count + 1U);
  CHECK(out != NULL);
  memset(out, ch, count);
  out[count] = '\0';
  return out;
}

/* Boundaries the tables do not reach: the longest token, the byte after a token, an `exp` written as a real number
   equal to the clock, the values a refusal may quote, the emulator profile's reading of the times on a request, and
   the public entry points Storage's data-port routes and callables use. */
static FEMU_TEST_NOINLINE void test_wiring_1_edges(void) {
  w1_env_t x;
  w1_open(&x, true);
  femu_bearer_policy_t strict = {femu_slice_from_cstr("p1"), x.now_s, 0, true};
  femu_bearer_policy_t lenient = {femu_slice_from_cstr("p1"), x.now_s, 0, false};
  femu_bearer_result_t r;
  w1_spec_t good = w1_good();
  const char *claims = w1_claims(&x, &good);
  const char *good_token = w1_token(&x, &good);

  /* A token of exactly 8192 bytes is read and stands; one byte more names nobody. The header carries the padding
     (an unknown member is ignored), so the signature is the session's in both. */
  bool seen[2] = {false, false};
  size_t claims_b64 = (4U * strlen(claims) + 2U) / 3U;
  for (size_t pad = 5000U; pad < 6500U && !(seen[0] && seen[1]); pad++) {
    size_t header_len = strlen("{\"alg\":\"RS256\",\"kid\":\"\",\"pad\":\"\"}") + 16U + pad;
    size_t total = (4U * header_len + 2U) / 3U + claims_b64 + 344U;
    if (total != 8192U && total != 8193U) continue;
    char *header = (char *)femu_arena_alloc(&x.e.arena, header_len + 1U);
    CHECK(header != NULL);
    snprintf(header, header_len + 1U, "{\"alg\":\"RS256\",\"kid\":\"%s\",\"pad\":\"%s\"}", x.kid, w1_run(&x.e.arena, 'a', pad));
    const char *tok = w1_sign(&x, header, claims, W1_SIG_SESSION);
    CHECK(strlen(tok) == total);
    femu_bearer_verdict_t got = femu_bearer_verify(&x.e.svc, femu_slice_from_cstr(tok), &strict, &x.e.arena, &r);
    CHECK(got == (total == 8192U ? FEMU_BEARER_OK : FEMU_BEARER_MALFORMED));
    seen[total - 8192U] = true;
  }
  CHECK(seen[0]);
  if (!seen[1]) {
    /* 8193 is no length of three base64url segments with these claims: one more claims byte moves the lengths. */
    char longer[800];
    snprintf(longer, sizeof(longer), "%s", claims);
    size_t at = strlen(longer);
    longer[at - 1U] = ' ';
    longer[at] = '}';
    longer[at + 1U] = '\0';
    claims_b64 = (4U * strlen(longer) + 2U) / 3U;
    for (size_t pad = 5000U; pad < 6500U && !seen[1]; pad++) {
      size_t header_len = strlen("{\"alg\":\"RS256\",\"kid\":\"\",\"pad\":\"\"}") + 16U + pad;
      if ((4U * header_len + 2U) / 3U + claims_b64 + 344U != 8193U) continue;
      char *header = (char *)femu_arena_alloc(&x.e.arena, header_len + 1U);
      CHECK(header != NULL);
      snprintf(header, header_len + 1U, "{\"alg\":\"RS256\",\"kid\":\"%s\",\"pad\":\"%s\"}", x.kid, w1_run(&x.e.arena, 'a', pad));
      const char *tok = w1_sign(&x, header, sa2_cstr(&x.e.arena, femu_slice_from_cstr(longer)), W1_SIG_SESSION);
      CHECK(strlen(tok) == 8193U);
      CHECK(femu_bearer_verify(&x.e.svc, femu_slice_from_cstr(tok), &strict, &x.e.arena, &r) == FEMU_BEARER_MALFORMED);
      seen[1] = true;
    }
  }
  CHECK(seen[1]);

  /* The token ends where its length says: a dot in the next byte is not part of it. */
  size_t good_len = strlen(good_token);
  char *followed = (char *)femu_arena_alloc(&x.e.arena, good_len + 2U);
  CHECK(followed != NULL);
  memcpy(followed, good_token, good_len);
  followed[good_len] = '.';
  followed[good_len + 1U] = '\0';
  CHECK(femu_bearer_decode(&x.e.svc, femu_slice_from_bytes((const uint8_t *)followed, good_len), &x.e.arena, &r) == FEMU_BEARER_OK);
  CHECK(femu_bearer_decode(&x.e.svc, femu_slice_from_bytes((const uint8_t *)followed, good_len + 1U), &x.e.arena, &r) == FEMU_BEARER_MALFORMED);

  /* An `exp` written as a real number that equals the clock has been reached. */
  char text[1024];
  snprintf(text, sizeof(text), "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"u1\",\"exp\":%lld.0}", (long long)x.now_s);
  CHECK(femu_bearer_verify(&x.e.svc, w1_signed_claims(&x, text), &lenient, &x.e.arena, &r) == FEMU_BEARER_EXPIRED);
  snprintf(text, sizeof(text), "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"u1\",\"exp\":%lld.25}", (long long)x.now_s);
  CHECK(femu_bearer_verify(&x.e.svc, w1_signed_claims(&x, text), &lenient, &x.e.arena, &r) == FEMU_BEARER_OK);

  /* What a refusal quotes: up to 256 bytes of printable ASCII, a space and a tilde included; nothing longer, and no
     DEL. */
  const struct {
    const char *aud;
    bool quoted;
  } quotes[] = {
      {w1_run(&x.e.arena, 'a', 256U), true}, {w1_run(&x.e.arena, 'a', 257U), false}, {"a b~!", true}, {"a\\u007fb", false},
      {"a\\u0080b", false}, {"a\\u001fb", false},
  };
  for (size_t i = 0U; i < sizeof(quotes) / sizeof(quotes[0]); i++) {
    snprintf(text, sizeof(text), "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"%s\",\"sub\":\"u1\",\"exp\":%lld}", quotes[i].aud,
             (long long)x.now_s + 9);
    CHECK(femu_bearer_verify(&x.e.svc, w1_signed_claims(&x, text), &lenient, &x.e.arena, &r) == FEMU_BEARER_AUDIENCE);
    femu_slice_t said = femu_bearer_refusal_text(&r, &x.e.arena);
    if (quotes[i].quoted) {
      CHECK(said.len == strlen("audience  != p1") + strlen(quotes[i].aud) && memcmp(said.ptr, "audience ", 9U) == 0 &&
            memcmp(said.ptr + 9U, quotes[i].aud, strlen(quotes[i].aud)) == 0);
    } else {
      CHECK(femu_slice_eq(said, femu_slice_from_cstr("malformed token")));
    }
  }

  /* The public entry points (Storage's data-port routes, callables): a signing session's token for the emulator's
     project or the named one, the owner, no header; nothing for another project. The bypass flag is always
     written, and may be absent. */
  femu_cel_auth_t auth;
  bool bypass = true;
  femu_slice_t header = femu_slice_from_cstr(w1_authz(&x, "Bearer", good_token));
  CHECK(femu_auth_extract_bearer(&x.e.svc, header, x.e.c.now, &x.e.arena, &auth, &bypass));
  CHECK(auth.present && femu_slice_eq(auth.uid, femu_slice_from_cstr("u1")) && auth.token_map != NULL && !bypass);
  CHECK(femu_auth_extract_bearer(&x.e.svc, header, x.e.c.now, &x.e.arena, &auth, NULL) && auth.present);
  CHECK(femu_auth_extract_bearer(&x.e.svc, femu_slice_from_cstr(""), x.e.c.now, &x.e.arena, &auth, NULL) && !auth.present);
  bypass = false;
  CHECK(femu_auth_extract_bearer(&x.e.svc, femu_slice_from_cstr("Bearer owner"), x.e.c.now, &x.e.arena, &auth, &bypass) && bypass && !auth.present);
  CHECK(femu_auth_extract_bearer(&x.e.svc, femu_slice_from_cstr("Bearer owner"), x.e.c.now, &x.e.arena, &auth, NULL));
  static const char *const k_no_caller[] = {"Bearer ", "Bearer x", "Bearer", "Basic owner", "bearer owner", "Bearer  owner"};
  for (size_t i = 0U; i < sizeof(k_no_caller) / sizeof(k_no_caller[0]); i++) {
    bypass = true;
    CHECK(!femu_auth_extract_bearer(&x.e.svc, femu_slice_from_cstr(k_no_caller[i]), x.e.c.now, &x.e.arena, &auth, &bypass));
    CHECK(!bypass && !auth.present);
  }
  CHECK(femu_auth_extract_bearer_for_project(&x.e.svc, header, femu_slice_from_cstr("p1"), x.e.c.now, &x.e.arena, &auth, &bypass) && auth.present);
  CHECK(femu_auth_extract_bearer_for_project(&x.e.svc, header, femu_slice_from_cstr(""), x.e.c.now, &x.e.arena, &auth, &bypass) && auth.present);
  CHECK(!femu_auth_extract_bearer_for_project(&x.e.svc, header, femu_slice_from_cstr("p2"), x.e.c.now, &x.e.arena, &auth, &bypass) && !auth.present);
  CHECK(!femu_auth_extract_bearer_for_project(&x.e.svc, header, femu_slice_from_cstr("p"), x.e.c.now, &x.e.arena, &auth, &bypass));
  /* These honour nothing past `exp`, unlike Firestore. */
  w1_spec_t late = w1_good();
  late.expiry = W1_EXP_LEEWAY;
  CHECK(!femu_auth_extract_bearer(&x.e.svc, femu_slice_from_cstr(w1_bearer(&x, &late)), x.e.c.now, &x.e.arena, &auth, &bypass));

  /* A token without `iat` and `auth_time`: the strict profile refuses it on a request, the emulator profile reads
     only `exp`. */
  snprintf(text, sizeof(text), "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"u1\",\"exp\":%lld}", (long long)x.now_s + 9);
  femu_slice_t timeless = w1_signed_claims(&x, text);
  CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", (const char *)timeless.ptr)) == 403U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Bearer", (const char *)timeless.ptr), "") == 401U);
  CHECK(!femu_auth_extract_bearer(&x.e.svc, femu_slice_from_cstr(w1_authz(&x, "Bearer", (const char *)timeless.ptr)), x.e.c.now, &x.e.arena,
                                  &auth, &bypass));
  w1_close(&x);
  w1_open(&x, false);
  timeless = w1_signed_claims(&x, text);
  CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", (const char *)timeless.ptr)) == 200U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Bearer", (const char *)timeless.ptr), "") == 200U);
  CHECK(femu_auth_extract_bearer(&x.e.svc, femu_slice_from_cstr(w1_authz(&x, "Bearer", (const char *)timeless.ptr)), x.e.c.now, &x.e.arena,
                                 &auth, &bypass) && auth.present);
  w1_close(&x);
}

/* Cloud Storage's answers to a token it refuses (`principal_or_message`): 401 with the reference's reason in the
   strict profile, a plain 403 for another project's audience, and the recorded anonymous shape (`Firebase` and a value
   without a dot). The emulator profile treats a token whose signature does not stand as no caller. The token is never
   echoed, and a refused token writes nothing. */
static FEMU_TEST_NOINLINE void test_wiring_1_storage_refusals(void) {
  for (int strict = 0; strict <= 1; strict++) {
    w1_env_t x;
    w1_open(&x, strict != 0);
    w1_spec_t s = w1_good();
    const char *good = w1_token(&x, &s);
    s.issuer = s.audience = "proj-b";
    const char *worker = w1_bearer(&x, &s);
    const char *doc = "/v1/projects/proj-b/databases/(default)/documents/c/a";
    CHECK(sac_req(&x.e, "PATCH", doc, "", "Bearer owner", "{\"fields\":{}}") == 200U);
    CHECK(w1_firestore(&x, doc, worker) == 200U);
    CHECK(w1_firestore(&x, W1_DOC, worker) == (strict ? 403U : 401U));
    CHECK(w1_storage(&x, "POST", "/v0/b/proj-b.appspot.com/o", "name=f.txt", "Bearer owner", "x") == 200U);
    CHECK(w1_storage(&x, "GET", "/v0/b/proj-b.appspot.com/o/f.txt", "", worker, "") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", worker, "") == (strict ? 403U : 401U));
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", good), "") == 200U);

    s = w1_good();
    s.signature = W1_SIG_BROKEN;
    const char *broken = w1_token(&x, &s);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", broken), "") == 403U);
    if (strict) CHECK(w1_storage_has(&x, "\"message\": \"Permission denied.\""));
    CHECK(!w1_storage_has(&x, "eyJ"));
    /* It does not delete either. */
    CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", w1_authz(&x, "Firebase", broken), "") == 403U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);

    s = w1_good();
    s.alg = W1_ALG_HS256;
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == (strict ? 401U : 403U));
    if (strict) CHECK(w1_storage_has(&x, "invalid ID token: unsupported token algorithm HS256"));
    s = w1_good();
    s.kid = W1_KID_OTHER;
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == (strict ? 401U : 403U));
    if (strict) CHECK(w1_storage_has(&x, "invalid ID token: token kid does not name the session key"));

    s = w1_good();
    s.expiry = W1_EXP_LEEWAY;
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == 401U);
    CHECK(w1_storage_has(&x, "invalid ID token: token expired\"") && w1_storage_has(&x, "UNAUTHENTICATED"));
    if (!strict) {
      CHECK(femu_slice_eq(x.st_body, femu_slice_from_cstr("{\"error\":{\"code\":401,\"message\":\"invalid ID token: token expired\","
                                                          "\"status\":\"UNAUTHENTICATED\"}}")));
    }
    s = w1_good();
    s.issuer = "p2";
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == 401U);
    CHECK(w1_storage_has(&x, "invalid ID token: issuer https://securetoken.google.com/p2 != https://securetoken.google.com/p1"));
    s = w1_good();
    s.audience = "p2";
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == (strict ? 403U : 401U));
    if (strict) CHECK(w1_storage_has(&x, "Permission denied.") && !w1_storage_has(&x, "invalid ID token"));
    else CHECK(w1_storage_has(&x, "invalid ID token: audience p2 != p1"));

    /* Non-empty `Firebase` tokens that fail decoding fall back to anonymous (`request.auth == null`) in both profiles
       (recorded 2026-12-28-storage-v0-invalid-token-rules.json); empty `Firebase ` and malformed `Bearer` stay 401 in strict. */
    static const char *const k_anon_fb[] = {
        "Firebase abcdefghijklmnopqrstuvwxyz012345",
        "Firebase x",
        "Firebase a.b",
        "Firebase a.b.c.d",
    };
    for (size_t i = 0U; i < sizeof(k_anon_fb) / sizeof(k_anon_fb[0]); i++) {
      CHECK(w1_storage(&x, "GET", W1_OBJECT, "", k_anon_fb[i], "") == 403U);
      CHECK(w1_storage_has(&x, "Permission denied"));
    }
    static const char *const k_shapes[] = {"Firebase ", "Bearer abcdef", "Bearer a.b.c"};
    for (size_t i = 0U; i < sizeof(k_shapes) / sizeof(k_shapes[0]); i++) {
      uint16_t got = w1_storage(&x, "GET", W1_OBJECT, "", k_shapes[i], "");
      if (got != (strict ? 401U : 403U)) fprintf(stderr, "w1 storage shape %zu strict %d: %u\n", i, strict, got);
      CHECK(got == (strict ? 401U : 403U));
      if (strict) CHECK(w1_storage_has(&x, "invalid ID token: malformed token"));
    }
    /* A token over the longest length names nobody (anonymous under Firebase). */
    char *huge = (char *)femu_arena_alloc(&x.e.arena, 9100U);
    CHECK(huge != NULL);
    memset(huge, 'A', 9099U);
    huge[9099] = '\0';
    memcpy(huge, "Firebase ", 9U);
    huge[20] = '.';
    huge[30] = '.';
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", huge, "") == 403U);
    /* Under public-read rules, malformed Firebase tokens also read 200 as anonymous (2026-12-28 observation). */
    CHECK(femu_services_set_storage_rules(
              &x.e.svc,
              femu_slice_from_cstr("rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{p=**} { allow read: if true; } } }"),
              NULL, NULL) == FEMU_CEL_OK);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Firebase a.b", "") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Firebase malformed-token-not-jwt", "") == 200U);
    w1_close(&x);
  }
}

/* Cloud Storage consults the account of a signed token and Firestore does not (reference `verify_for_project` ->
   `verify_id_token_account`; `verify_firestore_token`: "a token of an account ... that was disabled, or that was
   deleted is honoured until it expires"). An account that is unknown or disabled names nobody on Storage, in both
   profiles; one whose refresh tokens were revoked still does (`JwtError::Revoked` is admitted). */
static FEMU_TEST_NOINLINE void test_wiring_1_storage_accounts(void) {
  for (int strict = 0; strict <= 1; strict++) {
    w1_env_t x;
    w1_open(&x, strict != 0);
    CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "u1@example.com", NULL)) == 200U);
    const char *tok = sa2_member(&x.e, "idToken");
    const char *fb = w1_authz(&x, "Firebase", tok), *bearer = w1_authz(&x, "Bearer", tok);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", fb, "") == 200U && w1_firestore(&x, W1_DOC, bearer) == 200U);

    /* A subject the store never held, under the session's own signature. */
    w1_spec_t s = w1_good();
    s.uid = "ghost";
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == 401U);
    CHECK(w1_storage_has(&x, "invalid ID token: token subject is not a known user") && !w1_storage_has(&x, "ghost"));
    /* One character short of, and past, a real uid. */
    s.uid = "u";
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == 401U);
    s.uid = "u11";
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == 401U);

    /* Revoked refresh tokens: Storage still honours the ID token. */
    CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
                         "{\"localId\":\"u1\",\"validSince\":\"1800000000\"}") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", fb, "") == 200U);

    /* Disabled: refused on Storage, read or delete; honoured on Firestore. Enabled again: taken again. */
    CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
                         "{\"localId\":\"u1\",\"disableUser\":true}") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", fb, "") == 401U);
    CHECK(w1_storage_has(&x, "invalid ID token: user is disabled") && !w1_storage_has(&x, "eyJ"));
    CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", bearer, "") == 401U);
    CHECK(w1_firestore(&x, W1_DOC, bearer) == 200U);
    CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
                         "{\"localId\":\"u1\",\"disableUser\":false}") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", fb, "") == 200U);

    /* Deleted: the same split. */
    CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", "{\"localId\":\"u1\"}") == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", fb, "") == 401U);
    CHECK(w1_storage_has(&x, "invalid ID token: token subject is not a known user"));
    CHECK(w1_firestore(&x, W1_DOC, bearer) == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);

    /* The account check is the last one: a token that is also expired says so. */
    s = w1_good();
    s.expiry = W1_EXP_EXPIRED;
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_bearer(&x, &s), "") == 401U && w1_storage_has(&x, "token expired"));
    femu_bearer_result_t r;
    memset(&r, 0, sizeof(r));
    CHECK(femu_bearer_check_account(&x.e.svc, &x.e.arena, &r) == FEMU_BEARER_MALFORMED);
    w1_close(&x);
  }
}

/* A session that does not sign keeps every earlier answer: an unsigned token is taken as before, and an RS256 token
   names nobody (there is no key it could verify against). */
static FEMU_TEST_NOINLINE void test_wiring_1_unsigned_sessions_keep(void) {
  for (int strict = 0; strict <= 1; strict++) {
    w1_env_t x;
    w1_open_with(&x, strict != 0, false);
    CHECK(!x.e.svc.auth_session_key_ready && !femu_bearer_session_signs(&x.e.svc));
    w1_spec_t s = w1_good();
    s.alg = W1_ALG_NONE;
    s.signature = W1_SIG_EMPTY;
    s.kid = W1_KID_ABSENT;
    /* The session's own unsigned token names its account in both profiles. One made elsewhere with the same claims is
       a mock token to the emulator profile, and under strict is judged by its claims alone, as the session's own
       (an unsigned session has no key, and the project's store no lifecycle epoch: store.rs 7009-7021;
       `test_strict_storage6_unsigned_strict`). */
    CHECK(sac_client(&x.e, "signInWithPassword", sat_password_body(&x.e, "u1@example.com", NULL)) == 200U);
    const char *issued = sa2_member(&x.e, "idToken");
    CHECK(strstr(sa2_jwt(&x.e.arena, issued).header, "\"alg\":\"none\"") != NULL);
    CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", issued)) == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", issued), "") == 200U);
    const char *unsigned_token = w1_token(&x, &s);
    CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", unsigned_token)) == 200U);
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", unsigned_token), "") == 200U);
    /* An RS256 token signed by some key: refused on Firestore; on Storage no caller in the emulator profile and a 401
       under strict (`decode_token` without a signer takes `none` alone). */
    const char *rs = sa2_make_jwt(&x.e.arena, "{\"alg\":\"RS256\",\"kid\":\"" W1_OTHER_KID "\",\"typ\":\"JWT\"}", w1_claims(&x, &s), w1_other_key());
    CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", rs)) == (strict ? 403U : 401U));
    CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", rs), "") == 403U);
    femu_bearer_result_t r;
    CHECK(femu_bearer_decode(&x.e.svc, femu_slice_from_cstr(rs), &x.e.arena, &r) == FEMU_BEARER_KEY_ID);
    w1_close(&x);
  }
}

/* The text of the string member `name` of the JSON object `obj` ("" when absent). */
static const char *w1_json_str(femu_arena_t *arena, const femu_json_val_t *obj, const char *name) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  return v != NULL && v->kind == FEMU_JSON_STRING ? sa2_cstr(arena, v->u.str_val) : "";
}

/* The session's JWKS (reference `JWKS_PATHS`, `Handler::Jwks`, signing.rs `jwk_value`): `GET` on either path answers
   `{"keys":[{alg,e,kid,kty,n,use}]}` with the public half of the key that signs the session's tokens, to anyone and
   before any token exists; a session that does not sign has no key; another method is 405. Nothing of the private
   half is in the answer. */
static FEMU_TEST_NOINLINE void test_wiring_1_jwks(void) {
  for (unsigned mask = 0; mask < 512U; ++mask) {
    bool expected = (mask & 390U) != 0 || ((mask & 1U) && (mask & 120U));
    CHECK(femu_auth_cert_route(mask & 1U, mask & 2U, mask & 4U, mask & 8U, mask & 16U, mask & 32U, mask & 64U, mask & 128U, mask & 256U) == expected);
  }
  static const char *const k_paths[] = {"/.well-known/jwks.json",
                                        "/www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"};
  static char resp[16384], first[16384];
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1024U * 1024U));
  for (int signing = 0; signing <= 1; signing++) {
    femu_profile_t p;
    femu_profile_init(&p);
    femu_profile_set(&p, FEMU_PROFILE_STRICT);
    femu_profile_set_production_exact(&p, false);
    p.id_token_signing_session_rsa = signing != 0;
    femu_server_t srv;
    femu_server_config_t cfg;
    s3_config(&cfg, false, false);
    cfg.profile = &p;
    CHECK(femu_server_init(&srv, &cfg));
    uint16_t port = srv.bound_firestore_port;
    /* Asked before any Auth request: the key is drawn for the answer. */
    s3_send(&srv, port, "GET", k_paths[0], NULL, NULL, 0U, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 OK\r\n") == resp && strstr(resp, "Content-Type: application/json\r\n") != NULL);
    const char *body = strstr(resp, "\r\n\r\n");
    CHECK(body != NULL);
    body += 4;
    if (!signing) {
      CHECK(strcmp(body, "{\"keys\":[]}") == 0 && !srv.services.auth_session_key_ready);
    } else {
      CHECK(srv.services.auth_session_key_ready);
      snprintf(first, sizeof(first), "%s", body);
      femu_json_val_t root;
      CHECK(femu_json_parse(femu_svc_arena_dup(&arena, femu_slice_from_cstr(body)), &arena, &root) == FEMU_JSON_OK);
      const femu_json_val_t *keys = femu_json_object_get(&root, femu_slice_from_cstr("keys"));
      CHECK(root.u.object_val.count == 1U && keys != NULL && keys->kind == FEMU_JSON_ARRAY && keys->u.array_val.count == 1U);
      const femu_json_val_t *jwk = &keys->u.array_val.items[0];
      CHECK(jwk->kind == FEMU_JSON_OBJECT && jwk->u.object_val.count == 6U);
      CHECK(strcmp(w1_json_str(&arena, jwk, "kty"), "RSA") == 0 && strcmp(w1_json_str(&arena, jwk, "alg"), "RS256") == 0 &&
            strcmp(w1_json_str(&arena, jwk, "use"), "sig") == 0 && strcmp(w1_json_str(&arena, jwk, "e"), "AQAB") == 0 &&
            strcmp(w1_json_str(&arena, jwk, "kid"), srv.services.auth_session_kid) == 0 && strlen(srv.services.auth_session_kid) == 16U);
      /* The members in `serde_json`'s order, byte for byte. */
      char want[1024];
      const char *n_text = w1_json_str(&arena, jwk, "n");
      snprintf(want, sizeof(want), "{\"keys\":[{\"alg\":\"RS256\",\"e\":\"AQAB\",\"kid\":\"%s\",\"kty\":\"RSA\",\"n\":\"%s\",\"use\":\"sig\"}]}",
               srv.services.auth_session_kid, n_text);
      CHECK(strcmp(body, want) == 0);
      /* `n` is the modulus, and none of the private exponent's encodings is anywhere in the answer. */
      uint8_t n_be[FEMU_RSA2048_BYTES], d_be[FEMU_RSA2048_BYTES];
      femu_rsa2048_public_modulus(&srv.services.auth_session_key, n_be);
      femu_slice_t n_raw, d_b64, d_std;
      CHECK(femu_base64url_decode(femu_slice_from_cstr(n_text), &arena, &n_raw) == FEMU_CRYPTO_OK);
      CHECK(n_raw.len == FEMU_RSA2048_BYTES && memcmp(n_raw.ptr, n_be, FEMU_RSA2048_BYTES) == 0);
      for (size_t i = 0U; i < FEMU_RSA2048_LIMBS; i++) {
        for (size_t b = 0U; b < 8U; b++) {
          d_be[FEMU_RSA2048_BYTES - 1U - (8U * i + b)] = (uint8_t)(srv.services.auth_session_key.d[i] >> (8U * b));
        }
      }
      CHECK(femu_base64url_encode(femu_slice_from_bytes(d_be, sizeof(d_be)), &arena, &d_b64) == FEMU_CRYPTO_OK);
      CHECK(femu_base64_std_encode(femu_slice_from_bytes(d_be, sizeof(d_be)), &arena, &d_std) == FEMU_CRYPTO_OK);
      CHECK(strstr(body, sa2_cstr(&arena, d_b64)) == NULL);
      CHECK(strstr(body, sa2_cstr(&arena, femu_slice_from_bytes(d_b64.ptr, 40U))) == NULL);
      CHECK(strstr(body, sa2_cstr(&arena, femu_slice_from_bytes(d_std.ptr, 40U))) == NULL);
      static const char *const k_private[] = {"\"d\"", "\"p\"", "\"q\"", "\"dp\"", "\"dq\"", "\"qi\"", "\"oth\"", "\"k\""};
      for (size_t i = 0U; i < sizeof(k_private) / sizeof(k_private[0]); i++) CHECK(strstr(body, k_private[i]) == NULL);

      /* A token the session then issues names that key and verifies against the published modulus. */
      static const char k_sign_up[] = "{\"email\":\"j@example.com\",\"password\":\"password123\",\"returnSecureToken\":true}";
      s3_send(&srv, port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=k", "Content-Type: application/json\r\n",
              k_sign_up, strlen(k_sign_up), resp, sizeof(resp));
      CHECK(strstr(resp, "HTTP/1.1 200 OK\r\n") == resp);
      const char *sign_up_body = strstr(resp, "\r\n\r\n");
      CHECK(sign_up_body != NULL);
      femu_json_val_t answer;
      CHECK(femu_json_parse(femu_svc_arena_dup(&arena, femu_slice_from_cstr(sign_up_body + 4)), &arena, &answer) == FEMU_JSON_OK);
      const char *id_token = w1_json_str(&arena, &answer, "idToken");
      sa2_jwt_t jwt = sa2_jwt(&arena, id_token);
      CHECK(strstr(jwt.header, srv.services.auth_session_kid) != NULL);
      CHECK(femu_rsa2048_verify_pkcs1_sha256((const uint8_t *)n_raw.ptr, jwt.signing_input, jwt.signature));
    }
    /* The other path answers the same document; the query is not part of the path. */
    s3_send(&srv, port, "GET", k_paths[1], NULL, NULL, 0U, resp, sizeof(resp));
    body = strstr(resp, "\r\n\r\n");
    CHECK(strstr(resp, "HTTP/1.1 200 OK\r\n") == resp && body != NULL && strcmp(body + 4, signing ? first : "{\"keys\":[]}") == 0);
    s3_send(&srv, port, "GET", "/.well-known/jwks.json?alt=json", NULL, NULL, 0U, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 OK\r\n") == resp);
    /* A credential changes nothing: the route reads none. */
    s3_send(&srv, port, "GET", k_paths[0], "Authorization: Bearer not-a-token\r\n", NULL, 0U, resp, sizeof(resp));
    body = strstr(resp, "\r\n\r\n");
    CHECK(strstr(resp, "HTTP/1.1 200 OK\r\n") == resp && body != NULL && strcmp(body + 4, signing ? first : "{\"keys\":[]}") == 0);
    static const char *const cert_paths[] = {
      "/www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com",
      "/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com",
      "/robot/v1/metadata/x509/securetoken%40system.gserviceaccount.com",
      "/www.googleapis.com/robot/v1/metadata/x509/securetoken%40system.gserviceaccount.com",
      "/identitytoolkit/v3/relyingparty/publicKeys", "/www.googleapis.com/identitytoolkit/v3/relyingparty/publicKeys",
      "/v1/sessionCookiePublicKeys", "/identitytoolkit.googleapis.com/v1/sessionCookiePublicKeys"
    };
    for (size_t i = 0; i < 4U; ++i) {
      char near[128];
      strcpy(near, cert_paths[i]);
      for (size_t j = 1; near[j]; ++j) {
        char saved = near[j];
        near[j] = '!';
        CHECK(!femu_auth_cert_route(FEMU_CERT_INPUTS(&srv.services, femu_slice_from_cstr(near))));
        near[j] = saved;
      }
    }
    if (signing) {
      for (size_t i = 0; i < sizeof cert_paths / sizeof cert_paths[0]; ++i) {
        for (int control = 0; control <= 1; ++control) {
          s3_send(&srv, control ? srv.bound_http_port : port, "GET", cert_paths[i], NULL, NULL, 0U, resp, sizeof resp);
          CHECK(strstr(resp, "HTTP/1.1 200 OK") == resp);
          CHECK(strstr(resp, "Cache-Control: public, max-age=3600") != NULL);
          body = strstr(resp, "\r\n\r\n");
          CHECK(body && strstr(body, "BEGIN CERTIFICATE") && strstr(body, srv.services.auth_session_kid));
          if (i == 0 && !control) snprintf(first, sizeof first, "%s", body);
          CHECK(strcmp(first, body) == 0);
        }
      }
    }
    /* Read-only. */
    static const char *const k_methods[] = {"POST", "PUT", "DELETE", "PATCH"};
    for (size_t i = 0U; i < sizeof(k_methods) / sizeof(k_methods[0]); i++) {
      CHECK(s3_is(s3_send(&srv, port, k_methods[i], k_paths[i % 2U], NULL, "{}", 2U, resp, sizeof(resp)), 405U,
                  "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\",\"errors\":[{\"message\":\"METHOD_NOT_ALLOWED\","
                  "\"domain\":\"global\",\"reason\":\"invalid\"}]}}"));
    }
    /* A path one byte off is not the JWKS. */
    s3_send(&srv, port, "GET", "/.well-known/jwks.jso", NULL, NULL, 0U, resp, sizeof(resp));
    CHECK(strstr(resp, "\"keys\"") == NULL && strstr(resp, "HTTP/1.1 200 ") != resp);
    s3_send(&srv, port, "GET", "/.well-known/jwks.json/", NULL, NULL, 0U, resp, sizeof(resp));
    CHECK(strstr(resp, "\"keys\"") == NULL && strstr(resp, "HTTP/1.1 200 ") != resp);
    femu_server_destroy(&srv);
    cfg.firestore_disabled = true;
    CHECK(femu_server_init(&srv, &cfg) && srv.firestore_listen_fd < 0);
    for (size_t i = 0; i < 2; i++) {
      s3_send(&srv, srv.bound_http_port, "GET", k_paths[i], NULL, NULL, 0U, resp, sizeof(resp));
      CHECK(strstr(resp, "HTTP/1.1 200 OK\r\n") == resp && strstr(resp, "\"keys\":[") != NULL);
    }
    femu_server_destroy(&srv);
  }
  femu_arena_destroy(&arena);
}

/* --- The Storage Capability --- */

#define W1_AC_APPS "\"apps\":[{\"projectId\":\"demo-test\",\"projectNumber\":\"1234567890\",\"appId\":\"1:1234567890:web:w1\"}]"

/* An `appCheck` configuration document with Storage in `mode` and `storageServerRequests` as given (NULL: unset). */
static const char *w1_ac_config(char *out, size_t cap, const char *mode, const char *server_requests, bool wrapped) {
  char requests[64] = "";
  if (server_requests != NULL) snprintf(requests, sizeof(requests), "\"storageServerRequests\":\"%s\",", server_requests);
  int n = snprintf(out, cap, "%s{\"enabled\":true,\"tokenSigning\":\"instance-rsa\",\"tokenTtlSeconds\":3600,%s" W1_AC_APPS
                             ",\"services\":{\"storage\":\"%s\"}}%s",
                   wrapped ? "{\"schemaVersion\":1,\"appCheck\":" : "", requests, mode, wrapped ? "}" : "");
  CHECK(n > 0 && (size_t)n < cap);
  return out;
}

/* A server with the Storage port open and `appcheck_json` (NULL: no App Check configuration), publishing `ready`. */
static void w1_capability_server(femu_server_t *srv, const char *appcheck_json, const char *ready) {
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.storage_port_enabled = true;
  cfg.appcheck_config_json = appcheck_json;
  cfg.ready_file = ready;
  if (ready != NULL) (void)unlink(ready);
  CHECK(femu_server_init(srv, &cfg));
}

/* Whether `text` is 32 lower-case hexadecimal digits (reference `entropy.rs` `hex_128`). */
static bool w1_is_hex_128(const char *text) {
  if (strlen(text) != 32U) return false;
  for (size_t i = 0U; i < 32U; i++) {
    if (!((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f'))) return false;
  }
  return true;
}

/* `Authorization: Basic base64("fireemu:" + capability)`, as a header line. */
static const char *w1_basic(femu_arena_t *arena, const char *capability) {
  char plain[320];
  snprintf(plain, sizeof(plain), "fireemu:%s", capability);
  femu_slice_t b64;
  CHECK(femu_base64_std_encode(femu_slice_from_cstr(plain), arena, &b64) == FEMU_CRYPTO_OK);
  char *out = (char *)femu_arena_alloc(arena, b64.len + 32U);
  CHECK(out != NULL);
  snprintf(out, b64.len + 32U, "Authorization: Basic %.*s\r\n", (int)b64.len, (const char *)b64.ptr);
  return out;
}

/* The value of `"STORAGE_EMULATOR_HOST"` in a ready file's text, copied to `out` ("" when absent). */
static const char *w1_storage_endpoint(const char *ready_text, char *out, size_t cap) {
  static const char k_name[] = "\"STORAGE_EMULATOR_HOST\":\"";
  out[0] = '\0';
  const char *at = strstr(ready_text, k_name);
  /* `FIREBASE_STORAGE_EMULATOR_HOST` ends with the same name: take the one that starts a member. */
  while (at != NULL && at > ready_text && at[-1] != ',' && at[-1] != '{') at = strstr(at + 1, k_name);
  if (at == NULL) return out;
  at += sizeof(k_name) - 1U;
  const char *end = strchr(at, '"');
  CHECK(end != NULL && (size_t)(end - at) < cap);
  memcpy(out, at, (size_t)(end - at));
  out[end - at] = '\0';
  return out;
}

/* The server draws the per-run Storage capability at startup and installs it in App Check (reference `daemon.rs`
   2832 `random_secret`, `StorageState.admin_capability`): 128 bits from the operating system, never a configured
   value, different on every start. The ready file's `environment.STORAGE_EMULATOR_HOST` carries it as URL userinfo
   exactly while Storage App Check is `enforced` and `appCheck.storageServerRequests` is `capability` (`main.rs`
   `child_environment` 3360-3371), and then the JSON API admits the request that presents it and refuses one that
   presents anything else. */
static FEMU_TEST_NOINLINE void test_wiring_1_capability_published(void) {
  static char text[4096], resp[8192], doc[1024];
  char ready[128], endpoint[160], want[160], first[33];
  snprintf(ready, sizeof(ready), "build/w1_ready_%ld.json", (long)getpid());
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 256U * 1024U));
  first[0] = '\0';
  for (int run = 0; run < 2; run++) {
    femu_server_t srv;
    w1_capability_server(&srv, w1_ac_config(doc, sizeof(doc), "enforced", "capability", run == 1), ready);
    CHECK(w1_is_hex_128(srv.storage_capability));
    /* Another start, another capability. */
    if (run == 0) memcpy(first, srv.storage_capability, 33U);
    else CHECK(strcmp(first, srv.storage_capability) != 0);

    s3_read_file(ready, text, sizeof(text));
    snprintf(want, sizeof(want), "http://fireemu:%s@127.0.0.1:%u", srv.storage_capability, (unsigned)srv.bound_storage_port);
    CHECK(strcmp(w1_storage_endpoint(text, endpoint, sizeof(endpoint)), want) == 0);
    /* Nowhere else in the file: the Firebase SDK's variable stays a bare host. */
    snprintf(want, sizeof(want), "\"FIREBASE_STORAGE_EMULATOR_HOST\":\"127.0.0.1:%u\"", (unsigned)srv.bound_storage_port);
    CHECK(strstr(text, want) != NULL);
    const char *once = strstr(text, srv.storage_capability);
    CHECK(once != NULL && strstr(once + 1, srv.storage_capability) == NULL);
    /* The file is the owner's alone (reference `readiness.rs`: created 0600, published by a hard link). */
    struct stat st;
    CHECK(stat(ready, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* The capability opens the JSON API; nothing else does. */
    uint16_t port = srv.bound_storage_port;
    static const char k_list[] = "/storage/v1/b/demo-test.appspot.com/o";
    s3_send(&srv, port, "GET", k_list, w1_basic(&arena, srv.storage_capability), NULL, 0U, resp, sizeof(resp));
    if (strstr(resp, "HTTP/1.1 200 ") != resp) fprintf(stderr, "w1 capability: %.300s\n", resp);
    CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
    s3_send(&srv, port, "GET", k_list, NULL, NULL, 0U, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 403 ") == resp && strstr(resp, "APP_CHECK_REQUIRED") != NULL);
    char wrong[33];
    for (size_t at = 0U; at < 32U; at += 31U) {
      memcpy(wrong, srv.storage_capability, 33U);
      wrong[at] = wrong[at] == '0' ? '1' : '0';
      s3_send(&srv, port, "GET", k_list, w1_basic(&arena, wrong), NULL, 0U, resp, sizeof(resp));
      CHECK(strstr(resp, "HTTP/1.1 403 ") == resp && strstr(resp, srv.storage_capability) == NULL && strstr(resp, wrong) == NULL);
    }
    memcpy(wrong, srv.storage_capability, 31U);
    wrong[31] = '\0';
    s3_send(&srv, port, "GET", k_list, w1_basic(&arena, wrong), NULL, 0U, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 403 ") == resp);
    /* The previous run's capability is worth nothing now. */
    if (run == 1) {
      s3_send(&srv, port, "GET", k_list, w1_basic(&arena, first), NULL, 0U, resp, sizeof(resp));
      CHECK(strstr(resp, "HTTP/1.1 403 ") == resp);
    }
    /* The control API never says it, with or without the control token. */
    static const char *const k_control[] = {"/v1/sessions/default", "/v1/sessions", "/v1/capabilities", "/v1/rules", "/v1/nothing-here"};
    char control_auth[128];
    s3_bearer(&srv, control_auth);
    for (size_t r = 0U; r < sizeof(k_control) / sizeof(k_control[0]); r++) {
      s3_ctl(&srv, "GET", k_control[r], control_auth, NULL, resp, sizeof(resp));
      CHECK(strstr(resp, "HTTP/1.1 ") == resp && strstr(resp, srv.storage_capability) == NULL && strstr(resp, "fireemu:") == NULL);
      s3_ctl(&srv, "GET", k_control[r], w1_basic(&arena, srv.storage_capability), NULL, resp, sizeof(resp));
      CHECK(strstr(resp, "HTTP/1.1 ") == resp && strstr(resp, srv.storage_capability) == NULL);
    }
    /* The control token is not the capability. */
    s3_send(&srv, port, "GET", k_list, w1_basic(&arena, srv.control_token), NULL, 0U, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 403 ") == resp);
    femu_server_destroy(&srv);
    /* Shutdown wipes the server's copy and withdraws the file. */
    CHECK(srv.storage_capability[0] == '\0' && access(ready, F_OK) != 0);
  }
  femu_arena_destroy(&arena);
}

/* Every other configuration draws and installs a capability too, and publishes none: the endpoint is the plain
   `http://host:port` (`@google-cloud/storage` 8.1 and later refuse a URL with credentials), and the value is in no
   answer of the control or data ports. */
static FEMU_TEST_NOINLINE void test_wiring_1_capability_withheld(void) {
  static char text[4096], resp[65536], doc[1024];
  char ready[128], endpoint[160], want[160];
  snprintf(ready, sizeof(ready), "build/w1_ready_%ld.json", (long)getpid());
  const struct {
    const char *mode, *server_requests;
    bool configured;
  } rows[] = {
      {NULL, NULL, false},
      {"enforced", "loopback", true},
      {"enforced", NULL, true}, /* the default is loopback */
      {"unenforced", "capability", true},
      {"off", "capability", true},
  };
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    for (int wrapped = 0; wrapped <= 1; wrapped++) {
      femu_server_t srv;
      w1_capability_server(&srv, rows[i].configured ? w1_ac_config(doc, sizeof(doc), rows[i].mode, rows[i].server_requests, wrapped != 0) : NULL,
                           ready);
      CHECK(w1_is_hex_128(srv.storage_capability));
      s3_read_file(ready, text, sizeof(text));
      snprintf(want, sizeof(want), "http://127.0.0.1:%u", (unsigned)srv.bound_storage_port);
      CHECK(strcmp(w1_storage_endpoint(text, endpoint, sizeof(endpoint)), want) == 0);
      CHECK(strstr(text, srv.storage_capability) == NULL && strstr(text, "fireemu:") == NULL && strchr(text, '@') == NULL);

      char auth[128];
      s3_bearer(&srv, auth);
      static const char *const k_control[] = {"/v1/sessions/default", "/v1/sessions", "/v1/capabilities", "/v1/config", "/v1/rules",
                                              "/v1/app-check/observations", "/v1/jwks", "/v1/nothing-here"};
      for (size_t r = 0U; r < sizeof(k_control) / sizeof(k_control[0]); r++) {
        s3_ctl(&srv, "GET", k_control[r], auth, NULL, resp, sizeof(resp));
        CHECK(strstr(resp, "HTTP/1.1 ") == resp && strstr(resp, srv.storage_capability) == NULL && strstr(resp, "fireemu:") == NULL);
      }
      static const char *const k_storage[] = {"/storage/v1/b/demo-test.appspot.com/o", "/storage/v1/b", "/v0/b/demo-test.appspot.com/o", "/"};
      for (size_t r = 0U; r < sizeof(k_storage) / sizeof(k_storage[0]); r++) {
        s3_send(&srv, srv.bound_storage_port, "GET", k_storage[r], "Authorization: Basic ZmlyZWVtdTp3cm9uZw==\r\n", NULL, 0U, resp, sizeof(resp));
        CHECK(strstr(resp, "HTTP/1.1 ") == resp && strstr(resp, srv.storage_capability) == NULL);
      }
      femu_server_destroy(&srv);
      CHECK(srv.storage_capability[0] == '\0');
    }
  }
}

/* `femu_cli up` with a configuration that asks for the capability: the ready file carries it, and neither the
   daemon's standard output nor its standard error does (the banner, the notes and the profile line name no secret).
   A value given on the command line or in the configuration is never taken for it. */
static FEMU_TEST_NOINLINE void test_wiring_1_capability_cli(void) {
  static char text[4096], out[16384], errout[16384], conf_text[2048], doc[1024];
  char dir[] = "/tmp/femu_w1_cli_XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  char ready[128], conf[128], out_path[128], err_path[128], endpoint[160];
  snprintf(ready, sizeof(ready), "%s/ready.json", dir);
  snprintf(conf, sizeof(conf), "%s/fireemu.json", dir);
  snprintf(out_path, sizeof(out_path), "%s/stdout.txt", dir);
  snprintf(err_path, sizeof(err_path), "%s/stderr.txt", dir);
  for (int capability = 0; capability <= 1; capability++) {
    int cn = snprintf(conf_text, sizeof(conf_text), "{\"schemaVersion\":1,\"appCheck\":%s}",
                      w1_ac_config(doc, sizeof(doc), "enforced", capability ? "capability" : "loopback", false));
    CHECK(cn > 0 && (size_t)cn < sizeof(conf_text));
    FILE *fp = fopen(conf, "w");
    CHECK(fp != NULL && fputs(conf_text, fp) >= 0 && fclose(fp) == 0);
    (void)unlink(ready);
    int in[2];
    CHECK(pipe(in) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
      int o = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600), e = open(err_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
      if (o < 0 || e < 0 || dup2(in[0], 0) < 0 || dup2(o, 1) < 0 || dup2(e, 2) < 0) _exit(127);
      close(in[1]);
      execl("./build/femu_cli", "femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--functions-port", "0",
            "--storage-port", "0", "--config", conf, "--ready-file", ready, "--owner-stdin", (char *)NULL);
      _exit(127);
    }
    close(in[0]);
    bool up = false;
    for (int spin = 0; spin < 2000 && !up; spin++) {
      int wstatus = 0;
      if (waitpid(pid, &wstatus, WNOHANG) == pid) break;
      up = access(ready, F_OK) == 0;
      if (!up) usleep(5000);
    }
    if (!up) {
      s3_read_file(err_path, errout, sizeof(errout));
      fprintf(stderr, "w1 cli did not start: %s\n", errout);
    }
    CHECK(up);
    s3_read_file(ready, text, sizeof(text));
    close(in[1]);
    int wstatus = 0;
    CHECK(waitpid(pid, &wstatus, 0) == pid && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    s3_read_file(out_path, out, sizeof(out));
    s3_read_file(err_path, errout, sizeof(errout));
    w1_storage_endpoint(text, endpoint, sizeof(endpoint));
    if (capability) {
      CHECK(strncmp(endpoint, "http://fireemu:", 15U) == 0 && strlen(endpoint) > 48U && endpoint[47] == '@');
      char value[33];
      memcpy(value, endpoint + 15, 32U);
      value[32] = '\0';
      CHECK(w1_is_hex_128(value));
      CHECK(strstr(out, value) == NULL && strstr(errout, value) == NULL);
    } else {
      CHECK(strncmp(endpoint, "http://127.0.0.1:", 17U) == 0 && strchr(text, '@') == NULL);
    }
    CHECK(strstr(out, "fireemu:") == NULL && strstr(errout, "fireemu:") == NULL);
    CHECK(access(ready, F_OK) != 0);
  }
  (void)unlink(conf);
  (void)unlink(out_path);
  (void)unlink(err_path);
  (void)rmdir(dir);
}

/* --- The Control API's Rules Routes --- */

/* `PUT /v1/rules` answers `{"loaded":true}` and `GET /v1/rules` the loaded source (reference `control.rs` 1110-1130:
   `{"loaded": r.is_loaded(), "source": r.source}`; `source` is null while nothing is loaded). The source is written
   as a JSON string whatever it holds; the route is the control port's alone and wants the control token where the
   server requires one. */
static FEMU_TEST_NOINLINE void test_wiring_1_rules_routes(void) {
  static char resp[16384];
  char auth[128];
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 256U * 1024U));
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.require_control_auth = true;
  CHECK(femu_server_init(&srv, &cfg));
  s3_bearer(&srv, auth);
  static const char k_none[] = "{\"loaded\":false,\"source\":null}";
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/rules", auth, NULL, resp, sizeof(resp)), 200U, k_none));
  CHECK(strstr(resp, "Content-Type: application/json\r\n") != NULL);

  /* A source with a quote, a backslash, a newline and a non-ASCII comment comes back as the same text. */
  static const char k_source[] = "rules_version = '2';\n// \"quoted\" \\ back \xE3\x81\x82\nservice cloud.firestore { match "
                                 "/databases/{db}/documents/{p=**} { allow read: if true; } }";
  static const char k_put[] = "{\"source\":\"rules_version = '2';\\n// \\\"quoted\\\" \\\\ back \xE3\x81\x82\\nservice cloud.firestore { "
                              "match /databases/{db}/documents/{p=**} { allow read: if true; } }\"}";
  CHECK(s3_is(s3_ctl(&srv, "PUT", "/v1/rules", auth, k_put, resp, sizeof(resp)), 200U, "{\"loaded\":true}"));
  CHECK(strstr(resp, "Content-Type: application/json\r\n") != NULL && srv.services.active_rules != NULL);
  s3_ctl(&srv, "GET", "/v1/rules", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp);
  const char *body = strstr(resp, "\r\n\r\n");
  CHECK(body != NULL && strncmp(body + 4, "{\"loaded\":true,\"source\":\"", 25U) == 0);
  femu_json_val_t root;
  CHECK(femu_json_parse(femu_svc_arena_dup(&arena, femu_slice_from_cstr(body + 4)), &arena, &root) == FEMU_JSON_OK);
  CHECK(root.kind == FEMU_JSON_OBJECT && root.u.object_val.count == 2U);
  const femu_json_val_t *source = femu_json_object_get(&root, femu_slice_from_cstr("source"));
  const femu_json_val_t *loaded = femu_json_object_get(&root, femu_slice_from_cstr("loaded"));
  CHECK(loaded != NULL && loaded->kind == FEMU_JSON_BOOL && loaded->u.bool_val);
  CHECK(source != NULL && source->kind == FEMU_JSON_STRING && femu_slice_eq(source->u.str_val, femu_slice_from_cstr(k_source)));
  /* The query string is not part of the path; the body of a GET is not read. */
  s3_ctl(&srv, "GET", "/v1/rules?x=1", auth, "{\"source\":\"x\"}", resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") == resp && strstr(resp, "\"loaded\":true") != NULL);

  /* A source that does not parse is refused and leaves what was loaded. */
  s3_ctl(&srv, "PUT", "/v1/rules", auth, "{\"source\":\"service cloud.firestore {\"}", resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 400 ") == resp && strstr(resp, "\"loaded\"") == NULL);
  s3_ctl(&srv, "PUT", "/v1/rules", auth, "{\"nothing\":1}", resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") != resp && strstr(resp, "\"loaded\"") == NULL);
  s3_ctl(&srv, "GET", "/v1/rules", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "{\"loaded\":true,\"source\":\"rules_version") != NULL);

  /* Without the control token, or with the wrong one, neither route answers and nothing of the source is said. */
  s3_ctl(&srv, "GET", "/v1/rules", NULL, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 401 ") == resp && strstr(resp, "loaded") == NULL && strstr(resp, "rules_version") == NULL);
  s3_ctl(&srv, "GET", "/v1/rules", "Authorization: Bearer 0000\r\n", NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 401 ") == resp && strstr(resp, "rules_version") == NULL);
  s3_ctl(&srv, "PUT", "/v1/rules", NULL, S3_ALLOW_ALL_RULES, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 401 ") == resp && strstr(resp, "loaded") == NULL);
  /* Nearby paths and the data port do not serve it. */
  static const char *const k_near[] = {"/v1/rules/", "/v1/rule", "/v1/ruless", "/v1/Rules"};
  for (size_t i = 0U; i < sizeof(k_near) / sizeof(k_near[0]); i++) {
    s3_ctl(&srv, "GET", k_near[i], auth, NULL, resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 ") != resp && strstr(resp, "rules_version") == NULL);
  }
  s3_ctl(&srv, "POST", "/v1/rules", auth, NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "HTTP/1.1 200 ") != resp && strstr(resp, "rules_version") == NULL);
  s3_send(&srv, srv.bound_firestore_port, "GET", "/v1/rules", auth, NULL, 0U, resp, sizeof(resp));
  CHECK(strstr(resp, "\"loaded\"") == NULL && strstr(resp, "rules_version") == NULL);

  /* Unloaded: null again. */
  CHECK(s3_is(s3_ctl(&srv, "DELETE", "/v1/rules", auth, NULL, resp, sizeof(resp)), 200U, "{\"loaded\":false}"));
  CHECK(s3_is(s3_ctl(&srv, "GET", "/v1/rules", auth, NULL, resp, sizeof(resp)), 200U, k_none));
  femu_server_destroy(&srv);
  femu_arena_destroy(&arena);
}

/* --- Reset and Restore Are Whole --- */

/* Declared in test_strict_auth_4.inc as well (femu_auth_tenant.c, test builds only). */
void femu_auth_tenant_debug_fail_history_write(size_t nth);

#define W1R_DOCS "/v1/projects/demo-test/databases/(default)/documents/c/"
#define W1R_TENANTS "/identitytoolkit.googleapis.com/v2/projects/demo-test/tenants"

typedef struct {
  femu_server_t srv;
  femu_arena_t arena;
  char resp[16384];
  const char *seen[96];
  size_t seen_count;
} w1r_env_t;

/* One request on the data port as the owner (`owner` true) or as nobody; the status. */
static unsigned w1r_data(w1r_env_t *x, const char *method, const char *path, bool owner, const char *body) {
  s3_send(&x->srv, x->srv.bound_firestore_port, method, path,
          owner ? "Authorization: Bearer owner\r\nContent-Type: application/json\r\n" : "Content-Type: application/json\r\n", body,
          body != NULL ? strlen(body) : 0U, x->resp, sizeof(x->resp));
  unsigned status = 0U;
  CHECK(sscanf(x->resp, "HTTP/1.1 %u", &status) == 1);
  return status;
}

/* The string member `name` of the last answer's JSON body ("" when absent). */
static const char *w1r_member(w1r_env_t *x, const char *name) {
  const char *body = strstr(x->resp, "\r\n\r\n");
  femu_json_val_t root;
  if (body == NULL || femu_json_parse(femu_svc_arena_dup(&x->arena, femu_slice_from_cstr(body + 4)), &x->arena, &root) != FEMU_JSON_OK ||
      root.kind != FEMU_JSON_OBJECT) {
    return "";
  }
  return w1_json_str(&x->arena, &root, name);
}

/* Creates a tenant; its ID, which no earlier tenant of this server had. */
static const char *w1r_tenant(w1r_env_t *x) {
  unsigned st = w1r_data(x, "POST", W1R_TENANTS, true, "{\"allowPasswordSignup\":true}");
  if (st != 200U) fprintf(stderr, "w1r tenant: %.600s\n", x->resp);
  CHECK(st == 200U);
  const char *name = w1r_member(x, "name");
  const char *slash = strrchr(name, '/');
  CHECK(slash != NULL && slash[1] != '\0');
  for (size_t i = 0U; i < x->seen_count; i++) CHECK(strcmp(x->seen[i], slash + 1) != 0);
  CHECK(x->seen_count < sizeof(x->seen) / sizeof(x->seen[0]));
  x->seen[x->seen_count++] = slash + 1;
  return slash + 1;
}

/* Signs an account up in `tenant`; its ID token. */
static const char *w1r_sign_up(w1r_env_t *x, const char *tenant, const char *email) {
  char body[256];
  snprintf(body, sizeof(body), "{\"email\":\"%s\",\"password\":\"password123\",\"returnSecureToken\":true,\"tenantId\":\"%s\"}", email, tenant);
  unsigned st = w1r_data(x, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=k", false, body);
  if (st != 200U) fprintf(stderr, "w1r sign-up: %.600s\n", x->resp);
  CHECK(st == 200U);
  const char *tok = w1r_member(x, "idToken");
  CHECK(tok[0] != '\0');
  return tok;
}

/* Whether Auth still takes `tok` of `tenant`, and whether Firestore takes it as a caller (a document only a
   signed-in caller reads). */
static bool w1r_token_stands(w1r_env_t *x, const char *tenant, const char *tok) {
  static char body[4096], headers[4096];
  snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"tenantId\":\"%s\"}", tok, tenant);
  bool auth = w1r_data(x, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup?key=k", false, body) == 200U;
  snprintf(headers, sizeof(headers), "Authorization: Bearer %s\r\n", tok);
  s3_send(&x->srv, x->srv.bound_firestore_port, "GET", W1R_DOCS "kept", headers, NULL, 0U, x->resp, sizeof(x->resp));
  bool firestore = strstr(x->resp, "HTTP/1.1 200 ") == x->resp;
  CHECK(auth == firestore || !auth);
  return auth && firestore;
}

static const char k_w1r_rules[] =
    "{\"source\":\"rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read: if "
    "request.auth != null; } }\"}";

/* `POST /v1/sessions/default/reset` and `POST .../snapshots/{name}:restore` change every product or none. The step
   that can run out of memory is Auth's tenant history (`femu_services_reset_all` and `femu_services_restore` say so
   and leave the services as they were): the server used to reset or restore its own Firestore store first, so a
   failure left Firestore emptied (or rewound) under an Auth that had not moved, and a reset even answered 200.
   Memory runs out at each write in turn; after each failure the answer is 500 and the documents, the checkpoint, the
   tenant, its account's token and the tenant sequence are as they were.
   成功後は元のテナントが消え、同じIDを指定して再作成しても元のアカウントは戻らない。 */
static FEMU_TEST_NOINLINE void test_wiring_1_reset_restore_whole(void) {
  static w1r_env_t x;
  {
    femu_server_config_t cfg;
    s3_config(&cfg, false, false);
    CHECK(femu_server_init(&x.srv, &cfg));
    femu_vclock_init_frozen(&x.srv.clock, femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 123456000U), true);
    const char *rules = "{\"source\":\"rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/c/{id} { "
        "allow write: if request.resource.data.ts == request.time; allow read: if resource.data.ts == request.time; } }\"}";
    CHECK(s3_is(s3_ctl(&x.srv, "PUT", "/v1/rules", NULL, rules, x.resp, sizeof(x.resp)), 200U, "{\"loaded\":true}"));
    s3_ctl(&x.srv, "POST", "/v1/sessions/default/snapshots", NULL, "{\"name\":\"before\"}", x.resp, sizeof(x.resp));
    CHECK(strstr(x.resp, "HTTP/1.1 200 ") == x.resp);
    CHECK(femu_vclock_set(&x.srv.clock, femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 30LL * 86400LL, 123456000U),
                          false, femu_i128_zero()) == FEMU_CLOCK_OK);
    CHECK(w1r_data(&x, "PATCH", W1R_DOCS "future", true, "{}") == 200U);
    s3_ctl(&x.srv, "POST", "/v1/sessions/default/snapshots/before:restore", NULL, "{}", x.resp, sizeof(x.resp));
    CHECK(strstr(x.resp, "HTTP/1.1 200 ") == x.resp);
    CHECK(w1r_data(&x, "POST", "/v1/projects/demo-test/databases/(default)/documents:commit", false,
        "{\"writes\":[{\"update\":{\"name\":\"projects/demo-test/databases/(default)/documents/c/now\"},"
        "\"updateTransforms\":[{\"fieldPath\":\"ts\",\"setToServerValue\":\"REQUEST_TIME\"}]}]}") == 200U);
    CHECK(w1r_data(&x, "GET", W1R_DOCS "now", false, NULL) == 200U);
    CHECK(strstr(x.resp, "\"timestampValue\":\"2026-08-29T12:01:00.123456Z\""));
    femu_server_destroy(&x.srv);
  }
  for (int restore = 0; restore < 2; restore++) {
    memset(&x, 0, sizeof(x));
    CHECK(femu_arena_init(&x.arena, 4U * 1024U * 1024U));
    femu_server_config_t cfg;
    s3_config(&cfg, false, false);
    CHECK(femu_server_init(&x.srv, &cfg));
    CHECK(s3_is(s3_ctl(&x.srv, "PUT", "/v1/rules", NULL, k_w1r_rules, x.resp, sizeof(x.resp)), 200U, "{\"loaded\":true}"));
    CHECK(w1r_data(&x, "PATCH", W1R_DOCS "kept", true, "{\"fields\":{}}") == 200U);
    /* A tenant deleted earlier, so that the history has more than one kind of record. */
    const char *gone = w1r_tenant(&x);
    char path[256];
    snprintf(path, sizeof(path), W1R_TENANTS "/%s", gone);
    CHECK(w1r_data(&x, "DELETE", path, true, NULL) == 200U);
    s3_ctl(&x.srv, "POST", "/v1/sessions/default/snapshots", NULL, "{\"name\":\"cp\"}", x.resp, sizeof(x.resp));
    CHECK(strstr(x.resp, "HTTP/1.1 200 ") == x.resp);
    /* After the checkpoint: a document, a tenant and its account. */
    CHECK(w1r_data(&x, "PATCH", W1R_DOCS "later", true, "{\"fields\":{}}") == 200U);
    const char *live = w1r_tenant(&x);
    const char *tok = w1r_sign_up(&x, live, "v@example.com");
    CHECK(w1r_token_stands(&x, live, tok));
    uint64_t store_epoch = x.srv.store.epoch;

    const char *route = restore ? "/v1/sessions/default/snapshots/cp:restore" : "/v1/sessions/default/reset";
    size_t failures = 0U;
    bool done = false;
    for (size_t nth = 1U; nth <= 24U && !done; nth++) {
      femu_auth_tenant_debug_fail_history_write(nth);
      s3_ctl(&x.srv, "POST", route, NULL, "{}", x.resp, sizeof(x.resp));
      femu_auth_tenant_debug_fail_history_write(0U);
      done = strstr(x.resp, "HTTP/1.1 200 ") == x.resp;
      if (done) break;
      failures++;
      CHECK(s3_is(x.resp, 500U, "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}"));
      /* Nothing moved: Firestore, the checkpoint, the rules, the tenant and the token. */
      CHECK(x.srv.store.epoch == store_epoch);
      CHECK(w1r_data(&x, "GET", W1R_DOCS "kept", true, NULL) == 200U);
      CHECK(w1r_data(&x, "GET", W1R_DOCS "later", true, NULL) == 200U);
      size_t checkpoints = 0U;
      for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) checkpoints += x.srv.store.snapshots[i].valid ? 1U : 0U;
      CHECK(checkpoints == 1U && x.srv.services.auth_store.snapshots[0].valid + 0 >= 0);
      snprintf(path, sizeof(path), W1R_TENANTS "/%s", live);
      CHECK(w1r_data(&x, "GET", path, true, NULL) == 200U);
      CHECK(w1r_token_stands(&x, live, tok));
      /* The sequence did not go back: the next tenant is a new one. (Each adds a record, so only a few.) */
      if (failures <= 2U) {
        const char *between = w1r_tenant(&x);
        snprintf(path, sizeof(path), W1R_TENANTS "/%s", between);
        CHECK(w1r_data(&x, "DELETE", path, true, NULL) == 200U);
      }
    }
    CHECK(done && failures >= 3U);
    /* Whole: Firestore and Auth moved together. */
    CHECK(x.srv.store.epoch != store_epoch);
    CHECK(w1r_data(&x, "GET", W1R_DOCS "later", true, NULL) == 404U);
    CHECK(w1r_data(&x, "GET", W1R_DOCS "kept", true, NULL) == (restore ? 200U : 404U));
    /* 名前を指定したGETは自動作成するため、消失は一覧で確かめる。 */
    CHECK(w1r_data(&x, "GET", W1R_TENANTS, true, NULL) == 200U && strstr(x.resp, live) == NULL);
    snprintf(path, sizeof(path), W1R_TENANTS "/%s", gone);
    CHECK(w1r_data(&x, "GET", path, true, NULL) == 404U);
    snprintf(path, sizeof(path), W1R_TENANTS "/%s", live);
    CHECK(w1r_data(&x, "GET", path, true, NULL) == 200U && strstr(w1r_member(&x, "name"), live) != NULL);
    if (!restore) CHECK(w1r_data(&x, "PATCH", W1R_DOCS "kept", true, "{\"fields\":{}}") == 200U);
    CHECK(!w1r_token_stands(&x, live, tok));
    /* 自動生成では以前のIDを再利用せず、元のトークンも復活しない。 */
    for (int i = 0; i < 4; i++) {
      const char *fresh = w1r_tenant(&x);
      CHECK(!w1r_token_stands(&x, fresh, tok) && !w1r_token_stands(&x, live, tok));
    }
    femu_server_destroy(&x.srv);
    femu_arena_destroy(&x.arena);
  }
}

/* --- An Unsigned Strict Session Through a Reset or a Restore --- */

/* Re-creates what a reset removed (the account `u1` and the object) and signs `u1` in; its ID token. */
static const char *w1_sign_in_again(w1_env_t *x, bool recreate) {
  if (recreate) {
    CHECK(sac_owner_post(&x->e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                         "{\"localId\":\"u1\",\"email\":\"u1@example.com\",\"password\":\"password123\"}") == 200U);
    CHECK(w1_storage(x, "POST", "/v0/b/p1.appspot.com/o", "name=f.txt", "Bearer owner", "x") == 200U);
  }
  CHECK(sac_client(&x->e, "signInWithPassword", sat_password_body(&x->e, "u1@example.com", NULL)) == 200U);
  return sa2_member(&x->e, "idToken");
}

/* An unsigned strict session judges a token by its claims alone: it has no key, and the project's store has no
   lifecycle epoch (store.rs 7009-7021; jwt.rs `validate_token_claims` 1418-1430 compares only `Some`). So its tokens
   name no epoch, a token made elsewhere with the same claims is taken, one that names an epoch is judged by its
   other claims, and a reset or a restore does not end a token by itself: the account, there again, decides, as the
   reference answered (`fireemu exec` probe of 2026-12-10, tools/conformance/epoch-probe). Another project's audience
   and an account that is not there stay refused. The emulator profile is unchanged. */
static FEMU_TEST_NOINLINE void test_wiring_1_unsigned_epoch(void) {
  for (int exact = 0; exact <= 1; exact++) {
    for (int restore = 0; restore <= 1; restore++) {
      w1_env_t x;
      w1_open_with(&x, true, false);
      femu_profile_set_production_exact(&x.e.svc.profile, exact != 0);
      if (restore) CHECK(femu_services_checkpoint(&x.e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
      const char *before = w1_sign_in_again(&x, false);
      sa2_jwt_t jwt = sa2_jwt(&x.e.arena, before);
      CHECK(strstr(jwt.header, "\"alg\":\"none\"") != NULL && strstr(jwt.claims, "fireemu_session_epoch") == NULL);
      CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", before)) == 200U);
      CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", before), "") == 200U);

      /* Made for the same account: no epoch claim, an invented one, one of the wrong kind; then for another
         project's audience and for an account that does not exist. */
      static const struct {
        const char *aud, *sub, *epoch;
        uint16_t firestore, storage;
      } k_forged[] = {
          {"p1", "u1", "", 200U, 200U},
          {"p1", "u1", ",\"fireemu_session_epoch\":\"0000000000000000000000000000000000000000000000000000000000000000\"", 200U, 200U},
          {"p1", "u1", ",\"fireemu_session_epoch\":7", 200U, 200U},
          {"p1", "u1", ",\"fireemu_session_epoch\":\"\"", 200U, 200U},
          {"p2", "u1", "", 403U, 403U},
          {"p2", "u1", ",\"fireemu_session_epoch\":\"x\"", 403U, 403U},
          {"p1", "ghost", "", 403U, 401U},
      };
      for (size_t i = 0U; i < sizeof(k_forged) / sizeof(k_forged[0]); i++) {
        char claims[768];
        snprintf(claims, sizeof(claims),
                 "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"%s\",\"auth_time\":%lld,\"user_id\":\"%s\",\"sub\":\"%s\","
                 "\"iat\":%lld,\"exp\":%lld,\"firebase\":{\"identities\":{},\"sign_in_provider\":\"password\"%s}}",
                 k_forged[i].aud, (long long)x.now_s - 10, k_forged[i].sub, k_forged[i].sub, (long long)x.now_s - 10,
                 (long long)x.now_s + 3590, k_forged[i].epoch);
        const char *forged = sa2_make_jwt(&x.e.arena, "{\"alg\":\"none\",\"typ\":\"JWT\"}", claims, NULL);
        uint16_t fs = w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", forged));
        uint16_t st = w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", forged), "");
        if (fs != k_forged[i].firestore || st != k_forged[i].storage) fprintf(stderr, "w1 forged %zu: firestore %u storage %u\n", i, fs, st);
        CHECK(fs == k_forged[i].firestore && st == k_forged[i].storage);
        CHECK(!w1_storage_has(&x, "eyJ"));
      }

      if (restore) CHECK(femu_services_restore(&x.e.svc, femu_slice_from_cstr("cp"), NULL) == FEMU_STORE_OK);
      else CHECK(femu_services_reset_all(&x.e.svc));
      /* Before the account is there again: Storage refuses the token of before (no such account); Firestore does
         not read the account. */
      if (!restore) {
        CHECK(w1_storage(&x, "POST", "/v0/b/p1.appspot.com/o", "name=f.txt", "Bearer owner", "x") == 200U);
        CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", before), "") == 401U);
        CHECK(w1_storage_has(&x, "invalid ID token: token subject is not a known user") && !w1_storage_has(&x, "eyJ"));
        CHECK(sac_req(&x.e, "PATCH", W1_DOC, "", "Bearer owner", "{\"fields\":{}}") == 200U);
        CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", before)) == 200U);
        CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                             "{\"localId\":\"u1\",\"email\":\"u1@example.com\",\"password\":\"password123\"}") == 200U);
      }
      const char *after = w1_sign_in_again(&x, false);
      CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);
      /* The token of before and the new one both name their caller. */
      CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", after)) == 200U);
      CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", after), "") == 200U);
      CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", before)) == 200U);
      CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", before), "") == 200U);
      {
        /* The longest token Storage reads (8192 bytes) is judged like any other; one byte more is no token at all
           (no caller, so the rules deny). Both are unsigned tokens of `u1`, padded in the header and, by spaces, in
           the claims. */
        bool seen[2] = {false, false};
        for (size_t spaces = 0U; spaces < 3U && !(seen[0] && seen[1]); spaces++) {
          char claims[512];
          snprintf(claims, sizeof(claims), "{%s\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"u1\",\"iat\":%lld,"
                                           "\"auth_time\":%lld,\"exp\":%lld}",
                   spaces == 0U ? "" : spaces == 1U ? " " : "  ", (long long)x.now_s - 10, (long long)x.now_s - 10, (long long)x.now_s + 3590);
          size_t claims_b64 = (4U * strlen(claims) + 2U) / 3U;
          for (size_t pad = 5500U; pad < 6100U && !(seen[0] && seen[1]); pad++) {
            size_t header_len = strlen("{\"alg\":\"none\",\"pad\":\"\"}") + pad;
            size_t total = (4U * header_len + 2U) / 3U + claims_b64 + 2U;
            if ((total != 8192U && total != 8193U) || seen[total - 8192U]) continue;
            char *header = (char *)femu_arena_alloc(&x.e.arena, header_len + 1U);
            CHECK(header != NULL);
            snprintf(header, header_len + 1U, "{\"alg\":\"none\",\"pad\":\"%s\"}", w1_run(&x.e.arena, 'a', pad));
            const char *tok = sa2_make_jwt(&x.e.arena, header, claims, NULL);
            CHECK(strlen(tok) == total);
            uint16_t got = w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", tok), "");
            CHECK(got == (total == 8192U ? 200U : 403U));
            seen[total - 8192U] = true;
          }
        }
        CHECK(seen[0] && seen[1]);
      }
      /* The account deleted: Storage refuses the token again. */
      CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", "{\"localId\":\"u1\"}") == 200U);
      CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", before), "") == 401U);
      CHECK(w1_storage(&x, "DELETE", W1_OBJECT, "", w1_authz(&x, "Bearer", before), "") == 401U);
      CHECK(w1_storage(&x, "GET", W1_OBJECT, "", "Bearer owner", "") == 200U);
      w1_close(&x);
    }
  }
  /* The emulator profile: its token of before a reset is still an unsigned token of the project. */
  w1_env_t x;
  w1_open_with(&x, false, false);
  const char *before = w1_sign_in_again(&x, false);
  CHECK(femu_services_reset_all(&x.e.svc));
  (void)w1_sign_in_again(&x, true);
  CHECK(w1_firestore(&x, W1_DOC, w1_authz(&x, "Bearer", before)) == 200U);
  CHECK(w1_storage(&x, "GET", W1_OBJECT, "", w1_authz(&x, "Firebase", before), "") == 200U);
  w1_close(&x);
}
