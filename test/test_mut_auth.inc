/* Mutation-testing regressions for femu_auth.c（Identity Toolkitのルート・アカウント・MFA・トークン）.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_AUTH and in
   test/suites/63-mut-auth.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_AUTH(X)  \
  X(test_mut_auth_boundaries)         \
  X(test_mut_auth_admin_routes)       \
  X(test_mut_auth_emulator_routes)    \
  X(test_mut_auth_admin_listing)      \
  X(test_mut_auth_sign_up_fields)     \
  X(test_mut_auth_refresh_epoch)      \
  X(test_mut_auth_idp_assertion)      \
  X(test_mut_auth_idp_link_profile)   \
  X(test_mut_auth_idp_provider_limit)

/* One Auth emulator over the services dispatcher, with the last response copied out NUL-terminated. */
typedef struct {
  femu_cow_btree_t fs;
  femu_services_t svc;
  femu_arena_t arena;
  femu_i128_t now;
  femu_http_header_t xh[12];
  size_t xhc;
  uint16_t status;
  size_t len;
  char body[262144];
} mauth_t;

static mauth_t g_mauth;

static mauth_t *mauth_open(void) {
  mauth_t *m = &g_mauth;
  memset(m, 0, sizeof(*m));
  CHECK(femu_arena_init(&m->arena, 1024U * 1024U));
  femu_btree_init(&m->fs);
  CHECK(femu_services_init(&m->svc, &m->fs));
  m->now = femu_i128_from_sec_nanos(1700003000LL, 0U);
  return m;
}

static void mauth_close(mauth_t *m) {
  femu_services_destroy(&m->svc);
  femu_btree_destroy(&m->fs);
  femu_arena_destroy(&m->arena);
}

static uint16_t mauth_req_h(mauth_t *m, const char *method, const char *path, const char *query,
                            const femu_http_header_t *hdrs, size_t hdr_cnt, const char *body) {
  femu_slice_t rb = femu_slice_from_bytes(NULL, 0U);
  m->xhc = 0U;
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query != NULL ? query : "");
  for (size_t i = 0U; i < hdr_cnt; i++) req.headers[i] = hdrs[i];
  req.header_count = hdr_cnt;
  req.body = femu_slice_from_cstr(body);
  const char *rsn = NULL, *ct = NULL;
  m->status = 500U;
  /* No route: 0. */
  if (!femu_services_dispatch_http1(&m->svc, &req, femu_slice_from_cstr("p1"), m->now, &m->arena, &m->status, &rsn,
                                    &ct, m->xh, &m->xhc, &rb)) {
    m->status = 0U;
    rb = femu_slice_from_bytes(NULL, 0U);
  }
  CHECK(rb.len < sizeof(m->body));
  if (rb.len > 0U) memcpy(m->body, rb.ptr, rb.len);
  m->body[rb.len] = '\0';
  m->len = rb.len;
  return m->status;
}

static uint16_t mauth_req(mauth_t *m, bool admin, const char *method, const char *path, const char *body) {
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  return mauth_req_h(m, method, path, "", admin ? &admin_h : NULL, admin ? 1U : 0U, body);
}

static bool mauth_has(const mauth_t *m, const char *needle) { return strstr(m->body, needle) != NULL; }

/* The number of items of the array member `name` of the last response, or SIZE_MAX when the body is not a JSON
   object or has no such array. */
static size_t mauth_array_len(mauth_t *m, const char *name) {
  femu_json_val_t v;
  if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)m->body, m->len), &m->arena, &v) != FEMU_JSON_OK ||
      v.kind != FEMU_JSON_OBJECT) {
    return SIZE_MAX;
  }
  const femu_json_val_t *a = femu_json_object_get(&v, femu_slice_from_cstr(name));
  if (a == NULL) return 0U;
  return a->kind == FEMU_JSON_ARRAY ? a->u.array_val.count : SIZE_MAX;
}

static bool mauth_field(const mauth_t *m, const char *key, char *out, size_t cap) {
  return m6_json_extract_string_field(m->body, key, out, cap);
}

static FEMU_TEST_NOINLINE void test_mut_auth_boundaries(void) {
}

/* Which paths are the administrator's (`femu_auth_is_admin_route`, reference `routes.rs` `RouteClass::Admin`):
   a project segment must be non-empty, and the shape must be complete. A path that is not an Admin route is
   left to the end-user checks, so a wrong `true` only over-protects but a wrong `false` would expose an Admin
   route; both directions are pinned. */
static FEMU_TEST_NOINLINE void test_mut_auth_admin_routes(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  static const struct {
    const char *path;
    bool admin;
  } kCases[] = {
      /* `[admin/]v2/projects/{p}/config`, with and without the host. */
      {"/v2/projects/p/config", true},
      {"/v2/projects//config", false},
      {"/admin/v2/projects/p/config", true},
      {"/admin/v2/projects//config", false},
      {"/identitytoolkit.googleapis.com/v2/projects/p/config", true},
      {"/identitytoolkit.googleapis.com/admin/v2/projects/p/config", true},
      /* The host's Admin routes: anything below a non-empty project. */
      {"/identitytoolkit.googleapis.com/v1/projects/p", true},
      {"/identitytoolkit.googleapis.com/v1/projects/", false},
      {"/identitytoolkit.googleapis.com/v1/projects", false},
      {"/identitytoolkit.googleapis.com/v2/projects/p", true},
      {"/identitytoolkit.googleapis.com/admin/v2/projects/p", true},
      {"/identitytoolkit.googleapis.com/admin/v2/projects/", false},
      {"/identitytoolkit.googleapis.com/admin/v2/projects", false},
      {"/identitytoolkit.googleapis.com/admin/v1/projects/p/accounts", true},
      {"/identitytoolkit.googleapis.com/v3/projects/p", false},
      {"/identitytoolkit.googleapis.com/v1/accounts:signUp", false},
      {"/identitytoolkit.googleapis.com", false},
      {"/identitytoolkit.googleapis.com/admin", false},
      /* Without the host: `v1/projects/{p}/accounts...`. */
      {"/v1/projects/p/accounts", true},
      {"/v1/projects/p/accounts:batchGet", true},
      {"/v1/projects/p/accounts/x", true},
      {"/v1/projects//accounts", false},
      {"/v1/projects/p", false},
      {"/v1/projects/p/databases", false},
      {"/v1/accounts:signUp", false},
      /* `v1/projects/{p}:queryAccounts` and `:createSessionCookie`. */
      {"/v1/projects/p:queryAccounts", true},
      {"/v1/projects/p:createSessionCookie", true},
      {"/identitytoolkit.googleapis.com/v1/projects/p:createSessionCookie", true},
      {"/v1/projects/p:signUp", false},
  };
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    femu_rest_path_t rp;
    CHECK(femu_rest_split_and_decode_path(femu_slice_from_cstr(kCases[i].path), &arena, &rp) == FEMU_WIRE_OK);
    if (femu_auth_is_admin_route(&rp) != kCases[i].admin) {
      fprintf(stderr, "admin route mismatch: %s\n", kCases[i].path);
      CHECK(false);
    }
  }
  femu_arena_destroy(&arena);

  /* The project configuration answers the administrator only from a loopback page; the `Origin` header is
     matched case-insensitively and only by its exact name. */
  mauth_t *m = mauth_open();
  femu_http_header_t h[3] = {
      {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
      {femu_slice_from_cstr("Origin"), femu_slice_from_cstr("https://evil.example")},
      {femu_slice_from_cstr("Accept"), femu_slice_from_cstr("application/json")},
  };
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", h, 2U, "") == 403U);
  CHECK(mauth_has(m, "FORBIDDEN_ORIGIN"));
  h[1].name = femu_slice_from_cstr("ORIGIN");
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", h, 2U, "") == 403U);
  /* A six-letter header that is not `Origin` is no origin, whatever its value. */
  h[1].name = femu_slice_from_cstr("Accept");
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", h, 2U, "") == 200U);
  h[1].name = femu_slice_from_cstr("Origix");
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", h, 2U, "") == 200U);
  h[1].name = femu_slice_from_cstr("Origins");
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", h, 2U, "") == 200U);
  /* A loopback origin is let through, and the other headers around it do not change that. */
  h[1].name = femu_slice_from_cstr("Origin");
  h[1].value = femu_slice_from_cstr("http://localhost:3000");
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", h, 3U, "") == 200U);
  /* The end user is refused before the origin is looked at. */
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", h + 1, 2U, "") == 403U);
  CHECK(!mauth_has(m, "FORBIDDEN_ORIGIN"));
  mauth_close(m);
}

/* `/emulator/v1/projects/{p}/[tenants/{t}/]...`: the project and the tenant must be non-empty segments. */
static FEMU_TEST_NOINLINE void test_mut_auth_emulator_routes(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode", "{}") != 0U);
  /* Two phone codes, so the listing has a separator to get right. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendVerificationCode", "{\"phoneNumber\":\"+15555550101\"}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendVerificationCode", "{\"phoneNumber\":\"+15555550102\"}") == 200U);
  /* A code record that is not live (state other than 1) is not listed. */
  CHECK(femu_btree_upsert(&m->svc.auth_store, femu_slice_from_cstr("vcode/zzzzzzzz"),
                          femu_slice_from_cstr("{\"state\":2,\"phoneNumber\":\"+15555550199\",\"code\":\"999999\"}"),
                          NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&m->svc.auth_store, femu_slice_from_cstr("oob/zzzzzzzz"),
                          femu_slice_from_cstr("{\"state\":2,\"email\":\"gone@example.com\",\"requestType\":\"VERIFY_EMAIL\"}"),
                          NULL) == FEMU_STORE_OK);

  static const char *const kListed[] = {
      "/emulator/v1/projects/p/verificationCodes",
      "/emulator/v1/projects/p1/verificationCodes",
      "/emulator/v1/projects/p/tenants/t/verificationCodes",
  };
  for (size_t i = 0U; i < sizeof(kListed) / sizeof(kListed[0]); i++) {
    CHECK(mauth_req(m, false, "GET", kListed[i], "") == 200U);
    CHECK(mauth_array_len(m, "verificationCodes") == 2U);
    CHECK(mauth_has(m, "+15555550101") && mauth_has(m, "+15555550102"));
    CHECK(!mauth_has(m, "+15555550199"));
  }
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p/oobCodes", "") == 200U);
  CHECK(mauth_array_len(m, "oobCodes") == 0U);
  CHECK(!mauth_has(m, "gone@example.com"));

  /* An empty project or tenant segment names no emulator route. */
  static const char *const kNotRoutes[] = {
      "/emulator/v1/projects//verificationCodes",
      "/emulator/v1/projects//oobCodes",
      "/emulator/v1/projects//tenants/t/verificationCodes",
      "/emulator/v1/projects/p/tenants//verificationCodes",
      "/emulator/v1/projects/p/tenants//oobCodes",
  };
  for (size_t i = 0U; i < sizeof(kNotRoutes) / sizeof(kNotRoutes[0]); i++) {
    CHECK(mauth_req(m, false, "GET", kNotRoutes[i], "") != 200U);
    CHECK(!mauth_has(m, "+15555550101"));
  }
  /* Nor wipes the accounts. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
  CHECK(mauth_req(m, false, "DELETE", "/emulator/v1/projects//accounts", "") != 200U);
  CHECK(mauth_req(m, false, "DELETE", "/emulator/v1/projects/p/tenants//accounts", "") != 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{}") == 200U);
  CHECK(mauth_has(m, "\"recordsCount\":\"1\""));
  CHECK(mauth_req(m, false, "DELETE", "/emulator/v1/projects/p/tenants/t/accounts", "") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{}") == 200U);
  CHECK(mauth_has(m, "\"recordsCount\":\"0\""));
  mauth_close(m);
}

/* Admin `accounts:batchGet` paging and `accounts:query` limits, order and expression bounds. */
static FEMU_TEST_NOINLINE void test_mut_auth_admin_listing(void) {
  mauth_t *m = mauth_open();
  static const char *const kUids[] = {"u1", "u2", "u3"};
  char req[256];
  for (size_t i = 0U; i < 3U; i++) {
    snprintf(req, sizeof(req), "{\"localId\":\"%s\",\"email\":\"%s@example.com\"}", kUids[i], kUids[i]);
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", req) == 200U);
  }
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};

  /* One page at a time: each account once, in order, the last page without a token. */
  char token[128] = "";
  for (size_t i = 0U; i < 3U; i++) {
    char q[256];
    snprintf(q, sizeof(q), "maxResults=1%s%s", token[0] != '\0' ? "&nextPageToken=" : "", token);
    CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", q, &admin_h, 1U, "") == 200U);
    CHECK(mauth_array_len(m, "users") == 1U);
    char want[64];
    snprintf(want, sizeof(want), "\"localId\":\"%s\"", kUids[i]);
    CHECK(mauth_has(m, want));
    if (i < 2U) {
      CHECK(mauth_field(m, "nextPageToken", token, sizeof(token)));
    } else {
      CHECK(!mauth_has(m, "nextPageToken"));
    }
  }
  /* A page that holds exactly what is left, or more, has no token; a smaller one has. */
  static const struct {
    const char *query;
    size_t users;
    bool more;
  } kPages[] = {
      {"maxResults=3", 3U, false},
      {"maxResults=4", 3U, false},
      {"", 3U, false},
      {"maxResults=2", 2U, true},
      {"maxResults=2&nextPageToken=u1", 2U, false},
      {"maxResults=1&nextPageToken=u2", 1U, false},
      {"maxResults=3&nextPageToken=u3", 0U, false},
  };
  for (size_t i = 0U; i < sizeof(kPages) / sizeof(kPages[0]); i++) {
    CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", kPages[i].query, &admin_h, 1U, "") == 200U);
    CHECK(mauth_array_len(m, "users") == kPages[i].users);
    CHECK(mauth_has(m, "nextPageToken") == kPages[i].more);
  }
  CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", "maxResults=2&nextPageToken=u1", &admin_h, 1U, "") ==
        200U);
  CHECK(mauth_has(m, "\"localId\":\"u2\"") && mauth_has(m, "\"localId\":\"u3\"") && !mauth_has(m, "\"localId\":\"u1\""));

  /* `limit`: zero lists nothing, a negative number is refused. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"limit\":0}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 0U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"limit\":1}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 1U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"limit\":-1}") == 400U);
  CHECK(mauth_has(m, "INVALID_LIMIT"));
  /* `order`: DESC as a string reverses the listing. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"order\":\"DESC\"}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 3U);
  {
    const char *a = strstr(m->body, "\"localId\":\"u3\"");
    const char *c = strstr(m->body, "\"localId\":\"u1\"");
    CHECK(a != NULL && c != NULL && a < c);
  }
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"order\":\"ASC\"}") == 200U);
  {
    const char *a = strstr(m->body, "\"localId\":\"u1\"");
    const char *c = strstr(m->body, "\"localId\":\"u3\"");
    CHECK(a != NULL && c != NULL && a < c);
  }
  /* `expression`: at most 128 clauses; a null value is no filter value; a string value at most 4096 bytes. */
  static char big[16384];
  size_t o = 0U;
  o += (size_t)snprintf(big + o, sizeof(big) - o, "{\"expression\":[");
  for (size_t i = 0U; i < 128U; i++) o += (size_t)snprintf(big + o, sizeof(big) - o, "%s{\"userId\":\"u2\"}", i > 0U ? "," : "");
  snprintf(big + o, sizeof(big) - o, "]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", big) == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 1U);
  snprintf(big + o, sizeof(big) - o, ",{\"userId\":\"u2\"}]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", big) == 400U);
  CHECK(mauth_has(m, "INVALID_EXPRESSION"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query",
                  "{\"expression\":[{\"email\":null,\"userId\":\"u1\"}]}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 1U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"expression\":[{\"userId\":7}]}") == 400U);
  CHECK(mauth_has(m, "INVALID_EXPRESSION"));
  o = (size_t)snprintf(big, sizeof(big), "{\"expression\":[{\"userId\":\"");
  memset(big + o, 'x', 4096U);
  snprintf(big + o + 4096U, sizeof(big) - o - 4096U, "\"}]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", big) == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 0U);
  memset(big + o, 'x', 4097U);
  snprintf(big + o + 4097U, sizeof(big) - o - 4097U, "\"}]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", big) == 400U);
  CHECK(mauth_has(m, "INVALID_EXPRESSION"));
  mauth_close(m);
}

/* `accounts:signUp`: which members count as given. */
static FEMU_TEST_NOINLINE void test_mut_auth_sign_up_fields(void) {
  mauth_t *m = mauth_open();
  /* A one-character token is a token (and not this emulator's). */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp",
                  "{\"idToken\":\"x\",\"email\":\"t1@example.com\",\"password\":\"pw123456\"}") == 400U);
  CHECK(mauth_has(m, "INVALID_ID_TOKEN"));
  /* A one-character address is checked, and refused. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{\"email\":\"a\",\"password\":\"pw123456\"}") == 400U);
  CHECK(mauth_has(m, "INVALID_EMAIL"));
  /* A present `idToken` is a session to upgrade whatever its value (reference `sign_up`: `has_session` is any
     non-null `idToken`): an empty or non-string one is an invalid token, not an absent one. */
  static const char *const kBadSessions[] = {
      "{\"idToken\":\"\",\"email\":\"t2@example.com\",\"password\":\"pw123456\"}",
      "{\"idToken\":7,\"email\":\"t2@example.com\",\"password\":\"pw123456\"}",
      "{\"idToken\":false,\"email\":\"t2@example.com\",\"password\":\"pw123456\"}",
  };
  for (size_t i = 0U; i < sizeof(kBadSessions) / sizeof(kBadSessions[0]); i++) {
    CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", kBadSessions[i]) == 400U);
    CHECK(mauth_has(m, "INVALID_ID_TOKEN"));
  }
  /* Without an address or a password the request is refused for that first (reference order). */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{\"idToken\":\"\"}") == 400U);
  CHECK(mauth_has(m, "MISSING_EMAIL"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{}") == 200U);
  CHECK(mauth_has(m, "\"recordsCount\":\"0\""));
  /* A null `idToken` is no session: the account is created. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp",
                  "{\"idToken\":null,\"email\":\"t3@example.com\",\"password\":\"pw123456\"}") == 200U);
  CHECK(mauth_has(m, "\"email\":\"t3@example.com\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{}") == 200U);
  CHECK(mauth_has(m, "\"recordsCount\":\"1\""));
  mauth_close(m);
}

/* A refresh token's epoch is a decimal number whose digits include 0 (the tenth account's is `10`). */
static FEMU_TEST_NOINLINE void test_mut_auth_refresh_epoch(void) {
  mauth_t *m = mauth_open();
  char rt[512] = "";
  for (size_t i = 0U; i < 10U; i++) {
    CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
    CHECK(mauth_field(m, "refreshToken", rt, sizeof(rt)));
  }
  /* `rt.<uid>.10.<mac>` */
  const char *dot1 = strchr(rt + 3, '.');
  CHECK(dot1 != NULL && strncmp(dot1, ".10.", 4U) == 0);
  char req[640];
  snprintf(req, sizeof(req), "{\"refresh_token\":\"%s\"}", rt);
  CHECK(mauth_req(m, false, "POST", "/v1/token", req) == 200U);
  CHECK(mauth_has(m, "\"id_token\""));
  /* The same token in a form body. */
  snprintf(req, sizeof(req), "grant_type=refresh_token&refresh_token=%s", rt);
  CHECK(mauth_req(m, false, "POST", "/securetoken.googleapis.com/v1/token", req) == 200U);
  /* Another epoch is another token. */
  char bad[512];
  snprintf(bad, sizeof(bad), "%.*s.11.%s", (int)(dot1 - rt), rt, dot1 + 4);
  snprintf(req, sizeof(req), "{\"refresh_token\":\"%s\"}", bad);
  CHECK(mauth_req(m, false, "POST", "/v1/token", req) == 400U);
  CHECK(mauth_has(m, "INVALID_REFRESH_TOKEN"));
  mauth_close(m);
}

/* `accounts:signInWithIdp` with an unsigned assertion `{"alg":"none"}.<payload>.` carrying `payload_json`, the
   provider and the token in `postBody`. */
static uint16_t mauth_idp(mauth_t *m, const char *provider, const char *payload_json, const char *extra_members) {
  femu_slice_t p64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr(payload_json), &m->arena, &p64) == FEMU_CRYPTO_OK);
  static char req[8192];
  int n = snprintf(req, sizeof(req),
                   "{\"requestUri\":\"https://localhost/cb\",\"returnSecureToken\":true%s%s,"
                   "\"postBody\":\"providerId=%s&id_token=eyJhbGciOiJub25lIn0.%.*s.\"}",
                   extra_members[0] != '\0' ? "," : "", extra_members, provider, (int)p64.len, (const char *)p64.ptr);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  return mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp", req);
}

/* The stored account `uid` as the administrator's lookup reports it, into `m->body`. */
static void mauth_lookup(mauth_t *m, const char *uid) {
  char req[256];
  snprintf(req, sizeof(req), "{\"localId\":[\"%s\"]}", uid);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", req) == 200U);
  CHECK(mauth_array_len(m, "users") == 1U);
}

/* Whether signing in with `provider`/`sub` now finds the account `uid` (else it makes a new account). */
static bool mauth_idp_finds(mauth_t *m, const char *provider, const char *sub, const char *uid) {
  char payload[256];
  snprintf(payload, sizeof(payload), "{\"sub\":\"%s\"}", sub);
  CHECK(mauth_idp(m, provider, payload, "") == 200U);
  char want[128];
  snprintf(want, sizeof(want), "\"localId\":\"%s\"", uid);
  return mauth_has(m, want);
}

/* The assertion's members (`parse_idp_assertion`) and where the request carries them (`requestUri` query, then
   `postBody`, then the fragment; an empty value does not override, a one-character one does). */
static FEMU_TEST_NOINLINE void test_mut_auth_idp_assertion(void) {
  mauth_t *m = mauth_open();
  /* `email_verified`, `displayName` and `photoUrl` by those names, for a provider whose addresses are not
     verified by default. */
  CHECK(mauth_idp(m, "facebook.com",
                  "{\"sub\":\"fb-1\",\"email\":\"fb1@example.com\",\"email_verified\":true,\"displayName\":\"Fay\","
                  "\"photoUrl\":\"https://p.example/f.png\"}",
                  "") == 200U);
  CHECK(mauth_has(m, "\"isNewUser\":true"));
  char uid[128];
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  mauth_lookup(m, uid);
  CHECK(mauth_has(m, "\"emailVerified\":true") && mauth_has(m, "\"displayName\":\"Fay\"") &&
        mauth_has(m, "\"photoUrl\":\"https://p.example/f.png\""));
  /* Their other spellings: `emailVerified`, `name`, `picture`. */
  CHECK(mauth_idp(m, "facebook.com",
                  "{\"sub\":\"fb-2\",\"email\":\"fb2@example.com\",\"emailVerified\":true,\"name\":\"Gus\","
                  "\"picture\":\"https://p.example/g.png\"}",
                  "") == 200U);
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  mauth_lookup(m, uid);
  CHECK(mauth_has(m, "\"emailVerified\":true") && mauth_has(m, "\"displayName\":\"Gus\"") &&
        mauth_has(m, "\"photoUrl\":\"https://p.example/g.png\""));
  /* A non-boolean `email_verified` leaves the provider's default. */
  CHECK(mauth_idp(m, "facebook.com", "{\"sub\":\"fb-3\",\"email\":\"fb3@example.com\",\"email_verified\":\"yes\"}", "") ==
        200U);
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  mauth_lookup(m, uid);
  CHECK(mauth_has(m, "\"emailVerified\":false"));

  /* An unsigned JWT needs both dots: `header.payload` without the second is no assertion. */
  femu_slice_t p64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"sub\":\"two-part\"}"), &m->arena, &p64) == FEMU_CRYPTO_OK);
  static char req[4096];
  snprintf(req, sizeof(req),
           "{\"requestUri\":\"https://localhost/cb\",\"postBody\":\"providerId=google.com&id_token=eyJhbGciOiJub25lIn0.%.*sA\"}",
           (int)p64.len, (const char *)p64.ptr);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp", req) == 400U);
  CHECK(mauth_has(m, "INVALID_IDP_RESPONSE"));

  /* The members in the `requestUri` query alone. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb?providerId=google.com&id_token=%7B%22sub%22%3A%22q-1%22%7D\"}") ==
        200U);
  CHECK(mauth_has(m, "\"federatedId\":\"q-1\""));
  /* An empty `postBody` value does not override the query's. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb?providerId=google.com&id_token=%7B%22sub%22%3A%22q-2%22%7D\","
                  "\"postBody\":\"providerId=&id_token=&oauthIdToken=\"}") == 200U);
  CHECK(mauth_has(m, "\"federatedId\":\"q-2\""));
  /* A one-character value does: the token `x` is read, and is no assertion. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb\",\"postBody\":\"providerId=google.com&id_token=x\"}") == 400U);
  CHECK(mauth_has(m, "INVALID_IDP_RESPONSE"));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb\",\"postBody\":\"providerId=google.com&oauthIdToken=x\"}") == 400U);
  CHECK(mauth_has(m, "INVALID_IDP_RESPONSE"));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb\",\"postBody\":\"providerId=x&id_token=%7B%22sub%22%3A%22one%22%7D\"}") ==
        200U);
  CHECK(mauth_has(m, "\"providerId\":\"x\""));
  /* The fragment comes last and wins. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb?providerId=google.com&id_token=%7B%22sub%22%3A%22q-3%22%7D"
                  "#id_token=%7B%22sub%22%3A%22f-3%22%7D\"}") == 200U);
  CHECK(mauth_has(m, "\"federatedId\":\"f-3\""));
  mauth_close(m);
}

/* Linking an identity to an account that exists (found by its verified address or by the identity): the profile
   fills only what the account lacks, the provider entry takes the assertion's non-empty members, a replaced or
   recycled identity's index entries go. Once without and once with a second factor, whose gate writes the link
   before the second step. */
static FEMU_TEST_NOINLINE void test_mut_auth_idp_link_profile(void) {
  for (int with_mfa = 0; with_mfa < 2; with_mfa++) {
    mauth_t *m = mauth_open();
    const char *mfa = with_mfa ? ",\"mfaInfo\":[{\"phoneInfo\":\"+15555550190\"}]" : "";
    static char users[16384];
    int n = snprintf(users, sizeof(users),
                     "{\"users\":["
                     /* ivy: verified address, nothing else; an old facebook identity. */
                     "{\"localId\":\"ivy\",\"email\":\"ivy@example.com\",\"emailVerified\":true,"
                     "\"providerUserInfo\":[{\"providerId\":\"facebook.com\",\"rawId\":\"fb-ivy-old\"}]%s},"
                     /* jan: a name, a photo and a facebook entry with its own name. */
                     "{\"localId\":\"jan\",\"email\":\"jan@example.com\",\"emailVerified\":true,\"displayName\":\"Old\","
                     "\"photoUrl\":\"https://p.example/old.png\",\"providerUserInfo\":[{\"providerId\":\"facebook.com\","
                     "\"rawId\":\"fb-jan\",\"displayName\":\"PN\",\"photoUrl\":\"https://p.example/pn.png\","
                     "\"email\":\"pe@example.com\"}]%s},"
                     /* kim: no address; found by its github identity. */
                     "{\"localId\":\"kim\",\"providerUserInfo\":[{\"providerId\":\"github.com\",\"rawId\":\"gh-kim\"}]},"
                     /* lea: an unverified address with a password, a phone and a github identity. */
                     "{\"localId\":\"lea\",\"email\":\"lea@example.com\",\"emailVerified\":false,"
                     "\"passwordHash\":\"aGFzaA\",\"phoneNumber\":\"+15555550180\","
                     "\"providerUserInfo\":[{\"providerId\":\"github.com\",\"rawId\":\"gh-lea\"}]}"
                     "]}",
                     mfa, mfa);
    CHECK(n > 0 && (size_t)n < sizeof(users));
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate", users) == 200U);
    CHECK(!mauth_has(m, "\"error\""));
    if (with_mfa) {
      CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                      "{\"localId\":\"kim\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550193\"}]}}") == 200U);
      CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                      "{\"localId\":\"lea\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550194\"}]}}") == 200U);
    }

    /* ivy: one-character name and photo fill the empty ones; the facebook entry takes the new identity. */
    CHECK(mauth_idp(m, "facebook.com",
                    "{\"sub\":\"fb-ivy-new\",\"email\":\"ivy@example.com\",\"email_verified\":true,\"displayName\":\"I\","
                    "\"photoUrl\":\"p\"}",
                    "") == 200U);
    CHECK(mauth_has(m, "\"localId\":\"ivy\""));
    CHECK(mauth_has(m, "mfaPendingCredential") == (with_mfa != 0));
    if (with_mfa) CHECK(mauth_has(m, "\"emailVerified\":true"));
    mauth_lookup(m, "ivy");
    CHECK(mauth_has(m, "\"displayName\":\"I\"") && mauth_has(m, "\"photoUrl\":\"p\""));
    CHECK(mauth_has(m, "\"rawId\":\"fb-ivy-new\"") && !mauth_has(m, "fb-ivy-old"));
    /* The old identity no longer finds ivy. */
    CHECK(!mauth_idp_finds(m, "facebook.com", "fb-ivy-old", "ivy"));

    /* jan: what it has stays; an assertion without a name or photo leaves the provider entry's. */
    CHECK(mauth_idp(m, "facebook.com",
                    "{\"sub\":\"fb-jan\",\"email\":\"jan@example.com\",\"email_verified\":true,\"displayName\":\"New\","
                    "\"photoUrl\":\"https://p.example/new.png\"}",
                    "") == 200U);
    CHECK(mauth_has(m, "\"localId\":\"jan\""));
    mauth_lookup(m, "jan");
    CHECK(mauth_has(m, "\"displayName\":\"Old\"") && mauth_has(m, "\"photoUrl\":\"https://p.example/old.png\""));
    CHECK(mauth_idp(m, "facebook.com", "{\"sub\":\"fb-jan\"}", "") == 200U);
    mauth_lookup(m, "jan");
    {
      const char *pui = strstr(m->body, "\"providerUserInfo\"");
      CHECK(pui != NULL);
      CHECK(strstr(pui, "\"displayName\":\"New\"") != NULL && strstr(pui, "https://p.example/new.png") != NULL &&
            strstr(pui, "\"email\":\"jan@example.com\"") != NULL);
    }

    /* kim: the identity's address is claimed, and finds kim afterwards. */
    CHECK(mauth_idp(m, "github.com", "{\"sub\":\"gh-kim\",\"email\":\"kim@example.com\"}", "") == 200U);
    CHECK(mauth_has(m, "\"localId\":\"kim\""));
    CHECK(mauth_has(m, "mfaPendingCredential") == (with_mfa != 0));
    if (with_mfa) CHECK(mauth_has(m, "\"emailVerified\":false"));
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"email\":[\"kim@example.com\"]}") == 200U);
    CHECK(mauth_has(m, "\"localId\":\"kim\""));
    /* An assertion without an address claims none. */
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                    "{\"users\":[{\"localId\":\"kip\",\"providerUserInfo\":[{\"providerId\":\"github.com\","
                    "\"rawId\":\"gh-kip\"}]}]}") == 200U);
    if (with_mfa) {
      CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                      "{\"localId\":\"kip\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550191\"}]}}") == 200U);
    }
    CHECK(mauth_idp(m, "github.com", "{\"sub\":\"gh-kip\"}", "") == 200U);
    CHECK(mauth_has(m, "\"localId\":\"kip\""));
    CHECK(mauth_has(m, "mfaPendingCredential") == (with_mfa != 0));
    if (with_mfa) CHECK(!mauth_has(m, "emailVerified"));
    mauth_lookup(m, "kip");
    CHECK(!mauth_has(m, "\"email\":"));

    /* lea: a verified assertion of the unverified address recycles the account: no password, no phone, none of
       the old identities. */
    CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-lea\",\"email\":\"lea@example.com\",\"email_verified\":true}", "") ==
          200U);
    CHECK(mauth_has(m, "\"localId\":\"lea\""));
    CHECK(mauth_has(m, "mfaPendingCredential") == (with_mfa != 0));
    if (with_mfa) CHECK(mauth_has(m, "\"emailRecycled\":true"));
    mauth_lookup(m, "lea");
    CHECK(!mauth_has(m, "passwordHash") && !mauth_has(m, "+15555550180") && !mauth_has(m, "gh-lea"));
    CHECK(mauth_has(m, "\"rawId\":\"g-lea\""));
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+15555550180\"]}") == 200U);
    CHECK(mauth_array_len(m, "users") == 0U);
    CHECK(!mauth_idp_finds(m, "github.com", "gh-lea", "lea"));
    mauth_close(m);
  }
}

/* An account holds at most 16 identities: linking a 17th is refused, replacing one of the 16 is not. */
static FEMU_TEST_NOINLINE void test_mut_auth_idp_provider_limit(void) {
  for (int with_mfa = 0; with_mfa < 2; with_mfa++) {
    mauth_t *m = mauth_open();
    static char users[8192];
    size_t o = (size_t)snprintf(users, sizeof(users),
                                "{\"users\":[{\"localId\":\"max\",\"email\":\"max@example.com\",\"emailVerified\":true,"
                                "\"providerUserInfo\":[");
    for (int i = 0; i < 16; i++) {
      o += (size_t)snprintf(users + o, sizeof(users) - o, "%s{\"providerId\":\"p%d.example\",\"rawId\":\"r%d\"}",
                            i > 0 ? "," : "", i, i);
    }
    snprintf(users + o, sizeof(users) - o, "]%s}]}", with_mfa ? ",\"mfaInfo\":[{\"phoneInfo\":\"+15555550192\"}]" : "");
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate", users) == 200U);
    CHECK(!mauth_has(m, "\"error\""));
    mauth_lookup(m, "max");
    CHECK(mauth_has(m, "\"rawId\":\"r15\""));
    CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-max\",\"email\":\"max@example.com\",\"email_verified\":true}", "") ==
          400U);
    CHECK(mauth_has(m, "PROVIDER_LIMIT_EXCEEDED"));
    CHECK(mauth_idp(m, "p3.example", "{\"sub\":\"r3-new\",\"email\":\"max@example.com\",\"email_verified\":true}", "") ==
          200U);
    CHECK(mauth_has(m, "\"localId\":\"max\""));
    mauth_close(m);
  }
}
