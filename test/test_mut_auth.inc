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
  X(test_mut_auth_idp_provider_limit) \
  X(test_mut_auth_admin_lookup_lists) \
  X(test_mut_auth_query_paging)       \
  X(test_mut_auth_idp_access_token_origin) \
  X(test_mut_auth_oob_requests)       \
  X(test_mut_auth_update_fields)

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

/* The string member `name` of the first listed account (`prov < 0`) or of its `prov`-th provider entry, or NULL
   when it is absent or not a string. */
static const char *mauth_user_str(mauth_t *m, int prov, const char *name) {
  static char out[1024];
  femu_json_val_t v;
  if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)m->body, m->len), &m->arena, &v) != FEMU_JSON_OK) return NULL;
  const femu_json_val_t *users = femu_json_object_get(&v, femu_slice_from_cstr("users"));
  if (users == NULL || users->kind != FEMU_JSON_ARRAY || users->u.array_val.count == 0U) return NULL;
  const femu_json_val_t *o = &users->u.array_val.items[0];
  if (prov >= 0) {
    const femu_json_val_t *pui = femu_json_object_get(o, femu_slice_from_cstr("providerUserInfo"));
    if (pui == NULL || pui->kind != FEMU_JSON_ARRAY || (size_t)prov >= pui->u.array_val.count) return NULL;
    o = &pui->u.array_val.items[prov];
  }
  const femu_json_val_t *f = femu_json_object_get(o, femu_slice_from_cstr(name));
  if (f == NULL || f->kind != FEMU_JSON_STRING || f->u.str_val.len >= sizeof(out)) return NULL;
  memcpy(out, f->u.str_val.ptr, f->u.str_val.len);
  out[f->u.str_val.len] = '\0';
  return out;
}

static bool mauth_user_str_is(mauth_t *m, int prov, const char *name, const char *want) {
  const char *got = mauth_user_str(m, prov, name);
  return got != NULL && strcmp(got, want) == 0;
}

/* Whether the first listed account's `emailVerified` is true. */
static bool mauth_user_verified(mauth_t *m) {
  femu_json_val_t v;
  CHECK(femu_json_parse(femu_slice_from_bytes((const uint8_t *)m->body, m->len), &m->arena, &v) == FEMU_JSON_OK);
  const femu_json_val_t *users = femu_json_object_get(&v, femu_slice_from_cstr("users"));
  CHECK(users != NULL && users->kind == FEMU_JSON_ARRAY && users->u.array_val.count > 0U);
  const femu_json_val_t *ev = femu_json_object_get(&users->u.array_val.items[0], femu_slice_from_cstr("emailVerified"));
  return ev != NULL && ev->kind == FEMU_JSON_BOOL && ev->u.bool_val;
}

/* Completes the pending second-factor sign-in of the last answer with its phone factor; the tokens are in
   `m->body`. */
static void mauth_finish_phone_mfa(mauth_t *m) {
  static char pending[512], enrollment[128], session[128], code[32];
  static char req[2048];
  CHECK(mauth_field(m, "mfaPendingCredential", pending, sizeof(pending)));
  CHECK(mauth_field(m, "mfaEnrollmentId", enrollment, sizeof(enrollment)));
  snprintf(req, sizeof(req), "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneSignInInfo\":{}}",
           pending, enrollment);
  CHECK(mauth_req(m, false, "POST", "/v2/accounts/mfaSignIn:start", req) == 200U);
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/verificationCodes", "") == 200U);
  const char *last = NULL;
  for (const char *p = m->body; (p = strstr(p, "{\"phoneNumber\":")) != NULL; p++) last = p;
  CHECK(last != NULL);
  CHECK(m6_json_extract_string_field(last, "code", code, sizeof(code)));
  CHECK(m6_json_extract_string_field(last, "sessionInfo", session, sizeof(session)));
  snprintf(req, sizeof(req),
           "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"%s\"}}",
           pending, session, code);
  CHECK(mauth_req(m, false, "POST", "/v2/accounts/mfaSignIn:finalize", req) == 200U);
}

/* The epoch of a refresh token `rt.<uid>.<epoch>.<mac>`. */
static uint64_t mauth_rt_epoch(const char *rt) {
  const char *d1 = strchr(rt + 3, '.');
  CHECK(d1 != NULL);
  return strtoull(d1 + 1, NULL, 10);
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
    CHECK(mauth_user_str_is(m, -1, "displayName", "I") && mauth_user_str_is(m, -1, "photoUrl", "p"));
    CHECK(mauth_user_str_is(m, 0, "displayName", "I") && mauth_user_str_is(m, 0, "photoUrl", "p") &&
          mauth_user_str_is(m, 0, "email", "ivy@example.com"));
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
    CHECK(mauth_user_str_is(m, -1, "displayName", "Old") && mauth_user_str_is(m, -1, "photoUrl", "https://p.example/old.png"));
    CHECK(mauth_user_str_is(m, 0, "displayName", "New"));
    CHECK(mauth_idp(m, "facebook.com", "{\"sub\":\"fb-jan\"}", "") == 200U);
    mauth_lookup(m, "jan");
    {
      const char *pui = strstr(m->body, "\"providerUserInfo\"");
      CHECK(pui != NULL);
      CHECK(strstr(pui, "\"displayName\":\"New\"") != NULL && strstr(pui, "https://p.example/new.png") != NULL &&
            strstr(pui, "\"email\":\"jan@example.com\"") != NULL);
    }
    CHECK(mauth_user_str_is(m, 0, "displayName", "New") && mauth_user_str_is(m, 0, "photoUrl", "https://p.example/new.png") &&
          mauth_user_str_is(m, 0, "email", "jan@example.com"));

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
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"email\":[\"\"]}") == 200U);
    CHECK(mauth_array_len(m, "users") == 0U);

    /* ned: found by its identity, the assertion's verified address verifies the same unverified one; olga: an
       address-less account stays unverified by an address-less assertion (google's are verified by default). */
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                    "{\"users\":[{\"localId\":\"ned\",\"email\":\"ned@example.com\",\"emailVerified\":false,"
                    "\"providerUserInfo\":[{\"providerId\":\"facebook.com\",\"rawId\":\"fb-ned\"}]},"
                    "{\"localId\":\"olga\",\"providerUserInfo\":[{\"providerId\":\"google.com\",\"rawId\":\"g-olga\"}]}]}") ==
          200U);
    CHECK(!mauth_has(m, "\"error\""));
    if (with_mfa) {
      CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                      "{\"localId\":\"ned\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550195\"}]}}") == 200U);
      CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                      "{\"localId\":\"olga\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550196\"}]}}") == 200U);
    }
    CHECK(mauth_idp(m, "facebook.com", "{\"sub\":\"fb-ned\",\"email\":\"NED@example.com\",\"email_verified\":true}", "") ==
          200U);
    CHECK(mauth_has(m, "\"localId\":\"ned\""));
    CHECK(mauth_has(m, "mfaPendingCredential") == (with_mfa != 0));
    mauth_lookup(m, "ned");
    CHECK(mauth_user_verified(m));
    CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-olga\"}", "") == 200U);
    CHECK(mauth_has(m, "\"localId\":\"olga\""));
    CHECK(mauth_has(m, "mfaPendingCredential") == (with_mfa != 0));
    mauth_lookup(m, "olga");
    CHECK(!mauth_user_verified(m));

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
    if (with_mfa) {
      /* The recycled account took a new token version at its gate: the next account's is another. */
      CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-lea\",\"email\":\"lea@example.com\",\"email_verified\":true}", "") ==
            200U);
      mauth_finish_phone_mfa(m);
      char rt_lea[512], rt_new[512];
      CHECK(mauth_field(m, "refreshToken", rt_lea, sizeof(rt_lea)));
      CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
      CHECK(mauth_field(m, "refreshToken", rt_new, sizeof(rt_new)));
      CHECK(mauth_rt_epoch(rt_lea) != mauth_rt_epoch(rt_new));
    }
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

/* Admin `accounts:lookup` by identifiers, `createAuthUri`'s provider, the scan past its first growth, records
   that are not live, and the listing of out-of-band codes. */
static FEMU_TEST_NOINLINE void test_mut_auth_admin_lookup_lists(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"a1\",\"email\":\"a1@example.com\"},"
                  "{\"localId\":\"a2\",\"email\":\"a2@example.com\",\"phoneNumber\":\"+15555550120\"},"
                  "{\"localId\":\"a3\",\"phoneNumber\":\"+15555550121\"}]}") == 200U);
  CHECK(!mauth_has(m, "\"error\""));
  static const struct {
    const char *body;
    size_t users;
  } kLookups[] = {
      {"{\"localId\":[\"a1\",\"a2\",\"a3\"]}", 3U},
      {"{\"email\":[\"a1@example.com\",\"a2@example.com\"]}", 2U},
      {"{\"phoneNumber\":[\"+15555550120\",\"+15555550121\"]}", 2U},
      {"{\"localId\":[\"a1\"],\"email\":[\"a2@example.com\"],\"phoneNumber\":[\"+15555550121\"]}", 3U},
      {"{\"email\":[\"a1@example.com\"],\"phoneNumber\":[\"+15555550120\"]}", 2U},
      {"{\"localId\":[\"a1\"],\"email\":[\"a1@example.com\"]}", 1U},
      {"{\"localId\":[7,\"a1\",\"nobody\"]}", 1U},
  };
  for (size_t i = 0U; i < sizeof(kLookups) / sizeof(kLookups[0]); i++) {
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", kLookups[i].body) == 200U);
    CHECK(mauth_array_len(m, "users") == kLookups[i].users);
  }

  /* `createAuthUri`: an empty `providerId` is none; a one-character one is a provider (not supported here). */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:createAuthUri",
                  "{\"continueUri\":\"http://localhost/x\",\"identifier\":\"a1@example.com\",\"providerId\":\"\"}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:createAuthUri",
                  "{\"continueUri\":\"http://localhost/x\",\"identifier\":\"a1@example.com\",\"providerId\":\"x\"}") == 501U);

  /* More accounts than the scan's first allocation holds: every one is listed once. */
  static char users[8192];
  size_t o = (size_t)snprintf(users, sizeof(users), "{\"users\":[");
  for (int i = 0; i < 40; i++) o += (size_t)snprintf(users + o, sizeof(users) - o, "%s{\"localId\":\"g%02d\"}", i > 0 ? "," : "", i);
  snprintf(users + o, sizeof(users) - o, "]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate", users) == 200U);
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", "maxResults=100", &admin_h, 1U, "") == 200U);
  CHECK(mauth_array_len(m, "users") == 43U);
  for (int i = 0; i < 40; i++) {
    char want[32];
    snprintf(want, sizeof(want), "\"localId\":\"g%02d\"", i);
    CHECK(mauth_has(m, want));
  }
  /* A stored record with no text is skipped, not an allocation failure. */
  CHECK(femu_btree_upsert(&m->svc.auth_store, femu_slice_from_cstr("uid/zz-empty"), femu_slice_from_bytes(NULL, 0U), NULL) ==
        FEMU_STORE_OK);
  CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", "maxResults=100", &admin_h, 1U, "") == 200U);
  CHECK(mauth_array_len(m, "users") == 43U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{}") == 200U);

  /* A phone code that is no longer live signs nobody in. */
  CHECK(femu_btree_upsert(&m->svc.auth_store, femu_slice_from_cstr("vcode/zz-spent"),
                          femu_slice_from_cstr("{\"state\":2,\"phoneNumber\":\"+15555550130\",\"code\":\"123456\","
                                               "\"createdAt\":1700003000000}"),
                          NULL) == FEMU_STORE_OK);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPhoneNumber",
                  "{\"sessionInfo\":\"zz-spent\",\"code\":\"123456\"}") == 400U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+15555550130\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);

  /* Two out-of-band codes are listed with their links and types. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a1@example.com\"}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a2@example.com\"}") == 200U);
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/oobCodes", "") == 200U);
  CHECK(mauth_array_len(m, "oobCodes") == 2U);
  CHECK(mauth_has(m, "\"requestType\":\"PASSWORD_RESET\"") && mauth_has(m, "\"oobLink\":\"http://localhost/emulator/action?mode=resetPassword"));
  CHECK(!mauth_has(m, "\"requestType\":\"\"") && !mauth_has(m, "\"oobLink\":\"\""));
  mauth_close(m);
}

/* `accounts:query` reads `limit` and `offset` as non-negative numbers or decimal strings. */
static FEMU_TEST_NOINLINE void test_mut_auth_query_paging(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"q1\"},{\"localId\":\"q2\"},{\"localId\":\"q3\"}]}") == 200U);
  static const struct {
    const char *body;
    uint16_t status;
    size_t users;
    const char *first;
  } kQueries[] = {
      {"{\"limit\":\"1\"}", 200U, 1U, "q1"},
      {"{\"limit\":\"x\"}", 400U, 0U, "INVALID_LIMIT"},
      {"{\"limit\":true}", 400U, 0U, "INVALID_LIMIT"},
      {"{\"offset\":1}", 200U, 2U, "q2"},
      {"{\"offset\":\"2\"}", 200U, 1U, "q3"},
      {"{\"offset\":0}", 200U, 3U, "q1"},
      {"{\"offset\":-1}", 400U, 0U, "INVALID_OFFSET"},
      {"{\"offset\":\"-1\"}", 400U, 0U, "INVALID_OFFSET"},
      {"{\"offset\":1.5}", 400U, 0U, "INVALID_OFFSET"},
      {"{\"returnUserInfo\":false,\"offset\":1}", 400U, 0U, "INVALID_PAGE_SELECTION"},
  };
  for (size_t i = 0U; i < sizeof(kQueries) / sizeof(kQueries[0]); i++) {
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", kQueries[i].body) == kQueries[i].status);
    if (kQueries[i].status == 200U) {
      CHECK(mauth_array_len(m, "userInfo") == kQueries[i].users);
      CHECK(mauth_user_str(m, -1, "localId") == NULL);
      const char *p = strstr(m->body, "\"localId\":\"");
      CHECK(p != NULL && strncmp(p + 11, kQueries[i].first, 2U) == 0);
    } else {
      CHECK(mauth_has(m, kQueries[i].first));
    }
  }
  mauth_close(m);
}

/* An `access_token` is the credential when no ID token is given; the `Origin` header name is matched by its six
   bytes only (a header name taken from a request line is followed by `:`). */
static FEMU_TEST_NOINLINE void test_mut_auth_idp_access_token_origin(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb\",\"postBody\":\"providerId=github.com&access_token="
                  "%7B%22sub%22%3A%22at-1%22%7D\"}") == 200U);
  CHECK(mauth_has(m, "\"federatedId\":\"at-1\""));
  /* An empty later value does not override it. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb?access_token=%7B%22sub%22%3A%22at-2%22%7D\","
                  "\"postBody\":\"providerId=github.com&access_token=\"}") == 200U);
  CHECK(mauth_has(m, "\"federatedId\":\"at-2\""));
  /* A one-character one is read, and is no assertion. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb\",\"postBody\":\"providerId=github.com&access_token=x\"}") == 400U);
  CHECK(mauth_has(m, "INVALID_IDP_RESPONSE"));
  /* The ID token wins over the access token. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithIdp",
                  "{\"requestUri\":\"https://localhost/cb\",\"postBody\":\"providerId=github.com&access_token="
                  "%7B%22sub%22%3A%22at-3%22%7D&id_token=%7B%22sub%22%3A%22it-3%22%7D\"}") == 200U);
  CHECK(mauth_has(m, "\"federatedId\":\"it-3\""));

  static const char kRaw[] = "Origin: https://evil.example";
  femu_http_header_t h[2] = {
      {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
      {femu_slice_from_bytes((const uint8_t *)kRaw, 6U), femu_slice_from_cstr("https://evil.example")},
  };
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", h, 2U, "") == 403U);
  CHECK(mauth_has(m, "FORBIDDEN_ORIGIN"));
  mauth_close(m);
}

/* `sendOobCode` for a verification and an address change, and `resetPassword`'s inspection of a code whose
   account changed its address since. */
static FEMU_TEST_NOINLINE void test_mut_auth_oob_requests(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"o1\",\"email\":\"o1@example.com\"},{\"localId\":\"o2\"}]}") == 200U);
  /* VERIFY_EMAIL: an empty ID token is an invalid one, not a missing one (reference `send_oob_code`). */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode", "{\"requestType\":\"VERIFY_EMAIL\",\"idToken\":\"\"}") == 400U);
  CHECK(mauth_has(m, "INVALID_ID_TOKEN"));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode", "{\"requestType\":\"VERIFY_EMAIL\"}") == 400U);
  CHECK(mauth_has(m, "MISSING_ID_TOKEN"));
  /* The administrator's request by a one-character address looks the address up. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode", "{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"a\"}") == 400U);
  CHECK(!mauth_has(m, "MISSING_ID_TOKEN"));
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"o1@example.com\"}") == 200U);

  /* VERIFY_AND_CHANGE_EMAIL by the administrator: by address when no account is named, never when a token is
     given and invalid; for an account without an address the answer names the new one. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"email\":\"o1@example.com\",\"newEmail\":\"o1b@example.com\"}") ==
        200U);
  CHECK(mauth_has(m, "\"email\":\"o1@example.com\""));
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"email\":\"o1@example.com\",\"idToken\":\"bogus\","
                  "\"newEmail\":\"o1b@example.com\"}") == 400U);
  CHECK(mauth_has(m, "INVALID_ID_TOKEN"));
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"localId\":\"o2\",\"newEmail\":\"o2@example.com\"}") == 200U);
  CHECK(mauth_has(m, "\"email\":\"o2@example.com\""));

  /* A password-reset code is bound to the address it was sent to: once the account moved, it is invalid. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"o1@example.com\"}") == 200U);
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/oobCodes", "") == 200U);
  char code[128];
  {
    const char *last = NULL;
    for (const char *p = m->body; (p = strstr(p, "\"requestType\":\"PASSWORD_RESET\"")) != NULL; p++) last = p;
    CHECK(last != NULL);
    const char *start = last;
    while (start > m->body && strncmp(start, "{\"email\"", 8U) != 0) start--;
    CHECK(m6_json_extract_string_field(start, "oobCode", code, sizeof(code)));
  }
  char req[256];
  snprintf(req, sizeof(req), "{\"oobCode\":\"%s\"}", code);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:resetPassword", req) == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"o1\",\"email\":\"o1c@example.com\"}") ==
        200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:resetPassword", req) == 400U);
  CHECK(mauth_has(m, "INVALID_OOB_CODE"));
  mauth_close(m);
}

/* `accounts:update`: the photo, `validSince`, an administrator's short password, provider deletion and the
   provider a session keeps. */
static FEMU_TEST_NOINLINE void test_mut_auth_update_fields(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"w1\",\"email\":\"w1@example.com\",\"providerUserInfo\":["
                  "{\"providerId\":\"github.com\",\"rawId\":\"gh-w1\"},{\"providerId\":\"facebook.com\",\"rawId\":\"fb-w1\"}]},"
                  "{\"localId\":\"w2\",\"providerUserInfo\":[{\"providerId\":\"github.com\",\"rawId\":\"gh-w2\"}]}]}") == 200U);
  CHECK(!mauth_has(m, "\"error\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"w1\",\"photoUrl\":\"https://p.example/w.png\"}") ==
        200U);
  mauth_lookup(m, "w1");
  CHECK(mauth_user_str_is(m, -1, "photoUrl", "https://p.example/w.png"));

  /* `validSince`: a non-empty string of digits, at most INT64_MAX; or a non-negative number. */
  static const struct {
    const char *value;
    bool ok;
  } kValidSince[] = {
      {"\"\"", false},        {"\"5\"", true},  {"\"9\"", true},     {"\"0\"", true},
      {"\"12a\"", false},     {"\"1/\"", false}, {"\"1:\"", false},   {"\"a1\"", false},
      {"\"9223372036854775807\"", true},          {"\"9223372036854775808\"", false},
      {"\"9223372036854775810\"", false},         {"5", true},          {"-1", false},
  };
  for (size_t i = 0U; i < sizeof(kValidSince) / sizeof(kValidSince[0]); i++) {
    char req[256];
    snprintf(req, sizeof(req), "{\"localId\":\"w1\",\"validSince\":%s}", kValidSince[i].value);
    uint16_t st = mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", req);
    if ((st == 200U) != kValidSince[i].ok) {
      fprintf(stderr, "validSince %s: %u\n", kValidSince[i].value, (unsigned)st);
      CHECK(false);
    }
  }

  /* An administrator may set a short password, counted in UTF-16 units, but not one with a control character. */
  static const struct {
    const char *pw;
    bool ok;
  } kPasswords[] = {
      {"a", true},
      {"a b", true},
      {"ab!", true},
      {"\\u20ac\\u20ac\\u20ac", true},        /* 3 units in 9 bytes */
      {"abcd\\ufffd", true},                  /* 5 units */
      {"ab\\u0001", false},
      {"abc\\u001f", false},
      {"\\u0001ab", false},
      {"", false},
  };
  for (size_t i = 0U; i < sizeof(kPasswords) / sizeof(kPasswords[0]); i++) {
    char req[256];
    snprintf(req, sizeof(req), "{\"localId\":\"w2\",\"password\":\"%s\"}", kPasswords[i].pw);
    uint16_t st = mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", req);
    if ((st == 200U) != kPasswords[i].ok) {
      fprintf(stderr, "password #%zu: %u %s\n", i, (unsigned)st, m->body);
      CHECK(false);
    }
  }

  /* Deleting one provider keeps the other and frees the deleted identity; an unknown one changes nothing. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"w1\",\"deleteProvider\":[\"twitter.com\"]}") ==
        200U);
  mauth_lookup(m, "w1");
  CHECK(mauth_user_str_is(m, 0, "providerId", "github.com") && mauth_user_str_is(m, 1, "providerId", "facebook.com") &&
        mauth_user_str(m, 2, "providerId") == NULL);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"w1\",\"deleteProvider\":[\"github.com\"]}") ==
        200U);
  mauth_lookup(m, "w1");
  CHECK(mauth_user_str_is(m, 0, "providerId", "facebook.com") && mauth_user_str(m, 1, "providerId") == NULL);
  CHECK(!mauth_idp_finds(m, "github.com", "gh-w1", "w1"));
  CHECK(mauth_idp_finds(m, "facebook.com", "fb-w1", "w1"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"w2\",\"deleteProvider\":[\"github.com\"]}") ==
        200U);
  CHECK(!mauth_idp_finds(m, "github.com", "gh-w2", "w2"));

  /* An administrator's `validSince` as a number past a session's issue revokes it. */
  CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-w3\",\"email\":\"w3@example.com\"}", "") == 200U);
  char uid[128], tok[4096];
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  /* The session's own address change keeps its provider in the new token. */
  static char req[8192];
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\",\"email\":\"w3b@example.com\"}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", req) == 200U);
  char tok2[4096];
  CHECK(mauth_field(m, "idToken", tok2, sizeof(tok2)));
  CHECK(strstr(al_token_claims(&m->arena, tok2), "\"sign_in_provider\":\"google.com\"") != NULL);
  snprintf(req, sizeof(req), "{\"localId\":\"%s\",\"validSince\":1800000000}", uid);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", req) == 200U);
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\"}", tok2);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:lookup", req) == 400U);
  CHECK(mauth_has(m, "TOKEN_EXPIRED"));
  mauth_close(m);
}
