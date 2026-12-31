/* Mutation-testing regressions for femu_auth.c (Identity Toolkit routes, accounts, MFA, and tokens).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_AUTH and in
   test/suites/63-mut-auth.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_AUTH(X)  \
  X(test_mut_auth_boundaries)         \
  X(test_mut_auth_admin_routes)       \
  X(test_mut_auth_emulator_routes)    \
  X(test_mut_auth_code_order)         \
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
  X(test_mut_auth_update_fields)      \
  X(test_mut_auth_import_rows)        \
  X(test_mut_auth_admin_create_fields) \
  X(test_mut_auth_admin_phone_factors) \
  X(test_mut_auth_custom_token_uid) \
  X(test_mut_auth_update_indexes) \
  X(test_mut_auth_idp_short_email) \
  X(test_mut_auth_callable_token) \
  X(test_mut_auth_totp_sessions) \
  X(test_mut_auth_project_config) \
  X(test_mut_auth_project_account_routes) \
  X(test_mut_auth_sign_up_local_id) \
  X(test_mut_auth_update_phone) \
  X(test_mut_auth_password_reset_email) \
  X(test_mut_auth_dispatch_answers) \
  X(test_mut_auth_update_delete_attribute) \
  X(test_mut_auth_admin_sign_up_empty_password) \
  X(test_mut_auth_valid_since_zero) \
  X(test_mut_auth_radix_exp_rounding) \
  X(test_mut_auth_bearer_expiry_negative_leeway)

#include "femu_bearer_scan.h"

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

#include "femu_auth_action_rules.h"
#include "femu_auth_tenant_selection.h"
#include "femu_auth_query_rules.h"
#include "femu_auth_route_match.h"

static FEMU_TEST_NOINLINE void test_mut_auth_boundaries(void) {
  /* Exhaust all selector presence and precedence combinations, including non-Admin routes. */
  for (unsigned bits = 0U; bits < 64U; bits++) {
    bool strict = bits & 1U, importing = bits & 2U, cookie = bits & 4U;
    bool official = bits & 8U, body = bits & 16U, token = bits & 32U;
    uint8_t want = FEMU_TN_KEEP_PROJECT;
    if (official && body && !(strict && (importing || cookie))) want = FEMU_TN_USE_BODY;
    if (official && token && (strict ? cookie : !body)) want = FEMU_TN_USE_TOKEN;
    CHECK(femu_tn_admin_target(strict, importing, cookie, official, body, token) == want);
  }
  for (unsigned bits = 0U; bits < 256U; bits++) {
    bool download = bits & 1U, extra = bits & 2U, repeated = bits & 4U, query = bits & 8U;
    bool body = bits & 16U, body_same = bits & 32U, path = bits & 64U, path_same = bits & 128U;
    uint8_t want = FEMU_TN_DOWNLOAD_READ;
    if (query && body && !body_same) want = FEMU_TN_DOWNLOAD_MISMATCH;
    if (query && path && !path_same) want = FEMU_TN_DOWNLOAD_MISMATCH;
    if (extra || repeated) want = FEMU_TN_DOWNLOAD_INVALID;
    if (!download) want = FEMU_TN_DOWNLOAD_SKIP;
    CHECK(femu_tn_download_check(download, 32U, extra ? 33U : 32U, repeated, query, body, body_same, path, path_same) == want);
  }
  for (unsigned bits = 0U; bits < 16U; bits++) {
    bool user = bits & 1U, refresh = bits & 2U, account = bits & 4U, client = bits & 8U;
    CHECK(femu_auth_client_form(user, refresh ? FEMU_AR_ST_HOST : FEMU_AR_V1, account ? 1U : 2U,
                                client ? FEMU_AR_M_V1_ACCOUNT : FEMU_AR_M_CREATE_SESSION_COOKIE) ==
          (!refresh && (user || (account && client))));
  }
  for (size_t count = 0U; count <= 129U; count++) {
    size_t n = SIZE_MAX;
    CHECK(femu_auth_query_expression(true, true, false, count, &n) && n == 1U);
    CHECK(femu_auth_query_expression(true, false, true, count, &n) == (count <= 128U));
    CHECK(n == (count <= 128U ? count : 0U));
    CHECK(!femu_auth_query_expression(true, false, false, count, &n) && n == 0U);
    CHECK(femu_auth_query_expression(false, false, false, count, &n) && n == 0U);
  }
  CHECK(!femu_auth_challenge_due(1, 300000, 300000));
  CHECK(femu_auth_challenge_due(1, 300001, 300000));
  CHECK(femu_auth_challenge_due(-1000, 601000, 602000));
  CHECK(!femu_auth_challenge_due(INT64_MAX, INT64_MAX, 1));
  CHECK(femu_auth_challenge_due(INT64_MAX - 1, INT64_MAX, 1));
  for (uint8_t kind = 1U; kind <= 4U; ++kind) {
    for (unsigned mask = 0U; mask < 4U; ++mask) {
      bool strict = (mask & 1U) != 0U;
      bool inspect = (mask & 2U) != 0U;
      CHECK(femu_auth_replace_link(strict, kind) == (strict && kind != 3U));
      CHECK(femu_auth_action_kind(strict, kind, inspect) == (inspect || (strict && kind == 2U) ? kind : 1U));
      CHECK(femu_auth_retire_link(0U, strict, inspect, false) == (strict || inspect));
      CHECK(femu_auth_retire_link(kind, true, strict, inspect) == (strict && inspect));
    }
  }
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
      {"/v2/projects/p/identityPlatform:initializeAuth", true},
      {"/admin/v2/projects/p/identityPlatform:initializeAuth", true},
      {"/identitytoolkit.googleapis.com/v2/projects/p/identityPlatform:initializeAuth", true},
      {"/identitytoolkit.googleapis.com/admin/v2/projects/p/identityPlatform:initializeAuth", true},
      {"/v2/projects/p/identityPlatform:other", false},
      {"/admin/v2/projects/p/identityPlatform:other", false},
      {"/v2/projects/p/other:initializeAuth", false},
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
      {"/v1/projects//:createSessionCookie", false},
      {"/v2/projects/p/:createSessionCookie", false},
      {"/v1/project/p/:createSessionCookie", false},
      {"/v1/projects/p/x:createSessionCookie", false},
      {"/v1/projects/p/tenants/t/x:createSessionCookie", false},
      {"/v1/projects/p/tenants/t//:createSessionCookie", false},
      {"/v1/projects/p/:createSessionCookie", true},
      {"/v1/projects/p/tenants/t/:createSessionCookie", true},
      {"/v1/projects/p//:createSessionCookie", false},
      {"/v1/projects/p/tenants//:createSessionCookie", false},
      {"/v1/projects/p/databases/t/:createSessionCookie", false},
      {"/v1/projects/p/:queryAccounts", false},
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
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p//:createSessionCookie", "{}") == 0U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p/:queryAccounts", "{}") == 0U);
  /* A query parameter cannot turn an unrelated route into an Admin tenant download. */
  static const char *const unrelated[] = {"/v1/projects/p1/accounts:lookup", "/v1/projects/p1:batchGet", "/v1/accounts:batchGet"};
  for (size_t i = 0U; i < sizeof(unrelated) / sizeof(unrelated[0]); i++) {
    uint16_t status = mauth_req(m, true, "GET", unrelated[i], "");
    CHECK(mauth_req_h(m, "GET", unrelated[i], "tenantId=ghost-12345", &kFixtureOwner, 1U, "") == status);
    CHECK(!mauth_has(m, "INVALID_TENANT_ID"));
  }
  /* Only GET is a download. */
  CHECK(mauth_req_h(m, "POST", "/v1/projects/p1/accounts:batchGet", "tenantId=ghost-12345", &kFixtureOwner, 1U, "{}") ==
        mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchGet", "{}"));
  CHECK(!mauth_has(m, "INVALID_TENANT_ID"));
  /* The form decoder accepts only client requests, with a bounded body and the form media type. */
  {
    const char *signup = "/v1/accounts:signUp";
    femu_http_header_t headers[] = {{femu_slice_from_cstr("Content-Type"), femu_slice_from_cstr("application/x-www-form-urlencoded")}, kFixtureOwner};
    CHECK(mauth_req_h(m, "POST", "/v1/projects/p1/accounts", "", headers, 2U, "&") == 400U && !mauth_has(m, "Malformed form"));
    CHECK(mauth_req_h(m, "POST", signup, "key=k", headers, 1U, "&") == 400U && mauth_has(m, "Malformed form"));
    char *payload = malloc(FEMU_AUTH_MAX_BODY_BYTES + 2U);
    CHECK(payload != NULL);
    memset(payload, '&', FEMU_AUTH_MAX_BODY_BYTES + 1U);
    payload[FEMU_AUTH_MAX_BODY_BYTES + 1U] = '\0';
    CHECK(mauth_req_h(m, "POST", signup, "key=k", headers, 1U, payload) == 400U && !mauth_has(m, "Malformed form"));
    payload[FEMU_AUTH_MAX_BODY_BYTES] = '\0';
    CHECK(mauth_req_h(m, "POST", signup, "key=k", headers, 1U, payload) == 400U && mauth_has(m, "Malformed form"));
    free(payload);
    headers[0].value = femu_slice_from_cstr("application/json");
    CHECK(mauth_req_h(m, "POST", signup, "key=k", headers, 1U, "returnSecureToken=true") == 400U);
  }
  /* Service allocation failures use HTTP 500 with the standard JSON error envelope. */
  {
    uint16_t error_status = 0U;
    const char *error_reason = NULL, *error_type = NULL;
    femu_slice_t error_json = {0};
    CHECK(auth_reply_oom(&m->arena, &error_status, &error_reason, &error_type, &error_json));
    CHECK(error_status == 500U && strcmp(error_reason, "Internal Server Error") == 0);
    CHECK(strcmp(error_type, "application/json") == 0 && error_json.len > 0U);
    CHECK(error_json.len < sizeof(m->body));
    memcpy(m->body, error_json.ptr, error_json.len);
    m->body[error_json.len] = '\0';
    CHECK(mauth_has(m, "\"INTERNAL\"") && mauth_has(m, "\"Internal error\""));
  }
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
  /* The sign-in widget must escape its HTML, CSS and URI contexts independently for stored IdP profiles. */
  {
    mauth_t *widget = mauth_open();
    CHECK(mauth_req(widget, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                    "{\"users\":[{\"localId\":\"wid\",\"providerUserInfo\":[{\"providerId\":\"google.com\",\"rawId\":\"widget-id\","
                    "\"email\":\"widget@example.com\",\"displayName\":\"A<&\\\"'>\",\"photoUrl\":\"https://p.example/a(b)?x=1&y=2\"}]}]}") == 200U);
    CHECK(!mauth_has(widget, "\"error\""));
    uint16_t status = 0U;
    const char *reason = NULL, *content_type = NULL;
    femu_slice_t reply = {0};
    femu_slice_t page = femu_slice_from_cstr("/emulator/auth/handler");
    femu_slice_t query = femu_slice_from_cstr("empty&apiKey=fake+key%XX&providerId=google%2Ecom");
    CHECK(femu_auth_widget_handle(&widget->svc, femu_slice_from_cstr("GET"), page, query, &widget->arena,
                                  &status, &reason, &content_type, &reply));
    CHECK(status == 200U && strcmp(content_type, "text/html; charset=utf-8") == 0 && reply.len < sizeof(widget->body));
    memcpy(widget->body, reply.ptr, reply.len);
    widget->body[reply.len] = '\0';
    CHECK(mauth_has(widget, "A&lt;&amp;&quot;&#39;&gt;"));
    CHECK(mauth_has(widget, "https://p.example/a\\28 b\\29 ?x=1&amp;y=2"));
    CHECK(mauth_has(widget, "data-id-token=\"%7B%22aud%22%3A%22%22%2C%22email%22%3A%22widget%40example.com%22"));
    CHECK(mauth_has(widget, "%22sub%22%3A%22widget-id%22%7D\""));
    CHECK(femu_auth_widget_handle(&widget->svc, femu_slice_from_cstr("POST"), page, query, &widget->arena,
                                  &status, &reason, &content_type, &reply) && status == 405U);
    CHECK(femu_auth_widget_handle(&widget->svc, femu_slice_from_cstr("GET"), page, femu_slice_from_cstr("apiKey=a&providerId="),
                                  &widget->arena, &status, &reason, &content_type, &reply) && status == 400U);
    FILE *cases = fopen("verification/pict/auth-widget-output.tsv", "r");
    CHECK(cases != NULL);
    char row[192];
    CHECK(fgets(row, sizeof(row), cases) != NULL);
    size_t rows = 0U;
    while (fgets(row, sizeof(row), cases) != NULL) {
      char path[16], method[16], key[16], provider[16];
      CHECK(sscanf(row, "%15s %15s %15s %15s", path, method, key, provider) == 4);
      bool unknown = strcmp(path, "unknown") == 0, iframe = strcmp(path, "iframe") == 0;
      bool get = strcmp(method, "GET") == 0, given = strcmp(key, "given") == 0;
      const char *base = unknown ? "/unknown" : iframe ? "/emulator/auth/iframe" : "/emulator/auth/handler";
      const char *api = given ? "apiKey=fake" : strcmp(key, "empty") == 0 ? "apiKey=" : "key=other";
      const char *pair = "providerId=google.com";
      if (strcmp(provider, "encoded") == 0) pair = "providerId=google%2ecom";
      if (strcmp(provider, "absent") == 0) pair = "provider=google.com";
      if (strcmp(provider, "empty") == 0) pair = "providerId=";
      if (strcmp(provider, "mismatch") == 0) pair = "providerId=other";
      if (strcmp(provider, "repeated") == 0) pair = "providerId=google.com&providerId=other";
      if (strcmp(provider, "malformed") == 0) pair = "providerId=google%2xcom";
      if (strcmp(provider, "bare") == 0) pair = "providerId&providerId=google.com";
      char params[128];
      int n = snprintf(params, sizeof(params), "%s&%s", api, pair);
      CHECK(n > 0 && (size_t)n < sizeof(params));
      bool handled = femu_auth_widget_handle(&widget->svc, femu_slice_from_cstr(method), femu_slice_from_cstr(base),
                                              femu_slice_from_cstr(params), &widget->arena, &status, &reason, &content_type, &reply);
      CHECK(handled == !unknown);
      if (handled) {
        bool missing = !given || strcmp(provider, "absent") == 0 || strcmp(provider, "empty") == 0;
        CHECK(status == (!get ? 405U : iframe ? 200U : missing ? 400U : 200U));
        if (get && !iframe && !missing) {
          CHECK(reply.len < sizeof(widget->body));
          memcpy(widget->body, reply.ptr, reply.len);
          widget->body[reply.len] = '\0';
          bool matches = strcmp(provider, "mismatch") != 0 && strcmp(provider, "malformed") != 0;
          CHECK(mauth_has(widget, "%22sub%22%3A%22widget-id%22%7D\"") == matches);
        }
      }
      rows++;
    }
    CHECK(fclose(cases) == 0 && rows >= 14U);
    mauth_close(widget);
  }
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
    bool tenant = i == 2U;
    CHECK(mauth_array_len(m, "verificationCodes") == (tenant ? 0U : 2U));
    CHECK(mauth_has(m, "+15555550101") == !tenant);
    CHECK(mauth_has(m, "+15555550102") == !tenant);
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
  CHECK(mauth_has(m, "\"recordsCount\":\"1\""));
  mauth_close(m);
}

/* Codes are listed by the number their session names. A number past 2^64 - 1 sorts last; it once wrapped to 0. */
static FEMU_TEST_NOINLINE void test_mut_auth_code_order(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendVerificationCode", "{\"phoneNumber\":\"+15555550101\"}") == 200U);
  CHECK(femu_btree_upsert(&m->svc.auth_store, femu_slice_from_cstr("vcode/vsess-18446744073709551616-00000000"),
                          femu_slice_from_cstr("{\"state\":1,\"phoneNumber\":\"+15555550188\",\"code\":\"111111\"}"),
                          NULL) == FEMU_STORE_OK);
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p/verificationCodes", "") == 200U);
  const char *real = strstr(m->body, "+15555550101"), *huge = strstr(m->body, "+15555550188");
  CHECK(real != NULL && huge != NULL && real < huge);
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

  /* Emulator ignores paging even when the page is empty or the supplied value is invalid. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"limit\":0}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 3U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"limit\":1}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 3U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"limit\":-1}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 3U);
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
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1:queryAccounts",
                  "{\"expression\":[{},{}],\"returnUserInfo\":false,\"limit\":-1}") == 501U);
  CHECK(mauth_has(m, "\"status\":\"NOT_IMPLEMENTED\"") && mauth_has(m, "\"reason\":\"unimplemented\""));
  CHECK(!mauth_has(m, "recordsCount") && !mauth_has(m, "userInfo"));

  femu_profile_set(&m->svc.profile, FEMU_PROFILE_STRICT);
  /* Strict expressions have at most 128 clauses; a null value is no filter value; a string value at most 4096 bytes. */
  static char big[16384];
  size_t o = 0U;
  o += (size_t)snprintf(big + o, sizeof(big) - o, "{\"expression\":[");
  for (size_t i = 0U; i < 128U; i++) o += (size_t)snprintf(big + o, sizeof(big) - o, "%s{\"userId\":\"u2\"}", i > 0U ? "," : "");
  snprintf(big + o, sizeof(big) - o, "]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", big) == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 1U);
  snprintf(big + o, sizeof(big) - o, ",{\"userId\":\"u2\"}]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", big) == 400U);
  CHECK(mauth_has(m, "invalid expression array"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query",
                  "{\"expression\":[{\"email\":null,\"userId\":\"u1\"}]}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 1U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"expression\":[{\"userId\":7}]}") == 400U);
  CHECK(mauth_has(m, "invalid expression selector"));
  o = (size_t)snprintf(big, sizeof(big), "{\"expression\":[{\"userId\":\"");
  memset(big + o, 'x', 4096U);
  snprintf(big + o + 4096U, sizeof(big) - o - 4096U, "\"}]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", big) == 200U);
  CHECK(mauth_has(m, "\"recordsCount\":\"0\"") && !mauth_has(m, "userInfo"));
  memset(big + o, 'x', 4097U);
  snprintf(big + o + 4097U, sizeof(big) - o - 4097U, "\"}]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", big) == 400U);
  CHECK(mauth_has(m, "invalid expression selector"));
  mauth_close(m);
}

/* `accounts:signUp`: which members count as given. */
static FEMU_TEST_NOINLINE void test_mut_auth_sign_up_fields(void) {
  /* A tracked sign-up consumes the last slot for this peer. A new hour discards the old idle bucket. */
  {
    mauth_t *quota = mauth_open();
    quota->svc.profile.auth_quota_sim_explicit = true;
    quota->svc.profile.auth_quota_sim_mode = 2U;
    quota->svc.profile.auth_quota_sim_default_per_hour = 1U;
    quota->svc.profile.auth_quota_sim_max_buckets = 1U;
    const char *path = "/v1/accounts:signUp";
    CHECK(mauth_req(quota, false, "POST", path, "{\"email\":\"q1@example.com\",\"password\":\"pw123456\"}") == 200U);
    CHECK(quota->svc.auth_quota_bucket_count == 1U && quota->svc.auth_quota_buckets[0].committed == 1U);
    CHECK(quota->svc.auth_quota_buckets[0].reserved == 0U);
    CHECK(mauth_req(quota, false, "POST", path, "{\"email\":\"q2@example.com\",\"password\":\"pw123456\"}") == 400U);
    CHECK(mauth_has(quota, "\"SIGNUP_QUOTA_EXCEEDED\""));
    memcpy(quota->svc.auth_peer_ip, "127.0.0.2", sizeof("127.0.0.2"));
    CHECK(mauth_req(quota, false, "POST", path, "{\"email\":\"q2@example.com\",\"password\":\"pw123456\"}") == 500U);
    CHECK(mauth_has(quota, "\"SIGNUP_QUOTA_UNAVAILABLE\""));
    quota->now = femu_i128_from_sec_nanos(1700006600LL, 0U);
    CHECK(mauth_req(quota, false, "POST", path, "{\"email\":\"q2@example.com\",\"password\":\"pw123456\"}") == 200U);
    CHECK(quota->svc.auth_quota_bucket_count == 1U && strcmp(quota->svc.auth_quota_buckets[0].peer_ip, "127.0.0.2") == 0);
    CHECK(quota->svc.auth_quota_buckets[0].committed == 1U && quota->svc.auth_quota_buckets[0].reserved == 0U);
    mauth_close(quota);
  }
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
       the old identities. The recycled account takes a new token version, so the counter moves past it. */
    char rt_before[512];
    CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
    CHECK(mauth_field(m, "refreshToken", rt_before, sizeof(rt_before)));
    CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-lea\",\"email\":\"lea@example.com\",\"email_verified\":true}", "") ==
          200U);
    CHECK(mauth_has(m, "\"localId\":\"lea\""));
    CHECK(mauth_has(m, "mfaPendingCredential") == (with_mfa != 0));
    if (with_mfa) CHECK(mauth_has(m, "\"emailRecycled\":true"));
    {
      char rt_after[512];
      CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
      CHECK(mauth_field(m, "refreshToken", rt_after, sizeof(rt_after)));
      CHECK(mauth_rt_epoch(rt_after) == mauth_rt_epoch(rt_before) + 2U);
    }
    mauth_lookup(m, "lea");
    CHECK(!mauth_has(m, "passwordHash") && !mauth_has(m, "+15555550180") && !mauth_has(m, "gh-lea"));
    CHECK(mauth_has(m, "\"rawId\":\"g-lea\""));
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+15555550180\"]}") == 200U);
    CHECK(mauth_array_len(m, "users") == 0U);
    CHECK(!mauth_idp_finds(m, "github.com", "gh-lea", "lea"));
    if (with_mfa) {
      /* After the second factor the recycled account's refresh token still works. */
      CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-lea\",\"email\":\"lea@example.com\",\"email_verified\":true}", "") ==
            200U);
      mauth_finish_phone_mfa(m);
      char rt_lea[512], rt_new[512];
      CHECK(mauth_field(m, "refreshToken", rt_lea, sizeof(rt_lea)));
      CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
      CHECK(mauth_field(m, "refreshToken", rt_new, sizeof(rt_new)));
      CHECK(mauth_rt_epoch(rt_lea) != mauth_rt_epoch(rt_new));
      char req[640];
      snprintf(req, sizeof(req), "{\"refresh_token\":\"%s\"}", rt_lea);
      CHECK(mauth_req(m, false, "POST", "/v1/token", req) == 200U);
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
  /* Collisions probe from the hashed address, wrap once, and update the count only on insertion. */
  {
    FILE *table = fopen("verification/pict/auth-lookup-set.tsv", "r");
    CHECK(table != NULL);
    char row[160];
    CHECK(fgets(row, sizeof(row), table) != NULL);
    size_t rows = 0U;
    while (fgets(row, sizeof(row), table) != NULL) {
      size_t cap = 0U;
      char start[16], probe[16], result[16];
      CHECK(sscanf(row, "%zu %15s %15s %15s", &cap, start, probe, result) == 4);
      CHECK(cap > 0U && cap <= 17U);
      size_t base = strcmp(start, "first") == 0 ? 0U : strcmp(start, "middle") == 0 ? cap / 2U : cap - 1U;
      size_t at = (base + (strcmp(probe, "first") == 0 ? 0U : strcmp(probe, "next") == 0 ? 1U : cap - 1U)) % cap;
      uint64_t key = 16U * (cap + base);
      uint64_t slots[17], expected[17];
      for (size_t j = 0U; j < cap; ++j) slots[j] = expected[j] = 1U + j;
      bool duplicate = strcmp(result, "duplicate") == 0, add = strcmp(result, "insert") == 0;
      if (duplicate || add) slots[at] = duplicate ? key : 0U;
      if (duplicate || add) expected[at] = key;
      size_t count = add ? cap - 1U : cap;
      CHECK(auth_lookup_first_time(slots, cap, &count, key) == !duplicate);
      CHECK(count == cap && memcmp(slots, expected, cap * sizeof(*slots)) == 0);
      rows++;
    }
    CHECK(fclose(table) == 0 && rows >= 7U);
  }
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
      {"{\"localId\":\"a1\"}", 1U},
      {"{\"email\":\"a2@example.com\"}", 1U},
      {"{\"phoneNumber\":\"+15555550121\"}", 1U},
      {"{\"localId\":\"a1\",\"email\":[\"a2@example.com\",\"a1@example.com\"],\"phoneNumber\":\"+15555550121\"}", 3U},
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
  CHECK(mauth_array_len(m, "userInfo") == 43U && mauth_has(m, "\"recordsCount\":\"43\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1:queryAccounts", "{\"order\":\"DESC\"}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 43U && mauth_has(m, "\"recordsCount\":\"43\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "{\"returnUserInfo\":false}") == 200U);
  CHECK(strcmp(m->body, "{\"recordsCount\":\"43\"}") == 0);
  /* A one-character uid is listed like any other. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate", "{\"users\":[{\"localId\":\"k\"}]}") == 200U);
  CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", "maxResults=100", &admin_h, 1U, "") == 200U);
  CHECK(mauth_array_len(m, "users") == 44U && mauth_has(m, "\"localId\":\"k\""));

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

/* Both aliases ignore paging in emulator mode. Strict validates the fields and counts only the page. */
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
      {"{\"limit\":\"x\"}", 400U, 0U, "invalid limit"},
      {"{\"limit\":true}", 400U, 0U, "invalid limit"},
      {"{\"offset\":1}", 200U, 2U, "q2"},
      {"{\"offset\":\"2\"}", 200U, 1U, "q3"},
      {"{\"offset\":0}", 200U, 3U, "q1"},
      {"{\"offset\":-1}", 500U, 0U, "INTERNAL"},
      {"{\"offset\":\"-1\"}", 500U, 0U, "INTERNAL"},
      /* Rust's `i64::from_str` takes the smallest i64, so it is a negative offset, not an invalid one. */
      {"{\"offset\":\"-9223372036854775808\"}", 500U, 0U, "INTERNAL"},
      {"{\"offset\":\"-9223372036854775809\"}", 400U, 0U, "invalid offset"},
      {"{\"offset\":1.5}", 400U, 0U, "invalid offset"},
      {"{\"returnUserInfo\":false,\"offset\":1}", 400U, 0U, "limit and offset require returnUserInfo"},
  };
  for (size_t i = 0U; i < sizeof(kQueries) / sizeof(kQueries[0]); i++) {
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1:queryAccounts", kQueries[i].body) == 200U);
    CHECK(mauth_has(m, "\"recordsCount\":\"3\""));
    if (strstr(kQueries[i].body, "returnUserInfo") != NULL) CHECK(!mauth_has(m, "userInfo"));
    else CHECK(mauth_array_len(m, "userInfo") == 3U);
  }
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query",
                  "{\"expression\":{},\"returnUserInfo\":\"false\",\"order\":\"desc\"}") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 3U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", "[]") == 200U);
  CHECK(mauth_array_len(m, "userInfo") == 3U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1:queryAccounts", "{") == 400U);
  CHECK(mauth_has(m, "INVALID_JSON_PAYLOAD"));

  femu_profile_set(&m->svc.profile, FEMU_PROFILE_STRICT);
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
  /* The administrator's request without an ID token selects the account by its address (reference
     `send_oob_code`): none is MISSING_EMAIL, an unknown one (the empty one included) USER_NOT_FOUND. */
  static const struct {
    const char *body;
    uint16_t status;
    const char *error;
  } kAdminVerify[] = {
      {"{\"requestType\":\"VERIFY_EMAIL\"}", 400U, "MISSING_EMAIL"},
      {"{\"requestType\":\"VERIFY_EMAIL\",\"email\":7}", 400U, "MISSING_EMAIL"},
      {"{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"\"}", 400U, "USER_NOT_FOUND"},
      {"{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"a\"}", 400U, "USER_NOT_FOUND"},
      {"{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"nobody@example.com\"}", 400U, "USER_NOT_FOUND"},
      {"{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"o1@example.com\"}", 200U, "\"email\":\"o1@example.com\""},
      {"{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"O1@Example.com\"}", 200U, "\"email\":\"o1@example.com\""},
  };
  for (size_t i = 0U; i < sizeof(kAdminVerify) / sizeof(kAdminVerify[0]); i++) {
    uint16_t st = mauth_req(m, true, "POST", "/v1/accounts:sendOobCode", kAdminVerify[i].body);
    if (st != kAdminVerify[i].status || !mauth_has(m, kAdminVerify[i].error)) {
      fprintf(stderr, "admin VERIFY_EMAIL %s: %u %s\n", kAdminVerify[i].body, (unsigned)st, m->body);
      CHECK(false);
    }
  }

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
  /* Selected by address as a verification is: none is MISSING_EMAIL, an unknown one USER_NOT_FOUND. */
  static const struct {
    const char *body;
    const char *error;
  } kAdminChange[] = {
      {"{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"newEmail\":\"n@example.com\"}", "MISSING_EMAIL"},
      {"{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"email\":false,\"newEmail\":\"n@example.com\"}", "MISSING_EMAIL"},
      {"{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"email\":\"\",\"newEmail\":\"n@example.com\"}", "USER_NOT_FOUND"},
      {"{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"email\":\"a\",\"newEmail\":\"n@example.com\"}", "USER_NOT_FOUND"},
  };
  for (size_t i = 0U; i < sizeof(kAdminChange) / sizeof(kAdminChange[0]); i++) {
    uint16_t st = mauth_req(m, true, "POST", "/v1/accounts:sendOobCode", kAdminChange[i].body);
    if (st != 400U || !mauth_has(m, kAdminChange[i].error)) {
      fprintf(stderr, "admin VERIFY_AND_CHANGE_EMAIL %s: %u %s\n", kAdminChange[i].body, (unsigned)st, m->body);
      CHECK(false);
    }
  }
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

  /* So is a verification code. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"o1c@example.com\",\"returnOobLink\":true}") == 200U);
  CHECK(mauth_field(m, "oobCode", code, sizeof(code)));
  snprintf(req, sizeof(req), "{\"oobCode\":\"%s\"}", code);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:resetPassword", req) == 200U);
  CHECK(mauth_has(m, "\"requestType\":\"VERIFY_EMAIL\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"o1\",\"email\":\"o1d@example.com\"}") ==
        200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:resetPassword", req) == 400U);
  CHECK(mauth_has(m, "INVALID_OOB_CODE"));

  /* An address change to a one-character address is applied as asked. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"localId\":\"o2\",\"newEmail\":\"z\",\"returnOobLink\":true}") ==
        200U);
  CHECK(mauth_field(m, "oobCode", code, sizeof(code)));
  snprintf(req, sizeof(req), "{\"oobCode\":\"%s\"}", code);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", req) == 200U);
  mauth_lookup(m, "o2");
  CHECK(mauth_user_str_is(m, -1, "email", "z"));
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
      {"ab\\u007f", false},
      /* U+0080-009F are control characters too (two bytes, the first 0xC2); U+00A0 on is not. */
      {"ab\\u0080", false},
      {"ab\\u0085c", false},
      {"ab\\u009f", false},
      {"ab\\u00a0", true},
      {"ab\\u00a9", true},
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

/* The message of the row error at `index` of the last `batchCreate` answer, "" when the row was imported. */
static const char *mauth_row_error(mauth_t *m, size_t index) {
  static char out[512];
  femu_json_val_t v;
  CHECK(femu_json_parse(femu_slice_from_bytes((const uint8_t *)m->body, m->len), &m->arena, &v) == FEMU_JSON_OK);
  const femu_json_val_t *errs = femu_json_object_get(&v, femu_slice_from_cstr("error"));
  if (errs == NULL) return "";
  CHECK(errs->kind == FEMU_JSON_ARRAY);
  for (size_t i = 0U; i < errs->u.array_val.count; i++) {
    const femu_json_val_t *e = &errs->u.array_val.items[i];
    const femu_json_val_t *ix = femu_json_object_get(e, femu_slice_from_cstr("index"));
    const femu_json_val_t *msg = femu_json_object_get(e, femu_slice_from_cstr("message"));
    if (ix == NULL || ix->kind != FEMU_JSON_INT64 || (size_t)ix->u.int64_val != index) continue;
    CHECK(msg != NULL && msg->kind == FEMU_JSON_STRING && msg->u.str_val.len < sizeof(out));
    memcpy(out, msg->u.str_val.ptr, msg->u.str_val.len);
    out[msg->u.str_val.len] = '\0';
    return out;
  }
  return "";
}

/* Imports one row (`{...}` members without the braces) and returns its error message, "" when imported. */
static const char *mauth_import_one(mauth_t *m, const char *members) {
  static char req[16384];
  int n = snprintf(req, sizeof(req), "{\"users\":[{%s}]}", members);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate", req) == 200U);
  return mauth_row_error(m, 0U);
}

static void mauth_fill(char *dst, char ch, size_t n) {
  memset(dst, ch, n);
  dst[n] = '\0';
}

/* `accounts:batchCreate` rows: the bounds and checks of each member (`batch_row_user`, `batch_row_factors`,
   `batch_row_conflict`) and of the request. */
static FEMU_TEST_NOINLINE void test_mut_auth_import_rows(void) {
  mauth_t *m = mauth_open();
  /* Sanity checks report the first repeated provider identity before per-row decoding. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
      "{\"sanityCheck\":true,\"users\":[{\"localId\":\"u1\",\"providerUserInfo\":["
      "{\"providerId\":42},{\"providerId\":\"oidc.same\",\"rawId\":\"reused:sub\"}]},"
      "{\"localId\":\"u2\",\"providerUserInfo\":[{\"providerId\":\"oidc.same\",\"rawId\":\"reused:sub\"}]}]}") == 400U);
  CHECK(mauth_has(m, "DUPLICATE_RAW_ID : Provider id(oidc.same), Raw id(reused:sub)"));
  static char a[8192], b[16384];
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"profile-metadata\",\"providerUserInfo\":["
      "{\"providerId\":\"oidc.zulu\",\"rawId\":\"z\",\"displayName\":\"\",\"photoUrl\":\"\"},"
      "{\"providerId\":\"oidc.alpha\",\"rawId\":\"a\"},"
      "{\"providerId\":\"oidc.beta\",\"rawId\":\"b\",\"displayName\":\"Beta\",\"photoUrl\":\"image\"}]"), "") == 0);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"localId\":[\"profile-metadata\"]}") == 200U);
  CHECK(mauth_has(m, "\"federatedId\":\"z\",\"displayName\":\"\",\"photoUrl\":\"\"},{\"providerId\":\"oidc.alpha\""));
  CHECK(mauth_has(m, "\"federatedId\":\"a\"},{\"providerId\":\"oidc.beta\""));
  CHECK(mauth_has(m, "\"federatedId\":\"b\",\"displayName\":\"Beta\",\"photoUrl\":\"image\"}"));
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"bad-display\",\"providerUserInfo\":["
      "{\"providerId\":\"oidc.test\",\"rawId\":\"n\",\"displayName\":42,\"photoUrl\":{}}]"),
      "INVALID_ARGUMENT : displayName must be a string") == 0);
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"bad-photo\",\"providerUserInfo\":["
      "{\"providerId\":\"oidc.test\",\"rawId\":\"p\",\"displayName\":null,\"photoUrl\":[]}]"),
      "INVALID_ARGUMENT : photoUrl must be a string") == 0);
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"null-profile\",\"providerUserInfo\":["
      "{\"providerId\":\"oidc.test\",\"rawId\":\"ok\",\"displayName\":null,\"photoUrl\":null}]"), "") == 0);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"localId\":[\"bad-display\",\"bad-photo\",\"null-profile\"]}") == 200U);
  CHECK(!mauth_has(m, "bad-display") && !mauth_has(m, "bad-photo"));
  CHECK(mauth_has(m, "\"federatedId\":\"ok\"}"));
  /* localId: at most 256 UTF-16 units. */
  mauth_fill(a, 'i', 256U);
  snprintf(b, sizeof(b), "\"localId\":\"%s\"", a);
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  mauth_fill(a, 'j', 257U);
  snprintf(b, sizeof(b), "\"localId\":\"%s\"", a);
  CHECK(strcmp(mauth_import_one(m, b), "invalid local id") == 0);
  /* 129 four-byte characters are 258 units; 200 three-byte ones are 200. */
  {
    size_t o = (size_t)snprintf(b, sizeof(b), "\"localId\":\"");
    for (int i = 0; i < 129; i++) o += (size_t)snprintf(b + o, sizeof(b) - o, "\xf0\x90\x80\x80");
    snprintf(b + o, sizeof(b) - o, "\"");
    CHECK(strcmp(mauth_import_one(m, b), "invalid local id") == 0);
    o = (size_t)snprintf(b, sizeof(b), "\"localId\":\"");
    for (int i = 0; i < 200; i++) o += (size_t)snprintf(b + o, sizeof(b) - o, "\xef\xbf\xbd");
    snprintf(b + o, sizeof(b) - o, "\"");
    CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  }
  /* An omitted email is allowed. An explicit empty string is invalid. */
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"e0\",\"email\":\"\""), "email is invalid") == 0);
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"e1\",\"email\":\"a\""), "email is invalid") == 0);
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"e2\",\"email\":\"not-an-address\""), "email is invalid") == 0);
  /* displayName and photoUrl: both sides of the former 4096-byte boundary. */
  mauth_fill(a, 'n', 4096U);
  CHECK((size_t)snprintf(b, sizeof(b), "\"localId\":\"d0\",\"displayName\":\"%s\",\"photoUrl\":\"%s\"", a, a) < sizeof(b));
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  mauth_fill(a, 'n', 4097U);
  snprintf(b, sizeof(b), "\"localId\":\"d1\",\"displayName\":\"%s\"", a);
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  snprintf(b, sizeof(b), "\"localId\":\"d2\",\"photoUrl\":\"%s\"", a);
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  /* customAttributes: a JSON object of at most 1000 bytes, without reserved names. */
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"c0\",\"customAttributes\":\"1\""), "INVALID_CLAIMS : Not a JSON Object: 1") == 0);
  mauth_fill(a, 'v', 992U); /* {\"k\":\"...\"} is 8 bytes more */
  snprintf(b, sizeof(b), "\"localId\":\"c1\",\"customAttributes\":\"{\\\"k\\\":\\\"%s\\\"}\"", a);
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  mauth_fill(a, 'v', 993U);
  snprintf(b, sizeof(b), "\"localId\":\"c2\",\"customAttributes\":\"{\\\"k\\\":\\\"%s\\\"}\"", a);
  CHECK(strcmp(mauth_import_one(m, b), "CLAIMS_TOO_LARGE") == 0);
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"c3\",\"customAttributes\":\"{\\\"a\\\":1,\\\"sub\\\":\\\"x\\\"}\""),
               "FORBIDDEN_CLAIM : sub") == 0);
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"c4\",\"customAttributes\":\"{\\\"iss\\\":1}\""), "FORBIDDEN_CLAIM : iss") == 0);

  /* mfaInfo: an enrollment id and a uid of at most 128 bytes, the given enrollment time, every factor kept. */
  mauth_fill(a, 'f', 128U);
  snprintf(b, sizeof(b),
           "\"localId\":\"m0\",\"email\":\"m0@example.com\",\"emailVerified\":true,\"mfaInfo\":["
           "{\"mfaEnrollmentId\":\"%s\",\"phoneInfo\":\"+15555550140\",\"enrolledAt\":\"2020-01-02T03:04:05Z\"},"
           "{\"phoneInfo\":\"+15555550141\",\"enrolledAt\":\"not a time\"}]",
           a);
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  mauth_lookup(m, "m0");
  {
    femu_json_val_t v;
    CHECK(femu_json_parse(femu_slice_from_bytes((const uint8_t *)m->body, m->len), &m->arena, &v) == FEMU_JSON_OK);
    const femu_json_val_t *u = &femu_json_object_get(&v, femu_slice_from_cstr("users"))->u.array_val.items[0];
    const femu_json_val_t *mi = femu_json_object_get(u, femu_slice_from_cstr("mfaInfo"));
    CHECK(mi != NULL && mi->kind == FEMU_JSON_ARRAY && mi->u.array_val.count == 2U);
    const femu_json_val_t *at = femu_json_object_get(&mi->u.array_val.items[0], femu_slice_from_cstr("enrolledAt"));
    CHECK(at != NULL && at->kind == FEMU_JSON_STRING && at->u.str_val.len >= 10U &&
          memcmp(at->u.str_val.ptr, "2020-01-02", 10U) == 0);
    at = femu_json_object_get(&mi->u.array_val.items[1], femu_slice_from_cstr("enrolledAt"));
    CHECK(at != NULL && at->kind == FEMU_JSON_STRING && at->u.str_val.len >= 4U && memcmp(at->u.str_val.ptr, "2023", 4U) == 0);
  }
  mauth_fill(a, 'f', 129U);
  snprintf(b, sizeof(b),
           "\"localId\":\"m1\",\"email\":\"m1@example.com\",\"emailVerified\":true,\"mfaInfo\":["
           "{\"mfaEnrollmentId\":\"%s\",\"phoneInfo\":\"+15555550142\"}]",
           a);
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  mauth_fill(a, 'u', 128U);
  snprintf(b, sizeof(b),
           "\"localId\":\"%s\",\"email\":\"m2@example.com\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+15555550143\"}]", a);
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);
  mauth_fill(a, 'w', 129U);
  snprintf(b, sizeof(b),
           "\"localId\":\"%s\",\"email\":\"m3@example.com\",\"emailVerified\":true,\"mfaInfo\":[{\"phoneInfo\":\"+15555550144\"}]", a);
  CHECK(strcmp(mauth_import_one(m, b), "") == 0);

  /* An enrolled factor alone creates neither a primary number nor an empty-number index. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"\",\"+15555550144\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);

  /* E.164: `+` and 7 to 15 digits. */
  static const struct {
    const char *phone;
    bool ok;
  } kPhones[] = {
      {"+1234567", true},          {"+123456", false},           {"+123456789012345", true},
      {"+1234567890123456", false}, {"+1234/67", false},          {"+1234:67", false},
      {"+12a4567", false},         {"+123456a", false},          {"+19999990", true},
  };
  for (size_t i = 0U; i < sizeof(kPhones) / sizeof(kPhones[0]); i++) {
    snprintf(b, sizeof(b), "\"localId\":\"ph%zu\",\"phoneNumber\":\"%s\"", i, kPhones[i].phone);
    const char *err = mauth_import_one(m, b);
    if ((err[0] == '\0') != kPhones[i].ok) {
      fprintf(stderr, "phone %s: %s\n", kPhones[i].phone, err);
      CHECK(false);
    }
  }
  /* A shared primary number resolves to the smallest UID. The old owner remains after the import. */
  CHECK(strcmp(mauth_import_one(m, "\"localId\":\"ph-dup\",\"phoneNumber\":\"+1234567\""), "") == 0);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+1234567\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 1U && mauth_has(m, "\"localId\":\"ph-dup\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"localId\":[\"ph0\",\"ph-dup\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 2U);

  /* Two rows naming one uid are refused as a request; one-character uids are compared too. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"x\"},{\"localId\":\"y\"}]}") == 200U);
  CHECK(!mauth_has(m, "\"error\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"z\"},{\"localId\":\"z\"}]}") == 400U);
  CHECK(mauth_has(m, "DUPLICATE_LOCAL_ID : z"));

  /* The create request can exceed 1000 rows. */
  static char rows[65536];
  size_t o = (size_t)snprintf(rows, sizeof(rows), "{\"users\":[");
  for (int i = 0; i < 1000; i++) o += (size_t)snprintf(rows + o, sizeof(rows) - o, "%s{\"localId\":\"r%d\"}", i > 0 ? "," : "", i);
  snprintf(rows + o, sizeof(rows) - o, "]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate", rows) == 200U);
  CHECK(!mauth_has(m, "\"error\""));
  snprintf(rows + o, sizeof(rows) - o, ",{\"localId\":\"r1000\"}]}");
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate", rows) == 200U);
  CHECK(mauth_array_len(m, "error") == 1000U);
  mauth_lookup(m, "r1000");

  /* batchDelete: an array of at most 1000 strings. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchDelete", "{}") == 400U);
  CHECK(mauth_has(m, "LOCAL_ID_LIST_EXCEEDS_LIMIT"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchDelete", "{\"localIds\":\"r1\"}") == 400U);
  CHECK(mauth_has(m, "localIds must be an array of strings"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchDelete", "{\"localIds\":[\"r1\",7],\"force\":true}") == 400U);
  CHECK(mauth_has(m, "localIds must be an array of strings"));
  mauth_lookup(m, "r1");
  o = (size_t)snprintf(rows, sizeof(rows), "{\"force\":true,\"localIds\":[");
  for (int i = 0; i < 1000; i++) o += (size_t)snprintf(rows + o, sizeof(rows) - o, "%s\"r%d\"", i > 0 ? "," : "", i);
  snprintf(rows + o, sizeof(rows) - o, "]}");
  static char rows2[65536];
  snprintf(rows2, sizeof(rows2), "%.*s,\"r1000\"]}", (int)o, rows);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchDelete", rows2) == 400U);
  CHECK(mauth_has(m, "LOCAL_ID_LIST_EXCEEDS_LIMIT"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchDelete", rows) == 200U);
  CHECK(!mauth_has(m, "\"errors\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"localId\":[\"r1\",\"r999\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);
  mauth_close(m);
}

/* The administrator's `accounts` creation: profile bounds, the uid bound, phone normalization, and an address
   that is verified only when there is one. */
static FEMU_TEST_NOINLINE void test_mut_auth_admin_create_fields(void) {
  mauth_t *m = mauth_open();
  static char a[8192], b[16384];
  mauth_fill(a, 'n', 4096U);
  CHECK((size_t)snprintf(b, sizeof(b), "{\"localId\":\"n0\",\"displayName\":\"%s\",\"photoUrl\":\"%s\"}", a, a) < sizeof(b));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", b) == 200U);
  mauth_fill(a, 'n', 4097U);
  snprintf(b, sizeof(b), "{\"localId\":\"n1\",\"displayName\":\"%s\"}", a);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", b) == 400U);
  snprintf(b, sizeof(b), "{\"localId\":\"n2\",\"photoUrl\":\"%s\"}", a);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", b) == 400U);
  mauth_fill(a, 'i', 256U);
  snprintf(b, sizeof(b), "{\"localId\":\"%s\"}", a);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", b) == 200U);
  mauth_fill(a, 'j', 257U);
  snprintf(b, sizeof(b), "{\"localId\":\"%s\"}", a);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", b) != 200U);

  /* `normalize_phone_number`: separators (`/` among them) dropped, letters as keypad digits, at most 64 bytes. */
  static const struct {
    const char *phone;
    const char *want;
  } kPhones[] = {
      {"+1 (555) 555-0100", "+15555550100"},
      {"+1555/5550101", "+15555550101"},
      {"+1.555.555.0199", "+15555550199"},
      {"+1555555call", "+15555552255"},
      {"+1555555CALZ", "+15555552259"},
      {"+19999999999", "+19999999999"},
  };
  for (size_t i = 0U; i < sizeof(kPhones) / sizeof(kPhones[0]); i++) {
    snprintf(b, sizeof(b), "{\"localId\":\"p%zu\",\"phoneNumber\":\"%s\"}", i, kPhones[i].phone);
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", b) == 200U);
    snprintf(b, sizeof(b), "p%zu", i);
    mauth_lookup(m, b);
    CHECK(mauth_user_str_is(m, -1, "phoneNumber", kPhones[i].want));
  }
  /* 64 bytes with padding fit, 65 do not. */
  {
    char phone[80];
    snprintf(phone, sizeof(phone), "+15555550160");
    size_t len = strlen(phone);
    memset(phone + len, ' ', 64U - len);
    phone[64] = '\0';
    snprintf(b, sizeof(b), "{\"localId\":\"p64\",\"phoneNumber\":\"%s\"}", phone);
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", b) == 200U);
    snprintf(phone, sizeof(phone), "+15555550161");
    memset(phone + len, ' ', 65U - len);
    phone[65] = '\0';
    snprintf(b, sizeof(b), "{\"localId\":\"p65\",\"phoneNumber\":\"%s\"}", phone);
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", b) == 400U);
    CHECK(mauth_has(m, "INVALID_PHONE_NUMBER"));
  }
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"pz\",\"phoneNumber\":\"+1555:5550100\"}") == 400U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"pzero\",\"phoneNumber\":\"+05555550100\"}") == 400U);

  /* An account without an address is not verified, whatever the request says. */
  uint16_t st = mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"v0\",\"email\":\"\",\"emailVerified\":true}");
  if (st == 200U) {
    mauth_lookup(m, "v0");
    CHECK(!mauth_user_verified(m));
  }
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"v1\",\"emailVerified\":true}") == 200U);
  mauth_lookup(m, "v1");
  CHECK(!mauth_user_verified(m));
  mauth_close(m);
}

/* The administrator's phone second factors (`accounts:update` with `mfa.enrollments`): a name of at most 4096
   bytes, at most five factors, none for a disabled account but an empty list is fine. */
static FEMU_TEST_NOINLINE void test_mut_auth_admin_phone_factors(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"f1\",\"email\":\"f1@example.com\",\"emailVerified\":true},"
                  "{\"localId\":\"f2\",\"email\":\"f2@example.com\",\"emailVerified\":true,\"disabled\":true}]}") == 200U);
  static char a[8192], b[16384];
  mauth_fill(a, 'n', 4096U);
  snprintf(b, sizeof(b), "{\"localId\":\"f1\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550150\",\"displayName\":\"%s\"}]}}", a);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", b) == 200U);
  mauth_fill(a, 'n', 4097U);
  snprintf(b, sizeof(b), "{\"localId\":\"f1\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550150\",\"displayName\":\"%s\"}]}}", a);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", b) == 400U);
  CHECK(mauth_has(m, "too long"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"f1\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550151\"},{\"phoneInfo\":\"+15555550152\"},"
                  "{\"phoneInfo\":\"+15555550153\"},{\"phoneInfo\":\"+15555550154\"},{\"phoneInfo\":\"+15555550155\"}]}}") == 200U);
  mauth_lookup(m, "f1");
  CHECK(mauth_has(m, "+*******0155") || mauth_has(m, "+15555550155"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"f1\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550151\"},{\"phoneInfo\":\"+15555550152\"},"
                  "{\"phoneInfo\":\"+15555550153\"},{\"phoneInfo\":\"+15555550154\"},{\"phoneInfo\":\"+15555550155\"},"
                  "{\"phoneInfo\":\"+15555550156\"}]}}") == 400U);
  CHECK(mauth_has(m, "SECOND_FACTOR_LIMIT_EXCEEDED"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"f2\",\"mfa\":{\"enrollments\":[]}}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"f2\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550157\"}]}}") == 400U);
  CHECK(mauth_has(m, "USER_DISABLED"));
  mauth_close(m);
}

/* A custom token's uid: control characters (U+0000-001F, U+007F-009F) are refused, the characters next to them
   are not. */
static FEMU_TEST_NOINLINE void test_mut_auth_custom_token_uid(void) {
  mauth_t *m = mauth_open();
  static const struct {
    const char *uid;
    bool ok;
  } kUids[] = {
      {"a b", true},
      {"a!", true},
      /* Escaped twice: once for the request, once for the token's own JSON. */
      {"a\\\\u001f", false},
      {"a\\\\u0001z", false},
      {"a\\\\u007f", false},
      {"a\xc2\x85", false},
      {"a\xc2\x80" "b", false},
      {"a\xc2\x9f" "b", false},
      {"a\xc2\xa0" "b", true},
      {"a\xc2\xa9", true},
  };
  for (size_t i = 0U; i < sizeof(kUids) / sizeof(kUids[0]); i++) {
    char req[256];
    snprintf(req, sizeof(req), "{\"token\":\"{\\\"uid\\\":\\\"%s\\\"}\"}", kUids[i].uid);
    uint16_t st = mauth_req(m, false, "POST", "/v1/accounts:signInWithCustomToken", req);
    if ((st == 200U) != kUids[i].ok) {
      fprintf(stderr, "custom uid #%zu: %u %s\n", i, (unsigned)st, m->body);
      CHECK(false);
    }
    if (!kUids[i].ok) CHECK(mauth_has(m, "INVALID_LOCAL_ID") || mauth_has(m, "INVALID_CUSTOM_TOKEN"));
  }
  mauth_close(m);
}

/* `accounts:update` keeps the address and phone indexes in step with the account: an address or a number it
   leaves is freed (a one-character address too), an account without an address is indexed under none; under
   improved email privacy a session's own address change is refused. */
static FEMU_TEST_NOINLINE void test_mut_auth_update_indexes(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"x1\"},{\"localId\":\"x2\",\"phoneNumber\":\"+15555550170\"}]}") == 200U);
  /* A one-character address (as an address change code may set it) is freed when the account moves on. */
  char code[128], req[256];
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"localId\":\"x1\",\"newEmail\":\"z\",\"returnOobLink\":true}") ==
        200U);
  CHECK(mauth_field(m, "oobCode", code, sizeof(code)));
  snprintf(req, sizeof(req), "{\"oobCode\":\"%s\"}", code);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", req) == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"email\":[\"z\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 1U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"x1\",\"email\":\"x1@example.com\"}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"email\":[\"z\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"email\":[\"x1@example.com\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 1U);

  /* Removing the phone provider frees the number for another account. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"x4\",\"phoneNumber\":\"+15555550170\"}") == 400U);
  CHECK(mauth_has(m, "PHONE_NUMBER_EXISTS"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"x2\",\"deleteProvider\":[\"phone\"]}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+15555550170\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"x3\",\"phoneNumber\":\"+15555550170\"}") == 200U);

  /* An account without an address, updated, is found under no address. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"x2\",\"displayName\":\"Ex\"}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode", "{\"requestType\":\"VERIFY_EMAIL\",\"email\":\"\"}") == 400U);
  CHECK(mauth_has(m, "USER_NOT_FOUND"));

  /* Improved email privacy: a session's address change is refused, as OPERATION_NOT_ALLOWED when the value
     holds an `@` (a lone one included) and as INVALID_EMAIL otherwise. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
  static char tok[4096], body[4600];
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  CHECK(mauth_req(m, false, "PATCH", "/emulator/v1/projects/p1/config",
                  "{\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":true}}") == 200U);
  static const struct {
    const char *email;
    const char *error;
  } kPrivacy[] = {
      {"@", "OPERATION_NOT_ALLOWED"},
      {"a@b.example", "OPERATION_NOT_ALLOWED"},
      {"", "INVALID_EMAIL"},
      {"a", "INVALID_EMAIL"},
  };
  for (size_t i = 0U; i < sizeof(kPrivacy) / sizeof(kPrivacy[0]); i++) {
    snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"email\":\"%s\"}", tok, kPrivacy[i].email);
    CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", body) == 400U);
    CHECK(mauth_has(m, kPrivacy[i].error));
  }
  /* The administrator's change stays. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"x2\",\"email\":\"x2@example.com\"}") == 200U);
  mauth_close(m);
}

/* An assertion's address of one character is an address (the reference keeps any `email` claim): an account
   without one takes it, with its index and on the identity, and an account holding it unverified becomes
   verified; with and without a second factor. */
static FEMU_TEST_NOINLINE void test_mut_auth_idp_short_email(void) {
  for (int with_mfa = 0; with_mfa < 2; with_mfa++) {
    mauth_t *m = mauth_open();
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                    "{\"users\":[{\"localId\":\"s1\",\"providerUserInfo\":[{\"providerId\":\"google.com\",\"rawId\":\"g-s1\"}]},"
                    "{\"localId\":\"s2\",\"providerUserInfo\":[{\"providerId\":\"google.com\",\"rawId\":\"g-s2\"}]}]}") == 200U);
    CHECK(!mauth_has(m, "\"error\""));
    /* s2 holds the one-character address "r", unverified. */
    char code[128], req[256];
    CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                    "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"localId\":\"s2\",\"newEmail\":\"r\",\"returnOobLink\":true}") ==
          200U);
    CHECK(mauth_field(m, "oobCode", code, sizeof(code)));
    snprintf(req, sizeof(req), "{\"oobCode\":\"%s\"}", code);
    CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", req) == 200U);
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"s2\",\"emailVerified\":false}") == 200U);
    mauth_lookup(m, "s2");
    CHECK(mauth_user_str_is(m, -1, "email", "r") && !mauth_user_verified(m));
    if (with_mfa) {
      CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                      "{\"localId\":\"s1\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550175\"}]}}") == 200U);
      CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                      "{\"localId\":\"s2\",\"mfa\":{\"enrollments\":[{\"phoneInfo\":\"+15555550176\"}]}}") == 200U);
    }

    CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-s1\",\"email\":\"q\",\"email_verified\":true}", "") == 200U);
    CHECK(mauth_has(m, "\"localId\":\"s1\""));
    if (with_mfa) {
      CHECK(mauth_has(m, "mfaPendingCredential"));
      CHECK(mauth_has(m, "\"emailVerified\":true"));
      mauth_finish_phone_mfa(m);
    }
    {
      /* The session's token names the address, the provider and the second factor. */
      static char tok[4096];
      CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
      const char *claims = al_token_claims(&m->arena, tok);
      CHECK(strstr(claims, "\"email\":\"q\",\"email_verified\":true") != NULL);
      CHECK(strstr(claims, "\"sign_in_provider\":\"google.com\"") != NULL);
      CHECK((strstr(claims, "\"sign_in_second_factor\":\"phone\"") != NULL) == (with_mfa != 0));
      CHECK(strstr(claims, "\"phone_number\"") == NULL);
    }
    mauth_lookup(m, "s1");
    CHECK(mauth_user_str_is(m, -1, "email", "q") && mauth_user_verified(m));
    CHECK(mauth_user_str_is(m, 0, "email", "q"));
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"email\":[\"q\"]}") == 200U);
    CHECK(mauth_array_len(m, "users") == 1U && mauth_has(m, "\"localId\":\"s1\""));

    CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-s2\",\"email\":\"r\",\"email_verified\":true}", "") == 200U);
    CHECK(mauth_has(m, "\"localId\":\"s2\""));
    if (with_mfa) mauth_finish_phone_mfa(m);
    mauth_lookup(m, "s2");
    CHECK(mauth_user_str_is(m, -1, "email", "r") && mauth_user_verified(m));
    mauth_close(m);
  }
  /* A phone session's token names the number and no address. */
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendVerificationCode", "{\"phoneNumber\":\"+15555550177\"}") == 200U);
  char session[128], code[32], req[512];
  CHECK(mauth_field(m, "sessionInfo", session, sizeof(session)));
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/verificationCodes", "") == 200U);
  CHECK(mauth_field(m, "code", code, sizeof(code)));
  snprintf(req, sizeof(req), "{\"sessionInfo\":\"%s\",\"code\":\"%s\"}", session, code);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPhoneNumber", req) == 200U);
  static char tok[4096];
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  const char *claims = al_token_claims(&m->arena, tok);
  CHECK(strstr(claims, "\"phone_number\":\"+15555550177\"") != NULL);
  CHECK(strstr(claims, "\"sign_in_provider\":\"phone\"") != NULL);
  CHECK(strstr(claims, "\"email\"") == NULL);
  mauth_close(m);
}

/* Whether a callable takes the unsigned token with `payload` for project p1 (`femu_auth_verify_callable_token`). */
static bool mauth_callable(mauth_t *m, const char *payload) {
  femu_slice_t p64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr(payload), &m->arena, &p64) == FEMU_CRYPTO_OK);
  static char tok[4096];
  int n = snprintf(tok, sizeof(tok), "eyJhbGciOiJub25lIn0.%.*s.", (int)p64.len, (const char *)p64.ptr);
  CHECK(n > 0 && (size_t)n < sizeof(tok));
  femu_slice_t uid;
  femu_json_val_t claims;
  bool ok = femu_auth_verify_callable_token(&m->svc, femu_slice_from_cstr("p1"), femu_slice_from_cstr(tok), m->now, &m->arena,
                                            &uid, &claims);
  if (ok) CHECK(femu_slice_eq(uid, femu_slice_from_cstr("c1")));
  return ok;
}

/* A callable's ID token: this project's issuer and audience, no tenant, unexpired, issued and authenticated no
   later than now and no earlier than the account's `validSince`, for an enabled account. Each bound is checked
   on both sides (now is 1700003000; validSince 1700002000). */
static FEMU_TEST_NOINLINE void test_mut_auth_callable_token(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"c1\"},{\"localId\":\"c2\",\"disabled\":true}]}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"c1\",\"validSince\":\"1700002000\"}") ==
        200U);
#define MAUTH_CT(iss, aud, extra, exp, iat, at)                                                                       \
  "{\"iss\":\"https://securetoken.google.com/" iss "\",\"aud\":\"" aud "\",\"sub\":\"c1\",\"exp\":" exp ",\"iat\":" iat \
  ",\"auth_time\":" at extra "}"
  static const struct {
    const char *payload;
    bool ok;
  } kTokens[] = {
      {MAUTH_CT("p1", "p1", "", "1700003001", "1700003000", "1700003000"), true},
      {MAUTH_CT("p1", "p1", "", "1700003000", "1700002500", "1700002500"), false},
      {MAUTH_CT("p1", "p1", "", "1700002999", "1700002500", "1700002500"), false},
      {MAUTH_CT("p1", "p1", "", "1700003001", "1700003001", "1700002500"), false},
      {MAUTH_CT("p1", "p1", "", "1700003001", "1700002500", "1700003001"), false},
      {MAUTH_CT("p1", "p1", "", "1700003001", "1700002500", "1700002000"), true},
      {MAUTH_CT("p1", "p1", "", "1700003001", "1700002500", "1700001999"), false},
      /* Another project's issuer of the same length, or an audience that is not this project. */
      {MAUTH_CT("p2", "p1", "", "1700003001", "1700002500", "1700002500"), false},
      {MAUTH_CT("p1", "p2", "", "1700003001", "1700002500", "1700002500"), false},
      {MAUTH_CT("p1x", "p1", "", "1700003001", "1700002500", "1700002500"), false},
      /* A tenant's token is not a project's; a `firebase` member without a tenant is fine. */
      {MAUTH_CT("p1", "p1", ",\"firebase\":{\"tenant\":\"t1\"}", "1700003001", "1700002500", "1700002500"), false},
      {MAUTH_CT("p1", "p1", ",\"firebase\":{\"sign_in_provider\":\"password\"}", "1700003001", "1700002500", "1700002500"),
       true},
      {MAUTH_CT("p1", "p1", ",\"firebase\":\"t1\"", "1700003001", "1700002500", "1700002500"), true},
  };
#undef MAUTH_CT
  for (size_t i = 0U; i < sizeof(kTokens) / sizeof(kTokens[0]); i++) {
    if (mauth_callable(m, kTokens[i].payload) != kTokens[i].ok) {
      fprintf(stderr, "callable token #%zu: %s\n", i, kTokens[i].payload);
      CHECK(false);
    }
  }
  /* A disabled or unknown account's token is refused. */
  {
    femu_slice_t uid;
    femu_json_val_t claims;
    static const char *const kOthers[] = {
        "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"c2\",\"exp\":1700003001,\"iat\":1700002500,"
        "\"auth_time\":1700002500}",
        "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"c9\",\"exp\":1700003001,\"iat\":1700002500,"
        "\"auth_time\":1700002500}",
    };
    for (size_t i = 0U; i < 2U; i++) {
      femu_slice_t p64;
      CHECK(femu_base64url_encode(femu_slice_from_cstr(kOthers[i]), &m->arena, &p64) == FEMU_CRYPTO_OK);
      char tok[1024];
      snprintf(tok, sizeof(tok), "eyJhbGciOiJub25lIn0.%.*s.", (int)p64.len, (const char *)p64.ptr);
      CHECK(!femu_auth_verify_callable_token(&m->svc, femu_slice_from_cstr("p1"), femu_slice_from_cstr(tok), m->now, &m->arena,
                                             &uid, &claims));
    }
  }
  mauth_close(m);
}

/* Starts a TOTP enrollment for the session `tok`: the secret and the session into `secret` and `session`. */
static void mauth_totp_start(mauth_t *m, const char *tok, char *secret, size_t secret_cap, char *session, size_t session_cap) {
  static char req[4600];
  snprintf(req, sizeof(req), "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", tok);
  CHECK(mauth_req(m, false, "POST", "/v2/accounts/mfaEnrollment:start", req) == 200U);
  CHECK(mauth_field(m, "sharedSecretKey", secret, secret_cap));
  CHECK(mauth_field(m, "sessionInfo", session, session_cap));
}

/* An account's TOTP enrollment sessions are kept side by side: three started, each listed, and the middle one
   still finalizes after a later one was started; a finalized session is gone, the others stay. */
static FEMU_TEST_NOINLINE void test_mut_auth_totp_sessions(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"tt\",\"email\":\"tt@example.com\",\"emailVerified\":true}]}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"tt\",\"password\":\"password123\"}") == 200U);
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  CHECK(mauth_req_h(m, "PATCH", "/v2/projects/p1/config", "updateMask=mfa", &admin_h, 1U,
                    "{\"mfa\":{\"state\":\"ENABLED\",\"providerConfigs\":[{\"state\":\"ENABLED\","
                    "\"totpProviderConfig\":{\"adjacentIntervals\":1}}]}}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPassword",
                  "{\"email\":\"tt@example.com\",\"password\":\"password123\"}") == 200U);
  static char tok[4096], req[4800];
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  static char secret[3][64], session[3][96];
  for (int i = 0; i < 3; i++) mauth_totp_start(m, tok, secret[i], sizeof(secret[i]), session[i], sizeof(session[i]));
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/totpCodes", "") == 200U);
  CHECK(mauth_array_len(m, "totpCodes") == 3U);
  int64_t now_sec = 1700003000LL;
  for (int i = 0; i < 3; i++) CHECK(mauth_has(m, mf_totp_code(secret[i], now_sec)));

  /* The middle session finalizes with its own code. */
  snprintf(req, sizeof(req),
           "{\"idToken\":\"%s\",\"totpVerificationInfo\":{\"sessionInfo\":\"%s\",\"verificationCode\":\"%s\"}}", tok,
           session[1], mf_totp_code(secret[1], now_sec));
  CHECK(mauth_req(m, false, "POST", "/v2/accounts/mfaEnrollment:finalize", req) == 200U);
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  /* It is spent; the first and the last are still pending. */
  CHECK(mauth_req(m, false, "POST", "/v2/accounts/mfaEnrollment:finalize", req) == 400U);
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/totpCodes", "") == 200U);
  CHECK(mauth_has(m, mf_totp_code(secret[0], now_sec)) && mauth_has(m, mf_totp_code(secret[2], now_sec)));
  CHECK(mauth_has(m, "\"pendingEnrollment\":true"));
  mauth_lookup(m, "tt");
  CHECK(mauth_has(m, "totpInfo"));
  mauth_close(m);
}

/* The administrator's project configuration (`PATCH v2/projects/{p}/config`): the body is a JSON object (an empty
   one may be omitted), `signIn` holds only its known member, and `updateMask` names known fields, each a
   non-empty dotted path. */
static FEMU_TEST_NOINLINE void test_mut_auth_project_config(void) {
  mauth_t *m = mauth_open();
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  static const struct {
    const char *query;
    const char *body;
    uint16_t status;
  } kPatches[] = {
      {"", "", 200U},
      {"", "x", 400U},
      {"", "{}", 200U},
      {"", "{\"signIn\":{\"allowDuplicateEmails\":true}}", 200U},
      {"", "{\"signIn\":{\"allowDuplicateEmails\":true,\"bogus\":1}}", 400U},
      {"updateMask=signIn", "{\"signIn\":{\"allowDuplicateEmails\":false}}", 200U},
      {"updateMask=signIn.allowDuplicateEmails", "{\"signIn\":{\"allowDuplicateEmails\":false}}", 200U},
      {"updateMask=signIn,signIn", "{\"signIn\":{\"allowDuplicateEmails\":false}}", 200U},
      /* An unknown field in the mask is dropped (`known_writable_path`), so nothing is written. */
      {"updateMask=x", "{\"signIn\":{\"allowDuplicateEmails\":true}}", 200U},
      {"updateMask=signIn,", "{\"signIn\":{\"allowDuplicateEmails\":true}}", 400U},
      {"updateMask=,signIn", "{\"signIn\":{\"allowDuplicateEmails\":true}}", 400U},
      {"updateMask=signIn.", "{\"signIn\":{\"allowDuplicateEmails\":true}}", 400U},
      {"updateMask=.signIn", "{\"signIn\":{\"allowDuplicateEmails\":true}}", 400U},
      {"updateMask=signIn&updateMask=signIn", "{\"signIn\":{\"allowDuplicateEmails\":true}}", 400U},
  };
  for (size_t i = 0U; i < sizeof(kPatches) / sizeof(kPatches[0]); i++) {
    uint16_t st = mauth_req_h(m, "PATCH", "/v2/projects/p1/config", kPatches[i].query, &admin_h, 1U, kPatches[i].body);
    if (st != kPatches[i].status) {
      fprintf(stderr, "config PATCH ?%s %s: %u %s\n", kPatches[i].query, kPatches[i].body, (unsigned)st, m->body);
      CHECK(false);
    }
  }
  /* The refused patches changed nothing: the last accepted one left duplicates off. */
  CHECK(mauth_req_h(m, "GET", "/v2/projects/p1/config", "", &admin_h, 1U, "") == 200U);
  CHECK(mauth_has(m, "\"allowDuplicateEmails\":false"));

  /* A letter-coded number in lower case is read on the keypad too. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"kp\",\"phoneNumber\":\"+1555555calz\"}") == 200U);
  mauth_lookup(m, "kp");
  CHECK(mauth_user_str_is(m, -1, "phoneNumber", "+15555552259"));
  mauth_close(m);
}

/* The administrator's project account routes, in both spellings: a one-character project is a project, an empty
   one is no route (nothing is created); and `queryAccounts`' expression clauses. */
static FEMU_TEST_NOINLINE void test_mut_auth_project_account_routes(void) {
  mauth_t *m = mauth_open();
  static const struct {
    const char *path;
    const char *body;
    bool routed;
  } kRoutes[] = {
      {"/v1/projects/p/accounts", "{\"localId\":\"r1\"}", true},
      {"/identitytoolkit.googleapis.com/v1/projects/p/accounts", "{\"localId\":\"r2\"}", true},
      {"/v1/projects//accounts", "{\"localId\":\"r3\"}", false},
      {"/identitytoolkit.googleapis.com/v1/projects//accounts", "{\"localId\":\"r4\"}", false},
      {"/v1/projects/p:queryAccounts", "{}", true},
      {"/identitytoolkit.googleapis.com/v1/projects/p:queryAccounts", "{}", true},
      {"/v1/projects/:queryAccounts", "{}", false},
      {"/identitytoolkit.googleapis.com/v1/projects/:queryAccounts", "{}", false},
  };
  for (size_t i = 0U; i < sizeof(kRoutes) / sizeof(kRoutes[0]); i++) {
    uint16_t st = mauth_req(m, true, "POST", kRoutes[i].path, kRoutes[i].body);
    if ((st == 200U) != kRoutes[i].routed) {
      fprintf(stderr, "route %s: %u %s\n", kRoutes[i].path, (unsigned)st, m->body);
      CHECK(false);
    }
  }
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"localId\":[\"r1\",\"r2\",\"r3\",\"r4\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 2U && !mauth_has(m, "\"r3\"") && !mauth_has(m, "\"r4\""));

  /* Expression clauses: an empty list or an empty clause value matches everyone; a one-character value is a
     value to match. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"k\",\"phoneNumber\":\"+15555550180\"},{\"localId\":\"q2\",\"email\":\"q2@example.com\"}]}") ==
        200U);
  char code[128], req[256];
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"localId\":\"q2\",\"newEmail\":\"q\",\"returnOobLink\":true}") ==
        200U);
  CHECK(mauth_field(m, "oobCode", code, sizeof(code)));
  snprintf(req, sizeof(req), "{\"oobCode\":\"%s\"}", code);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", req) == 200U);
  static const struct {
    const char *expr;
    size_t count;
  } kExpr[] = {
      {"[]", 4U},
      {"[{\"email\":\"\"}]", 4U},
      {"[{\"phoneNumber\":\"\"}]", 4U},
      {"[{\"userId\":\"\"}]", 4U},
      {"[{\"email\":\"q\"}]", 1U},
      {"[{\"email\":\"z\"}]", 0U},
      {"[{\"phoneNumber\":\"5\"}]", 0U},
      {"[{\"phoneNumber\":\"+15555550180\"}]", 1U},
      {"[{\"userId\":\"k\"}]", 1U},
      {"[{\"userId\":\"z\"}]", 0U},
  };
  femu_profile_set(&m->svc.profile, FEMU_PROFILE_STRICT);
  for (size_t i = 0U; i < sizeof(kExpr) / sizeof(kExpr[0]); i++) {
    snprintf(req, sizeof(req), "{\"expression\":%s}", kExpr[i].expr);
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:query", req) == 200U);
    size_t got = mauth_array_len(m, "userInfo");
    if (got == SIZE_MAX) got = 0U;
    if (got != kExpr[i].count) {
      fprintf(stderr, "expression %s: %zu %s\n", kExpr[i].expr, got, m->body);
      CHECK(false);
    }
  }
  mauth_close(m);
}

/* `accounts:signUp` takes `localId` from the administrator only (reference `sign_up`: any non-null `localId` is
   `UNEXPECTED_PARAMETER : User ID` on the end-user route, checked before anything else); a refused request
   creates no account. A null `localId` is no parameter. */
static FEMU_TEST_NOINLINE void test_mut_auth_sign_up_local_id(void) {
  mauth_t *m = mauth_open();
  static const char *const kRefused[] = {
      "{\"localId\":\"chosen\"}",
      "{\"localId\":\"chosen\",\"email\":\"chosen@example.com\",\"password\":\"password123\"}",
      "{\"localId\":\"\"}",
      "{\"localId\":7}",
      "{\"localId\":\"chosen\",\"email\":\"\"}",
      "{\"localId\":\"chosen\",\"idToken\":\"x\"}",
      "{\"localId\":\"a\\u0000b\"}",
  };
  for (size_t i = 0U; i < sizeof(kRefused) / sizeof(kRefused[0]); i++) {
    uint16_t st = mauth_req(m, false, "POST", "/v1/accounts:signUp", kRefused[i]);
    if (st != 400U || !mauth_has(m, "UNEXPECTED_PARAMETER : User ID")) {
      fprintf(stderr, "signUp %s: %u %s\n", kRefused[i], (unsigned)st, m->body);
      CHECK(false);
    }
  }
  /* Nothing was created: not the chosen uid, not its address, and no account at all. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"localId\":[\"chosen\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"email\":[\"chosen@example.com\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", "maxResults=10", &admin_h, 1U, "") == 200U);
  CHECK(!mauth_has(m, "\"localId\""));

  /* A null `localId` is none: an anonymous account with a generated uid. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{\"localId\":null}") == 200U);
  CHECK(!mauth_has(m, "\"localId\":\"chosen\""));

  /* The administrator chooses the uid. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp",
                  "{\"localId\":\"chosen\",\"email\":\"chosen@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(mauth_has(m, "\"localId\":\"chosen\""));
  mauth_lookup(m, "chosen");
  CHECK(mauth_user_str_is(m, -1, "email", "chosen@example.com"));
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp", "{\"localId\":\"chosen2\"}") == 200U);
  mauth_lookup(m, "chosen2");
  mauth_close(m);
}

/* `accounts:update` sets `phoneNumber` (reference `parse_update`): normalized (separators dropped, letters as
   keypad digits), refused as INVALID_PHONE_NUMBER when it is no E.164 number, refused as PHONE_NUMBER_EXISTS
   when another account holds it, and the phone index follows the change. A null one keeps the number; another
   type is an INVALID_ARGUMENT; `deleteProvider: ["phone"]` wins over a number in the same request. */
static FEMU_TEST_NOINLINE void test_mut_auth_update_phone(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate",
                  "{\"users\":[{\"localId\":\"p1u\"},{\"localId\":\"p2u\",\"phoneNumber\":\"+15555550199\"}]}") == 200U);

  /* Set by the administrator, normalized; found under the normalized number only. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"p1u\",\"phoneNumber\":\"+1 (555) 555-01.7/0\"}") == 200U);
  mauth_lookup(m, "p1u");
  CHECK(mauth_user_str_is(m, -1, "phoneNumber", "+15555550170"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+15555550170\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 1U && mauth_has(m, "\"localId\":\"p1u\""));
  /* Letters are their keypad digits. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"p1u\",\"phoneNumber\":\"+1555FLOWERS\"}") == 200U);
  mauth_lookup(m, "p1u");
  CHECK(mauth_user_str_is(m, -1, "phoneNumber", "+15553569377"));
  /* The old number is freed: no account under it, and another account may take it. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+15555550170\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"p3u\",\"phoneNumber\":\"+15555550170\"}") == 200U);
  /* The new number is held: a creation with it is refused. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"p4u\",\"phoneNumber\":\"+15553569377\"}") == 400U);
  CHECK(mauth_has(m, "PHONE_NUMBER_EXISTS"));
  /* Setting the account's own number again is no conflict. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"p1u\",\"phoneNumber\":\"+15553569377\"}") == 200U);

  /* Another account's number is PHONE_NUMBER_EXISTS, and nothing of the request is applied. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"p1u\",\"phoneNumber\":\"+15555550199\",\"displayName\":\"Changed\"}") == 400U);
  CHECK(mauth_has(m, "PHONE_NUMBER_EXISTS"));
  mauth_lookup(m, "p1u");
  CHECK(mauth_user_str_is(m, -1, "phoneNumber", "+15553569377"));
  CHECK(!mauth_has(m, "Changed"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+15555550199\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 1U && mauth_has(m, "\"localId\":\"p2u\""));

  /* Not a number: refused, the stored one kept. Control characters, NUL and an over-long value included. */
  static const char *const kInvalid[] = {
      "\"\"",          "\"15555550123\"",       "\"+\"",           "\"+0555550123\"",    "\"+123456\"",
      "\"+1234567890123456\"", "\"+1555555#0123\"", "\"+1555\\u0000550123\"", "\"+1555\\u001f550123\"",
      "\"+15555550123\\n\"", "\"+1555555012300000000000000000000000000000000000000000000000000000000000000000\"",
  };
  char body[512];
  for (size_t i = 0U; i < sizeof(kInvalid) / sizeof(kInvalid[0]); i++) {
    snprintf(body, sizeof(body), "{\"localId\":\"p1u\",\"phoneNumber\":%s}", kInvalid[i]);
    uint16_t st = mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", body);
    if (st != 400U || !mauth_has(m, "INVALID_PHONE_NUMBER")) {
      fprintf(stderr, "update phone %s: %u %s\n", kInvalid[i], (unsigned)st, m->body);
      CHECK(false);
    }
  }
  /* Seven and fifteen digits are numbers. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"p1u\",\"phoneNumber\":\"+1234567\"}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"p1u\",\"phoneNumber\":\"+123456789012345\"}") == 200U);
  mauth_lookup(m, "p1u");
  CHECK(mauth_user_str_is(m, -1, "phoneNumber", "+123456789012345"));
  /* Another type is a type error; null keeps the number. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"p1u\",\"phoneNumber\":15555550123}") == 400U);
  CHECK(mauth_has(m, "INVALID_ARGUMENT : phoneNumber must be a string"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"p1u\",\"phoneNumber\":null}") == 200U);
  mauth_lookup(m, "p1u");
  CHECK(mauth_user_str_is(m, -1, "phoneNumber", "+123456789012345"));

  /* `deleteProvider: ["phone"]` in the same request clears it, even past another account's number. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"p1u\",\"phoneNumber\":\"+15555550199\",\"deleteProvider\":[\"phone\"]}") == 200U);
  mauth_lookup(m, "p1u");
  CHECK(!mauth_has(m, "\"phoneNumber\""));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+123456789012345\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 0U);

  /* The account's own session sets its number too (the reference's update takes it on either route). */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
  static char tok[4096], sbody[4600], suid[128];
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  CHECK(mauth_field(m, "localId", suid, sizeof(suid)));
  snprintf(sbody, sizeof(sbody), "{\"idToken\":\"%s\",\"phoneNumber\":\"+15555550188\"}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", sbody) == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", "{\"phoneNumber\":[\"+15555550188\"]}") == 200U);
  CHECK(mauth_array_len(m, "users") == 1U && mauth_has(m, suid));
  snprintf(sbody, sizeof(sbody), "{\"idToken\":\"%s\",\"phoneNumber\":\"+15555550199\"}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", sbody) == 400U);
  CHECK(mauth_has(m, "PHONE_NUMBER_EXISTS"));
  snprintf(sbody, sizeof(sbody), "{\"idToken\":\"%s\",\"phoneNumber\":\"+0555\"}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", sbody) == 400U);
  CHECK(mauth_has(m, "INVALID_PHONE_NUMBER"));
  mauth_close(m);
}

/* PASSWORD_RESET reads `email` as present when it is a string (reference `send_oob_code`): only an absent,
   null or non-string one is MISSING_EMAIL. The empty address is looked up like any other: no account has it,
   so it is EMAIL_NOT_FOUND, or under improved email privacy the answer as if a mail had been sent, with no
   code created. */
static FEMU_TEST_NOINLINE void test_mut_auth_password_reset_email(void) {
  mauth_t *m = mauth_open();
  /* An account without an address, so "no address" is in the store; an update of it (by the administrator and
     by its session) indexes no empty address. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{}") == 200U);
  static char anon_uid[128], anon_tok[4096], upd[4600];
  CHECK(mauth_field(m, "localId", anon_uid, sizeof(anon_uid)));
  CHECK(mauth_field(m, "idToken", anon_tok, sizeof(anon_tok)));
  snprintf(upd, sizeof(upd), "{\"localId\":\"%s\",\"displayName\":\"Anon\"}", anon_uid);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", upd) == 200U);
  snprintf(upd, sizeof(upd), "{\"idToken\":\"%s\",\"photoUrl\":\"https://example.com/a.png\"}", anon_tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", upd) == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp",
                  "{\"localId\":\"pr1\",\"email\":\"pr1@example.com\",\"password\":\"password123\"}") == 200U);
  static const char *const kMissing[] = {
      "{\"requestType\":\"PASSWORD_RESET\"}",
      "{\"requestType\":\"PASSWORD_RESET\",\"email\":null}",
      "{\"requestType\":\"PASSWORD_RESET\",\"email\":7}",
      "{\"requestType\":\"PASSWORD_RESET\",\"email\":[\"pr1@example.com\"]}",
  };
  for (int admin = 0; admin < 2; admin++) {
    for (size_t i = 0U; i < sizeof(kMissing) / sizeof(kMissing[0]); i++) {
      CHECK(mauth_req(m, admin != 0, "POST", "/v1/accounts:sendOobCode", kMissing[i]) == 400U);
      CHECK(mauth_has(m, "MISSING_EMAIL"));
    }
    CHECK(mauth_req(m, admin != 0, "POST", "/v1/accounts:sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"\"}") ==
          400U);
    CHECK(mauth_has(m, "EMAIL_NOT_FOUND") && !mauth_has(m, "MISSING_EMAIL"));
    CHECK(mauth_req(m, admin != 0, "POST", "/v1/accounts:sendOobCode",
                    "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"nobody@example.com\"}") == 400U);
    CHECK(mauth_has(m, "EMAIL_NOT_FOUND"));
  }
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/oobCodes", "") == 200U);
  CHECK(mauth_array_len(m, "oobCodes") == 0U);
  /* A known address still gets its code. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"pr1@example.com\"}") == 200U);
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/oobCodes", "") == 200U);
  CHECK(mauth_array_len(m, "oobCodes") == 1U);

  /* Improved email privacy: the empty address is answered as hidden, and no code is created. */
  CHECK(mauth_req(m, false, "PATCH", "/emulator/v1/projects/p1/config",
                  "{\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":true}}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"\"}") == 200U);
  CHECK(mauth_has(m, "\"kind\":\"identitytoolkit#GetOobConfirmationCodeResponse\",\"email\":\"\"}"));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode", "{\"requestType\":\"PASSWORD_RESET\"}") == 400U);
  CHECK(mauth_has(m, "MISSING_EMAIL"));
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/oobCodes", "") == 200U);
  CHECK(mauth_array_len(m, "oobCodes") == 1U);
  mauth_close(m);
}

/* The number of accounts the administrator's lookup finds under `member` = `value`. */
static size_t mauth_count_under(mauth_t *m, const char *member, const char *value) {
  char req[512];
  snprintf(req, sizeof(req), "{\"%s\":[\"%s\"]}", member, value);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:lookup", req) == 200U);
  return mauth_array_len(m, "users");
}

/* A phone session for `phone` (sendVerificationCode, then signInWithPhoneNumber with the emulator's code), with
   `id_token` naming a session to link the number to, or empty for none. Answers the status. */
static uint16_t mauth_phone_sign_in(mauth_t *m, const char *phone, const char *id_token) {
  static char req[6144], session[128], code[32];
  snprintf(req, sizeof(req), "{\"phoneNumber\":\"%s\"}", phone);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendVerificationCode", req) == 200U);
  CHECK(mauth_field(m, "sessionInfo", session, sizeof(session)));
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/verificationCodes", "") == 200U);
  const char *last = NULL;
  for (const char *p = m->body; (p = strstr(p, "{\"phoneNumber\":")) != NULL; p++) last = p;
  CHECK(last != NULL && m6_json_extract_string_field(last, "code", code, sizeof(code)));
  if (id_token[0] != '\0') {
    snprintf(req, sizeof(req), "{\"sessionInfo\":\"%s\",\"code\":\"%s\",\"idToken\":\"%s\"}", session, code, id_token);
  } else {
    snprintf(req, sizeof(req), "{\"sessionInfo\":\"%s\",\"code\":\"%s\"}", session, code);
  }
  return mauth_req(m, false, "POST", "/v1/accounts:signInWithPhoneNumber", req);
}

/* Account creation and sign-in answers and indexes of the dispatcher: the administrator's chosen uid (the empty
   one is none), a one-character password, the stored display name, an upgrade that frees the old address, the
   password sign-in's `profilePicture`, createAuthUri's methods, an identity sign-in's address and its session
   token (any non-null `idToken` names a session, reference `sign_in_with_idp`), and the indexes a deletion, an
   address change code and a phone link keep. */
static FEMU_TEST_NOINLINE void test_mut_auth_dispatch_answers(void) {
  mauth_t *m = mauth_open();
  static char tok[4096], body[6144], uid[128];

  /* The administrator's empty `localId` is none: a generated uid. A one-character one is taken. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp", "{\"localId\":\"\"}") == 200U);
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)) && uid[0] != '\0');
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp", "{\"localId\":\"a\"}") == 200U);
  CHECK(mauth_has(m, "\"localId\":\"a\""));
  mauth_lookup(m, "a");

  /* A one-character password (the administrator's) is a password. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp",
                  "{\"localId\":\"short\",\"email\":\"short@example.com\",\"password\":\"x\"}") == 200U);
  mauth_lookup(m, "short");
  CHECK(mauth_has(m, "\"passwordUpdatedAt\""));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPassword", "{\"email\":\"short@example.com\",\"password\":\"x\"}") ==
        200U);

  /* An end user's display name is stored. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp",
                  "{\"email\":\"named@example.com\",\"password\":\"password123\",\"displayName\":\"Ann\"}") == 200U);
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  mauth_lookup(m, uid);
  CHECK(mauth_user_str_is(m, -1, "displayName", "Ann"));

  /* Password sign-in answers `profilePicture` only for an account with a photo. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPassword",
                  "{\"email\":\"named@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(!mauth_has(m, "profilePicture"));
  snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"photoUrl\":\"https://example.com/ann.png\"}", uid);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", body) == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPassword",
                  "{\"email\":\"named@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(mauth_has(m, "\"profilePicture\":\"https://example.com/ann.png\""));

  /* An identity sign-in with an address answers it; one without answers none. */
  CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-old\",\"email\":\"old@example.com\",\"email_verified\":true}", "") == 200U);
  CHECK(mauth_has(m, "\"email\":\"old@example.com\"") && mauth_has(m, "\"emailVerified\":true"));
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-none\"}", "") == 200U);
  CHECK(!mauth_has(m, "\"email\"") && !mauth_has(m, "emailVerified"));

  /* createAuthUri: "password" only for an account with one; the identity account lists its provider. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:createAuthUri",
                  "{\"identifier\":\"named@example.com\",\"continueUri\":\"http://localhost/\"}") == 200U);
  CHECK(mauth_has(m, "\"signinMethods\":[\"password\"]"));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:createAuthUri",
                  "{\"identifier\":\"old@example.com\",\"continueUri\":\"http://localhost/\"}") == 200U);
  CHECK(mauth_has(m, "\"signinMethods\":[\"google.com\"]"));

  /* Upgrading the identity account to a password one with another address frees the old address. */
  snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"email\":\"new@example.com\",\"password\":\"password123\"}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", body) == 200U);
  CHECK(mauth_count_under(m, "email", "old@example.com") == 0U);
  CHECK(mauth_count_under(m, "email", "new@example.com") == 1U && mauth_has(m, uid));

  /* signInWithIdp with an `idToken` that is no session (empty, or not a string) is refused, and creates no
     account; a null one is none. */
  static const char *const kNoSession[] = {"\"idToken\":\"\"", "\"idToken\":7", "\"idToken\":\"x\""};
  for (size_t i = 0U; i < sizeof(kNoSession) / sizeof(kNoSession[0]); i++) {
    uint16_t st = mauth_idp(m, "google.com", "{\"sub\":\"g-empty-session\"}", kNoSession[i]);
    if (st != 400U || !mauth_has(m, "INVALID_ID_TOKEN")) {
      fprintf(stderr, "signInWithIdp %s: %u %s\n", kNoSession[i], (unsigned)st, m->body);
      CHECK(false);
    }
  }
  CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-null-session\"}", "\"idToken\":null") == 200U);
  CHECK(mauth_has(m, "\"isNewUser\":true"));
  CHECK(mauth_idp(m, "google.com", "{\"sub\":\"g-empty-session\"}", "") == 200U);
  CHECK(mauth_has(m, "\"isNewUser\":true"));

  /* Deleting an account frees its number. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"ph1\",\"phoneNumber\":\"+15555550111\"}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:delete", "{\"localId\":\"ph1\"}") == 200U);
  CHECK(mauth_count_under(m, "phoneNumber", "+15555550111") == 0U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts", "{\"localId\":\"ph2\",\"phoneNumber\":\"+15555550111\"}") == 200U);

  /* A phone session moved to another number by a phone link frees the old one. */
  CHECK(mauth_phone_sign_in(m, "+15555550121", "") == 200U);
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  CHECK(mauth_phone_sign_in(m, "+15555550122", tok) == 200U);
  CHECK(mauth_count_under(m, "phoneNumber", "+15555550121") == 0U);
  CHECK(mauth_count_under(m, "phoneNumber", "+15555550122") == 1U && mauth_has(m, uid));

  /* An address change code applied to an account with an address frees the old one and indexes the new; its
     inspection names the new address, a reset code's names none. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp",
                  "{\"localId\":\"chg\",\"email\":\"chg-a@example.com\",\"password\":\"password123\"}") == 200U);
  char code[128];
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"VERIFY_AND_CHANGE_EMAIL\",\"localId\":\"chg\",\"newEmail\":\"chg-b@example.com\","
                  "\"returnOobLink\":true}") == 200U);
  CHECK(mauth_field(m, "oobCode", code, sizeof(code)));
  snprintf(body, sizeof(body), "{\"oobCode\":\"%s\"}", code);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:resetPassword", body) == 200U);
  CHECK(mauth_has(m, "\"newEmail\":\"chg-b@example.com\""));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", body) == 200U);
  CHECK(mauth_count_under(m, "email", "chg-a@example.com") == 0U);
  CHECK(mauth_count_under(m, "email", "chg-b@example.com") == 1U && mauth_has(m, "\"localId\":\"chg\""));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:sendOobCode",
                  "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"chg-b@example.com\"}") == 200U);
  CHECK(mauth_req(m, false, "GET", "/emulator/v1/projects/p1/oobCodes", "") == 200U);
  const char *reset = strstr(m->body, "\"requestType\":\"PASSWORD_RESET\"");
  CHECK(reset != NULL);
  const char *reset_obj = reset;
  while (reset_obj > m->body && *reset_obj != '{') reset_obj--;
  CHECK(m6_json_extract_string_field(reset_obj, "oobCode", code, sizeof(code)));
  snprintf(body, sizeof(body), "{\"oobCode\":\"%s\"}", code);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:resetPassword", body) == 200U);
  CHECK(mauth_has(m, "PASSWORD_RESET") && !mauth_has(m, "newEmail"));

  /* A listing token past every account lists none. `~` sorts after every character of a uid this suite makes, the
   * generated ones included (62 alphanumerics drawn from a per-run secret, so `z` was passed by one in ~1 run of 62). */
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", "maxResults=10&nextPageToken=~", &admin_h, 1U, "") == 200U);
  CHECK(!mauth_has(m, "\"localId\""));
  mauth_close(m);
}

/* `accounts:update`'s `deleteAttribute` (reference `parse_update`): a list of strings naming DISPLAY_NAME,
   PHOTO_URL, PASSWORD, EMAIL or USER_ATTRIBUTE_NAME_UNSPECIFIED (nothing), on the administrator's route and the
   session's. EMAIL removes the address and frees its index; the administrator's removal keeps a true
   `emailVerified`, the session's clears it, and under improved email privacy the session may not remove it.
   PASSWORD removes the password. Another value is the proto enum refusal naming its index, a non-list or a
   non-string entry a type error; a refused request changes nothing. */
static FEMU_TEST_NOINLINE void test_mut_auth_update_delete_attribute(void) {
  mauth_t *m = mauth_open();
  static char body[6144], tok[4096];
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp",
                  "{\"localId\":\"da1\",\"email\":\"da1@example.com\",\"password\":\"password123\",\"displayName\":\"D\"}") ==
        200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"emailVerified\":true,\"photoUrl\":\"https://example.com/d.png\"}") == 200U);

  /* Refusals change nothing. */
  static const struct {
    const char *list;
    const char *error;
  } kRefused[] = {
      {"\"EMAIL\"", "INVALID_ARGUMENT : deleteAttribute must be an array"},
      {"null", "INVALID_ARGUMENT : deleteAttribute must be an array"},
      {"{}", "INVALID_ARGUMENT : deleteAttribute must be an array"},
      {"[\"EMAIL\",7]", "INVALID_ARGUMENT : deleteAttribute entries must be strings"},
      {"[null]", "INVALID_ARGUMENT : deleteAttribute entries must be strings"},
      {"[\"DISPLAY_NAME\",\"FOO\"]",
       "Invalid value at 'delete_attribute[1]' (type.googleapis.com/google.cloud.identitytoolkit.v1.SetAccountInfoRequest.UserAttributeName), \\\"FOO\\\""},
      {"[\"email\"]",
       "Invalid value at 'delete_attribute[0]' (type.googleapis.com/google.cloud.identitytoolkit.v1.SetAccountInfoRequest.UserAttributeName), \\\"email\\\""},
      {"[\"\"]",
       "Invalid value at 'delete_attribute[0]' (type.googleapis.com/google.cloud.identitytoolkit.v1.SetAccountInfoRequest.UserAttributeName), \\\"\\\""},
      {"[\"EMAIL\\u0000\"]",
       "Invalid value at 'delete_attribute[0]' (type.googleapis.com/google.cloud.identitytoolkit.v1.SetAccountInfoRequest.UserAttributeName), \\\"EMAIL\\\\0\\\""},
      {"[\"E F\\u001f\\t\\r\\u007f\"]",
       "Invalid value at 'delete_attribute[0]' (type.googleapis.com/google.cloud.identitytoolkit.v1.SetAccountInfoRequest.UserAttributeName), \\\"E F\\\\u{1f}\\\\t\\\\r\\\\u{7f}\\\""},
      {"[\"E\\u0001\\n\\\"\\\\\"]",
       "Invalid value at 'delete_attribute[0]' (type.googleapis.com/google.cloud.identitytoolkit.v1.SetAccountInfoRequest.UserAttributeName), \\\"E\\\\u{1}\\\\n\\\\\\\"\\\\\\\\\\\""},
  };
  for (size_t i = 0U; i < sizeof(kRefused) / sizeof(kRefused[0]); i++) {
    snprintf(body, sizeof(body), "{\"localId\":\"da1\",\"displayName\":\"Changed\",\"deleteAttribute\":%s}", kRefused[i].list);
    uint16_t st = mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", body);
    if (st != 400U || !mauth_has(m, kRefused[i].error)) {
      fprintf(stderr, "deleteAttribute %s: %u %s\n", kRefused[i].list, (unsigned)st, m->body);
      CHECK(false);
    }
  }
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"deleteAttribute\":[\"FOO\"]}") == 400U);
  CHECK(mauth_has(m, "\"fieldViolations\":[{\"field\":\"delete_attribute[0]\""));
  CHECK(mauth_has(m, "\"status\":\"INVALID_ARGUMENT\"") && mauth_has(m, "\"reason\":\"invalid\""));
  mauth_lookup(m, "da1");
  CHECK(mauth_user_str_is(m, -1, "displayName", "D") && mauth_user_str_is(m, -1, "email", "da1@example.com"));
  CHECK(mauth_has(m, "\"passwordHash\""));

  /* USER_ATTRIBUTE_NAME_UNSPECIFIED is nothing. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"deleteAttribute\":[\"USER_ATTRIBUTE_NAME_UNSPECIFIED\"]}") == 200U);
  mauth_lookup(m, "da1");
  CHECK(mauth_user_str_is(m, -1, "displayName", "D") && mauth_user_str_is(m, -1, "email", "da1@example.com"));

  /* The administrator's EMAIL: the address goes, its index with it, a true emailVerified stays. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"da1\",\"deleteAttribute\":[\"EMAIL\"]}") ==
        200U);
  CHECK(!mauth_has(m, "da1@example.com"));
  mauth_lookup(m, "da1");
  CHECK(!mauth_has(m, "\"email\"") && mauth_has(m, "\"emailVerified\":true"));
  CHECK(mauth_count_under(m, "email", "da1@example.com") == 0U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPassword",
                  "{\"email\":\"da1@example.com\",\"password\":\"password123\"}") == 400U);
  CHECK(mauth_has(m, "EMAIL_NOT_FOUND"));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{\"email\":\"da1@example.com\",\"password\":\"password123\"}") == 200U);

  /* PASSWORD: the password goes. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"email\":\"da1b@example.com\"}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"da1\",\"deleteAttribute\":[\"PASSWORD\"]}") ==
        200U);
  mauth_lookup(m, "da1");
  CHECK(!mauth_has(m, "\"passwordHash\"") && mauth_user_str_is(m, -1, "email", "da1b@example.com"));
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPassword",
                  "{\"email\":\"da1b@example.com\",\"password\":\"password123\"}") == 400U);
  /* A new password in the same request is set after the removal, so it stays. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"password\":\"another123\",\"deleteAttribute\":[\"PASSWORD\"]}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signInWithPassword",
                  "{\"email\":\"da1b@example.com\",\"password\":\"another123\"}") == 200U);

  /* An address set and removed in one request is set, then removed: neither it nor the old one stays indexed. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"email\":\"da1c@example.com\",\"deleteAttribute\":[\"EMAIL\",\"DISPLAY_NAME\"]}") == 200U);
  mauth_lookup(m, "da1");
  CHECK(!mauth_has(m, "\"email\"") && !mauth_has(m, "\"displayName\""));
  CHECK(mauth_count_under(m, "email", "da1b@example.com") == 0U);
  CHECK(mauth_count_under(m, "email", "da1c@example.com") == 0U);
  /* The request's emailVerified is applied after the removal. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"email\":\"da1d@example.com\",\"emailVerified\":true}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"emailVerified\":false,\"deleteAttribute\":[\"EMAIL\"]}") == 200U);
  mauth_lookup(m, "da1");
  CHECK(!mauth_has(m, "emailVerified"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update",
                  "{\"localId\":\"da1\",\"emailVerified\":true,\"deleteAttribute\":[\"EMAIL\"]}") == 200U);
  mauth_lookup(m, "da1");
  CHECK(mauth_has(m, "\"emailVerified\":true"));

  /* The session's EMAIL: the address goes and emailVerified with it. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{\"email\":\"da2@example.com\",\"password\":\"password123\"}") == 200U);
  char uid[128];
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"emailVerified\":true}", uid);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", body) == 200U);
  snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"deleteAttribute\":[\"PHOTO_URL\",\"FOO\"]}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", body) == 400U);
  CHECK(mauth_has(m, "delete_attribute[1]"));
  snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"deleteAttribute\":[\"EMAIL\"]}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", body) == 200U);
  mauth_lookup(m, uid);
  CHECK(!mauth_has(m, "\"email\"") && !mauth_has(m, "emailVerified"));
  CHECK(mauth_count_under(m, "email", "da2@example.com") == 0U);

  /* Improved email privacy: the session may not remove its address; the administrator may. */
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:signUp", "{\"email\":\"da3@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(mauth_field(m, "idToken", tok, sizeof(tok)));
  CHECK(mauth_field(m, "localId", uid, sizeof(uid)));
  CHECK(mauth_req(m, false, "PATCH", "/emulator/v1/projects/p1/config",
                  "{\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":true}}") == 200U);
  snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"deleteAttribute\":[\"EMAIL\"]}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", body) == 400U);
  CHECK(mauth_has(m, "OPERATION_NOT_ALLOWED : Please verify the new email before changing email."));
  CHECK(mauth_count_under(m, "email", "da3@example.com") == 1U);
  snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"deleteAttribute\":[\"DISPLAY_NAME\"]}", tok);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:update", body) == 200U);
  snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"deleteAttribute\":[\"EMAIL\"]}", uid);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", body) == 200U);
  CHECK(mauth_count_under(m, "email", "da3@example.com") == 0U);
  mauth_close(m);
}

/* The administrator's `accounts:signUp` with `password: ""` is refused as the reference `sign_up` refuses
   anyone's: MISSING_EMAIL without an address, MISSING_PASSWORD with one; nothing is created. */
static FEMU_TEST_NOINLINE void test_mut_auth_admin_sign_up_empty_password(void) {
  mauth_t *m = mauth_open();
  static const struct {
    const char *body;
    const char *error;
  } kRefused[] = {
      {"{\"localId\":\"ep1\",\"password\":\"\"}", "MISSING_EMAIL"},
      {"{\"localId\":\"ep1\",\"email\":\"\",\"password\":\"\"}", "MISSING_EMAIL"},
      {"{\"localId\":\"ep1\",\"email\":\"ep1@example.com\",\"password\":\"\"}", "MISSING_PASSWORD"},
      {"{\"password\":\"\"}", "MISSING_EMAIL"},
  };
  for (size_t i = 0U; i < sizeof(kRefused) / sizeof(kRefused[0]); i++) {
    for (int admin = 0; admin < 2; admin++) {
      uint16_t st = mauth_req(m, admin != 0, "POST", "/v1/accounts:signUp", kRefused[i].body);
      if (admin == 0 && strstr(kRefused[i].body, "localId") != NULL) continue;
      if (st != 400U || !mauth_has(m, kRefused[i].error)) {
        fprintf(stderr, "signUp (admin %d) %s: %u %s\n", admin, kRefused[i].body, (unsigned)st, m->body);
        CHECK(false);
      }
    }
  }
  CHECK(mauth_count_under(m, "localId", "ep1") == 0U);
  CHECK(mauth_count_under(m, "email", "ep1@example.com") == 0U);
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  CHECK(mauth_req_h(m, "GET", "/v1/projects/p1/accounts:batchGet", "maxResults=10", &admin_h, 1U, "") == 200U);
  CHECK(!mauth_has(m, "\"localId\""));
  /* A one-character password and an absent one stay the administrator's to give. */
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp", "{\"localId\":\"ep2\",\"email\":\"ep2@example.com\",\"password\":\"p\"}") ==
        200U);
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp", "{\"localId\":\"ep3\"}") == 200U);
  mauth_close(m);
}

/* The administrator's `validSince` as the number 0 leaves the account without the emulator's own `validSince`
   (reference `update`: `clear_emulator_valid_since`, the number 0 being false to JavaScript), so an ID token
   without `iat` is taken; as the string "0" it is copied over, and that token, issued at no time, is expired. */
static FEMU_TEST_NOINLINE void test_mut_auth_valid_since_zero(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp",
                  "{\"localId\":\"vs0\",\"email\":\"vs0@example.com\",\"password\":\"password123\"}") == 200U);
  femu_slice_t p64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"vs0\"}"),
                              &m->arena, &p64) == FEMU_CRYPTO_OK);
  static char body[1024];
  snprintf(body, sizeof(body), "{\"idToken\":\"eyJhbGciOiJub25lIn0.%.*s.\"}", (int)p64.len, (const char *)p64.ptr);

  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"vs0\",\"validSince\":\"0\"}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:lookup", body) == 400U);
  CHECK(mauth_has(m, "TOKEN_EXPIRED"));
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"vs0\",\"validSince\":0}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:lookup", body) == 200U);
  CHECK(mauth_has(m, "\"localId\":\"vs0\""));
  /* Any other number copies it over again. */
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"vs0\",\"validSince\":1}") == 200U);
  CHECK(mauth_req(m, false, "POST", "/v1/accounts:lookup", body) == 400U);
  CHECK(mauth_has(m, "TOKEN_EXPIRED"));
  mauth_close(m);
}

/* Verify that radix string literals (`0x`, `0o`, `0b`) in ID token `exp` claims round once with ties-to-even (matching `radix_to_f64`) instead of accumulating rounding error per digit, and that overflow/invalid inputs behave as specified. */
static FEMU_TEST_NOINLINE void test_mut_auth_radix_exp_rounding(void) {
  mauth_t *m = mauth_open();
  CHECK(mauth_req(m, true, "POST", "/v1/accounts:signUp",
                  "{\"localId\":\"rx0\",\"email\":\"rx0@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:update", "{\"localId\":\"rx0\",\"validSince\":0}") == 200U);

  static const struct {
    const char *exp_json;
    int64_t now_ok;
    int64_t now_expired;
  } kCases[] = {
      /* Exact value 144115188075855889 rounds once to 2^57+32 (144115188075855904.0), so +300 gives 144115188075856192.0. Digit-by-digit rounding produced 2^57 (144115188075855872.0), whose +300 was 144115188075856160.0. */
      {"\"0x200000000000011\"", 144115188075856160LL, 144115188075856192LL},
      {"\"0X200000000000011\"", 144115188075856160LL, 144115188075856192LL},
      {"\"0o10000000000000000021\"", 144115188075856160LL, 144115188075856192LL},
      {"\"0O10000000000000000021\"", 144115188075856160LL, 144115188075856192LL},
      {"\"0b1000000000000000000000000000000000000000000000000000010001\"", 144115188075856160LL, 144115188075856192LL},
      {"\"0B1000000000000000000000000000000000000000000000000000010001\"", 144115188075856160LL, 144115188075856192LL},
      /* Ties-to-even at 2^53+1 (rounds down to 2^53) and 2^53+3 (rounds up to 2^53+4). With +300 leeway: 9007199254741292 and 9007199254741296 (ulp is 2 above 2^53). */
      {"\"0x20000000000001\"", 9007199254741290LL, 9007199254741292LL},
      {"\"0x20000000000003\"", 9007199254741294LL, 9007199254741296LL},
      /* Leading zeros are ignored, and exact zero expires immediately. */
      {"\"0x0008\"", 307LL, 308LL},
      {"\"0x0\"", -1LL, 300LL},
  };

  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    char payload[512];
    int pn = snprintf(payload, sizeof(payload),
                      "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"rx0\",\"exp\":%s}",
                      kCases[i].exp_json);
    CHECK(pn > 0 && (size_t)pn < sizeof(payload));
    femu_slice_t p64;
    CHECK(femu_base64url_encode(femu_slice_from_bytes((const uint8_t *)payload, (size_t)pn), &m->arena, &p64) ==
          FEMU_CRYPTO_OK);
    char body[1024];
    int bn = snprintf(body, sizeof(body), "{\"idToken\":\"eyJhbGciOiJub25lIn0.%.*s.\"}", (int)p64.len,
                      (const char *)p64.ptr);
    CHECK(bn > 0 && (size_t)bn < sizeof(body));

    m->now = femu_i128_from_sec_nanos(kCases[i].now_ok, 0U);
    CHECK(mauth_req(m, false, "POST", "/v1/accounts:lookup", body) == 200U);
    CHECK(mauth_has(m, "\"localId\":\"rx0\""));

    m->now = femu_i128_from_sec_nanos(kCases[i].now_expired, 0U);
    CHECK(mauth_req(m, false, "POST", "/v1/accounts:lookup", body) == 400U);
    CHECK(mauth_has(m, "INVALID_ID_TOKEN"));
  }

  /* Overflow to +Infinity (260 hex 'f' digits) and invalid/empty radix literals (NaN -> treated as absent exp) never expire. */
  char many_f[261];
  memset(many_f, 'f', 260U);
  many_f[260] = '\0';
  const char *never_expire[5];
  char overflow_json[270];
  snprintf(overflow_json, sizeof(overflow_json), "\"0x%s\"", many_f);
  never_expire[0] = overflow_json;
  never_expire[1] = "\"0x\"";
  never_expire[2] = "\"0o8\"";
  never_expire[3] = "\"0b2\"";
  never_expire[4] = "\"0x200000000000011g\"";
  m->now = femu_i128_from_sec_nanos(144115188075856192LL, 0U);
  for (size_t i = 0U; i < 5U; i++) {
    char payload[512];
    int pn = snprintf(payload, sizeof(payload),
                      "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"p1\",\"sub\":\"rx0\",\"exp\":%s}",
                      never_expire[i]);
    CHECK(pn > 0 && (size_t)pn < sizeof(payload));
    femu_slice_t p64;
    CHECK(femu_base64url_encode(femu_slice_from_bytes((const uint8_t *)payload, (size_t)pn), &m->arena, &p64) ==
          FEMU_CRYPTO_OK);
    char body[1024];
    int bn = snprintf(body, sizeof(body), "{\"idToken\":\"eyJhbGciOiJub25lIn0.%.*s.\"}", (int)p64.len,
                      (const char *)p64.ptr);
    CHECK(bn > 0 && (size_t)bn < sizeof(body));
    CHECK(mauth_req(m, false, "POST", "/v1/accounts:lookup", body) == 200U);
    CHECK(mauth_has(m, "\"localId\":\"rx0\""));
  }
  mauth_close(m);
}

/* Verify that `femu_bearer_expired_at` saturates on both sides without signed overflow for negative leeways and extreme `int64_t` boundaries. */
static FEMU_TEST_NOINLINE void test_mut_auth_bearer_expiry_negative_leeway(void) {
  CHECK(!femu_bearer_expired_at(100LL, 30LL, 129LL));
  CHECK(femu_bearer_expired_at(100LL, 30LL, 130LL));
  CHECK(!femu_bearer_expired_at(100LL, -30LL, 69LL));
  CHECK(femu_bearer_expired_at(100LL, -30LL, 70LL));
  CHECK(!femu_bearer_expired_at(INT64_MAX, -1LL, INT64_MAX - 2LL));
  CHECK(femu_bearer_expired_at(INT64_MAX, -1LL, INT64_MAX - 1LL));
  CHECK(femu_bearer_expired_at(INT64_MIN, -1LL, INT64_MIN));
  CHECK(femu_bearer_expired_at(INT64_MIN, INT64_MIN, INT64_MIN));
  CHECK(!femu_bearer_expired_at(INT64_MAX, INT64_MAX, INT64_MAX - 1LL));
  CHECK(femu_bearer_expired_at(INT64_MAX, INT64_MAX, INT64_MAX));
  CHECK(!femu_bearer_expired_at(INT64_MAX, -INT64_MAX, -1LL));
  CHECK(femu_bearer_expired_at(INT64_MAX, -INT64_MAX, 0LL));
  CHECK(femu_bearer_expired_at(0LL, INT64_MIN, INT64_MIN));
  CHECK(!femu_bearer_expired_at(1LL, INT64_MIN, INT64_MIN));
  CHECK(femu_bearer_expired_at(1LL, INT64_MIN, INT64_MIN + 1LL));
}
