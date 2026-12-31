/* The diagnostic bundle: what a text may show, the ring of refused requests, and the control route.
 * The end-to-end run, with a Functions worker and `fireemu exec`, is test/test_diag_bundle.py. */
#include "femu_diag_bundle.h"
#include "femu_triage_rules.h"
#include "femu_diag_log.h"
#include "femu_diag_redact.h"

#define FEMU_TEST_SUITES_DIAG_BUNDLE(X) \
  X(test_diag_redact_names) \
  X(test_diag_redact_runs) \
  X(test_diag_redact_ordinary) \
  X(test_diag_redact_credentials) \
  X(test_diag_markers) \
  X(test_diag_log_ring) \
  X(test_diag_log_cut) \
  X(test_diag_bundle_route)

static size_t diag_shown(const char *text, bool key) { return femu_diag_shown(femu_slice_from_cstr(text), key); }

/* Written out by hand, not read from FEMU_DIAG_NAMES: dropping a name from the table must fail here. */
static FEMU_TEST_NOINLINE void test_diag_redact_names(void) {
  static const char *const texts[] = {
      "password hunter2", "passwd=x", "passphrase x", "pwd=x", "pass: x", "controlToken abc", "control_token=x",
      "owner-token x", "idToken: x", "id_token=x", "refreshToken x", "refresh_token=x", "accessToken x", "access_token=x",
      "customToken x", "custom_token=x", "appCheckToken x", "X-Firebase-AppCheck: x", "debugToken x", "debug_token=x",
      "oobCode=oob-secret", "oob_code=x", "oobLink x", "sessionInfo x", "session_info=x", "sessionCookie x",
      "session_cookie=x", "verificationCode x", "smsCode x", "sms_code=x", "pendingCredential x", "apiKey=AIzaSecret",
      "api_key=x", "api-key: x", "API key abc123", "API key: x", "?key=x", "&key=x", "PRIVATE_KEY=x", "privateKey x", "private_key x", "private key x",
      "signerKey x", "signer_key x", "clientSecret x", "client_secret x", "client-secret x", "sharedSecret x",
      "secretKey x", "secret_key x", "secretAccessKey x", "otpauth://totp/x", "token=x", "token\\\": \\\"x", "secret: x",
      "Authorization: x", "authorization%3Ax", "Set-Cookie: x", "cookie=x", "credential=x", "credentials: x", "jwt=x",
      "signature=x", "eyJhbGciOi.x.y", "AIzaSyX", "ya29.x", "GOCSPX-x", "-----BEGIN RSA PRIVATE KEY-----", "ghp_x",
      "github_pat_x", "sk_live_x", "sk_test_x", "whsec_x", "Bearer secret-jwt-123", "bearer x", "BEARER\tx",
      "?code=x", "&code=x", "?auth=x", "&auth=x",
  };
  for (size_t i = 0U; i < sizeof texts / sizeof *texts; i++) {
    char line[128];
    for (unsigned form = 0U; form < 3U; form++) {
      static const char *const before[] = {"", "at ", "{\\\"a\\\":1} "};
      snprintf(line, sizeof line, "%s%s", before[form], texts[i]);
      for (char *p = line; form == 1U && *p; p++) *p = (char)toupper((unsigned char)*p);
      /* Set-Cookie shows its "Set-", PRIVATE_KEY nothing: no more than what stands before the name. */
      size_t extra = !strncmp(texts[i], "Set-", 4U) ? 4U : 0U;
      if (diag_shown(line, false) > strlen(before[form]) + extra) printf("shown: %s\n", line);
      CHECK(diag_shown(line, false) <= strlen(before[form]) + extra);
    }
  }
  /* A member's name is followed by its value although the text ends. */
  static const char *const keys[] = {"token", "secret", "Authorization", "cookie", "password", "apiKey", "jwt", "x_key"};
  for (size_t i = 0U; i < sizeof keys / sizeof *keys; i++) CHECK(diag_shown(keys[i], true) < strlen(keys[i]));
  CHECK(diag_shown("token", false) == 5U);
}

static FEMU_TEST_NOINLINE void test_diag_redact_runs(void) {
  const char *link = "https://console.firebase.google.com/v1/r/project/demo/firestore/indexes?create_composite=ClabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  CHECK(diag_shown(link, false) == strlen(link));
  const char *evil = "https://evil.example/?create_composite=SECRET_TOKEN_VALUE_1234567890";
  CHECK(diag_shown(evil, false) <= strlen("https://evil.example/?create_composite="));
  const char *split = "https://console.firebase.google.com/ https://evil.example/?create_composite=ClabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  CHECK(diag_shown(split, false) < strlen(split));
  CHECK(diag_shown("?key=SECRET", false) == 0U);
  CHECK(diag_shown("?token=SECRET", false) < strlen("?token="));
  char text[256];
  snprintf(text, sizeof text, "%s %s", link, evil);
  CHECK(diag_shown(text, false) >= strlen(link) && diag_shown(text, false) < strlen(text));
  snprintf(text, sizeof text, "%s&access_token=SECRET", link);
  CHECK(diag_shown(text, false) >= strlen(link) && diag_shown(text, false) <= strlen(link) + 1U);
  for (size_t n = 30U; n < 80U; n++) {
    memset(text, 'a', sizeof text);
    memcpy(text, "id ", 3U);
    text[3U + n] = '\0';
    CHECK(diag_shown(text, false) == (n >= 40U ? 3U : 3U + n));
    memset(text + 3U, '-', n);
    CHECK(diag_shown(text, false) == (n >= 40U ? 3U : 3U + n));
    /* Slashes break a run of base64url, not one of base64. */
    for (size_t i = 0U; i < n; i++) text[3U + i] = i % 20U == 7U ? '/' : 'Z';
    CHECK(diag_shown(text, false) == (n >= 64U ? 3U : 3U + n));
    for (size_t i = 0U; i < n; i++) text[3U + i] = i % 20U == 7U ? '_' : i % 20U == 9U ? '/' : '0';
    CHECK(diag_shown(text, false) == 3U + n);
  }
}

static FEMU_TEST_NOINLINE void test_diag_redact_ordinary(void) {
  static const char *const texts[] = {
      "", "a", "orders/o1", "Unexpected token } in JSON at position 4", "TypeError: cannot read properties of undefined",
      "    at Object.<anonymous> (/home/runner/work/app/app/functions/node_modules/firebase-functions/lib/common/https.js:12:3)",
      "3f2504e0-4f89-11d3-9a0c-0305e82c3301", "projects/demo-app/databases/(default)/documents/orders/o1",
      "the secret is out", "cookie banner closed", "monkey: 1", "author: ada",
      "no allow rule matched", "\xe6\xb3\xa8\xe6\x96\x87/1",
  };
  for (size_t i = 0U; i < sizeof texts / sizeof *texts; i++) CHECK(diag_shown(texts[i], false) == strlen(texts[i]));
  CHECK(femu_diag_shown(femu_slice_from_bytes(NULL, 0U), true) == 0U);
}

/* The user part of a URL and the credentials of HTTP Basic: each line is shown as far as its `|`. */
static FEMU_TEST_NOINLINE void test_diag_redact_credentials(void) {
  static const char *const texts[] = {
      "connect postgres|://app:hunter2@db/x", "http|://fireemu:0123456789abcdef0123456789abcdef@127.0.0.1:1", "redis|://:pw@h",
      "REDIS|://:pw@h", "git+ssh|://git@example.test/x", "x|://@h", "at (mongodb+srv|://a:b%40c@h)", "a|://it's:p\\w@h",
      "https://example.test/ then amqp|://u:p@h", "http://http|://u:p@h", "://|://u@h",
      "https://example.test/@scope/pkg|", "https://example.test?a@b|", "https://example.test#a@b|", "https://example.test a@b|",
      "https://example.test\ta@b|", "https://example.test\na@b|", "https://example.test\ra@b|", "{\"u\":\"http://h:1\",\"m\":\"a@b\"}|",
      "http://127.0.0.1:8080|", "ada@example.test|", "a:/b@c|", "a//b@c|", "://|", "x:/|", "x:|",
      "sent |Basic YXBwOmh1bnRlcjI=", "sent |basic \t dXNlcjpwYXNz", "|BASIC abcdefgH", "|Basic a7", "|Basic a-b_c+", "|Basic +/",
      "Basic|", "Basic |", "Basic auth is off|", "basic sign-in_x works|", "Basic A|", "basic 7.0|", "basic.A7|", "basic (A7)|",
      "Basic plan. Then A7|", "BasicA7|", "basi A7|", "Basix A7|",
  };
  for (size_t i = 0U; i < sizeof texts / sizeof *texts; i++) {
    char line[128];
    const char *mark = strrchr(texts[i], '|');
    size_t before = (size_t)(mark - texts[i]);
    snprintf(line, sizeof line, "%.*s%s", (int)before, texts[i], mark + 1);
    if (diag_shown(line, false) != before) printf("shown %zu, not %zu: %s\n", diag_shown(line, false), before, line);
    CHECK(diag_shown(line, false) == before);
  }
}

/* The last PEM marker of a line decides what the next one shows: 2 a block is open, 1 it is closed, 0 there is none. */
static FEMU_TEST_NOINLINE void test_diag_markers(void) {
  static const struct { const char *line; uint32_t last; } lines[] = {
      {"", 0U}, {"-----", 0U}, {"-----BEGI", 0U}, {"-----EN", 0U}, {"----BEGIN", 0U}, {"----xEND KEY", 0U}, {"-----ENV", 0U},
      {"-----BEGIN", 2U}, {"-----END", 1U}, {"-----begin private key-----", 2U}, {"-----End Private Key-----", 1U},
      {"x ------BeGiN y", 2U}, {"-----BEGIN A-----x-----END A-----", 1U}, {"-----END A----------BEGIN B-----", 2U},
      {"-----end a-----begin b", 2U}, {"-----BEGIN-----END-----BEGIN", 2U}, {"-----END-----BEGIN-----END", 1U},
  };
  for (size_t i = 0U; i < sizeof lines / sizeof *lines; i++) {
    size_t n = strlen(lines[i].line);
    uint8_t *exact = malloc(n + 1U); /* +1: malloc(0) may answer NULL */
    CHECK(exact != NULL);
    memcpy(exact, lines[i].line, n);
    CHECK(femu_diag_markers(exact, n) == lines[i].last);
    free(exact);
  }
  CHECK(femu_diag_elapsed(7U, 5U) == 2U && femu_diag_elapsed(5U, 5U) == 0U && femu_diag_elapsed(0U, 5U) == 0U);
  CHECK(femu_diag_elapsed(UINT64_MAX, 0U) == UINT64_MAX);
}

static void diag_deny(femu_diag_log_t *log, const char *path, const char *uid) {
  femu_diag_log_denial(log, "firestore", "get", femu_slice_from_cstr(path), femu_slice_from_cstr("(default)"), *uid != '\0',
                       femu_slice_from_cstr(uid), "no allow rule matched");
}

static FEMU_TEST_NOINLINE void test_diag_log_ring(void) {
  femu_diag_log_t log = {0};
  CHECK(femu_diag_log_at(&log, 0U) == NULL);
  for (unsigned i = 0U; i < 2U * FEMU_DIAG_DENIALS + 3U; i++) {
    char path[32];
    snprintf(path, sizeof path, "c/%u", i);
    for (unsigned again = 0U; again <= i % 3U; again++) diag_deny(&log, path, "");
    size_t kept = i + 1U < FEMU_DIAG_DENIALS ? i + 1U : FEMU_DIAG_DENIALS;
    CHECK(log.total == i + 1U);
    CHECK(femu_diag_log_at(&log, kept) == NULL);
    for (size_t back = 0U; back < kept; back++) {
      const femu_diag_denial_t *d = femu_diag_log_at(&log, back);
      snprintf(path, sizeof path, "c/%u", i - (unsigned)back);
      CHECK(d != NULL && !strcmp(d->path, path) && d->count == 1U + (i - back) % 3U);
    }
  }
  /* Any other field makes another record. */
  uint64_t total = log.total;
  diag_deny(&log, "c/x", "");
  diag_deny(&log, "c/x", "ada");
  diag_deny(&log, "c/x", "bob");
  CHECK(log.total == total + 3U);
  const femu_diag_denial_t *d = femu_diag_log_at(&log, 1U);
  CHECK(d->signed_in && !strcmp(d->uid, "ada") && !strcmp(d->service, "firestore") && !strcmp(d->method, "get") &&
        !strcmp(d->location, "(default)") && !strcmp(d->reason, "no allow rule matched") && d->seconds > 0);
  CHECK(!femu_diag_log_at(&log, 2U)->signed_in);
  femu_diag_log_destroy(&log);
  CHECK(log.entries == NULL && log.total == 0U);
}

/* A text that does not fit is redacted before it is cut: the head of a credential must not stay behind as a run that is
 * too short to look like one. */
static FEMU_TEST_NOINLINE void test_diag_log_cut(void) {
  femu_diag_log_t log = {0};
  const size_t cap = sizeof ((femu_diag_denial_t *)0)->path;
  char path[3000];
  for (size_t n = cap - 80U; n < cap + 80U; n++) {
    for (size_t i = 0U; i < n; i++) path[i] = i % 8U == 7U ? '.' : 'p';
    path[n] = '\0';
    diag_deny(&log, path, "");
    const char *kept = femu_diag_log_at(&log, 0U)->path;
    if (n < cap) CHECK(!strcmp(kept, path));
    else CHECK(strlen(kept) == cap - 1U && !memcmp(kept, path, cap - 4U) && !strcmp(kept + cap - 4U, "..."));
    /* The same with a credential after it. */
    memset(path + n, 'S', 60U);
    path[n + 60U] = '\0';
    diag_deny(&log, path, "");
    kept = femu_diag_log_at(&log, 0U)->path;
    if (n + 60U >= cap) CHECK(strstr(kept, "SS") == NULL);
  }
  /* A character is never split. */
  memset(path, 'p', cap);
  for (size_t i = 0U; i < cap; i += 9U) path[i] = '.';
  for (size_t at = cap - 8U; at < cap; at++) {
    char wide[1024];
    memcpy(wide, path, at);
    strcpy(wide + at, "\xe6\xb3\xa8\xe6\x96\x87\xe6\xb3\xa8\xe6\x96\x87");
    diag_deny(&log, wide, "");
    const char *kept = femu_diag_log_at(&log, 0U)->path;
    CHECK(femu_utf8_validate((const uint8_t *)kept, strlen(kept)));
  }
  femu_diag_log_destroy(&log);
}

static const char *diag_ask(femu_server_t *srv, const char *method, bool token, uint16_t status) {
  femu_http1_req_t req = {.method = femu_slice_from_cstr(method), .path_raw = femu_slice_from_cstr(FEMU_DIAG_BUNDLE_PATH)};
  femu_server_route_reply_t reply = {.status = 500U};
  static char body[262144];
  femu_arena_reset_state(&srv->scratch_arena);
  CHECK(femu_diag_bundle_route(srv, &req, token, (femu_i128_t){0}, &reply));
  CHECK(reply.status == status && reply.body.len < sizeof body);
  CHECK(reply.header_count == 1U && femu_slice_eq(reply.headers[0].name, femu_slice_from_cstr("Cache-Control")) &&
        femu_slice_eq(reply.headers[0].value, femu_slice_from_cstr("no-store")));
  memcpy(body, reply.body.ptr, reply.body.len);
  body[reply.body.len] = '\0';
  return body;
}

static FEMU_TEST_NOINLINE void test_diag_bundle_route(void) {
  femu_server_t srv;
  femu_server_config_t cfg = {.project_id = "demo-diag"};
  CHECK(femu_server_init(&srv, &cfg));
  static const char *const others[] = {"/v1/sessions/other/diagnostics/bundle", FEMU_DIAG_BUNDLE_PATH "/",
                                       "/v1/sessions/default/diagnostics", "/diagnostics/bundle"};
  for (size_t i = 0U; i < sizeof others / sizeof *others; i++) {
    femu_http1_req_t req = {.method = femu_slice_from_cstr("GET"), .path_raw = femu_slice_from_cstr(others[i])};
    femu_server_route_reply_t reply = {0};
    CHECK(!femu_diag_bundle_route(&srv, &req, true, (femu_i128_t){0}, &reply));
  }
  static const char *const methods[] = {"GET", "HEAD", "POST", "DELETE", "get"};
  for (size_t i = 0U; i < sizeof methods / sizeof *methods; i++) {
    const char *refused = diag_ask(&srv, methods[i], false, 403U);
    CHECK(strstr(refused, "CONTROL_TOKEN_REQUIRED") != NULL && strstr(refused, "schemaVersion") == NULL);
    if (i > 0U) CHECK(strstr(diag_ask(&srv, methods[i], true, 405U), "METHOD_NOT_ALLOWED") != NULL);
  }
  /* The listener refuses it as well, with the port's own token check off. */
  char request[256];
  static uint8_t response[65536];
  for (unsigned with = 0U; with < 2U; with++) {
    int n = snprintf(request, sizeof request, "GET " FEMU_DIAG_BUNDLE_PATH " HTTP/1.1\r\nHost: localhost\r\n%s%s%sConnection: close\r\n\r\n",
                     with ? "Authorization: Bearer " : "", with ? srv.control_token : "", with ? "\r\n" : "");
    (void)loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)request, (size_t)n, response, sizeof response);
    CHECK(strstr((const char *)response, with ? " 200 OK\r\n" : " 403 Forbidden\r\n") != NULL);
    CHECK((strstr((const char *)response, "\"schemaVersion\":1") != NULL) == (with != 0U));
    CHECK(strstr((const char *)response, srv.control_token) == NULL);
  }
  /* A clock that could not be read, or that reads less than at the start, gives no huge uptime. */
  uint64_t started = srv.started_ms;
  srv.started_ms = UINT64_MAX;
  CHECK(strstr(diag_ask(&srv, "GET", true, 200U), "\"uptimeMs\":0,") != NULL);
  srv.started_ms = started;
  const char *empty = diag_ask(&srv, "GET", true, 200U);
  CHECK(strstr(empty, "\"rulesDenials\":[],\"missingIndexes\":[],\"functionErrors\":[],\"warnings\":[],\"strictDivergences\":[]}\n") != NULL);

  CHECK(femu_triage_record(0) == 1 && femu_triage_record(1) == 2);
  CHECK(femu_triage_record(UINT64_MAX) == UINT64_MAX);
  femu_strict_divergences_t muted = {.quiet = true};
  femu_triage_note(true, &muted, &muted.auth_sms_region, FEMU_NOTE_SMS, "unexpected");
  CHECK(muted.auth_sms_region == 1 && !muted.noted);
  CHECK(femu_triage_total(1, 2, 3, 4, 5) == 15);
  CHECK(femu_triage_total(0, 0, 0, 0, 0) == 0);
  CHECK(femu_triage_total(UINT64_MAX - 4, 1, 1, 1, 0) == UINT64_MAX - 1);
  CHECK(femu_triage_total(UINT64_MAX, 1, 0, 0, 0) == UINT64_MAX);
  CHECK(femu_triage_total(UINT64_MAX, 0, 1, 0, 0) == UINT64_MAX);
  CHECK(femu_triage_total(UINT64_MAX, 0, 0, 1, 0) == UINT64_MAX);
  CHECK(femu_triage_total(UINT64_MAX, 0, 0, 0, 1) == UINT64_MAX);
  CHECK(!femu_triage_category_active(0) && femu_triage_category_active(1));
  for (unsigned i = 0; i < 5; i++) {
    uint64_t counts[5] = {1, 1, 1, 1, 1};
    counts[i] = UINT64_MAX;
    CHECK(femu_triage_total(counts[0], counts[1], counts[2], counts[3], counts[4]) == UINT64_MAX);
    CHECK(femu_triage_classification_kind(i) == (i == FEMU_TRIAGE_ASSERTION_READ_ONLY));
  }
  for (unsigned mask = 0; mask < 64; mask++) {
    bool expected = (mask & 35U) == 33U && ((mask & 4U) || (mask & 24U) == 8U);
    CHECK(femu_triage_should_emit_summary(mask & 1U, mask & 2U, mask & 4U, mask & 8U, mask & 16U, mask & 32U) == expected);
  }

  /* Every text of a denial, valid UTF-8 or not. */
  femu_services_t *svc = &srv.services;
  femu_cel_auth_t user = {.present = true, .uid = femu_slice_from_cstr("apiKey=AIzaSecret")};
  femu_rules_note_denial(svc, "firestore", FEMU_CEL_METHOD_GET, femu_slice_from_cstr("users/Bearer secret-jwt-123"),
                         femu_slice_from_cstr("password-db"), &user, "no allow rule matched");
  femu_rules_note_denial(svc, "firestore", FEMU_CEL_METHOD_GET, femu_slice_from_cstr("links/postgres://app:hunter2@db"),
                         femu_slice_from_cstr("(default)"), NULL, "no allow rule matched");
  femu_rules_note_denial(svc, "storage", FEMU_CEL_METHOD_CREATE, femu_slice_from_cstr("a\xff\x01\"b"),
                         femu_slice_from_cstr("demo.appspot.com"), NULL, "no allow rule matched");
  svc->unruled_denials.database = 7U;
  svc->rejected_missing_indexes = 2U;
  svc->strict_divergences = (femu_strict_divergences_t){
      .request_limits = 3, .auth_idp_assertion = 4, .auth_expired_token = 5, .assertion_port_write = 6};
  srv.browser_token_warned = true;
  /* A missing index whose fields are named after secrets, and one record that stands for queries left out. */
  static char fragment[] = "{\"fields\":[{\"fieldPath\":\"password\",\"order\":\"ASCENDING\"},{\"apiKey\":{\"a\":1},\"n\":[true,null,-2]}]}";
  static femu_missing_report_t reports[2];
  reports[0] = (femu_missing_report_t){.next = &reports[1], .project = "demo-diag", .database = "(default)", .fragment = fragment,
                                       .message = "create it: https://console.firebase.google.com/?create_composite=" "Cl5wcm9qZWN0cy9kZW1vLWRpYWcvZGF0YWJhc2VzLw0123"};
  reports[1] = (femu_missing_report_t){.dropped = 5U};
  svc->missing_reports = reports;
  const char *full = diag_ask(&srv, "GET", true, 200U);
  svc->missing_reports = NULL;
  CHECK(strstr(full, "\"strictDivergences\":["
      "{\"code\":\"FIRESTORE_MISSING_INDEX\",\"service\":\"firestore\",\"count\":2,\"classification\":\"intentional_production_parity\",\"summary\":\"Query requires a composite index.\",\"observationRef\":\"https://fireemu.github.io/products/firestore/\",\"remediation\":\"Run with --write-missing-indexes and review the generated indexes.\"},"
      "{\"code\":\"HTTP_OR_FIRESTORE_LIMIT\",\"service\":\"http\",\"count\":3,\"classification\":\"intentional_production_parity\",\"summary\":\"Request or document exceeds a production limit.\",\"observationRef\":\"https://fireemu.github.io/compatibility/\",\"remediation\":\"Reduce the URI, headers, payload or document size.\"},"
      "{\"code\":\"AUTH_IDP_ASSERTION\",\"service\":\"auth\",\"count\":4,\"classification\":\"intentional_production_parity\",\"summary\":\"Identity provider assertion was rejected.\",\"observationRef\":\"https://fireemu.github.io/products/auth/\",\"remediation\":\"Check the issuer, audience, signature and provider configuration.\"},"
      "{\"code\":\"AUTH_EXPIRED_TOKEN\",\"service\":\"auth\",\"count\":5,\"classification\":\"intentional_production_parity\",\"summary\":\"Auth credential expired or was revoked.\",\"observationRef\":\"https://fireemu.github.io/products/auth/\",\"remediation\":\"Sign in again or request a fresh verification code.\"},"
      "{\"code\":\"FIRESTORE_ASSERTION_READ_ONLY\",\"service\":\"firestore\",\"count\":6,\"classification\":\"assertion_port_guard\",\"summary\":\"The assertion endpoint is read-only.\",\"observationRef\":\"https://fireemu.github.io/products/firestore/\",\"remediation\":\"Use the regular Firestore endpoint for writes, transactions and Explain.\"}]") != NULL);
  static const char *const present[] = {
      "\"path\":\"users/[REDACTED]\"", "\"path\":\"links/postgres[REDACTED]\"", "\"database\":\"[REDACTED]\"", "\"uid\":\"[REDACTED]\"", "\"signedIn\":true",
      "\"path\":\"a?\\u0001\\\"b\"", "\"bucket\":\"demo.appspot.com\"", "\"signedIn\":false", "\"method\":\"create\"",
      "\"fieldPath\":\"[REDACTED]\"", "\"order\":\"ASCENDING\"", "\"n\":[true,null,-2]", "\"[REDACTED]\":\"[REDACTED]\"",
      "\"message\":\"create it: https://console.firebase.google.com/?create_composite=Cl5wcm9qZWN0cy9kZW1vLWRpYWcvZGF0YWJhc2VzLw0123\"", "7 request(s) refused because no Security Rules",
      "2 query(ies) refused for a missing composite index", "5 missing index(es) are not listed", "\"source\":\"control\"",
  };
  for (size_t i = 0U; i < sizeof present / sizeof *present; i++) {
    if (strstr(full, present[i]) == NULL) printf("absent: %s\n%s\n", present[i], full);
    CHECK(strstr(full, present[i]) != NULL);
  }
  static const char *const absent[] = {"secret-jwt-123", "hunter2", "AIza", "password", "apiKey"};
  for (size_t i = 0U; i < sizeof absent / sizeof *absent; i++) CHECK(strstr(full, absent[i]) == NULL);
  /* Newest first, and the whole parses. */
  CHECK(strstr(full, "\"service\":\"storage\"") < strstr(full, "\"service\":\"firestore\""));
  femu_json_val_t doc;
  CHECK(femu_json_parse(femu_slice_from_cstr(full), &srv.scratch_arena, &doc) == FEMU_JSON_OK && doc.kind == FEMU_JSON_OBJECT);

  /* Older denials that fell out of the ring are counted. */
  for (unsigned i = 0U; i < FEMU_DIAG_DENIALS + 1U; i++) {
    char path[16];
    snprintf(path, sizeof path, "c/%u", i);
    femu_rules_note_denial(svc, "firestore", FEMU_CEL_METHOD_LIST, femu_slice_from_cstr(path), femu_slice_from_cstr("(default)"),
                           NULL, "no allow rule matched");
  }
  CHECK(strstr(diag_ask(&srv, "GET", true, 200U), "4 older Security Rules denial(s) are not listed") != NULL);
  femu_server_destroy(&srv);
}
