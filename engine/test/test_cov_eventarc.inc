/* Coverage suites for native/functions/femu_eventarc_port.c and
 * native/functions/femu_eventarc_strict.c.
 *
 * Included by test/test_main.c and registered via FEMU_TEST_SUITES_COV_EVENTARC(X).
 */

#include "femu_eventarc.h"
#include "femu_eventarc_channels.h"
#include "femu_eventarc_port.h"
#include "femu_eventarc_strict.h"
#include "femu_product_registry.h"

/* --- Shared helpers (scoped with cov_ea_ prefix) --- */

static void cov_ea_server_config(femu_server_config_t *cfg,
                                 const char *project_id,
                                 const femu_profile_t *profile) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->project_id = project_id;
  cfg->pinned_clock = true;
  cfg->clock_start = femu_i128_from_sec_nanos(1700003000LL, 123456789U);
  cfg->profile = profile;

  femu_product_selection_t sel;
  CHECK(femu_product_selection_parse("eventarc", &sel, NULL, 0U));
  femu_product_port_request_t requests[FEMU_PRODUCT_COUNT];
  femu_product_port_request_init(&requests[FEMU_PRODUCT_DATABASE], FEMU_PRODUCT_DATABASE);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_PUBSUB], FEMU_PRODUCT_PUBSUB);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_TASKS], FEMU_PRODUCT_TASKS);
  femu_product_port_request_init(&requests[FEMU_PRODUCT_EVENTARC], FEMU_PRODUCT_EVENTARC);
  femu_product_port_request_set(&requests[FEMU_PRODUCT_EVENTARC], true, 0U);
  femu_product_ports_apply(cfg, &sel, requests);
}

static size_t cov_ea_http_exchange(femu_server_t *srv,
                                   uint16_t port,
                                   const char *method,
                                   const char *target,
                                   const char *extra_headers,
                                   const void *body,
                                   size_t body_len,
                                   char *resp,
                                   size_t resp_cap) {
  size_t hdr_cap = strlen(method) + strlen(target) +
                   (extra_headers ? strlen(extra_headers) : 0U) + 128U;
  size_t req_cap = hdr_cap + body_len;
  char *req = (char *)malloc(req_cap);
  CHECK(req != NULL);
  int n = snprintf(req, hdr_cap,
                   "%s %s HTTP/1.1\r\n"
                   "Host: 127.0.0.1:%u\r\n"
                   "Connection: close\r\n"
                   "%s"
                   "Content-Length: %zu\r\n\r\n",
                   method, target, (unsigned)port,
                   extra_headers ? extra_headers : "", body_len);
  CHECK(n > 0 && (size_t)n < hdr_cap);
  if (body_len > 0U && body != NULL) {
    memcpy(req + (size_t)n, body, body_len);
  }
  size_t req_len = (size_t)n + body_len;

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));

  size_t sent = 0U;
  size_t got = 0U;
  uint64_t deadline = femu_product_now_ms() + 10000U;
  bool peer_closed = false;
  while (!peer_closed && femu_product_now_ms() < deadline) {
    (void)femu_server_step(srv, 1);
    if (sent < req_len) {
      ssize_t w = write(fd, req + sent, req_len - sent);
      if (w > 0) {
        sent += (size_t)w;
      } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINPROGRESS && errno != ENOTCONN) {
        break;
      }
    }
    if (got + 1U < resp_cap) {
      ssize_t r = read(fd, resp + got, resp_cap - 1U - got);
      if (r > 0) {
        got += (size_t)r;
      } else if (r == 0) {
        peer_closed = true;
      } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINPROGRESS && errno != ENOTCONN) {
        break;
      }
    } else {
      break;
    }
  }
  close(fd);
  free(req);
  (void)femu_server_step(srv, 0);
  resp[got] = '\0';
  return got;
}

static uint16_t cov_ea_status_code(const char *resp) {
  unsigned code = 0U;
  if (sscanf(resp, "HTTP/1.1 %u ", &code) != 1) {
    fprintf(stderr, "cov_ea_status_code: bad response: [%s]\n", resp);
    CHECK(0);
  }
  return (uint16_t)code;
}

static void cov_ea_expect_status(const char *resp, uint16_t want, const char *label) {
  uint16_t got = cov_ea_status_code(resp);
  if (got != want) {
    fprintf(stderr, "cov_ea_expect_status(%s): got %u want %u resp=[%s]\n",
            label, (unsigned)got, (unsigned)want, resp);
    CHECK(0);
  }
}

static const char *cov_ea_body(const char *resp) {
  const char *sep = strstr(resp, "\r\n\r\n");
  return sep ? sep + 4 : "";
}

static bool cov_ea_extract_json_field(const char *json,
                                      const char *key,
                                      char *out,
                                      size_t out_cap) {
  char pat[128];
  snprintf(pat, sizeof(pat), "\"%s\": \"", key);
  const char *p = strstr(json, pat);
  if (!p) {
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    p = strstr(json, pat);
  }
  if (!p) return false;
  p += strlen(pat);
  const char *end = strchr(p, '"');
  if (!end) return false;
  size_t n = (size_t)(end - p);
  if (n >= out_cap) return false;
  memcpy(out, p, n);
  out[n] = '\0';
  return true;
}

static void cov_ea_make_route(femu_ea_strict_route_t *r,
                              femu_ea_strict_route_kind_t kind,
                              const char *project,
                              const char *location,
                              const char *channel,
                              const char *op) {
  memset(r, 0, sizeof(*r));
  r->kind = kind;
  if (project) snprintf(r->project, sizeof(r->project), "%s", project);
  if (location) snprintf(r->location, sizeof(r->location), "%s", location);
  if (channel) snprintf(r->channel, sizeof(r->channel), "%s", channel);
  if (op) snprintf(r->operation, sizeof(r->operation), "%s", op);
}

static void cov_ea_eval_json(femu_ea_strict_route_t *route,
                             const char *query,
                             const char *bearer,
                             const char *body,
                             femu_ea_strict_world_t *world,
                             femu_ea_strict_ctx_t *ctx,
                             femu_ea_strict_outcome_t *out) {
  femu_ea_strict_input_t input = {
      .route = route,
      .query = query,
      .bearer = bearer,
      .body = body ? (const uint8_t *)body : NULL,
      .body_len = body ? strlen(body) : 0U,
  };
  femu_ea_strict_evaluate(&input, world, ctx, out);
}

static void cov_ea_sync_sample_manifest(femu_server_t *srv) {
  femu_fn_registry_t reg;
  femu_fn_registry_init(&reg);
  femu_fn_def_t defs[5];
  memset(defs, 0, sizeof(defs));

  /* 0: Alert trigger without appid */
  defs[0].kind = FEMU_FN_TRIG_ALERT;
  snprintf(defs[0].name, sizeof(defs[0].name), "onAlertNoApp");
  snprintf(defs[0].region, sizeof(defs[0].region), "us-central1");
  snprintf(defs[0].alert_type, sizeof(defs[0].alert_type), "crashlytics.newFatalIssue");
  defs[0].alert_has_app = false;

  /* 1: Alert trigger with appid */
  defs[1].kind = FEMU_FN_TRIG_ALERT;
  snprintf(defs[1].name, sizeof(defs[1].name), "onAlertWithApp");
  snprintf(defs[1].region, sizeof(defs[1].region), "us-east1");
  snprintf(defs[1].alert_type, sizeof(defs[1].alert_type), "appDistribution.newTesterIosDevice");
  snprintf(defs[1].alert_app, sizeof(defs[1].alert_app), "1:123:ios:abc");
  defs[1].alert_has_app = true;

  /* 2: Eventarc trigger on google channel */
  defs[2].kind = FEMU_FN_TRIG_EVENTARC;
  snprintf(defs[2].name, sizeof(defs[2].name), "onGoogleEa");
  snprintf(defs[2].region, sizeof(defs[2].region), "us-central1");
  snprintf(defs[2].eventarc_event_type, sizeof(defs[2].eventarc_event_type), "google.example.v1.created");
  snprintf(defs[2].eventarc_channel, sizeof(defs[2].eventarc_channel), "%s", FEMU_EA_GOOGLE_CHANNEL);
  defs[2].eventarc_filters_json = NULL;

  /* 3: Eventarc trigger on custom channel with explicit filters JSON */
  defs[3].kind = FEMU_FN_TRIG_EVENTARC;
  snprintf(defs[3].name, sizeof(defs[3].name), "onCustomEa");
  snprintf(defs[3].region, sizeof(defs[3].region), "us-central1");
  snprintf(defs[3].eventarc_event_type, sizeof(defs[3].eventarc_event_type), "com.example.order.v1.created");
  snprintf(defs[3].eventarc_channel, sizeof(defs[3].eventarc_channel),
           "projects/demo-ea/locations/us-central1/channels/orders");
  defs[3].eventarc_filters_json = "{\"region\":\"us\"}";

  /* 4: Non-eventarc trigger (should be ignored) */
  defs[4].kind = FEMU_FN_TRIG_HTTPS;
  snprintf(defs[4].name, sizeof(defs[4].name), "ignoredHttp");
  snprintf(defs[4].region, sizeof(defs[4].region), "us-central1");

  reg.defs = defs;
  reg.count = 5U;
  reg.cap = 5U;

  femu_eventarc_sync_manifest(NULL, &reg);
  femu_eventarc_sync_manifest(srv, &reg);

  /* Avoid freeing stack array in destroy. */
  reg.defs = NULL;
  reg.count = 0U;
  reg.cap = 0U;
  femu_fn_registry_destroy(&reg);
}

/* --- Suite 1: Emulator HTTP routes, trigger registration/removal, sync_manifest --- */

static FEMU_TEST_NOINLINE void test_cov_eventarc_emulator_routes_and_triggers(void) {
  femu_server_config_t cfg;
  cov_ea_server_config(&cfg, "demo-ea", NULL);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_EVENTARC];
  CHECK(port != 0U);

  char resp[65536];

  /* Initial empty trigger registry with and without Origin CORS header. */
  cov_ea_http_exchange(&srv, port, "GET", "/google/getTriggers", NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  CHECK(strstr(resp, "Access-Control-Allow-Origin") == NULL);
  CHECK(strstr(cov_ea_body(resp), "{}") != NULL);

  cov_ea_http_exchange(&srv, port, "GET", "/google/getTriggers",
                       "Origin: http://localhost:3000\r\n", NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  CHECK(strstr(resp, "Access-Control-Allow-Origin: http://localhost:3000") != NULL);
  CHECK(strstr(resp, "Vary: Origin") != NULL);

  /* Register valid trigger (custom channel) and google trigger. */
  const char *reg_custom =
      "{\"eventTrigger\":{\"eventType\":\"com.acme.updated\","
      "\"channel\":\"projects/${PROJECT_ID}/locations/us-central1/channels/ch-reg\","
      "\"eventFilters\":{\"env\":\"prod\"}}}";
  cov_ea_http_exchange(&srv, port, "POST", "/emulator/v1/projects/demo-ea/triggers/t-custom",
                       "Content-Type: application/json\r\n", reg_custom, strlen(reg_custom), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  CHECK(strcmp(cov_ea_body(resp), "{\"res\":\"OK\"}") == 0);
  CHECK(strstr(resp, "Access-Control-Allow-Origin") == NULL);

  const char *reg_google =
      "{\"eventTrigger\":{\"eventType\":\"google.firebase.auth.user.v1.created\","
      "\"service\":\"firebaseauth.googleapis.com\"}}";
  cov_ea_http_exchange(&srv, port, "POST", "/emulator/v1/projects/demo-ea/triggers/t-google",
                       NULL, reg_google, strlen(reg_google), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  cov_ea_http_exchange(&srv, port, "GET", "/google/getTriggers", NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  CHECK(strstr(cov_ea_body(resp), "com.acme.updated") != NULL);
  CHECK(strstr(cov_ea_body(resp), "google.firebase.auth.user.v1.created") != NULL);

  /* Invalid JSON trigger definition -> 400 JSON error. */
  cov_ea_http_exchange(&srv, port, "POST", "/emulator/v1/projects/demo-ea/triggers/t-bad",
                       NULL, "{not-json", 9U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 400U);
  CHECK(strstr(cov_ea_body(resp), "\"error\":") != NULL);

  /* Oversized trigger definition -> 413 Payload Too Large. */
  size_t big_len = FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES + 16U;
  char *big = (char *)malloc(big_len);
  CHECK(big != NULL);
  memset(big, 'x', big_len);
  cov_ea_http_exchange(&srv, port, "POST", "/emulator/v1/projects/demo-ea/triggers/t-big",
                       NULL, big, big_len, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 413U);
  cov_ea_http_exchange(&srv, port, "POST", "/emulator/v1/remove/projects/demo-ea/triggers/t-big",
                       NULL, big, big_len, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 413U);
  free(big);

  /* Remove existing trigger -> 200, then removing again -> 400. */
  cov_ea_http_exchange(&srv, port, "POST", "/emulator/v1/remove/projects/demo-ea/triggers/t-custom",
                       NULL, reg_custom, strlen(reg_custom), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  cov_ea_http_exchange(&srv, port, "POST", "/emulator/v1/remove/projects/demo-ea/triggers/t-custom",
                       NULL, reg_custom, strlen(reg_custom), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 400U);

  /* Wrong HTTP methods, OPTIONS preflight, unknown route, and oversized path (> 4095 bytes). */
  cov_ea_http_exchange(&srv, port, "DELETE", "/google/getTriggers", NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 404U);
  cov_ea_http_exchange(&srv, port, "GET", "/google/publishEvents", NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 404U);
  cov_ea_http_exchange(&srv, port, "GET", "/emulator/v1/projects/demo-ea/triggers/t-google",
                       NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 404U);
  cov_ea_http_exchange(&srv, port, "OPTIONS", "/google/publishEvents",
                       "Origin: http://localhost:3000\r\nAccess-Control-Request-Method: POST\r\n",
                       NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 404U);
  cov_ea_http_exchange(&srv, port, "GET", "/does/not/exist", NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 404U);

  char long_path[4200];
  long_path[0] = '/';
  memset(long_path + 1, 'a', 4150U);
  long_path[4151] = '\0';
  cov_ea_http_exchange(&srv, port, "GET", long_path, NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 404U);

  /* Sync manifest with Alert (with & without appid), Google Eventarc, Custom Eventarc, and ignored HTTP. */
  cov_ea_sync_sample_manifest(&srv);
  cov_ea_http_exchange(&srv, port, "GET", "/google/getTriggers", NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  const char *body = cov_ea_body(resp);
  CHECK(strstr(body, "crashlytics.newFatalIssue") != NULL);
  CHECK(strstr(body, "appDistribution.newTesterIosDevice") != NULL);
  CHECK(strstr(body, "1:123:ios:abc") != NULL);
  CHECK(strstr(body, "google.example.v1.created") != NULL);
  CHECK(strstr(body, "com.example.order.v1.created") != NULL);
  CHECK(strstr(body, "ignoredHttp") == NULL);

  /* Sync NULL manifest clears registry. */
  femu_eventarc_sync_manifest(&srv, NULL);
  cov_ea_http_exchange(&srv, port, "GET", "/google/getTriggers", NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  CHECK(strcmp(cov_ea_body(resp), "{}") == 0);

  femu_server_destroy(&srv);
}

/* --- Suite 2: Emulator publish path (google & custom channels, edge cases, query strings) --- */

static FEMU_TEST_NOINLINE void test_cov_eventarc_emulator_publish(void) {
  femu_server_config_t cfg;
  cov_ea_server_config(&cfg, "demo-ea", NULL);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_EVENTARC];
  CHECK(port != 0U);

  char resp[16384];

  /* Google channel: valid multi-event verbatim publish with Origin CORS. */
  const char *google_ok =
      "{\"events\":["
      "{\"type\":\"google.firebase.auth.user.v1.created\",\"id\":\"e1\",\"source\":\"src\","
      "\"specVersion\":\"1.0\",\"textData\":\"{\\\"ok\\\":true}\"},"
      "{\"type\":\"google.firebase.remoteconfig.v1.updated\",\"id\":\"e2\",\"source\":\"rc\","
      "\"specVersion\":\"1.0\",\"attributes\":{\"region\":{\"ceString\":\"us\"}}}"
      "]}";
  cov_ea_http_exchange(&srv, port, "POST", "/google/publishEvents?foo=bar",
                       "Origin: http://localhost:3000\r\nContent-Type: application/json\r\n",
                       google_ok, strlen(google_ok), resp, sizeof(resp));
  cov_ea_expect_status(resp, 200U, "google_ok");
  CHECK(strcmp(cov_ea_body(resp), "OK") == 0);
  CHECK(strstr(resp, "Access-Control-Allow-Origin: http://localhost:3000") != NULL);

  /* Google channel: empty events array -> 200 OK. */
  const char *empty_events = "{\"events\":[]}";
  cov_ea_http_exchange(&srv, port, "POST", "/google/publishEvents",
                       NULL, empty_events, strlen(empty_events), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  /* Google channel: missing type -> 400 Bad Request (with CORS). */
  const char *missing_type = "{\"events\":[{\"id\":\"no-type\"}]}";
  cov_ea_http_exchange(&srv, port, "POST", "/google/publishEvents",
                       "Origin: http://localhost:3000\r\n",
                       missing_type, strlen(missing_type), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 400U);
  CHECK(strcmp(cov_ea_body(resp), "Bad Request") == 0);
  CHECK(strstr(resp, "Access-Control-Allow-Origin: http://localhost:3000") != NULL);

  /* Malformed JSON, non-object JSON, missing/non-array events -> 400. */
  cov_ea_http_exchange(&srv, port, "POST", "/google/publishEvents", NULL, "{bad", 4U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 400U);
  cov_ea_http_exchange(&srv, port, "POST", "/google/publishEvents", NULL, "[]", 2U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 400U);
  cov_ea_http_exchange(&srv, port, "POST", "/google/publishEvents", NULL, "{}", 2U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 400U);
  const char *bad_ev = "{\"events\":{}}";
  cov_ea_http_exchange(&srv, port, "POST", "/google/publishEvents", NULL, bad_ev, strlen(bad_ev), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 400U);

  /* Custom channel publish: valid event with time + datacontenttype, no CORS even with Origin. */
  const char *custom_ok =
      "{\"events\":[{"
      "\"type\":\"com.example.order.v1.created\","
      "\"id\":\"ord-1\",\"source\":\"//orders/service\",\"specVersion\":\"1.0\","
      "\"attributes\":{"
      "\"time\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"},"
      "\"datacontenttype\":{\"ceString\":\"application/json\"},"
      "\"region\":{\"ceString\":\"us\"}},"
      "\"textData\":\"{\\\"amount\\\":42}\""
      "}]}";
  cov_ea_http_exchange(&srv, port, "POST",
                       "/projects/demo-ea/locations/us-central1/channels/orders:publishEvents",
                       "Origin: http://localhost:3000\r\nContent-Type: application/json\r\n",
                       custom_ok, strlen(custom_ok), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  CHECK(strcmp(cov_ea_body(resp), "OK") == 0);
  CHECK(strstr(resp, "Access-Control-Allow-Origin") == NULL);

  /* Custom channel with event missing time: converter rejects it cleanly without OOM/crash. */
  const char *custom_no_time =
      "{\"events\":[{\"type\":\"com.example.x\",\"id\":\"1\",\"source\":\"s\",\"specVersion\":\"1.0\","
      "\"textData\":\"{}\"}]}";
  cov_ea_http_exchange(&srv, port, "POST",
                       "/projects/demo-ea/locations/us-central1/channels/orders:publishEvents",
                       NULL, custom_no_time, strlen(custom_no_time), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  /* Custom channel with long heap-allocated query string (>= 4096 bytes). */
  char long_target[4400];
  int tn = snprintf(long_target, sizeof(long_target),
                    "/projects/demo-ea/locations/us-central1/channels/orders:publishEvents?k=");
  CHECK(tn > 0);
  memset(long_target + tn, 'q', 4150U);
  long_target[tn + 4150] = '\0';
  cov_ea_http_exchange(&srv, port, "POST", long_target,
                       NULL, custom_ok, strlen(custom_ok), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  femu_server_destroy(&srv);
}

/* --- Suite 3: Strict Eventarc port over live loopback HTTP (auth, clock, CRUD, deliver) --- */

static FEMU_TEST_NOINLINE void test_cov_eventarc_strict_port_loopback(void) {
  const char *tok_ok = "ya29.cov-valid-scope";
  const char *tok_noscope = "ya29.cov-no-scope";
  femu_eventarc_oauth_cred_t creds[2];
  memset(creds, 0, sizeof(creds));
  femu_sha256(femu_slice_from_cstr(tok_ok), creds[0].digest);
  creds[0].has_cloud_platform = true;
  femu_sha256(femu_slice_from_cstr(tok_noscope), creds[1].digest);
  creds[1].has_cloud_platform = false;

  femu_profile_project_number_t pnums[1] = {
      {.project = femu_slice_from_cstr("demo-ea"), .number = 987654321012ULL},
  };

  femu_profile_t prof;
  memset(&prof, 0, sizeof(prof));
  prof.kind = FEMU_PROFILE_STRICT;
  prof.eventarc_authentication_production = true;
  prof.eventarc_oauth_configured = true;
  prof.eventarc_oauth_creds = creds;
  prof.eventarc_oauth_count = 2U;
  prof.auth_project_numbers = pnums;
  prof.auth_project_number_count = 1U;

  femu_server_config_t cfg;
  cov_ea_server_config(&cfg, "demo-ea", &prof);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_EVENTARC];
  CHECK(port != 0U);

  /* Register declared custom channel "orders" via manifest sync so publish triggers DELIVER path. */
  cov_ea_sync_sample_manifest(&srv);

  char resp[32768];
  const char *auth_ok = "Authorization: bEaReR   ya29.cov-valid-scope \t\r\n";

  /* Missing auth, non-Bearer scheme, non-ASCII auth header, oversized bearer token -> 401. */
  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels",
                       NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 401U);
  CHECK(strstr(cov_ea_body(resp), "CREDENTIALS_MISSING") != NULL);

  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels",
                       "Authorization: Basic dXNlcjpwYXNz\r\n", NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 401U);

  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels",
                       "Authorization: Bearer \x80" "bad\r\n", NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 401U);

  char big_auth[4200];
  memcpy(big_auth, "Authorization: Bearer ", 22U);
  memset(big_auth + 22U, 'x', 4110U);
  memcpy(big_auth + 4132U, "\r\n", 3U);
  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels",
                       big_auth, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 401U);

  /* Unknown well-formed token -> 401 with WWW-Authenticate invalid_token. */
  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels",
                       "Authorization: Bearer ya29.unknown-token\r\n", NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 401U);
  CHECK(strstr(resp, "WWW-Authenticate:") != NULL);
  CHECK(strstr(resp, "invalid_token") != NULL);

  /* Known token without cloud-platform scope -> 403 insufficient_scope. */
  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels",
                       "Authorization: Bearer ya29.cov-no-scope\r\n", NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 403U);
  CHECK(strstr(resp, "insufficient_scope") != NULL);

  /* Valid token: list channels using project number alias (auto-adopts declared "orders"). */
  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/987654321012/locations/us-central1/channels",
                       auth_ok, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  CHECK(strstr(cov_ea_body(resp), "projects/987654321012/locations/us-central1/channels/orders") != NULL);

  /* Strict publish onto declared channel "orders" -> exercises Outcome::Deliver & femu_ea_convert. */
  const char *strict_ev =
      "{\"events\":[{"
      "\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\","
      "\"id\":\"s-ev-1\",\"source\":\"//svc/orders\",\"specVersion\":\"1.0\","
      "\"type\":\"com.example.order.v1.created\","
      "\"attributes\":{"
      "\"datacontenttype\":{\"ceString\":\"application/json\"},"
      "\"time\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"},"
      "\"flag\":{\"ceBoolean\":true},"
      "\"count\":{\"ceInteger\":7},"
      "\"uri\":{\"ceUri\":\"https://example.test/a\"},"
      "\"raw\":{\"ceBytes\":\"AAE=\"},"
      "\"region\":{\"ceString\":\"us\"}},"
      "\"textData\":\"{\\\"id\\\":1}\""
      "}]}";
  cov_ea_http_exchange(&srv, port, "POST",
                       "/v1/projects/demo-ea/locations/us-central1/channels/orders:publishEvents",
                       auth_ok, strict_ev, strlen(strict_ev), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  CHECK(strstr(cov_ea_body(resp), "{}") != NULL);

  /* Create, get op, get channel, delete channel over strict HTTP port. */
  const char *create_body = "{\"name\":\"projects/demo-ea/locations/us-central1/channels/ch-live\"}";
  cov_ea_http_exchange(&srv, port, "POST",
                       "/v1/projects/demo-ea/locations/us-central1/channels?channelId=ch-live",
                       auth_ok, create_body, strlen(create_body), resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);
  char op_full[512];
  CHECK(cov_ea_extract_json_field(cov_ea_body(resp), "name", op_full, sizeof(op_full)));
  char op_target[600];
  snprintf(op_target, sizeof(op_target), "/v1/%s", op_full);
  cov_ea_http_exchange(&srv, port, "GET", op_target, auth_ok, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels/ch-live",
                       auth_ok, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  /* Long query string in strict mode hits heap query path. */
  char long_q[4400];
  int qn = snprintf(long_q, sizeof(long_q),
                    "/v1/projects/demo-ea/locations/us-central1/channels?unused=");
  CHECK(qn > 0);
  memset(long_q + qn, 'z', 4150U);
  long_q[qn + 4150] = '\0';
  cov_ea_http_exchange(&srv, port, "GET", long_q, auth_ok, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  cov_ea_http_exchange(&srv, port, "DELETE",
                       "/v1/projects/demo-ea/locations/us-central1/channels/ch-live",
                       auth_ok, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  /* Following/realtime clock path in ea_now_ns. */
  srv.clock.following = true;
  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels",
                       auth_ok, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  /* Out-of-range pinned clock (hi != 0) -> 400 INVALID_ARGUMENT. */
  srv.clock.following = false;
  srv.clock.now = (femu_i128_t){.hi = 1, .lo = 0U};
  cov_ea_http_exchange(&srv, port, "GET",
                       "/v1/projects/demo-ea/locations/us-central1/channels",
                       auth_ok, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 400U);
  CHECK(strstr(cov_ea_body(resp), "pinned clock") != NULL);

  /* Strict mode falls back to emulator route when strict route does not match. */
  cov_ea_http_exchange(&srv, port, "GET", "/google/getTriggers", NULL, NULL, 0U, resp, sizeof(resp));
  CHECK(cov_ea_status_code(resp) == 200U);

  femu_server_destroy(&srv);
}

/* --- Suite 4: Strict publish validation & attribute parsing edge cases --- */

static FEMU_TEST_NOINLINE void test_cov_eventarc_strict_validation(void) {
  femu_ea_channel_store_t *store = femu_ea_channel_store_create();
  CHECK(store != NULL);
  const char *ch_name = "projects/demo-ea/locations/us-central1/channels/val-ch";
  CHECK(femu_ea_channels_declare(store, ch_name, 1U));

  /* Register channel in a registry so valid publishes also exercise Outcome::Deliver formatting. */
  femu_ea_registry_t reg;
  femu_ea_registry_init(&reg, 16U, 65536U);
  femu_ea_parsed_trigger_t pt;
  char err[256];
  const char *tdef =
      "{\"eventTrigger\":{\"eventType\":\"com.ex.ev\","
      "\"channel\":\"projects/demo-ea/locations/us-central1/channels/val-ch\"}}";
  CHECK(femu_ea_parse_trigger("demo-ea", "t-val", (const uint8_t *)tdef, strlen(tdef),
                              &pt, err, sizeof(err)));
  CHECK(femu_ea_registry_register_parsed(&reg, "demo-ea", "t-val", &pt, "fnVal", err, sizeof(err)));

  femu_ea_strict_route_t route;
  cov_ea_make_route(&route, FEMU_EA_STRICT_ROUTE_PUBLISH, "demo-ea", "us-central1", "val-ch", NULL);
  femu_ea_strict_world_t world = {
      .project = "demo-ea",
      .request_id = "0123456789abcdef",
      .registry = &reg,
      .channels = store,
      .now_ns = 10U,
  };
  femu_ea_strict_ctx_t ctx = {0};
  femu_ea_strict_outcome_t out;

  /* Valid event with snake_case fields & all 6 attribute kinds -> DELIVER. */
  const char *all_attrs =
      "{\"events\":[{"
      "\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\","
      "\"id\":\"a1\",\"source\":\"//src\",\"spec_version\":\"1.0\",\"type\":\"com.ex.ev\","
      "\"attributes\":{"
      "\"datacontenttype\":{\"ce_string\":\"application/json\"},"
      "\"time\":{\"ce_timestamp\":\"2026-01-01T00:00:00Z\"},"
      "\"b\":{\"ce_boolean\":false},"
      "\"i\":{\"ce_integer\":0},"
      "\"u\":{\"ce_uri\":\"https://example.com/u\"},"
      "\"r\":{\"ce_uri_ref\":\"/rel/path\"},"
      "\"by\":{\"ce_bytes\":\"AA==\"}},"
      "\"text_data\":\"{\\\"k\\\":1}\"}]}";
  cov_ea_eval_json(&route, NULL, NULL, all_attrs, &world, &ctx, &out);
  CHECK(out.kind == FEMU_EA_OUTCOME_DELIVER && out.event_count == 1U && out.events_json[0] != NULL);
  CHECK(strstr(out.events_json[0], "\"ceBoolean\":false") != NULL);
  CHECK(strstr(out.events_json[0], "\"ceInteger\":0") != NULL);
  CHECK(strstr(out.events_json[0], "\"ceUri\":\"https://example.com/u\"") != NULL);
  CHECK(strstr(out.events_json[0], "\"ceBytes\":\"AA==\"") != NULL);
  CHECK(strstr(out.events_json[0], "\"ceTimestamp\":\"2026-01-01T00:00:00Z\"") != NULL);
  femu_ea_strict_outcome_free(&out);

  /* Negative cases: malformed body, non-object body, events null, events non-array. */
  static const struct {
    const char *body;
    uint16_t status;
    const char *needle;
  } cases[] = {
      {"{broken", 400U, "Invalid JSON payload"},
      {"[]", 400U, "Invalid JSON payload"},
      {"{\"events\":null}", 400U, "No events provided."},
      {"{\"events\":123}", 400U, "Invalid JSON payload"},
      {"{\"events\":[123]}", 400U, "Invalid JSON payload"},
      {"{\"events\":[{}]}", 400U, "Missing @type"},
      {"{\"events\":[{\"@type\":42}]}", 400U, "Missing @type"},
      {"{\"events\":[{\"@type\":\"type.googleapis.com/bad.Type\"}]}", 400U, "unknown type: bad.Type"},
      {"{\"events\":[{\"@type\":\"no-slash-type\"}]}", 400U, "unknown type: no-slash-type"},
      /* Unknown event field & attribute errors */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"extra\":1}]}", 400U, "extra"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":[]}]}", 400U, "attributes"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":1}}]}", 400U, "Invalid JSON payload"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{}}}]}", 400U, "Invalid JSON payload"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"badKey\":1}}}]}", 400U, "badKey"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceBoolean\":true,\"ceInteger\":1}}}]}", 400U, "oneof"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceBoolean\":\"yes\"}}}]}", 400U, "TYPE_BOOL"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceInteger\":9999999999}}}]}", 400U, "TYPE_INT32"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceInteger\":\"1\"}}}]}", 400U, "TYPE_INT32"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceString\":1}}}]}", 400U, "TYPE_STRING"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceUri\":1}}}]}", 400U, "TYPE_STRING"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceUriRef\":1}}}]}", 400U, "TYPE_STRING"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceBytes\":1}}}]}", 400U, "TYPE_BYTES"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceBytes\":\"!@#$\"}}}]}", 400U, "Base64 decoding failed"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceTimestamp\":1}}}]}", 400U, "Timestamp"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"attributes\":{\"a\":{\"ceTimestamp\":\"not-a-ts\"}}}]}", 400U, "Illegal timestamp"},
      /* Data oneof errors */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"textData\":1}]}", 400U, "TYPE_STRING"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"binaryData\":1}]}", 400U, "TYPE_BYTES"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"binaryData\":\"!@#\"}]}", 400U, "Base64 decoding failed"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"textData\":\"{}\",\"binaryData\":\"AA==\"}]}", 400U, "oneof"},
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"protoData\":{}}]}", 501U, "proto data"},
      /* Bare empty event dropped -> No events provided. */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\"}]}", 400U, "No events provided."},
      /* Missing required fields */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"1\"}]}", 400U, "Attribute 'source' cannot be empty."},
      /* Wrong time attribute type */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"time\":{\"ceString\":\"x\"},\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"}]}", 400U, "attribute 'time' is not valid"},
      /* Missing datacontenttype -> 404 */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"textData\":\"{}\"}]}", 404U, "datacontenttype"},
      /* Wrong datacontenttype + binaryData -> 400 with two violations */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"text/plain\"}},\"binaryData\":\"AA==\"}]}", 400U, "application/json"},
      /* Invalid JSON textData -> 400 */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{bad\"}]}", 400U, "not a valid json object"},
      /* Duplicate source + id in batch */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"d1\",\"source\":\"s1\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"},{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"d1\",\"source\":\"s1\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"}]}", 400U, "unique in a batch"},
      /* Repeated events arrays concatenated & duplicate source+id detected across them */
      {"{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"r1\",\"source\":\"s1\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"}],\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"r1\",\"source\":\"s1\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"}]}", 400U, "unique in a batch"},
  };

  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    cov_ea_eval_json(&route, NULL, NULL, cases[i].body, &world, &ctx, &out);
    CHECK(out.status == cases[i].status);
    CHECK(out.body != NULL && strstr(out.body, cases[i].needle) != NULL);
    femu_ea_strict_outcome_free(&out);
  }

  /* Too many events (101 events -> 400 OUT_OF_RANGE). */
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 8192U);
  femu_ea_buf_puts(&b, "{\"events\":[");
  for (size_t i = 0U; i < 101U; i++) {
    if (i > 0U) femu_ea_buf_putc(&b, ',');
    femu_ea_buf_printf(&b, "{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"e%zu\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"}", i);
  }
  femu_ea_buf_puts(&b, "]}");
  CHECK(!b.oom);
  cov_ea_eval_json(&route, NULL, NULL, b.buf, &world, &ctx, &out);
  CHECK(out.status == 400U && out.body && strstr(out.body, "OUT_OF_RANGE") != NULL);
  femu_ea_strict_outcome_free(&out);
  femu_ea_buf_free(&b);

  /* Too many attributes (97 custom attrs + 4 required = 101 > 100). */
  femu_ea_buf_init(&b, 4096U);
  femu_ea_buf_puts(&b, "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"e1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}");
  for (size_t i = 0U; i < 96U; i++) {
    femu_ea_buf_printf(&b, ",\"k%zu\":{\"ceString\":\"v\"}", i);
  }
  femu_ea_buf_puts(&b, "},\"textData\":\"{}\"}]}");
  CHECK(!b.oom);
  cov_ea_eval_json(&route, NULL, NULL, b.buf, &world, &ctx, &out);
  CHECK(out.status == 400U && out.body && strstr(out.body, "too many attributes") != NULL);
  femu_ea_strict_outcome_free(&out);
  femu_ea_buf_free(&b);

  /* Attribute key too large (254 chars -> "ce-" + 254 = 257 > 256). */
  char long_key[260];
  memset(long_key, 'k', 254U);
  long_key[254] = '\0';
  femu_ea_buf_init(&b, 1024U);
  femu_ea_buf_printf(&b, "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"e1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"},\"%s\":{\"ceString\":\"v\"}},\"textData\":\"{}\"}]}", long_key);
  CHECK(!b.oom);
  cov_ea_eval_json(&route, NULL, NULL, b.buf, &world, &ctx, &out);
  CHECK(out.status == 400U && out.body && strstr(out.body, "key that is too large") != NULL);
  femu_ea_strict_outcome_free(&out);
  femu_ea_buf_free(&b);

  /* Single event too large (> 524288 bytes). */
  size_t huge_td = 524500U;
  char *pad = (char *)malloc(huge_td + 1U);
  CHECK(pad != NULL);
  memset(pad, 'a', huge_td);
  pad[huge_td] = '\0';
  femu_ea_buf_init(&b, huge_td + 512U);
  femu_ea_buf_puts(&b, "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"big1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"\\\"");
  femu_ea_buf_put_bytes(&b, pad, huge_td);
  femu_ea_buf_puts(&b, "\\\"\"}]}");
  CHECK(!b.oom);
  cov_ea_eval_json(&route, NULL, NULL, b.buf, &world, &ctx, &out);
  CHECK(out.status == 400U && out.body && strstr(out.body, "is too large") != NULL);
  femu_ea_strict_outcome_free(&out);
  femu_ea_buf_free(&b);

  /* Mapped request size checks: 10000000 < mapped_sz <= 10485760, and mapped_sz > 10485760. */
  size_t chunk_td = 510000U;
  pad[chunk_td] = '\0';
  femu_ea_buf_init(&b, 12U * 1024U * 1024U);
  femu_ea_buf_puts(&b, "{\"events\":[");
  for (size_t i = 0U; i < 20U; i++) {
    if (i > 0U) femu_ea_buf_putc(&b, ',');
    femu_ea_buf_printf(&b, "{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"m%zu\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"\\\"", i);
    femu_ea_buf_put_bytes(&b, pad, chunk_td);
    femu_ea_buf_puts(&b, "\\\"\"}");
  }
  femu_ea_buf_puts(&b, "]}");
  CHECK(!b.oom);
  cov_ea_eval_json(&route, NULL, NULL, b.buf, &world, &ctx, &out);
  CHECK(out.status == 400U && out.body && strstr(out.body, "request_size is too large") != NULL);
  femu_ea_strict_outcome_free(&out);

  /* Append 1 more event -> > 10485760 bytes. */
  b.len -= 2U; /* strip "]}" */
  femu_ea_buf_puts(&b, ",{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"m20\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"t\",\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"\\\"");
  femu_ea_buf_put_bytes(&b, pad, chunk_td);
  femu_ea_buf_puts(&b, "\\\"\"}]}");
  CHECK(!b.oom);
  cov_ea_eval_json(&route, NULL, NULL, b.buf, &world, &ctx, &out);
  CHECK(out.status == 400U && out.body && strstr(out.body, "10485760 bytes") != NULL);
  femu_ea_strict_outcome_free(&out);
  femu_ea_buf_free(&b);
  free(pad);

  /* Publish to an absent channel -> 404 NOT_FOUND. */
  femu_ea_strict_route_t missing_route;
  cov_ea_make_route(&missing_route, FEMU_EA_STRICT_ROUTE_PUBLISH, "demo-ea", "us-central1", "no-such-ch", NULL);
  cov_ea_eval_json(&missing_route, NULL, NULL, all_attrs, &world, &ctx, &out);
  CHECK(out.status == 404U && out.body && strstr(out.body, "Associated channel does not exist.") != NULL);
  femu_ea_strict_outcome_free(&out);

  /* Mapped request size skip path when reserved attr name ("id") is present in attributes. */
  const char *reserved_attr =
      "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"ra1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"com.ex.ev\","
      "\"attributes\":{\"id\":{\"ceString\":\"dup\"},\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"}]}";
  cov_ea_eval_json(&route, NULL, NULL, reserved_attr, &world, &ctx, &out);
  CHECK(out.kind == FEMU_EA_OUTCOME_DELIVER);
  femu_ea_strict_outcome_free(&out);

  /* Mapped request size skip path when non-mapped attr kind (boolean) is present. */
  const char *bool_attr =
      "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"ba1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"com.ex.ev\","
      "\"attributes\":{\"b\":{\"ceBoolean\":true},\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"}]}";
  cov_ea_eval_json(&route, NULL, NULL, bool_attr, &world, &ctx, &out);
  CHECK(out.kind == FEMU_EA_OUTCOME_DELIVER);
  femu_ea_strict_outcome_free(&out);

  /* Mapped request size skip path when duplicate attribute name is present. */
  const char *dup_attr =
      "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"da1\",\"source\":\"s\",\"specVersion\":\"1.0\",\"type\":\"com.ex.ev\","
      "\"attributes\":{\"x\":{\"ceString\":\"1\"},\"x\":{\"ceString\":\"2\"},\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{}\"}]}";
  cov_ea_eval_json(&route, NULL, NULL, dup_attr, &world, &ctx, &out);
  CHECK(out.kind == FEMU_EA_OUTCOME_DELIVER);
  femu_ea_strict_outcome_free(&out);

  femu_ea_registry_destroy(&reg);
  femu_ea_channel_store_destroy(store);
}

/* --- Suite 5: Strict routes, channel lifecycle, pagination, location/auth edge cases --- */

static FEMU_TEST_NOINLINE void test_cov_eventarc_strict_channels_and_auth(void) {
  femu_ea_strict_route_t r;
  CHECK(!femu_ea_strict_route(NULL, "/v1/projects/p/locations/us-central1/channels", &r));
  CHECK(!femu_ea_strict_route("GET", NULL, &r));
  CHECK(!femu_ea_strict_route("GET", "/v1/projects/p/locations/", &r));
  CHECK(!femu_ea_strict_route("GET", "/v1/projects/p/locations/us-central1/other", &r));
  CHECK(!femu_ea_strict_route("GET", "/v1/projects/p/locations/us-central1/channelsX", &r));
  CHECK(!femu_ea_strict_route("GET", "/v1/projects/p/locations/us-central1/operations/a:b", &r));
  CHECK(femu_ea_strict_route("GET", "/v1/projects/p/locations/us-central1/operations/op-1", &r) &&
        r.kind == FEMU_EA_STRICT_ROUTE_GET_OPERATION && strcmp(r.operation, "op-1") == 0);
  CHECK(femu_ea_strict_route("GET", "/projects/p/locations/us-central1/channels", &r) &&
        r.kind == FEMU_EA_STRICT_ROUTE_LIST_CHANNELS);
  CHECK(femu_ea_strict_route("POST", "/v1/projects/p/locations/us-central1/channels", &r) &&
        r.kind == FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL);
  CHECK(femu_ea_strict_route("GET", "/v1/projects/p/locations/us-central1/channels/c1", &r) &&
        r.kind == FEMU_EA_STRICT_ROUTE_GET_CHANNEL);
  CHECK(femu_ea_strict_route("DELETE", "/v1/projects/p/locations/us-central1/channels/c1", &r) &&
        r.kind == FEMU_EA_STRICT_ROUTE_DELETE_CHANNEL);
  CHECK(femu_ea_strict_route("POST", "/v1/projects/p/locations/us-central1/channels/c1:publishEvents", &r) &&
        r.kind == FEMU_EA_STRICT_ROUTE_PUBLISH);
  CHECK(!femu_ea_strict_route("GET", "/v1/projects/p/locations/us-central1/channels/c1:publishEvents", &r));

  femu_ea_strict_outcome_free(NULL);
  CHECK(femu_ea_classify_token("  \t ya29.abc \t ") == FEMU_EA_CRED_WELL_FORMED);

  femu_ea_channel_store_t *store = femu_ea_channel_store_create();
  CHECK(store != NULL);
  femu_ea_channel_store_set_timing(store, (femu_ea_timing_t){1000ULL, 1000ULL});

  femu_ea_registry_t reg;
  femu_ea_registry_init(&reg, 16U, 65536U);
  femu_ea_parsed_trigger_t pt;
  char err[256];
  const char *decl =
      "{\"eventTrigger\":{\"eventType\":\"com.ex.d\","
      "\"channel\":\"projects/demo-ea/locations/us-central1/channels/decl-ch\"}}";
  CHECK(femu_ea_parse_trigger("demo-ea", "t-decl", (const uint8_t *)decl, strlen(decl),
                              &pt, err, sizeof(err)));
  CHECK(femu_ea_registry_register_parsed(&reg, "demo-ea", "t-decl", &pt, "fnDecl", err, sizeof(err)));

  femu_ea_strict_world_t world = {
      .project = "demo-ea",
      .request_id = "0123456789abcdef",
      .registry = &reg,
      .channels = store,
      .now_ns = 10000ULL,
  };
  femu_ea_strict_ctx_t ctx = {0};
  femu_ea_strict_outcome_t out;

  /* CREATE_CHANNEL edge cases: invalid JSON, empty name, missing channelId, bad location. */
  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL, "demo-ea", "us-central1", NULL, NULL);
  cov_ea_eval_json(&r, "channelId=a", NULL, "{bad", &world, &ctx, &out);
  CHECK(out.status == 400U);
  femu_ea_strict_outcome_free(&out);

  cov_ea_eval_json(&r, "channelId=a", NULL, "{}", &world, &ctx, &out);
  CHECK(out.status == 400U && strstr(out.body, "channel.name is empty") != NULL);
  femu_ea_strict_outcome_free(&out);

  cov_ea_eval_json(&r, NULL, NULL, "{\"name\":\"x\"}", &world, &ctx, &out);
  CHECK(out.status == 501U && strstr(out.body, "channelId") != NULL);
  femu_ea_strict_outcome_free(&out);

  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL, "demo-ea", "mars-north9", NULL, NULL);
  cov_ea_eval_json(&r, "channelId=a", NULL, "{\"name\":\"x\"}", &world, &ctx, &out);
  CHECK(out.status == 403U && strstr(out.body, "LOCATION_POLICY_VIOLATED") != NULL);
  femu_ea_strict_outcome_free(&out);

  /* GET_CHANNEL: absent (404), auto-adopted declared channel (200). */
  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_GET_CHANNEL, "demo-ea", "us-central1", "missing", NULL);
  cov_ea_eval_json(&r, NULL, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 404U);
  femu_ea_strict_outcome_free(&out);

  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_GET_CHANNEL, "demo-ea", "us-central1", "decl-ch", NULL);
  cov_ea_eval_json(&r, NULL, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 200U && strstr(out.body, "decl-ch") != NULL);
  femu_ea_strict_outcome_free(&out);

  /* DELETE_CHANNEL: declared channel (501), absent (404), created then deleted (200). */
  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_DELETE_CHANNEL, "demo-ea", "us-central1", "decl-ch", NULL);
  cov_ea_eval_json(&r, NULL, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 501U && strstr(out.body, "loaded function declares") != NULL);
  femu_ea_strict_outcome_free(&out);

  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_DELETE_CHANNEL, "demo-ea", "us-central1", "missing", NULL);
  cov_ea_eval_json(&r, NULL, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 404U);
  femu_ea_strict_outcome_free(&out);

  /* LIST_CHANNELS: empty location, pageToken errors (too long, malformed, wrong location, wildcard '-'). */
  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_LIST_CHANNELS, "demo-ea", "europe-west1", NULL, NULL);
  cov_ea_eval_json(&r, NULL, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 200U && strstr(out.body, "{}") != NULL);
  femu_ea_strict_outcome_free(&out);

  char long_tok[2120];
  memcpy(long_tok, "pageToken=", 10U);
  memset(long_tok + 10U, 'A', 2060U);
  long_tok[2070] = '\0';
  cov_ea_eval_json(&r, long_tok, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 400U && strstr(out.body, "invalid page token") != NULL);
  femu_ea_strict_outcome_free(&out);

  cov_ea_eval_json(&r, "pageToken=!!!", NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 400U && strstr(out.body, "invalid page token") != NULL);
  femu_ea_strict_outcome_free(&out);

  femu_ea_position_t pos;
  memset(&pos, 0, sizeof(pos));
  snprintf(pos.location, sizeof(pos.location), "us-central1");
  pos.project_number = femu_ea_project_number("demo-ea");
  snprintf(pos.id, sizeof(pos.id), "decl-ch");
  snprintf(pos.uid, sizeof(pos.uid), "00000000-0000-4000-8000-000000000001");
  char tok_buf[1024], qbuf[1100];
  CHECK(femu_ea_position_encode(&pos, tok_buf, sizeof(tok_buf)));
  snprintf(qbuf, sizeof(qbuf), "pageToken=%s", tok_buf);

  /* Different non-wildcard location -> 500 internal error with UUID. */
  cov_ea_eval_json(&r, qbuf, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 500U && strstr(out.body, "internal error has occurred") != NULL);
  femu_ea_strict_outcome_free(&out);

  /* Wildcard "-" location with pageToken -> 400 invalid pagination token. */
  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_LIST_CHANNELS, "demo-ea", "-", NULL, NULL);
  cov_ea_eval_json(&r, qbuf, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 400U && strstr(out.body, "invalid pagination token") != NULL);
  femu_ea_strict_outcome_free(&out);

  /* Unknown position in valid location -> 400 invalid page token. */
  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_LIST_CHANNELS, "demo-ea", "us-central1", NULL, NULL);
  cov_ea_eval_json(&r, qbuf, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 400U && strstr(out.body, "invalid page token") != NULL);
  femu_ea_strict_outcome_free(&out);

  /* Overlong pageSize -> 501 unobserved. */
  char long_ps[128];
  memcpy(long_ps, "pageSize=", 9U);
  memset(long_ps + 9U, '9', 80U);
  long_ps[89] = '\0';
  cov_ea_eval_json(&r, long_ps, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 501U);
  femu_ea_strict_outcome_free(&out);

  /* Auth paths: JWT, malformed, and unconfigured oauth accepting well-formed token. */
  ctx.auth_production = true;
  ctx.oauth.configured = false;
  cov_ea_eval_json(&r, NULL, "aaa.bbb.ccc", NULL, &world, &ctx, &out);
  CHECK(out.status == 401U && strstr(out.body, "UNAUTHENTICATED") != NULL);
  femu_ea_strict_outcome_free(&out);

  cov_ea_eval_json(&r, NULL, "not-a-valid-token", NULL, &world, &ctx, &out);
  CHECK(out.status == 401U && strstr(out.body, "CREDENTIALS_MISSING") != NULL);
  femu_ea_strict_outcome_free(&out);

  cov_ea_eval_json(&r, NULL, "ya29.anything", NULL, &world, &ctx, &out);
  CHECK(out.status == 200U);
  femu_ea_strict_outcome_free(&out);

  /* Default branch (FEMU_EA_STRICT_ROUTE_NONE) -> 404. */
  ctx.auth_production = false;
  cov_ea_make_route(&r, FEMU_EA_STRICT_ROUTE_NONE, "demo-ea", "us-central1", NULL, NULL);
  cov_ea_eval_json(&r, NULL, NULL, NULL, &world, &ctx, &out);
  CHECK(out.status == 404U);
  femu_ea_strict_outcome_free(&out);

  femu_ea_registry_destroy(&reg);
  femu_ea_channel_store_destroy(store);
}

#define FEMU_TEST_SUITES_COV_EVENTARC(X) \
  X(test_cov_eventarc_emulator_routes_and_triggers) \
  X(test_cov_eventarc_emulator_publish) \
  X(test_cov_eventarc_strict_port_loopback) \
  X(test_cov_eventarc_strict_validation) \
  X(test_cov_eventarc_strict_channels_and_auth)
