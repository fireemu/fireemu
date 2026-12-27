/* Test worlds: copies of a running daemon that share its data copy-on-write (native/io/femu_world_clone.c). Requests go
   over real sockets, with both inline and sharded reactors. Suites: FEMU_TEST_SUITES_WORLD_CLONE and
   test/suites/140-world-clone.suite. */

#include <sys/resource.h>

#include "femu_auth_internal.h"
#include "femu_appcheck_pool.h"
#include "femu_ps_port.h"
#include "femu_ps_service.h"
#include "femu_world_clone.h"
#include "femu_ref.h"
#include "femu_shard.h"
#include "femu_event_hub.h"
#include "femu_event_hub_rules.h"

extern bool femu_saml_remember(struct femu_saml_requests **table, const uint8_t scope[32], uint64_t generation,
                               femu_slice_t session, femu_slice_t request, int64_t now);

#define FEMU_TEST_SUITES_WORLD_CLONE(X) \
  X(test_world_clone_rules) \
  X(test_world_clone_routes) \
  X(test_world_clone_isolation) \
  X(test_world_clone_auth) \
  X(test_world_clone_clocks) \
  X(test_world_clone_security_rules) \
  X(test_world_clone_rule_coverage) \
  X(test_world_clone_lifecycle) \
  X(test_world_clone_deferred_free) \
  X(test_world_clone_nested_pump) \
  X(test_world_clone_shared_wait) \
  X(test_world_clone_failed_start) \
  X(test_world_clone_limits) \
  X(test_world_clone_functions) \
  X(test_world_clone_rtdb_snapshot_failures) \
  X(test_world_clone_sessions) \
  X(test_world_clone_links) \
  X(test_world_clone_context) \
  X(test_world_clone_saml_requests) \
  X(test_world_clone_admin) \
  X(test_world_clone_pubsub_registry) \
  X(test_world_clone_key_pool) \
  X(test_world_clone_app_check) \
  X(test_world_clone_declarations) \
  X(test_world_clone_services) \
  X(test_world_clone_max_worlds) \
  X(test_world_event_hub) \
  X(test_world_shard_ring) \
  X(test_world_shard_config) \
  X(test_world_shard_pool) \
  X(test_world_shard_roots) \
  X(test_world_shard_attach_failure) \
  X(test_world_shard_fatal)

#define WC_OWNER "Authorization: Bearer owner\r\n"
#define WC_DOCS "/v1/projects/demo-test/databases/(default)/documents"
#define WC_AUTH "/identitytoolkit.googleapis.com/v1"
#define WC_AUTH_ADMIN "/emulator/v1/projects/demo-test"
#define WC_BUCKET "demo-test.appspot.com"
#define WC_RTDB "?ns=demo-test-default-rtdb"
#define WC_PS "/v1/projects/demo-test"

static char g_wc_resp[262144];

/* The body of the answer; the status must be `status` and, unless it is NULL, `part` must be in the body. */
static const char *wc_send(femu_server_t *root, uint16_t port, const char *method, const char *path, const char *headers,
                           const char *body, unsigned status, const char *part) {
  s3_send(root, port, method, path, headers, body, body != NULL ? strlen(body) : 0U, g_wc_resp, sizeof(g_wc_resp));
  char line[32];
  snprintf(line, sizeof(line), "HTTP/1.1 %u ", status);
  const char *sep = strstr(g_wc_resp, "\r\n\r\n");
  bool ok = strncmp(g_wc_resp, line, strlen(line)) == 0 && sep != NULL && (part == NULL || strstr(sep + 4, part) != NULL);
  if (!ok) fprintf(stderr, "%s %s\n want %u %s\n got %.900s\n", method, path, status, part != NULL ? part : "", g_wc_resp);
  CHECK(ok);
  return sep + 4;
}

/* A request to the control port of `srv`, with its own token. */
static const char *wc_ctl(femu_server_t *root, const femu_server_t *srv, const char *method, const char *path,
                          const char *body, unsigned status, const char *part) {
  char auth[128];
  return wc_send(root, srv->bound_http_port, method, path, s3_bearer(srv, auth), body, status, part);
}

/* The text of `"key":"..."` in a JSON body, without unescaping. */
static void wc_text(const char *json, const char *key, char *out, size_t cap) {
  char mark[64];
  snprintf(mark, sizeof(mark), "\"%s\"", key);
  const char *at = strstr(json, mark);
  CHECK(at != NULL);
  at = strchr(at + strlen(mark), '"');
  CHECK(at != NULL);
  const char *end = strchr(at + 1, '"');
  CHECK(end != NULL && (size_t)(end - at) <= cap);
  memcpy(out, at + 1, (size_t)(end - at - 1));
  out[end - at - 1] = '\0';
}

typedef struct {
  femu_world_ref_t ref;
  char id[32];
  femu_server_t *srv;
} wc_world_t;

static wc_world_t wc_create(femu_server_t *root, const char *body) {
  wc_world_t w;
  const char *json = wc_ctl(root, root, "POST", "/v1/worlds", body, 201U, "\"state\":\"live\"");
  wc_text(json, "id", w.id, sizeof(w.id));
  w.ref.generation = strtoull(w.id + 1, NULL, 10);
  w.srv = femu_worlds_get(root, w.ref);
  CHECK(w.srv != NULL && w.srv != root);
  return w;
}

static void wc_delete(femu_server_t *root, const wc_world_t *w) {
  char path[64];
  snprintf(path, sizeof(path), "/v1/worlds/%s", w->id);
  wc_ctl(root, root, "DELETE", path, NULL, 200U, "\"state\":\"draining\"");
  CHECK(femu_worlds_get(root, w->ref) == NULL);
}

static uint16_t wc_db(const femu_server_t *srv) { return srv->bound_product_port[FEMU_PRODUCT_DATABASE]; }
static uint16_t wc_ps(const femu_server_t *srv) { return srv->bound_product_port[FEMU_PRODUCT_PUBSUB]; }

static void wc_start(femu_server_t *srv) {
  femu_server_config_t cfg;
  s3_config(&cfg, true, true);
  CHECK(femu_server_init(srv, &cfg));
}

/* --- The decisions alone (their contracts are proved; these rows pin the values the server gives them) --- */

static FEMU_TEST_NOINLINE void test_world_clone_rules(void) {
  enum { UNSAID = FEMU_WORLD_FUNCTIONS_UNSAID, NONE = FEMU_WORLD_FUNCTIONS_NONE, OWN = FEMU_WORLD_FUNCTIONS_ISOLATE };
  static const struct { bool nested, active; uint32_t mode; size_t held; uint64_t open, needed; uint32_t want; } k_admit[] = {
      {false, false, UNSAID, 0U, 10U, 20U, FEMU_WORLD_ADMIT_OK},
      {true, true, UNSAID, 32U, 10U, 20U, FEMU_WORLD_ADMIT_NESTED},
      {true, true, OWN, 0U, 10U, 20U, FEMU_WORLD_ADMIT_NESTED},
      {false, true, UNSAID, 0U, 10U, 20U, FEMU_WORLD_ADMIT_FUNCTIONS},
      {false, true, FEMU_WORLD_FUNCTIONS_UNKNOWN, 0U, 10U, 20U, FEMU_WORLD_ADMIT_FUNCTIONS},
      {false, true, NONE, 0U, 10U, 20U, FEMU_WORLD_ADMIT_OK},
      {false, true, OWN, 0U, 10U, 20U, FEMU_WORLD_ADMIT_OK},
      {false, false, NONE, 0U, 10U, 20U, FEMU_WORLD_ADMIT_OK},
      {false, false, OWN, 32U, 10U, 20U, FEMU_WORLD_ADMIT_NO_FUNCTIONS},
      {false, true, OWN, 32U, 10U, 20U, FEMU_WORLD_ADMIT_FULL},
      {false, false, UNSAID, 31U, 10U, 20U, FEMU_WORLD_ADMIT_OK},
      {false, false, UNSAID, 32U, 10U, 20U, FEMU_WORLD_ADMIT_FULL},
      {false, false, UNSAID, 0U, 236U, 20U, FEMU_WORLD_ADMIT_OK},
      {false, false, UNSAID, 0U, 237U, 20U, FEMU_WORLD_ADMIT_DESCRIPTORS},
      {false, false, UNSAID, 0U, 0U, 257U, FEMU_WORLD_ADMIT_DESCRIPTORS}};
  for (size_t i = 0U; i < sizeof(k_admit) / sizeof(k_admit[0]); i++) {
    CHECK(femu_world_admit(k_admit[i].nested, k_admit[i].active, k_admit[i].mode, k_admit[i].held, 32U, k_admit[i].open,
                           k_admit[i].needed, 256U) == k_admit[i].want);
  }
  CHECK(femu_world_admit(false, false, UNSAID, 0U, 32U, UINT64_MAX, UINT64_MAX, UINT64_MAX) == FEMU_WORLD_ADMIT_DESCRIPTORS);
  CHECK(femu_world_admit_status(FEMU_WORLD_ADMIT_OK) == 201U && femu_world_admit_status(FEMU_WORLD_ADMIT_NESTED) == 409U);
  CHECK(femu_world_admit_status(FEMU_WORLD_ADMIT_FUNCTIONS) == 409U && femu_world_admit_status(FEMU_WORLD_ADMIT_FULL) == 429U);
  CHECK(femu_world_admit_status(FEMU_WORLD_ADMIT_NO_FUNCTIONS) == 409U && femu_world_admit_status(FEMU_WORLD_ADMIT_DESCRIPTORS) == 429U);
  CHECK(femu_world_functions_mode(true, false) == NONE && femu_world_functions_mode(false, true) == OWN);
  CHECK(femu_world_functions_mode(false, false) == FEMU_WORLD_FUNCTIONS_UNKNOWN);
  CHECK(femu_world_runs_functions(true, OWN) && !femu_world_runs_functions(true, NONE) && !femu_world_runs_functions(false, OWN));
  CHECK(femu_world_descriptors(3U, 16U, false) == 20U && femu_world_descriptors(3U, 16U, true) == 20U + FEMU_WORLD_FUNCTIONS_DESCRIPTORS);
  CHECK(femu_world_publish(FEMU_WORLD_BUILDING, true, true, false, false) == FEMU_WORLD_LIVE);
  CHECK(femu_world_publish(FEMU_WORLD_BUILDING, true, true, true, true) == FEMU_WORLD_LIVE);
  CHECK(femu_world_publish(FEMU_WORLD_BUILDING, true, true, true, false) == FEMU_WORLD_DEAD);
  CHECK(femu_world_publish(FEMU_WORLD_BUILDING, false, true, true, true) == FEMU_WORLD_DEAD);
  CHECK(femu_world_publish(FEMU_WORLD_BUILDING, true, false, false, false) == FEMU_WORLD_DEAD);
  CHECK(femu_world_may_yield(true, true) && !femu_world_may_yield(false, true) && !femu_world_may_yield(true, false));
  CHECK(femu_world_drain(FEMU_WORLD_LIVE) == FEMU_WORLD_DRAINING && femu_world_drain(FEMU_WORLD_DEAD) == FEMU_WORLD_DEAD);
  CHECK(femu_world_may_free(FEMU_WORLD_DRAINING, false, 0U, false));
  CHECK(!femu_world_may_free(FEMU_WORLD_DRAINING, true, 0U, false) && !femu_world_may_free(FEMU_WORLD_DRAINING, false, 1U, false));
  CHECK(!femu_world_may_free(FEMU_WORLD_DRAINING, false, 0U, true) && !femu_world_may_free(FEMU_WORLD_LIVE, false, 0U, false));
  CHECK(femu_world_timeout(-1, -1) == -1 && femu_world_timeout(-1, 7) == 7 && femu_world_timeout(7, -1) == 7);
  CHECK(femu_world_timeout(3, 7) == 3 && femu_world_timeout(7, 3) == 3 && femu_world_timeout(0, 7) == 0);
  CHECK(femu_world_next_generation(0U) == 1U && femu_world_next_generation(UINT64_MAX) == 0U);
}

/* --- The control API --- */

static FEMU_TEST_NOINLINE void test_world_clone_routes(void) {
  femu_server_t srv;
  wc_start(&srv);
  wc_ctl(&srv, &srv, "GET", "/v1/worlds", NULL, 200U, "{\"worlds\":[]}");
  /* A page in a browser needs the control token to create or delete, on every daemon. */
  wc_send(&srv, srv.bound_http_port, "POST", "/v1/worlds", "Origin: http://localhost:3000\r\n", NULL, 403U, NULL);
  CHECK(femu_worlds_held(&srv) == 0U);

  wc_world_t a = wc_create(&srv, NULL);
  char want[256];
  snprintf(want, sizeof(want), "\"controlToken\":\"%s\"", a.srv->control_token);
  const char *json = strstr(g_wc_resp, "\r\n\r\n") + 4;
  CHECK(strstr(json, want) != NULL && strstr(g_wc_resp, "Cache-Control: no-store") != NULL);
  CHECK(strstr(json, "\"name\":\"w1\"") != NULL && strcmp(a.id, "w1") == 0);
  const struct { const char *key; uint16_t port; } endpoints[] = {
      {"control", a.srv->bound_http_port}, {"firestore", a.srv->bound_firestore_port}, {"auth", a.srv->bound_http_port},
      {"storage", a.srv->bound_firestore_port}, {"database", wc_db(a.srv)}, {"pubsub", wc_ps(a.srv)},
      {"FIRESTORE_EMULATOR_HOST", a.srv->bound_firestore_port}, {"FIREBASE_AUTH_EMULATOR_HOST", a.srv->bound_http_port},
      {"FIREBASE_STORAGE_EMULATOR_HOST", a.srv->bound_firestore_port}, {"FIREBASE_DATABASE_EMULATOR_HOST", wc_db(a.srv)},
      {"PUBSUB_EMULATOR_HOST", wc_ps(a.srv)}};
  for (size_t i = 0U; i < sizeof(endpoints) / sizeof(endpoints[0]); i++) {
    CHECK(endpoints[i].port != 0U);
    snprintf(want, sizeof(want), "\"%s\":\"127.0.0.1:%u\"", endpoints[i].key, (unsigned)endpoints[i].port);
    CHECK(strstr(json, want) != NULL);
  }
  /* The whole answer is one JSON document. */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_json_val_t doc;
  CHECK(femu_json_parse(femu_slice_from_cstr(json), &arena, &doc) == FEMU_JSON_OK && doc.kind == FEMU_JSON_OBJECT);
  const femu_json_val_t *env = femu_json_object_get(&doc, femu_slice_from_cstr("environment"));
  CHECK(env != NULL && env->kind == FEMU_JSON_OBJECT);
  const femu_json_val_t *project = femu_json_object_get(env, femu_slice_from_cstr("GCLOUD_PROJECT"));
  CHECK(project != NULL && femu_slice_eq(project->u.str_val, femu_slice_from_cstr("demo-test")));
  femu_arena_destroy(&arena);

  wc_send(&srv, srv.bound_http_port, "DELETE", "/v1/worlds/w1", "Origin: http://localhost:3000\r\n", NULL, 403U, NULL);
  CHECK(femu_worlds_live(&srv) == 1U);
  wc_world_t b = wc_create(&srv, "{\"name\":\"suite \\\"b\\\"\",\"functions\":\"none\"}");
  CHECK(strstr(g_wc_resp, "\"name\":\"suite \\\"b\\\"\"") != NULL && strcmp(b.id, "w2") == 0);

  /* Reading never shows a token, the daemon's included. */
  const char *const reads[] = {"/v1/worlds", "/v1/worlds/w1", "/v1/worlds/w2"};
  for (size_t i = 0U; i < 3U; i++) {
    json = wc_ctl(&srv, &srv, "GET", reads[i], NULL, 200U, "\"endpoints\":{");
    CHECK(strstr(json, "oken") == NULL && strstr(json, "TOKEN") == NULL && strstr(json, "environment") == NULL);
    CHECK(strstr(json, a.srv->control_token) == NULL && strstr(json, b.srv->control_token) == NULL &&
          strstr(json, srv.control_token) == NULL);
    CHECK((strstr(json, "\"id\":\"w1\"") != NULL) == (i != 2U) && (strstr(json, "\"id\":\"w2\"") != NULL) == (i != 1U));
  }

  /* A world is no place to create worlds from, and knows nothing of its siblings. */
  wc_ctl(&srv, a.srv, "POST", "/v1/worlds", NULL, 409U, "FAILED_PRECONDITION");
  wc_ctl(&srv, a.srv, "POST", "/v1/worlds", "{\"functions\":\"none\"}", 409U, "FAILED_PRECONDITION");
  wc_ctl(&srv, a.srv, "GET", "/v1/worlds", NULL, 404U, NULL);
  wc_ctl(&srv, a.srv, "DELETE", "/v1/worlds/w2", NULL, 404U, NULL);
  CHECK(femu_worlds_live(&srv) == 2U);

  static const char *const bad_bodies[] = {
      "[]", "{", "\"x\"", "{\"name\":1}", "{\"name\":\"\"}", "{\"name\":\"a\\u0000b\"}", "{\"name\":\"a\\nb\"}",
      "{\"name\":\"a\\u007fb\"}", "{\"functions\":\"all\"}", "{\"functions\":null}", "{\"functions\":true}", "{\"function\":\"none\"}"};
  for (size_t i = 0U; i < sizeof(bad_bodies) / sizeof(bad_bodies[0]); i++) {
    wc_ctl(&srv, &srv, "POST", "/v1/worlds", bad_bodies[i], 400U, "\"code\":400");
  }
  char long_name[256];
  snprintf(long_name, sizeof(long_name), "{\"name\":\"%0129d\"}", 0);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", long_name, 400U, "name");
  CHECK(femu_worlds_held(&srv) == 2U);
  static const char *const bad_ids[] = {"/v1/worlds/", "/v1/worlds/w0", "/v1/worlds/w3", "/v1/worlds/w01", "/v1/worlds/1",
                                        "/v1/worlds/w1x", "/v1/worlds/w", "/v1/worlds/w1/x", "/v1/worlds/w-1",
                                        "/v1/worlds/w99999999999999999999999"};
  for (size_t i = 0U; i < sizeof(bad_ids) / sizeof(bad_ids[0]); i++) {
    wc_ctl(&srv, &srv, "GET", bad_ids[i], NULL, 404U, NULL);
    wc_ctl(&srv, &srv, "DELETE", bad_ids[i], NULL, 404U, NULL);
  }
  wc_ctl(&srv, &srv, "PUT", "/v1/worlds", "{}", 405U, NULL);
  CHECK(strstr(g_wc_resp, "\r\nAllow: GET, POST\r\n") != NULL);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds/w1", "{}", 405U, NULL);
  CHECK(strstr(g_wc_resp, "\r\nAllow: GET, DELETE\r\n") != NULL);
  wc_ctl(&srv, &srv, "GET", "/v1/worldsx", NULL, 404U, NULL);

  /* Deleting again answers the same; the id never comes back, although its row is used again. */
  wc_delete(&srv, &a);
  wc_ctl(&srv, &srv, "DELETE", "/v1/worlds/w1", NULL, 200U, "{\"id\":\"w1\",\"state\":\"dead\"}");
  wc_ctl(&srv, &srv, "GET", "/v1/worlds/w1", NULL, 404U, NULL);
  wc_world_t c = wc_create(&srv, "{\"name\":\"\\u3042\"}");
  CHECK(strcmp(c.id, "w3") == 0 && femu_worlds_get(&srv, a.ref) == NULL);
  wc_ctl(&srv, &srv, "DELETE", "/v1/worlds/w1", NULL, 200U, "\"dead\"");
  CHECK(femu_worlds_get(&srv, c.ref) == c.srv && femu_worlds_live(&srv) == 2U);
  femu_server_destroy(&srv); /* with two worlds alive */
}

/* --- Isolation --- */

static void wc_put_all(femu_server_t *root, const femu_server_t *srv, const char *value) {
  char body[256];
  snprintf(body, sizeof(body), "{\"fields\":{\"v\":{\"stringValue\":\"%s\"}}}", value);
  wc_send(root, srv->bound_firestore_port, "PATCH", WC_DOCS "/items/one", WC_OWNER, body, 200U, value);
  wc_send(root, srv->bound_firestore_port, "POST", "/upload/storage/v1/b/" WC_BUCKET "/o?uploadType=media&name=a.txt",
          WC_OWNER "Content-Type: text/plain\r\n", value, 200U, "a.txt");
  snprintf(body, sizeof(body), "\"%s\"", value);
  wc_send(root, wc_db(srv), "PUT", "/k.json" WC_RTDB, WC_OWNER, body, 200U, value);
}

static void wc_expect_all(femu_server_t *root, const femu_server_t *srv, const char *value) {
  wc_send(root, srv->bound_firestore_port, "GET", WC_DOCS "/items/one", WC_OWNER, NULL, 200U, value);
  CHECK(strcmp(wc_send(root, srv->bound_firestore_port, "GET", "/storage/v1/b/" WC_BUCKET "/o/a.txt?alt=media", WC_OWNER, NULL,
                       200U, NULL),
               value) == 0);
  wc_send(root, wc_db(srv), "GET", "/k.json" WC_RTDB, WC_OWNER, NULL, 200U, value);
}

static void wc_publish(femu_server_t *root, const femu_server_t *srv, const char *data) {
  char body[128];
  snprintf(body, sizeof(body), "{\"messages\":[{\"data\":\"%s\"}]}", data);
  wc_send(root, wc_ps(srv), "POST", WC_PS "/topics/topic1:publish", NULL, body, 200U, "messageIds");
}

static FEMU_TEST_NOINLINE void test_world_clone_isolation(void) {
  femu_server_t srv;
  wc_start(&srv);
  wc_put_all(&srv, &srv, "seed");
  wc_send(&srv, wc_ps(&srv), "PUT", WC_PS "/topics/topic1", NULL, "{}", 200U, "topics/topic1");
  wc_send(&srv, wc_ps(&srv), "PUT", WC_PS "/subscriptions/sub1", NULL, "{\"topic\":\"projects/demo-test/topics/topic1\"}", 200U,
          "subscriptions/sub1");
  wc_publish(&srv, &srv, "c2VlZA==");

  /* A large collection shows that a world costs no node of it. */
  char path[128];
  for (int i = 0; i < 200; i++) {
    snprintf(path, sizeof(path), WC_DOCS "/many/d%03d", i);
    wc_send(&srv, srv.bound_firestore_port, "PATCH", path, WC_OWNER, "{\"fields\":{}}", 200U, NULL);
  }
  size_t nodes = femu_btree_debug_live_nodes();
  femu_world_ref_t ref;
  CHECK(femu_worlds_create(&srv, femu_slice_from_cstr("direct"), FEMU_WORLD_FUNCTIONS_UNSAID, &ref) == FEMU_WORLD_ADMIT_OK);
  CHECK(femu_btree_debug_live_nodes() == nodes);
  CHECK(femu_worlds_get(&srv, ref)->services.auth_store.root == srv.services.auth_store.root);
  CHECK(femu_worlds_get(&srv, ref)->services.storage_store.root == srv.services.storage_store.root);
  CHECK(femu_worlds_get(&srv, ref)->services.firestore_store->root == srv.services.firestore_store->root);
  CHECK(femu_worlds_delete(&srv, ref) && !femu_worlds_delete(&srv, ref));

  wc_world_t a = wc_create(&srv, NULL), b = wc_create(&srv, NULL);
  wc_expect_all(&srv, a.srv, "seed");
  wc_expect_all(&srv, b.srv, "seed");

  /* The same project, document, object and key everywhere, in an order in which each write could show elsewhere. */
  wc_put_all(&srv, &srv, "parent");
  wc_expect_all(&srv, a.srv, "seed");
  wc_put_all(&srv, a.srv, "world-a");
  wc_expect_all(&srv, &srv, "parent");
  wc_expect_all(&srv, b.srv, "seed");
  wc_put_all(&srv, b.srv, "world-b");
  wc_expect_all(&srv, &srv, "parent");
  wc_expect_all(&srv, a.srv, "world-a");
  wc_expect_all(&srv, b.srv, "world-b");
  wc_send(&srv, a.srv->bound_firestore_port, "DELETE", WC_DOCS "/items/one", WC_OWNER, NULL, 200U, NULL);
  wc_send(&srv, a.srv->bound_firestore_port, "GET", WC_DOCS "/items/one", WC_OWNER, NULL, 404U, NULL);
  wc_send(&srv, srv.bound_firestore_port, "GET", WC_DOCS "/items/one", WC_OWNER, NULL, 200U, "parent");

  /* A reset empties one world. */
  wc_ctl(&srv, b.srv, "POST", "/reset", "{}", 200U, NULL);
  wc_send(&srv, b.srv->bound_firestore_port, "GET", WC_DOCS "/items/one", WC_OWNER, NULL, 404U, NULL);
  wc_expect_all(&srv, &srv, "parent");
  wc_send(&srv, wc_db(a.srv), "GET", "/k.json" WC_RTDB, WC_OWNER, NULL, 200U, "world-a");

  /* Each server delivers the message it held at the copy, and none delivers another one's. */
  wc_publish(&srv, a.srv, "YQ==");
  static const char k_pull[] = "{\"maxMessages\":10,\"returnImmediately\":true}";
  const char *got = wc_send(&srv, wc_ps(a.srv), "POST", WC_PS "/subscriptions/sub1:pull", NULL, k_pull, 200U, "c2VlZA==");
  CHECK(strstr(got, "YQ==") != NULL);
  got = wc_send(&srv, wc_ps(&srv), "POST", WC_PS "/subscriptions/sub1:pull", NULL, k_pull, 200U, "c2VlZA==");
  CHECK(strstr(got, "YQ==") == NULL);
  wc_send(&srv, wc_ps(a.srv), "DELETE", WC_PS "/topics/topic1", NULL, NULL, 200U, NULL);
  wc_send(&srv, wc_ps(&srv), "GET", WC_PS "/topics/topic1", NULL, NULL, 200U, "topics/topic1");

  /* What a world wrote is freed with it, and the parent's data stays whole. */
  wc_delete(&srv, &a);
  wc_delete(&srv, &b);
  (void)femu_server_step(&srv, 0);
  CHECK(femu_worlds_held(&srv) == 0U);
  wc_expect_all(&srv, &srv, "parent");
  femu_server_destroy(&srv);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- Accounts, tokens and action links --- */

static FEMU_TEST_NOINLINE void test_world_clone_auth(void) {
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, true, true);
  cfg.require_control_auth = true;
  CHECK(femu_server_init(&srv, &cfg));
  wc_send(&srv, srv.bound_http_port, "POST", "/v1/worlds", NULL, NULL, 401U, NULL);
  CHECK(femu_worlds_held(&srv) == 0U);
  static const char k_login[] = "{\"email\":\"a@example.com\",\"password\":\"secret1\",\"returnSecureToken\":true}";
  static const char k_wrong[] = "{\"email\":\"a@example.com\",\"password\":\"secret2\",\"returnSecureToken\":true}";
  char refresh[2048], body[4096], link[1024], host[64];
  const char *json = wc_send(&srv, srv.bound_http_port, "POST", WC_AUTH "/accounts:signUp?key=k", NULL, k_login, 200U, "idToken");
  wc_text(json, "refreshToken", refresh, sizeof(refresh));
  wc_send(&srv, srv.bound_http_port, "POST", WC_AUTH "/accounts:sendOobCode?key=k", NULL,
          "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a@example.com\"}", 200U, NULL);

  wc_world_t a = wc_create(&srv, NULL), b = wc_create(&srv, NULL);
  CHECK(strcmp(a.srv->control_token, srv.control_token) != 0 && strcmp(a.srv->control_token, b.srv->control_token) != 0);
  CHECK(!femu_slice_eq(a.srv->services.jwt_secret, srv.services.jwt_secret));
  CHECK(!femu_slice_eq(a.srv->services.jwt_secret, b.srv->services.jwt_secret));

  /* The seeded user signs in everywhere with the password alone. */
  const femu_server_t *const servers[] = {&srv, a.srv, b.srv};
  for (size_t i = 0U; i < 3U; i++) {
    wc_send(&srv, servers[i]->bound_http_port, "POST", WC_AUTH "/accounts:signInWithPassword?key=k", NULL, k_login, 200U, "idToken");
    wc_send(&srv, servers[i]->bound_http_port, "POST", WC_AUTH "/accounts:signInWithPassword?key=k", NULL, k_wrong, 400U, NULL);
    /* Its control API takes its own token only. */
    for (size_t j = 0U; j < 3U; j++) {
      char auth[128];
      wc_send(&srv, servers[i]->bound_http_port, "POST", "/v1/sessions/default/clock:advance", s3_bearer(servers[j], auth),
              "{\"millis\":0}", i == j ? 200U : 401U, NULL);
    }
  }
  /* A session of the parent is not one of the world. */
  snprintf(body, sizeof(body), "{\"grantType\":\"refresh_token\",\"refreshToken\":\"%s\"}", refresh);
  wc_send(&srv, srv.bound_http_port, "POST", "/securetoken.googleapis.com/v1/token?key=k", NULL, body, 200U, "id_token");
  wc_send(&srv, a.srv->bound_http_port, "POST", "/securetoken.googleapis.com/v1/token?key=k", NULL, body, 400U, NULL);

  /* The link sent before the copy points at the server that lists it, and its code works there alone. */
  for (size_t i = 0U; i < 3U; i++) {
    json = wc_ctl(&srv, servers[i], "GET", WC_AUTH_ADMIN "/oobCodes", NULL, 200U, "oobLink");
    wc_text(json, "oobLink", link, sizeof(link));
    snprintf(host, sizeof(host), "http://127.0.0.1:%u/", (unsigned)servers[i]->bound_http_port);
    CHECK(strncmp(link, host, strlen(host)) == 0);
  }
  char code[256];
  wc_text(json, "oobCode", code, sizeof(code));
  snprintf(body, sizeof(body), "{\"oobCode\":\"%s\",\"newPassword\":\"changed1\"}", code);
  wc_send(&srv, a.srv->bound_http_port, "POST", WC_AUTH "/accounts:resetPassword?key=k", NULL, body, 200U, NULL);
  wc_send(&srv, a.srv->bound_http_port, "POST", WC_AUTH "/accounts:signInWithPassword?key=k", NULL, k_login, 400U, NULL);
  wc_send(&srv, srv.bound_http_port, "POST", WC_AUTH "/accounts:signInWithPassword?key=k", NULL, k_login, 200U, NULL);
  wc_send(&srv, b.srv->bound_http_port, "POST", WC_AUTH "/accounts:signInWithPassword?key=k", NULL, k_login, 200U, NULL);

  /* Users made after the copy, and a user deleted in one world. */
  wc_send(&srv, a.srv->bound_http_port, "POST", WC_AUTH "/accounts:signUp?key=k", NULL,
          "{\"email\":\"only-a@example.com\",\"password\":\"secret1\"}", 200U, NULL);
  wc_ctl(&srv, b.srv, "DELETE", WC_AUTH_ADMIN "/accounts", NULL, 200U, NULL);
  for (size_t i = 0U; i < 3U; i++) {
    json = wc_send(&srv, servers[i]->bound_http_port, "POST", WC_AUTH "/projects/demo-test/accounts:query", WC_OWNER, "{}", 200U, NULL);
    CHECK((strstr(json, "\"a@example.com\"") != NULL) == (i != 2U));
    CHECK((strstr(json, "only-a@example.com") != NULL) == (i == 1U));
  }
  femu_server_destroy(&srv);
}

/* --- Clocks --- */

static FEMU_TEST_NOINLINE void test_world_clone_clocks(void) {
  femu_server_t srv;
  wc_start(&srv);
  wc_ctl(&srv, &srv, "POST", "/v1/sessions/default/clock:advance", "{\"seconds\":60}", 200U, "2023-11-14T23:04:20.123456789Z");
  wc_world_t a = wc_create(&srv, NULL), b = wc_create(&srv, NULL);
  static const char k_session[] = "/v1/sessions/default";
  wc_ctl(&srv, a.srv, "GET", k_session, NULL, 200U, "2023-11-14T23:04:20.123456789Z");
  wc_ctl(&srv, a.srv, "POST", "/v1/sessions/default/clock:advance", "{\"seconds\":3600}", 200U, "2023-11-15T00:04:20.123456789Z");
  wc_ctl(&srv, a.srv, "GET", k_session, NULL, 200U, "2023-11-15T00:04:20.123456789Z");
  wc_ctl(&srv, &srv, "GET", k_session, NULL, 200U, "2023-11-14T23:04:20.123456789Z");
  wc_ctl(&srv, b.srv, "GET", k_session, NULL, 200U, "2023-11-14T23:04:20.123456789Z");
  wc_ctl(&srv, &srv, "POST", "/v1/sessions/default/clock:advance", "{\"seconds\":1}", 200U, "2023-11-14T23:04:21.123456789Z");
  wc_ctl(&srv, a.srv, "GET", k_session, NULL, 200U, "2023-11-15T00:04:20.123456789Z");
  wc_ctl(&srv, b.srv, "GET", k_session, NULL, 200U, "2023-11-14T23:04:20.123456789Z");
  /* A document written in the world carries the world's time. */
  wc_send(&srv, a.srv->bound_firestore_port, "PATCH", WC_DOCS "/items/t", WC_OWNER, "{\"fields\":{}}", 200U, "2023-11-15T00:04:20");
  wc_send(&srv, srv.bound_firestore_port, "PATCH", WC_DOCS "/items/t", WC_OWNER, "{\"fields\":{}}", 200U, "2023-11-14T23:04:21");
  femu_server_destroy(&srv);
}

/* --- Security Rules --- */

#define WC_FS_RULES \
  "rules_version = '2';\nservice cloud.firestore {\n match /databases/{db}/documents {\n" \
  "  match /open/{id} { allow read, write: if true; }\n  match /shut/{id} { allow read, write: if false; }\n }\n}\n"
#define WC_ST_RULES \
  "rules_version = '2';\nservice firebase.storage {\n match /b/{b}/o {\n" \
  "  match /open/{f} { allow read, write: if true; }\n }\n}\n"

static void wc_expect_rules(femu_server_t *root, const femu_server_t *srv) {
  /* The very first request a server gets is one its rules refuse. */
  wc_send(root, srv->bound_firestore_port, "PATCH", WC_DOCS "/shut/x", NULL, "{\"fields\":{}}", 403U, NULL);
  wc_send(root, srv->bound_firestore_port, "PATCH", WC_DOCS "/open/x", NULL, "{\"fields\":{}}", 200U, NULL);
  wc_send(root, srv->bound_firestore_port, "GET", WC_DOCS "/shut/x", WC_OWNER, NULL, 404U, NULL);
  wc_send(root, srv->bound_firestore_port, "POST", "/v0/b/" WC_BUCKET "/o?name=shut%2Fx", "Content-Type: text/plain\r\n", "x", 403U, NULL);
  wc_send(root, srv->bound_firestore_port, "POST", "/v0/b/" WC_BUCKET "/o?name=open%2Fx", "Content-Type: text/plain\r\n", "x", 200U, NULL);
  wc_send(root, wc_db(srv), "PUT", "/shut.json" WC_RTDB, NULL, "1", 401U, NULL);
  wc_send(root, wc_db(srv), "PUT", "/open.json" WC_RTDB, NULL, "1", 200U, NULL);
}

static void wc_start_ruled(femu_server_t *srv) {
  femu_server_config_t cfg;
  s3_config(&cfg, true, true);
  cfg.firestore_rules = femu_slice_from_cstr(WC_FS_RULES);
  cfg.storage_rules = femu_slice_from_cstr(WC_ST_RULES);
  CHECK(femu_server_init(srv, &cfg));
  wc_send(srv, wc_db(srv), "PUT", "/.settings/rules.json" WC_RTDB, WC_OWNER,
          "{\"rules\":{\"open\":{\".read\":true,\".write\":true}}}", 200U, NULL);
}

static FEMU_TEST_NOINLINE void test_world_clone_security_rules(void) {
  femu_server_t srv;
  wc_start_ruled(&srv);
  wc_world_t a = wc_create(&srv, NULL), b = wc_create(&srv, NULL);
  CHECK(a.srv->services.active_rules->program == srv.services.active_rules->program);
  CHECK(a.srv->services.storage_rules->program == srv.services.storage_rules->program);
  CHECK(a.srv->services.active_rules_source != srv.services.active_rules_source);
  CHECK(a.srv->services.storage_rules_source != srv.services.storage_rules_source);
  wc_expect_rules(&srv, a.srv);
  /* Opening one world opens no other. */
  wc_ctl(&srv, a.srv, "PUT", "/v1/rules",
         "{\"source\":\"service cloud.firestore { match /databases/{d}/documents { match /{x=**} { allow read, write: if true; } } }\"}",
         200U, "loaded");
  wc_send(&srv, wc_db(a.srv), "PUT", "/.settings/rules.json" WC_RTDB, WC_OWNER, "{\"rules\":{\".read\":true,\".write\":true}}", 200U, NULL);
  wc_send(&srv, a.srv->bound_firestore_port, "PATCH", WC_DOCS "/shut/x", NULL, "{\"fields\":{}}", 200U, NULL);
  wc_send(&srv, wc_db(a.srv), "PUT", "/shut.json" WC_RTDB, NULL, "1", 200U, NULL);
  CHECK(a.srv->services.active_rules->program != srv.services.active_rules->program);
  CHECK(b.srv->services.active_rules->program == srv.services.active_rules->program);
  wc_expect_rules(&srv, b.srv);
  wc_expect_rules(&srv, &srv);
  /* A changed but valid source and a changed profile must each recompile. */
  char *word = strstr(srv.services.active_rules_source, "false");
  CHECK(word != NULL);
  memcpy(word, "true ", 5U);
  wc_world_t edited = wc_create(&srv, NULL);
  CHECK(edited.srv->services.active_rules->program != srv.services.active_rules->program);
  wc_send(&srv, edited.srv->bound_firestore_port, "PATCH", WC_DOCS "/shut/x", NULL, "{\"fields\":{}}", 200U, NULL);
  memcpy(word, "false", 5U);
  srv.services.profile.lone_surrogates = srv.services.profile.lone_surrogates == FEMU_LONE_SURROGATES_PRODUCTION
      ? FEMU_LONE_SURROGATES_OFFICIAL : FEMU_LONE_SURROGATES_PRODUCTION;
  wc_world_t changed = wc_create(&srv, NULL);
  CHECK(changed.srv->services.active_rules->program != srv.services.active_rules->program);
  CHECK(changed.srv->services.storage_rules->program != srv.services.storage_rules->program);
  femu_server_destroy(&srv);
}

/* The report of each server counts its own requests against shared code. */
static FEMU_TEST_NOINLINE void test_world_clone_rule_coverage(void) {
  static char before[sizeof(g_wc_resp)];
  static const char k_report[] = "/emulator/v1/projects/demo-test:ruleCoverage";
  femu_server_t srv;
  wc_start_ruled(&srv);
  wc_send(&srv, srv.bound_firestore_port, "GET", WC_DOCS "/shut/x", NULL, NULL, 403U, NULL);
  strcpy(before, wc_send(&srv, srv.bound_firestore_port, "GET", k_report, WC_OWNER, NULL, 200U, "report"));
  wc_world_t a = wc_create(&srv, NULL);
  femu_cel_coverage_t *root = femu_cel_coverage(srv.services.active_rules, FEMU_CEL_SERVICE_FIRESTORE);
  femu_cel_coverage_t *copy = femu_cel_coverage(a.srv->services.active_rules, FEMU_CEL_SERVICE_FIRESTORE);
  CHECK(root != copy && root->positions != NULL && root->positions == copy->positions);
  CHECK(root->observations > 0U && copy->counts == NULL && copy->observations == 0U);
  strcpy(before, wc_send(&srv, srv.bound_firestore_port, "GET", k_report, WC_OWNER, NULL, 200U, before));
  for (int i = 0; i < 3; i++) wc_send(&srv, a.srv->bound_firestore_port, "GET", WC_DOCS "/open/x", NULL, NULL, 404U, NULL);
  CHECK(strcmp(wc_send(&srv, a.srv->bound_firestore_port, "GET", k_report, WC_OWNER, NULL, 200U, "report"), before) != 0);
  CHECK(strcmp(wc_send(&srv, srv.bound_firestore_port, "GET", k_report, WC_OWNER, NULL, 200U, "report"), before) == 0);
  femu_server_destroy(&srv);
}

/* --- Lifetime --- */

/* The descriptors and nodes a daemon without open connections has. */
typedef struct {
  size_t fds, nodes;
} wc_held_t;

static wc_held_t wc_settle(femu_server_t *srv) {
  uint64_t until = femu_product_now_ms() + 5000U;
  while (ds_active(srv) > 0U && femu_product_now_ms() < until) (void)femu_server_step(srv, 1);
  (void)femu_server_step(srv, 0);
  CHECK(ds_active(srv) == 0U);
  return (wc_held_t){ds_open_fds(), femu_btree_debug_live_nodes()};
}

/* No world is left, nor anything one held. */
static void wc_expect_held(femu_server_t *srv, wc_held_t want) {
  wc_held_t got = wc_settle(srv);
  if (got.fds != want.fds || got.nodes != want.nodes) {
    fprintf(stderr, "descriptors %zu, want %zu; nodes %zu, want %zu\n", got.fds, want.fds, got.nodes, want.nodes);
  }
  CHECK(femu_worlds_live(srv) == 0U && femu_worlds_held(srv) == 0U && got.fds == want.fds && got.nodes == want.nodes);
}

static FEMU_TEST_NOINLINE void test_world_clone_lifecycle(void) {
  femu_server_t srv;
  wc_start(&srv);
  wc_put_all(&srv, &srv, "seed");
  wc_held_t base = wc_settle(&srv);
  for (int round = 0; round < 40; round++) {
    wc_world_t w[3];
    for (int i = 0; i < 3; i++) w[i] = wc_create(&srv, NULL);
    CHECK(femu_worlds_live(&srv) == 3U && ds_open_fds() > base.fds);
    wc_put_all(&srv, w[round % 3].srv, "changed");
    /* A connection still open when its world goes. */
    uint16_t port = w[1].srv->bound_http_port;
    int fd = m7_connect_loopback(port);
    for (int i = 0; i < 3; i++) (void)femu_server_step(&srv, 1);
    for (int i = 0; i < 3; i++) wc_delete(&srv, &w[(i + round) % 3]);
    (void)femu_server_step(&srv, 0);
    CHECK(femu_worlds_live(&srv) == 0U && femu_worlds_held(&srv) == 0U);
    char byte;
    CHECK(read(fd, &byte, 1U) <= 0);
    close(fd);
    wc_expect_held(&srv, base);
  }
  wc_expect_all(&srv, &srv, "seed");
  femu_server_destroy(&srv);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* A world closed in the middle of a turn keeps its memory until the outermost turn has ended. */
static FEMU_TEST_NOINLINE void test_world_clone_deferred_free(void) {
  femu_server_t srv;
  wc_start(&srv);
  wc_world_t a = wc_create(&srv, NULL), b = wc_create(&srv, NULL);
  srv.turn_depth = 1U; /* as inside femu_server_step */
  CHECK(femu_worlds_delete(&srv, a.ref));
  femu_worlds_reap(&srv);
  CHECK(femu_worlds_live(&srv) == 1U && femu_worlds_held(&srv) == 2U);
  CHECK(a.srv->stop_requested && !b.srv->stop_requested);
  CHECK(a.srv->control_listen_fd == -1 && a.srv->firestore_listen_fd == -1 && a.srv->product_listen_fd[FEMU_PRODUCT_DATABASE] == -1);
  femu_server_pump_reentrant_once(&srv, 0); /* a request of the root waits meanwhile */
  CHECK(femu_worlds_held(&srv) == 2U && a.srv->world_parent == &srv);
  /* The daemon makes no world while one of its requests waits. */
  srv.nested_pump = true;
  femu_world_ref_t ref;
  CHECK(femu_worlds_create(&srv, femu_slice_from_cstr(""), FEMU_WORLD_FUNCTIONS_UNSAID, &ref) == FEMU_WORLD_BUSY && ref.generation == 0U);
  srv.nested_pump = false;
  srv.turn_depth = 0U;
  srv.nested_pump = true;
  femu_worlds_reap(&srv);
  CHECK(femu_worlds_held(&srv) == 2U);
  srv.nested_pump = false;
  femu_worlds_reap(&srv);
  CHECK(femu_worlds_held(&srv) == 1U && femu_worlds_get(&srv, b.ref) == b.srv);
  /* A world whose own turn fails is closed alone. */
  b.srv->stop_requested = true;
  (void)femu_server_step(&srv, 0);
  CHECK(femu_worlds_held(&srv) == 0U && !srv.stop_requested);
  wc_ctl(&srv, &srv, "GET", "/v1/worlds", NULL, 200U, "[]");
  femu_server_destroy(&srv);
}

/* While a request of the daemon waits inside a nested pump, the worlds go on answering. */
static FEMU_TEST_NOINLINE void test_world_clone_nested_pump(void) {
  femu_server_t srv;
  wc_start(&srv);
  wc_world_t w[2] = {wc_create(&srv, NULL), wc_create(&srv, NULL)};
  srv.turn_depth = 1U;
  int fd[2];
  size_t got[2] = {0U, 0U};
  static char answer[2][4096];
  for (int i = 0; i < 2; i++) {
    char req[128];
    int n = snprintf(req, sizeof(req), "GET /v1/sessions/default HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                     (unsigned)w[i].srv->bound_http_port);
    fd[i] = m7_connect_loopback(w[i].srv->bound_http_port);
    ssize_t w1 = -1;
    for (int spin = 0; spin < 200 && w1 < 0; spin++) {
      w1 = write(fd[i], req, (size_t)n); /* the connection may still be on its way */
      if (w1 < 0) femu_server_pump_reentrant_once(&srv, 5);
    }
    CHECK(w1 == n);
  }
  uint64_t until = femu_product_now_ms() + 5000U;
  while ((strstr(answer[0], "\"session\"") == NULL || strstr(answer[1], "\"session\"") == NULL) && femu_product_now_ms() < until) {
    femu_server_pump_reentrant_once(&srv, 5);
    for (int i = 0; i < 2; i++) {
      ssize_t r = read(fd[i], answer[i] + got[i], sizeof(answer[i]) - 1U - got[i]);
      if (r > 0) got[i] += (size_t)r;
    }
  }
  for (int i = 0; i < 2; i++) {
    CHECK(strstr(answer[i], "HTTP/1.1 200 ") == answer[i] && strstr(answer[i], "\"session\":\"default\"") != NULL);
    close(fd[i]);
  }
  srv.turn_depth = 0U;
  femu_server_destroy(&srv);
}

/* The shared wait ends for the first thing due in any server, in a nested pump too. */
static FEMU_TEST_NOINLINE void test_world_clone_shared_wait(void) {
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.pinned_clock = false; /* a timer only ends a wait for a clock that runs */
  CHECK(femu_server_init(&srv, &cfg));
  wc_world_t w[2] = {wc_create(&srv, NULL), wc_create(&srv, NULL)};
  (void)wc_settle(&srv);
  CHECK(femu_worlds_turn_begin(&srv, -1) == -1 && femu_worlds_turn_begin(&srv, 40) == 40);
  struct timespec ts;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && w[1].srv->clock.following);
  femu_i128_t now = femu_vclock_sample(&w[1].srv->clock, femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec)), due;
  CHECK(femu_i128_checked_add(now, femu_i128_from_sec_nanos(0, 200000000U), &due));
  CHECK(femu_timer_queue_schedule(&w[1].srv->timers, due, 12U, 0U) == FEMU_CLOCK_OK);
  int wait = femu_worlds_turn_begin(&srv, 20000);
  CHECK(wait >= 0 && wait <= 201 && femu_worlds_turn_begin(&srv, 0) == 0);
  uint64_t began = femu_product_now_ms();
  srv.turn_depth = 1U;
  while (w[1].srv->fired_timers_total == 0U && femu_product_now_ms() < began + 10000U) femu_server_pump_reentrant_once(&srv, 20000);
  srv.turn_depth = 0U;
  CHECK(w[1].srv->fired_timers_total == 1U && w[0].srv->fired_timers_total == 0U && srv.fired_timers_total == 0U);
  CHECK(femu_product_now_ms() < began + 10000U);

  /* The same outside a nested pump; and a client of a world ends the wait of the whole daemon at once. */
  (void)wc_settle(&srv);
  CHECK(femu_i128_checked_add(due, femu_i128_from_sec_nanos(1, 0U), &due));
  CHECK(femu_timer_queue_schedule(&w[1].srv->timers, due, 13U, 0U) == FEMU_CLOCK_OK);
  began = femu_product_now_ms();
  for (int i = 0; i < 4 && w[1].srv->fired_timers_total == 1U; i++) (void)femu_server_step(&srv, 20000);
  CHECK(w[1].srv->fired_timers_total == 2U && femu_product_now_ms() < began + 10000U);
  int fd = m7_connect_loopback(w[0].srv->bound_http_port);
  began = femu_product_now_ms();
  (void)femu_server_step(&srv, 20000);
  CHECK(femu_product_now_ms() < began + 10000U);
  close(fd);
  femu_server_destroy(&srv);
}

/* A copy that cannot finish leaves the daemon as it was: no row, no descriptor, no node. */
static FEMU_TEST_NOINLINE void test_world_clone_failed_start(void) {
  femu_server_t srv;
  wc_start_ruled(&srv);
  wc_put_all(&srv, &srv, "seed");
  wc_held_t base = wc_settle(&srv);

  /* Each allocation of the Realtime Database's part fails in turn, its rules among them. */
  size_t failed = 0U;
  for (size_t at = 1U; at < 200U; at++) {
    femu_world_ref_t ref;
    femu_rtdb_rest_debug_fail_at(at);
    uint32_t made = femu_worlds_create(&srv, femu_slice_from_cstr(""), FEMU_WORLD_FUNCTIONS_UNSAID, &ref);
    bool reached = femu_rtdb_rest_debug_steps() >= at;
    femu_rtdb_rest_debug_fail_at(0U);
    if (made == FEMU_WORLD_ADMIT_OK) {
      CHECK(!reached);
      CHECK(femu_worlds_delete(&srv, ref));
      (void)femu_server_step(&srv, 0);
      break;
    }
    failed++;
    CHECK(made == FEMU_WORLD_CREATE_FAILED && ref.generation == 0U);
    wc_expect_held(&srv, base);
  }
  CHECK(failed > 0U);

  /* A loaded ruleset whose text is gone would come out as none: the world is refused, not opened. */
  size_t kept = srv.services.active_rules_source_len;
  srv.services.active_rules_source_len = 0U;
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 500U, NULL);
  srv.services.active_rules_source_len = kept;
  kept = srv.services.storage_rules_source_len;
  srv.services.storage_rules_source_len = 0U;
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 500U, NULL);
  srv.services.storage_rules_source_len = kept;
  wc_expect_held(&srv, base);

  /* A ruleset that cannot be compiled again is never left out. */
  char saved = srv.services.active_rules_source[0];
  srv.services.active_rules_source[0] = '!';
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 500U, "nothing was left behind");
  srv.services.active_rules_source[0] = saved;
  wc_expect_held(&srv, base);

  /* A listener that cannot be bound: the kept host is no address of this machine. */
  char host[sizeof(srv.world_config.hosts.pubsub)];
  memcpy(host, srv.world_config.hosts.pubsub, sizeof(host));
  snprintf(srv.world_config.hosts.pubsub, sizeof(srv.world_config.hosts.pubsub), "192.0.2.1");
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 500U, NULL);
  memcpy(srv.world_config.hosts.pubsub, host, sizeof(host));
  wc_expect_held(&srv, base);

  wc_world_t w = wc_create(&srv, NULL);
  wc_expect_rules(&srv, w.srv);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_world_clone_limits(void) {
  femu_server_t srv;
  wc_start(&srv);
  struct rlimit saved, files;
  CHECK(getrlimit(RLIMIT_NOFILE, &saved) == 0);
  files = saved;
  files.rlim_cur = ds_open_fds() + 8U; /* fewer than a world and its connections need */
  CHECK(setrlimit(RLIMIT_NOFILE, &files) == 0);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 429U, "open file limit");
  files.rlim_cur = saved.rlim_max == RLIM_INFINITY || saved.rlim_max > 2048U ? 2048U : saved.rlim_max;
  CHECK(setrlimit(RLIMIT_NOFILE, &files) == 0);
  wc_world_t first = wc_create(&srv, NULL);
  for (size_t i = 1U; i < FEMU_WORLDS_MAX; i++) (void)wc_create(&srv, NULL);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 429U, "delete one first");
  CHECK(femu_worlds_live(&srv) == FEMU_WORLDS_MAX);
  wc_delete(&srv, &first);
  (void)wc_create(&srv, NULL);
  femu_server_destroy(&srv);
  CHECK(setrlimit(RLIMIT_NOFILE, &saved) == 0);
}

/* A daemon that runs Functions makes a world only when told to leave them out. */
static FEMU_TEST_NOINLINE void test_world_clone_functions(void) {
  static femu_server_t srv;
  char dir[64];
  CHECK(fnac_start(&srv, dir, sizeof(dir)));
  CHECK(srv.fn_rt != NULL);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 409U, "functions");
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", "{\"name\":\"x\"}", 409U, "functions");
  CHECK(femu_worlds_held(&srv) == 0U);
  wc_world_t w = wc_create(&srv, "{\"functions\":\"none\"}");
  CHECK(w.srv->fn_rt == NULL && w.srv->functions_listen_fd == -1);
  wc_ctl(&srv, w.srv, "POST", "/v1/worlds", "{\"functions\":\"none\"}", 409U, "itself a world");
  fnac_stop(&srv, dir);
}

/* --- Snapshots of the Realtime Database that cannot be taken or put back --- */

/* The daemon's own session and a named one take different paths; both must refuse instead of leaving a part out. */
static FEMU_TEST_NOINLINE void test_world_clone_rtdb_snapshot_failures(void) {
  static const struct { const char *session, *project; } k_sessions[] = {{"default", "demo-test"}, {"two", "demo-two"}};
  for (size_t i = 0U; i < 2U; i++) {
    femu_server_t srv;
    wc_start(&srv);
    wc_ctl(&srv, &srv, "POST", "/v1/sessions", "{\"project\":\"demo-two\",\"name\":\"two\"}", 200U, NULL);
    char take[128], back[160], key[128], doc[160], ns[64];
    snprintf(take, sizeof(take), "/v1/sessions/%s/snapshots", k_sessions[i].session);
    snprintf(back, sizeof(back), "%s/s1:restore", take);
    snprintf(ns, sizeof(ns), "%s-default-rtdb", k_sessions[i].project);
    snprintf(key, sizeof(key), "/k.json?ns=%s", ns);
    snprintf(doc, sizeof(doc), "/v1/projects/%s/databases/(default)/documents/items/one", k_sessions[i].project);
    wc_send(&srv, wc_db(&srv), "PUT", key, WC_OWNER, "\"seed\"", 200U, NULL);
    wc_send(&srv, srv.bound_firestore_port, "PATCH", doc, WC_OWNER, "{\"fields\":{\"v\":{\"stringValue\":\"seed\"}}}", 200U, NULL);
    femu_rtdb_rest_debug_fail_at(1U);
    wc_ctl(&srv, &srv, "POST", take, "{\"name\":\"s1\"}", 500U, "INTERNAL");
    femu_rtdb_rest_debug_fail_at(0U);
    CHECK(strstr(wc_ctl(&srv, &srv, "GET", take, NULL, 200U, "snapshots"), "s1") == NULL);
    wc_ctl(&srv, &srv, "POST", take, "{\"name\":\"s1\"}", 200U, NULL);
    /* A restore that would have to make the namespace again and cannot changes no product. */
    wc_send(&srv, srv.bound_firestore_port, "PATCH", doc, WC_OWNER, "{\"fields\":{\"v\":{\"stringValue\":\"later\"}}}", 200U, NULL);
    femu_rtdb_db_remove_namespace(femu_rtdb_server_db(femu_server_rtdb_ctx(&srv)), femu_slice_from_cstr(ns), false);
    femu_rtdb_rest_debug_fail_at(1U);
    wc_ctl(&srv, &srv, "POST", back, "{}", 500U, "INTERNAL");
    femu_rtdb_rest_debug_fail_at(0U);
    wc_send(&srv, srv.bound_firestore_port, "GET", doc, WC_OWNER, NULL, 200U, "later");
    wc_ctl(&srv, &srv, "POST", back, "{}", 200U, NULL);
    wc_send(&srv, srv.bound_firestore_port, "GET", doc, WC_OWNER, NULL, 200U, "seed");
    wc_send(&srv, wc_db(&srv), "GET", key, WC_OWNER, NULL, 200U, "seed");
    femu_server_destroy(&srv);
  }
}

/* --- The smaller parts of the state --- */

static FEMU_TEST_NOINLINE void test_world_clone_sessions(void) {
  femu_server_t srv;
  wc_start(&srv);
  wc_ctl(&srv, &srv, "POST", "/v1/sessions",
         "{\"project\":\"demo-two\",\"name\":\"two\",\"buckets\":[\"two-bucket\"],\"apiKeys\":[\"key-two\"]}", 200U, "two-bucket");
  wc_world_t a = wc_create(&srv, NULL);
  char listed[1024];
  snprintf(listed, sizeof(listed), "%s", wc_ctl(&srv, &srv, "GET", "/v1/sessions", NULL, 200U, "demo-two"));
  CHECK(strcmp(wc_ctl(&srv, a.srv, "GET", "/v1/sessions", NULL, 200U, "demo-two"), listed) == 0);
  CHECK(femu_sessions_consistent(a.srv->sessions) && a.srv->sessions != srv.sessions);
  const char *project = femu_sessions_project_of_api_key(a.srv->sessions, femu_slice_from_cstr("key-two"));
  CHECK(project != NULL && strcmp(project, "demo-two") == 0);
  wc_ctl(&srv, a.srv, "DELETE", "/v1/sessions/two", NULL, 200U, NULL);
  wc_ctl(&srv, a.srv, "POST", "/v1/sessions", "{\"project\":\"demo-three\",\"name\":\"three\"}", 200U, NULL);
  CHECK(strcmp(wc_ctl(&srv, &srv, "GET", "/v1/sessions", NULL, 200U, "demo-two"), listed) == 0);
  CHECK(strstr(wc_ctl(&srv, a.srv, "GET", "/v1/sessions", NULL, 200U, "demo-three"), "demo-two") == NULL);
  femu_server_destroy(&srv);
}

/* The two shapes of an action link: the server's own, and one wrapped for a mobile app with the server's encoded. */
static FEMU_TEST_NOINLINE void test_world_clone_links(void) {
  static const char *const k_sends[] = {
      "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"l@example.com\",\"continueUrl\":\"http://localhost/x?u=http://127.0.0.1:1/\","
      "\"canHandleCodeInApp\":true}",
      "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"l@example.com\",\"continueUrl\":\"http://localhost/x?u=http://127.0.0.1:1/\","
      "\"canHandleCodeInApp\":true,\"androidPackageName\":\"com.example.a\"}"};
  for (size_t i = 0U; i < 2U; i++) {
    femu_server_t srv;
    femu_server_config_t cfg;
    s3_config(&cfg, false, false);
    femu_profile_t strict;
    femu_profile_init(&strict);
    femu_profile_set(&strict, FEMU_PROFILE_STRICT);
    if (i == 1U) cfg.profile = &strict; /* the only profile that wraps a link */
    CHECK(femu_server_init(&srv, &cfg));
    wc_send(&srv, srv.bound_http_port, "POST", WC_AUTH "/accounts:sendOobCode?key=k", NULL, k_sends[i], 200U, NULL);
    wc_world_t w = wc_create(&srv, NULL);
    char parent[2048], world[2048], from[64], to[64], want[2100];
    wc_text(wc_ctl(&srv, &srv, "GET", WC_AUTH_ADMIN "/oobCodes", NULL, 200U, "oobLink"), "oobLink", parent, sizeof(parent));
    wc_text(wc_ctl(&srv, w.srv, "GET", WC_AUTH_ADMIN "/oobCodes", NULL, 200U, "oobLink"), "oobLink", world, sizeof(world));
    /* The link is the parent's with the one port replaced, and nothing else. */
    const char *colon = i == 0U ? ":" : "%3A";
    snprintf(from, sizeof(from), "127.0.0.1%s%u", colon, (unsigned)srv.bound_http_port);
    snprintf(to, sizeof(to), "127.0.0.1%s%u", colon, (unsigned)w.srv->bound_http_port);
    char *at = strstr(parent, from);
    if (at == NULL) fprintf(stderr, "link %s\n", parent);
    CHECK(at != NULL && (i == 0U) == (strncmp(parent, "http://127.0.0.1", 16U) == 0));
    snprintf(want, sizeof(want), "%.*s%s%s", (int)(at - parent), parent, to, at + strlen(from));
    CHECK(strcmp(world, want) == 0);
    femu_server_destroy(&srv);
  }
}

/* A tenant's accounts are cloned with it, and a world's turn sees neither a paused request's tenant nor its forward. */
static FEMU_TEST_NOINLINE void test_world_clone_context(void) {
  femu_server_t srv;
  wc_start(&srv);
  char tenant[256], body[512];
  wc_text(wc_send(&srv, srv.bound_http_port, "POST", "/identitytoolkit.googleapis.com/v2/projects/demo-test/tenants", WC_OWNER,
                  "{\"displayName\":\"ten-one\",\"allowPasswordSignup\":true}", 200U, "ten-one"),
          "name", tenant, sizeof(tenant));
  const char *id = strrchr(tenant, '/') + 1;
  snprintf(body, sizeof(body), "{\"email\":\"t@example.com\",\"password\":\"secret1\",\"tenantId\":\"%s\"}", id);
  wc_send(&srv, srv.bound_http_port, "POST", WC_AUTH "/accounts:signUp?key=k", NULL, body, 200U, NULL);
  wc_world_t a = wc_create(&srv, NULL);
  wc_send(&srv, a.srv->bound_http_port, "POST", WC_AUTH "/accounts:signInWithPassword?key=k", NULL, body, 200U, NULL);
  snprintf(body, sizeof(body), "/identitytoolkit.googleapis.com/v2/projects/demo-test/tenants/%s", id);
  wc_send(&srv, a.srv->bound_http_port, "DELETE", body, WC_OWNER, NULL, 200U, NULL);
  snprintf(body, sizeof(body), "{\"email\":\"t@example.com\",\"password\":\"secret1\",\"tenantId\":\"%s\"}", id);
  wc_send(&srv, a.srv->bound_http_port, "POST", WC_AUTH "/accounts:signInWithPassword?key=k", NULL, body, 400U, NULL);
  wc_send(&srv, srv.bound_http_port, "POST", WC_AUTH "/accounts:signInWithPassword?key=k", NULL, body, 200U, NULL);

  /* As when the root pumps from the middle of a tenant's request and a synchronous publish. */
  femu_auth_tenant_context_t none, paused, seen;
  femu_auth_tenant_suspend(&none);
  memset(&paused, 0x5A, sizeof(paused));
  memset(&seen, 0, sizeof(seen));
  femu_auth_tenant_resume(&paused);
  femu_ps_service_t *forward = femu_ps_port_service(&srv);
  CHECK(femu_ps_forward_swap(forward) == NULL);
  femu_auth_tenant_suspend(&seen);
  CHECK(seen.scope == paused.scope && auth_tenant_current().len == 0U);
  femu_auth_tenant_resume(&seen);
  srv.turn_depth = 1U;
  for (int i = 0; i < 3; i++) {
    CHECK(femu_worlds_turn_begin(&srv, 0) == 0);
    femu_worlds_turn_end(&srv);
  }
  srv.turn_depth = 0U;
  femu_auth_tenant_context_t after;
  memset(&after, 0, sizeof(after));
  femu_auth_tenant_suspend(&after);
  CHECK(memcmp(&after, &seen, sizeof(seen)) == 0);
  CHECK(femu_ps_forward_swap(NULL) == forward);
  femu_auth_tenant_resume(&none);
  femu_server_destroy(&srv);
}

/* An answer of an identity provider can only be matched with a request of the server that sent it. */
static FEMU_TEST_NOINLINE void test_world_clone_saml_requests(void) {
  femu_server_t srv;
  wc_start(&srv);
  static const uint8_t scope[32] = {7U};
  const femu_slice_t session = femu_slice_from_cstr("0123456789abcdef0123456789abcdef");
  const femu_slice_t request = femu_slice_from_cstr("fedcba9876543210fedcba9876543210");
  CHECK(femu_saml_remember(&srv.services.saml_requests, scope, 0U, session, request, 1));
  wc_world_t a = wc_create(&srv, NULL), b = wc_create(&srv, NULL);
  CHECK(srv.services.saml_requests != NULL && a.srv->services.saml_requests == NULL && b.srv->services.saml_requests == NULL);
  CHECK(femu_saml_remember(&a.srv->services.saml_requests, scope, 0U, session, request, 1));
  CHECK(a.srv->services.saml_requests != NULL && a.srv->services.saml_requests != srv.services.saml_requests &&
        b.srv->services.saml_requests == NULL);
  femu_server_destroy(&srv);
}

/* Indexes and TTL policies, from the index file and from the Admin API. */
static FEMU_TEST_NOINLINE void test_world_clone_admin(void) {
  static const char k_file[] =
      "{\"indexes\":[{\"collectionGroup\":\"file\",\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"a\",\"order\":"
      "\"ASCENDING\"},{\"fieldPath\":\"b\",\"order\":\"DESCENDING\"}]}],\"fieldOverrides\":[{\"collectionGroup\":\"file\","
      "\"fieldPath\":\"gone\",\"ttl\":true,\"indexes\":[{\"order\":\"ASCENDING\",\"queryScope\":\"COLLECTION\"}]}]}";
  static const char k_index[] =
      "{\"queryScope\":\"COLLECTION\",\"fields\":[{\"fieldPath\":\"x\",\"order\":\"ASCENDING\"},{\"fieldPath\":\"y\","
      "\"order\":\"ASCENDING\"}]}";
  static const char k_list[] = "/v1/projects/demo-test/databases/(default)/collectionGroups/-/indexes";
  static const char k_fields[] =
      "/v1/projects/demo-test/databases/(default)/collectionGroups/-/fields?filter=ttlConfig:*";
  femu_server_t srv;
  wc_start(&srv);
  char error[256] = "";
  if (!femu_fs_admin_configure_indexes(&srv.services, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(k_file), "f.json",
                                       error, sizeof(error))) {
    fprintf(stderr, "%s\n", error);
    CHECK(false);
  }
  const uint16_t port = srv.bound_firestore_port;
  wc_send(&srv, port, "POST", "/v1/projects/demo-test/databases/(default)/collectionGroups/api/indexes", WC_OWNER, k_index, 200U, NULL);
  static char listed[16384], fields[16384];
  snprintf(listed, sizeof(listed), "%s", wc_send(&srv, port, "GET", k_list, WC_OWNER, NULL, 200U, "collectionGroups/api/"));
  snprintf(fields, sizeof(fields), "%s", wc_send(&srv, port, "GET", k_fields, WC_OWNER, NULL, 200U, NULL));
  wc_world_t a = wc_create(&srv, NULL);
  const femu_fs_index_def_t *parent_rows, *world_rows;
  const femu_slice_t database = femu_slice_from_cstr("(default)");
  CHECK(femu_fs_admin_configured_indexes(&srv.services, database, &parent_rows) == 1U);
  CHECK(femu_fs_admin_configured_indexes(&a.srv->services, database, &world_rows) == 1U && world_rows != parent_rows);
  CHECK(strcmp(wc_send(&srv, a.srv->bound_firestore_port, "GET", k_list, WC_OWNER, NULL, 200U, NULL), listed) == 0);
  CHECK(strcmp(wc_send(&srv, a.srv->bound_firestore_port, "GET", k_fields, WC_OWNER, NULL, 200U, NULL), fields) == 0);
  wc_send(&srv, a.srv->bound_firestore_port, "POST", "/v1/projects/demo-test/databases/(default)/collectionGroups/world/indexes",
          WC_OWNER, k_index, 200U, NULL);
  wc_send(&srv, a.srv->bound_firestore_port, "GET", k_list, WC_OWNER, NULL, 200U, "collectionGroups/world/");
  CHECK(strcmp(wc_send(&srv, port, "GET", k_list, WC_OWNER, NULL, 200U, NULL), listed) == 0);
  femu_server_destroy(&srv);
}

/* A subscription of the Functions runtime stays behind: nothing in a world would ever drain it. */
static FEMU_TEST_NOINLINE void test_world_clone_pubsub_registry(void) {
  femu_server_t srv;
  wc_start(&srv);
  static const char k_sub[] = "{\"topic\":\"projects/demo-test/topics/topic1\"}";
  wc_send(&srv, wc_ps(&srv), "PUT", WC_PS "/topics/topic1", NULL, "{}", 200U, NULL);
  wc_send(&srv, wc_ps(&srv), "PUT", WC_PS "/subscriptions/fn-sub", NULL, k_sub, 200U, NULL);
  wc_send(&srv, wc_ps(&srv), "PUT", WC_PS "/subscriptions/app-sub", NULL, k_sub, 200U, NULL);
  const femu_slice_t owned = femu_slice_from_cstr("projects/demo-test/subscriptions/fn-sub");
  CHECK(femu_ps_registry_mark_function_subscription(femu_ps_port_service(&srv)->reg, owned, NULL));
  wc_world_t a = wc_create(&srv, NULL);
  wc_send(&srv, wc_ps(a.srv), "GET", WC_PS "/subscriptions/app-sub", NULL, NULL, 200U, "topic1");
  wc_send(&srv, wc_ps(a.srv), "GET", WC_PS "/subscriptions/fn-sub", NULL, NULL, 404U, NULL);
  CHECK(femu_ps_registry_is_function_subscription(femu_ps_port_service(&srv)->reg, owned));
  /* Message ids and generations go on from the parent's, each on its own. */
  wc_publish(&srv, a.srv, "YQ==");
  wc_send(&srv, wc_ps(&srv), "POST", WC_PS "/subscriptions/app-sub:pull", NULL, "{\"maxMessages\":1,\"returnImmediately\":true}",
          200U, "{}");
  femu_server_destroy(&srv);
}

static bool wc_cancel_key(const void *ctx) {
  unsigned *remaining = (unsigned *)ctx;
  if (!*remaining) return true;
  --*remaining;
  return false;
}

static FEMU_TEST_NOINLINE void test_world_clone_key_pool(void) {
  femu_appcheck_t *ac[6];
  for (size_t i = 0; i < 6; ++i) {
    ac[i] = femu_appcheck_create();
    CHECK(ac[i] && !femu_appcheck_summary(ac[i]).kid);
  }
  CHECK(femu_appcheck_key_id(ac[0]) && femu_appcheck_key_id(ac[1]));
  for (int i = 0; i < 6000 && !femu_appcheck_pool_debug_ready(); ++i)
    nanosleep(&(struct timespec){0, 10000000}, NULL);
  CHECK(femu_appcheck_pool_debug_ready());
  unsigned hits = femu_appcheck_pool_debug_hits();
  femu_rsa2048_key_t unused;
  /* Cancel immediately or on the first check after waiting for the pool lock. */
  for (unsigned delay = 0; delay <= 1; ++delay) {
    unsigned remaining = delay;
    CHECK(!femu_appcheck_pool_acquire(&unused, wc_cancel_key, &remaining));
    femu_appcheck_pool_release();
    CHECK(femu_appcheck_pool_debug_hits() == hits && femu_appcheck_pool_debug_ready());
  }
  for (size_t i = 2; i < 6; ++i) CHECK(femu_appcheck_prewarm(ac[i]));
  for (size_t i = 0; i < 6; ++i) {
    const char *kid = femu_appcheck_key_id(ac[i]);
    CHECK(kid != NULL);
    for (size_t j = 0; j < i; ++j) CHECK(strcmp(kid, femu_appcheck_key_id(ac[j])));
  }
  CHECK(femu_appcheck_pool_debug_hits() > 0);
  for (size_t i = 0; i < 6; ++i) femu_appcheck_destroy(ac[i]);
  CHECK(!femu_appcheck_pool_debug_ready() && !femu_appcheck_pool_debug_hits());
}

/* The debug tokens a test registered come along; the keys do not, so no token of one server passes on another. */
static FEMU_TEST_NOINLINE void test_world_clone_app_check(void) {
  static const char k_tokens[] = "/emulator/v1/projects/demo-fnac/apps/" FNAC_APP "/debugTokens";
  static const char k_exchange[] = "/v1/projects/demo-fnac/apps/" FNAC_APP ":exchangeDebugToken";
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnac";
  cfg.appcheck_config_json = kFnacAdminConfig;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  char seeded[64], own[64], body[128], keys[4096];
  wc_text(wc_ctl(&srv, &srv, "POST", k_tokens, "{\"generate\":true}", 200U, "debugToken"), "debugToken", seeded, sizeof(seeded));
  snprintf(keys, sizeof(keys), "%s", wc_send(&srv, srv.bound_http_port, "GET", "/v1/jwks", NULL, NULL, 200U, "keys"));
  static const char verify[] = "/v1beta/projects/demo-fnac:verifyAppCheckToken";
  char jwt[4096], request[4200];
  snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"limitedUse\":true}", seeded);
  wc_text(wc_send(&srv, srv.bound_http_port, "POST", k_exchange, NULL, body, 200U, "token"), "token", jwt, sizeof(jwt));
  snprintf(request, sizeof(request), "{\"appCheckToken\":\"%s\"}", jwt);
  wc_send(&srv, srv.bound_http_port, "POST", verify, NULL, request, 200U, "{}");
  wc_world_t a = wc_create(&srv, NULL);
  CHECK(strstr(g_wc_resp, "FIREEMU_APP_CHECK_JWKS_URL") != NULL);
  wc_send(&srv, a.srv->bound_http_port, "POST", verify, NULL, request, 403U, "PERMISSION_DENIED");
  wc_send(&srv, srv.bound_http_port, "POST", verify, NULL, request, 200U, "\"alreadyConsumed\":true");
  snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"limitedUse\":false}", seeded);
  wc_send(&srv, a.srv->bound_http_port, "POST", k_exchange, NULL, body, 200U, "token");
  CHECK(strcmp(wc_send(&srv, a.srv->bound_http_port, "GET", "/v1/jwks", NULL, NULL, 200U, "keys"), keys) != 0);
  wc_world_t b = wc_create(&srv, NULL);
  femu_server_t *servers[] = {&srv, a.srv, b.srv};
  char kids[3][64], moduli[3][512];
  for (size_t i = 0; i < 3; ++i) {
    CHECK(femu_appcheck_summary(servers[i]->services.appcheck).kid != NULL);
    const char *jwks = wc_send(&srv, servers[i]->bound_http_port, "GET", "/v1/jwks", NULL, NULL, 200U, "keys");
    wc_text(jwks, "kid", kids[i], sizeof kids[i]);
    wc_text(jwks, "n", moduli[i], sizeof moduli[i]);
    for (size_t j = 0; j < i; ++j)
      CHECK(strcmp(kids[i], kids[j]) && strcmp(moduli[i], moduli[j]));
    for (int limited = 0; limited <= 1; ++limited) {
      snprintf(body, sizeof body, "{\"debugToken\":\"%s\",\"limitedUse\":%s}", seeded, limited ? "true" : "false");
      wc_text(wc_send(&srv, servers[i]->bound_http_port, "POST", k_exchange, NULL, body, 200U, "token"), "token", jwt, sizeof jwt);
      snprintf(request, sizeof request, "{\"appCheckToken\":\"%s\"}", jwt);
      for (size_t j = 0; j < 3; ++j)
        if (j != i) wc_send(&srv, servers[j]->bound_http_port, "POST", verify, NULL, request, 403U, "PERMISSION_DENIED");
      wc_send(&srv, servers[i]->bound_http_port, "POST", verify, NULL, request, 200U, "{}");
    }
  }
  wc_text(wc_ctl(&srv, a.srv, "POST", k_tokens, "{\"generate\":true}", 200U, "debugToken"), "debugToken", own, sizeof(own));
  snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"limitedUse\":false}", own);
  wc_send(&srv, a.srv->bound_http_port, "POST", k_exchange, NULL, body, 200U, "token");
  wc_send(&srv, srv.bound_http_port, "POST", k_exchange, NULL, body, 403U, NULL);
  femu_server_destroy(&srv);
}

/* What the daemon's start declared: named databases with rules of their own, Storage targets, and disabled rules. */
static FEMU_TEST_NOINLINE void test_world_clone_declarations(void) {
  femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  static femu_storage_targets_t targets;
  memset(&targets, 0, sizeof(targets));
  targets.count = 1U;
  targets.bindings[0].len = 10U;
  memcpy(targets.bindings[0].name, "bound-shut", 10U);
  CHECK(femu_cel_compile_lone(femu_slice_from_cstr("service firebase.storage { match /b/{b}/o { match /{f=**} { allow read, write: if false; } } }"),
                              false, &targets.rules[0], NULL, NULL) == FEMU_CEL_OK);
  cfg.storage_targets = &targets;
  cfg.firestore_rules = femu_slice_from_cstr(WC_FS_RULES);
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(femu_services_declare_database(&srv.services, femu_slice_from_cstr("plain")));
  CHECK(femu_services_declare_database_rules(
            &srv.services, femu_slice_from_cstr("named"),
            femu_slice_from_cstr("service cloud.firestore { match /databases/{d}/documents { match /shut/{x} { allow read, write: if true; } } }"),
            NULL, NULL) == FEMU_CEL_OK);
  wc_world_t w = wc_create(&srv, NULL);
  const femu_server_t *const servers[] = {&srv, w.srv};
  for (size_t i = 0U; i < 2U; i++) {
    const uint16_t port = servers[i]->bound_firestore_port;
    wc_send(&srv, port, "PATCH", "/v1/projects/demo-test/databases/named/documents/shut/x", NULL, "{\"fields\":{}}", 200U, NULL);
    wc_send(&srv, port, "PATCH", "/v1/projects/demo-test/databases/named/documents/open/x", NULL, "{\"fields\":{}}", 403U, NULL);
    wc_send(&srv, port, "PATCH", WC_DOCS "/shut/x", NULL, "{\"fields\":{}}", 403U, NULL);
    wc_send(&srv, port, "POST", "/v0/b/bound-shut/o?name=x", "Content-Type: text/plain\r\n", "x", 403U, NULL);
  }
  CHECK(w.srv->services.storage_targets != &targets && w.srv->services.storage_targets->rules[0] != targets.rules[0]);
  CHECK(w.srv->services.storage_targets->rules[0]->program == targets.rules[0]->program);
  const femu_slice_t named = femu_slice_from_cstr("named"), project = {0};
  const femu_cel_ruleset_t *original = femu_services_firestore_ruleset(&srv.services, project, named);
  const femu_cel_ruleset_t *copied = femu_services_firestore_ruleset(&w.srv->services, project, named);
  CHECK(original && copied && original != copied && original->program == copied->program);
  CHECK(w.srv->services.fs_declared_db_count == srv.services.fs_declared_db_count && srv.services.fs_declared_db_count > 0U);
  for (size_t i = 0U; i < srv.services.fs_declared_db_count; i++) {
    CHECK(w.srv->services.fs_declared_db_len[i] == srv.services.fs_declared_db_len[i] &&
          memcmp(w.srv->services.fs_declared_db[i], srv.services.fs_declared_db[i], srv.services.fs_declared_db_len[i]) == 0);
  }
  /* Ids drawn after the copy go on after the parent's, so none repeats one that was copied. */
  srv.services.next_uid_seq = 41U;
  srv.services.next_oob_seq = 42U;
  srv.services.next_storage_gen = 43U;
  srv.services.next_tx_id = 44U;
  srv.services.mutation_seq = 45U;
  wc_world_t later = wc_create(&srv, NULL);
  CHECK(later.srv->services.next_uid_seq == 41U && later.srv->services.next_oob_seq == 42U &&
        later.srv->services.next_storage_gen == 43U && later.srv->services.next_tx_id == 44U &&
        later.srv->services.mutation_seq == 45U);
  femu_server_destroy(&srv);
  femu_cel_destroy(targets.rules[0]);

  s3_config(&cfg, false, false);
  cfg.firestore_rules = femu_slice_from_cstr(WC_FS_RULES);
  cfg.rules_disabled = true;
  CHECK(femu_server_init(&srv, &cfg));
  wc_send(&srv, srv.bound_firestore_port, "PATCH", WC_DOCS "/shut/x", NULL, "{\"fields\":{}}", 200U, NULL);
  w = wc_create(&srv, NULL);
  wc_send(&srv, w.srv->bound_firestore_port, "PATCH", WC_DOCS "/shut/x", NULL, "{\"fields\":{}}", 200U, NULL);
  femu_server_destroy(&srv);
}

/* Every service the daemon runs, and no other, in every combination of verification/pict/world-clone-services.tsv. */
static FEMU_TEST_NOINLINE void test_world_clone_services(void) {
  FILE *rows = fopen("verification/pict/world-clone-services.tsv", "r");
  CHECK(rows != NULL);
  char line[160];
  CHECK(fgets(line, sizeof(line), rows) != NULL &&
        strcmp(line, "Firestore\tAuth\tStorage\tStoragePort\tDatabase\tPubSub\tAppCheck\tControlAuth\n") == 0);
  size_t seen = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char f[8][12];
    CHECK(sscanf(line, "%11s %11s %11s %11s %11s %11s %11s %11s", f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]) == 8);
    const bool firestore = strcmp(f[0], "on") == 0, auth = strcmp(f[1], "on") == 0, storage = strcmp(f[2], "on") == 0;
    const bool own_port = strcmp(f[3], "own") == 0, database = strcmp(f[4], "on") == 0, pubsub = strcmp(f[5], "on") == 0;
    const bool appcheck = strcmp(f[6], "on") == 0, required = strcmp(f[7], "required") == 0;
    femu_server_config_t cfg;
    s3_config(&cfg, database, pubsub);
    cfg.project_id = "demo-fnac"; /* the project of the App Check configuration */
    cfg.firestore_disabled = !firestore;
    cfg.auth_disabled = !auth;
    cfg.storage_disabled = !storage;
    cfg.storage_port_enabled = own_port;
    cfg.require_control_auth = required;
    if (appcheck) cfg.appcheck_config_json = kFnacAdminConfig;
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    wc_held_t base = wc_settle(&srv);
    if (required) wc_send(&srv, srv.bound_http_port, "POST", "/v1/worlds", NULL, NULL, 401U, NULL);
    wc_world_t w = wc_create(&srv, NULL);
    const char *json = strstr(g_wc_resp, "\r\n\r\n") + 4;
    /* What a service answers on, in the parent and in the world: served by both or by neither, never on one port. */
    const struct {
      const char *key, *env;
      uint16_t parent, world;
      bool on;
    } services[] = {
        {"firestore", "\"FIRESTORE_EMULATOR_HOST\"", srv.bound_firestore_port, w.srv->bound_firestore_port, firestore},
        {"auth", "\"FIREBASE_AUTH_EMULATOR_HOST\"", srv.bound_http_port, w.srv->bound_http_port, auth},
        {"database", "\"FIREBASE_DATABASE_EMULATOR_HOST\"", wc_db(&srv), wc_db(w.srv), database},
        {"pubsub", "\"PUBSUB_EMULATOR_HOST\"", wc_ps(&srv), wc_ps(w.srv), pubsub},
        {"storage", "\"FIREBASE_STORAGE_EMULATOR_HOST\"", own_port ? srv.bound_storage_port : srv.bound_firestore_port,
         own_port ? w.srv->bound_storage_port : w.srv->bound_firestore_port, storage && (own_port || firestore)}};
    for (size_t i = 0U; i < sizeof(services) / sizeof(services[0]); i++) {
      char want[64];
      if (services[i].on) snprintf(want, sizeof(want), "\"%s\":\"127.0.0.1:%u\"", services[i].key, (unsigned)services[i].world);
      else snprintf(want, sizeof(want), "\"%s\":null", services[i].key);
      if (strstr(json, want) == NULL) fprintf(stderr, "row %swant %s\n got %s\n", line, want, json);
      CHECK(strstr(json, want) != NULL && (strstr(json, services[i].env) != NULL) == services[i].on);
      CHECK(!services[i].on || (services[i].world != 0U && services[i].world != services[i].parent));
    }
    CHECK((strstr(json, "FIREEMU_APP_CHECK_JWKS_URL") != NULL) == femu_appcheck_is_served(srv.services.appcheck));
    CHECK(w.srv->require_control_auth == required);
    if (required) wc_send(&srv, w.srv->bound_http_port, "POST", "/v1/sessions/default/clock:advance", NULL, "{\"millis\":0}", 401U, NULL);
    wc_delete(&srv, &w);
    wc_expect_held(&srv, base);
    femu_server_destroy(&srv);
    seen++;
  }
  CHECK(feof(rows) && seen >= 6U && fclose(rows) == 0);
}

/* Configurable daemon.maxWorlds / FIREEMU_MAX_WORLDS: lower cap, higher (>32) cap, and clamping. */
static FEMU_TEST_NOINLINE void test_world_clone_max_worlds(void) {
  CHECK(femu_worlds_effective_max(0U) == FEMU_WORLDS_DEFAULT_MAX);
  CHECK(femu_worlds_effective_max(1U) == 1U);
  CHECK(femu_worlds_effective_max(64U) == 64U);
  CHECK(femu_worlds_effective_max(FEMU_WORLDS_HARD_MAX) == FEMU_WORLDS_HARD_MAX);
  CHECK(femu_worlds_effective_max(FEMU_WORLDS_HARD_MAX + 500U) == FEMU_WORLDS_HARD_MAX);

  /* Minimum custom cap (1): exercises cap==1 turn_row guard, 429 on 2nd, delete and recreate. */
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.max_worlds = 1U;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  wc_world_t solo = wc_create(&srv, "{\"name\":\"solo\"}");
  CHECK(femu_worlds_live(&srv) == 1U);
  (void)femu_server_step(&srv, 0);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 429U, "daemon.maxWorlds");
  wc_delete(&srv, &solo);
  wc_world_t solo2 = wc_create(&srv, "{\"name\":\"solo2\"}");
  CHECK(femu_worlds_live(&srv) == 1U);
  wc_delete(&srv, &solo2);
  femu_server_destroy(&srv);

  /* Lower custom cap (2): third world returns 429 mentioning daemon.maxWorlds / FIREEMU_MAX_WORLDS. */
  s3_config(&cfg, false, false);
  cfg.max_worlds = 2U;
  CHECK(femu_server_init(&srv, &cfg));
  wc_world_t a = wc_create(&srv, "{\"name\":\"a\"}");
  wc_world_t b = wc_create(&srv, "{\"name\":\"b\"}");
  CHECK(femu_worlds_live(&srv) == 2U);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 429U, "daemon.maxWorlds");
  CHECK(strstr(g_wc_resp, "FIREEMU_MAX_WORLDS") != NULL);
  wc_delete(&srv, &a);
  wc_delete(&srv, &b);
  femu_server_destroy(&srv);

  /* Higher custom cap (36 > default 32) when the process descriptor limit permits it. */
  struct rlimit rl;
  if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && (rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur >= 512U)) {
    s3_config(&cfg, false, false);
    cfg.max_worlds = 36U;
    CHECK(femu_server_init(&srv, &cfg));
    wc_world_t ws[34];
    for (size_t i = 0U; i < 34U; i++) ws[i] = wc_create(&srv, NULL);
    CHECK(femu_worlds_live(&srv) == 34U);
    for (size_t i = 0U; i < 34U; i++) wc_delete(&srv, &ws[i]);
    femu_server_destroy(&srv);
  }
}

static FEMU_TEST_NOINLINE void test_world_event_hub(void) {
  CHECK(femu_ev_token_pack(UINT32_MAX, UINT32_MAX) == UINT64_MAX);
  CHECK(femu_ev_token_gen(femu_ev_token_pack(UINT32_MAX, 42)) == UINT32_MAX);
  CHECK(femu_ev_token_slot(femu_ev_token_pack(3, UINT32_MAX)) == UINT32_MAX);
  CHECK(femu_ev_next_gen(UINT32_MAX) == 1 && femu_ev_next_gen(0) == 1 && femu_ev_next_gen(1) == 2);
  CHECK(!femu_ev_reg_matches(0, 0, 0, 1) && !femu_ev_reg_matches(1, 1, 1, 1));
  CHECK(femu_ev_poll_index(SIZE_MAX - 1, 1, SIZE_MAX) == 0);

  femu_event_hub_t hub;
  femu_event_loop_t a, b;
  int p[2], q[2];
  CHECK(pipe(p) == 0 && pipe(q) == 0);
  CHECK(femu_event_hub_init(&hub, 2) && femu_event_loop_init(&a) && femu_event_loop_init(&b));
  femu_event_hub_detach(NULL, 0);
  femu_event_hub_detach(&hub, hub.member_cap);
  CHECK(!femu_event_hub_mod(&hub, 0, -1, FEMU_EV_READ, NULL));
  CHECK(femu_event_loop_add(&a, p[0], FEMU_EV_READ, NULL));
  CHECK(!femu_event_loop_add(&a, p[0], FEMU_EV_READ, NULL));
  CHECK(femu_event_loop_mod(&a, p[0], FEMU_EV_READ, &a));
  int old_backend = a.backend_fd;
  CHECK(femu_event_loop_attach_hub(&a, &hub, 0) && a.backend_fd == -1);
  CHECK(old_backend < 0 || fcntl(old_backend, F_GETFD) == -1);
  CHECK(!femu_event_loop_attach_hub(&b, &hub, 0));
  CHECK(femu_event_loop_add(&b, q[0], FEMU_EV_READ, &b));
  CHECK(femu_event_loop_add(&b, p[0], FEMU_EV_READ, &b));
  CHECK(!femu_event_loop_attach_hub(&b, &hub, 1) && !b.hub);
  femu_event_loop_del(&b, p[0]);
  CHECK(write(q[1], "q", 1) == 1);
  femu_io_event_t raw[4], out[4];
  CHECK(femu_event_loop_wait(&b, out, 4, 1000) == 1 && out[0].user_data == &b);
  CHECK(femu_event_loop_attach_hub(&b, &hub, 1));
  CHECK(!femu_event_loop_mod(&b, p[0], FEMU_EV_READ, &b));
  femu_event_loop_del(&b, p[0]);
  CHECK(write(p[1], "p", 1) == 1);
  CHECK(femu_event_loop_wait(&a, out, 4, -1) == 0);
  CHECK(femu_event_loop_wait(&hub.backend, raw, 4, 1000) == 2);
  femu_io_event_t invalid[] = {{-1, FEMU_EV_ERROR, NULL}, {-1, FEMU_EV_ERROR, (void *)UINTPTR_MAX}};
  femu_event_hub_dispatch(&hub, invalid, 2);
  CHECK(femu_event_loop_wait(&a, out, 4, 0) == 0 && femu_event_loop_wait(&b, out, 4, 0) == 0);
  femu_event_hub_dispatch(&hub, raw, 2);
  femu_io_event_t extra[] = {raw[0], raw[1]};
  extra[0].events = extra[1].events = FEMU_EV_EOF;
  femu_event_hub_dispatch(&hub, extra, 2);
  CHECK(femu_event_loop_wait(&a, out, 4, 0) == 1 && out[0].fd == p[0] && out[0].user_data == &a);
  CHECK(out[0].events == (FEMU_EV_READ | FEMU_EV_EOF));
  /* Remove the second ready registration, then reuse its descriptor and slot in another world. */
  uint32_t slot = hub.slot_of_fd[q[0]], gen = hub.regs[slot].gen;
  femu_event_loop_del(&b, q[0]);
  CHECK(femu_event_loop_wait(&b, out, 4, 0) == 0);
  CHECK(dup2(p[0], q[0]) == q[0]);
  CHECK(femu_event_loop_add(&a, q[0], FEMU_EV_READ, &b));
  CHECK(hub.slot_of_fd[q[0]] == slot && hub.regs[slot].gen != gen);
  femu_event_hub_dispatch(&hub, raw, 2);
  CHECK(femu_event_loop_wait(&a, out, 4, 0) == 1 && out[0].fd == p[0]);
  CHECK(femu_event_loop_wait(&hub.backend, raw, 4, 1000) == 2);
  femu_event_hub_dispatch(&hub, raw, 2);
  femu_event_loop_del(&a, p[0]);
  CHECK(femu_event_loop_mod(&a, q[0], FEMU_EV_READ, &hub));
  CHECK(femu_event_loop_wait(&a, out, 1, 0) == 1 && out[0].fd == q[0] && out[0].user_data == &hub);
  femu_event_hub_dispatch(&hub, raw, 2);
  femu_event_loop_destroy(&a);
  CHECK(!hub.members[0].active && hub.backend.initialized);
  CHECK(femu_event_loop_add(&b, q[0], FEMU_EV_READ, &b));
  femu_event_hub_dispatch(&hub, raw, 2);
  CHECK(femu_event_loop_wait(&b, out, 1, 0) == 0);
  CHECK(femu_event_loop_wait(&hub.backend, raw, 4, 1000) == 1);
  femu_event_hub_dispatch(&hub, raw, 1);
  CHECK(femu_event_loop_wait(&b, out, 1, 0) == 1 && out[0].user_data == &b);
  femu_event_loop_destroy(&b);
  femu_event_hub_destroy(&hub);
  close(p[0]);
  close(p[1]);
  close(q[0]);
  close(q[1]);
}

static FEMU_TEST_NOINLINE void test_world_shard_ring(void) {
  for (size_t n = 0; n <= 2730; n++) {
    size_t cap = femu_spsc_capacity(n);
    CHECK(cap >= 16 && cap <= 8192 && !(cap & (cap - 1)) && cap >= 3 * n && (cap == 16 || cap / 2 < 3 * n));
  }
  femu_spsc_t q;
  CHECK(femu_spsc_init(&q, 1));
  atomic_store(&q.head, SIZE_MAX - 7U);
  atomic_store(&q.tail, SIZE_MAX - 7U);
  for (size_t i = 0; i < 16; i++) CHECK(femu_spsc_push(&q, (femu_shard_msg_t){.row = i}));
  CHECK(!femu_spsc_push(&q, (femu_shard_msg_t){0}));
  femu_shard_msg_t m;
  for (size_t i = 0; i < 16; i++) CHECK(femu_spsc_pop(&q, &m) && m.row == i);
  CHECK(!femu_spsc_pop(&q, &m));
  free(q.slots);
}

static FEMU_TEST_NOINLINE void test_world_shard_config(void) {
  CHECK(femu_shard_next_depth(7) == 8 && femu_shard_next_depth(8) == 8 && femu_shard_next_depth(UINT32_MAX) == 8);
  static const char *const values[] = {"0", "256", "\"auto\"", "-1", "257", "\"1\"", "false", "1.5"};
  for (unsigned i = 0; i < 8; i++) {
    for (unsigned toml = 0; toml < 2; toml++) {
      femu_config_t cfg;
      char text[128], err[256];
      snprintf(text, sizeof(text), toml ? "schemaVersion = 1\n[daemon]\nworldThreads = %s\n"
                                      : "{\"schemaVersion\":1,\"daemon\":{\"worldThreads\":%s}}", values[i]);
      CHECK(femu_config_parse(femu_slice_from_cstr(text), toml, "threads", &cfg, NULL, NULL, err, sizeof(err)) == (i < 3));
      if (i < 3) {
        CHECK(cfg.world_threads_auto == (i == 2) && cfg.world_threads == (i == 1 ? 256U : 0U));
        femu_config_destroy(&cfg);
      }
    }
  }
}

/* Queue every request before reading any response. The root takes no turns during the exchange. */
static int wc_shard_request(uint16_t port, bool auth, size_t i) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  char body[160], req[512];
  if (auth) strcpy(body, "{\"email\":\"test@example.com\",\"password\":\"secret1\",\"returnSecureToken\":true}");
  else snprintf(body, sizeof(body), "{\"fields\":{\"v\":{\"stringValue\":\"world-%zu\"}}}", i);
  int n = snprintf(req, sizeof(req), "%s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n%sContent-Length: %zu\r\n\r\n%s",
                   auth ? "POST " WC_AUTH "/accounts:signUp?key=k" : "PATCH " WC_DOCS "/items/one",
                   (unsigned)port, auth ? "" : WC_OWNER, strlen(body), body);
  CHECK(n > 0 && (size_t)n < sizeof(req) && write(fd, req, (size_t)n) == n);
  return fd;
}

static void wc_shard_response(int fd, const char *part) {
  struct timeval limit = {.tv_sec = 5};
  CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0);
  size_t used = 0;
  for (;;) {
    ssize_t n = read(fd, g_wc_resp + used, sizeof(g_wc_resp) - used - 1);
    CHECK(n >= 0);
    if (!n) break;
    used += (size_t)n;
  }
  close(fd);
  g_wc_resp[used] = 0;
  CHECK(strncmp(g_wc_resp, "HTTP/1.1 200 ", 13) == 0 && strstr(g_wc_resp, part));
}

static FEMU_TEST_NOINLINE void test_world_shard_pool(void) {
  FILE *cases = fopen("verification/pict/world-shard.tsv", "r");
  char line[128];
  CHECK(cases && fgets(line, sizeof(line), cases));
  unsigned threads, count, shutdown_all, rows = 0;
  while (fgets(line, sizeof(line), cases)) {
    CHECK(sscanf(line, "%u%u%u", &threads, &count, &shutdown_all) == 3 && count <= 5 && count > 0);
    rows++;
    femu_server_t root;
    femu_server_config_t cfg;
    s3_config(&cfg, false, false);
    cfg.world_threads = threads;
    cfg.max_worlds = count;
    CHECK(femu_server_init(&root, &cfg) && !g_femu_mt_shared);
    wc_world_t w[5] = {0};
    int docs[5], auth[5];
    uint16_t ports[5];
    for (unsigned i = 0; i < count; i++) {
      const char *json = wc_ctl(&root, &root, "POST", "/v1/worlds", NULL, 201, "live");
      char endpoint[64];
      wc_text(json, "id", w[i].id, sizeof(w[i].id));
      w[i].ref.generation = strtoull(w[i].id + 1, NULL, 10);
      wc_text(json, "firestore", endpoint, sizeof(endpoint));
      ports[i] = (uint16_t)atoi(strchr(endpoint, ':') + 1);
      docs[i] = wc_shard_request(ports[i], false, i);
      wc_text(json, "auth", endpoint, sizeof(endpoint));
      auth[i] = wc_shard_request((uint16_t)atoi(strchr(endpoint, ':') + 1), true, i);
      CHECK(g_femu_mt_shared && femu_worlds_shards(&root) == (i < threads ? i + 1 : threads));
    }
    for (unsigned i = 0; i < count; i++) {
      char value[32];
      snprintf(value, sizeof(value), "world-%u", i);
      wc_shard_response(docs[i], value);
      wc_shard_response(auth[i], "idToken");
      wc_send(&root, ports[i], "GET", WC_DOCS "/items/one", WC_OWNER, NULL, 200, value);
    }
    wc_delete(&root, &w[0]);
    CHECK(femu_worlds_held(&root) == count - 1 && g_femu_mt_shared == (count > 1));
    {
      int probe = socket(AF_INET, SOCK_STREAM, 0);
      struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(ports[0]), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
      CHECK(probe >= 0);
      CHECK(connect(probe, (struct sockaddr *)&addr, sizeof(addr)) != 0);
      close(probe);
    }
    const char *json = wc_ctl(&root, &root, "POST", "/v1/worlds", NULL, 201, "live");
    wc_text(json, "id", w[0].id, sizeof(w[0].id));
    w[0].ref.generation = strtoull(w[0].id + 1, NULL, 10);
    char replacement[64];
    wc_text(json, "firestore", replacement, sizeof(replacement));
    docs[0] = wc_shard_request((uint16_t)atoi(strchr(replacement, ':') + 1), false, 99);
    if (count > 1) docs[1] = wc_shard_request(ports[1], false, 77);
    wc_shard_response(docs[0], "world-99");
    if (count > 1) wc_shard_response(docs[1], "world-77");
    if (!shutdown_all) {
      for (unsigned i = 0; i < count; i++) wc_delete(&root, &w[i]);
      CHECK(!g_femu_mt_shared && !femu_worlds_shards(&root));
    }
    femu_worlds_destroy(&root);
    CHECK(!g_femu_mt_shared && root.missed_wakeups == 0);
    femu_server_destroy(&root);
  }
  CHECK(rows >= 6);
  fclose(cases);
}

static FEMU_TEST_NOINLINE void test_world_shard_roots(void) {
  static femu_server_t a, b;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.world_threads = 1;
  CHECK(femu_server_init(&a, &cfg) && femu_server_init(&b, &cfg));
  char endpoint[64];
  wc_text(wc_ctl(&a, &a, "POST", "/v1/worlds", NULL, 201, "live"), "firestore", endpoint, sizeof(endpoint));
  wc_ctl(&b, &b, "POST", "/v1/worlds", NULL, 201, "live");
  CHECK(femu_worlds_shards(&a) == 1 && femu_worlds_shards(&b) == 1);
  femu_server_destroy(&b);
  CHECK(g_femu_mt_shared);
  wc_shard_response(wc_shard_request((uint16_t)atoi(strchr(endpoint, ':') + 1), false, 42), "world-42");
#ifndef _WIN32
  /* Windows uses console control events instead of a SIGTERM handler. */
  CHECK(raise(SIGTERM) == 0 && femu_server_stop_signalled(&a));
  CHECK(femu_server_init(&b, &cfg));
  CHECK(femu_server_stop_signalled(&a));
  femu_server_destroy(&b);
  CHECK(femu_worlds_delete(&a, (femu_world_ref_t){.generation = 1}));
  CHECK(a.stop_requested && !femu_worlds_held(&a));
#endif
  femu_server_destroy(&a);
  CHECK(!g_femu_mt_shared);
}

static FEMU_TEST_NOINLINE void test_world_shard_attach_failure(void) {
  static femu_server_t root;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.world_threads = 1;
  cfg.max_worlds = 2;
  CHECK(femu_server_init(&root, &cfg));
  wc_ctl(&root, &root, "POST", "/v1/worlds", NULL, 201, "live");
  /* Build a direct loop that cannot be migrated while keeping the pool active to force attach failure. */
  root.world_config.world_threads = 0;
  wc_ctl(&root, &root, "POST", "/v1/worlds", NULL, 500, "could not be created");
  CHECK(femu_worlds_held(&root) == 1 && femu_worlds_live(&root) == 1);
  root.world_config.world_threads = 1;
  wc_ctl(&root, &root, "POST", "/v1/worlds", NULL, 201, "live");
  CHECK(femu_worlds_live(&root) == 2);
  femu_server_destroy(&root);
  CHECK(!g_femu_mt_shared);
}

/* Destruction before CLOSE must still leave an acknowledgement for the same generation. */
static FEMU_TEST_NOINLINE void test_world_shard_fatal(void) {
  femu_server_t root;
  wc_start(&root);
  femu_server_t *world = malloc(sizeof(*world));
  bool ready;
  CHECK(world && femu_server_init_world(world, &root, false, &ready) && ready);
  world->stop_requested = true;
  femu_shard_pool_t *pool = femu_shards_create(&root, 1, 1);
  CHECK(pool);
  femu_shard_t *shard = femu_shards_attach(pool, 0, 7, world);
  CHECK(shard);
  femu_io_event_t event;
  femu_shard_msg_t msg;
  CHECK(femu_shards_wait(pool, &root.loop, &event, 1, 3000) >= 0);
  CHECK(femu_shards_pop(pool, &msg) && msg.kind == SHARD_EVT_ATTACHED && msg.generation == 7 && !msg.world);
  femu_shards_wait_completion(pool, 3000);
  CHECK(femu_shards_pop(pool, &msg) && msg.kind == SHARD_EVT_FATAL && msg.generation == 7 && !msg.world);
  femu_shard_close(shard, 0, 7);
  femu_shards_wait_completion(pool, 3000);
  CHECK(femu_shards_pop(pool, &msg) && msg.kind == SHARD_EVT_STOPPED && msg.generation == 7);
  femu_shard_retire(shard);
  femu_shards_shutdown(pool);
  femu_shards_wait_completion(pool, 3000);
  CHECK(femu_shards_pop(pool, &msg) && msg.kind == SHARD_EVT_EXITED && femu_shards_finished(pool));
  femu_shards_join(pool, &root);
  CHECK(!g_femu_mt_shared && root.missed_wakeups == 0);
  femu_server_destroy(&root);
}
