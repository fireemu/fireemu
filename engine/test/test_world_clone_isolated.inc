/* Clocks, Security Rules and Functions of test worlds: one daemon with two worlds, each of the three moved, opened and
   written on its own. The helpers `wc_*` are those of test_world_clone.inc, which is included first. Suites:
   FEMU_TEST_SUITES_WORLD_ISOLATED and test/suites/141-world-clone-isolated.suite. */

#include <pthread.h>
#include "femu_firebase_json.h"

#define FEMU_TEST_SUITES_WORLD_ISOLATED(X) \
  X(test_world_isolated_clocks) \
  X(test_world_isolated_rules) \
  X(test_world_isolated_functions) \
  X(test_world_isolated_functions_clock) \
  X(test_world_isolated_functions_teardown) \
  X(test_world_isolated_functions_refused) \
  X(test_world_isolated_functions_services) \
  X(test_world_isolated_functions_waiting) \
  X(test_world_shard_functions)

#define WI_JSON "Content-Type: application/json\r\n"
#define WI_OWNER WC_OWNER WI_JSON
#define WI_CLOCK "/v1/sessions/default/clock:"
#define WI_ISOLATE "{\"functions\":\"isolate\"}"

/* --- Clocks --- */

/* The `iat` of a token signed up with on `srv`; `exp` must be an hour later. */
static int64_t wi_iat(femu_server_t *root, const femu_server_t *srv) {
  char token[4096], text[2048];
  const char *json = wc_send(root, srv->bound_http_port, "POST", WC_AUTH "/accounts:signUp?key=k", WI_JSON,
                             "{\"returnSecureToken\":true}", 200U, "idToken");
  wc_text(json, "idToken", token, sizeof(token));
  char *payload = strchr(token, '.');
  CHECK(payload != NULL);
  char *end = strchr(++payload, '.');
  CHECK(end != NULL);
  femu_arena_t arena;
  femu_arena_init(&arena, 4096U);
  femu_slice_t raw;
  CHECK(femu_base64url_decode(femu_slice_from_bytes((const uint8_t *)payload, (size_t)(end - payload)), &arena, &raw) == FEMU_CRYPTO_OK);
  CHECK(raw.len < sizeof(text));
  memcpy(text, raw.ptr, raw.len);
  text[raw.len] = '\0';
  femu_arena_destroy(&arena);
  const char *iat = strstr(text, "\"iat\":"), *exp = strstr(text, "\"exp\":");
  CHECK(iat != NULL && exp != NULL && strtoll(exp + 6, NULL, 10) == strtoll(iat + 6, NULL, 10) + 3600);
  return strtoll(iat + 6, NULL, 10);
}

/* Every product of `srv` tells the time `instant` (whole seconds, as RFC 3339 writes them) and `unix_s`. */
static void wi_expect_time(femu_server_t *root, const femu_server_t *srv, const char *instant, int64_t unix_s) {
  wc_ctl(root, srv, "GET", "/v1/sessions/default", NULL, 200U, instant);
  CHECK(wi_iat(root, srv) == unix_s);
  const char *json = wc_send(root, srv->bound_firestore_port, "POST", WC_DOCS "/clock", WI_OWNER, "{\"fields\":{}}", 200U, NULL);
  char made[64], changed[64];
  wc_text(json, "createTime", made, sizeof(made));
  wc_text(json, "updateTime", changed, sizeof(changed));
  CHECK(strncmp(made, instant, strlen(instant)) == 0 && strncmp(changed, instant, strlen(instant)) == 0);
  json = wc_send(root, wc_db(srv), "PUT", "/clock.json" WC_RTDB, WI_OWNER, "{\".sv\":\"timestamp\"}", 200U, NULL);
  CHECK(strtoll(json, NULL, 10) / 1000 == unix_s);
  wc_send(root, srv->bound_firestore_port, "POST", "/v0/b/" WC_BUCKET "/o?name=clock", WC_OWNER "Content-Type: text/plain\r\n", "x",
          200U, instant);
}

static FEMU_TEST_NOINLINE void test_world_isolated_clocks(void) {
  femu_server_t srv;
  wc_start(&srv);
  wc_world_t a = wc_create(&srv, NULL), b = wc_create(&srv, NULL);
  /* Each is set, moved and frozen on its own, and tells its own time in every product. */
  wc_ctl(&srv, a.srv, "POST", WI_CLOCK "set", "{\"instant\":\"2030-01-01T00:00:00Z\"}", 200U, NULL);
  wc_ctl(&srv, b.srv, "POST", WI_CLOCK "freeze", NULL, 200U, NULL);
  wc_ctl(&srv, b.srv, "POST", WI_CLOCK "advance", "{\"seconds\":86400}", 200U, NULL);
  wi_expect_time(&srv, a.srv, "2030-01-01T00:00:00", 1893456000);
  wi_expect_time(&srv, b.srv, "2023-11-15T23:03:20", 1700089400);
  wi_expect_time(&srv, &srv, "2023-11-14T23:03:20", 1700003000);
  wc_ctl(&srv, &srv, "POST", WI_CLOCK "set", "{\"instant\":\"2025-06-01T00:00:00Z\"}", 200U, NULL);
  wi_expect_time(&srv, &srv, "2025-06-01T00:00:00", 1748736000);
  wi_expect_time(&srv, a.srv, "2030-01-01T00:00:00", 1893456000);
  wi_expect_time(&srv, b.srv, "2023-11-15T23:03:20", 1700089400);

  /* One resumed clock runs with real time. The frozen ones stand still. */
  wc_ctl(&srv, a.srv, "POST", WI_CLOCK "resume", NULL, 200U, NULL);
  CHECK(a.srv->clock.following && !b.srv->clock.following && !srv.clock.following);
  char then[4096], now[4096];
  snprintf(then, sizeof(then), "%s", wc_ctl(&srv, a.srv, "GET", "/v1/sessions/default", NULL, 200U, "2030-01-01T00:00:0"));
  uint64_t until = femu_product_now_ms() + 20U;
  while (femu_product_now_ms() < until) (void)femu_server_step(&srv, 1);
  snprintf(now, sizeof(now), "%s", wc_ctl(&srv, a.srv, "GET", "/v1/sessions/default", NULL, 200U, "2030-01-01T00:00:0"));
  CHECK(strcmp(then, now) != 0);
  wi_expect_time(&srv, &srv, "2025-06-01T00:00:00", 1748736000);
  wi_expect_time(&srv, b.srv, "2023-11-15T23:03:20", 1700089400);
  /* A world made now starts from the time of the daemon, not from that of another world. */
  wc_world_t c = wc_create(&srv, NULL);
  wi_expect_time(&srv, c.srv, "2025-06-01T00:00:00", 1748736000);
  femu_server_destroy(&srv);
}

/* --- Security Rules --- */

/* A daemon with rules for each product and a Storage port of its own, the only one that takes Storage rules. */
static void wi_start_ruled(femu_server_t *srv) {
  femu_server_config_t cfg;
  s3_config(&cfg, true, true);
  cfg.storage_port_enabled = true;
  cfg.firestore_rules = femu_slice_from_cstr(WC_FS_RULES);
  cfg.storage_rules = femu_slice_from_cstr(WC_ST_RULES);
  CHECK(femu_server_init(srv, &cfg));
}

/* An unauthenticated write to `/door` of each product is allowed or refused. */
static void wi_expect_door(femu_server_t *root, const femu_server_t *srv, bool open) {
  wc_send(root, srv->bound_firestore_port, "PATCH", WC_DOCS "/door/x", NULL, "{\"fields\":{}}", open ? 200U : 403U, NULL);
  wc_send(root, srv->bound_storage_port, "POST", "/v0/b/" WC_BUCKET "/o?name=door%2Fx", "Content-Type: text/plain\r\n", "x",
          open ? 200U : 403U, NULL);
  wc_send(root, wc_db(srv), "PUT", "/door.json" WC_RTDB, NULL, "1", open ? 200U : 401U, NULL);
}

static void wi_deploy(femu_server_t *root, const femu_server_t *srv, bool open) {
  char body[768];
  const char *verdict = open ? "true" : "false";
  snprintf(body, sizeof(body),
           "{\"source\":\"service cloud.firestore { match /databases/{d}/documents { match /door/{x} { allow read, write: if %s; } } }\"}",
           verdict);
  wc_ctl(root, srv, "PUT", "/v1/rules", body, 200U, "loaded");
  snprintf(body, sizeof(body),
           "{\"rules\":{\"files\":[{\"name\":\"storage.rules\",\"content\":\"rules_version = '2'; service firebase.storage "
           "{ match /b/{b}/o { match /door/{f} { allow read, write: if %s; } } }\"}]}}",
           verdict);
  wc_send(root, srv->bound_storage_port, "PUT", "/internal/setRules", WI_OWNER, body, 200U, NULL);
  snprintf(body, sizeof(body), "{\"rules\":{\"door\":{\".read\":%s,\".write\":%s}}}", verdict, verdict);
  wc_send(root, wc_db(srv), "PUT", "/.settings/rules.json" WC_RTDB, WC_OWNER, body, 200U, NULL);
}

static FEMU_TEST_NOINLINE void test_world_isolated_rules(void) {
  /* Whatever the daemon had, the world that opens is open, the one that shuts is shut, and nobody else notices. */
  for (int parent_open = 0; parent_open < 2; parent_open++) {
    femu_server_t srv;
    wi_start_ruled(&srv);
    wi_deploy(&srv, &srv, parent_open != 0);
    wc_world_t a = wc_create(&srv, NULL), b = wc_create(&srv, NULL), c = wc_create(&srv, NULL);
    const femu_server_t *const all[] = {&srv, a.srv, b.srv, c.srv};
    for (size_t i = 0U; i < 4U; i++) wi_expect_door(&srv, all[i], parent_open != 0);
    wi_deploy(&srv, a.srv, true);
    wi_deploy(&srv, b.srv, false);
    wi_expect_door(&srv, a.srv, true);
    wi_expect_door(&srv, b.srv, false);
    wi_expect_door(&srv, c.srv, parent_open != 0);
    wi_expect_door(&srv, &srv, parent_open != 0);
    /* The daemon's own later rules reach no world. */
    wi_deploy(&srv, &srv, parent_open == 0);
    wi_expect_door(&srv, &srv, parent_open == 0);
    wi_expect_door(&srv, a.srv, true);
    wi_expect_door(&srv, b.srv, false);
    wi_expect_door(&srv, c.srv, parent_open != 0);
    femu_server_destroy(&srv);
  }
}

/* --- Functions --- */

/* Each event handler leaves a document `echo/<what>` behind, through the endpoints its own environment names. */
static const char kWiIndex[] =
    "import http from 'node:http';\n"
    "import { existsSync, writeFileSync } from 'node:fs';\n"
    "if (existsSync(new URL('broken', import.meta.url))) throw new Error('no \"start\" today');\n"
    "if (existsSync(new URL('slow', import.meta.url))) await new Promise((done) => setTimeout(done, 400));\n"
    "const project = process.env.GCLOUD_PROJECT;\n"
    "const send = (host, method, path, body) => new Promise((done, failed) => {\n"
    "  const [hostname, port] = host.split(':'), text = JSON.stringify(body);\n"
    "  const req = http.request({ hostname, port, method, path, headers: { authorization: 'Bearer owner',\n"
    "    'content-type': 'application/json', 'content-length': Buffer.byteLength(text) } },\n"
    "    (res) => { res.resume(); res.on('end', done); });\n"
    "  req.on('error', failed);\n"
    "  req.end(text);\n"
    "});\n"
    "const echo = (what) => send(process.env.FIRESTORE_EMULATOR_HOST, 'PATCH',\n"
    "  `/v1/projects/${project}/databases/(default)/documents/echo/${what}`,\n"
    "  { fields: { by: { stringValue: process.env.FIREEMU_FUNCTIONS_HOST } } });\n"
    "const on = (trigger, fn) => { fn.__femuTrigger = { generation: 2, trigger }; return fn; };\n"
    "export const onItem = on({ type: 'firestore', eventType: 'google.cloud.firestore.document.v1.written',\n"
    "  document: 'items/{id}' }, () => echo('item'));\n"
    "export const onFile = on({ type: 'storage', eventType: 'google.cloud.storage.object.v1.finalized' }, () => echo('file'));\n"
    "export const onRef = on({ type: 'database', eventType: 'google.firebase.database.ref.v1.written', ref: '/refs/{id}',\n"
    "  instance: '*' }, () => echo('ref'));\n"
    "export const onTopic = on({ type: 'pubsub', topic: 'demo-topic' }, () => echo('topic'));\n"
    "export const onTick = on({ type: 'schedule', schedule: 'every 5 minutes' }, () => echo('tick'));\n"
    "export const onTask = on({ type: 'tasks' }, async (req, res) => { await echo('task'); res.status(204).end(); });\n"
    "export const publish = on({ type: 'http', callable: false }, async (req, res) => {\n"
    "  await send(process.env.PUBSUB_EMULATOR_HOST, 'POST', `/v1/projects/${project}/topics/demo-topic:publish`,\n"
    "    { messages: [{ data: 'eA==' }] });\n"
    "  res.status(200).end('sent');\n"
    "});\n"
    "export const look = on({ type: 'http', callable: false }, (req, res) => {\n"
    "  res.status(200).json({ pid: String(process.pid), now: String(Date.now()), env: Object.fromEntries(\n"
    "    Object.entries(process.env).filter(([key]) => /HOST$/.test(key))) });\n"
    "});\n"
    "export const guard = on({ type: 'blockingAuth', eventType: 'beforeCreate' }, async () => {\n"
    "  const hold = new URL('hold', import.meta.url);\n"
    "  if (existsSync(hold)) {\n"
    "    writeFileSync(new URL('waiting', import.meta.url), '');\n"
    "    for (let i = 0; i < 300 && existsSync(hold); ++i) await new Promise(done => setTimeout(done, 10));\n"
    "  }\n"
    "  if (existsSync(new URL('wait', import.meta.url))) await new Promise((done) => setTimeout(done, 400));\n"
    "  return {};\n"
    "});\n";

static const char *const k_wi_echoes[] = {"item", "file", "ref", "topic", "task", "tick"};
#define WI_ECHOES (sizeof(k_wi_echoes) / sizeof(k_wi_echoes[0]))

/* A daemon with every product and the functions above, whose directory is `dir`. With `virtual_tasks` a queue hands its
 * tasks out as the virtual clock moves, and not while it stands still. */
static void wi_start(femu_server_t *srv, char *dir, size_t cap, bool virtual_tasks) {
  snprintf(dir, cap, "/tmp/femu-world-fn-XXXXXX");
  CHECK(mkdtemp(dir) != NULL);
  m7_write_text_file(dir, "package.json", "{\"name\":\"worlds\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(dir, "index.mjs", kWiIndex);
  femu_server_config_t cfg;
  s3_config(&cfg, true, true);
  cfg.functions_dir = dir;
  cfg.has_functions_seed = true;
  cfg.functions_seed = 1234567U;
  cfg.functions_tasks_virtual = virtual_tasks;
  cfg.functions_date_virtual = true;
  cfg.functions_date_configured = true;
  static const size_t k_more[] = {FEMU_PRODUCT_TASKS, FEMU_PRODUCT_EVENTARC};
  for (size_t i = 0U; i < 2U; i++) {
    cfg.product_ports[k_more[i]] = (femu_server_product_port_t){.enabled = true, .port = 0U, .ops = femu_product_ops(k_more[i])};
  }
  CHECK(femu_server_init(srv, &cfg));
  CHECK(srv->fn_rt != NULL);
}

static void wi_flag(const char *dir, const char *name, bool set) {
  char path[256];
  snprintf(path, sizeof(path), "%s/%s", dir, name);
  if (set) m7_write_text_file(dir, name, "");
  else unlink(path);
}

static void wi_stop(femu_server_t *srv, const char *dir) {
  static const char *const k_files[] = {"package.json", "index.mjs", ".env", "broken", "slow", "wait", "hold", "waiting"};
  if (srv != NULL) femu_server_destroy(srv);
  for (size_t i = 0U; i < sizeof(k_files) / sizeof(k_files[0]); i++) wi_flag(dir, k_files[i], false);
  CHECK(rmdir(dir) == 0);
}

static void wi_idle(femu_server_t *root, const femu_server_t *srv) {
  wc_ctl(root, srv, "POST", "/v1/sessions/default:awaitIdle", "{\"timeoutSeconds\":30}", 200U, NULL);
}

/* What the function `look` of `srv` says about its process. */
static const char *wi_look(femu_server_t *root, const femu_server_t *srv) {
  return wc_send(root, srv->bound_functions_port, "GET", "/demo-test/us-central1/look", NULL, NULL, 200U, "\"pid\"");
}

static pid_t wi_pid(femu_server_t *root, const femu_server_t *srv) {
  char pid[16];
  wc_text(wi_look(root, srv), "pid", pid, sizeof(pid));
  return (pid_t)atoi(pid);
}

static bool wi_running(pid_t pid) { return kill(pid, 0) == 0; }

/* The handlers run in a child of the worker the daemon started, which is killed with its process group. The daemon has
 * waited for the worker alone, so the child may be seen for a moment longer. */
static bool wi_gone(pid_t pid) {
  for (int i = 0; i < 1000 && wi_running(pid); i++) usleep(5000);
  return !wi_running(pid);
}

/* Which documents the handlers have left in `srv`, one bit for each of `k_wi_echoes`. Its own worker must have left them. */
static unsigned wi_echoes(femu_server_t *root, const femu_server_t *srv) {
  unsigned seen = 0U;
  char own[64];
  snprintf(own, sizeof(own), "127.0.0.1:%u\"", (unsigned)srv->bound_functions_port);
  for (size_t i = 0U; i < WI_ECHOES; i++) {
    char path[160];
    snprintf(path, sizeof(path), WC_DOCS "/echo/%s", k_wi_echoes[i]);
    s3_send(root, srv->bound_firestore_port, "GET", path, WC_OWNER, NULL, 0U, g_wc_resp, sizeof(g_wc_resp));
    bool found = strncmp(g_wc_resp, "HTTP/1.1 200 ", 13U) == 0;
    CHECK(found ? strstr(g_wc_resp, own) != NULL : strncmp(g_wc_resp, "HTTP/1.1 404 ", 13U) == 0);
    if (found) seen |= 1U << i;
  }
  return seen;
}

/* One event of each background source of `srv`. The Pub/Sub message is published by a function. */
static void wi_fire(femu_server_t *root, const femu_server_t *srv) {
  wc_send(root, srv->bound_firestore_port, "PATCH", WC_DOCS "/items/one", WI_OWNER, "{\"fields\":{}}", 200U, NULL);
  wc_send(root, srv->bound_firestore_port, "POST", "/v0/b/" WC_BUCKET "/o?name=one", WC_OWNER "Content-Type: text/plain\r\n", "x", 200U, NULL);
  wc_send(root, wc_db(srv), "PUT", "/refs/one.json" WC_RTDB, WC_OWNER, "1", 200U, NULL);
  wc_send(root, srv->bound_functions_port, "POST", "/demo-test/us-central1/publish", WI_JSON, "{}", 200U, "sent");
  char body[256];
  snprintf(body, sizeof(body),
           "{\"task\":{\"httpRequest\":{\"url\":\"http://127.0.0.1:%u/demo-test/us-central1/onTask\",\"body\":\"e30=\","
           "\"headers\":{\"Content-Type\":\"application/json\"}}}}", (unsigned)srv->bound_functions_port);
  wc_send(root, srv->bound_product_port[FEMU_PRODUCT_TASKS], "POST", "/projects/demo-test/locations/us-central1/queues/onTask/tasks",
          WI_OWNER, body, 200U, NULL);
  wi_idle(root, srv);
}

#define WI_FIRED 31U /* Everything but the schedule */

/* The endpoints of `srv` in the environment of its worker, and those of no other server. */
static void wi_expect_worker(femu_server_t *root, const femu_server_t *srv) {
  char look[8192], want[96];
  snprintf(look, sizeof(look), "%s", wi_look(root, srv));
  const struct { const char *key; uint16_t port; } k_vars[] = {
      {"FIRESTORE_EMULATOR_HOST", srv->worker_bound_firestore_port},
      {"FIREBASE_AUTH_EMULATOR_HOST", srv->bound_http_port},
      {"FIREBASE_STORAGE_EMULATOR_HOST", srv->bound_firestore_port},
      {"FIREBASE_DATABASE_EMULATOR_HOST", wc_db(srv)},
      {"PUBSUB_EMULATOR_HOST", wc_ps(srv)},
      {"CLOUD_TASKS_EMULATOR_HOST", srv->bound_product_port[FEMU_PRODUCT_TASKS]},
      {"FIREEMU_FUNCTIONS_HOST", srv->bound_functions_port},
  };
  for (size_t i = 0U; i < sizeof(k_vars) / sizeof(k_vars[0]); i++) {
    CHECK(k_vars[i].port != 0U);
    snprintf(want, sizeof(want), "\"%s\":\"127.0.0.1:%u\"", k_vars[i].key, (unsigned)k_vars[i].port);
    if (strstr(look, want) == NULL) fprintf(stderr, "want %s in %s\n", want, look);
    CHECK(strstr(look, want) != NULL);
  }
  snprintf(want, sizeof(want), "\"CLOUD_EVENTARC_EMULATOR_HOST\":\"http://127.0.0.1:%u\"",
           (unsigned)srv->bound_product_port[FEMU_PRODUCT_EVENTARC]);
  CHECK(strstr(look, want) != NULL);
}

static FEMU_TEST_NOINLINE void test_world_isolated_functions(void) {
  static femu_server_t srv;
  char dir[64], text[256];
  wi_start(&srv, dir, sizeof(dir), false);
  /* A dotenv file that names the daemon's own Pub/Sub does not lead a world's functions there. */
  snprintf(text, sizeof(text), "PUBSUB_EMULATOR_HOST=127.0.0.1:%u\n", (unsigned)wc_ps(&srv));
  m7_write_text_file(dir, ".env", text);

  wc_world_t a = wc_create(&srv, WI_ISOLATE);
  snprintf(text, sizeof(text), "\"FIREEMU_FUNCTIONS_HOST\":\"127.0.0.1:%u\",\"CLOUD_TASKS_EMULATOR_HOST\":\"127.0.0.1:%u\",\"CLOUD_EVENTARC_EMULATOR_HOST\":\"http://127.0.0.1:%u\"",
           (unsigned)a.srv->bound_functions_port, (unsigned)a.srv->bound_product_port[FEMU_PRODUCT_TASKS],
           (unsigned)a.srv->bound_product_port[FEMU_PRODUCT_EVENTARC]);
  CHECK(strstr(g_wc_resp, text) != NULL); /* in the answer to the creation */
  const char *json = wc_ctl(&srv, &srv, "GET", "/v1/worlds", NULL, 200U, NULL);
  snprintf(text, sizeof(text), "\"functions\":\"127.0.0.1:%u\",\"tasks\":\"127.0.0.1:%u\",\"eventarc\":\"127.0.0.1:%u\"",
           (unsigned)a.srv->bound_functions_port, (unsigned)a.srv->bound_product_port[FEMU_PRODUCT_TASKS],
           (unsigned)a.srv->bound_product_port[FEMU_PRODUCT_EVENTARC]);
  CHECK(strstr(json, text) != NULL);
  wc_world_t b = wc_create(&srv, WI_ISOLATE);
  femu_fn_codebase_t source = {.name = "default"};
  srv.world_config.codebases = &source;
  srv.world_config.codebase_count = 1U;
  wc_world_t bare = wc_create(&srv, "{\"functions\":\"none\"}");
  CHECK(bare.srv->world_config.codebases == NULL && bare.srv->world_config.codebase_count == 0U);
  CHECK(femu_server_world_config(&srv, true).codebases == &source);
  srv.world_config.codebases = NULL;
  srv.world_config.codebase_count = 0U;
  CHECK(bare.srv->fn_rt == NULL && bare.srv->bound_functions_port == 0U);
  CHECK(strstr(g_wc_resp, "\"functions\":null,\"tasks\":null,\"eventarc\":null") != NULL && strstr(g_wc_resp, "_FUNCTIONS_") == NULL);

  const femu_server_t *const all[] = {&srv, a.srv, b.srv};
  pid_t pid[3];
  for (size_t i = 0U; i < 3U; i++) {
    if (i > 0U) wi_expect_worker(&srv, all[i]);
    pid[i] = wi_pid(&srv, all[i]);
    CHECK(wi_running(pid[i]) && (i == 0U || pid[i] != pid[i - 1U]));
  }
  CHECK(pid[0] != pid[2]);

  /* What happens in a world is handled there and nowhere else. */
  wi_fire(&srv, a.srv);
  for (size_t i = 0U; i < 3U; i++) wi_idle(&srv, all[i]);
  CHECK(wi_echoes(&srv, a.srv) == WI_FIRED && wi_echoes(&srv, b.srv) == 0U && wi_echoes(&srv, &srv) == 0U);
  wi_fire(&srv, b.srv);
  for (size_t i = 0U; i < 3U; i++) wi_idle(&srv, all[i]);
  CHECK(wi_echoes(&srv, b.srv) == WI_FIRED && wi_echoes(&srv, &srv) == 0U && wi_echoes(&srv, bare.srv) == 0U);

  /* A write to the world without Functions, or in the daemon, wakes no worker of another. */
  wc_world_t c = wc_create(&srv, WI_ISOLATE);
  wc_send(&srv, bare.srv->bound_firestore_port, "PATCH", WC_DOCS "/items/one", WI_OWNER, "{\"fields\":{}}", 200U, NULL);
  wc_send(&srv, srv.bound_firestore_port, "PATCH", WC_DOCS "/items/one", WI_OWNER, "{\"fields\":{}}", 200U, NULL);
  wi_idle(&srv, &srv);
  wi_idle(&srv, c.srv);
  CHECK(wi_echoes(&srv, &srv) == 1U && wi_echoes(&srv, bare.srv) == 0U && wi_echoes(&srv, c.srv) == 0U);

  /* A deleted world takes its worker along. The others go on. */
  wc_delete(&srv, &a);
  (void)femu_server_step(&srv, 0);
  CHECK(wi_gone(pid[1]) && wi_running(pid[0]) && wi_running(pid[2]));
  CHECK(wi_pid(&srv, b.srv) == pid[2] && wi_pid(&srv, &srv) == pid[0]);
  pid_t last = wi_pid(&srv, c.srv);
  wi_stop(&srv, dir); /* with two worlds still running */
  CHECK(wi_gone(pid[0]) && wi_gone(pid[2]) && wi_gone(last));
}

static int64_t wi_now(femu_server_t *root, const femu_server_t *srv) {
  char now[32];
  wc_text(wi_look(root, srv), "now", now, sizeof(now));
  return strtoll(now, NULL, 10) / 1000;
}

static FEMU_TEST_NOINLINE void test_world_isolated_functions_clock(void) {
  static femu_server_t srv;
  char dir[64], body[384];
  wi_start(&srv, dir, sizeof(dir), true);
  wc_ctl(&srv, &srv, "POST", WI_CLOCK "advance", "{\"seconds\":10}", 200U, NULL);
  wi_idle(&srv, &srv);
  srv.scheduler.max_catch_up_runs = 7U; /* settings no daemon has by default */
  srv.functions_max_outbox_records = 1234U;
  srv.functions_max_running = 56U;
  srv.functions_task_deadline_seconds = 78U;
  srv.events_max_attempts = 9U;
  srv.functions_task_name_hold_ms = 4321U;
  srv.functions_task_name_hold_configured = true;
  srv.task_clock_only_caller_times = true;
  snprintf(srv.blocking_kid, sizeof(srv.blocking_kid), "0123456789abcdef");
  snprintf(srv.blocking_jwks, sizeof(srv.blocking_jwks), "{\"keys\":[]}");
  memset(&srv.blocking_key, 0x5A, sizeof(srv.blocking_key));
  wc_world_t a = wc_create(&srv, WI_ISOLATE), b = wc_create(&srv, WI_ISOLATE);
  /* The worker of a world starts at the time of the world, not at that of the daemon's start. */
  CHECK(wi_now(&srv, &srv) == 1700003010 && wi_now(&srv, a.srv) == 1700003010 && wi_now(&srv, b.srv) == 1700003010);
  /* They run under the settings of the daemon and sign as it does. */
  const femu_server_t *const w = a.srv;
  CHECK(w->functions_source == srv.functions_source && w->functions_tasks_virtual && w->functions_date_virtual);
  CHECK(w->functions_date_configured && w->functions_timers_virtual == srv.functions_timers_virtual);
  CHECK(memcmp(&w->scheduler, &srv.scheduler, sizeof(srv.scheduler)) == 0 && w->scheduler.max_catch_up_runs == 7U);
  CHECK(w->functions_max_outbox_records == 1234U && w->functions_max_running == 56U && w->functions_task_deadline_seconds == 78U);
  CHECK(w->events_max_attempts == 9U && w->functions_task_name_hold_ms == 4321U && w->functions_task_name_hold_configured);
  CHECK(w->task_clock_only_caller_times && strcmp(w->blocking_kid, srv.blocking_kid) == 0);
  CHECK(strcmp(w->blocking_jwks, srv.blocking_jwks) == 0 && memcmp(&w->blocking_key, &srv.blocking_key, sizeof(srv.blocking_key)) == 0);
  /* Each fresh sequence starts at the same configured seed. */
  CHECK(w->world_config.has_functions_seed && w->world_config.functions_seed == 1234567U);
  const char *path = "/v1/sessions/default/pubsub/topics/unused:publish";
  const char *message = "{\"messages\":[{\"data\":\"eA==\"}]}";
  char ids[128];
  snprintf(ids, sizeof(ids), "%s", wc_ctl(&srv, &srv, "POST", path, message, 200U, "messageIds"));
  CHECK(strcmp(ids, wc_ctl(&srv, a.srv, "POST", path, message, 200U, "messageIds")) == 0);
  CHECK(strcmp(ids, wc_ctl(&srv, b.srv, "POST", path, message, 200U, "messageIds")) == 0);
  /* A task due in an hour, in each. */
  const femu_server_t *const all[] = {&srv, a.srv, b.srv};
  for (size_t i = 0U; i < 3U; i++) {
    snprintf(body, sizeof(body),
             "{\"task\":{\"scheduleTime\":\"2023-11-15T00:03:20Z\",\"httpRequest\":{\"url\":"
             "\"http://127.0.0.1:%u/demo-test/us-central1/onTask\",\"body\":\"e30=\",\"headers\":{\"Content-Type\":\"application/json\"}}}}",
             (unsigned)all[i]->bound_functions_port);
    wc_send(&srv, all[i]->bound_product_port[FEMU_PRODUCT_TASKS], "POST",
            "/projects/demo-test/locations/us-central1/queues/onTask/tasks", WI_OWNER, body, 200U, NULL);
  }
  /* Two hours in one world run its task and its schedule, there alone. */
  wc_ctl(&srv, a.srv, "POST", WI_CLOCK "advance", "{\"seconds\":7200}", 200U, NULL);
  for (size_t i = 0U; i < 3U; i++) wc_ctl(&srv, all[i], "POST", "/v1/sessions/default:awaitIdle", "{\"timeoutSeconds\":30,\"scope\":\"runnable\"}", 200U, NULL);
  CHECK(wi_now(&srv, a.srv) == 1700010210 && wi_now(&srv, &srv) == 1700003010 && wi_now(&srv, b.srv) == 1700003010);
  CHECK(wi_echoes(&srv, a.srv) == (1U << 4 | 1U << 5) && wi_echoes(&srv, &srv) == 0U && wi_echoes(&srv, b.srv) == 0U);
  /* The daemon's own clock moves only the daemon. */
  wc_ctl(&srv, &srv, "POST", WI_CLOCK "advance", "{\"seconds\":60}", 200U, NULL);
  CHECK(wi_now(&srv, &srv) == 1700003070 && wi_now(&srv, a.srv) == 1700010210 && wi_now(&srv, b.srv) == 1700003010);
  wi_stop(&srv, dir);
}

/* Nothing of a deleted world is left: no process, descriptor or node. */
static FEMU_TEST_NOINLINE void test_world_isolated_functions_teardown(void) {
  static femu_server_t srv;
  char dir[64];
  wi_start(&srv, dir, sizeof(dir), false);
  pid_t own = wi_pid(&srv, &srv);
  wc_send(&srv, srv.bound_firestore_port, "PATCH", WC_DOCS "/seed/one", WI_OWNER, "{\"fields\":{}}", 200U, NULL);
  wi_idle(&srv, &srv);
  wc_held_t base = wc_settle(&srv);
  for (int round = 0; round < 3; round++) {
    wc_world_t w[2] = {wc_create(&srv, WI_ISOLATE), wc_create(&srv, WI_ISOLATE)};
    pid_t pid[2] = {wi_pid(&srv, w[0].srv), wi_pid(&srv, w[1].srv)};
    /* The second round ends with an event on its way to the worker. */
    if (round == 0) wi_fire(&srv, w[0].srv);
    if (round == 1) wc_send(&srv, w[0].srv->bound_firestore_port, "PATCH", WC_DOCS "/items/one", WI_OWNER, "{\"fields\":{}}", 200U, NULL);
    /* The third with a worker that has already died. */
    if (round == 2) CHECK(kill(pid[0], SIGKILL) == 0);
    wc_delete(&srv, &w[0]);
    (void)femu_server_step(&srv, 0);
    CHECK(wi_gone(pid[0]) && wi_running(pid[1]));
    wc_delete(&srv, &w[1]);
    wc_expect_held(&srv, base);
    CHECK(wi_gone(pid[1]));
  }
  CHECK(wi_pid(&srv, &srv) == own);
  wi_stop(&srv, dir);
}

static FEMU_TEST_NOINLINE void test_world_isolated_functions_refused(void) {
  static femu_server_t srv;
  wc_start(&srv);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", WI_ISOLATE, 409U, "no Functions are running");
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", "{\"functions\":\"Isolate\"}", 400U, "must be");
  CHECK(femu_worlds_held(&srv) == 0U);
  femu_server_destroy(&srv);

  char dir[64];
  wi_start(&srv, dir, sizeof(dir), false);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", NULL, 409U, "isolate");
  wc_held_t base = wc_settle(&srv);
  /* Functions that no longer load: the reason is told, as JSON, and nothing is left. */
  wi_flag(dir, "broken", true);
  const char *json = wc_ctl(&srv, &srv, "POST", "/v1/worlds", WI_ISOLATE, 500U, "did not start");
  if (strstr(json, "no \\\"start\\\" today") == NULL) fprintf(stderr, "%s\n", json);
  CHECK(strstr(json, "no \\\"start\\\" today") != NULL);
  wc_expect_held(&srv, base);
  CHECK(waitpid(-1, NULL, WNOHANG) == 0); /* no dead child but the daemon's own living worker */
  wi_flag(dir, "broken", false);
  wc_world_t a = wc_create(&srv, WI_ISOLATE);
  CHECK(strcmp(a.id, "w1") == 0 || strcmp(a.id, "w2") == 0);
  wc_ctl(&srv, a.srv, "POST", "/v1/worlds", WI_ISOLATE, 409U, "itself a world");
  wi_stop(&srv, dir);
}

/* Every combination of verification/pict/world-clone-functions.tsv: whether the daemon runs Functions, what the request
 * asks for, whether there is room, and the services the daemon runs. */
static FEMU_TEST_NOINLINE void test_world_isolated_functions_services(void) {
  char dir[64], line[192];
  snprintf(dir, sizeof(dir), "/tmp/femu-world-fn-XXXXXX");
  CHECK(mkdtemp(dir) != NULL);
  m7_write_text_file(dir, "package.json", "{\"name\":\"worlds\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(dir, "index.mjs",
                     "export const look = (req, res) => { res.status(200).json({ pid: String(process.pid), env: process.env }); };\n"
                     "look.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n");
  FILE *rows = fopen("verification/pict/world-clone-functions.tsv", "r");
  CHECK(rows != NULL && fgets(line, sizeof(line), rows) != NULL);
  CHECK(strcmp(line, "Functions\tAsked\tRoom\tFirestore\tAuth\tStorage\tStoragePort\tDatabase\tPubSub\tTasks\tEventarc\n") == 0);
  size_t made = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char runs[12], asked[12], room[12], own[12], f[7][12];
    CHECK(sscanf(line, "%11s %11s %11s %11s %11s %11s %11s %11s %11s %11s %11s", runs, asked, room, f[0], f[1], f[2], own, f[3],
                 f[4], f[5], f[6]) == 11);
    bool on[7];
    for (size_t i = 0U; i < 7U; i++) on[i] = strcmp(f[i], "on") == 0;
    const bool running = strcmp(runs, "running") == 0, full = strcmp(room, "no") == 0, isolate = strcmp(asked, "isolate") == 0;
    femu_server_config_t cfg;
    s3_config(&cfg, on[3], on[4]);
    cfg.firestore_disabled = !on[0];
    cfg.auth_disabled = !on[1];
    cfg.storage_disabled = !on[2];
    cfg.storage_port_enabled = strcmp(own, "own") == 0;
    cfg.max_worlds = 1U;
    if (running) cfg.functions_dir = dir;
    static const size_t k_more[] = {FEMU_PRODUCT_TASKS, FEMU_PRODUCT_EVENTARC};
    for (size_t i = 0U; i < 2U; i++) {
      if (on[5U + i]) cfg.product_ports[k_more[i]] = (femu_server_product_port_t){.enabled = true, .ops = femu_product_ops(k_more[i])};
    }
    static femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    CHECK((srv.fn_rt != NULL) == running);
    if (full) (void)wc_create(&srv, "{\"functions\":\"none\"}");
    char body[64];
    snprintf(body, sizeof(body), strcmp(asked, "unsaid") == 0 ? "{}" : "{\"functions\":\"%s\"}", asked);
    unsigned status = 201U;
    if (strcmp(asked, "unknown") == 0) status = 400U;
    else if (running ? strcmp(asked, "unsaid") == 0 : isolate) status = 409U;
    else if (full) status = 429U;
    if (status != 201U) {
      wc_ctl(&srv, &srv, "POST", "/v1/worlds", body, status, NULL);
      CHECK(femu_worlds_held(&srv) == (full ? 1U : 0U));
      femu_server_destroy(&srv);
      continue;
    }
    wc_world_t w = wc_create(&srv, body);
    CHECK((w.srv->fn_rt != NULL) == (running && isolate));
    if (w.srv->fn_rt != NULL) {
      static char look[65536];
      snprintf(look, sizeof(look), "%s", wi_look(&srv, w.srv));
      const bool shared = cfg.storage_port_enabled || on[0];
      const struct { const char *key; uint16_t parent, world; bool on; } k_vars[] = {
          {"FIRESTORE_EMULATOR_HOST", srv.worker_bound_firestore_port, w.srv->worker_bound_firestore_port, on[0]},
          {"FIREBASE_AUTH_EMULATOR_HOST", srv.bound_http_port, w.srv->bound_http_port, on[1]},
          {"FIREBASE_STORAGE_EMULATOR_HOST", cfg.storage_port_enabled ? srv.bound_storage_port : srv.bound_firestore_port,
           cfg.storage_port_enabled ? w.srv->bound_storage_port : w.srv->bound_firestore_port, on[2] && shared},
          {"FIREBASE_DATABASE_EMULATOR_HOST", wc_db(&srv), wc_db(w.srv), on[3]},
          {"PUBSUB_EMULATOR_HOST", wc_ps(&srv), wc_ps(w.srv), on[4]},
          {"CLOUD_TASKS_EMULATOR_HOST", srv.bound_product_port[FEMU_PRODUCT_TASKS], w.srv->bound_product_port[FEMU_PRODUCT_TASKS], on[5]},
          {"CLOUD_EVENTARC_EMULATOR_HOST", srv.bound_product_port[FEMU_PRODUCT_EVENTARC], w.srv->bound_product_port[FEMU_PRODUCT_EVENTARC], on[6]},
          {"FIREEMU_FUNCTIONS_HOST", srv.bound_functions_port, w.srv->bound_functions_port, true},
      };
      for (size_t i = 0U; i < sizeof(k_vars) / sizeof(k_vars[0]); i++) {
        if (!k_vars[i].on && !strcmp(k_vars[i].key, "FIREBASE_DATABASE_EMULATOR_HOST")) {
          CHECK(strstr(look, "\"FIREBASE_DATABASE_EMULATOR_HOST\":\"127.0.0.1:1\"") != NULL);
          continue;
        }
        char want[96];
        snprintf(want, sizeof(want), "\"%s\":\"%s127.0.0.1:%u\"", k_vars[i].key, i == 6U ? "http://" : "", (unsigned)k_vars[i].world);
        if (!k_vars[i].on) snprintf(want, sizeof(want), "\"%s\":", k_vars[i].key);
        if ((strstr(look, want) != NULL) != k_vars[i].on) fprintf(stderr, "row %s%s %s in %s\n", line, k_vars[i].on ? "want" : "do not want", want, look);
        CHECK((strstr(look, want) != NULL) == k_vars[i].on);
        CHECK(!k_vars[i].on || (k_vars[i].world != 0U && k_vars[i].world != k_vars[i].parent));
      }
      made++;
    }
    femu_server_destroy(&srv);
  }
  CHECK(feof(rows) && made >= 3U && fclose(rows) == 0);
  wi_stop(NULL, dir);
}

/* A client that sends one request that takes long and, at once, another to each of two servers. */
typedef struct {
  uint16_t slow_port, quick_port[2];
  const char *slow, *quick;
  unsigned quick_status;
  bool cancel;
  bool deferred;
  int order[3];  /* When each answer came, the slow one first; two in one round are equal */
  unsigned status[3];
  _Atomic bool done;
} wi_client_t;

static int wi_client_open(uint16_t port, const char *request) {
  struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof(to)) != 0) return -1;
  return write(fd, request, strlen(request)) == (ssize_t)strlen(request) ? fd : -1;
}

static void *wi_client(void *arg) {
  wi_client_t *c = arg;
  int fd[3] = {wi_client_open(c->slow_port, c->slow), -1, -1};
  usleep(100000); /* the slow one is under way */
  for (int i = 0; i < 2; i++) fd[i + 1] = wi_client_open(c->quick_port[i], c->quick);
  for (int left = 3, turn = 1; left > 0; turn++) {
    struct pollfd p[3];
    for (int i = 0; i < 3; i++) p[i] = (struct pollfd){.fd = c->order[i] == 0 ? fd[i] : -1, .events = POLLIN};
    if (poll(p, 3, 20000) <= 0) break;
    for (int i = 0; i < 3; i++) {
      if (p[i].fd < 0 || p[i].revents == 0) continue;
      char head[16] = {0};
      if (read(fd[i], head, sizeof(head) - 1U) > 9) c->status[i] = (unsigned)atoi(head + 9);
      c->order[i] = turn;
      left--;
    }
  }
  for (int i = 0; i < 3; i++) if (fd[i] >= 0) close(fd[i]);
  c->done = true;
  return NULL;
}

/* What the root's nested turn finds in place of its paused request's file-wide state, seen from a request it answers. */
static struct {
  const char *(*owner)(const void *ctx, femu_slice_t bucket);
  femu_auth_tenant_context_t tenant;
  const femu_ps_service_t *forward;
  unsigned calls, wrong;
} g_wi_probe;

static const char *wi_probe(const void *ctx, femu_slice_t bucket) {
  femu_auth_tenant_context_t now;
  memset(&now, 0, sizeof(now));
  femu_auth_tenant_suspend(&now);
  femu_auth_tenant_resume(&now);
  femu_ps_service_t *forward = femu_ps_forward_swap(NULL);
  (void)femu_ps_forward_swap(forward);
  g_wi_probe.calls++;
  g_wi_probe.wrong += memcmp(&now, &g_wi_probe.tenant, sizeof(now)) != 0 || forward != g_wi_probe.forward;
  return g_wi_probe.owner(ctx, bucket);
}

/* With `paused` the root itself waits, in the middle of a tenant's request and of a synchronous publish. */
static void wi_expect_quick(femu_server_t *root, wi_client_t *c, unsigned status, bool paused) {
  pthread_t thread;
  femu_auth_tenant_context_t none, tenant;
  if (paused) {
    femu_auth_tenant_suspend(&none);
    memset(&tenant, 0x5A, sizeof(tenant));
    femu_auth_tenant_resume(&tenant);
    memset(&g_wi_probe, 0, sizeof(g_wi_probe));
    femu_auth_tenant_suspend(&g_wi_probe.tenant);
    femu_auth_tenant_resume(&g_wi_probe.tenant);
    g_wi_probe.forward = femu_ps_port_service(root);
    CHECK(femu_ps_forward_swap(femu_ps_port_service(root)) == NULL);
    g_wi_probe.owner = root->services.storage_bucket_project;
    root->services.storage_bucket_project = wi_probe;
    root->turn_depth = 1U;
  }
  CHECK(pthread_create(&thread, NULL, wi_client, c) == 0);
  while (!c->done) {
    if (paused) femu_server_pump_reentrant_once(root, 1);
    else (void)femu_server_step(root, 1);
  }
  if (paused) {
    root->turn_depth = 0U;
    root->services.storage_bucket_project = g_wi_probe.owner;
    CHECK(femu_ps_forward_swap(NULL) == g_wi_probe.forward);
    femu_auth_tenant_context_t after;
    memset(&after, 0, sizeof(after));
    femu_auth_tenant_suspend(&after);
    CHECK(memcmp(&after, &g_wi_probe.tenant, sizeof(after)) == 0);
    femu_auth_tenant_resume(&none);
    CHECK(g_wi_probe.calls > 0U && g_wi_probe.wrong == 0U);
  }
  CHECK(pthread_join(thread, NULL) == 0);
  bool quick = c->order[1] != 0 && c->order[1] < c->order[0] && c->order[2] != 0 && c->order[2] < c->order[0];
  bool after = c->order[1] != 0 && c->order[1] >= c->order[0] && c->order[2] != 0 && c->order[2] >= c->order[0];
  bool ordered = c->cancel || (c->deferred ? after : quick);
  if (!ordered) fprintf(stderr, "answers %u %u %u, in the order %d %d %d\n", c->status[0], c->status[1], c->status[2], c->order[0], c->order[1], c->order[2]);
  unsigned want = c->quick_status ? c->quick_status : 200U;
  CHECK(c->order[0] != 0 && ordered && c->status[0] == status && c->status[1] == want && c->status[2] == want);
}

static void wi_check_pull(femu_server_t *root) {
  char request[512];
  /* A held Pull must be delivered without even one outer reactor turn after the publish. */
  femu_ps_settings_t settings = {.strict = true, .seed = PS7_SEED};
  ps7_port_start(root, &settings);
  wc_send(root, wc_ps(root), "PUT", WC_PS "/topics/topic1", NULL, "{}", 200U, NULL);
  wc_send(root, wc_ps(root), "PUT", WC_PS "/subscriptions/sub1", NULL, "{\"topic\":\"projects/demo-test/topics/topic1\"}", 200U, NULL);
  int pull = ps7_connect(root);
  ps7_http(root, pull, "POST", WC_PS "/subscriptions/sub1:pull", "{\"maxMessages\":1}", NULL, 0U, NULL);
  bool closed = false;
  CHECK(si_quiet(root, pull, 5, &closed) == 0U && !closed);
  /* The empty answer at 20 s is dispatched by the held-connection tick, before the Pub/Sub handler runs. */
  g_ps7_now = femu_product_now_ms() + 20001U;
  femu_product_port_set_clock(ps7_clock);
  femu_server_pump_reentrant_once(root, 0);
  femu_product_port_set_clock(NULL);
  struct pollfd p = {.fd = pull, .events = POLLIN};
  CHECK(poll(&p, 1, 100) == 1 && (p.revents & POLLIN));
  uint8_t buf[4096];
  si_read_until(root, pull, buf, sizeof(buf), 0U, "\r\n\r\n{}\n", &closed);
  CHECK(strstr((char *)buf, "\r\n\r\n{}\n") != NULL && !closed);
  ps7_http(root, pull, "POST", WC_PS "/subscriptions/sub1:pull", "{\"maxMessages\":1}", NULL, 0U, NULL);
  CHECK(si_quiet(root, pull, 5, &closed) == 0U && !closed);
  const char *body = "{\"messages\":[{\"data\":\"eA==\"}]}";
  snprintf(request, sizeof(request), "POST " WC_PS "/topics/topic1:publish HTTP/1.1\r\nHost: 127.0.0.1\r\n" WI_JSON
           "Content-Length: %zu\r\n\r\n%s", strlen(body), body);
  int pub = wi_client_open(wc_ps(root), request);
  CHECK(pub >= 0);
  for (int i = 0; i < 200 && poll(&p, 1, 0) == 0; i++) femu_server_pump_reentrant_once(root, 2);
  CHECK(p.revents & POLLIN);
  si_read_until(root, pull, buf, sizeof(buf), 0U, "eA==", &closed);
  CHECK(strstr((char *)buf, "eA==") != NULL);
  close(pull);
  close(pub);
  femu_server_destroy(root);
}

/* Make the deadline pass with the entire response already waiting in the pipe. */
#ifdef FEMU_TEST_ALLOC_COUNTERS
extern void (*femu_fn_test_wait_deadline)(int fd, uint64_t *deadline);
static int wi_abandoned = -1;
static void wi_expire(int fd, uint64_t *deadline) {
  if (wi_abandoned >= 0) {
    close(wi_abandoned);
    wi_abandoned = -1;
    return;
  }
  struct pollfd p = {.fd = fd, .events = POLLIN};
  CHECK(poll(&p, 1, 10000) == 1 && (p.revents & POLLIN));
  *deadline = 0U;
}

static void wi_check_worker_waits(femu_server_t *root) {
  char request[512];
  ms_fake_fn_t fake;
  ms_fake_fn_setup_with(&fake,
      "import { writeFileSync } from 'node:fs';\n"
      "writeFileSync('pid',String(process.pid));\n"
      "const send = o => { const j = JSON.stringify(o); process.stdout.write(j.length+'\\n'+j); };\n"
      "send({ type:'hello', runner:'node', httpPort:9, manifest:{ functions:[] } });\n"
      "let input=''; process.stdin.on('data', b => { input+=b; if(input.includes('clock:runDue')) {\n"
      "  send({ type:'clock:ran', invocationId:'rundue-1', timers:{fired:7} }); input=''; } });\n", "{}", false);
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.functions_dir = fake.dir;
  cfg.functions_runner_script = fake.runner;
  cfg.functions_timers_virtual = true;
  cfg.max_worlds = 1U;
  CHECK(femu_server_init(root, &cfg));
  femu_fn_test_wait_deadline = wi_expire;
  wc_world_t timed = wc_create(root, WI_ISOLATE);
  wc_ctl(root, timed.srv, "POST", WI_CLOCK "runDue", "{}", 200U, "\"fired\":7");
  femu_fn_test_wait_deadline = NULL;
  wc_delete(root, &timed);

  /* A client that goes away before the hello must leave neither a worker nor the only slot behind. */
  wi_flag(fake.dir, "pid", false);
  snprintf(request, sizeof(request), "POST /v1/worlds HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\n" WI_JSON
           "Content-Length: %zu\r\n\r\n" WI_ISOLATE, root->control_token, sizeof(WI_ISOLATE) - 1U);
  wi_abandoned = wi_client_open(root->bound_http_port, request);
  CHECK(wi_abandoned >= 0);
  femu_fn_test_wait_deadline = wi_expire;
  char path[320];
  snprintf(path, sizeof(path), "%s/pid", fake.dir);
  for (int i = 0; i < 100 && access(path, F_OK) != 0; i++) (void)femu_server_step(root, 5);
  femu_fn_test_wait_deadline = NULL;
  CHECK(wi_abandoned == -1);
  FILE *file = fopen(path, "r");
  int pid;
  CHECK(file && fscanf(file, "%d", &pid) == 1 && fclose(file) == 0);
  CHECK(femu_worlds_held(root) == 0U && wi_gone((pid_t)pid));

  /* A successful peek cannot guarantee that a queued reply will be written. Fail that write after publication. */
  int pair[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0 && femu_set_nonblocking_cloexec(pair[0]));
  femu_conn_t client = {.active = true, .is_control = true, .fd = pair[0], .proto = FEMU_CONN_PROTO_HTTP1};
  femu_server_route_reply_t reply = {.client = &client};
  femu_http1_req_t req = {.method = femu_slice_from_cstr("POST"), .path_raw = femu_slice_from_cstr("/v1/worlds"),
                          .body = femu_slice_from_cstr(WI_ISOLATE)};
  CHECK(femu_worlds_control_route(root, &req, true, (femu_i128_t){0}, &reply) && reply.status == 201U);
  CHECK(client.pending_world && femu_worlds_live(root) == 1U);
  CHECK(femu_server_queue_response(root, &client, (femu_slice_t){0}, reply.body));
  close(pair[1]);
  femu_server_flush_conn(root, &client);
  CHECK(!client.active && femu_worlds_live(root) == 0U);
  femu_worlds_reap(root);
  CHECK(femu_worlds_held(root) == 0U);
  (void)wc_create(root, WI_ISOLATE);
  femu_server_destroy(root);
  wi_flag(fake.dir, "pid", false);
  ms_fake_fn_cleanup(&fake);
}
#endif

/* While a world waits for its worker, the root can cancel it, reject concurrent creation and serve data requests. */
static FEMU_TEST_NOINLINE void test_world_isolated_functions_waiting(void) {
  static femu_server_t srv;
  char dir[64], slow[512];
  wi_start(&srv, dir, sizeof(dir), false);
  wc_send(&srv, srv.bound_firestore_port, "PATCH", WC_DOCS "/seed/one", WI_OWNER, "{\"fields\":{}}", 200U, NULL);
  wc_world_t a = wc_create(&srv, WI_ISOLATE), b = wc_create(&srv, WI_ISOLATE);
  static const char k_quick[] = "GET " WC_DOCS "/seed/one HTTP/1.1\r\nHost: 127.0.0.1\r\n" WC_OWNER "Connection: close\r\n\r\n";

  /* A world whose blocking function takes its time. */
  wi_flag(dir, "wait", true);
  static const char k_user[] = "{\"email\":\"slow@example.com\",\"password\":\"secret1\"}";
  snprintf(slow, sizeof(slow), "POST " WC_AUTH "/accounts:signUp?key=k HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n" WI_JSON
           "Content-Length: %zu\r\n\r\n%s", sizeof(k_user) - 1U, k_user);
  wi_client_t auth = {.slow_port = a.srv->bound_http_port, .quick_port = {srv.bound_firestore_port, b.srv->bound_firestore_port}, .slow = slow, .quick = k_quick};
  wi_expect_quick(&srv, &auth, 200U, false);
  /* The same while the daemon waits too: it finds the state of its own paused request, not that of the world. */
  static const char k_upload[] = "POST /v0/b/" WC_BUCKET "/o?name=quick HTTP/1.1\r\nHost: 127.0.0.1\r\n" WC_OWNER
      "Connection: close\r\nContent-Type: text/plain\r\nContent-Length: 1\r\n\r\nx";
  char *at = strstr(slow, "slow@");
  CHECK(at != NULL);
  memcpy(at, "late", 4U);
  wi_client_t late = {.slow_port = a.srv->bound_http_port, .quick_port = {srv.bound_firestore_port, b.srv->bound_firestore_port}, .slow = slow, .quick = k_upload};
  wi_expect_quick(&srv, &late, 200U, true);
  /* Creating a world while another waits on a blocking Auth function defers until the pump finishes, then returns 201. */
  char mk_none[256];
  snprintf(mk_none, sizeof(mk_none), "POST /v1/worlds HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
           "Authorization: Bearer %s\r\n" WI_JSON "Content-Length: 20\r\n\r\n{\"functions\":\"none\"}", srv.control_token);
  memcpy(at, "clon", 4U);
  wi_client_t defer_blocking = {.slow_port = a.srv->bound_http_port, .quick_port = {srv.bound_http_port, srv.bound_http_port},
                                .slow = slow, .quick = mk_none, .quick_status = 201U, .deferred = true};
  wi_expect_quick(&srv, &defer_blocking, 200U, false);
  CHECK(femu_worlds_live(&srv) == 4U);
  char drop[256];
  snprintf(drop, sizeof(drop), "DELETE /v1/worlds/%s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer %s\r\n\r\n",
           a.id, srv.control_token);
  memcpy(at, "gone", 4U);
  pid_t victim = wi_pid(&srv, a.srv);
  wi_client_t cancel = {.slow_port = a.srv->bound_http_port, .quick_port = {srv.bound_http_port, srv.bound_http_port},
                        .slow = slow, .quick = drop, .cancel = true};
  wi_expect_quick(&srv, &cancel, 0U, false);
  CHECK(wi_gone(victim) && femu_worlds_held(&srv) == 3U);
  wi_flag(dir, "wait", false);

  /* A world that is being made, whose functions load slowly. */
  wi_flag(dir, "slow", true);
  snprintf(slow, sizeof(slow), "POST /v1/worlds HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer %s\r\n" WI_JSON
           "Content-Length: %zu\r\n\r\n" WI_ISOLATE, srv.control_token, sizeof(WI_ISOLATE) - 1U);
  wi_client_t made = {.slow_port = srv.bound_http_port, .quick_port = {srv.bound_firestore_port, b.srv->bound_firestore_port}, .slow = slow, .quick = k_quick};
  wi_expect_quick(&srv, &made, 201U, false);
  /* Concurrent creates arriving while a worker starts are deferred and succeed with 201 in turn. */
  wi_client_t queued = {.slow_port = srv.bound_http_port, .quick_port = {srv.bound_http_port, srv.bound_http_port},
                        .slow = slow, .quick = slow, .quick_status = 201U, .deferred = true};
  wi_expect_quick(&srv, &queued, 201U, false);
  CHECK(femu_worlds_live(&srv) == 7U);
  wi_stop(&srv, dir);

  wi_check_pull(&srv);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  wi_check_worker_waits(&srv);
#endif
}

static FEMU_TEST_NOINLINE void test_world_shard_functions(void) {
  static femu_server_t root;
  char dir[64], endpoint[64], pid[24];
  wi_start(&root, dir, sizeof(dir), false);
  root.world_config.world_threads = 1;
  const char *json = wc_ctl(&root, &root, "POST", "/v1/worlds", WI_ISOLATE, 201, "live");
  wc_world_t w = {0};
  wc_text(json, "id", w.id, sizeof(w.id));
  w.ref.generation = strtoull(w.id + 1, NULL, 10);
  wc_text(json, "auth", endpoint, sizeof(endpoint));
  uint16_t auth = (uint16_t)atoi(strchr(endpoint, ':') + 1);
  wc_text(json, "firestore", endpoint, sizeof(endpoint));
  uint16_t firestore = (uint16_t)atoi(strchr(endpoint, ':') + 1);
  wc_text(json, "functions", endpoint, sizeof(endpoint));
  uint16_t port = (uint16_t)atoi(strchr(endpoint, ':') + 1);
  CHECK(femu_worlds_shards(&root) == 1);
  json = wc_send(&root, port, "GET", "/demo-test/us-central1/look", NULL, NULL, 200, "\"pid\"");
  wc_text(json, "pid", pid, sizeof(pid));
  pid_t child = (pid_t)atoi(pid);
  CHECK(child > 0 && wi_running(child));

  /* Wait until world A enters its hook, then create, update, and delete world B on the same shard. */
  wi_flag(dir, "hold", true);
  int slow = wc_shard_request(auth, true, 0);
  char waiting[128];
  snprintf(waiting, sizeof(waiting), "%s/waiting", dir);
  for (int i = 0; i < 500 && access(waiting, F_OK); ++i) usleep(10000);
  CHECK(!access(waiting, F_OK));
  json = wc_ctl(&root, &root, "POST", "/v1/worlds", "{\"functions\":\"none\"}", 201, "live");
  wc_world_t b = {0};
  wc_text(json, "id", b.id, sizeof(b.id));
  b.ref.generation = strtoull(b.id + 1, NULL, 10);
  wc_text(json, "firestore", endpoint, sizeof(endpoint));
  wc_shard_response(wc_shard_request((uint16_t)atoi(strchr(endpoint, ':') + 1), false, 17), "world-17");
  wc_delete(&root, &b);
  struct pollfd pending = {.fd = slow, .events = POLLIN};
  CHECK(femu_worlds_held(&root) == 1 && poll(&pending, 1, 0) == 0);
  /* Enter a second blocking hook on the same shard. A's Firestore must still make progress. */
  wi_flag(dir, "waiting", false);
  json = wc_ctl(&root, &root, "POST", "/v1/worlds", WI_ISOLATE, 201, "live");
  wc_text(json, "id", b.id, sizeof(b.id));
  b.ref.generation = strtoull(b.id + 1, NULL, 10);
  wc_text(json, "auth", endpoint, sizeof(endpoint));
  int nested = wc_shard_request((uint16_t)atoi(strchr(endpoint, ':') + 1), true, 0);
  for (int i = 0; i < 500 && access(waiting, F_OK); ++i) usleep(10000);
  CHECK(!access(waiting, F_OK) && femu_worlds_shards(&root) == 1);
  int rpc = wc_shard_request(firestore, false, 23);
  struct pollfd replies[] = {pending, {.fd = nested, .events = POLLIN}, {.fd = rpc, .events = POLLIN}};
  bool progressed = poll(replies, 3, 1500) == 1 && (replies[2].revents & POLLIN);
  if (progressed) wc_shard_response(rpc, "world-23");
  else close(rpc);
  bool both_waiting = poll(replies, 2, 0) == 0;
  wc_delete(&root, &b);
  close(nested);
  /* Stopping world A completes once its reentrant wait unwinds. */
  wc_delete(&root, &w);
  CHECK(poll(&pending, 1, 1000) == 1);
  close(slow);
  wi_flag(dir, "hold", false);
  CHECK(!g_femu_mt_shared && wi_gone(child) && root.missed_wakeups == 0);
  wi_stop(&root, dir);
  CHECK(progressed && both_waiting);
}
