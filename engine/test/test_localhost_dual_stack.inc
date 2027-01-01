/* A service on `localhost` answers on 127.0.0.1 and on the same port of ::1; one on a literal address answers there
 * alone. Every row of verification/pict/localhost-dual-stack.tsv starts a server. */
#include "femu_firebase_json.h"
#include "femu_hosting.h"
#include "femu_hosting_config.h"
#include "femu_hub.h"
#include "femu_logging_emulator.h"
#include "femu_ui.h"

enum { DS_CONTROL, DS_FIRESTORE, DS_STORAGE, DS_FUNCTIONS, DS_HOSTING, DS_DATABASE, DS_PUBSUB, DS_TASKS, DS_EVENTARC,
       DS_HUB, DS_UI, DS_LOGGING, DS_COUNT };
/* The rows' names and the firebase.json entries. */
static const char *const kDsService[DS_COUNT] = {"control", "firestore", "storage", "functions", "hosting", "database",
                                                 "pubsub", "tasks", "eventarc", "hub", "ui", "logging"};

/* A blocking connection to loopback, or -1 when it is refused. */
static int ds_connect(bool ipv6, uint16_t port) {
  struct sockaddr_in v4;
  struct sockaddr_in6 v6;
  memset(&v4, 0, sizeof(v4));
  memset(&v6, 0, sizeof(v6));
  v4.sin_family = AF_INET;
  v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  v4.sin_port = htons(port);
  v6.sin6_family = AF_INET6;
  v6.sin6_addr = in6addr_loopback;
  v6.sin6_port = htons(port);
  int fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  int rc = ipv6 ? connect(fd, (const struct sockaddr *)&v6, sizeof(v6)) : connect(fd, (const struct sockaddr *)&v4, sizeof(v4));
  if (rc != 0) {
    CHECK(errno == ECONNREFUSED || errno == EADDRNOTAVAIL);
    close(fd);
    return -1;
  }
  CHECK(femu_set_nonblocking_cloexec(fd));
  return fd;
}

/* The whole answer to one GET, without its Date header. */
static void ds_get(femu_server_t *srv, bool ipv6, uint16_t port, const char *path, char *out, size_t cap) {
  int fd = ds_connect(ipv6, port);
  CHECK(fd >= 0);
  char req[128];
  int n = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: localhost:%u\r\nConnection: close\r\n\r\n", path, (unsigned)port);
  femu_test_send_all(srv, fd, req, (size_t)n);
  size_t got = 0U;
  bool open = true;
  for (int spin = 0; spin < 5000 && open; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, out + got, cap - got - 1U);
    if (r > 0) got += (size_t)r;
    CHECK(got + 1U < cap);
    open = r > 0 || (r < 0 && (errno == EAGAIN || errno == EINTR));
  }
  close(fd);
  CHECK(!open);
  out[got] = '\0';
  CHECK(!strncmp(out, "HTTP/1.1 ", 9U));
  char *date = strcasestr(out, "\r\ndate:");
  if (date != NULL) {
    char *end = strstr(date + 2, "\r\n");
    CHECK(end != NULL);
    memmove(date, end, strlen(end) + 1U);
  }
}

static size_t ds_active(const femu_server_t *srv) {
  size_t n = 0U;
  for (size_t i = 0U; i < srv->max_conns; i++) n += srv->conns[i].active;
  return n;
}

static size_t ds_open_fds(void) {
  size_t n = 0U;
  for (int fd = 0; fd < 4096; fd++) n += fcntl(fd, F_GETFD) >= 0;
  return n;
}

/* A port that is free on both families. With `held`, the ::1 side stays bound and its descriptor is returned there. */
static uint16_t ds_free_port(bool ipv6, int *held) {
  for (int attempt = 0; attempt < 100; attempt++) {
    uint16_t port = 0U;
    int v4 = femu_tcp_listen_loopback(0U, &port);
    CHECK(v4 >= 0);
    int v6 = ipv6 ? femu_tcp_listen_ipv6_loopback(port) : -1;
    close(v4);
    if (ipv6 && v6 < 0) continue;
    if (held != NULL) *held = v6;
    else if (v6 >= 0) close(v6);
    return port;
  }
  CHECK(false);
  return 0U;
}

static uint16_t ds_bound(const femu_server_t *srv, size_t service) {
  const uint16_t ports[DS_COUNT] = {
      srv->bound_http_port, srv->bound_firestore_port, srv->bound_storage_port, srv->bound_functions_port,
      srv->bound_hosting_port, srv->bound_product_port[FEMU_PRODUCT_DATABASE], srv->bound_product_port[FEMU_PRODUCT_PUBSUB],
      srv->bound_product_port[FEMU_PRODUCT_TASKS], srv->bound_product_port[FEMU_PRODUCT_EVENTARC],
      srv->bound_product_port[FEMU_HUB_SLOT], srv->bound_product_port[FEMU_UI_PRODUCT_SLOT], srv->bound_logging_port};
  return ports[service];
}

static const char *ds_hub_export(femu_server_t *srv, const char *dir, femu_hub_omissions_t *omissions) {
  (void)srv, (void)dir, (void)omissions;
  return NULL;
}

static void ds_product(femu_server_config_t *cfg, size_t slot, const femu_product_ops_t *ops, uint16_t port) {
  cfg->product_ports[slot] = (femu_server_product_port_t){.enabled = true, .port = port, .ops = ops};
}

static void ds_row(const char *dir, size_t service, const char *host, bool fixed, bool taken, bool have_ipv6) {
  bool dual = !strcmp(host, "localhost");
  bool only_ipv6 = !strcmp(host, "ipv6");
  if (only_ipv6 && !have_ipv6) return;
  const char *address = dual ? "localhost" : only_ipv6 ? "::1" : "127.0.0.1";
  size_t before = ds_open_fds();
  int held = -1;
  uint16_t port = fixed ? ds_free_port(have_ipv6, taken ? &held : NULL) : 0U;

  /* The host goes through firebase.json, and an absent one means localhost. */
  char path[300], text[512], error[1024];
  snprintf(path, sizeof(path), "%s/firebase.json", dir);
  snprintf(text, sizeof(text), "{\"hosting\":[{\"public\":\".\",\"site\":\"a\"},{\"public\":\".\",\"site\":\"b\"}],"
           "\"emulators\":{\"%s\":{\"host\":\"%s\"}}}", service == DS_CONTROL ? "auth" : kDsService[service], address);
  m7_write_text_file(dir, "firebase.json", text);
  femu_firebase_json_t *fb = calloc(1U, sizeof(*fb));
  CHECK(fb != NULL);
  femu_hosting_config_t sites = {.given = true, .named = true};
  CHECK(femu_firebase_json_load_selected(path, false, &sites, fb, NULL, NULL, error, sizeof(error)));

  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-dual";
  cfg.hosts = fb->hosts;
  const femu_bind_hosts_t unset = {0};
  CHECK((memcmp(&cfg.hosts, &unset, sizeof(unset)) == 0 && !*fb->logging_host) == dual);
  /* The other services stay on 127.0.0.1, so a companion can only be this row's. */
  char *const others[] = {cfg.hosts.auth, cfg.hosts.firestore};
  for (size_t i = 0U; i < 2U; i++) if (service != i) strcpy(others[i], "127.0.0.1");
  static femu_hub_export_fn hub_export = ds_hub_export;
  switch (service) {
    case DS_CONTROL: cfg.http_port = port; break;
    case DS_FIRESTORE: cfg.firestore_port = port; break;
    case DS_STORAGE: cfg.storage_port_enabled = true; cfg.storage_port = port; break;
    case DS_FUNCTIONS: cfg.functions_dir = dir; cfg.functions_port = port; break;
    case DS_HOSTING: cfg.hosting_config = path; cfg.hosting_sites = &sites; cfg.hosting_port = port; cfg.hosting_port_explicit = true; break;
    case DS_DATABASE: ds_product(&cfg, FEMU_PRODUCT_DATABASE, femu_product_ops(FEMU_PRODUCT_DATABASE), port); break;
    case DS_PUBSUB: ds_product(&cfg, FEMU_PRODUCT_PUBSUB, femu_product_ops(FEMU_PRODUCT_PUBSUB), port); break;
    case DS_TASKS: ds_product(&cfg, FEMU_PRODUCT_TASKS, femu_product_ops(FEMU_PRODUCT_TASKS), port); break;
    case DS_EVENTARC: ds_product(&cfg, FEMU_PRODUCT_EVENTARC, femu_product_ops(FEMU_PRODUCT_EVENTARC), port); break;
    case DS_HUB: ds_product(&cfg, FEMU_HUB_SLOT, &femu_hub_ops, port); cfg.product_ports[FEMU_HUB_SLOT].settings = &hub_export; break;
    case DS_UI: ds_product(&cfg, FEMU_UI_PRODUCT_SLOT, &femu_ui_ops, port); break;
    default: cfg.logging_enabled = true; cfg.logging_pinned = true; cfg.logging_port = port; cfg.logging_host = fb->logging_host; break;
  }
  femu_server_t *srv = calloc(1U, sizeof(*srv));
  CHECK(srv != NULL && femu_server_init(srv, &cfg));
  uint16_t bound = ds_bound(srv, service);
  CHECK(bound != 0U && (!fixed || bound == port));

  static char v4[65536], v6[65536];
  const char *target = service == DS_CONTROL ? "/health/ready" : "/";
  bool serves_ipv6 = have_ipv6 && (only_ipv6 || (dual && !taken));
  if (!only_ipv6) ds_get(srv, false, bound, target, v4, sizeof(v4));
  else if (fixed) CHECK(ds_connect(false, bound) < 0);
  if (serves_ipv6) {
    ds_get(srv, true, bound, target, v6, sizeof(v6));
    if (dual) CHECK(!strcmp(v4, v6)); /* the same service answers both */
  } else if (!taken) {
    /* An ephemeral port was not reserved on ::1, so only a fixed one proves the refusal. */
    int fd = fixed ? ds_connect(true, bound) : -1;
    CHECK(fd < 0);
  }
  if (service == DS_CONTROL && serves_ipv6) CHECK(strstr(v6, "HTTP/1.1 200") == v6);

  /* While a worker is awaited, the nested pump accepts for the server. The log accepts on its own thread. */
  if (serves_ipv6 && service != DS_LOGGING) {
    for (int spin = 0; spin < 200 && ds_active(srv) != 0U; spin++) (void)femu_server_step(srv, 1);
    size_t active = ds_active(srv);
    int fd = ds_connect(true, bound);
    CHECK(fd >= 0);
    for (int spin = 0; spin < 200 && ds_active(srv) == active; spin++) femu_server_pump_reentrant_once(srv, 10);
    CHECK(ds_active(srv) == active + 1U);
    close(fd);
  }
  size_t companions = 0U;
  for (size_t i = 0U; i < FEMU_SERVER_LISTEN_TAGS; i++) companions += srv->companion_listen_fd[i] >= 0;
  for (size_t i = 0U; service == DS_HOSTING && i < srv->hosting->count; i++) {
    const struct femu_site *site = &srv->hosting->sites[i];
    if (site->companion >= 0) {
      companions++;
      ds_get(srv, false, site->port, "/", v4, sizeof(v4));
      ds_get(srv, true, site->port, "/", v6, sizeof(v6));
      CHECK(!strcmp(v4, v6));
    }
  }
  if (!dual || !have_ipv6) CHECK(companions == 0U);
  else if (service == DS_HOSTING) CHECK(companions >= (taken ? 0U : 1U));
  else CHECK(companions == (taken || service == DS_LOGGING ? 0U : 1U));

  /* The address reported to clients does not mention the companion. */
  if (service == DS_HUB) {
    char listen[128];
    snprintf(listen, sizeof(listen), "\"listen\":[{\"address\":\"%s\",\"family\":\"%s\",\"port\":%u}]",
             only_ipv6 ? "::1" : "127.0.0.1", only_ipv6 ? "IPv6" : "IPv4", (unsigned)bound);
    ds_get(srv, only_ipv6, bound, "/emulators", v4, sizeof(v4));
    CHECK(strstr(v4, listen) != NULL);
  }

  femu_server_destroy(srv);
  free(srv);
  if (held >= 0) close(held);
  if (fixed) CHECK(ds_connect(false, bound) < 0 && ds_connect(true, bound) < 0);
  CHECK(ds_open_fds() == before);
  femu_arena_destroy(&sites.arena);
  free(fb->databases);
  free(fb);
}

/* A companion gives way to a service configured on the same port of ::1, which started before companions existed. */
static void ds_sibling_on_ipv6(void) {
  uint16_t port = ds_free_port(true, NULL);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-dual";
  cfg.firestore_port = port;
  cfg.storage_port_enabled = true;
  cfg.storage_port = port;
  strcpy(cfg.hosts.storage, "::1");
  femu_server_t *srv = calloc(1U, sizeof(*srv));
  CHECK(srv != NULL && femu_server_init(srv, &cfg));
  CHECK(srv->bound_firestore_port == port && srv->bound_storage_port == port);
  int fd = ds_connect(true, port);
  CHECK(fd >= 0);
  for (int spin = 0; spin < 200 && ds_active(srv) == 0U; spin++) (void)femu_server_step(srv, 1);
  size_t storage = 0U;
  for (size_t i = 0U; i < srv->max_conns; i++) storage += srv->conns[i].active && srv->conns[i].is_storage_port;
  CHECK(storage == 1U);
  close(fd);
  femu_server_destroy(srv);
  free(srv);
}

static FEMU_TEST_NOINLINE void test_localhost_dual_stack(void) {
  uint16_t probe_port = 0U;
  int probe = femu_tcp_listen_host("::1", 0U, &probe_port);
  bool have_ipv6 = probe >= 0;
  if (have_ipv6) close(probe);
  else printf("test_localhost_dual_stack: no ::1 on this host, checking IPv4 alone\n");

  char dir[64] = "/tmp/femu-dual-XXXXXX", file[128];
  CHECK(mkdtemp(dir) != NULL);
  m7_write_text_file(dir, "package.json", "{\"name\":\"dual\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(dir, "index.mjs", "export const echo = (_req, res) => { res.status(200).send('ok'); };\n"
                     "echo.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n");
  m7_write_text_file(dir, "index.html", "dual\n");

  FILE *rows = fopen("verification/pict/localhost-dual-stack.tsv", "r");
  char line[128], service[16], host[16], port[16], ipv6[16];
  CHECK(rows != NULL && fgets(line, sizeof(line), rows) != NULL);
  size_t count = 0U;
  while (fgets(line, sizeof(line), rows)) {
    CHECK(sscanf(line, "%15s%15s%15s%15s", service, host, port, ipv6) == 4);
    size_t which = 0U;
    while (which < DS_COUNT && strcmp(service, kDsService[which])) which++;
    CHECK(which < DS_COUNT);
    bool taken = !strcmp(ipv6, "taken");
    if (!taken || have_ipv6) ds_row(dir, which, host, !strcmp(port, "fixed"), taken, have_ipv6);
    /* An ephemeral ::1 port may belong to another process on IPv4. Check refusal on a port free on both. */
    if (have_ipv6 && !strcmp(host, "ipv6") && strcmp(port, "fixed")) ds_row(dir, which, host, true, false, true);
    count++;
  }
  CHECK(count > 0U && fclose(rows) == 0);
  if (have_ipv6) ds_sibling_on_ipv6();

  static const char *const files[] = {"package.json", "index.mjs", "index.html", "firebase.json"};
  for (size_t i = 0U; i < sizeof(files) / sizeof(files[0]); i++) {
    snprintf(file, sizeof(file), "%s/%s", dir, files[i]);
    CHECK(unlink(file) == 0);
  }
  CHECK(rmdir(dir) == 0);
}
