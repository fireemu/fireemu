/* Comprehensive unit and live loopback integration tests for native/io/femu_hub.c and native/ui/femu_ui.c.
 * Covers live Hub routes, CORS preflights, export reporting, locator publishing/reclamation, and uncovered UI
 * proxy routes (Pub/Sub, Database, Remote Config, Auth mintIdToken, Functions actions/logs/invoke/enqueue,
 * error paths, and asset/redirect/guard edges). */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "femu_appcheck.h"
#include "femu_functions_runtime.h"
#include "femu_hosting.h"
#include "femu_hub.h"
#include "femu_product_registry.h"
#include "femu_ps_port.h"
#include "femu_ui.h"

#define FEMU_TEST_SUITES_COV_HUB_UI(X)          \
  X(test_cov_hub_ui_hub_routes_and_cors)        \
  X(test_cov_hub_ui_hub_export_and_locator)     \
  X(test_cov_hub_ui_ui_pubsub_and_auth_mint)    \
  X(test_cov_hub_ui_ui_database)                \
  X(test_cov_hub_ui_ui_remoteconfig_and_guards) \
  X(test_cov_hub_ui_ui_functions)

static char g_cov_hu_req[320000];
static char g_cov_hu_resp[524288];
static char g_cov_hu_seen[65536];

static int cov_hu_connect(uint16_t port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
  CHECK(rc == 0 || errno == EINPROGRESS);
  return fd;
}

static int cov_hu_listen(uint16_t *port_out) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  int one = 1;
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  CHECK(listen(fd, 8) == 0);
  socklen_t len = (socklen_t)sizeof(addr);
  CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
  *port_out = ntohs(addr.sin_port);
  return fd;
}

static size_t cov_hu_exchange(femu_server_t *srv, uint16_t port, const void *req, size_t req_len,
                              char *resp, size_t cap) {
  int fd = cov_hu_connect(port);
  size_t sent = 0U, got = 0U;
  for (int spin = 0; spin < 20000; spin++) {
    (void)femu_server_step(srv, 1);
    if (sent < req_len) {
      ssize_t w = write(fd, (const uint8_t *)req + sent, req_len - sent);
      if (w > 0) sent += (size_t)w;
    }
    ssize_t r = read(fd, resp + got, cap - 1U - got);
    if (r > 0) {
      got += (size_t)r;
      if (got + 1U >= cap) break;
    } else if (r == 0) {
      break;
    }
  }
  close(fd);
  (void)femu_server_step(srv, 0);
  resp[got] = '\0';
  return got;
}

/* Exchange with a single-shot or multi-shot fake backend listener `lfd`. */
static size_t cov_hu_fake_exchange_n(femu_server_t *srv, uint16_t port, int lfd,
                                     const void *req, size_t req_len,
                                     const char *const *answers, size_t answer_count,
                                     char *resp, size_t resp_cap) {
  int cfd = cov_hu_connect(port);
  int bfd = -1;
  size_t sent = 0U, got = 0U, seen = 0U, bsent = 0U, idx = 0U;
  bool bhdr_done = false, bclose = false;
  g_cov_hu_seen[0] = '\0';
  for (int spin = 0; spin < 30000; spin++) {
    (void)femu_server_step(srv, 1);
    if (sent < req_len) {
      ssize_t w = write(cfd, (const uint8_t *)req + sent, req_len - sent);
      if (w > 0) sent += (size_t)w;
    }
    if (bfd < 0 && idx < answer_count) {
      int acc = accept(lfd, NULL, NULL);
      if (acc >= 0) {
        CHECK(femu_set_nonblocking_cloexec(acc));
        bfd = acc;
        seen = 0U;
        bsent = 0U;
        bhdr_done = false;
        bclose = false;
        g_cov_hu_seen[0] = '\0';
      }
    }
    if (bfd >= 0) {
      if (!bhdr_done && seen + 1U < sizeof(g_cov_hu_seen)) {
        ssize_t r = read(bfd, g_cov_hu_seen + seen, sizeof(g_cov_hu_seen) - 1U - seen);
        if (r > 0) {
          seen += (size_t)r;
          g_cov_hu_seen[seen] = '\0';
          const char *sep = strstr(g_cov_hu_seen, "\r\n\r\n");
          if (sep != NULL) {
            size_t cl = 0U;
            const char *clh = strcasestr(g_cov_hu_seen, "\r\ncontent-length:");
            if (clh != NULL && clh < sep) {
              cl = (size_t)strtoul(clh + 17, NULL, 10);
            }
            if ((size_t)(g_cov_hu_seen + seen - (sep + 4)) >= cl) {
              bhdr_done = true;
            }
          }
        } else if (r == 0) {
          bhdr_done = true;
        }
      }
      if (bhdr_done) {
        const char *ans = answers[idx];
        size_t alen = ans != NULL ? strlen(ans) : 0U;
        if (bsent < alen) {
          ssize_t w = write(bfd, ans + bsent, alen - bsent);
          if (w > 0) bsent += (size_t)w;
        }
        if (bsent >= alen) bclose = true;
      }
      if (bclose) {
        close(bfd);
        bfd = -1;
        idx++;
      }
    }
    ssize_t r = read(cfd, resp + got, resp_cap - 1U - got);
    if (r > 0) {
      got += (size_t)r;
      if (got + 1U >= resp_cap) break;
    } else if (r == 0) {
      break;
    }
  }
  if (bfd >= 0) close(bfd);
  close(cfd);
  (void)femu_server_step(srv, 0);
  resp[got] = '\0';
  return got;
}

static unsigned cov_hu_status(const char *resp) {
  unsigned status = 0U;
  return sscanf(resp, "HTTP/1.1 %u ", &status) == 1 ? status : 0U;
}

static const char *cov_hu_body(const char *resp) {
  const char *sep = strstr(resp, "\r\n\r\n");
  return sep != NULL ? sep + 4 : "";
}

static bool cov_hu_header(const char *resp, const char *name, char *out, size_t cap) {
  const char *end = strstr(resp, "\r\n\r\n");
  const char *line = strstr(resp, "\r\n");
  size_t nlen = strlen(name);
  while (line != NULL && end != NULL && line < end) {
    line += 2;
    if (strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
      const char *v = line + nlen + 1;
      while (*v == ' ') v++;
      const char *e = strstr(v, "\r\n");
      if (e == NULL) return false;
      size_t len = (size_t)(e - v);
      if (len >= cap) len = cap - 1U;
      memcpy(out, v, len);
      out[len] = '\0';
      return true;
    }
    line = strstr(line, "\r\n");
  }
  return false;
}

static size_t cov_hu_send(femu_server_t *srv, uint16_t port, const char *method, const char *target,
                          const char *host, const char *extra_headers, const void *body, size_t body_len) {
  char host_line[160] = "";
  if (host != NULL) snprintf(host_line, sizeof(host_line), "Host: %s\r\n", host);
  int n = snprintf(g_cov_hu_req, sizeof(g_cov_hu_req),
                   "%s %s HTTP/1.1\r\n%sConnection: close\r\n%sContent-Length: %zu\r\n\r\n",
                   method, target, host_line, extra_headers != NULL ? extra_headers : "", body_len);
  CHECK(n > 0 && (size_t)n + body_len < sizeof(g_cov_hu_req));
  if (body_len > 0U) memcpy(g_cov_hu_req + n, body, body_len);
  return cov_hu_exchange(srv, port, g_cov_hu_req, (size_t)n + body_len, g_cov_hu_resp, sizeof(g_cov_hu_resp));
}

static size_t cov_hu_ui_api(femu_server_t *srv, const char *method, const char *target,
                            const char *extra_headers, const char *body) {
  char hdr[512];
  size_t blen = body != NULL ? strlen(body) : 0U;
  snprintf(hdr, sizeof(hdr), "Authorization: Bearer %s\r\n%s%s", srv->control_token,
           (body != NULL && (extra_headers == NULL || strcasestr(extra_headers, "content-type:") == NULL))
               ? "Content-Type: application/json\r\n"
               : "",
           extra_headers != NULL ? extra_headers : "");
  return cov_hu_send(srv, femu_ui_bound_port(srv), method, target, "127.0.0.1:4000", hdr, body, blen);
}

static void cov_hu_ui_fake_n(femu_server_t *srv, int lfd, const char *method, const char *target,
                             const char *extra_headers, const char *body,
                             const char *const *answers, size_t answer_count) {
  char hdr[512];
  size_t blen = body != NULL ? strlen(body) : 0U;
  snprintf(hdr, sizeof(hdr), "Authorization: Bearer %s\r\n%s", srv->control_token,
           extra_headers != NULL ? extra_headers : "");
  int n = snprintf(g_cov_hu_req, sizeof(g_cov_hu_req),
                   "%s %s HTTP/1.1\r\nHost: 127.0.0.1:4000\r\nConnection: close\r\n%sContent-Length: %zu\r\n\r\n",
                   method, target, hdr, blen);
  CHECK(n > 0 && (size_t)n + blen < sizeof(g_cov_hu_req));
  if (blen > 0U) memcpy(g_cov_hu_req + n, body, blen);
  cov_hu_fake_exchange_n(srv, femu_ui_bound_port(srv), lfd, g_cov_hu_req, (size_t)n + blen,
                         answers, answer_count, g_cov_hu_resp, sizeof(g_cov_hu_resp));
}

static void cov_hu_ui_fake(femu_server_t *srv, int lfd, const char *method, const char *target,
                           const char *extra_headers, const char *body, const char *answer) {
  cov_hu_ui_fake_n(srv, lfd, method, target, extra_headers, body, &answer, 1U);
}

static size_t cov_hu_hub_send(femu_server_t *srv, const char *method, const char *target,
                              const char *host, const char *extra_headers, const char *body) {
  size_t blen = body != NULL ? strlen(body) : 0U;
  return cov_hu_send(srv, srv->bound_product_port[FEMU_HUB_SLOT], method, target, host, extra_headers, body, blen);
}

static void cov_hu_rm_rf_dir(const char *dir) {
  static const char *const k_files[] = {"index.js", "package.json", "hub-demo-hub-loc.json",
                                        "hub-demo-no-project.json", "hub-bad.json", "hub-link.json"};
  char path[1024];
  for (size_t i = 0U; i < sizeof(k_files) / sizeof(k_files[0]); i++) {
    snprintf(path, sizeof(path), "%s/%s", dir, k_files[i]);
    (void)unlink(path);
  }
  (void)rmdir(dir);
}

/* Stub export runner state for Hub tests. */
static struct {
  const char *return_err;
  femu_hub_omissions_t omissions;
  unsigned calls;
  char last_path[512];
} g_cov_hu_export;

static const char *cov_hu_export_stub(femu_server_t *srv, const char *path, femu_hub_omissions_t *lost) {
  (void)srv;
  g_cov_hu_export.calls++;
  snprintf(g_cov_hu_export.last_path, sizeof(g_cov_hu_export.last_path), "%s", path);
  if (lost != NULL) *lost = g_cov_hu_export.omissions;
  return g_cov_hu_export.return_err;
}

static femu_hub_export_fn g_cov_hu_export_fn = cov_hu_export_stub;

static void cov_hu_hub_start(femu_server_t *srv, bool with_ui, bool with_storage, bool with_pubsub,
                             bool with_tasks, bool with_db) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-hub";
  cfg.storage_port_enabled = with_storage;
  cfg.product_ports[FEMU_HUB_SLOT] = (femu_server_product_port_t){
      .enabled = true,
      .port = 0U,
      .ops = &femu_hub_ops,
      .settings = &g_cov_hu_export_fn,
  };
  if (with_ui) femu_ui_enable(&cfg, 0U);
  if (with_pubsub) {
    cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled = true;
    cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops = femu_product_ops(FEMU_PRODUCT_PUBSUB);
  }
  if (with_tasks) {
    cfg.product_ports[FEMU_PRODUCT_TASKS].enabled = true;
    cfg.product_ports[FEMU_PRODUCT_TASKS].ops = femu_product_ops(FEMU_PRODUCT_TASKS);
  }
  if (with_db) {
    cfg.product_ports[FEMU_PRODUCT_DATABASE].enabled = true;
    cfg.product_ports[FEMU_PRODUCT_DATABASE].ops = femu_product_ops(FEMU_PRODUCT_DATABASE);
  }
  CHECK(femu_server_init(srv, &cfg));
  CHECK(srv->bound_product_port[FEMU_HUB_SLOT] != 0U);
}

/* --- 1. Hub live HTTP endpoints, /emulators, CORS preflight, toggle triggers, error paths --- */

static FEMU_TEST_NOINLINE void test_cov_hub_ui_hub_routes_and_cors(void) {
  memset(&g_cov_hu_export, 0, sizeof(g_cov_hu_export));
  femu_server_t srv;
  cov_hu_hub_start(&srv, true, true, true, true, true);
  uint16_t hport = srv.bound_product_port[FEMU_HUB_SLOT];
  char hdr[256], v[512];

  /* GET / returns hub descriptor JSON with cache-control: no-store. */
  cov_hu_hub_send(&srv, "GET", "/", "127.0.0.1:4400", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(cov_hu_header(g_cov_hu_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-store") == 0);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"host\":\"127.0.0.1\"") != NULL);
  char port_frag[64];
  snprintf(port_frag, sizeof(port_frag), "\"port\":%u", (unsigned)hport);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), port_frag) != NULL);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"origins\":[\"http://127.0.0.1:") != NULL);
  CHECK(!cov_hu_header(g_cov_hu_resp, "access-control-allow-origin", v, sizeof(v)));

  /* GET /emulators lists all running emulators with host, port, pid, and listen family. */
  struct femu_site fake_sites[3];
  memset(fake_sites, 0, sizeof(fake_sites));
  fake_sites[0].port = 5000U;
  fake_sites[1].port = 5001U;
  fake_sites[2].port = 5002U;
  struct femu_hosting fake_hosting;
  memset(&fake_hosting, 0, sizeof(fake_hosting));
  fake_hosting.count = 3U;
  fake_hosting.sites = fake_sites;
  srv.bound_hosting_port = 5000U;
  srv.hosting = &fake_hosting;

  cov_hu_hub_send(&srv, "GET", "/emulators", "localhost:4400",
                  "Origin: http://localhost:4000\r\n", NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  const char *body = cov_hu_body(g_cov_hu_resp);
  CHECK(strstr(body, "\"firestore\":{") != NULL);
  CHECK(strstr(body, "\"auth\":{") != NULL);
  CHECK(strstr(body, "\"storage\":{") != NULL);
  CHECK(strstr(body, "\"hosting\":{") != NULL);
  CHECK(strstr(body, "\"reservedPorts\":[5001,5002]") != NULL);
  CHECK(strstr(body, "\"database\":{") != NULL);
  CHECK(strstr(body, "\"pubsub\":{") != NULL);
  CHECK(strstr(body, "\"tasks\":{") != NULL);
  CHECK(strstr(body, "\"ui\":{") != NULL);
  CHECK(strstr(body, "\"hub\":{") != NULL);
  CHECK(strstr(body, "\"family\":\"IPv4\"") != NULL);
  CHECK(cov_hu_header(g_cov_hu_resp, "access-control-allow-origin", v, sizeof(v)) &&
        strcmp(v, "http://localhost:4000") == 0);
  CHECK(cov_hu_header(g_cov_hu_resp, "vary", v, sizeof(v)) && strcmp(v, "Origin") == 0);
  srv.hosting = NULL;
  srv.bound_hosting_port = 0U;

  /* IPv6 bind host renders IPv6 listen family in /emulators and bracketed origin on /. */
  char saved_hub_host[sizeof(srv.bind_hosts.hub)];
  memcpy(saved_hub_host, srv.bind_hosts.hub, sizeof(saved_hub_host));
  strcpy(srv.bind_hosts.hub, "::1");
  cov_hu_hub_send(&srv, "GET", "/emulators", "[::1]:4400", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"family\":\"IPv6\"") != NULL);
  cov_hu_hub_send(&srv, "GET", "/", "[::1]:4400", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"origins\":[\"http://[::1]:") != NULL);
  memcpy(srv.bind_hosts.hub, saved_hub_host, sizeof(saved_hub_host));

  /* Foreign Host header is refused with 403 and no CORS allow header. */
  cov_hu_hub_send(&srv, "GET", "/emulators", "evil.example:4400",
                  "Origin: http://localhost:4000\r\n", NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 403U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "loopback Hosts only") != NULL);
  CHECK(!cov_hu_header(g_cov_hu_resp, "access-control-allow-origin", v, sizeof(v)));

  /* Unknown routes and unsupported methods return 404. */
  cov_hu_hub_send(&srv, "GET", "/does-not-exist", "127.0.0.1", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "GET /does-not-exist is not a Emulator Hub route") != NULL);
  cov_hu_hub_send(&srv, "POST", "/emulators", "127.0.0.1", NULL, "{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_hub_send(&srv, "DELETE", "/functions/disableBackgroundTriggers", "127.0.0.1", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);

  /* OPTIONS preflight edge cases. */
  cov_hu_hub_send(&srv, "OPTIONS", "/emulators", "127.0.0.1",
                  "Origin: http://localhost:4000\r\n", NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U && strcmp(cov_hu_body(g_cov_hu_resp), "{}") == 0);

  /* Missing Origin, missing headers, unsupported header, wrong method, bad PNA, bad Sec-Fetch-* => 403. */
  static const char *const k_bad_preflights[] = {
      "Access-Control-Request-Method: PUT\r\nAccess-Control-Request-Headers: authorization\r\n",
      "Origin: http://localhost:4000\r\nAccess-Control-Request-Method: PUT\r\n",
      "Origin: http://localhost:4000\r\nAccess-Control-Request-Method: PUT\r\n"
      "Access-Control-Request-Headers: x-evil\r\n",
      "Origin: http://localhost:4000\r\nAccess-Control-Request-Method: POST\r\n"
      "Access-Control-Request-Headers: authorization\r\n",
      "Origin: http://localhost:4000\r\nAccess-Control-Request-Method: PUT\r\n"
      "Access-Control-Request-Headers: authorization\r\nAccess-Control-Request-Private-Network: false\r\n",
      "Origin: http://localhost:4000\r\nAccess-Control-Request-Method: PUT\r\n"
      "Access-Control-Request-Headers: authorization\r\nSec-Fetch-Site: cross-site\r\n",
      "Origin: http://localhost:4000\r\nAccess-Control-Request-Method: PUT\r\n"
      "Access-Control-Request-Headers: authorization\r\nSec-Fetch-Mode: no-cors\r\n",
  };
  for (size_t i = 0U; i < sizeof(k_bad_preflights) / sizeof(k_bad_preflights[0]); i++) {
    cov_hu_hub_send(&srv, "OPTIONS", "/functions/disableBackgroundTriggers", "127.0.0.1",
                    k_bad_preflights[i], NULL);
    CHECK(cov_hu_status(g_cov_hu_resp) == 403U);
  }

  /* Valid preflights covering all allowed header orderings and PNA. */
  static const struct {
    const char *path, *method, *req_hdr, *want_hdr;
  } k_ok_preflights[] = {
      {"/functions/disableBackgroundTriggers", "PUT", "Authorization", "authorization"},
      {"/functions/enableBackgroundTriggers", "PUT", "Content-Type", "content-type"},
      {"/functions/disableBackgroundTriggers", "PUT", "Authorization, Content-Type",
       "authorization, content-type"},
      {"/_admin/export", "POST", " content-type , authorization ", "content-type, authorization"},
  };
  for (size_t i = 0U; i < sizeof(k_ok_preflights) / sizeof(k_ok_preflights[0]); i++) {
    snprintf(hdr, sizeof(hdr),
             "Origin: http://localhost:4000\r\nAccess-Control-Request-Method: %s\r\n"
             "Access-Control-Request-Headers: %s\r\nAccess-Control-Request-Private-Network: true\r\n"
             "Sec-Fetch-Site: same-site\r\nSec-Fetch-Mode: cors\r\n",
             k_ok_preflights[i].method, k_ok_preflights[i].req_hdr);
    cov_hu_hub_send(&srv, "OPTIONS", k_ok_preflights[i].path, "127.0.0.1", hdr, NULL);
    CHECK(cov_hu_status(g_cov_hu_resp) == 204U);
    CHECK(cov_hu_header(g_cov_hu_resp, "access-control-allow-methods", v, sizeof(v)) &&
          strcmp(v, k_ok_preflights[i].method) == 0);
    CHECK(cov_hu_header(g_cov_hu_resp, "access-control-allow-headers", v, sizeof(v)) &&
          strcmp(v, k_ok_preflights[i].want_hdr) == 0);
    CHECK(cov_hu_header(g_cov_hu_resp, "access-control-allow-private-network", v, sizeof(v)) &&
          strcmp(v, "true") == 0);
    CHECK(cov_hu_header(g_cov_hu_resp, "access-control-allow-origin", v, sizeof(v)) &&
          strcmp(v, "http://localhost:4000") == 0);
  }

  /* PUT /functions/disableBackgroundTriggers auth and no-runtime handling. */
  cov_hu_hub_send(&srv, "PUT", "/functions/disableBackgroundTriggers", "127.0.0.1",
                  "Origin: http://localhost:4000\r\n", NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 403U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "control capability") != NULL);

  snprintf(hdr, sizeof(hdr),
           "Authorization: Bearer %s\r\nOrigin: http://localhost:4000\r\nSec-Fetch-Site: cross-site\r\n",
           srv.control_token);
  cov_hu_hub_send(&srv, "PUT", "/functions/disableBackgroundTriggers", "127.0.0.1", hdr, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 403U);

  snprintf(hdr, sizeof(hdr),
           "Authorization: Bearer %s\r\nOrigin: http://localhost:4000\r\n"
           "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\n",
           srv.control_token);
  cov_hu_hub_send(&srv, "PUT", "/functions/disableBackgroundTriggers", "127.0.0.1", hdr, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "not running") != NULL);
  CHECK(cov_hu_header(g_cov_hu_resp, "vary", v, sizeof(v)) &&
        strcmp(v, "Origin, Sec-Fetch-Site, Sec-Fetch-Mode") == 0);

  cov_hu_hub_send(&srv, "PUT", "/functions/enableBackgroundTriggers", "127.0.0.1", hdr, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);

  /* Malformed request line on Hub port. */
  static const char k_bad_req[] = "BADREQUEST\r\n\r\n";
  cov_hu_exchange(&srv, hport, k_bad_req, sizeof(k_bad_req) - 1U, g_cov_hu_resp, sizeof(g_cov_hu_resp));
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);

  femu_server_destroy(&srv);
}

/* --- 2. Hub POST /_admin/export (omissions/errors/framing) and locator publish/reclaim --- */

static FEMU_TEST_NOINLINE void test_cov_hub_ui_hub_export_and_locator(void) {
  memset(&g_cov_hu_export, 0, sizeof(g_cov_hu_export));
  femu_server_t srv;
  cov_hu_hub_start(&srv, false, true, true, true, true);
  char auth[160];
  snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", srv.control_token);

  /* Without runner => 400. */
  const void *saved_runner = srv.product_settings[FEMU_HUB_SLOT];
  srv.product_settings[FEMU_HUB_SLOT] = NULL;
  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{\"path\":\"/tmp/x\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "No running emulators support import/export") != NULL);
  srv.product_settings[FEMU_HUB_SLOT] = saved_runner;

  /* Missing token => 403. */
  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", NULL, "{\"path\":\"/tmp/x\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 403U);

  /* Browser Origin with valid token => 403 external callers refused. */
  char auth_origin[240];
  snprintf(auth_origin, sizeof(auth_origin), "%sOrigin: http://localhost:4000\r\n", auth);
  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth_origin, "{\"path\":\"/tmp/x\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 403U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "external callers") != NULL);

  /* Oversized body and chunked Transfer-Encoding => 413. */
  static char big[FEMU_HUB_BODY_LIMIT + 16U];
  memset(big, 'a', sizeof(big));
  cov_hu_send(&srv, srv.bound_product_port[FEMU_HUB_SLOT], "POST", "/_admin/export", "127.0.0.1",
              auth, big, sizeof(big));
  CHECK(cov_hu_status(g_cov_hu_resp) == 413U);

  int n = snprintf(g_cov_hu_req, sizeof(g_cov_hu_req),
                   "POST /_admin/export HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n%s"
                   "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
                   auth);
  CHECK(n > 0);
  cov_hu_exchange(&srv, srv.bound_product_port[FEMU_HUB_SLOT], g_cov_hu_req, (size_t)n,
                  g_cov_hu_resp, sizeof(g_cov_hu_resp));
  CHECK(cov_hu_status(g_cov_hu_resp) == 413U);

  /* Invalid JSON, missing path, non-string path => 400. */
  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{bad");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "not JSON") != NULL);

  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "no \\\"path\\\"") != NULL);

  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{\"path\":123}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);

  /* Empty path, root path (no parent), and embedded NUL => 500. */
  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{\"path\":\"\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 500U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "empty path") != NULL);

  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{\"path\":\"/\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 500U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "no parent directory") != NULL);

  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{\"path\":\"a\\u0000b\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 500U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "null byte") != NULL);
  CHECK(g_cov_hu_export.calls == 0U);

  /* Export runner error => 500 with path and reason. */
  g_cov_hu_export.return_err = "disk full";
  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{\"path\":\"/tmp/snap\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 500U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "disk full") != NULL);
  CHECK(g_cov_hu_export.calls == 1U && strcmp(g_cov_hu_export.last_path, "/tmp/snap") == 0);

  /* Export success with storage omissions + pubsub + tasks + explicit App Check. */
  const char *ac_cfg = "{\"appCheck\":{\"enabled\":true,\"services\":{\"firestore\":\"enforced\"}}}";
  char ac_err[128];
  CHECK(femu_appcheck_configure(srv.services.appcheck, femu_slice_from_cstr(ac_cfg), ac_err, sizeof(ac_err)));
  g_cov_hu_export.return_err = NULL;
  g_cov_hu_export.omissions = (femu_hub_omissions_t){.noncurrent = 1U, .versioned = 2U, .labeled = 3U, .public_read = 4U,
                                                     .auth_tenants = true, .auth_oidc = 1U, .auth_saml = 2U,
                                                     .auth_default_idps = 3U};
  g_cov_hu_export.omissions.measured[FEMU_IMPORT_OBJECTS] = FEMU_IMPORT_MAX_OBJECTS + 1U;
  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{\"path\":\"/tmp/snap\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  const char *body = cov_hu_body(g_cov_hu_resp);
  CHECK(strstr(body, "\"exportedServices\":[") != NULL);
  CHECK(strstr(body, "\"storageOmitted\":{\"noncurrentGenerations\":1,\"versionedBuckets\":2,"
                     "\"labeledBuckets\":3,\"publicReadObjects\":4}") != NULL);
  CHECK(strstr(body, "\"service\":\"pubsub\"") != NULL);
  CHECK(strstr(body, "\"service\":\"tasks\"") != NULL);
  CHECK(strstr(body, "\"service\":\"appcheck\"") != NULL);
  CHECK(strstr(body, "\"service\":\"auth.tenants\"") != NULL);
  CHECK(strstr(body, "{\"service\":\"auth.providers\",\"reason\":\"CLI export omits Auth identity provider configurations "
                     "(1 OIDC, 2 SAML, 3 default provider(s))") != NULL);
  CHECK(strstr(body, "\"warnings\":[") != NULL);
  CHECK(strstr(body, "the Storage export holds 1000001, which exceeds the 1000000 object import limit") != NULL);
  femu_server_destroy(&srv);

  /* Simple export with no omissions/pubsub/tasks/appcheck => {"message":"OK"}. */
  memset(&g_cov_hu_export, 0, sizeof(g_cov_hu_export));
  cov_hu_hub_start(&srv, false, false, false, false, false);
  snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", srv.control_token);
  cov_hu_hub_send(&srv, "POST", "/_admin/export", "127.0.0.1", auth, "{\"path\":\"/tmp/clean\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"message\": \"OK\"") != NULL);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "omittedServices") == NULL);

  /* Locator temp_dir, publish, live_suite, and stale reclamation. */
  char dir_tmpl[] = "/tmp/femu-cov-hub-XXXXXX";
  char *tmp = mkdtemp(dir_tmpl);
  CHECK(tmp != NULL);
  const char *old_tmp = getenv("TMPDIR");
  char saved_tmp[1024] = "";
  bool had_tmp = old_tmp != NULL;
  if (had_tmp) snprintf(saved_tmp, sizeof(saved_tmp), "%s", old_tmp);
  CHECK(setenv("TMPDIR", tmp, 1) == 0);

  char user_tmp[256];
  CHECK(strcmp(femu_hub_temp_dir(user_tmp, sizeof(user_tmp)), tmp) == 0);
  CHECK(femu_hub_live_suite("demo-hub-loc") == 0);
  CHECK(femu_hub_live_suite("a/b") == 0);

  /* Write a stale locator owned by us with a very unlikely dead PID, then publish to reclaim it. */
  char loc_path[1024];
  snprintf(loc_path, sizeof(loc_path), "%s/hub-demo-hub-loc.json", tmp);
  FILE *fp = fopen(loc_path, "wb");
  CHECK(fp != NULL);
  fputs("{\"pid\":999999,\"fireemuControlToken\":\"old\"}", fp);
  CHECK(fclose(fp) == 0);
  CHECK(chmod(loc_path, 0600) == 0);
  /* Pick a dead PID via fork-and-wait only if needed; check live_suite sees 0 for dead PID. */
  if (kill(999999, 0) < 0 && errno == ESRCH) {
    CHECK(femu_hub_live_suite("demo-hub-loc") == 0);
  }

  char saved_project[sizeof(srv.project_id)];
  memcpy(saved_project, srv.project_id, sizeof(saved_project));
  srv.project_id[0] = '\0';
  femu_hub_publish(&srv, "127.0.0.1", "");
  femu_ready_file_withdraw(&srv.hub_locator);
  strcpy(srv.project_id, "demo-hub-loc");
  femu_hub_publish(&srv, "127.0.0.1", "");
  CHECK(femu_hub_live_suite("demo-hub-loc") == (long)getpid());
  femu_ready_file_withdraw(&srv.hub_locator);
  CHECK(femu_hub_live_suite("demo-hub-loc") == 0);
  memcpy(srv.project_id, saved_project, sizeof(saved_project));

  /* Reject symlink locator. */
  char link_path[1024];
  snprintf(link_path, sizeof(link_path), "%s/hub-link.json", tmp);
  CHECK(symlink("/etc/hosts", link_path) == 0);
  CHECK(femu_hub_live_suite("link") == 0);

  if (had_tmp) (void)setenv("TMPDIR", saved_tmp, 1);
  else (void)unsetenv("TMPDIR");
  cov_hu_rm_rf_dir(tmp);
  femu_server_destroy(&srv);
}

/* --- 3. UI Pub/Sub proxy routes and Auth accounts:mintIdToken --- */

static FEMU_TEST_NOINLINE void test_cov_hub_ui_ui_pubsub_and_auth_mint(void) {
  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  femu_ui_enable(&cfg, 0U);
  femu_ps_settings_t ps_settings;
  memset(&ps_settings, 0, sizeof(ps_settings));
  ps_settings.local_bearer_token = "ps-secret-tok";
  cfg.product_ports[FEMU_PRODUCT_PUBSUB] = (femu_server_product_port_t){
      .enabled = true,
      .port = 0U,
      .ops = femu_product_ops(FEMU_PRODUCT_PUBSUB),
      .settings = &ps_settings,
  };
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t fake_port = 0U;
  int lfd = cov_hu_listen(&fake_port);
  uint16_t real_ps_port = srv.bound_product_port[FEMU_PRODUCT_PUBSUB];
  srv.bound_product_port[FEMU_PRODUCT_PUBSUB] = fake_port;

  /* Pub/Sub admission errors. */
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/bad", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/v1/projects/bad!id/topics", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/v1/projects/other-proj/topics", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "no session owns project") != NULL);
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/v1/projects/demo-ui/widgets", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/v1/projects/demo-ui/topics?bogus=1", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "unsupported Pub/Sub query parameter") != NULL);
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/v1/projects/demo-ui/topics?pageSize=%ZZ", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "malformed Pub/Sub query string") != NULL);
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/v1/projects/demo-ui/topics?pageToken=%FF", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "invalid UTF-8") != NULL);
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/v1/projects/demo-ui/topics?pageToken=%01", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "control character") != NULL);

  /* Valid Pub/Sub routes forwarded with bearer token. */
  const char *ok_json = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
  cov_hu_ui_fake(&srv, lfd, "GET", "/ui/api/pubsub/v1/projects/demo-ui/topics?pageSize=10", NULL, NULL, ok_json);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(g_cov_hu_seen, "Authorization: Bearer ps-secret-tok\r\n") != NULL);
  CHECK(strstr(g_cov_hu_seen, "GET /v1/projects/demo-ui/topics?pageSize=10 HTTP/1.1\r\n") != NULL);

  cov_hu_ui_fake(&srv, lfd, "POST", "/ui/api/pubsub/v1/projects/demo-ui/topics/t1:publish",
                 "Content-Type: application/json\r\n", "{\"messages\":[]}", ok_json);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);

  cov_hu_ui_fake(&srv, lfd, "GET", "/ui/api/pubsub/v1/projects/demo-ui/topics/t1/subscriptions",
                 NULL, NULL, ok_json);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);

  cov_hu_ui_fake(&srv, lfd, "POST", "/ui/api/pubsub/v1/projects/demo-ui/subscriptions/s1:pull",
                 "Content-Type: application/json\r\n", "{}", ok_json);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);

  cov_hu_ui_fake(&srv, lfd, "PATCH", "/ui/api/pubsub/v1/projects/demo-ui/subscriptions/s1?updateMask=ackDeadlineSeconds",
                 "Content-Type: application/json\r\n", "{}", ok_json);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);

  /* Malformed Pub/Sub backend response => 502. */
  cov_hu_ui_fake(&srv, lfd, "GET", "/ui/api/pubsub/v1/projects/demo-ui/snapshots", NULL, NULL, "NOTHTTP");
  CHECK(cov_hu_status(g_cov_hu_resp) == 502U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "Pub/Sub transport failed") != NULL);

  /* Unframable bearer token refused before forwarding. */
  ps_settings.local_bearer_token = "bad\r\ntok";
  cov_hu_ui_api(&srv, "GET", "/ui/api/pubsub/v1/projects/demo-ui/topics", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 502U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "unframable header") != NULL);
  ps_settings.local_bearer_token = "ps-secret-tok";

  srv.bound_product_port[FEMU_PRODUCT_PUBSUB] = real_ps_port;
  close(lfd);

  /* Auth accounts:mintIdToken via UI API. */
  const char *mint_path = "/ui/api/auth/emulator/v1/projects/demo-ui/accounts:mintIdToken";
  cov_hu_ui_api(&srv, "GET", mint_path, NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 405U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/auth/emulator/v1/projects/other/accounts:mintIdToken",
                NULL, "{\"localId\":\"u1\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "no session owns project") != NULL);
  cov_hu_ui_api(&srv, "POST", mint_path, NULL, "{bad");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", mint_path, NULL, "{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "localId is required") != NULL);
  cov_hu_ui_api(&srv, "POST", mint_path, NULL, "{\"localId\":\"missing-user\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "USER_NOT_FOUND") != NULL);

  /* Oversized body => 413. */
  static char big[FEMU_UI_MAX_JSON_BODY_BYTES + 16U];
  memset(big, 'x', sizeof(big));
  char auth_hdr[160];
  snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s\r\nContent-Type: application/json\r\n",
           srv.control_token);
  cov_hu_send(&srv, femu_ui_bound_port(&srv), "POST", mint_path, "127.0.0.1:4000", auth_hdr, big, sizeof(big));
  CHECK(cov_hu_status(g_cov_hu_resp) == 413U);

  /* Create a real Auth user, mint an ID token for it, then disable and verify USER_DISABLED. */
  const char *signup_body = "{\"email\":\"mint@example.com\",\"password\":\"secret1234\"}";
  cov_hu_send(&srv, srv.bound_http_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp",
              "127.0.0.1", "Content-Type: application/json\r\n", signup_body, strlen(signup_body));
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_json_val_t root;
  const char *sbody = cov_hu_body(g_cov_hu_resp);
  CHECK(femu_json_parse(femu_slice_from_cstr(sbody), &arena, &root) == FEMU_JSON_OK);
  const femu_json_val_t *uid = femu_json_object_get(&root, femu_slice_from_cstr("localId"));
  CHECK(uid != NULL && uid->kind == FEMU_JSON_STRING && uid->u.str_val.len > 0U);
  char uid_buf[128], req_json[256];
  CHECK(uid->u.str_val.len < sizeof(uid_buf));
  memcpy(uid_buf, uid->u.str_val.ptr, uid->u.str_val.len);
  uid_buf[uid->u.str_val.len] = '\0';
  femu_arena_destroy(&arena);

  snprintf(req_json, sizeof(req_json), "{\"localId\":\"%s\"}", uid_buf);
  cov_hu_ui_api(&srv, "POST", mint_path, NULL, req_json);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"idToken\":\"") != NULL);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"expiresIn\":\"3600\"") != NULL);

  /* Disable the account via admin update and confirm mint returns 400 USER_DISABLED. */
  snprintf(req_json, sizeof(req_json), "{\"localId\":\"%s\",\"disableUser\":true}", uid_buf);
  cov_hu_send(&srv, srv.bound_http_port, "POST",
              "/identitytoolkit.googleapis.com/v1/projects/demo-ui/accounts:update",
              "127.0.0.1", "Authorization: Bearer owner\r\nContent-Type: application/json\r\n",
              req_json, strlen(req_json));
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  snprintf(req_json, sizeof(req_json), "{\"localId\":\"%s\"}", uid_buf);
  cov_hu_ui_api(&srv, "POST", mint_path, NULL, req_json);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "USER_DISABLED") != NULL);

  femu_server_destroy(&srv);
}

/* --- 4. UI Database (RTDB) proxy: validation, discovery, rules, data, request, errors --- */

static FEMU_TEST_NOINLINE void test_cov_hub_ui_ui_database(void) {
  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  femu_ui_enable(&cfg, 0U);
  cfg.product_ports[FEMU_PRODUCT_DATABASE].enabled = true;
  cfg.product_ports[FEMU_PRODUCT_DATABASE].ops = femu_product_ops(FEMU_PRODUCT_DATABASE);
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t fake_port = 0U;
  int lfd = cov_hu_listen(&fake_port);
  uint16_t real_db_port = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  srv.bound_product_port[FEMU_PRODUCT_DATABASE] = fake_port;

  /* Validation and refusal paths in db_prepare. */
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/instances", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/instances?session=default", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/instances?session=nope&project=demo-ui", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/bogus?session=default&project=demo-ui", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/database/instances?session=default&project=demo-ui", NULL, "{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 405U);
  cov_hu_ui_api(&srv, "DELETE", "/ui/api/database/rules?session=default&project=demo-ui&namespace=demo-ui-default-rtdb",
                NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 405U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/instances?session=default&project=demo-ui&namespace=x", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/instances?session=default&session=default&project=demo-ui", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/instances?session=default&project=demo-ui&extra=1", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/data?session=default&project=demo-ui", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/data?session=default&project=demo-ui&namespace=other-default-rtdb",
                NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/rules?session=default&project=demo-ui&namespace=demo-ui-default-rtdb&path=/a",
                NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/data?session=default&project=demo-ui&namespace=demo-ui-default-rtdb&query=bad%3D1",
                NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/database/data?session=default&project=demo-ui&namespace=demo-ui-default-rtdb",
                NULL, "{\"x\":1}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);

  /* Discovery listing: sorted and deduplicated. */
  static const char disc_list_body[] =
      "[{\"name\":\"b-rtdb\"},{\"name\":\"a-rtdb\"},{\"name\":\"a-rtdb\"},{\"name\":\"demo-ui-default-rtdb\"}]";
  char disc_ok[512];
  snprintf(disc_ok, sizeof(disc_ok),
           "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
           strlen(disc_list_body), disc_list_body);
  cov_hu_ui_fake(&srv, lfd, "GET", "/ui/api/database/instances?session=default&project=demo-ui",
                 NULL, NULL, disc_ok);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strcmp(cov_hu_body(g_cov_hu_resp),
               "{\"instances\":[{\"name\":\"a-rtdb\",\"project\":\"demo-ui\"},"
               "{\"name\":\"b-rtdb\",\"project\":\"demo-ui\"},"
               "{\"name\":\"demo-ui-default-rtdb\",\"project\":\"demo-ui\"}]}") == 0);

  /* Discovery failure modes. */
  cov_hu_ui_fake(&srv, lfd, "GET", "/ui/api/database/instances?session=default&project=demo-ui",
                 NULL, NULL, "HTTP/1.1 500 Err\r\nContent-Length: 2\r\n\r\n{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 502U);
  cov_hu_ui_fake(&srv, lfd, "GET", "/ui/api/database/instances?session=default&project=demo-ui",
                 NULL, NULL, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 502U);
  cov_hu_ui_fake(&srv, lfd, "GET", "/ui/api/database/instances?session=default&project=demo-ui",
                 NULL, NULL, "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n[{\"name\":\"!\"}]");
  CHECK(cov_hu_status(g_cov_hu_resp) == 502U);

  /* Unknown instance after valid discovery => 404. */
  static const char disc_one_body[] = "[{\"name\":\"demo-ui-default-rtdb\"}]";
  char disc_one[256];
  snprintf(disc_one, sizeof(disc_one),
           "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
           strlen(disc_one_body), disc_one_body);
  cov_hu_ui_fake(&srv, lfd, "GET",
                 "/ui/api/database/data?session=default&project=demo-ui&namespace=missing-rtdb",
                 NULL, NULL, disc_one);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "Unknown database instance") != NULL);

  /* Two-step discovery + data GET relaying ETag and Content-Type. */
  const char *data_ans =
      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"v1\"\r\nContent-Length: 9\r\n\r\n{\"k\":\"v\"}";
  const char *pair[2] = {disc_one, data_ans};
  cov_hu_ui_fake_n(&srv, lfd, "GET",
                   "/ui/api/database/data?session=default&project=demo-ui&namespace=demo-ui-default-rtdb"
                   "&path=/a/b&query=shallow%3Dtrue",
                   NULL, NULL, pair, 2U);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strcmp(cov_hu_body(g_cov_hu_resp), "{\"k\":\"v\"}") == 0);
  char v[128];
  CHECK(cov_hu_header(g_cov_hu_resp, "etag", v, sizeof(v)) && strcmp(v, "\"v1\"") == 0);
  CHECK(cov_hu_header(g_cov_hu_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-store") == 0);
  CHECK(strstr(g_cov_hu_seen, "Authorization: Bearer owner\r\n") != NULL);
  CHECK(strstr(g_cov_hu_seen, "/a/b.json?ns=demo-ui-default-rtdb&shallow=true") != NULL);

  /* Rules GET and unprivileged request PUT (no Authorization header on forwarded request). */
  cov_hu_ui_fake_n(&srv, lfd, "GET",
                   "/ui/api/database/rules?session=default&project=demo-ui&namespace=demo-ui-default-rtdb",
                   NULL, NULL, pair, 2U);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(g_cov_hu_seen, "/.settings/rules.json?ns=demo-ui-default-rtdb") != NULL);
  CHECK(strstr(g_cov_hu_seen, "Authorization: Bearer owner\r\n") != NULL);

  cov_hu_ui_fake_n(&srv, lfd, "PUT",
                   "/ui/api/database/request?session=default&project=demo-ui&namespace=demo-ui-default-rtdb&path=/n",
                   "Content-Type: application/json\r\n", "{\"a\":1}", pair, 2U);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(g_cov_hu_seen, "Authorization:") == NULL);

  srv.bound_product_port[FEMU_PRODUCT_DATABASE] = real_db_port;
  close(lfd);
  femu_server_destroy(&srv);
}

/* --- 5. UI Remote Config, Storage/Control/Guard edge cases, Assets, Redirect --- */

static FEMU_TEST_NOINLINE void test_cov_hub_ui_ui_remoteconfig_and_guards(void) {
  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  femu_ui_enable(&cfg, 0U);
  CHECK(femu_server_init(&srv, &cfg));
  char v[256];

  /* Root 302 redirect and /ui/ asset headers. */
  cov_hu_send(&srv, femu_ui_bound_port(&srv), "GET", "/", "127.0.0.1:4000", NULL, NULL, 0U);
  CHECK(cov_hu_status(g_cov_hu_resp) == 302U);
  CHECK(cov_hu_header(g_cov_hu_resp, "location", v, sizeof(v)) && strcmp(v, "/ui/") == 0);

  /* Check immutable cache policy on an embedded asset under assets/. */
  const char *asset = NULL;
  for (size_t i = 0U; i < femu_ui_bundle_file_count; i++) {
    if (strncmp(femu_ui_bundle_files[i].path, "assets/", 7U) == 0) {
      asset = femu_ui_bundle_files[i].path;
      break;
    }
  }
  if (asset != NULL) {
    char target[320];
    snprintf(target, sizeof(target), "/ui/%s", asset);
    cov_hu_send(&srv, femu_ui_bound_port(&srv), "GET", target, "127.0.0.1:4000", NULL, NULL, 0U);
    CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
    CHECK(cov_hu_header(g_cov_hu_resp, "cache-control", v, sizeof(v)) &&
          strcmp(v, "public, max-age=31536000, immutable") == 0);
  }

  /* Missing/invalid control token on UI API routes => 403. */
  static const char *const k_protected[] = {
      "/ui/api/database/instances?session=default&project=demo-ui",
      "/ui/api/pubsub/v1/projects/demo-ui/topics",
      "/ui/api/remoteconfig/v1/projects/demo-ui/remoteConfig",
      "/ui/api/appcheck/config",
      "/ui/api/control/v1/sessions",
  };
  for (size_t i = 0U; i < sizeof(k_protected) / sizeof(k_protected[0]); i++) {
    cov_hu_send(&srv, femu_ui_bound_port(&srv), "GET", k_protected[i], "127.0.0.1:4000",
                "Authorization: Bearer wrong\r\n", NULL, 0U);
    CHECK(cov_hu_status(g_cov_hu_resp) == 403U);
  }

  /* Remote Config GET, PUT, project mismatch, unknown route. */
  const char *rc_path = "/ui/api/remoteconfig/v1/projects/demo-ui/remoteConfig";
  cov_hu_ui_api(&srv, "GET", rc_path, NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(cov_hu_header(g_cov_hu_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-store") == 0);

  cov_hu_ui_api(&srv, "PUT", rc_path, "If-Match: *\r\n",
                "{\"parameters\":{\"flag\":{\"defaultValue\":{\"value\":\"on\"}}}}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(cov_hu_header(g_cov_hu_resp, "etag", v, sizeof(v)) && v[0] != '\0');
  cov_hu_ui_api(&srv, "GET", rc_path, NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(cov_hu_header(g_cov_hu_resp, "etag", v, sizeof(v)) && v[0] != '\0');
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"flag\"") != NULL);

  cov_hu_ui_api(&srv, "GET", "/ui/api/remoteconfig/v1/projects/other/remoteConfig", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "default project (demo-ui)") != NULL);

  cov_hu_ui_api(&srv, "GET", "/ui/api/remoteconfig/v1/unknown", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "unknown Remote Config route") != NULL);

  /* Storage buckets unknown/overlong project & non-JSON-API route & dot-segment traversals. */
  cov_hu_ui_api(&srv, "GET", "/ui/api/storage/buckets?project=unknown", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/storage/v0/b/x/o", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/storage/storage/v1/%2e%2e/secret", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/firestore/%2e%2e/secret", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/auth/%2e%2e/secret", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/control/v1/%2e%2e/secret", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/control/other", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "GET", "/ui/api/control/v1/firestore/missingIndexes", NULL, NULL);
  CHECK(cov_hu_header(g_cov_hu_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-store") == 0);

  /* /ui/api/hosting with fake hosting descriptor attached. */
  struct femu_hosting fake_hosting;
  memset(&fake_hosting, 0, sizeof(fake_hosting));
  fake_hosting.ui = "{\"served\":true,\"sites\":[]}";
  srv.hosting = &fake_hosting;
  cov_hu_ui_api(&srv, "GET", "/ui/api/hosting", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strcmp(cov_hu_body(g_cov_hu_resp), "{\"served\":true,\"sites\":[]}") == 0);
  srv.hosting = NULL;

  /* Direct femu_ui_ops.on_request with NULL context returns 500 without crashing. */
  {
    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    req.method = femu_slice_from_cstr("GET");
    req.path_raw = femu_slice_from_cstr("/ui/");
    femu_conn_ref_t dummy = {0U, 0U};
    CHECK(femu_ui_ops.on_request(&srv, NULL, dummy, &req) == FEMU_PRODUCT_REPLIED);
  }

  femu_server_destroy(&srv);
}

/* --- 6. Live Functions runtime + UI Functions routes + Hub background trigger toggle --- */

static FEMU_TEST_NOINLINE void test_cov_hub_ui_ui_functions(void) {
  char dir_tmpl[] = "/tmp/femu-cov-fn-XXXXXX";
  char *fn_dir = mkdtemp(dir_tmpl);
  CHECK(fn_dir != NULL);
  char path[1024];
  snprintf(path, sizeof(path), "%s/package.json", fn_dir);
  FILE *fp = fopen(path, "wb");
  CHECK(fp != NULL);
  fputs("{\"name\":\"cov-fn\",\"type\":\"module\",\"main\":\"index.js\"}\n", fp);
  CHECK(fclose(fp) == 0);

  snprintf(path, sizeof(path), "%s/index.js", fn_dir);
  fp = fopen(path, "wb");
  CHECK(fp != NULL);
  fputs(
      "export const hello = async (req, res) => {\n"
      "  if (req.query.bin === '1') {\n"
      "    res.status(201).set('X-Echo', req.headers['x-test'] || 'none').send(Buffer.from([0xff, 0x00, 0xfe]));\n"
      "    return;\n"
      "  }\n"
      "  res.status(200).set('X-Echo', req.headers['x-test'] || 'none').json({\n"
      "    method: req.method, path: req.path, q: req.query.q || null, body: req.body || null\n"
      "  });\n"
      "};\n"
      "hello.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n"
      "export const myTask = async (req, res) => { res.status(204).end(); };\n"
      "myTask.__endpoint = { platform: 'gcfv2', taskQueueTrigger: { retryConfig: { maxAttempts: 1 } } };\n"
      "export const onAlert = async () => {};\n"
      "onAlert.__endpoint = { platform: 'gcfv2', eventTrigger: {\n"
      "  eventType: 'google.firebase.firebasealerts.alerts.v1.published',\n"
      "  eventFilters: { alerttype: 'crashlytics.newFatalIssue' }\n"
      "} };\n",
      fp);
  CHECK(fclose(fp) == 0);

  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fn";
  cfg.functions_port = 0U;
  cfg.functions_dir = fn_dir;
  cfg.functions_tasks_virtual = true;
  cfg.product_ports[FEMU_PRODUCT_TASKS] = (femu_server_product_port_t){
      .enabled = true,
      .port = 0U,
      .ops = femu_product_ops(FEMU_PRODUCT_TASKS),
  };
  cfg.product_ports[FEMU_HUB_SLOT] = (femu_server_product_port_t){
      .enabled = true,
      .port = 0U,
      .ops = &femu_hub_ops,
      .settings = &g_cov_hu_export_fn,
  };
  femu_ui_enable(&cfg, 0U);
  if (!femu_server_init(&srv, &cfg)) {
    /* If Node is unavailable in this environment, skip cleanly without leaking temp files. */
    cov_hu_rm_rf_dir(fn_dir);
    return;
  }
  CHECK(srv.fn_rt != NULL);

  /* Hub background triggers toggle succeeds with live fn_rt. */
  char auth[160];
  snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", srv.control_token);
  cov_hu_hub_send(&srv, "PUT", "/functions/disableBackgroundTriggers", "127.0.0.1", auth, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strcmp(cov_hu_body(g_cov_hu_resp), "{\"enabled\":false}") == 0);
  cov_hu_hub_send(&srv, "PUT", "/functions/enableBackgroundTriggers", "127.0.0.1", auth, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strcmp(cov_hu_body(g_cov_hu_resp), "{\"enabled\":true}") == 0);

  /* GET /ui/api/functions returns configured inventory. */
  cov_hu_ui_api(&srv, "GET", "/ui/api/functions", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"configured\":true") != NULL);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"hello\"") != NULL);

  /* Functions action error paths. */
  cov_hu_ui_api(&srv, "GET", "/ui/api/functions/hello:invoke", NULL, NULL);
  CHECK(cov_hu_status(g_cov_hu_resp) == 405U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL, "{bad");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/missing:invoke", NULL, "{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 404U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/myTask:invoke", NULL, "{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:enqueue", NULL, "{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL, "{\"method\":\"BAD METHOD\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL, "{\"path\":\"noslash\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL, "{\"query\":\"a#b\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL,
                "{\"body\":\"a\",\"bodyBase64\":\"YQ==\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL,
                "{\"bodyBase64\":\"***\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL,
                "{\"headers\":{\"x-bad\":123}}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL,
                "{\"headers\":{\"connection\":\"bad value!\"}}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 502U);

  /* Live HTTP :invoke with JSON body, custom headers, path, and query. */
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL,
                "{\"method\":\"POST\",\"path\":\"/sub\",\"query\":\"?q=hi\","
                "\"headers\":{\"X-Test\":\"ok\",\"Connection\":\"keep-alive\"},"
                "\"body\":\"{\\\"x\\\":1}\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"bodyEncoding\":\"utf8\"") != NULL);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"status\":200") != NULL);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "[\"x-echo\",\"ok\"]") != NULL);

  /* Live HTTP :invoke with base64 request body and binary (base64) response. */
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/hello:invoke", NULL,
                "{\"method\":\"POST\",\"query\":\"bin=1\","
                "\"headers\":{\"Content-Type\":\"application/octet-stream\"},"
                "\"bodyBase64\":\"aGVsbG8=\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"bodyEncoding\":\"base64\"") != NULL);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"body\":\"/wD+\"") != NULL);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"status\":201") != NULL);

  /* Task :enqueue error paths and live enqueue. */
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/myTask:enqueue", NULL, "{\"id\":\"bad/id\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/myTask:enqueue", NULL, "{\"scheduleTime\":\"\"}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/myTask:enqueue", NULL,
                "{\"id\":\"task-1\",\"data\":{\"hello\":\"world\"},"
                "\"headers\":{\"X-Task\":\"1\"}}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);

  /* Functions alerts error and live delivery. */
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/alerts", NULL, "{}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 400U);
  cov_hu_ui_api(&srv, "POST", "/ui/api/functions/alerts", NULL,
                "{\"alertType\":\"crashlytics.newFatalIssue\",\"appId\":\"1:1:web:1\","
                "\"payload\":{\"issue\":\"boom\"}}");
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(cov_hu_body(g_cov_hu_resp), "\"alertType\":\"crashlytics.newFatalIssue\"") != NULL);

  /* Functions logs SSE stream open and initial batch. */
  int sfd = cov_hu_connect(femu_ui_bound_port(&srv));
  int sn = snprintf(g_cov_hu_req, sizeof(g_cov_hu_req),
                    "GET /ui/api/functions/logs HTTP/1.1\r\nHost: 127.0.0.1:4000\r\n"
                    "Authorization: Bearer %s\r\nConnection: close\r\n\r\n",
                    srv.control_token);
  CHECK(sn > 0);
  size_t ssent = 0U, sgot = 0U;
  for (int spin = 0; spin < 2000; spin++) {
    (void)femu_server_step(&srv, 1);
    if (ssent < (size_t)sn) {
      ssize_t w = write(sfd, g_cov_hu_req + ssent, (size_t)sn - ssent);
      if (w > 0) ssent += (size_t)w;
    }
    ssize_t r = read(sfd, g_cov_hu_resp + sgot, sizeof(g_cov_hu_resp) - 1U - sgot);
    if (r > 0) {
      sgot += (size_t)r;
      g_cov_hu_resp[sgot] = '\0';
      if (strstr(g_cov_hu_resp, "text/event-stream") != NULL) break;
    }
  }
  close(sfd);
  (void)femu_server_step(&srv, 0);
  CHECK(cov_hu_status(g_cov_hu_resp) == 200U);
  CHECK(strstr(g_cov_hu_resp, "text/event-stream") != NULL);

  femu_server_destroy(&srv);
  cov_hu_rm_rf_dir(fn_dir);
}
