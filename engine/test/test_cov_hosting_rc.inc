/* Coverage suites for native/hosting/femu_hosting.c and
 * native/services/femu_remote_config_http.c.
 *
 * Included by test/test_main.c and registered via FEMU_TEST_SUITES_COV_HOSTING_RC(X).
 */

#include "femu_hosting.h"
#include "femu_sdk_path.h"
#include "femu_hosting_config.h"
#include "femu_firebase_json.h"
#include "femu_functions_runtime.h"
#include "femu_remote_config.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

/* --- Shared helpers (scoped with cov_hr_ prefix) --- */

static void cov_hr_make_tmpdir(char *out, size_t cap) {
  const char *base = getenv("TMPDIR");
  int n = snprintf(out, cap, "%s/femu-cov-hr-XXXXXX", base ? base : "/tmp");
  CHECK(n > 0 && (size_t)n < cap);
  CHECK(mkdtemp(out) != NULL);
}

static void cov_hr_write_file_at(int root, const char *rel, const void *data, size_t len) {
  int fd = openat(root, rel, O_CREAT | O_TRUNC | O_WRONLY, 0600);
  CHECK(fd >= 0);
  size_t off = 0U;
  while (off < len) {
    ssize_t w = write(fd, (const uint8_t *)data + off, len - off);
    CHECK(w > 0);
    off += (size_t)w;
  }
  close(fd);
}

static void cov_hr_write_text_at(int root, const char *rel, const char *text) {
  cov_hr_write_file_at(root, rel, text, strlen(text));
}

static femu_server_t *cov_hr_hosting_server_new(int root, const char *config_json,
                                                femu_arena_t *cfg_arena,
                                                femu_json_val_t *cfg_val,
                                                struct femu_hosting *h,
                                                struct femu_site *site) {
  femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
  CHECK(srv != NULL);
  CHECK(femu_event_loop_init(&srv->loop));
  CHECK(femu_arena_init(&srv->scratch_arena, 65536U));
  strcpy(srv->project_id, "cov-hr-proj");
  memset(h, 0, sizeof(*h));
  CHECK(femu_arena_init(&h->arena, 8192U));
  CHECK(femu_json_parse(femu_slice_from_cstr(config_json), cfg_arena, cfg_val) == FEMU_JSON_OK);
  memset(site, 0, sizeof(*site));
  site->config = cfg_val;
  site->root = root;
  site->listener = -1;
  site->path = "/cov-root";
  h->sites = site;
  h->count = 1U;
  srv->hosting = h;
  return srv;
}

static void cov_hr_hosting_server_free(femu_server_t *srv, struct femu_hosting *h) {
  femu_arena_destroy(&h->arena);
  femu_arena_destroy(&srv->scratch_arena);
  femu_event_loop_destroy(&srv->loop);
  free(srv);
}

static void cov_hr_set_hosting_config(femu_server_t *srv, const char *config_json,
                                      femu_arena_t *cfg_arena, femu_json_val_t *cfg_val,
                                      struct femu_site *site) {
  CHECK(femu_json_parse(femu_slice_from_cstr(config_json), cfg_arena, cfg_val) == FEMU_JSON_OK);
  site->config = cfg_val;
  srv->hosting->sites = site;
}

static size_t cov_hr_hosting_exchange_ex(femu_server_t *srv, const char *method,
                                         const char *target,
                                         const femu_http_header_t *hdrs, size_t nhdrs,
                                         bool keep_alive,
                                         char *resp, size_t resp_cap) {
  int pair[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  femu_conn_t *conn = (femu_conn_t *)calloc(1U, sizeof(*conn));
  CHECK(conn != NULL);
  conn->active = true;
  conn->fd = pair[0];
  conn->hosting_slot = 1U;
  conn->hosting_fd = -1;
  conn->proto = FEMU_CONN_PROTO_HTTP1;
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.keep_alive = keep_alive;
  req.method = femu_slice_from_cstr(method);
  req.target = femu_slice_from_cstr(target);
  const char *qmark = strchr(target, '?');
  req.path_raw = femu_slice_from_bytes(req.target.ptr, qmark ? (size_t)(qmark - target) : req.target.len);
  if (qmark) req.query_raw = femu_slice_from_cstr(qmark + 1);
  CHECK(nhdrs <= FEMU_HTTP1_MAX_HEADERS);
  for (size_t i = 0U; i < nhdrs; i++) req.headers[i] = hdrs[i];
  req.header_count = nhdrs;
  femu_arena_reset_state(&srv->scratch_arena);
  femu_hosting_handle(srv, conn, &req);
  size_t total = 0U;
  while (total + 1U < resp_cap) {
    ssize_t n = recv(pair[1], resp + total, resp_cap - 1U - total, MSG_DONTWAIT);
    if (n <= 0) break;
    total += (size_t)n;
  }
  resp[total] = '\0';
  CHECK(total > 0U);
  if (conn->hosting_remaining && conn->hosting_fd >= 0) close(conn->hosting_fd);
  if (conn->in_event_loop) femu_event_loop_del(&srv->loop, conn->fd);
  free(conn->wbuf);
  free(conn);
  close(pair[0]);
  close(pair[1]);
  return total;
}

static int cov_hr_hosting_status(const char *resp) {
  return atoi(resp + 9);
}

static const char *cov_hr_hosting_body(const char *resp) {
  const char *sep = strstr(resp, "\r\n\r\n");
  CHECK(sep != NULL);
  return sep + 4;
}

static size_t cov_hr_gzip_compress(const uint8_t *src, size_t src_len,
                                   uint8_t *dst, size_t dst_cap) {
  z_stream z;
  memset(&z, 0, sizeof(z));
  CHECK(deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK);
  z.next_in = (Bytef *)src;
  z.avail_in = (uInt)src_len;
  z.next_out = (Bytef *)dst;
  z.avail_out = (uInt)dst_cap;
  CHECK(deflate(&z, Z_FINISH) == Z_STREAM_END);
  size_t out_len = (size_t)z.total_out;
  CHECK(deflateEnd(&z) == Z_OK);
  return out_len;
}

static femu_server_t *cov_hr_rc_server_new(void) {
  femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
  CHECK(srv != NULL);
  strcpy(srv->project_id, "rc-cov");
  femu_vclock_init_frozen(&srv->clock, femu_i128_from_sec_nanos(1760000000LL, 500000000U), true);
  CHECK(femu_arena_init(&srv->scratch_arena, 65536U));
  return srv;
}

static void cov_hr_rc_server_free(femu_server_t *srv) {
  femu_rc_destroy(srv);
  femu_arena_destroy(&srv->scratch_arena);
  free(srv);
}

static bool cov_hr_rc_call(femu_server_t *srv, const char *method, const char *path,
                           const char *query, const uint8_t *body, size_t body_len,
                           const femu_http_header_t *hdrs, size_t nhdrs,
                           bool authorized, bool ui, femu_rc_reply_t *out) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query ? query : "");
  req.body = femu_slice_from_bytes(body, body_len);
  CHECK(nhdrs <= FEMU_HTTP1_MAX_HEADERS);
  for (size_t i = 0U; i < nhdrs; i++) req.headers[i] = hdrs[i];
  req.header_count = nhdrs;
  return femu_rc_dispatch(srv, &req, authorized, ui, out);
}

static bool cov_hr_rc_has(const femu_rc_reply_t *reply, const char *needle) {
  if (!reply->body.ptr || reply->body.len == 0U) return false;
  size_t nlen = strlen(needle);
  if (nlen > reply->body.len) return false;
  for (size_t i = 0U; i + nlen <= reply->body.len; i++) {
    if (memcmp(reply->body.ptr + i, needle, nlen) == 0) return true;
  }
  return false;
}

/* --- Suite 1: Hosting config, lifecycle, MIME, open, glob/regex, headers, sessions --- */

static FEMU_TEST_NOINLINE void test_cov_hosting_rc_hosting_config_and_helpers(void) {
  char tmp[4096];
  cov_hr_make_tmpdir(tmp, sizeof(tmp));
  int root = open(tmp, O_RDONLY | O_DIRECTORY);
  CHECK(root >= 0);

  /* hosting_config == NULL is a no-op for prepare and start. */
  {
    femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
    CHECK(srv != NULL);
    femu_server_config_t cfg = {0};
    CHECK(femu_hosting_prepare(srv, &cfg));
    CHECK(femu_hosting_start(srv, &cfg, NULL, 0U));
    femu_hosting_stop(srv);
    free(srv);
  }

  /* Prepare error branches: NUL in public, missing resolved target, ENAMETOOLONG, ENOTDIR. */
  {
    femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
    CHECK(srv != NULL);
    strcpy(srv->project_id, "cov-prep");
    femu_server_config_t cfg = {0};
    char fb_path[4096];
    CHECK((size_t)snprintf(fb_path, sizeof(fb_path), "%s/firebase.json", tmp) < sizeof(fb_path));
    cfg.hosting_config = fb_path;
    femu_hosting_config_t sel = {0};
    CHECK(femu_arena_init(&sel.arena, 4096U));
    cfg.hosting_sites = &sel;

    /* NULL sites. */
    CHECK(!femu_hosting_prepare(srv, &cfg));
    femu_hosting_stop(srv);

    /* Empty sites array. */
    femu_json_val_t v;
    CHECK(femu_json_parse(femu_slice_from_cstr("[]"), &sel.arena, &v) == FEMU_JSON_OK);
    sel.sites = &v;
    CHECK(!femu_hosting_prepare(srv, &cfg));
    femu_hosting_stop(srv);

    /* NUL byte in public field. */
    CHECK(femu_json_parse(femu_slice_from_cstr("{\"public\":\"a\\u0000b\"}"), &sel.arena, &v) == FEMU_JSON_OK);
    sel.sites = &v;
    srv->bind_failure_reported = false;
    CHECK(!femu_hosting_prepare(srv, &cfg));
    CHECK(srv->bind_failure_reported);
    femu_hosting_stop(srv);

    /* target present without resolved array. */
    CHECK(femu_json_parse(femu_slice_from_cstr("{\"public\":\".\",\"target\":\"web\"}"), &sel.arena, &v) == FEMU_JSON_OK);
    sel.sites = &v;
    sel.resolved = NULL;
    CHECK(!femu_hosting_prepare(srv, &cfg));
    femu_hosting_stop(srv);

    /* Overlong public path triggering ENAMETOOLONG. */
    char long_doc[4300];
    strcpy(long_doc, "{\"public\":\"");
    memset(long_doc + strlen(long_doc), 'a', 4150U);
    strcpy(long_doc + 11 + 4150U, "\"}");
    CHECK(femu_json_parse(femu_slice_from_cstr(long_doc), &sel.arena, &v) == FEMU_JSON_OK);
    sel.sites = &v;
    srv->bind_failure_reported = false;
    CHECK(!femu_hosting_prepare(srv, &cfg));
    CHECK(srv->bind_failure_reported);
    femu_hosting_stop(srv);

    /* Public path pointing to a regular file (ENOTDIR). */
    cov_hr_write_text_at(root, "not_a_dir", "hello");
    CHECK(femu_json_parse(femu_slice_from_cstr("{\"public\":\"not_a_dir\"}"), &sel.arena, &v) == FEMU_JSON_OK);
    sel.sites = &v;
    srv->bind_failure_reported = false;
    CHECK(!femu_hosting_prepare(srv, &cfg));
    CHECK(srv->bind_failure_reported);
    femu_hosting_stop(srv);
    CHECK(unlinkat(root, "not_a_dir", 0) == 0);

    /* Relative config path exercises getcwd() branch. */
    cfg.hosting_config = "./firebase.json";
    CHECK(femu_json_parse(femu_slice_from_cstr("{\"public\":\".\"}"), &sel.arena, &v) == FEMU_JSON_OK);
    sel.sites = &v;
    CHECK(femu_hosting_prepare(srv, &cfg));
    CHECK(srv->hosting->sites[0].path[0] == '/');
    femu_hosting_stop(srv);

    femu_arena_destroy(&sel.arena);
    free(srv);
  }

  /* Start multi-site hosting with ephemeral ports and with default/explicit ports. */
  {
    femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
    CHECK(srv != NULL);
    CHECK(femu_event_loop_init(&srv->loop));
    strcpy(srv->project_id, "cov-start");
    femu_server_config_t cfg = {0};
    char fb_path[4096];
    CHECK((size_t)snprintf(fb_path, sizeof(fb_path), "%s/firebase.json", tmp) < sizeof(fb_path));
    cfg.hosting_config = fb_path;
    strcpy(cfg.hosts.hosting, "127.0.0.1");
    cfg.hosting_port = 0U;
    femu_hosting_config_t sel = {0};
    CHECK(femu_arena_init(&sel.arena, 4096U));
    femu_json_val_t v;
    CHECK(femu_json_parse(femu_slice_from_cstr("[{\"public\":\".\",\"site\":\"s1\"},{\"public\":\".\",\"site\":\"s2\"}]"),
                          &sel.arena, &v) == FEMU_JSON_OK);
    sel.sites = &v;
    cfg.hosting_sites = &sel;
    uint16_t configured[] = {5001U, 9099U};
    CHECK(femu_hosting_start(srv, &cfg, configured, 2U));
    CHECK(srv->hosting->count == 2U);
    CHECK(srv->bound_hosting_port > 0U);
    CHECK(femu_hosting_listener(srv, 0U) >= 0);
    CHECK(femu_hosting_listener(srv, 1U) >= 0);
    femu_hosting_stop(srv);
    CHECK(srv->hosting == NULL && srv->bound_hosting_port == 0U);

    /* Non-explicit default port upward search when the requested port is already bound. */
    uint16_t busy_port = 0U;
    int busy_fd = femu_tcp_listen_host("127.0.0.1", 0U, &busy_port);
    CHECK(busy_fd >= 0 && busy_port > 0U && busy_port < 65500U);
    cfg.hosting_port = busy_port;
    cfg.hosting_port_explicit = false;
    uint16_t avoid[] = {busy_port, 5001U};
    CHECK(femu_hosting_start(srv, &cfg, avoid, 2U));
    CHECK(srv->hosting->sites[0].port > busy_port);
    CHECK(srv->hosting->sites[1].port >= srv->hosting->sites[0].port + 5U);
    femu_hosting_stop(srv);
    close(busy_fd);

    /* Explicit port with secondary site spacing (pick an ephemeral port, release, then rebind). */
    uint16_t base_port = 0U;
    int probe_fd = femu_tcp_listen_host("127.0.0.1", 0U, &base_port);
    CHECK(probe_fd >= 0 && base_port > 0U && base_port < 65500U);
    close(probe_fd);
    cfg.hosting_port = base_port;
    cfg.hosting_port_explicit = true;
    CHECK(femu_hosting_start(srv, &cfg, configured, 2U));
    CHECK(srv->hosting->sites[0].port == base_port);
    CHECK(srv->hosting->sites[1].port >= base_port + 5U);
    femu_hosting_stop(srv);

    femu_arena_destroy(&sel.arena);
    femu_event_loop_destroy(&srv->loop);
    free(srv);
  }

  /* MIME lookups (compressible, non-compressible, mixed case, unknown, no extension). */
  {
    bool comp = true;
    CHECK(!strcmp(femu_hosting_mime("app.js", &comp), "text/javascript; charset=utf-8") && comp);
    CHECK(!strcmp(femu_hosting_mime("app.mjs", &comp), "text/javascript; charset=utf-8") && comp);
    CHECK(!strcmp(femu_hosting_mime("data.JSON", &comp), "application/json; charset=utf-8") && comp);
    CHECK(!strcmp(femu_hosting_mime("style.css", &comp), "text/css; charset=utf-8") && comp);
    CHECK(!strcmp(femu_hosting_mime("icon.ico", &comp), "image/vnd.microsoft.icon") && comp);
    CHECK(!strcmp(femu_hosting_mime("archive.br", &comp), "application/octet-stream") && !comp);
    CHECK(!strcmp(femu_hosting_mime("Makefile", &comp), "application/octet-stream") && !comp);
    CHECK(!strcmp(femu_hosting_mime("file.zzunknownext", &comp), "application/octet-stream") && !comp);
    CHECK(!strcmp(femu_hosting_mime(".hidden", &comp), "application/octet-stream") && !comp);
  }

  /* femu_hosting_open edge cases: bad root, invalid path, dot parts, dir, symlink, valid nested file. */
  {
    CHECK(femu_hosting_open(-1, "a.txt") < 0);
    CHECK(femu_hosting_open(root, "") < 0);
    CHECK(femu_hosting_open(root, ".") < 0);
    CHECK(femu_hosting_open(root, "./a.txt") < 0);
    CHECK(femu_hosting_open(root, "sub/../a.txt") < 0);
    CHECK(mkdirat(root, "sub", 0700) == 0);
    cov_hr_write_text_at(root, "sub/ok.txt", "nested");
    CHECK(femu_hosting_open(root, "sub") < 0);
    CHECK(symlinkat("sub/ok.txt", root, "link.txt") == 0);
    CHECK(femu_hosting_open(root, "link.txt") < 0);
    int fd = femu_hosting_open(root, "sub/ok.txt");
    CHECK(fd >= 0);
    close(fd);
    CHECK(unlinkat(root, "link.txt", 0) == 0);
    CHECK(unlinkat(root, "sub/ok.txt", 0) == 0);
    CHECK(unlinkat(root, "sub", AT_REMOVEDIR) == 0);
  }

  /* Glob / regex matching features and boundary refusals. */
  {
    char out[64];
    CHECK(femu_hosting_match("/users/:id*", false, "/users/a/b/c", "/dest/:id", out, sizeof(out)));
    CHECK(!strcmp(out, "/dest/a/b/c"));
    CHECK(femu_hosting_match("/item/?", false, "/item/x", NULL, NULL, 0U));
    CHECK(!femu_hosting_match("/item/?", false, "/item/xy", NULL, NULL, 0U));
    CHECK(femu_hosting_match("/{a,b}/[0-9]/[!z]", false, "/b/7/q", NULL, NULL, 0U));
    CHECK(!femu_hosting_match("/{a,b}/[0-9]/[!z]", false, "/b/7/z", NULL, NULL, 0U));
    CHECK(femu_hosting_match("/lit.+$\\a", false, "/lit.+$\\a", NULL, NULL, 0U));
    CHECK(!femu_hosting_match("/open[bracket", false, "/open[bracket", NULL, NULL, 0U));
    /* Regex with unmatched optional group and out-of-range :0 digit. */
    CHECK(femu_hosting_match("^/r/(a)?/(b)$", true, "/r//b", "/x/:1/:2/:0", out, sizeof(out)));
    CHECK(!strcmp(out, "/x/:1/b/:0"));
    /* Destination buffer too small returns false. */
    char tiny[4];
    CHECK(!femu_hosting_match("/old/:id", false, "/old/123456", "/new/:id", tiny, sizeof(tiny)));
    /* Invalid regex returns false. */
    CHECK(!femu_hosting_match("[unclosed", true, "/a", NULL, NULL, 0U));
    /* Glob expansion exceeding GLOB_EXPR_CAP returns false (each '?' expands to 4 bytes). */
    char huge_glob[2100];
    memset(huge_glob, '?', sizeof(huge_glob) - 1U);
    huge_glob[sizeof(huge_glob) - 1U] = '\0';
    CHECK(!femu_hosting_match(huge_glob, false, "/a", NULL, NULL, 0U));
    /* Name capture repeated in pattern; first participating wins. */
    CHECK(femu_hosting_match("/{a/:x,b/:x}", false, "/b/42", "/out/:x", out, sizeof(out)));
    CHECK(!strcmp(out, "/out/42"));
  }

  /* Header validity and __session cookie extraction. */
  {
    CHECK(!femu_hosting_header_valid(NULL, "v"));
    CHECK(!femu_hosting_header_valid("K", NULL));
    CHECK(!femu_hosting_header_valid("", "v"));
    CHECK(!femu_hosting_header_valid("Bad Key", "v"));
    CHECK(!femu_hosting_header_valid("X-Ok", "a\r\nb"));
    CHECK(femu_hosting_header_valid("X-Ok", "value with spaces"));
  }

  close(root);
  CHECK(rmdir(tmp) == 0);
}

/* --- Suite 2: Hosting routes, headers, redirects, rewrites, cleanUrls/trailingSlash, init, appAssociation --- */

static bool cov_hr_proxy_head_stub(femu_server_t *srv, femu_conn_t *conn, const char *path,
                                   bool options, uint16_t status, femu_slice_t wire) {
  (void)path;
  (void)options;
  (void)status;
  return femu_server_send_conn_raw(srv, conn, wire.ptr, wire.len, false);
}

static FEMU_TEST_NOINLINE void test_cov_hosting_rc_hosting_routes_and_headers(void) {
  char tmp[4096];
  cov_hr_make_tmpdir(tmp, sizeof(tmp));
  int root = open(tmp, O_RDONLY | O_DIRECTORY);
  CHECK(root >= 0);
  cov_hr_write_text_at(root, "index.html", "root-index");
  cov_hr_write_text_at(root, "about.html", "about-page");
  CHECK(mkdirat(root, "dir", 0700) == 0);
  cov_hr_write_text_at(root, "dir/index.html", "dir-index");
  cov_hr_write_text_at(root, "404.html", "custom-404");

  femu_arena_t cfg_arena;
  CHECK(femu_arena_init(&cfg_arena, 16384U));
  femu_json_val_t cfg_val;
  struct femu_hosting h;
  struct femu_site site;
  femu_server_t *srv = cov_hr_hosting_server_new(root, "{}", &cfg_arena, &cfg_val, &h, &site);
  char resp[16384];

  /* Custom headers: protected headers dropped, case-insensitive overwrite, >128 cap, strict skips. */
  {
    femu_sbuf_t doc = {.arena = &cfg_arena};
    femu_sbuf_puts(&doc, "{\"headers\":[{\"source\":\"**\",\"headers\":["
                         "{\"key\":\"Content-Length\",\"value\":\"999\"},"
                         "{\"key\":\"Transfer-Encoding\",\"value\":\"chunked\"},"
                         "{\"key\":\"Connection\",\"value\":\"close\"},"
                         "{\"key\":\"Content-Encoding\",\"value\":\"br\"},"
                         "{\"key\":\"Cache-Control\",\"value\":\"max-age=10\"},"
                         "{\"key\":\"X-Dup\",\"value\":\"one\"},"
                         "{\"key\":\"x-dup\",\"value\":\"two\"}");
    for (int i = 0; i < 130; i++) {
      char buf[64];
      snprintf(buf, sizeof(buf), ",{\"key\":\"X-H%d\",\"value\":\"v%d\"}", i, i);
      femu_sbuf_puts(&doc, buf);
    }
    femu_sbuf_puts(&doc, "]}]}");
    femu_slice_t ds;
    CHECK(femu_sbuf_finish_arena(&doc, &ds));
    cov_hr_set_hosting_config(srv, (const char *)ds.ptr, &cfg_arena, &cfg_val, &site);

    cov_hr_hosting_exchange_ex(srv, "GET", "/about.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200);
    CHECK(!strstr(resp, "Content-Length: 999"));
    CHECK(!strstr(resp, "Transfer-Encoding: chunked"));
    CHECK(strstr(resp, "x-dup: two"));
    CHECK(strstr(resp, "Content-Encoding: br"));
    CHECK(strstr(resp, "Cache-Control: max-age=10"));

    srv->services.profile.kind = FEMU_PROFILE_STRICT;
    cov_hr_hosting_exchange_ex(srv, "GET", "/about.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200);
    CHECK(!strstr(resp, "Content-Encoding: br"));
    CHECK(strstr(resp, "Cache-Control: max-age=10"));

    cov_hr_hosting_exchange_ex(srv, "OPTIONS", "/about.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200);
    CHECK(strstr(resp, "Allow: GET, HEAD, OPTIONS"));
    CHECK(!strstr(resp, "Cache-Control: max-age=10"));
    CHECK(strstr(resp, "Cache-Control: no-cache"));
    srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  }

  /* Redirects: default 301, 302 with regex capture, query joining (?, &, empty ?), malformed query, HEAD. */
  {
    const char *rcfg =
        "{\"redirects\":["
        "{\"source\":\"/def/:id\",\"destination\":\"/target/:id\"},"
        "{\"regex\":\"^/re/([0-9]+)$\",\"destination\":\"/found?n=:1\",\"type\":302},"
        "{\"source\":\"/bare\",\"destination\":\"/dest\"}"
        "]}";
    cov_hr_set_hosting_config(srv, rcfg, &cfg_arena, &cfg_val, &site);
    cov_hr_hosting_exchange_ex(srv, "GET", "/def/7", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 301 && strstr(resp, "Location: /target/7\r\n"));

    cov_hr_hosting_exchange_ex(srv, "GET", "/re/99?k=v", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 302 && strstr(resp, "Location: /found?n=99&k=v\r\n"));

    cov_hr_hosting_exchange_ex(srv, "GET", "/bare?a=1", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 301 && strstr(resp, "Location: /dest?a=1\r\n"));

    cov_hr_hosting_exchange_ex(srv, "GET", "/bare?bad=%zz", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 400);

    cov_hr_hosting_exchange_ex(srv, "HEAD", "/bare", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 301 && strstr(resp, "Content-Length: 0\r\n"));

    srv->services.profile.kind = FEMU_PROFILE_STRICT;
    cov_hr_hosting_exchange_ex(srv, "HEAD", "/bare", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 301 && strstr(resp, "text/plain; charset=utf-8"));
    CHECK(strstr(resp, "Content-Length: 20\r\n"));
    srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  }

  /* cleanUrls and trailingSlash combinations including double slashes and /404.html. */
  {
    cov_hr_set_hosting_config(srv, "{\"cleanUrls\":false,\"trailingSlash\":true}", &cfg_arena, &cfg_val, &site);
    cov_hr_hosting_exchange_ex(srv, "GET", "/about", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
    cov_hr_hosting_exchange_ex(srv, "GET", "/about.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "about-page"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/dir", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 301 && strstr(resp, "Location: /dir/\r\n"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/dir/", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "dir-index"));
    cov_hr_hosting_exchange_ex(srv, "GET", "//about.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "about-page"));

    cov_hr_set_hosting_config(srv, "{\"cleanUrls\":true,\"trailingSlash\":true}", &cfg_arena, &cfg_val, &site);
    cov_hr_hosting_exchange_ex(srv, "GET", "/about.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 301 && strstr(resp, "Location: /about/\r\n"));

    cov_hr_set_hosting_config(srv, "{\"cleanUrls\":true}", &cfg_arena, &cfg_val, &site);
    cov_hr_hosting_exchange_ex(srv, "GET", "/dir", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "dir-index"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/dir/", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "dir-index"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/404.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 301 && strstr(resp, "Location: /404\r\n"));
    cov_hr_set_hosting_config(srv, "{\"cleanUrls\":false}", &cfg_arena, &cfg_val, &site);
    cov_hr_hosting_exchange_ex(srv, "GET", "/404.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
    srv->services.profile.kind = FEMU_PROFILE_STRICT;
    cov_hr_hosting_exchange_ex(srv, "GET", "/404.html", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200);
    srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  }

  /* Rewrites: destination /404.html, missing destination, empty rule, function/run invalid target & 503. */
  {
    const char *wcfg =
        "{\"rewrites\":["
        "{\"source\":\"/nf\",\"destination\":\"/404.html\"},"
        "{\"source\":\"/missdest\",\"destination\":\"/nope.html\"},"
        "{\"source\":\"/empty\"},"
        "{\"source\":\"/fn-obj\",\"function\":{\"functionId\":\"bad/id\",\"region\":\"us-central1\"}},"
        "{\"source\":\"/run-obj\",\"run\":{\"serviceId\":\"svc\",\"region\":\"bad region\"}},"
        "{\"source\":\"/run-str\",\"run\":\"my-svc\",\"region\":\"europe-west1\"}"
        "]}";
    cov_hr_set_hosting_config(srv, wcfg, &cfg_arena, &cfg_val, &site);
    cov_hr_hosting_exchange_ex(srv, "GET", "/nf", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404 && !strcmp(cov_hr_hosting_body(resp), "custom-404"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/missdest", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
    cov_hr_hosting_exchange_ex(srv, "GET", "/empty", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
    cov_hr_hosting_exchange_ex(srv, "GET", "/fn-obj", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 503);
    cov_hr_hosting_exchange_ex(srv, "GET", "/run-str", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 503);

    /* Non-NULL fn_rt triggers target validation (400) before dispatch. */
    srv->fn_rt = (femu_fn_runtime_t *)(uintptr_t)0x1;
    cov_hr_hosting_exchange_ex(srv, "GET", "/fn-obj", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 400);
    cov_hr_hosting_exchange_ex(srv, "GET", "/run-obj", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 400);
    srv->fn_rt = NULL;

    /* proxy_head path via femu_fn_route_missing. */
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    femu_conn_t *conn = (femu_conn_t *)calloc(1U, sizeof(*conn));
    CHECK(conn != NULL);
    conn->active = true;
    conn->fd = pair[0];
    conn->hosting_slot = 1U;
    conn->is_functions_port = true;
    conn->proto = FEMU_CONN_PROTO_HTTP1;
    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    req.keep_alive = true;
    req.method = femu_slice_from_cstr("GET");
    req.target = req.path_raw = femu_slice_from_cstr("/missing-fn");
    femu_arena_reset_state(&srv->scratch_arena);
    femu_fn_route_missing(srv, conn, &req, "/missing-fn", cov_hr_proxy_head_stub, "text/plain", "nope", 4U);
    ssize_t n = recv(pair[1], resp, sizeof(resp) - 1U, MSG_DONTWAIT);
    CHECK(n > 0);
    resp[n] = '\0';
    CHECK(cov_hr_hosting_status(resp) == 404);
    free(conn->wbuf);
    free(conn);
    close(pair[0]);
    close(pair[1]);
  }

  /* /__/firebase/init.json, init.js, offline SDK, /__/auth/handler, appAssociation AUTO. */
  {
    srv->bound_http_port = 9099U;
    srv->bound_firestore_port = 8080U;
    srv->bound_functions_port = 5001U;
    srv->bound_storage_port = 9199U;
    srv->bound_product_port[FEMU_PRODUCT_DATABASE] = 9000U;
    strcpy(srv->bind_hosts.auth, "127.0.0.1");
    strcpy(srv->bind_hosts.firestore, "127.0.0.1");
    strcpy(srv->bind_hosts.functions, "127.0.0.1");
    strcpy(srv->bind_hosts.storage, "127.0.0.1");
    strcpy(srv->bind_hosts.database, "127.0.0.1");

    cov_hr_set_hosting_config(srv, "{\"appAssociation\":\"AUTO\"}", &cfg_arena, &cfg_val, &site);
    cov_hr_hosting_exchange_ex(srv, "GET", "/__/firebase/init.js", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "var endpoints=null;"));

    cov_hr_hosting_exchange_ex(srv, "GET", "/__/firebase/init.js?foo=1&useEmulator=true", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "\"firestore\"") && strstr(resp, "\"auth\""));

    srv->auth_disabled = true;
    cov_hr_hosting_exchange_ex(srv, "GET", "/__/firebase/init.js?useEmulator=true", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strstr(resp, "\"auth\""));
    srv->auth_disabled = false;

    cov_hr_hosting_exchange_ex(srv, "GET", "/__/firebase/10.0.0/firebase-app.js", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 503 && strstr(resp, "node_modules/firebase"));
    h.project_dir = tmp;
    CHECK(mkdirat(root, "node_modules", 0700) == 0);
    CHECK(mkdirat(root, "node_modules/firebase", 0700) == 0);
    cov_hr_write_text_at(root, "node_modules/firebase/firebase-app-compat.js", "localSDK()");
    cov_hr_write_text_at(root, "node_modules/firebase/firebase--compat.js", "emptyName()");
    cov_hr_write_text_at(root, "node_modules/firebase/firebase-auth.js", "modularSDK()");
    CHECK(symlinkat("firebase-app-compat.js", root, "node_modules/firebase/firebase-link-compat.js") == 0);
    CHECK(symlinkat("firebase-app-compat.js", root, "node_modules/firebase/firebase-link.js") == 0);
    CHECK(hosting_sdk_notice(false, false));
    CHECK(!hosting_sdk_notice(false, true));
    CHECK(!hosting_sdk_notice(true, false));
    CHECK(!hosting_sdk_notice(true, true));
    CHECK(!h.sdk_version_noted);
    for (int linked = 0; linked < 2; ++linked) {
      if (linked) {
        cov_hr_write_text_at(root, "node_modules/firebase/package.json", "{\"version\":\"12.3.4\"}");
        CHECK(renameat(root, "node_modules/firebase", root, "package") == 0);
        CHECK(symlinkat("../package", root, "node_modules/firebase") == 0);
      }
      cov_hr_hosting_exchange_ex(srv, "GET", "/__/firebase/10.0.0/firebase-app-compat.js", NULL, 0U, true, resp, sizeof(resp));
      CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "application/javascript; charset=utf-8") && strstr(resp, "localSDK()"));
      CHECK(h.sdk_version_noted);
      CHECK(strstr(resp, "X-Fireemu-Sdk-Source: local-node-modules") != NULL);
      CHECK((strstr(resp, "X-Fireemu-Sdk-Version: 12.3.4") != NULL) == (linked != 0));
      const char *unsupported[] = {"firebase-auth.js", "firebase--compat.js", "firebase-link.js", "firebase-link-compat.js", "firebase-missing-compat.js"};
      for (size_t i = 0; i < sizeof(unsupported)/sizeof(*unsupported); ++i) {
        char url[128];
        snprintf(url, sizeof url, "/__/firebase/10/%.90s", unsupported[i]);
        cov_hr_hosting_exchange_ex(srv, "GET", url, NULL, 0U, true, resp, sizeof(resp));
        CHECK(cov_hr_hosting_status(resp) == 503 && strstr(resp, "firebase-*-compat.js") && strstr(resp, "bundler"));
      }
    }
    const char *bad[] = {"/__/firebase/../firebase-app-compat.js", "/__/firebase/10/sub/firebase-app-compat.js",
                         "/__/firebase/10/%2ffirebase-app-compat.js"};
    for (size_t i = 0; i < sizeof(bad)/sizeof(*bad); ++i) {
      cov_hr_hosting_exchange_ex(srv, "GET", bad[i], NULL, 0U, true, resp, sizeof(resp));
      CHECK(cov_hr_hosting_status(resp) != 200 && !strstr(resp, "localSDK()"));
    }
    CHECK(unlinkat(root, "node_modules/firebase", 0) == 0);
    CHECK(unlinkat(root, "package/package.json", 0) == 0);
    CHECK(unlinkat(root, "package/firebase-link.js", 0) == 0);
    CHECK(unlinkat(root, "package/firebase-link-compat.js", 0) == 0);
    CHECK(unlinkat(root, "package/firebase-app-compat.js", 0) == 0);
    CHECK(unlinkat(root, "package/firebase--compat.js", 0) == 0);
    CHECK(unlinkat(root, "package/firebase-auth.js", 0) == 0);
    CHECK(unlinkat(root, "package", AT_REMOVEDIR) == 0);
    CHECK(unlinkat(root, "node_modules", AT_REMOVEDIR) == 0);

    cov_hr_hosting_exchange_ex(srv, "GET", "/__/auth/handler", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
    cov_hr_hosting_exchange_ex(srv, "GET", "/.well-known/apple-app-site-association", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);

    srv->services.profile.kind = FEMU_PROFILE_STRICT;
    femu_profile_set_production_exact(&srv->services.profile, true);
    cov_hr_hosting_exchange_ex(srv, "GET", "/__/firebase/init.json", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "Cache-Control: max-age=3600"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/__/firebase/init.js", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "text/javascript; charset=utf-8"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/__/auth/handler", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "Authentication handler"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/.well-known/assetlinks.json", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "[]"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/.well-known/apple-app-site-association", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(cov_hr_hosting_body(resp), "applinks"));
    femu_profile_set_production_exact(&srv->services.profile, false);
    srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  }

  cov_hr_hosting_server_free(srv, &h);
  femu_arena_destroy(&cfg_arena);

  CHECK(unlinkat(root, "404.html", 0) == 0);
  CHECK(unlinkat(root, "dir/index.html", 0) == 0);
  CHECK(unlinkat(root, "dir", AT_REMOVEDIR) == 0);
  CHECK(unlinkat(root, "about.html", 0) == 0);
  CHECK(unlinkat(root, "index.html", 0) == 0);
  close(root);
  CHECK(rmdir(tmp) == 0);
}

/* --- Suite 3: Hosting files, Range/If-Range, ETags, MIME normalization, default 404, dot-segments, i18n --- */

static FEMU_TEST_NOINLINE void test_cov_hosting_rc_hosting_files_and_i18n(void) {
  char tmp[4096];
  cov_hr_make_tmpdir(tmp, sizeof(tmp));
  int root = open(tmp, O_RDONLY | O_DIRECTORY);
  CHECK(root >= 0);

  cov_hr_write_text_at(root, "app.js", "console.log(1);");
  cov_hr_write_text_at(root, "icon.ico", "ico");
  cov_hr_write_text_at(root, "data.json", "{\"a\":1}");
  cov_hr_write_text_at(root, "blob.zzunknown", "plain-bytes");
  cov_hr_write_text_at(root, "packed.br", "br-bytes");
  cov_hr_write_text_at(root, "empty.txt", "");
  cov_hr_write_text_at(root, "firebase-debug.log", "secret");
  cov_hr_write_text_at(root, "abs-ignore.txt", "ignored");
  cov_hr_write_text_at(root, "ok.txt", "0123456789");
  cov_hr_write_text_at(root, "tiny.txt", "ab");
  CHECK(mkdirat(root, "loc", 0700) == 0);
  CHECK(mkdirat(root, "loc/fr_CA", 0700) == 0);
  CHECK(mkdirat(root, "loc/fr_ALL", 0700) == 0);
  CHECK(mkdirat(root, "loc/ALL_JP", 0700) == 0);
  CHECK(mkdirat(root, "loc/de", 0700) == 0);
  cov_hr_write_text_at(root, "loc/fr_CA/g.txt", "fr-ca");
  cov_hr_write_text_at(root, "loc/fr_ALL/g.txt", "fr-all");
  cov_hr_write_text_at(root, "loc/ALL_JP/g.txt", "all-jp");
  cov_hr_write_text_at(root, "loc/de/g.txt", "de-only");
  cov_hr_write_text_at(root, "g.txt", "fallback");

  femu_arena_t cfg_arena;
  CHECK(femu_arena_init(&cfg_arena, 16384U));
  femu_json_val_t cfg_val;
  struct femu_hosting h;
  struct femu_site site;
  const char *cfg =
      "{\"ignore\":[\"/cov-root/abs-ignore.txt\",123],"
      "\"i18n\":{\"root\":\"loc\"},"
      "\"rewrites\":[{\"source\":\"/rw\",\"destination\":\"/ok.txt\"}]}";
  femu_server_t *srv = cov_hr_hosting_server_new(root, cfg, &cfg_arena, &cfg_val, &h, &site);
  char resp[16384];

  /* Emulator default 404 HTML escaping + Connection: close + non-strict Vary + rewritten 304. */
  {
    cov_hr_hosting_exchange_ex(srv, "GET", "/no-such-<x>&\"y\"'z", NULL, 0U, false, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
    CHECK(strstr(resp, "Connection: close\r\n"));
    CHECK(strstr(resp, "&lt;x&gt;&amp;&quot;y&quot;&#39;z"));

    cov_hr_hosting_exchange_ex(srv, "GET", "/ok.txt", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "Vary: Accept-Encoding"));

    /* Extract ETag and verify emulator rewritten 304. */
    const char *ep = strstr(resp, "ETag: ");
    CHECK(ep != NULL);
    ep += 6;
    char etag[128];
    size_t elen = strcspn(ep, "\r\n");
    CHECK(elen > 0U && elen < sizeof(etag));
    memcpy(etag, ep, elen);
    etag[elen] = '\0';

    femu_http_header_t inm = {femu_slice_from_cstr("if-none-match"), femu_slice_from_cstr(etag)};
    cov_hr_hosting_exchange_ex(srv, "GET", "/rw", &inm, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 304);
  }

  /* Ignore rules: default firebase-debug.log, absolute ignore path, colon path rejection. */
  {
    cov_hr_hosting_exchange_ex(srv, "GET", "/firebase-debug.log", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
    cov_hr_hosting_exchange_ex(srv, "GET", "/abs-ignore.txt", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
    cov_hr_hosting_exchange_ex(srv, "GET", "/a:b", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);
  }

  /* Strict mode: MIME normalization, production_exact Cache-Control, If-Range, weak ETag list,
   * incompressible gzip skip, empty file 416, default 404, dot-segment redirects, invalid UTF-8, OPTIONS miss. */
  {
    srv->services.profile.kind = FEMU_PROFILE_STRICT;
    femu_profile_set_production_exact(&srv->services.profile, true);

    cov_hr_hosting_exchange_ex(srv, "GET", "/app.js", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "text/javascript; charset=utf-8"));
    CHECK(strstr(resp, "Cache-Control: max-age=3600"));
    CHECK(strstr(resp, "accept-language, x-country-code"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/icon.ico", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "image/x-icon"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/data.json", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "Content-Type: application/json\r\n"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/blob.zzunknown", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "text/plain; charset=utf-8"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/packed.br", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && strstr(resp, "application/octet-stream"));

    /* Tiny file and empty file with Accept-Encoding: gzip must not emit Content-Encoding: gzip. */
    femu_http_header_t ae_gzip = {femu_slice_from_cstr("accept-encoding"), femu_slice_from_cstr("gzip")};
    cov_hr_hosting_exchange_ex(srv, "GET", "/tiny.txt", &ae_gzip, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strstr(resp, "Content-Encoding: gzip"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/empty.txt", &ae_gzip, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strstr(resp, "Content-Encoding: gzip"));

    /* Range on empty file -> 416. */
    femu_http_header_t r0 = {femu_slice_from_cstr("range"), femu_slice_from_cstr("bytes=0-0")};
    cov_hr_hosting_exchange_ex(srv, "GET", "/empty.txt", &r0, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 416 && strstr(resp, "Content-Range: bytes */0"));

    /* Set deterministic mtime on ok.txt for If-Range tests. */
    const struct timespec ts[2] = {{1700000000, 0}, {1700000000, 0}};
    CHECK(utimensat(root, "ok.txt", ts, 0) == 0);
    cov_hr_hosting_exchange_ex(srv, "GET", "/ok.txt", NULL, 0U, true, resp, sizeof(resp));
    const char *ep = strstr(resp, "ETag: ");
    CHECK(ep != NULL);
    ep += 6;
    char etag[128];
    size_t elen = strcspn(ep, "\r\n");
    memcpy(etag, ep, elen);
    etag[elen] = '\0';

    /* Weak ETag in comma-separated list -> 304 without Content-Length. */
    char list[256];
    snprintf(list, sizeof(list), "\"other\", W/%s", etag);
    femu_http_header_t inm = {femu_slice_from_cstr("if-none-match"), femu_slice_from_cstr(list)};
    cov_hr_hosting_exchange_ex(srv, "GET", "/ok.txt", &inm, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 304 && !strstr(resp, "Content-Length:"));

    /* If-Range matching ETag -> 206; mismatching ETag -> 200; matching date -> 206; bad date -> 200. */
    femu_http_header_t ir_hdrs[2] = {
      {femu_slice_from_cstr("range"), femu_slice_from_cstr("bytes=2-4")},
      {femu_slice_from_cstr("if-range"), femu_slice_from_cstr(etag)}
    };
    cov_hr_hosting_exchange_ex(srv, "GET", "/ok.txt", ir_hdrs, 2U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 206 && !strcmp(cov_hr_hosting_body(resp), "234"));

    ir_hdrs[1].value = femu_slice_from_cstr("\"wrong\"");
    cov_hr_hosting_exchange_ex(srv, "GET", "/ok.txt", ir_hdrs, 2U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "0123456789"));

    const char *lp = strstr(resp, "Last-Modified: ");
    CHECK(lp != NULL);
    lp += 15;
    char lm[64];
    size_t llen = strcspn(lp, "\r\n");
    memcpy(lm, lp, llen);
    lm[llen] = '\0';
    ir_hdrs[1].value = femu_slice_from_cstr(lm);
    cov_hr_hosting_exchange_ex(srv, "GET", "/ok.txt", ir_hdrs, 2U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 206);

    ir_hdrs[1].value = femu_slice_from_cstr("Wed, 01 Jan 2020 00:00:00 GMT");
    cov_hr_hosting_exchange_ex(srv, "GET", "/ok.txt", ir_hdrs, 2U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200);

    /* Strict default 404 page and OPTIONS miss. */
    cov_hr_hosting_exchange_ex(srv, "GET", "/absent", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404 && strstr(resp, "404 Not Found"));
    cov_hr_hosting_exchange_ex(srv, "OPTIONS", "/absent", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 404);

    /* Dot-segment redirect with/without query and bad Host header. */
    femu_http_header_t host_ok = {femu_slice_from_cstr("host"), femu_slice_from_cstr("localhost:5000")};
    cov_hr_hosting_exchange_ex(srv, "GET", "/a/./b/../c", &host_ok, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 302 && strstr(resp, "Location: http://localhost:5000/a/c\r\n"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/a/./b?x=1", &host_ok, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 302 && strstr(resp, "Location: http://localhost:5000/a/b?x=1\r\n"));
    cov_hr_hosting_exchange_ex(srv, "GET", "/a/./b?", &host_ok, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 302 && strstr(resp, "Location: http://localhost:5000/a/b?\r\n"));
    femu_http_header_t host_bad = {femu_slice_from_cstr("host"), femu_slice_from_cstr("bad host")};
    cov_hr_hosting_exchange_ex(srv, "GET", "/a/./b", &host_bad, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 400);

    /* Invalid UTF-8 after percent decoding -> 400. */
    cov_hr_hosting_exchange_ex(srv, "GET", "/%ff%fe", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 400);

    femu_profile_set_production_exact(&srv->services.profile, false);
    srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  }

  /* i18n lookup paths: cookies, x-country-code, lang_country, lang_ALL, ALL_country, lang, fallback, empty root. */
  {
    femu_http_header_t hdrs[2];
    hdrs[0] = (femu_http_header_t){femu_slice_from_cstr("accept-language"), femu_slice_from_cstr("fr-FR,de;q=0.5")};
    hdrs[1] = (femu_http_header_t){femu_slice_from_cstr("x-country-code"), femu_slice_from_cstr("CA")};
    cov_hr_hosting_exchange_ex(srv, "GET", "/g.txt", hdrs, 2U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "fr-ca"));

    /* Exhaustive PICT rows for the two independently resolved settings. */
    srv->services.profile.kind = FEMU_PROFILE_STRICT;
    for (unsigned i = 0; i < 8; ++i) {
      femu_profile_set_production_exact(&srv->services.profile, (i & 4U) != 0);
      srv->services.profile.hosting_cache_control_production = (i & 2U) != 0;
      srv->services.profile.hosting_client_country_ignored = (i & 1U) != 0;
      cov_hr_hosting_exchange_ex(srv, "GET", "/g.txt", hdrs, 2U, true, resp, sizeof(resp));
      CHECK(!strcmp(cov_hr_hosting_body(resp), (i & 1U) ? "fr-all" : "fr-ca"));
      CHECK((strstr(resp, "Cache-Control: max-age=3600") != NULL) == ((i & 2U) != 0));
      femu_http_header_t conditional = {femu_slice_from_cstr("if-none-match"), femu_slice_from_cstr("*")};
      const char *paths[] = {"/ok.txt", "/__/firebase/init.json", "/missing-r2"};
      const int statuses[] = {304, 200, 404};
      for (size_t k = 0; k < 3U; ++k) {
        cov_hr_hosting_exchange_ex(srv, "GET", paths[k], &conditional, k == 0U, true, resp, sizeof(resp));
        CHECK(cov_hr_hosting_status(resp) == statuses[k]);
        CHECK((strstr(resp, "Cache-Control: max-age=3600") != NULL) == ((i & 2U) != 0));
      }
    }
    femu_profile_set_production_exact(&srv->services.profile, false);
    srv->services.profile.kind = FEMU_PROFILE_EMULATOR;

    hdrs[1].value = femu_slice_from_cstr("ZZ");
    cov_hr_hosting_exchange_ex(srv, "GET", "/g.txt", hdrs, 2U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "fr-all"));

    hdrs[0].value = femu_slice_from_cstr("es");
    hdrs[1].value = femu_slice_from_cstr("JP");
    cov_hr_hosting_exchange_ex(srv, "GET", "/g.txt", hdrs, 2U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "all-jp"));

    hdrs[0] = (femu_http_header_t){femu_slice_from_cstr("cookie"),
        femu_slice_from_cstr("firebase-language-override=de; firebase-country-override=ZZ")};
    cov_hr_hosting_exchange_ex(srv, "GET", "/g.txt", hdrs, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "de-only"));

    hdrs[0].value = femu_slice_from_cstr("pt-BR");
    cov_hr_hosting_exchange_ex(srv, "GET", "/g.txt", hdrs, 1U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "fallback"));

    cov_hr_set_hosting_config(srv, "{\"i18n\":{\"root\":\"\"}}", &cfg_arena, &cfg_val, &site);
    cov_hr_hosting_exchange_ex(srv, "GET", "/g.txt", NULL, 0U, true, resp, sizeof(resp));
    CHECK(cov_hr_hosting_status(resp) == 200 && !strcmp(cov_hr_hosting_body(resp), "fallback"));
  }

  cov_hr_hosting_server_free(srv, &h);
  femu_arena_destroy(&cfg_arena);

  CHECK(unlinkat(root, "g.txt", 0) == 0);
  CHECK(unlinkat(root, "loc/de/g.txt", 0) == 0);
  CHECK(unlinkat(root, "loc/ALL_JP/g.txt", 0) == 0);
  CHECK(unlinkat(root, "loc/fr_ALL/g.txt", 0) == 0);
  CHECK(unlinkat(root, "loc/fr_CA/g.txt", 0) == 0);
  CHECK(unlinkat(root, "loc/de", AT_REMOVEDIR) == 0);
  CHECK(unlinkat(root, "loc/ALL_JP", AT_REMOVEDIR) == 0);
  CHECK(unlinkat(root, "loc/fr_ALL", AT_REMOVEDIR) == 0);
  CHECK(unlinkat(root, "loc/fr_CA", AT_REMOVEDIR) == 0);
  CHECK(unlinkat(root, "loc", AT_REMOVEDIR) == 0);
  CHECK(unlinkat(root, "tiny.txt", 0) == 0);
  CHECK(unlinkat(root, "ok.txt", 0) == 0);
  CHECK(unlinkat(root, "abs-ignore.txt", 0) == 0);
  CHECK(unlinkat(root, "firebase-debug.log", 0) == 0);
  CHECK(unlinkat(root, "empty.txt", 0) == 0);
  CHECK(unlinkat(root, "packed.br", 0) == 0);
  CHECK(unlinkat(root, "blob.zzunknown", 0) == 0);
  CHECK(unlinkat(root, "data.json", 0) == 0);
  CHECK(unlinkat(root, "icon.ico", 0) == 0);
  CHECK(unlinkat(root, "app.js", 0) == 0);
  close(root);
  CHECK(rmdir(tmp) == 0);
}

/* --- Suite 4: Remote Config dispatch, auth, errors, etags, rollback, downloadDefaults --- */

static FEMU_TEST_NOINLINE void test_cov_hosting_rc_rc_dispatch_and_admin(void) {
  femu_server_t *srv = cov_hr_rc_server_new();
  femu_rc_reply_t reply;
  const char *base = "/v1/projects/rc-cov/remoteConfig";
  const char *server_base = "/v1/projects/rc-cov/namespaces/firebase-server/remoteConfig";

  /* Non-matching paths return false. */
  CHECK(!cov_hr_rc_call(srv, "GET", "/v1/other", "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(!cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov", "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(!cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/namespaces/firebase", "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(!cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/unknown", "", NULL, 0U, NULL, 0U, true, false, &reply));
  /* UI cannot call client fetch route. */
  CHECK(!cov_hr_rc_call(srv, "POST", "/v1/projects/rc-cov/namespaces/firebase:fetch", "", NULL, 0U, NULL, 0U, true, true, &reply));

  /* Auth checks: bare unauthorized GET -> CREDENTIALS_MISSING; other unauthorized -> denied; dup Authorization -> 401. */
  CHECK(cov_hr_rc_call(srv, "GET", base, "", NULL, 0U, NULL, 0U, false, false, &reply));
  CHECK(reply.status == 401 && cov_hr_rc_has(&reply, "CREDENTIALS_MISSING"));
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", NULL, 0U, NULL, 0U, false, false, &reply));
  CHECK(reply.status == 401 && cov_hr_rc_has(&reply, "local control capability"));
  femu_http_header_t dup_auth[2] = {
    {femu_slice_from_cstr("authorization"), femu_slice_from_cstr("Bearer a")},
    {femu_slice_from_cstr("authorization"), femu_slice_from_cstr("Bearer b")}
  };
  CHECK(cov_hr_rc_call(srv, "GET", base, "", NULL, 0U, dup_auth, 2U, true, false, &reply));
  CHECK(reply.status == 401 && cov_hr_rc_has(&reply, "local control capability"));

  /* Project mismatch and numeric alias rules. */
  femu_profile_project_number_t pn = {.project = femu_slice_from_cstr("rc-cov"), .number = 777000ULL};
  srv->services.profile.auth_project_numbers = &pn;
  srv->services.profile.auth_project_number_count = 1U;
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/wrong/remoteConfig", "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 404 && reply.project_mismatch);
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/777000/remoteConfig", "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200);
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/777000/remoteConfig", "versionNumber=1", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 404 && reply.project_mismatch);

  /* Body too large (413) for admin and client, duplicate If-Match (400), invalid namespace (400). */
  uint8_t *big = (uint8_t *)calloc(1U, 4194305U);
  CHECK(big != NULL);
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", big, 4194305U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 413 && cov_hr_rc_has(&reply, "local body bound"));
  CHECK(cov_hr_rc_call(srv, "POST", "/v1/projects/rc-cov/namespaces/firebase:fetch", "", big, 262145U, NULL, 0U, false, false, &reply));
  CHECK(reply.status == 413 && cov_hr_rc_has(&reply, "exceeds the size limit"));
  memset(big, ' ', 4194304U);
  memcpy(big, "{}", 2U);
  femu_http_header_t force = {femu_slice_from_cstr("if-match"), femu_slice_from_cstr("*")};
  CHECK(cov_hr_rc_call(srv, "PUT", base, "validateOnly=true", big, 4194304U, &force, 1U, true, false, &reply));
  CHECK(reply.status == 200);
  free(big);

  femu_http_header_t dup_im[2] = {
    {femu_slice_from_cstr("if-match"), femu_slice_from_cstr("*")},
    {femu_slice_from_cstr("If-Match"), femu_slice_from_cstr("*")}
  };
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", NULL, 0U, dup_im, 2U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Duplicate If-Match"));
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/namespaces/other/remoteConfig", "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "template_id field value other unrecognized"));

  /* 405 Method Not Allowed and unsupported query params. */
  CHECK(cov_hr_rc_call(srv, "DELETE", base, "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 405);
  CHECK(cov_hr_rc_call(srv, "GET", base, "pageSize=1", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Unsupported or duplicate"));

  /* GET versionNumber errors. */
  CHECK(cov_hr_rc_call(srv, "GET", base, "versionNumber=abc", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "TYPE_INT64"));
  CHECK(cov_hr_rc_call(srv, "GET", base, "versionNumber=-9223372036854775809", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid version number"));
  CHECK(cov_hr_rc_call(srv, "GET", base, "versionNumber=-1", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200);

  /* PUT validation errors: bad validateOnly, invalid JSON, missing If-Match, stale ETags. */
  femu_http_header_t im_star = {femu_slice_from_cstr("if-match"), femu_slice_from_cstr("*")};
  CHECK(cov_hr_rc_call(srv, "PUT", base, "validateOnly=maybe", (const uint8_t *)"{}", 2U, &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "validateOnly must be a boolean"));
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)"{bad", 4U, &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid JSON payload"));
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)"{}", 2U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "No If-Match header"));

  /* Stale ETag with matching project number format reports VERSION_MISMATCH expected/found. */
  femu_http_header_t im_ver = {femu_slice_from_cstr("if-match"), femu_slice_from_cstr("etag-777000-99")};
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)"{}", 2U, &im_ver, 1U, true, false, &reply));
  CHECK(reply.status == 412 && cov_hr_rc_has(&reply, "Expected version 99, found 0"));
  femu_http_header_t im_bad = {femu_slice_from_cstr("if-match"), femu_slice_from_cstr("bad-tag")};
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)"{}", 2U, &im_bad, 1U, true, false, &reply));
  CHECK(reply.status == 412 && cov_hr_rc_has(&reply, "not of the format"));
  CHECK(cov_hr_rc_call(srv, "PUT", server_base, "", (const uint8_t *)"{}", 2U, &im_bad, 1U, true, false, &reply));
  CHECK(reply.status == 412 && cov_hr_rc_has(&reply, "ETag does not match"));

  /* Write template with description, updateUser, parameter without defaultValue,
   * PARAMETER_VALUE_TYPE_UNSPECIFIED, parameterGroups with description, and remote_generation. */
  strcpy(srv->services.profile.remote_update_user[0], "dev@example.com");
  strcpy(srv->services.profile.remote_update_user[1], "Dev User");
  strcpy(srv->services.profile.remote_update_user[2], "https://example.com/u.png");
  srv->remote_generation = 3U;
  const char *tpl =
      "{\"version\":{\"description\":\"initial release\"},"
      "\"parameters\":{"
      "\"empty_param\":{\"valueType\":\"PARAMETER_VALUE_TYPE_UNSPECIFIED\"},"
      "\"msg\":{\"defaultValue\":{\"value\":\"a<&b\"}}"
      "},"
      "\"parameterGroups\":{\"grp\":{\"description\":\"group desc\",\"parameters\":{"
      "\"gkey\":{\"defaultValue\":{\"value\":\"\"}}"
      "}}}}";
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)tpl, strlen(tpl), &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200);
  CHECK(cov_hr_rc_has(&reply, "FORCED_UPDATE"));
  CHECK(cov_hr_rc_has(&reply, "initial release"));
  CHECK(cov_hr_rc_has(&reply, "dev@example.com"));
  CHECK(!cov_hr_rc_has(&reply, "Dev User"));
  CHECK(cov_hr_rc_has(&reply, "group desc"));
  CHECK(cov_hr_rc_has(&reply, "\"value\": \"\""));
  CHECK(cov_hr_rc_has(&reply, "-g3") || strstr((const char *)reply.tag.ptr, "-g3") != NULL);
  femu_slice_t put_tag = reply.tag;

  /* listVersions includes the full updateUser profile (name and imageUrl). */
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/remoteConfig:listVersions", "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "Dev User") && cov_hr_rc_has(&reply, "https://example.com/u.png"));

  /* Incremental update with exact ETag produces INCREMENTAL_UPDATE. */
  femu_http_header_t im_exact = {femu_slice_from_cstr("if-match"), put_tag};
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)tpl, strlen(tpl), &im_exact, 1U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "INCREMENTAL_UPDATE"));

  /* downloadDefaults: unspecified, invalid enum, JSON, XML (with empty <value/>), PLIST (plain & CDATA). */
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/remoteConfig:downloadDefaults", "format=FORMAT_UNSPECIFIED", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "unspecified or unrecognized"));
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/remoteConfig:downloadDefaults", "format=BOGUS", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "fieldViolations"));
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/remoteConfig:downloadDefaults", "format=JSON", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "\"msg\"") && cov_hr_rc_has(&reply, "a\\u003c\\u0026b"));
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/remoteConfig:downloadDefaults", "format=XML", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "<value/>") && cov_hr_rc_has(&reply, "a&lt;&amp;b"));
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/remoteConfig:downloadDefaults", "format=PLIST", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "<![CDATA[a<&b]]>"));

  /* downloadDefaults on empty store returns empty body. */
  CHECK(cov_hr_rc_call(srv, "GET", "/v1/projects/rc-cov/namespaces/firebase-server/remoteConfig:downloadDefaults", "format=JSON", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && reply.body.len == 0U);

  CHECK(cov_hr_rc_call(srv, "POST", "/v1/projects/rc-cov/remoteConfig:rollback", "versionNumber=1", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "Rollback to version 1"));
  /* Rollback error paths and string version_number. */
  const char *rb_path = "/v1/projects/rc-cov/remoteConfig:rollback";
  CHECK(cov_hr_rc_call(srv, "POST", rb_path, "version_number=1", (const uint8_t *)"{}", 2U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "Rollback to version 1"));
  CHECK(cov_hr_rc_call(srv, "POST", rb_path, "versionNumber=1", (const uint8_t *)"{\"versionNumber\":2}", 19U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400);
  const char *invalid_versions[] = {"versionNumber=", "versionNumber=bad", "versionNumber=0"};
  for (size_t i = 0; i < 3U; ++i) {
    CHECK(cov_hr_rc_call(srv, "POST", rb_path, invalid_versions[i], NULL, 0U, NULL, 0U, true, false, &reply));
    CHECK(reply.status == (i == 2U ? 404 : 400));
  }
  CHECK(cov_hr_rc_call(srv, "POST", rb_path, "", (const uint8_t *)"{bad", 4U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400);
  CHECK(cov_hr_rc_call(srv, "POST", rb_path, "", (const uint8_t *)"{}", 2U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400);
  CHECK(cov_hr_rc_call(srv, "POST", rb_path, "", (const uint8_t *)"{\"versionNumber\":-1}", 20U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400);
  CHECK(cov_hr_rc_call(srv, "POST", rb_path, "", (const uint8_t *)"{\"version_number\":\"abc\"}", 24U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid rollback version"));
  CHECK(cov_hr_rc_call(srv, "POST", rb_path, "", (const uint8_t *)"{\"version_number\":\"1\"}", 22U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "ROLLBACK") && cov_hr_rc_has(&reply, "Rollback to version 1"));
  CHECK(cov_hr_rc_call(srv, "POST", "/v1/projects/rc-cov/namespaces/firebase-server/remoteConfig:rollback", "", (const uint8_t *)"{\"versionNumber\":1}", 19U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 404 && cov_hr_rc_has(&reply, "Remote Config template version not found"));

  srv->services.profile.auth_project_numbers = NULL;
  srv->services.profile.auth_project_number_count = 0U;
  cov_hr_rc_server_free(srv);
}

/* A method without an RPC gets the front end's 404 page under strict, before any credential is read (production, 2026-12-23). */
static FEMU_TEST_NOINLINE void test_cov_hosting_rc_remote_config_no_rpc(void) {
  static const struct { const char *method, *path; } cases[] = {
      {"DELETE", "/v1/projects/rc-cov/remoteConfig"},
      {"POST", "/v1/projects/rc-cov/remoteConfig"},
      {"PUT", "/v1/projects/rc-cov/remoteConfig:listVersions"},
      {"GET", "/v1/projects/rc-cov/remoteConfig:rollback"},
      {"POST", "/v1/projects/rc-cov/namespaces/firebase-server/serverRemoteConfig"},
  };
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t *srv = cov_hr_rc_server_new();
    if (strict) femu_profile_set(&srv->services.profile, FEMU_PROFILE_STRICT);
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
      for (int authorized = 0; authorized < 2; authorized++) {
        femu_rc_reply_t reply;
        CHECK(cov_hr_rc_call(srv, cases[i].method, cases[i].path, "", NULL, 0U, NULL, 0U, authorized != 0, false, &reply));
        if (strict) {
          CHECK(reply.status == 404 && cov_hr_rc_has(&reply, "<title>Error 404 (Not Found)</title>") && strcmp(reply.type, "text/html; charset=UTF-8") == 0);
        } else {
          CHECK(reply.status == (authorized ? 405 : 401) && !cov_hr_rc_has(&reply, "<title>Error 404 (Not Found)</title>"));
        }
      }
    }
    /* The Emulator UI's own route is not production's. */
    femu_rc_reply_t ui;
    CHECK(cov_hr_rc_call(srv, "DELETE", cases[0].path, "", NULL, 0U, NULL, 0U, true, true, &ui));
    CHECK(ui.status == 405);
    cov_hr_rc_server_free(srv);
  }
}

/* --- Suite 5: Remote Config fetch, native JSON5 gzip, streamFetchInvalidations, wire, preflight --- */

static FEMU_TEST_NOINLINE void test_cov_hosting_rc_rc_fetch_stream_and_wire(void) {
  femu_server_t *srv = cov_hr_rc_server_new();
  femu_rc_reply_t reply;
  const char *base = "/v1/projects/rc-cov/remoteConfig";
  const char *fetch_path = "/v1/projects/rc-cov/namespaces/firebase:fetch";
  const char *stream_path = "/v1/projects/rc-cov/namespaces/firebase:streamFetchInvalidations";

  /* Preflight edge cases. */
  {
    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    req.path_raw = femu_slice_from_cstr("/v1/other");
    CHECK(!femu_rc_is_client_preflight(srv, &req));
    req.path_raw = femu_slice_from_cstr("/v1/projects/rc-cov");
    CHECK(!femu_rc_is_client_preflight(srv, &req));
  }

  /* NO_TEMPLATE when store is empty. */
  CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", (const uint8_t *)"{}", 2U, NULL, 0U, false, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "NO_TEMPLATE"));

  /* Publish template with conditional value, useInAppDefault, and regular parameter. */
  femu_http_header_t im_star = {femu_slice_from_cstr("if-match"), femu_slice_from_cstr("*")};
  const char *tpl =
      "{\"conditions\":[{\"name\":\"c1\",\"expression\":\"app.customSignal['env'].exactlyMatches(['prod'])\"}],"
      "\"parameters\":{"
      "\"keep\":{\"defaultValue\":{\"value\":\"base\"},\"conditionalValues\":{\"c1\":{\"value\":\"prod-val\"}}},"
      "\"skip\":{\"defaultValue\":{\"useInAppDefault\":true}}"
      "}}";
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)tpl, strlen(tpl), &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200);

  /* Native Android app_id emits appName; useInAppDefault param omitted; non-object JSON rejected. */
  const char *android_req =
      "{\"app_id\":\"1:123:android:abc\",\"package_name\":\"com.example.app\","
      "\"custom_signals\":{\"env\":\"prod\"},\"app_instance_id\":\"inst1\"}";
  CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", (const uint8_t *)android_req, strlen(android_req), NULL, 0U, false, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "prod-val") && cov_hr_rc_has(&reply, "\"appName\": \"com.example.app\""));
  CHECK(!cov_hr_rc_has(&reply, "\"skip\""));

  CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", (const uint8_t *)"[]", 2U, NULL, 0U, false, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid JSON payload"));

  /* Content-Encoding: identity, unsupported br, duplicate encoding, and RC_BODY_WEB legacy plaintext. */
  femu_http_header_t ce_id = {femu_slice_from_cstr("content-encoding"), femu_slice_from_cstr("identity")};
  CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", (const uint8_t *)"{}", 2U, &ce_id, 1U, false, false, &reply));
  CHECK(reply.status == 200);

  femu_http_header_t ce_br = {femu_slice_from_cstr("content-encoding"), femu_slice_from_cstr("br")};
  CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", (const uint8_t *)"{}", 2U, &ce_br, 1U, false, false, &reply));
  CHECK(reply.status == 400);

  femu_http_header_t ce_gz = {femu_slice_from_cstr("content-encoding"), femu_slice_from_cstr("gzip")};
  const char *web_ok = "{\"app_id\":\"1:123:web:abc\",\"sdk_version\":\"1.0\",\"app_instance_id\":\"i1\"}";
  CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", (const uint8_t *)web_ok, strlen(web_ok), &ce_gz, 1U, false, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "\"keep\": \"base\""));
  const char *web_bad = "{\"app_id\":\"1:123:web:abc\",\"appId\":\"1:123:web:abc\",\"sdk_version\":\"1.0\",\"app_instance_id\":\"i1\"}";
  CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", (const uint8_t *)web_bad, strlen(web_bad), &ce_gz, 1U, false, false, &reply));
  CHECK(reply.status == 400);

  /* Gzipped JSON5 native payloads covering escapes, trailing commas, hex, Infinity/NaN, floats, unicode. */
  const char *json5_cases[] = {
    "{customSignals:{env:'prod',s:'a\\x41\\v\\0\\n\\a\\\n\\\r\n\\'',},arr:[1,2,],}",
    "{customSignals:{env:'prod',n1:Infinity,n2:-Infinity,n3:+NaN,n4:NaN,n5:.5,n6:5.,h1:-0x0,h2:0x10000000000000000}}",
    "{\\u0063ustomSignals:{env:'prod',u:1}}"
  };
  for (size_t i = 0U; i < sizeof(json5_cases) / sizeof(json5_cases[0]); i++) {
    uint8_t gz[1024];
    size_t glen = cov_hr_gzip_compress((const uint8_t *)json5_cases[i], strlen(json5_cases[i]), gz, sizeof(gz));
    CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", gz, glen, &ce_gz, 1U, false, false, &reply));
    CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "prod-val"));
  }
  const char *json5_bad[] = {
    "{a:'unterminated",
    "{a:'\\xzz'}",
    "{a:1,,b:2}",
    "{a:0x100000000000000000000000000000000}",
    "{a:1"
  };
  for (size_t i = 0U; i < sizeof(json5_bad) / sizeof(json5_bad[0]); i++) {
    uint8_t gz[512];
    size_t glen = cov_hr_gzip_compress((const uint8_t *)json5_bad[i], strlen(json5_bad[i]), gz, sizeof(gz));
    CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", gz, glen, &ce_gz, 1U, false, false, &reply));
    CHECK(reply.status == 400);
  }

  /* Gzip payload decompressing beyond 256 KiB -> 413. */
  {
    size_t huge_len = 262200U;
    uint8_t *huge = (uint8_t *)malloc(huge_len);
    CHECK(huge != NULL);
    memset(huge, ' ', huge_len);
    huge[0] = '{';
    huge[huge_len - 1U] = '}';
    uint8_t gz[2048];
    size_t glen = cov_hr_gzip_compress(huge, huge_len, gz, sizeof(gz));
    free(huge);
    CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", gz, glen, &ce_gz, 1U, false, false, &reply));
    CHECK(reply.status == 413);
  }

  /* Concatenated gzip members (JSON object followed by trailing whitespace member). */
  {
    const char *m1 = "{\"customSignals\":{\"env\":\"prod\"}}";
    const char *m2 = "  ";
    uint8_t gz[512];
    size_t l1 = cov_hr_gzip_compress((const uint8_t *)m1, strlen(m1), gz, sizeof(gz) / 2U);
    size_t l2 = cov_hr_gzip_compress((const uint8_t *)m2, strlen(m2), gz + l1, sizeof(gz) - l1);
    CHECK(cov_hr_rc_call(srv, "POST", fetch_path, "", gz, l1 + l2, &ce_gz, 1U, false, false, &reply));
    CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "prod-val"));
  }

  /* streamFetchInvalidations: string, int64, identity invalid JSON, gzip invalid. */
  CHECK(cov_hr_rc_call(srv, "POST", stream_path, "", (const uint8_t *)"{\"lastKnownVersionNumber\":\"1\"}", 30U, NULL, 0U, false, false, &reply));
  CHECK(reply.status == 200 && reply.stream && reply.stream_sent == 1U);
  CHECK(cov_hr_rc_call(srv, "POST", stream_path, "", (const uint8_t *)"{\"lastKnownVersionNumber\":0}", 28U, NULL, 0U, false, false, &reply));
  CHECK(reply.status == 200 && reply.stream);
  CHECK(cov_hr_rc_call(srv, "POST", stream_path, "", (const uint8_t *)"{bad", 4U, &ce_id, 1U, false, false, &reply));
  CHECK(reply.status == 200 && reply.stream);
  CHECK(cov_hr_rc_call(srv, "POST", stream_path, "", (const uint8_t *)"{bad", 4U, &ce_gz, 1U, false, false, &reply));
  CHECK(reply.status == 400);

  /* femu_rc_wire: wildcard Accept-Encoding, empty body, reply without ETag. */
  {
    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    req.header_count = 1U;
    req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("accept-encoding"), femu_slice_from_cstr("*")};
    femu_rc_reply_t wrep = {.status = 200, .body = femu_slice_from_cstr("{}"), .tag = (femu_slice_t){0}, .client = false};
    femu_http_header_t hdrs[5];
    size_t count = 0U;
    CHECK(femu_rc_wire(&srv->scratch_arena, &req, &wrep, hdrs, &count));
    CHECK(count == 3U && rc_eq(hdrs[2].name, "Content-Encoding"));

    wrep.body = (femu_slice_t){0};
    CHECK(femu_rc_wire(&srv->scratch_arena, &req, &wrep, hdrs, &count));
    CHECK(count == 2U);
  }

  cov_hr_rc_server_free(srv);
}

/* --- Suite 6: Remote Config history, serverRemoteConfig atoms, strict validation --- */

static FEMU_TEST_NOINLINE void test_cov_hosting_rc_rc_history_server_and_strict(void) {
  femu_server_t *srv = cov_hr_rc_server_new();
  femu_rc_reply_t reply;
  const char *base = "/v1/projects/rc-cov/remoteConfig";
  const char *server_base = "/v1/projects/rc-cov/namespaces/firebase-server/remoteConfig";
  const char *list_path = "/v1/projects/rc-cov/remoteConfig:listVersions";
  const char *plane_path = "/v1/projects/rc-cov/namespaces/firebase-server/serverRemoteConfig";
  femu_http_header_t im_star = {femu_slice_from_cstr("if-match"), femu_slice_from_cstr("*")};

  /* History validation errors. */
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "pageSize=-5", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "must be non-negative"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "pageSize=0", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200);
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "pageSize=2147483648", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid page size"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "pageToken=abc", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "not properly formatted"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "pageToken=0", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid or expired page token"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "endVersionNumber=-2", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "must be at least 0"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "endVersionNumber=abc", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid end version number"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "startTime=bad", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid start_time"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "endTime=bad", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Invalid end_time"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "startTime=2026-01-02T00:00:00Z&endTime=2026-01-01T00:00:00Z", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "must be before end_time"));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "endTime=2020-01-01T00:00:00Z", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "end_time must be no earlier than"));

  /* Populate versions across timestamps and verify filtering & pagination. */
  strcpy(srv->services.profile.remote_update_user[0], "hist@example.com");
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)"{}", 2U, &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200);
  femu_vclock_init_frozen(&srv->clock, femu_i128_from_sec_nanos(1760000100LL, 0U), true);
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)"{}", 2U, &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200);
  femu_vclock_init_frozen(&srv->clock, femu_i128_from_sec_nanos(1760000200LL, 0U), true);
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)"{}", 2U, &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200);

  CHECK(cov_hr_rc_call(srv, "GET", list_path, "pageSize=1&endVersionNumber=2", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "\"versionNumber\": \"2\"") && cov_hr_rc_has(&reply, "\"nextPageToken\": \"1\""));
  CHECK(cov_hr_rc_call(srv, "GET", list_path, "endTime=2025-10-09T08:55:00Z", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "\"versionNumber\": \"1\""));

  /* serverRemoteConfig: empty template, then rich condition atoms + unstructured fallback. */
  CHECK(cov_hr_rc_call(srv, "PUT", server_base, "", (const uint8_t *)"{}", 2U, &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200);
  CHECK(cov_hr_rc_call(srv, "GET", plane_path, "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200 && cov_hr_rc_has(&reply, "isLegacy") && !cov_hr_rc_has(&reply, "parameters"));

  const char *server_tpl =
      "{\"parameters\":{\"p1\":{\"defaultValue\":{\"value\":\"1\"}}},"
      "\"parameterGroups\":{\"g1\":{\"parameters\":{\"p2\":{\"defaultValue\":{\"value\":\"2\"}}}}},"
      "\"conditions\":["
      "{\"name\":\"c_pct_seeded\",\"expression\":\"percent('seed1') between 10 and 20\"},"
      "{\"name\":\"c_pct_gt\",\"expression\":\"percent('seed2') > 50\"},"
      "{\"name\":\"c_str\",\"expression\":\"app.customSignal['k'].contains(['a','b']) && app.customSignal['k'].notContains(['c'])\"},"
      "{\"name\":\"c_re\",\"expression\":\"app.customSignal['k'].matches(['^foo'])\"},"
      "{\"name\":\"c_num\",\"expression\":\"app.customSignal['n'] < 5 && app.customSignal['n'] <= 6 && app.customSignal['n'] == 7 && app.customSignal['n'] != 8 && app.customSignal['n'] > 1\"},"
      "{\"name\":\"c_ver\",\"expression\":\"version(app.customSignal['v']) < '2.0.0' && version(app.customSignal['v']) >= '1.0.0'\"},"
      "{\"name\":\"c_unstruct\",\"expression\":\"app.customSignal['x'] == 'quoted'\"}"
      "]}";
  CHECK(cov_hr_rc_call(srv, "PUT", server_base, "", (const uint8_t *)server_tpl, strlen(server_tpl), &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200);
  CHECK(cov_hr_rc_call(srv, "GET", plane_path, "", NULL, 0U, NULL, 0U, true, false, &reply));
  CHECK(reply.status == 200);
  CHECK(cov_hr_rc_has(&reply, "BETWEEN"));
  CHECK(cov_hr_rc_has(&reply, "GREATER_THAN"));
  CHECK(cov_hr_rc_has(&reply, "STRING_CONTAINS"));
  CHECK(cov_hr_rc_has(&reply, "STRING_DOES_NOT_CONTAIN"));
  CHECK(cov_hr_rc_has(&reply, "STRING_CONTAINS_REGEX"));
  CHECK(cov_hr_rc_has(&reply, "NUMERIC_LESS_THAN"));
  CHECK(cov_hr_rc_has(&reply, "SEMANTIC_VERSION_LESS_THAN"));
  CHECK(cov_hr_rc_has(&reply, "\"condition\": {}"));

  /* Strict validation errors on both firebase-server and firebase namespaces. */
  srv->services.profile.kind = FEMU_PROFILE_STRICT;
  const struct { const char *path; const char *expr; const char *want; } strict_cases[] = {
    {server_base, "percent <= 10 || percent <= 90", "Expected exactly one term in OR"},
    {server_base, "!(percent <= 10)", "NOT condition is not allowed"},
    {server_base, "true", "ALWAYS_TRUE condition is not allowed"},
    {server_base, "false", "ALWAYS_FALSE condition is not allowed"},
    {base, "percent <= 10 || percent > 90", "Expected exactly one term in OR"},
    {base, "!(percent <= 10)", "NOT condition is not allowed"},
    {base, "foo == 1", "Was expecting one of:"},
    {base, "app.build >= 1", "Was expecting: '.'"},
    {base, "app.version.>=('1.0')", "Was expecting: '['"},
    {base, "app.firstOpenTimestamp >= ('2026-01-01T00:00:00Z')", "Was expecting one of: '\\u003c=' '\\u003e'"},
    {base, "dateTime <= dateTime('2026-01-01T00:00:00')", "Was expecting one of: '\\u003c' '\\u003e='"},
    {base, "percent between 50 and 10", "Invalid micro percent range"},
    {base, "app.version.matches(['[bad'])", "Invalid app version regex target value"},
  };
  char doc[2048];
  for (size_t i = 0U; i < sizeof(strict_cases) / sizeof(strict_cases[0]); i++) {
    snprintf(doc, sizeof(doc), "{\"conditions\":[{\"name\":\"s\",\"expression\":\"%s\"}]}", strict_cases[i].expr);
    CHECK(cov_hr_rc_call(srv, "PUT", strict_cases[i].path, "validateOnly=true", (const uint8_t *)doc, strlen(doc), &im_star, 1U, true, false, &reply));
    if (reply.status != 400 || !cov_hr_rc_has(&reply, strict_cases[i].want)) {
      fprintf(stderr, "strict_case[%zu] '%s' -> %u: %.*s\n", i, strict_cases[i].expr,
              (unsigned)reply.status, (int)reply.body.len, (const char *)reply.body.ptr);
    }
    CHECK(reply.status == 400 && cov_hr_rc_has(&reply, strict_cases[i].want));
  }

  /* Custom signal name > 250 chars. */
  {
    char long_sig[260];
    memset(long_sig, 'a', 251U);
    long_sig[251] = '\0';
    snprintf(doc, sizeof(doc), "{\"conditions\":[{\"name\":\"s\",\"expression\":\"app.customSignal['%s'] >= 1\"}]}", long_sig);
    CHECK(cov_hr_rc_call(srv, "PUT", base, "validateOnly=true", (const uint8_t *)doc, strlen(doc), &im_star, 1U, true, false, &reply));
    CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Custom signal name too long"));
  }

  /* > 50 firebase installation IDs. */
  {
    femu_sbuf_t b = {.arena = &srv->scratch_arena};
    femu_sbuf_puts(&b, "{\"conditions\":[{\"name\":\"s\",\"expression\":\"app.firebaseInstallationId in [");
    for (int i = 0; i < 51; i++) {
      if (i) femu_sbuf_puts(&b, ",");
      char item[40];
      snprintf(item, sizeof(item), "'abcdefghijklmnopqr%04d'", i);
      femu_sbuf_puts(&b, item);
    }
    femu_sbuf_puts(&b, "]\"}]}");
    femu_slice_t body;
    CHECK(femu_sbuf_finish_arena(&b, &body));
    CHECK(cov_hr_rc_call(srv, "PUT", base, "validateOnly=true", body.ptr, body.len, &im_star, 1U, true, false, &reply));
    CHECK(reply.status == 400 && cov_hr_rc_has(&reply, "Too many target firebase installation ids"));
  }

  /* Valid timezone, valid country, and valid OR / AND expressions pass strict validation. */
  const char *ok_strict =
      "{\"conditions\":["
      "{\"name\":\"tz\",\"expression\":\"dateTime < dateTime('2026-01-01T00:00:00','America/New_York')\"},"
      "{\"name\":\"ct\",\"expression\":\"device.country in ['US']\"},"
      "{\"name\":\"ch\",\"expression\":\"percent <= 10 && device.country in ['US']\"},"
      "{\"name\":\"or\",\"expression\":\"device.country in ['US'] || device.country in ['JP']\"}"
      "]}";
  CHECK(cov_hr_rc_call(srv, "PUT", base, "validateOnly=true", (const uint8_t *)ok_strict, strlen(ok_strict), &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200);

  /* A stale tag at admission is still a 412 even when the condition counts match. */
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)ok_strict, strlen(ok_strict), &im_star, 1U, true, false, &reply));
  CHECK(reply.status == 200 && reply.tag.len > 0U);
  femu_http_header_t prior = {femu_slice_from_cstr("if-match"), reply.tag};
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)ok_strict, strlen(ok_strict), &prior, 1U, true, false, &reply));
  CHECK(reply.status == 200);
  CHECK(cov_hr_rc_call(srv, "PUT", base, "", (const uint8_t *)ok_strict, strlen(ok_strict), &prior, 1U, true, false, &reply));
  CHECK(reply.status == 412);

  srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  cov_hr_rc_server_free(srv);
}

#define FEMU_TEST_SUITES_COV_HOSTING_RC(X) \
  X(test_cov_hosting_rc_hosting_config_and_helpers) \
  X(test_cov_hosting_rc_hosting_routes_and_headers) \
  X(test_cov_hosting_rc_hosting_files_and_i18n) \
  X(test_cov_hosting_rc_rc_dispatch_and_admin) \
  X(test_cov_hosting_rc_remote_config_no_rpc) \
  X(test_cov_hosting_rc_rc_fetch_stream_and_wire) \
  X(test_cov_hosting_rc_rc_history_server_and_strict)
