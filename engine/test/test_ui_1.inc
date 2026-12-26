/* The Emulator UI listener (native/ui): the embedded app under /ui, the browser policy in front of /ui/api, and the
   fronts that forward to the data and control ports. test/test_main.c includes this file last; each suite is listed in
   FEMU_TEST_SUITES_UI_1 and in test/suites/130-ui-1.suite.

   Reference: `crates/fireemu-adapter-ui/src/lib.rs` (`guard` 367-405, `config_json` 409-458, `handle` 461-517),
   `assets.rs` (`content_type` 37-52, `index_html` 63-77, `resolve_with` 100-137), `api.rs` (the fronts) and
   `tests/ui.rs` (the cases ported below name the reference test they follow). */

#include <ctype.h>
#include <poll.h>
#ifndef FEMU_NO_ZLIB
#include <zlib.h>
#endif

#include "femu_product_registry.h"
#include "femu_ui.h"
#include "femu_control_decide.h"
#include "femu_ui_console.h"
#include "femu_ui_request.h"
#include "femu_ui_assets.h"
#include "femu_ui_asset_render.h"

#define FEMU_TEST_SUITES_UI_1(X)  \
  X(test_ui_1_asset_resolve)      \
  X(test_ui_1_pure_checks)        \
  X(test_ui_1_root_redirect)      \
  X(test_ui_1_index_page)         \
  X(test_ui_1_static_assets)      \
  X(test_ui_1_guard)              \
  X(test_ui_1_guard_unit)         \
  X(test_ui_1_guard_pict)         \
  X(test_ui_1_firestore_front)    \
  X(test_ui_1_auth_front)         \
  X(test_ui_1_storage_front)      \
  X(test_ui_1_control_front)      \
  X(test_ui_1_unwired)            \
  X(test_ui_1_appcheck_summary)  \
  X(test_ui_1_appcheck_named_snapshot) \
  X(test_ui_1_appcheck_implicit) \
  X(test_ui_1_appcheck_startup_pict) \
  X(test_ui_1_forward_path)       \
  X(test_ui_1_bodies)             \
  X(test_ui_1_firestore_watch)    \
  X(test_ui_1_cli)                \
  X(test_ui_1_forward_pipeline)   \
  X(test_ui_1_relay_json)         \
  X(test_ui_1_relay_storage)      \
  X(test_ui_1_relay_bad_answers)  \
  X(test_ui_1_relay_control)      \
  X(test_ui_1_sessions_view)      \
  X(test_ui_1_query_values)        \
  X(test_ui_1_hold_expiry)        \
  X(test_ui_1_page_closes)        \
  X(test_ui_1_watch_slots)        \
  X(test_ui_1_answer_bound)        \
  X(test_ui_1_answer_edges)       \
  X(test_ui_1_request_edges)      \
  X(test_ui_1_body_bounds)        \
  X(test_ui_1_large_upload)       \
  X(test_ui_1_bucket_names)       \
  X(test_ui_1_session_list)       \
  X(test_ui_1_query_escapes)      \
  X(test_ui_1_all_slots)          \
  X(test_ui_1_destroy_held)       \
  X(test_ui_1_guard_names)        \
  X(test_ui_1_asset_edges)        \
  X(test_ui_1_more_edges)

/* --- A daemon with the UI port --- */

static void ui1_start(femu_server_t *srv) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  cfg.has_clock_start = true;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1788004800LL, 0U); /* 2026-08-29T12:00:00Z */
  femu_ui_enable(&cfg, 0U);
  CHECK(cfg.product_ports[FEMU_UI_PRODUCT_SLOT].enabled && cfg.product_ports[FEMU_UI_PRODUCT_SLOT].ops == &femu_ui_ops);
  CHECK(femu_server_init(srv, &cfg));
  CHECK(femu_ui_bound_port(srv) != 0U);
}

/* Writes `req` to `port` on a fresh connection and reads until the server closes it (every request below says
   `Connection: close`) or the spins run out. */
static size_t ui1_exchange(femu_server_t *srv, uint16_t port, const uint8_t *req, size_t req_len, char *resp,
                           size_t cap) {
  int fd = m7_connect_loopback(port);
  size_t sent = 0U, got = 0U;
  for (int spin = 0; spin < 20000; spin++) {
    (void)femu_server_step(srv, 1);
    if (sent < req_len) {
      ssize_t w = write(fd, req + sent, req_len - sent);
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

/* One request to the UI port: `headers` are whole lines (`Name: value\r\n`); `Host` is added unless `headers` names
   one or `host` is NULL. */
static char g_ui1_req[600000];
static size_t ui1_send_ex(femu_server_t *srv, const char *method, const char *target, const char *host,
                          const char *headers, const void *body, size_t body_len, char *resp, size_t cap) {
  char host_line[160] = "";
  if (host != NULL) snprintf(host_line, sizeof(host_line), "Host: %s\r\n", host);
  int n = snprintf(g_ui1_req, sizeof(g_ui1_req), "%s %s HTTP/1.1\r\n%sConnection: close\r\n%sContent-Length: %zu\r\n\r\n",
                   method, target, host_line, headers != NULL ? headers : "", body_len);
  CHECK(n > 0 && (size_t)n + body_len < sizeof(g_ui1_req));
  if (body_len > 0U) memcpy(g_ui1_req + n, body, body_len);
  return ui1_exchange(srv, femu_ui_bound_port(srv), (const uint8_t *)g_ui1_req, (size_t)n + body_len, resp, cap);
}

static char g_ui1_auth[160];
static const char *ui1_token(const femu_server_t *srv) {
  snprintf(g_ui1_auth, sizeof(g_ui1_auth), "Authorization: Bearer %s\r\n", srv->control_token);
  return g_ui1_auth;
}

/* An API request as the page sends it: loopback Host and the control token. */
static size_t ui1_api(femu_server_t *srv, const char *method, const char *target, const char *json, char *resp,
                      size_t cap) {
  char headers[400];
  snprintf(headers, sizeof(headers), "%s%s", ui1_token(srv), json != NULL ? "Content-Type: application/json\r\n" : "");
  return ui1_send_ex(srv, method, target, "127.0.0.1:4000", headers, json, json != NULL ? strlen(json) : 0U, resp, cap);
}

static unsigned ui1_status(const char *resp) {
  unsigned status = 0U;
  if (sscanf(resp, "HTTP/1.1 %u ", &status) != 1) return 0U;
  return status;
}

static const char *ui1_body(const char *resp) {
  const char *sep = strstr(resp, "\r\n\r\n");
  return sep != NULL ? sep + 4 : "";
}

/* The value of header `name` (case-insensitive) in the head of `resp`, copied to `out`; false when absent. */
static bool ui1_header(const char *resp, const char *name, char *out, size_t cap) {
  const char *end = strstr(resp, "\r\n\r\n");
  const char *line = strstr(resp, "\r\n");
  size_t nlen = strlen(name);
  while (line != NULL && end != NULL && line < end) {
    line += 2;
    if (strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
      const char *v = line + nlen + 1;
      while (*v == ' ') v++;
      const char *e = strstr(v, "\r\n");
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

static bool ui1_is(const char *resp, unsigned status, const char *body) {
  bool ok = ui1_status(resp) == status && (body == NULL || strcmp(ui1_body(resp), body) == 0);
  if (!ok) fprintf(stderr, "want %u %s\n got %.800s\n", status, body != NULL ? body : "(any)", resp);
  return ok;
}

static bool ui1_has(const char *resp, unsigned status, const char *needle) {
  bool ok = ui1_status(resp) == status && strstr(ui1_body(resp), needle) != NULL;
  if (!ok) fprintf(stderr, "want %u containing %s\n got %.800s\n", status, needle, resp);
  return ok;
}

static char g_ui1_resp[40U * 1024U * 1024U];
#define UI1_RESP g_ui1_resp, sizeof(g_ui1_resp)

/* --- The pure parts --- */

static const femu_ui_bundle_file_t k_ui1_files[] = {
    {"assets/app-1.js", (const uint8_t *)"js", 2U, 2U, false},
    {"assets/app-1.css", (const uint8_t *)"css", 3U, 3U, false},
    {"favicon.svg", (const uint8_t *)"<svg/>", 6U, 6U, false},
    {"index.html", (const uint8_t *)"<html><head><title>t</title></head><body></body></html>", 55U, 55U, false},
    {"fireemu-ui.json", (const uint8_t *)"{}", 2U, 2U, false},
};

static femu_ui_asset_kind_t ui1_resolve(const char *path, size_t *index) {
  return femu_ui_asset_resolve(femu_slice_from_cstr(path), k_ui1_files, sizeof(k_ui1_files) / sizeof(k_ui1_files[0]),
                               index);
}

/* Reference `resolve_with`: the root and `index.html` render the page, `..` and the build marker are refused, a known
   file is served, reserved asset paths return 404 and nested dotted IDs remain app routes. */
static FEMU_TEST_NOINLINE void test_ui_1_asset_resolve(void) {
  size_t idx = 99U;
  CHECK(ui1_resolve("", &idx) == FEMU_UI_ASSET_INDEX);
  CHECK(ui1_resolve("/", &idx) == FEMU_UI_ASSET_INDEX);
  CHECK(ui1_resolve("///", &idx) == FEMU_UI_ASSET_INDEX);
  CHECK(ui1_resolve("/index.html", &idx) == FEMU_UI_ASSET_INDEX);
  CHECK(ui1_resolve("//index.html", &idx) == FEMU_UI_ASSET_INDEX);
  CHECK(ui1_resolve("/assets/app-1.js", &idx) == FEMU_UI_ASSET_FILE && idx == 0U);
  CHECK(ui1_resolve("//assets/app-1.css", &idx) == FEMU_UI_ASSET_FILE && idx == 1U);
  CHECK(ui1_resolve("/favicon.svg", &idx) == FEMU_UI_ASSET_FILE && idx == 2U);
  CHECK(ui1_resolve("/fireemu-ui.json", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/assets/../index.html", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/..", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/a..b", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/missing.js", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/assets/app-1.js/", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/firestore/data/users", &idx) == FEMU_UI_ASSET_INDEX);
  CHECK(ui1_resolve("/a.b/route", &idx) == FEMU_UI_ASSET_INDEX);
  CHECK(ui1_resolve("/%2e%2e/secret", &idx) == FEMU_UI_ASSET_INDEX); /* not decoded: a route, never a file */
  CHECK(ui1_resolve("/assets/app-1.j", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/assets/app-1.jss", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/Assets/app-1.js", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/index.htm", &idx) == FEMU_UI_ASSET_NOT_FOUND);
  CHECK(ui1_resolve("/index.html/", &idx) == FEMU_UI_ASSET_INDEX);
  /* A NUL inside the name never matches a file (the guard refuses it earlier anyway). */
  CHECK(femu_ui_asset_resolve(femu_slice_from_bytes((const uint8_t *)"/favicon.svg\0x", 14U), k_ui1_files, 5U, &idx) ==
        FEMU_UI_ASSET_NOT_FOUND);

  size_t off = 9U;
  CHECK(femu_ui_path_classify((const uint8_t *)"//x.js", 6U, &off) == FEMU_UI_PATH_FILE_ONLY && off == 2U);
  CHECK(femu_ui_path_classify((const uint8_t *)"/a/b", 4U, &off) == FEMU_UI_PATH_FILE_OR_ROUTE && off == 1U);
  CHECK(femu_ui_path_classify((const uint8_t *)"", 0U, &off) == FEMU_UI_PATH_INDEX && off == 0U);
  CHECK(femu_ui_path_classify((const uint8_t *)"index.html", 10U, &off) == FEMU_UI_PATH_INDEX && off == 0U);
  CHECK(femu_ui_path_classify((const uint8_t *)"/fireemu-ui.json", 16U, &off) == FEMU_UI_PATH_REFUSED);
  CHECK(femu_ui_path_classify((const uint8_t *)"/fireemu-ui.jsonx", 17U, &off) == FEMU_UI_PATH_FILE_ONLY);
  CHECK(femu_ui_path_classify((const uint8_t *)"/x..", 4U, &off) == FEMU_UI_PATH_REFUSED);
  CHECK(femu_ui_path_classify((const uint8_t *)"/x.", 3U, &off) == FEMU_UI_PATH_FILE_ONLY);
  CHECK(femu_ui_path_classify((const uint8_t *)"/.", 2U, &off) == FEMU_UI_PATH_FILE_ONLY);

  /* Content types and cache policy (reference `content_type`, `resolve_with`). */
  static const struct {
    const char *name, *type;
  } k_types[] = {{"a.html", "text/html; charset=utf-8"},
                 {"a.js", "text/javascript; charset=utf-8"},
                 {"a.mjs", "text/javascript; charset=utf-8"},
                 {"a.css", "text/css; charset=utf-8"},
                 {"a.json", "application/json; charset=utf-8"},
                 {"a.map", "application/json; charset=utf-8"},
                 {"a.webmanifest", "application/json; charset=utf-8"},
                 {"a.svg", "image/svg+xml"},
                 {"a.png", "image/png"},
                 {"a.ico", "image/x-icon"},
                 {"a.woff2", "font/woff2"},
                 {"a.woff", "font/woff"},
                 {"a.txt", "text/plain; charset=utf-8"},
                 {"a.wasm", "application/octet-stream"},
                 {"noext", "application/octet-stream"},
                 {"a.JS", "application/octet-stream"},
                 {"dir.js/file", "application/octet-stream"},
                 {"x.tar.css", "text/css; charset=utf-8"}};
  for (size_t i = 0U; i < sizeof(k_types) / sizeof(k_types[0]); i++) {
    CHECK(strcmp(femu_ui_content_type(femu_slice_from_cstr(k_types[i].name)), k_types[i].type) == 0);
  }
  CHECK(strcmp(femu_ui_cache_control(FEMU_UI_ASSET_FILE, femu_slice_from_cstr("assets/a.js")),
               "public, max-age=31536000, immutable") == 0);
  CHECK(strcmp(femu_ui_cache_control(FEMU_UI_ASSET_FILE, femu_slice_from_cstr("favicon.svg")), "no-cache") == 0);
  CHECK(strcmp(femu_ui_cache_control(FEMU_UI_ASSET_FILE, femu_slice_from_cstr("assetsx/a.js")), "no-cache") == 0);
  CHECK(strcmp(femu_ui_cache_control(FEMU_UI_ASSET_INDEX, femu_slice_from_cstr("assets/a.js")), "no-cache") == 0);

  /* The configuration goes in front of `</head>`, every `<` escaped, with the nonce. */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_slice_t page;
  CHECK(femu_ui_render_index(k_ui1_files, 5U, femu_slice_from_cstr("{\"x\":\"</script><b>\"}"),
                             femu_slice_from_cstr("00ff"), &arena, &page));
  static const char k_want[] =
      "<html><head><title>t</title><script nonce=\"00ff\">window.__FIREEMU__ = "
      "{\"x\":\"\\u003c/script>\\u003cb>\"};</script></head><body></body></html>";
  CHECK(page.len == sizeof(k_want) - 1U && memcmp(page.ptr, k_want, page.len) == 0);
  /* Without `</head>` the script goes first; without an `index.html` a minimal page is used. */
  static const femu_ui_bundle_file_t k_headless[] = {{"index.html", (const uint8_t *)"<p>x</p>", 8U, 8U, false}};
  CHECK(femu_ui_render_index(k_headless, 1U, femu_slice_from_cstr("{}"), femu_slice_from_cstr("n"), &arena, &page));
  static const char k_want2[] = "<script nonce=\"n\">window.__FIREEMU__ = {};</script><p>x</p>";
  CHECK(page.len == sizeof(k_want2) - 1U && memcmp(page.ptr, k_want2, page.len) == 0);
  CHECK(femu_ui_render_index(k_ui1_files, 2U, femu_slice_from_cstr("1"), femu_slice_from_cstr("n"), &arena, &page));
  static const char k_want3[] =
      "<!doctype html><html><head><script nonce=\"n\">window.__FIREEMU__ = 1;</script></head><body></body></html>";
  CHECK(page.len == sizeof(k_want3) - 1U && memcmp(page.ptr, k_want3, page.len) == 0);
  /* A page that runs out of room fails cleanly. */
  femu_arena_t tiny;
  CHECK(femu_arena_init(&tiny, 8U));
  CHECK(!femu_ui_render_index(k_ui1_files, 5U, femu_slice_from_cstr("{}"), femu_slice_from_cstr("n"), &tiny, &page) ||
        page.len > 0U);
  femu_arena_destroy(&tiny);
  femu_arena_destroy(&arena);

  /* The embedded app is the real one: an `index.html` that loads its bundle from /ui/assets, and no build manifest. */
  CHECK(femu_ui_bundle_file_count > 1U && strlen(femu_ui_bundle_source_commit) == 40U);
  bool has_index = false;
  for (size_t i = 0U; i < femu_ui_bundle_file_count; i++) {
    CHECK(strncmp(femu_ui_bundle_files[i].path, ".vite", 5U) != 0);
    if (strcmp(femu_ui_bundle_files[i].path, "index.html") == 0) {
      has_index = true;
      CHECK(memmem(femu_ui_bundle_files[i].bytes, femu_ui_bundle_files[i].len, "/ui/assets/", 11U) != NULL);
    }
  }
  CHECK(has_index);
}

/* Reference `host_and_control_character_checks` and the forwarded-path rule. */
static FEMU_TEST_NOINLINE void test_ui_1_pure_checks(void) {
  for (uint8_t v = 0; v <= FEMU_CTL_PATCH; ++v) {
    CHECK(femu_ctl_allowed(v, FEMU_CTL_GET, FEMU_CTL_POST, 0) == (v == FEMU_CTL_GET || v == FEMU_CTL_POST));
    CHECK(femu_ctl_allowed(v, FEMU_CTL_GET, FEMU_CTL_PUT, FEMU_CTL_DELETE) ==
          (v == FEMU_CTL_GET || v == FEMU_CTL_PUT || v == FEMU_CTL_DELETE));
  }
  for (unsigned c = 0; c <= UINT8_MAX; c++) {
    bool query = c > ' ' && c != '#' && c != 127;
    CHECK(femu_ui_target_byte((uint8_t)c, true) == query);
    CHECK(femu_ui_target_byte((uint8_t)c, false) == (query && c != '?'));
    CHECK(femu_ui_alert_byte((uint8_t)c) == (c >= ' ' && c <= '~'));
  }
  CHECK(femu_ui_inline_bytes(0) == 0);
  CHECK(femu_ui_inline_bytes(131071) == 131071);
  CHECK(femu_ui_inline_bytes(131072) == 131072);
  CHECK(femu_ui_inline_bytes(131073) == 131072);
  CHECK(femu_ui_inline_bytes(UINT64_MAX) == 131072);
  static const char *const k_local[] = {"localhost:4000", "127.0.0.1", "127.0.0.2", "LOCALHOST:4000", "[::1]:4000",
                                        "localhost", "[::1]", "127.255.255.255:65535"};
  for (size_t i = 0U; i < sizeof(k_local) / sizeof(k_local[0]); i++) {
    CHECK(femu_ui_host_is_local(femu_slice_from_cstr(k_local[i])));
  }
  /* A leading + in the port is refused since the reference's 6947f3617. */
  static const char *const k_foreign[] = {"localhost:+80", "evil.example:4000", "localhost.", "127.attacker.example",
                                          "127.0.0.1.evil.example", "", "foo.localhost", "localhost:", "localhost:65536",
                                          "localhost/", "localhost?x", "localhost#", "user@localhost", "[::2]",
                                          "128.0.0.1", "localhost:80:80", "[::1", "0.0.0.0"};
  for (size_t i = 0U; i < sizeof(k_foreign) / sizeof(k_foreign[0]); i++) {
    CHECK(!femu_ui_host_is_local(femu_slice_from_cstr(k_foreign[i])));
  }
  CHECK(!femu_ui_host_is_local(femu_slice_from_bytes((const uint8_t *)"localhost\0", 10U)));

  CHECK(femu_ui_has_control_chars(femu_slice_from_bytes((const uint8_t *)"a\0b", 3U)));
  CHECK(femu_ui_has_control_chars(femu_slice_from_cstr("a\nb")));
  CHECK(femu_ui_has_control_chars(femu_slice_from_cstr("\x1f")));
  CHECK(femu_ui_has_control_chars(femu_slice_from_cstr("x\x7f")));
  CHECK(!femu_ui_has_control_chars(femu_slice_from_cstr("/ui/api/config?x=%00")));
  CHECK(!femu_ui_has_control_chars(femu_slice_from_cstr(" ~\x80\xff")));
  CHECK(!femu_ui_has_control_chars(femu_slice_from_cstr("")));

  static const char *const k_ok[] = {"v1/projects/p/databases/(default)/documents/a/b", "", "/", "a//b", "a/...",
                                     "a/.../b", "a.b/c", "o/dir%2Fhello.txt", "a/%2", "a/%zz", "a/.b", "a/b."};
  for (size_t i = 0U; i < sizeof(k_ok) / sizeof(k_ok[0]); i++) {
    CHECK(femu_ui_forward_path_ok(femu_slice_from_cstr(k_ok[i])));
  }
  static const char *const k_bad[] = {"..", ".", "a/..", "a/../b", "./a", "a/./b", "%2e%2e/a", "%2E%2e/a", "a/%2e",
                                      "a/.%2E", "a%2f..%2fb", "a%2F.%2Fb", "a/..%2f", "a%2f..", "%2e"};
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    CHECK(!femu_ui_forward_path_ok(femu_slice_from_cstr(k_bad[i])));
  }
  FILE *rows = fopen("verification/pict/ui-request.tsv", "r");
  CHECK(rows != NULL);
  char line[160];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t tested = 0U;
  while (fgets(line, sizeof(line), rows)) {
    char *col[5];
    CHECK(split_tsv_cols(line, col, 5U) == 4U);
    const char *left = !strcmp(col[0], "rooted") ? "/" : !strcmp(col[0], "nested") ? "a/b%2F" : "";
    const char *right = !strcmp(col[2], "slash") ? "/x" : !strcmp(col[2], "upper") ? "%2Fx" :
                        !strcmp(col[2], "lower") ? "%2fx" : "";
    static const struct { const char *name; const char *text; bool accepted; } segments[] = {
        {"empty", "", true}, {"dot", ".", false}, {"encoded", "%2E", false}, {"parent", "..", false},
        {"mixed", "%2e.", false}, {"triple", ".%2E.", true}, {"suffix", ".x", true}, {"bad", "%2", true},
        {"plus", "+.", true}, {"doubled", "%252e", true}};
    size_t index = 0U;
    while (index < sizeof(segments) / sizeof(segments[0]) && strcmp(col[1], segments[index].name)) index++;
    CHECK(index < sizeof(segments) / sizeof(segments[0]));
    char path[64];
    int written = snprintf(path, sizeof(path), "%s%s%s", left, segments[index].text, right);
    CHECK(written >= 0 && (size_t)written < sizeof(path));
    CHECK(femu_ui_forward_path_ok(femu_slice_from_cstr(path)) == segments[index].accepted);

    static const struct { const char *kind; const char *tail; size_t equal; size_t end; } fields[] = {
        {"bare", "k", 1U, 1U}, {"empty", "k=", 1U, 2U}, {"full", "k=a%2Fb", 1U, 7U},
        {"double", "k=a&k=b", 1U, 3U}, {"trailing", "&", 0U, 0U}, {"extra", "k=a=b&z", 1U, 5U}};
    index = 0U;
    while (index < sizeof(fields) / sizeof(fields[0]) && strcmp(col[3], fields[index].kind)) index++;
    CHECK(index < sizeof(fields) / sizeof(fields[0]));
    written = snprintf(path, sizeof(path), "%s%s", left, fields[index].tail);
    CHECK(written >= 0 && (size_t)written < sizeof(path));
    size_t equal = SIZE_MAX, base = strlen(left);
    size_t end = femu_ui_query_field((const uint8_t *)path, (size_t)written, base, &equal);
    CHECK(equal == base + fields[index].equal && end == base + fields[index].end);
    ++tested;
  }
  CHECK(!ferror(rows) && fclose(rows) == 0 && tested == 60U);
  size_t required;
  CHECK(femu_ui_output_size(SIZE_MAX - 2U, 1U, SIZE_MAX, &required) && required == SIZE_MAX);
  CHECK(!femu_ui_output_size(SIZE_MAX - 1U, 1U, SIZE_MAX, &required) && required == 0U);
  CHECK(!femu_ui_output_size(0U, SIZE_MAX, SIZE_MAX, &required) && required == 0U);
  CHECK(!femu_ui_output_size(0U, 0U, 0U, &required) && required == 0U);
  CHECK(femu_ui_output_size(0U, 0U, 1U, &required) && required == 1U);
  for (unsigned c = 0U; c < 256U; c++) {
    uint8_t sample[] = {0U, 'a', (uint8_t)c, 'b'};
    bool escape = c < 32U || c == '"' || c == '\\';
    CHECK(femu_ui_literal_end(sample, 4U, 1U) == (escape ? 2U : 4U));
    CHECK(femu_ui_literal_end(sample, 4U, 4U) == 4U);
  }
}

/* --- The listener --- */

/* Reference `only_get_and_head_at_the_ui_root_redirect_to_the_app`. */
static FEMU_TEST_NOINLINE void test_ui_1_root_redirect(void) {
  femu_server_t srv;
  ui1_start(&srv);
  char v[256];
  for (int head = 0; head < 2; head++) {
    ui1_send_ex(&srv, head ? "HEAD" : "GET", "/", "127.0.0.1:4000", NULL, NULL, 0U, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 302U, ""));
    CHECK(ui1_header(g_ui1_resp, "location", v, sizeof(v)) && strcmp(v, "/ui/") == 0);
    ui1_send_ex(&srv, head ? "HEAD" : "GET", "/favicon.ico", "127.0.0.1:4000", NULL, NULL, 0U, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 204U, ""));
    ui1_send_ex(&srv, head ? "HEAD" : "GET", "/missing", "127.0.0.1:4000", NULL, NULL, 0U, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 404U, NULL));
  }
  ui1_send_ex(&srv, "POST", "/", "127.0.0.1:4000", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}"));
  ui1_send_ex(&srv, "GET", "/uix", "127.0.0.1:4000", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, NULL));
  femu_server_destroy(&srv);
}

/* The nonce of a page: the 32 hex digits after `'nonce-` in its policy. */
static bool ui1_nonce(const char *resp, char out[33]) {
  char csp[1024];
  if (!ui1_header(resp, "content-security-policy", csp, sizeof(csp))) return false;
  const char *at = strstr(csp, "'nonce-");
  if (at == NULL) return false;
  at += 7;
  for (size_t i = 0U; i < 32U; i++) {
    if (!isxdigit((unsigned char)at[i])) return false;
    out[i] = at[i];
  }
  out[32] = '\0';
  return at[32] == '\'';
}

/* Reference `config_describes_the_runtime_and_the_page_carries_it` and the page half of
   `browser_requests_need_a_loopback_origin_host_and_the_control_token`. */
static FEMU_TEST_NOINLINE void test_ui_1_index_page(void) {
  femu_server_t srv;
  ui1_start(&srv);
  char v[1024], n1[33], n2[33], want[160];
  /* A page on localhost without the token loads the app. */
  ui1_send_ex(&srv, "GET", "/ui/", "127.0.0.1:4000", "Origin: http://127.0.0.1:4000\r\nAccept-Encoding: gzip\r\n",
              NULL, 0U, UI1_RESP);
  CHECK(!ui1_header(g_ui1_resp, "content-encoding", v, sizeof(v)));
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) && strcmp(v, "text/html; charset=utf-8") == 0);
  CHECK(ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-cache") == 0);
  CHECK(ui1_header(g_ui1_resp, "x-content-type-options", v, sizeof(v)) && strcmp(v, "nosniff") == 0);
  CHECK(ui1_header(g_ui1_resp, "x-frame-options", v, sizeof(v)) && strcmp(v, "DENY") == 0);
  CHECK(ui1_header(g_ui1_resp, "referrer-policy", v, sizeof(v)) && strcmp(v, "no-referrer") == 0);
  CHECK(ui1_nonce(g_ui1_resp, n1));
  CHECK(ui1_header(g_ui1_resp, "content-security-policy", v, sizeof(v)));
  snprintf(want, sizeof(want), "default-src 'self'; script-src 'self' 'nonce-%s'; style-src 'self' 'unsafe-inline'; ", n1);
  CHECK(strncmp(v, want, strlen(want)) == 0);
  CHECK(strcmp(v + strlen(want), "connect-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; frame-ancestors "
                                 "'none'; base-uri 'none'; form-action 'self'") == 0);
  const char *body = ui1_body(g_ui1_resp);
  snprintf(want, sizeof(want), "<script nonce=\"%s\">window.__FIREEMU__ = {", n1);
  CHECK(strstr(body, want) != NULL);
  CHECK(strstr(body, srv.control_token) != NULL);
  CHECK(strstr(body, "\"project\":\"demo-ui\"") != NULL);
  CHECK(strstr(body, "\"sessions\":[{\"name\":\"default\",\"project\":\"demo-ui\"}]") != NULL);
  CHECK(strstr(body, "/ui/assets/") != NULL && strstr(body, "</head>") > strstr(body, want));
  /* Each page has its own nonce. */
  ui1_send_ex(&srv, "GET", "/ui/", "localhost:4000", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 200U && ui1_nonce(g_ui1_resp, n2) && strcmp(n1, n2) != 0);
  /* `/ui` and `/ui/index.html` are the same page. */
  ui1_send_ex(&srv, "GET", "/ui", "localhost", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "window.__FIREEMU__"));
  ui1_send_ex(&srv, "GET", "/ui/index.html", "localhost", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "window.__FIREEMU__"));
  /* HEAD answers the head of the page. */
  ui1_send_ex(&srv, "HEAD", "/ui/", "localhost", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 200U && ui1_header(g_ui1_resp, "content-type", v, sizeof(v)));

  /* GET /ui/api/config answers the same configuration (as JSON, not cached). */
  ui1_api(&srv, "GET", "/ui/api/config", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) && strcmp(v, "application/json; charset=utf-8") == 0);
  CHECK(ui1_header(g_ui1_resp, "x-content-type-options", v, sizeof(v)) && strcmp(v, "nosniff") == 0);
  body = ui1_body(g_ui1_resp);
  snprintf(want, sizeof(want), "\"controlToken\":\"%s\"", srv.control_token);
  CHECK(strstr(body, want) != NULL);
  char addr[64];
  snprintf(addr, sizeof(addr), "\"firestoreAddr\":\"127.0.0.1:%u\"", (unsigned)srv.bound_firestore_port);
  CHECK(strstr(body, addr) != NULL);
  snprintf(addr, sizeof(addr), "\"storageAddr\":\"127.0.0.1:%u\"", (unsigned)srv.bound_firestore_port);
  CHECK(strstr(body, addr) != NULL);
  snprintf(addr, sizeof(addr), "\"httpAddr\":\"127.0.0.1:%u\"", (unsigned)srv.bound_http_port);
  CHECK(strstr(body, addr) != NULL);
  snprintf(addr, sizeof(addr), "\"uiAddr\":\"127.0.0.1:%u\"", (unsigned)femu_ui_bound_port(&srv));
  CHECK(strstr(body, addr) != NULL);
  CHECK(strstr(body, "\"appCheckEnabled\":false,\"authEnabled\":true,\"clockMode\":\"frozen\",\"clockPinned\":true,") ==
        body + 1);
  CHECK(strstr(body, "\"databaseAddr\":null,\"databaseEnabled\":false,\"edition\":\"standard\",") != NULL);
  CHECK(strstr(body, "\"firestoreEnabled\":true,\"firestoreIndexesFile\":null,\"firestoreMissingIndexesMode\":\"assume\","
                     "\"functionsAddr\":null,\"functionsClockDate\":\"real\",\"functionsConfigured\":false,"
                     "\"functionsSource\":null,\"hostingAddr\":null,\"hostingServed\":false,") != NULL);
  CHECK(strstr(body, "\"hosts\":{\"allowNonLoopbackHosts\":false,\"allowed\":[],\"defaultNames\":[\"localhost\"],"
                     "\"defaultSuffixes\":[\".localhost\",\".internal\",\".firebaseio.com\",\".firebasedatabase.app\","
                     "\".cloudworkstations.dev\",\".test\",\".local\",\".home.arpa\",\".app.github.dev\"]},") != NULL);
  CHECK(strstr(body, "\"project\":\"demo-ui\",\"pubsubAddr\":null,\"pubsubEnabled\":false,\"remoteConfigEnabled\":true,"
                     "\"rulesEnforced\":true,\"sessions\":[{\"name\":\"default\",\"project\":\"demo-ui\"}],") != NULL);
  CHECK(strstr(body, "\"storageDefaultBucket\":\"both\",\"storageEnabled\":true,") != NULL);
  CHECK(strstr(body, "\"uiBundled\":true,\"version\":\"" FEMU_VERSION "\"}") != NULL);
  FILE *rows = fopen("verification/pict/wave1b.tsv", "r");
  char line[128], host[46];
  CHECK(rows != NULL && fgets(line, sizeof(line), rows) != NULL);
  size_t count = 0U;
  while (fgets(line, sizeof(line), rows)) {
    int pinned, enterprise;
    CHECK(sscanf(line, "%45s%d%d", host, &pinned, &enterprise) == 3);
    strcpy(srv.bind_hosts.ui, host);
    srv.clock_start_pinned = pinned != 0;
    srv.services.profile.firestore_enterprise = enterprise != 0;
    srv.services.rules_disabled = true;
    srv.functions_date_virtual = true;
    srv.functions_source = "quoted\"dir";
    ui1_api(&srv, "GET", "/ui/api/config", NULL, UI1_RESP);
    const char *json = ui1_body(g_ui1_resp);
    CHECK(strstr(json, pinned ? "\"clockPinned\":true" : "\"clockPinned\":false"));
    CHECK(strstr(json, enterprise ? "\"edition\":\"enterprise\"" : "\"edition\":\"standard\""));
    CHECK(strstr(json, "\"rulesEnforced\":false") && strstr(json, "\"functionsClockDate\":\"virtual\""));
    CHECK(strstr(json, "\"functionsSource\":\"quoted\\\"dir\""));
    CHECK(strstr(json, strchr(host, ':') ? "\"uiAddr\":\"[::1]:" : "\"uiAddr\":\"127.0.0.1:"));
    count++;
  }
  CHECK(count > 0U && fclose(rows) == 0);
  /* A second session is listed. */
  char ctl[256];
  snprintf(ctl, sizeof(ctl), "%sContent-Type: application/json\r\n", ui1_token(&srv));
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions", "{\"project\":\"demo-two\",\"name\":\"two\"}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", "/ui/api/config", NULL, UI1_RESP);
  CHECK(strstr(ui1_body(g_ui1_resp), "\"sessions\":[{\"name\":\"default\",\"project\":\"demo-ui\"},{\"name\":\"two\","
                                     "\"project\":\"demo-two\"}]") != NULL);
  /* Other methods are refused. */
  ui1_api(&srv, "POST", "/ui/api/config", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 405U, "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  ui1_send_ex(&srv, "POST", "/ui/", "localhost", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 405U, "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  ui1_send_ex(&srv, "DELETE", "/ui/assets/x.js", "localhost", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 405U, NULL));
  femu_server_destroy(&srv);
}

/* Deep links load the app; unknown files, the build marker and `..` are not found; the bundle is served with its
   content type and the immutable cache policy. */
static FEMU_TEST_NOINLINE void test_ui_1_static_assets(void) {
  femu_server_t srv;
  ui1_start(&srv);
  char v[256];
  ui1_send_ex(&srv, "GET", "/ui/firestore/data/users", "localhost", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "window.__FIREEMU__"));
  ui1_send_ex(&srv, "GET", "/ui/%2e%2e/%2e%2e/etc/passwd", "localhost", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "window.__FIREEMU__")); /* a route of the app, never a file */
  const char *routes[] = {"/ui/firestore/users/user@example.com", "/ui/auth/a.b", "/ui/firestore/releases/v1.0.0"};
  for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++) {
    ui1_send_ex(&srv, "GET", routes[i], "localhost", NULL, NULL, 0U, UI1_RESP);
    CHECK(ui1_has(g_ui1_resp, 200U, "window.__FIREEMU__"));
  }
  static const char *const k_missing[] = {"/ui/assets/nonexistent.js", "/ui/missing.js", "/ui/fireemu-ui.json", "/ui/../index.html",
                                          "/ui/assets/../index.html", "/ui/..", "/ui/.vite/manifest.json",
                                          "/ui/assets/missing.css"};
  for (size_t i = 0U; i < sizeof(k_missing) / sizeof(k_missing[0]); i++) {
    ui1_send_ex(&srv, "GET", k_missing[i], "localhost", NULL, NULL, 0U, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}"));
  }
  /* Every embedded file is served with its own bytes. */
  size_t served = 0U;
  for (size_t i = 0U; i < femu_ui_bundle_file_count; i++) {
    const femu_ui_bundle_file_t *f = &femu_ui_bundle_files[i];
    if (strcmp(f->path, "index.html") == 0) continue;
    char target[300];
    snprintf(target, sizeof(target), "/ui/%s", f->path);
    static const struct { const char *value; bool gzip; } cases[] = {
        {NULL, false}, {"identity", false}, {"gzip;q=0", false}, {"*;q=0", false},
        {"gzip", true}, {"br, GZip;q=1", true}, {"*", true}, {"*, gzip;q=0", false},
    };
    size_t raw_len = ui1_send_ex(&srv, "GET", target, "localhost", NULL, NULL, 0U, UI1_RESP);
    const char *body = ui1_body(g_ui1_resp);
    raw_len -= (size_t)(body - g_ui1_resp);
    CHECK(f->raw_len == raw_len);
#ifndef FEMU_NO_ZLIB
    CHECK(f->is_gzip);
    femu_ui_bundle_file_t wrong = *f;
    wrong.raw_len++;
    CHECK(femu_ui_inflate_asset(&wrong) == NULL);
    wrong = *f;
    wrong.len--;
    CHECK(femu_ui_inflate_asset(&wrong) == NULL);
#else
    CHECK(!f->is_gzip);
#endif
    char *raw = malloc(raw_len + 1U);
    CHECK(raw != NULL);
    memcpy(raw, body, raw_len);
    for (size_t j = 0; j < sizeof(cases) / sizeof(cases[0]); j++) {
      char extra[100] = "";
      if (cases[j].value) snprintf(extra, sizeof(extra), "Accept-Encoding: %s\r\n", cases[j].value);
#ifdef FEMU_NO_ZLIB
      bool gzip = false;
#else
      bool gzip = cases[j].gzip;
#endif
      for (int head = 0; head <= 1; head++) {
        size_t got = ui1_send_ex(&srv, head ? "HEAD" : "GET", target, "localhost", extra, NULL, 0U, UI1_RESP);
        CHECK(ui1_is(g_ui1_resp, 200U, NULL));
        CHECK(ui1_header(g_ui1_resp, "content-encoding", v, sizeof(v)) == gzip);
        if (gzip) CHECK(strcmp(v, "gzip") == 0);
#ifndef FEMU_NO_ZLIB
        CHECK(ui1_header(g_ui1_resp, "vary", v, sizeof(v)) && strcmp(v, "Accept-Encoding") == 0);
#endif
        size_t expected = gzip ? f->len : raw_len;
        CHECK(ui1_header(g_ui1_resp, "content-length", v, sizeof(v)) && strtoull(v, NULL, 10) == expected);
        body = ui1_body(g_ui1_resp);
        CHECK((size_t)(g_ui1_resp + got - body) == (head ? 0U : expected));
        if (!head && gzip) CHECK(memcmp(body, f->bytes, expected) == 0);
        if (!head && !gzip) CHECK(memcmp(body, raw, expected) == 0);
        CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) &&
              strcmp(v, femu_ui_content_type(femu_slice_from_cstr(f->path))) == 0);
        CHECK(ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)) &&
              strcmp(v, strncmp(f->path, "assets/", 7U) == 0 ? "public, max-age=31536000, immutable" : "no-cache") == 0);
        CHECK(ui1_header(g_ui1_resp, "x-frame-options", v, sizeof(v)) && strcmp(v, "DENY") == 0);
        char csp[400];
        CHECK(ui1_header(g_ui1_resp, "content-security-policy", csp, sizeof(csp)) && strstr(csp, "script-src 'self' 'nonce-"));
      }
    }
#ifndef FEMU_NO_ZLIB
    uint8_t *decoded = malloc(raw_len + 1U);
    CHECK(decoded != NULL);
    z_stream z = {0};
    z.next_in = (Bytef *)f->bytes;
    z.avail_in = (uInt)f->len;
    z.next_out = decoded;
    z.avail_out = (uInt)raw_len + 1U;
    CHECK(inflateInit2(&z, 31) == Z_OK);
    CHECK(inflate(&z, Z_FINISH) == Z_STREAM_END && z.total_out == raw_len && z.avail_in == 0U);
    CHECK(inflateEnd(&z) == Z_OK);
    CHECK(memcmp(decoded, raw, raw_len) == 0);
    free(decoded);
#else
    CHECK(raw_len == f->len && memcmp(raw, f->bytes, raw_len) == 0);
#endif
    free(raw);
    served++;
  }
  CHECK(served + 1U == femu_ui_bundle_file_count);
  femu_server_destroy(&srv);
}

/* Reference `browser_requests_need_a_loopback_origin_host_and_the_control_token`,
   `buckets_are_listed_per_session_project_and_a_missing_host_is_refused` (the Host half) and `server.rs` (OPTIONS). */
static FEMU_TEST_NOINLINE void test_ui_1_guard(void) {
  femu_server_t srv;
  ui1_start(&srv);
  char line[200];
  static const char k_token_required[] =
      "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : requests to the UI API need Authorization: Bearer "
      "<control token>\"}}";
  /* A page without the token. */
  ui1_send_ex(&srv, "GET", "/ui/api/config", "127.0.0.1:4000", "Origin: http://127.0.0.1:4000\r\n", NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 403U, k_token_required));
  /* With it. */
  snprintf(line, sizeof(line), "Origin: http://127.0.0.1:4000\r\n%s", ui1_token(&srv));
  ui1_send_ex(&srv, "GET", "/ui/api/config", "127.0.0.1:4000", line, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  /* In the query instead: refused. */
  char target[200];
  snprintf(target, sizeof(target), "/ui/api/config?token=%s", srv.control_token);
  ui1_send_ex(&srv, "GET", target, "127.0.0.1:4000", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 403U, k_token_required));
  /* Without an Origin, the token is required all the same; a wrong one, a short one, another scheme. */
  static const char *const k_bad_auth[] = {"", "Authorization: Bearer nope\r\n", "Authorization: Bearer \r\n",
                                           "Authorization: Basic x\r\n"};
  for (size_t i = 0U; i < sizeof(k_bad_auth) / sizeof(k_bad_auth[0]); i++) {
    ui1_send_ex(&srv, "GET", "/ui/api/config", "127.0.0.1:4000", k_bad_auth[i], NULL, 0U, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 403U, k_token_required));
  }
  /* The token with one character changed, and with a byte more. */
  char forged[120];
  snprintf(forged, sizeof(forged), "Authorization: Bearer %s\r\n", srv.control_token);
  forged[22] = forged[22] == 'a' ? 'b' : 'a';
  ui1_send_ex(&srv, "GET", "/ui/api/config", "127.0.0.1:4000", forged, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 403U, k_token_required));
  snprintf(forged, sizeof(forged), "Authorization: Bearer %s0\r\n", srv.control_token);
  ui1_send_ex(&srv, "GET", "/ui/api/config", "127.0.0.1:4000", forged, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 403U, k_token_required));
  /* The token in lower case `bearer` is not the scheme the reference reads. */
  snprintf(forged, sizeof(forged), "Authorization: bearer %s\r\n", srv.control_token);
  ui1_send_ex(&srv, "GET", "/ui/api/config", "127.0.0.1:4000", forged, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 403U, k_token_required));
  /* Every API route sits behind the token, the unknown ones too. */
  static const char *const k_routes[] = {"/ui/api/firestore/v1/projects/demo-ui/databases/(default)/documents/a/b",
                                         "/ui/api/auth/emulator/v1/projects/demo-ui/oobCodes",
                                         "/ui/api/storage/buckets", "/ui/api/control/v1/sessions", "/ui/api/functions",
                                         "/ui/api/firestore/watch", "/ui/api/nothing", "/ui/api"};
  for (size_t i = 0U; i < sizeof(k_routes) / sizeof(k_routes[0]); i++) {
    ui1_send_ex(&srv, "GET", k_routes[i], "localhost", NULL, NULL, 0U, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 403U, k_token_required));
  }
  /* A foreign origin with the token: refused (by the port's own guard first). */
  snprintf(line, sizeof(line), "Origin: https://evil.example\r\n%s", ui1_token(&srv));
  ui1_send_ex(&srv, "GET", "/ui/api/config", "127.0.0.1:4000", line, NULL, 0U, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 403U && strstr(g_ui1_resp, srv.control_token) == NULL);
  ui1_send_ex(&srv, "GET", "/ui/", "127.0.0.1:4000", "Origin: null\r\n", NULL, 0U, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 403U && strstr(g_ui1_resp, srv.control_token) == NULL);
  /* A foreign Host, also one the product ports admit (`*.localhost`): refused before anything, the app included. */
  static const char *const k_hosts[] = {"attacker.example:4000", "foo.localhost:4000", "localhost.", "127.0.0.1.nip.io"};
  for (size_t i = 0U; i < sizeof(k_hosts) / sizeof(k_hosts[0]); i++) {
    ui1_send_ex(&srv, "GET", "/ui/", k_hosts[i], ui1_token(&srv), NULL, 0U, UI1_RESP);
    CHECK(ui1_status(g_ui1_resp) == 403U && strstr(g_ui1_resp, srv.control_token) == NULL);
    ui1_send_ex(&srv, "GET", "/ui/api/config", k_hosts[i], ui1_token(&srv), NULL, 0U, UI1_RESP);
    CHECK(ui1_status(g_ui1_resp) == 403U && strstr(g_ui1_resp, srv.control_token) == NULL);
  }
  ui1_send_ex(&srv, "GET", "/ui/", "foo.localhost:4000", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 403U,
               "{\"error\":{\"code\":403,\"message\":\"FORBIDDEN_HOST : the UI answers only to localhost / 127.0.0.1 / "
               "[::1]\"}}"));
  /* No Host (HTTP/1.0): refused. */
  static const char k_http10[] = "GET /ui/ HTTP/1.0\r\n\r\n";
  ui1_exchange(&srv, femu_ui_bound_port(&srv), (const uint8_t *)k_http10, sizeof(k_http10) - 1U, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 0U || strstr(g_ui1_resp, " 403 ") != NULL);
  CHECK(strstr(g_ui1_resp, "window.__FIREEMU__") == NULL);
  /* A control character in the target: refused (the request line parser or the guard). */
  static const char k_ctl[] = "GET /ui/api/config?x=a\x01" "b HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  ui1_exchange(&srv, femu_ui_bound_port(&srv), (const uint8_t *)k_ctl, sizeof(k_ctl) - 1U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 400U, NULL));
  /* A preflight: refused, whatever it names. */
  ui1_send_ex(&srv, "OPTIONS", "/ui/api/config", "localhost", ui1_token(&srv), NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 403U, "{\"error\":{\"code\":403,\"message\":\"FORBIDDEN_ORIGIN\"}}"));
  ui1_send_ex(&srv, "OPTIONS", "/ui/", "localhost", NULL, NULL, 0U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 403U, NULL));
  /* RFC 9112 section 3.2 rejects two Host fields before the UI guard. */
  ui1_send_ex(&srv, "GET", "/ui/", NULL, "Host: localhost\r\nHost: localhost\r\n", NULL, 0U, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 400U && strstr(g_ui1_resp, "window.__FIREEMU__") == NULL);
  femu_server_destroy(&srv);
}

/* The guard alone (reference `guard` and `server.rs` `respond` 72-91), on requests built here: the checks the port
   layer also makes (a foreign or repeated Origin) still hold when the guard is the only line. */
static femu_http1_req_t g_ui1_req_parsed;
static const char *ui1_guard(const char *method, const char *path, const char *query, const char *const *headers,
                             size_t header_count, uint16_t *status) {
  femu_http1_req_t *r = &g_ui1_req_parsed;
  memset(r, 0, sizeof(*r));
  r->method = femu_slice_from_cstr(method);
  r->path_raw = femu_slice_from_cstr(path);
  r->query_raw = femu_slice_from_cstr(query);
  r->http_minor = 1U;
  for (size_t i = 0U; i < header_count; i++) {
    const char *colon = strchr(headers[i], ':');
    r->headers[i].name = femu_slice_from_bytes((const uint8_t *)headers[i], (size_t)(colon - headers[i]));
    r->headers[i].value = femu_slice_from_cstr(colon + 2);
  }
  r->header_count = header_count;
  *status = 0U;
  return femu_ui_guard(femu_slice_from_cstr("0123456789abcdef"), r, status);
}

/* The browser policy over the pairwise table `verification/pict/ui-guard.tsv`, through the port: the expected answer
   follows the reference's order (a target the HTTP parser refuses, a preflight, the Origin, the Host, then the
   route and, under /ui/api, the token). A refused answer never carries the control token. */
static FEMU_TEST_NOINLINE void test_ui_1_guard_pict(void) {
  static const char *const k_methods[] = {"GET", "POST", "OPTIONS"};
  static const char *const k_areas[] = {"root", "page", "asset", "api_config", "api_hosting"};
  static const char *const k_hosts[] = {"loopback_ip", "localhost", "ipv6", "suffix_localhost", "foreign", "missing",
                                        "repeated"};
  static const char *const k_host_lines[] = {"Host: 127.0.0.1:4000\r\n", "Host: localhost:4000\r\n", "Host: [::1]:4000\r\n",
                                             "Host: foo.localhost:4000\r\n", "Host: attacker.example\r\n", "",
                                             "Host: localhost\r\nHost: localhost\r\n"};
  static const char *const k_origins[] = {"none", "loopback", "foreign", "null", "repeated"};
  static const char *const k_origin_lines[] = {"", "Origin: http://localhost:4000\r\n", "Origin: https://evil.example\r\n",
                                               "Origin: null\r\n",
                                               "Origin: http://localhost:4000\r\nOrigin: http://localhost:4000\r\n"};
  static const char *const k_tokens[] = {"right", "none", "wrong", "lower_scheme", "query_only"};
  static const char *const k_targets[] = {"plain", "control"};
  const char *asset = NULL;
  for (size_t i = 0U; i < femu_ui_bundle_file_count && asset == NULL; i++) {
    if (strcmp(femu_ui_bundle_files[i].path, "index.html") != 0) asset = femu_ui_bundle_files[i].path;
  }
  CHECK(asset != NULL);
  femu_server_t srv;
  ui1_start(&srv);
  FILE *fp = fopen("verification/pict/ui-guard.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  char *cols[8];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, admitted = 0U;
  static char req[4096];
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 8U) == 6U);
    int method = s3_pick(cols[0], k_methods, 3U), area = s3_pick(cols[1], k_areas, 5U);
    int host = s3_pick(cols[2], k_hosts, 7U), origin = s3_pick(cols[3], k_origins, 5U);
    int token = s3_pick(cols[4], k_tokens, 5U), target = s3_pick(cols[5], k_targets, 2U);
    CHECK(method >= 0 && area >= 0 && host >= 0 && origin >= 0 && token >= 0 && target >= 0);
    rows++;
    char path[256];
    switch (area) {
      case 0: snprintf(path, sizeof(path), "/"); break;
      case 1: snprintf(path, sizeof(path), "/ui/settings"); break;
      case 2: snprintf(path, sizeof(path), "/ui/%s", asset); break;
      case 3: snprintf(path, sizeof(path), "/ui/api/config"); break;
      default: snprintf(path, sizeof(path), "/ui/api/hosting"); break;
    }
    char query[160] = "";
    if (token == 4) snprintf(query, sizeof(query), "?token=%s", srv.control_token);
    if (target == 1) snprintf(query + strlen(query), sizeof(query) - strlen(query), "%sx=a\x01" "b", token == 4 ? "&" : "?");
    char auth[160] = "";
    if (token == 0) snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", srv.control_token);
    if (token == 2) snprintf(auth, sizeof(auth), "Authorization: Bearer %064d\r\n", 0);
    if (token == 3) snprintf(auth, sizeof(auth), "Authorization: bearer %s\r\n", srv.control_token);
    int n = snprintf(req, sizeof(req), "%s %s%s HTTP/1.1\r\n%s%s%sConnection: close\r\nContent-Length: 0\r\n\r\n",
                     k_methods[method], path, query, k_host_lines[host], k_origin_lines[origin], auth);
    CHECK(n > 0 && (size_t)n < sizeof(req));
    ui1_exchange(&srv, femu_ui_bound_port(&srv), (const uint8_t *)req, (size_t)n, UI1_RESP);
    unsigned want;
    bool get = method == 0;
    /* RFC 9112 section 3.2 rejects missing and repeated Host fields before the port guard. */
    if (target == 1 || host >= 5) {
      want = 400U;
    } else if (method == 2 || origin >= 2 || host >= 3) {
      want = 403U;
    } else if (area == 0) {
      want = get ? 302U : 404U;
    } else if (area <= 2) {
      want = get ? 200U : 405U;
    } else if (token != 0) {
      want = 403U;
    } else {
      want = get ? 200U : 405U;
    }
    unsigned got = ui1_status(g_ui1_resp);
    if (got != want) fprintf(stderr, "ui-guard row %zu (%s %s %s %s %s %s): want %u got %.300s\n", rows, cols[0], cols[1],
                             cols[2], cols[3], cols[4], cols[5], want, g_ui1_resp);
    CHECK(got == want);
    bool reveals = want == 200U && (area == 1 || area == 3);
    if (!reveals) CHECK(strstr(g_ui1_resp, srv.control_token) == NULL);
    if (want != 400U && want != 403U) admitted++;
  }
  fclose(fp);
  CHECK(rows >= 40U && admitted > 0U);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_ui_1_guard_unit(void) {
  static const char k_host_long[] = "FORBIDDEN_HOST : the UI answers only to localhost / 127.0.0.1 / [::1]";
  static const char k_token[] =
      "CONTROL_TOKEN_REQUIRED : requests to the UI API need Authorization: Bearer <control token>";
  uint16_t st = 0U;
  const char *h_ok[] = {"Host: localhost", "Authorization: Bearer 0123456789abcdef"};
  CHECK(ui1_guard("GET", "/ui/api/config", "", h_ok, 2U, &st) == NULL && st == 0U);
  CHECK(ui1_guard("GET", "/ui/", "", h_ok, 1U, &st) == NULL);
  /* The bearer value is trimmed (reference `str::trim`); another scheme, case or value is not the token. */
  const char *h_trim[] = {"Host: localhost", "Authorization: Bearer  0123456789abcdef "};
  CHECK(ui1_guard("GET", "/ui/api/config", "", h_trim, 2U, &st) == NULL);
  static const char *const k_bad_auth[] = {"Authorization: bearer 0123456789abcdef", "Authorization: Bearer 0123456789abcdeF",
                                           "Authorization: Bearer 0123456789abcde", "Authorization: Bearer ",
                                           "Authorization: Basic 0123456789abcdef", "Authorization: Bearer 0123456789abcdef0"};
  for (size_t i = 0U; i < sizeof(k_bad_auth) / sizeof(k_bad_auth[0]); i++) {
    const char *h[] = {"Host: localhost", k_bad_auth[i]};
    const char *m = ui1_guard("GET", "/ui/api/config", "", h, 2U, &st);
    CHECK(m != NULL && strcmp(m, k_token) == 0 && st == 403U);
  }
  /* `/ui/api` itself is an API path; `/ui/apix` is not. */
  CHECK(ui1_guard("GET", "/ui/api", "", h_ok, 1U, &st) != NULL && st == 403U);
  CHECK(ui1_guard("GET", "/ui/apix", "", h_ok, 1U, &st) == NULL);
  /* A token in the query is not read. */
  CHECK(ui1_guard("GET", "/ui/api/config", "token=0123456789abcdef", h_ok, 1U, &st) != NULL && st == 403U);
  /* Origin: a loopback one passes, a foreign one, `null` or two of them do not, on any path. */
  const char *h_lo[] = {"Host: localhost", "Origin: http://localhost:4000", "Authorization: Bearer 0123456789abcdef"};
  CHECK(ui1_guard("GET", "/ui/api/config", "", h_lo, 3U, &st) == NULL);
  static const char *const k_bad_origin[] = {"Origin: https://evil.example", "Origin: null"};
  for (size_t i = 0U; i < 2U; i++) {
    const char *h[] = {"Host: localhost", k_bad_origin[i], "Authorization: Bearer 0123456789abcdef"};
    const char *m = ui1_guard("GET", "/ui/", "", h, 3U, &st);
    CHECK(m != NULL && strcmp(m, "FORBIDDEN_ORIGIN") == 0 && st == 403U);
  }
  const char *h_two_origins[] = {"Host: localhost", "Origin: http://localhost", "Origin: http://localhost"};
  CHECK(ui1_guard("GET", "/ui/", "", h_two_origins, 3U, &st) != NULL && st == 403U);
  /* The Origin is judged before the Host (reference order). */
  const char *h_both_bad[] = {"Host: evil.example", "Origin: https://evil.example"};
  CHECK(strcmp(ui1_guard("GET", "/ui/", "", h_both_bad, 2U, &st), "FORBIDDEN_ORIGIN") == 0);
  /* OPTIONS: refused before anything else. */
  CHECK(strcmp(ui1_guard("OPTIONS", "/ui/", "", h_both_bad, 2U, &st), "FORBIDDEN_ORIGIN") == 0 && st == 403U);
  /* Host: missing, foreign, two of them. */
  const char *h_none[] = {"Authorization: Bearer 0123456789abcdef"};
  CHECK(strcmp(ui1_guard("GET", "/ui/", "", h_none, 1U, &st), k_host_long) == 0 && st == 403U);
  const char *h_foreign[] = {"Host: foo.localhost"};
  CHECK(strcmp(ui1_guard("GET", "/ui/", "", h_foreign, 1U, &st), k_host_long) == 0 && st == 403U);
  const char *h_two_hosts[] = {"Host: localhost", "Host: localhost"};
  CHECK(strcmp(ui1_guard("GET", "/ui/", "", h_two_hosts, 2U, &st), "FORBIDDEN_HOST") == 0 && st == 403U);
  /* Control characters in the path or the query: 400, after the Host. */
  static const char k_ctl[] = "INVALID_ARGUMENT : control characters in the request target";
  CHECK(strcmp(ui1_guard("GET", "/ui/a\x7f", "", h_ok, 1U, &st), k_ctl) == 0 && st == 400U);
  CHECK(strcmp(ui1_guard("GET", "/ui/", "a=\x1f", h_ok, 1U, &st), k_ctl) == 0 && st == 400U);
  CHECK(strcmp(ui1_guard("GET", "/ui/a\x01", "", h_foreign, 1U, &st), k_host_long) == 0);
  /* An empty expected token admits nobody. */
  femu_http1_req_t *r = &g_ui1_req_parsed;
  CHECK(ui1_guard("GET", "/ui/api/config", "", h_ok, 2U, &st) == NULL);
  CHECK(femu_ui_guard(femu_slice_from_cstr(""), r, &st) != NULL && st == 403U);
}

#define UI1_DOCS "/ui/api/firestore/v1/projects/demo-ui/databases/(default)/documents"

/* Reference `firestore_front_runs_as_owner_and_streams_commits` (the request half). */
static FEMU_TEST_NOINLINE void test_ui_1_firestore_front(void) {
  femu_server_t srv;
  ui1_start(&srv);
  /* Rules that refuse every client: the front still writes and reads, as the owner. */
  CHECK(femu_services_set_rules(&srv.services,
                                femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match /databases/{d}/"
                                                     "documents { match /{p=**} { allow read, write: if false; } } }"),
                                NULL, NULL) == FEMU_CEL_OK);
  ui1_api(&srv, "PATCH", UI1_DOCS "/users/alice", "{\"fields\":{\"name\":{\"stringValue\":\"Alice\"}}}", UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"name\":\"projects/demo-ui/databases/(default)/documents/users/alice\""));
  char v[128];
  CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) && strncmp(v, "application/json", 16U) == 0);
  CHECK(ui1_header(g_ui1_resp, "x-content-type-options", v, sizeof(v)) && strcmp(v, "nosniff") == 0);
  CHECK(!ui1_header(g_ui1_resp, "access-control-allow-origin", v, sizeof(v)));
  ui1_api(&srv, "GET", UI1_DOCS "/users/alice", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"stringValue\":\"Alice\""));
  ui1_api(&srv, "POST", UI1_DOCS ":listCollectionIds", "{}", UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"collectionIds\":[\"users\"]"));
  ui1_api(&srv, "GET", UI1_DOCS "/users?pageSize=10", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "users/alice"));
  /* A GET without a body and a DELETE: the front never invents a body for them. */
  ui1_api(&srv, "DELETE", UI1_DOCS "/users/alice", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", UI1_DOCS "/users/alice", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, NULL));
  /* An error of the data port comes back as it is. */
  ui1_api(&srv, "GET", UI1_DOCS "/users/missing", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 404U, "NOT_FOUND"));
  /* The SDK's own port, with no credential, is refused by the same rules (the front's owner did not leak). */
  ui1_api(&srv, "PATCH", UI1_DOCS "/users/bob", "{\"fields\":{}}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  char resp[4096];
  static const char k_get[] =
      "GET /v1/projects/demo-ui/databases/(default)/documents/users/bob HTTP/1.1\r\nHost: localhost\r\nConnection: "
      "close\r\n\r\n";
  ui1_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)k_get, sizeof(k_get) - 1U, resp, sizeof(resp));
  CHECK(ui1_status(resp) == 403U);
  femu_server_destroy(&srv);
}

/* Reference `auth_front_reaches_admin_and_emulator_routes`. */
static FEMU_TEST_NOINLINE void test_ui_1_auth_front(void) {
  femu_server_t srv;
  ui1_start(&srv);
#define UI1_ADMIN "/ui/api/auth/identitytoolkit.googleapis.com/v1/projects/demo-ui"
  ui1_api(&srv, "POST", UI1_ADMIN "/accounts",
          "{\"email\":\"a@example.com\",\"password\":\"hunter22\",\"displayName\":\"A\"}", UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"localId\":\""));
  char uid[64] = {0};
  const char *at = strstr(ui1_body(g_ui1_resp), "\"localId\":\"") + 11;
  memcpy(uid, at, (size_t)(strchr(at, '"') - at));
  ui1_api(&srv, "GET", UI1_ADMIN "/accounts:batchGet?maxResults=10", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"email\":\"a@example.com\""));
  ui1_api(&srv, "POST", UI1_ADMIN "/accounts:sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a@example.com\"}",
          UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", "/ui/api/auth/emulator/v1/projects/demo-ui/oobCodes", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"email\":\"a@example.com\""));
  /* The action link points at the Auth listener (the control port), not at the UI. */
  char link[64];
  snprintf(link, sizeof(link), "http://127.0.0.1:%u/", (unsigned)srv.bound_http_port);
  CHECK(strstr(ui1_body(g_ui1_resp), link) != NULL);
  /* The admin update the users page sends (claims and the disabled flag); a disabled user gets no more codes. */
  char body[256];
  snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"customAttributes\":\"{\\\"role\\\":\\\"admin\\\"}\","
                               "\"disableUser\":true}", uid);
  ui1_api(&srv, "POST", UI1_ADMIN "/accounts:update", body, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", UI1_ADMIN "/accounts:batchGet?maxResults=10", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"disabled\":true"));
  ui1_api(&srv, "POST", UI1_ADMIN "/accounts:sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a@example.com\"}",
          UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 400U, "USER_DISABLED"));
  ui1_api(&srv, "GET", "/ui/api/auth/emulator/v1/projects/demo-ui/config", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "DELETE", "/ui/api/auth/emulator/v1/projects/demo-ui/accounts", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", UI1_ADMIN "/accounts:batchGet?maxResults=10", NULL, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 200U && strstr(ui1_body(g_ui1_resp), "a@example.com") == NULL);
  /* Client routes and other prefixes are not exposed through the UI. */
  static const char k_not_exposed[] =
      "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : only project-scoped Identity Toolkit and emulator routes are "
      "exposed\"}}";
  ui1_api(&srv, "POST", "/ui/api/auth/identitytoolkit.googleapis.com/v1/accounts:signUp", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_not_exposed));
  ui1_api(&srv, "POST", "/ui/api/auth/securetoken.googleapis.com/v1/token", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_not_exposed));
  ui1_api(&srv, "GET", "/ui/api/auth/emulator/v1/projectsx/oobCodes", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_not_exposed));
  /* A dot segment cannot climb from a project route to a client route. */
  ui1_api(&srv, "POST", UI1_ADMIN "/../../accounts:signUp", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 400U, NULL));
  /* Minting an ID token for an unknown user returns 404 USER_NOT_FOUND. */
  ui1_api(&srv, "POST", "/ui/api/auth/emulator/v1/projects/demo-ui/accounts:mintIdToken", "{\"localId\":\"x\"}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, "{\"error\":{\"code\":404,\"message\":\"USER_NOT_FOUND\"}}"));
  femu_server_destroy(&srv);
}

/* Reference `storage_front_lists_uploads_downloads_and_deletes`, `buckets_are_listed_per_session_project...`. */
static FEMU_TEST_NOINLINE void test_ui_1_storage_front(void) {
  femu_server_t srv;
  for (unsigned strict = 0; strict < 2; strict++) {
    femu_profile_t profile;
    femu_profile_init(&profile);
    femu_profile_set(&profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_server_config_t cfg = {.project_id = "demo-ui", .profile = &profile, .storage_port_enabled = true};
    femu_ui_enable(&cfg, 0U);
    CHECK(femu_server_init(&srv, &cfg));
    CHECK(srv.bound_storage_port != 0U);
    char upload_headers[256];
    snprintf(upload_headers, sizeof(upload_headers), "%sContent-Type: text/plain\r\n", ui1_token(&srv));
    ui1_send_ex(&srv, "POST", "/ui/api/storage/upload/storage/v1/b/demo-ui.appspot.com/o?uploadType=media&name=dir%2Fhello.txt",
                "127.0.0.1:4000", upload_headers, "hello", 5U, UI1_RESP);
    CHECK(ui1_status(g_ui1_resp) == 200U);
    ui1_api(&srv, "PATCH", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o/dir%2Fhello.txt?ifMetagenerationMatch=999",
            "{\"contentType\":\"text/html\"}", UI1_RESP);
    CHECK(ui1_status(g_ui1_resp) == 412U);
    ui1_api(&srv, "PATCH", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o/dir%2Fhello.txt?ifGenerationMatch=0",
            "{\"contentType\":\"text/html\"}", UI1_RESP);
    CHECK(ui1_status(g_ui1_resp) == 412U);
    ui1_api(&srv, "PATCH", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o/dir%2Fhello.txt?ifMetagenerationMatch=1",
            "{\"contentType\":\"text/html\"}", UI1_RESP);
    CHECK(ui1_status(g_ui1_resp) == 200U);
    femu_server_destroy(&srv);
  }
  ui1_start(&srv);
  ui1_api(&srv, "GET", "/ui/api/storage/buckets", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U,
               "{\"buckets\":[{\"default\":true,\"name\":\"demo-ui.appspot.com\",\"project\":\"demo-ui\"},{\"default\":false,"
               "\"name\":\"demo-ui.firebasestorage.app\",\"project\":\"demo-ui\"}]}"));
  ui1_api(&srv, "GET", "/ui/api/storage/buckets?project=demo-ui", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", "/ui/api/storage/buckets?project=demo-z", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session owns project \\\"demo-z\\\"\"}}"));
  /* A session's project with declared buckets. */
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions", "{\"project\":\"demo-two\",\"buckets\":[\"extra-b\"]}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", "/ui/api/storage/buckets?project=demo-two", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U,
               "{\"buckets\":[{\"default\":true,\"name\":\"demo-two.appspot.com\",\"project\":\"demo-two\"},{\"default\":"
               "false,\"name\":\"demo-two.firebasestorage.app\",\"project\":\"demo-two\"},{\"default\":false,\"name\":"
               "\"extra-b\",\"project\":\"demo-two\"}]}"));

  char headers[256];
  snprintf(headers, sizeof(headers), "%sContent-Type: text/plain\r\n", ui1_token(&srv));
  ui1_send_ex(&srv, "POST",
              "/ui/api/storage/upload/storage/v1/b/demo-ui.appspot.com/o?uploadType=media&name=dir%2Fhello.txt",
              "127.0.0.1:4000", headers, "hello", 5U, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"name\":\"dir/hello.txt\""));
  ui1_api(&srv, "GET", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o?prefix=dir%2F&delimiter=%2F", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"name\":\"dir/hello.txt\""));
  ui1_api(&srv, "GET", "/ui/api/storage/download/storage/v1/b/demo-ui.appspot.com/o/dir%2Fhello.txt?alt=media", NULL,
          UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, "hello"));
  char v[128];
  CHECK(ui1_header(g_ui1_resp, "content-disposition", v, sizeof(v)) && strcmp(v, "attachment") == 0);
  CHECK(ui1_header(g_ui1_resp, "x-content-type-options", v, sizeof(v)) && strcmp(v, "nosniff") == 0);
  CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) && strncmp(v, "text/plain", 10U) == 0);
  /* An HTML object is a download too, never a page of this origin. */
  snprintf(headers, sizeof(headers), "%sContent-Type: text/html\r\n", ui1_token(&srv));
  ui1_send_ex(&srv, "POST", "/ui/api/storage/upload/storage/v1/b/demo-ui.appspot.com/o?uploadType=media&name=x.html",
              "127.0.0.1:4000", headers, "<script>1</script>", 18U, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", "/ui/api/storage/download/storage/v1/b/demo-ui.appspot.com/o/x.html?alt=media", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  CHECK(ui1_header(g_ui1_resp, "content-disposition", v, sizeof(v)) && strcmp(v, "attachment") == 0);
  CHECK(ui1_header(g_ui1_resp, "x-content-type-options", v, sizeof(v)) && strcmp(v, "nosniff") == 0);
  ui1_api(&srv, "DELETE", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o/dir%2Fhello.txt", NULL, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 200U || ui1_status(g_ui1_resp) == 204U);
  ui1_api(&srv, "GET", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o/dir%2Fhello.txt", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, NULL));
  /* The Firebase protocol and other prefixes are not exposed. */
  static const char k_json_only[] = "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : only the JSON API is exposed\"}}";
  ui1_api(&srv, "GET", "/ui/api/storage/v0/b/demo-ui.appspot.com/o", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_json_only));
  ui1_api(&srv, "GET", "/ui/api/storage/storage/v1x/b", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_json_only));
  ui1_api(&srv, "GET", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o/%2e%2e", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 400U, NULL));
  femu_server_destroy(&srv);
}

/* Reference `control_front_moves_the_clock_and_manages_snapshots`: the front answers what the control port answers. */
static FEMU_TEST_NOINLINE void test_ui_1_control_front(void) {
  femu_server_t srv;
  ui1_start(&srv);
  static char direct[65536];
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default/clock:advance", "{\"seconds\":60}", UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "2026-08-29T12:01:00"));
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default/snapshots", "{\"name\":\"seeded\"}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", "/ui/api/control/v1/sessions/default/snapshots", NULL, UI1_RESP);
  /* This build's control port answers the count of retained snapshots (not their names). */
  CHECK(ui1_has(g_ui1_resp, 200U, "\"retained\":1"));
  /* The same request on the control port answers the same body. */
  static const char k_snap[] =
      "GET /v1/sessions/default/snapshots HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  ui1_exchange(&srv, srv.bound_http_port, (const uint8_t *)k_snap, sizeof(k_snap) - 1U, direct, sizeof(direct));
  CHECK(strcmp(ui1_body(direct), ui1_body(g_ui1_resp)) == 0);
  const char *paths[] = {"/health/live", "/v1/sessions/default", "/v1/sessions/default/snapshots"};
  const char *allow[] = {"GET", "GET, DELETE", "GET, POST"};
  const char *verbs[] = {"GET", "POST", "PUT", "DELETE", "PATCH"};
  for (size_t i = 0; i < 3; ++i) {
    for (size_t j = 0; j < 5; ++j) {
      char request[256], proxy[128];
      int length = snprintf(request, sizeof request, "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", verbs[j], paths[i]);
      ui1_exchange(&srv, srv.bound_http_port, (const uint8_t *)request, (size_t)length, direct, sizeof direct);
      bool refused = strstr(allow[i], verbs[j]) == NULL;
      CHECK((ui1_status(direct) == 405U) == refused);
      if (!refused) continue;
      char methods[64];
      CHECK(ui1_header(direct, "allow", methods, sizeof methods) && !strcmp(methods, allow[i]));
      snprintf(proxy, sizeof proxy, "/ui/api/control%s", paths[i]);
      ui1_api(&srv, verbs[j], proxy, NULL, UI1_RESP);
      CHECK(ui1_header(g_ui1_resp, "allow", methods, sizeof methods) && !strcmp(methods, allow[i]));
      CHECK(ui1_is(g_ui1_resp, 405U, NULL));
    }
  }
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default:awaitIdle", "{}", UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"idle\":true"));
  ui1_api(&srv, "GET", "/ui/api/control/v1/rules", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", "/ui/api/control/health/ready", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, "{\"status\":\"ready\"}"));
  /* An empty body reaches a POST route as `{}` (reference `json_body`). */
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default/clock:freeze", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  /* The control port demands its token of this daemon too: the front presents it. */
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default/reset", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  static const char k_not_found[] = "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}";
  ui1_api(&srv, "GET", "/ui/api/control/other", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_not_found));
  ui1_api(&srv, "GET", "/ui/api/control/v1", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_not_found));
  ui1_api(&srv, "GET", "/ui/api/control/v1/../../identitytoolkit.googleapis.com/v1/projects/demo-ui/accounts:batchGet",
          NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 400U, NULL));
  femu_server_destroy(&srv);

  /* Under `--require-control-token` the control port demands the token of every caller: the front still works. */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  cfg.require_control_auth = true;
  femu_ui_enable(&cfg, 0U);
  CHECK(femu_server_init(&srv, &cfg));
  ui1_api(&srv, "GET", "/ui/api/control/v1/sessions/default/snapshots", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  ui1_api(&srv, "GET", "/ui/api/config", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"sessions\":[{\"name\":\"default\",\"project\":\"demo-ui\"}]"));
  ui1_api(&srv, "GET", "/ui/api/auth/emulator/v1/projects/demo-ui/oobCodes", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  femu_server_destroy(&srv);
}

/* Reference `database_is_explicitly_unavailable_when_not_wired`, `pubsub_front_reports_unavailable_when_unconfigured`,
   the remote config, functions, hosting and App Check answers of a runtime without them. */
static FEMU_TEST_NOINLINE void test_ui_1_unwired(void) {
  femu_server_t srv;
  ui1_start(&srv);
  ui1_api(&srv, "GET", "/ui/api/database/instances?session=default&project=demo-ui", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 503U, "{\"error\":{\"code\":503,\"message\":\"Realtime Database is not enabled\"}}"));
  ui1_api(&srv, "GET", "/ui/api/pubsub/v1/projects/demo-ui/topics", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 503U,
               "{\"error\":{\"code\":503,\"message\":\"UNAVAILABLE : Pub/Sub is not running (include pubsub in --only)\"}}"));
  ui1_api(&srv, "GET", "/ui/api/remoteconfig/v1/projects/demo-ui/remoteConfig", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, "{}\n"));
  ui1_api(&srv, "GET", "/ui/api/functions", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, "{\"configured\":false,\"deadLetters\":[],\"functions\":[],\"history\":[]}"));
  ui1_api(&srv, "GET", "/ui/api/control/v1/sessions/default/functions", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, "{\"functions\":[]}"));
  static const char k_no_runtime[] = "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no functions runtime is configured\"}}";
  /* Reference `sse::functions_logs`: the runtime check answers before the stream starts. */
  ui1_api(&srv, "GET", "/ui/api/functions/logs", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_no_runtime));
  ui1_api(&srv, "POST", "/ui/api/functions/hello:invoke", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_no_runtime));
  ui1_api(&srv, "POST", "/ui/api/functions/hello:enqueue", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_no_runtime));
  ui1_api(&srv, "GET", "/ui/api/functions/alerts", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 405U, "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  ui1_api(&srv, "POST", "/ui/api/functions/alerts", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_no_runtime));
  ui1_api(&srv, "GET", "/ui/api/hosting", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, "{\"served\":false}"));
  ui1_api(&srv, "POST", "/ui/api/hosting", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 405U, NULL));
  ui1_api(&srv, "GET", "/ui/api/appcheck/config?project=demo-ui", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, "{\"apps\":[],\"enabled\":false,\"kid\":null,\"modes\":[]}"));
  char v[64];
  CHECK(ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-store") == 0);
  ui1_api(&srv, "POST", "/ui/api/appcheck/config", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 405U, NULL));
  ui1_api(&srv, "GET", "/ui/api/appcheck/projects/demo-ui/apps/1:1:web:1/debugTokens", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U,
               "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : App Check is not enabled in this runtime "
               "(appCheck.enabled)\"}}"));
  ui1_api(&srv, "GET", "/ui/api/appcheck/other", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U,
               "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : only the configuration summary and the debug-token "
               "routes are exposed\"}}"));
  ui1_api(&srv, "GET", "/ui/api/nothing", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}"));
  femu_server_destroy(&srv);

  /* With App Check served, the debug-token routes reach the control port's management routes with the token. */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  cfg.appcheck_config_json =
      "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"appId\":\"1:123:web:abc\",\"projectId\":\"demo-ui\","
      "\"projectNumber\":\"123\"}]}}";
  femu_ui_enable(&cfg, 0U);
  CHECK(femu_server_init(&srv, &cfg));
  ui1_api(&srv, "GET", "/ui/api/appcheck/projects/demo-ui/apps/1:123:web:abc/debugTokens", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  CHECK(ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-store") == 0);
  ui1_api(&srv, "GET", "/ui/api/appcheck/config", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"enabled\":true"));
  CHECK(ui1_has(g_ui1_resp, 200U, "\"modes\":[{\"mode\":\"off\",\"service\":\"auth\"},{\"mode\":\"off\",\"service\":"
                                  "\"firestore\"},{\"mode\":\"off\",\"service\":\"storage\"}]"));
  ui1_api(&srv, "GET", "/ui/api/config", NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"appCheckEnabled\":true"));
  femu_server_destroy(&srv);
}

/* Reference app_check_config: registration order, project selection, and live public counts/key state. */
static FEMU_TEST_NOINLINE void test_ui_1_appcheck_summary(void) {
  static const char target[] = "/ui/api/appcheck/config";
  static const char management[] = "/ui/api/appcheck/projects/demo-ui/apps/1:123:web:a/debugTokens";
  static const char digest[] = "0101010101010101010101010101010101010101010101010101010101010101";
  static const char secret[] = "5f0787dc-8de6-412e-90a2-c0c2cb72d47c";
  static const struct {
    const char *name;
    const char *query;
    bool local, foreign, replacement;
  } filters[] = {
      {"all", "", true, true, true},
      {"exact", "?project=demo-ui", true, false, false},
      {"encoded", "?project=demo%2Dui", true, false, false},
      {"foreign", "?project=other", false, true, false},
      {"missing", "?project=missing", false, false, false},
      {"empty", "?project=", false, false, false},
      {"bare", "?project", false, false, false},
      {"first", "?project=demo-ui&project=other", true, false, false},
      {"oversize", "?project=demo-uiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false, false, false},
      {"lossy", "?project=%FF", false, false, true},
      {"truncated", "?project=%F0%9F%92", false, false, true},
      {"replacement", "?project=%EF%BF%BD", false, false, true},
  };
  femu_server_config_t cfg = {0};
  cfg.project_id = "demo-ui";
  char config[1024];
  snprintf(config, sizeof(config),
           "{\"appCheck\":{\"enabled\":true,\"tokenTtlSeconds\":1800,\"services\":{\"auth\":\"unenforced\","
           "\"firestore\":\"enforced\"},\"apps\":["
           "{\"appId\":\"1:999:web:b\",\"projectId\":\"other\",\"projectNumber\":\"999\",\"enabled\":false},"
           "{\"appId\":\"1:888:web:r\",\"projectId\":\"\\uFFFD\",\"projectNumber\":\"888\"},"
           "{\"appId\":\"1:123:web:z\\\"\\\\\",\"projectId\":\"demo-ui\",\"projectNumber\":\"123\"},"
           "{\"appId\":\"1:123:web:a\",\"projectId\":\"demo-ui\",\"projectNumber\":\"123\",\"debugTokenSha256\":[\"%s\"]}]}}",
           digest);
  femu_ui_enable(&cfg, 0U);
  femu_server_t srv;
  /* Install a cold registry directly to exercise the summary independently of daemon prewarming. */
  CHECK(femu_server_init(&srv, &cfg));
  char config_err[128];
  CHECK(femu_appcheck_configure(srv.services.appcheck, femu_slice_from_cstr(config), config_err, sizeof(config_err)));
  for (int ready = 0; ready <= 1; ready++) {
    char key[64] = "null";
    if (ready) {
      const char *kid = femu_appcheck_key_id(srv.services.appcheck);
      CHECK(kid != NULL);
      snprintf(key, sizeof(key), "\"%s\"", kid);
    }
    for (int dynamic = 0; dynamic <= 1; dynamic++) {
      char delete_path[256];
      if (dynamic) {
        char body[100], token_id[40];
        snprintf(body, sizeof(body), "{\"debugToken\":\"%s\"}", secret);
        ui1_api(&srv, "POST", management, body, UI1_RESP);
        CHECK(ui1_status(g_ui1_resp) == 200U);
        const char *id = strstr(ui1_body(g_ui1_resp), "\"tokenId\":\"");
        CHECK(id != NULL && sscanf(id, "\"tokenId\":\"%39[^\"]", token_id) == 1);
        snprintf(delete_path, sizeof(delete_path), "%s/%s", management, token_id);
      }
      FILE *fp = fopen("verification/pict/ui-appcheck-summary.tsv", "r");
      CHECK(fp != NULL);
      char line[128];
      CHECK(fgets(line, sizeof(line), fp) != NULL);
      size_t tested = 0U;
      while (fgets(line, sizeof(line), fp) != NULL) {
        char filter[16], tokens[16], signer[16];
        CHECK(sscanf(line, "%15s %15s %15s", filter, tokens, signer) == 3);
        if (strcmp(tokens, dynamic ? "dynamic" : "static") != 0 || strcmp(signer, ready ? "ready" : "cold") != 0) {
          continue;
        }
        size_t i = 0U;
        while (i < sizeof(filters) / sizeof(filters[0]) && strcmp(filter, filters[i].name) != 0) i++;
        CHECK(i < sizeof(filters) / sizeof(filters[0]));
        char path[160], apps[700], body[1100], cache[32];
        snprintf(path, sizeof(path), "%s%s", target, filters[i].query);
        apps[0] = '\0';
        if (filters[i].local) {
          snprintf(apps, sizeof(apps),
                   "{\"appId\":\"1:123:web:a\",\"dynamicTokenCount\":%d,\"enabled\":true,\"projectId\":\"demo-ui\","
                   "\"projectNumber\":\"123\",\"staticDigestCount\":1},"
                   "{\"appId\":\"1:123:web:z\\\"\\\\\",\"dynamicTokenCount\":0,\"enabled\":true,\"projectId\":\"demo-ui\","
                   "\"projectNumber\":\"123\",\"staticDigestCount\":0}", dynamic);
        }
        if (filters[i].foreign) {
          size_t len = strlen(apps);
          snprintf(apps + len, sizeof(apps) - len,
                   "%s{\"appId\":\"1:999:web:b\",\"dynamicTokenCount\":0,\"enabled\":false,\"projectId\":\"other\","
                   "\"projectNumber\":\"999\",\"staticDigestCount\":0}", len > 0U ? "," : "");
        }
        if (filters[i].replacement) {
          size_t len = strlen(apps);
          snprintf(apps + len, sizeof(apps) - len,
                   "%s{\"appId\":\"1:888:web:r\",\"dynamicTokenCount\":0,\"enabled\":true,\"projectId\":\"\xEF\xBF\xBD\","
                   "\"projectNumber\":\"888\",\"staticDigestCount\":0}", len > 0U ? "," : "");
        }
        snprintf(body, sizeof(body),
                 "{\"apps\":[%s],\"enabled\":true,\"kid\":%s,\"modes\":[{\"mode\":\"unenforced\",\"service\":\"auth\"},"
                 "{\"mode\":\"enforced\",\"service\":\"firestore\"},{\"mode\":\"off\",\"service\":\"storage\"}],"
                 "\"tokenTtlSeconds\":1800}", apps, key);
        ui1_api(&srv, "GET", path, NULL, UI1_RESP);
        CHECK(ui1_is(g_ui1_resp, 200U, body));
        CHECK(ui1_header(g_ui1_resp, "cache-control", cache, sizeof(cache)) && strcmp(cache, "no-store") == 0);
        CHECK(strstr(ui1_body(g_ui1_resp), digest) == NULL && strstr(ui1_body(g_ui1_resp), secret) == NULL);
        tested++;
      }
      CHECK(tested > 0U && fclose(fp) == 0);
      if (dynamic) {
        ui1_api(&srv, "DELETE", delete_path, NULL, UI1_RESP);
        CHECK(ui1_status(g_ui1_resp) == 200U);
        ui1_api(&srv, "GET", target, NULL, UI1_RESP);
        CHECK(ui1_has(g_ui1_resp, 200U, "\"appId\":\"1:123:web:a\",\"dynamicTokenCount\":0"));
      }
    }
  }
  femu_server_destroy(&srv);

  /* Explicitly enabled App Check is already ready before the first browser request. */
  cfg.appcheck_config_json = config;
  CHECK(femu_server_init(&srv, &cfg));
  ui1_api(&srv, "GET", target, NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"kid\":\"fireemu-app-check-"));
  femu_server_destroy(&srv);
}

/* Test-build state that distinguishes an idle signer from a pending worker. */
extern bool femu_appcheck_debug_key_started(const femu_appcheck_t *ac);

/* The UI observes the implicit key, while JWKS waits for the same worker if it is still preparing it. */
/* Named snapshot restore replaces App Check registrations and leaves unrelated projects live. */
static FEMU_TEST_NOINLINE void test_ui_1_appcheck_named_snapshot(void) {
  static const char scoped[] = "/ui/api/appcheck/projects/demo-named/apps/1:11:web:scope/debugTokens";
  static const char daemon[] = "/ui/api/appcheck/projects/demo-ui/apps/1:22:web:other/debugTokens";
  static const char scope_config[] = "/ui/api/appcheck/config?project=demo-named";
  static const char daemon_config[] = "/ui/api/appcheck/config?project=demo-ui";
  static const char doc[] =
      "/ui/api/firestore/v1/projects/demo-named/databases/(default)/documents/items/after";
  static const char secret[] = "deadbeef-0000-4000-8000-000000000055";
  static const char config[] =
      "{\"enabled\":true,\"apps\":[{\"projectId\":\"demo-named\",\"projectNumber\":\"11\",\"appId\":\"1:11:web:scope\"},"
      "{\"projectId\":\"demo-ui\",\"projectNumber\":\"22\",\"appId\":\"1:22:web:other\"}]}";
  FILE *table = fopen("verification/pict/appcheck-named-snapshot.tsv", "r");
  CHECK(table != NULL);
  char row[96];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t cases = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char captured[16], change[16], restore[24];
    CHECK(sscanf(row, "%15s %15s %23s", captured, change, restore) == 3);
    bool had_token = strcmp(captured, "Registered") == 0;
    bool add = strcmp(change, "Add") == 0;
    bool fail = strcmp(restore, "EntropyFailure") == 0;
    CHECK(had_token || strcmp(captured, "Empty") == 0);
    CHECK(add || strcmp(change, "Delete") == 0);
    CHECK(fail || strcmp(restore, "Success") == 0);

    femu_server_config_t cfg = {.project_id = "demo-ui"};
    femu_ui_enable(&cfg, 0U);
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    char err[128], auth[128], body[128], del[160];
    CHECK(femu_appcheck_configure(srv.services.appcheck, femu_slice_from_cstr(config), err, sizeof(err)));
    s3_bearer(&srv, auth);
    s3_ctl(&srv, "POST", "/v1/sessions", auth, "{\"project\":\"demo-named\",\"name\":\"named\"}", UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 200U, NULL));
    if (had_token) {
      snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"displayName\":\"captured\"}", secret);
      ui1_api(&srv, "POST", scoped, body, UI1_RESP);
      CHECK(ui1_has(g_ui1_resp, 200U, "\"tokenId\":\"dbg-1\""));
    }
    s3_ctl(&srv, "POST", "/v1/sessions/named/snapshots", auth, "{\"name\":\"cp\"}", UI1_RESP);
    CHECK(ui1_has(g_ui1_resp, 200U, "\"app check\""));
    if (add) {
      snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"displayName\":\"later\"}", secret);
      ui1_api(&srv, "POST", scoped, body, UI1_RESP);
      CHECK(ui1_is(g_ui1_resp, 200U, NULL));
    } else {
      snprintf(del, sizeof(del), "%s/dbg-1", scoped);
      ui1_api(&srv, "DELETE", del, NULL, UI1_RESP);
      CHECK(ui1_is(g_ui1_resp, 200U, NULL));
    }
    snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"displayName\":\"unrelated\"}", secret);
    ui1_api(&srv, "POST", daemon, body, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 200U, NULL));
    ui1_api(&srv, "PATCH", doc, "{\"fields\":{\"v\":{\"integerValue\":\"1\"}}}", UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 200U, NULL));

    char before[33], after[33], daemon_before[33], daemon_after[33];
    femu_slice_t named_project = femu_slice_from_cstr("demo-named");
    femu_slice_t default_project = femu_slice_from_cstr("demo-ui");
    CHECK(femu_appcheck_project_epoch_text(srv.services.appcheck, named_project, before));
    CHECK(femu_appcheck_project_epoch_text(srv.services.appcheck, default_project, daemon_before));
    if (fail) femu_crypto_debug_fail_random(1U);
    s3_ctl(&srv, "POST", "/v1/sessions/named/snapshots/cp:restore", auth, NULL, UI1_RESP);
    if (fail) femu_crypto_debug_fail_random(0U);
    CHECK(ui1_is(g_ui1_resp, fail ? 500U : 200U, NULL));
    CHECK(femu_appcheck_project_epoch_text(srv.services.appcheck, named_project, after));
    CHECK(femu_appcheck_project_epoch_text(srv.services.appcheck, default_project, daemon_after));
    CHECK((strcmp(before, after) == 0) == fail);
    CHECK(strcmp(daemon_before, daemon_after) == 0);

    ui1_api(&srv, "GET", daemon_config, NULL, UI1_RESP);
    CHECK(ui1_has(g_ui1_resp, 200U, "\"dynamicTokenCount\":1"));
    unsigned count = fail ? (add ? (unsigned)had_token + 1U : 0U) : (unsigned)had_token;
    snprintf(body, sizeof(body), "\"dynamicTokenCount\":%u", count);
    ui1_api(&srv, "GET", scope_config, NULL, UI1_RESP);
    CHECK(ui1_has(g_ui1_resp, 200U, body));
    ui1_api(&srv, "GET", scoped, NULL, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 200U, NULL));
    CHECK((strstr(ui1_body(g_ui1_resp), "\"displayName\":\"captured\"") != NULL) == (had_token && (add || !fail)));
    CHECK((strstr(ui1_body(g_ui1_resp), "\"displayName\":\"later\"") != NULL) == (add && fail));
    ui1_api(&srv, "GET", doc, NULL, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, fail ? 200U : 404U, NULL));
    femu_server_destroy(&srv);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0 && cases > 0U);
}

static FEMU_TEST_NOINLINE void test_ui_1_appcheck_implicit(void) {
  femu_server_config_t cfg = {.project_id = "demo-ui",
                              .appcheck_config_json = "{\"appCheck\":{\"debugTokens\":\"any\"}}"};
  femu_ui_enable(&cfg, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(femu_appcheck_debug_key_started(srv.services.appcheck));
  static const char summary[] = "/ui/api/appcheck/config";
  ui1_api(&srv, "GET", summary, NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"enabled\":true"));
  CHECK(ui1_has(g_ui1_resp, 200U, "\"apps\":[]") && ui1_has(g_ui1_resp, 200U, "\"tokenTtlSeconds\":3600"));
  static const char jwks[] = "GET /v1/jwks HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  ui1_exchange(&srv, srv.bound_http_port, (const uint8_t *)jwks, sizeof(jwks) - 1U, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"kid\":\"fireemu-app-check-"));
  char key_field[64];
  const char *key = strstr(ui1_body(g_ui1_resp), "\"kid\":\"");
  CHECK(key != NULL && sscanf(key, "%63[^,]", key_field) == 1);
  ui1_api(&srv, "GET", summary, NULL, UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, key_field));
  femu_server_destroy(&srv);

  /* Shutdown can occur while the key is still being prepared. */
  CHECK(femu_server_init(&srv, &cfg));
  femu_server_destroy(&srv);
}

/* The service selection table preserves configured admission on the C server's shared listeners. */
static FEMU_TEST_NOINLINE void test_ui_1_appcheck_startup_pict(void) {
  static const struct {
    const char *name;
    const char *config;
    bool open;
    bool enabled;
    femu_appcheck_mode_t auth;
    femu_appcheck_mode_t firestore;
  } blocks[] = {
      {"absent", NULL, false, false, FEMU_APPCHECK_MODE_OFF, FEMU_APPCHECK_MODE_OFF},
      {"empty", "{\"appCheck\":{}}", false, false, FEMU_APPCHECK_MODE_OFF, FEMU_APPCHECK_MODE_OFF},
      {"any", "{\"appCheck\":{\"debugTokens\":\"any\"}}", true, false, FEMU_APPCHECK_MODE_OFF, FEMU_APPCHECK_MODE_OFF},
      {"offAny", "{\"appCheck\":{\"enabled\":false,\"debugTokens\":\"any\"}}", false, false,
       FEMU_APPCHECK_MODE_OFF, FEMU_APPCHECK_MODE_OFF},
      {"enabled", "{\"appCheck\":{\"enabled\":true}}", false, true, FEMU_APPCHECK_MODE_OFF, FEMU_APPCHECK_MODE_OFF},
      {"authEnforced", "{\"appCheck\":{\"enabled\":true,\"services\":{\"auth\":\"enforced\"}}}", false, true,
       FEMU_APPCHECK_MODE_ENFORCED, FEMU_APPCHECK_MODE_OFF},
      {"firestoreUnenforced", "{\"appCheck\":{\"enabled\":true,\"services\":{\"firestore\":\"unenforced\"}}}",
       false, true, FEMU_APPCHECK_MODE_OFF, FEMU_APPCHECK_MODE_UNENFORCED},
  };
  FILE *table = fopen("verification/pict/appcheck-startup.tsv", "r");
  CHECK(table != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t rows = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[16], name[24], only[16];
    CHECK(sscanf(row, "%15s %23s %15s", profile, name, only) == 3);
    size_t i = 0U;
    while (i < sizeof(blocks) / sizeof(blocks[0]) && strcmp(blocks[i].name, name) != 0) i++;
    CHECK(i < sizeof(blocks) / sizeof(blocks[0]));
    bool defaults = strcmp(only, "default") == 0;
    bool auth = defaults || strcmp(only, "auth") == 0;
    bool firestore = defaults || strcmp(only, "firestore") == 0;
    bool dependency = defaults || strcmp(only, "appcheck") == 0 || strcmp(only, "functions") == 0;
    bool development = strcmp(profile, "strict") == 0;
    bool implicit = blocks[i].open || (blocks[i].config == NULL && development);
    bool served = (dependency && (implicit || blocks[i].enabled)) ||
                  (auth && blocks[i].auth != FEMU_APPCHECK_MODE_OFF) ||
                  (firestore && blocks[i].firestore != FEMU_APPCHECK_MODE_OFF);
    char err[128];
    femu_product_selection_t selection;
    CHECK(femu_product_selection_parse(defaults ? NULL : only, &selection, err, sizeof(err)));
    femu_appcheck_t *ac = femu_appcheck_create();
    CHECK(ac != NULL);
    if (blocks[i].config != NULL) {
      CHECK(femu_appcheck_configure(ac, femu_slice_from_cstr(blocks[i].config), err, sizeof(err)));
    }
    femu_appcheck_select(ac, selection.appcheck_targets, development);
    CHECK(femu_appcheck_is_served(ac) == served && femu_appcheck_is_implicit(ac) == (served && implicit));
    CHECK(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_AUTH) == (auth ? blocks[i].auth : FEMU_APPCHECK_MODE_OFF));
    CHECK(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_FIRESTORE) ==
          (firestore ? blocks[i].firestore : FEMU_APPCHECK_MODE_OFF));
    CHECK(femu_appcheck_service_mode(ac, FEMU_APPCHECK_SVC_AUTH) == blocks[i].auth);
    CHECK(femu_appcheck_service_mode(ac, FEMU_APPCHECK_SVC_FIRESTORE) == blocks[i].firestore);
    femu_appcheck_destroy(ac);
    if (strcmp(name, "offAny") == 0) {
      femu_profile_t effective;
      femu_profile_init(&effective);
      femu_profile_set(&effective, strcmp(profile, "emulator") == 0 ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT);
      femu_profile_set_production_exact(&effective, strcmp(profile, "production") == 0);
      femu_server_config_t cfg = {.project_id = "demo-ui", .profile = &effective,
                                  .appcheck_config_json = blocks[i].config,
                                  .appcheck_targets = &selection.appcheck_targets};
      femu_server_t srv;
      CHECK(femu_server_init(&srv, &cfg));
      CHECK(!femu_appcheck_debug_key_started(srv.services.appcheck));
      femu_server_destroy(&srv);
    }
    rows++;
  }
  CHECK(rows >= 40U && fclose(table) == 0);
}

/* A forwarded path cannot leave its prefix: `.`, `..` and their percent-encoded spellings are refused. */
static FEMU_TEST_NOINLINE void test_ui_1_forward_path(void) {
  femu_server_t srv;
  ui1_start(&srv);
  static const char k_dot[] =
      "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : the path holds a dot segment\"}}";
  static const char *const k_targets[] = {
      "/ui/api/firestore/v1/../../emulator/v1/projects/demo-ui/oobCodes",
      "/ui/api/firestore/v1/%2e%2e/%2E%2E/emulator/v1/projects/demo-ui/oobCodes",
      "/ui/api/firestore/v1/projects/demo-ui/databases/(default)/documents/./a/b",
      "/ui/api/auth/emulator/v1/projects/demo-ui/..%2f..%2fx",
      "/ui/api/storage/storage/v1/b/x/o/a%2f..%2fb",
      "/ui/api/control/v1/sessions/..",
      "/ui/api/control/v1/%2e"};
  for (size_t i = 0U; i < sizeof(k_targets) / sizeof(k_targets[0]); i++) {
    ui1_api(&srv, "GET", k_targets[i], NULL, UI1_RESP);
    CHECK(ui1_is(g_ui1_resp, 400U, k_dot));
  }
  femu_server_destroy(&srv);
}

/* Reference `json_body`: an empty body is `{}`, a malformed one 400, one over 256 KiB 413 (Storage takes more). */
static FEMU_TEST_NOINLINE void test_ui_1_bodies(void) {
  femu_server_t srv;
  ui1_start(&srv);
  ui1_api(&srv, "PATCH", UI1_DOCS "/a/b", "{\"fields\":", UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 400U && strstr(ui1_body(g_ui1_resp), "INVALID_JSON_PAYLOAD") != NULL);
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default/clock:advance", "nope", UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 400U && strstr(ui1_body(g_ui1_resp), "INVALID_JSON_PAYLOAD") != NULL);
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default/clock:advance", "{\n\"x\":}", UI1_RESP);
  CHECK(strcmp(ui1_body(g_ui1_resp), "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD : expected value at line 2 column 5\"}}") == 0);
  static char big[FEMU_UI_MAX_JSON_BODY_BYTES + 64U];
  memset(big, ' ', sizeof(big) - 1U);
  big[0] = '{';
  big[sizeof(big) - 2U] = '}';
  big[sizeof(big) - 1U] = '\0';
  ui1_api(&srv, "PATCH", UI1_DOCS "/a/b", big, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 413U, "{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}"));
  /* Exactly the bound is accepted. */
  big[FEMU_UI_MAX_JSON_BODY_BYTES - 1U] = '}';
  big[FEMU_UI_MAX_JSON_BODY_BYTES] = '\0';
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default/clock:freeze", big, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  /* Storage takes an object larger than a JSON body. */
  static char obj[300U * 1024U];
  memset(obj, 'x', sizeof(obj));
  char headers[256];
  snprintf(headers, sizeof(headers), "%sContent-Type: application/octet-stream\r\n", ui1_token(&srv));
  ui1_send_ex(&srv, "POST", "/ui/api/storage/upload/storage/v1/b/demo-ui.appspot.com/o?uploadType=media&name=big.bin",
              "127.0.0.1:4000", headers, obj, sizeof(obj), UI1_RESP);
  CHECK(ui1_has(g_ui1_resp, 200U, "\"size\":\"307200\""));
  size_t got = 0U;
  ui1_api(&srv, "GET", "/ui/api/storage/download/storage/v1/b/demo-ui.appspot.com/o/big.bin?alt=media", NULL, UI1_RESP);
  got = strlen(ui1_body(g_ui1_resp));
  CHECK(ui1_status(g_ui1_resp) == 200U && got == sizeof(obj));
  femu_server_destroy(&srv);
}

/* Reads from `fd` (pumping the server) until `needle` is in `buf` past `len`, the spins run out or the peer closes. */
static size_t ui1_read_until(femu_server_t *srv, int fd, char *buf, size_t cap, size_t len, const char *needle) {
  for (int spin = 0; spin < 4000; spin++) {
    buf[len] = '\0';
    if (strstr(buf, needle) != NULL) break;
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, buf + len, cap - 1U - len);
    if (r > 0) len += (size_t)r;
    if (r == 0) break;
  }
  buf[len] = '\0';
  return len;
}

/* The Firestore watch stream (reference `firestore_watch`): `ready`, then `resync` after a write (this build does not
   list the changes), `reset` and the end after a reset; streams are bounded. */
static FEMU_TEST_NOINLINE void test_ui_1_firestore_watch(void) {
  femu_server_t srv;
  ui1_start(&srv);
  static char buf[16384];
  char req[512];
  int n = snprintf(req, sizeof(req),
                   "GET /ui/api/firestore/watch?project=demo-ui&database=(default) HTTP/1.1\r\nHost: localhost\r\n%s"
                   "Accept: text/event-stream\r\n\r\n",
                   ui1_token(&srv));
  int fd = m7_connect_loopback(femu_ui_bound_port(&srv));
  m7_send_all(&srv, fd, req, (size_t)n);
  size_t len = ui1_read_until(&srv, fd, buf, sizeof(buf), 0U, "event: ready\n");
  CHECK(strstr(buf, "HTTP/1.1 200 ") == buf && strstr(buf, "text/event-stream") != NULL);
  CHECK(strstr(buf, "event: ready\ndata: {\"database\":\"(default)\",\"project\":\"demo-ui\"}\n\n") != NULL);
  char v[64];
  CHECK(ui1_header(buf, "cache-control", v, sizeof(v)) && strcmp(v, "no-cache") == 0);
  ui1_api(&srv, "PATCH", UI1_DOCS "/users/alice", "{\"fields\":{}}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  len = ui1_read_until(&srv, fd, buf, sizeof(buf), len, "event: resync\n");
  CHECK(strstr(buf, "event: resync\ndata: {}\n\n") != NULL);
  /* No write, no event. */
  size_t before = len;
  for (int i = 0; i < 20; i++) (void)femu_server_step(&srv, 1);
  ssize_t r = read(fd, buf + len, sizeof(buf) - 1U - len);
  CHECK(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && len == before);
  /* A reset ends the stream with `reset`. */
  ui1_api(&srv, "POST", "/ui/api/control/v1/sessions/default/reset", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 200U, NULL));
  len = ui1_read_until(&srv, fd, buf, sizeof(buf), len, "event: reset\n");
  CHECK(strstr(buf, "event: reset\ndata: {}\n\n") != NULL);
  close(fd);
  /* The watch takes only GET. */
  ui1_api(&srv, "POST", "/ui/api/firestore/watch", "{}", UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 405U, "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"));
  /* Without a project the default one is watched. */
  n = snprintf(req, sizeof(req), "GET /ui/api/firestore/watch HTTP/1.1\r\nHost: localhost\r\n%s\r\n", ui1_token(&srv));
  fd = m7_connect_loopback(femu_ui_bound_port(&srv));
  m7_send_all(&srv, fd, req, (size_t)n);
  buf[0] = '\0';
  ui1_read_until(&srv, fd, buf, sizeof(buf), 0U, "event: ready\n");
  CHECK(strstr(buf, "data: {\"database\":null,\"project\":\"demo-ui\"}\n\n") != NULL);
  close(fd);
  for (int i = 0; i < 5; i++) (void)femu_server_step(&srv, 1);
  femu_server_destroy(&srv);
}

/* Starts `femu_cli up` (with `--ui-port <ui_port>` unless NULL) until it is ready, ends it by closing its stdin
   (`--owner-stdin`), and tells whether it named the UI's address on stdout. */
static bool ui1_cli_names_ui(const char *ui_port) {
  char dir[] = "/tmp/femu-ui1-XXXXXX";
  CHECK(mkdtemp(dir) != NULL);
  char ready[128], out_path[128];
  static char output[65536];
  snprintf(ready, sizeof(ready), "%s/ready.json", dir);
  snprintf(out_path, sizeof(out_path), "%s/stdout.txt", dir);
  int in[2];
  CHECK(pipe(in) == 0);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    int o = open("/dev/null", O_WRONLY), e = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (o < 0 || e < 0 || dup2(in[0], 0) < 0 || dup2(e, 1) < 0 || dup2(o, 2) < 0) _exit(127);
    close(in[1]);
    if (ui_port != NULL) {
      execl("./build/femu_cli", "femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--functions-port", "0",
            "--ui-port", ui_port, "--ready-file", ready, "--owner-stdin", (char *)NULL);
    } else {
      execl("./build/femu_cli", "femu_cli", "up", "--http-port", "0", "--firestore-port", "0", "--storage-port", "0", "--functions-port", "0",
            "--ready-file", ready, "--owner-stdin", (char *)NULL);
    }
    _exit(127);
  }
  close(in[0]);
  bool up = false;
  for (int spin = 0; spin < 2000 && !up; spin++) {
    int wstatus = 0;
    if (waitpid(pid, &wstatus, WNOHANG) == pid) break;
    up = access(ready, F_OK) == 0;
    if (!up) usleep(5000);
  }
  close(in[1]);
  int wstatus = 0;
  bool clean = waitpid(pid, &wstatus, 0) == pid && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0;
  s3_read_file(out_path, output, sizeof(output));
  /* The directory goes before any check can end the test. */
  (void)unlink(out_path);
  (void)unlink(ready);
  (void)rmdir(dir);
  CHECK(up && clean);
  static const char prefix[] = "  ui:               http://127.0.0.1:";
  const char *line = strstr(output, prefix);
  return line != NULL && strtoul(line + sizeof(prefix) - 1U, NULL, 10) > 0UL;
}

/* `femu_cli up --ui-port`: a port, `auto`, or 0 (off); anything else is a usage error. */
static FEMU_TEST_NOINLINE void test_ui_1_cli(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  femu_ui_enable(&cfg, 4123U);
  CHECK(cfg.product_ports[FEMU_UI_PRODUCT_SLOT].enabled && cfg.product_ports[FEMU_UI_PRODUCT_SLOT].port == 4123U);
  CHECK(cfg.product_ports[FEMU_UI_PRODUCT_SLOT].ready_env == NULL);
  CHECK(FEMU_UI_PRODUCT_SLOT < FEMU_SERVER_MAX_PRODUCT_PORTS);
  /* A server without the UI reports no port. */
  femu_server_t srv;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(femu_ui_bound_port(&srv) == 0U);
  femu_server_destroy(&srv);
  static const char *const k_bad[] = {"x", "-1", "65536", "", "4000x", "auto1"};
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "./build/femu_cli up --ui-port '%s' --http-port 0 --firestore-port 0 >/dev/null 2>&1",
             k_bad[i]);
    int rc = system(cmd);
    CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 2);
  }
  /* `auto` opens the UI and names its address; 0 keeps it off. */
  CHECK(ui1_cli_names_ui("auto"));
  CHECK(!ui1_cli_names_ui("0"));
}

/* --- The fronts against a port this test plays --- */

/* A loopback listener the test answers by hand; the UI is pointed at it by rewriting the bound port it forwards to. */
static int ui1_fake_listen(uint16_t *port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = 0;
  CHECK(bind(fd, (const struct sockaddr *)&a, (socklen_t)sizeof(a)) == 0 && listen(fd, 128) == 0);
  socklen_t al = (socklen_t)sizeof(a);
  CHECK(getsockname(fd, (struct sockaddr *)&a, &al) == 0);
  CHECK(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) == 0);
  *port = ntohs(a.sin_port);
  return fd;
}

/* What the fake port saw of the last forwarded request. */
static char g_ui1_seen[600000];

/* Whether `seen` holds a whole request (head and the body its Content-Length names). */
static bool ui1_request_whole(const char *seen, size_t len) {
  const char *end = strstr(seen, "\r\n\r\n");
  if (end == NULL) return false;
  const char *cl = strcasestr(seen, "\r\ncontent-length:");
  size_t want = cl != NULL && cl < end ? (size_t)strtoul(cl + 17, NULL, 10) : 0U;
  return len >= (size_t)(end + 4 - seen) + want;
}

/* Sends `req` to the UI, answers the one forwarded request it makes to `lfd` with `answer` (closing at once when
   `answer` is NULL), and returns what the UI answered. */
static void ui1_fake_exchange(femu_server_t *srv, int lfd, const char *req, size_t req_len, const char *answer,
                              size_t answer_len) {
  int fd = m7_connect_loopback(femu_ui_bound_port(srv));
  int peer = -1;
  size_t sent = 0U, got = 0U, seen = 0U;
  bool answered = false;
  g_ui1_seen[0] = '\0';
  for (int spin = 0; spin < 20000; spin++) {
    (void)femu_server_step(srv, 1);
    if (sent < req_len) {
      ssize_t w = write(fd, req + sent, req_len - sent);
      if (w > 0) sent += (size_t)w;
    }
    if (peer < 0) {
      peer = accept(lfd, NULL, NULL);
      if (peer >= 0) CHECK(fcntl(peer, F_SETFL, fcntl(peer, F_GETFL, 0) | O_NONBLOCK) == 0);
    }
    if (peer >= 0 && !answered) {
      ssize_t r = read(peer, g_ui1_seen + seen, sizeof(g_ui1_seen) - 1U - seen);
      if (r > 0) seen += (size_t)r;
      g_ui1_seen[seen] = '\0';
      if (ui1_request_whole(g_ui1_seen, seen)) {
        size_t off = 0U;
        while (answer != NULL && off < answer_len) {
          ssize_t w = write(peer, answer + off, answer_len - off);
          if (w > 0) off += (size_t)w;
        }
        close(peer);
        answered = true;
      }
    }
    ssize_t r = read(fd, g_ui1_resp + got, sizeof(g_ui1_resp) - 1U - got);
    if (r > 0) got += (size_t)r;
    if (r == 0) break;
  }
  if (peer >= 0 && !answered) close(peer);
  close(fd);
  g_ui1_resp[got] = '\0';
}

/* An API request through the fake port: the page's headers plus `extra` lines. */
static void ui1_fake_api(femu_server_t *srv, int lfd, const char *method, const char *target, const char *extra,
                         const char *body, const char *answer) {
  static char req[FEMU_UI_MAX_JSON_BODY_BYTES + 8192U];
  size_t blen = body != NULL ? strlen(body) : 0U;
  int n = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: localhost:4000\r\nConnection: close\r\n%s%sContent-Length: %zu\r\n\r\n%s",
                   method, target, ui1_token(srv), extra != NULL ? extra : "", blen, body != NULL ? body : "");
  CHECK(n > 0 && (size_t)n < sizeof(req));
  ui1_fake_exchange(srv, lfd, req, (size_t)n, answer, answer != NULL ? strlen(answer) : 0U);
}

static FEMU_TEST_NOINLINE void test_ui_1_forward_pipeline(void) {
  femu_server_t srv;
  femu_server_config_t cfg = {.project_id = "demo-ui"};
  femu_ui_enable(&cfg, 0U);
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled = true;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops = femu_product_ops(FEMU_PRODUCT_PUBSUB);
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t port;
  int lfd = ui1_fake_listen(&port);
  srv.bound_product_port[FEMU_PRODUCT_PUBSUB] = port;
  const char *topics = "/ui/api/pubsub/v1/projects/demo-ui/topics";
  char req[2048];
  const char *token = ui1_token(&srv);
  int n = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: localhost\r\n%s\r\n"
                   "GET " UI1_DOCS "/users/missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n%s\r\n",
                   topics, token, token);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
  ui1_fake_exchange(&srv, lfd, req, (size_t)n, ok, strlen(ok));
  CHECK(strstr(g_ui1_resp, "200 OK") && strstr(g_ui1_resp, "{}HTTP/1.1 404"));

  strcpy(srv.bind_hosts.pubsub, "192.0.2.1");
  ui1_fake_api(&srv, lfd, "GET", topics, NULL, NULL,
               "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n");
  CHECK(strstr(g_ui1_seen, "Host: 127.0.0.1:") && strstr(g_ui1_resp, "\r\n\r\n{}"));
  ui1_fake_api(&srv, lfd, "GET", topics, NULL, NULL, "HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n");
  CHECK(strstr(g_ui1_resp, "HTTP/1.1 304"));
  ui1_fake_api(&srv, lfd, "GET", topics, NULL, NULL, "HTTP/1.1 204 No Content\r\n\r\nignored");
  CHECK(strstr(g_ui1_resp, "HTTP/1.1 204") && !strstr(g_ui1_resp, "ignored"));
  close(lfd);

  /* A refused first connection must also leave the second forward alive. */
  ui1_exchange(&srv, femu_ui_bound_port(&srv), (const uint8_t *)req, (size_t)n, g_ui1_resp, sizeof(g_ui1_resp));
  CHECK(strstr(g_ui1_resp, "HTTP/1.1 502") && strstr(g_ui1_resp, "HTTP/1.1 404"));
  femu_server_destroy(&srv);
}

/* The JSON fronts (reference `UiResponse::json`): the port's status and reason, its body under the JSON type with
   nosniff, none of its other headers; the request carries the owner credential and nothing of the page's. */
static FEMU_TEST_NOINLINE void test_ui_1_relay_json(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  uint16_t data_port = srv.bound_firestore_port;
  srv.bound_firestore_port = fake;
  ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/alice?mask.fieldPaths=n",
               "Origin: http://localhost:4000\r\nCookie: sid=1\r\nX-Evil: 1\r\nContent-Type: text/plain\r\n", NULL,
               "HTTP/1.1 418 I'm a teapot\r\nContent-Type: text/html\r\nX-Custom: 1\r\nCache-Control: max-age=9\r\n"
               "Content-Length: 2\r\n\r\n{}");
  CHECK(strncmp(g_ui1_resp, "HTTP/1.1 418 I'm a teapot\r\n", 27U) == 0);
  CHECK(strcmp(ui1_body(g_ui1_resp), "{}") == 0);
  char v[128];
  CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) && strcmp(v, "application/json; charset=utf-8") == 0);
  CHECK(ui1_header(g_ui1_resp, "x-content-type-options", v, sizeof(v)) && strcmp(v, "nosniff") == 0);
  CHECK(!ui1_header(g_ui1_resp, "x-custom", v, sizeof(v)) && !ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)));
  /* The forwarded request: exactly these lines. */
  char want[512];
  snprintf(want, sizeof(want),
           "GET /v1/projects/demo-ui/databases/(default)/documents/users/alice?mask.fieldPaths=n HTTP/1.1\r\nHost: "
           "127.0.0.1:%u\r\nConnection: close\r\nAuthorization: Bearer owner\r\nContent-Length: 0\r\n\r\n",
           (unsigned)fake);
  CHECK(strcmp(g_ui1_seen, want) == 0);
  /* A body travels as JSON; an empty POST becomes `{}`, an empty DELETE stays empty. */
  ui1_fake_api(&srv, lfd, "PATCH", UI1_DOCS "/users/alice", "Content-Type: text/plain\r\n", "{\"fields\":{}}",
               "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  CHECK(strstr(g_ui1_seen, "\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"fields\":{}}") != NULL);
  CHECK(strstr(g_ui1_seen, "text/plain") == NULL);
  ui1_fake_api(&srv, lfd, "POST", UI1_DOCS ":listCollectionIds", NULL, NULL, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  CHECK(strstr(g_ui1_seen, "\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}") != NULL);
  ui1_fake_api(&srv, lfd, "DELETE", UI1_DOCS "/users/alice", NULL, NULL, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  CHECK(strstr(g_ui1_seen, "Content-Type") == NULL && strstr(g_ui1_seen, "\r\nContent-Length: 0\r\n\r\n") != NULL);
  /* An answer without a length runs to the end of the connection; one with a reason of its own keeps it. */
  ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a", NULL, NULL, "HTTP/1.1 404 Gone Away\r\n\r\n{\"x\":1}");
  CHECK(strncmp(g_ui1_resp, "HTTP/1.1 404 Gone Away\r\n", 24U) == 0 && strcmp(ui1_body(g_ui1_resp), "{\"x\":1}") == 0);
  /* A length shorter than what follows: the body ends at the length. */
  ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a", NULL, NULL,
               "HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\n{}}trailing");
  CHECK(ui1_is(g_ui1_resp, 200U, "{}}"));
  /* Auth: the same credential, the Auth listener named as the Host (its action links). */
  ui1_fake_api(&srv, lfd, "POST", "/ui/api/auth/emulator/v1/projects/demo-ui/accounts:batchGet", NULL, "{}",
               "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
  snprintf(want, sizeof(want),
           "POST /emulator/v1/projects/demo-ui/accounts:batchGet HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: "
           "close\r\nAuthorization: Bearer owner\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
           (unsigned)srv.bound_http_port);
  CHECK(strcmp(g_ui1_seen, want) == 0);
  srv.bound_firestore_port = data_port;
  close(lfd);
  femu_server_destroy(&srv);
}

/* Storage (reference `storage`): the port's own headers except framing, connection, CORS and its nosniff; a download
   is an attachment whatever the port said; only the Storage request headers travel. */
static FEMU_TEST_NOINLINE void test_ui_1_relay_storage(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  static const char k_answer[] =
      "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nUpgrade: h2c\r\nDate: Mon, 01 Jan 2024 "
      "00:00:00 GMT\r\nAccess-Control-Allow-Origin: *\r\nACCESS-CONTROL-EXPOSE-HEADERS: x\r\nX-Content-Type-Options: "
      "off\r\nCache-Control: private\r\nX-Goog-Generation: 5\r\nContent-Disposition: inline\r\nContent-Type: "
      "text/html\r\nContent-Length: 5\r\n\r\nhello";
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o/a.txt?alt=json",
               "Range: bytes=0-1\r\nContent-Range: bytes */5\r\nX-Upload-Content-Type: text/plain\r\nContent-Type: "
               "text/plain\r\nX-Goog-Meta-A: 1\r\nOrigin: http://localhost:4000\r\n",
               NULL, k_answer);
  char v[128];
  CHECK(ui1_is(g_ui1_resp, 200U, "hello"));
  CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) && strcmp(v, "text/html") == 0);
  CHECK(ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)) && strcmp(v, "private") == 0);
  CHECK(ui1_header(g_ui1_resp, "x-goog-generation", v, sizeof(v)) && strcmp(v, "5") == 0);
  CHECK(ui1_header(g_ui1_resp, "content-disposition", v, sizeof(v)) && strcmp(v, "inline") == 0);
  CHECK(ui1_header(g_ui1_resp, "x-content-type-options", v, sizeof(v)) && strcmp(v, "nosniff") == 0);
  CHECK(strstr(g_ui1_resp, "keep-alive") == NULL && strstr(g_ui1_resp, "Keep-Alive") == NULL);
  CHECK(strstr(g_ui1_resp, "h2c") == NULL && strstr(g_ui1_resp, "2024") == NULL);
  CHECK(strcasestr(g_ui1_resp, "access-control-") == NULL && strstr(g_ui1_resp, "off") == NULL);
  char want[640];
  snprintf(want, sizeof(want),
           "GET /storage/v1/b/demo-ui.appspot.com/o/a.txt?alt=json HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: "
           "close\r\nAuthorization: Bearer owner\r\nContent-Type: text/plain\r\nContent-Range: bytes */5\r\nRange: "
           "bytes=0-1\r\nX-Upload-Content-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
           (unsigned)fake);
  CHECK(strcmp(g_ui1_seen, want) == 0);
  /* A download: attachment, the port's disposition dropped. */
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/download/storage/v1/b/demo-ui.appspot.com/o/a.txt?alt=media", NULL,
               NULL, k_answer);
  CHECK(ui1_is(g_ui1_resp, 200U, "hello"));
  CHECK(ui1_header(g_ui1_resp, "content-disposition", v, sizeof(v)) && strcmp(v, "attachment") == 0);
  CHECK(strstr(g_ui1_resp, "inline") == NULL);
  /* A body is sent as it came; no type stays no type. */
  ui1_fake_api(&srv, lfd, "POST", "/ui/api/storage/upload/storage/v1/b/demo-ui.appspot.com/o?name=b", NULL, "raw",
               "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  CHECK(strstr(g_ui1_seen, "\r\nContent-Length: 3\r\n\r\nraw") != NULL && strstr(g_ui1_seen, "Content-Type") == NULL);
  ui1_fake_api(&srv, lfd, "DELETE", "/ui/api/storage/storage/v1/b/demo-ui.appspot.com/o/b", NULL, NULL,
               "HTTP/1.1 204 No Content\r\n\r\n");
  CHECK(strncmp(g_ui1_resp, "HTTP/1.1 204 No Content\r\n", 25U) == 0);
  CHECK(!ui1_header(g_ui1_resp, "content-type", v, sizeof(v)));
  close(lfd);
  femu_server_destroy(&srv);
}

/* An answer the front cannot read is a 502, never relayed in part; a port that refuses the connection too. */
static FEMU_TEST_NOINLINE void test_ui_1_relay_bad_answers(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  static const char k_unreadable[] =
      "{\"error\":{\"code\":502,\"message\":\"BAD_GATEWAY : the destination port did not answer\"}}";
  char long_reason[160];
  snprintf(long_reason, sizeof(long_reason), "HTTP/1.1 200 %064d\r\nContent-Length: 0\r\n\r\n", 0);
  const char *const bad[] = {
      "",                                                                  /* closed at once */
      "garbage\r\n\r\n",                                                   /* not a status line */
      "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n",                          /* no end of the head */
      "HTTP/2.0 200 OK\r\n\r\n",                                           /* another version */
      "HTTP/1.1 2x0 OK\r\n\r\n",                                           /* not a number */
      "HTTP/1.1 099 OK\r\n\r\n",                                           /* below 100 */
      "HTTP/1.1 600 OK\r\n\r\n",                                           /* above 599 */
      "HTTP/1.1 200OK\r\n\r\n",                                            /* no space after the code */
      "HTTP/1.1  200 OK\r\n\r\n",                                          /* the code not where it belongs */
      "HTTP/1.1 200 O\x01K\r\n\r\n",                                       /* a control character in the reason */
      "HTTP/1.1 200 O\x7fK\r\n\r\n",                                       /* DEL in the reason */
      long_reason,                                                         /* a reason too long to keep */
      "HTTP/1.1 200 OK\r\nNoColon\r\n\r\n",                                /* a header without a colon */
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",     /* chunked */
      "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}",                     /* shorter than its length */
      "HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n",                       /* an empty length */
      "HTTP/1.1 200 OK\r\nContent-Length: 1x\r\n\r\n{}",                    /* not digits */
      "HTTP/1.1 200 OK\r\nContent-Length: 1234567890123\r\n\r\n",          /* thirteen digits */
  };
  for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a", NULL, NULL, bad[i]);
    if (!ui1_is(g_ui1_resp, 502U, k_unreadable)) fprintf(stderr, "bad answer %zu\n", i);
    CHECK(ui1_is(g_ui1_resp, 502U, k_unreadable));
  }
  /* What does read: the longest reason kept, twelve digits of length, a reason-less status line, spaces in values. */
  char reason63[160];
  snprintf(reason63, sizeof(reason63), "HTTP/1.1 200 %063d\r\nContent-Length: 2\r\n\r\n{}", 0);
  ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a", NULL, NULL, reason63);
  CHECK(ui1_is(g_ui1_resp, 200U, "{}"));
  ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a", NULL, NULL,
               "HTTP/1.1 200 OK\r\nContent-Length:  000000000002 \r\n\r\n{}");
  CHECK(ui1_is(g_ui1_resp, 200U, "{}"));
  ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a", NULL, NULL, "HTTP/1.1 201\r\nContent-Length: 2\r\n\r\n{}");
  CHECK(strncmp(g_ui1_resp, "HTTP/1.1 201 ", 13U) == 0 && strcmp(ui1_body(g_ui1_resp), "{}") == 0);
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/storage/v1/b/x/o", NULL, NULL,
               "HTTP/1.1 200 OK\r\nX-A:\t spaced \t\r\nContent-Length: 0\r\n\r\n");
  char v[64];
  CHECK(ui1_header(g_ui1_resp, "x-a", v, sizeof(v)) && strcmp(v, "spaced") == 0);
  /* A port nobody listens on. */
  close(lfd);
  ui1_api(&srv, "GET", UI1_DOCS "/users/a", NULL, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 502U && strstr(g_ui1_resp, "BAD_GATEWAY : ") != NULL);
  femu_server_destroy(&srv);
}

/* The control front (reference `control`): the control token as the credential, no-store on the diagnostics routes
   (reference `control::is_no_store_path`), the cache left alone elsewhere. */
static FEMU_TEST_NOINLINE void test_ui_1_relay_control(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  uint16_t http_port = srv.bound_http_port;
  srv.bound_http_port = fake;
  static const char k_ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
  static const char *const k_no_store[] = {
      "v1/firestore/missingIndexes",           "v1/sessions/s/appCheck/observations",
      "v1/sessions/s/resources",               "v1/sessions/s/resources:assertQuiescent",
      "v1/sessions/s/rules/requests",          "v1/sessions/s/rules/replay",
      "v1/sessions/s/rules/diagnostics",       "v1/sessions/s/rules/diagnostics:clear",
      "v1/sessions/s/firestore/missingIndexes", "v1/sessions/s/functions/history",
      "v1/sessions/s/functions/logs"};
  char target[160], v[64];
  for (size_t i = 0U; i < sizeof(k_no_store) / sizeof(k_no_store[0]); i++) {
    snprintf(target, sizeof(target), "/ui/api/control/%s?x=1", k_no_store[i]);
    ui1_fake_api(&srv, lfd, "GET", target, NULL, NULL, k_ok);
    CHECK(ui1_is(g_ui1_resp, 200U, "{}"));
    CHECK(ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-store") == 0);
  }
  static const char *const k_cached[] = {"v1/sessions", "v1/firestore/missingIndexesx", "v1/sessionsx/resources",
                                         "v1/x/resources", "health/ready", "v1/sessions/s/clock"};
  for (size_t i = 0U; i < sizeof(k_cached) / sizeof(k_cached[0]); i++) {
    snprintf(target, sizeof(target), "/ui/api/control/%s", k_cached[i]);
    ui1_fake_api(&srv, lfd, "GET", target, NULL, NULL, k_ok);
    CHECK(ui1_is(g_ui1_resp, 200U, "{}"));
    CHECK(!ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)));
  }
  char want[400];
  snprintf(want, sizeof(want),
           "GET /health/ready HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\nAuthorization: Bearer %s\r\n"
           "Content-Length: 0\r\n\r\n",
           (unsigned)fake, srv.control_token);
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/control/health/ready", NULL, NULL, k_ok);
  CHECK(strcmp(g_ui1_seen, want) == 0);
  srv.bound_http_port = http_port;
  close(lfd);
  femu_server_destroy(&srv);

  /* App Check's debug tokens: the control port's `/emulator/v1/...` with the token, no-store, the query kept. */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  cfg.appcheck_config_json =
      "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"appId\":\"1:123:web:abc\",\"projectId\":\"demo-ui\","
      "\"projectNumber\":\"123\"}]}}";
  femu_ui_enable(&cfg, 0U);
  CHECK(femu_server_init(&srv, &cfg));
  lfd = ui1_fake_listen(&fake);
  srv.bound_http_port = fake;
  ui1_fake_api(&srv, lfd, "POST", "/ui/api/appcheck/projects/demo-ui/apps/a/debugTokens?x=1", NULL, "{\"t\":1}", k_ok);
  CHECK(ui1_is(g_ui1_resp, 200U, "{}"));
  CHECK(ui1_header(g_ui1_resp, "cache-control", v, sizeof(v)) && strcmp(v, "no-store") == 0);
  snprintf(want, sizeof(want),
           "POST /emulator/v1/projects/demo-ui/apps/a/debugTokens?x=1 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: "
           "close\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"t\":1}",
           (unsigned)fake, srv.control_token);
  CHECK(strcmp(g_ui1_seen, want) == 0);
  ui1_fake_api(&srv, lfd, "DELETE", "/ui/api/appcheck/projects/demo-ui/apps/a/debugTokens/t", NULL, NULL, k_ok);
  CHECK(strstr(g_ui1_seen, "Content-Type") == NULL);
  close(lfd);
  femu_server_destroy(&srv);
}

/* The page's configuration and the buckets from the session registry's answer (`GET /v1/sessions`): sessions sorted
   by name, the default session when the answer cannot be read, declared buckets after the conventional ones. */
static FEMU_TEST_NOINLINE void test_ui_1_sessions_view(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_http_port = fake;
  static const char k_sessions[] =
      "HTTP/1.1 200 OK\r\nContent-Length: 219\r\n\r\n"
      "{\"sessions\":[{\"name\":\"zeta\",\"project\":\"demo-z\",\"buckets\":[\"zb\",7]},{\"name\":\"alpha\","
      "\"project\":\"demo-a\"},{\"name\":\"al\",\"project\":5},{\"name\":\"alpha2\",\"project\":\"demo-ui\"},"
      "{\"name\":7,\"project\":\"demo-n\"},{\"project\":\"demo-m\"}]}";
  CHECK(strlen(strstr(k_sessions, "\r\n\r\n") + 4) == 219U);
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/config", NULL, NULL, k_sessions);
  CHECK(ui1_has(g_ui1_resp, 200U,
                "\"sessions\":[{\"name\":\"\",\"project\":\"demo-n\"},{\"name\":\"\",\"project\":\"demo-m\"},{\"name\":"
                "\"al\",\"project\":\"\"},{\"name\":\"alpha\",\"project\":\"demo-a\"},{\"name\":\"alpha2\",\"project\":"
                "\"demo-ui\"},{\"name\":\"zeta\",\"project\":\"demo-z\"}]"));
  CHECK(strstr(g_ui1_seen, "GET /v1/sessions HTTP/1.1\r\n") == g_ui1_seen);
  static const char *const k_unreadable[] = {
      "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]",
      "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{",           "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"sessions\":{}}",
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",           "junk"};
  for (size_t i = 0U; i < sizeof(k_unreadable) / sizeof(k_unreadable[0]); i++) {
    ui1_fake_api(&srv, lfd, "GET", "/ui/api/config", NULL, NULL, k_unreadable[i]);
    CHECK(ui1_has(g_ui1_resp, 200U, "\"sessions\":[{\"name\":\"default\",\"project\":\"demo-ui\"}]"));
  }
  /* The page carries the same, with the nonce of its own CSP. */
  ui1_fake_api(&srv, lfd, "GET", "/ui/", NULL, NULL, k_sessions);
  CHECK(ui1_has(g_ui1_resp, 200U, "{\"name\":\"zeta\",\"project\":\"demo-z\"}"));
  char csp[400];
  CHECK(ui1_header(g_ui1_resp, "content-security-policy", csp, sizeof(csp)));
  char nonce_attr[64];
  snprintf(nonce_attr, sizeof(nonce_attr), "nonce=\"%.32s\"", strstr(csp, "'nonce-") + 7);
  CHECK(strstr(ui1_body(g_ui1_resp), nonce_attr) != NULL);
  /* HEAD of the page: the head alone. */
  ui1_fake_api(&srv, lfd, "HEAD", "/ui/", NULL, NULL, k_sessions);
  CHECK(ui1_status(g_ui1_resp) == 200U && strcmp(ui1_body(g_ui1_resp), "") == 0);
  /* Buckets: the declared ones of the owning session after the conventional ones; non-strings skipped. */
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/buckets?project=demo-z", NULL, NULL, k_sessions);
  CHECK(ui1_is(g_ui1_resp, 200U,
               "{\"buckets\":[{\"default\":true,\"name\":\"demo-z.appspot.com\",\"project\":\"demo-z\"},{\"default\":"
               "false,\"name\":\"demo-z.firebasestorage.app\",\"project\":\"demo-z\"},{\"default\":false,\"name\":\"zb\","
               "\"project\":\"demo-z\"}]}"));
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/buckets", NULL, NULL, k_sessions);
  CHECK(ui1_has(g_ui1_resp, 200U, "{\"buckets\":[{\"default\":true,\"name\":\"demo-ui.appspot.com\""));
  /* Without the registry's answer, the default project still owns its buckets; another project none. */
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/buckets", NULL, NULL, k_unreadable[0]);
  CHECK(ui1_is(g_ui1_resp, 200U,
               "{\"buckets\":[{\"default\":true,\"name\":\"demo-ui.appspot.com\",\"project\":\"demo-ui\"},{\"default\":"
               "false,\"name\":\"demo-ui.firebasestorage.app\",\"project\":\"demo-ui\"}]}"));
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/buckets?project=demo-z", NULL, NULL, k_unreadable[0]);
  CHECK(ui1_is(g_ui1_resp, 404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session owns project "
                                 "\\\"demo-z\\\"\"}}"));
  /* The project name as Rust's `{:?}` writes it, inside the JSON message. */
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/buckets?project=a%22b%5Cc%0A%0D%09%00%01%7F", NULL, NULL, k_sessions);
  CHECK(ui1_is(g_ui1_resp, 404U,
               "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session owns project "
               "\\\"a\\\\\\\"b\\\\\\\\c\\\\n\\\\r\\\\t\\\\0\\\\u{1}\\\\u{7f}\\\"\"}}"));
  close(lfd);
  femu_server_destroy(&srv);
}

/* Query values (the watch's `project` and `database`) are percent-decoded once and written as JSON strings. */
static FEMU_TEST_NOINLINE void test_ui_1_query_values(void) {
  femu_server_t srv;
  ui1_start(&srv);
  static char buf[16384];
  char req[600];
  int n = snprintf(req, sizeof(req),
                   "GET /ui/api/firestore/watch?x=1&projectx=no&project=a%%2Bb+c%%zz%%4&database=%%22%%5C%%0A%%0D%%09"
                   "%%08%%0C%%01%%1F/%%41 HTTP/1.1\r\nHost: localhost\r\n%s\r\n",
                   ui1_token(&srv));
  int fd = m7_connect_loopback(femu_ui_bound_port(&srv));
  m7_send_all(&srv, fd, req, (size_t)n);
  (void)ui1_read_until(&srv, fd, buf, sizeof(buf), 0U, "event: ready\n");
  CHECK(strstr(buf, "event: ready\ndata: {\"database\":\"\\\"\\\\\\n\\r\\t\\b\\f\\u0001\\u001f/A\",\"project\":"
                    "\"a+b+c%zz%4\"}\n\n") != NULL);
  close(fd);
  /* A name with nothing after `=`, and a parameter the query names twice: the first. */
  n = snprintf(req, sizeof(req), "GET /ui/api/firestore/watch?project=&project=b&database HTTP/1.1\r\nHost: localhost\r\n%s\r\n",
               ui1_token(&srv));
  fd = m7_connect_loopback(femu_ui_bound_port(&srv));
  m7_send_all(&srv, fd, req, (size_t)n);
  (void)ui1_read_until(&srv, fd, buf, sizeof(buf), 0U, "event: ready\n");
  CHECK(strstr(buf, "data: {\"database\":\"\",\"project\":\"\"}\n\n") != NULL);
  close(fd);
  femu_server_destroy(&srv);
}

/* --- Time, size and slots --- */

static uint64_t g_ui1_now = 1000U;
static uint64_t ui1_clock(void) { return g_ui1_now; }

/* Sends a request for `target` to the UI and steps until the fake port has the whole forwarded request; returns the
   page's connection and stores the fake port's end in `*peer`. */
static int ui1_held(femu_server_t *srv, int lfd, const char *target, int *peer) {
  char req[512];
  int n = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n%s\r\n", target,
                   ui1_token(srv));
  int fd = m7_connect_loopback(femu_ui_bound_port(srv));
  m7_send_all(srv, fd, req, (size_t)n);
  *peer = -1;
  size_t seen = 0U;
  g_ui1_seen[0] = '\0';
  for (int spin = 0; spin < 4000; spin++) {
    (void)femu_server_step(srv, 1);
    if (*peer < 0) {
      *peer = accept(lfd, NULL, NULL);
      if (*peer >= 0) CHECK(fcntl(*peer, F_SETFL, fcntl(*peer, F_GETFL, 0) | O_NONBLOCK) == 0);
      continue;
    }
    ssize_t r = read(*peer, g_ui1_seen + seen, sizeof(g_ui1_seen) - 1U - seen);
    if (r > 0) seen += (size_t)r;
    g_ui1_seen[seen] = '\0';
    if (ui1_request_whole(g_ui1_seen, seen)) break;
  }
  CHECK(*peer >= 0 && ui1_request_whole(g_ui1_seen, seen));
  return fd;
}

/* Whether the fake port's end sees the UI close its side within the spins. */
static bool ui1_peer_closed(femu_server_t *srv, int peer) {
  char b[256];
  for (int spin = 0; spin < 4000; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(peer, b, sizeof(b));
    if (r == 0) return true;
    if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return true;
  }
  return false;
}

/* Reads what the UI answered on `fd` until it closes or the spins run out. */
static void ui1_read_answer(femu_server_t *srv, int fd) {
  size_t got = 0U;
  for (int spin = 0; spin < 4000; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, g_ui1_resp + got, sizeof(g_ui1_resp) - 1U - got);
    if (r > 0) got += (size_t)r;
    if (r == 0) break;
  }
  g_ui1_resp[got] = '\0';
}

/* A request the destination port never answers ends with 504 when the hold (300 s) runs out, not a moment before, and
   the forwarded connection is closed. */
static FEMU_TEST_NOINLINE void test_ui_1_hold_expiry(void) {
  g_ui1_now = 1000U;
  femu_product_port_set_clock(ui1_clock);
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  int peer = -1;
  int fd = ui1_held(&srv, lfd, UI1_DOCS "/users/a", &peer);
  g_ui1_now += 299999U;
  for (int i = 0; i < 50; i++) (void)femu_server_step(&srv, 1);
  char b[64];
  ssize_t r = read(fd, b, sizeof(b));
  CHECK(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
  r = read(peer, b, sizeof(b));
  CHECK(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
  g_ui1_now += 1U;
  ui1_read_answer(&srv, fd);
  CHECK(strncmp(g_ui1_resp, "HTTP/1.1 504 Gateway Timeout\r\n", 30U) == 0);
  CHECK(strcmp(ui1_body(g_ui1_resp),
               "{\"error\":{\"code\":504,\"message\":\"DEADLINE_EXCEEDED : the request did not complete in time\"}}") == 0);
  CHECK(ui1_peer_closed(&srv, peer));
  close(peer);
  close(fd);
  close(lfd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

/* The page going away mid-request closes the forwarded connection and frees its slot: more requests than the slots,
   one after another, each reach the destination. */
static FEMU_TEST_NOINLINE void test_ui_1_page_closes(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  for (size_t i = 0U; i < FEMU_UI_MAX_FORWARDS + 6U; i++) {
    int peer = -1;
    int fd = ui1_held(&srv, lfd, UI1_DOCS "/users/a", &peer);
    close(fd);
    CHECK(ui1_peer_closed(&srv, peer));
    close(peer);
  }
  close(lfd);
  femu_server_destroy(&srv);
}

/* Event streams: a closed stream frees its slot (more streams than the slots, one after another, each get `ready`);
   the heartbeat comes 15 s after the stream's first tick and every 15 s after, not before. */
static FEMU_TEST_NOINLINE void test_ui_1_watch_slots(void) {
  g_ui1_now = 1000U;
  femu_product_port_set_clock(ui1_clock);
  femu_server_t srv;
  ui1_start(&srv);
  static char buf[16384];
  char req[256];
  int n = snprintf(req, sizeof(req), "GET /ui/api/firestore/watch HTTP/1.1\r\nHost: localhost\r\n%s\r\n", ui1_token(&srv));
  for (size_t i = 0U; i < FEMU_UI_MAX_STREAMS + 6U; i++) {
    int fd = m7_connect_loopback(femu_ui_bound_port(&srv));
    m7_send_all(&srv, fd, req, (size_t)n);
    (void)ui1_read_until(&srv, fd, buf, sizeof(buf), 0U, "event: ready\n");
    CHECK(strstr(buf, "event: ready\ndata: {\"database\":null,\"project\":\"demo-ui\"}\n\n") != NULL);
    close(fd);
    for (int s = 0; s < 20; s++) (void)femu_server_step(&srv, 1);
  }
  int fd = m7_connect_loopback(femu_ui_bound_port(&srv));
  m7_send_all(&srv, fd, req, (size_t)n);
  size_t len = ui1_read_until(&srv, fd, buf, sizeof(buf), 0U, "event: ready\n");
  for (int s = 0; s < 20; s++) (void)femu_server_step(&srv, 1);
  g_ui1_now += 14999U;
  for (int s = 0; s < 20; s++) (void)femu_server_step(&srv, 1);
  ssize_t r = read(fd, buf + len, sizeof(buf) - 1U - len);
  CHECK(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
  g_ui1_now += 1U;
  len = ui1_read_until(&srv, fd, buf, sizeof(buf), len, ": keep-alive\n\n");
  CHECK(strstr(buf, ": keep-alive\n\n") != NULL);
  /* The next one, 15 s later: read into a fresh buffer (the stream's chunk framing sits between the two). */
  g_ui1_now += 14999U;
  for (int s = 0; s < 20; s++) (void)femu_server_step(&srv, 1);
  r = read(fd, buf, sizeof(buf) - 1U);
  CHECK(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
  g_ui1_now += 1U;
  (void)ui1_read_until(&srv, fd, buf, sizeof(buf), 0U, ": keep-alive\n\n");
  CHECK(strstr(buf, ": keep-alive\n\n") != NULL);
  close(fd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

/* An answer larger than the relay bound (32 MiB and 8 KiB of head room) is a 502, not relayed; one at the bound,
   counted to the byte with its head, passes. */
static void ui1_big_answer(femu_server_t *srv, int lfd, size_t total) {
  int peer = -1;
  int fd = ui1_held(srv, lfd, "/ui/api/storage/storage/v1/b/x/o", &peer);
  char head[128];
  /* The head's length depends on the digits of the body's length: both lengths here have 8. */
  size_t body_len = total - 45U;
  int hn = snprintf(head, sizeof(head), "HTTP/1.1 200 OK\r\nContent-Length: %08zu\r\n\r\n", body_len);
  CHECK(hn == 45);
  static char chunk[65536];
  memset(chunk, 'a', sizeof(chunk));
  size_t off = 0U, got = 0U;
  bool closed_peer = false;
  for (long spin = 0; spin < 400000L; spin++) {
    (void)femu_server_step(srv, 0);
    if (off < total) {
      ssize_t w;
      if (off < (size_t)hn) {
        w = write(peer, head + off, (size_t)hn - off);
      } else {
        size_t left = total - off;
        w = write(peer, chunk, left < sizeof(chunk) ? left : sizeof(chunk));
      }
      if (w > 0) off += (size_t)w;
    } else if (!closed_peer) {
      shutdown(peer, SHUT_WR);
      closed_peer = true;
    }
    char b[65536];
    ssize_t r = read(fd, b, sizeof(b));
    if (r > 0) {
      size_t keep = got < 400U ? (400U - got < (size_t)r ? 400U - got : (size_t)r) : 0U;
      memcpy(g_ui1_resp + got, b, keep);
      got += (size_t)r;
    }
    if (r == 0) break;
  }
  g_ui1_resp[got < 400U ? got : 400U] = '\0';
  close(peer);
  close(fd);
}

static FEMU_TEST_NOINLINE void test_ui_1_answer_bound(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  ui1_big_answer(&srv, lfd, (size_t)FEMU_UI_MAX_ANSWER_BYTES + 8192U + 1U);
  CHECK(strncmp(g_ui1_resp, "HTTP/1.1 502 ", 13U) == 0);
  CHECK(strstr(g_ui1_resp, "BAD_GATEWAY : the answer is too large to relay") != NULL);
  ui1_big_answer(&srv, lfd, (size_t)FEMU_UI_MAX_ANSWER_BYTES + 8192U);
  CHECK(strncmp(g_ui1_resp, "HTTP/1.1 200 OK\r\n", 17U) == 0);
  close(lfd);
  femu_server_destroy(&srv);
}

/* --- Edges of the answers, the requests and the tables --- */

/* Status lines and lengths at their bounds: what reads and what is a 502. */
static FEMU_TEST_NOINLINE void test_ui_1_answer_edges(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  static const char k_unreadable[] =
      "{\"error\":{\"code\":502,\"message\":\"BAD_GATEWAY : the destination port did not answer\"}}";
  static const struct {
    const char *answer;
    const char *line;
  } k_read[] = {
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", "HTTP/1.1 200 OK\r\n"},             /* the lowest status */
      {"HTTP/1.1 599 Odd\r\nContent-Length: 2\r\n\r\n{}", "HTTP/1.1 599 Odd\r\n"},          /* the highest */
      {"HTTP/1.1 299 X\r\nContent-Length: 2\r\n\r\n{}", "HTTP/1.1 299 X\r\n"},              /* a one-letter reason */
      {"HTTP/1.1 200\r\n\r\n{}", "HTTP/1.1 200 "},                                         /* the shortest line */
      {"HTTP/1.1 201 \r\n\r\n{}", "HTTP/1.1 201 "},                                        /* an empty reason */
  };
  for (size_t i = 0U; i < sizeof(k_read) / sizeof(k_read[0]); i++) {
    ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a", NULL, NULL, k_read[i].answer);
    if (strncmp(g_ui1_resp, k_read[i].line, strlen(k_read[i].line)) != 0) fprintf(stderr, "read %zu: %.80s\n", i, g_ui1_resp);
    CHECK(strncmp(g_ui1_resp, k_read[i].line, strlen(k_read[i].line)) == 0 && strcmp(ui1_body(g_ui1_resp), "{}") == 0);
  }
  /* A length spelled with a character next to the digits, with the body that length would name if it were read. */
  char colon_len[96], slash_len[96];
  snprintf(colon_len, sizeof(colon_len), "HTTP/1.1 200 OK\r\nContent-Length: 1:\r\n\r\n%020d", 0);
  snprintf(slash_len, sizeof(slash_len), "HTTP/1.1 200 OK\r\nContent-Length: 2/\r\n\r\n%019d", 0);
  const char *const k_bad[] = {
      "HTTP/1.1 199 OK\r\n\r\n",                                       /* interim, not an answer */
      "HTTP/1.1 100 Continue\r\n\r\n",
      "HTTP/1.1 2/0 OK\r\n\r\n",                                       /* `/` before the digits */
      "HTTP/1.1 2:0 OK\r\n\r\n",                                       /* `:` after them */
      "HTTP/1.1 200X\r\n\r\n",                                         /* no space before the reason */
      "HTTP/1.1 200 O\x1fK\r\n\r\n",                                   /* the last control character */
      "HTTP/1.1 200 OK\r\nContent-Length: 0000000000002\r\n\r\n{}",    /* thirteen digits, small */
      colon_len,
      slash_len,
      "HTTP/1.1 200 OK\r\nX-A: bcd",                                   /* cut inside a header */
  };
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a", NULL, NULL, k_bad[i]);
    if (!ui1_is(g_ui1_resp, 502U, k_unreadable)) fprintf(stderr, "bad %zu\n", i);
    CHECK(ui1_is(g_ui1_resp, 502U, k_unreadable));
  }
  /* Storage keeps the port's headers: an empty value stays empty, an empty type is none, the type up to 255 bytes. */
  char v[300];
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/storage/v1/b/x/o", NULL, NULL,
               "HTTP/1.1 200 OK\r\nX-Empty: \r\nContent-Type: \r\nContent-Length: 0\r\n\r\n");
  CHECK(ui1_status(g_ui1_resp) == 200U);
  CHECK(ui1_header(g_ui1_resp, "x-empty", v, sizeof(v)) && strcmp(v, "") == 0);
  CHECK(!ui1_header(g_ui1_resp, "content-type", v, sizeof(v)));
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/storage/v1/b/x/o", NULL, NULL,
               "HTTP/1.1 200 OK\r\nContent-Type: x\r\nContent-Length: 0\r\n\r\n");
  CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) && strcmp(v, "x") == 0);
  static char typed[600];
  char type[260];
  memset(type, 't', sizeof(type));
  type[255] = '\0';
  snprintf(typed, sizeof(typed), "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: 0\r\n\r\n", type);
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/storage/v1/b/x/o", NULL, NULL, typed);
  CHECK(ui1_header(g_ui1_resp, "content-type", v, sizeof(v)) && strcmp(v, type) == 0);
  type[255] = 't';
  type[256] = '\0';
  snprintf(typed, sizeof(typed), "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: 0\r\n\r\n", type);
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/storage/v1/b/x/o", NULL, NULL, typed);
  CHECK(ui1_status(g_ui1_resp) == 200U && !ui1_header(g_ui1_resp, "content-type", v, sizeof(v)));
  /* An answer that arrives one byte at a time. */
  int peer = -1;
  int fd = ui1_held(&srv, lfd, UI1_DOCS "/users/a", &peer);
  static const char k_slow[] = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
  for (size_t i = 0U; i < sizeof(k_slow) - 1U; i++) {
    CHECK(write(peer, k_slow + i, 1U) == 1);
    for (int s = 0; s < 3; s++) (void)femu_server_step(&srv, 0);
  }
  close(peer);
  ui1_read_answer(&srv, fd);
  close(fd);
  CHECK(ui1_is(g_ui1_resp, 200U, "{\"a\":1}"));
  /* A port nobody listens on. */
  close(lfd);
  ui1_api(&srv, "GET", UI1_DOCS "/users/a", NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 502U,
               "{\"error\":{\"code\":502,\"message\":\"BAD_GATEWAY : the destination port refused the connection\"}}"));
  femu_server_destroy(&srv);
}

/* What the fronts send: a one-character query, a one-byte body under the JSON type. */
static FEMU_TEST_NOINLINE void test_ui_1_request_edges(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  static const char k_ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
  ui1_fake_api(&srv, lfd, "GET", UI1_DOCS "/users/a?x", NULL, NULL, k_ok);
  CHECK(strncmp(g_ui1_seen, "GET /v1/projects/demo-ui/databases/(default)/documents/users/a?x HTTP/1.1\r\n",
                strlen("GET /v1/projects/demo-ui/databases/(default)/documents/users/a?x HTTP/1.1\r\n")) == 0);
  ui1_fake_api(&srv, lfd, "PATCH", UI1_DOCS "/users/a", NULL, "1", k_ok);
  CHECK(strstr(g_ui1_seen, "\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n1") != NULL);
  close(lfd);
  femu_server_destroy(&srv);

  /* App Check's debug-token routes: the same, and the JSON bound (exactly the bound is sent, one byte more is 413). */
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ui";
  cfg.appcheck_config_json =
      "{\"appCheck\":{\"enabled\":true,\"apps\":[{\"appId\":\"1:123:web:abc\",\"projectId\":\"demo-ui\","
      "\"projectNumber\":\"123\"}]}}";
  femu_ui_enable(&cfg, 0U);
  CHECK(femu_server_init(&srv, &cfg));
  lfd = ui1_fake_listen(&fake);
  srv.bound_http_port = fake;
  ui1_fake_api(&srv, lfd, "POST", "/ui/api/appcheck/projects/demo-ui/apps/a/debugTokens", NULL, "1", k_ok);
  CHECK(strstr(g_ui1_seen, "\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n1") != NULL);
  static char big[FEMU_UI_MAX_JSON_BODY_BYTES + 2U];
  memset(big, 'x', sizeof(big) - 1U);
  big[FEMU_UI_MAX_JSON_BODY_BYTES] = '\0';
  ui1_fake_api(&srv, lfd, "POST", "/ui/api/appcheck/projects/demo-ui/apps/a/debugTokens", NULL, big, k_ok);
  CHECK(ui1_is(g_ui1_resp, 200U, "{}"));
  big[FEMU_UI_MAX_JSON_BODY_BYTES] = 'x';
  big[FEMU_UI_MAX_JSON_BODY_BYTES + 1U] = '\0';
  ui1_fake_api(&srv, lfd, "POST", "/ui/api/appcheck/projects/demo-ui/apps/a/debugTokens", NULL, big, k_ok);
  CHECK(ui1_is(g_ui1_resp, 413U, "{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}"));
  close(lfd);
  femu_server_destroy(&srv);
}

/* The JSON bound on the other routes that read a body: one byte over is 413. */
static FEMU_TEST_NOINLINE void test_ui_1_body_bounds(void) {
  femu_server_t srv;
  ui1_start(&srv);
  static char big[FEMU_UI_MAX_JSON_BODY_BYTES + 2U];
  memset(big, ' ', sizeof(big) - 1U);
  big[0] = '{';
  big[FEMU_UI_MAX_JSON_BODY_BYTES] = '}';
  big[FEMU_UI_MAX_JSON_BODY_BYTES + 1U] = '\0';
  ui1_api(&srv, "PATCH", UI1_DOCS "/a/b", big, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 413U, "{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}"));
  ui1_api(&srv, "POST", "/ui/api/remoteconfig/v1/projects/demo-ui/remoteConfig", big, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 413U, "{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}"));
  big[FEMU_UI_MAX_JSON_BODY_BYTES - 1U] = '}';
  big[FEMU_UI_MAX_JSON_BODY_BYTES] = '\0';
  ui1_api(&srv, "POST", "/ui/api/remoteconfig/v1/projects/demo-ui/remoteConfig", big, UI1_RESP);
  CHECK(ui1_status(g_ui1_resp) == 405U);
  femu_server_destroy(&srv);
}

/* A large upload leaves in several writes and arrives whole. */
static FEMU_TEST_NOINLINE void test_ui_1_large_upload(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  const size_t body_len = 8U * 1024U * 1024U;
  char head[512];
  int hn = snprintf(head, sizeof(head),
                    "POST /ui/api/storage/upload/storage/v1/b/x/o?name=big HTTP/1.1\r\nHost: localhost\r\nConnection: "
                    "close\r\n%sContent-Length: %zu\r\n\r\n",
                    ui1_token(&srv), body_len);
  static char chunk[65536];
  memset(chunk, 'b', sizeof(chunk));
  int fd = m7_connect_loopback(femu_ui_bound_port(&srv));
  int peer = -1;
  size_t sent = 0U, total = (size_t)hn + body_len, seen = 0U, got = 0U, expect = 0U;
  bool answered = false;
  static char seen_head[2048];
  for (long spin = 0; spin < 400000L; spin++) {
    (void)femu_server_step(&srv, 0);
    if (sent < total) {
      ssize_t w = sent < (size_t)hn ? write(fd, head + sent, (size_t)hn - sent)
                                    : write(fd, chunk, total - sent < sizeof(chunk) ? total - sent : sizeof(chunk));
      if (w > 0) sent += (size_t)w;
    }
    if (peer < 0) {
      peer = accept(lfd, NULL, NULL);
      if (peer >= 0) CHECK(fcntl(peer, F_SETFL, fcntl(peer, F_GETFL, 0) | O_NONBLOCK) == 0);
    } else if (!answered && spin > 3000L) { /* read late, so the front meets a full socket buffer */
      char b[65536];
      ssize_t r = read(peer, b, sizeof(b));
      if (r > 0) {
        if (seen < sizeof(seen_head) - 1U) {
          size_t keep = sizeof(seen_head) - 1U - seen < (size_t)r ? sizeof(seen_head) - 1U - seen : (size_t)r;
          memcpy(seen_head + seen, b, keep);
          seen_head[seen + keep] = '\0';
        }
        seen += (size_t)r;
        const char *e = strstr(seen_head, "\r\n\r\n");
        if (e != NULL && expect == 0U) expect = (size_t)(e + 4 - seen_head) + body_len;
        if (expect != 0U && seen >= expect) {
          static const char k_ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
          CHECK(write(peer, k_ok, sizeof(k_ok) - 1U) == (ssize_t)(sizeof(k_ok) - 1U));
          close(peer);
          answered = true;
        }
      }
    }
    ssize_t r = read(fd, g_ui1_resp + got, sizeof(g_ui1_resp) - 1U - got);
    if (r > 0) got += (size_t)r;
    if (r == 0) break;
  }
  g_ui1_resp[got] = '\0';
  close(fd);
  CHECK(answered && seen == expect);
  CHECK(ui1_is(g_ui1_resp, 200U, "{}"));
  close(lfd);
  femu_server_destroy(&srv);
}

/* Buckets: a project name too long for any project names none, wherever it stands in the query; `xproject=` is
   another parameter; a one-letter project is named as it is. */
static FEMU_TEST_NOINLINE void test_ui_1_bucket_names(void) {
  femu_server_t srv;
  ui1_start(&srv);
  char target[700], longname[300];
  memset(longname, 'a', sizeof(longname) - 1U);
  longname[sizeof(longname) - 1U] = '\0';
  static const char k_none[] = "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session owns the project\"}}";
  snprintf(target, sizeof(target), "/ui/api/storage/buckets?project=%s", longname);
  ui1_api(&srv, "GET", target, NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_none));
  snprintf(target, sizeof(target), "/ui/api/storage/buckets?a=1&project=%s", longname);
  ui1_api(&srv, "GET", target, NULL, UI1_RESP);
  CHECK(ui1_is(g_ui1_resp, 404U, k_none));
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_http_port = fake;
  snprintf(target, sizeof(target), "/ui/api/storage/buckets?xproject=%s", longname);
  ui1_fake_api(&srv, lfd, "GET", target, NULL, NULL, "junk");
  CHECK(ui1_has(g_ui1_resp, 200U, "\"name\":\"demo-ui.appspot.com\""));
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/buckets?project=x", NULL, NULL, "junk");
  CHECK(ui1_is(g_ui1_resp, 404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session owns project \\\"x\\\"\"}}"));
  close(lfd);
  femu_server_destroy(&srv);
}

/* Sessions: at most 64 (the first 64 of the answer), sorted by name as bytes, a shorter name first on a tie. */
static void ui1_sessions_answer(char *out, size_t cap, size_t count, const char *extra) {
  static char body[8192];
  size_t at = (size_t)snprintf(body, sizeof(body), "{\"sessions\":[%s", extra);
  for (size_t i = 0U; i < count; i++) {
    at += (size_t)snprintf(body + at, sizeof(body) - at, "%s{\"name\":\"s%02zu\",\"project\":\"p\"}",
                           i > 0U || extra[0] != '\0' ? "," : "", i);
  }
  at += (size_t)snprintf(body + at, sizeof(body) - at, "]}");
  snprintf(out, cap, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", at, body);
}

static FEMU_TEST_NOINLINE void test_ui_1_session_list(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_http_port = fake;
  static char answer[9000];
  ui1_sessions_answer(answer, sizeof(answer), 64U, "");
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/config", NULL, NULL, answer);
  CHECK(ui1_has(g_ui1_resp, 200U, "{\"name\":\"s00\",\"project\":\"p\"},{\"name\":\"s01\""));
  CHECK(strstr(g_ui1_resp, "{\"name\":\"s63\",\"project\":\"p\"}]") != NULL);
  ui1_sessions_answer(answer, sizeof(answer), 65U, "");
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/config", NULL, NULL, answer);
  if (strstr(g_ui1_resp, "s64") != NULL || strstr(g_ui1_resp, "{\"name\":\"s63\",\"project\":\"p\"}]") == NULL) {
    fprintf(stderr, "got [%.400s]\n", strstr(g_ui1_resp, "sessions") != NULL ? strstr(g_ui1_resp, "sessions") : g_ui1_resp);
  }
  CHECK(strstr(g_ui1_resp, "{\"name\":\"s63\",\"project\":\"p\"}]") != NULL && strstr(g_ui1_resp, "s64") == NULL);
  ui1_sessions_answer(answer, sizeof(answer), 0U,
                      "{\"name\":\"b\",\"project\":\"pb\"},{\"name\":\"ab\",\"project\":\"pab\"},{\"name\":\"a\",\"project\":"
                      "\"pa\"}");
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/config", NULL, NULL, answer);
  CHECK(ui1_has(g_ui1_resp, 200U,
                "\"sessions\":[{\"name\":\"a\",\"project\":\"pa\"},{\"name\":\"ab\",\"project\":\"pab\"},{\"name\":\"b\","
                "\"project\":\"pb\"}]"));
  close(lfd);
  femu_server_destroy(&srv);
}

/* Query values: escapes at the edges of the hexadecimal digits, and the longest value kept (255 bytes). */
static void ui1_watch_ready(femu_server_t *srv, const char *query, char *buf, size_t cap) {
  static char req[1200];
  int n = snprintf(req, sizeof(req), "GET /ui/api/firestore/watch?%s HTTP/1.1\r\nHost: localhost\r\n%s\r\n", query,
                   ui1_token(srv));
  int fd = m7_connect_loopback(femu_ui_bound_port(srv));
  m7_send_all(srv, fd, req, (size_t)n);
  (void)ui1_read_until(srv, fd, buf, cap, 0U, "event: ready\n");
  close(fd);
}

static FEMU_TEST_NOINLINE void test_ui_1_query_escapes(void) {
  femu_server_t srv;
  ui1_start(&srv);
  static char buf[4096];
  ui1_watch_ready(&srv, "project=%2:%2g%2@%2G%G1%1G%41%4a%4A%4f%4F%30%39", buf, sizeof(buf));
  CHECK(strstr(buf, "\"project\":\"%2:%2g%2@%2G%G1%1GAJJOO09\"") != NULL);
  ui1_watch_ready(&srv, "project=%2`", buf, sizeof(buf));
  CHECK(strstr(buf, "\"project\":\"%2`\"") != NULL);
  char q[400], want[400];
  char name[300];
  memset(name, 'q', sizeof(name));
  name[255] = '\0';
  snprintf(q, sizeof(q), "project=%s", name);
  ui1_watch_ready(&srv, q, buf, sizeof(buf));
  snprintf(want, sizeof(want), "\"project\":\"%s\"}", name);
  CHECK(strstr(buf, want) != NULL);
  name[255] = 'q';
  name[256] = '\0';
  snprintf(q, sizeof(q), "project=%s", name);
  ui1_watch_ready(&srv, q, buf, sizeof(buf));
  CHECK(strstr(buf, "\"project\":\"demo-ui\"}") != NULL);
  femu_server_destroy(&srv);
}

/* Every slot at once: 64 forwards are all sent; closing one page releases its own forward only; closing the rest
   releases them all. 64 streams all get `ready` and a write's `resync`; once closed, 64 more open. */
static FEMU_TEST_NOINLINE void test_ui_1_all_slots(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  enum { N = (int)FEMU_UI_MAX_FORWARDS };
  int pages[N], peers[N];
  char req[512];
  int n = snprintf(req, sizeof(req), "GET %s/users/a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n%s\r\n", UI1_DOCS,
                   ui1_token(&srv));
  for (int i = 0; i < N; i++) {
    pages[i] = m7_connect_loopback(femu_ui_bound_port(&srv));
    m7_send_all(&srv, pages[i], req, (size_t)n);
    peers[i] = -1;
  }
  int accepted = 0;
  for (int spin = 0; spin < 4000 && accepted < N; spin++) {
    (void)femu_server_step(&srv, 1);
    int p = accept(lfd, NULL, NULL);
    if (p >= 0) {
      CHECK(fcntl(p, F_SETFL, fcntl(p, F_GETFL, 0) | O_NONBLOCK) == 0);
      peers[accepted++] = p;
    }
  }
  CHECK(accepted == N);
  /* Every forwarded request arrives whole. */
  for (int i = 0; i < N; i++) {
    char b[1024];
    size_t len = 0U;
    for (int spin = 0; spin < 2000 && !ui1_request_whole(b, len); spin++) {
      (void)femu_server_step(&srv, 0);
      ssize_t r = read(peers[i], b + len, sizeof(b) - 1U - len);
      if (r > 0) len += (size_t)r;
      b[len] = '\0';
    }
    CHECK(len > 0U && ui1_request_whole(b, len));
  }
  /* Which page a peer belongs to is not known; closing the first page closes exactly one peer. */
  close(pages[0]);
  for (int s = 0; s < 50; s++) (void)femu_server_step(&srv, 1);
  int closed = -1, open_count = 0;
  for (int i = 0; i < N; i++) {
    char b[16];
    ssize_t r = read(peers[i], b, sizeof(b));
    if (r == 0) {
      CHECK(closed < 0);
      closed = i;
    } else {
      CHECK(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      open_count++;
    }
  }
  CHECK(closed >= 0 && open_count == N - 1);
  for (int i = 1; i < N; i++) close(pages[i]);
  for (int i = 0; i < N; i++) {
    if (i != closed) CHECK(ui1_peer_closed(&srv, peers[i]));
    close(peers[i]);
  }
  close(lfd);

  /* Streams. */
  n = snprintf(req, sizeof(req), "GET /ui/api/firestore/watch HTTP/1.1\r\nHost: localhost\r\n%s\r\n", ui1_token(&srv));
  static char bufs[FEMU_UI_MAX_STREAMS][2048];
  size_t lens[FEMU_UI_MAX_STREAMS];
  for (int round = 0; round < 2; round++) {
    for (size_t i = 0U; i < FEMU_UI_MAX_STREAMS; i++) {
      pages[i] = m7_connect_loopback(femu_ui_bound_port(&srv));
      m7_send_all(&srv, pages[i], req, (size_t)n);
      lens[i] = ui1_read_until(&srv, pages[i], bufs[i], sizeof(bufs[i]), 0U, "event: ready\n");
      CHECK(strstr(bufs[i], "event: ready\n") != NULL);
    }
    if (round == 0) {
      /* Nothing happens without a write. */
      for (int s = 0; s < 20; s++) (void)femu_server_step(&srv, 1);
      for (size_t i = 0U; i < FEMU_UI_MAX_STREAMS; i++) {
        char b[64];
        ssize_t r = read(pages[i], b, sizeof(b));
        CHECK(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      }
      /* A write (the counter every committed write moves; test_ui_1_firestore_watch writes through the API) reaches
         every stream. */
      srv.services.mutation_seq++;
      for (size_t i = 0U; i < FEMU_UI_MAX_STREAMS; i++) {
        (void)ui1_read_until(&srv, pages[i], bufs[i], sizeof(bufs[i]), lens[i], "event: resync\n");
        CHECK(strstr(bufs[i], "event: resync\n") != NULL);
      }
    }
    for (size_t i = 0U; i < FEMU_UI_MAX_STREAMS; i++) close(pages[i]);
    for (int s = 0; s < 50; s++) (void)femu_server_step(&srv, 1);
  }
  femu_server_destroy(&srv);
}

static uint64_t ui1_monotonic_ms(void) {
  struct timespec now;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
  return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

/* The server going away with a request still held: its forward is closed and freed (test-leaks sees the rest). */
static FEMU_TEST_NOINLINE void test_ui_1_destroy_held(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  int peer = -1;
  int fd = ui1_held(&srv, lfd, UI1_DOCS "/users/a", &peer);
  femu_server_destroy(&srv);
  /* The kernel may report EOF on the peer after server destruction returns. */
  uint64_t deadline = ui1_monotonic_ms() + 1000U;
  struct pollfd peer_poll = {.fd = peer, .events = POLLIN};
  char b[16];
  for (;;) {
    uint64_t now = ui1_monotonic_ms();
    CHECK(now < deadline);
    int ready = poll(&peer_poll, 1, (int)(deadline - now));
    if (ready < 0 && errno == EINTR) continue;
    CHECK(ready == 1);
    CHECK((peer_poll.revents & (POLLERR | POLLNVAL)) == 0);
    ssize_t received = read(peer, b, sizeof(b));
    if (received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
    CHECK(received == 0);
    break;
  }
  close(peer);
  close(fd);
  close(lfd);
}

/* The guard's header names are matched whole and without regard to case; the token is compared whole, an empty
   token admits nothing. */
static FEMU_TEST_NOINLINE void test_ui_1_guard_names(void) {
  uint16_t st = 0U;
  const char *upper[] = {"HOST: localhost", "AUTHORIZATION: Bearer 0123456789abcdef"};
  CHECK(ui1_guard("GET", "/ui/api/config", "", upper, 2U, &st) == NULL && st == 0U);
  const char *near[] = {"Host: localhost", "Authorizatiox: Bearer 0123456789abcdef"};
  CHECK(ui1_guard("GET", "/ui/api/config", "", near, 2U, &st) != NULL && st == 403U);
  const char *empty[] = {"Host: localhost", "Authorization: Bearer "};
  (void)ui1_guard("GET", "/ui/api/config", "", empty, 2U, &st);
  CHECK(femu_ui_guard(femu_slice_from_cstr(""), &g_ui1_req_parsed, &st) != NULL && st == 403U);
  const char *one[] = {"Host: localhost", "Authorization: Bearer x"};
  (void)ui1_guard("GET", "/ui/api/config", "", one, 2U, &st);
  CHECK(femu_ui_guard(femu_slice_from_cstr("x"), &g_ui1_req_parsed, &st) == NULL && st == 0U);
  CHECK(femu_ui_guard(femu_slice_from_cstr("y"), &g_ui1_req_parsed, &st) != NULL && st == 403U);
}

/* The asset table: every bundled file resolves to itself (the last one too), a one-letter name has its type, a name
   that is only an extension has none, and the configuration goes before a `</head>` that ends the page. */
static FEMU_TEST_NOINLINE void test_ui_1_asset_edges(void) {
  for (size_t i = 0U; i < femu_ui_bundle_file_count; i++) {
    const char *p = femu_ui_bundle_files[i].path;
    if (strcmp(p, "index.html") == 0 || strcmp(p, "fireemu-ui.json") == 0) continue;
    size_t idx = 999U;
    CHECK(femu_ui_asset_resolve(femu_slice_from_cstr(p), femu_ui_bundle_files, femu_ui_bundle_file_count, &idx) ==
              FEMU_UI_ASSET_FILE &&
          idx == i);
  }
  static const femu_ui_bundle_file_t k_two[] = {{"index.html", (const uint8_t *)"x</head>", 8U, 8U, false},
                                                {"a.js", (const uint8_t *)"js", 2U, 2U, false}};
  size_t idx = 999U;
  CHECK(femu_ui_asset_resolve(femu_slice_from_cstr("a.js"), k_two, 2U, &idx) == FEMU_UI_ASSET_FILE && idx == 1U);
  CHECK(strcmp(femu_ui_content_type(femu_slice_from_cstr("a.js")), femu_ui_content_type(femu_slice_from_cstr("app.js"))) ==
        0);
  CHECK(strcmp(femu_ui_content_type(femu_slice_from_cstr("a.js")), "application/octet-stream") != 0);
  /* Reference `rsplit('.').next()`: `.js` is a script, a name without a dot is its own extension. */
  CHECK(strcmp(femu_ui_content_type(femu_slice_from_cstr(".js")), femu_ui_content_type(femu_slice_from_cstr("app.js"))) ==
        0);
  CHECK(strcmp(femu_ui_content_type(femu_slice_from_cstr("xjs")), "application/octet-stream") == 0);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 64U));
  femu_slice_t out;
  CHECK(femu_ui_render_index(k_two, 2U, femu_slice_from_cstr("<"), femu_slice_from_cstr("n"), &arena, &out));
  static const char k_want[] = "x<script nonce=\"n\">window.__FIREEMU__ = \\u003c;</script></head>";
  CHECK(out.len == sizeof(k_want) - 1U && memcmp(out.ptr, k_want, out.len) == 0);
  static const char *const names[] = {"root", "index", "marker", "parent", "doubledot", "known", "missing", "directory", "encoded", "dotted_dir"};
  static const char *const paths[] = {"", "index.html", "fireemu-ui.json", "a/../b", "a..b", "a.js", "b.js", "b.js/", "%2e%2e", "a.b/c"};
  static const char *const prefixes[] = {"none", "slash", "many"};
  static const char *const slashes[] = {"", "/", "////"};
  static const char *const shapes[] = {"both", "first", "missing", "short"};
  static const char *const pages[] = {"x</head>y</head>", "</head>x", "headless", "</head"};
  static const char *const configs[] = {"blank", "plain", "lt", "script"};
  static const char *const raw[] = {"", "{}", "<", "\"</script><b>\""};
  static const char *const escaped[] = {"", "{}", "\\u003c", "\"\\u003c/script>\\u003cb>\""};
  static const char *const nonces[] = {"absent", "short", "normal"};
  static const char *const tokens[] = {"", "x", "0123456789abcdef0123456789abcdef"};
  static const femu_ui_asset_kind_t kinds[] = {FEMU_UI_ASSET_INDEX, FEMU_UI_ASSET_INDEX, FEMU_UI_ASSET_NOT_FOUND,
      FEMU_UI_ASSET_NOT_FOUND, FEMU_UI_ASSET_NOT_FOUND, FEMU_UI_ASSET_FILE, FEMU_UI_ASSET_NOT_FOUND,
      FEMU_UI_ASSET_INDEX, FEMU_UI_ASSET_INDEX, FEMU_UI_ASSET_INDEX};
  FILE *fp = fopen("verification/pict/ui-asset-input.tsv", "r");
  CHECK(fp != NULL);
  char line[256], *cols[6];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp)) {
    CHECK(split_tsv_cols(line, cols, 6U) == 5U);
    int name = s3_pick(cols[0], names, 10U), lead = s3_pick(cols[1], prefixes, 3U);
    int page = s3_pick(cols[2], shapes, 4U), cfg = s3_pick(cols[3], configs, 4U), key = s3_pick(cols[4], nonces, 3U);
    CHECK(name >= 0 && lead >= 0 && page >= 0 && cfg >= 0 && key >= 0);
    char path[64], want[256];
    int n = snprintf(path, sizeof(path), "%s%s", slashes[lead], paths[name]);
    CHECK(n >= 0 && (size_t)n < sizeof(path));
    idx = SIZE_MAX;
    CHECK(femu_ui_asset_resolve(femu_slice_from_cstr(path), k_two, 2U, &idx) == kinds[name]);
    CHECK(idx == (kinds[name] == FEMU_UI_ASSET_FILE ? 1U : SIZE_MAX));
    femu_ui_bundle_file_t file = {"index.html", (const uint8_t *)pages[page], strlen(pages[page]), strlen(pages[page]), false};
    CHECK(femu_ui_render_index(&file, 1U, femu_slice_from_cstr(raw[cfg]), femu_slice_from_cstr(tokens[key]), &arena, &out));
    const char *cut = strstr(pages[page], "</head>");
    if (!cut) cut = pages[page];
    n = snprintf(want, sizeof(want), "%.*s<script nonce=\"%s\">window.__FIREEMU__ = %s;</script>%s",
                 (int)(cut - pages[page]), pages[page], tokens[key], escaped[cfg], cut);
    CHECK(n >= 0 && (size_t)n < sizeof(want) && out.len == (size_t)n && memcmp(out.ptr, want, out.len) == 0);
    rows++;
  }
  CHECK(!ferror(fp) && rows >= 40U);
  fclose(fp);
  size_t total = 0U;
  CHECK(femu_ui_index_length(0U, 0U, 0U, 0U, 48U, &total) && total == 48U);
  CHECK(!femu_ui_index_length(0U, 0U, 0U, 0U, 47U, &total));
  CHECK(femu_ui_index_length(SIZE_MAX - 55U, 1U, 1U, 1U, SIZE_MAX, &total) && total == SIZE_MAX);
  CHECK(!femu_ui_index_length(SIZE_MAX - 54U, 1U, 1U, 1U, SIZE_MAX, &total));
  CHECK(!femu_ui_index_length(1U, 1U, SIZE_MAX / 5U, SIZE_MAX / 5U, SIZE_MAX, &total));
  femu_arena_destroy(&arena);
}

/* The rest of the edges: the Storage address in the configuration, the debug spelling of a space and of the last
   control character, the header table's bound, and every held request expiring at once. */
static FEMU_TEST_NOINLINE void test_ui_1_more_edges(void) {
  femu_server_t srv;
  ui1_start(&srv);
  uint16_t fake = 0U;
  int lfd = ui1_fake_listen(&fake);
  uint16_t data_port = srv.bound_firestore_port;
  srv.bound_http_port = fake;
  /* Without a Storage port of its own, Storage answers on the data port. */
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/config", NULL, NULL, "junk");
  char want[160];
  snprintf(want, sizeof(want), "\"storageAddr\":\"127.0.0.1:%u\"", (unsigned)data_port);
  CHECK(ui1_has(g_ui1_resp, 200U, want));
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/buckets?project=a%20b%1F", NULL, NULL, "junk");
  CHECK(ui1_is(g_ui1_resp, 404U,
               "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no session owns project \\\"a b\\\\u{1f}\\\"\"}}"));
  close(lfd);

  /* 32 headers of the port travel; the 33rd and later do not. */
  lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  static char answer[4096];
  size_t at = (size_t)snprintf(answer, sizeof(answer), "HTTP/1.1 200 OK\r\n");
  for (int i = 0; i < 33; i++) at += (size_t)snprintf(answer + at, sizeof(answer) - at, "X-H%02d: %d\r\n", i, i);
  snprintf(answer + at, sizeof(answer) - at, "Content-Length: 0\r\n\r\n");
  ui1_fake_api(&srv, lfd, "GET", "/ui/api/storage/storage/v1/b/x/o", NULL, NULL, answer);
  char v[16];
  CHECK(ui1_status(g_ui1_resp) == 200U);
  CHECK(ui1_header(g_ui1_resp, "x-h00", v, sizeof(v)) && ui1_header(g_ui1_resp, "x-h31", v, sizeof(v)) &&
        strcmp(v, "31") == 0);
  CHECK(!ui1_header(g_ui1_resp, "x-h32", v, sizeof(v)));
  close(lfd);
  femu_server_destroy(&srv);

  /* Every slot held when the holds run out: each page gets its 504. */
  g_ui1_now = 1000U;
  femu_product_port_set_clock(ui1_clock);
  ui1_start(&srv);
  lfd = ui1_fake_listen(&fake);
  srv.bound_firestore_port = fake;
  enum { N = (int)FEMU_UI_MAX_FORWARDS };
  int pages[N], peers[N];
  char req[512];
  int n = snprintf(req, sizeof(req), "GET %s/users/a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n%s\r\n", UI1_DOCS,
                   ui1_token(&srv));
  for (int i = 0; i < N; i++) {
    pages[i] = m7_connect_loopback(femu_ui_bound_port(&srv));
    m7_send_all(&srv, pages[i], req, (size_t)n);
  }
  int accepted = 0;
  for (int spin = 0; spin < 4000 && accepted < N; spin++) {
    (void)femu_server_step(&srv, 1);
    int p = accept(lfd, NULL, NULL);
    if (p >= 0) peers[accepted++] = p;
  }
  CHECK(accepted == N);
  g_ui1_now += 300000U;
  for (int i = 0; i < N; i++) {
    ui1_read_answer(&srv, pages[i]);
    CHECK(strncmp(g_ui1_resp, "HTTP/1.1 504 ", 13U) == 0);
    close(pages[i]);
  }
  for (int i = 0; i < accepted; i++) close(peers[i]);
  close(lfd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}
