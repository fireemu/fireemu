#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "test_check.h"
#include "femu_hosting_config.h"
#include "femu_functions_runtime.h"
#include "femu_hosting.h"
#include "femu_firebase_json.h"
#include "femu_config.h"
#include "femu_re2.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

static void hosting_requests(int root);
static void hosting_regex_model(void);

static void hosting_config(int root, const char *tmp) {
  femu_server_t *srv = calloc(1, sizeof(*srv));
  CHECK(srv);
  strcpy(srv->project_id, "demo-hosting");
  femu_server_config_t cfg = {0};
  char path[4096];
  CHECK((size_t)snprintf(path, sizeof(path), "%s/firebase.json", tmp) < sizeof(path));
  cfg.hosting_config = path;
  femu_hosting_config_t selected = {.given = true, .named = true};
  cfg.hosting_sites = &selected;
  femu_firebase_json_t *fb = calloc(1, sizeof(*fb));
  CHECK(fb);
  char error[1024], project[128];
  int rc = openat(root, ".firebaserc", O_CREAT | O_WRONLY | O_EXCL, 0600);
  CHECK(rc >= 0 && dprintf(rc, "{\"targets\":{\"demo-hosting\":{\"hosting\":{\"web\":[\"first\"]}}}}") > 0);
  close(rc);
  FILE *file = fopen(path, "w");
  CHECK(file && fputs("{\"hosting\":[{\"public\":\".\",\"target\":\"web\",\"cleanUrls\":true},{\"public\":\"missing\",\"site\":\"second\"}]}", file) >= 0);
  fclose(file);
  CHECK(femu_firebase_json_load_selected(path, false, &selected, fb, NULL, NULL, error, sizeof(error)));
  CHECK(femu_firebase_json_resolve_project(path, fb, false, srv->project_id, (femu_slice_t){0}, project, sizeof(project), NULL, error, sizeof(error)));
  CHECK(femu_hosting_prepare(srv, &cfg));
  CHECK(srv->hosting->count == 2 && srv->hosting->sites[1].root == -1);
  srv->hosting->sites[0].port = 5000;
  srv->hosting->sites[1].port = 5005;
  CHECK(femu_hosting_describe(srv, "127.0.0.1"));
  CHECK(!strcmp(srv->hosting->descriptor, "[{\"site\":\"first\",\"url\":\"http://127.0.0.1:5000/\"},{\"site\":\"second\",\"url\":\"http://127.0.0.1:5005/\"}]"));
  CHECK(strstr(srv->hosting->ui, "\"publicExists\":true") && strstr(srv->hosting->ui, "\"cleanUrls\":true"));
  CHECK(!strstr(srv->hosting->ui, "target"));
  femu_hosting_stop(srv);
  femu_arena_destroy(&selected.arena);
  selected.resolved = NULL;
  file = fopen(path, "w");
  CHECK(file && fputs("{\"hosting\":{\"public\":\".\"}}", file) >= 0);
  fclose(file);
  CHECK(femu_firebase_json_load_selected(path, false, &selected, fb, NULL, NULL, error, sizeof(error)));
  CHECK(femu_firebase_json_resolve_project(path, fb, false, srv->project_id, (femu_slice_t){0}, project, sizeof(project), NULL, error, sizeof(error)));
  CHECK(femu_hosting_prepare(srv, &cfg));
  CHECK(!strcmp(srv->hosting->sites[0].name_json, "\"demo-hosting\""));
  femu_hosting_stop(srv);
  femu_arena_destroy(&selected.arena);
  const char *invalid[] = {
    "{\"hosting\":{\"public\":\".\",\"redirects\":[{\"glob\":\"/g\",\"regex\":\"[\",\"destination\":\"/hit\"}]}}",
    "{\"hosting\":{\"public\":\".\",\"redirects\":[{\"source\":\"/g\",\"regex\":false,\"destination\":\"/hit\"}]}}",
    "{\"hosting\":{\"public\":\".\",\"redirects\":[{\"source\":\"\",\"regex\":\"[\",\"destination\":\"/hit\"}]}}",
  };
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    CHECK(!femu_firebase_json_parse_selected(false, &selected, femu_slice_from_cstr(invalid[i]), path, tmp, fb, NULL, NULL, error, sizeof(error)));
    CHECK(strstr(error, "hosting regex"));
  }
  /* A selection that is used again keeps nothing of the file before. */
  CHECK(selected.invalid && !selected.sites);
  CHECK(!femu_firebase_json_parse_selected(false, &selected, femu_slice_from_cstr("{\"hosting\":{\"public\":\".\"},\"emulators\":\"bad\"}"), path, tmp, fb, NULL, NULL, error, sizeof(error)));
  CHECK(!selected.invalid && !selected.sites && !selected.arena.head);
  for (int i = 0; i < 2; i++)
    CHECK(femu_firebase_json_parse_selected(false, &selected, femu_slice_from_cstr("{\"hosting\":{\"public\":\".\"}}"), path, tmp, fb, NULL, NULL, error, sizeof(error)));
  CHECK(selected.sites && !selected.resolved);
  femu_arena_destroy(&selected.arena);
  /* The reference prints embedded newlines verbatim. A target must not forge another diagnostic. */
  selected = (femu_hosting_config_t){0};
  femu_slice_t text = femu_slice_from_cstr("{\"hosting\":{\"public\":\".\",\"target\":\"a\\nb\"}}");
  CHECK(femu_firebase_json_parse_selected(false, &selected, text, path, tmp, fb, NULL, NULL, error, sizeof(error)));
  CHECK(!femu_firebase_json_resolve_project(path, fb, false, srv->project_id, (femu_slice_t){0}, project, sizeof(project), NULL, error, sizeof(error)));
  CHECK(strstr(error, "Deploy target a\\nb not configured"));
  femu_arena_destroy(&selected.arena);
  free(fb);
  CHECK(unlinkat(root, ".firebaserc", 0) == 0 && unlink(path) == 0);
  free(srv);
}

void test_hosting(void) {
  char error[512], out[128];
  femu_config_t canonical;
  CHECK(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"daemon\":{\"hostingPort\":5050}}"),
                          false, "settings.json", &canonical, NULL, NULL, error, sizeof(error)));
  CHECK(canonical.has_hosting_port && canonical.hosting_port == 5050);
  femu_config_destroy(&canonical);
  femu_firebase_json_t fb;
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"hosting\":{\"public\":\"www\"},\"emulators\":{\"hosting\":{\"port\":0,\"host\":\"::1\"}}}"),
                                 "firebase.json", ".", &fb, NULL, NULL, error, sizeof(error)));
  CHECK(fb.has_hosting && fb.has_hosting_port && !fb.hosting_port && !strcmp(fb.hosts.hosting, "::1"));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"hosting\":{\"public\":\"\",\"headers\":[{\"regex\":\"x{bad}\"}]}}"),
                                 "firebase.json", ".", &fb, NULL, NULL, error, sizeof(error)));
  CHECK(!fb.has_hosting && strstr(fb.hosting_reason, "repetition quantifier expects a valid decimal"));
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"hosting\":{\"public\":\"\",\"headers\":[{\"regex\":\"x{2,4}\"}]}}"),
                                 "firebase.json", ".", &fb, NULL, NULL, error, sizeof(error)));
  CHECK(fb.has_hosting && !*fb.hosting_reason);
  CHECK(femu_firebase_json_parse(femu_slice_from_cstr("{\"hosting\":{\"public\":\".\",\"rewrites\":[{\"regex\":\"x{2\"}]}}"),
                                 "firebase.json", ".", &fb, NULL, NULL, error, sizeof(error)));
  CHECK(!fb.has_hosting && strstr(fb.hosting_reason, "x{2\n     ^^\nerror: unclosed counted repetition"));
  static const struct { const char *path; bool match; } extensions[] = {
      {"/assets/a.min.js", true}, {"/assets/a.js", false}, {"/assets/a.b.c.png", true},
      {"/assets/.js", false}, {"/assets/a.", true}, {"/assets/a.png", true}};
  for (size_t i = 0; i < sizeof(extensions) / sizeof(extensions[0]); i++)
    CHECK(femu_hosting_match("**/*.!(html|js|css)", false, extensions[i].path, NULL, NULL, 0) == extensions[i].match);
  CHECK(!femu_hosting_match("**/*.!(html|js|css)", false, "/assets/a.html", NULL, NULL, 0));
  CHECK(!femu_hosting_match("**/*.!(html|js|css)", false, "/assets/a.css", NULL, NULL, 0));
  CHECK(femu_hosting_match("/!(api)/:id", false, "/foo/42", "/new/:id", out, sizeof(out)));
  CHECK(!strcmp(out, "/new/42"));
  CHECK(femu_hosting_match("/api/**", false, "/api", NULL, NULL, 0));
  CHECK(!femu_hosting_match("/api/**", false, "/apis", NULL, NULL, 0));
  CHECK(femu_hosting_match("^/(?:foo|bar)$", true, "/bar", NULL, NULL, 0));
  CHECK(femu_hosting_match("/old/:id", false, "/old/42", "/new/:id", out, sizeof(out)));
  CHECK(!strcmp(out, "/new/42"));
  CHECK(femu_hosting_match("^/a/([0-9]+)$", true, "/a/42", "/b/:1", out, sizeof(out)));
  CHECK(!strcmp(out, "/b/42"));
  CHECK(femu_hosting_match("**/*.txt", false, "private/a.txt", NULL, NULL, 0));
  CHECK(!femu_hosting_match("*.txt", false, "private/a.txt", NULL, NULL, 0));
  CHECK(!strcmp(femu_hosting_mime("a.HTML", NULL), "text/html; charset=utf-8"));
  CHECK(!strcmp(femu_hosting_mime("a.png", NULL), "image/png"));
  CHECK(femu_hosting_header_valid("X-Test", "ok"));
  CHECK(!femu_hosting_header_valid("X-Test", "x\r\ny"));
  hosting_regex_model();
  char tmp[4096];
  const char *base = getenv("TMPDIR");
  CHECK((size_t)snprintf(tmp, sizeof(tmp), "%s/femu-hosting-XXXXXX", base ? base : "/tmp") < sizeof(tmp));
  CHECK(mkdtemp(tmp));
  int root = open(tmp, O_RDONLY | O_DIRECTORY);
  CHECK(root >= 0 && symlinkat("/etc", root, "outside") == 0);
  CHECK(femu_hosting_open(root, "/outside/hosts") < 0);
  CHECK(femu_hosting_open(root, "../other") < 0);
  CHECK(unlinkat(root, "outside", 0) == 0);
  hosting_config(root, tmp);
  hosting_requests(root);
  close(root);
  CHECK(rmdir(tmp) == 0);
  FILE *f = fopen("verification/pict/hosting.tsv", "r");
  CHECK(f && fgets(out, sizeof(out), f));
  int clean, slash, rows = 0;
  char path[64];
  while (fscanf(f, "%d%d%63s", &clean, &slash, path) == 3) {
    bool dir = !strncmp(path, "/dir", 4);
    bool html = strstr(path, ".html") != NULL;
    bool trailing = path[strlen(path)-1] == '/';
    int result = femu_hosting_redirect(clean, slash, trailing, dir ? 1 : html ? 0 : 2);
    bool add = slash == 1 || (dir && slash < 0 && !clean);
    CHECK(result == (html ? (clean ? 2 : 0) : trailing ? (slash == 0 ? -1 : 0) : (add ? 1 : 0)));
    rows++;
  }
  CHECK(rows >= 15);
  fclose(f);
}


static bool forward_head(femu_server_t *srv, femu_conn_t *conn, const char *path, bool options,
                         uint16_t status, femu_slice_t wire) {
  CHECK(path && !options && status == 404);
  return femu_server_send_conn_raw(srv, conn, wire.ptr, wire.len, false);
}

static void exchange_request(femu_server_t *srv, const char *method, const char *path, const char *key, const char *value,
                           const char *key2, const char *value2,
                           int expected, const char *extra, const char *body) {
  int pair[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  femu_conn_t *conn = calloc(1, sizeof(*conn));
  CHECK(conn);
  conn->active = true;
  conn->fd = pair[0];
  conn->hosting_slot = 1;
  conn->is_functions_port = true;
  conn->proto = FEMU_CONN_PROTO_HTTP1;
  femu_http1_req_t req = {0};
  req.keep_alive = true;
  req.method = femu_slice_from_cstr(method);
  req.target = femu_slice_from_cstr(path);
  req.path_raw = femu_slice_from_bytes(req.target.ptr, strcspn(path, "?"));
  if (strchr(path, '?')) req.query_raw = femu_slice_from_cstr(strchr(path, '?') + 1);
  if (key2) req.headers[1] = (femu_http_header_t){femu_slice_from_cstr(key2), femu_slice_from_cstr(value2)};
  if (key) {
    req.header_count = key2 ? 2 : 1;
    req.headers[0].name = femu_slice_from_cstr(key);
    req.headers[0].value = femu_slice_from_cstr(value);
  }
  femu_arena_reset_state(&srv->scratch_arena);
  if (!strcmp(path, "/proxy-vary")) {
    extern femu_fn_send_head_t const femu_test_hosting_proxy_head;
    CHECK(femu_test_hosting_proxy_head(srv, conn, path, false, 200, femu_slice_from_cstr(
        "HTTP/1.1 200 OK\r\nVary: X-Mine, Accept-Language\r\nvArY: cookie,\tx-mine \r\n\r\n")));
  } else if (!strcmp(path, "/missing-function"))
    femu_fn_route_missing(srv, conn, &req, path, forward_head, "text/plain", "Not Found", 9);
  else femu_hosting_handle(srv, conn, &req);
  char response[8192];
  ssize_t n = recv(pair[1], response, sizeof(response)-1, MSG_DONTWAIT);
  CHECK(n > 0);
  response[n] = 0;
  if (atoi(response + 9) != expected) fprintf(stderr, "%s %s expected %d, got %.32s\n", method, path, expected, response);
  CHECK(atoi(response + 9) == expected);
  if (expected == 500) CHECK(!strcmp(response, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
  CHECK(!extra || strstr(response, extra));
  char *separator = strstr(response, "\r\n\r\n");
  CHECK(separator && (!body || !strcmp(separator + 4, body)));
  if (conn->in_event_loop) femu_event_loop_del(&srv->loop, conn->fd);
  free(conn->wbuf);
  free(conn);
  close(pair[0]);
  close(pair[1]);
}

static void exchange_asset(femu_server_t *srv, const char *path, const char *key, const char *value,
                           int expected, const char *extra, const char *body) {
  exchange_request(srv, "GET", path, key, value, NULL, NULL, expected, extra, body);
}

static void streaming_range(femu_server_t *srv, const char *tag) {
  int pair[2], limit = 4096;
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  CHECK(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &limit, sizeof(limit)) == 0);
  CHECK(fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0);
  femu_conn_t *c = calloc(1, sizeof(*c));
  CHECK(c);
  c->active = true;
  c->hosting_slot = 1;
  c->fd = pair[0];
  c->proto = FEMU_CONN_PROTO_HTTP1;
  femu_http1_req_t req = {.keep_alive = true, .header_count = 1};
  req.method = femu_slice_from_cstr("GET");
  req.path_raw = req.target = femu_slice_from_cstr("/big.txt");
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("range"), femu_slice_from_cstr("bytes=-262144")};
  femu_arena_reset_state(&srv->scratch_arena);
  femu_hosting_handle(srv, c, &req);
  CHECK(c->hosting_remaining);
  char *wire = calloc(1, 270000);
  CHECK(wire);
  size_t used = 0;
  for (;;) {
    ssize_t n = recv(pair[1], wire + used, 269999 - used, MSG_DONTWAIT);
    if (n < 0 && !c->hosting_remaining && c->wpos == c->wlen) break;
    CHECK(n > 0);
    used += (size_t)n;
    femu_server_flush_conn(srv, c);
    CHECK(c->active);
  }
  char *body = strstr(wire, "\r\n\r\n");
  CHECK(body && used == (size_t)(body + 4 - wire) + 262144 && !memcmp(wire + used - 3, "end", 3));
  CHECK(strstr(wire, tag));
  CHECK(c->hosting_fd == -1);
  free(wire);
  femu_server_close_conn(srv, c);
  free(c);
  close(pair[1]);
}

static void hosting_oom(femu_server_t *srv, struct femu_site *site) {
  extern _Thread_local const char *femu_test_hosting_string, *femu_test_hosting_fault;
  FILE *cases = fopen("verification/pict/hosting_oom.tsv", "r");
  char line[128], route[24], fault[24], later[8];
  CHECK(cases && fgets(line, sizeof(line), cases));
  size_t rows = 0;
  while (fscanf(cases, "%23s%23s%7s", route, fault, later) == 3) {
    bool redirect = !strcmp(route, "redirects"), rewrite = !strcmp(route, "rewrites");
    bool ignore = !strcmp(route, "ignore"), next = !strcmp(later, "yes");
    const char *pattern = ignore ? "never" : redirect || rewrite ? "^/probe$" : "^/page[.]html$";
    const char *path = redirect || rewrite ? "/probe" : "/page.html";
    bool glob = !strcmp(fault, "glob"), source = !strcmp(fault, "source");
    char doc[1024];
    if (ignore) {
      snprintf(doc, sizeof(doc), "{\"ignore\":[\"never\"%s]}", next ? ",\"other\"" : "");
    } else {
      const char *fields = redirect || rewrite ? "\"destination\":\"/page.html\"" :
          "\"headers\":[{\"key\":\"X-Probe\",\"value\":\"first\"}]";
      const char *fallback = redirect ? ",{\"source\":\"**\",\"destination\":\"/later\"}" :
          rewrite ? ",{\"source\":\"**\",\"function\":\"probe\"}" :
          ",{\"source\":\"**\",\"headers\":[{\"key\":\"X-Later\",\"value\":\"yes\"}]}";
      const char *prefix = glob ? "\"glob\":\"/**\"," : source ? "\"source\":\"/**\"," : "";
      snprintf(doc, sizeof(doc), "{\"%s\":[{%s\"regex\":\"%s\",%s}%s]}", route, prefix, pattern, fields, next ? fallback : "");
    }
    if (redirect || rewrite || ignore) {
      strcpy(doc + strlen(doc) - 1, ",\"headers\":[{\"source\":\"**\",\"headers\":[{\"key\":\"X-Later\",\"value\":\"yes\"}]}]}");
    }
    femu_json_val_t config;
    CHECK(femu_json_parse(femu_slice_from_cstr(doc), &srv->hosting->arena, &config) == FEMU_JSON_OK);
    site->config = &config;
    exchange_asset(srv, path, NULL, NULL, redirect ? 301 : 200,
                   redirect ? "Location: /page.html" : rewrite || ignore ? NULL : "X-Probe: first", redirect ? NULL : "page.html");
    femu_test_hosting_string = glob || source ? "/**" : !strcmp(fault, "destination") ? "/page.html" :
        !strcmp(fault, "key") ? "X-Probe" : !strcmp(fault, "value") ? "first" : pattern;
    femu_test_hosting_fault = fault;
    exchange_asset(srv, path, NULL, NULL, 500, NULL, "");
    CHECK(!femu_test_hosting_string);
    femu_test_hosting_fault = NULL;
    rows++;
  }
  CHECK(feof(cases) && !ferror(cases) && rows >= 16);
  fclose(cases);
  CHECK(srv->scratch_arena.allocation_failed);
  femu_json_val_t config;
  site->config = &config;
  CHECK(femu_json_parse(femu_slice_from_cstr(
      "{\"redirects\":[{\"glob\":1,\"source\":false,\"regex\":\"bad\\u0000value\",\"destination\":\"\"},"
      "{\"glob\":\"\",\"source\":\"/**\",\"destination\":\"/ok\"}]}"), &srv->hosting->arena, &config) == FEMU_JSON_OK);
  exchange_asset(srv, "/probe", NULL, NULL, 301, "Location: /ok", NULL);
  const struct { const char *field, *value, *path; } faults[] = {
    {"\"function\":\"fn\"", "fn", "/probe"},
    {"\"run\":\"svc\"", "svc", "/probe"},
    {"\"function\":{\"functionId\":\"fn\"}", "fn", "/probe"},
    {"\"run\":{\"serviceId\":\"svc\"}", "svc", "/probe"},
    {"\"function\":{\"functionId\":\"fn\",\"region\":\"eu\"}", "eu", "/probe"},
    {"\"run\":\"svc\",\"region\":\"eu\"", "eu", "/probe"},
    {NULL, "locale", "/page.html"}, {NULL, "path", "/page.html"}, {NULL, "file", "/page.html"},
    {NULL, "asset", "/page.html"}, {NULL, "response", "/page.html"}, {NULL, "/404.html", "/absent"},
    {NULL, "AUTO", "/.well-known/assetlinks.json"}
  };
  srv->services.profile.kind = FEMU_PROFILE_STRICT;
  char doc[512];
  for (size_t i = 0; i < sizeof(faults)/sizeof(faults[0]); i++) {
    snprintf(doc, sizeof(doc), "{\"appAssociation\":\"AUTO\",\"i18n\":{\"root\":\"locale\"},\"headers\":[{\"source\":\"/404.html\"}],"
             "\"rewrites\":[{\"source\":\"/probe\",%s}]}", faults[i].field ? faults[i].field : "\"function\":\"fn\"");
    CHECK(femu_json_parse(femu_slice_from_cstr(doc), &srv->hosting->arena, &config) == FEMU_JSON_OK);
    femu_test_hosting_string = faults[i].value;
    femu_test_hosting_fault = "copy";
    exchange_asset(srv, faults[i].path, NULL, NULL, 500, NULL, "");
    CHECK(!femu_test_hosting_string);
    femu_test_hosting_fault = NULL;
  }
  exchange_asset(srv, "/.well-known/assetlinks.json", NULL, NULL, 200, "application/json", "[]");
  femu_test_hosting_string = "asset";
  exchange_request(srv, "OPTIONS", "/page.html", NULL, NULL, NULL, NULL, 500, NULL, "");
  CHECK(!femu_test_hosting_string);
  exchange_request(srv, "OPTIONS", "/page.html", NULL, NULL, NULL, NULL, 200, "Allow: GET, HEAD, OPTIONS", "");
  exchange_asset(srv, "/bad%zz", NULL, NULL, 400, "Transfer-Encoding: chunked\r\n", "f\r\n400 Bad Request\r\n0\r\n\r\n");
  srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  exchange_asset(srv, "/bad%zz", NULL, NULL, 400, NULL, "Malformed URL");
}

/* The q of Accept-Language is `q.parse::<f32>()`: a text Rust refuses, or a value outside (0, 1], drops the language,
 * and values equal as binary32 keep the header's order. */
static void hosting_accept_language(femu_server_t *srv, struct femu_site *site, int root) {
  static const struct { const char *header, *page; } rows[] = {
    {"en;q=0.5, ja;q=0.9", "ja"}, {"en;q=0.9, ja;q=0.5", "en"}, {"en;q=0x1p-1, ja;q=0.1", "ja"},
    {"en;q=nan(1), ja;q=0.1", "ja"}, {"en;q=1.0000000001, ja;q=0.9", "en"}, {"en;q=1.1, ja;q=0.1", "ja"},
    {"en;q=1e-46, ja;q=1e-45", "ja"}, {"en;q=0.5, ja;q=0.50000000001", "en"}, {"en;q=inf, ja;q=0.1", "ja"},
    {"en;q=0.90000000000000000000000000000000000000000000, ja;q=0.5", "en"}
  };
  CHECK(mkdirat(root, "loc", 0700) == 0);
  for (int i = 0; i < 2; i++) {
    char path[32];
    const char *tag = i ? "ja" : "en";
    snprintf(path, sizeof(path), "loc/%s", tag);
    CHECK(mkdirat(root, path, 0700) == 0);
    snprintf(path, sizeof(path), "loc/%s/hello.txt", tag);
    int fd = openat(root, path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && write(fd, tag, 2) == 2);
    close(fd);
  }
  femu_json_val_t config;
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"i18n\":{\"root\":\"loc\"}}"), &srv->hosting->arena, &config) == FEMU_JSON_OK);
  site->config = &config;
  int kind = srv->services.profile.kind;
  srv->services.profile.kind = FEMU_PROFILE_STRICT;
  for (size_t i = 0; i < sizeof(rows)/sizeof(rows[0]); i++)
    exchange_asset(srv, "/hello.txt", "accept-language", rows[i].header, 200, NULL, rows[i].page);
  srv->services.profile.kind = kind;
  CHECK(unlinkat(root, "loc/en/hello.txt", 0) == 0 && unlinkat(root, "loc/ja/hello.txt", 0) == 0);
  CHECK(unlinkat(root, "loc/en", AT_REMOVEDIR) == 0 && unlinkat(root, "loc/ja", AT_REMOVEDIR) == 0);
  CHECK(unlinkat(root, "loc", AT_REMOVEDIR) == 0);
}

/* A regex rule's captures over HTTP: names, positions, groups that took no part, and rewrites, which name a file. */
static void hosting_regex_requests(femu_server_t *srv, struct femu_site *site) {
  FILE *cases = fopen("verification/pict/hosting-regex-captures.tsv", "r");
  char line[128], profile[16], rule[16], reference[16], group[16], other[16], place[16];
  CHECK(cases && fgets(line, sizeof(line), cases));
  int saved = srv->services.profile.kind;
  size_t rows = 0;
  while (fscanf(cases, "%15s%15s%15s%15s%15s%15s", profile, rule, reference, group, other, place) == 6) {
    srv->services.profile.kind = !strcmp(profile, "strict") ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    bool second = !strcmp(place, "second"), text = !strcmp(group, "text"), absent = !strcmp(group, "absent");
    bool name = !strcmp(reference, "name"), digit = !strcmp(reference, "digit");
    const char *post = text ? "(?P<post>[a-z]+)" : absent ? "(?P<post>[a-z]+)?" : "(?P<post>[a-z]*)";
    const char *tail = !strcmp(other, "none") ? "[0-9]+" : !strcmp(other, "named") ? "(?P<tail>[0-9]+)" : "([0-9]+)";
    bool redirect = !strcmp(rule, "redirect");
    const char *value = text ? (redirect ? "abc" : "page") : "";
    const char *ref = name ? ":post" : digit ? (second ? ":2" : ":1") : !strcmp(reference, "missing") ? ":gone" :
        !strcmp(reference, "longer") ? ":posts" : ":pos";
    char doc[512], path[64], location[128];
    snprintf(doc, sizeof(doc), "{\"%ss\":[{\"regex\":\"^/r/%s/%s$\",\"destination\":\"/%s%s%s\",\"type\":301}]}", rule,
             second ? tail : post, second ? post : tail, redirect ? "new/" : "", ref, redirect ? "/end" : ".html");
    snprintf(path, sizeof(path), "/r/%s/%s", second ? "42" : value, second ? value : "42");
    snprintf(location, sizeof(location), "Location: /new/%s/end\r\n", (name || digit) && !absent ? value : ref);
    femu_json_val_t config;
    CHECK(femu_json_parse(femu_slice_from_cstr(doc), &srv->hosting->arena, &config) == FEMU_JSON_OK);
    site->config = &config;
    exchange_asset(srv, path, NULL, NULL, redirect ? 301 : 404, redirect ? location : NULL, NULL);
    rows++;
  }
  CHECK(feof(cases) && !ferror(cases) && rows >= 15);
  fclose(cases);
  for (int strict = 0; strict < 2; strict++) {
    srv->services.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    femu_json_val_t config;
    /* The documentation's example, and several names with a position between them in an unanchored pattern. */
    CHECK(femu_json_parse(femu_slice_from_cstr(
        "{\"redirects\":[{\"regex\":\"/blog/(?P<post>.+)\",\"destination\":\"https://blog.myapp.com/:post\",\"type\":301},"
        "{\"regex\":\"/(?P<a>[a-z]+)/([0-9]+)/(?P<b>[a-z]+)\",\"destination\":\"/:b/:2/:a/:1/:3\",\"type\":302},"
        "{\"source\":\"/dup/:id/:id\",\"destination\":\"/new/:id\"}],"
        "\"rewrites\":[{\"regex\":\"^/w/(?P<post>.+)$\",\"destination\":\"/:post.html\"},{\"regex\":\"^/n/(.+)$\",\"destination\":\"/:1.html\"},"
        "{\"regex\":\"^/function$\",\"function\":\"probe\"},{\"source\":\"/fixed/:post\",\"destination\":\"/:post.html\"}]}"),
        &srv->hosting->arena, &config) == FEMU_JSON_OK);
    site->config = &config;
    exchange_asset(srv, "/blog/2026/hello", NULL, NULL, 301, "Location: https://blog.myapp.com/2026/hello\r\n", NULL);
    exchange_asset(srv, "/x/7/y", NULL, NULL, 302, "Location: /y/7/x/x/y\r\n", NULL);
    exchange_asset(srv, "/dup/first/last", NULL, NULL, 301, strict ? "Location: /new/last\r\n" : "Location: /new/first\r\n", NULL);
    exchange_asset(srv, "/function", NULL, NULL, 503, NULL, "Hosting rewrite requires a registered local Functions runtime");
    exchange_asset(srv, "/fixed/page", NULL, NULL, 404, NULL, NULL);
    exchange_asset(srv, "/w/page", NULL, NULL, 404, NULL, NULL);
    exchange_asset(srv, "/n/page", NULL, NULL, 404, NULL, NULL);

    /* Expanding 64 references to 256 bytes each plus the slash would overflow the redirect buffer. */
    char path[sizeof("/large/") + 256] = "/large/";
    memset(path + strlen("/large/"), 'a', 256);
    path[strlen("/large/") + 128] = '/';
    CHECK(femu_json_parse(femu_slice_from_cstr(
        "{\"rewrites\":[{\"regex\":\"^/large/(a.+)$\",\"destination\":\"/"
        ":1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1"
        ":1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1\"},"
        "{\"regex\":\"^/large/.+$\",\"destination\":\"/page.html\"}]}"),
        &srv->hosting->arena, &config) == FEMU_JSON_OK);
    exchange_asset(srv, path, NULL, NULL, 404, NULL, NULL);
    path[strlen("/large/")] = 'b';
    exchange_asset(srv, path, NULL, NULL, 200, NULL, "page.html");
  }
  srv->services.profile.kind = saved;
}

static uint32_t capture_random(uint64_t *state, uint32_t bound) {
  *state = *state * 6364136223846793005ULL + 1442695040888963407ULL;
  return (uint32_t)(*state >> 33U) % bound;
}

/* Random groups and destinations against a model that knows each group's name and text. The output buffer has exactly the
 * random capacity, so ASan sees any write past it. */
static void hosting_regex_model(void) {
  static const char *const names[] = {"a", "ab", "abc", "a1", "_x", "post", "A", "2", "p_9"};
  static const char *const pieces[] = {"/", ":", "$", "-", ":gone", ":abcd", ":0", ":1", ":2", ":3", ":9", ":12", "x", "%2F"};
  enum { NAMES = sizeof(names) / sizeof(names[0]), PIECES = sizeof(pieces) / sizeof(pieces[0]) };
  uint64_t rng = 0x5EED0C0FFEEULL;
  size_t matched = 0, refused = 0;
  for (int round = 0; round < 6000; round++) {
    uint32_t groups = 1U + capture_random(&rng, 6U), shift = capture_random(&rng, NAMES);
    const char *name[7] = {0}, *value[7] = {0};
    char regex[512] = "^", path[256] = "", dest[256] = "", want[1024];
    for (uint32_t g = 1U; g <= groups; g++) {
      static const char *const texts[] = {"q", "rs", "tuv"};
      uint32_t kind = capture_random(&rng, 4U);
      if (capture_random(&rng, 3U)) name[g] = names[(g + shift) % NAMES];
      value[g] = kind == 0U ? NULL : kind == 1U ? "" : texts[capture_random(&rng, 3U)];
      size_t n = strlen(regex);
      snprintf(regex + n, sizeof(regex) - n, "/(%s%s%s[q-v]%s)%s", name[g] ? "?P<" : "", name[g] ? name[g] : "",
               name[g] ? ">" : "", kind == 1U ? "*" : "+", kind == 0U ? "?" : "");
      n = strlen(path);
      snprintf(path + n, sizeof(path) - n, "/%s", value[g] ? value[g] : "");
    }
    strcat(regex, "$");
    for (uint32_t i = capture_random(&rng, 9U); i > 0U; i--) {
      size_t n = strlen(dest);
      if (capture_random(&rng, 2U)) snprintf(dest + n, sizeof(dest) - n, "%s%s", capture_random(&rng, 4U) ? ":" : "$", names[capture_random(&rng, NAMES)]);
      else snprintf(dest + n, sizeof(dest) - n, "%s", pieces[capture_random(&rng, PIECES)]);
    }
    size_t used = 0;
    for (const char *p = dest; *p;) {
      size_t width = *p == ':' || *p == '$' ? strspn(p + 1, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") : 0U;
      const char *text = NULL;
      for (uint32_t g = 1U; width && g <= groups; g++)
        if (name[g] && value[g] && strlen(name[g]) == width && !strncmp(name[g], p + 1, width)) text = value[g];
      if (!text && width == 1U && p[1] >= '1' && p[1] <= '9' && (uint32_t)(p[1] - '0') <= groups) text = value[p[1] - '0'];
      if (text) {
        strcpy(want + used, text);
        used += strlen(text);
        p += width + 1U;
      } else want[used++] = *p++;
    }
    want[used] = '\0';
    size_t cap = capture_random(&rng, 3U) ? used + 1U + capture_random(&rng, 3U) : 1U + capture_random(&rng, (uint32_t)used + 1U);
    char *out = malloc(cap);
    CHECK(out);
    bool ok = femu_test_hosting_match(regex, true, path, dest, out, cap, round % 2 != 0) > 0;
    if (ok != (used < cap) || (ok && strcmp(out, want)))
      fprintf(stderr, "round %d: %s on %s to %s: want %s\n", round, regex, path, dest, want);
    CHECK(ok == (used < cap) && (!ok || !strcmp(out, want)));
    *(ok ? &matched : &refused) += 1U;
    free(out);
  }
  CHECK(matched > 3000U && refused > 200U);
  /* A group past the recorded ones keeps its reference, and a name may be as long as a pattern. */
  char out[64], many[1024] = "^", long_regex[4096], long_dest[4096];
  for (int i = 1; i <= (int)FEMU_RE2_MAX_GROUPS + 1; i++) snprintf(many + strlen(many), sizeof(many) - strlen(many), "(?P<g%d>.)", i);
  CHECK(femu_hosting_match("/old/:id", false, "/old/x", "/:1/:id", out, sizeof(out)) && !strcmp(out, "/:1/x"));
  CHECK(femu_hosting_match(many, true, "abcdefghijklmnopq", ":g1:g16:g17", out, sizeof(out)));
  CHECK(!strcmp(out, "ap:g17"));
  memset(long_dest, 'n', sizeof(long_dest));
  long_dest[0] = ':';
  long_dest[4001] = '\0';
  CHECK((size_t)snprintf(long_regex, sizeof(long_regex), "^/(?P<%s>.+)$", long_dest + 1) < sizeof(long_regex));
  CHECK(femu_hosting_match(long_regex, true, "/v", long_dest, out, sizeof(out)) && !strcmp(out, "v"));
}

static void hosting_requests(int root) {
  femu_server_t *srv = calloc(1, sizeof(*srv));
  CHECK(srv && femu_event_loop_init(&srv->loop));
  CHECK(femu_arena_init(&srv->scratch_arena, 65536));
  struct femu_hosting hosting = {0};
  CHECK(femu_arena_init(&hosting.arena, 4096));
  femu_json_val_t config;
  const char *text = "{\"cleanUrls\":true,\"trailingSlash\":false,\"ignore\":[\"**/private.txt\"],"
    "\"redirects\":[{\"source\":\"/old/:id\",\"regex\":\"^/other$\",\"destination\":\"/new/:id\",\"type\":302}],"
    "\"headers\":[{\"source\":\"**\",\"headers\":[{\"key\":\"X-Test\",\"value\":\"present\"}]}],"
    "\"rewrites\":[{\"source\":\"/spa/**\",\"destination\":\"/page.html\"},{\"source\":\"/api\",\"function\":\"probe\"}]}";
  CHECK(femu_json_parse(femu_slice_from_cstr(text), &hosting.arena, &config) == FEMU_JSON_OK);
  struct femu_site site = {.config = &config, .root = root, .listener = -1};
  struct femu_site listeners[] = {{.listener = -1}, {.listener = 17}};
  hosting.sites = listeners;
  hosting.count = 2;
  srv->hosting = &hosting;
  CHECK(femu_hosting_listener(srv, 0U) == -1);
  CHECK(femu_hosting_listener(srv, 1U) == 17);
  hosting.sites = &site;
  hosting.count = 1;
  FILE *cases = fopen("verification/pict/hosting_matcher.tsv", "r");
  char row[512];
  CHECK(cases && fgets(row, sizeof(row), cases));
  const char *globs[] = {"", "\"glob\":\"\",", "\"glob\":\"/g\","};
  const char *sources[] = {"", "\"source\":\"\",", "\"source\":\"/s\","};
  int g, s, re;
  while (fscanf(cases, "%d%d%d", &g, &s, &re) == 3) {
    CHECK(g >= 0 && g <= 2 && s >= 0 && s <= 2 && (re == 0 || re == 1));
    snprintf(row, sizeof(row), "{\"redirects\":[{%s%s%s\"destination\":\"/hit\",\"type\":302}]}",
             globs[g], sources[s], re ? "\"regex\":\"^/a$\"," : "");
    femu_json_val_t rule;
    CHECK(femu_json_parse(femu_slice_from_cstr(row), &hosting.arena, &rule) == FEMU_JSON_OK);
    site.config = &rule;
    const char *winner = g == 2 ? "/g" : s == 2 ? "/s" : re ? "/a" : NULL;
    if (winner) exchange_asset(srv, winner, NULL, NULL, 302, "Location: /hit", NULL);
    if (!winner || strcmp(winner, "/a")) exchange_asset(srv, "/a", NULL, NULL, 404, NULL, NULL);
  }
  CHECK(feof(cases) && !ferror(cases));
  fclose(cases);
  site.config = &config;
  strcpy(srv->project_id, "demo-test");
  const char *files[] = {"page.html", "private.txt", "404.html", "large.txt"};
  for (size_t i = 0; i < 4; i++) {
    int fd = openat(root, files[i], O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0);
    for (int j = 0; j < (i == 3 ? 100 : 1); j++) CHECK(write(fd, files[i], strlen(files[i])) == (ssize_t)strlen(files[i]));
    close(fd);
  }
  femu_json_val_t negated;
  CHECK(femu_json_parse(femu_slice_from_cstr(
      "{\"headers\":[{\"source\":\"**/*.!(html|js|css)\",\"headers\":[{\"key\":\"X-Test\",\"value\":\"matched\"}]}],"
      "\"rewrites\":[{\"source\":\"/!(api)/**\",\"destination\":\"/page.html\"}]}"), &hosting.arena, &negated) == FEMU_JSON_OK);
  site.config = &negated;
  exchange_asset(srv, "/foo/a", NULL, NULL, 200, NULL, "page.html");
  exchange_asset(srv, "/api/a", NULL, NULL, 404, NULL, NULL);
  exchange_asset(srv, "/assets/a.png", NULL, NULL, 200, "X-Test: matched", "page.html");
  cases = fopen("verification/pict/hosting_extglob.tsv", "r");
  CHECK(cases && fgets(row, sizeof(row), cases));
  const char *patterns[] = {"!(foo)", "@(a|b)", "+(x)", "?(x)", "*(x)"};
  const char *paths[] = {"/bar", "/b", "/xxx", "/x", "/xx"};
  int profile = srv->services.profile.kind;
  while (fscanf(cases, "%d%d%d", &g, &s, &re) == 3) {
    CHECK(g >= 0 && g <= 1 && s >= 0 && s <= 2 && re >= 0 && re < 5);
    srv->services.profile.kind = g ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    const char *formats[] = {
      "{\"redirects\":[{\"source\":\"/%s\",\"destination\":\"/hit\",\"type\":302}]}",
      "{\"headers\":[{\"source\":\"/%s\",\"headers\":[{\"key\":\"X-Test\",\"value\":\"matched\"}]}]}",
      "{\"rewrites\":[{\"source\":\"/%s\",\"destination\":\"/page.html\"}]}"};
    snprintf(row, sizeof(row), formats[s], patterns[re]);
    femu_json_val_t rule;
    CHECK(femu_json_parse(femu_slice_from_cstr(row), &hosting.arena, &rule) == FEMU_JSON_OK);
    site.config = &rule;
    exchange_asset(srv, paths[re], NULL, NULL, s == 0 ? 302 : s == 1 ? 404 : 200,
                   s == 0 ? "Location: /hit" : s == 1 ? "X-Test: matched" : NULL, s == 2 ? "page.html" : NULL);
    if (re == 0 && s != 1) exchange_asset(srv, "/foo", NULL, NULL, 404, NULL, NULL);
  }
  CHECK(feof(cases) && !ferror(cases));
  fclose(cases);
  srv->services.profile.kind = profile;
  hosting_regex_requests(srv, &site);
  site.config = &config;
  hosting_oom(srv, &site);
  hosting_accept_language(srv, &site, root);
  site.config = &config;
  exchange_asset(srv, "/page", NULL, NULL, 200, "X-Test: present", "page.html");
  exchange_asset(srv, "/page/", NULL, NULL, 301, "Location: /page\r\n", "Redirecting to /page");
  exchange_asset(srv, "/page.html", NULL, NULL, 301, "Location: /page\r\n", "Redirecting to /page");
  exchange_asset(srv, "/old/id", NULL, NULL, 302, "Location: /new/id", "Redirecting to /new/id");
  exchange_asset(srv, "/private.txt", NULL, NULL, 404, "X-Test: present", "404.html");
  exchange_asset(srv, "/spa/home", NULL, NULL, 200, "ETag: ", "page.html");
  exchange_asset(srv, "/proxy-vary", NULL, NULL, 200,
                 "Vary: Accept-Encoding, Authorization, Cookie, X-Mine, Accept-Language\r\n", "");
  exchange_asset(srv, "/api", NULL, NULL, 503, NULL, "Hosting rewrite requires a registered local Functions runtime");
  exchange_asset(srv, "/__/firebase/init.json", NULL, NULL, 200, "application/json",
                 "{\"apiKey\":\"fireemu-local-only\",\"projectId\":\"demo-test\"}");
  exchange_asset(srv, "/page", "range", "bytes=1-3", 200, NULL, "page.html");
  srv->services.profile.kind = FEMU_PROFILE_STRICT;
  exchange_asset(srv, "/page", "range", "bytes=1-3", 206, "Content-Range: bytes 1-3/9", "age");
  exchange_asset(srv, "/page", "range", "bytes=2-2", 206, "Content-Range: bytes 2-2/9", "g");
  exchange_asset(srv, "/page", "range", "bytes=0-9", 206, "Content-Range: bytes 0-8/9", "page.html");
  exchange_asset(srv, "/page", "range", "bytes=-9", 206, "Content-Range: bytes 0-8/9", "page.html");
  exchange_asset(srv, "/page", "range", "bytes=-2", 206, "Content-Range: bytes 7-8/9", "ml");
  exchange_asset(srv, "/page", "range", "bytes=9-", 416, "Content-Range: bytes */9", "");
  const struct timespec before_epoch[2] = {{-1, 0}, {-1, 0}};
  CHECK(utimensat(root, "page.html", before_epoch, 0) == 0);
  exchange_asset(srv, "/page", NULL, NULL, 200, "Last-Modified: Wed, 31 Dec 1969 23:59:59 GMT\r\n", "page.html");
  exchange_asset(srv, "/page", "if-modified-since", "Wed, 31 Dec 1969 23:59:58 GMT", 200, NULL, "page.html");
  exchange_asset(srv, "/page", "if-modified-since", "Wed, 31 Dec 1969 23:59:59 GMT", 304, NULL, "");
  const struct timespec stamp[2] = {{946684800, 0}, {946684800, 0}};
  CHECK(utimensat(root, "page.html", stamp, 0) == 0);
  exchange_asset(srv, "/page", "if-modified-since", "Fri, 31 Dec 1999 23:59:59 GMT", 200, NULL, "page.html");
  exchange_asset(srv, "/page", "if-modified-since", "Sat, 01 Jan 2000 00:00:00 GMT", 304, NULL, "");
  exchange_asset(srv, "/page", "if-modified-since", "Fri, 01 Jan 2100 00:00:00 invalid", 200, NULL, "page.html");
  exchange_asset(srv, "/page", "if-none-match", "*", 304, "ETag: \"", "");
  exchange_asset(srv, "/large.txt", "accept-encoding", "gzip", 200, "Content-Encoding: gzip", NULL);
  /* Match Firebase Hosting production recording (conformance/hosting-followup-strict-vs-run-1.json v15.ae-*). */
  exchange_asset(srv, "/large.txt", "accept-encoding", "x-gzip", 200, "Content-Encoding: gzip", NULL);
  exchange_asset(srv, "/large.txt", "accept-encoding", "gzip;q=0", 200, "Content-Encoding: gzip", NULL);
  exchange_asset(srv, "/large.txt", "accept-encoding", "*", 200, "Content-Length: 900\r\n", NULL);
  exchange_asset(srv, "/large.txt", "accept-encoding", "GZIP", 200, "Content-Length: 900\r\n", NULL);
  exchange_asset(srv, "/old/id?", NULL, NULL, 302, "Location: /new/id?\r\n", "Redirecting to /new/id?");
  exchange_asset(srv, "/old/id?x=%5c", NULL, NULL, 302, "Location: /new/id?x=%5c\r\n", "Redirecting to /new/id?x=%5c");
  exchange_request(srv, "GET", "/large.txt", "accept-encoding", "br", "Accept-Encoding", "gzip", 200, "Content-Encoding: gzip", NULL);
  exchange_request(srv, "GET", "/page", "if-none-match", "", "if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT", 200, NULL, "page.html");
  exchange_request(srv, "HEAD", "/missing-function", NULL, NULL, NULL, NULL, 404, "Content-Length: 9", "");
  femu_http1_req_t cookies = {.header_count = 2};
  cookies.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Cookie"), femu_slice_from_cstr("foo=1; __session =abc; __session=a; __session=")};
  cookies.headers[1] = (femu_http_header_t){femu_slice_from_cstr("cookie"), femu_slice_from_cstr("__session=b; other=2")};
  CHECK(!strcmp(femu_hosting_sessions(&srv->scratch_arena, &cookies), "__session=abc; __session=a; __session=; __session=b"));
  int big = openat(root, "big.txt", O_CREAT | O_EXCL | O_WRONLY, 0600);
  CHECK(big >= 0 && pwrite(big, "end", 3, 67108864) == 3);
  close(big);
  exchange_request(srv, "HEAD", "/big.txt", NULL, NULL, NULL, NULL, 200, "Content-Length: 67108867", "");
  exchange_asset(srv, "/big.txt", "range", "bytes=-3", 206, "Content-Range: bytes 67108864-67108866/67108867", "end");
  const char *sha = "\"f26c0cb900129735694762e6e5e5c3d0427020080644d8dd3b9a3058755c11aa\"";
  exchange_request(srv, "HEAD", "/big.txt", NULL, NULL, NULL, NULL, 200, sha, "");
  exchange_asset(srv, "/big.txt", "if-none-match", sha, 304, sha, "");
  streaming_range(srv, sha);
  srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  exchange_asset(srv, "/old/id?", NULL, NULL, 302, "Location: /new/id?\r\n", "Redirecting to /new/id?");
  exchange_request(srv, "HEAD", "/big.txt", NULL, NULL, NULL, NULL, 200, "ETag: 2e6eba2b124d6370b289c4eefee08513", "");
  CHECK(unlinkat(root, "big.txt", 0) == 0);
  for (size_t i = 0; i < 4; i++) CHECK(unlinkat(root, files[i], 0) == 0);
  femu_arena_destroy(&hosting.arena);
  femu_arena_destroy(&srv->scratch_arena);
  femu_event_loop_destroy(&srv->loop);
  free(srv);
}
