#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "femu_hosting.h"
#include "femu_hosting_date.h"
#include "femu_listener_policy.h"
#include "femu_crypto.h"
#include "femu_firebase_json.h"
#include "femu_functions_runtime.h"
#include "femu_json.h"
#include "pal.h"
#include "femu_product_registry.h"
#ifndef FEMU_NO_ZLIB
#include <zlib.h>
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include "femu_re2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef femu_json_val_t json;
typedef struct femu_site site;
typedef struct femu_hosting hosting;

static const json *get(const json *v, const char *k) {
  return femu_json_object_get(v, femu_slice_from_cstr(k));
}

static size_t count(const json *v) {
  return v && v->kind == FEMU_JSON_ARRAY ? v->u.array_val.count : 0;
}

static const json *item(const json *v, size_t i) {
  return i < count(v) ? v->u.array_val.items + i : NULL;
}

static char *copy(femu_arena_t *a, femu_slice_t s) {
  if (s.len && memchr(s.ptr, 0, s.len)) return NULL;
  char *p = femu_arena_alloc(a, s.len + 1);
  if (p) {
    if (s.len) memcpy(p, s.ptr, s.len);
    p[s.len] = 0;
  }
  return p;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
_Thread_local const char *femu_test_hosting_string, *femu_test_hosting_fault;
extern _Thread_local bool femu_test_fail_compile_alloc, femu_test_fail_scratch_alloc;
#endif

static char *str(femu_arena_t *a, const json *v) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_hosting_fault && femu_test_hosting_string && v && v->kind == FEMU_JSON_STRING &&
      femu_slice_eq(v->u.str_val, femu_slice_from_cstr(femu_test_hosting_string))) {
    femu_test_hosting_string = NULL;
    if (!strcmp(femu_test_hosting_fault, "compile")) femu_test_fail_compile_alloc = true;
    else if (!strcmp(femu_test_hosting_fault, "scratch")) femu_test_fail_scratch_alloc = true;
    else return femu_arena_alloc(a, SIZE_MAX);
  }
#endif
  return v && v->kind == FEMU_JSON_STRING ? copy(a, v->u.str_val) : NULL;
}

static int flag(const json *v, const char *key) {
  const json *b = get(v, key);
  return b && b->kind == FEMU_JSON_BOOL ? (int)b->u.bool_val : -1;
}

static char *serialize(femu_arena_t *a, const json *v) {
  femu_slice_t s;
  return femu_json_write(v, a, &s) == FEMU_JSON_OK ? copy(a, s) : NULL;
}

static bool document(femu_arena_t *a, const char *path, json *out) {
  FILE *f = fopen(path, "rb");
  if (!f) return false;
  char *data = femu_arena_alloc(a, FEMU_FIREBASE_JSON_MAX_BYTES + 1);
  size_t n = data ? fread(data, 1, FEMU_FIREBASE_JSON_MAX_BYTES + 1, f) : 0;
  bool ok = !ferror(f) && n && n <= FEMU_FIREBASE_JSON_MAX_BYTES;
  fclose(f);
  return ok && femu_json_parse(femu_slice_from_bytes((uint8_t *)data, n), a, out) == FEMU_JSON_OK;
}

static bool ui_config(hosting *h, const site *s, const char *path) {
  static const char *keys[] = {"public", "cleanUrls", "trailingSlash", "rewrites", "redirects",
                               "headers", "i18n", "ignore", "appAssociation"};
  femu_json_member_t fields[9];
  json filtered = {.kind = FEMU_JSON_OBJECT}, root = {.kind = FEMU_JSON_STRING};
  root.u.str_val = femu_slice_from_cstr(path);
  filtered.u.object_val.members = fields;
  for (size_t i = 0; i < 9; i++) {
    const json *v = get(s->config, keys[i]);
    if (v) fields[filtered.u.object_val.count++] = (femu_json_member_t){femu_slice_from_cstr(keys[i]), v};
  }
  char *dir = serialize(&h->arena, &root), *config = serialize(&h->arena, &filtered);
  if (!dir || !config) return false;
  size_t cap = strlen(config) + strlen(dir) + 256;
  h->ui = femu_arena_alloc(&h->arena, cap);
  return h->ui && (size_t)snprintf(h->ui, cap,
      "{\"served\":true,\"url\":%s,\"publicRoot\":%s,\"publicExists\":%s,\"site\":%s}",
      h->url, dir, s->root >= 0 ? "true" : "false", config) < cap;
}

/* Missing, non-string and NUL-containing fields remain unusable even after an earlier request ran out of memory. */
static bool rule_string(femu_arena_t *a, const json *v, const char **out) {
  *out = str(a, v);
  bool valid = v && v->kind == FEMU_JSON_STRING &&
               (*out || !v->u.str_val.len || !memchr(v->u.str_val.ptr, 0, v->u.str_val.len));
  return !femu_hosting_copy_failed(a->allocation_failed, *out != NULL, valid);
}

static bool valid_config(const json *v) {
  if ((get(v, "cleanUrls") && flag(v, "cleanUrls") < 0) ||
      (get(v, "trailingSlash") && flag(v, "trailingSlash") < 0)) return false;
  const char *keys[] = {"headers", "rewrites", "redirects"};
  for (size_t i = 0; i < 3; i++) {
    const json *rules = get(v, keys[i]);
    if (rules && rules->kind != FEMU_JSON_ARRAY) return false;
    for (size_t j = 0; j < count(rules); j++) {
      const json *rule = item(rules, j);
      if (rule->kind != FEMU_JSON_OBJECT) return false;
      const json *regex = get(rule, "regex");
      if (regex) {
        if (regex->kind != FEMU_JSON_STRING) return false;
        femu_re2_prog_t re;
        if (femu_re2_compile(regex->u.str_val, &re) != FEMU_RE2_OK) return false;
        femu_re2_destroy(&re);
      }
    }
  }
  return true;
}

bool femu_hosting_prepare(femu_server_t *srv, const femu_server_config_t *cfg) {
  if (!cfg->hosting_config) return true;
  hosting *h = calloc(1, sizeof(*h));
  if (!h) return false;
  srv->hosting = h;
  femu_arena_t *a = &h->arena;
  json doc, rc = {0};
  if (!femu_arena_init(a, 65536)) return false;
  if (cfg->hosting_document.ptr) {
    if (femu_json_parse(cfg->hosting_document, a, &doc) != FEMU_JSON_OK) return false;
  } else if (!document(a, cfg->hosting_config, &doc)) return false;
  const json *sites = get(&doc, "hosting");
  bool multi = sites && sites->kind == FEMU_JSON_ARRAY;
  size_t n = multi ? count(sites) : 1;
  if (!n) return false;
  h->sites = femu_arena_alloc(a, n * sizeof(site));
  h->descriptor = femu_arena_alloc(a, 65536);
  if (!h->sites || !h->descriptor) return false;
  char base[4096];
  if (!femu_firebase_json_join(cfg->hosting_config, ".firebaserc", base, sizeof(base))) return false;
  if (access(base, F_OK) == 0 && !document(a, base, &rc)) return false;
  const json *targets = get(get(get(&rc, "targets"), srv->project_id), "hosting");
  for (size_t i = 0; i < n; i++) {
    site *s = &h->sites[i];
    const json *v = multi ? item(sites, i) : sites;
    *s = (site){.config = v, .root = -1, .listener = -1};
    h->count++;
    char *pub = str(a, get(v, "public"));
    const json *id = get(v, "site"), *target = get(v, "target");
    if (!pub || !*pub || !valid_config(v) || (multi && !id && !target) || (id && target)) return false;
    if (target) {
      char *key = str(a, target);
      const json *list = key && *key ? get(targets, key) : NULL;
      if (count(list) != 1) return false;
      id = item(list, 0);
    }
    if (id && (!str(a, id) || !id->u.str_val.len)) return false;
    if (!femu_firebase_json_join(cfg->hosting_config, pub, base, sizeof(base))) return false;
    s->root = open(base, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (s->root < 0 && errno != ENOENT) return false;
    json project = {.kind = FEMU_JSON_STRING};
    project.u.str_val = femu_slice_from_cstr(srv->project_id);
    s->name_json = serialize(a, id ? id : &project);
    char absolute[8192], cwd[4096];
    if (!getcwd(cwd, sizeof(cwd))) return false;
    const char *rel = base;
    while (!strncmp(rel, "./", 2)) rel += 2;
    if (*base != '/') snprintf(absolute, sizeof(absolute), "%s/%s", cwd, rel);
    s->path = copy(a, femu_slice_from_cstr(*base == '/' ? base : absolute));
    if (!s->name_json || !s->path) return false;
  }
  return true;
}

/* firebase-tools moves a default Hosting port up, and never onto 5001, where Functions listens by default. */
static int listen_default(femu_server_t *srv, const char *host, uint16_t port, const uint16_t *configured, size_t count,
                          uint16_t *bound) {
  uint16_t *avoid = malloc((count + 1) * sizeof(*avoid));
  if (!avoid) return -1;
  memcpy(avoid, configured, count * sizeof(*avoid));
  avoid[count] = FEMU_SERVER_DEFAULT_FUNCTIONS_PORT;
  int fd = femu_server_listen_upward(srv, "Hosting emulator", host, port, avoid, count + 1, bound);
  free(avoid);
  return fd;
}

bool femu_hosting_start(femu_server_t *srv, const femu_server_config_t *cfg,
                        uint16_t *configured, size_t configured_count) {
  if (!cfg->hosting_config) return true;
  if (!femu_hosting_prepare(srv, cfg)) return false;
  for (size_t i = 0; i < srv->hosting->count; i++) {
    site *s = &srv->hosting->sites[i];
    const char *host = cfg->hosts.hosting;
    size_t port = cfg->hosting_port;
    if (i && port) port = srv->hosting->sites[0].port + 4 + i;
    if (!port) {
      /* Check the actual ephemeral port for every site, including the primary. */
      errno = 0;
      for (size_t attempt = 0; attempt < FEMU_CONTROL_PICK_LIMIT; attempt++) {
        s->listener = femu_tcp_listen_host(host, 0, &s->port);
        if (s->listener < 0 || (s->port != 5001 &&
            femu_control_port_match(configured, configured_count, s->port) == configured_count)) break;
        close(s->listener);
        s->listener = -1;
      }
      if (s->listener < 0) femu_server_report_bind(srv, host, 0, NULL, errno);
    } else if (!i && !cfg->hosting_port_explicit) {
      s->listener = listen_default(srv, host, (uint16_t)port, configured, configured_count, &s->port);
    } else {
      for (; port <= UINT16_MAX; port++) {
        if (i && (port == 5001 ||
            femu_control_port_match(configured, configured_count, (uint16_t)port) != configured_count)) continue;
        s->listener = femu_tcp_listen_host(host, (uint16_t)port, &s->port);
        if (s->listener >= 0 || errno != EADDRINUSE || !i || port == UINT16_MAX) break;
      }
      if (s->listener < 0 && port <= UINT16_MAX) femu_server_report_bind(srv, host, (uint16_t)port, NULL, errno);
    }
    if (s->listener < 0 || !femu_event_loop_add(&srv->loop, s->listener, FEMU_EV_READ,
                                                (void *)(uintptr_t)(FEMU_HOSTING_TAG + i))) return false;
  }
  return femu_hosting_describe(srv, cfg->hosts.hosting);
}

bool femu_hosting_describe(femu_server_t *srv, const char *bind) {
  hosting *h = srv->hosting;
  h->descriptor[0] = '[';
  size_t used = 1;
  for (size_t i = 0; i < h->count; i++) {
    site *s = &h->sites[i];
    char url[128], host[64];
    snprintf(url, sizeof(url), "\"http://%s:%u/\"", femu_server_connect_host(bind, host), s->port);
    if (!i) {
      srv->bound_hosting_port = s->port;
      strcpy(h->url, url);
      if (!ui_config(h, s, s->path)) return false;
    }
    const char *name = s->name_json;
    int written = snprintf(h->descriptor + used, 65536 - used, "%s{\"site\":%s,\"url\":%s}", i ? "," : "", name, url);
    if (written < 0 || (size_t)written + 2 > 65536 - used) return false;
    used += (size_t)written;
  }
  strcpy(h->descriptor + used, "]");
  return true;
}

int femu_hosting_listener(const femu_server_t *srv, size_t i) {
  return srv->hosting->sites[i].listener;
}

void femu_hosting_stop(femu_server_t *srv) {
  hosting *h = srv->hosting;
  if (!h) return;
  for (size_t i = 0; i < h->count; i++) {
    site *s = &h->sites[i];
    if (s->listener >= 0) {
      femu_event_loop_del(&srv->loop, s->listener);
      close(s->listener);
    }
    if (s->root >= 0) close(s->root);
  }
  femu_arena_destroy(&h->arena);
  free(h);
  srv->hosting = NULL;
  srv->bound_hosting_port = 0;
}

typedef struct { const char *ext, *mime; bool compressible; } mime_entry;
static const mime_entry types[] = {
#include "content_types.inc"
};

const char *femu_hosting_mime(const char *file, bool *compressible) {
  const char *base = strrchr(file, '/');
  base = base ? base + 1 : file;
  const char *dot = strrchr(base, '.');
  if (compressible) *compressible = false;
  if (dot && dot != base) {
    size_t lo = 0, hi = sizeof(types) / sizeof(types[0]);
    while (lo < hi) {
      size_t mid = lo + (hi - lo) / 2;
      int cmp = strcasecmp(dot + 1, types[mid].ext);
      if (cmp == 0) {
        if (compressible) *compressible = types[mid].compressible;
        return types[mid].mime;
      }
      if (cmp < 0) hi = mid;
      else lo = mid + 1;
    }
  }
  return "application/octet-stream";
}

int femu_hosting_open(int root, const char *path) {
  if (root < 0 || !*path || path[strlen(path)-1] == '/' || strchr(path, '\\')) return -1;
  char *key = strdup(path);
  if (!key) return -1;
  int fd = dup(root);
  char *save = NULL, *part = strtok_r(key, "/", &save);
  while (fd >= 0 && part) {
    char *next = strtok_r(NULL, "/", &save);
    int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (next ? O_DIRECTORY : 0);
    int child = !strcmp(part, "..") || !strcmp(part, ".") ? -1 : openat(fd, part, flags);
    close(fd);
    fd = child;
    part = next;
  }
  free(key);
  struct stat st;
  if (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode))) {
    close(fd);
    return -1;
  }
  return fd;
}

static bool identifier(char c) {
  return isalnum((unsigned char)c) || c == '_';
}

/* Compile pathname globs to anchored RE2 patterns. Only named parameters capture. */
/* Return -1 on OOM so routing cannot continue past an unevaluated rule. */
static int match_pattern(const char *pattern, bool regex, const char *path,
                        const char *dest, char *out, size_t cap) {
  char expr[8192], names[32][64] = {{0}};
  size_t n = 0, groups = 0;
  if (!regex) {
    expr[n++] = '^';
    if (!strncmp(pattern, "./", 2)) pattern += 2;
    bool alternatives = false;
    for (const char *p = pattern; *p; p++) {
      if (n + 20 >= sizeof(expr)) return false;
      const char *part = NULL;
      if (*p == '/' && p != pattern && !strcmp(p, "/**")) {
        part = "(?:/.*)?";
        p += 2;
      } else if (*p == '*') {
        if (p[1] != '*') part = "[^/]*";
        else if (p[2] == '/') {
          part = "(?:.*/)?";
          p += 2;
        } else {
          part = ".*";
          p++;
        }
      } else if (*p == '?') part = "[^/]";
      else if (*p == ':' && identifier(p[1]) && dest) {
        const char *start = ++p;
        while (identifier(p[1])) p++;
        size_t len = (size_t)(p - start) + 1;
        if (++groups > FEMU_RE2_MAX_GROUPS || len >= sizeof(names[0])) return false;
        memcpy(names[groups], start, len);
        if (p[1] == '*') {
          p++;
          part = "(.*)";
        } else part = "([^/]+)";
      } else if (*p == '{') {
        part = "(?:";
        alternatives = true;
      } else if (*p == '}' && alternatives) {
        part = ")";
        alternatives = false;
      } else if (*p == ',' && alternatives) part = "|";
      else if (*p == '[' && strchr(p, ']')) {
        const char *end = strchr(p, ']');
        size_t len = (size_t)(end - p) + 1;
        if (len >= sizeof(expr) - n - 2) return false;
        memcpy(expr + n, p, len);
        if (p[1] == '!') expr[n+1] = '^';
        n += len;
        p = end;
      } else {
        if (strchr(".^$+()|\\", *p)) expr[n++] = '\\';
        expr[n++] = *p;
      }
      if (part) {
        memcpy(expr + n, part, strlen(part));
        n += strlen(part);
      }
    }
    expr[n++] = '$';
    expr[n] = 0;
    pattern = expr;
  }
  femu_re2_prog_t re;
  femu_slice_t matches[FEMU_RE2_MAX_GROUPS + 1] = {0};
  femu_re2_err_t err = femu_re2_compile(femu_slice_from_cstr(pattern), &re);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_hosting_fault) femu_test_fail_compile_alloc = false;
#endif
  if (err != FEMU_RE2_OK) return err == FEMU_RE2_ERR_OOM ? -1 : 0;
  bool ok = false;
  if (!regex && !groups) {
    err = femu_re2_is_full_match(&re, femu_slice_from_cstr(path), &ok);
  } else {
    femu_re2_iter_t *it = NULL;
    err = femu_re2_iter_init(&re, femu_slice_from_cstr(path), 0, &it);
    if (err == FEMU_RE2_OK) err = femu_re2_iter_next(it, matches, &ok);
    femu_re2_iter_destroy(it);
  }
  femu_re2_destroy(&re);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_hosting_fault) femu_test_fail_scratch_alloc = false;
#endif
  if (err != FEMU_RE2_OK) return err == FEMU_RE2_ERR_OOM ? -1 : 0;
  if (!ok || !dest) return ok;
  size_t used = 0;
  while (*dest) {
    const char *value = dest;
    size_t len = 1;
    if (*dest == ':' || *dest == '$') {
      const char *token = dest + 1;
      size_t k = 0;
      while (identifier(token[k])) k++;
      for (size_t i = 1; i <= FEMU_RE2_MAX_GROUPS && k; i++) {
        if ((regex ? (k == 1 && *token == '0' + (int)i) :
             (strlen(names[i]) == k && !memcmp(names[i], token, k))) && matches[i].ptr) {
          value = (const char *)matches[i].ptr;
          len = matches[i].len;
          dest += k;
          break;
        }
      }
    }
    if (len >= cap - used) return false;
    memcpy(out + used, value, len);
    used += len;
    dest++;
  }
  if (!cap) return false;
  out[used] = 0;
  return true;
}

bool femu_hosting_match(const char *pattern, bool regex, const char *path,
                        const char *dest, char *out, size_t cap) {
  return match_pattern(pattern, regex, path, dest, out, cap) > 0;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
int femu_test_hosting_match(bool regex) {
  return match_pattern("/a", regex, "/a", NULL, NULL, 0);
}
#endif

bool femu_hosting_header_valid(const char *key, const char *value) {
  if (!key || !*key || !value) return false;
  for (; *key; key++)
    if (!isalnum((unsigned char)*key) && !strchr("!#$%&'*+-.^_`|~", *key)) return false;
  for (; *value; value++)
    if (((unsigned char)*value < 32 && *value != '\t') || *value == 127) return false;
  return true;
}

static int rule_matches(femu_arena_t *a, const json *rule, const char *path, char *out, size_t cap) {
  const char *pattern, *dest = NULL;
  if (!rule_string(a, get(rule, "glob"), &pattern)) return -1;
  if ((!pattern || !*pattern) && !rule_string(a, get(rule, "source"), &pattern)) return -1;
  bool regex = !pattern || !*pattern;
  if (regex && !rule_string(a, get(rule, "regex"), &pattern)) return -1;
  if (out && !rule_string(a, get(rule, "destination"), &dest)) return -1;
  return pattern && *pattern && (!out || dest) ? match_pattern(pattern, regex, path, dest, out, cap) : 0;
}

static const char *header(femu_arena_t *a, const femu_http1_req_t *req, const char *name) {
  femu_slice_t s;
  char *p = femu_http1_get_header(req, name, &s) ? copy(a, s) : NULL;
  return p ? p : "";
}

static char *route_alloc(femu_arena_t *a, size_t size, const char *stage) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_hosting_string && !strcmp(stage, femu_test_hosting_string)) {
    femu_test_hosting_string = NULL;
    return femu_arena_alloc(a, SIZE_MAX);
  }
#else
  (void)stage;
#endif
  return femu_arena_alloc(a, size);
}

static char *decode(femu_arena_t *a, const char *raw, const char *stage, bool *oom) {
  char *out = route_alloc(a, strlen(raw) + 1, stage);
  if (!out) {
    *oom = true;
    return NULL;
  }
  char *p = out;
  while (*raw) {
    if (*raw == '%') {
      if (!isxdigit((unsigned char)raw[1]) || !isxdigit((unsigned char)raw[2])) return NULL;
      char hex[] = {raw[1], raw[2], 0};
      int c = (int)strtol(hex, NULL, 16);
      if (!c) return NULL;
      if (!strchr(";/?:@&=+$,#", c)) {
        *p++ = (char)c;
        raw += 3;
        continue;
      }
    }
    *p++ = *raw++;
  }
  *p = 0;
  return out;
}

static int asset(femu_arena_t *a, const site *s, const char *path) {
  static const char *defaults[] = {"**/firebase-debug.log", "**/firebase-debug.*.log", ".firebase/*"};
  if (s->root < 0 || *path != '/') return -1;
  bool oom = false;
  char *relative = decode(a, path + 1, "asset", &oom);
  if (oom) return -2;
  if (!relative || strchr(relative, ':')) return -1;
  while (*relative == '/') relative++;
  const json *ignore = get(s->config, "ignore");
  for (size_t i = 0; i < count(ignore) + 3; i++) {
    const char *pattern;
    if (i < 3) pattern = defaults[i];
    else if (!rule_string(a, item(ignore, i-3), &pattern)) return -2;
    if (!pattern) {
      if (i >= 3 && item(ignore, i-3)->kind != FEMU_JSON_STRING) continue;
      return -1;
    }
    const char *candidate = relative;
    if (*pattern == '/' && s->path) {
      size_t len = strlen(s->path) + strlen(relative) + 2;
      char *absolute = femu_arena_alloc(a, len);
      if (!absolute) return -2;
      snprintf(absolute, len, "%s/%s", s->path, relative);
      candidate = absolute;
    }
    int match = match_pattern(pattern, false, candidate, NULL, NULL, 0);
    if (match) return match < 0 ? -2 : -1;
  }
  return femu_hosting_open(s->root, relative);
}


typedef struct {
  femu_server_t *srv;
  femu_conn_t *conn;
  const femu_http1_req_t *req;
  const site *site;
  femu_arena_t *arena;
  const char *path, *query;
  bool head;
} request;

typedef struct {
  const char *key[128], *value[128];
  size_t count;
} fields;

static void set(fields *f, const char *key, const char *value) {
  if (!femu_hosting_header_valid(key, value) || !strcasecmp(key, "Content-Length") ||
      !strcasecmp(key, "Transfer-Encoding") || !strcasecmp(key, "Connection")) return;
  size_t i = 0;
  while (i < f->count && strcasecmp(f->key[i], key)) i++;
  if (i == 128) return;
  if (i == f->count) f->count++;
  f->key[i] = key;
  f->value[i] = value;
}

static bool strict(const request *r) {
  return r->srv->services.profile.kind == FEMU_PROFILE_STRICT;
}

static bool etag_matches(const char *list, const char *tag) {
  while (*list) {
    while (*list == ' ' || *list == '\t') list++;
    if (!strncmp(list, "W/", 2)) list += 2;
    size_t n = strcspn(list, ",");
    const char *next = list + n;
    while (n && isspace((unsigned char)list[n-1])) n--;
    if ((n == 1 && *list == '*') || (n && n == strlen(tag) && !memcmp(list, tag, n))) return true;
    list = *next ? next + 1 : next;
  }
  return false;
}

static bool number(const char **s, uint64_t *out) {
  if (!isdigit((unsigned char)**s)) return false;
  uint64_t value = 0;
  do {
    unsigned digit = (unsigned)(**s - '0');
    if (value > (UINT64_MAX - digit) / 10) return false;
    value = value * 10 + digit;
    (*s)++;
  } while (isdigit((unsigned char)**s));
  while (isspace((unsigned char)**s)) (*s)++;
  *out = value;
  return true;
}

static int byte_range(const char *s, size_t size, size_t *offset, size_t *length) {
  if (strncmp(s, "bytes=", 6)) return 200;
  s += 6;
  while (isspace((unsigned char)*s)) s++;
  uint64_t first = 0, last = UINT64_MAX;
  bool suffix = *s == '-';
  if (!suffix && !number(&s, &first)) return 200;
  if (*s++ != '-') return 200;
  while (isspace((unsigned char)*s)) s++;
  if ((suffix || *s) && !number(&s, &last)) return 200;
  if (*s || last < first) return 200;
  if (!size || first >= size || (suffix && !last)) return 416;
  if (suffix) {
    first = last >= size ? 0 : size - last;
    last = size - 1;
  }
  if (last >= size) last = size - 1;
  *offset = (size_t)first;
  *length = (size_t)(last - first + 1);
  return 206;
}

static bool named_header(femu_slice_t key, const char *name) {
  return key.len == strlen(name) && !strncasecmp((const char *)key.ptr, name, key.len);
}

static bool accepts_gzip(request *r) {
  for (size_t i = 0; i < r->req->header_count; i++) {
    const femu_http_header_t *h = &r->req->headers[i];
    if (!named_header(h->name, "accept-encoding")) continue;
    const char *value = copy(r->arena, h->value);
    if (value && strstr(value, "gzip")) return true;
  }
  return false;
}

static bool gzip_asset(request *r, char **data, size_t *len) {
#ifdef FEMU_NO_ZLIB
  (void)r;
  (void)data;
  (void)len;
  return false;
#else
  if (!*len) return false;
  char *packed = femu_arena_alloc(r->arena, *len);
  if (!packed) return false;
  z_stream z = {0};
  if (deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY) != Z_OK) return false;
  z.next_in = (Bytef *)*data;
  z.avail_in = (uInt)*len;
  z.next_out = (Bytef *)packed;
  z.avail_out = (uInt)*len;
  bool smaller = deflate(&z, Z_FINISH) == Z_STREAM_END && z.total_out < *len;
  if (smaller) {
    packed[9] = 0x13;
    *data = packed;
    *len = z.total_out;
  }
  deflateEnd(&z);
  return smaller;
#endif
}

static void format_tag(const uint8_t *digest, bool production, char tag[67]) {
  if (production) *tag++ = '"';
  for (int i = 0; i < (production ? 32 : 16); i++) sprintf(tag + 2*i, "%02x", digest[i]);
  if (production) strcpy(tag + 64, "\"");
}

static void digest_tag(const char *data, size_t len, bool production, char tag[67]) {
  uint8_t digest[32];
  femu_slice_t bytes = femu_slice_from_bytes((const uint8_t *)data, len);
  if (production) femu_sha256(bytes, digest);
  else femu_md5(bytes, digest);
  format_tag(digest, production, tag);
}

static bool digest_file(int fd, size_t len, bool production, char tag[67]) {
  femu_sha256_ctx_t sha;
  femu_md5_ctx_t md5;
  if (production) femu_sha256_init(&sha);
  else femu_md5_init(&md5);
  uint8_t chunk[65536];
  size_t pos = 0;
  while (pos < len) {
    size_t want = len - pos < sizeof(chunk) ? len - pos : sizeof(chunk);
    ssize_t got = pread(fd, chunk, want, (off_t)pos);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) return false;
    if (production) femu_sha256_update(&sha, chunk, (size_t)got);
    else femu_md5_update(&md5, chunk, (size_t)got);
    pos += (size_t)got;
  }
  uint8_t digest[32];
  if (production) femu_sha256_final(&sha, digest);
  else femu_md5_final(&md5, digest);
  format_tag(digest, production, tag);
  return true;
}

static bool custom(request *r, fields *f, const char *path, int status) {
  const json *rules = get(r->site->config, "headers");
  for (size_t i = 0; i < count(rules); i++) {
    const json *rule = item(rules, i);
    int match = rule_matches(r->arena, rule, path, NULL, 0);
    if (match < 0) return false;
    if (!match) continue;
    const json *entries = get(rule, "headers");
    for (size_t j = 0; j < count(entries); j++) {
      const json *entry = item(entries, j);
      const char *key, *value;
      if (!rule_string(r->arena, get(entry, "key"), &key)) return false;
      if (strict(r) && key) {
        if (!strcasecmp(key, "content-encoding")) continue;
        if (status == 304 && strcasecmp(key, "cache-control")) continue;
        if (!strcasecmp(key, "cache-control") && status == 200 &&
            femu_slice_eq(r->req->method, femu_slice_from_cstr("OPTIONS"))) continue;
      }
      if (!rule_string(r->arena, get(entry, "value"), &value)) return false;
      set(f, key, value);
    }
  }
  return true;
}

static void hosting_oom(request *r) {
  static const char error[] = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  if (r->conn->hosting_remaining) {
    close(r->conn->hosting_fd);
    r->conn->hosting_remaining = 0;
  }
  femu_server_send_conn_raw(r->srv, r->conn, (const uint8_t *)error, sizeof(error)-1, true);
}

static void respond(request *r, int status, fields *f, const char *body, size_t length, bool configured) {
  if (strict(r) && status != 503) {
    if (status != 304) set(f, "Accept-Ranges", "bytes");
    bool localized_file = get(get(r->site->config, "i18n"), "root") != NULL &&
                          (status < 300 || status == 304 || status >= 400);
    if (status != 400) set(f, "Vary", localized_file ?
        "accept-language, x-country-code, x-fh-requested-host, accept-encoding" : "x-fh-requested-host, accept-encoding");
  }
  if (!configured && r->path) {
    bool oom = false;
    const char *path = strict(r) ? decode(r->arena, r->path, "response", &oom) : r->path;
    if (oom) goto fail;
    if (path && !custom(r, f, path, status)) goto fail;
  }
  size_t bytes = r->head || !body ? 0 : length;
  size_t cap = 65536 + bytes;
  char *wire = femu_arena_alloc(r->arena, cap);
  if (!wire) goto fail;
  const char *reason = status == 200 ? "OK" : status == 301 ? "Moved Permanently" : status == 302 ? "Found" :
                       status == 404 ? "Not Found" : status == 503 ? "Service Unavailable" : "";
  size_t used = (size_t)snprintf(wire, cap, "HTTP/1.1 %d %s\r\n", status, reason);
  for (size_t i = 0; i < f->count; i++) {
    if (used >= 65536) goto fail;
    used += (size_t)snprintf(wire + used, cap - used, "%s: %s\r\n", f->key[i], f->value[i]);
  }
  if (used >= 65536) goto fail;
  if (status != 304) used += (size_t)snprintf(wire + used, cap - used, "Content-Length: %zu\r\n", length);
  if (used >= 65536) goto fail;
  used += (size_t)snprintf(wire + used, cap - used, "%s\r\n", r->req->keep_alive ? "" : "Connection: close\r\n");
  if (used >= 65536) goto fail;
  if (bytes) memcpy(wire + used, body, bytes);
  femu_server_send_conn_raw(r->srv, r->conn, (uint8_t *)wire, used + bytes, !r->req->keep_alive);
  return;
fail:
  hosting_oom(r);
}

static void message(request *r, int status, const char *type, const char *text) {
  fields f = {0};
  if (type) set(&f, "Content-Type", type);
  respond(r, status, &f, text, r->head ? 0 : strlen(text), false);
}

static void redirect(request *r, int status, const char *target, bool configured) {
  bool oom = false;
  const char *query = configured && !strict(r) ? decode(r->arena, r->query, "query", &oom) : r->query;
  if (oom) return hosting_oom(r);
  if (!query) return message(r, 400, NULL, "Malformed URL");
  size_t cap = 3 * (strlen(target) + strlen(query)) + 32;
  char *body = femu_arena_alloc(r->arena, cap);
  if (!body) return hosting_oom(r);
  strcpy(body, "Redirecting to ");
  char *location = body + strlen(body), *p = location;
  const char *parts[] = {target, query};
  for (int i = 0; i < 2; i++) {
    if (i && (*query || r->req->query_raw.ptr)) *p++ = strchr(target, '?') ? '&' : '?';
    for (const unsigned char *q = (const unsigned char *)parts[i]; *q; q++) {
      if (!configured || (i && strict(r)) || isalnum(*q) || strchr(";/?:@&=+$,#-_.!~*'()", *q)) *p++ = (char)*q;
      else p += sprintf(p, "%%%02X", *q);
    }
  }
  *p = 0;
  fields f = {0};
  set(&f, "Content-Type", strict(r) ? "text/plain; charset=utf-8" : "text/html; charset=utf-8");
  set(&f, "Location", location);
  respond(r, status, &f, body, r->head && !strict(r) ? 0 : strlen(body), configured && !strict(r));
}

static void file_response(request *r, int fd, const char *path, int status, bool rewritten) {
  struct stat st;
  if (fstat(fd, &st) || st.st_size < 0 || (uint64_t)st.st_size > SIZE_MAX) {
    close(fd);
    return message(r, 500, NULL, "");
  }
  size_t len = (size_t)st.st_size, offset = 0;
  fields f = {0};
  char tag[67] = "", modified[64], range[128];
  const char *match = header(r->arena, r->req, "if-none-match");
  bool has_match = femu_http1_get_header(r->req, "if-none-match", NULL);
  const char *since = header(r->arena, r->req, "if-modified-since");
  time_t date = 0;
  bool parsed = hosting_parse_date(since, &date);
  const char *requested = strict(r) && status == 200 ? header(r->arena, r->req, "range") : "";
  bool gzip = strict(r) && len <= 32U * 1024U * 1024U && accepts_gzip(r);
  /* Content digests require the entire representation. Stream the digest when the body is not buffered. */
  char *data = NULL;
  if (gzip || (!r->head && !*requested && len <= 32U * 1024U * 1024U)) {
    data = femu_arena_alloc(r->arena, len + 1);
    size_t used = 0;
    while (data && used < len) {
      ssize_t got = pread(fd, data + used, len - used, (off_t)used);
      if (got < 0 && errno == EINTR) continue;
      if (got <= 0) break;
      used += (size_t)got;
    }
    if (!data || used != len) {
      close(fd);
      if (!data) return hosting_oom(r);
      return message(r, 500, NULL, "");
    }
    digest_tag(data, len, strict(r), tag);
  } else if (!digest_file(fd, len, strict(r), tag)) {
    close(fd);
    return message(r, 500, NULL, "");
  }
  set(&f, "ETag", tag);
  if (strict(r) && status == 200 &&
      (has_match ? etag_matches(match, tag) : parsed && st.st_mtime <= date)) {
    close(fd);
    return respond(r, 304, &f, "", 0, false);
  }
  if (!strict(r) && rewritten && ((*tag && !strcmp(tag, match)) || (parsed && st.st_mtime < date))) {
    close(fd);
    return message(r, 304, NULL, "");
  }
  if (hosting_format_date(st.st_mtime, modified))
    set(&f, "Last-Modified", modified);
  bool vary;
  const char *type = femu_hosting_mime(path, &vary);
  char base[256];
  if (strict(r)) {
    size_t n = strcspn(type, ";");
    snprintf(base, sizeof(base), "%.*s", (int)n, type);
    if (!strcmp(base, "application/javascript")) type = "text/javascript; charset=utf-8";
    else if (!strcmp(base, "image/vnd.microsoft.icon")) type = "image/x-icon";
    else if (!strcmp(base, "application/json") || (n >= 5 && n < sizeof(base) && !strcmp(base+n-5, "+json"))) type = base;
    else if (!strcmp(base, "application/octet-stream") && !vary) {
      const char *dot = strrchr(path, '.');
      if (!dot || strcasecmp(dot, ".br")) type = "text/plain; charset=utf-8";
    }
    if (r->srv->services.profile.production_exact) set(&f, "Cache-Control", "max-age=3600");
    if (gzip && gzip_asset(r, &data, &len)) set(&f, "Content-Encoding", "gzip");
    if (status == 200) {
      size_t bytes = len;
      status = byte_range(requested, len, &offset, &bytes);
      if (status == 416) {
        close(fd);
        fields refusal = {0};
        snprintf(range, sizeof(range), "bytes */%zu", len);
        set(&refusal, "Content-Range", range);
        return respond(r, 416, &refusal, "", 0, false);
      }
      if (status == 206) {
        snprintf(range, sizeof(range), "bytes %zu-%zu/%zu", offset, offset+bytes-1, len);
        set(&f, "Content-Range", range);
        if (data) data += offset;
        len = bytes;
      }
    }
  } else if (vary) set(&f, "Vary", "Accept-Encoding");
  set(&f, "Content-Type", type);
  if (status == 404 && !custom(r, &f, "/404.html", status)) {
    close(fd);
    return hosting_oom(r);
  }
  if (!data && !r->head && len) {
    r->conn->hosting_fd = fd;
    r->conn->hosting_offset = offset;
    r->conn->hosting_remaining = len;
  } else close(fd);
  respond(r, status, &f, data, len, false);
}

const char *femu_hosting_sessions(femu_arena_t *arena, const femu_http1_req_t *req) {
  size_t cap = 1;
  for (size_t i = 0; i < req->header_count; i++)
    if (named_header(req->headers[i].name, "cookie")) cap += 2 * req->headers[i].value.len + 2;
  char *out = femu_arena_alloc(arena, cap);
  if (!out) return NULL;
  size_t used = 0;
  for (size_t i = 0; i < req->header_count; i++) {
    const femu_http_header_t *h = &req->headers[i];
    if (!named_header(h->name, "cookie")) continue;
    const char *p = copy(arena, h->value);
    if (!p) return NULL;
    while (*p) {
      p += strspn(p, " ;\t");
      size_t n = strcspn(p, ";");
      const char *next = p + n;
      while (n && (p[n-1] == ' ' || p[n-1] == '\t')) n--;
      size_t eq = 9;
      while (eq < n && (p[eq] == ' ' || p[eq] == '\t')) eq++;
      if (eq < n && p[eq] == '=' && !memcmp(p, "__session", 9)) {
        if (used) { out[used++] = ';'; out[used++] = ' '; }
        memcpy(out + used, "__session", 9);
        used += 9;
        memcpy(out + used, p + eq, n - eq);
        used += n - eq;
      }
      p = next;
    }
  }
  out[used] = 0;
  return out;
}

static const char *cookie(request *r, const char *name) {
  const char *cookies = header(r->arena, r->req, "cookie");
  size_t len = strlen(name);
  while (*cookies) {
    while (*cookies == ' ' || *cookies == ';') cookies++;
    size_t n = strcspn(cookies, ";");
    if (n > len && !strncmp(cookies, name, len) && cookies[len] == '=') {
      char *value = copy(r->arena, femu_slice_from_bytes((const uint8_t *)cookies + len + 1, n-len-1));
      return value ? value : "";
    }
    cookies += n;
  }
  return "";
}

typedef struct {
  double q;
  size_t idx;
  const char *tag;
  size_t len;
} hosting_lang_t;

static size_t parse_accept_languages(const char *hdr, hosting_lang_t *out, size_t max_out) {
  size_t count = 0U;
  size_t idx = 0U;
  const char *p = hdr;
  while (*p && count < max_out) {
    size_t n = strcspn(p, ",");
    const char *end = p + n;
    const char *semi = memchr(p, ';', n);
    const char *ts = p;
    const char *te = semi ? semi : end;
    while (ts < te && (*ts == ' ' || *ts == '\t')) ts++;
    while (te > ts && (te[-1] == ' ' || te[-1] == '\t')) te--;
    const char *dash = memchr(ts, '-', (size_t)(te - ts));
    size_t tlen = dash ? (size_t)(dash - ts) : (size_t)(te - ts);
    if (tlen > 0U && !(tlen == 1U && ts[0] == '*')) {
      double q = 1.0;
      bool valid = true;
      const char *param = semi;
      while (param && param < end) {
        param++;
        while (param < end && (*param == ' ' || *param == '\t')) param++;
        const char *next = memchr(param, ';', (size_t)(end - param));
        const char *pe = next ? next : end;
        if ((size_t)(pe - param) >= 2U && param[0] == 'q' && param[1] == '=') {
          const char *qs = param + 2;
          while (qs < pe && (*qs == ' ' || *qs == '\t')) qs++;
          char qbuf[32];
          size_t qlen = (size_t)(pe - qs);
          while (qlen > 0U && (qs[qlen - 1U] == ' ' || qs[qlen - 1U] == '\t')) qlen--;
          if (qlen == 0U || qlen >= sizeof(qbuf)) {
            valid = false;
          } else {
            memcpy(qbuf, qs, qlen);
            qbuf[qlen] = '\0';
            char *qe = NULL;
            q = strtod(qbuf, &qe);
            if (!qe || *qe != '\0' || !(q > 0.0 && q <= 1.0)) valid = false;
          }
          break;
        }
        param = next;
      }
      if (valid) {
        out[count++] = (hosting_lang_t){q, idx, ts, tlen};
      }
    }
    idx++;
    p = end;
    if (*p) p++;
  }
  /* Insertion sort descending by q, ties preserve header order. */
  for (size_t i = 1U; i < count; i++) {
    hosting_lang_t cur = out[i];
    size_t j = i;
    while (j > 0U && (out[j - 1U].q < cur.q || (out[j - 1U].q == cur.q && out[j - 1U].idx > cur.idx))) {
      out[j] = out[j - 1U];
      j--;
    }
    out[j] = cur;
  }
  return count;
}

static int localized(request *r, const char *path) {
  const char *root;
  if (!rule_string(r->arena, get(get(r->site->config, "i18n"), "root"), &root)) return -2;
  if (root && *root) {
    const char *languages = cookie(r, "firebase-language-override");
    bool override = *languages != 0;
    if (!override) languages = header(r->arena, r->req, "accept-language");
    const char *country = cookie(r, "firebase-country-override");
    if (!*country) country = header(r->arena, r->req, "x-country-code");
    char candidate[8192];
    hosting_lang_t langs[64];
    bool use_q_sort = !override && strict(r);
    size_t lang_count = use_q_sort ? parse_accept_languages(languages, langs, 64U) : 0U;
    for (int pass = *country ? 0 : 1; pass < 2; pass++) {
      if (!use_q_sort) {
        const char *p = languages;
        while (*p) {
          size_t n = strcspn(p, ",");
          size_t len = override ? n : strcspn(p, ",-");
          for (int k = 0; len && k <= pass; k++) {
            int size = snprintf(candidate, sizeof(candidate), "/%s/%.*s%s%s%s", root, (int)len, p,
                                k ? "" : "_", pass ? (k ? "" : "ALL") : country, path);
            if ((size_t)size < sizeof(candidate)) {
              int fd = asset(r->arena, r->site, candidate);
              if (fd != -1) return fd;
            }
          }
          p += n;
          if (*p) p++;
        }
      } else {
        for (size_t li = 0U; li < lang_count; li++) {
          for (int k = 0; k <= pass; k++) {
            int size = snprintf(candidate, sizeof(candidate), "/%s/%.*s%s%s%s", root,
                                (int)langs[li].len, langs[li].tag,
                                k ? "" : "_", pass ? (k ? "" : "ALL") : country, path);
            if ((size_t)size < sizeof(candidate)) {
              int fd = asset(r->arena, r->site, candidate);
              if (fd != -1) return fd;
            }
          }
        }
      }
      if (!pass && (size_t)snprintf(candidate, sizeof(candidate), "/%s/ALL_%s%s", root, country, path) < sizeof(candidate)) {
        int fd = asset(r->arena, r->site, candidate);
        if (fd != -1) return fd;
      }
    }
  }
  return asset(r->arena, r->site, path);
}

static bool static_route(request *r) {
  const json *config = r->site->config;
  bool clean = flag(config, "cleanUrls") == 1;
  int slash = flag(config, "trailingSlash");
  size_t cap = strlen(r->path) + 16;
  char *path = route_alloc(r->arena, cap, "path");
  char *file = route_alloc(r->arena, cap, "file");
  if (!path || !file) {
    hosting_oom(r);
    return true;
  }
  size_t n = 0;
  for (const char *p = r->path; *p; p++)
    if (*p != '/' || !n || path[n-1] != '/') path[n++] = *p;
  path[n] = 0;
  bool trailing = n && path[n-1] == '/';
  size_t stem = n - (size_t)trailing;
  for (int kind = 0; kind <= 2; kind++) {
    if (kind == 2 && (!clean || (trailing && slash < 0))) break;
    if (!kind) strcpy(file, path);
    else snprintf(file, cap, "%.*s%s", (int)stem, path, kind == 1 ? "/index.html" : ".html");
    int fd = localized(r, file);
    if (fd == -2) { hosting_oom(r); return true; }
    if (fd < 0) continue;
    bool html = n >= 5 && !strcmp(path + n - 5, ".html");
    int action = femu_hosting_redirect(clean && html, slash, trailing, kind);
    if (kind && n == 1) action = 0;
    if (!action && kind == 2 && n >= 6 && !strcmp(path+n-6, "/index")) {
      path[n-6] = 0;
      action = 3;
    }
    if (!action) {
      file_response(r, fd, file, !strict(r) && !kind && !strcmp(path, "/404.html") ? 404 : 200, false);
    } else {
      close(fd);
      if (action == 2) {
        path[n-5] = 0;
        if (n >= 11 && !strcmp(path+n-11, "/index")) path[n-11] = 0;
        if (slash == 1 && *path) strcat(path, "/");
      } else if (action == 1) strcat(path, "/");
      else if (action == -1) path[stem] = 0;
      redirect(r, 301, *path ? path : "/", false);
    }
    return true;
  }
  return false;
}

/* Preserve the status line and every unmodified field, including repeated Set-Cookie lines. */
static bool proxy_head(femu_server_t *srv, femu_conn_t *c, const char *path, bool options,
                       uint16_t status, femu_slice_t head) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return false;
  femu_http1_req_t req = {.method = femu_slice_from_cstr(options ? "OPTIONS" : "GET")};
  request r = {srv, c, &req, &srv->hosting->sites[c->hosting_slot-1], &arena, path, NULL, false};
  fields f = {0};
  set(&f, "Vary", "Accept-Encoding, Authorization, Cookie");
  bool oom = false;
  const char *match = strict(&r) ? decode(&arena, path, "proxy", &oom) : path;
  if (oom) { femu_arena_destroy(&arena); return false; }
  if (match && !custom(&r, &f, match, status)) { femu_arena_destroy(&arena); return false; }
  const char *line = (const char *)head.ptr, *end = line + head.len;
  char *out = malloc(head.len + 65536U);
  bool ok = false, cached = false;
  size_t used = 0;
  if (!out) goto done;
  while (line < end) {
    const char *nl = memchr(line, '\n', (size_t)(end - line));
    if (!nl) goto done;
    if (nl == line + 1 && *line == '\r') break;
    const char *colon = memchr(line, ':', (size_t)(nl - line));
    bool replace = false;
    if (used && colon) {
      size_t n = (size_t)(colon - line);
      if (n == 13 && !strncasecmp(line, "Cache-Control", n)) cached = true;
      for (size_t i = 0; i < f.count; i++)
        if (strlen(f.key[i]) == n && !strncasecmp(line, f.key[i], n)) replace = true;
    }
    size_t len = (size_t)(nl + 1 - line);
    if (!replace) {
      memcpy(out + used, line, len);
      used += len;
    }
    line = nl + 1;
  }
  for (size_t i = 0; i < f.count; i++)
    if (!strcasecmp(f.key[i], "Cache-Control")) cached = true;
  if (!cached) set(&f, "Cache-Control", "private");
  for (size_t i = 0; i < f.count; i++) {
    size_t left = head.len + 65536U - used;
    int n = snprintf(out + used, left, "%s: %s\r\n", f.key[i], f.value[i]);
    if (n < 0 || (size_t)n + 2 > left) goto done;
    used += (size_t)n;
  }
  memcpy(out + used, "\r\n", 2);
  ok = femu_server_send_conn_raw(srv, c, (const uint8_t *)out, used + 2, false);
done:
  free(out);
  femu_arena_destroy(&arena);
  return ok;
}

static void forward(request *r, const json *rule) {
  femu_server_t *srv = r->srv;
  const json *target = get(rule, "function");
  if (!target) target = get(rule, "run");
  const char *id, *region;
  if (!rule_string(r->arena, target, &id) ||
      (!id && !rule_string(r->arena, get(target, "functionId"), &id)) ||
      (!id && !rule_string(r->arena, get(target, "serviceId"), &id)) ||
      !rule_string(r->arena, get(target, "region"), &region) ||
      (!region && !rule_string(r->arena, get(rule, "region"), &region)))
    return hosting_oom(r);
  if (!srv->fn_rt) return message(r, 503, NULL, "Hosting rewrite requires a registered local Functions runtime");
  if (!region) region = "us-central1";
  if (!id || !*id || strpbrk(id, "/\\?# \r\n") || strpbrk(region, "/\\?# \r\n"))
    return message(r, 400, NULL, "Invalid local rewrite target");
  femu_http1_req_t req = *r->req;
  char url[16384], addr[128], host[64];
  int n = snprintf(url, sizeof(url), "/%s/%s/%s%.*s", srv->project_id, region, id, (int)req.target.len, req.target.ptr);
  if ((size_t)n >= sizeof(url)) return message(r, 400, NULL, "Invalid rewrite request");
  snprintf(addr, sizeof(addr), "%s:%u", femu_server_connect_host(srv->bind_hosts.functions, host), srv->bound_functions_port);
  req.target = femu_slice_from_cstr(url);
  req.path_raw = femu_slice_from_bytes((uint8_t *)url, strcspn(url, "?"));
  size_t kept = 0;
  for (size_t i = 0; i < req.header_count; i++) {
    femu_slice_t key = req.headers[i].name;
    const char *drop[] = {"host", "connection", "transfer-encoding", "content-length", "upgrade", "cookie"};
    bool skip = false;
    for (size_t j = 0; j < sizeof(drop)/sizeof(drop[0]); j++)
      if (key.len == strlen(drop[j]) && !strncasecmp((const char *)key.ptr, drop[j], key.len)) skip = true;
    if (!skip) req.headers[kept++] = req.headers[i];
  }
  if (kept + 4 > FEMU_HTTP1_MAX_HEADERS) return message(r, 400, NULL, "Invalid rewrite request");
  req.headers[kept++] = (femu_http_header_t){femu_slice_from_cstr("host"), femu_slice_from_cstr(addr)};
  req.headers[kept++] = (femu_http_header_t){femu_slice_from_cstr("x-original-url"), r->req->target};
  femu_slice_t original;
  if (femu_http1_get_header(r->req, "host", &original))
    req.headers[kept++] = (femu_http_header_t){femu_slice_from_cstr("x-forwarded-host"), original};
  const char *sessions = femu_hosting_sessions(r->arena, r->req);
  if (!sessions) return hosting_oom(r);
  if (*sessions)
    req.headers[kept++] = (femu_http_header_t){femu_slice_from_cstr("cookie"), femu_slice_from_cstr(sessions)};
  req.header_count = kept;
  femu_fn_runtime_handle_rewrite(srv->fn_rt, r->conn, &req, r->path, proxy_head);
}

static void generated(request *r, const char *type, const char *body) {
  if (!strict(r)) return message(r, 200, type, body);
  fields f = {0};
  char tag[67], modified[64];
  digest_tag(body, strlen(body), true, tag);
  set(&f, "Content-Type", type);
  set(&f, "ETag", tag);
  static time_t started = 0;
  if (started == 0) started = time(NULL);
  if (hosting_format_date(started, modified)) {
    set(&f, "Last-Modified", modified);
  }
  if (r->srv->services.profile.production_exact) set(&f, "Cache-Control", "max-age=3600");
  respond(r, 200, &f, body, strlen(body), false);
}

static void init(request *r, bool script) {
  femu_server_t *srv = r->srv;
  char config[160], body[4096], endpoints[2048] = "null";
  snprintf(config, sizeof(config), "{\"apiKey\":\"fireemu-local-only\",\"projectId\":\"%s\"}", srv->project_id);
  if (!script) return generated(r, "application/json", config);
  const char *q = r->query;
  while (*q) {
    size_t n = strcspn(q, "&");
    if (n == strlen("useEmulator=true") && !memcmp(q, "useEmulator=true", n)) {
      const femu_bind_hosts_t *h = &srv->bind_hosts;
      const struct { const char *name, *bind; uint16_t port; } entries[] = {
        {"auth", h->auth, srv->auth_disabled ? 0 : srv->bound_http_port},
        {"database", h->database, srv->bound_product_port[FEMU_PRODUCT_DATABASE]},
        {"firestore", h->firestore, srv->bound_firestore_port},
        {"functions", h->functions, srv->bound_functions_port},
        {"storage", h->storage, srv->bound_storage_port}
      };
      size_t pos = 1;
      endpoints[0] = '{';
      for (size_t i = 0; i < 5; i++) {
        if (!entries[i].port) continue;
        char addr[64], host[64];
        int len = snprintf(endpoints + pos, sizeof(endpoints)-pos,
            "%s\"%s\":{\"host\":\"%s\",\"hostAndPort\":\"%s:%u\",\"port\":%u}", pos == 1 ? "" : ",",
            entries[i].name, femu_server_connect_addr(entries[i].bind, addr),
            femu_server_connect_host(entries[i].bind, host), entries[i].port, entries[i].port);
        if ((size_t)len + 2 > sizeof(endpoints)-pos) return message(r, 500, NULL, "");
        pos += (size_t)len;
      }
      strcpy(endpoints+pos, "}");
      break;
    }
    q += n;
    if (*q) q++;
  }
  snprintf(body, sizeof(body), "if(typeof firebase==='undefined')throw new Error('Firebase SDK not detected');var config=%s;firebase.initializeApp(config);var endpoints=%s;if(endpoints)Object.keys(endpoints).forEach(function(name){if(typeof firebase[name]==='function'){var endpoint=endpoints[name];if(name==='auth')firebase[name]().useEmulator('http://'+endpoint.hostAndPort);else firebase[name]().useEmulator(endpoint.host,endpoint.port);}});", config, endpoints);
  generated(r, strict(r) ? "text/javascript; charset=utf-8" : "application/javascript", body);
}

static void missing(request *r) {
  int fd = localized(r, "/404.html");
  if (fd == -2) return hosting_oom(r);
  if (fd >= 0) return file_response(r, fd, "/404.html", 404, false);
  if (strict(r)) {
    static const char page[] = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>404 Not Found</title>\n</head>\n<body>\n<h1>404 Not Found</h1>\n<p>No file or rule of this local site answers the requested path.</p>\n</body>\n</html>\n";
    fields f = {0};
    set(&f, "Content-Type", "text/html; charset=utf-8");
    return respond(r, 404, &f, page, sizeof(page)-1, false);
  }
  size_t cap = 6 * strlen(r->path) + 256 + r->req->method.len;
  char *body = femu_arena_alloc(r->arena, cap);
  if (!body) return hosting_oom(r);
  char *out = body + sprintf(body, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot %.*s ", (int)r->req->method.len, r->req->method.ptr);
  for (const char *p = r->path; *p; p++) {
    const char *escape = *p == '&' ? "&amp;" : *p == '<' ? "&lt;" : *p == '>' ? "&gt;" :
                         *p == '"' ? "&quot;" : *p == 39 ? "&#39;" : NULL;
    if (escape) { strcpy(out, escape); out += strlen(escape); }
    else *out++ = *p;
  }
  strcpy(out, "</pre>\n</body>\n</html>\n");
  message(r, 404, "text/html; charset=utf-8", body);
}

static bool is_plain_host(const char *host) {
  if (!host || !*host) return false;
  for (const unsigned char *p = (const unsigned char *)host; *p; p++) {
    if (*p <= 0x20U || *p == 0x7FU || *p == '/' || *p == '\\' || *p == '@' || *p == '?' || *p == '#' || *p == '%') {
      return false;
    }
  }
  return true;
}

static int hosting_hex(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool seg_is_dot(const char *seg, size_t len, int *out_dots) {
  char dec[4];
  size_t di = 0U;
  for (size_t i = 0U; i < len; i++) {
    if (di >= 3U) return false;
    if (seg[i] == '%' && i + 2U < len) {
      int hi = hosting_hex(seg[i + 1U]), lo = hosting_hex(seg[i + 2U]);
      if (hi < 0 || lo < 0) return false;
      dec[di++] = (char)((hi << 4) | lo);
      i += 2U;
    } else {
      dec[di++] = seg[i];
    }
  }
  if (di == 1U && dec[0] == '.') { *out_dots = 1; return true; }
  if (di == 2U && dec[0] == '.' && dec[1] == '.') { *out_dots = 2; return true; }
  return false;
}

static char *dot_segment_target(femu_arena_t *a, const char *path) {
  size_t plen = strlen(path);
  for (size_t i = 0U; i < plen; i++) {
    unsigned char c = (unsigned char)path[i];
    if (c < 0x20U || c == 0x7FU || c == ' ') return NULL;
  }
  char *slashed = femu_arena_alloc(a, plen + 1U);
  if (!slashed) return NULL;
  for (size_t i = 0U; i < plen; i++) slashed[i] = (path[i] == '\\') ? '/' : path[i];
  slashed[plen] = '\0';

  const char *start = (slashed[0] == '/') ? slashed + 1 : slashed;
  size_t seg_cap = 16U, seg_cnt = 0U;
  const char **sptr = femu_arena_alloc(a, (plen + 2U) * sizeof(*sptr));
  size_t *slen = femu_arena_alloc(a, (plen + 2U) * sizeof(*slen));
  if (!sptr || !slen) return NULL;
  (void)seg_cap;
  bool has_dot = false;
  const char *p = start;
  for (;;) {
    const char *sl = strchr(p, '/');
    size_t l = sl ? (size_t)(sl - p) : strlen(p);
    int dots = 0;
    if (seg_is_dot(p, l, &dots)) has_dot = true;
    sptr[seg_cnt] = p;
    slen[seg_cnt] = l;
    seg_cnt++;
    if (!sl) break;
    p = sl + 1;
  }
  if (!has_dot) return NULL;

  const char **kept = femu_arena_alloc(a, (seg_cnt + 2U) * sizeof(*kept));
  size_t *klen = femu_arena_alloc(a, (seg_cnt + 2U) * sizeof(*klen));
  if (!kept || !klen) return NULL;
  size_t kcnt = 0U;
  for (size_t i = 0U; i < seg_cnt; i++) {
    bool last = (i + 1U == seg_cnt);
    int dots = 0;
    if (seg_is_dot(sptr[i], slen[i], &dots)) {
      if (dots == 2 && kcnt > 0U) kcnt--;
      if (last) { kept[kcnt] = ""; klen[kcnt] = 0U; kcnt++; }
    } else {
      kept[kcnt] = sptr[i];
      klen[kcnt] = slen[i];
      kcnt++;
    }
  }
  size_t total = 1U;
  for (size_t i = 0U; i < kcnt; i++) total += klen[i] + (i > 0U ? 1U : 0U);
  char *out = femu_arena_alloc(a, total + 1U);
  if (!out) return NULL;
  size_t wi = 0U;
  out[wi++] = '/';
  for (size_t i = 0U; i < kcnt; i++) {
    if (i > 0U) out[wi++] = '/';
    for (size_t j = 0U; j < klen[i]; j++) {
      if (kept[i][j] == '%' && j + 2U < klen[i] && hosting_hex(kept[i][j + 1U]) >= 0 && hosting_hex(kept[i][j + 2U]) >= 0) {
        static const char kHex[] = "0123456789ABCDEF";
        out[wi++] = '%';
        out[wi++] = kHex[hosting_hex(kept[i][j + 1U])];
        out[wi++] = kHex[hosting_hex(kept[i][j + 2U])];
        j += 2U;
      } else {
        out[wi++] = kept[i][j];
      }
    }
  }
  out[wi] = '\0';
  return out;
}

void femu_hosting_handle(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  femu_arena_t *a = &srv->scratch_arena;
  request state = {srv, c, req, &srv->hosting->sites[c->hosting_slot-1], a, copy(a, req->path_raw),
                   copy(a, req->query_raw), femu_slice_eq(req->method, femu_slice_from_cstr("HEAD"))};
  request *r = &state;
  const json *v = r->site->config;
  bool oom = false;
  const char *decoded = r->path ? decode(a, r->path, "request", &oom) : NULL;
  if (oom) return hosting_oom(r);
  if (!decoded || !r->query || !femu_utf8_validate((const uint8_t *)decoded, strlen(decoded)))
    return message(r, 400, NULL, "Malformed URL");
  if (strict(r)) {
    char *dot_target = dot_segment_target(a, r->path);
    if (dot_target) {
      const char *host = header(a, req, "host");
      if (!is_plain_host(host)) return message(r, 400, NULL, "Malformed URL");
      size_t loc_cap = strlen(host) + strlen(dot_target) + strlen(r->query) + 16U;
      char *loc = femu_arena_alloc(a, loc_cap);
      if (!loc) return hosting_oom(r);
      if (r->query[0] != '\0' || memchr(req->target.ptr, '?', req->target.len) != NULL)
        snprintf(loc, loc_cap, "http://%s%s?%s", host, dot_target, r->query);
      else snprintf(loc, loc_cap, "http://%s%s", host, dot_target);
      fields f = {0};
      set(&f, "Location", loc);
      set(&f, "Content-Type", "text/html; charset=UTF-8");
      set(&f, "Cache-Control", "private");
      return respond(r, 302, &f, "", 0U, true);
    }
  }
  bool init_json = !strcmp(r->path, "/__/firebase/init.json");
  bool init_js = !strcmp(r->path, "/__/firebase/init.js");
  if (!strict(r) && (init_json || init_js)) return init(r, init_js);
  if (strict(r) && !strcmp(r->path, "/__/auth/handler")) {
    static const char page[] = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Authentication handler (local stand-in)</title>\n</head>\n<body>\n<p>This is the local stand-in for the hosted authentication handler page. It does not sign anyone in.</p>\n</body>\n</html>\n";
    fields f = {0};
    set(&f, "Content-Type", "text/html; charset=utf-8");
    set(&f, "Cache-Control", "max-age=1800");
    return respond(r, 200, &f, page, sizeof(page)-1, true);
  }
  if (!strncmp(r->path, "/__/firebase/", 13) && strchr(r->path + 13, '/'))
    return message(r, 503, NULL, "External Firebase SDK downloads are unavailable offline");
  const json *rules = get(v, "redirects");
  for (size_t i = 0; i < count(rules); i++) {
    const json *rule = item(rules, i);
    char location[16384];
    int match = rule_matches(a, rule, decoded, location, sizeof(location));
    if (match < 0) return hosting_oom(r);
    if (match) {
      const json *type = get(rule, "type");
      int code = type && type->kind == FEMU_JSON_INT64 && type->u.int64_val >= 300 && type->u.int64_val < 400
                     ? (int)type->u.int64_val : 301;
      return redirect(r, code, location, true);
    }
  }
  if (strict(r) && femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS"))) {
    int fd = localized(r, r->path);
    if (fd == -2) return hosting_oom(r);
    if (fd >= 0) {
      close(fd);
      fields f = {0};
      set(&f, "Content-Type", "text/html; charset=UTF-8");
      set(&f, "Allow", "GET, HEAD, OPTIONS");
      set(&f, "Cache-Control", "no-cache");
      return respond(r, 200, &f, "", 0, false);
    }
  }
  if (init_json || init_js) return init(r, init_js);
  if (static_route(r)) return;
  const char *association;
  if (!rule_string(a, get(v, "appAssociation"), &association)) return hosting_oom(r);
  if (strict(r) && association && !strcmp(association, "AUTO")) {
    const char *body = !strcmp(r->path, "/.well-known/assetlinks.json") ? "[]" :
        !strcmp(r->path, "/.well-known/apple-app-site-association") ? "{\"applinks\":{\"apps\":[],\"details\":[]}}" : NULL;
    if (body) {
      fields f = {0};
      set(&f, "Cache-Control", "private, no-store");
      set(&f, "Pragma", "no-cache");
      set(&f, "Content-Type", "application/json; charset=utf-8");
      return respond(r, 200, &f, body, strlen(body), false);
    }
  }
  rules = get(v, "rewrites");
  for (size_t i = 0; i < count(rules); i++) {
    const json *rule = item(rules, i);
    int match = rule_matches(a, rule, r->path, NULL, 0);
    if (match < 0) return hosting_oom(r);
    if (!match) continue;
    const char *dest;
    if (!rule_string(a, get(rule, "destination"), &dest)) return hosting_oom(r);
    if (dest) {
      int fd = asset(a, r->site, dest);
      if (fd == -2) return hosting_oom(r);
      if (fd >= 0) return file_response(r, fd, dest, !strcmp(dest, "/404.html") ? 404 : 200, true);
    } else if (get(rule, "function") || get(rule, "run")) return forward(r, rule);
    break;
  }
  missing(r);
}
