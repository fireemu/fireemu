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
#include "femu_hosting_config.h"
#include "femu_sdk_path.h"
#include "femu_hosting_date.h"
#include "femu_hosting_request_scan.h"
#include "femu_hosting_decide.h"
#include "femu_hosting_scan.h"
#include "femu_svc_decimal.h"
#include "femu_hosting_range.h"
#include "femu_hosting_glob.h"
#include "femu_hosting_path.h"
#include "femu_hosting_text.h"
#include "femu_hosting_location.h"
#include "femu_listener_policy.h"
#include "femu_crypto.h"
#include "femu_dec2flt.h"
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
#include <limits.h>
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
      hosting_bytes_eq(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)femu_test_hosting_string,
                       strlen(femu_test_hosting_string))) {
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
  return h->ui && hosting_fits(snprintf(h->ui, cap,
      "{\"served\":true,\"url\":%s,\"publicRoot\":%s,\"publicExists\":%s,\"site\":%s}",
      h->url, dir, s->root >= 0 ? "true" : "false", config), 1U, cap);
}

/* Missing, non-string and NUL-containing fields remain unusable even after an earlier request ran out of memory. */
static bool rule_string(femu_arena_t *a, const json *v, const char **out) {
  *out = str(a, v);
  bool valid = v && v->kind == FEMU_JSON_STRING &&
               (*out || !v->u.str_val.len || !memchr(v->u.str_val.ptr, 0, v->u.str_val.len));
  return !femu_hosting_copy_failed(a->allocation_failed, *out != NULL, valid);
}

bool femu_hosting_prepare(femu_server_t *srv, const femu_server_config_t *cfg) {
  if (!cfg->hosting_config) return true;
  hosting *h = calloc(1, sizeof(*h));
  if (!h) return false;
  srv->hosting = h;
  femu_arena_t *a = &h->arena;
  if (!femu_arena_init(a, 65536) || !cfg->hosting_sites) return false;
  const json *sites = cfg->hosting_sites->sites;
  if (!sites) return false;
  bool multi = sites->kind == FEMU_JSON_ARRAY;
  size_t n = hosting_site_count(multi, multi ? count(sites) : 0U);
  if (!n) return false;
  h->sites = femu_arena_alloc(a, n * sizeof(site));
  h->descriptor = femu_arena_alloc(a, 65536);
  if (!h->sites || !h->descriptor) return false;
  char base[4096];
  if (!femu_firebase_json_join(cfg->hosting_config, ".", base, sizeof(base))) return false;
  h->project_dir = copy(a, femu_slice_from_cstr(base));
  if (!h->project_dir) return false;
  for (size_t i = 0; i < n; i++) {
    site *s = &h->sites[i];
    const json *v = multi ? item(sites, i) : sites;
    *s = (site){.config = v, .root = -1, .listener = -1, .companion = -1};
    h->count++;
    const json *path = get(v, "public");
    char *pub = str(a, path);
    if (!pub) {
      if (!a->allocation_failed) {
        fprintf(stderr, "error: hosting.public: file name contained an unexpected NUL byte\n");
        srv->bind_failure_reported = true;
      }
      return false;
    }
    const json *id = get(v, "site");
    if (get(v, "target")) {
      if (!cfg->hosting_sites->resolved) return false;
      id = &cfg->hosting_sites->resolved[i];
    }
    if (!femu_firebase_json_join(cfg->hosting_config, pub, base, sizeof(base))) {
      fprintf(stderr, "error: hosting.public: %s (os error %d)\n", strerror(ENAMETOOLONG), ENAMETOOLONG);
      srv->bind_failure_reported = true;
      return false;
    }
    s->root = open(base, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (hosting_root_failed(s->root, s->root < 0 && errno == ENOENT)) {
      int error = errno;
      fprintf(stderr, "error: hosting.public: %s (os error %d)\n", strerror(error), error);
      srv->bind_failure_reported = true;
      return false;
    }
    json project = {.kind = FEMU_JSON_STRING};
    project.u.str_val = femu_slice_from_cstr(srv->project_id);
    s->name_json = serialize(a, id ? id : &project);
    char absolute[8192], cwd[4096];
    if (!getcwd(cwd, sizeof(cwd))) return false;
    const char *rel = base + hosting_skip_dot_slash((const uint8_t *)base, strlen(base));
    if (*base != '/') snprintf(absolute, sizeof(absolute), "%s/%s", cwd, rel);
    s->path = copy(a, femu_slice_from_cstr(*base == '/' ? base : absolute));
    if (!s->name_json || !s->path) return false;
    const json *roots = &cfg->hosting_sites->ignore_roots;
    char *root = roots->kind == FEMU_JSON_ARRAY ? str(a, item(roots, i)) : NULL;
    if (roots->kind == FEMU_JSON_ARRAY && !root) return false;
    if (root) {
      for (char *p = root; *p; ++p) if (*p == '\\') *p = '/';
    }
    s->ignore_root = root ? root : s->path;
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
      if (s->listener < 0 && port <= UINT16_MAX) femu_server_report_bind(srv, host, (uint16_t)port, "hosting", errno);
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
    if (!hosting_fits(written, 2U, 65536 - used)) return false;
    used += (size_t)written;
  }
  strcpy(h->descriptor + used, "]");
  return true;
}

int femu_hosting_listener(const femu_server_t *srv, size_t i) {
  return srv->hosting->sites[i].listener;
}

/* Stop watching and close a site's listeners and root directory, those it holds. */
static void site_release(femu_server_t *srv, site *s) {
  if (s->listener >= 0) {
    femu_event_loop_del(&srv->loop, s->listener);
    close(s->listener);
  }
  if (s->companion >= 0) {
    femu_event_loop_del(&srv->loop, s->companion);
    close(s->companion);
  }
  if (s->root >= 0) close(s->root);
}

void femu_hosting_stop(femu_server_t *srv) {
  hosting *h = srv->hosting;
  if (!h) return;
  for (size_t i = 0; i < h->count; i++) site_release(srv, &h->sites[i]);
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
  size_t ext = hosting_ext_at((const uint8_t *)file, strlen(file));
  if (compressible) *compressible = false;
  if (ext != 0U) {
    size_t lo = 0, hi = sizeof(types) / sizeof(types[0]);
    while (lo < hi) {
      size_t mid = hosting_mid(lo, hi);
      int cmp = strcasecmp(file + ext, types[mid].ext);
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
  if (root < 0 || !hosting_open_path_ok((const uint8_t *)path, strlen(path))) return -1;
  char *key = strdup(path);
  if (!key) return -1;
  int fd = dup(root);
  char *save = NULL, *part = strtok_r(key, "/", &save);
  while (fd >= 0 && part) {
    char *next = strtok_r(NULL, "/", &save);
    int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (next ? O_DIRECTORY : 0);
    int child = hosting_dot_part((const uint8_t *)part, strlen(part)) ? -1 : openat(fd, part, flags);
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


#define GLOB_EXPR_CAP 8192U
/* The named captures: where the name of each group stands in the glob, or in the collected names of a regex rule. A group
 * without a name has length 0, and group 0 is not a name. */
typedef struct {
  uint32_t at[FEMU_RE2_MAX_GROUPS + 1U];
  uint32_t len[FEMU_RE2_MAX_GROUPS + 1U];
  uint32_t count;
} glob_names;

/* Return -1 on OOM so routing cannot continue past an unevaluated rule. */
static int match_pattern(const char *pattern, bool regex, const char *path,
                        const char *dest, char *out, size_t cap, bool production) {
  static const struct { const char *text; uint32_t len; } parts[] = {
    [HG_LITERAL] = {"", 0U}, [HG_ESCAPED] = {"\\", 1U}, [HG_TAIL] = {"(?:/.*)?", 8U}, [HG_STAR] = {"[^/]*?", 5U},
    [HG_DIRS] = {"(?:.*/)?", 8U}, [HG_ANY] = {".*", 2U}, [HG_QUESTION] = {"[^/]", 4U}, [HG_NAME] = {"([^/]+)", 7U},
    [HG_NAME_STAR] = {"(.*)", 4U}, [HG_OPEN] = {"(?:", 3U}, [HG_CLOSE] = {")", 1U}, [HG_OR] = {"|", 1U},
    [HG_CLASS] = {"", 0U}, [HG_NOT_CLASS] = {"[^", 2U}};
  char expr[GLOB_EXPR_CAP];
  glob_names names;
  names.count = 0U;
  const uint8_t *s = (const uint8_t *)pattern;
  size_t len = strlen(pattern);
  bool negate = production && !regex && !dest && *pattern == '!' && pattern[1] != '(';
  if (negate) { s++; len--; }
  const char *excluded = NULL;
  size_t excluded_len = 0;
  uint32_t excluded_group = 0;
  if (!regex) {
    size_t skip = hosting_glob_prefix(s, len);
    s += skip;
    len -= skip;
    size_t n = 0U, at = 0U;
    size_t depth = 0;
    /* A `[` opens a class when a `]` follows it somewhere: found once here, not searched again at each `[`. */
    const uint8_t *close = len > 0U ? (const uint8_t *)strrchr((const char *)s, ']') : NULL;
    size_t last_close = close != NULL ? (size_t)(close - s) : 0U;
    expr[n++] = '^';
    while (at < len) {
      if (len - at >= 2U) {
        if (production && !dest && s[at] == '\\' && strchr("*?+.|()[]{}", s[at + 1U])) {
          if (n + 4U > sizeof(expr)) return 0;
          expr[n++] = '\\';
          expr[n++] = (char)s[at + 1U];
          at += 2U;
          continue;
        }
        if (strchr("@+?!*", s[at]) && s[at + 1U] == '(') {
          const char *start = (const char *)s + at + 2U;
          size_t width = strspn(start, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_|-");
          if (start[width] == ')' && width && n + width + 7U <= sizeof(expr) &&
              (s[at] != '!' || (!excluded && (start[width + 1U] == 0 || start[width + 1U] == '/')))) {
            if (s[at] == '!') {
              /* Capture only the negated part, even after a dot or before a directory separator. */
              if (!hosting_glob_fits(HG_NAME, 0, n, GLOB_EXPR_CAP, names.count, FEMU_RE2_MAX_GROUPS)) return 0;
              excluded_group = ++names.count;
              names.at[excluded_group] = names.len[excluded_group] = 0;
              excluded = start;
              excluded_len = width;
              memcpy(expr + n, "([^/]*)", 7U);
              n += 7U;
            } else {
              memcpy(expr + n, "(?:", 3U);
              n += 3U;
              memcpy(expr + n, start, width);
              n += width;
              expr[n++] = ')';
              if (s[at] != '@') expr[n++] = (char)s[at];
            }
            at += width + 3U;
            continue;
          }
        }
      }
      uint32_t kind = hosting_glob_kind(s[at], hosting_byte_or_zero(s, len, at + 1U), hosting_byte_or_zero(s, len, at + 2U),
                                        len - at, at == 0U, dest != NULL, depth != 0, last_close > at);
      size_t end = kind == HG_NAME ? hosting_name_end(s, len, at + 1U) : hosting_glob_token_end(s, len, at, kind, last_close);
      size_t width = kind == HG_NAME ? end - at - 1U : end - at;
      if (!hosting_glob_fits(kind, width, n, GLOB_EXPR_CAP, names.count, FEMU_RE2_MAX_GROUPS)) return 0;
      if (kind == HG_NAME) {
        if (production && strcspn((const char *)s + at + 1U, "0123456789") < width) return 0;
        names.count++;
        names.at[names.count] = (uint32_t)(at + 1U);
        names.len[names.count] = (uint32_t)width;
        if (hosting_byte_or_zero(s, len, end) == '*') {
          kind = HG_NAME_STAR;
          end++;
        }
      }
      if (kind == HG_OPEN) depth++;
      if (kind == HG_CLOSE) depth--;
      size_t from = hosting_glob_text_from(kind, at, end);
      size_t fragment = hosting_glob_fragment_width(kind, parts[kind].len, hosting_byte_or_zero(s, len, end),
                                                    hosting_byte_or_zero(s, len, end + 1U), hosting_byte_or_zero(s, len, end + 2U));
      memcpy(expr + n, parts[kind].text, fragment);
      n += fragment;
      memcpy(expr + n, s + from, end - from);
      n += end - from;
      at = end;
    }
    expr[n++] = '$';
    expr[n] = '\0';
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
  if (!regex && names.count == 0U) {
    err = femu_re2_is_full_match(&re, femu_slice_from_cstr(path), &ok);
  } else {
    femu_re2_iter_t *it = NULL;
    err = femu_re2_iter_init(&re, femu_slice_from_cstr(path), 0, &it);
    if (err == FEMU_RE2_OK) err = femu_re2_iter_next(it, matches, &ok);
    femu_re2_iter_destroy(it);
  }
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_test_hosting_fault) femu_test_fail_scratch_alloc = false;
#endif
  if (regex && ok && dest) {
    /* The names outlive the program in `expr`, which only a glob fills. Together they are shorter than the pattern, and
     * they come in the order of their groups. */
    _Static_assert(GLOB_EXPR_CAP >= FEMU_RE2_MAX_PATTERN_BYTES, "the names of a regex fit the glob buffer");
    names = (glob_names){.count = re.num_groups};
    len = 0U;
    expr[0] = '\0';
    for (uint32_t i = 0U; i < re.num_names && re.names[i].group <= names.count; i++) {
      const femu_re2_group_name_t *name = &re.names[i];
      if (name->len > sizeof(expr) - len) {
        femu_re2_destroy(&re);
        return 0;
      }
      names.at[name->group] = (uint32_t)len;
      names.len[name->group] = name->len;
      memcpy(expr + len, name->text, name->len);
      len += name->len;
    }
    s = (const uint8_t *)expr;
  }
  femu_re2_destroy(&re);
  if (err != FEMU_RE2_OK) return err == FEMU_RE2_ERR_OOM ? -1 : 0;
  if (ok && excluded) {
    femu_slice_t part = matches[excluded_group];
    for (size_t i = 0; i < excluded_len;) {
      size_t width = strcspn(excluded + i, "|)");
      if (part.ptr && width == part.len && hosting_same_at(part.ptr, part.len, 0, (const uint8_t *)excluded, excluded_len, i, width)) ok = false;
      i += width + 1U;
    }
  }
  ok = ok != negate;
  if (!ok || !dest) return ok;
  const uint8_t *d = (const uint8_t *)dest;
  size_t dest_len = strlen(dest), used = 0U;
  uint8_t has[FEMU_RE2_MAX_GROUPS + 1U];
  for (size_t i = 0U; i <= FEMU_RE2_MAX_GROUPS; i++) has[i] = matches[i].ptr != NULL;
  for (size_t at = 0U; at < dest_len;) {
    /* The group of a reference: the last strict capture or first emulator capture of its name that took part in the
     * match. In a regex rule a digit also counts the groups, and a group of that name comes first. */
    size_t k = hosting_reference_width(d, dest_len, at);
    uint32_t group = hosting_named_group(s, len, names.at, names.len, names.count, has, d, dest_len, at + 1U, k, production);
    if (regex && group == 0U && k == 1U) group = hosting_digit_group(d[at + 1U], k, has);
    femu_slice_t text = group > 0U ? matches[group] : femu_slice_from_bytes(d + at, 1U);
    if (!hosting_copy_fits(used, text.len, cap)) return 0;
    if (production && group && !regex) {
      for (size_t j = 0; j < text.len; j++) {
        uint8_t c = text.ptr[j];
        if (c == '%' && text.len - j >= 3U) {
          if (hosting_pct_decode(true, text.ptr[j+1], text.ptr[j+2], &c) == 2U) return 0;
          j += 2U;
        }
        if (c != '/' || !used || out[used-1] != '/') out[used++] = (char)c;
      }
    } else {
      memcpy(out + used, text.ptr, text.len);
      used += text.len;
    }
    at += group > 0U ? k + 1U : 1U;
  }
  if (!hosting_copy_fits(used, 0U, cap)) return 0;
  out[used] = '\0';
  return 1;
}

bool femu_hosting_match(const char *pattern, bool regex, const char *path,
                        const char *dest, char *out, size_t cap) {
  return match_pattern(pattern, regex, path, dest, out, cap, false) > 0;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
int femu_test_hosting_match(const char *pattern, bool regex, const char *path, const char *dest, char *out, size_t cap, bool production) {
  return match_pattern(pattern, regex, path, dest, out, cap, production);
}
#endif

bool femu_hosting_header_valid(const char *key, const char *value) {
  if (!key || !value) return false;
  return hosting_token_ok((const uint8_t *)key, strlen(key)) && hosting_field_ok((const uint8_t *)value, strlen(value));
}

static int rule_matches(femu_arena_t *a, const json *rule, const char *path, char *out, size_t cap, bool production) {
  const char *pattern, *dest = NULL;
  if (!rule_string(a, get(rule, "glob"), &pattern)) return -1;
  if ((!pattern || !*pattern) && !rule_string(a, get(rule, "source"), &pattern)) return -1;
  bool regex = !pattern || !*pattern;
  if (regex && !rule_string(a, get(rule, "regex"), &pattern)) return -1;
  if (out && !rule_string(a, get(rule, "destination"), &dest)) return -1;
  return hosting_rule_ready(pattern && *pattern, out != NULL, dest != NULL) ? match_pattern(pattern, regex, path, dest, out, cap, production) : 0;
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
  size_t len = strlen(raw), size = 0U;
  char *out = route_alloc(a, len + 1U, stage);
  if (!out) {
    *oom = true;
    return NULL;
  }
  if (!hosting_decode_path((const uint8_t *)raw, len, (uint8_t *)out, len, &size)) return NULL;
  out[size] = 0;
  return out;
}

static int asset(femu_arena_t *a, const site *s, const char *path) {
  static const char *defaults[] = {"**/firebase-debug.log", "**/firebase-debug.*.log", ".firebase/*"};
  if (s->root < 0 || *path != '/') return -1;
  bool oom = false;
  char *relative = decode(a, path + 1, "asset", &oom);
  if (oom) return -2;
  if (!relative) return -1;
  size_t rlen = strlen(relative);
  if (hosting_find_byte((const uint8_t *)relative, 0U, rlen, ':') < rlen) return -1;
  relative += hosting_skip_any((const uint8_t *)relative, 0U, rlen, '/', '/', '/');
  const json *ignore = get(s->config, "ignore");
#ifndef _WIN32
  char resolved[PATH_MAX];
  bool retried = false;
check_ignore:
#endif
  for (size_t i = 0; i < count(ignore) + 3; i++) {
    const char *pattern;
    if (i < 3) pattern = defaults[i];
    else if (!rule_string(a, item(ignore, i-3), &pattern)) return -2;
    if (!pattern) {
      if (hosting_ignore_skips(i, i >= 3 && item(ignore, i-3)->kind == FEMU_JSON_STRING)) continue;
      return -1;
    }
    const char *candidate = relative;
    bool absolute_pattern = *pattern == '/';
#ifdef _WIN32
    absolute_pattern = absolute_pattern || (*pattern && pattern[1] == ':');
#endif
    const char *root_dir = s->ignore_root ? s->ignore_root : s->path;
    if (absolute_pattern && root_dir) {
      size_t prefix = strlen(root_dir);
      while (prefix && root_dir[prefix - 1] == '/') --prefix;
      size_t len = prefix + strlen(relative) + 2;
      char *absolute = femu_arena_alloc(a, len);
      if (!absolute) return -2;
      memcpy(absolute, root_dir, prefix);
      absolute[prefix] = '/';
      memcpy(absolute + prefix + 1, relative, len - prefix - 1);
      candidate = absolute;
    }
    int verdict = hosting_ignore_verdict(match_pattern(pattern, false, candidate, NULL, NULL, 0, false));
    if (verdict) return verdict;
  }
  int fd = femu_hosting_open(s->root, relative);
#ifndef _WIN32
  /* Test World snapshots preserve internal links. Check the target against the same
   * rules, then reopen from the pinned directory with O_NOFOLLOW on every component. */
  if (fd < 0 && !retried && s->ignore_root != s->path && hosting_open_path_ok((const uint8_t *)relative, strlen(relative))) {
    char root[PATH_MAX], path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", s->path, relative);
    if (n < 0 || (size_t)n >= sizeof(path) || !realpath(s->path, root) || !realpath(path, resolved)) return -1;
    size_t prefix = strlen(root);
    if (strncmp(root, resolved, prefix) || resolved[prefix] != '/') return -1;
    relative = resolved + prefix + 1;
    retried = true;
    goto check_ignore;
  }
#endif
  return fd;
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
  if (!femu_hosting_header_valid(key, value)) return;
  size_t klen = strlen(key);
  if (hosting_ieq((const uint8_t *)key, klen, (const uint8_t *)"content-length", 14U) || hosting_ieq((const uint8_t *)key, klen, (const uint8_t *)"transfer-encoding", 17U) ||
      hosting_ieq((const uint8_t *)key, klen, (const uint8_t *)"connection", 10U)) return;
  size_t i = 0;
  while (i < f->count && !hosting_ieq((const uint8_t *)f->key[i], strlen(f->key[i]), (const uint8_t *)key, klen)) i++;
  uint8_t slot = hosting_field_slot(i, f->count);
  if (slot == 2U) return;
  if (slot == 1U) f->count++;
  f->key[i] = key;
  f->value[i] = value;
}

static bool strict(const request *r) {
  return r->srv->services.profile.kind == FEMU_PROFILE_STRICT;
}

static bool etag_matches(const char *list, const char *tag) {
  const uint8_t *s = (const uint8_t *)list;
  size_t len = strlen(list);
  size_t tag_len = strlen(tag);
  size_t pos = 0U;
  while (pos < len) {
    size_t comma = hosting_find_byte(s, pos, len, ',');
    size_t lo = hosting_etag_unweak(s, hosting_skip_blank(s, pos, comma), comma);
    size_t hi = hosting_trim_space(s, lo, comma);
    if (hosting_etag_is(s, lo, hi, (const uint8_t *)tag, tag_len)) return true;
    pos = comma < len ? comma + 1U : len;
  }
  return false;
}

/* The caller starts with offset 0 and reads the part only after a 206, so writing 0 and 0 otherwise is the same. */
static int byte_range(const char *s, size_t size, size_t *offset, size_t *length) {
  uint64_t part_offset = 0U, part_length = 0U;
  uint32_t status = hosting_byte_range((const uint8_t *)s, strlen(s), (uint64_t)size, &part_offset, &part_length);
  *offset = (size_t)part_offset;
  *length = (size_t)part_length;
  return (int)status;
}

static bool named_header(femu_slice_t key, const char *name) {
  return hosting_ieq(key.ptr, key.len, (const uint8_t *)name, strlen(name));
}

/* Firebase Hosting production matches lowercase "gzip" substring (including x-gzip and gzip;q=0,
 * excluding "*" and uppercase "GZIP"); see conformance/hosting-followup-strict-vs-run-1.json (v15.ae-*). */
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
  /* Filter short matches on larger bodies to approximate the Rust encoder's match selection. */
  int strategy = *len >= 2048U ? Z_FILTERED : Z_DEFAULT_STRATEGY;
  if (deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 31, 8, strategy) != Z_OK) return false;
  z.next_in = (Bytef *)*data;
  z.avail_in = (uInt)*len;
  z.next_out = (Bytef *)packed;
  z.avail_out = (uInt)*len;
  bool smaller = hosting_gzip_smaller(deflate(&z, Z_FINISH) == Z_STREAM_END, (uint64_t)z.total_out, (uint64_t)*len);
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
  uint32_t bytes = hosting_tag_bytes(production);
  for (uint32_t i = 0; i < bytes; i++) sprintf(tag + 2*i, "%02x", digest[i]);
  if (production) strcpy(tag + 64, "\"");
}

static void digest_tag(const char *data, size_t len, bool production, char tag[67]) {
  uint8_t digest[32];
  femu_slice_t bytes = femu_slice_from_bytes((const uint8_t *)data, len);
  static void (*const hashes[2])(femu_slice_t, uint8_t *) = {femu_md5, femu_sha256};
  hashes[production](bytes, digest);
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
    size_t want = hosting_chunk_want(len, pos, sizeof(chunk));
    ssize_t got = pread(fd, chunk, want, (off_t)pos);
    uint8_t step = hosting_read_step((int64_t)got, got < 0 && errno == EINTR);
    if (step == 1U) continue;
    if (step == 2U) return false;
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
    int match = rule_matches(r->arena, rule, path, NULL, 0, strict(r));
    if (match < 0) return false;
    if (!match) continue;
    const json *entries = get(rule, "headers");
    for (size_t j = 0; j < count(entries); j++) {
      const json *entry = item(entries, j);
      const char *key, *value;
      if (!rule_string(r->arena, get(entry, "key"), &key)) return false;
      if (key) {
        size_t klen = strlen(key);
        uint8_t kind = hosting_ieq((const uint8_t *)key, klen, (const uint8_t *)"content-encoding", 16U) ? 1U :
                       hosting_ieq((const uint8_t *)key, klen, (const uint8_t *)"cache-control", 13U) ? 2U : 0U;
        if (hosting_custom_skip(strict(r), kind, status, femu_slice_eq(r->req->method, femu_slice_from_cstr("OPTIONS"))))
          continue;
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
  uint8_t extra = hosting_respond_headers(strict(r), status == 503 ? 200 : status, status != 503 && get(get(r->site->config, "i18n"), "root") != NULL);
  if (extra & 1U) set(f, "Accept-Ranges", "bytes");
  if ((extra & 2U) && !(configured && status == 302)) set(f, "Vary", (extra & 4U) ?
      "accept-language, x-country-code, x-fh-requested-host, accept-encoding" : "x-fh-requested-host, accept-encoding");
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
  static const char *const reasons[] = {"", "OK", "Moved Permanently", "Found", "Not Found", "Service Unavailable"};
  const char *reason = reasons[hosting_status_reason(status)];
  size_t used = (size_t)snprintf(wire, cap, "HTTP/1.1 %d %s\r\n", status, reason);
  for (size_t i = 0; i < f->count; i++) {
    if (used >= 65536) goto fail;
    used += (size_t)snprintf(wire + used, cap - used, "%s: %s\r\n", f->key[i], f->value[i]);
  }
  if (used >= 65536) goto fail;
  bool chunked = strict(r) && status == 400;
  if (chunked) used += (size_t)snprintf(wire + used, cap - used, "Transfer-Encoding: chunked\r\n");
  else if (status != 304) used += (size_t)snprintf(wire + used, cap - used, "Content-Length: %zu\r\n", length);
  if (used >= 65536) goto fail;
  used += (size_t)snprintf(wire + used, cap - used, "%s\r\n", r->req->keep_alive ? "" : "Connection: close\r\n");
  if (used >= 65536) goto fail;
  if (chunked && !r->head) {
    if (used + 32U >= 65536U) goto fail;
    used += (size_t)snprintf(wire + used, cap - used, "%zx\r\n%s\r\n0\r\n\r\n", bytes, body);
    bytes = 0;
  } else if (bytes) memcpy(wire + used, body, bytes);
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
  size_t target_len = strlen(target), query_len = strlen(query);
  size_t cap = hosting_location_capacity(target_len, query_len, SIZE_MAX);
  if (cap == 0U) return hosting_oom(r);
  char *body = femu_arena_alloc(r->arena, cap);
  if (!body) return hosting_oom(r);
  strcpy(body, "Redirecting to ");
  char *location = body + strlen(body);
  char *p = location + put_location((uint8_t *)location, (const uint8_t *)target, target_len, configured, false, strict(r));
  uint8_t joiner = hosting_query_joiner(*query != 0, r->req->query_raw.ptr != NULL, strchr(target, '?') != NULL);
  if (joiner) *p++ = joiner == 2U ? '&' : '?';
  p[put_location((uint8_t *)p, (const uint8_t *)query, query_len, configured, true, strict(r))] = 0;
  fields f = {0};
  set(&f, "Content-Type", strict(r) ? "text/plain; charset=utf-8" : "text/html; charset=utf-8");
  set(&f, "Location", location);
  respond(r, status, &f, body, r->head && !strict(r) ? 0 : strlen(body), configured && !strict(r));
}

static void file_response(request *r, int fd, const char *path, int status, bool rewritten, const char *sdk) {
  struct stat st;
  if (fstat(fd, &st) || st.st_size < 0 || (uint64_t)st.st_size > SIZE_MAX) {
    close(fd);
    return message(r, 500, NULL, "");
  }
  size_t len = (size_t)st.st_size, offset = 0;
  fields f = {0};
  if (sdk) {
    set(&f, "X-Fireemu-Sdk-Source", "local-node-modules");
    if (*sdk) set(&f, "X-Fireemu-Sdk-Version", sdk);
  }
  char tag[67] = "", modified[64], range[128];
  const char *match = header(r->arena, r->req, "if-none-match");
  bool has_match = femu_http1_get_header(r->req, "if-none-match", NULL);
  const char *since = header(r->arena, r->req, "if-modified-since");
  time_t date = 0;
  bool parsed = hosting_parse_date(since, &date);
  const char *requested = strict(r) && !r->head && status == 200 ? header(r->arena, r->req, "range") : "";
  bool gzip = hosting_gzip_candidate(strict(r), len) && accepts_gzip(r);
  /* Content digests require the entire representation. Stream the digest when the body is not buffered. */
  char *data = NULL;
  if (hosting_buffer_body(gzip, r->head, *requested != 0, len)) {
    data = femu_arena_alloc(r->arena, len + 1);
    size_t used = 0;
    while (data && used < len) {
      ssize_t got = pread(fd, data + used, len - used, (off_t)used);
      uint8_t step = hosting_read_step((int64_t)got, got < 0 && errno == EINTR);
      if (step == 1U) continue;
      if (step == 2U) break;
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
  if (hosting_not_modified(strict(r), status, has_match, has_match && etag_matches(match, tag), parsed,
                           (int64_t)st.st_mtime, (int64_t)date)) {
    close(fd);
    if (r->srv->services.profile.hosting_cache_control_production) set(&f, "Cache-Control", "max-age=3600");
    return respond(r, 304, &f, "", 0, false);
  }
  if (hosting_lenient_not_modified(strict(r), rewritten, *tag != 0, !strcmp(tag, match), parsed, (int64_t)st.st_mtime,
                                   (int64_t)date)) {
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
    const char *dot = strrchr(path, '.');
    uint8_t choice = hosting_type_choice(!strcmp(base, "application/javascript"), !strcmp(base, "image/vnd.microsoft.icon"),
                                         !strcmp(base, "application/json"), hosting_plus_json((const uint8_t *)type, n, sizeof(base)),
                                         !strcmp(base, "application/octet-stream"), vary,
                                         dot != NULL && hosting_ieq((const uint8_t *)dot, strlen(dot), (const uint8_t *)".br", 3U));
    if (choice == 1U) type = "text/javascript; charset=utf-8";
    else if (choice == 2U) type = "image/x-icon";
    else if (choice == 3U) type = base;
    else if (choice == 4U) type = "text/plain; charset=utf-8";
    if (r->srv->services.profile.hosting_cache_control_production) set(&f, "Cache-Control", "max-age=3600");
    if (gzip && gzip_asset(r, &data, &len)) {
      set(&f, "Content-Encoding", "gzip");
      if (choice == 4U) type = "text/html; charset=UTF-8";
    }
    if (status == 200) {
      const char *if_range = *requested != 0 ? header(r->arena, r->req, "if-range") : "";
      if (*if_range != 0) {
        time_t ir_date = 0;
        bool ir_ok = (*if_range == '"') ? (*tag != 0 && strcmp(if_range, tag) == 0)
                                        : (hosting_parse_date(if_range, &ir_date) && (int64_t)st.st_mtime == (int64_t)ir_date);
        if (!ir_ok) requested = "";
      }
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
  if (sdk) type = "application/javascript; charset=utf-8";
  set(&f, "Content-Type", type);
  if (status == 404 && !custom(r, &f, "/404.html", status)) {
    close(fd);
    return hosting_oom(r);
  }
  if (hosting_stream_file(data != NULL, r->head, len)) {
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
    const char *text = copy(arena, h->value);
    if (!text) return NULL;
    const uint8_t *bytes = (const uint8_t *)text;
    size_t total = strlen(text), at = 0;
    while (at < total) {
      at = hosting_skip_any(bytes, at, total, ' ', ';', '\t');
      size_t next = hosting_find_byte(bytes, at, total, ';');
      size_t end = hosting_trim_blank(bytes, at, next), value = hosting_session_value(bytes, at, end);
      if (value < end) {
        if (used) { out[used++] = ';'; out[used++] = ' '; }
        memcpy(out + used, "__session", 9);
        used += 9;
        memcpy(out + used, text + value, end - value);
        used += end - value;
      }
      at = next;
    }
  }
  out[used] = 0;
  return out;
}

static const char *cookie(request *r, const char *name) {
  const char *cookies = header(r->arena, r->req, "cookie");
  const uint8_t *text = (const uint8_t *)cookies;
  size_t total = strlen(cookies), len = strlen(name), at = 0;
  while (at < total) {
    at = hosting_skip_any(text, at, total, ' ', ';', ';');
    size_t end = hosting_find_byte(text, at, total, ';');
    if (hosting_cookie_is(text, at, end, (const uint8_t *)name, len)) {
      char *value = copy(r->arena, femu_slice_from_bytes(text + at + len + 1, end - at - len - 1));
      return value ? value : "";
    }
    at = end;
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
  const uint8_t *s = (const uint8_t *)hdr;
  size_t len = strlen(hdr);
  size_t count = 0U;
  size_t idx = 0U;
  size_t pos = 0U;
  while (pos < len && count < max_out) {
    size_t end = hosting_find_byte(s, pos, len, ',');
    size_t semi = hosting_find_byte(s, pos, end, ';');
    size_t ts = hosting_skip_blank(s, pos, semi);
    size_t te = hosting_trim_blank(s, ts, semi);
    size_t tlen = hosting_find_byte(s, ts, te, '-') - ts;
    if (hosting_lang_named(s, ts, tlen)) {
      double q = 1.0;
      bool valid = true;
      size_t param = semi;
      while (param < end) {
        size_t lo = hosting_skip_blank(s, param + 1U, end);
        size_t pe = hosting_find_byte(s, lo, end, ';');
        if (hosting_is_q_param(s, lo, pe)) {
          size_t qs = hosting_skip_blank(s, lo + 2U, pe);
          size_t qlen = hosting_trim_blank(s, qs, pe) - qs;
          /* The reference's `q.parse::<f32>()`: Rust's float grammar (no hex, no inner space, any length), rounded
           * to binary32. A header value holds no other whitespace than space and tab, so the trims agree. */
          float quality = 0.0f;
          if (!femu_parse_f32(s + qs, qlen, &quality) || !(quality > 0.0f && quality <= 1.0f)) {
            valid = false;
          } else {
            q = (double)quality;
          }
          break;
        }
        param = pe;
      }
      if (valid) {
        out[count++] = (hosting_lang_t){q, idx, hdr + ts, tlen};
      }
    }
    idx++;
    pos = end < len ? end + 1U : len;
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
  if (!root || !*root) return asset(r->arena, r->site, path);
  const char *languages = cookie(r, "firebase-language-override");
  bool override = *languages != 0;
  if (!override) languages = header(r->arena, r->req, "accept-language");
  const char *country = cookie(r, "firebase-country-override");
  if (!*country) country = header(r->arena, r->req, "x-country-code");
  if (strict(r) && r->srv->services.profile.hosting_client_country_ignored) country = "";
  const char *const regions[] = {country, "ALL", ""};
  char candidate[8192];
  hosting_lang_t sorted[64];
  bool sort = !override && strict(r);
  size_t total = sort ? parse_accept_languages(languages, sorted, 64U) : strlen(languages), comma = 0U;
  for (uint32_t pass = *country ? 0U : 1U; pass < 2U; pass++) {
    for (size_t at = 0U; at < total; at = sort ? at + 1U : comma + 1U) {
      const char *tag = sort ? sorted[at].tag : languages + at;
      size_t len = sort ? sorted[at].len : hosting_lang_entry((const uint8_t *)languages, total, at, override, &comma) - at;
      for (uint32_t k = 0U; len > 0U && k <= pass; k++) {
        uint8_t which = hosting_lang_candidate(k, pass);
        int size = snprintf(candidate, sizeof(candidate), "/%s/%.*s%s%s%s", root, (int)len, tag, which == 2U ? "" : "_",
                            regions[which], path);
        if (!hosting_fits(size, 1U, sizeof(candidate))) continue;
        int fd = asset(r->arena, r->site, candidate);
        if (fd != -1) return fd;
      }
    }
    if (pass == 0U && hosting_fits(snprintf(candidate, sizeof(candidate), "/%s/ALL_%s%s", root, country, path), 1U,
                                   sizeof(candidate))) {
      int fd = asset(r->arena, r->site, candidate);
      if (fd != -1) return fd;
    }
  }
  return asset(r->arena, r->site, path);
}

static bool static_route(request *r) {
  static const char *const suffixes[] = {"", "/index.html", ".html"};
  const json *config = r->site->config;
  bool clean = flag(config, "cleanUrls") == 1;
  int slash = flag(config, "trailingSlash");
  size_t len = strlen(r->path), cap = len + 16U;
  char *path = route_alloc(r->arena, cap, "path");
  char *file = route_alloc(r->arena, cap, "file");
  if (!path || !file) {
    hosting_oom(r);
    return true;
  }
  size_t n = hosting_single_slashes((const uint8_t *)r->path, len, (uint8_t *)path, cap);
  path[n] = 0;
  bool trailing = n > 0U && path[n - 1U] == '/';
  const uint8_t *text = (const uint8_t *)path;
  bool html = hosting_ends_html(text, n);
  bool index_html = html && hosting_ends_index(text, n - 5U);
  int kinds = hosting_static_kinds(clean, trailing, slash);
  for (int kind = 0; kind < kinds; kind++) {
    snprintf(file, cap, "%.*s%s", (int)(kind ? n - (size_t)trailing : n), path, suffixes[kind]);
    int fd = localized(r, file);
    if (fd == -2) { hosting_oom(r); return true; }
    if (fd < 0) continue;
    size_t keep = n;
    uint8_t answer = hosting_static_answer(n, trailing, hosting_ends_index(text, n), html, index_html, clean, slash, kind,
                                           &keep);
    if (answer == 0U) {
      file_response(r, fd, file, kind == 0 && !strcmp(path, "/404.html") && !strict(r) ? 404 : 200, false, NULL);
      return true;
    }
    close(fd);
    snprintf(path + keep, cap - keep, "%s", answer == 2U ? "/" : "");
    redirect(r, 301, path, false);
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
  if (head.len > (SIZE_MAX - 65536U) / 2U) { femu_arena_destroy(&arena); return false; }
  size_t capacity = 2U * head.len + 65536U;
  char *out = malloc(capacity);
  char *vary = NULL;
  size_t vary_len = 0;
  bool ok = false, cached = false;
  size_t used = 0, at = 0, colon = 0;
  if (!out) goto done;
  while (at < head.len) {
    size_t end = hosting_head_line(head.ptr, head.len, at, &colon);
    if (end == head.len) goto done;
    if (hosting_head_end(head.ptr, at, end)) break;
    bool replace = false;
    if (at > 0U && colon < end) {
      if (hosting_ieq(head.ptr + at, colon - at, (const uint8_t *)"vary", 4U)) {
        /* set() keeps Vary in slot zero even when a configured header replaces its value. */
        if (!vary) {
          vary_len = strlen(f.value[0]);
          if (vary_len >= 65536U || !(vary = femu_arena_alloc(&arena, capacity))) goto done;
          memcpy(vary, f.value[0], vary_len + 1U);
          f.value[0] = vary;
        }
        size_t limit = head.ptr[end - 1U] == '\r' ? end - 1U : end;
        for (size_t pos = colon + 1U; pos < limit;) {
          size_t start, stop;
          pos = hosting_vary_token(head.ptr, pos, limit, &start, &stop) + 1U;
          size_t len = stop - start;
          if (!len) continue;
          const uint8_t *list = (const uint8_t *)vary;
          bool found = false;
          for (size_t i = 0; i < vary_len;) {
            size_t first, last;
            i = hosting_vary_token(list, i, vary_len, &first, &last) + 1U;
            if (hosting_ieq(list + first, last - first, head.ptr + start, len)) {
              found = true;
              break;
            }
          }
          if (found) continue;
          size_t sep = vary_len ? 2U : 0U;
          if (len + sep >= capacity - vary_len) goto done;
          if (sep) memcpy(vary + vary_len, ", ", sep);
          memcpy(vary + vary_len + sep, head.ptr + start, len);
          vary_len += sep + len;
          vary[vary_len] = 0;
        }
      }
      if (hosting_ieq(head.ptr + at, colon - at, (const uint8_t *)"cache-control", 13U)) cached = true;
      for (size_t i = 0; i < f.count; i++)
        if (hosting_ieq(head.ptr + at, colon - at, (const uint8_t *)f.key[i], strlen(f.key[i]))) replace = true;
    }
    if (!replace) {
      memcpy(out + used, head.ptr + at, end + 1U - at);
      used += end + 1U - at;
    }
    at = end + 1U;
  }
  for (size_t i = 0; i < f.count; i++)
    if (hosting_ieq((const uint8_t *)f.key[i], strlen(f.key[i]), (const uint8_t *)"cache-control", 13U)) cached = true;
  if (!cached) set(&f, "Cache-Control", "private");
  for (size_t i = 0; i < f.count; i++) {
    size_t left = capacity - used;
    int n = snprintf(out + used, left, "%s: %s\r\n", f.key[i], f.value[i]);
    if (!hosting_fits(n, 2U, left)) goto done;
    used += (size_t)n;
  }
  memcpy(out + used, "\r\n", 2);
  ok = femu_server_send_conn_raw(srv, c, (const uint8_t *)out, used + 2, false);
done:
  free(out);
  femu_arena_destroy(&arena);
  return ok;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
femu_fn_send_head_t const femu_test_hosting_proxy_head = proxy_head;
#endif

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
  if (!id || !hosting_target_ok((const uint8_t *)id, strlen(id), true) || !hosting_target_ok((const uint8_t *)region, strlen(region), false))
    return message(r, 400, NULL, "Invalid local rewrite target");
  femu_http1_req_t req = *r->req;
  char url[16384], addr[128], host[64];
  int n = snprintf(url, sizeof(url), "/%s/%s/%s%.*s", srv->project_id, region, id, (int)req.target.len, req.target.ptr);
  if (!hosting_fits(n, 1U, sizeof(url))) return message(r, 400, NULL, "Invalid rewrite request");
  snprintf(addr, sizeof(addr), "%s:%u", femu_server_connect_host(srv->bind_hosts.functions, host), srv->bound_functions_port);
  req.target = femu_slice_from_cstr(url);
  req.path_raw = femu_slice_from_bytes((uint8_t *)url, strcspn(url, "?"));
  size_t kept = 0;
  for (size_t i = 0; i < req.header_count; i++) {
    femu_slice_t key = req.headers[i].name;
    const char *drop[] = {"host", "x-forwarded-host", "connection", "transfer-encoding", "content-length", "upgrade", "cookie"};
    bool skip = false;
    for (size_t j = 0; j < sizeof(drop)/sizeof(drop[0]); j++)
      if (hosting_ieq(key.ptr, key.len, (const uint8_t *)drop[j], strlen(drop[j]))) skip = true;
    if (!skip) req.headers[kept++] = req.headers[i];
  }
  if (!hosting_room(kept, 4U, FEMU_HTTP1_MAX_HEADERS)) return message(r, 400, NULL, "Invalid rewrite request");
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
  uint8_t policy = hosting_generated_policy(strict(r), r->srv->services.profile.hosting_cache_control_production);
  if (policy == 0U) return message(r, 200, type, body);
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
  if (policy == 3U) set(&f, "Cache-Control", "max-age=3600");
  respond(r, 200, &f, body, strlen(body), false);
}

static void init(request *r, bool script) {
  femu_server_t *srv = r->srv;
  char config[160], body[4096], endpoints[2048] = "null";
  snprintf(config, sizeof(config), "{\"apiKey\":\"fireemu-local-only\",\"projectId\":\"%s\"}", srv->project_id);
  if (!script) return generated(r, "application/json", config);
  const char *q = r->query;
  while (*q) {
    size_t n = hosting_find_byte((const uint8_t *)q, 0U, strlen(q), '&');
    if (hosting_bytes_eq((const uint8_t *)q, n, (const uint8_t *)"useEmulator=true", 16U)) {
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
        if (!hosting_fits(len, 2U, sizeof(endpoints)-pos)) return message(r, 500, NULL, "");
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
  if (fd >= 0) return file_response(r, fd, "/404.html", 404, false, NULL);
  if (strict(r)) {
    static const char page[] = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>404 Not Found</title>\n</head>\n<body>\n<h1>404 Not Found</h1>\n<p>No file or rule of this local site answers the requested path.</p>\n</body>\n</html>\n";
    fields f = {0};
    set(&f, "Content-Type", "text/html; charset=utf-8");
    if (r->srv->services.profile.hosting_cache_control_production) set(&f, "Cache-Control", "max-age=3600");
    return respond(r, 404, &f, page, sizeof(page)-1, false);
  }
  size_t cap = 6 * strlen(r->path) + 256 + r->req->method.len;
  char *body = femu_arena_alloc(r->arena, cap);
  if (!body) return hosting_oom(r);
  char *out = body + sprintf(body, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot %.*s ", (int)r->req->method.len, r->req->method.ptr);
  static const char *const entities[] = {NULL, "&amp;", "&lt;", "&gt;", "&quot;", "&#39;"};
  const uint8_t *path = (const uint8_t *)r->path;
  size_t len = strlen(r->path);
  for (size_t at = 0U; at < len; at++) {
    size_t stop = hosting_html_run(path, len, at);
    memcpy(out, path + at, stop - at);
    out += stop - at;
    at = stop;
    if (stop < len) {
      const char *ent = entities[hosting_html_escape(path[stop])];
      size_t elen = strlen(ent);
      memcpy(out, ent, elen);
      out += elen;
    }
  }
  strcpy(out, "</pre>\n</body>\n</html>\n");
  message(r, 404, "text/html; charset=utf-8", body);
}

static bool is_plain_host(const char *host) {
  return host && hosting_plain_host((const uint8_t *)host, strlen(host));
}

/* The path a request with `.` or `..` segments is redirected to (in the arena), or NULL when it has none, holds a byte
 * that may not stand in a Location header, or memory is out. */
static char *dot_segment_target(femu_arena_t *a, const char *path) {
  const uint8_t *s = (const uint8_t *)path;
  size_t len = strlen(path);
  if (!hosting_path_printable(s, len)) return NULL;
  size_t start = hosting_path_start(s, len);
  if (!hosting_has_dot_segment(s, len, start)) return NULL;
  char *out = femu_arena_alloc(a, len + 2U);
  if (!out) return NULL;
  out[hosting_dot_normalize(s, len, start, (uint8_t *)out, len + 2U)] = '\0';
  return out;
}

/* Unknown versions still identify their local source. Keep manifest I/O bounded. */
static const char *local_sdk_version(request *r, int package, const uint8_t *sdk, size_t requested_len) {
  femu_arena_t *a = r->arena;
  const char *version = "";
  int manifest = femu_hosting_open(package, "package.json");
  if (manifest >= 0) {
    struct stat st;
    if (!fstat(manifest, &st) && st.st_size > 0 && st.st_size <= 65536) {
      size_t size = (size_t)st.st_size;
      uint8_t *buf = femu_arena_alloc(a, size);
      json metadata;
      if (buf && read(manifest, buf, size) == (ssize_t)size &&
          femu_json_parse(femu_slice_from_bytes(buf, size), a, &metadata) == FEMU_JSON_OK) {
        const char *value = str(a, get(&metadata, "version"));
        if (value && hosting_sdk_component((const uint8_t *)value, strlen(value)) == strlen(value))
          version = value;
      }
    }
    close(manifest);
  }
  if (hosting_sdk_notice(r->srv->hosting->sdk_version_noted,
                         hosting_bytes_eq(sdk, requested_len, (const uint8_t *)version, strlen(version)))) {
    r->srv->hosting->sdk_version_noted = true;
    fprintf(stderr, "note: Hosting requested Firebase SDK %.*s, serving %s from node_modules/firebase\n",
            (int)requested_len, (const char *)sdk, *version ? version : "local version (unknown)");
  }
  return version;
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
    return strict(r) ? message(r, 400, "text/plain; charset=utf-8", "400 Bad Request")
                     : message(r, 400, NULL, "Malformed URL");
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
  if (!strncmp(r->path, "/__/firebase/", 13) && strchr(r->path + 13, '/')) {
    const uint8_t *sdk = req->path_raw.ptr + 13;
    size_t n = req->path_raw.len - 13U;
    size_t file = hosting_sdk_filename(sdk, n, hosting_sdk_component(sdk, n));
    /* Match browser bundles by name. Never interpret the version as a filesystem path. */
    int root;
    if (srv->hosting->project_dir && n - file <= 255U && n - file >= 9U &&
        !memcmp(sdk + file, "firebase-", 9U) && hosting_sdk_component(sdk + file, n - file) == n - file &&
        (root = open(srv->hosting->project_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) >= 0) {
      /* pnpm links the package directory. femu_hosting_open rejects links for the file itself. */
      int package = openat(root, "node_modules/firebase", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      close(root);
      if (package >= 0) {
        char local[256] = {0};
        memcpy(local, sdk + file, n - file);
        int fd = femu_hosting_open(package, local);
        if (fd >= 0) {
          const char *version = local_sdk_version(r, package, sdk, file - 1U);
          close(package);
          return file_response(r, fd, r->path, 200, false, version);
        }
        close(package);
      }
    }
    return message(r, 503, NULL, "Offline Hosting requires firebase-*-compat.js in node_modules/firebase. Install the firebase npm package and use compat bundles, or bundle the modular SDK with your app bundler.");
  }
  const json *rules = get(v, "redirects");
  for (size_t i = 0; i < count(rules); i++) {
    const json *rule = item(rules, i);
    char location[16384];
    int match = rule_matches(a, rule, strict(r) ? r->path : decoded, location, sizeof(location), strict(r));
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
    int match = rule_matches(a, rule, r->path, NULL, 0, strict(r));
    if (match < 0) return hosting_oom(r);
    if (!match) continue;
    const char *dest;
    if (!rule_string(a, get(rule, "destination"), &dest)) return hosting_oom(r);
    if (dest) {
      int fd = asset(a, r->site, dest);
      if (fd == -2) return hosting_oom(r);
      if (fd >= 0) return file_response(r, fd, dest, !strcmp(dest, "/404.html") ? 404 : 200, true, NULL);
    } else if (get(rule, "function") || get(rule, "run")) return forward(r, rule);
    break;
  }
  missing(r);
}
