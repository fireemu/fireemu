#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "femu_cli_hub_clients.h"

#ifdef _WIN32
#define send femu_win_send
#else
#include <arpa/inet.h>
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifndef _WIN32
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#ifndef _WIN32
#include <sys/socket.h>
#endif
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "femu_config.h"
#include "femu_firebase_json.h"
#include "femu_json.h"
#include "femu_hub.h"

typedef struct {
  femu_arena_t arena;
  char project[64];
  const char *skipped_note;
  femu_json_val_t locator;
  const char *method, *path, *body;
  char *response;
  size_t length;
  long status;
} client_t;

static int error(int code, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  fputs("error: ", stderr);
  vfprintf(stderr, fmt, args);
  va_end(args);
  fputc('\n', stderr);
  return code;
}

static char *format(client_t *c, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(NULL, 0, fmt, args);
  va_end(args);
  if (n < 0) return NULL;
  char *s = femu_arena_alloc(&c->arena, (size_t)n + 1);
  if (!s) return NULL;
  va_start(args, fmt);
  vsnprintf(s, (size_t)n + 1, fmt, args);
  va_end(args);
  return s;
}

static const femu_json_val_t *field(const femu_json_val_t *v, const char *key) {
  return v && v->kind == FEMU_JSON_OBJECT ? femu_json_object_get(v, femu_slice_from_cstr(key)) : NULL;
}

static char *string(client_t *c, const femu_json_val_t *v) {
  if (!v || v->kind != FEMU_JSON_STRING) return NULL;
  femu_slice_t s = v->u.str_val;
  if (s.len && memchr(s.ptr, 0, s.len)) return NULL;
  return format(c, "%.*s", (int)s.len, s.len ? (const char *)s.ptr : "");
}

static char *quote(client_t *c, const char *s) {
  femu_json_val_t v = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(s)};
  femu_slice_t out;
  if (femu_json_write(&v, &c->arena, &out) != FEMU_JSON_OK) return NULL;
  return format(c, "%.*s", (int)out.len, (const char *)out.ptr);
}

static bool trusted(const struct stat *st, bool working) {
  return (working || st->st_uid == geteuid() || st->st_uid == 0) && !(st->st_mode & S_IWOTH);
}

static int open_candidate(const char *path, struct stat *st) {
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
  if (fd >= 0 && (fstat(fd, st) || !S_ISREG(st->st_mode))) {
    close(fd);
    return -1;
  }
  return fd;
}

static int skip_config(client_t *c, int fd, const char *path, const struct stat *st) {
  close(fd);
  const char *reason = st->st_uid && st->st_uid != geteuid()
      ? format(c, "is owned by an untrusted user (uid %lu)", (unsigned long)st->st_uid)
      : "can be written by any user";
  if (!reason) return -3;
  fprintf(stderr, "warning: config discovery skipped %s: it %s, so it may have been put there by someone else; the built-in defaults apply. Load a file explicitly with --config or --firebase-json, or pass --no-config-discovery to silence this warning\n", path, reason);
  c->skipped_note = format(c, "none loaded: %s was skipped because it %s (see the warning); built-in defaults apply, so no Security Rules are loaded", path, reason);
  return c->skipped_note ? -1 : -3;
}

/* Keep the inspected descriptor until the read completes. A refused regular file ends discovery. */
static int discover(client_t *c, char *dir, const char **config, const char **firebase) {
  struct stat st, json_st;
  bool working = true;
  while (!stat(dir, &st) && S_ISDIR(st.st_mode) && trusted(&st, working)) {
    if (working) {
      int toml = open_candidate("fireemu.toml", &st);
      int json = open_candidate("fireemu.json", &json_st);
      if (toml >= 0 && json >= 0) {
        close(toml);
        close(json);
        return -2;
      }
      if (toml >= 0 || json >= 0) {
        int fd = toml >= 0 ? toml : json;
        const struct stat *info = toml >= 0 ? &st : &json_st;
        const char *name = toml >= 0 ? "fireemu.toml" : "fireemu.json";
        if (!trusted(info, false)) return skip_config(c, fd, name, info);
        *config = name;
        return fd;
      }
    }
    char *candidate = format(c, "%s/firebase.json", dir);
    if (!candidate) return -3;
    int fd = open_candidate(candidate, &st);
    if (fd >= 0) {
      if (!trusted(&st, false)) return skip_config(c, fd, working ? "firebase.json" : candidate, &st);
      *firebase = candidate;
      return fd;
    }
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) break;
    *slash = 0;
    working = false;
  }
  return -1;
}

static int resolve(client_t *c, const char *requested) {
  char dir[PATH_MAX], err[1400] = {0};
  if (!getcwd(dir, sizeof(dir))) return error(1, "cannot determine working directory");
  const char *config = NULL, *firebase = NULL;
  int input = discover(c, dir, &config, &firebase);
  if (input == -2) return error(1, "both fireemu.toml and fireemu.json exist; remove one or select a file with --config");
  if (input == -3) return error(1, "out of memory");
  femu_slice_t text = {0};
  if (input >= 0) {
    size_t cap = (config ? FEMU_CONFIG_MAX_BYTES : FEMU_FIREBASE_JSON_MAX_BYTES) + 1U;
    uint8_t *buf = femu_arena_alloc(&c->arena, cap);
    FILE *fp = fdopen(input, "rb");
    if (!fp) {
      close(input);
      return error(1, "cannot open configuration stream");
    }
    size_t n = buf ? fread(buf, 1, cap, fp) : 0;
    bool failed = ferror(fp) != 0;
    fclose(fp);
    if (!buf || failed) return error(1, "%s", buf ? "cannot read configuration" : "out of memory");
    text = femu_slice_from_bytes(buf, n);
  }
  femu_config_t *cfg = calloc(1, sizeof(*cfg));
  if (!cfg) return error(1, "out of memory");
  bool ok = !config || femu_config_parse(text, !strcmp(config, "fireemu.toml"), config, cfg, NULL, NULL, err, sizeof(err));
  if (ok && cfg->firebase_json[0]) firebase = cfg->firebase_json;
  femu_firebase_json_t *fb = NULL;
  if (ok && firebase) {
    fb = calloc(1, sizeof(*fb));
    if (!fb) {
      snprintf(err, sizeof(err), "out of memory");
      ok = false;
    } else if (!config) {
      ok = femu_firebase_json_parse(text, firebase, dir, fb, NULL, NULL, err, sizeof(err));
    } else {
      ok = femu_firebase_json_load_network(firebase, cfg->allow_non_loopback_hosts, fb, NULL, NULL, err, sizeof(err));
    }
  }
  if (ok) ok = femu_firebase_json_resolve_project(firebase, fb, true, requested, cfg->auth_project,
                                                  c->project, sizeof(c->project), NULL, err, sizeof(err));
  const char *note = config ? format(c, "%s (found in the working directory)", config) :
                     firebase ? "firebase.json (found in the working directory)" :
                     c->skipped_note ? c->skipped_note :
                     "none found (no fireemu.toml or fireemu.json in the working directory, no firebase.json in it or the parents the search may enter); built-in defaults apply, so no Security Rules are loaded";
  free(fb);
  if (config) femu_config_destroy(cfg);
  free(cfg);
  if (!ok) return *err ? error(1, "%s", err) : 1;
  if (strchr(c->project, '/')) return error(1, "invalid project id");
  char user_tmp[PATH_MAX];
  const char *tmp = femu_hub_temp_dir(user_tmp, sizeof(user_tmp));
  char *path = format(c, "%s%shub-%s.json", tmp, tmp[strlen(tmp)-1] == '/' ? "" : "/", c->project);
  if (!path) return error(1, "out of memory");
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    if (errno != ENOENT) return error(1, "%s: %s", path, errno == ELOOP ? "is not a regular file" : strerror(errno));
    const char *source = requested ? "--project" : "default";
    if (requested && strcmp(requested, c->project)) source = format(c, "alias \"%s\" in ./.firebaserc", requested);
    else if (!requested && strcmp(c->project, "demo-app")) source = config ? "daemon.authProject" : "default in ./.firebaserc";
    if (!note) return error(1, "out of memory");
    return error(1, "no running fireemu suite for %s (%s; config: %s) was found: %s does not exist. Start one with `fireemu up --project %s`, or name the project with --project.",
                 c->project, source ? source : "default", note, path, c->project);
  }
  struct stat st;
  const char *why = NULL;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode)) why = "is not a regular file";
  else if (st.st_uid != geteuid()) why = "belongs to another user";
  else if (st.st_mode & 022) why = "is writable by another user";
  else if (st.st_size > 65536) why = "is larger than a locator document";
  uint8_t *data = femu_arena_alloc(&c->arena, 65537);
  if (!data) why = "out of memory";
  size_t n = 0;
  while (!why && n < 65537) {
    ssize_t count = read(fd, data + n, 65537 - n);
    if (count < 0 && errno == EINTR) continue;
    if (count < 0) why = strerror(errno);
    if (count <= 0) break;
    n += (size_t)count;
  }
  close(fd);
  if (n > 65536) why = "is larger than a locator document";
  if (why) return error(1, "%s: %s", path, why);
  if (femu_json_parse(femu_slice_from_bytes(data, n), &c->arena, &c->locator) != FEMU_JSON_OK)
    return error(1, "%s does not parse", path);
  return 0;
}

static bool safe_text(const char *s) {
  if (!s || !*s) return false;
  for (; *s; ++s) if ((unsigned char)*s <= 32 || *s == 127) return false;
  return true;
}

static char *origin_url(client_t *c, char *origin) {
  if (!origin || strncmp(origin, "http://", 7)) return NULL;
  char *host = origin + 7;
  host[strcspn(host, "/")] = 0;
  char *port = strrchr(host, ':');
  if (!port) return NULL;
  *port++ = 0;
  if (strcmp(host, "localhost") && strcmp(host, "[::1]") && strcmp(host, "127.0.0.1")) return NULL;
  if (!*port || port[strspn(port, "0123456789")] || strtoul(port, NULL, 10) > 65535) return NULL;
  return format(c, "http://%s:%s/", host, port);
}

static bool sockaddr_is_loopback(const struct sockaddr *sa, socklen_t len) {
  if (sa->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *v4 = (const void *)sa;
    return (ntohl(v4->sin_addr.s_addr) >> 24) == 127U;
  }
  if (sa->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *v6 = (const void *)sa;
    return IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr);
  }
  return false;
}

static uint64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0U;
  return (uint64_t)ts.tv_sec * 1000U + (uint64_t)(ts.tv_nsec / 1000000L);
}

static bool poll_fd_until(int fd, short events, uint64_t deadline_ms, bool *timed_out) {
  for (;;) {
    uint64_t now = monotonic_ms();
    if (now >= deadline_ms) {
      *timed_out = true;
      return false;
    }
    int timeout = (int)(deadline_ms - now > 60000U ? 60000U : deadline_ms - now);
    struct pollfd pfd = {.fd = fd, .events = events};
    int r = poll(&pfd, 1, timeout);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) continue;
    return true;
  }
}

static int connect_loopback(const char *url, uint64_t connect_deadline_ms, bool *timed_out, const char **err_msg) {
  if (strncmp(url, "http://", 7) != 0) {
    *err_msg = "invalid loopback URL";
    return -1;
  }
  const char *p = url + 7;
  char host[128], port[16];
  if (*p == '[') {
    const char *end = strchr(p + 1, ']');
    if (!end || end[1] != ':' || (size_t)(end - (p + 1)) >= sizeof(host)) {
      *err_msg = "invalid IPv6 host";
      return -1;
    }
    memcpy(host, p + 1, (size_t)(end - (p + 1)));
    host[end - (p + 1)] = '\0';
    p = end + 2;
  } else {
    const char *colon = strchr(p, ':');
    if (!colon || (size_t)(colon - p) >= sizeof(host)) {
      *err_msg = "invalid host";
      return -1;
    }
    memcpy(host, p, (size_t)(colon - p));
    host[colon - p] = '\0';
    p = colon + 1;
  }
  const char *slash = strchr(p, '/');
  size_t plen = slash ? (size_t)(slash - p) : strlen(p);
  if (plen == 0 || plen >= sizeof(port)) {
    *err_msg = "invalid port";
    return -1;
  }
  memcpy(port, p, plen);
  port[plen] = '\0';

  struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
  struct addrinfo *res = NULL;
  int gai = getaddrinfo(host, port, &hints, &res);
  if (gai != 0) {
    *err_msg = gai_strerror(gai);
    return -1;
  }
  int fd = -1;
  for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
    if (!sockaddr_is_loopback(ai->ai_addr, ai->ai_addrlen)) continue;
    int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s < 0) continue;
#ifdef SO_NOSIGPIPE
    {
      int one = 1;
      (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#endif
    int flags = fcntl(s, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(s, F_SETFL, flags | O_NONBLOCK);
    int rc = connect(s, ai->ai_addr, ai->ai_addrlen);
    if (rc == 0) {
      fd = s;
      break;
    }
    if (errno == EINPROGRESS) {
      if (poll_fd_until(s, POLLOUT, connect_deadline_ms, timed_out)) {
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
          fd = s;
          break;
        }
        errno = so_err ? so_err : ECONNREFUSED;
      } else {
        close(s);
        freeaddrinfo(res);
        *err_msg = *timed_out ? "timed out" : strerror(errno);
        return -1;
      }
    }
    close(s);
  }
  freeaddrinfo(res);
  if (fd < 0) *err_msg = strerror(errno ? errno : ECONNREFUSED);
  return fd;
}

static bool decode_chunked_body(client_t *c, const char *src, size_t len) {
  size_t pos = 0;
  c->length = 0;
  while (pos < len) {
    const char *nl = memchr(src + pos, '\n', len - pos);
    if (!nl) return false;
    size_t line_len = (size_t)(nl - (src + pos));
    char hex[32];
    size_t hlen = 0;
    while (hlen < line_len && hlen + 1 < sizeof(hex) && src[pos + hlen] != ';' &&
           src[pos + hlen] != '\r' && src[pos + hlen] != ' ') {
      hex[hlen] = src[pos + hlen];
      hlen++;
    }
    hex[hlen] = '\0';
    if (hlen == 0) return false;
    char *endp = NULL;
    unsigned long chunk = strtoul(hex, &endp, 16);
    if (endp == hex || *endp != '\0') return false;
    pos = (size_t)(nl - src) + 1U;
    if (chunk == 0UL) {
      c->response[c->length] = '\0';
      return true;
    }
    if (chunk > len - pos || !femu_hub_response_fits(c->length, (size_t)chunk)) return false;
    memcpy(c->response + c->length, src + pos, (size_t)chunk);
    c->length += (size_t)chunk;
    pos += (size_t)chunk;
    if (pos + 2U <= len && src[pos] == '\r' && src[pos + 1U] == '\n') pos += 2U;
    else if (pos + 1U <= len && src[pos] == '\n') pos += 1U;
  }
  return false;
}

/* Returns 0 on success, 1 on timeout, 2 on other error (with *err_msg set). */
static int request(client_t *c, const char *url, const char *token, const char **err_msg) {
  *err_msg = "request failed";
  c->response = femu_arena_alloc(&c->arena, 1048577);
  if (!c->response) {
    *err_msg = "out of memory";
    return 2;
  }
  c->response[0] = '\0';
  c->length = 0;
  c->status = 0;

  uint64_t now = monotonic_ms();
  uint64_t connect_deadline = now + 5000U;
  uint64_t total_deadline = now + 120000U;
  bool timed_out = false;
  int fd = connect_loopback(url, connect_deadline, &timed_out, err_msg);
  if (fd < 0) return timed_out ? 1 : 2;

  const char *host_start = url + 7;
  const char *host_end = strchr(host_start, '/');
  size_t host_len = host_end ? (size_t)(host_end - host_start) : strlen(host_start);
  size_t body_len = c->body ? strlen(c->body) : 0U;
  char *req_buf = format(c,
                         "%s %s HTTP/1.1\r\nHost: %.*s\r\nConnection: close\r\n"
                         "%s%s%s"
                         "%s"
                         "Content-Length: %zu\r\n\r\n%s",
                         c->method, c->path, (int)host_len, host_start,
                         token ? "Authorization: Bearer " : "", token ? token : "", token ? "\r\n" : "",
                         c->body ? "Content-Type: application/json\r\n" : "",
                         body_len, c->body ? c->body : "");
  if (!req_buf) {
    close(fd);
    *err_msg = "out of memory";
    return 2;
  }

  size_t req_len = strlen(req_buf);
  size_t sent = 0;
  while (sent < req_len) {
    if (!poll_fd_until(fd, POLLOUT, total_deadline, &timed_out)) {
      close(fd);
      *err_msg = timed_out ? "timed out" : strerror(errno);
      return timed_out ? 1 : 2;
    }
#ifdef MSG_NOSIGNAL
    ssize_t w = send(fd, req_buf + sent, req_len - sent, MSG_NOSIGNAL);
#else
    ssize_t w = send(fd, req_buf + sent, req_len - sent, 0);
#endif
    if (w < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      close(fd);
      *err_msg = strerror(errno);
      return 2;
    }
    sent += (size_t)w;
  }

  size_t raw_cap = 1048577U + 16384U;
  char *raw = malloc(raw_cap);
  if (!raw) {
    close(fd);
    *err_msg = "out of memory";
    return 2;
  }
  size_t raw_len = 0;
  for (;;) {
    if (!poll_fd_until(fd, POLLIN, total_deadline, &timed_out)) {
      free(raw);
      close(fd);
      *err_msg = timed_out ? "timed out" : strerror(errno);
      return timed_out ? 1 : 2;
    }
    if (raw_len >= raw_cap - 1U) {
      free(raw);
      close(fd);
      *err_msg = "response exceeds limit";
      return 2;
    }
    ssize_t r = recv(fd, raw + raw_len, raw_cap - 1U - raw_len, 0);
    if (r < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      free(raw);
      close(fd);
      *err_msg = strerror(errno);
      return 2;
    }
    if (r == 0) break;
    raw_len += (size_t)r;
  }
  close(fd);
  raw[raw_len] = '\0';

  const char *sep = strstr(raw, "\r\n\r\n");
  if (!sep) {
    free(raw);
    *err_msg = "malformed HTTP response";
    return 2;
  }
  const char *sp = strchr(raw, ' ');
  if (!sp || sp >= sep) {
    free(raw);
    *err_msg = "malformed HTTP status line";
    return 2;
  }
  c->status = strtol(sp + 1, NULL, 10);
  bool chunked = false;
  bool has_content_length = false;
  size_t content_length = 0U;
  for (const char *h = raw; h < sep;) {
    const char *eol = strstr(h, "\r\n");
    if (!eol || eol > sep) break;
    if ((size_t)(eol - h) >= 18U && strncasecmp(h, "transfer-encoding:", 18U) == 0) {
      for (const char *v = h + 18U; v + 7U <= eol; v++) {
        if (strncasecmp(v, "chunked", 7U) == 0) {
          chunked = true;
          break;
        }
      }
    } else if ((size_t)(eol - h) >= 15U && strncasecmp(h, "content-length:", 15U) == 0) {
      const char *v = h + 15U;
      const char *end = eol;
      while (v < end && (*v == ' ' || *v == '\t')) v++;
      while (end > v && (end[-1] == ' ' || end[-1] == '\t')) end--;
      if (v == end) {
        free(raw);
        *err_msg = "malformed Content-Length header";
        return 2;
      }
      size_t parsed = 0U;
      for (const char *p = v; p < end; p++) {
        if (*p < '0' || *p > '9') {
          free(raw);
          *err_msg = "malformed Content-Length header";
          return 2;
        }
        size_t d = (size_t)(*p - '0');
        if (parsed > (SIZE_MAX - d) / 10U) {
          free(raw);
          *err_msg = "Content-Length overflow";
          return 2;
        }
        parsed = parsed * 10U + d;
      }
      if (has_content_length && content_length != parsed) {
        free(raw);
        *err_msg = "conflicting Content-Length headers";
        return 2;
      }
      has_content_length = true;
      content_length = parsed;
    }
    h = eol + 2;
  }
  const char *body_ptr = sep + 4;
  size_t resp_body_len = raw_len - (size_t)(body_ptr - raw);
  bool ok = false;
  if (chunked) {
    ok = decode_chunked_body(c, body_ptr, resp_body_len);
  } else if (has_content_length && resp_body_len != content_length) {
    free(raw);
    *err_msg = "truncated or mismatched HTTP response body";
    return 2;
  } else if (femu_hub_response_fits(0U, resp_body_len)) {
    memcpy(c->response, body_ptr, resp_body_len);
    c->length = resp_body_len;
    c->response[c->length] = '\0';
    ok = true;
  }
  free(raw);
  if (!ok) {
    *err_msg = "response body exceeds limit or invalid chunked encoding";
    return 2;
  }
  return 0;
}

static char *trim(char *s) {
  while (isspace((unsigned char)*s)) ++s;
  size_t n = strlen(s);
  while (n && isspace((unsigned char)s[n-1])) s[--n] = 0;
  return s;
}

static const char *hub_origin(client_t *c) {
  const femu_json_val_t *a = field(&c->locator, "origins");
  if (!a || a->kind != FEMU_JSON_ARRAY || !a->u.array_val.count) return NULL;
  return origin_url(c, string(c, a->u.array_val.items));
}

/* Keep byte order identical to the reference's BTreeMap. */
static const char *const variables[] = {
  "CLOUD_EVENTARC_EMULATOR_HOST",
  "CLOUD_TASKS_EMULATOR_HOST",
  "DATA_CONNECT_EMULATOR_HOST",
  "FIREBASE_AUTH_EMULATOR_HOST",
  "FIREBASE_CONFIG",
  "FIREBASE_DATABASE_EMULATOR_HOST",
  "FIREBASE_DATACONNECT_EMULATOR_HOST",
  "FIREBASE_DATA_CONNECT_EMULATOR_HOST",
  "FIREBASE_EMULATOR_HUB",
  "FIREBASE_FIRESTORE_EMULATOR_ADDRESS",
  "FIREBASE_LOGGING_EMULATOR_HOST",
  "FIREBASE_STORAGE_EMULATOR_ADMIN_CAPABILITY",
  "FIREBASE_STORAGE_EMULATOR_HOST",
  "FIREEMU_APP_CHECK_EMULATOR_HOST",
  "FIREEMU_APP_CHECK_JWKS_URL",
  "FIREEMU_CONTROL_TOKEN",
  "FIREEMU_CONTROL_URL",
  "FIREEMU_FUNCTIONS_HOST",
  "FIREEMU_HOSTING_HOST",
  "FIRESTORE_EMULATOR_HOST",
  "GCLOUD_PROJECT",
  "GOOGLE_CLOUD_PROJECT",
  "GOOGLE_CLOUD_QUOTA_PROJECT",
  "PUBSUB_EMULATOR_HOST",
  "STORAGE_EMULATOR_HOST"
};

int femu_cli_attach_environment(const char *project) {
  client_t c = {0};
  if (!femu_arena_init(&c.arena, 65536)) return error(1, "out of memory");
  int rc = resolve(&c, project);
  const femu_json_val_t *map = field(&c.locator, "fireemuEnvironment");
  if (!rc && (!map || map->kind != FEMU_JSON_OBJECT))
    rc = error(1, "the running suite locator does not carry fireemuEnvironment (start the suite with a current fireemu build)");
  for (size_t i = 0; !rc && i < sizeof(variables)/sizeof(*variables); i++) {
    const femu_json_val_t *v = field(map, variables[i]);
    if (!v || v->kind != FEMU_JSON_STRING) continue;
    char *value = string(&c, v);
    if (!value || setenv(variables[i], value, 1)) rc = error(1, "cannot install %s", variables[i]);
  }
  femu_arena_destroy(&c.arena);
  return rc;
}

static int environment(client_t *c, bool json, bool shell) {
  const femu_json_val_t *map = field(&c->locator, "fireemuEnvironment");
  if (!map || map->kind != FEMU_JSON_OBJECT)
    return error(1, "the running suite locator does not carry fireemuEnvironment (start the suite with a current fireemu build)");

  char *output = NULL;
  size_t length = 0;
#ifdef _WIN32
  FILE *stream = tmpfile();
#else
  FILE *stream = open_memstream(&output, &length);
#endif
  if (!stream) return error(1, "out of memory");
  bool first = true, ok = true;
  if (json) fputc('{', stream);
  for (size_t i = 0; i < sizeof(variables)/sizeof(*variables); ++i) {
    const char *key = variables[i];
    const femu_json_val_t *value = field(map, key);
    if (!value || value->kind != FEMU_JSON_STRING) continue;
    femu_slice_t bytes = value->u.str_val;
    if (json) {
      if (femu_json_write(value, &c->arena, &bytes) != FEMU_JSON_OK) {
        ok = false;
        break;
      }
      fprintf(stream, "%s\n  \"%s\": ", first ? "" : ",", key);
      fwrite(bytes.ptr, 1, bytes.len, stream);
    } else if (shell) {
      fprintf(stream, "export %s='", key);
      for (size_t j = 0; j < bytes.len; ++j) {
        if (bytes.ptr[j] == '\'') fputs("'\\''", stream);
        else fputc(bytes.ptr[j], stream);
      }
      fputs("'\n", stream);
    } else {
      fprintf(stream, "%s=", key);
      if (bytes.len) fwrite(bytes.ptr, 1, bytes.len, stream);
      fputc('\n', stream);
    }
    first = false;
  }
  if (json) fputs(first ? "}\n" : "\n}\n", stream);
  if (ferror(stream)) ok = false;
#ifdef _WIN32
  long end = ftell(stream);
  if (end < 0 || fseek(stream, 0, SEEK_SET) || !(output = malloc((size_t)end + 1))) ok = false;
  else {
    length = fread(output, 1, (size_t)end, stream);
    if (length != (size_t)end) ok = false;
  }
#endif
  if (fclose(stream)) ok = false;
  int rc = 0;
  if (!ok) rc = error(1, "out of memory");
  else if ((length && fwrite(output, 1, length, stdout) != length) || fflush(stdout) == EOF) rc = error(1, "cannot write environment");
  free(output);
  return rc;
}

static int duration(client_t *c, const char *raw) {
  char *copy = format(c, "%s", raw);
  if (!copy) return error(1, "out of memory");
  char *s = trim(copy);
  if (*s == 'P' || !strncmp(s, "-P", 2)) {
    char *q = quote(c, s);
    if (!q) return error(1, "out of memory");
    c->body = format(c, "{\"duration\":%s}", q);
    return 0;
  }
  errno = 0;
  char *suffix;
  long long n = strtoll(s, &suffix, 10);
  bool ms = !strcmp(suffix, "ms");
  int factor = !strcmp(suffix, "m") ? 60 : !strcmp(suffix, "h") ? 3600 : 1;
  if (errno || s == suffix || (*suffix && !ms && factor == 1 && strcmp(suffix, "s"))) {
    size_t len = strlen(s);
    return error(2, "invalid duration \"%s\"%s", raw, len && strchr("smh", s[len-1]) ? "" :
                 "; use e.g. 30s, 5m, 2h, 500ms, or ISO 8601 (PT5M)");
  }
  if (n > LLONG_MAX / factor) n = LLONG_MAX;
  else if (n < LLONG_MIN / factor) n = LLONG_MIN;
  else n *= factor;
  c->body = format(c, "{\"%s\":%lld}", ms ? "millis" : "seconds", n);
  return 0;
}

static int clock_args(client_t *c, const char *action, const char *value, bool backwards) {
  c->method = "GET";
  c->path = "/v1/sessions/default";
  if (!action || !strcmp(action, "get")) return 0;
  c->method = "POST";
  if (!strcmp(action, "freeze") || !strcmp(action, "resume")) c->body = "{}";
  else if (!strcmp(action, "advance")) {
    if (!value) return error(2, "clock advance needs a duration (e.g. 5m, 30s, PT5M)");
    int rc = duration(c, value);
    if (rc) return rc;
  } else if (!strcmp(action, "set")) {
    if (!value) return error(2, "clock set needs an ISO-8601 instant");
    char *q = quote(c, value);
    if (!q) return error(1, "out of memory");
    c->body = format(c, "{\"allowBackwards\":%s,\"instant\":%s}", backwards ? "true" : "false", q);
  } else return error(2, "unknown clock action \"%s\" (expected get, advance, freeze, resume, or set)", action);
  c->path = format(c, "/v1/sessions/default/clock:%s", action);
  return c->body && c->path ? 0 : error(1, "out of memory");
}

static int check_destination(const char *path) {
  int fd = femu_cli_open_export_directory(path);
  if (fd < 0 && errno == EACCES) return error(1, "export namespace ancestor is untrusted or writable by other users");
  if (fd < 0 && errno == ENOTDIR) return error(1, "the export parent is not a directory");
  if (fd < 0 && errno == ELOOP) return error(1, "cannot follow export symlink");
  if (fd < 0) return errno == ENOENT ? 0 : error(1, "cannot inspect %s: %s", path, strerror(errno));
  DIR *dir = fdopendir(fd);
  if (!dir) {
    close(fd);
    return error(1, "cannot inspect %s", path);
  }
  struct stat st;
  bool manifest = !fstatat(fd, "firebase-export-metadata.json", &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode);
  bool empty = true;
  struct dirent *entry;
  errno = 0;
  while ((entry = readdir(dir))) {
    if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
      empty = false;
      break;
    }
  }
  int failed = errno;
  closedir(dir);
  if (failed) return error(1, "cannot inspect %s", path);
  if (empty || manifest) return 0;
  return error(1, "%s is not empty and holds no firebase-export-metadata.json, so it is not an export directory; choose an empty or dedicated directory", path);
}

static int export_result(client_t *c, const char *destination) {
  femu_json_val_t doc = {0};
  bool parsed = femu_json_parse(femu_slice_from_bytes((uint8_t *)c->response, c->length), &c->arena, &doc) == FEMU_JSON_OK;
  if (c->status != 200) {
    char *message = parsed ? string(c, field(&doc, "message")) : NULL;
    return error(1, "export failed: %s", message ? message : c->response);
  }
  const femu_json_val_t *warnings = parsed ? field(&doc, "warnings") : NULL;
  if (warnings && warnings->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0; i < warnings->u.array_val.count; ++i) {
      char *warning = string(c, &warnings->u.array_val.items[i]);
      if (warning) fprintf(stderr, "warning: %s\n", warning);
    }
  }
  printf("exported %s to %s\n", c->project, destination);
  return 0;
}

static int run(client_t *c, int argc, char **argv) {
  bool env = !strcmp(argv[1], "env"), clock = !strcmp(argv[1], "clock"), ctl = !strcmp(argv[1], "ctl");
  bool exporting = !env && !clock && !ctl;
  bool json = false, shell = false, force = false, backwards = false;
  const char *project = NULL, *args[3] = {0};
  int count = 0;
  for (int i = 2; i < argc; ++i) {
    const char *arg = argv[i];
    if (!strcmp(arg, "-P") || !strcmp(arg, "--project")) {
      if (++i == argc) return error(2, "--project needs a value");
      project = argv[i];
    } else if (!strcmp(arg, "--help") || !strcmp(arg, "-h")) {
      printf("usage: fireemu %s [--project <id>] %s\n", argv[1], env ? "[--json | --shell]" :
             ctl ? "<GET|POST|PUT|PATCH|DELETE> <path> [json-body]" :
             clock ? "<get | advance <duration> | freeze | resume | set <iso-instant> [--allow-backwards]>" : "<dir> [--force]");
      return 0;
    } else if (env && !strcmp(arg, "--json")) json = true;
    else if (env && (!strcmp(arg, "--shell") || !strcmp(arg, "--export"))) shell = true;
    else if (clock && !strcmp(arg, "--allow-backwards")) backwards = true;
    else if (exporting && (!strcmp(arg, "-f") || !strcmp(arg, "--force"))) force = true;
    else if (env || (exporting && *arg == '-')) return error(2, "unknown argument %s (run `fireemu %s --help` for the options)", arg, argv[1]);
    else if (exporting && count) return error(2, "emulators:export takes one directory");
    else if (count < 3) args[count++] = arg;
  }
  const char *destination = NULL;
  if (ctl) {
    if (!count) return error(2, "ctl needs an HTTP method (GET, POST, PUT, PATCH, DELETE)");
    char *method = format(c, "%s", args[0]);
    if (!method) return error(1, "out of memory");
    for (char *p = method; *p; ++p) *p = (char)toupper((unsigned char)*p);
    if (strcmp(method, "GET") && strcmp(method, "POST") && strcmp(method, "PUT") &&
        strcmp(method, "PATCH") && strcmp(method, "DELETE")) return error(2, "unsupported HTTP method \"%s\"", method);
    if (!args[1]) return error(2, "ctl needs a Control API path (e.g. /v1/sessions/default)");
    if (*args[1] != '/') return error(2, "ctl path must start with '/'");
    if (!safe_text(args[1])) return error(2, "invalid ctl path");
    c->method = method;
    c->path = args[1];
    c->body = args[2];
  } else if (exporting) {
    if (!count) return error(2, "emulators:export needs a directory");
    if (!*args[0]) return error(1, "%scannot make an empty path absolute", force ? ": " : "");
    if (!force && check_destination(args[0])) return 1;
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) return error(1, "cannot determine working directory");
    destination = args[0];
    if (*destination != '/') {
      while (!strncmp(destination, "./", 2)) destination += 2;
      destination = format(c, "%s/%s", cwd, destination);
    }
    char *q = destination ? quote(c, destination) : NULL;
    c->method = "POST";
    c->path = "/_admin/export";
    if (!q || !(c->body = format(c, "{\"initiatedBy\":\"emulators:export\",\"path\":%s}", q)))
      return error(1, "out of memory");
  }
  if (resolve(c, project)) return 1;
  if (env) return environment(c, json, shell);
  const char *url = exporting ? hub_origin(c) : origin_url(c, string(c, field(&c->locator, "fireemuControlUrl")));
  if (!url) return error(1, "missing or invalid loopback origin for %s", exporting ? "Hub" : "fireemuControlUrl");
  char *token = string(c, field(&c->locator, "fireemuControlToken"));
  if (!safe_text(token)) return error(1, "the running suite locator carries no control token");
  if (clock) {
    int rc = clock_args(c, args[0], args[1], backwards);
    if (rc) return rc;
  }
  const char *req_err = NULL;
  int result = request(c, url, token, &req_err);
  if (result == 1) return error(1, "request to %s timed out; completion was not confirmed", url);
  if (result) return error(1, "request to %s failed: %s", url, req_err);
  if (exporting) return export_result(c, destination);
  char *response = trim(c->response);
  if (c->status < 200 || c->status >= 300)
    return error(1, "control API %s %s returned HTTP %ld: %s", c->method, c->path, c->status, response);
  puts(response);
  return 0;
}

int femu_cli_hub_clients(int argc, char **argv) {
  client_t c = {0};
  if (!femu_arena_init(&c.arena, 65536)) return error(1, "out of memory");
  int code = run(&c, argc, argv);
  femu_arena_destroy(&c.arena);
  return code;
}
