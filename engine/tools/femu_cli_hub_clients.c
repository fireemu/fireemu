#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "femu_cli_hub_clients.h"
#include "femu_cli_hub_rules.h"
#include "femu_cli_loopback.h"
#include "femu_cli_doctor_rules.h"
#include "femu_cli_boundary_rules.h"
#include "femu_cli_http_rules.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"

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
#include "femu_config_show.h"
#include "femu_firebase_json.h"
#include "femu_cli_inspection.h"
#include "femu_cli_ops_json.h"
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
  uint64_t limit_ms; /* For a whole request. */
} client_t;

#define DIAGNOSTICS_PATH "/v1/sessions/default/diagnostics/bundle"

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

static char *string(client_t *c, const femu_json_val_t *v) {
  if (!v || v->kind != FEMU_JSON_STRING) return NULL;
  femu_slice_t s = v->u.str_val;
  if (s.len && femu_svc_find(s.ptr, 0, s.len, 0U) != s.len) return NULL;
  return format(c, "%.*s", (int)s.len, s.len ? (const char *)s.ptr : "");
}

static char *quote(client_t *c, const char *s) {
  femu_json_val_t v = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(s)};
  femu_slice_t out;
  if (femu_json_write(&v, &c->arena, &out) != FEMU_JSON_OK) return NULL;
  return format(c, "%.*s", (int)out.len, (const char *)out.ptr);
}

static int open_candidate(const char *path, struct stat *st) {
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
  if (fd >= 0 && (fstat(fd, st) || !S_ISREG(st->st_mode))) {
    close(fd);
    return -1;
  }
  return fd;
}

static int skip_config(client_t *c, int fd, const char *path, const struct stat *st, uint32_t trust) {
  close(fd);
  const char *reason = trust == FEMU_HUB_FOREIGN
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
  while (!stat(dir, &st) && S_ISDIR(st.st_mode) &&
         femu_hub_config_trust(working, !working && st.st_uid == geteuid(), st.st_uid == 0, (st.st_mode & S_IWOTH) != 0) == FEMU_HUB_TRUSTED) {
    if (working) {
      int toml = open_candidate("fireemu.toml", &st);
      int json = open_candidate("fireemu.json", &json_st);
      uint32_t choice = femu_hub_config_choice(toml >= 0, json >= 0);
      if (choice == FEMU_HUB_CONFLICT) {
        close(toml);
        close(json);
        return -2;
      }
      if (choice != FEMU_HUB_FIREBASE) {
        int fd = choice == FEMU_HUB_TOML ? toml : json;
        const struct stat *info = choice == FEMU_HUB_TOML ? &st : &json_st;
        const char *name = choice == FEMU_HUB_TOML ? "fireemu.toml" : "fireemu.json";
        uint32_t trust = femu_hub_config_trust(false, info->st_uid == geteuid(), info->st_uid == 0, (info->st_mode & S_IWOTH) != 0);
        if (trust != FEMU_HUB_TRUSTED) return skip_config(c, fd, name, info, trust);
        *config = name;
        return fd;
      }
    }
    char *candidate = format(c, "%s/firebase.json", dir);
    if (!candidate) return -3;
    int fd = open_candidate(candidate, &st);
    if (fd >= 0) {
      uint32_t trust = femu_hub_config_trust(false, st.st_uid == geteuid(), st.st_uid == 0, (st.st_mode & S_IWOTH) != 0);
      if (trust != FEMU_HUB_TRUSTED) return skip_config(c, fd, working ? "firebase.json" : candidate, &st, trust);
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
  if (ok && cfg->firebase_json[0] && femu_linked_firebase_trusted(cfg->firebase_json)) firebase = cfg->firebase_json;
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
  if (fb) free(fb->databases);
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
    uint32_t origin = femu_hub_project_source(requested != NULL, requested && !strcmp(requested, c->project),
                                               !strcmp(c->project, "demo-app"), config != NULL);
    const char *source = "default";
    if (origin == FEMU_HUB_FLAG) source = "--project";
    if (origin == FEMU_HUB_ALIAS) source = format(c, "alias \"%s\" in ./.firebaserc", requested);
    if (origin == FEMU_HUB_DAEMON) source = "daemon.authProject";
    if (origin == FEMU_HUB_RC) source = "default in ./.firebaserc";
    if (!note) return error(1, "out of memory");
    return error(1, "no running fireemu suite for %s (%s; config: %s) was found: %s does not exist. Start one with `fireemu up --project %s`, or name the project with --project.",
                 c->project, source ? source : "default", note, path, c->project);
  }
  struct stat st;
  bool regular = !fstat(fd, &st) && S_ISREG(st.st_mode);
  uint32_t policy = femu_hub_locator_policy(regular, regular && st.st_uid == geteuid(), regular && (st.st_mode & 022),
                                             regular ? st.st_size : 0);
  const char *why = NULL;
  if (policy == FEMU_HUB_NOT_FILE) why = "is not a regular file";
  if (policy == FEMU_HUB_OWNER) why = "belongs to another user";
  if (policy == FEMU_HUB_PERMISSIONS) why = "is writable by another user";
  if (policy == FEMU_HUB_OVERSIZE) why = "is larger than a locator document";
  uint8_t *data = femu_arena_alloc(&c->arena, 65537);
  if (!data) why = "out of memory";
  size_t n = 0;
  while (!why && n < 65537) {
    ssize_t count = read(fd, data + n, 65537 - n);
    uint32_t action = femu_cli_read_result(count, count < 0 && errno == EINTR);
    if (action == FEMU_CLI_READ_AGAIN) continue;
    if (action == FEMU_CLI_READ_ERROR) why = strerror(errno);
    if (action != FEMU_CLI_PAYLOAD) break;
    n += (size_t)count;
  }
  close(fd);
  if (n > 65536) why = "is larger than a locator document";
  if (why) return error(1, "%s: %s", path, why);
  if (femu_json_parse(femu_slice_from_bytes(data, n), &c->arena, &c->locator) != FEMU_JSON_OK)
    return error(1, "%s does not parse", path);
  return 0;
}

static char *origin_url(client_t *c, char *origin) {
  if (!origin || strncmp(origin, "http://", 7)) return NULL;
  char *host = origin + 7;
  host[strcspn(host, "/")] = 0;
  char *port = strrchr(host, ':');
  if (!port) return NULL;
  *port++ = 0;
  if (femu_cli_origin_kind(!strcmp(host, "localhost"), !strcmp(host, "127.0.0.1"), !strcmp(host, "[::1]")) == FEMU_CLI_REMOTE) return NULL;
  uint64_t parsed;
  if (!femu_svc_decimal_bounded((const uint8_t *)port, 0, strlen(port), 65535U, &parsed)) return NULL;
  return format(c, "http://%s:%s/", host, port);
}

static uint64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0U;
  return (uint64_t)ts.tv_sec * 1000U + (uint64_t)(ts.tv_nsec / 1000000L);
}

static bool poll_fd_until(int fd, short events, uint64_t deadline_ms, bool *timed_out) {
  for (;;) {
    uint32_t timeout = femu_hub_poll_delay(monotonic_ms(), deadline_ms);
    if (!timeout) {
      *timed_out = true;
      return false;
    }
    struct pollfd pfd = {.fd = fd, .events = events};
    int r = poll(&pfd, 1, (int)timeout);
    uint32_t action = femu_cli_poll_result(r, r < 0 && errno == EINTR);
    if (action != FEMU_CLI_POLL_AGAIN) return action == FEMU_CLI_READY;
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
    if (!femu_hub_host_fits(end != NULL, true, end && end[1] == ':', end ? (size_t)(end - (p + 1)) : 0, sizeof(host))) {
      *err_msg = "invalid IPv6 host";
      return -1;
    }
    memcpy(host, p + 1, (size_t)(end - (p + 1)));
    host[end - (p + 1)] = '\0';
    p = end + 2;
  } else {
    const char *colon = strchr(p, ':');
    if (!femu_hub_host_fits(colon != NULL, false, false, colon ? (size_t)(colon - p) : 0, sizeof(host))) {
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
    if (!sockaddr_is_loopback(ai->ai_addr, ai->ai_addrlen, false)) continue;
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
    uint32_t connection = femu_cli_connect_result(rc, rc != 0 && errno == EINPROGRESS);
    if (connection == FEMU_CLI_CONNECTED) {
      fd = s;
      break;
    }
    if (connection == FEMU_CLI_CONNECT_WAIT) {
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
    size_t nl = femu_svc_find((const uint8_t *)src, pos, len, '\n');
    if (nl == len) return false;
    size_t line_len = nl - pos;
    char hex[32];
    size_t hlen = femu_hub_chunk_token((const uint8_t *)src + pos, line_len);
    memcpy(hex, src + pos, hlen);
    hex[hlen] = '\0';
    if (hlen == 0) return false;
    char *endp = NULL;
    unsigned long chunk = strtoul(hex, &endp, 16);
    if (endp == hex || *endp != '\0') return false;
    pos = nl + 1U;
    if (chunk == 0UL) {
      c->response[c->length] = '\0';
      return true;
    }
    size_t end;
    if (!femu_hub_chunk_end(pos, len, (size_t)chunk, femu_hub_response_fits(c->length, chunk), &end)) return false;
    memcpy(c->response + c->length, src + pos, (size_t)chunk);
    c->length += (size_t)chunk;
    pos = femu_hub_chunk_next((const uint8_t *)src, len, end);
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
  uint64_t total_deadline = now + c->limit_ms;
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
    size_t room = femu_hub_read_room(raw_cap, raw_len);
    if (!room) {
      free(raw);
      close(fd);
      *err_msg = "response exceeds limit";
      return 2;
    }
    ssize_t r = recv(fd, raw + raw_len, room, 0);
    uint32_t action = femu_cli_read_result(r, r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK));
    if (action == FEMU_CLI_READ_AGAIN) continue;
    if (action == FEMU_CLI_READ_ERROR) {
      free(raw);
      close(fd);
      *err_msg = strerror(errno);
      return 2;
    }
    if (action == FEMU_CLI_EOF) break;
    raw_len += (size_t)r;
  }
  close(fd);
  raw[raw_len] = '\0';

  const uint8_t *text = (const uint8_t *)raw;
  size_t sep = femu_cli_http_separator(text, 0, raw_len, true);
  size_t resp_body_len;
  if (!femu_cli_body_extent(sep < raw_len && raw[sep] != 0, sep, raw_len, &resp_body_len)) {
    free(raw);
    *err_msg = "malformed HTTP response";
    return 2;
  }
  size_t space = femu_svc_find(text, 0, sep, ' ');
  if (space == sep) {
    free(raw);
    *err_msg = "malformed HTTP status line";
    return 2;
  }
  c->status = strtol(raw + space + 1U, NULL, 10);
  bool chunked = false;
  bool has_content_length = false;
  size_t content_length = 0U;
  for (size_t h = 0; h < sep;) {
    size_t eol = femu_cli_http_separator(text, h, raw_len, false);
    if (eol > sep) break;
    size_t length = eol - h;
    const uint8_t *line = text + h;
    if (length >= 18U && femu_svc_ieq(line, 18U, (const uint8_t *)"transfer-encoding:", 18U)) {
      if (femu_cli_chunked_token(line, 18U, length)) chunked = true;
    } else if (length >= 15U && femu_svc_ieq(line, 15U, (const uint8_t *)"content-length:", 15U)) {
      size_t start = femu_svc_blank_end(line, 15U, length);
      size_t end = femu_svc_blank_start(line, start, length);
      if (start == end) {
        free(raw);
        *err_msg = "malformed Content-Length header";
        return 2;
      }
      size_t parsed = 0U;
      for (size_t i = start; i < end; i++) {
        uint64_t next;
        uint32_t step = femu_hub_length_step(parsed, line[i], SIZE_MAX, &next);
        if (step != FEMU_HUB_LENGTH_OK) {
          free(raw);
          *err_msg = step == FEMU_HUB_LENGTH_SYNTAX ? "malformed Content-Length header" : "Content-Length overflow";
          return 2;
        }
        parsed = (size_t)next;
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
  const char *body_ptr = raw + sep + 4U;
  uint32_t action = femu_hub_body_action(chunked, has_content_length, resp_body_len, content_length,
                                         femu_hub_response_fits(0U, resp_body_len));
  bool ok = false;
  if (action == FEMU_HUB_DECHUNK) {
    ok = decode_chunked_body(c, body_ptr, resp_body_len);
  } else if (action == FEMU_HUB_MISMATCH) {
    free(raw);
    *err_msg = "truncated or mismatched HTTP response body";
    return 2;
  } else if (action == FEMU_HUB_COPY) {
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
  "FIREEMU_AUTH_JWKS_URL",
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
  if (femu_hub_environment_action(rc == 0, map && map->kind == FEMU_JSON_OBJECT) == FEMU_HUB_ENV_MISSING)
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
  if (femu_hub_environment_action(true, map && map->kind == FEMU_JSON_OBJECT) == FEMU_HUB_ENV_MISSING)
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
  uint32_t mode = femu_hub_environment_format(json, shell);
  if (mode == FEMU_HUB_PRETTY) fputc('{', stream);
  for (size_t i = 0; i < sizeof(variables)/sizeof(*variables); ++i) {
    const char *key = variables[i];
    const femu_json_val_t *value = field(map, key);
    if (!value || value->kind != FEMU_JSON_STRING) continue;
    femu_slice_t bytes = value->u.str_val;
    if (mode == FEMU_HUB_PRETTY) {
      if (femu_json_write(value, &c->arena, &bytes) != FEMU_JSON_OK) {
        ok = false;
        break;
      }
      fprintf(stream, "%s\n  \"%s\": ", first ? "" : ",", key);
      fwrite(bytes.ptr, 1, bytes.len, stream);
    } else if (mode == FEMU_HUB_SHELL) {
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
  if (mode == FEMU_HUB_PRETTY) fputs(first ? "}\n" : "\n}\n", stream);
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
  size_t written = ok && length ? fwrite(output, 1, length, stdout) : 0U;
  bool flushed = ok && written == length && fflush(stdout) != EOF;
  uint32_t result = femu_hub_output_status(ok, length, written, flushed);
  int rc = 0;
  if (result == FEMU_HUB_BUFFER_FAILED) rc = error(1, "out of memory");
  else if (result == FEMU_HUB_WRITE_FAILED) rc = error(1, "cannot write environment");
  free(output);
  return rc;
}

static int duration(client_t *c, const char *raw) {
  char *copy = format(c, "%s", raw);
  if (!copy) return error(1, "out of memory");
  char *s = copy + femu_cli_trim_in_place((uint8_t *)copy, strlen(copy));
  if (femu_hub_iso_duration((const uint8_t *)s, strlen(s))) {
    char *q = quote(c, s);
    if (!q) return error(1, "out of memory");
    c->body = format(c, "{\"duration\":%s}", q);
    return 0;
  }
  errno = 0;
  char *suffix;
  long long n = strtoll(s, &suffix, 10);
  bool parsed = !errno && s != suffix;
  bool ms = !strcmp(suffix, "ms");
  uint32_t factor = femu_hub_duration_factor(parsed, !*suffix, ms, !strcmp(suffix, "s"), !strcmp(suffix, "m"), !strcmp(suffix, "h"));
  if (!factor) {
    size_t len = strlen(s);
    return error(2, "invalid duration \"%s\"%s", raw, len && strchr("smh", s[len-1]) ? "" :
                 "; use e.g. 30s, 5m, 2h, 500ms, or ISO 8601 (PT5M)");
  }
  _Static_assert(LLONG_MAX == INT64_MAX && LLONG_MIN == INT64_MIN, "CLI duration scale uses signed 64-bit seconds");
  n = femu_hub_duration_amount(n, factor);
  c->body = format(c, "{\"%s\":%lld}", ms ? "millis" : "seconds", n);
  return 0;
}

static int clock_args(client_t *c, const char *action, const char *value, bool backwards) {
  c->method = "GET";
  c->path = "/v1/sessions/default";
  uint32_t operation = femu_hub_clock_action(!action || !strcmp(action, "get"), action && (!strcmp(action, "freeze") || !strcmp(action, "resume")),
                                              action && !strcmp(action, "advance"), action && !strcmp(action, "set"), value != NULL);
  if (operation == FEMU_HUB_GET) return 0;
  c->method = "POST";
  if (operation == FEMU_HUB_NEED_DURATION) return error(2, "clock advance needs a duration (e.g. 5m, 30s, PT5M)");
  if (operation == FEMU_HUB_NEED_INSTANT) return error(2, "clock set needs an ISO-8601 instant");
  if (operation == FEMU_HUB_EMPTY) c->body = "{}";
  else if (operation == FEMU_HUB_ADVANCE) {
    int rc = duration(c, value);
    if (rc) return rc;
  } else if (operation == FEMU_HUB_SET) {
    char *q = quote(c, value);
    if (!q) return error(1, "out of memory");
    c->body = format(c, "{\"allowBackwards\":%s,\"instant\":%s}", backwards ? "true" : "false", q);
  } else return error(2, "unknown clock action \"%s\" (expected get, advance, freeze, resume, or set)", action);
  c->path = format(c, "/v1/sessions/default/clock:%s", action);
  return c->body && c->path ? 0 : error(1, "out of memory");
}

static int check_destination(const char *path) {
  int fd = femu_cli_open_export_directory(path);
  int code = fd < 0 ? errno : 0;
  uint32_t action = femu_hub_destination(fd >= 0, code == EACCES, code == ENOTDIR, code == ELOOP, code == ENOENT);
  if (action == FEMU_HUB_DENIED) return error(1, "export namespace ancestor is untrusted or writable by other users");
  if (action == FEMU_HUB_NON_DIR) return error(1, "the export parent is not a directory");
  if (action == FEMU_HUB_LINK) return error(1, "cannot follow export symlink");
  if (action == FEMU_HUB_ABSENT) return 0;
  if (action == FEMU_HUB_OPEN_ERROR) return error(1, "cannot inspect %s: %s", path, strerror(code));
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
  if (femu_doctor_content(empty, manifest, false) == FEMU_DOCTOR_ACCEPT) return 0;
  return error(1, "%s is not empty and holds no firebase-export-metadata.json, so it is not an export directory; choose an empty or dedicated directory", path);
}

static int export_result(client_t *c, const char *destination) {
  femu_json_val_t doc = {0};
  bool parsed = femu_json_parse(femu_slice_from_bytes((uint8_t *)c->response, c->length), &c->arena, &doc) == FEMU_JSON_OK;
  if (!femu_hub_status_ok(true, c->status)) {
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

/* `ctl diagnose`, or `ctl <method> <path> [json-body]`. */
static int ctl_args(client_t *c, int count, const char **args) {
  if (!count) return error(2, "ctl needs an HTTP method (GET, POST, PUT, PATCH, DELETE) or diagnose");
  c->method = "GET";
  c->path = DIAGNOSTICS_PATH;
  if (!strcmp(args[0], "diagnose")) return count == 1 ? 0 : error(2, "ctl diagnose takes no argument");
  char *method = format(c, "%s", args[0]);
  if (!method) return error(1, "out of memory");
  for (char *p = method; *p; ++p) *p = (char)toupper((unsigned char)*p);
  bool supported = !strcmp(method, "GET") || !strcmp(method, "POST") || !strcmp(method, "PUT") ||
                   !strcmp(method, "PATCH") || !strcmp(method, "DELETE");
  bool slash = args[1] && *args[1] == '/';
  bool safe = supported && slash && femu_hub_safe_text((const uint8_t *)args[1], strlen(args[1]));
  uint32_t action = femu_hub_control_request(supported, args[1] != NULL, slash, safe);
  if (action == FEMU_HUB_BAD_METHOD) return error(2, "unsupported HTTP method \"%s\"", method);
  if (action == FEMU_HUB_NO_PATH) return error(2, "ctl needs a Control API path (e.g. /v1/sessions/default)");
  if (action == FEMU_HUB_NO_SLASH) return error(2, "ctl path must start with '/'");
  if (action == FEMU_HUB_UNSAFE) return error(2, "invalid ctl path");
  c->method = method;
  c->path = args[1];
  c->body = args[2];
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
             ctl ? "<diagnose | <GET|POST|PUT|PATCH|DELETE> <path> [json-body]>" :
             clock ? "<get | advance <duration> | freeze | resume | set <iso-instant> [--allow-backwards]>" : "<dir> [--force]");
      return 0;
    } else if (env && !strcmp(arg, "--json")) json = true;
    else if (env && (!strcmp(arg, "--shell") || !strcmp(arg, "--export"))) shell = true;
    else if (clock && !strcmp(arg, "--allow-backwards")) backwards = true;
    else if (exporting && (!strcmp(arg, "-f") || !strcmp(arg, "--force"))) force = true;
    else {
      uint32_t action = femu_hub_argument(env, exporting, *arg == '-', (uint32_t)count);
      if (action == FEMU_HUB_BAD_ARG) return error(2, "unknown argument %s (run `fireemu %s --help` for the options)", arg, argv[1]);
      if (action == FEMU_HUB_EXTRA_DIR) return error(2, "emulators:export takes one directory");
      if (action == FEMU_HUB_KEEP_ARG) args[count++] = arg;
    }
  }
  const char *destination = NULL;
  if (ctl) {
    int rc = ctl_args(c, count, args);
    if (rc) return rc;
  } else if (exporting) {
    if (!count) return error(2, "emulators:export needs a directory");
    if (!*args[0]) return error(1, "%scannot make an empty path absolute", force ? ": " : "");
    if (!force && check_destination(args[0])) return 1;
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) return error(1, "cannot determine working directory");
    destination = args[0];
    if (*destination != '/') {
      destination += femu_cli_skip_current((const uint8_t *)destination, strlen(destination));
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
  if (!token || !femu_hub_safe_text((const uint8_t *)token, strlen(token))) return error(1, "the running suite locator carries no control token");
  if (clock) {
    int rc = clock_args(c, args[0], args[1], backwards);
    if (rc) return rc;
  }
  const char *req_err = NULL;
  int result = request(c, url, token, &req_err);
  if (result == 1) return error(1, "request to %s timed out; completion was not confirmed", url);
  if (result) return error(1, "request to %s failed: %s", url, req_err);
  if (exporting) return export_result(c, destination);
  char *response = c->response + femu_cli_trim_in_place((uint8_t *)c->response, strlen(c->response));
  if (!femu_hub_status_ok(false, c->status))
    return error(1, "control API %s %s returned HTTP %ld: %s", c->method, c->path, c->status, response);
  puts(response);
  bool advanced = clock ? args[0] && !strcmp(args[0], "advance") : !strcmp(c->method, "POST") && strstr(c->path, "/clock:advance");
  const femu_json_val_t *date = field(&c->locator, "fireemuFunctionsClockDate");
  if (advanced && date && date->kind == FEMU_JSON_STRING && femu_slice_eq(date->u.str_val, femu_slice_from_cstr("real"))) {
    /* Standard output stays the Control API's JSON. */
    fflush(stdout);
    fputs(FEMU_FUNCTIONS_CLOCK_NOTE "\n", stderr);
  }
  return 0;
}

/* Replaces `path` by a file only its owner can read, or leaves it as it is. NULL, or why it failed. */
static const char *replace_private(const char *path, const char *data, size_t len) {
  struct stat st;
  bool exists = lstat(path, &st) == 0;
  uint32_t target = cli_schema_target(exists, !exists && errno == ENOENT, exists && S_ISREG(st.st_mode), exists && S_ISLNK(st.st_mode));
  if (target == CLI_SCHEMA_STAT_ERROR) return strerror(errno);
  if (target != CLI_SCHEMA_CREATE && target != CLI_SCHEMA_REPLACE) return "it exists and is not a regular file";
  char tmp[PATH_MAX];
  int n = snprintf(tmp, sizeof(tmp), "%s.%ld.tmp", path, (long)getpid());
  if (n < 0 || (size_t)n >= sizeof(tmp)) return strerror(ENAMETOOLONG);
  int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
  if (fd < 0) return strerror(errno);
  int failed = 0;
  for (size_t pos = 0; pos < len && !failed;) {
    ssize_t wrote = write(fd, data + pos, len - pos);
    size_t next;
    uint32_t status = cli_schema_progress(pos, len, wrote < 0 ? 0U : (size_t)wrote, wrote < 0, wrote < 0 && errno == EINTR, &next);
    if (status == CLI_WRITE_ERROR) failed = wrote < 0 ? errno : EIO;
    if (status == CLI_WRITE_PROGRESS) pos = next;
  }
  if (!failed && fsync(fd) != 0) failed = errno;
  if (close(fd) != 0 && !failed) failed = errno;
  if (!failed && rename(tmp, path) != 0) failed = errno;
  if (!failed) return NULL;
  unlink(tmp);
  return strerror(failed);
}

void femu_cli_write_diagnostics(const char *path) {
  client_t c = {.method = "GET", .path = DIAGNOSTICS_PATH, .limit_ms = 15000U};
  const char *why = "out of memory";
  if (femu_arena_init(&c.arena, 65536)) {
    int result = request(&c, getenv("FIREEMU_CONTROL_URL"), getenv("FIREEMU_CONTROL_TOKEN"), &why);
    if (!result && !femu_hub_status_ok(false, c.status)) why = "the control API refused the request";
    else if (!result) why = replace_private(path, c.response, c.length);
  }
  if (why) error(0, "cannot write the diagnostic bundle to %s: %s", path, why);
  else fprintf(stderr, "note: diagnostic bundle written to %s\n", path);
  femu_arena_destroy(&c.arena);
}

int femu_cli_hub_clients(int argc, char **argv) {
  client_t c = {.limit_ms = 120000U};
  if (!femu_arena_init(&c.arena, 65536)) return error(1, "out of memory");
  int code = run(&c, argc, argv);
  femu_arena_destroy(&c.arena);
  return code;
}
