#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "pal.h"
#include <stdbool.h>
#include <stdint.h>

#define LOG_CONTROL(c) ((c) <= 31 || ((c) >= 127 && (c) <= 159) || (c) == 1564 || (c) == 8206 || (c) == 8207 || ((c) >= 8234 && (c) <= 8238) || ((c) >= 8294 && (c) <= 8297))
static inline bool log_control(uint32_t c)
  _ensures(return == LOG_CONTROL(c))
{
  return c < 32U || (c > 126U && c < 160U) || c == 0x061cU ||
         (c >= 0x200eU && c <= 0x200fU) || (c >= 0x202aU && c <= 0x202eU) ||
         (c >= 0x2066U && c <= 0x2069U);
}

#include <stddef.h>

/* A snapshot and the live cursor refer to the same publication sequence. */
static inline uint64_t log_first(uint64_t end, uint64_t capacity)
  _ensures(return <= end)
  _ensures(end - return <= capacity)
  _ensures(end <= capacity ==> return == 0)
  _ensures(end > capacity ==> end - return == capacity)
{
  return end > capacity ? end - capacity : 0ULL;
}

#if !defined(C2PULSE) && !defined(FEMU_LOG_KERNELS_ONLY)
#include "femu_logging_emulator.h"
#include "femu_event_loop.h"
#include "femu_ws.h"
#include "femu_crypto.h"
#ifdef _WIN32
#define send femu_win_send
#else
#include <arpa/inet.h>
#endif
#include <ctype.h>
#include <errno.h>
#ifndef _WIN32
#include <poll.h>
#endif
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#ifndef _WIN32
#include <sys/socket.h>
#endif
#include <time.h>
#include <unistd.h>

static femu_slice_t clean(femu_arena_t *a, femu_slice_t s) {
  if (!s.len) return s;
  uint8_t *out = femu_arena_alloc(a, s.len);
  if (!out) return (femu_slice_t){0};
  size_t n = 0;
  bool escape = false, csi = false;
  for (size_t i = 0; i < s.len;) {
    size_t start = i;
    uint32_t c = s.ptr[i++];
    if (c >= 192) {
      unsigned rest = c < 224 ? 1 : c < 240 ? 2 : 3;
      c &= 63U >> rest;
      while (rest-- && i < s.len) c = (c << 6) | (s.ptr[i++] & 63U);
    }
    if (escape) {
      escape = false;
      csi = c == '[';
    } else if (csi) {
      if (c >= 64 && c <= 126) csi = false;
    } else if (c == 27) {
      escape = true;
    } else if (!log_control(c)) {
      memcpy(out + n, s.ptr + start, i - start);
      n += i - start;
    }
  }
  return femu_slice_from_bytes(out, n);
}

typedef femu_json_val_t value_t;
typedef femu_json_member_t member_t;
static int compare_keys(const void *a, const void *b) {
  return femu_slice_cmp(((const member_t *)a)->key, ((const member_t *)b)->key);
}

static bool sanitize(femu_arena_t *a, const value_t *src, value_t *dst) {
  *dst = *src;
  if (src->kind == FEMU_JSON_STRING) {
    dst->u.str_val = clean(a, src->u.str_val);
    return !src->u.str_val.len || dst->u.str_val.ptr;
  }
  if (src->kind == FEMU_JSON_ARRAY) {
    size_t n = src->u.array_val.count;
    value_t *items = femu_arena_alloc(a, n * sizeof(*items));
    if (n && !items) return false;
    for (size_t i = 0; i < n; i++)
      if (!sanitize(a, src->u.array_val.items + i, items + i)) return false;
    dst->u.array_val.items = items;
  }
  if (src->kind != FEMU_JSON_OBJECT) return true;
  size_t n = src->u.object_val.count, used = 0;
  member_t *members = femu_arena_alloc(a, (n + 1) * sizeof(*members));
  if (!members) return false;
  for (unsigned pass = 0; pass < 2; pass++) {
    for (size_t i = 0; i < n; i++) {
      member_t m = src->u.object_val.members[i];
      femu_slice_t base = clean(a, m.key);
      if (m.key.len && !base.ptr) return false;
      if ((base.len != m.key.len) != (pass != 0)) continue;
      femu_slice_t key = base;
      if (pass) {
        char *buf = NULL;
        for (size_t suffix = 1;; suffix++) {
          size_t j = 0;
          while (j < used && !femu_slice_eq(members[j].key, key)) j++;
          if (j == used) break;
          if (!buf) {
            buf = femu_arena_alloc(a, base.len + 48);
            if (!buf) return false;
            memcpy(buf, base.ptr, base.len);
          }
          snprintf(buf + base.len, 48, " [sanitized %zu]", suffix);
          key = femu_slice_from_cstr(buf);
        }
      }
      value_t *v = femu_arena_alloc(a, sizeof(*v));
      if (!v || !sanitize(a, m.value, v)) return false;
      members[used++] = (member_t){key, v};
    }
  }
  qsort(members, used, sizeof(*members), compare_keys);
  dst->u.object_val.members = members;
  return true;
}

#define FIELD(k,v) {femu_slice_from_cstr(k), &(v)}
static value_t string_value(const char *s) {
  return (value_t){.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(s ? s : "")};
}
static value_t object(member_t *m, size_t n) {
  return (value_t){.kind = FEMU_JSON_OBJECT, .u.object_val = {m, n}};
}

/* Object fields from the runner are already merged. For an array of transport splats, later fields win. */
static bool merge_splats(femu_arena_t *a, const value_t *array, value_t *result) {
  size_t count = 0;
  for (size_t i = 0; i < array->u.array_val.count; i++) {
    const value_t *v = array->u.array_val.items + i;
    if (v->kind != FEMU_JSON_OBJECT) continue;
    if (v->u.object_val.count > SIZE_MAX / sizeof(member_t) - count) return false;
    count += v->u.object_val.count;
  }
  member_t *merged = femu_arena_alloc(a, count * sizeof(*merged));
  if (count && !merged) return false;
  size_t used = 0;
  for (size_t i = 0; i < array->u.array_val.count; i++) {
    const value_t *v = array->u.array_val.items + i;
    if (v->kind != FEMU_JSON_OBJECT) continue;
    for (size_t j = 0; j < v->u.object_val.count; j++) {
      member_t m = v->u.object_val.members[j];
      size_t k = 0;
      while (k < used && !femu_slice_eq(merged[k].key, m.key)) k++;
      merged[k] = m;
      if (k == used) used++;
    }
  }
  if (used) qsort(merged, used, sizeof(*merged), compare_keys);
  *result = object(merged, used);
  return true;
}

static char *bundle(femu_arena_t *a, const femu_log_input_t *in) {
  value_t empty = object(NULL, 0), data;
  const value_t *source = in->fields;
  const value_t *override = NULL;
  if (source && source->kind == FEMU_JSON_ARRAY) {
    if (!merge_splats(a, source, &empty)) return NULL;
    source = &empty;
    override = femu_json_object_get(source, femu_slice_from_cstr("metadata"));
  }
  if (!sanitize(a, source && source->kind == FEMU_JSON_OBJECT ? source : &empty, &data)) return NULL;
  value_t em = string_value(in->emulator), fn = string_value(in->function), type = string_value("USER");
  member_t e[] = {FIELD("name", em)}, f[] = {FIELD("name", fn)}, meta[4];
  value_t emulator = object(e, 1), function = object(f, 1), metadata;
  size_t n = 0;
  if (in->emulator) meta[n++] = (member_t)FIELD("emulator", emulator);
  if (in->function) meta[n++] = (member_t)FIELD("function", function);
  if (in->user) meta[n++] = (member_t)FIELD("type", type);
  if (n) {
    member_t *m = (member_t *)data.u.object_val.members;
    size_t i = 0;
    while (i < data.u.object_val.count && !femu_slice_eq(m[i].key, femu_slice_from_cstr("metadata"))) i++;
    if (i < data.u.object_val.count) meta[n++] = (member_t){femu_slice_from_cstr("user"), m[i].value};
    else data.u.object_val.count++;
    metadata = object(meta, n);
    m[i] = (member_t)FIELD("metadata", metadata);
    qsort(m, data.u.object_val.count, sizeof(*m), compare_keys);
  }
  femu_slice_t severity = femu_slice_from_cstr(in->level), message = in->message;
  if (override && override->kind == FEMU_JSON_OBJECT) {
    const value_t *l = femu_json_object_get(override, femu_slice_from_cstr("level"));
    const value_t *m = femu_json_object_get(override, femu_slice_from_cstr("message"));
    if (l && l->kind == FEMU_JSON_STRING) severity = l->u.str_val;
    if (m && m->kind == FEMU_JSON_STRING) message = m->u.str_val;
  }
  size_t len = severity.len;
  char *lower = femu_arena_alloc(a, len + 1);
  if (!lower) return NULL;
  for (size_t i = 0; i < len; i++) lower[i] = (char)tolower(severity.ptr[i]);
  lower[len] = 0;
  value_t level = string_value(lower), time = {.kind = FEMU_JSON_INT64, .u.int64_val = in->timestamp};
  value_t msg = {.kind = FEMU_JSON_STRING, .u.str_val = clean(a, message)};
  if (message.len && !msg.u.str_val.ptr) return NULL;
  member_t fields[] = {FIELD("data", data), FIELD("level", level), FIELD("message", msg), FIELD("timestamp", time)};
  value_t root = object(fields, 4);
  femu_slice_t json;
  if (femu_json_write(&root, a, &json) != FEMU_JSON_OK) return NULL;
  return strndup((const char *)json.ptr, json.len);
}

char *femu_log_bundle(const femu_log_input_t *in) {
  femu_arena_t a;
  if (!femu_arena_init(&a, 1024)) return NULL;
  char *result = bundle(&a, in);
  femu_arena_destroy(&a);
  return result;
}

#define LIVE_CAP 4096U
/* History snapshots share immutable frames with the broadcast ring. No socket write holds the bus lock. */
typedef struct {
  atomic_size_t refs;
  char *text;
} log_entry_t;

static log_entry_t *retain_entry(log_entry_t *entry) {
  atomic_fetch_add(&entry->refs, 1);
  return entry;
}

static void release_entry(log_entry_t *entry) {
  if (entry && atomic_fetch_sub(&entry->refs, 1) == 1) {
    free(entry->text);
    free(entry);
  }
}

struct femu_log_bus {
  pthread_mutex_t lock;
  pthread_cond_t drained;
  atomic_bool stop;
  pthread_t thread;
  int listener;
  unsigned clients;
  size_t subscribers;
  uint64_t first, seq;
  log_entry_t *ring[LIVE_CAP];
};

struct femu_log_subscription {
  femu_log_bus_t *bus;
  uint64_t cursor;
  size_t pos, count;
  log_entry_t *history[FEMU_LOG_HISTORY_CAP];
};

femu_log_bus_t *femu_log_create(void) {
  femu_log_bus_t *b = calloc(1, sizeof(*b));
  if (!b) return NULL;
  b->listener = -1;
  atomic_init(&b->stop, false);
  if (pthread_mutex_init(&b->lock, NULL)) { free(b); return NULL; }
  if (pthread_cond_init(&b->drained, NULL)) {
    pthread_mutex_destroy(&b->lock);
    free(b);
    return NULL;
  }
  return b;
}

/* Under lock, drop only the ring references. Snapshots own separate references. */
static void trim_history(femu_log_bus_t *b) {
  uint64_t first = log_first(b->seq, FEMU_LOG_HISTORY_CAP);
  while (b->first < first) {
    size_t slot = b->first++ % LIVE_CAP;
    release_entry(b->ring[slot]);
    b->ring[slot] = NULL;
  }
}

void femu_log_publish(femu_log_bus_t *b, const femu_log_input_t *in) {
  if (!b) return;
  char *json = femu_log_bundle(in);
  if (!json) return;
  log_entry_t *entry = malloc(sizeof(*entry));
  if (!entry) { free(json); return; }
  atomic_init(&entry->refs, 1);
  entry->text = json;
  pthread_mutex_lock(&b->lock);
  size_t slot = b->seq++ % LIVE_CAP;
  if (b->ring[slot]) {
    release_entry(b->ring[slot]);
    b->first++;
  }
  b->ring[slot] = entry;
  if (!b->subscribers) trim_history(b);
  pthread_mutex_unlock(&b->lock);
}

void femu_log_unsubscribe(femu_log_subscription_t *s) {
  if (!s) return;
  femu_log_bus_t *b = s->bus;
  pthread_mutex_lock(&b->lock);
  if (--b->subscribers == 0) trim_history(b);
  pthread_mutex_unlock(&b->lock);
  while (s->pos < s->count) release_entry(s->history[s->pos++]);
  free(s);
}

femu_log_subscription_t *femu_log_subscribe(femu_log_bus_t *b) {
  femu_log_subscription_t *s = calloc(1, sizeof(*s));
  if (!s) return NULL;
  s->bus = b;
  pthread_mutex_lock(&b->lock);
  b->subscribers++;
  s->cursor = b->seq;
  uint64_t start = log_first(b->seq, FEMU_LOG_HISTORY_CAP);
  for (uint64_t i = start; i < b->seq; i++) {
    s->history[s->count++] = retain_entry(b->ring[i % LIVE_CAP]);
  }
  pthread_mutex_unlock(&b->lock);
  return s;
}

static log_entry_t *next_entry(femu_log_subscription_t *s) {
  if (s->pos < s->count) return s->history[s->pos++];
  femu_log_bus_t *b = s->bus;
  pthread_mutex_lock(&b->lock);
  if (s->cursor < b->first) s->cursor = b->first;
  log_entry_t *entry = s->cursor == b->seq ? NULL : retain_entry(b->ring[s->cursor++ % LIVE_CAP]);
  pthread_mutex_unlock(&b->lock);
  return entry;
}

char *femu_log_next(femu_log_subscription_t *s) {
  log_entry_t *entry = next_entry(s);
  if (!entry) return NULL;
  char *json = strdup(entry->text);
  release_entry(entry);
  return json;
}

static bool local(char *host, bool origin) {
  if (origin) {
    if (!strncasecmp(host, "http://", 7)) host += 7;
    else if (!strncasecmp(host, "https://", 8)) host += 8;
    else return false;
    size_t n = strlen(host);
    if (n && host[n - 1] == '/') host[n - 1] = 0;
  }
  char *port;
  if (*host == '[') {
    port = strchr(++host, ']');
    if (!port) return false;
    *port++ = 0;
    if (*port && *port != ':') return false;
    if (*port) port++;
    else port = NULL;
  } else {
    port = strchr(host, ':');
    if (port) *port++ = 0;
  }
  if (port) {
    if (*port == '+') port++;
    if (!*port || strspn(port, "0123456789") != strlen(port) || strtoul(port, NULL, 10) > 65535) return false;
  }
  struct in_addr v4;
  struct in6_addr v6;
  return !strcasecmp(host, "localhost") ||
         (inet_pton(AF_INET, host, &v4) == 1 && (ntohl(v4.s_addr) >> 24) == 127) ||
         (inet_pton(AF_INET6, host, &v6) == 1 && IN6_IS_ADDR_LOOPBACK(&v6));
}

typedef struct {
  femu_log_bus_t *bus;
  int fd;
} client_t;

static int64_t mono_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static bool send_all(client_t *c, const void *bytes, size_t len) {
  const uint8_t *p = bytes;
  int64_t stalled = -1;
  while (len && !atomic_load(&c->bus->stop)) {
    ssize_t n = send(c->fd, p, len, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      int64_t now = mono_ms();
      if (stalled < 0) stalled = now;
      if (now - stalled >= 1000) return false;
      struct pollfd f = {c->fd, POLLOUT, 0};
      if (poll(&f, 1, 50) >= 0) continue;
    }
    if (n <= 0) return false;
    stalled = -1;
    p += n;
    len -= (size_t)n;
  }
  return !len;
}

static bool refuse(client_t *c, const char *status, const char *reason) {
  char response[384];
  int n = snprintf(response, sizeof(response), "HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s", status, strlen(reason), reason);
  if ((size_t)n < sizeof(response)) (void)send_all(c, response, (size_t)n);
  return false;
}

/* Unlike RTDB, the logging transport bounds the whole head but has no separate 256-byte key limit. */
static bool accept_key(const char *key, char out[29]) {
  if (femu_ws_accept_key(femu_slice_from_cstr(key), out)) return true;
  static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1024)) return false;
  size_t len = strlen(key);
  uint8_t *joined = femu_arena_alloc(&arena, len + sizeof(guid) - 1);
  bool ok = false;
  if (joined) {
    memcpy(joined, key, len);
    memcpy(joined + len, guid, sizeof(guid) - 1);
    uint8_t digest[FEMU_SHA1_DIGEST_BYTES];
    femu_sha1(femu_slice_from_bytes(joined, len + sizeof(guid) - 1), digest);
    femu_slice_t encoded;
    ok = femu_base64_std_encode(femu_slice_from_bytes(digest, sizeof(digest)), &arena, &encoded) == FEMU_CRYPTO_OK && encoded.len == 28;
    if (ok) { memcpy(out, encoded.ptr, 28); out[28] = 0; }
  }
  femu_arena_destroy(&arena);
  return ok;
}

static bool upgrade(client_t *c, char *head, size_t len) {
  if (memchr(head, 0, len)) goto malformed;
  char *line = strstr(head, "\r\n");
  if (!line || strpbrk(head, "\r\n") != line) goto malformed;
  *line = 0;
  char *space = strchr(head, ' ');
  if (!space || !strchr(space + 1, ' ')) goto malformed;
  *space = 0;
  if (strcasecmp(head, "GET")) return refuse(c, "405 Method Not Allowed", "the Logging emulator accepts GET only");
  char *host = NULL, *origin = NULL, *key = NULL;
  bool websocket = false, hosts = false, origins = false;
  for (line += 2; *line;) {
    char *end = strstr(line, "\r\n");
    if (!end || strpbrk(line, "\r\n") != end) goto malformed;
    *end = 0;
    if (!*line) break;
    char *v = strchr(line, ':');
    if (!v || v == line) goto malformed;
    *v++ = 0;
    for (char *p = line; *p; p++)
      if (!isalnum((unsigned char)*p) && !strchr("!#$%&'*+-.^_`|~", *p)) goto malformed;
    while (isspace((unsigned char)*v)) v++;
    char *tail = end;
    while (tail > v && isspace((unsigned char)tail[-1])) *--tail = 0;
    if (!strcasecmp(line, "Host")) { hosts = host != NULL; host = v; }
    if (!strcasecmp(line, "Origin")) { origins = origin != NULL; origin = v; }
    if (!strcasecmp(line, "Upgrade") && !strcasecmp(v, "websocket")) websocket = true;
    if (!strcasecmp(line, "Sec-WebSocket-Key")) key = v;
    line = end + 2;
  }
  if (hosts || (host && !local(host, false))) return refuse(c, "403 Forbidden", "the Logging emulator answers loopback Hosts only");
  if (origins || (origin && !local(origin, true))) return refuse(c, "403 Forbidden", "the Logging emulator answers loopback Origins only");
  if (!websocket) return refuse(c, "400 Bad Request", "expected a WebSocket upgrade");
  if (!key || !*key) return refuse(c, "400 Bad Request", "missing Sec-WebSocket-Key");
  char accept[29], response[256];
  if (!accept_key(key, accept)) goto malformed;
  int n = snprintf(response, sizeof(response), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept);
  return (size_t)n < sizeof(response) && send_all(c, response, (size_t)n);
malformed:
  return refuse(c, "400 Bad Request", "malformed handshake");
}

static bool frame(client_t *c, uint8_t opcode, const void *bytes, size_t n) {
  uint8_t h[10];
  size_t len = femu_ws_encode_header(h, sizeof(h), opcode, n);
  return send_all(c, h, len) && send_all(c, bytes, n);
}

void femu_log_serve(femu_log_bus_t *bus, int socket_fd, uint32_t timeout_ms) {
  client_t client = {bus, socket_fd};
  client_t *c = &client;
  struct pollfd fd = {c->fd, POLLIN, 0};
  char head[8194];
  size_t used = 0;
  int64_t deadline = mono_ms() + timeout_ms;
  while (!atomic_load(&c->bus->stop)) {
    if (mono_ms() >= deadline) {
      refuse(c, "408 Request Timeout", "the handshake was not completed in time");
      return;
    }
    if (poll(&fd, 1, 50) <= 0) continue;
    ssize_t n = recv(c->fd, head + used, sizeof(head) - 1 - used, MSG_PEEK);
    if (n <= 0) return;
    size_t take = 0;
    bool done = false;
    while (take < (size_t)n) {
      take++;
      if (used + take >= 4 && !memcmp(head + used + take - 4, "\r\n\r\n", 4)) { done = true; break; }
    }
    n = recv(c->fd, head + used, take, 0);
    if (n <= 0) return;
    used += (size_t)n;
    if (done && (size_t)n == take) break;
    if (used > 8192) {
      refuse(c, "431 Request Header Fields Too Large", "the handshake head is too large");
      return;
    }
  }
  head[used] = 0;
  if (!upgrade(c, head, used)) return;
  femu_log_subscription_t *s = femu_log_subscribe(c->bus);
  if (!s) return;
  size_t cap = 8192;
  uint8_t *buf = malloc(cap);
  used = 0;
  while (buf && !atomic_load(&c->bus->stop)) {
    log_entry_t *entry = next_entry(s);
    bool pending = entry != NULL;
    if (pending) {
      bool ok = frame(c, 1, entry->text, strlen(entry->text));
      release_entry(entry);
      if (!ok) break;
      if (s->pos < s->count) continue;
    }
    if (poll(&fd, 1, pending ? 0 : 20) <= 0) continue;
    if (used == cap) {
      size_t larger = cap >= 524288 ? 1048590 : cap * 2;
      if (larger <= cap) break;
      uint8_t *next = realloc(buf, larger);
      if (!next) break;
      buf = next;
      cap = larger;
    }
    ssize_t n = recv(c->fd, buf + used, cap - used, 0);
    if (n <= 0) break;
    used += (size_t)n;
    size_t offset = 0;
    while (offset < used) {
      femu_ws_frame_t f;
      /* Logging accepts any masked opcode and interprets only ping and close. Decode lengths and masks as data. */
      uint8_t first = buf[offset];
      buf[offset] = 0x82;
      femu_ws_status_t result = femu_ws_decode_frame(buf + offset, used - offset, 1048576, &f);
      buf[offset] = first;
      f.opcode = first & 15U;
      if (result == FEMU_WS_NEED_MORE) break;
      if (result != FEMU_WS_OK) goto finish;
      if (f.opcode == 8) {
        (void)frame(c, 8, "\003\350", 2);
        goto finish;
      }
      if (f.opcode == 9 && !frame(c, 10, f.payload.ptr, f.payload.len)) goto finish;
      offset += f.consumed;
    }
    used -= offset;
    memmove(buf, buf + offset, used);
  }
finish:
  free(buf);
  femu_log_unsubscribe(s);
}

static void *connection(void *arg) {
  client_t *c = arg;
  femu_log_bus_t *b = c->bus;
  femu_log_serve(b, c->fd, 10000);
  close(c->fd);
  free(c);
  pthread_mutex_lock(&b->lock);
  b->clients--;
  pthread_cond_signal(&b->drained);
  pthread_mutex_unlock(&b->lock);
  return NULL;
}

bool femu_log_dispatch(femu_log_bus_t *b, int sock) {
  client_t *c = malloc(sizeof(*c));
  if (!c) { close(sock); return false; }
  *c = (client_t){b, sock};
  pthread_t t;
  pthread_mutex_lock(&b->lock);
  bool accepted = b->clients < FEMU_LOG_CLIENT_CAP && !pthread_create(&t, NULL, connection, c);
  if (accepted) {
    b->clients++;
    pthread_detach(t);
  }
  pthread_mutex_unlock(&b->lock);
  if (!accepted) {
    free(c);
    close(sock);
  }
  return accepted;
}

static void *accept_loop(void *arg) {
  femu_log_bus_t *b = arg;
  struct pollfd fd = {b->listener, POLLIN, 0};
  while (!atomic_load(&b->stop)) {
    if (poll(&fd, 1, 50) <= 0) continue;
    bool remote;
    int sock = femu_tcp_accept_nonblocking(fd.fd, &remote);
    if (sock < 0) {
      if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) (void)poll(NULL, 0, 50);
      continue;
    }
    if (remote) { close(sock); continue; }
    (void)femu_log_dispatch(b, sock);
  }
  return NULL;
}

bool femu_log_start(femu_log_bus_t *b, int listener) {
  b->listener = listener;
  if (!pthread_create(&b->thread, NULL, accept_loop, b)) return true;
  b->listener = -1;
  return false;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
size_t femu_log_debug_retained(femu_log_bus_t *b) {
  size_t count = 0;
  pthread_mutex_lock(&b->lock);
  for (size_t i = 0; i < LIVE_CAP; i++) count += b->ring[i] != NULL;
  pthread_mutex_unlock(&b->lock);
  return count;
}
#endif

void femu_log_destroy(femu_log_bus_t *b) {
  if (!b) return;
  atomic_store(&b->stop, true);
  if (b->listener >= 0) {
    pthread_join(b->thread, NULL);
    close(b->listener);
  }
  pthread_mutex_lock(&b->lock);
  while (b->clients) pthread_cond_wait(&b->drained, &b->lock);
  pthread_mutex_unlock(&b->lock);
  pthread_mutex_destroy(&b->lock);
  pthread_cond_destroy(&b->drained);
  for (size_t i = 0; i < LIVE_CAP; i++) release_entry(b->ring[i]);
  free(b);
}
#endif
