#include "femu_ps_pusher.h"

#ifdef _WIN32
#define send femu_win_send
#else
#include <arpa/inet.h>
#endif
#include <errno.h>
#ifndef _WIN32
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/socket.h>
#endif
#include <unistd.h>

#include "femu_ps_push.h"
#include "femu_ps_registry.h"

/* A peer that closed early must not raise SIGPIPE (macOS sets SO_NOSIGPIPE on the socket instead), and no call may
 * block the reactor even if the socket were left blocking. */
#ifdef MSG_NOSIGNAL
#define SEND_FLAGS (MSG_NOSIGNAL | MSG_DONTWAIT)
#else
#define SEND_FLAGS MSG_DONTWAIT
#endif

/* The push backoff of one subscription generation (`PushBackoff`). */
typedef struct {
  uint8_t *name;
  size_t name_len;
  uint64_t generation; /* `femu_ps_sub_ref_t.generation`: a re-created subscription has another */
  uint32_t failures;
  int64_t resume_at; /* logical nanoseconds */
} backoff_t;

/* One subscription's batch in flight. */
typedef struct {
  femu_ps_pusher_t *owner;
  uint8_t *name;
  size_t name_len;
  uint64_t generation; /* the subscription generation the batch was pulled from (never its address, which a
                        * subscription created later may get again) */
  femu_ps_pull_result_t batch;
  size_t next; /* the message being delivered */
  int fd;      /* -1 between requests */
  bool connected;
  femu_ps_buf_t request;
  size_t sent;
  uint8_t *response;
  size_t response_len;
  uint64_t deadline_ms;
} worker_t;

struct femu_ps_pusher {
  femu_ps_service_t *svc;
  femu_event_loop_t *loop;
  worker_t **workers;
  size_t worker_count, worker_cap;
  backoff_t *backoffs;
  size_t backoff_count, backoff_cap;
  bool rescan;
};

femu_ps_pusher_t *femu_ps_pusher_new(femu_ps_service_t *svc, femu_event_loop_t *loop) {
  femu_ps_pusher_t *pusher = (femu_ps_pusher_t *)calloc(1U, sizeof(femu_ps_pusher_t));
  if (pusher == NULL) return NULL;
  pusher->svc = svc;
  pusher->loop = loop;
  return pusher;
}

static femu_slice_t worker_name(const worker_t *w) { return femu_slice_from_bytes(w->name, w->name_len); }

static void close_request(worker_t *w) {
  if (w->fd >= 0) {
    if (w->owner->loop != NULL) femu_event_loop_del(w->owner->loop, w->fd);
    (void)close(w->fd);
    w->fd = -1;
  }
  femu_ps_buf_free(&w->request);
  femu_ps_buf_init(&w->request);
  free(w->response);
  w->response = NULL;
  w->response_len = 0U;
  w->sent = 0U;
  w->connected = false;
}

static void worker_free(worker_t *w) {
  close_request(w);
  femu_ps_pull_result_free(&w->batch);
  free(w->name);
  free(w);
}

void femu_ps_pusher_free(femu_ps_pusher_t *pusher) {
  if (pusher == NULL) return;
  for (size_t i = 0U; i < pusher->worker_count; i++) worker_free(pusher->workers[i]);
  free(pusher->workers);
  for (size_t i = 0U; i < pusher->backoff_count; i++) free(pusher->backoffs[i].name);
  free(pusher->backoffs);
  free(pusher);
}

size_t femu_ps_pusher_active(const femu_ps_pusher_t *pusher) { return pusher->worker_count; }

bool femu_ps_pusher_take_rescan(femu_ps_pusher_t *pusher) {
  bool rescan = pusher->rescan;
  pusher->rescan = false;
  return rescan;
}

/* --- Backoff --- */

static backoff_t *backoff_find(const femu_ps_pusher_t *pusher, femu_slice_t name) {
  for (size_t i = 0U; i < pusher->backoff_count; i++) {
    backoff_t *b = &pusher->backoffs[i];
    if (femu_slice_eq(femu_slice_from_bytes(b->name, b->name_len), name)) return b;
  }
  return NULL;
}

static void backoff_remove(femu_ps_pusher_t *pusher, backoff_t *b) {
  free(b->name);
  *b = pusher->backoffs[--pusher->backoff_count];
}

bool femu_ps_pusher_backoff(const femu_ps_pusher_t *pusher, femu_slice_t subscription, int64_t *resume_at,
                            uint32_t *failures) {
  const backoff_t *b = backoff_find(pusher, subscription);
  if (b == NULL) return false;
  *resume_at = b->resume_at;
  *failures = b->failures;
  return true;
}

/* `record_push_failure`: one more consecutive failure of this generation. */
static void backoff_fail(femu_ps_pusher_t *pusher, const worker_t *w, int64_t now) {
  backoff_t *b = backoff_find(pusher, worker_name(w));
  if (b != NULL && b->generation != w->generation) {
    backoff_remove(pusher, b);
    b = NULL;
  }
  if (b == NULL) {
    if (pusher->backoff_count == pusher->backoff_cap) {
      size_t cap = pusher->backoff_cap == 0U ? 8U : pusher->backoff_cap * 2U;
      backoff_t *grown = (backoff_t *)realloc(pusher->backoffs, cap * sizeof(backoff_t));
      if (grown == NULL) return;
      pusher->backoffs = grown;
      pusher->backoff_cap = cap;
    }
    uint8_t *name = (uint8_t *)malloc(w->name_len);
    if (name == NULL) return;
    memcpy(name, w->name, w->name_len);
    b = &pusher->backoffs[pusher->backoff_count++];
    memset(b, 0, sizeof(*b));
    b->name = name;
    b->name_len = w->name_len;
    b->generation = w->generation;
  }
  if (b->failures < UINT32_MAX) b->failures++;
  int64_t wait = femu_ps_push_backoff_nanos(b->failures);
  b->resume_at = now > INT64_MAX - wait ? INT64_MAX : now + wait;
}

/* --- One request --- */

/* Whether `w` still owns its subscription (`is_current_push_generation`): the generation it pulled from was not
 * deleted. An update keeps the generation, so a request in flight may still acknowledge or nack; only the next
 * message reads the updated configuration. `config` receives it. */
static bool still_current(const worker_t *w, femu_ps_subscription_config_t *config) {
  femu_ps_sub_ref_t ref;
  if (!femu_ps_registry_sub_ref(w->owner->svc->reg, worker_name(w), &ref)) return false;
  if (ref.generation != w->generation) return false;
  *config = *ref.config;
  return true;
}

static bool is_loopback(const struct sockaddr *addr) {
  if (addr->sa_family == AF_INET) {
    const struct sockaddr_in *v4 = (const struct sockaddr_in *)(const void *)addr;
    return (ntohl(v4->sin_addr.s_addr) >> 24U) == 127U;
  }
  if (addr->sa_family == AF_INET6) {
    const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)(const void *)addr;
    return IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr);
  }
  return false;
}

/* A non-blocking connection to the first loopback address of `endpoint` (`deliver_async`), or -1. */
static int open_connection(const femu_ps_push_endpoint_t *endpoint) {
  char host[16];
  if (endpoint->host.len >= sizeof(host)) return -1;
  memcpy(host, endpoint->host.ptr, endpoint->host.len);
  host[endpoint->host.len] = '\0';
  char port[8];
  (void)snprintf(port, sizeof(port), "%u", (unsigned)endpoint->port);
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_NUMERICSERV;
  struct addrinfo *found = NULL;
  if (getaddrinfo(host, port, &hints, &found) != 0) return -1;
  int fd = -1;
  for (struct addrinfo *a = found; a != NULL; a = a->ai_next) {
    if (!is_loopback(a->ai_addr)) continue;
    fd = socket(a->ai_family, SOCK_STREAM, 0);
    if (fd >= 0 && !femu_set_nonblocking_cloexec(fd)) {
      (void)close(fd);
      fd = -1;
    }
    if (fd >= 0) {
      int one = 1;
#ifdef SO_NOSIGPIPE
      (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
#endif
      (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
      if (connect(fd, a->ai_addr, a->ai_addrlen) != 0 && errno != EINPROGRESS) {
        (void)close(fd);
        fd = -1;
      }
    }
    break;
  }
  freeaddrinfo(found);
  return fd;
}

typedef enum { STEP_WAIT, STEP_ACKED, STEP_FAILED, STEP_GONE } step_t;

/* Starts the request for message `w->next`. */
static step_t start_request(worker_t *w, uint64_t now_ms) {
  femu_ps_subscription_config_t config;
  /* `push_target_if_current`: a subscription that stopped pushing ends the batch untouched. */
  if (!still_current(w, &config) || config.push_endpoint.len == 0U) return STEP_GONE;
  femu_ps_push_endpoint_t endpoint;
  const char *why = NULL;
  if (!femu_ps_push_endpoint_parse(config.push_endpoint, &endpoint, &why)) return STEP_FAILED;
  const femu_ps_received_t *r = &w->batch.received[w->next];
  femu_ps_buf_t body;
  femu_ps_buf_init(&body);
  femu_ps_push_body(&body, worker_name(w), r->message, r->delivery_attempt, config.has_dead_letter_policy);
  femu_ps_push_request(&w->request, &endpoint, femu_slice_from_bytes((const uint8_t *)body.ptr, body.len));
  bool built = !body.failed && !w->request.failed;
  femu_ps_buf_free(&body);
  if (!built) return STEP_FAILED;
  w->fd = open_connection(&endpoint);
  if (w->fd < 0) return STEP_FAILED;
  if (w->owner->loop != NULL) (void)femu_event_loop_add(w->owner->loop, w->fd, FEMU_EV_READ | FEMU_EV_WRITE, w);
  uint32_t seconds = config.ack_deadline_seconds == 0U ? 10U : config.ack_deadline_seconds;
  w->deadline_ms = now_ms + (uint64_t)seconds * 1000U;
  return STEP_WAIT;
}

/* Writes what the socket takes, then reads the answer as far as it has come. */
static step_t advance_request(worker_t *w, uint64_t now_ms) {
  if (now_ms >= w->deadline_ms) return STEP_FAILED; /* "push endpoint deadline exceeded" */
  if (!w->connected) {
    struct pollfd p = {w->fd, POLLOUT, 0};
    if (poll(&p, 1, 0) <= 0) return STEP_WAIT;
    int error = 0;
    socklen_t len = (socklen_t)sizeof(error);
    if (getsockopt(w->fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0 || error != 0) return STEP_FAILED;
    w->connected = true;
  }
  while (w->sent < w->request.len) {
    ssize_t n = send(w->fd, w->request.ptr + w->sent, w->request.len - w->sent, SEND_FLAGS);
    if (n > 0) {
      w->sent += (size_t)n;
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return STEP_WAIT;
    return STEP_FAILED;
  }
  if (w->owner->loop != NULL) (void)femu_event_loop_mod(w->owner->loop, w->fd, FEMU_EV_READ, w);
  bool eof = false;
  for (;;) {
    uint8_t chunk[4096];
    ssize_t n = recv(w->fd, chunk, sizeof(chunk), MSG_DONTWAIT);
    if (n == 0) {
      eof = true;
      break;
    }
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
      return STEP_FAILED;
    }
    if (w->response_len + (size_t)n > FEMU_PS_PUSH_MAX_RESPONSE_BYTES) return STEP_FAILED; /* too large */
    uint8_t *grown = (uint8_t *)realloc(w->response, w->response_len + (size_t)n);
    if (grown == NULL) return STEP_FAILED;
    w->response = grown;
    memcpy(w->response + w->response_len, chunk, (size_t)n);
    w->response_len += (size_t)n;
  }
  uint16_t status = 0U;
  const char *why = NULL;
  switch (femu_ps_push_response_read(w->response, w->response_len, eof, &status, &why)) {
    case FEMU_PS_PUSH_RESPONSE_MORE: return STEP_WAIT;
    case FEMU_PS_PUSH_RESPONSE_ERROR: return STEP_FAILED;
    case FEMU_PS_PUSH_RESPONSE_DONE: break;
  }
  return femu_ps_push_is_ack(w->owner->svc->strict, status) ? STEP_ACKED : STEP_FAILED;
}

/* `nack_push_if_current`: the message that failed and every one behind it go back at once. */
static void nack_rest(worker_t *w, femu_ps_reading_t at) {
  femu_ps_times_t times = femu_ps_service_times(w->owner->svc, at);
  for (size_t i = w->next; i < w->batch.received_count; i++) {
    const femu_ps_received_t *r = &w->batch.received[i];
    femu_slice_t id = femu_slice_from_bytes((const uint8_t *)r->ack_id, r->ack_id_len);
    femu_ps_error_t ignored;
    femu_ps_error_init(&ignored);
    (void)femu_ps_modify_ack_deadline(w->owner->svc->reg, worker_name(w), &id, 1U, 0U, times, &ignored);
    femu_ps_error_reset(&ignored);
  }
}

/* Runs one worker as far as its sockets allow. True when it is finished. */
static bool worker_run(worker_t *w, femu_ps_reading_t at, uint64_t now_ms) {
  for (;;) {
    if (w->next == w->batch.received_count) {
      /* `clear_push_backoff`: the whole batch was delivered. */
      femu_ps_subscription_config_t config;
      backoff_t *b = backoff_find(w->owner, worker_name(w));
      if (b != NULL && still_current(w, &config)) backoff_remove(w->owner, b);
      w->owner->rescan = true;
      return true;
    }
    femu_ps_subscription_config_t config;
    /* `wait_until_push_invalidated`: a request in flight for a deleted generation (or a subscription that stopped
     * pushing) is dropped at once. */
    step_t step = w->fd < 0 ? start_request(w, now_ms) : still_current(w, &config) ? STEP_WAIT : STEP_GONE;
    if (step == STEP_WAIT) step = advance_request(w, now_ms);
    if (step == STEP_WAIT) return false;
    close_request(w);
    if (step == STEP_GONE || !still_current(w, &config)) return true; /* `Invalidated`: nothing is touched */
    if (step == STEP_FAILED) {
      nack_rest(w, at);
      backoff_fail(w->owner, w, at.logical);
      return true;
    }
    /* `acknowledge_pushed`: a lease that lapsed in flight acknowledges nothing, and the batch goes on. */
    const femu_ps_received_t *r = &w->batch.received[w->next];
    femu_slice_t id = femu_slice_from_bytes((const uint8_t *)r->ack_id, r->ack_id_len);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    bool acked = femu_ps_acknowledge(w->owner->svc->reg, worker_name(w), &id, 1U, NULL, &err);
    femu_ps_error_reset(&err);
    if (!acked) return true;
    femu_ps_service_retry_dead_letters(w->owner->svc, at);
    w->next++;
  }
}

/* --- Scheduling --- */

static bool has_worker(const femu_ps_pusher_t *pusher, femu_slice_t name) {
  for (size_t i = 0U; i < pusher->worker_count; i++) {
    if (femu_slice_eq(worker_name(pusher->workers[i]), name)) return true;
  }
  return false;
}

/* Whether a backoff of this generation is still in force at `now` (one of an older generation is dropped). */
static bool held_back(femu_ps_pusher_t *pusher, femu_slice_t name, uint64_t generation, int64_t now) {
  backoff_t *b = backoff_find(pusher, name);
  if (b == NULL) return false;
  if (b->generation != generation) {
    backoff_remove(pusher, b);
    return false;
  }
  return b->resume_at > now;
}

/* Pulls a batch for `name` and starts its worker; false when there was nothing to deliver. */
static bool start_worker(femu_ps_pusher_t *pusher, femu_slice_t name, uint64_t generation, femu_ps_reading_t at) {
  worker_t *w = (worker_t *)calloc(1U, sizeof(worker_t));
  if (w == NULL) return false;
  w->owner = pusher;
  w->fd = -1;
  femu_ps_buf_init(&w->request);
  femu_ps_pull_result_init(&w->batch);
  w->name = (uint8_t *)malloc(name.len);
  w->name_len = name.len;
  w->generation = generation;
  if (w->name != NULL) memcpy(w->name, name.ptr, name.len);
  if (pusher->worker_count == pusher->worker_cap) {
    size_t cap = pusher->worker_cap == 0U ? 8U : pusher->worker_cap * 2U;
    worker_t **grown = (worker_t **)realloc(pusher->workers, cap * sizeof(worker_t *));
    if (grown != NULL) {
      pusher->workers = grown;
      pusher->worker_cap = cap;
    }
  }
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = 100U;
  bool report = false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool pulled = w->name != NULL && pusher->worker_count < pusher->worker_cap &&
                femu_ps_service_pull_admitted(pusher->svc, worker_name(w), &request, at, &w->batch, &report, &err);
  femu_ps_error_reset(&err);
  if (!pulled || w->batch.received_count == 0U) {
    worker_free(w);
    return false;
  }
  pusher->workers[pusher->worker_count++] = w;
  return true;
}

void femu_ps_pusher_tick(femu_ps_pusher_t *pusher, femu_ps_reading_t at, uint64_t now_ms, bool scan) {
  for (size_t i = 0U; i < pusher->worker_count;) {
    worker_t *w = pusher->workers[i];
    if (!worker_run(w, at, now_ms)) {
      i++;
      continue;
    }
    worker_free(w);
    pusher->workers[i] = pusher->workers[--pusher->worker_count];
  }
  if (!scan) return;
  size_t count = femu_ps_registry_subscription_count(pusher->svc->reg);
  for (size_t i = 0U; i < count && pusher->worker_count < FEMU_PS_PUSH_MAX_WORKERS; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(pusher->svc->reg, i, &ref);
    femu_ps_push_endpoint_t endpoint;
    const char *why = NULL;
    if (ref.config->push_endpoint.len == 0U || !femu_ps_push_endpoint_parse(ref.config->push_endpoint, &endpoint, &why)) {
      continue;
    }
    femu_slice_t name = ref.config->name;
    if (has_worker(pusher, name) || held_back(pusher, name, ref.generation, at.logical)) continue;
    /* Pulling changes no subscription, so the index still walks the same set. */
    if (start_worker(pusher, name, ref.generation, at)) {
      worker_t *w = pusher->workers[pusher->worker_count - 1U];
      if (worker_run(w, at, now_ms)) {
        worker_free(w);
        pusher->worker_count--;
      }
    }
  }
}
