#include "femu_ps_pusher.h"
#include "femu_ps_numbers.h"
#include "femu_ps_backoff_table.h"
#include "femu_ps_flow_rules.h"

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

typedef femu_ps_backoff_t backoff_t;

/* One subscription's batch in flight. */
typedef _plain struct {
  femu_ps_pusher_t *owner;
  uint8_t *name;
  size_t name_len;
  uint64_t generation; /* the subscription generation the batch was pulled from (never its address, which a
                        * subscription created later may get again) */
  femu_ps_pull_result_t batch;
  bool failed;
  size_t next; /* the message being delivered */
  int fd;      /* -1 between requests */
  bool connected;
  femu_ps_buf_t request;
  size_t sent;
  uint8_t *response;
  size_t response_len, response_cap;
  femu_ps_push_cursor_t response_cursor; /* how far the response has been read */
  uint64_t deadline_ms;
} worker_t;

struct _plain femu_ps_pusher {
  femu_ps_service_t *svc;
  femu_event_loop_t *loop;
  worker_t **workers;
  size_t worker_count, worker_cap;
  femu_ps_backoff_table_t backoffs; /* by subscription name: the scan looks every push subscription up */
  bool rescan;
};

femu_ps_pusher_t *femu_ps_pusher_new(femu_ps_service_t *svc, femu_event_loop_t *loop) {
  femu_ps_pusher_t *pusher = (femu_ps_pusher_t *)calloc(1U, sizeof(femu_ps_pusher_t));
  if (pusher == NULL) return NULL;
  pusher->svc = svc;
  pusher->loop = loop;
  return pusher;
}

static femu_slice_t worker_name(const worker_t *w)
  _ensures(return.ptr == w->name && return.len == w->name_len)
{
  femu_slice_t name = {w->name, w->name_len};
  return name;
}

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
  w->response_cap = 0U;
  w->response_cursor = (femu_ps_push_cursor_t){0};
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
  femu_ps_backoff_table_free(&pusher->backoffs);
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
  size_t at = 0U;
  return femu_ps_backoff_find(&pusher->backoffs, name, &at) ? &pusher->backoffs.items[at] : NULL;
}

static void backoff_remove(femu_ps_pusher_t *pusher, backoff_t *b) {
  femu_ps_backoff_remove(&pusher->backoffs, (size_t)(b - pusher->backoffs.items));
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
  if (femu_ps_backoff_state(b != NULL, b != NULL && b->generation == w->generation, 0, 0) == 1U) {
    backoff_remove(pusher, b);
    b = NULL;
  }
  if (b == NULL) {
    size_t at = 0U;
    (void)femu_ps_backoff_find(&pusher->backoffs, worker_name(w), &at);
    b = femu_ps_backoff_insert(&pusher->backoffs, at, worker_name(w), w->generation);
    if (b == NULL) return;
  }
  b->failures = femu_ps_failures_next(b->failures);
  int64_t wait = femu_ps_push_backoff_nanos(b->failures);
  b->resume_at = femu_ps_resume_at(now, wait);
}

/* --- One request --- */

/* Whether `w` still owns its subscription (`is_current_push_generation`): the generation it pulled from was not
 * deleted. An update keeps the generation, so a request in flight may still acknowledge or nack; only the next
 * message reads the updated configuration. `config` receives it. */
static bool still_current(const worker_t *w, femu_ps_subscription_config_t *config) {
  femu_ps_sub_ref_t ref;
  memset(&ref, 0, sizeof(ref));
  bool found = femu_ps_registry_sub_ref(w->owner->svc->reg, worker_name(w), &ref);
  if (!femu_ps_push_current(found, ref.generation, w->generation)) return false;
  *config = *ref.config;
  return true;
}

static bool is_loopback(const struct sockaddr *addr) {
  if (addr->sa_family == AF_INET) {
    const struct sockaddr_in *v4 = (const struct sockaddr_in *)(const void *)addr;
    return femu_ps_ipv4_is_loopback(ntohl(v4->sin_addr.s_addr));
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
  if (!femu_ps_host_fits(endpoint->host.len, sizeof(host))) return -1;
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
  bool current = still_current(w, &config);
  if (!femu_ps_push_target(current, current ? config.push_endpoint.len : 0U)) return STEP_GONE;
  femu_ps_push_endpoint_t endpoint;
  const char *why = NULL;
  if (!femu_ps_push_endpoint_parse(config.push_endpoint, &endpoint, &why)) return STEP_FAILED;
  const femu_ps_received_t *r = &w->batch.received[w->next];
  femu_ps_buf_t body;
  femu_ps_buf_init(&body);
  femu_slice_t payload = r->message->message.data;
  if (config.wrapper_mode < 2U) {
    femu_ps_push_body(&body, worker_name(w), r->message, r->delivery_attempt, config.has_dead_letter_policy);
    payload = femu_slice_from_bytes((const uint8_t *)body.ptr, body.len);
  }
  femu_ps_push_request(&w->request, &endpoint, payload, config.wrapper_mode, worker_name(w), r->message);
  bool built = !body.failed && !w->request.failed;
  femu_ps_buf_free(&body);
  if (!built) return STEP_FAILED;
  w->fd = open_connection(&endpoint);
  if (w->fd < 0) return STEP_FAILED;
  if (w->owner->loop != NULL) (void)femu_event_loop_add(w->owner->loop, w->fd, FEMU_EV_READ | FEMU_EV_WRITE, w);
  w->deadline_ms = femu_ps_push_deadline_ms(now_ms, config.ack_deadline_seconds);
  return STEP_WAIT;
}

/* Writes what the socket takes, then reads the answer as far as it has come. */
static step_t advance_request(worker_t *w, uint64_t now_ms) {
  if (femu_ps_push_expired(now_ms, w->deadline_ms)) return STEP_FAILED; /* "push endpoint deadline exceeded" */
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
    switch (femu_ps_send_step((int64_t)n, n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
    case 0U: w->sent += (size_t)n; break;
    case 1U: return STEP_WAIT;
    default: return STEP_FAILED;
    }
  }
  if (w->owner->loop != NULL) (void)femu_event_loop_mod(w->owner->loop, w->fd, FEMU_EV_READ, w);
  bool eof = false;
  for (;;) {
    uint8_t chunk[4096];
    ssize_t n = recv(w->fd, chunk, sizeof(chunk), MSG_DONTWAIT);
    uint32_t got = femu_ps_recv_step((int64_t)n, n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
    eof = got == 1U;
    if (got == 1U || got == 2U) break;
    if (got == 3U) return STEP_FAILED;
    if (!femu_ps_response_fits(w->response_len, (uint64_t)n, FEMU_PS_PUSH_MAX_RESPONSE_BYTES)) return STEP_FAILED; /* too large */
    if (w->response_len + (size_t)n > w->response_cap) {
      /* Doubling (the first chunk's size at first), so a response that arrives a byte at a time is copied O(n) times
       * in all; the bound above keeps it within FEMU_PS_PUSH_MAX_RESPONSE_BYTES. */
      size_t cap = (size_t)femu_ps_response_cap(w->response_cap, w->response_len + (size_t)n, sizeof(chunk),
                                                FEMU_PS_PUSH_MAX_RESPONSE_BYTES);
      uint8_t *grown = (uint8_t *)realloc(w->response, cap);
      if (grown == NULL) return STEP_FAILED;
      w->response = grown;
      w->response_cap = cap;
    }
    memcpy(w->response + w->response_len, chunk, (size_t)n);
    w->response_len += (size_t)n;
  }
  uint16_t status = 0U;
  const char *why = NULL;
  switch (femu_ps_push_response_resume(&w->response_cursor, w->response, w->response_len, eof, &status, &why)) {
    case FEMU_PS_PUSH_RESPONSE_MORE: return STEP_WAIT;
    case FEMU_PS_PUSH_RESPONSE_ERROR: return STEP_FAILED;
    case FEMU_PS_PUSH_RESPONSE_DONE: break;
  }
  return femu_ps_push_is_ack(w->owner->svc->strict, status) ? STEP_ACKED : STEP_FAILED;
}

/* Runs one worker as far as its sockets allow. True when it is finished. */
static bool worker_run(worker_t *w, femu_ps_reading_t at, uint64_t now_ms) {
  for (;;) {
    if (w->next == w->batch.received_count) {
      /* `clear_push_backoff`: the whole batch was delivered. */
      femu_ps_subscription_config_t config;
      backoff_t *b = backoff_find(w->owner, worker_name(w));
      if (!w->failed && b != NULL && still_current(w, &config)) backoff_remove(w->owner, b);
      w->owner->rescan = true;
      return true;
    }
    femu_ps_subscription_config_t config;
    /* `wait_until_push_invalidated`: a request in flight for a deleted generation (or a subscription that stopped
     * pushing) is dropped at once. */
    if (w->fd < 0) {
      femu_ps_sub_ref_t ref = {0};
      bool found = femu_ps_registry_sub_ref(w->owner->svc->reg, worker_name(w), &ref);
      if (!femu_ps_push_current(found, ref.generation, w->generation) || ref.config->push_endpoint.len == 0U) return true;
      femu_ps_times_t times = femu_ps_service_times(w->owner->svc, at);
      femu_ps_sub_expire_deadlines(ref.state, ref.config, times);
      const femu_ps_received_t *head = &w->batch.received[w->next];
      if (!femu_ps_sub_is_outstanding(ref.state, femu_slice_from_bytes((const uint8_t *)head->ack_id, head->ack_id_len))) {
        w->failed = true;
        w->next++;
        continue;
      }
      /* A timeout sweeps all leases before the next send. Keep queued keys one request ahead,
       * then give each its own full deadline when it reaches the socket. */
      if (w->batch.received_count > 1U) {
        uint32_t seconds = ref.config->ack_deadline_seconds;
        if (seconds == 0U) seconds = 10U;
        for (size_t i = w->next; i < w->batch.received_count; i++) {
          const femu_ps_received_t *item = &w->batch.received[i];
          femu_slice_t pending = femu_slice_from_bytes((const uint8_t *)item->ack_id, item->ack_id_len);
          femu_ps_sub_modify_ack_deadline(ref.state, ref.config, pending, i == w->next ? seconds : 2U * seconds, times);
        }
      }
    }
    step_t step = w->fd < 0 ? start_request(w, now_ms) : still_current(w, &config) ? STEP_WAIT : STEP_GONE;
    if (step == STEP_WAIT) step = advance_request(w, now_ms);
    if (step == STEP_WAIT) return false;
    close_request(w);
    uint32_t outcome = femu_ps_push_outcome((uint32_t)step, step != STEP_GONE && still_current(w, &config));
    if (outcome == 0U) return true; /* `Invalidated`: nothing is touched */
    const femu_ps_received_t *r = &w->batch.received[w->next];
    femu_slice_t id = femu_slice_from_bytes((const uint8_t *)r->ack_id, r->ack_id_len);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    if (outcome == 1U) {
      (void)femu_ps_service_modify_ack_deadline(w->owner->svc, worker_name(w), &id, 1U, 0U, at, &err);
      femu_ps_error_reset(&err);
      if (!w->failed) backoff_fail(w->owner, w, at.logical);
      w->failed = true;
      w->next++;
      continue;
    }
    bool acked = femu_ps_service_acknowledge(w->owner->svc, worker_name(w), &id, 1U, at, &err);
    femu_ps_error_reset(&err);
    if (!acked) {
      w->failed = true;
      w->next++;
      continue;
    }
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
  uint32_t state = femu_ps_backoff_state(b != NULL, b != NULL && b->generation == generation,
                                         b != NULL ? b->resume_at : 0, now);
  if (state == 1U) backoff_remove(pusher, b);
  return state == 2U;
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
    size_t cap = (size_t)femu_ps_next_cap(pusher->worker_cap, 8U, FEMU_PS_PUSH_MAX_WORKERS);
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
  for (size_t i = 0U; femu_ps_scan_goes_on(i, count, pusher->worker_count, FEMU_PS_PUSH_MAX_WORKERS); i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(pusher->svc->reg, i, &ref);
    femu_ps_push_endpoint_t endpoint;
    const char *why = NULL;
    bool pushes = ref.config->push_endpoint.len != 0U &&
                  femu_ps_push_endpoint_parse(ref.config->push_endpoint, &endpoint, &why);
    femu_slice_t name = ref.config->name;
    bool busy = pushes && has_worker(pusher, name);
    if (!femu_ps_scan_starts(pushes, busy, pushes && !busy && held_back(pusher, name, ref.generation, at.logical))) {
      continue;
    }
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
