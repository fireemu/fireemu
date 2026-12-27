#include "femu_wake.h"
#include "femu_spawn.h"
#include "femu_event_loop_decide.h"
#include "femu_spsc_rules.h"

#include <errno.h>
#include <unistd.h>
#if defined(FEMU_USE_KQUEUE)
#include <sys/event.h>
#include <sys/time.h>
#elif defined(FEMU_USE_EPOLL)
#include <sys/eventfd.h>
#endif

#ifdef _WIN32
static bool wake_socket_pair(femu_wake_t *w) {
  uint16_t port;
  int listener = femu_tcp_listen_loopback(0, &port);
  if (listener < 0) return false;
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  w->writer = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in local;
  int len = sizeof(local), one = 1;
  if (w->writer >= 0 && connect(w->writer, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
      getsockname(w->writer, (struct sockaddr *)&local, &len) == 0 &&
      setsockopt(w->writer, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0) {
    ULONGLONG start = GetTickCount64(), elapsed;
    while ((elapsed = GetTickCount64() - start) < 1000) {
      struct pollfd ready = {.fd = listener, .events = POLLIN};
      int n = poll(&ready, 1, 1000 - (int)elapsed);
      if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
      if (n <= 0 || !(ready.revents & POLLIN)) break;
      struct sockaddr_in peer;
      len = sizeof(peer);
      int fd = accept(listener, (struct sockaddr *)&peer, &len);
      if (fd < 0) {
        if (errno == EINTR || errno == EAGAIN) continue;
        break;
      }
      if (peer.sin_family == AF_INET &&
          femu_wake_peer_matches(peer.sin_addr.s_addr, peer.sin_port, local.sin_addr.s_addr, local.sin_port)) {
        w->reader = fd;
        break;
      }
      femu_fd_close_safe(&fd);
    }
  }
  femu_fd_close_safe(&listener);
  return w->reader >= 0;
}
#endif

void femu_wake_destroy(femu_wake_t *w) {
#if defined(FEMU_USE_KQUEUE)
  struct kevent change;
  EV_SET(&change, 1, EVFILT_USER, EV_DELETE, 0, 0, NULL);
  (void)kevent(w->loop->backend_fd, &change, 1, NULL, 0, NULL);
#else
  femu_event_loop_del(w->loop, w->reader);
  if (w->writer != w->reader) femu_fd_close_safe(&w->writer);
  femu_fd_close_safe(&w->reader);
  w->writer = -1;
#endif
}

bool femu_wake_init(femu_wake_t *w, femu_event_loop_t *loop) {
  atomic_init(&w->armed, false);
  atomic_init(&w->missed_wakeups, 0);
  w->loop = loop;
  w->reader = w->writer = -1;
#if defined(FEMU_USE_KQUEUE)
  struct kevent change;
  EV_SET(&change, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  return kevent(loop->backend_fd, &change, 1, NULL, 0, NULL) == 0;
#else
#if defined(FEMU_USE_EPOLL)
  w->reader = w->writer = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (w->reader < 0) return false;
#else
#ifdef _WIN32
  if (!wake_socket_pair(w)) goto fail;
#else
  int fds[2];
  if (femu_spawn_pipe(fds) != 0) return false;
  w->reader = fds[0];
  w->writer = fds[1];
#endif
  if (!femu_set_nonblocking_cloexec(w->reader) || !femu_set_nonblocking_cloexec(w->writer)) goto fail;
#endif
  if (femu_event_loop_add(loop, w->reader, FEMU_EV_READ, NULL)) return true;
#if !defined(FEMU_USE_EPOLL)
fail:
#endif
  femu_wake_destroy(w);
  return false;
#endif
}

void femu_wake_signal(femu_wake_t *w) {
#if defined(FEMU_USE_KQUEUE)
  struct kevent change;
  EV_SET(&change, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  while (kevent(w->loop->backend_fd, &change, 1, NULL, 0, NULL) < 0 && errno == EINTR) {}
#else
  /* EAGAIN already means a readable token. */
  uint64_t one = 1;
  while (write(w->writer, &one, sizeof(one)) < 0 && errno == EINTR) {}
#endif
}

void femu_wake_notify(femu_wake_t *w) {
  if (atomic_exchange_explicit(&w->armed, false, memory_order_acq_rel)) femu_wake_signal(w);
}

int femu_wake_wait(femu_wake_t *w, femu_event_loop_t *loop, femu_io_event_t *events, size_t cap,
                   int timeout_ms, bool (*pending)(void *), void *ctx) {
  (void)atomic_exchange_explicit(&w->armed, true, memory_order_acq_rel);
  if (pending(ctx)) timeout_ms = 0;
  int n = femu_event_loop_wait(loop, events, cap, timeout_ms);
  /* A store here would break the synchronization chain between consecutive producers. */
  bool armed = atomic_exchange_explicit(&w->armed, false, memory_order_acq_rel);
  if (armed && timeout_ms > 0 && n == 0 && femu_wake_missed(timeout_ms, n, pending(ctx)))
    atomic_fetch_add_explicit(&w->missed_wakeups, 1, memory_order_relaxed);
#if defined(FEMU_USE_KQUEUE)
  /* The root monitors the completion kqueue. Only a direct wait clears its user event. */
  if (loop != w->loop) {
    femu_io_event_t event;
    (void)femu_event_loop_wait(w->loop, &event, 1, 0);
  }
#else
  uint64_t token;
  ssize_t got;
  do {
    got = read(w->reader, &token, sizeof(token));
  } while (got > 0 || (got < 0 && errno == EINTR));
#endif
  return n;
}
