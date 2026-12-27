#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "femu_event_loop.h"
#include "femu_listener_policy.h"
#include "femu_event_loop_decide.h"
#include "femu_bytes_decide.h"
#include "femu_capacity.h"

#ifndef C2PULSE
#include "femu_event_hub.h"
#include "femu_event_hub_rules.h"

#ifndef _WIN32
#include <arpa/inet.h>
#endif
#include <errno.h>
#include <fcntl.h>
#ifndef _WIN32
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
#include <sys/stat.h>
#include <unistd.h>

#if defined(FEMU_USE_KQUEUE)
#include <sys/event.h>
#include <sys/time.h>
#elif defined(FEMU_USE_EPOLL)
#include <sys/epoll.h>
#endif

/* Add `flag` to the flags fcntl reads with `get` and writes with `set`. */
static bool fd_add_flag(int fd, int get, int set, int flag) {
  int flags = fcntl(fd, get, 0);
  return flags >= 0 && fcntl(fd, set, flags | flag) >= 0;
}

bool femu_set_nonblocking_cloexec(int fd) {
  if (fd < 0) return false;
#ifdef _WIN32
  if (femu_win_is_socket(fd)) {
    u_long enabled = 1;
    SOCKET sock = femu_win_socket_handle(fd);
    return !ioctlsocket(sock, FIONBIO, &enabled) && SetHandleInformation((HANDLE)sock, HANDLE_FLAG_INHERIT, 0);
  }
#endif
  return fd_add_flag(fd, F_GETFL, F_SETFL, O_NONBLOCK) && fd_add_flag(fd, F_GETFD, F_SETFD, FD_CLOEXEC);
}

void femu_fd_close_safe(int *fd) {
  if (fd != NULL && *fd >= 0) {
    (void)close(*fd);
    *fd = -1;
  }
}

static void configure_tcp_nodelay_nosigpipe(int fd) {
  int one = 1;
  (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
#ifdef SO_NOSIGPIPE
  (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
#endif
}

int femu_tcp_listen_loopback(uint16_t requested_port, uint16_t *out_bound_port) {
  return femu_tcp_listen_host(NULL, requested_port, out_bound_port);
}

static int tcp_listen(const char *host, uint16_t requested_port, bool v6only, uint16_t *out_bound_port) {
  if (host == NULL || !*host) host = "127.0.0.1";
  union { struct sockaddr_in v4; struct sockaddr_in6 v6; } addr = {0};
  bool v6 = femu_bytes_contains((const uint8_t *)host, strlen(host), (uint8_t)':');
  socklen_t len = v6 ? sizeof(addr.v6) : sizeof(addr.v4);
  if (v6) {
    addr.v6.sin6_family = AF_INET6;
    addr.v6.sin6_port = htons(requested_port);
    if (inet_pton(AF_INET6, host, &addr.v6.sin6_addr) != 1) return -1;
  } else {
    addr.v4.sin_family = AF_INET;
    addr.v4.sin_port = htons(requested_port);
    if (inet_pton(AF_INET, host, &addr.v4.sin_addr) != 1) return -1;
  }
#if defined(__linux__) && defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
  int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
#else
  int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  if (!femu_set_nonblocking_cloexec(fd)) {
    close(fd);
    return -1;
  }
#endif
  int only = 1;
  if (v6only && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&only, (socklen_t)sizeof(only)) != 0) {
    close(fd);
    return -1;
  }
  if (requested_port != 0U) {
    int one = 1;
#ifdef _WIN32
    if (setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, (socklen_t)sizeof(one)) != 0) {
      close(fd);
      return -1;
    }
#else
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
#endif
  }
  configure_tcp_nodelay_nosigpipe(fd);

  if (bind(fd, (const struct sockaddr *)&addr, len) < 0 || listen(fd, 128) < 0 ||
      getsockname(fd, (struct sockaddr *)&addr, &len) < 0) {
    close(fd);
    return -1;
  }
  if (out_bound_port != NULL) *out_bound_port = ntohs(v6 ? addr.v6.sin6_port : addr.v4.sin_port);
  return fd;
}

int femu_tcp_listen_host(const char *host, uint16_t requested_port, uint16_t *out_bound_port) {
  return tcp_listen(host, requested_port, false, out_bound_port);
}

int femu_tcp_listen_ipv6_loopback(uint16_t port) {
  return tcp_listen("::1", port, true, NULL);
}

int femu_tcp_accept_nonblocking(int listen_fd, bool *remote) {
  union { struct sockaddr sa; struct sockaddr_in v4; struct sockaddr_in6 v6; } peer = {0};
  socklen_t plen = (socklen_t)sizeof(peer);
#if defined(__linux__) && defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
  int cfd = accept4(listen_fd, (struct sockaddr *)&peer, &plen, SOCK_NONBLOCK | SOCK_CLOEXEC);
  if (cfd < 0) {
    return -1;
  }
#else
  int cfd = accept(listen_fd, (struct sockaddr *)&peer, &plen);
  if (cfd < 0) {
    return -1;
  }
  if (!femu_set_nonblocking_cloexec(cfd)) {
    close(cfd);
    return -1;
  }
#endif
  bool v4 = peer.sa.sa_family == AF_INET;
  bool v6 = peer.sa.sa_family == AF_INET6;
  const struct in6_addr *ip = &peer.v6.sin6_addr;
  uint8_t first = v4 ? (uint8_t)(ntohl(peer.v4.sin_addr.s_addr) >> 24) : ip->s6_addr[12];
  *remote = !femu_peer_loopback(v4, v6 && IN6_IS_ADDR_V4MAPPED(ip), v6 && IN6_IS_ADDR_LOOPBACK(ip), first);
  configure_tcp_nodelay_nosigpipe(cfd);
  return cfd;
}

/* --- Reactor Implementation --- */

static femu_poll_slot_t *poll_lookup(femu_event_loop_t *loop, int fd) {
  for (size_t i = 0; i < loop->poll_count; i++) {
    if (loop->poll_slots[i].fd == fd) return &loop->poll_slots[i];
  }
  return NULL;
}

/* Room for one more descriptor. A failure leaves every registered one in place. */
static bool poll_reserve(femu_event_loop_t *loop) {
  if (loop->poll_count < loop->poll_capacity) return true;
  size_t next = loop->poll_capacity ? femu_capacity_next(loop->poll_capacity, FEMU_EVENT_LOOP_MAX_FDS) : 64U;
  if (next <= loop->poll_capacity) return false;
  femu_poll_slot_t *slots = realloc(loop->poll_slots, next * sizeof(*slots));
  if (slots == NULL) return false;
  loop->poll_slots = slots;
#if !defined(FEMU_USE_KQUEUE) && !defined(FEMU_USE_EPOLL)
  struct pollfd *set = realloc(loop->poll_set, next * sizeof(*set));
  if (set == NULL) return false;
  loop->poll_set = set;
#endif
  loop->poll_capacity = next;
  return true;
}

bool femu_event_loop_init(femu_event_loop_t *loop) {
  if (!femu_event_loop_init_direct(loop)) return false;
  loop->migratable = true;
  return true;
}

bool femu_event_loop_init_direct(femu_event_loop_t *loop) {
  if (loop == NULL) return false;
  memset(loop, 0, sizeof(*loop));
  loop->backend_fd = -1;
#if defined(FEMU_USE_KQUEUE)
  int kq = kqueue();
  if (kq < 0) {
    return false;
  }
  int fdfl = fcntl(kq, F_GETFD, 0);
  if (fdfl >= 0) {
    (void)fcntl(kq, F_SETFD, fdfl | FD_CLOEXEC);
  }
  loop->backend_fd = kq;
  loop->initialized = true;
  return true;
#elif defined(FEMU_USE_EPOLL)
  int ep = epoll_create1(EPOLL_CLOEXEC);
  if (ep < 0) {
    return false;
  }
  loop->backend_fd = ep;
  loop->initialized = true;
  return true;
#else
  loop->initialized = true;
  return true;
#endif
}

void femu_event_loop_destroy(femu_event_loop_t *loop) {
  if (loop == NULL || !loop->initialized) return;
  if (loop->hub) {
    femu_event_hub_detach(loop->hub, loop->hub_member);
    loop->hub = NULL;
    loop->initialized = false;
    return;
  }
  femu_fd_close_safe(&loop->backend_fd);
  free(loop->poll_slots);
  free(loop->poll_set);
  loop->poll_slots = NULL;
  loop->poll_set = NULL;
  loop->poll_count = loop->poll_capacity = 0U;
  loop->initialized = false;
}

bool femu_event_loop_add(femu_event_loop_t *loop, int fd, uint32_t mask, void *user_data) {
  if (loop == NULL || fd < 0 || !femu_ev_mask_is_valid(mask)) {
    return false;
  }
  if (loop->hub) return femu_event_hub_add(loop->hub, loop->hub_member, fd, mask, user_data);
  /* Repeated ADD followed by MOD (worker backpressure) must leave one entry. */
  if (loop->migratable && poll_lookup(loop, fd)) return false;
#if defined(FEMU_USE_KQUEUE) || defined(FEMU_USE_EPOLL)
  if (loop->migratable && !poll_reserve(loop)) return false;
#else
  if (!poll_reserve(loop)) return false;
#endif
#if defined(FEMU_USE_KQUEUE)
  struct kevent chg[2];
  int n = 0;
  if ((mask & FEMU_EV_READ) != 0U) {
    EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, user_data);
  }
  if ((mask & FEMU_EV_WRITE) != 0U) {
    EV_SET(&chg[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, user_data);
  }
  if (kevent(loop->backend_fd, chg, n, NULL, 0, NULL) != 0) return false;
#elif defined(FEMU_USE_EPOLL)
  struct epoll_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.data.ptr = user_data;
  if ((mask & FEMU_EV_READ) != 0U) ev.events |= EPOLLIN | EPOLLRDHUP;
  if ((mask & FEMU_EV_WRITE) != 0U) ev.events |= EPOLLOUT;
  if (epoll_ctl(loop->backend_fd, EPOLL_CTL_ADD, fd, &ev) != 0) return false;
#endif
  if (loop->poll_slots) loop->poll_slots[loop->poll_count++] = (femu_poll_slot_t){fd, mask, user_data};
  return true;
}

bool femu_event_loop_mod(femu_event_loop_t *loop, int fd, uint32_t mask, void *user_data) {
  if (loop == NULL || fd < 0 || !femu_ev_mask_is_valid(mask)) {
    return false;
  }
  if (loop->hub) return femu_event_hub_mod(loop->hub, loop->hub_member, fd, mask, user_data);
  femu_poll_slot_t *slot = poll_lookup(loop, fd);
  if (loop->migratable && !slot) return false;
#if defined(FEMU_USE_KQUEUE)
  struct kevent chg[2];
  struct kevent ev[2];
  if ((mask & FEMU_EV_READ) != 0U) {
    EV_SET(&chg[0], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE | EV_RECEIPT, 0, 0, user_data);
  } else {
    EV_SET(&chg[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE | EV_RECEIPT, 0, 0, NULL);
  }
  if ((mask & FEMU_EV_WRITE) != 0U) {
    EV_SET(&chg[1], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE | EV_RECEIPT, 0, 0, user_data);
  } else {
    EV_SET(&chg[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE | EV_RECEIPT, 0, 0, NULL);
  }
  if (kevent(loop->backend_fd, chg, 2, ev, 2, NULL) != 2) return false;
  for (int i = 0; i < 2; i++) {
    if (ev[i].data && (!(chg[i].flags & EV_DELETE) || ev[i].data != ENOENT)) return false;
  }
#elif defined(FEMU_USE_EPOLL)
  struct epoll_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.data.ptr = user_data;
  if ((mask & FEMU_EV_READ) != 0U) ev.events |= EPOLLIN | EPOLLRDHUP;
  if ((mask & FEMU_EV_WRITE) != 0U) ev.events |= EPOLLOUT;
  if (epoll_ctl(loop->backend_fd, EPOLL_CTL_MOD, fd, &ev) != 0) return false;
#else
  if (!slot) return false;
#endif
  if (slot) *slot = (femu_poll_slot_t){fd, mask, user_data};
  return true;
}

void femu_event_loop_del(femu_event_loop_t *loop, int fd) {
  if (loop == NULL || fd < 0) return;
  if (loop->hub) {
    femu_event_hub_del(loop->hub, loop->hub_member, fd);
    return;
  }
#if defined(FEMU_USE_KQUEUE)
  /* A missing read filter must not abort deletion of a write-only registration. */
  struct kevent chg[2], receipts[2];
  EV_SET(&chg[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE | EV_RECEIPT, 0, 0, NULL);
  EV_SET(&chg[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE | EV_RECEIPT, 0, 0, NULL);
  (void)kevent(loop->backend_fd, chg, 2, receipts, 2, NULL);
#elif defined(FEMU_USE_EPOLL)
  (void)epoll_ctl(loop->backend_fd, EPOLL_CTL_DEL, fd, NULL);
#endif
  femu_poll_slot_t *slot = poll_lookup(loop, fd);
  if (slot) {
    *slot = loop->poll_slots[--loop->poll_count];
    loop->poll_start = femu_ev_poll_resume(loop->poll_start, loop->poll_count);
  }
}

int femu_event_loop_wait(femu_event_loop_t *loop,
                         femu_io_event_t *out_events,
                         size_t max_events,
                         int timeout_ms) {
  if (loop == NULL || out_events == NULL || max_events == 0U) {
    return -1;
  }
  if (loop->hub) return femu_event_hub_pop_member(loop->hub, loop->hub_member, out_events, max_events);
  size_t cap = femu_evl_cap(max_events, FEMU_EVENT_LOOP_MAX_EVENTS);
#if defined(FEMU_USE_KQUEUE)
  struct kevent kev[FEMU_EVENT_LOOP_MAX_EVENTS];
  struct timespec ts;
  struct timespec *pts = NULL;
  if (timeout_ms >= 0) {
    int64_t sec = 0;
    ts.tv_nsec = (long)femu_evl_timeout_ns((int32_t)timeout_ms, &sec);
    ts.tv_sec = (time_t)sec;
    pts = &ts;
  }
  int n = kevent(loop->backend_fd, NULL, 0, kev, (int)cap, pts);
  if (n < 0) {
    return errno == EINTR ? 0 : -1;
  }
  for (int i = 0; i < n; i++) {
    uint32_t m = femu_evl_mask(kev[i].filter == EVFILT_READ, kev[i].filter == EVFILT_WRITE, (kev[i].flags & EV_EOF) != 0U,
                               (kev[i].flags & EV_ERROR) != 0U);
    out_events[i].fd = (int)kev[i].ident;
    out_events[i].events = m;
    out_events[i].user_data = kev[i].udata;
  }
  return n;
#elif defined(FEMU_USE_EPOLL)
  struct epoll_event eev[FEMU_EVENT_LOOP_MAX_EVENTS];
  int n = epoll_wait(loop->backend_fd, eev, (int)cap, timeout_ms);
  if (n < 0) {
    return errno == EINTR ? 0 : -1;
  }
  for (int i = 0; i < n; i++) {
    uint32_t m = femu_evl_mask((eev[i].events & EPOLLIN) != 0U, (eev[i].events & EPOLLOUT) != 0U,
                               (eev[i].events & (EPOLLHUP | EPOLLRDHUP)) != 0U, (eev[i].events & EPOLLERR) != 0U);
    out_events[i].fd = -1;
    out_events[i].events = m;
    out_events[i].user_data = eev[i].data.ptr;
  }
  return n;
#else
  struct pollfd none;
  struct pollfd *pfds = loop->poll_set != NULL ? loop->poll_set : &none;
  for (size_t i = 0U; i < loop->poll_count; i++) {
    pfds[i].fd = loop->poll_slots[i].fd;
    pfds[i].events = 0;
    pfds[i].revents = 0;
    if ((loop->poll_slots[i].mask & FEMU_EV_READ) != 0U) pfds[i].events |= POLLIN;
    if ((loop->poll_slots[i].mask & FEMU_EV_WRITE) != 0U) pfds[i].events |= POLLOUT;
  }
#ifdef _WIN32
  int rc = femu_win_poll(pfds, (nfds_t)loop->poll_count, timeout_ms, WSAPoll);
#else
  int rc = poll(pfds, (nfds_t)loop->poll_count, timeout_ms);
#endif
  if (rc < 0) {
    return errno == EINTR ? 0 : -1;
  }
  size_t out_n = 0U;
  size_t start = loop->poll_start;
  loop->poll_start = femu_ev_poll_resume(start + 1U, loop->poll_count);
  for (size_t k = 0U; k < loop->poll_count && out_n < cap; k++) {
    size_t i = femu_ev_poll_index(start, k, loop->poll_count);
    if (pfds[i].revents == 0) continue;
    uint32_t m = femu_evl_mask((pfds[i].revents & POLLIN) != 0, (pfds[i].revents & POLLOUT) != 0,
                               (pfds[i].revents & POLLHUP) != 0, (pfds[i].revents & (POLLERR | POLLNVAL)) != 0);
    out_events[out_n].fd = loop->poll_slots[i].fd;
    out_events[out_n].events = m;
    out_events[out_n].user_data = loop->poll_slots[i].user_data;
    out_n++;
    if (out_n == cap) loop->poll_start = femu_ev_poll_resume(i + 1U, loop->poll_count);
  }
  return (int)out_n;
#endif
}

/* --- Atomic `ready.json` Writer (`crates/fireemu/src/readiness.rs` exact parity) --- */

static bool write_all_fd(int fd, const uint8_t *buf, size_t len) {
  size_t off = 0U;
  while (off < len) {
    ssize_t w = write(fd, buf + off, len - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    off += (size_t)w;
  }
  return true;
}

bool femu_ready_file_publish(femu_ready_file_t *rf, const char *path, femu_slice_t json_bytes) {
  if (rf == NULL || path == NULL || (json_bytes.len > 0U && json_bytes.ptr == NULL)) {
    return false;
  }
  memset(rf, 0, sizeof(*rf));
  size_t plen = strlen(path);
  /* Reject control chars in file path (`50-input-canonicalization.md`) */
  if (!femu_ready_path_ok((const uint8_t *)path, plen, sizeof(rf->path))) {
    return false;
  }

  char tmp_path[1088];
  int n = snprintf(tmp_path, sizeof(tmp_path), "%s.ready-%ld", path, (long)getpid());
  if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
    return false;
  }

  /* Allocate ownership metadata BEFORE `link()` so `link()` is the final fallible operation! */
  uint8_t *copy = (uint8_t *)malloc(json_bytes.len > 0U ? json_bytes.len : 1U);
  if (copy == NULL) {
    return false;
  }
  if (json_bytes.len > 0U) {
    memcpy(copy, json_bytes.ptr, json_bytes.len);
  }

  int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) {
    free(copy);
    return false;
  }
  uint64_t pub_dev = 0ULL, pub_ino = 0ULL;
#ifdef _WIN32
  bool ok = write_all_fd(fd, json_bytes.ptr, json_bytes.len) && (fsync(fd) == 0) &&
            femu_win_file_identity_fd(fd, &pub_dev, &pub_ino);
#else
  struct stat pub_st;
  bool ok = write_all_fd(fd, json_bytes.ptr, json_bytes.len) && (fsync(fd) == 0) &&
            (fstat(fd, &pub_st) == 0);
  if (ok) {
    pub_dev = (uint64_t)pub_st.st_dev;
    pub_ino = (uint64_t)pub_st.st_ino;
  }
#endif
  (void)close(fd);
  if (!ok) {
    (void)unlink(tmp_path);
    free(copy);
    return false;
  }

  /* `link()` atomically publishes without overwriting an existing file at `path` (`EEXIST`) */
  if (link(tmp_path, path) != 0) {
    (void)unlink(tmp_path);
    free(copy);
    return false;
  }
  (void)unlink(tmp_path);

  memcpy(rf->path, path, plen + 1U);
  rf->bytes = copy;
  rf->len = json_bytes.len;
  rf->dev = pub_dev;
  rf->ino = pub_ino;
  rf->active = true;
  return true;
}

void femu_ready_file_withdraw(femu_ready_file_t *rf) {
  if (rf == NULL || !rf->active) {
    return;
  }
  /* Open non-blocking without following symlinks so FIFO/device replacement never hangs shutdown,
   * and verify `(st_dev, st_ino)` + regular-file byte parity before and immediately prior to `unlink`. */
  int open_flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
#ifdef O_NOFOLLOW
  open_flags |= O_NOFOLLOW;
#endif
  int fd = open(rf->path, open_flags);
  if (fd >= 0) {
    struct stat st;
    uint64_t cur_dev = 0ULL, cur_ino = 0ULL;
#ifdef _WIN32
    bool id_ok = (fstat(fd, &st) == 0) && S_ISREG(st.st_mode) && femu_win_file_identity_fd(fd, &cur_dev, &cur_ino);
#else
    bool id_ok = (fstat(fd, &st) == 0) && S_ISREG(st.st_mode);
    if (id_ok) { cur_dev = (uint64_t)st.st_dev; cur_ino = (uint64_t)st.st_ino; }
#endif
    if (femu_ready_same_file(id_ok, cur_dev, rf->dev, cur_ino, rf->ino, id_ok ? (uint64_t)st.st_size : 0U, rf->len)) {
      bool same = true;
      if (rf->len > 0U) {
        uint8_t *check = (uint8_t *)malloc(rf->len);
        if (check != NULL) {
          size_t got = 0U;
          while (got < rf->len) {
            ssize_t r = read(fd, check + got, rf->len - got);
            if (r <= 0) break;
            got += (size_t)r;
          }
          same = (got == rf->len) && (memcmp(check, rf->bytes, rf->len) == 0);
          free(check);
        } else {
          same = false;
        }
      }
      (void)close(fd);
#ifdef _WIN32
      uint64_t ldev = 0ULL, lino = 0ULL;
      if (femu_ready_same_file(same && femu_win_file_identity_path(rf->path, &ldev, &lino), ldev, rf->dev, lino, rf->ino,
                               rf->len, rf->len)) {
        (void)unlink(rf->path);
      }
#else
      struct stat lst;
      bool linked = same && lstat(rf->path, &lst) == 0 && S_ISREG(lst.st_mode);
      if (femu_ready_same_file(linked, linked ? (uint64_t)lst.st_dev : 0U, rf->dev, linked ? (uint64_t)lst.st_ino : 0U,
                               rf->ino, rf->len, rf->len)) {
        (void)unlink(rf->path);
      }
#endif
    } else {
      (void)close(fd);
    }
  }
  free(rf->bytes);
  rf->bytes = NULL;
  rf->len = 0U;
  rf->dev = 0ULL;
  rf->ino = 0ULL;
  rf->active = false;
}

#endif /* !C2PULSE */
