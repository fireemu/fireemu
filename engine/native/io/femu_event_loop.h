#ifndef FEMU_EVENT_LOOP_H
#define FEMU_EVENT_LOOP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_slice.h"
#include "pal.h"

/* Keep the wakeup and reactor backends in sync, including forced poll builds. */
#if !defined(FEMU_EVENT_LOOP_POLL)
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define FEMU_USE_KQUEUE 1
#elif defined(__linux__)
#define FEMU_USE_EPOLL 1
#endif
#endif

#define FEMU_EV_READ  1U
#define FEMU_EV_WRITE 2U
#define FEMU_EV_EOF   4U
#define FEMU_EV_ERROR 8U

#ifndef FEMU_EVENT_LOOP_MAX_EVENTS
#define FEMU_EVENT_LOOP_MAX_EVENTS 64U
#endif

/* The poll backend's descriptors grow up to this many: every connection the server may be configured for, and more. */
#ifndef FEMU_EVENT_LOOP_MAX_FDS
#define FEMU_EVENT_LOOP_MAX_FDS 131072U
#endif

typedef struct {
  int fd;
  uint32_t events;
  void *user_data;
} femu_io_event_t;

struct pollfd;
typedef struct femu_event_hub femu_event_hub_t;

/* A poll descriptor or a registration retained for migration. */
typedef struct {
  int fd;
  uint32_t mask;
  void *user_data;
} femu_poll_slot_t;

typedef struct {
  bool initialized, migratable;
  struct femu_event_hub *hub;
  uint32_t hub_member;
  int backend_fd; /* kqueue fd on BSD/macOS, epoll fd on Linux, -1 on poll fallback */
  /* Migration reuses poll_slots. Only poll needs poll_set and poll_start. */
  size_t poll_count, poll_capacity, poll_start;
  femu_poll_slot_t *poll_slots;
  struct pollfd *poll_set;
} femu_event_loop_t;

typedef struct {
  char path[1024];
  uint8_t *bytes;
  size_t len;
  uint64_t dev;
  uint64_t ino;
  bool active;
} femu_ready_file_t;

/* --- C-with-PAL verified event mask validation kernel --- */

static inline bool femu_ev_mask_is_valid(uint32_t mask)
  _ensures(return == ((mask == 1U) || (mask == 2U) || (mask == 3U)))
{
  return (mask == 1U) || (mask == 2U) || (mask == 3U);
}

/* --- Non-blocking Reactor (`kqueue` / `epoll` / `poll`) --- */

bool femu_event_loop_init(femu_event_loop_t *loop);
/* Permanent physical backends need no copy of their kernel registrations. */
bool femu_event_loop_init_direct(femu_event_loop_t *loop);
bool femu_event_loop_attach_hub(femu_event_loop_t *loop, femu_event_hub_t *hub, uint32_t member);
void femu_event_loop_destroy(femu_event_loop_t *loop);

bool femu_event_loop_add(femu_event_loop_t *loop, int fd, uint32_t mask, void *user_data);
bool femu_event_loop_mod(femu_event_loop_t *loop, int fd, uint32_t mask, void *user_data);
void femu_event_loop_del(femu_event_loop_t *loop, int fd);

/* Wait up to `timeout_ms` (`< 0` = infinite, `0` = non-blocking poll).
 * Returns number of ready events in `[0..max_events]`, or `-1` on fatal error. */
int femu_event_loop_wait(femu_event_loop_t *loop,
                         femu_io_event_t *out_events,
                         size_t max_events,
                         int timeout_ms);

/* --- Non-blocking TCP Socket Helpers --- */

bool femu_set_nonblocking_cloexec(int fd);
int femu_tcp_listen_loopback(uint16_t requested_port, uint16_t *out_bound_port);
int femu_tcp_listen_host(const char *host, uint16_t requested_port, uint16_t *out_bound_port);
/* Listens on [::1]:`port` alone (IPV6_V6ONLY), or -1 when the host has no IPv6 loopback or the port is taken. */
int femu_tcp_listen_ipv6_loopback(uint16_t port);
int femu_tcp_accept_nonblocking(int listen_fd, bool *remote);
void femu_fd_close_safe(int *fd);

/* --- Atomic `ready.json` Descriptor Publication (`readiness.rs` parity) ---
 * Precondition: the parent directory of `path` should be owned by the invoking user (non-world-
 * writable or sticky) so unprivileged processes cannot swap directory entries concurrently.
 * `publish` stages `0600` temp bytes + `fsync` + `link()` as the final fallible step; `withdraw`
 * opens with `O_NONBLOCK | O_NOFOLLOW` and checks `(st_dev, st_ino)` + exact byte parity. */

bool femu_ready_file_publish(femu_ready_file_t *rf, const char *path, femu_slice_t json_bytes);
void femu_ready_file_withdraw(femu_ready_file_t *rf);

#endif
