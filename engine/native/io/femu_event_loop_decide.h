#ifndef FEMU_EVENT_LOOP_DECIDE_H
#define FEMU_EVENT_LOOP_DECIDE_H
/* Decisions of the event loop and the ready file over scalars and bytes, proved with C-with-PAL (scripts/verify-pal.sh).
 * femu_event_loop.c keeps the kqueue/epoll/poll and file system calls. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Loopback wake listener accepts only the peer address and port of its own connector. */
static inline bool femu_wake_peer_matches(uint32_t addr, uint16_t port, uint32_t local_addr, uint16_t local_port)
  _ensures(return == (addr == local_addr && port == local_port))
{
  return addr == local_addr && port == local_port;
}

/* The event mask (FEMU_EV_READ 1, WRITE 2, EOF 4, ERROR 8) of what a backend reported. */
static inline uint32_t femu_evl_mask(bool readable, bool writable, bool eof, bool error)
  _ensures(return <= 15)
  _ensures((return % 2 == 1) == readable)
  _ensures(((return / 2) % 2 == 1) == writable)
  _ensures(((return / 4) % 2 == 1) == eof)
  _ensures((return / 8 == 1) == error)
{
  uint32_t m = 0U;
  if (readable) m = m + 1U;
  if (writable) m = m + 2U;
  if (eof) m = m + 4U;
  if (error) m = m + 8U;
  return m;
}

/* How many events one wait may report: the caller's room, at most the backend buffer `limit`. */
static inline size_t femu_evl_cap(size_t room, size_t limit)
  _ensures(return == (room > limit ? limit : room))
{
  if (room > limit) return limit;
  return room;
}

/* A kevent timeout from milliseconds: seconds in `*sec`, nanoseconds in the return value. */
static inline int64_t femu_evl_timeout_ns(int32_t timeout_ms, _out int64_t *sec)
  _requires(timeout_ms >= 0)
  _ensures(*sec * 1000 + return / 1000000 == timeout_ms)
  _ensures(return >= 0 && return < 1000000000 && return % 1000000 == 0)
{
  *sec = (int64_t)(timeout_ms / 1000);
  return (int64_t)(timeout_ms % 1000) * 1000000;
}

/* A ready-file path that may be published: 1 byte or more, short enough that `<path>.ready-<pid>` fits `cap - 32`,
 * and no control character (an operator reads it back from a terminal). */
static inline bool femu_ready_path_ok(_array const uint8_t *p, size_t len, size_t cap)
  _requires(p._length == len && cap >= 32)
  _ensures(return == (len > 0 && len < cap - 32 && !_exists(size_t j, j < len && (p[j] < 32 || p[j] == 127))))
{
  if (len == 0U || len >= cap - 32U) return false;
  size_t j = 0U;
  while (j < len)
    _invariant(p._length == len && j <= len)
    _invariant(!_exists(size_t k, k < j && (p[k] < 32 || p[k] == 127)))
    _decreases(len - j)
  {
    if (p[j] < 32U || p[j] == 127U) return false;
    j = j + 1U;
  }
  return true;
}

/* Whether a file found at the ready-file path is still the one this process published: its identity could be read, it
 * has the published device and inode, and its size is the published length. */
static inline bool femu_ready_same_file(bool identified, uint64_t dev, uint64_t want_dev, uint64_t ino, uint64_t want_ino,
                                        uint64_t size, uint64_t want_len)
  _ensures(return == (identified && dev == want_dev && ino == want_ino && size == want_len))
{
  return identified && dev == want_dev && ino == want_ino && size == want_len;
}

#endif
