#ifndef FEMU_HTTP_DRAIN_POLICY_H
#define FEMU_HTTP_DRAIN_POLICY_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The bytes consumed by one bounded drain step. */
static inline uint64_t femu_http_drain_take(uint64_t remaining, uint64_t available)
  _ensures(return <= remaining)
  _ensures(return <= available)
  _ensures(remaining <= available ==> return == remaining)
  _ensures(available < remaining ==> return == available)
{
  return remaining < available ? remaining : available;
}

/* A waiting function may use the public Auth API. Defer other HTTP control operations until the outer turn. */
static inline bool femu_defer_control_request(bool nested, bool startup, bool auth)
  _ensures(return == (nested && (startup || !auth)))
{
  return nested && (startup || !auth);
}

/* Whether an HTTP/1.1 connection that finished writing a closing response should half-close and drain unread bytes. */
static inline bool femu_http_should_close_drain(bool close_after_write, bool peer_eof,
                                                bool is_http1, bool already_draining,
                                                bool has_fd)
  _ensures(return == (close_after_write && !peer_eof && is_http1 && !already_draining && has_fd))
{
  return close_after_write && !peer_eof && is_http1 && !already_draining && has_fd;
}

/* Whether a half-closed HTTP/1.1 connection should keep discarding unread request bytes before close. */
static inline bool femu_http_close_drain_continue(uint64_t drained, uint64_t max_bytes,
                                                  uint64_t now_ms, uint64_t deadline_ms,
                                                  bool saw_eof_or_err)
  _ensures(return == (!saw_eof_or_err && drained < max_bytes && now_ms < deadline_ms))
{
  return !saw_eof_or_err && drained < max_bytes && now_ms < deadline_ms;
}

/* Remaining bytes in the bounded close-drain budget, clamped to `chunk_cap`. */
static inline uint64_t femu_http_close_drain_want(uint64_t drained, uint64_t max_bytes, uint64_t chunk_cap)
  _requires(drained <= max_bytes)
  _ensures(return <= max_bytes - drained)
  _ensures(return <= chunk_cap)
  _ensures(max_bytes - drained <= chunk_cap ==> return == max_bytes - drained)
  _ensures(chunk_cap < max_bytes - drained ==> return == chunk_cap)
{
  uint64_t rem = max_bytes - drained;
  return rem < chunk_cap ? rem : chunk_cap;
}

#endif
