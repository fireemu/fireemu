#ifndef FEMU_LOG_HANDSHAKE_H
#define FEMU_LOG_HANDSHAKE_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* A delimiter may straddle two peeks. Only the final byte has to be new. */
#define FEMU_LOG_HEAD_LAST(s, i) ((i) >= 3 && s[i] == 10 && s[i - 1] == 13 && s[i - 2] == 10 && s[i - 3] == 13)

static inline size_t femu_log_head_end(_array const uint8_t *s, size_t used, size_t len)
  _requires(used <= len && len <= s._length)
  _ensures(return == 0 || (used < return && return <= len && return >= 4))
  _ensures(return > 0 ==> (s[return - 1] == 10 && s[return - 2] == 13 && s[return - 3] == 10 && s[return - 4] == 13))
  _ensures(_forall(size_t j, (used <= j && j < len && (return == 0 || j + 1 < return)) ==> !FEMU_LOG_HEAD_LAST(s, j)))
{
  size_t i = used;
  while (i < len)
    _invariant(used <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (used <= j && j < i) ==> !FEMU_LOG_HEAD_LAST(s, j)))
    _decreases(len - i)
  {
    if (i >= 3U && s[i] == 10U && s[i - 1U] == 13U && s[i - 2U] == 10U && s[i - 3U] == 13U) return i + 1U;
    i++;
  }
  return 0U;
}

/* A complete head wins even if its last byte occupies the one-byte lookahead. */
enum { LOG_HEAD_MORE, LOG_HEAD_DONE, LOG_HEAD_OVERSIZE };
static inline uint32_t femu_log_head_action(bool complete, size_t used, size_t received, size_t wanted)
  _ensures(return == (complete && received == wanted ? 1 : used > 8192 ? 2 : 0))
{
  if (complete && received == wanted) return 1U;
  return used > 8192U ? 2U : 0U;
}

enum { LOG_FRAME_MORE, LOG_FRAME_ERROR, LOG_FRAME_CLOSE, LOG_FRAME_PONG, LOG_FRAME_SKIP };
static inline uint32_t femu_log_frame_action(uint32_t status, uint8_t first)
  _ensures(return == (status == 1 ? 0 : status != 0 ? 1 : (_specint)first % 16 == 8 ? 2 : (_specint)first % 16 == 9 ? 3 : 4))
{
  if (status == 1U) return 0U;
  if (status != 0U) return 1U;
  uint32_t opcode = (uint32_t)first % 16U;
  if (opcode == 8U) return 2U;
  return opcode == 9U ? 3U : 4U;
}

/* The largest frame occupies one MiB plus a 14-byte masked header. Zero means no further growth. */
static inline uint64_t femu_log_grow(uint64_t capacity)
  _ensures(return == (capacity >= 1048590 ? 0 : capacity >= 524288 ? 1048590 : capacity * 2))
  _ensures(return <= 1048590 && (return == 0 || return > capacity))
{
  if (capacity >= 1048590ULL) return 0ULL;
  if (capacity >= 524288ULL) return 1048590ULL;
  return capacity * 2ULL;
}

enum { LOG_SEND_FAILED, LOG_SEND_RETRY, LOG_SEND_POLL, LOG_SEND_ADVANCE };
static inline uint32_t femu_log_send_action(int64_t sent, bool interrupted, bool blocked)
  _ensures(return == (sent > 0 ? 3 : sent == 0 ? 0 : interrupted ? 1 : blocked ? 2 : 0))
{
  if (sent < 0 && interrupted) return 1U;
  if (sent < 0 && blocked) return 2U;
  return sent > 0 ? 3U : 0U;
}

/* Measure the interval since the first blocked write, ignoring the time spent before it. */
static inline bool femu_log_stalled(int64_t now, int64_t prior, _out int64_t *start)
  _ensures(*start == (prior < 0 ? now : prior))
  _ensures(return == (prior >= 0 && (_specint)now - prior >= 1000))
{
  if (prior < 0) {
    *start = now;
    return false;
  }
  *start = prior;
  return now >= prior && now - prior >= 1000;
}

/* Host rejection precedes syntax errors, which precede the method check. */
static inline uint32_t femu_log_request_status(uint32_t status, bool get)
  _ensures(return == (status == 9 ? 403 : status != 0 ? 400 : get ? 101 : 405))
{
  if (status == 9U) return 403U;
  if (status != 0U) return 400U;
  return get ? 101U : 405U;
}

enum { LOG_UPGRADE_OK, LOG_UPGRADE_ORIGIN, LOG_UPGRADE_MISSING, LOG_UPGRADE_KEY };
static inline uint32_t femu_log_upgrade_action(bool multiple, bool allowed, bool websocket, bool key)
  _ensures(return == (multiple || !allowed ? 1 : !websocket ? 2 : !key ? 3 : 0))
{
  if (multiple || !allowed) return 1U;
  if (!websocket) return 2U;
  return key ? 0U : 3U;
}

enum { LOG_ACCEPT_RETRY, LOG_ACCEPT_BACKOFF, LOG_ACCEPT_CLOSE, LOG_ACCEPT_DISPATCH };
static inline uint32_t femu_log_accept_action(int fd, bool transient, bool remote)
  _ensures(return == (fd < 0 ? (transient ? 0 : 1) : (remote ? 2 : 3)))
{
  if (fd < 0) return transient ? 0U : 1U;
  return remote ? 2U : 3U;
}

#endif
