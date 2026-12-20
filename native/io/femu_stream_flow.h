#ifndef FEMU_STREAM_FLOW_H
#define FEMU_STREAM_FLOW_H
/* Flow control and message framing of the gRPC streams, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuStreamFlow,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : nat = if i < S.length s then FStar.UInt8.v (S.index s i) else 0
  let be32 (s: S.seq FStar.UInt8.t) (i: nat) : nat =
    byte s i * 16777216 + byte s (i + 1) * 65536 + byte s (i + 2) * 256 + byte s (i + 3)
  (* The bytes of the first n of `s` that belong to the gRPC message at p: its 5-byte prefix and body, or what is there. *)
  let message (s: S.seq FStar.UInt8.t) (n: nat) (p: nat) : Tot pos =
    if p + 5 <= n && be32 s (p + 1) <= n - p - 5 then 5 + be32 s (p + 1) else if p < n then n - p else 1
  (* What is left of the message under way once `k` more bytes from p went out, when `left` bytes of it were left. *)
  let rec left_after (s: S.seq FStar.UInt8.t) (n: nat) (p: nat) (left: nat) (k: nat) : Tot nat (decreases k) =
    if k = 0 then left else
    let m = if left = 0 then message s n p else left in
    if k <= m then m - k else left_after s n (p + m) 0 (k - m)
  let left_step (s: S.seq FStar.UInt8.t) (n: nat) (p: nat) (left: nat) (k: nat)
    : Lemma (requires k > 0)
            (ensures (let m = if left = 0 then message s n p else left in
                      left_after s n p left k == (if k <= m then m - k else left_after s n (p + m) 0 (k - m)))) = ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */
#define FLOW_BE32(s, i) ((_specint)_inline_pulse(FemuStreamFlow.be32 (reveal val_##s) (SizeT.v $(i))))
/* The length in the 5-byte prefix of a gRPC message. */
#define FLOW_PREFIX(s) ((_specint)_inline_pulse(FemuStreamFlow.be32 (reveal val_##s) 1))
#define FLOW_MESSAGE(s, n, p) ((_specint)_inline_pulse(FemuStreamFlow.message (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(p))))
#define FLOW_LEFT(s, n, p, left, k) \
  ((_specint)_inline_pulse(FemuStreamFlow.left_after (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(p)) (SizeT.v $(left)) \
                           (SizeT.v $(k))))

/* The big-endian 32-bit number at `at`. */
static inline uint32_t flow_be32(_array const uint8_t *s, size_t len, size_t at)
  _requires(len == s._length && at <= len && len - at >= 4)
  _ensures((_specint)return == FLOW_BE32(s, at))
{
  (void)len;
  uint32_t a = s[at];
  uint32_t b = s[at + 1U];
  uint32_t c = s[at + 2U];
  uint32_t d = s[at + 3U];
  return a * 16777216U + b * 65536U + c * 256U + d;
}

#define FLOW_WAIT_WINDOW 0U /* the peer's window is used up: a WINDOW_UPDATE resumes */
#define FLOW_WAIT_SOCKET 1U /* the output queue is full: the socket resumes */
#define FLOW_SEND 2U
/* Whether the next DATA frame can go out, and its payload size: the smallest of what is left (`rest`), both flow-control
 * windows, the peer's frame limit (at least 16384) and the room for it and its 9-byte header below `high_water` behind
 * the `queued` bytes of output. */
static inline uint8_t flow_next_data(int64_t conn_window, int64_t stream_window, uint64_t rest, uint32_t max_frame,
                                     uint64_t queued, uint64_t high_water, _out uint64_t *size)
  _requires(high_water >= 9 && rest > 0)
  _ensures(return == ((conn_window <= 0 || stream_window <= 0) ? 0 : queued >= high_water - 9 ? 1 : 2))
  _ensures(return != 2 ==> *size == 0)
  _ensures(return == 2 ==> (0 < *size && *size <= rest && (_specint)*size <= conn_window &&
                            (_specint)*size <= stream_window && *size <= high_water - 9 - queued &&
                            (*size <= 16384 || *size <= max_frame)))
  _ensures(return == 2 ==> (*size == rest || (_specint)*size == conn_window || (_specint)*size == stream_window ||
                            *size == high_water - 9 - queued || (*size >= 16384 && *size >= max_frame)))
{
  *size = 0U;
  if (conn_window <= 0 || stream_window <= 0) return FLOW_WAIT_WINDOW;
  if (queued >= high_water - 9U) return FLOW_WAIT_SOCKET;
  uint64_t n = rest;
  if (n > (uint64_t)conn_window) n = (uint64_t)conn_window;
  if (n > (uint64_t)stream_window) n = (uint64_t)stream_window;
  if (n > 16384U && n > max_frame) n = max_frame < 16384U ? 16384U : max_frame;
  if (n > high_water - 9U - queued) n = high_water - 9U - queued;
  *size = n;
  return FLOW_SEND;
}

/* What is left of the message under way (`left` bytes), or when that is 0 the size of the gRPC message (with its prefix)
 * at `at` of the output, cut at its end. */
static inline size_t flow_message_size(_array const uint8_t *s, size_t len, size_t at, size_t left)
  _requires(len == s._length && at < len)
  _ensures(0 < return && (left != 0 ==> return == left))
  _ensures(left == 0 ==> (return <= len - at && (_specint)return == FLOW_MESSAGE(s, len, at)))
{
  if (left != 0U) return left;
  size_t room = len - at;
  if (room < 5U) return room;
  uint32_t body = flow_be32(s, len, at + 1U);
  room = room - 5U;
  if (body > room) return len - at;
  return (size_t)body + 5U;
}

/* How much of the message under way is left once the `size` output bytes from `at` are sent; `left` was left before
 * them, and 0 says that a message starts at `at`. An aborted stream ends its output there. */
static inline size_t flow_message_left(_array const uint8_t *s, size_t len, size_t at, size_t left, size_t size)
  _requires(len == s._length && at <= len && size <= len - at)
  _ensures((_specint)return == FLOW_LEFT(s, len, at, left, size))
{
  size_t pos = at;
  size_t rest = size;
  size_t open = left;
  while (rest > 0U)
    _invariant(len == s._length && at <= len && size <= len - at && pos <= len && rest <= len - pos)
    _invariant(FLOW_LEFT(s, len, pos, open, rest) == FLOW_LEFT(s, len, at, left, size))
    _decreases(rest)
  {
    _ghost_stmt(FemuStreamFlow.left_step (reveal val_s) (SizeT.v $(len)) (SizeT.v $(pos)) (SizeT.v $(open)) (SizeT.v $(rest)));
    open = flow_message_size(s, len, pos, open);
    if (rest <= open) return open - rest;
    pos = pos + open;
    rest = rest - open;
    open = 0U;
  }
  return open;
}

#define FLOW_INPUT_PART 0U
#define FLOW_INPUT_COMPRESSED 1U
#define FLOW_INPUT_TOO_LARGE 2U
#define FLOW_INPUT_WHOLE 3U
/* What the input buffer starts with: part of a gRPC message, a compressed one, one over `limit` bytes, or a whole one,
 * whose body of `body` bytes follows the 5-byte prefix. A bad prefix is refused before the rest arrives. */
static inline uint8_t flow_next_input(_array const uint8_t *s, size_t len, uint32_t limit, _out uint32_t *body)
  _requires(len == s._length)
  _ensures(return <= 3 && (len < 5 ==> return == 0))
  _ensures(len >= 5 ==> (return == 1) == (s[0] != 0))
  _ensures((len >= 5 && s[0] == 0) ==> ((_specint)*body == FLOW_PREFIX(s) && (return == 2) == (*body > limit)))
  _ensures((len >= 5 && s[0] == 0 && *body <= limit) ==> return == (*body <= len - 5 ? 3 : 0))
{
  *body = 0U;
  if (len < 5U) return FLOW_INPUT_PART;
  if (s[0] != 0U) return FLOW_INPUT_COMPRESSED;
  uint32_t n = flow_be32(s, len, 1U);
  *body = n;
  if (n > limit) return FLOW_INPUT_TOO_LARGE;
  if (n > len - 5U) return FLOW_INPUT_PART;
  return FLOW_INPUT_WHOLE;
}

/* The capacity an input buffer of `cap` bytes keeps for the `rest` bytes left in it: none when it is empty, and when at
 * most half of one over 4096 is used, what is left but at least 4096. */
static inline size_t flow_kept_capacity(size_t cap, size_t rest)
  _requires(rest <= cap)
  _ensures(rest <= return && return <= cap)
  _ensures(return == (rest == 0 ? 0 : (cap > 4096 && rest <= cap / 2) ? (rest < 4096 ? 4096 : rest) : cap))
{
  if (rest == 0U) return 0U;
  if (cap <= 4096U || rest > cap / 2U) return cap;
  return rest < 4096U ? 4096U : rest;
}

#define FLOW_PUT_BACKLOG 0U
#define FLOW_PUT_APPEND 1U
#define FLOW_PUT_FRAME 2U
#define FLOW_PUT_ANSWER 3U
/* Where the next `len` output bytes of a stream go. A Listen stream writes them to its backlog once it has one, when they
 * do not fit behind the `unsent` bytes of its block of `block` bytes, or when the server already holds too much (`held`
 * of `budget`). Otherwise they go behind the output that is there, or become it: a frame of a bidirectional stream,
 * which the budget bounds, or a finished answer. */
static inline uint8_t flow_output_place(bool backlog, bool listen, uint64_t unsent, uint64_t len, uint64_t block,
                                        uint64_t held, uint64_t budget, bool has_output, bool bidi)
  _ensures(return == ((backlog || (listen && (unsent > block || len > block - unsent || held > budget ||
                                              len > budget - held))) ? 0 : has_output ? 1 : bidi ? 2 : 3))
{
  if (backlog) return FLOW_PUT_BACKLOG;
  if (listen && (unsent > block || len > block - unsent || held > budget || len > budget - held)) return FLOW_PUT_BACKLOG;
  if (has_output) return FLOW_PUT_APPEND;
  return bidi ? FLOW_PUT_FRAME : FLOW_PUT_ANSWER;
}

/* Whether an output buffer that counts as `counted` bytes may grow to `cap` bytes while the server holds `held`. */
static inline bool flow_may_grow(uint64_t cap, uint64_t counted, uint64_t held, uint64_t budget)
  _ensures(return == (held <= budget && (cap <= counted || cap - counted <= budget - held)))
{
  if (held > budget) return false;
  return cap <= counted || cap - counted <= budget - held;
}

#define FLOW_ROOM_FITS 0U
#define FLOW_ROOM_GROW 1U
#define FLOW_ROOM_LIMIT 2U
/* Whether `extra` more bytes fit behind the `len` bytes of a buffer: as it is, after it grows, or not within `max`. */
static inline uint8_t flow_room(uint64_t len, uint64_t cap, uint64_t extra, uint64_t max)
  _ensures(return == (extra == 0 ? 0 : (extra > max || len > max - extra) ? 2 : len + extra > cap ? 1 : 0))
{
  if (extra == 0U) return FLOW_ROOM_FITS;
  if (extra > max || len > max - extra) return FLOW_ROOM_LIMIT;
  return len + extra > cap ? FLOW_ROOM_GROW : FLOW_ROOM_FITS;
}

/* The count of held bytes once `freed` of them are released; a count that is too low stops at 0. */
static inline size_t flow_released(size_t held, size_t freed)
  _ensures(return == (held >= freed ? held - freed : 0))
{
  return held >= freed ? held - freed : 0U;
}

/* The earlier of two deadlines; 0 stands for none in `next`. */
static inline uint64_t flow_earlier_deadline(uint64_t next, uint64_t mine)
  _ensures(return == ((next == 0 || mine < next) ? mine : next))
{
  return next == 0U || mine < next ? mine : next;
}

#define FLOW_END_NONE 0U
#define FLOW_END_TRUNCATED 1U
#define FLOW_END_TELL_ROUTE 2U
#define FLOW_END_CLOSE 3U
/* What the end of the client's input asks for once every whole message was handled: an error when part of a message is
 * left, to tell a product route that listens for it (once), or else to close the stream. */
static inline uint8_t flow_input_end(bool live, bool ended, size_t rest, bool route_listens, bool route_told)
  _ensures(return == ((!live || !ended) ? 0 : rest > 0 ? 1 : route_listens ? (route_told ? 0 : 2) : 3))
{
  if (!live || !ended) return FLOW_END_NONE;
  if (rest > 0U) return FLOW_END_TRUNCATED;
  if (!route_listens) return FLOW_END_CLOSE;
  return route_told ? FLOW_END_NONE : FLOW_END_TELL_ROUTE;
}

#endif
