#ifndef FEMU_PRODUCT_PORT_DECIDE_H
#define FEMU_PRODUCT_PORT_DECIDE_H
/* Decisions of the product ports (femu_product_port.c) over scalars and bytes, proved with C-with-PAL
 * (scripts/verify-pal.sh). The port keeps the reads, writes, buffers and callbacks; these choose what happens. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_product_port.h"

#define FEMU_PP_LOWER(c) (((c) >= 65 && (c) <= 90) ? (c) + 32 : (c))

/* Whether `a` equals the lowercase text `lit` ignoring ASCII case (header names and the `websocket` token). */
static inline bool femu_pp_ascii_ieq(_array const uint8_t *a, size_t alen, _array const uint8_t *lit, size_t n)
  _requires(a._length == alen && lit._length == n)
  _ensures(return == (alen == n && _forall(size_t k, k < n ==> FEMU_PP_LOWER(a[k]) == lit[k])))
{
  if (alen != n) return false;
  size_t k = 0U;
  while (k < n)
    _invariant(a._length == alen && lit._length == n && alen == n && k <= n)
    _invariant(_forall(size_t j, j < k ==> FEMU_PP_LOWER(a[j]) == lit[j]))
    _decreases(n - k)
  {
    uint8_t ch = a[k];
    if (ch >= 65U && ch <= 90U) ch = (uint8_t)(ch + 32U);
    if (ch != lit[k]) return false;
    k = k + 1U;
  }
  return true;
}

/* A page on another site is refused: more than one Origin, or one that is not a loopback origin. */
static inline bool femu_pp_origin_refused(size_t count, bool loopback)
  _ensures(return == (count > 1 || (count == 1 && !loopback)))
{
  return count > 1U || (count == 1U && !loopback);
}

/* Whether the next input chunk is read: at most 8 a turn, and not past the end of input, a pending close, or while
 * requests wait behind a large answer. */
static inline bool femu_pp_keep_reading(size_t chunks, bool active, bool close_after_write, bool peer_eof,
                                        bool large_output, size_t rlen)
  _ensures(return == (chunks < 8 && active && !close_after_write && !peer_eof && !(large_output && rlen > 0)))
{
  return chunks < 8U && active && !close_after_write && !peer_eof && !(large_output && rlen > 0U);
}

/* What a read result means: 0 bytes arrived, 1 retry (EINTR), 2 nothing more now (EAGAIN), 3 close (another error),
 * 4 end of input. */
static inline uint8_t femu_pp_read_outcome(int64_t r, bool interrupted, bool would_block)
  _ensures(r > 0 ==> return == 0)
  _ensures(r == 0 ==> return == 4)
  _ensures(r < 0 ==> return == (interrupted ? 1 : would_block ? 2 : 3))
{
  if (r > 0) return 0U;
  if (r == 0) return 4U;
  if (interrupted) return 1U;
  if (would_block) return 2U;
  return 3U;
}

/* What input past the buffer limit does: 0 refuse the HTTP/1 request as too large, 1 close a WebSocket with
 * 1009, 2 close the connection. */
static inline uint8_t femu_pp_oversize_action(femu_product_conn_mode_t mode)
  _ensures(return == (mode == FEMU_PRODUCT_CONN_HTTP1 ? 0 : mode == FEMU_PRODUCT_CONN_WEBSOCKET ? 1 : 2))
{
  if (mode == FEMU_PRODUCT_CONN_HTTP1) return 0U;
  if (mode == FEMU_PRODUCT_CONN_WEBSOCKET) return 1U;
  return 2U;
}

/* The read buffer capacity for `need` bytes: from at least 16 KiB, doubled until it holds them, at most `max`. */
static inline size_t femu_pp_grow_cap(size_t rcap, size_t need, size_t max)
  _requires(need <= max && max <= 4611686018427387904)
  _ensures(return <= max && return >= need)
  _ensures(return >= (rcap < 16384 ? 16384 : rcap) || return == max)
  _ensures(return == max || return == (rcap < 16384 ? 16384 : rcap) ||
           (return % 2 == 0 && return / 2 >= (rcap < 16384 ? 16384 : rcap) && return / 2 < need))
{
  size_t ncap = rcap < 16384U ? 16384U : rcap;
  if (ncap >= max) return max;
  size_t base = ncap;
  (void)base;
  while (ncap < need)
    _invariant(ncap < max && max <= 4611686018427387904 && need <= max && ncap >= base)
    _invariant(ncap == base || (ncap % 2 == 0 && ncap / 2 >= base && ncap / 2 < need))
    _invariant(base == (rcap < 16384 ? 16384 : rcap))
    _decreases(max - ncap)
  {
    if (ncap >= max - ncap) return max;
    ncap = ncap + ncap;
  }
  return ncap;
}

/* Where newly read bytes go once the protocol is known: 0 wait for more bytes, 1 HTTP/2 cleartext, 2 WebSocket,
 * 3 HTTP/1, 4 nowhere yet (a held or streamed answer is pending). */
static inline uint8_t femu_pp_readable_route(femu_conn_proto_t proto, femu_product_conn_mode_t mode)
  _ensures(proto == FEMU_CONN_PROTO_NEED_MORE ==> return == 0)
  _ensures(proto != FEMU_CONN_PROTO_NEED_MORE ==>
           return == (mode == FEMU_PRODUCT_CONN_H2C ? 1 : mode == FEMU_PRODUCT_CONN_WEBSOCKET ? 2 :
                      mode == FEMU_PRODUCT_CONN_HTTP1 ? 3 : 4))
{
  if (proto == FEMU_CONN_PROTO_NEED_MORE) return 0U;
  if (mode == FEMU_PRODUCT_CONN_H2C) return 1U;
  if (mode == FEMU_PRODUCT_CONN_WEBSOCKET) return 2U;
  if (mode == FEMU_PRODUCT_CONN_HTTP1) return 3U;
  return 4U;
}

/* The Hub reads a too large or chunked `POST /_admin/export` as a head only, so its own checks answer first. */
static inline bool femu_pp_hub_export_head_only(bool hub, bool headers_complete, bool too_large, bool chunked,
                                                bool post_export)
  _ensures(return == (hub && headers_complete && (too_large || chunked) && post_export))
{
  return hub && headers_complete && (too_large || chunked) && post_export;
}

/* The Realtime Database port checks its body itself: 0 go on, 1 too large, 2 an invalid body (an error other than
 * needing more, or needing more after the end of input). */
static inline uint8_t femu_pp_database_body(bool database, bool headers_complete, bool over_limit, femu_wire_err_t we,
                                            bool peer_eof)
  _ensures(!(database && headers_complete) ==> return == 0)
  _ensures((database && headers_complete && over_limit) ==> return == 1)
  _ensures((database && headers_complete && !over_limit) ==>
           return == ((we != FEMU_WIRE_OK && (we != FEMU_WIRE_NEED_MORE || peer_eof)) ? 2 : 0))
{
  if (!database || !headers_complete) return 0U;
  if (over_limit) return 1U;
  if (we != FEMU_WIRE_OK && (we != FEMU_WIRE_NEED_MORE || peer_eof)) return 2U;
  return 0U;
}

/* What a parse result does to the request at the head of the buffer: 0 serve it, 1 wait for more input, 2 refuse
 * its body (the input ended inside it), 3 refuse a non-loopback Host at the Hub, 4 refuse a forbidden Host,
 * 5 refuse a too large body, 6 refuse a malformed request. */
static inline uint8_t femu_pp_parse_action(femu_wire_err_t we, bool headers_complete, bool peer_eof, bool hub)
  _ensures(we == FEMU_WIRE_OK ==> return == 0)
  _ensures(we == FEMU_WIRE_NEED_MORE ==> return == ((peer_eof && headers_complete) ? 2 : 1))
  _ensures(we == FEMU_WIRE_ERR_HOST_FORBIDDEN ==> return == (hub ? 3 : 4))
  _ensures(we == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE ==> return == 5)
  _ensures((we != FEMU_WIRE_OK && we != FEMU_WIRE_NEED_MORE && we != FEMU_WIRE_ERR_HOST_FORBIDDEN &&
            we != FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE) ==> return == 6)
{
  if (we == FEMU_WIRE_NEED_MORE) {
    if (peer_eof && headers_complete) return 2U;
    return 1U;
  }
  if (we == FEMU_WIRE_ERR_HOST_FORBIDDEN) {
    if (hub) return 3U;
    return 4U;
  }
  if (we == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE) return 5U;
  if (we != FEMU_WIRE_OK) return 6U;
  return 0U;
}

/* `100 Continue` goes out once, for a complete HTTP/1.1 head that expects it. */
static inline bool femu_pp_send_continue(bool headers_complete, uint32_t http_minor, bool expects, bool sent)
  _ensures(return == (headers_complete && http_minor == 1 && expects && !sent))
{
  return headers_complete && http_minor == 1U && expects && !sent;
}

/* Whether a handler did what its verdict says; a connection in no known state is closed. */
static inline bool femu_pp_verdict_consistent(femu_product_verdict_t v, bool replied, femu_product_conn_mode_t mode)
  _ensures(return == ((v == FEMU_PRODUCT_REPLIED && replied && mode == FEMU_PRODUCT_CONN_HTTP1) ||
                      (v == FEMU_PRODUCT_HELD && mode == FEMU_PRODUCT_CONN_HELD) ||
                      (v == FEMU_PRODUCT_STREAMING && mode == FEMU_PRODUCT_CONN_STREAMING) ||
                      (v == FEMU_PRODUCT_UPGRADED && mode == FEMU_PRODUCT_CONN_WEBSOCKET) ||
                      (v == FEMU_PRODUCT_DECLINED && !replied)))
{
  if (v == FEMU_PRODUCT_REPLIED) return replied && mode == FEMU_PRODUCT_CONN_HTTP1;
  if (v == FEMU_PRODUCT_HELD) return mode == FEMU_PRODUCT_CONN_HELD;
  if (v == FEMU_PRODUCT_STREAMING) return mode == FEMU_PRODUCT_CONN_STREAMING;
  if (v == FEMU_PRODUCT_UPGRADED) return mode == FEMU_PRODUCT_CONN_WEBSOCKET;
  if (v == FEMU_PRODUCT_DECLINED) return !replied;
  return false;
}

/* Whether a handler may still answer the request: not answered yet, and either inside `on_request` of an HTTP/1
 * connection or (when `held_ok`) a held request. */
static inline bool femu_pp_can_answer(bool replied, femu_product_conn_mode_t mode, bool in_handler, bool held_ok)
  _ensures(return == (!replied && ((mode == FEMU_PRODUCT_CONN_HTTP1 && in_handler) ||
                                   (held_ok && mode == FEMU_PRODUCT_CONN_HELD))))
{
  if (replied) return false;
  if (mode == FEMU_PRODUCT_CONN_HTTP1) return in_handler;
  return held_ok && mode == FEMU_PRODUCT_CONN_HELD;
}

/* After a refusal was formatted and written (`written`): 0 keep the connection, 1 close after the write, 2 close
 * now (it could not be written and the connection is still open), 3 nothing (already closed). */
static inline uint8_t femu_pp_refusal_outcome(bool written, bool keep_alive, bool active)
  _ensures(written ==> return == (keep_alive ? 0 : 1))
  _ensures(!written ==> return == (active ? 2 : 3))
{
  if (written) {
    if (keep_alive) return 0U;
    return 1U;
  }
  if (active) return 2U;
  return 3U;
}

/* Whether `n` characters printed by snprintf fit in `room` bytes with the terminating NUL. */
static inline bool femu_pp_printed_fits(int64_t n, size_t room)
  _requires(room <= 4611686018427387904)
  _ensures(return == (n >= 0 && (_specint)n < (_specint)room))
{
  if (n < 0) return false;
  return n < (int64_t)room;
}

/* Whether `since` is at least `limit` milliseconds before `now` (false for a time after `now`). */
static inline bool femu_pp_elapsed(uint64_t now, uint64_t since, uint64_t limit)
  _ensures(return == (now >= since && now - since >= limit))
{
  return now >= since && now - since >= limit;
}

/* The start of the time an HTTP/1 connection may take: the request being read, else the idle period. */
static inline uint64_t femu_pp_http1_since(uint64_t request_since, uint64_t idle_since)
  _ensures(return == (request_since != 0 ? request_since : idle_since))
{
  if (request_since != 0U) return request_since;
  return idle_since;
}

/* A held request whose deadline passed is closed unless its handler answered or held it again. */
static inline bool femu_pp_hold_still_expired(bool live, femu_product_conn_mode_t mode, uint64_t generation,
                                              uint64_t expired_generation)
  _ensures(return == (live && mode == FEMU_PRODUCT_CONN_HELD && generation == expired_generation))
{
  return live && mode == FEMU_PRODUCT_CONN_HELD && generation == expired_generation;
}

/* Whether a stream's keep-alive clock runs: the stream is not exhausted and the port has a keep-alive. */
static inline bool femu_pp_stream_ticks(bool exhausted, uint64_t keepalive_ms, size_t keepalive_len)
  _ensures(return == (!exhausted && keepalive_ms != 0 && keepalive_len != 0))
{
  return !exhausted && keepalive_ms != 0U && keepalive_len != 0U;
}

/* What a stream does on the tick once its output is written: 0 nothing, 1 send what is queued, 2 end it. */
static inline uint8_t femu_pp_stream_tick_action(bool output_idle, bool has_body, uint32_t pending, bool exhausted)
  _ensures(!output_idle ==> return == 0)
  _ensures(output_idle ==> return == ((has_body || pending != 0) ? 1 : exhausted ? 2 : 0))
{
  if (!output_idle) return 0U;
  if (has_body || pending != 0U) return 1U;
  if (exhausted) return 2U;
  return 0U;
}

/* What a drained output does to a stream: 0 nothing, 1 keep writing the current body, 2 send a keep-alive chunk,
 * 3 take the next queued frame. */
static inline uint8_t femu_pp_drained_action(bool streaming, bool has_body, uint32_t ticks, bool has_frame)
  _ensures(!streaming ==> return == 0)
  _ensures((streaming && has_body) ==> return == 1)
  _ensures((streaming && !has_body) ==> return == (ticks != 0 ? 2 : has_frame ? 3 : 0))
{
  if (!streaming) return 0U;
  if (has_body) return 1U;
  if (ticks != 0U) return 2U;
  if (has_frame) return 3U;
  return 0U;
}

/* An event-stream event may be added only to an idle stream: streaming, no body being written, nothing queued and
 * not exhausted. */
static inline bool femu_pp_stream_idle(femu_product_conn_mode_t mode, bool has_body, uint32_t pending, bool exhausted)
  _ensures(return == (mode == FEMU_PRODUCT_CONN_STREAMING && !has_body && pending == 0 && !exhausted))
{
  return mode == FEMU_PRODUCT_CONN_STREAMING && !has_body && pending == 0U && !exhausted;
}

/* Whether `s` holds no CR and no LF (an event name with one would start another field). */
static inline bool femu_pp_no_line_break(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == _forall(size_t k, k < len ==> (s[k] != 13 && s[k] != 10)))
{
  size_t k = 0U;
  while (k < len)
    _invariant(s._length == len && k <= len)
    _invariant(_forall(size_t j, j < k ==> (s[j] != 13 && s[j] != 10)))
    _decreases(len - k)
  {
    if (s[k] == 13U || s[k] == 10U) return false;
    k = k + 1U;
  }
  return true;
}

/* The end of the event-stream line starting at `start`: the first CR or LF, or `len`. */
static inline size_t femu_pp_line_end(_array const uint8_t *s, size_t len, size_t start)
  _requires(s._length == len && start <= len)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> (s[return] == 13 || s[return] == 10))
  _ensures(_forall(size_t k, (start <= k && k < return) ==> (s[k] != 13 && s[k] != 10)))
{
  size_t k = start;
  while (k < len)
    _invariant(s._length == len && start <= k && k <= len)
    _invariant(_forall(size_t j, (start <= j && j < k) ==> (s[j] != 13 && s[j] != 10)))
    _decreases(len - k)
  {
    if (s[k] == 13U || s[k] == 10U) return k;
    k = k + 1U;
  }
  return len;
}

/* Where the line after the line end at `end` starts: CR LF is one line end, CR or LF alone another. */
static inline size_t femu_pp_line_next(_array const uint8_t *s, size_t len, size_t end)
  _requires(s._length == len && end < len)
  _ensures(return == ((s[end] == 13 && end + 1 < len && s[end + 1] == 10) ? end + 2 : end + 1))
{
  if (s[end] == 13U && end + 1U < len && s[end + 1U] == 10U) return end + 2U;
  return end + 1U;
}

/* A product setting that is 0 when the product keeps the default. */
static inline uint64_t femu_pp_or_default_u64(uint64_t value, uint64_t fallback)
  _ensures(return == (value != 0 ? value : fallback))
{
  if (value != 0U) return value;
  return fallback;
}

static inline size_t femu_pp_or_default_size(size_t value, size_t fallback)
  _ensures(return == (value != 0 ? value : fallback))
{
  if (value != 0U) return value;
  return fallback;
}

/* The HTTP/1 body limit: the strict limit under the strict profile when the product sets one, otherwise its own limit
 * or the default. */
static inline size_t femu_pp_max_body(bool strict, size_t strict_max, size_t max, size_t fallback)
  _ensures(return == ((strict && strict_max != 0) ? strict_max : (max != 0 ? max : fallback)))
{
  if (strict && strict_max != 0U) return strict_max;
  if (max != 0U) return max;
  return fallback;
}

/* Whether a connection may take more output: 0 yes, 1 no (it is closed already), 2 no and it must be closed (more
 * than `max` bytes wait to be written). */
static inline uint8_t femu_pp_room(bool active, size_t pending, size_t max)
  _ensures(return == (!active ? 1 : (pending > max ? 2 : 0)))
{
  if (!active) return 1U;
  if (pending > max) return 2U;
  return 0U;
}

/* How a stream chunk of `len` bytes goes out: 0 not at all (an empty chunk would end a chunked answer), 1 as is,
 * 2 framed by its size line and CRLF. */
static inline uint8_t femu_pp_chunk_plan(size_t len, bool chunked)
  _ensures(return == (len == 0 ? 0 : (chunked ? 2 : 1)))
{
  if (len == 0U) return 0U;
  if (chunked) return 2U;
  return 1U;
}

/* Whether a header name holds neither ':' nor ' '. */
static inline bool femu_pp_name_plain(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == _forall(size_t k, k < len ==> (s[k] != 58 && s[k] != 32)))
{
  size_t k = 0U;
  while (k < len)
    _invariant(s._length == len && k <= len)
    _invariant(_forall(size_t j, j < k ==> (s[j] != 58 && s[j] != 32)))
    _decreases(len - k)
  {
    if (s[k] == 58U || s[k] == 32U) return false;
    k = k + 1U;
  }
  return true;
}

/* Whether one extra header of a product answer may be written: a non-empty name without controls, ':' or ' ', and a
 * value without controls other than HTAB. */
static inline bool femu_pp_header_ok(_array const uint8_t *name, size_t name_len, _array const uint8_t *value,
                                     size_t value_len)
  _requires(name._length == name_len && value._length == value_len)
  _ensures(return == (name_len > 0 && _forall(size_t k, k < name_len ==> (name[k] >= 32 && name[k] != 127)) &&
                      _forall(size_t k, k < value_len ==> ((value[k] >= 32 || value[k] == 9) && value[k] != 127)) &&
                      _forall(size_t k, k < name_len ==> (name[k] != 58 && name[k] != 32))))
{
  if (name_len == 0U) return false;
  if (femu_wire_has_strict_ctl(name, name_len)) return false;
  if (femu_wire_has_header_ctl(value, value_len)) return false;
  return femu_pp_name_plain(name, name_len);
}

_include_pulse(FemuPpSse,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : nat = if i < S.length s then FStar.UInt8.v (S.index s i) else 0
  (* What byte i of the data adds to the event: a line end one newline and the next field name of 6 bytes, the LF of a
     CR LF nothing more, any other byte itself. *)
  let width (s: S.seq FStar.UInt8.t) (i: nat) : nat =
    if byte s i = 10 && i > 0 && byte s (i - 1) = 13 then 0
    else if byte s i = 10 || byte s i = 13 then 7 else 1
  let rec size (s: S.seq FStar.UInt8.t) (i: nat) : nat = if i = 0 then 6 else size s (i - 1) + width s (i - 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The bytes `data` takes as the `data: ` fields of one event, up to the newline that ends the last field: CR, LF and
 * CR LF each end a line, and every line is one field. */
static inline uint64_t femu_pp_sse_data_size(_array const uint8_t *data, size_t len)
  _requires(data._length == len && len <= 576460752303423488)
  _ensures((_Bool)_inline_pulse(UInt64.v $(return) = FemuPpSse.size (reveal val_data) (SizeT.v $(len))))
  _ensures(return <= 6 + 7 * (_specint)len)
{
  uint64_t size = 6U;
  bool after_cr = false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && data._length == len && len <= 576460752303423488 && size <= 6 + 7 * (_specint)i)
    _invariant(after_cr == (i > 0 && data[i == 0 ? 0 : i - 1] == 13))
    _invariant((_Bool)_inline_pulse(UInt64.v $(size) = FemuPpSse.size (reveal val_data) (SizeT.v $(i))))
    _decreases(len - i)
  {
    uint8_t b = data[i];
    if (b != 13U && b != 10U) size = size + 1U;
    else if (b == 13U || !after_cr) size = size + 7U;
    after_cr = b == 13U;
    i = i + 1U;
  }
  return size;
}

/* Whether the rest of an admitted stream body stays with the stream: the response head, the `frame` bytes around the
 * body and the body do not all fit what the connection may still queue. */
static inline bool femu_pp_retain_body(uint64_t queued, uint64_t limit, uint64_t head, uint64_t frame, uint64_t body)
  _ensures(return == ((_specint)head + (_specint)frame + (_specint)body > (queued < limit ? (_specint)limit - (_specint)queued : 0)))
{
  uint64_t room = queued < limit ? limit - queued : 0U;
  if (head > room) return true;
  if (frame > room - head) return true;
  return body > room - head - frame;
}

/* Whether the server may send a WebSocket message: 0 no, 1 yes, 2 only when it is valid UTF-8. A control frame carries
 * at most 125 bytes (RFC 6455 section 5.5); continuation and close frames do not go this way. */
static inline uint8_t femu_pp_ws_sendable(uint8_t opcode, uint64_t len)
  _ensures(return == (opcode == 1 ? 2 : opcode == 2 ? 1 : ((opcode == 9 || opcode == 10) && len <= 125) ? 1 : 0))
{
  if (opcode == 1U) return 2U;
  if (opcode == 2U) return 1U;
  return (opcode == 9U || opcode == 10U) && len <= 125U ? 1U : 0U;
}

#endif
