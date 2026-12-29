#ifndef FEMU_SERVER_DECIDE_H
#define FEMU_SERVER_DECIDE_H
/* Decisions of the server's request, connection and event handling over scalars and bytes, proved with C-with-PAL
 * (scripts/verify-pal.sh). femu_server.c keeps the sockets, buffers, frames and messages; these choose what happens. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Keep the final stores observable when a world or a temporary token goes out of scope. */
static inline void srv_wipe_bytes(_array volatile uint8_t *bytes, size_t len)
  _requires(len <= bytes._length)
  _ensures(bytes._length == _old(bytes._length))
  _ensures(_forall(size_t j, j < len ==> bytes[j] == 0))
  _ensures(_forall(size_t j, (len <= j && j < bytes._length) ==> bytes[j] == _old(bytes[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= bytes._length && bytes._length == _old(bytes._length))
    _invariant(_forall(size_t j, j < i ==> bytes[j] == 0))
    _invariant(_forall(size_t j, (i <= j && j < bytes._length) ==> bytes[j] == _old(bytes[j])))
    _decreases(len - i)
  {
    bytes[i] = 0U;
    i++;
  }
}

#define wipe_bytes(p, n) srv_wipe_bytes((volatile uint8_t *)(p), (n))

#define SRV_IS_GET(s, len) ((len) == 3 && (s)[0] == 71 && (s)[1] == 69 && (s)[2] == 84)
#define SRV_IS_POST(s, len) ((len) == 4 && (s)[0] == 80 && (s)[1] == 79 && (s)[2] == 83 && (s)[3] == 84)
#define SRV_IS_PUT(s, len) ((len) == 3 && (s)[0] == 80 && (s)[1] == 85 && (s)[2] == 84)
#define SRV_IS_DELETE(s, len) ((len) == 6 && (s)[0] == 68 && (s)[1] == 69 && (s)[2] == 76 && (s)[3] == 69 && (s)[4] == 84 && (s)[5] == 69)
#define SRV_IS_PATCH(s, len) ((len) == 5 && (s)[0] == 80 && (s)[1] == 65 && (s)[2] == 84 && (s)[3] == 67 && (s)[4] == 72)
#define SRV_IS_OPTIONS(s, len) ((len) == 7 && (s)[0] == 79 && (s)[1] == 80 && (s)[2] == 84 && (s)[3] == 73 && (s)[4] == 79 && (s)[5] == 78 && (s)[6] == 83)
#define SRV_IS_HEAD(s, len) ((len) == 4 && (s)[0] == 72 && (s)[1] == 69 && (s)[2] == 65 && (s)[3] == 68)
#define SRV_OP_ADVANCE(s, len) ((len) == 7 && (s)[0] == 97 && (s)[1] == 100 && (s)[2] == 118 && (s)[3] == 97 && (s)[4] == 110 && (s)[5] == 99 && (s)[6] == 101)
#define SRV_OP_ADVANCETO(s, len) ((len) == 9 && (s)[0] == 97 && (s)[1] == 100 && (s)[2] == 118 && (s)[3] == 97 && (s)[4] == 110 && (s)[5] == 99 && (s)[6] == 101 && (s)[7] == 84 && (s)[8] == 111)
#define SRV_OP_SET(s, len) ((len) == 3 && (s)[0] == 115 && (s)[1] == 101 && (s)[2] == 116)
#define SRV_OP_PREVIEW(s, len) ((len) == 7 && (s)[0] == 112 && (s)[1] == 114 && (s)[2] == 101 && (s)[3] == 118 && (s)[4] == 105 && (s)[5] == 101 && (s)[6] == 119)
#define SRV_OP_FREEZE(s, len) ((len) == 6 && (s)[0] == 102 && (s)[1] == 114 && (s)[2] == 101 && (s)[3] == 101 && (s)[4] == 122 && (s)[5] == 101)
#define SRV_OP_RESUME(s, len) ((len) == 6 && (s)[0] == 114 && (s)[1] == 101 && (s)[2] == 115 && (s)[3] == 117 && (s)[4] == 109 && (s)[5] == 101)
#define SRV_OP_RUNDUE(s, len) ((len) == 6 && (s)[0] == 114 && (s)[1] == 117 && (s)[2] == 110 && (s)[3] == 68 && (s)[4] == 117 && (s)[5] == 101)

/* Request methods: 0 any other, 1 GET, 2 POST, 3 PUT, 4 DELETE, 5 PATCH, 6 OPTIONS, 7 HEAD. */
#define SRV_GET 1U
#define SRV_POST 2U
#define SRV_PUT 3U
#define SRV_DELETE 4U
#define SRV_PATCH 5U
#define SRV_OPTIONS 6U
#define SRV_HEAD 7U
static inline uint8_t srv_method_code(_array const uint8_t *m, size_t len)
  _requires(m._length == len)
  _ensures((return == 1) == SRV_IS_GET(m, len))
  _ensures((return == 2) == SRV_IS_POST(m, len))
  _ensures((return == 3) == SRV_IS_PUT(m, len))
  _ensures((return == 4) == SRV_IS_DELETE(m, len))
  _ensures((return == 5) == SRV_IS_PATCH(m, len))
  _ensures((return == 6) == SRV_IS_OPTIONS(m, len))
  _ensures((return == 7) == SRV_IS_HEAD(m, len))
  _ensures(return <= 7)
{
  if (SRV_IS_GET(m, len)) return 1U;
  if (SRV_IS_POST(m, len)) return 2U;
  if (SRV_IS_PUT(m, len)) return 3U;
  if (SRV_IS_DELETE(m, len)) return 4U;
  if (SRV_IS_PATCH(m, len)) return 5U;
  if (SRV_IS_OPTIONS(m, len)) return 6U;
  if (SRV_IS_HEAD(m, len)) return 7U;
  return 0U;
}

/* Clock control operations: 0 unknown, 1 advance, 2 advanceTo, 3 set, 4 preview, 5 freeze, 6 resume, 7 runDue. */
static inline uint8_t srv_clock_op(_array const uint8_t *op, size_t len)
  _requires(op._length == len)
  _ensures((return == 1) == SRV_OP_ADVANCE(op, len))
  _ensures((return == 2) == SRV_OP_ADVANCETO(op, len))
  _ensures((return == 3) == SRV_OP_SET(op, len))
  _ensures((return == 4) == SRV_OP_PREVIEW(op, len))
  _ensures((return == 5) == SRV_OP_FREEZE(op, len))
  _ensures((return == 6) == SRV_OP_RESUME(op, len))
  _ensures((return == 7) == SRV_OP_RUNDUE(op, len))
  _ensures(return <= 7)
{
  if (SRV_OP_ADVANCE(op, len)) return 1U;
  if (SRV_OP_ADVANCETO(op, len)) return 2U;
  if (SRV_OP_SET(op, len)) return 3U;
  if (SRV_OP_PREVIEW(op, len)) return 4U;
  if (SRV_OP_FREEZE(op, len)) return 5U;
  if (SRV_OP_RESUME(op, len)) return 6U;
  if (SRV_OP_RUNDUE(op, len)) return 7U;
  return 0U;
}

/* An advance (1, 2: srv_clock_op) that the functions' Date.now() does not follow is explained once. */
static inline bool srv_clock_note_due(bool pending, uint8_t op, bool functions, bool date_virtual)
  _ensures(return == (pending && (op == 1 || op == 2) && functions && !date_virtual))
{
  return pending && (op == 1U || op == 2U) && functions && !date_virtual;
}

/* What the reactor does with an event, by its tag (femu_server.c TAG_*: 1 control, 2 Firestore, 3 stdin, 4 Functions,
 * 5 Storage, 16 + i product port i of 6, 256 + i hosting site i; anything else is a runtime handle or a connection). */
#define SRV_EV_STDIN 1U
#define SRV_EV_SKIP 2U
#define SRV_EV_FIRESTORE 3U
#define SRV_EV_HOSTING 4U
#define SRV_EV_FUNCTIONS 5U
#define SRV_EV_STORAGE 6U
#define SRV_EV_PRODUCT 7U
#define SRV_EV_CONTROL 8U
#define SRV_EV_OTHER 9U
/* Applied to plain names only: `(x) - 256` would read as a cast. */
#define SRV_TAG_PRODUCT(x) (x >= 16 && x < 22)
#define SRV_TAG_HOSTING(x, n) (x >= 256 && x - 256 < n)
static inline uint8_t srv_event_route(uint64_t ud, uint64_t hosting_count, bool admission_closed, bool functions_open,
                                      bool storage_open, bool auth_disabled)
  _ensures(ud == 3 ==> return == SRV_EV_STDIN)
  _ensures((ud != 3 && (ud == 2 || ud == 4 || ud == 5 || SRV_TAG_PRODUCT(ud)) && admission_closed) ==>
           return == SRV_EV_SKIP)
  _ensures((ud == 2 && !admission_closed) ==> return == SRV_EV_FIRESTORE)
  _ensures((ud != 2 && ud != 3 && ud != 4 && ud != 5 && !SRV_TAG_PRODUCT(ud) && SRV_TAG_HOSTING(ud, hosting_count)) ==>
           return == (admission_closed ? SRV_EV_SKIP : SRV_EV_HOSTING))
  _ensures((ud == 4 && !admission_closed && !SRV_TAG_HOSTING(ud, hosting_count)) ==>
           return == (functions_open ? SRV_EV_FUNCTIONS : SRV_EV_OTHER))
  _ensures((ud == 5 && !admission_closed && !SRV_TAG_HOSTING(ud, hosting_count)) ==>
           return == (storage_open ? SRV_EV_STORAGE : SRV_EV_OTHER))
  _ensures((SRV_TAG_PRODUCT(ud) && !admission_closed && !SRV_TAG_HOSTING(ud, hosting_count)) ==> return == SRV_EV_PRODUCT)
  _ensures((ud == 1 && !SRV_TAG_HOSTING(ud, hosting_count)) ==>
           return == ((!admission_closed && !auth_disabled) ? SRV_EV_CONTROL : SRV_EV_SKIP))
  _ensures((ud != 1 && ud != 2 && ud != 3 && ud != 4 && ud != 5 && !SRV_TAG_PRODUCT(ud) &&
            !SRV_TAG_HOSTING(ud, hosting_count)) ==> return == SRV_EV_OTHER)
{
  if (ud == 3U) return SRV_EV_STDIN;
  bool product = ud >= 16U && ud < 22U;
  if ((ud == 2U || ud == 4U || ud == 5U || product) && admission_closed) return SRV_EV_SKIP;
  if (ud == 2U) return SRV_EV_FIRESTORE;
  if (ud >= 256U && ud - 256U < hosting_count) return admission_closed ? SRV_EV_SKIP : SRV_EV_HOSTING;
  if (ud == 4U && functions_open) return SRV_EV_FUNCTIONS;
  if (ud == 5U && storage_open) return SRV_EV_STORAGE;
  if (product) return SRV_EV_PRODUCT;
  if (ud == 1U) return (!admission_closed && !auth_disabled) ? SRV_EV_CONTROL : SRV_EV_SKIP;
  return SRV_EV_OTHER;
}

/* The refusal of a unary gRPC request before its frame is read: 0 none, 1 RESOURCE_EXHAUSTED (out of memory),
 * 2 INVALID_ARGUMENT (too large), 3 RST_STREAM (content-length differs from the DATA), 4 UNIMPLEMENTED (not POST),
 * 5 INTERNAL (content type). */
static inline uint8_t srv_grpc_unary_refusal(bool oom, bool overflow, bool has_length, uint64_t seen, uint64_t expected,
                                             uint8_t method, bool content_type_ok)
  _ensures(return <= 5)
  _ensures((return == 0) == (!oom && !overflow && !(has_length && seen != expected) && method == 2 && content_type_ok))
  _ensures((return == 1) == oom)
  _ensures((return == 2) == (!oom && overflow))
  _ensures((return == 3) == (!oom && !overflow && has_length && seen != expected))
  _ensures((return == 4) == (!oom && !overflow && !(has_length && seen != expected) && method != 2))
  _ensures((return == 5) == (!oom && !overflow && !(has_length && seen != expected) && method == 2 && !content_type_ok))
{
  if (oom) return 1U;
  if (overflow) return 2U;
  if (has_length && seen != expected) return 3U;
  if (method != 2U) return 4U;
  if (!content_type_ok) return 5U;
  return 0U;
}

/* The refusal of a unary gRPC frame: 0 none, 1 compressed (UNIMPLEMENTED), 2 too large (INVALID_ARGUMENT),
 * 3 malformed or not the whole body (INTERNAL). */
static inline uint8_t srv_grpc_frame_refusal(bool compressed, bool too_large, bool ok, bool whole)
  _ensures(return <= 3)
  _ensures((return == 0) == (!compressed && !too_large && ok && whole))
  _ensures((return == 1) == compressed)
  _ensures((return == 2) == (!compressed && too_large))
  _ensures((return == 3) == (!compressed && !too_large && !(ok && whole)))
{
  if (compressed) return 1U;
  if (too_large) return 2U;
  if (!ok || !whole) return 3U;
  return 0U;
}

/* The refusal of a clock control request before it runs: 0 none, 1 400 body is not JSON, 2 404 (not POST, or an
 * unknown operation), 3 400 `resume` with a body that is not an object, 4 400 `runDue`. */
static inline uint8_t srv_clock_refusal(bool json_bad, uint8_t method, bool object, uint8_t op)
  _ensures(return <= 4)
  _ensures((return == 1) == json_bad)
  _ensures((return == 2) == (!json_bad && (method != 2 || (!(op == 6 && !object) && (op == 0 || op > 7)))))
  _ensures((return == 3) == (!json_bad && method == 2 && op == 6 && !object))
  _ensures((return == 4) == (!json_bad && method == 2 && op == 7))
  _ensures((return == 0) == (!json_bad && method == 2 && op >= 1 && op <= 6 && !(op == 6 && !object)))
{
  if (json_bad) return 1U;
  if (method != 2U) return 2U;
  if (op == 6U && !object) return 3U;
  if (op == 7U) return 4U;
  if (op == 0U || op > 7U) return 2U;
  return 0U;
}

/* Which `resume` argument is not a boolean, the first named: 0 neither, 1 syncToRealTime, 2 allowBackwards. */
static inline uint8_t srv_clock_resume_refusal(bool sync_given, bool sync_bool, bool back_given, bool back_bool)
  _ensures((return == 1) == (sync_given && !sync_bool))
  _ensures((return == 2) == (!(sync_given && !sync_bool) && back_given && !back_bool))
  _ensures((return == 0) == (!(sync_given && !sync_bool) && !(back_given && !back_bool)))
{
  if (sync_given && !sync_bool) return 1U;
  if (back_given && !back_bool) return 2U;
  return 0U;
}

/* What one write attempt means: 0 bytes were written, 1 interrupted (try again), 2 the socket is full (wait for it),
 * 3 failed (close). */
static inline uint8_t srv_send_outcome(bool failed, bool interrupted, bool would_block)
  _ensures((return == 0) == !failed)
  _ensures((return == 1) == (failed && interrupted))
  _ensures((return == 2) == (failed && !interrupted && would_block))
  _ensures((return == 3) == (failed && !interrupted && !would_block))
{
  if (!failed) return 0U;
  if (interrupted) return 1U;
  if (would_block) return 2U;
  return 3U;
}

/* What one read of a hosted file means: 0 bytes were read, 1 interrupted (try again), 2 failed or ended early (close). */
static inline uint8_t srv_read_outcome(int64_t n, bool interrupted)
  _ensures((return == 0) == (n > 0))
  _ensures((return == 1) == (n < 0 && interrupted))
  _ensures((return == 2) == (n == 0 || (n < 0 && !interrupted)))
{
  if (n < 0 && interrupted) return 1U;
  if (n <= 0) return 2U;
  return 0U;
}

/* The next piece of a hosted file to read: what remains, at most 64 KiB and at most the buffer. */
static inline size_t srv_hosting_chunk(uint64_t remaining, size_t cap)
  _ensures(return <= 65536 && return <= cap && return <= remaining)
  _ensures(return == remaining || return == 65536 || return == cap)
{
  uint64_t chunk = remaining;
  if (chunk > 65536U) chunk = 65536U;
  if (chunk > (uint64_t)cap) chunk = (uint64_t)cap;
  return (size_t)chunk;
}

/* After its output drained, a connection closes when asked to, or when the peer has finished sending and nothing
 * waits to resume it. */
static inline bool srv_drained_closes(bool close_after_write, bool peer_eof, bool resume_pipeline, bool deferred_control,
                                      bool paused_fn_proxy, bool paused_await_idle)
  _ensures(return == (close_after_write ||
                      (peer_eof && !resume_pipeline && !deferred_control && !paused_fn_proxy && !paused_await_idle)))
{
  return close_after_write || (peer_eof && !resume_pipeline && !deferred_control && !paused_fn_proxy && !paused_await_idle);
}

/* The events a connection waits for: read unless the peer ended, the connection closes after its output, or input is
 * paused with bytes pending; write while output is pending. FEMU_EV_READ is 1, FEMU_EV_WRITE 2. */
static inline uint32_t srv_conn_mask(bool peer_eof, bool close_after_write, bool paused, bool input_pending,
                                     bool output_pending)
  _ensures(return <= 3)
  _ensures((return % 2 == 1) == (!peer_eof && !close_after_write && !(paused && input_pending)))
  _ensures((return >= 2) == output_pending)
{
  uint32_t mask = 0U;
  if (!peer_eof && !close_after_write && !(paused && input_pending)) mask = 1U;
  if (output_pending) mask = mask + 2U;
  return mask;
}

/* How the event loop registration changes for a mask: 0 nothing, 1 remove, 2 modify, 3 add. */
static inline uint8_t srv_poll_action(uint32_t mask, bool registered)
  _ensures((return == 0) == (mask == 0 && !registered))
  _ensures((return == 1) == (mask == 0 && registered))
  _ensures((return == 2) == (mask != 0 && registered))
  _ensures((return == 3) == (mask != 0 && !registered))
{
  if (mask == 0U) return registered ? 1U : 0U;
  return registered ? 2U : 3U;
}

/* Whether `a + b` overflows 64 bits (a size_t: femu_server.c asserts its width). */
static inline bool srv_size_add_overflows(uint64_t a, uint64_t b)
  _ensures(return == ((_specint)a + (_specint)b > 18446744073709551615))
{
  return b > 18446744073709551615ULL - a;
}

/* The output limit with a WebSocket port's per-frame bound: a larger bound admits it plus this answer, saturating. */
static inline uint64_t srv_frames_limit(uint64_t limit, uint64_t frames_limit, uint64_t len)
  _ensures(frames_limit <= limit ==> return == limit)
  _ensures((frames_limit > limit && (_specint)frames_limit + (_specint)len <= 18446744073709551615) ==>
           (_specint)return == (_specint)frames_limit + (_specint)len)
  _ensures((frames_limit > limit && (_specint)frames_limit + (_specint)len > 18446744073709551615) ==>
           return == 18446744073709551615)
{
  if (frames_limit <= limit) return limit;
  if (len <= 18446744073709551615ULL - frames_limit) return frames_limit + len;
  return 18446744073709551615ULL;
}

/* An HTTP/1 answer that does not fit in what is left of the limit raises the limit to hold it (`*large`); an answer
 * that fits on its own while older output already passed a non-storage limit may use the whole buffer. */
static inline uint64_t srv_http1_limit(bool http1, uint64_t rem, uint64_t limit, uint64_t len, bool storage_cap, uint64_t wcap,
                                     _out bool *large)
  _ensures(*large == (http1 && rem <= limit && (_specint)len > (_specint)limit - (_specint)rem &&
                      (_specint)len + (_specint)rem <= 18446744073709551615))
  _ensures(*large ==> (_specint)return == (_specint)rem + (_specint)len)
  _ensures((!*large && http1 && rem > limit && len <= limit && !storage_cap) ==> return == wcap)
  _ensures((!*large && !(http1 && rem > limit && len <= limit && !storage_cap)) ==> return == limit)
{
  *large = false;
  if (http1 && rem <= limit && len > limit - rem && len <= 18446744073709551615ULL - rem) {
    *large = true;
    return rem + len;
  }
  if (http1 && rem > limit && len <= limit && !storage_cap) return wcap;
  return limit;
}

/* Whether to move pending output to the front of the buffer before appending `len` bytes: there is consumed space, the
 * answer fits the limit, and either the end would pass the limit or the buffer is too small. */
static inline bool srv_queue_compacts(uint64_t wpos, uint64_t wlen, uint64_t rem, uint64_t len, uint64_t limit, uint64_t wcap)
  _ensures(return == (wpos > 0 && len <= limit &&
                      ((_specint)wlen > (_specint)limit - (_specint)len || (_specint)rem + (_specint)len > (_specint)wcap)))
{
  if (wpos == 0U || len > limit) return false;
  if (wlen > limit - len) return true;
  return rem > wcap || len > wcap - rem;
}

/* Output beyond the connection's limit, or a buffer grown past it, is freed after it drains. */
static inline bool srv_output_large(bool large_output, size_t wcap, size_t limit)
  _ensures(return == (large_output || wcap > limit))
{
  return large_output || wcap > limit;
}

/* A configured count, or the default when it is 0 (unset). */
static inline uint64_t srv_or_default(uint64_t configured, uint64_t fallback)
  _ensures(return == (configured != 0 ? configured : fallback))
{
  if (configured != 0U) return configured;
  return fallback;
}

static inline bool srv_idle_precedes(bool busy, bool selected, uint64_t activity, uint64_t oldest)
  _ensures(return == (!busy && (!selected || activity < oldest)))
{
  return !busy && (!selected || activity < oldest);
}

/* Whether an accepted connection gets a slot: a free slot exists and its listener has room left. */
static inline bool srv_accept_admits(bool free_slot, uint64_t in_use, uint64_t quota)
  _ensures(return == (free_slot && in_use < quota))
{
  return free_slot && in_use < quota;
}

/* Whether a port that refuses connections at its quota writes a note now: the first time, then once per `interval`. A
 * clock that reads earlier than the last note waits. */
static inline bool srv_quota_note_due(bool noted, uint64_t now, uint64_t last, uint64_t interval)
  _ensures(return == (!noted || (now >= last && (_specint)now - (_specint)last >= (_specint)interval)))
{
  if (!noted) return true;
  return now >= last && now - last >= interval;
}

/* Control, Functions (and hosting) and Storage connections speak HTTP/1; others are sniffed for HTTP/2. */
static inline bool srv_accept_http1(bool control, bool functions, bool storage)
  _ensures(return == (control || functions || storage))
{
  return control || functions || storage;
}

/* The shared connection and HTTP/2 stream counts stay within FEMU_SERVER_MAX_CONNS_LIMIT (16384) and
 * FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT (4096). */
static inline bool srv_pool_limits_ok(uint64_t conns, uint64_t h2_streams)
  _ensures(return == (conns <= 16384 && h2_streams <= 4096))
{
  return conns <= 16384U && h2_streams <= 4096U;
}

/* An enabled product port needs operations with a request handler, within the same limits. */
static inline bool srv_product_port_ok(bool has_ops, bool has_handler, uint64_t max_conns, uint64_t h2_streams)
  _ensures(return == (has_ops && has_handler && max_conns <= 16384 && h2_streams <= 4096))
{
  return has_ops && has_handler && max_conns <= 16384U && h2_streams <= 4096U;
}

/* An origin the server may echo in Access-Control-Allow-Origin: 1 to 1024 bytes without an ASCII control character. */
static inline bool srv_echo_origin_ok(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len >= 1 && len <= 1024 && _forall(size_t j, j < len ==> (s[j] >= 32 && s[j] != 127))))
{
  if (len == 0U || len > 1024U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(s._length == len && i <= len)
    _invariant(_forall(size_t j, j < i ==> (s[j] >= 32 && s[j] != 127)))
    _decreases(len - i)
  {
    if (s[i] < 32U || s[i] == 127U) return false;
    i = i + 1U;
  }
  return true;
}

/* A product port opens in the pass that matches its best-effort setting, when it is enabled. */
static inline bool srv_port_in_pass(bool enabled, bool best_effort, bool best_effort_pass)
  _ensures(return == (enabled && best_effort == best_effort_pass))
{
  return enabled && best_effort == best_effort_pass;
}

/* A control port error answered under CORS names its JSON charset. */
static inline bool srv_error_charset(bool control, bool cors_reply, uint32_t status, bool json)
  _ensures(return == (control && cors_reply && status >= 400 && json))
{
  return control && cors_reply && status >= 400U && json;
}

/* CORS headers join the extra headers when there are some and all fit the merge buffer of `cap`. */
static inline bool srv_headers_merge(size_t extra, size_t cors, size_t cap)
  _ensures(return == (cors > 0 && (_specint)extra + (_specint)cors <= (_specint)cap))
{
  return cors > 0U && extra <= cap && cors <= cap - extra;
}

/* A gRPC refusal on Firestore's port follows production (headers, then trailers) under the strict profile or
 * enforced limits; product ports and the emulator profile answer trailers only. */
static inline bool srv_grpc_production_scope(bool product_port, bool strict, bool enforce_limits)
  _ensures(return == (!product_port && (strict || enforce_limits)))
{
  return !product_port && (strict || enforce_limits);
}

/* An environment variable name the ready line may announce: at least one byte of `A-Z`, `0-9` and `_`. */
static inline bool srv_env_name_ok(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len >= 1 && _forall(size_t j, j < len ==> ((s[j] >= 65 && s[j] <= 90) || (s[j] >= 48 && s[j] <= 57) ||
                                                                  s[j] == 95))))
{
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(s._length == len && i <= len)
    _invariant(_forall(size_t j, j < i ==> ((s[j] >= 65 && s[j] <= 90) || (s[j] >= 48 && s[j] <= 57) || s[j] == 95)))
    _decreases(len - i)
  {
    uint8_t ch = s[i];
    if (!((ch >= 65U && ch <= 90U) || (ch >= 48U && ch <= 57U) || ch == 95U)) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether snprintf wrote `n` bytes that fit in `room` without truncation. */
static inline bool srv_formatted_fits(int32_t n, size_t room)
  _ensures(return == (n > 0 && (_specint)n < (_specint)room))
{
  return n > 0 && (size_t)n < room;
}

/* Whether `s` starts with `prefix` and ends with `suffix`, the two not overlapping. */
static inline bool srv_affixed(_array const uint8_t *s, size_t len, _array const uint8_t *prefix, size_t pn,
                               _array const uint8_t *suffix, size_t sn)
  _requires(s._length == len && prefix._length == pn && suffix._length == sn && pn <= 4096 && sn <= 4096)
  _ensures(return == (len >= pn + sn && _forall(size_t j, j < pn ==> s[j] == prefix[j]) &&
                      _forall(size_t j, j < sn ==> s[len - sn + j] == suffix[j])))
{
  if (len < pn + sn) return false;
  size_t i = 0U;
  while (i < pn)
    _invariant(s._length == len && prefix._length == pn && suffix._length == sn && len >= pn + sn && i <= pn)
    _invariant(_forall(size_t j, j < i ==> s[j] == prefix[j]))
    _decreases(pn - i)
  {
    if (s[i] != prefix[i]) return false;
    i = i + 1U;
  }
  size_t k = 0U;
  size_t base = len - sn;
  while (k < sn)
    _invariant(s._length == len && prefix._length == pn && suffix._length == sn && len >= pn + sn && k <= sn)
    _invariant(base == len - sn)
    _invariant(_forall(size_t j, j < pn ==> s[j] == prefix[j]))
    _invariant(_forall(size_t j, j < k ==> s[len - sn + j] == suffix[j]))
    _decreases(sn - k)
  {
    if (s[base + k] != suffix[k]) return false;
    k = k + 1U;
  }
  return true;
}

/* The answer to a session's App Check observations before they are formatted: 0 format them, 1 403 without the
 * control token, 2 the session is unknown, 3 405 for a method other than GET, 4 404 when App Check is not served. */
static inline uint8_t srv_observations_refusal(bool token_ok, bool has_project, uint8_t method, bool served)
  _ensures(return <= 4)
  _ensures((return == 1) == !token_ok)
  _ensures((return == 2) == (token_ok && !has_project))
  _ensures((return == 3) == (token_ok && has_project && method != 1))
  _ensures((return == 4) == (token_ok && has_project && method == 1 && !served))
  _ensures((return == 0) == (token_ok && has_project && method == 1 && served))
{
  if (!token_ok) return 1U;
  if (!has_project) return 2U;
  if (method != 1U) return 3U;
  if (!served) return 4U;
  return 0U;
}

static inline bool srv_local_wipe(bool wipe, bool local_bind, bool remote, bool local_origin)
  _ensures(return == (wipe && local_bind && !remote && local_origin))
{
  return wipe && local_bind && !remote && local_origin;
}

/* Admission of a control route: 0 admitted, 1 401 (the process needs the token), 2 403 forbidden origin (more than one
 * Origin, or one that is not loopback), 3 403 a browser reaching a privileged route without the token. */
static inline uint8_t srv_admission(uint64_t origins, bool loopback, bool require_token, bool token_ok, bool from_browser,
                                    bool privileged)
  _ensures(return <= 3)
  _ensures((return == 2) == (origins > 1 || (origins == 1 && !loopback)))
  _ensures((return == 1) == (!(origins > 1 || (origins == 1 && !loopback)) && require_token && !token_ok))
  _ensures((return == 3) == (!(origins > 1 || (origins == 1 && !loopback)) && !(require_token && !token_ok) &&
                             from_browser && privileged && !token_ok))
{
  if (origins > 1U || (origins == 1U && !loopback)) return 2U;
  if (require_token && !token_ok) return 1U;
  if (from_browser && privileged && !token_ok) return 3U;
  return 0U;
}

/* Byte equality of two texts. */
static inline bool srv_bytes_eq(_array const uint8_t *a, size_t an, _array const uint8_t *b, size_t bn)
  _requires(a._length == an && b._length == bn)
  _ensures(return == (an == bn && _forall(size_t j, j < an ==> a[j] == b[j])))
{
  if (an != bn) return false;
  size_t i = 0U;
  while (i < an)
    _invariant(a._length == an && b._length == bn && an == bn && i <= an)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(an - i)
  {
    if (a[i] != b[i]) return false;
    i = i + 1U;
  }
  return true;
}

/* The Storage port's rule loading route: 0 not that route (or a preflight), 1 403 a PUT from a remote peer,
 * 2 check the control admission. */
static inline uint8_t srv_set_rules_gate(bool set_rules_path, uint8_t method, bool remote_peer)
  _ensures((return == 0) == (!set_rules_path || method == 6))
  _ensures((return == 1) == (set_rules_path && method == 3 && remote_peer))
  _ensures((return == 2) == (set_rules_path && method != 6 && !(method == 3 && remote_peer)))
{
  if (!set_rules_path || method == 6U) return 0U;
  if (method == 3U && remote_peer) return 1U;
  return 2U;
}

static inline bool srv_drop_request(bool fault, bool deferred, bool borrowed)
  _ensures(return == (fault || (deferred && !borrowed)))
{
  return fault || (deferred && !borrowed);
}

/* Ignore inactive slots, defer borrowed connections, release all others. */
static inline uint8_t srv_close_action(bool active, bool borrowed)
  _ensures(return == (!active ? 0 : borrowed ? 1 : 2))
{
  return !active ? 0U : borrowed ? 1U : 2U;
}

/* A live HTTP/2 connection of Firestore's own port (not a product port's). */
static inline bool srv_firestore_h2(bool active, bool h2, bool product_port)
  _ensures(return == (active && h2 && !product_port))
{
  return active && h2 && !product_port;
}

/* A streaming call that a session reset aborts: live, bidirectional, and not already closing after its data. */
static inline bool srv_bidi_abortable(bool active, bool bidi, bool closing)
  _ensures(return == (active && bidi && !closing))
{
  return active && bidi && !closing;
}

/* On abort, a stream's pending output is dropped whole when no message is half sent (or the partial message runs past
 * what is buffered); otherwise it is cut after the message being sent. */
static inline bool srv_abort_drops_output(size_t frame_rem, size_t wire_len, size_t wire_pos)
  _requires(wire_pos <= wire_len)
  _ensures(return == (frame_rem == 0 || frame_rem > wire_len - wire_pos))
{
  return frame_rem == 0U || frame_rem > wire_len - wire_pos;
}

/* What a reactor turn does with a connection: 0 nothing, 1 resume a deferred control request (cleared first),
 * 2 resume after a transaction lock wait (cleared first), 3 look at its HTTP/2 streams. A deferred request waits while
 * a pump is nested or admission is still closed. */
static inline uint8_t srv_resume_conn(bool active, bool paused_reentrant, bool deferred, bool nested, bool closed,
                                      bool paused_tx, bool h2)
  _ensures(return <= 3)
  _ensures((return == 1) == (active && !paused_reentrant && deferred && !nested && !closed))
  _ensures((return == 2) == (active && !paused_reentrant && !deferred && paused_tx))
  _ensures((return == 3) == (active && !paused_reentrant && !deferred && !paused_tx && h2))
{
  if (!active || paused_reentrant) return 0U;
  if (deferred) return (!nested && !closed) ? 1U : 0U;
  if (paused_tx) return 2U;
  if (h2) return 3U;
  return 0U;
}

/* What a reactor turn does with a stream that waited for a transaction lock or a write token: 0 nothing, 1 continue the
 * streaming call, 2 dispatch the REST request again, 3 dispatch the unary call again. */
static inline uint8_t srv_resume_stream(bool active, bool paused_tx, bool token_deadline, bool bidi, bool rest)
  _ensures(return <= 3)
  _ensures((return == 0) == (!active || (!paused_tx && !token_deadline)))
  _ensures((return == 1) == (active && (paused_tx || token_deadline) && bidi))
  _ensures((return == 2) == (active && (paused_tx || token_deadline) && !bidi && rest))
  _ensures((return == 3) == (active && (paused_tx || token_deadline) && !bidi && !rest))
{
  if (!active || (!paused_tx && !token_deadline)) return 0U;
  if (bidi) return 1U;
  if (rest) return 2U;
  return 3U;
}

/* A streaming Listen whose lifetime is checked: live, bidirectional, a listen, not already closing, with state. */
static inline bool srv_listen_expirable(bool active, bool bidi, bool listen, bool closing, bool has_state)
  _ensures(return == (active && bidi && listen && !closing && has_state))
{
  return active && bidi && listen && !closing && has_state;
}

/* A live HTTP/2 connection (any port). */
static inline bool srv_live_h2(bool active, bool h2)
  _ensures(return == (active && h2))
{
  return active && h2;
}

/* A Realtime Database stream ends when the store was replaced (another generation) or went back before what it sent. */
static inline bool srv_rc_stream_stale(uint64_t stream_gen, uint64_t generation, uint64_t head, uint64_t sent)
  _ensures(return == (stream_gen != generation || head < sent))
{
  return stream_gen != generation || head < sent;
}

/* The refusal of a Firestore REST request over HTTP/2 before it runs: 0 none, 1 RST_STREAM PROTOCOL_ERROR (content-length
 * differs from the DATA), 2 RST_STREAM INTERNAL_ERROR (no request), 3 503 out of memory, 4 400 too large. */
static inline uint8_t srv_h2_rest_refusal(bool has_length, uint64_t seen, uint64_t expected, bool has_request, bool oom,
                                          bool overflow)
  _ensures(return <= 4)
  _ensures((return == 1) == (has_length && seen != expected))
  _ensures((return == 2) == (!(has_length && seen != expected) && !has_request))
  _ensures((return == 3) == (!(has_length && seen != expected) && has_request && oom))
  _ensures((return == 4) == (!(has_length && seen != expected) && has_request && !oom && overflow))
  _ensures((return == 0) == (!(has_length && seen != expected) && has_request && !oom && !overflow))
{
  if (has_length && seen != expected) return 1U;
  if (!has_request) return 2U;
  if (oom) return 3U;
  if (overflow) return 4U;
  return 0U;
}

/* A data route that needs the owner credential: the shared Cloud Storage routes, and among parsed REST paths the
 * `:securityRules` method, every `/emulator/...` route and every Identity Toolkit admin route. */
static inline bool srv_privileged_route(bool shared_gcs, bool parsed, bool security_rules, bool emulator, bool admin)
  _ensures(return == (shared_gcs || (parsed && (security_rules || emulator || admin))))
{
  return shared_gcs || (parsed && (security_rules || emulator || admin));
}

/* App Check runs in development mode under the strict profile unless production is exact. */
static inline bool srv_appcheck_development(bool strict, bool production_exact)
  _ensures(return == (strict && !production_exact))
{
  return strict && !production_exact;
}

/* Explicitly served App Check needs its signing key before the daemon is published. */
static inline bool srv_appcheck_key_missing(bool served, bool implicit, bool has_key)
  _ensures(return == (served && !implicit && !has_key))
{
  return served && !implicit && !has_key;
}

/* The endpoint carries the Storage capability only while Storage App Check is enforced and the configuration asks. */
static inline bool srv_capability_published(bool configured, bool enforced, bool asked)
  _ensures(return == (configured && enforced && asked))
{
  return configured && enforced && asked;
}

/* A shared data request: 0 goes on unchanged, 1 was refused (admission answered it), 2 goes on as the owner. */
static inline uint8_t srv_data_request(bool privileged, bool admitted, bool token_ok)
  _ensures((return == 0) == (!privileged || (admitted && !token_ok)))
  _ensures((return == 1) == (privileged && !admitted))
  _ensures((return == 2) == (privileged && admitted && token_ok))
{
  if (!privileged) return 0U;
  if (!admitted) return 1U;
  return token_ok ? 2U : 0U;
}

/* An App Check token is kept when it is not empty and not longer than `max`. */
static inline bool srv_token_len_ok(size_t len, size_t max)
  _ensures(return == (len >= 1 && len <= max))
{
  return len != 0U && len <= max;
}

/* A live HTTP/2 connection of a product port. */
static inline bool srv_product_h2(bool active, bool h2, bool product_port)
  _ensures(return == (active && h2 && product_port))
{
  return active && h2 && product_port;
}

/* A stream that a route's notification reaches: live, on that route, and not closing. */
static inline bool srv_stream_notified(bool active, bool same_route, bool closing)
  _ensures(return == (active && same_route && !closing))
{
  return active && same_route && !closing;
}

/* A resumed connection reads its buffered HTTP/1 input when nothing holds it and it is not closing. */
static inline bool srv_resume_drains(bool fn_proxy, bool await_idle, bool tx_lock, bool webchannel_paused,
                                     bool close_after_write, bool input_pending)
  _ensures(return == (!fn_proxy && !await_idle && !tx_lock && !webchannel_paused && !close_after_write && input_pending))
{
  return !fn_proxy && !await_idle && !tx_lock && !webchannel_paused && !close_after_write && input_pending;
}

/* A resumed connection flushes when it has output, is to close, or its peer ended. */
static inline bool srv_resume_flushes(bool active, bool output_pending, bool close_after_write, bool peer_eof)
  _ensures(return == (active && (output_pending || close_after_write || peer_eof)))
{
  return active && (output_pending || close_after_write || peer_eof);
}

/* A stream whose consumed input returns to the peer as window: live, still receiving, not held, with bytes consumed. */
static inline bool srv_stream_replenishes(bool active, bool ended, bool held, uint32_t consumed)
  _ensures(return == (active && !ended && !held && consumed > 0))
{
  return active && !ended && !held && consumed > 0U;
}

/* After a Listen catches up: 0 nothing to send (the stream stays), 1 close with the status, 2 send the frames. */
static inline uint8_t srv_listen_output(bool status_ok, size_t len)
  _ensures((return == 1) == !status_ok)
  _ensures((return == 2) == (status_ok && len > 0))
  _ensures((return == 0) == (status_ok && len == 0))
{
  if (!status_ok) return 1U;
  if (len > 0U) return 2U;
  return 0U;
}

/* A REST body is checked as JSON when it is not empty and, off the control port, not a form. */
static inline bool srv_rest_json_checked(size_t body_len, bool control, bool form)
  _ensures(return == (body_len > 0 && (control || !form)))
{
  return body_len > 0U && (control || !form);
}

/* A database clear deletes keys in batches of 64. */
static inline bool srv_clear_batch_full(size_t count)
  _ensures(return == (count >= 64))
{
  return count >= 64U;
}

/* The header count a route may answer with, at most `max`. */
static inline size_t srv_clamp(size_t n, size_t max)
  _ensures(return == (n > max ? max : n))
{
  if (n > max) return max;
  return n;
}

/* The first slot not in use, or `n` when all are. */
static inline size_t srv_first_free(_array const bool *used, size_t n)
  _requires(used._length == n)
  _ensures(return <= n)
  _ensures(return < n ==> !used[return])
  _ensures(_forall(size_t j, j < return ==> used[j]))
{
  size_t i = 0U;
  while (i < n)
    _invariant(used._length == n && i <= n)
    _invariant(_forall(size_t j, j < i ==> used[j]))
    _decreases(n - i)
  {
    if (!used[i]) return i;
    i = i + 1U;
  }
  return n;
}

/* A bind address that means every IPv4 interface: none, empty, or `0.0.0.0`; clients reach it on loopback. */
static inline bool srv_ipv4_wildcard(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len == 0 || (len == 7 && s[0] == 48 && s[1] == 46 && s[2] == 48 && s[3] == 46 && s[4] == 48 &&
                                   s[5] == 46 && s[6] == 48)))
{
  if (len == 0U) return true;
  return len == 7U && s[0] == 48U && s[1] == 46U && s[2] == 48U && s[3] == 46U && s[4] == 48U && s[5] == 46U &&
         s[6] == 48U;
}

/* The IPv6 unspecified address `::` (16 zero bytes). */
static inline bool srv_ipv6_unspecified(_array const uint8_t *a)
  _requires(a._length == 16)
  _ensures(return == _forall(size_t j, j < 16 ==> a[j] == 0))
{
  size_t i = 0U;
  while (i < 16U)
    _invariant(a._length == 16 && i <= 16)
    _invariant(_forall(size_t j, j < i ==> a[j] == 0))
    _decreases(16 - i)
  {
    if (a[i] != 0U) return false;
    i = i + 1U;
  }
  return true;
}

/* --- Round 8: path and budget decisions of femu_server.c --- */
#include "femu_bytes_decide.h"
#include "femu_storage_http_budget.h"
#include "femu_svc_decimal.h"

/* `/v1/sessions/` at offset o of s (13 bytes). */
#define SRV_LIT_SESSIONS(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 118 && (s)[(o) + 2] == 49 && (s)[(o) + 3] == 47 && (s)[(o) + 4] == 115 && (s)[(o) + 5] == 101 && (s)[(o) + 6] == 115 && (s)[(o) + 7] == 115 && (s)[(o) + 8] == 105 && (s)[(o) + 9] == 111 && (s)[(o) + 10] == 110 && (s)[(o) + 11] == 115 && (s)[(o) + 12] == 47)
/* `/appCheck/observations` at offset o of s (22 bytes). */
#define SRV_LIT_OBSERVATIONS(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 97 && (s)[(o) + 2] == 112 && (s)[(o) + 3] == 112 && (s)[(o) + 4] == 67 && (s)[(o) + 5] == 104 && (s)[(o) + 6] == 101 && (s)[(o) + 7] == 99 && (s)[(o) + 8] == 107 && (s)[(o) + 9] == 47 && (s)[(o) + 10] == 111 && (s)[(o) + 11] == 98 && (s)[(o) + 12] == 115 && (s)[(o) + 13] == 101 && (s)[(o) + 14] == 114 && (s)[(o) + 15] == 118 && (s)[(o) + 16] == 97 && (s)[(o) + 17] == 116 && (s)[(o) + 18] == 105 && (s)[(o) + 19] == 111 && (s)[(o) + 20] == 110 && (s)[(o) + 21] == 115)
/* `/snapshots` at offset o of s (10 bytes). */
#define SRV_LIT_SNAPSHOTS(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 115 && (s)[(o) + 2] == 110 && (s)[(o) + 3] == 97 && (s)[(o) + 4] == 112 && (s)[(o) + 5] == 115 && (s)[(o) + 6] == 104 && (s)[(o) + 7] == 111 && (s)[(o) + 8] == 116 && (s)[(o) + 9] == 115)
/* `/snapshots/` at offset o of s (11 bytes). */
#define SRV_LIT_SNAPSHOT_ITEM(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 115 && (s)[(o) + 2] == 110 && (s)[(o) + 3] == 97 && (s)[(o) + 4] == 112 && (s)[(o) + 5] == 115 && (s)[(o) + 6] == 104 && (s)[(o) + 7] == 111 && (s)[(o) + 8] == 116 && (s)[(o) + 9] == 115 && (s)[(o) + 10] == 47)
/* `:restore` at offset o of s (8 bytes). */
#define SRV_LIT_RESTORE(s, o) ((s)[(o) + 0] == 58 && (s)[(o) + 1] == 114 && (s)[(o) + 2] == 101 && (s)[(o) + 3] == 115 && (s)[(o) + 4] == 116 && (s)[(o) + 5] == 111 && (s)[(o) + 6] == 114 && (s)[(o) + 7] == 101)
/* `/v0` at offset o of s (3 bytes). */
#define SRV_LIT_V0(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 118 && (s)[(o) + 2] == 48)
/* `/b/` at offset o of s (3 bytes). */
#define SRV_LIT_B(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 98 && (s)[(o) + 2] == 47)
/* `/storage/v1/b` at offset o of s (13 bytes). */
#define SRV_LIT_STORAGE_B(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 115 && (s)[(o) + 2] == 116 && (s)[(o) + 3] == 111 && (s)[(o) + 4] == 114 && (s)[(o) + 5] == 97 && (s)[(o) + 6] == 103 && (s)[(o) + 7] == 101 && (s)[(o) + 8] == 47 && (s)[(o) + 9] == 118 && (s)[(o) + 10] == 49 && (s)[(o) + 11] == 47 && (s)[(o) + 12] == 98)
/* `/upload/storage/v1/b/` at offset o of s (21 bytes). */
#define SRV_LIT_UPLOAD_B(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 117 && (s)[(o) + 2] == 112 && (s)[(o) + 3] == 108 && (s)[(o) + 4] == 111 && (s)[(o) + 5] == 97 && (s)[(o) + 6] == 100 && (s)[(o) + 7] == 47 && (s)[(o) + 8] == 115 && (s)[(o) + 9] == 116 && (s)[(o) + 10] == 111 && (s)[(o) + 11] == 114 && (s)[(o) + 12] == 97 && (s)[(o) + 13] == 103 && (s)[(o) + 14] == 101 && (s)[(o) + 15] == 47 && (s)[(o) + 16] == 118 && (s)[(o) + 17] == 49 && (s)[(o) + 18] == 47 && (s)[(o) + 19] == 98 && (s)[(o) + 20] == 47)
/* `/download/storage/v1/b/` at offset o of s (23 bytes). */
#define SRV_LIT_DOWNLOAD_B(s, o) ((s)[(o) + 0] == 47 && (s)[(o) + 1] == 100 && (s)[(o) + 2] == 111 && (s)[(o) + 3] == 119 && (s)[(o) + 4] == 110 && (s)[(o) + 5] == 108 && (s)[(o) + 6] == 111 && (s)[(o) + 7] == 97 && (s)[(o) + 8] == 100 && (s)[(o) + 9] == 47 && (s)[(o) + 10] == 115 && (s)[(o) + 11] == 116 && (s)[(o) + 12] == 111 && (s)[(o) + 13] == 114 && (s)[(o) + 14] == 97 && (s)[(o) + 15] == 103 && (s)[(o) + 16] == 101 && (s)[(o) + 17] == 47 && (s)[(o) + 18] == 118 && (s)[(o) + 19] == 49 && (s)[(o) + 20] == 47 && (s)[(o) + 21] == 98 && (s)[(o) + 22] == 47)

/* Whether a control path starts with `/v1/sessions/` and has a session name after it. */
static inline bool srv_sessions_head(_array const uint8_t *p, size_t len)
  _requires(p._length == len)
  _ensures(return == (len > 13 && SRV_LIT_SESSIONS(p, 0)))
{
  if (len <= 13U) return false;
  return SRV_LIT_SESSIONS(p, 0);
}

/* Whether a session path ends with `/appCheck/observations` after the 13-byte `/v1/sessions/`. */
static inline bool srv_observations_tail(_array const uint8_t *p, size_t len)
  _requires(p._length == len)
  _ensures(return == (len >= 35 && SRV_LIT_OBSERVATIONS(p, len - 22)))
{
  if (len < 35U) return false;
  size_t tail = len - 22U;
  return SRV_LIT_OBSERVATIONS(p, tail);
}

_include_pulse(FemuServerPaths,
  module S = FStar.Seq
  let is (s: S.seq FStar.UInt8.t) (i: nat) (c: int) = i < S.length s && FStar.UInt8.v (S.index s i) = c
  (* The first '/' of the first n bytes of s at `i` or after it, or `n`. *)
  let rec next_slash (s: S.seq FStar.UInt8.t) (n: nat) (i: nat{i <= n}) : Tot (e: nat{i <= e /\ e <= n}) (decreases n - i) =
    if i = n then n else if is s i 47 then i else next_slash s n (i + 1)
  (* The text from `a` to `n` is `/snapshots`. *)
  let snapshots_at (s: S.seq FStar.UInt8.t) (n: nat) (a: nat) =
    n - a = 10 && is s (a + 0) 47 && is s (a + 1) 115 && is s (a + 2) 110 && is s (a + 3) 97 && is s (a + 4) 112 && is s (a + 5) 115 && is s (a + 6) 104 && is s (a + 7) 111 && is s (a + 8) 116 && is s (a + 9) 115
  (* The text from `a` to `n` is `/snapshots/<id>:restore`, where <id> is not empty and holds no '/'. *)
  let restore_at (s: S.seq FStar.UInt8.t) (n: nat) (a: nat) =
    n - a > 19 && is s (a + 0) 47 && is s (a + 1) 115 && is s (a + 2) 110 && is s (a + 3) 97 && is s (a + 4) 112 && is s (a + 5) 115 && is s (a + 6) 104 && is s (a + 7) 111 && is s (a + 8) 116 && is s (a + 9) 115 && is s (a + 10) 47 &&
    is s (n - 8 + 0) 58 && is s (n - 8 + 1) 114 && is s (n - 8 + 2) 101 && is s (n - 8 + 3) 115 && is s (n - 8 + 4) 116 && is s (n - 8 + 5) 111 && is s (n - 8 + 6) 114 && is s (n - 8 + 7) 101 &&
    next_slash s n (a + 11) >= n - 8
  (* The text after the 13 bytes `/v1/sessions/` is a session name that is not empty and one of the two actions. *)
  let snapshots_route (s: S.seq FStar.UInt8.t) (n: nat) =
    n > 13 && (let a = next_slash s n 13 in a > 13 && (snapshots_at s n a || restore_at s n a))
); /* (the `;` ends the block for scripts/check-proved-c.py) */
#define SRV_NEXT_SLASH(p, n, i) \
  ((_specint)_inline_pulse(FemuServerPaths.next_slash (reveal val_##p) (SizeT.v $(n)) (SizeT.v $(i))))
#define SRV_SNAPSHOTS_AT(p, n, a) \
  ((_Bool)_inline_pulse(FemuServerPaths.snapshots_at (reveal val_##p) (SizeT.v $(n)) (SizeT.v $(a))))
#define SRV_RESTORE_AT(p, n, a) \
  ((_Bool)_inline_pulse(FemuServerPaths.restore_at (reveal val_##p) (SizeT.v $(n)) (SizeT.v $(a))))
#define SRV_SNAPSHOTS_ROUTE(p, n) ((_Bool)_inline_pulse(FemuServerPaths.snapshots_route (reveal val_##p) (SizeT.v $(n))))

/* The first '/' at `from` or after it, or `len`. */
static inline size_t srv_next_slash(_array const uint8_t *p, size_t len, size_t from)
  _requires(p._length == len && from <= len)
  _ensures(from <= return && return <= len && (_specint)return == SRV_NEXT_SLASH(p, len, from))
{
  size_t i = from;
  while (i < len)
    _invariant(p._length == len && from <= i && i <= len)
    _invariant(SRV_NEXT_SLASH(p, len, i) == SRV_NEXT_SLASH(p, len, from))
    _decreases(len - i)
  {
    if (p[i] == 47U) return i;
    i = i + 1U;
  }
  return i;
}

/* Whether the action at `a` is exactly `/snapshots`. */
static inline bool srv_snapshots_at(_array const uint8_t *p, size_t len, size_t a)
  _requires(p._length == len && a <= len)
  _ensures(return == SRV_SNAPSHOTS_AT(p, len, a))
{
  if (len - a != 10U) return false;
  return SRV_LIT_SNAPSHOTS(p, a);
}

/* Whether the action at `a` is `/snapshots/<id>:restore` with no '/' in the id. */
static inline bool srv_restore_at(_array const uint8_t *p, size_t len, size_t a)
  _requires(p._length == len && a <= len)
  _ensures(return == SRV_RESTORE_AT(p, len, a))
{
  if (len - a <= 19U) return false;
  if (!SRV_LIT_SNAPSHOT_ITEM(p, a)) return false;
  size_t restore = len - 8U;
  if (!SRV_LIT_RESTORE(p, restore)) return false;
  return srv_next_slash(p, len, a + 11U) >= restore;
}

/* Whether the path after `/v1/sessions/` is `<s>/snapshots` or `<s>/snapshots/<id>:restore`, where <s> is not empty and
 * holds no '/'. */
static inline bool srv_snapshots_route(_array const uint8_t *p, size_t len)
  _requires(p._length == len && len > 13)
  _ensures(return == SRV_SNAPSHOTS_ROUTE(p, len))
{
  size_t a = srv_next_slash(p, len, 13U);
  if (a == 13U) return false;
  if (srv_snapshots_at(p, len, a)) return true;
  return srv_restore_at(p, len, a);
}

/* Which error body a control-port POST gets before the route answers: 0 the default, 1 the App Check observations
 * body (`/v1/sessions/<s>/appCheck/observations`), 2 the snapshots body (srv_snapshots_route). */
static inline uint8_t srv_control_post_error(bool post, _array const uint8_t *p, size_t len)
  _requires(p._length == len)
  _ensures(return <= 2)
  _ensures((return == 1) == (post && len > 13 && SRV_LIT_SESSIONS(p, 0) && len >= 35 && SRV_LIT_OBSERVATIONS(p, len - 22)))
  _ensures((return == 2) == (post && len > 13 && SRV_LIT_SESSIONS(p, 0) && return != 1 && SRV_SNAPSHOTS_ROUTE(p, len)))
{
  if (!post) return 0U;
  if (!srv_sessions_head(p, len)) return 0U;
  if (srv_observations_tail(p, len)) return 1U;
  if (srv_snapshots_route(p, len)) return 2U;
  return 0U;
}

/* Whether the target at `o` starts with `/v0` alone or followed by '/', '?' or ' '. */
static inline bool srv_v0_at(_array const uint8_t *buf, size_t len, size_t o)
  _requires(buf._length == len && o <= len)
  _ensures(return == (len - o >= 3 && SRV_LIT_V0(buf, o) &&
                      (len - o == 3 || buf[o + 3] == 47 || buf[o + 3] == 63 || buf[o + 3] == 32)))
{
  if (len - o < 3U) return false;
  if (!SRV_LIT_V0(buf, o)) return false;
  if (len - o == 3U) return true;
  uint8_t next = buf[o + 3U];
  return next == 47U || next == 63U || next == 32U;
}

/* Whether the target at `o` starts with `/b/`. */
static inline bool srv_b_at(_array const uint8_t *buf, size_t len, size_t o)
  _requires(buf._length == len && o <= len)
  _ensures(return == (len - o >= 3 && SRV_LIT_B(buf, o)))
{
  if (len - o < 3U) return false;
  return SRV_LIT_B(buf, o);
}

/* Whether the target at `o` names the bucket collection or a resource under it. */
static inline bool srv_storage_b_at(_array const uint8_t *buf, size_t len, size_t o)
  _requires(buf._length == len && o <= len)
  _ensures(return == (len - o >= 13 && SRV_LIT_STORAGE_B(buf, o) &&
                       (len - o == 13 || buf[o + 13] == 47 || buf[o + 13] == 63 || buf[o + 13] == 32)))
{
  if (len - o < 13U) return false;
  if (!SRV_LIT_STORAGE_B(buf, o)) return false;
  return len - o == 13U || buf[o + 13U] == 47U || buf[o + 13U] == 63U || buf[o + 13U] == 32U;
}

/* Whether the target at `o` starts with `/upload/storage/v1/b/`. */
static inline bool srv_upload_b_at(_array const uint8_t *buf, size_t len, size_t o)
  _requires(buf._length == len && o <= len)
  _ensures(return == (len - o >= 21 && SRV_LIT_UPLOAD_B(buf, o)))
{
  if (len - o < 21U) return false;
  return SRV_LIT_UPLOAD_B(buf, o);
}

/* Whether the target at `o` starts with `/download/storage/v1/b/`. */
static inline bool srv_download_b_at(_array const uint8_t *buf, size_t len, size_t o)
  _requires(buf._length == len && o <= len)
  _ensures(return == (len - o >= 23 && SRV_LIT_DOWNLOAD_B(buf, o)))
{
  if (len - o < 23U) return false;
  return SRV_LIT_DOWNLOAD_B(buf, o);
}

/* Whether the target at `o` is Storage's on the shared listener: under `/v0` (alone or followed by '/', '?' or ' '), `/b/`,
 * `/storage/v1/b` (collection or resource), `/upload/storage/v1/b/` or `/download/storage/v1/b/`. */
static inline bool srv_storage_target(_array const uint8_t *buf, size_t len, size_t o)
  _requires(buf._length == len && o <= len)
  _ensures(return == ((len - o >= 3 && SRV_LIT_V0(buf, o) &&
                       (len - o == 3 || buf[o + 3] == 47 || buf[o + 3] == 63 || buf[o + 3] == 32)) ||
                      (len - o >= 3 && SRV_LIT_B(buf, o)) ||
                      (len - o >= 13 && SRV_LIT_STORAGE_B(buf, o) &&
                       (len - o == 13 || buf[o + 13] == 47 || buf[o + 13] == 63 || buf[o + 13] == 32)) ||
                      (len - o >= 21 && SRV_LIT_UPLOAD_B(buf, o)) ||
                      (len - o >= 23 && SRV_LIT_DOWNLOAD_B(buf, o))))
{
  if (srv_v0_at(buf, len, o)) return true;
  if (srv_b_at(buf, len, o)) return true;
  if (srv_storage_b_at(buf, len, o)) return true;
  if (srv_upload_b_at(buf, len, o)) return true;
  return srv_download_b_at(buf, len, o);
}

/* Whether a request head on the shared listener is for Storage: after the method (ending at `sp`) and one space, a target
 * of srv_storage_target. */
static inline bool srv_storage_head(_array const uint8_t *buf, size_t len, size_t sp)
  _requires(buf._length == len)
  _ensures(return == (sp < len && buf[sp] == 32 &&
                      ((len - sp - 1 >= 3 && SRV_LIT_V0(buf, sp + 1) &&
                        (len - sp - 1 == 3 || buf[sp + 4] == 47 || buf[sp + 4] == 63 || buf[sp + 4] == 32)) ||
                       (len - sp - 1 >= 3 && SRV_LIT_B(buf, sp + 1)) ||
                       (len - sp - 1 >= 13 && SRV_LIT_STORAGE_B(buf, sp + 1) &&
                        (len - sp - 1 == 13 || buf[sp + 14] == 47 || buf[sp + 14] == 63 || buf[sp + 14] == 32)) ||
                       (len - sp - 1 >= 21 && SRV_LIT_UPLOAD_B(buf, sp + 1)) ||
                       (len - sp - 1 >= 23 && SRV_LIT_DOWNLOAD_B(buf, sp + 1)))))
{
  if (sp >= len) return false;
  if (buf[sp] != 32U) return false;
  return srv_storage_target(buf, len, sp + 1U);
}

/* Whether the `n` bytes of `lit` are in `buf` at `at`. */
static inline bool srv_prefix_at(_array const uint8_t *buf, size_t len, size_t at, _array const uint8_t *lit, size_t n)
  _requires(buf._length == len && lit._length == n && at <= len)
  _ensures(return == (n <= len - at && _forall(size_t k, k < n ==> buf[at + k] == lit[k])))
{
  if (n > len - at) return false;
  size_t k = 0U;
  while (k < n)
    _invariant(buf._length == len && lit._length == n && at <= len && n <= len - at && k <= n)
    _invariant(_forall(size_t j, j < k ==> buf[at + j] == lit[j]))
    _decreases(n - k)
  {
    if (buf[at + k] != lit[k]) return false;
    k = k + 1U;
  }
  return true;
}

/* The body limit of an HTTP/1 request by the listener and the service its head names: 32 MiB for a function, 16 MiB for
 * Auth (one `accounts:batchCreate` carries 1000 users), 256 KiB for the control API, the Storage limit, and 11 MiB for
 * Firestore (FEMU_FN_MAX_REQUEST_BODY_BYTES, FEMU_AUTH_MAX_BODY_BYTES, FEMU_CONTROL_MAX_BODY_BYTES and
 * FEMU_FIRESTORE_MAX_REQUEST_BYTES, checked in femu_server.c). */
static inline size_t srv_body_limit(bool functions, bool auth, bool control, bool storage, size_t storage_cap, bool enterprise)
  _ensures(return == (functions ? 33554432 : (auth ? 16777216 : (control ? 262144 : (storage ? storage_cap : (enterprise ? 18874368 : 11534336))))))
{
  if (functions) return 33554432U;
  if (auth) return 16777216U;
  if (control) return 262144U;
  if (storage) return storage_cap;
  return enterprise ? 18874368U : 11534336U;
}

/* Whether a request gets the front end's 400 for its target: the strict profile, on a listener for Google APIs, and a
 * target over 16384 bytes. A complete head gives the target's length; a head refused as too large gives whether the
 * bytes of its request line are already over (femu_http1_target_over). A forbidden Host is answered first. */
static inline bool srv_target_refused(bool strict, bool google_api, bool host_forbidden, bool head_complete,
                                      size_t target_len, bool head_too_large, bool raw_over)
  _ensures(return == (strict && google_api && !host_forbidden &&
                      (head_complete ? target_len > 16384 : (head_too_large && raw_over))))
{
  if (!strict || !google_api || host_forbidden) return false;
  if (head_complete) return target_len > 16384U;
  return head_too_large && raw_over;
}

/* The body bytes a Storage request wants buffered: its Content-Length when it has one (the wire parser has already
 * checked the field, so more than 19 digits or a non-digit cannot reach here; they answer the largest value, which
 * the budget refuses), else the decoded chunked length or the body length. */
static inline uint64_t srv_body_wanted(bool chunked, uint64_t decoded_len, uint64_t body_len, bool has_length,
                                       _array const uint8_t *digits, size_t n)
  _requires(digits._length == n)
  _ensures(!has_length ==> return == (chunked ? decoded_len : body_len))
  _ensures((has_length && n == 0) ==> return == 0)
  _ensures((has_length && n > 19) ==> return == 18446744073709551615ULL)
  _ensures((has_length && 0 < n && n <= 19) ==>
           ((return != 18446744073709551615ULL) ==
            (_forall(size_t j, j < n ==> FEMU_SVC_DIGIT(digits[j])) &&
             FEMU_SVC_DECIMAL(digits, 0, n) < 18446744073709551615)))
  _ensures((has_length && 0 < n && n <= 19 && return != 18446744073709551615ULL) ==>
           (_specint)return == FEMU_SVC_DECIMAL(digits, 0, n))
{
  if (!has_length) {
    if (chunked) return decoded_len;
    return body_len;
  }
  if (n == 0U) return 0U;
  if (n > 19U) return 18446744073709551615ULL;
  uint64_t v = 0U;
  if (!femu_svc_decimal_bounded(digits, 0U, n, 18446744073709551614ULL, &v)) return 18446744073709551615ULL;
  return v;
}

/* Whether a Storage body of `wanted` bytes may be buffered, with the connection's new reservation `target` and the
 * bytes `add` it takes from the shared budget (`configured`, 0 for 1 GiB; `buffered` is in use). When the
 * reservation already covers it nothing changes; a refusal changes nothing either. */
static inline bool srv_storage_reserve(uint64_t wanted, uint64_t reservation, uint64_t configured, uint64_t buffered,
                                       _out uint64_t *target, _out uint64_t *add)
  _ensures(!return ==> (*target == reservation && *add == 0))
  _ensures((return && wanted <= reservation) ==> (*target == reservation && *add == 0))
  _ensures(wanted <= reservation ==> return)
  _ensures((return && wanted > reservation) ==>
           (wanted <= *target && *target == reservation + *add &&
            *target <= (configured == 0 ? 1073741824 : configured) &&
            (buffered > (configured == 0 ? 1073741824 : configured) ||
             *add <= (configured == 0 ? 1073741824 : configured) - buffered)))
  _ensures((wanted > reservation && wanted > (configured == 0 ? 1073741824 : configured)) ==> !return)
  _ensures((wanted <= (configured == 0 ? 1073741824 : configured) &&
            (buffered <= reservation || buffered > (configured == 0 ? 1073741824 : configured))) ==> return)
{
  *target = reservation;
  *add = 0U;
  if (wanted <= reservation) return true;
  uint64_t limit = configured;
  if (limit == 0U) limit = 1073741824ULL;
  if (wanted > limit) return false;
  uint64_t t = femu_storage_http_budget_target(wanted, limit);
  uint64_t a = t - reservation;
  if (buffered <= limit && a > limit - buffered) return false;
  *target = t;
  *add = a;
  return true;
}

/* The slack over the object limit that a buffered Storage request body may use: 64 KiB without an object limit,
 * 4 MiB with one. */
static inline uint64_t srv_body_overhead(uint64_t max_object)
  _ensures(return == (max_object == 0 ? 65536 : 4194304))
{
  if (max_object == 0U) return 65536U;
  return 4194304U;
}

/* Whether `p` is the address of one element of a pool of `size`-byte elements from `base` up to `end`. */
static inline bool srv_udata_in_pool(uint64_t p, uint64_t base, uint64_t end, uint64_t size)
  _requires(size > 0)
  _ensures(return == (p >= base && p < end && (p - base) % size == 0))
{
  if (p < base || p >= end) return false;
  return (p - base) % size == 0U;
}

/* The HTTP/1 route table of a server table: 0 the control routes, 1 the data routes, 2 none. */
static inline uint8_t srv_route_table_slot(bool control, bool data)
  _ensures(return == (control ? 0 : (data ? 1 : 2)))
{
  if (control) return 0U;
  if (data) return 1U;
  return 2U;
}

/* What `try_flush_h2_stream_response` does: 0 nothing, 1 abort due to cleared database, 2 flush queued response. */
static inline uint8_t srv_h2_flush_action(bool conn_active, bool stream_active, bool waiting_window, bool abort_due)
  _ensures(return == ((!conn_active || !stream_active || !waiting_window) ? 0 : (abort_due ? 1 : 2)))
{
  if (!conn_active || !stream_active || !waiting_window) return 0U;
  if (abort_due) return 1U;
  return 2U;
}

#endif
