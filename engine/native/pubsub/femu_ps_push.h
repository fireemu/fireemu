#ifndef FEMU_PS_PUSH_H
#define FEMU_PS_PUSH_H

/* The pure parts of push delivery (reference crates/fireemu-adapter-pubsub/src/push.rs): the endpoint rule (plain
 * `http://` to a loopback host only, so a publication cannot become an arbitrary outbound request), the request and
 * its JSON body (no credential of any kind is sent), the reading of the endpoint's HTTP response (bounded to 256 KiB
 * and 8 informational responses), the acknowledgement policy, and the subscription-level backoff. The sockets are the
 * port's (femu_ps_port.c). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_delivery.h"
#include "femu_ps_error.h"
#include "femu_slice.h"

/* push.rs `MAX_RESPONSE_BYTES` and `MAX_INFORMATIONAL_RESPONSES`. */
#define FEMU_PS_PUSH_MAX_RESPONSE_BYTES (256U * 1024U)
#define FEMU_PS_PUSH_MAX_INFORMATIONAL 8U
/* `PUSH_BACKOFF_MINIMUM_MILLIS`, `PUSH_BACKOFF_MAXIMUM_MILLIS`. */
#define FEMU_PS_PUSH_BACKOFF_MIN_MS 100
#define FEMU_PS_PUSH_BACKOFF_MAX_MS 60000
/* lib.rs `MAX_PUSH_WORKERS`: subscriptions pushing at once. */
#define FEMU_PS_PUSH_MAX_WORKERS 256U

typedef struct {
  femu_slice_t host;      /* 127.0.0.1, localhost or ::1 (without brackets) */
  uint16_t port;          /* 80 when not given */
  femu_slice_t authority; /* as written, for the Host header */
  femu_slice_t path;      /* starts with '/'; NULL ptr with len 0 means "/" */
} femu_ps_push_endpoint_t;

/* `parse_endpoint` (push.rs:85). The slices point into `value`. False with `*why` set to the reference's reason. */
bool femu_ps_push_endpoint_parse(femu_slice_t value, femu_ps_push_endpoint_t *out, const char **why);

/* `PushAckPolicy::is_ack`: strict acknowledges on 102, 200, 201, 202 and 204 only; the emulator on any 2xx. */
bool femu_ps_push_is_ack(bool strict, uint16_t status)
  _ensures(return == (strict ? (status == 102 || status == 200 || status == 201 || status == 202 || status == 204)
                             : (status >= 200 && status < 300)));

_include_pulse(PsPush,
  let rec doubled (m: int) (k: nat) : Tot int (decreases k) = if k = 0 || m >= 60000 then m else doubled (m * 2) (k - 1)
);

/* `push_backoff_after`: 0 after no failure, else 100 ms doubling per further failure, at most 60 s, in nanoseconds. */
int64_t femu_ps_push_backoff_nanos(uint32_t consecutive_failures)
  _ensures(consecutive_failures == 0 ==> return == 0)
  _ensures(consecutive_failures > 0 ==> (_Bool)_inline_pulse(Int64.v $(return) ==
    (let m = PsPush.doubled 100 (UInt32.v $(consecutive_failures) - 1) in if m > 60000 then 60000 else m) * 1000000));

/* `push_body` (push.rs:522): the JSON a push endpoint receives. `report_attempt` adds `deliveryAttempt` (only a
 * subscription with a dead-letter policy). */
void femu_ps_push_body(femu_ps_buf_t *out, femu_slice_t subscription, const femu_ps_stored_t *stored,
                       uint32_t delivery_attempt, bool report_attempt);

/* The whole HTTP/1.1 request (`deliver_async`): POST with Host, Content-Type, Content-Length and Connection: close
 * and optional metadata, followed by JSON or raw message bytes. */
void femu_ps_push_request(femu_ps_buf_t *out, const femu_ps_push_endpoint_t *endpoint, femu_slice_t body,
                          uint32_t mode, femu_slice_t subscription, const femu_ps_stored_t *stored);

typedef enum {
  FEMU_PS_PUSH_RESPONSE_MORE,  /* need more bytes (or the end of the stream) */
  FEMU_PS_PUSH_RESPONSE_DONE,  /* `*status` is the final status */
  FEMU_PS_PUSH_RESPONSE_ERROR, /* a transport failure; `*why` says which */
} femu_ps_push_response_t;

/* `read_http_response_status` (push.rs:385) over everything received so far (`eof`: the endpoint closed its side).
 * The caller refuses more than FEMU_PS_PUSH_MAX_RESPONSE_BYTES received in all. */
femu_ps_push_response_t femu_ps_push_response_read(const uint8_t *bytes, size_t len, bool eof, uint16_t *status,
                                                   const char **why);

/* How far femu_ps_push_response_resume has read a response: what it decided about the bytes before `at`, and where
 * its search for the next terminator may start (`scan`: the bytes before it were searched). Zero it before the first
 * call. */
typedef struct {
  uint8_t phase;
  uint8_t round;   /* informational responses read */
  uint16_t status; /* the final status, once its headers are read */
  size_t at, scan;
  uint64_t length; /* the Content-Length, or the size of the chunk being read */
} femu_ps_push_cursor_t;

/* femu_ps_push_response_read for a response that grows between calls, without reading again what earlier calls read:
 * the same `bytes` with more appended, the same `cursor`. Each call answers what femu_ps_push_response_read would
 * answer for the bytes so far. Stop calling after DONE or ERROR. */
femu_ps_push_response_t femu_ps_push_response_resume(femu_ps_push_cursor_t *cursor, const uint8_t *bytes, size_t len,
                                                     bool eof, uint16_t *status, const char **why);

#endif
