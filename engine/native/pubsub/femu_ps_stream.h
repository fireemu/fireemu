#ifndef FEMU_PS_STREAM_H
#define FEMU_PS_STREAM_H

/* One `google.pubsub.v1.Subscriber/StreamingPull` stream (reference subscriber.rs:547-688), apart from the transport:
 * the opener and its checks, each later request's acks and deadline changes (`apply_stream_request`), the stream's
 * lease length, the strict message credit (`stream_pull_max`), and one delivery at a time under the output budget
 * (`prepare_stream_response`, `OutputBudget`). The caller decides when to try a delivery (after a request, when
 * something changed, on a timer) and carries the bytes; authentication is the caller's, before the first request.
 *
 * Every call that answers false ends the stream with `reply->status` and `reply->message`. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_grpc.h"
#include "femu_ps_service.h"
#include "femu_slice.h"

/* `OutputBudget::new(16 * 1024 * 1024)`: bytes a stream may have queued and unsent. */
#define FEMU_PS_STREAM_OUTPUT_BUDGET (16U * 1024U * 1024U)
/* `stream_pull_max`: at most this many messages per response. */
#define FEMU_PS_STREAM_BATCH_MAX 100U

typedef struct femu_ps_stream femu_ps_stream_t;

/* NULL when memory runs out. */
femu_ps_stream_t *femu_ps_stream_new(femu_ps_service_t *svc);
void femu_ps_stream_free(femu_ps_stream_t *stream);

/* One request message as the client sent it (the first one opens the stream). */
bool femu_ps_stream_receive(femu_ps_stream_t *stream, femu_slice_t request, femu_ps_reading_t at,
                            femu_ps_grpc_reply_t *reply);

/* The client half-closed. True when the stream goes on delivering (strict, nothing delivered yet); false ends it with
 * `reply` (OK, or INVALID_ARGUMENT when no request ever came). */
bool femu_ps_stream_half_close(femu_ps_stream_t *stream, femu_ps_grpc_reply_t *reply);

/* Tries one delivery. `queued` is how many bytes of this stream are sent and not yet written (the budget in use). On
 * true, `reply->response` holds the encoded response to send, or is empty when there is nothing to send now. */
bool femu_ps_stream_deliver(femu_ps_stream_t *stream, size_t queued, femu_ps_reading_t at,
                            femu_ps_grpc_reply_t *reply);

/* Whether the opener was read (deliveries start only after it). */
femu_slice_t femu_ps_stream_subscription(const femu_ps_stream_t *stream)
  _ensures(return.ptr == stream->subscription && return.len == stream->subscription_len);
bool femu_ps_stream_opened(const femu_ps_stream_t *stream)
  _ensures(return == stream->opened);

/* `streaming_size_bound` (convert.rs:129): an upper bound of the encoded response for these messages. */
size_t femu_ps_stream_size_bound(femu_ps_stored_t *const *messages, size_t count);

#endif
