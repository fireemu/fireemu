#ifndef FEMU_PS_GRPC_H
#define FEMU_PS_GRPC_H

/* The unary methods of `google.pubsub.v1.Publisher` and `google.pubsub.v1.Subscriber` (reference
 * crates/fireemu-adapter-pubsub/src/publisher.rs and subscriber.rs) over the shared service: authentication
 * (authentication.rs), tonic's message bounds and decoding, the method, and the encoded answer. StreamingPull is not
 * here. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_error.h"
#include "femu_ps_service.h"
#include "femu_slice.h"

/* gRPC status codes this surface answers with. */
#define FEMU_PS_GRPC_OK 0U
#define FEMU_PS_GRPC_INVALID_ARGUMENT 3U
#define FEMU_PS_GRPC_NOT_FOUND 5U
#define FEMU_PS_GRPC_ALREADY_EXISTS 6U
#define FEMU_PS_GRPC_PERMISSION_DENIED 7U
#define FEMU_PS_GRPC_RESOURCE_EXHAUSTED 8U
#define FEMU_PS_GRPC_FAILED_PRECONDITION 9U
#define FEMU_PS_GRPC_OUT_OF_RANGE 11U
#define FEMU_PS_GRPC_UNIMPLEMENTED 12U
#define FEMU_PS_GRPC_INTERNAL 13U
#define FEMU_PS_GRPC_UNAUTHENTICATED 16U

/* lib.rs `MAX_MESSAGE_BYTES`: tonic's decoding and encoding bound (the strict Publisher decodes one byte more). */
#define FEMU_PS_GRPC_MAX_MESSAGE_BYTES (10U * 1024U * 1024U)

typedef struct {
  uint32_t status;
  femu_ps_buf_t message;  /* the status message (empty for OK) */
  femu_ps_buf_t details;  /* Base64 google.rpc.Status for grpc-status-details-bin */
  femu_ps_buf_t response; /* the encoded response message (OK only) */
  bool keepalive;         /* Send an empty StreamingPullResponse. */
  bool may_wait;          /* a strict Pull without `return_immediately` found nothing: poll it again (`pull_unary`) */
} femu_ps_grpc_reply_t;

void femu_ps_grpc_reply_init(femu_ps_grpc_reply_t *reply);
void femu_ps_grpc_reply_free(femu_ps_grpc_reply_t *reply);

/* `convert::status` (convert.rs:20): the core error's class as the status and `wire_error_message` as the message
 * (RESOURCE_EXHAUSTED "out of memory" when memory ran out). Resets `err`. */
void femu_ps_grpc_fail(femu_ps_grpc_reply_t *reply, femu_ps_error_t *err);
/* tonic's "Error, {en,de}coded message length too large" (codec/decode.rs:188, encode.rs:189), OUT_OF_RANGE.
 * `which` is "encoded" or "decoded". */
void femu_ps_grpc_too_large(femu_ps_grpc_reply_t *reply, const char *which, uint64_t found, uint64_t limit);

/* Whether `path` is one of the Pub/Sub services (`native_request`, authentication.rs). */
bool femu_ps_grpc_is_service_path(femu_slice_t path);

/* One unary call. `authorization` holds the values of the `authorization` metadata entries; `api_key` is whether an
 * `x-goog-api-key` entry was sent. False (nothing written) when `path` is not a path of either service; an unknown
 * method of either answers UNIMPLEMENTED with no message, as tonic's router does. */
bool femu_ps_grpc_unary(femu_ps_service_t *svc, femu_slice_t path, const femu_slice_t *authorization,
                        size_t authorization_count, bool api_key, femu_slice_t request, femu_ps_reading_t at,
                        femu_ps_grpc_reply_t *reply);

#endif
