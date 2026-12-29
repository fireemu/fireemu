#include "femu_ps_stream.h"

#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_ps_clock_poll.h"
#include "femu_ps_flow_rules.h"
#include "femu_snapshot_bytes.h"
#include "femu_ps_pb_delivery.h"
#include "femu_ps_pb_wire.h"
#include "generated/femu_ps_pb_schema.h"

/* A broker ack id this stream delivered and still counts against its credit. */
typedef struct {
  char bytes[FEMU_PS_ACK_ID_LEN];
  size_t len;
} outstanding_id_t;

/* femu_ps_stream_list_cap refuses more than 2^58 ids, so the list's size in bytes stays below 2^64. */
_Static_assert(sizeof(outstanding_id_t) <= 64U, "an outstanding id fits 64 bytes");
/* femu_ps_stream_size_bound saturates in 64 bits, which is size_t's width. */
_Static_assert(SIZE_MAX == UINT64_MAX, "size_t has 64 bits");

struct _plain femu_ps_stream {
  femu_ps_service_t *svc;
  bool opened;
  int64_t protocol_version;
  uint64_t last_response_ns;
  bool delivered; /* a response went out (a strict half-close then ends the stream) */
  uint8_t *subscription;
  size_t subscription_len;
  bool has_properties;
  bool message_ordering_enabled;
  bool has_message_limit;
  uint64_t message_limit;
  uint32_t lease_seconds; /* 0: the subscription's ack deadline */
  outstanding_id_t *outstanding;
  size_t outstanding_count, outstanding_cap;
};

femu_ps_stream_t *femu_ps_stream_new(femu_ps_service_t *svc) {
  femu_ps_stream_t *stream = (femu_ps_stream_t *)calloc(1U, sizeof(femu_ps_stream_t));
  if (stream != NULL) stream->svc = svc;
  return stream;
}

void femu_ps_stream_free(femu_ps_stream_t *stream) {
  if (stream == NULL) return;
  free(stream->subscription);
  free(stream->outstanding);
  free(stream);
}

bool femu_ps_stream_opened(const femu_ps_stream_t *stream) { return stream->opened; }

femu_slice_t femu_ps_stream_subscription(const femu_ps_stream_t *stream) {
  femu_slice_t name = {stream->subscription, stream->subscription_len};
  return name;
}

static bool fail_text(femu_ps_grpc_reply_t *reply, uint32_t status, const char *message) {
  reply->status = status;
  femu_ps_buf_str(&reply->message, message);
  return false;
}

static bool fail_core(femu_ps_grpc_reply_t *reply, femu_ps_error_t *err) {
  femu_ps_grpc_fail(reply, err);
  return false;
}

/* The opener (subscriber.rs:552-589): the name, strict's subscription properties and its refusal of an opener with no
 * stream ack deadline, and the strict message credit. */
static bool open_stream(femu_ps_stream_t *stream, const femu_ps_pb_msg_t *request, femu_ps_grpc_reply_t *reply) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_stream_open_t open;
  if (!femu_ps_pb_streaming_pull_open_read(stream->svc->reg, request, stream->svc->strict, &open, &err)) {
    return fail_core(reply, &err);
  }
  if (open.refuse_without_deadline) {
    return fail_text(reply, FEMU_PS_GRPC_INTERNAL, FEMU_PS_PB_STREAM_NO_DEADLINE_MESSAGE);
  }
  stream->subscription = (uint8_t *)malloc((size_t)femu_ps_alloc_size(open.subscription.len));
  if (stream->subscription == NULL) return fail_text(reply, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory");
  if (open.subscription.len > 0U) memcpy(stream->subscription, open.subscription.ptr, open.subscription.len);
  stream->subscription_len = open.subscription.len;
  stream->has_properties = open.has_properties;
  stream->message_ordering_enabled = open.message_ordering_enabled;
  stream->has_message_limit = open.has_message_limit;
  stream->message_limit = open.message_limit;
  stream->protocol_version = femu_ps_pb_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__PROTOCOL_VERSION);
  stream->opened = true;
  return true;
}

/* `apply_stream_request` (subscriber.rs:219): strict's checks, the stream lease for later deliveries, then the acks
 * and deadline changes in one pass whose own failure (an unknown subscription, say) is not the stream's. */
static bool apply_request(femu_ps_stream_t *stream, femu_arena_t *arena, const femu_ps_pb_msg_t *request,
                          femu_ps_reading_t at, femu_ps_grpc_reply_t *reply) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_pb_stream_frame_t frame;
  if (!femu_ps_pb_streaming_pull_frame_read(arena, request, stream->svc->strict, &frame, &err)) {
    return fail_core(reply, &err);
  }
  stream->lease_seconds = femu_ps_stream_lease_next(stream->lease_seconds, frame.lease_seconds);
  (void)femu_ps_service_apply_stream_frame(stream->svc, femu_ps_stream_subscription(stream), frame.ack_ids, frame.ack_id_count,
                                           frame.modify_ack_ids, frame.modify_seconds, frame.modify_count, at, &err);
  femu_ps_error_reset(&err);
  return true;
}

bool femu_ps_stream_receive(femu_ps_stream_t *stream, femu_slice_t request, femu_ps_reading_t at,
                            femu_ps_grpc_reply_t *reply) {
  reply->status = FEMU_PS_GRPC_OK;
  bool first = !stream->opened;
  if (femu_ps_stream_heartbeat(stream->opened, request.len)) return true;
  if (first) stream->last_response_ns = at.wall_nanos;
  /* tonic's decoder fails the read. The opener's failure is the call's status (`inbound.message().await?`); a later
   * one ends the response stream (`Err(_) => break`), which closes OK. */
  if (!femu_ps_grpc_within(request.len, FEMU_PS_GRPC_MAX_MESSAGE_BYTES)) {
    if (first) femu_ps_grpc_too_large(reply, "decoded", request.len, FEMU_PS_GRPC_MAX_MESSAGE_BYTES);
    return false;
  }
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return fail_text(reply, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory");
  femu_ps_pb_error_t perr;
  femu_ps_pb_msg_t *decoded =
      femu_ps_pb_decode(&arena, FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST, request.ptr, request.len, &perr);
  bool ok;
  if (decoded == NULL) {
    if (first) {
      reply->status = femu_ps_stream_decode_status(perr.status == FEMU_PS_PB_ERR_DECODE);
      femu_ps_pb_error_format(&perr, &reply->message);
    }
    ok = false;
  } else {
    ok = (!first || open_stream(stream, decoded, reply)) && apply_request(stream, &arena, decoded, at, reply);
  }
  femu_arena_destroy(&arena);
  return ok;
}

bool femu_ps_stream_half_close(femu_ps_stream_t *stream, femu_ps_grpc_reply_t *reply) {
  reply->status = FEMU_PS_GRPC_OK;
  if (!stream->opened) {
    return fail_text(reply, FEMU_PS_GRPC_INVALID_ARGUMENT, "streaming pull opened with no request");
  }
  /* A strict client that closes its side before anything arrived still gets its delivery. */
  return femu_ps_stream_half_close_delivers(stream->svc->strict, stream->delivered);
}

size_t femu_ps_stream_size_bound(femu_ps_stored_t *const *messages, size_t count) {
  uint64_t total = 32U;
#define SAT_ADD(a, b) scope_bytes_add((a), (b))
  for (size_t i = 0U; i < count; i++) {
    const femu_ps_stored_t *stored = messages[i];
    uint64_t attributes = 0U;
    for (size_t k = 0U; k < stored->message.attr_count; k++) {
      attributes = SAT_ADD(attributes, stored->message.attrs[k].key.len);
      attributes = SAT_ADD(attributes, stored->message.attrs[k].value.len);
      attributes = SAT_ADD(attributes, 16U);
    }
    total = SAT_ADD(total, stored->message.data.len);
    total = SAT_ADD(total, attributes);
    total = SAT_ADD(total, stored->message.ordering_key.len);
    total = SAT_ADD(total, stored->message_id.len);
    total = SAT_ADD(total, 512U);
  }
#undef SAT_ADD
  return (size_t)total;
}

/* `OutputBudget::try_reserve`: a batch is admitted when nothing is queued (so one larger than the budget still goes
 * out alone) or when it fits beside what is. */
static bool admit_within_budget(void *ctx, femu_ps_stored_t *const *candidates, size_t count) {
  size_t queued = *(const size_t *)ctx;
  size_t bound = femu_ps_stream_size_bound(candidates, count);
  return femu_ps_stream_budget_admits(queued, bound, FEMU_PS_STREAM_OUTPUT_BUDGET);
}

/* `stream_pull_max` (subscriber.rs:194): 100 without credit; otherwise the credit left after the ids whose lease is
 * still outstanding, at most 100. */
static bool pull_max(femu_ps_stream_t *stream, femu_ps_reading_t at, size_t *max, femu_ps_grpc_reply_t *reply) {
  if (!stream->has_message_limit) {
    *max = (size_t)femu_ps_stream_pull_max(false, 0U, 0U, FEMU_PS_STREAM_BATCH_MAX);
    return true;
  }
  size_t count = stream->outstanding_count;
  femu_slice_t *ids = (femu_slice_t *)malloc((count > 0U ? count : 1U) * sizeof(femu_slice_t));
  if (ids == NULL) return fail_text(reply, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory");
  for (size_t i = 0U; i < count; i++) {
    ids[i] = femu_slice_from_bytes((const uint8_t *)stream->outstanding[i].bytes, stream->outstanding[i].len);
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_service_retain_outstanding(stream->svc, femu_ps_stream_subscription(stream), ids, &count, at, &err)) {
    free(ids);
    return fail_core(reply, &err);
  }
  /* The kept ids are a subsequence in order, each at or before its old slot: compact in place. */
  for (size_t i = 0U; i < count; i++) {
    size_t from = (size_t)((const outstanding_id_t *)(const void *)ids[i].ptr - stream->outstanding);
    if (from != i) stream->outstanding[i] = stream->outstanding[from];
  }
  stream->outstanding_count = count;
  free(ids);
  *max = (size_t)femu_ps_stream_pull_max(true, stream->message_limit, count, FEMU_PS_STREAM_BATCH_MAX);
  return true;
}

static bool remember_outstanding(femu_ps_stream_t *stream, const femu_ps_pull_result_t *result) {
  size_t need = stream->outstanding_count + result->received_count;
  if (need > stream->outstanding_cap) {
    uint64_t cap = femu_ps_stream_list_cap(stream->outstanding_cap, need);
    if (cap == 0U) return false;
    outstanding_id_t *grown = (outstanding_id_t *)realloc(stream->outstanding, cap * sizeof(outstanding_id_t));
    if (grown == NULL) return false;
    stream->outstanding = grown;
    stream->outstanding_cap = cap;
  }
  for (size_t i = 0U; i < result->received_count; i++) {
    outstanding_id_t *id = &stream->outstanding[stream->outstanding_count++];
    id->len = result->received[i].ack_id_len;
    memcpy(id->bytes, result->received[i].ack_id, id->len);
  }
  return true;
}

/* The response for `result`, encoded into `reply->response`; tonic refuses one past the bound after the leases. */
static bool encode_delivery(const femu_ps_stream_t *stream, const femu_ps_pull_result_t *result, bool report,
                            femu_ps_grpc_reply_t *reply) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return fail_text(reply, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory");
  femu_ps_pb_received_t *received =
      (femu_ps_pb_received_t *)femu_arena_calloc(&arena, result->received_count, sizeof(femu_ps_pb_received_t));
  femu_ps_pb_msg_t *response = NULL;
  if (received != NULL) {
    for (size_t i = 0U; i < result->received_count; i++) {
      const femu_ps_received_t *r = &result->received[i];
      received[i].ack_id = femu_slice_from_bytes((const uint8_t *)r->ack_id, r->ack_id_len);
      received[i].message = &r->message->message;
      received[i].message_id = r->message->message_id;
      received[i].publish_time_nanos = r->message->publish_nanos;
      received[i].delivery_attempt = r->delivery_attempt;
    }
    response = femu_ps_pb_streaming_pull_response_new(&arena, received, result->received_count, report,
                                                      stream->svc->strict, stream->has_properties,
                                                      stream->message_ordering_enabled);
  }
  bool ok = response != NULL;
  if (!ok) {
    fail_text(reply, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory");
  } else {
    femu_ps_pb_normalize(response);
    uint64_t size = femu_ps_pb_encoded_len(response);
    if (!femu_ps_grpc_within(size, FEMU_PS_GRPC_MAX_MESSAGE_BYTES)) {
      femu_ps_grpc_too_large(reply, "encoded", size, FEMU_PS_GRPC_MAX_MESSAGE_BYTES);
      ok = false;
    } else if (!femu_ps_pb_encode(response, &reply->response) || reply->response.failed) {
      ok = fail_text(reply, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory");
    }
  }
  femu_arena_destroy(&arena);
  return ok;
}

bool femu_ps_stream_deliver(femu_ps_stream_t *stream, size_t queued, femu_ps_reading_t at,
                            femu_ps_grpc_reply_t *reply) {
  reply->status = FEMU_PS_GRPC_OK;
  if (!stream->opened) return true;
  size_t max = 0U;
  if (!pull_max(stream, at, &max, reply)) return false;
  bool due = femu_ps_keepalive_due(stream->protocol_version, queued, at.wall_nanos, stream->last_response_ns);
  if (max == 0U) {
    reply->keepalive = due;
    if (due) stream->last_response_ns = at.wall_nanos;
    return true;
  }
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = max;
  request.has_ack_deadline = stream->lease_seconds > 0U;
  request.ack_deadline_nanos = femu_ps_lease_nanos(stream->lease_seconds);
  request.grpc = true;
  request.grpc_strict = stream->svc->strict;
  request.grpc_properties = stream->has_properties;
  request.grpc_ordered = stream->message_ordering_enabled;
  request.admit = admit_within_budget;
  request.admit_ctx = &queued;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  bool report = false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = femu_ps_service_pull_admitted(stream->svc, femu_ps_stream_subscription(stream), &request, at, &result, &report, &err);
  uint32_t after = femu_ps_stream_after_pull(ok, result.received_count, stream->has_message_limit);
  if (after == 0U) {
    fail_core(reply, &err);
  } else if (after == 2U && !remember_outstanding(stream, &result)) {
    /* The credit counts what was leased, whether or not the response could be sent. */
    ok = fail_text(reply, FEMU_PS_GRPC_RESOURCE_EXHAUSTED, "out of memory");
  } else if (after != 1U) {
    ok = encode_delivery(stream, &result, report, reply);
    if (ok) stream->delivered = true;
  }
  reply->keepalive = ok && due && reply->response.len == 0U;
  if (reply->keepalive || reply->response.len != 0U) stream->last_response_ns = at.wall_nanos;
  femu_ps_pull_result_free(&result);
  if (!ok) {
    femu_ps_buf_free(&reply->response);
    femu_ps_buf_init(&reply->response);
  }
  return ok;
}
