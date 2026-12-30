#ifndef FEMU_PS_PB_DELIVERY_H
#define FEMU_PS_PB_DELIVERY_H

/* The subscriber-side conversions of the Pub/Sub gRPC adapter over the generic messages of femu_ps_pb_wire.h:
 * `Subscription` to and from the registry's configuration (convert.rs:551-786), the fields an `UpdateSubscription`
 * selects (subscriber.rs:133-166, 303-384), push endpoint admission (convert.rs:559-575, push.rs:85-148, and the
 * `http::Uri` parser of http 1.5.0 that convert.rs relies on), the opaque ack ids of the strict profile
 * (ack_token.rs), the admission of `Pull`, `StreamingPull`, `Acknowledge`, `ModifyAckDeadline`, `Seek` and the
 * snapshot requests (subscriber.rs:455-847, admission.rs), and the builders of `ReceivedMessage`, `PullResponse` and
 * `StreamingPullResponse` (convert.rs:109, subscriber.rs:86).
 *
 * The readers take a normalized message: one that was decoded, or built and passed to `femu_ps_pb_normalize`, so that
 * each map holds a key once.
 *
 * Nothing here delivers a message: leases, redelivery and the message log are PS-4. Strings read from a message are
 * borrowed from it; arrays and decoded ack ids are allocated from the caller's arena. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_ps_error.h"
#include "femu_ps_pb_resource.h"
#include "femu_ps_pb_wire.h"
#include "femu_ps_registry.h"
#include "pal.h"

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

/* `stream_lease_seconds` (subscriber.rs:210): 0 when the stream sets no lease (zero or negative), else the request
 * clamped into 10..=600. */
uint32_t femu_ps_pb_stream_lease_seconds(int32_t requested)
  _ensures(requested <= 0 ==> return == 0)
  _ensures(requested > 0 ==> (return >= 10 && return <= 600))
  _ensures((requested >= 10 && requested <= 600) ==> return == (uint32_t)requested);
/* `admission::ack_deadline` (admission.rs:15): 0..=600. */
bool femu_ps_pb_ack_deadline_admitted(int64_t value)
  _ensures(return == (value >= 0 && value <= 600));
/* The value of one character of the URL-safe base64 alphabet, or 255. */
uint8_t femu_ps_pb_base64url_value(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) ? c - 65 : ((c >= 97 && c <= 122) ? c - 71 :
                      ((c >= 48 && c <= 57) ? c + 4 : (c == 45 ? 62 : (c == 95 ? 63 : 255))))));

/* --- Push endpoints --- */

/* Whether `endpoint.parse::<http::Uri>()` succeeds with an `http` or `https` scheme and a host (convert.rs:561):
 * at most 65534 bytes, `http://` or `https://` in any case, a non-empty authority of URI characters with balanced
 * brackets and at most one port colon, then an optional path and query of the characters http admits. */
bool femu_ps_pb_push_endpoint_is_http_uri(femu_slice_t endpoint);
/* Whether the endpoint is `https` (`uri.scheme_str() == Some("https")`); the endpoint must be an HTTP URI. */
bool femu_ps_pb_push_endpoint_is_https(femu_slice_t endpoint);
/* `push::validate_endpoint` (push.rs:143) for a non-empty endpoint: lower-case `http://`, no whitespace, no userinfo,
 * no fragment, a valid port and a loopback host (`127.0.0.1`, `localhost` or `[::1]`). */
bool femu_ps_pb_push_endpoint_is_local(femu_slice_t endpoint);

/* `push_config_from_proto` (convert.rs:551). `push` may be NULL. An empty endpoint drops the attributes. */
bool femu_ps_pb_push_config_read(femu_arena_t *arena, const femu_ps_pb_msg_t *push, bool strict,
                                 femu_slice_t *endpoint, const femu_ps_attr_t **attributes, size_t *attribute_count,
                                 uint32_t *wrapper, femu_ps_error_t *err);

/* --- Subscription --- */

/* `subscription_from_proto` (convert.rs:628): the checks run in the reference's order (unsupported fields, name,
 * topic, ack deadline, filter, dead-letter policy, retry policy, push config, retention, expiration). */
bool femu_ps_pb_subscription_read(femu_arena_t *arena, const femu_ps_pb_msg_t *subscription,
                                  femu_ps_subscription_config_t *out, femu_ps_error_t *err);
/* `subscription_from_proto_with_policy` (convert.rs:605): strict also checks the ack deadline as sent, resolves an
 * omitted retention to the smaller of the TTL and seven days, and applies the production configuration checks. */
bool femu_ps_pb_subscription_read_with_policy(femu_arena_t *arena, const femu_ps_pb_msg_t *subscription, bool strict,
                                              femu_ps_subscription_config_t *out, femu_ps_error_t *err);
/* `subscription_to_proto` (convert.rs:712). NULL when the arena is exhausted. */
femu_ps_pb_msg_t *femu_ps_pb_subscription_new(femu_arena_t *arena, const femu_ps_subscription_config_t *config,
                                              femu_slice_t reported_topic, bool strict);
/* The `Subscription` of a registered subscription as `SubscriberService::subscription_proto` builds it
 * (subscriber.rs:112). NULL with `err` set when the subscription is absent or the arena is exhausted. */
femu_ps_pb_msg_t *femu_ps_pb_subscription_of(femu_arena_t *arena, const femu_ps_registry_t *reg, femu_slice_t name,
                                             bool strict, femu_ps_error_t *err);
/* Reads an `UpdateSubscriptionRequest` as `update_subscription` does up to the registry update (subscriber.rs:303):
 * the subscription and mask must be present, every path must be updatable, and only the selected fields are parsed.
 * `*name` is the subscription to update. */
bool femu_ps_pb_subscription_update_read(femu_arena_t *arena, const femu_ps_registry_t *reg,
                                         const femu_ps_pb_msg_t *request, bool strict, femu_slice_t *name,
                                         femu_ps_subscription_update_t *out, femu_ps_error_t *err);

/* --- Ack ids (ack_token.rs) --- */

#define FEMU_PS_ACK_WIRE_LEN 196U      /* gRPC: 147 payload bytes */
#define FEMU_PS_ACK_REST_WIRE_LEN 195U /* REST: 146 payload bytes */
#define FEMU_PS_ACK_INTERNAL_LEN 20U   /* "ack-" and 16 hex digits */

/* The seed of a broker ack id `ack-<hex>` (`u64::from_str_radix`: an optional `+`, hex digits of either case, no
 * overflow). */
bool femu_ps_ack_token_seed(femu_slice_t internal_id, uint64_t *seed);
/* `encode`: the opaque id of a seed; `compact` is the REST form. Writes the terminator; returns the length. */
size_t femu_ps_ack_token_encode(uint64_t seed, bool compact, _array char *out)
  _requires(out._length > 196)
  _ensures(out._length == _old(out._length))
  _ensures(return == (compact ? 195 : 196) && out[return] == 0);
/* `wire` / `rest_wire`: the id a client sees. The emulator shows the broker id; strict shows the opaque form of every
 * id that is `ack-<hex>` and leaves any other id as it is. */
void femu_ps_ack_token_wire(femu_slice_t internal_id, bool strict, bool compact, femu_ps_buf_t *out);
/* `decode`: the broker id of an opaque id this implementation could have issued, else false. */
bool femu_ps_ack_token_decode(femu_slice_t wire_id, char out[FEMU_PS_ACK_INTERNAL_LEN + 1U]);

/* --- Requests --- */

typedef struct {
  femu_slice_t subscription;
  uint32_t max_messages;
  bool return_immediately;
} femu_ps_pb_pull_t;

/* `pull` up to the delivery (subscriber.rs:493): name, in strict the push refusal and `max_messages > 0`, in the
 * emulator a missing subscription. */
bool femu_ps_pb_pull_request_read(const femu_ps_registry_t *reg, const femu_ps_pb_msg_t *request, bool strict,
                                  femu_ps_pb_pull_t *out, femu_ps_error_t *err);

typedef struct {
  femu_slice_t subscription;
  const femu_slice_t *ack_ids; /* broker ids */
  size_t ack_id_count;
  uint32_t ack_deadline_seconds; /* ModifyAckDeadline only */
} femu_ps_pb_ack_t;

/* `acknowledge` (subscriber.rs:476): strict requires at least one id and decodes each. */
bool femu_ps_pb_acknowledge_request_read(femu_arena_t *arena, const femu_ps_pb_msg_t *request, bool strict,
                                         femu_ps_pb_ack_t *out, femu_ps_error_t *err);
/* `modify_ack_deadline` (subscriber.rs:455): strict also bounds the deadline to 0..=600; the emulator only refuses a
 * negative one. */
bool femu_ps_pb_modify_ack_deadline_request_read(femu_arena_t *arena, const femu_ps_pb_msg_t *request, bool strict,
                                                 femu_ps_pb_ack_t *out, femu_ps_error_t *err);

/* The message of the INTERNAL status a strict stream ends with when its opener has no stream ack deadline. */
#define FEMU_PS_PB_STREAM_NO_DEADLINE_MESSAGE \
  "A service error has occurred. Please retry your request. If the error persists, please report it. [code=e8c0]"

typedef struct {
  femu_slice_t subscription;
  bool has_properties; /* strict reports the subscription properties on every response */
  bool message_ordering_enabled;
  bool refuse_without_deadline; /* strict and no stream ack deadline: answer FEMU_PS_PB_STREAM_NO_DEADLINE_MESSAGE */
  bool has_message_limit; /* strict and `max_outstanding_messages > 0` */
  uint64_t message_limit;
} femu_ps_pb_stream_open_t;

/* The opener of a `StreamingPull` (subscriber.rs:547-589). */
bool femu_ps_pb_streaming_pull_open_read(const femu_ps_registry_t *reg, const femu_ps_pb_msg_t *request, bool strict,
                                         femu_ps_pb_stream_open_t *out, femu_ps_error_t *err);

typedef struct {
  uint32_t lease_seconds; /* 0: this frame sets no stream lease */
  const femu_slice_t *ack_ids; /* broker ids */
  size_t ack_id_count;
  const femu_slice_t *modify_ack_ids; /* broker ids, paired with `modify_seconds` */
  const uint32_t *modify_seconds;
  size_t modify_count;
} femu_ps_pb_stream_frame_t;

/* One frame of a `StreamingPull` (`apply_stream_request`, subscriber.rs:219): strict requires as many deadlines as
 * ids and each within 0..=600; ids it did not issue pass through unchanged; a negative deadline reads as 0. */
bool femu_ps_pb_streaming_pull_frame_read(femu_arena_t *arena, const femu_ps_pb_msg_t *request, bool strict,
                                          femu_ps_pb_stream_frame_t *out, femu_ps_error_t *err);

typedef struct {
  femu_slice_t subscription;
  bool to_snapshot; /* else to `time` */
  femu_ps_pb_time_t time;
  femu_slice_t snapshot;
} femu_ps_pb_seek_t;

/* `seek` (subscriber.rs:823): the target is required. */
bool femu_ps_pb_seek_request_read(const femu_ps_pb_msg_t *request, bool strict, femu_ps_pb_seek_t *out,
                                  femu_ps_error_t *err);

/* `update_snapshot` (subscriber.rs:778): the snapshot and a mask of only `labels` paths are required. */
bool femu_ps_pb_update_snapshot_request_read(femu_arena_t *arena, const femu_ps_pb_msg_t *request, femu_slice_t *name,
                                             const femu_ps_attr_t **labels, size_t *label_count,
                                             femu_ps_error_t *err);
/* `snapshot_creation_error` (admission.rs:62): strict reports a reserved snapshot id as an invalid resource name. */
void femu_ps_pb_snapshot_creation_error(femu_slice_t requested_name, bool strict, femu_ps_error_t *err);

/* The entries of a string map as attributes. False when the arena is exhausted. */
/* Convert a decoded PubsubMessage for publication, retaining the reference decoder's byte estimate. */
bool femu_ps_pb_message_read(femu_arena_t *arena, const femu_ps_pb_msg_t *msg, femu_ps_message_t *out);
bool femu_ps_pb_map_attrs(femu_arena_t *arena, const femu_ps_pb_msg_t *msg, uint32_t field,
                          const femu_ps_attr_t **attrs, size_t *count);

/* --- Responses --- */

/* One delivered message (`ReceivedMessage`, subscription.rs). */
typedef struct {
  femu_slice_t ack_id; /* broker id */
  const femu_ps_message_t *message;
  femu_slice_t message_id;
  int64_t publish_time_nanos;
  uint32_t delivery_attempt;
} femu_ps_pb_received_t;

/* `PullResponse` (subscriber.rs:532). `report_attempt` is whether the subscription has a dead-letter policy. */
femu_ps_pb_msg_t *femu_ps_pb_pull_response_new(femu_arena_t *arena, const femu_ps_pb_received_t *received,
                                               size_t count, bool report_attempt, bool strict);
/* `QueuedResponse::into_proto` (subscriber.rs:86). */
femu_ps_pb_msg_t *femu_ps_pb_streaming_pull_response_new(femu_arena_t *arena, const femu_ps_pb_received_t *received,
                                                         size_t count, bool report_attempt, bool strict,
                                                         bool has_properties, bool message_ordering_enabled);

#endif
