#ifndef FEMU_PS_PB_RESOURCE_H
#define FEMU_PS_PB_RESOURCE_H

/* The resource-side conversions of the Pub/Sub gRPC adapter (`fireemu-adapter-pubsub/src/convert.rs`) over the generic
 * messages of femu_ps_pb_wire.h: which declared `Topic` and `Subscription` fields the emulator refuses, which
 * update-mask paths it admits, timestamps and durations, the production wording of not-found and already-exists
 * errors, and the builders of the wire `Topic`, `PubsubMessage` and `Snapshot`.
 *
 * Unknown fields never reach these checks: the decoder skips them as prost does. A field the schema declares but the
 * emulator cannot represent is refused here with UNIMPLEMENTED instead of being dropped silently. */

#include <stdbool.h>
#include <stdint.h>

#include "femu_ps_error.h"
#include "femu_ps_message.h"
#include "femu_ps_pb_wire.h"

/* Seconds and nanoseconds of a `google.protobuf.Timestamp` or `Duration`. */
typedef struct {
  int64_t seconds;
  int32_t nanos;
} femu_ps_pb_time_t;

/* --- C-with-PAL kernels --- */

/* Splits nanoseconds since the epoch as `to_timestamp` does (convert.rs:57): floor division, so `nanos` is always in
 * [0, 999999999]. */
void femu_ps_pb_time_from_nanos(int64_t total_nanos, _out femu_ps_pb_time_t *out)
  _ensures(out->nanos >= 0 && out->nanos <= 999999999);
/* Whether a duration is canonical and non-negative (`duration_from_proto`, convert.rs:538). */
bool femu_ps_pb_duration_is_canonical(int64_t seconds, int32_t nanos)
  _ensures(return == (seconds >= 0 && nanos >= 0 && nanos <= 999999999));
/* `validate_strict_ack_deadline` (convert.rs:598): 0 or 10..=600. */
bool femu_ps_pb_strict_ack_deadline_ok(int32_t value)
  _ensures(return == (value == 0 || (value >= 10 && value <= 600)));

/* --- Field tables (convert.rs:190-325) --- */

bool femu_ps_pb_is_declared_subscription_field(femu_slice_t field);
bool femu_ps_pb_is_declared_topic_field(femu_slice_t field);

/* --- Validators. Each returns true, or false with `err` set. --- */

/* `validate_push_config_options` (convert.rs:171). `push` may be NULL (no push config). */
bool femu_ps_pb_validate_push_config_options(const femu_ps_pb_msg_t *push, femu_ps_error_t *err);
/* `validate_subscription_options` (convert.rs:263) on a `Subscription`. */
bool femu_ps_pb_validate_subscription_options(const femu_ps_pb_msg_t *subscription, femu_ps_error_t *err);
/* `validate_subscription_update_paths` (convert.rs:232) on one path, and on the paths of a `FieldMask` (NULL: none). */
bool femu_ps_pb_validate_subscription_update_path(femu_slice_t path, femu_ps_error_t *err);
bool femu_ps_pb_validate_subscription_update_mask(const femu_ps_pb_msg_t *field_mask, femu_ps_error_t *err);
/* `validate_topic_options` (convert.rs:380) on a `Topic`. */
bool femu_ps_pb_validate_topic_options(const femu_ps_pb_msg_t *topic, bool strict, femu_ps_error_t *err);
/* One bit per SchemaSettings field in wire order. Zero denotes an unrelated or unsupported path. */
uint32_t femu_ps_schema_mask(femu_slice_t path);
/* `validate_topic_update_options` (convert.rs:390) on an `UpdateTopicRequest`. */
bool femu_ps_pb_validate_topic_update_options(const femu_ps_pb_msg_t *request, bool strict, femu_ps_error_t *err);
/* `validate_strict_ack_deadline` with the reference's message. */
bool femu_ps_pb_validate_strict_ack_deadline(int32_t value, femu_ps_error_t *err);

/* Reads a `Duration` (`duration_from_proto`; `retry` selects the wording of `retry_duration_from_proto`). */
bool femu_ps_pb_duration_read(const femu_ps_pb_msg_t *duration, bool retry, femu_ps_pb_time_t *out,
                              femu_ps_error_t *err);
/* Reads a `Timestamp` as given (`from_timestamp` accepts any value). */
femu_ps_pb_time_t femu_ps_pb_timestamp_read(const femu_ps_pb_msg_t *timestamp);
/* Sets the seconds and nanos of a `Timestamp` or `Duration` message. */
void femu_ps_pb_time_write(femu_ps_pb_msg_t *time, femu_ps_pb_time_t value);

/* The gRPC status message of a core error (`wire_error_message`, convert.rs:33): not-found and already-exists errors
 * about a topic, subscription, snapshot or dead-letter topic are reworded to production's leaf-resource form. */
void femu_ps_pb_wire_error_message(const femu_ps_error_t *err, femu_ps_buf_t *out);

/* --- Builders (the strings are borrowed). NULL on allocation failure. --- */

/* `topic_to_proto` (convert.rs:790). */
femu_ps_pb_msg_t *femu_ps_pb_topic_new(femu_arena_t *arena, femu_slice_t full_name, const femu_ps_attr_t *labels,
                                       size_t label_count);
/* `message_to_proto` (convert.rs:90): the publish time is always present. */
femu_ps_pb_msg_t *femu_ps_pb_message_new(femu_arena_t *arena, const femu_ps_message_t *message,
                                         femu_slice_t message_id, int64_t publish_time_nanos);
/* `snapshot_to_proto` (convert.rs:800). */
femu_ps_pb_msg_t *femu_ps_pb_snapshot_new(femu_arena_t *arena, femu_slice_t name, femu_slice_t topic_full_name,
                                          int64_t expire_time_nanos, const femu_ps_attr_t *labels,
                                          size_t label_count);

#endif
