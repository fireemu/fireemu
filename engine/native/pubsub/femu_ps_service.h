#ifndef FEMU_PS_SERVICE_H
#define FEMU_PS_SERVICE_H

/* The Pub/Sub service both wires share (reference `fireemu-adapter-pubsub/src/lib.rs` `PubSubHandle`, and
 * `admission.rs`): the registry, the profile, the configured credential, the delivery clock, and the operations the
 * REST surface and the gRPC services call with the same admission, so the two never keep a second broker or a second
 * clock.
 *
 * Time is handed in: each call takes one reading of the logical clock and the monotonic wall clock (whether the
 * logical clock stands still, too). The delivery clock (`delivery_clock.rs`) turns it into the two instants the broker
 * judges leases and retries on, so a frozen logical clock still lets ack deadlines lapse in wall time.
 *
 * Not here: push delivery (push.rs), the REST negative cache. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_ps_clock.h"
#include "femu_ps_dead_letter.h"
#include "femu_ps_delivery.h"
#include "femu_ps_error.h"
#include "femu_ps_registry.h"
#include "femu_ps_snapshot.h"
#include "femu_ps_pb_wire.h"

/* The broker seed of a daemon with the default `daemon.seed` (42): daemon.rs:396 draws it as `seed ^ 0x5053_5542`. */
#define FEMU_PS_DEFAULT_SEED (42ULL ^ 0x50535542ULL)

/* What the configuration says about Pub/Sub (`configured_pubsub_handle`, daemon.rs). The strings are copied. */
typedef struct {
  bool strict;                      /* `PagingPolicy::Strict` */
  const char *local_bearer_token;   /* `pubsub.authentication.localBearerToken`; NULL: none. A secret. */
  bool dead_letter_grants_required; /* `pubsub.deadLetterAuthorization` `iam` */
  const femu_ps_project_number_t *project_numbers;
  size_t project_number_count;
  int64_t push_minimum_redelivery_nanos;
  uint64_t seed;
} femu_ps_settings_t;

typedef _plain struct {
  femu_ps_registry_t *reg;
  bool strict;
  struct femu_strict_divergences *divergences;
  char *local_bearer_token; /* NULL: none */
  femu_ps_delivery_clock_t delivery;
  /* The bridge borrows a prepared publication and commits it only after staging all deliveries. */
  size_t forward_cursor;
  bool forward_tick;
  bool forwarding;
  void *bridge_ctx;
  bool (*publish_prepared)(void *, femu_ps_registry_t *, femu_slice_t, const femu_ps_prepared_t *,
                           int64_t, femu_ps_published_t *, femu_ps_error_t *);
} femu_ps_service_t;

/* One reading of the clocks a call is made at. */
typedef struct {
  int64_t logical;     /* the virtual clock, nanoseconds since the epoch */
  uint64_t wall_nanos; /* monotonic wall time */
  bool still;          /* the virtual clock stands still */
} femu_ps_reading_t;

/* A service over a new registry, its delivery clock starting at `start`. False with `err` set when memory runs out or
 * the project numbers are refused. */
bool femu_ps_service_init(femu_ps_service_t *svc, const femu_ps_settings_t *settings, femu_ps_reading_t start,
                          femu_ps_error_t *err);
void femu_ps_service_destroy(femu_ps_service_t *svc);
/* Replaces the service synchronous forwarding publishes through and returns the one before. The turn of a test world runs
 * without the one of a paused forward of another world. */
femu_ps_service_t *femu_ps_forward_swap(femu_ps_service_t *next);

/* `delivery_reading`: both instants for one reading (readings must come in the order they were taken). */
femu_ps_times_t femu_ps_service_times(femu_ps_service_t *svc, femu_ps_reading_t reading)
  _ensures(return.logical == reading.logical && svc->delivery.logical == reading.logical && svc->delivery.still == reading.still)
  _ensures(reading.logical < _old(svc->delivery.logical) ==> (return.delivery == reading.logical && svc->delivery.offset_nanos == 0 && svc->delivery.wall_nanos == reading.wall_nanos))
  _ensures(reading.logical >= _old(svc->delivery.logical) ==> (_specint)return.delivery == FEMU_PS_DELIVERY_AT(reading.logical, svc->delivery.offset_nanos))
  _ensures(reading.logical >= _old(svc->delivery.logical) ==> svc->delivery.wall_nanos == (reading.wall_nanos > _old(svc->delivery.wall_nanos) ? reading.wall_nanos : _old(svc->delivery.wall_nanos)))
  _ensures(reading.logical >= _old(svc->delivery.logical) ==> svc->delivery.offset_nanos == (_old(svc->delivery.still) ? FEMU_PS_OFFSET_ADD(_old(svc->delivery.offset_nanos), _old(svc->delivery.wall_nanos), reading.wall_nanos) : _old(svc->delivery.offset_nanos)))
  _ensures(svc->reg == _old(svc->reg) && svc->strict == _old(svc->strict) && svc->local_bearer_token == _old(svc->local_bearer_token))
  _ensures(svc->bridge_ctx == _old(svc->bridge_ctx) && svc->publish_prepared == _old(svc->publish_prepared));

/* --- Admission (admission.rs, strict only) --- */

bool femu_ps_admit_max_messages(int64_t value, size_t *out, femu_ps_error_t *err);
bool femu_ps_admit_ack_deadline(int64_t value, uint32_t *out, femu_ps_error_t *err);
/* Every id must decode (`ack_token::decode`); `out` (room for `count`) receives the broker ids, in `arena`. */
bool femu_ps_admit_ack_ids(femu_arena_t *arena, const femu_slice_t *ids, size_t count, femu_slice_t *out,
                           femu_ps_error_t *err);
bool femu_ps_admit_message_count(size_t count, femu_ps_error_t *err);
bool femu_ps_admit_publish_request_size(uint64_t bytes, femu_ps_error_t *err);
/* `missing_seek_target`. */
const char *femu_ps_missing_seek_target(bool strict)
  _ensures(strict ==> return == FEMU_PS_LITERAL(78y :: 111y :: 32y :: 116y :: 97y :: 114y :: 103y :: 101y :: 116y :: 32y :: 119y :: 97y :: 115y :: 32y :: 115y :: 112y :: 101y :: 99y :: 105y :: 102y :: 105y :: 101y :: 100y :: 32y :: 105y :: 110y :: 32y :: 116y :: 104y :: 101y :: 32y :: 83y :: 101y :: 101y :: 107y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 46y :: 32y :: 77y :: 117y :: 115y :: 116y :: 32y :: 115y :: 112y :: 101y :: 99y :: 105y :: 102y :: 121y :: 32y :: 101y :: 105y :: 116y :: 104y :: 101y :: 114y :: 32y :: 97y :: 32y :: 116y :: 105y :: 109y :: 101y :: 32y :: 111y :: 114y :: 32y :: 97y :: 32y :: 115y :: 110y :: 97y :: 112y :: 115y :: 104y :: 111y :: 116y :: 46y :: 0y :: []))
  _ensures(!strict ==> return == FEMU_PS_LITERAL(115y :: 101y :: 101y :: 107y :: 32y :: 114y :: 101y :: 113y :: 117y :: 105y :: 114y :: 101y :: 115y :: 32y :: 97y :: 32y :: 116y :: 105y :: 109y :: 101y :: 32y :: 111y :: 114y :: 32y :: 97y :: 32y :: 115y :: 110y :: 97y :: 112y :: 115y :: 104y :: 111y :: 116y :: 0y :: []));

/* --- Wire topics, shared by REST and gRPC --- */

/* A wire `Topic` as the core creates it (publisher.rs:59, rest.rs:685): `validate_topic_options`, strict's label
 * check, the retention as a duration, the storage policy, the key name and the tags. The arrays go to `arena`; the
 * strings stay borrowed from `topic`. */
bool femu_ps_topic_from_pb(femu_arena_t *arena, const femu_ps_pb_msg_t *topic, bool strict, femu_ps_topic_t *out,
                           femu_ps_error_t *err);

/* `TopicUpdatePaths::from_mask` and `build` (convert.rs:464): `*supported` is false when the mask is empty or names a
 * path the emulator cannot apply (the caller answers UNIMPLEMENTED). A partial storage-policy path merges with the
 * policy stored for `name` now (NOT_FOUND when the topic is missing). Copies go to `arena`. */
bool femu_ps_topic_update_from_mask(femu_arena_t *arena, const femu_ps_registry_t *reg, femu_slice_t name,
                                    const femu_ps_pb_msg_t *topic, const femu_ps_pb_msg_t *field_mask,
                                    femu_ps_topic_update_t *out, bool *supported, femu_ps_error_t *err);

/* --- Operations --- */

/* `PubSubHandle::publish` (lib.rs:934 and `publish_locked`): under strict, a publication to an existing topic with at
 * most 1000 messages validates every message and requires one ordering key for the batch before the broker admits it.
 * `out` may be NULL. */
bool femu_ps_service_publish(femu_ps_service_t *svc, femu_slice_t topic, const femu_ps_message_t *messages,
                             size_t count, femu_ps_reading_t at, femu_ps_published_t *out, femu_ps_error_t *err);

/* A pull with dead-letter forwarding (`pull_batched`): `separate_unkeyed` is strict unary Pull's batching. `*report`
 * is whether the subscription has a dead-letter policy (`Pulled::reports_attempt`). */
bool femu_ps_service_pull(femu_ps_service_t *svc, femu_slice_t subscription, size_t max, bool separate_unkeyed,
                          femu_ps_reading_t at, femu_ps_pull_result_t *result, bool *report, femu_ps_error_t *err);

/* `pull_admitted` (lib.rs:1015) for a StreamingPull: the stream's lease length when it set one, and `admit` judging the
 * whole batch before any lease starts (a refusal pulls nothing). */
bool femu_ps_service_pull_admitted(femu_ps_service_t *svc, femu_slice_t subscription,
                                   const femu_ps_pull_request_t *request, femu_ps_reading_t at,
                                   femu_ps_pull_result_t *result, bool *report, femu_ps_error_t *err);
/* `retain_outstanding_ack_ids`: keeps, in order, the broker ids whose lease is still outstanding. */
bool femu_ps_service_retain_outstanding(femu_ps_service_t *svc, femu_slice_t subscription, femu_slice_t *ack_ids,
                                        size_t *count, femu_ps_reading_t at, femu_ps_error_t *err);
/* `apply_stream_frame` (lib.rs:1243): with anything to apply, lapsed leases expire once, then the acks, then each
 * deadline change in order, then pending dead letters are retried. */
bool femu_ps_service_apply_stream_frame(femu_ps_service_t *svc, femu_slice_t subscription, const femu_slice_t *ack_ids,
                                        size_t ack_count, const femu_slice_t *modify_ids, const uint32_t *seconds,
                                        size_t modify_count, femu_ps_reading_t at, femu_ps_error_t *err);
/* `acknowledge` (lib.rs:1360): lapsed leases expire first; a successful ack retries pending dead letters. */
bool femu_ps_service_acknowledge(femu_ps_service_t *svc, femu_slice_t subscription, const femu_slice_t *ack_ids,
                                 size_t count, femu_ps_reading_t at, femu_ps_error_t *err);
/* `modify_ack_deadline` (lib.rs:1299). */
bool femu_ps_service_modify_ack_deadline(femu_ps_service_t *svc, femu_slice_t subscription,
                                         const femu_slice_t *ack_ids, size_t count, uint32_t seconds,
                                         femu_ps_reading_t at, femu_ps_error_t *err);
/* `seek_to_time` / `seek_to_snapshot` (lib.rs:1201). */
bool femu_ps_service_seek_to_time(femu_ps_service_t *svc, femu_slice_t subscription, int64_t time_nanos,
                                  femu_ps_reading_t at, femu_ps_error_t *err);
bool femu_ps_service_seek_to_snapshot(femu_ps_service_t *svc, femu_slice_t subscription, femu_slice_t snapshot,
                                      femu_ps_reading_t at, femu_ps_error_t *err);
/* `retry_pending_dead_letters` (lib.rs:1189), at the logical instant of `at`. */
void femu_ps_service_retry_dead_letters(femu_ps_service_t *svc, femu_ps_reading_t at);
/* `changing_delivery_mode` (lib.rs:1277) after a configuration change of `subscription`: its retained stamps move to
 * the clock of its delivery mode. */
void femu_ps_service_after_mode_change(femu_ps_service_t *svc, femu_slice_t subscription, femu_ps_reading_t at);

#endif
