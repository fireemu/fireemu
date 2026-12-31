#ifndef FEMU_PS_DELIVERY_H
#define FEMU_PS_DELIVERY_H

/* Publication and the per-subscription delivery state machine (reference: `SubscriptionState`,
 * crates/fireemu-core-pubsub/src/subscription.rs:253-1149, and the publish and deliver half of `PubSubState`,
 * state.rs:2041-2705; femu_ps_delivery.c and femu_ps_publish.c).
 *
 * A subscription owns an ordered log of the messages published to its topic while it was attached. Each entry is
 * available, outstanding (delivered, awaiting its ack), acknowledged (kept until the retention bound needs the room)
 * or waiting for dead-letter forwarding. Pull, acknowledge, nack, deadline extension and the redelivery of lapsed
 * leases all run against an explicit reading of the clocks (femu_ps_clock.h).
 *
 * Messages are shared: one `femu_ps_stored_t` per published message, referenced by every subscription that retains
 * it and by every pull result that carries it.
 *
 * Ack ids are `ack-` and sixteen hex digits drawn from one SplitMix64 stream per registry, seeded from the daemon
 * seed (state.rs:284): reproducible, never repeated within a run, and unique across subscriptions. They are not
 * secrets (anyone who knows the seed can compute them); a subscription honours an ack id only while it is the id of
 * one of its own outstanding leases, so an id of another subscription or project, a forged or altered id, and an id
 * whose lease lapsed or was acknowledged all do nothing. The final comparison of a presented id with the stored one
 * is constant-time.
 *
 * A call either completes or changes nothing a client can observe: a publish reaches every attached subscription
 * whose filter admits the message or none, and a pull leases every message it returns or none. Every allocation
 * happens before the first such change; when memory runs out the call fails with FEMU_PS_RESOURCE_EXHAUSTED and
 * `out_of_memory` set (the reference aborts instead). Expiry that a failed call already applied stays applied: it
 * depends only on the clock and the next call would apply it anyway.
 *
 * Not here: the forwarding of dead-lettered messages to their topic and its IAM check (femu_ps_dead_letter.h), and the
 * snapshots that capture publications (femu_ps_snapshot.h; the per-log half of seek is here). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_clock.h"
#include "femu_ps_error.h"
#include "femu_ps_filter.h"
#include "femu_ps_message.h"
#include "femu_ps_registry.h"
#include "femu_slice.h"
#include "pal.h"

/* subscription.rs:46-49, state.rs:33 */
#define FEMU_PS_MAX_RETAINED_PER_SUB 100000U
#define FEMU_PS_MAX_RETAINED_BYTES_PER_SUB 1073741824ULL
#define FEMU_PS_MAX_MESSAGES_PER_PUBLISH 1000U
/* pubsub_message_id.rs: ids are seventeen decimal digits; the broker draws the counters 1..=5 * 10^12. */
#define FEMU_PS_MESSAGE_ID_LEN 17U
#define FEMU_PS_MESSAGE_ID_SPAN 5000000000000ULL
/* An ack id the broker issues: "ack-" and sixteen hex digits. */
#define FEMU_PS_ACK_ID_LEN 20U

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

/* One SplitMix64 step: the next state. */
uint64_t femu_ps_splitmix_next_state(uint64_t state)
  _ensures(return == state + 11400714819323198485ULL);
/* Whether `count` more entries of `bytes` more bytes fit a log of `entries` entries and `retained` bytes
 * (subscription.rs:592): both sums stay within the bounds, without overflow. */
bool femu_ps_retention_fits(uint64_t entries, uint64_t retained, uint64_t count, uint64_t bytes)
  _ensures(return == (entries <= 100000ULL && count <= 100000ULL - entries && retained <= 1073741824ULL &&
                      bytes <= 1073741824ULL - retained));
/* The slot count of the ack-id index for `outstanding` leases: a power of two, at least 8 and at least twice the
 * leases (which never exceed the retention bound). */
uint32_t femu_ps_index_capacity(uint32_t outstanding)
  _requires(outstanding <= 100000U)
  _ensures(return >= 8 && return <= 262144U)
  _ensures(return >= outstanding * 2U);
/* Whether two byte strings of one length are equal, reading every byte whatever the outcome. */
bool femu_ps_ct_equal(_array const uint8_t *a, _array const uint8_t *b, size_t len)
  _requires(a._length == len && b._length == len)
  _ensures(return == _forall(size_t k, k < len ==> a[k] == b[k]));

/* --- Messages --- */

/* A published message (`StoredMessage`), shared by reference count. The strings follow the struct in one block; the
 * attributes are in key byte order. */
typedef _plain struct femu_ps_stored {
  size_t refs;
  bool schema_attributes; /* Added by the publisher, independent of subsequent topic updates. */
  femu_slice_t message_id;
  int64_t publish_nanos;
  femu_ps_message_t message;
  size_t bytes; /* data + ordering key + attribute keys and values (`message_bytes`, subscription.rs:521) */
} femu_ps_stored_t;

/* Copies `message` (already validated; distinct attribute keys in any order). NULL when memory runs out. */
femu_ps_stored_t *femu_ps_stored_new(const femu_ps_message_t *message, femu_slice_t message_id, int64_t publish_nanos);
femu_ps_stored_t *femu_ps_stored_retain(femu_ps_stored_t *stored);
void femu_ps_stored_release(femu_ps_stored_t *stored);
size_t femu_ps_stored_refs(const femu_ps_stored_t *stored);

/* `pubsub_message_id` (pubsub_message_id.rs:40): the id of the `counter`th message, seventeen digits and a
 * terminator. Distinct for the counters 1..=10^13. */
void femu_ps_message_id(uint64_t counter, char out[FEMU_PS_MESSAGE_ID_LEN + 1U]);

/* --- One subscription's delivery state (`SubscriptionState` without its configuration) --- */

/* The configuration is the caller's (the registry's entry); every call that depends on it takes it. */
typedef struct femu_ps_sub_state femu_ps_sub_state_t;

/* NULL when memory runs out. */
femu_ps_sub_state_t *femu_ps_sub_state_new(void);
void femu_ps_sub_state_free(femu_ps_sub_state_t *state);

/* Copies the delivery log and lease index, retaining each immutable published record for the new owner. The caller
 * serializes this call with other access to the delivery state and its records. Configuration, broker counters, and
 * clocks are supplied by the caller. On allocation failure returns NULL and sets the OOM error, if requested. */
femu_ps_sub_state_t *femu_ps_sub_state_clone(const femu_ps_sub_state_t *source, femu_ps_error_t *err);

/* The minimum interval between two push deliveries of a message while the subscription has no retry policy
 * (subscription.rs:435). Zero by default. */
void femu_ps_sub_set_push_minimum(femu_ps_sub_state_t *state, int64_t nanos)
  _ensures(state->push_minimum == nanos && state->count == _old(state->count)
           && state->outstanding == _old(state->outstanding) && state->retained_bytes == _old(state->retained_bytes));
int64_t femu_ps_sub_push_minimum(const femu_ps_sub_state_t *state)
  _ensures(return == state->push_minimum);

/* `lease_clock`: logical while the subscription has a push endpoint, delivery time otherwise. */
uint8_t femu_ps_sub_lease_clock(const femu_ps_subscription_config_t *config);
/* `redelivery_backoff` (subscription.rs:222): the retry policy's backoff, or without one the push minimum for a push
 * subscription and zero for a pull subscription. */
int64_t femu_ps_sub_redelivery_backoff(const femu_ps_subscription_config_t *config, uint32_t delivery_attempt,
                                       int64_t push_minimum_nanos);

/* `ensure_enqueue_capacity` (subscription.rs:575): whether the messages of `batch` that `filter` admits (NULL: all)
 * fit, counting the acknowledged entries as reclaimable. Changes nothing. */
bool femu_ps_sub_ensure_enqueue_capacity(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                         femu_ps_stored_t *const *batch, size_t count, const femu_ps_filter_t *filter,
                                         femu_ps_error_t *err);
/* Makes room for `extra` more entries so the enqueues that follow cannot run out of memory. */
bool femu_ps_sub_reserve(femu_ps_sub_state_t *state, size_t extra, femu_ps_error_t *err);
/* `enqueue` (subscription.rs:628): appends a message that passed the filter, available at once. Reclaims the
 * acknowledged entries when a bound is reached; RESOURCE_EXHAUSTED when the live backlog alone fills it. */
bool femu_ps_sub_enqueue(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                         femu_ps_stored_t *stored, femu_ps_times_t times, femu_ps_error_t *err);

/* `has_pending`: a message is deliverable now or outstanding. */
bool femu_ps_sub_has_pending(const femu_ps_sub_state_t *state, femu_ps_times_t times);
/* `next_available_at` (subscription.rs:706): the earliest instant an available message can be delivered, on the
 * clock each was written in. False when there is none. */
bool femu_ps_sub_next_available_at(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                   int64_t *at);
/* `next_pull_deadline` (subscription.rs:733): the earliest retry time or lease deadline still ahead, on the
 * subscription's lease clock. False when there is none. This is the one instant per subscription a timer needs. */
bool femu_ps_sub_next_pull_deadline(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                    femu_ps_times_t times, int64_t *at);
size_t femu_ps_sub_outstanding_count(const femu_ps_sub_state_t *state)
  _ensures(return == state->outstanding);
size_t femu_ps_sub_entry_count(const femu_ps_sub_state_t *state)
  _ensures(return == state->count);
uint64_t femu_ps_sub_retained_bytes(const femu_ps_sub_state_t *state)
  _ensures(return == state->retained_bytes);
/* `pending_forwards().len()`: exhausted messages whose dead-letter topic has not accepted them yet. */
size_t femu_ps_sub_pending_forward_count(const femu_ps_sub_state_t *state);
/* `retention_accounting` (subscription.rs:1208): unacknowledged messages, their data bytes, and the data bytes of
 * acknowledged entries still retained. Any of the outputs may be NULL. */
void femu_ps_sub_retention_accounting(const femu_ps_sub_state_t *state, size_t *unacked, uint64_t *unacked_bytes,
                                      uint64_t *acked_bytes);
/* `oldest_unacknowledged_publish_time`: false when every entry is acknowledged. */
bool femu_ps_sub_oldest_unacked_publish_time(const femu_ps_sub_state_t *state, int64_t *publish_nanos);

/* `expire_deadlines` (subscription.rs:797): every outstanding message whose deadline passed becomes available again
 * after its backoff, and on an unordered pull subscription with an explicit retention the unacknowledged messages
 * older than it are dropped. Never allocates. */
void femu_ps_sub_expire_deadlines(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                  femu_ps_times_t times);

/* Writes the next ack id (at most FEMU_PS_ACK_ID_LEN bytes, no terminator) and returns its length. */
typedef size_t (*femu_ps_ack_id_fn_t)(void *ctx, char out[FEMU_PS_ACK_ID_LEN]);
/* Admits output storage for the whole candidate batch before any lease starts; false refuses the pull. */
typedef bool (*femu_ps_pull_admit_fn_t)(void *ctx, femu_ps_stored_t *const *candidates, size_t count);

typedef struct {
  size_t max;                 /* at most this many messages */
  bool forwarding_authorized; /* the dead-letter policy may take exhausted messages out of delivery */
  bool separate_unkeyed;      /* `OrderedPullBatching::SeparateUnkeyed` (strict unary Pull) */
  bool has_ack_deadline;      /* a StreamingPull stream deadline replaces the subscription's lease length */
  int64_t ack_deadline_nanos;
  femu_ps_ack_id_fn_t next_ack_id;
  void *ack_id_ctx;
  femu_ps_pull_admit_fn_t admit; /* NULL admits everything */
  void *admit_ctx;
  bool grpc, grpc_strict, grpc_properties, grpc_ordered;
} femu_ps_pull_options_t;

/* One delivered message (`ReceivedMessage`). */
typedef struct {
  char ack_id[FEMU_PS_ACK_ID_LEN + 1U]; /* terminated */
  size_t ack_id_len;
  femu_ps_stored_t *message; /* a reference the result holds */
  uint32_t delivery_attempt; /* 1-based */
} femu_ps_received_t;

/* `PullOutcome`. The caller frees it with `femu_ps_pull_result_free`, also after a failed pull. */
typedef struct {
  femu_ps_received_t *received;
  size_t received_count;
  femu_ps_stored_t **dead_lettered; /* exhausted messages to forward to the dead-letter topic */
  size_t dead_letter_count;
} femu_ps_pull_result_t;

void femu_ps_pull_result_init(femu_ps_pull_result_t *result);
void femu_ps_pull_result_free(femu_ps_pull_result_t *result);

/* `pull_with_admission` (subscription.rs:902): selects up to `max` deliverable messages in log order (honouring
 * ordering keys), asks `admit`, then leases them. A refused admission delivers nothing and consumes no ack id and no
 * delivery attempt. False only when memory runs out (then nothing was leased). */
bool femu_ps_sub_pull(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_times_t times,
                      const femu_ps_pull_options_t *options, femu_ps_pull_result_t *result, femu_ps_error_t *err);
/* `acknowledge` (subscription.rs:1040): unknown and lapsed ack ids are ignored. Returns how many were acknowledged. */
size_t femu_ps_sub_acknowledge(femu_ps_sub_state_t *state, const femu_slice_t *ack_ids, size_t count);
/* `modify_ack_deadline` (subscription.rs:1114): zero seconds nacks (available again after the backoff), anything
 * else replaces the deadline. An unknown ack id is ignored. */
void femu_ps_sub_modify_ack_deadline(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                     femu_slice_t ack_id, uint32_t seconds, femu_ps_times_t times);
/* `complete_forward` (subscription.rs:1054): acknowledges the pending transfer of `message_id`. */
bool femu_ps_sub_complete_forward(femu_ps_sub_state_t *state, femu_slice_t message_id);
/* `forwarding_attempt` (subscription.rs:1066): the delivery attempts of the pending transfer of this exact record
 * (compared by identity, not by id). False when the subscription holds no such transfer. */
bool femu_ps_sub_forwarding_attempt(const femu_ps_sub_state_t *state, const femu_ps_stored_t *message,
                                    uint32_t *attempt);
/* `resume_forward` (subscription.rs:1076): the pending transfer of this exact record becomes deliverable at once. */
void femu_ps_sub_resume_forward(femu_ps_sub_state_t *state, const femu_ps_stored_t *message, femu_ps_times_t times);
/* `pending_forwards` (subscription.rs:1093): writes up to `max` records of pending transfers, in log order (borrowed),
 * and returns how many there are in all. */
size_t femu_ps_sub_pending_forwards(const femu_ps_sub_state_t *state, femu_ps_stored_t **out, size_t max);
/* `convert_to_lease_clock` (subscription.rs:482): rewrites every retry time and lease deadline written in the other
 * clock, keeping its distance from now. Run after a change between pull and push delivery. */
void femu_ps_sub_convert_to_lease_clock(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                        femu_ps_times_t times);
/* Whether `ack_id` names an outstanding lease. */
bool femu_ps_sub_is_outstanding(const femu_ps_sub_state_t *state, femu_slice_t ack_id);

/* --- Snapshots and seek (femu_ps_snapshot.h) --- */

struct femu_ps_snap_capture;
/* Borrow the message at a valid log index for the duration of serialized access. */
femu_ps_stored_t *femu_ps_sub_message_at(const femu_ps_sub_state_t *state, size_t index);
/* `retained_messages` and `unacknowledged_message_ids` (subscription.rs:1226-1251): every entry in log order, and which
 * were not acknowledged. False when memory runs out (`out` is then empty). */
bool femu_ps_sub_capture(const femu_ps_sub_state_t *state, struct femu_ps_snap_capture *out);
/* `seek_to_time` (subscription.rs:1155): what was published before `time_nanos` becomes acknowledged, the rest
 * deliverable now with a fresh attempt budget. Reserve missing topic messages before ending leases and reservations. */
bool femu_ps_sub_seek_to_time(femu_ps_sub_state_t *state, int64_t time_nanos, femu_ps_times_t times,
                               const femu_ps_filter_t *filter, femu_ps_stored_t *const *history, size_t count,
                               femu_ps_error_t *err);
/* `seek_to_snapshot` (subscription.rs:1267): the captured messages this log lacks and `filter` (NULL: all) admits are
 * inserted before the first entry published at or after `created_at_nanos` that the snapshot does not hold; then
 * every entry the snapshot held unacknowledged, or published since and not held, is deliverable now with a fresh
 * budget, and every other entry is acknowledged. Restored entries are exempt from retention expiry. RESOURCE_EXHAUSTED
 * when the restored log would not fit the retention bounds even without its acknowledged entries; nothing changes
 * then. */
bool femu_ps_sub_seek_to_snapshot(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                  const femu_ps_filter_t *filter, const struct femu_ps_snap_capture *capture,
                                  int64_t created_at_nanos, femu_ps_times_t times, femu_ps_error_t *err);

/* --- The broker-wide counters (`PubSubState.message_counter`, `ack_rng`) --- */

typedef _plain struct femu_ps_broker {
  uint64_t seed;
  uint64_t message_counter;   /* messages numbered so far */
  uint64_t ack_rng;           /* SplitMix64 state */
  int64_t push_minimum_nanos; /* inherited by new subscriptions */
  /* Dead-letter authority (femu_ps_dead_letter.h). Neither a reset nor a new seed changes them (state.rs:679). */
  bool emulator_attributes; /* Accept goog-prefixed attributes on emulator publishes, including forwarding. */
  bool dead_letter_iam;
  bool dead_letter_grants_required;
  struct femu_ps_project_numbers *project_numbers; /* NULL: none configured */
} femu_ps_broker_t;

/* Frees what the broker owns (the project numbers). */
void femu_ps_broker_free(femu_ps_broker_t *broker);

/* The tag that separates the ack id stream from the message id stream of one seed. */
#define FEMU_PS_ACK_STREAM_TAG 0x5053554241434b5fULL

/* state.rs:284: the ack stream is the seed mixed with a fixed tag. */
void femu_ps_broker_init(femu_ps_broker_t *broker, uint64_t seed)
  _ensures(broker->seed == seed && broker->message_counter == 0
           && broker->ack_rng == (seed ^ FEMU_PS_ACK_STREAM_TAG) && broker->push_minimum_nanos == 0)
  _ensures(broker->emulator_attributes == _old(broker->emulator_attributes))
  _ensures(broker->dead_letter_iam == _old(broker->dead_letter_iam)
           && broker->dead_letter_grants_required == _old(broker->dead_letter_grants_required)
           && broker->project_numbers == _old(broker->project_numbers));
/* `clear` (state.rs:693): the identifier generators start again; the seed and the push minimum stay. */
void femu_ps_broker_reset(femu_ps_broker_t *broker)
  _ensures(broker->seed == _old(broker->seed) && broker->message_counter == 0
           && broker->ack_rng == (_old(broker->seed) ^ FEMU_PS_ACK_STREAM_TAG)
           && broker->push_minimum_nanos == _old(broker->push_minimum_nanos))
  _ensures(broker->emulator_attributes == _old(broker->emulator_attributes))
  _ensures(broker->dead_letter_iam == _old(broker->dead_letter_iam)
           && broker->dead_letter_grants_required == _old(broker->dead_letter_grants_required)
           && broker->project_numbers == _old(broker->project_numbers));
/* The next ack id: "ack-%016x" of the next SplitMix64 output. `out` gets FEMU_PS_ACK_ID_LEN bytes and a terminator. */
void femu_ps_broker_next_ack_id(femu_ps_broker_t *broker, char out[FEMU_PS_ACK_ID_LEN + 1U]);

/* --- Registry-level operations (`PubSubState`) --- */

/* `PubSubState::new(seed)`: sets the seed of a registry nothing was published to or pulled from yet. */
void femu_ps_set_seed(femu_ps_registry_t *reg, uint64_t seed);
/* `set_push_minimum_redelivery_interval` (state.rs:553): negative reads as zero; existing subscriptions adopt it. */
void femu_ps_set_push_minimum_redelivery_interval(femu_ps_registry_t *reg, int64_t nanos);
int64_t femu_ps_push_minimum_redelivery_interval(const femu_ps_registry_t *reg);

/* A publication that passed admission and is not visible yet (`PreparedPublication`). */
typedef struct femu_ps_prepared femu_ps_prepared_t;

/* The stored records of a publication, in request order. The caller frees it (`femu_ps_published_free`). */
typedef struct {
  femu_ps_stored_t **messages;
  size_t count;
} femu_ps_published_t;

void femu_ps_published_init(femu_ps_published_t *published);
void femu_ps_published_free(femu_ps_published_t *published);

/* `prepare_publish` / `prepare_publish_with_message_ids` (state.rs:2097-2198): the topic must exist; at most 1000
 * messages; every message is validated; ids are assigned (`chosen_ids` NULL) or taken from the caller (non-empty and
 * distinct); every attached subscription must have room for the messages its filter admits. Nothing is visible until
 * the commit, and the message counter does not move. */
bool femu_ps_prepare_publish(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages,
                             size_t count, const femu_slice_t *chosen_ids, femu_ps_publish_origin_t origin,
                             int64_t now_nanos, femu_ps_prepared_t **out, femu_ps_error_t *err);
/* The records a prepared publication will make visible (borrowed). */
femu_ps_stored_t *const *femu_ps_prepared_messages(const femu_ps_prepared_t *prepared, size_t *count);
void femu_ps_prepared_free(femu_ps_prepared_t *prepared);
/* `commit_prepared` (state.rs:2201): rechecks that the topic is the same incarnation, that nothing was published in
 * between and that the admission is unchanged, then appends to every admitted subscription. The prepared publication
 * stays the caller's to free. `out` may be NULL. */
bool femu_ps_commit_prepared(femu_ps_registry_t *reg, const femu_ps_prepared_t *prepared, int64_t now_nanos,
                             femu_ps_published_t *out, femu_ps_error_t *err);
/* `publish_shared`: prepare and commit in one step. */
bool femu_ps_publish(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages, size_t count,
                     int64_t now_nanos, femu_ps_published_t *out, femu_ps_error_t *err);
/* `publish_with_message_ids`: the caller's ids; the message counter is left alone. */
bool femu_ps_publish_with_message_ids(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages,
                                      const femu_slice_t *message_ids, size_t count, int64_t now_nanos,
                                      femu_ps_published_t *out, femu_ps_error_t *err);

typedef struct {
  size_t max;
  bool separate_unkeyed;
  bool has_ack_deadline;
  int64_t ack_deadline_nanos;
  femu_ps_pull_admit_fn_t admit; /* NULL admits everything */
  void *admit_ctx;
  bool grpc, grpc_strict, grpc_properties, grpc_ordered;
} femu_ps_pull_request_t;

/* `pull_with_dead_letters_admitted` (state.rs:2478): expires lapsed leases, then pulls with ack ids from the
 * registry's stream. A dead-letter policy limits the attempts only while forwarding is authorized
 * (`femu_ps_dead_letter_authorized`). The reserved messages are returned, not forwarded (`femu_ps_pull_forwarding`
 * forwards them). */
bool femu_ps_pull(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_ps_pull_request_t *request,
                  femu_ps_times_t times, femu_ps_pull_result_t *result, femu_ps_error_t *err);
/* `acknowledge` (state.rs:2595). `acked` may be NULL. The adapter calls `femu_ps_expire_lapsed` first, so a lease that
 * lapsed with nobody pulling is not acknowledged late. */
bool femu_ps_acknowledge(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids, size_t count,
                         size_t *acked, femu_ps_error_t *err);
/* `modify_ack_deadline` (state.rs:2614): one deadline for every listed ack id, in order. */
bool femu_ps_modify_ack_deadline(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids,
                                 size_t count, uint32_t seconds, femu_ps_times_t times, femu_ps_error_t *err);
/* `modify_ack_deadlines` (state.rs:2634): one streaming frame's changes, in order; a repeated ack id keeps its order. */
bool femu_ps_modify_ack_deadlines(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids,
                                  const uint32_t *seconds, size_t count, femu_ps_times_t times, femu_ps_error_t *err);
/* `retain_outstanding_ack_ids` (state.rs:2601): expires, then keeps the ids whose lease is still outstanding, in
 * their order. `*count` becomes how many remain. */
bool femu_ps_retain_outstanding_ack_ids(femu_ps_registry_t *reg, femu_slice_t subscription, femu_slice_t *ack_ids,
                                        size_t *count, femu_ps_times_t times, femu_ps_error_t *err);
/* `expire_lapsed` (state.rs:2685) and `expire_all` (2698). */
bool femu_ps_expire_lapsed(femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_times_t times,
                           femu_ps_error_t *err);
void femu_ps_expire_all(femu_ps_registry_t *reg, femu_ps_times_t times);
/* `convert_to_lease_clock` (state.rs:2673). */
bool femu_ps_convert_to_lease_clock(femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_times_t times,
                                    femu_ps_error_t *err);
/* `complete_dead_letter` (state.rs:2583). */
bool femu_ps_complete_dead_letter(femu_ps_registry_t *reg, femu_slice_t subscription, femu_slice_t message_id,
                                  bool *completed, femu_ps_error_t *err);
/* The earliest `next_pull_deadline` over every subscription, each on its own lease clock converted to the delivery
 * clock: the one instant the server needs a timer for, instead of one timer per lease. False when there is none. */
bool femu_ps_next_deadline(const femu_ps_registry_t *reg, femu_ps_times_t times, int64_t *delivery_nanos);
/* What `femu_ps_registry_create_snapshot` needs to know about its source subscription. */
bool femu_ps_snapshot_source(const femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_snapshot_source_t *out,
                             femu_ps_error_t *err);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test hooks: reach the byte bound and the end of the id space without gigabytes of messages. */
void femu_ps_sub_debug_set_retained_bytes(femu_ps_sub_state_t *state, uint64_t bytes);
void femu_ps_debug_set_message_counter(femu_ps_registry_t *reg, uint64_t counter);
uint64_t femu_ps_debug_message_counter(const femu_ps_registry_t *reg);
/* The earliest retry time or lease deadline ahead by a full scan, to check the shared-deadline shortcut against. */
bool femu_ps_sub_debug_scan_next_deadline(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                          femu_ps_times_t times, int64_t *at);
/* A fingerprint of the whole log (entry states, stamps, attempts, ack ids, message ids) for all-or-nothing checks. */
void femu_ps_sub_debug_fingerprint(const femu_ps_sub_state_t *state, femu_ps_buf_t *out);
/* While on, a freed delivery state is kept (one at most) and handed to the next `femu_ps_sub_state_new`, as an
 * allocator that reuses the last freed block would: a re-created subscription gets the deleted one's address (ABA).
 * Turning it off frees the one kept. */
void femu_ps_sub_debug_recycle(bool on);
#endif

#endif
