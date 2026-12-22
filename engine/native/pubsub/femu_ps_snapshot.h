#ifndef FEMU_PS_SNAPSHOT_H
#define FEMU_PS_SNAPSHOT_H

/* Snapshots that capture messages, their byte budget, and seek (PS-6; reference:
 * crates/fireemu-core-pubsub/src/state.rs:34-69,1616-2037,2281-2357,2659-2669 and subscription.rs:1155-1367).
 *
 * A snapshot captures every message its source subscription retains (acknowledged or not) and which of them were
 * unacknowledged; every later publication to the same incarnation of its topic is captured too, as unacknowledged.
 * Seeking a subscription to a snapshot restores that acknowledgement state; seeking to a time acknowledges what was
 * published before it and replays the rest. Either seek rewrites every entry of the log: every lease ends (an ack id
 * handed out before the seek does nothing afterwards) and every dead-letter reservation is released.
 *
 * All live snapshots together retain at most 64 MiB by the reference's conservative estimate (state.rs:1682-1752,
 * with the sizes of its Rust types on a 64-bit target: String 24, Arc 8, usize 8, StoredMessage 112, Snapshot 192
 * bytes, and every string's capacity equal to its length). A message shared by several snapshots is charged once.
 * Creating or relabelling a snapshot, and publishing to a topic with snapshots, is refused with RESOURCE_EXHAUSTED
 * when it would cross the bound. Deletion and expiry release what the snapshot alone held.
 *
 * Like the rest of the registry, a call either completes or changes nothing a client can observe: every allocation
 * happens before the first change. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_delivery.h"
#include "femu_ps_error.h"
#include "femu_ps_name.h"
#include "femu_ps_registry.h"
#include "femu_slice.h"
#include "pal.h"

/* state.rs:41 */
#define FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES 67108864ULL

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

/* `owned_string_bytes` (state.rs:1682): a String header, its bytes and 64 bytes of map overhead. */
uint64_t femu_ps_snapshot_string_bytes(uint64_t len)
  _requires(len <= 1073741824ULL)
  _ensures(return == len + 88ULL);
/* `snapshot_reference_bytes` (state.rs:1688): two Arc slots and one or two copies of the message id. */
uint64_t femu_ps_snapshot_reference_bytes(uint64_t id_len, bool unacknowledged)
  _requires(id_len <= 1073741824ULL)
  _ensures(unacknowledged ==> return == 2ULL * id_len + 192ULL)
  _ensures(!unacknowledged ==> return == id_len + 104ULL);
/* Whether `extra` more bytes fit the snapshot budget on top of `retained`. */
bool femu_ps_snapshot_budget_fits(uint64_t retained, uint64_t extra)
  _ensures(return == (retained <= 67108864ULL && extra <= 67108864ULL - retained));

/* --- Byte accounting (state.rs:1682-1752) --- */

/* `snapshot_shared_message_bytes`: the record, its data, key, attributes and the id the reference count index owns. */
uint64_t femu_ps_snapshot_shared_message_bytes(const femu_ps_stored_t *message);
/* `snapshot_label_bytes`. */
uint64_t femu_ps_snapshot_label_bytes(const femu_ps_attr_t *labels, size_t count);

/* --- A table of message ids --- */

/* Open addressing over message ids. A slot names the id by a record that carries it (`owner`) and holds a value. */
typedef struct {
  femu_ps_stored_t *owner; /* NULL: an empty slot */
  uint64_t value;
} femu_ps_id_slot_t;

typedef struct {
  femu_ps_id_slot_t *slots;
  size_t cap; /* a power of two, or 0 */
  size_t count;
  bool owns; /* the table holds a reference to each owner */
} femu_ps_id_table_t;

void femu_ps_id_table_init(femu_ps_id_table_t *table, bool owns);
void femu_ps_id_table_free(femu_ps_id_table_t *table);
/* Room for `extra` more ids, so the inserts that follow cannot fail. False when memory runs out (nothing changed). */
bool femu_ps_id_table_reserve(femu_ps_id_table_t *table, size_t extra);
/* The slot of the id, or NULL. */
femu_ps_id_slot_t *femu_ps_id_table_find(const femu_ps_id_table_t *table, femu_slice_t id);
/* The slot of `owner`'s id, a new one with value 0 when absent. Room was reserved. */
femu_ps_id_slot_t *femu_ps_id_table_insert(femu_ps_id_table_t *table, femu_ps_stored_t *owner);
void femu_ps_id_table_remove(femu_ps_id_table_t *table, femu_ps_id_slot_t *slot);

/* --- What a snapshot captured --- */

typedef struct femu_ps_snap_capture {
  femu_ps_stored_t **messages; /* `captured_messages`, references held, in capture order (repeated ids possible) */
  size_t count;
  size_t cap;
  femu_ps_id_table_t ids; /* `retained_message_ids`; the value is 1 when the id is in `unacknowledged_message_ids` */
} femu_ps_snap_capture_t;

void femu_ps_snap_capture_init(femu_ps_snap_capture_t *capture);
void femu_ps_snap_capture_free(femu_ps_snap_capture_t *capture);
/* Room for `extra` more messages. */
bool femu_ps_snap_capture_reserve(femu_ps_snap_capture_t *capture, size_t extra);
/* Appends a message (room was reserved); `unacknowledged` marks its id unacknowledged. */
void femu_ps_snap_capture_push(femu_ps_snap_capture_t *capture, femu_ps_stored_t *message, bool unacknowledged);
/* Whether the id was retained, and whether it was unacknowledged. */
bool femu_ps_snap_capture_retained(const femu_ps_snap_capture_t *capture, femu_slice_t id);
bool femu_ps_snap_capture_unacked(const femu_ps_snap_capture_t *capture, femu_slice_t id);

/* `snapshot_non_label_bytes` (state.rs:1733) of a snapshot of this name, owner and topic. */
uint64_t femu_ps_snapshot_non_label_bytes(const femu_ps_snapshot_t *view, const femu_ps_snap_capture_t *capture);

/* --- The registry-wide accounting (`snapshot_message_refs`, `snapshot_retained_bytes`) --- */

typedef struct {
  femu_ps_id_table_t refs; /* how many captures of live snapshots name each id */
  uint64_t retained_bytes;
} femu_ps_snap_store_t;

void femu_ps_snap_store_init(femu_ps_snap_store_t *store);
/* `clear` (state.rs:690). */
void femu_ps_snap_store_clear(femu_ps_snap_store_t *store);
/* `additional_snapshot_bytes` (state.rs:1800): what a new snapshot adds, its owned bytes and the shared bytes of the
 * captured messages no live snapshot holds yet. */
uint64_t femu_ps_snap_store_additional(const femu_ps_snap_store_t *store, const femu_ps_snapshot_t *view,
                                       const femu_ps_snap_capture_t *capture);
/* Counts a new snapshot's references (room for `capture->count` ids was reserved) and adds `bytes`. */
void femu_ps_snap_store_add(femu_ps_snap_store_t *store, const femu_ps_snap_capture_t *capture, uint64_t bytes);
/* `remove_snapshot` (state.rs:1649): releases what the snapshot held. Never allocates. */
void femu_ps_snap_store_remove(femu_ps_snap_store_t *store, const femu_ps_snapshot_t *view,
                               const femu_ps_snap_capture_t *capture);
/* `snapshot_publish_admission` (state.rs:2281): the retained bytes after `count` published messages reach `snapshots`
 * snapshots. RESOURCE_EXHAUSTED past the bound. */
bool femu_ps_snap_store_publish_total(const femu_ps_snap_store_t *store, size_t snapshots,
                                      femu_ps_stored_t *const *published, size_t count, uint64_t *total,
                                      femu_ps_error_t *err);

/* --- Registry-level operations --- */

/* `create_snapshot` (state.rs:1822) of the messages `subscription` retains now. */
bool femu_ps_create_snapshot(femu_ps_registry_t *reg, femu_slice_t requested_name, femu_slice_t subscription,
                             const femu_ps_attr_t *labels, size_t label_count, int64_t now_nanos,
                             femu_ps_snapshot_t *out, femu_ps_error_t *err);
/* `seek` with a time (subscriber.rs:829, state.rs:2660): the subscription name is parsed first. */
bool femu_ps_seek_to_time(femu_ps_registry_t *reg, femu_slice_t subscription, int64_t time_nanos,
                          femu_ps_times_t times, femu_ps_error_t *err);
/* `seek` with a snapshot (subscriber.rs:837, state.rs:2005): the topic and its incarnation must be the snapshot's. */
bool femu_ps_seek_to_snapshot(femu_ps_registry_t *reg, femu_slice_t subscription, femu_slice_t snapshot,
                              femu_ps_times_t times, femu_ps_error_t *err);
/* The bytes all live snapshots retain by the reference's estimate (`snapshots.retained_bytes`). */
uint64_t femu_ps_snapshot_retained_bytes(const femu_ps_registry_t *reg)
  _ensures(return == reg->snap_store.retained_bytes);

/* --- The registry's half (femu_ps_registry.c) --- */

/* `femu_ps_registry_create_snapshot` with what the source captured (NULL: nothing). After every check of the
 * reference, the snapshot's bytes must fit the budget. On success the capture moves into the snapshot (`*capture` is
 * left empty); on failure it stays the caller's. */
bool femu_ps_registry_create_snapshot_captured(femu_ps_registry_t *reg, femu_slice_t requested_name,
                                               femu_slice_t subscription, const femu_ps_attr_t *labels,
                                               size_t label_count, int64_t now_nanos,
                                               const femu_ps_snapshot_source_t *source,
                                               femu_ps_snap_capture_t *capture, femu_ps_snapshot_t *out,
                                               femu_ps_error_t *err);
/* `get_snapshot` with its capture (borrowed until the next call that changes snapshots). */
bool femu_ps_registry_snapshot_capture(femu_ps_registry_t *reg, femu_slice_t name, int64_t now_nanos,
                                       femu_ps_snapshot_t *view, const femu_ps_snap_capture_t **capture,
                                       femu_ps_error_t *err);
/* The snapshot half of `publish_admission` (state.rs:2084) for the current incarnation of `topic`. */
bool femu_ps_registry_snapshot_publish_total(const femu_ps_registry_t *reg, femu_slice_t topic,
                                             femu_ps_stored_t *const *published, size_t count, uint64_t *total,
                                             femu_ps_error_t *err);
/* Memory for `count` more messages in every snapshot of the topic, so the retention that follows cannot fail. */
bool femu_ps_registry_snapshot_reserve(femu_ps_registry_t *reg, femu_slice_t topic, size_t count,
                                       femu_ps_error_t *err);
/* `retain_snapshot_publication` (state.rs:2331): every snapshot of the topic captures the messages as unacknowledged,
 * and the retained bytes become `total` (from the admission). Room was reserved. */
void femu_ps_registry_snapshot_retain(femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_stored_t *const *published,
                                      size_t count, uint64_t total);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test hook: moves the retained bytes, to reach the bound without 64 MiB of snapshots. */
void femu_ps_snapshot_debug_set_retained_bytes(femu_ps_registry_t *reg, uint64_t bytes);
#endif

#endif
