#include "femu_ps_snapshot.h"

/* --- C-with-PAL kernels --- */

uint64_t femu_ps_snapshot_string_bytes(uint64_t len)
  _requires(len <= 1073741824ULL)
  _ensures(return == len + 88ULL)
{
  /* size_of::<String>() and 64 bytes of map overhead (state.rs:1682). */
  return len + 88ULL;
}

uint64_t femu_ps_snapshot_reference_bytes(uint64_t id_len, bool unacknowledged)
  _requires(id_len <= 1073741824ULL)
  _ensures(unacknowledged ==> return == 2ULL * id_len + 192ULL)
  _ensures(!unacknowledged ==> return == id_len + 104ULL)
{
  /* Two Arc slots, the retained id and, while unacknowledged, a second id (state.rs:1688). */
  uint64_t bytes = 16ULL + femu_ps_snapshot_string_bytes(id_len);
  if (unacknowledged) {
    bytes = bytes + femu_ps_snapshot_string_bytes(id_len);
  }
  return bytes;
}

bool femu_ps_snapshot_budget_fits(uint64_t retained, uint64_t extra)
  _ensures(return == (retained <= 67108864ULL && extra <= 67108864ULL - retained))
{
  if (retained > 67108864ULL) {
    return false;
  }
  return extra <= 67108864ULL - retained;
}

/* `a + b`, or 2^64 - 1 when that passes it. */
static uint64_t sat_add(uint64_t a, uint64_t b)
  _ensures(return == ((_specint)a + b > 18446744073709551615ULL ? 18446744073709551615ULL : (_specint)a + b))
{
  if (a > 18446744073709551615ULL - b) return 18446744073709551615ULL;
  return a + b;
}

/* `a - b`, or 0 when `b` is larger. */
static uint64_t sat_sub(uint64_t a, uint64_t b)
  _ensures(return == (a > b ? (_specint)a - b : 0))
{
  if (a > b) return a - b;
  return 0U;
}

#ifndef C2PULSE

#include <stdlib.h>
#include <string.h>

#include "femu_key_index.h"
#include "femu_ps_core_rules.h"
#include "femu_ps_delivery_rules.h"
#include "femu_ps_pb_delivery_rules.h"
#include "femu_ps_registry_rules.h"

/* The sizes of the reference's Rust types on a 64-bit target (std::mem::size_of, measured on its crate). */
#define RUST_STORED_MESSAGE 112ULL
#define RUST_SNAPSHOT 192ULL
#define RUST_USIZE 8ULL

static bool fail_oom(femu_ps_error_t *err) {
  return femu_ps_fail_oom(err);
}

static bool fail_budget(femu_ps_error_t *err) {
  return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "snapshots retain at most 67108864 bytes");
}

static bool slice_eq(femu_slice_t a, femu_slice_t b) { return femu_ps_bytes_equal(a.ptr, a.len, b.ptr, b.len); }



/* --- Byte accounting --- */

uint64_t femu_ps_snapshot_label_bytes(const femu_ps_attr_t *labels, size_t count) {
  uint64_t total = 0U;
  for (size_t i = 0U; i < count; i++) {
    total = sat_add(total, femu_ps_snapshot_string_bytes(labels[i].key.len) +
                               femu_ps_snapshot_string_bytes(labels[i].value.len));
  }
  return total;
}

uint64_t femu_ps_snapshot_shared_message_bytes(const femu_ps_stored_t *message) {
  const femu_ps_message_t *m = &message->message;
  uint64_t total = RUST_STORED_MESSAGE + 2U * RUST_USIZE + m->data.len + m->ordering_key.len;
  total = sat_add(total, femu_ps_snapshot_label_bytes(m->attrs, m->attr_count));
  total = sat_add(total, m->reference_wire_slack);
  /* The reference count index owns one more copy of the id. */
  return sat_add(total, femu_ps_snapshot_string_bytes(message->message_id.len));
}

uint64_t femu_ps_snapshot_non_label_bytes(const femu_ps_snapshot_t *view, const femu_ps_snap_capture_t *capture) {
  uint64_t total = RUST_SNAPSHOT + 256U + femu_ps_snapshot_string_bytes(view->name.len) +
                   femu_ps_snapshot_string_bytes(view->owner_project.len) + view->topic.len;
  for (size_t i = 0U; i < capture->count; i++) {
    femu_slice_t id = capture->messages[i]->message_id;
    total = sat_add(total, femu_ps_snapshot_reference_bytes(id.len, femu_ps_snap_capture_unacked(capture, id)));
  }
  return total;
}

/* --- The id table --- */

static uint64_t id_hash(femu_slice_t id) { return femu_key_index_hash(14695981039346656037ULL, id.ptr, id.len); }

static size_t id_home(const femu_ps_id_table_t *table, femu_slice_t id) {
  return (size_t)femu_ps_home_slot(id_hash(id), (uint64_t)(table->cap - 1U));
}

void femu_ps_id_table_init(femu_ps_id_table_t *table, bool owns) {
  table->slots = NULL;
  table->cap = 0U;
  table->count = 0U;
  table->owns = owns;
}

void femu_ps_id_table_free(femu_ps_id_table_t *table) {
  if (table->owns) {
    for (size_t i = 0U; i < table->cap; i++) femu_ps_stored_release(table->slots[i].owner);
  }
  free(table->slots);
  femu_ps_id_table_init(table, table->owns);
}

bool femu_ps_id_table_reserve(femu_ps_id_table_t *table, size_t extra) {
  /* At most half full, so every probe run ends at an empty slot. */
  uint64_t target = 0U;
  uint32_t room = femu_ps_id_table_room((uint64_t)table->count, (uint64_t)table->cap, (uint64_t)extra,
                                        (uint64_t)sizeof(femu_ps_id_slot_t), &target);
  if (room != 2U) return room == 1U;
  size_t cap = (size_t)target;
  femu_ps_id_slot_t *slots = femu_ps_alloc(cap * sizeof(femu_ps_id_slot_t));
  if (slots == NULL) return false;
  memset(slots, 0, cap * sizeof(femu_ps_id_slot_t));
  femu_ps_id_table_t grown = {slots, cap, table->count, table->owns};
  for (size_t i = 0U; i < table->cap; i++) {
    if (table->slots[i].owner == NULL) continue;
    size_t at = id_home(&grown, table->slots[i].owner->message_id);
    while (slots[at].owner != NULL) at = (size_t)femu_ps_next_slot(at, cap);
    slots[at] = table->slots[i];
  }
  free(table->slots);
  *table = grown;
  return true;
}

femu_ps_id_slot_t *femu_ps_id_table_find(const femu_ps_id_table_t *table, femu_slice_t id) {
  if (table->count == 0U) return NULL;
  for (size_t at = id_home(table, id);; at = (size_t)femu_ps_next_slot(at, table->cap)) {
    femu_ps_id_slot_t *slot = &table->slots[at];
    if (slot->owner == NULL) return NULL;
    if (slice_eq(slot->owner->message_id, id)) return slot;
  }
}

femu_ps_id_slot_t *femu_ps_id_table_insert(femu_ps_id_table_t *table, femu_ps_stored_t *owner) {
  femu_ps_id_slot_t *found = femu_ps_id_table_find(table, owner->message_id);
  if (found != NULL) return found;
  size_t at = id_home(table, owner->message_id);
  while (table->slots[at].owner != NULL) at = (size_t)femu_ps_next_slot(at, table->cap);
  table->slots[at].owner = table->owns ? femu_ps_stored_retain(owner) : owner;
  table->slots[at].value = 0U;
  table->count++;
  return &table->slots[at];
}

void femu_ps_id_table_remove(femu_ps_id_table_t *table, femu_ps_id_slot_t *slot) {
  size_t hole = (size_t)(slot - table->slots);
  if (table->owns) femu_ps_stored_release(table->slots[hole].owner);
  table->count--;
  /* Moves the entries of the probe run back so that every one stays reachable. */
  for (size_t next = (size_t)femu_ps_next_slot(hole, table->cap); table->slots[next].owner != NULL;
       next = (size_t)femu_ps_next_slot(next, table->cap)) {
    size_t home = id_home(table, table->slots[next].owner->message_id);
    if (!femu_ps_probe_stays(hole, next, home)) {
      table->slots[hole] = table->slots[next];
      hole = next;
    }
  }
  table->slots[hole].owner = NULL;
  table->slots[hole].value = 0U;
}

/* --- Captures --- */

void femu_ps_snap_capture_init(femu_ps_snap_capture_t *capture) {
  capture->messages = NULL;
  capture->count = 0U;
  capture->cap = 0U;
  femu_ps_id_table_init(&capture->ids, false);
}

void femu_ps_snap_capture_free(femu_ps_snap_capture_t *capture) {
  for (size_t i = 0U; i < capture->count; i++) femu_ps_stored_release(capture->messages[i]);
  free(capture->messages);
  femu_ps_id_table_free(&capture->ids);
  femu_ps_snap_capture_init(capture);
}

bool femu_ps_snap_capture_reserve(femu_ps_snap_capture_t *capture, size_t extra) {
  uint64_t target = 0U;
  uint32_t room = femu_ps_capture_room((uint64_t)capture->count, (uint64_t)capture->cap, (uint64_t)extra,
                                       (uint64_t)(SIZE_MAX / (2U * sizeof(femu_ps_stored_t *))), &target);
  if (room == 0U) return false;
  if (room == 2U) {
    size_t cap = (size_t)target;
    femu_ps_stored_t **grown = femu_ps_realloc(capture->messages, cap * sizeof(*grown));
    if (grown == NULL) return false;
    capture->messages = grown;
    capture->cap = cap;
  }
  return femu_ps_id_table_reserve(&capture->ids, extra);
}

void femu_ps_snap_capture_push(femu_ps_snap_capture_t *capture, femu_ps_stored_t *message, bool unacknowledged) {
  capture->messages[capture->count++] = femu_ps_stored_retain(message);
  femu_ps_id_slot_t *slot = femu_ps_id_table_insert(&capture->ids, message);
  if (unacknowledged) slot->value = 1U;
}

bool femu_ps_snap_capture_retained(const femu_ps_snap_capture_t *capture, femu_slice_t id) {
  return femu_ps_id_table_find(&capture->ids, id) != NULL;
}

bool femu_ps_snap_capture_unacked(const femu_ps_snap_capture_t *capture, femu_slice_t id) {
  const femu_ps_id_slot_t *slot = femu_ps_id_table_find(&capture->ids, id);
  return slot != NULL && slot->value != 0U;
}

/* --- The registry-wide accounting --- */

void femu_ps_snap_store_init(femu_ps_snap_store_t *store) {
  femu_ps_id_table_init(&store->refs, true);
  store->retained_bytes = 0U;
}

void femu_ps_snap_store_clear(femu_ps_snap_store_t *store) {
  femu_ps_id_table_free(&store->refs);
  store->retained_bytes = 0U;
}

uint64_t femu_ps_snap_store_additional(const femu_ps_snap_store_t *store, const femu_ps_snapshot_t *view,
                                       const femu_ps_snap_capture_t *capture) {
  uint64_t total = sat_add(femu_ps_snapshot_non_label_bytes(view, capture),
                           femu_ps_snapshot_label_bytes(view->labels, view->label_count));
  for (size_t i = 0U; i < capture->count; i++) {
    const femu_ps_stored_t *message = capture->messages[i];
    if (femu_ps_id_table_find(&store->refs, message->message_id) == NULL) {
      total = sat_add(total, femu_ps_snapshot_shared_message_bytes(message));
    }
  }
  return total;
}

void femu_ps_snap_store_add(femu_ps_snap_store_t *store, const femu_ps_snap_capture_t *capture, uint64_t bytes) {
  store->retained_bytes = sat_add(store->retained_bytes, bytes);
  for (size_t i = 0U; i < capture->count; i++) femu_ps_id_table_insert(&store->refs, capture->messages[i])->value++;
}

void femu_ps_snap_store_remove(femu_ps_snap_store_t *store, const femu_ps_snapshot_t *view,
                               const femu_ps_snap_capture_t *capture) {
  uint64_t owned = sat_add(femu_ps_snapshot_non_label_bytes(view, capture),
                           femu_ps_snapshot_label_bytes(view->labels, view->label_count));
  store->retained_bytes = sat_sub(store->retained_bytes, owned);
  for (size_t i = 0U; i < capture->count; i++) {
    const femu_ps_stored_t *message = capture->messages[i];
    femu_ps_id_slot_t *slot = femu_ps_id_table_find(&store->refs, message->message_id);
    if (slot == NULL) continue;
    slot->value = sat_sub(slot->value, 1U);
    if (slot->value != 0U) continue;
    /* The bytes of the record this snapshot held, as the reference charges them (state.rs:1671). */
    uint64_t shared = femu_ps_snapshot_shared_message_bytes(message);
    femu_ps_id_table_remove(&store->refs, slot);
    store->retained_bytes = sat_sub(store->retained_bytes, shared);
  }
}

bool femu_ps_snap_store_publish_total(const femu_ps_snap_store_t *store, size_t snapshots,
                                      femu_ps_stored_t *const *published, size_t count, uint64_t *total,
                                      femu_ps_error_t *err) {
  uint64_t per_snapshot = 0U;
  uint64_t shared = 0U;
  for (size_t i = 0U; i < count; i++) {
    per_snapshot = sat_add(per_snapshot, femu_ps_snapshot_reference_bytes(published[i]->message_id.len, true));
    if (snapshots > 0U && femu_ps_id_table_find(&store->refs, published[i]->message_id) == NULL) {
      shared = sat_add(shared, femu_ps_snapshot_shared_message_bytes(published[i]));
    }
  }
  uint64_t references = femu_ps_sat_mul(per_snapshot, (uint64_t)snapshots);
  uint64_t extra = sat_add(references, shared);
  if (!femu_ps_snapshot_budget_fits(store->retained_bytes, extra)) return fail_budget(err);
  *total = store->retained_bytes + extra;
  return true;
}

/* --- Registry-level operations --- */

bool femu_ps_create_snapshot(femu_ps_registry_t *reg, femu_slice_t requested_name, femu_slice_t subscription,
                             const femu_ps_attr_t *labels, size_t label_count, int64_t now_nanos,
                             femu_ps_snapshot_t *out, femu_ps_error_t *err) {
  femu_ps_snap_capture_t capture;
  femu_ps_snap_capture_init(&capture);
  femu_ps_snapshot_source_t source = {false, 0};
  femu_ps_sub_ref_t ref;
  if (femu_ps_registry_sub_ref(reg, subscription, &ref)) {
    if (!femu_ps_sub_capture(ref.state, &capture)) {
      femu_ps_snap_capture_free(&capture);
      return fail_oom(err);
    }
    source.has_oldest_unacked = femu_ps_sub_oldest_unacked_publish_time(ref.state, &source.oldest_unacked_publish_nanos);
  }
  bool ok = femu_ps_registry_create_snapshot_captured(reg, requested_name, subscription, labels, label_count, now_nanos,
                                                      &source, &capture, out, err);
  femu_ps_snap_capture_free(&capture);
  return ok;
}

/* The subscription, parsed and present (`SubscriptionName::parse`, then `sub_mut`). */
static bool parsed_sub(const femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_sub_ref_t *ref,
                       femu_ps_error_t *err) {
  femu_ps_name_t name;
  if (!femu_ps_subscription_name_parse(subscription, &name, err)) return false;
  if (femu_ps_registry_sub_ref(reg, subscription, ref)) return true;
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, "subscription ");
  femu_ps_buf_slice(&m, subscription);
  femu_ps_buf_str(&m, " not found");
  return femu_ps_fail_buf(err, FEMU_PS_NOT_FOUND, &m);
}

bool femu_ps_seek_to_time(femu_ps_registry_t *reg, femu_slice_t subscription, int64_t time_nanos,
                          femu_ps_times_t times, femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!parsed_sub(reg, subscription, &ref, err)) return false;
  femu_ps_sub_seek_to_time(ref.state, time_nanos, times);
  return true;
}

bool femu_ps_seek_to_snapshot(femu_ps_registry_t *reg, femu_slice_t subscription, femu_slice_t snapshot,
                              femu_ps_times_t times, femu_ps_error_t *err) {
  femu_ps_name_t name;
  if (!femu_ps_subscription_name_parse(subscription, &name, err)) return false;
  femu_ps_snapshot_t view;
  const femu_ps_snap_capture_t *capture = NULL;
  if (!femu_ps_registry_snapshot_capture(reg, snapshot, times.logical, &view, &capture, err)) return false;
  femu_ps_sub_ref_t ref;
  if (!parsed_sub(reg, subscription, &ref, err)) return false;
  femu_ps_topic_t topic;
  bool same = femu_ps_bytes_equal(ref.config->topic.ptr, ref.config->topic.len, view.topic.ptr, view.topic.len) &&
              femu_ps_registry_topic_exists(reg, ref.config->topic) &&
              femu_ps_registry_get_topic(reg, ref.config->topic, &topic, NULL) &&
              topic.incarnation == view.topic_incarnation;
  if (!same) {
    femu_ps_buf_t m;
    femu_ps_buf_init(&m);
    femu_ps_buf_str(&m, "The subscription's topic (");
    femu_ps_buf_slice(&m, ref.config->topic);
    femu_ps_buf_str(&m, ") is different from that of the snapshot (");
    femu_ps_buf_slice(&m, view.topic);
    femu_ps_buf_str(&m, "); they must match in order for Seek work. Note that if a topic is deleted and then re-created "
                        "with the same name, it is considered a distinct topic for these purposes.");
    return femu_ps_fail_buf(err, FEMU_PS_FAILED_PRECONDITION, &m);
  }
  return femu_ps_sub_seek_to_snapshot(ref.state, ref.config, ref.filter, capture, view.created_at_nanos, times, err);
}

#endif
