#include "femu_ps_parity.h"
#include "femu_ps_delivery.h"
#include "femu_ref.h"
#include "femu_ps_delivery_rules.h"
#include "femu_snapshot_bytes.h"
#include "femu_ps_numbers.h"
#include "femu_ps_registry_rules.h"

/* --- C-with-PAL kernels --- */

uint64_t femu_ps_splitmix_next_state(uint64_t state)
  _ensures(return == state + 11400714819323198485ULL)
{
  return state + 11400714819323198485ULL;
}

bool femu_ps_retention_fits(uint64_t entries, uint64_t retained, uint64_t count, uint64_t bytes)
  _ensures(return == (entries <= 100000ULL && count <= 100000ULL - entries && retained <= 1073741824ULL &&
                      bytes <= 1073741824ULL - retained))
{
  if (entries > 100000ULL) {
    return false;
  }
  if (count > 100000ULL - entries) {
    return false;
  }
  if (retained > 1073741824ULL) {
    return false;
  }
  return bytes <= 1073741824ULL - retained;
}

uint32_t femu_ps_index_capacity(uint32_t outstanding)
  _requires(outstanding <= 100000U)
  _ensures(return >= 8 && return <= 262144U)
  _ensures(return >= outstanding * 2U)
{
  uint32_t capacity = 8U;
  while (capacity < outstanding * 2U)
    _invariant(outstanding <= 100000U && (capacity == 8U || capacity == 16U || capacity == 32U || capacity == 64U || capacity == 128U || capacity == 256U || capacity == 512U || capacity == 1024U || capacity == 2048U || capacity == 4096U || capacity == 8192U || capacity == 16384U || capacity == 32768U || capacity == 65536U || capacity == 131072U || capacity == 262144U))
  {
    capacity = capacity * 2U;
  }
  return capacity;
}

_include_pulse(PsAckCompare,
  module U = FStar.UInt
  module U32 = FStar.UInt32

  let diff_step (d x y: U32.t) : Lemma
    (ensures (U32.v (U32.logor d (U32.logxor x y)) = 0 <==> (U32.v d = 0 /\ U32.v x = U32.v y))) =
    U.logor_ge #32 (U32.v d) (U32.v (U32.logxor x y));
    U.logor_commutative #32 (U32.v d) (U32.v (U32.logxor x y));
    U.logor_ge #32 (U32.v (U32.logxor x y)) (U32.v d);
    if U32.v x = U32.v y then (U.logxor_self #32 (U32.v x); U.logor_lemma_1 #32 (U32.v d))
    else U.logxor_neq_nonzero #32 (U32.v x) (U32.v y)
)

bool femu_ps_ct_equal(_array const uint8_t *a, _array const uint8_t *b, size_t len)
{
  uint32_t difference = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && a._length == len && b._length == len)
    _invariant((difference == 0) == _forall(size_t k, k < i ==> a[k] == b[k]))
    _decreases(len - i)
  {
    uint32_t x = (uint32_t)a[i];
    uint32_t y = (uint32_t)b[i];
    _ghost_stmt(PsAckCompare.diff_step $(difference) $(x) $(y));
    difference = difference | (x ^ y);
    i = i + 1U;
  }
  return difference == 0U;
}

/* --- C-with-PAL kernels: durations, push or pull, the broker's counters --- */

/* For the contracts: the clock leases are written in, a duration in nanoseconds, and when retention applies. */
#define FEMU_PS_DURATION_NANOS(d) FEMU_PS_SAT64(FEMU_PS_SECONDS_NANOS(d.seconds) + (_specint)d.nanos)

/* A duration in nanoseconds, saturating at both ends of int64. */
static int64_t duration_nanos(femu_ps_duration_t d)
  _ensures((_specint)return == FEMU_PS_SAT64(FEMU_PS_SECONDS_NANOS(d.seconds) + (_specint)d.nanos))
{
  return femu_ps_time_add(femu_ps_seconds_to_nanos(d.seconds), (int64_t)d.nanos);
}

/* The decisions below take a subscription's flags and durations, not the configuration: it holds pointers, and PAL
 * --portable cannot check the layout of a struct with pointer fields. The wrappers after them only read the fields. */

/* The clock a subscription's leases run on: the logical clock for push, the delivery clock for pull. */
static uint8_t femu_ps_lease_clock_of(bool push)
  _ensures(return == (push ? 0 : 1))
{
  return push ? FEMU_PS_CLOCK_LOGICAL : FEMU_PS_CLOCK_DELIVERY;
}

/* `redelivery_backoff` (subscription.rs:222): the retry policy's backoff, or without one the push minimum for a push
 * subscription and zero for a pull subscription. */
static int64_t femu_ps_redelivery_backoff_of(bool has_retry, bool push, int64_t push_minimum_nanos,
                                             femu_ps_duration_t minimum, femu_ps_duration_t maximum, uint32_t attempt)
  _ensures(!has_retry ==> return == (push ? push_minimum_nanos : 0))
  _ensures(has_retry ==> (_Bool)_inline_pulse(Int64.v $(return) == PsClock.retry
    (PsClock.duration_nanos (Int64.v $(minimum.seconds)) (Int32.v $(minimum.nanos)))
    (PsClock.duration_nanos (Int64.v $(maximum.seconds)) (Int32.v $(maximum.nanos)))
    (UInt32.v $(attempt))))
{
  if (!has_retry) return push ? push_minimum_nanos : 0;
  return femu_ps_retry_backoff(duration_nanos(minimum), duration_nanos(maximum), attempt);
}

/* The retention window that applies to a pull subscription without ordering: the duration when it is positive. */
static bool femu_ps_retention_window(bool ordering, bool push, bool has_retention, femu_ps_duration_t retention,
                                     _out int64_t *window)
  _ensures(return == (!ordering && !push && has_retention && FEMU_PS_DURATION_NANOS(retention) > 0))
  _ensures(return ==> (_specint)*window == FEMU_PS_DURATION_NANOS(retention))
{
  *window = 0;
  if (ordering || push || !has_retention) return false;
  *window = duration_nanos(retention);
  return *window > 0;
}

/* state.rs:284: the ack stream starts at the seed mixed with a fixed tag. */
static uint64_t femu_ps_ack_stream_seed(uint64_t seed)
  _ensures(return == (seed ^ FEMU_PS_ACK_STREAM_TAG))
{
  return seed ^ FEMU_PS_ACK_STREAM_TAG;
}

/* Whether a subscription pushes (it has an endpoint). */
static bool is_push(const femu_ps_subscription_config_t *config)
  _ensures(return == (config->push_endpoint.len != 0))
{
  return config->push_endpoint.len != 0U;
}

uint8_t femu_ps_sub_lease_clock(const femu_ps_subscription_config_t *config) {
  return femu_ps_lease_clock_of(is_push(config));
}

int64_t femu_ps_sub_redelivery_backoff(const femu_ps_subscription_config_t *config, uint32_t delivery_attempt,
                                       int64_t push_minimum_nanos) {
  return femu_ps_redelivery_backoff_of(config->has_retry_policy, is_push(config), push_minimum_nanos,
                                       config->retry_minimum_backoff, config->retry_maximum_backoff, delivery_attempt);
}

static bool retention_applies(const femu_ps_subscription_config_t *config, int64_t *window) {
  if (config->topic_retention.seconds > 0) {
    int64_t sub = duration_nanos(femu_ps_subscription_resolved_retention(config));
    *window = femu_ps_effective_window(sub, duration_nanos(config->topic_retention));
    return true;
  }
  return femu_ps_retention_window(config->enable_message_ordering, is_push(config), config->has_message_retention,
                                  config->message_retention, window);
}

void femu_ps_broker_init(femu_ps_broker_t *broker, uint64_t seed) {
  broker->seed = seed;
  broker->message_counter = 0U;
  broker->ack_rng = femu_ps_ack_stream_seed(seed);
  broker->push_minimum_nanos = 0;
}

void femu_ps_broker_reset(femu_ps_broker_t *broker) {
  broker->message_counter = 0U;
  broker->ack_rng = femu_ps_ack_stream_seed(broker->seed);
}

/* The rest of the file is visible to PAL too: functions with a contract here are proved in place. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_ps_dead_letter.h"
#include "femu_ps_flow_rules.h"
#include "femu_ps_grpc.h"
#include "femu_ps_pb_delivery.h"
#include "femu_ps_snapshot.h"
#include "femu_key_index.h"

/* --- Small helpers --- */

static bool slice_eq(femu_slice_t a, femu_slice_t b) {
  return a.len == b.len && (a.len == 0U || memcmp(a.ptr, b.ptr, a.len) == 0);
}

/* FNV-1a (64 bits) of `bytes[0..len)` from the standard offset basis. */
static uint64_t fnv1a(_array const uint8_t *bytes, size_t len)
  _requires(len <= bytes._length)
  _ensures((_Bool)_inline_pulse($(return) == KeyIndex.fnv (reveal val_bytes) 0 (SizeT.v $(len)) 14695981039346656037uL))
{
  return femu_key_index_hash(14695981039346656037ULL, bytes, len);
}

/* --- Messages --- */

static int attr_cmp(const void *a, const void *b) {
  const femu_ps_attr_t *x = a;
  const femu_ps_attr_t *y = b;
  size_t n = x->key.len < y->key.len ? x->key.len : y->key.len;
  int order = n == 0U ? 0 : memcmp(x->key.ptr, y->key.ptr, n);
  return femu_ps_order_of(order < 0 ? -1 : (order > 0 ? 1 : 0), x->key.len, y->key.len);
}

static femu_slice_t blob_put(uint8_t **cursor, femu_slice_t s) {
  uint8_t *at = *cursor;
  if (s.len > 0U) memcpy(at, s.ptr, s.len);
  *cursor = at + s.len;
  return femu_slice_from_bytes(at, s.len);
}

/* Outer reference-counted box keeping `femu_ps_stored_t` as a PAL `_plain` struct. */
typedef struct {
  femu_ref_t refs;
  femu_ps_stored_t stored;
} ps_stored_box_t;

static inline ps_stored_box_t *ps_stored_box(femu_ps_stored_t *stored) {
  return (ps_stored_box_t *)((uint8_t *)stored - offsetof(ps_stored_box_t, stored));
}

femu_ps_stored_t *femu_ps_stored_new(const femu_ps_message_t *message, femu_slice_t message_id,
                                     int64_t publish_nanos) {
  /* A validated message is at most 10 MB with at most 104 attributes after forwarding; the sums saturate all the same. */
  uint64_t bytes = scope_bytes_add(message->data.len, message->ordering_key.len);
  for (size_t i = 0U; i < message->attr_count; i++) {
    bytes = scope_bytes_add(bytes, scope_bytes_add(message->attrs[i].key.len, message->attrs[i].value.len));
  }
  size_t attrs_size = message->attr_count * sizeof(femu_ps_attr_t);
  /* Saturated sizes make the allocation fail instead of wrapping to a short block. */
  uint64_t total = scope_bytes_add(scope_bytes_add(sizeof(ps_stored_box_t), femu_ps_sat_mul(message->attr_count,
                                                                                            sizeof(femu_ps_attr_t))),
                                   scope_bytes_add(scope_bytes_add(message_id.len, bytes), 1U));
  if (total > (uint64_t)SIZE_MAX) return NULL;
  ps_stored_box_t *box = femu_ps_alloc((size_t)total);
  if (box == NULL) return NULL;
  femu_ref_init(&box->refs, 1U);
  femu_ps_stored_t *stored = &box->stored;
  femu_ps_attr_t *attrs = (femu_ps_attr_t *)(void *)(box + 1);
  uint8_t *cursor = (uint8_t *)(box + 1) + attrs_size;
  stored->refs = 1U;
  stored->schema_attributes = false;
  stored->publish_nanos = publish_nanos;
  stored->bytes = (size_t)bytes;
  stored->message_id = blob_put(&cursor, message_id);
  stored->message.data = blob_put(&cursor, message->data);
  stored->message.ordering_key = blob_put(&cursor, message->ordering_key);
  for (size_t i = 0U; i < message->attr_count; i++) {
    attrs[i].key = blob_put(&cursor, message->attrs[i].key);
    attrs[i].value = blob_put(&cursor, message->attrs[i].value);
  }
  if (message->attr_count > 1U) qsort(attrs, message->attr_count, sizeof(attrs[0]), attr_cmp);
  stored->message.attrs = message->attr_count > 0U ? attrs : NULL;
  stored->message.attr_count = message->attr_count;
  stored->message.reference_wire_slack = message->reference_wire_slack;
  return stored;
}

femu_ps_stored_t *femu_ps_stored_retain(femu_ps_stored_t *stored) {
  femu_ref_retain(&ps_stored_box(stored)->refs);
  return stored;
}

void femu_ps_stored_release(femu_ps_stored_t *stored) {
  if (stored == NULL) return;
  ps_stored_box_t *box = ps_stored_box(stored);
  if (femu_ref_release(&box->refs)) free(box);
}

size_t femu_ps_stored_refs(const femu_ps_stored_t *stored) {
  if (stored == NULL) return 0U;
  const ps_stored_box_t *box = (const ps_stored_box_t *)((const uint8_t *)stored - offsetof(ps_stored_box_t, stored));
  return femu_ref_load_relaxed(&box->refs);
}

void femu_ps_message_id(uint64_t counter, char out[FEMU_PS_MESSAGE_ID_LEN + 1U]) {
  snprintf(out, FEMU_PS_MESSAGE_ID_LEN + 1U, "%llu", (unsigned long long)(22250000000000000ULL + femu_ps_message_id_mix(counter)));
}

/* --- The broker-wide counters --- */




void femu_ps_broker_next_ack_id(femu_ps_broker_t *broker, char out[FEMU_PS_ACK_ID_LEN + 1U]) {
  /* SplitMix64 (determinism.rs:65). */
  broker->ack_rng = femu_ps_splitmix_next_state(broker->ack_rng);
  uint64_t z = broker->ack_rng;
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  z ^= z >> 31;
  snprintf(out, FEMU_PS_ACK_ID_LEN + 1U, "ack-%016llx", (unsigned long long)z);
}

/* --- One subscription's delivery state --- */

enum { ST_AVAILABLE = 0, ST_OUTSTANDING = 1, ST_ACKED = 2, ST_FORWARD_PENDING = 3 };

typedef _plain struct {
  femu_ps_stored_t *stored;
  femu_ps_stamp_t stamp; /* available: when it can be delivered; outstanding: the lease deadline */
  uint32_t attempt;      /* how many times the message was handed to a subscriber */
  uint8_t state;
  uint8_t ack_len;
  bool topic_only; /* Rebuild from the current topic window on every time seek. */
  bool exempt; /* restored by a snapshot seek: never expires with the subscription's retention (subscription.rs:357) */
  uint8_t ack_id[FEMU_PS_ACK_ID_LEN]; /* zero-padded; meaningful while outstanding */
} entry_t;

struct _plain femu_ps_sub_state {
  entry_t *entries;
  size_t count;
  size_t cap;
  size_t first_unacked; /* every entry before it is acknowledged */
  uint32_t *index;      /* open addressing over the outstanding ack ids: entry index + 1, 0 for an empty slot */
  uint32_t index_cap;   /* a power of two, or 0 before the first lease */
  size_t outstanding;
  bool has_uniform; /* every outstanding lease is known to share `uniform` (may be stale when none is left) */
  femu_ps_stamp_t uniform;
  bool may_have_pending; /* no pending transfer exists while this is false */
  uint64_t retained_bytes;
  int64_t push_minimum;
};

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
static bool g_recycle = false;
static femu_ps_sub_state_t *g_recycled = NULL;

void femu_ps_sub_debug_recycle(bool on) {
  g_recycle = on;
  if (!on) {
    free(g_recycled);
    g_recycled = NULL;
  }
}
#endif

femu_ps_sub_state_t *femu_ps_sub_state_new(void) {
  femu_ps_sub_state_t *state = femu_ps_alloc(sizeof(*state));
#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
  if (state != NULL && g_recycled != NULL) {
    free(state);
    state = g_recycled;
    g_recycled = NULL;
  }
#endif
  if (state != NULL) memset(state, 0, sizeof(*state));
  return state;
}

void femu_ps_sub_state_free(femu_ps_sub_state_t *state) {
  if (state == NULL) return;
  for (size_t i = 0U; i < state->count; i++) femu_ps_stored_release(state->entries[i].stored);
  free(state->entries);
  free(state->index);
#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
  if (g_recycle && g_recycled == NULL) {
    g_recycled = state;
    return;
  }
#endif
  free(state);
}

femu_ps_sub_state_t *femu_ps_sub_state_clone(const femu_ps_sub_state_t *source, femu_ps_error_t *err) {
  femu_ps_sub_state_t *copy = femu_ps_sub_state_new();
  if (copy == NULL) goto out_of_memory;

  /* Only initialized entries are needed. Keep the index layout because its slots refer to unchanged log positions. */
  const size_t entry_bytes = source->count * sizeof(*source->entries);
  const size_t index_bytes = (size_t)source->index_cap * sizeof(*source->index);
  if (entry_bytes != 0U) {
    copy->entries = femu_ps_alloc(entry_bytes);
    if (copy->entries == NULL) goto out_of_memory;
  }
  if (index_bytes != 0U) {
    copy->index = femu_ps_alloc(index_bytes);
    if (copy->index == NULL) goto out_of_memory;
  }

  /* Until every allocation succeeds, count is zero and the partial copy owns no message references. */
  entry_t *entries = copy->entries;
  uint32_t *index = copy->index;
  *copy = *source;
  copy->entries = entries;
  copy->cap = source->count;
  copy->index = index;
  for (size_t i = 0U; i < copy->count; i++) {
    entries[i] = source->entries[i];
    femu_ps_stored_retain(entries[i].stored);
  }
  for (uint32_t i = 0U; i < copy->index_cap; i++) index[i] = source->index[i];
  return copy;

out_of_memory:
  femu_ps_sub_state_free(copy);
  femu_ps_fail_oom(err);
  return NULL;
}

void femu_ps_sub_set_push_minimum(femu_ps_sub_state_t *state, int64_t nanos) { state->push_minimum = nanos; }

int64_t femu_ps_sub_push_minimum(const femu_ps_sub_state_t *state) { return state->push_minimum; }




/* A stamp `after` from now on the subscription's lease clock. */
/* A lease of `after` nanoseconds from now on the subscription's lease clock (see femu_ps_lease_clock_of). */
static femu_ps_stamp_t femu_ps_lease_stamp_of(bool push, femu_ps_times_t times, int64_t after)
  _ensures(return.clock == (push ? 0 : 1))
  _ensures((_specint)return.at == FEMU_PS_SAT64((_specint)FEMU_PS_AT(times, (push ? 0 : 1)) + (_specint)after))
{
  return femu_ps_stamp_after(times, femu_ps_lease_clock_of(push), after);
}

static femu_ps_stamp_t lease_stamp(const femu_ps_subscription_config_t *config, femu_ps_times_t times, int64_t after) {
  return femu_ps_lease_stamp_of(is_push(config), times, after);
}

/* --- The ack-id index --- */

typedef struct {
  uint8_t bytes[FEMU_PS_ACK_ID_LEN];
  uint8_t len;
} ack_key_t;

/* False when `ack_id` is longer than any id the broker issues. */
static bool ack_key(femu_slice_t ack_id, ack_key_t *out) {
  _Static_assert(FEMU_PS_ACK_ID_LEN == 20U, "the length in femu_ps_ack_id_fits");
  if (!femu_ps_ack_id_fits(ack_id.len)) return false;
  memset(out->bytes, 0, sizeof(out->bytes));
  if (ack_id.len > 0U) memcpy(out->bytes, ack_id.ptr, ack_id.len);
  out->len = (uint8_t)ack_id.len;
  return true;
}

/* The index is correct for any hash of the id bytes (verification/cbmc/verify_ps_delivery.c proves it with an
 * arbitrary one); the hash only decides how long the probe runs are. */
#ifndef FEMU_PS_ACK_HASH
#define FEMU_PS_ACK_HASH(bytes) fnv1a((bytes), FEMU_PS_ACK_ID_LEN)
#endif

static uint32_t ack_slot(const femu_ps_sub_state_t *state, _array const uint8_t *bytes)
  _requires(state->index_cap > 0 && bytes._length >= FEMU_PS_ACK_ID_LEN)
  _ensures(return < state->index_cap)
  _ensures(state->index_cap > 0 ==> (_Bool)_inline_pulse(UInt32.v $(return) == UInt64.v (FStar.UInt64.logand
             (KeyIndex.fnv (reveal val_bytes) 0 20 14695981039346656037uL)
             (FStar.UInt64.uint_to_t (UInt32.v $(state->index_cap) - 1)))))
{
  return (uint32_t)femu_ps_home_slot(FEMU_PS_ACK_HASH(bytes), (uint64_t)(state->index_cap - 1U));
}

/* The slot holding `key`, or `index_cap` when it names no outstanding lease. The final comparison with a stored id
 * reads every byte of both whatever the outcome. */
static uint32_t index_find(const femu_ps_sub_state_t *state, const ack_key_t *key) {
  if (!femu_ps_index_searchable(state->outstanding, state->index_cap)) return state->index_cap;
  for (uint32_t slot = ack_slot(state, key->bytes);; slot = (uint32_t)femu_ps_next_slot(slot, state->index_cap)) {
    uint32_t held = state->index[slot];
    if (held == 0U) return state->index_cap;
    const entry_t *entry = &state->entries[held - 1U];
    bool same_bytes = femu_ps_ct_equal(entry->ack_id, key->bytes, FEMU_PS_ACK_ID_LEN);
    bool same_len = entry->ack_len == key->len;
    if (same_bytes & same_len) return slot;
  }
}

static void index_insert(femu_ps_sub_state_t *state, uint32_t entry_index) {
  uint32_t slot = ack_slot(state, state->entries[entry_index].ack_id);
  while (state->index[slot] != 0U) slot = (uint32_t)femu_ps_next_slot(slot, state->index_cap);
  state->index[slot] = entry_index + 1U;
}

/* Empties `slot` and moves the entries of its probe run back so that every one stays reachable. */
static void index_remove_slot(femu_ps_sub_state_t *state, uint32_t slot) {
  uint32_t cap = state->index_cap;
  uint32_t hole = slot;
  for (uint32_t next = (uint32_t)femu_ps_next_slot(hole, cap); state->index[next] != 0U;
       next = (uint32_t)femu_ps_next_slot(next, cap)) {
    uint32_t home = ack_slot(state, state->entries[state->index[next] - 1U].ack_id);
    /* `next` may fill the hole unless its home lies cyclically after the hole and at or before `next`. */
    if (!femu_ps_probe_stays(hole, next, home)) {
      state->index[hole] = state->index[next];
      hole = next;
    }
  }
  state->index[hole] = 0U;
}

/* Makes the index large enough for `leases` outstanding leases. Changes nothing a caller can observe. */
static bool index_reserve(femu_ps_sub_state_t *state, size_t leases) {
  _Static_assert(FEMU_PS_MAX_RETAINED_PER_SUB == 100000U, "the bound in femu_ps_lease_bound");
  uint32_t wanted = femu_ps_index_capacity(femu_ps_lease_bound(leases));
  if (wanted <= state->index_cap) return true;
  uint32_t *fresh = femu_ps_alloc((size_t)wanted * sizeof(uint32_t));
  if (fresh == NULL) return false;
  memset(fresh, 0, (size_t)wanted * sizeof(uint32_t));
  free(state->index);
  state->index = fresh;
  state->index_cap = wanted;
  for (size_t i = state->first_unacked; i < state->count; i++) {
    if (state->entries[i].state == ST_OUTSTANDING) index_insert(state, (uint32_t)i);
  }
  return true;
}

/* The entry `ack_id` leases, or `count` when it names no outstanding lease of this subscription. */
static size_t lease_find(const femu_ps_sub_state_t *state, femu_slice_t ack_id, uint32_t *slot) {
  ack_key_t key;
  if (!ack_key(ack_id, &key)) return state->count;
  uint32_t found = index_find(state, &key);
  if (found == state->index_cap) return state->count;
  *slot = found;
  return (size_t)state->index[found] - 1U;
}

/* Ends the lease in `slot`: the ack id is dead from here on. */
static void lease_drop(femu_ps_sub_state_t *state, uint32_t slot) {
  index_remove_slot(state, slot);
  state->outstanding--;
}

bool femu_ps_sub_is_outstanding(const femu_ps_sub_state_t *state, femu_slice_t ack_id) {
  uint32_t slot = 0U;
  return lease_find(state, ack_id, &slot) != state->count;
}

/* --- The log --- */

static void advance_first_unacked(femu_ps_sub_state_t *state) {
  while (state->first_unacked < state->count && state->entries[state->first_unacked].state == ST_ACKED) {
    state->first_unacked++;
  }
}

/* `reclaim_acked_entries` and `rebuild_indexes` (subscription.rs:537-572). Never allocates: the index only shrinks. */
static void reclaim_acked_entries(femu_ps_sub_state_t *state) {
  size_t kept = 0U;
  uint64_t bytes = 0U;
  for (size_t i = 0U; i < state->count; i++) {
    entry_t *entry = &state->entries[i];
    if (!femu_ps_entry_unacked(entry->state)) {
      femu_ps_stored_release(entry->stored);
    } else {
      bytes += entry->stored->bytes;
      state->entries[kept++] = *entry;
    }
  }
  state->count = kept;
  state->first_unacked = 0U;
  state->retained_bytes = bytes;
  state->has_uniform = false;
  state->may_have_pending = false;
  if (state->index_cap != 0U) memset(state->index, 0, (size_t)state->index_cap * sizeof(uint32_t));
  for (size_t i = 0U; i < kept; i++) {
    if (femu_ps_entry_outstanding(state->entries[i].state)) index_insert(state, (uint32_t)i);
    if (femu_ps_forward_of(state->entries[i].state, true)) state->may_have_pending = true;
  }
}

static bool has_acked(const femu_ps_sub_state_t *state) {
  if (state->first_unacked > 0U) return true;
  for (size_t i = 0U; i < state->count; i++) {
    if (state->entries[i].state == ST_ACKED) return true;
  }
  return false;
}

static void fail_named(femu_ps_error_t *err, femu_slice_t name, const char *suffix) {
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, "subscription ");
  femu_ps_buf_slice(&m, name);
  femu_ps_buf_str(&m, suffix);
  femu_ps_fail_buf(err, FEMU_PS_RESOURCE_EXHAUSTED, &m);
}

bool femu_ps_sub_ensure_enqueue_capacity(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                         femu_ps_stored_t *const *batch, size_t count, const femu_ps_filter_t *filter,
                                         femu_ps_error_t *err) {
  uint64_t more = 0U;
  uint64_t more_bytes = 0U;
  for (size_t i = 0U; i < count; i++) {
    const femu_ps_stored_t *stored = batch[i];
    if (filter != NULL && !femu_ps_filter_matches(filter, stored->message.attrs, stored->message.attr_count)) continue;
    more++;
    more_bytes += stored->bytes;
  }
  if (femu_ps_retention_fits(state->count, state->retained_bytes, more, more_bytes)) return true;
  uint64_t acked = 0U;
  uint64_t acked_bytes = 0U;
  for (size_t i = 0U; i < state->count; i++) {
    if (state->entries[i].state != ST_ACKED) continue;
    acked++;
    acked_bytes += state->entries[i].stored->bytes;
  }
  uint64_t live_bytes = femu_ps_retained_rest(state->retained_bytes, acked_bytes);
  if (femu_ps_room(false, femu_ps_retention_fits(state->count - acked, live_bytes, more, more_bytes)) !=
      FEMU_PS_ROOM_REFUSE) {
    return true;
  }
  fail_named(err, config->name, " cannot retain the complete publish batch");
  return false;
}

bool femu_ps_sub_reserve(femu_ps_sub_state_t *state, size_t extra, femu_ps_error_t *err) {
  if (femu_ps_entries_fit(state->count, state->cap, extra)) return true;
  if (!femu_ps_entries_countable(state->count, extra, SIZE_MAX / sizeof(entry_t))) return femu_ps_fail_oom(err);
  size_t wanted = state->count + extra;
  size_t cap = state->cap < 8U ? 8U : state->cap;
  while (cap < wanted) cap = (size_t)femu_ps_entries_step(cap, wanted, SIZE_MAX / (2U * sizeof(entry_t)));
  entry_t *grown = femu_ps_realloc(state->entries, cap * sizeof(entry_t));
  if (grown == NULL) return femu_ps_fail_oom(err);
  state->entries = grown;
  state->cap = cap;
  return true;
}

bool femu_ps_sub_enqueue(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                         femu_ps_stored_t *stored, femu_ps_times_t times, femu_ps_error_t *err) {
  /* Room for the entry first: nothing below can fail for lack of memory. */
  if (!femu_ps_sub_reserve(state, 1U, err)) return false;
  /* has_acked scans the log, so it runs only when the message does not fit. */
  bool fits = femu_ps_retention_fits(state->count, state->retained_bytes, 1U, stored->bytes);
  if (femu_ps_enqueue_reclaims(fits, !fits && has_acked(state))) {
    /* A backlog of live messages cannot be dropped; the acknowledged ones can. */
    reclaim_acked_entries(state);
  }
  switch (femu_ps_enqueue_check(state->count,
                                femu_ps_retention_fits(state->count, state->retained_bytes, 1U, stored->bytes))) {
    case FEMU_PS_ENQUEUE_COUNT:
      fail_named(err, config->name, " retains the maximum of 100000 messages");
      return false;
    case FEMU_PS_ENQUEUE_BYTES:
      fail_named(err, config->name, " retains the maximum of 1073741824 message bytes");
      return false;
    default:
      break;
  }
  entry_t *entry = &state->entries[state->count++];
  memset(entry, 0, sizeof(*entry));
  entry->stored = femu_ps_stored_retain(stored);
  entry->stamp = femu_ps_stamp_now(times);
  entry->state = ST_AVAILABLE;
  state->retained_bytes += stored->bytes;
  return true;
}

/* --- Queries --- */

bool femu_ps_sub_has_pending(const femu_ps_sub_state_t *state, femu_ps_times_t times) {
  for (size_t i = state->first_unacked; i < state->count; i++) {
    const entry_t *entry = &state->entries[i];
    if (femu_ps_entry_pending(entry->state, femu_ps_stamp_due(entry->stamp, times))) return true;
  }
  return false;
}

/* A set of ordering keys with two marks each, sized for every entry a pull can look at. */
enum { KEY_BLOCKED = 1, KEY_EMITTED = 2 };

typedef struct {
  femu_slice_t key;
  uint8_t marks; /* 0: an empty slot */
} key_slot_t;

typedef struct {
  key_slot_t *slots;
  size_t cap; /* a power of two, more than twice the keys */
} key_set_t;

static bool key_set_init(key_set_t *set, size_t keys) {
  set->slots = NULL;
  set->cap = 0U;
  /* A log holds at most FEMU_PS_MAX_RETAINED_PER_SUB entries; more keys are refused like a failed allocation. */
  if (keys > FEMU_PS_MAX_RETAINED_PER_SUB) return false;
  size_t cap = (size_t)femu_ps_key_set_capacity(keys);
  set->slots = femu_ps_alloc(cap * sizeof(key_slot_t));
  set->cap = cap;
  if (set->slots == NULL) return false;
  memset(set->slots, 0, cap * sizeof(key_slot_t));
  return true;
}

static key_slot_t *key_set_slot(key_set_t *set, femu_slice_t key) {
  size_t slot = (size_t)femu_ps_home_slot(fnv1a(key.ptr, key.len), set->cap - 1U);
  while (set->slots[slot].marks != 0U && !slice_eq(set->slots[slot].key, key)) {
    slot = (size_t)femu_ps_next_slot(slot, set->cap);
  }
  return &set->slots[slot];
}

static bool key_set_has(key_set_t *set, femu_slice_t key, uint8_t mark) {
  return (key_set_slot(set, key)->marks & mark) != 0U;
}

static void key_set_add(key_set_t *set, femu_slice_t key, uint8_t mark) {
  key_slot_t *slot = key_set_slot(set, key);
  slot->key = key;
  slot->marks |= mark;
}

/* Whether an unacknowledged entry before `index` carries the ordering key of the entry at `index`. */
static bool has_earlier_of_key(const femu_ps_sub_state_t *state, size_t index) {
  femu_slice_t key = state->entries[index].stored->message.ordering_key;
  for (size_t i = state->first_unacked; i < index; i++) {
    if (femu_ps_same_key_unacked(state->entries[i].state,
                                 slice_eq(state->entries[i].stored->message.ordering_key, key))) {
      return true;
    }
  }
  return false;
}

bool femu_ps_sub_next_available_at(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                   int64_t *at) {
  bool ordered = config->enable_message_ordering;
  key_set_t seen = {NULL, 0U};
  /* Without memory for the set of keys the same answer comes from comparing each entry with those before it. */
  bool have_set = ordered && state->count > state->first_unacked && key_set_init(&seen, state->count - state->first_unacked);
  bool found = false;
  int64_t earliest = 0;
  for (size_t i = state->first_unacked; i < state->count; i++) {
    const entry_t *entry = &state->entries[i];
    if (entry->state == ST_ACKED) continue;
    femu_slice_t key = entry->stored->message.ordering_key;
    if (femu_ps_keyed(ordered, key.len)) {
      /* Only the first unacknowledged message of a key counts. */
      if (have_set) {
        if (key_set_has(&seen, key, KEY_BLOCKED)) continue;
        key_set_add(&seen, key, KEY_BLOCKED);
      } else if (has_earlier_of_key(state, i)) {
        continue;
      }
    }
    if (entry->state != ST_AVAILABLE) continue;
    earliest = femu_ps_earlier_deadline(found, earliest, entry->stamp.at);
    found = true;
  }
  free(seen.slots);
  if (found) *at = earliest;
  return found;
}

static bool scan_next_deadline(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                               femu_ps_times_t times, int64_t *at) {
  uint8_t clock = femu_ps_sub_lease_clock(config);
  bool found = false;
  int64_t earliest = 0;
  for (size_t i = state->first_unacked; i < state->count; i++) {
    const entry_t *entry = &state->entries[i];
    if (!femu_ps_entry_stamped(entry->state)) continue;
    if (femu_ps_stamp_due(entry->stamp, times)) continue;
    earliest = femu_ps_earlier_deadline(found, earliest, femu_ps_stamp_on(entry->stamp, times, clock));
    found = true;
  }
  if (found) *at = earliest;
  return found;
}

bool femu_ps_sub_next_pull_deadline(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                    femu_ps_times_t times, int64_t *at) {
  /* When every unacknowledged entry is an outstanding lease there is no retry time next to their shared deadline. */
  if (femu_ps_all_leased(state->outstanding, state->count, state->first_unacked, state->has_uniform)) {
    if (femu_ps_stamp_due(state->uniform, times)) return false;
    *at = femu_ps_stamp_on(state->uniform, times, femu_ps_sub_lease_clock(config));
    return true;
  }
  return scan_next_deadline(state, config, times, at);
}

size_t femu_ps_sub_outstanding_count(const femu_ps_sub_state_t *state) { return state->outstanding; }

size_t femu_ps_sub_entry_count(const femu_ps_sub_state_t *state) { return state->count; }

femu_ps_stored_t *femu_ps_sub_message_at(const femu_ps_sub_state_t *state, size_t index) {
  return state->entries[index].stored;
}

uint64_t femu_ps_sub_retained_bytes(const femu_ps_sub_state_t *state) { return state->retained_bytes; }

size_t femu_ps_sub_pending_forward_count(const femu_ps_sub_state_t *state) {
  if (!state->may_have_pending) return 0U;
  size_t pending = 0U;
  for (size_t i = state->first_unacked; i < state->count; i++) {
    if (state->entries[i].state == ST_FORWARD_PENDING) pending++;
  }
  return pending;
}

void femu_ps_sub_retention_accounting(const femu_ps_sub_state_t *state, size_t *unacked, uint64_t *unacked_bytes,
                                      uint64_t *acked_bytes) {
  size_t live = 0U;
  uint64_t live_bytes = 0U;
  uint64_t done_bytes = 0U;
  for (size_t i = 0U; i < state->count; i++) {
    uint64_t bytes = state->entries[i].stored->message.data.len;
    if (!femu_ps_entry_unacked(state->entries[i].state)) {
      done_bytes += bytes;
    } else {
      live++;
      live_bytes += bytes;
    }
  }
  if (unacked != NULL) *unacked = live;
  if (unacked_bytes != NULL) *unacked_bytes = live_bytes;
  if (acked_bytes != NULL) *acked_bytes = done_bytes;
}

bool femu_ps_sub_oldest_unacked_publish_time(const femu_ps_sub_state_t *state, int64_t *publish_nanos) {
  bool found = false;
  int64_t oldest = 0;
  for (size_t i = state->first_unacked; i < state->count; i++) {
    if (state->entries[i].state == ST_ACKED) continue;
    oldest = femu_ps_earlier_deadline(found, oldest, state->entries[i].stored->publish_nanos);
    found = true;
  }
  if (found) *publish_nanos = oldest;
  return found;
}

/* --- Expiry --- */

/* A topic window also applies to ordered and push subscriptions. Snapshot exemptions survive time seeks. */

static bool is_retention_expired(const femu_ps_subscription_config_t *config, const entry_t *entry, int64_t now) {
  if (entry->exempt) return false;
  int64_t window = 0;
  if (!retention_applies(config, &window)) return false;
  return femu_ps_retention_lapsed(now, entry->stored->publish_nanos, window);
}

/* `expire_retained_available` (subscription.rs:837). */
static void expire_retained_available(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                      int64_t now) {
  int64_t window = 0;
  if (!retention_applies(config, &window)) return;
  bool any = false;
  for (size_t i = state->first_unacked; i < state->count; i++) {
    entry_t *entry = &state->entries[i];
    if (femu_ps_retention_drops(entry->exempt, entry->state,
                                femu_ps_retention_lapsed(now, entry->stored->publish_nanos, window))) {
      entry->state = ST_ACKED;
      any = true;
    }
  }
  if (any) advance_first_unacked(state);
}

/* The end of a lease that was not acknowledged: dropped when its retention window passed, otherwise available again
 * after the backoff of its delivery attempt. Returns whether the entry became acknowledged. */
static bool lease_requeue(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, entry_t *entry,
                          femu_ps_times_t times) {
  if (is_retention_expired(config, entry, times.logical)) {
    entry->state = ST_ACKED;
    return true;
  }
  int64_t backoff = femu_ps_sub_redelivery_backoff(config, entry->attempt, state->push_minimum);
  entry->state = ST_AVAILABLE;
  entry->stamp = lease_stamp(config, times, backoff);
  return false;
}

void femu_ps_sub_expire_deadlines(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                  femu_ps_times_t times) {
  /* While every lease shares a deadline that is still ahead, none has lapsed. */
  if (femu_ps_leases_may_lapse(state->outstanding, state->has_uniform,
                               state->has_uniform && femu_ps_stamp_due(state->uniform, times))) {
    bool any = false;
    for (size_t i = state->first_unacked; i < state->count && state->outstanding != 0U; i++) {
      entry_t *entry = &state->entries[i];
      if (entry->state != ST_OUTSTANDING || !femu_ps_stamp_due(entry->stamp, times)) continue;
      uint32_t slot = 0U;
      size_t found = lease_find(state, femu_slice_from_bytes(entry->ack_id, entry->ack_len), &slot);
      if (found != state->count) lease_drop(state, slot);
      if (lease_requeue(state, config, entry, times)) any = true;
    }
    if (any) advance_first_unacked(state);
  }
  expire_retained_available(state, config, times.logical);
}

/* --- Pull --- */

void femu_ps_pull_result_init(femu_ps_pull_result_t *result) { memset(result, 0, sizeof(*result)); }

void femu_ps_pull_result_free(femu_ps_pull_result_t *result) {
  for (size_t i = 0U; i < result->received_count; i++) femu_ps_stored_release(result->received[i].message);
  for (size_t i = 0U; i < result->dead_letter_count; i++) femu_ps_stored_release(result->dead_lettered[i]);
  free(result->received);
  free(result->dead_lettered);
  femu_ps_pull_result_init(result);
}

/* Whether an entry in `state` stamped `stamp` can be delivered at `times`: available and due. */
static bool femu_ps_entry_due(uint8_t state, femu_ps_stamp_t stamp, femu_ps_times_t times)
  _ensures(return == (state == 0 && stamp.at <= FEMU_PS_AT(times, stamp.clock)))
{
  return state == ST_AVAILABLE && femu_ps_stamp_due(stamp, times);
}

static bool entry_deliverable(const entry_t *entry, femu_ps_times_t times)
  _ensures(return == (entry->state == 0 && entry->stamp.at <= FEMU_PS_AT(times, entry->stamp.clock)))
{
  return femu_ps_entry_due(entry->state, entry->stamp, times);
}

bool femu_ps_sub_pull(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config, femu_ps_times_t times,
                      const femu_ps_pull_options_t *options, femu_ps_pull_result_t *result, femu_ps_error_t *err) {
  /* A transfer whose authority was revoked goes back to delivery. */
  if (femu_ps_pull_revokes(options->forwarding_authorized, state->may_have_pending)) {
    state->may_have_pending = false;
    for (size_t i = state->first_unacked; i < state->count; i++) {
      if (state->entries[i].state == ST_FORWARD_PENDING) {
        state->entries[i].state = ST_AVAILABLE;
        state->entries[i].stamp = femu_ps_stamp_now(times);
      }
    }
  }
  expire_retained_available(state, config, times.logical);
  size_t live = state->count - state->first_unacked;
  if (femu_ps_pull_empty(options->max, live)) return true;

  int64_t lease = options->has_ack_deadline ? options->ack_deadline_nanos
                                            : femu_ps_seconds_to_nanos((int64_t)config->ack_deadline_seconds);
  femu_ps_stamp_t deadline = lease_stamp(config, times, lease);
  bool has_limit = femu_ps_pull_has_limit(config->has_dead_letter_policy, options->forwarding_authorized);
  uint32_t limit = config->max_delivery_attempts;
  bool ordered = config->enable_message_ordering;
  bool push = is_push(config);

  /* Every allocation of the pull happens before its first change: the picks, the key marks, the results, the index. */
  bool ok = false;
  key_set_t keys = {NULL, 0U};
  femu_ps_stored_t **candidates = NULL;
  femu_ps_received_t *received = NULL;
  femu_ps_stored_t **dead = NULL;
  /* The selected entries fill `picks` from the front, the forwarded ones from the back. */
  uint32_t *picks = femu_ps_alloc(live * sizeof(uint32_t));
  if (picks == NULL) goto out_of_memory;
  if (ordered && !key_set_init(&keys, live)) goto out_of_memory;

  /* Strict unary Pull never mixes unkeyed and keyed messages on an ordered subscription, and returns the unkeyed
   * ones while any is deliverable. */
  bool unkeyed_only = false;
  if (ordered && options->separate_unkeyed) {
    for (size_t i = state->first_unacked; i < state->count && !unkeyed_only; i++) {
      const entry_t *entry = &state->entries[i];
      unkeyed_only = femu_ps_unkeyed_ready(entry->stored->message.ordering_key.len, entry_deliverable(entry, times),
                                           femu_ps_dead_letter_exhausted(has_limit, entry->attempt, limit));
    }
  }

  uint64_t encoded = 0U;
  size_t selected = 0U;
  size_t forwarded = 0U;
  for (size_t i = state->first_unacked; i < state->count && selected < options->max; i++) {
    const entry_t *entry = &state->entries[i];
    if (entry->state == ST_ACKED) continue;
    femu_slice_t key = entry->stored->message.ordering_key;
    bool keyed = femu_ps_keyed(ordered, key.len);
    /* Skipped keyed entries keep their state: no attempt, ack id or transfer. A message that used its whole attempt
     * budget is forwarded rather than delivered again; push and redelivery hold the successors of a key until the
     * emitted predecessor is acknowledged. */
    /* Each mark and the entry's readiness are looked up only where the action depends on them. */
    bool held_back = unkeyed_only && key.len != 0U;
    bool blocked = keyed && !held_back && key_set_has(&keys, key, KEY_BLOCKED);
    bool deliverable = !held_back && !blocked && entry_deliverable(entry, times);
    bool exhausted = deliverable && femu_ps_dead_letter_exhausted(has_limit, entry->attempt, limit);
    bool emitted = keyed && exhausted && key_set_has(&keys, key, KEY_EMITTED);
    uint32_t action = femu_ps_pull_action(false, unkeyed_only, key.len, keyed, blocked, deliverable, exhausted, emitted,
                                          push, entry->attempt);
    if ((action & FEMU_PS_PULL_BLOCK) != 0U) key_set_add(&keys, key, KEY_BLOCKED);
    if ((action & FEMU_PS_PULL_EMIT) != 0U) key_set_add(&keys, key, KEY_EMITTED);
    if ((action & FEMU_PS_PULL_FORWARD) != 0U) picks[live - 1U - forwarded++] = (uint32_t)i;
    if ((action & FEMU_PS_PULL_SELECT) == 0U) continue;
    if (options->grpc) {
      /* Repeated fields concatenate. Count subscription properties once and use a fixed-width broker id
       * without advancing the ack sequence or leasing the first message of the next response. */
      femu_arena_t scratch;
      if (!femu_arena_init(&scratch, 4096U)) goto out_of_memory;
      femu_ps_pb_received_t r = {.ack_id = femu_slice_from_cstr("ack-0000000000000000"),
                                 .message = &entry->stored->message, .message_id = entry->stored->message_id,
                                 .publish_time_nanos = entry->stored->publish_nanos,
                                 .delivery_attempt = femu_ps_attempt_next(entry->attempt)};
      femu_ps_pb_msg_t *part = femu_ps_pb_streaming_pull_response_new(
          &scratch, &r, 1U, config->has_dead_letter_policy, options->grpc_strict,
          selected == 0U && options->grpc_properties, options->grpc_ordered);
      if (part == NULL) {
        femu_arena_destroy(&scratch);
        goto out_of_memory;
      }
      femu_ps_pb_normalize(part);
      uint64_t bytes = femu_ps_pb_encoded_len(part);
      femu_arena_destroy(&scratch);
      if (!femu_ps_response_fits(encoded, bytes, FEMU_PS_GRPC_MAX_MESSAGE_BYTES)) {
        if (selected == 0U) picks[selected++] = (uint32_t)i; /* preserve codec error for an oversized singleton */
        break;
      }
      encoded += bytes;
    }
    picks[selected++] = (uint32_t)i;
  }

  if (selected > 0U) {
    candidates = femu_ps_alloc(selected * sizeof(*candidates));
    received = femu_ps_alloc(selected * sizeof(*received));
    if (candidates == NULL || received == NULL) goto out_of_memory;
    if (!index_reserve(state, state->outstanding + selected)) goto out_of_memory;
    for (size_t k = 0U; k < selected; k++) candidates[k] = state->entries[picks[k]].stored;
    /* A refused admission is a stutter step: no lease, no ack id, no attempt, no transfer. */
    if (options->admit != NULL && !options->admit(options->admit_ctx, candidates, selected)) {
      ok = true;
      goto done;
    }
  }
  if (forwarded > 0U) {
    dead = femu_ps_alloc(forwarded * sizeof(*dead));
    if (dead == NULL) goto out_of_memory;
  }

  /* The commit: nothing below allocates. */
  for (size_t k = 0U; k < forwarded; k++) {
    entry_t *entry = &state->entries[picks[live - 1U - k]];
    entry->state = ST_FORWARD_PENDING;
    dead[k] = femu_ps_stored_retain(entry->stored);
    state->may_have_pending = true;
  }
  switch (femu_ps_uniform_next(selected > 0U, state->outstanding == 0U, state->has_uniform,
                               state->has_uniform && femu_ps_stamp_eq(state->uniform, deadline))) {
    case FEMU_PS_UNIFORM_SET:
      state->has_uniform = true;
      state->uniform = deadline;
      break;
    case FEMU_PS_UNIFORM_CLEAR:
      state->has_uniform = false;
      break;
    default:
      break;
  }
  for (size_t k = 0U; k < selected; k++) {
    entry_t *entry = &state->entries[picks[k]];
    char ack_id[FEMU_PS_ACK_ID_LEN];
    size_t ack_len = (size_t)femu_ps_ack_len_clamp(options->next_ack_id(options->ack_id_ctx, ack_id));
    memset(entry->ack_id, 0, sizeof(entry->ack_id));
    memcpy(entry->ack_id, ack_id, ack_len);
    entry->ack_len = (uint8_t)ack_len;
    entry->attempt = femu_ps_attempt_next(entry->attempt);
    entry->state = ST_OUTSTANDING;
    entry->stamp = deadline;
    index_insert(state, picks[k]);
    state->outstanding++;
    memcpy(received[k].ack_id, ack_id, ack_len);
    received[k].ack_id[ack_len] = '\0';
    received[k].ack_id_len = ack_len;
    received[k].message = femu_ps_stored_retain(entry->stored);
    received[k].delivery_attempt = entry->attempt;
  }
  advance_first_unacked(state);
  result->received = received;
  result->received_count = selected;
  result->dead_lettered = dead;
  result->dead_letter_count = forwarded;
  received = NULL;
  dead = NULL;
  ok = true;
  goto done;

out_of_memory:
  femu_ps_fail_oom(err);
done:
  free(picks);
  free(keys.slots);
  free(candidates);
  free(received);
  free(dead);
  return ok;
}

/* --- Acknowledge, deadline changes, transfers --- */

size_t femu_ps_sub_acknowledge(femu_ps_sub_state_t *state, const femu_slice_t *ack_ids, size_t count) {
  size_t acked = 0U;
  for (size_t i = 0U; i < count; i++) {
    uint32_t slot = 0U;
    size_t index = lease_find(state, ack_ids[i], &slot);
    if (index == state->count) continue;
    lease_drop(state, slot);
    state->entries[index].state = ST_ACKED;
    acked++;
  }
  advance_first_unacked(state);
  return acked;
}

void femu_ps_sub_modify_ack_deadline(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                     femu_slice_t ack_id, uint32_t seconds, femu_ps_times_t times) {
  uint32_t slot = 0U;
  size_t index = lease_find(state, ack_id, &slot);
  if (index == state->count) return;
  entry_t *entry = &state->entries[index];
  if (femu_ps_deadline_ends_lease(seconds)) {
    lease_drop(state, slot);
    if (lease_requeue(state, config, entry, times)) advance_first_unacked(state);
    return;
  }
  femu_ps_stamp_t extended = lease_stamp(config, times, femu_ps_seconds_to_nanos((int64_t)seconds));
  entry->stamp = extended;
  switch (femu_ps_uniform_next(true, state->outstanding == 1U, state->has_uniform,
                               state->has_uniform && femu_ps_stamp_eq(state->uniform, extended))) {
    case FEMU_PS_UNIFORM_SET:
      state->has_uniform = true;
      state->uniform = extended;
      break;
    case FEMU_PS_UNIFORM_CLEAR:
      state->has_uniform = false;
      break;
    default:
      break;
  }
}

bool femu_ps_sub_complete_forward(femu_ps_sub_state_t *state, femu_slice_t message_id) {
  for (size_t i = 0U; i < state->count; i++) {
    entry_t *entry = &state->entries[i];
    if (femu_ps_forward_of(entry->state, slice_eq(entry->stored->message_id, message_id))) {
      entry->state = ST_ACKED;
      advance_first_unacked(state);
      return true;
    }
  }
  return false;
}

bool femu_ps_sub_forwarding_attempt(const femu_ps_sub_state_t *state, const femu_ps_stored_t *message,
                                    uint32_t *attempt) {
  for (size_t i = state->first_unacked; i < state->count; i++) {
    const entry_t *entry = &state->entries[i];
    if (femu_ps_forward_of(entry->state, entry->stored == message)) {
      *attempt = entry->attempt;
      return true;
    }
  }
  return false;
}

void femu_ps_sub_resume_forward(femu_ps_sub_state_t *state, const femu_ps_stored_t *message, femu_ps_times_t times) {
  for (size_t i = 0U; i < state->count; i++) {
    entry_t *entry = &state->entries[i];
    if (femu_ps_forward_of(entry->state, entry->stored == message)) {
      entry->state = ST_AVAILABLE;
      entry->stamp = femu_ps_stamp_now(times);
    }
  }
}

size_t femu_ps_sub_pending_forwards(const femu_ps_sub_state_t *state, femu_ps_stored_t **out, size_t max) {
  if (!state->may_have_pending) return 0U;
  size_t pending = 0U;
  for (size_t i = state->first_unacked; i < state->count; i++) {
    if (!femu_ps_forward_of(state->entries[i].state, true)) continue;
    if (pending < max) out[pending] = state->entries[i].stored;
    pending++;
  }
  return pending;
}

void femu_ps_sub_convert_to_lease_clock(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                        femu_ps_times_t times) {
  uint8_t clock = femu_ps_sub_lease_clock(config);
  if (state->has_uniform) {
    state->uniform.at = femu_ps_stamp_on(state->uniform, times, clock);
    state->uniform.clock = clock;
  }
  for (size_t i = state->first_unacked; i < state->count; i++) {
    entry_t *entry = &state->entries[i];
    /* A due stamp stays due: its distance from now is kept. */
    if (femu_ps_entry_converts(entry->state, entry->stamp.clock, clock)) {
      entry->stamp.at = femu_ps_stamp_on(entry->stamp, times, clock);
      entry->stamp.clock = clock;
    }
  }
}

/* --- Snapshots and seek (PS-6) --- */

bool femu_ps_sub_capture(const femu_ps_sub_state_t *state, femu_ps_snap_capture_t *out) {
  femu_ps_snap_capture_init(out);
  if (!femu_ps_snap_capture_reserve(out, state->count)) return false;
  for (size_t i = 0U; i < state->count; i++) {
    femu_ps_snap_capture_push(out, state->entries[i].stored, state->entries[i].state != ST_ACKED);
  }
  return true;
}

/* `rebuild_indexes` (subscription.rs:537) after a seek, which leaves no lease and no reservation. Never allocates. */
static void rebuild_after_seek(femu_ps_sub_state_t *state) {
  uint64_t bytes = 0U;
  for (size_t i = 0U; i < state->count; i++) bytes += state->entries[i].stored->bytes;
  state->retained_bytes = bytes;
  state->first_unacked = 0U;
  advance_first_unacked(state);
  state->outstanding = 0U;
  if (state->index_cap != 0U) memset(state->index, 0, (size_t)state->index_cap * sizeof(uint32_t));
  state->has_uniform = false;
  state->may_have_pending = false;
}

/* The entry becomes deliverable now with a fresh attempt budget. */
static void replay_entry(entry_t *entry, femu_ps_times_t times)
  _ensures(entry->state == 0 && entry->stamp.at == times.logical && entry->stamp.clock == 0
           && entry->attempt == 0 && entry->stored == _old(entry->stored) && entry->exempt == _old(entry->exempt))
{
  entry->state = ST_AVAILABLE;
  entry->stamp = femu_ps_stamp_now(times);
  entry->attempt = 0U;
}

static bool admits(const femu_ps_filter_t *filter, const femu_ps_stored_t *stored) {
  return filter == NULL || femu_ps_filter_matches(filter, stored->message.attrs, stored->message.attr_count);
}

/* Whether a message the snapshot captured goes into this log: not here yet, and admitted by this subscription's
 * filter (every captured id is retained by the snapshot). */
static bool seek_missing(const femu_ps_id_table_t *existing, const femu_ps_filter_t *filter,
                         const femu_ps_stored_t *stored) {
  return femu_ps_id_table_find(existing, stored->message_id) == NULL && admits(filter, stored);
}

bool femu_ps_sub_seek_to_time(femu_ps_sub_state_t *state, int64_t time_nanos, femu_ps_times_t times,
                               const femu_ps_filter_t *filter, femu_ps_stored_t *const *history, size_t count,
                               femu_ps_error_t *err) {
  /* Stage the merge before touching leases. */
  femu_ps_id_table_t ids;
  femu_ps_id_table_init(&ids, false);
  if (count && !femu_ps_id_table_reserve(&ids, state->count + count)) return femu_ps_fail_oom(err);
  size_t kept = 0U;
  uint64_t bytes = 0U;
  for (size_t i = 0U; i < state->count; i++) {
    entry_t *entry = &state->entries[i];
    if (entry->topic_only) continue;
    if (count) (void)femu_ps_id_table_insert(&ids, entry->stored);
    kept++;
    bytes += entry->stored->bytes;
  }
  size_t missing = 0U;
  uint64_t added = 0U;
  for (size_t i = 0U; i < count; i++) {
    femu_ps_stored_t *m = history[i];
    if (!femu_ps_history_admits(m->publish_nanos, time_nanos, false) || !seek_missing(&ids, filter, m)) continue;
    femu_ps_id_table_insert(&ids, m)->value = i + 1U;
    missing++;
    added += m->bytes;
  }
  if (!femu_ps_retention_fits(kept, bytes, missing, added)) {
    femu_ps_id_table_free(&ids);
    return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "topic replay exceeds subscription retention bounds");
  }
  size_t total = kept + missing;
  size_t extra = total > state->count ? total - state->count : 0U;
  entry_t *scratch = missing ? femu_ps_alloc(total * sizeof(entry_t)) : NULL;
  if ((missing && !scratch) || !femu_ps_sub_reserve(state, extra, err)) {
    free(scratch);
    femu_ps_id_table_free(&ids);
    return femu_ps_fail_oom(err);
  }
  size_t put = 0U;
  for (size_t i = 0U; i < state->count; i++) {
    entry_t *entry = &state->entries[i];
    if (entry->topic_only) {
      femu_ps_stored_release(entry->stored);
      continue;
    }
    if (femu_ps_before_time(entry->stored->publish_nanos, time_nanos)) entry->state = ST_ACKED;
    else replay_entry(entry, times);
    state->entries[put++] = *entry;
  }
  for (size_t i = 0U; i < count; i++) {
    femu_ps_stored_t *m = history[i];
    const femu_ps_id_slot_t *slot = femu_ps_id_table_find(&ids, m->message_id);
    if (!slot || slot->value != i + 1U) continue;
    entry_t *entry = &state->entries[put++];
    *entry = (entry_t){.stored = femu_ps_stored_retain(m), .topic_only = true};
    replay_entry(entry, times);
  }
  femu_ps_id_table_free(&ids);
  /* Stable merge sort: either log can be out of order after a logical clock rewind.
   * History precedes ordinary entries on ties (including pre-subscription batches). */
  if (missing) {
    memcpy(scratch, state->entries + kept, missing * sizeof(entry_t));
    memcpy(scratch + missing, state->entries, kept * sizeof(entry_t));
    entry_t *src = scratch, *dst = state->entries;
    for (size_t width = 1; width < total; width *= 2) {
      for (size_t lo = 0; lo < total; lo += 2 * width) {
        size_t mid = lo + width < total ? lo + width : total;
        size_t hi = mid + width < total ? mid + width : total;
        size_t l = lo, r = mid;
        for (size_t k = lo; k < hi; k++) {
          bool left = r == hi || (l < mid && src[l].stored->publish_nanos <= src[r].stored->publish_nanos);
          dst[k] = left ? src[l++] : src[r++];
        }
      }
      entry_t *tmp = src;
      src = dst;
      dst = tmp;
    }
    if (src != state->entries) memcpy(state->entries, src, total * sizeof(entry_t));
    free(scratch);
  }
  state->count = total;
  rebuild_after_seek(state);
  return true;
}

bool femu_ps_sub_seek_to_snapshot(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                  const femu_ps_filter_t *filter, const femu_ps_snap_capture_t *capture,
                                  int64_t created_at_nanos, femu_ps_times_t times, femu_ps_error_t *err) {
  femu_ps_id_table_t existing;
  femu_ps_id_table_init(&existing, true);
  if (!femu_ps_id_table_reserve(&existing, state->count)) return femu_ps_fail_oom(err);
  for (size_t i = 0U; i < state->count; i++) (void)femu_ps_id_table_insert(&existing, state->entries[i].stored);
  size_t missing = 0U;
  uint64_t missing_bytes = 0U;
  for (size_t k = 0U; k < capture->count; k++) {
    if (!seek_missing(&existing, filter, capture->messages[k])) continue;
    missing++;
    missing_bytes += capture->messages[k]->bytes;
  }
  /* subscription.rs:1291-1328: the acknowledged entries may make room; the live ones and the restored ones must fit. */
  size_t acked = 0U;
  uint64_t acked_bytes = 0U;
  for (size_t i = 0U; i < state->count; i++) {
    if (state->entries[i].state != ST_ACKED) continue;
    femu_slice_t id = state->entries[i].stored->message_id;
    bool unacked = femu_ps_snap_capture_unacked(capture, id);
    if (femu_ps_seek_replays(unacked, !unacked && femu_ps_snap_capture_retained(capture, id),
                             state->entries[i].stored->publish_nanos, created_at_nanos)) {
      continue;
    }
    acked++;
    acked_bytes += state->entries[i].stored->bytes;
  }
  uint64_t live_bytes = femu_ps_retained_rest(state->retained_bytes, acked_bytes);
  uint32_t room = femu_ps_room(femu_ps_retention_fits(state->count, state->retained_bytes, missing, missing_bytes),
                               femu_ps_retention_fits(state->count - acked, live_bytes, missing, missing_bytes));
  bool reclaim = room == FEMU_PS_ROOM_RECLAIM;
  if (room == FEMU_PS_ROOM_REFUSE) {
    femu_ps_id_table_free(&existing);
    fail_named(err, config->name, " cannot restore the snapshot within its retention bounds");
    return false;
  }
  if (!femu_ps_sub_reserve(state, missing, err)) {
    femu_ps_id_table_free(&existing);
    return false;
  }
  /* Nothing below can fail. */
  if (reclaim) {
    for (size_t i = 0U; i < state->count; i++) {
      if (state->entries[i].state != ST_ACKED) continue;
      femu_slice_t id = state->entries[i].stored->message_id;
      bool unacked = femu_ps_snap_capture_unacked(capture, id);
      if (femu_ps_seek_replays(unacked, !unacked && femu_ps_snap_capture_retained(capture, id),
                               state->entries[i].stored->publish_nanos, created_at_nanos)) {
        state->entries[i].state = ST_AVAILABLE;
      }
    }
    reclaim_acked_entries(state);
  }
  size_t at = state->count;
  for (size_t i = 0U; i < state->count; i++) {
    const femu_ps_stored_t *stored = state->entries[i].stored;
    if (femu_ps_seek_after(femu_ps_snap_capture_retained(capture, stored->message_id), stored->publish_nanos,
                           created_at_nanos)) {
      at = i;
      break;
    }
  }
  if (missing > 0U) {
    memmove(&state->entries[at + missing], &state->entries[at], (state->count - at) * sizeof(entry_t));
    size_t put = at;
    for (size_t k = 0U; k < capture->count; k++) {
      femu_ps_stored_t *stored = capture->messages[k];
      if (!seek_missing(&existing, filter, stored)) continue;
      entry_t *entry = &state->entries[put++];
      memset(entry, 0, sizeof(*entry));
      entry->stored = femu_ps_stored_retain(stored);
      entry->exempt = true;
      replay_entry(entry, times);
    }
    state->count += missing;
  }
  femu_ps_id_table_free(&existing);
  for (size_t i = 0U; i < state->count; i++) {
    entry_t *entry = &state->entries[i];
    femu_slice_t id = entry->stored->message_id;
    bool unacked = femu_ps_snap_capture_unacked(capture, id);
    if (femu_ps_seek_replays(unacked, !unacked && femu_ps_snap_capture_retained(capture, id),
                             entry->stored->publish_nanos, created_at_nanos)) {
      replay_entry(entry, times);
      if (unacked) {
        entry->exempt = true;
        entry->topic_only = false;
      }
    } else {
      entry->state = ST_ACKED;
    }
  }
  rebuild_after_seek(state);
  return true;
}

/* --- Test hooks --- */

#ifdef FEMU_TEST_ALLOC_COUNTERS
void femu_ps_sub_debug_set_retained_bytes(femu_ps_sub_state_t *state, uint64_t bytes) { state->retained_bytes = bytes; }

bool femu_ps_sub_debug_scan_next_deadline(const femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                                          femu_ps_times_t times, int64_t *at) {
  return scan_next_deadline(state, config, times, at);
}

void femu_ps_sub_debug_fingerprint(const femu_ps_sub_state_t *state, femu_ps_buf_t *out) {
  char line[96];
  snprintf(line, sizeof(line), "n=%zu first=%zu out=%zu bytes=%llu|", state->count, state->first_unacked,
           state->outstanding, (unsigned long long)state->retained_bytes);
  femu_ps_buf_str(out, line);
  for (size_t i = 0U; i < state->count; i++) {
    const entry_t *entry = &state->entries[i];
    femu_ps_buf_slice(out, entry->stored->message_id);
    bool stamped = femu_ps_entry_stamped(entry->state);
    snprintf(line, sizeof(line), ":%u:%u:%lld@%u:%u:", (unsigned)entry->state, (unsigned)entry->attempt,
             (long long)(stamped ? entry->stamp.at : 0), (unsigned)(stamped ? entry->stamp.clock : 0U),
             (unsigned)entry->exempt);
    femu_ps_buf_str(out, line);
    if (entry->state == ST_OUTSTANDING) femu_ps_buf_bytes(out, entry->ack_id, entry->ack_len);
    femu_ps_buf_str(out, "|");
  }
}
#endif
