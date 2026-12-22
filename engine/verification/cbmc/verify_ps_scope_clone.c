/* Bounded ownership and allocation-failure check for the production subscription delivery clone. */
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memset

#define FEMU_PS_ACK_HASH(bytes) ((uint64_t)(bytes)[0])

#include "../../native/pubsub/femu_ps_clock.c"
#include "../../native/pubsub/femu_ps_delivery.c"

void *femu_ps_alloc(size_t bytes) { return malloc(bytes); }
#include "../../native/pubsub/femu_ps_error.c"
bool nondet_bool(void);
int64_t nondet_i64(void);
uint32_t nondet_u32(void);

void proof_ps_scope_clone(void) {
  const bool populated = nondet_bool();
  const bool indexed = nondet_bool();
  const bool leased = populated && indexed && nondet_bool();
  const bool acked = populated && !leased && nondet_bool();
  const bool forwarding = populated && !leased && !acked && nondet_bool();
  const uint8_t status = leased ? ST_OUTSTANDING : (acked ? ST_ACKED : (forwarding ? ST_FORWARD_PENDING : ST_AVAILABLE));
  const uint8_t clock = nondet_bool() ? FEMU_PS_CLOCK_LOGICAL : FEMU_PS_CLOCK_DELIVERY;
  femu_ps_stored_t record = {.refs = 1U, .publish_nanos = nondet_i64()};
  entry_t entry = {.stored = &record,
                   .stamp = {.at = nondet_i64(), .clock = clock},
                   .attempt = nondet_u32(), .state = status,
                   .ack_len = leased ? 1U : 0U, .exempt = nondet_bool(),
                   .ack_id = {leased ? 'a' : 0U}};
  uint32_t index[8] = {0U};
  femu_ps_sub_state_t source = {.entries = populated ? &entry : NULL,
                                .count = populated ? 1U : 0U, .cap = populated ? 1U : 0U, .first_unacked = acked ? 1U : 0U,
                                .index = indexed ? index : NULL, .index_cap = indexed ? 8U : 0U,
                                .outstanding = leased ? 1U : 0U, .has_uniform = leased,
                                .uniform = entry.stamp, .push_minimum = nondet_i64(), .may_have_pending = forwarding};
  if (leased) index_insert(&source, 0U);

  femu_ps_error_t error = {0};
  femu_ps_sub_state_t *copy = femu_ps_sub_state_clone(&source, &error);
  assert(index[1] == (leased ? 1U : 0U));
  if (copy == NULL) {
    assert(error.code == FEMU_PS_RESOURCE_EXHAUSTED && error.out_of_memory);
    if (error.message != NULL) {
      assert(error.message_len == sizeof("out of memory") - 1U);
      assert(memcmp(error.message, "out of memory", sizeof("out of memory")) == 0);
    } else {
      assert(error.message_len == 0U);
    }
    femu_ps_error_reset(&error);
    assert(record.refs == 1U);
  } else {
    assert(error.code == FEMU_PS_OK && !error.out_of_memory);
    assert(copy != &source);
    assert(copy->count == source.count && copy->cap == source.count && copy->first_unacked == source.first_unacked);
    assert(copy->outstanding == source.outstanding && copy->push_minimum == source.push_minimum);
    assert(copy->has_uniform == source.has_uniform && femu_ps_stamp_eq(copy->uniform, source.uniform));
    assert(copy->retained_bytes == source.retained_bytes && copy->may_have_pending == source.may_have_pending);
    assert(copy->index_cap == source.index_cap);
    assert(indexed ? copy->index != NULL && copy->index != source.index : copy->index == NULL);
    if (indexed) {
      for (size_t slot = 0U; slot < 8U; slot++) assert(copy->index[slot] == index[slot]);
      copy->index[1] = 2U;
      assert(index[1] == (leased ? 1U : 0U));
    }
    assert(record.refs == (populated ? 2U : 1U));
    if (populated) {
      assert(copy->entries != NULL && copy->entries != source.entries);
      assert(copy->entries[0].stored == &record);
      assert(copy->entries[0].attempt == entry.attempt && copy->entries[0].exempt == entry.exempt);
      assert(copy->entries[0].state == entry.state && copy->entries[0].ack_len == entry.ack_len);
      assert(femu_ps_stamp_eq(copy->entries[0].stamp, entry.stamp));
      copy->entries[0].attempt = ~entry.attempt;
      assert(copy->entries[0].attempt != entry.attempt);
    } else {
      assert(copy->entries == NULL);
    }
    femu_ps_sub_state_free(copy);
    assert(record.refs == 1U);
    assert(index[1] == (leased ? 1U : 0U));
  }
}
