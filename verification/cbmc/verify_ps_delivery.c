/* Pub/Sub delivery (native/pubsub/femu_ps_clock.c, femu_ps_delivery.c): what the PAL contracts of the kernels leave
 * open.
 *
 * - Time arithmetic: for every pair of 64-bit values, the saturating sum and difference are the exact result clamped
 *   into the type (computed in 128 bits), so no instant wraps around (seconds-to-nanoseconds: its PAL contract).
 * - Stamps: converting a stamp to the other clock keeps whether it is due, whenever the distance between the clocks
 *   is representable; a lease deadline is never before the instant it was granted at for a non-negative lease.
 * - Backoff: the retry backoff is `min(minimum * 2^(attempt-1), maximum)` in exact arithmetic, never above the
 *   maximum, never decreasing with the attempt, and zero when either bound is zero.
 * - The delivery clock is never behind the logical clock, and its offset only grows until the logical clock moves
 *   backwards.
 * - The scalar kernels: the constant-time comparison agrees with `memcmp`; the index capacity is the smallest power
 *   of two that is at least 8 and at least twice the leases; the retention check is the exact sum check.
 * - The ack-id index (open addressing with backward-shift deletion) under an arbitrary hash: after any sequence of
 *   leases granted and ended, an ack id is found exactly when its lease is outstanding, and an id that was never
 *   issued is never found. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

/* The index must be right whatever the hash is: the first byte of the id picks the home slot. */
#define FEMU_PS_ACK_HASH(bytes) ((uint64_t)(bytes)[0])

#include "../../native/pubsub/femu_ps_clock.c"
#include "../../native/pubsub/femu_ps_delivery.c"

void *femu_ps_alloc(size_t size) { return malloc(size); }
void *femu_ps_realloc(void *ptr, size_t size) { return realloc(ptr, size); }

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);
bool nondet_bool(void);
size_t nondet_size(void);

static int64_t clamp(__int128 exact) {
  if (exact > (__int128)INT64_MAX) return INT64_MAX;
  if (exact < (__int128)INT64_MIN) return INT64_MIN;
  return (int64_t)exact;
}

/* Harness 1: saturating time arithmetic. */
void proof_ps_delivery_time_arithmetic(void) {
  int64_t a = nondet_i64();
  int64_t b = nondet_i64();
  assert(femu_ps_time_add(a, b) == clamp((__int128)a + (__int128)b));
  assert(femu_ps_time_sub(a, b) == clamp((__int128)a - (__int128)b));
  /* seconds-to-nanoseconds is proved exactly by its PAL contract (verify-pal.sh); a symbolic 128-bit product here ran
   * for hours. Its saturation edges: */
  assert(femu_ps_seconds_to_nanos(9223372036LL) == 9223372036000000000LL);
  assert(femu_ps_seconds_to_nanos(9223372037LL) == INT64_MAX);
  assert(femu_ps_seconds_to_nanos(-9223372036LL) == -9223372036000000000LL);
  assert(femu_ps_seconds_to_nanos(-9223372037LL) == INT64_MIN);
  int64_t retention = nondet_i64();
  bool lapsed = femu_ps_retention_lapsed(a, b, retention);
  assert(lapsed == (retention > 0 && (__int128)a - (__int128)b >= (__int128)retention));
}

/* Harness 2: stamps and the two clocks. */
void proof_ps_delivery_stamps(void) {
  femu_ps_times_t times = femu_ps_times(nondet_i64(), nondet_i64());
  assert(times.delivery >= times.logical);
  uint8_t clock = nondet_bool() ? FEMU_PS_CLOCK_DELIVERY : FEMU_PS_CLOCK_LOGICAL;
  uint8_t other = clock == FEMU_PS_CLOCK_DELIVERY ? FEMU_PS_CLOCK_LOGICAL : FEMU_PS_CLOCK_DELIVERY;

  /* A lease granted now for a non-negative time is not before now, and one of positive length is not due unless
   * the clock is at its end. */
  int64_t lease = nondet_i64();
  femu_ps_stamp_t deadline = femu_ps_stamp_after(times, clock, lease);
  assert(deadline.clock == clock);
  if (lease >= 0) assert(deadline.at >= femu_ps_times_at(times, clock));
  if (lease > 0 && femu_ps_times_at(times, clock) < INT64_MAX) assert(!femu_ps_stamp_due(deadline, times));
  if (lease <= 0) assert(femu_ps_stamp_due(deadline, times));
  assert(femu_ps_stamp_due(femu_ps_stamp_now(times), times));

  /* Conversion keeps the distance from now, so it keeps whether the stamp is due. */
  femu_ps_stamp_t stamp = {nondet_i64(), clock};
  assert(femu_ps_stamp_on(stamp, times, clock) == stamp.at);
  __int128 distance = (__int128)times.delivery - (__int128)times.logical;
  if (distance <= (__int128)INT64_MAX && femu_ps_times_at(times, other) < INT64_MAX) {
    femu_ps_stamp_t converted = {femu_ps_stamp_on(stamp, times, other), other};
    assert(femu_ps_stamp_due(converted, times) == femu_ps_stamp_due(stamp, times));
    __int128 exact = (__int128)stamp.at + ((__int128)femu_ps_times_at(times, other) - (__int128)femu_ps_times_at(times, clock));
    assert(converted.at == clamp(exact));
  }
}

/* Harness 3: the retry backoff. */
void proof_ps_delivery_backoff(void) {
  int64_t minimum = nondet_i64();
  int64_t maximum = nondet_i64();
  uint32_t attempt = nondet_u32();
  int64_t backoff = femu_ps_retry_backoff(minimum, maximum, attempt);
  if (minimum <= 0 || maximum <= 0) {
    assert(backoff == 0);
    return;
  }
  assert(backoff > 0);
  if (minimum <= maximum) assert(backoff >= minimum && backoff <= maximum);
  /* A minimum above the maximum (refused by the registry) is returned as it is. */
  if (minimum > maximum) assert(backoff == minimum);
  uint32_t steps = femu_ps_backoff_steps(attempt);
  assert(steps <= 127U);
  if (minimum <= maximum) {
    /* minimum * 2^steps, capped: the shift is exact in 128 bits for up to 64 steps and beyond the cap after. */
    __int128 exact = steps >= 64U ? (__int128)maximum : ((__int128)minimum << steps);
    assert(backoff == (exact > (__int128)maximum ? maximum : (int64_t)exact));
  }
  if (attempt < UINT32_MAX) assert(femu_ps_retry_backoff(minimum, maximum, attempt + 1U) >= backoff);
}

/* Harness 4: the delivery clock. */
void proof_ps_delivery_clock(void) {
  femu_ps_delivery_clock_t clock;
  femu_ps_delivery_clock_init(&clock, nondet_i64(), nondet_u64(), nondet_bool());
  assert(femu_ps_delivery_clock_offset(&clock) == 0);
  for (int i = 0; i < 3; i++) {
    femu_ps_delivery_clock_t before = clock;
    int64_t logical = nondet_i64();
    uint64_t wall = nondet_u64();
    bool still = nondet_bool();
    int64_t delivery = femu_ps_delivery_clock_observe(&clock, logical, wall, still);
    assert(delivery >= logical);
    assert(clock.logical == logical && clock.still == still);
    if (logical < before.logical) {
      /* The logical clock moved backwards: the delivery clock starts again from it. */
      assert(delivery == logical && clock.offset_nanos == 0U && clock.wall_nanos == wall);
    } else {
      assert(clock.offset_nanos >= before.offset_nanos);
      assert(clock.wall_nanos >= before.wall_nanos && clock.wall_nanos >= wall);
      /* Only an interval that began with the logical clock standing still adds to the offset. */
      if (!before.still || wall <= before.wall_nanos) assert(clock.offset_nanos == before.offset_nanos);
      __int128 exact = (__int128)logical + (__int128)clock.offset_nanos;
      assert(delivery == clamp(exact));
    }
    femu_ps_times_t times = femu_ps_times(logical, delivery);
    assert(times.logical == logical && times.delivery == delivery);
  }
}

/* Harness 5: the scalar kernels of the delivery state. */
void proof_ps_delivery_scalar_kernels(void) {
  uint8_t a[FEMU_PS_ACK_ID_LEN];
  uint8_t b[FEMU_PS_ACK_ID_LEN];
  for (size_t i = 0U; i < FEMU_PS_ACK_ID_LEN; i++) {
    a[i] = nondet_u8();
    b[i] = nondet_u8();
  }
  size_t len = nondet_size();
  __CPROVER_assume(len <= FEMU_PS_ACK_ID_LEN);
  bool same = true;
  for (size_t i = 0U; i < len; i++) same = same && a[i] == b[i];
  assert(femu_ps_ct_equal(a, b, len) == same);

  uint32_t leases = nondet_u32();
  __CPROVER_assume(leases <= FEMU_PS_MAX_RETAINED_PER_SUB);
  uint32_t capacity = femu_ps_index_capacity(leases);
  assert((capacity & (capacity - 1U)) == 0U);
  assert(capacity >= 8U && capacity >= 2U * leases);
  assert(capacity == 8U || capacity / 2U < 2U * leases);

  uint64_t entries = nondet_u64();
  uint64_t retained = nondet_u64();
  uint64_t count = nondet_u64();
  uint64_t bytes = nondet_u64();
  bool fits = femu_ps_retention_fits(entries, retained, count, bytes);
  bool exact = (unsigned __int128)entries + count <= FEMU_PS_MAX_RETAINED_PER_SUB &&
               (unsigned __int128)retained + bytes <= FEMU_PS_MAX_RETAINED_BYTES_PER_SUB;
  assert(fits == exact);

  uint64_t state = nondet_u64();
  assert(femu_ps_splitmix_next_state(state) - state == 0x9E3779B97F4A7C15ULL);
}

/* Harness 6: the ack-id index. Three entries, any home slots, any order of leases granted and ended. */
#ifndef PROOF_ENTRIES
#define PROOF_ENTRIES 3U
#endif
#ifndef PROOF_STEPS
#define PROOF_STEPS 4U
#endif

void proof_ps_delivery_ack_index(void) {
  /* The entries live in a byte array, not an `entry_t[]`: CBMC 6.11 lowers a byte read through a pointer into an
   * array of structs at a symbolic offset (`&entries[held - 1U]` in index_find, then `a[i]` in femu_ps_ct_equal) to
   * `entries[0].ack_id[offset]`, an out-of-bounds index that reads an unconstrained value. Over a byte array the
   * same read is a plain in-bounds index. */
  _Alignas(entry_t) uint8_t entry_bytes[PROOF_ENTRIES * sizeof(entry_t)];
  entry_t *entries = (entry_t *)(void *)entry_bytes;
  uint32_t index[8];
  femu_ps_sub_state_t state;
  memset(&state, 0, sizeof(state));
  memset(entry_bytes, 0, sizeof(entry_bytes));
  memset(index, 0, sizeof(index));
  state.entries = entries;
  state.count = PROOF_ENTRIES;
  state.cap = PROOF_ENTRIES;
  state.index = index;
  state.index_cap = 8U;
  bool outstanding[PROOF_ENTRIES];
  for (uint32_t i = 0U; i < PROOF_ENTRIES; i++) {
    entries[i].ack_id[0] = nondet_u8(); /* the hash */
    entries[i].ack_id[1] = (uint8_t)i;  /* ids are distinct */
    entries[i].ack_len = FEMU_PS_ACK_ID_LEN;
    outstanding[i] = false;
  }
  /* An id nobody issued, landing anywhere. */
  uint8_t stray[FEMU_PS_ACK_ID_LEN];
  memset(stray, 0, sizeof(stray));
  stray[0] = nondet_u8();
  stray[1] = (uint8_t)PROOF_ENTRIES;

  for (uint32_t step = 0U; step < PROOF_STEPS; step++) {
    uint32_t i = nondet_u32();
    __CPROVER_assume(i < PROOF_ENTRIES);
    if (!outstanding[i]) {
      entries[i].state = ST_OUTSTANDING;
      index_insert(&state, i);
      state.outstanding++;
      outstanding[i] = true;
    } else {
      uint32_t slot = 0U;
      size_t found = lease_find(&state, femu_slice_from_bytes(entries[i].ack_id, FEMU_PS_ACK_ID_LEN), &slot);
      assert(found == i);
      lease_drop(&state, slot);
      entries[i].state = ST_AVAILABLE;
      outstanding[i] = false;
    }
    uint32_t held = 0U;
    for (uint32_t slot = 0U; slot < 8U; slot++) held += index[slot] != 0U ? 1U : 0U;
    assert(held == state.outstanding);
    for (uint32_t k = 0U; k < PROOF_ENTRIES; k++) {
      uint32_t slot = 0U;
      size_t found = lease_find(&state, femu_slice_from_bytes(entries[k].ack_id, FEMU_PS_ACK_ID_LEN), &slot);
      assert((found == k) == outstanding[k]);
      assert(found == k || found == state.count);
    }
    assert(!femu_ps_sub_is_outstanding(&state, femu_slice_from_bytes(stray, FEMU_PS_ACK_ID_LEN)));
  }
}
