#define FEMU_SCALAR_SCANS 1
#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 64ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U
#define FEMU_TIMER_QUEUE_MAX_ITEMS 4U
#define FEMU_REST_MAX_SEGMENTS 4U

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/io/femu_clock.c"
#include "../../native/wire/generated/FemuWireSpec.c"
#include "../../native/wire/femu_wire.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
int64_t nondet_i64(void);
uint64_t nondet_u64(void);
_Bool nondet_bool(void);

/* Harness 1: `VirtualClock` `INV-TIME-001`, `peak_drift` step-back clamping, & FIFO timer heap */
void proof_vclock_monotonic_and_timers(void) {
  int64_t start_lo = nondet_i64();
  __CPROVER_assume(start_lo >= -1000000000LL && start_lo <= 1000000000LL);
  femu_vclock_t vc;
  femu_vclock_init_following(&vc, femu_i128_from_i64(start_lo), femu_i128_zero());

  int64_t r1 = nondet_i64();
  int64_t r2 = nondet_i64();
  __CPROVER_assume(r1 >= 0LL && r1 <= 1000000LL);
  __CPROVER_assume(r2 >= -1000000LL && r2 <= 1000000LL);

  /* Even if OS source steps backwards (`r2 < r1`), `peak_drift` guarantees `s2 >= s1` */
  femu_i128_t s1 = femu_vclock_sample(&vc, femu_i128_from_i64(r1));
  femu_i128_t s2 = femu_vclock_sample(&vc, femu_i128_from_i64(r2));
  assert(femu_i128_cmp(s2, s1) >= 0);

  /* Negative `advance` MUST fail with zero state mutation */
  femu_vclock_t before = vc;
  femu_clock_err_t neg_err = femu_vclock_advance(&vc, femu_i128_from_i64(-1LL), femu_i128_from_i64(r2));
  assert(neg_err == FEMU_CLOCK_ERR_NEGATIVE_DURATION);
  assert(femu_i128_eq(vc.now, before.now) && vc.revision == before.revision &&
         vc.backwards_sets == before.backwards_sets &&
         vc.elapsed_nanos.lo == before.elapsed_nanos.lo);

  /* Symbolic `set(target, allow_backwards)` */
  int64_t tgt_lo = nondet_i64();
  __CPROVER_assume(tgt_lo >= -2000000000LL && tgt_lo <= 2000000000LL);
  femu_i128_t tgt = femu_i128_from_i64(tgt_lo);
  bool allow_bwd = nondet_bool();
  femu_i128_t prev_now = vc.now;
  bool prev_following = vc.following;
  uint32_t prev_bwd = vc.backwards_sets;
  femu_u128_t prev_elapsed = vc.elapsed_nanos;
  uint64_t prev_rev = vc.revision;
  femu_clock_err_t set_err = femu_vclock_set(&vc, tgt, allow_bwd, femu_i128_from_i64(r2));
  if (femu_i128_cmp(tgt, s2) < 0 && !allow_bwd) {
    assert(set_err == FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS);
    assert(femu_i128_eq(vc.now, prev_now) && vc.following == prev_following &&
           vc.backwards_sets == prev_bwd && vc.elapsed_nanos.hi == prev_elapsed.hi &&
           vc.elapsed_nanos.lo == prev_elapsed.lo && vc.revision == prev_rev);
  } else {
    assert(set_err == FEMU_CLOCK_OK);
    assert(femu_i128_eq(vc.now, tgt));
    assert(vc.revision == prev_rev + 1ULL);
    assert(vc.elapsed_nanos.hi > prev_elapsed.hi ||
           (vc.elapsed_nanos.hi == prev_elapsed.hi && vc.elapsed_nanos.lo >= prev_elapsed.lo));
    assert((femu_i128_cmp(tgt, s2) < 0) ? (vc.backwards_sets == 1U) : (vc.backwards_sets == 0U));
  }

  /* `revision == UINT64_MAX` MUST fail atomically without mutating `now` or `backwards_sets` */
  vc.revision = UINT64_MAX;
  femu_i128_t snap_now = vc.now;
  uint32_t snap_bwd = vc.backwards_sets;
  assert(femu_vclock_advance(&vc, femu_i128_zero(), femu_i128_from_i64(r2)) ==
         FEMU_CLOCK_ERR_OVERFLOW);
  assert(femu_i128_eq(vc.now, snap_now) && vc.backwards_sets == snap_bwd &&
         vc.revision == UINT64_MAX);

  /* Deterministic `(deadline, seq)` FIFO timer heap */
  femu_timer_queue_t q;
  femu_timer_queue_init(&q);
  int64_t d1 = nondet_i64();
  int64_t d2 = nondet_i64();
  int64_t d3 = nondet_i64();
  __CPROVER_assume(d1 >= 0LL && d1 <= 100LL && d2 >= 0LL && d2 <= 100LL && d3 >= 0LL && d3 <= 100LL);
  assert(femu_timer_queue_schedule(&q, femu_i128_from_i64(d1), 10ULL, 0ULL) == FEMU_CLOCK_OK);
  assert(femu_timer_queue_schedule(&q, femu_i128_from_i64(d2), 20ULL, 0ULL) == FEMU_CLOCK_OK);
  assert(femu_timer_queue_schedule(&q, femu_i128_from_i64(d3), 30ULL, 0ULL) == FEMU_CLOCK_OK);

  femu_timer_entry_t e1, e2, e3;
  femu_i128_t horizon = femu_i128_from_i64(100LL);
  assert(femu_timer_queue_pop_due(&q, horizon, &e1));
  assert(femu_timer_queue_pop_due(&q, horizon, &e2));
  assert(femu_timer_queue_pop_due(&q, horizon, &e3));
  assert(femu_i128_cmp(e1.deadline, e2.deadline) < 0 ||
         (femu_i128_eq(e1.deadline, e2.deadline) && e1.seq < e2.seq));
  assert(femu_i128_cmp(e2.deadline, e3.deadline) < 0 ||
         (femu_i128_eq(e2.deadline, e3.deadline) && e2.seq < e3.seq));
}

/* Harness 2: HTTP/2 9-byte frame roundtrip, gRPC 5-byte status limits, & HPACK prefix decoder */
void proof_h2_grpc_and_hpack_wire(void) {
  uint32_t len24 = nondet_u32();
  uint8_t ftype = nondet_u8();
  uint8_t fflags = nondet_u8();
  uint32_t sid31 = nondet_u32();
  __CPROVER_assume(len24 <= 16777215U && sid31 <= 2147483647U);

  uint8_t h2buf[9];
  femu_h2_write_frame_header(h2buf, len24, ftype, fflags, sid31);
  assert((h2buf[5] & 0x80U) == 0U);
  if (nondet_bool()) {
    /* Perturb incoming reserved bit 31: RFC 9113 requires receiver to mask and ignore it */
    h2buf[5] |= 0x80U;
  }
  femu_h2_frame_hdr_t parsed;
  assert(femu_h2_parse_frame_header(femu_slice_from_bytes(h2buf, 9U), &parsed) == FEMU_WIRE_OK);
  assert(parsed.length == len24 && parsed.type == ftype && parsed.flags == fflags &&
         parsed.stream_id == sid31);

  /* Symbolic 5-byte gRPC message header */
  uint8_t gbuf[5] = {nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  uint32_t gmlen = 0U, gnext = 0U;
  uint8_t gst = FemuWireSpec_grpc_read_frame_header(gbuf, 5U, 0U, 5U, &gmlen, &gnext);
  if (gbuf[0] > 1U) {
    assert(gst == 3U && gnext == 0U);
  } else if (gbuf[0] == 1U) {
    assert(gst == 2U && gnext == 0U);
  } else if (gst == 0U) {
    assert(gmlen <= FEMU_FIRESTORE_MAX_REQUEST_BYTES && gnext == 5U);
  } else {
    assert(gst == 4U && gmlen > FEMU_FIRESTORE_MAX_REQUEST_BYTES && gnext == 0U);
  }

  /* Symbolic 6-byte HPACK prefix integer (`pbits` in `1..8`) */
  uint32_t hlen = nondet_u32();
  uint8_t pbits = nondet_u8();
  __CPROVER_assume(hlen <= 6U && pbits >= 1U && pbits <= 8U);
  uint8_t hpack[6] = {
      nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  uint32_t hval = 0U, hnext = 0U;
  uint8_t hst = FemuWireSpec_hpack_decode_prefix_u32(hpack, hlen, 0U, hlen, pbits, &hval, &hnext);
  if (hst == 0U) {
    assert(hnext >= 1U && hnext <= hlen);
  } else {
    assert((hst == 1U || hst == 5U) && hval == 0U && hnext == 0U);
  }
}

/* Harness 3: Untrusted REST path `:customMethod` & `%`-decoding safety + arena OOM handling */
void proof_rest_path_and_pct_safety(void) {
  uint32_t plen = nondet_u32();
  __CPROVER_assume(plen >= 1U && plen <= 5U);
  uint8_t raw[5] = {'/', nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  uint8_t slab[5];

  femu_rest_path_t rp;
  femu_wire_err_t err =
      femu_rest_split_and_decode_path_into(femu_slice_from_bytes(raw, plen), slab, sizeof(slab), &rp);
  if (err == FEMU_WIRE_OK) {
    assert(rp.segment_count <= 4U);
    for (size_t s = 0U; s < rp.segment_count; s++) {
      femu_slice_t seg = rp.segments[s];
      assert(femu_utf8_validate(seg.ptr, seg.len));
      for (size_t k = 0U; k < seg.len; k++) {
        /* Decoded segments MUST NEVER contain `'/'` (`%2F` smuggling) or NUL (`0x00`) */
        assert(seg.ptr[k] != (uint8_t)'/' && seg.ptr[k] != 0U);
      }
    }
  }

  /* Also verify `femu_rest_split_and_decode_path` arena wrapper handles OOM cleanly */
  femu_arena_t arena;
  if (femu_arena_init(&arena, 16U)) {
    femu_rest_path_t rp_oom;
    femu_wire_err_t oom_err =
        femu_rest_split_and_decode_path(femu_slice_from_cstr("/"), &arena, &rp_oom);
    assert(oom_err == FEMU_WIRE_OK || oom_err == FEMU_WIRE_ERR_OOM);
    femu_arena_destroy(&arena);
  }
}


void proof_grpc_unary_metadata_capacity(void) {
  const uint64_t message_length = nondet_u64();
  const uint64_t count = nondet_u64();
  const bool body = nondet_bool();
  uint32_t cap = femu_grpc_unary_metadata_cap(message_length, count, body);
  if (count == 0) {
    assert(cap == (message_length <= 16000 ? 160 + message_length : 0));
  }
  if (message_length > 16000 || count > 2 || (count != 0 && body)) {
    assert(cap == 0);
    return;
  }
  assert(cap == 160 + message_length);
  for (uint64_t i = 0; i < count; i++) {
    const uint64_t name_length = nondet_u64();
    const uint64_t value_length = nondet_u64();
    const uint32_t previous = cap;
    cap = femu_grpc_unary_add_metadata(previous, name_length, value_length);
    if (name_length > 64 || value_length > 1024) {
      assert(cap == 0);
      return;
    }
    uint64_t reference = previous + 7 + name_length + value_length;
    if (reference > 16384) {
      assert(cap == 0);
      return;
    }
    assert(cap == reference);
  }
  assert(cap <= 16384);
}

void proof_grpc_read_nanos_class(void) {
  const uint32_t nanos = nondet_u32();
  const uint32_t outcome = femu_grpc_read_nanos_class(nanos);
  const bool range_ok = nanos < 1000000000U;
  const bool aligned = nanos % 1000U == 0U;
  assert((outcome == 0U) == (range_ok && aligned));
  assert((outcome == 1U) == !range_ok);
  assert((outcome == 2U) == (range_ok && !aligned));
}
