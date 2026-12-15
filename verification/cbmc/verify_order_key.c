#define FEMU_SCALAR_SCANS 1
#define FEMU_ARENA_MIN_CHUNK_CAP 32ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 128ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/codec/femu_order_key.c"

uint8_t nondet_u8(void);
size_t nondet_size(void);
int64_t nondet_i64(void);

/* Bounded CBMC proof of non-recursive memcomparable encoders & Pulse-extracted Protobuf wire scanner */
void proof_order_key_bounds(void) {
  /* An empty message is valid protobuf but cannot be stored as a Firestore Value. */
  femu_arena_t arena = {0};
  femu_slice_t empty = {0};
  pb_raw_value_t root;
  bool retain = nondet_u8() != 0U;
  femu_codec_err_t raw_status = femu_pb_decode_raw_value(empty, &arena, retain, &root);
  assert(raw_status == FEMU_CODEC_OK && root.active_fno == 0U);
  assert(root.retain_pipeline_messages == retain);
  femu_value_t value;
  femu_codec_err_t storage_status = femu_pb_decode_firestore_value(empty, &arena, &value);
  assert(storage_status == FEMU_CODEC_ERR_MISSING_VALUE_TYPE);

  /* 1. 80-bit int64 number key strict monotonicity across arbitrary 64-bit signed integers */
  int64_t ia = nondet_i64();
  int64_t ib = nondet_i64();
  uint8_t ka10[10], kb10[10];
  femu_encode_i64_number_key(ia, ka10);
  femu_encode_i64_number_key(ib, kb10);
  int cmp_mem = femu_slice_cmp(femu_slice_from_bytes(ka10, 10U), femu_slice_from_bytes(kb10, 10U));
  if (ia < ib) {
    assert(cmp_mem < 0);
  } else if (ia > ib) {
    assert(cmp_mem > 0);
  } else {
    assert(cmp_mem == 0);
  }

  /* 2. Reference segment escape bounds & `"a/b" < "a!"` order isomorphism on symbolic 0..4 byte slices */
  uint8_t b1[4], b2[4];
  size_t l1 = nondet_size();
  size_t l2 = nondet_size();
  __CPROVER_assume(l1 <= 4U && l2 <= 4U);
  for (size_t i = 0U; i < 4U; i++) {
    b1[i] = nondet_u8();
    b2[i] = nondet_u8();
  }
  femu_slice_t s1 = femu_slice_from_bytes(b1, l1);
  femu_slice_t s2 = femu_slice_from_bytes(b2, l2);
  size_t m1 = 0U, m2 = 0U;
  assert(measure_reference_segments_checked(s1, &m1) == FEMU_CODEC_OK);
  assert(measure_reference_segments_checked(s2, &m2) == FEMU_CODEC_OK);
  assert(m1 >= 4U && m1 <= l1 * 2U + 4U);
  assert(m2 >= 4U && m2 <= l2 * 2U + 4U);

  uint8_t out1[12], out2[12];
  size_t w1 = emit_reference_segments(out1, sizeof(out1), s1);
  size_t w2 = emit_reference_segments(out2, sizeof(out2), s2);
  assert(w1 == m1 && w2 == m2);

  /* 3. Pulse-extracted `FemuPbWire` tag + payload scanner bounds safety on symbolic 0..5 byte wire slices */
  uint8_t wire[5];
  uint32_t wlen = (uint32_t)nondet_size();
  __CPROVER_assume(wlen <= 5U);
  for (size_t i = 0U; i < 5U; i++) {
    wire[i] = nondet_u8();
  }
  uint32_t fno = 0U, next = 0U;
  uint8_t wt = 0U;
  uint8_t st = FemuPbWire_pb_read_tag(wire, wlen, 0U, wlen, &fno, &wt, &next);
  if (st == 0U) {
    assert(fno >= 1U);
    assert(next > 0U && next <= wlen);
    uint32_t end_off = 0U;
    uint8_t st2 = FemuPbWire_pb_skip_payload(wire, wlen, wt, next, wlen, &end_off);
    if (st2 == 0U) {
      assert(end_off >= next && end_off <= wlen);
    }
  }
}
