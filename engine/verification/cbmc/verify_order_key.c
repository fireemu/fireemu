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

  /* 2. Pulse-extracted `FemuPbWire` tag + payload scanner bounds safety on symbolic 0..5 byte wire slices */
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

void proof_order_key_references(void) {
  /* A reference is written within its measure, and the measure within two bytes per input byte and the terminators, on
   * symbolic 0..4 byte slices. */
  uint8_t bytes[4] = {nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8()};
  size_t len = nondet_size();
  __CPROVER_assume(len <= 4U);
  femu_slice_t s = femu_slice_from_bytes(bytes, len);
  size_t measured = 0U;
  uint8_t out[12];
  assert(measure_reference_segments_checked(s, &measured) == FEMU_CODEC_OK);
  assert(measured >= 4U && measured <= len * 2U + 4U);
  assert(emit_reference_segments(out, sizeof(out), s) == measured);
}

/* A numeric ID `__id<digit>__`, alone or before another segment, is written within its measure as `00 01` and its
 * number, and a near miss is a string segment. */
void proof_order_key_numeric_id(void) {
  uint8_t id[8] = {'_', '_', 'i', 'd', nondet_u8(), '_', '_', nondet_u8()};
  size_t len = nondet_size();
  __CPROVER_assume(len >= 7U && len <= 8U);
  femu_slice_t s = femu_slice_from_bytes(id, len);
  size_t measured = 0U;
  uint8_t out[20];
  assert(measure_reference_segments_checked(s, &measured) == FEMU_CODEC_OK && measured <= sizeof(out));
  assert(emit_reference_segments(out, sizeof(out), s) == measured);
  bool numeric = id[4] >= '0' && id[4] <= '9' && (len == 7U || id[7] == '/');
  assert((out[0] == 0U && out[1] == 1U) == numeric);
  if (numeric) assert(out[2] == 0x80U && out[9] == id[4] - '0' && measured == (len == 7U ? 12U : 14U));
}
