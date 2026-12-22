/* Pub/Sub protobuf codec (native/pubsub/femu_ps_pb_wire.c, femu_ps_pb_resource.c): what the PAL contracts of the
 * kernels leave open (the bytes the varint writer produces, the exact key split, the floor division of the time
 * split near zero and at the range ends), and memory safety of the decoder's readers over every input up to a small bound.
 *
 * The reader harness takes PS_PB_MAX_INPUT symbolic bytes and a recursion budget of PS_PB_MAX_BUDGET. Both are
 * macros so a larger run can be requested with -D; the registered run keeps them small because the formula grows with
 * the group recursion (estimate with --dimacs before raising them). */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset
/* The error texts are formatted with snprintf; its CPROVER model loops over the format and would need an unwinding
   bound of the text length. The harnesses check statuses, not texts, so it is replaced by a stub that terminates
   the buffer. */
#undef snprintf
static int ps_pb_snprintf_stub(char *out, size_t size, const char *format, ...) {
  (void)format;
  if (size > 0U) out[0] = '\0';
  return 0;
}
#define snprintf ps_pb_snprintf_stub

#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/pubsub/femu_ps_pb_wire.c"
#include "../../native/pubsub/femu_ps_pb_resource.c"
#include "../../native/pubsub/generated/femu_ps_pb_schema.c"

#ifndef PS_PB_MAX_INPUT
#define PS_PB_MAX_INPUT 4U
#endif
#ifndef PS_PB_MAX_BUDGET
#define PS_PB_MAX_BUDGET 2U
#endif

uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);
size_t nondet_size(void);

/* Stubs for the message formatter, which the harnesses do not exercise (stdio is not modelled). */
void femu_ps_buf_init(femu_ps_buf_t *b) {
  b->ptr = NULL;
  b->len = 0U;
  b->cap = 0U;
  b->failed = false;
}
void femu_ps_buf_free(femu_ps_buf_t *b) { (void)b; }
void femu_ps_buf_bytes(femu_ps_buf_t *b, const void *bytes, size_t len) {
  (void)bytes;
  b->len += len;
}
void femu_ps_buf_str(femu_ps_buf_t *b, const char *s) { (void)b; (void)s; }
void femu_ps_buf_slice(femu_ps_buf_t *b, femu_slice_t s) { (void)b; (void)s; }
bool femu_ps_fail_buf(femu_ps_error_t *err, femu_ps_code_t code, femu_ps_buf_t *b) {
  (void)b;
  err->code = code;
  return false;
}
bool femu_ps_fail(femu_ps_error_t *err, femu_ps_code_t code, const char *message) {
  (void)message;
  err->code = code;
  return false;
}
const char *femu_ps_error_message(const femu_ps_error_t *err) {
  (void)err;
  return "";
}

/* Harness 1: the varint writer and the verified reader (FemuPbWire, extracted from F*) are inverse for every 64-bit
 * value, the writer's length is `femu_ps_pb_varint_len`, and it never touches bytes past that length. */
void proof_ps_pb_varint_roundtrip(void) {
  uint64_t value = nondet_u64();
  uint8_t out[10];
  for (size_t i = 0U; i < 10U; i++) out[i] = 0xAAU;
  uint32_t n = femu_ps_pb_varint_put(value, out);
  assert(n >= 1U && n <= 10U);
  assert(n == femu_ps_pb_varint_len(value));
  for (uint32_t i = n; i < 10U; i++) assert(out[i] == 0xAAU);
  uint64_t back = 0U;
  uint32_t next = 0U;
  assert(FemuPbWire_pb_read_varint64(out, 10U, 0U, n, &back, &next) == 0U);
  assert(back == value && next == n);
  /* One byte short is a truncated varint. */
  if (n > 1U) assert(FemuPbWire_pb_read_varint64(out, 10U, 0U, n - 1U, &back, &next) != 0U);
}

/* Harness 2: the key split is exact (prost `decode_key`), the int32 narrowing is two's complement truncation, the
 * length check does not wrap, and the time split is floor division on the windows described below. */
void proof_ps_pb_scalar_kernels(void) {
  uint64_t key = nondet_u64();
  uint32_t tag = 7U;
  uint8_t wire = 7U;
  uint8_t st = femu_ps_pb_key_split(key, &tag, &wire);
  if (key > 0xFFFFFFFFULL) {
    assert(st == 1U);
  } else if ((key & 7U) > 5U) {
    assert(st == 2U);
  } else if ((key >> 3U) == 0U) {
    assert(st == 3U);
  } else {
    assert(st == 0U && (((uint64_t)tag << 3U) | wire) == key);
  }
  if (st != 0U) assert(tag == 0U && wire == 0U);

  uint64_t raw = nondet_u64();
  assert(femu_ps_pb_int32_from_varint(raw) == (int64_t)(int32_t)(uint32_t)raw);

  uint64_t len = nondet_u64();
  uint32_t pos = (uint32_t)nondet_u64();
  uint32_t size = (uint32_t)nondet_u64();
  __CPROVER_assume(pos <= size);
  bool fits = femu_ps_pb_len_fits(len, pos, size);
  assert(fits == (len <= 0xFFFFFFFFULL && (uint64_t)pos + len <= (uint64_t)size));

  /* The time split is checked on a 2^20-nanosecond window around zero and around both ends of the range (the
     sign correction is the part that can go wrong; a full 64-bit division by 10^9 followed by a 128-bit product
     did not finish in the solver within minutes, and the unit tests cover the wide values). */
  int64_t nanos = nondet_i64();
  __CPROVER_assume((nanos >= -1048576LL && nanos <= 1048576LL) || nanos <= INT64_MIN + 1048576LL ||
                   nanos >= INT64_MAX - 1048576LL);
  femu_ps_pb_time_t t;
  femu_ps_pb_time_from_nanos(nanos, &t);
  assert(t.nanos >= 0 && t.nanos <= 999999999);
  if (nanos >= -1048576LL && nanos <= 1048576LL) {
    assert(t.seconds == (nanos < 0 ? -1 : 0));
    assert((int64_t)t.nanos == (nanos < 0 ? nanos + 1000000000LL : nanos));
  } else {
    assert(t.seconds == (nanos < 0 ? -9223372037LL : 9223372036LL));
    assert((__int128)t.nanos == (__int128)nanos - (__int128)t.seconds * 1000000000);
  }
}

/* Harness 3: the readers every decode path goes through (key, length prefix, `skip_field` with its group loop and
 * recursion budget) are memory safe on every input of up to PS_PB_MAX_INPUT bytes, never move the cursor past the
 * end, and leave a decode status exactly when they refuse. The whole-message decoder is not run symbolically: its
 * field dispatch over a symbolic field index did not get through symbolic execution in minutes even for a
 * three-byte Timestamp, so it is covered by the differential oracle, the fuzz target and the unit tests instead. */
void proof_ps_pb_reader_safety(void) {
  uint8_t input[PS_PB_MAX_INPUT];
  uint32_t size = (uint32_t)nondet_u64();
  __CPROVER_assume(size <= PS_PB_MAX_INPUT);
  for (size_t i = 0U; i < PS_PB_MAX_INPUT; i++) input[i] = nondet_u8();
  femu_ps_pb_error_t err;
  err.status = FEMU_PS_PB_OK;
  err.stack_len = 0U;
  dec_t d = {input, size, 0U, NULL, &err};

  uint32_t tag = 0U;
  uint8_t wire = 0U;
  if (!dec_key(&d, &tag, &wire)) {
    assert(err.status == FEMU_PS_PB_ERR_DECODE && d.pos <= size);
    return;
  }
  assert(d.pos >= 1U && d.pos <= size && tag >= 1U && wire <= 5U);
  uint32_t after_key = d.pos;
  if (nondet_u8() != 0U) {
    uint32_t end = 0U;
    if (dec_length(&d, &end)) {
      assert(end >= d.pos && end <= size);
    } else {
      assert(err.status == FEMU_PS_PB_ERR_DECODE);
    }
  } else {
    uint32_t budget = PS_PB_MAX_BUDGET; /* concrete, so the recursion unwinds to a known depth */
    if (dec_skip(&d, wire, tag, budget)) {
      assert(wire != 4U && d.pos <= size);
      assert(d.pos >= after_key);
    } else {
      assert(err.status == FEMU_PS_PB_ERR_DECODE);
    }
  }
  assert(d.pos <= size);
}
