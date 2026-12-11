/* The length arithmetic of Firestore's WebChannel codec (native/services/femu_fs_webchannel.c): the UTF-16 length of
 * a frame, the decimal width of a length, the `u64` parse of a form field (no wrap, exact value), and a frame's
 * layout (`<units>\n<text>`, its length the sum of the parts). The hub's session table is left to the tests, the
 * fuzz target and the TLA+ model (FsWebChannel.tla); functions it calls that have no body here are never reached by
 * these proofs. */
#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/services/femu_fs_webchannel.c"

uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
size_t nondet_size(void);

#define WCV_MAX 6U

/* Units never exceed twice the bytes, and a valid UTF-8 text has no more units than bytes. */
void proof_wc_utf16_units(void) {
  uint8_t buf[WCV_MAX];
  size_t len = nondet_size();
  __CPROVER_assume(len <= WCV_MAX);
  for (size_t i = 0U; i < WCV_MAX; i++) buf[i] = nondet_u8();
  size_t units = femu_wc_utf16_units(buf, len);
  assert(units <= 2U * len);
  if (femu_utf8_validate(buf, len)) assert(units <= len);
  /* ASCII: one unit per byte. */
  bool ascii = true;
  for (size_t i = 0U; i < len; i++) ascii = ascii && buf[i] < 0x80U;
  if (ascii) assert(units == len);
}

/* 10^(d-1) <= v < 10^d (v < 10 gives 1), and d <= 20. */
void proof_wc_decimal_digits(void) {
  uint64_t v = nondet_u64();
  size_t d = femu_wc_decimal_digits(v);
  assert(d >= 1U && d <= 20U);
  unsigned __int128 low = 1U;
  for (size_t i = 1U; i < d; i++) low *= 10U;
  unsigned __int128 high = low * 10U;
  assert(d == 1U || (unsigned __int128)v >= low);
  assert((unsigned __int128)v < high);
}

/* Short texts: accepted exactly when an optional `+` is followed by at least one digit and only digits, with the
 * digits' value (no overflow is possible under 20 digits). */
void proof_wc_parse_u64(void) {
  uint8_t buf[WCV_MAX];
  size_t len = nondet_size();
  __CPROVER_assume(len <= WCV_MAX);
  for (size_t i = 0U; i < WCV_MAX; i++) {
    buf[i] = nondet_u8();
    __CPROVER_assume((buf[i] >= '0' && buf[i] <= '9') || buf[i] == '+' || buf[i] == '-' || buf[i] == ' ');
  }
  uint64_t got = 0U;
  bool ok = femu_wc_parse_u64(femu_slice_from_bytes(buf, len), &got);
  size_t start = (len > 0U && buf[0] == '+') ? 1U : 0U;
  bool digits = start < len;
  uint64_t value = 0U;
  for (size_t i = start; i < len; i++) {
    if (buf[i] < '0' || buf[i] > '9') {
      digits = false;
    } else {
      value = value * 10U + (uint64_t)(buf[i] - '0');
    }
  }
  assert(ok == digits);
  if (ok) assert(got == value);
}

/* Twenty digits: accepted exactly when the text is not past "18446744073709551615" (u64::MAX) read as a string,
 * never wrapping. */
void proof_wc_parse_u64_bound(void) {
  static const char k_max[] = "18446744073709551615";
  uint8_t buf[20];
  for (size_t i = 0U; i < 20U; i++) {
    buf[i] = nondet_u8();
    __CPROVER_assume(buf[i] >= '0' && buf[i] <= '9');
  }
  uint64_t got = 0U;
  bool ok = femu_wc_parse_u64(femu_slice_from_bytes(buf, 20U), &got);
  int cmp = 0;
  for (size_t i = 0U; i < 20U && cmp == 0; i++) {
    if (buf[i] != (uint8_t)k_max[i]) cmp = buf[i] < (uint8_t)k_max[i] ? -1 : 1;
  }
  assert(ok == (cmp <= 0));
  if (ok && cmp == 0) assert(got == UINT64_MAX);
  if (ok) assert(got >= (buf[0] == '0' ? 0U : 1000000000000000000ULL * (uint64_t)(buf[0] - '0')));
}

/* The frame is the decimal units, a newline and the text; nothing is written past it. */
#define WCV_FRAME_MAX 4U

void proof_wc_frame(void) {
  uint8_t buf[WCV_FRAME_MAX];
  size_t len = nondet_size();
  __CPROVER_assume(len <= WCV_FRAME_MAX);
  for (size_t i = 0U; i < WCV_FRAME_MAX; i++) buf[i] = nondet_u8();
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 64U)) return;
  femu_slice_t out;
  if (femu_wc_frame(femu_slice_from_bytes(buf, len), &arena, &out)) {
    size_t units = femu_wc_utf16_units(buf, len);
    size_t d = femu_wc_decimal_digits((uint64_t)units);
    assert(out.len == d + 1U + len);
    assert(out.ptr[d] == '\n');
    size_t declared = 0U;
    for (size_t i = 0U; i < d; i++) {
      assert(out.ptr[i] >= '0' && out.ptr[i] <= '9');
      declared = declared * 10U + (size_t)(out.ptr[i] - '0');
    }
    assert(declared == units);
    for (size_t i = 0U; i < len; i++) assert(out.ptr[d + 1U + i] == buf[i]);
  }
  femu_arena_destroy(&arena);
}
