/* Realtime Database JSON in and out (native/rtdb/femu_rtdb_json.c, femu_rtdb_body.c): what the PAL contracts leave
 * open.
 *
 * - The layout of Java's `Double.toString` writes exactly the length the PAL kernel `femu_rtdb_java_double_length`
 *   computes (plus the sign), ends with a terminator and stays inside FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES, for every
 *   digit count and every exponent a double has; the text is `digits . digits` or `d . digits E exponent`.
 * - The malformed length of the body decoding (one U+FFFD each): it is zero exactly on a well-formed UTF-8 sequence
 *   (Unicode table 3-7, written out here independently), never more than three bytes nor more than the bytes left,
 *   covers only continuation bytes after the first one, and the decoding loop always advances. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../native/base/femu_utf8.c"
#include "../../native/rtdb/femu_rtdb_json.c"
#include "../../native/rtdb/femu_rtdb_body.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
int32_t nondet_i32(void);
size_t nondet_size(void);
_Bool nondet_bool(void);

/* Harness 1: the layout against the length kernel. */
void proof_rtdb_java_double_layout(void) {
  char digits[FEMU_RTDB_JAVA_DOUBLE_MAX_DIGITS];
  char out[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
  size_t count = nondet_size();
  int32_t exponent = nondet_i32();
  _Bool negative = nondet_bool();
  __CPROVER_assume(count >= 1U && count <= FEMU_RTDB_JAVA_DOUBLE_MAX_DIGITS);
  /* The exponents of the doubles: 4.9E-324 to 1.7976931348623157E308. */
  __CPROVER_assume(exponent >= -324 && exponent <= 308);
  for (size_t i = 0U; i < FEMU_RTDB_JAVA_DOUBLE_MAX_DIGITS; i++) {
    digits[i] = (char)('0' + nondet_u8() % 10U);
  }
  size_t n = femu_rtdb_java_double_layout(negative, digits, count, exponent, out);
  assert(n == (size_t)femu_rtdb_java_double_length((uint32_t)count, exponent) + (negative ? 1U : 0U));
  assert(n < FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES);
  assert(out[n] == '\0');
  /* One point, a digit on each side of it, an `E` exactly outside the plain range, and every digit given. */
  size_t points = 0U, marks = 0U, written = 0U;
  size_t start = negative ? 1U : 0U;
  assert(!negative || out[0] == '-');
  for (size_t i = start; i < n; i++) {
    if (out[i] == '.') {
      points++;
      assert(i > start && i + 1U < n && out[i - 1U] >= '0' && out[i - 1U] <= '9');
      assert(out[i + 1U] >= '0' && out[i + 1U] <= '9');
    } else if (out[i] == 'E') {
      marks++;
      assert(points == 1U && i + 1U < n);
    } else if (out[i] == '-') {
      assert(marks == 1U && out[i - 1U] == 'E');
    } else {
      assert(out[i] >= '0' && out[i] <= '9');
      if (marks == 0U) written++;
    }
  }
  assert(points == 1U);
  assert(marks == (femu_rtdb_java_double_is_plain(exponent) ? 0U : 1U));
  assert(written >= count);
}

/* A well-formed UTF-8 sequence at the start of `b` (Unicode 15, table 3-7): its length, or zero. */
static size_t well_formed(const uint8_t *b, size_t len) {
  if (len == 0U) return 0U;
  uint8_t a = b[0];
  if (a <= 0x7FU) return 1U;
  if (a >= 0xC2U && a <= 0xDFU) return len >= 2U && b[1] >= 0x80U && b[1] <= 0xBFU ? 2U : 0U;
  if (a >= 0xE0U && a <= 0xEFU) {
    uint8_t low = a == 0xE0U ? 0xA0U : 0x80U;
    uint8_t high = a == 0xEDU ? 0x9FU : 0xBFU;
    return len >= 3U && b[1] >= low && b[1] <= high && b[2] >= 0x80U && b[2] <= 0xBFU ? 3U : 0U;
  }
  if (a >= 0xF0U && a <= 0xF4U) {
    uint8_t low = a == 0xF0U ? 0x90U : 0x80U;
    uint8_t high = a == 0xF4U ? 0x8FU : 0xBFU;
    return len >= 4U && b[1] >= low && b[1] <= high && b[2] >= 0x80U && b[2] <= 0xBFU && b[3] >= 0x80U && b[3] <= 0xBFU
             ? 4U
             : 0U;
  }
  return 0U;
}

/* Harness 2: the malformed length. */
void proof_rtdb_body_malformed_len(void) {
  uint8_t b[5];
  size_t len = nondet_size();
  __CPROVER_assume(len <= 5U);
  for (size_t i = 0U; i < 5U; i++) b[i] = nondet_u8();
  size_t malformed = femu_rtdb_body_malformed_len(b, len);
  size_t formed = well_formed(b, len);
  assert(malformed <= 3U && malformed <= len);
  assert((malformed == 0U) == (len == 0U || formed > 0U));
  if (len > 0U && malformed == 0U) {
    /* What the decoding copies is the well-formed sequence. */
    assert(femu_utf8_step(b, len, 0U) == formed);
  }
  for (size_t i = 1U; i < malformed; i++) assert((b[i] & 0xC0U) == 0x80U);
  if (malformed > 0U && malformed < len && (b[malformed] & 0xC0U) == 0x80U) {
    /* A continuation byte is left behind only where no sequence could have held it: after a byte that starts
       nothing, after a second byte out of the lead's range, or after the three bytes that are all a truncated
       four-byte sequence may have. */
    assert(malformed == 1U || malformed == 3U);
  }
  /* A surrogate code point in three bytes is one malformed sequence. */
  if (len >= 3U && b[0] == 0xEDU && b[1] >= 0xA0U && b[1] <= 0xBFU && (b[2] & 0xC0U) == 0x80U) {
    assert(malformed == 3U);
  }
}

void proof_rtdb_union_width(void) {
  size_t width, j;
  __CPROVER_assume(width > 1);
  size_t next = femu_rtdb_union_width(width);
  __CPROVER_assume(j < next);
  assert(next < width && next > 0);
  assert(j <= j * 2 && j * 2 < width);
  if (j == next - 1) assert(width - 2 * j == 1 || width - 2 * j == 2);
}
