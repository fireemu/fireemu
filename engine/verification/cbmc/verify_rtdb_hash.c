/* Realtime Database node hashes (native/rtdb/femu_rtdb_hash.c): what the PAL contracts leave open.
 *
 * - The base64 of a digest is 27 characters of the standard alphabet and one `=`, and decodes to the 20 bytes.
 * - A number enters the hashed text as `number:` and 16 lowercase hex digits that spell the bits of its double
 *   value, for every finite double and every integer. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include "cbmc_finite.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../native/rtdb/femu_rtdb_number.c"
#include "../../native/rtdb/femu_rtdb_hash.c"

uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);

/* The sextet of a base64 character (RFC 4648 section 4), or 64 for any other. */
static uint32_t spec_sextet(char c) {
  if (c >= 'A' && c <= 'Z') return (uint32_t)(c - 'A');
  if (c >= 'a' && c <= 'z') return (uint32_t)(c - 'a') + 26U;
  if (c >= '0' && c <= '9') return (uint32_t)(c - '0') + 52U;
  if (c == '+') return 62U;
  if (c == '/') return 63U;
  return 64U;
}

/* Harness 1: the base64 of a digest decodes to the digest. */
void proof_rtdb_hash_base64_round_trip(void) {
  uint8_t digest[FEMU_SHA1_DIGEST_BYTES];
  uint8_t back[21];
  char out[FEMU_RTDB_HASH_CAP];
  for (size_t i = 0U; i < FEMU_SHA1_DIGEST_BYTES; i++) digest[i] = nondet_u8();
  digest_base64(digest, out);
  assert(out[FEMU_RTDB_HASH_LEN] == '\0' && out[FEMU_RTDB_HASH_LEN - 1U] == '=');
  for (size_t group = 0U; group < 7U; group++) {
    uint32_t n = 0U;
    for (size_t k = 0U; k < 4U; k++) {
      uint32_t sextet = group == 6U && k == 3U ? 0U : spec_sextet(out[4U * group + k]);
      assert(sextet < 64U);
      n = n << 6 | sextet;
    }
    back[3U * group] = (uint8_t)(n >> 16);
    back[3U * group + 1U] = (uint8_t)(n >> 8);
    back[3U * group + 2U] = (uint8_t)n;
  }
  for (size_t i = 0U; i < FEMU_SHA1_DIGEST_BYTES; i++) assert(back[i] == digest[i]);
  assert(back[20] == 0U);
}

static uint32_t spec_nibble(uint8_t c) {
  if (c >= '0' && c <= '9') return (uint32_t)(c - '0');
  if (c >= 'a' && c <= 'f') return (uint32_t)(c - 'a') + 10U;
  return 16U;
}

/* The text of `number` is `number:` and the hex of `bits`. */
static void check_number_text(femu_rtdb_number_t number, uint64_t bits) {
  text_t text;
  uint64_t spelled = 0U;
  text_init(&text);
  text_put_number(&text, number);
  assert(!text.failed && text.len == 23U && text.bytes == text.small);
  assert(memcmp(text.bytes, "number:", 7U) == 0);
  for (size_t i = 0U; i < 16U; i++) {
    uint32_t nibble = spec_nibble(text.bytes[7U + i]);
    assert(nibble < 16U);
    spelled = spelled << 4 | nibble;
  }
  assert(spelled == bits);
}

/* Harness 2: a double enters as its bits. */
void proof_rtdb_hash_double_text(void) {
  uint64_t bits = nondet_u64();
  double value;
  femu_rtdb_number_t number;
  memcpy(&value, &bits, sizeof(value));
  __CPROVER_assume((bits >> 52 & 0x7FFU) != 0x7FFU); /* finite */
  assert(femu_rtdb_number_from_f64(value, &number));
  check_number_text(number, bits);
}

/* Harness 3: an integer enters as the bits of the nearest double. */
void proof_rtdb_hash_integer_text(void) {
  int64_t value = nondet_i64();
  double nearest = (double)value;
  uint64_t bits;
  memcpy(&bits, &nearest, sizeof(bits));
  check_number_text(femu_rtdb_number_int(value), bits);
}
