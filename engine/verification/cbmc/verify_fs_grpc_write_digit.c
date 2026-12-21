#include <assert.h>
#include "../../native/services/femu_fs_create_bytes.h"
#include "../../native/services/femu_fs_write_policy.h"
#include "../../native/crypto/generated/FemuCrypto.c"

uint8_t nondet_u8(void);

/* Connect the byte validator to the PAL preconditions on the Write decoder, including both Base64 alphabets. */
void proof_fs_grpc_write_digit(void) {
  uint32_t state = nondet_u8() % 7U;
  uint8_t byte = nondet_u8(), previous = nondet_u8() % 64U;
  uint32_t next = femu_fs_create_bytes_step(state, byte);
  uint32_t normalized = femu_fs_write_char(byte);
  assert((normalized == FEMU_FS_WRITE_NO_BYTE) == (byte == '\r' || byte == '\n' || byte == '='));
  if (normalized == FEMU_FS_WRITE_NO_BYTE) return;
  assert(normalized <= UINT8_MAX);
  uint8_t digit = FemuCrypto_b64std_decode_byte((uint8_t)normalized);
  uint8_t expected = byte == '-' || byte == '_' ? FemuCrypto_b64url_decode_byte(byte) : FemuCrypto_b64std_decode_byte(byte);
  assert(digit == expected);
  assert((next != 6U) == (state < 4U && digit < 64U));
  if (next == 6U) return;
  assert(digit < 64U);
  uint32_t pending = (state * 6U) % 8U;
  assert(pending == 0U || pending == 2U || pending == 4U || pending == 6U);
  uint32_t octet = femu_fs_write_octet(previous, digit, &pending);
  assert(pending == (next * 6U) % 8U);
  if (state == 0U) assert(octet == FEMU_FS_WRITE_NO_BYTE);
  else assert(octet == (uint8_t)((previous * 64U + digit) >> pending));
}
