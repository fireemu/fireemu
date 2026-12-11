#define FEMU_SCALAR_SCANS 1
#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 256ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U

#include <assert.h>
#include "../../native/base/femu_arena.c"
#include "../../native/crypto/femu_crypto.c"
#include "../../native/services/femu_auth.c"

uint8_t nondet_u8(void);

void proof_cli_auth_artifact_totp(void) {
  uint8_t input[5];
  const size_t size = nondet_u8();
  __CPROVER_assume(size <= sizeof(input));
  for (size_t i = 0U; i < sizeof(input); i++) input[i] = nondet_u8();
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 64U)) return;
  femu_slice_t normalized = {0};
  assert(!auth_artifact_totp_key(femu_slice_from_bytes(input, size), &arena, &normalized));
  assert(normalized.ptr == NULL && normalized.len == 0U);
  femu_arena_destroy(&arena);
}

void proof_cli_auth_artifact_control_characters(void) {
  const uint8_t ascii = nondet_u8();
  __CPROVER_assume(ascii <= 0x7FU);
  const uint8_t ascii_text[3] = {'a', ascii, 'z'};
  assert(auth_has_control_character(femu_slice_from_bytes(ascii_text, sizeof(ascii_text))) ==
         (ascii <= 0x1FU || ascii == 0x7FU));

  const uint8_t continuation = nondet_u8();
  __CPROVER_assume(continuation >= 0x80U && continuation <= 0xBFU);
  const uint8_t utf8_text[4] = {'a', 0xC2U, continuation, 'z'};
  assert(auth_has_control_character(femu_slice_from_bytes(utf8_text, sizeof(utf8_text))) ==
         (continuation <= 0x9FU));
}
