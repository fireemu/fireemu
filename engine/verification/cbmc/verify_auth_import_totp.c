#define FEMU_SCALAR_SCANS 1
#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 256ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U

#include <assert.h>
#include "../../native/base/femu_arena.c"
#include "../../native/crypto/femu_crypto.c"
#include "../../native/services/femu_auth.c"

uint8_t nondet_u8(void);

void proof_auth_import_totp_secret(void) {
  uint8_t input[5];
  size_t size = nondet_u8();
  __CPROVER_assume(size <= sizeof(input));
  for (size_t i = 0U; i < sizeof(input); i++) input[i] = nondet_u8();

  /* The reference stops at the first padding character and decodes either ASCII case. */
  size_t prefix = 0U;
  bool valid = true;
  while (prefix < size && input[prefix] != '=') {
    uint8_t c = input[prefix++];
    valid = valid && ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'));
  }

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 64U)) return;
  femu_slice_t normalized;
  const char *error = auth_import_totp_secret(femu_slice_from_bytes(input, size), &arena, &normalized);
  if (error == NULL) {
    assert(valid);
    assert(normalized.len == prefix);
    for (size_t i = 0U; i < prefix; i++) {
      uint8_t c = input[i];
      unsigned char expected = c >= 'a' && c <= 'z' ? (unsigned char)(c - ('a' - 'A')) : c;
      assert(normalized.ptr[i] == expected);
    }
  } else if (error[0] == '\0') {
    assert(arena.allocation_failed);
  } else {
    assert(!valid);
  }
  femu_arena_destroy(&arena);
}
