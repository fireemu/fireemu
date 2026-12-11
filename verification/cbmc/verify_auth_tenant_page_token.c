#define FEMU_SCALAR_SCANS 1

#include <assert.h>

#include "../../native/base/femu_utf8.c"
#include "../../native/rtdb/femu_rtdb_request.c"

extern bool nondet_bool(void);

static uint8_t blocks[2][16];
static size_t block_count;

/* Two bounded byte buffers with the same allocation-failure contract as the arena. */
void *femu_arena_alloc_aligned(femu_arena_t *arena, size_t size, size_t alignment) {
  (void)alignment;
  assert(block_count < sizeof(blocks) / sizeof(blocks[0]) && size <= sizeof(blocks[0]));
  if (nondet_bool()) {
    arena->allocation_failed = true;
    return NULL;
  }
  return blocks[block_count++];
}

void proof_auth_tenant_page_token_decode(void) {
  const uint8_t mixed[] = {'%', '7', 'A', '%'};
  const uint8_t invalid_utf8[] = {'%', 'F', 'F'};
  const bool bad_utf8 = nondet_bool();
  const uint8_t *input = bad_utf8 ? invalid_utf8 : mixed;
  size_t length = bad_utf8 ? sizeof(invalid_utf8) : sizeof(mixed);
  femu_arena_t arena = {0};
  femu_slice_t token;
  if (femu_rtdb_percent_decode(input, length, true, &arena, &token)) {
    if (bad_utf8) {
      assert(token.len == 3U && token.ptr[0] == 0xEFU && token.ptr[1] == 0xBFU && token.ptr[2] == 0xBDU);
    } else {
      assert(token.len == 2U && token.ptr[0] == 'z' && token.ptr[1] == '%');
    }
  } else {
    assert(arena.allocation_failed);
  }
}
