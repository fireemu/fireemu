#include <assert.h>
#include "femu_arena.c"
#include "femu_firestore_admin.c"

extern uint8_t nondet_byte(void);
extern uint64_t nondet_word(void);

/* One symbolic byte on either side of the slash, with a one-byte-short arena, exact space or an empty prefix. */
void proof_fsadmin_batch_join(void) {
  uint8_t first = nondet_byte(), second = nondet_byte();
  femu_slice_t prefix = {&first, 1U}, name = {&second, 1U};
  _Alignas(16) uint8_t storage[16] = {0};
  femu_arena_chunk_t chunk = {.data = storage, .cap = sizeof(storage)};
  bool fit = nondet_byte() != 0;
  femu_arena_t arena = {.head = &chunk, .curr = &chunk, .max_total_bytes = fit ? 4U : 3U};
  femu_slice_t borrowed = fsa_join_prefix(&arena, (femu_slice_t){0}, name);
  assert(borrowed.ptr == name.ptr && borrowed.len == 1U && arena.total_used == 0U);
  femu_slice_t joined = fsa_join_prefix(&arena, prefix, name);
  if (fit) {
    assert(joined.ptr == storage && joined.len == 3U && arena.total_used == 4U);
    assert(storage[0] == first && storage[1] == '/' && storage[2] == second && storage[3] == 0U);
  } else {
    assert(joined.ptr == NULL && joined.len == 0U && arena.total_used == 0U && arena.allocation_failed);
  }
}

/* The storage byte budget spans all files. A zero remainder permits the empty output but requires a nonzero probe limit. */
void proof_fsadmin_batch_budget(void) {
  uint64_t used = nondet_word() % 1073741825ULL, bytes = nondet_word();
  uint64_t old = used, room = 1073741824ULL - old;
  uint64_t limit = femu_fs_batch_read_limit(used);
  assert(limit > 0U && limit == (room == 0U ? 1U : room));
  bool found = nondet_byte() != 0U, oversized = bytes > limit;
  uint32_t issue = femu_fs_batch_read(&used, found, oversized, bytes);
  assert(issue == (!found ? 1U : bytes > room ? 2U : 0U));
  assert(used <= 1073741824ULL && used == (issue ? old : old + bytes));
  size_t documents = 999999U + (nondet_byte() % 3U);
  assert(femu_fs_batch_document_room(documents, 1000000U) == (documents == 999999U ? 1U : 0U));
}
