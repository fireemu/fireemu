#include <assert.h>
#include "femu_functions_task_lookup.h"
#include "femu_fn_task_timeout.h"

static void check_name(const char *queue, const char *prefix, femu_slice_t suffix, femu_slice_t leaf) {
  size_t head = strlen(queue) + 1U, path = strlen(prefix);
  femu_mut_slice_t key = femu_fn_task_new_key(queue, prefix, suffix);
  assert(key.ptr != NULL && key.len == head + path + suffix.len);
  assert(memcmp(key.ptr, queue, head) == 0);
  femu_slice_t view = femu_fn_task_key_view(key);
  assert(view.ptr == key.ptr && view.len == key.len);
  femu_slice_t full = femu_fn_task_key_name(key);
  assert(full.ptr == key.ptr + head && full.len == path + suffix.len);
  assert(memcmp(full.ptr, prefix, path) == 0);
  if (suffix.len != 0U) assert(memcmp(full.ptr + path, suffix.ptr, suffix.len) == 0);
  femu_slice_t id = femu_fn_task_leaf(full);
  assert(id.ptr == key.ptr + key.len - leaf.len && femu_slice_eq(id, leaf));
  free(key.ptr);
}

int main(void) {
  for (uint32_t ms = 1; ms <= 60001; ms += 3) {
    for (uint64_t sec = 1; sec <= 61; sec++) {
      assert(femu_fn_task_budget_ms(ms, sec) == (ms < sec * 1000 ? ms : sec * 1000));
    }
    assert(femu_fn_task_budget_ms(ms, UINT64_MAX) == ms);
  }
  static const uint8_t embedded[] = {'/', 0, '/', 'a', 0, 'b'};
  uint8_t bad[] = {'q', 'r'};
  femu_slice_t empty = {0};
  assert(femu_fn_task_key_name((femu_mut_slice_t){bad, sizeof(bad)}).ptr == NULL);
  assert(femu_fn_task_leaf(empty).ptr == NULL);
  assert(femu_fn_task_leaf_offset(bad, 0U) == 0U);
  assert(femu_fn_task_key_size(2U, SIZE_MAX - 2U, 0U, SIZE_MAX) == SIZE_MAX);
  assert(femu_fn_task_key_size(2U, SIZE_MAX - 1U, 1U, SIZE_MAX) == 0U);
  assert(femu_fn_task_key_size(2U, 1U, SIZE_MAX - 3U, SIZE_MAX) == SIZE_MAX);
  assert(femu_fn_task_key_size(2U, 1U, SIZE_MAX - 1U, SIZE_MAX) == 0U);
  assert(femu_fn_task_new_key("q", "prefix/", (femu_slice_t){bad, SIZE_MAX - 2U}).ptr == NULL);
  check_name("q", "", empty, empty);
  check_name("q", "/", empty, empty);
  check_name("q", "", femu_slice_from_cstr("/"), empty);
  check_name("q", "", femu_slice_from_cstr("a"), femu_slice_from_cstr("a"));
  check_name("q", "", femu_slice_from_cstr("legacy/a//"), empty);
  check_name("longer", "prefix/", femu_slice_from_cstr("id"), femu_slice_from_cstr("id"));
  check_name("q", "", femu_slice_from_bytes(embedded, sizeof(embedded)), femu_slice_from_bytes(embedded + 3U, 3U));
  for (unsigned b = 0U; b <= UINT8_MAX; b++) {
    uint8_t bytes[] = {'a', (uint8_t)b, 'b'};
    size_t offset = b == '/' ? 2U : 0U;
    assert(femu_fn_task_leaf_offset(bytes, sizeof(bytes)) == offset);
    assert(femu_fn_task_queue_end(bytes, sizeof(bytes)) == (b == 0U ? 1U : sizeof(bytes)));
  }
  return 0;
}
