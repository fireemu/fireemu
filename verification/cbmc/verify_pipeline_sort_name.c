#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 256ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U
#include <assert.h>
#undef memcpy
#undef memmove
#undef memset
#include "../../native/base/femu_arena.c"
/* The arena has its own proofs. Here an allocation fails or is a fresh object, and malloc may fail. */
static void *fresh_allocation(femu_arena_t *arena, size_t bytes, size_t align) {
  (void)align;
  void *memory = malloc(bytes);
  if (!memory) arena->allocation_failed = true;
  return memory;
}
#define femu_arena_alloc_aligned fresh_allocation
#include "../../native/base/femu_utf8.c"
#include "../../native/codec/generated/FemuPbWire.c"
#include "../../native/json/femu_json.c"
#include "../../native/services/femu_services.c"

void proof_pipeline_sort_name(bool descending, size_t i, size_t j, uint8_t a, uint8_t b, bool prefix, bool second, bool reverse, uint8_t c, uint8_t d, bool missing, size_t count) {
  assert(femu_pipeline_project_before_sort(i, j, count) == (i != 0U && j > i && count >= 1U));
  const uint8_t x[] = {'a', a}, y[] = {'a', b};
  fs_pipeline_order_t orders[] = {{.descending = descending}, {.descending = reverse}};
  femu_slice_t left_keys[] = {femu_slice_from_bytes(x, prefix ? 1U : 2U), femu_slice_from_bytes(&c, 1U)};
  femu_slice_t right_keys[] = {femu_slice_from_bytes(y, 2U), femu_slice_from_bytes(&d, 1U)};
  if (missing) {
    left_keys[0] = (femu_slice_t){0};
    right_keys[0] = (femu_slice_t){0};
  }
  size_t width = second ? 2U : 1U;
  fs_pipeline_sort_item_t left = {.keys = left_keys, .ordinal = i, .orders = orders, .width = width};
  fs_pipeline_sort_item_t right = {.keys = right_keys, .ordinal = j, .orders = orders, .width = width};
  int result = fs_pipeline_sort_cmp(&left, &right);
  if (!missing && (prefix || a < b)) assert(result == (descending ? 1 : -1));
  else if (!missing && a > b) assert(result == (descending ? -1 : 1));
  else if (second && c < d) assert(result == (reverse ? 1 : -1));
  else if (second && c > d) assert(result == (reverse ? -1 : 1));
  else assert(result == (i < j ? -1 : i > j ? 1 : 0));
  assert(result == -fs_pipeline_sort_cmp(&right, &left));
}

/* Called once per constant direction, so the JSON writer's loops run over known text. */
static void check_direction(bool sort, unsigned depth, uint8_t wire, const char *direction, const char *expected) {
  grpc_pb_field_t field = {.number = 17U, .wire_type = wire, .bytes = femu_slice_from_cstr(direction)};
  bool accepted = fs_pg_supported_value(field.number, field.wire_type, depth, sort);
  assert(accepted == (wire == 2U && depth == 1U && sort));
  if (!accepted) return;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 128U)) return;
  svc_buf_t out;
  sbuf_init(&out, &arena, 32U);
  bool ok = fs_pg_atom(&out, &field);
  if (ok) {
    assert(out.len == strlen(expected));
    assert(memcmp(out.buf, expected, out.len) == 0);
  } else assert(out.oom);
  sbuf_free(&out);
  femu_arena_destroy(&arena);
}

void proof_pipeline_sort_direction(bool sort, unsigned depth, uint8_t wire, bool descending) {
  if (descending) check_direction(sort, depth, wire, "descending", "{\"stringValue\":\"descending\"}");
  else check_direction(sort, depth, wire, "ascending", "{\"stringValue\":\"ascending\"}");
}
