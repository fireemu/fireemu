#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth_config.c"
#include "../../native/json/femu_json.c"
#include "../../native/base/femu_arena.c"

int64_t nondet_authcfg_i64(void);
bool nondet_authcfg_bool(void);

/* Exercise the actual arena fast path and exhausted-budget path, without permitting backing chunks to escape the harness. */
void proof_authcfg_json(void) {
  _Alignas(16) uint8_t backing[512];
  femu_arena_chunk_t chunk = {.data = backing, .cap = sizeof(backing)};
  bool exhausted = nondet_authcfg_bool();
  femu_arena_t arena = {.head = &chunk, .curr = &chunk, .max_total_bytes = exhausted ? 1U : sizeof(backing)};
  int64_t n = nondet_authcfg_i64();
  const femu_json_val_t *number = cj_int(&arena, n);
  if (exhausted) {
    assert(number == NULL && arena.allocation_failed);
    assert(cj_cstr(&arena, "v") == NULL);
    assert(cj_setc(&arena, NULL, "k", NULL) == NULL);
    return;
  }
  assert(number != NULL && number->kind == FEMU_JSON_INT64 && number->u.int64_val == n);
  assert(!cj_is_obj(number) && !cj_is_null(number));
  femu_json_val_t explicit_null = {.kind = FEMU_JSON_NULL};
  assert(cj_is_null(NULL) && cj_is_null(&explicit_null) && !cj_is_obj(&explicit_null) && !cj_is_obj(NULL));

  const femu_json_val_t *text = cj_cstr(&arena, "v");
  assert(text != NULL && text->kind == FEMU_JSON_STRING && text->u.str_val.len == 1U && text->u.str_val.ptr[0] == 'v');
  const femu_json_val_t *empty = cj_str(&arena, (femu_slice_t){0});
  assert(empty != NULL && empty->kind == FEMU_JSON_STRING && empty->u.str_val.len == 0U && empty->u.str_val.ptr != NULL);

  const femu_json_val_t *first = cj_setc(&arena, NULL, "k", number);
  assert(cj_is_obj(first) && !cj_is_null(first) && first->u.object_val.count == 1U);
  assert(cj_get(first, "k") == number && cj_get(first, "x") == NULL);
  const femu_json_val_t *second = cj_setc(&arena, first, "k", text);
  assert(cj_is_obj(second) && second->u.object_val.count == 1U && cj_get(second, "k") == text);
  const femu_json_val_t *third = cj_setc(&arena, second, "k", NULL);
  assert(cj_is_obj(third) && third->u.object_val.count == 0U && cj_get(third, "k") == NULL);
  assert(cj_get(first, "k") == number && cj_get(second, "k") == text);
  assert(!arena.allocation_failed && arena.total_used <= sizeof(backing));
}
