/* Model the JSON number at the REST adapter boundary. The JSON parser and HTTP state machine are exercised by the public differential. */
#include <assert.h>
#include <stdint.h>

#undef memcpy
#undef memset

#include "../../native/pubsub/femu_ps_rest.c"
#include "../../native/pubsub/femu_ps_error.c"

uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);
size_t nondet_size(void);
bool nondet_bool(void);

void proof_ps_rest_unsigned_admission(void) {
  rest_ctx_t ctx = {0};
  femu_json_val_t value = {0};
  uint8_t kind = nondet_u8();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  value.kind = (femu_json_kind_t)kind;
  int64_t signed_number = nondet_i64();
  uint64_t unsigned_number = nondet_u64();
  value.u.uint64_val = unsigned_number;
  if (kind == FEMU_JSON_INT64) value.u.int64_val = signed_number;
  bool is_integer = kind == FEMU_JSON_UINT64 || (kind == FEMU_JSON_INT64 && signed_number >= 0);
  uint64_t number = kind == FEMU_JSON_UINT64 ? unsigned_number : (uint64_t)signed_number;
  if (nondet_bool()) {
    uint32_t prior = (uint32_t)nondet_u64();
    uint32_t out = prior;
    bool ok = parse_u32(&ctx, &value, &out);
    assert(ok == (is_integer && number <= UINT32_MAX));
    assert(ok ? (uint64_t)out == number : out == prior);
  } else {
    size_t prior = nondet_size();
    size_t out = prior;
    bool ok = parse_usize(&ctx, &value, &out);
    assert(ok == (is_integer && number <= SIZE_MAX));
    assert(ok ? (uint64_t)out == number : out == prior);
  }
  femu_ps_buf_free(&ctx.error.message);
}
