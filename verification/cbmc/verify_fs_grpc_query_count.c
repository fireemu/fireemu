#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"
#include "../../native/json/femu_json.c"

bool nondet_bool(void);
uint8_t nondet_u8(void);
int64_t nondet_i64(void);

/* WebChannel accepts direct and wrapped integers as well as decimal text. A missing or null value supplies zero. */
void proof_fs_grpc_query_count(void) {
  int64_t number = nondet_i64();
  uint8_t byte = nondet_u8();
  femu_json_val_t integer = {.kind = FEMU_JSON_INT64, .u.int64_val = number};
  femu_json_val_t text = {.kind = FEMU_JSON_STRING, .u.str_val = {.ptr = &byte, .len = 1U}};
  femu_json_val_t null = {.kind = FEMU_JSON_NULL};
  femu_json_val_t boolean = {.kind = FEMU_JSON_BOOL};
  const femu_json_val_t *value = nondet_bool() ? &integer : nondet_bool() ? &text : nondet_bool() ? &null : &boolean;
  /* Keep one address behind the union so CBMC tracks the member through all four choices. */
  femu_json_val_t leaf = *value;
  bool wrapped = nondet_bool(), present = nondet_bool();
  femu_json_member_t member = {.key = femu_slice_from_cstr("value"), .value = &leaf};
  femu_json_val_t wrapper = {.kind = FEMU_JSON_OBJECT, .u.object_val = {&member, present ? 1U : 0U}};
  const femu_json_val_t *input = wrapped ? &wrapper : present ? &leaf : NULL;
  int64_t result = -1;
  bool ok = wc_listen_int32(input, &result);
  if (!present || value == &null) {
    assert(ok && result == 0);
  } else if (value == &integer) {
    assert(ok == (number >= INT32_MIN && number <= INT32_MAX));
    assert(!ok || result == number);
  } else if (value == &text) {
    assert(ok == (byte >= '0' && byte <= '9'));
    assert(!ok || result == byte - '0');
  } else {
    assert(!ok);
  }
}
