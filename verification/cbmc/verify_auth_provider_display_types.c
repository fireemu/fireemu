#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/json/femu_json.c"
#include "../../native/services/femu_auth.c"

unsigned int nondet_uint(void);
_Bool nondet_bool(void);

void proof_auth_provider_display_types(void) {
  femu_json_val_t values[2] = {0};
  femu_json_member_t fields[2] = {0};
  const char *keys[] = {"displayName", "photoUrl"};
  bool good[2], empty[2];
  uint8_t byte = 'x';
  size_t count = 0;
  for (size_t i = 0; i < 2; i++) {
    unsigned int kind = nondet_uint();
    __CPROVER_assume(kind <= FEMU_JSON_UINT64);
    bool present = nondet_bool();
    values[i].kind = (femu_json_kind_t)kind;
    values[i].u.str_val = (femu_slice_t){&byte, nondet_bool() ? 0U : 1U};
    good[i] = !present || kind == FEMU_JSON_NULL || kind == FEMU_JSON_STRING;
    empty[i] = present && kind == FEMU_JSON_STRING && values[i].u.str_val.len == 0U;
    if (present) fields[count++] = (femu_json_member_t){femu_slice_from_cstr(keys[i]), &values[i]};
  }
  femu_json_val_t item = {.kind = FEMU_JSON_OBJECT, .u.object_val = {fields, count}};
  auth_idp_info_t provider = {0};
  const char *error = auth_batch_provider_display(&item, &provider);
  assert((error == NULL) == (good[0] && good[1]));
  if (!good[0]) assert(strcmp(error, "INVALID_ARGUMENT : displayName must be a string") == 0);
  else if (!good[1]) assert(strcmp(error, "INVALID_ARGUMENT : photoUrl must be a string") == 0);
  else {
    assert(provider.display_name_empty == empty[0]);
    assert(provider.photo_url_empty == empty[1]);
  }
}
