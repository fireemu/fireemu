#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

unsigned int nondet_uint(void);
_Bool nondet_bool(void);

/* Model two independent lookups. CBMC 6.11 loses the member pointer in the JSON union. */
static femu_json_val_t item, name, photo;
static bool has_name, has_photo;

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  assert(obj == &item);
  if (femu_slice_eq(key, femu_slice_from_cstr("displayName"))) return has_name ? &name : NULL;
  assert(femu_slice_eq(key, femu_slice_from_cstr("photoUrl")));
  return has_photo ? &photo : NULL;
}

static void init_field(femu_json_val_t *field, uint8_t *byte) {
  unsigned int kind = nondet_uint();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  field->kind = (femu_json_kind_t)kind;
  field->u.str_val = (femu_slice_t){byte, nondet_bool() ? 0U : 1U};
}

static void check_field(femu_slice_t out, bool empty, bool present, const femu_json_val_t *field) {
  bool string = present && field->kind == FEMU_JSON_STRING;
  assert(out.ptr == (string ? field->u.str_val.ptr : NULL));
  assert(out.len == (string ? field->u.str_val.len : 0U));
  assert(empty == (string && field->u.str_val.len == 0U));
}

void proof_auth_provider_display_types(void) {
  uint8_t x = 'x', y = 'y';
  init_field(&name, &x);
  init_field(&photo, &y);
  has_name = nondet_bool();
  has_photo = nondet_bool();
  item.kind = FEMU_JSON_OBJECT;
  bool good_name = !has_name || name.kind == FEMU_JSON_NULL || name.kind == FEMU_JSON_STRING;
  bool good_photo = !has_photo || photo.kind == FEMU_JSON_NULL || photo.kind == FEMU_JSON_STRING;

  auth_idp_info_t provider = {0};
  const char *error = auth_batch_provider_display(&item, &provider);
  assert((error == NULL) == (good_name && good_photo));
  if (!good_name) assert(strcmp(error, "INVALID_ARGUMENT : displayName must be a string") == 0);
  else if (!good_photo) assert(strcmp(error, "INVALID_ARGUMENT : photoUrl must be a string") == 0);
  else {
    check_field(provider.display_name, provider.display_name_empty, has_name, &name);
    check_field(provider.photo_url, provider.photo_url_empty, has_photo, &photo);
  }
}
