#include <assert.h>
#include "../../native/services/femu_services.c"

void proof_fn_mask_point(double x, double y, double u, double v) {
  femu_value_t a = {.kind = FEMU_VAL_GEOPOINT, .u.geopoint_val = {.latitude = x, .longitude = y}};
  femu_value_t b = {.kind = FEMU_VAL_GEOPOINT, .u.geopoint_val = {.latitude = u, .longitude = v}};
  assert(femu_fs_stored_equal(&a, &b) == !(x != u || y != v));
}
