#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

_Bool nondet_bool(void);

void proof_auth_batch_primary_phone_uid_policy(void) {
  femu_cow_btree_t tree = {0};
  auth_user_rec_t row = {0};
  row.uid = femu_slice_from_cstr("synthetic");
  row.phone_number = femu_slice_from_cstr("+15550000101");
  bool exists = nondet_bool(), overwrite = nondet_bool();
  char why[16];
  const char *refusal = auth_batch_row_conflict(&tree, &row, exists, overwrite, nondet_bool(), NULL, why, sizeof(why));
  assert((refusal != NULL) == (exists && !overwrite));
}
