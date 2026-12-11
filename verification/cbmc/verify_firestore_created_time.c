#include <assert.h>
#include "../../native/io/femu_clock.c"
#include "../../native/services/femu_services.c"

_Bool nondet_bool(void);
uint8_t nondet_uint8(void);

void proof_firestore_created_time(void) {
  femu_services_t svc = {0};
  femu_cow_btree_t tree = {0};
  svc.firestore_store = &tree;
  svc.has_grpc_fs_created_ns = nondet_bool();
  svc.has_fs_created_ns = nondet_bool();
  uint8_t request = nondet_uint8(), configured = nondet_uint8(), fallback = nondet_uint8();
  __CPROVER_assume(request <= 2U && configured <= 2U && fallback <= 2U);
  svc.grpc_fs_created_ns = femu_i128_from_i64((int64_t)configured);
  svc.fs_created_ns = femu_i128_from_i64((int64_t)fallback);
  femu_i128_t read = femu_i128_from_i64((int64_t)request);
  femu_i128_t now = femu_i128_from_i64(2LL);
  femu_slice_t empty = femu_slice_from_bytes(NULL, 0U);
  const femu_cow_btree_t *out = NULL;
  femu_svc_err_t result = resolve_read_time_tree(&svc, empty, empty, read, now, &out);
  bool valid = svc.has_grpc_fs_created_ns ? request >= configured : !svc.has_fs_created_ns || request >= fallback;
  assert((result == FEMU_SVC_OK) == valid);
  if (valid) assert(out == &tree);
#ifdef FEMU_CBMC_COVER
  __CPROVER_cover(valid && svc.has_grpc_fs_created_ns);
  __CPROVER_cover(!valid && svc.has_grpc_fs_created_ns);
  __CPROVER_cover(valid && !svc.has_grpc_fs_created_ns && svc.has_fs_created_ns);
  __CPROVER_cover(!valid && !svc.has_grpc_fs_created_ns && svc.has_fs_created_ns);
  __CPROVER_cover(valid && !svc.has_grpc_fs_created_ns && !svc.has_fs_created_ns);
#endif
}
