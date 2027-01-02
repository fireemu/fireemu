#include <assert.h>
#include <string.h>
/* The clock uses the compiler spelling of memcpy for a signed 128-bit bit cast. */
#undef memcpy
#define __builtin_memcpy memcpy
#include "../../native/io/femu_clock.c"
#undef __builtin_memcpy
#include "../../native/wire/femu_wire.c"
#include "../../native/services/femu_services.c"

_Bool nondet_bool(void);
uint8_t nondet_uint8(void);

void proof_firestore_created_time(void) {
  femu_services_t svc = {0};
  femu_cow_btree_t tree = {0};
  svc.firestore_store = &tree;
  svc.fs_created_configured = nondet_bool();
  svc.profile.production_exact = nondet_bool();
  svc.has_grpc_fs_created_ns = nondet_bool();
  svc.has_fs_created_ns = nondet_bool();
  uint8_t request = nondet_uint8(), configured = nondet_uint8(), fallback = nondet_uint8();
  __CPROVER_assume(request <= 3U && configured <= 2U && fallback <= 2U);
  /* Retain the original nanosecond inputs and also exercise accepted microsecond boundaries. */
  int64_t unit = nondet_bool() ? 1LL : 1000LL;
  svc.grpc_fs_created_ns = femu_i128_from_i64(configured * unit);
  svc.fs_created_ns = femu_i128_from_i64(fallback * unit);
  femu_i128_t read = femu_i128_from_i64(request * unit);
  femu_i128_t now = femu_i128_from_i64(2LL * unit);
  femu_slice_t empty = femu_slice_from_bytes(NULL, 0U);
  const femu_cow_btree_t *out = NULL;
  femu_svc_err_t result = resolve_read_time_tree(&svc, empty, empty, read, now, &out);
  /* All requests are within retention. Only exact reads enforce the microsecond creation floor. */
  bool exact = svc.fs_created_configured || svc.profile.production_exact;
  int64_t origin = svc.has_grpc_fs_created_ns ? configured : svc.has_fs_created_ns ? fallback : 0;
  bool created = !exact || request * unit >= (origin * unit / 1000LL) * 1000LL;
  bool precise = unit == 1000LL || request == 0U;
  bool valid = precise && request <= 2U && created;
  assert((result == FEMU_SVC_OK) == valid);
  if (!valid) assert(result == FEMU_SVC_ERR_INVALID_ARGUMENT);
  if (valid) assert(out == &tree);
#ifdef FEMU_CBMC_COVER
  __CPROVER_cover(valid && svc.has_grpc_fs_created_ns);
  __CPROVER_cover(precise && request <= 2U && !created && svc.has_grpc_fs_created_ns);
  __CPROVER_cover(valid && !svc.has_grpc_fs_created_ns && svc.has_fs_created_ns);
  __CPROVER_cover(precise && request <= 2U && !created && !svc.has_grpc_fs_created_ns && svc.has_fs_created_ns);
  __CPROVER_cover(valid && !svc.has_grpc_fs_created_ns && !svc.has_fs_created_ns);
  __CPROVER_cover(!precise && created && request <= 2U);
  __CPROVER_cover(precise && created && request > 2U);
#endif
}
