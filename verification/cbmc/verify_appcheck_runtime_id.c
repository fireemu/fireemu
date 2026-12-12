#include <assert.h>
#include <stdatomic.h>

/* As in the UI summary harness, only single-threaded registration is exercised. */
#undef atomic_init
#undef atomic_load_explicit
#define atomic_init(object, value) (*(object) = (value))
#define atomic_load_explicit(object, order) (*(object))

#define FEMU_SCALAR_SCANS 1
#include "../../native/services/femu_appcheck.c"
#include "../../native/base/femu_utf8.c"

size_t nondet_size_t(void);
uint8_t nondet_uint8_t(void);
bool nondet_bool(void);

void proof_appcheck_runtime_id(void) {
  uint8_t text[4];
  size_t size = nondet_size_t();
  __CPROVER_assume(size <= sizeof(text));
  bool zero = false;
  for (size_t i = 0U; i < size; i++) {
    text[i] = nondet_uint8_t();
    if (text[i] == 0U) zero = true;
  }
  size_t at = femu_appcheck_id_zero(text, size);
  assert(at <= size && (at < size) == zero);
  if (zero) assert(text[at] == 0U);

  femu_slice_t id = femu_slice_from_bytes(text, size);
  ac_registry_t registry = {.metadata_only = nondet_bool()};
  bool project = nondet_bool();
  bool valid = size > 0U && femu_utf8_validate(text, size);
  bool configured = ac_source_id_ok(&registry, AC_FROM_CONFIG, id, project);
  assert(configured == (valid && (registry.metadata_only || !zero)));
  ac_registration_source_t dynamic = nondet_bool() ? AC_FROM_EXCHANGE : AC_FROM_TEST_MINT;
  bool added = ac_source_id_ok(&registry, dynamic, id, project);
  assert(added == (valid && !femu_utf8_has_control_char(id)));
}
