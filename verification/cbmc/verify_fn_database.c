#include <assert.h>
#include "femu_fn_database_event.h"

void proof_fn_database(size_t len, size_t prefix, size_t suffix, bool changed, bool written, bool actual) {
  bool fits = femu_fn_database_fits(len, prefix, suffix);
  assert(fits == (suffix <= len && prefix <= len - suffix));
  assert(femu_fn_database_fits(1048576U, prefix, suffix) == (suffix <= 1048576U && prefix <= 1048576U - suffix));
  if (fits) assert(prefix + suffix <= len);
  assert(femu_fn_database_accepts(changed, written, actual) == (changed && (actual || written)));
}
