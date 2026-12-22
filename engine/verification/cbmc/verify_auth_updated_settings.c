#include <assert.h>
#include "../../native/services/femu_auth_settings_pal.h"

int64_t nondet_version(void);
size_t nondet_count(void);
_Bool nondet_bool(void);

void proof_auth_updated_settings(void) {
  const int64_t version = nondet_version();
  const size_t root = nondet_count(), project = nondet_count(), namespaces = nondet_count();
  const bool same = nondet_bool();
  const bool valid = femu_auth_settings_envelope(version, root, project, namespaces, same);
  assert(valid == (version >= 1 && version <= 2 && same && root == 4U && project == 1U && namespaces == 0U));

  const size_t fields = nondet_count(), known = nondet_count(), capacity = nondet_count();
  const bool supported = femu_auth_settings_members(fields, known, capacity);
  if (supported) {
    assert(fields > 0U && fields == known && known <= capacity);
  } else {
    assert(fields == 0U || fields != known || fields > capacity);
  }
}
