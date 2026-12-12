#include <assert.h>

#include "../../native/services/femu_listen_ids.h"

size_t nondet_size(void);
uint8_t nondet_byte(void);
int32_t nondet_id(void);
bool nondet_bool(void);

void proof_listen_ids(void) {
  uint8_t used[5];
  size_t count = nondet_size();
  __CPROVER_assume(count <= sizeof(used));
  for (size_t k = 0; k < count; k++) used[k] = nondet_byte();
  size_t gap = femu_listen_first_gap(used, count);
  assert(gap <= count);
  assert(gap == count || used[gap] == 0);
  for (size_t k = 0; k < gap; k++) assert(used[k] != 0);

  int32_t requested = nondet_id();
  bool strict = nondet_bool();
  bool assigned = nondet_bool();
  bool duplicate = nondet_bool();
  bool full = nondet_bool();
  bool missing = nondet_bool();
  uint32_t action = femu_listen_admission(requested, strict, assigned, duplicate, full, missing);
  bool mixed = requested > 0 && strict && assigned;
  bool valid_id = requested >= 0 && !mixed;
  bool collision = requested > 0 && duplicate;
  assert((action == FEMU_LISTEN_NEGATIVE_ID) == (requested < 0));
  assert((action == FEMU_LISTEN_MIXED_IDS) == mixed);
  assert((action == FEMU_LISTEN_DUPLICATE_ID) == (valid_id && collision));
  assert((action == FEMU_LISTEN_FULL) == (valid_id && !collision && full));
  assert((action == FEMU_LISTEN_MISSING_TYPE) == (valid_id && !collision && !full && missing));
  assert((action == FEMU_LISTEN_ADMIT) == (valid_id && !collision && !full && !missing));
}
