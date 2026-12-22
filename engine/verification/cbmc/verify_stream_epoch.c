#include <assert.h>
#include "../../native/services/femu_stream_epoch.h"

bool nondet_bool(void);
uint64_t nondet_u64(void);

void proof_stream_epoch(void) {
  uint64_t seen = nondet_u64(), current = nondet_u64();
  bool web = nondet_bool(), replaced = nondet_bool();
  bool occupied = nondet_bool();
  uint64_t owner = nondet_u64(), project = nondet_u64();
  bool cleared = femu_tx_replaced(occupied, owner, project);
  if (owner != project) assert(!cleared);
  else assert(cleared == occupied);
  bool skip = femu_listen_skip_refresh(web, replaced, seen, current);
  if (replaced || !web) assert(!skip);
  else assert(skip == (seen == current));
  bool auth_present = nondet_bool(), admin_bypass = nondet_bool();
  bool end_user = femu_listen_is_end_user_grpc(web, auth_present, admin_bypass);
  if (web || !auth_present || admin_bypass) assert(!end_user);
  else assert(end_user);
}
