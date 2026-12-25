#include <assert.h>

#include "../../native/services/femu_listen_query.h"

bool nondet_bool(void);
size_t nondet_size(void);

void proof_listen_query(void) {
  bool parent = nondet_bool(), project = nondet_bool(), database = nondet_bool();
  bool structured = nondet_bool(), descendants = nondet_bool();
  size_t count = nondet_size();
  uint32_t scope = femu_listen_query_scope(parent, project, database, structured, count, descendants);
  bool local = parent && project && database;
  bool valid = local && structured && count <= 1;
  assert((scope == FEMU_QUERY_BAD_PARENT) == !parent);
  assert((scope == FEMU_QUERY_FOREIGN_PARENT) == (parent && !(project && database)));
  assert((scope == FEMU_QUERY_MISSING) == (local && !structured));
  assert((scope == FEMU_QUERY_MULTIPLE) == (local && structured && count > 1));
  assert((scope == FEMU_QUERY_DIRECT) == (valid && count == 1 && !descendants));
  assert((scope == FEMU_QUERY_DESCENDANTS) == (valid && (count == 0 || descendants)));
}
