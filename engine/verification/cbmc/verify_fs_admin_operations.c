#include <assert.h>
#include "femu_firestore_admin.c"

extern uint8_t nondet_byte(void);
extern uint64_t nondet_word(void);
extern double nondet_number(void);

/* Every JSON variant used when parsing a malformed field mode, including zero and nonzero integers and floating point values. */
void proof_fsadmin_operations_truth(void) {
  femu_json_val_t value = {0};
  assert(!fsa_json_truthy(&value));
  uint64_t word = nondet_word();
  value.kind = FEMU_JSON_BOOL;
  value.u.bool_val = (word & 1U) != 0U;
  assert(fsa_json_truthy(&value) == value.u.bool_val);
  value.kind = FEMU_JSON_UINT64;
  value.u.uint64_val = word;
  assert(fsa_json_truthy(&value) == (word > 0U));
  value.kind = FEMU_JSON_INT64;
  value.u.int64_val = (int64_t)word;
  assert(fsa_json_truthy(&value) == (word != 0U));
  value.kind = FEMU_JSON_DOUBLE;
  value.u.double_val = nondet_number();
  assert(fsa_json_truthy(&value) == !(value.u.double_val == 0.0));
  value.kind = FEMU_JSON_STRING;
  uint8_t text = nondet_byte();
  value.u.str_val = (femu_slice_t){&text, word & 1U};
  assert(fsa_json_truthy(&value) == ((word & 1U) == 1U));
  value = (femu_json_val_t){.kind = FEMU_JSON_ARRAY};
  assert(fsa_json_truthy(&value));
  value.kind = FEMU_JSON_OBJECT;
  assert(fsa_json_truthy(&value));
}

/* Only listable, live entries belonging to the requested database may reach the completion filter. A successful mutation must be a completed delete. */
void proof_fsadmin_operations_visibility(void) {
  uint8_t flags = nondet_byte(), kind = nondet_byte();
  bool deleted = (flags & 1U) != 0U, project = (flags & 2U) != 0U, db = (flags & 4U) != 0U;
  bool done = (flags & 8U) != 0U, exists = (flags & 16U) != 0U;
  int32_t filter = (int32_t)(nondet_byte() % 3U) - 1;
  uint32_t visibility = femu_fs_admin_op_visibility(deleted, project, db, kind, filter);
  bool maintenance = kind == FSA_OP_FIELD || kind == FSA_OP_BULK_DELETE || kind == FSA_OP_INDEX ||
                     kind == FSA_OP_EXPORT || kind == FSA_OP_IMPORT;
  assert((visibility != 0U) == (maintenance && !deleted && project && db));
  if (visibility != 0U) assert(visibility == (filter >= 0 ? 2U : 1U));
  uint32_t route = femu_fs_admin_op_route(1U, false, true, false, true, false);
  assert(route == 3U);
  uint32_t result = femu_fs_admin_op_result(route, exists, deleted, done, kind == FSA_OP_INDEX);
  assert((result == 0U) == (exists && done));
  assert((result == 1U) == !exists);
  assert((result == 3U) == (exists && !done));
  assert(femu_fs_admin_op_result(4U, true, false, done, kind == FSA_OP_INDEX) == (kind == FSA_OP_INDEX ? 4U : 3U));
}
