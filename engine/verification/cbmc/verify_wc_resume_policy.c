#include <assert.h>

#include "../../native/services/femu_wc_document_resume_policy.h"

bool nondet_bool(void);
uint64_t nondet_u64(void);

void proof_wc_resume_action(void) {
  bool valid = nondet_bool();
  bool refuse_invalid = nondet_bool();
  uint64_t version = nondet_u64();
  uint64_t current = nondet_u64();
  uint32_t action = femu_wc_resume_action(valid, refuse_invalid, version, current);

  assert(femu_wc_resume_action(false, false, version, current) == FEMU_WC_RESUME_RESET);
  assert(femu_wc_resume_action(false, true, version, current) == FEMU_WC_RESUME_REFUSE);
  assert(femu_wc_resume_action(true, refuse_invalid, 1U, 2U) == FEMU_WC_RESUME_RESET);
  assert((action == FEMU_WC_RESUME_ACCEPT) == (valid && version == current));
  assert((action == FEMU_WC_RESUME_REFUSE) == (!valid && refuse_invalid));
  assert((action == FEMU_WC_RESUME_RESET) == ((!valid && !refuse_invalid) || (valid && version != current)));
}
