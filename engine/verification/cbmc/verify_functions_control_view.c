#include <assert.h>
#include <string.h>
#include "femu_functions_control_view.h"

uint8_t nondet_byte(void);

void proof_functions_control_view(void) {
  uint8_t tail[9];
  for (size_t i = 0U; i < sizeof(tail); i++) tail[i] = nondet_byte();
  size_t length = nondet_byte();
  __CPROVER_assume(length <= sizeof(tail));
  uint8_t view = femu_fn_control_view(tail, length);
  assert((view == FEMU_FN_VIEW_STATUS) == (length == 0U));
  assert((view == FEMU_FN_VIEW_LOGS) == (length == 5U && memcmp(tail, "/logs", 5U) == 0));
  assert((view == FEMU_FN_VIEW_HISTORY) == (length == 8U && memcmp(tail, "/history", 8U) == 0));
  assert(view == FEMU_FN_VIEW_MISSING || view == FEMU_FN_VIEW_STATUS ||
         view == FEMU_FN_VIEW_LOGS || view == FEMU_FN_VIEW_HISTORY);
}
