#include <assert.h>
#include "femu_source_display.h"

bool nondet_bool(void);
int64_t nondet_length(void);

void proof_source_display(void) {
  uint8_t c = (uint8_t)nondet_length();
  assert(femu_codebase_byte(c) == ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'));
  bool requested = nondet_bool(), custom = nondet_bool();
  bool isolated = femu_function_workers(requested, custom);
  int64_t count = nondet_length();
  assert(femu_function_limit(isolated, count) == (requested && !custom && count >= 65));
  bool array = nondet_bool();
  assert(femu_function_timer_rows(isolated, array) == (requested && !custom && array));
  if (custom) assert(!isolated);
  else assert(isolated == requested);
  bool waiting = nondet_bool();
  assert(femu_function_wait_recovery(requested, custom, waiting) == (isolated && !waiting));
  bool supervisor = nondet_bool(), started = nondet_bool(), alive = nondet_bool();
  bool available = femu_function_alive(supervisor, started, alive);
  assert(available == (supervisor && !(started && !alive)));
  bool inspection = nondet_bool();
  bool text = nondet_bool();
  bool check_path = !femu_source_from_document(inspection, text);
  assert(check_path == (!inspection || !text));
}
