#include <assert.h>
#include "../../native/pubsub/femu_ps_error.c"
#include "../../native/io/femu_config.c"

bool nondet_bool(void);
unsigned nondet_count(void);

static void check_note(void *context, const char *text) {
  unsigned *count = context;
  assert(*count < 2U);
  if (*count == 0U) assert(text[0] == 'a' && text[1] == '\0');
  else assert(text[0] == 'b' && text[1] == 'c' && text[2] == '\0');
  ++*count;
}

void proof_cli_config_notes(void) {
  femu_ps_buf_t pending;
  femu_ps_buf_init(&pending);
  unsigned sent = 0U;
  cfg_ctx_t cfg = {NULL, NULL, 0U, check_note, &sent, NULL};
  unsigned count = nondet_count();
  __CPROVER_assume(count <= 2U);
  if (count >= 1U) collect_note(&pending, "a");
  if (count >= 2U) collect_note(&pending, "bc");
  bool valid = nondet_bool();
  if (nondet_bool()) pending.failed = true;
  bool publish = valid && !pending.failed;
  bool result = finish_notes(&cfg, &pending, valid);
  assert(result == publish);
  assert(sent == (publish ? count : 0U));
  assert(pending.ptr == NULL && pending.len == 0U && pending.cap == 0U);
}
