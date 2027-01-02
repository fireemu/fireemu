#include <assert.h>
#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_format.c"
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
  uint8_t bytes[3];
  size_t start = nondet_count();
  __CPROVER_assume(start < sizeof(bytes));
  size_t expected = sizeof(bytes);
  for (size_t i = 0U; i < sizeof(bytes); ++i) {
    bytes[i] = (uint8_t)nondet_count();
    if (i >= start && bytes[i] == 0U && expected == sizeof(bytes)) expected = i + 1U;
  }
  assert(femu_config_note_next(bytes, sizeof(bytes), start) == expected);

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
