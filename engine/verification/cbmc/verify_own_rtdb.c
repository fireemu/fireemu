/* Check first-key selection and the renderer's storage choice. The actual snprintf bytes are checked against the adapter. */
#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/base/femu_utf8.c"
#include "../../native/rtdb/femu_rtdb_key.c"
#include "../../native/rtdb/femu_rtdb_body.c"

size_t nondet_size(void);
_Bool nondet_bool(void);

void proof_own_rtdb(void) {
  const uint8_t valid[] = ".sv";
  const uint8_t invalid[] = "#";
  const uint8_t other[] = "x";
  _Bool first = nondet_bool();
  _Bool second = nondet_bool();
  femu_rtdb_json_key_at_t keys[] = {
    {first ? invalid : valid, first ? 1U : 3U, nondet_size(), nondet_size(), 0U},
    {second ? invalid : other, 1U, nondet_size(), nondet_size(), 1U}
  };
  size_t count = nondet_size();
  __CPROVER_assume(count <= 2U);
  femu_rtdb_json_diag_t diag = femu_rtdb_json_key_diag(keys, count);
  char text[FEMU_RTDB_JSON_DIAG_BYTES];
  if ((count > 0U && first) || (count > 1U && second)) {
    size_t index = first ? 0U : 1U;
    assert(diag.kind == FEMU_RTDB_DIAG_KEY);
    assert(diag.line == keys[index].line && diag.column == keys[index].column);
    assert(femu_rtdb_json_render_diag(diag, text) == text);
  } else {
    assert(diag.kind == FEMU_RTDB_DIAG_NONE && !diag.line && !diag.column);
    assert(femu_rtdb_json_render_diag(diag, NULL)[0] == 0);
  }
  diag.kind = nondet_bool() ? FEMU_RTDB_DIAG_SYNTAX : FEMU_RTDB_DIAG_PATCH;
  assert(femu_rtdb_json_render_diag(diag, NULL)[0] == 'I');
}
