#include <assert.h>
#include "../../native/io/femu_config.c"

bool nondet_bool(void);
uint8_t nondet_byte(void);

void proof_appcheck_service_fields(void) {
  bool enabled = nondet_bool();
  bool known = nondet_bool();
  bool recorded = nondet_bool();
  uint8_t kind = nondet_byte();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  uint8_t text[11];
  size_t count = nondet_byte();
  __CPROVER_assume(count <= sizeof(text));
  for (size_t i = 0U; i < count; ++i) text[i] = nondet_byte();

  femu_json_val_t value;
  value.kind = (femu_json_kind_t)kind;
  value.u.str_val = femu_slice_from_bytes(text, count);
  uint8_t initial = nondet_byte();
  __CPROVER_assume(initial <= FEMU_APPCHECK_MODE_ENFORCED);
  femu_appcheck_mode_t mode = (femu_appcheck_mode_t)initial;
  bool valid = value.kind == FEMU_JSON_STRING && femu_appcheck_parse_mode(value.u.str_val.ptr, value.u.str_val.len, &mode);
  static const char names[][11] = {"off", "unenforced", "enforced", "loopback", "capability"};
  static const size_t sizes[] = {3U, 10U, 8U, 8U, 10U};
  static const femu_appcheck_mode_t modes[] = {
      FEMU_APPCHECK_MODE_OFF, FEMU_APPCHECK_MODE_UNENFORCED, FEMU_APPCHECK_MODE_ENFORCED};
  size_t matched = 5U;
  for (size_t i = 0U; i < 5U; ++i) {
    if (kind != FEMU_JSON_STRING || count != sizes[i]) continue;
    size_t j = 0U;
    while (j < count && text[j] == (uint8_t)names[i][j]) ++j;
    if (j == count) matched = i;
  }
  assert(appcheck_storage_requests_valid(NULL));
  assert(appcheck_storage_requests_valid(&value) == (matched == 3U || matched == 4U));
  assert(valid == (matched < 3U));
  if (matched < 3U) assert(mode == modes[matched]);
  else assert(mode == (femu_appcheck_mode_t)initial);

  uint32_t result = femu_appcheck_service_problem(known, valid, enabled, mode == FEMU_APPCHECK_MODE_OFF, recorded);
  if (!known) assert(result == 1U);
  else if (matched >= 3U) assert(result == 2U);
  else if (!recorded && matched > 0U && !enabled) assert(result == 3U);
  else assert(result == 0U);
}
