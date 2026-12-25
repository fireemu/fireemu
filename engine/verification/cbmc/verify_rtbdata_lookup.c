/* The public accessor returns the first exact byte match, including for an empty name. */
#include <assert.h>
#include "../../native/rtdb/femu_rtdb_json.c"

uint8_t nondet_byte(void);
bool nondet_bool(void);

void proof_rtbdata_lookup(void) {
  uint8_t keys[3];
  femu_rtdb_json_t values[3] = {0};
  femu_rtdb_member_t members[3];
  femu_rtdb_json_t json = {0};
  json.kind = nondet_bool() ? FEMU_RTDB_JSON_OBJECT : FEMU_RTDB_JSON_ARRAY;
  json.count = nondet_byte();
  __CPROVER_assume(json.count <= 3U);
  json.members = members;
  for (size_t i = 0U; i < 3U; ++i) {
    keys[i] = nondet_byte();
    members[i].key = &keys[i];
    members[i].key_len = nondet_bool() ? 1U : 0U;
    members[i].value = &values[i];
  }
  const char name[2] = {(char)nondet_byte(), 0};
  size_t width = name[0] == 0 ? 0U : 1U;
  const femu_rtdb_json_t *expected = NULL;
  if (json.kind == FEMU_RTDB_JSON_OBJECT) {
    for (size_t i = json.count; i > 0U; --i) {
      if (members[i - 1U].key_len == width && (width == 0U || keys[i - 1U] == (uint8_t)name[0])) {
        expected = &values[i - 1U];
      }
    }
  }
  assert(femu_rtdb_json_member(&json, name) == expected);
}
