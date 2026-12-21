/* Check borrowed strings, appends into existing storage and conditional header selection in the actual adapters. */
#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include <stdint.h>
#include <string.h>

/* Both translation units have a private answer_json with a different signature. */
#define answer_json json_array_view
#include "../../native/rtdb/femu_rtdb_json.c"
#undef answer_json
#include "../../native/rtdb/femu_rtdb_rest.c"
#include "../../native/rtdb/femu_rtdb_server.c"

uint8_t nondet_u8(void);
bool nondet_bool(void);

void proof_rtdb_rest_literals(void) {
  char left[5], right[5];
  for (size_t i = 0; i < 4; ++i) {
    left[i] = (char)nondet_u8();
    right[i] = (char)nondet_u8();
  }
  left[4] = right[4] = 0;
  size_t n = 0;
  while (left[n]) ++n;
  ws_json_t value = ws_str(left);
  assert(value.kind == FEMU_RTDB_JSON_STRING && value.text == (const uint8_t *)left && value.text_len == n);
  assert(!ws_is(NULL, right));
  bool same = true;
  for (size_t i = 0; i <= n; ++i) {
    if (left[i] != right[i]) same = false;
  }
  assert(ws_is(&value, right) == same);
  value.kind = (femu_rtdb_json_kind_t)(nondet_u8() % 6U);
  assert(ws_is(&value, right) == (value.kind == FEMU_RTDB_JSON_STRING && same));

  uint8_t buf[6] = {1, 2, 3, 4, 5, 6};
  femu_rtdb_text_t text = {.bytes = buf, .len = 1U, .cap = 6U};
  bool appended = nondet_bool() ? ws_append(&text, left) : lp_append(&text, left);
  assert(appended && text.len == n + 1U && text.cap == 6U && text.bytes == buf && buf[0] == 1U);
  for (size_t i = 1; i < 6; ++i) {
    assert(buf[i] == (i <= n ? (uint8_t)left[i - 1U] : i + 1U));
  }
}

void proof_rtdb_rest_conditions(void) {
  static const char *const verbs[] = {"GET", "PUT", "POST", "PATCH", "DELETE", "OPTIONS"};
  unsigned verb = nondet_u8() % 6U;
  int method = rest_method((const uint8_t *)verbs[verb], strlen(verbs[verb]));
  assert(method == (int)verb + 1);
  femu_rtdb_header_t headers[2];
  uint8_t bytes[2] = {1, 2};
  size_t count = nondet_u8() % 3U;
  const uint8_t *match = NULL, *none = NULL;
  for (size_t i = 0; i < count; ++i) {
    unsigned kind = nondet_u8() % 3U;
    headers[i].name = femu_slice_from_cstr(kind == 0 ? "If-Match" : (kind == 1 ? "iF-None-MatCH" : "x"));
    headers[i].value = (femu_slice_t){bytes + i, 1U};
    if (kind == 0 && !match) match = bytes + i;
    if (kind == 1 && !none) none = bytes + i;
  }
  femu_rtdb_request_t request = {.headers = headers, .header_count = count};
  rest_call_t call = {.request = &request};
  femu_rtdb_refusal_t refusal = {0};
  bool accepted = read_condition(&call, method, &refusal);
  bool reject_match = match && (verb == 0U || verb == 2U || verb == 3U);
  bool reject_none = none && (verb == 2U || verb == 3U || verb == 4U);
  assert(accepted == (!reject_match && !reject_none));
  if (accepted) {
    assert(call.has_if_match == (match != NULL) && call.has_if_none_match == (!match && none));
    assert(call.condition_tag.ptr == (match ? match : none));
    assert(call.condition_tag.len == (match || none ? 1U : 0U));
  } else {
    assert(refusal.status == 400U && !refusal.plain);
    assert(refusal.message.len >= 10U && refusal.message.ptr[8] == (reject_match ? 'm' : 'n'));
  }
}
