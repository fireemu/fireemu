#include <assert.h>
#include "../../native/pubsub/femu_ps_error.c"
#include "../../native/io/femu_config.c"

uint32_t nondet_scalar(void);

void proof_appcheck_config_text(void) {
  static const uint32_t spans[][2] = {
      {0, 31}, {127, 159}, {0xad, 0xad}, {0x600, 0x605}, {0x61c, 0x61c}, {0x6dd, 0x6dd}, {0x70f, 0x70f},
      {0x890, 0x891}, {0x8e2, 0x8e2}, {0x180e, 0x180e}, {0x200b, 0x200f}, {0x202a, 0x202e},
      {0x2060, 0x2064}, {0x2066, 0x206f}, {0xfeff, 0xfeff}, {0xfff9, 0xfffb}, {0x110bd, 0x110bd},
      {0x110cd, 0x110cd}, {0x13430, 0x1343f}, {0x1bca0, 0x1bca3}, {0x1d173, 0x1d17a},
      {0xe0001, 0xe0001}, {0xe0020, 0xe007f}};
  uint32_t scalar = nondet_scalar();
  bool match = false;
  for (size_t i = 0; i < sizeof(spans) / sizeof(spans[0]); ++i) {
    if (spans[i][0] <= scalar && scalar <= spans[i][1]) match = true;
  }
  assert(femu_appcheck_escape_scalar(scalar) == match);

  static const uint8_t text[] = {'a', 0, 0xc3, 0xa9, '\t', '\n', '\r', 'z'};
  static const char expected[] = "<a\\0\xc3\xa9\\t\\n\\rz>";
  femu_ps_buf_t detail;
  femu_ps_buf_init(&detail);
  cfg_ctx_t ctx = {NULL, NULL, 0U, NULL, NULL, &detail};
  assert(!cfg_fail_text(&ctx, "<", femu_slice_from_bytes(text, sizeof(text)), ">"));
  if (detail.failed) {
    assert(detail.len == 0U && detail.ptr == NULL);
  } else {
    assert(detail.len == sizeof(expected) - 1U);
    for (size_t i = 0; i < sizeof(expected); ++i) assert(detail.ptr[i] == expected[i]);
  }
  femu_ps_buf_free(&detail);
  assert(detail.ptr == NULL && detail.len == 0U);
}

uint8_t nondet_byte(void);
int64_t nondet_seconds(void);
bool nondet_bool(void);

void proof_appcheck_config_values(void) {
  uint8_t byte = nondet_byte();
  static const char digits[] = "0123456789abcdef";
  uint8_t expected = 16U;
  for (uint8_t i = 0U; i < 16U; ++i) {
    if ((uint8_t)digits[i] == byte) expected = i;
  }
  assert(femu_appcheck_hex_value(byte) == expected);
  int64_t seconds = nondet_seconds();
  assert(femu_appcheck_ttl_valid(seconds) == (seconds > 1799 && seconds < 604801));

  bool duplicate = nondet_bool(), number = nondet_bool(), project = nondet_bool(), reused = nondet_bool();
  uint32_t issue = femu_appcheck_binding_problem(duplicate, number, project, reused);
  assert(issue <= 4U);
  if (duplicate) assert(issue == 1U);
  else if (number) assert(issue == 2U);
  else if (project) assert(issue == 3U);
  else if (reused) assert(issue == 4U);
  else assert(issue == 0U);

  size_t len = nondet_byte();
  uint8_t text[7];
  __CPROVER_assume(len <= sizeof(text));
  size_t colons = 0U, digits_end = 2U;
  bool number_ok = len != 0U;
  for (size_t i = 0U; i < len; ++i) {
    text[i] = nondet_byte();
    if (text[i] == ':') ++colons;
    bool digit = text[i] >= '0' && text[i] <= '9';
    if (!digit || (i == 0U && text[i] == '0')) number_ok = false;
    if (i == digits_end && digit) ++digits_end;
  }
  femu_slice_t id = femu_slice_from_bytes(text, len);
  assert(femu_appcheck_project_number_ok(id) == number_ok);
  femu_slice_t embedded;
  bool found = femu_appcheck_embedded_project_number(id, &embedded);
  assert(found == (len >= 5U && colons == 3U && text[0] == '1' && text[1] == ':' &&
                   digits_end > 2U && digits_end < len && text[digits_end] == ':'));
  if (found) assert(embedded.ptr == text + 2U && embedded.len == digits_end - 2U);

  assert(femu_appcheck_embedded_project_number(femu_slice_from_bytes((const uint8_t *)"1:1:x:a:", 7U), &embedded));

  appcheck_binding_t rows[2] = {
      {femu_slice_from_cstr("p"), femu_slice_from_cstr("1"), femu_slice_from_cstr("a")},
      {femu_slice_from_cstr(project ? "p" : "q"), femu_slice_from_cstr(number ? "1" : "2"),
       femu_slice_from_cstr(reused ? "a" : "b")}};
  size_t count = nondet_byte();
  bool allowed = count <= 128U && !reused && (project == number);
  assert((appcheck_binding_error(rows, 1U, count) == NULL) == allowed);
}
