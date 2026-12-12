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
