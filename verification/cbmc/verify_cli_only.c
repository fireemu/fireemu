#include <assert.h>
#include "../../native/io/femu_product_registry.c"

_Bool nondet_bool(void);
uint8_t nondet_byte(void);

void proof_cli_only(void) {
  bool eligible = nondet_bool(), colon = nondet_bool(), nonempty = nondet_bool();
  uint32_t result = femu_only_qualifier(eligible, colon, nonempty);
  assert((result == FEMU_ONLY_VALID) == (!colon || (eligible && nonempty)));
  assert((result == FEMU_ONLY_FORBIDDEN) == (colon && !eligible));
  assert((result == FEMU_ONLY_MISSING) == (colon && eligible && !nonempty));

  uint8_t a = nondet_byte(), b = nondet_byte(), c = nondet_byte();
  uint32_t width = femu_only_space_width(a, b, c);
  uint32_t triple = 65536U * a + 256U * b + c;
  assert(width <= 3U);
  assert((width == 1U) == (a == ' ' || a == '\t' || a == '\n' || a == '\v' || a == '\f' || a == '\r'));
  assert((width == 2U) == (triple / 256U == 0xC285U || triple / 256U == 0xC2A0U));
  assert((width == 3U) == (triple == 0xE19A80U || (triple >= 0xE28080U && triple <= 0xE2808AU) ||
                            triple == 0xE280A8U || triple == 0xE280A9U || triple == 0xE280AFU ||
                            triple == 0xE2819FU || triple == 0xE38080U));
  assert(b != 0U || width <= 1U);
  assert(c != 0U || width <= 2U);

  char bytes[4];
  size_t size = nondet_byte();
  __CPROVER_assume(size <= sizeof(bytes));
  femu_slice_t trimmed = femu_cli_trim(bytes, bytes + size);
  size_t offset = (size_t)(trimmed.ptr - (const uint8_t *)bytes);
  assert(offset <= size && trimmed.len <= size - offset);
  if (trimmed.len != 0U) {
    assert(femu_only_space_width(trimmed.ptr[0], trimmed.len > 1U ? trimmed.ptr[1] : 0U,
                                 trimmed.len > 2U ? trimmed.ptr[2] : 0U) == 0U);
    assert(femu_only_space_width(trimmed.ptr[trimmed.len - 1U], 0U, 0U) == 0U);
  }

  const char spaces[] = "\xC2\xA0\xE3\x80\x80";
  assert(femu_cli_trim(spaces, spaces + 2).len == 0U);
  assert(femu_cli_trim(spaces + 2, spaces + 5).len == 0U);

  bool primary = nondet_bool(), support = nondet_bool(), configured = nondet_bool();
  assert(!femu_only_startable(primary, support, configured) == (!primary && (!support || !configured)));
}
