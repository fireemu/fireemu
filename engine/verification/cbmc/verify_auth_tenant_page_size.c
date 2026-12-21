#include <assert.h>

#include "../../native/rtdb/femu_rtdb_request.c"
#include "../../native/services/femu_auth_tenant.c"

extern size_t nondet_size_t(void);
extern uint8_t nondet_u8(void);

/* The size `tn_list` takes from a decoded `pageSize`: the same two calls. */
static size_t page_size(const uint8_t *text, size_t len) {
  int64_t wanted = 0;
  const bool sized = femu_rtdb_parse_i64(text, len, &wanted) && wanted > 0;
  return (size_t)femu_auth_page_size(sized, sized ? (uint64_t)wanted : 0U, 20U, 1000U);
}

void proof_auth_tenant_page_size_short(void) {
  uint8_t text[5];
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(text));
  for (size_t i = 0U; i < sizeof(text); i++) text[i] = nondet_u8();

  size_t start = len > 0U && text[0] == '+' ? 1U : 0U;
  bool positive_decimal = start < len;
  uint32_t value = 0U;
  for (size_t i = start; i < len; i++) {
    if (text[i] < '0' || text[i] > '9') {
      positive_decimal = false;
      break;
    }
    value = value * 10U + (uint32_t)(text[i] - '0');
  }
  size_t expected = 20U;
  if (positive_decimal && value != 0U) expected = value > 1000U ? 1000U : (size_t)value;
  assert(page_size(text, len) == expected);
}

void proof_auth_tenant_page_size_boundaries(void) {
#define CHECK_SIZE(text, value) assert(page_size((const uint8_t *)(text), sizeof(text) - 1U) == (value))
  CHECK_SIZE("9223372036854775807", 1000U);
  CHECK_SIZE("+9223372036854775807", 1000U);
  CHECK_SIZE("9223372036854775808", 20U);
  CHECK_SIZE("-9223372036854775808", 20U);
  CHECK_SIZE("18446744073709551615", 20U);
  CHECK_SIZE("000000000000000000000000005", 5U);
  CHECK_SIZE("5 ", 20U);
#undef CHECK_SIZE
}
