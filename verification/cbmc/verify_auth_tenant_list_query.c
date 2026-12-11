#include <assert.h>

#include "../../native/services/femu_auth_tenant.c"

extern uint8_t nondet_u8(void);

void proof_auth_tenant_list_key_escape(void) {
  uint8_t key[] = {'%', nondet_u8(), nondet_u8(), 'a', 'g', 'e', 'S', 'i', 'z', 'e'};
  bool contains_p = key[1] == '7' && key[2] == '0';
  assert(tn_list_key_is(femu_slice_from_bytes(key, sizeof(key)), "pageSize") == contains_p);
  assert(!tn_list_key_is(femu_slice_from_bytes(key, 2U), "pageSize"));
  const uint8_t truncated[] = {'p', 'a', 'g', 'e', 'S', 'i', 'z', '%', '6'};
  assert(!tn_list_key_is(femu_slice_from_bytes(truncated, sizeof(truncated)), "pageSize"));
  assert(tn_list_key_is(femu_slice_from_cstr("pageSiz%65"), "pageSize"));
  assert(!tn_list_key_is(femu_slice_from_cstr("pageT%7Gken"), "pageToken"));
  assert(tn_list_key_is(femu_slice_from_cstr("page%54oken"), "pageToken"));
  assert(!tn_list_key_is(femu_slice_from_cstr("pageTokenExtra"), "pageToken"));
}

void proof_auth_tenant_list_query_last(void) {
  static const char both[] = "pageSize=1&pageToken=a&%70ageSize=2&pageToken=b=c";
  static const char empty[] = "pageToken=a&pageSize=3&pageToken=&pageSize";
  femu_slice_t size, token;
  tn_list_select_query(femu_slice_from_bytes((const uint8_t *)both, sizeof(both) - 1U), &size, &token);
  assert(tn_is(size, "2"));
  assert(tn_is(token, "b=c"));
  tn_list_select_query(femu_slice_from_bytes((const uint8_t *)empty, sizeof(empty) - 1U), &size, &token);
  assert(size.len == 0U);
  assert(token.len == 0U);
}
