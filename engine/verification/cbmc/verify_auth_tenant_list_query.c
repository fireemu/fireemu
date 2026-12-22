#include <assert.h>

#include "../../native/services/femu_auth_tenant.c"

extern uint8_t nondet_u8(void);

/* Whether `key`, its escapes decoded, is `name`. */
static bool key_is(const uint8_t *key, size_t len, const char *name) {
  return femu_auth_query_name_is(key, 0U, len, (const uint8_t *)name, strlen(name));
}

/* The raw value of the last pair of `query` named `name`, as `tn_list` takes it, is `value`. */
static bool last_is(const char *query, const char *name, const char *value) {
  size_t from = 0U, to = 0U;
  (void)femu_auth_query_last((const uint8_t *)query, strlen(query), (const uint8_t *)name, strlen(name), &from, &to);
  return to - from == strlen(value) && memcmp(query + from, value, to - from) == 0;
}

void proof_auth_tenant_list_key_escape(void) {
  uint8_t key[] = {'%', nondet_u8(), nondet_u8(), 'a', 'g', 'e', 'S', 'i', 'z', 'e'};
  bool contains_p = key[1] == '7' && key[2] == '0';
  assert(key_is(key, sizeof(key), "pageSize") == contains_p);
  assert(!key_is(key, 2U, "pageSize"));
  const uint8_t truncated[] = {'p', 'a', 'g', 'e', 'S', 'i', 'z', '%', '6'};
  assert(!key_is(truncated, sizeof(truncated), "pageSize"));
  assert(key_is((const uint8_t *)"pageSiz%65", sizeof("pageSiz%65") - 1U, "pageSize"));
  assert(!key_is((const uint8_t *)"pageT%7Gken", sizeof("pageT%7Gken") - 1U, "pageToken"));
  assert(key_is((const uint8_t *)"page%54oken", sizeof("page%54oken") - 1U, "pageToken"));
  assert(!key_is((const uint8_t *)"pageTokenExtra", sizeof("pageTokenExtra") - 1U, "pageToken"));
}

void proof_auth_tenant_list_query_last(void) {
  static const char both[] = "pageSize=1&pageToken=a&%70ageSize=2&pageToken=b=c";
  static const char empty[] = "pageToken=a&pageSize=3&pageToken=&pageSize";
  assert(last_is(both, "pageSize", "2"));
  assert(last_is(both, "pageToken", "b=c"));
  assert(last_is(empty, "pageSize", ""));
  assert(last_is(empty, "pageToken", ""));
}
