#include <assert.h>

#include "femu_storage_targets.h"

unsigned nondet_uint(void);
unsigned char nondet_byte(void);
_Bool nondet_bool(void);
femu_cel_ruleset_t *nondet_rule(void);

/* A sorted table of up to four distinct one-byte bucket names, with two opaque releases.
 * An arbitrary empty, single-byte or longer query must return precisely the matching release. */
void proof_storage_targets(void) {
  /* Give each key its own symbolic byte at construction. This avoids nested array updates in the SSA. */
  femu_storage_binding_t bindings[4] = {
      {.name = {nondet_byte()}}, {.name = {nondet_byte()}}, {.name = {nondet_byte()}}, {.name = {nondet_byte()}},
  };
  femu_cel_ruleset_t *rules[2];
  unsigned count = nondet_uint();
  __CPROVER_assume(count <= 4U);
  rules[0] = nondet_rule();
  rules[1] = nondet_rule();
  __CPROVER_assume(rules[0] != NULL && rules[1] != NULL && rules[0] != rules[1]);
  uint8_t name[2] = {nondet_byte(), nondet_byte()};
  size_t len = nondet_uint();
  __CPROVER_assume(len <= sizeof(name));
  const femu_cel_ruleset_t *expected = NULL;
  for (unsigned i = 0U; i < count; ++i) {
    uint8_t byte = bindings[i].name[0];
    __CPROVER_assume(byte >= 'a' && byte <= 'z');
    if (i != 0U) __CPROVER_assume(bindings[i - 1U].name[0] < byte);
    unsigned target = nondet_bool() ? 0U : 1U;
    bindings[i].len = 1U;
    bindings[i].target = target;
    if (len == 1U && byte == name[0]) expected = rules[target];
  }
  femu_slice_t query = femu_slice_from_bytes(name, len);
  assert(femu_storage_target_rules(NULL, query) == NULL);
  assert(femu_storage_lookup_rules(bindings, count, rules, query) == expected);
}
