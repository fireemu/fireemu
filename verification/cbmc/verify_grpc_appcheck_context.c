/* Compare the production project binding with an independent first-segment specification. */
#include <assert.h>
#include "../../native/services/femu_grpc_appcheck_context.h"

size_t nondet_size_t(void);
uint8_t nondet_byte(void);

void proof_grpc_appcheck_context(void) {
  uint8_t bytes[15];
  for (size_t i = 0U; i < sizeof(bytes); ++i) bytes[i] = nondet_byte();
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(bytes));
  const char prefix[] = "projects/";
  bool matches = len >= 9U;
  for (size_t i = 0; i < 9U; ++i) matches = matches && bytes[i] == (uint8_t)prefix[i];
  size_t expected = 0U;
  bool stopped = false;
  for (size_t i = 9U; i < len; ++i) {
    if (bytes[i] == '/') stopped = true;
    if (matches && !stopped) ++expected;
  }
  femu_slice_t got = fs_resource_project(femu_slice_from_bytes(bytes, len));
  assert(got.len == expected);
  if (expected) assert(got.ptr == bytes + 9U);
#ifdef FEMU_GRPC_APPCHECK_CONTEXT_REACH
  if (len == sizeof(bytes) && expected == 3U) assert(false);
#endif
}

/* For suffix lengths up to seven, the complete Firestore method set reduces to these three. */
void proof_grpc_appcheck_method(void) {
  static const char prefix[] = "/google.firestore.v1.Firestore/";
  enum { START = sizeof(prefix) - 1U };
  uint8_t bytes[START + 7U];
  memcpy(bytes, prefix, START);
  bytes[START - 1U] = nondet_byte();
  for (size_t i = START; i < sizeof(bytes); ++i) bytes[i] = nondet_byte();
  size_t n = nondet_size_t();
  __CPROVER_assume(n <= 7U);
  const char *actual = femu_firestore_grpc_appcheck_operation(femu_slice_from_bytes(bytes, START + n));
  const char *expected = NULL;
  if (bytes[START - 1U] == '/') {
    if (n == 5U && memcmp(bytes + START, "Write", n) == 0) expected = "Write";
    if (n == 6U && memcmp(bytes + START, "Commit", n) == 0) expected = "Commit";
    if (n == 6U && memcmp(bytes + START, "Listen", n) == 0) expected = "Listen";
  }
  assert((actual == NULL) == (expected == NULL));
  if (actual != NULL) assert(strcmp(actual, expected) == 0);
}
