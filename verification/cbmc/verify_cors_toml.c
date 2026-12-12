#include <assert.h>
#include <string.h>
#include "../../native/io/femu_toml_tables.h"

void proof_cors_toml(size_t n, size_t m) {
  uint8_t parent[8], key[5];
  __CPROVER_assume(n <= 8U && m <= 5U);
  bool expected = n == 7U && m == 4U && !memcmp(parent, "storage", n) && !memcmp(key, "cors", m);
  assert(femu_toml_cors_path(parent, n, key, m) == expected);
}
