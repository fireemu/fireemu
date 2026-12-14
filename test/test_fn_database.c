#include <assert.h>
#include "femu_fn_database.h"

int main(void) {
  assert(fn_database_glob("prod-*", 6, "prod-a", 6));
  assert(!fn_database_glob("a*a", 3, "a", 1));
  assert(fn_database_pattern("/items/{id=a*}"));
  assert(!fn_database_pattern("/{id}/{id}"));
  assert(!fn_database_pattern("/items/**"));
  assert(!fn_database_pattern("/items/{bad-name}"));
  assert(fn_database_glob("a", 1, "a", 1));
  assert(fn_database_glob("a*b", 3, "ab", 2));
  assert(!fn_database_glob("a", 1, "ab", 2));
  assert(fn_database_pattern("/{x}"));
  assert(!fn_database_pattern("/{x=}"));
  assert(!fn_database_pattern("/{}"));
  assert(!fn_database_pattern("/{bad"));
  char deep[68] = "";
  for (int i = 0; i < 32; i++) strcat(deep, "/x");
  assert(fn_database_pattern(deep));
  strcat(deep, "/x");
  assert(!fn_database_pattern(deep));
  return 0;
}
