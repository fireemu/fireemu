#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "../native/services/femu_pipeline_pal.h"
#define PLAIN(s) femu_pipeline_plain_name((const uint8_t *)(s), strlen(s))
int main(void) {
  assert(!PLAIN(""));
  assert(PLAIN("a"));
  assert(PLAIN("A")); assert(PLAIN("Z")); assert(PLAIN("z"));
  assert(!PLAIN("@")); assert(!PLAIN("[")); assert(!PLAIN("`")); assert(!PLAIN("{"));
  assert(PLAIN("a0")); assert(PLAIN("a9")); assert(!PLAIN("a/")); assert(!PLAIN("a:"));
  assert(PLAIN("___")); assert(!PLAIN("____"));
  assert(PLAIN("_"));
  assert(PLAIN("_9z"));
  assert(!PLAIN("9a"));
  assert(!PLAIN("a-"));
  assert(!PLAIN("__x__"));
  assert(PLAIN("__x_"));
  assert(PLAIN("_x__"));
  char name[102]; memset(name, 'a', 101U); name[100] = 0;
  assert(PLAIN(name));
  name[100] = 'a'; name[101] = 0;
  assert(!PLAIN(name));
  return 0;
}
