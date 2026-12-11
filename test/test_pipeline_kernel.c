#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include "femu_pipeline_pal.h"

/* Exhaustive short paths keep the independent forward reference small enough for mutation replay. */
int main(void) {
  uint8_t path[8];
  for (size_t length = 0U; length <= sizeof(path); length++) {
    unsigned combinations = 1U;
    for (size_t i = 0U; i < length; i++) combinations *= 3U;
    for (unsigned variant = 0U; variant < combinations; variant++) {
      unsigned digits = variant;
      size_t expected = 0U;
      for (size_t i = 0U; i < length; i++) {
        unsigned digit = digits % 3U;
        digits /= 3U;
        path[i] = digit == 0U ? '/' : digit == 1U ? 'a' : 'b';
        if (path[i] == '/') expected = i + 1U;
      }
      assert(femu_pipeline_last_segment(path, length) == expected);
    }
  }
  return 0;
}
