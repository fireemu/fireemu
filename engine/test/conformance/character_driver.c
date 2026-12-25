/* Call the exact BMP predicates used to build case-insensitive RTDB regex trees. */
#include "femu_rtdb_rules_regex.c"
#include <stdio.h>

int main(void) {
  for (uint32_t i = 0; i <= UINT16_MAX; ++i) {
    uint16_t unit = (uint16_t)i;
    printf("%d %u %u\n", java_alphabetic(unit), (unsigned)java_lower(unit), (unsigned)java_upper(unit));
  }
  return fflush(stdout) == EOF || ferror(stdout);
}
