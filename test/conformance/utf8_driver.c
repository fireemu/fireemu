/* Conformance driver for the UTF-8 primitives (native/base/femu_slice.h, femu_utf8.c). Reads one request per line:
 *   s HEX   femu_utf8_step at 0: the width of the scalar the bytes start with, or 0
 *   v HEX   femu_utf8_validate and femu_utf8_utf16_units: "1 <units>" or "0"
 * test/conformance/compare_utf8.py compares the answers with Python's strict UTF-8 decoder. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_slice.h"



static size_t unhex(const char *s, uint8_t *out) {
  size_t n = 0;
  if (s[0] == '-') return 0;
  for (; s[0] != '\0' && s[1] != '\0'; s += 2) {
    unsigned v;
    if (sscanf(s, "%2x", &v) != 1) break;
    out[n++] = (uint8_t)v;
  }
  return n;
}

int main(void) {
  static char line[1U << 20];
  static uint8_t buf[1U << 19];
  while (fgets(line, sizeof(line), stdin) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    size_t n = unhex(line + 2, buf);
    if (line[0] == 's') {
      printf("%zu\n", n == 0 ? (size_t)0 : femu_utf8_step(buf, n, 0));
    } else {
      size_t units = 0;
      bool ok = femu_utf8_validate(buf, n);
      bool counted = femu_utf8_utf16_units(buf, n, &units);
      if (ok != counted) printf("disagree\n");
      else if (ok) printf("1 %zu\n", units);
      else printf("0\n");
    }
  }
  return 0;
}
