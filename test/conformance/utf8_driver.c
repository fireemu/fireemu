/* Conformance driver for the UTF-8 primitives (native/base/femu_slice.h, femu_utf8.c). Reads one request per line:
 *   s HEX   femu_utf8_step at 0: the width of the scalar the bytes start with, or 0
 *   v HEX   femu_utf8_validate, femu_utf8_utf16_units and step-derived error position/length:
 *           "1 <units>" or "0 <valid_up_to> <none|1|2|3>"
 * test/conformance/compare_utf8.py compares the answers with Python's strict UTF-8 decoder and Rust's
 * std::str::from_utf8 (Utf8Error::valid_up_to and error_len). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_slice.h"

static bool is_valid_utf8_prefix(const uint8_t *p, size_t len) {
  if (len == 0U || len > 3U) return false;
  static const uint8_t cont[3] = {0x80U, 0x90U, 0xA0U};
  for (size_t target = len + 1U; target <= 4U; target++) {
    for (size_t ci = 0U; ci < 3U; ci++) {
      uint8_t tmp[4];
      memcpy(tmp, p, len);
      tmp[len] = cont[ci];
      for (size_t k = len + 1U; k < target; k++) tmp[k] = 0x80U;
      if (femu_utf8_step(tmp, target, 0U) == target) return true;
    }
  }
  return false;
}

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
      size_t at = 0;
      while (at < n) {
        size_t step = femu_utf8_step(buf, n, at);
        if (step == 0U) break;
        at += step;
      }
      bool stepped_ok = (at == n);
      if (ok != counted || ok != stepped_ok) {
        printf("disagree\n");
      } else if (ok) {
        printf("1 %zu\n", units);
      } else {
        size_t rem = n - at;
        if (rem <= 3U && is_valid_utf8_prefix(buf + at, rem)) {
          printf("0 %zu none\n", at);
        } else {
          size_t err_len = 1U;
          size_t max_m = rem - 1U;
          if (max_m > 3U) max_m = 3U;
          for (size_t m = 1U; m <= max_m; m++) {
            if (is_valid_utf8_prefix(buf + at, m)) err_len = m;
          }
          printf("0 %zu %zu\n", at, err_len);
        }
      }
    }
  }
  return 0;
}
