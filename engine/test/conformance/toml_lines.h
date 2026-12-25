#ifndef TOML_LINES_H
#define TOML_LINES_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "femu_arena.h"
#include "femu_slice.h"

static int nibble(unsigned char c) {
  if ('0' <= c && c <= '9') return c - '0';
  if ('a' <= c && c <= 'f') return c - 'a' + 10;
  if ('A' <= c && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int toml_lines(bool (*run)(const char *, femu_slice_t)) {
  char *line = NULL;
  size_t cap = 0;
  int result = 2;
  for (;;) {
    ssize_t count = getline(&line, &cap, stdin);
    if (count < 0) {
      if (feof(stdin) && !ferror(stdin) && !ferror(stdout) && fflush(stdout) == 0) result = 0;
      break;
    }
    if (memchr(line, 0, (size_t)count)) break;
    line[strcspn(line, "\r\n")] = 0;
    char *hex = strchr(line, '\t');
    if (!hex) break;
    *hex++ = 0;
    if (!femu_utf8_validate((const uint8_t *)line, strlen(line))) break;
    size_t n = strlen(hex);
    if (n % 2) break;
    for (size_t i = 0; i < n; i += 2) {
      int a = nibble(hex[i]), b = nibble(hex[i + 1]);
      if (a < 0 || b < 0) goto done;
      hex[i / 2] = (char)(16 * a + b);
    }
    if (!run(line, femu_slice_from_bytes((const uint8_t *)hex, n / 2))) break;
  }
done:
  free(line);
  return result;
}
#endif
