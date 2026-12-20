#ifndef FEMU_DIAGNOSTIC_H
#define FEMU_DIAGNOSTIC_H

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include "femu_bytes_decide.h"

/* Paths and parser diagnostics can contain terminal commands or forged log lines. */
static inline void femu_diagnostic_text(const char *text) {
  for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
    if (*p < 32U || *p == 127U) fprintf(stderr, "\\x%02x", (unsigned)*p);
    else fputc(*p, stderr);
  }
}

/* Format before escaping so precision limits apply to the original input. */
#if defined(__GNUC__)
__attribute__((format(printf, 1, 2)))
#endif
static inline void femu_diagnostic_line(const char *format, ...) {
  char local[1024];
  va_list args;
  va_start(args, format);
  int n = vsnprintf(local, sizeof(local), format, args);
  va_end(args);
  char *line = local;
  if (n >= 0 && !femu_text_fits(n, sizeof(local), false)) {
    line = malloc((size_t)n + 1);
    if (line) {
      va_start(args, format);
      int written = vsnprintf(line, (size_t)n + 1, format, args);
      va_end(args);
      if (written != n) n = -1;
    }
  }
  femu_diagnostic_text(line && n >= 0 ? line : "error: cannot format diagnostic");
  fputc('\n', stderr);
  if (line != local) free(line);
}

#endif
