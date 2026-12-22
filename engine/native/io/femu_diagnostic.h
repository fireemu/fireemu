#ifndef FEMU_DIAGNOSTIC_H
#define FEMU_DIAGNOSTIC_H

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "femu_diagnostic_escape.h"
#include "femu_format.h"

/* Paths and parser diagnostics can contain terminal commands or forged log lines. */
static inline void femu_diagnostic_bytes(FILE *out, const char *text, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    uint8_t shown[4];
    (void)fwrite(shown, 1U, femu_diagnostic_escape(shown, (uint8_t)text[i]), out);
  }
}

static inline void femu_diagnostic_text(FILE *out, const char *text) { femu_diagnostic_bytes(out, text, strlen(text)); }

/* Format before escaping so precision limits apply to the original input, NULs included. */
#if defined(__GNUC__)
#if defined(__MINGW32__) && defined(__MINGW_PRINTF_FORMAT)
__attribute__((format(__MINGW_PRINTF_FORMAT, 1, 2)))
#else
__attribute__((format(printf, 1, 2)))
#endif
#endif
static inline void femu_diagnostic_line(const char *format, ...) {
  femu_arena_t arena;
  bool ready = femu_arena_init(&arena, 1024U);
  va_list args;
  va_start(args, format);
  femu_slice_t line = ready ? femu_format(&arena, false, format, args) : (femu_slice_t){0};
  va_end(args);
  if (line.ptr != NULL) femu_diagnostic_bytes(stderr, (const char *)line.ptr, line.len);
  else fputs("error: cannot format diagnostic", stderr);
  fputc('\n', stderr);
  if (ready) femu_arena_destroy(&arena);
}

#endif
