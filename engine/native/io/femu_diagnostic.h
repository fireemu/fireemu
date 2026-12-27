#ifndef FEMU_DIAGNOSTIC_H
#define FEMU_DIAGNOSTIC_H

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "femu_diagnostic_escape.h"
#include "femu_format.h"

/* Paths and parser diagnostics can contain terminal commands or forged log lines.
 * Buffer escaped chunks on the stack before calling fwrite so multi-threaded logs do not
 * interleave byte-by-byte or contend on stdio locks per character. */
static inline void femu_diagnostic_bytes(FILE *out, const char *text, size_t len) {
  uint8_t buf[512];
  size_t used = 0U;
  for (size_t i = 0; i < len; ++i) {
    if (used + 4U > sizeof(buf)) {
      (void)fwrite(buf, 1U, used, out);
      used = 0U;
    }
    used += femu_diagnostic_escape(buf + used, (uint8_t)text[i]);
  }
  if (used > 0U) (void)fwrite(buf, 1U, used, out);
}

static inline void femu_diagnostic_text(FILE *out, const char *text) { femu_diagnostic_bytes(out, text, strlen(text)); }

#ifndef C2PULSE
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

#endif
