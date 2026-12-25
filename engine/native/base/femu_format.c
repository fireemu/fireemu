#include "femu_format.h"

#include <stdio.h>
#include <string.h>

#define PUT(text, n) femu_format_put(dst, cap, at, (const uint8_t *)(text), n, SIZE_MAX)

/* One pass over `fmt`: the length of the result, of which `dst` gets what fits. `false` for a directive this formatter
 * does not know. */
static bool format_pass(uint8_t *dst, size_t cap, bool visible, const char *fmt, va_list args, size_t *out_len) {
  size_t at = 0U;
  const char *p = fmt;
  for (;;) {
    const char *percent = strchr(p, '%');
    size_t run = percent != NULL ? (size_t)(percent - p) : strlen(p);
    at = PUT(p, run);
    if (percent == NULL) break;
    p = percent + 1;
    char number[32];
    int digits = 0;
    uint32_t directive = femu_format_directive((const uint8_t *)p, strlen(p));
    switch (directive) {
      case 1U: {
        const char *text = va_arg(args, const char *);
        if (text == NULL) text = "(null)";
        at = PUT(text, strlen(text));
        break;
      }
      case 2U: at = PUT("%", 1U); break;
      case 3U: digits = snprintf(number, sizeof(number), "%d", va_arg(args, int)); break;
      case 4U: digits = snprintf(number, sizeof(number), "%u", va_arg(args, unsigned)); break;
      case 5U: digits = snprintf(number, sizeof(number), "%zu", va_arg(args, size_t)); break;
      case 6U: digits = snprintf(number, sizeof(number), "%ld", va_arg(args, long)); break;
      case 7U: digits = snprintf(number, sizeof(number), "%lu", va_arg(args, unsigned long)); break;
      case 8U: digits = snprintf(number, sizeof(number), "%lld", va_arg(args, long long)); break;
      case 9U: digits = snprintf(number, sizeof(number), "%llu", va_arg(args, unsigned long long)); break;
      case 10U: {
        int length = va_arg(args, int);
        const char *text = va_arg(args, const char *);
        if (length <= 0 || text == NULL) break;
        at = visible ? femu_format_put_visible(dst, cap, at, (const uint8_t *)text, (size_t)length, SIZE_MAX)
                     : PUT(text, (size_t)length);
        break;
      }
      default: return false;
    }
    if (digits > 0) at = PUT(number, (size_t)digits);
    p += directive <= 4U ? 1 : directive <= 7U ? 2 : 3;
  }
  *out_len = at;
  return true;
}

femu_slice_t femu_format(femu_arena_t *arena, bool visible, const char *fmt, va_list args) {
  va_list first;
  va_copy(first, args);
  size_t len = 0U;
  uint8_t none[1] = {0U};
  bool known = format_pass(none, 0U, visible, fmt, first, &len);
  va_end(first);
  uint8_t *dst = known && len != SIZE_MAX ? (uint8_t *)femu_arena_alloc(arena, len + 1U) : NULL;
  if (dst == NULL) return (femu_slice_t){0};
  (void)format_pass(dst, len, visible, fmt, args, &len);
  dst[len] = 0U;
  return femu_slice_from_bytes(dst, len);
}

char *femu_format_bounded(char *dst, size_t cap, const char *fmt, ...) {
  femu_arena_t arena;
  femu_slice_t text = {0};
  if (femu_arena_init(&arena, 1024U)) {
    va_list args;
    va_start(args, fmt);
    text = femu_format(&arena, true, fmt, args);
    va_end(args);
    if (text.ptr != NULL) (void)snprintf(dst, cap, "%s", (const char *)text.ptr);
    femu_arena_destroy(&arena);
  }
  if (text.ptr == NULL) (void)snprintf(dst, cap, "out of memory");
  return dst;
}

const char *femu_visible_text(femu_arena_t *arena, femu_slice_t text) {
  uint8_t *dst = text.len <= (SIZE_MAX - 1U) / 2U ? (uint8_t *)femu_arena_alloc(arena, text.len * 2U + 1U) : NULL;
  if (dst == NULL) return "out of memory";
  size_t n = femu_visible_copy(dst, text.ptr, text.len);
  dst[n] = 0U;
  return (const char *)dst;
}
