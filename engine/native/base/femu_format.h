#ifndef FEMU_FORMAT_H
#define FEMU_FORMAT_H
/* Formatted text that keeps the bytes of a slice. `%.*s` of the C library stops at the first NUL of its argument, so
 * two different names gave one text, and a message lost the rest of the name it quotes. */
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The directive that starts at `p`, the byte after a `%`: 1 `s`, 2 `%`, 3 `d`, 4 `u`, 5 `zu`, 6 `ld`, 7 `lu`,
 * 8 `lld`, 9 `llu`, 10 `.*s`; 0 for any other, which the caller refuses. */
static inline uint32_t femu_format_directive(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return <= 10)
  _ensures((return == 1) == (n > 0 && p[0] == 115))
  _ensures((return == 2) == (n > 0 && p[0] == 37))
  _ensures((return == 3) == (n > 0 && p[0] == 100))
  _ensures((return == 4) == (n > 0 && p[0] == 117))
  _ensures((return == 5) == (n > 1 && p[0] == 122 && p[1] == 117))
  _ensures((return == 6) == (n > 1 && p[0] == 108 && p[1] == 100))
  _ensures((return == 7) == (n > 1 && p[0] == 108 && p[1] == 117))
  _ensures((return == 8) == (n > 2 && p[0] == 108 && p[1] == 108 && p[2] == 100))
  _ensures((return == 9) == (n > 2 && p[0] == 108 && p[1] == 108 && p[2] == 117))
  _ensures((return == 10) == (n > 2 && p[0] == 46 && p[1] == 42 && p[2] == 115))
{
  if (n == 0U) return 0U;
  uint8_t a = p[0];
  if (a == 's') return 1U;
  if (a == '%') return 2U;
  if (a == 'd') return 3U;
  if (a == 'u') return 4U;
  if (n == 1U) return 0U;
  uint8_t b = p[1];
  if (a == 'z') return b == 'u' ? 5U : 0U;
  if (a == 'l' && b == 'd') return 6U;
  if (a == 'l' && b == 'u') return 7U;
  if (n == 2U) return 0U;
  uint8_t c = p[2];
  if (a == 'l' && b == 'l' && c == 'd') return 8U;
  if (a == 'l' && b == 'l' && c == 'u') return 9U;
  if (a == '.' && b == '*' && c == 's') return 10U;
  return 0U;
}

/* Appends `n` bytes at `at` of a text whose buffer holds `cap`, all of them or none, and returns the length the text has
 * with them (`limit`, the greatest size_t, when that is more), so the first pass over a format, with `cap` 0, measures it. */
static inline size_t femu_format_put(_array uint8_t *dst, size_t cap, size_t at, _array const uint8_t *src, size_t n,
                                     size_t limit)
  _requires(at <= limit && cap <= limit && cap <= dst._length && n <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures((_specint)at + (_specint)n <= (_specint)limit ==> (_specint)return == (_specint)at + (_specint)n)
  _ensures((_specint)at + (_specint)n > (_specint)limit ==> return == limit)
  _ensures((_specint)at + (_specint)n <= (_specint)cap ==>
           _forall(size_t k, k < n ==> dst[(_specint)at + (_specint)k] == src[k]))
  _ensures(_forall(size_t k, (k < dst._length && (k < at || (_specint)at + (_specint)n > (_specint)cap ||
                              (_specint)k >= (_specint)at + (_specint)n)) ==> dst[k] == _old(dst[k])))
{
  if (n > limit - at) return limit;
  if (at > cap || n > cap - at) return at + n;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= src._length && at <= cap && n <= cap - at && cap <= dst._length)
    _invariant(dst._length == _old(dst._length))
    _invariant(_forall(size_t k, k < i ==> dst[(_specint)at + (_specint)k] == src[k]))
    _invariant(_forall(size_t k, (k < dst._length && (k < at || (_specint)k >= (_specint)at + (_specint)i)) ==>
                                     dst[k] == _old(dst[k])))
    _decreases(n - i)
  {
    dst[at + i] = src[i];
  }
  return at + n;
}

/* `femu_format_put` for a text whose NULs are written as a backslash and `0`, for a message kept as a C string: no byte
 * it writes is NUL, and a text without a NUL takes the room it has. */
static inline size_t femu_format_put_visible(_array uint8_t *dst, size_t cap, size_t at, _array const uint8_t *src, size_t n,
                                             size_t limit)
  _requires(at <= limit && cap <= limit && cap <= dst._length && n <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(at <= return && return <= limit)
  _ensures(return < limit ==> (_specint)return <= (_specint)at + 2 * (_specint)n)
  _ensures((return < limit && _forall(size_t j, j < n ==> src[j] != 0)) ==> (_specint)return == (_specint)at + (_specint)n)
  _ensures((return <= cap && return < limit) ==> _forall(size_t k, (at <= k && k < return) ==> dst[k] != 0))
  _ensures(_forall(size_t k, (k < dst._length && (k < at || k >= cap)) ==> dst[k] == _old(dst[k])))
{
  size_t o = at;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= src._length && cap <= limit && cap <= dst._length)
    _invariant(dst._length == _old(dst._length))
    _invariant(at <= o && o <= limit && (_specint)o <= (_specint)at + 2 * (_specint)i)
    _invariant(_forall(size_t j, j < i ==> src[j] != 0) ==> (_specint)o == (_specint)at + (_specint)i)
    _invariant(o <= cap ==> _forall(size_t k, (at <= k && k < o) ==> dst[k] != 0))
    _invariant(_forall(size_t k, (k < dst._length && (k < at || k >= cap)) ==> dst[k] == _old(dst[k])))
    _decreases(n - i)
  {
    uint8_t c = src[i];
    size_t w = 1U;
    if (c == 0U) w = 2U;
    if (w > limit - o) return limit;
    if (o <= cap && w <= cap - o) {
      if (c == 0U) {
        dst[o] = 92U;
        dst[o + 1U] = 48U;
      } else {
        dst[o] = c;
      }
    }
    o += w;
  }
  return o;
}

/* `src` with every NUL written as a backslash and `0`, for a text kept as a C string. Returns the length written: no
 * byte of it is NUL, and a text without a NUL is copied as it is. `dst` holds the worst case. */
static inline size_t femu_visible_copy(_array uint8_t *dst, _array const uint8_t *src, size_t n)
  _requires(n <= src._length && (_specint)n * 2 <= (_specint)dst._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(n <= return && (_specint)return <= (_specint)n * 2)
  _ensures(_forall(size_t k, k < return ==> dst[k] != 0))
  _ensures(_forall(size_t j, j < n ==> src[j] != 0) ==> return == n)
  _ensures(_forall(size_t j, j < n ==> src[j] != 0) ==> _forall(size_t k, k < n ==> dst[k] == src[k]))
{
  size_t o = 0U;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= src._length && dst._length == _old(dst._length))
    _invariant((_specint)n * 2 <= (_specint)dst._length)
    _invariant(i <= o && (_specint)o <= (_specint)i * 2)
    _invariant(_forall(size_t k, k < o ==> dst[k] != 0))
    _invariant(_forall(size_t j, j < i ==> src[j] != 0) ==> o == i)
    _invariant(_forall(size_t j, j < i ==> src[j] != 0) ==> _forall(size_t k, k < i ==> dst[k] == src[k]))
    _decreases(n - i)
  {
    uint8_t c = src[i];
    if (c == 0U) {
      dst[o] = 92U;
      dst[o + 1U] = 48U;
      o += 2U;
    } else {
      dst[o] = c;
      o += 1U;
    }
  }
  return o;
}

#ifndef C2PULSE
#include "femu_arena.h"
#include "femu_slice.h"

/* `fmt` in `arena`, NUL-terminated, with the exact bytes of each `%.*s`, or with its NULs made visible when the result is
 * used as a C string. `ptr` is NULL when out of memory, or for a directive that `femu_format_directive` does not know
 * (scripts/check-format-directives.py finds one in the sources). */
femu_slice_t femu_format(femu_arena_t *arena, bool visible, const char *fmt, va_list args);

#if defined(__MINGW32__) && defined(__MINGW_PRINTF_FORMAT)
#define FEMU_PRINTF_FMT __MINGW_PRINTF_FORMAT
#else
#define FEMU_PRINTF_FMT printf
#endif

/* The same text, NULs visible, as a C string in the `cap` bytes at `dst`, cut to fit. Returns `dst`. */
char *femu_format_bounded(char *dst, size_t cap, const char *fmt, ...) __attribute__((format(FEMU_PRINTF_FMT, 3, 4)));

/* `text` as a C string in `arena`, its NULs made visible; a fixed text when out of memory, so never NULL. */
const char *femu_visible_text(femu_arena_t *arena, femu_slice_t text);
#endif
#endif
