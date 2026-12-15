/* Conformance driver for the Rules regex engine (native/re2/femu_re2.c). Reads lines `P <hex pattern>` and
 * `W <hex WTF-8 pattern>` and `T <hex text>` (a pattern applies to the texts after it) and prints, in the format of tools/conformance-oracle's
 * `regex` mode, `compile ok` or `compile error` with a category and hex cause and display and `full=<0|1|E> rep=<hex|E> split=<hex,...|E>` for a
 * text: the full match, femu_re2_replace_all with the replacement "\x01$0\x02", and the parts of femu_re2_split. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_re2.h"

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

static void put_hex(const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static void put_cause(const femu_re2_diagnostic_t *detail) {
  put_hex((const uint8_t *)detail->prefix, strlen(detail->prefix));
  put_hex(detail->argument, detail->length);
  put_hex((const uint8_t *)detail->suffix, strlen(detail->suffix));
}

int main(void) {
  static char line[1U << 16];
  static uint8_t buf[1U << 15];
  femu_re2_prog_t prog;
  int state = 0; /* 0 no pattern, 1 compiled, 2 refused */
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1U << 16)) return 1;
  while (fgets(line, sizeof(line), stdin) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    size_t n = unhex(line + 2, buf);
    if (line[0] == 'C') {
      /* `C <hex pattern>`: the code points whose one-character string the pattern matches in full, as ranges. */
      femu_re2_prog_t cls;
      memset(&cls, 0, sizeof(cls));
      if (femu_re2_compile(femu_slice_from_bytes(buf, n), &cls) != FEMU_RE2_OK) {
        printf("compile error\n");
        continue;
      }
      long lo = -1, hi = -1;
      bool first = true;
      for (uint32_t cp = 0; cp <= 0x10FFFFU; cp++) {
        if (cp >= 0xD800U && cp <= 0xDFFFU) continue;
        uint8_t u[4];
        size_t w = cp < 0x80U ? 1 : cp < 0x800U ? 2 : cp < 0x10000U ? 3 : 4;
        if (w == 1) u[0] = (uint8_t)cp;
        else if (w == 2) u[0] = (uint8_t)(0xC0U | (cp >> 6)), u[1] = (uint8_t)(0x80U | (cp & 0x3FU));
        else if (w == 3)
          u[0] = (uint8_t)(0xE0U | (cp >> 12)), u[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU)),
          u[2] = (uint8_t)(0x80U | (cp & 0x3FU));
        else
          u[0] = (uint8_t)(0xF0U | (cp >> 18)), u[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU)),
          u[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU)), u[3] = (uint8_t)(0x80U | (cp & 0x3FU));
        bool m = false;
        if (femu_re2_is_full_match(&cls, femu_slice_from_bytes(u, w), &m) != FEMU_RE2_OK) m = false;
        if (!m) continue;
        if (hi >= 0 && ((uint32_t)hi + 1U == cp || (hi == 0xD7FF && cp == 0xE000U))) {
          hi = cp;
          continue;
        }
        if (lo >= 0) printf("%s%lx-%lx", first ? "" : " ", lo, hi), first = false;
        lo = hi = cp;
      }
      if (lo >= 0) printf("%s%lx-%lx", first ? "" : " ", lo, hi);
      printf("\n");
      femu_re2_destroy(&cls);
      continue;
    }
    if (line[0] == 'P' || line[0] == 'W') {
      if (state == 1) femu_re2_destroy(&prog);
      memset(&prog, 0, sizeof(prog));
      femu_re2_diagnostic_t detail;
      state = femu_re2_compile_diagnostic(femu_slice_from_bytes(buf, n), line[0] == 'W', &prog, &detail) == FEMU_RE2_OK ? 1 : 2;
      if (state == 1) {
        printf("compile ok\n");
      } else {
        printf("compile error %s message=", detail.category);
        put_cause(&detail);
        printf(" display=");
        put_hex((const uint8_t *)FEMU_RE2_DISPLAY_PREFIX, sizeof(FEMU_RE2_DISPLAY_PREFIX) - 1U);
        put_cause(&detail);
        printf("\n");
      }
      continue;
    }
    if (state != 1) {
      printf("skip\n");
      continue;
    }
    femu_slice_t text = femu_slice_from_bytes(buf, n);
    bool matched = false;
    femu_re2_err_t e = femu_re2_is_full_match(&prog, text, &matched);
    if (e != FEMU_RE2_OK) printf("full=E:native:%d", (int)e);
    else printf("full=%d", matched ? 1 : 0);
    femu_arena_reset_state(&arena);
    femu_slice_t rep;
    static const uint8_t repl[] = {0x01, '$', '0', 0x02};
    e = femu_re2_replace_all(&prog, text, femu_slice_from_bytes(repl, sizeof(repl)), &arena, &rep);
    printf(" rep=");
    if (e != FEMU_RE2_OK) printf("E:native:%d", (int)e);
    else put_hex(rep.ptr, rep.len);
    femu_slice_t *parts = NULL;
    size_t count = 0;
    e = femu_re2_split(&prog, text, &arena, &parts, &count);
    printf(" split=");
    if (e != FEMU_RE2_OK) {
      printf("E:native:%d", (int)e);
    } else {
      for (size_t i = 0; i < count; i++) {
        if (i > 0) printf(",");
        put_hex(parts[i].ptr, parts[i].len);
      }
    }
    printf("\n");
  }
  if (state == 1) femu_re2_destroy(&prog);
  femu_arena_destroy(&arena);
  return 0;
}
