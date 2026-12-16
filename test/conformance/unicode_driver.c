/* One operation followed by hexadecimal scalars per line. */
#include "femu_unicode.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 262144)) return 1;
  char line[16384];
  uint32_t input[2048];
  while (fgets(line, sizeof(line), stdin)) {
    femu_arena_reset_state(&arena);
    fu_text text = {input, 0};
    for (char *p = line + 1; *p == ' ';) {
      char *end;
      unsigned long cp = strtoul(p, &end, 16);
      if (p == end || cp > 0x10ffff || text.n == FU_COUNT(input)) return 2;
      input[text.n++] = (uint32_t)cp;
      p = end;
    }
    if (line[0] == 'w') {
      fu_break_state state = {0};
      for (size_t i = 0; i < text.n; ++i) if (fu_break(&state, text, i)) printf("%zu ", i);
      printf("%zu", text.n);
    } else {
      fu_op op = line[0] == 'n' ? FU_NFKC : line[0] == 'l' ? FU_LOWER : line[0] == 'u' ? FU_UPPER : FU_FOLD;
      if (!fu_map(&arena, &text, op)) return 3;
      for (size_t i = 0; i < text.n; ++i) printf("%s%x", i ? " " : "", text.s[i]);
    }
    putchar('\n');
  }
  femu_arena_destroy(&arena);
  return 0;
}
