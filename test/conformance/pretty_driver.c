#include "femu_json.h"
#include "femu_json_pretty.h"

int main(void) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536)) return 1;
  char line[65536];
  while (fgets(line, sizeof line, stdin)) {
    femu_arena_reset_state(&arena);
    femu_json_val_t root;
    if (!strchr(line, '\n') || femu_json_parse(femu_slice_from_cstr(line), &arena, &root)) return 2;
    for (int mode = 0; mode < 2; ++mode) {
      femu_sbuf_t out = {.arena = &arena};
      femu_json_pretty(&out, &root, 0, mode == 0);
      if (out.oom) return 3;
      for (size_t i = 0; i < out.len; ++i) printf("%02x", out.buf[i]);
      putchar('\n');
      femu_sbuf_free(&out);
    }
  }
  femu_arena_destroy(&arena);
  return ferror(stdin) || ferror(stdout);
}
