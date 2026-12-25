#define _POSIX_C_SOURCE 200809L
#include "toml_lines.h"
#include "femu_config.h"

/* Encode bytes before writing so diagnostics cannot alter the record boundaries. */
static void bytes(const void *data, size_t n) {
  const unsigned char *p = data;
  for (size_t i = 0; i < n; ++i) printf("%02x", p[i]);
}

static bool dump(const char *id, femu_slice_t text) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return false;
  femu_slice_t json = {0};
  char err[4096] = {0};
  bool ok = femu_config_toml_to_json(text, "input.toml", &arena, &json, err, sizeof(err));
  bytes(id, strlen(id));
  printf("\t%d\t", ok);
  bytes(json.ptr, json.len);
  putchar('\t');
  bytes(err, strlen(err));
  femu_arena_destroy(&arena);
  for (int full = 0; full <= 1; ++full) {
    femu_config_t config;
    err[0] = 0;
    ok = femu_config_parse(text, true, "input.toml", full ? &config : NULL, NULL, NULL, err, sizeof(err));
    printf("\t%d\t", ok);
    bytes(err, strlen(err));
    if (ok && full) femu_config_destroy(&config);
  }
  putchar('\n');
  return true;
}

int main(void) { return toml_lines(dump); }
