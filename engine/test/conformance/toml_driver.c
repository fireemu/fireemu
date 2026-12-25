/* Differential conformance driver for the TOML configuration reader.
 *
 * For each file named on the command line (or one path per line on stdin), runs the same TOML path as
 * `femu_config_parse` with no runtime config and prints one JSON line:
 * {"file": <path>, "ok": true, "value": <json>} or {"file": <path>, "ok": false, "error": <text>}.
 * The output format matches tools/conformance-oracle so test/conformance/compare.py can diff them. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_config.h"

static void put_json_string(const char *s, size_t n) {
  putchar('"');
  for (size_t i = 0; i < n; i++) {
    unsigned char ch = (unsigned char)s[i];
    if (ch == '"' || ch == '\\') {
      putchar('\\');
      putchar(ch);
    } else if (ch < 0x20U) {
      printf("\\u%04x", ch);
    } else {
      putchar(ch);
    }
  }
  putchar('"');
}

static bool read_file(const char *path, char **out, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) return false;
  size_t cap = 4096, n = 0;
  char *buf = malloc(cap);
  for (;;) {
    if (buf == NULL) {
      fclose(f);
      return false;
    }
    n += fread(buf + n, 1, cap - n, f);
    if (n < cap) break;
    cap *= 2;
    char *grown = realloc(buf, cap);
    if (grown == NULL) free(buf);
    buf = grown;
  }
  fclose(f);
  *out = buf;
  *len = n;
  return true;
}

static int run_one(const char *path) {
  char *text = NULL;
  size_t len = 0;
  if (!read_file(path, &text, &len)) {
    fprintf(stderr, "%s: cannot read\n", path);
    return 2;
  }
  femu_slice_t input = femu_slice_from_bytes((const uint8_t *)text, len);
  char err[1024] = {0};
  printf("{\"file\":");
  put_json_string(path, strlen(path));
  if (!femu_config_parse(input, true, "", NULL, NULL, NULL, err, sizeof(err))) {
    printf(",\"ok\":false,\"error\":");
    put_json_string(err, strlen(err));
  } else {
    femu_arena_t arena;
    femu_slice_t json = {0};
    if (!femu_arena_init(&arena, 65536U) || !femu_config_toml_to_json(input, "", &arena, &json, err, sizeof(err))) {
      fprintf(stderr, "%s: accepted by femu_config_parse but not by femu_config_toml_to_json: %s\n", path, err);
      free(text);
      return 2;
    }
    printf(",\"ok\":true,\"value\":%.*s", (int)json.len, (const char *)json.ptr);
    femu_arena_destroy(&arena);
  }
  printf("}\n");
  free(text);
  return 0;
}

int main(int argc, char **argv) {
  int status = 0;
  if (argc > 1) {
    for (int i = 1; i < argc; i++) status |= run_one(argv[i]);
    return status;
  }
  char line[4096];
  while (fgets(line, sizeof(line), stdin) != NULL) {
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
    if (n > 0) status |= run_one(line);
  }
  return status;
}
