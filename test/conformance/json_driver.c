/* Conformance driver for the JSON parser and writer (native/json/femu_json.c).
 *
 *   json_driver json   reads one file path per line on stdin; for each, parses the file two ways (see `modes`) and
 *                      prints one JSON line {"file": <path>, "core": R, "serde": R}, where R is {"ok": true, "text":
 *                      <hex of femu_json_write's output>} or {"ok": false, "error": <code>}.
 *   json_driver f64    reads one IEEE 754 bit pattern per line (16 hex digits) and prints femu_json_format_f64's
 *                      text for each (an empty line for NaN and the infinities).
 * test/conformance/compare_json.py compares both with JSONTestSuite and tools/conformance-oracle. */
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_json.h"
#include "femu_ps_rest_json.h"

static void put_json_string(const char *s) {
  putchar('"');
  for (; *s != '\0'; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20U || c == 0x7fU) printf("\\u%04x", c);
    else putchar(c);
  }
  putchar('"');
}

static int run_json(void) {
  static char path[4096];
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1U << 16)) return 1;
  while (fgets(path, sizeof(path), stdin) != NULL) {
    path[strcspn(path, "\n")] = '\0';
    if (path[0] == '\0') continue;
    FILE *f = fopen(path, "rb");
    if (f == NULL) return 2;
    static uint8_t buf[1U << 22];
    size_t len = fread(buf, 1U, sizeof(buf), f);
    fclose(f);
    printf("{\"file\":");
    put_json_string(path);
    /* core: the grammar of the reference's core parser (json.rs: depth 64, 1e400 read as an infinity);
     * serde: the serde_json reading the server uses for request bodies (number kinds kept, depth 127). */
    static const struct {
      const char *name;
      bool serde;
      femu_json_parse_opts_t opts;
    } modes[] = {{"core", false, {FEMU_JSON_DEFAULT_MAX_DEPTH, true}}, {"serde", true, {127U, false}}};
    for (size_t m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
      femu_arena_reset_state(&arena);
      femu_json_val_t root;
      femu_slice_t input = femu_slice_from_bytes(buf, len);
      if (modes[m].serde) {
        /* The server decides what serde_json accepts with femu_ps_serde_json_check (its nesting limit and its error
         * text included) and builds the tree with femu_json after that. */
        femu_ps_buf_t why;
        femu_ps_buf_init(&why);
        bool valid = femu_ps_serde_json_check(femu_slice_from_bytes(buf, len), &why);
        if (!valid) {
          printf(",\"%s\":{\"ok\":false,\"message\":", modes[m].name);
          char *msg = malloc(why.len + 1U);
          if (msg == NULL) return 1;
          memcpy(msg, why.ptr != NULL ? why.ptr : "", why.len);
          msg[why.len] = '\0';
          put_json_string(msg);
          free(msg);
          femu_ps_buf_free(&why);
          printf("}");
          continue;
        }
        femu_ps_buf_free(&why);
      }
      size_t err_offset = SIZE_MAX;
      femu_json_err_t e = modes[m].serde ? femu_json_parse_preserve_number_kinds_ex(input, &arena, modes[m].opts, &root)
                                         : femu_json_parse_ex(input, &arena, modes[m].opts, &root, &err_offset);
      femu_slice_t text;
      if (e == FEMU_JSON_OK) {
        e = femu_json_write(&root, &arena, &text);
        /* Read but not writable: an infinity (the core grammar reads 1e400 as one), which JSON cannot spell. */
        if (e != FEMU_JSON_OK) {
          printf(",\"%s\":{\"ok\":true,\"unwritable\":%d}", modes[m].name, (int)e);
          continue;
        }
      }
      if (e != FEMU_JSON_OK) {
        printf(",\"%s\":{\"ok\":false,\"error\":%d,\"offset\":%lld}", modes[m].name, (int)e,
               err_offset == SIZE_MAX ? -1LL : (long long)err_offset);
        continue;
      }
      printf(",\"%s\":{\"ok\":true,\"text\":\"", modes[m].name);
      for (size_t i = 0; i < text.len; i++) printf("%02x", text.ptr[i]);
      printf("\"}");
    }
    printf("}\n");
  }
  femu_arena_destroy(&arena);
  return 0;
}

static int run_f64(void) {
  char line[64];
  while (fgets(line, sizeof(line), stdin) != NULL) {
    uint64_t bits = strtoull(line, NULL, 16);
    double v;
    memcpy(&v, &bits, sizeof(v));
    char out[FEMU_JSON_F64_MAX_BYTES];
    size_t n = femu_json_format_f64(v, out);
    printf("%.*s\n", (int)n, out);
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "json") == 0) return run_json();
  if (argc == 2 && strcmp(argv[1], "f64") == 0) return run_f64();
  fprintf(stderr, "usage: json_driver json|f64\n");
  return 2;
}
