#define _POSIX_C_SOURCE 200809L
#include "femu_json_esf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex(femu_slice_t bytes) {
  static const char digits[] = "0123456789abcdef";
  printf("%zu:", bytes.len);
  for (size_t i = 0; i < bytes.len; ++i) {
    putchar(digits[bytes.ptr[i] >> 4]);
    putchar(digits[bytes.ptr[i] & 15]);
  }
}

static void visit(void *ctx, size_t depth, femu_slice_t key, char type) {
  char *parents = ctx;
  if (depth > FEMU_JSON_ESF_MAX_DEPTH) abort();
  parents[depth] = type;
  printf("%zu:%c:", depth, type);
  hex(depth && parents[depth - 1] == '{' ? key : femu_slice_from_bytes(NULL, 0));
  putchar(' ');
}

int main(void) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536)) return 1;
  char *line = NULL;
  size_t cap = 0;
  while (getline(&line, &cap, stdin) >= 0) {
    char mode[16];
    size_t len;
    int offset = 0;
    if (sscanf(line, "%15[a-z]:%zu:%n", mode, &len, &offset) != 2 || offset == 0) return 2;
    const uint8_t *encoded = (const uint8_t *)line + offset;
    size_t n = strcspn((const char *)encoded, "\n");
    if (n % 2 || len != n / 2) return 2;
    /* A tight allocation lets address sanitizers catch even one-byte lookahead past EOF. */
    uint8_t *data = malloc(len ? len : 1);
    if (!data) return 1;
    for (size_t i = 0; i < len; ++i) {
      uint8_t hi = femu_json_esf_hex_nibble(encoded[2 * i]);
      uint8_t lo = femu_json_esf_hex_nibble(encoded[2 * i + 1]);
      if (hi >= 16 || lo >= 16) return 2;
      data[i] = (uint8_t)(hi * 16 + lo);
    }
    femu_arena_reset_state(&arena);
    femu_slice_t body = femu_slice_from_bytes(data, len), result;
    if (!strcmp(mode, "storage")) {
      if (!femu_json_esf_render_storage_eof(body, &arena, &result)) return 3;
      printf("err:");
      hex(result);
      free(data);
      putchar('\n');
      continue;
    }
    femu_json_val_t value;
    femu_json_esf_error_t err;
    char parents[FEMU_JSON_ESF_MAX_DEPTH + 1];
    femu_json_esf_status_t status = femu_json_esf_visit(body, !strcmp(mode, "official"), &arena,
                                                       &value, &err, visit, parents);
    if (status == FEMU_JSON_ESF_OK) {
      if (femu_json_write(&value, &arena, &result) != FEMU_JSON_OK) return 3;
      printf("ok:");
    } else {
      if (status != FEMU_JSON_ESF_ERR_SYNTAX || !femu_json_esf_render(&err, body, &arena, &result)) return 3;
      printf("err:");
    }
    hex(result);
    free(data);
    putchar('\n');
  }
  free(line);
  femu_arena_destroy(&arena);
  return ferror(stdin) || ferror(stdout);
}
