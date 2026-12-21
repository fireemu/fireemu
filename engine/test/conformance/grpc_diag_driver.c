#include "femu_grpc_diag.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void tonic_wire(const char *message) {
  for (; *message; ++message) {
    uint8_t b = (uint8_t)*message;
    if (femu_grpc_tonic_escape(b)) printf("%%%02X", (unsigned)b);
    else putchar(b);
  }
}

int main(void) {
  uint8_t field[] = {'a', 'b', 0};
  if (!femu_grpc_encoding_valid(field, 2, 3) || femu_grpc_encoding_valid(field, 2, 2) ||
      femu_grpc_encoding_valid(field, 2, 1)) return 1;
  for (unsigned b = 0; b < 256; ++b) {
    field[1] = (uint8_t)b;
    if (femu_grpc_encoding_valid(field, 2, 3) != (b >= 32 && b <= 126)) return 1;
    bool escape = b < 32 || b > 126 || strchr(" \"#%<>`?{}", (int)b) != NULL;
    if (femu_grpc_tonic_escape((uint8_t)b) != escape) return 1;
  }
  char large[514];
  memset(large, 'a', sizeof(large));
  femu_grpc_diag_t unsupported = {.cause = FEMU_GRPC_DIAG_ENCODING, .encoding = large};
  femu_grpc_status_t status, product;
  for (size_t n = sizeof(status.message) + 1; n >= sizeof(status.message) - 1; --n) {
    large[n - strlen("Content is compressed with `` which isn't supported")] = 0;
    if (femu_grpc_render(unsupported, &status, &product) != (n < sizeof(status.message))) return 1;
  }
  char line[128], encoding[96];
  size_t len;
  while (fgets(line, sizeof(line), stdin)) {
    if (sscanf(line, "%95s %zu", encoding, &len) != 2 || len > 2U * FEMU_FIRESTORE_MAX_REQUEST_BYTES) return 1;
    for (size_t i = 0; encoding[i]; ++i) if (encoding[i] < 33 || encoding[i] > 126) return 1;
    uint8_t *buf = malloc(len + 1U);
    if (!buf || fread(buf, 1, len, stdin) != len) return 1;
    buf[len] = 0x55; /* Sentinel immediately outside the logical body. */
    femu_slice_t input = femu_slice_from_bytes(buf, len);
    const char *enc = strcmp(encoding, "-") ? encoding : NULL;
    femu_grpc_diag_t d = femu_grpc_diagnose(input, enc, true);
    femu_grpc_diag_t open = femu_grpc_diagnose(input, enc, false);
    femu_grpc_status_t raw, normalized;
    if (open.eof || !d.eof || d.encoding != enc || open.encoding != enc) return 1;
    if (d.cause == FEMU_GRPC_DIAG_COMPLETE || d.cause == FEMU_GRPC_DIAG_MISSING || d.cause == FEMU_GRPC_DIAG_EOF) {
      if (open.cause != FEMU_GRPC_DIAG_PENDING || femu_grpc_render(open, &raw, &normalized)) return 1;
    } else if (d.cause != open.cause) return 1;
    if (!femu_grpc_render(d, &raw, &normalized)) return 1;
    printf("%u\t%s\t", raw.code, raw.message);
    tonic_wire(raw.message);
    printf("\t%u\t%s\t", normalized.code, normalized.message);
    if (normalized.code != raw.code) {
      tonic_wire(normalized.message);
    } else {
      femu_arena_t arena;
      femu_slice_t wire;
      if (!femu_arena_init(&arena, 0) ||
          !femu_grpc_percent_encode_message(femu_slice_from_cstr(normalized.message), &arena, &wire)) return 1;
      fwrite(wire.ptr, 1, wire.len, stdout);
      femu_arena_destroy(&arena);
    }
    printf("\t%u,%u,%u,%zu,%zu\n", d.header_bytes, d.flag, d.declared, d.received, d.complete_frames);
    free(buf);
  }
  return ferror(stdin) || ferror(stdout);
}
