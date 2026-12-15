/* Conformance driver for the WebSocket frame decoder and message assembler (native/wire/femu_ws.c).
 *
 *   ws_driver frames   reads one file path per line on stdin. Each file is one test: the first line is the frame and
 *                      message limit in bytes, the rest is the client's byte stream. The stream goes through the loop
 *                      of femu_product_port.c `ws_drain` (decode a frame, push it, stop at a violation, a close or the
 *                      end of the bytes) and one JSON line is printed: {"file": <path>, "trace": [...], "end": <how
 *                      it ended>}, in the format of tools/conformance-oracle's `ws` mode.
 *   ws_driver accept   reads one Sec-WebSocket-Key per line and prints femu_ws_accept_key's answer.
 * test/conformance/compare_ws.py compares both with RFC 6455 and the reference. */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_ws.h"

static void put_hex(const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static const char *error_name(femu_ws_status_t st) {
  switch (st) {
    case FEMU_WS_ERR_RESERVED_BITS: return "reserved-bits";
    case FEMU_WS_ERR_UNKNOWN_OPCODE: return "unknown-opcode";
    case FEMU_WS_ERR_UNMASKED: return "unmasked";
    case FEMU_WS_ERR_BAD_CONTROL: return "bad-control";
    case FEMU_WS_ERR_TOO_BIG: return "too-big";
    case FEMU_WS_ERR_UNEXPECTED_CONTINUATION: return "unexpected-continuation";
    case FEMU_WS_ERR_EXPECTED_CONTINUATION: return "expected-continuation";
    case FEMU_WS_ERR_INVALID_UTF8: return "invalid-utf8";
    case FEMU_WS_ERR_BAD_CLOSE: return "bad-close";
    case FEMU_WS_ERR_OOM: return "oom";
    default: return "unknown-status";
  }
}

static void run_file(const char *path) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) exit(2);
  static uint8_t buf[1U << 22];
  size_t len = fread(buf, 1U, sizeof(buf), f);
  fclose(f);
  uint8_t *nl = memchr(buf, '\n', len);
  if (nl == NULL) exit(2);
  size_t limit = (size_t)strtoull((const char *)buf, NULL, 10);
  size_t off = (size_t)(nl - buf) + 1U;
  femu_ws_assembler_t a;
  femu_ws_assembler_init(&a, limit);
  printf("{\"file\":\"%s\",\"trace\":[", path);
  const size_t start = off;
  for (;;) {
    /* Snapshot before decode and push, including partial headers and EOF. Offsets exclude the limit line. */
    printf("%s{\"offset\":%zu,\"opcode\":", off == start ? "" : ",", off - start);
    if (off == len) printf("null");
    else printf("%u", (unsigned)(buf[off] & 15U));
    printf(",\"open\":");
    if (a.open) printf("[%u,%zu]", (unsigned)a.open_opcode, a.len);
    else printf("null");
    printf("}");
    femu_ws_frame_t fr;
    femu_ws_status_t st = femu_ws_decode_frame(buf + off, len - off, (uint64_t)limit, &fr);
    if (st == FEMU_WS_NEED_MORE) {
      printf("],\"end\":\"incomplete %zu\"}\n", len - off);
      break;
    }
    if (st == FEMU_WS_OK) {
      off += fr.consumed;
      femu_ws_message_t m;
      st = femu_ws_assembler_push(&a, fr.fin, fr.opcode, fr.payload, &m);
      if (st == FEMU_WS_OK) {
        if (m.kind == FEMU_WS_MSG_NONE) continue;
        if (m.kind == FEMU_WS_MSG_CLOSE) {
          if (m.has_close_code) printf("],\"end\":\"close %u\"}\n", (unsigned)m.close_code);
          else printf("],\"end\":\"close none\"}\n");
          break;
        }
        printf(",\"");
        if (m.kind == FEMU_WS_MSG_TEXT) printf("text "), put_hex(m.payload.ptr, m.payload.len);
        else if (m.kind == FEMU_WS_MSG_BINARY) printf("binary "), put_hex(m.payload.ptr, m.payload.len);
        else if (m.kind == FEMU_WS_MSG_PING) printf("ping "), put_hex(m.payload.ptr, m.payload.len);
        else printf("pong");
        printf("\"");
        continue;
      }
    }
    printf("],\"end\":\"error %u %s\"}\n", (unsigned)femu_ws_close_code_for(st), error_name(st));
    break;
  }
  femu_ws_assembler_destroy(&a);
}

int main(int argc, char **argv) {
  char line[4096];
  if (argc == 2 && strcmp(argv[1], "frames") == 0) {
    while (fgets(line, sizeof(line), stdin) != NULL) {
      line[strcspn(line, "\n")] = '\0';
      if (line[0] != '\0') run_file(line);
    }
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "accept") == 0) {
    while (fgets(line, sizeof(line), stdin) != NULL) {
      line[strcspn(line, "\n")] = '\0';
      char out[FEMU_WS_ACCEPT_KEY_CHARS + 1U];
      if (femu_ws_accept_key(femu_slice_from_cstr(line), out)) printf("%s\n", out);
      else printf("-\n");
    }
    return 0;
  }
  fprintf(stderr, "usage: ws_driver frames|accept\n");
  return 2;
}
