/* Differential conformance driver for the HPACK decoder.
 *
 * Each input file holds the header blocks of one connection, one block per line in hex, optionally after a first line
 * `table N` that sets SETTINGS_HEADER_TABLE_SIZE (default 4096). A line `-` is an empty block. For each file this prints
 * one JSON line {"file": <path>, "ok": true, "value": [<block>, ...]} with, per block until the first HPACK error:
 *   "fields": the decoded fields in wire order as [name_hex, value_hex] (femu_hpack_decode_fields), or "hpack_error";
 *   "server": what the HTTP/2 server does with the block as request headers on its own copy of the table:
 *             "accept", "stream" (RST_STREAM) or "connection" (GOAWAY), as in complete_h2_stream_headers.
 * test/conformance/compare_hpack.py compares this with hpack-test-case and with tools/conformance-oracle. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_wire.h"

typedef struct {
  FILE *out;
  bool first;
} list_sink_t;

static void put_hex(FILE *out, femu_slice_t s) {
  fputc('"', out);
  for (size_t i = 0; i < s.len; i++) fprintf(out, "%02x", s.ptr[i]);
  fputc('"', out);
}

static bool print_field(void *ctx, femu_slice_t name, femu_slice_t value) {
  list_sink_t *ls = (list_sink_t *)ctx;
  if (!ls->first) fputc(',', ls->out);
  ls->first = false;
  fputc('[', ls->out);
  put_hex(ls->out, name);
  fputc(',', ls->out);
  put_hex(ls->out, value);
  fputc(']', ls->out);
  return true;
}

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool run_file(const char *path) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    fprintf(stderr, "%s: cannot open\n", path);
    return false;
  }
  static femu_hpack_table_t pure, server;
  femu_hpack_table_init(&pure, FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES);
  femu_hpack_table_init(&server, FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1U << 20)) {
    fclose(f);
    return false;
  }
  printf("{\"file\":\"%s\",\"ok\":true,\"value\":[", path);
  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  bool first_block = true, stopped = false;
  uint8_t *block = NULL;
  while (!stopped && (n = getline(&line, &cap, f)) >= 0) {
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r' || line[n - 1] == ' ')) n--;
    if (n == 0) continue;
    if (first_block && n > 6 && strncmp(line, "table ", 6) == 0) {
      line[n] = '\0';
      uint32_t size = (uint32_t)strtoul(line + 6, NULL, 10);
      femu_hpack_table_init(&pure, size);
      femu_hpack_table_init(&server, size);
      continue;
    }
    if (n == 1 && line[0] == '-') n = 0;
    free(block);
    block = malloc((size_t)n / 2U + 1U);
    size_t len = 0;
    for (ssize_t i = 0; i + 1 < n; i += 2) {
      int hi = hexval(line[i]), lo = hexval(line[i + 1]);
      if (hi < 0 || lo < 0 || block == NULL) {
        fprintf(stderr, "%s: bad hex\n", path);
        free(block);
        free(line);
        fclose(f);
        return false;
      }
      block[len++] = (uint8_t)(hi * 16 + lo);
    }
    if (!first_block) putchar(',');
    first_block = false;
    femu_slice_t in = femu_slice_from_bytes(block, len);
    printf("{\"fields\":");
    /* The list is collected first and replaced by the error when decoding fails part way. */
    char *buf = NULL;
    size_t buf_len = 0;
    FILE *mem = open_memstream(&buf, &buf_len);
    if (mem == NULL) abort();
    fputc('[', mem);
    list_sink_t ls = {mem, true};
    bool rejected = false;
    femu_wire_err_t e = femu_hpack_decode_fields(in, &pure, &arena, true, print_field, &ls, &rejected);
    fputc(']', mem);
    fclose(mem);
    if (e == FEMU_WIRE_OK) {
      fwrite(buf, 1, buf_len, stdout);
    } else {
      printf("\"hpack_error\"");
    }
    free(buf);
    femu_arena_reset_state(&arena);
    femu_h2_req_headers_t hdrs;
    femu_wire_err_t se = femu_hpack_decode_request_headers_ex(in, &server, &arena, &hdrs);
    femu_arena_reset_state(&arena);
    printf(",\"server\":\"%s\"}", se == FEMU_WIRE_ERR_HPACK ? "connection" : se == FEMU_WIRE_OK ? "accept" : "stream");
    if (e != FEMU_WIRE_OK || se == FEMU_WIRE_ERR_HPACK) stopped = true;
  }
  printf("]}\n");
  free(block);
  free(line);
  fclose(f);
  femu_arena_destroy(&arena);
  return true;
}

int main(int argc, char **argv) {
  bool ok = true;
  if (argc > 1) {
    for (int i = 1; i < argc; i++) ok = run_file(argv[i]) && ok;
  } else {
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, stdin)) > 0) {
      while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
      if (n > 0) ok = run_file(line) && ok;
    }
    free(line);
  }
  fflush(stdout);
  return ok ? 0 : 1;
}
