/* Base layers (HTTP/1, HPACK, gRPC, WebSocket, RE2, JSON, Hosting): running time on MiB-scale input. Each check times
   an entry point on an input of `n` bytes and on one of `4n` bytes of the same shape (the least of three runs each)
   and requires the larger to take less than ten times as long: a linear reading takes about four times as long, a
   quadratic one sixteen. A contract proved in PAL says nothing about running time, so these stand beside the proofs.
   test/test_main.c includes this file; each suite is listed in FEMU_TEST_SUITES_BASE_SCALE and in
   test/suites/116-base-scale.suite. FEMU_SCALE_VERBOSE prints the times, FEMU_SCALE_SHIFT=k divides the sizes by
   2^k. */

#include <time.h>

#include "femu_arena.h"
#include "femu_hosting.h"
#include "femu_json.h"
#include "femu_json_esf.h"
#include "femu_order_key.h"
#include "femu_re2.h"
#include "femu_serde_json.h"
#include "femu_wire.h"
#include "femu_ws.h"

#define FEMU_TEST_SUITES_BASE_SCALE(X) \
  X(test_base_scale_http1)             \
  X(test_hpack_storage)                \
  X(test_base_scale_hpack)             \
  X(test_base_scale_grpc)              \
  X(test_base_scale_ws)                \
  X(test_base_scale_re2)               \
  X(test_base_scale_json)              \
  X(test_base_scale_hosting)           \
  X(test_base_scale_codec)            \
  X(test_base_scale_server_chunked)

/* --- Helpers --- */

/* The smaller input: 1 MiB (the larger is four times it). */
#define BS_SMALL ((size_t)1U << 20)

typedef struct {
  uint8_t *bytes;
  size_t len;
  size_t cap;
} bs_text_t;

static void bs_put_bytes(bs_text_t *text, const void *piece, size_t len) {
  CHECK(text->len + len <= text->cap);
  memcpy(text->bytes + text->len, piece, len);
  text->len += len;
}

static void bs_put(bs_text_t *text, const char *piece) { bs_put_bytes(text, piece, strlen(piece)); }

/* Whether another `piece` bytes and a closing tail of `tail` bytes still fit in `n`. */
static bool bs_room(const bs_text_t *text, size_t n, size_t piece, size_t tail) { return text->len + piece + tail <= n; }

/* Process CPU time (user and system), so other jobs on a loaded machine do not count; the work measured here runs
   in this process, the server's socket reads and writes included. */
static double bs_now(void) {
  struct timespec at;
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &at);
  return (double)at.tv_sec + (double)at.tv_nsec / 1e9;
}

typedef void (*bs_build_t)(bs_text_t *text, size_t n);
typedef void (*bs_run_t)(const bs_text_t *text);

/* The least time of three runs of `run` on the shape built at `n` bytes (the buffer has 4 KiB of slack for headers
   and tails, and one more zero byte so a shape can pass it as a C string). */
static double bs_time(bs_build_t build, bs_run_t run, size_t n) {
  bs_text_t text = {(uint8_t *)calloc(n + 4097U, 1U), 0U, n + 4096U};
  CHECK(text.bytes != NULL);
  build(&text, n);
  double best = 1e9;
  for (int round = 0; round < 3; round++) {
    double start = bs_now();
    run(&text);
    double took = bs_now() - start;
    if (took < best) best = took;
  }
  free(text.bytes);
  return best;
}

/* Checks that `run` grows no faster than linearly from `n` to `4n` bytes of the shape (2 ms of slack for the timer
   and the allocator), measured twice before failing so one slow moment of the machine does not fail the suite. */
static void bs_linear_from(const char *what, bs_build_t build, bs_run_t run, size_t n) {
  const char *shift = getenv("FEMU_SCALE_SHIFT");
  if (shift != NULL) n >>= atoi(shift);
  double small = 0.0, large = 0.0;
  for (int attempt = 0; attempt < 2; attempt++) {
    small = bs_time(build, run, n);
    large = bs_time(build, run, 4U * n);
    if (large < 10.0 * small + 0.002) break;
  }
  if (getenv("FEMU_SCALE_VERBOSE") != NULL) {
    printf("  %-44s %5zu KiB %9.2f ms  %5zu KiB %9.2f ms  ratio %5.2f\n", what, n >> 10, small * 1e3,
           (4U * n) >> 10, large * 1e3, small > 0.0 ? large / small : 0.0);
  }
  if (!(large < 10.0 * small + 0.002)) {
    fprintf(stderr, "%s: %zu KiB took %.3f s, %zu KiB %.3f s (more than linear)\n", what, n >> 10, small,
            (4U * n) >> 10, large);
  }
  CHECK(large < 10.0 * small + 0.002);
}

static void bs_linear(const char *what, bs_build_t build, bs_run_t run) { bs_linear_from(what, build, run, BS_SMALL); }

static femu_arena_t bs_arena(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, (size_t)1U << 20));
  return arena;
}

/* --- HTTP/1 --- */

/* A request whose body is `n` bytes, framed by Content-Length. */
static void bs_build_http1_length(bs_text_t *text, size_t n) {
  char head[160];
  snprintf(head, sizeof head, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: %zu\r\n\r\n", n);
  bs_put(text, head);
  memset(text->bytes + text->len, 'x', n);
  text->len += n;
}

static void bs_run_http1_parse(const bs_text_t *text) {
  femu_http1_req_t req;
  CHECK(femu_http1_parse_request_ex(femu_slice_from_bytes(text->bytes, text->len), SIZE_MAX, true, true, &req) ==
        FEMU_WIRE_OK);
}

/* A chunked request whose body is one-byte chunks with chunk extensions, then dechunked in place. */
static void bs_build_http1_chunked(bs_text_t *text, size_t n) {
  bs_put(text, "POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n");
  size_t start = text->len;
  while (bs_room(text, start + n, 11U, 5U)) bs_put(text, "1;e=v\r\nx\r\n");
  bs_put(text, "0\r\n\r\n");
}

static void bs_run_http1_chunked(const bs_text_t *text) {
  femu_http1_req_t req;
  CHECK(femu_http1_parse_request_ex(femu_slice_from_bytes(text->bytes, text->len), SIZE_MAX, true, true, &req) ==
        FEMU_WIRE_OK);
  uint8_t *dst = (uint8_t *)malloc(text->len);
  CHECK(dst != NULL);
  CHECK(femu_http1_dechunk(req.body, dst) > 0U);
  free(dst);
}

/* The chunked request read as a server reads it: parsed again each time 16 KiB more of it has arrived (the parser
   answers FEMU_WIRE_NEED_MORE until the last read), with one connection's resume, so the walk of the chunks is taken
   up where the last read left it. FEMU_SCALE_NO_RESUME passes no resume (each parse walks every chunk again). */
static void bs_run_http1_chunked_reads(const bs_text_t *text) {
  femu_http1_origin_t origin = {NULL, 0U, 0U};
  femu_http1_chunk_resume_t resume = {NULL, 0U, 0U, 0U, 0U, 0U};
  femu_http1_chunk_resume_t *kept = getenv("FEMU_SCALE_NO_RESUME") != NULL ? NULL : &resume;
  femu_host_policy_t policy;
  memset(&policy, 0, sizeof policy);
  policy.single_label = true;
  femu_http1_req_t req;
  size_t have = 0U;
  while (have < text->len) {
    have = text->len - have > 16384U ? have + 16384U : text->len;
    femu_wire_err_t we = femu_http1_parse_request_resumable(femu_slice_from_bytes(text->bytes, have), SIZE_MAX,
                                                            &policy, true, &origin, kept, &req);
    CHECK(have == text->len ? we == FEMU_WIRE_OK : we == FEMU_WIRE_NEED_MORE);
  }
  CHECK(resume.input == NULL);
  CHECK(req.body_chunked && req.chunked_decoded_len == (text->len - (size_t)(req.body.ptr - text->bytes)) / 10U);
}

/* One path segment of percent-escaped bytes. */
static void bs_build_rest_path(bs_text_t *text, size_t n) {
  bs_put(text, "/v1/");
  while (bs_room(text, n, 4U, 0U)) bs_put(text, "a%41");
}

static void bs_run_rest_path(const bs_text_t *text) {
  femu_arena_t arena = bs_arena();
  femu_rest_path_t path;
  CHECK(femu_rest_split_and_decode_path(femu_slice_from_bytes(text->bytes, text->len), &arena, &path) ==
        FEMU_WIRE_OK);
  femu_arena_destroy(&arena);
}

static void test_base_scale_http1(void) {
  bs_linear("HTTP/1 Content-Length body", bs_build_http1_length, bs_run_http1_parse);
  bs_linear("HTTP/1 chunked body and dechunk", bs_build_http1_chunked, bs_run_http1_chunked);
  bs_linear("HTTP/1 chunked body read 16 KiB at a time", bs_build_http1_chunked, bs_run_http1_chunked_reads);
  bs_linear("REST path percent decoding", bs_build_rest_path, bs_run_rest_path);
}

/* --- HPACK --- */

static void bs_hpack_int(bs_text_t *text, uint8_t first, unsigned bits, size_t value) {
  size_t max = ((size_t)1U << bits) - 1U;
  uint8_t byte;
  if (value < max) {
    byte = (uint8_t)(first | value);
    bs_put_bytes(text, &byte, 1U);
    return;
  }
  byte = (uint8_t)(first | max);
  bs_put_bytes(text, &byte, 1U);
  value -= max;
  while (value >= 128U) {
    byte = (uint8_t)(0x80U | (value & 0x7FU));
    bs_put_bytes(text, &byte, 1U);
    value >>= 7U;
  }
  byte = (uint8_t)value;
  bs_put_bytes(text, &byte, 1U);
}

typedef struct {
  size_t name, value;
  uint8_t bytes[4300];
} bs_field_t;

static bool bs_check_field(void *ctx, femu_slice_t name, femu_slice_t value) {
  bs_field_t **expected = ctx;
  bs_field_t *field = *expected;
  CHECK(field != NULL);
  CHECK(name.len == field->name && value.len == field->value);
  if (name.len) CHECK(memcmp(name.ptr, field->bytes, name.len) == 0);
  if (value.len) CHECK(memcmp(value.ptr, field->bytes + name.len, value.len) == 0);
  *expected = NULL;
  return true;
}

static void test_hpack_storage(void) {
  CHECK(sizeof(femu_hpack_table_t) <= 6144U);
  /* Exercise exact wrap, one byte short and one byte over at every offset. */
  for (uint32_t off = 0; off < 4096; off++) {
    for (uint32_t len = 4095 - off; len <= 4096 && len <= 4097 - off; len++) {
      CHECK(hpack_storage_advance(off, len) == (off + len) % 4096);
      CHECK(hpack_storage_span(off, len) == (off + len > 4096 ? 4096 - off : len));
    }
  }
  /* Pairwise table limits, name lengths and value lengths. */
  static const unsigned cases[][3] = {
    {4096, 4, 4060},
    {4096, 4, 4200},
    {4096, 0, 0},
    {4096, 4, 32},
    {64, 0, 32},
    {0, 0, 4060},
    {64, 4, 0},
    {0, 80, 0},
    {0, 4, 4200},
    {64, 80, 4060},
    {4096, 80, 32},
    {64, 80, 4200},
    {4096, 0, 4200},
    {0, 0, 32},
    /* The pairwise rows have written 4248 bytes. Leave exactly one byte across the wrap. */
    {4096, 4, 3941},
  };
  static bs_field_t queue[128];
  femu_hpack_table_t table;
  femu_hpack_table_init(&table, 4096U);
  femu_arena_t arena = bs_arena();
  uint32_t seed = 712367U;
  size_t count = 0, used = 0, limit = 4096;
  uint8_t buf[4400];
  for (size_t step = 0; step < 2500; step++) {
    bs_text_t block = {buf, 0, sizeof buf};
    seed = seed * 1664525U + 1013904223U;
    size_t n = (seed >> 16) % 97, v = (seed >> 8) % 233;
    if (step < sizeof cases / sizeof cases[0]) {
      limit = cases[step][0];
      n = cases[step][1];
      v = cases[step][2];
    } else if (step < 150) {
      limit = 4096;
      n = v = 0;
    } else if (step % 13 == 0) {
      limit = seed % 4097;
    } else if (step % 47 == 0) {
      v = 4200;
    }
    if (limit != table.max_bytes) {
      bs_hpack_int(&block, 0x20, 5, limit);
      while (used > limit) {
        count--;
        used -= 32 + queue[count].name + queue[count].value;
      }
    }
    bs_field_t input = {n, v, {0}};
    for (size_t j = 0; j < n + v; j++) input.bytes[j] = (uint8_t)(step + j * 17);
    bs_hpack_int(&block, 0x40, 6, 0);
    bs_hpack_int(&block, 0, 7, n);
    bs_put_bytes(&block, input.bytes, n);
    bs_hpack_int(&block, 0, 7, v);
    bs_put_bytes(&block, input.bytes + n, v);
    bs_field_t *expected = &input;
    bool rejected;
    CHECK(femu_hpack_decode_fields(femu_slice_from_bytes(buf, block.len), &table, &arena, false,
                                   bs_check_field, &expected, &rejected) == FEMU_WIRE_OK);
    CHECK(!expected && !rejected);
    size_t cost = 32 + n + v;
    while (count && used + cost > limit) {
      count--;
      used -= 32 + queue[count].name + queue[count].value;
    }
    if (cost <= limit) {
      memmove(queue + 1, queue, count * sizeof *queue);
      queue[0] = input;
      count++;
      used += cost;
    }
    CHECK(table.count == count && table.used_bytes == used && table.max_bytes == limit);
    for (size_t i = 0; i < count; i++) {
      block.len = 0;
      bs_hpack_int(&block, 0x80, 7, 62 + i);
      expected = &queue[i];
      CHECK(femu_hpack_decode_fields(femu_slice_from_bytes(buf, block.len), &table, &arena, false,
                                     bs_check_field, &expected, &rejected) == FEMU_WIRE_OK);
      CHECK(!expected && !rejected);
    }
  }
  femu_arena_destroy(&arena);
}

static bool bs_hpack_count(void *ctx, femu_slice_t name, femu_slice_t value) {
  *(size_t *)ctx += name.len + value.len;
  return true;
}

/* A header block is at most FEMU_HTTP1_MAX_HEADER_BYTES (32 KiB), so the HPACK shapes are 8 KiB and 32 KiB blocks,
   each decoded BS_HPACK_ROUNDS times on one connection table to make the time measurable. */
#define BS_HPACK_ROUNDS 128

static void bs_run_hpack(const bs_text_t *text) {
  femu_arena_t arena = bs_arena();
  femu_hpack_table_t *table = (femu_hpack_table_t *)malloc(sizeof *table);
  CHECK(table != NULL);
  femu_hpack_table_init(table, 4096U);
  for (int round = 0; round < BS_HPACK_ROUNDS; round++) {
    size_t seen = 0U;
    bool rejected = false;
    CHECK(femu_hpack_decode_fields(femu_slice_from_bytes(text->bytes, text->len), table, &arena, false,
                                   bs_hpack_count, &seen, &rejected) == FEMU_WIRE_OK);
    CHECK(!rejected && seen > 0U);
  }
  free(table);
  femu_arena_destroy(&arena);
}

/* Fields added to the dynamic table, each evicting older ones (a 100-byte value under a 4096-byte table). */
static void bs_build_hpack_indexed(bs_text_t *text, size_t n) {
  char value[101];
  memset(value, 'v', 100U);
  value[100] = '\0';
  while (bs_room(text, n, 110U, 0U)) {
    bs_hpack_int(text, 0x40U, 6U, 0U);
    bs_hpack_int(text, 0x00U, 7U, 5U);
    bs_put(text, "x-key");
    bs_hpack_int(text, 0x00U, 7U, 100U);
    bs_put(text, value);
    bs_hpack_int(text, 0x80U, 7U, 62U); /* the newest dynamic entry */
  }
}

/* One literal field whose value is a single Huffman string of about `n` bytes of the letter a (the 5-bit code 00011:
   eight of them fill five bytes exactly, so no padding is needed). */
static void bs_build_hpack_huffman(bs_text_t *text, size_t n) {
  static const uint8_t group[5] = {0x18U, 0xC6U, 0x31U, 0x8CU, 0x63U};
  size_t groups = (n - 16U) / 5U;
  bs_hpack_int(text, 0x00U, 4U, 0U);
  bs_hpack_int(text, 0x00U, 7U, 3U);
  bs_put(text, "x-h");
  bs_hpack_int(text, 0x80U, 7U, groups * 5U);
  for (size_t i = 0; i < groups; i++) bs_put_bytes(text, group, 5U);
}

static void test_base_scale_hpack(void) {
  size_t block = (size_t)FEMU_HTTP1_MAX_HEADER_BYTES / 4U;
  bs_linear_from("HPACK fields through the dynamic table", bs_build_hpack_indexed, bs_run_hpack, block);
  bs_linear_from("HPACK one Huffman string", bs_build_hpack_huffman, bs_run_hpack, block);
}

/* --- gRPC --- */

static void bs_build_grpc_message(bs_text_t *text, size_t n) {
  while (bs_room(text, n, 4U, 0U)) bs_put(text, "a%\xE2\x82");
}

static void bs_run_grpc_percent(const bs_text_t *text) {
  femu_arena_t arena = bs_arena();
  femu_slice_t out;
  CHECK(femu_grpc_percent_encode_message(femu_slice_from_bytes(text->bytes, text->len), &arena, &out));
  femu_arena_destroy(&arena);
}

static void bs_build_grpc_frame(bs_text_t *text, size_t n) {
  uint8_t head[5] = {0U, (uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
  bs_put_bytes(text, head, 5U);
  memset(text->bytes + text->len, 7, n);
  text->len += n;
}

static void bs_run_grpc_frame(const bs_text_t *text) {
  femu_slice_t payload;
  size_t consumed = 0U;
  CHECK(femu_grpc_parse_message(femu_slice_from_bytes(text->bytes, text->len), &payload, &consumed) == FEMU_WIRE_OK);
  CHECK(consumed == text->len);
}

static void test_base_scale_grpc(void) {
  bs_linear("gRPC grpc-message percent encoding", bs_build_grpc_message, bs_run_grpc_percent);
  bs_linear("gRPC message frame", bs_build_grpc_frame, bs_run_grpc_frame);
}

/* --- WebSocket --- */

/* Masked text fragments of 64 bytes, the first one a text frame and the rest continuations, the last final. */
static void bs_build_ws_fragments(bs_text_t *text, size_t n) {
  static const uint8_t mask[4] = {1U, 2U, 3U, 4U};
  size_t count = n / 70U;
  for (size_t i = 0; i < count; i++) {
    uint8_t head[6] = {(uint8_t)((i + 1U == count ? 0x80U : 0U) | (i == 0U ? 1U : 0U)), 0x80U | 64U, 1U, 2U, 3U, 4U};
    bs_put_bytes(text, head, 6U);
    for (size_t k = 0; k < 64U; k++) {
      uint8_t byte = (uint8_t)('a' ^ mask[k % 4U]);
      bs_put_bytes(text, &byte, 1U);
    }
  }
}

static void bs_run_ws_fragments(const bs_text_t *text) {
  uint8_t *copy = (uint8_t *)malloc(text->len);
  CHECK(copy != NULL);
  memcpy(copy, text->bytes, text->len);
  femu_ws_assembler_t assembler;
  femu_ws_assembler_init(&assembler, SIZE_MAX);
  size_t at = 0U;
  bool done = false;
  while (at < text->len) {
    femu_ws_frame_t frame;
    CHECK(femu_ws_decode_frame(copy + at, text->len - at, UINT64_MAX, &frame) == FEMU_WS_OK);
    femu_ws_message_t message;
    CHECK(femu_ws_assembler_push(&assembler, frame.fin, frame.opcode, frame.payload, &message) == FEMU_WS_OK);
    if (message.kind == FEMU_WS_MSG_TEXT) done = true;
    at += frame.consumed;
  }
  CHECK(done);
  femu_ws_assembler_destroy(&assembler);
  free(copy);
}

static void test_base_scale_ws(void) { bs_linear("WebSocket fragmented text message", bs_build_ws_fragments, bs_run_ws_fragments); }

/* --- RE2 --- */

static void bs_build_letters(bs_text_t *text, size_t n) {
  while (bs_room(text, n, 2U, 0U)) bs_put(text, "a,");
}

static femu_re2_prog_t bs_re2(const char *pattern) {
  femu_re2_prog_t prog;
  CHECK(femu_re2_compile(femu_slice_from_cstr(pattern), &prog) == FEMU_RE2_OK);
  return prog;
}

static void bs_run_re2_full(const bs_text_t *text) {
  femu_re2_prog_t prog = bs_re2("(a,|b)*");
  bool matched = false;
  CHECK(femu_re2_is_full_match(&prog, femu_slice_from_bytes(text->bytes, text->len), &matched) == FEMU_RE2_OK);
  CHECK(matched);
  femu_re2_destroy(&prog);
}

static void bs_run_re2_find_none(const bs_text_t *text) {
  femu_re2_prog_t prog = bs_re2("a,b");
  femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U];
  memset(groups, 0, sizeof groups);
  CHECK(!femu_re2_find(&prog, femu_slice_from_bytes(text->bytes, text->len), groups));
  femu_re2_destroy(&prog);
}

static void bs_run_re2_replace(const bs_text_t *text) {
  femu_re2_prog_t prog = bs_re2("a");
  femu_arena_t arena = bs_arena();
  femu_slice_t out;
  CHECK(femu_re2_replace_all(&prog, femu_slice_from_bytes(text->bytes, text->len), femu_slice_from_cstr("<$0>"),
                             &arena, &out) == FEMU_RE2_OK);
  CHECK(out.len == text->len / 2U * 4U);
  femu_arena_destroy(&arena);
  femu_re2_destroy(&prog);
}

static void bs_run_re2_replace_wtf8(const bs_text_t *text) {
  femu_re2_prog_t prog;
  CHECK(femu_re2_compile_wtf8(femu_slice_from_cstr("a"), &prog) == FEMU_RE2_OK);
  femu_arena_t arena = bs_arena();
  femu_slice_t out;
  CHECK(femu_re2_replace_all_wtf8(&prog, femu_slice_from_bytes(text->bytes, text->len), femu_slice_from_cstr("b"),
                                  &arena, &out) == FEMU_RE2_OK);
  femu_arena_destroy(&arena);
  femu_re2_destroy(&prog);
}

/* Every match is one letter, but each start first tries a longer alternative that fails only at the end of the text
   (`a.*b` with no b): the reverse filter keeps this from rescanning the rest of the text at every match. */
static void bs_run_re2_replace_lookahead(const bs_text_t *text) {
  femu_re2_prog_t prog = bs_re2("a.*b|a");
  femu_arena_t arena = bs_arena();
  femu_slice_t out;
  CHECK(femu_re2_replace_all(&prog, femu_slice_from_bytes(text->bytes, text->len), femu_slice_from_cstr("c"), &arena,
                             &out) == FEMU_RE2_OK);
  CHECK(out.len == text->len);
  femu_arena_destroy(&arena);
  femu_re2_destroy(&prog);
}

static void bs_run_re2_split(const bs_text_t *text) {
  femu_re2_prog_t prog = bs_re2(",");
  femu_arena_t arena = bs_arena();
  femu_slice_t *parts = NULL;
  size_t count = 0U;
  CHECK(femu_re2_split(&prog, femu_slice_from_bytes(text->bytes, text->len), &arena, &parts, &count) ==
        FEMU_RE2_OK);
  CHECK(count == text->len / 2U);
  femu_arena_destroy(&arena);
  femu_re2_destroy(&prog);
}

static void bs_run_re2_split_wtf8(const bs_text_t *text) {
  femu_re2_prog_t prog;
  CHECK(femu_re2_compile_wtf8(femu_slice_from_cstr(","), &prog) == FEMU_RE2_OK);
  femu_arena_t arena = bs_arena();
  femu_slice_t *parts = NULL;
  bool *cuts = NULL;
  size_t count = 0U;
  CHECK(femu_re2_split_wtf8(&prog, femu_slice_from_bytes(text->bytes, text->len), &arena, &parts, &cuts, &count) ==
        FEMU_RE2_OK);
  femu_arena_destroy(&arena);
  femu_re2_destroy(&prog);
}

/* Supplementary characters (surrogate pairs in WTF-8) split by the empty pattern, which cuts each pair in two (one
   part per UTF-16 unit, as the reference splits). */
static void bs_build_pairs(bs_text_t *text, size_t n) {
  while (bs_room(text, n, 4U, 0U)) bs_put(text, "\xF0\x9F\x98\x80");
}

static void bs_run_re2_split_pairs(const bs_text_t *text) {
  femu_re2_prog_t prog;
  CHECK(femu_re2_compile_wtf8(femu_slice_from_cstr(""), &prog) == FEMU_RE2_OK);
  femu_arena_t arena = bs_arena();
  femu_slice_t *parts = NULL;
  bool *cuts = NULL;
  size_t count = 0U;
  CHECK(femu_re2_split_wtf8(&prog, femu_slice_from_bytes(text->bytes, text->len), &arena, &parts, &cuts, &count) ==
        FEMU_RE2_OK);
  CHECK(count == text->len / 4U * 2U + 1U);
  femu_arena_destroy(&arena);
  femu_re2_destroy(&prog);
}

static void bs_run_re2_iter(const bs_text_t *text) {
  femu_re2_prog_t prog = bs_re2("(a)");
  femu_re2_iter_t *it = NULL;
  CHECK(femu_re2_iter_init(&prog, femu_slice_from_bytes(text->bytes, text->len), 0U, &it) == FEMU_RE2_OK);
  femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U];
  size_t count = 0U;
  bool found = true;
  while (found) {
    CHECK(femu_re2_iter_next(it, groups, &found) == FEMU_RE2_OK);
    count += found;
  }
  CHECK(count == text->len / 2U);
  femu_re2_iter_destroy(it);
  femu_re2_destroy(&prog);
}

static void test_base_scale_re2(void) {
  bs_linear("RE2 full match", bs_build_letters, bs_run_re2_full);
  bs_linear("RE2 find without a match", bs_build_letters, bs_run_re2_find_none);
  bs_linear("RE2 replace every match", bs_build_letters, bs_run_re2_replace);
  bs_linear("RE2 replace every match (WTF-8)", bs_build_letters, bs_run_re2_replace_wtf8);
  bs_linear("RE2 replace past a failing longer alternative", bs_build_letters, bs_run_re2_replace_lookahead);
  bs_linear("RE2 split at every comma", bs_build_letters, bs_run_re2_split);
  bs_linear("RE2 split at every comma (WTF-8)", bs_build_letters, bs_run_re2_split_wtf8);
  bs_linear("RE2 iterate over every match", bs_build_letters, bs_run_re2_iter);
  bs_linear("RE2 split of surrogate pairs (WTF-8)", bs_build_pairs, bs_run_re2_split_pairs);
}

/* --- JSON --- */

static void bs_build_json_array(bs_text_t *text, size_t n) {
  bs_put(text, "[0");
  while (bs_room(text, n, 6U, 1U)) bs_put(text, ",1.5e3");
  bs_put(text, "]");
}

/* An object whose keys come in descending order (the parser sorts members by key). */
static void bs_build_json_object_desc(bs_text_t *text, size_t n) {
  size_t count = n / 14U;
  bs_put(text, "{");
  for (size_t i = 0; i < count; i++) {
    char member[32];
    snprintf(member, sizeof member, "%s\"k%08zu\":1", i == 0U ? "" : ",", count - i);
    bs_put(text, member);
  }
  bs_put(text, "}");
}

static void bs_build_json_object_asc(bs_text_t *text, size_t n) {
  size_t count = n / 14U;
  bs_put(text, "{");
  for (size_t i = 0; i < count; i++) {
    char member[32];
    snprintf(member, sizeof member, "%s\"k%08zu\":1", i == 0U ? "" : ",", i);
    bs_put(text, member);
  }
  bs_put(text, "}");
}

/* Every member has the same key (last wins). */
static void bs_build_json_object_same(bs_text_t *text, size_t n) {
  bs_put(text, "{\"k\":0");
  while (bs_room(text, n, 6U, 1U)) bs_put(text, ",\"k\":1");
  bs_put(text, "}");
}

static void bs_build_json_string(bs_text_t *text, size_t n) {
  bs_put(text, "\"");
  while (bs_room(text, n, 8U, 1U)) bs_put(text, "\\u00e9\\n");
  bs_put(text, "\"");
}

static void bs_run_json_parse(const bs_text_t *text) {
  femu_arena_t arena = bs_arena();
  femu_json_val_t root;
  CHECK(femu_json_parse(femu_slice_from_bytes(text->bytes, text->len), &arena, &root) == FEMU_JSON_OK);
  femu_slice_t out;
  CHECK(femu_json_write(&root, &arena, &out) == FEMU_JSON_OK);
  femu_arena_destroy(&arena);
}

static void bs_run_json_serde(const bs_text_t *text) {
  femu_serde_diag_t diag;
  CHECK(femu_serde_json_validate(femu_slice_from_bytes(text->bytes, text->len), &diag));
}

static void bs_run_json_esf(const bs_text_t *text) {
  femu_arena_t arena = bs_arena();
  femu_json_val_t root;
  femu_json_esf_error_t err;
  CHECK(femu_json_esf_parse(femu_slice_from_bytes(text->bytes, text->len), true, &arena, &root, &err) ==
        FEMU_JSON_ESF_OK);
  femu_arena_destroy(&arena);
}

static void test_base_scale_json(void) {
  bs_linear("JSON array parse and write", bs_build_json_array, bs_run_json_parse);
  bs_linear("JSON object, keys descending", bs_build_json_object_desc, bs_run_json_parse);
  bs_linear("JSON object, keys ascending", bs_build_json_object_asc, bs_run_json_parse);
  bs_linear("JSON object, one key repeated", bs_build_json_object_same, bs_run_json_parse);
  bs_linear("JSON escaped string", bs_build_json_string, bs_run_json_parse);
  bs_linear("serde_json validation of an object", bs_build_json_object_desc, bs_run_json_serde);
  bs_linear("serde_json validation of an array", bs_build_json_array, bs_run_json_serde);
  bs_linear("Emulator Suite JSON object", bs_build_json_object_desc, bs_run_json_esf);
  bs_linear("Emulator Suite JSON object, one key repeated", bs_build_json_object_same, bs_run_json_esf);
}

/* --- Hosting --- */

static void bs_build_hosting_path(bs_text_t *text, size_t n) {
  while (bs_room(text, n, 2U, 0U)) bs_put(text, "/a");
}

static void bs_run_hosting_glob(const bs_text_t *text) {
  CHECK(femu_hosting_match("/**/a", false, (const char *)text->bytes, NULL, NULL, 0U));
}

/* A glob of `[` with no `]`: each is a literal. The glob's expression is at most 8 KiB, so the shapes are 2 KiB and
   8 KiB, compiled BS_GLOB_ROUNDS times. */
#define BS_GLOB_ROUNDS 64

static void bs_build_glob_brackets(bs_text_t *text, size_t n) {
  while (bs_room(text, n, 1U, 0U)) bs_put(text, "[");
}

static void bs_run_hosting_glob_brackets(const bs_text_t *text) {
  for (int round = 0; round < BS_GLOB_ROUNDS; round++)
    CHECK(!femu_hosting_match((const char *)text->bytes, false, "/a", NULL, NULL, 0U));
}

/* A Cookie header of many short cookies with one __session among them. */
static void bs_build_cookies(bs_text_t *text, size_t n) {
  bs_put(text, "__session=s");
  while (bs_room(text, n, 6U, 0U)) bs_put(text, "; a=bc");
}

static void bs_run_hosting_sessions(const bs_text_t *text) {
  femu_arena_t arena = bs_arena();
  femu_http1_req_t *req = (femu_http1_req_t *)calloc(1U, sizeof *req);
  CHECK(req != NULL);
  req->header_count = 1U;
  req->headers[0].name = femu_slice_from_cstr("Cookie");
  req->headers[0].value = femu_slice_from_bytes(text->bytes, text->len);
  const char *sessions = femu_hosting_sessions(&arena, req);
  CHECK(sessions != NULL && strcmp(sessions, "__session=s") == 0);
  free(req);
  femu_arena_destroy(&arena);
}

static void test_base_scale_hosting(void) {
  bs_linear_from("Hosting glob over a long path", bs_build_hosting_path, bs_run_hosting_glob, BS_SMALL / 4U);
  bs_linear_from("Hosting glob of unclosed brackets", bs_build_glob_brackets, bs_run_hosting_glob_brackets, 2048U);
  bs_linear("Hosting __session cookies", bs_build_cookies, bs_run_hosting_sessions);
}

/* --- Firestore Value protobuf (codec) --- */

static void bs_varint(bs_text_t *text, size_t value) {
  while (value >= 128U) {
    uint8_t byte = (uint8_t)(0x80U | (value & 0x7FU));
    bs_put_bytes(text, &byte, 1U);
    value >>= 7U;
  }
  uint8_t byte = (uint8_t)value;
  bs_put_bytes(text, &byte, 1U);
}

/* Value{array_value{values: integer 1, ...}}: field 9 holding `k` four-byte elements. */
static void bs_build_pb_array(bs_text_t *text, size_t n) {
  static const uint8_t element[4] = {0x0AU, 0x02U, 0x10U, 0x01U};
  size_t count = (n - 8U) / 4U;
  bs_put_bytes(text, "\x4A", 1U);
  bs_varint(text, count * 4U);
  for (size_t i = 0; i < count; i++) bs_put_bytes(text, element, 4U);
}

/* Value{map_value{fields: {"k00000000": 1, ...}}}: field 6 holding entries with distinct keys in descending order. */
static void bs_build_pb_map(bs_text_t *text, size_t n) {
  size_t count = (n - 8U) / 17U;
  bs_put_bytes(text, "\x32", 1U);
  bs_varint(text, count * 17U);
  for (size_t i = 0; i < count; i++) {
    char key[24];
    snprintf(key, sizeof key, "k%08zu", count - i);
    static const uint8_t head[4] = {0x0AU, 0x0FU, 0x0AU, 0x09U};
    static const uint8_t value[4] = {0x12U, 0x02U, 0x10U, 0x01U};
    bs_put_bytes(text, head, 4U);
    bs_put_bytes(text, key, 9U);
    bs_put_bytes(text, value, 4U);
  }
}

/* `k` array_value fields of one element each, merged into one array as protobuf merges a repeated message field. */
static void bs_build_pb_array_merged(bs_text_t *text, size_t n) {
  static const uint8_t field[6] = {0x4AU, 0x04U, 0x0AU, 0x02U, 0x10U, 0x01U};
  while (bs_room(text, n, 6U, 0U)) bs_put_bytes(text, field, 6U);
}

static void bs_run_pb_decode(const bs_text_t *text) {
  femu_arena_t arena = bs_arena();
  femu_value_t value;
  CHECK(femu_pb_decode_firestore_value(femu_slice_from_bytes(text->bytes, text->len), &arena, &value) ==
        FEMU_CODEC_OK);
  femu_slice_t key;
  CHECK(femu_encode_order_key(&value, &arena, &key) == FEMU_CODEC_OK);
  CHECK(key.len > 0U);
  femu_arena_destroy(&arena);
}

static void test_base_scale_codec(void) {
  bs_linear("Firestore Value array decode and order key", bs_build_pb_array, bs_run_pb_decode);
  bs_linear("Firestore Value map decode and order key", bs_build_pb_map, bs_run_pb_decode);
  bs_linear("Firestore Value array fields merged", bs_build_pb_array_merged, bs_run_pb_decode);
}

/* --- A server connection receiving a chunked upload --- */

/* The server the shape is sent to (one per check, so every run meets the same state). */
static femu_server_t *bs_server;

/* A Storage media upload whose body is 1-byte chunks, about `n` bytes of framing in all. */
static void bs_build_storage_chunked(bs_text_t *text, size_t n) {
  bs_put(text, "POST /upload/storage/v1/b/demo-app.appspot.com/o?uploadType=media&name=scale.bin HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nContent-Type: application/octet-stream\r\n"
               "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
  size_t start = text->len;
  while (bs_room(text, start + n, 6U, 5U)) bs_put(text, "1\r\nx\r\n");
  bs_put(text, "0\r\n\r\n");
}

/* Sends the request in 16 KiB writes, letting the server read each before the next (as a client on a slow link
   would), and waits for the answer. */
static void bs_run_server_chunked(const bs_text_t *text) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(bs_server->bound_storage_port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
  size_t sent = 0U;
  char answer[64];
  size_t got = 0U;
  uint64_t give_up = femu_product_now_ms() + 120000U;
  while (got < 12U) {
    CHECK(femu_product_now_ms() < give_up);
    if (sent < text->len) {
      size_t piece = text->len - sent < 16384U ? text->len - sent : 16384U;
      ssize_t w = write(fd, text->bytes + sent, piece);
      if (w > 0) sent += (size_t)w;
    }
    (void)femu_server_step(bs_server, 0);
    ssize_t r = read(fd, answer + got, sizeof(answer) - 1U - got);
    if (r > 0) got += (size_t)r;
    CHECK(r != 0 || got >= 12U);
  }
  answer[got] = '\0';
  CHECK(sent == text->len && strncmp(answer, "HTTP/1.1 200", 12U) == 0);
  close(fd);
  (void)femu_server_step(bs_server, 0);
}

static void test_base_scale_server_chunked(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-app";
  cfg.storage_port_enabled = true;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof *srv);
  CHECK(srv != NULL && femu_server_init(srv, &cfg));
  bs_server = srv;
  bs_linear("Server: chunked upload in 16 KiB writes", bs_build_storage_chunked, bs_run_server_chunked);
  femu_server_destroy(srv);
  free(srv);
  bs_server = NULL;
}
