#include "femu_pool_asset_rules.h"
#include "femu_firebase_json.h"
#include "femu_firestore_admin.h"
/* The shared server scaffolding later products build on: product ports (`femu_product_port.h`), the WebSocket codec
   (`femu_ws.h`), long-lived HTTP/1 answers, routed gRPC streams (`femu_server.h`), and the configurable limits.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_SERVER_INFRA and in
   test/suites/13-server-infra.suite, so the main table and the shared files need no edit to add one.
   Reference vectors: `fireemu-adapter-database/tests/websocket.rs`; behaviour: `fireemu-adapter-database/src/server.rs`. */

#include "FemuWsSpec.h"
#include "femu_product_port.h"
#include "femu_ws.h"
#include "femu_fault_plan.h"

#define FEMU_TEST_SUITES_SERVER_INFRA(X)   \
  X(test_server_infra_ws_accept_key)       \
  X(test_server_infra_ws_decode)           \
  X(test_server_infra_ws_encode)           \
  X(test_server_infra_ws_assembler)        \
  X(test_server_infra_ws_close_payloads)   \
  X(test_server_infra_ws_pict)             \
  X(test_server_infra_config_limits)       \
  X(test_server_infra_fault_engine)        \
  X(test_server_infra_product_http1)       \
  X(test_server_infra_product_guards)      \
  X(test_server_infra_ws_live)             \
  X(test_server_infra_ws_live_violations)  \
  X(test_server_infra_sse_live)            \
  X(test_server_infra_owned_initial_bounds) \
  X(test_server_infra_long_poll_live)      \
  X(test_server_infra_deadlines)           \
  X(test_server_infra_conn_limits)         \
  X(test_server_infra_product_edges)       \
  X(test_server_infra_h2_stream_limit)     \
  X(test_server_infra_grpc_stream_route)   \
  X(test_server_infra_last_slots)          \
  X(test_server_infra_grpc_send_peer_reset) \
  X(test_server_infra_h2_reset_full_queue) \
  X(test_server_infra_h2_drop_while_notifying) \
  X(test_server_infra_h2_clear_full_queue) \
  X(test_server_infra_large_upload_evicted) \
  X(test_server_infra_http1_413_drain)     \
  X(test_server_infra_http1_pipeline_offset) \
  X(test_text_catalog_model)               \
  X(test_text_index_control)               \
  X(test_grpc_gzip_messages)

#define SI_LIMIT (1U << 20U)

/* A client frame: masked, as RFC 6455 section 5.3 requires (reference `client_frame`). */
static size_t si_client_frame(uint8_t *out, bool fin, uint8_t opcode, const uint8_t *payload, size_t len,
                              const uint8_t mask[4]) {
  size_t n = 0U;
  out[n++] = (uint8_t)((fin ? 0x80U : 0U) | opcode);
  if (len < 126U) {
    out[n++] = (uint8_t)(0x80U | len);
  } else if (len <= 0xFFFFU) {
    out[n++] = 0x80U | 0x7EU;
    out[n++] = (uint8_t)(len >> 8U);
    out[n++] = (uint8_t)len;
  } else {
    out[n++] = 0x80U | 0x7FU;
    for (int s = 56; s >= 0; s -= 8) out[n++] = (uint8_t)((uint64_t)len >> (unsigned)s);
  }
  memcpy(out + n, mask, 4U);
  n += 4U;
  for (size_t i = 0U; i < len; i++) out[n + i] = (uint8_t)(payload[i] ^ mask[i % 4U]);
  return n + len;
}

/* --- The codec (`femu_ws.c`) --- */

/* The opening handshake key (RFC 6455 section 1.3; reference `the_accept_key_follows_rfc_6455`). */
static FEMU_TEST_NOINLINE void test_server_infra_ws_accept_key(void) {
  char out[FEMU_WS_ACCEPT_KEY_CHARS + 1U];
  CHECK(femu_ws_accept_key(femu_slice_from_cstr("dGhlIHNhbXBsZSBub25jZQ=="), out));
  CHECK(strcmp(out, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
  CHECK(strlen(out) == FEMU_WS_ACCEPT_KEY_CHARS);
  /* The reference trims the header value before hashing. */
  CHECK(femu_ws_accept_key(femu_slice_from_cstr(" \tdGhlIHNhbXBsZSBub25jZQ==\t "), out));
  CHECK(strcmp(out, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
  /* An empty key still hashes (the reference hashes whatever is there; the 400 is for a missing header). */
  CHECK(femu_ws_accept_key(femu_slice_from_cstr(""), out));
  CHECK(strcmp(out, "Kfh9QIsMVZcl6xEPYxPHzW8SZ8w=") == 0);
  /* A one-byte key is hashed with its byte. */
  CHECK(femu_ws_accept_key(femu_slice_from_cstr("x"), out));
  CHECK(strcmp(out, "JVxkmtKFjDcI/Pm/AGPEKSN6wT8=") == 0);
  /* A key of blanks only trims to the empty key without reading past its end (exact-size heap copy for ASan). */
  uint8_t *blanks = malloc(3U);
  CHECK(blanks != NULL);
  memcpy(blanks, " \t ", 3U);
  CHECK(femu_ws_accept_key(femu_slice_from_bytes(blanks, 3U), out));
  CHECK(strcmp(out, "Kfh9QIsMVZcl6xEPYxPHzW8SZ8w=") == 0);
  free(blanks);
  /* Any length is hashed, as the reference's `accept_key` does (the request head bounds it). */
  static char key[300];
  memset(key, 'k', sizeof(key));
  CHECK(femu_ws_accept_key(femu_slice_from_bytes((const uint8_t *)key, 256U), out));
  CHECK(strcmp(out, "Y/WLzL+KN3FHt25gHz4P49/XsJ8=") == 0);
  CHECK(femu_ws_accept_key(femu_slice_from_bytes((const uint8_t *)key, 257U), out));
  CHECK(strcmp(out, "Ng7xMSmrzUf9v8JG03L1Qrmb1yM=") == 0);
  key[0] = ' ';
  key[258] = '\t';
  CHECK(femu_ws_accept_key(femu_slice_from_bytes((const uint8_t *)key + 0U, 259U), out));
  CHECK(strcmp(out, "Ng7xMSmrzUf9v8JG03L1Qrmb1yM=") == 0);
  /* The reference reads the header with `HeaderValue::to_str`, which refuses controls other than a tab, DEL and
   * bytes above ASCII; it then has no key and answers 400. */
  CHECK(!femu_ws_accept_key(femu_slice_from_cstr("dGhlIHNhbXBsZSBub25jZQ==\x01"), out));
  CHECK(out[0] == '\0');
  CHECK(!femu_ws_accept_key(femu_slice_from_cstr("dGhl\x7f"), out));
  CHECK(!femu_ws_accept_key(femu_slice_from_cstr("\xc3\xa9" "dGhl"), out));
  CHECK(!femu_ws_accept_key(femu_slice_from_cstr("dGhl\x0b"), out));
  CHECK(femu_ws_accept_key(femu_slice_from_cstr("a\tb c"), out));
}

/* Decoding (reference `masked_frames_decode_and_incomplete_input_waits`, `extended_lengths_decode`,
 * `protocol_violations_are_refused`, `boundary_lengths_are_accepted`). */
static FEMU_TEST_NOINLINE void test_server_infra_ws_decode(void) {
  static uint8_t buf[70016];
  static uint8_t payload[70000];
  static const uint8_t m1234[4] = {1, 2, 3, 4};
  static const uint8_t m0[4] = {0, 0, 0, 0};
  femu_ws_frame_t f;
  size_t n = si_client_frame(buf, true, FEMU_WS_OP_TEXT, (const uint8_t *)"hello", 5U, m1234);
  for (size_t cut = 0U; cut < n; cut++) CHECK(femu_ws_decode_frame(buf, cut, SI_LIMIT, &f) == FEMU_WS_NEED_MORE);
  CHECK(femu_ws_decode_frame(buf, n, SI_LIMIT, &f) == FEMU_WS_OK);
  CHECK(f.fin && f.opcode == FEMU_WS_OP_TEXT && f.consumed == n && f.payload.len == 5U &&
        memcmp(f.payload.ptr, "hello", 5U) == 0);
  /* Trailing bytes of the next frame are not consumed. */
  n = si_client_frame(buf, false, FEMU_WS_OP_BINARY, (const uint8_t *)"ab", 2U, m1234);
  buf[n] = 0x81U;
  CHECK(femu_ws_decode_frame(buf, n + 1U, SI_LIMIT, &f) == FEMU_WS_OK && f.consumed == n && !f.fin &&
        f.opcode == FEMU_WS_OP_BINARY);

  /* Extended lengths, with each header boundary. */
  static const size_t lens[] = {0U, 125U, 126U, 65535U, 65536U, 70000U};
  for (size_t i = 0U; i < sizeof(lens) / sizeof(lens[0]); i++) {
    for (size_t k = 0U; k < lens[i]; k++) payload[k] = (uint8_t)(k * 7U);
    static const uint8_t m9876[4] = {9, 8, 7, 6};
    n = si_client_frame(buf, true, FEMU_WS_OP_BINARY, payload, lens[i], m9876);
    size_t hdr = lens[i] < 126U ? 6U : (lens[i] <= 65535U ? 8U : 14U);
    CHECK(n == hdr + lens[i]);
    femu_ws_frame_hdr_t h;
    for (size_t cut = 0U; cut < hdr; cut++) {
      CHECK(femu_ws_decode_header(femu_slice_from_bytes(buf, cut), SI_LIMIT, &h) == FEMU_WS_NEED_MORE);
    }
    CHECK(femu_ws_decode_header(femu_slice_from_bytes(buf, hdr), SI_LIMIT, &h) == FEMU_WS_OK);
    CHECK(h.header_len == hdr && h.payload_len == lens[i] && memcmp(h.mask, m9876, 4U) == 0 && h.fin);
    if (lens[i] > 0U) CHECK(femu_ws_decode_frame(buf, n - 1U, SI_LIMIT, &f) == FEMU_WS_NEED_MORE);
    CHECK(femu_ws_decode_frame(buf, n, SI_LIMIT, &f) == FEMU_WS_OK);
    CHECK(f.consumed == n && f.payload.len == lens[i] && memcmp(f.payload.ptr, payload, lens[i]) == 0);
  }

  /* Violations, each alone. */
  static const uint8_t unmasked[3] = {0x81U, 0x01U, 'a'};
  memcpy(buf, unmasked, 3U);
  CHECK(femu_ws_decode_frame(buf, 3U, SI_LIMIT, &f) == FEMU_WS_ERR_UNMASKED);
  for (uint8_t rsv = 0x10U; rsv <= 0x40U; rsv = (uint8_t)(rsv << 1U)) {
    n = si_client_frame(buf, true, FEMU_WS_OP_TEXT, (const uint8_t *)"a", 1U, m0);
    buf[0] |= rsv;
    CHECK(femu_ws_decode_frame(buf, n, SI_LIMIT, &f) == FEMU_WS_ERR_RESERVED_BITS);
  }
  static const uint8_t unknown_ops[] = {3U, 4U, 5U, 6U, 7U, 0xBU, 0xCU, 0xDU, 0xEU, 0xFU};
  for (size_t i = 0U; i < sizeof(unknown_ops); i++) {
    n = si_client_frame(buf, true, unknown_ops[i], (const uint8_t *)"a", 1U, m0);
    CHECK(femu_ws_decode_frame(buf, n, SI_LIMIT, &f) == FEMU_WS_ERR_UNKNOWN_OPCODE);
  }
  static const uint8_t known_ops[] = {0U, 1U, 2U, 8U, 9U, 0xAU};
  for (size_t i = 0U; i < sizeof(known_ops); i++) {
    n = si_client_frame(buf, true, known_ops[i], (const uint8_t *)"\x03\xe8", 2U, m0);
    CHECK(femu_ws_decode_frame(buf, n, SI_LIMIT, &f) == FEMU_WS_OK && f.opcode == known_ops[i]);
  }
  memset(payload, 0, 126U);
  static const uint8_t control_ops[] = {FEMU_WS_OP_CLOSE, FEMU_WS_OP_PING, FEMU_WS_OP_PONG};
  for (size_t i = 0U; i < 3U; i++) {
    n = si_client_frame(buf, true, control_ops[i], payload, 126U, m0);
    CHECK(femu_ws_decode_frame(buf, n, SI_LIMIT, &f) == FEMU_WS_ERR_BAD_CONTROL);
    n = si_client_frame(buf, false, control_ops[i], (const uint8_t *)"a", 1U, m0);
    CHECK(femu_ws_decode_frame(buf, n, SI_LIMIT, &f) == FEMU_WS_ERR_BAD_CONTROL);
    n = si_client_frame(buf, true, control_ops[i], payload, 125U, m0);
    CHECK(femu_ws_decode_frame(buf, n, SI_LIMIT, &f) == FEMU_WS_OK);
  }
  /* The limit is inclusive; the length alone decides (no payload needed). */
  n = si_client_frame(buf, true, FEMU_WS_OP_TEXT, (const uint8_t *)"abcd", 4U, m0);
  CHECK(femu_ws_decode_frame(buf, n, 4U, &f) == FEMU_WS_OK);
  CHECK(femu_ws_decode_frame(buf, n, 3U, &f) == FEMU_WS_ERR_TOO_BIG);
  CHECK(femu_ws_decode_frame(buf, 2U, 3U, &f) == FEMU_WS_ERR_TOO_BIG);
  memset(payload, 'a', 2000U);
  n = si_client_frame(buf, true, FEMU_WS_OP_TEXT, payload, 2000U, m0);
  CHECK(femu_ws_decode_frame(buf, 4U, 1000U, &f) == FEMU_WS_ERR_TOO_BIG);
  /* A 64-bit length with its top bit set (RFC 6455 forbids it; the limit refuses it first, as in the reference,
   * which has no separate check: under a limit that large it waits for the payload). */
  static const uint8_t huge[14] = {0x82U, 0xFFU, 0x80U, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4};
  memcpy(buf, huge, sizeof(huge));
  CHECK(femu_ws_decode_frame(buf, 10U, UINT64_MAX, &f) == FEMU_WS_NEED_MORE);
  CHECK(femu_ws_decode_frame(buf, sizeof(huge), SI_LIMIT, &f) == FEMU_WS_ERR_TOO_BIG);
  CHECK(femu_ws_decode_frame(buf, sizeof(huge), UINT64_MAX, &f) == FEMU_WS_NEED_MORE);
  /* A length the address space cannot hold past the header is too big, whatever the limit. */
  static const uint8_t all_ones[14] = {0x82U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 1, 2, 3, 4};
  memcpy(buf, all_ones, sizeof(all_ones));
  CHECK(femu_ws_decode_frame(buf, sizeof(all_ones), UINT64_MAX, &f) == FEMU_WS_ERR_TOO_BIG);
  buf[9] = 0xF2U; /* SIZE_MAX - 13: one byte past what fits after the 14-byte header */
  CHECK(femu_ws_decode_frame(buf, sizeof(all_ones), UINT64_MAX, &f) == FEMU_WS_ERR_TOO_BIG);
  buf[9] = 0xF1U; /* SIZE_MAX - 14: fits, so it waits */
  CHECK(femu_ws_decode_frame(buf, sizeof(all_ones), UINT64_MAX, &f) == FEMU_WS_NEED_MORE);

  /* The reference's order: reserved bits, then the opcode, then the mask, then control rules, then the limit. */
  static const uint8_t all_wrong[2] = {0x73U /* nofin, rsv, op 3 */, 0x01U /* unmasked */};
  memcpy(buf, all_wrong, 2U);
  CHECK(femu_ws_decode_frame(buf, 2U, 0U, &f) == FEMU_WS_ERR_RESERVED_BITS);
  buf[0] = 0x03U;
  CHECK(femu_ws_decode_frame(buf, 2U, 0U, &f) == FEMU_WS_ERR_UNKNOWN_OPCODE);
  buf[0] = 0x09U;
  CHECK(femu_ws_decode_frame(buf, 2U, 0U, &f) == FEMU_WS_ERR_UNMASKED);
  buf[1] = 0x81U;
  CHECK(femu_ws_decode_frame(buf, 2U, 0U, &f) == FEMU_WS_ERR_BAD_CONTROL);
  buf[0] = 0x89U;
  CHECK(femu_ws_decode_frame(buf, 2U, 0U, &f) == FEMU_WS_ERR_TOO_BIG);
  CHECK(femu_ws_decode_frame(buf, 2U, 1U, &f) == FEMU_WS_NEED_MORE);
  /* An extended length still arriving waits, even for a control frame (the reference reads it before the rules). */
  buf[0] = 0x89U;
  buf[1] = 0xFEU;
  CHECK(femu_ws_decode_frame(buf, 3U, SI_LIMIT, &f) == FEMU_WS_NEED_MORE);
  buf[2] = 0U;
  buf[3] = 126U;
  CHECK(femu_ws_decode_frame(buf, 4U, SI_LIMIT, &f) == FEMU_WS_ERR_BAD_CONTROL);
  /* A non-minimal length encoding is taken, as the reference takes it. */
  static const uint8_t wide[13] = {0x81U, 0xFEU, 0x00U, 0x03U, 0, 0, 0, 0, 'a', 'b', 'c'};
  memcpy(buf, wide, 11U);
  CHECK(femu_ws_decode_frame(buf, 11U, SI_LIMIT, &f) == FEMU_WS_OK && f.payload.len == 3U && f.consumed == 11U);
}

/* Server frames: unmasked and final (reference `server_frames_are_unmasked_and_final`,
 * `encoded_frames_carry_their_length`), and the unmasking kernel. */
static FEMU_TEST_NOINLINE void test_server_infra_ws_encode(void) {
  uint8_t h[FEMU_WS_MAX_SERVER_HEADER];
  CHECK(femu_ws_encode_header(h, sizeof(h), FEMU_WS_OP_TEXT, 2U) == 2U && h[0] == 0x81U && h[1] == 0x02U);
  CHECK(femu_ws_encode_header(h, sizeof(h), FEMU_WS_OP_BINARY, 300U) == 4U);
  CHECK(h[0] == 0x82U && h[1] == 126U && h[2] == 0x01U && h[3] == 0x2CU);
  CHECK(femu_ws_encode_header(h, sizeof(h), FEMU_WS_OP_TEXT, 70000U) == 10U);
  static const uint8_t want70k[10] = {0x81U, 127U, 0, 0, 0, 0, 0, 0x01U, 0x11U, 0x70U};
  CHECK(memcmp(h, want70k, 10U) == 0);
  CHECK(femu_ws_encode_header(h, sizeof(h), FEMU_WS_OP_CLOSE, 2U) == 2U && h[0] == 0x88U && h[1] == 2U);
  static const struct {
    uint64_t len;
    size_t hdr;
  } cases[] = {{0U, 2U}, {125U, 2U}, {126U, 4U}, {65535U, 4U}, {65536U, 10U}, {UINT64_MAX >> 1U, 10U}};
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    memset(h, 0xEEU, sizeof(h));
    CHECK(femu_ws_encode_header(h, sizeof(h), FEMU_WS_OP_PONG, cases[i].len) == cases[i].hdr);
    CHECK(h[0] == 0x8AU && (h[1] & 0x80U) == 0U);
    uint64_t got = h[1] & 0x7FU;
    if (cases[i].hdr == 4U) got = ((uint64_t)h[2] << 8U) | h[3];
    if (cases[i].hdr == 10U) {
      got = 0U;
      for (size_t k = 2U; k < 10U; k++) got = (got << 8U) | h[k];
    }
    CHECK(got == cases[i].len);
  }
  /* The opcode keeps to its nibble. */
  CHECK(femu_ws_encode_header(h, sizeof(h), 0xF1U, 1U) == 2U && h[0] == 0x81U);

  uint8_t data[9] = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i'};
  static const uint8_t mask[4] = {0x01U, 0x20U, 0x03U, 0x40U};
  femu_ws_unmask(data, sizeof(data), mask);
  for (size_t i = 0U; i < sizeof(data); i++) CHECK(data[i] == (uint8_t)("abcdefghi"[i] ^ mask[i % 4U]));
  femu_ws_unmask(data, 0U, mask);
  CHECK(data[0] == (uint8_t)('a' ^ 0x01U));
}

/* Reassembly (reference `fragments_reassemble_and_control_frames_interleave`, `boundary_lengths_are_accepted`). */
static FEMU_TEST_NOINLINE void test_server_infra_ws_assembler(void) {
  femu_ws_assembler_t a;
  femu_ws_message_t m;
  femu_ws_assembler_init(&a, SI_LIMIT);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_TEXT, femu_slice_from_cstr("he"), &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_NONE);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_PING, femu_slice_from_cstr("p"), &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_PING && femu_slice_eq(m.payload, femu_slice_from_cstr("p")));
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_PONG, femu_slice_from_cstr("q"), &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_PONG);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_CONTINUATION, femu_slice_from_cstr("l"), &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_NONE);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_cstr("lo"), &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_TEXT && femu_slice_eq(m.payload, femu_slice_from_cstr("hello")));
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CLOSE, femu_slice_from_bytes((const uint8_t *)"\x03\xe8", 2U),
                               &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_CLOSE && m.has_close_code && m.close_code == 1000U);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_cstr("x"), &m) ==
        FEMU_WS_ERR_UNEXPECTED_CONTINUATION);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_TEXT, femu_slice_from_cstr("a"), &m) == FEMU_WS_OK);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_TEXT, femu_slice_from_cstr("b"), &m) ==
        FEMU_WS_ERR_EXPECTED_CONTINUATION);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_BINARY, femu_slice_from_cstr("b"), &m) ==
        FEMU_WS_ERR_EXPECTED_CONTINUATION);
  /* An opcode the decoder refuses never reaches here; if it does, it is refused too. */
  CHECK(femu_ws_assembler_push(&a, true, 3U, femu_slice_from_cstr("b"), &m) == FEMU_WS_ERR_UNKNOWN_OPCODE);
  femu_ws_assembler_destroy(&a);

  /* Buffer growth: 256 bytes first, doubling past it, never more than the message limit. */
  static uint8_t frag[300];
  memset(frag, 'g', sizeof(frag));
  femu_ws_assembler_init(&a, 1000U);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_BINARY, femu_slice_from_bytes(frag, 10U), &m) == FEMU_WS_OK);
  CHECK(a.cap == 256U && a.len == 10U);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_CONTINUATION, femu_slice_from_bytes(frag, 246U), &m) ==
        FEMU_WS_OK);
  CHECK(a.cap == 256U && a.len == 256U); /* exactly full: no growth */
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_CONTINUATION, femu_slice_from_bytes(frag, 256U), &m) ==
        FEMU_WS_OK);
  CHECK(a.cap == 512U && a.len == 512U); /* doubled to exactly what is needed, no further */
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_CONTINUATION, femu_slice_from_bytes(frag, 1U), &m) ==
        FEMU_WS_OK);
  CHECK(a.cap == 1000U && a.len == 513U);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_bytes(frag, 300U), &m) ==
        FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_BINARY && m.payload.len == 813U && a.cap == 1000U);
  femu_ws_assembler_destroy(&a);
  femu_ws_assembler_init(&a, 255U);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_TEXT, femu_slice_from_bytes(frag, 10U), &m) == FEMU_WS_OK);
  CHECK(a.cap == 255U);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_bytes(frag, 245U), &m) ==
        FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_TEXT && m.payload.len == 255U && a.cap == 255U);
  femu_ws_assembler_destroy(&a);

  femu_ws_assembler_init(&a, SI_LIMIT);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_TEXT, femu_slice_from_bytes((const uint8_t *)"\xff", 1U), &m) ==
        FEMU_WS_ERR_INVALID_UTF8);
  /* Binary is not checked; a text message is checked whole, so a character split across frames is fine. */
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_BINARY, femu_slice_from_bytes((const uint8_t *)"\xff", 1U), &m) ==
        FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_BINARY && m.payload.len == 1U && m.payload.ptr[0] == 0xFFU);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_TEXT, femu_slice_from_bytes((const uint8_t *)"\xc3", 1U), &m) ==
        FEMU_WS_OK);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_bytes((const uint8_t *)"\xa9", 1U),
                               &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_TEXT && m.payload.len == 2U);
  /* A surrogate and an overlong form are not UTF-8. */
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_TEXT, femu_slice_from_bytes((const uint8_t *)"\xed\xa0\x80", 3U),
                               &m) == FEMU_WS_ERR_INVALID_UTF8);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_TEXT, femu_slice_from_bytes((const uint8_t *)"\xc0\xaf", 2U), &m) ==
        FEMU_WS_ERR_INVALID_UTF8);
  /* A fragmented binary message reassembles, past the first buffer size. */
  static uint8_t big[1000];
  for (size_t i = 0U; i < sizeof(big); i++) big[i] = (uint8_t)i;
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_BINARY, femu_slice_from_bytes(big, 300U), &m) == FEMU_WS_OK);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_CONTINUATION, femu_slice_from_bytes(big + 300U, 0U), &m) ==
        FEMU_WS_OK);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_bytes(big + 300U, 700U), &m) ==
        FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_BINARY && m.payload.len == 1000U && memcmp(m.payload.ptr, big, 1000U) == 0);
  femu_ws_assembler_destroy(&a);
  CHECK(a.buf == NULL && a.len == 0U && !a.open);

  /* The limit, inclusive, for a whole message and for fragments. */
  femu_ws_assembler_init(&a, 3U);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_TEXT, femu_slice_from_cstr("abc"), &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_TEXT && m.payload.len == 3U);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_TEXT, femu_slice_from_cstr("abcd"), &m) == FEMU_WS_ERR_TOO_BIG);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_TEXT, femu_slice_from_cstr("abcd"), &m) == FEMU_WS_ERR_TOO_BIG);
  CHECK(!a.open);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_TEXT, femu_slice_from_cstr("ab"), &m) == FEMU_WS_OK);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_cstr("c"), &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_TEXT && femu_slice_eq(m.payload, femu_slice_from_cstr("abc")));
  CHECK(a.cap <= 3U);
  CHECK(femu_ws_assembler_push(&a, false, FEMU_WS_OP_TEXT, femu_slice_from_cstr("ab"), &m) == FEMU_WS_OK);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_cstr("cd"), &m) ==
        FEMU_WS_ERR_TOO_BIG);
  CHECK(a.len == 2U && a.cap <= 3U);
  femu_ws_assembler_destroy(&a);
}

/* Close payloads (reference `close_payloads_follow_rfc_6455`) and the close code of each violation. */
static FEMU_TEST_NOINLINE void test_server_infra_ws_close_payloads(void) {
  femu_ws_assembler_t a;
  femu_ws_message_t m;
  femu_ws_assembler_init(&a, SI_LIMIT);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CLOSE, femu_slice_from_bytes(NULL, 0U), &m) == FEMU_WS_OK);
  CHECK(m.kind == FEMU_WS_MSG_CLOSE && !m.has_close_code);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CLOSE, femu_slice_from_bytes((const uint8_t *)"\x03", 1U), &m) ==
        FEMU_WS_ERR_BAD_CLOSE);
  static const uint16_t ok_codes[] = {1000U, 1001U, 1002U, 1003U, 1007U, 1011U, 1014U, 3000U, 4999U};
  for (size_t i = 0U; i < sizeof(ok_codes) / sizeof(ok_codes[0]); i++) {
    uint8_t p[2] = {(uint8_t)(ok_codes[i] >> 8U), (uint8_t)ok_codes[i]};
    CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CLOSE, femu_slice_from_bytes(p, 2U), &m) == FEMU_WS_OK);
    CHECK(m.kind == FEMU_WS_MSG_CLOSE && m.has_close_code && m.close_code == ok_codes[i]);
  }
  static const uint16_t bad_codes[] = {0U, 999U, 1004U, 1005U, 1006U, 1015U, 1016U, 2999U, 5000U, 65535U};
  for (size_t i = 0U; i < sizeof(bad_codes) / sizeof(bad_codes[0]); i++) {
    uint8_t p[2] = {(uint8_t)(bad_codes[i] >> 8U), (uint8_t)bad_codes[i]};
    CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CLOSE, femu_slice_from_bytes(p, 2U), &m) ==
          FEMU_WS_ERR_BAD_CLOSE);
  }
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CLOSE, femu_slice_from_bytes((const uint8_t *)"\x03\xe8ok", 4U),
                               &m) == FEMU_WS_OK);
  CHECK(m.close_code == 1000U && m.payload.len == 4U);
  CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CLOSE, femu_slice_from_bytes((const uint8_t *)"\x03\xe8\xff", 3U),
                               &m) == FEMU_WS_ERR_INVALID_UTF8);
  /* The close sendability kernel itself, at each range edge. */
  for (uint32_t code = 0U; code <= 65535U; code++) {
    bool want = (code >= 1000U && code <= 1003U) || (code >= 1007U && code <= 1014U) || (code >= 3000U && code <= 4999U);
    CHECK(FemuWsSpec_ws_close_code_sendable((uint16_t)code) == want);
  }
  femu_ws_assembler_destroy(&a);

  CHECK(femu_ws_close_code_for(FEMU_WS_ERR_TOO_BIG) == FEMU_WS_CLOSE_TOO_BIG);
  CHECK(femu_ws_close_code_for(FEMU_WS_ERR_OOM) == FEMU_WS_CLOSE_TOO_BIG);
  CHECK(femu_ws_close_code_for(FEMU_WS_ERR_INVALID_UTF8) == FEMU_WS_CLOSE_INVALID_DATA);
  static const femu_ws_status_t protocol[] = {FEMU_WS_ERR_RESERVED_BITS, FEMU_WS_ERR_UNKNOWN_OPCODE,
                                              FEMU_WS_ERR_UNMASKED, FEMU_WS_ERR_BAD_CONTROL,
                                              FEMU_WS_ERR_UNEXPECTED_CONTINUATION,
                                              FEMU_WS_ERR_EXPECTED_CONTINUATION, FEMU_WS_ERR_BAD_CLOSE};
  for (size_t i = 0U; i < sizeof(protocol) / sizeof(protocol[0]); i++) {
    CHECK(femu_ws_close_code_for(protocol[i]) == FEMU_WS_CLOSE_PROTOCOL);
  }
  CHECK(FEMU_WS_CLOSE_NORMAL == 1000U && FEMU_WS_CLOSE_PROTOCOL == 1002U && FEMU_WS_CLOSE_INVALID_DATA == 1007U &&
        FEMU_WS_CLOSE_TOO_BIG == 1009U);
}

/* --- The PICT table of frames (verification/pict/ws-frames.pict) --- */

typedef struct {
  uint8_t opcode;
  bool fin, masked, rsv;
  int len_enc; /* 0..6: l0 l1 l125 l126 l65535 l65536 l64msb */
  bool utf8_ok;
  int fragment; /* 0 idle, 1 open text, 2 open binary */
  int interleave; /* 0 none, 1 ping, 2 pong */
} si_pict_row_t;

static int si_pict_index(const char *v, const char *const *names, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(v, names[i]) == 0) return (int)i;
  }
  CHECK(false);
  return -1;
}

/* What the reference's `decode` then `Assembler::push` give for the row (the model, written from RFC 6455 and
 * `websocket.rs`, not from `femu_ws.c`). */
static femu_ws_status_t si_pict_expect(const si_pict_row_t *r, uint64_t len) {
  bool control = r->opcode >= 8U;
  bool known = r->opcode <= 2U || (r->opcode >= 8U && r->opcode <= 0xAU);
  if (r->rsv) return FEMU_WS_ERR_RESERVED_BITS;
  if (!known) return FEMU_WS_ERR_UNKNOWN_OPCODE;
  if (!r->masked) return FEMU_WS_ERR_UNMASKED;
  if (control && (!r->fin || len > 125U)) return FEMU_WS_ERR_BAD_CONTROL;
  if (len > SI_LIMIT) return FEMU_WS_ERR_TOO_BIG;
  if (r->opcode == FEMU_WS_OP_CLOSE) {
    if (len == 1U) return FEMU_WS_ERR_BAD_CLOSE;
    if (len >= 3U && !r->utf8_ok) return FEMU_WS_ERR_INVALID_UTF8;
    return FEMU_WS_OK;
  }
  if (control) return FEMU_WS_OK;
  if (r->opcode == FEMU_WS_OP_CONTINUATION && r->fragment == 0) return FEMU_WS_ERR_UNEXPECTED_CONTINUATION;
  if (r->opcode != FEMU_WS_OP_CONTINUATION && r->fragment != 0) return FEMU_WS_ERR_EXPECTED_CONTINUATION;
  /* Text is checked when the message is whole: now when final, else at the finishing frame below. */
  bool text = r->opcode == FEMU_WS_OP_TEXT || (r->opcode == FEMU_WS_OP_CONTINUATION && r->fragment == 1);
  if (text && r->fin && !r->utf8_ok) return FEMU_WS_ERR_INVALID_UTF8;
  return FEMU_WS_OK;
}

static FEMU_TEST_NOINLINE void test_server_infra_ws_pict(void) {
  static const char *const ops[] = {"cont", "text", "binary", "op3", "close", "ping", "pong", "opB"};
  static const uint8_t op_codes[] = {0U, 1U, 2U, 3U, 8U, 9U, 0xAU, 0xBU};
  static const char *const fins[] = {"fin", "nofin"};
  static const char *const masks[] = {"masked", "unmasked"};
  static const char *const rsvs[] = {"clear", "rsv1"};
  static const char *const lens[] = {"l0", "l1", "l125", "l126", "l65535", "l65536", "l64msb"};
  static const uint64_t len_values[] = {0U, 1U, 125U, 126U, 65535U, 65536U, 0x8000000000000001ULL};
  static const char *const utf8s[] = {"valid", "invalid"};
  static const char *const frags[] = {"idle", "open_text", "open_binary"};
  static const char *const inters[] = {"none", "ping_before", "pong_before"};
  static uint8_t frame[65600];
  static uint8_t body[65600];
  static uint8_t copy[65600];
  static uint8_t want[65600];
  static const uint8_t mask[4] = {0x5AU, 0xA5U, 0x0FU, 0xF0U};

  FILE *fp = fopen("verification/pict/ws-frames.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  char *cols[10];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, seen_ok = 0U, seen_err = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 10U) == 8U);
    si_pict_row_t r;
    r.opcode = op_codes[si_pict_index(cols[0], ops, 8U)];
    r.fin = si_pict_index(cols[1], fins, 2U) == 0;
    r.masked = si_pict_index(cols[2], masks, 2U) == 0;
    r.rsv = si_pict_index(cols[3], rsvs, 2U) == 1;
    r.len_enc = si_pict_index(cols[4], lens, 7U);
    r.utf8_ok = si_pict_index(cols[5], utf8s, 2U) == 0;
    r.fragment = si_pict_index(cols[6], frags, 3U);
    r.interleave = si_pict_index(cols[7], inters, 3U);
    uint64_t len = len_values[r.len_enc];
    rows++;

    /* The payload: a close code first for close frames, ASCII, and a stray 0xFF at the end when invalid. */
    size_t plen = len <= 65536U ? (size_t)len : 0U;
    for (size_t i = 0U; i < plen; i++) body[i] = (uint8_t)('a' + (i % 26U));
    if (r.opcode == FEMU_WS_OP_CLOSE && plen >= 2U) {
      body[0] = 0x03U;
      body[1] = 0xE8U;
    }
    if (!r.utf8_ok && plen > 0U) body[plen - 1U] = 0xFFU;

    /* The frame's bytes. */
    size_t n;
    if (r.len_enc == 6) {
      static const uint8_t hdr[14] = {0, 0xFFU, 0x80U, 0, 0, 0, 0, 0, 0, 1, 0x5AU, 0xA5U, 0x0FU, 0xF0U};
      memcpy(frame, hdr, sizeof(hdr));
      frame[0] = (uint8_t)((r.fin ? 0x80U : 0U) | r.opcode);
      n = sizeof(hdr);
    } else {
      n = si_client_frame(frame, r.fin, r.opcode, body, plen, mask);
    }
    if (r.rsv) frame[0] |= 0x40U;
    if (!r.masked) {
      /* Drop the mask bit and the key: the payload follows the length directly, unmasked. */
      size_t hl = (frame[1] & 0x7FU) == 126U ? 4U : ((frame[1] & 0x7FU) == 127U ? 10U : 2U);
      frame[1] &= 0x7FU;
      memmove(frame + hl, frame + hl + 4U, n - hl - 4U);
      n -= 4U;
      for (size_t i = 0U; i < plen && hl + i < n; i++) frame[hl + i] = body[i];
    }

    /* Every cut is incomplete or already the final verdict. */
    femu_ws_status_t want_st = si_pict_expect(&r, len);
    femu_ws_frame_t f;
    for (size_t cut = 0U; cut < n; cut += (cut < 32U ? 1U : 997U)) {
      memcpy(copy, frame, cut);
      femu_ws_status_t st = femu_ws_decode_frame(copy, cut, SI_LIMIT, &f);
      CHECK(st == FEMU_WS_NEED_MORE || (st == want_st && st != FEMU_WS_OK));
    }

    femu_ws_assembler_t a;
    femu_ws_message_t m;
    femu_ws_assembler_init(&a, SI_LIMIT);
    size_t prefix = 0U;
    if (r.fragment != 0) {
      CHECK(femu_ws_assembler_push(&a, false, r.fragment == 1 ? FEMU_WS_OP_TEXT : FEMU_WS_OP_BINARY,
                                   femu_slice_from_cstr("<"), &m) == FEMU_WS_OK);
      CHECK(m.kind == FEMU_WS_MSG_NONE);
      want[0] = '<';
      prefix = 1U;
    }
    if (r.interleave != 0) {
      uint8_t ctl[16];
      size_t cn = si_client_frame(ctl, true, r.interleave == 1 ? FEMU_WS_OP_PING : FEMU_WS_OP_PONG,
                                  (const uint8_t *)"!", 1U, mask);
      CHECK(femu_ws_decode_frame(ctl, cn, SI_LIMIT, &f) == FEMU_WS_OK);
      CHECK(femu_ws_assembler_push(&a, f.fin, f.opcode, f.payload, &m) == FEMU_WS_OK);
      CHECK(m.kind == (r.interleave == 1 ? FEMU_WS_MSG_PING : FEMU_WS_MSG_PONG));
    }
    femu_ws_status_t st = femu_ws_decode_frame(frame, n, SI_LIMIT, &f);
    if (st == FEMU_WS_OK) {
      CHECK(f.consumed == n && f.fin == r.fin && f.opcode == r.opcode && f.payload.len == plen);
      CHECK(plen == 0U || memcmp(f.payload.ptr, body, plen) == 0);
      st = femu_ws_assembler_push(&a, f.fin, f.opcode, f.payload, &m);
    }
    CHECK(st == want_st);
    if (st == FEMU_WS_OK) {
      seen_ok++;
      bool data = r.opcode <= 2U;
      if (data && !r.fin) {
        /* Still open: a final continuation completes it with everything so far. */
        CHECK(m.kind == FEMU_WS_MSG_NONE && a.open);
        memcpy(want + prefix, body, plen);
        bool open_text = r.opcode == FEMU_WS_OP_TEXT || (r.opcode == FEMU_WS_OP_CONTINUATION && r.fragment == 1);
        femu_ws_status_t want_fin = !r.utf8_ok && open_text && plen > 0U ? FEMU_WS_ERR_INVALID_UTF8 : FEMU_WS_OK;
        CHECK(femu_ws_assembler_push(&a, true, FEMU_WS_OP_CONTINUATION, femu_slice_from_cstr(">"), &m) == want_fin);
        want[prefix + plen] = '>';
        if (m.kind != FEMU_WS_MSG_NONE) CHECK(m.payload.len == prefix + plen + 1U && memcmp(m.payload.ptr, want, m.payload.len) == 0);
      } else if (data) {
        memcpy(want + prefix, body, plen);
        CHECK(m.payload.len == prefix + plen && (m.payload.len == 0U || memcmp(m.payload.ptr, want, m.payload.len) == 0));
        bool text = r.opcode == FEMU_WS_OP_TEXT || (r.opcode == FEMU_WS_OP_CONTINUATION && r.fragment == 1);
        CHECK(m.kind == (text ? FEMU_WS_MSG_TEXT : FEMU_WS_MSG_BINARY));
        CHECK(!a.open);
      } else {
        static const femu_ws_msg_kind_t kinds[3] = {FEMU_WS_MSG_CLOSE, FEMU_WS_MSG_PING, FEMU_WS_MSG_PONG};
        CHECK(m.kind == kinds[r.opcode - 8U]);
        CHECK(m.kind != FEMU_WS_MSG_CLOSE || m.has_close_code == (plen >= 2U));
        /* A control frame leaves an open message open. */
        CHECK(a.open == (r.fragment != 0));
      }
    } else {
      seen_err++;
      CHECK(femu_ws_close_code_for(st) != 0U);
    }
    femu_ws_assembler_destroy(&a);
  }
  fclose(fp);
  CHECK(rows >= 50U && seen_ok > 0U && seen_err > 0U);
}

/* --- A small product for the live tests --- */

typedef struct {
  int created, destroyed, requests, closes, expired, ticks, ws_msgs;
  bool expire_reply, second_reply_ok, bad_header_ok, bad_reason_ok, begin_204_ok, sse_bad_event_ok;
  bool close_ref_stale, tick_reply;
  femu_conn_ref_t last, held, stream, closed_ref;
  femu_ws_msg_kind_t ws_kind;
  uint8_t ws_last[256];
  size_t ws_last_len;
  void *closed_user;
  int user_marker;
  /* gRPC */
  int opened, msgs, halves, notified, ended, ended_cancelled;
  bool refuse_open, keep_after_half;
  femu_grpc_stream_ref_t sref;
  uint8_t auth[64];
  size_t auth_len;
} si_state_t;

static si_state_t g_si;
static uint64_t g_si_now;
static uint64_t si_clock(void) {
  return g_si_now;
}

static void *si_create(femu_server_t *srv) {
  (void)srv;
  g_si.created++;
  return &g_si;
}

static void *si_create_fail(femu_server_t *srv) {
  (void)srv;
  g_si.created++;
  return NULL;
}

static void si_destroy(void *ctx) {
  ((si_state_t *)ctx)->destroyed++;
}

static bool si_path_is(const femu_http1_req_t *req, const char *p) {
  return femu_slice_eq(req->path_raw, femu_slice_from_cstr(p));
}

static femu_product_verdict_t si_on_request(femu_server_t *srv, void *ctx, femu_conn_ref_t conn,
                                            const femu_http1_req_t *req) {
  si_state_t *s = (si_state_t *)ctx;
  s->requests++;
  s->last = conn;
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  if (si_path_is(req, "/reply")) {
    CHECK(femu_product_reply(srv, conn, 200U, "OK", "text/plain", NULL, 0U, femu_slice_from_cstr("ok"), true));
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/close")) {
    CHECK(femu_product_reply(srv, conn, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("bye"), false));
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/echo")) {
    static const femu_http_header_t h[1] = {{{(const uint8_t *)"X-Echo", 6U}, {(const uint8_t *)"1", 1U}}};
    CHECK(femu_product_reply(srv, conn, 201U, "Created", "application/octet-stream", h, 1U, req->body, true));
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/decline")) return FEMU_PRODUCT_DECLINED;
  if (si_path_is(req, "/lie")) return FEMU_PRODUCT_REPLIED;
  if (si_path_is(req, "/lie-held")) return FEMU_PRODUCT_HELD;
  if (si_path_is(req, "/twice")) {
    CHECK(femu_product_reply(srv, conn, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("1"), true));
    s->second_reply_ok = femu_product_reply(srv, conn, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("2"), true);
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/bad-header")) {
    static const femu_http_header_t bad[1] = {{{(const uint8_t *)"X-A", 3U}, {(const uint8_t *)"a\r\nX-B: b", 9U}}};
    static const femu_http_header_t bad_name[1] = {{{(const uint8_t *)"X:A", 3U}, {(const uint8_t *)"a", 1U}}};
    s->bad_header_ok = femu_product_reply(srv, conn, 200U, "OK", NULL, bad, 1U, none, true) ||
                       femu_product_reply(srv, conn, 200U, "OK", NULL, bad_name, 1U, none, true) ||
                       femu_product_reply(srv, conn, 200U, "OK", "text/plain\r\nX-C: c", NULL, 0U, none, true);
    s->bad_reason_ok = femu_product_reply(srv, conn, 200U, "OK\r\nX-D: d", NULL, NULL, 0U, none, true);
    CHECK(femu_product_reply(srv, conn, 500U, "Internal Server Error", NULL, NULL, 0U, femu_slice_from_cstr("no"),
                             true));
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/user")) {
    void **u = femu_product_conn_user(srv, conn);
    CHECK(u != NULL);
    *u = &s->user_marker;
    CHECK(femu_product_reply(srv, conn, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("u"), true));
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/.ws")) {
    if (!femu_product_is_ws_upgrade(req)) {
      CHECK(femu_product_reply(srv, conn, 400U, "Bad Request", NULL, NULL, 0U, femu_slice_from_cstr("not ws"), true));
      return FEMU_PRODUCT_REPLIED;
    }
    return femu_product_ws_accept(srv, conn, req) ? FEMU_PRODUCT_UPGRADED : FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/sse") || si_path_is(req, "/stream")) {
    s->begin_204_ok = femu_product_stream_begin(srv, conn, 204U, "No Content", NULL, NULL, 0U) ||
                      femu_product_stream_begin(srv, conn, 304U, "Not Modified", NULL, NULL, 0U) ||
                      femu_product_stream_begin(srv, conn, 199U, "Early", NULL, NULL, 0U);
    static const femu_http_header_t h[1] = {{{(const uint8_t *)"Cache-Control", 13U}, {(const uint8_t *)"no-cache", 8U}}};
    CHECK(femu_product_stream_begin(srv, conn, 200U, "OK", "text/event-stream", h, 1U));
    CHECK(!femu_product_stream_begin(srv, conn, 200U, "OK", "text/event-stream", NULL, 0U)); /* once */
    if (si_path_is(req, "/sse")) {
      CHECK(femu_product_sse_event(srv, conn, "a", femu_slice_from_cstr("1")));
      CHECK(femu_product_sse_event(srv, conn, NULL, femu_slice_from_cstr("x\ny")));
      CHECK(femu_product_sse_event(srv, conn, "", femu_slice_from_cstr("p\r\nq")));
      CHECK(femu_product_sse_event(srv, conn, NULL, femu_slice_from_cstr("r\rs\n")));
      s->sse_bad_event_ok = femu_product_sse_event(srv, conn, "e\nvil", femu_slice_from_cstr("z")) ||
                            femu_product_sse_event(srv, conn, "e\rvil", femu_slice_from_cstr("z"));
    }
    s->stream = conn;
    return FEMU_PRODUCT_STREAMING;
  }
  if (si_path_is(req, "/poll")) {
    uint32_t ms = femu_slice_eq(req->query_raw, femu_slice_from_cstr("ms=50")) ? 50U : 0U;
    CHECK(femu_product_hold(srv, conn, ms));
    CHECK(!femu_product_hold(srv, conn, ms)); /* once */
    s->held = conn;
    return FEMU_PRODUCT_HELD;
  }
  if (si_path_is(req, "/method")) {
    CHECK(femu_product_reply(srv, conn, 200U, "OK", NULL, NULL, 0U, req->method, true));
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/hdr-edges")) {
    /* A name that is a slice of a longer line is read to its length only; one ending in ':' or ' ' is refused. */
    static const char k_line[] = "X-Test: v";
    static const femu_http_header_t in_line[1] = {{{(const uint8_t *)k_line, 6U}, {(const uint8_t *)k_line + 8, 1U}}};
    static const femu_http_header_t colon_end[1] = {{{(const uint8_t *)"Bad:", 4U}, {(const uint8_t *)"v", 1U}}};
    static const femu_http_header_t blank_end[1] = {{{(const uint8_t *)"Bad ", 4U}, {(const uint8_t *)"v", 1U}}};
    s->bad_header_ok = femu_product_reply(srv, conn, 200U, "OK", NULL, colon_end, 1U, none, true) ||
                       femu_product_reply(srv, conn, 200U, "OK", NULL, blank_end, 1U, none, true);
    CHECK(femu_product_reply(srv, conn, 200U, "OK", NULL, in_line, 1U, femu_slice_from_cstr("h"), true));
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/stream-edges")) {
    /* A long content type, none at all, a one-byte and an empty header value; ended inside the handler. */
    static char ct[206];
    memcpy(ct, "text/", 5U);
    memset(ct + 5, 'a', 200U);
    ct[205] = '\0';
    static const femu_http_header_t h[2] = {{{(const uint8_t *)"X-One", 5U}, {(const uint8_t *)"1", 1U}},
                                            {{(const uint8_t *)"X-Empty", 7U}, {NULL, 0U}}};
    bool no_ct = femu_slice_eq(req->query_raw, femu_slice_from_cstr("none"));
    CHECK(femu_product_stream_begin(srv, conn, 200U, "OK", no_ct ? NULL : ct, h, 2U));
    CHECK(femu_product_stream_end(srv, conn));
    return FEMU_PRODUCT_REPLIED;
  }
  if (si_path_is(req, "/sse-edges")) {
    /* Line ends of every kind, a CR last, eight lone CRs, and a CRLF last; each from a heap copy of its exact size. */
    static const char *const k_data[3] = {"a\rb\r\nc\n\rd\r", "\r\r\r\r\r\r\r\r", "x\r\n"};
    CHECK(femu_product_stream_begin(srv, conn, 200U, "OK", "text/event-stream", NULL, 0U));
    for (size_t k = 0U; k < 3U; k++) {
      size_t len = strlen(k_data[k]);
      uint8_t *d = malloc(len);
      CHECK(d != NULL);
      memcpy(d, k_data[k], len);
      CHECK(femu_product_sse_event(srv, conn, NULL, femu_slice_from_bytes(d, len)));
      free(d);
    }
    CHECK(femu_product_stream_end(srv, conn));
    return FEMU_PRODUCT_REPLIED;
  }
  CHECK(femu_product_reply(srv, conn, 404U, "Not Found", NULL, NULL, 0U, femu_slice_from_cstr("?"), true));
  return FEMU_PRODUCT_REPLIED;
}

static void si_on_ws_message(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, femu_ws_msg_kind_t kind,
                             femu_slice_t payload) {
  si_state_t *s = (si_state_t *)ctx;
  s->ws_msgs++;
  s->ws_kind = kind;
  s->last = conn;
  s->ws_last_len = payload.len < sizeof(s->ws_last) ? payload.len : sizeof(s->ws_last);
  if (s->ws_last_len > 0U) memcpy(s->ws_last, payload.ptr, s->ws_last_len);
  if (femu_slice_eq(payload, femu_slice_from_cstr("close-me"))) {
    CHECK(femu_product_ws_close(srv, conn, 4000U));
    CHECK(!femu_product_ws_send(srv, conn, FEMU_WS_OP_TEXT, femu_slice_from_cstr("late")));
    CHECK(!femu_product_ws_close(srv, conn, 4001U));
    return;
  }
  CHECK(femu_product_ws_send(srv, conn, kind == FEMU_WS_MSG_TEXT ? FEMU_WS_OP_TEXT : FEMU_WS_OP_BINARY, payload));
}

static void si_on_hold_expired(femu_server_t *srv, void *ctx, femu_conn_ref_t conn) {
  si_state_t *s = (si_state_t *)ctx;
  s->expired++;
  if (s->expire_reply) {
    CHECK(femu_product_reply(srv, conn, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("timeout"), true));
  }
}

static void si_on_close(femu_server_t *srv, void *ctx, femu_conn_ref_t conn, void *conn_user) {
  si_state_t *s = (si_state_t *)ctx;
  s->closes++;
  s->closed_user = conn_user;
  s->closed_ref = conn;
  femu_product_conn_mode_t m;
  s->close_ref_stale = !femu_product_conn_mode(srv, conn, &m) && femu_product_conn_user(srv, conn) == NULL &&
                       !femu_product_close(srv, conn);
}

static void si_on_tick(femu_server_t *srv, void *ctx, uint64_t now_ms) {
  si_state_t *s = (si_state_t *)ctx;
  s->ticks++;
  (void)now_ms;
  if (s->tick_reply) {
    s->tick_reply = false;
    s->second_reply_ok = femu_product_reply(srv, s->held, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("tick"),
                                            true);
  }
}

/* A StreamingPull-like bidirectional stream: every message is echoed, a notify sends `n`, a half-close ends the
 * stream OK (unless `keep_after_half`). */
static bool si_grpc_open(femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_slice_t auth_hdr, void **state,
                         uint32_t *status, const char **message) {
  (void)srv;
  if (g_si.refuse_open) {
    *status = 7U;
    *message = "denied";
    return false;
  }
  g_si.opened++;
  g_si.sref = ref;
  g_si.auth_len = auth_hdr.len < sizeof(g_si.auth) ? auth_hdr.len : sizeof(g_si.auth);
  if (g_si.auth_len > 0U) memcpy(g_si.auth, auth_hdr.ptr, g_si.auth_len);
  *state = &g_si;
  return true;
}

static void si_grpc_message(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state, femu_slice_t pb_msg) {
  si_state_t *s = (si_state_t *)state;
  s->msgs++;
  CHECK(femu_server_grpc_stream_send(srv, ref, pb_msg));
}

static void si_grpc_half_close(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state) {
  si_state_t *s = (si_state_t *)state;
  s->halves++;
  if (!s->keep_after_half) CHECK(femu_server_grpc_stream_close(srv, ref, 0U, NULL));
}

static void si_grpc_notify(femu_server_t *srv, femu_grpc_stream_ref_t ref, void *state) {
  ((si_state_t *)state)->notified++;
  CHECK(femu_server_grpc_stream_send(srv, ref, femu_slice_from_cstr("n")));
}

static void si_grpc_end(femu_server_t *srv, void *state, bool cancelled) {
  (void)srv;
  si_state_t *s = (si_state_t *)state;
  s->ended++;
  if (cancelled) s->ended_cancelled++;
}

/* Unary methods of the test product: `Publish` echoes its message, `Fail` answers NOT_FOUND, any other is not the
 * product's (UNIMPLEMENTED). */
static bool si_grpc_unary(femu_server_t *srv, femu_slice_t path, femu_slice_t auth_hdr, femu_slice_t pb_msg,
                          femu_i128_t now, uint32_t *out_status, const char **out_message, uint8_t **out_framed,
                          size_t *out_framed_len, bool *out_mutated) {
  (void)srv;
  (void)auth_hdr;
  (void)now;
  *out_mutated = false;
  if (femu_slice_eq(path, femu_slice_from_cstr("/test.Publisher/Fail"))) {
    *out_status = 5U;
    *out_message = "nope";
    return true;
  }
  if (!femu_slice_eq(path, femu_slice_from_cstr("/test.Publisher/Publish"))) return false;
  uint8_t *framed = malloc(5U + pb_msg.len);
  CHECK(framed != NULL);
  femu_grpc_write_frame_header(framed, 0U, (uint32_t)pb_msg.len);
  if (pb_msg.len > 0U) memcpy(framed + 5, pb_msg.ptr, pb_msg.len);
  *out_status = FEMU_GRPC_OK;
  *out_framed = framed;
  *out_framed_len = 5U + pb_msg.len;
  return true;
}

static const femu_grpc_stream_route_t k_si_routes[1] = {
    {"/test.Subscriber/StreamingPull", si_grpc_open, si_grpc_message, si_grpc_half_close, si_grpc_notify, si_grpc_end}};

static void si_ops(femu_product_ops_t *ops) {
  memset(ops, 0, sizeof(*ops));
  ops->name = "test";
  ops->create = si_create;
  ops->destroy = si_destroy;
  ops->on_request = si_on_request;
  ops->on_ws_message = si_on_ws_message;
  ops->on_hold_expired = si_on_hold_expired;
  ops->on_close = si_on_close;
  ops->on_tick = si_on_tick;
  ops->grpc_streams = k_si_routes;
  ops->grpc_stream_count = 1U;
  ops->grpc_unary = si_grpc_unary;
}

static void si_config(femu_server_config_t *cfg, const femu_product_ops_t *ops) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->project_id = "demo-test";
  cfg->pinned_clock = true;
  cfg->clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  cfg->product_ports[0].enabled = ops != NULL;
  cfg->product_ports[0].port = 0U;
  cfg->product_ports[0].ops = ops;
}

static void si_start(femu_server_t *srv, const femu_product_ops_t *ops) {
  memset(&g_si, 0, sizeof(g_si));
  femu_server_config_t cfg;
  si_config(&cfg, ops);
  CHECK(femu_server_init(srv, &cfg));
  CHECK(srv->bound_product_port[0] != 0U && g_si.created == 1);
}

/* Pumps the server and reads `fd` after `len` bytes already in `buf` until `needle` is in, the peer closes, or the
 * spins run out. */
static size_t si_read_until(femu_server_t *srv, int fd, uint8_t *buf, size_t cap, size_t len, const char *needle,
                            bool *closed) {
  if (closed != NULL) *closed = false;
  for (int spin = 0; spin < 3000; spin++) {
    if (needle != NULL && len > 0U && memmem(buf, len, needle, strlen(needle)) != NULL) break;
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, buf + len, cap - 1U - len);
    if (r > 0) {
      len += (size_t)r;
      continue;
    }
    if (r == 0 || (r < 0 && errno == ECONNRESET)) {
      if (closed != NULL) *closed = true;
      break;
    }
  }
  buf[len] = '\0';
  return len;
}

/* Turns the reactor `spins` times and returns how many bytes arrived (nothing is expected). */
static size_t si_quiet(femu_server_t *srv, int fd, int spins, bool *closed) {
  uint8_t sink[4096];
  size_t got = 0U;
  if (closed != NULL) *closed = false;
  for (int spin = 0; spin < spins; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, sink, sizeof(sink));
    if (r > 0) got += (size_t)r;
    if (r == 0 || (r < 0 && errno == ECONNRESET)) {
      if (closed != NULL) *closed = true;
      break;
    }
  }
  return got;
}

static size_t si_count(const uint8_t *buf, size_t len, const char *needle) {
  size_t n = 0U, nl = strlen(needle);
  const uint8_t *p = buf;
  while ((p = (const uint8_t *)memmem(p, len - (size_t)(p - buf), needle, nl)) != NULL) {
    n++;
    p += nl;
  }
  return n;
}

static int si_connect(femu_server_t *srv) {
  int fd = m7_connect_loopback(srv->bound_product_port[0]);
  for (int i = 0; i < 5; i++) (void)femu_server_step(srv, 1);
  return fd;
}

/* One exchange: sends `req` and reads until `needle` (NULL: until the peer closes). */
static size_t si_ask(femu_server_t *srv, int fd, const char *req, uint8_t *buf, size_t cap, const char *needle,
                     bool *closed) {
  m7_send_all(srv, fd, req, strlen(req));
  return si_read_until(srv, fd, buf, cap, 0U, needle, closed);
}

/* Sends `req` and turns the reactor until it is read; nothing comes back (a held request, or one still arriving). */
static void si_send_held(femu_server_t *srv, int fd, const char *req) {
  m7_send_all(srv, fd, req, strlen(req));
  bool closed = false;
  CHECK(si_quiet(srv, fd, 10, &closed) == 0U && !closed);
}

static femu_product_conn_mode_t si_mode(const femu_server_t *srv, femu_conn_ref_t ref) {
  femu_product_conn_mode_t m = FEMU_PRODUCT_CONN_H2C;
  CHECK(femu_product_conn_mode(srv, ref, &m));
  return m;
}

/* --- Configuration and limits --- */

/* The pool and the HTTP/2 concurrency are configurable within their bounds; a product port needs a request
 * handler; a failed start frees what it made. */
static FEMU_TEST_NOINLINE void test_server_infra_config_limits(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_config_t cfg;
  femu_server_t srv;

  /* Exercise the decision boundaries independently of socket and zlib failures. */
  CHECK(femu_pool_can_extend(false, 0, 1));
  CHECK(!femu_pool_can_extend(false, 1, 1));
  CHECK(!femu_pool_can_extend(true, 0, 1));
  CHECK(femu_pool_cursor(1, 2) == 1);
  CHECK(femu_pool_cursor(2, 2) == 0);
  CHECK(femu_pool_cursor(3, 2) == 0);
  CHECK(femu_listen_counted(true, false));
  CHECK(!femu_listen_counted(false, false));
  CHECK(!femu_listen_counted(true, true));
  CHECK(femu_asset_complete(true, 42, 42));
  CHECK(!femu_asset_complete(false, 42, 42));
  CHECK(!femu_asset_complete(true, 41, 42));
  CHECK(!femu_asset_complete(true, 43, 42));

  /* Defaults: the shared ports keep FEMU_SERVER_MAX_CONNS and FEMU_H2_MAX_CONCURRENT_STREAMS. */
  si_config(&cfg, NULL);
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.max_conns == FEMU_SERVER_MAX_CONNS && srv.shared_max_conns == FEMU_SERVER_MAX_CONNS);
  CHECK(srv.h2_max_streams == FEMU_H2_MAX_CONCURRENT_STREAMS);
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    CHECK(srv.product_listen_fd[i] == -1 && srv.bound_product_port[i] == 0U);
  }
  /* Untouched calloc slots own no descriptor, even when their fd field is zero. */
  CHECK(srv.conn_high_water == 0U && srv.active_h2_listen_count == 0U);
  for (size_t i = 0U; i < srv.max_conns; i++) CHECK(srv.conns[i].fd == 0 && !srv.conns[i].active);
  femu_server_destroy(&srv);
  CHECK(srv.conns == NULL && srv.max_conns == 0U);
  femu_server_destroy(&srv); /* twice is harmless */

  /* One product port: its quota is added to the pool. */
  memset(&g_si, 0, sizeof(g_si));
  si_config(&cfg, &ops);
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.max_conns == FEMU_SERVER_MAX_CONNS + FEMU_PRODUCT_DEFAULT_MAX_CONNS);
  CHECK(g_si.created == 1 && srv.product_ctx[0] == &g_si && srv.product_ops[0] == &ops);
  int lfd = srv.product_listen_fd[0];
  uint16_t port = srv.bound_product_port[0];
  CHECK(lfd >= 0 && port != 0U);
  /* The same fixed port cannot be opened twice: the second server says so before it makes a product context. */
  femu_server_t other;
  cfg.product_ports[0].port = port;
  CHECK(!femu_server_init(&other, &cfg));
  CHECK(other.bind_failure_reported && g_si.created == 1 && g_si.destroyed == 0);
  femu_server_destroy(&srv);
  CHECK(!srv.bind_failure_reported && g_si.destroyed == 1 && ms_fd_closed(lfd));

  /* Keep all peers connected until the CLI-sized pool has accepted them. */
  si_config(&cfg, NULL);
  cfg.max_conns = FEMU_CLI_MAX_CONNS;
  cfg.h2_max_concurrent_streams = FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT;
  CHECK(cfg.max_conns >= 1024U && cfg.h2_max_concurrent_streams >= 256U);
  CHECK(FEMU_FS_MAX_DECLARED_DATABASES >= 100U && FEMU_FIREBASE_JSON_MAX_DATABASES >= 101U);
  CHECK(FEMU_FS_MAX_COMPOSITE_INDEXES >= 1000U && FEMU_MAX_ACTIVE_TX >= 256U);
  CHECK(FEMU_FS_MAX_DATABASE_RULESETS >= 256U && FEMU_PRODUCT_DEFAULT_MAX_CONNS >= 256U);
  CHECK(FEMU_FN_MAX_HTTP_PROXIES >= 128U && FEMU_MAX_STORAGE_UPLOADS >= 256U);
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.shared_max_conns >= 1024U && srv.h2_max_streams >= 256U);
  int clients[48];
  for (size_t i = 0; i < 48U; i++) {
    clients[i] = m7_connect_loopback(srv.bound_firestore_port);
    CHECK(clients[i] >= 0);
    for (int j = 0; j < 10 && srv.conn_high_water <= i; j++) (void)femu_server_step(&srv, 5);
    CHECK(srv.conn_high_water == i + 1U && srv.conns[i].active);
  }
  for (size_t i = 0; i < 48U; i++) close(clients[i]);
  femu_server_destroy(&srv);

  /* A product without a quota of its own follows the configured count, up or down; one with a quota keeps it. */
  CHECK(FEMU_PRODUCT_DEFAULT_MAX_CONNS == FEMU_CLI_MAX_CONNS);
  static const size_t k_counts[][3] = {{0U, 0U, FEMU_PRODUCT_DEFAULT_MAX_CONNS}, {7U, 0U, 7U}, {2000U, 0U, 2000U}, {2000U, 5U, 5U}, {7U, 9U, 9U}};
  for (size_t i = 0U; i < sizeof(k_counts) / sizeof(k_counts[0]); i++) {
    femu_product_ops_t own = ops;
    own.max_conns = k_counts[i][1];
    si_config(&cfg, &own);
    cfg.max_conns = k_counts[i][0];
    CHECK(femu_server_init(&srv, &cfg));
    CHECK(srv.product_max_conns[0] == k_counts[i][2] && srv.product_max_conns[1] == 0U);
    CHECK(srv.max_conns == srv.shared_max_conns + k_counts[i][2]);
    femu_server_destroy(&srv);
  }

  /* Bounds, inclusive. */
  si_config(&cfg, NULL);
  cfg.max_active_tx = 16384U;
  cfg.max_conns = FEMU_SERVER_MAX_CONNS_LIMIT;
  cfg.h2_max_concurrent_streams = FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.services.max_active_tx == 16384U && !srv.services.txs && !srv.services.fs_db_rulesets);
  CHECK(srv.max_conns == FEMU_SERVER_MAX_CONNS_LIMIT && srv.h2_max_streams == FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT);
  femu_server_destroy(&srv);
  cfg.max_active_tx = 16385U;
  CHECK(!femu_server_init(&srv, &cfg));
  cfg.max_active_tx = 0U;
  cfg.max_conns = FEMU_SERVER_MAX_CONNS_LIMIT + 1U;
  CHECK(!femu_server_init(&srv, &cfg));
  cfg.max_conns = 3U;
  cfg.h2_max_concurrent_streams = FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT + 1U;
  CHECK(!femu_server_init(&srv, &cfg));
  cfg.h2_max_concurrent_streams = 0U;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.max_conns == 3U && srv.h2_max_streams == FEMU_H2_MAX_CONCURRENT_STREAMS);
  /* A stale stream in the very last slot must be ended, without visiting a fourth slot. */
  for (size_t i = 0; i < srv.max_conns; ++i) {
    clients[i] = m7_connect_loopback(srv.bound_firestore_port);
    for (int j = 0; j < 20 && srv.conn_high_water <= i; ++j) (void)femu_server_step(&srv, 5);
    CHECK(srv.conn_high_water == i + 1U);
  }
  srv.conns[2].rc_stream_active = true;
  srv.conns[2].rc_stream_gen = srv.remote_generation + 1U;
  femu_server_notify_rc_streams(&srv);
  CHECK(!srv.conns[2].rc_stream_active);
  for (size_t i = 0; i < srv.max_conns; ++i) close(clients[i]);
  femu_server_destroy(&srv);

  /* A product port without ops or without a request handler, or past a bound, is refused before anything starts. */
  memset(&g_si, 0, sizeof(g_si));
  si_config(&cfg, &ops);
  cfg.product_ports[0].ops = NULL;
  CHECK(!femu_server_init(&srv, &cfg));
  femu_product_ops_t bad = ops;
  bad.on_request = NULL;
  cfg.product_ports[0].ops = &bad;
  CHECK(!femu_server_init(&srv, &cfg));
  bad = ops;
  bad.max_conns = FEMU_SERVER_MAX_CONNS_LIMIT + 1U;
  CHECK(!femu_server_init(&srv, &cfg));
  bad.max_conns = FEMU_SERVER_MAX_CONNS_LIMIT;
  bad.h2_max_streams = FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT + 1U;
  CHECK(!femu_server_init(&srv, &cfg));
  CHECK(g_si.created == 0 && g_si.destroyed == 0);
  bad.h2_max_streams = FEMU_H2_MAX_CONCURRENT_STREAMS_LIMIT;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.max_conns == FEMU_SERVER_MAX_CONNS + FEMU_SERVER_MAX_CONNS_LIMIT);
  femu_server_destroy(&srv);
  /* A product without a context (no `create`) starts; one whose context cannot be made fails the start, and nothing
   * is destroyed for it. */
  memset(&g_si, 0, sizeof(g_si));
  bad = ops;
  bad.create = NULL;
  cfg.product_ports[0].ops = &bad;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.product_ctx[0] == NULL && srv.bound_product_port[0] != 0U);
  femu_server_destroy(&srv);
  CHECK(g_si.destroyed == 0);
  bad.create = si_create_fail;
  CHECK(!femu_server_init(&srv, &cfg));
  CHECK(g_si.created == 1 && g_si.destroyed == 0);
  /* Two product ports, the second in the last slot. */
  memset(&g_si, 0, sizeof(g_si));
  si_config(&cfg, &ops);
  cfg.product_ports[FEMU_SERVER_MAX_PRODUCT_PORTS - 1U] = cfg.product_ports[0];
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(g_si.created == 2 && srv.bound_product_port[FEMU_SERVER_MAX_PRODUCT_PORTS - 1U] != 0U);
  CHECK(srv.max_conns == FEMU_SERVER_MAX_CONNS + 2U * FEMU_PRODUCT_DEFAULT_MAX_CONNS);
  int fd = m7_connect_loopback(srv.bound_product_port[FEMU_SERVER_MAX_PRODUCT_PORTS - 1U]);
  static uint8_t buf[4096];
  bool closed = false;
  si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed && femu_product_port_conn_count(&srv, FEMU_SERVER_MAX_PRODUCT_PORTS - 1U) == 1U);
  CHECK(femu_product_port_conn_count(&srv, 0U) == 0U);
  /* Each turn ticks every product, the one in the last slot included. */
  int ticks = g_si.ticks;
  (void)femu_server_step(&srv, 1);
  CHECK(g_si.ticks == ticks + 2);
  femu_server_destroy(&srv);
  CHECK(g_si.destroyed == 2 && g_si.closes == 1);
  close(fd);
  CHECK(FEMU_PRODUCT_PORT_DATABASE_DEFAULT == 9000U && FEMU_PRODUCT_PORT_PUBSUB_DEFAULT == 8085U);
}

/* --- HTTP/1 on a product port --- */

static void si_control(femu_server_t *srv, const char *method, const char *path, const char *body,
                       const char *status, const char *expected) {
  char request[2048];
  static uint8_t response[65536];
  int len = snprintf(request, sizeof(request), "%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                     "Content-Length: %zu\r\n\r\n%s", method, path, strlen(body), body);
  CHECK(len > 0 && (size_t)len < sizeof(request));
  int fd = m7_connect_loopback(srv->bound_http_port);
  (void)si_ask(srv, fd, request, response, sizeof(response), NULL, NULL);
  close(fd);
  CHECK(strstr((const char *)response, status) != NULL);
  CHECK(strstr((const char *)response, expected) != NULL);
}

static const char *si_fault_request(femu_server_t *srv, const char *method, const char *json) {
  femu_http1_req_t req = {.method = femu_slice_from_cstr(method), .body = femu_slice_from_cstr(json),
                         .path_raw = femu_slice_from_cstr("/v1/sessions/default/faultPlan")};
  femu_server_route_reply_t reply = {0};
  femu_arena_reset_state(&srv->scratch_arena);
  CHECK(femu_control_sessions_route(srv, &req, true, (femu_i128_t){0}, &reply));
  CHECK(reply.status == 200);
  return (const char *)reply.body.ptr;
}

static const char *si_direct_control(femu_server_t *srv, const char *method, const char *path, const char *body,
                                     const char *expected) {
  femu_http1_req_t req = {.method = femu_slice_from_cstr(method), .body = femu_slice_from_cstr(body),
                         .path_raw = femu_slice_from_cstr(path)};
  femu_server_route_reply_t reply = {0};
  femu_arena_reset_state(&srv->scratch_arena);
  CHECK(femu_control_sessions_route(srv, &req, true, (femu_i128_t){0}, &reply));
  CHECK(reply.status == 200);
  CHECK(strstr((const char *)reply.body.ptr, expected));
  return (const char *)reply.body.ptr;
}

static void si_fault_snapshots(femu_server_t *srv) {
  char line[256], action[32];
  femu_btree_init(&srv->store);
  CHECK(femu_services_init(&srv->services, &srv->store));
  srv->services.fault_server = srv;
  srv->services.project_id = femu_slice_from_cstr(srv->project_id);
  srv->services.profile.auth_sessions = srv->sessions;
  si_direct_control(srv, "POST", "/v1/sessions", "{\"name\":\"other\",\"project\":\"demo-other\"}", "\"created\":true");
  const char *other = "/v1/sessions/other/faultPlan";
  const char *rules = "{\"rules\":[{\"match\":{\"operation\":\"functions.invoke\"},\"action\":{\"type\":\"crashRunner\"}}]}";
  femu_slice_t owner = femu_slice_from_cstr("demo-other");
  FILE *cases = fopen("verification/pict/faultsnap.tsv", "r");
  CHECK(cases && fgets(line, sizeof(line), cases));
  unsigned calls, restores;
  while (fgets(line, sizeof(line), cases)) {
    CHECK(sscanf(line, "%u %31s %u", &calls, action, &restores) == 3);
    if (calls) si_direct_control(srv, "PUT", other, rules, "\"installed\":true");
    for (unsigned i = 0; i < calls; i++)
      CHECK(femu_fault_decide(&srv->services, owner, "functions.invoke", "a", NULL).crash);
    const char *before = si_direct_control(srv, "GET", other, "", "\"fired\":[");
    char *saved = malloc(strlen(before) + 1);
    CHECK(saved);
    strcpy(saved, before);
    if (calls == 1) CHECK(femu_fault_snapshot_bytes(femu_fault_lookup(srv->sessions, owner)) == 595);
    si_direct_control(srv, "POST", "/v1/sessions/other/snapshots", "{\"name\":\"saved\"}", "\"faults\"");
    if (calls) CHECK(femu_fault_decide(&srv->services, owner, "functions.invoke", "b", NULL).crash);
    if (!strcmp(action, "delete")) si_direct_control(srv, "DELETE", other, "", "\"installed\":false");
    else si_direct_control(srv, "PUT", other, "{\"rules\":[]}", "\"installed\":true");
    for (unsigned i = 0; i < restores; i++) {
      si_direct_control(srv, "POST", "/v1/sessions/other/snapshots/saved:restore", "", "\"restored\":true");
      const char *body = si_direct_control(srv, "GET", other, "", "\"fired\":[");
      CHECK(!strcmp(body, saved));
      if (calls) {
        snprintf(line, sizeof(line), "\"droppedFired\":%u,\"counters\":{\"functions.invoke\":%u,\"functions.invoke|a\":%u}}",
                 calls > 1000 ? calls - 1000 : 0, calls, calls);
        CHECK(strstr(body, line) && strstr(body, "crashRunner"));
        CHECK(strstr(body, calls == 1 ? "\"occurrence\":1,\"functionOccurrence\":1" : "\"occurrence\":1001,\"functionOccurrence\":1001"));
        CHECK(femu_fault_decide(&srv->services, owner, "functions.invoke", "a", NULL).crash);
      } else CHECK(strstr(body, "\"plan\":null,"));
    }
    free(saved);
    si_direct_control(srv, "DELETE", "/v1/sessions/other/snapshots/saved", "", "\"retained\":0");
    si_direct_control(srv, "DELETE", other, "", "\"installed\":false");
  }
  fclose(cases);
  bool changed;
  CHECK(femu_btree_upsert(&srv->services.storage_store, femu_slice_from_cstr("obj/photos/cat"),
                          femu_slice_from_cstr("{\"size\":\"12\"}"), &changed) == FEMU_STORE_OK);
  CHECK(femu_btree_upsert(&srv->services.storage_store, femu_slice_from_cstr("ver/photos/cat"),
                          femu_slice_from_cstr("{\"size\":\"7\"}"), &changed) == FEMU_STORE_OK);
  femu_server_route_reply_t reply = {0};
  femu_control_resources(srv, &reply, femu_slice_from_cstr("default"), true);
  CHECK(reply.status == 200);
  const char *resources = (const char *)reply.body.ptr;
  CHECK(strstr(resources, "\"kind\":\"bucket\",\"id\":\"photos\",\"count\":1,\"bytes\":19,\"outstanding\":false"));
  CHECK(strstr(resources, "\"service\":\"remote_config\""));
  CHECK(strstr(resources, "\"id\":\"retained.bytes\",\"measure\":\"estimate\",\"unit\":\"bytes\",\"current\":364"));
  CHECK(strstr(resources, "\"id\":\"unacked.bytes\",\"measure\":\"logical\",\"unit\":\"bytes\",\"current\":0"));
  CHECK(strstr(resources, "\"service\":\"database\",\"gauges\":[{\"id\":\"namespaces\""));
  femu_control_resources(srv, &reply, femu_slice_from_cstr("other"), true);
  CHECK(reply.status == 200 && !strstr((const char *)reply.body.ptr, "photos"));
  femu_services_destroy(&srv->services);
  femu_btree_destroy(&srv->store);
}

static void test_server_infra_fault_engine(void) {
  CHECK(femu_fault_increment(UINT64_MAX - 1) == UINT64_MAX);
  CHECK(femu_fault_increment(UINT64_MAX) == UINT64_MAX);
  CHECK(femu_fault_increment(0) == 1);
  femu_server_t *srv = calloc(1, sizeof(*srv));
  CHECK(srv && femu_arena_init(&srv->scratch_arena, 65536));
  strcpy(srv->project_id, "demo-test");
  femu_services_t *svc = &srv->services;
  svc->fault_server = srv;
  femu_slice_t project = femu_slice_from_cstr(srv->project_id);
  svc->project_id = project;
  si_fault_request(srv, "PUT", "{\"rules\":[{\"match\":{\"function\":\"a\",\"eventType\":\"create\",\"nth\":2},"
                   "\"action\":{\"type\":\"duplicate\",\"count\":2}},{\"match\":{\"operation\":\"functions.deliver\","
                   "\"nth\":3},\"action\":{\"type\":\"duplicate\",\"count\":1}}]}");
  CHECK(femu_fault_decide(svc, project, "functions.deliver", "b", "create").copies == 0);
  CHECK(femu_fault_decide(svc, project, "functions.deliver", "a", "update").copies == 0);
  CHECK(femu_fault_decide(svc, project, "functions.deliver", "a", "create").copies == 3);
  const char *report = si_fault_request(srv, "GET", "");
  CHECK(strstr(report, "\"occurrence\":3,\"functionOccurrence\":2,\"function\":\"a\",\"action\":\"duplicate x2\""));
  CHECK(strstr(report, "\"functions.deliver|a\":2,\"functions.deliver|b\":1"));
  si_fault_request(srv, "PUT", "{\"rules\":[{\"match\":{\"operation\":\"storage.read\"},"
                   "\"action\":{\"type\":\"returnError\",\"code\":\"429\"}}]}");
  femu_http1_req_t read = {.method = femu_slice_from_cstr("GET"), .path_raw = femu_slice_from_cstr("/v0/b/demo-test.appspot.com/o/item")};
  femu_http_header_t headers[32];
  const char *reason, *ct;
  uint16_t status;
  size_t count;
  femu_slice_t body;
  CHECK(femu_test_storage_serve(svc, &read, project, (femu_i128_t){0}, &srv->scratch_arena, &status, &reason,
                                 &ct, headers, 32, &count, &body, true));
  CHECK(status == 429);
  for (unsigned i = 0; i < 1001; i++) {
    femu_fault_t result = femu_fault_decide(svc, project, "storage.read", NULL, NULL);
    CHECK(result.http == 429 && !result.drop);
  }
  report = si_fault_request(srv, "GET", "");
  CHECK(strstr(report, "\"fired\":[{\"operation\":\"storage.read\",\"occurrence\":3,"));
  CHECK(strstr(report, "\"droppedFired\":2,\"counters\":{\"storage.read\":1002}"));
  femu_vclock_init_frozen(&srv->clock, (femu_i128_t){0}, true);
  /* Exercise the interpreter directly: the control route caps each delay at 31622400. */
  femu_fault_plan_t *large = femu_fault_create("{\"rules\":["
                   "{\"match\":{\"operation\":\"firestore.commit\"},\"action\":{\"type\":\"delay\",\"seconds\":9223372036854775807}},"
                   "{\"match\":{\"operation\":\"firestore.commit\"},\"action\":{\"type\":\"delay\",\"seconds\":9223372036854775807}},"
                   "{\"match\":{\"operation\":\"firestore.commit\"},\"action\":{\"type\":\"delay\",\"seconds\":5}}]}");
  CHECK(large != NULL);
  femu_fault_replace(srv->sessions, femu_slice_from_cstr("default"), large);
  femu_fault_t overflow = femu_fault_decide(svc, project, "firestore.commit", NULL, NULL);
  CHECK(overflow.delay == UINT64_MAX && !overflow.delayed_commit);
  CHECK(femu_i128_cmp(femu_vclock_sample(&srv->clock, (femu_i128_t){0}), (femu_i128_t){0}) == 0);
  si_fault_request(srv, "PUT", "{\"rules\":["
                   "{\"match\":{\"operation\":\"firestore.commit\"},\"action\":{\"type\":\"delay\",\"seconds\":3}},"
                   "{\"match\":{\"operation\":\"firestore.commit\"},\"action\":{\"type\":\"transactionConflict\"}},"
                   "{\"match\":{\"operation\":\"storage.upload\"},\"action\":{\"type\":\"transactionConflict\"}},"
                   "{\"match\":{\"operation\":\"functions.invoke\",\"nth\":1},\"action\":{\"type\":\"deadLetter\"}},"
                   "{\"match\":{\"operation\":\"functions.invoke\",\"nth\":2},\"action\":{\"type\":\"crashRunner\"}},"
                   "{\"match\":{\"operation\":\"firestore.beginTransaction\"},\"action\":{\"type\":\"dropConnection\"}}]}");
  femu_fault_t conflict = femu_fault_decide(svc, project, "firestore.commit", NULL, NULL);
  CHECK(conflict.http == 409 && conflict.grpc == 10 && conflict.delay == 3);
  CHECK(femu_i128_cmp(femu_vclock_sample(&srv->clock, (femu_i128_t){0}), femu_i128_from_sec_nanos(3, 0)) == 0);
  CHECK(femu_fault_decide(svc, project, "storage.upload", NULL, NULL).http == 412);
  CHECK(femu_fault_decide(svc, project, "functions.invoke", "a", "create").dead_letter);
  CHECK(femu_fault_decide(svc, project, "functions.invoke", "a", NULL).crash);
  CHECK(femu_fault_decide(svc, project, "firestore.beginTransaction", NULL, NULL).drop);
  CHECK(strstr(si_fault_request(srv, "GET", ""), "\"action\":\"delay 3s\""));
  si_fault_request(srv, "DELETE", "");
  CHECK(!femu_fault_decide(svc, project, "storage.read", NULL, NULL).http);
  CHECK(strstr(si_fault_request(srv, "GET", ""), "\"plan\":null,\"fired\":[],\"droppedFired\":0,\"counters\":{}"));
  si_fault_snapshots(srv);
  femu_sessions_destroy(srv->sessions);
  femu_arena_destroy(&srv->scratch_arena);
  free(srv);
}

static void si_control_diagnostics(femu_server_t *srv) {
  const char *plan = "/v1/sessions/default/faultPlan";
  si_control(srv, "GET", "/v1/limits", "", "200 OK", "AUTH-LIMIT-CUSTOM-CLAIMS-BYTES");
  si_control(srv, "POST", "/v1/projects/demo-test/topics/jobs:publish", "{}", "404 Not Found", "no functions runtime");
  si_control(srv, "GET", plan, "", "200 OK", "\"plan\":null");
  si_control(srv, "PUT", plan, "{\"rules\":[{\"match\":{\"operation\":\"firestore.read\"},\"action\":{\"type\":\"returnError\",\"code\":\"BOGUS\"}}]}", "400 Bad Request", "UNAVAILABLE");
  si_control(srv, "PUT", plan, "{\"rules\":[{\"match\":{\"operation\":\"firestore.read\",\"path\":\"/x\"},\"action\":{\"type\":\"timeout\"}}]}", "400 Bad Request", "eventType");
  si_control(srv, "PUT", plan, "{\"rules\":[{\"match\":{\"operation\":\"functions.deliver\"},\"action\":{\"type\":\"crashRunner\"}}]}", "400 Bad Request", "functions.invoke");
  FILE *cases = fopen("verification/pict/wave3fault.tsv", "r");
  char line[256], op[32], action[32];
  unsigned nth;
  CHECK(cases != NULL && fgets(line, sizeof(line), cases) != NULL);
  while (fgets(line, sizeof(line), cases)) {
    CHECK(sscanf(line, "%31s %u %31s", op, &nth, action) == 3);
    snprintf(line, sizeof(line), "{\"rules\":[{\"match\":{\"operation\":\"firestore.%s\",\"nth\":%u},"
             "\"action\":{\"type\":\"%s\",\"code\":\"UNAVAILABLE\"}}]}", op, nth, action);
    si_control(srv, "PUT", plan, line, "200 OK", "\"installed\":true");
    for (unsigned i = 1; i <= nth; i++) {
      bool read = strcmp(op, "read") == 0;
      snprintf(line, sizeof(line), "%s /v1/projects/demo-test/databases/(default)/documents%s HTTP/1.1\r\n"
               "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\nContent-Length: %u\r\n\r\n%s",
               read ? "GET" : "POST", read ? "/items/absent" : ":commit", read ? 0U : 13U, read ? "" : "{\"writes\":[]}");
      static uint8_t response[8192];
      int fd = m7_connect_loopback(srv->bound_firestore_port);
      (void)si_ask(srv, fd, line, response, sizeof(response), NULL, NULL);
      close(fd);
      CHECK((strstr((char *)response, "fault plan:") != NULL) == (i == nth));
      if (i == nth) CHECK(strstr((char *)response, strcmp(action, "timeout") == 0 ? "504 " : "503 ") != NULL);
    }
    snprintf(line, sizeof(line), "\"counters\":{\"firestore.%s\":%u}", op, nth);
    si_control(srv, "GET", plan, "", "200 OK", line);
    snprintf(line, sizeof(line), "\"fired\":[{\"operation\":\"firestore.%s\",\"occurrence\":%u", op, nth);
    si_control(srv, "GET", plan, "", "200 OK", line);
  }
  fclose(cases);
  si_control(srv, "POST", "/v1/sessions/default/snapshots", "{\"name\":\"faults\"}", "200 OK", "\"name\":\"faults\"");
  si_control(srv, "DELETE", plan, "", "200 OK", "\"installed\":false");
  si_control(srv, "POST", "/v1/sessions/default/snapshots/faults:restore", "{}", "200 OK", "\"restored\":true");
  si_control(srv, "DELETE", "/v1/sessions/default/snapshots/faults", "", "200 OK", "\"deleted\":true");
  si_control(srv, "GET", plan, "", "200 OK", line);
  si_control(srv, "DELETE", plan, "", "200 OK", "\"installed\":false");
  si_control(srv, "PUT", plan, "{\"rules\":[{}]}", "400 Bad Request", "match is required");
  si_control(srv, "PUT", plan, "{\"rules\":[{\"match\":{\"operation\":\"firestore.read\"},"
             "\"action\":{\"type\":\"transactionConflict\"}}]}", "400 Bad Request", "does not apply");
  si_control(srv, "POST", "/v1/sessions", "{\"name\":\"other\",\"project\":\"demo-other\"}", "200 OK", "\"created\":true");
  si_control(srv, "GET", "/v1/sessions/other/faultPlan", "", "200 OK", "\"plan\":null");
  si_control(srv, "PUT", "/v1/sessions/other/faultPlan", "{\"rules\":[]}", "200 OK", "\"installed\":true");
  si_control(srv, "GET", "/v1/sessions/other/faultPlan", "", "200 OK", "\"rules\":[]");
  si_control(srv, "DELETE", "/v1/sessions/other/faultPlan", "", "200 OK", "\"installed\":false");
  si_control(srv, "GET", "/v1/sessions/other/faultPlan", "", "200 OK", "\"plan\":null");
  si_control(srv, "GET", "/v1/sessions/unknown/faultPlan", "", "404 Not Found", "no session");
  si_control(srv, "GET", "/v1/sessions/default/resources", "", "200 OK", "\"rootBudget\":64");
  si_control(srv, "POST", "/v1/sessions/default/resources:assertQuiescent", "{\"allow\":1}", "400 Bad Request", "allow must");
  const char *quiet = "/v1/sessions/default/resources:assertQuiescent";
  si_control(srv, "GET", "/v1/sessions/default/resources", "", "200 OK", "\"complete\":true");
  si_control(srv, "POST", quiet, "{}", "200 OK", "\"quiescent\":true");
  char tx_request[512];
  static uint8_t tx_reply[2048];
  const char *tx_body = "{}";
  for (unsigned step = 0; step < 2; step++) {
    snprintf(tx_request, sizeof(tx_request), "POST /v1/projects/demo-test/databases/(default)/documents:%s HTTP/1.1\r\n"
             "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n%s",
             step ? "rollback" : "beginTransaction", strlen(tx_body), tx_body);
    int fd = m7_connect_loopback(srv->bound_firestore_port);
    (void)si_ask(srv, fd, tx_request, tx_reply, sizeof(tx_reply), NULL, NULL);
    close(fd);
    CHECK(strstr((char *)tx_reply, "200 OK"));
    if (!step) {
      tx_body = strstr((char *)tx_reply, "{\"transaction\":");
      CHECK(tx_body != NULL);
      si_control(srv, "POST", quiet, "{}", "409 Conflict", "\"kind\":\"transactions\"");
      si_control(srv, "POST", quiet, "{\"allow\":[{\"service\":\"firestore\",\"kind\":\"transactions\","
                 "\"id\":\"demo-test/(default)\",\"reason\":\"rollback pending\"}]}", "200 OK", "\"allowed\":1");
    }
  }
  si_control(srv, "POST", quiet, "{}", "200 OK", "\"allowed\":0");
  CHECK(!srv->services.uploads && !srv->services.upload_capacity);
  srv->services.uploads = calloc(1U, sizeof(*srv->services.uploads));
  CHECK(srv->services.uploads != NULL);
  srv->services.upload_capacity = 1U;
  femu_storage_upload_t *upload = &srv->services.uploads[0];
  CHECK(upload->state == FEMU_ST_UPLOAD_FREE);
  upload->state = FEMU_ST_UPLOAD_ACTIVE;
  memcpy(upload->upload_id, "test", 5);
  upload->upload_id_len = 4;
  upload->received = 37;
  si_control(srv, "GET", "/v1/sessions/default/resources", "", "200 OK",
             "\"kind\":\"upload\",\"id\":\"n4bQgYhMfWWaL-qg\",\"count\":1,\"bytes\":37");
  si_control(srv, "GET", "/v1/sessions/default/resources", "", "200 OK", "\"service\":\"remote_config\"");
  const char *allow = "{\"allow\":[{\"service\":\"storage\",\"kind\":\"upload\",\"id\":\"n4bQgYhMfWWaL-qg\",\"reason\":\"test\"}]}";
  si_control(srv, "POST", quiet, "{}", "409 Conflict", "\"id\":\"n4bQgYhMfWWaL-qg\"");
  si_control(srv, "POST", quiet, allow, "200 OK", "\"allowed\":1");
  memset(upload, 0, sizeof(*upload));
  si_control(srv, "POST", quiet, allow, "409 Conflict", "\"staleAllowances\":[{");
#define TEXT_BASE "/v1/sessions/default/firestore/text-indexes"
#define TEXT_DEF "{\"index\":{\"name\":\"projects/demo-test/databases/(default)/collectionGroups/books/indexes/title\",\"fields\":[{\"fieldPath\":\"title\",\"searchConfig\":{\"textSpec\":{\"indexSpecs\":[{}]}}}]}}"
  srv->services.profile.firestore_enterprise = false;
  si_control(srv, "GET", TEXT_BASE, "", "400 Bad Request", "FAILED_PRECONDITION");
  srv->services.profile.firestore_enterprise = true;
  si_control(srv, "POST", TEXT_BASE, "{}", "400 Bad Request", "INVALID_ARGUMENT");
  si_control(srv, "POST", TEXT_BASE ":load", "{\"indexes\":[" TEXT_DEF ",{}]}", "400 Bad Request", "INVALID_ARGUMENT");
  si_control(srv, "GET", TEXT_BASE, "", "200 OK", "\"indexes\":[]");
  si_control(srv, "POST", TEXT_BASE, TEXT_DEF, "200 OK", "\"id\":\"title\"");
  si_control(srv, "POST", TEXT_BASE, TEXT_DEF, "400 Bad Request", "INVALID_ARGUMENT");
  si_control(srv, "GET", TEXT_BASE, "", "200 OK", "\"collectionGroup\":\"books\"");
  si_control(srv, "GET", TEXT_BASE "/title", "", "200 OK", "\"state\":\"READY\"");
  si_control(srv, "GET", "/v1/sessions/other/firestore/text-indexes", "", "200 OK", "\"indexes\":[]");
  si_control(srv, "POST", "/v1/sessions/other/firestore/text-indexes", TEXT_DEF, "400 Bad Request", "does not own");
  si_control(srv, "POST", TEXT_BASE "/title:repair", "{}", "409 Conflict", "FAILED_PRECONDITION");
  si_control(srv, "POST", TEXT_BASE "/title:failBuild", "{\"generation\":2}", "409 Conflict", "ABORTED");
  si_control(srv, "POST", TEXT_BASE "/title:failBuild", "{\"reason\":\"\"}", "400 Bad Request", "INVALID_ARGUMENT");
  si_control(srv, "POST", TEXT_BASE "/title:failBuild", "{\"generation\":1,\"reason\":\"test\"}", "200 OK", "NEEDS_REPAIR");
  si_control(srv, "GET", TEXT_BASE "/title", "", "200 OK", "\"failure\":\"test\"");
  si_control(srv, "POST", TEXT_BASE "/title:failBuild", "{}", "409 Conflict", "FAILED_PRECONDITION");
  si_control(srv, "POST", TEXT_BASE "/title:repair", "{}", "200 OK", "CREATING");
  si_control(srv, "POST", TEXT_BASE "/title:advanceBackfill", "{\"batchSize\":0}", "400 Bad Request", "INVALID_ARGUMENT");
  si_control(srv, "POST", TEXT_BASE "/title:advanceBackfill", "{\"batchSize\":10001}", "400 Bad Request", "INVALID_ARGUMENT");
  si_control(srv, "POST", TEXT_BASE "/title:advanceBackfill", "{\"generation\":1}", "409 Conflict", "ABORTED");
  /* Only the final collection counts. Freeze the first batch's source until completion. */
  const char *keys[] = {"books/a", "shelves/one/books/b", "books/a/pages/c"};
  femu_slice_t names[3];
  bool changed_text;
  char paths[3][128];
  for (size_t i = 0; i < 3U; ++i) {
    snprintf(paths[i], sizeof(paths[i]), "projects/demo-test/databases/(default)/documents/%s", keys[i]);
    names[i] = femu_slice_from_cstr(paths[i]);
    CHECK(femu_btree_upsert(srv->services.firestore_store, names[i], femu_slice_from_cstr("{}"), &changed_text) == FEMU_STORE_OK && changed_text);
  }
  si_control(srv, "POST", TEXT_BASE "/title:advanceBackfill", "{\"generation\":2,\"batchSize\":1}", "200 OK",
             "\"processedDocuments\":1,\"indexedDocuments\":1,\"totalDocuments\":2");
  CHECK(femu_btree_remove(srv->services.firestore_store, names[1], &changed_text) == FEMU_STORE_OK && changed_text);
  si_control(srv, "POST", TEXT_BASE "/title:advanceBackfill", "{\"batchSize\":10000}", "200 OK",
             "\"processedDocuments\":2,\"indexedDocuments\":2,\"totalDocuments\":2");
  si_control(srv, "POST", TEXT_BASE "/title:completeBackfill", "{}", "200 OK", "\"indexedDocuments\":1,\"totalDocuments\":1");
  si_control(srv, "GET", TEXT_BASE "/title", "", "200 OK", "\"state\":\"READY\"");
  CHECK(femu_btree_remove(srv->services.firestore_store, names[0], &changed_text) == FEMU_STORE_OK && changed_text);
  CHECK(femu_btree_remove(srv->services.firestore_store, names[2], &changed_text) == FEMU_STORE_OK && changed_text);
  si_control(srv, "DELETE", TEXT_BASE "/title", "", "200 OK", "\"deleted\":true");
  si_control(srv, "GET", TEXT_BASE "/title", "", "404 Not Found", "NOT_FOUND");
  si_control(srv, "POST", TEXT_BASE ":load", "{\"indexes\":[" TEXT_DEF "]}", "200 OK", "\"total\":1");
  si_control(srv, "GET", TEXT_BASE "/title", "", "200 OK", "\"generation\":3");
  si_control(srv, "DELETE", TEXT_BASE "/title", "{\"database\":\"other\"}", "404 Not Found", "NOT_FOUND");
  si_control(srv, "DELETE", TEXT_BASE "/title", "", "200 OK", "\"deleted\":true");
  srv->services.profile.firestore_enterprise = false;
#undef TEXT_DEF
#undef TEXT_BASE
  si_control(srv, "GET", "/v1/firestore/missingIndexes", "", "409 Conflict", "strict profile");
  femu_profile_set(&srv->services.profile, FEMU_PROFILE_STRICT);
  si_control(srv, "GET", "/v1/sessions/default/firestore/missingIndexes", "", "200 OK", "\"indexesJson\":{}");
  static const char query[] =
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"a\"},"
      "\"direction\":\"ASCENDING\"},{\"field\":{\"fieldPath\":\"b\"},\"direction\":\"DESCENDING\"}]}}";
  char request[1024];
  static uint8_t response[8192];
  snprintf(request, sizeof(request), "POST /v1/projects/demo-test/databases/(default)/documents:runQuery HTTP/1.1\r\n"
           "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n%s", strlen(query), query);
  for (unsigned i = 0U; i < 2U; i++) {
    int fd = m7_connect_loopback(srv->bound_firestore_port);
    (void)si_ask(srv, fd, request, response, sizeof(response), NULL, NULL);
    close(fd);
    CHECK(strstr((const char *)response, "FAILED_PRECONDITION") != NULL);
  }
  si_control(srv, "GET", "/v1/firestore/missingIndexes", "", "200 OK", "\"collectionGroup\":\"items\"");
  si_control(srv, "DELETE", "/v1/sessions/default/firestore/missingIndexes", "", "200 OK", "\"cleared\":1");
  femu_profile_set(&srv->services.profile, FEMU_PROFILE_EMULATOR);
  si_control(srv, "DELETE", "/v1/firestore/missingIndexes", "", "200 OK", "\"cleared\":0");
  si_control(srv, "DELETE", "/v1/sessions/default/firestore/missingIndexes", "", "200 OK", "\"cleared\":0");
  /* Auth widget routes must be reachable on the control/Auth port and leak-free across repeated requests. */
  for (unsigned i = 0U; i < 3U; i++) {
    si_control(srv, "GET", "/emulator/auth/iframe", "", "200 OK", "<!DOCTYPE html>");
    si_control(srv, "GET", "/emulator/auth/handler?apiKey=fake&providerId=google.com", "", "200 OK", "<!DOCTYPE html>");
  }
  /* Remote Config `:streamFetchInvalidations` holds open and delivers multiple publishes on the same socket. */
  {
    int sfd = m7_connect_loopback(srv->bound_http_port);
    const char *sreq =
        "POST /v1/projects/demo-test/namespaces/firebase:streamFetchInvalidations HTTP/1.1\r\n"
        "Host: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    static uint8_t sbuf[4096];
    bool sclosed = false;
    size_t sn = si_ask(srv, sfd, sreq, sbuf, sizeof(sbuf), "Transfer-Encoding: chunked\r\n", &sclosed);
    CHECK(!sclosed && strstr((const char *)sbuf, "HTTP/1.1 200 OK\r\n") != NULL);
    (void)sn;
    for (unsigned v = 1U; v <= 2U; v++) {
      char pbody[128], preq[512];
      static uint8_t presp[4096];
      snprintf(pbody, sizeof(pbody), "{\"parameters\":{\"a\":{\"defaultValue\":{\"value\":\"%u\"}}}}", v);
      snprintf(preq, sizeof(preq),
               "PUT /v1/projects/demo-test/remoteConfig HTTP/1.1\r\nHost: localhost\r\n"
               "Authorization: Bearer %s\r\nIf-Match: *\r\nContent-Type: application/json\r\nConnection: close\r\n"
               "Content-Length: %zu\r\n\r\n%s", srv->control_token, strlen(pbody), pbody);
      int pfd = m7_connect_loopback(srv->bound_http_port);
      (void)si_ask(srv, pfd, preq, presp, sizeof(presp), NULL, NULL);
      close(pfd);
      CHECK(strstr((const char *)presp, "200 OK") != NULL);
      char expect[64];
      snprintf(expect, sizeof(expect), "\"latestTemplateVersionNumber\": \"%u\"", v);
      size_t got = si_ask(srv, sfd, "", sbuf, sizeof(sbuf), expect, &sclosed);
      CHECK(!sclosed && got > 0U && strstr((const char *)sbuf, v == 1U ? "[{" : ",\r\n{") != NULL);
    }
    /* Resetting the emulator must terminate existing RC streams so version numbers never stall. */
    si_control(srv, "POST", "/reset", "", "200 OK", "");
    (void)si_ask(srv, sfd, "", sbuf, sizeof(sbuf), "0\r\n\r\n", &sclosed);
    CHECK(strstr((const char *)sbuf, "0\r\n\r\n") != NULL);
    close(sfd);
  }
}

/* Whole answers, pipelining, bodies (`Content-Length` and chunked), `100 Continue`, a declined route, and answers a
 * handler did not keep to. */
static FEMU_TEST_NOINLINE void test_server_infra_product_http1(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  si_control_diagnostics(&srv);
  static uint8_t buf[65536];
  bool closed = false;

  int fd = si_connect(&srv);
  size_t n = si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed && strstr((const char *)buf, "HTTP/1.1 200 OK\r\n") == (const char *)buf);
  CHECK(strstr((const char *)buf, "Content-Type: text/plain") != NULL);
  CHECK(g_si.requests == 1 && si_mode(&srv, g_si.last) == FEMU_PRODUCT_CONN_HTTP1);
  CHECK(femu_product_port_conn_count(&srv, 0U) == 1U);
  /* Outside a handler there is no request to answer. */
  CHECK(!femu_product_reply(&srv, g_si.last, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("x"), true));
  CHECK(!femu_product_hold(&srv, g_si.last, 0U));
  CHECK(!femu_product_stream_begin(&srv, g_si.last, 200U, "OK", NULL, NULL, 0U));
  CHECK(!femu_product_stream_chunk(&srv, g_si.last, femu_slice_from_cstr("x")));
  CHECK(!femu_product_sse_event(&srv, g_si.last, NULL, femu_slice_from_cstr("x")));
  CHECK(!femu_product_stream_end(&srv, g_si.last));
  CHECK(!femu_product_ws_send(&srv, g_si.last, FEMU_WS_OP_TEXT, femu_slice_from_cstr("x")));
  CHECK(!femu_product_ws_close(&srv, g_si.last, 1000U));
  /* A reference to another slot, or to a generation not issued, is stale. */
  femu_conn_ref_t forged = g_si.last;
  forged.gen++;
  CHECK(!femu_product_close(&srv, forged) && femu_product_conn_user(&srv, forged) == NULL);
  forged = g_si.last;
  forged.index = (uint32_t)srv.max_conns;
  CHECK(!femu_product_close(&srv, forged));
  forged.index = 0U;
  forged.gen = 0U;
  CHECK(!femu_product_close(&srv, forged));

  /* Pipelined: three requests in one write are answered in order; a body by length, then chunked. */
  static const char pipelined[] =
      "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n"
      "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhello"
      "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
  n = si_ask(&srv, fd, pipelined, buf, sizeof(buf), "\r\n\r\nabcde", &closed);
  CHECK(!closed && si_count(buf, n, "HTTP/1.1 ") == 3U);
  const char *a = strstr((const char *)buf, "\r\n\r\nok");
  const char *b = strstr((const char *)buf, "\r\n\r\nhello");
  const char *c = strstr((const char *)buf, "\r\n\r\nabcde");
  CHECK(a != NULL && b != NULL && c != NULL && a < b && b < c);
  CHECK(strstr((const char *)buf, "HTTP/1.1 201 Created\r\n") != NULL && strstr((const char *)buf, "X-Echo: 1\r\n") != NULL);
  CHECK(g_si.requests == 4);

  /* `Expect: 100-continue` gets its interim answer before the body is sent, once. */
  n = si_ask(&srv, fd, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n", buf,
             sizeof(buf), "100 Continue\r\n\r\n", &closed);
  CHECK(strncmp((const char *)buf, "HTTP/1.1 100 Continue\r\n\r\n", 25U) == 0 && n == 25U);
  m7_send_all(&srv, fd, "x", 1U);
  CHECK(si_quiet(&srv, fd, 20, &closed) == 0U);
  n = si_ask(&srv, fd, "yz", buf, sizeof(buf), "\r\n\r\nxyz", &closed);
  CHECK(strstr((const char *)buf, "201 Created") != NULL && si_count(buf, n, "100 Continue") == 0U);

  /* A route the product does not serve is 404; a handler's refused attempts leave the request to answer properly. */
  n = si_ask(&srv, fd, "GET /decline HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nNot Found", &closed);
  CHECK(strstr((const char *)buf, "HTTP/1.1 404 Not Found\r\n") != NULL && !closed);
  n = si_ask(&srv, fd, "GET /twice HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\n1", &closed);
  CHECK(!g_si.second_reply_ok && si_count(buf, n, "HTTP/1.1") == 1U);
  n = si_ask(&srv, fd, "GET /bad-header HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nno", &closed);
  CHECK(!g_si.bad_header_ok && !g_si.bad_reason_ok);
  CHECK(strstr((const char *)buf, "HTTP/1.1 500 Internal Server Error\r\n") == (const char *)buf);
  CHECK(strstr((const char *)buf, "X-B") == NULL && strstr((const char *)buf, "X-C") == NULL &&
        strstr((const char *)buf, "X-D") == NULL);

  /* The per-connection pointer reaches `on_close`, after which the reference is stale. */
  n = si_ask(&srv, fd, "GET /user HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nu", &closed);
  femu_conn_ref_t user_ref = g_si.last;
  CHECK(femu_product_conn_user(&srv, user_ref) != NULL && *femu_product_conn_user(&srv, user_ref) == &g_si.user_marker);
  /* `Connection: close`: answered, then closed. */
  n = si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", buf, sizeof(buf), NULL,
             &closed);
  CHECK(closed && strstr((const char *)buf, "Connection: close") != NULL && strstr((const char *)buf, "\r\n\r\nok") != NULL);
  CHECK(g_si.closes == 1 && g_si.closed_user == &g_si.user_marker && g_si.close_ref_stale);
  CHECK(g_si.closed_ref.index == user_ref.index && g_si.closed_ref.gen == user_ref.gen);
  CHECK(femu_product_conn_user(&srv, user_ref) == NULL && femu_product_conn_pending_bytes(&srv, user_ref) == 0U);
  close(fd);

  /* A handler that answered `close`, and HTTP/1.0: closed after the answer. */
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "GET /close HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), NULL, &closed);
  CHECK(closed && strstr((const char *)buf, "\r\n\r\nbye") != NULL);
  close(fd);
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "GET /reply HTTP/1.0\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), NULL, &closed);
  CHECK(closed && strstr((const char *)buf, "\r\n\r\nok") != NULL);
  close(fd);
  /* A request still unanswered when the client half-closes is answered, then the connection ends. */
  fd = si_connect(&srv);
  m7_send_all(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", 40U);
  shutdown(fd, SHUT_WR);
  n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, NULL, &closed);
  CHECK(closed && strstr((const char *)buf, "\r\n\r\nok") != NULL);
  close(fd);

  /* A handler that said it answered and did not: the connection is closed, unanswered. Likewise a false hold. */
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "GET /lie HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), NULL, &closed);
  CHECK(closed && n == 0U);
  close(fd);
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "GET /lie-held HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), NULL, &closed);
  CHECK(closed && n == 0U);
  close(fd);

  /* Not HTTP at all: closed without an answer (as the shared ports do with a preface that is neither). */
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03 tls hello", buf, sizeof(buf), NULL, &closed);
  CHECK(closed && n == 0U);
  close(fd);
  /* A malformed request line: 400, closed. */
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "GET\r\n\r\n", buf, sizeof(buf), NULL, &closed);
  CHECK(closed && strstr((const char *)buf, "HTTP/1.1 400 Bad Request") != NULL);
  close(fd);
  for (int i = 0; i < 5; i++) (void)femu_server_step(&srv, 1);
  CHECK(femu_product_port_conn_count(&srv, 0U) == 0U);

  /* The shared ports are untouched by the product port. */
  fd = m7_connect_loopback(srv.bound_firestore_port);
  n = si_ask(&srv, fd, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "firestore", &closed);
  CHECK(strstr((const char *)buf, "200 OK") != NULL);
  close(fd);
  int before = g_si.destroyed;
  femu_server_destroy(&srv);
  CHECK(g_si.destroyed == before + 1);
}

/* The guards run before the product sees a request (reference `server.rs` `answer`): Host against DNS rebinding, a
 * foreign Origin (WebSocket upgrades included), the body limit, control bytes, smuggling and oversized heads. */
static FEMU_TEST_NOINLINE void test_server_infra_product_guards(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  ops.max_body_bytes = 16U;
  femu_server_t srv;
  si_start(&srv, &ops);
  static uint8_t buf[65536];
  bool closed = false;

  int fd = si_connect(&srv);
  size_t n = si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: evil.example\r\n\r\n", buf, sizeof(buf), NULL, &closed);
  CHECK(closed && strstr((const char *)buf, "HTTP/1.1 403 Forbidden") != NULL &&
        strstr((const char *)buf, "fireemu does not answer Host \\\"evil.example\\\"") != NULL &&
        strstr((const char *)buf, "application/json") != NULL);
  close(fd);
  CHECK(g_si.requests == 0);

  /* A foreign Origin: 403 `forbidden origin`, the connection kept for the next request. Loopback origins pass. */
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\n\r\n", buf, sizeof(buf),
             "forbidden origin", &closed);
  CHECK(!closed && strstr((const char *)buf, "HTTP/1.1 403 Forbidden") != NULL && g_si.requests == 0);
  n = si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:3000\r\n\r\n", buf,
             sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed && g_si.requests == 1);
  n = si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\nORIGIN: http://127.0.0.1\r\n\r\n", buf, sizeof(buf),
             "\r\n\r\nok", &closed);
  CHECK(!closed && g_si.requests == 2);
  /* Two Origin headers, even both loopback, are refused. A header merely starting with `origin` is not one. */
  n = si_ask(&srv, fd,
             "GET /reply HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\norigin: http://localhost\r\n\r\n", buf,
             sizeof(buf), "forbidden origin", &closed);
  CHECK(!closed && g_si.requests == 2);
  n = si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\nOrigins: https://evil.example\r\nOrigiN: http://[::1]\r\n\r\n",
             buf, sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed && g_si.requests == 3);
  /* The refusal comes before the body is read: a body still missing closes the connection after the 403. */
  n = si_ask(&srv, fd,
             "POST /echo HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 10\r\n\r\n", buf,
             sizeof(buf), NULL, &closed);
  CHECK(closed && strstr((const char *)buf, "forbidden origin") != NULL && g_si.requests == 3);
  close(fd);

  /* A WebSocket upgrade from a foreign page never reaches the product. */
  fd = si_connect(&srv);
  n = si_ask(&srv, fd,
             "GET /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: https://evil.example\r\n\r\n",
             buf, sizeof(buf), "forbidden origin", &closed);
  CHECK(strstr((const char *)buf, "101") == NULL && g_si.requests == 3);
  close(fd);

  /* The body limit, inclusive. */
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 16\r\n\r\n0123456789abcdef", buf,
             sizeof(buf), "\r\n\r\n0123456789abcdef", &closed);
  CHECK(!closed && strstr((const char *)buf, "201 Created") != NULL);
  n = si_ask(&srv, fd, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 17\r\n\r\n", buf, sizeof(buf), NULL,
             &closed);
  CHECK(closed && strstr((const char *)buf, "HTTP/1.1 413 Payload Too Large") != NULL);
  close(fd);
  CHECK(g_si.requests == 4);

  /* NUL and other control bytes, and request smuggling, are refused. */
  static const char *const bad[] = {
      "GET /reply HTTP/1.1\r\nHost: localhost\r\nX-A: a\001b\r\n\r\n",
      "GET /re\x01ply HTTP/1.1\r\nHost: localhost\r\n\r\n",
      "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
      "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
  };
  for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    fd = si_connect(&srv);
    n = si_ask(&srv, fd, bad[i], buf, sizeof(buf), NULL, &closed);
    CHECK(closed && strstr((const char *)buf, "HTTP/1.1 400 Bad Request") != NULL);
    close(fd);
  }
  fd = si_connect(&srv);
  static const char nul_req[] = "GET /reply HTTP/1.1\r\nHost: localhost\r\nX-A: a\0b\r\n\r\n";
  m7_send_all(&srv, fd, nul_req, sizeof(nul_req) - 1U);
  n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, NULL, &closed);
  CHECK(closed && strstr((const char *)buf, "400 Bad Request") != NULL);
  close(fd);

  /* A head that never ends is refused once it passes the header limit (not buffered without bound). */
  fd = si_connect(&srv);
  static char longhead[40000];
  memset(longhead, 'a', sizeof(longhead));
  memcpy(longhead, "GET /reply HTTP/1.1\r\nHost: localhost\r\nX-Long: ", 47U);
  size_t sent = 0U;
  for (int spin = 0; spin < 4000 && sent < sizeof(longhead); spin++) {
    (void)femu_server_step(&srv, 1);
    ssize_t w = write(fd, longhead + sent, sizeof(longhead) - sent);
    if (w > 0) sent += (size_t)w;
    if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
  }
  n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, NULL, &closed);
  CHECK(closed && strncmp((const char *)buf, "HTTP/1.1 4", 10U) == 0 && n > 0U);
  close(fd);
  CHECK(g_si.requests == 4);
  femu_server_destroy(&srv);
}

/* --- WebSocket on a product port --- */

#define SI_WS_UPGRADE                                                                                         \
  "GET /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"                     \
  "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"

/* What one WebSocket client has received and not yet taken. */
typedef struct {
  uint8_t raw[131072];
  size_t len;
  bool closed;
} si_ws_rx_t;

/* Opens a WebSocket on the product port: the 101 with the RFC 6455 accept key. */
static int si_ws_open(femu_server_t *srv, si_ws_rx_t *rx) {
  int fd = si_connect(srv);
  memset(rx, 0, sizeof(*rx));
  size_t n = si_ask(srv, fd, SI_WS_UPGRADE, rx->raw, sizeof(rx->raw), "\r\n\r\n", &rx->closed);
  CHECK(!rx->closed && strncmp((const char *)rx->raw, "HTTP/1.1 101 Switching Protocols\r\n", 34U) == 0);
  CHECK(strstr((const char *)rx->raw, "Upgrade: websocket\r\n") != NULL &&
        strstr((const char *)rx->raw, "Connection: Upgrade\r\n") != NULL &&
        strstr((const char *)rx->raw, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != NULL);
  const uint8_t *end = (const uint8_t *)memmem(rx->raw, n, "\r\n\r\n", 4U);
  CHECK(end != NULL);
  size_t used = (size_t)(end + 4 - rx->raw);
  memmove(rx->raw, rx->raw + used, n - used);
  rx->len = n - used;
  return fd;
}

static void si_ws_send(femu_server_t *srv, int fd, bool fin, uint8_t opcode, const void *payload, size_t len) {
  static uint8_t frame[70016];
  static const uint8_t mask[4] = {0x12U, 0x34U, 0x56U, 0x78U};
  size_t n = si_client_frame(frame, fin, opcode, (const uint8_t *)payload, len, mask);
  m7_send_all(srv, fd, (const char *)frame, n);
}

/* Takes the next server frame (unmasked, as RFC 6455 requires of a server); false when none came. */
static bool si_ws_next(femu_server_t *srv, int fd, si_ws_rx_t *rx, uint8_t *opcode, uint8_t *payload, size_t cap,
                       size_t *plen) {
  for (int spin = 0; spin < 3000; spin++) {
    if (rx->len >= 2U) {
      CHECK((rx->raw[1] & 0x80U) == 0U && (rx->raw[0] & 0x70U) == 0U && (rx->raw[0] & 0x80U) != 0U);
      size_t hl = 2U, len = rx->raw[1] & 0x7FU;
      if (len == 126U && rx->len >= 4U) {
        hl = 4U;
        len = ((size_t)rx->raw[2] << 8U) | rx->raw[3];
      } else if (len == 127U && rx->len >= 10U) {
        hl = 10U;
        len = 0U;
        for (size_t k = 2U; k < 10U; k++) len = (len << 8U) | rx->raw[k];
      }
      if ((rx->raw[1] & 0x7FU) < 126U || hl > 2U) {
        if (rx->len >= hl + len) {
          *opcode = rx->raw[0] & 0x0FU;
          CHECK(len <= cap);
          memcpy(payload, rx->raw + hl, len);
          *plen = len;
          memmove(rx->raw, rx->raw + hl + len, rx->len - hl - len);
          rx->len -= hl + len;
          return true;
        }
      }
    }
    if (rx->closed) return false;
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, rx->raw + rx->len, sizeof(rx->raw) - rx->len);
    if (r > 0) rx->len += (size_t)r;
    if (r == 0 || (r < 0 && errno == ECONNRESET)) rx->closed = true;
  }
  return false;
}

/* Expects a close frame with `code` (0: none), then the end of the connection. */
static void si_ws_expect_close(femu_server_t *srv, int fd, si_ws_rx_t *rx, uint16_t code) {
  uint8_t op = 0U, p[256];
  size_t pl = 0U;
  CHECK(si_ws_next(srv, fd, rx, &op, p, sizeof(p), &pl));
  CHECK(op == FEMU_WS_OP_CLOSE);
  if (code == 0U) {
    CHECK(pl == 0U);
  } else {
    CHECK(pl == 2U && (((uint16_t)p[0] << 8U) | p[1]) == code);
  }
  uint8_t sink[64];
  CHECK(rx->len == 0U);
  CHECK(si_read_until(srv, fd, sink, sizeof(sink), 0U, NULL, &rx->closed) == 0U && rx->closed);
}

/* Echo, fragments with an interleaved ping, byte-at-a-time arrival, close echo, and the server's own frames. */
static FEMU_TEST_NOINLINE void test_server_infra_ws_live(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  static si_ws_rx_t rx;
  static uint8_t p[70016];
  uint8_t op = 0U;
  size_t pl = 0U;

  int fd = si_ws_open(&srv, &rx);
  femu_conn_ref_t ref = g_si.last;
  CHECK(si_mode(&srv, ref) == FEMU_PRODUCT_CONN_WEBSOCKET);
  si_ws_send(&srv, fd, true, FEMU_WS_OP_TEXT, "hi", 2U);
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_TEXT && pl == 2U &&
        memcmp(p, "hi", 2U) == 0);
  CHECK(g_si.ws_msgs == 1 && g_si.ws_kind == FEMU_WS_MSG_TEXT);

  /* A fragmented binary message with a ping between its fragments, all in one write: the pong comes first. */
  {
    static uint8_t burst[64];
    static const uint8_t mask[4] = {9U, 8U, 7U, 6U};
    size_t bn = si_client_frame(burst, false, FEMU_WS_OP_BINARY, (const uint8_t *)"ab", 2U, mask);
    bn += si_client_frame(burst + bn, true, FEMU_WS_OP_PING, (const uint8_t *)"pp", 2U, mask);
    bn += si_client_frame(burst + bn, false, FEMU_WS_OP_CONTINUATION, (const uint8_t *)"", 0U, mask);
    bn += si_client_frame(burst + bn, true, FEMU_WS_OP_PONG, (const uint8_t *)"ignored", 7U, mask);
    bn += si_client_frame(burst + bn, true, FEMU_WS_OP_CONTINUATION, (const uint8_t *)"cd", 2U, mask);
    m7_send_all(&srv, fd, (const char *)burst, bn);
  }
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_PONG && pl == 2U &&
        memcmp(p, "pp", 2U) == 0);
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_BINARY && pl == 4U &&
        memcmp(p, "abcd", 4U) == 0);
  CHECK(g_si.ws_msgs == 2 && g_si.ws_kind == FEMU_WS_MSG_BINARY);

  /* One byte at a time. */
  {
    static uint8_t frame[32];
    static const uint8_t mask[4] = {1U, 2U, 3U, 4U};
    size_t fn = si_client_frame(frame, true, FEMU_WS_OP_TEXT, (const uint8_t *)"slow", 4U, mask);
    for (size_t i = 0U; i < fn; i++) {
      m7_send_all(&srv, fd, (const char *)frame + i, 1U);
      for (int k = 0; k < 2; k++) (void)femu_server_step(&srv, 1);
      if (i + 1U < fn) CHECK(g_si.ws_msgs == 2);
    }
  }
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_TEXT && pl == 4U &&
        memcmp(p, "slow", 4U) == 0);

  /* Messages of each length encoding, echoed whole. */
  static const size_t lens[] = {125U, 126U, 65535U, 65536U, 70000U};
  for (size_t i = 0U; i < sizeof(lens) / sizeof(lens[0]); i++) {
    static uint8_t big[70000];
    for (size_t k = 0U; k < lens[i]; k++) big[k] = (uint8_t)('a' + (k % 26U));
    si_ws_send(&srv, fd, true, FEMU_WS_OP_TEXT, big, lens[i]);
    CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_TEXT && pl == lens[i] &&
          memcmp(p, big, lens[i]) == 0);
  }

  /* The server's own frames: text must be UTF-8, control payloads at most 125, closes go through `ws_close`. */
  CHECK(femu_product_ws_send(&srv, ref, FEMU_WS_OP_PING, femu_slice_from_cstr("srv")));
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_PING && pl == 3U);
  static uint8_t ctl[126];
  memset(ctl, 'c', sizeof(ctl));
  CHECK(femu_product_ws_send(&srv, ref, FEMU_WS_OP_PONG, femu_slice_from_bytes(ctl, 125U)));
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_PONG && pl == 125U);
  CHECK(!femu_product_ws_send(&srv, ref, FEMU_WS_OP_PING, femu_slice_from_bytes(ctl, 126U)));
  CHECK(!femu_product_ws_send(&srv, ref, FEMU_WS_OP_PONG, femu_slice_from_bytes(ctl, 126U)));
  CHECK(!femu_product_ws_send(&srv, ref, FEMU_WS_OP_TEXT, femu_slice_from_bytes((const uint8_t *)"\xff", 1U)));
  CHECK(!femu_product_ws_send(&srv, ref, FEMU_WS_OP_CLOSE, femu_slice_from_bytes(NULL, 0U)));
  CHECK(!femu_product_ws_send(&srv, ref, FEMU_WS_OP_CONTINUATION, femu_slice_from_cstr("x")));
  CHECK(!femu_product_ws_send(&srv, ref, 3U, femu_slice_from_cstr("x")));
  CHECK(femu_product_ws_send(&srv, ref, FEMU_WS_OP_BINARY, femu_slice_from_bytes((const uint8_t *)"\xff", 1U)));
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_BINARY && pl == 1U && p[0] == 0xFFU);
  /* After the upgrade the connection answers no HTTP. */
  CHECK(!femu_product_reply(&srv, ref, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("x"), true));
  CHECK(!femu_product_stream_chunk(&srv, ref, femu_slice_from_cstr("x")));

  /* A close with a code and a reason: the code echoed, the connection ended. */
  si_ws_send(&srv, fd, true, FEMU_WS_OP_CLOSE, "\x03\xe8" "bye", 5U);
  si_ws_expect_close(&srv, fd, &rx, 1000U);
  close(fd);
  CHECK(g_si.closes == 1 && g_si.close_ref_stale);
  CHECK(!femu_product_ws_send(&srv, ref, FEMU_WS_OP_TEXT, femu_slice_from_cstr("x")));

  /* A close without a code: an empty close back. */
  fd = si_ws_open(&srv, &rx);
  si_ws_send(&srv, fd, true, FEMU_WS_OP_CLOSE, "", 0U);
  si_ws_expect_close(&srv, fd, &rx, 0U);
  close(fd);
  /* The product closes: its code, then the end (what the client sends after is not read). */
  fd = si_ws_open(&srv, &rx);
  si_ws_send(&srv, fd, true, FEMU_WS_OP_TEXT, "close-me", 8U);
  si_ws_expect_close(&srv, fd, &rx, 4000U);
  close(fd);
  CHECK(g_si.closes == 3);
  /* The client goes away without a close. */
  fd = si_ws_open(&srv, &rx);
  ref = g_si.last;
  close(fd);
  for (int i = 0; i < 50 && g_si.closes < 4; i++) (void)femu_server_step(&srv, 1);
  CHECK(g_si.closes == 4 && !femu_product_ws_send(&srv, ref, FEMU_WS_OP_TEXT, femu_slice_from_cstr("x")));

  /* Upgrades the product refuses: no key (reference: 400 `Missing Sec-WebSocket-Key.`, connection kept), and an
   * upgrade header that is not `websocket`. */
  static uint8_t buf[4096];
  bool closed = false;
  fd = si_connect(&srv);
  si_ask(&srv, fd, "GET /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\n\r\n", buf,
         sizeof(buf), "Missing Sec-WebSocket-Key.", &closed);
  CHECK(!closed && strncmp((const char *)buf, "HTTP/1.1 400 Bad Request\r\n", 26U) == 0);
  si_ask(&srv, fd, "GET /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websockets\r\n\r\n", buf, sizeof(buf), "not ws",
         &closed);
  si_ask(&srv, fd, "POST /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nContent-Length: 0\r\n\r\n", buf,
         sizeof(buf), "not ws", &closed);
  /* A key `HeaderValue::to_str` refuses (a byte above ASCII) is no key to the reference. */
  si_ask(&srv, fd, "GET /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\xc3\xa9" "k\r\n\r\n",
         buf, sizeof(buf), "Missing Sec-WebSocket-Key.", &closed);
  CHECK(!closed && strstr((const char *)buf, "101") == NULL);
  si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed && si_mode(&srv, g_si.last) == FEMU_PRODUCT_CONN_HTTP1);
  close(fd);
  femu_server_destroy(&srv);
}

/* Violations close with their code (reference `run_realtime` `send_close`): unmasked 1002, too big 1009 (by the
 * length alone, before the payload), invalid UTF-8 1007, a bad close 1002, a continuation out of place 1002. */
static FEMU_TEST_NOINLINE void test_server_infra_ws_live_violations(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  ops.ws_max_message = 100U;
  femu_server_t srv;
  si_start(&srv, &ops);
  static si_ws_rx_t rx;
  static uint8_t big[256];
  memset(big, 'a', sizeof(big));

  int fd = si_ws_open(&srv, &rx);
  static const uint8_t unmasked[3] = {0x81U, 0x01U, 'a'};
  m7_send_all(&srv, fd, (const char *)unmasked, 3U);
  si_ws_expect_close(&srv, fd, &rx, 1002U);
  close(fd);

  /* The limit is inclusive; one more byte in a frame, or across fragments, is 1009. */
  fd = si_ws_open(&srv, &rx);
  uint8_t op = 0U;
  static uint8_t p[256];
  size_t pl = 0U;
  si_ws_send(&srv, fd, true, FEMU_WS_OP_BINARY, big, 100U);
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && pl == 100U);
  si_ws_send(&srv, fd, true, FEMU_WS_OP_BINARY, big, 101U);
  si_ws_expect_close(&srv, fd, &rx, 1009U);
  close(fd);
  fd = si_ws_open(&srv, &rx);
  si_ws_send(&srv, fd, false, FEMU_WS_OP_TEXT, big, 60U);
  si_ws_send(&srv, fd, true, FEMU_WS_OP_CONTINUATION, big, 41U);
  si_ws_expect_close(&srv, fd, &rx, 1009U);
  close(fd);
  /* A huge declared length is refused before any payload is buffered. */
  fd = si_ws_open(&srv, &rx);
  static const uint8_t huge[14] = {0x82U, 0xFFU, 0x7FU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 1, 2, 3, 4};
  m7_send_all(&srv, fd, (const char *)huge, sizeof(huge));
  si_ws_expect_close(&srv, fd, &rx, 1009U);
  close(fd);

  struct {
    bool fin;
    uint8_t op;
    const char *payload;
    size_t len;
    uint16_t code;
  } cases[] = {
      {true, FEMU_WS_OP_TEXT, "\xff", 1U, 1007U},
      {true, FEMU_WS_OP_TEXT, "\xed\xa0\x80", 3U, 1007U},
      {true, FEMU_WS_OP_CLOSE, "\x03", 1U, 1002U},
      {true, FEMU_WS_OP_CLOSE, "\x03\xed", 2U, 1002U},
      {true, FEMU_WS_OP_CLOSE, "\x03\xe8\xff", 3U, 1007U},
      {true, FEMU_WS_OP_CONTINUATION, "x", 1U, 1002U},
      {false, FEMU_WS_OP_PING, "x", 1U, 1002U},
      {true, 3U, "x", 1U, 1002U},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    fd = si_ws_open(&srv, &rx);
    si_ws_send(&srv, fd, cases[i].fin, cases[i].op, cases[i].payload, cases[i].len);
    si_ws_expect_close(&srv, fd, &rx, cases[i].code);
    close(fd);
  }
  /* A reserved bit. */
  fd = si_ws_open(&srv, &rx);
  static const uint8_t rsv[7] = {0xC1U, 0x81U, 0, 0, 0, 0, 'a'};
  m7_send_all(&srv, fd, (const char *)rsv, sizeof(rsv));
  si_ws_expect_close(&srv, fd, &rx, 1002U);
  close(fd);
  /* A data frame while a message is open. */
  fd = si_ws_open(&srv, &rx);
  si_ws_send(&srv, fd, false, FEMU_WS_OP_TEXT, "a", 1U);
  si_ws_send(&srv, fd, true, FEMU_WS_OP_BINARY, "b", 1U);
  si_ws_expect_close(&srv, fd, &rx, 1002U);
  close(fd);
  /* Bytes past the frame limit and the header bound in one burst: closed with 1009, not buffered. */
  fd = si_ws_open(&srv, &rx);
  static uint8_t flood[200000];
  memset(flood, 0, sizeof(flood));
  size_t sent = 0U;
  for (int spin = 0; spin < 2000 && sent < sizeof(flood); spin++) {
    ssize_t w = write(fd, flood + sent, sizeof(flood) - sent);
    if (w > 0) sent += (size_t)w;
    if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
    (void)femu_server_step(&srv, 1);
  }
  uint8_t sink[256];
  bool closed = false;
  size_t got = si_read_until(&srv, fd, sink, sizeof(sink), 0U, NULL, &closed);
  CHECK(closed && got >= 1U);
  close(fd);
  CHECK(g_si.ws_msgs == 1);
  for (int i = 0; i < 20; i++) (void)femu_server_step(&srv, 1);
  CHECK(femu_product_port_conn_count(&srv, 0U) == 0U);
  femu_server_destroy(&srv);
}

/* --- Long-lived HTTP/1 answers --- */

/* Server-sent events over a chunked answer: the head first, each event a chunk, then the last chunk; the connection
 * then serves its next request. HTTP/1.0 gets the events unframed and the end of the connection. */
static FEMU_TEST_NOINLINE void test_server_infra_sse_live(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  static uint8_t buf[65536];
  bool closed = false;

  int fd = si_connect(&srv);
  size_t n = si_ask(&srv, fd, "GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "data: \n\n\r\n",
                    &closed);
  CHECK(!closed && !g_si.begin_204_ok && !g_si.sse_bad_event_ok);
  static const char want[] =
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nContent-Type: text/event-stream\r\n"
      "Cache-Control: no-cache\r\n\r\n"
      "12\r\nevent: a\ndata: 1\n\n\r\n"
      "11\r\ndata: x\ndata: y\n\n\r\n"
      "11\r\ndata: p\ndata: q\n\n\r\n"
      "18\r\ndata: r\ndata: s\ndata: \n\n\r\n";
  CHECK(n == sizeof(want) - 1U && memcmp(buf, want, n) == 0);
  femu_conn_ref_t ref = g_si.stream;
  CHECK(si_mode(&srv, ref) == FEMU_PRODUCT_CONN_STREAMING);
  /* Later events, from outside the handler; an empty chunk is skipped (it would end the answer). */
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U);
  CHECK(femu_product_sse_event(&srv, ref, "b", femu_slice_from_cstr("2")));
  CHECK(femu_product_stream_chunk(&srv, ref, femu_slice_from_bytes(NULL, 0U)));
  CHECK(femu_product_stream_chunk(&srv, ref, femu_slice_from_cstr(": keepalive\n\n")));
  n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, "keepalive\n\n\r\n", &closed);
  CHECK(strcmp((const char *)buf, "12\r\nevent: b\ndata: 2\n\n\r\nd\r\n: keepalive\n\n\r\n") == 0);
  /* A request pipelined behind the stream waits for it. */
  m7_send_all(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", 40U);
  CHECK(si_quiet(&srv, fd, 20, &closed) == 0U && g_si.requests == 1);
  CHECK(!femu_product_reply(&srv, ref, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("x"), true));
  CHECK(femu_product_stream_end(&srv, ref));
  n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, "\r\n\r\nok", &closed);
  CHECK(strncmp((const char *)buf, "0\r\n\r\nHTTP/1.1 200 OK\r\n", 22U) == 0 && g_si.requests == 2);
  CHECK(si_mode(&srv, ref) == FEMU_PRODUCT_CONN_HTTP1);
  CHECK(!femu_product_sse_event(&srv, ref, NULL, femu_slice_from_cstr("late")) && !femu_product_stream_end(&srv, ref));

  /* The client goes away mid-stream: the product hears it, and the reference is stale. */
  si_ask(&srv, fd, "GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\n", &closed);
  ref = g_si.stream;
  close(fd);
  for (int i = 0; i < 50 && g_si.closes < 1; i++) (void)femu_server_step(&srv, 1);
  CHECK(g_si.closes == 1 && !femu_product_sse_event(&srv, ref, NULL, femu_slice_from_cstr("x")));

  /* HTTP/1.0: no chunked framing; the end of the answer is the end of the connection. */
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "GET /stream HTTP/1.0\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\n", &closed);
  CHECK(strstr((const char *)buf, "Transfer-Encoding") == NULL && strstr((const char *)buf, "Connection: close") != NULL);
  ref = g_si.stream;
  CHECK(femu_product_sse_event(&srv, ref, NULL, femu_slice_from_cstr("raw")));
  n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, "\n\n", &closed);
  CHECK(strcmp((const char *)buf, "data: raw\n\n") == 0);
  CHECK(femu_product_stream_end(&srv, ref));
  n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, NULL, &closed);
  CHECK(closed && n == 0U);
  close(fd);

  /* A client that does not read: once more than the port's bound is queued, the connection is closed. */
  femu_server_destroy(&srv);
  ops.max_pending_bytes = 4096U;
  si_start(&srv, &ops);
  fd = si_connect(&srv);
  si_ask(&srv, fd, "GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\n", &closed);
  ref = g_si.stream;
  static uint8_t chunk[65536];
  memset(chunk, 'z', sizeof(chunk));
  bool sending = true;
  size_t pushed = 0U;
  for (int i = 0; i < 2000 && sending; i++) {
    CHECK(femu_product_conn_pending_bytes(&srv, ref) <= 4096U + sizeof(chunk) + 32U);
    sending = femu_product_stream_chunk(&srv, ref, femu_slice_from_bytes(chunk, sizeof(chunk)));
    if (sending) pushed++;
  }
  CHECK(!sending && pushed > 0U && g_si.closes == 1);
  close(fd);
  femu_server_destroy(&srv);
}

/* A held response can use an exact-sized owned buffer; an empty body leaves the stream open. */
static FEMU_TEST_NOINLINE void test_server_infra_owned_initial_bounds(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  static const char payload[] = "0123456789";
  static const struct {
    size_t length;
    size_t capacity;
    bool accepted;
  } cases[] = {{0U, 0U, true}, {10U, 10U, true}, {10U, 11U, true}, {10U, 9U, false}};
  for (unsigned minor = 0U; minor <= 1U; minor++) {
    char request[80];
    int request_len = snprintf(request, sizeof(request), "GET /poll HTTP/1.%u\r\nHost: localhost\r\n\r\n", minor);
    CHECK(request_len > 0 && (size_t)request_len < sizeof(request));
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
      int fd = si_connect(&srv);
      si_send_held(&srv, fd, request);
      femu_conn_ref_t ref = g_si.held;
      CHECK(si_mode(&srv, ref) == FEMU_PRODUCT_CONN_HELD);
      size_t capacity = cases[i].capacity;
      size_t length = cases[i].length;
      /* Keep the physical allocation large enough even in the rejected test case. */
      uint8_t *owner = length == 0U ? NULL : malloc(length > capacity ? length : capacity);
      if (length != 0U) {
        CHECK(owner != NULL);
        memcpy(owner, payload, length);
      }
      uint8_t *allocated = owner;
      femu_product_initial_result_t result = femu_product_stream_begin_owned_initial(
          &srv, ref, 200U, "OK", "text/plain", NULL, 0U, FEMU_PRODUCT_STREAM_CONNECTION_CLOSE,
          &owner, length, capacity);
      CHECK(owner == allocated); /* These bodies fit directly in the send queue. */
      free(owner);
      const char *expected;
      if (cases[i].accepted) {
        CHECK(result == FEMU_PRODUCT_INITIAL_STARTED);
        CHECK(femu_product_stream_chunk(&srv, ref, femu_slice_from_cstr("after")));
        CHECK(femu_product_stream_end(&srv, ref));
        if (minor == 0U) {
          expected = length == 0U ? "after" : "0123456789after";
        } else {
          expected = length == 0U ? "5\r\nafter\r\n0\r\n\r\n" :
                                   "A\r\n0123456789\r\n5\r\nafter\r\n0\r\n\r\n";
        }
      } else {
        CHECK(result == FEMU_PRODUCT_INITIAL_FAILED && si_mode(&srv, ref) == FEMU_PRODUCT_CONN_HELD);
        expected = "fallback";
        CHECK(femu_product_reply(&srv, ref, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr(expected), false));
      }
      uint8_t reply[512];
      bool closed = false;
      (void)si_read_until(&srv, fd, reply, sizeof(reply), 0U, NULL, &closed);
      CHECK(closed);
      const char *body = strstr((const char *)reply, "\r\n\r\n");
      CHECK(body != NULL && strcmp(body + 4, expected) == 0);
      close(fd);
    }
  }
  CHECK(femu_product_port_conn_count(&srv, 0U) == 0U);
  femu_server_destroy(&srv);
}

/* Long polling: a held request answered later, in order with what was pipelined behind it; the client leaving while
 * held; and the server stopping while held. */
static FEMU_TEST_NOINLINE void test_server_infra_long_poll_live(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  static uint8_t buf[65536];
  bool closed = false;

  int fd = si_connect(&srv);
  static const char kPollThenReply[] =
      "GET /poll HTTP/1.1\r\nHost: localhost\r\n\r\nGET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n";
  m7_send_all(&srv, fd, kPollThenReply, sizeof(kPollThenReply) - 1U);
  CHECK(si_quiet(&srv, fd, 30, &closed) == 0U && !closed);
  femu_conn_ref_t ref = g_si.held;
  CHECK(si_mode(&srv, ref) == FEMU_PRODUCT_CONN_HELD && g_si.requests == 1);
  CHECK(!femu_product_hold(&srv, ref, 10U));
  CHECK(femu_product_reply(&srv, ref, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("change"), true));
  size_t n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, "\r\n\r\nok", &closed);
  const char *first = strstr((const char *)buf, "change");
  const char *second = strstr((const char *)buf, "\r\n\r\nok");
  CHECK(first != NULL && second != NULL && first < second && si_count(buf, n, "HTTP/1.1 200") == 2U);
  CHECK(g_si.requests == 2 && !femu_product_reply(&srv, ref, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("x"), true));

  /* A held request can be answered with a stream too. */
  si_send_held(&srv, fd, "GET /poll HTTP/1.1\r\nHost: localhost\r\n\r\n");
  ref = g_si.held;
  CHECK(femu_product_stream_begin(&srv, ref, 200U, "OK", "text/plain", NULL, 0U));
  CHECK(femu_product_stream_chunk(&srv, ref, femu_slice_from_cstr("late")) && femu_product_stream_end(&srv, ref));
  n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, "0\r\n\r\n", &closed);
  CHECK(strstr((const char *)buf, "4\r\nlate\r\n0\r\n\r\n") != NULL);

  /* The client goes away while held. */
  si_send_held(&srv, fd, "GET /poll HTTP/1.1\r\nHost: localhost\r\n\r\n");
  ref = g_si.held;
  close(fd);
  for (int i = 0; i < 50 && g_si.closes < 1; i++) (void)femu_server_step(&srv, 1);
  CHECK(g_si.closes == 1 && g_si.close_ref_stale && g_si.expired == 0);
  CHECK(!femu_product_reply(&srv, ref, 200U, "OK", NULL, NULL, 0U, femu_slice_from_cstr("x"), true));

  /* The server stops while held: the product hears the close, then its context is destroyed. */
  fd = si_connect(&srv);
  si_send_held(&srv, fd, "GET /poll HTTP/1.1\r\nHost: localhost\r\n\r\n");
  CHECK(si_mode(&srv, g_si.held) == FEMU_PRODUCT_CONN_HELD);
  femu_server_destroy(&srv);
  CHECK(g_si.closes == 2 && g_si.destroyed == 1);
  CHECK(ms_wait_peer_closed(fd));
  close(fd);
}

/* Deadlines on the product's clock (reference `ServerConfig`): an unfinished head or a silent connection
 * (slowloris), a silent WebSocket (1000), and a hold (the product answers, or the connection closes). */
static FEMU_TEST_NOINLINE void test_server_infra_deadlines(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  ops.header_timeout_ms = 100U;
  ops.ws_idle_ms = 200U;
  ops.hold_ms = 300U;
  g_si_now = 1000U;
  femu_product_port_set_clock(si_clock);
  femu_server_t srv;
  si_start(&srv, &ops);
  static uint8_t buf[4096];
  static si_ws_rx_t rx;
  bool closed = false;

  /* A head that does not finish: closed at the deadline, not before, whatever it sends meanwhile. */
  int fd = si_connect(&srv);
  si_send_held(&srv, fd, "GET /reply HTTP/1.1\r\nHo");
  g_si_now += 60U;
  si_send_held(&srv, fd, "st: local");
  g_si_now += 39U;
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  g_si_now += 1U;
  CHECK(ms_pump_until_closed(&srv, fd));
  close(fd);
  CHECK(g_si.requests == 0 && g_si.closes == 1);
  /* The head's deadline counts from its first byte, not from when the connection went quiet. */
  fd = si_connect(&srv);
  g_si_now += 60U;
  si_send_held(&srv, fd, "GET /reply HTTP/1.1\r\nHo");
  g_si_now += 90U;
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  g_si_now += 10U;
  CHECK(ms_pump_until_closed(&srv, fd));
  close(fd);
  CHECK(g_si.requests == 0 && g_si.closes == 2);
  /* The same after an answer: the next head's deadline starts with its first byte. */
  fd = si_connect(&srv);
  si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  g_si_now += 60U;
  si_send_held(&srv, fd, "GET /reply HTTP/1.1\r\nHo");
  g_si_now += 90U;
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  g_si_now += 10U;
  CHECK(ms_pump_until_closed(&srv, fd));
  close(fd);
  CHECK(g_si.requests == 1 && g_si.closes == 3);
  /* A connection that sends nothing, and one idle after its answer. */
  fd = si_connect(&srv);
  g_si_now += 99U;
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  g_si_now += 1U;
  CHECK(ms_pump_until_closed(&srv, fd));
  close(fd);
  fd = si_connect(&srv);
  g_si_now += 90U;
  si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  g_si_now += 99U;
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  g_si_now += 1U;
  CHECK(ms_pump_until_closed(&srv, fd));
  close(fd);

  /* A WebSocket: any frame keeps it; silence past the idle time closes it with 1000. */
  fd = si_ws_open(&srv, &rx);
  g_si_now += 150U; /* past the header timeout: a WebSocket is not held to it */
  si_ws_send(&srv, fd, true, FEMU_WS_OP_PONG, "", 0U);
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  g_si_now += 199U;
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  g_si_now += 1U;
  si_ws_expect_close(&srv, fd, &rx, 1000U);
  close(fd);

  /* A hold: its deadline reaches `on_hold_expired`; an answer there keeps the connection. */
  g_si.expire_reply = true;
  fd = si_connect(&srv);
  si_send_held(&srv, fd, "GET /poll HTTP/1.1\r\nHost: localhost\r\n\r\n");
  g_si_now += 299U; /* past the header timeout: a held request is not held to it */
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed && g_si.expired == 0);
  g_si_now += 1U;
  si_read_until(&srv, fd, buf, sizeof(buf), 0U, "\r\n\r\ntimeout", &closed);
  CHECK(!closed && g_si.expired == 1 && strstr((const char *)buf, "timeout") != NULL);
  /* A hold of its own length; the product's answer in the same turn as the deadline wins over nothing: exactly one
   * answer goes out. */
  si_send_held(&srv, fd, "GET /poll?ms=50 HTTP/1.1\r\nHost: localhost\r\n\r\n");
  g_si_now += 50U;
  g_si.tick_reply = true;
  size_t n = si_read_until(&srv, fd, buf, sizeof(buf), 0U, "\r\n\r\ntimeout", &closed);
  CHECK(si_quiet(&srv, fd, 20, &closed) == 0U && !closed);
  CHECK(g_si.expired == 2 && !g_si.second_reply_ok && si_count(buf, n, "HTTP/1.1") == 1U);
  /* Without an answer at the deadline, the connection is closed. */
  g_si.expire_reply = false;
  si_send_held(&srv, fd, "GET /poll HTTP/1.1\r\nHost: localhost\r\n\r\n");
  int closes = g_si.closes;
  g_si_now += 300U;
  CHECK(ms_pump_until_closed(&srv, fd));
  CHECK(g_si.expired == 3 && g_si.closes == closes + 1);
  close(fd);
  CHECK(g_si.ticks > 0);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

/* --- Limits --- */

/* Each product port has its own quota beside the shared ports': a connection past a quota is closed at once and the
 * other ports go on; a slot freed is taken again. */
static FEMU_TEST_NOINLINE void test_server_infra_conn_limits(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  ops.max_conns = 2U;
  memset(&g_si, 0, sizeof(g_si));
  femu_server_config_t cfg;
  si_config(&cfg, &ops);
  cfg.max_conns = 2U;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.max_conns == 4U);
  static uint8_t buf[4096];
  bool closed = false;

  int p1 = si_connect(&srv), p2 = si_connect(&srv);
  CHECK(femu_product_port_conn_count(&srv, 0U) == 2U);
  /* The first refusal is noted, the next one within the interval only counted. */
  CHECK(!srv.product_noted[0] && srv.product_refused[0] == 0U);
  int p3 = si_connect(&srv);
  CHECK(ms_pump_until_closed(&srv, p3));
  close(p3);
  CHECK(srv.product_noted[0] && srv.product_refused[0] == 0U);
  p3 = si_connect(&srv);
  CHECK(ms_pump_until_closed(&srv, p3));
  close(p3);
  CHECK(srv.product_refused[0] == 1U);
  /* Once the interval is over, the note says how many were refused meanwhile. */
  CHECK(srv.product_noted_ms[0] >= 10000U);
  srv.product_noted_ms[0] -= 10000U;
  p3 = si_connect(&srv);
  CHECK(ms_pump_until_closed(&srv, p3));
  close(p3);
  CHECK(srv.product_refused[0] == 0U && !srv.product_noted[1]);
  CHECK(femu_product_port_conn_count(&srv, 0U) == 2U && g_si.closes == 0);
  /* The shared ports still take theirs, up to their own quota. */
  int s1 = m7_connect_loopback(srv.bound_firestore_port), s2 = m7_connect_loopback(srv.bound_http_port);
  for (int i = 0; i < 10; i++) (void)femu_server_step(&srv, 1);
  int s3 = m7_connect_loopback(srv.bound_firestore_port);
  CHECK(ms_pump_until_closed(&srv, s3));
  close(s3);
  si_ask(&srv, s1, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "firestore", &closed);
  CHECK(!closed && strstr((const char *)buf, "200 OK") != NULL);
  si_ask(&srv, p2, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed);
  /* A product connection leaves; its slot is the product's again. */
  close(p1);
  for (int i = 0; i < 50 && g_si.closes < 1; i++) (void)femu_server_step(&srv, 1);
  CHECK(g_si.closes == 1 && femu_product_port_conn_count(&srv, 0U) == 1U);
  int p4 = si_connect(&srv);
  si_ask(&srv, p4, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed && femu_product_port_conn_count(&srv, 0U) == 2U);
  /* A shared connection leaves; the product port still cannot take it. */
  close(s2);
  for (int i = 0; i < 20; i++) (void)femu_server_step(&srv, 1);
  int p5 = si_connect(&srv);
  CHECK(ms_pump_until_closed(&srv, p2));
  CHECK(g_si.closes == 2 && femu_product_port_conn_count(&srv, 0U) == 2U);
  si_ask(&srv, p5, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed);
  close(p5);
  femu_server_destroy(&srv);
  CHECK(g_si.closes == 4);
  close(p2);
  close(p4);
  close(s1);
}

/* --- Edges --- */

/* Boundaries of the product-port layer: header names and values in answers, the event-stream line split, the
 * upgrade token, the Origin header name, requests and frames split across reads, the read buffer's growth and its
 * bound while a request is held, the WebSocket bound against the body bound, the last pool slot, and the system
 * clock. */
static FEMU_TEST_NOINLINE void test_server_infra_product_edges(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  static uint8_t buf[65536];
  static si_ws_rx_t rx;
  static uint8_t p[70016];
  uint8_t op = 0U;
  size_t pl = 0U;
  bool closed = false;

  int fd = si_connect(&srv);
  si_ask(&srv, fd, "GET /hdr-edges HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nh", &closed);
  CHECK(!closed && !g_si.bad_header_ok && strstr((const char *)buf, "\r\nX-Test: v\r\n") != NULL);

  static char want_ct[256];
  memcpy(want_ct, "\r\nContent-Type: text/", 21U);
  memset(want_ct + 21, 'a', 200U);
  static const char k_tail[] = "\r\nX-One: 1\r\nX-Empty: \r\n\r\n0\r\n\r\n";
  memcpy(want_ct + 221, k_tail, sizeof(k_tail));
  si_ask(&srv, fd, "GET /stream-edges HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "0\r\n\r\n", &closed);
  CHECK(!closed && strstr((const char *)buf, want_ct) != NULL);
  si_ask(&srv, fd, "GET /stream-edges?none HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "0\r\n\r\n",
         &closed);
  CHECK(!closed && strstr((const char *)buf, "Content-Type") == NULL &&
        strstr((const char *)buf, "keep-alive\r\nX-One: 1\r\nX-Empty: \r\n\r\n0\r\n\r\n") != NULL);

  size_t n = si_ask(&srv, fd, "GET /sse-edges HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n0\r\n\r\n",
                    &closed);
  static const char want_sse[] =
      "2f\r\ndata: a\ndata: b\ndata: c\ndata: \ndata: d\ndata: \n\n\r\n"
      "40\r\ndata: \ndata: \ndata: \ndata: \ndata: \ndata: \ndata: \ndata: \ndata: \n\n\r\n"
      "10\r\ndata: x\ndata: \n\n\r\n0\r\n\r\n";
  const uint8_t *body = (const uint8_t *)memmem(buf, n, "\r\n\r\n", 4U);
  CHECK(!closed && body != NULL && (size_t)(buf + n - (body + 4)) == sizeof(want_sse) - 1U &&
        memcmp(body + 4, want_sse, sizeof(want_sse) - 1U) == 0);

  /* The upgrade token is all nine letters of `websocket`; a header of six letters other than `origin` is not one. */
  si_ask(&srv, fd,
         "GET /.ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websockex\r\nConnection: Upgrade\r\n"
         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
         buf, sizeof(buf), "not ws", &closed);
  CHECK(!closed && strstr((const char *)buf, "400 Bad Request") != NULL);
  si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\nOrigix: http://evil.example\r\n\r\n", buf, sizeof(buf),
         "\r\n\r\nok", &closed);
  CHECK(!closed && strstr((const char *)buf, "200 OK") != NULL);

  /* One byte of the next request behind an answer, or behind a refused origin, waits for the rest (`P`, unlike the
   * `G` it follows, so a byte left in place would show in the method echoed back). */
  si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\nP", buf, sizeof(buf), "\r\n\r\nok", &closed);
  si_ask(&srv, fd, "UT /method HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", buf, sizeof(buf),
         "\r\n\r\nPUT", &closed);
  CHECK(!closed && strncmp((const char *)buf, "HTTP/1.1 200 OK", 15U) == 0 && strstr((const char *)buf, "PUT") != NULL);
  si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\nOrigin: http://evil.example\r\n\r\nP", buf, sizeof(buf),
         "forbidden origin", &closed);
  CHECK(!closed && strncmp((const char *)buf, "HTTP/1.1 403", 12U) == 0);
  si_ask(&srv, fd, "UT /method HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", buf, sizeof(buf),
         "\r\n\r\nPUT", &closed);
  CHECK(!closed && strncmp((const char *)buf, "HTTP/1.1 200 OK", 15U) == 0 && strstr((const char *)buf, "PUT") != NULL);
  /* A whole request behind a refused one is answered in the same turn. */
  si_ask(&srv, fd,
         "GET /reply HTTP/1.1\r\nHost: localhost\r\nOrigin: http://evil.example\r\n\r\n"
         "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nbehind",
         buf, sizeof(buf), "\r\n\r\nbehind", &closed);
  CHECK(!closed && strncmp((const char *)buf, "HTTP/1.1 403", 12U) == 0 && strstr((const char *)buf, "201 Created"));
  close(fd);

  /* A client that sends a request and half-closes still gets the whole answer, however much is queued. */
  {
    static char req_head[128];
    static uint8_t body_in[1U << 21U];
    memset(body_in, 'e', sizeof(body_in));
    int hl = snprintf(req_head, sizeof(req_head), "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: %zu\r\n\r\n",
                      sizeof(body_in));
    femu_server_destroy(&srv);
    si_ops(&ops);
    ops.max_body_bytes = 4U << 20U;
    si_start(&srv, &ops);
    fd = si_connect(&srv);
    m7_send_all(&srv, fd, req_head, (size_t)hl);
    m7_send_all(&srv, fd, (const char *)body_in, sizeof(body_in));
    CHECK(shutdown(fd, SHUT_WR) == 0);
    static uint8_t got[(1U << 21U) + 4096U];
    size_t total = 0U;
    bool eof = false;
    for (int spin = 0; spin < 20000 && !eof; spin++) {
      (void)femu_server_step(&srv, 1);
      ssize_t r = read(fd, got + total, sizeof(got) - total);
      if (r > 0) total += (size_t)r;
      eof = r == 0;
    }
    /* ... and then the server ends the connection the client half-closed. */
    const uint8_t *eb = (const uint8_t *)memmem(got, total, "\r\n\r\n", 4U);
    CHECK(eof && eb != NULL && (size_t)(got + total - (eb + 4)) == sizeof(body_in));
    close(fd);
  }

  /* WebSocket: the upgrade with a frame behind it in one write; a frame with one byte of the next behind it. */
  {
    static uint8_t burst[512];
    static const uint8_t mask[4] = {5U, 6U, 7U, 8U};
    size_t bl = strlen(SI_WS_UPGRADE);
    memcpy(burst, SI_WS_UPGRADE, bl);
    bl += si_client_frame(burst + bl, true, FEMU_WS_OP_TEXT, (const uint8_t *)"first", 5U, mask);
    fd = si_connect(&srv);
    memset(&rx, 0, sizeof(rx));
    m7_send_all(&srv, fd, (const char *)burst, bl);
    n = si_read_until(&srv, fd, rx.raw, sizeof(rx.raw), 0U, "first", &rx.closed);
    const uint8_t *end = (const uint8_t *)memmem(rx.raw, n, "\r\n\r\n", 4U);
    CHECK(!rx.closed && end != NULL && strncmp((const char *)rx.raw, "HTTP/1.1 101", 12U) == 0);
    size_t used = (size_t)(end + 4 - rx.raw);
    memmove(rx.raw, rx.raw + used, n - used);
    rx.len = n - used;
    CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_TEXT && pl == 5U &&
          memcmp(p, "first", 5U) == 0);
    /* The second frame differs from the first in its first byte (binary), so a stale byte would show. */
    bl = si_client_frame(burst, true, FEMU_WS_OP_TEXT, (const uint8_t *)"one", 3U, mask);
    size_t second = si_client_frame(burst + bl, true, FEMU_WS_OP_BINARY, (const uint8_t *)"four", 4U, mask);
    m7_send_all(&srv, fd, (const char *)burst, bl + 1U);
    CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_TEXT && pl == 3U &&
          memcmp(p, "one", 3U) == 0);
    m7_send_all(&srv, fd, (const char *)burst + bl + 1U, second - 1U);
    CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_BINARY && pl == 4U &&
          memcmp(p, "four", 4U) == 0);
    close(fd);
  }
  femu_server_destroy(&srv);

  /* A WebSocket message is bounded by the port's message limit, not its body limit. */
  si_ops(&ops);
  ops.max_body_bytes = 1024U;
  ops.ws_max_message = 65536U;
  si_start(&srv, &ops);
  fd = si_ws_open(&srv, &rx);
  static uint8_t big[40000];
  for (size_t i = 0U; i < sizeof(big); i++) big[i] = (uint8_t)i;
  si_ws_send(&srv, fd, true, FEMU_WS_OP_BINARY, big, sizeof(big));
  CHECK(si_ws_next(&srv, fd, &rx, &op, p, sizeof(p), &pl) && op == FEMU_WS_OP_BINARY && pl == sizeof(big) &&
        memcmp(p, big, sizeof(big)) == 0);
  close(fd);
  femu_server_destroy(&srv);

  /* Bytes behind a held request are kept, the buffer growing from 16 KiB by doubling up to the bound
   * (body 31743 + head 32768 + 1024 = 65535); one byte past the bound closes the connection. */
  si_ops(&ops);
  ops.max_body_bytes = 31743U;
  si_start(&srv, &ops);
  fd = si_connect(&srv);
  si_send_held(&srv, fd, "GET /poll HTTP/1.1\r\nHost: localhost\r\n\r\n");
  const femu_conn_t *hc = &srv.conns[g_si.held.index];
  CHECK(hc->rlen == 0U && hc->rcap == 16384U);
  static uint8_t junk[65536];
  memset(junk, 'j', sizeof(junk));
  m7_send_all(&srv, fd, (const char *)junk, 16384U);
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  CHECK(hc->rlen == 16384U && hc->rcap == 16384U);
  m7_send_all(&srv, fd, (const char *)junk, 16384U);
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  CHECK(hc->rlen == 32768U && hc->rcap == 32768U);
  m7_send_all(&srv, fd, (const char *)junk, 1U);
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  CHECK(hc->rlen == 32769U && hc->rcap == 65535U);
  m7_send_all(&srv, fd, (const char *)junk, 65535U - 32769U);
  CHECK(si_quiet(&srv, fd, 10, &closed) == 0U && !closed);
  CHECK(hc->rlen == 65535U && hc->rcap == 65535U && si_mode(&srv, g_si.held) == FEMU_PRODUCT_CONN_HELD);
  m7_send_all(&srv, fd, (const char *)junk, 1U);
  /* Closed without a word: the held request has no answer yet, and nothing is answered out of turn. */
  CHECK(si_read_until(&srv, fd, buf, sizeof(buf), 0U, NULL, &closed) == 0U && closed);
  CHECK(g_si.closes == 1 && g_si.requests == 1);
  close(fd);
  femu_server_destroy(&srv);

  /* The last pool slot holds a product connection like any other; an index past the pool is refused. */
  si_ops(&ops);
  ops.max_conns = 1U;
  memset(&g_si, 0, sizeof(g_si));
  femu_server_config_t cfg;
  si_config(&cfg, &ops);
  cfg.max_conns = 1U;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.max_conns == 2U);
  int shared = m7_connect_loopback(srv.bound_firestore_port);
  for (int i = 0; i < 10; i++) (void)femu_server_step(&srv, 1);
  fd = si_connect(&srv);
  si_ask(&srv, fd, "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "\r\n\r\nok", &closed);
  CHECK(!closed && g_si.last.index == 1U && si_mode(&srv, g_si.last) == FEMU_PRODUCT_CONN_HTTP1);
  CHECK(femu_product_port_conn_count(&srv, 0U) == 1U);
  femu_conn_ref_t past = {2U, g_si.last.gen};
  CHECK(!femu_product_close(&srv, past) && femu_product_conn_user(&srv, past) == NULL);
  close(fd);
  close(shared);
  femu_server_destroy(&srv);

  /* Without an injected clock the system's monotonic clock runs the deadlines. */
  si_ops(&ops);
  si_start(&srv, &ops);
  fd = si_connect(&srv);
  n = si_ask(&srv, fd, "GET /poll?ms=50 HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), NULL, &closed);
  CHECK(closed && n == 0U);
  CHECK(g_si.requests == 1 && g_si.expired == 1 && g_si.closes == 1);
  close(fd);
  femu_server_destroy(&srv);
}

/* --- HTTP/2 on a product port --- */

static size_t si_h2_preface(uint8_t *out) {
  memcpy(out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  femu_h2_write_frame_header(out + 24U, 0U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  return 33U;
}

/* HEADERS for a gRPC call: `:method`, `:scheme`, `:path`, `content-type`, and `authorization` when given. */
static size_t si_h2_call(uint8_t *out, uint32_t sid, const char *path, bool post, const char *ct, const char *auth,
                         bool end_stream) {
  uint8_t hb[9000];
  size_t hn = 0U;
  hb[hn++] = post ? 0x83U : 0x82U;
  hb[hn++] = 0x86U;
  hn += ms_hp_lit(hb + hn, 4U, (const uint8_t *)path, strlen(path));
  hn += ms_hp_lit(hb + hn, 31U, (const uint8_t *)ct, strlen(ct));
  if (auth != NULL) hn += ms_hp_lit(hb + hn, 23U, (const uint8_t *)auth, strlen(auth));
  femu_h2_write_frame_header(out, (uint32_t)hn,
                             FEMU_H2_FRAME_HEADERS,
                             (uint8_t)(FEMU_H2_FLAG_END_HEADERS | (end_stream ? FEMU_H2_FLAG_END_STREAM : 0U)), sid);
  memcpy(out + 9U, hb, hn);
  return 9U + hn;
}

static size_t si_h2_msg(uint8_t *out, uint32_t sid, const char *msg, bool end_stream) {
  size_t len = strlen(msg);
  femu_h2_write_frame_header(out, (uint32_t)(5U + len), FEMU_H2_FRAME_DATA, end_stream ? FEMU_H2_FLAG_END_STREAM : 0U,
                             sid);
  femu_grpc_write_frame_header(out + 9U, 0U, (uint32_t)len);
  memcpy(out + 14U, msg, len);
  return 14U + len;
}

static size_t si_h2_rst(uint8_t *out, uint32_t sid, uint32_t code) {
  femu_h2_write_frame_header(out, 4U, FEMU_H2_FRAME_RST_STREAM, 0U, sid);
  out[9] = (uint8_t)(code >> 24U);
  out[10] = (uint8_t)(code >> 16U);
  out[11] = (uint8_t)(code >> 8U);
  out[12] = (uint8_t)code;
  return 13U;
}

/* The value of SETTINGS_MAX_CONCURRENT_STREAMS in the server's first SETTINGS frame (0 if none). */
static uint32_t si_h2_max_streams(const uint8_t *in, size_t got) {
  size_t pos = 0U;
  while (pos + 9U <= got) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(in + pos, got - pos), &fh) == FEMU_WIRE_OK);
    if (fh.type == FEMU_H2_FRAME_SETTINGS && (fh.flags & 0x1U) == 0U) {
      for (size_t k = 0U; k + 6U <= fh.length; k += 6U) {
        const uint8_t *s = in + pos + 9U + k;
        if ((((uint16_t)s[0] << 8U) | s[1]) == 3U) {
          return ((uint32_t)s[2] << 24U) | ((uint32_t)s[3] << 16U) | ((uint32_t)s[4] << 8U) | s[5];
        }
      }
    }
    pos += 9U + fh.length;
  }
  return 0U;
}

/* The stream limit: the server's default and a configured one advertised on the shared ports, a product's own on its
 * port; a stream past it is refused (RST_STREAM REFUSED_STREAM) and the others go on. Slots are not allocated for
 * HTTP/1 connections. */
static FEMU_TEST_NOINLINE void test_server_infra_h2_stream_limit(void) {
  static uint8_t in[65536], out[8192];
  femu_server_config_t cfg;
  femu_server_t srv;
  si_config(&cfg, NULL);
  CHECK(femu_server_init(&srv, &cfg));
  size_t got = ms_h2_session(&srv, NULL, 0U, NULL, 0U, in, sizeof(in));
  CHECK(si_h2_max_streams(in, got) == FEMU_H2_MAX_CONCURRENT_STREAMS);
  /* SETTINGS_INITIAL_WINDOW_SIZE = 1 MiB and connection credit = 1 MiB - 65535. */
  const uint8_t credit[] = {0, 4, 0, 16, 0, 0, 0, 0, 4, FEMU_H2_FRAME_WINDOW_UPDATE, 0, 0, 0, 0, 0, 0, 15, 0, 1};
  CHECK(got >= 15 + sizeof(credit) && !memcmp(in + 15, credit, sizeof(credit)));
  femu_server_destroy(&srv);
  cfg.h2_max_concurrent_streams = 3U;
  CHECK(femu_server_init(&srv, &cfg));
  got = ms_h2_session(&srv, NULL, 0U, NULL, 0U, in, sizeof(in));
  CHECK(si_h2_max_streams(in, got) == 3U);
  int hfd = m7_connect_loopback(srv.bound_firestore_port);
  static uint8_t buf[4096];
  bool closed = false;
  si_ask(&srv, hfd, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", buf, sizeof(buf), "firestore", &closed);
  for (size_t i = 0U; i < srv.max_conns; i++) {
    if (srv.conns[i].active && srv.conns[i].proto == FEMU_CONN_PROTO_HTTP1) {
      CHECK(srv.conns[i].h2_streams == NULL && srv.conns[i].h2_stream_cap == 3U);
    }
  }
  close(hfd);
  femu_server_destroy(&srv);

  femu_product_ops_t ops;
  si_ops(&ops);
  ops.h2_max_streams = 256U;
  si_start(&srv, &ops);
  int pool_fd = si_connect(&srv);
  static uint8_t request[10000];
  static char auth[8194];
  const size_t lengths[] = {127, 128, 5000, 8191, 8192, 8193};
  size_t prefix = si_h2_preface(request);
  femu_conn_t *pool = NULL;
  for (size_t i = 0; i < srv.max_conns; ++i) if (srv.conns[i].active) pool = &srv.conns[i];
  CHECK(pool && !pool->h2_streams);
  for (uint32_t i = 0; i < 258; ++i) {
    size_t n = i < 6 ? lengths[i] : 0;
    memset(auth, 'a', n);
    auth[n] = 0;
    size_t bytes = prefix + si_h2_call(request + prefix, 2*i+1, "/test.Subscriber/StreamingPull", true,
                                       "application/grpc", auth, false);
    prefix = 0;
    m7_send_all(&srv, pool_fd, (const char *)request, bytes);
    for (int k = 0; k < 50 && pool->h2_last_client_sid < 2*i+1; ++k) (void)femu_server_step(&srv, 1);
    if (i == 4 || i == 5) {
      CHECK(g_si.opened == 4);
      continue;
    }
    unsigned index = i < 4 ? i : i-2;
    unsigned slots = 8;
    while (slots <= index) slots *= 2;
    CHECK(pool->h2_stream_slots == slots && g_si.opened == (int)index + 1);
    femu_h2_stream_t *stream = &pool->h2_streams[index];
    CHECK(stream->auth_hdr_len == n && (stream->auth_hdr_heap != NULL) == (n >= 128));
    CHECK(!strcmp(stream->auth_hdr_heap ? stream->auth_hdr_heap : stream->auth_hdr_inline, auth));
    CHECK(!(pool->registered_ev_mask & FEMU_EV_WRITE));
  }
  /* One byte of shared credit per turn must advance both streams. */
  pool->h2_peer_conn_window = 0;
  size_t pair = si_h2_msg(request, 1, "first", false);
  pair += si_h2_msg(request + pair, 3, "second", false);
  m7_send_all(&srv, pool_fd, (const char *)request, pair);
  for (int k = 0; k < 100 && g_si.msgs < 2; ++k) (void)femu_server_step(&srv, 1);
  CHECK(g_si.msgs == 2);
  uint8_t update[13] = {0};
  femu_h2_write_frame_header(update, 4, FEMU_H2_FRAME_WINDOW_UPDATE, 0, 0);
  update[12] = 1;
  for (unsigned turn = 0; turn < 2; ++turn) {
    m7_send_all(&srv, pool_fd, (const char *)update, sizeof(update));
    for (int k = 0; k < 100 && !pool->h2_streams[turn].resp_wire_pos; ++k) (void)femu_server_step(&srv, 1);
    CHECK(pool->h2_streams[turn].resp_wire_pos == 1);
  }
  int small = 4096;
  CHECK(setsockopt(pool->fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
  static uint8_t bulk[2U << 20];
  CHECK(femu_server_queue_conn(&srv, pool, update, sizeof(update)));
  CHECK(!pool->wlen && !(pool->registered_ev_mask & FEMU_EV_WRITE));
  CHECK(femu_server_queue_conn(&srv, pool, bulk, sizeof(bulk)));
  CHECK(pool->wpos > 0 && pool->wpos < pool->wlen && (pool->registered_ev_mask & FEMU_EV_WRITE));
  femu_server_flush_conn(&srv, pool);
  CHECK(pool->wpos > 0 && pool->wpos < pool->wlen && (pool->registered_ev_mask & FEMU_EV_WRITE));
  for (int k = 0; k < 3000 && pool->wlen; ++k) {
    (void)read(pool_fd, in, sizeof(in));
    (void)femu_server_step(&srv, 1);
  }
  CHECK(pool->active && !pool->wlen && !(pool->registered_ev_mask & FEMU_EV_WRITE));
  close(pool_fd);
  femu_server_destroy(&srv);
  ops.h2_max_streams = 2U;
  si_start(&srv, &ops);
  size_t op = si_h2_preface(out);
  for (uint32_t sid = 1U; sid <= 5U; sid += 2U) {
    op += si_h2_call(out + op, sid, "/test.Subscriber/StreamingPull", true, "application/grpc", NULL, false);
  }
  int fd = si_connect(&srv);
  m7_send_all(&srv, fd, (const char *)out, op);
  static fws_rx_t rx;
  memset(&rx, 0, sizeof(rx));
  fws_pump(&srv, fd, &rx, 5U, 0U, 300);
  CHECK(si_h2_max_streams(rx.raw, rx.len) == 2U);
  ms_h2_stream_t st[4];
  ms_h2_streams(rx.raw, rx.len, st, 4U);
  CHECK(st[2].rst && st[2].rst_code == FEMU_H2_REFUSED_STREAM && !st[0].rst && !st[1].rst);
  CHECK(g_si.opened == 2 && g_si.ended == 0);
  /* The two open streams still work. */
  op = si_h2_msg(out, 3U, "m3", false);
  m7_send_all(&srv, fd, (const char *)out, op);
  fws_pump(&srv, fd, &rx, 3U, 1U, 1000);
  CHECK(g_si.msgs == 1);
  close(fd);
  for (int i = 0; i < 50 && g_si.ended < 2; i++) (void)femu_server_step(&srv, 1);
  CHECK(g_si.ended == 2 && g_si.ended_cancelled == 2 && g_si.closes == 1);
  femu_server_destroy(&srv);
}

/* A StreamingPull-like stream through a product's route: messages both ways, a notify from outside, the client's
 * half-close and the product's status, refusal at open, the client's reset, the connection's end; a product port
 * reaches no Firestore method and the Firestore port reaches no product route. */
#ifndef FEMU_NO_ZLIB
#include <zlib.h>
#endif
static FEMU_TEST_NOINLINE void test_server_infra_grpc_stream_route(void) {
#ifndef FEMU_NO_ZLIB
  {
    femu_arena_t pool;
    CHECK(femu_arena_init(&pool, 65536U));
    const unsigned limit = FEMU_FIRESTORE_MAX_REQUEST_BYTES;
    uint8_t *src = calloc(limit + 1U, 1U), frame[32768];
    CHECK(src != NULL);
    uint32_t seed = 17U;
    for (unsigned i = 0; i < 35U; ++i) {
      unsigned n = i < 32U ? i * 193U : limit - 1U + (i - 32U);
      if (i == 32U) memset(src, 0, 6200U);
      if (i < 32U) for (unsigned j = 0; j < n; ++j) {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
        src[j] = (uint8_t)seed;
      }
      z_stream zs = {0};
      CHECK(deflateInit2(&zs, 6, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK);
      zs.next_in = src; zs.avail_in = n;
      zs.next_out = frame + 5; zs.avail_out = sizeof(frame) - 5U;
      CHECK(deflate(&zs, Z_FINISH) == Z_STREAM_END);
      unsigned size = (unsigned)zs.total_out;
      CHECK(deflateEnd(&zs) == Z_OK);
      femu_grpc_write_frame_header(frame, 1U, size);
      femu_slice_t out, bytes = femu_slice_from_bytes(frame, size + 5U);
      size_t used;
      CHECK(femu_grpc_decode(bytes, FEMU_ENCODING_GZIP, &pool, &out, &used) ==
            (n > limit ? FEMU_WIRE_ERR_INFLATED_LIMIT : FEMU_WIRE_OK));
      if (n <= limit) CHECK(used == bytes.len && out.len == n && !memcmp(out.ptr, src, n));
      femu_arena_reset_state(&pool);
      if (i != 1U) continue;
      for (unsigned broken = 0; broken < 2; ++broken) {
        frame[size + 4U] ^= (uint8_t)broken;
        for (unsigned flag = 0; flag < 2; ++flag) {
          frame[0] = (uint8_t)flag;
          for (unsigned enc = 0; enc < 4; ++enc) {
            femu_wire_err_t e = femu_grpc_decode(bytes, (uint8_t)enc, &pool, &out, &used);
            CHECK(e == (enc == FEMU_ENCODING_UNKNOWN ? FEMU_WIRE_ERR_ENCODING :
                        flag && enc != FEMU_ENCODING_GZIP ? FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL :
                        flag && broken ? FEMU_WIRE_ERR_GZIP : FEMU_WIRE_OK));
            if (e == FEMU_WIRE_OK && !flag)
              CHECK(out.ptr == frame + 5 && out.len == size);
            femu_arena_reset_state(&pool);
          }
        }
      }
      femu_grpc_write_frame_header(frame, 1U, size - 1U);
      CHECK(femu_grpc_decode(bytes, FEMU_ENCODING_GZIP, &pool, &out, &used) == FEMU_WIRE_ERR_GZIP);
      femu_arena_reset_state(&pool);
    }
    free(src);
    femu_arena_destroy(&pool);
  }
#endif
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  static uint8_t out[8192], concat[16384];
  static fws_rx_t rx;
  size_t offs[8][2];
  bool ended = false;
  int status = -1;
  static const char kPath[] = "/test.Subscriber/StreamingPull";

  memset(&rx, 0, sizeof(rx));
  size_t op = si_h2_preface(out);
  size_t headers = op;
  op += si_h2_call(out + op, 1U, kPath, true, "application/grpc+proto", "Bearer owner", false);
#ifndef FEMU_NO_ZLIB
  static const uint8_t encoding[] = "\x00\x0dgrpc-encoding\x04gzip";
  memcpy(out + op, encoding, sizeof(encoding) - 1U);
  op += sizeof(encoding) - 1U;
  femu_h2_write_frame_header(out + headers, (uint32_t)(op - headers - 9U), FEMU_H2_FRAME_HEADERS,
                             FEMU_H2_FLAG_END_HEADERS, 1U);
  static const uint8_t zipped[] = {31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 52, 4, 0, 35, 72, 225, 108, 2, 0, 0, 0};
  femu_h2_write_frame_header(out + op, 5U + sizeof(zipped), FEMU_H2_FRAME_DATA, 0U, 1U);
  femu_grpc_write_frame_header(out + op + 9U, 1U, sizeof(zipped));
  memcpy(out + op + 14U, zipped, sizeof(zipped));
  op += 14U + sizeof(zipped);
#else
  (void)headers;
  op += si_h2_msg(out + op, 1U, "a1", false);
#endif
  int fd = si_connect(&srv);
  m7_send_all(&srv, fd, (const char *)out, op);
  fws_pump(&srv, fd, &rx, 1U, 1U, 1000);
  size_t mc = fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status);
  CHECK(mc == 1U && !ended && offs[0][1] == 2U && memcmp(concat + offs[0][0], "a1", 2U) == 0);
  CHECK(g_si.opened == 1 && g_si.msgs == 1 && g_si.auth_len == 12U && memcmp(g_si.auth, "Bearer owner", 12U) == 0);
  femu_grpc_stream_ref_t sref = g_si.sref;
  CHECK(femu_product_port_conn_count(&srv, 0U) == 1U);
  femu_product_conn_mode_t mode;
  femu_conn_ref_t cref = {sref.conn_index, sref.conn_gen};
  CHECK(femu_product_conn_mode(&srv, cref, &mode) && mode == FEMU_PRODUCT_CONN_H2C);

  /* A notify from outside reaches the open stream; the product's back-pressure signal drains to 0. */
  femu_server_grpc_stream_notify(&srv, &k_si_routes[0]);
  fws_pump(&srv, fd, &rx, 1U, 2U, 1000);
  mc = fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status);
  CHECK(mc == 2U && g_si.notified == 1 && offs[1][1] == 1U && concat[offs[1][0]] == 'n');
  CHECK(femu_server_grpc_stream_pending_bytes(&srv, sref) == 0U);
  femu_server_grpc_stream_notify(&srv, NULL);
  /* A forged reference is refused. */
  femu_grpc_stream_ref_t bad = sref;
  bad.sid = 3U;
  CHECK(!femu_server_grpc_stream_send(&srv, bad, femu_slice_from_cstr("x")) &&
        !femu_server_grpc_stream_close(&srv, bad, 0U, NULL) && femu_server_grpc_stream_pending_bytes(&srv, bad) == 0U);
  bad = sref;
  bad.conn_gen++;
  CHECK(!femu_server_grpc_stream_send(&srv, bad, femu_slice_from_cstr("x")));
  bad = sref;
  bad.conn_index = (uint32_t)srv.max_conns;
  CHECK(!femu_server_grpc_stream_send(&srv, bad, femu_slice_from_cstr("x")));

  /* The client's last message with END_STREAM: echoed, then the half-close, then the product's OK. */
  op = si_h2_msg(out, 1U, "a2", true);
  m7_send_all(&srv, fd, (const char *)out, op);
  fws_pump(&srv, fd, &rx, 1U, 0U, 1000);
  mc = fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status);
  CHECK(mc == 3U && ended && status == 0 && memcmp(concat + offs[2][0], "a2", 2U) == 0);
  CHECK(g_si.halves == 1 && g_si.ended == 1 && g_si.ended_cancelled == 0);
  CHECK(!femu_server_grpc_stream_send(&srv, sref, femu_slice_from_cstr("x")) &&
        !femu_server_grpc_stream_close(&srv, sref, 0U, NULL));

  /* Refused at open: trailers only, with the product's status; no end for a stream never opened. */
  g_si.refuse_open = true;
  op = si_h2_call(out, 3U, kPath, true, "application/grpc", NULL, false);
  m7_send_all(&srv, fd, (const char *)out, op);
  fws_pump(&srv, fd, &rx, 3U, 0U, 1000);
  fws_msgs(&rx, 3U, concat, sizeof(concat), offs, 8U, &ended, &status);
  CHECK(ended && status == 7 && g_si.ended == 1);
  CHECK(memmem(rx.raw, rx.len, "denied", 6U) != NULL);
  g_si.refuse_open = false;
  /* Not POST, or not gRPC: refused before the product sees it. */
  op = si_h2_call(out, 5U, kPath, false, "application/grpc", NULL, true);
  m7_send_all(&srv, fd, (const char *)out, op);
  fws_pump(&srv, fd, &rx, 5U, 0U, 1000);
  fws_msgs(&rx, 5U, concat, sizeof(concat), offs, 8U, &ended, &status);
  CHECK(ended && status == 12);
  op = si_h2_call(out, 7U, kPath, true, "text/plain", NULL, true);
  m7_send_all(&srv, fd, (const char *)out, op);
  fws_pump(&srv, fd, &rx, 7U, 0U, 1000);
  fws_msgs(&rx, 7U, concat, sizeof(concat), offs, 8U, &ended, &status);
  CHECK(ended && status == 13 && g_si.opened == 1);
  /* A Firestore method on the product port is not Firestore's here: UNIMPLEMENTED. */
  op = si_h2_call(out, 9U, "/google.firestore.v1.Firestore/Listen", true, "application/grpc", NULL, false);
  op += si_h2_msg(out + op, 9U, "", true);
  m7_send_all(&srv, fd, (const char *)out, op);
  fws_pump(&srv, fd, &rx, 9U, 0U, 1000);
  fws_msgs(&rx, 9U, concat, sizeof(concat), offs, 8U, &ended, &status);
  CHECK(ended && status == 12);

  /* The client resets an open stream: the product's end, cancelled. */
  g_si.keep_after_half = true;
  op = si_h2_call(out, 11U, kPath, true, "application/grpc", NULL, true);
  m7_send_all(&srv, fd, (const char *)out, op);
  for (int i = 0; i < 50 && g_si.halves < 2; i++) (void)femu_server_step(&srv, 1);
  CHECK(g_si.opened == 2 && g_si.halves == 2 && g_si.ended == 1);
  /* The product goes on sending after the half-close. */
  CHECK(femu_server_grpc_stream_send(&srv, g_si.sref, femu_slice_from_cstr("after")));
  fws_pump(&srv, fd, &rx, 11U, 1U, 1000);
  CHECK(fws_msgs(&rx, 11U, concat, sizeof(concat), offs, 8U, &ended, &status) == 1U && !ended);
  op = si_h2_rst(out, 11U, 8U /* CANCEL */);
  m7_send_all(&srv, fd, (const char *)out, op);
  for (int i = 0; i < 50 && g_si.ended < 2; i++) (void)femu_server_step(&srv, 1);
  CHECK(g_si.ended == 2 && g_si.ended_cancelled == 1);
  /* The connection ends with a stream open: cancelled too, and the product hears the connection close. */
  op = si_h2_call(out, 13U, kPath, true, "application/grpc", NULL, false);
  m7_send_all(&srv, fd, (const char *)out, op);
  for (int i = 0; i < 50 && g_si.opened < 3; i++) (void)femu_server_step(&srv, 1);
  sref = g_si.sref;
  close(fd);
  for (int i = 0; i < 50 && g_si.ended < 3; i++) (void)femu_server_step(&srv, 1);
  CHECK(g_si.ended == 3 && g_si.ended_cancelled == 2 && g_si.closes == 1);
  CHECK(!femu_server_grpc_stream_send(&srv, sref, femu_slice_from_cstr("x")));

  /* The route's path on the Firestore port: Firestore's answer, not the product's route. */
  memset(&rx, 0, sizeof(rx));
  op = si_h2_preface(out);
  op += si_h2_call(out + op, 1U, kPath, true, "application/grpc", NULL, false);
  op += si_h2_msg(out + op, 1U, "", true);
  fd = m7_connect_loopback(srv.bound_firestore_port);
  m7_send_all(&srv, fd, (const char *)out, op);
  fws_pump(&srv, fd, &rx, 1U, 0U, 1000);
  fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status);
  CHECK(ended && status == 12 && g_si.opened == 3);
  close(fd);
#ifndef FEMU_NO_ZLIB
  /* Unary transport failures must precede protobuf dispatch. */
  for (unsigned variant = 0; variant < 4; ++variant) {
    memset(&rx, 0, sizeof(rx));
    op = si_h2_preface(out);
    headers = op;
    op += si_h2_call(out + op, 1U, "/google.firestore.v1.Firestore/GetDocument", true, "application/grpc", NULL, false);
    if (variant) {
      const char *codec = variant == 1U ? "snappy" : variant == 2U ? "gzip" : "identity";
      memcpy(out + op, encoding, 15U);
      op += 15U;
      out[op++] = (uint8_t)strlen(codec);
      memcpy(out + op, codec, strlen(codec));
      op += strlen(codec);
      femu_h2_write_frame_header(out + headers, (uint32_t)(op - headers - 9U), FEMU_H2_FRAME_HEADERS,
                                 FEMU_H2_FLAG_END_HEADERS, 1U);
    }
    size_t start = op;
    op += si_h2_msg(out + op, 1U, "broken", true);
    out[start + 9U] = 1U;
    fd = m7_connect_loopback(srv.bound_firestore_port);
    m7_send_all(&srv, fd, (const char *)out, op);
    fws_pump(&srv, fd, &rx, 1U, 0U, 1000);
    fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status);
    CHECK(ended && status == (variant == 1U ? 12 : 13));
    const char *detail = variant == 1U ? "snappy" : variant == 2U ? "malformed" : "compressed-flag";
    CHECK(memmem(rx.raw, rx.len, detail, strlen(detail)) != NULL);
    close(fd);
  }
#endif
  /* The server stops with a stream open: cancelled. */
  memset(&rx, 0, sizeof(rx));
  op = si_h2_preface(out);
  op += si_h2_call(out + op, 1U, kPath, true, "application/grpc", NULL, false);
  fd = si_connect(&srv);
  m7_send_all(&srv, fd, (const char *)out, op);
  for (int i = 0; i < 50 && g_si.opened < 4; i++) (void)femu_server_step(&srv, 1);
  femu_server_destroy(&srv);
  CHECK(g_si.ended == 4 && g_si.ended_cancelled == 3 && g_si.closes == 2 && g_si.destroyed == 1);
  close(fd);
}

/* Resets the client's connection and waits until the server's socket has seen it, without the server reading: its next
 * write is what finds the connection gone. */
static void si_peer_reset(femu_server_t *srv, uint32_t conn_index, int fd) {
  struct linger now = {.l_onoff = 1, .l_linger = 0};
  CHECK(setsockopt(fd, SOL_SOCKET, SO_LINGER, &now, sizeof(now)) == 0);
  close(fd);
  struct pollfd p = {.fd = srv->conns[conn_index].fd, .events = POLLIN};
  CHECK(poll(&p, 1U, 5000) == 1);
}

/* A send whose flush finds the connection reset ends the stream before it returns, and says so. */
static FEMU_TEST_NOINLINE void test_server_infra_grpc_send_peer_reset(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  uint8_t out[1024];
  size_t op = si_h2_preface(out);
  op += si_h2_call(out + op, 1U, "/test.Subscriber/StreamingPull", true, "application/grpc", NULL, false);
  int fd = si_connect(&srv);
  m7_send_all(&srv, fd, (const char *)out, op);
  for (int i = 0; i < 50 && g_si.opened < 1; i++) (void)femu_server_step(&srv, 1);
  femu_grpc_stream_ref_t sref = g_si.sref;
  CHECK(g_si.opened == 1 && femu_server_grpc_stream_send(&srv, sref, femu_slice_from_cstr("open")));
  si_peer_reset(&srv, sref.conn_index, fd);
  CHECK(!femu_server_grpc_stream_send(&srv, sref, femu_slice_from_cstr("gone")));
  CHECK(g_si.ended == 1 && g_si.ended_cancelled == 1 && g_si.closes == 1);
  CHECK(femu_product_port_conn_count(&srv, 0U) == 0U);
  femu_server_destroy(&srv);
}

/* Queues output the client never reads until not one more byte fits the connection's bound. The kernel passes bytes on
 * in the background, so the socket counts as full once it has taken nothing for a while. */
static void si_fill_queue(femu_server_t *srv, femu_conn_t *c) {
  static const uint8_t filler[65536];
  size_t limit = femu_server_conn_write_limit(c);
  for (size_t stalled = 0U; stalled < 20U;) {
    size_t held = c->wlen - c->wpos;
    size_t n = limit - held < sizeof(filler) ? limit - held : sizeof(filler);
    CHECK(femu_server_queue_conn(srv, c, filler, n));
    size_t queued = c->wlen - c->wpos;
    femu_server_flush_conn(srv, c);
    CHECK(c->active);
    stalled = queued == limit && c->wlen - c->wpos == limit ? stalled + 1U : 0U;
    if (stalled > 0U) (void)poll(NULL, 0U, 2);
  }
}

/* A stream error answered while the output queue is full: the RST_STREAM does not fit, so the connection and its
 * streams are gone when it returns. Case 0 overflows the stream's window, case 1 ends a request short of its
 * `content-length`. */
static FEMU_TEST_NOINLINE void test_server_infra_h2_reset_full_queue(void) {
  for (int unary = 0; unary < 2; unary++) {
    femu_product_ops_t ops;
    si_ops(&ops);
    femu_server_t srv;
    si_start(&srv, &ops);
    uint8_t out[1024];
    size_t op = si_h2_preface(out);
    size_t head = op;
    op += si_h2_call(out + op, 1U, unary ? "/test.Publisher/Publish" : "/test.Subscriber/StreamingPull", true,
                     "application/grpc", NULL, false);
    if (unary) {
      op += ms_hp_lit(out + op, 28U, (const uint8_t *)"99", 2U);
      femu_h2_write_frame_header(out + head, (uint32_t)(op - head - 9U), FEMU_H2_FRAME_HEADERS,
                                 FEMU_H2_FLAG_END_HEADERS, 1U);
    }
    int fd = si_connect(&srv);
    m7_send_all(&srv, fd, (const char *)out, op);
    femu_conn_t *c = NULL;
    for (int i = 0; i < 50 && c == NULL; i++) {
      (void)femu_server_step(&srv, 1);
      for (size_t k = 0U; k < srv.max_conns; k++) {
        if (srv.conns[k].active && srv.conns[k].h2_stream_slots > 0U && srv.conns[k].h2_streams[0].headers_done) c = &srv.conns[k];
      }
    }
    CHECK(c != NULL && g_si.opened == (unary ? 0 : 1));
    int small = 65536;
    CHECK(setsockopt(c->fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0);
    if (unary) {
      op = si_h2_msg(out, 1U, "short", true);
    } else {
      femu_h2_write_frame_header(out, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 1U);
      memcpy(out + 9U, "\x7f\xff\xff\xff", 4U);
      op = 13U;
    }
    CHECK(write(fd, out, op) == (ssize_t)op);
    struct pollfd arrived = {.fd = c->fd, .events = POLLIN};
    CHECK(poll(&arrived, 1U, 5000) == 1);
    si_fill_queue(&srv, c);
    for (int i = 0; i < 200 && c->active; i++) (void)femu_server_step(&srv, 1);
    CHECK(!c->active && c->h2_streams == NULL);
    CHECK(g_si.closes == 1 && g_si.ended == g_si.opened && g_si.ended_cancelled == g_si.opened);
    close(fd);
    femu_server_destroy(&srv);
  }
}

/* The first connection with at least `streams` open HTTP/2 streams, once their headers are in (NULL if none). */
static femu_conn_t *si_h2_conn_with_streams(femu_server_t *srv, size_t streams) {
  for (int i = 0; i < 200; i++) {
    for (size_t k = 0U; k < srv->max_conns; k++) {
      femu_conn_t *c = &srv->conns[k];
      size_t open = 0U;
      for (size_t s = 0U; c->active && s < c->h2_stream_slots; s++) open += c->h2_streams[s].active && c->h2_streams[s].headers_done;
      if (open >= streams) return c;
    }
    (void)femu_server_step(srv, 1);
  }
  return NULL;
}

/* A message of a Write stream whose commit is announced to a Listen stream of the same connection, where a fault plan
 * drops the connection: the loop over the Write stream's input ends on a connection that is already closed and freed, and
 * reads nothing of it. A later connection is served. */
static FEMU_TEST_NOINLINE void test_server_infra_h2_drop_while_notifying(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-txw";
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static fws_rx_t rx;
  uint8_t token[16], documents[128], target[160], request[256];
  int fd = fws_open(&srv, srv.bound_firestore_port, &rx, token);
  m5_h2_open_grpc_stream(fd, &srv, 3U, "/google.firestore.v1.Firestore/Listen", NULL);
  size_t n = m5_pb_cstr(documents, 2U, FSW_NAME "/tx/watched");
  size_t tn = m5_pb_bytes(target, 3U, documents, n);
  tn += m5_pb_varint_field(target + tn, 5U, 7ULL);
  n = m5_pb_cstr(request, 1U, "projects/demo-txw/databases/(default)");
  n += m5_pb_bytes(request + n, 2U, target, tn);
  m5_h2_send_grpc_msg(fd, &srv, 3U, request, n, false);
  fws_pump(&srv, fd, &rx, 3U, 2U, 2000);
  femu_conn_t *c = si_h2_conn_with_streams(&srv, 2U);
  CHECK(c != NULL);
  si_fault_request(&srv, "PUT", "{\"rules\":[{\"match\":{\"operation\":\"firestore.read\"},"
                   "\"action\":{\"type\":\"dropConnection\"}}]}");
  fws_send_set(&srv, fd, "tx/watched", 1, token, false);
  for (int i = 0; i < 200 && c->active; i++) (void)femu_server_step(&srv, 1);
  CHECK(!c->active && c->h2_streams == NULL);
  close(fd);
  si_fault_request(&srv, "DELETE", "");
  fd = fws_open(&srv, srv.bound_firestore_port, &rx, token);
  CHECK(fws_doc_has(&srv, srv.bound_firestore_port, "tx/watched", "\"integerValue\":\"1\""));
  close(fd);
  femu_server_destroy(&srv);
}

/* Clearing the documents over HTTP/2 REST ends the sibling Write stream first. Its trailers do not fit the full output
 * queue, which closes the connection and frees the request being answered: no reply is made from its `Origin`. */
static FEMU_TEST_NOINLINE void test_server_infra_h2_clear_full_queue(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-txw";
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static fws_rx_t rx;
  uint8_t token[16], out[1024];
  int fd = fws_open(&srv, srv.bound_firestore_port, &rx, token);
  fws_send_set(&srv, fd, "tx/cleared", 1, token, false);
  fws_pump(&srv, fd, &rx, 1U, 2U, 2000);
  femu_conn_t *c = si_h2_conn_with_streams(&srv, 1U);
  CHECK(c != NULL);
  int small = 65536;
  CHECK(setsockopt(c->fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
  CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0);
  size_t n = ms_h2_rest_req(out, 3U, "DELETE", "/emulator/v1/projects/demo-txw/databases/(default)/documents", NULL, NULL,
                            "http://localhost:3000", NULL, NULL, 0U);
  CHECK(write(fd, out, n) == (ssize_t)n);
  struct pollfd arrived = {.fd = c->fd, .events = POLLIN};
  CHECK(poll(&arrived, 1U, 5000) == 1);
  si_fill_queue(&srv, c);
  for (int i = 0; i < 200 && c->active; i++) (void)femu_server_step(&srv, 1);
  CHECK(!c->active && c->h2_streams == NULL);
  close(fd);
  CHECK(!fws_doc_has(&srv, srv.bound_firestore_port, "tx/cleared", "\"integerValue\""));
  femu_server_destroy(&srv);
}

/* The table is full of kept-alive Storage connections whose large receive buffer was freed with their upload. They are
 * idle, so the longest idle one makes room; a connection that has not sent a byte yet is never taken. */
static FEMU_TEST_NOINLINE void test_server_infra_large_upload_evicted(void) {
  enum { TABLE = 2, BODY = 70000 };
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.storage_port_enabled = true;
  cfg.max_conns = TABLE;
  static char body[BODY + 1];
  memset(body, 'u', BODY);
  static uint8_t resp[8192];
  for (int fresh = 0; fresh < 2; fresh++) {
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    int held[TABLE];
    uint64_t gens[TABLE];
    for (int i = 0; i < TABLE; i++) {
      held[i] = m7_connect_loopback(srv.bound_storage_port);
      for (int k = 0; k < 200 && !srv.conns[i].active; k++) (void)femu_server_step(&srv, 1);
      CHECK(srv.conns[i].active);
      gens[i] = srv.conns[i].gen;
      if (fresh && i == 0) continue;
      char head[256];
      int n = snprintf(head, sizeof(head),
                       "POST /upload/storage/v1/b/demo-test.appspot.com/o?uploadType=media&name=u%d HTTP/1.1\r\n"
                       "Host: 127.0.0.1\r\nAuthorization: Bearer owner\r\nContent-Length: %d\r\n\r\n", i, (int)BODY);
      m7_send_all(&srv, held[i], head, (size_t)n);
      m7_send_all(&srv, held[i], body, BODY);
      CHECK(m7_keepalive_read_one_http_resp(&srv, held[i], resp, sizeof(resp)) > 0U);
      CHECK(strstr((const char *)resp, "200 OK") != NULL);
      CHECK(srv.conns[i].active && srv.conns[i].rbuf == NULL && srv.conns[i].rlen == 0U);
      (void)poll(NULL, 0U, 5); /* The next connection is active later on the millisecond clock. */
    }
    int next = m7_connect_loopback(srv.bound_storage_port);
    static const char k_read[] = "GET /storage/v1/b/demo-test.appspot.com/o/u1 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                 "Authorization: Bearer owner\r\n\r\n";
    m7_send_all(&srv, next, k_read, sizeof(k_read) - 1U);
    CHECK(m7_keepalive_read_one_http_resp(&srv, next, resp, sizeof(resp)) > 0U);
    CHECK(strstr((const char *)resp, "200 OK") != NULL);
    CHECK(ms_active_conns(&srv) == TABLE);
    int kept = fresh ? 0 : 1;
    CHECK(srv.conns[kept].gen == gens[kept] && srv.conns[1 - kept].gen != gens[1 - kept]);
    close(next);
    for (int i = 0; i < TABLE; i++) close(held[i]);
    femu_server_destroy(&srv);
  }
}

/* The last pool slot and the last stream slot are visited like the others: a product stream there is notified, and a
 * Firestore Write stream there is ended by a session reset; a product message is bounded like a Firestore one. */
static FEMU_TEST_NOINLINE void test_server_infra_last_slots(void) {
  femu_product_ops_t ops;
  si_ops(&ops);
  ops.max_conns = 1U;
  ops.h2_max_streams = 1U;
  memset(&g_si, 0, sizeof(g_si));
  femu_server_config_t cfg;
  si_config(&cfg, &ops);
  cfg.max_conns = 1U;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.max_conns == 2U);
  static uint8_t out[8192], concat[16384];
  static fws_rx_t rx;
  size_t offs[8][2];
  bool ended = false;
  int status = -1;
  static const char kPath[] = "/test.Subscriber/StreamingPull";

  int shared = m7_connect_loopback(srv.bound_firestore_port);
  for (int i = 0; i < 10; i++) (void)femu_server_step(&srv, 1);
  memset(&rx, 0, sizeof(rx));
  size_t op = si_h2_preface(out);
  op += si_h2_call(out + op, 1U, kPath, true, "application/grpc", NULL, false);
  int fd = si_connect(&srv);
  m7_send_all(&srv, fd, (const char *)out, op);
  for (int i = 0; i < 50 && g_si.opened < 1; i++) (void)femu_server_step(&srv, 1);
  femu_grpc_stream_ref_t sref = g_si.sref;
  CHECK(g_si.opened == 1 && sref.conn_index == 1U && srv.conns[1].h2_stream_slots == 1U);
  femu_server_grpc_stream_notify(&srv, &k_si_routes[0]);
  fws_pump(&srv, fd, &rx, 1U, 1U, 1000);
  CHECK(fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status) == 1U && g_si.notified == 1);
  /* A message of the Firestore request bound is sent; one byte more is refused. */
  uint8_t *huge = malloc(FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U);
  CHECK(huge != NULL);
  memset(huge, 'h', FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U);
  CHECK(!femu_server_grpc_stream_send(&srv, sref, femu_slice_from_bytes(huge, FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U)));
  CHECK(femu_server_grpc_stream_send(&srv, sref, femu_slice_from_bytes(huge, FEMU_FIRESTORE_MAX_REQUEST_BYTES)));
  free(huge);
  close(fd);
  close(shared);
  femu_server_destroy(&srv);

  /* Firestore: a Write stream on the last slot, the only stream slot, is aborted by a session reset. */
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-txw";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.max_conns = 2U;
  cfg.h2_max_concurrent_streams = 1U;
  CHECK(femu_server_init(&srv, &cfg));
  int ctl = m7_connect_loopback(srv.bound_http_port);
  for (int i = 0; i < 10; i++) (void)femu_server_step(&srv, 1);
  uint8_t wtok[16];
  int wfd = fws_open(&srv, srv.bound_firestore_port, &rx, wtok);
  CHECK(srv.conns[1].active && srv.conns[1].h2_stream_slots == 1U);
  char req[512];
  snprintf(req, sizeof(req),
           "POST /v1/sessions/default/reset HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
           "Authorization: Bearer %s\r\nContent-Length: 2\r\n\r\n{}",
           (unsigned)srv.bound_http_port, srv.control_token);
  static uint8_t resp[8192];
  si_ask(&srv, ctl, req, resp, sizeof(resp), "\r\n\r\n", &ended);
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  fws_pump(&srv, wfd, &rx, 1U, 0U, 2000);
  CHECK(fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status) >= 1U && ended && status == 10);
  CHECK(memmem(rx.raw, rx.len, "the session was reset", 21U) != NULL);
  close(wfd);
  close(ctl);
  femu_server_destroy(&srv);

  /* Unary methods on a product port: the product's answer, its error status, and UNIMPLEMENTED for the rest; a
   * product without a unary entry answers UNIMPLEMENTED to all. */
  si_ops(&ops);
  for (int round = 0; round < 2; round++) {
    if (round == 1) ops.grpc_unary = NULL;
    si_start(&srv, &ops);
    memset(&rx, 0, sizeof(rx));
    op = si_h2_preface(out);
    op += si_h2_call(out + op, 1U, "/test.Publisher/Publish", true, "application/grpc", NULL, false);
    op += si_h2_msg(out + op, 1U, "pub", true);
    op += si_h2_call(out + op, 3U, "/test.Publisher/Fail", true, "application/grpc", NULL, false);
    op += si_h2_msg(out + op, 3U, "x", true);
    op += si_h2_call(out + op, 5U, "/test.Publisher/Other", true, "application/grpc", NULL, false);
    op += si_h2_msg(out + op, 5U, "x", true);
    fd = si_connect(&srv);
    m7_send_all(&srv, fd, (const char *)out, op);
    fws_pump(&srv, fd, &rx, 5U, 0U, 1000);
    fws_pump(&srv, fd, &rx, 3U, 0U, 1000);
    fws_pump(&srv, fd, &rx, 1U, 0U, 1000);
    size_t mc = fws_msgs(&rx, 1U, concat, sizeof(concat), offs, 8U, &ended, &status);
    if (round == 0) {
      CHECK(mc == 1U && ended && status == 0 && offs[0][1] == 3U && memcmp(concat + offs[0][0], "pub", 3U) == 0);
    } else {
      CHECK(mc == 0U && ended && status == 12);
    }
    fws_msgs(&rx, 3U, concat, sizeof(concat), offs, 8U, &ended, &status);
    CHECK(ended && status == (round == 0 ? 5 : 12));
    if (round == 0) CHECK(memmem(rx.raw, rx.len, "nope", 4U) != NULL);
    fws_msgs(&rx, 5U, concat, sizeof(concat), offs, 8U, &ended, &status);
    CHECK(ended && status == 12);
    close(fd);
    femu_server_destroy(&srv);
  }
}

/* Sending an oversized HTTP/1.1 body to the control port returns 413 cleanly via half-close drain instead of RST. */
static FEMU_TEST_NOINLINE void test_server_infra_http1_413_drain(void) {
  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-413";
  cfg.http_port = 0U;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.bound_http_port != 0U);

  const size_t body_len = 270000U; /* past the control API's own limit */
  char *req = malloc(body_len + 256U);
  CHECK(req != NULL);
  int hlen = snprintf(req, 256U,
                      "POST /v1/sessions HTTP/1.1\r\n"
                      "Host: 127.0.0.1:%u\r\n"
                      "Content-Type: application/json\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n\r\n",
                      (unsigned)srv.bound_http_port, body_len);
  CHECK(hlen > 0);
  memset(req + hlen, 'a', body_len);
  size_t total = (size_t)hlen + body_len;

  for (int round = 0; round < 5; round++) {
    int fd = m7_connect_loopback(srv.bound_http_port);
    CHECK(fd >= 0);
    for (int i = 0; i < 5; i++) (void)femu_server_step(&srv, 1);
    m7_send_all(&srv, fd, req, total);
    uint8_t resp[4096];
    size_t len = 0U;
    bool got_rst = false;
    for (int spin = 0; spin < 3000; spin++) {
      (void)femu_server_step(&srv, 1);
      ssize_t r = read(fd, resp + len, sizeof(resp) - 1U - len);
      if (r > 0) {
        len += (size_t)r;
        continue;
      }
      if (r == 0) break;
      if (errno == ECONNRESET) {
        got_rst = true;
        break;
      }
    }
    resp[len] = '\0';
    CHECK(!got_rst);
    CHECK(strstr((const char *)resp, "HTTP/1.1 413") != NULL);
    close(fd);
  }
  free(req);
  femu_server_destroy(&srv);
}

/* Pipelined HTTP/1.1 bursts on both the product port and the core server must advance the read cursor without
 * per-request memmove, preserve in-place dechunking at non-zero offsets, and survive split trailing requests. */
static FEMU_TEST_NOINLINE void test_server_infra_http1_pipeline_offset(void) {
  /* 1. Product port: burst of 500 pipelined requests including chunked echoes at non-zero rbuf offsets. */
  femu_product_ops_t ops;
  si_ops(&ops);
  femu_server_t srv;
  si_start(&srv, &ops);
  si_control_diagnostics(&srv);
  static const char k_unit[] = "GET /reply HTTP/1.1\r\nHost: localhost\r\n\r\n";
  static const char k_chunk[] =
      "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n3\r\nbye\r\n0\r\n\r\n";
  const size_t unit_len = sizeof(k_unit) - 1U;
  const size_t chunk_len = sizeof(k_chunk) - 1U;
  const size_t count = 500U;
  const size_t out_cap = count * 512U + 16384U;
  char *in = malloc(count * unit_len + chunk_len * 2U + 64U);
  uint8_t *out = malloc(out_cap);
  CHECK(in != NULL && out != NULL);

  size_t pos = 0U;
  size_t expected = 0U;
  for (size_t i = 0U; i < count; i++) {
    if (i == 123U || i == 377U) {
      memcpy(in + pos, k_chunk, chunk_len);
      pos += chunk_len;
      expected++;
    } else {
      memcpy(in + pos, k_unit, unit_len);
      pos += unit_len;
      expected++;
    }
  }
  /* Append the first half of a trailing chunked request to exercise compaction with unread bytes left over. */
  const size_t split = 44U;
  memcpy(in + pos, k_chunk, split);
  pos += split;

  int fd = si_connect(&srv);
  m7_send_all(&srv, fd, in, pos);
  size_t got = 0U;
  size_t seen = 0U;
  for (int spin = 0; spin < 4000 && seen < expected; spin++) {
    (void)femu_server_step(&srv, 1);
    ssize_t r = read(fd, out + got, out_cap - got - 1U);
    if (r > 0) {
      got += (size_t)r;
      out[got] = '\0';
      seen = si_count(out, got, "HTTP/1.1 ");
    }
  }
  CHECK(seen == expected);
  CHECK(si_count(out, got, "\r\n\r\nhibye") == 2U);

  /* Finish the split chunked request after compaction. */
  m7_send_all(&srv, fd, k_chunk + split, chunk_len - split);
  size_t tail_start = got;
  for (int spin = 0; spin < 2000; spin++) {
    (void)femu_server_step(&srv, 1);
    ssize_t r = read(fd, out + got, out_cap - got - 1U);
    if (r > 0) {
      got += (size_t)r;
      out[got] = '\0';
      if (strstr((const char *)(out + tail_start), "\r\n\r\nhibye") != NULL) break;
    }
  }
  CHECK(strstr((const char *)(out + tail_start), "HTTP/1.1 201 Created\r\n") != NULL);
  CHECK(strstr((const char *)(out + tail_start), "\r\n\r\nhibye") != NULL);
  CHECK(g_si.requests == (int)(expected + 1U));
  close(fd);
  femu_server_destroy(&srv);

  /* 2. Core server (control listener): 500 pipelined requests plus a split trailing request. */
  femu_server_t csrv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-pipeline";
  cfg.http_port = 0U;
  CHECK(femu_server_init(&csrv, &cfg));
  CHECK(csrv.bound_http_port != 0U);
  int cfd = m7_connect_loopback(csrv.bound_http_port);
  CHECK(cfd >= 0);
  for (int i = 0; i < 5; i++) (void)femu_server_step(&csrv, 1);

  char creq_unit[128];
  int cu_len = snprintf(creq_unit, sizeof(creq_unit),
                        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
                        (unsigned)csrv.bound_http_port);
  CHECK(cu_len > 0);
  char *cin = malloc(count * (size_t)cu_len + 64U);
  CHECK(cin != NULL);
  size_t cpos = 0U;
  for (size_t i = 0U; i < count; i++) {
    memcpy(cin + cpos, creq_unit, (size_t)cu_len);
    cpos += (size_t)cu_len;
  }
  const size_t csplit = 15U;
  memcpy(cin + cpos, creq_unit, csplit);
  cpos += csplit;

  m7_send_all(&csrv, cfd, cin, cpos);
  got = 0U;
  seen = 0U;
  for (int spin = 0; spin < 4000 && seen < count; spin++) {
    (void)femu_server_step(&csrv, 1);
    ssize_t r = read(cfd, out + got, out_cap - got - 1U);
    if (r > 0) {
      got += (size_t)r;
      out[got] = '\0';
      seen = si_count(out, got, "HTTP/1.1 ");
    }
  }
  CHECK(seen == count);

  m7_send_all(&csrv, cfd, creq_unit + csplit, (size_t)cu_len - csplit);
  tail_start = got;
  for (int spin = 0; spin < 2000; spin++) {
    (void)femu_server_step(&csrv, 1);
    ssize_t r = read(cfd, out + got, out_cap - got - 1U);
    if (r > 0) {
      got += (size_t)r;
      out[got] = '\0';
      if (strstr((const char *)(out + tail_start), "HTTP/1.1 ") != NULL) break;
    }
  }
  CHECK(strstr((const char *)(out + tail_start), "HTTP/1.1 ") != NULL);

  free(cin);
  free(in);
  free(out);
  close(cfd);
  femu_server_destroy(&csrv);
}

#include "test_text_catalog.inc"
