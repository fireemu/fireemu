/* Coverage suite for remaining uncovered functions across 11 small modules:
 * base, cel, codec, crypto, hosting, json, re2, runtime, toml, ui, wire.
 *
 * Included by test/test_tu_cov.c and registered via FEMU_TEST_SUITES_COV_FN100_MISC(X).
 */

#include "FemuCrypto.h"
#include "FemuRe2Spec.h"
#include "FemuWireSpec.h"
#include "femu_arena.h"
#include "femu_cel.h"
#include "femu_cel_rules.h"
#include "femu_crypto.h"
#include "femu_crypto_decide.h"
#include "femu_functions_control_test.h"
#include "femu_grpc_diag.h"
#include "femu_hosting.h"
#include "femu_hosting_config.h"
#include "femu_hosting_decide.h"
#include "femu_hosting_request_scan.h"
#include "femu_hosting_scan.h"
#include "femu_hosting_text.h"
#include "femu_json.h"
#include "femu_json_esf.h"
#include "femu_order_key.h"
#include "femu_re2.h"
#include "femu_simd_scan.h"
#include "femu_ui.h"
#include "femu_ui_delivery.h"
#include "femu_ui_http_rules.h"
#include "femu_ui_request_rules.h"
#include "femu_ui_route_rules.h"
#include "femu_unicode.h"
#include "femu_wire.h"
#include "../native/toml/femu_toml.h"
#include "../native/toml/femu_toml_buffer.h"
#include "../native/toml/femu_toml_rules.h"
#include "../native/toml/femu_toml_scan.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Extern PAL kernels defined in .c files without public header declarations. */
void femu_arena_zero_range(uint8_t *buf, uint32_t size, uint32_t first, uint32_t last);
uint32_t femu_crc32c_byte_sw(uint32_t crc, uint8_t b);

/* --- Shared helpers (scoped with fn100_misc_ prefix) --- */

typedef struct {
  size_t count;
  char types[16];
  size_t depths[16];
} fn100_misc_visit_log_t;

static void fn100_misc_esf_visitor(void *ctx, size_t depth, femu_slice_t key, char type) {
  (void)key;
  fn100_misc_visit_log_t *log = (fn100_misc_visit_log_t *)ctx;
  if (log->count < 16U) {
    log->depths[log->count] = depth;
    log->types[log->count] = type;
  }
  log->count++;
}

static size_t fn100_misc_hpack_lit(uint8_t *dst, const char *name, const char *val) {
  size_t nlen = strlen(name);
  size_t vlen = strlen(val);
  size_t p = 0U;
  dst[p++] = 0x00U; /* Literal header field without indexing, new name */
  dst[p++] = (uint8_t)nlen;
  memcpy(dst + p, name, nlen);
  p += nlen;
  dst[p++] = (uint8_t)vlen;
  memcpy(dst + p, val, vlen);
  p += vlen;
  return p;
}

static void fn100_misc_make_tmpdir(char *out, size_t cap) {
  const char *base = getenv("TMPDIR");
  int n = snprintf(out, cap, "%s/femu-fn100-misc-XXXXXX", base ? base : "/tmp");
  CHECK(n > 0 && (size_t)n < cap);
  CHECK(mkdtemp(out) != NULL);
}

/* --- Sub-suite: base, cel, codec, crypto --- */

static FEMU_TEST_NOINLINE void test_cov_fn100_misc_core(void) {
  /* base: femu_arena_zero_range */
  {
    uint8_t buf[8] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    femu_arena_zero_range(buf, 8U, 2U, 6U);
    CHECK(buf[0] == 1U && buf[1] == 2U);
    CHECK(buf[2] == 0U && buf[3] == 0U && buf[4] == 0U && buf[5] == 0U);
    CHECK(buf[6] == 7U && buf[7] == 8U);
    femu_arena_zero_range(buf, 8U, 4U, 4U);
    CHECK(buf[6] == 7U);
  }

  /* base: femu_arena_blocks_next_cap */
  CHECK(femu_arena_blocks_next_cap(0ULL, 100ULL) == 16ULL);
  CHECK(femu_arena_blocks_next_cap(0ULL, 8ULL) == 8ULL);
  CHECK(femu_arena_blocks_next_cap(16ULL, 100ULL) == 32ULL);
  CHECK(femu_arena_blocks_next_cap(60ULL, 100ULL) == 100ULL);
  CHECK(femu_arena_blocks_next_cap(99ULL, 100ULL) == 100ULL);

  /* base: fu_cased */
  {
    uint32_t s[] = {'a', 0x0301U /* combining acute (case-ignorable) */, 0x03A3U /* Sigma */, '1'};
    fu_text t = {s, 4U};
    CHECK(fu_cased(t, 2U, false));
    CHECK(!fu_cased(t, 3U, true));
    CHECK(!fu_cased(t, 0U, false));
    CHECK(fu_cased(t, 0U, true));
    CHECK(!fu_cased(t, 4U, true));
  }

  /* cel: femu_cel_step_kleene_binop */
  for (uint8_t l = 0U; l <= 3U; l++) {
    for (uint8_t r = 0U; r <= 3U; r++) {
      uint8_t or_v = femu_cel_step_kleene_binop(true, l, r);
      uint8_t and_v = femu_cel_step_kleene_binop(false, l, r);
      CHECK(or_v <= 3U && and_v <= 3U);
    }
  }
  CHECK(femu_cel_step_kleene_binop(true, 1U, 2U) == 1U);
  CHECK(femu_cel_step_kleene_binop(true, 0U, 0U) == 0U);
  CHECK(femu_cel_step_kleene_binop(true, 0U, 2U) == 2U);
  CHECK(femu_cel_step_kleene_binop(true, 3U, 1U) == 3U);
  CHECK(femu_cel_step_kleene_binop(false, 0U, 2U) == 0U);
  CHECK(femu_cel_step_kleene_binop(false, 1U, 1U) == 1U);
  CHECK(femu_cel_step_kleene_binop(false, 1U, 2U) == 2U);
  CHECK(femu_cel_step_kleene_binop(false, 1U, 3U) == 3U);

  /* cel: femu_cel_found_form */
  CHECK(femu_cel_found_form(0U) == 0U);
  CHECK(femu_cel_found_form(5U) == 1U);
  CHECK(femu_cel_found_form(1U) == 2U);
  CHECK(femu_cel_found_form(4U) == 3U);
  CHECK(femu_cel_found_form(99U) == 4U);

  /* cel: cel_u32_cmp via qsort in verify_call_graph (caller with >= 3 distinct callees) */
  {
    const char *src =
        "rules_version = '2';\n"
        "service cloud.firestore {\n"
        "  match /databases/{database}/documents {\n"
        "    function a() { return 1; }\n"
        "    function b() { return 2; }\n"
        "    function c() { return 3; }\n"
        "    function caller() { return c() + a() + b(); }\n"
        "    match /{doc=**} { allow read: if caller() == 6; }\n"
        "  }\n"
        "}\n";
    femu_cel_ruleset_t *rs = NULL;
    uint32_t err_line = 0U, err_col = 0U;
    CHECK(femu_cel_compile(femu_slice_from_cstr(src), &rs, &err_line, &err_col) == FEMU_CEL_OK);
    CHECK(rs != NULL);
    femu_cel_destroy(rs);
  }

  /* codec: femu_escaped_bytes_bound */
  CHECK(femu_escaped_bytes_bound(0ULL) == 2ULL);
  CHECK(femu_escaped_bytes_bound(1ULL) == 4ULL);
  CHECK(femu_escaped_bytes_bound(10ULL) == 22ULL);
  CHECK(femu_escaped_bytes_bound(2147483648ULL) == 4294967298ULL);

  /* crypto: femu_crc32c_byte_sw (standard check value for "123456789" is 0xE3069283) */
  {
    const uint8_t *msg = (const uint8_t *)"123456789";
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < 9U; i++) {
      crc = femu_crc32c_byte_sw(crc, msg[i]);
    }
    CHECK((crc ^ 0xFFFFFFFFU) == 0xE3069283U);
  }

  /* crypto: femu_crypto_md_tail_len and femu_crypto_read_step */
  CHECK(femu_crypto_md_tail_len(0U) == 64U);
  CHECK(femu_crypto_md_tail_len(55U) == 64U);
  CHECK(femu_crypto_md_tail_len(56U) == 128U);
  CHECK(femu_crypto_md_tail_len(63U) == 128U);
  CHECK(femu_crypto_read_step(-1, true) == 0U);
  CHECK(femu_crypto_read_step(-1, false) == 1U);
  CHECK(femu_crypto_read_step(0, false) == 1U);
  CHECK(femu_crypto_read_step(0, true) == 1U);
  CHECK(femu_crypto_read_step(5, false) == 2U);

  /* crypto: generated FemuCrypto base64 helpers */
  CHECK(FemuCrypto_b64std_decode_byte('A') == 0U);
  CHECK(FemuCrypto_b64std_decode_byte('Z') == 25U);
  CHECK(FemuCrypto_b64std_decode_byte('a') == 26U);
  CHECK(FemuCrypto_b64std_decode_byte('z') == 51U);
  CHECK(FemuCrypto_b64std_decode_byte('0') == 52U);
  CHECK(FemuCrypto_b64std_decode_byte('9') == 61U);
  CHECK(FemuCrypto_b64std_decode_byte('+') == 62U);
  CHECK(FemuCrypto_b64std_decode_byte('/') == 63U);
  CHECK(FemuCrypto_b64std_decode_byte('-') == 255U);

  CHECK(FemuCrypto_b64std_encode_sextet(0U) == 'A');
  CHECK(FemuCrypto_b64std_encode_sextet(25U) == 'Z');
  CHECK(FemuCrypto_b64std_encode_sextet(26U) == 'a');
  CHECK(FemuCrypto_b64std_encode_sextet(51U) == 'z');
  CHECK(FemuCrypto_b64std_encode_sextet(52U) == '0');
  CHECK(FemuCrypto_b64std_encode_sextet(61U) == '9');
  CHECK(FemuCrypto_b64std_encode_sextet(62U) == '+');
  CHECK(FemuCrypto_b64std_encode_sextet(63U) == '/');

  CHECK(FemuCrypto_b64url_decode_byte('A') == 0U);
  CHECK(FemuCrypto_b64url_decode_byte('z') == 51U);
  CHECK(FemuCrypto_b64url_decode_byte('0') == 52U);
  CHECK(FemuCrypto_b64url_decode_byte('-') == 62U);
  CHECK(FemuCrypto_b64url_decode_byte('_') == 63U);
  CHECK(FemuCrypto_b64url_decode_byte('+') == 255U);

  CHECK(FemuCrypto_b64url_encode_sextet(0U) == 'A');
  CHECK(FemuCrypto_b64url_encode_sextet(26U) == 'a');
  CHECK(FemuCrypto_b64url_encode_sextet(52U) == '0');
  CHECK(FemuCrypto_b64url_encode_sextet(62U) == '-');
  CHECK(FemuCrypto_b64url_encode_sextet(63U) == '_');
}

/* --- Sub-suite: hosting --- */

static FEMU_TEST_NOINLINE void test_cov_fn100_misc_hosting(void) {
  /* hosting_find_either */
  {
    const uint8_t s[] = "abc:def;ghi";
    CHECK(hosting_find_either(s, 0U, 11U, ':', ';') == 3U);
    CHECK(hosting_find_either(s, 4U, 11U, ':', ';') == 7U);
    CHECK(hosting_find_either(s, 8U, 11U, ':', ';') == 11U);
    CHECK(hosting_find_either(s, 5U, 5U, ':', ';') == 5U);
  }

  /* hosting_head_end */
  {
    const uint8_t blank[] = "\r\n";
    const uint8_t nonblank[] = "x\n";
    const uint8_t lf[] = "\n";
    CHECK(hosting_head_end(blank, 0U, 1U));
    CHECK(!hosting_head_end(nonblank, 0U, 1U));
    CHECK(!hosting_head_end(lf, 0U, 0U));
  }

  /* hosting_room */
  CHECK(hosting_room(10U, 4U, 14U));
  CHECK(!hosting_room(10U, 5U, 14U));
  CHECK(!hosting_room(20U, 1U, 14U));

  /* hosting_hex_value */
  CHECK(hosting_hex_value('0') == 0);
  CHECK(hosting_hex_value('9') == 9);
  CHECK(hosting_hex_value('a') == 10);
  CHECK(hosting_hex_value('f') == 15);
  CHECK(hosting_hex_value('A') == 10);
  CHECK(hosting_hex_value('F') == 15);
  CHECK(hosting_hex_value('g') == -1);

  /* femu_hosting_braced_escape */
  CHECK(femu_hosting_braced_escape('p'));
  CHECK(femu_hosting_braced_escape('P'));
  CHECK(femu_hosting_braced_escape('x'));
  CHECK(!femu_hosting_braced_escape('d'));

  /* femu_hosting_clip */
  {
    const uint8_t utf8[] = {'a', 0xC3U, 0xA9U, 'b'};
    CHECK(femu_hosting_clip(utf8, 4U, 4U) == 4U);
    CHECK(femu_hosting_clip(utf8, 4U, 2U) == 1U);
    CHECK(femu_hosting_clip(utf8, 4U, 3U) == 3U);
    const uint8_t cont[] = {0x80U, 0x80U, 'z'};
    CHECK(femu_hosting_clip(cont, 3U, 1U) == 0U);
  }

  /* femu_hosting_group_at and femu_hosting_open_groups */
  {
    const uint8_t nested[] = "a(b\\((c[()])d";
    CHECK(femu_hosting_open_groups(nested, sizeof(nested) - 1U) == 1U);
    CHECK(femu_hosting_group_at(nested, sizeof(nested) - 1U, 1U) == 1U);
    CHECK(femu_hosting_group_at(nested, sizeof(nested) - 1U, 2U) == 5U);
    CHECK(femu_hosting_group_at(nested, sizeof(nested) - 1U, 3U) == sizeof(nested) - 1U);
    const uint8_t two_open[] = "a(b(c";
    CHECK(femu_hosting_open_groups(two_open, 5U) == 2U);
    CHECK(femu_hosting_group_at(two_open, 5U, 2U) == 3U);
    const uint8_t balanced[] = "(ab)c";
    CHECK(femu_hosting_open_groups(balanced, 5U) == 0U);
  }

  /* hosting_head_line */
  {
    size_t colon = 0U;
    const uint8_t h1[] = "Key: Val\r\n";
    CHECK(hosting_head_line(h1, sizeof(h1) - 1U, 0U, &colon) == 9U);
    CHECK(colon == 3U);
    const uint8_t h2[] = "NoColon\n";
    CHECK(hosting_head_line(h2, sizeof(h2) - 1U, 0U, &colon) == 7U);
    CHECK(colon == 7U);
    const uint8_t h3[] = "Unterminated";
    CHECK(hosting_head_line(h3, sizeof(h3) - 1U, 0U, &colon) == 12U);
    CHECK(colon == 12U);
  }

  /* femu_hosting_print_note: capture stderr so test output remains clean */
  {
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    CHECK(saved >= 0);
    CHECK(dup2(pfd[1], STDERR_FILENO) >= 0);
    close(pfd[1]);
    femu_hosting_print_note("firebase.json", "invalid rule");
    fflush(stderr);
    CHECK(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    char note[512];
    ssize_t n = read(pfd[0], note, sizeof(note) - 1U);
    close(pfd[0]);
    CHECK(n > 0);
    note[n] = '\0';
    CHECK(strstr(note, "firebase.json") != NULL);
    CHECK(strstr(note, "invalid rule") != NULL);
  }

  /* proxy_head via femu_hosting_handle -> forward -> femu_fn_runtime_handle_rewrite */
  {
    char dir[256];
    fn100_misc_make_tmpdir(dir, sizeof(dir));
    int root = open(dir, O_RDONLY | O_DIRECTORY);
    CHECK(root >= 0);

    femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
    CHECK(srv != NULL);
    CHECK(femu_event_loop_init(&srv->loop));
    CHECK(femu_arena_init(&srv->scratch_arena, 65536U));
    strcpy(srv->project_id, "fn100-proj");

    struct femu_hosting h;
    memset(&h, 0, sizeof(h));
    CHECK(femu_arena_init(&h.arena, 8192U));
    femu_arena_t cfg_arena;
    CHECK(femu_arena_init(&cfg_arena, 8192U));
    femu_json_val_t cfg_val;
    const char *cfg_json = "{\"rewrites\":[{\"source\":\"/fn\",\"function\":\"hello\"}]}";
    CHECK(femu_json_parse(femu_slice_from_cstr(cfg_json), &cfg_arena, &cfg_val) == FEMU_JSON_OK);

    struct femu_site site;
    memset(&site, 0, sizeof(site));
    site.config = &cfg_val;
    site.root = root;
    site.listener = -1;
    site.path = "/fn100-root";
    h.sites = &site;
    h.count = 1U;
    srv->hosting = &h;

    femu_fn_runtime_t *rt = femu_fn_test_database_create(srv, "{\"functions\":[]}");
    CHECK(rt != NULL);
    srv->fn_rt = rt;

    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    femu_conn_t *conn = (femu_conn_t *)calloc(1U, sizeof(*conn));
    CHECK(conn != NULL);
    conn->active = true;
    conn->fd = pair[0];
    conn->hosting_slot = 1U;
    conn->hosting_fd = -1;
    conn->proto = FEMU_CONN_PROTO_HTTP1;

    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    req.method = femu_slice_from_cstr("GET");
    req.target = femu_slice_from_cstr("/fn");
    req.path_raw = femu_slice_from_cstr("/fn");

    femu_hosting_handle(srv, conn, &req);

    char resp[4096];
    size_t total = 0U;
    while (total + 1U < sizeof(resp)) {
      ssize_t r = recv(pair[1], resp + total, sizeof(resp) - 1U - total, MSG_DONTWAIT);
      if (r <= 0) break;
      total += (size_t)r;
    }
    resp[total] = '\0';
    CHECK(total > 0U);
    CHECK(strstr(resp, "404") != NULL);
    CHECK(strstr(resp, "no HTTP functions active") != NULL);

    close(pair[1]);
    close(pair[0]);
    free(conn->wbuf);
    free(conn);
    femu_fn_test_database_destroy(rt);
    srv->fn_rt = NULL;
    femu_arena_destroy(&cfg_arena);
    femu_arena_destroy(&h.arena);
    femu_arena_destroy(&srv->scratch_arena);
    femu_event_loop_destroy(&srv->loop);
    free(srv);
    close(root);
    rmdir(dir);
  }
}

/* --- Sub-suite: json, re2, runtime --- */

static FEMU_TEST_NOINLINE void test_cov_fn100_misc_json_re2_runtime(void) {
  /* json: femu_json_utf8_scalar_len */
  CHECK(femu_json_utf8_scalar_len(0x41U) == 1U);
  CHECK(femu_json_utf8_scalar_len(0x80U) == 2U);
  CHECK(femu_json_utf8_scalar_len(0x800U) == 3U);
  CHECK(femu_json_utf8_scalar_len(0x10000U) == 4U);

  /* json: femu_json_esf_hex_nibble */
  CHECK(femu_json_esf_hex_nibble('0') == 0U);
  CHECK(femu_json_esf_hex_nibble('9') == 9U);
  CHECK(femu_json_esf_hex_nibble('a') == 10U);
  CHECK(femu_json_esf_hex_nibble('f') == 15U);
  CHECK(femu_json_esf_hex_nibble('A') == 10U);
  CHECK(femu_json_esf_hex_nibble('F') == 15U);
  CHECK(femu_json_esf_hex_nibble('z') == 16U);

  /* json: json_open_string_error (unclosed string containing backslash) */
  {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 4096U));
    femu_json_val_t v;
    const uint8_t eof_str[] = "\"abc\\n";
    CHECK(femu_json_parse(femu_slice_from_bytes(eof_str, sizeof(eof_str) - 1U), &arena, &v) == FEMU_JSON_ERR_EOF);
    const uint8_t ctl_str[] = "\"abc\\n\x01\"";
    CHECK(femu_json_parse(femu_slice_from_bytes(ctl_str, sizeof(ctl_str) - 1U), &arena, &v) == FEMU_JSON_ERR_CONTROL_CHAR);
    const uint8_t bad_esc[] = "\"abc\\";
    CHECK(femu_json_parse(femu_slice_from_bytes(bad_esc, sizeof(bad_esc) - 1U), &arena, &v) != FEMU_JSON_OK);
    femu_arena_destroy(&arena);
  }

  /* json: femu_json_esf_invalid_utf8_prefix via parse+render on invalid UTF-8 near error */
  {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 8192U));
    const uint8_t bad_inputs[][8] = {
        {'"', 0xE2U, 0x82U, 'x', '"', 0, 0, 0},       /* valid 3-byte prefix truncated */
        {'"', 0xF0U, 0x90U, 0x80U, 'x', '"', 0, 0},   /* valid 4-byte prefix truncated */
        {'"', 0xE0U, 0x80U, 0x80U, '"', 0, 0, 0},     /* overlong 3-byte */
        {'"', 0xF0U, 0x90U, 'A', '"', 0, 0, 0},       /* bad 3rd byte */
        {'"', 0xFFU, '"', 0, 0, 0, 0, 0},             /* lone invalid lead */
    };
    const size_t bad_lens[] = {5U, 6U, 5U, 5U, 3U};
    for (size_t i = 0U; i < sizeof(bad_lens) / sizeof(bad_lens[0]); i++) {
      femu_json_val_t val;
      femu_json_esf_error_t diag;
      memset(&diag, 0, sizeof(diag));
      femu_slice_t body = femu_slice_from_bytes(bad_inputs[i], bad_lens[i]);
      femu_json_esf_status_t st = femu_json_esf_parse(body, true, &arena, &val, &diag);
      CHECK(st == FEMU_JSON_ESF_ERR_SYNTAX);
      femu_slice_t msg = {0};
      CHECK(femu_json_esf_render(&diag, body, &arena, &msg));
      CHECK(msg.len > 0U);
    }
    /* Non-strict UTF-8 parse error whose caret excerpt includes invalid UTF-8 -> femu_json_esf_invalid_utf8_prefix. */
    {
      const uint8_t bad_ctx[] = {'{', '"', 'a', 0xF0U, 0x90U, 0x80U, '"', ':', ' ', '@', '}'};
      femu_json_val_t val;
      femu_json_esf_error_t diag;
      memset(&diag, 0, sizeof(diag));
      femu_slice_t body = femu_slice_from_bytes(bad_ctx, sizeof(bad_ctx));
      femu_json_esf_status_t st = femu_json_esf_parse(body, false, &arena, &val, &diag);
      CHECK(st == FEMU_JSON_ESF_ERR_SYNTAX);
      femu_slice_t msg = {0};
      CHECK(femu_json_esf_render(&diag, body, &arena, &msg));
      CHECK(msg.len > 0U);
    }
    femu_arena_destroy(&arena);
  }

  /* json: fs_js_visit_type via femu_json_esf_visit */
  {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 4096U));
    fn100_misc_visit_log_t log;
    memset(&log, 0, sizeof(log));
    femu_json_val_t val;
    femu_json_esf_error_t diag;
    CHECK(femu_json_esf_visit(femu_slice_from_cstr("{\"a\":[1,\"x\"]}"), true, &arena,
                              &val, &diag, fn100_misc_esf_visitor, &log) == FEMU_JSON_ESF_OK);
    CHECK(log.count == 4U);
    CHECK(log.types[0] == '{' && log.types[1] == '[' && log.types[2] == 'v' && log.types[3] == 'v');
    femu_arena_destroy(&arena);
  }

  /* re2: femu_re2_bitset256_invert */
  {
    uint64_t words[4] = {0ULL, 0xFFFFFFFFFFFFFFFFULL, 0x0123456789ABCDEFULL, 0xF0F0F0F0F0F0F0F0ULL};
    femu_re2_bitset256_invert(words);
    CHECK(words[0] == 0xFFFFFFFFFFFFFFFFULL);
    CHECK(words[1] == 0ULL);
    CHECK(words[2] == ~0x0123456789ABCDEFULL);
    CHECK(words[3] == ~0xF0F0F0F0F0F0F0F0ULL);
  }

  /* re2: re2_escape_control and re2_octal_step via femu_re2_compile */
  {
    femu_re2_prog_t prog;
    memset(&prog, 0, sizeof(prog));
    CHECK(femu_re2_compile(femu_slice_from_cstr("\\n\\t\\r\\f\\v\\a\\0\\07\\077\\08"), &prog) == FEMU_RE2_OK);
    const uint8_t target[] = {'\n', '\t', '\r', '\f', '\v', '\a', 0x00U, 0x07U, 0x3FU, 0x00U, '8'};
    bool matched = false;
    CHECK(femu_re2_is_full_match(&prog, femu_slice_from_bytes(target, sizeof(target)), &matched) == FEMU_RE2_OK);
    CHECK(matched);
    CHECK(femu_re2_is_full_match(&prog, femu_slice_from_cstr("nope"), &matched) == FEMU_RE2_OK);
    CHECK(!matched);
    femu_re2_destroy(&prog);
  }

  /* re2: generated FemuRe2Spec helpers */
  CHECK(FemuRe2Spec_re2_ascii_lower('A') == 'a');
  CHECK(FemuRe2Spec_re2_ascii_lower('Z') == 'z');
  CHECK(FemuRe2Spec_re2_ascii_lower('a') == 'a');
  CHECK(FemuRe2Spec_re2_ascii_lower('0') == '0');
  CHECK(FemuRe2Spec_re2_is_digit_byte('0'));
  CHECK(FemuRe2Spec_re2_is_digit_byte('9'));
  CHECK(!FemuRe2Spec_re2_is_digit_byte('a'));
  CHECK(FemuRe2Spec_re2_is_upper_byte('A'));
  CHECK(FemuRe2Spec_re2_is_upper_byte('Z'));
  CHECK(!FemuRe2Spec_re2_is_upper_byte('a'));
  CHECK(FemuRe2Spec_re2_is_lower_byte('a'));
  CHECK(FemuRe2Spec_re2_is_lower_byte('z'));
  CHECK(!FemuRe2Spec_re2_is_lower_byte('A'));
  CHECK(!FemuRe2Spec_re2_is_word_boundary(false, false));
  CHECK(FemuRe2Spec_re2_is_word_boundary(false, true));
  CHECK(FemuRe2Spec_re2_is_word_boundary(true, false));
  CHECK(!FemuRe2Spec_re2_is_word_boundary(true, true));
  CHECK(FemuRe2Spec_re2_is_word_byte('0'));
  CHECK(FemuRe2Spec_re2_is_word_byte('A'));
  CHECK(FemuRe2Spec_re2_is_word_byte('a'));
  CHECK(FemuRe2Spec_re2_is_word_byte('_'));
  CHECK(!FemuRe2Spec_re2_is_word_byte('-'));

  /* runtime: femu_scalar_*16 scans */
  {
    uint8_t clean[16];
    memset(clean, 'a', sizeof(clean));
    CHECK(femu_scalar_first_non_ascii16(clean) == 16U);
    CHECK(femu_scalar_first_zero16(clean) == 16U);
    CHECK(femu_scalar_first_zero_or_slash16(clean) == 16U);
    CHECK(femu_scalar_first_json_special16(clean) == 16U);
    CHECK(femu_scalar_any_strict_ctl16(clean) == 0U);
    CHECK(femu_scalar_any_header_ctl16(clean) == 0U);
    CHECK(femu_scalar_any_json_ascii_special16(clean) == 0U);

    uint8_t b[16];
    memcpy(b, clean, sizeof(b));
    b[15] = 0x80U;
    CHECK(femu_scalar_first_non_ascii16(b) == 15U);
    CHECK(femu_scalar_any_json_ascii_special16(b) == 1U);

    memcpy(b, clean, sizeof(b));
    b[3] = 0U;
    CHECK(femu_scalar_first_zero16(b) == 3U);
    CHECK(femu_scalar_first_zero_or_slash16(b) == 3U);

    memcpy(b, clean, sizeof(b));
    b[7] = '/';
    CHECK(femu_scalar_first_zero_or_slash16(b) == 7U);

    memcpy(b, clean, sizeof(b));
    b[5] = '"';
    CHECK(femu_scalar_first_json_special16(b) == 5U);
    CHECK(femu_scalar_any_json_ascii_special16(b) == 1U);

    memcpy(b, clean, sizeof(b));
    b[2] = '\t';
    CHECK(femu_scalar_any_strict_ctl16(b) == 1U);
    CHECK(femu_scalar_any_header_ctl16(b) == 0U);
    b[2] = 0x7FU;
    CHECK(femu_scalar_any_header_ctl16(b) == 1U);
  }
}

/* --- Sub-suite: toml, ui, wire --- */

static FEMU_TEST_NOINLINE void test_cov_fn100_misc_toml_ui_wire(void) {
  /* toml: is_bare_key_char, femu_toml_zero_run, hex_value */
  CHECK(is_bare_key_char('A'));
  CHECK(is_bare_key_char('Z'));
  CHECK(is_bare_key_char('a'));
  CHECK(is_bare_key_char('z'));
  CHECK(is_bare_key_char('0'));
  CHECK(is_bare_key_char('9'));
  CHECK(is_bare_key_char('_'));
  CHECK(is_bare_key_char('-'));
  CHECK(!is_bare_key_char('.'));

  CHECK(femu_toml_zero_run(-3, true) == 3U);
  CHECK(femu_toml_zero_run(2, true) == 0U);
  CHECK(femu_toml_zero_run(3, false) == 3U);
  CHECK(femu_toml_zero_run(-2, false) == 0U);

  CHECK(hex_value('0') == 0);
  CHECK(hex_value('9') == 9);
  CHECK(hex_value('a') == 10);
  CHECK(hex_value('f') == 15);
  CHECK(hex_value('A') == 10);
  CHECK(hex_value('F') == 15);
  CHECK(hex_value('x') == -1);

  /* toml: toml_float_display via reserved Serde datetime table holding finite floats */
  {
    const char *cases[] = {
        "x={\"$__toml_private_datetime\"=1.5}",
        "x={\"$__toml_private_datetime\"=1e25}",
        "x={\"$__toml_private_datetime\"=1e-10}",
        "x={\"$__toml_private_datetime\"=-1.25e-8}",
        "x={\"$__toml_private_datetime\"=1.23e2}",
    };
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 16384U));
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
      femu_toml_result_t r;
      memset(&r, 0, sizeof(r));
      femu_toml_status_t st = femu_toml_parse(femu_slice_from_cstr(cases[i]), &arena, &r);
      CHECK(st == FEMU_TOML_ERROR);
      const femu_toml_diag_t *diag = femu_toml_diagnostic(&r);
      CHECK(diag != NULL && strstr(diag->description, "floating point") != NULL);
    }
    femu_arena_destroy(&arena);
  }

  /* ui: rule helpers */
  CHECK(femu_ui_transport_error(2U, false) == FEMU_UI_TRANSPORT_PUBSUB);
  CHECK(femu_ui_transport_error(3U, false) == FEMU_UI_TRANSPORT_DATABASE);
  CHECK(femu_ui_transport_error(4U, true) == FEMU_UI_TRANSPORT_DATABASE);
  CHECK(femu_ui_transport_error(0U, true) == FEMU_UI_TRANSPORT_READ);
  CHECK(femu_ui_transport_error(0U, false) == FEMU_UI_TRANSPORT_WRITE);

  CHECK(femu_ui_decimal_byte('0'));
  CHECK(femu_ui_decimal_byte('9'));
  CHECK(!femu_ui_decimal_byte('/'));
  CHECK(!femu_ui_decimal_byte(':'));

  CHECK(femu_ui_ows(' '));
  CHECK(femu_ui_ows('\t'));
  CHECK(!femu_ui_ows('\n'));

  CHECK(!femu_ui_list_arguments(false, false, false, 0ULL));
  CHECK(femu_ui_list_arguments(true, false, false, 0ULL));
  CHECK(femu_ui_list_arguments(false, true, false, 0ULL));
  CHECK(femu_ui_list_arguments(false, false, true, 0ULL));
  CHECK(femu_ui_list_arguments(false, false, false, 1ULL));

  CHECK(!femu_ui_origin_duplicate(0ULL));
  CHECK(!femu_ui_origin_duplicate(1ULL));
  CHECK(femu_ui_origin_duplicate(2ULL));

  CHECK(femu_ui_service_relay(2U));
  CHECK(femu_ui_service_relay(4U));
  CHECK(!femu_ui_service_relay(0U));
  CHECK(!femu_ui_service_relay(3U));

  /* ui: fwd_io_error via TCP RST (SO_LINGER {1,0}) on loopback peer with 0 response bytes */
  {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lfd >= 0);
    int yes = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    CHECK(listen(lfd, 4) == 0);
    socklen_t slen = sizeof(sin);
    CHECK(getsockname(lfd, (struct sockaddr *)&sin, &slen) == 0);
    uint16_t fake_port = ntohs(sin.sin_port);
    /* Close the listener before forwarding so connect/send fails with ECONNREFUSED -> fwd_io_error. */
    close(lfd);
    lfd = -1;

    femu_server_t srv;
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "fn100-ui";
    CHECK(femu_server_init(&srv, &cfg));
    srv.bound_firestore_port = fake_port;
    strcpy(srv.control_token, "fn100tok");

    void *ctx = femu_ui_ops.create(&srv);
    CHECK(ctx != NULL);

    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    req.method = femu_slice_from_cstr("GET");
    req.path_raw = femu_slice_from_cstr("/ui/api/firestore/v1/projects/fn100-ui/databases/(default)/documents");
    req.headers[0].name = femu_slice_from_cstr("host");
    req.headers[0].value = femu_slice_from_cstr("127.0.0.1:4000");
    req.headers[1].name = femu_slice_from_cstr("authorization");
    req.headers[1].value = femu_slice_from_cstr("Bearer fn100tok");
    req.header_count = 2U;

    femu_conn_ref_t dummy = {0U, 0U};
    (void)femu_ui_ops.on_request(&srv, ctx, dummy, &req);

    for (int i = 0; i < 20; i++) {
      (void)femu_server_step(&srv, 5);
      femu_ui_ops.on_tick(&srv, ctx, 1000ULL + (uint64_t)i);
    }

    femu_ui_ops.destroy(ctx);
    femu_server_destroy(&srv);
    if (lfd >= 0) close(lfd);
  }

  /* wire: femu_grpc_encoding_valid */
  CHECK(femu_grpc_encoding_valid((const uint8_t *)"", 0U, 1U));
  CHECK(femu_grpc_encoding_valid((const uint8_t *)"gzip", 4U, 8U));
  CHECK(!femu_grpc_encoding_valid((const uint8_t *)"gzip", 4U, 4U));
  CHECK(!femu_grpc_encoding_valid((const uint8_t *)"a\x01b", 3U, 8U));
  CHECK(!femu_grpc_encoding_valid((const uint8_t *)"a\x7f" "b", 3U, 8U));

  /* wire: femu_grpc_tonic_escape */
  CHECK(!femu_grpc_tonic_escape('a'));
  CHECK(femu_grpc_tonic_escape(' '));
  CHECK(femu_grpc_tonic_escape(0x01U));
  CHECK(femu_grpc_tonic_escape(0x7FU));
  CHECK(femu_grpc_tonic_escape('"'));
  CHECK(femu_grpc_tonic_escape('#'));
  CHECK(femu_grpc_tonic_escape('%'));
  CHECK(femu_grpc_tonic_escape('<'));
  CHECK(femu_grpc_tonic_escape('>'));
  CHECK(femu_grpc_tonic_escape('`'));
  CHECK(femu_grpc_tonic_escape('?'));
  CHECK(femu_grpc_tonic_escape('{'));
  CHECK(femu_grpc_tonic_escape('}'));

  /* wire: FemuWireSpec_grpc_msg_needs_pct_encode */
  CHECK(!FemuWireSpec_grpc_msg_needs_pct_encode('a'));
  CHECK(!FemuWireSpec_grpc_msg_needs_pct_encode(' '));
  CHECK(FemuWireSpec_grpc_msg_needs_pct_encode('%'));
  CHECK(FemuWireSpec_grpc_msg_needs_pct_encode(0x1FU));
  CHECK(FemuWireSpec_grpc_msg_needs_pct_encode(0x7FU));

  /* wire: h2_is_trailers via femu_hpack_decode_request_headers */
  {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 8192U));
    uint8_t blk[256];
    size_t len;
    femu_h2_req_headers_t out;

    len = 0U;
    len += fn100_misc_hpack_lit(blk + len, ":method", "POST");
    len += fn100_misc_hpack_lit(blk + len, ":scheme", "http");
    len += fn100_misc_hpack_lit(blk + len, ":path", "/");
    len += fn100_misc_hpack_lit(blk + len, "te", "trailers");
    memset(&out, 0, sizeof(out));
    CHECK(femu_hpack_decode_request_headers(femu_slice_from_bytes(blk, len), &arena, &out) == FEMU_WIRE_OK);
    CHECK(femu_slice_eq(out.te, femu_slice_from_cstr("trailers")));

    len = 0U;
    len += fn100_misc_hpack_lit(blk + len, ":method", "POST");
    len += fn100_misc_hpack_lit(blk + len, ":scheme", "http");
    len += fn100_misc_hpack_lit(blk + len, ":path", "/");
    len += fn100_misc_hpack_lit(blk + len, "te", "gzip");
    memset(&out, 0, sizeof(out));
    CHECK(femu_hpack_decode_request_headers(femu_slice_from_bytes(blk, len), &arena, &out) == FEMU_WIRE_ERR_H2_PROTOCOL);

    len = 0U;
    len += fn100_misc_hpack_lit(blk + len, ":method", "POST");
    len += fn100_misc_hpack_lit(blk + len, ":scheme", "http");
    len += fn100_misc_hpack_lit(blk + len, ":path", "/");
    len += fn100_misc_hpack_lit(blk + len, "te", "trailerX");
    memset(&out, 0, sizeof(out));
    CHECK(femu_hpack_decode_request_headers(femu_slice_from_bytes(blk, len), &arena, &out) == FEMU_WIRE_ERR_H2_PROTOCOL);

    femu_arena_destroy(&arena);
  }
}

#define FEMU_TEST_SUITES_COV_FN100_MISC(X) \
  X(test_cov_fn100_misc_core) \
  X(test_cov_fn100_misc_hosting) \
  X(test_cov_fn100_misc_json_re2_runtime) \
  X(test_cov_fn100_misc_toml_ui_wire)
