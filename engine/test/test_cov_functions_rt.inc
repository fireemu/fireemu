/* Coverage suites for native/functions/femu_fn_runtime_rules.h and
 * native/functions/femu_functions_runtime.c.
 *
 * Included by test/test_main.c and registered via FEMU_TEST_SUITES_COV_FUNCTIONS_RT(X).
 */

#include "femu_eventarc.h"
#include "femu_eventarc_channels.h"
#include "femu_eventarc_port.h"
#include "femu_fn_runtime_rules.h"
#include "femu_functions_control_test.h"
#include "femu_functions_runtime.h"

#define FEMU_TEST_SUITES_COV_FUNCTIONS_RT(X) \
  X(test_cov_fn_rt_rules_bytes_and_http) \
  X(test_cov_fn_rt_rules_worker_and_dispatch) \
  X(test_cov_fn_rt_rules_console_and_ingress) \
  X(test_cov_fn_rt_unit_and_errors) \
  X(test_cov_fn_rt_loopback_http_and_control) \
  X(test_cov_fn_rt_strict_loopback)

/* --- Shared helpers (scoped with cov_fnrt_ prefix) --- */

static char g_cov_fnrt_resp[262144];
static char g_cov_fnrt_req[131072];

static void cov_fnrt_write_file(const char *dir, const char *name, const char *text) {
  char path[1024];
  int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
  CHECK(n > 0 && (size_t)n < sizeof(path));
  FILE *fp = fopen(path, "wb");
  CHECK(fp != NULL);
  size_t len = strlen(text);
  if (len > 0U) CHECK(fwrite(text, 1U, len, fp) == len);
  CHECK(fclose(fp) == 0);
}

static void cov_fnrt_rm_rf(const char *dir) {
  char cmd[1152];
  int n = snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
  CHECK(n > 0 && (size_t)n < sizeof(cmd));
  int rc = system(cmd);
  (void)rc;
}

static size_t cov_fnrt_http_exchange(femu_server_t *srv,
                                     uint16_t port,
                                     const char *method,
                                     const char *target,
                                     const char *extra_headers,
                                     const char *body,
                                     char *resp,
                                     size_t resp_cap) {
  size_t body_len = body != NULL ? strlen(body) : 0U;
  int n = snprintf(g_cov_fnrt_req, sizeof(g_cov_fnrt_req),
                   "%s %s HTTP/1.1\r\n"
                   "Host: 127.0.0.1:%u\r\n"
                   "Connection: close\r\n"
                   "%s"
                   "Content-Length: %zu\r\n\r\n",
                   method, target, (unsigned)port,
                   extra_headers != NULL ? extra_headers : "", body_len);
  CHECK(n > 0 && (size_t)n + body_len < sizeof(g_cov_fnrt_req));
  if (body_len > 0U) memcpy(g_cov_fnrt_req + (size_t)n, body, body_len);
  size_t req_len = (size_t)n + body_len;

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));

  size_t sent = 0U;
  size_t got = 0U;
  uint64_t deadline = femu_product_now_ms() + 10000U;
  bool peer_closed = false;
  while (!peer_closed && femu_product_now_ms() < deadline) {
    (void)femu_server_step(srv, 1);
    if (sent < req_len) {
      ssize_t w = write(fd, g_cov_fnrt_req + sent, req_len - sent);
      if (w > 0) sent += (size_t)w;
      else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINPROGRESS && errno != ENOTCONN) break;
    }
    if (got + 1U < resp_cap) {
      ssize_t r = read(fd, resp + got, resp_cap - 1U - got);
      if (r > 0) got += (size_t)r;
      else if (r == 0) peer_closed = true;
      else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINPROGRESS && errno != ENOTCONN) break;
    } else {
      break;
    }
  }
  close(fd);
  (void)femu_server_step(srv, 0);
  resp[got] = '\0';
  return got;
}

static uint16_t cov_fnrt_status(const char *resp) {
  unsigned code = 0U;
  if (sscanf(resp, "HTTP/1.1 %u ", &code) != 1) {
    fprintf(stderr, "cov_fnrt_status: malformed response [%s]\n", resp);
    CHECK(0);
  }
  return (uint16_t)code;
}

static const char *cov_fnrt_body(const char *resp) {
  const char *sep = strstr(resp, "\r\n\r\n");
  return sep != NULL ? sep + 4 : "";
}

static bool cov_fnrt_extract_json_str(const char *json, const char *key, char *out, size_t out_cap) {
  char pat[128];
  snprintf(pat, sizeof(pat), "\"%s\":\"", key);
  const char *p = strstr(json, pat);
  if (p == NULL) return false;
  p += strlen(pat);
  size_t i = 0U;
  while (p[i] != '\0' && p[i] != '"' && i + 1U < out_cap) {
    out[i] = p[i];
    i++;
  }
  if (p[i] != '"') return false;
  out[i] = '\0';
  return true;
}

typedef struct {
  int calls;
  bool last_options;
  uint16_t last_status;
  bool return_ok;
} cov_fnrt_send_head_state_t;

static cov_fnrt_send_head_state_t g_cov_fnrt_head_state;

static bool cov_fnrt_send_head_cb(femu_server_t *srv,
                                  femu_conn_t *c,
                                  const char *path,
                                  bool is_options,
                                  uint16_t status,
                                  femu_slice_t head) {
  (void)path;
  g_cov_fnrt_head_state.calls++;
  g_cov_fnrt_head_state.last_options = is_options;
  g_cov_fnrt_head_state.last_status = status;
  if (!g_cov_fnrt_head_state.return_ok) return false;
  return femu_server_send_conn_raw(srv, c, head.ptr, head.len, false);
}

/* --- Suite 1: femu_fn_runtime_rules.h (bytes, HTTP framing, buffers, counters) --- */

static FEMU_TEST_NOINLINE void test_cov_fn_rt_rules_bytes_and_http(void) {
  CHECK(femu_fn_rt_clip(3U, 10U) == 3U);
  CHECK(femu_fn_rt_clip(15U, 10U) == 10U);
  CHECK(femu_fn_rt_clip(0U, 0U) == 0U);

  const uint8_t sample[] = "  \tabc\t  ";
  CHECK(femu_fn_rt_find_byte(sample, 0U, 9U, 'b') == 4U);
  CHECK(femu_fn_rt_find_byte(sample, 0U, 9U, 'z') == 9U);
  CHECK(femu_fn_rt_find_byte(sample, 5U, 5U, 'a') == 5U);
  CHECK(femu_fn_rt_skip_byte(sample, 0U, 9U, ' ') == 2U);
  CHECK(femu_fn_rt_skip_byte(sample, 7U, 9U, ' ') == 9U);
  CHECK(femu_fn_rt_skip_ows(sample, 0U, 9U) == 3U);
  CHECK(femu_fn_rt_skip_ows(sample, 6U, 9U) == 9U);
  CHECK(femu_fn_rt_trim_ows(sample, 0U, 9U) == 6U);
  CHECK(femu_fn_rt_trim_ows(sample, 0U, 3U) == 0U);

  CHECK(femu_fn_rt_bytes_eq((const uint8_t *)"abc", 3U, (const uint8_t *)"abc", 3U));
  CHECK(!femu_fn_rt_bytes_eq((const uint8_t *)"abc", 3U, (const uint8_t *)"ab", 2U));
  CHECK(!femu_fn_rt_bytes_eq((const uint8_t *)"abc", 3U, (const uint8_t *)"abd", 3U));

  CHECK(femu_fn_rt_ascii_ieq((const uint8_t *)"AbC-9", 5U, (const uint8_t *)"aBc-9", 5U));
  CHECK(!femu_fn_rt_ascii_ieq((const uint8_t *)"AbC", 3U, (const uint8_t *)"aB", 2U));
  CHECK(!femu_fn_rt_ascii_ieq((const uint8_t *)"AZ", 2U, (const uint8_t *)"AY", 2U));

  CHECK(femu_fn_rt_field_text((const uint8_t *)"ok\tvalue~", 9U));
  CHECK(!femu_fn_rt_field_text((const uint8_t *)"bad\n", 4U));
  CHECK(!femu_fn_rt_field_text((const uint8_t *)"bad\x7f", 4U));

  uint8_t big_origin[1025];
  memset(big_origin, 'a', sizeof(big_origin));
  CHECK(!femu_fn_rt_origin_ok(big_origin, 0U));
  CHECK(femu_fn_rt_origin_ok(big_origin, 1024U));
  CHECK(!femu_fn_rt_origin_ok(big_origin, 1025U));
  CHECK(!femu_fn_rt_origin_ok((const uint8_t *)"http://a\tb", 10U));
  CHECK(!femu_fn_rt_origin_ok((const uint8_t *)"http://a\x7f", 9U));
  CHECK(femu_fn_rt_origin_ok((const uint8_t *)"https://example.com", 19U));

  const uint8_t head_ok[] = "HTTP/1.1 200 OK\r\nX: 1\r\n\r\nbody";
  CHECK(femu_fn_rt_head_end(head_ok, 3U) == 0U);
  CHECK(femu_fn_rt_head_end(head_ok, sizeof(head_ok) - 1U) == 25U);
  CHECK(femu_fn_rt_head_end((const uint8_t *)"HTTP/1.1 200 OK\r\nX: 1", 21U) == 0U);

  size_t end = 0U;
  CHECK(femu_fn_rt_line_scan((const uint8_t *)"abc\r\ndef", 0U, 8U, &end) && end == 3U);
  CHECK(!femu_fn_rt_line_scan((const uint8_t *)"abc\rdef", 0U, 7U, &end) && end == 3U);
  CHECK(!femu_fn_rt_line_scan((const uint8_t *)"abc\ndef", 0U, 7U, &end) && end == 3U);
  CHECK(femu_fn_rt_line_scan((const uint8_t *)"abc", 0U, 3U, &end) && end == 2U);
  CHECK(femu_fn_rt_line_scan((const uint8_t *)"a", 0U, 1U, &end) && end == 0U);

  CHECK(femu_fn_rt_field_line_end((const uint8_t *)"abc\r", 0U, 4U) == 3U);
  CHECK(femu_fn_rt_field_line_end((const uint8_t *)"abcd", 0U, 4U) == 4U);
  CHECK(femu_fn_rt_field_line_end((const uint8_t *)"\r", 1U, 1U) == 1U);

  CHECK(femu_fn_rt_status_code((const uint8_t *)"HTTP/1.1 200", 12U) == 200U);
  CHECK(femu_fn_rt_status_code((const uint8_t *)"HTTP/1.0 599 End", 16U) == 599U);
  CHECK(femu_fn_rt_status_code((const uint8_t *)"HTTP/1.1 20", 11U) == 0U);
  CHECK(femu_fn_rt_status_code((const uint8_t *)"HTTP/2.0 200", 12U) == 0U);
  CHECK(femu_fn_rt_status_code((const uint8_t *)"XXXX/1.1 200", 12U) == 0U);
  CHECK(femu_fn_rt_status_code((const uint8_t *)"HTTP/1.1 20a", 12U) == 0U);
  CHECK(femu_fn_rt_status_code((const uint8_t *)"HTTP/1.1 200X", 13U) == 0U);
  CHECK(femu_fn_rt_status_code((const uint8_t *)"HTTP/1.1 199", 12U) == 0U);
  CHECK(femu_fn_rt_status_code((const uint8_t *)"HTTP/1.1 600", 12U) == 0U);

  CHECK(femu_fn_rt_crlf_scan((const uint8_t *)"4\r\n", 3U, 0U, 0U, 8U, &end) == 1U && end == 1U);
  CHECK(femu_fn_rt_crlf_scan((const uint8_t *)"4\rX", 3U, 0U, 0U, 8U, &end) == 2U && end == 1U);
  CHECK(femu_fn_rt_crlf_scan((const uint8_t *)"4\r", 2U, 0U, 0U, 8U, &end) == 0U && end == 1U);
  CHECK(femu_fn_rt_crlf_scan((const uint8_t *)"456\r", 4U, 0U, 0U, 2U, &end) == 2U && end == 3U);
  CHECK(femu_fn_rt_crlf_scan((const uint8_t *)"4\n", 2U, 0U, 0U, 8U, &end) == 2U && end == 1U);
  CHECK(femu_fn_rt_crlf_scan((const uint8_t *)"abcdef", 6U, 0U, 0U, 3U, &end) == 2U && end == 4U);
  CHECK(femu_fn_rt_crlf_scan((const uint8_t *)"ab", 2U, 0U, 0U, 3U, &end) == 0U && end == 2U);
  CHECK(femu_fn_rt_crlf_scan((const uint8_t *)"abcd", 4U, 0U, 0U, 3U, &end) == 2U && end == 4U);

  CHECK(femu_fn_rt_hex_digit('0') == 0U);
  CHECK(femu_fn_rt_hex_digit('9') == 9U);
  CHECK(femu_fn_rt_hex_digit('a') == 10U);
  CHECK(femu_fn_rt_hex_digit('f') == 15U);
  CHECK(femu_fn_rt_hex_digit('A') == 10U);
  CHECK(femu_fn_rt_hex_digit('F') == 15U);
  CHECK(femu_fn_rt_hex_digit('g') == 16U);

  const uint8_t hexbuf[] = "1aF0;ext";
  CHECK(femu_fn_rt_hex_end(hexbuf, 0U, 8U) == 4U);
  CHECK(femu_fn_rt_hex_end(hexbuf, 0U, 4U) == 4U);

  uint64_t val = 0U;
  CHECK(!femu_fn_rt_hex_size(hexbuf, 0U, 0U, 1000U, &val) && val == 0U);
  CHECK(femu_fn_rt_hex_size(hexbuf, 0U, 4U, 0x1af0U, &val) && val == 0x1af0U);
  CHECK(!femu_fn_rt_hex_size(hexbuf, 0U, 4U, 0x1aefU, &val) && val == 0U);
  const uint8_t longhex[] = "00000000000000001";
  CHECK(!femu_fn_rt_hex_size(longhex, 0U, 17U, 100U, &val) && val == 0U);

  size_t at = 0U;
  CHECK(femu_fn_rt_chunk_ext_ok((const uint8_t *)" \t;a=1", 0U, 6U, &at) && at == 2U);
  CHECK(femu_fn_rt_chunk_ext_ok((const uint8_t *)" \t", 0U, 2U, &at) && at == 2U);
  CHECK(!femu_fn_rt_chunk_ext_ok((const uint8_t *)" x", 0U, 2U, &at) && at == 1U);

  CHECK(femu_fn_rt_crlf_at((const uint8_t *)"xx\r\n", 4U, 2U));
  CHECK(!femu_fn_rt_crlf_at((const uint8_t *)"xx\r\n", 4U, 3U));
  CHECK(!femu_fn_rt_crlf_at((const uint8_t *)"xx\r\n", 4U, 4U));
  CHECK(!femu_fn_rt_crlf_at((const uint8_t *)"xx\rX", 4U, 2U));

  CHECK(femu_fn_rt_chunk_room(10U, 5U, 7U, 15U) == 2U);
  CHECK(femu_fn_rt_chunk_room(10U, 5U, 6U, 15U) == 1U);
  CHECK(femu_fn_rt_chunk_room(10U, 6U, 100U, 15U) == 0U);

  CHECK(femu_fn_rt_no_body(true, 200U));
  CHECK(femu_fn_rt_no_body(false, 204U));
  CHECK(femu_fn_rt_no_body(false, 304U));
  CHECK(!femu_fn_rt_no_body(false, 200U));

  CHECK(femu_fn_rt_framing(true, true, true) == 0U);
  CHECK(femu_fn_rt_framing(false, true, true) == 1U);
  CHECK(femu_fn_rt_framing(false, false, true) == 2U);
  CHECK(femu_fn_rt_framing(false, false, false) == 3U);

  uint64_t total = 0U;
  CHECK(femu_fn_rt_length_frame(100U, 40U, 60U, &total) && total == 100U);
  CHECK(!femu_fn_rt_length_frame(99U, 40U, 60U, &total) && total == 0U);

  CHECK(femu_fn_rt_eof_completes(1U, true, false, false, false));
  CHECK(!femu_fn_rt_eof_completes(0U, true, false, false, false));
  CHECK(!femu_fn_rt_eof_completes(1U, false, false, false, false));
  CHECK(!femu_fn_rt_eof_completes(1U, true, true, false, false));
  CHECK(!femu_fn_rt_eof_completes(1U, true, false, true, false));
  CHECK(!femu_fn_rt_eof_completes(1U, true, false, false, true));

  CHECK(femu_fn_rt_close_after(false, true, false, false));
  CHECK(femu_fn_rt_close_after(true, false, false, false));
  CHECK(!femu_fn_rt_close_after(true, true, false, false));
  CHECK(!femu_fn_rt_close_after(true, false, true, false));
  CHECK(!femu_fn_rt_close_after(true, false, false, true));

  CHECK(!femu_fn_rt_head_relayable(0U, 10U));
  CHECK(femu_fn_rt_head_relayable(10U, 10U));
  CHECK(!femu_fn_rt_head_relayable(11U, 10U));
  CHECK(femu_fn_rt_wire_len(42U, 100U) == 42U);
  CHECK(femu_fn_rt_wire_len(0U, 100U) == 100U);

  CHECK(femu_fn_rt_stream_step(false, 0U, 10U, false, false, false) == 0U);
  CHECK(femu_fn_rt_stream_step(true, 11U, 10U, false, false, false) == 0U);
  CHECK(femu_fn_rt_stream_step(true, 5U, 10U, true, false, true) == 1U);
  CHECK(femu_fn_rt_stream_step(true, 5U, 10U, false, false, true) == 3U);
  CHECK(femu_fn_rt_stream_step(true, 5U, 10U, false, true, true) == 0U);
  CHECK(femu_fn_rt_stream_step(true, 5U, 10U, false, true, false) == 2U);

  uint64_t ncap = 0U;
  CHECK(femu_fn_rt_grow_cap(5U, 5U, 16U, 8U, 100U, &ncap) == 0U && ncap == 16U);
  CHECK(femu_fn_rt_grow_cap(0U, 10U, 0U, 8U, 100U, &ncap) == 1U && ncap == 16U);
  CHECK(femu_fn_rt_grow_cap(0U, 10U, 0U, 8U, 12U, &ncap) == 1U && ncap == 12U);
  CHECK(femu_fn_rt_grow_cap(50U, 60U, 64U, 8U, 100U, &ncap) == 2U && ncap == 64U);
  CHECK(femu_fn_rt_grow_cap(0U, 101U, 0U, 8U, 100U, &ncap) == 2U && ncap == 0U);

  CHECK(femu_fn_rt_write_step(0, false, false) == 0U);
  CHECK(femu_fn_rt_write_step(-1, true, false) == 1U);
  CHECK(femu_fn_rt_write_step(-1, false, true) == 2U);
  CHECK(femu_fn_rt_write_step(-1, false, false) == 3U);
  CHECK(femu_fn_rt_read_step(5, false, false) == 0U);
  CHECK(femu_fn_rt_read_step(0, false, false) == 4U);
  CHECK(femu_fn_rt_read_step(-1, true, false) == 1U);
  CHECK(femu_fn_rt_read_step(-1, false, true) == 2U);
  CHECK(femu_fn_rt_read_step(-1, false, false) == 3U);

  CHECK(femu_fn_rt_sat_inc(5U) == 6U);
  CHECK(femu_fn_rt_sat_inc(UINT64_MAX) == UINT64_MAX);
  CHECK(femu_fn_rt_ring_slot(7U, 5U, 10U) == 2U);
  CHECK(femu_fn_rt_causal_probe(5U, 5U) == 1U);
  CHECK(femu_fn_rt_causal_probe(4U, 5U) == 2U);
  CHECK(femu_fn_rt_causal_probe(6U, 5U) == 0U);
  CHECK(femu_fn_rt_printed(9, 10U));
  CHECK(!femu_fn_rt_printed(10, 10U));
  CHECK(!femu_fn_rt_printed(-1, 10U));
  CHECK(femu_fn_rt_printed_len(-1, 10U) == 0U);
  CHECK(femu_fn_rt_printed_len(0, 10U) == 0U);
  CHECK(femu_fn_rt_printed_len(5, 10U) == 5U);
  CHECK(femu_fn_rt_printed_len(12, 10U) == 9U);

  uint32_t last = 0U;
  CHECK(femu_fn_rt_swap_remove(0U, 3U, &last) && last == 2U);
  CHECK(!femu_fn_rt_swap_remove(2U, 3U, &last) && last == 2U);

  CHECK(femu_fn_rt_json_escape('"') == '"');
  CHECK(femu_fn_rt_json_escape('\\') == '\\');
  CHECK(femu_fn_rt_json_escape('\b') == 'b');
  CHECK(femu_fn_rt_json_escape('\f') == 'f');
  CHECK(femu_fn_rt_json_escape('\n') == 'n');
  CHECK(femu_fn_rt_json_escape('\r') == 'r');
  CHECK(femu_fn_rt_json_escape('\t') == 't');
  CHECK(femu_fn_rt_json_escape(1U) == 'u');
  CHECK(femu_fn_rt_json_escape('A') == 0U);

  CHECK(femu_fn_rt_diag_end((const uint8_t *)"ok\x01x", 0U, 4U) == 2U);
  CHECK(femu_fn_rt_diag_end((const uint8_t *)"ok\x7f", 0U, 3U) == 2U);
  CHECK(femu_fn_rt_diag_end((const uint8_t *)"ok!", 0U, 3U) == 3U);
  CHECK(femu_fn_rt_trim_byte((const uint8_t *)"ab==", 0U, 4U, '=') == 2U);
  CHECK(femu_fn_rt_trim_byte((const uint8_t *)"===", 0U, 3U, '=') == 0U);

  CHECK(femu_fn_rt_frac_cut((const uint8_t *)"123000", 6U, 6U) == 3U);
  CHECK(femu_fn_rt_frac_cut((const uint8_t *)"000000", 6U, 6U) == 0U);
  CHECK(femu_fn_rt_frac_cut((const uint8_t *)"123456", 6U, 6U) == 6U);
  CHECK(femu_fn_rt_frac_cut((const uint8_t *)"000", 3U, 3U) == 0U);
  CHECK(femu_fn_rt_frac_cut((const uint8_t *)"120", 3U, 3U) == 3U);
  CHECK(femu_fn_rt_frac_digit((const uint8_t *)"789", 3U, 1U) == '8');
  CHECK(femu_fn_rt_frac_digit((const uint8_t *)"789", 3U, 5U) == '0');
}

/* --- Suite 2: femu_fn_runtime_rules.h (worker, dispatch, events, tasks) --- */

static FEMU_TEST_NOINLINE void test_cov_fn_rt_rules_worker_and_dispatch(void) {
  CHECK(femu_fn_rt_abort_plan(true, true, true) == 1U);
  CHECK(femu_fn_rt_abort_plan(false, true, false) == 14U);
  CHECK(femu_fn_rt_abort_plan(false, false, true) == 9U);
  CHECK(femu_fn_rt_worker_group(12, 40) == 40);
  CHECK(femu_fn_rt_worker_group(12, 1) == 12);
  CHECK(femu_fn_rt_pid_live(2));
  CHECK(!femu_fn_rt_pid_live(1));
  CHECK(!femu_fn_rt_pid_live(-5));
  CHECK(femu_fn_rt_drain_due(2U, 3U, true));
  CHECK(!femu_fn_rt_drain_due(0U, 3U, true));
  CHECK(!femu_fn_rt_drain_due(3U, 3U, true));
  CHECK(!femu_fn_rt_drain_due(2U, 3U, false));

  CHECK(femu_fn_rt_manifest_class(false, 0U, true, 1U, false) == 1U);
  CHECK(femu_fn_rt_manifest_class(true, 1U, false, 0U, false) == 1U);
  CHECK(femu_fn_rt_manifest_class(true, 0U, true, 2U, false) == 1U);
  CHECK(femu_fn_rt_manifest_class(false, 0U, true, 0U, false) == 0U);
  CHECK(femu_fn_rt_manifest_class(true, 1U, true, 1U, true) == 2U);
  CHECK(femu_fn_rt_manifest_class(true, 1U, true, 1U, false) == 3U);

  CHECK(femu_fn_rt_blocking_choice(0U, true, false, false) == 1U);
  CHECK(femu_fn_rt_blocking_choice(2U, true, false, false) == 2U);
  CHECK(femu_fn_rt_blocking_choice(1U, false, false, false) == 3U);
  CHECK(femu_fn_rt_blocking_choice(1U, true, true, false) == 4U);
  CHECK(femu_fn_rt_blocking_choice(1U, true, true, true) == 0U);
  CHECK(femu_fn_rt_blocking_same(true, true, 1U, 1U, true, true, false, false, true, true));
  CHECK(!femu_fn_rt_blocking_same(false, true, 1U, 1U, true, true, false, false, true, true));
  CHECK(!femu_fn_rt_blocking_same(true, true, 1U, 2U, true, true, false, false, true, true));
  CHECK(!femu_fn_rt_blocking_same(true, true, 1U, 1U, true, false, false, false, true, true));

  CHECK(femu_fn_rt_attempts_override(3U, true, 2U));
  CHECK(!femu_fn_rt_attempts_override(0U, true, 2U));
  CHECK(!femu_fn_rt_attempts_override(3U, false, 2U));
  CHECK(!femu_fn_rt_attempts_override(3U, true, 7U));
  CHECK(femu_fn_rt_appcheck_report(false, false, false, false) == 0U);
  CHECK(femu_fn_rt_appcheck_report(true, true, false, false) == 3U);
  CHECK(femu_fn_rt_appcheck_report(true, false, false, false) == 1U);
  CHECK(femu_fn_rt_appcheck_report(true, false, true, false) == 2U);
  CHECK(femu_fn_rt_appcheck_report(true, false, true, true) == 3U);

  CHECK(femu_fn_rt_attempt_form(true, 1U) == 0U);
  CHECK(femu_fn_rt_attempt_form(false, 1U) == 1U);
  CHECK(femu_fn_rt_attempt_form(false, 2U) == 2U);
  CHECK(femu_fn_rt_outcome_form(true, true, false, false) == 0U);
  CHECK(femu_fn_rt_outcome_form(false, false, true, false) == 1U);
  CHECK(femu_fn_rt_outcome_form(false, false, false, true) == 2U);
  CHECK(femu_fn_rt_outcome_form(false, false, false, false) == 3U);

  CHECK(femu_fn_rt_settle_plan(false, true, true, true, false, true, true, true, true, true, true) == 0U);
  CHECK(femu_fn_rt_settle_plan(true, true, true, false, false, true, false, false, true, true, true) == 55U);
  CHECK(femu_fn_rt_settle_plan(true, false, true, false, true, false, true, true, false, false, false) == 10U);
  CHECK(femu_fn_rt_delay_until(100U, 40U) == 60U);
  CHECK(femu_fn_rt_delay_until(40U, 100U) == 0U);
  CHECK(femu_fn_rt_signature(0U, 1U) == 0U);
  CHECK(femu_fn_rt_signature(7U, 2U) == 0U);
  CHECK(femu_fn_rt_signature(7U, 1U) == 1U);
  CHECK(femu_fn_rt_signature(2U, 1U) == 1U);
  CHECK(femu_fn_rt_signature(2U, 2U) == 2U);

  CHECK(femu_fn_rt_owner_index(true, 0, 2U));
  CHECK(!femu_fn_rt_owner_index(true, 2, 2U));
  CHECK(!femu_fn_rt_owner_index(true, -1, 2U));
  CHECK(!femu_fn_rt_owner_index(false, 0, 2U));

  CHECK(femu_fn_rt_snapshot_name_ok((const uint8_t *)"fireemu-python-1", 16U));
  CHECK(!femu_fn_rt_snapshot_name_ok((const uint8_t *)"fireemu-python-", 15U));
  CHECK(!femu_fn_rt_snapshot_name_ok((const uint8_t *)"fireemu-other--1", 16U));
  CHECK(!femu_fn_rt_snapshot_name_ok((const uint8_t *)"fireemu-python-/a", 17U));
  CHECK(!femu_fn_rt_snapshot_name_ok((const uint8_t *)"fireemu-python-\0a", 17U));

  CHECK(femu_fn_rt_port_value(true, 0));
  CHECK(femu_fn_rt_port_value(true, 65535));
  CHECK(!femu_fn_rt_port_value(true, 65536));
  CHECK(!femu_fn_rt_port_value(true, -1));
  CHECK(!femu_fn_rt_port_value(false, 80));

  CHECK(femu_fn_rt_activation(false, true, 2, 1U, true) == 0U);
  CHECK(femu_fn_rt_activation(true, false, 2, 1U, true) == 0U);
  CHECK(femu_fn_rt_activation(true, true, 0, 0U, true) == 0U);
  CHECK(femu_fn_rt_activation(true, true, 3, 1U, true) == 0U);
  CHECK(femu_fn_rt_activation(true, true, 2, 1U, false) == 1U);
  CHECK(femu_fn_rt_activation(true, true, 2, 1U, true) == 2U);

  uint64_t ns = 0U;
  uint32_t nr = 0U;
  CHECK(femu_fn_rt_restart_plan(1000U, 2000U, 5U, &ns, &nr) && ns == 1000U && nr == 1U);
  CHECK(femu_fn_rt_restart_plan(40000U, 1000U, 5U, &ns, &nr) && ns == 40000U && nr == 1U);
  CHECK(femu_fn_rt_restart_plan(5000U, 1000U, 4U, &ns, &nr) && ns == 1000U && nr == 5U);
  CHECK(!femu_fn_rt_restart_plan(5000U, 1000U, 5U, &ns, &nr) && ns == 1000U && nr == 5U);

  CHECK(femu_fn_rt_stderr_byte('\n', 0U, 10U) == 0U);
  CHECK(femu_fn_rt_stderr_byte('a', 8U, 10U) == 1U);
  CHECK(femu_fn_rt_stderr_byte('a', 9U, 10U) == 2U);
  CHECK(femu_fn_rt_stderr_byte('\r', 0U, 10U) == 2U);

  CHECK(femu_fn_rt_hello_wait(false, false, false, true));
  CHECK(!femu_fn_rt_hello_wait(true, false, false, true));
  CHECK(!femu_fn_rt_hello_wait(false, true, false, true));
  CHECK(!femu_fn_rt_hello_wait(false, false, true, true));
  CHECK(!femu_fn_rt_hello_wait(false, false, false, false));
  CHECK(femu_fn_rt_hello_failure(true, true) == 0U);
  CHECK(femu_fn_rt_hello_failure(false, true) == 1U);
  CHECK(femu_fn_rt_hello_failure(false, false) == 2U);

  CHECK(femu_fn_rt_mask_step(false, true, 0, true) == 2U);
  CHECK(femu_fn_rt_mask_step(true, false, 0, true) == 1U);
  CHECK(femu_fn_rt_mask_step(true, true, -1, false) == 1U);
  CHECK(femu_fn_rt_mask_step(true, true, 1, false) == 2U);
  CHECK(femu_fn_rt_mask_step(true, true, 0, true) == 0U);
  CHECK(femu_fn_rt_mask_step(true, true, 0, false) == 3U);

  CHECK(femu_fn_rt_items_fit(2U, 3U, 4U, 20U));
  CHECK(!femu_fn_rt_items_fit(2U, 4U, 4U, 20U));
  CHECK(!femu_fn_rt_items_fit(UINT64_MAX, 1U, 1U, UINT64_MAX));
  CHECK(femu_fn_rt_frame_admits(true, 10U, 10U));
  CHECK(!femu_fn_rt_frame_admits(false, 10U, 10U));
  CHECK(!femu_fn_rt_frame_admits(true, 0U, 10U));
  CHECK(!femu_fn_rt_frame_admits(true, 11U, 10U));
  CHECK(femu_fn_rt_copy_staged(true, 1U, 2U));
  CHECK(!femu_fn_rt_copy_staged(true, 2U, 2U));
  CHECK(!femu_fn_rt_copy_staged(false, 1U, 2U));
  CHECK(femu_fn_rt_has_prefix((const uint8_t *)"hello", 5U, (const uint8_t *)"he", 2U));
  CHECK(!femu_fn_rt_has_prefix((const uint8_t *)"h", 1U, (const uint8_t *)"he", 2U));
  CHECK(!femu_fn_rt_has_prefix((const uint8_t *)"ha", 2U, (const uint8_t *)"he", 2U));
  CHECK(!femu_fn_rt_key_has_generation(0U));
  CHECK(!femu_fn_rt_key_has_generation(1U));
  CHECK(!femu_fn_rt_key_has_generation(8U));
  CHECK(femu_fn_rt_key_has_generation(2U));
  CHECK(femu_fn_rt_kind_is(3U, 3U) && !femu_fn_rt_kind_is(3U, 4U));

  int64_t mid = 0;
  CHECK(!femu_fn_rt_bisect(5, 5, &mid) && mid == 5);
  CHECK(!femu_fn_rt_bisect(5, 6, &mid) && mid == 5);
  CHECK(femu_fn_rt_bisect(0, 10, &mid) && mid == 5);
  CHECK(femu_fn_rt_bisect(-10, -2, &mid) && mid == -6);
  CHECK(femu_fn_rt_bisect(-5, 3, &mid) && mid == -1);
  CHECK(femu_fn_rt_bisect(-2, 5, &mid) && mid == 1);
  CHECK(femu_fn_rt_bisect(-5, 4, &mid) && mid == -1);

  CHECK(femu_fn_rt_cursor_passed(7U, true, 10, 9));
  CHECK(!femu_fn_rt_cursor_passed(7U, true, 9, 9));
  CHECK(!femu_fn_rt_cursor_passed(6U, true, 10, 9));
  CHECK(femu_fn_rt_counts_busy(false, 0U));
  CHECK(femu_fn_rt_counts_busy(true, 2U));
  CHECK(!femu_fn_rt_counts_busy(true, 1U));
  CHECK(femu_fn_rt_overlap_mode(3U, true) == 3U);
  CHECK(femu_fn_rt_overlap_mode(0U, true) == 5U);
  CHECK(femu_fn_rt_overlap_mode(0U, false) == 1U);
  CHECK(femu_fn_rt_overlap_refusal(2U, false) == 0U);
  CHECK(femu_fn_rt_overlap_refusal(2U, true) == 1U);
  CHECK(femu_fn_rt_overlap_refusal(4U, true) == 2U);
  CHECK(femu_fn_rt_overlap_refusal(1U, true) == 0U);

  CHECK(femu_fn_rt_dispatch_gate(4U, 4U, false, 0U, 2U, false, false) == 0U);
  CHECK(femu_fn_rt_dispatch_gate(1U, 4U, true, 2U, 2U, false, true) == 3U);
  CHECK(femu_fn_rt_dispatch_gate(1U, 4U, false, 2U, 2U, false, false) == 0U);
  CHECK(femu_fn_rt_dispatch_gate(1U, 4U, false, 0U, 2U, true, true) == 1U);
  CHECK(femu_fn_rt_dispatch_gate(1U, 4U, false, 0U, 2U, false, true) == 0U);
  CHECK(femu_fn_rt_dispatch_gate(1U, 4U, false, 0U, 2U, false, false) == 2U);
  CHECK(femu_fn_rt_task_slot(1U, 10U, 2U, 10U, 2U));
  CHECK(femu_fn_rt_task_slot(0U, 1U, 2U, 1U, 2U));
  CHECK(!femu_fn_rt_task_slot(0U, 2U, 2U, 1U, 2U));
  CHECK(femu_fn_rt_turn_distance(4U, 2U, 5U) == 2U);
  CHECK(femu_fn_rt_turn_distance(1U, 3U, 5U) == 3U);
  CHECK(femu_fn_rt_task_waiting(true, 0U, 0U));
  CHECK(!femu_fn_rt_task_waiting(true, 0U, 1U));
  CHECK(femu_fn_rt_capacity_use(true, 0U, 1U, 0U, 2U) == 3U);
  CHECK(femu_fn_rt_capacity_use(true, 0U, 0U, 0U, 2U) == 0U);
  CHECK(femu_fn_rt_capacity_use(false, 2U, 0U, 0U, 2U) == 1U);
  CHECK(femu_fn_rt_capacity_use(false, 0U, 0U, 0U, 2U) == 2U);
  CHECK(femu_fn_rt_capacity_use(false, 1U, 0U, 0U, 2U) == 0U);

  CHECK(femu_fn_rt_attempt_expired(2U, 10U, 10U));
  CHECK(!femu_fn_rt_attempt_expired(2U, 11U, 10U));
  CHECK(femu_fn_rt_fault_due(2U, 10U, 10U));
  CHECK(!femu_fn_rt_fault_due(2U, 0U, 10U));
  CHECK(femu_fn_rt_proxy_tick(false, true, true, 100U, 50U) == 0U);
  CHECK(femu_fn_rt_proxy_tick(true, true, true, 10U, 50U) == 1U);
  CHECK(femu_fn_rt_proxy_tick(true, false, false, 50U, 50U) == 2U);
  CHECK(femu_fn_rt_proxy_tick(true, false, false, 49U, 50U) == 0U);
  CHECK(femu_fn_rt_pipe_tag(true, false, false) == 1U);
  CHECK(femu_fn_rt_pipe_tag(false, true, false) == 2U);
  CHECK(femu_fn_rt_pipe_tag(false, false, true) == 3U);
  CHECK(femu_fn_rt_pipe_tag(false, false, false) == 0U);

  bool own = false;
  CHECK(femu_fn_rt_blocking_wait(12000U, false, 7000U, &own) == 12000U && own);
  CHECK(femu_fn_rt_blocking_wait(5000U, true, 7000U, &own) == 5000U && own);
  CHECK(femu_fn_rt_blocking_wait(0U, true, 7000U, &own) == 7000U && !own);
  CHECK(femu_fn_rt_blocking_wait(9000U, true, 7000U, &own) == 7000U && !own);

  CHECK(femu_fn_rt_merge_side(false, true, 0) == 2U);
  CHECK(femu_fn_rt_merge_side(true, false, 0) == 1U);
  CHECK(femu_fn_rt_merge_side(true, true, -1) == 1U);
  CHECK(femu_fn_rt_merge_side(true, true, 1) == 2U);
  CHECK(femu_fn_rt_merge_side(true, true, 0) == 3U);
  CHECK(femu_fn_rt_ends_after((const uint8_t *)"a.json", 6U, (const uint8_t *)".json", 5U));
  CHECK(!femu_fn_rt_ends_after((const uint8_t *)".json", 5U, (const uint8_t *)".json", 5U));
  CHECK(!femu_fn_rt_ends_after((const uint8_t *)"a.xml!", 6U, (const uint8_t *)".json", 5U));
  CHECK(femu_fn_rt_database_served(12U, 1U, false));
  CHECK(femu_fn_rt_database_served(12U, 2U, true));
  CHECK(!femu_fn_rt_database_served(12U, 2U, false));
  CHECK(!femu_fn_rt_database_served(1U, 1U, true));
  CHECK(femu_fn_rt_deliveries_fit(10U, 3U, 30U));
  CHECK(!femu_fn_rt_deliveries_fit(10U, 0U, 30U));
  CHECK(!femu_fn_rt_deliveries_fit(11U, 3U, 30U));
  CHECK(femu_fn_rt_hold_event(false, 0U, 5U) == 1U);
  CHECK(femu_fn_rt_hold_event(true, 5U, 5U) == 2U);
  CHECK(femu_fn_rt_hold_event(true, 4U, 5U) == 0U);
  CHECK(femu_fn_rt_storage_instant(0U, false) == 0U);
  CHECK(femu_fn_rt_storage_instant(3U, true) == 1U);
  CHECK(femu_fn_rt_storage_instant(3U, false) == 2U);

  CHECK(femu_fn_rt_event_type_ok((const uint8_t *)"a.b_c-1Z", 8U));
  CHECK(!femu_fn_rt_event_type_ok((const uint8_t *)"", 0U));
  CHECK(!femu_fn_rt_event_type_ok((const uint8_t *)"bad/type", 8U));
  uint64_t sum = 0U;
  CHECK(femu_fn_rt_add_bytes(10U, 5U, &sum) && sum == 15U);
  CHECK(!femu_fn_rt_add_bytes(UINT64_MAX - 2U, 3U, &sum) && sum == UINT64_MAX - 2U);
  CHECK(femu_fn_rt_quota_admits(1U, 5U, 10U, 20U, 10U));
  CHECK(!femu_fn_rt_quota_admits(5U, 5U, 10U, 20U, 1U));
  CHECK(!femu_fn_rt_quota_admits(1U, 5U, 10U, 20U, 11U));
  CHECK(femu_fn_rt_channel_form(true, true) == 0U);
  CHECK(femu_fn_rt_channel_form(false, true) == 1U);
  CHECK(femu_fn_rt_channel_form(false, false) == 2U);
  CHECK(femu_fn_rt_is_http(0U) && femu_fn_rt_is_http(1U) && !femu_fn_rt_is_http(2U));

  CHECK(!femu_fn_rt_name_expired(1000U, 10U, UINT64_MAX));
  CHECK(!femu_fn_rt_name_expired(5U, 10U, 1U));
  CHECK(femu_fn_rt_name_expired(15U, 10U, 5U));
  CHECK(!femu_fn_rt_name_expired(14U, 10U, 5U));
  CHECK(femu_fn_rt_name_hold(true, 42U, true, true) == 42U);
  CHECK(femu_fn_rt_name_hold(false, 0U, false, false) == UINT64_MAX);
  CHECK(femu_fn_rt_name_hold(false, 0U, true, true) == 3600000U);
  CHECK(femu_fn_rt_name_hold(false, 0U, true, false) == 0U);
  CHECK(femu_fn_rt_retire_mode(10U, true) == 0U);
  CHECK(femu_fn_rt_retire_mode(0U, true) == 1U);
  CHECK(femu_fn_rt_retire_mode(0U, false) == 2U);
  CHECK(femu_fn_rt_name_evicts(5U, 5U, 1U, 0U, 100U));
  CHECK(femu_fn_rt_name_evicts(1U, 5U, 1U, 101U, 100U));
  CHECK(femu_fn_rt_name_evicts(1U, 5U, 11U, 90U, 100U));
  CHECK(!femu_fn_rt_name_evicts(1U, 5U, 10U, 90U, 100U));
  CHECK(femu_fn_rt_task_stat(0U, 4U) == 0U);
  CHECK(femu_fn_rt_task_stat(1U, 4U) == 1U);
  CHECK(femu_fn_rt_task_stat(1U, 5U) == 2U);

  CHECK(femu_fn_rt_rpc_code(200U) == 0U);
  CHECK(femu_fn_rt_rpc_code(299U) == 0U);
  CHECK(femu_fn_rt_rpc_code(400U) == 3U);
  CHECK(femu_fn_rt_rpc_code(401U) == 16U);
  CHECK(femu_fn_rt_rpc_code(403U) == 7U);
  CHECK(femu_fn_rt_rpc_code(404U) == 5U);
  CHECK(femu_fn_rt_rpc_code(409U) == 6U);
  CHECK(femu_fn_rt_rpc_code(429U) == 8U);
  CHECK(femu_fn_rt_rpc_code(500U) == 13U);
  CHECK(femu_fn_rt_rpc_code(501U) == 12U);
  CHECK(femu_fn_rt_rpc_code(503U) == 14U);
  CHECK(femu_fn_rt_rpc_code(504U) == 4U);
  CHECK(femu_fn_rt_rpc_code(418U) == 2U);

  CHECK(femu_fn_rt_status_index(200U) == 1U);
  CHECK(femu_fn_rt_status_index(400U) == 2U);
  CHECK(femu_fn_rt_status_index(404U) == 3U);
  CHECK(femu_fn_rt_status_index(409U) == 4U);
  CHECK(femu_fn_rt_status_index(429U) == 5U);
  CHECK(femu_fn_rt_status_index(503U) == 6U);
  CHECK(femu_fn_rt_status_index(504U) == 7U);
  CHECK(femu_fn_rt_status_index(500U) == 0U);

  uint32_t digits = 0U;
  CHECK(femu_fn_rt_frac_form(0U, &digits) == 0U && digits == 0U);
  CHECK(femu_fn_rt_frac_form(250000000U, &digits) == 3U && digits == 250U);
  CHECK(femu_fn_rt_frac_form(250001000U, &digits) == 6U && digits == 250001U);
  CHECK(femu_fn_rt_frac_form(250001002U, &digits) == 9U && digits == 250001002U);

  uint32_t first = 0U;
  CHECK(femu_fn_rt_violations(true, true, &first) == 2U && first == 0U);
  CHECK(femu_fn_rt_violations(false, false, &first) == 1U && first == 1U);
  CHECK(femu_fn_rt_id_fits((const uint8_t *)"abc", 3U, 4U));
  CHECK(!femu_fn_rt_id_fits((const uint8_t *)"", 0U, 4U));
  CHECK(!femu_fn_rt_id_fits((const uint8_t *)"abcd", 4U, 4U));
  CHECK(!femu_fn_rt_id_fits((const uint8_t *)"a\0c", 3U, 5U));

  CHECK(femu_fn_rt_releases_name(false, false));
  CHECK(!femu_fn_rt_releases_name(true, false));
  CHECK(!femu_fn_rt_releases_name(false, true));
  CHECK(femu_fn_rt_body_verdict(false, false, true) == 2U);
  CHECK(femu_fn_rt_body_verdict(false, false, false) == 1U);
  CHECK(femu_fn_rt_body_verdict(true, false, false) == 0U);
  CHECK(femu_fn_rt_task_shape(true, false, false, false) == 1U);
  CHECK(femu_fn_rt_task_shape(false, false, false, false) == 2U);
  CHECK(femu_fn_rt_task_shape(false, true, false, false) == 3U);
  CHECK(femu_fn_rt_task_shape(false, true, true, false) == 0U);

  int64_t chosen = 0;
  uint64_t whole = 0U;
  CHECK(femu_fn_rt_task_deadline(0, 0U, 600, &chosen, &whole) && chosen == 600 && whole == 600U);
  CHECK(femu_fn_rt_task_deadline(20, 1U, 600, &chosen, &whole) && chosen == 20 && whole == 21U);
  CHECK(!femu_fn_rt_task_deadline(14, 0U, 600, &chosen, &whole) && whole == 0U);
  CHECK(!femu_fn_rt_task_deadline(1800, 1U, 600, &chosen, &whole) && whole == 0U);
  CHECK(femu_fn_rt_task_deadline(1800, 0U, 600, &chosen, &whole) && whole == 1800U);

  CHECK(femu_fn_rt_floor_rem(-1, 5) == 4);
  CHECK(femu_fn_rt_floor_rem(3, 5) == 3);
  uint32_t lim = 0U;
  CHECK(femu_fn_rt_task_attempts(0U, 0U, &lim) == 1U && lim == 1U);
  CHECK(femu_fn_rt_task_attempts(3U, 10U, &lim) == UINT32_MAX && lim == 3U);
  CHECK(femu_fn_rt_name_conflict(0U, true) == 0U);
  CHECK(femu_fn_rt_name_conflict(3U, false) == 1U);
  CHECK(femu_fn_rt_name_conflict(1U, false) == 2U);
  CHECK(femu_fn_rt_name_conflict(1U, true) == 3U);
  CHECK(femu_fn_rt_name_conflict(2U, true) == 4U);

  CHECK(femu_fn_rt_tasks_path(6U, true) == 1U);
  CHECK(femu_fn_rt_tasks_path(7U, true) == 0U);
  CHECK(femu_fn_rt_tasks_path(7U, false) == 2U);
  CHECK(femu_fn_rt_tasks_path(8U, false) == 3U);
  CHECK(femu_fn_rt_tasks_path(5U, false) == 0U);

  CHECK(femu_fn_rt_tasks_media(true, true, true, true, true) == 0U);
  CHECK(femu_fn_rt_tasks_media(false, true, true, false, false) == 1U);
  CHECK(femu_fn_rt_tasks_media(false, false, true, false, true) == 2U);
  CHECK(femu_fn_rt_tasks_media(false, false, false, true, false) == 3U);
  CHECK(femu_fn_rt_tasks_media(false, false, false, false, false) == 4U);

  CHECK(femu_fn_rt_enqueue_plan(true, false, true) == 0U);
  CHECK(femu_fn_rt_enqueue_plan(false, false, true) == 5U);
  CHECK(femu_fn_rt_enqueue_plan(false, true, true) == 4U);
  CHECK(femu_fn_rt_enqueue_plan(false, false, false) == 2U);
  CHECK(femu_fn_rt_enqueue_plan(false, true, false) == 0U);
}

/* --- Suite 3: femu_fn_runtime_rules.h (console, ingress, control, sweeps, reports) --- */

static FEMU_TEST_NOINLINE void test_cov_fn_rt_rules_console_and_ingress(void) {
  CHECK(femu_fn_rt_first_cursor(10U, 4U) == 6U);
  uint64_t from = 0U;
  bool trunc = false;
  CHECK(femu_fn_rt_log_resume(true, 10U, 5U, &from, &trunc) && from == 5U && trunc);
  CHECK(femu_fn_rt_log_resume(false, 2U, 5U, &from, &trunc) && from == 5U && trunc);
  CHECK(!femu_fn_rt_log_resume(false, 7U, 5U, &from, &trunc) && from == 7U && !trunc);

  CHECK(femu_fn_rt_resync(true, 1U, 1U, 5U, 2U));
  CHECK(femu_fn_rt_resync(false, 1U, 2U, 5U, 2U));
  CHECK(femu_fn_rt_resync(false, 2U, 2U, 1U, 2U));
  CHECK(!femu_fn_rt_resync(false, 2U, 2U, 2U, 2U));

  CHECK(femu_fn_rt_await_scope(true, true) == 0U);
  CHECK(femu_fn_rt_await_scope(false, false) == 1U);
  CHECK(femu_fn_rt_await_scope(false, true) == 2U);
  CHECK(femu_fn_rt_conn_waits(true, true));
  CHECK(!femu_fn_rt_conn_waits(true, false));

  uint64_t state = 0U;
  uint64_t d1 = femu_fn_rt_message_mix(&state);
  CHECK(state == 11400714819323198485ULL && d1 != 0U);
  CHECK(femu_fn_rt_message_step(4U, 100U) % 5U != 0U);
  CHECK(femu_fn_rt_message_step(5U, 10U) % 5U != 0U);

  CHECK(femu_fn_rt_runner_arg(1U, true) == 0U);
  CHECK(femu_fn_rt_runner_arg(3U, true) == 3U);
  CHECK(femu_fn_rt_runner_arg(1U, false) == 2U);

  CHECK(femu_fn_rt_supervises(false, 2U, true, true));
  CHECK(!femu_fn_rt_supervises(true, 2U, false, true));
  CHECK(!femu_fn_rt_supervises(false, 0U, false, true));
  CHECK(!femu_fn_rt_supervises(false, 1U, true, true));
  CHECK(femu_fn_rt_codebases_refused(5U, 4U, true));
  CHECK(femu_fn_rt_codebases_refused(2U, 4U, false));
  CHECK(!femu_fn_rt_codebases_refused(2U, 4U, true));
  CHECK(femu_fn_rt_source_runner(true, true) == 1U);
  CHECK(femu_fn_rt_source_runner(false, true) == 2U);
  CHECK(femu_fn_rt_source_runner(false, false) == 0U);

  CHECK(femu_fn_rt_clamp_instant(1, 0U) == INT64_MAX);
  CHECK(femu_fn_rt_clamp_instant(0, (uint64_t)INT64_MAX + 1U) == INT64_MAX);
  CHECK(femu_fn_rt_clamp_instant(-2, UINT64_MAX) == INT64_MIN);
  CHECK(femu_fn_rt_clamp_instant(-1, (uint64_t)INT64_MAX) == INT64_MIN);
  CHECK(femu_fn_rt_clamp_instant(0, 123U) == 123);
  CHECK(femu_fn_rt_clamp_instant(-1, UINT64_MAX) == -1);

  uint64_t rest = 0U;
  CHECK(femu_fn_rt_varint_byte(300U, &rest) == 172U && rest == 2U);
  CHECK(femu_fn_rt_varint_byte(5U, &rest) == 5U && rest == 0U);
  CHECK(femu_fn_rt_hex_char(0U) == '0' && femu_fn_rt_hex_char(15U) == 'f');
  CHECK(femu_fn_rt_default_type(true, 204U, false));
  CHECK(femu_fn_rt_default_type(true, 200U, true));
  CHECK(!femu_fn_rt_default_type(false, 204U, true));
  CHECK(femu_fn_rt_whole_or_none(5U, 5U) == 5U && femu_fn_rt_whole_or_none(6U, 5U) == 0U);
  CHECK(femu_fn_rt_hold_drains(true, true) && !femu_fn_rt_hold_drains(true, false));
  CHECK(femu_fn_rt_stored_oidc(true, false, 1U) && !femu_fn_rt_stored_oidc(true, true, 1U));
  CHECK(femu_fn_rt_has_room(5U, 4U, 10U) && !femu_fn_rt_has_room(5U, 5U, 10U));
  CHECK(femu_fn_rt_json_run((const uint8_t *)"ab\"cd", 0U, 5U) == 2U);
  CHECK(femu_fn_rt_json_run((const uint8_t *)"ab\\cd", 0U, 5U) == 2U);
  CHECK(femu_fn_rt_json_run((const uint8_t *)"ab\x05", 0U, 3U) == 2U);
  CHECK(femu_fn_rt_json_run((const uint8_t *)"abcd", 0U, 4U) == 4U);

  CHECK(femu_fn_rt_blocking_ready(true, true, 1U, false, true) == 2U);
  CHECK(femu_fn_rt_blocking_ready(true, true, 1U, true, false) == 1U);
  CHECK(femu_fn_rt_blocking_ready(false, false, 1U, true, true) == 4U);
  CHECK(femu_fn_rt_blocking_ready(false, true, 0U, true, true) == 4U);
  CHECK(femu_fn_rt_blocking_ready(false, true, 8080U, true, true) == 0U);
  CHECK(femu_fn_rt_blocking_ready(false, true, 8080U, true, false) == 1U);

  CHECK(femu_fn_rt_blocking_woken(false, true, true, 1U, false, true) == 2U);
  CHECK(femu_fn_rt_blocking_woken(false, true, true, 1U, true, false) == 1U);
  CHECK(femu_fn_rt_blocking_woken(true, true, true, 1U, true, true) == 3U);
  CHECK(femu_fn_rt_blocking_woken(false, true, false, 1U, true, true) == 3U);
  CHECK(femu_fn_rt_blocking_woken(false, true, true, 8080U, true, true) == 0U);

  for (uint32_t depth = 0; depth <= 33U; ++depth)
    CHECK(femu_fn_rt_blocking_refusal(depth, 1000U, depth) == (depth >= 32U));
  CHECK(femu_fn_rt_blocking_refusal(999U, 1000U, 1U) == 0U);
  CHECK(femu_fn_rt_blocking_refusal(8U, 8U, 1U) == 1U);
  CHECK(femu_fn_rt_run_refusal(8U, 8U) == 1U);
  CHECK(femu_fn_rt_run_refusal(7U, 8U) == 0U);
  CHECK(femu_fn_rt_run_refusal(8U, 9U) == 0U);
  CHECK(femu_fn_rt_timeout_action(true, true) == 0U);
  CHECK(femu_fn_rt_timeout_action(false, true) == 1U);
  CHECK(femu_fn_rt_timeout_action(false, false) == 2U);
  CHECK(femu_fn_rt_blocking_failure(false, true, true) == 503U);
  CHECK(femu_fn_rt_blocking_failure(true, false, true) == 503U);
  CHECK(femu_fn_rt_blocking_failure(true, true, true) == 504U);
  CHECK(femu_fn_rt_blocking_failure(true, true, false) == 400U);

  uint64_t blen = 0U;
  CHECK(!femu_fn_rt_body_window(5U, true, 6U, &blen) && blen == 0U);
  CHECK(femu_fn_rt_body_window(10U, true, 6U, &blen) && blen == 6U);
  CHECK(femu_fn_rt_body_window(10U, false, 99U, &blen) && blen == 10U);
  CHECK(femu_fn_rt_overrides_fit(4U, true, 5U));
  CHECK(!femu_fn_rt_overrides_fit(5U, true, 5U));
  CHECK(femu_fn_rt_overrides_fit(5U, false, 5U));
  CHECK(!femu_fn_rt_overrides_fit(0U, false, 5U));

  CHECK(femu_fn_rt_hello_port(true, true, false, 0) == 2U);
  CHECK(femu_fn_rt_hello_port(false, false, true, 8080) == 1U);
  CHECK(femu_fn_rt_hello_port(false, false, true, 70000) == 0U);
  const int32_t groups[] = {10, 20, 30};
  CHECK(femu_fn_rt_find_group(groups, 3U, 20) == 1U);
  CHECK(femu_fn_rt_find_group(groups, 3U, 99) == 3U);
  CHECK(femu_fn_rt_pid_value(true, 100));
  CHECK(!femu_fn_rt_pid_value(true, 1));
  CHECK(femu_fn_rt_group_update(false, true, true, 123, 0) == 1U);
  CHECK(femu_fn_rt_group_update(true, true, true, 123, 0) == 0U);
  CHECK(femu_fn_rt_group_update(false, false, true, 123, 123) == 2U);
  CHECK(femu_fn_rt_group_update(false, false, true, 124, 123) == 0U);
  CHECK(femu_fn_rt_port_update(false, true, 8080, 3000U) == 0U);
  CHECK(femu_fn_rt_port_update(true, true, 8080, 3000U) == 8080U);
  CHECK(femu_fn_rt_port_update(true, true, 0, 3000U) == 3000U);
  CHECK(femu_fn_rt_task_code(true, 200) == 200U);
  CHECK(femu_fn_rt_task_code(true, 99) == 0U);
  CHECK(femu_fn_rt_task_code(false, 200) == 0U);

  size_t sep = 0U;
  CHECK(femu_fn_rt_join_room(true, 0U, 5U, 10U, &sep) && sep == 0U);
  CHECK(femu_fn_rt_join_room(true, 5U, 3U, 10U, &sep) && sep == 2U);
  CHECK(!femu_fn_rt_join_room(true, 5U, 4U, 10U, &sep) && sep == 2U);
  CHECK(!femu_fn_rt_join_room(false, 0U, 1U, 10U, &sep));

  size_t a = 0U, b = 0U, c = 0U, d = 0U;
  CHECK(femu_fn_rt_route_split((const uint8_t *)"/p/r/f/extra", 12U, &a, &b, &c, &d));
  CHECK(a == 1U && b == 2U && c == 4U && d == 6U);
  CHECK(!femu_fn_rt_route_split((const uint8_t *)"/p/r/", 5U, &a, &b, &c, &d));
  CHECK(!femu_fn_rt_route_split((const uint8_t *)"/p", 2U, &a, &b, &c, &d));

  size_t dot1 = 0U, dot2 = 0U;
  CHECK(femu_fn_rt_jwt_dots((const uint8_t *)"a.b.c", 5U, &dot1, &dot2) && dot1 == 1U && dot2 == 3U);
  CHECK(!femu_fn_rt_jwt_dots((const uint8_t *)"a.b", 3U, &dot1, &dot2));
  CHECK(!femu_fn_rt_jwt_dots((const uint8_t *)"a.b.c.d", 7U, &dot1, &dot2));
  CHECK(!femu_fn_rt_jwt_dots((const uint8_t *)".b.c", 4U, &dot1, &dot2));

  size_t mend = 0U, cut = 0U;
  size_t mstart = femu_fn_rt_media_span((const uint8_t *)" text/plain ; q=1", 0U, 17U, &mend, &cut);
  CHECK(mstart == 1U && mend == 11U && cut == 12U);

  CHECK(femu_fn_rt_invoker_refusal(true, false, false) == 0U);
  CHECK(femu_fn_rt_invoker_refusal(false, true, false) == 0U);
  CHECK(femu_fn_rt_invoker_refusal(false, false, true) == 401U);
  CHECK(femu_fn_rt_invoker_refusal(false, false, false) == 403U);
  CHECK(femu_fn_rt_html_entity('&', false) == 1U);
  CHECK(femu_fn_rt_html_entity('<', false) == 2U);
  CHECK(femu_fn_rt_html_entity('>', false) == 3U);
  CHECK(femu_fn_rt_html_entity('"', true) == 4U);
  CHECK(femu_fn_rt_html_entity('\'', true) == 5U);
  CHECK(femu_fn_rt_html_entity('"', false) == 0U);
  CHECK(femu_fn_rt_stream_ask(true, false, 1U) == 0U);
  CHECK(femu_fn_rt_stream_ask(false, false, 2U) == 2U);
  CHECK(femu_fn_rt_stream_ask(true, true, 2U) == 0U);
  CHECK(femu_fn_rt_stream_ask(true, false, 2U) == 1U);
  CHECK(femu_fn_rt_credential_verdict(false, 2U, 5U, false) == 0U);
  CHECK(femu_fn_rt_credential_verdict(true, 2U, 5U, false) == 1U);
  CHECK(femu_fn_rt_credential_verdict(true, 1U, 5U, false) == 2U);
  CHECK(femu_fn_rt_credential_verdict(true, 1U, 0U, false) == 0U);
  CHECK(femu_fn_rt_app_check_refusal(false, true, false) == 401U);
  CHECK(femu_fn_rt_app_check_refusal(true, true, true) == 501U);
  CHECK(femu_fn_rt_app_check_refusal(true, true, false) == 0U);
  CHECK(femu_fn_rt_app_check_refusal(false, false, false) == 0U);

  CHECK(femu_fn_rt_drain_refusal(true, true, false, true, true) == 1U);
  CHECK(femu_fn_rt_drain_refusal(false, false, false, true, true) == 1U);
  CHECK(femu_fn_rt_drain_refusal(false, true, true, true, true) == 2U);
  CHECK(femu_fn_rt_drain_refusal(false, true, false, true, true) == 0U);
  CHECK(femu_fn_rt_text_within(true, 1U, 5U) && !femu_fn_rt_text_within(true, 0U, 5U));
  CHECK(!femu_fn_rt_text_within(false, 1U, 5U));
  CHECK(femu_fn_rt_week_seconds(true, -604800) && femu_fn_rt_week_seconds(true, 604800));
  CHECK(!femu_fn_rt_week_seconds(true, 604801) && !femu_fn_rt_week_seconds(false, 0));
  CHECK(femu_fn_rt_floor_seconds(-1) == -1);
  CHECK(femu_fn_rt_floor_seconds(-1000) == -1);
  CHECK(femu_fn_rt_floor_seconds(1999) == 1);

  CHECK(femu_fn_rt_worker_program(true, false, false, false) == 0U);
  CHECK(femu_fn_rt_worker_program(true, true, true, false) == 1U);
  CHECK(femu_fn_rt_worker_program(false, false, false, true) == 2U);
  CHECK(femu_fn_rt_worker_program(false, false, false, false) == 3U);
  CHECK(femu_fn_rt_worker_command(true, true, true, true) == 0U);
  CHECK(femu_fn_rt_worker_command(false, true, true, true) == 3U);
  CHECK(femu_fn_rt_worker_command(false, true, false, true) == 1U);
  CHECK(femu_fn_rt_worker_command(false, false, false, true) == 2U);
  CHECK(femu_fn_rt_worker_command(false, false, false, false) == 3U);
  CHECK(femu_fn_rt_worker_mode(true, true) == 3U);
  CHECK(femu_fn_rt_worker_mode(true, false) == 2U);
  CHECK(femu_fn_rt_worker_mode(false, true) == 1U);
  CHECK(femu_fn_rt_worker_mode(false, false) == 0U);
  CHECK(femu_fn_rt_fd_limit(-1) == 1024);
  CHECK(femu_fn_rt_fd_limit(8192) == 1024);
  CHECK(femu_fn_rt_fd_limit(512) == 512);
  CHECK(femu_fn_rt_clock_ms(2U, 3456789U) == 2003U);

  CHECK(femu_fn_rt_change_kind(false, true) == 0U);
  CHECK(femu_fn_rt_change_kind(true, true) == 1U);
  CHECK(femu_fn_rt_change_kind(true, false) == 2U);
  CHECK(femu_fn_rt_change_wanted(3U, 1U) && femu_fn_rt_change_wanted(1U, 1U) && !femu_fn_rt_change_wanted(0U, 1U));
  CHECK(femu_fn_rt_write_author(true, 3U, true) == 1U);
  CHECK(femu_fn_rt_write_author(false, 0U, true) == 2U);
  CHECK(femu_fn_rt_write_author(false, 0U, false) == 3U);
  CHECK(femu_fn_rt_database_author(true, true, 2U, true) == 1U);
  CHECK(femu_fn_rt_database_author(false, true, 2U, true) == 0U);
  CHECK(femu_fn_rt_database_author(false, false, 2U, true) == 2U);
  CHECK(femu_fn_rt_database_author(false, false, 2U, false) == 3U);
  CHECK(femu_fn_rt_text_at((const uint8_t *)"hello", 2U, (const uint8_t *)"ll", 2U));
  CHECK(!femu_fn_rt_text_at((const uint8_t *)"hello", 2U, (const uint8_t *)"lx", 2U));
  CHECK(femu_fn_rt_find_text((const uint8_t *)"hello world", 11U, (const uint8_t *)"wor", 3U) == 6U);
  CHECK(femu_fn_rt_find_text((const uint8_t *)"hello world", 11U, (const uint8_t *)"xyz", 3U) == 11U);

  CHECK(femu_fn_rt_sweep_kind(1U, 1U, 1U) == 0U);
  CHECK(femu_fn_rt_sweep_kind(0U, 1U, 0U) == 1U);
  CHECK(femu_fn_rt_sweep_kind(0U, 5U, 1U) == 2U);
  CHECK(femu_fn_rt_sweep_kind(0U, 5U, 0U) == 0U);
  CHECK(femu_fn_rt_sweep_repeats(true, true, false, true, 10, 10));
  CHECK(!femu_fn_rt_sweep_repeats(true, true, true, true, 10, 10));
  CHECK(femu_fn_rt_sweep_step(2U, 1U, false) == 0U);
  CHECK(femu_fn_rt_sweep_step(0U, 1U, true) == 0U);
  CHECK(femu_fn_rt_sweep_step(1U, 2U, true) == 1U);
  CHECK(femu_fn_rt_sweep_step(0U, 1U, false) == 2U);
  CHECK(femu_fn_rt_sweep_step(0U, 2U, true) == 3U);

  uint64_t idx = 0U;
  CHECK(femu_fn_rt_root_section(0U, 2U, 3U, 4U, 5U, &idx) == 0U && idx == 0U);
  CHECK(femu_fn_rt_root_section(2U, 2U, 3U, 4U, 5U, &idx) == 1U && idx == 0U);
  CHECK(femu_fn_rt_root_section(5U, 2U, 3U, 4U, 5U, &idx) == 2U && idx == 0U);
  CHECK(femu_fn_rt_root_section(9U, 2U, 3U, 4U, 5U, &idx) == 3U && idx == 0U);
  CHECK(femu_fn_rt_root_section(15U, 2U, 3U, 4U, 5U, &idx) == 4U && idx == 1U);

  CHECK(femu_fn_rt_push_state(true, 100, 50) == 0U);
  CHECK(femu_fn_rt_push_state(false, 50, 50) == 1U);
  CHECK(femu_fn_rt_push_state(false, 51, 50) == 2U);
  CHECK(femu_fn_rt_base64_text((const uint8_t *)"AZaz09+/", 8U));
  CHECK(!femu_fn_rt_base64_text((const uint8_t *)"AZaz-_", 6U));
  CHECK(femu_fn_rt_topic_source(6U, 0U) == 1U);
  CHECK(femu_fn_rt_topic_source(7U, 0U) == 0U);
  CHECK(femu_fn_rt_topic_source(7U, 1U) == 2U);
  CHECK(femu_fn_rt_topic_source(7U, 2U) == 3U);
  CHECK(femu_fn_rt_tasks_action(false, false, false, false, true) == 0U);
  CHECK(femu_fn_rt_tasks_action(false, false, true, false, false) == 4U);
  CHECK(femu_fn_rt_tasks_action(true, true, true, false, false) == 1U);
  CHECK(femu_fn_rt_tasks_action(true, false, false, true, false) == 2U);
  CHECK(femu_fn_rt_tasks_action(true, true, false, false, false) == 4U);
  CHECK(femu_fn_rt_tasks_action(true, false, false, false, false) == 3U);
  CHECK(femu_fn_rt_queue_action(true, false, true) == 1U);
  CHECK(femu_fn_rt_queue_action(false, false, true) == 2U);
  CHECK(femu_fn_rt_queue_action(false, true, false) == 3U);
  CHECK(femu_fn_rt_queue_action(true, true, true) == 0U);
  CHECK(femu_fn_rt_queue_action(true, true, false) == 4U);
  CHECK(femu_fn_rt_name_lookup(2U) == 1U);
  CHECK(femu_fn_rt_name_lookup(1U) == 2U);
  CHECK(femu_fn_rt_name_lookup(3U) == 2U);
  CHECK(femu_fn_rt_name_lookup(0U) == 0U);
}

/* --- Suite 4: Direct runtime unit tests & error paths --- */

static FEMU_TEST_NOINLINE void test_cov_fn_rt_unit_and_errors(void) {
  char err[FEMU_FN_STARTUP_ERROR_CAP];
  femu_fn_runtime_destroy(NULL);

  /* Blocking wait boundary checks. */
  bool own = false;
  CHECK(femu_fn_blocking_wait_ms(0U, false, &own) == 0U && own);
  CHECK(femu_fn_blocking_wait_ms(7000U, true, &own) == 7000U && own);
  CHECK(femu_fn_blocking_wait_ms(7001U, true, &own) == 7000U && !own);
  CHECK(femu_fn_blocking_wait_ms(0U, true, &own) == 7000U && !own);

  /* femu_fn_runtime_create validation errors. */
  CHECK(femu_fn_runtime_create(NULL, "/tmp", NULL, 0U, NULL, NULL, NULL, NULL, NULL, NULL, err, sizeof(err)) == NULL);

  femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
  CHECK(srv != NULL);
  strcpy(srv->project_id, "demo-rt-unit");
  srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  femu_vclock_init_following(&srv->clock, femu_i128_zero(), femu_i128_zero());

  err[0] = '\0';
  CHECK(femu_fn_runtime_create(srv, "", NULL, 0U, NULL, NULL, NULL, NULL, NULL, NULL, err, sizeof(err)) == NULL);
  CHECK(femu_fn_runtime_create(srv, "/tmp/no-such-fireemu-fn-dir-cov", NULL, 0U, "nodejs20", NULL, NULL, NULL, NULL, NULL, err, sizeof(err)) == NULL);
  CHECK(strstr(err, "not found") != NULL);

  err[0] = '\0';
  CHECK(femu_fn_runtime_create(srv, "/tmp", NULL, 0U, "ruby99", NULL, NULL, NULL, NULL, NULL, err, sizeof(err)) == NULL);
  CHECK(strstr(err, "unsupported runtime") != NULL);

  femu_fn_codebase_t cbs[2];
  memset(cbs, 0, sizeof(cbs));
  strcpy(cbs[0].name, "a");
  strcpy(cbs[0].source, "/tmp");
  strcpy(cbs[1].name, "b");
  strcpy(cbs[1].source, "/tmp");
  err[0] = '\0';
  CHECK(femu_fn_runtime_create(srv, "/tmp", cbs, 2U, "nodejs20", NULL, NULL, NULL, "/tmp/m.json", NULL, err, sizeof(err)) == NULL);
  CHECK(strstr(err, "single selected codebase") != NULL);

  err[0] = '\0';
  CHECK(femu_fn_runtime_create(srv, "/tmp", NULL, 0U, "nodejs20", NULL, "/tmp/no-such-runner.mjs", NULL, NULL, NULL, err, sizeof(err)) == NULL);
  CHECK(strstr(err, "not found") != NULL);

  /* Test Python hello frames (null port event-only, invalid port, and valid activated hello). */
  femu_fn_test_python_state_t states[3];
  memset(states, 0, sizeof(states));
  const char *py_frames[3] = {
      "{\"type\":\"hello\",\"clock\":{\"version\":1,\"date\":true,\"timers\":false},\"httpPort\":null,\"manifest\":{\"functions\":[]}}",
      "{\"type\":\"python:activated\",\"generation\":1,\"ok\":true}",
      "{\"type\":\"hello\",\"clock\":{\"version\":1,\"date\":true,\"timers\":false},\"httpPort\":70000,\"manifest\":{\"functions\":[]}}"
  };
  CHECK(femu_fn_test_python_hellos(py_frames, 3U, false, false, states));
  CHECK(states[1].port == 0U && states[2].port == 0U);

  /* Log frame helper exercises worker log JSON handling without spawning Node. */
  femu_fn_test_log_frame(srv, femu_slice_from_cstr("{\"type\":\"log\",\"severity\":\"INFO\",\"message\":\"hello\"}"));
  femu_fn_test_log_frame(srv, femu_slice_from_cstr("{bad-json"));

  /* Alert and Eventarc dispatch & trigger resolution on synthetic manifest runtime. */
  const char *manifest =
      "{\"functions\":["
      "{\"name\":\"onAlertApp\",\"generation\":2,\"region\":\"us-central1\","
      "\"trigger\":{\"type\":\"eventarc\",\"eventType\":\"google.firebase.firebasealerts.alerts.v1.published\","
      "\"channel\":\"google\",\"filters\":{\"alerttype\":\"crashlytics.newFatalIssue\",\"appid\":\"1:123:ios:abc\"}}},"
      "{\"name\":\"onEaRel\",\"generation\":2,\"region\":\"us-central1\","
      "\"trigger\":{\"type\":\"eventarc\",\"eventType\":\"custom.order.created\","
      "\"channel\":\"locations/us-central1/channels/orders\",\"filters\":{\"tier\":\"gold\"}}},"
      "{\"name\":\"onEaAbs\",\"generation\":2,\"region\":\"us-east1\","
      "\"trigger\":{\"type\":\"eventarc\",\"eventType\":\"custom.order.paid\","
      "\"channel\":\"projects/demo-rt-unit/locations/us-east1/channels/pay\",\"filters\":{}}}"
      "]}";
  femu_fn_runtime_t *rt = femu_fn_test_database_create(srv, manifest);
  CHECK(rt != NULL);
  CHECK(femu_fn_ui_lookup(rt, femu_slice_from_cstr("onAlertApp")) != NULL);
  CHECK(femu_fn_ui_lookup(rt, femu_slice_from_cstr("missingFn")) == NULL);

  uint32_t delivered = 99U;
  CHECK(femu_fn_ui_alert(rt, femu_slice_from_cstr("crashlytics.newFatalIssue"),
                         femu_slice_from_cstr("1:999:ios:other"), femu_slice_from_cstr("{}"), &delivered));
  CHECK(delivered == 0U);
  CHECK(femu_fn_ui_alert(rt, femu_slice_from_cstr("crashlytics.newFatalIssue"),
                         femu_slice_from_cstr("1:123:ios:abc"), femu_slice_from_cstr("{\"id\":1}"), &delivered));
  CHECK(delivered == 1U);

  /* Eventarc dispatch error paths & matching path. */
  femu_ea_registry_t reg;
  femu_ea_registry_init(&reg, 0U, 0U);
  CHECK(femu_fn_eventarc_dispatch(NULL, &reg, "google", NULL, 0U, &delivered) == 3);
  CHECK(femu_fn_eventarc_dispatch(rt, &reg, "google", NULL, 0U, &delivered) == 0);

  femu_ea_kv_t filt_gold = {.key = "tier", .key_len = 4U, .val = "gold", .val_len = 4U};
  femu_ea_parsed_trigger_t parsed;
  memset(&parsed, 0, sizeof(parsed));
  parsed.event_type = "custom.order.created";
  parsed.match_channel = "projects/demo-rt-unit/locations/us-central1/channels/orders";
  parsed.filters = &filt_gold;
  parsed.filter_count = 1U;
  CHECK(femu_fn_eventarc_resolve_fn(rt, "wrong-proj", "us-central1-onEaRel-0-locations/us-central1/channels/orders", &parsed) == NULL);
  CHECK(femu_fn_eventarc_resolve_fn(rt, "demo-rt-unit", "us-central1-onEaRel-0-locations/us-central1/channels/orders", &parsed) != NULL);
  CHECK(femu_fn_eventarc_resolve_fn(rt, "demo-rt-unit", "wrong-trigger", &parsed) == NULL);

  femu_ea_parsed_trigger_t parsed_abs;
  memset(&parsed_abs, 0, sizeof(parsed_abs));
  parsed_abs.event_type = "custom.order.paid";
  parsed_abs.match_channel = "projects/demo-rt-unit/locations/us-east1/channels/pay";
  CHECK(femu_fn_eventarc_resolve_fn(rt, "demo-rt-unit",
                                    "us-east1-onEaAbs-0-projects/demo-rt-unit/locations/us-east1/channels/pay",
                                    &parsed_abs) != NULL);

  femu_ea_kv_t alert_filters[2] = {
      {.key = "alerttype", .key_len = 9U, .val = "crashlytics.newFatalIssue", .val_len = 25U},
      {.key = "appid", .key_len = 5U, .val = "1:123:ios:abc", .val_len = 13U},
  };
  femu_ea_parsed_trigger_t parsed_alert;
  memset(&parsed_alert, 0, sizeof(parsed_alert));
  parsed_alert.event_type = "google.firebase.firebasealerts.alerts.v1.published";
  parsed_alert.match_channel = "google";
  parsed_alert.filters = alert_filters;
  parsed_alert.filter_count = 2U;
  CHECK(femu_fn_eventarc_resolve_fn(rt, "demo-rt-unit", "us-central1-onAlertApp-0", &parsed_alert) != NULL);
  parsed_alert.filter_count = 1U;
  CHECK(femu_fn_eventarc_resolve_fn(rt, "demo-rt-unit", "us-central1-onAlertApp-0", &parsed_alert) == NULL);

  /* Bad event type in eventarc dispatch is skipped cleanly. */
  femu_ea_published_event_t bad_ev;
  memset(&bad_ev, 0, sizeof(bad_ev));
  bad_ev.event_type = "bad/type";
  bad_ev.event_type_len = 8U;
  CHECK(femu_fn_eventarc_dispatch(rt, &reg, "google", &bad_ev, 1U, &delivered) == 0 && delivered == 0U);

  /* Disabled background triggers short-circuit alert & eventarc dispatch. */
  femu_fn_runtime_set_background_triggers(rt, false);
  CHECK(femu_fn_ui_alert(rt, femu_slice_from_cstr("crashlytics.newFatalIssue"),
                         femu_slice_from_cstr("1:123:ios:abc"), femu_slice_from_cstr("{}"), &delivered));
  CHECK(delivered == 0U);
  CHECK(femu_fn_eventarc_dispatch(rt, &reg, "google", &bad_ev, 1U, &delivered) == 0);

  femu_ea_registry_destroy(&reg);
  femu_fn_test_database_destroy(rt);
  free(srv);
}

/* --- Suite 5: Loopback HTTP/1.1 & control plane routes (emulator profile) --- */

static FEMU_TEST_NOINLINE void test_cov_fn_rt_loopback_http_and_control(void) {
  char dir_tmpl[] = "/tmp/femu-cov-fnrt-XXXXXX";
  char *fn_dir = mkdtemp(dir_tmpl);
  CHECK(fn_dir != NULL);
  cov_fnrt_write_file(fn_dir, "package.json", "{\"name\":\"cov-fnrt\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  cov_fnrt_write_file(
      fn_dir, "index.mjs",
      "const http = (fn, extra) => { fn.__femuTrigger = { generation: 2, ...extra, trigger: { type: 'http', callable: false } }; return fn; };\n"
      "const call = (fn, trig) => { fn.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: true, ...trig } }; return fn; };\n"
      "export const echo = http((req, res) => {\n"
      "  res.status(200).json({ method: req.method, secret: req.get('x-fireemu-runner-secret') ?? null,\n"
      "    owner: req.get('x-fireemu-owner-token') ?? null, q: req.query.q ?? null });\n"
      "});\n"
      "export const plainCall = call(async (req) => ({ ok: true, hasAuth: !!req.auth }));\n"
      "export const guardedCall = call(async (req) => ({ ok: true, appId: req.app ? req.app.appId : null }), { enforceAppCheck: true });\n"
      "export const replayCall = call(async () => ({ ok: true }), { consumeAppCheckToken: true });\n"
      "export const onTopic = async () => {};\n"
      "onTopic.__femuTrigger = { generation: 2, trigger: { type: 'pubsub', topic: 'demo-topic' } };\n"
      "import { writeFileSync } from 'node:fs'; export const onTick = async () => { writeFileSync(new URL('tick', import.meta.url), 'ok'); };\n"
      "onTick.__femuTrigger = { generation: 2, trigger: { type: 'schedule', schedule: 'every 5 minutes' } };\n"
      "export const onTask = async (req, res) => { res.status(204).end(); };\n"
      "onTask.__femuTrigger = { generation: 2, trigger: { type: 'tasks' } };\n"
      "export const onRc = async () => {};\n"
      "onRc.__femuTrigger = { generation: 2, trigger: { type: 'remoteConfig' } };\n");

  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnrt";
  cfg.functions_port = 0U;
  cfg.functions_dir = fn_dir;
  cfg.functions_tasks_virtual = true;
  cfg.product_ports[FEMU_PRODUCT_TASKS] = (femu_server_product_port_t){
      .enabled = true, .port = 0U, .ops = femu_product_ops(FEMU_PRODUCT_TASKS)};
  cfg.product_ports[FEMU_PRODUCT_PUBSUB] = (femu_server_product_port_t){
      .enabled = true, .port = 0U, .ops = femu_product_ops(FEMU_PRODUCT_PUBSUB)};
  if (!femu_server_init(&srv, &cfg)) {
    cov_fnrt_rm_rf(fn_dir);
    return;
  }
  CHECK(srv.fn_rt != NULL && srv.bound_functions_port > 0U && srv.bound_http_port > 0U);

  /* Routing errors on Functions port. */
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "GET", "/", NULL, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 404U);
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "GET", "/wrong/us-central1/echo", NULL, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 404U);
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "GET", "/demo-fnrt/us-central1/missing", NULL, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 404U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "does not exist, valid functions are:") != NULL);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "us-central1-echo") != NULL);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "onTick") == NULL);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "onTopic") == NULL);
  const char *scheduled_paths[] = {"/demo-fnrt/us-central1/onTick", "/demo-fnrt/us-central1/onTick-0"};
  for (size_t i = 0U; i < 2U; i++) {
    cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", scheduled_paths[i], NULL, "{}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
    CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 404U);
    CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "scheduled function") != NULL);
    CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "POST /v1/sessions/default/clock:runDue") != NULL);
  }
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "HEAD", "/demo-fnrt/us-central1/missing", NULL, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 404U);

  /* Header stripping and Accept stream q-value parsing on HTTP function. */
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "GET", "/demo-fnrt/us-central1/echo?q=1",
                         "Accept: text/event-stream;q=0\r\n"
                         "X-Fireemu-Runner-Secret: spoof\r\n"
                         "X-Fireemu-Owner-Token: spoof\r\n",
                         NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "\"secret\":null") != NULL);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "\"owner\":null") != NULL);

  /* Callable preflight OPTIONS with Origin & multiple Origins overflow (> 256 bytes). */
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "OPTIONS", "/demo-fnrt/us-central1/plainCall",
                         "Origin: https://app.example\r\n"
                         "Access-Control-Request-Method: POST\r\n",
                         NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 204U || cov_fnrt_status(g_cov_fnrt_resp) == 200U);

  char long_origin[320];
  memset(long_origin, 'x', 280U);
  long_origin[280U] = '\0';
  char long_hdr[sizeof long_origin + 64U];
  snprintf(long_hdr, sizeof(long_hdr), "Origin: https://%s.example\r\nContent-Type: application/json\r\n", long_origin);
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrt/us-central1/plainCall",
                         long_hdr, "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);

  /* App Check enforcement (JSON 401 and streaming SSE 200 refusal envelope). */
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrt/us-central1/guardedCall",
                         "Content-Type: application/json\r\nOrigin: https://ok.example\r\n",
                         "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 401U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "UNAUTHENTICATED") != NULL);

  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrt/us-central1/guardedCall",
                         "Content-Type: application/json\r\nAccept: text/event-stream\r\nOrigin: https://ok.example\r\n",
                         "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "data: {\"error\":") != NULL);

  /* Control plane: appCheck:mintToken validation errors and valid token mint. */
  char auth_hdr[192];
  snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s\r\nContent-Type: application/json\r\n", srv.control_token);

  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/appCheck:mintToken",
                         auth_hdr, "{bad", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/appCheck:mintToken",
                         auth_hdr, "{\"appId\":\"\"}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/appCheck:mintToken",
                         auth_hdr, "{\"projectId\":123}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/appCheck:mintToken",
                         auth_hdr, "{\"ttlSeconds\":604801}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/appCheck:mintToken",
                         auth_hdr, "{\"iatOffsetSeconds\":-604801}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);

  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/appCheck:mintToken",
                         auth_hdr, "{\"appId\":\"1:100:web:cov\",\"ttlSeconds\":300,\"iatOffsetSeconds\":0}",
                         g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  char ac_token[4096];
  CHECK(cov_fnrt_extract_json_str(cov_fnrt_body(g_cov_fnrt_resp), "token", ac_token, sizeof(ac_token)));

  /* Admitted App Check token passes guardedCall, hits 501 APP_CHECK_REPLAY_UNSUPPORTED on replayCall. */
  char ac_hdr[4352];
  snprintf(ac_hdr, sizeof(ac_hdr), "Content-Type: application/json\r\nX-Firebase-AppCheck: %s\r\n", ac_token);
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrt/us-central1/guardedCall",
                         ac_hdr, "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "1:100:web:cov") != NULL);

  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrt/us-central1/replayCall",
                         ac_hdr, "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 501U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "APP_CHECK_REPLAY_UNSUPPORTED") != NULL);

  /* Control plane GET views (status, logs, history, missing). */
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "GET", "/v1/sessions/default/functions",
                         auth_hdr, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "GET", "/v1/sessions/default/functions/logs",
                         auth_hdr, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "GET", "/v1/sessions/default/functions/history",
                         auth_hdr, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "GET", "/v1/sessions/default/functions/unknownview",
                         auth_hdr, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 404U);

  /* Control plane clock:runDue errors (virtual timers disabled by default). */
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/clock:runDue",
                         auth_hdr, "{bad", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/clock:runDue",
                         auth_hdr, "{\"budget\":0}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/clock:runDue",
                         auth_hdr, "{\"budget\":10}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 503U);

  /* Control plane background triggers toggle. */
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "PUT", "/v1/sessions/default/functions/disableBackgroundTriggers",
                         auth_hdr, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "\"enabled\":false") != NULL);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "PUT", "/v1/sessions/default/functions/enableBackgroundTriggers",
                         auth_hdr, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "\"enabled\":true") != NULL);

  /* Control plane pubsub:publish validation & happy paths (empty, data, json, attrs, orderingKey). */
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/pubsub/topics/demo-topic:publish",
                         auth_hdr, "{\"messages\":123}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/pubsub/topics/demo-topic:publish",
                         auth_hdr, "{\"messages\":[\"bad\"]}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/pubsub/topics/demo-topic:publish",
                         auth_hdr, "{\"messages\":[{\"data\":\"***\"}]}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/pubsub/topics/demo-topic:publish",
                         auth_hdr, "{\"messages\":[{\"attributes\":{\"k\":1}}]}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/pubsub/topics/demo-topic:publish",
                         auth_hdr, "{\"messages\":[]}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/pubsub/topics/demo-topic:publish",
                         auth_hdr,
                         "{\"messages\":[{\"data\":\"aGVsbG8=\",\"attributes\":{\"a\":\"b\"},\"orderingKey\":\"k1\"},"
                         "{\"json\":{\"hello\":1}}]}",
                         g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "messageIds") != NULL);

  /* Control plane manual :run & remoteConfig:publish. */
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/functions/remoteConfig:publish",
                         auth_hdr, "{bad", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/functions/echo:run",
                         auth_hdr, "{}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 400U);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/functions/onTick:run",
                         auth_hdr, "{}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);

  /* Direct UI/inventory/resource_service/events helpers on live runtime. */
  char *inv = femu_fn_runtime_ui_inventory(srv.fn_rt);
  CHECK(inv != NULL && strstr(inv, "echo") != NULL && strstr(inv, "onTick") != NULL);
  free(inv);

  char *res = femu_fn_runtime_resource_service(srv.fn_rt);
  CHECK(res != NULL && res[0] == '{');
  free(res);

  femu_fn_ui_cursor_t cur;
  memset(&cur, 0, sizeof(cur));
  size_t ev_len = 0U, ev_cap = 0U;
  char *ev1 = femu_fn_ui_events(srv.fn_rt, &cur, true, &ev_len, &ev_cap);
  CHECK(ev1 != NULL && ev_len > 0U);
  free(ev1);
  char *ev2 = femu_fn_ui_events(srv.fn_rt, &cur, false, &ev_len, &ev_cap);
  free(ev2);

  /* Clock sync & quiescence check. */
  CHECK(femu_fn_runtime_on_clock_changed(srv.fn_rt, true));
  (void)femu_fn_runtime_is_quiescent(srv.fn_rt, true);
  (void)femu_fn_runtime_is_quiescent(srv.fn_rt, false);

  /* Direct femu_fn_route_missing with send_head callback (ok and failing). */
  femu_conn_t dummy;
  memset(&dummy, 0, sizeof(dummy));
  dummy.fd = -1;
  femu_http1_req_t mreq;
  memset(&mreq, 0, sizeof(mreq));
  mreq.method = femu_slice_from_cstr("OPTIONS");
  mreq.keep_alive = false;
  memset(&g_cov_fnrt_head_state, 0, sizeof(g_cov_fnrt_head_state));
  g_cov_fnrt_head_state.return_ok = true;
  femu_fn_route_missing(&srv, &dummy, &mreq, "/rewrite", cov_fnrt_send_head_cb, "text/plain", "Not Found", 9U);
  CHECK(g_cov_fnrt_head_state.calls == 1 && g_cov_fnrt_head_state.last_options && g_cov_fnrt_head_state.last_status == 404U);
  g_cov_fnrt_head_state.return_ok = false;
  femu_fn_route_missing(&srv, &dummy, &mreq, "/rewrite", cov_fnrt_send_head_cb, "text/plain", "Not Found", 9U);
  CHECK(g_cov_fnrt_head_state.calls == 2);

  femu_server_destroy(&srv);
  char marker[256];
  snprintf(marker, sizeof(marker), "%s/tick", fn_dir);
  CHECK(unlink(marker) == 0 || errno == ENOENT);
  for (int mode = 0; mode < 4; mode++) {
    femu_profile_t profile = {0};
    femu_profile_set(&profile, mode ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_profile_set_production_exact(&profile, mode == 3);
    cfg.profile = &profile;
    cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled = mode == 2;
    CHECK(femu_server_init(&srv, &cfg));
    if (mode < 2) {
      cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "GET", scheduled_paths[1], NULL, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
      CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 405U);
    }
    for (size_t i = 0; i < 2; i++) {
      CHECK(access(marker, F_OK) != 0 && errno == ENOENT);
      cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", scheduled_paths[i], NULL, "{}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
      if (mode < 2 && i == 1) {
        CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
        CHECK(strstr(g_cov_fnrt_resp, "Content-Length: 0") && !*cov_fnrt_body(g_cov_fnrt_resp));
        for (int step = 0; step < 2000 && access(marker, F_OK); step++) (void)femu_server_step(&srv, 1);
        CHECK(unlink(marker) == 0);
      } else {
        CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 404U);
        const char *keys = strstr(cov_fnrt_body(g_cov_fnrt_resp), "valid functions are: ");
        CHECK(keys && (strstr(keys, "us-central1-onTick-0") != NULL) == (mode < 2));
      }
    }
    femu_server_destroy(&srv);
  }
  cov_fnrt_rm_rf(fn_dir);
}

/* --- Suite 6: Loopback HTTP/1.1 & control plane under FEMU_PROFILE_STRICT --- */

static FEMU_TEST_NOINLINE void test_cov_fn_rt_strict_loopback(void) {
  char dir_tmpl[] = "/tmp/femu-cov-fnrts-XXXXXX";
  char *fn_dir = mkdtemp(dir_tmpl);
  CHECK(fn_dir != NULL);
  cov_fnrt_write_file(fn_dir, "package.json", "{\"name\":\"cov-fnrts\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  cov_fnrt_write_file(
      fn_dir, "index.mjs",
      "const http = (fn, extra) => { fn.__femuTrigger = { generation: 2, ...extra, trigger: { type: 'http', callable: false } }; return fn; };\n"
      "const call = (fn, trig) => { fn.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: true, ...trig } }; return fn; };\n"
      "export const priv = http((req, res) => {\n"
      "  res.status(200).json({ xff: req.get('x-forwarded-for') ?? null, xfp: req.get('x-forwarded-proto') ?? null });\n"
      "});\n"
      "priv.__femuTrigger.trigger.invoker = ['private'];\n"
      "export const sc = call(async () => ({ ok: true }));\n");

  static femu_profile_t strict_prof;
  femu_profile_init(&strict_prof);
  femu_profile_set(&strict_prof, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&strict_prof, false);

  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnrts";
  cfg.profile = &strict_prof;
  cfg.functions_port = 0U;
  cfg.functions_dir = fn_dir;
  cfg.functions_timers_virtual = true;
  if (!femu_server_init(&srv, &cfg)) {
    cov_fnrt_rm_rf(fn_dir);
    return;
  }
  CHECK(srv.fn_rt != NULL && srv.bound_functions_port > 0U && srv.bound_http_port > 0U);

  /* Restricted invoker: no credentials -> 403 HTML with escaped path chars. */
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "GET", "/demo-fnrts/us-central1/priv/<a&b>",
                         NULL, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 403U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "&lt;a&amp;b&gt;") != NULL);

  /* Restricted invoker: invalid bearer -> 401 HTML page. */
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "GET", "/demo-fnrts/us-central1/priv",
                         "Authorization: Bearer not-a-jwt\r\n", NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 401U);

  /* Restricted invoker: valid owner token -> 200 with strict X-Forwarded-Proto: https. */
  char owner_hdr[256];
  snprintf(owner_hdr, sizeof(owner_hdr), "X-Fireemu-Owner-Token: %s\r\nX-Forwarded-Proto: http\r\n", srv.control_token);
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "GET", "/demo-fnrts/us-central1/priv",
                         owner_hdr, NULL, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "\"xfp\":\"https\"") != NULL);

  /* Strict callable credential checks: multiple Authorization headers -> 401 HTML. */
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrts/us-central1/sc",
                         "Content-Type: application/json\r\n"
                         "Authorization: Bearer a\r\n"
                         "Authorization: Bearer b\r\n",
                         "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 401U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "<html>") != NULL);

  /* Strict callable credential checks: single bogus Authorization -> 401 JSON envelope with Vary: Origin. */
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrts/us-central1/sc",
                         "Content-Type: application/json\r\nAuthorization: Bearer bogus\r\n",
                         "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 401U);
  CHECK(strstr(g_cov_fnrt_resp, "Vary: Origin") != NULL);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "UNAUTHENTICATED") != NULL);

  /* Strict control plane clock:runDue with virtual timers enabled. */
  char auth_hdr[192];
  snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s\r\nContent-Type: application/json\r\n", srv.control_token);
  cov_fnrt_http_exchange(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/clock:runDue",
                         auth_hdr, "{\"budget\":10}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);

  /* Clean reset_epoch_and_respawn without waiting for hello (fast teardown check). */
  CHECK(femu_fn_runtime_reset_epoch_and_respawn(srv.fn_rt, true, false));

  femu_server_destroy(&srv);
  cov_fnrt_rm_rf(fn_dir);
}
