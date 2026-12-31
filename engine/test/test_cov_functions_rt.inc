/* Coverage suites for native/functions/femu_fn_runtime_rules.h and
 * native/functions/femu_functions_runtime.c.
 *
 * Included by test/test_main.c and registered via FEMU_TEST_SUITES_COV_FUNCTIONS_RT(X).
 */

#include "femu_fn_core_rules.h"
#include "femu_config_setting_decide.h"
#include "femu_eventarc.h"
#include "femu_eventarc_channels.h"
#include "femu_eventarc_port.h"
#include "femu_fn_auth_event.h"
#include "femu_fn_runtime_policy.h"
#include "femu_fn_runtime_rules.h"
#include "femu_fn_profile.h"
#include "femu_spawn_rules.h"
#include "femu_fn_task_batch.h"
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
static char g_cov_fnrt_req[4U << 20];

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

/* --- Task batches, per-task retry and the 2nd gen Auth event (femu_fn_task_batch.h, femu_fn_auth_event.h) --- */

static void cov_fnrt_task_batch_rules(void) {
  static const struct {
    const char *text;
    uint32_t served, unserved;
  } methods[] = {{"", 0U, 0U}, {"batchCreate", 2U, 1U}, {"batchDelete", 3U, 1U}, {"batchCreatf", 1U, 1U}, {"catchDelete", 1U, 1U},
                 {"batchCreat", 1U, 1U}, {"batchDeletes", 1U, 1U}, {"pause", 1U, 1U}};
  for (size_t i = 0U; i < sizeof(methods) / sizeof(methods[0]); i++) {
    const uint8_t *s = (const uint8_t *)methods[i].text;
    CHECK(femu_fn_task_method(s, strlen(methods[i].text), true) == methods[i].served);
    CHECK(femu_fn_task_method(s, strlen(methods[i].text), false) == methods[i].unserved);
  }

  static const char *const queues[] = {"taskQ", "a", "-", "Az09-"};
  static const char *const others[] = {"", "task_q", "a.b", "a b", "q/", "q:", "q@", "q[", "q`", "q{", "\xc3\xa9"};
  for (size_t i = 0U; i < 4U; i++) CHECK(femu_fn_task_queue_id((const uint8_t *)queues[i], strlen(queues[i])));
  for (size_t i = 0U; i < 11U; i++) CHECK(!femu_fn_task_queue_id((const uint8_t *)others[i], strlen(others[i])));

  static const char uuid[] = "0b0D4f7a-1c2d-4e3f-8a9b-0123456789aF";
  char bad[sizeof(uuid)];
  CHECK(femu_fn_task_request_id((const uint8_t *)uuid, 36U) && !femu_fn_task_request_id((const uint8_t *)uuid, 35U));
  for (size_t i = 0U; i < 36U; i++) {
    memcpy(bad, uuid, sizeof(uuid));
    bad[i] = uuid[i] == '-' ? '0' : (i % 2U == 0U ? '-' : 'g');
    CHECK(!femu_fn_task_request_id((const uint8_t *)bad, 36U));
  }

  CHECK(!femu_fn_task_batch_size(0U, 100U) && femu_fn_task_batch_size(1U, 100U));
  CHECK(femu_fn_task_batch_size(100U, 100U) && !femu_fn_task_batch_size(101U, 100U));
  CHECK(femu_fn_task_batch_outcome(3U, 0U) == 0U && femu_fn_task_batch_outcome(3U, 1U) == 1U);
  CHECK(femu_fn_task_batch_outcome(3U, 2U) == 1U && femu_fn_task_batch_outcome(3U, 3U) == 2U);

  for (uint32_t segments = 5U; segments <= 8U; segments++) {
    for (uint32_t bits = 0U; bits < 8U; bits++) {
      bool versioned = (bits & 1U) != 0U, custom = (bits & 2U) != 0U, served = (bits & 4U) != 0U;
      uint32_t at = bits == 4U && segments == 6U ? 1U : (bits == 5U && segments == 7U ? 2U : 0U);
      CHECK(femu_fn_task_operation_path(segments, versioned, custom, served) == at);
    }
  }

  uint32_t count = 0U;
  CHECK(femu_fn_task_retry_attempts(0, 3U, &count) && count == 3U);
  CHECK(femu_fn_task_retry_attempts(7, 3U, &count) && count == 7U);
  CHECK(femu_fn_task_retry_attempts(-1, 3U, &count) && count == UINT32_MAX);
  CHECK(!femu_fn_task_retry_attempts(-2, 3U, &count) && count == 3U);
  CHECK(femu_fn_task_retry_attempts(INT32_MAX, 3U, &count) && count == INT32_MAX);
  CHECK(!femu_fn_task_retry_attempts((int64_t)INT32_MAX + 1, 3U, &count) && count == 3U);
  CHECK(femu_fn_task_retry_doublings(0, 16U, &count) && count == 16U);
  CHECK(femu_fn_task_retry_doublings(2, 16U, &count) && count == 2U);
  CHECK(!femu_fn_task_retry_doublings(-1, 16U, &count) && count == 16U);

  uint64_t ms = 0U, low, high;
  CHECK(femu_fn_task_retry_ms(false, -1, 9U, &ms) && ms == 9U);
  CHECK(femu_fn_task_retry_ms(true, 0, 9U, &ms) && ms == 0U);
  CHECK(femu_fn_task_retry_ms(true, 2, 9U, &ms) && ms == 2000U);
  CHECK(!femu_fn_task_retry_ms(true, -1, 9U, &ms) && ms == 9U);
  CHECK(femu_fn_task_retry_ms(true, INT64_C(315576000000), 9U, &ms) && !femu_fn_task_retry_ms(true, INT64_C(315576000001), 9U, &ms));
  static const struct {
    bool has_low, has_high, fits;
    uint64_t low, high, low_after, high_after;
  } bounds[] = {{true, true, true, 1U, 1U, 1U, 1U}, {true, true, false, 2U, 1U, 2U, 1U}, {true, false, true, 5U, 3U, 5U, 5U},
                {false, true, true, 5U, 3U, 3U, 3U}, {false, false, true, 5U, 3U, 5U, 3U}, {true, false, true, 1U, 3U, 1U, 3U}};
  for (size_t i = 0U; i < sizeof(bounds) / sizeof(bounds[0]); i++) {
    low = bounds[i].low;
    high = bounds[i].high;
    CHECK(femu_fn_task_retry_backoff(bounds[i].has_low, bounds[i].has_high, &low, &high) == bounds[i].fits);
    CHECK(low == bounds[i].low_after && high == bounds[i].high_after);
  }
}

static void cov_fnrt_auth_event_rules(void) {
  for (uint32_t bits = 0U; bits < 8U; bits++) {
    bool filtered = (bits & 1U) != 0U, scoped = (bits & 2U) != 0U, same = (bits & 4U) != 0U;
    CHECK(femu_fn_auth_tenant_delivers(filtered, scoped, same) == (bits % 2U == 0U || bits == 7U));
    uint32_t member = femu_fn_auth_v2_member(filtered, scoped, same);
    CHECK(member == (bits == 0U ? 1U : (bits == 4U ? 2U : 0U)));
    CHECK(femu_fn_auth_origin_delivers(filtered, scoped) == ((bits & 3U) != 3U));
  }
  uint64_t bytes = 1U;
  CHECK(!femu_fn_auth_batch_bytes(1U, 0U, 1U, 0U, 100U, &bytes) && bytes == 0U);
  CHECK(femu_fn_auth_batch_bytes(10U, 2U, 7U, 0U, 20U, &bytes) && bytes == 20U);
  CHECK(femu_fn_auth_batch_bytes(10U, 0U, 7U, 3U, 21U, &bytes) && bytes == 21U);
  CHECK(femu_fn_auth_batch_bytes(10U, 2U, 7U, 3U, 41U, &bytes) && bytes == 41U);
  CHECK(!femu_fn_auth_batch_bytes(10U, 2U, 7U, 3U, 40U, &bytes) && bytes == 0U);
  CHECK(!femu_fn_auth_batch_bytes(UINT64_MAX, 2U, 1U, 1U, UINT64_MAX, &bytes) && bytes == 0U);
  CHECK(strcmp(rt_auth_v2_event_type(0U), "google.firebase.auth.user.v2.created") == 0);
  CHECK(strcmp(rt_auth_v2_event_type(1U), "google.firebase.auth.user.v2.deleted") == 0);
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
  /* An unset environment variable yields a null, zero-length slice. */
  size_t start, end;
  CHECK(femu_fn_rt_emulator_timeout_ms(NULL, 0U, &start, &end) == 0U);
  const char *ws[] = {"", " ", "\t", "\r", "\n"};
  const char *suffix[] = {"", "s", "S"};
  for (unsigned n = 0; n <= 9999; ++n) {
    for (unsigned a = 0; a < 5; ++a) for (unsigned b = 0; b < 5; ++b) for (unsigned k = 0; k < 3; ++k) {
      char value[32];
      int len = snprintf(value, sizeof value, "%s%u%s%s", ws[a], n, suffix[k], ws[b]);
      CHECK(femu_fn_rt_emulator_timeout_ms((const uint8_t *)value, (size_t)len, &start, &end) == (n > 3600 ? 3600 : n) * 1000U);
    }
  }
  const char *bad[] = {"", " ", "-5", "+1", "abc", "540ms", "s", "1 s", "1ss", "1\v", "1\f", "1.0", "1 2", "9999999999999999999999x", "/", ":"};
  for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i)
    CHECK(femu_fn_rt_emulator_timeout_ms((const uint8_t *)bad[i], strlen(bad[i]), &start, &end) == 0U);
  CHECK(femu_fn_rt_emulator_timeout_ms((const uint8_t *)"18446744073709551616", 20, &start, &end) == 3600000U);
  CHECK(femu_fn_rt_emulator_timeout_ms((const uint8_t *)" \t001S\r\n", 8, &start, &end) == 1000U);
  CHECK(start == 2 && end == 6);
  CHECK(femu_fn_timeout_override_ms(1234, 0) == 1234);
  CHECK(femu_fn_timeout_override_ms(1234, 1) == 1);
  CHECK(FEMU_FN_MAX_FUNCTIONS == 1024U);
  char *doc = malloc(65536);
  CHECK(doc != NULL);
  size_t used = (size_t)snprintf(doc, 65536, "{\"functions\":[");
  for (unsigned n = 1; n <= 1025; ++n) {
    used += (size_t)snprintf(doc + used, 65536 - used, "%s{\"name\":\"f%u\",\"trigger\":{\"type\":\"http\"}}", n == 1 ? "" : ",", n);
    if (n != 300 && n != 1024 && n != 1025) continue;
    strcpy(doc + used, "]}");
    char error[128] = "";
    femu_fn_registry_t reg;
    femu_fn_registry_init(&reg);
    bool ok = femu_fn_registry_load_manifest_json(&reg, doc, used + 2, NULL, 0, error, sizeof error);
    if (n <= 1024) CHECK(ok && reg.count == n);
    else CHECK(!ok && !strcmp(error, "too many functions in manifest (limit 1024)"));
    femu_fn_registry_destroy(&reg);
  }
  free(doc);
  static const struct { const char *text; uint32_t ms; } cases[] = {
    {NULL, 0}, {"", 0}, {"0", 0}, {"-1", 0}, {"abc", 0}, {"123ms", 0},
    {"01", 0}, {"1\n", 0}, {"1\r\n", 0}, {"1\r", 0}, {"1 ", 0},
    {"4294967296", 0}, {"18446744073709551616", 0}, {"1", 1000}, {"60", 60000},
    {"599", 599000}, {"600", 600000}, {"601", 600000}, {"9999", 600000}, {"4294967295", 600000},
  };
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
    const char *text = cases[i].text;
    uint32_t ms = femu_fn_rt_discovery_ms((const uint8_t *)(text ? text : ""), text ? strlen(text) : 0U);
    CHECK(ms == cases[i].ms);
    CHECK(femu_fn_rt_outer_startup_ms(ms, false) == (ms ? ms : 60000U));
    CHECK(femu_fn_rt_outer_startup_ms(ms, true) == (ms ? ms + 5000U : 60000U));
  }
  CHECK(femu_fn_rt_startup_ms(1000, 900) == 1900);
  CHECK(femu_fn_rt_startup_ms(1000, 4800) == 5800);
  CHECK(femu_fn_rt_startup_ms(1000, 14999) == 15999);
  CHECK(femu_fn_rt_startup_ms(1000, 15000) == 16000);
  CHECK(femu_fn_rt_startup_ms(605000, UINT64_MAX) == 9680000);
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
  /* Exhaust the runner-resume.pict product, including both sides of the deadline. */
  const uint64_t elapsed[] = {0U, 29999U, 30000U, 30001U};
  for (unsigned flags = 0; flags < 4; ++flags) {
    for (unsigned j = 0; j < 4; ++j) {
      CHECK(femu_fn_rt_resume(flags & 1U, 100U + elapsed[j], 100U, flags & 2U) ==
            ((flags & 1U) && ((flags & 2U) || j >= 2U)));
    }
  }
  /* Check both policies against an unbounded deadline, including wraparound. */
  const uint64_t starts[] = {0U, 1U, 100U, UINT64_MAX - 30000U, UINT64_MAX};
  for (unsigned i = 0; i < sizeof starts / sizeof *starts; ++i) {
    uint64_t start = starts[i];
    const uint64_t times[] = {0U, start - 1U, start, start + 1U, start + 29999U, start + 30000U, UINT64_MAX};
    for (unsigned j = 0; j < sizeof times / sizeof *times; ++j) {
      uint64_t now = times[j];
      bool due = now < start || (unsigned __int128)now >= (unsigned __int128)start + 30000U;
      CHECK(femu_fn_rt_resume(true, now, start, false) == due);
      CHECK(femu_fn_rt_restart_plan(now, start, 5U, &ns, &nr) == due);
      CHECK(ns == (due ? now : start) && nr == (due ? 1U : 5U));
    }
  }
  CHECK(femu_fn_rt_resume(true, 99U, 100U, false));
  CHECK(femu_fn_rt_restart_plan(30100U, 100U, 5U, &ns, &nr) && ns == 30100U && nr == 1U);
  CHECK(femu_fn_rt_restart_plan(1000U, 2000U, 5U, &ns, &nr) && ns == 1000U && nr == 1U);
  CHECK(femu_fn_rt_restart_plan(40000U, 1000U, 5U, &ns, &nr) && ns == 40000U && nr == 1U);
  CHECK(femu_fn_rt_restart_plan(5000U, 1000U, 4U, &ns, &nr) && ns == 1000U && nr == 5U);
  CHECK(!femu_fn_rt_restart_plan(5000U, 1000U, 5U, &ns, &nr) && ns == 1000U && nr == 5U);

  for (size_t used = 0; used <= 8; used++) {
    for (size_t incoming = 0; incoming <= 8; incoming++) {
      size_t keep = femu_fn_rt_tail_keep(used, incoming, 8);
      CHECK(keep + incoming == (used + incoming > 8 ? 8 : used + incoming));
    }
  }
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

  FILE *modes = fopen("verification/pict/functions-event-concurrency.tsv", "r");
  char line[128], mode[16], declared[16], cpu[16], instances[16], extra;
  CHECK(modes && fgets(line, sizeof(line), modes));
  unsigned combinations = 0;
  while (fgets(line, sizeof(line), modes)) {
    CHECK(sscanf(line, "%15s %15s %15s %15s %c", mode, declared, cpu, instances, &extra) == 4);
    CHECK(!strcmp(mode,"serial") || !strcmp(mode,"configured") || !strcmp(mode,"production") || !strcmp(mode,"scaled"));
    CHECK(!strcmp(declared,"unset") || !strcmp(declared,"one") || !strcmp(declared,"six"));
    CHECK(!strcmp(cpu,"full") || !strcmp(cpu,"fractional"));
    CHECK(!strcmp(instances,"unset") || !strcmp(instances,"one") || !strcmp(instances,"zero") || !strcmp(instances,"three"));
    uint32_t setting = !strcmp(mode,"scaled") ? 4U : !strcmp(mode,"configured") ? 3U : !strcmp(mode,"serial") ? 2U : 1U;
    uint32_t count = !strcmp(instances,"three") ? 3U : !strcmp(instances,"one");
    uint32_t configured = !strcmp(declared, "six") ? 6U : !strcmp(declared, "one");
    uint32_t base_max = configured ? configured : !strcmp(cpu, "full") ? 80U : 1U;
    uint32_t maximum = base_max;
    uint32_t slots = femu_fn_rt_slots(maximum, femu_fn_rt_instances(setting == 4U, 2U, count));
    if (setting == 4U) maximum *= count ? count : 20U;
    CHECK(slots == maximum);
    uint32_t sched_max = femu_fn_rt_slots(base_max, femu_fn_rt_instances(setting == 4U && !true, 2U, count));
    CHECK(sched_max == base_max);
    bool parallel = setting == 4U || (strcmp(mode, "serial") && (configured || !strcmp(mode, "production")));
    CHECK(femu_fn_rt_live_limit(false, false, setting, configured, maximum) == (parallel ? maximum : 1U));
    CHECK(femu_fn_rt_live_limit(true, true, setting, configured, sched_max) == base_max);
    CHECK(femu_fn_rt_live_limit(true, false, setting, configured, sched_max) == 1U);
    combinations++;
  }
  CHECK(fclose(modes) == 0 && combinations == 21U);
  CHECK(femu_fn_rt_event_cap(134) == 101U);
  CHECK(femu_fn_rt_slots(65536U, 65536U) == UINT32_MAX);
  CHECK(femu_fn_max_instances(true, 4294967296LL) == UINT32_MAX);
  for (unsigned w = 0; w < 6; ++w) {
    const unsigned expected[] = {3,1,2,255,255,255};
    CHECK(femu_config_event_mode(false,w,true) == 0);
    CHECK(femu_config_event_mode(true,w,false) == expected[w]);
    CHECK(femu_config_event_mode(true,w,true) == (w == 3 ? 4 : expected[w]));
  }
  const uint32_t edge[] = {0,1,2,3,19,20,21,79,80,81,99,100,101,1000,3000,UINT32_MAX-1,UINT32_MAX};
  uint32_t seed = 982451653U;
  for (unsigned i = 0; i < 1000000U; ++i) {
    uint32_t values[5];
    for (unsigned k = 0; k < 5; ++k) {
      seed = seed * 1664525U + 1013904223U;
      values[k] = seed & 128U ? edge[(seed >> 8) % 17] : seed;
    }
    uint32_t m = i % 5, gen = i / 5 % 2 + 1, c = values[0], n = values[1], d = values[2];
    uint32_t live = values[3], late = values[4];
    uint32_t expected = m != 4 ? 1 : n ? n : gen == 1 ? 3000 : 20;
    CHECK(femu_fn_rt_instances(m == 4, gen, n) == expected);
    unsigned __int128 product = (unsigned __int128)c * expected;
    uint32_t cap = product > UINT32_MAX ? UINT32_MAX : (uint32_t)product;
    CHECK(femu_fn_rt_slots(c, expected) == cap);
    bool schedule = i & 16U, overlap = i & 32U;
    uint32_t limit = schedule ? (overlap ? cap : 1) : m == 4 ? cap : m == 2 ? 1 : d ? d : m == 1 ? c : 1;
    CHECK(femu_fn_rt_live_limit(schedule, overlap, m, d, cap) == limit);
    CHECK(femu_fn_rt_event_room(live, late, limit, cap) == (live < limit && (unsigned __int128)live + late < cap));
    int64_t raw = i % 4 == 0 ? INT64_MAX : i % 4 == 1 ? -(int64_t)n : (int64_t)n;
    bool integer = i & 64U, manual = i & 128U, present = i & 256U;
    CHECK(femu_fn_max_instances(integer, raw) == (!integer || raw <= 0 ? 0U : raw > UINT32_MAX ? UINT32_MAX : (uint32_t)raw));
    CHECK(femu_fn_max_instances_refused(manual,present,integer,raw) == (manual && present && (!integer || raw < 0)));
  }
  for (unsigned mask = 0; mask < 16; mask++) {
    bool a = mask & 1U, b = mask & 2U, c = mask & 4U, d = mask & 8U;
    CHECK(femu_fn_rt_key_ready(a, b, c, d) == (!a || mask == 3U));
    CHECK(femu_fn_rt_exclusive_room(a, b, c, d) == (mask == 0U || mask == 1U || mask == 4U));
  }
  const uint64_t caps[] = {0, 1, 1, 2, 3, 4, 5, 6, 6};
  for (uint32_t n = 0; n <= 8; n++) CHECK(femu_fn_rt_event_cap(n) == caps[n]);
  CHECK(femu_fn_rt_event_cap(80U) == 60U);
  CHECK(sizeof(femu_fn_ordering_t) <= 2U * sizeof(void *));
  CHECK(femu_fn_rt_event_room(5U, 0U, 6U, 6U));
  CHECK(!femu_fn_rt_event_room(5U, 1U, 6U, 6U));
  CHECK(!femu_fn_rt_event_room(5U, 0U, 6U, 4U));
  CHECK(!femu_fn_rt_event_room(5U, 0U, 6U, 5U));
  CHECK(!femu_fn_rt_event_room(1U, UINT32_MAX, 6U, 6U));
  CHECK(femu_fn_rt_event_room(0U, 1U, 1U, 80U));
  CHECK(!femu_fn_rt_event_room(1U, 0U, 1U, 80U));
  CHECK(femu_fn_rt_dispatch_gate(4U, 4U, false, 0U, 2U, false, false) == 0U);
  CHECK(femu_fn_rt_dispatch_gate(1U, 4U, true, 2U, 2U, false, true) == 3U);
  CHECK(femu_fn_rt_dispatch_gate(1U, 4U, false, 2U, 2U, false, false) == 0U);
  CHECK(femu_fn_rt_dispatch_gate(1U, 4U, false, 0U, 2U, true, false) == 1U);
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

  /* Segments 5 to 9 by the method: none, another one, batchCreate, batchDelete. */
  static const uint32_t forms[5][4] = {{0U, 0U, 0U, 0U}, {1U, 1U, 1U, 1U}, {2U, 0U, 4U, 5U}, {3U, 0U, 0U, 0U}, {0U, 0U, 0U, 0U}};
  for (uint32_t segments = 5U; segments <= 9U; segments++) {
    for (uint32_t method = 0U; method < 4U; method++) CHECK(femu_fn_rt_tasks_path(segments, method) == forms[segments - 5U][method]);
  }
  cov_fnrt_task_batch_rules();
  cov_fnrt_auth_event_rules();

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

  CHECK(femu_fn_rt_supervises(false, 2U, false, true, true));
  CHECK(!femu_fn_rt_supervises(false, 1U, false, true, true));
  CHECK(!femu_fn_rt_supervises(false, 0U, true, true, true));
  CHECK(!femu_fn_rt_supervises(false, 1U, false, false, false));
  CHECK(femu_fn_rt_supervises(false, 1U, false, false, true));
  CHECK(!femu_fn_rt_supervises(true, 2U, true, false, true));
  CHECK(femu_fn_rt_supervises(false, 0U, true, false, true));
  CHECK(!femu_fn_rt_supervises(false, 0U, false, false, true));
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

  /* Full PICT product. Credentials are absent, Firebase ID, Google identity and owner. */
  const unsigned kinds[] = {0, 1, 8, 7};
  for (unsigned profile = 0; profile < 2; ++profile) {
    for (unsigned k = 0; k < 4; ++k) {
      for (unsigned c = 0; c < 4; ++c) {
        unsigned mode = femu_fn_public_mode(kinds[k], profile != 0, false);
        unsigned code = mode == 0 ? 404 : mode == 1 ? 0 : femu_fn_rt_invoker_refusal(c == 3, c == 2, c != 0);
        CHECK(code == (k == 3 || (k == 2 && !profile) ? 404U : k == 2 && c < 2 ? (c ? 401U : 403U) : 0U));
      }
    }
  }
  CHECK(femu_fn_reload_time(true, 60, 120) == 60);
  CHECK(femu_fn_reload_time(false, 60, 120) == 120);
  CHECK(femu_fn_refused_filter(true, false, true, true) == 1U);
  CHECK(femu_fn_refused_filter(true, false, false, true) == 2U);
  CHECK(!femu_fn_refused_filter(true, true, true, true));
  CHECK(!femu_fn_refused_filter(false, false, true, true));
  CHECK(!femu_fn_refused_filter(true, false, false, false));
  for (unsigned length = 0; length <= 10; ++length) {
    CHECK(femu_fn_weekday_length(true, length) == length);
    CHECK(femu_fn_weekday_length(false, length) == (length > 3 ? 3U : length));
  }
  for (unsigned day = 28; day <= 31; ++day) {
    CHECK(femu_fn_impossible_day(day, true, true, true, false) == (day >= 30));
    CHECK(femu_fn_impossible_day(day, true, true, false, false) == (day == 31));
    CHECK(!femu_fn_impossible_day(day, true, true, false, true));
    CHECK(!femu_fn_impossible_day(day, true, false, true, false));
    CHECK(!femu_fn_impossible_day(day, false, true, true, false));
  }
  CHECK(femu_fn_single_end(true, false, 2, 1, 12) == 12);
  CHECK(femu_fn_single_end(true, true, 2, 1, 12) == 1);
  CHECK(femu_fn_single_end(false, true, 2, 1, 12) == 12);
  CHECK(femu_fn_single_end(false, true, 1, 1, 12) == 1);
  CHECK(femu_fn_public_mode(0, true, true) == 2);
  CHECK(femu_fn_public_mode(1, false, true) == 1);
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
  for (unsigned mask = 0; mask < 8; ++mask) {
    unsigned policy = mask & 3U;
    CHECK(femu_fn_rt_drop_on_fin(policy, mask & 4U) == ((mask & 4U) || policy == 1U || policy == 2U));
    CHECK(femu_fn_rt_relay(mask & 1U, mask & 2U, mask & 4U) == ((mask & 1U) || mask == 2U));
  }
  CHECK(femu_fn_rt_stream_ask(true, false, 1U) == 0U);
  CHECK(femu_fn_rt_stream_ask(false, false, 2U) == 2U);
  CHECK(femu_fn_rt_stream_ask(true, true, 2U) == 0U);
  CHECK(femu_fn_rt_stream_ask(true, false, 2U) == 1U);
  CHECK(femu_fn_rt_credential_verdict(false, 2U, 5U, false) == 0U);
  CHECK(femu_fn_rt_credential_verdict(true, 2U, 5U, false) == 1U);
  CHECK(femu_fn_rt_credential_verdict(true, 1U, 5U, false) == 2U);
  CHECK(femu_fn_rt_credential_verdict(true, 1U, 0U, false) == 0U);
  CHECK(femu_fn_rt_app_check_refusal(false, true) == 401U);
  CHECK(femu_fn_rt_app_check_refusal(true, true) == 0U);
  CHECK(femu_fn_rt_app_check_refusal(false, false) == 0U);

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
  CHECK(femu_spawn_close_last() == UINT32_MAX);
  CHECK(femu_spawn_flags(2, 4, 8, 0) == 14);
  CHECK(femu_spawn_flags(2, 4, 8, 16) == 30);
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
      "onTopic.__femuTrigger = { generation: 2, timeoutSeconds: 17, trigger: { type: 'pubsub', topic: 'demo-topic' } };\n"
      "import { writeFileSync } from 'node:fs'; export const onTick = async () => { writeFileSync(new URL('tick', import.meta.url), 'ok'); };\n"
      "onTick.__femuTrigger = { generation: 2, trigger: { type: 'schedule', schedule: 'every 5 minutes' } };\n"
      "export const onTask = async (req, res) => { await new Promise(r => setTimeout(r, 2000)); res.status(204).end(); };\n"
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

  /* Admitted App Check token passes guardedCall and replayCall. */
  char ac_hdr[4352];
  snprintf(ac_hdr, sizeof(ac_hdr), "Content-Type: application/json\r\nX-Firebase-AppCheck: %s\r\n", ac_token);
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrt/us-central1/guardedCall",
                         ac_hdr, "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
  CHECK(strstr(cov_fnrt_body(g_cov_fnrt_resp), "1:100:web:cov") != NULL);

  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", "/demo-fnrt/us-central1/replayCall",
                         ac_hdr, "{\"data\":{}}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);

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
    const char *key = "FUNCTIONS_EMULATOR_TIMEOUT_SECONDS";
    char *saved = getenv(key) ? strdup(getenv(key)) : NULL;
    cov_fnrt_write_file(fn_dir, ".env.local", mode == 3 ? "FUNCTIONS_EMULATOR_TIMEOUT_SECONDS=0\n" : "FUNCTIONS_EMULATOR_TIMEOUT_SECONDS=41s\n");
    CHECK((mode == 0 ? unsetenv(key) : setenv(key, mode == 1 ? "75" : "bad", 1)) == 0);
    CHECK(femu_server_init(&srv, &cfg));
    const femu_fn_registry_t *loaded = femu_fn_test_registry(srv.fn_rt);
    CHECK(loaded && loaded->count > 1);
    for (uint32_t j = 0; j < loaded->count; ++j) {
      const femu_fn_def_t *def = &loaded->defs[j];
      uint32_t base = !strcmp(def->name, "onTopic") ? 17000U : 60000U;
      CHECK(def->base_timeout_ms == base);
      CHECK(def->timeout_ms == (mode == 3 ? base : mode == 1 ? 75000U : 41000U));
    }
    if (mode == 3) {
      for (int restore = 0; restore < 2; ++restore) {
        cov_fnrt_write_file(fn_dir, ".env.local", restore ? "" : "FUNCTIONS_EMULATOR_TIMEOUT_SECONDS=1s\n");
        for (int step = 0; step < 2000 && (loaded->defs[0].timeout_ms == 1000U) == restore; ++step)
          (void)femu_server_step(&srv, 5);
        for (uint32_t j = 0; j < loaded->count; ++j) {
          const femu_fn_def_t *def = &loaded->defs[j];
          CHECK(def->timeout_ms == (restore ? def->base_timeout_ms : 1000U));
        }
        const femu_fn_outbox_t *box = femu_fn_test_outbox(srv.fn_rt);
        uint32_t before = box->history_count;
        cov_fnrt_http_exchange(&srv, srv.bound_product_port[FEMU_PRODUCT_TASKS], "POST",
                               "/projects/demo-fnrt/locations/us-central1/queues/onTask/tasks",
                               "Content-Type: application/json\r\n",
                               "{\"task\":{\"dispatchDeadline\":\"45s\",\"retryConfig\":{\"maxAttempts\":1},\"httpRequest\":{\"body\":\"e30=\"}}}",
                               g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
        CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 200U);
        for (int step = 0; step < 2000 && box->history_count == before; ++step) (void)femu_server_step(&srv, 5);
        CHECK(box->history_count == before + 1U);
        const femu_fn_event_record_t *delivered = &box->history[(box->history_head + before) % FEMU_FN_MAX_HISTORY_RECORDS];
        CHECK(delivered->task_dispatch && delivered->task_deadline_seconds == 45U);
        CHECK(delivered->timeout_ms == (restore ? 60000U : 1000U));
        CHECK(delivered->attempt == 1U);
        if (restore) CHECK(delivered->state == FEMU_FN_EV_SUCCEEDED);
        else {
          CHECK(delivered->task_response_count == 0U);
          CHECK(strcmp(delivered->last_error, "task function execution timed out") == 0);
        }
      }
    }
    CHECK((saved ? setenv(key, saved, 1) : unsetenv(key)) == 0);
    free(saved);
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

/* --- 2nd gen Auth events, per-task retry and task batches through the bundled Node runner --- */

static const char kCovFnrtJson[] = "Content-Type: application/json\r\n";

/* The response body of one request, after checking its status. */
static const char *cov_fnrt_call(femu_server_t *srv, uint16_t port, const char *method, const char *target,
                                 const char *headers, const char *body, uint16_t status) {
  cov_fnrt_http_exchange(srv, port, method, target, headers, body, g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  if (cov_fnrt_status(g_cov_fnrt_resp) != status) fprintf(stderr, "%s %s: %s\n", method, target, g_cov_fnrt_resp);
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == status);
  return cov_fnrt_body(g_cov_fnrt_resp);
}

/* The headers of a control plane request. */
static const char *cov_fnrt_control(femu_server_t *srv) {
  static char headers[192];
  snprintf(headers, sizeof(headers), "Authorization: Bearer %s\r\nContent-Type: application/json\r\n", srv->control_token);
  return headers;
}

/* Wait until the handlers of `dir` wrote `lines` events, let a surplus one arrive, and read them. */
static size_t cov_fnrt_events(femu_server_t *srv, const char *dir, size_t lines, char *out, size_t cap) {
  char path[1024];
  snprintf(path, sizeof(path), "%s/events.jsonl", dir);
  uint64_t deadline = femu_product_now_ms() + 20000U, settled = 0U;
  size_t count = 0U;
  while (femu_product_now_ms() < deadline) {
    (void)femu_server_step(srv, 5);
    FILE *file = fopen(path, "rb");
    if (file == NULL) continue;
    size_t length = fread(out, 1U, cap - 1U, file);
    fclose(file);
    out[length] = '\0';
    count = 0U;
    for (size_t i = 0U; i < length; i++) count += out[i] == '\n';
    if (count < lines) continue;
    if (settled == 0U) settled = femu_product_now_ms() + 200U;
    if (femu_product_now_ms() >= settled) break;
  }
  return count;
}

/* The line of `text` that `name` wrote as its `nth` event, cut out in place. */
static char *cov_fnrt_event(char *text, const char *name, size_t nth, char *out, size_t cap) {
  char mark[96];
  snprintf(mark, sizeof(mark), "{\"handler\":\"%s\",", name);
  char *at = strstr(text, mark);
  while (at != NULL && nth-- > 0U) at = strstr(at + 1, mark);
  CHECK(at != NULL);
  size_t length = strcspn(at, "\n");
  CHECK(length < cap);
  memcpy(out, at, length);
  out[length] = '\0';
  return out;
}

static void cov_fnrt_auth_v2_delivery(void) {
  char dir_tmpl[] = "/tmp/femu-cov-fnau-XXXXXX";
  char *dir = mkdtemp(dir_tmpl);
  CHECK(dir != NULL);
  cov_fnrt_write_file(dir, "package.json", "{\"name\":\"cov-fnau\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  cov_fnrt_write_file(
      dir, "index.mjs",
      "import { appendFileSync } from 'node:fs';\n"
      "const auth = (handler, generation, eventType, tenantId) => {\n"
      "  const fn = async (event) => { await new Promise((done) => setTimeout(done, 500));\n"
      "    appendFileSync(new URL('events.jsonl', import.meta.url), JSON.stringify({ handler, event }) + '\\n'); };\n"
      "  fn.__femuTrigger = { generation, trigger: { type: 'auth', eventType: 'google.firebase.auth.user.' + eventType, ...(tenantId ? { tenantId } : {}) } };\n"
      "  return fn;\n"
      "};\n"
      "export const legacy = auth('legacy', 1, 'v1.created');\n"
      "export const made = auth('made', 2, 'v2.created');\n"
      "export const madeAcme = auth('madeAcme', 2, 'v2.created', 'acme-1');\n"
      "export const gone = auth('gone', 2, 'v2.deleted');\n"
      "export const goneAcme = auth('goneAcme', 2, 'v2.deleted', 'acme-1');\n");

  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnau";
  femu_auth_tenant_seed_t tenant = {.id = femu_slice_from_cstr("acme-1"),
                                    .body_json = femu_slice_from_cstr("{\"displayName\":\"acme-1\",\"allowPasswordSignup\":true}")};
  static femu_profile_t profile;
  femu_profile_init(&profile);
  profile.auth_tenant_seeds = &tenant;
  profile.auth_tenant_seed_count = 1U;
  cfg.profile = &profile;
  cfg.functions_dir = dir;
  /* Three records are the most one change needs. The handlers take a while, so the tenant's changes find no room and wait
   * in the Auth backlog. */
  cfg.functions_max_outbox_records = 3U;
  CHECK(femu_server_init(&srv, &cfg));

  char local_id[2][64];
  static char payload[8192], token[4096];
  static const char *const bodies[] = {
      "{\"email\":\"plain@example.com\",\"password\":\"pw123456\",\"displayName\":\"P \\\"Q\\\"\",\"returnSecureToken\":true}",
      "{\"email\":\"member@example.com\",\"password\":\"pw123456\",\"tenantId\":\"acme-1\",\"returnSecureToken\":true}"};
  for (size_t i = 0U; i < 2U; i++) {
    const char *body = cov_fnrt_call(&srv, srv.bound_http_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=demo",
                                     kCovFnrtJson, bodies[i], 200U);
    const char *id = strstr(body, "\"localId\":"), *issued = strstr(body, "\"idToken\":");
    CHECK(id != NULL && sscanf(id, "\"localId\": \"%63[^\"]\"", local_id[i]) == 1);
    CHECK(issued != NULL && sscanf(issued, "\"idToken\": \"%4095[^\"]\"", token) == 1);
    snprintf(payload, sizeof(payload), "{\"idToken\":\"%s\"%s}", token, i == 1U ? ",\"tenantId\":\"acme-1\"" : "");
    (void)cov_fnrt_call(&srv, srv.bound_http_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:delete?key=demo",
                        kCovFnrtJson, payload, 200U);
  }

  static char events[65536];
  char line[4096], want[256];
  /* legacy twice, made twice, madeAcme once, gone twice and goneAcme once. */
  size_t seen = cov_fnrt_events(&srv, dir, 8U, events, sizeof(events));
  if (seen != 8U) fprintf(stderr, "events:\n%s\n", events);
  CHECK(seen == 8U);

  /* The first sign-in with a custom token creates a user. Only the 1st gen trigger fires, with or without a tenant. */
  static const char *const custom[] = {"{\"token\":\"{\\\"uid\\\":\\\"custom-1\\\"}\",\"returnSecureToken\":true}",
                                       "{\"token\":\"{\\\"uid\\\":\\\"custom-1\\\"}\",\"returnSecureToken\":true}",
                                       "{\"token\":\"{\\\"uid\\\":\\\"custom-2\\\"}\",\"tenantId\":\"acme-1\",\"returnSecureToken\":true}"};
  for (size_t i = 0U; i < 3U; i++) {
    const char *body = cov_fnrt_call(&srv, srv.bound_http_port, "POST",
                                     "/identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=demo", kCovFnrtJson, custom[i], 200U);
    CHECK(strstr(body, i == 1U ? "\"isNewUser\":false" : "\"isNewUser\":true") != NULL);
  }
  seen = cov_fnrt_events(&srv, dir, 10U, events, sizeof(events));
  if (seen != 10U) fprintf(stderr, "events:\n%s\n", events);
  CHECK(seen == 10U);
  for (size_t i = 0U; i < 2U; i++) {
    cov_fnrt_event(events, "legacy", 2U + i, line, sizeof(line));
    CHECK(strstr(line, i == 0U ? "\"uid\":\"custom-1\"" : "\"uid\":\"custom-2\"") != NULL);
  }

  /* The default project has no `tenantid`. The filtered handlers skipped its user. */
  cov_fnrt_event(events, "made", 0U, line, sizeof(line));
  CHECK(strstr(line, "\"specversion\":\"1.0\",\"id\":\"") != NULL);
  CHECK(strstr(line, "\"source\":\"//identitytoolkit.googleapis.com/projects/demo-fnau\",\"type\":\"google.firebase.auth.user.v2.created\"") != NULL);
  snprintf(want, sizeof(want), "\"subject\":\"users/%s\",\"datacontenttype\":\"application/json\",\"data\":{\"value\":{", local_id[0]);
  CHECK(strstr(line, want) != NULL);
  snprintf(want, sizeof(want), "\"uid\":\"%s\"", local_id[0]);
  CHECK(strstr(line, want) != NULL);
  CHECK(strstr(line, "\"displayName\":\"P \\\"Q\\\"\"") != NULL);
  CHECK(strstr(line, "\"metadata\":{\"createTime\":\"") != NULL && strstr(line, "creationTime") == NULL);
  CHECK(strstr(line, "\"uid\":\"plain@example.com\"") != NULL && strstr(line, "\"providerId\":\"password\"") != NULL);
  CHECK(strstr(line, "null") == NULL && strstr(line, "tenant") == NULL && strstr(line, "oldValue") == NULL);

  cov_fnrt_event(events, "madeAcme", 0U, line, sizeof(line));
  snprintf(want, sizeof(want), "\"subject\":\"users/%s\",\"tenantid\":\"acme-1\",", local_id[1]);
  CHECK(strstr(line, want) != NULL && strstr(line, "\"data\":{\"value\":{") != NULL && strstr(line, "tenantId") == NULL);
  cov_fnrt_event(events, "made", 1U, line, sizeof(line));
  CHECK(strstr(line, want) != NULL);

  cov_fnrt_event(events, "gone", 0U, line, sizeof(line));
  CHECK(strstr(line, "\"type\":\"google.firebase.auth.user.v2.deleted\"") != NULL && strstr(line, "tenant") == NULL);
  CHECK(strstr(line, "\"data\":{\"oldValue\":{") != NULL && strstr(line, local_id[0]) != NULL);
  cov_fnrt_event(events, "goneAcme", 0U, line, sizeof(line));
  CHECK(strstr(line, want) != NULL && strstr(line, "\"data\":{\"oldValue\":{") != NULL);

  /* The 1st gen handler still gets the 1st gen record. */
  cov_fnrt_event(events, "legacy", 1U, line, sizeof(line));
  CHECK(strstr(line, "\"tokensValidAfterTime\":null") != NULL && strstr(line, "\"metadata\":{\"creationTime\":\"") != NULL);

  femu_server_destroy(&srv);
  cov_fnrt_rm_rf(dir);
}

static void cov_fnrt_auth_manifest(void) {
  static const struct {
    const char *trigger, *error;
    bool v2;
    femu_fn_auth_event_t event;
    const char *tenant;
  } rows[] = {
      {"\"eventType\":\"google.firebase.auth.user.v2.created\"", NULL, true, FEMU_FN_AUTH_CREATE, ""},
      {"\"eventType\":\"google.firebase.auth.user.v2.deleted\",\"tenantId\":\"acme-1\"", NULL, true, FEMU_FN_AUTH_DELETE, "acme-1"},
      {"\"eventType\":\"google.firebase.auth.user.v2.created\",\"tenantId\":null", NULL, true, FEMU_FN_AUTH_CREATE, ""},
      {"\"eventType\":\"google.firebase.auth.user.v1.deleted\"", NULL, false, FEMU_FN_AUTH_DELETE, ""},
      {"\"eventType\":\"google.firebase.auth.user.v3.created\"", "unsupported auth eventType", false, FEMU_FN_AUTH_CREATE, ""},
      {"\"eventType\":\"google.firebase.auth.user.v2.created\",\"tenantId\":7", "has an invalid tenantId", false, FEMU_FN_AUTH_CREATE, ""},
      {"\"eventType\":\"google.firebase.auth.user.v1.created\",\"tenantId\":\"acme-1\"", "only 2nd gen triggers filter by tenantId",
       false, FEMU_FN_AUTH_CREATE, ""},
  };
  for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
    char manifest[512], error[256] = "";
    int length = snprintf(manifest, sizeof(manifest),
                          "{\"functions\":[{\"name\":\"f\",\"generation\":2,\"trigger\":{\"type\":\"auth\",%s}}]}", rows[i].trigger);
    femu_fn_registry_t reg;
    femu_fn_registry_init(&reg);
    bool loaded = femu_fn_registry_load_manifest_json(&reg, manifest, (size_t)length, "b", 0, error, sizeof(error));
    CHECK(loaded == (rows[i].error == NULL));
    if (loaded) {
      CHECK(reg.count == 1U && reg.defs[0].kind == FEMU_FN_TRIG_AUTH && reg.defs[0].auth_v2 == rows[i].v2);
      CHECK(reg.defs[0].auth_event == rows[i].event && strcmp(reg.defs[0].auth_tenant, rows[i].tenant) == 0);
    } else {
      CHECK(strstr(error, rows[i].error) != NULL);
    }
    femu_fn_registry_destroy(&reg);
  }
}

#define COV_FNRT_QUEUE "projects/demo-fnbt/locations/us-central1/queues/taskQ"

static const char *cov_fnrt_tasks(femu_server_t *srv, const char *method, const char *suffix, const char *body, uint16_t status) {
  char target[512];
  snprintf(target, sizeof(target), "/" COV_FNRT_QUEUE "/tasks%s", suffix);
  return cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], method, target, kCovFnrtJson, body, status);
}

/* `GET` an operation under `prefix`, the queue's location in `project` and `location`. */
static const char *cov_fnrt_operation(femu_server_t *srv, const char *method, const char *prefix, const char *location,
                                      const char *id, uint16_t status) {
  char target[512];
  snprintf(target, sizeof(target), "%s/projects/demo-fnbt/locations/%s/operations/%s", prefix, location, id);
  return cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], method, target, kCovFnrtJson, NULL, status);
}

/* The tasks waiting in both queues of the suite. */
static unsigned cov_fnrt_waiting(femu_server_t *srv) {
  static const char *const keys[] = {"\"queue:demo-fnbt-us-central1-taskQ\":", "\"queue:demo-fnbt-us-central1-other\":"};
  const char *body = cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], "GET", "/queueStats", "", NULL, 200U);
  unsigned total = 0U;
  for (size_t i = 0U; i < 2U; i++) {
    unsigned count;
    const char *at = strstr(body, keys[i]);
    at = at != NULL ? strstr(at, "\"numberOfTasks\":") : NULL;
    CHECK(at != NULL && sscanf(at, "\"numberOfTasks\":%u", &count) == 1);
    total += count;
  }
  return total;
}

/* A repeated `requestId` runs nothing and answers the first operation, which can also be read. */
static void cov_fnrt_task_operations(femu_server_t *srv) {
  static char first[16384], request[1024];
  static const char id[] = "a1b2c3d4-0000-4000-8000-00000000000a", upper[] = "A1B2C3D4-0000-4000-8000-00000000000A";
  static const char create[] = "{\"requestId\":\"%s\",\"requests\":[{\"task\":{\"httpRequest\":{\"body\":\"e30=\"},"
                               "\"scheduleTime\":\"2026-01-02T00:00:00Z\"}},{\"task\":{\"httpRequest\":{\"body\":\"e30=\"},\"scheduleTime\":\"2026-01-02T00:00:00Z\"}}]}";
  static const char queue2[] = "/projects/demo-fnbt/locations/us-central1/queues/other/tasks:batchCreate";
  unsigned waiting = cov_fnrt_waiting(srv);

  /* Tasks without a name would be made twice. */
  snprintf(request, sizeof(request), create, id);
  const char *body = cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U);
  CHECK(strlen(body) < sizeof(first));
  strcpy(first, body);
  CHECK(strstr(first, "\"state\": \"SUCCEEDED\"") != NULL && strstr(first, id) != NULL);
  CHECK(cov_fnrt_waiting(srv) == waiting + 2U);
  CHECK(strcmp(cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U), first) == 0);
  /* A UUID has no case. */
  snprintf(request, sizeof(request), create, upper);
  CHECK(strcmp(cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U), first) == 0);
  CHECK(cov_fnrt_waiting(srv) == waiting + 2U);

  /* The operation belongs to its queue. The other queue runs its own request, and one that is refused keeps nothing. */
  body = cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], "POST", queue2, kCovFnrtJson, request, 200U);
  CHECK(strcmp(body, first) != 0 && strstr(body, "/queues/other/tasks/") != NULL);
  CHECK(cov_fnrt_waiting(srv) == waiting + 4U);
  CHECK(strcmp(cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U), first) == 0);
  static const char refused[] = "a1b2c3d4-0000-4000-8000-00000000000b";
  snprintf(request, sizeof(request), "{\"requestId\":\"%s\",\"requests\":[{\"task\":{\"nope\":1}}]}", refused);
  (void)cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 400U);
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", refused, 404U);

  /* A deletion that is repeated still succeeds, though the task is gone. */
  static const char gone[] = "a1b2c3d4-0000-4000-8000-00000000000c", again[] = "a1b2c3d4-0000-4000-8000-00000000000d";
  (void)cov_fnrt_tasks(srv, "POST", "", "{\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/op1\",\"httpRequest\":{\"body\":\"e30=\"},\"scheduleTime\":\"2026-01-02T00:00:00Z\"}}", 200U);
  snprintf(request, sizeof(request), "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/op1\"],\"requestId\":\"%s\"}", gone);
  strcpy(first, cov_fnrt_tasks(srv, "POST", ":batchDelete", request, 200U));
  CHECK(strstr(first, "\"state\": \"SUCCEEDED\"") != NULL);
  CHECK(strcmp(cov_fnrt_tasks(srv, "POST", ":batchDelete", request, 200U), first) == 0);
  snprintf(request, sizeof(request), "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/op1\"],\"requestId\":\"%s\"}", again);
  CHECK(strstr(cov_fnrt_tasks(srv, "POST", ":batchDelete", request, 200U), "\"code\": 10,") != NULL);

  /* Reads, with and without the API version. */
  CHECK(strcmp(cov_fnrt_operation(srv, "GET", "", "us-central1", gone, 200U), first) == 0);
  CHECK(strcmp(cov_fnrt_operation(srv, "GET", "/v2", "us-central1", gone, 200U), first) == 0);
  (void)cov_fnrt_operation(srv, "GET", "/v3", "us-central1", gone, 404U);
  (void)cov_fnrt_operation(srv, "POST", "/v2", "us-central1", gone, 405U);
  body = cov_fnrt_operation(srv, "GET", "/v2", "us-east1", gone, 404U);
  CHECK(strstr(body, "\"message\": \"Requested entity was not found.\"") != NULL && strstr(body, "\"status\": \"NOT_FOUND\"") != NULL);
  (void)cov_fnrt_operation(srv, "GET", "/v2", "us-central", gone, 404U);
  (void)cov_fnrt_operation(srv, "GET", "/v2", "us-central1", "a1b2c3d4-0000-4000-8000-00000000000", 404U);
  (void)cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], "GET",
                      "/v2/projects/other/locations/us-central1/operations/a1b2c3d4-0000-4000-8000-00000000000c", kCovFnrtJson, NULL, 404U);
  /* An operation nothing came of is kept as well. The HTML escapes of a strict answer are applied once. */
  static const char failed[] = "a1b2c3d4-0000-4000-8000-00000000000e";
  snprintf(request, sizeof(request), "{\"requestId\":\"%s\",\"requests\":[{\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/a&<b>\",\"httpRequest\":{}}}]}", failed);
  strcpy(first, cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U));
  CHECK(strstr(first, "\"code\": 10,") != NULL && strstr(first, "a\\u0026\\u003cb\\u003e") != NULL);
  CHECK(strcmp(cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U), first) == 0);
  CHECK(strcmp(cov_fnrt_operation(srv, "GET", "/v2", "us-central1", failed, 200U), first) == 0);
  /* A request without an ID gets a generated one, which is as good. */
  strcpy(first, cov_fnrt_tasks(srv, "POST", ":batchDelete", "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/op1\"]}", 200U));
  char generated[37];
  CHECK(sscanf(first, "{\n  \"name\": \"projects/demo-fnbt/locations/us-central1/operations/%36[^\"]\"", generated) == 1);
  CHECK(strcmp(cov_fnrt_operation(srv, "GET", "/v2", "us-central1", generated, 200U), first) == 0);
  CHECK(strstr(cov_fnrt_tasks(srv, "POST", ":batchDelete", "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/op1\"],\"requestId\":\"\"}", 200U), generated) == NULL);

  /* The 64 newest operations are kept. */
  char counted[37];
  for (uint32_t i = 0U; i < 65U; i++) {
    snprintf(counted, sizeof(counted), "b1b2c3d4-0000-4000-8000-%012u", (unsigned)i);
    snprintf(request, sizeof(request), "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/op1\"],\"requestId\":\"%s\"}", counted);
    (void)cov_fnrt_tasks(srv, "POST", ":batchDelete", request, 200U);
  }
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", gone, 404U);
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", "b1b2c3d4-0000-4000-8000-000000000000", 404U);
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", "b1b2c3d4-0000-4000-8000-000000000001", 200U);
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", "b1b2c3d4-0000-4000-8000-000000000064", 200U);
}

/* The kept operations stay within 64 MiB, and a session reset forgets them. */
static void cov_fnrt_task_operation_budget(femu_server_t *srv) {
  enum { LARGE = 3900000 };
  char *request = malloc(LARGE + 1024U), id[37];
  CHECK(request != NULL);
  /* The operation quotes the refused task ID, so each one takes 3.9 MB. The 18th passes the budget. */
  for (unsigned i = 0U; i < 18U; i++) {
    snprintf(id, sizeof(id), "c1b2c3d4-0000-4000-8000-%012u", i);
    size_t at = (size_t)snprintf(request, 1024U, "{\"requestId\":\"%s\",\"requests\":[{\"task\":{\"httpRequest\":{},\"name\":\"" COV_FNRT_QUEUE "/tasks/", id);
    memset(request + at, 'a', LARGE);
    strcpy(request + at + LARGE, "\"}}]}");
    if (i == 17U) (void)cov_fnrt_operation(srv, "GET", "", "us-central1", "c1b2c3d4-0000-4000-8000-000000000000", 200U);
    CHECK(strstr(cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U), id) != NULL);
  }
  free(request);
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", "c1b2c3d4-0000-4000-8000-000000000000", 404U);
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", "c1b2c3d4-0000-4000-8000-000000000001", 200U);
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", id, 200U);
  CHECK(femu_fn_runtime_reset_epoch_and_respawn(srv->fn_rt, true, true));
  (void)cov_fnrt_operation(srv, "GET", "", "us-central1", id, 404U);
}

/* One task named `id` with `extra` members. A task scheduled for later is not dispatched. */
static const char *cov_fnrt_task(char out[1024], const char *id, const char *extra) {
  snprintf(out, 1024U, "{\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/%s\",\"httpRequest\":{\"body\":\"e30=\"}%s}}", id, extra);
  return out;
}

static void cov_fnrt_task_retry_config(femu_server_t *srv) {
  char task[1024];
  /* The answer keeps the members the caller gave, in the order of the message, and so does a read. */
  const char *body = cov_fnrt_tasks(srv, "POST", "", cov_fnrt_task(task, "echo", ",\"scheduleTime\":\"2026-01-20T00:00:00Z\",\"retryConfig\":"
      "{\"maxDoublings\":\"2\",\"maxBackoff\":\"30.9s\",\"minBackoff\":\"5s\",\"maxRetryDuration\":\"0s\",\"maxAttempts\":7}"), 200U);
  static const char kept[] = "\"view\": \"BASIC\",\n  \"retryConfig\": {\n    \"maxAttempts\": 7,\n    \"maxRetryDuration\": \"0s\",\n"
                             "    \"minBackoff\": \"5s\",\n    \"maxBackoff\": \"30s\",\n    \"maxDoublings\": 2\n  }\n}";
  CHECK(strstr(body, kept) != NULL);
  CHECK(strstr(cov_fnrt_tasks(srv, "GET", "/echo", NULL, 200U), kept) != NULL);
  body = cov_fnrt_tasks(srv, "POST", "", cov_fnrt_task(task, "bare", ",\"scheduleTime\":\"2026-01-20T00:00:00Z\",\"retryConfig\":{}"), 200U);
  CHECK(strstr(body, "\"retryConfig\": {}\n}") != NULL);
  body = cov_fnrt_tasks(srv, "POST", "", cov_fnrt_task(task, "none", ",\"scheduleTime\":\"2026-01-20T00:00:00Z\",\"retryConfig\":null"), 200U);
  CHECK(strstr(body, "retryConfig") == NULL);

  static const struct {
    const char *config, *message;
  } bad[] = {
      {"7", "Invalid value at 'task.retry_config' (type.googleapis.com/google.cloud.tasks.v2.RetryConfig), 7"},
      {"{\"attempts\":1}", "Unknown name \\\"attempts\\\" at 'task.retry_config': Cannot find field."},
      {"{\"maxAttempts\":\"x\"}", "Invalid value at 'task.retry_config.max_attempts' (TYPE_INT32), \\\"x\\\""},
      {"{\"maxAttempts\":1.5}", "Invalid value at 'task.retry_config.max_attempts' (TYPE_INT32), 1.5"},
      {"{\"maxDoublings\":2147483648}", "Invalid value at 'task.retry_config.max_doublings' (TYPE_INT32), 2147483648"},
      {"{\"minBackoff\":\"5\"}", "Field 'minBackoff', Illegal duration format; duration must end with 's'"},
      {"{\"maxBackoff\":5}", "Field 'maxBackoff', Illegal duration format; duration must end with 's'"},
      {"{\"maxAttempts\":-2}", "Task.retryConfig.maxAttempts must be greater than or equal to -1."},
      {"{\"maxDoublings\":-1}", "Task.retryConfig.maxDoublings must not be negative."},
      {"{\"maxRetryDuration\":\"-1s\"}", "The durations of Task.retryConfig must not be negative."},
      {"{\"minBackoff\":\"9s\",\"maxBackoff\":\"8s\"}", "minBackoff must be less than or equal to"},
  };
  for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    char extra[256];
    snprintf(extra, sizeof(extra), ",\"retryConfig\":%s", bad[i].config);
    body = cov_fnrt_tasks(srv, "POST", "", cov_fnrt_task(task, "refused", extra), 400U);
    if (strstr(body, bad[i].message) == NULL) fprintf(stderr, "row %zu: %s\n", i, body);
    CHECK(strstr(body, bad[i].message) != NULL && strstr(body, "INVALID_ARGUMENT") != NULL);
  }
  (void)cov_fnrt_tasks(srv, "GET", "/refused", NULL, 404U);

  /* The handler always fails. The queue gives three attempts, one task gives itself one and another two. */
  (void)cov_fnrt_tasks(srv, "POST", "", cov_fnrt_task(task, "once", ",\"retryConfig\":{\"maxAttempts\":1}"), 200U);
  (void)cov_fnrt_tasks(srv, "POST", "", cov_fnrt_task(task, "twice", ",\"retryConfig\":{\"maxAttempts\":2,\"minBackoff\":\"50s\",\"maxBackoff\":\"60s\"}"), 200U);
  (void)cov_fnrt_tasks(srv, "POST", "", cov_fnrt_task(task, "queue", ""), 200U);
  uint64_t deadline = femu_product_now_ms() + 20000U;
  bool dispatched = false;
  while (!dispatched && femu_product_now_ms() < deadline) {
    dispatched = strstr(cov_fnrt_tasks(srv, "GET", "/queue", NULL, 200U), "\"responseCount\": 1") != NULL &&
                 strstr(cov_fnrt_tasks(srv, "GET", "/twice", NULL, 200U), "\"responseCount\": 1") != NULL;
  }
  CHECK(dispatched);
  (void)cov_fnrt_tasks(srv, "GET", "/once", NULL, 404U);
  /* The clock is frozen, so the next attempt shows the backoff: the queue's 10 s, and the task's 50 s. */
  CHECK(strstr(cov_fnrt_tasks(srv, "GET", "/queue", NULL, 200U), "\"scheduleTime\": \"2026-01-01T00:00:10.000000Z\"") != NULL);
  CHECK(strstr(cov_fnrt_tasks(srv, "GET", "/twice", NULL, 200U), "\"scheduleTime\": \"2026-01-01T00:00:50.000000Z\"") != NULL);
}

static void cov_fnrt_task_batches(femu_server_t *srv) {
  static const char later[] = "\"httpRequest\":{\"body\":\"e30=\"},\"scheduleTime\":\"2026-01-02T00:00:00Z\"";
  static char request[131072];
  size_t length = 0U;

  /* Two new tasks, the second repeated: the repeated one fails alone. */
  snprintf(request, sizeof(request),
           "{\"requestId\":\"0b0d4f7a-1c2d-4e3f-8a9b-0123456789af\",\"requests\":["
           "{\"parent\":\"" COV_FNRT_QUEUE "\",\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/b1\",%s,\"retryConfig\":{\"maxAttempts\":4}}},"
           "{\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/b2\",%s},\"responseView\":\"FULL\"},"
           "{\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/b2\",%s}},"
           "{\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/b.3\",%s}}]}", later, later, later, later);
  const char *body = cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U);
  CHECK(strstr(body, "{\n  \"name\": \"projects/demo-fnbt/locations/us-central1/operations/0b0d4f7a-1c2d-4e3f-8a9b-0123456789af\",\n") == body);
  CHECK(strstr(body, "\"@type\": \"type.googleapis.com/google.cloud.tasks.v2.BatchCreateTasksMetadata\"") != NULL);
  CHECK(strstr(body, "\"state\": \"PARTIALLY_SUCCEEDED\",\n    \"failedRequests\": {\n      \"2\": {\n        \"code\": 6,\n"
                     "        \"message\": \"Requested entity already exists\"\n      },\n      \"3\": {\n        \"code\": 3,\n"
                     "        \"message\": \"Task ID \\\"b.3\\\" can contain only letters") != NULL);
  CHECK(strstr(body, "\"done\": true,\n  \"response\": {\n    \"@type\": \"type.googleapis.com/google.cloud.tasks.v2.BatchCreateTasksResponse\",\n"
                     "    \"tasks\": [\n      {\n        \"name\": \"" COV_FNRT_QUEUE "/tasks/b1\"") != NULL);
  CHECK(strstr(body, "\"maxAttempts\": 4") != NULL && strstr(body, "\"view\": \"FULL\"") != NULL && strstr(body, "\"error\": {") == NULL);
  femu_arena_t arena;
  femu_json_val_t parsed;
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(femu_json_parse(femu_slice_from_cstr(body), &arena, &parsed) == FEMU_JSON_OK);
  const femu_json_val_t *tasks = femu_json_object_get(femu_json_object_get(&parsed, femu_slice_from_cstr("response")), femu_slice_from_cstr("tasks"));
  CHECK(tasks != NULL && tasks->kind == FEMU_JSON_ARRAY && tasks->u.array_val.count == 2U);
  femu_arena_destroy(&arena);

  /* None of them succeeds a second time, in a request of its own. */
  char *own = strstr(request, "0123456789af");
  CHECK(own != NULL);
  memcpy(own, "0123456789ae", 12U);
  body = cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 200U);
  CHECK(strstr(body, "\"error\": {\n    \"code\": 10,\n    \"message\": \"None of the requests succeeded, refer to "
                     "BatchCreateTasksMetadata.failed_requests for individual error details\"\n  }\n}") != NULL);
  CHECK(strstr(body, "\"response\"") == NULL && strstr(body, "\"3\": {") != NULL);

  /* Whatever makes the request itself invalid creates nothing, even after valid entries. */
  static const struct {
    const char *entry, *message;
  } bad[] = {
      {"{\"task\":{\"httpRequest\":{},\"nope\":1}}", "Unknown name \\\"nope\\\" at 'requests[1].task': Cannot find field."},
      {"{\"nope\":1}", "Unknown name \\\"nope\\\" at 'requests[1]': Cannot find field."},
      {"{\"task\":{\"scheduleTime\":\"x\"}}", "Invalid value at 'requests[1].task.schedule_time'"},
      {"{\"task\":{\"retryConfig\":{\"minBackoff\":\"x\"}}}", "Invalid value at 'requests[1].task.retry_config.min_backoff'"},
      {"{\"parent\":\"projects/demo-fnbt/locations/us-central1/queues/other\",\"task\":{}}", "must be a task for the queue in the request."},
      {"7", "must be a task for the queue in the request."},
  };
  for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    snprintf(request, sizeof(request), "{\"requests\":[{\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/never\",%s}},%s]}", later, bad[i].entry);
    body = cov_fnrt_tasks(srv, "POST", ":batchCreate", request, 400U);
    if (strstr(body, bad[i].message) == NULL) fprintf(stderr, "row %zu: %s\n", i, body);
    CHECK(strstr(body, bad[i].message) != NULL);
  }
  (void)cov_fnrt_tasks(srv, "GET", "/never", NULL, 404U);
  CHECK(strstr(cov_fnrt_tasks(srv, "POST", ":batchCreate", "{\"requests\":[{\"task\":{}}],\"requestId\":\"x\"}", 400U), "request_id must be a UUID.") != NULL);
  CHECK(strstr(cov_fnrt_tasks(srv, "POST", ":batchCreate", "{\"names\":[]}", 400U), "Unknown name \\\"names\\\": Cannot find field.") != NULL);
  CHECK(strstr(cov_fnrt_tasks(srv, "POST", ":batchCreate", "[]", 400U), "must be a JSON object") != NULL);

  /* The bounds: 1 to 100 creations, 1 to 1000 deletions. */
  static const size_t sizes[] = {0U, 100U, 101U};
  for (size_t i = 0U; i < 3U; i++) {
    length = (size_t)snprintf(request, sizeof(request), "{\"requests\":[");
    for (size_t k = 0U; k < sizes[i]; k++) {
      length += (size_t)snprintf(request + length, sizeof(request) - length, "%s{\"task\":{%s}}", k != 0U ? "," : "", later);
    }
    snprintf(request + length, sizeof(request) - length, "]}");
    body = cov_fnrt_tasks(srv, "POST", ":batchCreate", request, sizes[i] == 100U ? 200U : 400U);
    CHECK(strstr(body, sizes[i] == 100U ? "\"state\": \"SUCCEEDED\"\n  }" : "between 1 and 100 requests") != NULL);
  }
  static const size_t deletes[] = {0U, 1000U, 1001U};
  for (size_t i = 0U; i < 3U; i++) {
    length = (size_t)snprintf(request, sizeof(request), "{\"names\":[");
    for (size_t k = 0U; k < deletes[i]; k++) {
      length += (size_t)snprintf(request + length, sizeof(request) - length, "%s\"" COV_FNRT_QUEUE "/tasks/x%zu\"", k != 0U ? "," : "", k);
    }
    snprintf(request + length, sizeof(request) - length, "]}");
    body = cov_fnrt_tasks(srv, "POST", ":batchDelete", request, deletes[i] == 1000U ? 200U : 400U);
    CHECK(strstr(body, deletes[i] == 1000U ? "\"code\": 10," : "between 1 and 1000 names") != NULL);
  }

  /* A name of another queue refuses the whole deletion. */
  (void)cov_fnrt_tasks(srv, "POST", ":batchDelete", "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/b1\",\"projects/demo-fnbt/locations/us-central1/queues/other/tasks/b1\"]}", 400U);
  (void)cov_fnrt_tasks(srv, "GET", "/b1", NULL, 200U);
  body = cov_fnrt_tasks(srv, "POST", ":batchDelete", "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/b1\",\"" COV_FNRT_QUEUE "/tasks/b1\"]}", 200U);
  CHECK(strstr(body, "BatchDeleteTasksMetadata\"") != NULL);
  CHECK(strstr(body, "\"failedRequests\": {\n      \"1\": {\n        \"code\": 5,\n        \"message\": \"Requested entity was not found.\"\n      }\n    }") != NULL);
  CHECK(strstr(body, "\"response\": {\n    \"@type\": \"type.googleapis.com/google.protobuf.Empty\"\n  }\n}") != NULL);
  (void)cov_fnrt_tasks(srv, "GET", "/b1", NULL, 404U);
  body = cov_fnrt_tasks(srv, "POST", ":batchDelete", "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/b2\"]}", 200U);
  CHECK(strstr(body, "\"state\": \"SUCCEEDED\"\n  }") != NULL && strstr(body, "failedRequests") == NULL);

  /* Other methods, other verbs and an unknown queue. */
  (void)cov_fnrt_tasks(srv, "POST", ":batchGet", "{}", 404U);
  (void)cov_fnrt_tasks(srv, "GET", ":batchCreate", NULL, 405U);
  body = cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], "POST",
                       "/projects/demo-fnbt/locations/us-central1/queues/absent/tasks:batchDelete", kCovFnrtJson, "{\"names\":[\"a\"]}", 404U);
  CHECK(strstr(body, "Queue does not exist.") != NULL);
}

static const char *cov_fnrt_versioned(femu_server_t *srv, const char *method, const char *suffix, const char *body, uint16_t status) {
  char target[512];
  snprintf(target, sizeof(target), "/v2/" COV_FNRT_QUEUE "/tasks%s", suffix);
  return cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], method, target, kCovFnrtJson, body, status);
}

/* A Cloud Tasks client puts `/v2` first, and code written for production names the function by its production address. */
static void cov_fnrt_task_addresses(femu_server_t *srv, bool strict) {
  char request[1024], local[128];
  snprintf(local, sizeof(local), "http://127.0.0.1:%u/demo-fnbt/us-central1/taskQ", (unsigned)srv->bound_functions_port);
  const struct {
    const char *url;
    uint16_t status;
  } rows[] = {
      {"", 200U},
      {local, 200U},
      {"https://us-central1-demo-fnbt.cloudfunctions.net/taskQ", 200U},
      {"http://us-central1-demo-fnbt.cloudfunctions.net/taskQ", 400U},
      {"https://us-east1-demo-fnbt.cloudfunctions.net/taskQ", 400U},
      {"https://us-central1-demo-other.cloudfunctions.net/taskQ", 400U},
      {"https://us-central1-demo-fnbt.cloudfunctions.net/other", 400U},
      {"https://us-central1-demo-fnbt.cloudfunctions.net/taskQ2", 400U},
      {"https://us-central1-demo-fnbt.cloudfunctions.net/taskQ?x=1", 400U},
      {"https://us-central1-demo-fnbt.cloudfunctions.net/", 400U},
      {"https://us-central1-demo-fnbt.cloudfunctions.net.example.com/taskQ", 400U},
      {"https://us-central1-demo-fnbt.cloudfunctions.example/taskQ", 400U},
      {"https://user@us-central1-demo-fnbt.cloudfunctions.net/taskQ", 400U},
      {"https://example.com/taskQ", 400U},
      {"https://", 400U},
  };
  for (size_t i = 0U; i < sizeof rows / sizeof *rows; i++) {
    snprintf(request, sizeof(request), "{\"task\":{\"scheduleTime\":\"2026-01-02T00:00:00Z\",\"httpRequest\":{\"url\":\"%s\",\"body\":\"e30=\"}}}", rows[i].url);
    for (int version = 0; version < 2; version++) {
      const char *body = version ? cov_fnrt_versioned(srv, "POST", "", request, rows[i].status)
                                 : cov_fnrt_tasks(srv, "POST", "", request, rows[i].status);
      if (rows[i].status == 200U) {
        CHECK((strstr(body, "\"task\":{\"name\":\"/" COV_FNRT_QUEUE "/tasks/") != NULL) == !version);
        /* The task keeps the address that this process calls. */
        CHECK(strstr(body, local) != NULL && strstr(body, "cloudfunctions") == NULL);
      } else {
        CHECK(strstr(body, "\"code\": 400") != NULL && strstr(body, "\"status\": \"INVALID_ARGUMENT\"") != NULL);
        CHECK(strstr(body, "a task may only be dispatched to this emulator's own function URL") != NULL);
        CHECK(strstr(g_cov_fnrt_resp, "application/json") != NULL);
      }
    }
  }

  /* Only `v2` in front is a version. */
  static const char *const paths[] = {"/v1/" COV_FNRT_QUEUE "/tasks", "/v22/" COV_FNRT_QUEUE "/tasks", "/v2/v2/" COV_FNRT_QUEUE "/tasks", "/v2", "/"};
  for (size_t i = 0U; i < sizeof paths / sizeof *paths; i++) {
    const char *body = cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], "POST", paths[i], kCovFnrtJson, "{}", 404U);
    CHECK(strstr(body, "\"status\": \"NOT_FOUND\"") != NULL);
  }

  /* Every refusal is a JSON error, in both profiles. */
  const char *refused = cov_fnrt_versioned(srv, "POST", "", "{", 400U);
  CHECK(strstr(refused, "\"message\": \"the request body is not JSON\"") != NULL);
  refused = cov_fnrt_versioned(srv, "POST", "", "{}", 400U);
  CHECK(strstr(refused, "\"status\": \"INVALID_ARGUMENT\"") != NULL);
  refused = cov_fnrt_versioned(srv, "DELETE", "/absent", NULL, 404U);
  CHECK(strstr(refused, "\"status\": \"NOT_FOUND\"") != NULL);

  if (strict) {
    snprintf(request, sizeof(request), "{\"requests\":[{\"task\":{\"name\":\"" COV_FNRT_QUEUE "/tasks/url1\",\"scheduleTime\":\"2026-01-02T00:00:00Z\","
             "\"httpRequest\":{\"url\":\"https://us-central1-demo-fnbt.cloudfunctions.net/taskQ\",\"body\":\"e30=\"}}}]}");
    CHECK(strstr(cov_fnrt_versioned(srv, "POST", ":batchCreate", request, 200U), "/tasks/url1") != NULL);
    CHECK(strstr(cov_fnrt_versioned(srv, "GET", "/url1", NULL, 200U), "/tasks/url1") != NULL);
    (void)cov_fnrt_versioned(srv, "POST", ":batchDelete", "{\"names\":[\"" COV_FNRT_QUEUE "/tasks/url1\"]}", 200U);
    (void)cov_fnrt_versioned(srv, "GET", "/url1", NULL, 404U);
  }
}

/* The pending tasks of `multi` in every region, and how many of them were released. */
static void cov_fnrt_multi_pending(femu_server_t *srv, unsigned *pending, unsigned *released) {
  char *inventory = femu_fn_runtime_ui_inventory(srv->fn_rt);
  CHECK(inventory != NULL);
  const char *at = inventory;
  *pending = *released = 0U;
  while ((at = strstr(at, "/queues/multi/tasks/")) != NULL) {
    const char *flag = strstr(at, "\"runNow\":");
    CHECK(flag != NULL);
    (*pending)++;
    *released += strncmp(flag, "\"runNow\":true", 13U) == 0;
    at = flag;
  }
  free(inventory);
}

static void cov_fnrt_run_multi(femu_server_t *srv, const char *body, unsigned released) {
  char want[128];
  const char *reply = cov_fnrt_call(srv, srv->bound_http_port, "POST", "/v1/sessions/default/functions/multi:run",
                                    cov_fnrt_control(srv), body, released != 0U ? 200U : 404U);
  snprintf(want, sizeof(want), "{\"released\":%u,\"function\":\"multi\"}", released);
  if (released != 0U && strcmp(reply, want) != 0) fprintf(stderr, "%s: %s\n", body, reply);
  CHECK(released != 0U ? strcmp(reply, want) == 0 : strstr(reply, "no pending task with that id") != NULL);
}

/* `multi:run` names the function, so it reaches the queue of every region. The clock is frozen before the schedule. */
static void cov_fnrt_run_regions(femu_server_t *srv, bool strict) {
  static const char *const regions[] = {"us-central1", "us-east1", "europe-west1"};
  /* Every region has `same`. Each other task is in one region. */
  static const char *const own[] = {"first", "second", "third"};
  for (size_t round = 0U; round < 2U; round++) {
    char target[256], task[512];
    for (size_t i = 0U; i < 3U; i++) {
      for (size_t k = 0U; k < 2U; k++) {
        const char *id = k == 0U ? own[i] : "same";
        snprintf(target, sizeof(target), "/projects/demo-fnbt/locations/%s/queues/multi/tasks", regions[i]);
        snprintf(task, sizeof(task), "{\"task\":{\"name\":\"%s/%s%zu\",\"scheduleTime\":\"2026-01-20T00:00:00Z\",\"httpRequest\":{\"body\":\"e30=\"}}}",
                 target + 1, id, round);
        (void)cov_fnrt_call(srv, srv->bound_product_port[FEMU_PRODUCT_TASKS], "POST", target, kCovFnrtJson, task, 200U);
      }
    }
    unsigned pending, released;
    cov_fnrt_multi_pending(srv, &pending, &released);
    CHECK(pending == 6U && released == 0U);
    if (round == 0U) {
      /* Without an ID, every task of every region. */
      cov_fnrt_run_multi(srv, "{}", 6U);
    } else {
      cov_fnrt_run_multi(srv, "{\"task\":\"absent\"}", 0U);
      /* A task of the last region, then the same ID in all of them. A full name picks its region. */
      cov_fnrt_run_multi(srv, "{\"task\":\"third1\"}", 1U);
      cov_fnrt_run_multi(srv, "{\"task\":\"projects/demo-fnbt/locations/us-east1/queues/multi/tasks/same1\"}", 1U);
      cov_fnrt_run_multi(srv, "{\"task\":\"projects/demo-fnbt/locations/asia-east1/queues/multi/tasks/same1\"}", 0U);
      cov_fnrt_run_multi(srv, "{\"task\":\"same1\"}", 2U);
      cov_fnrt_run_multi(srv, "{\"task\":null}", 2U);
    }
    /* The dispatch rate of the emulator profile follows the frozen clock. */
    if (!strict) (void)cov_fnrt_call(srv, srv->bound_http_port, "POST", "/v1/sessions/default/clock:advance", cov_fnrt_control(srv), "{\"seconds\":1}", 200U);
    uint64_t deadline = femu_product_now_ms() + 20000U;
    do {
      (void)femu_server_step(srv, 5);
      cov_fnrt_multi_pending(srv, &pending, &released);
    } while (pending != 0U && femu_product_now_ms() < deadline);
    CHECK(pending == 0U);
  }
}

static void cov_fnrt_strict_tasks(bool strict) {
  char dir_tmpl[] = "/tmp/femu-cov-fnbt-XXXXXX";
  char *dir = mkdtemp(dir_tmpl);
  CHECK(dir != NULL);
  cov_fnrt_write_file(dir, "package.json", "{\"name\":\"cov-fnbt\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  cov_fnrt_write_file(
      dir, "index.mjs",
      "const queue = () => { const fn = async (req, res) => { if (req.headers['x-test-public']) return res.status(200).end('public-task-ok'); res.status(500).end(); };\n"
      "  fn.__femuTrigger = { generation: 2, trigger: { type: 'tasks', retryConfig: { maxAttempts: 3, minBackoffSeconds: 10, maxBackoffSeconds: 20 } } };\n"
      "  return fn; };\n"
      "export const taskQ = queue();\n"
      "export const other = queue();\n"
      "export const task_queue = queue();\n"
      "export const multi = async (req, res) => { res.status(204).end(); };\n"
      "multi.__femuTrigger = { generation: 2, region: ['us-central1', 'us-east1', 'europe-west1'], trigger: { type: 'tasks' } };\n");
  static femu_profile_t profile;
  femu_profile_init(&profile);
  if (strict) femu_profile_set(&profile, FEMU_PROFILE_STRICT);
  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnbt";
  cfg.profile = &profile;
  cfg.functions_dir = dir;
  cfg.functions_tasks_virtual = true;
  cfg.pinned_clock = cfg.has_clock_start = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1767225600, 0U); /* 2026-01-01T00:00:00Z */
  cfg.product_ports[FEMU_PRODUCT_TASKS] = (femu_server_product_port_t){
      .enabled = true, .port = 0U, .ops = femu_product_ops(FEMU_PRODUCT_TASKS)};

  /* Only the queue whose name Cloud Tasks refuses is named in the startup warning. */
  char log_path[1024];
  snprintf(log_path, sizeof(log_path), "%s/stderr.txt", dir);
  fflush(stderr);
  int saved = dup(STDERR_FILENO), log = open(log_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
  CHECK(saved >= 0 && log >= 0 && dup2(log, STDERR_FILENO) >= 0);
  bool started = femu_server_init(&srv, &cfg);
  fflush(stderr);
  static char text[16384];
  ssize_t length = pread(log, text, sizeof(text) - 1U, 0);
  CHECK(dup2(saved, STDERR_FILENO) >= 0 && close(saved) == 0 && close(log) == 0);
  text[length > 0 ? length : 0] = '\0';
  CHECK(started);
  const char *warning = strstr(text, "warning: functions: task queue function \"task_queue\" cannot be used as a Cloud Tasks queue ID");
  CHECK(warning != NULL && strstr(warning + 1, "warning: functions: task queue") == NULL);

  const char *url = "/demo-fnbt/us-central1/taskQ";
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", url, "X-Fireemu-Task-Dispatch: 1\r\n",
                         "{}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == (strict ? 403U : 404U));
  if (strict) {
    cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", url, NULL, "{}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
    CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 403U);
    cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", url,
                           "Authorization: Bearer e30.eyJpc3MiOiJodHRwczovL3NlY3VyZXRva2VuLmdvb2dsZS5jb20vZGVtby1mbmJ0In0.x\r\n",
                           "{}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
    CHECK(cov_fnrt_status(g_cov_fnrt_resp) == 401U);
  }
  char headers[512];
  snprintf(headers, sizeof(headers), "X-Fireemu-Owner-Token: %s\r\nX-Test-Public: 1\r\n"
           "X-Fireemu-Task-Dispatch: 0\r\nX-Fireemu-Task-Identity: 1\r\n", srv.control_token);
  cov_fnrt_http_exchange(&srv, srv.bound_functions_port, "POST", url, headers, "{}", g_cov_fnrt_resp, sizeof(g_cov_fnrt_resp));
  CHECK(cov_fnrt_status(g_cov_fnrt_resp) == (strict ? 200U : 404U));
  if (strict) CHECK(strstr((const char *)g_cov_fnrt_resp, "public-task-ok") != NULL);
  cov_fnrt_task_addresses(&srv, strict);
  cov_fnrt_run_regions(&srv, strict);
  if (strict) {
    cov_fnrt_task_retry_config(&srv);
    cov_fnrt_task_batches(&srv);
    cov_fnrt_task_operations(&srv);
    cov_fnrt_task_operation_budget(&srv);
  } else {
    /* The emulator profile serves neither, as the official emulator does not. */
    (void)cov_fnrt_tasks(&srv, "POST", ":batchCreate", "{\"requests\":[]}", 404U);
    (void)cov_fnrt_tasks(&srv, "POST", ":batchDelete", "{\"names\":[]}", 404U);
    (void)cov_fnrt_operation(&srv, "GET", "/v2", "us-central1", "a1b2c3d4-0000-4000-8000-00000000000a", 404U);
  }
  femu_server_destroy(&srv);
  cov_fnrt_rm_rf(dir);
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

  /* Restricted invoker: valid owner token -> 200 with local X-Forwarded-Proto: http. */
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

  cov_fnrt_auth_manifest();
  cov_fnrt_auth_v2_delivery();
  cov_fnrt_strict_tasks(true);
  cov_fnrt_strict_tasks(false);
}
