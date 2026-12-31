/* Coverage suites targeting uncovered functions in native/functions/
 * (headers, public entrypoints, and reachable runtime static helpers).
 *
 * Exports: FEMU_TEST_SUITES_COV_FN100_FUNCTIONS(X)
 */

#include "FemuFunctionsSpec.h"
#include "femu_firebase_json.h"
#include "femu_fn_await_options.h"
#include "femu_fn_core_rules.h"
#include "femu_fn_remote_config.h"
#include "femu_fn_runtime_policy.h"
#include "femu_fn_runtime_schedule.h"
#include "femu_fn_runtime_task_policy.h"
#include "femu_fn_runtime_worker_policy.h"
#include "femu_fn_schedule_retry.h"
#include "femu_functions_control_view.h"
#include "femu_functions_discovery.h"
#include "femu_functions_pal.h"
#include "femu_functions_runtime.h"
#include "femu_profile.h"
#include "femu_ps_port.h"
#include "femu_ps_dead_letter.h"

#define FEMU_TEST_SUITES_COV_FN100_FUNCTIONS(X) \
  X(test_cov_fn100_functions)

/* --- Shared helpers (fn100_fn_ prefix) --- */

static char fn100_fn_resp[262144];
static char fn100_fn_req[131072];

static void fn100_fn_write_file(const char *dir, const char *name, const char *text) {
  char path[1024];
  int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
  CHECK(n > 0 && (size_t)n < sizeof(path));
  FILE *fp = fopen(path, "wb");
  CHECK(fp != NULL);
  size_t len = strlen(text);
  if (len > 0U) CHECK(fwrite(text, 1U, len, fp) == len);
  CHECK(fclose(fp) == 0);
}

static void fn100_fn_chmod_exec(const char *dir, const char *name) {
  char path[1024];
  int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
  CHECK(n > 0 && (size_t)n < sizeof(path));
  CHECK(chmod(path, 0755) == 0);
}

static void fn100_fn_rm_rf(const char *dir) {
  char cmd[1152];
  int n = snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
  CHECK(n > 0 && (size_t)n < sizeof(cmd));
  int rc = system(cmd);
  (void)rc;
}

static size_t fn100_fn_http(femu_server_t *srv,
                            uint16_t port,
                            const char *method,
                            const char *target,
                            const char *extra_headers,
                            const char *body,
                            char *resp,
                            size_t resp_cap) {
  size_t body_len = body != NULL ? strlen(body) : 0U;
  int n = snprintf(fn100_fn_req, sizeof(fn100_fn_req),
                   "%s %s HTTP/1.1\r\n"
                   "Host: 127.0.0.1:%u\r\n"
                   "Connection: close\r\n"
                   "%s"
                   "Content-Length: %zu\r\n\r\n",
                   method, target, (unsigned)port,
                   extra_headers != NULL ? extra_headers : "", body_len);
  CHECK(n > 0 && (size_t)n + body_len < sizeof(fn100_fn_req));
  if (body_len > 0U) memcpy(fn100_fn_req + (size_t)n, body, body_len);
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
      ssize_t w = write(fd, fn100_fn_req + sent, req_len - sent);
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

static uint16_t fn100_fn_status(const char *resp) {
  unsigned code = 0U;
  if (sscanf(resp, "HTTP/1.1 %u ", &code) != 1) return 0U;
  return (uint16_t)code;
}

static const char *fn100_fn_body(const char *resp) {
  const char *sep = strstr(resp, "\r\n\r\n");
  return sep != NULL ? sep + 4 : "";
}

static void fn100_fn_step_ms(femu_server_t *srv, uint64_t ms) {
  uint64_t deadline = femu_product_now_ms() + ms;
  while (femu_product_now_ms() < deadline) {
    (void)femu_server_step(srv, 5);
  }
}

/* --- Part 1: Header static inline functions (48) + pure extern functions (2) --- */

static void fn100_fn_cover_headers_and_pure(void) {
  /* femu_fn_await_options.h: femu_fn_await_push_blocks */
  CHECK(femu_fn_await_push_blocks(true, false, 100, 10));
  CHECK(femu_fn_await_push_blocks(false, true, 100, 10));
  CHECK(femu_fn_await_push_blocks(false, false, 10, 10));
  CHECK(!femu_fn_await_push_blocks(false, false, 11, 10));

  /* femu_fn_core_rules.h: 7 functions */
  const uint8_t u_ascii[] = {0x7FU};
  const uint8_t u_2b_bad[] = {0xC2U, 0x41U};
  const uint8_t u_3b_bad[] = {0xE2U, 0x82U, 0x41U};
  const uint8_t u_3b_over[] = {0xE0U, 0x80U, 0x80U};
  const uint8_t u_4b_trunc[] = {0xF0U, 0x9FU, 0x98U};
  const uint8_t u_4b_bad4[] = {0xF0U, 0x9FU, 0x98U, 0x41U};
  CHECK(femu_fn_bad_utf8_prefix(u_ascii, 1U) == 1U);
  CHECK(femu_fn_bad_utf8_prefix(u_2b_bad, 2U) == 1U);
  CHECK(femu_fn_bad_utf8_prefix(u_3b_bad, 3U) == 2U);
  CHECK(femu_fn_bad_utf8_prefix(u_3b_over, 3U) == 1U);
  CHECK(femu_fn_bad_utf8_prefix(u_4b_trunc, 3U) == 2U);
  CHECK(femu_fn_bad_utf8_prefix(u_4b_bad4, 4U) == 3U);

  const uint8_t p1[] = "/a/b/file.js";
  const uint8_t p2[] = "C:\\dir\\app.py";
  const uint8_t p3[] = "plain.txt";
  CHECK(femu_fn_base_name(p1, sizeof(p1) - 1U) == 5U);
  CHECK(femu_fn_base_name(p2, sizeof(p2) - 1U) == 7U);
  CHECK(femu_fn_base_name(p3, sizeof(p3) - 1U) == 0U);

  CHECK(femu_fn_leap_year(2000));
  CHECK(!femu_fn_leap_year(1900));
  CHECK(femu_fn_leap_year(2024));
  CHECK(!femu_fn_leap_year(2023));

  CHECK(femu_fn_memory_mb(true, 256) == 256U);
  CHECK(femu_fn_memory_mb(true, 0) == 0U);
  CHECK(femu_fn_memory_mb(true, 5000000000LL) == 0U);
  CHECK(femu_fn_memory_mb(false, 256) == 0U);

  uint32_t pday = 99U;
  const uint8_t d_ok[] = "365,";
  const uint8_t d_hi[] = "366";
  const uint8_t d_no[] = "abc";
  CHECK(femu_fn_posix_day(d_ok, 0U, sizeof(d_ok) - 1U, &pday) == 3U && pday == 365U);
  CHECK(femu_fn_posix_day(d_hi, 0U, sizeof(d_hi) - 1U, &pday) == 0U && pday == 0U);
  CHECK(femu_fn_posix_day(d_no, 0U, sizeof(d_no) - 1U, &pday) == 0U && pday == 0U);

  CHECK(femu_fn_probe_within(29999U, 65536, 65536));
  CHECK(!femu_fn_probe_within(30000U, 0, 0));
  CHECK(!femu_fn_probe_within(10U, 65537, 0));
  CHECK(!femu_fn_probe_within(10U, 0, 65537));

  uint64_t most = 0U;
  CHECK(femu_fn_schedule_delays(0U, 0U, &most) == 5U && most == 3600U);
  CHECK(femu_fn_schedule_delays(10U, 5U, &most) == 10U && most == 10U);
  CHECK(femu_fn_schedule_delays(10U, 60U, &most) == 10U && most == 60U);

  /* femu_fn_remote_config.h: all 21 functions */
  CHECK(femu_fn_remote_safe(0));
  CHECK(femu_fn_remote_safe(9007199254740991LL));
  CHECK(!femu_fn_remote_safe(-1));
  CHECK(!femu_fn_remote_safe(9007199254740992LL));

  CHECK(femu_fn_remote_length(13U, 9U, 4U));
  CHECK(!femu_fn_remote_length(5U, 9U, 4U));
  CHECK(!femu_fn_remote_length(12U, 9U, 4U));

  CHECK(femu_fn_remote_counted(true, 3U, 3U));
  CHECK(!femu_fn_remote_counted(false, 3U, 3U));
  CHECK(!femu_fn_remote_counted(true, 2U, 3U));

  CHECK(femu_fn_remote_members(2U, true, false, true, false, true) == 5U);
  CHECK(femu_fn_remote_members(1U, false, false, false, false, false) == 1U);

  CHECK(femu_fn_remote_number_ok(true, 42));
  CHECK(!femu_fn_remote_number_ok(false, 42));
  CHECK(!femu_fn_remote_number_ok(true, -5));

  CHECK(femu_fn_remote_optional_ok(false, false));
  CHECK(femu_fn_remote_optional_ok(true, true));
  CHECK(!femu_fn_remote_optional_ok(true, false));

  CHECK(femu_fn_remote_text_ok(true, 1U));
  CHECK(!femu_fn_remote_text_ok(true, 0U));
  CHECK(!femu_fn_remote_text_ok(false, 5U));

  const uint8_t full_name[] = "projects/demo";
  const uint8_t bad_proj[] = "projects/evil";
  const uint8_t bad_pref[] = "folders/demo";
  const uint8_t pfx[] = "projects/";
  const uint8_t prj[] = "demo";
  CHECK(femu_fn_remote_named(full_name, 13U, pfx, 9U, prj, 4U));
  CHECK(!femu_fn_remote_named(bad_proj, 13U, pfx, 9U, prj, 4U));
  CHECK(!femu_fn_remote_named(bad_pref, 12U, pfx, 9U, prj, 4U));
  CHECK(!femu_fn_remote_named(prj, 4U, pfx, 9U, prj, 4U));

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 16384U));
  const char *rc_valid =
      "{"
      "\"data\":{"
      "\"versionNumber\":7,"
      "\"updateTime\":\"2026-01-02T03:04:05Z\","
      "\"updateUser\":{\"email\":\"a@b.c\",\"name\":\"Alice\",\"imageUrl\":\"https://example/a.png\"},"
      "\"description\":\"desc\","
      "\"updateOrigin\":\"CONSOLE\","
      "\"updateType\":\"INCREMENTAL_UPDATE\","
      "\"rollbackSource\":3"
      "},"
      "\"v1Context\":{"
      "\"eventId\":\"ev-1\","
      "\"timestamp\":\"2026-01-02T03:04:05Z\","
      "\"eventType\":\"google.firebase.remoteconfig.update\","
      "\"resource\":{\"service\":\"firebaseremoteconfig.googleapis.com\",\"name\":\"projects/demo\"}"
      "},"
      "\"v2Context\":{"
      "\"id\":\"ce-1\","
      "\"time\":\"2026-01-02T03:04:05Z\","
      "\"specversion\":\"1.0\","
      "\"type\":\"google.firebase.remoteconfig.remoteConfig.v1.updated\","
      "\"source\":\"//firebaseremoteconfig.googleapis.com/projects/demo\","
      "\"subject\":\"projects/demo\""
      "}"
      "}";
  femu_json_val_t rc_root;
  CHECK(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(rc_valid), &arena, &rc_root) == FEMU_JSON_OK);
  CHECK(femu_fn_remote_valid(&rc_root, "demo"));
  CHECK(!femu_fn_remote_valid(&rc_root, "other"));
  CHECK(femu_fn_remote_object(&rc_root, 3U));
  CHECK(!femu_fn_remote_object(NULL, 0U));
  const femu_json_val_t *data_v = femu_fn_remote_get(&rc_root, "data");
  const femu_json_val_t *v1_v = femu_fn_remote_get(&rc_root, "v1Context");
  const femu_json_val_t *v2_v = femu_fn_remote_get(&rc_root, "v2Context");
  CHECK(femu_fn_remote_data(data_v));
  CHECK(femu_fn_remote_user(femu_fn_remote_get(data_v, "updateUser")));
  CHECK(femu_fn_remote_number(femu_fn_remote_get(data_v, "versionNumber")));
  CHECK(!femu_fn_remote_number(data_v));
  CHECK(femu_fn_remote_optional(NULL));
  CHECK(femu_fn_remote_optional(femu_fn_remote_get(data_v, "description")));
  CHECK(!femu_fn_remote_optional(data_v));
  CHECK(femu_fn_remote_text(femu_fn_remote_get(data_v, "description")));
  CHECK(!femu_fn_remote_text(NULL));
  CHECK(femu_fn_remote_time(femu_fn_remote_get(data_v, "updateTime")));
  CHECK(!femu_fn_remote_time(femu_fn_remote_get(data_v, "description")));
  CHECK(femu_fn_remote_equal(femu_fn_remote_get(data_v, "updateOrigin"), "CONSOLE"));
  CHECK(!femu_fn_remote_equal(femu_fn_remote_get(data_v, "updateOrigin"), "REST_API"));
  CHECK(femu_fn_remote_project(femu_fn_remote_get(v2_v, "subject"), "projects/", "demo"));
  CHECK(!femu_fn_remote_project(NULL, "projects/", "demo"));
  CHECK(femu_fn_remote_v1(v1_v, "demo"));
  CHECK(!femu_fn_remote_v1(v1_v, "other"));
  CHECK(femu_fn_remote_v2(v2_v, "demo"));
  CHECK(!femu_fn_remote_v2(v2_v, "other"));
  femu_arena_destroy(&arena);

  /* femu_fn_runtime_policy.h: 2 functions */
  CHECK(femu_fn_rt_relay_owner(true, true, 10U, 20U));
  CHECK(!femu_fn_rt_relay_owner(false, true, 10U, 20U));
  CHECK(!femu_fn_rt_relay_owner(true, false, 10U, 20U));
  CHECK(!femu_fn_rt_relay_owner(true, true, 21U, 20U));
  CHECK(strcmp(rt_fn_signature_type(0U), "http") == 0);
  CHECK(strcmp(rt_fn_signature_type(1U), "event") == 0);
  CHECK(strcmp(rt_fn_signature_type(2U), "cloudevent") == 0);

  /* femu_fn_runtime_schedule.h: 4 functions */
  uint8_t msg_dst[8] = {0x58U, 0x58U, 0x58U, 0x58U, 0x58U, 0x58U, 0x58U, 0x58U};
  const uint8_t msg_src[] = "abc";
  CHECK(femu_fn_rt_message_id(msg_src, 3U, msg_dst, sizeof(msg_dst)));
  CHECK(strcmp((const char *)msg_dst, "abc") == 0);
  CHECK(!femu_fn_rt_message_id((const uint8_t *)"12345678", 8U, msg_dst, sizeof(msg_dst)));

  uint64_t hi = 0U, lo = 0U;
  CHECK(femu_fn_rt_token_delay(2U, 1U, 1U, 5U, &hi, &lo) && hi == 0U && lo == UINT64_MAX - 3U);
  CHECK(femu_fn_rt_token_delay(2U, 10U, 1U, 4U, &hi, &lo) && hi == 1U && lo == 6U);
  CHECK(!femu_fn_rt_token_delay(1U, 4U, 1U, 4U, &hi, &lo) && hi == 0U && lo == 0U);

  CHECK(rt_await_refill(0U, 100U, 0U, 0U, 0U, 0U, false, &hi, &lo) && hi == 0U && lo == 1000000100U);
  CHECK(rt_await_refill(1U, UINT64_MAX - 5U, 0U, 0U, 0U, 0U, false, &hi, &lo) && hi == 2U && lo == 999999994U);
  CHECK(!rt_await_refill(UINT64_MAX, UINT64_MAX, 0U, 0U, 0U, 0U, false, &hi, &lo));
  CHECK(!rt_await_refill(UINT64_MAX, 0U, 1U, 0U, 0U, 0U, true, &hi, &lo));
  CHECK(rt_await_refill(0U, 5U, 0U, 20U, 0U, 10U, true, &hi, &lo) && hi == 0U && lo == 15U);
  CHECK(!rt_await_refill(0U, 5U, 0U, 10U, 0U, 20U, true, &hi, &lo));

  int64_t left = 0, right = 100, latest = -1;
  femu_fn_rt_window_step(true, 60, 50, &left, &right, &latest);
  CHECK(left == 50 && right == 100 && latest == 60);
  femu_fn_rt_window_step(false, 0, 75, &left, &right, &latest);
  CHECK(left == 50 && right == 75 && latest == 60);

  /* femu_fn_runtime_task_policy.h: 2 functions */
  bool idle = true;
  CHECK(femu_fn_rt_push_continue(false, false, &idle) && idle);
  CHECK(!femu_fn_rt_push_continue(true, false, &idle) && !idle);
  CHECK(femu_fn_rt_push_continue(true, true, &idle) && !idle);

  size_t active = 0U, ready = 0U, deferred = 0U;
  int64_t earliest = 0;
  CHECK(femu_fn_rt_push_total(0U, 100, 0U, 3U, &active, &ready, &deferred, &earliest) == 1U);
  CHECK(femu_fn_rt_push_total(1U, 100, 1U, 3U, &active, &ready, &deferred, &earliest) == 2U);
  CHECK(femu_fn_rt_push_total(2U, 50, 2U, 3U, &active, &ready, &deferred, &earliest) == 3U);
  CHECK(femu_fn_rt_push_total(2U, 10, 3U, 3U, &active, &ready, &deferred, &earliest) == 3U);
  CHECK(active == 1U && ready == 1U && deferred == 1U && earliest == 50);

  /* femu_fn_runtime_worker_policy.h: 2 functions */
  bool recover = false;
  CHECK(femu_fn_rt_clock_settled(true, true, true, &recover) && !recover);
  CHECK(!femu_fn_rt_clock_settled(false, true, true, &recover) && recover);
  CHECK(!femu_fn_rt_clock_settled(false, false, false, &recover) && !recover);

  int32_t gids[4] = {10, 20, 0, 0};
  CHECK(femu_fn_rt_group_members(gids, 2U, 4U, 2U, 30, true) == 3U && gids[2] == 30);
  CHECK(femu_fn_rt_group_members(gids, 3U, 4U, 1U, 20, true) == 3U);
  CHECK(femu_fn_rt_group_members(gids, 3U, 4U, 0U, 10, false) == 2U && gids[0] == 30);
  CHECK(femu_fn_rt_group_members(gids, 2U, 4U, 2U, 99, false) == 2U);

  /* femu_fn_schedule_retry.h: 3 functions */
  CHECK(femu_fn_schedule_attempts(true, 5U) == 1U);
  CHECK(femu_fn_schedule_attempts(false, 2U) == 3U);
  CHECK(femu_fn_schedule_attempts(false, UINT32_MAX) == UINT32_MAX);
  CHECK(femu_fn_schedule_extend(1U, 100U, 50U, 200U));
  CHECK(!femu_fn_schedule_extend(1U, 100U, 150U, 200U));
  CHECK(!femu_fn_schedule_extend(UINT32_MAX, 0U, 0U, 10U));
  CHECK(!femu_fn_schedule_extend(1U, 0U, 0U, 0U));
  CHECK(femu_fn_schedule_millis(5U) == 5000U);
  CHECK(femu_fn_schedule_millis(18446744073709552ULL) == UINT64_MAX);

  /* femu_functions_control_view.h: femu_fn_control_matches */
  const uint8_t ctl_a[] = "/logs";
  const uint8_t ctl_b[] = "/logz";
  CHECK(femu_fn_control_matches(ctl_a, 5U, ctl_a, 5U));
  CHECK(!femu_fn_control_matches(ctl_a, 5U, ctl_b, 5U));
  CHECK(!femu_fn_control_matches(ctl_a, 4U, ctl_a, 5U));

  /* femu_functions_pal.h: 5 functions */
  CHECK(femu_fn_blocking_claims_size_ok(0U));
  CHECK(femu_fn_blocking_claims_size_ok(1000U));
  CHECK(!femu_fn_blocking_claims_size_ok(1001U));

  CHECK(femu_fn_dotenv_space_width(' ', 0U, 0U) == 1U);
  CHECK(femu_fn_dotenv_space_width('\t', 0U, 0U) == 1U);
  CHECK(femu_fn_dotenv_space_width(194U, 160U, 0U) == 2U);
  CHECK(femu_fn_dotenv_space_width(194U, 133U, 0U) == 2U);
  CHECK(femu_fn_dotenv_space_width(225U, 154U, 128U) == 3U);
  CHECK(femu_fn_dotenv_space_width(226U, 128U, 128U) == 3U);
  CHECK(femu_fn_dotenv_space_width(226U, 129U, 159U) == 3U);
  CHECK(femu_fn_dotenv_space_width(227U, 128U, 128U) == 3U);
  CHECK(femu_fn_dotenv_space_width('A', 0U, 0U) == 0U);

  CHECK(femu_fn_remote_fields(true, 6U) == 7U);
  CHECK(femu_fn_remote_fields(true, 7U) == 0U);
  CHECK(femu_fn_remote_fields(false, 2U) == 0U);
  CHECK(femu_fn_remote_metadata(10U, 20U, 5U) == 44U);
  CHECK(femu_fn_remote_ready(true, true, true, true));
  CHECK(!femu_fn_remote_ready(true, false, false, true));
  CHECK(!femu_fn_remote_ready(false, true, true, false));
  CHECK(femu_fn_remote_ready(false, false, false, false));

  /* generated/FemuFunctionsSpec.c: FemuFunctionsSpec_fn_retry_step_ms */
  CHECK(FemuFunctionsSpec_fn_retry_step_ms(1000U, 10000U, true) == 2000U);
  CHECK(FemuFunctionsSpec_fn_retry_step_ms(6000U, 10000U, true) == 10000U);
  CHECK(FemuFunctionsSpec_fn_retry_step_ms(1000U, 10000U, false) == 3000U);
  CHECK(FemuFunctionsSpec_fn_retry_step_ms(9000U, 10000U, false) == 10000U);
  CHECK(FemuFunctionsSpec_fn_retry_step_ms(10000U, 10000U, true) == 10000U);

  /* femu_functions_discovery.c: femu_resolve_custom_runner */
  char dir_tmpl[] = "/tmp/femu-fn100-res-XXXXXX";
  char *res_dir = mkdtemp(dir_tmpl);
  CHECK(res_dir != NULL);
  fn100_fn_write_file(res_dir, "runner.sh", "#!/bin/sh\nexit 0\n");
  fn100_fn_chmod_exec(res_dir, "runner.sh");
  char resolved[PATH_MAX], resolved2[PATH_MAX];
  CHECK(!femu_resolve_custom_runner(NULL, res_dir, resolved));
  CHECK(!femu_resolve_custom_runner("", res_dir, resolved));
  CHECK(femu_resolve_custom_runner("./runner.sh", res_dir, resolved));
  CHECK(femu_resolve_custom_runner(resolved, res_dir, resolved2));
  CHECK(femu_resolve_custom_runner("sh", res_dir, resolved));
  CHECK(!femu_resolve_custom_runner("definitely_no_such_runner_fn100", res_dir, resolved));
  fn100_fn_rm_rf(res_dir);
}

/* --- Part 2: Remote Config, Pub/Sub broker, awaitIdle, task :run, Firestore update --- */

static void fn100_fn_cover_remote_pubsub_await(void) {
  char dir_tmpl[] = "/tmp/femu-fn100-rt-XXXXXX";
  char *fn_dir = mkdtemp(dir_tmpl);
  CHECK(fn_dir != NULL);
  fn100_fn_write_file(fn_dir, "package.json", "{\"name\":\"fn100-rt\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  fn100_fn_write_file(
      fn_dir, "index.mjs",
      "export const onRcV1 = async () => {};\n"
      "onRcV1.__femuTrigger = { generation: 1, trigger: { type: 'remoteConfig' } };\n"
      "export const onRcV2 = async () => {};\n"
      "onRcV2.__femuTrigger = { generation: 2, trigger: { type: 'remoteConfig' } };\n"
      "export const onTopic = async () => {};\n"
      "onTopic.__femuTrigger = { generation: 2, trigger: { type: 'pubsub', topic: 'demo-topic' } };\n"
      "export const onTask = async (req, res) => { res.status(204).end(); };\n"
      "onTask.__femuTrigger = { generation: 2, trigger: { type: 'tasks' } };\n"
      "export const onDocUpd = async () => {};\n"
      "onDocUpd.__femuTrigger = { generation: 2, trigger: { type: 'firestore',"
      " eventType: 'google.cloud.firestore.document.v1.updated', document: 'items/{id}', protobuf: true } };\n");

  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fn100";
  cfg.functions_port = 0U;
  cfg.functions_dir = fn_dir;
  cfg.functions_tasks_virtual = true;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB] = (femu_server_product_port_t){
      .enabled = true, .port = 0U, .ops = femu_product_ops(FEMU_PRODUCT_PUBSUB)};
  cfg.product_ports[FEMU_PRODUCT_TASKS] = (femu_server_product_port_t){
      .enabled = true, .port = 0U, .ops = femu_product_ops(FEMU_PRODUCT_TASKS)};
  if (!femu_server_init(&srv, &cfg)) {
    fn100_fn_rm_rf(fn_dir);
    return;
  }
  CHECK(srv.fn_rt != NULL);
  /* With no SMS target, only a running runtime can confirm that dispatch is optional. */
  char sms_status[64], sms_message[256], sms_response[256];
  uint16_t sms_http;
  for (unsigned stop = 0; stop < 2U; ++stop) {
    srv.stop_requested = stop != 0U;
    bool ok = srv.services.on_auth_blocking(srv.services.trigger_ctx, 3U, femu_slice_from_cstr("{}"),
                  femu_slice_from_cstr("{}"), &sms_http, sms_status, sizeof(sms_status), sms_message,
                  sizeof(sms_message), sms_response, sizeof(sms_response));
    CHECK(stop ? (!ok && sms_http == 503U) : ok);
  }
  srv.stop_requested = false;

  char auth_hdr[192];
  snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s\r\nContent-Type: application/json\r\n", srv.control_token);

  /* Direct femu_fn_runtime_remote_update (enabled and disabled). */
  femu_slice_t ev1 = femu_slice_from_cstr("{\"data\":{\"versionNumber\":1},\"context\":{\"eventId\":\"e1\"}}");
  femu_slice_t ev2 = femu_slice_from_cstr("{\"data\":{\"versionNumber\":1},\"id\":\"e2\"}");
  CHECK(femu_fn_runtime_remote_update(srv.fn_rt, ev1, ev2) == 0);
  femu_fn_runtime_set_background_triggers(srv.fn_rt, false);
  CHECK(femu_fn_runtime_remote_update(srv.fn_rt, ev1, ev2) == 0);
  femu_fn_runtime_set_background_triggers(srv.fn_rt, true);

  /* Control plane remoteConfig:publish -> rt_remote_publish, rt_remote_event, rt_stage_remote. */
  const char *rc_pub =
      "{"
      "\"data\":{\"versionNumber\":2,\"updateTime\":\"2026-01-02T03:04:05Z\"},"
      "\"v1Context\":{"
      "\"eventId\":\"ev-rc-1\",\"timestamp\":\"2026-01-02T03:04:05Z\","
      "\"eventType\":\"google.firebase.remoteconfig.update\","
      "\"resource\":{\"service\":\"firebaseremoteconfig.googleapis.com\",\"name\":\"projects/demo-fn100\"}"
      "},"
      "\"v2Context\":{"
      "\"id\":\"ce-rc-1\",\"time\":\"2026-01-02T03:04:05Z\",\"specversion\":\"1.0\","
      "\"type\":\"google.firebase.remoteconfig.remoteConfig.v1.updated\","
      "\"source\":\"//firebaseremoteconfig.googleapis.com/projects/demo-fn100\""
      "}"
      "}";
  fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/functions/remoteConfig:publish",
                auth_hdr, rc_pub, fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(fn100_fn_status(fn100_fn_resp) == 200U);
  CHECK(strstr(fn100_fn_body(fn100_fn_resp), "\"deliveries\":2") != NULL);

  /* Task run-now -> rt_run_tasks_now (invalid task, missing task, release empty). */
  fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/functions/onTask:run",
                auth_hdr, "{\"task\":\"\"}", fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(fn100_fn_status(fn100_fn_resp) == 400U);
  fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/functions/onTask:run",
                auth_hdr, "{\"task\":\"no-such-task\"}", fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(fn100_fn_status(fn100_fn_resp) == 404U);
  fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/functions/onTask:run",
                auth_hdr, "{}", fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(fn100_fn_status(fn100_fn_resp) == 200U);

  /* Pub/Sub broker topic + push sub + publish -> rt_publish_prepared, rt_stage_public_message. */
  uint16_t ps_port = srv.bound_product_port[FEMU_PRODUCT_PUBSUB];
  if (ps_port > 0U) {
    const char *ps_hdr = "Content-Type: application/json\r\n";
    fn100_fn_http(&srv, ps_port, "PUT", "/v1/projects/demo-fn100/topics/demo-topic",
                  ps_hdr, "{}", fn100_fn_resp, sizeof(fn100_fn_resp));
    /* Stay non-idle while forward-pending transfers remain, then forward them on the next tick. */
    fn100_fn_http(&srv, ps_port, "PUT", "/v1/projects/demo-fn100/topics/poison",
                  ps_hdr, "{}", fn100_fn_resp, sizeof(fn100_fn_resp));
    fn100_fn_http(&srv, ps_port, "PUT", "/v1/projects/demo-fn100/subscriptions/source",
                  ps_hdr, "{\"topic\":\"projects/demo-fn100/topics/poison\","
                  "\"deadLetterPolicy\":{\"deadLetterTopic\":\"projects/demo-fn100/topics/demo-topic\",\"maxDeliveryAttempts\":5}}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(fn100_fn_status(fn100_fn_resp) == 200U);
    fn100_fn_http(&srv, ps_port, "POST", "/v1/projects/demo-fn100/topics/poison:publish",
                  ps_hdr, "{\"messages\":[{\"data\":\"eA==\"}]}", fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(fn100_fn_status(fn100_fn_resp) == 200U);
    femu_ps_service_t *svc = femu_ps_port_service(&srv);
    femu_slice_t source = femu_slice_from_cstr("projects/demo-fn100/subscriptions/source");
    femu_ps_pull_request_t request = {.max = 1U};
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    int64_t start = (int64_t)femu_vclock_sample(&srv.clock, (femu_i128_t){0}).lo;
    for (int i = 0; i <= 5; i++) {
      femu_ps_pull_result_t result;
      femu_ps_pull_result_init(&result);
      CHECK(femu_ps_pull(svc->reg, source, &request, femu_ps_times_logical(start + i * 11000000000LL), &result, &err));
      CHECK(i == 5 ? result.dead_letter_count == 1U : result.received_count == 1U);
      femu_ps_pull_result_free(&result);
    }
    /* Saturate Functions capacity only during the synchronous forward attempt. */
    femu_fn_outbox_t *box = (femu_fn_outbox_t *)femu_fn_test_outbox(srv.fn_rt);
    uint64_t bytes = box->active_bytes;
    box->active_bytes = FEMU_FN_MAX_ACTIVE_BYTES;
    femu_ps_service_retry_dead_letters(svc, (femu_ps_reading_t){.logical = start});
    box->active_bytes = bytes;
    CHECK(femu_ps_has_pending_dead_letters(svc->reg));
    svc->forwarding = true;
    fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/sessions/default:awaitIdle",
                  auth_hdr, "{\"includeBroker\":true,\"timeoutSeconds\":0,\"scope\":\"all\"}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(fn100_fn_status(fn100_fn_resp) == 504U);
    CHECK(strstr(fn100_fn_body(fn100_fn_resp), "\"forwardPending\":1") != NULL);
    svc->forwarding = false;
    fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/sessions/default:awaitIdle",
                  auth_hdr, "{\"includeBroker\":true,\"timeoutSeconds\":10,\"scope\":\"all\"}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(fn100_fn_status(fn100_fn_resp) == 200U);
    CHECK(!femu_ps_has_pending_dead_letters(svc->reg));
    femu_ps_error_reset(&err);
    fn100_fn_http(&srv, ps_port, "PUT", "/v1/projects/demo-fn100/subscriptions/push-sub",
                  ps_hdr,
                  "{\"topic\":\"projects/demo-fn100/topics/demo-topic\","
                  "\"pushConfig\":{\"pushEndpoint\":\"http://127.0.0.1:1/hook\"},"
                  "\"retryPolicy\":{\"minimumBackoff\":\"60s\",\"maximumBackoff\":\"120s\"}}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    fn100_fn_http(&srv, ps_port, "POST", "/v1/projects/demo-fn100/topics/demo-topic:publish",
                  ps_hdr,
                  "{\"messages\":[{\"data\":\"aGVsbG8=\",\"attributes\":{\"k\":\"v\"},\"orderingKey\":\"ord1\"}]}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(fn100_fn_status(fn100_fn_resp) == 200U);
    fn100_fn_step_ms(&srv, 50U);

    /* awaitIdle with broker diagnostics -> rt_await_projects, rt_await_push_add, rt_await_push_time, rt_await_broker_json. */
    fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/sessions/default:awaitIdle",
                  auth_hdr, "{\"includeBroker\":true,\"timeoutSeconds\":0.05,\"scope\":\"all\"}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(fn100_fn_status(fn100_fn_resp) == 200U || fn100_fn_status(fn100_fn_resp) == 504U);
  }

  /* Firestore create + update with dotted fields -> rt_pb_append_varint, rt_pb_append_bytes_field, rt_mask_order. */
  if (srv.bound_firestore_port > 0U) {
    const char *fs_hdr = "Content-Type: application/json\r\n";
    fn100_fn_http(&srv, srv.bound_firestore_port, "PATCH",
                  "/v1/projects/demo-fn100/databases/(default)/documents/items/doc1",
                  fs_hdr,
                  "{\"fields\":{\"z.b\":{\"stringValue\":\"1\"},\"a.c\":{\"stringValue\":\"2\"}}}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    fn100_fn_http(&srv, srv.bound_firestore_port, "PATCH",
                  "/v1/projects/demo-fn100/databases/(default)/documents/items/doc1",
                  fs_hdr,
                  "{\"fields\":{\"z.b\":{\"stringValue\":\"3\"},\"a.c\":{\"stringValue\":\"4\"}}}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    fn100_fn_step_ms(&srv, 50U);
  }

  femu_server_destroy(&srv);
  fn100_fn_rm_rf(fn_dir);
}

/* --- Part 3: Strict mode manifest, isolation:plan, blocking auth, schedules, tasks timestamp --- */

static void fn100_fn_replay_blocking(femu_server_t *srv, const char *get_config, const char *config, const char *headers) {
  fn100_fn_http(srv, srv->bound_http_port, "GET", get_config, headers, "", fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "200 OK"));
  const char *start = strstr(fn100_fn_resp, "\"blockingFunctions\":{");
  CHECK(start);
  const char *end = strchr(start, '{');
  int depth = 0;
  do {
    if (*end == '{') ++depth;
    if (*end == '}') --depth;
    ++end;
  } while (*end && depth);
  char replay[4096];
  CHECK(!depth && (size_t)(end - start) < sizeof(replay) - 3U);
  snprintf(replay, sizeof(replay), "{%.*s}", (int)(end - start), start);
  fn100_fn_http(srv, srv->bound_http_port, "PATCH", config, headers, replay, fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "200 OK"));
}

static void fn100_fn_cover_strict_manifest_sched(void) {
  char dir_tmpl[] = "/tmp/femu-fn100-st-XXXXXX";
  char *fn_dir = mkdtemp(dir_tmpl);
  CHECK(fn_dir != NULL);
  fn100_fn_write_file(fn_dir, "package.json", "{\"name\":\"fn100-st\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  fn100_fn_write_file(fn_dir, ".env", "FN100_ENV=hello\n");
  fn100_fn_write_file(
      fn_dir, "manifest.json",
      "{\"functions\":["
      "{\"name\":\"beforeCreate\",\"entryPoint\":\"beforeCreate\",\"region\":\"us-central1\",\"generation\":2,"
      "\"platformOptions\":{\"secrets\":[\"DEMO_SECRET\"]},"
      "\"trigger\":{\"type\":\"blockingAuth\",\"eventType\":\"beforeCreate\"}},"
      "{\"name\":\"beforeSignIn\",\"entryPoint\":\"beforeSignIn\",\"region\":\"us-central1\",\"generation\":2,"
      "\"trigger\":{\"type\":\"blockingAuth\",\"eventType\":\"beforeSignIn\",\"idToken\":true,\"accessToken\":true,\"refreshToken\":true}},"
      "{\"name\":\"smsHook\",\"entryPoint\":\"smsHook\",\"region\":\"us-central1\",\"generation\":2,"
      "\"trigger\":{\"type\":\"blockingAuth\",\"eventType\":\"beforeSendSms\"}},"
      "{\"name\":\"schedA\",\"entryPoint\":\"schedA\",\"region\":\"us-central1\",\"generation\":2,"
      "\"trigger\":{\"type\":\"schedule\",\"schedule\":\"every 1 minutes\"}},"
      "{\"name\":\"schedB\",\"entryPoint\":\"schedB\",\"region\":\"us-central1\",\"generation\":2,"
      "\"trigger\":{\"type\":\"schedule\",\"schedule\":\"every 2 minutes\"}},"
      "{\"name\":\"taskQ\",\"entryPoint\":\"taskQ\",\"region\":\"us-central1\",\"generation\":2,"
      "\"trigger\":{\"type\":\"tasks\"}}"
      "]}\n");

  char manifest_path[1024];
  char runner_path[1024];
  int mp = snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json", fn_dir);
  int rp = snprintf(runner_path, sizeof(runner_path), "%s/mock_runner.mjs", fn_dir);
  CHECK(mp > 0 && (size_t)mp < sizeof(manifest_path));
  CHECK(rp > 0 && (size_t)rp < sizeof(runner_path));

  /* Minimal Node mock runner speaking the IPC framing protocol so isolation:discovery,
   * blocking auth, schedules, and strict tasks all execute deterministically. */
  char mock_src[4096];
  int ms = snprintf(mock_src, sizeof(mock_src),
           "import http from 'node:http';\n"
           "import fs from 'node:fs';\n"
           "const path = %c%s%c;\n"
           "const manifest = JSON.parse(fs.readFileSync(path, 'utf8'));\n"
           "const send = (obj) => { const s = JSON.stringify(obj); process.stdout.write(Buffer.byteLength(s) + '\\n' + s); };\n"
           "const srv = http.createServer((req, res) => {\n"
           "  let raw = ''; req.on('data', chunk => raw += chunk);\n"
           "  req.on('end', () => {\n"
           "    res.writeHead(200, { 'Content-Type': 'application/json' });\n"
           "    if (req.url.endsWith('/smsHook')) fs.writeFileSync(path+'.sms','called');\n"
           "    let result = {};\n"
           "    if (req.url.endsWith('/beforeSignIn')) {\n"
           "      const jwt = JSON.parse(raw).data.jwt;\n"
           "      const c = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url'));\n"
           "      result.displayName = [c.oauth_id_token,c.oauth_access_token,c.oauth_refresh_token].join('/');\n"
           "    }\n"
           "    res.end(JSON.stringify({ result }));\n"
           "  });\n"
           "});\n"
           "srv.listen(0, '127.0.0.1', () => {\n"
           "  const port = srv.address().port;\n"
           "  const full = { ...manifest, ignored: [] };\n"
           "  send({ type: 'isolation:discovery', httpPort: port, manifest: full });\n"
           "  send({ type: 'hello', httpPort: port, manifest: full });\n"
           "  let last = '';\n"
           "  setInterval(() => {\n"
           "    if (!fs.existsSync(path+'.handler')) return;\n"
           "    const name = fs.readFileSync(path+'.handler','utf8');\n"
           "    if (!name || name === last) return;\n"
           "    last = name;\n"
           "    const functions = full.functions.map(f => f.name === 'beforeSignIn' ? {...f,name,entryPoint:name} : f);\n"
           "    send({type:'hello',httpPort:port,manifest:{...full,functions}});\n"
           "  },10);\n"
           "});\n"
           "process.stdin.on('end', () => process.exit(0));\n"
           "let buf = '';\n"
           "process.stdin.setEncoding('utf8');\n"
           "process.stdin.on('data', (chunk) => {\n"
           "  buf += chunk;\n"
           "  for (;;) {\n"
           "    const nl = buf.indexOf('\\n');\n"
           "    if (nl < 0) break;\n"
           "    const len = parseInt(buf.slice(0, nl), 10);\n"
           "    if (buf.length < nl + 1 + len) break;\n"
           "    const raw = buf.slice(nl + 1, nl + 1 + len);\n"
           "    buf = buf.slice(nl + 1 + len);\n"
           "    const msg = JSON.parse(raw);\n"
           "    if (msg.type === 'shutdown') { srv.close(); process.exit(0); }\n"
           "    if (msg.type === 'invoke') send({ type: 'result', invocationId: msg.invocationId, ok: true });\n"
           "    if (msg.type === 'clock:set' && msg.invocationId) send({ type: 'result', invocationId: msg.invocationId, ok: true });\n"
           "  }\n"
           "});\n",
           '"', manifest_path, '"');
  CHECK(ms > 0 && (size_t)ms < sizeof(mock_src));
  fn100_fn_write_file(fn_dir, "mock_runner.mjs", mock_src);

  static femu_profile_t prod_prof;
  femu_profile_init(&prod_prof);
  femu_profile_set(&prod_prof, FEMU_PROFILE_STRICT);
  femu_profile_set_production_exact(&prod_prof, true);

  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fn100s";
  cfg.profile = &prod_prof;
  cfg.functions_port = 0U;
  cfg.functions_dir = fn_dir;
  /* Let worker discovery replace the registry on subsequent hello frames. */
  cfg.functions_runner_script = runner_path;
  cfg.functions_timers_virtual = true;
  cfg.functions_tasks_virtual = true;
  cfg.scheduler.catch_up = FEMU_SCHED_CATCH_UP_LATEST;
  cfg.scheduler.max_catch_up_runs = 4U;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB] = (femu_server_product_port_t){
      .enabled = true, .port = 0U, .ops = femu_product_ops(FEMU_PRODUCT_PUBSUB)};
  cfg.product_ports[FEMU_PRODUCT_TASKS] = (femu_server_product_port_t){
      .enabled = true, .port = 0U, .ops = femu_product_ops(FEMU_PRODUCT_TASKS)};
  if (!femu_server_init(&srv, &cfg)) {
    fn100_fn_rm_rf(fn_dir);
    return;
  }
  CHECK(srv.fn_rt != NULL);

  /* Trigger blocking auth beforeCreate + beforeSignIn + signInWithIdp under production_exact ->
   * rt_cb_auth_blocking_policy, rt_append_json_str_member, rt_append_prod_blocking_user_record. */
  fn100_fn_http(&srv, srv.bound_http_port, "POST",
                "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=demo",
                "Content-Type: application/json\r\n",
                "{\"email\":\"alice@example.com\",\"password\":\"pw123456\",\"displayName\":\"Alice\"}",
                fn100_fn_resp, sizeof(fn100_fn_resp));
  fn100_fn_http(&srv, srv.bound_http_port, "POST",
                "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=demo",
                "Content-Type: application/json\r\n",
                "{\"email\":\"alice@example.com\",\"password\":\"pw123456\",\"returnSecureToken\":true}",
                fn100_fn_resp, sizeof(fn100_fn_resp));
  fn100_fn_http(&srv, srv.bound_http_port, "POST",
                "/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp?key=demo",
                "Content-Type: application/json\r\n",
                "{\"postBody\":\"id_token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJpZHAxIiwiZW1haWwiOiJpZHAxQGV4YW1wbGUuY29tIn0.&providerId=google.com\","
                "\"requestUri\":\"http://localhost\",\"returnSecureToken\":true}",
                fn100_fn_resp, sizeof(fn100_fn_resp));
  fn100_fn_step_ms(&srv, 30U);

  const char *config = "/identitytoolkit.googleapis.com/admin/v2/projects/demo-fn100s/config?updateMask=blockingFunctions";
  const char *headers = "Authorization: Bearer owner\r\nContent-Type: application/json\r\n";
  const char *selected = NULL;
  femu_svc_auth_blocking_policy_fn_t policy = srv.services.on_auth_blocking_policy;
  CHECK(policy && policy(srv.services.trigger_ctx, 1U, NULL, &selected) == 0U);
  CHECK(selected && !strcmp(selected, "beforeSignIn"));
  char marker[1050];
  snprintf(marker, sizeof(marker), "%s.sms", manifest_path);
  const char *send_sms = "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=demo";
  fn100_fn_http(&srv, srv.bound_http_port, "POST", send_sms, headers, "{\"phoneNumber\":\"+16505550104\"}",
                fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "200 OK") && unlink(marker) == 0);
  const char *patches[] = {
      ("{\"blockingFunctions\":{\"triggers\":{\"beforeSignIn\":{\"functionUri\":\"https://us-central1-demo-fn100s.cloudfunctions.net/beforeSignIn\"}},"
      "\"forwardInboundCredentials\":{\"accessToken\":true,\"refreshToken\":true,\"idToken\":false}}}"),
      "{\"blockingFunctions\":{\"triggers\":{\"beforeSignIn\":{\"functionUri\":\"fireemu://functions/demo-fn100s/us-central1/missingA\"}}}}",
      "{\"blockingFunctions\":{\"triggers\":{\"beforeSignIn\":{\"functionUri\":\"fireemu://functions/demo-fn100s/us-central1/missingB\"}}}}",
      "{\"blockingFunctions\":{\"triggers\":{\"beforeSignIn\":null},\"forwardInboundCredentials\":{\"idToken\":true}}}",
      "{\"blockingFunctions\":null}"};
  const uint8_t masks[] = {6U, 0U, 0U, 1U, 0U};
  FILE *warnings = tmpfile();
  int saved_stderr = dup(STDERR_FILENO);
  CHECK(warnings && saved_stderr >= 0);
  for (size_t i = 0; i < sizeof(masks); ++i) {
    /* Explicit profile selection with no handlers suppresses auto-registration. */
    srv.services.profile.auth_blocking_functions_configured = i == 0U;
    srv.services.profile.auth_blocking_triggers_present = i == 0U;
    bool missing = i == 1U || i == 2U;
    if (missing) CHECK(dup2(fileno(warnings), STDERR_FILENO) >= 0);
    fn100_fn_http(&srv, srv.bound_http_port, "PATCH", config, headers, patches[i], fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(strstr(fn100_fn_resp, "200 OK"));
    if (missing) CHECK(strstr(fn100_fn_resp, ".cloudfunctions.net/beforeCreate"));
    for (int repeat = 0; repeat < 2; ++repeat) {
      selected = NULL;
      CHECK(policy(srv.services.trigger_ctx, 1U, NULL, &selected) == masks[i]);
      CHECK(missing ? !selected : selected && !strcmp(selected, "beforeSignIn"));
    }
    char status[64], message[256], response[256];
    uint16_t http;
    CHECK(srv.services.on_auth_blocking(srv.services.trigger_ctx, 1U, femu_slice_from_cstr("{}"),
          femu_slice_from_cstr("{\"credential\":{\"idToken\":\"ID\",\"accessToken\":\"ACCESS\",\"refreshToken\":\"REFRESH\"}}"),
          &http, status, sizeof(status), message, sizeof(message), response, sizeof(response)));
    const char *expected[] = {"\"/ACCESS/REFRESH\"", "{}", "{}", "\"ID//\"", "\"//\""};
    CHECK(http == 200U && strstr(response, expected[i]));
    if (missing) {
      fflush(stderr);
      CHECK(dup2(saved_stderr, STDERR_FILENO) >= 0);
    }
  }
  close(saved_stderr);
  rewind(warnings);
  char line[512];
  unsigned missing_a = 0U, missing_b = 0U;
  while (fgets(line, sizeof(line), warnings)) {
    if (!strstr(line, "auth.blockingFunctions")) continue;
    if (strstr(line, "us-central1/missingA")) ++missing_a;
    if (strstr(line, "us-central1/missingB")) ++missing_b;
  }
  fclose(warnings);
  CHECK(missing_a == 1U && missing_b == 1U);

  srv.services.profile.auth_forward_inbound_credentials = true;
  const char *get_config = "/identitytoolkit.googleapis.com/admin/v2/projects/demo-fn100s/config";
  char field[256], parent[256];
  snprintf(parent, sizeof(parent), "%s.forwardInboundCredentials", config);
  snprintf(field, sizeof(field), "%s.forwardInboundCredentials.idToken", config);
  const char *enable = "{\"blockingFunctions\":{\"forwardInboundCredentials\":{\"idToken\":true}}}";
  const char *disable = "{\"blockingFunctions\":{\"forwardInboundCredentials\":{\"idToken\":false}}}";
  const char *sms = "{\"blockingFunctions\":{\"triggers\":{\"beforeSendSms\":{\"functionUri\":\"https://us-central1-demo-fn100s.cloudfunctions.net/smsHook\"}}}}";
  const uint8_t expected_masks[] = {7U, 6U, 6U, 7U, 0U, 7U};
  const char *expected[] = {"\"ID/ACCESS/REFRESH\"", "\"/ACCESS/REFRESH\"", "\"/ACCESS/REFRESH\"",
                            "\"ID/ACCESS/REFRESH\"", "\"//\"", "\"ID/ACCESS/REFRESH\""};
  for (unsigned step = 0; step < sizeof(expected_masks); ++step) {
    const char *body = step == 0U ? enable : step == 1U ? disable :
                       step == 4U ? "{\"blockingFunctions\":{\"forwardInboundCredentials\":{}}}" : "{}";
    if (step == 1U || step == 3U || step == 5U) {
      fn100_fn_http(&srv, srv.bound_http_port, "PATCH", config, headers, step == 5U ? sms : "{}",
                    fn100_fn_resp, sizeof(fn100_fn_resp));
      CHECK(strstr(fn100_fn_resp, "200 OK"));
    }
    bool save = step == 3U || step == 5U;
    if (save) fn100_fn_replay_blocking(&srv, get_config, config, headers);
    else fn100_fn_http(&srv, srv.bound_http_port, "PATCH", step == 4U ? parent : field,
                       headers, body, fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(strstr(fn100_fn_resp, "200 OK"));
    fn100_fn_http(&srv, srv.bound_http_port, "GET", get_config, headers, "", fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(strstr(fn100_fn_resp, ".cloudfunctions.net/beforeSignIn") && strstr(fn100_fn_resp, ".cloudfunctions.net/beforeCreate"));
    if (save) {
      CHECK(strstr(fn100_fn_resp, "smsHook") != NULL);
      fn100_fn_http(&srv, srv.bound_http_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=demo",
                    headers, step == 3U ? "{\"phoneNumber\":\"+16505550101\"}" : "{\"phoneNumber\":\"+16505550102\"}",
                    fn100_fn_resp, sizeof(fn100_fn_resp));
      CHECK(strstr(fn100_fn_resp, "200 OK"));
      CHECK(unlink(marker) == 0);
    }
    CHECK(policy(srv.services.trigger_ctx, 1U, NULL, NULL) == expected_masks[step]);
    char status[64], message[256], response[256];
    uint16_t http;
    CHECK(srv.services.on_auth_blocking(srv.services.trigger_ctx, 1U, femu_slice_from_cstr("{}"),
          femu_slice_from_cstr("{\"credential\":{\"idToken\":\"ID\",\"accessToken\":\"ACCESS\",\"refreshToken\":\"REFRESH\"}}"),
          &http, status, sizeof(status), message, sizeof(message), response, sizeof(response)));
    CHECK(http == 200U && strstr(response, expected[step]));
  }

  /* A missing explicit SMS target must not fall back to the manifest's smsHook. */
  fn100_fn_http(&srv, srv.bound_http_port, "PATCH", config, headers,
                "{\"blockingFunctions\":{\"triggers\":{\"beforeSendSms\":{\"functionUri\":"
                "\"https://us-central1-demo-fn100s.cloudfunctions.net/missingSms\"}}}}",
                fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "200 OK"));
  uint64_t sms_seq = srv.services.next_oob_seq;
  fn100_fn_http(&srv, srv.bound_http_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode?key=demo",
                headers, "{\"phoneNumber\":\"+16505550103\"}", fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "400 Bad Request") && strstr(fn100_fn_resp, "BLOCKING_FUNCTION_ERROR_RESPONSE"));
  CHECK(!strstr(fn100_fn_resp, "sessionInfo") && srv.services.next_oob_seq == sms_seq);

  CHECK(access(marker, F_OK) == -1 && errno == ENOENT);
  fn100_fn_http(&srv, srv.bound_http_port, "PATCH",
                "/identitytoolkit.googleapis.com/admin/v2/projects/demo-fn100s/config?updateMask=blockingFunctions.triggers.beforeSendSms",
                headers, "{\"blockingFunctions\":{\"triggers\":{\"beforeSendSms\":null}}}", fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "200 OK"));
  fn100_fn_http(&srv, srv.bound_http_port, "POST", send_sms, headers, "{\"phoneNumber\":\"+16505550105\"}",
                fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "200 OK") && access(marker, F_OK) == 0);

  /* Freeze and advance virtual clock past multiple minutes ->
   * femu_fn_schedule_before, rt_schedule_latest, rt_publish_schedule. */
  char auth_hdr[192];
  snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s\r\nContent-Type: application/json\r\n", srv.control_token);
  fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/clock/freeze",
                auth_hdr, "{}", fn100_fn_resp, sizeof(fn100_fn_resp));
  fn100_fn_http(&srv, srv.bound_http_port, "POST", "/v1/clock/advance",
                auth_hdr, "{\"ms\":300000}", fn100_fn_resp, sizeof(fn100_fn_resp));
  fn100_fn_step_ms(&srv, 50U);

  /* Enqueue a strict task and inspect it after dispatch -> rt_task_timestamp_micros. */
  uint16_t tasks_port = srv.bound_product_port[FEMU_PRODUCT_TASKS];
  if (tasks_port > 0U) {
    fn100_fn_http(&srv, tasks_port, "POST",
                  "/v2/projects/demo-fn100s/locations/us-central1/queues/taskQ/tasks",
                  "Content-Type: application/json\r\n",
                  "{\"task\":{\"name\":\"projects/demo-fn100s/locations/us-central1/queues/taskQ/tasks/t1\","
                  "\"httpRequest\":{\"url\":\"http://127.0.0.1:1/taskQ\",\"httpMethod\":\"POST\",\"body\":\"e30=\"}}}",
                  fn100_fn_resp, sizeof(fn100_fn_resp));
    fn100_fn_step_ms(&srv, 50U);
    fn100_fn_http(&srv, tasks_port, "GET",
                  "/v2/projects/demo-fn100s/locations/us-central1/queues/taskQ/tasks/t1?responseView=FULL",
                  NULL, NULL, fn100_fn_resp, sizeof(fn100_fn_resp));
  }

  for (unsigned order = 0; order < 2U; ++order) {
    fn100_fn_http(&srv, srv.bound_http_port, "PATCH", config, headers, "{}", fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(strstr(fn100_fn_resp, "200 OK"));
    char multi[384];
    snprintf(multi, sizeof(multi), "%s.%s,blockingFunctions.forwardInboundCredentials.%s", parent,
             order ? "idToken" : "accessToken", order ? "accessToken" : "idToken");
    fn100_fn_http(&srv, srv.bound_http_port, "PATCH", multi, headers, disable, fn100_fn_resp, sizeof(fn100_fn_resp));
    CHECK(strstr(fn100_fn_resp, "200 OK"));
    CHECK(policy(srv.services.trigger_ctx, 1U, NULL, NULL) == 4U);
  }

  femu_profile_t *profile = &srv.services.profile;
  profile->auth_blocking_before_create_present = true;
  profile->auth_blocking_before_create_function = femu_slice_from_cstr("beforeCreate");
  profile->auth_blocking_before_create_region = femu_slice_from_cstr("us-central1");
  profile->auth_blocking_functions_configured = profile->auth_blocking_triggers_present = true;
  profile->auth_blocking_before_sign_in_present = true;
  profile->auth_blocking_before_sign_in_function = femu_slice_from_cstr("beforeSignIn");
  profile->auth_blocking_before_sign_in_region = femu_slice_from_cstr("us-central1");
  warnings = tmpfile();
  saved_stderr = dup(STDERR_FILENO);
  CHECK(warnings && saved_stderr >= 0 && dup2(fileno(warnings), STDERR_FILENO) >= 0);
  fn100_fn_http(&srv, srv.bound_http_port, "PATCH", config, headers, patches[1], fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "200 OK"));
  selected = NULL;
  CHECK(policy(srv.services.trigger_ctx, 0U, NULL, &selected) == 0U && selected && !strcmp(selected, "beforeCreate"));
  fn100_fn_replay_blocking(&srv, get_config, config, headers);
  for (unsigned i = 0; i < 2U; ++i) {
    const char *name = i ? "beforeSignIn" : "missingA";
    fn100_fn_write_file(fn_dir, "manifest.json.handler", name);
    for (unsigned n = 0; n < 200U && !femu_fn_registry_find(femu_fn_runtime_registry(srv.fn_rt), name, NULL); ++n)
      fn100_fn_step_ms(&srv, 10U);
    CHECK(femu_fn_registry_find(femu_fn_runtime_registry(srv.fn_rt), name, NULL));
    selected = NULL;
    CHECK(policy(srv.services.trigger_ctx, 1U, NULL, &selected) == (i ? 0U : 7U));
    CHECK(i ? !selected : selected && !strcmp(selected, name));
  }
  fflush(stderr);
  CHECK(dup2(saved_stderr, STDERR_FILENO) >= 0);
  close(saved_stderr);
  rewind(warnings);
  missing_a = 0U;
  while (fgets(line, sizeof(line), warnings))
    if (strstr(line, "auth.blockingFunctions") && strstr(line, "us-central1/missingA")) ++missing_a;
  fclose(warnings);
  CHECK(missing_a == 2U);
  fn100_fn_http(&srv, srv.bound_http_port, "PATCH", config, headers, "{}", fn100_fn_resp, sizeof(fn100_fn_resp));
  CHECK(strstr(fn100_fn_resp, "200 OK"));
  fn100_fn_write_file(fn_dir, "manifest.json.handler", "missingA");
  for (unsigned n = 0; n < 200U && !femu_fn_runtime_startup_error(srv.fn_rt); ++n) fn100_fn_step_ms(&srv, 10U);
  const char *error = femu_fn_runtime_startup_error(srv.fn_rt);
  CHECK(error && strstr(error, "beforeSignIn was not found"));

  femu_server_destroy(&srv);
  fn100_fn_rm_rf(fn_dir);
}

/* --- Part 4: Multi-codebase supervision (rt_source_plan, rt_append_environment) --- */

static void fn100_fn_cover_multi_codebase(void) {
  char dir_a_tmpl[] = "/tmp/femu-fn100-cba-XXXXXX";
  char dir_b_tmpl[] = "/tmp/femu-fn100-cbb-XXXXXX";
  char *dir_a = mkdtemp(dir_a_tmpl);
  char *dir_b = mkdtemp(dir_b_tmpl);
  CHECK(dir_a != NULL && dir_b != NULL);
  fn100_fn_write_file(dir_a, "package.json", "{\"name\":\"cba\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  fn100_fn_write_file(dir_a, ".env", "CBA_KEY=one\n");
  fn100_fn_write_file(
      dir_a, "index.mjs",
      "export const fa = (req, res) => res.status(200).send('a');\n"
      "fa.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n");
  fn100_fn_write_file(dir_b, "package.json", "{\"name\":\"cbb\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  fn100_fn_write_file(dir_b, ".env", "CBB_KEY=two\n");
  fn100_fn_write_file(
      dir_b, "index.mjs",
      "export const fb = (req, res) => res.status(200).send('b');\n"
      "fb.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n");

  femu_fn_codebase_t cbs[2];
  memset(cbs, 0, sizeof(cbs));
  snprintf(cbs[0].name, sizeof(cbs[0].name), "alpha");
  snprintf(cbs[0].runtime, sizeof(cbs[0].runtime), "nodejs20");
  snprintf(cbs[0].source, sizeof(cbs[0].source), "%s", dir_a);
  snprintf(cbs[1].name, sizeof(cbs[1].name), "beta");
  snprintf(cbs[1].runtime, sizeof(cbs[1].runtime), "nodejs20");
  snprintf(cbs[1].source, sizeof(cbs[1].source), "%s", dir_b);

  femu_server_t srv;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fn100m";
  cfg.functions_port = 0U;
  cfg.functions_dir = dir_a;
  cfg.codebases = cbs;
  cfg.codebase_count = 2U;
  if (femu_server_init(&srv, &cfg)) {
    CHECK(srv.fn_rt != NULL);
    femu_server_destroy(&srv);
  }
  fn100_fn_rm_rf(dir_a);
  fn100_fn_rm_rf(dir_b);
}

static FEMU_TEST_NOINLINE void test_cov_fn100_functions(void) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  const char *refresh_frames[] = {"{\"type\":\"python:refresh\",\"snapshot\":\"../invalid\"}"};
  femu_fn_test_python_state_t refresh_states[1];
  CHECK(!femu_fn_test_python_hellos(refresh_frames, 1U, false, false, refresh_states));
#endif
  fn100_fn_cover_headers_and_pure();
  fn100_fn_cover_remote_pubsub_await();
  fn100_fn_cover_strict_manifest_sched();
  fn100_fn_cover_multi_codebase();
}
