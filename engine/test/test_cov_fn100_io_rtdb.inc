/* Function-coverage expansion suite for native/io/ and native/rtdb/.
 *
 * Included by test/test_tu_cov.c and registered via
 * FEMU_TEST_SUITES_COV_FN100_IO_RTDB(X).
 */

#include "femu_auth_blocking.h"
#include "femu_auth_domain.h"
#include "femu_auth_overrides.h"
#include "femu_auth_quota.h"
#include "femu_auth_signin_config.h"
#include "femu_auth_tenant_seed.h"
#include "femu_calendar_duration.h"
#include "femu_cli_only.h"
#include "femu_clock.h"
#include "femu_config_port_source.h"
#include "femu_host_guard.h"
#include "femu_hub.h"
#include "femu_ps_port.h"
#include "femu_rtbdata_compact.h"
#include "femu_rtdb_lp_plan.h"
#include "femu_rtdb_regex_alloc.h"
#include "femu_rtdb_rest.h"
#include "femu_rtdb_rest_tables.h"
#include "femu_rtdb_rules_flow_scan.h"
#include "femu_rtdb_rules_output_scan.h"
#include "femu_rtdb_rules_store.h"
#include "femu_server_decide.h"
#include "femu_session_scope.h"
#include "femu_source_display.h"
#include "femu_stream_flow.h"
#include "femu_stream_initial.h"
#include "femu_toml_datetime.h"

#define FEMU_TEST_SUITES_COV_FN100_IO_RTDB(X) \
  X(test_cov_fn100_io_headers)                \
  X(test_cov_fn100_rtdb_headers)              \
  X(test_cov_fn100_rtdb_core_and_snapshots)   \
  X(test_cov_fn100_io_server_and_control)

/* --- Shared helpers (scoped with fn100_ior_ prefix) --- */

static void fn100_ior_stderr_begin(int *saved_fd, int *devnull_fd) {
  fflush(stderr);
  *saved_fd = dup(STDERR_FILENO);
  CHECK(*saved_fd >= 0);
  *devnull_fd = open("/dev/null", O_WRONLY);
  CHECK(*devnull_fd >= 0);
  CHECK(dup2(*devnull_fd, STDERR_FILENO) >= 0);
}

static void fn100_ior_stderr_end(int saved_fd, int devnull_fd) {
  fflush(stderr);
  CHECK(dup2(saved_fd, STDERR_FILENO) >= 0);
  close(saved_fd);
  close(devnull_fd);
}

static void fn100_ior_visit_counter(void *ctx, femu_slice_t ns, uint64_t id,
                                    size_t count, bool sse) {
  (void)ns;
  (void)id;
  (void)count;
  (void)sse;
  (*(size_t *)ctx)++;
}

static const char *fn100_ior_hub_export_stub(struct femu_server *srv, const char *dir,
                                             femu_hub_omissions_t *omissions) {
  (void)srv;
  (void)dir;
  (void)omissions;
  return NULL;
}

static femu_hub_export_fn g_fn100_ior_hub_export = fn100_ior_hub_export_stub;

static void fn100_ior_http_roundtrip(femu_server_t *srv, uint16_t port,
                                     const char *method, const char *target,
                                     const char *body, char *out, size_t out_cap) {
  char req[2048];
  size_t body_len = body ? strlen(body) : 0U;
  int n = snprintf(req, sizeof(req),
                   "%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                   "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                   method, target, body_len, body ? body : "");
  CHECK(n > 0 && (size_t)n < sizeof(req));
  int fd = femu_test_connect_loopback(port);
  CHECK(fd >= 0);
  femu_test_send_all(srv, fd, req, (size_t)n);
  size_t total = 0U;
  out[0] = '\0';
  for (int iter = 0; iter < 500 && total + 1U < out_cap; iter++) {
    ssize_t r = read(fd, out + total, out_cap - 1U - total);
    if (r > 0) {
      total += (size_t)r;
      out[total] = '\0';
      continue;
    }
    if (r == 0) break;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      (void)femu_server_step(srv, 10);
      continue;
    }
    break;
  }
  close(fd);
}

static void fn100_ior_control_route(femu_server_t *srv, const char *method,
                                    const char *path, const char *body,
                                    uint16_t want_status, const char *want_substr) {
  femu_http1_req_t req = {
      .method = femu_slice_from_cstr(method),
      .path_raw = femu_slice_from_cstr(path),
      .body = femu_slice_from_cstr(body ? body : ""),
  };
  femu_server_route_reply_t reply;
  memset(&reply, 0, sizeof(reply));
  femu_arena_reset_state(&srv->scratch_arena);
  CHECK(femu_control_sessions_route(srv, &req, true, femu_i128_zero(), &reply));
  CHECK(reply.status == want_status);
  if (want_substr != NULL) {
    CHECK(reply.body.ptr != NULL);
    CHECK(strstr((const char *)reply.body.ptr, want_substr) != NULL);
  }
}

static void fn100_ior_rtdb_rest_put(femu_rtdb_db_t *db, const char *target,
                                    const char *json) {
  femu_rtdb_request_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("PUT");
  req.target = femu_slice_from_cstr(target);
  req.body = femu_slice_from_cstr(json);
  femu_rtdb_response_t resp;
  memset(&resp, 0, sizeof(resp));
  femu_rtdb_rest_handle(db, &req, 1000, false, &resp);
  CHECK(resp.status == 200U);
  femu_rtdb_response_free(&resp);
}

static void fn100_ior_rtdb_rest_get_expect(femu_rtdb_db_t *db, const char *target,
                                           uint16_t want_status, const char *want_body) {
  femu_rtdb_request_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("GET");
  req.target = femu_slice_from_cstr(target);
  femu_rtdb_response_t resp;
  memset(&resp, 0, sizeof(resp));
  femu_rtdb_rest_handle(db, &req, 1000, false, &resp);
  CHECK(resp.status == want_status);
  if (want_body != NULL) {
    CHECK(resp.body.len == strlen(want_body));
    CHECK(memcmp(resp.body.bytes, want_body, resp.body.len) == 0);
  }
  femu_rtdb_response_free(&resp);
}

static int fn100_ior_open_raw_http_keepalive(femu_server_t *srv, uint16_t port,
                                             const char *method, const char *target,
                                             const char *accept) {
  char req[1024];
  int n = snprintf(req, sizeof(req),
                   "%s %s HTTP/1.1\r\nHost: localhost\r\nAccept: %s\r\n\r\n",
                   method, target, accept);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  int fd = femu_test_connect_loopback(port);
  CHECK(fd >= 0);
  femu_test_send_all(srv, fd, req, (size_t)n);
  char buf[512];
  for (int i = 0; i < 100; i++) {
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    if (r > 0) {
      buf[r] = '\0';
      if (strstr(buf, "200") != NULL) break;
    } else {
      (void)femu_server_step(srv, 5);
    }
  }
  return fd;
}

/* --- Suite 1: native/io/ header helpers --- */

static FEMU_TEST_NOINLINE void test_cov_fn100_io_headers(void) {
  for (uint8_t kind = 0U; kind < 4U; ++kind) {
    for (unsigned api = 0U; api < 2U; ++api) {
      CHECK(femu_auth_selection_error(kind, 0U, api != 0U) == 0U);
      CHECK(femu_auth_selection_error(kind, 1U, api != 0U) == (kind == 3U && api ? 400U : 0U));
      CHECK(femu_auth_selection_error(kind, 2U, api != 0U) == 503U);
    }
    CHECK(!femu_auth_sms_denied(kind, false));
    CHECK(femu_auth_sms_denied(kind, true) == (kind == 3U));
  }
  CHECK(femu_auth_sms_action(false, false) == 0U);
  CHECK(femu_auth_sms_action(true, false) == 1U);
  CHECK(femu_auth_sms_action(false, true) == 2U);
  CHECK(femu_auth_sms_action(true, true) == 2U);
  CHECK(femu_auth_sms_type_code(false, false) == 0U);
  CHECK(femu_auth_sms_type_code(true, true) == 1U);
  CHECK(femu_auth_sms_type_code(true, false) == 2U);
  /* femu_auth_blocking_token_allowed */
  CHECK(femu_auth_blocking_token_allowed(0U, 1U, 0U, 1U) == 0U);
  CHECK(femu_auth_blocking_token_allowed(1U, 0U, 0U, 1U) == 0U);
  CHECK(femu_auth_blocking_token_allowed(1U, 1U, 0U, 0U) == 1U);
  CHECK(femu_auth_blocking_token_allowed(1U, 1U, 1U, 0U) == 0U);
  CHECK(femu_auth_blocking_token_allowed(1U, 1U, 1U, 1U) == 1U);

  /* femu_auth_domain_char_ok & femu_auth_domain_label_ok */
  CHECK(femu_auth_domain_char_ok('a'));
  CHECK(femu_auth_domain_char_ok('Z'));
  CHECK(femu_auth_domain_char_ok('7'));
  CHECK(femu_auth_domain_char_ok('-'));
  CHECK(!femu_auth_domain_char_ok('_'));
  CHECK(!femu_auth_domain_char_ok('.'));
  const uint8_t lbl_ok[] = "sub-1";
  CHECK(femu_auth_domain_label_ok(lbl_ok, 0U, 5U));
  CHECK(!femu_auth_domain_label_ok(lbl_ok, 2U, 2U));
  const uint8_t lbl_dash_lead[] = "-abc";
  CHECK(!femu_auth_domain_label_ok(lbl_dash_lead, 0U, 4U));
  const uint8_t lbl_dash_trail[] = "abc-";
  CHECK(!femu_auth_domain_label_ok(lbl_dash_trail, 0U, 4U));
  const uint8_t lbl_bad[] = "a_b";
  CHECK(!femu_auth_domain_label_ok(lbl_bad, 0U, 3U));
  uint8_t lbl_long[64];
  memset(lbl_long, 'a', sizeof(lbl_long));
  CHECK(femu_auth_domain_label_ok(lbl_long, 0U, 63U));
  CHECK(!femu_auth_domain_label_ok(lbl_long, 0U, 64U));

  /* femu_auth_override_id_byte_ok */
  CHECK(femu_auth_override_id_byte_ok('x'));
  CHECK(!femu_auth_override_id_byte_ok('/'));

  /* femu_auth_quota_int64_digit_ok */
  CHECK(femu_auth_quota_int64_digit_ok(922337203685477580ULL, 7ULL) == 1U);
  CHECK(femu_auth_quota_int64_digit_ok(922337203685477580ULL, 8ULL) == 0U);
  CHECK(femu_auth_quota_int64_digit_ok(922337203685477581ULL, 0ULL) == 0U);

  /* femu_auth_e164_runtime_valid */
  const uint8_t short_phone[] = "+12345";
  const uint8_t valid_phone[] = "+15551234";
  const uint8_t bad_phone[] = "+05551234";
  CHECK(!femu_auth_e164_runtime_valid(short_phone, 6U));
  CHECK(femu_auth_e164_runtime_valid(valid_phone, 9U));
  CHECK(!femu_auth_e164_runtime_valid(bad_phone, 9U));

  /* femu_auth_tenant_ascii_lower */
  CHECK(femu_auth_tenant_ascii_lower('A') == 'a');
  CHECK(femu_auth_tenant_ascii_lower('Z') == 'z');
  CHECK(femu_auth_tenant_ascii_lower('m') == 'm');
  CHECK(femu_auth_tenant_ascii_lower('5') == '5');

  /* femu_calendar_clamp_day, femu_calendar_next_month, femu_calendar_anchor,
   * femu_calendar_target (also exercises static femu_clock_plan helpers cleanly). */
  CHECK(femu_calendar_clamp_day(15U, 28U) == 15U);
  CHECK(femu_calendar_clamp_day(31U, 28U) == 28U);
  CHECK(femu_calendar_next_month(1U) == 2U);
  CHECK(femu_calendar_next_month(12U) == 1U);
  CHECK(femu_calendar_anchor((const uint8_t *)"startOfDay", 10U) == 1U);
  CHECK(femu_calendar_anchor((const uint8_t *)"endOfDay", 8U) == 2U);
  CHECK(femu_calendar_anchor((const uint8_t *)"startOfMonth", 12U) == 3U);
  CHECK(femu_calendar_anchor((const uint8_t *)"endOfMonth", 10U) == 4U);
  CHECK(femu_calendar_anchor((const uint8_t *)"startOfNextMonth", 16U) == 5U);
  CHECK(femu_calendar_anchor((const uint8_t *)"startOfYear", 11U) == 6U);
  CHECK(femu_calendar_anchor((const uint8_t *)"endOfYear", 9U) == 7U);
  CHECK(femu_calendar_anchor((const uint8_t *)"short", 5U) == 0U);
  CHECK(femu_calendar_anchor((const uint8_t *)"startOfBad", 10U) == 0U);

  femu_fn_schedule_t utc_zone;
  memset(&utc_zone, 0, sizeof(utc_zone));
  CHECK(femu_calendar_zone_open("UTC", &utc_zone));
  femu_calendar_duration_t dur;
  memset(&dur, 0, sizeof(dur));
  dur.units[CAL_MONTHS] = 1U;
  dur.units[CAL_DAYS] = 2U;
  dur.units[CAL_HOURS] = 3U;
  femu_i128_t jan31 = femu_i128_from_sec_nanos(1706659200LL, 0U); /* 2024-01-31T00:00:00Z */
  femu_i128_t cal_out;
  CHECK(femu_calendar_target(jan31, &dur, &utc_zone, CAL_NONE, &cal_out));
  CHECK(femu_i128_cmp(cal_out, jan31) > 0);
  CHECK(femu_calendar_target(jan31, &dur, &utc_zone, CAL_NEXT_MONTH, &cal_out));
  CHECK(femu_calendar_target(jan31, &dur, &utc_zone, CAL_YEAR_START, &cal_out));
  CHECK(femu_calendar_target(jan31, &dur, &utc_zone, CAL_YEAR_END, &cal_out));
  CHECK(femu_calendar_target(jan31, &dur, &utc_zone, CAL_MONTH_END, &cal_out));
  CHECK(femu_calendar_target(jan31, &dur, &utc_zone, CAL_DAY_START, &cal_out));
  CHECK(femu_calendar_target(jan31, &dur, &utc_zone, CAL_DAY_END, &cal_out));
  dur.units[CAL_YEARS] = 10000U;
  CHECK(!femu_calendar_target(jan31, &dur, &utc_zone, CAL_NONE, &cal_out));

  /* Invoke femu_clock_plan so static helpers in femu_calendar_duration.h stay used. */
  femu_arena_t cal_arena;
  CHECK(femu_arena_init(&cal_arena, 4096U));
  femu_json_val_t cal_body;
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"duration\":\"P1M\",\"to\":\"endOfMonth\"}"),
                        &cal_arena, &cal_body) == FEMU_JSON_OK);
  femu_vclock_t trial;
  femu_vclock_init_frozen(&trial, jan31, false);
  char cal_detail[768];
  CHECK(femu_clock_plan(femu_slice_from_cstr("set"), &cal_body, false, "UTC",
                        &trial, jan31, cal_detail) == NULL);
  femu_arena_destroy(&cal_arena);

  /* femu_only_startable */
  CHECK(femu_only_startable(true, false, false));
  CHECK(femu_only_startable(false, true, true));
  CHECK(!femu_only_startable(false, true, false));
  CHECK(!femu_only_startable(false, false, true));

  /* femu_clock_extended_target */
  CHECK(!femu_clock_extended_target(253402300799ULL, 0U));
  CHECK(femu_clock_extended_target(253402300800ULL, 0U));
  CHECK(femu_clock_extended_target(9223372036854775ULL, 807999999U));
  CHECK(!femu_clock_extended_target(9223372036854775ULL, 808000000U));

  /* femu_config_port_source & femu_config_overlay_port */
  CHECK(femu_config_port_source(false, false) == FEMU_PORT_DEFAULT);
  CHECK(femu_config_port_source(true, false) == FEMU_PORT_CANONICAL);
  CHECK(femu_config_port_source(false, true) == FEMU_PORT_FIREBASE);
  CHECK(femu_config_port_source(true, true) == FEMU_PORT_SHADOWED);
  CHECK(femu_config_overlay_port(8080U, false, 9090U) == 8080U);
  CHECK(femu_config_overlay_port(8080U, true, 9090U) == 9090U);

  /* femu_host_policy_clone */
  femu_host_policy_t src, dst;
  memset(&src, 0, sizeof(src));
  src.single_label = true;
  CHECK(femu_host_policy_clone(&dst, &src));
  CHECK(dst.single_label && dst.count == 0U && dst.entries == NULL);
  femu_host_entry_t entry;
  CHECK(femu_host_parse_entry((const uint8_t *)"example.org", 11U, &entry) == FEMU_HOST_PARSE_OK);
  CHECK(femu_host_policy_push(&src, &entry));
  CHECK(femu_host_policy_clone(&dst, &src));
  CHECK(dst.single_label && dst.count == 1U && dst.cap == 1U);
  CHECK(strcmp(dst.entries[0].value, "example.org") == 0);
  femu_host_policy_destroy(&dst);
  femu_host_policy_destroy(&src);

  CHECK(srv_quota_note_due(false, 0U, 5U, 10U));
  CHECK(!srv_quota_note_due(true, 14U, 5U, 10U));
  CHECK(srv_quota_note_due(true, 15U, 5U, 10U));
  CHECK(!srv_quota_note_due(true, 4U, 5U, 10U));
  CHECK(!srv_idle_precedes(true, false, 0U, 0U));
  CHECK(srv_idle_precedes(false, false, UINT64_MAX, 0U));
  CHECK(srv_idle_precedes(false, true, 1U, 2U));
  CHECK(!srv_idle_precedes(false, true, 2U, 2U));
  CHECK(!srv_idle_precedes(false, true, 3U, 2U));

  /* srv_clock_resume_refusal */
  CHECK(srv_clock_resume_refusal(false, false, false, false) == 0U);
  CHECK(srv_clock_resume_refusal(true, true, true, true) == 0U);
  CHECK(srv_clock_resume_refusal(true, false, true, false) == 1U);
  CHECK(srv_clock_resume_refusal(false, false, true, false) == 2U);

  /* femu_function_alive & femu_function_limit */
  CHECK(!femu_function_alive(false, false, true));
  CHECK(femu_function_alive(true, false, false));
  CHECK(!femu_function_alive(true, true, false));
  CHECK(femu_function_alive(true, true, true));
  CHECK(!femu_function_limit(false, 100));
  CHECK(!femu_function_limit(true, 64));
  CHECK(femu_function_limit(true, 65));

  /* flow_earlier_deadline & flow_may_grow */
  CHECK(flow_earlier_deadline(0ULL, 50ULL) == 50ULL);
  CHECK(flow_earlier_deadline(100ULL, 50ULL) == 50ULL);
  CHECK(flow_earlier_deadline(25ULL, 50ULL) == 25ULL);
  CHECK(!flow_may_grow(10U, 5U, 101U, 100U));
  CHECK(flow_may_grow(5U, 10U, 100U, 100U));
  CHECK(flow_may_grow(20U, 10U, 90U, 100U));
  CHECK(!flow_may_grow(21U, 10U, 90U, 100U));

  /* femu_write_wait_for_end */
  CHECK(femu_write_wait_for_end(true, true, false, 10ULL, 20ULL));
  CHECK(!femu_write_wait_for_end(false, true, false, 10ULL, 20ULL));
  CHECK(!femu_write_wait_for_end(true, false, false, 10ULL, 20ULL));
  CHECK(!femu_write_wait_for_end(true, true, true, 10ULL, 20ULL));
  CHECK(!femu_write_wait_for_end(true, true, false, 20ULL, 20ULL));

  /* femu_toml_fraction_step & femu_toml_digit_run */
  CHECK(femu_toml_fraction_step(123U, 4U) == 1234U);
  const uint8_t digits[] = "2026a";
  CHECK(femu_toml_digit_run(digits, 5U, 0U, 4U));
  CHECK(!femu_toml_digit_run(digits, 5U, 0U, 5U));
  CHECK(!femu_toml_digit_run(digits, 5U, 6U, 0U));
  CHECK(!femu_toml_digit_run(digits, 5U, 3U, 3U));
}

/* --- Suite 2: native/rtdb/ header helpers --- */

static FEMU_TEST_NOINLINE void test_cov_fn100_rtdb_headers(void) {
  /* rtbdata_insert_shift */
  size_t cursor = 0U, dest = 99U;
  CHECK(!rtbdata_insert_shift(4U, 1, &cursor, &dest));
  CHECK(cursor == 0U && dest == 0U);
  cursor = 3U;
  CHECK(!rtbdata_insert_shift(4U, 0, &cursor, &dest));
  CHECK(cursor == 3U && dest == 3U);
  CHECK(rtbdata_insert_shift(4U, 1, &cursor, &dest));
  CHECK(cursor == 2U && dest == 3U);

  /* lp_password_ok, lp_frame_sign, lp_frame_number */
  const uint8_t pw_ok[] = "AbZ09";
  const uint8_t pw_bad[] = "Ab_09";
  CHECK(lp_password_ok(pw_ok, 5U));
  CHECK(!lp_password_ok(pw_bad, 5U));
  CHECK(lp_password_ok(pw_ok, 0U));
  CHECK(lp_frame_sign((const uint8_t *)"", 0U) == 0);
  CHECK(lp_frame_sign((const uint8_t *)"12", 2U) == 0);
  CHECK(lp_frame_sign((const uint8_t *)"-1", 2U) == 1);
  CHECK(lp_frame_sign((const uint8_t *)"-+1", 3U) == -1);
  int64_t num = 0;
  CHECK(lp_frame_number(false, 2147483647ULL, &num) && num == 2147483647LL);
  CHECK(!lp_frame_number(false, 2147483648ULL, &num) && num == 0LL);
  CHECK(lp_frame_number(true, 2147483648ULL, &num) && num == -2147483648LL);
  CHECK(!lp_frame_number(true, 2147483649ULL, &num) && num == 0LL);

  /* femu_rtdb_regex_radix_byte */
  CHECK(femu_rtdb_regex_radix_byte(0x123456U, 0U) == 0x56U);
  CHECK(femu_rtdb_regex_radix_byte(0x123456U, 8U) == 0x34U);
  CHECK(femu_rtdb_regex_radix_byte(0x123456U, 16U) == 0x12U);

  /* rest_snapshot_count */
  CHECK(rest_snapshot_count(true, true, 5U) == 1U);
  CHECK(rest_snapshot_count(true, false, 5U) == 0U);
  CHECK(rest_snapshot_count(false, false, 5U) == 5U);

  /* femu_rtdb_flow_observed_unit */
  const uint16_t utf16[] = {0x0041U, 0xD83DU, 0xDE00U, 0xD800U, 0x0042U, 0xDC00U};
  size_t w = 0U;
  CHECK(femu_rtdb_flow_observed_unit(utf16, 6U, 0U, &w) == 0x0041U && w == 1U);
  CHECK(femu_rtdb_flow_observed_unit(utf16, 6U, 1U, &w) == 0x1F600U && w == 2U);
  CHECK(femu_rtdb_flow_observed_unit(utf16, 6U, 3U, &w) == 0xFFFDU && w == 1U);
  CHECK(femu_rtdb_flow_observed_unit(utf16, 6U, 5U, &w) == 0xFFFDU && w == 1U);

  /* femu_rtdb_report_nested & femu_rtdb_report_prefix */
  CHECK(femu_rtdb_report_nested(false, 5U) == 0U);
  CHECK(femu_rtdb_report_nested(true, 2U) == 0U);
  CHECK(femu_rtdb_report_nested(true, 5U) == 3U);
  CHECK(!femu_rtdb_report_prefix(false, 1U, 0U, 2U));
  CHECK(!femu_rtdb_report_prefix(true, 0U, 0U, 2U));
  CHECK(!femu_rtdb_report_prefix(true, 2U, 0U, 2U));
  CHECK(femu_rtdb_report_prefix(true, 1U, 0U, 2U));
}

/* --- Suite 3: native/rtdb/ core, snapshots, rules store, request OOM --- */

static FEMU_TEST_NOINLINE void test_cov_fn100_rtdb_core_and_snapshots(void) {
  /* femu_rtdb_rules_store_remove (NULL, absent, present) */
  femu_rtdb_rules_store_remove(NULL, femu_slice_from_cstr("a"));
  femu_rtdb_rules_store_t *store = femu_rtdb_rules_store_create();
  CHECK(store != NULL);
  const char *rules_json = "{\"rules\":{\".read\":true,\".write\":true}}";
  char *detail = NULL;
  size_t detail_len = 0U;
  CHECK(femu_rtdb_rules_store_set(store, femu_slice_from_cstr("ns1"),
                                  (const uint8_t *)rules_json, strlen(rules_json),
                                  &detail, &detail_len) == FEMU_RTDB_RULES_SET_OK);
  free(detail);
  femu_rtdb_rules_store_remove(store, femu_slice_from_cstr("missing"));
  CHECK(femu_rtdb_rules_store_get(store, femu_slice_from_cstr("ns1"), NULL) != NULL);
  femu_rtdb_rules_store_remove(store, femu_slice_from_cstr("ns1"));
  CHECK(femu_rtdb_rules_store_get(store, femu_slice_from_cstr("ns1"), NULL) == NULL);
  femu_rtdb_rules_store_destroy(store);

  /* refuse_oom via tiny arena cap in femu_rtdb_rest_handle */
  {
    femu_rtdb_rest_options_t oom_opts;
    femu_rtdb_rest_options_init(&oom_opts);
    oom_opts.arena_max_bytes = 1U;
    femu_rtdb_db_t *oom_db = femu_rtdb_db_create(&oom_opts, 1U);
    CHECK(oom_db != NULL);
    femu_rtdb_request_t req;
    memset(&req, 0, sizeof(req));
    req.method = femu_slice_from_cstr("GET");
    req.target = femu_slice_from_cstr("/a.json?very_long_param_name=1");
    femu_rtdb_response_t resp;
    memset(&resp, 0, sizeof(resp));
    femu_rtdb_rest_handle(oom_db, &req, 1000, false, &resp);
    CHECK(resp.status >= 400U);
    femu_rtdb_response_free(&resp);
    femu_rtdb_db_destroy(oom_db);
  }

  /* femu_rtdb_db_namespace_at, femu_rtdb_db_remove_namespace,
   * femu_rtdb_db_snapshot_capture, femu_rtdb_db_snapshot_restore,
   * femu_rtdb_snapshot_bytes. */
  femu_rtdb_rest_options_t opts;
  femu_rtdb_rest_options_init(&opts);
  femu_rtdb_db_t *db = femu_rtdb_db_create(&opts, 7U);
  CHECK(db != NULL);
  CHECK(femu_rtdb_snapshot_bytes(NULL) == 0U);
  femu_rtdb_snapshot_destroy(NULL);
  femu_rtdb_snapshot_t *empty_null = femu_rtdb_db_snapshot_capture(NULL, NULL);
  CHECK(empty_null != NULL && femu_rtdb_snapshot_bytes(empty_null) == 0U);
  femu_rtdb_snapshot_destroy(empty_null);
  CHECK(femu_rtdb_db_snapshot_restore(NULL, NULL, NULL));

  fn100_ior_rtdb_rest_put(db, "/k.json?ns=alpha-default-rtdb", "{\"v\":1}");
  fn100_ior_rtdb_rest_put(db, "/k.json?ns=beta-default-rtdb", "{\"v\":2}");
  CHECK(femu_rtdb_db_namespace_count(db) == 2U);
  femu_slice_t ns0 = femu_rtdb_db_namespace_at(db, 0U);
  CHECK(ns0.len > 0U);
  femu_slice_t ns_oob = femu_rtdb_db_namespace_at(db, 99U);
  CHECK(ns_oob.len == 0U && ns_oob.ptr == NULL);

  femu_slice_t alpha = femu_slice_from_cstr("alpha-default-rtdb");
  femu_slice_t absent = femu_slice_from_cstr("absent-default-rtdb");
  femu_rtdb_snapshot_t *snap_alpha = femu_rtdb_db_snapshot_capture(db, &alpha);
  CHECK(snap_alpha != NULL && femu_rtdb_snapshot_bytes(snap_alpha) > 0U);
  femu_rtdb_snapshot_t *snap_absent = femu_rtdb_db_snapshot_capture(db, &absent);
  CHECK(snap_absent != NULL && femu_rtdb_snapshot_bytes(snap_absent) == 0U);
  femu_rtdb_snapshot_t *snap_all = femu_rtdb_db_snapshot_capture(db, NULL);
  CHECK(snap_all != NULL && femu_rtdb_snapshot_bytes(snap_all) >= femu_rtdb_snapshot_bytes(snap_alpha));

  /* Mutate alpha and restore single snapshot. */
  fn100_ior_rtdb_rest_put(db, "/k.json?ns=alpha-default-rtdb", "{\"v\":99}");
  CHECK(femu_rtdb_db_snapshot_restore(db, snap_alpha, &alpha));
  fn100_ior_rtdb_rest_get_expect(db, "/k.json?ns=alpha-default-rtdb", 200U, "{\"v\":1}");

  /* Restore empty single snapshot removes namespace. */
  CHECK(femu_rtdb_db_snapshot_restore(db, snap_absent, &alpha));
  CHECK(femu_rtdb_db_namespace_count(db) == 1U);

  /* Restore full snapshot brings alpha back and removes gamma. */
  fn100_ior_rtdb_rest_put(db, "/k.json?ns=gamma-default-rtdb", "3");
  CHECK(femu_rtdb_db_snapshot_restore(db, snap_all, NULL));
  CHECK(femu_rtdb_db_namespace_count(db) == 2U);
  fn100_ior_rtdb_rest_get_expect(db, "/k.json?ns=alpha-default-rtdb", 200U, "{\"v\":1}");
  fn100_ior_rtdb_rest_get_expect(db, "/k.json?ns=beta-default-rtdb", 200U, "{\"v\":2}");

  /* Direct femu_rtdb_db_remove_namespace on present + missing. */
  femu_rtdb_db_remove_namespace(db, absent, true);
  femu_rtdb_db_remove_namespace(db, alpha, true);
  CHECK(femu_rtdb_db_namespace_count(db) == 1U);

  femu_rtdb_snapshot_destroy(snap_alpha);
  femu_rtdb_snapshot_destroy(snap_absent);
  femu_rtdb_snapshot_destroy(snap_all);
  femu_rtdb_db_destroy(db);

  /* RTDB server-level wrappers: snapshot capture/restore, reset_scope,
   * visit_resources, lp_close_namespace, lp_frame. */
  femu_rtdb_visit_resources(NULL, fn100_ior_visit_counter, NULL);
  femu_rtdb_server_reset_scope(NULL, femu_slice_from_cstr("demo"), false);
  femu_rtdb_snapshot_t *srv_null = femu_rtdb_server_snapshot_capture(NULL, NULL);
  CHECK(srv_null != NULL);
  femu_rtdb_snapshot_destroy(srv_null);
  CHECK(femu_rtdb_server_snapshot_restore(NULL, NULL, NULL));

  femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
  CHECK(srv != NULL);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-rtdb";
  cfg.product_ports[FEMU_PRODUCT_DATABASE].enabled = true;
  cfg.product_ports[FEMU_PRODUCT_DATABASE].ops = &femu_rtdb_product_ops;
  CHECK(femu_server_init(srv, &cfg));
  uint16_t rtdb_port = srv->bound_product_port[FEMU_PRODUCT_DATABASE];
  void *rtdb_ctx = srv->product_ctx[FEMU_PRODUCT_DATABASE];
  CHECK(rtdb_port != 0U && rtdb_ctx != NULL);

  char resp[4096];
  /* Exercise lp_frame via /.lp?dframe=t (valid, bad sign, bad password). */
  fn100_ior_http_roundtrip(srv, rtdb_port, "GET",
                           "/.lp?dframe=t&id=42&pw=Abc1234567", NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "200 OK") != NULL && strstr(resp, "EnvDisconnect") != NULL);
  fn100_ior_http_roundtrip(srv, rtdb_port, "GET",
                           "/.lp?dframe=t&id=-+1&pw=Abc1234567", NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "200 OK") != NULL);
  fn100_ior_http_roundtrip(srv, rtdb_port, "GET",
                           "/.lp?dframe=t&id=-42&pw=bad_pw", NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "200 OK") != NULL);

  /* Open a long-poll session so lp_close_namespace executes during reset/restore. */
  fn100_ior_http_roundtrip(srv, rtdb_port, "GET",
                           "/.lp?start=t&v=5&ns=demo-rtdb-default-rtdb", NULL, resp, sizeof(resp));
  CHECK(strstr(resp, "200 OK") != NULL && strstr(resp, "pLPCommand('start'") != NULL);

  /* Write data via HTTP and test server snapshot capture/restore/reset. */
  fn100_ior_http_roundtrip(srv, rtdb_port, "PUT",
                           "/x.json?ns=demo-rtdb-default-rtdb", "123", resp, sizeof(resp));
  CHECK(strstr(resp, "200 OK") != NULL);

  femu_slice_t proj = femu_slice_from_cstr("demo-rtdb");
  femu_slice_t empty_proj = femu_slice_from_cstr("");
  femu_rtdb_snapshot_t *empty_psnap = femu_rtdb_server_snapshot_capture(rtdb_ctx, &empty_proj);
  CHECK(empty_psnap != NULL && femu_rtdb_snapshot_bytes(empty_psnap) == 0U);
  femu_rtdb_snapshot_destroy(empty_psnap);

  femu_rtdb_snapshot_t *psnap = femu_rtdb_server_snapshot_capture(rtdb_ctx, &proj);
  CHECK(psnap != NULL && femu_rtdb_snapshot_bytes(psnap) > 0U);
  femu_rtdb_snapshot_t *asnap = femu_rtdb_server_snapshot_capture(rtdb_ctx, NULL);
  CHECK(asnap != NULL && femu_rtdb_snapshot_bytes(asnap) > 0U);

  fn100_ior_http_roundtrip(srv, rtdb_port, "PUT",
                           "/x.json?ns=demo-rtdb-default-rtdb", "456", resp, sizeof(resp));
  CHECK(strstr(resp, "200 OK") != NULL);

  /* Restore project scope (closes LP session via lp_close_namespace). */
  CHECK(femu_rtdb_server_snapshot_restore(rtdb_ctx, psnap, &proj));
  CHECK(femu_rtdb_server_snapshot_restore(rtdb_ctx, psnap, &empty_proj));
  CHECK(femu_rtdb_server_snapshot_restore(rtdb_ctx, asnap, NULL));

  /* Open an SSE subscription and verify database_root / owns_namespace / visit_resources. */
  int sse_fd = fn100_ior_open_raw_http_keepalive(
      srv, rtdb_port, "GET", "/x.json?ns=demo-rtdb-default-rtdb", "text/event-stream");
  size_t visited = 0U;
  femu_rtdb_visit_resources(rtdb_ctx, fn100_ior_visit_counter, &visited);
  CHECK(visited >= 1U);
  {
    femu_server_route_reply_t rrep;
    memset(&rrep, 0, sizeof(rrep));
    femu_arena_reset_state(&srv->scratch_arena);
    femu_control_resources(srv, &rrep, femu_slice_from_cstr("default"), true);
    CHECK(rrep.status == 200U && rrep.body.ptr != NULL &&
          strstr((const char *)rrep.body.ptr, "sse_subscription") != NULL);
  }
  femu_rtdb_server_reset_scope(rtdb_ctx, proj, false);
  close(sse_fd);

  femu_rtdb_snapshot_destroy(psnap);
  femu_rtdb_snapshot_destroy(asnap);
  femu_server_destroy(srv);
  free(srv);
}

/* --- Suite 4: native/io/ server, product registry, and control sessions --- */

static FEMU_TEST_NOINLINE void test_cov_fn100_io_server_and_control(void) {
  /* femu_product_selection_cli (valid + invalid with stderr muted) */
  femu_product_selection_t sel;
  CHECK(femu_product_selection_cli("firestore,database", &sel, "test"));
  CHECK(sel.given && sel.named[FEMU_PRODUCT_DATABASE]);
  int saved_fd = -1, devnull_fd = -1;
  fn100_ior_stderr_begin(&saved_fd, &devnull_fd);
  CHECK(!femu_product_selection_cli("no_such_product", &sel, "test"));
  fn100_ior_stderr_end(saved_fd, devnull_fd);

  /* femu_server_run(NULL) */
  CHECK(femu_server_run(NULL) == 1);

  /* server_blocking_key (strict exact profile + functions_selected) */
  {
    femu_profile_t strict_exact;
    femu_profile_init(&strict_exact);
    femu_profile_set(&strict_exact, FEMU_PROFILE_STRICT);
    femu_profile_set_production_exact(&strict_exact, true);
    femu_server_t *bsrv = (femu_server_t *)calloc(1U, sizeof(*bsrv));
    CHECK(bsrv != NULL);
    femu_server_config_t bcfg;
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.project_id = "demo-bkey";
    bcfg.functions_selected = true;
    bcfg.has_functions_seed = true;
    bcfg.functions_seed = 77U;
    bcfg.profile = &strict_exact;
    CHECK(femu_server_init(bsrv, &bcfg));
    CHECK(bsrv->blocking_kid[0] != '\0' && bsrv->blocking_jwks[0] != '\0');
    /* femu_on_term_signal + femu_server_run */
    CHECK(raise(SIGTERM) == 0);
    CHECK(femu_server_run(bsrv) == 0);
    CHECK(bsrv->stop_signal == SIGTERM);
    (void)signal(SIGTERM, SIG_DFL);
    (void)signal(SIGINT, SIG_DFL);
    femu_server_destroy(bsrv);
    free(bsrv);
  }

  /* hub_ipv6_listener (graceful if host has no IPv6 loopback) */
  {
    femu_server_t *hsrv = (femu_server_t *)calloc(1U, sizeof(*hsrv));
    CHECK(hsrv != NULL);
    femu_server_config_t hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.project_id = "demo-hub6";
    strcpy(hcfg.hosts.hub, "::1");
    hcfg.product_ports[FEMU_HUB_SLOT] = (femu_server_product_port_t){
        .enabled = true,
        .port = 0U,
        .ops = &femu_hub_ops,
        .settings = &g_fn100_ior_hub_export,
    };
    int sfd = -1, dfd = -1;
    fn100_ior_stderr_begin(&sfd, &dfd);
    bool hub_ok = femu_server_init(hsrv, &hcfg);
    fn100_ior_stderr_end(sfd, dfd);
    if (hub_ok) {
      CHECK(hsrv->bound_product_port[FEMU_HUB_SLOT] != 0U);
      femu_server_destroy(hsrv);
    }
    free(hsrv);
  }

  /* remote_control_path, owns_pubsub, resource_snapshot_order,
   * reply_snapshot_budget, reply_snapshot_byte_budget, same_override. */
  femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
  CHECK(srv != NULL);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-ctl";
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled = true;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops = &femu_ps_product_ops;
  CHECK(femu_server_init(srv, &cfg));

  /* remote_control_path: mark an active control conn as remote_peer and send /v1/sessions. */
  {
    int rfd = femu_test_connect_loopback(srv->bound_http_port);
    CHECK(rfd >= 0);
    (void)femu_server_step(srv, 10);
    bool marked = false;
    for (size_t i = 0U; i < srv->max_conns; i++) {
      if (srv->conns[i].active && srv->conns[i].is_control) {
        srv->conns[i].remote_peer = true;
        marked = true;
      }
    }
    CHECK(marked);
    const char *rreq = "GET /v1/sessions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    femu_test_send_all(srv, rfd, rreq, strlen(rreq));
    char rbuf[2048];
    size_t got = 0U;
    rbuf[0] = '\0';
    for (int i = 0; i < 100 && got + 1U < sizeof(rbuf); i++) {
      ssize_t r = read(rfd, rbuf + got, sizeof(rbuf) - 1U - got);
      if (r > 0) {
        got += (size_t)r;
        rbuf[got] = '\0';
      } else if (r == 0) {
        break;
      } else {
        (void)femu_server_step(srv, 5);
      }
    }
    close(rfd);
    CHECK(strstr(rbuf, "403 Forbidden") != NULL);
  }

  /* owns_pubsub: create a topic, subscription, and snapshot, then list resources. */
  {
    uint16_t ps_port = srv->bound_product_port[FEMU_PRODUCT_PUBSUB];
    CHECK(ps_port != 0U);
    char pbuf[4096];
    fn100_ior_http_roundtrip(srv, ps_port, "PUT",
                             "/v1/projects/demo-ctl/topics/topic1", "{}", pbuf, sizeof(pbuf));
    CHECK(strstr(pbuf, "200 OK") != NULL);
    fn100_ior_http_roundtrip(srv, ps_port, "PUT",
                             "/v1/projects/demo-ctl/subscriptions/sub1",
                             "{\"topic\":\"projects/demo-ctl/topics/topic1\"}",
                             pbuf, sizeof(pbuf));
    CHECK(strstr(pbuf, "200 OK") != NULL);
    fn100_ior_http_roundtrip(srv, ps_port, "PUT",
                             "/v1/projects/demo-ctl/snapshots/snap1",
                             "{\"subscription\":\"projects/demo-ctl/subscriptions/sub1\"}",
                             pbuf, sizeof(pbuf));
    CHECK(strstr(pbuf, "200 OK") != NULL);
    {
      femu_server_route_reply_t ps_rep;
      memset(&ps_rep, 0, sizeof(ps_rep));
      femu_arena_reset_state(&srv->scratch_arena);
      femu_control_resources(srv, &ps_rep, femu_slice_from_cstr("default"), true);
      CHECK(ps_rep.status == 200U && ps_rep.body.ptr != NULL &&
            strstr((const char *)ps_rep.body.ptr, "\"service\":\"pubsub\"") != NULL);
    }
  }

  /* resource_snapshot_order: create 2+ btree checkpoints so qsort compares them. */
  CHECK(femu_btree_checkpoint(&srv->store, femu_slice_from_cstr("zeta")) == FEMU_STORE_OK);
  CHECK(femu_btree_checkpoint(&srv->store, femu_slice_from_cstr("alpha")) == FEMU_STORE_OK);
  {
    femu_server_route_reply_t sn_rep;
    memset(&sn_rep, 0, sizeof(sn_rep));
    femu_arena_reset_state(&srv->scratch_arena);
    femu_control_resources(srv, &sn_rep, femu_slice_from_cstr("default"), true);
    CHECK(sn_rep.status == 200U && sn_rep.body.ptr != NULL &&
          strstr((const char *)sn_rep.body.ptr, "\"service\":\"snapshots\"") != NULL);
  }

  /* reply_snapshot_budget: fill 16 snapshot slots on a named session, then reject the 17th. */
  fn100_ior_control_route(srv, "POST", "/v1/sessions",
                          "{\"name\":\"bud\",\"project\":\"demo-bud\"}", 200U, "\"created\":true");
  for (unsigned i = 0U; i < FEMU_SESSION_SNAPSHOTS_MAX; i++) {
    char sbody[64];
    snprintf(sbody, sizeof(sbody), "{\"name\":\"s%02u\"}", i);
    fn100_ior_control_route(srv, "POST", "/v1/sessions/bud/snapshots", sbody,
                            200U, "\"retained\":");
  }
  fn100_ior_control_route(srv, "POST", "/v1/sessions/bud/snapshots",
                          "{\"name\":\"overflow\"}", 429U, "already retains");

  /* reply_snapshot_byte_budget: attach large byte count to one snapshot, then capture another. */
  fn100_ior_control_route(srv, "POST", "/v1/sessions",
                          "{\"name\":\"byt\",\"project\":\"demo-byt\"}", 200U, "\"created\":true");
  fn100_ior_control_route(srv, "POST", "/v1/sessions/byt/snapshots",
                          "{\"name\":\"big\"}", 200U, "\"name\":\"big\"");
  const femu_session_snapshots_t *snaps =
      femu_session_scope_snapshots(srv->sessions, femu_slice_from_cstr("byt"));
  CHECK(snaps != NULL && snaps->count == 1U);
  femu_session_snap_attach_rtdb(snaps->items[0], NULL, FEMU_SESSION_SNAPSHOT_BYTES_MAX + 1ULL);
  fn100_ior_control_route(srv, "POST", "/v1/sessions/byt/snapshots",
                          "{\"name\":\"next\"}", 429U, "byte budget");

  /* same_override: insert two field-override missing reports sharing a prefix. */
  {
    femu_profile_set(&srv->services.profile, FEMU_PROFILE_STRICT);
    const char *f1 = "{\"collectionGroup\":\"c\",\"fieldPath\":\"f\",\"indexes\":[{\"order\":\"ASCENDING\",\"queryScope\":\"COLLECTION\"},{\"order\":\"ASCENDING\",\"queryScope\":\"COLLECTION_GROUP\"}]}";
    const char *f2 = "{\"collectionGroup\":\"c\",\"fieldPath\":\"f\",\"indexes\":[{\"order\":\"ASCENDING\",\"queryScope\":\"COLLECTION\"},{\"order\":\"DESCENDING\",\"queryScope\":\"COLLECTION_GROUP\"}]}";
    const char *prefix = "{\"collectionGroup\":\"c\",\"fieldPath\":\"f\",\"indexes\":[{\"order\":\"ASCENDING\",\"queryScope\":\"COLLECTION\"},";
    size_t off = strlen(prefix);
    femu_missing_report_t *r1 = (femu_missing_report_t *)calloc(1U, sizeof(*r1));
    femu_missing_report_t *r2 = (femu_missing_report_t *)calloc(1U, sizeof(*r2));
    CHECK(r1 != NULL && r2 != NULL);
    strcpy(r1->project, "demo-ctl");
    strcpy(r1->database, "(default)");
    r1->override_offset = off;
    r1->fragment = strdup(f1);
    r1->message = "missing 1";
    strcpy(r2->project, "demo-ctl");
    strcpy(r2->database, "(default)");
    r2->override_offset = off;
    r2->fragment = strdup(f2);
    r2->message = "missing 2";
    CHECK(r1->fragment != NULL && r2->fragment != NULL);
    r1->next = r2;
    femu_missing_report_t *saved_head = srv->services.missing_reports;
    srv->services.missing_reports = r1;
    fn100_ior_control_route(srv, "GET", "/v1/firestore/missingIndexes", NULL,
                            200U, "\"fieldOverrides\"");
    srv->services.missing_reports = saved_head;
    free(r1->fragment);
    free(r2->fragment);
    free(r1);
    free(r2);
    femu_profile_set(&srv->services.profile, FEMU_PROFILE_EMULATOR);
  }

  femu_server_destroy(srv);
  free(srv);
}
