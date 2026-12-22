/* Function-coverage suites for `native/services/` (fn100 services slice).
 * Covers pure PAL header kernels, public entry points, and integration paths
 * reaching previously uncovered static helpers in `native/services/`. */

#include "FemuTxAggSpec.h"
#include "femu_auth_account_bytes.h"
#include "femu_auth_account_view.h"
#include "femu_auth_caller_rules.h"
#include "femu_auth_email_case.h"
#include "femu_auth_extra_scan.h"
#include "femu_auth_factor_year.h"
#include "femu_auth_hook_rules.h"
#include "femu_auth_key_replies.h"
#include "femu_auth_key_rules.h"
#include "femu_auth_key_scan.h"
#include "femu_auth_quota_rules.h"
#include "femu_auth_scan.h"
#include "femu_auth_tenant_history.h"
#include "femu_authcfg_session.h"
#include "femu_firestore_admin.h"
#include "femu_fs_admin_batch.h"
#include "femu_fs_admin_batch_status.h"
#include "femu_fs_admin_batch_time.h"
#include "femu_fs_admin_catalog_decide.h"
#include "femu_fs_admin_config.h"
#include "femu_fs_admin_reply.h"
#include "femu_fs_bulk_delete.h"
#include "femu_fs_grpc_policy.h"
#include "femu_fs_listen_policy.h"
#include "femu_fs_partition_rules.h"
#include "femu_fs_pipeline_args.h"
#include "femu_fs_pipeline_chain.h"
#include "femu_fs_query_decisions.h"
#include "femu_fs_query_metrics.h"
#include "femu_fs_query_shape.h"
#include "femu_fs_reference_diagnostic.h"
#include "femu_fs_rest_json_syntax.h"
#include "femu_fs_rest_mask.h"
#include "femu_fs_segment.h"
#include "femu_fs_value_limits.h"
#include "femu_fs_write_policy.h"
#include "femu_fsi_filter_steps.h"
#include "femu_fsi_order_steps.h"
#include "femu_gson_cursor.h"
#include "femu_gson_scan.h"
#include "femu_listen_ids.h"
#include "femu_log_handshake.h"
#include "femu_logging_emulator.h"
#include "femu_pipeline_binary_decisions.h"
#include "femu_pipeline_bucket_decisions.h"
#include "femu_pipeline_path_decisions.h"
#define femu_fs_all_zeros fn100_svc_femu_fs_all_zeros_unused
#include "femu_rc_output.h"
#undef femu_fs_all_zeros
#include "femu_rc_percent.h"
#include "femu_report_decisions.h"
#include "femu_session_registry.h"
#include "femu_session_scope.h"
#include "femu_storage_compat_plan.h"
#include "femu_storage_metadata_plan.h"
#include "femu_storage_pal.h"
#include "femu_storage_store_plan.h"
#include "femu_storage_xml_plan.h"
#include "femu_svc_pb.h"
#include "femu_svc_snapshot.h"
#include "femu_tail_json_value.h"
#include "femu_tail_sbuf_qparam.h"
#include "femu_wc_dispatch.h"
#include "femu_wc_listen_checks.h"

#define FEMU_TEST_SUITES_COV_FN100_SERVICES(X) \
  X(test_cov_fn100_services_headers) \
  X(test_cov_fn100_services_public) \
  X(test_cov_fn100_services_integration)

typedef struct {
  femu_cow_btree_t store;
  femu_services_t svc;
  femu_arena_t arena;
} fn100_svc_env_t;

static void fn100_svc_env_open(fn100_svc_env_t *e, femu_profile_kind_t kind) {
  memset(e, 0, sizeof(*e));
  femu_btree_init(&e->store);
  CHECK(femu_services_init(&e->svc, &e->store));
  femu_profile_init(&e->svc.profile);
  femu_profile_set(&e->svc.profile, kind);
  e->svc.project_id = femu_slice_from_cstr("demo-proj");
  CHECK(femu_arena_init(&e->arena, 128U * 1024U));
}

static void fn100_svc_env_close(fn100_svc_env_t *e) {
  femu_arena_destroy(&e->arena);
  femu_services_destroy(&e->svc);
  femu_btree_destroy(&e->store);
}

static void fn100_svc_pb_varint(uint8_t *buf, size_t *pos, uint64_t v) {
  do {
    uint8_t b = (uint8_t)(v & 0x7fU);
    v >>= 7U;
    if (v != 0U) b |= 0x80U;
    buf[(*pos)++] = b;
  } while (v != 0U);
}

static void fn100_svc_pb_tag(uint8_t *buf, size_t *pos, uint32_t field, uint32_t wire) {
  fn100_svc_pb_varint(buf, pos, ((uint64_t)field << 3U) | (uint64_t)wire);
}

static void fn100_svc_pb_bytes(uint8_t *buf, size_t *pos, uint32_t field, const void *data, size_t len) {
  fn100_svc_pb_tag(buf, pos, field, 2U);
  fn100_svc_pb_varint(buf, pos, (uint64_t)len);
  if (len > 0U) {
    memcpy(buf + *pos, data, len);
    *pos += len;
  }
}

static void fn100_svc_pb_str(uint8_t *buf, size_t *pos, uint32_t field, const char *s) {
  fn100_svc_pb_bytes(buf, pos, field, s, strlen(s));
}

static void fn100_svc_headers_auth(void) {
  /* femu_auth_account_bytes.h */
  CHECK(femu_auth_notice_size(0, 64U) == 0U);
  CHECK(femu_auth_notice_size(-1, 64U) == 0U);
  CHECK(femu_auth_notice_size(64, 64U) == 0U);
  CHECK(femu_auth_notice_size(10, 64U) == 11U);

  /* femu_auth_account_view.h */
  CHECK(femu_auth_artifact_pass(true, 0U));
  CHECK(!femu_auth_artifact_pass(true, 1U));
  CHECK(femu_auth_artifact_pass(false, 1U));
  CHECK(!femu_auth_artifact_pass(false, 0U));
  CHECK(femu_auth_edge_daytime(-62167305600LL) == 0U);
  CHECK(femu_auth_edge_daytime(-62167219201LL) == 86399U);
  CHECK(femu_auth_edge_daytime(253402300800LL) == 0U);
  CHECK(femu_auth_edge_daytime(253402387199LL) == 86399U);
  CHECK(femu_auth_edge_daytime(0LL) == 86400U);
  uint32_t frac = 99U;
  CHECK(!femu_auth_factor_fraction(-1LL, &frac) && frac == 0U);
  CHECK(!femu_auth_factor_fraction(1000000000LL, &frac) && frac == 0U);
  CHECK(femu_auth_factor_fraction(123456789LL, &frac) && frac == 123456789U);
  uint32_t hh = 0U, mm = 0U, ss = 0U, ms = 0U;
  femu_auth_time_components(3661U, 250000000U, &hh, &mm, &ss, &ms);
  CHECK(hh == 1U && mm == 1U && ss == 1U && ms == 250U);

  /* femu_auth_caller_rules.h */
  CHECK(femu_auth_key_check_json(true, true, true, 2U));
  CHECK(!femu_auth_key_check_json(false, true, true, 2U));
  CHECK(!femu_auth_key_check_json(true, false, true, 2U));
  CHECK(!femu_auth_key_check_json(true, true, true, 0U));

  /* femu_auth_email_case.h & femu_auth_extra_scan.h */
  CHECK(femu_auth_email_final_sigma(true, false));
  CHECK(!femu_auth_email_final_sigma(true, true));
  CHECK(!femu_auth_email_final_sigma(false, false));
  CHECK(femu_auth_email_look(0U, 2U) == 0U);
  CHECK(femu_auth_email_look(1U, 2U) == 2U);
  CHECK(femu_auth_email_look(1U, 1U) == 1U);
  CHECK(femu_auth_email_look(1U, 0U) == 0U);
  CHECK(femu_email_followed_by_cased(femu_slice_from_cstr(".a"), 0U));
  CHECK(!femu_email_followed_by_cased(femu_slice_from_cstr("."), 0U));
  CHECK(!femu_email_followed_by_cased(femu_slice_from_cstr(""), 0U));
  CHECK(!femu_email_followed_by_cased(femu_slice_from_cstr("1"), 0U));

  /* femu_auth_factor_year.h */
  CHECK(femu_auth_factor_edge(-62167305600LL) == 1U);
  CHECK(femu_auth_factor_edge(253402300800LL) == 2U);
  CHECK(femu_auth_factor_edge(1700000000LL) == 0U);

  /* femu_auth_hook_rules.h */
  CHECK(!femu_auth_hook_profile_field(0U, false, true));
  CHECK(femu_auth_hook_profile_field(0U, true, true));
  CHECK(!femu_auth_hook_profile_field(0U, true, false));
  CHECK(femu_auth_hook_profile_field(1U, true, false));
  CHECK(femu_auth_hook_profile_field(2U, true, false));

  /* femu_auth_key_replies.h */
  uint16_t status = 0U;
  const char *reason = NULL;
  const char *ct = NULL;
  femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
  CHECK(auth_reply_emulator_missing_api_key(&status, &reason, &ct, &body));
  CHECK(status == 403U && reason != NULL && ct != NULL && body.len == 207U);

  /* femu_auth_key_rules.h */
  size_t seg_start = 99U, seg_width = 99U;
  CHECK(!femu_auth_key_segment(5U, 1U, 2U, &seg_start, &seg_width) && seg_start == 0U && seg_width == 0U);
  CHECK(!femu_auth_key_segment(5U, 1U, 5U, &seg_start, &seg_width));
  CHECK(femu_auth_key_segment(6U, 1U, 4U, &seg_start, &seg_width) && seg_start == 2U && seg_width == 2U);
  CHECK(femu_auth_key_selector(1U, 0U, 0U) == 1U);
  CHECK(femu_auth_key_selector(0U, 1U, 0U) == 1U);
  CHECK(femu_auth_key_selector(0U, 0U, 1U) == 2U);
  CHECK(femu_auth_key_selector(0U, 0U, 0U) == 0U);
  CHECK(femu_auth_key_tenant_start(true, 1U, 0U, 10U, false) == 1U);
  CHECK(femu_auth_key_tenant_start(false, 0U, 0U, 10U, false) == 0U);
  CHECK(femu_auth_key_tenant_start(false, 0U, 11U, 10U, true) == 0U);
  CHECK(femu_auth_key_tenant_start(false, 0U, 5U, 10U, true) == 3U);
  CHECK(femu_auth_key_tenant_start(false, 0U, 5U, 10U, false) == 2U);

  /* femu_auth_key_scan.h */
  const uint8_t rt_hit[] = "grant=refresh_token=abc";
  const uint8_t rt_miss[] = "refresh_toke";
  CHECK(femu_auth_key_marker(rt_hit, sizeof(rt_hit) - 1U, 6U));
  CHECK(!femu_auth_key_marker(rt_hit, sizeof(rt_hit) - 1U, 0U));
  CHECK(!femu_auth_key_marker(rt_miss, sizeof(rt_miss) - 1U, 0U));
  CHECK(femu_auth_key_refresh(rt_hit, sizeof(rt_hit) - 1U));
  CHECK(!femu_auth_key_refresh(rt_miss, sizeof(rt_miss) - 1U));

  /* femu_auth_quota_rules.h */
  uint64_t reserved = 1U;
  size_t count = 3U, tail = 99U;
  femu_auth_quota_return(&reserved, 0U, 0U, 1U, &count, &tail);
  CHECK(reserved == 0U && count == 2U && tail == 1U);
  reserved = 2U;
  count = 3U;
  femu_auth_quota_return(&reserved, 0U, 0U, 1U, &count, &tail);
  CHECK(reserved == 1U && count == 3U && tail == 0U);
  reserved = 0U;
  count = 3U;
  femu_auth_quota_return(&reserved, 1U, 0U, 0U, &count, &tail);
  CHECK(reserved == 0U && count == 3U && tail == 0U);

  /* femu_auth_scan.h */
  CHECK(auth_is_ascii_space((uint8_t)' '));
  CHECK(auth_is_ascii_space((uint8_t)'\t'));
  CHECK(auth_is_ascii_space((uint8_t)'\r'));
  CHECK(!auth_is_ascii_space((uint8_t)'x'));

  /* femu_auth_tenant_history.h */
  CHECK(femu_tn_seed_action(true, true) == FEMU_TN_SEED_ABORT);
  CHECK(femu_tn_seed_action(false, true) == FEMU_TN_SEED_KEEP);
  CHECK(femu_tn_seed_action(false, false) == FEMU_TN_SEED_WRITE);
  CHECK(femu_tn_seed_incarnation(false, 9U) == 1U);
  CHECK(femu_tn_seed_incarnation(true, 0U) == 1U);
  CHECK(femu_tn_seed_incarnation(true, 4U) == 5U);
  CHECK(femu_tn_seed_incarnation(true, UINT64_MAX) == 0U);
  CHECK(!femu_tn_seed_ready(true, true, false));
  CHECK(!femu_tn_seed_ready(false, true, true));
  CHECK(femu_tn_seed_ready(false, true, false));
  CHECK(!femu_tn_seed_ready(false, false, false));

  /* femu_authcfg_session.h */
  femu_authcfg_session_t sess = femu_authcfg_session_document(true, false, true, true, true, false, false, false);
  CHECK(sess.permissions && sess.write);
  sess = femu_authcfg_session_document(false, false, true, true, true, false, false, true);
  CHECK(!sess.permissions && sess.write);
  sess = femu_authcfg_session_document(true, true, true, true, true, false, false, false);
  CHECK(!sess.permissions && !sess.write);
}

static void fn100_svc_headers_firestore(void) {
  /* femu_fs_admin_batch.h */
  CHECK(femu_fs_batch_scan(0U, 1U, 1U, true));
  CHECK(!femu_fs_batch_scan(1U, 1U, 1U, true));
  CHECK(!femu_fs_batch_scan(0U, 0U, 1U, true));

  /* femu_fs_admin_batch_status.h */
  CHECK(strcmp(femu_fs_batch_admission(7U, false, false), "PERMISSION_DENIED") == 0);
  CHECK(strcmp(femu_fs_batch_admission(5U, false, true), "FAILED_PRECONDITION") == 0);
  CHECK(strcmp(femu_fs_batch_admission(2U, true, false), "INVALID_ARGUMENT") == 0);
  CHECK(strcmp(femu_fs_batch_admission(2U, false, false), "INTERNAL") == 0);
  CHECK(strcmp(femu_fs_batch_stage_error(9U), "RESOURCE_EXHAUSTED") == 0);
  CHECK(strcmp(femu_fs_batch_stage_error(2U), "INVALID_ARGUMENT") == 0);
  CHECK(strcmp(femu_fs_batch_stage_error(6U), "ABORTED") == 0);
  CHECK(strcmp(femu_fs_batch_stage_error(1U), "INTERNAL") == 0);
  CHECK(strcmp(femu_fs_batch_stage_message(9U, true), "Resource exhausted.") == 0);
  CHECK(strcmp(femu_fs_batch_stage_message(9U, false), "event queue exhausted") == 0);
  CHECK(strcmp(femu_fs_batch_stage_message(2U, true), "Invalid document in export.") == 0);
  CHECK(strcmp(femu_fs_batch_stage_message(2U, false), "Transaction too big. Decrease transaction size.") == 0);
  CHECK(strcmp(femu_fs_batch_stage_message(11U, false), "Aborted due to cross-transaction contention.") == 0);
  CHECK(strcmp(femu_fs_batch_stage_message(99U, false), "out of memory") == 0);

  /* femu_fs_admin_batch_time.h */
  CHECK(femu_fs_batch_minute_digit(0ULL, 1234ULL) == 1234ULL);
  CHECK(femu_fs_batch_minute_digit(1000000000ULL, 5ULL) == (1000000000ULL * 65536ULL + 5ULL) % 60000000000ULL);
  CHECK(femu_fs_batch_snapshot_delay(0LL, 0ULL) == 60000000000LL);
  CHECK(femu_fs_batch_snapshot_delay(0LL, 1000000000ULL) == 59000000000LL);
  int64_t neg_delay = femu_fs_batch_snapshot_delay(-1LL, 1000000000ULL);
  CHECK(neg_delay > 0LL && neg_delay < 120000000000LL);

  /* femu_fs_admin_catalog_decide.h */
  size_t cur = 0U, idx = 99U;
  CHECK(femu_fs_catalog_next(2U, 1U, &cur, &idx) == 1U && idx == 0U && cur == 1U);
  CHECK(femu_fs_catalog_next(2U, 1U, &cur, &idx) == 1U && idx == 1U && cur == 2U);
  CHECK(femu_fs_catalog_next(2U, 1U, &cur, &idx) == 2U && idx == 0U && cur == 3U);
  CHECK(femu_fs_catalog_next(2U, 1U, &cur, &idx) == 0U && idx == 0U && cur == 3U);

  /* femu_fs_admin_config.h */
  CHECK(femu_fs_config_truncated(-1, 16U));
  CHECK(femu_fs_config_truncated(16, 16U));
  CHECK(!femu_fs_config_truncated(15, 16U));
  CHECK(femu_fs_config_ttl_error(5U, 2U) == 1U);
  CHECK(femu_fs_config_ttl_error(64U, 64U) == 2U);
  CHECK(femu_fs_config_ttl_error(5U, 5U) == 3U);

  /* femu_fs_admin_reply.h */
  uint16_t nf_status = 0U;
  const uint8_t *nf_data = NULL;
  size_t nf_len = 0U;
  CHECK(fsa_not_found_text(&nf_status, &nf_data, &nf_len));
  CHECK(nf_status == 404U && nf_len == 10U && memcmp(nf_data, "Not Found\n", 10U) == 0);

  /* femu_fs_bulk_delete.h */
  CHECK(!femu_fs_bulk_delete_filter_valid(0U, 0U));
  CHECK(femu_fs_bulk_delete_filter_valid(1U, 0U));
  CHECK(femu_fs_bulk_delete_filter_valid(0U, 1U));

  /* femu_fs_grpc_policy.h */
  CHECK(femu_fs_grpc_partition_detail(true, true, true) == FEMU_FS_GRPC_MULTI_SELECTOR);
  CHECK(femu_fs_grpc_partition_detail(false, true, true) == FEMU_FS_GRPC_MAP_ERROR);
  CHECK(femu_fs_grpc_partition_detail(false, false, true) == FEMU_FS_GRPC_DECODE_ERROR);
  CHECK(femu_fs_grpc_partition_detail(false, false, false) == 0U);

  /* femu_fs_listen_policy.h */
  CHECK(femu_fs_listen_occupied(false, 1, 8U) == 8U);
  CHECK(femu_fs_listen_occupied(true, 0, 8U) == 8U);
  CHECK(femu_fs_listen_occupied(true, 9, 8U) == 8U);
  CHECK(femu_fs_listen_occupied(true, 3, 8U) == 2U);
  CHECK(femu_fs_listen_signed(42ULL) == 42LL);
  CHECK(femu_fs_listen_signed(UINT64_MAX) == -1LL);
  CHECK(femu_fs_listen_signed((uint64_t)INT64_MAX + 1ULL) == INT64_MIN);

  /* femu_fs_partition_rules.h */
  CHECK(femu_fs_partition_prefer(false, 5U, 1U, 1));
  CHECK(femu_fs_partition_prefer(true, 1U, 5U, 1));
  CHECK(femu_fs_partition_prefer(true, 3U, 3U, -1));
  CHECK(!femu_fs_partition_prefer(true, 3U, 3U, 0));

  /* femu_fs_pipeline_args.h */
  const uint8_t d_ok[] = "07";
  const uint8_t d_hi[] = "99";
  const uint8_t d_bad[] = "1a";
  CHECK(femu_fs_two_digits(d_ok, 0U, 12U));
  CHECK(!femu_fs_two_digits(d_hi, 0U, 59U));
  CHECK(!femu_fs_two_digits(d_bad, 0U, 99U));

  /* femu_fs_pipeline_chain.h */
  uint8_t model[233];
  for (size_t i = 0U; i < sizeof(model); i++) model[i] = (uint8_t)(i & 0x7fU);
  const size_t depth = 1U;
  const size_t chain_len = 189U + 44U * depth;
  uint8_t chain[233];
  for (size_t i = 0U; i < chain_len; i++) {
    size_t at = femu_fs_pipeline_index(i, depth);
    CHECK(at < sizeof(model));
    chain[i] = model[at];
  }
  CHECK(fs_js_is_recorded_pipeline_raw_chain(chain, chain_len, model, depth));
  chain[chain_len - 1U] ^= 0x01U;
  CHECK(!fs_js_is_recorded_pipeline_raw_chain(chain, chain_len, model, depth));

  /* femu_fs_query_decisions.h */
  CHECK(femu_fs_query_number_walk(2U) == 1U);
  CHECK(femu_fs_query_number_walk(3U) == 1U);
  CHECK(femu_fs_query_number_walk(9U) == 2U);
  CHECK(femu_fs_query_number_walk(11U) == 3U);
  CHECK(femu_fs_query_number_walk(4U) == 0U);
  CHECK(!femu_fs_query_unary(2U, false, false, true));
  CHECK(femu_fs_query_unary(2U, true, false, true));
  CHECK(femu_fs_query_unary(3U, true, true, false));
  CHECK(femu_fs_query_unary(4U, true, false, false));
  CHECK(!femu_fs_query_unary(4U, true, false, true));
  CHECK(femu_fs_query_unary(5U, true, false, true));
  CHECK(!femu_fs_query_unary(5U, true, true, false));

  /* femu_fs_query_metrics.h */
  CHECK(femu_fs_query_modeled(false, false, false, false, false, false, 0U, false));
  CHECK(femu_fs_query_modeled(true, true, false, false, false, false, 1U, true));
  CHECK(!femu_fs_query_modeled(true, false, false, false, false, false, 0U, false));
  CHECK(!femu_fs_query_modeled(false, false, false, false, false, false, 2U, true));
  uint64_t docs = 99ULL;
  CHECK(femu_fs_query_vector_reads(0LL, 0ULL, &docs) == 0ULL && docs == 0ULL);
  CHECK(femu_fs_query_vector_reads(3LL, 101ULL, &docs) == 5ULL && docs == 3ULL);
  CHECK(femu_fs_query_vector_reads(-2LL, 1ULL, &docs) == 1ULL && docs == 0ULL);

  /* femu_fs_query_shape.h */
  CHECK(femu_fs_query_timestamp_equal(10LL, 5U, 10LL, 5U));
  CHECK(!femu_fs_query_timestamp_equal(10LL, 5U, 10LL, 6U));

  /* femu_fs_reference_diagnostic.h */
  CHECK(femu_fs_reference_error_kind(true, false, false) == 1U);
  CHECK(femu_fs_reference_error_kind(false, false, false) == 0U);
  CHECK(femu_fs_reference_error_kind(false, true, false) == 1U);
  CHECK(femu_fs_reference_error_kind(false, true, true) == 2U);

  /* femu_fs_rest_json_syntax.h */
  CHECK(femu_fs_json_bare_letter((uint8_t)'A'));
  CHECK(femu_fs_json_bare_letter((uint8_t)'_'));
  CHECK(femu_fs_json_bare_letter((uint8_t)'$'));
  CHECK(!femu_fs_json_bare_letter((uint8_t)'5'));
  CHECK(femu_fs_json_digit((uint8_t)'0'));
  CHECK(femu_fs_json_digit((uint8_t)'9'));
  CHECK(!femu_fs_json_digit((uint8_t)'a'));
  CHECK(femu_fs_json_caret_start(5U) == 0U);
  CHECK(femu_fs_json_caret_start(25U) == 5U);
  CHECK(femu_fs_json_caret_end(5U, 10U) == 10U);
  CHECK(femu_fs_json_caret_end(5U, 50U) == 25U);
  const uint8_t ws_in[] = " \t\nx";
  CHECK(femu_fs_json_frontend_ws(ws_in, 4U, 0U) == 3U);
  const uint8_t bad_json[] = "{ foo bar }";
  CHECK(femu_fs_json_missing_first_colon(bad_json, sizeof(bad_json) - 1U) == 6U);
  const uint8_t kw_json[] = "{ true bar }";
  CHECK(femu_fs_json_missing_first_colon(kw_json, sizeof(kw_json) - 1U) == 0U);
  const uint8_t ok_json[] = "{\"foo\":1}";
  CHECK(femu_fs_json_missing_first_colon(ok_json, sizeof(ok_json) - 1U) == 0U);

  /* femu_fs_rest_mask.h */
  CHECK(femu_fs_field_control_byte(0x01U, 0U));
  CHECK(femu_fs_field_control_byte(127U, 0U));
  CHECK(femu_fs_field_control_byte(194U, 128U));
  CHECK(!femu_fs_field_control_byte(194U, 160U));
  CHECK(!femu_fs_field_control_byte((uint8_t)'a', 0U));

  /* femu_fs_segment.h */
  const uint8_t seg[] = "a\\b`c";
  uint8_t quoted[32];
  memset(quoted, 0, sizeof(quoted));
  size_t qlen = femu_fs_quote_segment(quoted, seg, 5U);
  CHECK(qlen == 9U && memcmp(quoted, "`a\\\\b\\`c`", 9U) == 0);

  /* femu_fs_value_limits.h */
  CHECK(!femu_fs_nanos_below_micros(1000U));
  CHECK(femu_fs_nanos_below_micros(1001U));

  /* femu_fs_write_policy.h */
  CHECK(femu_fs_write_char((uint8_t)'=') == FEMU_FS_WRITE_NO_BYTE);
  CHECK(femu_fs_write_char((uint8_t)'\n') == FEMU_FS_WRITE_NO_BYTE);
  CHECK(femu_fs_write_char((uint8_t)'-') == '+');
  CHECK(femu_fs_write_char((uint8_t)'_') == '/');
  CHECK(femu_fs_write_char((uint8_t)'A') == 'A');
  uint32_t pending = 0U;
  CHECK(femu_fs_write_octet(0U, 0U, &pending) == FEMU_FS_WRITE_NO_BYTE && pending == 6U);
  CHECK(femu_fs_write_octet(16U, 32U, &pending) == 66U && pending == 4U);
  CHECK(femu_fs_write_octet(32U, 16U, &pending) == 4U && pending == 2U);
  CHECK(femu_fs_write_octet(1U, 5U, &pending) == 69U && pending == 0U);

  /* femu_fsi_filter_steps.h & femu_fsi_order_steps.h */
  CHECK(femu_fsi_unary_op(0) == 3U);
  CHECK(femu_fsi_unary_op(1) == 2U);
  CHECK(femu_fsi_unary_op(2) == 5U);
  CHECK(femu_fsi_unary_op(3) == 4U);
  CHECK(femu_fsi_unary_op(9) == 0U);
  size_t move = 99U;
  CHECK(femu_fsi_aggregate_shift(3U, 1U, 4U, &move) && move == 2U);
  CHECK(!femu_fsi_aggregate_shift(4U, 1U, 4U, &move) && move == 0U);
  CHECK(!femu_fsi_aggregate_shift(2U, 3U, 4U, &move) && move == 0U);
}

static void fn100_svc_headers_misc(void) {
  /* femu_gson_scan.h & femu_gson_cursor.h */
  CHECK(femu_gson_hex((uint8_t)'0') == 0U);
  CHECK(femu_gson_hex((uint8_t)'9') == 9U);
  CHECK(femu_gson_hex((uint8_t)'a') == 10U);
  CHECK(femu_gson_hex((uint8_t)'F') == 15U);
  CHECK(femu_gson_hex((uint8_t)'z') == 16U);
  CHECK(femu_gson_unescape((uint8_t)'b') == 8U);
  CHECK(femu_gson_unescape((uint8_t)'f') == 12U);
  CHECK(femu_gson_unescape((uint8_t)'n') == 10U);
  CHECK(femu_gson_unescape((uint8_t)'r') == 13U);
  CHECK(femu_gson_unescape((uint8_t)'t') == 9U);
  CHECK(femu_gson_unescape((uint8_t)'"') == (uint8_t)'"');
  CHECK(femu_gson_unescape((uint8_t)'x') == 0U);
  uint8_t enc[4] = {0};
  CHECK(femu_gson_encode(0x41U, enc) == 1U && enc[0] == 0x41U);
  CHECK(femu_gson_encode(0x00E9U, enc) == 2U && enc[0] == 0xC3U && enc[1] == 0xA9U);
  CHECK(femu_gson_encode(0x20ACU, enc) == 3U && enc[0] == 0xE2U && enc[1] == 0x82U && enc[2] == 0xACU);
  CHECK(femu_gson_encode(0x1F600U, enc) == 4U && enc[0] == 0xF0U && enc[1] == 0x9FU);
  const uint8_t line_in[] = "abc\ndef";
  CHECK(femu_gson_line_end(line_in, 7U, 0U) == 4U);
  CHECK(femu_gson_line_end(line_in, 7U, 4U) == 7U);
  const uint8_t cmt[] = {'a', 0xC3U, 0xA9U};
  CHECK(femu_gson_comment_tail(cmt, 3U, 0U) == 1U);
  CHECK(femu_gson_comment_tail(cmt, 0U, 0U) == 0U);
  const uint8_t esc_u[] = "u0041";
  size_t units = 0U, next = 0U;
  CHECK(femu_gson_escape_end(esc_u, 5U, 1U, &units) == 5U && units == 4U);
  CHECK(gson_unicode(esc_u, 1U, 5U) == 0x41U);
  CHECK(gson_unicode(esc_u, 1U, 3U) == GSON_INVALID_HEX);
  const uint8_t esc_bad[] = "u00g1";
  CHECK(gson_unicode(esc_bad, 1U, 5U) == GSON_INVALID_HEX);
  CHECK(gson_escape(esc_u, 5U, 5U, &next) == GSON_SHORT_ESCAPE && next == 5U);
  CHECK(gson_escape((const uint8_t *)"n", 1U, 0U, &next) == '\n' && next == 1U);
  CHECK(gson_escape((const uint8_t *)"x", 1U, 0U, &next) == GSON_INVALID_ESCAPE && next == 1U);
  CHECK(gson_escape(esc_u, 5U, 0U, &next) == 0x41U && next == 5U);
  const uint8_t esc_short[] = "u0123";
  CHECK(gson_escape(esc_short, 3U, 0U, &next) == GSON_SHORT_ESCAPE && next == 3U);

  /* femu_listen_ids.h */
  const uint8_t used[] = {1U, 1U, 0U, 1U};
  CHECK(femu_listen_first_gap(used, 4U) == 2U);
  CHECK(femu_listen_first_gap(used, 2U) == 2U);

  /* femu_log_handshake.h */
  CHECK(femu_log_accept_action(-1, true, false) == 0U);
  CHECK(femu_log_accept_action(-1, false, false) == 1U);
  CHECK(femu_log_accept_action(3, true, true) == 2U);
  CHECK(femu_log_accept_action(3, false, false) == 3U);
  CHECK(femu_log_grow(1048590ULL) == 0ULL);
  CHECK(femu_log_grow(524288ULL) == 1048590ULL);
  CHECK(femu_log_grow(1024ULL) == 2048ULL);

  /* femu_pipeline_binary_decisions.h */
  CHECK(femu_binary_id((const uint8_t *)"abc", 3U));
  CHECK(!femu_binary_id((const uint8_t *)"", 0U));
  CHECK(!femu_binary_id((const uint8_t *)".", 1U));
  CHECK(!femu_binary_id((const uint8_t *)"..", 2U));
  CHECK(!femu_binary_id((const uint8_t *)"a/b", 3U));
  CHECK(femu_binary_pattern(3U, 10U) == 10U);
  CHECK(femu_binary_pattern(4U, 10U) == 0U);
  CHECK(femu_binary_pattern(0U, 2U) == 0U);

  /* femu_pipeline_bucket_decisions.h */
  CHECK(femu_bucket_next(0U, 4U) == 1U);
  CHECK(femu_bucket_next(3U, 4U) == 0U);

  /* femu_pipeline_path_decisions.h */
  const uint8_t p_esc[] = "a\\.b";
  CHECK(femu_path_key_matches(p_esc, 0U, 4U, (const uint8_t *)"a.b", 3U));
  CHECK(!femu_path_key_matches(p_esc, 0U, 4U, (const uint8_t *)"a,b", 3U));

  /* femu_rc_output.h & femu_rc_percent.h */
  const uint8_t stamp[] = "1.2300";
  CHECK(femu_rc_trim_stamp(stamp, 1U, 6U) == 4U);
  const uint8_t stamp_z[] = "1.0000";
  CHECK(femu_rc_trim_stamp(stamp_z, 1U, 6U) == 1U);
  uint64_t weight = 0ULL;
  CHECK(femu_rc_fraction(100000ULL, 100000ULL, 5U, &weight) == 150000ULL && weight == 10000ULL);

  /* femu_report_decisions.h */
  size_t claim_bytes = 99U;
  CHECK(!femu_report_claim_bytes(false, 5U, &claim_bytes) && claim_bytes == 0U);
  CHECK(!femu_report_claim_bytes(true, 1U, &claim_bytes) && claim_bytes == 0U);
  CHECK(femu_report_claim_bytes(true, 5U, &claim_bytes) && claim_bytes == 3U);

  /* femu_storage_compat_plan.h */
  CHECK(femu_storage_compat_whole(false, 1ULL, 0ULL, 10ULL, false, 0ULL) == 1U);
  CHECK(femu_storage_compat_whole(true, 0ULL, 1ULL, 10ULL, false, 0ULL) == 1U);
  CHECK(femu_storage_compat_whole(false, 0ULL, 11ULL, 10ULL, false, 0ULL) == 2U);
  CHECK(femu_storage_compat_whole(false, 0ULL, 5ULL, 10ULL, true, 6ULL) == 3U);
  CHECK(femu_storage_compat_whole(false, 0ULL, 5ULL, 10ULL, true, 5ULL) == 0U);

  /* femu_storage_metadata_plan.h */
  size_t tok_at = 99U;
  CHECK(femu_storage_join_token(0U, false, 0U, &tok_at) == 0U && tok_at == 0U);
  CHECK(femu_storage_join_token(8192U, false, 1U, &tok_at) == 0U && tok_at == 0U);
  CHECK(femu_storage_join_token(4U, true, 3U, &tok_at) == 8U && tok_at == 5U);
  CHECK(femu_storage_join_token(8190U, true, 3U, &tok_at) == 0U && tok_at == 0U);
  uint64_t rnum = 99ULL;
  CHECK(!femu_storage_restore_number(1U, 5LL, false, 5ULL, &rnum) && rnum == 0ULL);
  CHECK(!femu_storage_restore_number(2U, -1LL, false, 5ULL, &rnum) && rnum == 0ULL);
  CHECK(!femu_storage_restore_number(2U, 0LL, false, 5ULL, &rnum) && rnum == 0ULL);
  CHECK(femu_storage_restore_number(2U, 7LL, false, 0ULL, &rnum) && rnum == 7ULL);
  CHECK(femu_storage_restore_number(2U, 7LL, true, 7ULL, &rnum) && rnum == 7ULL);
  CHECK(!femu_storage_restore_number(2U, 7LL, true, 8ULL, &rnum) && rnum == 0ULL);

  /* femu_storage_pal.h */
  CHECK(femu_auth_phone_digits((const uint8_t *)"+15550101", 9U));
  CHECK(!femu_auth_phone_digits((const uint8_t *)"15550101", 8U));
  CHECK(!femu_auth_phone_digits((const uint8_t *)"+1555010a", 9U));
  uint64_t win_start = 0ULL, win_count = 0ULL;
  femu_auth_query_slice_window(10ULL, 12ULL, 5ULL, &win_start, &win_count);
  CHECK(win_start == 10ULL && win_count == 0ULL);
  femu_auth_query_slice_window(10ULL, 3ULL, 4ULL, &win_start, &win_count);
  CHECK(win_start == 3ULL && win_count == 4ULL);
  femu_auth_query_slice_window(10ULL, 8ULL, 5ULL, &win_start, &win_count);
  CHECK(win_start == 8ULL && win_count == 2ULL);
  CHECK(!femu_storage_boundary_len_valid(0ULL));
  CHECK(femu_storage_boundary_len_valid(1ULL));
  CHECK(femu_storage_boundary_len_valid(70ULL));
  CHECK(!femu_storage_boundary_len_valid(71ULL));

  /* femu_storage_store_plan.h */
  uint8_t dst[8] = {'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X'};
  femu_storage_restore_copy(dst, 2U, (const uint8_t *)"abcd", 4U);
  CHECK(memcmp(dst, "XXabcdXX", 8U) == 0);

  /* femu_storage_xml_plan.h */
  CHECK(femu_storage_form_header(true, true, true, true, true) == 1U);
  CHECK(femu_storage_form_header(false, true, true, true, true) == 5U);
  CHECK(femu_storage_form_header(false, false, true, true, true) == 2U);
  CHECK(femu_storage_form_header(false, false, false, true, true) == 3U);
  CHECK(femu_storage_form_header(false, false, false, false, true) == 4U);
  CHECK(femu_storage_form_header(false, false, false, false, false) == 0U);
  CHECK(femu_storage_form_limit(11ULL, 10ULL, 0U) == 413U);
  CHECK(femu_storage_form_limit(10ULL, 10ULL, 8193U) == 400U);
  CHECK(femu_storage_form_limit(10ULL, 10ULL, 8192U) == 0U);
  CHECK(femu_storage_form_part(true, true) == 1U);
  CHECK(femu_storage_form_part(false, true) == 2U);
  CHECK(femu_storage_form_part(false, false) == 0U);
  size_t slots = 99U;
  CHECK(femu_storage_form_space(false, true, 0U, 4U, &slots) == 1U && slots == 0U);
  CHECK(femu_storage_form_space(true, true, 4U, 4U, &slots) == 2U && slots == 0U);
  CHECK(femu_storage_form_space(true, true, 2U, 4U, &slots) == 0U && slots == 3U);
  CHECK(femu_storage_policy_status(0U) == 0U);
  CHECK(femu_storage_policy_status(1U) == 403U);
  CHECK(femu_storage_policy_status(4U) == 400U);
  CHECK(femu_storage_policy_status(7U) == 500U);

  /* femu_svc_pb.h & femu_svc_snapshot.h */
  CHECK(femu_svc_document_shape(3U, 4U, 6U, 1U) == 0U);
  CHECK(femu_svc_document_shape(4U, 4U, 6U, 0U) == 1U);
  CHECK(femu_svc_document_shape(4U, 4U, 6U, 2U) == 2U);
  CHECK(femu_svc_quota_move(true, 1U, 2U) == 0U);
  CHECK(femu_svc_quota_move(false, 2U, 2U) == 1U);
  CHECK(femu_svc_quota_move(false, 1U, 2U) == 2U);

  /* femu_tail_json_value.h & femu_tail_sbuf_qparam.h */
  CHECK(femu_tail_json_ref_defer_action(3U, false, 0U) == 1U);
  CHECK(femu_tail_json_ref_defer_action(4U, true, 0U) == 2U);
  CHECK(femu_tail_json_ref_defer_action(4U, true, 1U) == 0U);
  CHECK(femu_tail_fmt_alloc_bytes(-1, 32U) == 0U);
  CHECK(femu_tail_fmt_alloc_bytes(32, 32U) == 0U);
  CHECK(femu_tail_fmt_alloc_bytes(5, 32U) == 6U);

  /* femu_wc_dispatch.h & femu_wc_listen_checks.h */
  CHECK(femu_wc_header_progress(10U, 2U, -1) == 10U);
  CHECK(femu_wc_header_progress(10U, 2U, 8) == 10U);
  CHECK(femu_wc_header_progress(10U, 2U, 5) == 7U);
  CHECK(femu_wc_listen_error(3U) == FEMU_WC_LISTEN_INVALID);
  CHECK(femu_wc_listen_error(12U) == FEMU_WC_LISTEN_UNSUPPORTED);
  CHECK(femu_wc_listen_error(8U) == FEMU_WC_LISTEN_OOM);
}

static FEMU_TEST_NOINLINE void test_cov_fn100_services_headers(void) {
  const uint8_t zeros[] = {'0', '0', '0'};
  const uint8_t nonzero[] = {'0', '1', '0'};
  CHECK(fn100_svc_femu_fs_all_zeros_unused(zeros, 0U, sizeof(zeros)));
  CHECK(!fn100_svc_femu_fs_all_zeros_unused(nonzero, 0U, sizeof(nonzero)));
  fn100_svc_headers_auth();
  fn100_svc_headers_firestore();
  fn100_svc_headers_misc();
}

static FEMU_TEST_NOINLINE void test_cov_fn100_services_public(void) {
  /* FemuTxAggSpec.c */
  CHECK(FemuTxAggSpec_tx_is_expired(100LL, 100LL));
  CHECK(!FemuTxAggSpec_tx_is_expired(99LL, 100LL));
  int64_t sum = 0LL;
  CHECK(FemuTxAggSpec_tx_i64_checked_add(10LL, 20LL, &sum) && sum == 30LL);
  CHECK(!FemuTxAggSpec_tx_i64_checked_add(INT64_MAX, 1LL, &sum));
  CHECK(!FemuTxAggSpec_tx_i64_checked_add(INT64_MIN, -1LL, &sum));
  CHECK(FemuTxAggSpec_tx_i64_checked_add(-5LL, -3LL, &sum) && sum == -8LL);

  fn100_svc_env_t e;
  fn100_svc_env_open(&e, FEMU_PROFILE_EMULATOR);

  /* femu_fs_admin_next_database & femu_fs_admin_ttl_catalogs */
  size_t cursor = 0U;
  femu_slice_t db = femu_slice_from_bytes(NULL, 0U);
  CHECK(!femu_fs_admin_next_database(&e.svc, &cursor, &db));
  CHECK(femu_fs_admin_ttl_catalogs(&e.svc) == NULL);

  /* femu_fs_admin_field_error */
  CHECK(femu_fs_admin_field_error(&e.arena, femu_slice_from_cstr("")) != NULL);
  CHECK(femu_fs_admin_field_error(&e.arena, femu_slice_from_cstr("validField")) == NULL);

  /* femu_fs_managed_abort_delete */
  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  femu_btree_fork_view(&e.store, &staged);
  femu_fs_managed_abort_delete(&e.svc, &staged);

  /* femu_session_snap_attach_rtdb */
  femu_session_registry_t *reg = femu_sessions_create("demo-proj", false);
  CHECK(reg != NULL);
  e.svc.profile.auth_sessions = reg;
  femu_slice_t sname = femu_slice_from_cstr("fn100-sess");
  femu_session_request_t sreq;
  memset(&sreq, 0, sizeof(sreq));
  sreq.has_project = true;
  sreq.project = sname;
  char smsg[256];
  smsg[0] = '\0';
  CHECK(femu_sessions_add(reg, &sreq, smsg, sizeof(smsg)) == 200U);
  bool replaced = false;
  size_t retained = 0U;
  CHECK(femu_session_scope_capture(&e.svc, reg, sname, femu_slice_from_cstr("snap1"),
                                   "2025-01-01T00:00:00Z", &replaced, &retained) == 200U);
  const femu_session_snapshots_t *snaps = femu_session_scope_snapshots(reg, sname);
  CHECK(snaps != NULL && snaps->count == 1U);
  femu_session_snap_attach_rtdb(snaps->items[0], NULL, 0ULL);
  CHECK(femu_session_snap_rtdb(snaps->items[0]) == NULL);
  CHECK(femu_session_scope_remove(&e.svc, reg, sname) == 200U);
  e.svc.profile.auth_sessions = NULL;
  femu_sessions_destroy(reg);

  /* femu_log_start & accept_loop */
  femu_log_bus_t *bus = femu_log_create();
  CHECK(bus != NULL);
  int lfd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(lfd >= 0);
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  CHECK(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  CHECK(listen(lfd, 4) == 0);
  socklen_t alen = sizeof(addr);
  CHECK(getsockname(lfd, (struct sockaddr *)&addr, &alen) == 0);
  CHECK(femu_log_start(bus, lfd));
  int cfd = femu_test_connect_loopback(ntohs(addr.sin_port));
  if (cfd >= 0) close(cfd);
  femu_log_destroy(bus);

  fn100_svc_env_close(&e);
}

/* An export reads and an import writes every stored bucket, another project's default bucket included, and an import
 * takes an object of any size up to the configured limit. The managed Firestore bridge stays inside its project. */
static void fn100_svc_test_storage_suite_buckets(void) {
  static const char *const k_foreign[] = {"other-proj.appspot.com", "other-proj.firebasestorage.app"};
  fn100_svc_env_t e;
  fn100_svc_env_open(&e, FEMU_PROFILE_EMULATOR);
  femu_slice_t project = femu_slice_from_cstr("demo-app"), other = femu_slice_from_cstr("other-proj");
  femu_slice_t name = femu_slice_from_cstr("a.txt"), next = femu_slice_from_cstr("b.txt"), body = femu_slice_from_cstr("kept");
  femu_i128_t now = femu_i128_from_sec_nanos(1735689600LL, 0U);
  femu_json_val_t meta;
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"contentType\":\"text/plain\",\"generation\":42,\"metageneration\":2,\"size\":4}"),
                        &e.arena, &meta) == FEMU_JSON_OK);
  femu_slice_t got;
  bool found;
  for (size_t i = 0U; i < 2U; i++) {
    femu_slice_t bucket = femu_slice_from_cstr(k_foreign[i]);
    CHECK(femu_storage_restore_object(&e.svc, project, bucket, name, body, &meta, now, &e.arena));
    CHECK(!femu_storage_restore_object(&e.svc, project, bucket, name, body, &meta, now, &e.arena));
    CHECK(femu_storage_managed_get(&e.svc, project, bucket, name, 0U, &e.arena, &got, &found, NULL));
    CHECK(found && femu_slice_eq(got, body));
    CHECK(!femu_storage_managed_bucket_exists(&e.svc, project, bucket, &e.arena));
    CHECK(!femu_storage_managed_put_batch(&e.svc, project, bucket, &next, &body, 1U, now, &e.arena));
    CHECK(femu_storage_managed_put_batch(&e.svc, other, bucket, &next, &body, 1U, now, &e.arena));
  }
  CHECK(!femu_storage_restore_object(&e.svc, project, femu_slice_from_cstr("Not_A_Bucket!"), name, body, &meta, now, &e.arena));

  const size_t large = 16U * 1024U * 1024U + 1U;
  uint8_t *bytes = calloc(large, 1U);
  CHECK(bytes != NULL);
  femu_slice_t big = femu_slice_from_bytes(bytes, large), bucket = femu_slice_from_cstr("demo-app.appspot.com");
  CHECK(femu_json_parse(femu_slice_from_cstr("{\"generation\":43,\"metageneration\":1,\"size\":16777217}"), &e.arena, &meta) ==
        FEMU_JSON_OK);
  CHECK(femu_storage_restore_object(&e.svc, project, bucket, name, big, &meta, now, &e.arena));
  e.svc.profile.storage_max_object_bytes = large - 1U;
  CHECK(!femu_storage_restore_object(&e.svc, project, bucket, next, big, &meta, now, &e.arena));
  e.svc.profile.storage_max_object_bytes = large;
  CHECK(femu_storage_restore_object(&e.svc, project, bucket, next, big, &meta, now, &e.arena));
  free(bytes);
  fn100_svc_env_close(&e);
}

static void fn100_svc_test_storage_restore_and_spill(void) {
  fn100_svc_env_t e;
  fn100_svc_env_open(&e, FEMU_PROFILE_STRICT);
  /* Force small objects to spill so `se_blob_write` and `se_spill_refusal` are reached. */
  e.svc.profile.storage_spill_object_bytes = 2U;

  femu_slice_t proj = femu_slice_from_cstr("demo-proj");
  femu_slice_t bkt = femu_slice_from_cstr("demo-proj.appspot.com");
  femu_slice_t obj = femu_slice_from_cstr("restored/item.txt");
  femu_slice_t body = femu_slice_from_cstr("hello-spill");
  const char *meta_json =
      "{\"contentType\":\"text/plain\",\"generation\":42,\"metageneration\":2,"
      "\"size\":11,\"downloadTokens\":[\"tok-a\",\"tok-b\"]}";
  femu_json_val_t meta;
  CHECK(femu_json_parse(femu_slice_from_cstr(meta_json), &e.arena, &meta) == FEMU_JSON_OK);
  femu_i128_t now = femu_i128_from_sec_nanos(1735689600LL, 0U);
  /* Hits femu_storage_restore_object, se_restore_metadata, se_blob_write,
   * femu_storage_restore_number, femu_storage_join_token, femu_storage_restore_copy. */
  CHECK(femu_storage_restore_object(&e.svc, proj, bkt, obj, body, &meta, now, &e.arena));

  /* Strict multipart POST upload without signed policy -> se_judged_post_policy & se_post_policy_refusal. */
  const char *mp_body =
      "--FN100\r\n"
      "Content-Disposition: form-data; name=\"key\"\r\n\r\n"
      "post-obj.txt\r\n"
      "--FN100\r\n"
      "Content-Disposition: form-data; name=\"file\"; filename=\"post-obj.txt\"\r\n\r\n"
      "abc\r\n"
      "--FN100--\r\n";
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("POST");
  req.path_raw = femu_slice_from_cstr("/demo-proj.appspot.com");
  req.headers[0].name = femu_slice_from_cstr("content-type");
  req.headers[0].value = femu_slice_from_cstr("multipart/form-data; boundary=FN100");
  req.headers[1].name = femu_slice_from_cstr("authorization");
  req.headers[1].value = femu_slice_from_cstr("Bearer owner");
  req.header_count = 2U;
  req.body = femu_slice_from_cstr(mp_body);
  uint16_t status = 0U;
  const char *reason = NULL;
  const char *ct = NULL;
  femu_http_header_t out_hdrs[16];
  size_t out_hcnt = 0U;
  femu_slice_t out_body = femu_slice_from_bytes(NULL, 0U);
  CHECK(femu_storage_serve_http1(&e.svc, &req, proj, now, &e.arena, &status, &reason, &ct,
                                 out_hdrs, 16U, &out_hcnt, &out_body, true));
  CHECK(status == 403U);

  /* Trigger se_spill_refusal by pointing TMPDIR to a nonexistent directory during a resumable upload chunk. */
  const char *old_tmp = getenv("TMPDIR");
  char *saved_tmp = old_tmp != NULL ? strdup(old_tmp) : NULL;
  CHECK(setenv("TMPDIR", "/nonexistent-femu-fn100-spill-dir", 1) == 0);
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("POST");
  req.path_raw = femu_slice_from_cstr("/upload/storage/v1/b/demo-proj.appspot.com/o");
  req.query_raw = femu_slice_from_cstr("uploadType=resumable&name=spill-fail.bin");
  req.headers[0].name = femu_slice_from_cstr("x-upload-content-type");
  req.headers[0].value = femu_slice_from_cstr("application/octet-stream");
  req.headers[1].name = femu_slice_from_cstr("authorization");
  req.headers[1].value = femu_slice_from_cstr("Bearer owner");
  req.header_count = 2U;
  out_hcnt = 0U;
  status = 0U;
  CHECK(femu_storage_serve_http1(&e.svc, &req, proj, now, &e.arena, &status, &reason, &ct,
                                 out_hdrs, 16U, &out_hcnt, &out_body, true));
  if (status == 200U) {
    femu_slice_t loc = femu_slice_from_bytes(NULL, 0U);
    for (size_t i = 0U; i < out_hcnt; i++) {
      if (femu_svc_ieq(out_hdrs[i].name.ptr, out_hdrs[i].name.len, (const uint8_t *)"location", 8U)) {
        loc = out_hdrs[i].value;
        break;
      }
    }
    const uint8_t *q = loc.ptr ? (const uint8_t *)memchr(loc.ptr, '?', loc.len) : NULL;
    if (q != NULL) {
      femu_slice_t up_q = femu_slice_from_bytes(q + 1, (size_t)((loc.ptr + loc.len) - (q + 1)));
      memset(&req, 0, sizeof(req));
      req.method = femu_slice_from_cstr("PUT");
      req.path_raw = femu_slice_from_cstr("/upload/storage/v1/b/demo-proj.appspot.com/o");
      req.query_raw = up_q;
      req.headers[0].name = femu_slice_from_cstr("content-range");
      req.headers[0].value = femu_slice_from_cstr("bytes 0-9/10");
      req.headers[1].name = femu_slice_from_cstr("content-type");
      req.headers[1].value = femu_slice_from_cstr("application/octet-stream");
      req.header_count = 2U;
      req.body = femu_slice_from_cstr("0123456789");
      out_hcnt = 0U;
      status = 0U;
      CHECK(femu_storage_serve_http1(&e.svc, &req, proj, now, &e.arena, &status, &reason, &ct,
                                     out_hdrs, 16U, &out_hcnt, &out_body, true));
      CHECK(status == 503U);
    }
  }
  if (saved_tmp != NULL) {
    CHECK(setenv("TMPDIR", saved_tmp, 1) == 0);
    free(saved_tmp);
  } else {
    CHECK(unsetenv("TMPDIR") == 0);
  }

  fn100_svc_env_close(&e);
}

static void fn100_svc_test_auth_and_config(void) {
  /* auth_put_artifact_mfa_info & auth_factor_export_time via MFA account export. */
  fn100_svc_env_t e;
  fn100_svc_env_open(&e, FEMU_PROFILE_STRICT);
  const char *mfa_doc =
      "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[{"
      "\"localId\":\"mfa-u1\",\"email\":\"mfa@example.com\",\"createdAt\":\"1000\","
      "\"validSince\":\"0\",\"mfaInfo\":[{"
      "\"mfaEnrollmentId\":\"enr-1\",\"displayName\":\"phone\",\"phoneInfo\":\"+15550100101\","
      "\"enrolledAt\":\"2025-01-01T00:00:00.000Z\"}]}]}";
  const char *imp_err = femu_auth_artifact_import_accounts(&e.svc, femu_slice_from_cstr(mfa_doc), &e.arena);
  if (imp_err == NULL) {
    femu_slice_t exported = femu_slice_from_bytes(NULL, 0U);
    CHECK(femu_auth_artifact_export_accounts(&e.svc, &e.arena, &exported, NULL) == NULL);
    CHECK(exported.len > 0U);
  }

  /* auth_log_notice via sendOobCode with auth_log_action_codes_active. */
  e.svc.auth_log_action_codes_active = true;
  femu_i128_t now = femu_i128_from_sec_nanos(1735689600LL, 0U);
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("POST");
  req.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:sendOobCode");
  req.query_raw = femu_slice_from_cstr("key=test-key");
  req.headers[0].name = femu_slice_from_cstr("content-type");
  req.headers[0].value = femu_slice_from_cstr("application/json");
  req.header_count = 1U;
  req.body = femu_slice_from_cstr("{\"requestType\":\"PASSWORD_RESET\",\"email\":\"mfa@example.com\"}");
  uint16_t status = 0U;
  const char *reason = NULL;
  const char *ct = NULL;
  femu_http_header_t extra[8];
  size_t extra_cnt = 0U;
  femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
  (void)femu_services_dispatch_http1(&e.svc, &req, e.svc.project_id, now, &e.arena,
                                     &status, &reason, &ct, extra, &extra_cnt, &body);

  /* cfg_extract_error_msg via femu_auth_parse_tenant_seeds with an invalid tenant config. */
  e.svc.profile.auth_tenant_id_format_generated = false;
  femu_json_val_t tenants_val;
  const char *bad_tenants =
      "[{\"tenantId\":\"bad-tenant\",\"displayName\":\"Bad\","
      "\"passwordPolicyConfig\":{\"passwordPolicyEnforcementState\":\"BAD\"}}]";
  if (femu_json_parse(femu_slice_from_cstr(bad_tenants), &e.arena, &tenants_val) == FEMU_JSON_OK) {
    const femu_auth_tenant_seed_t *seeds = NULL;
    size_t seed_cnt = 0U;
    char err_buf[256];
    err_buf[0] = '\0';
    CHECK(!femu_auth_parse_tenant_seeds(&tenants_val, &e.svc.profile, &e.arena, &e.arena,
                                        &seeds, &seed_cnt, err_buf, sizeof(err_buf)));
  }
  const char *bad_mfa_tenants =
      "[{\"tenantId\":\"bad-mfa\",\"displayName\":\"BadMfa\","
      "\"mfaConfig\":{\"state\":\"ENABLED\",\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":99}}]}}]";
  if (femu_json_parse(femu_slice_from_cstr(bad_mfa_tenants), &e.arena, &tenants_val) == FEMU_JSON_OK) {
    const femu_auth_tenant_seed_t *seeds = NULL;
    size_t seed_cnt = 0U;
    char err_buf[256];
    err_buf[0] = '\0';
    CHECK(!femu_auth_parse_tenant_seeds(&tenants_val, &e.svc.profile, &e.arena, &e.arena,
                                        &seeds, &seed_cnt, err_buf, sizeof(err_buf)));
  }

  /* auth_req_has_tenant_selector via named session + unknown API key. */
  femu_session_registry_t *reg = femu_sessions_create("demo-proj", false);
  if (reg != NULL) {
    e.svc.profile.auth_sessions = reg;
    femu_session_request_t sreq;
    memset(&sreq, 0, sizeof(sreq));
    sreq.has_project = true;
    sreq.project = femu_slice_from_cstr("other-proj");
    char smsg[256];
    smsg[0] = '\0';
    (void)femu_sessions_add(reg, &sreq, smsg, sizeof(smsg));
    memset(&req, 0, sizeof(req));
    req.method = femu_slice_from_cstr("POST");
    req.path_raw = femu_slice_from_cstr("/identitytoolkit.googleapis.com/v1/accounts:lookup");
    req.query_raw = femu_slice_from_cstr("key=unknown-key");
    req.headers[0].name = femu_slice_from_cstr("content-type");
    req.headers[0].value = femu_slice_from_cstr("application/json");
    req.header_count = 1U;
    req.body = femu_slice_from_cstr("{\"tenantId\":\"t1\"}");
    extra_cnt = 0U;
    status = 0U;
    (void)femu_services_dispatch_http1(&e.svc, &req, e.svc.project_id, now, &e.arena,
                                       &status, &reason, &ct, extra, &extra_cnt, &body);
    (void)femu_session_scope_remove(&e.svc, reg, femu_slice_from_cstr("other-proj"));
    e.svc.profile.auth_sessions = NULL;
    femu_sessions_destroy(reg);
  }

  fn100_svc_env_close(&e);
}

static void fn100_svc_test_firestore_paths(void) {
  fn100_svc_env_t e;
  fn100_svc_env_open(&e, FEMU_PROFILE_EMULATOR);
  femu_i128_t now = femu_i128_from_sec_nanos(1735689600LL, 0U);

  /* fsa_bulk_delete_documents via femu_fs_admin_http1. */
  uint16_t status = 0U;
  femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
  bool mutated = false;
  CHECK(femu_fs_admin_http1(&e.svc,
                            femu_slice_from_cstr("POST"),
                            femu_slice_from_cstr("/v1/projects/demo-proj/databases/(default):bulkDeleteDocuments"),
                            femu_slice_from_cstr(""),
                            femu_slice_from_cstr("{\"collectionIds\":[\"items\"]}"),
                            femu_slice_from_cstr("Bearer owner"),
                            now, &e.arena, &status, &body, &mutated));

  /* fs_managed_retarget_value via femu_fs_managed_stage_import (reference + array + map). */
  femu_value_t ref_val;
  memset(&ref_val, 0, sizeof(ref_val));
  ref_val.kind = FEMU_VAL_REFERENCE;
  ref_val.u.slice_val = femu_slice_from_cstr("projects/src-proj/databases/(default)/documents/items/1");
  femu_value_t arr_val;
  memset(&arr_val, 0, sizeof(arr_val));
  arr_val.kind = FEMU_VAL_ARRAY;
  arr_val.u.array_val.items = &ref_val;
  arr_val.u.array_val.count = 1U;
  femu_map_entry_t inner_ent = {femu_slice_from_cstr("r"), &arr_val};
  femu_value_t map_val;
  memset(&map_val, 0, sizeof(map_val));
  map_val.kind = FEMU_VAL_MAP;
  map_val.u.map_val.entries = &inner_ent;
  map_val.u.map_val.count = 1U;
  femu_slice_t src_p = femu_slice_from_cstr("src-proj");
  femu_slice_t def_db = femu_slice_from_cstr("(default)");
  femu_slice_t rel = femu_slice_from_cstr("items/doc1");
  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  femu_i128_t commit_ns = {0, 0};
  femu_slice_t err_msg = femu_slice_from_bytes(NULL, 0U);
  femu_svc_err_t imp = femu_fs_managed_stage_import(&e.svc, e.svc.project_id, def_db,
                                                    &src_p, &def_db, &rel, &map_val, 1U,
                                                    now, &e.arena, &staged, &commit_ns, &err_msg);
  CHECK(imp == FEMU_SVC_OK);
  femu_btree_destroy(&staged);

  /* fs_composite_has_ambiguous_number via REST runQuery EQUAL on a map containing an integer
   * with Security Rules active (no Bearer owner). */
  const char *rules_src =
      "rules_version = '2';\n"
      "service cloud.firestore {\n"
      "  match /databases/{database}/documents {\n"
      "    match /items/{doc} { allow read: if resource.data.meta == {'n': 1}; }\n"
      "  }\n"
      "}\n";
  (void)femu_services_set_rules(&e.svc, femu_slice_from_cstr(rules_src), NULL, NULL);
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("POST");
  req.path_raw = femu_slice_from_cstr("/v1/projects/demo-proj/databases/(default)/documents:runQuery");
  req.headers[0].name = femu_slice_from_cstr("content-type");
  req.headers[0].value = femu_slice_from_cstr("application/json");
  req.header_count = 1U;
  req.body = femu_slice_from_cstr(
      "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}],"
      "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"m\"},\"op\":\"EQUAL\","
      "\"value\":{\"mapValue\":{\"fields\":{\"n\":{\"integerValue\":\"42\"}}}}}}}}");
  const char *reason = NULL;
  const char *ct = NULL;
  femu_http_header_t extra[8];
  size_t extra_cnt = 0U;
  CHECK(femu_services_dispatch_http1(&e.svc, &req, e.svc.project_id, now, &e.arena,
                                     &status, &reason, &ct, extra, &extra_cnt, &body));

  /* pb_parse_double_wrapper via gRPC RunQuery with findNearest.distanceThreshold. */
  uint8_t dbl_wrap[16];
  size_t dlen = 0U;
  fn100_svc_pb_tag(dbl_wrap, &dlen, 1U, 1U);
  double threshold = 0.5;
  memcpy(dbl_wrap + dlen, &threshold, 8U);
  dlen += 8U;
  uint8_t fn_msg[64];
  size_t fnlen = 0U;
  fn100_svc_pb_bytes(fn_msg, &fnlen, 6U, dbl_wrap, dlen);
  uint8_t sq_msg[128];
  size_t sqlen = 0U;
  fn100_svc_pb_bytes(sq_msg, &sqlen, 9U, fn_msg, fnlen);
  uint8_t rq_msg[256];
  size_t rqlen = 0U;
  fn100_svc_pb_str(rq_msg, &rqlen, 1U, "projects/demo-proj/databases/(default)/documents");
  fn100_svc_pb_bytes(rq_msg, &rqlen, 2U, sq_msg, sqlen);
  uint32_t gstatus = 0U;
  const char *gmsg = NULL;
  uint8_t *framed = NULL;
  size_t flen = 0U;
  mutated = false;
  (void)femu_services_dispatch_grpc_framed(&e.svc,
                                           femu_slice_from_cstr("/google.firestore.v1.Firestore/RunQuery"),
                                           femu_slice_from_cstr("Bearer owner"),
                                           femu_slice_from_bytes(rq_msg, rqlen),
                                           now, &e.arena, &gstatus, &gmsg, &framed, &flen, &mutated);
  free(framed);

  fn100_svc_env_close(&e);
}

/* Exercise femu_fs_webchannel_server.c: send_part via loopback WebChannel back-channel GET. */
static void fn100_svc_test_webchannel_send_part(void) {
  femu_server_t *srv = (femu_server_t *)calloc(1U, sizeof(*srv));
  CHECK(srv != NULL);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-wc-fn100";
  CHECK(femu_server_init(srv, &cfg));
  uint16_t port = srv->bound_firestore_port;
  CHECK(port != 0U);

  /* Step 1: Open WebChannel session (POST VER=8&RID=1). */
  int fd1 = femu_test_connect_loopback(port);
  CHECK(fd1 >= 0);
  const char *body1 = "count=0";
  char req1[1024];
  int n1 = snprintf(
      req1, sizeof(req1),
      "POST /google.firestore.v1.Firestore/Listen/channel?database=projects%%2Fdemo-wc-fn100%%2Fdatabases%%2F(default)"
      "&VER=8&RID=1&CVER=22&X-HTTP-Session-Id=gsessionid HTTP/1.1\r\n"
      "Host: 127.0.0.1:%u\r\nContent-Type: application/x-www-form-urlencoded\r\n"
      "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
      (unsigned)port, strlen(body1), body1);
  CHECK(n1 > 0);
  femu_test_send_all(srv, fd1, req1, (size_t)n1);
  char resp1[4096];
  size_t got1 = 0U;
  for (int i = 0; i < 60 && got1 + 1U < sizeof(resp1); i++) {
    (void)femu_server_step(srv, 5);
    ssize_t r = recv(fd1, resp1 + got1, sizeof(resp1) - 1U - got1, MSG_DONTWAIT);
    if (r > 0) got1 += (size_t)r;
    else if (r == 0) break;
  }
  resp1[got1] = '\0';
  close(fd1);

  /* Extract SID from response body (format: [[0,["c","<SID>",...]]]). */
  char sid[128] = {0};
  const char *cpos = strstr(resp1, "[\"c\",\"");
  if (cpos != NULL) {
    cpos += 6;
    size_t k = 0U;
    while (cpos[k] != '\0' && cpos[k] != '"' && k + 1U < sizeof(sid)) {
      sid[k] = cpos[k];
      k++;
    }
    sid[k] = '\0';
  }
  if (sid[0] != '\0') {
    int fd2 = femu_test_connect_loopback(port);
    if (fd2 >= 0) {
      char req2[1024];
      int n2 = snprintf(
          req2, sizeof(req2),
          "GET /google.firestore.v1.Firestore/Listen/channel?database=projects%%2Fdemo-wc-fn100%%2Fdatabases%%2F(default)"
          "&VER=8&RID=rpc&SID=%s&CI=0&AID=0&TYPE=xmlhttp HTTP/1.1\r\n"
          "Host: 127.0.0.1:%u\r\nConnection: keep-alive\r\n\r\n",
          sid, (unsigned)port);
      if (n2 > 0) femu_test_send_all(srv, fd2, req2, (size_t)n2);
      for (int i = 0; i < 30; i++) (void)femu_server_step(srv, 5);
      close(fd2);
    }
  }
  femu_server_destroy(srv);
  free(srv);
}

static FEMU_TEST_NOINLINE void test_cov_fn100_services_integration(void) {
  fn100_svc_test_storage_suite_buckets();
  fn100_svc_test_storage_restore_and_spill();
  fn100_svc_test_auth_and_config();
  fn100_svc_test_firestore_paths();
  fn100_svc_test_webchannel_send_part();
}
