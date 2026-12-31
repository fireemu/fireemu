#include "femu_triage_rules.h"
#include "femu_diagnostic.h"
#include "femu_auth_custom_attributes.h"
#include "femu_auth_account_fields.h"
#include "femu_auth_activity.h"
#include "femu_auth_account_bytes.h"
#include "femu_auth_account_view.h"
#include "femu_auth_view.h"
#include "femu_auth_refresh_rules.h"
#include "femu_auth_oidc_policy.h"
#include "femu_auth_js_rules.h"
#include "femu_auth_hook_rules.h"
#include "femu_auth_blocking.h"
#include "femu_auth_claim_rules.h"
#include "femu_auth_claim_bytes.h"
#include "femu_auth_custom_rules.h"
#include "femu_auth_owner_rules.h"
#include "femu_auth_owner_index.h"
#include "femu_auth_email_owners.h"
#include "femu_auth_account_batch.h"
#include "femu_auth_import_fields.h"
#include "femu_auth_import_factors.h"
#include "femu_auth_artifact_rules.h"
#include "femu_auth_action_rules.h"
#include "femu_auth_code_limits.h"
#include "femu_clock_age.h"
#include "femu_auth_admin_batch.h"
#include "femu_auth_query_rules.h"
#include "femu_auth_session_cookie.h"
#include "femu_auth_signin_route.h"
#include "femu_auth_uri_host.h"
#include "femu_auth_pending_rules.h"
#include "femu_auth_factor_rules.h"
#include "femu_auth_instant.h"
#include "femu_auth_session_retention.h"
#include "femu_auth_mfa_start.h"
#include "femu_auth_mfa_finish.h"
#include "femu_auth_mfa_requests.h"
#include "femu_auth_redemption.h"
#include "femu_auth_redemption_scan.h"
#include "femu_auth_sms_rules.h"
#include "femu_auth_key_rules.h"
#include "femu_auth_caller_rules.h"
#include "femu_auth_key_scan.h"
#include "femu_auth_dispatch_rules.h"
#include "femu_auth_route_match.h"
#include "femu_auth_refusal_bytes.h"
#include "femu_auth_session_age.h"
#include "femu_auth_lookup_budget.h"
#include "femu_auth_outbound_uri.h"
#include "femu_auth_import_scan.h"
#include "femu_auth_update_values.h"
#include "femu_auth_widget_escape.h"
#include "femu_auth_widget_query.h"
#include "femu_appcheck_text_out.h"
#include "femu_logging_emulator.h"
#include "femu_google_json.h"
#include <stdarg.h>
#include "femu_auth_internal.h"
#include "femu_auth_constant_replies.h"
#include "femu_auth_key_replies.h"
#include "femu_auth_value_scan.h"
#include "femu_auth_field_scan.h"
#include "femu_auth_byte_scan.h"
#include "femu_auth_text_out.h"
#include "femu_auth_labels.h"
#include "femu_auth_time_scan.h"
#include "femu_auth_shape_scan.h"
#include "femu_auth_lookup_set.h"
#include "femu_auth_route_scan.h"
#include "femu_auth_artifact_defaults.h"
#include "femu_auth_artifact_diagnostic.h"
#include "femu_auth_accounts_document.h"
#include "femu_auth_factor_year.h"
#include "femu_auth_artifact_providers.h"
#include "femu_auth_stored_json.h"
#include "femu_json_attributes.h"
#include "femu_auth_artifact_import.h"
#include "femu_auth_batch_sanity.h"
#include "femu_auth_email_case.h"
#include "femu_auth_api_key_policy.h"
#include "femu_auth_mfa_batch.h"
#include "femu_auth_mfa_import_display.h"
#include "femu_auth_query.h"
#include "femu_auth_quota_rules.h"
#include "femu_auth_quota_window.h"
#include "femu_oidc_refresh_budget.h"
#include "femu_pwhash.h"
#include "femu_session_scope.h"
#include "femu_auth_scan.h"
#include "femu_dec2flt.h"
#include "femu_storage_form.h"

#include <math.h>
#include <time.h>

#include "femu_world_clone_rules.h"

/* --- Auth Store Key Builders (Collision-Free Namespace Prefixes) --- */

femu_slice_t auth_uid_key(femu_arena_t *arena, femu_slice_t uid) {
  static const uint8_t prefix[] = "uid/";
  size_t length = femu_auth_record_size(sizeof(prefix) - 1U, uid.len, 0U, SIZE_MAX);
  if (length == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, length);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  femu_auth_key_text(prefix, sizeof(prefix) - 1U, uid.ptr, uid.len, buf, length);
  return femu_slice_from_bytes(buf, length);
}

/* The Rust store uses str::to_lowercase() for both the index and the saved email, in every profile. */
femu_slice_t auth_email_key(femu_arena_t *arena, femu_slice_t email) {
  size_t ascii = femu_auth_email_ascii_end(email.ptr, email.len);
  size_t capacity = femu_auth_email_capacity(email.len, ascii == email.len, SIZE_MAX);
  if (capacity == 0U) return (femu_slice_t){0};
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, capacity);
  if (buf == NULL) return (femu_slice_t){0};
  memcpy(buf, "email/", 6U);
  if (ascii == email.len) {
    if (email.len > 0U) femu_auth_email_ascii_copy(email.ptr, email.len, buf + 6U);
    return femu_slice_from_bytes(buf, capacity);
  }
  femu_email_cursor_t cursor = {.input = email};
  size_t used = 6U;
  for (;;) {
    uint32_t byte = femu_email_next(&cursor);
    uint32_t step = femu_auth_email_capacity_step(byte, used, capacity);
    if (step == 1U) return femu_slice_from_bytes(buf, used);
    if (step != 0U) return (femu_slice_t){0};
    buf[used++] = (uint8_t)byte;
  }
}

femu_slice_t auth_phone_key(femu_arena_t *arena, femu_slice_t phone) {
  static const uint8_t prefix[] = "phone/";
  size_t length = femu_auth_record_size(sizeof(prefix) - 1U, phone.len, 0U, SIZE_MAX);
  if (length == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, length);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  femu_auth_key_text(prefix, sizeof(prefix) - 1U, phone.ptr, phone.len, buf, length);
  return femu_slice_from_bytes(buf, length);
}

static femu_slice_t auth_idp_key(femu_arena_t *arena, femu_slice_t provider_id, femu_slice_t raw_id) {
  femu_slice_t ep, er;
  if (!femu_svc_percent_encode(provider_id, arena, &ep) ||
      !femu_svc_percent_encode(raw_id, arena, &er)) {
    return femu_slice_from_bytes(NULL, 0U);
  }
  size_t capacity = femu_auth_record_size(8U, ep.len, er.len, SIZE_MAX);
  if (capacity == 0U) return femu_slice_from_bytes(NULL, 0U);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "idp/");
  (void)femu_sbuf_put(&b, ep.ptr, ep.len);
  (void)femu_sbuf_put_byte(&b, '/');
  (void)femu_sbuf_put(&b, er.ptr, er.len);
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return femu_slice_from_bytes(NULL, 0U);
  return out;
}

static femu_slice_t auth_oob_key(femu_arena_t *arena, femu_slice_t code) {
  static const uint8_t prefix[] = "oob/";
  size_t length = femu_auth_record_size(sizeof(prefix) - 1U, code.len, 0U, SIZE_MAX);
  if (length == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, length);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  femu_auth_key_text(prefix, sizeof(prefix) - 1U, code.ptr, code.len, buf, length);
  return femu_slice_from_bytes(buf, length);
}

static femu_slice_t auth_vcode_key(femu_arena_t *arena, femu_slice_t sinfo) {
  static const uint8_t prefix[] = "vcode/";
  size_t length = femu_auth_record_size(sizeof(prefix) - 1U, sinfo.len, 0U, SIZE_MAX);
  if (length == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, length);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  femu_auth_key_text(prefix, sizeof(prefix) - 1U, sinfo.ptr, sinfo.len, buf, length);
  return femu_slice_from_bytes(buf, length);
}

/* Identity Toolkit's error of `status` (`api_error.rs`, `identity_invalid`): the message twice, once in a fixed
 * global/invalid detail, and no canonical `status`. */
static bool auth_reply_identity_text(femu_arena_t *arena,
                                     uint16_t status,
                                     const char *reason,
                                     femu_slice_t text,
                                     size_t formatted_capacity,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  femu_sbuf_t b;
  /* A complete service-specific envelope uses the same allocation and OOM path as the original piecewise writer. */
  femu_sbuf_init(&b, arena, formatted_capacity == 0U ? 192U : formatted_capacity);
  if (formatted_capacity != 0U) {
    (void)femu_sbuf_put(&b, text.ptr, text.len);
  } else {
    char head[48];
    (void)snprintf(head, sizeof(head), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
    (void)femu_sbuf_puts(&b, head);
    (void)femu_sbuf_put_json_str(&b, text);
    (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":");
    (void)femu_sbuf_put_json_str(&b, text);
    (void)femu_sbuf_puts(&b, ",\"domain\":\"global\",\"reason\":\"invalid\"}]}}");
  }
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  *out_status = status;
  *out_reason = reason;
  *out_content_type = "application/json";
  return true;
}

static bool auth_signup_quota_commit(femu_services_t *svc, femu_i128_t fallback_now, femu_arena_t *arena);

bool auth_reply_identity_error(femu_arena_t *arena,
                               uint16_t status,
                               const char *reason,
                               const char *message,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  return auth_reply_identity_text(arena, status, reason, femu_slice_from_cstr(message), 0U, out_status, out_reason,
                                  out_content_type, out_body);
}

/* Identity Toolkit's `BadRequestError`: every 400 this API answers has this shape. */
bool auth_reply_invalid(femu_arena_t *arena,
                        const char *message,
                        uint16_t *out_status,
                        const char **out_reason,
                        const char **out_content_type,
                        femu_slice_t *out_body) {
  return auth_reply_identity_error(arena, 400U, "Bad Request", message, out_status, out_reason, out_content_type,
                                   out_body);
}

/* An action link as `GET .../oobCodes` answers it. In a test world a link made before the clone names the parent's Auth
 * endpoint: it is answered with the world's own, both as it stands and percent-encoded inside a mobile app's link. The
 * stored link does not change, so a clone writes nothing. */
static femu_slice_t auth_world_link(const femu_services_t *svc, femu_slice_t link, femu_arena_t *arena) {
  if (svc->auth_link_host[0] == '\0') return link;
  static const char kPlain[] = "http://";
  static const char kWrapped[] = "/__/auth/links?link=http%3A%2F%2F";
  size_t at = sizeof(kPlain) - 1U;
  bool wrapped = false;
  if (!femu_svc_prefix(link.ptr, link.len, (const uint8_t *)kPlain, at)) {
    const size_t mark = sizeof(kWrapped) - 1U;
    at = 0U;
    for (size_t i = 0U; i + mark <= link.len && !wrapped; i++) {
      wrapped = memcmp(link.ptr + i, kWrapped, mark) == 0;
      if (wrapped) at = i + mark;
    }
    if (!wrapped) return link;
  }
  femu_slice_t rest = femu_slice_from_bytes(link.ptr + at, link.len - at);
  size_t end;
  if (wrapped) {
    /* The host's own escapes (`%3A`, `%5B`) come before the first encoded slash, which begins the path. */
    end = 0U;
    while (end + 3U <= rest.len && memcmp(rest.ptr + end, "%2F", 3U) != 0) end++;
    if (end + 3U > rest.len) return link;
  } else if (!femu_world_link_host(rest.ptr, rest.len, 0U, '/', &end)) {
    return link;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, link.len + 64U);
  (void)femu_sbuf_put(&b, link.ptr, at);
  for (const char *h = svc->auth_link_host; *h != '\0'; h++) {
    if (wrapped && *h == ':') (void)femu_sbuf_puts(&b, "%3A");
    else (void)femu_sbuf_put_byte(&b, (uint8_t)*h);
  }
  (void)femu_sbuf_put(&b, rest.ptr + end, rest.len - end);
  femu_slice_t out;
  return femu_sbuf_finish_arena(&b, &out) ? out : femu_slice_from_cstr("");
}

static void auth_hash_password_hex(const femu_services_t *svc, femu_slice_t pw, char out_hex[65]) {
  uint8_t mac[32];
  femu_hmac_sha256(svc->password_secret, pw, mac);
  femu_appcheck_hex(mac, sizeof(mac), (uint8_t *)out_hex, 65U);
}


/* --- User Account Model & Serializer --- */

/* `auth_idp_info_t`, `auth_user_rec_t` and `AUTH_OUT` are in `femu_auth_internal.h`. */

/* Second factors (`store.rs`, `mfa.rs`): a phone code's life, a pending sign-in's life, and how many of each an
 * account may hold. */
#define FEMU_AUTH_SMS_CODE_TTL_SECONDS 600LL
#define FEMU_AUTH_PENDING_SIGN_IN_TTL_SECONDS 3600LL
#define FEMU_AUTH_MAX_PENDING_PER_USER 32U
#define FEMU_AUTH_MAX_FACTORS_PER_USER 5U
#define FEMU_AUTH_MAX_TOTP_FACTORS_PER_USER 1U
#define FEMU_AUTH_TOTP_SESSION_TTL_SECONDS 900LL
#define FEMU_AUTH_TOTP_SECRET_BYTES 20U

/* Claim names reserved by OIDC and Firebase (`claims.rs`, `RESERVED_CLAIM_NAMES`). */
static const char kAuthReservedClaims[] =
    "acr\0" "amr\0" "at_hash\0" "aud\0" "auth_time\0" "azp\0" "c_hash\0" "cnf\0"
    "exp\0" "firebase\0" "iat\0" "iss\0" "jti\0" "nbf\0" "nonce\0" "sub\0";

/* Claim names a blocking function may not set. */
static const char kAuthBlockingReservedClaims[] =
    "acr\0" "amr\0" "at_hash\0" "aud\0" "auth_time\0" "azp\0" "cnf\0" "c_hash\0" "exp\0" "iat\0" "iss\0" "jti\0"
    "nbf\0" "nonce\0" "firebase\0";



/* One line of text on stdout and in the log: `message` ends with the line feed, which the log keeps. Whatever the quoted
 * values hold, they reach both whole, and none of them starts a line of its own. */
static void auth_log_notice(femu_services_t *svc, const char *fmt, ...) __attribute__((format(FEMU_PRINTF_FMT, 2, 3)));
static void auth_log_notice(femu_services_t *svc, const char *fmt, ...) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 1024U)) return;
  va_list args;
  va_start(args, fmt);
  femu_slice_t message = femu_format(&arena, false, fmt, args);
  va_end(args);
  if (message.len != 0U) {
    size_t line = message.len - (size_t)(message.ptr[message.len - 1U] == '\n');
    fputs("  auth: ", stdout);
    femu_diagnostic_bytes(stdout, (const char *)message.ptr, line);
    fputc('\n', stdout);
    if (svc->logging && svc->auth_now_fn) {
      int64_t ms = (int64_t)(femu_i128_to_native(svc->auth_now_fn(svc->auth_now_ctx)) / 1000000);
      femu_log_publish(svc->logging, &(femu_log_input_t){"info", message, ms, "auth", NULL, false, NULL});
    }
  }
  femu_arena_destroy(&arena);
}


static bool auth_decode_last_refresh_at(femu_slice_t text, auth_user_rec_t *u) {
  femu_i128_t at;
  if (femu_parse_rfc3339(text, &at, NULL) != FEMU_CLOCK_OK) return false;
  femu_timestamp_t ts = femu_services_i128_to_ts(at);
  u->has_last_refresh_at = true;
  u->last_refresh_at_ms = femu_auth_millis_at(ts.seconds, ts.nanos);
  u->last_refresh_sub_ms_ns = ts.nanos % 1000000U;
  return true;
}

/* Millisecond RFC 3339. The protobuf timestamp form omits the fractional part at exact seconds. */
static size_t auth_format_millis_rfc3339(int64_t ms, bool omit_zero_fraction, char out[FEMU_RFC3339_MAX_BYTES + 8U]) {
  int64_t sec = auth_millis_whole_second(ms);
  uint32_t fraction = femu_auth_millis_remainder(ms);
  char whole[FEMU_RFC3339_MAX_BYTES];
  size_t wl = 0U;
  if (femu_format_rfc3339(femu_i128_from_sec_nanos(sec, 0U), false, whole, &wl) != FEMU_CLOCK_OK) return 0U;
  size_t length = femu_auth_display_time_size(wl, FEMU_RFC3339_MAX_BYTES + 8U, omit_zero_fraction, fraction);
  if (length == 0U || wl >= sizeof(whole) || whole[wl - 1U] != 'Z') return 0U;
  if (length == wl) {
    memcpy(out, whole, wl + 1U);
  } else {
    memcpy(out, whole, wl - 1U);
    femu_auth_millis_tail((uint8_t *)out + wl - 1U, fraction);
  }
  return length;
}

static size_t auth_format_artifact_refresh(const auth_user_rec_t *u, char text[FEMU_RFC3339_MAX_BYTES]) {
  uint32_t nanos = femu_auth_refresh_nanos(u->last_refresh_at_ms, u->last_refresh_sub_ms_ns);
  femu_i128_t at = femu_i128_from_sec_nanos(auth_millis_whole_second(u->last_refresh_at_ms), nanos);
  size_t len = 0U;
  return femu_format_rfc3339(at, false, text, &len) == FEMU_CLOCK_OK ? len : 0U;
}

/* Each event updates only these disjoint fields of the selected account. */
#define AUTH_CREATED_FIELDS(u) &(u)->has_created_at, &(u)->created_at_ms, &(u)->has_valid_since, &(u)->valid_since_sec
#define AUTH_PASSWORD_FIELDS(u) &(u)->has_password_updated_at, &(u)->password_updated_at_ms, &(u)->has_valid_since, &(u)->valid_since_sec, \
                                &(u)->has_emulator_valid_since, &(u)->emulator_valid_since_sec
#define AUTH_REFRESH_FIELDS(u) &(u)->has_last_refresh_at, &(u)->last_refresh_at_ms, &(u)->last_refresh_sub_ms_ns
#define AUTH_LOGIN_FIELDS(u) &(u)->has_last_login_at, &(u)->last_login_at_ms, AUTH_REFRESH_FIELDS(u)

static femu_slice_t auth_provider_display_member(const femu_json_val_t *member, bool *set_empty) {
  femu_slice_t value = {0};
  if (member != NULL && member->kind == FEMU_JSON_STRING) {
    value = member->u.str_val;
    *set_empty = value.len == 0U;
  } else {
    *set_empty = false;
  }
  return value;
}

static void auth_read_provider_display(auth_idp_info_t *dst, const femu_json_val_t *object) {
  dst->display_name = auth_provider_display_member(femu_json_object_get(object, femu_slice_from_cstr("displayName")), &dst->display_name_empty);
  dst->photo_url = auth_provider_display_member(femu_json_object_get(object, femu_slice_from_cstr("photoUrl")), &dst->photo_url_empty);
}

void parse_stored_user(const femu_json_val_t *ju, auth_user_rec_t *out) {
  memset(out, 0, sizeof(*out));
  if (ju == NULL || ju->kind != FEMU_JSON_OBJECT) return;
  const femu_json_val_t *v;
  v = femu_json_object_get(ju, femu_slice_from_cstr("localId"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->uid = v->u.str_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("email"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->email = v->u.str_val;
  out->completed_totp_session = auth_json_str_member(ju, "completedTotpSession");
  const femu_json_val_t *created_link = femu_json_object_get(ju, femu_slice_from_cstr("emailLinkCreated"));
  out->email_link_created = created_link && created_link->kind == FEMU_JSON_BOOL && created_link->u.bool_val;
  out->initial_email = auth_json_str_member(ju, "initialEmail");
  const femu_json_val_t *link = femu_json_object_get(ju, femu_slice_from_cstr("emailLinkSignin"));
  out->email_link_signin = link != NULL && link->kind == FEMU_JSON_BOOL && link->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("emailVerified"));
  if (v != NULL && v->kind == FEMU_JSON_BOOL) out->email_verified = v->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("emailVerifiedRecorded"));
  if (v != NULL && v->kind == FEMU_JSON_BOOL) out->email_verified_recorded = v->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("phoneNumber"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->phone_number = v->u.str_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("displayName"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->display_name = v->u.str_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("photoUrl"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->photo_url = v->u.str_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("displayNameEmpty"));
  out->display_name_empty = femu_auth_stored_empty(v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val, out->display_name.len);
  v = femu_json_object_get(ju, femu_slice_from_cstr("photoUrlEmpty"));
  out->photo_url_empty = femu_auth_stored_empty(v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val, out->photo_url.len);
  v = femu_json_object_get(ju, femu_slice_from_cstr("passwordHash"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->password_hash = v->u.str_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("disabled"));
  if (v != NULL && v->kind == FEMU_JSON_BOOL) out->disabled = v->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("tokenVersion"));
  if (v != NULL && v->kind == FEMU_JSON_INT64) out->token_version = femu_auth_positive_version(v->u.int64_val, 0U);
  v = femu_json_object_get(ju, femu_slice_from_cstr("refreshEpoch"));
  out->refresh_epoch = femu_auth_positive_version(v != NULL && v->kind == FEMU_JSON_INT64 ? v->u.int64_val : 0, out->token_version);
  v = femu_json_object_get(ju, femu_slice_from_cstr("emulatorValidSince"));
  if (v != NULL && v->kind == FEMU_JSON_INT64) {
    out->has_emulator_valid_since = true;
    out->emulator_valid_since_sec = v->u.int64_val;
  }
  v = femu_json_object_get(ju, femu_slice_from_cstr("customClaims"));
  if (v != NULL && v->kind == FEMU_JSON_OBJECT) out->custom_claims = v;
  v = femu_json_object_get(ju, femu_slice_from_cstr("customAttributesText"));
  if (v != NULL && v->kind == FEMU_JSON_STRING && out->custom_claims != NULL) {
    out->custom_attributes_text = v->u.str_val.ptr != NULL ? v->u.str_val : femu_slice_from_cstr("");
  }
  v = femu_json_object_get(ju, femu_slice_from_cstr("createdAt"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) {
    out->has_created_at = femu_svc_decimal_i64(v->u.str_val.ptr, 0U, v->u.str_val.len, &out->created_at_ms);
  }
  v = femu_json_object_get(ju, femu_slice_from_cstr("lastLoginAt"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) {
    out->has_last_login_at = femu_svc_decimal_i64(v->u.str_val.ptr, 0U, v->u.str_val.len, &out->last_login_at_ms);
  }
  v = femu_json_object_get(ju, femu_slice_from_cstr("lastRefreshAt"));
  if (v != NULL) {
    if (v->kind == FEMU_JSON_INT64) {
      /* An offset can place the instant outside the UTC formatting range. Preserve its milliseconds. */
      out->has_last_refresh_at = true;
      out->last_refresh_at_ms = v->u.int64_val;
    } else if (v->kind == FEMU_JSON_STRING) {
      auth_decode_last_refresh_at(v->u.str_val, out);
    }
  }
  v = femu_json_object_get(ju, femu_slice_from_cstr("passwordUpdatedAt"));
  if (v != NULL && v->kind == FEMU_JSON_INT64) {
    out->has_password_updated_at = true;
    out->password_updated_at_ms = v->u.int64_val;
  }
  v = femu_json_object_get(ju, femu_slice_from_cstr("validSince"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) {
    out->has_valid_since = femu_svc_decimal_i64(v->u.str_val.ptr, 0U, v->u.str_val.len, &out->valid_since_sec);
  }
  v = femu_json_object_get(ju, femu_slice_from_cstr("customAuth"));
  if (v != NULL && v->kind == FEMU_JSON_BOOL) out->custom_auth = v->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("federatedCreated"));
  if (v != NULL && v->kind == FEMU_JSON_BOOL) out->federated_created = v->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("adminCreated"));
  if (v != NULL && v->kind == FEMU_JSON_BOOL) out->admin_created = v->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("tokensRevoked"));
  if (v != NULL && v->kind == FEMU_JSON_BOOL) out->tokens_revoked = v->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("mfaFactors"));
  if (v != NULL && v->kind == FEMU_JSON_ARRAY && v->u.array_val.count > 0U) out->mfa_factors = v;
  v = femu_json_object_get(ju, femu_slice_from_cstr("mfaPending"));
  if (v != NULL && v->kind == FEMU_JSON_ARRAY && v->u.array_val.count > 0U) out->mfa_pending = v;
  v = femu_json_object_get(ju, femu_slice_from_cstr("mfaTotpEnroll"));
  if (v != NULL && v->kind == FEMU_JSON_ARRAY && v->u.array_val.count > 0U) out->mfa_totp_enroll = v;

  v = femu_json_object_get(ju, femu_slice_from_cstr("providerUserInfo"));
  if (v != NULL && v->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0U; i < v->u.array_val.count && out->provider_count < FEMU_AUTH_MAX_PROVIDERS; i++) {
      const femu_json_val_t *pi = &v->u.array_val.items[i];
      if (pi->kind != FEMU_JSON_OBJECT) continue;
      const femu_json_val_t *jp = femu_json_object_get(pi, femu_slice_from_cstr("providerId"));
      const femu_json_val_t *jr = femu_json_object_get(pi, femu_slice_from_cstr("rawId"));
      if (!femu_auth_provider_slot(out->provider_count, FEMU_AUTH_MAX_PROVIDERS, jp != NULL && jp->kind == FEMU_JSON_STRING,
                                   jr != NULL && jr->kind == FEMU_JSON_STRING)) continue;
      auth_idp_info_t *dst = &out->providers[out->provider_count++];
      dst->provider_id = jp->u.str_val;
      dst->raw_id = jr->u.str_val;
      const femu_json_val_t *je = femu_json_object_get(pi, femu_slice_from_cstr("email"));
      if (je != NULL && je->kind == FEMU_JSON_STRING) dst->email = je->u.str_val;
      auth_read_provider_display(dst, pi);
    }
  }
}

/* A profile member: its value, or the empty string it was set to (`user_json`: `Some("")` is written, `None` is
 * not). */
static void auth_put_profile_str(femu_sbuf_t *b, const char *comma_and_name, femu_slice_t value, bool set_empty) {
  if (!femu_auth_profile_field(value.len, set_empty)) return;
  (void)femu_sbuf_puts(b, comma_and_name);
  (void)femu_sbuf_put_json_str(b, value);
}

bool serialize_stored_user(const auth_user_rec_t *u, femu_arena_t *arena, femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 384U);
  (void)femu_sbuf_puts(&b, "{\"localId\":");
  (void)femu_sbuf_put_json_str(&b, u->uid);
  (void)femu_sbuf_puts(&b, ",\"email\":");
  (void)femu_sbuf_put_json_str(&b, u->email);
  if (u->email_link_signin) (void)femu_sbuf_puts(&b, ",\"emailLinkSignin\":true");
  if (u->email_link_created) (void)femu_sbuf_puts(&b, ",\"emailLinkCreated\":true");
  if (u->completed_totp_session.len) {
    (void)femu_sbuf_puts(&b, ",\"completedTotpSession\":");
    (void)femu_sbuf_put_json_str(&b, u->completed_totp_session);
  }
  if (u->initial_email.len) {
    (void)femu_sbuf_puts(&b, ",\"initialEmail\":");
    (void)femu_sbuf_put_json_str(&b, u->initial_email);
  }
  (void)femu_sbuf_puts(&b, u->email_verified ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
  if (u->email_verified_recorded) (void)femu_sbuf_puts(&b, ",\"emailVerifiedRecorded\":true");
  if (u->phone_number.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"phoneNumber\":");
    (void)femu_sbuf_put_json_str(&b, u->phone_number);
  }
  (void)femu_sbuf_puts(&b, ",\"displayName\":");
  (void)femu_sbuf_put_json_str(&b, u->display_name);
  if (u->photo_url.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"photoUrl\":");
    (void)femu_sbuf_put_json_str(&b, u->photo_url);
  }
  if (femu_auth_stored_empty(u->display_name_empty, u->display_name.len)) (void)femu_sbuf_puts(&b, ",\"displayNameEmpty\":true");
  if (femu_auth_stored_empty(u->photo_url_empty, u->photo_url.len)) (void)femu_sbuf_puts(&b, ",\"photoUrlEmpty\":true");
  (void)femu_sbuf_puts(&b, ",\"passwordHash\":");
  (void)femu_sbuf_put_json_str(&b, u->password_hash);
  if (u->disabled) {
    (void)femu_sbuf_puts(&b, ",\"disabled\":true");
  }
  if (u->token_version > 0ULL) {
    char tvbuf[48];
    int tvn = snprintf(tvbuf, sizeof(tvbuf), ",\"tokenVersion\":%" PRIu64, u->token_version);
    (void)femu_sbuf_put(&b, tvbuf, (size_t)tvn);
  }
  if (femu_auth_refresh_epoch(u->refresh_epoch, u->token_version) > 0ULL) {
    char rebuf[48];
    int ren = snprintf(rebuf, sizeof(rebuf), ",\"refreshEpoch\":%" PRIu64, femu_auth_refresh_epoch(u->refresh_epoch, u->token_version));
    (void)femu_sbuf_put(&b, rebuf, (size_t)ren);
  }
  if (u->has_emulator_valid_since) {
    char evbuf[48];
    int evn = snprintf(evbuf, sizeof(evbuf), ",\"emulatorValidSince\":%" PRId64, u->emulator_valid_since_sec);
    (void)femu_sbuf_put(&b, evbuf, (size_t)evn);
  }
  if (u->has_created_at) {
    char tb[48];
    int tn = snprintf(tb, sizeof(tb), ",\"createdAt\":\"%" PRId64 "\"", u->created_at_ms);
    (void)femu_sbuf_put(&b, tb, (size_t)tn);
  }
  if (u->has_last_login_at) {
    char tb[48];
    int tn = snprintf(tb, sizeof(tb), ",\"lastLoginAt\":\"%" PRId64 "\"", u->last_login_at_ms);
    (void)femu_sbuf_put(&b, tb, (size_t)tn);
  }
  if (u->has_last_refresh_at) {
    char rfc[FEMU_RFC3339_MAX_BYTES + 8U];
    size_t rl = u->last_refresh_sub_ms_ns != 0U ? auth_format_artifact_refresh(u, rfc)
                                                : auth_format_millis_rfc3339(u->last_refresh_at_ms, false, rfc);
    if (rl > 0U) {
      (void)femu_sbuf_puts(&b, ",\"lastRefreshAt\":\"");
      (void)femu_sbuf_put(&b, rfc, rl);
      (void)femu_sbuf_put_byte(&b, '"');
    } else {
      char millis[48];
      int n = snprintf(millis, sizeof(millis), ",\"lastRefreshAt\":%" PRId64, u->last_refresh_at_ms);
      (void)femu_sbuf_put(&b, millis, (size_t)n);
    }
  }
  if (u->has_password_updated_at) {
    char tb[56];
    int tn = snprintf(tb, sizeof(tb), ",\"passwordUpdatedAt\":%" PRId64, u->password_updated_at_ms);
    (void)femu_sbuf_put(&b, tb, (size_t)tn);
  }
  if (u->has_valid_since) {
    char tb[48];
    int tn = snprintf(tb, sizeof(tb), ",\"validSince\":\"%" PRId64 "\"", u->valid_since_sec);
    (void)femu_sbuf_put(&b, tb, (size_t)tn);
  }
  if (u->custom_auth) (void)femu_sbuf_puts(&b, ",\"customAuth\":true");
  if (u->federated_created) (void)femu_sbuf_puts(&b, ",\"federatedCreated\":true");
  if (u->admin_created) (void)femu_sbuf_puts(&b, ",\"adminCreated\":true");
  if (u->tokens_revoked) (void)femu_sbuf_puts(&b, ",\"tokensRevoked\":true");
  uint32_t mfa_factors_source = femu_auth_factor_source(u->mfa_factors_json.ptr != NULL, u->mfa_factors_json.len, u->mfa_factors != NULL);
  if (mfa_factors_source == 1U) {
    (void)femu_sbuf_puts(&b, ",\"mfaFactors\":");
    (void)femu_sbuf_put(&b, u->mfa_factors_json.ptr, u->mfa_factors_json.len);
  } else if (mfa_factors_source == 2U) {
    femu_slice_t factors_text;
    if (femu_json_write(u->mfa_factors, arena, &factors_text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_puts(&b, ",\"mfaFactors\":");
    (void)femu_sbuf_put(&b, factors_text.ptr, factors_text.len);
  }
  uint32_t mfa_pending_source = femu_auth_factor_source(u->mfa_pending_json.ptr != NULL, u->mfa_pending_json.len, u->mfa_pending != NULL);
  if (mfa_pending_source == 1U) {
    (void)femu_sbuf_puts(&b, ",\"mfaPending\":");
    (void)femu_sbuf_put(&b, u->mfa_pending_json.ptr, u->mfa_pending_json.len);
  } else if (mfa_pending_source == 2U) {
    femu_slice_t pending_text;
    if (femu_json_write(u->mfa_pending, arena, &pending_text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_puts(&b, ",\"mfaPending\":");
    (void)femu_sbuf_put(&b, pending_text.ptr, pending_text.len);
  }
  uint32_t mfa_totp_enroll_source = femu_auth_factor_source(u->mfa_totp_enroll_json.ptr != NULL, u->mfa_totp_enroll_json.len, u->mfa_totp_enroll != NULL);
  if (mfa_totp_enroll_source == 1U) {
    (void)femu_sbuf_puts(&b, ",\"mfaTotpEnroll\":");
    (void)femu_sbuf_put(&b, u->mfa_totp_enroll_json.ptr, u->mfa_totp_enroll_json.len);
  } else if (mfa_totp_enroll_source == 2U) {
    femu_slice_t enroll_text;
    if (femu_json_write(u->mfa_totp_enroll, arena, &enroll_text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_puts(&b, ",\"mfaTotpEnroll\":");
    (void)femu_sbuf_put(&b, enroll_text.ptr, enroll_text.len);
  }
  if (u->provider_count > 0U) {
    (void)femu_sbuf_puts(&b, ",\"providerUserInfo\":[");
    for (size_t i = 0U; i < u->provider_count; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_puts(&b, "{\"providerId\":");
      (void)femu_sbuf_put_json_str(&b, u->providers[i].provider_id);
      (void)femu_sbuf_puts(&b, ",\"rawId\":");
      (void)femu_sbuf_put_json_str(&b, u->providers[i].raw_id);
      (void)femu_sbuf_puts(&b, ",\"federatedId\":");
      (void)femu_sbuf_put_json_str(&b, u->providers[i].raw_id);
      if (u->providers[i].email.ptr != NULL) {
        (void)femu_sbuf_puts(&b, ",\"email\":");
        (void)femu_sbuf_put_json_str(&b, u->providers[i].email);
      }
      auth_put_profile_str(&b, ",\"displayName\":", u->providers[i].display_name, u->providers[i].display_name_empty);
      auth_put_profile_str(&b, ",\"photoUrl\":", u->providers[i].photo_url, u->providers[i].photo_url_empty);
      (void)femu_sbuf_put_byte(&b, '}');
    }
    (void)femu_sbuf_put_byte(&b, ']');
  }
  if (u->custom_claims != NULL && u->custom_claims->kind == FEMU_JSON_OBJECT) {
    femu_slice_t cj;
    femu_json_err_t err = femu_json_write(u->custom_claims, arena, &cj);
    if (femu_auth_retry_attributes(err == FEMU_JSON_ERR_NUMBER_RANGE, u->custom_attributes_text.ptr != NULL)) {
      err = femu_json_write_attributes(u->custom_claims, arena, &cj);
    }
    if (err != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_puts(&b, ",\"customClaims\":");
    (void)femu_sbuf_put(&b, cj.ptr, cj.len);
    (void)femu_sbuf_puts(&b, ",\"customAttributes\":");
    (void)femu_sbuf_put_json_str(&b, cj);
    if (u->custom_attributes_text.ptr != NULL) {
      (void)femu_sbuf_puts(&b, ",\"customAttributesText\":");
      (void)femu_sbuf_put_json_str(&b, u->custom_attributes_text);
    }
  }
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

/* --- Account as the API reports it (`identity_toolkit.rs`, `user_json` and `account_providers`) --- */

/* The `passwordHash` production returns to a caller without permission to read hash configuration: base64
 * of `REDACTED`. The stored hash never leaves this file. */
#define FEMU_AUTH_REDACTED_PASSWORD_HASH "UkVEQUNURUQ="

static void auth_put_provider_entry(femu_sbuf_t *b,
                                    bool first,
                                    const auth_idp_info_t *p) {
  if (!first) (void)femu_sbuf_put_byte(b, ',');
  (void)femu_sbuf_puts(b, "{\"providerId\":");
  (void)femu_sbuf_put_json_str(b, p->provider_id);
  (void)femu_sbuf_puts(b, ",\"rawId\":");
  (void)femu_sbuf_put_json_str(b, p->raw_id);
  (void)femu_sbuf_puts(b, ",\"federatedId\":");
  (void)femu_sbuf_put_json_str(b, p->raw_id);
  auth_put_profile_str(b, ",\"email\":", p->email, p->email.ptr != NULL);
  auth_put_profile_str(b, ",\"displayName\":", p->display_name, p->display_name_empty);
  auth_put_profile_str(b, ",\"photoUrl\":", p->photo_url, p->photo_url_empty);
  (void)femu_sbuf_put_byte(b, '}');
}

/* `,"providerUserInfo":[...]`: phone first, then federated identities in link order, then password; nothing
 * for an account without any. */
static void auth_put_provider_user_info(femu_sbuf_t *b, const auth_user_rec_t *u) {
  uint32_t plan = femu_auth_provider_list(u->phone_number.len, u->provider_count, u->email.len, u->email_link_signin ? 1U : u->password_hash.len);
  if (plan == 0U) return;
  (void)femu_sbuf_puts(b, ",\"providerUserInfo\":[");
  bool first = true;
  if (u->phone_number.len > 0U) {
    (void)femu_sbuf_puts(b, "{\"providerId\":\"phone\",\"rawId\":");
    (void)femu_sbuf_put_json_str(b, u->phone_number);
    (void)femu_sbuf_puts(b, ",\"phoneNumber\":");
    (void)femu_sbuf_put_json_str(b, u->phone_number);
    (void)femu_sbuf_put_byte(b, '}');
    first = false;
  }
  for (size_t i = 0U; i < u->provider_count; i++) {
    const auth_idp_info_t *p = &u->providers[i];
    auth_put_provider_entry(b, first, p);
    first = false;
  }
  if (plan == 2U) {
    if (!first) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_puts(b, "{\"providerId\":\"password\",\"rawId\":");
    (void)femu_sbuf_put_json_str(b, u->email);
    (void)femu_sbuf_puts(b, ",\"federatedId\":");
    (void)femu_sbuf_put_json_str(b, u->email);
    (void)femu_sbuf_puts(b, ",\"email\":");
    (void)femu_sbuf_put_json_str(b, u->email);
    auth_put_profile_str(b, ",\"displayName\":", u->display_name, u->display_name_empty);
    auth_put_profile_str(b, ",\"photoUrl\":", u->photo_url, u->photo_url_empty);
    (void)femu_sbuf_put_byte(b, '}');
  }
  (void)femu_sbuf_put_byte(b, ']');
}

static void auth_put_password_hash(femu_sbuf_t *b, const auth_user_rec_t *u) {
  uint32_t view = femu_auth_password_view(u->password_hash.len, u->download_hash.ptr != NULL, u->download_salt.ptr != NULL);
  if (view == 0U) return;
  if (view == 2U) {
    (void)femu_sbuf_puts(b, ",\"passwordHash\":");
    (void)femu_sbuf_put_json_str(b, u->download_hash);
    (void)femu_sbuf_puts(b, ",\"salt\":");
    (void)femu_sbuf_put_json_str(b, u->download_salt);
    (void)femu_sbuf_puts(b, ",\"version\":0");
    return;
  }
  (void)femu_sbuf_puts(b, ",\"passwordHash\":\"" FEMU_AUTH_REDACTED_PASSWORD_HASH "\"");
}

/* The hash material of a strict download (`admin_batch_get`: `passwordHash`, `salt`, `version` 0). The reference
 * sends its stored digest and salt. The digest stored here is HMAC(password secret, password), the same for one
 * password on every account, so what is sent is a keyed digest of it and of the account's ID under a label of its
 * own, and a salt derived the same way: the shape production answers, and nothing a password could be tested
 * against. Returns `false` when out of memory. */
static bool auth_download_hash_material(const femu_services_t *svc, auth_user_rec_t *u, femu_arena_t *arena) {
  static const char kHashLabel[] = "femu-download-hash";
  static const char kSaltLabel[] = "femu-download-salt";
  if (u->password_hash.len == 0U) return true;
  _Static_assert(sizeof(kHashLabel) == sizeof(kSaltLabel), "Both labels occupy the same prefix");
  size_t cap = femu_auth_record_size(sizeof(kHashLabel) + 1U, u->uid.len, u->password_hash.len, SIZE_MAX);
  if (cap == 0U) return false;
  uint8_t *msg = (uint8_t *)femu_arena_alloc(arena, cap);
  if (msg == NULL) return false;
  uint8_t mac[32];
  memcpy(msg, kHashLabel, sizeof(kHashLabel));
  if (u->uid.len > 0U) memcpy(msg + sizeof(kHashLabel), u->uid.ptr, u->uid.len);
  msg[sizeof(kHashLabel) + u->uid.len] = 0U;
  memcpy(msg + sizeof(kHashLabel) + u->uid.len + 1U, u->password_hash.ptr, u->password_hash.len);
  femu_hmac_sha256(svc->password_secret, femu_slice_from_bytes(msg, cap), mac);
  if (femu_base64_std_encode(femu_slice_from_bytes(mac, 32U), arena, &u->download_hash) != FEMU_CRYPTO_OK) return false;
  memcpy(msg, kSaltLabel, sizeof(kSaltLabel));
  femu_hmac_sha256(svc->password_secret, femu_slice_from_bytes(msg, sizeof(kSaltLabel) + u->uid.len), mac);
  return femu_base64_std_encode(femu_slice_from_bytes(mac, 16U), arena, &u->download_salt) == FEMU_CRYPTO_OK;
}

/* `emailVerified` is reported with an address, while true even without one, and for an account an import recorded
 * it for (`email_verified_recorded`). */
static void auth_put_email_verified(femu_sbuf_t *b, const auth_user_rec_t *u) {
  uint32_t view = femu_auth_email_verification(u->email.len > 0U, u->email_verified, u->email_verified_recorded);
  if (view == 0U) return;
  (void)femu_sbuf_puts(b, view == 2U ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
}

static void auth_put_account_times(femu_sbuf_t *b, const auth_user_rec_t *u, femu_profile_kind_t profile,
                                   bool cli_artifact) {
  char tb[64];
  if (u->has_password_updated_at) {
    int tn = snprintf(tb, sizeof(tb), ",\"passwordUpdatedAt\":%" PRId64, u->password_updated_at_ms);
    (void)femu_sbuf_put(b, tb, (size_t)tn);
  }
  if (u->has_created_at) {
    int tn = snprintf(tb, sizeof(tb), ",\"createdAt\":\"%" PRId64 "\"", u->created_at_ms);
    (void)femu_sbuf_put(b, tb, (size_t)tn);
  }
  if (u->has_last_login_at) {
    int tn = snprintf(tb, sizeof(tb), ",\"lastLoginAt\":\"%" PRId64 "\"", u->last_login_at_ms);
    (void)femu_sbuf_put(b, tb, (size_t)tn);
  }
  if (u->has_last_refresh_at) {
    char rfc[FEMU_RFC3339_MAX_BYTES + 8U];
    size_t rl = cli_artifact ? auth_format_artifact_refresh(u, rfc)
                             : auth_format_millis_rfc3339(u->last_refresh_at_ms, profile == FEMU_PROFILE_STRICT, rfc);
    if (!cli_artifact || rl > 0U) {
      (void)femu_sbuf_puts(b, ",\"lastRefreshAt\":\"");
      (void)femu_sbuf_put(b, rfc, rl);
      (void)femu_sbuf_put_byte(b, '"');
    }
  }
  /* Reported once a password was set or a custom token signed the account in, and (strict) for an account an
   * administrator created, whose sessions were revoked, or that an OIDC sign-in created (`user_json`); an
   * administrator's own `validSince` counts as a revocation in both profiles. */
  if (femu_auth_report_since(u->has_valid_since, u->email_link_created || u->password_hash.len > 0U, u->custom_auth, u->admin_created, u->tokens_revoked,
                             u->federated_created)) {
    int tn = snprintf(tb, sizeof(tb), ",\"validSince\":\"%" PRId64 "\"", u->valid_since_sec);
    (void)femu_sbuf_put(b, tb, (size_t)tn);
  }
}

femu_slice_t auth_json_str_member(const femu_json_val_t *obj, const char *name) {
  const femu_json_val_t *v = obj != NULL && obj->kind == FEMU_JSON_OBJECT ? femu_json_object_get(obj, femu_slice_from_cstr(name)) : NULL;
  /* 送信前のプロジェクト設定とテナント設定の検査でも同じ列挙名を使う。 */
  if (v != NULL && v->kind == FEMU_JSON_INT64) {
    static const char *const oob[] = {NULL, "PASSWORD_RESET", "OLD_EMAIL_AGREE", "NEW_EMAIL_ACCEPT", "VERIFY_EMAIL",
                                      "RECOVER_EMAIL", "EMAIL_SIGNIN", "VERIFY_AND_CHANGE_EMAIL", "REVERT_SECOND_FACTOR_ADDITION"};
    static const char *const sort[] = {"SORT_BY_FIELD_UNSPECIFIED", "USER_ID", "NAME", "CREATED_AT", "LAST_LOGIN_AT", "USER_EMAIL"};
    static const char *const order[] = {"ORDER_UNSPECIFIED", "ASC", "DESC"};
    uint64_t code;
    if (!strcmp(name, "requestType") && femu_auth_imported_number_ok(true, v->u.int64_val, 1U, sizeof(oob) / sizeof(*oob) - 1U, &code))
      return femu_slice_from_cstr(oob[code]);
    if (!strcmp(name, "sortBy") && femu_auth_imported_number_ok(true, v->u.int64_val, 0U, sizeof(sort) / sizeof(*sort) - 1U, &code))
      return femu_slice_from_cstr(sort[code]);
    if (!strcmp(name, "order") && femu_auth_imported_number_ok(true, v->u.int64_val, 0U, sizeof(order) / sizeof(*order) - 1U, &code))
      return femu_slice_from_cstr(order[code]);
  }
  return (v != NULL && v->kind == FEMU_JSON_STRING) ? v->u.str_val : femu_slice_from_bytes(NULL, 0U);
}

/* A phone number as a pending-credential answer shows it (`obfuscate_phone_number`): the `+`, the last four
 * digits, and `*` for every digit between. */
static void auth_put_obfuscated_phone(femu_sbuf_t *b, femu_slice_t phone) {
  (void)femu_sbuf_put_byte(b, '"');
  for (size_t i = 0U; i < phone.len; i++) {
    (void)femu_sbuf_put_byte(b, femu_auth_phone_display_byte(phone.ptr[i], i, phone.len));
  }
  (void)femu_sbuf_put_byte(b, '"');
}

/* The caller supplies at most FEMU_AUTH_MAX_FACTORS_PER_USER entries. */
static void auth_mfa_display_order(size_t count, const femu_i128_t *times, const bool *valid,
                                   const bool *phone, size_t *order) {
  for (size_t i = 0U; i < count; i++) {
    order[i] = i;
    size_t j = i;
    while (j > 0U) {
      size_t a = order[j - 1U], z = order[j];
      int cmp = valid[a] && valid[z] ? femu_i128_cmp(times[a], times[z]) : 0;
      if (femu_auth_factor_in_order(valid[a], valid[z], cmp, phone[a], phone[z])) break;
      order[j - 1U] = z;
      order[j] = a;
      j--;
    }
  }
}

/* The public date can be empty at either end of the four-digit UTC range. */
static bool auth_factor_instant(const femu_json_val_t *factor, femu_i128_t *when) {
  femu_slice_t text = auth_json_str_member(factor, "enrolledAt");
  if (text.len != 0U) return femu_parse_rfc3339(text, when, NULL) == FEMU_CLOCK_OK;
  int64_t sec, nanos;
  uint32_t fraction;
  if (!auth_json_int_member(factor, "utcSeconds", &sec) || femu_auth_factor_edge(sec) == 0U ||
      !auth_json_int_member(factor, "utcNanos", &nanos) || !femu_auth_factor_fraction(nanos, &fraction)) return false;
  *when = femu_i128_from_sec_nanos(sec, fraction);
  return true;
}

static size_t auth_factor_export_time(femu_i128_t when, char out[FEMU_RFC3339_MAX_BYTES + 8U]) {
  femu_timestamp_t ts = femu_services_i128_to_ts(when);
  uint32_t seconds = femu_auth_edge_daytime(ts.seconds);
  if (seconds == 86400U) return auth_format_millis_rfc3339(femu_auth_millis_at(ts.seconds, ts.nanos), false, out);
  uint32_t hour, minute, second, millis;
  femu_auth_time_components(seconds, ts.nanos, &hour, &minute, &second, &millis);
  int n = snprintf(out, FEMU_RFC3339_MAX_BYTES + 8U, "%sT%02u:%02u:%02u.%03uZ",
                   ts.seconds < 0 ? "-001-12-31" : "10000-01-01", (unsigned)hour, (unsigned)minute, (unsigned)second, (unsigned)millis);
  return femu_auth_formatted_size(n, FEMU_RFC3339_MAX_BYTES + 8U);
}

/* Rust collects TOTP before phone factors, then performs a stable sort by enrollment instant. */
static void auth_put_mfa_info(femu_sbuf_t *b, const femu_json_val_t *factors, bool redacted) {
  size_t count = factors != NULL ? factors->u.array_val.count : 0U;
  size_t order[FEMU_AUTH_MAX_FACTORS_PER_USER];
  femu_i128_t times[FEMU_AUTH_MAX_FACTORS_PER_USER];
  bool valid[FEMU_AUTH_MAX_FACTORS_PER_USER];
  bool phone[FEMU_AUTH_MAX_FACTORS_PER_USER];
  bool sortable = count <= FEMU_AUTH_MAX_FACTORS_PER_USER;
  if (sortable) {
    for (size_t i = 0U; i < count; i++) {
      const femu_json_val_t *f = &factors->u.array_val.items[i];
      valid[i] = auth_factor_instant(f, &times[i]);
      phone[i] = auth_json_str_member(f, "phoneInfo").ptr != NULL;
    }
    auth_mfa_display_order(count, times, valid, phone, order);
  }
  (void)femu_sbuf_put_byte(b, '[');
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *f = &factors->u.array_val.items[sortable ? order[i] : i];
    femu_slice_t name = auth_json_str_member(f, "displayName");
    femu_slice_t phone = auth_json_str_member(f, "phoneInfo");
    if (i > 0U) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_puts(b, "{\"mfaEnrollmentId\":");
    (void)femu_sbuf_put_json_str(b, auth_json_str_member(f, "mfaEnrollmentId"));
    if (name.ptr != NULL) {
      (void)femu_sbuf_puts(b, ",\"displayName\":");
      (void)femu_sbuf_put_json_str(b, name);
    }
    (void)femu_sbuf_puts(b, ",\"enrolledAt\":");
    (void)femu_sbuf_put_json_str(b, auth_json_str_member(f, "enrolledAt"));
    uint32_t view = femu_auth_factor_phone(phone.ptr != NULL, redacted);
    if (view == 0U) {
      (void)femu_sbuf_puts(b, ",\"totpInfo\":{}}");
      continue;
    }
    (void)femu_sbuf_puts(b, ",\"phoneInfo\":");
    if (view == 2U) auth_put_obfuscated_phone(b, phone);
    else (void)femu_sbuf_put_json_str(b, phone);
    (void)femu_sbuf_put_byte(b, '}');
  }
  (void)femu_sbuf_put_byte(b, ']');
}

/* The CLI backup contains phone factors first and uses millisecond timestamps in both profiles. */
static bool auth_put_artifact_mfa_info(femu_sbuf_t *b, const femu_json_val_t *factors, femu_arena_t *arena) {
  (void)femu_sbuf_put_byte(b, '[');
  bool comma = false;
  for (unsigned pass = 0U; pass < 2U; pass++) {
    for (size_t i = 0U; i < factors->u.array_val.count; i++) {
      const femu_json_val_t *factor = &factors->u.array_val.items[i];
      femu_slice_t phone = auth_json_str_member(factor, "phoneInfo");
      if (!femu_auth_artifact_pass(phone.ptr != NULL, pass)) continue;
      femu_i128_t when;
      char text[FEMU_RFC3339_MAX_BYTES + 8U];
      if (!auth_factor_instant(factor, &when)) return false;
      size_t len = auth_factor_export_time(when, text);
      if (len == 0U) return false;
      if (comma) (void)femu_sbuf_put_byte(b, ',');
      comma = true;
      (void)femu_sbuf_puts(b, "{\"mfaEnrollmentId\":");
      (void)femu_sbuf_put_json_str(b, auth_json_str_member(factor, "mfaEnrollmentId"));
      femu_slice_t name = auth_json_str_member(factor, "displayName");
      if (name.ptr != NULL) {
        (void)femu_sbuf_puts(b, ",\"displayName\":");
        (void)femu_sbuf_put_json_str(b, name);
      }
      (void)femu_sbuf_puts(b, ",\"enrolledAt\":");
      (void)femu_sbuf_put_json_str(b, femu_slice_from_bytes((const uint8_t *)text, len));
      if (phone.ptr != NULL) {
        (void)femu_sbuf_puts(b, ",\"phoneInfo\":");
        (void)femu_sbuf_put_json_str(b, phone);
        (void)femu_sbuf_puts(b, ",\"unobfuscatedPhoneInfo\":");
        (void)femu_sbuf_put_json_str(b, phone);
      } else {
        femu_slice_t key = auth_json_str_member(factor, "totpSecret");
        size_t cap = femu_auth_base32_payload(key.len);
        uint8_t *bytes = cap == 0U ? NULL : (uint8_t *)femu_arena_alloc_aligned(arena, cap, 1U);
        size_t byte_count;
        if (key.ptr == NULL || (cap > 0U && bytes == NULL) || !femu_base32_decode(key, bytes, cap, &byte_count) ||
            femu_base32_encode(femu_slice_from_bytes(bytes, byte_count), arena, &key) != FEMU_CRYPTO_OK) return false;
        (void)femu_sbuf_puts(b, ",\"totpInfo\":{\"sharedSecretKey\":");
        (void)femu_sbuf_put_json_str(b, key);
        (void)femu_sbuf_put_byte(b, '}');
      }
      (void)femu_sbuf_put_byte(b, '}');
    }
  }
  return femu_sbuf_put_byte(b, ']');
}

/* One `users[]` element of a lookup, a download or a query. A member without a value is absent, the password
 * hash is the redacted marker, and the stored session epoch and parsed claims are not part of it. Returns
 * `false` only when out of memory. */
static bool auth_put_account_info(femu_sbuf_t *b, const auth_user_rec_t *u, femu_arena_t *arena,
                                  femu_profile_kind_t profile, bool cli_artifact) {
  (void)femu_sbuf_puts(b, "{\"localId\":");
  (void)femu_sbuf_put_json_str(b, u->uid);
  auth_put_profile_str(b, ",\"email\":", u->email, false);
  if (u->email_link_signin) (void)femu_sbuf_puts(b, ",\"emailLinkSignin\":true");
  auth_put_profile_str(b, ",\"initialEmail\":", u->initial_email, false);
  auth_put_email_verified(b, u);
  auth_put_profile_str(b, ",\"displayName\":", u->display_name, u->display_name_empty);
  auth_put_profile_str(b, ",\"photoUrl\":", u->photo_url, u->photo_url_empty);
  auth_put_profile_str(b, ",\"phoneNumber\":", u->phone_number, false);
  uint32_t disabled = femu_auth_disabled_view(u->disabled, u->admin_created);
  if (disabled != 0U) (void)femu_sbuf_puts(b, disabled == 2U ? ",\"disabled\":true" : ",\"disabled\":false");
  /* Management views preserve source text, even for an empty object. File exports use canonical JSON. */
  bool object = u->custom_claims != NULL && u->custom_claims->kind == FEMU_JSON_OBJECT;
  uint32_t attributes = femu_auth_attribute_view(object, femu_auth_attributes_original(cli_artifact, u->custom_attributes_text.ptr != NULL),
                                                  object && u->custom_claims->u.object_val.count > 0U);
  if (attributes == 1U) {
    (void)femu_sbuf_puts(b, ",\"customAttributes\":");
    (void)femu_sbuf_put_json_str(b, u->custom_attributes_text);
  } else if (attributes == 2U) {
    femu_slice_t claims_text;
    femu_json_err_t err = femu_json_write_attributes(u->custom_claims, arena, &claims_text);
    if (err != FEMU_JSON_OK) return false;
    (void)femu_sbuf_puts(b, ",\"customAttributes\":");
    (void)femu_sbuf_put_json_str(b, claims_text);
  }
  auth_put_provider_user_info(b, u);
  auth_put_password_hash(b, u);
  auth_put_account_times(b, u, profile, cli_artifact);
  /* A tenant's account names its tenant (`user_json`: `tenantId`). */
  femu_slice_t tenant = auth_tenant_current();
  if (tenant.len > 0U) {
    (void)femu_sbuf_puts(b, ",\"tenantId\":");
    (void)femu_sbuf_put_json_str(b, tenant);
  }
  if (u->custom_auth) (void)femu_sbuf_puts(b, ",\"customAuth\":true");
  if (u->mfa_factors != NULL) {
    (void)femu_sbuf_puts(b, ",\"mfaInfo\":");
    if (cli_artifact) {
      if (!auth_put_artifact_mfa_info(b, u->mfa_factors, arena)) return false;
    } else {
      auth_put_mfa_info(b, u->mfa_factors, false);
    }
  }
  (void)femu_sbuf_put_byte(b, '}');
  return true;
}

/* The same for a stored record's text. A record that does not parse is skipped (`*out_written` false). */
static bool auth_put_stored_account_info(femu_sbuf_t *b,
                                         femu_slice_t stored_json,
                                         bool comma_before,
                                         femu_arena_t *arena,
                                         bool *out_written,
                                         femu_profile_kind_t profile) {
  *out_written = false;
  femu_slice_t copy = femu_svc_arena_dup(arena, stored_json);
  // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] copy.ptr is NULL only when the allocation fails (empty text gets a one-byte buffer)
  if (stored_json.len > 0U && copy.ptr == NULL) return false;
  femu_json_val_t parsed;
  bool ok = femu_auth_parse_stored_user(copy, arena, &parsed) == FEMU_JSON_OK;
  if (femu_auth_record_read(ok, ok && parsed.kind == FEMU_JSON_OBJECT, true) == 1U) return true;
  auth_user_rec_t rec;
  parse_stored_user(&parsed, &rec);
  if (comma_before) (void)femu_sbuf_put_byte(b, ',');
  if (!auth_put_account_info(b, &rec, arena, profile, false)) return false;
  *out_written = true;
  return true;
}

bool load_user_by_uid(const femu_cow_btree_t *tree,
                      femu_slice_t uid,
                      femu_arena_t *arena,
                      bool *out_found,
                      auth_user_rec_t *out_rec,
                      femu_slice_t *out_raw_copy) {
  *out_found = false;
  if (uid.len == 0U) return true;
  femu_slice_t uk = auth_uid_key(arena, uid);
  if (uk.ptr == NULL) return false;
  femu_slice_t ref;
  if (!femu_btree_get(tree, uk, &ref)) return true;
  femu_slice_t copy = femu_svc_arena_dup(arena, ref);
  if (ref.len > 0U && copy.ptr == NULL) return false;
  femu_json_val_t ju;
  bool ok = femu_auth_parse_stored_user(copy, arena, &ju) == FEMU_JSON_OK;
  if (femu_auth_record_read(ok, ok && ju.kind == FEMU_JSON_OBJECT, false) == 0U) return false;
  parse_stored_user(&ju, out_rec);
  if (out_raw_copy != NULL) *out_raw_copy = copy;
  *out_found = true;
  return true;
}

#define FEMU_AUTH_GENERATED_UID_CHARS 28U

/* A generated uid of the official shape (`store.rs`, `random_id28`): 28 characters of `[A-Za-z0-9]`, ten
 * base-62 digits per 64-bit word (62^10 < 2^60, so each draw is a fair index). The reference draws the words
 * from its seeded generator; here they are HMAC-SHA256 of the sequence number under the instance's CSPRNG
 * secret, so a uid cannot be predicted from earlier ones, and the n-th generated uid of an instance is the
 * same again after a snapshot restore rewinds the sequence. */
static void auth_id28(femu_slice_t secret, const char *label, uint64_t seq, char out[FEMU_AUTH_GENERATED_UID_CHARS]) {
  uint8_t msg[40];
  uint8_t mac[32];
  size_t label_len = femu_auth_label_bytes(strlen(label), sizeof(msg));
  memcpy(msg, label, label_len);
  femu_tx_pack_u64_be(msg + label_len, seq);
  femu_hmac_sha256(secret, femu_slice_from_bytes(msg, label_len + 8U), mac);
  femu_auth_base62_id(mac, (uint8_t *)out, FEMU_AUTH_GENERATED_UID_CHARS);
}

/* Production MFA is enabled by the strict profile alone. */
_Static_assert(FEMU_PROFILE_STRICT == 1, "auth_mfa_production profile mapping");

#define AUTH_ENROLLMENT_ID_MAX 36U

/* A version-4 UUID in lower case drawn from `msg` (store.rs `new_enrollment_id` 5826-5850): the first 16 bytes of
 * the service's HMAC of it, with the version and variant bits set. */
static void auth_uuid4(femu_slice_t secret, femu_slice_t msg, char out[AUTH_ENROLLMENT_ID_MAX]) {
  uint8_t mac[32];
  femu_hmac_sha256(secret, msg, mac);
  femu_auth_uuid4_text(mac, (uint8_t *)out, AUTH_ENROLLMENT_ID_MAX);
}

/* A new factor's enrollment ID for sequence number `seq`: a version-4 UUID under production's rules, else the
 * 28-character ID of the official emulator's shape (`new_enrollment_id`). `NULL` when out of memory. */
static femu_slice_t auth_new_enrollment_id(const femu_services_t *svc, uint64_t seq, femu_arena_t *arena) {
  char id[AUTH_ENROLLMENT_ID_MAX];
  if (!auth_mfa_production(svc->profile.kind)) {
    auth_id28(svc->jwt_secret, "femu-mfa-enrollment", seq, id);
    return femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)id, FEMU_AUTH_GENERATED_UID_CHARS));
  }
  uint8_t msg[32];
  static const char kLabel[] = "femu-mfa-enrollment-v4";
  memcpy(msg, kLabel, sizeof(kLabel) - 1U);
  femu_tx_pack_u64_be(msg + sizeof(kLabel) - 1U, seq);
  auth_uuid4(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(kLabel) - 1U + 8U), id);
  return femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)id, sizeof(id)));
}

static bool alloc_unique_auto_uid(femu_slice_t secret,
                                  const femu_cow_btree_t *tree,
                                  uint64_t start_seq,
                                  femu_arena_t *arena,
                                  femu_slice_t *out_uid,
                                  uint64_t *out_next_seq) {
  uint64_t seq = femu_auth_uid_sequence(start_seq, true);
  for (;;) {
    char auto_uid[FEMU_AUTH_GENERATED_UID_CHARS];
    auth_id28(secret, "femu-auto-uid", seq, auto_uid);
    femu_slice_t cand = femu_slice_from_bytes((const uint8_t *)auto_uid, sizeof(auto_uid));
    femu_slice_t uk = auth_uid_key(arena, cand);
    if (uk.ptr == NULL) return false;
    femu_slice_t dummy;
    if (!femu_btree_get(tree, uk, &dummy)) {
      *out_uid = femu_svc_arena_dup(arena, cand);
      if (out_uid->ptr == NULL) return false;
      *out_next_seq = femu_auth_uid_sequence(seq, false);
      return true;
    }
    seq = femu_auth_uid_sequence(seq, false);
  }
}

static bool user_has_idp_provider(const auth_user_rec_t *u, femu_slice_t provider_id, femu_slice_t raw_id) {
  for (size_t i = 0U; i < u->provider_count; i++) {
    if (femu_slice_eq(u->providers[i].provider_id, provider_id) &&
        femu_slice_eq(u->providers[i].raw_id, raw_id)) {
      return true;
    }
  }
  return false;
}

/* The MAC of a refresh token: the account and the epoch it was created with, under this session's secret; for a
 * strict token (`issued` not NULL) also the whole second it was issued in. */
static bool auth_compute_scoped_refresh_mac(const femu_services_t *svc, femu_slice_t tenant, uint64_t tenant_incarnation,
                                            femu_slice_t uid, uint64_t refresh_epoch, const uint64_t *issued,
                                            femu_arena_t *arena, uint8_t out_mac[32]) {
  /* The purpose label, NUL included, keeps this MAC apart from the secret's other MACs (the password hash is
   * HMAC(secret, password) over arbitrary bytes), and a strict token's from an emulator one's. */
  static const char kLabel[] = "femu-refresh";
  static const char kStrictLabel[] = "femu-refresh-strict";
  /* A tenant's token also binds the tenant and its incarnation, so it never renews in another tenant, in the
   * project, or in a tenant made again under the same name. */
  static const char kTenantLabel[] = "femu-refresh-tenant";
  if (tenant.len > 0U) {
    const size_t head = sizeof(kTenantLabel) + 32U;
    size_t length = femu_auth_record_size(head, tenant.len, uid.len, SIZE_MAX);
    if (length == 0U) return false;
    uint8_t *tmsg = (uint8_t *)femu_arena_alloc(arena, length);
    if (tmsg == NULL) return false;
    memcpy(tmsg, kTenantLabel, sizeof(kTenantLabel));
    femu_tx_pack_u64_be(tmsg + sizeof(kTenantLabel), refresh_epoch);
    femu_tx_pack_u64_be(tmsg + sizeof(kTenantLabel) + 8U, issued != NULL ? *issued : 0ULL);
    femu_tx_pack_u64_be(tmsg + sizeof(kTenantLabel) + 16U, tenant_incarnation);
    femu_tx_pack_u64_be(tmsg + sizeof(kTenantLabel) + 24U, (uint64_t)tenant.len);
    memcpy(tmsg + head, tenant.ptr, tenant.len);
    if (uid.len > 0U) memcpy(tmsg + head + tenant.len, uid.ptr, uid.len);
    femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(tmsg, length), out_mac);
    return true;
  }
  const char *label = issued != NULL ? kStrictLabel : kLabel;
  const size_t label_len = issued != NULL ? sizeof(kStrictLabel) : sizeof(kLabel);
  const size_t fixed = label_len + (issued != NULL ? 16U : 8U);
  size_t length = femu_auth_record_size(fixed, uid.len, 0U, SIZE_MAX);
  if (length == 0U) return false;
  uint8_t *msg = (uint8_t *)femu_arena_alloc(arena, length);
  if (msg == NULL) return false;
  memcpy(msg, label, label_len);
  femu_tx_pack_u64_be(msg + label_len, refresh_epoch);
  if (issued != NULL) femu_tx_pack_u64_be(msg + label_len + 8U, *issued);
  if (uid.len > 0U) memcpy(msg + fixed, uid.ptr, uid.len);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, length), out_mac);
  return true;
}

static void auth_put_strict_profile_claims(femu_sbuf_t *pb, const auth_user_rec_t *u, femu_slice_t sign_in_provider, bool strict) {
  if (u->display_name.len > 0U) {
    (void)femu_sbuf_puts(pb, ",\"name\":");
    (void)femu_sbuf_put_json_str(pb, u->display_name);
  }
  if (u->photo_url.len > 0U) {
    (void)femu_sbuf_puts(pb, ",\"picture\":");
    (void)femu_sbuf_put_json_str(pb, u->photo_url);
  }
  if (strict && femu_auth_text_is(sign_in_provider.ptr, sign_in_provider.len, (const uint8_t *)"anonymous", 9U)) (void)femu_sbuf_puts(pb, ",\"provider_id\":\"anonymous\"");
}

/* The server always writes these ID-token claims before merging caller-provided fields. */
static const char kAuthStandardClaims[] = "sub\0" "user_id\0" "aud\0" "iat\0" "exp\0" "iss\0" "auth_time\0" "firebase\0";

/* `firebase.identities`: the address under `email`, the number under `phone`, and each federated provider's raw
 * identifiers under its provider id, in link order (`store.rs` 6087-6098). */
static void auth_put_identities_claim(femu_sbuf_t *pb, const auth_user_rec_t *u) {
  (void)femu_sbuf_puts(pb, "\"identities\":{");
  bool first = true;
  if (u->email.len > 0U) {
    (void)femu_sbuf_puts(pb, "\"email\":[");
    (void)femu_sbuf_put_json_str(pb, u->email);
    (void)femu_sbuf_put_byte(pb, ']');
    first = false;
  }
  if (u->phone_number.len > 0U) {
    (void)femu_sbuf_puts(pb, first ? "\"phone\":[" : ",\"phone\":[");
    (void)femu_sbuf_put_json_str(pb, u->phone_number);
    (void)femu_sbuf_put_byte(pb, ']');
    first = false;
  }
  for (size_t i = 0U; i < u->provider_count; i++) {
    bool seen = false;
    for (size_t j = 0U; j < i && !seen; j++) seen = femu_auth_text_is(u->providers[j].provider_id.ptr, u->providers[j].provider_id.len, u->providers[i].provider_id.ptr, u->providers[i].provider_id.len);
    if (seen) continue;
    if (!first) (void)femu_sbuf_put_byte(pb, ',');
    first = false;
    (void)femu_sbuf_put_json_str(pb, u->providers[i].provider_id);
    (void)femu_sbuf_puts(pb, ":[");
    bool first_id = true;
    for (size_t k = i; k < u->provider_count; k++) {
      if (k != i && !femu_auth_text_is(u->providers[k].provider_id.ptr, u->providers[k].provider_id.len, u->providers[i].provider_id.ptr, u->providers[i].provider_id.len)) continue;
      if (!first_id) (void)femu_sbuf_put_byte(pb, ',');
      first_id = false;
      (void)femu_sbuf_put_json_str(pb, u->providers[k].raw_id);
    }
    (void)femu_sbuf_put_byte(pb, ']');
  }
  (void)femu_sbuf_put_byte(pb, '}');
}

/* A verified second factor an ID token names (`claims.rs`, `SecondFactorAssertion`): its kind (`phone` or
 * `totp`) and its enrollment id. Empty `kind` for a session without one. */
typedef struct {
  femu_slice_t kind;
  femu_slice_t enrollment_id;
} auth_second_factor_t;

/* The MAC of a custom-token session's claims, bound to the refresh token they ride on by that token's own MAC
 * (which covers the account, its epoch, the issue time and the tenant). */
static bool auth_compute_refresh_session_mac(const femu_services_t *svc,
                                             const uint8_t token_mac[16],
                                             femu_slice_t session,
                                             femu_arena_t *arena,
                                             uint8_t out_mac[32]) {
  static const char kLabel[] = "femu-refresh-session";
  size_t length = femu_auth_record_size(sizeof(kLabel) + 16U, session.len, 0U, SIZE_MAX);
  if (length == 0U) return false;
  uint8_t *msg = (uint8_t *)femu_arena_alloc(arena, length);
  if (msg == NULL) return false;
  memcpy(msg, kLabel, sizeof(kLabel));
  memcpy(msg + sizeof(kLabel), token_mac, 16U);
  if (session.len > 0U) memcpy(msg + sizeof(kLabel) + 16U, session.ptr, session.len);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, length), out_mac);
  return true;
}

/* All refresh formats share an outer tenant route and incarnation. */
static bool auth_put_refresh_tenant(femu_sbuf_t *buf, femu_slice_t tenant, femu_arena_t *arena) {
  if (tenant.len == 0U) return true;
  femu_slice_t b64;
  if (femu_base64url_encode(tenant, arena, &b64) != FEMU_CRYPTO_OK) return false;
  char inc[24];
  int n = snprintf(inc, sizeof(inc), "%" PRIu64, auth_tenant_current_incarnation());
  size_t length = femu_auth_formatted_size(n, sizeof(inc));
  return length != 0U && femu_sbuf_puts(buf, "t.") && femu_sbuf_put(buf, b64.ptr, b64.len) && femu_sbuf_put_byte(buf, '.') &&
         femu_sbuf_put(buf, inc, length) && femu_sbuf_put_byte(buf, '.');
}

#define AUTH_OIDC_REFRESH_NONCE_BYTES 32U
#define AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES 68U
#define AUTH_OIDC_REFRESH_KEY_BYTES (AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES + 32U)

static const char kOidcRefreshPrefix[] = "or1.";
static const char kOidcRefreshBudgetKey[] = "or#budget";
static const char kOidcRefreshDeleted[] = "D";

#ifdef FEMU_TEST_ALLOC_COUNTERS
#include "femu_auth_refresh_fixture.h"
#else
#define g_oidc_refresh_row_limit FEMU_OIDC_REFRESH_MAX_ROWS
#define g_oidc_refresh_byte_limit FEMU_OIDC_REFRESH_MAX_BYTES
#endif

static bool auth_oidc_refresh_put(femu_cow_btree_t *staged, femu_slice_t key, femu_slice_t data) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (!femu_auth_refresh_attempt(&g_oidc_refresh_fail_in)) return false;
#endif
  return femu_btree_upsert(staged, key, data, NULL) == FEMU_STORE_OK;
}

/* The owner's SHA-256 in hex, followed by a delimiter. A binary credential digest completes an exact session key. */
static void auth_oidc_refresh_owner_prefix(femu_slice_t uid, uint8_t key[AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES]) {
  uint8_t digest[32];
  femu_sha256(uid, digest);
  femu_auth_owner_prefix_text(digest, key, AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES);
}

static femu_slice_t auth_oidc_refresh_key(femu_slice_t uid, femu_slice_t credential, uint8_t key[AUTH_OIDC_REFRESH_KEY_BYTES]) {
  auth_oidc_refresh_owner_prefix(uid, key);
  femu_sha256(credential, key + AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES);
  return femu_slice_from_bytes(key, AUTH_OIDC_REFRESH_KEY_BYTES);
}

static bool auth_oidc_refresh_budget_read(const femu_cow_btree_t *tree, uint64_t *rows, uint64_t *charged) {
  *rows = 0ULL;
  *charged = 0ULL;
  femu_slice_t value;
  if (!femu_btree_get(tree, femu_slice_from_cstr(kOidcRefreshBudgetKey), &value)) return true;
  if (value.len != 16U) return false;
  *rows = femu_tx_unpack_u64_be(value.ptr);
  *charged = femu_tx_unpack_u64_be(value.ptr + 8U);
  return femu_auth_refresh_budget_valid(*rows, *charged, FEMU_OIDC_REFRESH_MAX_ROWS, FEMU_OIDC_REFRESH_MAX_BYTES);
}

static bool auth_oidc_refresh_budget_write(femu_cow_btree_t *staged, uint64_t rows, uint64_t charged) {
  uint8_t value[16];
  femu_tx_pack_u64_be(value, rows);
  femu_tx_pack_u64_be(value + 8U, charged);
  return auth_oidc_refresh_put(staged, femu_slice_from_cstr(kOidcRefreshBudgetKey), femu_slice_from_bytes(value, sizeof(value)));
}

/* The inner MAC covers UID, account generation, issuance second, tenant and incarnation. Bind it to the
 * installed project and this independent random handle under a distinct purpose. */
static bool auth_oidc_refresh_mac(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, uint64_t incarnation,
                                  femu_slice_t uid, uint64_t epoch, uint64_t issued,
                                  const uint8_t nonce[AUTH_OIDC_REFRESH_NONCE_BYTES], femu_arena_t *arena, uint8_t out_mac[32]) {
  static const char label[] = "femu-oidc-refresh-v1";
  uint8_t message[sizeof(label) + 64U + AUTH_OIDC_REFRESH_NONCE_BYTES];
  memcpy(message, label, sizeof(label));
  if (!auth_compute_scoped_refresh_mac(svc, tenant, incarnation, uid, epoch, &issued, arena, message + sizeof(label))) return false;
  femu_sha256(project, message + sizeof(label) + 32U);
  memcpy(message + sizeof(label) + 64U, nonce, AUTH_OIDC_REFRESH_NONCE_BYTES);
  return femu_hmac_sha256_ok(svc->jwt_secret, femu_slice_from_bytes(message, sizeof(message)), out_mac);
}

static bool auth_oidc_refresh_record(femu_arena_t *arena, femu_slice_t provider,
                                     const femu_json_val_t *attributes, const femu_json_val_t *claims,
                                     const auth_second_factor_t *second, femu_slice_t *out) {
  static const femu_json_val_t empty = {.kind = FEMU_JSON_OBJECT};
  femu_json_val_t provider_json = {.kind = FEMU_JSON_STRING, .u.str_val = provider};
  femu_json_val_t kind = {.kind = FEMU_JSON_STRING, .u.str_val = second != NULL ? second->kind : femu_slice_from_cstr("")};
  femu_json_val_t identifier = {.kind = FEMU_JSON_STRING, .u.str_val = second != NULL ? second->enrollment_id : femu_slice_from_cstr("")};
  femu_json_member_t fields[] = {
      {femu_slice_from_cstr("attributes"), attributes != NULL ? attributes : &empty},
      {femu_slice_from_cstr("claims"), claims != NULL ? claims : &empty},
      {femu_slice_from_cstr("provider"), &provider_json},
      {femu_slice_from_cstr("second_factor"), &kind},
      {femu_slice_from_cstr("second_factor_identifier"), &identifier},
  };
  femu_json_val_t row = {.kind = FEMU_JSON_OBJECT, .u.object_val = {fields, femu_auth_refresh_field_count(second != NULL, sizeof(fields) / sizeof(fields[0]))}};
  return femu_json_write(&row, arena, out) == FEMU_JSON_OK;
}

/* Stage the session and its space accounting together with the user. The caller owns publication and rollback. */
static femu_svc_err_t auth_oidc_refresh_stage(const femu_services_t *svc, femu_cow_btree_t *staged, femu_slice_t project,
                                             const auth_user_rec_t *user, femu_slice_t provider,
                                             const femu_json_val_t *attributes, const femu_json_val_t *claims, const auth_second_factor_t *second, femu_i128_t now,
                                             femu_arena_t *arena, femu_slice_t *out_token) {
  femu_slice_t record;
  if (!auth_oidc_refresh_record(arena, provider, attributes, claims, second, &record)) return FEMU_SVC_ERR_OOM;
  const uint64_t needed = femu_auth_refresh_charge(record.len, AUTH_OIDC_REFRESH_KEY_BYTES, FEMU_OIDC_REFRESH_MAX_RECORD_BYTES);
  if (needed == 0U) return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  uint64_t rows, charged;
  if (!auth_oidc_refresh_budget_read(staged, &rows, &charged)) return FEMU_SVC_ERR_OOM;
  if (!femu_oidc_refresh_budget_fits(rows, charged, needed, g_oidc_refresh_row_limit, g_oidc_refresh_byte_limit)) {
    return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  }

  uint8_t nonce[AUTH_OIDC_REFRESH_NONCE_BYTES], mac[32], key_bytes[AUTH_OIDC_REFRESH_KEY_BYTES];
  if (!femu_crypto_random_bytes(nonce, sizeof(nonce))) return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  femu_slice_t nonce_slice = femu_slice_from_bytes(nonce, sizeof(nonce));
  uint64_t epoch = femu_auth_refresh_epoch(user->refresh_epoch, user->token_version), issued = (uint64_t)femu_services_i128_to_ts(now).seconds;
  if (!auth_oidc_refresh_mac(svc, project, auth_tenant_current(), auth_tenant_current_incarnation(), user->uid, epoch,
                              issued, nonce, arena, mac)) return FEMU_SVC_ERR_OOM;
  femu_slice_t uid_b64, nonce_b64, mac_b64;
  if (femu_base64url_encode(user->uid, arena, &uid_b64) != FEMU_CRYPTO_OK ||
      femu_base64url_encode(nonce_slice, arena, &nonce_b64) != FEMU_CRYPTO_OK ||
      femu_base64url_encode(femu_slice_from_bytes(mac, 16U), arena, &mac_b64) != FEMU_CRYPTO_OK) return FEMU_SVC_ERR_OOM;
  char times[50];
  int n = snprintf(times, sizeof(times), ".%" PRIu64 ".%" PRIu64 ".", epoch, issued);
  femu_sbuf_t token;
  femu_sbuf_init(&token, arena, 256U);
  if (!auth_put_refresh_tenant(&token, auth_tenant_current(), arena)) {
    femu_sbuf_free(&token);
    return FEMU_SVC_ERR_OOM;
  }
  (void)femu_sbuf_puts(&token, kOidcRefreshPrefix);
  (void)femu_sbuf_put(&token, uid_b64.ptr, uid_b64.len);
  (void)femu_sbuf_put(&token, times, (size_t)n);
  (void)femu_sbuf_put(&token, nonce_b64.ptr, nonce_b64.len);
  (void)femu_sbuf_put_byte(&token, '.');
  (void)femu_sbuf_put(&token, mac_b64.ptr, mac_b64.len);
  if (!femu_sbuf_finish_arena(&token, out_token)) return FEMU_SVC_ERR_OOM;
  femu_slice_t key = auth_oidc_refresh_key(user->uid, *out_token, key_bytes);
  if (femu_btree_get(staged, key, NULL)) return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  if (!auth_oidc_refresh_put(staged, key, record) ||
      !auth_oidc_refresh_budget_write(staged, rows + 1U, charged + needed)) return FEMU_SVC_ERR_OOM;
  return FEMU_SVC_OK;
}

typedef struct {
  femu_cow_btree_t *staged;
  uint64_t freed, charged;
  bool ok;
} auth_oidc_refresh_delete_t;

static bool auth_oidc_refresh_tombstone(femu_slice_t key, femu_slice_t row, void *opaque) {
  auth_oidc_refresh_delete_t *del = opaque;
  femu_slice_t tombstone = femu_slice_from_cstr(kOidcRefreshDeleted);
  if (femu_slice_eq(row, tombstone)) return true;
  uint64_t refund = femu_auth_tombstone_refund(row.len, tombstone.len, del->charged, del->freed);
  if (refund == 0U || !auth_oidc_refresh_put(del->staged, key, tombstone)) {
    del->ok = false;
    return false;
  }
  del->freed += refund;
  return true;
}

/* Keep only the deletion marker and the two digests that already identify the row. Traverse a stable view
 * so a staged update never invalidates the visitor's borrowed key. */
static bool auth_oidc_refresh_tombstone_user(femu_cow_btree_t *staged, femu_slice_t uid) {
  uint64_t rows, charged;
  if (!auth_oidc_refresh_budget_read(staged, &rows, &charged)) return false;
  if (rows == 0ULL) return true;
  uint8_t lo[AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES], hi[AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES];
  auth_oidc_refresh_owner_prefix(uid, lo);
  memcpy(hi, lo, sizeof(hi));
  hi[sizeof(hi) - 1U] = '0';
  femu_range_bound_t start = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes(lo, sizeof(lo))};
  femu_range_bound_t stop = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes(hi, sizeof(hi))};
  auth_oidc_refresh_delete_t del = {.staged = staged, .charged = charged, .ok = true};
  femu_cow_btree_t view;
  femu_btree_fork_view(staged, &view);
  (void)femu_btree_range_scan(&view, start, stop, false, 0U, 0U, auth_oidc_refresh_tombstone, &del);
  femu_btree_destroy(&view);
  uint32_t action = femu_auth_ledger_action(del.ok, charged, del.freed);
  if (action != 2U) return action == 1U;
  return auth_oidc_refresh_budget_write(staged, rows, charged - del.freed);
}

/* Refreshes keep the session's sign-in time. Every other issuance authenticates now. */
static bool issue_user_tokens_ex(const femu_services_t *svc,
                                 femu_slice_t project_id,
                                 const auth_user_rec_t *u,
                                 const femu_json_val_t *session_claims_opt,
                                 const femu_json_val_t *sign_in_attributes,
                                 femu_slice_t sign_in_provider,
                                 const auth_second_factor_t *second_factor,
                                 bool refreshed,
                                 bool force_full_claims,
                                 const int64_t *session_began,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_slice_t *out_id_tok,
                                 femu_slice_t *out_refresh_tok) {
  int64_t iat = femu_services_i128_to_ts(now).seconds;
  int64_t exp = auth_sat_add_i64(iat, 3600LL);
  femu_sbuf_t pb;
  femu_sbuf_init(&pb, arena, 320U);
  (void)femu_sbuf_puts(&pb, "{\"sub\":");
  (void)femu_sbuf_put_json_str(&pb, u->uid);
  (void)femu_sbuf_puts(&pb, ",\"user_id\":");
  (void)femu_sbuf_put_json_str(&pb, u->uid);
  (void)femu_sbuf_puts(&pb, ",\"aud\":");
  (void)femu_sbuf_put_json_str(&pb, project_id);
  /* The issuer and the authentication time (`claims.rs`, `IdTokenClaims`): now, or for a refresh the sign-in
   * this session began with (the account's last; one that never signed in is taken as authenticated now). */
  {
    static const char kIssuerPrefix[] = "https://securetoken.google.com/";
    char auth_time_text[48];
    /* A strict refresh token names the second its session began in (`RefreshSession.issued_at`); the emulator
     * profile's does not, and the account's last sign-in stands for it. */
    int64_t login = refreshed && u->has_last_login_at ? auth_millis_whole_second(u->last_login_at_ms) : 0;
    int64_t auth_time = femu_auth_token_auth_time(refreshed, u->has_last_login_at, login, session_began != NULL,
                                                  refreshed && session_began != NULL ? *session_began : 0, iat);
    size_t capacity = femu_auth_record_size(sizeof(kIssuerPrefix), project_id.len, 0U, SIZE_MAX);
    uint8_t *issuer = capacity == 0U ? NULL : (uint8_t *)femu_arena_alloc(arena, capacity);
    if (issuer == NULL) {
      femu_sbuf_free(&pb);
      return false;
    }
    memcpy(issuer, kIssuerPrefix, sizeof(kIssuerPrefix) - 1U);
    if (project_id.len > 0U) memcpy(issuer + sizeof(kIssuerPrefix) - 1U, project_id.ptr, project_id.len);
    (void)femu_sbuf_puts(&pb, ",\"iss\":");
    (void)femu_sbuf_put_json_str(&pb, femu_slice_from_bytes(issuer, capacity - 1U));
    int an = snprintf(auth_time_text, sizeof(auth_time_text), ",\"auth_time\":%" PRId64, auth_time);
    (void)femu_sbuf_put(&pb, auth_time_text, (size_t)an);
  }
  if (u->email.len > 0U) {
    (void)femu_sbuf_puts(&pb, ",\"email\":");
    (void)femu_sbuf_put_json_str(&pb, u->email);
    (void)femu_sbuf_puts(&pb, u->email_verified ? ",\"email_verified\":true" : ",\"email_verified\":false");
  }
  if (u->phone_number.len > 0U) {
    (void)femu_sbuf_puts(&pb, ",\"phone_number\":");
    (void)femu_sbuf_put_json_str(&pb, u->phone_number);
  }
  bool strict = force_full_claims || svc->profile.kind == FEMU_PROFILE_STRICT;
  auth_put_strict_profile_claims(&pb, u, sign_in_provider, strict);
  femu_slice_t tenant = auth_tenant_current();
  /* A named session's tokens carry its lifecycle epoch first in `firebase` (claims.rs `write_firebase` 408-413). */
  char session_epoch[FEMU_SESSION_EPOCH_HEX + 1U];
  bool has_epoch = femu_session_epoch(svc, project_id, tenant, true, session_epoch);
  bool identities = femu_auth_show_identities(strict, svc->profile.kind == FEMU_PROFILE_EMULATOR);
  if (femu_auth_firebase_claim(sign_in_provider.len > 0U, identities, tenant.len > 0U, has_epoch)) {
    (void)femu_sbuf_puts(&pb, ",\"firebase\":{");
    if (has_epoch) {
      (void)femu_sbuf_puts(&pb, "\"fireemu_session_epoch\":\"");
      (void)femu_sbuf_puts(&pb, session_epoch);
      (void)femu_sbuf_puts(&pb, "\",");
    }
    if (identities) {
      auth_put_identities_claim(&pb, u);
      (void)femu_sbuf_put_byte(&pb, ',');
      if (sign_in_attributes != NULL && sign_in_attributes->u.object_val.count > 0U) {
        femu_slice_t attributes;
        if (femu_json_write(sign_in_attributes, arena, &attributes) != FEMU_JSON_OK) {
          femu_sbuf_free(&pb);
          return false;
        }
        (void)femu_sbuf_puts(&pb, "\"sign_in_attributes\":");
        (void)femu_sbuf_put(&pb, attributes.ptr, attributes.len);
        (void)femu_sbuf_put_byte(&pb, ',');
      }
    }
    (void)femu_sbuf_puts(&pb, "\"sign_in_provider\":");
    (void)femu_sbuf_put_json_str(&pb, sign_in_provider);
    if (second_factor != NULL && second_factor->kind.len > 0U) {
      (void)femu_sbuf_puts(&pb, ",\"sign_in_second_factor\":");
      (void)femu_sbuf_put_json_str(&pb, second_factor->kind);
      (void)femu_sbuf_puts(&pb, ",\"second_factor_identifier\":");
      (void)femu_sbuf_put_json_str(&pb, second_factor->enrollment_id);
    }
    /* A tenant's session names its tenant (`firebase.tenant`, actions#link-in-a). */
    if (tenant.len > 0U) {
      (void)femu_sbuf_puts(&pb, ",\"tenant\":");
      (void)femu_sbuf_put_json_str(&pb, tenant);
    }
    (void)femu_sbuf_put_byte(&pb, '}');
  }
  char tbuf[96];
  int tn = snprintf(tbuf, sizeof(tbuf), ",\"iat\":%" PRId64 ",\"exp\":%" PRId64, iat, exp);
  (void)femu_sbuf_put(&pb, tbuf, (size_t)tn);

  if (u->custom_claims != NULL && u->custom_claims->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < u->custom_claims->u.object_val.count; i++) {
      femu_slice_t ck = u->custom_claims->u.object_val.members[i].key;
      if (FEMU_AUTH_NAMED(ck, kAuthStandardClaims) ||
          auth_strict_claim_taken(u->email.len > 0U, u->phone_number.len > 0U,
                                  u->display_name.len > 0U, u->photo_url.len > 0U,
                                  strict && femu_slice_eq(sign_in_provider, femu_slice_from_cstr("anonymous")), ck.ptr, ck.len)) {
        continue;
      }
      if (session_claims_opt != NULL && session_claims_opt->kind == FEMU_JSON_OBJECT &&
          femu_json_object_get(session_claims_opt, ck) != NULL) {
        continue; /* `sessionClaims` overrides `customClaims` for the same key on this JWT */
      }
      femu_slice_t cv_json;
      if (femu_json_write(u->custom_claims->u.object_val.members[i].value, arena, &cv_json) != FEMU_JSON_OK) {
        femu_sbuf_free(&pb);
        return false;
      }
      (void)femu_sbuf_put_byte(&pb, ',');
      (void)femu_sbuf_put_json_str(&pb, ck);
      (void)femu_sbuf_put_byte(&pb, ':');
      (void)femu_sbuf_put(&pb, cv_json.ptr, cv_json.len);
    }
  }
  if (session_claims_opt != NULL && session_claims_opt->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < session_claims_opt->u.object_val.count; i++) {
      femu_slice_t ck = session_claims_opt->u.object_val.members[i].key;
      if (FEMU_AUTH_NAMED(ck, kAuthStandardClaims) ||
          auth_strict_claim_taken(u->email.len > 0U, u->phone_number.len > 0U,
                                  u->display_name.len > 0U, u->photo_url.len > 0U,
                                  strict && femu_slice_eq(sign_in_provider, femu_slice_from_cstr("anonymous")), ck.ptr, ck.len)) {
        continue;
      }
      femu_slice_t cv_json;
      if (femu_json_write(session_claims_opt->u.object_val.members[i].value, arena, &cv_json) != FEMU_JSON_OK) {
        femu_sbuf_free(&pb);
        return false;
      }
      (void)femu_sbuf_put_byte(&pb, ',');
      (void)femu_sbuf_put_json_str(&pb, ck);
      (void)femu_sbuf_put_byte(&pb, ':');
      (void)femu_sbuf_put(&pb, cv_json.ptr, cv_json.len);
    }
  }
  (void)femu_sbuf_put_byte(&pb, '}');

  femu_slice_t payload_json;
  if (!femu_sbuf_finish_arena(&pb, &payload_json)) return false;
  /* Unsigned, as the emulator profile issues it (`jwt.rs`, `encode_payload_shaped` without a signer). */
  if (!auth_encode_session_jwt(svc, true, payload_json, arena, out_id_tok)) return false;

  /* `rt.<uid>.<epoch>.<mac>`: the epoch is in the clear so that a token of a deleted account is still recognised
   * as this emulator's own (USER_NOT_FOUND, or TOKEN_EXPIRED once the identifier is taken again). A strict token is
   * `rt.<uid>.<epoch>.<issued>.<mac>`: the whole second it was issued in, which the account's `validSince` is
   * compared with (`validate_refresh_token`, store.rs 5498-5532). */
  if (out_refresh_tok == NULL) return true;
  uint64_t epoch = femu_auth_refresh_epoch(u->refresh_epoch, u->token_version);
  uint64_t issued_sec = iat > 0 ? (uint64_t)iat : 0ULL;
  const uint64_t *issued = strict ? &issued_sec : NULL;
  uint8_t mac[32];
  if (!auth_compute_scoped_refresh_mac(svc, tenant, auth_tenant_current_incarnation(), u->uid, epoch, issued, arena, mac)) {
    return false;
  }
  femu_slice_t b64_uid, b64_mac;
  if (femu_base64url_encode(u->uid, arena, &b64_uid) != FEMU_CRYPTO_OK ||
      femu_base64url_encode(femu_slice_from_bytes(mac, 16U), arena, &b64_mac) != FEMU_CRYPTO_OK) {
    return false;
  }
  char epoch_text[24];
  int en = snprintf(epoch_text, sizeof(epoch_text), "%" PRIu64, epoch);
  femu_sbuf_t rb;
  femu_sbuf_init(&rb, arena, 128U);
  /* A tenant's token is `t.<tenant>.<incarnation>.rt...`: the tenant it renews in (`refresh_token_tenant`). */
  if (!auth_put_refresh_tenant(&rb, tenant, arena)) {
    femu_sbuf_free(&rb);
    return false;
  }
  (void)femu_sbuf_puts(&rb, "rt.");
  (void)femu_sbuf_put(&rb, b64_uid.ptr, b64_uid.len);
  (void)femu_sbuf_put_byte(&rb, '.');
  (void)femu_sbuf_put(&rb, epoch_text, (size_t)en);
  (void)femu_sbuf_put_byte(&rb, '.');
  if (issued != NULL) {
    char issued_text[24];
    int in = snprintf(issued_text, sizeof(issued_text), "%" PRIu64, issued_sec);
    (void)femu_sbuf_put(&rb, issued_text, (size_t)in);
    (void)femu_sbuf_put_byte(&rb, '.');
  }
  /* Strict: a custom-token session's refresh token carries how the session was obtained,
   * `rt.<uid>.<epoch>.<issued>.<claims>.<mac>`: renewed ID tokens keep `sign_in_provider: custom` and the token's
   * developer claims (`RefreshSession.provider` / `.claims`). The reference keeps a session table; this token is
   * stateless, so the claims travel in it. Their MAC is keyed on the plain token's MAC, which such a token never
   * shows, so the claims can be neither changed nor dropped. */
  uint32_t claims_format = femu_auth_refresh_with_claims(strict, refreshed, femu_slice_eq(sign_in_provider, femu_slice_from_cstr("custom")));
  if (claims_format == 1U) {
    femu_slice_t session = femu_slice_from_cstr("{}");
    if (session_claims_opt != NULL && session_claims_opt->kind == FEMU_JSON_OBJECT &&
        femu_json_write(session_claims_opt, arena, &session) != FEMU_JSON_OK) {
      return false;
    }
    uint8_t session_mac[32];
    femu_slice_t b64_session, b64_session_mac;
    if (!auth_compute_refresh_session_mac(svc, mac, session, arena, session_mac) ||
        femu_base64url_encode(session, arena, &b64_session) != FEMU_CRYPTO_OK ||
        femu_base64url_encode(femu_slice_from_bytes(session_mac, 16U), arena, &b64_session_mac) != FEMU_CRYPTO_OK) {
      return false;
    }
    (void)femu_sbuf_put(&rb, b64_session.ptr, b64_session.len);
    (void)femu_sbuf_put_byte(&rb, '.');
    (void)femu_sbuf_put(&rb, b64_session_mac.ptr, b64_session_mac.len);
    return femu_sbuf_finish_arena(&rb, out_refresh_tok);
  }
  /* Keep the original field count. The version byte separates this MAC input from legacy custom claims (JSON objects). */
  if (sign_in_provider.len != 0U) {
    femu_slice_t record, session, encoded;
    femu_sbuf_t payload;
    femu_sbuf_init(&payload, arena, 128U);
    if (!auth_oidc_refresh_record(arena, sign_in_provider, sign_in_attributes,
                                  claims_format == 2U ? session_claims_opt : NULL,
                                  second_factor, &record) ||
        !femu_sbuf_put_byte(&payload, 1U) || !femu_sbuf_put(&payload, record.ptr, record.len) ||
        !femu_sbuf_finish_arena(&payload, &session) ||
        !auth_compute_refresh_session_mac(svc, mac, session, arena, mac) ||
        femu_base64url_encode(session, arena, &encoded) != FEMU_CRYPTO_OK ||
        femu_base64url_encode(femu_slice_from_bytes(mac, 16U), arena, &b64_mac) != FEMU_CRYPTO_OK) return false;
    (void)femu_sbuf_put(&rb, encoded.ptr, encoded.len);
    (void)femu_sbuf_put_byte(&rb, '~');
  }
  (void)femu_sbuf_put(&rb, b64_mac.ptr, b64_mac.len);
  return femu_sbuf_finish_arena(&rb, out_refresh_tok);
}

static bool issue_user_jwt_and_refresh_ex(const femu_services_t *svc,
                                          femu_slice_t project_id,
                                          const auth_user_rec_t *u,
                                          const femu_json_val_t *session_claims_opt,
                                          femu_slice_t sign_in_provider,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          femu_slice_t *out_id_tok,
                                          femu_slice_t *out_refresh_tok) {
  return issue_user_tokens_ex(svc, project_id, u, session_claims_opt, NULL, sign_in_provider, NULL, false, false, NULL, now, arena,
                           out_id_tok, out_refresh_tok);
}

static void auth_format_whole_second(int64_t ms, char out[FEMU_RFC3339_MAX_BYTES]) {
  int64_t sec = auth_millis_whole_second(ms);
  if (femu_format_rfc3339(femu_i128_from_sec_nanos(sec, 0U), false, out, NULL) != FEMU_CLOCK_OK) {
    strcpy(out, "1970-01-01T00:00:00Z");
  }
}

/* Signed blocking tokens carry epoch milliseconds. Other events use whole-second timestamps. The last sign-in is
 * absent while the account never signed in (reference `events.rs`, `user_record_json`). `signing_in` is the
 * view a blocking function gets: the sign-in in progress counts as the last one, and so does the creation. */
static bool serialize_auth_event_user_record(const auth_user_rec_t *u,
                                             bool signing_in,
                                             bool signed_token, bool email_link,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_json) {
  int64_t now_ms = auth_instant_millis(now);
  char rfc_created[FEMU_RFC3339_MAX_BYTES];
  char rfc_signed_in[FEMU_RFC3339_MAX_BYTES];
  int64_t created_at, login_at;
  bool has_signed_in = femu_auth_event_times(u->has_created_at, u->created_at_ms, u->has_last_login_at, u->last_login_at_ms,
                                              signing_in, signed_token, now_ms, &created_at, &login_at);
  if (!signed_token) {
    auth_format_whole_second(created_at, rfc_created);
    if (has_signed_in) auth_format_whole_second(login_at, rfc_signed_in);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"uid\":");
  (void)femu_sbuf_put_json_str(&b, u->uid);
  (void)femu_sbuf_puts(&b, ",\"email\":");
  if (u->email.len > 0U) (void)femu_sbuf_put_json_str(&b, u->email);
  else (void)femu_sbuf_puts(&b, "null");
  (void)femu_sbuf_puts(&b, u->email_verified ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
  (void)femu_sbuf_puts(&b, ",\"displayName\":");
  if (u->display_name.len > 0U) (void)femu_sbuf_put_json_str(&b, u->display_name);
  else (void)femu_sbuf_puts(&b, "null");
  (void)femu_sbuf_puts(&b, ",\"photoURL\":");
  if (u->photo_url.len > 0U) (void)femu_sbuf_put_json_str(&b, u->photo_url);
  else (void)femu_sbuf_puts(&b, "null");
  (void)femu_sbuf_puts(&b, ",\"phoneNumber\":");
  if (u->phone_number.len > 0U) (void)femu_sbuf_put_json_str(&b, u->phone_number);
  else (void)femu_sbuf_puts(&b, "null");
  (void)femu_sbuf_puts(&b, u->disabled ? ",\"disabled\":true" : ",\"disabled\":false");
  (void)femu_sbuf_puts(&b, ",\"metadata\":{\"creationTime\":");
  if (signed_token) {
    char millis[96];
    snprintf(millis, sizeof millis, "%" PRId64 ",\"lastSignInTime\":%" PRId64,
             created_at, login_at);
    (void)femu_sbuf_puts(&b, millis);
  } else {
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(rfc_created));
    if (has_signed_in) {
      (void)femu_sbuf_puts(&b, ",\"lastSignInTime\":");
      (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(rfc_signed_in));
    }
  }
  (void)femu_sbuf_puts(&b, "},\"providerData\":[");
  bool first_p = true;
  if (femu_auth_event_password_provider(u->email.len > 0U, u->password_hash.len > 0U, email_link)) {
    (void)femu_sbuf_puts(&b, "{\"uid\":");
    (void)femu_sbuf_put_json_str(&b, u->email);
    (void)femu_sbuf_puts(&b, ",\"providerId\":\"password\",\"email\":");
    (void)femu_sbuf_put_json_str(&b, u->email);
    (void)femu_sbuf_puts(&b, "}");
    first_p = false;
  }
  if (u->phone_number.len > 0U) {
    if (!first_p) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_puts(&b, "{\"uid\":");
    (void)femu_sbuf_put_json_str(&b, u->phone_number);
    (void)femu_sbuf_puts(&b, ",\"providerId\":\"phone\",\"phoneNumber\":");
    (void)femu_sbuf_put_json_str(&b, u->phone_number);
    (void)femu_sbuf_puts(&b, "}");
    first_p = false;
  }
  for (size_t i = 0U; i < u->provider_count; i++) {
    if (!first_p) (void)femu_sbuf_put_byte(&b, ',');
    first_p = false;
    (void)femu_sbuf_puts(&b, "{\"uid\":");
    (void)femu_sbuf_put_json_str(&b, u->providers[i].raw_id);
    (void)femu_sbuf_puts(&b, ",\"providerId\":");
    (void)femu_sbuf_put_json_str(&b, u->providers[i].provider_id);
    if (u->providers[i].email.len > 0U) {
      (void)femu_sbuf_puts(&b, ",\"email\":");
      (void)femu_sbuf_put_json_str(&b, u->providers[i].email);
    }
    if (signed_token) {
      const auth_idp_info_t *provider = &u->providers[i];
      auth_put_profile_str(&b, ",\"displayName\":", provider->display_name, provider->display_name_empty);
      auth_put_profile_str(&b, ",\"photoURL\":", provider->photo_url, provider->photo_url_empty);
    }
    (void)femu_sbuf_puts(&b, "}");
  }
  (void)femu_sbuf_puts(&b, "],\"customClaims\":");
  if (u->custom_claims != NULL && u->custom_claims->kind == FEMU_JSON_OBJECT) {
    femu_slice_t cj;
    if (femu_json_write(u->custom_claims, arena, &cj) == FEMU_JSON_OK) {
      (void)femu_sbuf_put(&b, cj.ptr, cj.len);
    } else {
      (void)femu_sbuf_puts(&b, "{}");
    }
  } else {
    (void)femu_sbuf_puts(&b, "{}");
  }
  femu_slice_t tenant = auth_tenant_current();
  if (signed_token && u->mfa_factors) {
    (void)femu_sbuf_puts(&b, ",\"mfaInfo\":");
    auth_put_mfa_info(&b, u->mfa_factors, false);
  }
  if (signed_token && tenant.len) {
    (void)femu_sbuf_puts(&b, ",\"tenantId\":");
    (void)femu_sbuf_put_json_str(&b, tenant);
  }
  (void)femu_sbuf_puts(&b, ",\"tokensValidAfterTime\":null}");
  return femu_sbuf_finish_arena(&b, out_json);
}

/* `from_custom_token` marks a user that `signInWithCustomToken` created, whom 2nd gen triggers do not see. */
static bool auth_stage_user_event(femu_services_t *svc,
                                  uint8_t kind,
                                  const auth_user_rec_t *u,
                                  bool from_custom_token,
                                  femu_i128_t now,
                                  femu_arena_t *arena) {
  if (svc->on_auth_stage_event == NULL || svc->auth_named_project_active) return true;
  femu_slice_t uev_json;
  if (!serialize_auth_event_user_record(u, false, false, false, now, arena, &uev_json)) return false;
  bool accepted = svc->on_auth_stage_event(svc->trigger_ctx, kind, uev_json, now, from_custom_token);
  uint32_t action = femu_auth_stage_outcome(accepted, svc->on_trigger_batch_abort != NULL);
  if (action == 2U) svc->on_trigger_batch_abort(svc->trigger_ctx);
  return action == 1U;
}

static void auth_commit_user_event(femu_services_t *svc) {
  if (svc->on_trigger_batch_commit != NULL && !svc->auth_named_project_active) {
    svc->on_trigger_batch_commit(svc->trigger_ctx);
  }
}

typedef struct {
  bool has_display_name;
  femu_slice_t display_name;
  bool has_photo_url;
  femu_slice_t photo_url;
  bool has_disabled;
  bool disabled;
  bool has_email_verified;
  bool email_verified;
  femu_slice_t custom_attributes_text;
  bool has_custom_claims;
  const femu_json_val_t *custom_claims;
} auth_blocking_delta_t;

static void auth_apply_blocking_delta(auth_user_rec_t *u, const auth_blocking_delta_t *d) {
  if (!u || !d) return;
  if (d->has_display_name) u->display_name = d->display_name;
  if (d->has_photo_url) u->photo_url = d->photo_url;
  femu_auth_apply_flags(d->has_disabled, d->has_disabled && d->disabled, d->has_email_verified, d->has_email_verified && d->email_verified,
                        &u->disabled, &u->email_verified);
  if (d->has_custom_claims) {
    u->custom_claims = d->custom_claims;
    u->custom_attributes_text = d->custom_attributes_text;
  }
}

/* Returns `true` if allowed (modifying `u` / `*out_session_claims` / `*out_delta` per returned overrides);
 * returns `false` and writes Identity Toolkit blocking error response if rejected or malformed. */
#define FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS 1000U


/* JavaScript truthiness of a member (`blocking_truthy`). */
static bool auth_blocking_truthy(const femu_json_val_t *v) {
  if (v == NULL) return false;
  switch (v->kind) {
    case FEMU_JSON_NULL: return false;
    case FEMU_JSON_BOOL: return v->u.bool_val;
    case FEMU_JSON_INT64: return v->u.int64_val != 0LL;
    case FEMU_JSON_DOUBLE: return v->u.double_val != 0.0 && v->u.double_val == v->u.double_val;
    case FEMU_JSON_STRING: return v->u.str_val.len > 0U;
    default: return true;
  }
}

/* A finite double as `String(number)` writes it (ECMAScript Number::toString): the shortest digits that
 * read back as the same value, plain between 1e-6 and 1e21, exponent form outside. */
static size_t auth_js_number_text(double d, char out[40]) {
  if (d == 0.0) {
    out[0] = '0';
    out[1] = '\0';
    return 1U;
  }
  char sci[40] = {0}; /* Without a C locale it stays empty and the text is "0". */
  /* 17 significant digits always read back. */
  for (int prec = 0; prec < 17; prec++) {
    if (femu_json_snprintf_e(sci, sizeof(sci), prec, d) < 0) break;
    double back = 0.0;
    if (femu_parse_f64((const uint8_t *)sci, strlen(sci), &back) && back == d) break;
  }
  /* sci = [-]D[.DDD]e[+-]XX */
  const char *p = sci;
  size_t o = 0U;
  if (*p == '-') out[o++] = *p++;
  uint8_t digits[20] = {0};
  size_t k = 0U;
  for (; *p != 'e' && *p != '\0'; p++) {
    if (*p != '.' && k < sizeof(digits)) digits[k++] = (uint8_t)*p;
  }
  if (k == 0U) {
    out[o++] = '0';
  } else {
    int n = *p == 'e' ? atoi(p + 1) + 1 : 1;
    uint32_t notation = femu_auth_js_notation(n, k);
    size_t length = femu_auth_js_digits_len(n, k, notation);
    for (size_t i = 0U; i < length && o < 39U; i++) out[o++] = (char)femu_auth_js_digit(digits, k, n, notation, i);
    if (notation == 3U) {
      int suffix = snprintf(out + o, 40U - o, "e%c%d", n - 1 < 0 ? '-' : '+', n - 1 < 0 ? 1 - n : n - 1);
      o += femu_auth_formatted_size(suffix, 40U - o);
    }
  }
  out[o] = '\0';
  return o;
}

/* Length of the compact JSON text of `v` with numbers as JavaScript writes them: in UTF-16 units (each code
 * point one unit, each four-byte one two), which is `JSON.stringify(v).length`, or in UTF-8 bytes. */
static bool auth_json_text_len(const femu_json_val_t *v, bool utf8_bytes, femu_arena_t *arena, size_t *out_len) {
  size_t n = 0U;
  switch (v->kind) {
    case FEMU_JSON_DOUBLE: {
      char text[40];
      n = auth_js_number_text(v->u.double_val, text);
      break;
    }
    case FEMU_JSON_ARRAY:
      n = femu_auth_js_container(v->u.array_val.count, SIZE_MAX);
      if (n == 0U) return false;
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        size_t item = 0U;
        if (!auth_json_text_len(&v->u.array_val.items[i], utf8_bytes, arena, &item)) return false;
        n = femu_auth_record_size(n, item, 0U, SIZE_MAX);
        if (n == 0U) return false;
      }
      break;
    case FEMU_JSON_OBJECT:
      n = femu_auth_js_container(v->u.object_val.count, SIZE_MAX);
      if (n == 0U) return false;
      for (size_t i = 0U; i < v->u.object_val.count; i++) {
        femu_json_val_t key_val;
        memset(&key_val, 0, sizeof(key_val));
        key_val.kind = FEMU_JSON_STRING;
        key_val.u.str_val = v->u.object_val.members[i].key;
        size_t kl = 0U, vl = 0U;
        if (!auth_json_text_len(&key_val, utf8_bytes, arena, &kl) ||
            !auth_json_text_len(v->u.object_val.members[i].value, utf8_bytes, arena, &vl)) {
          return false;
        }
        n = femu_auth_js_member(n, kl, vl, false, SIZE_MAX);
        if (n == 0U) return false;
      }
      break;
    default: {
      femu_slice_t text;
      if (femu_json_write(v, arena, &text) != FEMU_JSON_OK) return false;
      if (utf8_bytes) {
        n = text.len;
        break;
      }
      if (text.len > UINT64_MAX / 4U) return false;
      uint64_t units = femu_auth_utf16_units(text.ptr, text.len);
      if (units > SIZE_MAX) return false;
      n = (size_t)units;
      break;
    }
  }
  *out_len = n;
  return true;
}

/* A text member of a blocking answer (`blocking_string`): a string, a number or boolean as its text,
 * anything else (absent, null, array, object) clears it. Returns `false` only when out of memory. */
static bool auth_blocking_string(const femu_json_val_t *v, femu_arena_t *arena, femu_slice_t *out) {
  _Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_BOOL == 1 && FEMU_JSON_INT64 == 2 && FEMU_JSON_DOUBLE == 3 && FEMU_JSON_STRING == 4,
                 "The hook projection follows the JSON scalar tags");
  uint32_t action = femu_auth_hook_text(v != NULL ? v->kind : FEMU_JSON_NULL, v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val);
  *out = femu_slice_from_cstr("");
  if (action == 5U) {
    *out = v->u.str_val;
    return true;
  }
  if (action == 1U || action == 2U) {
    *out = femu_slice_from_cstr(action == 1U ? "true" : "false");
    return true;
  }
  if (action == 3U) return femu_json_write(v, arena, out) == FEMU_JSON_OK;
  if (action == 4U) {
    char text[40];
    size_t n = auth_js_number_text(v->u.double_val, text);
    *out = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, n));
    return out->ptr != NULL;
  }
  return true;
}

/* A claims member of a blocking answer (`blocking_claims`): an object of at most 1000 characters with no
 * reserved name. Writes the reason into `why` when it is not; returns `false` only when out of memory. */
static bool auth_blocking_claims(const femu_json_val_t *v,
                                 const char *field,
                                 femu_arena_t *arena,
                                 const femu_json_val_t **out_claims,
                                 size_t *out_js_len,
                                 char *why,
                                 size_t why_cap) {
  bool object = v != NULL && v->kind == FEMU_JSON_OBJECT;
  if (object && !auth_json_text_len(v, false, arena, out_js_len)) return false;
  uint32_t violation = femu_auth_claim_limit(object, object ? *out_js_len : 0U, FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS);
  if (violation == 1U) {
    snprintf(why, why_cap, "Response has malformed %s.", field);
    return true;
  }
  if (violation == 2U) {
    snprintf(why, why_cap, "The %s payload should not exceed %u characters.", field,
             (unsigned)FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS);
    return true;
  }
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    femu_slice_t name = v->u.object_val.members[i].key;
    if (FEMU_AUTH_NAMED(name, kAuthBlockingReservedClaims)) {
      snprintf(why, why_cap, "Invalid %s: claim name \"%.*s\" is reserved.", field, (int)name.len, (const char *)name.ptr);
      return true;
    }
  }
  femu_json_val_t *box = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
  if (box == NULL) return false;
  *box = *v;
  *out_claims = box;
  return true;
}

/* Length of `JSON.stringify({...custom, ...session})`. */
static bool auth_merged_claims_js_len(const femu_json_val_t *custom,
                                      const femu_json_val_t *session,
                                      femu_arena_t *arena,
                                      size_t *out_len) {
  size_t total = 2U; /* braces */
  bool comma = false;
  for (int pass = 0; pass < 2; pass++) {
    const femu_json_val_t *obj = pass == 0 ? custom : session;
    for (size_t i = 0U; i < obj->u.object_val.count; i++) {
      femu_slice_t name = obj->u.object_val.members[i].key;
      if (pass == 0 && femu_json_object_get(session, name) != NULL) continue;
      femu_json_val_t key_val;
      memset(&key_val, 0, sizeof(key_val));
      key_val.kind = FEMU_JSON_STRING;
      key_val.u.str_val = name;
      size_t kl = 0U, vl = 0U;
      if (!auth_json_text_len(&key_val, false, arena, &kl) ||
          !auth_json_text_len(obj->u.object_val.members[i].value, false, arena, &vl)) {
        return false;
      }
      total = femu_auth_js_member(total, kl, vl, comma, SIZE_MAX);
      if (total == 0U) return false;
      comma = true;
    }
  }
  *out_len = total;
  return true;
}

/* A Blocking function's failure as production answers it (`BlockingFunctionFailure::response`, identity_toolkit.rs
 * 300-375): Identity Platform's own seven-second deadline is a 400 naming it; a 429 or 5xx answer (the function's
 * own timeout, 504, included) is masked behind an opaque 503 whose reason is `backendError`; any other refusal is a
 * 400 embedding the function's error body. */
static bool auth_reply_strict_blocking_refusal(femu_arena_t *arena,
                                               uint16_t function_status,
                                               const char *status_name,
                                               const char *message,
                                               uint16_t *out_status,
                                               const char **out_reason,
                                               const char **out_content_type,
                                               femu_slice_t *out_body) {
  static const char kDeadline[] = "Cloud function deadline exceeded.";
  bool deadline = function_status == 400U && strcmp(status_name, "DEADLINE_EXCEEDED") == 0;
  uint32_t refusal = femu_auth_hook_refusal(function_status, deadline, deadline && strcmp(message, kDeadline) == 0);
  if (refusal == 1U) {
    return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : Cloud function deadline exceeded.", AUTH_OUT);
  }
  if (refusal == 2U) {
    static const char kMasked[] =
        "{\"error\":{\"code\":503,\"message\":\"Error code: 47\",\"errors\":[{\"message\":\"Error code: 47\",\"domain\":"
        "\"global\",\"reason\":\"backendError\"}]}}";
    *out_status = 503U;
    *out_reason = "Service Unavailable";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr(kMasked);
    return true;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "BLOCKING_FUNCTION_ERROR_RESPONSE : HTTP Cloud Function returned an error: {\"error\":{\"message\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(message[0] != '\0' ? message : "An unexpected error occurred."));
  (void)femu_sbuf_puts(&b, ",\"status\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(status_name[0] != '\0' ? status_name : "INVALID_ARGUMENT"));
  (void)femu_sbuf_puts(&b, "}}");
  femu_slice_t text;
  if (!femu_sbuf_finish_arena(&b, &text)) return auth_reply_oom(arena, AUTH_OUT);
  size_t capacity = femu_auth_record_size(1U, text.len, 0U, SIZE_MAX);
  if (capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
  char *msg = (char *)femu_arena_alloc(arena, capacity);
  if (msg == NULL) return auth_reply_oom(arena, AUTH_OUT);
  memcpy(msg, text.ptr, text.len);
  msg[text.len] = '\0';
  return auth_reply_invalid(arena, msg, AUTH_OUT);
}

static bool auth_run_blocking_hook_classified(femu_services_t *svc,
                                              uint8_t blocking_kind,
                                              auth_user_rec_t *u,
                                              femu_slice_t ctx_json,
                                              femu_i128_t now,
                                              femu_arena_t *arena,
                                              const femu_json_val_t **out_session_claims,
                                              bool *out_modified_user,
                                              auth_blocking_delta_t *out_delta,
                                              bool *out_function_refused,
                                              uint16_t *out_status,
                                              const char **out_reason,
                                              const char **out_content_type,
                                              femu_slice_t *out_body) {
  /* `*out_function_refused` tells a refusal by the function itself (it threw, or answered nothing usable)
   * from a response this side could not apply; only the former keeps a newly created account. */
  if (out_function_refused) *out_function_refused = false;
  if (out_modified_user) *out_modified_user = false;
  if (out_delta) memset(out_delta, 0, sizeof(*out_delta));
  if (svc->on_auth_blocking == NULL || svc->auth_named_project_active) return true;

  femu_slice_t uev_json = femu_slice_from_cstr("{}");
  bool token_record = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool email_link = false;
  if (token_record && u && !u->password_hash.len && u->email.len) {
    femu_json_val_t context;
    if (femu_json_parse(ctx_json, arena, &context) == FEMU_JSON_OK)
      email_link = femu_slice_eq(auth_json_str_member(&context, "signInMethod"), femu_slice_from_cstr("emailLink"));
  }
  if (u != NULL && !serialize_auth_event_user_record(u, true, token_record, email_link, now, arena, &uev_json)) {
    (void)femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    return false;
  }

  const size_t kOverridesCap = FEMU_AUTH_BLOCKING_RESPONSE_LIMIT;
  char *overrides_buf = (char *)femu_arena_alloc(arena, kOverridesCap);
  if (overrides_buf == NULL) {
    (void)femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    return false;
  }
  overrides_buf[0] = '\0';

  auth_tenant_suspend_t saved_tenant;
  if (!auth_tenant_suspend_for_blocking(svc, arena, &saved_tenant)) {
    (void)femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    return false;
  }

  uint16_t b_http = 200U;
  char b_err_status[64] = {0};
  char b_err_msg[512] = {0};
  bool hook_ok = svc->on_auth_blocking(svc->trigger_ctx,
                                       blocking_kind,
                                       uev_json,
                                       ctx_json,
                                       &b_http,
                                       b_err_status,
                                       sizeof(b_err_status),
                                       b_err_msg,
                                       sizeof(b_err_msg),
                                       overrides_buf,
                                       kOverridesCap);
  bool tenant_gone = false;
  bool resumed = auth_tenant_resume_after_blocking(svc, arena, &saved_tenant, &tenant_gone);
  if (!resumed) {
    if (tenant_gone) {
      (void)auth_reply_invalid(arena, "TENANT_DELETED", AUTH_OUT);
    } else {
      (void)femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    return false;
  }
  if (!hook_ok) {
    if (out_function_refused) *out_function_refused = true;
    uint16_t status = femu_auth_hook_status(svc->profile.kind == FEMU_PROFILE_STRICT, b_http, FEMU_SVC_AUTH_BLOCKING_CAPACITY);
    if (status == 0U) {
      (void)auth_reply_strict_blocking_refusal(arena, b_http, b_err_status, b_err_msg, AUTH_OUT);
      return false;
    }
    char full_msg[768];
    snprintf(full_msg,
             sizeof(full_msg),
             "BLOCKING_FUNCTION_ERROR_RESPONSE : HTTPCloudFunction returned an error: %s (%s)",
             b_err_msg[0] ? b_err_msg : "An unexpected error occurred.",
             b_err_status[0] ? b_err_status : "UNAVAILABLE");
    (void)femu_services_reply_json_err(arena,
                                       status,
                                       status >= 500U ? "Service Unavailable" : "Bad Request",
                                       b_err_status[0] ? b_err_status : "INVALID_ARGUMENT",
                                       full_msg,
                                       out_status,
                                       out_reason,
                                       out_content_type,
                                       out_body);
    if (out_function_refused) *out_function_refused = true;
    return false;
  }

  /* Strict fail-closed validation of `200 OK` Blocking Auth JSON payload */
  size_t ov_len = strlen(overrides_buf);
  femu_json_val_t jroot;
  femu_json_err_t ov_err =
      ov_len == 0U ? FEMU_JSON_ERR_EOF
                   : femu_json_parse(femu_slice_from_bytes((const uint8_t *)overrides_buf, ov_len), arena, &jroot);
  if (ov_err == FEMU_JSON_ERR_OOM) {
    /* Running out of memory here is this side's failure, not the function's refusal. */
    (void)femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    return false;
  }
  if (ov_err != FEMU_JSON_OK || jroot.kind != FEMU_JSON_OBJECT) {
    (void)femu_services_reply_json_err(
        arena,
        503U,
        "Service Unavailable",
        "UNAVAILABLE",
        "BLOCKING_FUNCTION_ERROR_RESPONSE : HTTPCloudFunction returned an error: Invalid blocking response (UNAVAILABLE)",
        out_status,
        out_reason,
        out_content_type,
        out_body);
    if (out_function_refused) *out_function_refused = true;
    return false;
  }

  femu_slice_t action = auth_json_str_member(&jroot, "recaptchaActionOverride");
  if (femu_auth_sms_denied(blocking_kind, femu_slice_eq(action, femu_slice_from_cstr("BLOCK")))) {
    (void)auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : SMS blocked by reCAPTCHA override", AUTH_OUT);
    return false;
  }

  const femu_json_val_t *jur = femu_json_object_get(&jroot, femu_slice_from_cstr("userRecord"));
  if (jur == NULL) return true;
  /* From here on the function answered but its answer may not be applicable: a 400 that creates nothing
   * (reference `apply_blocking_response`, answered with `error(400, &reason)`). */
  char why[160];
  why[0] = '\0';
  auth_blocking_delta_t delta;
  memset(&delta, 0, sizeof(delta));
  bool mod = false;
  const femu_json_val_t *custom_claims = NULL;
  const femu_json_val_t *session_claims = NULL;
  size_t custom_len = 0U, session_len = 0U;
  const femu_json_val_t *jmask = femu_json_object_get(jur, femu_slice_from_cstr("updateMask"));
  uint32_t invalid_mask = femu_auth_hook_mask(jur->kind == FEMU_JSON_OBJECT, jmask != NULL && jmask->kind == FEMU_JSON_STRING);
  if (invalid_mask == 1U) {
    snprintf(why, sizeof(why), "Response userRecord must be an object.");
  } else if (invalid_mask == 2U) {
    snprintf(why, sizeof(why), "Response UserRecord is missing updateMask.");
  }
  femu_slice_t mask = why[0] == '\0' ? jmask->u.str_val : femu_slice_from_cstr("");
  for (size_t at = 0U; why[0] == '\0' && at <= mask.len;) {
    size_t end = femu_svc_find(mask.ptr, at, mask.len, (uint8_t)',');
    size_t lo, hi;
    femu_auth_mask_trim(mask.ptr, at, end, &lo, &hi);
    femu_slice_t field = femu_slice_from_bytes(mask.ptr + lo, hi - lo);
    at = end + 1U;
    const femu_json_val_t *jv = femu_json_object_get(jur, field);
    if (femu_slice_eq(field, femu_slice_from_cstr("displayName"))) {
      delta.has_display_name = true;
      if (!auth_blocking_string(jv, arena, &delta.display_name)) goto oom;
      mod = true;
    } else if (femu_slice_eq(field, femu_slice_from_cstr("photoUrl"))) {
      delta.has_photo_url = true;
      if (!auth_blocking_string(jv, arena, &delta.photo_url)) goto oom;
      mod = true;
    } else if (femu_slice_eq(field, femu_slice_from_cstr("disabled"))) {
      delta.has_disabled = true;
      delta.disabled = auth_blocking_truthy(jv);
      mod = true;
    } else if (femu_slice_eq(field, femu_slice_from_cstr("emailVerified"))) {
      delta.has_email_verified = true;
      delta.email_verified = auth_blocking_truthy(jv);
      mod = true;
    } else if (femu_slice_eq(field, femu_slice_from_cstr("customClaims"))) {
      if (!auth_blocking_claims(jv, "customClaims", arena, &custom_claims, &custom_len, why, sizeof(why))) goto oom;
      /* Stored claims are bounded in bytes as well (`set_custom_claims` -> AUTH-LIMIT-CUSTOM-CLAIMS-BYTES):
       * text within 1000 characters can still be over 1000 bytes of UTF-8. */
      if (why[0] == '\0') {
        size_t stored_bytes = 0U;
        if (!auth_json_text_len(custom_claims, true, arena, &stored_bytes)) goto oom;
        if (stored_bytes > FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS) {
          snprintf(why, sizeof(why), "Invalid customClaims: AUTH-LIMIT-CUSTOM-CLAIMS-BYTES: %zu exceeds maximum %u.",
                   stored_bytes, (unsigned)FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS);
        }
      }
    } else if (blocking_kind == 1U && femu_slice_eq(field, femu_slice_from_cstr("sessionClaims"))) {
      if (!auth_blocking_claims(jv, "sessionClaims", arena, &session_claims, &session_len, why, sizeof(why))) goto oom;
    }
  }
  if (why[0] == '\0' && custom_claims != NULL && session_claims != NULL) {
    /* The merged object's length: both texts, one pair of braces less, a comma more unless one is empty,
     * and without the members of customClaims that sessionClaims overrides. */
    size_t merged = 0U;
    if (!auth_merged_claims_js_len(custom_claims, session_claims, arena, &merged)) goto oom;
    if (merged > FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS) {
      snprintf(why, sizeof(why), "The customClaims and sessionClaims payloads should not exceed %u characters combined.",
               (unsigned)FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS);
    }
  }
  if (why[0] != '\0') {
    char msg[224];
    snprintf(msg, sizeof(msg), "BLOCKING_FUNCTION_ERROR_RESPONSE : ((%s))", why);
    (void)auth_reply_invalid(arena, msg,
                                       out_status, out_reason, out_content_type, out_body);
    return false;
  }
  if (custom_claims != NULL) {
    delta.has_custom_claims = true;
    delta.custom_claims = custom_claims;
    /* The runner preserves JSON.stringify order for the Admin customAttributes string. */
    femu_slice_t original = auth_json_str_member(&jroot, "fireemuCustomClaimsText");
    if (original.len) {
      femu_json_val_t parsed;
      femu_slice_t a, b;
      if (femu_json_parse(original, arena, &parsed) == FEMU_JSON_OK &&
          femu_json_write(&parsed, arena, &a) == FEMU_JSON_OK &&
          femu_json_write(custom_claims, arena, &b) == FEMU_JSON_OK && femu_slice_eq(a, b))
        delta.custom_attributes_text = original;
    }
    mod = true;
  }
  if (session_claims != NULL && out_session_claims != NULL) *out_session_claims = session_claims;
  if (u != NULL && mod) {
    auth_apply_blocking_delta(u, &delta);
    if (out_modified_user) *out_modified_user = true;
  }
  if (out_delta) *out_delta = delta;
  return true;
oom:
  (void)femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  return false;
}

/* beforeSignIn's refusal of a sign-in that created its account. Identity Platform creates the account
 * before it runs beforeSignIn, so the account is kept and only the session is withheld (reference
 * `identity_toolkit.rs`: `new_account_refusal`, `keep_refused_new_account`). */
typedef struct {
  bool refused;
  uint16_t status;
  const char *reason;
  const char *content_type;
  femu_slice_t body;
} auth_new_account_refusal_t;

/* Runs beforeSignIn. Returns `false` when the request ends here with the response already written. A
 * refusal by the function of a NEW account returns `true` with `refusal->refused` set: the caller goes on
 * to create the account and then answers with `auth_reply_kept_new_account`. */
static bool auth_run_before_sign_in_with_ctx(femu_services_t *svc,
                                             bool is_new_account,
                                             auth_user_rec_t *u,
                                             femu_slice_t ctx_json,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             const femu_json_val_t **out_session_claims,
                                             auth_blocking_delta_t *out_delta,
                                             auth_new_account_refusal_t *refusal,
                                             uint16_t *out_status,
                                             const char **out_reason,
                                             const char **out_content_type,
                                             femu_slice_t *out_body) {
  memset(refusal, 0, sizeof(*refusal));
  bool function_refused = false;
  bool accepted = auth_run_blocking_hook_classified(
          svc, 1U, u, ctx_json,
          now, arena, out_session_claims, NULL, out_delta, &function_refused,
          out_status, out_reason, out_content_type, out_body);
  uint32_t outcome = femu_auth_sign_in_result(accepted, is_new_account, function_refused);
  if (outcome != 2U) return outcome == 1U;
  refusal->refused = true;
  refusal->status = *out_status;
  refusal->reason = *out_reason;
  refusal->content_type = *out_content_type;
  refusal->body = *out_body;
  return true;
}

/* Google's fixture profile is a projection of the assertion. Never forward the encoded credential here. */
static bool auth_blocking_profile(femu_arena_t *arena, femu_slice_t provider, const femu_json_val_t *claims,
                                  femu_slice_t *out) {
  if (!femu_slice_eq(provider, femu_slice_from_cstr("google.com")))
    return femu_json_write(claims, arena, out) == FEMU_JSON_OK;
  static const char *const keys[] = {"email", "family_name", "given_name", "granted_scopes", "id",
                                     "locale", "name", "picture", "verified_email"};
  femu_json_val_t values[9] = {0};
  femu_json_member_t members[9];
  for (size_t i = 0; i < 9; ++i) {
    members[i].key = femu_slice_from_cstr(keys[i]);
    members[i].value = &values[i];
    const femu_json_val_t *v = femu_json_object_get(claims, members[i].key);
    if (femu_auth_hook_profile_field(i, v != NULL, v != NULL && v->kind == FEMU_JSON_STRING)) values[i] = *v;
  }
  bool email = values[0].kind == FEMU_JSON_STRING;
  if (email) {
    femu_slice_t key = auth_email_key(arena, values[0].u.str_val);
    if (!key.ptr) return false;
    values[0].u.str_val = auth_stored_email(key);
  }
  values[3].kind = values[4].kind = values[5].kind = FEMU_JSON_STRING;
  values[3].u.str_val = femu_slice_from_cstr(email
      ? "openid https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email"
      : "openid https://www.googleapis.com/auth/userinfo.profile");
  values[4].u.str_val = auth_json_str_member(claims, "sub");
  values[5].u.str_val = femu_slice_from_cstr("en");
  const femu_json_val_t *verified = femu_json_object_get(claims, femu_slice_from_cstr("email_verified"));
  values[8].kind = FEMU_JSON_BOOL;
  values[8].u.bool_val = verified && verified->kind == FEMU_JSON_BOOL && verified->u.bool_val;
  femu_json_val_t profile = {.kind = FEMU_JSON_OBJECT, .u.object_val = {members, 9}};
  return femu_json_write(&profile, arena, out) == FEMU_JSON_OK;
}

static bool auth_build_idp_blocking_ctx(femu_arena_t *arena,
                                        const char *event_type,
                                        femu_slice_t provider_id,
                                        femu_slice_t id_tok,
                                        femu_slice_t acc_tok,
                                        femu_slice_t ref_tok,
                                        femu_slice_t profile,
                                        femu_slice_t *out) {
  femu_sbuf_t sb;
  femu_sbuf_init(&sb, arena, 256U);
  femu_sbuf_puts(&sb, "{\"eventType\":\"");
  femu_sbuf_puts(&sb, event_type);
  femu_sbuf_puts(&sb, "\"");
  femu_sbuf_puts(&sb, ",\"signInMethod\":");
  femu_sbuf_put_json_str(&sb, provider_id);
  if (profile.len) {
    femu_sbuf_puts(&sb, ",\"rawUserInfo\":");
    femu_sbuf_put_json_str(&sb, profile);
  }
  if (femu_auth_hook_credential(id_tok.len, acc_tok.len, ref_tok.len)) {
    femu_sbuf_puts(&sb, ",\"credential\":{\"providerId\":");
    femu_sbuf_put_json_str(&sb, provider_id);
    if (id_tok.len > 0U) {
      femu_sbuf_puts(&sb, ",\"idToken\":");
      femu_sbuf_put_json_str(&sb, id_tok);
    }
    if (acc_tok.len > 0U) {
      femu_sbuf_puts(&sb, ",\"accessToken\":");
      femu_sbuf_put_json_str(&sb, acc_tok);
    }
    if (ref_tok.len > 0U) {
      femu_sbuf_puts(&sb, ",\"refreshToken\":");
      femu_sbuf_put_json_str(&sb, ref_tok);
    }
    femu_sbuf_puts(&sb, "}");
  }
  femu_sbuf_puts(&sb, "}");
  return femu_sbuf_finish_arena(&sb, out);
}

static bool auth_reply_kept_new_account(const auth_new_account_refusal_t *refusal,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body) {
  if (!refusal->refused) {
    return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
  }
  *out_status = refusal->status;
  *out_reason = refusal->reason;
  *out_content_type = refusal->content_type;
  *out_body = refusal->body;
  return true;
}

/* ECMAScript `StringToNumber` (`jwt.rs`, `string_to_number`); `false` for NaN. A radix literal wider than 53
 * bits is rounded once with ties to even, matching `radix_to_f64`. */
static bool auth_js_string_number(femu_slice_t text, double *out) {
  const uint8_t *p = text.ptr;
  size_t n = text.len;
  size_t k;
  while (n > 0U && (k = auth_js_space_len(p, n)) > 0U) {
    p += k;
    n -= k;
  }
  while (n > 0U) {
    size_t back = 0U;
    for (size_t w = 1U; w <= 3U && w <= n; w++) {
      if (auth_js_space_len(p + n - w, w) == w) {
        back = w;
        break;
      }
    }
    if (back == 0U) break;
    n -= back;
  }
  if (n == 0U) {
    *out = 0.0;
    return true;
  }
  femu_slice_t t = femu_slice_from_bytes(p, n);
  if (femu_slice_eq(t, femu_slice_from_cstr("Infinity")) || femu_slice_eq(t, femu_slice_from_cstr("+Infinity"))) {
    *out = INFINITY;
    return true;
  }
  if (femu_slice_eq(t, femu_slice_from_cstr("-Infinity"))) {
    *out = -INFINITY;
    return true;
  }
  uint32_t base = n >= 2U ? femu_auth_js_base(p[0], p[1]) : 0U;
  if (base != 0U) {
    if (n == 2U) return false;
    uint32_t bits_per_digit = base == 16U ? 4U : (base == 8U ? 3U : 1U);
    uint64_t head = 0ULL;
    size_t sig_bits = 0U;
    size_t extra = 0U;
    bool round_bit = false;
    bool sticky = false;
    for (size_t i = 2U; i < n; i++) {
      uint32_t d = femu_auth_js_value(p[i], base);
      if (d >= base) return false;
      for (uint32_t s = bits_per_digit; s > 0U; s--) {
        uint32_t bit = (d >> (s - 1U)) & 1U;
        if (sig_bits == 0U) {
          if (bit != 0U) {
            head = 1ULL;
            sig_bits = 1U;
          }
        } else if (sig_bits < 53U) {
          head = (head << 1U) | (uint64_t)bit;
          sig_bits++;
        } else if (sig_bits == 53U) {
          round_bit = bit != 0U;
          sig_bits = 54U;
          extra = 1U;
        } else {
          if (bit != 0U) sticky = true;
          if (extra <= 4096U) extra++;
        }
      }
    }
    if (sig_bits == 0U) {
      *out = 0.0;
      return true;
    }
    if (sig_bits <= 53U) {
      *out = (double)head;
      return true;
    }
    uint64_t mantissa = (round_bit && (sticky || (head & 1ULL) != 0ULL)) ? (head + 1ULL) : head;
    if (extra > 4096U) {
      *out = INFINITY;
      return true;
    }
    *out = ldexp((double)mantissa, (int)extra);
    return true;
  }
  /* The decimal literal (the reference's `mantissa_ok` and `text.parse::<f64>()`): a sign, digits with an optional
   * fraction (at least one digit) and an optional exponent. A letter other than `e` is refused here, since Rust's
   * parse also reads `inf`, `infinity` and `nan`. */
  if (!femu_auth_js_decimal(p, n)) return false;
  return femu_parse_f64(p, n, out);
}

/* ECMAScript `Number(value)` of a claim (`jwt.rs`, `js_number`); `false` for NaN. `null` is 0, a boolean 0 or 1,
 * a string is read as a number, an array as its elements joined with commas (so only an empty one or one of a
 * single element can be a number) and an object is NaN. */
static bool auth_js_number(const femu_json_val_t *v, double *out) {
  if (v == NULL) return false;
  switch (v->kind) {
    case FEMU_JSON_NULL:
      *out = 0.0;
      return true;
    case FEMU_JSON_BOOL:
      *out = v->u.bool_val ? 1.0 : 0.0;
      return true;
    case FEMU_JSON_INT64:
      *out = (double)v->u.int64_val;
      return true;
    case FEMU_JSON_DOUBLE:
      *out = v->u.double_val;
      return true;
    case FEMU_JSON_STRING:
      return auth_js_string_number(v->u.str_val, out);
    case FEMU_JSON_ARRAY: {
      _Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_BOOL == 1 && FEMU_JSON_OBJECT == 6, "Singleton coercion uses the JSON tags");
      const femu_json_val_t *only = v->u.array_val.count == 1U ? &v->u.array_val.items[0] : NULL;
      uint32_t action = femu_auth_js_array(v->u.array_val.count, only != NULL ? only->kind : FEMU_JSON_NULL);
      if (action == 0U) return false;
      if (action == 1U) {
        *out = 0.0;
        return true;
      }
      return auth_js_number(only, out);
    }
    default:
      return false;
  }
}

/* Identity Toolkit's allowance past `exp` (`IDENTITY_TOOLKIT_EXPIRY_LEEWAY_SECONDS`). */
#define AUTH_ID_TOKEN_EXPIRY_LEEWAY_SECONDS 300

/* The account an ID token names, judged as Identity Toolkit judges it in the emulator profile (`jwt.rs`,
 * `verify_id_token_decoded_with_leeway` under `FutureClaims::Accept`, `jwt_error`):
 *   - an unsigned token whose `iss` is `https://securetoken.google.com/<project>`, whose `aud` is `project`, which
 *     names no tenant, and which is not 300 seconds past `exp` (any `Number(exp)`; none never expires), with a
 *     string `sub`; else INVALID_ID_TOKEN;
 *   - an existing account (USER_NOT_FOUND), not disabled (USER_DISABLED), and, when it has the emulator's
 *     `validSince`, a token whose `Number(iat)` is not before it (TOKEN_EXPIRED).
 * `auth_time` is not read, and neither is any claim this emulator adds: a token made elsewhere in this shape is
 * taken as the official emulator takes it. */
static bool verify_id_token_uid(femu_services_t *svc,
                                femu_slice_t project,
                                femu_slice_t tok,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                femu_slice_t *out_uid,
                                const char **out_err) {
  *out_err = "INVALID_ID_TOKEN";
  femu_json_val_t claims;
  if (!auth_decode_session_jwt(svc, tok, arena, &claims)) return false;
  static const char kIssuerPrefix[] = "https://securetoken.google.com/";
  const femu_json_val_t *jiss = femu_json_object_get(&claims, femu_slice_from_cstr("iss"));
  size_t prefix_len = sizeof(kIssuerPrefix) - 1U;
  if (jiss == NULL || jiss->kind != FEMU_JSON_STRING ||
      !femu_auth_issuer(jiss->u.str_val.ptr, jiss->u.str_val.len, (const uint8_t *)kIssuerPrefix, prefix_len,
                        project.ptr, project.len)) {
    return false;
  }
  const femu_json_val_t *jaud = femu_json_object_get(&claims, femu_slice_from_cstr("aud"));
  if (jaud == NULL || jaud->kind != FEMU_JSON_STRING || !femu_slice_eq(jaud->u.str_val, project)) return false;
  const femu_json_val_t *jfb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *jtenant =
      (jfb != NULL && jfb->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(jfb, femu_slice_from_cstr("tenant")) : NULL;
  /* The token's tenant is the store's (`TenantRule::Store`): none in the project, the running tenant in a tenant. */
  femu_slice_t tenant = auth_tenant_current();
  bool token_names_tenant = jtenant != NULL && jtenant->kind == FEMU_JSON_STRING;
  if (!femu_auth_token_scope(tenant.len, token_names_tenant,
                             tenant.len > 0U && token_names_tenant && femu_slice_eq(jtenant->u.str_val, tenant))) return false;
  /* A named session's current epoch, after the tenant and before the expiry (jwt.rs 1418-1430). */
  if (!femu_session_epoch_admits(svc, project, &claims)) return false;
  double exp_at;
  double now_secs = (double)femu_services_i128_to_ts(now).seconds;
  if (auth_js_number(femu_json_object_get(&claims, femu_slice_from_cstr("exp")), &exp_at) &&
      now_secs >= exp_at + (double)AUTH_ID_TOKEN_EXPIRY_LEEWAY_SECONDS) {
    if (svc->profile.kind == FEMU_PROFILE_STRICT) FEMU_TRIAGE_COUNT_IF(svc, auth_expired_token, true);
    return false;
  }
  const femu_json_val_t *jsub = femu_json_object_get(&claims, femu_slice_from_cstr("sub"));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING) return false;
  *out_uid = femu_svc_arena_dup(arena, jsub->u.str_val);
  if (out_uid->ptr == NULL && jsub->u.str_val.len > 0U) return false;
  bool u_found = false;
  auth_user_rec_t u_chk;
  if (!load_user_by_uid(&svc->auth_store, *out_uid, arena, &u_found, &u_chk, NULL)) {
    return false;
  }
  double iat;
  bool check_iat = u_found && !u_chk.disabled && u_chk.has_emulator_valid_since;
  bool recent = check_iat && auth_js_number(femu_json_object_get(&claims, femu_slice_from_cstr("iat")), &iat) &&
                iat >= (double)u_chk.emulator_valid_since_sec;
  uint32_t error = femu_auth_session_result(u_found, u_found && u_chk.disabled, check_iat, recent);
  if (error == 0U) return true;
  *out_err = error == 1U ? "USER_NOT_FOUND" : (error == 2U ? "USER_DISABLED" : "TOKEN_EXPIRED");
  return false;
}

/* --- The legacy Identity Toolkit token (jwt.rs `legacy_token_payload` 914-952, `verify_legacy_token` 956-1024) ---
 *
 * What production answers a password or custom-token sign-in that does not ask for a secure token, under strict: two
 * weeks, Identity Toolkit's own issuer, no `sub`, `auth_time` or `firebase` block, and no refresh session. It is a
 * second kind of credential, so:
 *  - only `auth_verify_account_token` reads it, on the routes production was observed to honour it on (account
 *    lookup, update and delete, a verification mail, a sign-up upgrade, phone linking and the second-factor
 *    enrollment session; `LegacyTokens`, identity_toolkit.rs 1462-1471); every other verifier accepts the Secure
 *    Token issuer alone and so refuses it;
 *  - a store honours it only once it has issued one (`legacy/issued`, `legacy_tokens_issued`), which a reset and a
 *    restore undo with the store; the emulator profile never issues one;
 *  - a tenant honours none, and the project none that names a tenant (the reference checks the store's tenant only;
 *    a tenant's token for a local ID the project also has would otherwise be the project account's);
 *  - it names the lifecycle epoch of a named session's project (`fireemu_session_epoch`, a claim of its own;
 *    `femu_session_scope.h`), and none for the daemon's project, whose store has no lifecycle epoch (store.rs
 *    7009-7021, `legacy_token_payload` 1828-1839 writes `lifecycle_epoch_claim()`, which is then `None`). */
#define FEMU_AUTH_LEGACY_TOKEN_ISSUER "https://identitytoolkit.google.com/"
#define FEMU_AUTH_LEGACY_TOKEN_TTL_SECONDS 1209600LL
static const char kAuthLegacyIssuedKey[] = "legacy/issued";

/* Whether a sign-in answers the legacy token (`wants_legacy_token`): strict, outside tenants, unless the request's
 * `returnSecureToken` is the boolean true. */
/* A legacy token for `u` issued now. The caller stores `kAuthLegacyIssuedKey` with the sign-in. */
static bool auth_issue_legacy_token(const femu_services_t *svc,
                                    femu_slice_t project,
                                    const auth_user_rec_t *u,
                                    femu_slice_t sign_in_provider,
                                    const femu_json_val_t *developer_claims,
                                    femu_i128_t now,
                                    femu_arena_t *arena,
                                    femu_slice_t *out_token) {
  int64_t iat = femu_services_i128_to_ts(now).seconds;
  femu_sbuf_t pb;
  femu_sbuf_init(&pb, arena, 512U);
  (void)femu_sbuf_puts(&pb, "{\"iss\":\"" FEMU_AUTH_LEGACY_TOKEN_ISSUER "\",\"aud\":");
  (void)femu_sbuf_put_json_str(&pb, project);
  char times[96];
  int tn = snprintf(times, sizeof(times), ",\"iat\":%" PRId64 ",\"exp\":%" PRId64 ",\"user_id\":", (int64_t)iat,
                    auth_sat_add_i64(iat, FEMU_AUTH_LEGACY_TOKEN_TTL_SECONDS));
  size_t time_bytes = femu_auth_formatted_size(tn, sizeof(times));
  if (time_bytes == 0U) {
    femu_sbuf_free(&pb);
    return false;
  }
  (void)femu_sbuf_put(&pb, times, time_bytes);
  (void)femu_sbuf_put_json_str(&pb, u->uid);
  (void)femu_sbuf_puts(&pb, ",\"sign_in_provider\":");
  (void)femu_sbuf_put_json_str(&pb, sign_in_provider);
  if (u->email.len > 0U) {
    (void)femu_sbuf_puts(&pb, ",\"email\":");
    (void)femu_sbuf_put_json_str(&pb, u->email);
    (void)femu_sbuf_puts(&pb, u->email_verified ? ",\"verified\":true" : ",\"verified\":false");
  }
  if (developer_claims != NULL && developer_claims->kind == FEMU_JSON_OBJECT && developer_claims->u.object_val.count > 0U) {
    femu_slice_t text;
    if (femu_json_write(developer_claims, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&pb);
      return false;
    }
    (void)femu_sbuf_puts(&pb, ",\"extra_claims\":");
    (void)femu_sbuf_put(&pb, text.ptr, text.len);
  }
  femu_slice_t tenant = auth_tenant_current();
  if (tenant.len > 0U) {
    (void)femu_sbuf_puts(&pb, ",\"tenant\":");
    (void)femu_sbuf_put_json_str(&pb, tenant);
  }
  /* A named session's lifecycle epoch, as a claim of its own (jwt.rs `legacy_token_payload` 944-949). */
  char epoch[FEMU_SESSION_EPOCH_HEX + 1U];
  if (femu_session_epoch(svc, project, tenant, true, epoch)) {
    (void)femu_sbuf_puts(&pb, ",\"fireemu_session_epoch\":\"");
    (void)femu_sbuf_puts(&pb, epoch);
    (void)femu_sbuf_put_byte(&pb, '"');
  }
  (void)femu_sbuf_put_byte(&pb, '}');
  femu_slice_t payload;
  return femu_sbuf_finish_arena(&pb, &payload) && auth_encode_session_jwt(svc, false, payload, arena, out_token);
}

/* Whether `claims` are a legacy token's (its issuer, exactly). */
static bool auth_claims_are_legacy(const femu_json_val_t *claims) {
  const femu_json_val_t *iss = femu_json_object_get(claims, femu_slice_from_cstr("iss"));
  return iss != NULL && iss->kind == FEMU_JSON_STRING &&
         femu_auth_text_is(iss->u.str_val.ptr, iss->u.str_val.len, (const uint8_t *)FEMU_AUTH_LEGACY_TOKEN_ISSUER,
                           sizeof(FEMU_AUTH_LEGACY_TOKEN_ISSUER) - 1U);
}

/* The account a legacy token names (`verify_legacy_token`): this session's signature mode, the legacy issuer in a
 * store that issued one, no tenant on either side, this project's audience, not 300 seconds past
 * a whole-number `exp`, a whole-number `iat` not in the future, an existing (USER_NOT_FOUND), enabled (USER_DISABLED)
 * account whose `validSince` the `iat` is not before (TOKEN_EXPIRED). Anything else is INVALID_ID_TOKEN. */
static bool auth_verify_legacy_token(const femu_services_t *svc,
                                     femu_slice_t project,
                                     femu_slice_t tok,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     femu_slice_t *out_uid,
                                     const char **out_err) {
  *out_err = "INVALID_ID_TOKEN";
  femu_json_val_t claims;
  femu_slice_t issued;
  if (svc->profile.kind != FEMU_PROFILE_STRICT || !auth_decode_session_jwt(svc, tok, arena, &claims)) return false;
  if (!auth_claims_are_legacy(&claims) || !femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kAuthLegacyIssuedKey), &issued)) return false;
  if (auth_tenant_current().len > 0U || femu_json_object_get(&claims, femu_slice_from_cstr("tenant")) != NULL) return false;
  /* A named session's current epoch, before the audience (`verify_legacy_token` 977-982). */
  if (!femu_session_epoch_value_admits(svc, project, femu_slice_from_bytes(NULL, 0U),
                                       femu_json_object_get(&claims, femu_slice_from_cstr("fireemu_session_epoch")))) {
    return false;
  }
  femu_slice_t aud = auth_json_str_member(&claims, "aud");
  if (aud.ptr == NULL || !femu_slice_eq(aud, project)) return false;
  int64_t exp_at = 0, iat = 0;
  int64_t now_secs = femu_services_i128_to_ts(now).seconds;
  if (!auth_json_int_member(&claims, "exp", &exp_at) || !auth_json_int_member(&claims, "iat", &iat) ||
      !femu_auth_whole_times(iat, exp_at, now_secs, AUTH_ID_TOKEN_EXPIRY_LEEWAY_SECONDS)) return false;
  femu_slice_t named = auth_json_str_member(&claims, "user_id");
  if (named.ptr == NULL) return false;
  *out_uid = femu_svc_arena_dup(arena, named);
  if (out_uid->ptr == NULL && named.len > 0U) return false;
  bool found = false;
  auth_user_rec_t u;
  if (!load_user_by_uid(&svc->auth_store, *out_uid, arena, &found, &u, NULL)) return false;
  bool check_iat = found && !u.disabled && u.has_valid_since;
  uint32_t error = femu_auth_session_result(found, found && u.disabled, check_iat, check_iat && iat >= u.valid_since_sec);
  if (error == 0U) return true;
  *out_err = error == 1U ? "USER_NOT_FOUND" : (error == 2U ? "USER_DISABLED" : "TOKEN_EXPIRED");
  return false;
}

/* The session of a route production honours the legacy token on (`verify_honouring_legacy`): an ID token, or, when
 * that verifier names no account, a legacy token. */
static bool auth_verify_account_token(femu_services_t *svc,
                                      femu_slice_t project,
                                      femu_slice_t tok,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_uid,
                                      const char **out_err) {
  bool accepted = verify_id_token_uid(svc, project, tok, now, arena, out_uid, out_err);
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (!femu_auth_legacy_fallback(strict, accepted, !accepted && strict && strcmp(*out_err, "INVALID_ID_TOKEN") == 0)) {
    return accepted;
  }
  return auth_verify_legacy_token(svc, project, tok, now, arena, out_uid, out_err);
}

/* The callable verifier (reference `callable.rs`, `CallableTrust::is_verified_user`, through a `RulesEnforcer` with
 * the default `TokenAcceptance::Verified` and `TokenSemantics::IdToken`; `jwt.rs`, `validate_token_claims` and
 * `verify_id_token_account` under `FutureClaims::Refuse`, no leeway, no mock fallback):
 *   - this project's issuer and audience, with account checks in the claimed tenant;
 *   - whole-number `exp` not reached, whole-number `iat` and `auth_time` not in the future, a string `sub`;
 *   - an existing, enabled account, and `auth_time` not before the account's `validSince` (`tokens_valid_after`). */
bool femu_auth_verify_callable_token(const femu_services_t *svc,
                                     femu_slice_t project,
                                     femu_slice_t token,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     femu_slice_t *out_uid,
                                     femu_json_val_t *out_claims) {
  femu_json_val_t claims;
  if (!auth_decode_session_jwt(svc, token, arena, &claims)) return false;
  static const char kIssuerPrefix[] = "https://securetoken.google.com/";
  size_t prefix_len = sizeof(kIssuerPrefix) - 1U;
  const femu_json_val_t *jiss = femu_json_object_get(&claims, femu_slice_from_cstr("iss"));
  if (jiss == NULL || jiss->kind != FEMU_JSON_STRING ||
      !femu_auth_issuer(jiss->u.str_val.ptr, jiss->u.str_val.len, (const uint8_t *)kIssuerPrefix, prefix_len,
                        project.ptr, project.len)) {
    return false;
  }
  const femu_json_val_t *jaud = femu_json_object_get(&claims, femu_slice_from_cstr("aud"));
  if (project.len == 0U || jaud == NULL || jaud->kind != FEMU_JSON_STRING || !femu_slice_eq(jaud->u.str_val, project)) {
    return false;
  }
  const femu_json_val_t *jfb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *jtenant =
      (jfb != NULL && jfb->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(jfb, femu_slice_from_cstr("tenant")) : NULL;
  femu_slice_t tenant = {0};
  if (jtenant != NULL && jtenant->kind != FEMU_JSON_NULL) {
    if (jtenant->kind != FEMU_JSON_STRING || !jtenant->u.str_val.len) return false;
    tenant = jtenant->u.str_val;
  }
  if (!femu_session_epoch_admits(svc, project, &claims)) return false;
  int64_t now_secs = femu_services_i128_to_ts(now).seconds;
  int64_t exp_at, issued_at, auth_time;
  if (!auth_json_int_member(&claims, "exp", &exp_at) || !auth_json_int_member(&claims, "iat", &issued_at) ||
      !femu_auth_whole_times(issued_at, exp_at, now_secs, 0)) return false;
  const femu_json_val_t *jsub = femu_json_object_get(&claims, femu_slice_from_cstr("sub"));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING) return false;
  if (!auth_json_int_member(&claims, "auth_time", &auth_time) || auth_time > now_secs) return false;
  femu_slice_t uid = jsub->u.str_val;
  if (femu_auth_view_account(svc, tenant, uid, &auth_time, arena) != FEMU_AUTH_VIEW_ACCOUNT_ACTIVE) return false;
  *out_uid = uid;
  *out_claims = claims;
  return true;
}

/* The `firebase.sign_in_provider` of an ID token; empty when the token does not decode or names none. Only for a
 * token `verify_id_token_uid` already accepted. */
static femu_slice_t auth_id_token_sign_in_provider(const femu_services_t *svc, femu_slice_t tok, femu_arena_t *arena) {
  femu_json_val_t claims;
  if (!auth_decode_session_jwt(svc, tok, arena, &claims)) return femu_slice_from_cstr("");
  const femu_json_val_t *jfb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  /* A legacy token names its provider at the top level (`verify_session_accepting_with_leeway`, 1524-1534). */
  uint32_t source = femu_auth_claim_source(auth_claims_are_legacy(&claims), jfb != NULL && jfb->kind == FEMU_JSON_OBJECT);
  if (source == 0U) return femu_slice_from_cstr("");
  if (source == 2U) jfb = &claims;
  const femu_json_val_t *jp = femu_json_object_get(jfb, femu_slice_from_cstr("sign_in_provider"));
  if (jp == NULL || jp->kind != FEMU_JSON_STRING) return femu_slice_from_cstr("");
  return jp->u.str_val;
}

/* `SetAccountInfoResponse` up to, and without, its closing brace (`account_update_answer`): the account's
 * address and verification, profile, providers and redacted password hash, and `newEmail` after the
 * session's own address change. */
static void auth_put_update_answer(femu_sbuf_t *b, const auth_user_rec_t *u, femu_slice_t new_email) {
  (void)femu_sbuf_puts(b, "{\"kind\":\"identitytoolkit#SetAccountInfoResponse\",\"localId\":");
  (void)femu_sbuf_put_json_str(b, u->uid);
  auth_put_profile_str(b, ",\"email\":", u->email, false);
  auth_put_email_verified(b, u);
  auth_put_profile_str(b, ",\"displayName\":", u->display_name, u->display_name_empty);
  auth_put_profile_str(b, ",\"photoUrl\":", u->photo_url, u->photo_url_empty);
  auth_put_profile_str(b, ",\"newEmail\":", new_email, false);
  auth_put_provider_user_info(b, u);
  auth_put_password_hash(b, u);
}

static bool resolve_account_uid(femu_services_t *svc,
                                femu_slice_t project,
                                const femu_json_val_t *jb,
                                bool admin_bypass,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                femu_slice_t *out_uid,
                                const char **out_err_code) {
  const femu_json_val_t *jlid = femu_json_object_get(jb, femu_slice_from_cstr("localId"));
  const femu_json_val_t *jtok = femu_json_object_get(jb, femu_slice_from_cstr("idToken"));
  femu_slice_t lid =
      (jlid != NULL && jlid->kind == FEMU_JSON_STRING) ? jlid->u.str_val : femu_slice_from_cstr("");
  bool has_tok = (jtok != NULL && jtok->kind == FEMU_JSON_STRING && jtok->u.str_val.len > 0U);
  femu_slice_t tok_uid = femu_slice_from_cstr("");

  if (has_tok && !auth_verify_account_token(svc, project, jtok->u.str_val, now, arena, &tok_uid, out_err_code)) {
    return false;
  }
  /* Production ignores a local ID supplied alongside a verified client session. */
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool matching = (admin_bypass || !strict) && has_tok && lid.len > 0U && femu_slice_eq(lid, tok_uid);
  uint32_t source = femu_auth_uid_source(admin_bypass, strict, lid.len > 0U, has_tok,
                                         jtok == NULL || jtok->kind == FEMU_JSON_NULL, matching, tok_uid.len > 0U);
  if (source == 1U) {
    *out_uid = tok_uid;
    return true;
  }
  if (source != 2U) {
    *out_err_code = source == 3U ? "MISSING_ID_TOKEN" : (source == 4U ? "INVALID_ID_TOKEN" :
                    (source == 5U ? "OPERATION_NOT_ALLOWED" : "MISSING_LOCAL_ID"));
    return false;
  }
  femu_slice_t chosen = lid.len > 0U ? lid : tok_uid;
  *out_uid = femu_svc_arena_dup(arena, chosen);
  return out_uid->ptr != NULL;
}

/* --- Range-Scan Collectors for Emulator Inspection & Admin Listing/Query --- */

typedef struct {
  femu_arena_t *arena;
  femu_slice_t pfx;
  femu_slice_t *keys;
  femu_slice_t *vals;
  size_t count;
  size_t cap;
  bool oom;
} auth_scan_ctx_t;

static bool auth_scan_cb(femu_slice_t key, femu_slice_t val, void *ctx_raw) {
  auth_scan_ctx_t *ctx = (auth_scan_ctx_t *)ctx_raw;
  // tmt:ignore[comparison-boundary] no stored key is a scan prefix by itself
  if (key.len <= ctx->pfx.len || memcmp(key.ptr, ctx->pfx.ptr, ctx->pfx.len) != 0) {
    return false;
  }
  if (ctx->count >= ctx->cap) {
    size_t ncap = femu_auth_scan_grow(ctx->cap, 32U, sizeof(femu_slice_t), SIZE_MAX);
    if (ncap == 0U || ctx->count >= ncap) {
      ctx->oom = true;
      return false;
    }
    femu_slice_t *nk = (femu_slice_t *)femu_arena_alloc(ctx->arena, ncap * sizeof(femu_slice_t));
    femu_slice_t *nv = (femu_slice_t *)femu_arena_alloc(ctx->arena, ncap * sizeof(femu_slice_t));
    if (nk == NULL || nv == NULL) {
      ctx->oom = true;
      return false;
    }
    // tmt:ignore[comparison-boundary,integer-threshold] growth happens at counts 0, 32, 64...; a zero-length copy does nothing
    if (ctx->count > 0U) {
      memcpy(nk, ctx->keys, ctx->count * sizeof(femu_slice_t));
      memcpy(nv, ctx->vals, ctx->count * sizeof(femu_slice_t));
    }
    ctx->keys = nk;
    ctx->vals = nv;
    ctx->cap = ncap;
  }
  ctx->keys[ctx->count] = femu_svc_arena_dup(ctx->arena, femu_slice_from_bytes(key.ptr + ctx->pfx.len, key.len - ctx->pfx.len));
  ctx->vals[ctx->count] = femu_svc_arena_dup(ctx->arena, val);
  if (!femu_auth_owner_copy_ok(key.len - ctx->pfx.len, ctx->keys[ctx->count].ptr != NULL,
                                val.len, ctx->vals[ctx->count].ptr != NULL)) {
    ctx->oom = true;
    return false;
  }
  ctx->count++;
  return true;
}

/* --- OAuth IDP Assertion Parser (Raw JSON or 3-Segment JWT Payload) --- */

/* A strict OIDC answer without tokens: the answer's base members (`auth_oidc_put_answer_base`), then `extra` (each
 * member with its leading comma). `maybe_idp_credential_error` and the confirmation request answer this way. */
static bool auth_oidc_reply_base(const auth_oidc_verified_t *v, bool email_verified, femu_slice_t extra, femu_arena_t *arena,
                                 uint16_t *out_status, const char **out_reason, const char **out_content_type,
                                 femu_slice_t *out_body) {
  femu_sbuf_t b;
  size_t capacity = femu_auth_record_size(1024U, v->id_token.len, extra.len, SIZE_MAX);
  if (capacity == 0U) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_put_byte(&b, '{');
  bool ok = auth_oidc_put_answer_base(v, email_verified, arena, &b);
  if (extra.len > 0U) (void)femu_sbuf_put(&b, extra.ptr, extra.len);
  (void)femu_sbuf_put_byte(&b, '}');
  if (!ok || !femu_sbuf_finish_arena(&b, out_body)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* A refused strict OIDC link (`maybe_idp_credential_error`): with `returnIdpCredential`, 200 with the base members and
 * the refusal as `errorMessage`; otherwise the 400. */
static bool auth_oidc_link_refusal(const auth_oidc_verified_t *v, bool email_verified, bool return_credential,
                                   const char *refusal, femu_arena_t *arena, uint16_t *out_status, const char **out_reason,
                                   const char **out_content_type, femu_slice_t *out_body) {
  if (!return_credential) return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
  femu_sbuf_t e;
  femu_sbuf_init(&e, arena, 64U);
  (void)femu_sbuf_puts(&e, ",\"errorMessage\":");
  (void)femu_sbuf_put_json_str(&e, femu_slice_from_cstr(refusal));
  femu_slice_t extra;
  if (!femu_sbuf_finish_arena(&e, &extra)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  return auth_oidc_reply_base(v, email_verified, extra, arena, out_status, out_reason, out_content_type, out_body);
}

static femu_svc_err_t parse_idp_assertion(femu_slice_t raw_tok, femu_slice_t saml_response,
                                femu_slice_t provider_id,
                                femu_arena_t *arena,
                                femu_slice_t *out_sub,
                                femu_slice_t *out_email,
                                bool *out_email_verified,
                                femu_slice_t *out_dname,
                                femu_slice_t *out_photo, femu_json_val_t *out_claims,
                                femu_json_val_t *attributes, femu_slice_t *raw_field, bool *has_attributes,
                                femu_slice_t id_token, femu_slice_t access_token, femu_slice_t expires_in) {
  femu_slice_t raw_info = {0};
  *out_sub = femu_slice_from_cstr("");
  *out_email = femu_slice_from_cstr("");
  *out_email_verified = femu_slice_eq(provider_id, femu_slice_from_cstr("google.com"));
  *out_dname = femu_slice_from_cstr("");
  *out_photo = femu_slice_from_cstr("");

  uint32_t mode = femu_oidc_provider_mode(false,
        femu_svc_prefix(provider_id.ptr, provider_id.len, (const uint8_t *)"oidc.", 5U),
        femu_svc_prefix(provider_id.ptr, provider_id.len, (const uint8_t *)"saml.", 5U), false);
  uint32_t credential = femu_oidc_fixture_credential(provider_id.len != 0U, raw_tok.len != 0U,
      mode == FEMU_OIDC_SAML, saml_response.len != 0U);
  if (!credential) return FEMU_SVC_ERR_UNAUTHENTICATED;
  if (credential == 1U) {
    femu_slice_t json_sl = raw_tok;
    // tmt:ignore[comparison-boundary,integer-threshold] the token is never empty here, and a one-byte token is refused by either path
    if (raw_tok.len > 0U && raw_tok.ptr[0] != '{') {
      /* Try 3-part JWT `header.payload.sig` */
      size_t d1 = femu_svc_find(raw_tok.ptr, 0U, raw_tok.len, (uint8_t)'.');
      if (d1 == raw_tok.len) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      size_t d2 = femu_svc_find(raw_tok.ptr, d1 + 1U, raw_tok.len, (uint8_t)'.');
      if (d2 == raw_tok.len) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      if (femu_base64url_decode(femu_slice_from_bytes(raw_tok.ptr + d1 + 1U, d2 - d1 - 1U), arena, &json_sl) !=
          FEMU_CRYPTO_OK) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    }
    femu_json_val_t ja;
    if (femu_json_parse(json_sl, arena, &ja) != FEMU_JSON_OK || ja.kind != FEMU_JSON_OBJECT) {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    *out_claims = ja;
    const femu_json_val_t *jsub = femu_json_object_get(&ja, femu_slice_from_cstr("sub"));
    if (jsub == NULL) jsub = femu_json_object_get(&ja, femu_slice_from_cstr("rawId"));
    if (jsub == NULL) jsub = femu_json_object_get(&ja, femu_slice_from_cstr("user_id"));
    if (jsub == NULL || jsub->kind != FEMU_JSON_STRING || jsub->u.str_val.len == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    *out_sub = jsub->u.str_val;

    const femu_json_val_t *jem = femu_json_object_get(&ja, femu_slice_from_cstr("email"));
    if (jem != NULL && jem->kind == FEMU_JSON_STRING) *out_email = jem->u.str_val;
    const femu_json_val_t *jev = femu_json_object_get(&ja, femu_slice_from_cstr("email_verified"));
    if (jev == NULL) jev = femu_json_object_get(&ja, femu_slice_from_cstr("emailVerified"));
    if (jev != NULL && jev->kind == FEMU_JSON_BOOL) *out_email_verified = jev->u.bool_val;

    const femu_json_val_t *jdn = femu_json_object_get(&ja, femu_slice_from_cstr("displayName"));
    if (jdn == NULL) jdn = femu_json_object_get(&ja, femu_slice_from_cstr("name"));
    if (jdn != NULL && jdn->kind == FEMU_JSON_STRING) *out_dname = jdn->u.str_val;

    const femu_json_val_t *jph = femu_json_object_get(&ja, femu_slice_from_cstr("photoUrl"));
    if (jph == NULL) jph = femu_json_object_get(&ja, femu_slice_from_cstr("picture"));
    if (jph != NULL && jph->kind == FEMU_JSON_STRING) *out_photo = jph->u.str_val;
  }
  if (mode == FEMU_OIDC_SAML) {
    const femu_json_val_t *statements = femu_json_object_get(out_claims, femu_slice_from_cstr("attributes"));
    if (!statements) statements = femu_json_object_get(out_claims, femu_slice_from_cstr("attributeStatements"));
    femu_slice_t name = {0};
    if (saml_response.len != 0U) {
      femu_json_val_t response;
      if (femu_json_parse(saml_response, arena, &response) != FEMU_JSON_OK)
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      const femu_json_val_t *assertion = femu_json_object_get(&response, femu_slice_from_cstr("assertion"));
      const femu_json_val_t *subject = femu_json_object_get(assertion, femu_slice_from_cstr("subject"));
      name = auth_json_str_member(subject, "nameId");
      statements = femu_json_object_get(assertion, femu_slice_from_cstr("attributeStatements"));
    }
    if (!femu_oidc_fixture_saml_valid(saml_response.len != 0U,
          name.len && !femu_auth_has_control(name.ptr, name.len), statements != NULL, statements && statements->kind == FEMU_JSON_OBJECT))
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (name.len) {
      *out_sub = name;
      if (femu_auth_email_storable(name.ptr, name.len, femu_utf8_validate(name.ptr, name.len))) {
        *out_email = name;
        *out_email_verified = true;
      }
    }
    if (statements) *attributes = *statements;
    if (credential == 2U) *out_claims = *attributes;
    if (femu_json_write(attributes, arena, &raw_info) != FEMU_JSON_OK) return FEMU_SVC_ERR_OOM;
  } else if (mode == FEMU_OIDC_PROVIDER) {
    auth_oidc_verified_t source = {.claims = *out_claims};
    if (!auth_oidc_sign_in_attributes(&source, arena, attributes) ||
        femu_json_write(out_claims, arena, &raw_info) != FEMU_JSON_OK) return FEMU_SVC_ERR_OOM;
  }
  *has_attributes = raw_info.ptr != NULL;
  if (!*has_attributes && femu_json_write(out_claims, arena, &raw_info) != FEMU_JSON_OK) return FEMU_SVC_ERR_OOM;
  /* Both the pending MFA response and the completed sign-in use these fields. */
  if (raw_info.ptr) {
    femu_sbuf_t field;
    femu_sbuf_init(&field, arena, 128U);
    (void)femu_sbuf_puts(&field, ",\"rawUserInfo\":");
    (void)femu_sbuf_put_json_str(&field, raw_info);
    if (mode != FEMU_OIDC_SAML && id_token.len) {
      (void)femu_sbuf_puts(&field, ",\"oauthIdToken\":");
      (void)femu_sbuf_put_json_str(&field, id_token);
    }
    if (mode != FEMU_OIDC_SAML && access_token.len) {
      uint64_t seconds;
      if (!expires_in.len || !femu_svc_decimal_bounded(expires_in.ptr, 0U, expires_in.len, INT32_MAX, &seconds))
        seconds = 3600U;
      char decimal[21];
      (void)snprintf(decimal, sizeof(decimal), "%" PRIu64, seconds);
      (void)femu_sbuf_puts(&field, ",\"oauthExpireIn\":");
      (void)femu_sbuf_puts(&field, decimal);
      (void)femu_sbuf_puts(&field, ",\"oauthAccessToken\":");
      (void)femu_sbuf_put_json_str(&field, access_token);
    }
    if (!femu_sbuf_finish_arena(&field, raw_field)) return FEMU_SVC_ERR_OOM;
  }
  return FEMU_SVC_OK;
}

/* --- Custom Token Sign-In (`identity_toolkit.rs`, `sign_in_with_custom_token`, emulator profile) --- */

/* The audience every Firebase custom token carries. */
#define FEMU_AUTH_CUSTOM_TOKEN_AUDIENCE \
  "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit"
#define FEMU_AUTH_CUSTOM_TOKEN_UID_MAX_CHARS 128U
#define FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES 1000U

/* An unsigned JWT: exactly three segments, a header with a string `alg`, an empty signature, and an object payload
 * (`femu_auth_unsigned_jwt`). The Admin SDK for Java names RS256 there although it signs nothing against an emulator.
 * A token that carries a signature is not one: its claims are never read without the signature being checked. */
static bool auth_decode_unsigned_jwt(femu_slice_t token, bool signers, bool allow_unsigned, femu_arena_t *arena, femu_json_val_t *out_payload, bool *empty_rs256) {
  size_t dots[2] = {0U, 0U};
  if (!femu_auth_jwt_dots(token.ptr, token.len, &dots[0], &dots[1])) return false;
  femu_slice_t header_b64 = femu_slice_from_bytes(token.ptr, dots[0]);
  femu_slice_t payload_b64 = femu_slice_from_bytes(token.ptr + dots[0] + 1U, dots[1] - dots[0] - 1U);
  size_t signature_len = token.len - dots[1] - 1U;
  femu_slice_t header_text, payload_text;
  femu_json_val_t header;
  if (femu_base64url_decode_ex(header_b64, false, arena, &header_text) != FEMU_CRYPTO_OK || header_text.len == 0U ||
      femu_json_parse(header_text, arena, &header) != FEMU_JSON_OK || header.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *alg = femu_json_object_get(&header, femu_slice_from_cstr("alg"));
  bool alg_string = alg != NULL && alg->kind == FEMU_JSON_STRING;
  bool alg_none = alg_string && femu_slice_eq(alg->u.str_val, femu_slice_from_cstr("none"));
  bool rs256 = alg_string && femu_slice_eq(alg->u.str_val, femu_slice_from_cstr("RS256"));
  *empty_rs256 = rs256 && !signature_len;
  if (!femu_auth_unsigned_jwt(alg_string, alg_none, rs256, signers, allow_unsigned, signature_len)) return false;
  return femu_base64url_decode_ex(payload_b64, false, arena, &payload_text) == FEMU_CRYPTO_OK && payload_text.len > 0U &&
         femu_json_parse(payload_text, arena, out_payload) == FEMU_JSON_OK && out_payload->kind == FEMU_JSON_OBJECT;
}

/* A custom token's user (`custom_token_payload_uid`): its `uid` claim, else its `user_id`, a string or an
 * integer. Empty when it names none. Returns `false` only when out of memory. */
static bool auth_custom_token_uid(const femu_json_val_t *payload, femu_arena_t *arena, femu_slice_t *out_uid, bool *named) {
  *out_uid = femu_slice_from_cstr("");
  const femu_json_val_t *v = femu_json_object_get(payload, femu_slice_from_cstr("uid"));
  if (v == NULL) v = femu_json_object_get(payload, femu_slice_from_cstr("user_id"));
  _Static_assert(FEMU_JSON_INT64 == 2 && FEMU_JSON_STRING == 4, "Custom UID conversion follows the JSON scalar tags");
  uint32_t kind = femu_auth_custom_uid(v != NULL ? v->kind : FEMU_JSON_NULL);
  if (named != NULL) *named = kind != 0U;
  if (kind == 0U) return true;
  if (kind == 1U) {
    *out_uid = v->u.str_val;
    return true;
  }
  char text[32];
  int n = snprintf(text, sizeof(text), "%" PRId64, v->u.int64_val);
  size_t length = femu_auth_formatted_size(n, sizeof(text));
  if (length == 0U) return false;
  *out_uid = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, length));
  return out_uid->ptr != NULL;
}

/* The developer claims of a custom token: absent, or an object without an empty or reserved name, of at most
 * 1000 bytes. Writes the refusal into `why` (left empty when they hold); returns `false` only when out of
 * memory. */
static bool auth_custom_token_developer_claims(const femu_json_val_t *payload,
                                               femu_arena_t *arena,
                                               const femu_json_val_t **out_claims,
                                               char *why,
                                               size_t why_cap) {
  *out_claims = NULL;
  why[0] = '\0';
  const femu_json_val_t *claims = femu_json_object_get(payload, femu_slice_from_cstr("claims"));
  if (claims == NULL) return true;
  if (claims->kind != FEMU_JSON_OBJECT) {
    snprintf(why, why_cap, "INVALID_CUSTOM_TOKEN : claims must be an object");
    return true;
  }
  for (size_t i = 0U; i < claims->u.object_val.count; i++) {
    femu_slice_t name = claims->u.object_val.members[i].key;
    uint32_t invalid = femu_auth_custom_name_error(name.len, name.len != 0U && FEMU_AUTH_NAMED(name, kAuthReservedClaims));
    if (invalid == 1U) {
      snprintf(why, why_cap, "INVALID_CUSTOM_TOKEN : claim name is empty");
      return true;
    }
    if (invalid == 2U) {
      snprintf(why, why_cap, "INVALID_CUSTOM_TOKEN : claim name \"%.*s\" is reserved", (int)name.len, (const char *)name.ptr);
      return true;
    }
  }
  size_t bytes = 0U;
  if (!auth_json_text_len(claims, true, arena, &bytes)) return false;
  if (bytes > FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES) {
    snprintf(why, why_cap,
             "INVALID_CUSTOM_TOKEN : AUTH-LIMIT-CUSTOM-CLAIMS-BYTES: %zu exceeds maximum %u (InclusiveMaximum, "
             "BoundaryConformance)",
             bytes, (unsigned)FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES);
    return true;
  }
  *out_claims = claims;
  return true;
}

/* --- Production's Rules for Custom Tokens --- */

static const char kAuthAssertionFormat[] =
    "INVALID_CUSTOM_TOKEN : Invalid assertion format. 3 dot separated segments required.";

/* The claims of a custom token, or the refusal's message (`sign_in_with_custom_token`, identity_toolkit.rs
 * 10302-10345): an unsigned JWT when unsigned tokens are allowed (for the custom-token audience unless production's
 * rules apply), else a token a trusted signer signed when signers are configured, else, under the emulator's rules
 * only, strict JSON. `*out_jwt` says whether the claims came from a JWT. The account creation probe only looks for
 * an emulator identifier. It does not authorize the request. */
static const char *auth_custom_token_payload(const femu_services_t *svc,
                                             femu_slice_t token,
                                             femu_slice_t project,
                                             bool production, bool probe,
                                             femu_arena_t *arena,
                                             femu_json_val_t *out_payload,
                                             bool *out_jwt) {
  bool allow_unsigned = probe || svc->profile.auth_allow_unsigned_custom_tokens;
  bool signers = !probe && svc->profile.auth_custom_token_signer_count > 0U;
  *out_jwt = false;
  bool empty_rs256 = false;
  bool decoded = auth_decode_unsigned_jwt(token, svc->profile.auth_custom_token_signer_count > 0U, allow_unsigned && !probe, arena, out_payload, &empty_rs256);
  size_t start = !decoded && !signers && token.len > 0U ? femu_auth_token_start(token.ptr, token.len) : token.len;
  uint32_t route = femu_auth_custom_route(decoded, allow_unsigned, production, signers,
                                          token.len > 0U && femu_auth_json_prefix(token.ptr, token.len, start));
  if (decoded && !allow_unsigned) *out_jwt = true;
  if (route == 1U) {
    if (!production) {
      const femu_json_val_t *aud = femu_json_object_get(out_payload, femu_slice_from_cstr("aud"));
      if (aud == NULL || aud->kind != FEMU_JSON_STRING ||
          !femu_slice_eq(aud->u.str_val, femu_slice_from_cstr(FEMU_AUTH_CUSTOM_TOKEN_AUDIENCE))) {
        return "INVALID_CUSTOM_TOKEN : wrong audience";
      }
    }
    *out_jwt = true;
    return NULL;
  }
  if (route == 2U) {
    const char *refusal = auth_verify_signed_custom_token(svc, token, project, arena, out_payload);
    *out_jwt = refusal == NULL || empty_rs256;
    return refusal;
  }
  if (route == 3U) {
    femu_slice_t text = femu_svc_arena_dup(arena, femu_slice_from_bytes(token.ptr + start, token.len - start));
    if (text.ptr == NULL || femu_json_parse(text, arena, out_payload) != FEMU_JSON_OK ||
        out_payload->kind != FEMU_JSON_OBJECT) {
      return "INVALID_CUSTOM_TOKEN : ((Auth Emulator only accepts strict JSON or JWTs as fake custom tokens.))";
    }
    return NULL;
  }
  return route == 4U ? "INVALID_CUSTOM_TOKEN : Invalid assertion format" : "INVALID_CUSTOM_TOKEN";
}

/* The claims production requires of a custom token at `now_secs` (`custom_token_claims_hold`, identity_toolkit.rs
 * 10529-10546): the Identity Toolkit audience, a string `iss` equal to `sub`, whole-number `iat` and `exp` at most an
 * hour apart, `iat` no more than 300 seconds ahead and `exp` no more than 300 seconds behind. */
static bool auth_custom_token_claims_hold(const femu_json_val_t *payload, int64_t now_secs) {
  int64_t iat, exp;
  if (!auth_json_int_member(payload, "iat", &iat) || !auth_json_int_member(payload, "exp", &exp)) return false;
  femu_slice_t iss = auth_json_str_member(payload, "iss");
  femu_slice_t sub = auth_json_str_member(payload, "sub");
  const int64_t leeway = AUTH_ID_TOKEN_EXPIRY_LEEWAY_SECONDS;
  bool audience = femu_slice_eq(auth_json_str_member(payload, "aud"), femu_slice_from_cstr(FEMU_AUTH_CUSTOM_TOKEN_AUDIENCE));
  bool equal = iss.ptr != NULL && sub.ptr != NULL && femu_slice_eq(iss, sub);
  return femu_auth_claims_hold(audience, iss.ptr != NULL, sub.ptr != NULL, equal,
                               femu_auth_custom_token_times_ok(iat, exp, now_secs, leeway));
}

/* The wall-clock instant (`host_wall_now`), for `daemon.callerTimes: clockOrWall`. */
static femu_i128_t auth_wall_now(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return femu_i128_from_sec_nanos(0, 0U);
  return femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
}

/* Why a custom token's times do not hold, or NULL (`custom_token_time_refusal`, identity_toolkit.rs 10495-10522):
 * under `clock` they are judged against the emulator clock, under `clockOrWall` against the clock or wall time, and
 * there a refusal whose times matter names both instants. */
static const char *auth_custom_token_time_refusal(const femu_services_t *svc,
                                                  const femu_json_val_t *payload,
                                                  femu_i128_t now,
                                                  char *buf,
                                                  size_t cap) {
  int64_t clock_secs = femu_services_i128_to_ts(now).seconds;
  uint32_t check = femu_auth_custom_clock(auth_custom_token_claims_hold(payload, clock_secs), svc->profile.caller_times_clock);
  if (check == 1U) return NULL;
  if (check == 0U) return "INVALID_CUSTOM_TOKEN";
  femu_i128_t wall = auth_wall_now();
  if (auth_custom_token_claims_hold(payload, femu_services_i128_to_ts(wall).seconds)) return NULL;
  int64_t iat = 0;
  (void)auth_json_int_member(payload, "iat", &iat);
  if (!auth_custom_token_claims_hold(payload, iat)) return "INVALID_CUSTOM_TOKEN";
  char clock_text[FEMU_RFC3339_MAX_BYTES + 1U], wall_text[FEMU_RFC3339_MAX_BYTES + 1U];
  size_t clock_len = 0U, wall_len = 0U;
  if (femu_format_rfc3339(now, false, clock_text, &clock_len) != FEMU_CLOCK_OK) clock_len = 0U;
  if (femu_format_rfc3339(wall, false, wall_text, &wall_len) != FEMU_CLOCK_OK) wall_len = 0U;
  snprintf(buf, cap,
           "INVALID_CUSTOM_TOKEN : the token's iat and exp hold neither against the emulator clock (%.*s) nor against "
           "wall time (%.*s)",
           (int)clock_len, clock_text, (int)wall_len, wall_text);
  return buf;
}

/* Both profiles check tenant identity. Production also checks UID and developer claims (`sign_in_with_custom_token`,
 * 10350-10414): a `tenant_id` this project is not, then the user (1 to 128 characters), then `claims` (an object
 * without an empty or reserved name; no size bound). `buf` holds a composed message. */
/* The marker `auth_production_custom_token_refusal` returns for production's 500 backend error. */
static const char kAuthCustomTokenBackendError[] = "BACKEND_ERROR";

static const char *auth_production_custom_token_refusal(const femu_json_val_t *payload, bool production,
                                                        femu_slice_t uid, bool named,
                                                        const femu_json_val_t **out_claims,
                                                        char *buf,
                                                        size_t cap) {
  *out_claims = NULL;
  const femu_json_val_t *tenant = femu_json_object_get(payload, femu_slice_from_cstr("tenant_id"));
  femu_slice_t current = auth_tenant_current();
  bool string = tenant != NULL && tenant->kind == FEMU_JSON_STRING;
  uint32_t tenant_error = femu_auth_custom_tenant(production, tenant != NULL, string, current.len > 0U,
                                                 string && current.len > 0U && femu_slice_eq(tenant->u.str_val, current));
  if (tenant_error == 1U) return "INVALID_CUSTOM_TOKEN : tenant_id must be a string";
  if (tenant_error == 2U) return "TENANT_ID_MISMATCH : Specified tenant ID does not match the custom token.";
  if (tenant_error == 3U) return kAuthCustomTokenBackendError;
  if (!production) return NULL;
  size_t chars = uid.len == 0U ? 0U : femu_auth_utf8_chars(uid.ptr, uid.len);
  uint32_t uid_error = femu_auth_custom_length(named, chars, FEMU_AUTH_CUSTOM_TOKEN_UID_MAX_CHARS);
  if (uid_error == 1U) return "MISSING_IDENTIFIER";
  if (uid_error == 2U) {
    return "INVALID_IDENTIFIER : Invalid user ID length. Expect to have length between 1 and 128.";
  }
  const char *uid_refusal = femu_auth_uid_refusal_text(femu_auth_uid_refusal(uid.ptr, uid.len, FEMU_AUTH_CUSTOM_TOKEN_UID_MAX_CHARS));
  if (uid_refusal != NULL) return uid_refusal;
  const femu_json_val_t *claims = femu_json_object_get(payload, femu_slice_from_cstr("claims"));
  if (claims == NULL) return NULL;
  if (claims->kind != FEMU_JSON_OBJECT) return "INVALID_CLAIMS";
  for (size_t i = 0U; i < claims->u.object_val.count; i++) {
    femu_slice_t name = claims->u.object_val.members[i].key;
    if (femu_auth_custom_name_error(name.len, name.len != 0U && FEMU_AUTH_NAMED(name, kAuthReservedClaims)) != 0U) {
      snprintf(buf, cap, "FORBIDDEN_CLAIM : %.*s", (int)name.len, (const char *)name.ptr);
      return buf;
    }
  }
  *out_claims = claims;
  return NULL;
}

/* `POST accounts:signInWithCustomToken`. The account is found or created (no blocking function runs for a
 * custom-token sign-in: `runs_hooks` excludes "custom"), refused when disabled, marked `customAuth` and
 * signed in. The developer claims go into this session's ID token and are not stored with the account. The
 * answer names the account only inside the token (`public_custom_token_answer`). */
static bool auth_sign_in_with_custom_token(femu_services_t *svc,
                                           const femu_json_val_t *jb,
                                           femu_slice_t project_id,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           uint16_t *out_status,
                                           const char **out_reason,
                                           const char **out_content_type,
                                           femu_slice_t *out_body) {
  const femu_json_val_t *jtoken = femu_json_object_get(jb, femu_slice_from_cstr("token"));
  /* Production's rules apply with trusted signers and under strict; the emulator profile keeps the official
   * emulator's leniency (`sign_in_with_custom_token`, identity_toolkit.rs 10293-10295). */
  bool production = femu_auth_custom_profile(svc->profile.kind == FEMU_PROFILE_STRICT, svc->profile.auth_custom_token_signer_count);
  const char *refusal = NULL;
  char claims_refusal[192];
  claims_refusal[0] = '\0';
  femu_json_val_t payload;
  memset(&payload, 0, sizeof(payload));
  femu_slice_t uid = femu_slice_from_cstr("");
  const femu_json_val_t *developer_claims = NULL;
  bool jwt = false;
  bool text = jtoken != NULL && jtoken->kind == FEMU_JSON_STRING;
  uint32_t input = femu_auth_custom_input(production, text, text ? jtoken->u.str_val.len : 0U);
  if (input == 1U) refusal = "MISSING_CUSTOM_TOKEN";
  else if (input == 2U) refusal = kAuthAssertionFormat;
  else refusal = auth_custom_token_payload(svc, jtoken->u.str_val, project_id, production, false, arena, &payload, &jwt);
  FEMU_TRIAGE_NOTE(refusal && jwt && svc->profile.kind == FEMU_PROFILE_STRICT && !svc->profile.auth_allow_unsigned_custom_tokens, &svc->strict_divergences, auth_unsigned_custom_token, FEMU_NOTE_CUSTOM,
                   "note: auth: unsigned custom token refused. For local tests set auth.allowUnsignedCustomTokens = true.\n");
  if (refusal != NULL && text && svc->profile.kind == FEMU_PROFILE_STRICT && !FEMU_DIVERGENCES(svc)->quiet) {
    femu_slice_t token = jtoken->u.str_val;
    size_t start = token.len ? femu_auth_token_start(token.ptr, token.len) : 0U;
    if (token.len > 0U && femu_auth_json_prefix(token.ptr, token.len, start) &&
        !(atomic_fetch_or(&FEMU_DIVERGENCES(svc)->noted, FEMU_NOTE_RAW) & FEMU_NOTE_RAW)) {
      fprintf(stderr, "note: auth: raw JSON custom tokens are an emulator convenience. Use a JWT (unsigned if enabled) or --profile emulator.\n");
    }
  }
  if (refusal == NULL && production && jwt) {
    refusal = auth_custom_token_time_refusal(svc, &payload, now, claims_refusal, sizeof(claims_refusal));
  }
  if (refusal == NULL) {
    bool named;
    if (!auth_custom_token_uid(&payload, arena, &uid, &named)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    refusal = auth_production_custom_token_refusal(&payload, production, uid, named, &developer_claims, claims_refusal,
                                                   sizeof(claims_refusal));
    if (!production && refusal == NULL) {
      refusal = femu_auth_uid_refusal_text(femu_auth_uid_refusal(uid.ptr, uid.len, FEMU_AUTH_CUSTOM_TOKEN_UID_MAX_CHARS));
      if (refusal == NULL) {
        if (!auth_custom_token_developer_claims(&payload, arena, &developer_claims, claims_refusal,
                                                sizeof(claims_refusal))) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type,
                                             out_body);
        }
        if (claims_refusal[0] != '\0') refusal = claims_refusal;
      }
    }
  }
  if (refusal == kAuthCustomTokenBackendError) return auth_reply_backend_error(out_status, out_reason, out_content_type, out_body);
  if (refusal != NULL) {
    return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
  }

  bool found = false;
  auth_user_rec_t urec;
  if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  bool is_new = !found;
  uint64_t assigned_tv = svc->next_token_version;
  if (is_new) {
    memset(&urec, 0, sizeof(urec));
    urec.uid = uid;
    urec.token_version = assigned_tv;
    auth_mark_created(AUTH_CREATED_FIELDS(&urec), auth_instant_millis(now));
  }
  if (urec.disabled) {
    return auth_reply_invalid(arena, "USER_DISABLED", out_status,
                                        out_reason, out_content_type, out_body);
  }
  urec.custom_auth = true;
  /* Without `returnSecureToken` production answers the legacy token and opens no session (`sign_in_with_custom_token`
   * 10454-10468). */
  const femu_json_val_t *secure = femu_json_object_get(jb, femu_slice_from_cstr("returnSecureToken"));
  bool legacy = auth_wants_legacy_token(svc->profile.kind == FEMU_PROFILE_STRICT, auth_tenant_current().len,
                                        secure != NULL && secure->kind == FEMU_JSON_BOOL && secure->u.bool_val);
  auth_mark_signed_in(AUTH_LOGIN_FIELDS(&urec), femu_svc_instant_parts(now), legacy);

  femu_slice_t ujson, id_tok, ref_tok = femu_slice_from_cstr("");
  femu_slice_t uk = auth_uid_key(arena, uid);
  if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson) ||
      (legacy ? !auth_issue_legacy_token(svc, project_id, &urec, femu_slice_from_cstr("custom"), developer_claims, now, arena, &id_tok)
              : !issue_user_jwt_and_refresh_ex(svc, project_id, &urec, developer_claims, femu_slice_from_cstr("custom"), now,
                                               arena, &id_tok, &ref_tok))) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_t rb;
  femu_sbuf_init(&rb, arena, 512U);
  (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyCustomTokenResponse\",\"idToken\":");
  (void)femu_sbuf_put_json_str(&rb, id_tok);
  if (!legacy) {
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"");
  }
  (void)femu_sbuf_puts(&rb, is_new ? ",\"isNewUser\":true}" : ",\"isNewUser\":false}");
  if (!femu_sbuf_finish_arena(&rb, out_body)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }

  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
      (legacy && femu_btree_upsert(&staged, femu_slice_from_cstr(kAuthLegacyIssuedKey), femu_slice_from_cstr("1"), NULL) != FEMU_STORE_OK)) {
    femu_btree_destroy(&staged);
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  if (is_new && !auth_stage_user_event(svc, 0U, &urec, true, now, arena)) {
    femu_btree_destroy(&staged);
    return femu_services_reply_svc_err(
        FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
  }
  if (is_new && !auth_signup_quota_commit(svc, now, arena)) {
    femu_btree_destroy(&staged);
    if (!svc->auth_named_project_active && svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    return auth_reply_quota_unavailable(out_status, out_reason, out_content_type, out_body);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  if (is_new) {
    svc->next_token_version = assigned_tv + 1ULL;
    auth_commit_user_event(svc);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* --- Refusals of Routes Served in Part --- */

/* The envelope of an Identity Toolkit path that is not served (`api_error.rs`, `identity_not_found`): it
 * carries `status` and an `errors` list without a `domain`, unlike every 400 of this API. */
/* --- Shared Pieces of the Administrator's Account Routes --- */

size_t auth_json_array_count(const femu_json_val_t *obj, const char *name) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  return (v != NULL && v->kind == FEMU_JSON_ARRAY) ? v->u.array_val.count : 0U;
}

/* The identifiers an Admin lookup names (`lookup`: `id_list` reads a string as one, an array item by item), over
 * every selector production reads, `federatedUserId` and `initialEmail` included. */
static size_t auth_lookup_identifier_count(const femu_json_val_t *body) {
  static const char *const kSelectors[] = {"localId", "email", "phoneNumber", "federatedUserId", "initialEmail"};
  size_t total = 0U;
  for (size_t i = 0U; i < sizeof(kSelectors) / sizeof(kSelectors[0]); i++) {
    const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(kSelectors[i]));
    size_t count = v != NULL && v->kind == FEMU_JSON_ARRAY ? v->u.array_val.count : 0U;
    total = femu_auth_selector_total(total, v != NULL && v->kind == FEMU_JSON_STRING, count, SIZE_MAX);
  }
  return total;
}

/* A scalar string is a one-item list containing the original JSON value. */
static const femu_json_val_t *auth_selector_list(const femu_json_val_t *value, femu_json_val_t *singleton) {
  if (value == NULL || value->kind != FEMU_JSON_STRING) return value;
  singleton->kind = FEMU_JSON_ARRAY;
  singleton->u.array_val.items = value;
  singleton->u.array_val.count = 1U;
  return singleton;
}

bool auth_reply_oom(femu_arena_t *arena,
                    uint16_t *out_status,
                    const char **out_reason,
                    const char **out_content_type,
                    femu_slice_t *out_body) {
  return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
}

bool auth_reply_json_ok(femu_sbuf_t *b,
                        femu_arena_t *arena,
                        uint16_t *out_status,
                        const char **out_reason,
                        const char **out_content_type,
                        femu_slice_t *out_body) {
  if (!femu_sbuf_finish_arena(b, out_body)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* Production's generic backend failure (`backend_internal_error`). */


#define FEMU_AUTH_MAX_LOCAL_ID_UTF16_UNITS 256U
#define FEMU_AUTH_MAX_DISPLAY_NAME_UTF16_UNITS 256U

/* Federated identity text follows the same policy in admin linking and provider sign-in. */
static const char *auth_federated_text_error(const femu_slice_t values[5]) {
  static const char *const errors[] = {
      "INVALID_ARGUMENT : providerId must not contain control characters",
      "INVALID_ARGUMENT : rawId must not contain control characters",
      "INVALID_ARGUMENT : email must not contain control characters",
      "INVALID_ARGUMENT : displayName must not contain control characters",
      "INVALID_ARGUMENT : photoUrl must not contain control characters",
  };
  for (size_t i = 0U; i < sizeof(errors) / sizeof(errors[0]); i++) {
    if (femu_auth_has_control(values[i].ptr, values[i].len)) return errors[i];
  }
  return NULL;
}

/* `{providerId, rawId, email?, displayName?, photoUrl?}` of a link request (`parse_identity`, identity_toolkit.rs
 * 11251-11281; `FederatedIdentity::validate`, store.rs 128-141). Returns NULL when it is one, production's refusal
 * otherwise, and "" when out of memory. */
static const char *auth_parse_identity(const femu_json_val_t *v, femu_arena_t *arena, auth_idp_info_t *out) {
  static const char kMissing[] = "MISSING_IDENTIFIER : providerId & rawId are both required for provider linking";
  static const struct {
    const char *name;
    const char *not_string;
  } kMembers[] = {
      {"providerId", "INVALID_ARGUMENT : providerId must be a string"},
      {"rawId", "INVALID_ARGUMENT : rawId must be a string"},
      {"email", "INVALID_ARGUMENT : email must be a string"},
      {"displayName", "INVALID_ARGUMENT : displayName must be a string"},
      {"photoUrl", "INVALID_ARGUMENT : photoUrl must be a string"},
  };
  femu_slice_t values[5];
  for (size_t i = 0U; i < 5U; i++) {
    const femu_json_val_t *m = v->kind == FEMU_JSON_OBJECT ? femu_json_object_get(v, femu_slice_from_cstr(kMembers[i].name)) : NULL;
    values[i] = femu_slice_from_bytes(NULL, 0U);
    bool text = m != NULL && m->kind == FEMU_JSON_STRING;
    bool reserved = i == 1U && (femu_slice_eq(values[0], femu_slice_from_cstr("password")) ||
                                femu_slice_eq(values[0], femu_slice_from_cstr("phone")) ||
                                femu_slice_eq(values[0], femu_slice_from_cstr("emailLink")));
    uint32_t action = femu_auth_identity_field(i, m == NULL || m->kind == FEMU_JSON_NULL, text,
                                              text ? m->u.str_val.len : 0U, reserved);
    if (action == 0U) continue;
    if (action == 1U) return kMissing;
    if (action == 2U) return kMembers[i].not_string;
    if (action == 3U) return "INVALID_PROVIDER_ID";
    values[i] = femu_svc_arena_dup(arena, m->u.str_val);
    if (values[i].ptr == NULL) return "";
  }
  const char *control = auth_federated_text_error(values);
  if (control != NULL) return control;
  out->provider_id = values[0];
  out->raw_id = values[1];
  out->email = values[2];
  out->display_name = values[3];
  out->photo_url = values[4];
  return NULL;
}
#define FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES 4096U


/* `normalize_phone_number`: a leading `+`, separators dropped, letters as their keypad digits, no leading
 * zero, and E.164 afterwards. Returns `false` for a number that is none; `*out` is arena memory. */
static bool auth_normalize_phone(femu_slice_t phone, femu_arena_t *arena, femu_slice_t *out, bool *out_oom) {
  *out_oom = false;
  if (!femu_auth_phone_length(phone.len, phone.len > 0U ? phone.ptr[0] : 0U)) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, phone.len);
  if (buf == NULL) {
    *out_oom = true;
    return false;
  }
  size_t n = 0U;
  buf[n++] = (uint8_t)'+';
  for (size_t i = 1U; i < phone.len; i++) {
    uint8_t kept = femu_auth_phone_byte(phone.ptr[i]);
    size_t next = femu_auth_phone_step(n, kept, phone.len);
    if (next == 0U) return false;
    if (next > n) buf[n] = kept;
    n = next;
  }
  *out = femu_slice_from_bytes(buf, n);
  // tmt:ignore[comparison-boundary,integer-threshold] a result of one or two bytes fails the E.164 check that follows (at least eight bytes)
  return n > 1U && buf[1] != (uint8_t)'0' && femu_auth_phone_e164(out->ptr, out->len);
}

/* A request member that must be a string when present: `*out` is NULL-pointed when absent or null. Returns
 * `false` for any other type. */
static bool auth_opt_str(const femu_json_val_t *obj, const char *name, femu_slice_t *out) {
  *out = femu_slice_from_bytes(NULL, 0U);
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  uint32_t action = femu_auth_optional_value(v == NULL || v->kind == FEMU_JSON_NULL, v != NULL && v->kind == FEMU_JSON_STRING);
  if (action != 1U) return action == 0U;
  *out = v->u.str_val.ptr != NULL ? v->u.str_val : femu_slice_from_cstr("");
  return true;
}

static bool auth_opt_bool(const femu_json_val_t *obj, const char *name, bool fallback, bool *out) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  bool boolean = v != NULL && v->kind == FEMU_JSON_BOOL;
  return femu_auth_optional_bool(v == NULL || v->kind == FEMU_JSON_NULL, boolean, boolean && v->u.bool_val, fallback, out);
}

static femu_slice_t auth_other_owner_key(femu_arena_t *arena, auth_owner_index_t index, uint8_t separator, femu_slice_t uid) {
  femu_sbuf_t b;
  size_t fixed = femu_auth_record_size(1U, strlen(index.prefix), 0U, SIZE_MAX);
  size_t capacity = femu_auth_record_size(fixed, index.suffix.len, uid.len, SIZE_MAX);
  if (fixed == 0U || capacity == 0U) return (femu_slice_t){0};
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, index.prefix);
  (void)femu_sbuf_put(&b, index.suffix.ptr, index.suffix.len);
  (void)femu_sbuf_put_byte(&b, separator);
  if (uid.len != 0U) (void)femu_sbuf_put(&b, uid.ptr, uid.len);
  femu_slice_t key = {0};
  (void)femu_sbuf_finish_arena(&b, &key);
  return key;
}

static bool auth_add_owner(femu_cow_btree_t *tree, femu_arena_t *arena, auth_owner_index_t index, femu_slice_t uid) {
  femu_slice_t key = index.key, current;
  if (key.ptr == NULL) return false;
  if (femu_btree_get(tree, key, &current)) {
    uint32_t change = femu_auth_owner_change(femu_slice_cmp(uid, current));
    if (change == FEMU_OWNER_PRESENT) return true;
    femu_slice_t other = change == FEMU_OWNER_FIRST ? femu_svc_arena_dup(arena, current) : uid;
    if (other.ptr == NULL) return false;
    femu_slice_t extra = auth_other_owner_key(arena, index, 0U, other);
    if (extra.ptr == NULL || femu_btree_upsert(tree, extra, other, NULL) != FEMU_STORE_OK) return false;
    if (change == FEMU_OWNER_OTHER) return true;
  }
  return femu_btree_upsert(tree, key, uid, NULL) == FEMU_STORE_OK;
}

static bool auth_first_owner(femu_slice_t key, femu_slice_t uid, void *context) {
  (void)key;
  *(femu_slice_t *)context = uid;
  return false;
}

static bool auth_next_owner(const femu_cow_btree_t *tree, femu_arena_t *arena, auth_owner_index_t index, femu_slice_t *next) {
  femu_slice_t empty = {0};
  *next = empty;
  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, auth_other_owner_key(arena, index, 0U, empty)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, auth_other_owner_key(arena, index, 1U, empty)};
  if (lo.key.ptr == NULL || hi.key.ptr == NULL) return false;
  (void)femu_btree_range_scan(tree, lo, hi, false, 0U, 1U, auth_first_owner, next);
  return true;
}

/* A phone number can be assigned only when it is free or the requester is its sole owner. */
static const char *auth_phone_assignment_refusal(const femu_cow_btree_t *tree, femu_arena_t *arena,
                                                 femu_slice_t phone, femu_slice_t key, femu_slice_t uid) {
  femu_slice_t current, next = {0};
  if (key.ptr == NULL) return "";
  bool found = femu_btree_get(tree, key, &current);
  bool same = found && femu_slice_eq(current, uid);
  bool scanned = same && auth_next_owner(tree, arena, auth_phone_index(key, phone), &next);
  uint32_t refusal = femu_auth_phone_owner(found, same, scanned, next.ptr != NULL);
  if (refusal == 0U) return NULL;
  return refusal == 1U ? "PHONE_NUMBER_EXISTS" : "";
}

static bool auth_remove_owner(femu_cow_btree_t *tree, femu_arena_t *arena, auth_owner_index_t index, femu_slice_t uid) {
  femu_slice_t key = index.key, current;
  if (key.ptr == NULL) return false;
  bool found = femu_btree_get(tree, key, &current);
  bool primary = found && femu_slice_eq(current, uid);
  femu_slice_t next = {0};
  if (primary && !auth_next_owner(tree, arena, index, &next)) return false;
  uint32_t action = femu_auth_owner_removal(found, primary, next.ptr != NULL);
  if (action == 0U) return true;
  if (action == 1U) {
    femu_slice_t extra = auth_other_owner_key(arena, index, 0U, uid);
    return extra.ptr != NULL && femu_btree_remove(tree, extra, NULL) == FEMU_STORE_OK;
  }
  if (action == 2U) return femu_btree_remove(tree, key, NULL) == FEMU_STORE_OK;
  next = femu_svc_arena_dup(arena, next);
  if (next.ptr == NULL) return false;
  femu_slice_t extra = auth_other_owner_key(arena, index, 0U, next);
  return extra.ptr != NULL && femu_btree_remove(tree, extra, NULL) == FEMU_STORE_OK &&
         femu_btree_upsert(tree, key, next, NULL) == FEMU_STORE_OK;
}

static bool auth_phone_add_owner(femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t phone, femu_slice_t uid) {
  return auth_add_owner(tree, arena, auth_phone_index(auth_phone_key(arena, phone), phone), uid);
}

static bool auth_phone_remove_owner(femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t phone, femu_slice_t uid) {
  return auth_remove_owner(tree, arena, auth_phone_index(auth_phone_key(arena, phone), phone), uid);
}

/* Writes the account and every index that names it into a staged tree. */
static bool auth_staged_put_user(femu_cow_btree_t *staged, const auth_user_rec_t *u, femu_arena_t *arena) {
  bool email_index, phone_index;
  if (!femu_auth_user_indexes(u->email.len, u->phone_number.len, u->provider_count, FEMU_AUTH_MAX_PROVIDERS,
                              &email_index, &phone_index)) return false;
  femu_slice_t record;
  femu_slice_t key = auth_uid_key(arena, u->uid);
  if (key.ptr == NULL || !serialize_stored_user(u, arena, &record) ||
      femu_btree_upsert(staged, key, record, NULL) != FEMU_STORE_OK) {
    return false;
  }
  if (email_index) {
    key = auth_email_key(arena, u->email);
    if (key.ptr == NULL || femu_btree_upsert(staged, key, u->uid, NULL) != FEMU_STORE_OK) return false;
  }
  if (phone_index) {
    if (!auth_phone_add_owner(staged, arena, u->phone_number, u->uid)) return false;
  }
  for (size_t i = 0U; i < u->provider_count; i++) {
    key = auth_idp_key(arena, u->providers[i].provider_id, u->providers[i].raw_id);
    if (!auth_add_owner(staged, arena, auth_provider_index(key), u->uid)) return false;
  }
  return true;
}

/* Take a snapshot of the code records before changing the staged tree. Kind zero denotes account deletion. */
static bool auth_stage_retire_links(femu_cow_btree_t *staged, femu_arena_t *arena, uint8_t kind,
                                    femu_slice_t uid, femu_slice_t email) {
  auth_scan_ctx_t codes = {.arena = arena, .pfx = femu_slice_from_cstr("oob/")};
  (void)femu_btree_range_scan(staged, (femu_range_bound_t){FEMU_BOUND_INCLUDED, codes.pfx},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("oob0")},
                              false, 0U, 0U, auth_scan_cb, &codes);
  if (codes.oom) return false;
  for (size_t i = 0U; i < codes.count; ++i) {
    femu_json_val_t record;
    int64_t stored_kind;
    if (femu_json_parse(codes.vals[i], arena, &record) != FEMU_JSON_OK ||
        !auth_json_int_member(&record, "kindId", &stored_kind)) return false;
    bool owner = uid.len && femu_slice_eq(uid, auth_json_str_member(&record, "uid"));
    bool address = email.len && femu_auth_email_equal(email, auth_json_str_member(&record, "email"));
    if (!femu_auth_retire_link(kind, owner, address, stored_kind == kind)) continue;
    femu_slice_t key = auth_oob_key(arena, codes.keys[i]);
    if (!key.ptr || femu_btree_remove(staged, key, NULL) != FEMU_STORE_OK) return false;
  }
  return true;
}

/* Removes the account and every index that names it from a staged tree. */
static bool auth_staged_remove_user(femu_cow_btree_t *staged, const auth_user_rec_t *u, femu_arena_t *arena) {
  bool email_index, phone_index;
  if (!femu_auth_user_indexes(u->email.len, u->phone_number.len, u->provider_count, FEMU_AUTH_MAX_PROVIDERS,
                              &email_index, &phone_index)) return false;
  femu_slice_t key;
  if (email_index) {
    key = auth_email_key(arena, u->email);
    if (key.ptr == NULL || femu_btree_remove(staged, key, NULL) != FEMU_STORE_OK) return false;
  }
  if (phone_index) {
    if (!auth_phone_remove_owner(staged, arena, u->phone_number, u->uid)) return false;
  }
  for (size_t i = 0U; i < u->provider_count; i++) {
    key = auth_idp_key(arena, u->providers[i].provider_id, u->providers[i].raw_id);
    if (!auth_remove_owner(staged, arena, auth_provider_index(key), u->uid)) return false;
  }
  key = auth_uid_key(arena, u->uid);
  return key.ptr != NULL && femu_btree_remove(staged, key, NULL) == FEMU_STORE_OK &&
         auth_oidc_refresh_tombstone_user(staged, u->uid);
}

static bool auth_index_names(const femu_cow_btree_t *tree, femu_slice_t key, femu_slice_t *out_uid) {
  return key.ptr != NULL && femu_btree_get(tree, key, out_uid);
}

/* --- An Address with Several Owners ---
 *
 * The reference keeps every owner of an address (`local_ids_for_email`, store.rs 2009-2051) beside the one an email
 * lookup reaches (`local_id_for_email`). Strict imports accept shared addresses. The emulator can share one
 * when a mixed-case spelling misses the active index or a deletion has cleared it. `email/<addr>` stays the owner a lookup
 * reaches; an import that shares an address records the owner `email/<addr>` named until then and the imported
 * account under `emailown/<addr>\0<uid>`, valued with the order they were recorded in (`emailown#seq`). A record is
 * never removed: it counts only while its account exists and holds the address, so a deletion or an address change
 * needs no bookkeeping. verification/tla/EmailOwners.tla checks this against the reference's two indexes. */

static const char kAuthEmailOwnerSeq[] = "emailown#seq";

/* `emailown/<lowercase addr>\0` followed by `uid` (an empty `uid` gives the prefix of the address's records). */
static femu_slice_t auth_email_owner_key(femu_arena_t *arena, femu_slice_t email, femu_slice_t uid) {
  femu_slice_t ek = auth_email_key(arena, email);
  size_t separator;
  size_t len = femu_auth_owner_key_shape(ek.len, uid.len, SIZE_MAX, &separator);
  if (ek.ptr == NULL || len == 0U) return (femu_slice_t){0};
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, len);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, "emailown/", 9U);
  if (ek.len > 6U) memcpy(buf + 9U, ek.ptr + 6U, ek.len - 6U);
  buf[separator] = 0U;
  if (uid.len > 0U) memcpy(buf + separator + 1U, uid.ptr, uid.len);
  return femu_slice_from_bytes(buf, len);
}

/* Records `uid` as an owner of `email` in `tree`. A record already there keeps its order unless `latest`: the
 * imported account is the newest holder even when an earlier account of its uid left a record behind. */
static bool auth_email_record_owner(femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t email, femu_slice_t uid,
                                    bool latest) {
  femu_slice_t key = auth_email_owner_key(arena, email, uid);
  if (key.ptr == NULL) return false;
  femu_slice_t existing;
  if (!latest && femu_btree_get(tree, key, &existing)) return true;
  uint64_t seq = 1U;
  femu_slice_t stored;
  if (femu_btree_get(tree, femu_slice_from_cstr(kAuthEmailOwnerSeq), &stored) && stored.len == 20U) {
    seq = 0U;
    for (size_t i = 0U; i < 20U; i++) seq = femu_auth_order_step(seq, stored.ptr[i]);
  }
  char *text = (char *)femu_arena_alloc(arena, 2U * 21U);
  if (text == NULL) return false;
  snprintf(text, 21U, "%020" PRIu64, (uint64_t)seq);
  snprintf(text + 21U, 21U, "%020" PRIu64, femu_auth_uid_sequence(seq, false));
  return femu_btree_upsert(tree, key, femu_slice_from_bytes((const uint8_t *)text, 20U), NULL) == FEMU_STORE_OK &&
         femu_btree_upsert(tree, femu_slice_from_cstr(kAuthEmailOwnerSeq), femu_slice_from_bytes((const uint8_t *)text + 21U, 20U),
                           NULL) == FEMU_STORE_OK;
}

typedef struct {
  femu_slice_t uid;
  femu_slice_t order; /* the record's 20 digits; empty for the lookup's owner without a record (sorted last) */
  bool has_password;
} auth_email_owner_t;

typedef struct {
  femu_arena_t *arena;
  femu_slice_t *uids;
  femu_slice_t *orders;
  size_t count, cap;
  size_t prefix_len;
  bool oom;
} auth_email_scan_t;

static bool auth_email_scan_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  auth_email_scan_t *s = (auth_email_scan_t *)ctx;
  if (s->count == s->cap) {
    size_t cap = femu_auth_scan_grow(s->cap, 4U, sizeof(femu_slice_t), SIZE_MAX);
    if (cap == 0U) {
      s->oom = true;
      return false;
    }
    femu_slice_t *uids = (femu_slice_t *)femu_arena_alloc(s->arena, cap * sizeof(femu_slice_t));
    femu_slice_t *orders = (femu_slice_t *)femu_arena_alloc(s->arena, cap * sizeof(femu_slice_t));
    if (uids == NULL || orders == NULL) {
      s->oom = true;
      return false;
    }
    if (s->count > 0U) {
      memcpy(uids, s->uids, s->count * sizeof(femu_slice_t));
      memcpy(orders, s->orders, s->count * sizeof(femu_slice_t));
    }
    s->uids = uids;
    s->orders = orders;
    s->cap = cap;
  }
  size_t suffix;
  if (!femu_auth_owner_suffix(s->prefix_len, key.len, &suffix)) {
    s->oom = true;
    return false;
  }
  s->uids[s->count] = femu_svc_arena_dup(s->arena, femu_slice_from_bytes(key.ptr + s->prefix_len, suffix));
  s->orders[s->count] = femu_svc_arena_dup(s->arena, val);
  if (s->uids[s->count].ptr == NULL || s->orders[s->count].ptr == NULL) {
    s->oom = true;
    return false;
  }
  s->count++;
  return true;
}

static int auth_email_owner_cmp(const void *a, const void *b) {
  const auth_email_owner_t *x = (const auth_email_owner_t *)a, *y = (const auth_email_owner_t *)b;
  size_t width = femu_auth_order_width(x->order.len, y->order.len);
  int order = width == 0U ? 0 : memcmp(x->order.ptr, y->order.ptr, width);
  return femu_auth_order_cmp(x->order.len, y->order.len, order);
}

/* Whether the account `uid` of `tree` exists and holds `email` (`*out_found`); `false` when out of memory. */
static bool auth_email_held_by(const femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t email, femu_slice_t uid,
                               bool *out_found, auth_user_rec_t *out_rec) {
  *out_found = false;
  bool exists = false;
  if (!load_user_by_uid(tree, uid, arena, &exists, out_rec, NULL)) return false;
  if (!exists || out_rec->email.len == 0U) return true;
  *out_found = femu_auth_email_equal(email, out_rec->email);
  return true;
}

/* Every account of `tree` that holds `email`, in the order the reference creates them (`users_by_email`): the
 * recorded owners in their order, then the lookup's owner when no record names it. `false` when out of memory. */
static bool auth_email_owners(const femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t email, auth_email_owner_t **out,
                              size_t *out_count) {
  *out = NULL;
  *out_count = 0U;
  femu_slice_t lo = auth_email_owner_key(arena, email, femu_slice_from_bytes(NULL, 0U));
  if (lo.ptr == NULL) return false;
  uint8_t *hi_buf = (uint8_t *)femu_arena_alloc(arena, lo.len);
  if (hi_buf == NULL) return false;
  memcpy(hi_buf, lo.ptr, lo.len);
  hi_buf[lo.len - 1U] = 1U; /* the byte after the separator */
  auth_email_scan_t s;
  memset(&s, 0, sizeof(s));
  s.arena = arena;
  s.prefix_len = lo.len;
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, lo};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes(hi_buf, lo.len)};
  (void)femu_btree_range_scan(tree, from, to, false, 0U, 0U, auth_email_scan_cb, &s);
  if (s.oom) return false;
  size_t capacity = femu_auth_owner_buffer(s.count, 1U, SIZE_MAX / sizeof(auth_email_owner_t));
  if (capacity == 0U) return false;
  auth_email_owner_t *owners = (auth_email_owner_t *)femu_arena_alloc(arena, capacity * sizeof(auth_email_owner_t));
  if (owners == NULL) return false;
  size_t n = 0U;
  bool active_recorded = false;
  femu_slice_t active;
  femu_slice_t key = auth_email_key(arena, email);
  if (key.ptr == NULL) return false;
  bool has_active = auth_index_names(tree, key, &active);
  if (has_active) {
    active = femu_svc_arena_dup(arena, active);
    if (active.ptr == NULL) return false;
  }
  for (size_t i = 0U; i < s.count; i++) {
    bool held = false;
    auth_user_rec_t rec;
    if (!auth_email_held_by(tree, arena, email, s.uids[i], &held, &rec)) return false;
    if (!held) continue;
    active_recorded = femu_auth_owner_seen(has_active, active_recorded, has_active && femu_slice_eq(active, s.uids[i]));
    owners[n++] = (auth_email_owner_t){s.uids[i], s.orders[i], rec.password_hash.len > 0U};
  }
  if (has_active && !active_recorded) {
    bool held = false;
    auth_user_rec_t rec;
    if (!auth_email_held_by(tree, arena, email, active, &held, &rec)) return false;
    if (held) owners[n++] = (auth_email_owner_t){active, femu_slice_from_bytes(NULL, 0U), rec.password_hash.len > 0U};
  }
  if (n > 1U) qsort(owners, n, sizeof(auth_email_owner_t), auth_email_owner_cmp);
  *out = owners;
  *out_count = n;
  return true;
}

/* Imports have already removed any previous account with this UID. Preserve every owner of
 * a shared address and fail the staged write if the owner scan or an allocation fails. */
static bool auth_import_email_owners(femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t key,
                                     const auth_user_rec_t *user) {
  if (user->email.len == 0U) return true;
  femu_slice_t active;
  bool indexed = auth_index_names(tree, key, &active);
  auth_email_owner_t *owners = NULL;
  size_t count = 0U;
  bool scanned = !indexed && auth_email_owners(tree, arena, user->email, &owners, &count);
  uint32_t action = femu_auth_import_owner(indexed, scanned, count);
  if (action != 1U) return action == 2U;
  if (indexed) {
    active = femu_svc_arena_dup(arena, active);
    if (active.ptr == NULL || !auth_email_record_owner(tree, arena, user->email, active, false)) return false;
  }
  return auth_email_record_owner(tree, arena, user->email, user->uid, true);
}

/* Whether `email` belongs to an account of `tree` other than `self` (empty: any), as `email_owned_by_other`
 * (store.rs 2009) judges it over every owner. Out of memory answers `true`: the caller refuses. */
static bool auth_email_taken(const femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t email, femu_slice_t self) {
  femu_slice_t active;
  femu_slice_t key = auth_email_key(arena, email);
  bool indexed = auth_index_names(tree, key, &active);
  if (femu_auth_email_reservation(key.ptr != NULL, indexed, indexed && femu_slice_eq(active, self))) return true;
  auth_email_owner_t *owners = NULL;
  size_t count = 0U;
  if (!auth_email_owners(tree, arena, email, &owners, &count)) return true;
  for (size_t i = 0U; i < count; i++) {
    if (!femu_slice_eq(owners[i].uid, self)) return true;
  }
  return false;
}

/* The account a password sign-in with `email` reaches (`password_owner_by_email`, store.rs 5299): none without the
 * lookup's owner; else the earliest owner with a password, else the lookup's owner. `false` when out of memory. */
static bool auth_email_password_owner(const femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t email, bool *out_found,
                                      femu_slice_t *out_uid) {
  *out_found = false;
  femu_slice_t active;
  femu_slice_t key = auth_email_key(arena, email);
  uint32_t state = femu_auth_active_state(key.ptr != NULL, auth_index_names(tree, key, &active));
  if (state != 2U) return state == 1U;
  *out_found = true;
  *out_uid = femu_svc_arena_dup(arena, active);
  if (out_uid->ptr == NULL) return false;
  /* Fast path: when at most one owner record exists and it matches `active`, `active` is the sole owner
   * regardless of password presence, avoiding duplicate `load_user_by_uid` JSON decoding and `qsort`. */
  femu_slice_t lo = auth_email_owner_key(arena, email, femu_slice_from_bytes(NULL, 0U));
  if (lo.ptr == NULL) return false;
  uint8_t *hi_buf = (uint8_t *)femu_arena_alloc(arena, lo.len);
  if (hi_buf == NULL) return false;
  memcpy(hi_buf, lo.ptr, lo.len);
  hi_buf[lo.len - 1U] = 1U;
  auth_email_scan_t s;
  memset(&s, 0, sizeof(s));
  s.arena = arena;
  s.prefix_len = lo.len;
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, lo};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes(hi_buf, lo.len)};
  (void)femu_btree_range_scan(tree, from, to, false, 0U, 0U, auth_email_scan_cb, &s);
  if (s.oom) return false;
  if (s.count == 0U || (s.count == 1U && femu_slice_eq(s.uids[0], *out_uid))) {
    return true;
  }
  auth_email_owner_t *owners = NULL;
  size_t count = 0U;
  if (!auth_email_owners(tree, arena, email, &owners, &count)) return false;
  for (size_t i = 0U; i < count; i++) {
    if (owners[i].has_password) {
      *out_uid = owners[i].uid;
      break;
    }
  }
  return true;
}

/* --- JSON Helpers Shared with the Other Auth Files (`femu_auth_internal.h`) --- */

const femu_json_val_t *auth_json_path2(const femu_json_val_t *obj, const char *outer, const char *inner) {
  const femu_json_val_t *o = obj->kind == FEMU_JSON_OBJECT ? femu_json_object_get(obj, femu_slice_from_cstr(outer)) : NULL;
  return (o != NULL && o->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(o, femu_slice_from_cstr(inner)) : NULL;
}

bool auth_json_only_members(const femu_json_val_t *obj, const char *const *names, size_t count) {
  if (obj->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0U; i < obj->u.object_val.count; i++) {
    bool known = false;
    for (size_t j = 0U; j < count; j++) {
      femu_slice_t key = obj->u.object_val.members[i].key;
      femu_slice_t allowed = femu_slice_from_cstr(names[j]);
      if (femu_auth_text_is(key.ptr, key.len, allowed.ptr, allowed.len)) known = true;
    }
    if (!known) return false;
  }
  return true;
}

bool auth_json_has_non_null(const femu_json_val_t *v) {
  return v != NULL && v->kind != FEMU_JSON_NULL;
}

/* `accounts:update`'s `deleteAttribute` (reference `parse_update`), as bits. */
enum {
  AUTH_DELETE_DISPLAY_NAME = 1U,
  AUTH_DELETE_PHOTO_URL = 2U,
  AUTH_DELETE_PASSWORD = 4U,
  AUTH_DELETE_EMAIL = 8U,
};

/* Reads `deleteAttribute` (absent: nothing). Returns NULL with `*out_mask` set, or the refusal: a message
 * (`string_list`: not a list, or an entry not a string), or "" for a value that names no attribute, the
 * entry's index in `*out_bad_index`. */
static const char *auth_delete_attributes(const femu_json_val_t *jda, unsigned *out_mask, size_t *out_bad_index,
                                          femu_slice_t *out_bad_name) {
  *out_mask = 0U;
  *out_bad_index = 0U;
  if (jda == NULL) return NULL;
  if (jda->kind != FEMU_JSON_ARRAY) return "INVALID_ARGUMENT : deleteAttribute must be an array";
  static const char *const names[] = {"USER_ATTRIBUTE_NAME_UNSPECIFIED", "EMAIL", "DISPLAY_NAME", "PROVIDER",
                                      "PHOTO_URL", "PASSWORD", "RAW_USER_INFO"};
  for (size_t i = 0U; i < jda->u.array_val.count; i++) {
    const femu_json_val_t *v = &jda->u.array_val.items[i];
    bool integer = v->kind == FEMU_JSON_INT64;
    uint64_t code;
    if (v->kind != FEMU_JSON_STRING &&
        !femu_auth_imported_number_ok(integer, integer ? v->u.int64_val : 0, 0U, sizeof(names) / sizeof(*names) - 1U, &code)) {
      return "INVALID_ARGUMENT : deleteAttribute entries must be strings";
    }
  }
  static const struct {
    const char *name;
    unsigned bit;
  } kAttributes[] = {
      {"USER_ATTRIBUTE_NAME_UNSPECIFIED", 0U}, {"DISPLAY_NAME", AUTH_DELETE_DISPLAY_NAME},
      {"PHOTO_URL", AUTH_DELETE_PHOTO_URL},    {"PASSWORD", AUTH_DELETE_PASSWORD},
      {"EMAIL", AUTH_DELETE_EMAIL},
  };
  for (size_t i = 0U; i < jda->u.array_val.count; i++) {
    const femu_json_val_t *v = &jda->u.array_val.items[i];
    femu_slice_t name = v->kind == FEMU_JSON_STRING ? v->u.str_val : femu_slice_from_cstr(names[v->u.int64_val]);
    bool known = false;
    for (size_t k = 0U; !known && k < sizeof(kAttributes) / sizeof(kAttributes[0]); k++) {
      femu_slice_t label = femu_slice_from_cstr(kAttributes[k].name);
      if (femu_auth_text_is(name.ptr, name.len, label.ptr, label.len)) {
        known = true;
        *out_mask |= kAttributes[k].bit;
      }
    }
    if (!known) {
      *out_bad_index = i;
      *out_bad_name = name;
      return "";
    }
  }
  return NULL;
}

/* A string as Rust's `{:?}` writes it: quoted, with `"` and `\` escaped, `\0`, `\t`, `\r`, `\n`, and other
 * control characters as `\u{hex}`. */
static void auth_put_rust_debug_str(femu_sbuf_t *b, femu_slice_t s) {
  uint8_t escaped[6] = {0};
  (void)femu_sbuf_put_byte(b, '"');
  for (size_t i = 0U; i < s.len; i++) {
    size_t length = femu_auth_debug_byte(s.ptr[i], escaped);
    (void)femu_sbuf_put(b, escaped, length);
  }
  (void)femu_sbuf_put_byte(b, '"');
}

/* The proto enum decoder's refusal of `deleteAttribute[index]` (reference `proto_field_error`). */
static bool auth_reply_delete_attribute_value(femu_arena_t *arena,
                                              size_t index,
                                              femu_slice_t value,
                                              uint16_t *out_status,
                                              const char **out_reason,
                                              const char **out_content_type,
                                              femu_slice_t *out_body) {
  char field[48];
  size_t fn = femu_google_indexed(field, sizeof(field), "delete_attribute", index, false, NULL);
  femu_sbuf_t msg;
  size_t initial = femu_auth_record_size(160U, value.len, value.len, SIZE_MAX);
  if (initial == 0U) return auth_reply_oom(arena, AUTH_OUT);
  femu_sbuf_init(&msg, arena, initial);
  auth_put_rust_debug_str(&msg, value);
  femu_slice_t detail;
  if (!femu_sbuf_finish_arena(&msg, &detail)) return auth_reply_oom(arena, AUTH_OUT);
  femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr(field),
                                                 femu_slice_from_cstr("type.googleapis.com/google.cloud.identitytoolkit.v1.SetAccountInfoRequest.UserAttributeName"), FEMU_GOOGLE_LITERAL, detail);
  if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
  femu_sbuf_t b;
  size_t capacity = femu_auth_message_capacity(message.len, 256U, SIZE_MAX);
  if (capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"reason\":\"invalid\"}],\"status\":\"INVALID_ARGUMENT\"");
  (void)femu_sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_bytes((const uint8_t *)field, (size_t)fn));
  (void)femu_sbuf_puts(&b, ",\"description\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, "}]}]}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

/* `DELETE /emulator/v1/projects/{p}/accounts`: every account, code and session goes; the project's
 * configuration stays (`AuthStore::clear` leaves `config` alone). An empty fork is adopted so that named
 * snapshots of the store stay intact. */
static bool auth_wipe_accounts(femu_services_t *svc, femu_arena_t *arena) {
  femu_cow_btree_t empty_auth;
  femu_btree_init(&empty_auth);
  const size_t count = auth_config_store_key_count();
  for (size_t i = 0U; i <= count; i++) {
    femu_slice_t key = femu_slice_from_cstr(i == count ? "identityPlatform:initialized" : auth_config_store_key_at(i));
    femu_slice_t stored;
    bool present = femu_btree_get(&svc->auth_store, key, &stored);
    femu_slice_t kept = present ? femu_svc_arena_dup(arena, stored) : (femu_slice_t){0};
    bool inserted = kept.ptr != NULL && femu_btree_upsert(&empty_auth, key, kept, NULL) == FEMU_STORE_OK;
    if (femu_auth_config_action(present, kept.ptr != NULL, inserted) == 0U) {
      femu_btree_destroy(&empty_auth);
      return false;
    }
  }
  /* The project's wipe leaves its tenants alone (`AuthStore::clear` is the project store's). */
  if (!auth_tenant_copy_registry(&svc->auth_store, &empty_auth, arena) ||
      !auth_saml_config_copy(&svc->auth_store, &empty_auth) ||
      !auth_oidc_and_didp_config_copy(&svc->auth_store, &empty_auth)) {
    femu_btree_destroy(&empty_auth);
    return false;
  }
  femu_btree_adopt_fork(&svc->auth_store, &empty_auth);
  return true;
}


#include "femu_auth_admin_mfa.inc"
#include "femu_authcfg_policy_rules.h"
#include "femu_auth_dispatch.inc"
