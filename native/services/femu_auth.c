#include "femu_logging_emulator.h"
#include "femu_google_json.h"
#include <stdarg.h>
#include "femu_auth_internal.h"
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
#include "femu_auth_signup_quota.h"
#include "femu_oidc_refresh_budget.h"
#include "femu_pwhash.h"
#include "femu_session_scope.h"

#include <math.h>
#include <time.h>

/* --- Auth Store Key Builders (Collision-Free Namespace Prefixes) --- */

femu_slice_t auth_uid_key(femu_arena_t *arena, femu_slice_t uid) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, 4U + uid.len);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, "uid/", 4U);
  if (uid.len > 0U) memcpy(buf + 4U, uid.ptr, uid.len);
  return femu_slice_from_bytes(buf, 4U + uid.len);
}

/* The Rust store uses str::to_lowercase() for both the index and the saved email, in every profile. */
femu_slice_t auth_email_key(femu_arena_t *arena, femu_slice_t email) {
  size_t ascii = 0U;
  while (ascii < email.len && email.ptr[ascii] < 128U) ascii++;
  size_t capacity = femu_auth_email_capacity(email.len, ascii == email.len, SIZE_MAX);
  if (capacity == 0U) return (femu_slice_t){0};
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, capacity);
  if (buf == NULL) return (femu_slice_t){0};
  memcpy(buf, "email/", 6U);
  if (ascii == email.len) {
    for (size_t i = 0U; i < email.len; i++) {
      uint8_t c = email.ptr[i];
      buf[6U + i] = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c;
    }
    return femu_slice_from_bytes(buf, capacity);
  }
  femu_email_cursor_t cursor = {.input = email};
  size_t used = 6U;
  for (;;) {
    uint32_t byte = femu_email_next(&cursor);
    if (byte == 256U) return femu_slice_from_bytes(buf, used);
    if (byte > 255U || used == capacity) return (femu_slice_t){0};
    buf[used++] = (uint8_t)byte;
  }
}

/* The original and lowercase spellings can have different byte lengths. */
static femu_slice_t auth_stored_email(femu_slice_t key) {
  return femu_slice_from_bytes(key.ptr + 6U, key.len - 6U);
}

femu_slice_t auth_phone_key(femu_arena_t *arena, femu_slice_t phone) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, 6U + phone.len);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, "phone/", 6U);
  if (phone.len > 0U) memcpy(buf + 6U, phone.ptr, phone.len);
  return femu_slice_from_bytes(buf, 6U + phone.len);
}

static femu_slice_t auth_idp_key(femu_arena_t *arena, femu_slice_t provider_id, femu_slice_t raw_id) {
  femu_slice_t ep, er;
  if (!femu_svc_percent_encode(provider_id, arena, &ep) ||
      !femu_svc_percent_encode(raw_id, arena, &er)) {
    return femu_slice_from_bytes(NULL, 0U);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 8U + ep.len + er.len);
  (void)femu_sbuf_puts(&b, "idp/");
  (void)femu_sbuf_put(&b, ep.ptr, ep.len);
  (void)femu_sbuf_put_byte(&b, '/');
  (void)femu_sbuf_put(&b, er.ptr, er.len);
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return femu_slice_from_bytes(NULL, 0U);
  return out;
}

static femu_slice_t auth_oob_key(femu_arena_t *arena, femu_slice_t code) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, 4U + code.len);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, "oob/", 4U);
  if (code.len > 0U) memcpy(buf + 4U, code.ptr, code.len);
  return femu_slice_from_bytes(buf, 4U + code.len);
}

static femu_slice_t auth_vcode_key(femu_arena_t *arena, femu_slice_t sinfo) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, 6U + sinfo.len);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, "vcode/", 6U);
  if (sinfo.len > 0U) memcpy(buf + 6U, sinfo.ptr, sinfo.len);
  return femu_slice_from_bytes(buf, 6U + sinfo.len);
}

/* Identity Toolkit's error of `status` (`api_error.rs`, `identity_invalid`): the message twice, once in a fixed
 * global/invalid detail, and no canonical `status`. */
static bool auth_reply_identity_text(femu_arena_t *arena,
                                     uint16_t status,
                                     const char *reason,
                                     femu_slice_t text,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 192U);
  char head[48];
  (void)snprintf(head, sizeof(head), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_puts(&b, head);
  (void)femu_sbuf_put_json_str(&b, text);
  (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":");
  (void)femu_sbuf_put_json_str(&b, text);
  (void)femu_sbuf_puts(&b, ",\"domain\":\"global\",\"reason\":\"invalid\"}]}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  *out_status = status;
  *out_reason = reason;
  *out_content_type = "application/json";
  return true;
}

static bool auth_reply_quota_unavailable(femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body);
static bool auth_signup_quota_commit(femu_services_t *svc, femu_i128_t fallback_now, femu_arena_t *arena);

bool auth_reply_identity_error(femu_arena_t *arena,
                               uint16_t status,
                               const char *reason,
                               const char *message,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  return auth_reply_identity_text(arena, status, reason, femu_slice_from_cstr(message), out_status, out_reason,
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

static void auth_hash_password_hex(const femu_services_t *svc, femu_slice_t pw, char out_hex[65]) {
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, pw, mac);
  static const char k_hex[] = "0123456789abcdef";
  for (size_t i = 0U; i < 32U; i++) {
    out_hex[i * 2U] = k_hex[mac[i] >> 4U];
    out_hex[i * 2U + 1U] = k_hex[mac[i] & 0x0FU];
  }
  out_hex[64] = '\0';
}

static bool ascii_case_eq(femu_slice_t a, femu_slice_t b) {
  if (a.len != b.len) return false;
  for (size_t i = 0U; i < a.len; i++) {
    uint8_t ca = a.ptr[i], cb = b.ptr[i];
    if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32U);
    if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb + 32U);
    if (ca != cb) return false;
  }
  return true;
}

static bool valid_http_uri(femu_slice_t u) {
  if (u.len > 7U && memcmp(u.ptr, "http://", 7U) == 0) return true;
  if (u.len > 8U && memcmp(u.ptr, "https://", 8U) == 0) return true;
  return false;
}

static bool valid_email_identifier(femu_slice_t s) {
  if (s.len < 3U || s.len > 320U) return false;
  size_t at = SIZE_MAX;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c <= 0x20U || c == 0x7FU) return false;
    if (c == '@') {
      if (at != SIZE_MAX) return false;
      at = i;
    }
  }
  return at != SIZE_MAX && at > 0U && at + 1U < s.len;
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

/* File and store timestamps are signed decimal i64 values without surrounding whitespace. */
static bool auth_parse_file_time(femu_slice_t s, int64_t *out) {
  if (s.len == 0U) return false;
  bool negative = s.ptr[0] == '-';
  size_t first = negative || s.ptr[0] == '+' ? 1U : 0U;
  if (first == s.len) return false;
  uint64_t value = 0U;
  uint64_t limit = (uint64_t)INT64_MAX + (negative ? 1U : 0U);
  for (size_t i = first; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c < '0' || c > '9' || !femu_json_decimal_append(value, limit, (uint8_t)(c - '0'), &value)) return false;
  }
  *out = negative ? (value == limit ? INT64_MIN : -(int64_t)value) : (int64_t)value;
  return true;
}

static int64_t auth_timestamp_millis(femu_timestamp_t ts) {
  return ts.seconds * 1000LL + (int64_t)(ts.nanos / 1000000U);
}

static int64_t auth_instant_millis(femu_i128_t at) {
  return auth_timestamp_millis(femu_services_i128_to_ts(at));
}

static void auth_log_notice(femu_services_t *svc, const char *fmt, ...) {
  va_list args, copy;
  va_start(args, fmt);
  va_copy(copy, args);
  int n = vsnprintf(NULL, 0, fmt, copy);
  va_end(copy);
  char *message = n > 0 ? malloc((size_t)n + 1) : NULL;
  if (message) {
    vsnprintf(message, (size_t)n + 1, fmt, args);
    fprintf(stdout, "  auth: %s", message);
    if (svc->logging && svc->auth_now_fn) {
      int64_t ms = (int64_t)(femu_i128_to_native(svc->auth_now_fn(svc->auth_now_ctx)) / 1000000);
      femu_log_publish(svc->logging, &(femu_log_input_t){"info", femu_slice_from_cstr(message), ms, "auth", NULL, false, NULL});
    }
    free(message);
  }
  va_end(args);
}


static bool auth_decode_last_refresh_at(femu_slice_t text, auth_user_rec_t *u) {
  femu_i128_t at;
  if (femu_parse_rfc3339(text, &at, NULL) != FEMU_CLOCK_OK) return false;
  femu_timestamp_t ts = femu_services_i128_to_ts(at);
  u->has_last_refresh_at = true;
  u->last_refresh_at_ms = auth_timestamp_millis(ts);
  u->last_refresh_sub_ms_ns = ts.nanos % 1000000U;
  return true;
}

/* Millisecond RFC 3339. The protobuf timestamp form omits the fractional part at exact seconds. */
static size_t auth_format_millis_rfc3339(int64_t ms, bool omit_zero_fraction, char out[FEMU_RFC3339_MAX_BYTES + 8U]) {
  int64_t sec = ms / 1000LL;
  int64_t frac = ms % 1000LL;
  if (frac < 0) {
    frac += 1000LL;
    sec -= 1LL;
  }
  char whole[FEMU_RFC3339_MAX_BYTES];
  size_t wl = 0U;
  if (femu_format_rfc3339(femu_i128_from_sec_nanos(sec, 0U), false, whole, &wl) != FEMU_CLOCK_OK ||
      wl < 2U || whole[wl - 1U] != 'Z') {
    return 0U;
  }
  if (omit_zero_fraction && frac == 0) {
    memcpy(out, whole, wl + 1U);
    return wl;
  }
  int n = snprintf(out, FEMU_RFC3339_MAX_BYTES + 8U, "%.*s.%03dZ", (int)(wl - 1U), whole, (int)frac);
  return n > 0 ? (size_t)n : 0U;
}

/* The whole second a millisecond epoch falls in (floored, so an instant before 1970 stays in its second). */
static int64_t auth_millis_whole_second(int64_t ms) {
  int64_t sec = ms / 1000LL;
  if (ms % 1000LL < 0) sec -= 1LL;
  return sec;
}

static size_t auth_format_artifact_refresh(const auth_user_rec_t *u, char text[FEMU_RFC3339_MAX_BYTES]) {
  int64_t millis = u->last_refresh_at_ms % 1000LL;
  if (millis < 0LL) millis += 1000LL;
  uint32_t nanos = (uint32_t)millis * 1000000U + u->last_refresh_sub_ms_ns;
  femu_i128_t at = femu_i128_from_sec_nanos(auth_millis_whole_second(u->last_refresh_at_ms), nanos);
  size_t len = 0U;
  return femu_format_rfc3339(at, false, text, &len) == FEMU_CLOCK_OK ? len : 0U;
}

/* The refresh epoch of an account: the stored one, or for an account not stored yet its creation's
 * `token_version`. */
static uint64_t auth_refresh_epoch(const auth_user_rec_t *u) {
  return u->refresh_epoch != 0ULL ? u->refresh_epoch : u->token_version;
}

/* `assign_emulator_valid_since`: the second of `now`, earlier or later than before. */
static void auth_assign_emulator_valid_since(auth_user_rec_t *u, femu_i128_t now) {
  u->has_emulator_valid_since = true;
  u->emulator_valid_since_sec = auth_millis_whole_second(auth_instant_millis(now));
}

/* `validSince` never moves backwards (`set_password_for`: `tokens_valid_after.max(whole_second(now))`). */
static void auth_advance_valid_since(auth_user_rec_t *u, femu_i128_t now) {
  int64_t sec = auth_millis_whole_second(auth_instant_millis(now));
  if (!u->has_valid_since || sec > u->valid_since_sec) u->valid_since_sec = sec;
  u->has_valid_since = true;
}

static void auth_mark_created(auth_user_rec_t *u, femu_i128_t now) {
  u->has_created_at = true;
  u->created_at_ms = auth_instant_millis(now);
  auth_advance_valid_since(u, now);
}

/* A password set through the API (`set_password_for`). */
static void auth_mark_password_set(auth_user_rec_t *u, femu_i128_t now) {
  u->has_password_updated_at = true;
  u->password_updated_at_ms = auth_instant_millis(now);
  auth_advance_valid_since(u, now);
  auth_assign_emulator_valid_since(u, now);
}

/* A token issuance never moves `lastRefreshAt` backwards (`store.rs`, `record_token_issuance`). */
static void auth_mark_token_issued(auth_user_rec_t *u, femu_i128_t now) {
  femu_timestamp_t ts = femu_services_i128_to_ts(now);
  int64_t ms = auth_timestamp_millis(ts);
  uint32_t sub_ms = ts.nanos % 1000000U;
  if (!u->has_last_refresh_at || ms > u->last_refresh_at_ms ||
      (ms == u->last_refresh_at_ms && sub_ms > u->last_refresh_sub_ms_ns)) {
    u->last_refresh_at_ms = ms;
    u->last_refresh_sub_ms_ns = sub_ms;
  }
  u->has_last_refresh_at = true;
}

/* A completed sign-in that opens no session (`record_sign_in` alone: a legacy token is no issuance). */
static void auth_mark_signed_in_without_token(auth_user_rec_t *u, femu_i128_t now) {
  u->has_last_login_at = true;
  u->last_login_at_ms = auth_instant_millis(now);
}

/* A completed sign-in (`record_sign_in`) with a secure token. */
static void auth_mark_signed_in(auth_user_rec_t *u, femu_i128_t now) {
  auth_mark_signed_in_without_token(u, now);
  auth_mark_token_issued(u, now);
}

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
  out->display_name_empty = v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val && out->display_name.len == 0U;
  v = femu_json_object_get(ju, femu_slice_from_cstr("photoUrlEmpty"));
  out->photo_url_empty = v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val && out->photo_url.len == 0U;
  v = femu_json_object_get(ju, femu_slice_from_cstr("passwordHash"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->password_hash = v->u.str_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("disabled"));
  if (v != NULL && v->kind == FEMU_JSON_BOOL) out->disabled = v->u.bool_val;
  v = femu_json_object_get(ju, femu_slice_from_cstr("tokenVersion"));
  if (v != NULL && v->kind == FEMU_JSON_INT64 && v->u.int64_val >= 0LL) {
    out->token_version = (uint64_t)v->u.int64_val;
  }
  out->refresh_epoch = out->token_version;
  v = femu_json_object_get(ju, femu_slice_from_cstr("refreshEpoch"));
  if (v != NULL && v->kind == FEMU_JSON_INT64 && v->u.int64_val > 0LL) out->refresh_epoch = (uint64_t)v->u.int64_val;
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
    out->has_created_at = auth_parse_file_time(v->u.str_val, &out->created_at_ms);
  }
  v = femu_json_object_get(ju, femu_slice_from_cstr("lastLoginAt"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) {
    out->has_last_login_at = auth_parse_file_time(v->u.str_val, &out->last_login_at_ms);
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
    out->has_valid_since = auth_parse_file_time(v->u.str_val, &out->valid_since_sec);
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
      if (jp == NULL || jp->kind != FEMU_JSON_STRING || jr == NULL || jr->kind != FEMU_JSON_STRING) continue;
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
  if (value.len == 0U && !set_empty) return;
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
  if (u->display_name_empty && u->display_name.len == 0U) (void)femu_sbuf_puts(&b, ",\"displayNameEmpty\":true");
  if (u->photo_url_empty && u->photo_url.len == 0U) (void)femu_sbuf_puts(&b, ",\"photoUrlEmpty\":true");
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
  if (auth_refresh_epoch(u) > 0ULL) {
    char rebuf[48];
    int ren = snprintf(rebuf, sizeof(rebuf), ",\"refreshEpoch\":%" PRIu64, auth_refresh_epoch(u));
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
  if (u->mfa_factors_json.ptr != NULL) {
    if (u->mfa_factors_json.len > 0U) {
      (void)femu_sbuf_puts(&b, ",\"mfaFactors\":");
      (void)femu_sbuf_put(&b, u->mfa_factors_json.ptr, u->mfa_factors_json.len);
    }
  } else if (u->mfa_factors != NULL) {
    femu_slice_t factors_text;
    if (femu_json_write(u->mfa_factors, arena, &factors_text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_puts(&b, ",\"mfaFactors\":");
    (void)femu_sbuf_put(&b, factors_text.ptr, factors_text.len);
  }
  if (u->mfa_pending_json.ptr != NULL) {
    if (u->mfa_pending_json.len > 0U) {
      (void)femu_sbuf_puts(&b, ",\"mfaPending\":");
      (void)femu_sbuf_put(&b, u->mfa_pending_json.ptr, u->mfa_pending_json.len);
    }
  } else if (u->mfa_pending != NULL) {
    femu_slice_t pending_text;
    if (femu_json_write(u->mfa_pending, arena, &pending_text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_puts(&b, ",\"mfaPending\":");
    (void)femu_sbuf_put(&b, pending_text.ptr, pending_text.len);
  }
  if (u->mfa_totp_enroll_json.ptr != NULL) {
    if (u->mfa_totp_enroll_json.len > 0U) {
      (void)femu_sbuf_puts(&b, ",\"mfaTotpEnroll\":");
      (void)femu_sbuf_put(&b, u->mfa_totp_enroll_json.ptr, u->mfa_totp_enroll_json.len);
    }
  } else if (u->mfa_totp_enroll != NULL) {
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
    if (err == FEMU_JSON_ERR_NUMBER_RANGE && u->custom_attributes_text.ptr != NULL) {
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

static bool auth_has_password(const auth_user_rec_t *u) {
  return u->password_hash.len > 0U;
}

static void auth_put_optional_str(femu_sbuf_t *b, const char *comma_and_name, femu_slice_t value) {
  if (value.len == 0U) return;
  (void)femu_sbuf_puts(b, comma_and_name);
  (void)femu_sbuf_put_json_str(b, value);
}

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
  bool lists_password = u->email.len > 0U && auth_has_password(u);
  if (u->phone_number.len == 0U && u->provider_count == 0U && !lists_password) return;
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
  if (lists_password) {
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
  if (!auth_has_password(u)) return;
  if (u->download_hash.ptr != NULL && u->download_salt.ptr != NULL) {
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
 * sends its stored digest and salt. The digest stored here is HMAC(session secret, password), the same for one
 * password on every account, so what is sent is a keyed digest of it and of the account's ID under a label of its
 * own, and a salt derived the same way: the shape production answers, and nothing a password could be tested
 * against. Returns `false` when out of memory. */
static bool auth_download_hash_material(const femu_services_t *svc, auth_user_rec_t *u, femu_arena_t *arena) {
  static const char kHashLabel[] = "femu-download-hash";
  static const char kSaltLabel[] = "femu-download-salt";
  if (!auth_has_password(u)) return true;
  size_t cap = sizeof(kHashLabel) + u->uid.len + 1U + u->password_hash.len;
  uint8_t *msg = (uint8_t *)femu_arena_alloc(arena, cap);
  if (msg == NULL) return false;
  uint8_t mac[32];
  memcpy(msg, kHashLabel, sizeof(kHashLabel));
  if (u->uid.len > 0U) memcpy(msg + sizeof(kHashLabel), u->uid.ptr, u->uid.len);
  msg[sizeof(kHashLabel) + u->uid.len] = 0U;
  memcpy(msg + sizeof(kHashLabel) + u->uid.len + 1U, u->password_hash.ptr, u->password_hash.len);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, cap), mac);
  if (femu_base64_std_encode(femu_slice_from_bytes(mac, 32U), arena, &u->download_hash) != FEMU_CRYPTO_OK) return false;
  memcpy(msg, kSaltLabel, sizeof(kSaltLabel));
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(kSaltLabel) + u->uid.len), mac);
  return femu_base64_std_encode(femu_slice_from_bytes(mac, 16U), arena, &u->download_salt) == FEMU_CRYPTO_OK;
}

/* `emailVerified` is reported with an address, while true even without one, and for an account an import recorded
 * it for (`email_verified_recorded`). */
static void auth_put_email_verified(femu_sbuf_t *b, const auth_user_rec_t *u) {
  if (u->email.len == 0U && !u->email_verified && !u->email_verified_recorded) return;
  (void)femu_sbuf_puts(b, u->email_verified ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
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
   * administrator created, whose sessions were revoked, or that an OIDC sign-in created (`user_json`). */
  if (u->has_valid_since &&
      (auth_has_password(u) || u->custom_auth || u->admin_created || u->tokens_revoked || u->federated_created)) {
    int tn = snprintf(tb, sizeof(tb), ",\"validSince\":\"%" PRId64 "\"", u->valid_since_sec);
    (void)femu_sbuf_put(b, tb, (size_t)tn);
  }
}

femu_slice_t auth_json_str_member(const femu_json_val_t *obj, const char *name) {
  const femu_json_val_t *v = obj != NULL && obj->kind == FEMU_JSON_OBJECT ? femu_json_object_get(obj, femu_slice_from_cstr(name)) : NULL;
  return (v != NULL && v->kind == FEMU_JSON_STRING) ? v->u.str_val : femu_slice_from_bytes(NULL, 0U);
}

/* A phone number as a pending-credential answer shows it (`obfuscate_phone_number`): the `+`, the last four
 * digits, and `*` for every digit between. */
static void auth_put_obfuscated_phone(femu_sbuf_t *b, femu_slice_t phone) {
  (void)femu_sbuf_put_byte(b, '"');
  for (size_t i = 0U; i < phone.len; i++) {
    bool shown = i == 0U || i + 4U >= phone.len;
    (void)femu_sbuf_put_byte(b, shown ? phone.ptr[i] : (uint8_t)'*');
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
      int cmp = valid[a] && valid[z] ? femu_i128_cmp(times[a], times[z]) : (valid[a] ? -1 : valid[z] ? 1 : 0);
      if (cmp < 0 || (cmp == 0 && (!phone[a] || phone[z]))) break;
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
  if (!auth_json_int_member(factor, "utcSeconds", &sec) || femu_auth_factor_edge(sec) == 0U ||
      !auth_json_int_member(factor, "utcNanos", &nanos) || nanos < 0 || nanos >= 1000000000LL) return false;
  *when = femu_i128_from_sec_nanos(sec, (uint32_t)nanos);
  return true;
}

static size_t auth_factor_export_time(femu_i128_t when, char out[FEMU_RFC3339_MAX_BYTES + 8U]) {
  femu_timestamp_t ts = femu_services_i128_to_ts(when);
  uint32_t edge = femu_auth_factor_edge(ts.seconds);
  if (edge == 0U) return auth_format_millis_rfc3339(auth_timestamp_millis(ts), false, out);
  int64_t midnight = edge == 1U ? -62167305600LL : 253402300800LL;
  unsigned seconds = (unsigned)(ts.seconds - midnight);
  int n = snprintf(out, FEMU_RFC3339_MAX_BYTES + 8U, "%sT%02u:%02u:%02u.%03uZ",
                   edge == 1U ? "-001-12-31" : "10000-01-01", seconds / 3600U, seconds / 60U % 60U,
                   seconds % 60U, (unsigned)(ts.nanos / 1000000U));
  return n > 0 && (size_t)n < FEMU_RFC3339_MAX_BYTES + 8U ? (size_t)n : 0U;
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
    if (phone.ptr == NULL) {
      (void)femu_sbuf_puts(b, ",\"totpInfo\":{}}");
      continue;
    }
    (void)femu_sbuf_puts(b, ",\"phoneInfo\":");
    if (redacted) auth_put_obfuscated_phone(b, phone);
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
      if ((phone.ptr == NULL) != (pass == 1U)) continue;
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
        size_t cap = key.len / 8U * 5U + key.len % 8U * 5U / 8U;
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
  auth_put_optional_str(b, ",\"email\":", u->email);
  auth_put_email_verified(b, u);
  auth_put_profile_str(b, ",\"displayName\":", u->display_name, u->display_name_empty);
  auth_put_profile_str(b, ",\"photoUrl\":", u->photo_url, u->photo_url_empty);
  auth_put_optional_str(b, ",\"phoneNumber\":", u->phone_number);
  if (u->disabled || u->admin_created) (void)femu_sbuf_puts(b, u->disabled ? ",\"disabled\":true" : ",\"disabled\":false");
  /* Management views preserve source text, even for an empty object. File exports use canonical JSON. */
  if (u->custom_claims != NULL && u->custom_claims->kind == FEMU_JSON_OBJECT &&
      femu_auth_attributes_original(cli_artifact, u->custom_attributes_text.ptr != NULL)) {
    (void)femu_sbuf_puts(b, ",\"customAttributes\":");
    (void)femu_sbuf_put_json_str(b, u->custom_attributes_text);
  } else if (u->custom_claims != NULL && u->custom_claims->kind == FEMU_JSON_OBJECT &&
             u->custom_claims->u.object_val.count > 0U) {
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
  if (femu_auth_parse_stored_user(copy, arena, &parsed) != FEMU_JSON_OK || parsed.kind != FEMU_JSON_OBJECT) return true;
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
  if (femu_auth_parse_stored_user(copy, arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) return false;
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
  static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  uint8_t msg[40];
  uint8_t mac[32];
  size_t label_len = strlen(label);
  if (label_len > sizeof(msg) - 8U) label_len = sizeof(msg) - 8U;
  memcpy(msg, label, label_len);
  femu_tx_pack_u64_be(msg + label_len, seq);
  femu_hmac_sha256(secret, femu_slice_from_bytes(msg, label_len + 8U), mac);
  size_t n = 0U;
  for (size_t w = 0U; w < 3U; w++) {
    uint64_t word = 0ULL;
    for (size_t i = 0U; i < 8U; i++) word = (word << 8U) | mac[w * 8U + i];
    for (size_t d = 0U; d < 10U && n < FEMU_AUTH_GENERATED_UID_CHARS; d++) {
      out[n++] = kAlphabet[word % 62ULL];
      word /= 62ULL;
    }
  }
}

static void auth_generated_uid(femu_slice_t secret, uint64_t seq, char out[FEMU_AUTH_GENERATED_UID_CHARS]) {
  auth_id28(secret, "femu-auto-uid", seq, out);
}

/* Production's second-factor rules (store.rs `second_factor_rules_are_production` 4036-4043, set for the strict
 * profile by `set_production_mfa(!stateless_refresh_tokens)`, identity_toolkit.rs 5136). */
static bool auth_mfa_production(const femu_services_t *svc) {
  return svc->profile.kind == FEMU_PROFILE_STRICT;
}

#define AUTH_ENROLLMENT_ID_MAX 36U

/* A version-4 UUID in lower case drawn from `msg` (store.rs `new_enrollment_id` 5826-5850): the first 16 bytes of
 * the service's HMAC of it, with the version and variant bits set. */
static void auth_uuid4(femu_slice_t secret, femu_slice_t msg, char out[AUTH_ENROLLMENT_ID_MAX]) {
  static const char kHex[] = "0123456789abcdef";
  uint8_t mac[32];
  femu_hmac_sha256(secret, msg, mac);
  mac[6] = (uint8_t)((mac[6] & 0x0FU) | 0x40U);
  mac[8] = (uint8_t)((mac[8] & 0x3FU) | 0x80U);
  size_t n = 0U;
  for (size_t i = 0U; i < 16U; i++) {
    if (i == 4U || i == 6U || i == 8U || i == 10U) out[n++] = '-';
    out[n++] = kHex[mac[i] >> 4U];
    out[n++] = kHex[mac[i] & 0x0FU];
  }
}

/* A new factor's enrollment ID for sequence number `seq`: a version-4 UUID under production's rules, else the
 * 28-character ID of the official emulator's shape (`new_enrollment_id`). `NULL` when out of memory. */
static femu_slice_t auth_new_enrollment_id(const femu_services_t *svc, uint64_t seq, femu_arena_t *arena) {
  char id[AUTH_ENROLLMENT_ID_MAX];
  if (!auth_mfa_production(svc)) {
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

/* A factor's enrollment time at the precision production keeps (store.rs `factor_time` 5803-5809): microseconds
 * when the user enrolls it, milliseconds when an administrator writes it; unchanged under the emulator's rules. */
static femu_i128_t auth_factor_time(const femu_services_t *svc, femu_i128_t now, bool by_admin) {
  if (!auth_mfa_production(svc)) return now;
  femu_timestamp_t ts = femu_services_i128_to_ts(now);
  uint32_t unit = by_admin ? 1000000U : 1000U;
  return femu_i128_from_sec_nanos(ts.seconds, (ts.nanos / unit) * unit);
}

static bool alloc_unique_auto_uid(femu_slice_t secret,
                                  const femu_cow_btree_t *tree,
                                  uint64_t start_seq,
                                  femu_arena_t *arena,
                                  femu_slice_t *out_uid,
                                  uint64_t *out_next_seq) {
  uint64_t seq = start_seq < 1ULL ? 1ULL : start_seq;
  for (;;) {
    char auto_uid[FEMU_AUTH_GENERATED_UID_CHARS];
    auth_generated_uid(secret, seq, auto_uid);
    femu_slice_t cand = femu_slice_from_bytes((const uint8_t *)auto_uid, sizeof(auto_uid));
    femu_slice_t uk = auth_uid_key(arena, cand);
    if (uk.ptr == NULL) return false;
    femu_slice_t dummy;
    if (!femu_btree_get(tree, uk, &dummy)) {
      *out_uid = femu_svc_arena_dup(arena, cand);
      if (out_uid->ptr == NULL) return false;
      *out_next_seq = seq + 1ULL;
      return true;
    }
    seq++;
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
    uint8_t *tmsg = (uint8_t *)femu_arena_alloc(arena, head + tenant.len + uid.len);
    if (tmsg == NULL) return false;
    memcpy(tmsg, kTenantLabel, sizeof(kTenantLabel));
    femu_tx_pack_u64_be(tmsg + sizeof(kTenantLabel), refresh_epoch);
    femu_tx_pack_u64_be(tmsg + sizeof(kTenantLabel) + 8U, issued != NULL ? *issued : 0ULL);
    femu_tx_pack_u64_be(tmsg + sizeof(kTenantLabel) + 16U, tenant_incarnation);
    femu_tx_pack_u64_be(tmsg + sizeof(kTenantLabel) + 24U, (uint64_t)tenant.len);
    memcpy(tmsg + head, tenant.ptr, tenant.len);
    if (uid.len > 0U) memcpy(tmsg + head + tenant.len, uid.ptr, uid.len);
    femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(tmsg, head + tenant.len + uid.len), out_mac);
    return true;
  }
  const char *label = issued != NULL ? kStrictLabel : kLabel;
  const size_t label_len = issued != NULL ? sizeof(kStrictLabel) : sizeof(kLabel);
  const size_t fixed = label_len + (issued != NULL ? 16U : 8U);
  uint8_t *msg = (uint8_t *)femu_arena_alloc(arena, fixed + uid.len);
  if (msg == NULL) return false;
  memcpy(msg, label, label_len);
  femu_tx_pack_u64_be(msg + label_len, refresh_epoch);
  if (issued != NULL) femu_tx_pack_u64_be(msg + label_len + 8U, *issued);
  if (uid.len > 0U) memcpy(msg + fixed, uid.ptr, uid.len);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, fixed + uid.len), out_mac);
  return true;
}

static bool auth_compute_refresh_mac(const femu_services_t *svc, femu_slice_t uid, uint64_t refresh_epoch,
                                     const uint64_t *issued, femu_arena_t *arena, uint8_t out_mac[32]) {
  return auth_compute_scoped_refresh_mac(svc, auth_tenant_current(), auth_tenant_current_incarnation(), uid,
                                          refresh_epoch, issued, arena, out_mac);
}

/* The claims the strict profile adds to an ID token (`claims.rs`, `IdTokenClaims::canonical_json` 444-500; `store.rs`,
 * `id_token_claims_with_auth_time` 6076-6120): the account's `name` and `picture`, and `provider_id: anonymous` for
 * an anonymous session. */
static bool auth_is_anonymous_provider(femu_slice_t sign_in_provider) {
  return femu_slice_eq(sign_in_provider, femu_slice_from_cstr("anonymous"));
}

static void auth_put_strict_profile_claims(femu_sbuf_t *pb, const auth_user_rec_t *u, femu_slice_t sign_in_provider) {
  if (u->display_name.len > 0U) {
    (void)femu_sbuf_puts(pb, ",\"name\":");
    (void)femu_sbuf_put_json_str(pb, u->display_name);
  }
  if (u->photo_url.len > 0U) {
    (void)femu_sbuf_puts(pb, ",\"picture\":");
    (void)femu_sbuf_put_json_str(pb, u->photo_url);
  }
  if (auth_is_anonymous_provider(sign_in_provider)) (void)femu_sbuf_puts(pb, ",\"provider_id\":\"anonymous\"");
}

/* Whether a custom claim named `ck` gives way to a claim the strict profile writes itself (`canonical_json`: the
 * standard claims are inserted over the custom ones). */
static bool auth_strict_claim_taken(const auth_user_rec_t *u, femu_slice_t sign_in_provider, femu_slice_t ck) {
  return (u->display_name.len > 0U && femu_slice_eq(ck, femu_slice_from_cstr("name"))) ||
         (u->photo_url.len > 0U && femu_slice_eq(ck, femu_slice_from_cstr("picture"))) ||
         (auth_is_anonymous_provider(sign_in_provider) && femu_slice_eq(ck, femu_slice_from_cstr("provider_id")));
}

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
    for (size_t j = 0U; j < i && !seen; j++) seen = femu_slice_eq(u->providers[j].provider_id, u->providers[i].provider_id);
    if (seen) continue;
    if (!first) (void)femu_sbuf_put_byte(pb, ',');
    first = false;
    (void)femu_sbuf_put_json_str(pb, u->providers[i].provider_id);
    (void)femu_sbuf_puts(pb, ":[");
    bool first_id = true;
    for (size_t k = i; k < u->provider_count; k++) {
      if (!femu_slice_eq(u->providers[k].provider_id, u->providers[i].provider_id)) continue;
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

/* `refreshed`: the tokens of a refresh, whose `auth_time` is the sign-in the session began with; every other
 * issuance authenticates now (`store.rs`, `id_token_claims` and `id_token_claims_for_session`). */
static bool issue_user_tokens(const femu_services_t *svc,
                              femu_slice_t project_id,
                              const auth_user_rec_t *u,
                              const femu_json_val_t *session_claims_opt,
                              const femu_json_val_t *sign_in_attributes,
                              femu_slice_t sign_in_provider,
                              const auth_second_factor_t *second_factor,
                              bool refreshed,
                              const int64_t *session_began,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_slice_t *out_id_tok,
                              femu_slice_t *out_refresh_tok);

static bool issue_user_jwt_and_refresh_mfa(const femu_services_t *svc,
                                           femu_slice_t project_id,
                                           const auth_user_rec_t *u,
                                           const femu_json_val_t *session_claims_opt,
                                           femu_slice_t sign_in_provider,
                                           const auth_second_factor_t *second_factor,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           femu_slice_t *out_id_tok,
                                           femu_slice_t *out_refresh_tok) {
  return issue_user_tokens(svc, project_id, u, session_claims_opt, NULL, sign_in_provider, second_factor, false, NULL, now,
                           arena, out_id_tok, out_refresh_tok);
}

/* The MAC of a custom-token session's claims, bound to the refresh token they ride on by that token's own MAC
 * (which covers the account, its epoch, the issue time and the tenant). */
static bool auth_compute_refresh_session_mac(const femu_services_t *svc,
                                             const uint8_t token_mac[16],
                                             femu_slice_t session,
                                             femu_arena_t *arena,
                                             uint8_t out_mac[32]) {
  static const char kLabel[] = "femu-refresh-session";
  uint8_t *msg = (uint8_t *)femu_arena_alloc(arena, sizeof(kLabel) + 16U + session.len);
  if (msg == NULL) return false;
  memcpy(msg, kLabel, sizeof(kLabel));
  memcpy(msg + sizeof(kLabel), token_mac, 16U);
  if (session.len > 0U) memcpy(msg + sizeof(kLabel) + 16U, session.ptr, session.len);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(kLabel) + 16U + session.len), out_mac);
  return true;
}

/* All refresh formats share an outer tenant route and incarnation. */
static bool auth_put_refresh_tenant(femu_sbuf_t *buf, femu_slice_t tenant, femu_arena_t *arena) {
  if (tenant.len == 0U) return true;
  femu_slice_t b64;
  if (femu_base64url_encode(tenant, arena, &b64) != FEMU_CRYPTO_OK) return false;
  char inc[24];
  int n = snprintf(inc, sizeof(inc), "%" PRIu64, auth_tenant_current_incarnation());
  return femu_sbuf_puts(buf, "t.") && femu_sbuf_put(buf, b64.ptr, b64.len) && femu_sbuf_put_byte(buf, '.') &&
         femu_sbuf_put(buf, inc, (size_t)n) && femu_sbuf_put_byte(buf, '.');
}

#define AUTH_OIDC_REFRESH_NONCE_BYTES 32U
#define AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES 68U
#define AUTH_OIDC_REFRESH_KEY_BYTES (AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES + 32U)

static const char kOidcRefreshPrefix[] = "or1.";
static const char kOidcRefreshBudgetKey[] = "or#budget";
static const char kOidcRefreshDeleted[] = "D";

#ifdef FEMU_TEST_ALLOC_COUNTERS
static uint64_t g_oidc_refresh_row_limit = FEMU_OIDC_REFRESH_MAX_ROWS;
static uint64_t g_oidc_refresh_byte_limit = FEMU_OIDC_REFRESH_MAX_BYTES;
static unsigned g_oidc_refresh_fail_in;

void femu_auth_test_oidc_refresh_limits(uint64_t rows, uint64_t bytes, unsigned fail_in) {
  g_oidc_refresh_row_limit = rows;
  g_oidc_refresh_byte_limit = bytes;
  g_oidc_refresh_fail_in = fail_in;
}
#else
#define g_oidc_refresh_row_limit FEMU_OIDC_REFRESH_MAX_ROWS
#define g_oidc_refresh_byte_limit FEMU_OIDC_REFRESH_MAX_BYTES
#endif

static bool auth_oidc_refresh_put(femu_cow_btree_t *staged, femu_slice_t key, femu_slice_t data) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (g_oidc_refresh_fail_in > 0U && --g_oidc_refresh_fail_in == 0U) return false;
#endif
  return femu_btree_upsert(staged, key, data, NULL) == FEMU_STORE_OK;
}

/* The owner's SHA-256 in hex, followed by a delimiter. A binary credential digest completes an exact session key. */
static void auth_oidc_refresh_owner_prefix(femu_slice_t uid, uint8_t key[AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES]) {
  uint8_t digest[32];
  static const char hex[] = "0123456789abcdef";
  femu_sha256(uid, digest);
  memcpy(key, "or/", 3U);
  for (size_t i = 0U; i < sizeof(digest); i++) {
    key[3U + 2U * i] = (uint8_t)hex[digest[i] >> 4U];
    key[4U + 2U * i] = (uint8_t)hex[digest[i] & 15U];
  }
  key[AUTH_OIDC_REFRESH_OWNER_PREFIX_BYTES - 1U] = '/';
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
  return *rows <= FEMU_OIDC_REFRESH_MAX_ROWS && *charged <= FEMU_OIDC_REFRESH_MAX_BYTES;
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
      {femu_slice_from_cstr("attributes"), attributes},
      {femu_slice_from_cstr("claims"), claims != NULL ? claims : &empty},
      {femu_slice_from_cstr("provider"), &provider_json},
      {femu_slice_from_cstr("second_factor"), &kind},
      {femu_slice_from_cstr("second_factor_identifier"), &identifier},
  };
  femu_json_val_t row = {.kind = FEMU_JSON_OBJECT, .u.object_val = {fields, second != NULL ? 5U : 3U}};
  return femu_json_write(&row, arena, out) == FEMU_JSON_OK;
}

/* Stage the session and its space accounting together with the user. The caller owns publication and rollback. */
static femu_svc_err_t auth_oidc_refresh_stage(const femu_services_t *svc, femu_cow_btree_t *staged, femu_slice_t project,
                                             const auth_user_rec_t *user, femu_slice_t provider,
                                             const femu_json_val_t *attributes, const femu_json_val_t *claims, const auth_second_factor_t *second, femu_i128_t now,
                                             femu_arena_t *arena, femu_slice_t *out_token) {
  femu_slice_t record;
  if (!auth_oidc_refresh_record(arena, provider, attributes, claims, second, &record)) return FEMU_SVC_ERR_OOM;
  if (record.len > FEMU_OIDC_REFRESH_MAX_RECORD_BYTES) return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  uint64_t rows, charged;
  const uint64_t needed = (uint64_t)record.len + AUTH_OIDC_REFRESH_KEY_BYTES + 128U;
  if (!auth_oidc_refresh_budget_read(staged, &rows, &charged)) return FEMU_SVC_ERR_OOM;
  if (!femu_oidc_refresh_budget_fits(rows, charged, needed, g_oidc_refresh_row_limit, g_oidc_refresh_byte_limit)) {
    return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  }

  uint8_t nonce[AUTH_OIDC_REFRESH_NONCE_BYTES], mac[32], key_bytes[AUTH_OIDC_REFRESH_KEY_BYTES];
  if (!femu_crypto_random_bytes(nonce, sizeof(nonce))) return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  femu_slice_t nonce_slice = femu_slice_from_bytes(nonce, sizeof(nonce));
  uint64_t epoch = auth_refresh_epoch(user), issued = (uint64_t)femu_services_i128_to_ts(now).seconds;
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
  if (row.len <= tombstone.len || row.len - tombstone.len > del->charged - del->freed ||
      !auth_oidc_refresh_put(del->staged, key, tombstone)) {
    del->ok = false;
    return false;
  }
  del->freed += (uint64_t)(row.len - tombstone.len);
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
  return del.ok && (del.freed == 0ULL || auth_oidc_refresh_budget_write(staged, rows, charged - del.freed));
}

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
  int64_t exp = iat + 3600LL;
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
    int64_t auth_time = (refreshed && u->has_last_login_at) ? auth_millis_whole_second(u->last_login_at_ms) : iat;
    if (refreshed && session_began != NULL) auth_time = *session_began;
    size_t issuer_len = sizeof(kIssuerPrefix) - 1U + project_id.len;
    uint8_t *issuer = (uint8_t *)femu_arena_alloc(arena, issuer_len + 1U);
    if (issuer == NULL) {
      femu_sbuf_free(&pb);
      return false;
    }
    memcpy(issuer, kIssuerPrefix, sizeof(kIssuerPrefix) - 1U);
    if (project_id.len > 0U) memcpy(issuer + sizeof(kIssuerPrefix) - 1U, project_id.ptr, project_id.len);
    (void)femu_sbuf_puts(&pb, ",\"iss\":");
    (void)femu_sbuf_put_json_str(&pb, femu_slice_from_bytes(issuer, issuer_len));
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
  if (strict) auth_put_strict_profile_claims(&pb, u, sign_in_provider);
  femu_slice_t tenant = auth_tenant_current();
  /* A named session's tokens carry its lifecycle epoch first in `firebase` (claims.rs `write_firebase` 408-413). */
  char session_epoch[FEMU_SESSION_EPOCH_HEX + 1U];
  bool has_epoch = femu_session_epoch(svc, project_id, tenant, session_epoch);
  if (sign_in_provider.len > 0U || strict || tenant.len > 0U || has_epoch) {
    (void)femu_sbuf_puts(&pb, ",\"firebase\":{");
    if (has_epoch) {
      (void)femu_sbuf_puts(&pb, "\"fireemu_session_epoch\":\"");
      (void)femu_sbuf_puts(&pb, session_epoch);
      (void)femu_sbuf_puts(&pb, "\",");
    }
    if (strict) {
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
      if (femu_slice_eq(ck, femu_slice_from_cstr("sub")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("user_id")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("aud")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("iat")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("exp")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("iss")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("auth_time")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("firebase")) ||
          (strict && auth_strict_claim_taken(u, sign_in_provider, ck))) {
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
      if (femu_slice_eq(ck, femu_slice_from_cstr("sub")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("user_id")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("aud")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("iat")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("exp")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("iss")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("auth_time")) ||
          femu_slice_eq(ck, femu_slice_from_cstr("firebase")) ||
          (strict && auth_strict_claim_taken(u, sign_in_provider, ck))) {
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
  uint64_t epoch = auth_refresh_epoch(u);
  uint64_t issued_sec = iat > 0 ? (uint64_t)iat : 0ULL;
  const uint64_t *issued = strict ? &issued_sec : NULL;
  uint8_t mac[32];
  if (!auth_compute_refresh_mac(svc, u->uid, epoch, issued, arena, mac)) {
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
  if (strict && !refreshed && femu_slice_eq(sign_in_provider, femu_slice_from_cstr("custom"))) {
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
  (void)femu_sbuf_put(&rb, b64_mac.ptr, b64_mac.len);
  return femu_sbuf_finish_arena(&rb, out_refresh_tok);
}

static bool issue_user_tokens(const femu_services_t *svc,
                              femu_slice_t project_id,
                              const auth_user_rec_t *u,
                              const femu_json_val_t *session_claims_opt,
                              const femu_json_val_t *sign_in_attributes,
                              femu_slice_t sign_in_provider,
                              const auth_second_factor_t *second_factor,
                              bool refreshed,
                              const int64_t *session_began,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_slice_t *out_id_tok,
                              femu_slice_t *out_refresh_tok) {
  return issue_user_tokens_ex(svc, project_id, u, session_claims_opt, sign_in_attributes, sign_in_provider,
                              second_factor, refreshed, false, session_began, now, arena, out_id_tok, out_refresh_tok);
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
  return issue_user_jwt_and_refresh_mfa(svc, project_id, u, session_claims_opt, sign_in_provider, NULL, now, arena,
                                        out_id_tok, out_refresh_tok);
}

static bool issue_user_jwt_and_refresh(const femu_services_t *svc,
                                       femu_slice_t project_id,
                                       const auth_user_rec_t *u,
                                       femu_slice_t sign_in_provider,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       femu_slice_t *out_id_tok,
                                       femu_slice_t *out_refresh_tok) {
  return issue_user_jwt_and_refresh_ex(
      svc, project_id, u, NULL, sign_in_provider, now, arena, out_id_tok, out_refresh_tok);
}

static void auth_format_whole_second(int64_t ms, char out[FEMU_RFC3339_MAX_BYTES]) {
  int64_t sec = ms / 1000LL;
  if (ms % 1000LL < 0) sec -= 1LL;
  if (femu_format_rfc3339(femu_i128_from_sec_nanos(sec, 0U), false, out, NULL) != FEMU_CLOCK_OK) {
    strcpy(out, "1970-01-01T00:00:00Z");
  }
}

/* Signed blocking tokens carry epoch milliseconds. Other events use whole-second timestamps. The last sign-in is
 * absent while the account never signed in (reference `events.rs`, `user_record_json`). `signing_in` is the
 * view a blocking function gets: the sign-in in progress counts as the last one, and so does the creation. */
static bool serialize_auth_event_user_record(const auth_user_rec_t *u,
                                             bool signing_in,
                                             bool signed_token,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_json) {
  int64_t now_ms = auth_instant_millis(now);
  char rfc_created[FEMU_RFC3339_MAX_BYTES];
  char rfc_signed_in[FEMU_RFC3339_MAX_BYTES];
  auth_format_whole_second(u->has_created_at ? u->created_at_ms : now_ms, rfc_created);
  bool has_signed_in = signing_in || u->has_last_login_at;
  auth_format_whole_second(signing_in ? now_ms : u->last_login_at_ms, rfc_signed_in);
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
             u->has_created_at ? u->created_at_ms : now_ms, now_ms);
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
  if (u->email.len > 0U && u->password_hash.len > 0U) {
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

static bool auth_stage_user_event(femu_services_t *svc,
                                  uint8_t kind,
                                  const auth_user_rec_t *u,
                                  femu_i128_t now,
                                  femu_arena_t *arena) {
  if (svc->on_auth_stage_event == NULL) return true;
  femu_slice_t uev_json;
  if (!serialize_auth_event_user_record(u, false, false, now, arena, &uev_json)) return false;
  if (!svc->on_auth_stage_event(svc->trigger_ctx, kind, uev_json, now)) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    return false;
  }
  return true;
}

static void auth_commit_user_event(femu_services_t *svc) {
  if (svc->on_trigger_batch_commit != NULL) {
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
  bool has_custom_claims;
  const femu_json_val_t *custom_claims;
} auth_blocking_delta_t;

static void auth_apply_blocking_delta(auth_user_rec_t *u, const auth_blocking_delta_t *d) {
  if (!u || !d) return;
  if (d->has_display_name) u->display_name = d->display_name;
  if (d->has_photo_url) u->photo_url = d->photo_url;
  if (d->has_disabled) u->disabled = d->disabled;
  if (d->has_email_verified) u->email_verified = d->email_verified;
  if (d->has_custom_claims) {
    u->custom_claims = d->custom_claims;
    u->custom_attributes_text = femu_slice_from_bytes(NULL, 0U);
  }
}

/* Returns `true` if allowed (modifying `u` / `*out_session_claims` / `*out_delta` per returned overrides);
 * returns `false` and writes Identity Toolkit blocking error response if rejected or malformed. */
#define FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS 1000U

/* The reference's `storable_email`: an `@`, and no control or whitespace character (Unicode `Cc` and
 * `White_Space`). A malformed UTF-8 sequence cannot be stored either. */
static bool auth_email_storable(femu_slice_t email) {
  bool has_at = false;
  size_t i = 0U;
  while (i < email.len) {
    uint32_t c = email.ptr[i];
    size_t n = 1U;
    if (c >= 0xF0U) {
      n = 4U;
      c &= 0x07U;
    } else if (c >= 0xE0U) {
      n = 3U;
      c &= 0x0FU;
    } else if (c >= 0xC0U) {
      n = 2U;
      c &= 0x1FU;
    } else if (c >= 0x80U) {
      return false;
    }
    if (n > email.len - i) return false;
    for (size_t k = 1U; k < n; k++) {
      uint8_t b = email.ptr[i + k];
      if ((b & 0xC0U) != 0x80U) return false;
      c = (c << 6) | (uint32_t)(b & 0x3FU);
    }
    i += n;
    if (c == (uint32_t)'@') has_at = true;
    if (c <= 0x20U || (c >= 0x7FU && c <= 0xA0U) || c == 0x1680U || (c >= 0x2000U && c <= 0x200AU) ||
        c == 0x2028U || c == 0x2029U || c == 0x202FU || c == 0x205FU || c == 0x3000U) {
      return false;
    }
  }
  return has_at;
}

/* The reference's `validate_password` for an end user's registration: 6 to 4096 UTF-16 units and no control
 * character. Returns the Identity Toolkit message of the refusal, or NULL when the password is acceptable. */
static const char *auth_registration_password_refusal(femu_slice_t pw) {
  size_t units = 0U;
  bool control = false;
  for (size_t i = 0U; i < pw.len; i++) {
    uint8_t b = pw.ptr[i];
    if ((b & 0xC0U) != 0x80U) units += (b >= 0xF0U) ? 2U : 1U;
    if (b < 0x20U || b == 0x7FU) control = true;
    if (b == 0xC2U && i + 1U < pw.len && pw.ptr[i + 1U] >= 0x80U && pw.ptr[i + 1U] <= 0x9FU) control = true;
  }
  if (units < 6U) return "WEAK_PASSWORD : Password should be at least 6 characters";
  if (units > 4096U) return "PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Password cannot be longer than 4096 characters";
  if (control) return "WEAK_PASSWORD : Password should be at least 6 characters";
  return NULL;
}

/* Applies the namespace's configured password policy in both strict and emulator profiles (store.rs validate_password_for). */
static const char *auth_policy_refusal(const femu_services_t *svc, femu_slice_t pw, bool sign_in, femu_arena_t *arena) {
  return auth_config_password_policy_refusal(svc, pw, sign_in, arena);
}

static bool auth_is_ascii_space(uint8_t c) {
  return c == (uint8_t)' ' || (c >= 9U && c <= 13U);
}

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
  char sci[40];
  int prec = 0;
  for (; prec < 17; prec++) {
    snprintf(sci, sizeof(sci), "%.*e", prec, d);
    if (strtod(sci, NULL) == d) break;
  }
  snprintf(sci, sizeof(sci), "%.*e", prec, d);
  /* sci = [-]D[.DDD]e[+-]XX */
  const char *p = sci;
  size_t o = 0U;
  if (*p == '-') out[o++] = *p++;
  char digits[20] = {0};
  size_t k = 0U;
  for (; *p != 'e' && *p != '\0'; p++) {
    if (*p != '.' && k < sizeof(digits)) digits[k++] = *p;
  }
  int n = atoi(p + 1) + 1; /* the value is 0.DIGITS x 10^n */
  if (k <= (size_t)(n > 0 ? n : 0) && n <= 21) {
    for (size_t i = 0U; i < k; i++) out[o++] = digits[i];
    for (int i = (int)k; i < n; i++) out[o++] = '0';
  } else if (n > 0 && n <= 21) {
    for (size_t i = 0U; i < k; i++) {
      if ((int)i == n) out[o++] = '.';
      out[o++] = digits[i];
    }
  } else if (n > -6 && n <= 0) {
    out[o++] = '0';
    out[o++] = '.';
    for (int i = n; i < 0; i++) out[o++] = '0';
    for (size_t i = 0U; i < k; i++) out[o++] = digits[i];
  } else {
    out[o++] = digits[0];
    if (k > 1U) {
      out[o++] = '.';
      for (size_t i = 1U; i < k; i++) out[o++] = digits[i];
    }
    o += (size_t)snprintf(out + o, 40U - o, "e%c%d", n - 1 < 0 ? '-' : '+', n - 1 < 0 ? 1 - n : n - 1);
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
      n = 2U + (v->u.array_val.count > 1U ? v->u.array_val.count - 1U : 0U);
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        size_t item = 0U;
        if (!auth_json_text_len(&v->u.array_val.items[i], utf8_bytes, arena, &item)) return false;
        n += item;
      }
      break;
    case FEMU_JSON_OBJECT:
      n = 2U + (v->u.object_val.count > 1U ? v->u.object_val.count - 1U : 0U);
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
        n += kl + 1U + vl;
      }
      break;
    default: {
      femu_slice_t text;
      if (femu_json_write(v, arena, &text) != FEMU_JSON_OK) return false;
      if (utf8_bytes) {
        n = text.len;
        break;
      }
      for (size_t i = 0U; i < text.len; i++) {
        if ((text.ptr[i] & 0xC0U) != 0x80U) n += text.ptr[i] >= 0xF0U ? 2U : 1U;
      }
      break;
    }
  }
  *out_len = n;
  return true;
}

static bool auth_js_stringify_len(const femu_json_val_t *v, femu_arena_t *arena, size_t *out_len) {
  return auth_json_text_len(v, false, arena, out_len);
}

/* A text member of a blocking answer (`blocking_string`): a string, a number or boolean as its text,
 * anything else (absent, null, array, object) clears it. Returns `false` only when out of memory. */
static bool auth_blocking_string(const femu_json_val_t *v, femu_arena_t *arena, femu_slice_t *out) {
  *out = femu_slice_from_cstr("");
  if (v == NULL) return true;
  if (v->kind == FEMU_JSON_STRING) {
    *out = v->u.str_val;
    return true;
  }
  if (v->kind == FEMU_JSON_BOOL) {
    *out = femu_slice_from_cstr(v->u.bool_val ? "true" : "false");
    return true;
  }
  if (v->kind == FEMU_JSON_INT64) return femu_json_write(v, arena, out) == FEMU_JSON_OK;
  if (v->kind == FEMU_JSON_DOUBLE) {
    char text[40];
    size_t n = auth_js_number_text(v->u.double_val, text);
    *out = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, n));
    return out->ptr != NULL;
  }
  return true;
}

static bool auth_blocking_claim_name_reserved(femu_slice_t name) {
  static const char *const kReserved[] = {"acr", "amr", "at_hash", "aud", "auth_time", "azp", "cnf", "c_hash",
                                          "exp", "iat",  "iss",     "jti", "nbf",       "nonce", "firebase"};
  for (size_t i = 0U; i < sizeof(kReserved) / sizeof(kReserved[0]); i++) {
    if (femu_slice_eq(name, femu_slice_from_cstr(kReserved[i]))) return true;
  }
  return false;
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
  if (v == NULL || v->kind != FEMU_JSON_OBJECT) {
    snprintf(why, why_cap, "Response has malformed %s.", field);
    return true;
  }
  if (!auth_js_stringify_len(v, arena, out_js_len)) return false;
  if (*out_js_len > FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS) {
    snprintf(why, why_cap, "The %s payload should not exceed %u characters.", field,
             (unsigned)FEMU_AUTH_BLOCKING_CLAIMS_MAX_CHARS);
    return true;
  }
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    femu_slice_t name = v->u.object_val.members[i].key;
    if (auth_blocking_claim_name_reserved(name)) {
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
  size_t members = 0U;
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
      if (!auth_js_stringify_len(&key_val, arena, &kl) ||
          !auth_js_stringify_len(obj->u.object_val.members[i].value, arena, &vl)) {
        return false;
      }
      total += kl + 1U + vl;
      members++;
    }
  }
  if (members > 1U) total += members - 1U;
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
  if (function_status == 400U && strcmp(status_name, "DEADLINE_EXCEEDED") == 0 && strcmp(message, kDeadline) == 0) {
    return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : Cloud function deadline exceeded.", AUTH_OUT);
  }
  if (function_status == 429U || function_status >= 500U) {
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
  char *msg = (char *)femu_arena_alloc(arena, text.len + 1U);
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
  if (svc->on_auth_blocking == NULL) return true;

  femu_slice_t uev_json = femu_slice_from_cstr("{}");
  bool signed_token = svc->profile.kind == FEMU_PROFILE_STRICT && svc->profile.functions_auth_blocking_token_production;
  if (u != NULL && !serialize_auth_event_user_record(u, true, signed_token, now, arena, &uev_json)) {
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

  uint16_t b_http = 200U;
  char b_err_status[64] = {0};
  char b_err_msg[512] = {0};
  if (!svc->on_auth_blocking(svc->trigger_ctx,
                             blocking_kind,
                             uev_json,
                             ctx_json,
                             &b_http,
                             b_err_status,
                             sizeof(b_err_status),
                             b_err_msg,
                             sizeof(b_err_msg),
                             overrides_buf,
                             kOverridesCap)) {
    if (out_function_refused) *out_function_refused = true;
    if (svc->profile.kind == FEMU_PROFILE_STRICT || b_http == FEMU_SVC_AUTH_BLOCKING_CAPACITY) {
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
                                       b_http >= 500U ? b_http : 400U,
                                       b_http >= 500U ? "Service Unavailable" : "Bad Request",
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
  const femu_json_val_t *jmask =
      jur->kind == FEMU_JSON_OBJECT ? femu_json_object_get(jur, femu_slice_from_cstr("updateMask")) : NULL;
  if (jur->kind != FEMU_JSON_OBJECT) {
    snprintf(why, sizeof(why), "Response userRecord must be an object.");
  } else if (jmask == NULL || jmask->kind != FEMU_JSON_STRING) {
    snprintf(why, sizeof(why), "Response UserRecord is missing updateMask.");
  }
  femu_slice_t mask = why[0] == '\0' ? jmask->u.str_val : femu_slice_from_cstr("");
  for (size_t at = 0U; why[0] == '\0' && at <= mask.len;) {
    size_t end = at;
    while (end < mask.len && mask.ptr[end] != (uint8_t)',') end++;
    size_t lo = at, hi = end;
    while (lo < hi && auth_is_ascii_space(mask.ptr[lo])) lo++;
    while (hi > lo && auth_is_ascii_space(mask.ptr[hi - 1U])) hi--;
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

static bool auth_run_blocking_hook(femu_services_t *svc,
                                   uint8_t blocking_kind,
                                   auth_user_rec_t *u,
                                   femu_slice_t ctx_json,
                                   femu_i128_t now,
                                   femu_arena_t *arena,
                                   const femu_json_val_t **out_session_claims,
                                   bool *out_modified_user,
                                   auth_blocking_delta_t *out_delta,
                                   uint16_t *out_status,
                                   const char **out_reason,
                                   const char **out_content_type,
                                   femu_slice_t *out_body) {
  return auth_run_blocking_hook_classified(svc, blocking_kind, u, ctx_json, now, arena, out_session_claims,
                                           out_modified_user, out_delta, NULL,
                                           out_status, out_reason, out_content_type, out_body);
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
  if (auth_run_blocking_hook_classified(
          svc, 1U, u, ctx_json,
          now, arena, out_session_claims, NULL, out_delta, &function_refused,
          out_status, out_reason, out_content_type, out_body)) {
    return true;
  }
  if (!is_new_account || !function_refused) return false;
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
    if (v && (v->kind == FEMU_JSON_STRING || i == 1 || i == 2)) values[i] = *v;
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
  if (id_tok.len > 0U || acc_tok.len > 0U || ref_tok.len > 0U) {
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

/* A new account is created but gets no session when beforeSignIn refused it or a hook's response disabled it. */
static bool auth_new_account_kept_without_session(bool is_new_account,
                                                  const auth_new_account_refusal_t *refusal,
                                                  const auth_user_rec_t *u) {
  return is_new_account && (refusal->refused || u->disabled);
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



/* The length of the JavaScript white space or line terminator at `p` (`jwt.rs`, `string_to_number`: what
 * `String.prototype.trim` drops, U+FEFF included and U+0085 not), or 0. */
static size_t auth_js_space_len(const uint8_t *p, size_t n) {
  if (n >= 1U && (p[0] == ' ' || (p[0] >= 0x09U && p[0] <= 0x0DU))) return 1U;
  if (n >= 2U && p[0] == 0xC2U && p[1] == 0xA0U) return 2U;
  if (n < 3U) return 0U;
  uint32_t cp = ((uint32_t)(p[0] & 0x0FU) << 12) | ((uint32_t)(p[1] & 0x3FU) << 6) | (uint32_t)(p[2] & 0x3FU);
  if ((p[0] & 0xF0U) != 0xE0U || (p[1] & 0xC0U) != 0x80U || (p[2] & 0xC0U) != 0x80U) return 0U;
  bool space = cp == 0x1680U || (cp >= 0x2000U && cp <= 0x200AU) || cp == 0x2028U || cp == 0x2029U ||
               cp == 0x202FU || cp == 0x205FU || cp == 0x3000U || cp == 0xFEFFU;
  return space ? 3U : 0U;
}

/* ECMAScript `StringToNumber` (`jwt.rs`, `string_to_number`); `false` for NaN. A radix literal wider than 53
 * bits is rounded digit by digit rather than once, which only a token's time claim of more than 2^53 meets. */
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
  if (n >= 2U && p[0] == '0' && ((p[1] | 0x20U) == 'x' || (p[1] | 0x20U) == 'o' || (p[1] | 0x20U) == 'b')) {
    unsigned base = (p[1] | 0x20U) == 'x' ? 16U : ((p[1] | 0x20U) == 'o' ? 8U : 2U);
    if (n == 2U) return false;
    double v = 0.0;
    for (size_t i = 2U; i < n; i++) {
      unsigned d;
      if (p[i] >= '0' && p[i] <= '9') d = (unsigned)(p[i] - '0');
      else if ((p[i] | 0x20U) >= 'a' && (p[i] | 0x20U) <= 'f') d = (unsigned)((p[i] | 0x20U) - 'a') + 10U;
      else return false;
      if (d >= base) return false;
      v = v * (double)base + (double)d;
    }
    *out = v;
    return true;
  }
  /* The decimal literal: a sign, digits with an optional fraction (at least one digit), an optional exponent. */
  size_t i = 0U;
  if (p[i] == '+' || p[i] == '-') i++;
  size_t whole = 0U, frac = 0U;
  while (i < n && p[i] >= '0' && p[i] <= '9') {
    i++;
    whole++;
  }
  if (i < n && p[i] == '.') {
    i++;
    while (i < n && p[i] >= '0' && p[i] <= '9') {
      i++;
      frac++;
    }
  }
  if (whole + frac == 0U) return false;
  if (i < n && (p[i] | 0x20U) == 'e') {
    i++;
    if (i < n && (p[i] == '+' || p[i] == '-')) i++;
    size_t exp_digits = 0U;
    while (i < n && p[i] >= '0' && p[i] <= '9') {
      i++;
      exp_digits++;
    }
    if (exp_digits == 0U) return false;
  }
  if (i != n) return false;
  char *buf = (char *)malloc(n + 1U);
  if (buf == NULL) return false;
  memcpy(buf, p, n);
  buf[n] = '\0';
  *out = strtod(buf, NULL);
  free(buf);
  return true;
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
      if (v->u.array_val.count == 0U) {
        *out = 0.0;
        return true;
      }
      if (v->u.array_val.count > 1U) return false;
      const femu_json_val_t *only = &v->u.array_val.items[0];
      if (only->kind == FEMU_JSON_NULL) {
        *out = 0.0;
        return true;
      }
      if (only->kind == FEMU_JSON_BOOL || only->kind == FEMU_JSON_OBJECT) return false;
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
static bool verify_id_token_uid(const femu_services_t *svc,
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
  if (jiss == NULL || jiss->kind != FEMU_JSON_STRING || jiss->u.str_val.len != prefix_len + project.len ||
      memcmp(jiss->u.str_val.ptr, kIssuerPrefix, prefix_len) != 0 ||
      (project.len > 0U && memcmp(jiss->u.str_val.ptr + prefix_len, project.ptr, project.len) != 0)) {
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
  if (tenant.len > 0U ? !(token_names_tenant && femu_slice_eq(jtenant->u.str_val, tenant)) : token_names_tenant) return false;
  /* A named session's current epoch, after the tenant and before the expiry (jwt.rs 1418-1430). */
  if (!femu_session_epoch_admits(svc, project, &claims)) return false;
  double exp_at;
  double now_secs = (double)femu_services_i128_to_ts(now).seconds;
  if (auth_js_number(femu_json_object_get(&claims, femu_slice_from_cstr("exp")), &exp_at) &&
      now_secs >= exp_at + (double)AUTH_ID_TOKEN_EXPIRY_LEEWAY_SECONDS) {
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
  if (!u_found) {
    *out_err = "USER_NOT_FOUND";
    return false;
  }
  if (u_chk.disabled) {
    *out_err = "USER_DISABLED";
    return false;
  }
  double iat;
  if (u_chk.has_emulator_valid_since &&
      !(auth_js_number(femu_json_object_get(&claims, femu_slice_from_cstr("iat")), &iat) &&
        iat >= (double)u_chk.emulator_valid_since_sec)) {
    *out_err = "TOKEN_EXPIRED";
    return false;
  }
  return true;
}

/* A whole-number claim (`JsonValue::as_i64`). */
static bool auth_claim_i64(const femu_json_val_t *claims, const char *name, int64_t *out) {
  const femu_json_val_t *v = femu_json_object_get(claims, femu_slice_from_cstr(name));
  if (v == NULL || v->kind != FEMU_JSON_INT64) return false;
  *out = v->u.int64_val;
  return true;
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
static bool auth_wants_legacy_token(const femu_services_t *svc, const femu_json_val_t *jb) {
  const femu_json_val_t *secure = femu_json_object_get(jb, femu_slice_from_cstr("returnSecureToken"));
  return svc->profile.kind == FEMU_PROFILE_STRICT && auth_tenant_current().len == 0U &&
         !(secure != NULL && secure->kind == FEMU_JSON_BOOL && secure->u.bool_val);
}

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
                    (int64_t)(iat + FEMU_AUTH_LEGACY_TOKEN_TTL_SECONDS));
  (void)femu_sbuf_put(&pb, times, (size_t)tn);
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
  if (femu_session_epoch(svc, project, tenant, epoch)) {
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
  return iss != NULL && iss->kind == FEMU_JSON_STRING && femu_slice_eq(iss->u.str_val, femu_slice_from_cstr(FEMU_AUTH_LEGACY_TOKEN_ISSUER));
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
  if (!auth_claim_i64(&claims, "exp", &exp_at) || exp_at > INT64_MAX - AUTH_ID_TOKEN_EXPIRY_LEEWAY_SECONDS ||
      now_secs >= exp_at + AUTH_ID_TOKEN_EXPIRY_LEEWAY_SECONDS) {
    return false;
  }
  if (!auth_claim_i64(&claims, "iat", &iat) || iat > now_secs) return false;
  femu_slice_t named = auth_json_str_member(&claims, "user_id");
  if (named.ptr == NULL) return false;
  *out_uid = femu_svc_arena_dup(arena, named);
  if (out_uid->ptr == NULL && named.len > 0U) return false;
  bool found = false;
  auth_user_rec_t u;
  if (!load_user_by_uid(&svc->auth_store, *out_uid, arena, &found, &u, NULL)) return false;
  if (!found) {
    *out_err = "USER_NOT_FOUND";
    return false;
  }
  if (u.disabled) {
    *out_err = "USER_DISABLED";
    return false;
  }
  if (u.has_valid_since && iat < u.valid_since_sec) {
    *out_err = "TOKEN_EXPIRED";
    return false;
  }
  return true;
}

/* The session of a route production honours the legacy token on (`verify_honouring_legacy`): an ID token, or, when
 * that verifier names no account, a legacy token. */
static bool auth_verify_account_token(const femu_services_t *svc,
                                      femu_slice_t project,
                                      femu_slice_t tok,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_uid,
                                      const char **out_err) {
  if (verify_id_token_uid(svc, project, tok, now, arena, out_uid, out_err)) return true;
  if (svc->profile.kind != FEMU_PROFILE_STRICT || strcmp(*out_err, "INVALID_ID_TOKEN") != 0) return false;
  return auth_verify_legacy_token(svc, project, tok, now, arena, out_uid, out_err);
}

/* The callable verifier (reference `callable.rs`, `CallableTrust::is_verified_user`, through a `RulesEnforcer` with
 * the default `TokenAcceptance::Verified` and `TokenSemantics::IdToken`; `jwt.rs`, `validate_token_claims` and
 * `verify_id_token_account` under `FutureClaims::Refuse`, no leeway, no mock fallback):
 *   - an unsigned token of this project's issuer and audience, naming no tenant;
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
  if (jiss == NULL || jiss->kind != FEMU_JSON_STRING || jiss->u.str_val.len != prefix_len + project.len ||
      memcmp(jiss->u.str_val.ptr, kIssuerPrefix, prefix_len) != 0 ||
      (project.len > 0U && memcmp(jiss->u.str_val.ptr + prefix_len, project.ptr, project.len) != 0)) {
    return false;
  }
  const femu_json_val_t *jaud = femu_json_object_get(&claims, femu_slice_from_cstr("aud"));
  if (project.len == 0U || jaud == NULL || jaud->kind != FEMU_JSON_STRING || !femu_slice_eq(jaud->u.str_val, project)) {
    return false;
  }
  const femu_json_val_t *jfb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *jtenant =
      (jfb != NULL && jfb->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(jfb, femu_slice_from_cstr("tenant")) : NULL;
  if (jtenant != NULL && jtenant->kind == FEMU_JSON_STRING) return false;
  if (!femu_session_epoch_admits(svc, project, &claims)) return false;
  int64_t now_secs = femu_services_i128_to_ts(now).seconds;
  int64_t exp_at, issued_at, auth_time;
  if (!auth_claim_i64(&claims, "exp", &exp_at) || now_secs >= exp_at) return false;
  if (!auth_claim_i64(&claims, "iat", &issued_at) || issued_at > now_secs) return false;
  const femu_json_val_t *jsub = femu_json_object_get(&claims, femu_slice_from_cstr("sub"));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING) return false;
  if (!auth_claim_i64(&claims, "auth_time", &auth_time) || auth_time > now_secs) return false;
  bool found = false;
  auth_user_rec_t u;
  femu_slice_t uid = femu_svc_arena_dup(arena, jsub->u.str_val);
  if ((uid.ptr == NULL && jsub->u.str_val.len > 0U) ||
      !load_user_by_uid(&svc->auth_store, uid, arena, &found, &u, NULL) || !found || u.disabled) {
    return false;
  }
  if (u.has_valid_since && auth_time < u.valid_since_sec) return false;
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
  if (auth_claims_are_legacy(&claims)) jfb = &claims;
  if (jfb == NULL || jfb->kind != FEMU_JSON_OBJECT) return femu_slice_from_cstr("");
  const femu_json_val_t *jp = femu_json_object_get(jfb, femu_slice_from_cstr("sign_in_provider"));
  if (jp == NULL || jp->kind != FEMU_JSON_STRING) return femu_slice_from_cstr("");
  return jp->u.str_val;
}

/* The claims of an ID token `verify_id_token_uid` already accepted. */
static bool auth_id_token_claims(const femu_services_t *svc, femu_slice_t tok, femu_arena_t *arena, femu_json_val_t *out) {
  return auth_decode_session_jwt(svc, tok, arena, out);
}

/* `SetAccountInfoResponse` up to, and without, its closing brace (`account_update_answer`): the account's
 * address and verification, profile, providers and redacted password hash, and `newEmail` after the
 * session's own address change. */
static void auth_put_update_answer(femu_sbuf_t *b, const auth_user_rec_t *u, femu_slice_t new_email) {
  (void)femu_sbuf_puts(b, "{\"kind\":\"identitytoolkit#SetAccountInfoResponse\",\"localId\":");
  (void)femu_sbuf_put_json_str(b, u->uid);
  auth_put_optional_str(b, ",\"email\":", u->email);
  auth_put_email_verified(b, u);
  auth_put_profile_str(b, ",\"displayName\":", u->display_name, u->display_name_empty);
  auth_put_profile_str(b, ",\"photoUrl\":", u->photo_url, u->photo_url_empty);
  auth_put_optional_str(b, ",\"newEmail\":", new_email);
  auth_put_provider_user_info(b, u);
  auth_put_password_hash(b, u);
}

static bool resolve_account_uid(const femu_services_t *svc,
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
  if (!admin_bypass && svc->profile.kind == FEMU_PROFILE_STRICT) {
    /* Production (`verify_session_accepting_with_leeway`): a missing or null token is MISSING_ID_TOKEN, any other
     * that is no verified session INVALID_ID_TOKEN; a `localId` beside it is never a selector. */
    if (!has_tok) {
      *out_err_code = (jtok == NULL || jtok->kind == FEMU_JSON_NULL) ? "MISSING_ID_TOKEN" : "INVALID_ID_TOKEN";
      return false;
    }
    *out_uid = tok_uid;
    return true;
  }
  if (!admin_bypass) {
    if (!has_tok) {
      *out_err_code = lid.len > 0U ? "OPERATION_NOT_ALLOWED" : "MISSING_ID_TOKEN";
      return false;
    }
    if (lid.len > 0U && !femu_slice_eq(lid, tok_uid)) {
      *out_err_code = "OPERATION_NOT_ALLOWED";
      return false;
    }
    *out_uid = tok_uid;
    return true;
  }
  if (lid.len > 0U && has_tok && !femu_slice_eq(lid, tok_uid)) {
    *out_err_code = "INVALID_ID_TOKEN";
    return false;
  }
  femu_slice_t chosen = lid.len > 0U ? lid : tok_uid;
  if (chosen.len == 0U) {
    *out_err_code = "MISSING_LOCAL_ID";
    return false;
  }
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
    size_t ncap = ctx->cap == 0U ? 32U : ctx->cap * 2U;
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
  // tmt:ignore[comparison-boundary,comparison-negation,comparison-margin] the copy is NULL only when the allocation fails
  if ((key.len > ctx->pfx.len && ctx->keys[ctx->count].ptr == NULL) ||
      // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] the copy is NULL only when the allocation fails
      (val.len > 0U && ctx->vals[ctx->count].ptr == NULL)) {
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
  femu_sbuf_init(&b, arena, 1024U + v->id_token.len + extra.len);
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

static bool parse_idp_assertion(femu_slice_t raw_tok,
                                femu_slice_t provider_id,
                                femu_arena_t *arena,
                                femu_slice_t *out_sub,
                                femu_slice_t *out_email,
                                bool *out_email_verified,
                                femu_slice_t *out_dname,
                                femu_slice_t *out_photo, femu_json_val_t *out_claims) {
  *out_sub = femu_slice_from_cstr("");
  *out_email = femu_slice_from_cstr("");
  *out_email_verified = femu_slice_eq(provider_id, femu_slice_from_cstr("google.com"));
  *out_dname = femu_slice_from_cstr("");
  *out_photo = femu_slice_from_cstr("");

  femu_slice_t json_sl = raw_tok;
  // tmt:ignore[comparison-boundary,integer-threshold] the token is never empty here, and a one-byte token is refused by either path
  if (raw_tok.len > 0U && raw_tok.ptr[0] != '{') {
    /* Try 3-part JWT `header.payload.sig` */
    size_t d1 = 0U;
    // tmt:ignore[comparison-boundary,comparison-margin] a dot at or past the end is refused the same way; variants only read one byte past the token
    while (d1 < raw_tok.len && raw_tok.ptr[d1] != '.') d1++;
    // tmt:ignore[comparison-boundary,comparison-margin] a dot at the last byte leaves no payload and is refused below as well
    if (d1 >= raw_tok.len) return false;
    size_t d2 = d1 + 1U;
    // tmt:ignore[comparison-boundary,comparison-margin] a second dot at or past the end is refused the same way; variants only read one byte past
    while (d2 < raw_tok.len && raw_tok.ptr[d2] != '.') d2++;
    if (d2 >= raw_tok.len) return false;
    if (femu_base64url_decode(femu_slice_from_bytes(raw_tok.ptr + d1 + 1U, d2 - d1 - 1U), arena, &json_sl) !=
        FEMU_CRYPTO_OK) {
      return false;
    }
  }
  femu_json_val_t ja;
  if (femu_json_parse(json_sl, arena, &ja) != FEMU_JSON_OK || ja.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  *out_claims = ja;
  const femu_json_val_t *jsub = femu_json_object_get(&ja, femu_slice_from_cstr("sub"));
  if (jsub == NULL) jsub = femu_json_object_get(&ja, femu_slice_from_cstr("rawId"));
  if (jsub == NULL) jsub = femu_json_object_get(&ja, femu_slice_from_cstr("user_id"));
  if (jsub == NULL || jsub->kind != FEMU_JSON_STRING || jsub->u.str_val.len == 0U) return false;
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
  return true;
}

/* --- Custom Token Sign-In (`identity_toolkit.rs`, `sign_in_with_custom_token`, emulator profile) --- */

/* The audience every Firebase custom token carries. */
#define FEMU_AUTH_CUSTOM_TOKEN_AUDIENCE \
  "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit"
#define FEMU_AUTH_CUSTOM_TOKEN_UID_MAX_CHARS 128U
#define FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES 1000U

/* An unsigned JWT as `jwt.rs` `decode_token` reads one without a signer: exactly three segments, a header
 * whose `alg` is "none", an empty signature, and an object payload. A token that names any other algorithm
 * or carries a signature is not one: its claims are never read without the signature being checked, and no
 * signer is configured here. */
static bool auth_decode_unsigned_jwt(femu_slice_t token, femu_arena_t *arena, femu_json_val_t *out_payload) {
  size_t dots[2];
  size_t dot_count = 0U;
  for (size_t i = 0U; i < token.len; i++) {
    if (token.ptr[i] != (uint8_t)'.') continue;
    if (dot_count == 2U) return false;
    dots[dot_count++] = i;
  }
  if (dot_count != 2U) return false;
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
  if (alg == NULL || alg->kind != FEMU_JSON_STRING || !femu_slice_eq(alg->u.str_val, femu_slice_from_cstr("none"))) {
    return false;
  }
  if (signature_len != 0U) return false;
  return femu_base64url_decode_ex(payload_b64, false, arena, &payload_text) == FEMU_CRYPTO_OK && payload_text.len > 0U &&
         femu_json_parse(payload_text, arena, out_payload) == FEMU_JSON_OK && out_payload->kind == FEMU_JSON_OBJECT;
}

/* The claims of a custom token, or the refusal's message. An unsigned JWT must be for the custom-token
 * audience; strict JSON is the other fake token the official emulator takes. */
static const char *auth_custom_token_claims(femu_slice_t token, femu_arena_t *arena, femu_json_val_t *out_payload) {
  if (auth_decode_unsigned_jwt(token, arena, out_payload)) {
    const femu_json_val_t *aud = femu_json_object_get(out_payload, femu_slice_from_cstr("aud"));
    if (aud == NULL || aud->kind != FEMU_JSON_STRING ||
        !femu_slice_eq(aud->u.str_val, femu_slice_from_cstr(FEMU_AUTH_CUSTOM_TOKEN_AUDIENCE))) {
      return "INVALID_CUSTOM_TOKEN : wrong audience";
    }
    return NULL;
  }
  size_t start = 0U;
  while (start < token.len && auth_is_ascii_space(token.ptr[start])) start++;
  if (start == token.len || token.ptr[start] != (uint8_t)'{') return "INVALID_CUSTOM_TOKEN : Invalid assertion format";
  femu_slice_t text = femu_svc_arena_dup(arena, femu_slice_from_bytes(token.ptr + start, token.len - start));
  if (text.ptr == NULL || femu_json_parse(text, arena, out_payload) != FEMU_JSON_OK ||
      out_payload->kind != FEMU_JSON_OBJECT) {
    return "INVALID_CUSTOM_TOKEN : ((Auth Emulator only accepts strict JSON or JWTs as fake custom tokens.))";
  }
  return NULL;
}

/* A custom token's user (`custom_token_payload_uid`): its `uid` claim, else its `user_id`, a string or an
 * integer. Empty when it names none. Returns `false` only when out of memory. */
static bool auth_custom_token_uid(const femu_json_val_t *payload, femu_arena_t *arena, femu_slice_t *out_uid) {
  *out_uid = femu_slice_from_cstr("");
  const femu_json_val_t *v = femu_json_object_get(payload, femu_slice_from_cstr("uid"));
  if (v == NULL) v = femu_json_object_get(payload, femu_slice_from_cstr("user_id"));
  if (v == NULL) return true;
  if (v->kind == FEMU_JSON_STRING) {
    *out_uid = v->u.str_val;
    return true;
  }
  if (v->kind != FEMU_JSON_INT64) return true;
  char text[32];
  int n = snprintf(text, sizeof(text), "%" PRId64, v->u.int64_val);
  *out_uid = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, (size_t)n));
  return out_uid->ptr != NULL;
}

/* Why a uid cannot name an account, or NULL: it is empty, longer than 128 characters, or holds a control
 * character (U+0000-001F, U+007F-009F; `create_user_with_id`). The uid becomes a store key and a token's
 * subject, so this is checked whether or not the account exists. */
static const char *auth_custom_token_uid_refusal(femu_slice_t uid) {
  if (uid.len == 0U) return "MISSING_IDENTIFIER";
  size_t chars = 0U;
  for (size_t i = 0U; i < uid.len; i++) {
    uint8_t c = uid.ptr[i];
    if ((c & 0xC0U) != 0x80U) chars++;
    if (c < 0x20U || c == 0x7FU) return "INVALID_LOCAL_ID";
    if (c == 0xC2U && i + 1U < uid.len && uid.ptr[i + 1U] >= 0x80U && uid.ptr[i + 1U] <= 0x9FU) return "INVALID_LOCAL_ID";
  }
  return chars > FEMU_AUTH_CUSTOM_TOKEN_UID_MAX_CHARS ? "INVALID_LOCAL_ID" : NULL;
}

/* Claim names reserved by OIDC and Firebase (`claims.rs`, `RESERVED_CLAIM_NAMES`). */
static bool auth_custom_claim_name_reserved(femu_slice_t name) {
  static const char *const kReserved[] = {"acr",   "amr",        "at_hash",        "aud",   "auth_time",
                                          "azp",   "c_hash",     "cnf",            "email", "email_verified",
                                          "exp",   "firebase",   "iat",            "identities", "iss",
                                          "jti",   "nbf",        "nonce",          "phone_number",
                                          "sign_in_provider", "sub"};
  for (size_t i = 0U; i < sizeof(kReserved) / sizeof(kReserved[0]); i++) {
    if (femu_slice_eq(name, femu_slice_from_cstr(kReserved[i]))) return true;
  }
  return false;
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
    if (name.len == 0U) {
      snprintf(why, why_cap, "INVALID_CUSTOM_TOKEN : claim name is empty");
      return true;
    }
    if (auth_custom_claim_name_reserved(name)) {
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
 * only, strict JSON. `*out_jwt` says whether the claims came from a JWT. */
static const char *auth_custom_token_payload(const femu_services_t *svc,
                                             femu_slice_t token,
                                             femu_slice_t project,
                                             bool production,
                                             femu_arena_t *arena,
                                             femu_json_val_t *out_payload,
                                             bool *out_jwt) {
  bool allow_unsigned = svc->profile.auth_allow_unsigned_custom_tokens;
  *out_jwt = false;
  if (auth_decode_unsigned_jwt(token, arena, out_payload)) {
    if (!allow_unsigned) return "INVALID_CUSTOM_TOKEN";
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
  if (svc->profile.auth_custom_token_signer_count > 0U) {
    const char *refusal = auth_verify_signed_custom_token(svc, token, project, arena, out_payload);
    *out_jwt = refusal == NULL;
    return refusal;
  }
  size_t start = 0U;
  while (start < token.len && auth_is_ascii_space(token.ptr[start])) start++;
  if (!production && allow_unsigned && start < token.len && token.ptr[start] == (uint8_t)'{') {
    femu_slice_t text = femu_svc_arena_dup(arena, femu_slice_from_bytes(token.ptr + start, token.len - start));
    if (text.ptr == NULL || femu_json_parse(text, arena, out_payload) != FEMU_JSON_OK ||
        out_payload->kind != FEMU_JSON_OBJECT) {
      return "INVALID_CUSTOM_TOKEN : ((Auth Emulator only accepts strict JSON or JWTs as fake custom tokens.))";
    }
    return NULL;
  }
  return (production || !allow_unsigned) ? "INVALID_CUSTOM_TOKEN" : "INVALID_CUSTOM_TOKEN : Invalid assertion format";
}

/* `i64::saturating_add` and `saturating_sub`. */
static int64_t auth_sat_add_i64(int64_t a, int64_t b) {
  if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
  if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
  return a + b;
}

static int64_t auth_sat_sub_i64(int64_t a, int64_t b) {
  if (b < 0 && a > INT64_MAX + b) return INT64_MAX;
  if (b > 0 && a < INT64_MIN + b) return INT64_MIN;
  return a - b;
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
  return femu_slice_eq(auth_json_str_member(payload, "aud"), femu_slice_from_cstr(FEMU_AUTH_CUSTOM_TOKEN_AUDIENCE)) &&
         iss.ptr != NULL && sub.ptr != NULL && femu_slice_eq(iss, sub) && auth_sat_sub_i64(exp, iat) <= 3600 &&
         iat <= auth_sat_add_i64(now_secs, leeway) && now_secs < auth_sat_add_i64(exp, leeway);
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
  if (auth_custom_token_claims_hold(payload, clock_secs)) return NULL;
  if (svc->profile.caller_times_clock) return "INVALID_CUSTOM_TOKEN";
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

/* Whether a custom token names a user (`custom_token_payload_uid`: a string or integer `uid`, else `user_id`). */
static bool auth_custom_token_names_uid(const femu_json_val_t *payload) {
  const femu_json_val_t *v = femu_json_object_get(payload, femu_slice_from_cstr("uid"));
  if (v == NULL) v = femu_json_object_get(payload, femu_slice_from_cstr("user_id"));
  return v != NULL && (v->kind == FEMU_JSON_STRING || v->kind == FEMU_JSON_INT64);
}

/* The number of characters (Unicode scalar values) of UTF-8 text. */
static size_t auth_utf8_chars(femu_slice_t s) {
  size_t chars = 0U;
  for (size_t i = 0U; i < s.len; i++) {
    if ((s.ptr[i] & 0xC0U) != 0x80U) chars++;
  }
  return chars;
}

/* The refusal of a custom token's claims under production's rules, or NULL (`sign_in_with_custom_token`,
 * 10350-10414): a `tenant_id` this project is not, then the user (1 to 128 characters), then `claims` (an object
 * without an empty or reserved name; no size bound). `buf` holds a composed message. */
/* The marker `auth_production_custom_token_refusal` returns for production's 500 backend error. */
static const char kAuthCustomTokenBackendError[] = "BACKEND_ERROR";

static const char *auth_production_custom_token_refusal(const femu_json_val_t *payload,
                                                        femu_slice_t uid,
                                                        const femu_json_val_t **out_claims,
                                                        char *buf,
                                                        size_t cap) {
  *out_claims = NULL;
  const femu_json_val_t *tenant = femu_json_object_get(payload, femu_slice_from_cstr("tenant_id"));
  femu_slice_t current = auth_tenant_current();
  if (tenant != NULL) {
    /* The token's tenant must be the one it is exchanged in; the project is no tenant (custom-token program). */
    if (tenant->kind != FEMU_JSON_STRING) return "INVALID_CUSTOM_TOKEN : tenant_id must be a string";
    if (current.len == 0U || !femu_slice_eq(tenant->u.str_val, current)) {
      return "TENANT_ID_MISMATCH : Specified tenant ID does not match the custom token.";
    }
  } else if (current.len > 0U) {
    /* Production fails with a backend error for a token without a tenant in a tenant (custom-plain-in-a). */
    return kAuthCustomTokenBackendError;
  }
  if (!auth_custom_token_names_uid(payload)) return "MISSING_IDENTIFIER";
  if (uid.len == 0U || auth_utf8_chars(uid) > FEMU_AUTH_CUSTOM_TOKEN_UID_MAX_CHARS) {
    return "INVALID_IDENTIFIER : Invalid user ID length. Expect to have length between 1 and 128.";
  }
  const char *uid_refusal = auth_custom_token_uid_refusal(uid);
  if (uid_refusal != NULL) return uid_refusal;
  const femu_json_val_t *claims = femu_json_object_get(payload, femu_slice_from_cstr("claims"));
  if (claims == NULL) return NULL;
  if (claims->kind != FEMU_JSON_OBJECT) return "INVALID_CLAIMS";
  for (size_t i = 0U; i < claims->u.object_val.count; i++) {
    femu_slice_t name = claims->u.object_val.members[i].key;
    if (name.len == 0U || auth_custom_claim_name_reserved(name)) {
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
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT || svc->profile.auth_custom_token_signer_count > 0U;
  const char *refusal = NULL;
  char claims_refusal[192];
  claims_refusal[0] = '\0';
  femu_json_val_t payload;
  memset(&payload, 0, sizeof(payload));
  femu_slice_t uid = femu_slice_from_cstr("");
  const femu_json_val_t *developer_claims = NULL;
  bool jwt = false;
  if (jtoken == NULL || jtoken->kind != FEMU_JSON_STRING) {
    refusal = "MISSING_CUSTOM_TOKEN";
  } else if (jtoken->u.str_val.len == 0U) {
    /* An empty token is a malformed one to production and a missing one to the emulator. */
    refusal = production ? kAuthAssertionFormat : "MISSING_CUSTOM_TOKEN";
  } else {
    refusal = auth_custom_token_payload(svc, jtoken->u.str_val, project_id, production, arena, &payload, &jwt);
  }
  if (refusal == NULL && production && jwt) {
    refusal = auth_custom_token_time_refusal(svc, &payload, now, claims_refusal, sizeof(claims_refusal));
  }
  if (refusal == NULL) {
    if (!auth_custom_token_uid(&payload, arena, &uid)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (production) {
      refusal = auth_production_custom_token_refusal(&payload, uid, &developer_claims, claims_refusal,
                                                     sizeof(claims_refusal));
    } else {
      refusal = auth_custom_token_uid_refusal(uid);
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
    auth_mark_created(&urec, now);
  }
  if (urec.disabled) {
    return auth_reply_invalid(arena, "USER_DISABLED", out_status,
                                        out_reason, out_content_type, out_body);
  }
  urec.custom_auth = true;
  /* Without `returnSecureToken` production answers the legacy token and opens no session (`sign_in_with_custom_token`
   * 10454-10468). */
  bool legacy = auth_wants_legacy_token(svc, jb);
  if (legacy) auth_mark_signed_in_without_token(&urec, now);
  else auth_mark_signed_in(&urec, now);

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
  if (is_new && !auth_stage_user_event(svc, 0U, &urec, now, arena)) {
    femu_btree_destroy(&staged);
    return femu_services_reply_svc_err(
        FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
  }
  if (is_new && !auth_signup_quota_commit(svc, now, arena)) {
    femu_btree_destroy(&staged);
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    return auth_reply_quota_unavailable(arena, out_status, out_reason, out_content_type, out_body);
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
bool auth_reply_not_found(uint16_t *out_status,
                          const char **out_reason,
                          const char **out_content_type,
                          femu_slice_t *out_body) {
  *out_status = 404U;
  *out_reason = "Not Found";
  /* The reference builds the `identity_not_found` envelope and its server renders exactly that envelope as
   * the static HTML page production answers an unknown method with (`server.rs`). */
  *out_content_type = "text/html; charset=UTF-8";
  *out_body = femu_slice_from_cstr(
      "<!DOCTYPE html><html lang=en><title>Error 404 (Not Found)</title><p>Not Found</p></html>");
  return true;
}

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
    if (v != NULL && v->kind == FEMU_JSON_ARRAY) total += v->u.array_val.count;
    else if (v != NULL && v->kind == FEMU_JSON_STRING) total++;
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

/* Records a stored record as reported; `false` when it already was. */
static bool auth_lookup_first_time(const uint8_t **seen, size_t *count, size_t cap, const uint8_t *record) {
  for (size_t i = 0U; i < *count; i++) {
    if (seen[i] == record) return false;
  }
  if (*count < cap) seen[(*count)++] = record;
  return true;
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
bool auth_reply_backend_error(uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  *out_status = 500U;
  *out_reason = "Internal Server Error";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr(
      "{\"error\":{\"code\":500,\"message\":\"Internal error encountered.\",\"errors\":[{\"message\":\"Internal error "
      "encountered.\",\"domain\":\"global\",\"reason\":\"backendError\"}],\"status\":\"INTERNAL\"}}");
  return true;
}

/* Whether text holds a control character (Rust's `char::is_control`: U+0000-001F and U+007F-009F). */
static bool auth_has_control_character(femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c < 0x20U || c == 0x7FU) return true;
    if (c == 0xC2U && i + 1U < s.len && s.ptr[i + 1U] >= 0x80U && s.ptr[i + 1U] <= 0x9FU) return true;
  }
  return false;
}

static size_t auth_utf16_units(femu_slice_t s) {
  size_t units = 0U;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if ((c & 0xC0U) == 0x80U) continue;
    units += c >= 0xF0U ? 2U : 1U;
  }
  return units;
}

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
    if (auth_has_control_character(values[i])) return errors[i];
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
    if (m == NULL || m->kind == FEMU_JSON_NULL) {
      if (i < 2U) return kMissing;
      continue;
    }
    if (m->kind != FEMU_JSON_STRING) return kMembers[i].not_string;
    if (i < 2U && m->u.str_val.len == 0U) return kMissing;
    if (i == 1U && (femu_slice_eq(values[0], femu_slice_from_cstr("password")) || femu_slice_eq(values[0], femu_slice_from_cstr("phone")) ||
                    femu_slice_eq(values[0], femu_slice_from_cstr("emailLink")))) {
      return "INVALID_PROVIDER_ID";
    }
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

/* E.164 as `validate_phone_number` reads it: `+` and 7 to 15 digits. */
static bool auth_phone_is_e164(femu_slice_t phone) {
  return phone.len >= 8U && phone.len <= 16U && femu_auth_phone_digits(phone.ptr, (uint32_t)phone.len);
}

static uint8_t auth_keypad_digit(uint8_t upper) {
  static const char kKeypad[] = "22233344455566677778889999";
  return (uint8_t)kKeypad[upper - (uint8_t)'A'];
}

/* `normalize_phone_number`: a leading `+`, separators dropped, letters as their keypad digits, no leading
 * zero, and E.164 afterwards. Returns `false` for a number that is none; `*out` is arena memory. */
static bool auth_normalize_phone(femu_slice_t phone, femu_arena_t *arena, femu_slice_t *out, bool *out_oom) {
  *out_oom = false;
  if (phone.len < 2U || phone.len > 64U || phone.ptr[0] != (uint8_t)'+') return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, phone.len);
  if (buf == NULL) {
    *out_oom = true;
    return false;
  }
  size_t n = 0U;
  buf[n++] = (uint8_t)'+';
  for (size_t i = 1U; i < phone.len; i++) {
    uint8_t c = phone.ptr[i];
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') buf[n++] = c;
    else if (c == ' ' || c == '-' || c == '(' || c == ')' || c == '.' || c == '/') continue;
    else if (c >= 'a' && c <= 'z') buf[n++] = auth_keypad_digit((uint8_t)(c - 32U));
    else if (c >= 'A' && c <= 'Z') buf[n++] = auth_keypad_digit(c);
    else return false;
  }
  *out = femu_slice_from_bytes(buf, n);
  // tmt:ignore[comparison-boundary,integer-threshold] a result of one or two bytes fails the E.164 check that follows (at least eight bytes)
  return n > 1U && buf[1] != (uint8_t)'0' && auth_phone_is_e164(*out);
}

/* A request member that must be a string when present: `*out` is NULL-pointed when absent or null. Returns
 * `false` for any other type. */
static bool auth_opt_str(const femu_json_val_t *obj, const char *name, femu_slice_t *out) {
  *out = femu_slice_from_bytes(NULL, 0U);
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind != FEMU_JSON_STRING) return false;
  *out = v->u.str_val.ptr != NULL ? v->u.str_val : femu_slice_from_cstr("");
  return true;
}

static bool auth_opt_bool(const femu_json_val_t *obj, const char *name, bool fallback, bool *out) {
  *out = fallback;
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind != FEMU_JSON_BOOL) return false;
  *out = v->u.bool_val;
  return true;
}

/* Keep the smallest UID in the original lookup key. Only shared keys need secondary entries.
 * A zero separator cannot occur in a phone number or in a percent-encoded provider key. */
typedef struct {
  femu_slice_t key;
  const char *prefix;
  femu_slice_t suffix;
} auth_owner_index_t;

static auth_owner_index_t auth_phone_index(femu_slice_t key, femu_slice_t phone) {
  return (auth_owner_index_t){key, "phoneown/", phone};
}

static auth_owner_index_t auth_provider_index(femu_slice_t key) {
  return (auth_owner_index_t){key, "idpown/", key};
}

static femu_slice_t auth_other_owner_key(femu_arena_t *arena, auth_owner_index_t index, uint8_t separator, femu_slice_t uid) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 64U);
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
  femu_slice_t current, next;
  if (key.ptr == NULL) return "";
  if (!femu_btree_get(tree, key, &current)) return NULL;
  if (!femu_slice_eq(current, uid)) return "PHONE_NUMBER_EXISTS";
  if (!auth_next_owner(tree, arena, auth_phone_index(key, phone), &next)) return "";
  return next.ptr == NULL ? NULL : "PHONE_NUMBER_EXISTS";
}

static bool auth_remove_owner(femu_cow_btree_t *tree, femu_arena_t *arena, auth_owner_index_t index, femu_slice_t uid) {
  femu_slice_t key = index.key, current;
  if (key.ptr == NULL) return false;
  if (!femu_btree_get(tree, key, &current)) return true;
  if (!femu_slice_eq(current, uid)) {
    femu_slice_t extra = auth_other_owner_key(arena, index, 0U, uid);
    return extra.ptr != NULL && femu_btree_remove(tree, extra, NULL) == FEMU_STORE_OK;
  }
  femu_slice_t next;
  if (!auth_next_owner(tree, arena, index, &next)) return false;
  if (next.ptr == NULL) return femu_btree_remove(tree, key, NULL) == FEMU_STORE_OK;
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
  femu_slice_t record;
  femu_slice_t key = auth_uid_key(arena, u->uid);
  if (key.ptr == NULL || !serialize_stored_user(u, arena, &record) ||
      femu_btree_upsert(staged, key, record, NULL) != FEMU_STORE_OK) {
    return false;
  }
  if (u->email.len > 0U) {
    key = auth_email_key(arena, u->email);
    if (key.ptr == NULL || femu_btree_upsert(staged, key, u->uid, NULL) != FEMU_STORE_OK) return false;
  }
  if (u->phone_number.len > 0U) {
    if (!auth_phone_add_owner(staged, arena, u->phone_number, u->uid)) return false;
  }
  for (size_t i = 0U; i < u->provider_count; i++) {
    key = auth_idp_key(arena, u->providers[i].provider_id, u->providers[i].raw_id);
    if (!auth_add_owner(staged, arena, auth_provider_index(key), u->uid)) return false;
  }
  return true;
}

/* Removes the account and every index that names it from a staged tree. */
static bool auth_staged_remove_user(femu_cow_btree_t *staged, const auth_user_rec_t *u, femu_arena_t *arena) {
  femu_slice_t key;
  if (u->email.len > 0U) {
    key = auth_email_key(arena, u->email);
    if (key.ptr == NULL || femu_btree_remove(staged, key, NULL) != FEMU_STORE_OK) return false;
  }
  if (u->phone_number.len > 0U) {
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
  if (ek.ptr == NULL || ek.len > SIZE_MAX - 4U || uid.len > SIZE_MAX - 4U - ek.len) return (femu_slice_t){0};
  size_t len = ek.len + 4U + uid.len;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, len);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, "emailown/", 9U);
  if (ek.len > 6U) memcpy(buf + 9U, ek.ptr + 6U, ek.len - 6U);
  buf[ek.len + 3U] = 0U;
  if (uid.len > 0U) memcpy(buf + (ek.len + 4U), uid.ptr, uid.len);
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
    for (size_t i = 0U; i < 20U; i++) seq = seq * 10U + (uint64_t)(stored.ptr[i] - '0');
  }
  char *text = (char *)femu_arena_alloc(arena, 2U * 21U);
  if (text == NULL) return false;
  snprintf(text, 21U, "%020" PRIu64, (uint64_t)seq);
  snprintf(text + 21U, 21U, "%020" PRIu64, (uint64_t)(seq + 1U));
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
    size_t cap = s->cap == 0U ? 4U : s->cap * 2U;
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
  s->uids[s->count] = femu_svc_arena_dup(s->arena, femu_slice_from_bytes(key.ptr + s->prefix_len, key.len - s->prefix_len));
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
  if (x->order.len == 0U || y->order.len == 0U) return (x->order.len == 0U) - (y->order.len == 0U);
  return memcmp(x->order.ptr, y->order.ptr, 20U);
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
  auth_email_owner_t *owners = (auth_email_owner_t *)femu_arena_alloc(arena, (s.count + 1U) * sizeof(auth_email_owner_t));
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
    if (has_active && femu_slice_eq(active, s.uids[i])) active_recorded = true;
    owners[n++] = (auth_email_owner_t){s.uids[i], s.orders[i], rec.password_hash.len > 0U};
  }
  if (has_active && !active_recorded) {
    bool held = false;
    auth_user_rec_t rec;
    if (!auth_email_held_by(tree, arena, email, active, &held, &rec)) return false;
    if (held) owners[n++] = (auth_email_owner_t){active, femu_slice_from_bytes(NULL, 0U), rec.password_hash.len > 0U};
  }
  qsort(owners, n, sizeof(auth_email_owner_t), auth_email_owner_cmp);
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
  if (auth_index_names(tree, key, &active)) {
    active = femu_svc_arena_dup(arena, active);
    if (active.ptr == NULL || !auth_email_record_owner(tree, arena, user->email, active, false)) return false;
  } else {
    auth_email_owner_t *owners = NULL;
    size_t count = 0U;
    if (!auth_email_owners(tree, arena, user->email, &owners, &count)) return false;
    if (count == 0U) return true;
  }
  return auth_email_record_owner(tree, arena, user->email, user->uid, true);
}

/* Whether `email` belongs to an account of `tree` other than `self` (empty: any), as `email_owned_by_other`
 * (store.rs 2009) judges it over every owner. Out of memory answers `true`: the caller refuses. */
static bool auth_email_taken(const femu_cow_btree_t *tree, femu_arena_t *arena, femu_slice_t email, femu_slice_t self) {
  femu_slice_t active;
  femu_slice_t key = auth_email_key(arena, email);
  if (key.ptr == NULL || (auth_index_names(tree, key, &active) && !femu_slice_eq(active, self))) return true;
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
  if (key.ptr == NULL) return false;
  if (!auth_index_names(tree, key, &active)) return true;
  *out_found = true;
  *out_uid = femu_svc_arena_dup(arena, active);
  if (out_uid->ptr == NULL) return false;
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
  for (size_t i = 0U; i < obj->u.object_val.count; i++) {
    bool known = false;
    for (size_t j = 0U; j < count; j++) {
      if (femu_slice_eq(obj->u.object_val.members[i].key, femu_slice_from_cstr(names[j]))) known = true;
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
static const char *auth_delete_attributes(const femu_json_val_t *jda, unsigned *out_mask, size_t *out_bad_index) {
  *out_mask = 0U;
  *out_bad_index = 0U;
  if (jda == NULL) return NULL;
  if (jda->kind != FEMU_JSON_ARRAY) return "INVALID_ARGUMENT : deleteAttribute must be an array";
  for (size_t i = 0U; i < jda->u.array_val.count; i++) {
    if (jda->u.array_val.items[i].kind != FEMU_JSON_STRING) {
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
    femu_slice_t name = jda->u.array_val.items[i].u.str_val;
    bool known = false;
    for (size_t k = 0U; !known && k < sizeof(kAttributes) / sizeof(kAttributes[0]); k++) {
      if (femu_slice_eq(name, femu_slice_from_cstr(kAttributes[k].name))) {
        known = true;
        *out_mask |= kAttributes[k].bit;
      }
    }
    if (!known) {
      *out_bad_index = i;
      return "";
    }
  }
  return NULL;
}

/* A string as Rust's `{:?}` writes it: quoted, with `"` and `\` escaped, `\0`, `\t`, `\r`, `\n`, and other
 * control characters as `\u{hex}`. */
static void auth_put_rust_debug_str(femu_sbuf_t *b, femu_slice_t s) {
  (void)femu_sbuf_put_byte(b, '"');
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    char esc[16];
    if (c == '"' || c == '\\') {
      (void)femu_sbuf_put_byte(b, '\\');
      (void)femu_sbuf_put_byte(b, c);
    } else if (c == 0U) {
      (void)femu_sbuf_puts(b, "\\0");
    } else if (c == '\t') {
      (void)femu_sbuf_puts(b, "\\t");
    } else if (c == '\r') {
      (void)femu_sbuf_puts(b, "\\r");
    } else if (c == '\n') {
      (void)femu_sbuf_puts(b, "\\n");
    } else if (c < 0x20U || c == 0x7FU) {
      int n = snprintf(esc, sizeof(esc), "\\u{%x}", (unsigned)c);
      (void)femu_sbuf_put(b, esc, (size_t)n);
    } else {
      (void)femu_sbuf_put_byte(b, c);
    }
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
  femu_sbuf_init(&msg, arena, 160U + value.len * 2U);
  auth_put_rust_debug_str(&msg, value);
  femu_slice_t detail;
  if (!femu_sbuf_finish_arena(&msg, &detail)) return auth_reply_oom(arena, AUTH_OUT);
  femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr(field),
                                                 femu_slice_from_cstr("type.googleapis.com/google.cloud.identitytoolkit.v1.SetAccountInfoRequest.UserAttributeName"), FEMU_GOOGLE_LITERAL, detail);
  if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 4U * message.len + 256U);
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
  for (size_t i = 0U; i < auth_config_store_key_count(); i++) {
    femu_slice_t key = femu_slice_from_cstr(auth_config_store_key_at(i));
    femu_slice_t stored;
    if (!femu_btree_get(&svc->auth_store, key, &stored)) continue;
    femu_slice_t kept = femu_svc_arena_dup(arena, stored);
    if (kept.ptr == NULL || femu_btree_upsert(&empty_auth, key, kept, NULL) != FEMU_STORE_OK) {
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

/* --- Admin `POST projects/{p}/accounts` (`admin_create`) --- */

/* What an account creation request asks for, each text bounded and free of control characters. */
typedef struct {
  femu_slice_t uid, email, password, phone, display_name, photo_url;
  bool email_verified, disabled;
} auth_admin_create_request_t;

/* Reads and judges the request in the reference's order. Returns the refusal's message, NULL when the
 * request holds, or "" when out of memory. */
static const char *auth_admin_create_parse(const femu_services_t *svc,
                                           const femu_json_val_t *jb,
                                           femu_arena_t *arena,
                                           auth_admin_create_request_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t raw_phone;
  if (!auth_opt_str(jb, "email", &out->email)) return "INVALID_ARGUMENT : email must be a string";
  if (!auth_opt_str(jb, "password", &out->password) ||
      !auth_opt_str(jb, "phoneNumber", &raw_phone) || !auth_opt_str(jb, "localId", &out->uid) ||
      !auth_opt_str(jb, "displayName", &out->display_name) || !auth_opt_str(jb, "photoUrl", &out->photo_url) ||
      !auth_opt_bool(jb, "emailVerified", false, &out->email_verified) ||
      !auth_opt_bool(jb, "disabled", false, &out->disabled)) {
    return "INVALID_ARGUMENT : a member has the wrong type";
  }
  if (out->password.ptr != NULL) {
    const char *weak = auth_registration_password_refusal(out->password);
    if (weak != NULL) return weak;
    if (out->email.ptr == NULL) return "INVALID_ARGUMENT : password requires an email";
    /* The account's password is set as a change (`set_password`, store.rs 5052-5059). */
    weak = auth_policy_refusal(svc, out->password, false, arena);
    if (weak != NULL) return weak;
  }
  if (raw_phone.ptr != NULL) {
    bool oom = false;
    if (!auth_normalize_phone(raw_phone, arena, &out->phone, &oom)) return oom ? "" : "INVALID_PHONE_NUMBER : Invalid format.";
    femu_slice_t owner;
    if (auth_index_names(&svc->auth_store, auth_phone_key(arena, out->phone), &owner)) return "PHONE_NUMBER_EXISTS";
  }
  if (auth_has_control_character(out->display_name)) return "INVALID_ARGUMENT : displayName must not contain control characters";
  if (auth_has_control_character(out->photo_url)) return "INVALID_ARGUMENT : photoUrl must not contain control characters";
  if (out->display_name.len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES || out->photo_url.len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES) {
    return "INVALID_ARGUMENT : a profile member is too long";
  }
  if (out->email.ptr != NULL && !auth_email_storable(out->email)) return "INVALID_EMAIL";
  return NULL;
}

static const char *auth_admin_phone_factors(const femu_services_t *svc,
                                            const femu_json_val_t *entries,
                                            bool account_disabled,
                                            size_t totp_factors,
                                            femu_i128_t now,
                                            femu_arena_t *arena,
                                            femu_slice_t *out_json,
                                            size_t *out_count);

/* The administrator creates an account with any of an address, a password, a number, a profile and phone
 * second factors (`mfaInfo`), enabled or not; it has not signed in. Nothing is stored unless every part holds. */
static bool auth_admin_create(femu_services_t *svc,
                              const femu_json_val_t *jb,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  auth_admin_create_request_t want;
  const char *refusal = auth_admin_create_parse(svc, jb, arena, &want);
  if (refusal != NULL && refusal[0] == '\0') return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
  femu_slice_t factors_json;
  size_t factor_count = 0U;
  refusal = auth_admin_phone_factors(svc, femu_json_object_get(jb, femu_slice_from_cstr("mfaInfo")), want.disabled, 0U, now,
                                     arena, &factors_json, &factor_count);
  if (refusal != NULL && refusal[0] == '\0') return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
  if (auth_utf16_units(want.uid) > FEMU_AUTH_MAX_LOCAL_ID_UTF16_UNITS) {
    return auth_reply_backend_error(out_status, out_reason, out_content_type, out_body);
  }
  if (auth_has_control_character(want.uid)) {
    return auth_reply_invalid(arena, "INVALID_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
  }
  auth_user_rec_t rec;
  memset(&rec, 0, sizeof(rec));
  uint64_t next_seq = svc->next_uid_seq;
  bool generated = want.uid.len == 0U;
  if (generated) {
    if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &rec.uid, &next_seq)) {
      return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
    }
  } else {
    femu_slice_t existing;
    if (auth_index_names(&svc->auth_store, auth_uid_key(arena, want.uid), &existing)) {
      return auth_reply_invalid(arena, "DUPLICATE_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
    }
    rec.uid = want.uid;
  }
  if (want.email.len > 0U && auth_email_taken(&svc->auth_store, arena, want.email, femu_slice_from_bytes(NULL, 0U))) {
    return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
  }
  char password_hex[65];
  rec.email = femu_slice_from_cstr("");
  if (want.email.len > 0U) {
    femu_slice_t key = auth_email_key(arena, want.email);
    if (key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
    rec.email = auth_stored_email(key);
  }
  rec.email_verified = want.email.len > 0U && want.email_verified;
  rec.phone_number = want.phone;
  rec.display_name = want.display_name;
  rec.photo_url = want.photo_url;
  rec.disabled = want.disabled;
  rec.admin_created = svc->profile.kind == FEMU_PROFILE_STRICT;
  rec.mfa_factors_json = factors_json;
  rec.token_version = svc->next_token_version;
  auth_mark_created(&rec, now);
  if (want.password.ptr != NULL) {
    auth_hash_password_hex(svc, want.password, password_hex);
    rec.password_hash = femu_slice_from_bytes((const uint8_t *)password_hex, 64U);
    auth_mark_password_set(&rec, now);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 192U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"identitytoolkit#SignupNewUserResponse\",\"localId\":");
  (void)femu_sbuf_put_json_str(&b, rec.uid);
  (void)femu_sbuf_puts(&b, ",\"email\":");
  /* Admin creation echoes the input spelling, including in strict mode. */
  (void)femu_sbuf_put_json_str(&b, want.email.len > 0U ? want.email : rec.email);
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t answer;
  if (!femu_sbuf_finish_arena(&b, &answer)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);

  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (!auth_staged_put_user(&staged, &rec, arena)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  if (!auth_stage_user_event(svc, 0U, &rec, now, arena)) {
    femu_btree_destroy(&staged);
    return femu_services_reply_svc_err(FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type,
                                       out_body);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  svc->next_token_version = rec.token_version + 1ULL;
  svc->next_oob_seq += factor_count;
  if (generated) svc->next_uid_seq = next_seq;
  auth_commit_user_event(svc);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = answer;
  return true;
}

/* --- Management API `customAttributes` (`parse_custom_claims`) --- */

static bool auth_ascii_space(uint8_t c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r';
}

static bool auth_ascii_name_start(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

/* Production's words for attributes that are no JSON (`malformed_custom_attributes_message`): Gson's diagnostic for
 * the one recorded shape, an unquoted object name followed by a value without its colon (`{not json`), and a
 * bounded generic refusal for everything else. The caller's text is echoed only as that short ASCII name. NULL
 * when out of memory. */
static const char *auth_malformed_custom_attributes(femu_slice_t a, femu_arena_t *arena) {
  static const char kGeneric[] = "INVALID_CLAIMS : customAttributes must be a JSON object";
  size_t at = 0U;
  if (a.len > 1024U) return kGeneric;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  if (at >= a.len || a.ptr[at] != '{') return kGeneric;
  at++;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  size_t key_start = at;
  if (at >= a.len || !auth_ascii_name_start(a.ptr[at])) return kGeneric;
  at++;
  while (at < a.len && (auth_ascii_name_start(a.ptr[at]) || (a.ptr[at] >= '0' && a.ptr[at] <= '9'))) at++;
  size_t key_end = at;
  if (key_end - key_start > 64U || at >= a.len || !auth_ascii_space(a.ptr[at])) return kGeneric;
  while (at < a.len && auth_ascii_space(a.ptr[at])) at++;
  if (at >= a.len || !auth_ascii_name_start(a.ptr[at])) return kGeneric;
  /* Gson's lenient reader has consumed the first byte of the unexpected value when it reports the delimiter. */
  size_t line = 1U, line_start = 0U;
  for (size_t i = 0U; i <= at; i++) {
    if (a.ptr[i] != '\n') continue;
    line++;
    line_start = i + 1U;
  }
  char *message = (char *)femu_arena_alloc(arena, 320U);
  if (message == NULL) return NULL;
  snprintf(message, 320U,
           "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line %zu column %zu path $.%.*s\n"
           "See https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json",
           line, at - line_start + 2U, (int)(key_end - key_start), (const char *)a.ptr + key_start);
  return message;
}

/* Both management routes parse the same object. The batch limit is reported as a row error. */
static const char *auth_account_claims(femu_slice_t text, femu_arena_t *arena, bool batch, auth_user_rec_t *user) {
  if (!femu_auth_attributes_parse(batch, text.ptr != NULL, text.len)) return NULL;
  femu_json_val_t *claims = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
  femu_slice_t copy = femu_svc_arena_dup(arena, text);
  if (claims == NULL || copy.ptr == NULL) return "";
  const femu_json_parse_opts_t input = {FEMU_JSON_DEFAULT_MAX_DEPTH, true};
  femu_json_err_t parsed = femu_json_parse_ex(copy, arena, input, claims, NULL);
  if (parsed == FEMU_JSON_ERR_OOM) return "";
  if (parsed != FEMU_JSON_OK || claims->kind != FEMU_JSON_OBJECT) {
    /* Rust formats a second parse of the rejected text using serde_json, including unsigned integers and -0. */
    const femu_json_parse_opts_t diagnostic = {127U, false};
    femu_json_err_t detail = femu_json_parse_preserve_number_kinds_ex(copy, arena, diagnostic, claims);
    if (detail == FEMU_JSON_ERR_OOM) return "";
    if (detail != FEMU_JSON_OK) {
      const char *message = auth_malformed_custom_attributes(text, arena);
      return message != NULL ? message : "";
    }
    static const char kNotObject[] = "INVALID_CLAIMS : Not a JSON Object: ";
    femu_slice_t shown;
    if (femu_json_write(claims, arena, &shown) != FEMU_JSON_OK) return "";
    char *message = (char *)femu_arena_alloc(arena, sizeof(kNotObject) + shown.len);
    if (message == NULL) return "";
    memcpy(message, kNotObject, sizeof(kNotObject) - 1U);
    memcpy(message + sizeof(kNotObject) - 1U, shown.ptr, shown.len);
    message[sizeof(kNotObject) - 1U + shown.len] = '\0';
    return message;
  }
  for (size_t i = 0U; i < claims->u.object_val.count; i++) {
    femu_slice_t name = claims->u.object_val.members[i].key;
    if (name.len == 0U) return "FORBIDDEN_CLAIM : ";
    if (!auth_custom_claim_name_reserved(name)) continue;
    /* Production names only the claim. */
    char *message = (char *)femu_arena_alloc(arena, name.len + 24U);
    if (message == NULL) return "";
    snprintf(message, name.len + 24U, "FORBIDDEN_CLAIM : %.*s", (int)name.len, (const char *)name.ptr);
    return message;
  }
  user->custom_claims = claims;
  user->custom_attributes_text = text;
  return NULL;
}

/* --- Admin `accounts:batchCreate` (`admin_batch_create`) --- */

#define FEMU_AUTH_BATCH_MAX_ROWS 1000U

/* A proto3 JSON decoding refusal as production sends it (reference `proto_field_error`): the gRPC status name, an
 * `errors` entry without a domain, and a `BadRequest` violation naming the proto field. */
static bool auth_reply_proto_field_error(femu_arena_t *arena,
                                         femu_slice_t field,
                                         femu_slice_t message,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 4U * message.len + 2U * field.len + 256U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"reason\":\"invalid\"}],\"status\":\"INVALID_ARGUMENT\"");
  (void)femu_sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":");
  (void)femu_sbuf_put_json_str(&b, field);
  (void)femu_sbuf_puts(&b, ",\"description\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, "}]}]}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

static bool auth_batch_has_prefix(femu_slice_t text, femu_slice_t prefix) {
  return text.len >= prefix.len && memcmp(text.ptr, prefix.ptr, prefix.len) == 0;
}

/* A decimal `i64` as Rust's `str::parse` reads it: an optional sign, then digits, no overflow. */
static bool auth_text_i64(femu_slice_t text, int64_t *out) {
  size_t i = 0U;
  bool negative = false;
  if (text.len > 0U && (text.ptr[0] == '+' || text.ptr[0] == '-')) {
    negative = text.ptr[0] == '-';
    i = 1U;
  }
  if (i == text.len) return false;
  uint64_t magnitude = 0ULL;
  uint64_t limit = negative ? (uint64_t)INT64_MAX + 1ULL : (uint64_t)INT64_MAX;
  for (; i < text.len; i++) {
    if (text.ptr[i] < '0' || text.ptr[i] > '9') return false;
    uint64_t digit = (uint64_t)(text.ptr[i] - '0');
    if (magnitude > (limit - digit) / 10ULL) return false;
    magnitude = magnitude * 10ULL + digit;
  }
  *out = negative ? (magnitude == (uint64_t)INT64_MAX + 1ULL ? INT64_MIN : -(int64_t)magnitude) : (int64_t)magnitude;
  return true;
}

/* A row's millisecond timestamp (`createdAt`, `lastLoginAt`): an integer or its decimal text. `*present` is false
 * for an absent or null member; `false` for a value that is neither. */
static bool auth_batch_millis(const femu_json_val_t *row, const char *name, bool *present, int64_t *out) {
  const femu_json_val_t *v = row->kind == FEMU_JSON_OBJECT ? femu_json_object_get(row, femu_slice_from_cstr(name)) : NULL;
  *present = false;
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  *present = true;
  if (v->kind == FEMU_JSON_INT64) {
    *out = v->u.int64_val;
    return true;
  }
  return v->kind == FEMU_JSON_STRING && auth_text_i64(v->u.str_val, out);
}

/* Decode timestamps in both profiles and byte fields only in strict. A malformed field
 * rejects the whole request before any row is imported. Return true when a reply was written. */
static bool auth_batch_rows_undecodable(const femu_json_val_t *rows,
                                        bool strict,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body) {
  static const char *const kMillis[2][2] = {{"createdAt", "created_at"}, {"lastLoginAt", "last_login_at"}};
  static const char *const kBytes[2][2] = {{"passwordHash", "password"}, {"salt", "salt"}};
  size_t byte_count = femu_auth_batch_byte_count(strict);
  for (size_t i = 0U; i < rows->u.array_val.count; i++) {
    const femu_json_val_t *row = &rows->u.array_val.items[i];
    if (row->kind != FEMU_JSON_OBJECT) continue;
    const char *type = NULL;
    const char *member = NULL;
    const femu_json_val_t *value = NULL;
    for (size_t k = 0U; k < 2U && type == NULL; k++) {
      bool present;
      int64_t millis;
      if (auth_batch_millis(row, kMillis[k][0], &present, &millis)) continue;
      type = "TYPE_INT64";
      member = kMillis[k][1];
      value = femu_json_object_get(row, femu_slice_from_cstr(kMillis[k][0]));
    }
    for (size_t k = 0U; k < byte_count && type == NULL; k++) {
      const femu_json_val_t *v = femu_json_object_get(row, femu_slice_from_cstr(kBytes[k][0]));
      if (v == NULL || v->kind != FEMU_JSON_STRING || auth_batch_has_prefix(v->u.str_val, femu_slice_from_cstr("fakeHash:")) ||
          femu_pwhash_base64_valid(v->u.str_val)) {
        continue;
      }
      type = "TYPE_BYTES";
      member = kBytes[k][1];
      value = v;
    }
    if (type == NULL) continue;
    char field[64];
    size_t fn = femu_google_indexed(field, sizeof(field), "users", i, false, member);
    femu_sbuf_t msg;
    femu_sbuf_init(&msg, arena, 160U);
    if (type[5] == 'B') {
      (void)femu_sbuf_puts(&msg, "Base64 decoding failed for ");
      auth_put_rust_debug_str(&msg, value->u.str_val);
    } else {
      femu_slice_t text;
      if (femu_json_write(value, arena, &text) != FEMU_JSON_OK) {
        femu_sbuf_free(&msg);
        return auth_reply_oom(arena, AUTH_OUT);
      }
      (void)femu_sbuf_put(&msg, text.ptr, text.len);
    }
    femu_slice_t detail;
    if (!femu_sbuf_finish_arena(&msg, &detail)) return auth_reply_oom(arena, AUTH_OUT);
    femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr(field),
                                                   femu_slice_from_cstr(type), FEMU_GOOGLE_LITERAL, detail);
    if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
    return auth_reply_proto_field_error(arena, femu_slice_from_bytes((const uint8_t *)field, (size_t)fn), message, AUTH_OUT);
  }
  return false;
}

typedef struct {
  femu_slice_t key;
  size_t index;
  size_t split;
} auth_batch_key_t;

static int auth_batch_key_cmp(const void *pa, const void *pb) {
  const auth_batch_key_t *a = (const auth_batch_key_t *)pa;
  const auth_batch_key_t *b = (const auth_batch_key_t *)pb;
  int order = femu_slice_cmp(a->key, b->key);
  if (order != 0) return order;
  return a->index < b->index ? -1 : (a->index > b->index ? 1 : 0);
}

static const auth_batch_key_t *auth_batch_first_repeat(const auth_batch_key_t *keys, size_t count) {
  const auth_batch_key_t *found = NULL;
  size_t earliest = SIZE_MAX;
  for (size_t i = 1U; i < count; i++) {
    bool equal = femu_slice_eq(keys[i - 1U].key, keys[i].key);
    if (femu_auth_batch_earlier_repeat(equal, keys[i].index, earliest)) {
      found = &keys[i];
      earliest = found->index;
    }
  }
  return found;
}

static const femu_json_val_t *auth_batch_providers(const femu_json_val_t *row) {
  const femu_json_val_t *items = femu_json_object_get(row, femu_slice_from_cstr("providerUserInfo"));
  return items != NULL && items->kind == FEMU_JSON_ARRAY ? items : NULL;
}

/* The emulator compares the literal joined string, even when a component contains a colon.
 * Keep the original split point for the diagnostic about the second occurrence. */
static bool auth_batch_provider_keys(const femu_json_val_t *rows, femu_arena_t *arena,
                                     auth_batch_key_t **out_keys, size_t *out_count) {
  const femu_json_val_t *items = rows->u.array_val.items;
  size_t total = 0U;
  for (size_t i = 0U; i < rows->u.array_val.count; i++) {
    const femu_json_val_t *list = auth_batch_providers(&items[i]);
    if (list == NULL) continue;
    if (list->u.array_val.count > SIZE_MAX - total) return false;
    total += list->u.array_val.count;
  }
  if (total < 2U) return true;
  auth_batch_key_t *keys = (auth_batch_key_t *)femu_arena_calloc(arena, total, sizeof(*keys));
  if (keys == NULL) return false;
  size_t used = 0U;
  for (size_t i = 0U; i < rows->u.array_val.count; i++) {
    const femu_json_val_t *list = auth_batch_providers(&items[i]);
    if (list == NULL) continue;
    for (size_t j = 0U; j < list->u.array_val.count; j++) {
      const femu_json_val_t *item = &list->u.array_val.items[j];
      femu_slice_t provider, raw;
      if (!auth_opt_str(item, "providerId", &provider) || provider.ptr == NULL ||
          !auth_opt_str(item, "rawId", &raw) || raw.ptr == NULL) continue;
      if (!femu_auth_batch_provider_fits(provider.len, raw.len, SIZE_MAX)) return false;
      size_t length = provider.len + 1U + raw.len;
      uint8_t *joined = (uint8_t *)femu_arena_alloc(arena, length);
      if (joined == NULL) return false;
      memcpy(joined, provider.ptr, provider.len);
      joined[provider.len] = ':';
      memcpy(joined + provider.len + 1U, raw.ptr, raw.len);
      keys[used] = (auth_batch_key_t){femu_slice_from_bytes(joined, length), used, provider.len};
      used++;
    }
  }
  *out_keys = keys;
  *out_count = used;
  return true;
}

/* Report the first repeated key of this kind, or an empty slice on success. Only allocation failure returns false. */
static bool auth_batch_key_refusal(const femu_json_val_t *rows, uint32_t kind, bool strict,
                                    femu_arena_t *arena, femu_slice_t *message) {
  auth_batch_key_t *keys = NULL;
  size_t used = 0U;
  *message = (femu_slice_t){0};
  if (kind == FEMU_BATCH_PROVIDER) {
    if (!auth_batch_provider_keys(rows, arena, &keys, &used)) return false;
  } else {
    size_t count = rows->u.array_val.count;
    keys = (auth_batch_key_t *)femu_arena_calloc(arena, count, sizeof(*keys));
    if (keys == NULL) return false;
    for (size_t i = 0U; i < count; i++) {
      const femu_json_val_t *row = &rows->u.array_val.items[i];
      femu_slice_t key;
      if (kind == FEMU_BATCH_EMAIL) {
        key = auth_json_str_member(row, "email");
        if (key.len == 0U) continue;
        if (strict) key = auth_email_key(arena, key);
        if (key.ptr == NULL) return false;
      } else {
        if (!auth_opt_str(row, "localId", &key)) continue;
        if (key.ptr == NULL) key = femu_slice_from_cstr("");
      }
      keys[used++] = (auth_batch_key_t){key, i, 0U};
    }
  }
  if (used < 2U) return true;
  qsort(keys, used, sizeof(*keys), auth_batch_key_cmp);
  const auth_batch_key_t *found = auth_batch_first_repeat(keys, used);
  if (found == NULL) return true;
  femu_sbuf_t text;
  femu_sbuf_init(&text, arena, 128U);
  if (kind == FEMU_BATCH_PROVIDER) {
    (void)femu_sbuf_puts(&text, "DUPLICATE_RAW_ID : Provider id(");
    (void)femu_sbuf_put(&text, found->key.ptr, found->split);
    (void)femu_sbuf_puts(&text, "), Raw id(");
    (void)femu_sbuf_put(&text, found->key.ptr + found->split + 1U, found->key.len - found->split - 1U);
    (void)femu_sbuf_put_byte(&text, ')');
  } else {
    femu_slice_t spelling = kind == FEMU_BATCH_EMAIL
        ? auth_json_str_member(&rows->u.array_val.items[found->index], "email") : found->key;
    (void)femu_sbuf_puts(&text, kind == FEMU_BATCH_EMAIL ? "DUPLICATE_EMAIL : " : "DUPLICATE_LOCAL_ID : ");
    (void)femu_sbuf_put(&text, spelling.ptr, spelling.len);
  }
  return femu_sbuf_finish_arena(&text, message);
}

static void auth_put_row_error(femu_sbuf_t *errors, size_t index, femu_slice_t local_id, const char *message) {
  char head[48];
  int n = snprintf(head, sizeof(head), "%s{\"index\":%zu", errors->len > 0U ? "," : "", index);
  (void)femu_sbuf_put(errors, head, (size_t)n);
  if (local_id.ptr != NULL) {
    (void)femu_sbuf_puts(errors, ",\"localId\":");
    (void)femu_sbuf_put_json_str(errors, local_id);
  }
  (void)femu_sbuf_puts(errors, ",\"message\":");
  (void)femu_sbuf_put_json_str(errors, femu_slice_from_cstr(message));
  (void)femu_sbuf_put_byte(errors, '}');
}

/* The federated identities of an imported row; `password` and `phone` entries are derived, not stored. */
static const char *auth_batch_provider_display(const femu_json_val_t *item, auth_idp_info_t *dst) {
  if (!auth_opt_str(item, "displayName", &dst->display_name)) return "INVALID_ARGUMENT : displayName must be a string";
  if (!auth_opt_str(item, "photoUrl", &dst->photo_url)) return "INVALID_ARGUMENT : photoUrl must be a string";
  dst->display_name_empty = dst->display_name.ptr != NULL && dst->display_name.len == 0U;
  dst->photo_url_empty = dst->photo_url.ptr != NULL && dst->photo_url.len == 0U;
  return NULL;
}

static const char *auth_batch_row_providers(const femu_json_val_t *row, auth_user_rec_t *rec) {
  const femu_json_val_t *items = femu_json_object_get(row, femu_slice_from_cstr("providerUserInfo"));
  if (items == NULL || items->kind != FEMU_JSON_ARRAY) return NULL;
  for (size_t i = 0U; i < items->u.array_val.count; i++) {
    const femu_json_val_t *item = &items->u.array_val.items[i];
    femu_slice_t provider_id, raw_id, email;
    if (!auth_opt_str(item, "providerId", &provider_id)) return "INVALID_ARGUMENT : providerId must be a string";
    bool derived = femu_slice_eq(provider_id, femu_slice_from_cstr("password")) ||
                   femu_slice_eq(provider_id, femu_slice_from_cstr("phone"));
    bool raw_text = auth_opt_str(item, "rawId", &raw_id);
    bool email_text = auth_opt_str(item, "email", &email);
    uint32_t issue = femu_auth_batch_provider_issue(derived, raw_text, provider_id.len > 0U && raw_id.len > 0U, email_text);
    if (issue == 1U) continue;
    if (issue == 2U) return "INVALID_ARGUMENT : rawId must be a string";
    if (issue == 3U) return "federatedId or (providerId & rawId) is required";
    if (issue == 4U) return "INVALID_ARGUMENT : email must be a string";
    if (rec->provider_count == FEMU_AUTH_MAX_PROVIDERS) return "PROVIDER_LIMIT_EXCEEDED";
    auth_idp_info_t *dst = &rec->providers[rec->provider_count++];
    dst->provider_id = provider_id;
    dst->raw_id = raw_id;
    dst->email = email;
    const char *error = auth_batch_provider_display(item, dst);
    if (error != NULL) return error;
  }
  return NULL;
}

/* One stored factor: `{"mfaEnrollmentId","displayName"?,"enrolledAt","phoneInfo"}`. */
static void auth_put_stored_phone_factor(femu_sbuf_t *b,
                                         femu_slice_t enrollment_id,
                                         femu_slice_t display_name,
                                         femu_i128_t enrolled_at,
                                         bool proto_time,
                                         femu_slice_t phone) {
  /* Production writes the time as a protobuf Timestamp (`mfa_info` 13799-13806). */
  char when[FEMU_RFC3339_MAX_BYTES];
  size_t when_len = 0U;
  if (femu_format_rfc3339(enrolled_at, proto_time, when, &when_len) != FEMU_CLOCK_OK) when_len = 0U;
  (void)femu_sbuf_puts(b, "{\"mfaEnrollmentId\":");
  (void)femu_sbuf_put_json_str(b, enrollment_id);
  if (display_name.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(b, display_name);
  }
  (void)femu_sbuf_puts(b, ",\"enrolledAt\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_bytes((const uint8_t *)when, when_len));
  if (when_len == 0U) {
    femu_timestamp_t ts = femu_services_i128_to_ts(enrolled_at);
    if (femu_auth_factor_edge(ts.seconds) != 0U) {
      char parts[96];
      (void)snprintf(parts, sizeof(parts), ",\"utcSeconds\":%" PRId64 ",\"utcNanos\":%u", ts.seconds, (unsigned)ts.nanos);
      (void)femu_sbuf_puts(b, parts);
    }
  }
  (void)femu_sbuf_puts(b, ",\"phoneInfo\":");
  (void)femu_sbuf_put_json_str(b, phone);
  (void)femu_sbuf_put_byte(b, '}');
}

/* One stored TOTP factor: `{"mfaEnrollmentId","displayName"?,"enrolledAt","totpSecret","lastStep"?}`. The secret
 * is base32; it is written nowhere else but the account's record. */
static void auth_put_stored_totp_factor(femu_sbuf_t *b,
                                        femu_slice_t enrollment_id,
                                        femu_slice_t display_name,
                                        femu_slice_t enrolled_at,
                                        femu_slice_t secret,
                                        const uint64_t *last_step) {
  (void)femu_sbuf_puts(b, "{\"mfaEnrollmentId\":");
  (void)femu_sbuf_put_json_str(b, enrollment_id);
  if (display_name.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(b, display_name);
  }
  (void)femu_sbuf_puts(b, ",\"enrolledAt\":");
  (void)femu_sbuf_put_json_str(b, enrolled_at);
  (void)femu_sbuf_puts(b, ",\"totpSecret\":");
  (void)femu_sbuf_put_json_str(b, secret);
  if (last_step != NULL) {
    char n[48];
    int len = snprintf(n, sizeof(n), ",\"lastStep\":%" PRIu64, *last_step);
    (void)femu_sbuf_put(b, n, (size_t)len);
  }
  (void)femu_sbuf_put_byte(b, '}');
}

/* The reference accepts ASCII lowercase and stops decoding at the first padding character. Use the existing
 * base32 codec for the alphabet and decode, then store the normalized text privately in the account. */
static const char *auth_import_totp_secret(femu_slice_t secret, femu_arena_t *arena, femu_slice_t *out) {
  size_t len = 0U;
  while (len < secret.len && secret.ptr[len] != '=') len++;
  if (len == 0U) {
    *out = femu_slice_from_cstr("");
    return NULL;
  }
  uint8_t *normalized = (uint8_t *)femu_arena_alloc_aligned(arena, len, 1U);
  if (normalized == NULL) return "";
  for (size_t i = 0U; i < len; i++) {
    uint8_t c = secret.ptr[i];
    normalized[i] = c >= 'a' && c <= 'z' ? (uint8_t)(c - 'a' + 'A') : c;
  }
  *out = femu_slice_from_bytes(normalized, len);
  size_t bytes = len / 8U * 5U + len % 8U * 5U / 8U;
  uint8_t *decoded = bytes == 0U ? NULL : (uint8_t *)femu_arena_alloc_aligned(arena, bytes, 1U);
  if (bytes > 0U && decoded == NULL) return "";
  size_t decoded_len;
  if (!femu_base32_decode(*out, decoded, bytes, &decoded_len)) return "totpInfo.sharedSecretKey is not base32";
  return NULL;
}

static const char *auth_batch_factor_fields(const femu_json_val_t *item, femu_slice_t *enrollment_id,
                                            femu_slice_t *name, femu_slice_t *enrolled_text, femu_slice_t *phone) {
  static const char *const errors[] = {
      NULL,
      "INVALID_ARGUMENT : mfaEnrollmentId must be a string",
      "INVALID_ARGUMENT : displayName must be a string",
      "INVALID_ARGUMENT : enrolledAt must be a string",
      "INVALID_ARGUMENT : phoneInfo must be a string",
  };
  bool id_ok = auth_opt_str(item, "mfaEnrollmentId", enrollment_id);
  bool name_ok = auth_opt_str(item, "displayName", name);
  bool time_ok = auth_opt_str(item, "enrolledAt", enrolled_text);
  bool phone_ok = auth_opt_str(item, "phoneInfo", phone);
  return errors[femu_auth_mfa_import_error(id_ok, name_ok, time_ok, phone_ok)];
}

/* Imported factors require verified email. The emulator also accepts the Rust artifact's private TOTP shape.
 * Missing IDs and times default to the input position and import instant, or strict's UUID and milliseconds. */
static const char *auth_batch_row_factors(const femu_services_t *svc,
                                          const femu_json_val_t *row,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          uint64_t *next_enrollment_seq,
                                          auth_user_rec_t *rec) {
  const femu_json_val_t *items = femu_json_object_get(row, femu_slice_from_cstr("mfaInfo"));
  if (items == NULL || items->kind != FEMU_JSON_ARRAY || items->u.array_val.count == 0U) return NULL;
  if (rec->email.len == 0U) return "Second factor account requires email to be presented.";
  if (!rec->email_verified) return "Second factor account requires email to be verified.";
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_put_byte(&b, '[');
  bool production = auth_mfa_production(svc);
  for (size_t i = 0U; i < items->u.array_val.count; i++) {
    const femu_json_val_t *item = &items->u.array_val.items[i];
    const femu_json_val_t *totp = femu_json_object_get(item, femu_slice_from_cstr("totpInfo"));
    if (production && totp != NULL && totp->kind != FEMU_JSON_NULL) {
      femu_sbuf_free(&b);
      return "Importing TOTP MFA is not supported.";
    }
    uint64_t enrollment_seq = production ? (*next_enrollment_seq)++ : 0U;
    femu_slice_t enrollment_id, name, enrolled_text, phone;
    const char *field_error = auth_batch_factor_fields(item, &enrollment_id, &name, &enrolled_text, &phone);
    if (field_error != NULL) {
      femu_sbuf_free(&b);
      return field_error;
    }
    femu_i128_t enrolled_at = auth_factor_time(svc, now, true);
    if (phone.ptr != NULL && (!auth_phone_is_e164(phone) || auth_has_control_character(enrollment_id))) {
      femu_sbuf_free(&b);
      return "Phone number format is invalid";
    }
    if (enrollment_id.len == 0U && production) {
      enrollment_id = auth_new_enrollment_id(svc, enrollment_seq, arena);
      if (enrollment_id.ptr == NULL) {
        femu_sbuf_free(&b);
        return "";
      }
    } else if (enrollment_id.len == 0U) {
      char suffix[32];
      int n = snprintf(suffix, sizeof(suffix), "-mfa-%zu", i);
      femu_sbuf_t id;
      femu_sbuf_init(&id, arena, rec->uid.len + sizeof(suffix));
      (void)femu_sbuf_put(&id, rec->uid.ptr, rec->uid.len);
      if (n < 0 || (size_t)n >= sizeof(suffix) || !femu_sbuf_put(&id, (const uint8_t *)suffix, (size_t)n) ||
          !femu_sbuf_finish_arena(&id, &enrollment_id)) {
        femu_sbuf_free(&id);
        femu_sbuf_free(&b);
        return "";
      }
    }
    if (enrolled_text.ptr != NULL && femu_parse_rfc3339(enrolled_text, &enrolled_at, NULL) != FEMU_CLOCK_OK) {
      enrolled_at = auth_factor_time(svc, now, true);
    }
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    if (phone.ptr != NULL) {
      auth_put_stored_phone_factor(&b, enrollment_id, name, enrolled_at, production, phone);
    } else {
      femu_slice_t secret = auth_json_str_member(totp, "sharedSecretKey");
      const char *refusal = secret.ptr == NULL ? "Second factor not supported." : auth_import_totp_secret(secret, arena, &secret);
      if (refusal != NULL) {
        femu_sbuf_free(&b);
        return refusal;
      }
      char when[FEMU_RFC3339_MAX_BYTES];
      size_t when_len = 0U;
      if (femu_format_rfc3339(enrolled_at, false, when, &when_len) != FEMU_CLOCK_OK) when_len = 0U;
      auth_put_stored_totp_factor(&b, enrollment_id, name,
                                  femu_slice_from_bytes((const uint8_t *)when, when_len), secret, NULL);
    }
  }
  (void)femu_sbuf_put_byte(&b, ']');
  return femu_sbuf_finish_arena(&b, &rec->mfa_factors_json) ? NULL : "";
}

/* `validate_imported_password`: production stores a raw password below the minimum length; the maximum and the
 * control-character refusal are local bounds. */
static const char *auth_imported_password_refusal(femu_slice_t pw) {
  if (auth_utf16_units(pw) > 4096U) return "PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Password cannot be longer than 4096 characters";
  if (auth_has_control_character(pw)) return "WEAK_PASSWORD : Password should be at least 6 characters";
  return NULL;
}

static const char *auth_batch_import_bytes(femu_slice_t text, bool strict, const char *error, femu_arena_t *arena,
                                            const femu_pwhash_spec_t **spec, femu_slice_t *bytes) {
  uint32_t mode = femu_auth_batch_byte_mode(strict, femu_pwhash_base64_valid(text));
  if (mode == 2U) return error;
  if (mode == 1U) {
    *spec = NULL;
    *bytes = text;
    return NULL;
  }
  return femu_pwhash_base64_decode(text, arena, bytes) ? NULL : "";
}

/* The password credential of an imported row (`batch_row_password`, `batch_row_imported_hash`), or the
 * row's refusal ("" when out of memory). A `rawPassword`, or a hash in the emulator's reversible `fakeHash` form,
 * is stored as this emulator's own digest; any other hash is kept with the request's spec (`spec`, NULL when the
 * request names no algorithm: such a hash is a credential no password matches) and checked at sign-in. An empty
 * hash is no credential. Production stamps an imported password, raw or hashed, with the import time. */
static const char *auth_batch_row_password(const femu_services_t *svc,
                                           const femu_json_val_t *row,
                                           const femu_pwhash_spec_t *spec,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           auth_user_rec_t *rec) {
  femu_slice_t raw, hash_text, salt_text;
  femu_slice_t plain = femu_slice_from_bytes(NULL, 0U);
  const bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  /* Members are read as the reference reads them: the hash only without a raw password, the salt only with a raw
   * password or a hash to import. */
  if (!auth_opt_str(row, "rawPassword", &raw)) return "INVALID_ARGUMENT : rawPassword must be a string";
  if (raw.ptr == NULL && !auth_opt_str(row, "passwordHash", &hash_text)) return "INVALID_ARGUMENT : passwordHash must be a string";
  static const char kFake[] = "fakeHash:salt=";
  static const char kFakePassword[] = ":password=";
  if (raw.ptr != NULL) {
    const char *refusal = auth_imported_password_refusal(raw);
    if (refusal != NULL) return refusal;
    if (!auth_opt_str(row, "salt", &salt_text)) return "INVALID_ARGUMENT : salt must be a string";
    plain = raw;
  } else if (hash_text.ptr == NULL) {
    return NULL;
  } else if (auth_batch_has_prefix(hash_text, femu_slice_from_cstr(kFake))) {
    size_t at = sizeof(kFake) - 1U;
    size_t mark = sizeof(kFakePassword) - 1U;
    while (at + mark <= hash_text.len && memcmp(hash_text.ptr + at, kFakePassword, mark) != 0) at++;
    if (at + mark <= hash_text.len) {
      plain = femu_slice_from_bytes(hash_text.ptr + at + mark, hash_text.len - at - mark);
      if (plain.ptr == NULL) plain = femu_slice_from_cstr("");
      const char *refusal = auth_registration_password_refusal(plain);
      if (refusal != NULL) return refusal;
    }
  }
  if (plain.ptr != NULL) {
    char *hex = (char *)femu_arena_alloc(arena, 65U);
    if (hex == NULL) return "";
    auth_hash_password_hex(svc, plain, hex);
    rec->password_hash = femu_slice_from_bytes((const uint8_t *)hex, 64U);
  } else {
    femu_slice_t hash, salt = femu_slice_from_cstr("");
    const char *refusal = auth_batch_import_bytes(hash_text, strict, "INVALID_PASSWORD_HASH", arena, &spec, &hash);
    if (refusal != NULL) return refusal;
    if (hash.len == 0U) return NULL;
    if (!auth_opt_str(row, "salt", &salt_text)) return "INVALID_ARGUMENT : salt must be a string";
    if (salt_text.ptr != NULL) {
      refusal = auth_batch_import_bytes(salt_text, strict, "INVALID_SALT", arena, &spec, &salt);
      if (refusal != NULL) return refusal;
    }
    if (!auth_imported_hash_encode(spec, hash, salt, arena, &rec->password_hash)) return "";
  }
  rec->has_password_updated_at = true;
  rec->password_updated_at_ms = auth_instant_millis(now);
  return NULL;
}

/* The parsed factors already have their default enrollment IDs. */
static bool auth_import_duplicate_factor_ids(const femu_slice_t *ids, size_t count) {
  for (size_t j = 0U; j < count; j++) {
    for (size_t k = 0U; k < j; k++) {
      if (femu_slice_eq(ids[j], ids[k])) return true;
    }
  }
  return false;
}

/* Only called on parsed factors within the account limit, after applying ID defaults. */
static const char *auth_batch_stored_factor_refusal(const femu_json_val_t *items, size_t count) {
  static const char *const errors[] = {
      NULL,
      "an imported second factor has an empty enrollment id, or two share one",
      "an imported second factor has a display name with a control character",
  };
  femu_slice_t ids[FEMU_AUTH_MAX_FACTORS_PER_USER];
  bool control_name = false;
  for (size_t i = 0U; i < count; i++) {
    ids[i] = auth_json_str_member(&items[i], "mfaEnrollmentId");
    control_name = control_name || auth_has_control_character(auth_json_str_member(&items[i], "displayName"));
  }
  return errors[femu_auth_mfa_batch_error(auth_import_duplicate_factor_ids(ids, count), control_name)];
}

/* Decode row fields in adapter order. The store checks control characters after the emulator's conflicts. */
static const char *auth_read_import_profile(const femu_json_val_t *row, auth_user_rec_t *rec,
                                            femu_slice_t *claims_text) {
  if (!auth_opt_str(row, "localId", &rec->uid)) return "INVALID_ARGUMENT : localId must be a string";
  if (rec->uid.len == 0U) return "localId is missing";
  if (!auth_opt_str(row, "email", &rec->email)) return "INVALID_ARGUMENT : email must be a string";
  if (rec->email.ptr != NULL &&
      memchr(rec->email.ptr, '@', rec->email.len) == NULL) return "email is invalid";
  if (rec->email.ptr == NULL) rec->email = femu_slice_from_cstr("");
  if (!auth_opt_str(row, "phoneNumber", &rec->phone_number)) return "INVALID_ARGUMENT : phoneNumber must be a string";
  if (rec->phone_number.ptr != NULL && !auth_phone_is_e164(rec->phone_number)) return "phone number format is invalid";
  if (!auth_opt_str(row, "customAttributes", claims_text)) return "INVALID_ARGUMENT : customAttributes must be a string";
  return NULL;
}

static const char *auth_read_import_display(const femu_json_val_t *row, auth_user_rec_t *rec) {
  if (!auth_opt_str(row, "displayName", &rec->display_name)) return "INVALID_ARGUMENT : displayName must be a string";
  if (!auth_opt_str(row, "photoUrl", &rec->photo_url)) return "INVALID_ARGUMENT : photoUrl must be a string";
  if (!auth_opt_bool(row, "disabled", false, &rec->disabled)) return "INVALID_ARGUMENT : disabled must be a boolean";
  rec->display_name_empty = rec->display_name.ptr != NULL && rec->display_name.len == 0U;
  rec->photo_url_empty = rec->photo_url.ptr != NULL && rec->photo_url.len == 0U;
  return NULL;
}

static const char *auth_stored_import_profile(const auth_user_rec_t *rec) {
  static const char *const errors[] = {NULL, "invalid local id", "invalid email"};
  bool invalid_uid = auth_utf16_units(rec->uid) > FEMU_AUTH_MAX_LOCAL_ID_UTF16_UNITS || auth_has_control_character(rec->uid);
  bool invalid_email = rec->email.len > 0U && !auth_email_storable(rec->email);
  bool invalid_text = auth_has_control_character(rec->display_name) || auth_has_control_character(rec->photo_url);
  return errors[femu_auth_batch_profile_issue(invalid_uid, invalid_email, invalid_text)];
}

static const char *auth_batch_shape_refusal(bool provider, femu_json_kind_t kind,
                                            const femu_json_val_t *items, size_t count) {
  static const char *const errors[] = {
      NULL,
      "INVALID_ARGUMENT : mfaInfo must be an array",
      "INVALID_ARGUMENT : mfaInfo entries must be objects",
      "INVALID_ARGUMENT : providerUserInfo must be an array",
      "INVALID_ARGUMENT : providerUserInfo entries must be objects",
  };
  if (kind == FEMU_JSON_NULL) return NULL;
  bool objects = true;
  for (size_t i = 0U; i < count; i++) {
    if (items[i].kind != FEMU_JSON_OBJECT) {
      objects = false;
      break;
    }
  }
  return errors[femu_auth_batch_shape_error(provider, kind == FEMU_JSON_ARRAY, objects)];
}

static const char *auth_batch_array_refusal(const femu_json_val_t *field, bool provider) {
  if (field == NULL) return NULL;
  if (field->kind != FEMU_JSON_ARRAY) return auth_batch_shape_refusal(provider, field->kind, NULL, 0U);
  return auth_batch_shape_refusal(provider, FEMU_JSON_ARRAY, field->u.array_val.items, field->u.array_val.count);
}

/* One imported row as an account, or the row refusal (an empty message means allocation failure). */
static const char *auth_batch_row_user(const femu_services_t *svc,
                                       const femu_json_val_t *row,
                                       const femu_pwhash_spec_t *spec,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint64_t *next_enrollment_seq,
                                       auth_user_rec_t *rec) {
  memset(rec, 0, sizeof(*rec));
  if (row->kind != FEMU_JSON_OBJECT) return "localId is missing";
  const char *shape = auth_batch_array_refusal(femu_json_object_get(row, femu_slice_from_cstr("mfaInfo")), false);
  if (shape != NULL) return shape;
  shape = auth_batch_array_refusal(femu_json_object_get(row, femu_slice_from_cstr("providerUserInfo")), true);
  if (shape != NULL) return shape;
  femu_slice_t claims_text;
  const char *profile_refusal = auth_read_import_profile(row, rec, &claims_text);
  if (profile_refusal != NULL) return profile_refusal;
  const char *claims_refusal = auth_account_claims(claims_text, arena, true, rec);
  if (claims_refusal != NULL) return claims_refusal;
  const char *refusal = auth_batch_row_providers(row, rec);
  if (refusal != NULL) return refusal;
  if (!auth_opt_bool(row, "emailVerified", false, &rec->email_verified)) return "INVALID_ARGUMENT : emailVerified must be a boolean";
  refusal = auth_batch_row_factors(svc, row, now, arena, next_enrollment_seq, rec);
  if (refusal != NULL) return refusal;
  refusal = auth_batch_row_password(svc, row, spec, now, arena, rec);
  if (refusal != NULL) return refusal;
  refusal = auth_read_import_display(row, rec);
  if (refusal != NULL) return refusal;
  auth_mark_created(rec, now);
  auth_decode_last_refresh_at(auth_json_str_member(row, "lastRefreshAt"), rec);
  /* The row's own times (`millis_field`); `validSince` stays the import's second. The batch route still limits times to 18 digits. */
  bool present = false;
  int64_t millis = 0;
  const int64_t limit = 1000000000000000000LL;
  if (auth_batch_millis(row, "createdAt", &present, &millis) && present && millis > -limit && millis < limit) {
    rec->created_at_ms = millis;
  }
  if (auth_batch_millis(row, "lastLoginAt", &present, &millis) && present && millis > -limit && millis < limit) {
    rec->has_last_login_at = true;
    rec->last_login_at_ms = millis;
  }
  return NULL;
}

static bool auth_artifact_fields_known(const femu_json_val_t *object, const char *const *keys, size_t count) {
  if (object->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0U; i < object->u.object_val.count; i++) {
    femu_slice_t key = object->u.object_val.members[i].key;
    size_t j = 0U;
    while (j < count && !femu_slice_eq(key, femu_slice_from_cstr(keys[j]))) j++;
    if (j == count) return false;
  }
  return true;
}

static bool auth_artifact_optional_text(const femu_json_val_t *object, const char *key, femu_slice_t *out) {
  const femu_json_val_t *value = femu_json_object_get(object, femu_slice_from_cstr(key));
  *out = auth_json_str_member(object, key);
  return value == NULL || out->ptr != NULL;
}

/* File input ignores Base32 padding anywhere and re-encodes the decoded bytes in canonical form. */
static bool auth_artifact_totp_key(femu_slice_t in, femu_arena_t *arena, femu_slice_t *out) {
  uint8_t encoded[103];
  size_t len = 0U;
  for (size_t i = 0U; i < in.len; i++) {
    uint8_t ch = in.ptr[i];
    if (ch == (uint8_t)'=') continue;
    if (len == sizeof(encoded)) return false;
    encoded[len++] = ch >= (uint8_t)'a' && ch <= (uint8_t)'z' ? (uint8_t)(ch - 'a' + 'A') : ch;
  }
  uint8_t bytes[64];
  size_t byte_count;
  return femu_base32_decode(femu_slice_from_bytes(encoded, len), bytes, sizeof(bytes), &byte_count) &&
         byte_count >= 16U && femu_base32_encode(femu_slice_from_bytes(bytes, byte_count), arena, out) == FEMU_CRYPTO_OK;
}

static const char *auth_artifact_read_factor(const femu_json_val_t *factor, const auth_user_rec_t *rec,
                                             bool production, size_t index, femu_sbuf_t *buffer, femu_arena_t *arena,
                                             femu_slice_t *id) {
  const char *invalid = "invalid Auth MFA artifact";
  static const char *const keys[] = {"mfaEnrollmentId", "displayName", "phoneInfo", "unobfuscatedPhoneInfo",
                                     "enrolledAt", "totpInfo"};
  femu_slice_t name, phone, clear_phone, time;
  if (!auth_artifact_fields_known(factor, keys, sizeof(keys) / sizeof(keys[0])) ||
      !auth_artifact_optional_text(factor, "mfaEnrollmentId", id) ||
      !auth_artifact_optional_text(factor, "displayName", &name) ||
      !auth_artifact_optional_text(factor, "phoneInfo", &phone) ||
      !auth_artifact_optional_text(factor, "unobfuscatedPhoneInfo", &clear_phone) ||
      !auth_artifact_optional_text(factor, "enrolledAt", &time)) return invalid;
  if (auth_has_control_character(*id) || auth_has_control_character(name) ||
      auth_has_control_character(phone) || auth_has_control_character(clear_phone)) return invalid;
  if (id->len == 0U) {
    char suffix[32];
    int n = snprintf(suffix, sizeof(suffix), "-factor-%zu", index);
    if (n <= 0 || (size_t)n >= sizeof(suffix)) return invalid;
    femu_sbuf_t generated;
    femu_sbuf_init(&generated, arena, 128U);
    (void)femu_sbuf_put(&generated, rec->uid.ptr, rec->uid.len);
    (void)femu_sbuf_put(&generated, (const uint8_t *)suffix, (size_t)n);
    if (!femu_sbuf_finish_arena(&generated, id)) return invalid;
  }
  int64_t millis = rec->created_at_ms % 1000LL;
  if (millis < 0LL) millis += 1000LL;
  femu_i128_t when = femu_i128_from_sec_nanos(auth_millis_whole_second(rec->created_at_ms), (uint32_t)millis * 1000000U);
  bool valid_time = time.ptr == NULL || femu_parse_rfc3339(time, &when, NULL) == FEMU_CLOCK_OK;
  const femu_json_val_t *totp = femu_json_object_get(factor, femu_slice_from_cstr("totpInfo"));
  femu_slice_t secret = {0};
  if (totp != NULL) {
    static const char *const totp_fields[] = {"sharedSecretKey"};
    if (!auth_artifact_fields_known(totp, totp_fields, 1U) ||
        !auth_artifact_optional_text(totp, "sharedSecretKey", &secret)) return invalid;
  }
  if (clear_phone.ptr != NULL) phone = clear_phone;
  uint32_t diagnostic = femu_auth_artifact_diagnostic(valid_time, phone.ptr != NULL, secret.ptr != NULL);
  if (diagnostic != 0U) {
    femu_sbuf_t message;
    femu_sbuf_init(&message, arena, 128U);
    (void)femu_sbuf_puts(&message, "account ");
    (void)femu_sbuf_put(&message, rec->uid.ptr, rec->uid.len);
    (void)femu_sbuf_puts(&message, diagnostic == 1U ? ": invalid mfaInfo.enrolledAt"
                                                   : ": a second factor is neither a phone nor a TOTP factor");
    femu_slice_t text;
    if (!femu_sbuf_finish_arena(&message, &text)) return "out of memory";
    return (const char *)text.ptr;
  }
  if (secret.ptr == NULL) {
    auth_put_stored_phone_factor(buffer, *id, name, when, production, phone);
  } else {
    char when_text[FEMU_RFC3339_MAX_BYTES];
    size_t len;
    if (!auth_artifact_totp_key(secret, arena, &secret) ||
        femu_format_rfc3339(when, production, when_text, &len) != FEMU_CLOCK_OK) return invalid;
    auth_put_stored_totp_factor(buffer, *id, name, femu_slice_from_bytes((const uint8_t *)when_text, len), secret, NULL);
  }
  return NULL;
}

static const char *auth_artifact_read_factors(const femu_json_val_t *row, auth_user_rec_t *rec,
                                              bool production, femu_arena_t *arena) {
  const char *invalid = "invalid Auth MFA artifact";
  const femu_json_val_t *items = femu_json_object_get(row, femu_slice_from_cstr("mfaInfo"));
  if (items == NULL) return NULL;
  if (items->kind != FEMU_JSON_ARRAY || items->u.array_val.count > FEMU_AUTH_MAX_FACTORS_PER_USER) return invalid;
  size_t count = items->u.array_val.count;
  if (count == 0U) return NULL;
  femu_slice_t ids[FEMU_AUTH_MAX_FACTORS_PER_USER];
  femu_sbuf_t buffer;
  femu_sbuf_init(&buffer, arena, 256U);
  (void)femu_sbuf_put_byte(&buffer, '[');
  for (size_t i = 0U; i < count; i++) {
    if (i > 0U) (void)femu_sbuf_put_byte(&buffer, ',');
    const char *refusal = auth_artifact_read_factor(&items->u.array_val.items[i], rec, production, i, &buffer, arena, &ids[i]);
    if (refusal != NULL) {
      femu_sbuf_free(&buffer);
      return refusal;
    }
  }
  if (auth_import_duplicate_factor_ids(ids, count)) {
    femu_sbuf_free(&buffer);
    return invalid;
  }
  (void)femu_sbuf_put_byte(&buffer, ']');
  return femu_sbuf_finish_arena(&buffer, &rec->mfa_factors_json) ? NULL : invalid;
}

static const char *auth_artifact_read_activity(const femu_json_val_t *row, auth_user_rec_t *rec) {
  femu_slice_t login, refresh;
  if (!auth_artifact_optional_text(row, "lastLoginAt", &login) ||
      (login.ptr != NULL && !auth_parse_file_time(login, &rec->last_login_at_ms))) return "invalid lastLoginAt";
  if (!auth_artifact_optional_text(row, "lastRefreshAt", &refresh) ||
      (refresh.ptr != NULL && !auth_decode_last_refresh_at(refresh, rec))) return "invalid lastRefreshAt";
  rec->has_last_login_at = login.ptr != NULL;
  return NULL;
}

/* Phone and password entries are derived from account fields. Keep linked profiles in file order. */
static bool auth_artifact_providers(const femu_json_val_t *row, auth_user_rec_t *rec) {
  const femu_json_val_t *providers = femu_json_object_get(row, femu_slice_from_cstr("providerUserInfo"));
  if (providers == NULL) return true;
  if (providers->kind != FEMU_JSON_ARRAY) return false;
  static const char *const fields[] = {"providerId", "rawId", "federatedId", "email", "displayName", "photoUrl", "phoneNumber", "screenName"};
  for (size_t i = 0U; i < providers->u.array_val.count; i++) {
    const femu_json_val_t *provider = &providers->u.array_val.items[i];
    if (!auth_artifact_fields_known(provider, fields, sizeof(fields) / sizeof(fields[0]))) return false;
    for (size_t j = 0U; j < provider->u.object_val.count; j++) {
      const femu_json_val_t *v = provider->u.object_val.members[j].value;
      if (v->kind != FEMU_JSON_STRING || auth_has_control_character(v->u.str_val)) return false;
    }
    femu_slice_t id = auth_json_str_member(provider, "providerId");
    bool derived = femu_slice_eq(id, femu_slice_from_cstr("phone")) || femu_slice_eq(id, femu_slice_from_cstr("password"));
    bool supported = id.ptr != NULL && !femu_slice_eq(id, femu_slice_from_cstr("emailLink"));
    uint32_t action = femu_auth_artifact_provider(supported, derived, rec->provider_count, FEMU_AUTH_MAX_PROVIDERS);
    if (action == 0U) return false;
    if (action == 1U) continue;
    auth_idp_info_t *dst = &rec->providers[rec->provider_count++];
    dst->provider_id = id;
    dst->raw_id = auth_json_str_member(provider, "rawId");
    dst->email = auth_json_str_member(provider, "email");
    auth_read_provider_display(dst, provider);
  }
  return true;
}

/* Decode each row before publishing any of an ordinary artifact's accounts. */
static const char *auth_read_artifact_row(const femu_json_val_t *row, femu_arena_t *arena, bool production,
                                          auth_user_rec_t *rec) {
  const char *invalid = "invalid ordinary Auth account artifact";
  if (row->kind != FEMU_JSON_OBJECT) return invalid;
  static const char *const keys[] = {
      "localId", "email", "emailVerified", "displayName", "photoUrl", "disabled", "createdAt", "validSince", "mfaInfo",
      "lastLoginAt", "lastRefreshAt", "phoneNumber", "providerUserInfo", "customAttributes",
  };
  if (!auth_artifact_fields_known(row, keys, sizeof(keys) / sizeof(keys[0]))) return "unsupported Auth account fields";
  /* The HTTP import helpers accept null as missing. The file codec requires a value of the declared type. */
  for (size_t i = 0U; i < row->u.object_val.count; i++) {
    if (row->u.object_val.members[i].value->kind == FEMU_JSON_NULL) return invalid;
  }
  memset(rec, 0, sizeof(*rec));
  femu_slice_t attributes, phone, created, since;
  if (!auth_artifact_optional_text(row, "phoneNumber", &phone) ||
      auth_read_import_profile(row, rec, &attributes) != NULL || !auth_artifact_providers(row, rec) ||
      !auth_opt_bool(row, "emailVerified", false, &rec->email_verified) ||
      auth_read_import_display(row, rec) != NULL || auth_stored_import_profile(rec) != NULL ||
      rec->display_name.len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES || rec->photo_url.len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES ||
      !auth_artifact_optional_text(row, "createdAt", &created) ||
      !auth_artifact_optional_text(row, "validSince", &since) ||
      (created.ptr != NULL && !auth_parse_file_time(created, &rec->created_at_ms)) ||
      (since.ptr != NULL && !auth_parse_file_time(since, &rec->valid_since_sec))) {
    return invalid;
  }
  uint32_t action = femu_auth_attributes_input(attributes.len, FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES);
  if (action == 2U) return invalid;
  if (action == 1U) {
    femu_json_val_t *claims = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(*claims));
    if (claims == NULL) return "out of memory";
    /* Rust accepts syntactically valid exponents outside the finite binary64 range. */
    femu_json_parse_opts_t options = {FEMU_JSON_DEFAULT_MAX_DEPTH, true};
    femu_json_err_t err = femu_json_parse_ex(attributes, arena, options, claims, NULL);
    if (err == FEMU_JSON_ERR_OOM) return "out of memory";
    if (err != FEMU_JSON_OK || claims->kind != FEMU_JSON_OBJECT) return invalid;
    for (size_t i = 0U; i < claims->u.object_val.count; i++) {
      femu_slice_t name = claims->u.object_val.members[i].key;
      if (!femu_auth_attributes_name(name.len, auth_custom_claim_name_reserved(name))) return invalid;
    }
    rec->custom_claims = claims;
    rec->custom_attributes_text = attributes;
  }
  rec->valid_since_sec = femu_auth_artifact_since(since.ptr != NULL, rec->valid_since_sec, rec->created_at_ms);
  const char *factor_refusal = auth_artifact_read_factors(row, rec, production, arena);
  if (factor_refusal != NULL) return factor_refusal;
  const char *activity_refusal = auth_artifact_read_activity(row, rec);
  if (activity_refusal != NULL) return activity_refusal;
  rec->has_created_at = true;
  rec->has_valid_since = true;
  rec->admin_created = true;
  rec->email_verified_recorded = true;
  rec->has_emulator_valid_since = true;
  int64_t floor_sec = auth_millis_whole_second(rec->created_at_ms);
  rec->emulator_valid_since_sec = since.ptr != NULL ? rec->valid_since_sec : floor_sec;
  rec->tokens_revoked = femu_auth_artifact_after_creation(since.ptr != NULL, rec->valid_since_sec, floor_sec,
                                                         rec->created_at_ms % 1000LL != 0LL);
  return NULL;
}

static const char *auth_read_artifact_accounts(femu_slice_t document, femu_arena_t *arena, bool production,
                                               femu_services_t *svc, const femu_i128_t *imported_at) {
  femu_json_val_t parsed;
  const char *invalid = "invalid ordinary Auth account artifact";
  if (femu_json_parse(document, arena, &parsed) != FEMU_JSON_OK) return invalid;
  /* AccountsFile::parse only reads users. The download kind belongs to the canonical export. */
  const bool object = parsed.kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *users = femu_json_object_get(&parsed, femu_slice_from_cstr("users"));
  if (!femu_auth_accounts_shape(object, users != NULL, users != NULL && users->kind == FEMU_JSON_ARRAY)) return invalid;
  if (users == NULL) return NULL;
  femu_cow_btree_t staged;
  if (svc != NULL) femu_btree_fork_view(&svc->auth_store, &staged);
  else femu_btree_init(&staged);
  uint64_t version = svc != NULL ? svc->next_token_version : 1U;
  const char *refusal = NULL;
  for (size_t i = 0U; i < users->u.array_val.count; i++) {
    auth_user_rec_t rec;
    refusal = auth_read_artifact_row(&users->u.array_val.items[i], arena, production, &rec);
    if (refusal != NULL) break;
    if (imported_at != NULL) auth_assign_emulator_valid_since(&rec, *imported_at);
    femu_slice_t key = auth_uid_key(arena, rec.uid);
    femu_slice_t previous;
    if (key.ptr == NULL) { refusal = "out of memory"; break; }
    if (femu_btree_get(&staged, key, &previous)) { refusal = "duplicate Auth account localId"; break; }
    if (version == UINT64_MAX) { refusal = "out of memory"; break; }
    rec.token_version = version++;
    if (rec.email.len > 0U) {
      femu_slice_t email_key = auth_email_key(arena, rec.email);
      if (email_key.ptr == NULL) { refusal = "out of memory"; break; }
      rec.email = auth_stored_email(email_key);
      if (!auth_import_email_owners(&staged, arena, email_key, &rec)) { refusal = "out of memory"; break; }
    }
    if (!auth_staged_put_user(&staged, &rec, arena)) { refusal = "out of memory"; break; }
  }
  if (refusal == NULL && svc != NULL) {
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_token_version = version;
  } else {
    femu_btree_destroy(&staged);
  }
  return refusal;
}

const char *femu_auth_artifact_check_accounts(femu_slice_t document, femu_arena_t *arena) {
  return auth_read_artifact_accounts(document, arena, false, NULL, NULL);
}

const char *femu_auth_artifact_import_accounts(femu_services_t *svc, femu_slice_t document, femu_arena_t *arena) {
  return auth_read_artifact_accounts(document, arena, auth_mfa_production(svc), svc, NULL);
}

const char *femu_auth_artifact_import_accounts_at(femu_services_t *svc, femu_slice_t document,
                                                  femu_arena_t *arena, femu_i128_t imported_at) {
  return auth_read_artifact_accounts(document, arena, auth_mfa_production(svc), svc, &imported_at);
}

typedef struct {
  uint64_t order;
  size_t index;
  femu_slice_t value;
} auth_artifact_item_t;

typedef struct {
  femu_arena_t *arena;
  const char *error;
  auth_artifact_item_t *items;
  size_t count;
  size_t capacity;
} auth_artifact_export_t;

static int auth_artifact_item_cmp(const void *a, const void *b) {
  const auth_artifact_item_t *left = (const auth_artifact_item_t *)a;
  const auth_artifact_item_t *right = (const auth_artifact_item_t *)b;
  if (left->order != right->order) return left->order < right->order ? -1 : 1;
  return left->index < right->index ? -1 : left->index > right->index ? 1 : 0;
}

static bool auth_artifact_export_one(femu_slice_t key, femu_slice_t value, void *opaque) {
  auth_artifact_export_t *export = (auth_artifact_export_t *)opaque;
  if (auth_batch_has_prefix(key, femu_slice_from_cstr("phone/")) || auth_batch_has_prefix(key, femu_slice_from_cstr("phoneown/")) ||
      auth_batch_has_prefix(key, femu_slice_from_cstr("email/")) || auth_batch_has_prefix(key, femu_slice_from_cstr("emailown/")) ||
      auth_batch_has_prefix(key, femu_slice_from_cstr("idp/")) || auth_batch_has_prefix(key, femu_slice_from_cstr("idpown/")) ||
      auth_batch_has_prefix(key, femu_slice_from_cstr("oidc/")) || femu_slice_eq(key, femu_slice_from_cstr("oidcseq")) ||
      auth_batch_has_prefix(key, femu_slice_from_cstr("saml/")) || femu_slice_eq(key, femu_slice_from_cstr("samlseq")) ||
      auth_batch_has_prefix(key, femu_slice_from_cstr("didp/")) || femu_slice_eq(key, femu_slice_from_cstr("didpseq")) ||
      femu_slice_eq(key, femu_slice_from_cstr(kAuthEmailOwnerSeq)) || auth_artifact_is_project_config_key(key)) return true;
  if (!auth_batch_has_prefix(key, femu_slice_from_cstr("uid/"))) {
    export->error = auth_batch_has_prefix(key, femu_slice_from_cstr("cfg/"))
                        ? "unsupported Auth project settings edited during the run" : "unsupported additional Auth state";
    return false;
  }
  femu_json_val_t parsed;
  if (femu_auth_parse_stored_user(value, export->arena, &parsed) != FEMU_JSON_OK || parsed.kind != FEMU_JSON_OBJECT) {
    export->error = "invalid stored Auth account";
    return false;
  }
  auth_user_rec_t rec;
  parse_stored_user(&parsed, &rec);
  if (auth_has_password(&rec) ||
      rec.custom_auth || rec.has_password_updated_at ||
      !rec.has_created_at || !rec.has_valid_since) {
    export->error = "unsupported Auth account fields";
    return false;
  }
  if (export->count == export->capacity) {
    size_t cap = export->capacity == 0U ? 16U : export->capacity * 2U;
    if (cap < export->capacity || cap > SIZE_MAX / sizeof(*export->items)) {
      export->error = "out of memory";
      return false;
    }
    auth_artifact_item_t *items = femu_arena_alloc(export->arena, cap * sizeof(*items));
    if (items == NULL) { export->error = "out of memory"; return false; }
    if (export->count > 0U) memcpy(items, export->items, export->count * sizeof(*items));
    export->items = items;
    export->capacity = cap;
  }
  export->items[export->count] = (auth_artifact_item_t){auth_refresh_epoch(&rec), export->count, value};
  export->count++;
  return true;
}

const char *femu_auth_artifact_export_accounts(const femu_services_t *svc, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t output;
  femu_sbuf_init(&output, arena, 256U);
  (void)femu_sbuf_puts(&output, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[");
  auth_artifact_export_t export = {.arena = arena};
  femu_range_bound_t bound = {FEMU_BOUND_UNBOUNDED, femu_slice_from_cstr("")};
  (void)femu_btree_range_scan(&svc->auth_store, bound, bound, false, 0U, 0U, auth_artifact_export_one, &export);
  if (export.error != NULL) {
    femu_sbuf_free(&output);
    return export.error;
  }
  if (export.count > 1U) qsort(export.items, export.count, sizeof(*export.items), auth_artifact_item_cmp);
  for (size_t i = 0U; i < export.count; i++) {
    femu_json_val_t parsed;
    if (femu_auth_parse_stored_user(export.items[i].value, arena, &parsed) != FEMU_JSON_OK) {
      femu_sbuf_free(&output);
      return "invalid stored Auth account";
    }
    auth_user_rec_t rec;
    parse_stored_user(&parsed, &rec);
    rec.admin_created = true;
    rec.email_verified_recorded = true;
    if (i > 0U) (void)femu_sbuf_put_byte(&output, ',');
    if (!auth_put_account_info(&output, &rec, arena, FEMU_PROFILE_EMULATOR, true)) {
      femu_sbuf_free(&output);
      return "could not serialize the Auth account or its MFA factors";
    }
  }
  (void)femu_sbuf_puts(&output, "]}");
  return femu_sbuf_finish_arena(&output, out) ? NULL : "out of memory";
}

/* An active email owner takes precedence over the non-overwrite check. */
static const char *auth_batch_row_conflict(const femu_cow_btree_t *tree,
                                           const auth_user_rec_t *rec,
                                           bool exists,
                                           bool allow_overwrite,
                                           uint32_t email_mode,
                                           femu_arena_t *arena,
                                           char *why,
                                           size_t why_cap) {
  femu_slice_t owner, key = {0};
  if (email_mode != FEMU_BATCH_EMAIL_SHARE && rec->email.len > 0U) {
    key = auth_email_key(arena, rec->email);
    if (key.ptr == NULL) return "";
  }
  if (auth_index_names(tree, key, &owner) && !femu_slice_eq(owner, rec->uid)) {
    if (email_mode == FEMU_BATCH_EMAIL_SANITY) return "email exists in other account in database";
    static const char prefix[] = "((Auth Emulator does not support importing duplicate email: ";
    static const char suffix[] = "))";
    size_t length = femu_auth_batch_error_size(rec->email.len, sizeof(prefix) - 1U + sizeof(suffix), SIZE_MAX);
    if (length == 0U) return "";
    if (length > why_cap) {
      why = (char *)femu_arena_alloc(arena, length);
      if (why == NULL) return "";
    }
    memcpy(why, prefix, sizeof(prefix) - 1U);
    memcpy(why + sizeof(prefix) - 1U, rec->email.ptr, rec->email.len);
    memcpy(why + length - sizeof(suffix), suffix, sizeof(suffix));
    return why;
  }
  /* Strict passes `allow_overwrite`: production upserts by localId whatever the request says. */
  if (exists && !allow_overwrite) return "localId belongs to an existing account - can not overwrite.";
  const char *profile_error = auth_stored_import_profile(rec);
  if (profile_error != NULL) return profile_error;
  /* The store validates provider text after the emulator checks existing accounts.
   * Row errors omit the prefix used by the corresponding HTTP request errors. */
  for (size_t i = 0U; i < rec->provider_count; i++) {
    const auth_idp_info_t *p = &rec->providers[i];
    const femu_slice_t fields[] = {p->provider_id, p->raw_id, p->email, p->display_name, p->photo_url};
    const char *error = auth_federated_text_error(fields);
    if (error != NULL) return error + sizeof("INVALID_ARGUMENT : ") - 1U;
  }
  /* The store checks the size after identity conflicts and profile validation. */
  if (femu_auth_attributes_input(rec->custom_attributes_text.len, FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES) == 2U) {
    snprintf(why, why_cap, "limit exceeded: AUTH-LIMIT-CUSTOM-CLAIMS-BYTES: %zu exceeds maximum %u (InclusiveMaximum, BoundaryConformance)",
             rec->custom_attributes_text.len, FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES);
    return why;
  }
  return NULL;
}

/* Imports the rows one by one into a staged tree; a refused row is reported by index and the others are
 * still imported. No account event is staged for an import. */
static bool auth_admin_batch_create(femu_services_t *svc,
                                    const femu_json_val_t *jb,
                                    femu_i128_t now,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  const femu_json_val_t *rows = femu_json_object_get(jb, femu_slice_from_cstr("users"));
  bool allow_overwrite = false;
  char why[420];
  if (rows == NULL || rows->kind != FEMU_JSON_ARRAY || rows->u.array_val.count == 0U) {
    return auth_reply_invalid(arena, "MISSING_USER_ACCOUNT", out_status, out_reason, out_content_type, out_body);
  }
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (!auth_opt_bool(jb, "allowOverwrite", false, &allow_overwrite)) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : allowOverwrite must be a boolean", out_status, out_reason,
                              out_content_type, out_body);
  }
  const femu_json_val_t *flag = femu_json_object_get(jb, femu_slice_from_cstr("sanityCheck"));
  bool sanity = flag != NULL && flag->kind == FEMU_JSON_BOOL && flag->u.bool_val;
  bool duplicates = !strict && sanity && auth_load_project_config(svc).allow_duplicate_emails;
  for (uint32_t kind = FEMU_BATCH_EMAIL; kind <= FEMU_BATCH_UID; kind++) {
    if (!femu_auth_batch_check_key(kind, strict, sanity, duplicates, allow_overwrite)) continue;
    femu_slice_t message;
    if (!auth_batch_key_refusal(rows, kind, strict, arena, &message)) return auth_reply_oom(arena, AUTH_OUT);
    if (message.len != 0U) return auth_reply_identity_text(arena, 400U, "Bad Request", message, AUTH_OUT);
  }
  femu_pwhash_spec_t spec;
  bool has_spec = false;
  if (auth_batch_rows_undecodable(rows, strict, arena, AUTH_OUT)) return true;
  const femu_json_val_t *algorithm = femu_json_object_get(jb, femu_slice_from_cstr("hashAlgorithm"));
  if (algorithm != NULL && algorithm->kind != FEMU_JSON_NULL) {
    const char *refusal = femu_pwhash_spec_from_options(jb, arena, &spec);
    if (refusal != NULL && refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
    if (refusal != NULL && !femu_auth_batch_ignore_option_error(strict, algorithm->kind == FEMU_JSON_STRING)) {
      return auth_reply_invalid(arena, refusal, AUTH_OUT);
    }
    has_spec = refusal == NULL;
  }
  femu_sbuf_t errors;
  femu_sbuf_init(&errors, arena, 256U);
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool oom = false;
  uint64_t token_version = svc->next_token_version;
  uint64_t next_enrollment_seq = svc->next_oob_seq;
  for (size_t i = 0U; i < rows->u.array_val.count && !oom; i++) {
    auth_user_rec_t rec, previous;
    femu_slice_t email_key = {0};
    bool exists = false;
    const char *refusal = auth_batch_row_user(svc, &rows->u.array_val.items[i], has_spec ? &spec : NULL, now, arena, &next_enrollment_seq, &rec);
    if (refusal == NULL) {
      oom = !load_user_by_uid(&staged, rec.uid, arena, &exists, &previous, NULL);
      if (oom) break;
      femu_slice_t spelling = rec.email;
      if (spelling.len > 0U) {
        email_key = auth_email_key(arena, spelling);
        if (email_key.ptr == NULL) {
          oom = true;
          break;
        }
        rec.email = auth_stored_email(email_key);
      }
      uint32_t mode = femu_auth_batch_email_mode(strict, femu_slice_eq(spelling, rec.email), sanity, duplicates);
      refusal = auth_batch_row_conflict(&staged, &rec, exists, allow_overwrite || strict, mode, arena, why, sizeof(why));
    }
    if (refusal == NULL) {
      const femu_json_val_t *factors = femu_json_object_get(&rows->u.array_val.items[i], femu_slice_from_cstr("mfaInfo"));
      if (factors != NULL && factors->kind == FEMU_JSON_ARRAY && factors->u.array_val.count > FEMU_AUTH_MAX_FACTORS_PER_USER) {
        refusal = "an imported account has more than 5 second factors";
      }
    }
    if (refusal == NULL && rec.mfa_factors_json.len > 0U) {
      femu_json_val_t factors;
      if (femu_json_parse(rec.mfa_factors_json, arena, &factors) != FEMU_JSON_OK || factors.kind != FEMU_JSON_ARRAY) {
        refusal = "";
      } else if (factors.u.array_val.count > FEMU_AUTH_MAX_FACTORS_PER_USER) {
        refusal = "an imported account has more than 5 second factors";
      } else {
        refusal = auth_batch_stored_factor_refusal(factors.u.array_val.items, factors.u.array_val.count);
      }
    }
    if (refusal != NULL) {
      oom = refusal[0] == '\0';
      if (!oom) auth_put_row_error(&errors, i, femu_slice_from_bytes(NULL, 0U), refusal);
      continue;
    }
    rec.token_version = token_version++;
    /* `import_user_record`: the emulator's `validSince` is the row's own second. */
    rec.has_emulator_valid_since = rec.has_valid_since;
    rec.emulator_valid_since_sec = rec.valid_since_sec;
    /* Both profiles record the import as administrative creation and expose its verification flag. */
    rec.admin_created = true;
    rec.email_verified_recorded = true;
    /* Strict: the imported account is revoked when its `validSince` is past its creation second. */
    if (strict) {
      rec.tokens_revoked = rec.has_valid_since && rec.has_created_at &&
                           rec.valid_since_sec > auth_millis_whole_second(rec.created_at_ms);
    }
    oom = exists && !auth_staged_remove_user(&staged, &previous, arena);
    oom = oom || !auth_import_email_owners(&staged, arena, email_key, &rec);
    oom = oom || !auth_staged_put_user(&staged, &rec, arena);
  }
  femu_slice_t error_rows;
  bool has_errors = errors.len > 0U;
  if (oom || !femu_sbuf_finish_arena(&errors, &error_rows)) {
    if (oom) femu_sbuf_free(&errors);
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 96U + error_rows.len);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"identitytoolkit#UploadAccountResponse\"");
  if (has_errors) {
    (void)femu_sbuf_puts(&b, ",\"error\":[");
    (void)femu_sbuf_put(&b, error_rows.ptr, error_rows.len);
    (void)femu_sbuf_put_byte(&b, ']');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  svc->next_token_version = token_version;
  svc->next_oob_seq = next_enrollment_seq;
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* --- The Administrator's Factors (`parse_phone_factors`, `check_phone_factors`, `set_phone_factors`) --- */

/* An administrator's list of factors (`mfaInfo` of a creation, `mfa.enrollments` of an update) as the account's
 * whole set of factors: each entry a phone factor with a new id (drawn for sequence numbers from
 * `svc->next_oob_seq` on; `*out_count` of them, which the caller advances once it stores the account) and
 * enrolled now. Every entry is judged before anything is built; a non-empty list needs an enabled account and,
 * with the account's `totp_factors` (which the list then replaces too), at most FEMU_AUTH_MAX_FACTORS_PER_USER
 * factors. NULL when it holds, "" when out of memory. */
static const char *auth_admin_phone_factors(const femu_services_t *svc,
                                            const femu_json_val_t *entries,
                                            bool account_disabled,
                                            size_t totp_factors,
                                            femu_i128_t now,
                                            femu_arena_t *arena,
                                            femu_slice_t *out_json,
                                            size_t *out_count) {
  *out_count = 0U;
  if (entries == NULL || entries->kind == FEMU_JSON_NULL) {
    *out_json = femu_slice_from_cstr("");
    return NULL;
  }
  if (entries->kind != FEMU_JSON_ARRAY) return "INVALID_ARGUMENT : enrollments must be an array";
  size_t n = entries->u.array_val.count;
  for (size_t i = 0U; i < n; i++) {
    const femu_json_val_t *item = &entries->u.array_val.items[i];
    femu_slice_t phone = auth_json_str_member(item, "phoneInfo");
    if (phone.ptr == NULL) {
      const femu_json_val_t *totp =
          item->kind == FEMU_JSON_OBJECT ? femu_json_object_get(item, femu_slice_from_cstr("totpInfo")) : NULL;
      if (totp != NULL && totp->kind != FEMU_JSON_NULL) {
        return "UNSUPPORTED_SECOND_FACTOR : attempting to add a new TOTP enrollment";
      }
      return "INVALID_ARGUMENT : only phone second factors (phoneInfo) can be enrolled by an admin";
    }
    if (!auth_phone_is_e164(phone)) return "INVALID_PHONE_NUMBER : Invalid format.";
    femu_slice_t name;
    if (!auth_opt_str(item, "displayName", &name)) return "INVALID_ARGUMENT : displayName must be a string";
  }
  for (size_t i = 0U; i < n; i++) {
    femu_slice_t name;
    (void)auth_opt_str(&entries->u.array_val.items[i], "displayName", &name);
    if (auth_has_control_character(name)) return "INVALID_ARGUMENT : displayName must not contain control characters";
    if (name.len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES) return "INVALID_ARGUMENT : a profile member is too long";
  }
  if (n > 0U && account_disabled) return "USER_DISABLED";
  if (n > 0U && totp_factors + n > FEMU_AUTH_MAX_FACTORS_PER_USER) return "SECOND_FACTOR_LIMIT_EXCEEDED";
  if (n == 0U) {
    *out_json = femu_slice_from_cstr("");
    return NULL;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 128U * n);
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t i = 0U; i < n; i++) {
    const femu_json_val_t *item = &entries->u.array_val.items[i];
    femu_slice_t name;
    (void)auth_opt_str(item, "displayName", &name);
    femu_slice_t id = auth_new_enrollment_id(svc, svc->next_oob_seq + (uint64_t)i, arena);
    if (id.ptr == NULL) {
      femu_sbuf_free(&b);
      return "";
    }
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    auth_put_stored_phone_factor(&b, id, name, auth_factor_time(svc, now, true), auth_mfa_production(svc),
                                 auth_json_str_member(item, "phoneInfo"));
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (!femu_sbuf_finish_arena(&b, out_json)) return "";
  *out_count = n;
  return NULL;
}

/* --- Admin `accounts:batchDelete` (`admin_batch_delete`) --- */

/* Deletes up to 1000 accounts by uid. An enabled account is skipped with a row error unless `force` is set;
 * an unknown uid is skipped silently; no account event is staged (production fires none for `deleteUsers`). */
static bool auth_admin_batch_delete(femu_services_t *svc,
                                    const femu_json_val_t *jb,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  const femu_json_val_t *ids = femu_json_object_get(jb, femu_slice_from_cstr("localIds"));
  const femu_json_val_t *jforce = femu_json_object_get(jb, femu_slice_from_cstr("force"));
  bool force = jforce != NULL && jforce->kind == FEMU_JSON_BOOL && jforce->u.bool_val;
  if (ids != NULL && ids->kind != FEMU_JSON_ARRAY) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : localIds must be an array of strings", out_status, out_reason,
                              out_content_type, out_body);
  }
  if (ids == NULL || ids->u.array_val.count == 0U || ids->u.array_val.count > FEMU_AUTH_BATCH_MAX_ROWS) {
    return auth_reply_invalid(arena, "LOCAL_ID_LIST_EXCEEDS_LIMIT", out_status, out_reason, out_content_type, out_body);
  }
  for (size_t i = 0U; i < ids->u.array_val.count; i++) {
    if (ids->u.array_val.items[i].kind != FEMU_JSON_STRING) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : localIds must be an array of strings", out_status, out_reason,
                                out_content_type, out_body);
    }
  }
  femu_sbuf_t errors;
  femu_sbuf_init(&errors, arena, 128U);
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool oom = false;
  for (size_t i = 0U; i < ids->u.array_val.count && !oom; i++) {
    femu_slice_t uid = ids->u.array_val.items[i].u.str_val;
    auth_user_rec_t rec;
    bool found = false;
    oom = !load_user_by_uid(&staged, uid, arena, &found, &rec, NULL);
    if (oom || !found) continue;
    if (!rec.disabled && !force) {
      auth_put_row_error(&errors, i, uid, "NOT_DISABLED : Disable the account before batch deletion.");
      continue;
    }
    oom = !auth_staged_remove_user(&staged, &rec, arena);
  }
  femu_slice_t error_rows;
  bool has_errors = errors.len > 0U;
  if (oom || !femu_sbuf_finish_arena(&errors, &error_rows)) {
    if (oom) femu_sbuf_free(&errors);
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 32U + error_rows.len);
  (void)femu_sbuf_put_byte(&b, '{');
  if (has_errors) {
    (void)femu_sbuf_puts(&b, "\"errors\":[");
    (void)femu_sbuf_put(&b, error_rows.ptr, error_rows.len);
    (void)femu_sbuf_put_byte(&b, ']');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* A row of the strict query (`UserSortField::value`, `matching_page`). */
typedef enum { AUTH_SORT_LOCAL_ID, AUTH_SORT_NAME, AUTH_SORT_CREATED_AT, AUTH_SORT_LAST_LOGIN_AT, AUTH_SORT_EMAIL } auth_sort_field_t;

typedef struct {
  auth_user_rec_t rec;
  auth_sort_field_t field;
  bool desc;
} auth_sorted_row_t;

/* `Option<&str>` order: none before any text, text by its bytes. */
static int auth_cmp_optional_text(bool has_a, femu_slice_t a, bool has_b, femu_slice_t b) {
  if (!has_a || !has_b) return (int)has_a - (int)has_b;
  return femu_slice_cmp(a, b);
}

static int auth_cmp_optional_ms(bool has_a, int64_t a, bool has_b, int64_t b) {
  if (!has_a || !has_b) return (int)has_a - (int)has_b;
  return (a > b) - (a < b);
}

/* By the field, reversed when descending; ties in ascending ID order in both directions. The ID order itself is
 * reversed whole. */
static int cmp_auth_sorted_rows(const void *a, const void *b) {
  const auth_sorted_row_t *ra = (const auth_sorted_row_t *)a;
  const auth_sorted_row_t *rb = (const auth_sorted_row_t *)b;
  int by_id = femu_slice_cmp(ra->rec.uid, rb->rec.uid);
  int c = 0;
  switch (ra->field) {
    case AUTH_SORT_NAME:
      c = auth_cmp_optional_text(ra->rec.display_name.len > 0U || ra->rec.display_name_empty, ra->rec.display_name,
                                 rb->rec.display_name.len > 0U || rb->rec.display_name_empty, rb->rec.display_name);
      break;
    case AUTH_SORT_EMAIL:
      c = auth_cmp_optional_text(ra->rec.email.len > 0U, ra->rec.email, rb->rec.email.len > 0U, rb->rec.email);
      break;
    case AUTH_SORT_CREATED_AT:
      c = auth_cmp_optional_ms(true, ra->rec.has_created_at ? ra->rec.created_at_ms : 0, true,
                               rb->rec.has_created_at ? rb->rec.created_at_ms : 0);
      break;
    case AUTH_SORT_LAST_LOGIN_AT:
      c = auth_cmp_optional_ms(ra->rec.has_last_login_at, ra->rec.last_login_at_ms, rb->rec.has_last_login_at, rb->rec.last_login_at_ms);
      break;
    default:
      return ra->desc ? -by_id : by_id;
  }
  if (ra->desc) c = -c;
  return c != 0 ? c : by_id;
}

/* `query_i64`: absent or null is the default, a string or a whole number its value; anything else is refused. */
static bool auth_query_i64(const femu_json_val_t *v, int64_t fallback, int64_t *out) {
  *out = fallback;
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind == FEMU_JSON_INT64) {
    *out = v->u.int64_val;
    return true;
  }
  if (v->kind != FEMU_JSON_STRING) return false;
  femu_slice_t s = v->u.str_val;
  size_t i = 0U;
  bool negative = s.len > 0U && s.ptr[0] == '-';
  if (s.len > 0U && (s.ptr[0] == '-' || s.ptr[0] == '+')) i = 1U;
  if (i >= s.len) return false;
  int64_t n = 0;
  for (; i < s.len; i++) {
    if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
    int64_t d = (int64_t)(s.ptr[i] - '0');
    if (n > (INT64_MAX - d) / 10) return false;
    n = n * 10 + d;
  }
  *out = negative ? -n : n;
  return true;
}

/* Whether the account matches the one selector production evaluates (`UserQueryExpression::matches`). */
static bool auth_query_matches(const auth_user_rec_t *u, int selector, femu_slice_t value) {
  switch (selector) {
    case 1: return u->email.len > 0U && femu_auth_email_equal(u->email, value);
    case 2: return u->phone_number.len > 0U && femu_slice_eq(u->phone_number, value);
    case 3: return femu_slice_eq(u->uid, value);
    default: return true;
  }
}

typedef struct {
  femu_sbuf_t *body;
  bool list;
  size_t count;
} auth_query_output_t;

/* Only stored account objects count. The UID range already supplies the requested order. */
static bool auth_query_emit(femu_slice_t key, femu_slice_t value, void *opaque) {
  (void)key;
  auth_query_output_t *out = opaque;
  femu_sbuf_t *body = out->body;
  femu_json_val_t stored;
  femu_json_err_t parsed = femu_auth_parse_stored_user(value, body->arena, &stored);
  if (parsed == FEMU_JSON_ERR_OOM) {
    body->oom = true;
    return false;
  }
  if (parsed != FEMU_JSON_OK || stored.kind != FEMU_JSON_OBJECT) return true;
  if (out->list) {
    auth_user_rec_t rec;
    parse_stored_user(&stored, &rec);
    if (out->count != 0U) (void)femu_sbuf_put_byte(body, ',');
    if (!auth_put_account_info(body, &rec, body->arena, FEMU_PROFILE_EMULATOR, false)) body->oom = true;
  }
  out->count++;
  return !body->oom;
}

static bool auth_admin_query_emulator(const femu_services_t *svc,
                                      const femu_json_val_t *jb,
                                      femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body) {
  uint32_t mode = femu_auth_query_fields(femu_json_object_get(jb, femu_slice_from_cstr("expression")),
                                         femu_json_object_get(jb, femu_slice_from_cstr("returnUserInfo")),
                                         femu_json_object_get(jb, femu_slice_from_cstr("order")));
  if (mode == FEMU_AUTH_QUERY_UNIMPLEMENTED) {
    *out_status = 501U;
    *out_reason = "Not Implemented";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr(
        "{\"error\":{\"code\":501,\"errors\":[{\"message\":\"expression is not implemented.\",\"reason\":\"unimplemented\"}],"
        "\"message\":\"expression is not implemented.\",\"status\":\"NOT_IMPLEMENTED\"}}");
    return true;
  }
  bool list = mode != FEMU_AUTH_QUERY_COUNT;
  femu_sbuf_t body;
  femu_sbuf_init(&body, arena, 256U);
  (void)femu_sbuf_puts(&body, list ? "{\"userInfo\":[" : "{");
  auth_query_output_t out = {.body = &body, .list = list};
  (void)femu_btree_range_scan(&svc->auth_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")},
                              mode == FEMU_AUTH_QUERY_DESC, 0U, 0U, auth_query_emit, &out);
  if (list) (void)femu_sbuf_puts(&body, "],");
  char text[64];
  (void)snprintf(text, sizeof(text), "\"recordsCount\":\"%zu\"}", out.count);
  (void)femu_sbuf_puts(&body, text);
  return auth_reply_json_ok(&body, arena, AUTH_OUT);
}

/* Strict `accounts:query` (`admin_query`, identity_toolkit.rs 12354-12414; `parse_admin_query_expressions`,
 * `validate_production_admin_query_enums`, `production_admin_query_page`): typed expressions of which the first is
 * evaluated (email over phoneNumber over userId; an item without a non-empty selector is no constraint), the count
 * alone, or a page sorted by the named field whose `recordsCount` is its own size and whose `userInfo` is absent
 * when it is empty. */
static bool auth_admin_query_strict(const femu_services_t *svc,
                                    const femu_json_val_t *jb,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  int selector = 0;
  femu_slice_t selected = femu_slice_from_cstr("");
  const femu_json_val_t *jexpr = femu_json_object_get(jb, femu_slice_from_cstr("expression"));
  if (jexpr != NULL && jexpr->kind != FEMU_JSON_NULL) {
    if (jexpr->kind != FEMU_JSON_ARRAY || jexpr->u.array_val.count > 128U) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid expression array", AUTH_OUT);
    }
    static const char *const kSelectors[] = {"email", "phoneNumber", "userId"};
    for (size_t e = 0U; e < jexpr->u.array_val.count; e++) {
      const femu_json_val_t *item = &jexpr->u.array_val.items[e];
      if (item->kind != FEMU_JSON_OBJECT) return auth_reply_invalid(arena, "INVALID_ARGUMENT : expression must be an object", AUTH_OUT);
      for (size_t m = 0U; m < item->u.object_val.count; m++) {
        femu_slice_t key = item->u.object_val.members[m].key;
        if (!femu_slice_eq(key, femu_slice_from_cstr("email")) && !femu_slice_eq(key, femu_slice_from_cstr("phoneNumber")) &&
            !femu_slice_eq(key, femu_slice_from_cstr("userId"))) {
          return auth_reply_invalid(arena, "INVALID_ARGUMENT : unknown expression field", AUTH_OUT);
        }
      }
      for (size_t m = 0U; m < item->u.object_val.count; m++) {
        const femu_json_val_t *value = item->u.object_val.members[m].value;
        if (value->kind != FEMU_JSON_NULL &&
            (value->kind != FEMU_JSON_STRING || value->u.str_val.len > 4096U || auth_has_control_character(value->u.str_val))) {
          return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid expression selector", AUTH_OUT);
        }
      }
      for (int k = 0; e == 0U && selector == 0 && k < 3; k++) {
        femu_slice_t value = auth_json_str_member(item, kSelectors[k]);
        if (value.len > 0U) {
          selector = k + 1;
          selected = value;
        }
      }
    }
  }
  bool return_user_info = true;
  if (!auth_opt_bool(jb, "returnUserInfo", true, &return_user_info)) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : returnUserInfo must be a boolean", AUTH_OUT);
  }
  auth_sort_field_t field = AUTH_SORT_LOCAL_ID;
  const femu_json_val_t *jsort = femu_json_object_get(jb, femu_slice_from_cstr("sortBy"));
  if (jsort != NULL && jsort->kind != FEMU_JSON_NULL) {
    if (jsort->kind != FEMU_JSON_STRING) return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid sortBy", AUTH_OUT);
    femu_slice_t name = jsort->u.str_val;
    if (femu_slice_eq(name, femu_slice_from_cstr("NAME"))) field = AUTH_SORT_NAME;
    else if (femu_slice_eq(name, femu_slice_from_cstr("CREATED_AT"))) field = AUTH_SORT_CREATED_AT;
    else if (femu_slice_eq(name, femu_slice_from_cstr("LAST_LOGIN_AT"))) field = AUTH_SORT_LAST_LOGIN_AT;
    else if (femu_slice_eq(name, femu_slice_from_cstr("USER_EMAIL"))) field = AUTH_SORT_EMAIL;
    else if (!femu_slice_eq(name, femu_slice_from_cstr("USER_ID")) && !femu_slice_eq(name, femu_slice_from_cstr("SORT_BY_FIELD_UNSPECIFIED"))) {
      femu_sbuf_t msg;
      femu_sbuf_init(&msg, arena, 160U + name.len * 2U);
      auth_put_rust_debug_str(&msg, name);
      femu_slice_t detail;
      if (!femu_sbuf_finish_arena(&msg, &detail)) return auth_reply_oom(arena, AUTH_OUT);
      femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr("sort_by"),
                                                     femu_slice_from_cstr("type.googleapis.com/google.cloud.identitytoolkit.v1.QueryUserInfoRequest.SortByField"), FEMU_GOOGLE_LITERAL, detail);
      if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
      return auth_reply_proto_field_error(arena, femu_slice_from_cstr("sort_by"), message, AUTH_OUT);
    }
  }
  bool desc = false;
  const femu_json_val_t *jorder = femu_json_object_get(jb, femu_slice_from_cstr("order"));
  if (jorder != NULL && jorder->kind != FEMU_JSON_NULL) {
    if (jorder->kind != FEMU_JSON_STRING) return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid order", AUTH_OUT);
    desc = femu_slice_eq(jorder->u.str_val, femu_slice_from_cstr("DESC"));
    if (!desc && !femu_slice_eq(jorder->u.str_val, femu_slice_from_cstr("ASC")) &&
        !femu_slice_eq(jorder->u.str_val, femu_slice_from_cstr("ORDER_UNSPECIFIED"))) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid order", AUTH_OUT);
    }
  }
  const femu_json_val_t *jlimit = femu_json_object_get(jb, femu_slice_from_cstr("limit"));
  const femu_json_val_t *joffset = femu_json_object_get(jb, femu_slice_from_cstr("offset"));
  if (!return_user_info &&
      ((jlimit != NULL && jlimit->kind != FEMU_JSON_NULL) || (joffset != NULL && joffset->kind != FEMU_JSON_NULL))) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : limit and offset require returnUserInfo", AUTH_OUT);
  }
  int64_t limit = 500, offset = 0;
  if (return_user_info) {
    /* Production takes a limit above 500; 10,000 is this emulator's own guard, as the reference's. */
    if (!auth_query_i64(jlimit, 500, &limit) || limit < 0 || limit > 10000) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid limit", AUTH_OUT);
    }
    if (!auth_query_i64(joffset, 0, &offset)) return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid offset", AUTH_OUT);
    /* Production fails a negative offset internally. */
    if (offset < 0) return auth_reply_backend_error(out_status, out_reason, out_content_type, out_body);
  }

  auth_scan_ctx_t sc;
  memset(&sc, 0, sizeof(sc));
  sc.arena = arena;
  sc.pfx = femu_slice_from_cstr("uid/");
  (void)femu_btree_range_scan(&svc->auth_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")}, false, 0U, 0U, auth_scan_cb, &sc);
  if (sc.oom) return auth_reply_oom(arena, AUTH_OUT);
  auth_sorted_row_t *rows = (auth_sorted_row_t *)femu_arena_alloc(arena, (sc.count + 1U) * sizeof(auth_sorted_row_t));
  if (rows == NULL) return auth_reply_oom(arena, AUTH_OUT);
  size_t matched = 0U;
  for (size_t i = 0U; i < sc.count; i++) {
    femu_json_val_t stored;
    if (femu_auth_parse_stored_user(sc.vals[i], arena, &stored) != FEMU_JSON_OK || stored.kind != FEMU_JSON_OBJECT) continue;
    parse_stored_user(&stored, &rows[matched].rec);
    if (!auth_query_matches(&rows[matched].rec, selector, selected)) continue;
    rows[matched].field = field;
    rows[matched].desc = desc;
    matched++;
  }
  femu_sbuf_t rb;
  femu_sbuf_init(&rb, arena, 256U);
  char count_text[64];
  if (!return_user_info) {
    int cn = snprintf(count_text, sizeof(count_text), "{\"recordsCount\":\"%zu\"}", matched);
    (void)femu_sbuf_put(&rb, count_text, (size_t)cn);
    return auth_reply_json_ok(&rb, arena, AUTH_OUT);
  }
  if (matched > 1U) qsort(rows, matched, sizeof(auth_sorted_row_t), cmp_auth_sorted_rows);
  size_t first = (uint64_t)offset < (uint64_t)matched ? (size_t)offset : matched;
  size_t page = matched - first < (size_t)limit ? matched - first : (size_t)limit;
  int cn = snprintf(count_text, sizeof(count_text), "{\"recordsCount\":\"%zu\"", page);
  (void)femu_sbuf_put(&rb, count_text, (size_t)cn);
  for (size_t i = 0U; i < page; i++) {
    (void)femu_sbuf_puts(&rb, i == 0U ? ",\"userInfo\":[" : ",");
    if (!auth_put_account_info(&rb, &rows[first + i].rec, arena, svc->profile.kind, false)) {
      femu_sbuf_free(&rb);
      return auth_reply_oom(arena, AUTH_OUT);
    }
  }
  (void)femu_sbuf_puts(&rb, page > 0U ? "]}" : "}");
  return auth_reply_json_ok(&rb, arena, AUTH_OUT);
}

/* --- Admin `projects/{p}:createSessionCookie` (`create_session_cookie`, emulator profile) --- */

#define FEMU_AUTH_SESSION_COOKIE_MIN_SECONDS 300LL
#define FEMU_AUTH_SESSION_COOKIE_MAX_SECONDS 1209600LL

/* The official emulator's `Number(validDuration) || two weeks` in whole seconds: zero, blank text and a
 * value that is no number mean the maximum; a fraction is truncated. */
static int64_t auth_session_cookie_duration(const femu_json_val_t *v) {
  double number = 0.0;
  if (v == NULL || v->kind == FEMU_JSON_NULL) return FEMU_AUTH_SESSION_COOKIE_MAX_SECONDS;
  if (v->kind == FEMU_JSON_INT64) number = (double)v->u.int64_val;
  else if (v->kind == FEMU_JSON_DOUBLE) number = v->u.double_val;
  else if (v->kind == FEMU_JSON_BOOL) number = v->u.bool_val ? 1.0 : 0.0;
  else if (v->kind == FEMU_JSON_STRING && v->u.str_val.len > 0U && v->u.str_val.len < 40U) {
    char text[40];
    char *end = NULL;
    memcpy(text, v->u.str_val.ptr, v->u.str_val.len);
    text[v->u.str_val.len] = '\0';
    number = strtod(text, &end);
    while (end != NULL && auth_is_ascii_space((uint8_t)*end)) end++;
    if (end == NULL || *end != '\0') number = 0.0;
  }
  if (number != number || number == 0.0) return FEMU_AUTH_SESSION_COOKIE_MAX_SECONDS;
  if (number > 1e15) return INT64_MAX;
  if (number < -1e15) return INT64_MIN;
  return (int64_t)number;
}

/* The claims of a session's ID token under the cookie issuer and lifetime. */
static bool auth_session_cookie_payload(const femu_json_val_t *claims,
                                        femu_slice_t project_id,
                                        int64_t issued_at,
                                        int64_t lifetime,
                                        femu_arena_t *arena,
                                        femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_put_byte(&b, '{');
  for (size_t i = 0U; i < claims->u.object_val.count; i++) {
    femu_slice_t name = claims->u.object_val.members[i].key;
    femu_slice_t value;
    if (femu_slice_eq(name, femu_slice_from_cstr("iat")) || femu_slice_eq(name, femu_slice_from_cstr("exp")) ||
        femu_slice_eq(name, femu_slice_from_cstr("iss"))) {
      continue;
    }
    if (femu_json_write(claims->u.object_val.members[i].value, arena, &value) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put_json_str(&b, name);
    (void)femu_sbuf_put_byte(&b, ':');
    (void)femu_sbuf_put(&b, value.ptr, value.len);
    (void)femu_sbuf_put_byte(&b, ',');
  }
  char times[96];
  int n = snprintf(times, sizeof(times), "\"iat\":%" PRId64 ",\"exp\":%" PRId64 ",\"iss\":", issued_at, issued_at + lifetime);
  (void)femu_sbuf_put(&b, times, (size_t)n);
  femu_sbuf_t iss;
  femu_sbuf_init(&iss, arena, 64U + project_id.len);
  (void)femu_sbuf_puts(&iss, "https://session.firebase.google.com/");
  (void)femu_sbuf_put(&iss, project_id.ptr, project_id.len);
  femu_slice_t issuer;
  if (!femu_sbuf_finish_arena(&iss, &issuer)) {
    femu_sbuf_free(&b);
    return false;
  }
  (void)femu_sbuf_put_json_str(&b, issuer);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out);
}

/* Re-issues a verified session's claims as an unsigned session cookie valid for 5 minutes to 2 weeks. */
static bool auth_create_session_cookie(const femu_services_t *svc,
                                       const femu_json_val_t *jb,
                                       femu_slice_t project_id,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  const femu_json_val_t *jduration = femu_json_object_get(jb, femu_slice_from_cstr("validDuration"));
  int64_t lifetime = 0;
  if (svc->profile.kind == FEMU_PROFILE_STRICT && jduration != NULL && jduration->kind != FEMU_JSON_NULL) {
    /* Strict: an int64 decoded with the request (text or a whole number), refused as the proto decoder refuses
     * it before the token is read; zero is a value like any other (`create_session_cookie` 12559-12578). */
    if ((jduration->kind != FEMU_JSON_STRING && jduration->kind != FEMU_JSON_INT64) || !auth_query_i64(jduration, 0, &lifetime)) {
      femu_slice_t shown;
      if (femu_json_write(jduration, arena, &shown) != FEMU_JSON_OK) return auth_reply_oom(arena, AUTH_OUT);
      femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr("valid_duration"),
                                                     femu_slice_from_cstr("TYPE_INT64"), FEMU_GOOGLE_LITERAL, shown);
      if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
      return auth_reply_proto_field_error(arena, femu_slice_from_cstr("valid_duration"), message, AUTH_OUT);
    }
  } else {
    lifetime = auth_session_cookie_duration(jduration);
  }
  const femu_json_val_t *jtok = femu_json_object_get(jb, femu_slice_from_cstr("idToken"));
  const char *refusal = NULL;
  femu_slice_t uid;
  femu_json_val_t claims;
  memset(&claims, 0, sizeof(claims));
  if (jtok == NULL || jtok->kind == FEMU_JSON_NULL) refusal = "MISSING_ID_TOKEN";
  else if (jtok->kind != FEMU_JSON_STRING) refusal = "INVALID_ID_TOKEN";
  else if (lifetime < FEMU_AUTH_SESSION_COOKIE_MIN_SECONDS || lifetime > FEMU_AUTH_SESSION_COOKIE_MAX_SECONDS) {
    refusal = "INVALID_DURATION";
  } else {
    const char *token_err = "INVALID_ID_TOKEN";
    if (!verify_id_token_uid(svc, project_id, jtok->u.str_val, now, arena, &uid, &token_err)) refusal = token_err;
    else if (!auth_id_token_claims(svc, jtok->u.str_val, arena, &claims)) refusal = "INVALID_ID_TOKEN";
  }
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
  femu_slice_t payload, cookie;
  if (!auth_session_cookie_payload(&claims, project_id, femu_services_i128_to_ts(now).seconds, lifetime, arena, &payload) ||
      !auth_encode_session_jwt(svc, false, payload, arena, &cookie)) {
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, cookie.len + 32U);
  (void)femu_sbuf_puts(&b, "{\"sessionCookie\":");
  (void)femu_sbuf_put_json_str(&b, cookie);
  (void)femu_sbuf_put_byte(&b, '}');
  return auth_reply_json_ok(&b, arena, out_status, out_reason, out_content_type, out_body);
}

/* Whether the path is `[identitytoolkit.googleapis.com/]v1/projects/{p}` with the given custom method; the
 * project is written to `*out_project`. */
static bool auth_is_project_method(const femu_rest_path_t *rp, const char *custom_method, femu_slice_t *out_project) {
  size_t at = 0U;
  if (!femu_slice_eq(rp->custom_method, femu_slice_from_cstr(custom_method))) return false;
  if (rp->segment_count == 4U && femu_slice_eq(rp->segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com"))) {
    at = 1U;
  } else if (rp->segment_count != 3U) {
    return false;
  }
  if (!femu_slice_eq(rp->segments[at], femu_slice_from_cstr("v1")) ||
      !femu_slice_eq(rp->segments[at + 1U], femu_slice_from_cstr("projects")) || rp->segments[at + 2U].len == 0U) {
    return false;
  }
  *out_project = rp->segments[at + 2U];
  return true;
}

/* An Admin route of Identity Toolkit (reference `routes.rs`, `RouteClass::Admin`): everything below a project of
 * `identitytoolkit.googleapis.com/v1/projects/`, `/v2/projects/` and `/admin/v2/projects/`, and the spellings
 * without the host this emulator also serves (`v1/projects/{p}/accounts...`, `v1/projects/{p}:queryAccounts`,
 * `v1/projects/{p}:createSessionCookie`, `[admin/]v2/projects/{p}/config`). `v1/projects/{p}/databases/...` is
 * Firestore's, not Auth's. */
bool femu_auth_is_admin_route(const femu_rest_path_t *rp) {
  if (rp == NULL || rp->segment_count == 0U) return false;
  femu_slice_t project;
  if (auth_is_admin_project_config(rp, &project) || auth_is_project_method(rp, "queryAccounts", &project) ||
      auth_is_project_method(rp, "createSessionCookie", &project)) {
    return true;
  }
  if (femu_slice_eq(rp->segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com"))) {
    size_t at = 1U;
    if (at < rp->segment_count && femu_slice_eq(rp->segments[at], femu_slice_from_cstr("admin"))) at++;
    return rp->segment_count >= at + 3U &&
           (femu_slice_eq(rp->segments[at], femu_slice_from_cstr("v1")) ||
            femu_slice_eq(rp->segments[at], femu_slice_from_cstr("v2"))) &&
           femu_slice_eq(rp->segments[at + 1U], femu_slice_from_cstr("projects")) && rp->segments[at + 2U].len > 0U;
  }
  return rp->segment_count >= 4U && femu_slice_eq(rp->segments[0], femu_slice_from_cstr("v1")) &&
         femu_slice_eq(rp->segments[1], femu_slice_from_cstr("projects")) && rp->segments[2].len > 0U &&
         femu_slice_eq(rp->segments[3], femu_slice_from_cstr("accounts"));
}

/* --- Second Factors (`identity_toolkit.rs`: `mfa_enrollment_*`, `mfa_sign_in_*`, `finish_sign_in`; `store.rs`) ---
 *
 * The state, all of it in the Auth store:
 *  - A phone code (`vcode/<session>`) names its purpose: a phone sign-in (no purpose), an enrollment (`enroll`,
 *    with the account), or the second step of a sign-in (`mfaSignIn`, with the account, the pending credential
 *    and the factor). It lives FEMU_AUTH_SMS_CODE_TTL_SECONDS and is removed by the request it completes.
 *  - An account's enrolled factors (`mfaFactors`) and its unfinished sign-ins (`mfaPending`) live in its own
 *    record, so they end with it. A pending sign-in lives FEMU_AUTH_PENDING_SIGN_IN_TTL_SECONDS and is removed
 *    by the finalize that completes it; an expired one is dropped when the record is next written.
 * A refused request changes none of them. */

#define FEMU_AUTH_PENDING_KEY_BYTES 24U
#define FEMU_AUTH_PENDING_KEY_CHARS 32U
#define FEMU_AUTH_MAX_PENDING_CREDENTIAL_BYTES 2048U

/* Whether an instant of `created_ms` (+ optional sub-millisecond `sub_ns` in `0..999999`) is strictly past
 * `ttl_seconds` at `now` (`store.rs`, `expired`). Uses 128-bit nanosecond arithmetic so `ttl_seconds` up to
 * `INT64_MAX` never overflows and sub-millisecond expiries match Rust's nanosecond clock. */
static bool auth_expired_ns_grace(int64_t created_ms, int64_t sub_ns, int64_t ttl_seconds, int64_t grace_seconds,
                                  femu_i128_t now) {
  __int128 created_ns = (__int128)created_ms * (__int128)1000000 + (__int128)sub_ns;
  __int128 now_ns = femu_i128_to_native(now);
  __int128 ttl_ns = ((__int128)ttl_seconds + (__int128)grace_seconds) * (__int128)1000000000;
  return (now_ns - created_ns) > ttl_ns;
}

static bool auth_expired_ns(int64_t created_ms, int64_t sub_ns, int64_t ttl_seconds, femu_i128_t now) {
  return auth_expired_ns_grace(created_ms, sub_ns, ttl_seconds, 0, now);
}

static bool auth_expired_ms(int64_t created_ms, int64_t ttl_seconds, femu_i128_t now) {
  return auth_expired_ns(created_ms, 0, ttl_seconds, now);
}

static bool auth_totp_entry_expired_grace(const femu_json_val_t *entry, int64_t ttl_seconds, int64_t grace_seconds,
                                          femu_i128_t now) {
  int64_t at = 0;
  if (!auth_json_int_member(entry, "at", &at)) return true;
  int64_t sub_ns = 0;
  (void)auth_json_int_member(entry, "atSubNs", &sub_ns);
  return auth_expired_ns_grace(at, sub_ns, ttl_seconds, grace_seconds, now);
}

static bool auth_totp_entry_expired(const femu_json_val_t *entry, int64_t ttl_seconds, femu_i128_t now) {
  return auth_totp_entry_expired_grace(entry, ttl_seconds, 0, now);
}

bool auth_json_int_member(const femu_json_val_t *obj, const char *name, int64_t *out) {
  const femu_json_val_t *v = obj != NULL && obj->kind == FEMU_JSON_OBJECT ? femu_json_object_get(obj, femu_slice_from_cstr(name)) : NULL;
  if (v == NULL || v->kind != FEMU_JSON_INT64) return false;
  *out = v->u.int64_val;
  return true;
}

/* A request member read as the reference's `str_field` reads it: a string, else absent (`ptr == NULL`). */
femu_slice_t auth_str_field(const femu_json_val_t *obj, const char *name) {
  femu_slice_t v = auth_json_str_member(obj, name);
  if (v.ptr == NULL && obj != NULL && obj->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *raw = femu_json_object_get(obj, femu_slice_from_cstr(name));
    if (raw != NULL && raw->kind == FEMU_JSON_STRING) v = femu_slice_from_cstr("");
  }
  return v;
}

/* What a phone code is for. */
typedef struct {
  const char *purpose; /* NULL for a phone sign-in, "enroll" or "mfaSignIn" */
  femu_slice_t uid;
  femu_slice_t pending;       /* mfaSignIn: the pending credential */
  femu_slice_t enrollment_id; /* mfaSignIn: the factor */
} auth_code_purpose_t;

/* A new phone code (`send_verification_code`) for sequence number `svc->next_oob_seq`: its session, and the
 * record to store under `*out_key`. The caller advances the sequence once it stores the record. */
static bool auth_draw_phone_code(const femu_services_t *svc,
                                 femu_slice_t phone,
                                 const auth_code_purpose_t *purpose,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_slice_t *out_session,
                                 femu_slice_t *out_key,
                                 femu_slice_t *out_val,
                                 femu_slice_t *out_code) {
  uint64_t seq = svc->next_oob_seq;
  uint8_t msg[20] = {'v', 'c', 'o', 'd'};
  femu_tx_pack_u64_be(msg + 4U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 12U, seq);
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  uint32_t digits = 100000U + ((((uint32_t)mac[8] << 16U) | ((uint32_t)mac[9] << 8U) | (uint32_t)mac[10]) % 900000U);
  char sinfo_buf[64], code_buf[16], at_buf[48];
  int sn = snprintf(sinfo_buf, sizeof(sinfo_buf), "vsess-%" PRIu64 "-%02x%02x%02x%02x", seq, mac[0], mac[1], mac[2], mac[3]);
  int cn = snprintf(code_buf, sizeof(code_buf), "%06u", (unsigned)digits);
  int an = snprintf(at_buf, sizeof(at_buf), ",\"createdAt\":%" PRId64, auth_instant_millis(now));
  *out_session = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)sinfo_buf, (size_t)sn));
  if (out_session->ptr == NULL) return false;
  *out_key = auth_vcode_key(arena, *out_session);
  if (out_key->ptr == NULL) return false;
  femu_sbuf_t vb;
  femu_sbuf_init(&vb, arena, 256U);
  (void)femu_sbuf_puts(&vb, "{\"state\":1,\"phoneNumber\":");
  (void)femu_sbuf_put_json_str(&vb, phone);
  (void)femu_sbuf_puts(&vb, ",\"code\":");
  /* A number the project lists under `signIn.phoneNumber.testPhoneNumbers` always gets its configured code
   * (store.rs 4260). */
  femu_slice_t code = femu_slice_from_bytes((const uint8_t *)code_buf, (size_t)cn);
  femu_slice_t test_code;
  if (auth_test_phone_code(svc, phone, arena, &test_code)) code = test_code;
  if (out_code != NULL) {
    *out_code = femu_svc_arena_dup(arena, code);
    if (out_code->ptr == NULL) return false;
  }
  (void)femu_sbuf_put_json_str(&vb, code);
  (void)femu_sbuf_put(&vb, at_buf, (size_t)an);
  if (purpose != NULL && purpose->purpose != NULL) {
    (void)femu_sbuf_puts(&vb, ",\"purpose\":");
    (void)femu_sbuf_put_json_str(&vb, femu_slice_from_cstr(purpose->purpose));
    (void)femu_sbuf_puts(&vb, ",\"uid\":");
    (void)femu_sbuf_put_json_str(&vb, purpose->uid);
    if (purpose->pending.ptr != NULL) {
      (void)femu_sbuf_puts(&vb, ",\"pending\":");
      (void)femu_sbuf_put_json_str(&vb, purpose->pending);
      (void)femu_sbuf_puts(&vb, ",\"enrollmentId\":");
      (void)femu_sbuf_put_json_str(&vb, purpose->enrollment_id);
    }
  }
  (void)femu_sbuf_put_byte(&vb, '}');
  return femu_sbuf_finish_arena(&vb, out_val);
}

/* An outstanding phone code as `check_phone_code` reads it. */
typedef struct {
  femu_slice_t key;
  femu_slice_t phone;
  femu_slice_t purpose; /* empty for a phone sign-in */
  femu_slice_t uid;
  femu_slice_t pending;
  femu_slice_t enrollment_id;
} auth_phone_code_t;

/* `check_phone_code`: NULL when `code` is the live code of `session` (it is not consumed here), else the
 * refusal: an unknown or expired session, then a wrong code. "" when out of memory. */
static const char *auth_check_phone_code(const femu_services_t *svc,
                                         femu_slice_t session,
                                         femu_slice_t code,
                                         femu_i128_t now,
                                         femu_arena_t *arena,
                                         auth_phone_code_t *out) {
  memset(out, 0, sizeof(*out));
  out->key = auth_vcode_key(arena, session);
  if (out->key.ptr == NULL) return "";
  femu_slice_t ref;
  if (!femu_btree_get(&svc->auth_store, out->key, &ref)) return "INVALID_SESSION_INFO";
  femu_slice_t copy = femu_svc_arena_dup(arena, ref);
  if (ref.len > 0U && copy.ptr == NULL) return "";
  femu_json_val_t jv;
  if (femu_json_parse(copy, arena, &jv) != FEMU_JSON_OK || jv.kind != FEMU_JSON_OBJECT) return "INVALID_SESSION_INFO";
  int64_t state = 1, created_ms = 0;
  if (auth_json_int_member(&jv, "state", &state) && state != 1) return "INVALID_SESSION_INFO";
  if (auth_json_int_member(&jv, "createdAt", &created_ms) &&
      auth_expired_ms(created_ms, FEMU_AUTH_SMS_CODE_TTL_SECONDS, now)) {
    return "INVALID_SESSION_INFO";
  }
  femu_slice_t expected = auth_json_str_member(&jv, "code");
  out->phone = auth_json_str_member(&jv, "phoneNumber");
  if (expected.ptr == NULL || out->phone.ptr == NULL) return "INVALID_SESSION_INFO";
  if (!femu_ct_slice_eq(expected, code)) return "INVALID_CODE";
  out->purpose = auth_json_str_member(&jv, "purpose");
  if (out->purpose.ptr == NULL) out->purpose = femu_slice_from_cstr("");
  out->uid = auth_json_str_member(&jv, "uid");
  out->pending = auth_json_str_member(&jv, "pending");
  out->enrollment_id = auth_json_str_member(&jv, "enrollmentId");
  return NULL;
}

/* --- What the Project's Sign-In Configuration Refuses (identity_toolkit.rs 4966-4980) --- */

static bool auth_body_is(const femu_json_val_t *body, const char *name, const char *want) {
  femu_slice_t v = auth_json_str_member(body, name);
  return v.ptr != NULL && femu_slice_eq(v, femu_slice_from_cstr(want));
}

static bool auth_body_has_id_token(const femu_json_val_t *body) {
  return auth_json_has_non_null(femu_json_object_get(body, femu_slice_from_cstr("idToken")));
}

static bool auth_store_names(const femu_services_t *svc, femu_slice_t key) {
  femu_slice_t found;
  return key.ptr != NULL && femu_btree_get(&svc->auth_store, key, &found);
}

/* `project_provider_denial` (6435) with the project's providers read as `tenant_policy_denial_with_metadata`
 * (9459, not strict) reads a tenant's: a phone code or phone sign-in while phone is off, a password sign-in or
 * reset while email is off, an anonymous sign-up while anonymous is off; then an email link while links are off
 * (email off, or a password required) and a password sign-up while email is off. A password reset mail is still
 * sent while email is off. */
static const char *auth_provider_denial(const auth_sign_in_switches_t *sw, femu_slice_t method, const femu_json_val_t *body) {
  bool sign_up = femu_slice_eq(method, femu_slice_from_cstr("signUp"));
  if (!sw->phone_enabled && (femu_slice_eq(method, femu_slice_from_cstr("sendVerificationCode")) ||
                             femu_slice_eq(method, femu_slice_from_cstr("signInWithPhoneNumber")))) {
    return "OPERATION_NOT_ALLOWED";
  }
  if (!sw->email_enabled && (femu_slice_eq(method, femu_slice_from_cstr("signInWithPassword")) ||
                             femu_slice_eq(method, femu_slice_from_cstr("resetPassword")))) {
    return "PASSWORD_LOGIN_DISABLED";
  }
  bool has_email = auth_json_str_member(body, "email").ptr != NULL;
  bool has_password = auth_json_str_member(body, "password").ptr != NULL;
  bool links_user = auth_body_has_id_token(body);
  if (sign_up && !has_email && !has_password && !links_user && !sw->anonymous_enabled) return "ADMIN_ONLY_OPERATION";
  bool send_oob = femu_slice_eq(method, femu_slice_from_cstr("sendOobCode"));
  if (send_oob && auth_body_is(body, "requestType", "PASSWORD_RESET")) return NULL;
  bool email_link = sw->email_enabled && !sw->password_required;
  if (femu_slice_eq(method, femu_slice_from_cstr("signInWithEmailLink")) && !email_link) return "OPERATION_NOT_ALLOWED";
  if (send_oob && auth_body_is(body, "requestType", "EMAIL_SIGNIN") && !email_link) return "OPERATION_NOT_ALLOWED";
  if (sign_up && has_password && !links_user && !sw->email_enabled) return "OPERATION_NOT_ALLOWED";
  return NULL;
}

/* `request_may_create_end_user` (9599): whether the request would make a new account. A new IdP user is not
 * checked here. */
static bool auth_may_create_end_user(const femu_services_t *svc,
                                     femu_slice_t method,
                                     const femu_json_val_t *body,
                                     femu_i128_t now,
                                     femu_arena_t *arena) {
  if (femu_slice_eq(method, femu_slice_from_cstr("signUp"))) return !auth_body_has_id_token(body);
  if (femu_slice_eq(method, femu_slice_from_cstr("signInWithCustomToken"))) {
    femu_slice_t token = auth_json_str_member(body, "token");
    femu_json_val_t payload;
    femu_slice_t uid;
    if (token.ptr == NULL || auth_custom_token_claims(token, arena, &payload) != NULL ||
        !auth_custom_token_uid(&payload, arena, &uid) || uid.len == 0U) {
      return false;
    }
    return !auth_store_names(svc, auth_uid_key(arena, uid));
  }
  if (auth_body_has_id_token(body)) return false;
  if (femu_slice_eq(method, femu_slice_from_cstr("signInWithEmailLink"))) {
    femu_slice_t email = auth_json_str_member(body, "email");
    return email.ptr != NULL && !auth_store_names(svc, auth_email_key(arena, email));
  }
  if (femu_slice_eq(method, femu_slice_from_cstr("signInWithPhoneNumber"))) {
    femu_slice_t session = auth_json_str_member(body, "sessionInfo");
    femu_slice_t code = auth_json_str_member(body, "code");
    auth_phone_code_t verified;
    if (session.ptr == NULL || code.ptr == NULL || auth_check_phone_code(svc, session, code, now, arena, &verified) != NULL) {
      return false;
    }
    return !auth_store_names(svc, auth_phone_key(arena, verified.phone));
  }
  return false;
}

/* The refusals before an `accounts:` route runs: the project's providers for an end user's request outside a
 * tenant, the client permission `disabledUserSignup` for one that would make an account (`ADMIN_ONLY_OPERATION`,
 * `end_user_client_permission_denial` 9548), and in the strict profile a phone code or an administrator's
 * email-link mail for an address no account holds while sign-up is off (`new_account_code_denial` 9566). */
static const char *auth_config_denial(const femu_services_t *svc,
                                      femu_slice_t method,
                                      bool end_user,
                                      const femu_json_val_t *body,
                                      femu_i128_t now,
                                      femu_arena_t *arena) {
  auth_sign_in_switches_t sw = auth_load_sign_in_switches(svc, arena);
  if (end_user) {
    femu_slice_t tenant = auth_json_str_member(body, "tenantId");
    if (tenant.ptr == NULL || tenant.len == 0U) {
      const char *denial = auth_provider_denial(&sw, method, body);
      if (denial != NULL) return denial;
    }
    if (sw.disabled_user_signup && auth_may_create_end_user(svc, method, body, now, arena)) return "ADMIN_ONLY_OPERATION";
  }
  if (svc->profile.kind != FEMU_PROFILE_STRICT || !sw.disabled_user_signup || auth_body_has_id_token(body)) return NULL;
  if (end_user && femu_slice_eq(method, femu_slice_from_cstr("sendVerificationCode"))) {
    femu_slice_t phone = auth_json_str_member(body, "phoneNumber");
    if (phone.ptr != NULL && !auth_store_names(svc, auth_phone_key(arena, phone))) return "ADMIN_ONLY_OPERATION";
  }
  if (!end_user && femu_slice_eq(method, femu_slice_from_cstr("sendOobCode")) &&
      auth_body_is(body, "requestType", "EMAIL_SIGNIN")) {
    femu_slice_t email = auth_json_str_member(body, "email");
    if (email.ptr != NULL && !auth_store_names(svc, auth_email_key(arena, email))) return "ADMIN_ONLY_OPERATION";
  }
  return NULL;
}

/* `absolute_uri_host` (identity_toolkit.rs 16098): the host of an absolute URI (a scheme of a letter then letters,
 * digits, `+`, `-` or `.`), without user info, port or brackets; `false` for none or an empty one. */
static bool auth_uri_is_absolute(femu_slice_t uri) {
  size_t colon = 0U;
  while (colon < uri.len && uri.ptr[colon] != (uint8_t)':') colon++;
  if (colon == 0U || colon == uri.len) return false;
  for (size_t i = 0U; i < colon; i++) {
    uint8_t c = uri.ptr[i];
    bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    bool digit = c >= '0' && c <= '9';
    if (i == 0U ? !alpha : !(alpha || digit || c == '+' || c == '-' || c == '.')) return false;
  }
  return true;
}

static bool auth_absolute_uri_host(femu_slice_t uri, femu_slice_t *out_host) {
  if (!auth_uri_is_absolute(uri)) return false;
  size_t start = 0U;
  bool found = false;
  for (size_t i = 0U; i + 2U < uri.len; i++) {
    if (uri.ptr[i] == ':' && uri.ptr[i + 1U] == '/' && uri.ptr[i + 2U] == '/') {
      start = i + 3U;
      found = true;
      break;
    }
  }
  if (!found) return false;
  size_t end = start;
  while (end < uri.len && uri.ptr[end] != '/' && uri.ptr[end] != '\\' && uri.ptr[end] != '?' && uri.ptr[end] != '#') end++;
  size_t host_start = start;
  for (size_t i = start; i < end; i++) {
    if (uri.ptr[i] == '@') host_start = i + 1U;
  }
  size_t host_end = end;
  if (host_start < end && uri.ptr[host_start] == '[') {
    size_t close = host_start + 1U;
    while (close < end && uri.ptr[close] != ']') close++;
    if (close == end) return false;
    host_start++;
    host_end = close;
  } else {
    for (size_t i = host_start; i < end; i++) {
      if (uri.ptr[i] == ':') {
        host_end = i;
        break;
      }
    }
  }
  if (host_end == host_start) return false;
  *out_host = femu_slice_from_bytes(uri.ptr + host_start, host_end - host_start);
  return true;
}

/* A listed code's place: the sequence number its session names (`vsess-<seq>-...`), then its key. */
typedef struct {
  uint64_t seq;
  size_t index;
} auth_seq_order_t;

static uint64_t auth_session_seq(femu_slice_t session) {
  uint64_t seq = 0U;
  for (size_t i = 6U; session.len > 6U && memcmp(session.ptr, "vsess-", 6U) == 0 && i < session.len && i < 26U; i++) {
    if (session.ptr[i] < (uint8_t)'0' || session.ptr[i] > (uint8_t)'9') break;
    seq = seq * 10U + (uint64_t)(session.ptr[i] - (uint8_t)'0');
  }
  return seq;
}

static int cmp_auth_seq_order(const void *a, const void *b) {
  const auth_seq_order_t *x = (const auth_seq_order_t *)a;
  const auth_seq_order_t *y = (const auth_seq_order_t *)b;
  if (x->seq != y->seq) return x->seq < y->seq ? -1 : 1;
  return x->index < y->index ? -1 : (x->index > y->index ? 1 : 0);
}

/* --- Pending Sign-Ins --- */

/* The key of a pending credential, drawn like a generated uid: base64url of HMAC-SHA256 over the sequence
 * number under the instance's CSPRNG secret, so one cannot be predicted from another. */
static bool auth_pending_key(const femu_services_t *svc, uint64_t seq, femu_arena_t *arena, femu_slice_t *out_key) {
  uint8_t msg[32];
  uint8_t mac[32];
  memcpy(msg, "femu-mfa-pending", 16U);
  femu_tx_pack_u64_be(msg + 16U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 24U, seq);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  return femu_base64url_encode(femu_slice_from_bytes(mac, FEMU_AUTH_PENDING_KEY_BYTES), arena, out_key) == FEMU_CRYPTO_OK &&
         out_key->len == FEMU_AUTH_PENDING_KEY_CHARS;
}

/* `mfaPendingCredential`: the account's uid in base64url, a dot, and the key. */
static bool auth_pending_credential(femu_slice_t uid, femu_slice_t key, femu_arena_t *arena, femu_slice_t *out) {
  femu_slice_t b64_uid;
  if (femu_base64url_encode(uid, arena, &b64_uid) != FEMU_CRYPTO_OK) return false;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, b64_uid.len + key.len + 2U);
  (void)femu_sbuf_put(&b, b64_uid.ptr, b64_uid.len);
  (void)femu_sbuf_put_byte(&b, '.');
  (void)femu_sbuf_put(&b, key.ptr, key.len);
  return femu_sbuf_finish_arena(&b, out);
}

/* The account a credential names and its key; `false` for text that is no credential. */
static bool auth_parse_pending_credential(femu_slice_t cred, femu_arena_t *arena, femu_slice_t *out_uid, femu_slice_t *out_key) {
  if (cred.len == 0U || cred.len > FEMU_AUTH_MAX_PENDING_CREDENTIAL_BYTES) return false;
  const uint8_t *dot = (const uint8_t *)memchr(cred.ptr, '.', cred.len);
  if (dot == NULL || dot == cred.ptr) return false;
  size_t uid_len = (size_t)(dot - cred.ptr);
  *out_key = femu_slice_from_bytes(dot + 1, cred.len - uid_len - 1U);
  if (out_key->len != FEMU_AUTH_PENDING_KEY_CHARS) return false;
  return femu_base64url_decode(femu_slice_from_bytes(cred.ptr, uid_len), arena, out_uid) == FEMU_CRYPTO_OK &&
         out_uid->len > 0U;
}

/* Whether `u` holds a live pending sign-in of key `key`, and the first factor's provider it began with. Every
 * entry is compared, in constant time. */
static bool auth_find_pending(const auth_user_rec_t *u, femu_slice_t key, femu_i128_t now, femu_slice_t *out_provider) {
  bool found = false;
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    const femu_json_val_t *p = &u->mfa_pending->u.array_val.items[i];
    int64_t at = 0;
    femu_slice_t k = auth_json_str_member(p, "key");
    if (k.ptr == NULL || !auth_json_int_member(p, "at", &at)) continue;
    if (femu_ct_slice_eq(k, key) && !auth_expired_ms(at, FEMU_AUTH_PENDING_SIGN_IN_TTL_SECONDS, now)) {
      found = true;
      *out_provider = auth_json_str_member(p, "provider");
    }
  }
  return found;
}

/* Attributes are tied to the verified pending credential, not the account. */
static bool auth_pending_attributes(const auth_user_rec_t *u, femu_slice_t key, femu_arena_t *arena,
                                    const femu_json_val_t **out) {
  const femu_json_val_t *encoded = NULL;
  *out = NULL;
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    const femu_json_val_t *p = &u->mfa_pending->u.array_val.items[i];
    femu_slice_t k = auth_json_str_member(p, "key");
    if (k.ptr != NULL && femu_ct_slice_eq(k, key)) {
      encoded = femu_json_object_get(p, femu_slice_from_cstr("attributes64"));
      const femu_json_val_t *legacy = femu_json_object_get(p, femu_slice_from_cstr("attributes"));
      *out = legacy != NULL && legacy->kind == FEMU_JSON_OBJECT ? legacy : NULL;
    }
  }
  if (encoded == NULL) return true;
  if (encoded->kind != FEMU_JSON_STRING) return false;
  femu_slice_t text;
  if (femu_base64url_decode(encoded->u.str_val, arena, &text) != FEMU_CRYPTO_OK) return false;
  femu_json_val_t *attributes = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(*attributes));
  if (attributes == NULL || femu_json_parse(text, arena, attributes) != FEMU_JSON_OK || attributes->kind != FEMU_JSON_OBJECT) return false;
  *out = attributes;
  return true;
}

static bool auth_pending_blocking_ctx(const auth_user_rec_t *u, femu_slice_t key, femu_slice_t provider,
                                      femu_arena_t *arena, femu_slice_t *out) {
  const femu_json_val_t *encoded = NULL;
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    const femu_json_val_t *p = &u->mfa_pending->u.array_val.items[i];
    femu_slice_t k = auth_json_str_member(p, "key");
    if (k.ptr != NULL && femu_ct_slice_eq(k, key)) {
      encoded = femu_json_object_get(p, femu_slice_from_cstr("blockingCtx64"));
    }
  }
  if (encoded == NULL) {
    femu_slice_t empty = femu_slice_from_cstr("");
    return auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeSignIn",
                                       provider, empty, empty, empty, empty, out);
  }
  if (encoded->kind != FEMU_JSON_STRING) return false;
  femu_slice_t decoded;
  if (femu_base64url_decode(encoded->u.str_val, arena, &decoded) != FEMU_CRYPTO_OK) return false;
  *out = decoded;
  return true;
}

static int64_t auth_totp_period_secs(const femu_services_t *svc) {
  return (svc != NULL && svc->profile.auth_totp_period_seconds > 0U) ? (int64_t)svc->profile.auth_totp_period_seconds
                                                                     : (int64_t)FEMU_AUTH_TOTP_PERIOD_SECONDS;
}

static uint32_t auth_totp_digits_count(const femu_services_t *svc) {
  return (svc != NULL && svc->profile.auth_totp_digits >= 6U) ? (uint32_t)svc->profile.auth_totp_digits
                                                              : (uint32_t)FEMU_AUTH_TOTP_DIGITS;
}

static int64_t auth_totp_ttl_secs(const femu_services_t *svc) {
  return (svc != NULL && svc->profile.auth_totp_enrollment_session_ttl_seconds > 0)
             ? svc->profile.auth_totp_enrollment_session_ttl_seconds
             : FEMU_AUTH_TOTP_SESSION_TTL_SECONDS;
}

static size_t auth_live_pending_signins_count(const auth_user_rec_t *u, femu_i128_t now) {
  size_t n = 0U;
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    int64_t at = 0;
    if (auth_json_int_member(&u->mfa_pending->u.array_val.items[i], "at", &at) &&
        !auth_expired_ms(at, FEMU_AUTH_PENDING_SIGN_IN_TTL_SECONDS, now)) {
      n++;
    }
  }
  return n;
}

/* The account's live pending second-factor sessions (`MfaState::pending_count`): its unfinished sign-ins and its
 * open TOTP enrollments. */
static size_t auth_live_pending_count(const femu_services_t *svc, const auth_user_rec_t *u, femu_i128_t now) {
  size_t n = auth_live_pending_signins_count(u, now);
  int64_t totp_ttl = auth_totp_ttl_secs(svc);
  for (size_t i = 0U; u->mfa_totp_enroll != NULL && i < u->mfa_totp_enroll->u.array_val.count; i++) {
    if (!auth_totp_entry_expired(&u->mfa_totp_enroll->u.array_val.items[i], totp_ttl, now)) {
      n++;
    }
  }
  return n;
}

/* Rewrites the account's pending sign-ins: the live ones without `drop_key`, and a new one of `add_key` (when
 * not empty) begun now with `add_provider`. */
static bool auth_pending_rebuild_ex(auth_user_rec_t *u,
                                    femu_slice_t drop_key,
                                    femu_slice_t add_key,
                                    femu_slice_t add_provider,
                                    const femu_json_val_t *attributes,
                                    femu_slice_t blocking_ctx,
                                    femu_i128_t now,
                                    femu_arena_t *arena) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 128U);
  size_t n = 0U;
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    const femu_json_val_t *p = &u->mfa_pending->u.array_val.items[i];
    int64_t at = 0;
    femu_slice_t k = auth_json_str_member(p, "key");
    if (k.ptr == NULL || !auth_json_int_member(p, "at", &at) ||
        auth_expired_ms(at, FEMU_AUTH_PENDING_SIGN_IN_TTL_SECONDS, now) ||
        (drop_key.len > 0U && femu_ct_slice_eq(k, drop_key))) {
      continue;
    }
    femu_slice_t text;
    if (femu_json_write(p, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put(&b, text.ptr, text.len);
  }
  if (add_key.len > 0U) {
    char at_buf[48];
    int an = snprintf(at_buf, sizeof(at_buf), ",\"at\":%" PRId64 ",\"provider\":", auth_instant_millis(now));
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_puts(&b, "{\"key\":");
    (void)femu_sbuf_put_json_str(&b, add_key);
    (void)femu_sbuf_put(&b, at_buf, (size_t)an);
    (void)femu_sbuf_put_json_str(&b, add_provider);
    if (attributes != NULL) {
      femu_slice_t text, encoded;
      if (femu_json_write(attributes, arena, &text) != FEMU_JSON_OK ||
          femu_base64url_encode(text, arena, &encoded) != FEMU_CRYPTO_OK) {
        femu_sbuf_free(&b);
        return false;
      }
      (void)femu_sbuf_puts(&b, ",\"attributes64\":");
      (void)femu_sbuf_put_json_str(&b, encoded);
    }
    if (blocking_ctx.len > 0U) {
      femu_slice_t encoded;
      if (femu_base64url_encode(blocking_ctx, arena, &encoded) != FEMU_CRYPTO_OK) {
        femu_sbuf_free(&b);
        return false;
      }
      (void)femu_sbuf_puts(&b, ",\"blockingCtx64\":");
      (void)femu_sbuf_put_json_str(&b, encoded);
    }
    (void)femu_sbuf_put_byte(&b, '}');
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (n == 0U) {
    femu_sbuf_free(&b);
    u->mfa_pending_json = femu_slice_from_cstr("");
    return true;
  }
  return femu_sbuf_finish_arena(&b, &u->mfa_pending_json);
}

static bool auth_pending_rebuild(auth_user_rec_t *u,
                                 femu_slice_t drop_key,
                                 femu_slice_t add_key,
                                 femu_slice_t add_provider,
                                 const femu_json_val_t *attributes,
                                 femu_i128_t now,
                                 femu_arena_t *arena) {
  return auth_pending_rebuild_ex(u, drop_key, add_key, add_provider, attributes,
                                 femu_slice_from_bytes(NULL, 0U), now, arena);
}

/* --- Enrolled Factors --- */

/* The enrolled phone factor of id `enrollment_id`, or NULL. */
static const femu_json_val_t *auth_find_phone_factor(const auth_user_rec_t *u, femu_slice_t enrollment_id) {
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(f, "mfaEnrollmentId");
    if (id.ptr != NULL && femu_slice_eq(id, enrollment_id) && auth_json_str_member(f, "phoneInfo").ptr != NULL) return f;
  }
  return NULL;
}

static bool auth_has_phone_factor_number(const auth_user_rec_t *u, femu_slice_t phone) {
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    femu_slice_t number = auth_json_str_member(&u->mfa_factors->u.array_val.items[i], "phoneInfo");
    if (number.ptr != NULL && femu_slice_eq(number, phone)) return true;
  }
  return false;
}

/* A factor to add to an account: a phone factor, or (with `phone.ptr == NULL`) a TOTP factor of `totp_secret`
 * whose code of step `last_step` was the one that enrolled it. */
typedef struct {
  femu_slice_t enrollment_id;
  femu_slice_t display_name; /* `ptr == NULL` when the request names none */
  femu_slice_t phone;
  femu_slice_t totp_secret;
  uint64_t last_step;
  bool proto_time; /* its time is written as a protobuf Timestamp (production's rules) */
} auth_new_factor_t;

/* Rewrites the account's factors: every one but `drop_id` (`*out_dropped` says whether it was there), then
 * `add` when given, enrolled now. */
static bool auth_factors_rebuild(auth_user_rec_t *u,
                                 femu_slice_t drop_id,
                                 bool *out_dropped,
                                 const auth_new_factor_t *add,
                                 femu_i128_t now,
                                 femu_arena_t *arena) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  size_t n = 0U;
  *out_dropped = false;
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(f, "mfaEnrollmentId");
    if (drop_id.ptr != NULL && id.ptr != NULL && femu_slice_eq(id, drop_id)) {
      *out_dropped = true;
      continue;
    }
    femu_slice_t text;
    if (femu_json_write(f, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put(&b, text.ptr, text.len);
  }
  if (add != NULL) {
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    if (add->phone.ptr != NULL) {
      auth_put_stored_phone_factor(&b, add->enrollment_id, add->display_name, now, add->proto_time, add->phone);
    } else {
      char when[FEMU_RFC3339_MAX_BYTES];
      size_t when_len = 0U;
      if (femu_format_rfc3339(now, add->proto_time, when, &when_len) != FEMU_CLOCK_OK) when_len = 0U;
      auth_put_stored_totp_factor(&b, add->enrollment_id, add->display_name,
                                  femu_slice_from_bytes((const uint8_t *)when, when_len), add->totp_secret, &add->last_step);
    }
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (n == 0U) {
    femu_sbuf_free(&b);
    u->mfa_factors_json = femu_slice_from_cstr("");
    return true;
  }
  return femu_sbuf_finish_arena(&b, &u->mfa_factors_json);
}

/* The provider an account's own tokens name (`id_token_claims`): its password, else its first linked identity,
 * its number, a custom-token sign-in, or none of them. */
static femu_slice_t auth_record_provider(const auth_user_rec_t *u) {
  if (u->password_hash.len > 0U) return femu_slice_from_cstr("password");
  if (u->provider_count > 0U) return u->providers[0].provider_id;
  if (u->phone_number.len > 0U) return femu_slice_from_cstr("phone");
  return femu_slice_from_cstr(u->custom_auth ? "custom" : "anonymous");
}

/* --- TOTP (`totp.rs`, `mfa.rs` `match_code` and `match_step_window`) --- */

/* `totp_enabled`: the project's state is on and so is its TOTP entry. */
static bool auth_totp_enabled(const auth_mfa_config_t *c) {
  return c->state != AUTH_MFA_DISABLED && c->has_totp && c->totp_state != AUTH_MFA_DISABLED;
}

/* `totp_window`: the steps accepted on either side of the current one, the project's when TOTP is on there,
 * else the store's default (from `auth.totp.windowSteps` when configured). */
static unsigned auth_totp_window(const femu_services_t *svc, const auth_mfa_config_t *c) {
  if (auth_totp_enabled(c) && c->adjacent_intervals != FEMU_AUTH_ADJACENT_UNSET) {
    return (unsigned)c->adjacent_intervals;
  }
  return (svc != NULL && svc->profile.auth_totp_configured) ? (unsigned)svc->profile.auth_totp_window_steps
                                                            : FEMU_AUTH_TOTP_DEFAULT_WINDOW;
}

/* Whole Unix seconds of `now`, at least 0 (`time_step` clamps instants before the epoch to step 0). */
static int64_t auth_totp_seconds(femu_i128_t now) {
  femu_timestamp_t ts = femu_services_i128_to_ts(now);
  return ts.seconds > 0 ? ts.seconds : 0;
}

static uint64_t auth_totp_step(const femu_services_t *svc, femu_i128_t now) {
  return (uint64_t)(auth_totp_seconds(now) / auth_totp_period_secs(svc));
}

static void auth_wipe_bytes(uint8_t *p, size_t n) {
  volatile uint8_t *vp = p;
  for (size_t i = 0U; i < n; i++) vp[i] = 0U;
}

/* The base32 secret's raw bytes; `false` for none or a malformed one (which then verifies nothing). */
static bool auth_totp_secret_bytes(femu_slice_t secret_b32, uint8_t raw[64], size_t *out_len) {
  return secret_b32.len > 0U && femu_base32_decode(secret_b32, raw, 64U, out_len) && *out_len > 0U;
}

static uint32_t auth_totp_code_at(const femu_services_t *svc, const uint8_t *raw, size_t raw_len, uint64_t step) {
  return femu_hotp(femu_slice_from_bytes(raw, raw_len), step, auth_totp_digits_count(svc));
}

typedef enum { AUTH_TOTP_NO_MATCH, AUTH_TOTP_REPLAYED, AUTH_TOTP_ACCEPTED } auth_totp_match_t;

/* `match_step_window`: the first step within `window` of the current one whose code is `code` and which comes
 * after `last` (when `has_last`); REPLAYED when only steps at or before `last` match. */
static auth_totp_match_t auth_totp_match(const femu_services_t *svc,
                                         femu_slice_t secret_b32,
                                         unsigned window,
                                         bool has_last,
                                         uint64_t last,
                                         uint32_t code,
                                         femu_i128_t now,
                                         uint64_t *out_step) {
  uint8_t raw[64];
  size_t raw_len = 0U;
  if (!auth_totp_secret_bytes(secret_b32, raw, &raw_len)) return AUTH_TOTP_NO_MATCH;
  uint64_t current = auth_totp_step(svc, now);
  uint64_t low = current >= window ? current - window : 0U;
  uint64_t high = current > UINT64_MAX - window ? UINT64_MAX : current + window;
  bool replayed = false;
  auth_totp_match_t result = AUTH_TOTP_NO_MATCH;
  for (uint64_t step = low;; step++) {
    if (auth_totp_code_at(svc, raw, raw_len, step) == code) {
      if (has_last && step <= last) {
        replayed = true;
      } else {
        *out_step = step;
        result = AUTH_TOTP_ACCEPTED;
        break;
      }
    }
    if (step == high) break;
  }
  auth_wipe_bytes(raw, sizeof(raw));
  if (result == AUTH_TOTP_ACCEPTED) return result;
  return replayed ? AUTH_TOTP_REPLAYED : AUTH_TOTP_NO_MATCH;
}

/* `parse_code`: up to 8 ASCII digits as a string, or a JSON integer that fits 32 bits. */
static bool auth_totp_code(const femu_json_val_t *v, uint32_t *out) {
  if (v == NULL) return false;
  if (v->kind == FEMU_JSON_INT64) {
    if (v->u.int64_val < 0 || v->u.int64_val > (int64_t)UINT32_MAX) return false;
    *out = (uint32_t)v->u.int64_val;
    return true;
  }
  if (v->kind != FEMU_JSON_STRING || v->u.str_val.len == 0U || v->u.str_val.len > 8U) return false;
  uint32_t n = 0U;
  for (size_t i = 0U; i < v->u.str_val.len; i++) {
    uint8_t ch = v->u.str_val.ptr[i];
    if (ch < (uint8_t)'0' || ch > (uint8_t)'9') return false;
    n = n * 10U + (uint32_t)(ch - (uint8_t)'0');
  }
  *out = n;
  return true;
}

/* A factor's `lastStep`, when it has one. */
static bool auth_totp_last_step(const femu_json_val_t *factor, uint64_t *out) {
  int64_t last = 0;
  if (!auth_json_int_member(factor, "lastStep", &last) || last < 0) return false;
  *out = (uint64_t)last;
  return true;
}

/* The enrolled TOTP factor of id `enrollment_id` (one without a number), or NULL. */
static const femu_json_val_t *auth_find_totp_factor(const auth_user_rec_t *u, femu_slice_t enrollment_id) {
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(f, "mfaEnrollmentId");
    if (id.ptr != NULL && femu_slice_eq(id, enrollment_id) && auth_json_str_member(f, "phoneInfo").ptr == NULL) return f;
  }
  return NULL;
}

static size_t auth_totp_factor_count(const auth_user_rec_t *u) {
  size_t n = 0U;
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    if (auth_json_str_member(&u->mfa_factors->u.array_val.items[i], "phoneInfo").ptr == NULL) n++;
  }
  return n;
}

/* Whether a sign-in of an account must ask for one of its factors (store.rs `second_factor_required_for`
 * 4017-4034): always under the emulator's rules; under production's while the scope's MFA is on, and in the project
 * also for an account with a TOTP factor (production skipped only a phone factor; fail closed). A tenant with its
 * MFA off asks for none. */
static bool auth_second_factor_required(const femu_services_t *svc, const auth_user_rec_t *u) {
  if (u->mfa_factors == NULL) return false;
  if (!auth_mfa_production(svc)) return true;
  if (auth_load_mfa_config(svc).state != AUTH_MFA_DISABLED) return true;
  return auth_tenant_current().len == 0U && auth_totp_factor_count(u) > 0U;
}

/* Whether the scope enables SMS second factors (`MfaProjectConfig::sms_enabled`, mfa_config.rs 52-54). */
static bool auth_sms_factors_enabled(const femu_services_t *svc) {
  auth_mfa_config_t c = auth_load_mfa_config(svc);
  return c.state != AUTH_MFA_DISABLED && c.phone_sms;
}

/* Rewrites the account's factors with the TOTP factor `enrollment_id` now last used at `step`. */
static bool auth_factors_with_last_step(auth_user_rec_t *u, femu_slice_t enrollment_id, uint64_t step, femu_arena_t *arena) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[i];
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    femu_slice_t id = auth_json_str_member(f, "mfaEnrollmentId");
    if (id.ptr != NULL && femu_slice_eq(id, enrollment_id) && auth_json_str_member(f, "phoneInfo").ptr == NULL) {
      auth_put_stored_totp_factor(&b, id, auth_json_str_member(f, "displayName"), auth_json_str_member(f, "enrolledAt"),
                                  auth_json_str_member(f, "totpSecret"), &step);
      continue;
    }
    femu_slice_t text;
    if (femu_json_write(f, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put(&b, text.ptr, text.len);
  }
  (void)femu_sbuf_put_byte(&b, ']');
  return femu_sbuf_finish_arena(&b, &u->mfa_factors_json);
}

/* `enroll-` followed by 16 hex digits drawn under the process secret and the sequence's last four decimal digits
 * (`pending_enrollment_id`). */
static bool auth_totp_session_id(const femu_services_t *svc, uint64_t seq, femu_arena_t *arena, femu_slice_t *out) {
  uint8_t msg[33];
  uint8_t mac[32];
  memcpy(msg, "femu-totp-session", 17U);
  femu_tx_pack_u64_be(msg + 17U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 25U, seq);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  char buf[32];
  int n = snprintf(buf, sizeof(buf), "enroll-%02x%02x%02x%02x%02x%02x%02x%02x%04u", mac[0], mac[1], mac[2], mac[3],
                   mac[4], mac[5], mac[6], mac[7], (unsigned)(seq % 10000U));
  *out = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)buf, (size_t)n));
  return out->ptr != NULL;
}

/* The open enrollment session `session` of the account (compared in constant time), expired or not, or NULL. */
static const femu_json_val_t *auth_find_totp_session(const auth_user_rec_t *u, femu_slice_t session) {
  const femu_json_val_t *found = NULL;
  for (size_t i = 0U; u->mfa_totp_enroll != NULL && i < u->mfa_totp_enroll->u.array_val.count; i++) {
    const femu_json_val_t *e = &u->mfa_totp_enroll->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(e, "session");
    if (id.ptr != NULL && femu_ct_slice_eq(id, session)) found = e;
  }
  return found;
}

static __int128 auth_totp_entry_created_ns(const femu_json_val_t *entry) {
  int64_t at = 0, sub_ns = 0;
  (void)auth_json_int_member(entry, "at", &at);
  (void)auth_json_int_member(entry, "atSubNs", &sub_ns);
  return (__int128)at * (__int128)1000000 + (__int128)sub_ns;
}

static bool auth_totp_entry_earlier(const femu_json_val_t *a, const femu_json_val_t *b) {
  __int128 ca = auth_totp_entry_created_ns(a);
  __int128 cb = auth_totp_entry_created_ns(b);
  if (ca != cb) return ca < cb;
  femu_slice_t sa = auth_json_str_member(a, "session");
  femu_slice_t sb = auth_json_str_member(b, "session");
  size_t n = sa.len < sb.len ? sa.len : sb.len;
  int cmp = n > 0U ? memcmp(sa.ptr, sb.ptr, n) : 0;
  if (cmp != 0) return cmp < 0;
  return sa.len < sb.len;
}

/* Rewrites the account's enrollment sessions: the live ones without `drop` (when not empty), and a new one of
 * `add_session` and `add_secret` (when not empty) opened now. Under strict, expired sessions are retained for
 * 86400s and evicted earliest-expired-first (ties broken by session id) to keep pending sign-ins + enrollments
 * within `FEMU_AUTH_MAX_PENDING_PER_USER` (`store.rs:2299`, `mfa.rs:709`). */
static bool auth_totp_sessions_rebuild_ex(const femu_services_t *svc,
                                          auth_user_rec_t *u,
                                          femu_slice_t drop,
                                          femu_slice_t add_session,
                                          femu_slice_t add_secret,
                                          size_t reserve_extra,
                                          femu_i128_t now,
                                          femu_arena_t *arena) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 128U);
  size_t n = 0U;
  int64_t totp_ttl = auth_totp_ttl_secs(svc);
  bool strict_retain = svc != NULL && svc->profile.kind == FEMU_PROFILE_STRICT;
  int64_t retain_grace = strict_retain ? 86400LL : 0LL;
  size_t total_in = u->mfa_totp_enroll != NULL ? u->mfa_totp_enroll->u.array_val.count : 0U;
  size_t live_signins = auth_live_pending_signins_count(u, now);
  size_t used_other = live_signins + reserve_extra + (add_session.len > 0U ? 1U : 0U);
  size_t max_keep = used_other < FEMU_AUTH_MAX_PENDING_PER_USER ? (FEMU_AUTH_MAX_PENDING_PER_USER - used_other) : 0U;
  size_t *keep_idx = NULL;
  bool *keep_exp = NULL;
  size_t keep_cnt = 0U;
  if (total_in > 0U) {
    keep_idx = (size_t *)femu_arena_alloc(arena, total_in * sizeof(size_t));
    keep_exp = (bool *)femu_arena_alloc(arena, total_in * sizeof(bool));
    if (keep_idx == NULL || keep_exp == NULL) {
      femu_sbuf_free(&b);
      return false;
    }
  }
  for (size_t i = 0U; i < total_in; i++) {
    const femu_json_val_t *e = &u->mfa_totp_enroll->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(e, "session");
    if (id.ptr == NULL || auth_totp_entry_expired_grace(e, totp_ttl, retain_grace, now) ||
        (drop.len > 0U && femu_ct_slice_eq(id, drop))) {
      continue;
    }
    keep_idx[keep_cnt] = i;
    keep_exp[keep_cnt] = auth_totp_entry_expired(e, totp_ttl, now);
    keep_cnt++;
  }
  while (keep_cnt > max_keep) {
    size_t victim = keep_cnt;
    for (size_t k = 0U; k < keep_cnt; k++) {
      if (!keep_exp[k]) continue;
      if (victim == keep_cnt ||
          auth_totp_entry_earlier(&u->mfa_totp_enroll->u.array_val.items[keep_idx[k]],
                                  &u->mfa_totp_enroll->u.array_val.items[keep_idx[victim]])) {
        victim = k;
      }
    }
    if (victim == keep_cnt) {
      victim = 0U;
      for (size_t k = 1U; k < keep_cnt; k++) {
        if (auth_totp_entry_earlier(&u->mfa_totp_enroll->u.array_val.items[keep_idx[k]],
                                    &u->mfa_totp_enroll->u.array_val.items[keep_idx[victim]])) {
          victim = k;
        }
      }
    }
    for (size_t k = victim + 1U; k < keep_cnt; k++) {
      keep_idx[k - 1U] = keep_idx[k];
      keep_exp[k - 1U] = keep_exp[k];
    }
    keep_cnt--;
  }
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t k = 0U; k < keep_cnt; k++) {
    const femu_json_val_t *e = &u->mfa_totp_enroll->u.array_val.items[keep_idx[k]];
    femu_slice_t text;
    if (femu_json_write(e, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put(&b, text.ptr, text.len);
  }
  if (add_session.len > 0U) {
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_puts(&b, "{\"session\":");
    (void)femu_sbuf_put_json_str(&b, add_session);
    (void)femu_sbuf_puts(&b, ",\"secret\":");
    (void)femu_sbuf_put_json_str(&b, add_secret);
    femu_timestamp_t nts = femu_services_i128_to_ts(now);
    int64_t sub_ns = (int64_t)(nts.nanos % 1000000U);
    char at_buf[64];
    int an = snprintf(at_buf, sizeof(at_buf), ",\"at\":%" PRId64 ",\"atSubNs\":%" PRId64 "}",
                      auth_instant_millis(now), sub_ns);
    (void)femu_sbuf_put(&b, at_buf, (size_t)an);
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (n == 0U) {
    femu_sbuf_free(&b);
    u->mfa_totp_enroll_json = femu_slice_from_cstr("");
    return true;
  }
  return femu_sbuf_finish_arena(&b, &u->mfa_totp_enroll_json);
}

static bool auth_totp_sessions_rebuild(const femu_services_t *svc,
                                       auth_user_rec_t *u,
                                       femu_slice_t drop,
                                       femu_slice_t add_session,
                                       femu_slice_t add_secret,
                                       femu_i128_t now,
                                       femu_arena_t *arena) {
  return auth_totp_sessions_rebuild_ex(svc, u, drop, add_session, add_secret, 0U, now, arena);
}

/* Stores the account as it now stands. */
bool auth_store_user(femu_services_t *svc, const auth_user_rec_t *u, femu_arena_t *arena) {
  femu_slice_t ujson;
  femu_slice_t uk = auth_uid_key(arena, u->uid);
  if (uk.ptr == NULL || !serialize_stored_user(u, arena, &ujson)) return false;
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    return false;
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  return true;
}

/* One `totpCodes` entry (`emulator_totp_codes`), members in name order. */
static void auth_put_totp_code_entry(const femu_services_t *svc,
                                     femu_sbuf_t *b,
                                     femu_slice_t uid,
                                     femu_slice_t secret_b32,
                                     femu_slice_t enrollment_id, /* `ptr == NULL` for an enrollment session */
                                     femu_slice_t display_name,
                                     bool has_last,
                                     uint64_t last,
                                     unsigned window,
                                     femu_i128_t now) {
  uint8_t raw[64];
  size_t raw_len = 0U;
  uint32_t code = 0U;
  int64_t period = auth_totp_period_secs(svc);
  uint32_t digits = auth_totp_digits_count(svc);
  if (auth_totp_secret_bytes(secret_b32, raw, &raw_len)) {
    code = auth_totp_code_at(svc, raw, raw_len, auth_totp_step(svc, now));
  }
  auth_wipe_bytes(raw, sizeof(raw));
  uint64_t accepted = 0U;
  bool already_used = enrollment_id.ptr != NULL &&
                      auth_totp_match(svc, secret_b32, window, has_last, last, code, now, &accepted) == AUTH_TOTP_REPLAYED;
  int64_t seconds = auth_totp_seconds(now);
  char text[160];
  int n;
  (void)femu_sbuf_put_byte(b, '{');
  if (already_used) {
    __int128 next_start = ((__int128)last + (__int128)1) * (__int128)period;
    __int128 adv = next_start > (__int128)seconds ? (next_start - (__int128)seconds) : (__int128)0;
    uint64_t adv_u64 = adv > (__int128)UINT64_MAX ? UINT64_MAX : (uint64_t)adv;
    n = snprintf(text, sizeof(text), "\"advanceSeconds\":%" PRIu64 ",", adv_u64);
    (void)femu_sbuf_put(b, text, (size_t)n);
  }
  n = snprintf(text, sizeof(text), "\"alreadyUsed\":%s,\"clockRunning\":%s,\"code\":\"%0*u\"",
               already_used ? "true" : "false", svc->auth_clock_frozen ? "false" : "true", (int)digits, (unsigned)code);
  (void)femu_sbuf_put(b, text, (size_t)n);
  if (display_name.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(b, display_name);
  }
  if (enrollment_id.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"mfaEnrollmentId\":");
    (void)femu_sbuf_put_json_str(b, enrollment_id);
  } else {
    (void)femu_sbuf_puts(b, ",\"pendingEnrollment\":true");
  }
  n = snprintf(text, sizeof(text), ",\"periodSeconds\":%" PRId64 ",\"secondsRemaining\":%" PRId64 ",\"uid\":",
               period, period - seconds % period);
  (void)femu_sbuf_put(b, text, (size_t)n);
  (void)femu_sbuf_put_json_str(b, uid);
  (void)femu_sbuf_put_byte(b, '}');
}

static int cmp_auth_slices(const void *a, const void *b) {
  const femu_slice_t *sa = (const femu_slice_t *)a;
  const femu_slice_t *sb = (const femu_slice_t *)b;
  size_t n = sa->len < sb->len ? sa->len : sb->len;
  int c = n > 0U ? memcmp(sa->ptr, sb->ptr, n) : 0;
  if (c != 0) return c;
  return sa->len < sb->len ? -1 : (sa->len > sb->len ? 1 : 0);
}

/* `GET /emulator/v1/projects/{p}[/tenants/{t}]/totpCodes` (`emulator_totp_codes`, codes revealed): accounts in
 * uid order; for each, its TOTP factors in enrollment order and then its open enrollment sessions by session id.
 * Never a secret. */
static bool auth_emulator_totp_codes(const femu_services_t *svc,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  auth_scan_ctx_t sc;
  memset(&sc, 0, sizeof(sc));
  sc.arena = arena;
  sc.pfx = femu_slice_from_cstr("uid/");
  (void)femu_btree_range_scan(&svc->auth_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")}, false, 0U, 0U,
                              auth_scan_cb, &sc);
  if (sc.oom) return auth_reply_oom(arena, AUTH_OUT);
  auth_mfa_config_t config = auth_load_mfa_config(svc);
  unsigned window = auth_totp_window(svc, &config);
  int64_t totp_ttl = auth_totp_ttl_secs(svc);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"totpCodes\":[");
  size_t emitted = 0U;
  for (size_t i = 0U; i < sc.count; i++) {
    femu_json_val_t ju;
    if (femu_auth_parse_stored_user(sc.vals[i], arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) continue;
    auth_user_rec_t u;
    memset(&u, 0, sizeof(u));
    parse_stored_user(&ju, &u);
    for (size_t f = 0U; u.mfa_factors != NULL && f < u.mfa_factors->u.array_val.count; f++) {
      const femu_json_val_t *factor = &u.mfa_factors->u.array_val.items[f];
      femu_slice_t secret = auth_json_str_member(factor, "totpSecret");
      if (auth_json_str_member(factor, "phoneInfo").ptr != NULL || secret.len == 0U) continue;
      uint64_t last = 0U;
      bool has_last = auth_totp_last_step(factor, &last);
      if (emitted++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
      auth_put_totp_code_entry(svc, &b, u.uid, secret, auth_json_str_member(factor, "mfaEnrollmentId"),
                               auth_json_str_member(factor, "displayName"), has_last, last, window, now);
    }
    size_t open = 0U;
    femu_slice_t *ids = NULL;
    if (u.mfa_totp_enroll != NULL) {
      ids = (femu_slice_t *)femu_arena_alloc(arena, (u.mfa_totp_enroll->u.array_val.count + 1U) * sizeof(femu_slice_t));
      if (ids == NULL) return auth_reply_oom(arena, AUTH_OUT);
      for (size_t e = 0U; e < u.mfa_totp_enroll->u.array_val.count; e++) {
        const femu_json_val_t *entry = &u.mfa_totp_enroll->u.array_val.items[e];
        femu_slice_t id = auth_json_str_member(entry, "session");
        if (id.ptr == NULL || auth_totp_entry_expired(entry, totp_ttl, now)) {
          continue;
        }
        ids[open++] = id;
      }
      qsort(ids, open, sizeof(ids[0]), cmp_auth_slices);
    }
    for (size_t e = 0U; e < open; e++) {
      const femu_json_val_t *entry = auth_find_totp_session(&u, ids[e]);
      if (entry == NULL) continue;
      if (emitted++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
      auth_put_totp_code_entry(svc, &b, u.uid, auth_json_str_member(entry, "secret"), femu_slice_from_bytes(NULL, 0U),
                               femu_slice_from_bytes(NULL, 0U), false, 0U, window, now);
    }
  }
  (void)femu_sbuf_puts(&b, "]}");
  return auth_reply_json_ok(&b, arena, AUTH_OUT);
}

/* --- Shared Steps --- */

/* The session of an enrollment request (`verify_enrollment_session`) or of a withdrawal
 * (`verify_honouring_legacy`): the account and the first factor its token names. The enrollment routes refuse a
 * missing token as an invalid one. NULL when it holds; "" when out of memory. */
static const char *auth_mfa_session(const femu_services_t *svc,
                                    femu_slice_t project,
                                    const femu_json_val_t *jb,
                                    bool missing_is_invalid,
                                    femu_i128_t now,
                                    femu_arena_t *arena,
                                    auth_user_rec_t *out_user,
                                    femu_slice_t *out_provider) {
  const femu_json_val_t *jtok = femu_json_object_get(jb, femu_slice_from_cstr("idToken"));
  if (jtok == NULL || jtok->kind == FEMU_JSON_NULL) return missing_is_invalid ? "INVALID_ID_TOKEN" : "MISSING_ID_TOKEN";
  if (jtok->kind != FEMU_JSON_STRING) return "INVALID_ID_TOKEN";
  femu_slice_t uid;
  const char *token_err = "INVALID_ID_TOKEN";
  if (!auth_verify_account_token(svc, project, jtok->u.str_val, now, arena, &uid, &token_err)) return token_err;
  bool found = false;
  if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, out_user, NULL)) return "";
  if (!found) return "USER_NOT_FOUND";
  *out_provider = auth_id_token_sign_in_provider(svc, jtok->u.str_val, arena);
  return NULL;
}

/* `phone_enrollment_refusal`: a first factor that cannot carry a second one, an unverified address (when
 * required), and for a number, one that is no E.164 number or one already enrolled. */
static const char *auth_phone_enrollment_refusal(femu_slice_t provider,
                                                 const auth_user_rec_t *u,
                                                 const femu_slice_t *phone,
                                                 bool require_verified_email) {
  static const char *const kIneligible[] = {"anonymous", "phone", "custom", "gc.apple.com"};
  for (size_t i = 0U; i < sizeof(kIneligible) / sizeof(kIneligible[0]); i++) {
    if (femu_slice_eq(provider, femu_slice_from_cstr(kIneligible[i]))) {
      return "UNSUPPORTED_FIRST_FACTOR : MFA is not available for the given first factor.";
    }
  }
  if (require_verified_email && !u->email_verified) {
    return "UNVERIFIED_EMAIL : Need to verify email first before enrolling second factors.";
  }
  if (phone != NULL) {
    if (!auth_phone_is_e164(*phone)) return "INVALID_PHONE_NUMBER : Invalid format.";
    if (auth_has_phone_factor_number(u, *phone)) {
      return "SECOND_FACTOR_EXISTS : Phone number already enrolled as second factor for this account.";
    }
  }
  return NULL;
}

/* Stores a new phone code and answers its session as `{"<member>":{"sessionInfo":...}}`; the code itself is
 * read from the emulator's list, never from the answer. */
static bool auth_send_mfa_code(femu_services_t *svc,
                               femu_slice_t phone,
                               const auth_code_purpose_t *purpose,
                               const char *member,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  femu_slice_t session, key, val, phone_code;
  if (!auth_draw_phone_code(svc, phone, purpose, now, arena, &session, &key, &val, &phone_code)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 96U);
  (void)femu_sbuf_puts(&b, "{\"");
  (void)femu_sbuf_puts(&b, member);
  (void)femu_sbuf_puts(&b, "\":{\"sessionInfo\":");
  (void)femu_sbuf_put_json_str(&b, session);
  (void)femu_sbuf_puts(&b, "}}");
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (femu_btree_upsert(&staged, key, val, NULL) != FEMU_STORE_OK || !femu_sbuf_finish_arena(&b, out_body)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  svc->next_oob_seq++;
  if (svc->auth_log_action_codes_active) {
    const char *verb = (purpose != NULL && purpose->purpose != NULL && strcmp(purpose->purpose, "mfa-signin") == 0)
                           ? "To sign in with MFA using"
                           : "To enroll MFA with";
    auth_log_notice(svc, "%s %.*s, use the code %.*s.\n", verb, (int)phone.len, (const char *)phone.ptr,
            (int)phone_code.len, (const char *)phone_code.ptr);
    fflush(stdout);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* Stores the account (removing the code `consumed_key` when given) and answers its new tokens, as the
 * multi-factor routes do (`token_only_response`): `{idToken, refreshToken}`, and `expiresIn` too for a
 * withdrawal. */
static bool auth_commit_and_reply_tokens(femu_services_t *svc,
                                         femu_slice_t project_id,
                                         auth_user_rec_t *u,
                                         femu_slice_t consumed_key,
                                         const femu_json_val_t *session_claims,
                                         const femu_json_val_t *attributes,
                                         femu_slice_t provider,
                                         const auth_second_factor_t *second_factor,
                                         bool with_expires_in,
                                         femu_i128_t now,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  auth_mark_token_issued(u, now);
  femu_slice_t ujson, id_tok, ref_tok;
  femu_slice_t uk = auth_uid_key(arena, u->uid);
  if (uk.ptr == NULL || !serialize_stored_user(u, arena, &ujson) ||
      !issue_user_tokens(svc, project_id, u, session_claims, attributes, provider, second_factor, false, NULL, now, arena, &id_tok,
                         &ref_tok)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (attributes != NULL) {
    femu_svc_err_t err = auth_oidc_refresh_stage(svc, &staged, project_id, u, provider, attributes, session_claims, second_factor, now, arena, &ref_tok);
    if (err != FEMU_SVC_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(err, arena, AUTH_OUT);
    }
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, id_tok.len + ref_tok.len + 64U);
  (void)femu_sbuf_puts(&b, "{\"idToken\":");
  (void)femu_sbuf_put_json_str(&b, id_tok);
  (void)femu_sbuf_puts(&b, ",\"refreshToken\":");
  (void)femu_sbuf_put_json_str(&b, ref_tok);
  if (with_expires_in) (void)femu_sbuf_puts(&b, ",\"expiresIn\":\"3600\"");
  (void)femu_sbuf_put_byte(&b, '}');
  if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
      (consumed_key.len > 0U && femu_btree_remove(&staged, consumed_key, NULL) != FEMU_STORE_OK) ||
      !femu_sbuf_finish_arena(&b, out_body)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* --- First Factor Done, Second Factor Required (`finish_sign_in_with_attributes_and_credentials`) --- */

/* A first factor verified for an account with enrolled factors: no token, a pending credential and the
 * factors with each number hidden but its last four digits. `prefix` opens the answer with the route's own
 * members; `staged` is a fork of the store holding the first factor's own changes (a spent code, a linked
 * identity), adopted with the account or destroyed. Refused when the account already holds
 * FEMU_AUTH_MAX_PENDING_PER_USER live pending sign-ins. */
static bool auth_begin_second_factor_staged_ex(femu_services_t *svc,
                                               auth_user_rec_t *u,
                                               femu_slice_t provider,
                                               const femu_json_val_t *attributes,
                                               femu_slice_t blocking_ctx,
                                               femu_slice_t prefix,
                                               femu_cow_btree_t *staged,
                                               femu_i128_t now,
                                               femu_arena_t *arena,
                                               uint16_t *out_status,
                                               const char **out_reason,
                                               const char **out_content_type,
                                               femu_slice_t *out_body) {
  if (auth_live_pending_count(svc, u, now) >= FEMU_AUTH_MAX_PENDING_PER_USER) {
    femu_btree_destroy(staged);
    return auth_reply_invalid(arena, "QUOTA_EXCEEDED : too many pending second-factor sessions for this user", AUTH_OUT);
  }
  if (u->mfa_totp_enroll != NULL &&
      !auth_totp_sessions_rebuild_ex(svc, u, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U),
                                     femu_slice_from_bytes(NULL, 0U), 1U, now, arena)) {
    femu_btree_destroy(staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_slice_t key, cred, ujson;
  femu_slice_t uk = auth_uid_key(arena, u->uid);
  if (uk.ptr == NULL || !auth_pending_key(svc, svc->next_oob_seq, arena, &key) ||
      !auth_pending_credential(u->uid, key, arena, &cred) ||
      !auth_pending_rebuild_ex(u, femu_slice_from_cstr(""), key, provider, attributes, blocking_ctx, now, arena) ||
      !serialize_stored_user(u, arena, &ujson)) {
    femu_btree_destroy(staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_put(&b, prefix.ptr, prefix.len);
  (void)femu_sbuf_puts(&b, ",\"localId\":");
  (void)femu_sbuf_put_json_str(&b, u->uid);
  auth_put_optional_str(&b, ",\"email\":", u->email);
  auth_put_optional_str(&b, ",\"profilePicture\":", u->photo_url);
  (void)femu_sbuf_puts(&b, ",\"mfaPendingCredential\":");
  (void)femu_sbuf_put_json_str(&b, cred);
  (void)femu_sbuf_puts(&b, ",\"mfaInfo\":");
  auth_put_mfa_info(&b, u->mfa_factors, true);
  (void)femu_sbuf_put_byte(&b, '}');
  if (femu_btree_upsert(staged, uk, ujson, NULL) != FEMU_STORE_OK || !femu_sbuf_finish_arena(&b, out_body)) {
    femu_btree_destroy(staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, staged);
  svc->next_oob_seq++;
  if (svc->auth_log_action_codes_active && svc->profile.auth_totp_reveal_codes &&
      u->mfa_factors != NULL && u->mfa_factors->kind == FEMU_JSON_ARRAY) {
    uint64_t step = auth_totp_step(svc, now);
    int64_t period = auth_totp_period_secs(svc);
    femu_timestamp_t ts = femu_services_i128_to_ts(now);
    int64_t rem = period - (ts.seconds >= 0 ? (ts.seconds % period) : 0);
    unsigned digs = (unsigned)auth_totp_digits_count(svc);
    femu_slice_t tenant = auth_tenant_current();
    for (size_t fi = 0U; fi < u->mfa_factors->u.array_val.count; fi++) {
      const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[fi];
      if (f->kind != FEMU_JSON_OBJECT) continue;
      femu_slice_t secret = auth_json_str_member(f, "totpSecret");
      if (secret.len == 0U) continue;
      uint8_t dec_raw[FEMU_AUTH_TOTP_SECRET_BYTES];
      size_t dec_len = 0U;
      if (!femu_base32_decode(secret, dec_raw, sizeof(dec_raw), &dec_len)) continue;
      uint32_t tcode = auth_totp_code_at(svc, dec_raw, dec_len, step);
      auth_wipe_bytes(dec_raw, sizeof(dec_raw));
      femu_slice_t fid = auth_json_str_member(f, "mfaEnrollmentId");
      if (tenant.len > 0U) {
        auth_log_notice(svc, "To sign in with TOTP MFA as user %.*s (tenant %.*s) factor %.*s, use the code %0*u (%" PRId64 "s left).\n",
                (int)u->uid.len, (const char *)u->uid.ptr,
                (int)tenant.len, (const char *)tenant.ptr,
                (int)fid.len, (const char *)fid.ptr,
                (int)digs, (unsigned)tcode, rem);
      } else {
        auth_log_notice(svc, "To sign in with TOTP MFA as user %.*s factor %.*s, use the code %0*u (%" PRId64 "s left).\n",
                (int)u->uid.len, (const char *)u->uid.ptr,
                (int)fid.len, (const char *)fid.ptr,
                (int)digs, (unsigned)tcode, rem);
      }
      fflush(stdout);
    }
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

static bool auth_begin_second_factor_staged(femu_services_t *svc,
                                            auth_user_rec_t *u,
                                            femu_slice_t provider,
                                            const femu_json_val_t *attributes,
                                            femu_slice_t prefix,
                                            femu_cow_btree_t *staged,
                                            femu_i128_t now,
                                            femu_arena_t *arena,
                                            uint16_t *out_status,
                                            const char **out_reason,
                                            const char **out_content_type,
                                            femu_slice_t *out_body) {
  return auth_begin_second_factor_staged_ex(svc, u, provider, attributes, femu_slice_from_bytes(NULL, 0U), prefix,
                                            staged, now, arena, AUTH_OUT);
}

/* As `auth_begin_second_factor_staged`, with `consumed_key` (when not empty) the first factor's code, spent
 * with it. */
static bool auth_begin_second_factor(femu_services_t *svc,
                                     auth_user_rec_t *u,
                                     femu_slice_t provider,
                                     femu_slice_t prefix,
                                     femu_slice_t consumed_key,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (consumed_key.len > 0U && femu_btree_remove(&staged, consumed_key, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  return auth_begin_second_factor_staged(svc, u, provider, NULL, prefix, &staged, now, arena, AUTH_OUT);
}

/* --- `POST /v2/accounts/mfaEnrollment:{start,finalize,withdraw}` --- */

static bool auth_mfa_enrollment_start(femu_services_t *svc,
                                      const femu_json_val_t *jb,
                                      femu_slice_t project_id,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body) {
  auth_user_rec_t u;
  femu_slice_t provider;
  const char *refusal = auth_mfa_session(svc, project_id, jb, true, now, arena, &u, &provider);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  const femu_json_val_t *jphone = femu_json_object_get(jb, femu_slice_from_cstr("phoneEnrollmentInfo"));
  if (jphone != NULL) {
    /* Production refuses a phone factor while the scope does not enable SMS second factors (13408-13414); a tenant
     * is judged by its own configuration, not the project's. */
    if (auth_mfa_production(svc) && !auth_sms_factors_enabled(svc)) {
      return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED : SMS based MFA not enabled.", AUTH_OUT);
    }
    femu_slice_t number = auth_json_str_member(jphone, "phoneNumber");
    if (number.ptr == NULL) number = femu_slice_from_cstr("");
    refusal = auth_phone_enrollment_refusal(provider, &u, &number, true);
    if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
    auth_code_purpose_t purpose = {"enroll", u.uid, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U)};
    return auth_send_mfa_code(svc, number, &purpose, "phoneSessionInfo", now, arena, AUTH_OUT);
  }
  if (femu_json_object_get(jb, femu_slice_from_cstr("totpEnrollmentInfo")) == NULL) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : totpEnrollmentInfo or phoneEnrollmentInfo is required", AUTH_OUT);
  }
  /* TOTP is on when the project's `mfa` config enables it (production). The fireemu `auth.totp` extension turns
   * it on too under the emulator profile (`mfa_enrollment_start` 13443-13452). */
  auth_mfa_config_t config = auth_load_mfa_config(svc);
  bool totp_extension = svc->profile.auth_totp_configured && svc->profile.kind != FEMU_PROFILE_STRICT;
  if (!totp_extension && !auth_totp_enabled(&config)) {
    /* Production's words under strict, the official emulator's otherwise (`mfa_enrollment_start` 13443-13452). */
    return auth_reply_invalid(arena, svc->profile.kind == FEMU_PROFILE_STRICT ? "OPERATION_NOT_ALLOWED : TOTP based MFA not enabled."
                                                                               : "INVALID_ARGUMENT : ((Missing phoneEnrollmentInfo.))",
                              AUTH_OUT);
  }
  refusal = auth_phone_enrollment_refusal(provider, &u, NULL, true);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
  if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
  if (auth_totp_factor_count(&u) >= FEMU_AUTH_MAX_TOTP_FACTORS_PER_USER) {
    return auth_reply_invalid(arena, "SECOND_FACTOR_EXISTS", AUTH_OUT);
  }
  if (auth_live_pending_count(svc, &u, now) >= FEMU_AUTH_MAX_PENDING_PER_USER) {
    return auth_reply_invalid(arena, "QUOTA_EXCEEDED : too many pending second-factor sessions for this user", AUTH_OUT);
  }
  uint8_t raw[FEMU_AUTH_TOTP_SECRET_BYTES];
  femu_slice_t secret, session;
  if (!femu_crypto_random_bytes(raw, sizeof(raw))) {
    return auth_reply_backend_error(AUTH_OUT);
  }
  bool encoded = femu_base32_encode(femu_slice_from_bytes(raw, sizeof(raw)), arena, &secret) == FEMU_CRYPTO_OK;
  auth_wipe_bytes(raw, sizeof(raw));
  if (!encoded || !auth_totp_session_id(svc, svc->next_oob_seq, arena, &session) ||
      !auth_totp_sessions_rebuild(svc, &u, femu_slice_from_bytes(NULL, 0U), session, secret, now, arena)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  /* The session's end, truncated to microseconds, with the shortest fraction (`finalizeEnrollmentTime`). */
  femu_timestamp_t ts = femu_services_i128_to_ts(now);
  char ends[FEMU_RFC3339_MAX_BYTES];
  size_t ends_len = 0U;
  int64_t totp_ttl = auth_totp_ttl_secs(svc);
  int64_t end_secs = (ts.seconds <= INT64_MAX - totp_ttl) ? (ts.seconds + totp_ttl) : INT64_MAX;
  if (femu_format_rfc3339(femu_i128_from_sec_nanos(end_secs, (ts.nanos / 1000U) * 1000U),
                          true, ends, &ends_len) != FEMU_CLOCK_OK) {
    ends_len = 0U;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"totpSessionInfo\":{\"finalizeEnrollmentTime\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_bytes((const uint8_t *)ends, ends_len));
  char meta[96];
  int mn = snprintf(meta, sizeof(meta), ",\"hashingAlgorithm\":\"SHA1\",\"periodSec\":%" PRId64 ",\"sessionInfo\":",
                    auth_totp_period_secs(svc));
  (void)femu_sbuf_put(&b, meta, (size_t)mn);
  (void)femu_sbuf_put_json_str(&b, session);
  (void)femu_sbuf_puts(&b, ",\"sharedSecretKey\":");
  (void)femu_sbuf_put_json_str(&b, secret);
  mn = snprintf(meta, sizeof(meta), ",\"verificationCodeLength\":%u}}", (unsigned)auth_totp_digits_count(svc));
  (void)femu_sbuf_put(&b, meta, (size_t)mn);
  femu_slice_t resp_body;
  if (!femu_sbuf_finish_arena(&b, &resp_body)) return auth_reply_oom(arena, AUTH_OUT);
  if (!auth_store_user(svc, &u, arena)) return auth_reply_oom(arena, AUTH_OUT);
  svc->next_oob_seq++;
  if (svc->auth_log_action_codes_active && svc->profile.auth_totp_reveal_codes) {
    uint8_t dec_raw[FEMU_AUTH_TOTP_SECRET_BYTES];
    size_t dec_len = 0U;
    if (femu_base32_decode(secret, dec_raw, sizeof(dec_raw), &dec_len)) {
      uint64_t step = auth_totp_step(svc, now);
      uint32_t tcode = auth_totp_code_at(svc, dec_raw, dec_len, step);
      auth_wipe_bytes(dec_raw, sizeof(dec_raw));
      int64_t period = auth_totp_period_secs(svc);
      int64_t rem = period - (ts.seconds >= 0 ? (ts.seconds % period) : 0);
      unsigned digs = (unsigned)auth_totp_digits_count(svc);
      femu_slice_t tenant = auth_tenant_current();
      if (tenant.len > 0U) {
        auth_log_notice(svc, "To enroll TOTP MFA for user %.*s (project %.*s, tenant %.*s), use the code %0*u (%" PRId64 "s left).\n",
                (int)u.uid.len, (const char *)u.uid.ptr,
                (int)project_id.len, (const char *)project_id.ptr,
                (int)tenant.len, (const char *)tenant.ptr,
                (int)digs, (unsigned)tcode, rem);
      } else {
        auth_log_notice(svc, "To enroll TOTP MFA for user %.*s (project %.*s), use the code %0*u (%" PRId64 "s left).\n",
                (int)u.uid.len, (const char *)u.uid.ptr,
                (int)project_id.len, (const char *)project_id.ptr,
                (int)digs, (unsigned)tcode, rem);
      }
      fflush(stdout);
    }
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = resp_body;
  return true;
}

/* The TOTP enrollment's finalize (`finalize_totp_enrollment`): the account's own open session, then its code
 * within the window. A refusal changes nothing, except that under the emulator profile an expired session is
 * removed as it is reported (strict retains it so retries still answer `SESSION_EXPIRED`, `store.rs:5729`). */
static bool auth_mfa_enrollment_finalize_totp(femu_services_t *svc,
                                              const femu_json_val_t *jb,
                                              femu_slice_t project_id,
                                              auth_user_rec_t *u,
                                              femu_slice_t provider,
                                              femu_i128_t now,
                                              femu_arena_t *arena,
                                              uint16_t *out_status,
                                              const char **out_reason,
                                              const char **out_content_type,
                                              femu_slice_t *out_body) {
  const char *refusal = auth_phone_enrollment_refusal(provider, u, NULL, true);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
  const femu_json_val_t *info = femu_json_object_get(jb, femu_slice_from_cstr("totpVerificationInfo"));
  femu_slice_t session = auth_str_field(info, "sessionInfo");
  uint32_t code = 0U;
  if (session.ptr == NULL ||
      !auth_totp_code(info != NULL && info->kind == FEMU_JSON_OBJECT
                          ? femu_json_object_get(info, femu_slice_from_cstr("verificationCode"))
                          : NULL,
                      &code)) {
    return auth_reply_invalid(arena, "INVALID_CODE : missing sessionInfo or verificationCode", AUTH_OUT);
  }
  const femu_json_val_t *open = auth_find_totp_session(u, session);
  if (open == NULL) return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
  if (auth_totp_entry_expired(open, auth_totp_ttl_secs(svc), now)) {
    if (svc->profile.kind != FEMU_PROFILE_STRICT) {
      if (!auth_totp_sessions_rebuild(svc, u, session, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U),
                                      now, arena) ||
          !auth_store_user(svc, u, arena)) {
        return auth_reply_oom(arena, AUTH_OUT);
      }
    }
    return auth_reply_invalid(arena, "SESSION_EXPIRED", AUTH_OUT);
  }
  if (u->disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
  femu_slice_t secret = auth_json_str_member(open, "secret");
  auth_mfa_config_t config = auth_load_mfa_config(svc);
  uint64_t step = 0U;
  if (auth_totp_match(svc, secret, auth_totp_window(svc, &config), false, 0U, code, now, &step) != AUTH_TOTP_ACCEPTED) {
    return auth_reply_invalid(arena, "INVALID_CODE", AUTH_OUT);
  }
  /* An empty name is none; a name is bounded and free of control characters (this emulator's rule). */
  femu_slice_t display_name = auth_str_field(jb, "displayName");
  if (display_name.len == 0U) display_name = femu_slice_from_bytes(NULL, 0U);
  if (auth_has_control_character(display_name)) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : displayName must not contain control characters", AUTH_OUT);
  }
  if (display_name.len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : a profile member is too long", AUTH_OUT);
  }
  /* Judged again here, so two sessions opened side by side cannot both enrol. */
  if (auth_totp_factor_count(u) >= FEMU_AUTH_MAX_TOTP_FACTORS_PER_USER) {
    return auth_reply_invalid(arena, "SECOND_FACTOR_EXISTS", AUTH_OUT);
  }
  if (u->mfa_factors != NULL && u->mfa_factors->u.array_val.count >= FEMU_AUTH_MAX_FACTORS_PER_USER) {
    return auth_reply_invalid(arena, "SECOND_FACTOR_LIMIT_EXCEEDED", AUTH_OUT);
  }
  auth_new_factor_t factor = {auth_new_enrollment_id(svc, svc->next_oob_seq, arena), display_name, femu_slice_from_bytes(NULL, 0U),
                              secret, step, auth_mfa_production(svc)};
  bool dropped = false;
  if (factor.enrollment_id.ptr == NULL ||
      !auth_factors_rebuild(u, femu_slice_from_bytes(NULL, 0U), &dropped, &factor, auth_factor_time(svc, now, false), arena) ||
      !auth_totp_sessions_rebuild(svc, u, session, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), now, arena)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  auth_second_factor_t second = {femu_slice_from_cstr("totp"), factor.enrollment_id};
  if (!auth_commit_and_reply_tokens(svc, project_id, u, femu_slice_from_bytes(NULL, 0U), NULL, NULL, auth_record_provider(u), &second,
                                    false, now, arena, AUTH_OUT)) {
    return false;
  }
  if (*out_status != 200U) return true;
  svc->next_oob_seq++;
  /* Production's answer names the factor's kind (13575-13581). */
  if (auth_mfa_production(svc) && out_body->len > 1U && out_body->ptr[0] == '{') {
    femu_sbuf_t b;
    femu_sbuf_init(&b, arena, out_body->len + 24U);
    (void)femu_sbuf_puts(&b, "{\"totpAuthInfo\":{},");
    (void)femu_sbuf_put(&b, out_body->ptr + 1U, out_body->len - 1U);
    if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  }
  return true;
}

static bool auth_mfa_enrollment_finalize(femu_services_t *svc,
                                         const femu_json_val_t *jb,
                                         femu_slice_t project_id,
                                         femu_i128_t now,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  auth_user_rec_t u;
  femu_slice_t provider;
  const char *refusal = auth_mfa_session(svc, project_id, jb, true, now, arena, &u, &provider);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  const femu_json_val_t *jphone = femu_json_object_get(jb, femu_slice_from_cstr("phoneVerificationInfo"));
  if (jphone == NULL) return auth_mfa_enrollment_finalize_totp(svc, jb, project_id, &u, provider, now, arena, AUTH_OUT);
  refusal = auth_phone_enrollment_refusal(provider, &u, NULL, false);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
  femu_slice_t code = auth_str_field(jphone, "code");
  if (code.len == 0U) return auth_reply_invalid(arena, "MISSING_CODE", AUTH_OUT);
  femu_slice_t session = auth_str_field(jphone, "sessionInfo");
  if (session.len == 0U) return auth_reply_invalid(arena, "MISSING_SESSION_INFO", AUTH_OUT);
  auth_phone_code_t verified;
  refusal = auth_check_phone_code(svc, session, code, now, arena, &verified);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  if (!femu_slice_eq(verified.purpose, femu_slice_from_cstr("enroll")) || verified.uid.ptr == NULL ||
      !femu_slice_eq(verified.uid, u.uid)) {
    return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
  }
  refusal = auth_phone_enrollment_refusal(provider, &u, &verified.phone, false);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
  /* Judged before the code is consumed, so a refused name does not burn it. */
  femu_slice_t display_name = auth_str_field(jb, "displayName");
  if (auth_has_control_character(display_name)) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : displayName must not contain control characters", AUTH_OUT);
  }
  if (display_name.len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : a profile member is too long", AUTH_OUT);
  }
  if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
  if (u.mfa_factors != NULL && u.mfa_factors->u.array_val.count >= FEMU_AUTH_MAX_FACTORS_PER_USER) {
    return auth_reply_invalid(arena, "SECOND_FACTOR_LIMIT_EXCEEDED", AUTH_OUT);
  }
  auth_new_factor_t factor = {auth_new_enrollment_id(svc, svc->next_oob_seq, arena), display_name, verified.phone,
                              femu_slice_from_bytes(NULL, 0U), 0U, auth_mfa_production(svc)};
  bool dropped = false;
  if (factor.enrollment_id.ptr == NULL ||
      !auth_factors_rebuild(&u, femu_slice_from_bytes(NULL, 0U), &dropped, &factor, auth_factor_time(svc, now, false), arena)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  auth_second_factor_t second = {femu_slice_from_cstr("phone"), factor.enrollment_id};
  if (!auth_commit_and_reply_tokens(svc, project_id, &u, verified.key, NULL, NULL, auth_record_provider(&u), &second, false,
                                    now, arena, AUTH_OUT)) {
    return false;
  }
  if (*out_status == 200U) svc->next_oob_seq++;
  return true;
}

static bool auth_mfa_enrollment_withdraw(femu_services_t *svc,
                                         const femu_json_val_t *jb,
                                         femu_slice_t project_id,
                                         femu_i128_t now,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  auth_user_rec_t u;
  femu_slice_t provider;
  const char *refusal = auth_mfa_session(svc, project_id, jb, false, now, arena, &u, &provider);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  femu_slice_t enrollment_id = auth_str_field(jb, "mfaEnrollmentId");
  if (enrollment_id.ptr == NULL) return auth_reply_invalid(arena, "MISSING_MFA_ENROLLMENT_ID", AUTH_OUT);
  bool dropped = false;
  if (!auth_factors_rebuild(&u, enrollment_id, &dropped, NULL, now, arena)) return auth_reply_oom(arena, AUTH_OUT);
  if (!dropped) return auth_reply_invalid(arena, "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
  return auth_commit_and_reply_tokens(svc, project_id, &u, femu_slice_from_bytes(NULL, 0U), NULL, NULL, auth_record_provider(&u),
                                      NULL, true, now, arena, AUTH_OUT);
}

/* --- `POST /v2/accounts/mfaSignIn:{start,finalize}` --- */

/* The account and provider of a live pending credential; `*out_found` false when it names none. `false` only
 * when out of memory. */
static bool auth_load_pending(const femu_services_t *svc,
                              femu_slice_t cred,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              bool *out_found,
                              auth_user_rec_t *out_user,
                              femu_slice_t *out_key,
                              femu_slice_t *out_provider) {
  *out_found = false;
  femu_slice_t uid;
  if (!auth_parse_pending_credential(cred, arena, &uid, out_key)) return true;
  bool account = false;
  if (!load_user_by_uid(&svc->auth_store, uid, arena, &account, out_user, NULL)) return false;
  *out_found = account && auth_find_pending(out_user, *out_key, now, out_provider);
  return true;
}

static bool auth_mfa_sign_in_start(femu_services_t *svc,
                                   const femu_json_val_t *jb,
                                   femu_i128_t now,
                                   femu_arena_t *arena,
                                   uint16_t *out_status,
                                   const char **out_reason,
                                   const char **out_content_type,
                                   femu_slice_t *out_body) {
  femu_slice_t pending = auth_str_field(jb, "mfaPendingCredential");
  if (pending.len == 0U) {
    return auth_reply_invalid(arena, "MISSING_MFA_PENDING_CREDENTIAL : Request does not have MFA pending credential.", AUTH_OUT);
  }
  femu_slice_t enrollment_id = auth_str_field(jb, "mfaEnrollmentId");
  if (enrollment_id.len == 0U) {
    return auth_reply_invalid(arena, "MISSING_MFA_ENROLLMENT_ID : No second factor identifier is provided.", AUTH_OUT);
  }
  bool found = false;
  auth_user_rec_t u;
  femu_slice_t key, provider;
  if (!auth_load_pending(svc, pending, now, arena, &found, &u, &key, &provider)) return auth_reply_oom(arena, AUTH_OUT);
  if (!found) return auth_reply_invalid(arena, "INVALID_MFA_PENDING_CREDENTIAL", AUTH_OUT);
  /* An account disabled since its first factor is sent the code; the finalize refuses it. */
  if (femu_json_object_get(jb, femu_slice_from_cstr("phoneSignInInfo")) == NULL) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : TOTP sign-in has no start step; call mfaSignIn:finalize", AUTH_OUT);
  }
  const femu_json_val_t *factor = auth_find_phone_factor(&u, enrollment_id);
  if (factor == NULL) return auth_reply_invalid(arena, "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
  auth_code_purpose_t purpose = {"mfaSignIn", u.uid, pending, enrollment_id};
  return auth_send_mfa_code(svc, auth_json_str_member(factor, "phoneInfo"), &purpose, "phoneResponseInfo", now, arena, AUTH_OUT);
}

/* The phone step's finalize (`finalize_phone_sign_in`, `finalize_phone_mfa_sign_in`): the code, then that it was
 * sent for this pending sign-in, then the account. beforeSignIn runs on the completed sign-in, after which the
 * account, the pending sign-in, the factor and the code are read again. */
static bool auth_mfa_sign_in_finalize_phone(femu_services_t *svc,
                                            femu_slice_t pending,
                                            const femu_json_val_t *jphone,
                                            femu_slice_t project_id,
                                            femu_i128_t now,
                                            femu_arena_t *arena,
                                            uint16_t *out_status,
                                            const char **out_reason,
                                            const char **out_content_type,
                                            femu_slice_t *out_body) {
  femu_slice_t session = auth_json_str_member(jphone, "sessionInfo");
  femu_slice_t code = auth_json_str_member(jphone, "code");
  if (session.ptr == NULL || code.ptr == NULL) {
    return auth_reply_invalid(arena, "INVALID_CODE : missing sessionInfo or code", AUTH_OUT);
  }
  auth_phone_code_t verified;
  const char *refusal = auth_check_phone_code(svc, session, code, now, arena, &verified);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  if (!femu_slice_eq(verified.purpose, femu_slice_from_cstr("mfaSignIn")) || verified.uid.ptr == NULL ||
      verified.pending.ptr == NULL || verified.enrollment_id.ptr == NULL) {
    return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
  }
  if (!femu_ct_slice_eq(verified.pending, pending)) return auth_reply_invalid(arena, "INVALID_MFA_PENDING_CREDENTIAL", AUTH_OUT);
  const femu_json_val_t *session_claims = NULL;
  auth_blocking_delta_t delta;
  memset(&delta, 0, sizeof(delta));
  for (int pass = 0; pass < 2; pass++) {
    bool found = false;
    auth_user_rec_t u;
    femu_slice_t key, provider = femu_slice_from_bytes(NULL, 0U);
    if (!auth_load_pending(svc, pending, now, arena, &found, &u, &key, &provider)) return auth_reply_oom(arena, AUTH_OUT);
    if (found && !femu_slice_eq(u.uid, verified.uid)) found = false;
    if (!found) {
      bool account = false;
      auth_user_rec_t owner;
      if (!load_user_by_uid(&svc->auth_store, verified.uid, arena, &account, &owner, NULL)) return auth_reply_oom(arena, AUTH_OUT);
      return auth_reply_invalid(arena, account ? "INVALID_SESSION_INFO" : "USER_NOT_FOUND", AUTH_OUT);
    }
    if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
    if (auth_find_phone_factor(&u, verified.enrollment_id) == NULL) {
      return auth_reply_invalid(arena, "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
    }
    if (pass == 0) {
      femu_slice_t bsi_ctx;
      if (!auth_pending_blocking_ctx(&u, key, provider, arena, &bsi_ctx)) return auth_reply_oom(arena, AUTH_OUT);
      if (!auth_run_blocking_hook(svc, 1U, /* beforeSignIn */ &u, bsi_ctx,
                                  now, arena, &session_claims, NULL, &delta, AUTH_OUT)) {
        return true;
      }
      /* The hook may have let other requests run: read everything again. */
      femu_slice_t live;
      if (!femu_btree_get(&svc->auth_store, verified.key, &live)) return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
      continue;
    }
    auth_apply_blocking_delta(&u, &delta);
    if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
    const femu_json_val_t *attributes;
    if (!auth_pending_attributes(&u, key, arena, &attributes)) return auth_reply_oom(arena, AUTH_OUT);
    if (!auth_pending_rebuild(&u, key, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), NULL, now, arena)) {
      return auth_reply_oom(arena, AUTH_OUT);
    }
    auth_mark_signed_in(&u, now);
    if (provider.ptr == NULL || provider.len == 0U) provider = auth_record_provider(&u);
    auth_second_factor_t second = {femu_slice_from_cstr("phone"), verified.enrollment_id};
    return auth_commit_and_reply_tokens(svc, project_id, &u, verified.key, session_claims, attributes, provider, &second, false, now,
                                        arena, AUTH_OUT);
  }
  return auth_reply_oom(arena, AUTH_OUT);
}

static bool auth_mfa_sign_in_finalize(femu_services_t *svc,
                                      const femu_json_val_t *jb,
                                      femu_slice_t project_id,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body) {
  femu_slice_t pending = auth_str_field(jb, "mfaPendingCredential");
  if (pending.ptr == NULL) return auth_reply_invalid(arena, "MISSING_MFA_PENDING_CREDENTIAL", AUTH_OUT);
  const femu_json_val_t *jphone = femu_json_object_get(jb, femu_slice_from_cstr("phoneVerificationInfo"));
  if (jphone != NULL) {
    /* A tenant's SMS second factors are judged before the verification session (13666-13672). */
    if (auth_mfa_production(svc) && jphone->kind != FEMU_JSON_NULL && auth_tenant_current().len > 0U &&
        !auth_sms_factors_enabled(svc)) {
      return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED : SMS based MFA not enabled.", AUTH_OUT);
    }
    return auth_mfa_sign_in_finalize_phone(svc, pending, jphone, project_id, now, arena, AUTH_OUT);
  }
  femu_slice_t enrollment_id = auth_str_field(jb, "mfaEnrollmentId");
  if (enrollment_id.len == 0U) {
    return auth_reply_invalid(arena, "MISSING_MFA_ENROLLMENT_ID : No second factor identifier is provided.", AUTH_OUT);
  }
  const femu_json_val_t *info = femu_json_object_get(jb, femu_slice_from_cstr("totpVerificationInfo"));
  uint32_t code = 0U;
  if (!auth_totp_code(info != NULL && info->kind == FEMU_JSON_OBJECT
                          ? femu_json_object_get(info, femu_slice_from_cstr("verificationCode"))
                          : NULL,
                      &code)) {
    return auth_reply_invalid(arena, "INVALID_CODE : missing verificationCode", AUTH_OUT);
  }
  /* `finalize_totp_sign_in`: the pending sign-in, the account, its TOTP factor, then the code within the window
   * and after the factor's last accepted step. beforeSignIn runs on the completed sign-in, after which all of it
   * is read and judged again. */
  const femu_json_val_t *session_claims = NULL;
  auth_blocking_delta_t delta;
  memset(&delta, 0, sizeof(delta));
  for (int pass = 0; pass < 2; pass++) {
    bool found = false;
    auth_user_rec_t u;
    femu_slice_t key, provider = femu_slice_from_bytes(NULL, 0U);
    if (!auth_load_pending(svc, pending, now, arena, &found, &u, &key, &provider)) return auth_reply_oom(arena, AUTH_OUT);
    if (!found) return auth_reply_invalid(arena, "INVALID_MFA_PENDING_CREDENTIAL", AUTH_OUT);
    if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
    const femu_json_val_t *factor = auth_find_totp_factor(&u, enrollment_id);
    if (factor == NULL) return auth_reply_invalid(arena, "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
    uint64_t last = 0U, step = 0U;
    bool has_last = auth_totp_last_step(factor, &last);
    auth_mfa_config_t config = auth_load_mfa_config(svc);
    auth_totp_match_t verdict = auth_totp_match(svc, auth_json_str_member(factor, "totpSecret"),
                                                auth_totp_window(svc, &config),
                                                has_last, last, code, now, &step);
    if (verdict == AUTH_TOTP_REPLAYED) {
      return auth_reply_invalid(arena,
                                svc->profile.kind == FEMU_PROFILE_STRICT
                                    ? "INVALID_CODE"
                                    : "INVALID_CODE : verification code already used",
                                AUTH_OUT);
    }
    if (verdict != AUTH_TOTP_ACCEPTED) return auth_reply_invalid(arena, "INVALID_CODE", AUTH_OUT);
    if (pass == 0) {
      femu_slice_t bsi_ctx;
      if (!auth_pending_blocking_ctx(&u, key, provider, arena, &bsi_ctx)) return auth_reply_oom(arena, AUTH_OUT);
      if (!auth_run_blocking_hook(svc, 1U, /* beforeSignIn */ &u, bsi_ctx,
                                  now, arena, &session_claims, NULL, &delta, AUTH_OUT)) {
        return true;
      }
      continue;
    }
    auth_apply_blocking_delta(&u, &delta);
    if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
    const femu_json_val_t *attributes;
    if (!auth_pending_attributes(&u, key, arena, &attributes)) return auth_reply_oom(arena, AUTH_OUT);
    if (!auth_pending_rebuild(&u, key, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), NULL, now, arena) ||
        !auth_factors_with_last_step(&u, enrollment_id, step, arena)) {
      return auth_reply_oom(arena, AUTH_OUT);
    }
    auth_mark_signed_in(&u, now);
    if (provider.ptr == NULL || provider.len == 0U) provider = auth_record_provider(&u);
    auth_second_factor_t second = {femu_slice_from_cstr("totp"), enrollment_id};
    return auth_commit_and_reply_tokens(svc, project_id, &u, femu_slice_from_bytes(NULL, 0U), session_claims, attributes, provider, &second,
                                        false, now, arena, AUTH_OUT);
  }
  return auth_reply_oom(arena, AUTH_OUT);
}

/* `[identitytoolkit.googleapis.com/]v2/accounts/{mfaEnrollment,mfaSignIn}:<method>`: the resource. */
static bool auth_is_v2_mfa_route(const femu_http1_req_t *req, const femu_rest_path_t *rp, femu_slice_t *out_resource) {
  if (!femu_slice_eq(req->method, femu_slice_from_cstr("POST")) || rp->custom_method.len == 0U) return false;
  size_t at = 0U;
  if (rp->segment_count == 4U) {
    if (!femu_slice_eq(rp->segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com"))) return false;
    at = 1U;
  } else if (rp->segment_count != 3U) {
    return false;
  }
  *out_resource = rp->segments[at + 2U];
  return femu_slice_eq(rp->segments[at], femu_slice_from_cstr("v2")) &&
         femu_slice_eq(rp->segments[at + 1U], femu_slice_from_cstr("accounts")) &&
         (femu_slice_eq(*out_resource, femu_slice_from_cstr("mfaEnrollment")) ||
          femu_slice_eq(*out_resource, femu_slice_from_cstr("mfaSignIn")));
}

static bool auth_dispatch_mfa_routes(femu_services_t *svc,
                                     femu_slice_t resource,
                                     femu_slice_t method,
                                     femu_slice_t body,
                                     femu_slice_t project_id,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  femu_json_val_t jb;
  memset(&jb, 0, sizeof(jb));
  if (body.len == 0U) {
    jb.kind = FEMU_JSON_OBJECT;
  } else if (femu_json_parse(body, arena, &jb) != FEMU_JSON_OK) {
    return auth_reply_invalid(arena, "Malformed JSON", AUTH_OUT);
  }
  bool enrollment = femu_slice_eq(resource, femu_slice_from_cstr("mfaEnrollment"));
  if (femu_slice_eq(method, femu_slice_from_cstr("start"))) {
    return enrollment ? auth_mfa_enrollment_start(svc, &jb, project_id, now, arena, AUTH_OUT)
                      : auth_mfa_sign_in_start(svc, &jb, now, arena, AUTH_OUT);
  }
  if (femu_slice_eq(method, femu_slice_from_cstr("finalize"))) {
    return enrollment ? auth_mfa_enrollment_finalize(svc, &jb, project_id, now, arena, AUTH_OUT)
                      : auth_mfa_sign_in_finalize(svc, &jb, project_id, now, arena, AUTH_OUT);
  }
  if (enrollment && femu_slice_eq(method, femu_slice_from_cstr("withdraw"))) {
    return auth_mfa_enrollment_withdraw(svc, &jb, project_id, now, arena, AUTH_OUT);
  }
  return auth_reply_not_found(AUTH_OUT);
}

/* The second-factor routes. Under strict a 400 is answered in the v2 API's shape (`v2_error_shape`, identity_toolkit.rs
 * 10583-10589 around every MFA handler): the message, and `status: INVALID_ARGUMENT` in place of the `errors` list. */
static bool auth_dispatch_mfa(femu_services_t *svc,
                              femu_slice_t resource,
                              femu_slice_t method,
                              femu_slice_t body,
                              femu_slice_t project_id,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  bool answered = auth_dispatch_mfa_routes(svc, resource, method, body, project_id, now, arena, AUTH_OUT);
  if (!answered || svc->profile.kind != FEMU_PROFILE_STRICT || *out_status != 400U) return answered;
  femu_json_val_t answer;
  femu_slice_t copy = femu_svc_arena_dup(arena, *out_body);
  if (copy.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
  if (femu_json_parse(copy, arena, &answer) != FEMU_JSON_OK || answer.kind != FEMU_JSON_OBJECT) return answered;
  const femu_json_val_t *error = femu_json_object_get(&answer, femu_slice_from_cstr("error"));
  femu_slice_t message = auth_json_str_member(error, "message");
  if (message.ptr == NULL) return answered;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 96U + 2U * message.len);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\"}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  return true;
}

/* --- Public Auth HTTP/1.1 Dispatcher --- */

/* --- Extra Routes (`femu_auth_internal.h`) ---
 * Each file that adds Auth routes owns one entry; an entry declines what it does not serve, so the routes below
 * answer everything no entry takes. Keep one entry per line, each file's line apart from the others. */
static const femu_auth_route_fn_t k_auth_extra_routes[] = {
    femu_auth_public_route, /* femu_auth_public.c */

    femu_auth_providers_route, /* femu_auth_providers.c */

    femu_auth_config_route, /* femu_auth_config.c */

    femu_auth_tenant_route, /* femu_auth_tenant.c */
};

size_t femu_auth_extra_route_count(void) {
  return sizeof(k_auth_extra_routes) / sizeof(k_auth_extra_routes[0]);
}

femu_auth_route_fn_t femu_auth_extra_route_at(size_t index) {
  return index < femu_auth_extra_route_count() ? k_auth_extra_routes[index] : NULL;
}

/* A Secure Token refusal under strict (`secure_token_error_shape`, identity_toolkit.rs 962): no `errors` list, and
 * `status: INVALID_ARGUMENT` on a 400. */
static bool auth_reply_secure_token_invalid(femu_arena_t *arena,
                                            const char *message,
                                            uint16_t *out_status,
                                            const char **out_reason,
                                            const char **out_content_type,
                                            femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 96U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(message));
  (void)femu_sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\"}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

/* The project's number as `daemon.authProjectNumbers` gives it, in decimal, or the project ID itself when none is
 * configured (`refresh`: `store.project_number()` or `store.project_id()`). */
static femu_slice_t auth_project_number_or_id(const femu_services_t *svc, femu_slice_t project, femu_arena_t *arena) {
  for (size_t i = 0U; i < svc->profile.auth_project_number_count; i++) {
    if (!femu_slice_eq(svc->profile.auth_project_numbers[i].project, project)) continue;
    char text[24];
    int n = snprintf(text, sizeof(text), "%" PRIu64, svc->profile.auth_project_numbers[i].number);
    femu_slice_t out = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, (size_t)n));
    return out.ptr != NULL ? out : project;
  }
  return project;
}

/* A decimal number of at most 20 digits within u64, with no leading zero (`0` itself only when `allow_zero`). */
static bool auth_parse_refresh_number(femu_slice_t text, bool allow_zero, uint64_t *out) {
  if (text.len == 0U || text.len > 20U) return false;
  if (text.ptr[0] == '0') {
    if (!allow_zero || text.len != 1U) return false;
    *out = 0ULL;
    return true;
  }
  uint64_t v = 0ULL;
  for (size_t i = 0U; i < text.len; i++) {
    uint8_t d = text.ptr[i];
    if (d < '0' || d > '9' || v > (UINT64_MAX - (uint64_t)(d - '0')) / 10ULL) return false;
    v = v * 10ULL + (uint64_t)(d - '0');
  }
  *out = v;
  return true;
}

typedef struct {
  femu_slice_t provider;
  const femu_json_val_t *attributes;
  const femu_json_val_t *claims;
  auth_second_factor_t second;
} auth_oidc_refresh_session_t;

typedef struct {
  femu_slice_t uid;
  uint64_t epoch;
  int64_t began;
} auth_oidc_refresh_identity_t;

static auth_oidc_outcome_t auth_oidc_refresh_authenticate(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant,
                                                           uint64_t incarnation, femu_slice_t inner, femu_arena_t *arena,
                                                           auth_oidc_refresh_identity_t *identity) {
  const size_t prefix = FEMU_OIDC_REFRESH_PREFIX_BYTES;
  if (inner.len < prefix || memcmp(inner.ptr, kOidcRefreshPrefix, prefix) != 0) return AUTH_OIDC_NOT_MINE;
  femu_slice_t parts[5], uid, nonce, mac;
  uint64_t epoch, issued;
  if (!femu_oidc_refresh_split(inner, parts) || !auth_parse_refresh_number(parts[1], false, &epoch) ||
      !auth_parse_refresh_number(parts[2], true, &issued) ||
      femu_base64url_decode_ex(parts[0], false, arena, &uid) != FEMU_CRYPTO_OK ||
      femu_base64url_decode_ex(parts[3], false, arena, &nonce) != FEMU_CRYPTO_OK || nonce.len != AUTH_OIDC_REFRESH_NONCE_BYTES ||
      femu_base64url_decode_ex(parts[4], false, arena, &mac) != FEMU_CRYPTO_OK || mac.len != 16U) {
    return arena->allocation_failed ? AUTH_OIDC_OOM : AUTH_OIDC_REFUSED;
  }
  uint8_t expected[32];
  if (!auth_oidc_refresh_mac(svc, project, tenant, incarnation, uid, epoch, issued, nonce.ptr, arena, expected)) return AUTH_OIDC_OOM;
  if (!femu_ct_slice_eq(mac, femu_slice_from_bytes(expected, 16U))) return AUTH_OIDC_REFUSED;
  *identity = (auth_oidc_refresh_identity_t){uid, epoch, femu_oidc_refresh_auth_time(issued)};
  return AUTH_OIDC_VERIFIED;
}

auth_oidc_outcome_t auth_oidc_refresh_deleted_tenant(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant,
                                                     uint64_t incarnation, femu_slice_t inner, femu_arena_t *arena) {
  auth_oidc_refresh_identity_t identity;
  return auth_oidc_refresh_authenticate(svc, project, tenant, incarnation, inner, arena, &identity);
}

static bool auth_oidc_refresh_redeem(const femu_services_t *svc, femu_slice_t original, auth_oidc_refresh_identity_t identity,
                                      femu_arena_t *arena, femu_slice_t *out_uid, auth_user_rec_t *out_user,
                                      auth_oidc_refresh_session_t *session, int64_t *out_began, const char **out_err) {
  femu_slice_t uid = identity.uid;
  uint8_t key_bytes[AUTH_OIDC_REFRESH_KEY_BYTES];
  femu_slice_t row;
  if (!femu_btree_get(&svc->auth_store, auth_oidc_refresh_key(uid, original, key_bytes), &row)) return true;
  bool found;
  if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, out_user, NULL)) return false;
  if (femu_slice_eq(row, femu_slice_from_cstr(kOidcRefreshDeleted))) {
    *out_err = found ? "TOKEN_EXPIRED" : "USER_NOT_FOUND";
    return true;
  }
  if (!found) return true;
  if (auth_refresh_epoch(out_user) != identity.epoch) {
    *out_err = "TOKEN_EXPIRED";
    return true;
  }
  if (out_user->disabled) {
    *out_err = "USER_DISABLED";
    return true;
  }
  if (out_user->has_valid_since && identity.began < out_user->valid_since_sec) {
    *out_err = "TOKEN_EXPIRED";
    return true;
  }
  femu_json_val_t json;
  femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH + 1U, false};
  if (femu_json_parse_ex(row, arena, opts, &json, NULL) != FEMU_JSON_OK || json.kind != FEMU_JSON_OBJECT) return !arena->allocation_failed;
  const femu_json_val_t *provider = femu_json_object_get(&json, femu_slice_from_cstr("provider"));
  const femu_json_val_t *attributes = femu_json_object_get(&json, femu_slice_from_cstr("attributes"));
  const femu_json_val_t *claims = femu_json_object_get(&json, femu_slice_from_cstr("claims"));
  if (provider == NULL || provider->kind != FEMU_JSON_STRING || attributes == NULL || attributes->kind != FEMU_JSON_OBJECT ||
      claims == NULL || claims->kind != FEMU_JSON_OBJECT) return true;
  const femu_json_val_t *kind = femu_json_object_get(&json, femu_slice_from_cstr("second_factor"));
  const femu_json_val_t *identifier = femu_json_object_get(&json, femu_slice_from_cstr("second_factor_identifier"));
  if ((kind != NULL && kind->kind != FEMU_JSON_STRING) || (identifier != NULL && identifier->kind != FEMU_JSON_STRING) ||
      ((kind == NULL) != (identifier == NULL))) return true;
  *session = (auth_oidc_refresh_session_t){.provider = provider->u.str_val, .attributes = attributes, .claims = claims};
  if (kind != NULL) session->second = (auth_second_factor_t){kind->u.str_val, identifier->u.str_val};
  *out_uid = uid;
  *out_began = identity.began;
  *out_err = NULL;
  return true;
}

/* The account a refresh token names, or the refusal in `*out_err` (`NULL` when the token is taken); `false` only
 * when the arena is exhausted. `rt.<uid>.<epoch>.<mac>`, or under strict `rt.<uid>.<epoch>.<issued>.<mac>` (see
 * `issue_user_tokens`):
 *   - not this emulator's (shape, MAC): INVALID_REFRESH_TOKEN;
 *   - its account gone: USER_NOT_FOUND, or TOKEN_EXPIRED once the identifier is taken again (another epoch);
 *   - its account disabled: USER_DISABLED;
 *   - strict only, issued in a whole second before the account's `validSince`: TOKEN_EXPIRED (`refresh_session`
 *     enforces revocation; the emulator profile's `stateless_refresh_session` does not). */
static bool auth_redeem_refresh_token(const femu_services_t *svc,
                                      femu_slice_t project,
                                      femu_slice_t rtok,
                                      bool strict,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_uid,
                                      auth_user_rec_t *out_user,
                                      const femu_json_val_t **out_custom_session,
                                      auth_oidc_refresh_session_t *out_oidc_session,
                                      int64_t *out_session_began,
                                      const char **out_err) {
  *out_err = "INVALID_REFRESH_TOKEN";
  *out_custom_session = NULL;
  memset(out_oidc_session, 0, sizeof(*out_oidc_session));
  femu_slice_t original = rtok;
  /* A tenant's token renews only in the tenant it names (`auth_tenant_enter` chose it from the prefix). */
  if (!auth_tenant_strip_refresh_prefix(rtok, arena, &rtok)) return true;
  if (strict) {
    auth_oidc_refresh_identity_t identity;
    auth_oidc_outcome_t signed_refresh = auth_oidc_refresh_authenticate(svc, project, auth_tenant_current(),
                                                auth_tenant_current_incarnation(), rtok, arena, &identity);
    if (signed_refresh == AUTH_OIDC_OOM) return false;
    if (signed_refresh == AUTH_OIDC_REFUSED) return true;
    if (signed_refresh == AUTH_OIDC_VERIFIED) {
      return auth_oidc_refresh_redeem(svc, original, identity, arena, out_uid, out_user, out_oidc_session,
                                      out_session_began, out_err);
    }
  }
  /* Strict: a custom-token session's token has `<claims>.<mac>` where the plain one has its MAC (five dots, not four). */
  femu_slice_t session_part = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t session_mac_part = femu_slice_from_bytes(NULL, 0U);
  bool has_session = false;
  if (strict) {
    size_t dots = 0U, last = 0U, before_last = 0U;
    for (size_t i = 0U; i < rtok.len; i++) {
      if (rtok.ptr[i] != '.') continue;
      dots++;
      before_last = last;
      last = i;
    }
    if (dots == 5U) {
      has_session = true;
      session_part = femu_slice_from_bytes(rtok.ptr + before_last + 1U, last - before_last - 1U);
      session_mac_part = femu_slice_from_bytes(rtok.ptr + last + 1U, rtok.len - last - 1U);
      rtok.len = before_last;
    }
  }
  const size_t want_parts = strict && !has_session ? 4U : 3U;
  femu_slice_t parts[4];
  size_t part_count = 0U;
  bool shape_ok = rtok.len > 3U && memcmp(rtok.ptr, "rt.", 3U) == 0;
  if (shape_ok) {
    size_t start = 3U;
    for (size_t i = 3U; i <= rtok.len && shape_ok; i++) {
      if (i == rtok.len || rtok.ptr[i] == '.') {
        if (part_count == want_parts) {
          shape_ok = false;
          break;
        }
        parts[part_count++] = femu_slice_from_bytes(rtok.ptr + start, i - start);
        start = i + 1U;
      }
    }
    shape_ok = shape_ok && part_count == want_parts;
  }
  uint64_t epoch = 0ULL;
  uint64_t issued = 0ULL;
  if (!shape_ok || !auth_parse_refresh_number(parts[1], false, &epoch) ||
      (strict && !auth_parse_refresh_number(parts[2], true, &issued))) {
    return true;
  }
  femu_slice_t uid, mac_raw;
  if (femu_base64url_decode(parts[0], arena, &uid) != FEMU_CRYPTO_OK ||
      femu_base64url_decode(has_session ? session_mac_part : parts[want_parts - 1U], arena, &mac_raw) != FEMU_CRYPTO_OK ||
      mac_raw.len != 16U) {
    return true;
  }
  uint8_t exp_mac[32];
  if (!auth_compute_refresh_mac(svc, uid, epoch, strict ? &issued : NULL, arena, exp_mac)) return false;
  if (has_session) {
    femu_slice_t session;
    uint8_t exp_session_mac[32];
    if (femu_base64url_decode(session_part, arena, &session) != FEMU_CRYPTO_OK) return true;
    if (!auth_compute_refresh_session_mac(svc, exp_mac, session, arena, exp_session_mac)) return false;
    if (!femu_ct_slice_eq(mac_raw, femu_slice_from_bytes(exp_session_mac, 16U))) return true;
    femu_json_val_t *claims = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
    if (claims == NULL) return false;
    if (femu_json_parse(session, arena, claims) != FEMU_JSON_OK || claims->kind != FEMU_JSON_OBJECT) return true;
    *out_custom_session = claims;
  } else if (!femu_ct_slice_eq(mac_raw, femu_slice_from_bytes(exp_mac, 16U))) {
    return true;
  }
  *out_session_began = issued <= (uint64_t)INT64_MAX ? (int64_t)issued : INT64_MAX;
  bool found = false;
  if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, out_user, NULL)) return false;
  *out_uid = uid;
  if (!found) {
    *out_err = "USER_NOT_FOUND";
  } else if (auth_refresh_epoch(out_user) != epoch) {
    *out_err = "TOKEN_EXPIRED";
  } else if (out_user->disabled) {
    *out_err = "USER_DISABLED";
  } else if (strict && out_user->has_valid_since && out_user->valid_since_sec > 0 &&
             issued < (uint64_t)out_user->valid_since_sec) {
    *out_err = "TOKEN_EXPIRED";
  } else {
    *out_err = NULL;
  }
  return true;
}

/* --- The Caller's Identity --- */

/* The Google API a path addresses, as the front end names it (`api_service`), or NULL for a path neither Identity
 * Toolkit's nor Secure Token's. */
static const char *auth_api_service(const femu_rest_path_t *rp) {
  if (rp->segment_count == 0U) return NULL;
  if (femu_slice_eq(rp->segments[0], femu_slice_from_cstr("securetoken.googleapis.com"))) {
    return "securetoken.googleapis.com";
  }
  if (femu_slice_eq(rp->segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com")) ||
      (rp->segment_count >= 2U && femu_slice_eq(rp->segments[0], femu_slice_from_cstr("www.googleapis.com")) &&
       femu_slice_eq(rp->segments[1], femu_slice_from_cstr("identitytoolkit")))) {
    return "identitytoolkit.googleapis.com";
  }
  return NULL;
}

static bool auth_slice_in(femu_slice_t s, const char *const *names, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (femu_slice_eq(s, femu_slice_from_cstr(names[i]))) return true;
  }
  return false;
}

/* Whether the path is one of the end-user routes (`routes.rs`, every `end_user` route, whatever its method). */
static bool auth_is_end_user_route(const femu_rest_path_t *rp) {
  static const char *const kV1Accounts[] = {
      "signUp",         "signInWithPassword",   "signInWithCustomToken", "lookup",        "update",
      "delete",         "sendOobCode",          "resetPassword",         "signInWithEmailLink",
      "sendVerificationCode", "signInWithPhoneNumber", "signInWithIdp", "createAuthUri"};
  static const char *const kMfaMethods[] = {"start", "finalize", "withdraw"};
  static const char *const kRelyingParty[] = {"signupNewUser", "verifyPassword", "getAccountInfo", "verifyCustomToken"};
  const femu_slice_t *s = rp->segments;
  const size_t n = rp->segment_count;
  femu_slice_t cm = rp->custom_method;
  if (n == 3U && femu_slice_eq(s[0], femu_slice_from_cstr("securetoken.googleapis.com"))) {
    return cm.len == 0U && femu_slice_eq(s[1], femu_slice_from_cstr("v1")) &&
           femu_slice_eq(s[2], femu_slice_from_cstr("token"));
  }
  if (n == 5U && femu_slice_eq(s[0], femu_slice_from_cstr("www.googleapis.com"))) {
    return cm.len == 0U && femu_slice_eq(s[1], femu_slice_from_cstr("identitytoolkit")) &&
           femu_slice_eq(s[2], femu_slice_from_cstr("v3")) && femu_slice_eq(s[3], femu_slice_from_cstr("relyingparty")) &&
           auth_slice_in(s[4], kRelyingParty, sizeof(kRelyingParty) / sizeof(kRelyingParty[0]));
  }
  if (n < 3U || !femu_slice_eq(s[0], femu_slice_from_cstr("identitytoolkit.googleapis.com"))) return false;
  if (n == 3U && femu_slice_eq(s[1], femu_slice_from_cstr("v1"))) {
    if (femu_slice_eq(s[2], femu_slice_from_cstr("accounts"))) {
      return auth_slice_in(cm, kV1Accounts, sizeof(kV1Accounts) / sizeof(kV1Accounts[0]));
    }
    return cm.len == 0U &&
           (femu_slice_eq(s[2], femu_slice_from_cstr("projects")) || femu_slice_eq(s[2], femu_slice_from_cstr("recaptchaParams")));
  }
  if (n == 3U && femu_slice_eq(s[1], femu_slice_from_cstr("v2"))) {
    return cm.len == 0U && (femu_slice_eq(s[2], femu_slice_from_cstr("passwordPolicy")) ||
                            femu_slice_eq(s[2], femu_slice_from_cstr("recaptchaConfig")));
  }
  if (n == 4U && femu_slice_eq(s[1], femu_slice_from_cstr("v2")) && femu_slice_eq(s[2], femu_slice_from_cstr("accounts"))) {
    if (femu_slice_eq(s[3], femu_slice_from_cstr("mfaEnrollment"))) {
      return auth_slice_in(cm, kMfaMethods, sizeof(kMfaMethods) / sizeof(kMfaMethods[0]));
    }
    return femu_slice_eq(s[3], femu_slice_from_cstr("mfaSignIn")) && auth_slice_in(cm, kMfaMethods, 2U);
  }
  return false;
}

/* The code of a phone sign-in (`sign_in_with_phone_number`): the session's record key and its number, or the
 * refusal ("" when out of memory). A code lives ten minutes, and one sent for a second factor signs nobody in by its
 * number (`verified.purpose != VerificationPurpose::SignIn`). A consumed or unknown session is INVALID_SESSION_INFO. */
static const char *auth_check_sign_in_code(const femu_services_t *svc,
                                           const femu_json_val_t *jb,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           femu_slice_t *out_key,
                                           femu_slice_t *out_phone) {
  const femu_json_val_t *jsi = femu_json_object_get(jb, femu_slice_from_cstr("sessionInfo"));
  const femu_json_val_t *jcd = femu_json_object_get(jb, femu_slice_from_cstr("code"));
  if (jsi == NULL || jsi->kind != FEMU_JSON_STRING || jsi->u.str_val.len == 0U ||
      jcd == NULL || jcd->kind != FEMU_JSON_STRING || jcd->u.str_val.len == 0U) {
    return "MISSING_CODE";
  }
  *out_key = auth_vcode_key(arena, jsi->u.str_val);
  femu_slice_t vref;
  if (out_key->ptr == NULL) return "";
  if (!femu_btree_get(&svc->auth_store, *out_key, &vref)) return "INVALID_SESSION_INFO";
  femu_slice_t vcopy = femu_svc_arena_dup(arena, vref);
  femu_json_val_t jv;
  if (femu_json_parse(vcopy, arena, &jv) != FEMU_JSON_OK || jv.kind != FEMU_JSON_OBJECT) return "";
  const femu_json_val_t *jst = femu_json_object_get(&jv, femu_slice_from_cstr("state"));
  const femu_json_val_t *jexp_cd = femu_json_object_get(&jv, femu_slice_from_cstr("code"));
  const femu_json_val_t *jph = femu_json_object_get(&jv, femu_slice_from_cstr("phoneNumber"));
  if ((jst != NULL && jst->kind == FEMU_JSON_INT64 && jst->u.int64_val != 1LL) ||
      jexp_cd == NULL || jexp_cd->kind != FEMU_JSON_STRING ||
      jph == NULL || jph->kind != FEMU_JSON_STRING ||
      !femu_ct_slice_eq(jexp_cd->u.str_val, jcd->u.str_val)) {
    return "INVALID_CODE";
  }
  int64_t created_ms = 0;
  if (auth_json_int_member(&jv, "createdAt", &created_ms) && auth_expired_ms(created_ms, FEMU_AUTH_SMS_CODE_TTL_SECONDS, now)) {
    return "SESSION_EXPIRED";
  }
  if (femu_json_object_get(&jv, femu_slice_from_cstr("purpose")) != NULL) return "INVALID_SESSION_INFO";
  *out_phone = jph->u.str_val;
  return NULL;
}

/* A temporary proof (store.rs `issue_temporary_proof` 4305, `check_temporary_proof` 4322): what production answers
 * a link to a number another account holds, and a credential for that number's owner for an hour. It is stored
 * beside the phone codes as `vcode/proof-<sequence>-<128 keyed bits>` in state 2, which no code check accepts and
 * no listing shows, so that whatever ends the codes (a reset, a restore, a project's removal) ends it too. */
#define FEMU_AUTH_TEMPORARY_PROOF_TTL_SECONDS 3600LL
#define FEMU_AUTH_TEMPORARY_PROOF_STATE 2LL
#define FEMU_AUTH_TEMPORARY_PROOF_MAX_LEN 96U

/* Spends the code `code_key` and answers a proof of `phone`. */
static bool auth_reply_temporary_proof(femu_services_t *svc,
                                       femu_slice_t code_key,
                                       femu_slice_t phone,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  uint64_t seq = svc->next_oob_seq;
  uint8_t msg[20] = {'t', 'p', 'r', 'f'};
  femu_tx_pack_u64_be(msg + 4U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 12U, seq);
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  char proof_buf[FEMU_AUTH_TEMPORARY_PROOF_MAX_LEN];
  int pn = snprintf(proof_buf, sizeof(proof_buf), "proof-%" PRIu64 "-", seq);
  for (size_t i = 0U; i < 16U; i++) pn += snprintf(proof_buf + pn, sizeof(proof_buf) - (size_t)pn, "%02x", mac[i]);
  femu_slice_t proof = femu_slice_from_bytes((const uint8_t *)proof_buf, (size_t)pn);
  femu_slice_t key = auth_vcode_key(arena, proof);
  femu_sbuf_t vb, rb;
  femu_sbuf_init(&vb, arena, 192U);
  char number[96];
  int nn = snprintf(number, sizeof(number), "{\"state\":%lld,\"createdAt\":%" PRId64 ",\"purpose\":\"temporaryProof\",\"phoneNumber\":",
                    (long long)FEMU_AUTH_TEMPORARY_PROOF_STATE, auth_instant_millis(now));
  (void)femu_sbuf_put(&vb, number, (size_t)nn);
  (void)femu_sbuf_put_json_str(&vb, phone);
  (void)femu_sbuf_put_byte(&vb, '}');
  femu_sbuf_init(&rb, arena, 192U);
  (void)femu_sbuf_puts(&rb, "{\"temporaryProof\":");
  (void)femu_sbuf_put_json_str(&rb, proof);
  (void)femu_sbuf_puts(&rb, ",\"phoneNumber\":");
  (void)femu_sbuf_put_json_str(&rb, phone);
  (void)femu_sbuf_puts(&rb, ",\"temporaryProofExpiresIn\":\"3600\"}");
  femu_slice_t record, answer;
  if (key.ptr == NULL || !femu_sbuf_finish_arena(&vb, &record) || !femu_sbuf_finish_arena(&rb, &answer)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (femu_btree_remove(&staged, code_key, NULL) != FEMU_STORE_OK || femu_btree_upsert(&staged, key, record, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  svc->next_oob_seq = seq + 1ULL;
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = answer;
  return true;
}

/* Whether `proof` is a live proof of the number the request names: its record key and the number, or the refusal
 * ("" when out of memory). */
static const char *auth_check_temporary_proof(const femu_services_t *svc,
                                              const femu_json_val_t *jb,
                                              femu_slice_t proof,
                                              femu_i128_t now,
                                              femu_arena_t *arena,
                                              femu_slice_t *out_key,
                                              femu_slice_t *out_phone) {
  static const char kPrefix[] = "proof-";
  const femu_json_val_t *jphone = femu_json_object_get(jb, femu_slice_from_cstr("phoneNumber"));
  if (jphone == NULL || jphone->kind != FEMU_JSON_STRING) return "MISSING_PHONE_NUMBER";
  if (proof.len < sizeof(kPrefix) || proof.len >= FEMU_AUTH_TEMPORARY_PROOF_MAX_LEN ||
      memcmp(proof.ptr, kPrefix, sizeof(kPrefix) - 1U) != 0 || auth_has_control_character(proof)) {
    return "INVALID_TEMPORARY_PROOF";
  }
  *out_key = auth_vcode_key(arena, proof);
  if (out_key->ptr == NULL) return "";
  femu_slice_t stored;
  if (!femu_btree_get(&svc->auth_store, *out_key, &stored)) return "INVALID_TEMPORARY_PROOF";
  femu_slice_t copy = femu_svc_arena_dup(arena, stored);
  femu_json_val_t record;
  if (copy.ptr == NULL) return "";
  if (femu_json_parse(copy, arena, &record) != FEMU_JSON_OK || record.kind != FEMU_JSON_OBJECT) return "INVALID_TEMPORARY_PROOF";
  int64_t state = 0, created_ms = 0;
  femu_slice_t number = auth_json_str_member(&record, "phoneNumber");
  if (!auth_json_int_member(&record, "state", &state) || state != FEMU_AUTH_TEMPORARY_PROOF_STATE ||
      !auth_json_int_member(&record, "createdAt", &created_ms) ||
      auth_expired_ms(created_ms, FEMU_AUTH_TEMPORARY_PROOF_TTL_SECONDS, now) || number.ptr == NULL ||
      !femu_ct_slice_eq(number, jphone->u.str_val)) {
    return "INVALID_TEMPORARY_PROOF";
  }
  *out_phone = number;
  return NULL;
}

/* Production's sign-up answer names the account's display name (`sign_up`, identity_toolkit.rs 10251-10266). */
static void auth_put_sign_up_display_name(const femu_services_t *svc, femu_sbuf_t *b, const auth_user_rec_t *u) {
  if (svc->profile.kind != FEMU_PROFILE_STRICT || u->display_name.len == 0U) return;
  (void)femu_sbuf_puts(b, ",\"displayName\":");
  (void)femu_sbuf_put_json_str(b, u->display_name);
}

/* Whether the path is under a project of Identity Toolkit (`routes.rs`: every `Pattern::Project`, `Tenant`,
 * `ProjectResource` and `TenantResource` route there is of the Admin class). */
static bool auth_is_project_route(const femu_rest_path_t *rp) {
  const femu_slice_t *s = rp->segments;
  return rp->segment_count >= 4U && femu_slice_eq(s[0], femu_slice_from_cstr("identitytoolkit.googleapis.com")) &&
         (femu_slice_eq(s[1], femu_slice_from_cstr("v1")) || femu_slice_eq(s[1], femu_slice_from_cstr("v2"))) &&
         femu_slice_eq(s[2], femu_slice_from_cstr("projects"));
}

static bool auth_header_value(const femu_http1_req_t *req, const char *lower_name, femu_slice_t *out_val) {
  size_t n = strlen(lower_name);
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t name = req->headers[i].name;
    bool same = name.len == n;
    for (size_t k = 0U; same && k < n; k++) {
      uint8_t ch = name.ptr[k];
      if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + ('a' - 'A'));
      same = ch == (uint8_t)lower_name[k];
    }
    if (same) {
      if (out_val != NULL) *out_val = req->headers[i].value;
      return true;
    }
  }
  return false;
}

static bool auth_header_present(const femu_http1_req_t *req, const char *lower_name) {
  return auth_header_value(req, lower_name, NULL);
}

static bool auth_raw_query_has_key(femu_slice_t qraw) {
  size_t pos = 0U;
  while (pos < qraw.len) {
    size_t amp = pos;
    while (amp < qraw.len && qraw.ptr[amp] != '&') amp++;
    size_t eq = pos;
    while (eq < amp && qraw.ptr[eq] != '=') eq++;
    if (eq - pos == 3U && memcmp(qraw.ptr + pos, "key", 3U) == 0) return true;
    pos = amp < qraw.len ? amp + 1U : amp;
  }
  return false;
}

static bool auth_path_allows_api_key_header(femu_slice_t path_raw) {
  static const char kIdtk[] = "/identitytoolkit.googleapis.com/";
  static const char kSec[] = "/securetoken.googleapis.com/";
  return (path_raw.len >= sizeof(kIdtk) - 1U && memcmp(path_raw.ptr, kIdtk, sizeof(kIdtk) - 1U) == 0) ||
         (path_raw.len >= sizeof(kSec) - 1U && memcmp(path_raw.ptr, kSec, sizeof(kSec) - 1U) == 0);
}

/* Unified API-key selector matching Rust server.rs:143-165 + identity_toolkit.rs:10044-10094:
 * shared by caller guard, App Check preflight, and project selection (`femu_auth_project.c`). */
bool auth_resolve_api_key(const femu_services_t *svc, const femu_http1_req_t *req, const femu_qparams_t *qp,
                          femu_arena_t *arena, femu_slice_t *out_key) {
  femu_slice_t injected_hdr = femu_slice_from_bytes(NULL, 0U);
  bool has_injected = false;
  if (req != NULL && svc->profile.kind == FEMU_PROFILE_EMULATOR && !auth_header_present(req, "authorization") &&
      auth_path_allows_api_key_header(req->path_raw) && !auth_raw_query_has_key(req->query_raw)) {
    if (auth_header_value(req, "x-goog-api-key", &injected_hdr)) has_injected = true;
  }
  bool found = false;
  if (req != NULL && req->query_raw.len > 0U) {
    size_t pos = 0U;
    while (pos < req->query_raw.len) {
      size_t amp = pos;
      while (amp < req->query_raw.len && req->query_raw.ptr[amp] != '&') amp++;
      size_t eq = pos;
      while (eq < amp && req->query_raw.ptr[eq] != '=') eq++;
      femu_slice_t raw_k = femu_slice_from_bytes(req->query_raw.ptr + pos, eq - pos);
      femu_slice_t dec_k;
      if (!femu_svc_percent_decode_ex(raw_k, true, arena, &dec_k)) dec_k = raw_k;
      if (femu_slice_eq(dec_k, femu_slice_from_cstr("key")) || femu_slice_eq(dec_k, femu_slice_from_cstr("apiKey"))) {
        if (found || eq >= amp) return false;
        femu_slice_t raw_v = femu_slice_from_bytes(req->query_raw.ptr + eq + 1U, amp - (eq + 1U));
        femu_slice_t dec_v;
        if (!femu_svc_percent_decode_ex(raw_v, true, arena, &dec_v) || dec_v.len == 0U) return false;
        *out_key = dec_v;
        found = true;
      }
      pos = amp < req->query_raw.len ? amp + 1U : amp;
    }
  } else {
    for (size_t i = 0U; qp != NULL && i < qp->count; i++) {
      if (!femu_slice_eq(qp->keys[i], femu_slice_from_cstr("key")) &&
          !femu_slice_eq(qp->keys[i], femu_slice_from_cstr("apiKey"))) {
        continue;
      }
      if (found || qp->vals[i].len == 0U) return false;
      *out_key = qp->vals[i];
      found = true;
    }
  }
  if (has_injected) {
    if (found || injected_hdr.len == 0U) return false;
    *out_key = injected_hdr;
    found = true;
  }
  return found;
}

/* `unregistered_caller` (identity_toolkit.rs 1722); Secure Token's has no `errors` (`secure_token_error_shape`). */
static bool auth_reply_unregistered(femu_arena_t *arena,
                                    bool with_errors,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  static const char kMessage[] =
      "Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other "
      "form of API consumer identity to call this API.";
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":403,\"message\":\"");
  (void)femu_sbuf_puts(&b, kMessage);
  if (with_errors) {
    (void)femu_sbuf_puts(&b, "\",\"errors\":[{\"message\":\"");
    (void)femu_sbuf_puts(&b, kMessage);
    (void)femu_sbuf_puts(&b, "\",\"domain\":\"global\",\"reason\":\"forbidden\"}],\"status\":\"PERMISSION_DENIED\"}}");
  } else {
    (void)femu_sbuf_puts(&b, "\",\"status\":\"PERMISSION_DENIED\"}}");
  }
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  *out_status = 403U;
  *out_reason = "Forbidden";
  *out_content_type = "application/json";
  return true;
}

/* `ClientApiKeyPolicy::EmulatorRequired` (identity_toolkit.rs 5451-5463): official Auth emulator 403, always
 * including the `errors` list even on Secure Token. */
static bool auth_reply_emulator_missing_api_key(femu_arena_t *arena,
                                                uint16_t *out_status,
                                                const char **out_reason,
                                                const char **out_content_type,
                                                femu_slice_t *out_body) {
  static const char kBody[] =
      "{\"error\":{\"code\":403,\"message\":\"The request is missing a valid API key.\","
      "\"errors\":[{\"message\":\"The request is missing a valid API key.\",\"reason\":\"forbidden\","
      "\"domain\":\"global\"}],\"status\":\"PERMISSION_DENIED\"}}";
  (void)arena;
  *out_status = 403U;
  *out_reason = "Forbidden";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr(kBody);
  return true;
}

/* `invalid_api_key` (identity_toolkit.rs 1626-1660): Identity Toolkit adds its `errors` list, Secure Token does not. */
static bool auth_reply_invalid_api_key(femu_arena_t *arena,
                                       const char *service,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  static const char kMessage[] = "API key not valid. Please pass a valid API key.";
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 640U);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\","
                           "\"domain\":\"googleapis.com\",\"metadata\":{\"service\":\"");
  (void)femu_sbuf_puts(&b, service);
  (void)femu_sbuf_puts(&b, "\"},\"reason\":\"API_KEY_INVALID\"},{\"@type\":\"type.googleapis.com/google.rpc.LocalizedMessage\","
                           "\"locale\":\"en-US\",\"message\":\"");
  (void)femu_sbuf_puts(&b, kMessage);
  (void)femu_sbuf_puts(&b, "\"}],");
  if (strcmp(service, "identitytoolkit.googleapis.com") == 0) {
    (void)femu_sbuf_puts(&b, "\"errors\":[{\"domain\":\"global\",\"message\":\"");
    (void)femu_sbuf_puts(&b, kMessage);
    (void)femu_sbuf_puts(&b, "\",\"reason\":\"badRequest\"}],");
  }
  (void)femu_sbuf_puts(&b, "\"message\":\"");
  (void)femu_sbuf_puts(&b, kMessage);
  (void)femu_sbuf_puts(&b, "\",\"status\":\"INVALID_ARGUMENT\"}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}

#define AUTH_STRICT_MAX_BODY_BYTES (256U * 1024U)

/* Pre-check body size (413) and JSON syntax (400) before the emulator missing-API-key 403, matching Rust server.rs. */
static bool auth_emulator_body_refused(const femu_http1_req_t *req,
                                       const femu_rest_path_t *rp,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  if (req->body.len > AUTH_STRICT_MAX_BODY_BYTES) {
    *out_status = 413U;
    *out_reason = "Payload Too Large";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}");
    return true;
  }
  if (req->body.len == 0U) return false;
  femu_slice_t ct = femu_slice_from_bytes(NULL, 0U);
  if (auth_header_value(req, "content-type", &ct) && ct.len >= 33U &&
      strncasecmp((const char *)ct.ptr, "application/x-www-form-urlencoded", 33U) == 0) {
    return false;
  }
  const char *svc_name = auth_api_service(rp);
  if (svc_name != NULL && strcmp(svc_name, "securetoken.googleapis.com") == 0) {
    size_t p = 0U;
    while (p < req->body.len && (req->body.ptr[p] == ' ' || req->body.ptr[p] == '\t' || req->body.ptr[p] == '\r' ||
                                 req->body.ptr[p] == '\n')) {
      p++;
    }
    if (p < req->body.len && req->body.ptr[p] != '{' && req->body.ptr[p] != '[' &&
        memchr(req->body.ptr + p, '=', req->body.len - p) != NULL) {
      return false;
    }
  }
  femu_json_val_t parsed;
  femu_json_err_t jerr = femu_json_parse(req->body, arena, &parsed);
  if (jerr == FEMU_JSON_OK) return false;
  if (jerr == FEMU_JSON_ERR_OOM || arena->allocation_failed) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr("{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}");
  return true;
}

static bool auth_req_has_tenant_selector(const femu_http1_req_t *req, const femu_qparams_t *qp, femu_arena_t *arena) {
  femu_slice_t q_tid;
  if (femu_svc_get_qparam(qp, "tenantId", &q_tid) && q_tid.len > 0U) return true;
  if (req->body.len == 0U || req->body.len > AUTH_STRICT_MAX_BODY_BYTES) return false;
  /* Form-encoded securetoken refresh token prefixed with tenant (`t:` / `femu-t-` etc.) */
  if (req->body.len > 0U && req->body.ptr[0] != '{') {
    static const char k_rt[] = "refresh_token=";
    const size_t k_len = sizeof(k_rt) - 1U;
    for (size_t i = 0U; i + k_len <= req->body.len; i++) {
      if (memcmp(req->body.ptr + i, k_rt, k_len) == 0) return true;
    }
    return false;
  }
  femu_json_val_t jb;
  if (femu_json_parse(req->body, arena, &jb) != FEMU_JSON_OK || jb.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jtid = femu_json_object_get(&jb, femu_slice_from_cstr("tenantId"));
  if (jtid != NULL && jtid->kind == FEMU_JSON_STRING && jtid->u.str_val.len > 0U) return true;
  const femu_json_val_t *jrt = femu_json_object_get(&jb, femu_slice_from_cstr("refresh_token"));
  if (jrt != NULL && jrt->kind == FEMU_JSON_STRING && jrt->u.str_val.len > 0U) return true;
  const femu_json_val_t *jit = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
  if (jit == NULL || jit->kind != FEMU_JSON_STRING || jit->u.str_val.len == 0U) return false;
  femu_slice_t tok = jit->u.str_val;
  size_t d1 = SIZE_MAX, d2 = SIZE_MAX;
  for (size_t i = 0U; i < tok.len; i++) {
    if (tok.ptr[i] == '.') {
      if (d1 == SIZE_MAX) d1 = i;
      else if (d2 == SIZE_MAX) { d2 = i; break; }
    }
  }
  if (d1 == SIZE_MAX || d2 == SIZE_MAX || d2 <= d1 + 1U) return false;
  femu_slice_t b64 = femu_slice_from_bytes(tok.ptr + d1 + 1U, d2 - d1 - 1U);
  femu_slice_t raw;
  if (femu_base64url_decode(b64, arena, &raw) != FEMU_CRYPTO_OK) return false;
  femu_json_val_t claims;
  if (femu_json_parse(raw, arena, &claims) != FEMU_JSON_OK || claims.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *fb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
  if (fb == NULL || fb->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *tn = femu_json_object_get(fb, femu_slice_from_cstr("tenant"));
  return tn != NULL && tn->kind == FEMU_JSON_STRING && tn->u.str_val.len > 0U;
}

static bool auth_key_in_default_list(const femu_services_t *svc, femu_slice_t key) {
  for (size_t i = 0U; i < svc->profile.auth_api_key_count; i++) {
    if (femu_slice_eq(svc->profile.auth_api_keys[i], key)) return true;
  }
  return false;
}

bool femu_auth_preflight_emulator_api_key(const femu_services_t *svc,
                                          const femu_http1_req_t *req,
                                          const femu_rest_path_t *rp,
                                          const femu_qparams_t *qp,
                                          femu_slice_t default_project_id,
                                          femu_arena_t *arena,
                                          femu_slice_t *out_appcheck_project,
                                          uint16_t *out_status,
                                          const char **out_reason,
                                          const char **out_content_type,
                                          femu_slice_t *out_body) {
  if (out_appcheck_project != NULL) *out_appcheck_project = default_project_id;
  const char *service = auth_api_service(rp);
  if (service == NULL) return false;
  if (out_appcheck_project != NULL) {
    *out_appcheck_project = auth_project_resolve_target(svc, req, rp, qp, default_project_id, arena);
  }
  /* Body size (413) and JSON syntax (400) precede App Check and API-key checks in Rust server.rs regardless of
   * auth.requireClientApiKey or multi-project key routing. */
  if (svc->profile.kind == FEMU_PROFILE_STRICT && req->body.len > AUTH_STRICT_MAX_BODY_BYTES) {
    *out_status = 413U;
    *out_reason = "Payload Too Large";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}");
    return true;
  }
  if (svc->profile.kind == FEMU_PROFILE_EMULATOR && auth_is_end_user_route(rp) &&
      auth_emulator_body_refused(req, rp, arena, AUTH_OUT)) {
    return true;
  }
  /* Multi-project unknown-API-key refusal (`api_key_project`, identity_toolkit.rs:3478-3499) runs during store
   * selection BEFORE App Check in both strict and emulator profiles, regardless of `requireClientApiKey`.
   * Requests carrying a tenant selector defer to `auth_tenant_enter` so `TENANT_DELETED`/`USER_NOT_FOUND`
   * keeps its Rust precedence. */
  {
    femu_slice_t mp_key = femu_slice_from_bytes(NULL, 0U);
    if (svc->profile.auth_api_key_count == 0U && auth_project_has_named_sessions(svc) &&
        !auth_project_path_has_project(rp) && auth_resolve_api_key(svc, req, qp, arena, &mp_key) &&
        !auth_project_api_key_registered(svc, mp_key) && !auth_req_has_tenant_selector(req, qp, arena)) {
      if (svc->profile.kind == FEMU_PROFILE_STRICT && req->body.len > 0U &&
          femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
          strcmp(service, "identitytoolkit.googleapis.com") == 0) {
        femu_json_val_t jb_chk;
        if (femu_json_parse(req->body, arena, &jb_chk) != FEMU_JSON_OK || jb_chk.kind != FEMU_JSON_OBJECT) {
          return auth_reply_invalid(arena, "INVALID_JSON_PAYLOAD", AUTH_OUT);
        }
      }
      return auth_reply_invalid_api_key(arena, service, AUTH_OUT);
    }
  }
  if (svc->profile.kind != FEMU_PROFILE_EMULATOR || !auth_is_end_user_route(rp)) return false;
  if (!svc->profile.auth_require_client_api_key) return false;
  if (auth_header_present(req, "authorization")) return false;
  femu_slice_t key = femu_slice_from_bytes(NULL, 0U);
  bool has_key = auth_resolve_api_key(svc, req, qp, arena, &key);
  if (has_key) {
    if (femu_auth_api_key_refused(true, svc->profile.auth_api_key_count > 0U, auth_key_in_default_list(svc, key),
                                  auth_project_api_key_registered(svc, key), auth_project_has_named_sessions(svc),
                                  auth_project_path_has_project(rp))) {
      return auth_reply_invalid_api_key(arena, service, AUTH_OUT);
    }
    return false;
  }
  return auth_reply_emulator_missing_api_key(arena, AUTH_OUT);
}

/* The caller's identity, before any route reads the request (`handle` 4370-4388): under strict an end-user route
 * without a credential needs an API key (`caller_identity_check`), and a key the configuration did not declare is
 * refused in every profile when it declared any (`declared_api_key_check`). `true` when it answered. */
static bool auth_refuse_caller(const femu_services_t *svc,
                               const femu_http1_req_t *req,
                               const femu_rest_path_t *rp,
                               const femu_qparams_t *qp,
                               bool admin_bypass,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  const char *service = auth_api_service(rp);
  if (service == NULL) return false;
  femu_slice_t key = femu_slice_from_bytes(NULL, 0U);
  bool has_key = auth_resolve_api_key(svc, req, qp, arena, &key);
  if (svc->profile.kind == FEMU_PROFILE_STRICT && !has_key && !auth_header_present(req, "authorization") &&
      auth_is_end_user_route(rp)) {
    return auth_reply_unregistered(arena, strcmp(service, "securetoken.googleapis.com") != 0, AUTH_OUT);
  }
  if (svc->profile.kind == FEMU_PROFILE_EMULATOR && svc->profile.auth_require_client_api_key && !has_key &&
      !auth_header_present(req, "authorization") && auth_is_end_user_route(rp)) {
    if (auth_emulator_body_refused(req, rp, arena, AUTH_OUT)) return true;
    return auth_reply_emulator_missing_api_key(arena, AUTH_OUT);
  }
  /* An administrative route without an `Authorization` header answers by what the request still carries
   * (`caller_identity_check` 5418-5465, `admin_request_guard` 1735-1752): session management refuses a key in
   * place of a credential in its own words, elsewhere a key names a caller that cannot address a project, and
   * nothing at all is an unregistered caller. */
  if (svc->profile.kind == FEMU_PROFILE_STRICT && !auth_header_present(req, "authorization") &&
      (auth_is_project_route(rp) || auth_tenant_saml_method_unmatched(rp, req->method))) {
    if (!has_key) return auth_reply_unregistered(arena, true, AUTH_OUT);
    if (rp->segment_count == 4U && femu_slice_eq(rp->custom_method, femu_slice_from_cstr("createSessionCookie"))) {
      *out_status = 401U;
      *out_reason = "Unauthorized";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_cstr(
          "{\"error\":{\"code\":401,\"message\":\"API keys are not supported by this API. Expected OAuth2 access token or "
          "other authentication credentials that assert a principal. See https://cloud.google.com/docs/authentication\","
          "\"errors\":[{\"message\":\"Login Required.\",\"domain\":\"global\",\"reason\":\"required\",\"location\":"
          "\"Authorization\",\"locationType\":\"header\"}],\"status\":\"UNAUTHENTICATED\",\"details\":[{\"@type\":"
          "\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"CREDENTIALS_MISSING\",\"domain\":\"googleapis.com\","
          "\"metadata\":{\"method\":\"google.cloud.identitytoolkit.v1.SessionManagementService.CreateSessionCookie\","
          "\"service\":\"identitytoolkit.googleapis.com\"}}]}}");
      return true;
    }
    return auth_reply_invalid(arena, "INSUFFICIENT_PERMISSION : Only authenticated requests can specify target_project_id.", AUTH_OUT);
  }
  if (!has_key || svc->profile.auth_api_key_count == 0U) return false;
  /* Declared `auth.apiKeys` refusal (`declared_api_key_check`) runs before tenant resolution.
   * Multi-project unknown-API-key refusal when `auth.apiKeys` is empty runs in preflight and after `auth_tenant_enter`. */
  if (!femu_auth_api_key_refused(true, true, auth_key_in_default_list(svc, key),
                                 auth_project_api_key_registered(svc, key), false, true)) {
    return false;
  }
  if (admin_bypass && svc->profile.kind == FEMU_PROFILE_STRICT &&
      auth_tenant_saml_selector_refusal(req, rp, arena, AUTH_OUT)) return true;
  return auth_reply_invalid_api_key(arena, service, AUTH_OUT);
}

static bool auth_dispatch_routes(femu_services_t *svc,
                                 const femu_http1_req_t *req,
                                 const femu_rest_path_t *rp,
                                 const femu_qparams_t *qp,
                                 femu_slice_t default_project_id,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body);

static bool auth_dispatch_in_project(femu_services_t *svc,
                                     const femu_http1_req_t *req,
                                     const femu_rest_path_t *rp,
                                     const femu_qparams_t *qp,
                                     femu_slice_t default_project_id,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body);

/* Body size cap defined above (`AUTH_STRICT_MAX_BODY_BYTES`). */

/* Whether the path is Firestore REST's (`v1/projects/{p}/databases/{d}/documents...`), the one service answered after
 * Auth on this port (`femu_services_dispatch_http1` step 5). Auth's body bound is the Auth server's alone (reference
 * server.rs 55 `MAX_BODY_BYTES`); a Firestore document holds up to 1 MiB, so its writes must not meet Auth's 413. No
 * Auth route has `databases` in that place. */
static bool auth_path_is_firestore_documents(const femu_rest_path_t *rp) {
  // tmt:ignore[integer-threshold] the slots past the segment count are zeroed, so a fifth one never reads 'documents'
  return rp->segment_count >= 6U && femu_slice_eq(rp->segments[0], femu_slice_from_cstr("v1")) &&
         femu_slice_eq(rp->segments[1], femu_slice_from_cstr("projects")) &&
         femu_slice_eq(rp->segments[3], femu_slice_from_cstr("databases")) &&
         femu_slice_eq(rp->segments[5], femu_slice_from_cstr("documents"));
}

static bool auth_reply_quota_unavailable(femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  (void)arena;
  *out_status = 500U;
  *out_reason = "Internal Server Error";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr(
      "{\"error\":{\"code\":500,\"message\":\"SIGNUP_QUOTA_UNAVAILABLE\","
      "\"errors\":[{\"message\":\"SIGNUP_QUOTA_UNAVAILABLE\",\"domain\":\"global\",\"reason\":\"backendError\"}]}}");
  return true;
}

static femu_i128_t auth_quota_window_start(femu_i128_t now) {
  const __int128 hour_ns = (__int128)3600000000000LL;
  __int128 t = femu_i128_to_native(now);
  __int128 rem = t % hour_ns;
  if (rem < 0) rem += hour_ns;
  __int128 w = t - rem;
  return (femu_i128_t){.hi = (int64_t)((unsigned __int128)w >> 64), .lo = (uint64_t)(unsigned __int128)w};
}

static bool auth_quota_temp_active(const auth_signup_quota_cfg_t *cfg, femu_i128_t now) {
  if (!cfg->has_temporary) return false;
  __int128 t = femu_i128_to_native(now);
  __int128 st = femu_i128_to_native(cfg->temp_start);
  __int128 dur = femu_i128_to_native(cfg->temp_duration);
  const __int128 max_i128 = (__int128)(((unsigned __int128)1U << 127U) - 1U);
  if (dur <= 0 || st > max_i128 - dur) return false;
  return t >= st && t < st + dur;
}

static void auth_quota_prune_project(femu_services_t *svc, const char *project, femu_i128_t current_window) {
  size_t keep = 0U;
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    const femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    bool drop = strcmp(b->project, project) == 0 && b->reserved == 0ULL &&
                femu_i128_cmp(b->window_start, current_window) < 0;
    if (!drop) {
      if (keep != i) svc->auth_quota_buckets[keep] = svc->auth_quota_buckets[i];
      keep++;
    }
  }
  svc->auth_quota_bucket_count = keep;
}

static void auth_signup_quota_release(femu_services_t *svc, femu_auth_quota_res_t *res) {
  if (svc == NULL || res == NULL || !res->active || res->committed) return;
  res->active = false;
  if (!res->tracked) return;
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    if (femu_i128_eq(b->window_start, res->window_start) &&
        strcmp(b->project, res->project) == 0 &&
        strcmp(b->peer_ip, res->peer_ip) == 0) {
      if (b->reserved > 0ULL) b->reserved--;
      if (b->committed == 0ULL && b->reserved == 0ULL && b->observed_over_limit == 0ULL) {
        if (i + 1U < svc->auth_quota_bucket_count) {
          memmove(&svc->auth_quota_buckets[i], &svc->auth_quota_buckets[i + 1U],
                  (svc->auth_quota_bucket_count - i - 1U) * sizeof(*b));
        }
        svc->auth_quota_bucket_count--;
      }
      return;
    }
  }
}

static const char *auth_signup_quota_reserve(femu_services_t *svc, femu_slice_t project, femu_i128_t now,
                                             femu_arena_t *arena, uint16_t *out_err_status) {
  *out_err_status = 400U;
  femu_auth_quota_res_t *res = svc->auth_quota_res;
  if (res == NULL || res->active) return NULL;
  auth_signup_quota_cfg_t qcfg;
  if (!auth_config_load_signup_quota(svc, arena, &qcfg)) {
    *out_err_status = 500U;
    return "INTERNAL";
  }
  if (qcfg.mode == 0U) {
    res->active = true;
    res->tracked = false;
    res->committed = false;
    res->mode = 0U;
    res->token = 0ULL;
    res->generation = qcfg.generation;
    return NULL;
  }
  const char *peer = svc->auth_peer_ip[0] != '\0' ? svc->auth_peer_ip : "127.0.0.1";
  size_t peer_len = strlen(peer);
  if (peer_len == 0U) return "SIGNUP_QUOTA_EXCEEDED";
  for (size_t i = 0U; i < peer_len; i++) {
    if (!femu_auth_quota_peer_byte_ok((uint8_t)peer[i])) return "SIGNUP_QUOTA_EXCEEDED";
  }
  femu_i128_t win = auth_quota_window_start(now);
  char proj_buf[128];
  size_t plen = project.len < sizeof(proj_buf) - 1U ? project.len : sizeof(proj_buf) - 1U;
  if (plen > 0U) memcpy(proj_buf, project.ptr, plen);
  proj_buf[plen] = '\0';
  auth_quota_prune_project(svc, proj_buf, win);
  uint64_t limit = auth_quota_temp_active(&qcfg, now) ? qcfg.temp_quota : qcfg.default_quota_per_hour;
  size_t found_idx = svc->auth_quota_bucket_count;
  size_t proj_bucket_count = 0U;
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    const femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    if (strcmp(b->project, proj_buf) == 0) {
      proj_bucket_count++;
      if (femu_i128_eq(b->window_start, win) && strcmp(b->peer_ip, peer) == 0) {
        found_idx = i;
      }
    }
  }
  uint64_t in_use = 0ULL;
  if (found_idx < svc->auth_quota_bucket_count) {
    const femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[found_idx];
    in_use = (b->committed > UINT64_MAX - b->reserved) ? UINT64_MAX : (b->committed + b->reserved);
  } else if (!femu_auth_quota_bucket_has_room(proj_bucket_count, (size_t)qcfg.max_tracked_buckets)) {
    *out_err_status = 500U;
    return "SIGNUP_QUOTA_UNAVAILABLE";
  }
  uint8_t dec = femu_auth_quota_decision(qcfg.mode, in_use, limit);
  if (dec == 2U) return "SIGNUP_QUOTA_EXCEEDED";
  if (found_idx == svc->auth_quota_bucket_count) {
    if (svc->auth_quota_bucket_count == svc->auth_quota_bucket_cap) {
      size_t ncap = svc->auth_quota_bucket_cap == 0U ? 16U : svc->auth_quota_bucket_cap * 2U;
      femu_auth_quota_bucket_t *next =
          (femu_auth_quota_bucket_t *)realloc(svc->auth_quota_buckets, ncap * sizeof(*next));
      if (next == NULL) {
        *out_err_status = 500U;
        return "INTERNAL";
      }
      svc->auth_quota_buckets = next;
      svc->auth_quota_bucket_cap = ncap;
    }
    found_idx = svc->auth_quota_bucket_count++;
    femu_auth_quota_bucket_t *nb = &svc->auth_quota_buckets[found_idx];
    memset(nb, 0, sizeof(*nb));
    nb->window_start = win;
    memcpy(nb->project, proj_buf, plen + 1U);
    (void)snprintf(nb->peer_ip, sizeof(nb->peer_ip), "%s", peer);
  }
  femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[found_idx];
  b->reserved = femu_auth_quota_sat_inc(b->reserved);
  res->active = true;
  res->tracked = true;
  res->committed = false;
  res->would_exceed = (dec == 1U);
  res->mode = qcfg.mode;
  res->token = ++svc->auth_quota_next_token;
  res->limit = limit;
  res->generation = qcfg.generation;
  res->window_start = win;
  memcpy(res->project, proj_buf, plen + 1U);
  (void)snprintf(res->peer_ip, sizeof(res->peer_ip), "%s", peer);
  return NULL;
}

static bool auth_signup_quota_commit(femu_services_t *svc, femu_i128_t fallback_now, femu_arena_t *arena) {
  femu_auth_quota_res_t *res = svc->auth_quota_res;
  if (res == NULL || !res->active || res->committed) return true;
  femu_i128_t live_now = svc->auth_now_fn != NULL ? svc->auth_now_fn(svc->auth_now_ctx) : fallback_now;
  auth_signup_quota_cfg_t qcfg;
  if (!auth_config_load_signup_quota(svc, arena, &qcfg)) {
    auth_signup_quota_release(svc, res);
    return false;
  }
  if (!res->tracked) {
    if (res->token != 0ULL || res->generation != qcfg.generation || res->mode != qcfg.mode || qcfg.mode != 0U) {
      res->active = false;
      return false;
    }
    res->committed = true;
    res->active = false;
    return true;
  }
  femu_i128_t cur_win = auth_quota_window_start(live_now);
  uint64_t cur_limit = auth_quota_temp_active(&qcfg, live_now) ? qcfg.temp_quota : qcfg.default_quota_per_hour;
  if (res->token == 0ULL ||
      res->generation != qcfg.generation ||
      !femu_i128_eq(res->window_start, cur_win) ||
      res->limit != cur_limit ||
      res->mode != qcfg.mode) {
    auth_signup_quota_release(svc, res);
    return false;
  }
  for (size_t i = 0U; i < svc->auth_quota_bucket_count; i++) {
    femu_auth_quota_bucket_t *b = &svc->auth_quota_buckets[i];
    if (femu_i128_eq(b->window_start, res->window_start) &&
        strcmp(b->project, res->project) == 0 &&
        strcmp(b->peer_ip, res->peer_ip) == 0) {
      if (b->reserved == 0ULL) {
        res->active = false;
        return false;
      }
      b->reserved--;
      b->committed = femu_auth_quota_sat_inc(b->committed);
      if (res->would_exceed) b->observed_over_limit = femu_auth_quota_sat_inc(b->observed_over_limit);
      res->committed = true;
      res->active = false;
      return true;
    }
  }
  res->active = false;
  return false;
}

bool femu_auth_dispatch_http1(femu_services_t *svc,
                              const femu_http1_req_t *req,
                              const femu_rest_path_t *rp,
                              const femu_qparams_t *qp,
                              femu_slice_t default_project_id,
                              bool admin_bypass,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  /* Strict bounds the body of an Auth request before anything reads it, as the reference does for every route
   * (server.rs 55 `MAX_BODY_BYTES`, 270-275). It is what bounds one `accounts:batchCreate`, which has no row limit
   * under strict, and with it the work a single request can ask of this single-threaded service. */
  if (svc->profile.kind == FEMU_PROFILE_STRICT && req->body.len > AUTH_STRICT_MAX_BODY_BYTES &&
      !auth_path_is_firestore_documents(rp)) {
    *out_status = 413U;
    *out_reason = "Payload Too Large";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}");
    return true;
  }
  if (auth_refuse_caller(svc, req, rp, qp, admin_bypass, arena, AUTH_OUT)) return true;
  if (!auth_session_key_ensure(svc)) {
    return auth_reply_backend_error(out_status, out_reason, out_content_type, out_body);
  }
  /* A request for another project a session registered runs in that project's store (`femu_auth_project.c`). */
  auth_project_scope_t project;
  if (!auth_project_enter(svc, req, rp, qp, default_project_id, arena, &project)) return auth_reply_oom(arena, AUTH_OUT);
  auth_oidc_request_t idp;
  memset(&idp, 0, sizeof(idp));
  idp.outer = svc->oidc_request;
  svc->oidc_request = &idp;
  femu_auth_quota_res_t qres;
  memset(&qres, 0, sizeof(qres));
  qres.outer = svc->auth_quota_res;
  svc->auth_quota_res = &qres;
  bool answered = auth_dispatch_in_project(svc, req, rp, qp, project.active ? project.project : default_project_id, admin_bypass,
                                           now, arena, AUTH_OUT);
  svc->oidc_request = idp.outer;
  auth_signup_quota_release(svc, &qres);
  svc->auth_quota_res = qres.outer;
  bool left = auth_project_leave(svc, &project, arena);
  bool succeeded = left && answered && *out_status == 200U;
  if (succeeded && idp.continuation) succeeded = auth_oidc_continuation_finish(svc, &idp, now, arena, out_body);
  if (!succeeded) femu_oidc_used_release(svc->oidc_used, idp.reservation);
  if (!left) return auth_reply_oom(arena, AUTH_OUT);
  return answered;
}

static bool auth_dispatch_in_project(femu_services_t *svc,
                                     const femu_http1_req_t *req,
                                     const femu_rest_path_t *rp,
                                     const femu_qparams_t *qp,
                                     femu_slice_t default_project_id,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  /* A request for a tenant runs in that tenant's store (`femu_auth_tenant.c`). */
  auth_tenant_scope_t scope;
  if (auth_tenant_enter(svc, req, rp, qp, default_project_id, admin_bypass, now, arena, &scope, AUTH_OUT)) return true;
  {
    const char *service = auth_api_service(rp);
    femu_slice_t mp_key = femu_slice_from_bytes(NULL, 0U);
    if (service != NULL && auth_resolve_api_key(svc, req, qp, arena, &mp_key) &&
        femu_auth_api_key_refused(true, svc->profile.auth_api_key_count > 0U, auth_key_in_default_list(svc, mp_key),
                                  auth_project_api_key_registered(svc, mp_key), auth_project_has_named_sessions(svc),
                                  auth_project_path_has_project(rp))) {
      if (scope.active && !auth_tenant_leave(svc, &scope, arena)) return auth_reply_oom(arena, AUTH_OUT);
      return auth_reply_invalid_api_key(arena, service, AUTH_OUT);
    }
  }
  if (!scope.active) return auth_dispatch_routes(svc, req, rp, qp, default_project_id, admin_bypass, now, arena, AUTH_OUT);
  bool answered = auth_dispatch_routes(svc, req, &scope.rp, qp, default_project_id, admin_bypass, now, arena, AUTH_OUT);
  if (!auth_tenant_leave(svc, &scope, arena)) return auth_reply_oom(arena, AUTH_OUT);
  return answered;
}

static bool auth_dispatch_routes(femu_services_t *svc,
                                 const femu_http1_req_t *req,
                                 const femu_rest_path_t *rp,
                                 const femu_qparams_t *qp,
                                 femu_slice_t default_project_id,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body) {
  for (size_t i = 0U; i < femu_auth_extra_route_count(); i++) {
    if (k_auth_extra_routes[i](svc, req, rp, qp, default_project_id, admin_bypass, now, arena, AUTH_OUT)) return true;
  }
  /* =========================================================================
   * 1. Emulator Inspection & Account Wipe Routes:
   *    `GET /emulator/v1/projects/{project}/[tenants/{t}/]{oobCodes,verificationCodes}`
   *    `DELETE /emulator/v1/projects/{project}/[tenants/{t}/]accounts`
   * ========================================================================= */
  if (rp->custom_method.len == 0U &&
      ((rp->segment_count == 5U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("emulator")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[2], femu_slice_from_cstr("projects")) &&
        rp->segments[3].len > 0U) ||
       (rp->segment_count == 7U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("emulator")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[2], femu_slice_from_cstr("projects")) &&
        rp->segments[3].len > 0U &&
        femu_slice_eq(rp->segments[4], femu_slice_from_cstr("tenants")) &&
        rp->segments[5].len > 0U))) {
    femu_slice_t leaf = rp->segments[rp->segment_count - 1U];

    /* The current code of every TOTP factor and enrollment session (`emulator_totp_codes`, revealed by
     * default; 404 when `auth.totp.revealCodes` is false or `productionExact` is true). */
    if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
        femu_slice_eq(leaf, femu_slice_from_cstr("totpCodes"))) {
      if (!svc->profile.auth_totp_reveal_codes) return auth_reply_not_found(AUTH_OUT);
      return auth_emulator_totp_codes(svc, now, arena, AUTH_OUT);
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
        femu_slice_eq(leaf, femu_slice_from_cstr("oobCodes"))) {
      auth_scan_ctx_t sc;
      memset(&sc, 0, sizeof(sc));
      sc.arena = arena;
      sc.pfx = femu_slice_from_cstr("oob/");
      (void)femu_btree_range_scan(&svc->auth_store,
                                  (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("oob/")},
                                  (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("oob0")},
                                  false, 0U, 0U, auth_scan_cb, &sc);
      if (sc.oom) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 256U);
      (void)femu_sbuf_puts(&rb, "{\"oobCodes\":[");
      size_t em = 0U;
      for (size_t i = 0U; i < sc.count; i++) {
        femu_json_val_t jo;
        if (femu_json_parse(sc.vals[i], arena, &jo) != FEMU_JSON_OK || jo.kind != FEMU_JSON_OBJECT) continue;
        const femu_json_val_t *jst = femu_json_object_get(&jo, femu_slice_from_cstr("state"));
        if (jst != NULL && jst->kind == FEMU_JSON_INT64 && jst->u.int64_val != 1LL) continue;
        const femu_json_val_t *jem = femu_json_object_get(&jo, femu_slice_from_cstr("email"));
        const femu_json_val_t *jrt = femu_json_object_get(&jo, femu_slice_from_cstr("requestType"));
        const femu_json_val_t *jlk = femu_json_object_get(&jo, femu_slice_from_cstr("oobLink"));
        if (em > 0U) (void)femu_sbuf_put_byte(&rb, ',');
        (void)femu_sbuf_puts(&rb, "{\"email\":");
        (void)femu_sbuf_put_json_str(&rb, (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_puts(&rb, ",\"oobCode\":");
        (void)femu_sbuf_put_json_str(&rb, sc.keys[i]);
        (void)femu_sbuf_puts(&rb, ",\"oobLink\":");
        (void)femu_sbuf_put_json_str(&rb, (jlk != NULL && jlk->kind == FEMU_JSON_STRING) ? jlk->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_puts(&rb, ",\"requestType\":");
        (void)femu_sbuf_put_json_str(&rb, (jrt != NULL && jrt->kind == FEMU_JSON_STRING) ? jrt->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_put_byte(&rb, '}');
        em++;
      }
      (void)femu_sbuf_puts(&rb, "]}");
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
        femu_slice_eq(leaf, femu_slice_from_cstr("verificationCodes"))) {
      auth_scan_ctx_t sc;
      memset(&sc, 0, sizeof(sc));
      sc.arena = arena;
      sc.pfx = femu_slice_from_cstr("vcode/");
      (void)femu_btree_range_scan(&svc->auth_store,
                                  (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("vcode/")},
                                  (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("vcode0")},
                                  false, 0U, 0U, auth_scan_cb, &sc);
      if (sc.oom) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 256U);
      (void)femu_sbuf_puts(&rb, "{\"verificationCodes\":[");
      /* Oldest first (`verification_codes`): by the sequence number the session names. */
      auth_seq_order_t *order = (auth_seq_order_t *)femu_arena_alloc(arena, (sc.count + 1U) * sizeof(auth_seq_order_t));
      if (order == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      for (size_t i = 0U; i < sc.count; i++) {
        order[i].seq = auth_session_seq(sc.keys[i]);
        order[i].index = i;
      }
      qsort(order, sc.count, sizeof(order[0]), cmp_auth_seq_order);
      size_t em = 0U;
      for (size_t oi = 0U; oi < sc.count; oi++) {
        size_t i = order[oi].index;
        femu_json_val_t jv;
        if (femu_json_parse(sc.vals[i], arena, &jv) != FEMU_JSON_OK || jv.kind != FEMU_JSON_OBJECT) continue;
        const femu_json_val_t *jst = femu_json_object_get(&jv, femu_slice_from_cstr("state"));
        if (jst != NULL && jst->kind == FEMU_JSON_INT64 && jst->u.int64_val != 1LL) continue;
        const femu_json_val_t *jph = femu_json_object_get(&jv, femu_slice_from_cstr("phoneNumber"));
        const femu_json_val_t *jcd = femu_json_object_get(&jv, femu_slice_from_cstr("code"));
        if (em > 0U) (void)femu_sbuf_put_byte(&rb, ',');
        (void)femu_sbuf_puts(&rb, "{\"phoneNumber\":");
        (void)femu_sbuf_put_json_str(&rb, (jph != NULL && jph->kind == FEMU_JSON_STRING) ? jph->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_puts(&rb, ",\"sessionInfo\":");
        (void)femu_sbuf_put_json_str(&rb, sc.keys[i]);
        (void)femu_sbuf_puts(&rb, ",\"code\":");
        (void)femu_sbuf_put_json_str(&rb, (jcd != NULL && jcd->kind == FEMU_JSON_STRING) ? jcd->u.str_val : femu_slice_from_cstr(""));
        (void)femu_sbuf_put_byte(&rb, '}');
        em++;
      }
      (void)femu_sbuf_puts(&rb, "]}");
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")) &&
        femu_slice_eq(leaf, femu_slice_from_cstr("accounts"))) {
      if (!auth_wipe_accounts(svc, arena)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      /* The store's reset generation moves on: its used OIDC credentials are forgotten (`used_credential_key`). */
      auth_oidc_forget_scope(svc, default_project_id);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_cstr("{}");
      return true;
    }
  }

  /* =========================================================================
   * 2. Secure Token Refresh: `POST /securetoken.googleapis.com/v1/token` or `POST /v1/token`
   * ========================================================================= */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) && rp->custom_method.len == 0U &&
      ((rp->segment_count == 3U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("securetoken.googleapis.com")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[2], femu_slice_from_cstr("token"))) ||
       (rp->segment_count == 2U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("token"))))) {
    /* Strict answers a refusal as Secure Token does (`secure_token_error_shape`) and reads the grant type first
     * (`refresh`, identity_toolkit.rs 13738-13745: an empty member is an absent one). */
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    femu_slice_t rtok = femu_slice_from_cstr("");
    femu_slice_t grant = femu_slice_from_bytes(NULL, 0U);
    femu_json_val_t jb;
    if (femu_json_parse(req->body, arena, &jb) == FEMU_JSON_OK && jb.kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jrt = femu_json_object_get(&jb, femu_slice_from_cstr("refresh_token"));
      if (jrt == NULL) jrt = femu_json_object_get(&jb, femu_slice_from_cstr("refreshToken"));
      if (jrt != NULL && jrt->kind == FEMU_JSON_STRING) rtok = jrt->u.str_val;
      grant = auth_json_str_member(&jb, "grant_type");
      if (grant.ptr == NULL) grant = auth_json_str_member(&jb, "grantType");
    } else {
      femu_qparams_t form_qp;
      femu_svc_parse_qparams(req->body, arena, &form_qp);
      if (!femu_svc_get_qparam(&form_qp, "refresh_token", &rtok)) (void)femu_svc_get_qparam(&form_qp, "refreshToken", &rtok);
      if (!femu_svc_get_qparam(&form_qp, "grant_type", &grant)) (void)femu_svc_get_qparam(&form_qp, "grantType", &grant);
    }
    if (strict || rtok.len == 0U) {
      const char *refusal = NULL;
      if (grant.len == 0U) refusal = "MISSING_GRANT_TYPE";
      else if (!femu_slice_eq(grant, femu_slice_from_cstr("refresh_token"))) refusal = "INVALID_GRANT_TYPE";
      else if (rtok.len == 0U) refusal = "MISSING_REFRESH_TOKEN";
      if (refusal != NULL) return auth_reply_secure_token_invalid(arena, refusal, AUTH_OUT);
    }
    const char *refresh_err = NULL;
    femu_slice_t uid;
    auth_user_rec_t urec;
    const femu_json_val_t *custom_session = NULL;
    auth_oidc_refresh_session_t oidc_session;
    int64_t session_began = 0;
    if (!auth_redeem_refresh_token(svc, default_project_id, rtok, strict, arena, &uid, &urec, &custom_session, &oidc_session,
                                   &session_began, &refresh_err)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (refresh_err != NULL) {
      return strict ? auth_reply_secure_token_invalid(arena, refresh_err, AUTH_OUT)
                    : auth_reply_invalid(arena, refresh_err, out_status, out_reason, out_content_type, out_body);
    }
    /* A custom-token session stays one, with its developer claims (`refresh`: the session's provider and claims). */
    femu_slice_t prov = custom_session != NULL ? femu_slice_from_cstr("custom") : auth_record_provider(&urec);
    bool oidc_refresh = oidc_session.provider.ptr != NULL;
    if (oidc_refresh) {
      prov = oidc_session.provider;
      custom_session = oidc_session.claims;
    }
    femu_slice_t id_tok, new_rt;
    if (!issue_user_tokens(svc, default_project_id, &urec, custom_session, oidc_session.attributes, prov, oidc_refresh ? &oidc_session.second : NULL, true,
                           strict ? &session_began : NULL, now, arena, &id_tok, oidc_refresh ? NULL : &new_rt)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    /* The issuance is recorded with the response (`finish_token_response`). */
    auth_mark_token_issued(&urec, now);
    femu_slice_t rt_ujson;
    femu_slice_t rt_uk = auth_uid_key(arena, uid);
    if (rt_uk.ptr == NULL || !serialize_stored_user(&urec, arena, &rt_ujson)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t rt_staged;
    femu_btree_fork_view(&svc->auth_store, &rt_staged);
    if (femu_btree_upsert(&rt_staged, rt_uk, rt_ujson, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&rt_staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 384U);
    (void)femu_sbuf_puts(&rb, "{\"id_token\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    /* The refresh token the request named (`refresh`: `"refresh_token": token`). */
    (void)femu_sbuf_puts(&rb, ",\"refresh_token\":");
    (void)femu_sbuf_put_json_str(&rb, rtok);
    (void)femu_sbuf_puts(&rb, ",\"user_id\":");
    (void)femu_sbuf_put_json_str(&rb, uid);
    /* The client SDK reads the ID token from `access_token` (`refresh`: both members carry it). */
    (void)femu_sbuf_puts(&rb, ",\"access_token\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"project_id\":");
    (void)femu_sbuf_put_json_str(&rb, auth_project_number_or_id(svc, default_project_id, arena));
    (void)femu_sbuf_puts(&rb, ",\"expires_in\":\"3600\",\"token_type\":\"Bearer\"}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&rt_staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &rt_staged);
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  {
    femu_slice_t mfa_resource;
    if (auth_is_v2_mfa_route(req, rp, &mfa_resource)) {
      return auth_dispatch_mfa(svc, mfa_resource, rp->custom_method, req->body, default_project_id, now, arena, AUTH_OUT);
    }
  }

  /* =========================================================================
   * 3. Identity Toolkit Route Matching (EndUser & Project-Scoped Admin)
   * ========================================================================= */
  bool is_enduser_accounts =
      ((rp->segment_count == 3U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[2], femu_slice_from_cstr("accounts"))) ||
       (rp->segment_count == 2U &&
        femu_slice_eq(rp->segments[0], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(rp->segments[1], femu_slice_from_cstr("accounts"))));

  bool is_project_accounts = false;
  bool is_project_query_accounts = false;
  femu_slice_t eff_proj = default_project_id;

  if (rp->segment_count == 5U &&
      femu_slice_eq(rp->segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com")) &&
      femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp->segments[2], femu_slice_from_cstr("projects")) &&
      rp->segments[3].len > 0U &&
      femu_slice_eq(rp->segments[4], femu_slice_from_cstr("accounts"))) {
    is_project_accounts = true;
    eff_proj = rp->segments[3];
  } else if (rp->segment_count == 4U &&
             femu_slice_eq(rp->segments[0], femu_slice_from_cstr("v1")) &&
             femu_slice_eq(rp->segments[1], femu_slice_from_cstr("projects")) &&
             rp->segments[2].len > 0U &&
             femu_slice_eq(rp->segments[3], femu_slice_from_cstr("accounts"))) {
    is_project_accounts = true;
    eff_proj = rp->segments[2];
  } else if (rp->segment_count == 4U &&
             femu_slice_eq(rp->segments[0], femu_slice_from_cstr("identitytoolkit.googleapis.com")) &&
             femu_slice_eq(rp->segments[1], femu_slice_from_cstr("v1")) &&
             femu_slice_eq(rp->segments[2], femu_slice_from_cstr("projects")) &&
             rp->segments[3].len > 0U &&
             femu_slice_eq(rp->custom_method, femu_slice_from_cstr("queryAccounts"))) {
    is_project_query_accounts = true;
    eff_proj = rp->segments[3];
  } else if (rp->segment_count == 3U &&
             femu_slice_eq(rp->segments[0], femu_slice_from_cstr("v1")) &&
             femu_slice_eq(rp->segments[1], femu_slice_from_cstr("projects")) &&
             rp->segments[2].len > 0U &&
             femu_slice_eq(rp->custom_method, femu_slice_from_cstr("queryAccounts"))) {
    is_project_query_accounts = true;
    eff_proj = rp->segments[2];
  }

  bool is_session_cookie = auth_is_project_method(rp, "createSessionCookie", &eff_proj);
  if (!is_enduser_accounts && !is_project_accounts && !is_project_query_accounts && !is_session_cookie) {
    return false;
  }

  /* 3a. Admin `GET .../projects/{project}/accounts:batchGet` */
  if (is_project_accounts && femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(rp->custom_method, femu_slice_from_cstr("batchGet"))) {
    if (!admin_bypass) {
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t max_sl = femu_slice_from_cstr("");
    bool has_max = femu_svc_get_qparam(qp, "maxResults", &max_sl);
    uint64_t raw_max = 1000ULL;
    bool strict_download = svc->profile.kind == FEMU_PROFILE_STRICT;
    femu_json_val_t page_body;
    bool has_page_body = false;
    if (strict_download && req->body.len > 0U) {
      femu_json_err_t err = femu_json_parse(req->body, arena, &page_body);
      if (err == FEMU_JSON_ERR_OOM) return auth_reply_oom(arena, AUTH_OUT);
      has_page_body = err == FEMU_JSON_OK && page_body.kind == FEMU_JSON_OBJECT;
    }
    if (!has_max && has_page_body) {
      const femu_json_val_t *value = femu_json_object_get(&page_body, femu_slice_from_cstr("maxResults"));
      if (value != NULL) {
        has_max = true;
        if (value->kind == FEMU_JSON_STRING) max_sl = value->u.str_val;
        else if (femu_json_write(value, arena, &max_sl) != FEMU_JSON_OK) return auth_reply_oom(arena, AUTH_OUT);
      }
    }
    if (has_max && max_sl.len > 0U && max_sl.ptr[0] == (uint8_t)'+') {
      max_sl.ptr++;
      max_sl.len--;
    }
    if (has_max && !femu_svc_parse_u64_strict(max_sl, &raw_max)) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : maxResults must be a number", out_status, out_reason, out_content_type, out_body);
    }
    uint64_t clamped = FemuStorageAuthSpec_st_clamp_page_max(has_max, raw_max, 1000ULL);
    /* Production answers `maxResults` 0 with no user (`admin_batch_get`, 13242-13250). */
    if (has_max && raw_max == 0ULL) clamped = 0ULL;
    femu_slice_t cursor = femu_slice_from_cstr("");
    bool has_cursor_query = femu_svc_get_qparam(qp, "nextPageToken", &cursor);
    if (!has_cursor_query && has_page_body) {
      const femu_json_val_t *value = femu_json_object_get(&page_body, femu_slice_from_cstr("nextPageToken"));
      if (value != NULL && value->kind == FEMU_JSON_STRING) cursor = value->u.str_val;
    }
    bool has_cursor = cursor.len > 0U;

    auth_scan_ctx_t sc;
    memset(&sc, 0, sizeof(sc));
    sc.arena = arena;
    sc.pfx = femu_slice_from_cstr("uid/");
    (void)femu_btree_range_scan(&svc->auth_store,
                                (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")},
                                (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")},
                                false, 0U, 0U, auth_scan_cb, &sc);
    if (sc.oom) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    size_t st = 0U;
    if (has_cursor) {
      while (st < sc.count && femu_slice_cmp(sc.keys[st], cursor) <= 0) st++;
    }
    // tmt:ignore[comparison-boundary] when equal both branches give 0
    size_t avail = sc.count > st ? (sc.count - st) : 0U;
    // tmt:ignore[comparison-boundary,comparison-margin] when equal (or one apart in the margin variant's sense) both branches give the same value
    size_t take = avail > (size_t)clamped ? (size_t)clamped : avail;
    bool has_more = avail > take;

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 256U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[");
    size_t listed = 0U;
    for (size_t i = 0U; i < take; i++) {
      bool written = false;
      femu_json_val_t stored_user;
      if (strict_download && femu_auth_parse_stored_user(sc.vals[st + i], arena, &stored_user) == FEMU_JSON_OK && stored_user.kind == FEMU_JSON_OBJECT) {
        auth_user_rec_t rec;
        parse_stored_user(&stored_user, &rec);
        if (listed > 0U) (void)femu_sbuf_put_byte(&rb, ',');
        if (!auth_download_hash_material(svc, &rec, arena) || !auth_put_account_info(&rb, &rec, arena, svc->profile.kind, false)) {
          femu_sbuf_free(&rb);
          return auth_reply_oom(arena, AUTH_OUT);
        }
        listed++;
        continue;
      }
      if (strict_download) continue;
      if (!auth_put_stored_account_info(&rb, sc.vals[st + i], listed > 0U, arena, &written, svc->profile.kind)) {
        femu_sbuf_free(&rb);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (written) listed++;
    }
    (void)femu_sbuf_put_byte(&rb, ']');
    if (listed == 0U) {
      /* A page without a user has no `users` (`admin_batch_get`, 13281-13284). */
      femu_sbuf_free(&rb);
      femu_sbuf_init(&rb, arena, 96U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\"");
    }
    if (has_more && take > 0U) {
      (void)femu_sbuf_puts(&rb, ",\"nextPageToken\":");
      (void)femu_sbuf_put_json_str(&rb, sc.keys[st + take - 1U]);
    }
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  bool is_admin_create = is_project_accounts && rp->custom_method.len == 0U;
  if (!femu_slice_eq(req->method, femu_slice_from_cstr("POST")) || (rp->custom_method.len == 0U && !is_admin_create)) {
    return false;
  }

  bool is_batch_create = is_project_accounts && femu_slice_eq(rp->custom_method, femu_slice_from_cstr("batchCreate"));
  bool is_admin_query = is_project_query_accounts ||
                        (is_project_accounts && femu_slice_eq(rp->custom_method, femu_slice_from_cstr("query")));
  femu_json_val_t jb;
  memset(&jb, 0, sizeof(jb));
  if (req->body.len == 0U) {
    jb.kind = FEMU_JSON_OBJECT;
  } else {
    /* Imported timestamps distinguish the token -0 from integer zero and quote unsigned values exactly in errors. */
    femu_json_err_t parsed = is_batch_create ? femu_json_parse_preserve_number_kinds(req->body, arena, &jb)
                                             : femu_json_parse(req->body, arena, &jb);
    /* Account handlers read optional fields from a Value. Non-objects have no named fields. */
    bool detailed = is_batch_create || (is_admin_query && svc->profile.kind == FEMU_PROFILE_EMULATOR);
    uint32_t issue = femu_auth_account_json_issue(detailed, parsed == FEMU_JSON_OK, true);
    if (issue == 2U) return auth_reply_malformed_json(req, arena, AUTH_OUT);
    if (issue == 1U) return auth_reply_invalid(arena, "Malformed JSON", AUTH_OUT);
  }

  /* The administrator's own routes: creation, the session cookie, import and bulk deletion. */
  if (is_admin_create || is_session_cookie || is_batch_create ||
      (is_project_accounts && femu_slice_eq(rp->custom_method, femu_slice_from_cstr("batchDelete")))) {
    if (!admin_bypass) {
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_admin_create) return auth_admin_create(svc, &jb, now, arena, out_status, out_reason, out_content_type, out_body);
    if (is_session_cookie) {
      return auth_create_session_cookie(svc, &jb, eff_proj, now, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_batch_create) {
      return auth_admin_batch_create(svc, &jb, now, arena, out_status, out_reason, out_content_type, out_body);
    }
    return auth_admin_batch_delete(svc, &jb, arena, out_status, out_reason, out_content_type, out_body);
  }

  /* 3b. Admin `POST .../projects/{project}/accounts:query` & `:queryAccounts` */
  if (is_admin_query) {
    if (!admin_bypass) {
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (svc->profile.kind == FEMU_PROFILE_STRICT) return auth_admin_query_strict(svc, &jb, arena, AUTH_OUT);
    return auth_admin_query_emulator(svc, &jb, arena, AUTH_OUT);
  }

  /* Project-scoped `/projects/{project}/accounts:*` calls require `Bearer owner` */
  if (is_project_accounts && !admin_bypass) {
    return femu_services_reply_svc_err(
        FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
  }

  femu_slice_t cm = rp->custom_method;

  if (is_enduser_accounts || is_project_accounts) {
    const char *denial = auth_config_denial(svc, cm, is_enduser_accounts, &jb, now, arena);
    if (denial != NULL) return auth_reply_invalid(arena, denial, out_status, out_reason, out_content_type, out_body);
    if (is_enduser_accounts && auth_may_create_end_user(svc, cm, &jb, now, arena)) {
      uint16_t qst = 400U;
      const char *qdenial = auth_signup_quota_reserve(svc, default_project_id, now, arena, &qst);
      if (qdenial != NULL) {
        if (strcmp(qdenial, "INTERNAL") == 0) return auth_reply_oom(arena, AUTH_OUT);
        if (qst == 500U) return auth_reply_quota_unavailable(arena, AUTH_OUT);
        return auth_reply_invalid(arena, qdenial, out_status, out_reason, out_content_type, out_body);
      }
    }
  }

  /* 3c. `accounts:signUp` (Email/Password, Anonymous `{}`, & `idToken` Anonymous Upgrade!) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signUp"))) {
    const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    const femu_json_val_t *jpw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
    const femu_json_val_t *jlid = femu_json_object_get(&jb, femu_slice_from_cstr("localId"));
    const femu_json_val_t *jdn = femu_json_object_get(&jb, femu_slice_from_cstr("displayName"));
    const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));

    /* `localId` is the administrator's parameter: on the end-user route any non-null one is refused before
     * anything else is looked at (reference `sign_up`, `UNEXPECTED_PARAMETER : User ID`), so a caller cannot
     * choose the uid of the account it creates. */
    if (!admin_bypass && jlid != NULL && jlid->kind != FEMU_JSON_NULL) {
      return auth_reply_invalid(arena, "UNEXPECTED_PARAMETER : User ID", out_status, out_reason, out_content_type, out_body);
    }
    if (jdn != NULL && jdn->kind == FEMU_JSON_STRING && auth_has_control_character(jdn->u.str_val)) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : displayName must not contain control characters", AUTH_OUT);
    }
    if (jem != NULL && jem->kind != FEMU_JSON_NULL && jem->kind != FEMU_JSON_STRING)
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : email must be a string", AUTH_OUT);
    femu_slice_t email = (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr("");
    /* Any non-null `idToken` names a session to upgrade (reference `sign_up`: `has_session`); an empty or
     * non-string one is then refused as an invalid token, never read as absent. */
    bool has_tok = (jtok != NULL && jtok->kind != FEMU_JSON_NULL);
    bool pw_is_string = (jpw != NULL && jpw->kind == FEMU_JSON_STRING);

    /* Reference order (`sign_up`): the email is missing before the password is, and both before anything is
     * verified. An administrator's creation may carry an email without a password. */
    if (!admin_bypass && (has_tok || jem != NULL || jpw != NULL)) {
      if (email.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      if (!pw_is_string || jpw->u.str_val.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_PASSWORD", out_status, out_reason, out_content_type, out_body);
      }
    }
    /* An empty password is no password for the administrator either (reference `sign_up`, which refuses it
     * from any caller): the address is missing first, then the password. */
    if (admin_bypass && pw_is_string && jpw->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, email.len == 0U ? "MISSING_EMAIL" : "MISSING_PASSWORD", out_status, out_reason,
                                out_content_type, out_body);
    }
    if (!has_tok) {
      const char *pw_refusal =
          (!admin_bypass && pw_is_string) ? auth_registration_password_refusal(jpw->u.str_val) : NULL;
      if (pw_refusal == NULL && pw_is_string) pw_refusal = auth_policy_refusal(svc, jpw->u.str_val, false, arena);
      if (pw_refusal != NULL && pw_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (pw_refusal != NULL) {
        return auth_reply_invalid(arena, pw_refusal, out_status, out_reason, out_content_type, out_body);
      }
      if (email.len > 0U && !auth_email_storable(email)) {
        return auth_reply_invalid(arena, "INVALID_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
    }

    if (has_tok) {
      /* Upgrade existing anonymous account in-place! */
      femu_slice_t up_uid;
      const char *terr = "INVALID_ID_TOKEN";
      if (jtok->kind != FEMU_JSON_STRING ||
          !auth_verify_account_token(svc, eff_proj, jtok->u.str_val, now, arena, &up_uid, &terr)) {
        return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
      }
      bool found = false;
      auth_user_rec_t urec;
      if (!load_user_by_uid(&svc->auth_store, up_uid, arena, &found, &urec, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (email.len == 0U || jpw == NULL || jpw->kind != FEMU_JSON_STRING || jpw->u.str_val.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      /* The session is authenticated before its password and address are judged (reference order). */
      {
        const char *pw_refusal = auth_registration_password_refusal(jpw->u.str_val);
        if (pw_refusal == NULL) pw_refusal = auth_policy_refusal(svc, jpw->u.str_val, false, arena);
        if (pw_refusal != NULL && pw_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
        if (pw_refusal != NULL || !auth_email_storable(email)) {
          return auth_reply_invalid(arena, pw_refusal != NULL ? pw_refusal : "INVALID_EMAIL", out_status,
                                              out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t new_ek = auth_email_key(arena, email);
      if (new_ek.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (auth_email_taken(&svc->auth_store, arena, email, up_uid)) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t old_email = urec.email;
      urec.email = auth_stored_email(new_ek);
      if (jdn != NULL && jdn->kind == FEMU_JSON_STRING) urec.display_name = jdn->u.str_val;
      char pwh[65];
      auth_hash_password_hex(svc, jpw->u.str_val, pwh);
      urec.password_hash = femu_slice_from_bytes((const uint8_t *)pwh, 64U);
      auth_mark_password_set(&urec, now);

      auth_mark_signed_in(&urec, now);
      femu_slice_t ujson, id_tok, ref_tok;
      femu_slice_t uk = auth_uid_key(arena, up_uid);
      if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson) ||
          !issue_user_jwt_and_refresh(svc, eff_proj, &urec, femu_slice_from_cstr("password"), now, arena, &id_tok, &ref_tok)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_cow_btree_t staged;
      femu_btree_fork_view(&svc->auth_store, &staged);
      if (old_email.len > 0U) {
        femu_slice_t oek = auth_email_key(arena, old_email);
        if (oek.ptr == NULL || (!femu_slice_eq(oek, new_ek) && femu_btree_remove(&staged, oek, NULL) != FEMU_STORE_OK)) {
          femu_btree_destroy(&staged);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      if (femu_btree_upsert(&staged, new_ek, up_uid, NULL) != FEMU_STORE_OK ||
          femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 512U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#SignupNewUserResponse\",\"localId\":");
      (void)femu_sbuf_put_json_str(&rb, up_uid);
      (void)femu_sbuf_puts(&rb, ",\"email\":");
      (void)femu_sbuf_put_json_str(&rb, urec.email);
      auth_put_sign_up_display_name(svc, &rb, &urec);
      (void)femu_sbuf_puts(&rb, ",\"idToken\":");
      (void)femu_sbuf_put_json_str(&rb, id_tok);
      (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
      (void)femu_sbuf_put_json_str(&rb, ref_tok);
      (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"}");
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    femu_slice_t ek = femu_slice_from_bytes(NULL, 0U);
    if (email.len > 0U) {
      ek = auth_email_key(arena, email);
      if (ek.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (auth_email_taken(&svc->auth_store, arena, email, femu_slice_from_bytes(NULL, 0U))) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
    }

    femu_slice_t uid;
    uint64_t next_seq_after = svc->next_uid_seq;
    bool used_auto = false;
    if (jlid != NULL && jlid->kind == FEMU_JSON_STRING && jlid->u.str_val.len > 0U) {
      uid = jlid->u.str_val;
    } else {
      if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &uid, &next_seq_after)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc->next_uid_seq = next_seq_after;
      used_auto = true;
    }
    femu_slice_t uk = auth_uid_key(arena, uid);
    if (uk.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t ex_u;
    if (femu_btree_get(&svc->auth_store, uk, &ex_u)) {
      return auth_reply_invalid(arena, "DUPLICATE_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
    }

    char pw_hex[65] = {0};
    bool has_pw = (jpw != NULL && jpw->kind == FEMU_JSON_STRING && jpw->u.str_val.len > 0U);
    if (jpw != NULL && jpw->kind == FEMU_JSON_STRING) {
      auth_hash_password_hex(svc, jpw->u.str_val, pw_hex);
    }

    auth_user_rec_t urec;
    memset(&urec, 0, sizeof(urec));
    uint64_t assigned_tv = svc->next_token_version;
    urec.uid = uid;
    urec.email = email.len > 0U ? auth_stored_email(ek) : email;
    urec.display_name = (jdn != NULL && jdn->kind == FEMU_JSON_STRING) ? jdn->u.str_val : femu_slice_from_cstr("");
    urec.password_hash = femu_slice_from_bytes((const uint8_t *)pw_hex, strlen(pw_hex));
    urec.token_version = assigned_tv;

    bool is_anon = (email.len == 0U && !has_pw);
    const femu_json_val_t *sess_claims = NULL;
    auth_new_account_refusal_t su_refusal;
    memset(&su_refusal, 0, sizeof(su_refusal));
    /* Identity Platform runs no blocking function for anonymous sign-up (`identity_toolkit.rs`:
     * `runs_hooks = !matches!(sign_in_method, Some("anonymous" | "custom"))`, where a sign-up without a
     * string `password` is "anonymous"). */
    if (!admin_bypass && has_pw) {
      if (!auth_run_blocking_hook(svc,
                                  0U, /* beforeCreate */
                                  &urec,
                                  femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeCreate\",\"signInMethod\":\"password\"}"),
                                  now,
                                  arena,
                                  NULL,
                                  NULL,
                                  NULL,
                                  out_status,
                                  out_reason,
                                  out_content_type,
                                  out_body)) {
        return true;
      }
      /* beforeSignIn runs even when beforeCreate's response disabled the account; whether the new account
       * gets a session is decided after it is created (below). */
      if (!auth_run_before_sign_in_with_ctx(svc, true, &urec,
          femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSignIn\",\"signInMethod\":\"password\"}"),
          now, arena, &sess_claims, NULL, &su_refusal, AUTH_OUT)) {
        return true;
      }
    }

    /* Re-verify UID & email uniqueness against live `svc->auth_store` and assign fresh
     * `token_version` AFTER `beforeCreate` / `beforeSignIn` (which may pump re-entrant Auth RPCs!). */
    (void)used_auto;
    {
      femu_slice_t ex_u2;
      if (femu_btree_get(&svc->auth_store, uk, &ex_u2)) {
        return auth_reply_invalid(arena, "DUPLICATE_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
      }
      if (email.len > 0U && auth_email_taken(&svc->auth_store, arena, email, femu_slice_from_bytes(NULL, 0U))) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
    }
    assigned_tv = svc->next_token_version;
    urec.token_version = assigned_tv;
    auth_mark_created(&urec, now);
    if (has_pw) auth_mark_password_set(&urec, now);
    /* An account an admin creates has not signed in (`lastSignInTime` absent in its events). */
    if (!admin_bypass) auth_mark_signed_in(&urec, now);

    femu_slice_t ujson, id_tok, ref_tok;
    if (!serialize_stored_user(&urec, arena, &ujson) ||
        !issue_user_jwt_and_refresh_ex(svc,
                                       eff_proj,
                                       &urec,
                                       sess_claims,
                                       is_anon ? femu_slice_from_cstr("anonymous") : femu_slice_from_cstr("password"),
                                       now,
                                       arena,
                                       &id_tok,
                                       &ref_tok)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 512U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#SignupNewUserResponse\",\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, uid);
    if (!is_anon) {
      (void)femu_sbuf_puts(&rb, ",\"email\":");
      (void)femu_sbuf_put_json_str(&rb, urec.email);
    }
    auth_put_sign_up_display_name(svc, &rb, &urec);
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        (email.len > 0U && femu_btree_upsert(&staged, ek, uid, NULL) != FEMU_STORE_OK)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!auth_stage_user_event(svc, 0U, &urec, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!auth_signup_quota_commit(svc, now, arena)) {
      femu_btree_destroy(&staged);
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return auth_reply_quota_unavailable(arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_token_version = assigned_tv + 1ULL;
    auth_commit_user_event(svc);
    if (auth_new_account_kept_without_session(true, &su_refusal, &urec)) {
      return auth_reply_kept_new_account(&su_refusal, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3d. `accounts:signInWithPassword` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithPassword"))) {
    const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    const femu_json_val_t *jpw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
    /* Reference order (`sign_in_with_password`): the email is checked (present, has an `@`) before the password. */
    {
      const char *refusal = NULL;
      if (jem == NULL || jem->kind != FEMU_JSON_STRING) {
        refusal = "MISSING_EMAIL";
      } else if (jem->u.str_val.len == 0U || memchr(jem->u.str_val.ptr, '@', jem->u.str_val.len) == NULL) {
        refusal = "INVALID_EMAIL";
      } else if (jpw == NULL || jpw->kind != FEMU_JSON_STRING || jpw->u.str_val.len == 0U) {
        refusal = "MISSING_PASSWORD";
      }
      if (refusal != NULL) {
        return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
    }
    /* With improved email privacy an unknown address and a wrong password are one answer
     * (`verify_password_with_imports`); the password is hashed either way. */
    bool private_answers = auth_load_project_config(svc).improved_email_privacy;
    const char *unknown_email = private_answers ? "INVALID_LOGIN_CREDENTIALS" : "EMAIL_NOT_FOUND";
    char got_hex[65];
    auth_hash_password_hex(svc, jpw->u.str_val, got_hex);
    /* The address's owner a password sign-in reaches (`password_owner_by_email`, store.rs 5299): of several, the
     * earliest with a password. */
    bool owned = false;
    femu_slice_t uid;
    if (!auth_email_password_owner(&svc->auth_store, arena, jem->u.str_val, &owned, &uid)) return auth_reply_oom(arena, AUTH_OUT);
    if (!owned) {
      return auth_reply_invalid(arena, unknown_email, out_status, out_reason, out_content_type, out_body);
    }
    bool found = false;
    auth_user_rec_t urec;
    if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!found) {
      return auth_reply_invalid(arena, unknown_email, out_status, out_reason, out_content_type, out_body);
    }
    /* The official emulator reports a disabled account before it checks the password. */
    if (urec.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }
    /* An imported foreign hash is checked under its spec (`verify_password_with_imports`); one that cannot be
     * evaluated fails the sign-in internally, as production does. */
    femu_slice_t imported_hash = femu_slice_from_bytes(NULL, 0U);
    if (auth_password_hash_is_imported(urec.password_hash)) {
      imported_hash = urec.password_hash;
      auth_imported_verdict_t verdict =
          auth_imported_hash_check(svc->profile.kind == FEMU_PROFILE_STRICT, imported_hash, jpw->u.str_val, arena);
      if (verdict == AUTH_IMPORTED_OOM) return auth_reply_oom(arena, AUTH_OUT);
      if (verdict == AUTH_IMPORTED_FAILURE) return auth_reply_backend_error(AUTH_OUT);
      if (verdict != AUTH_IMPORTED_MATCH) {
        return auth_reply_invalid(arena, private_answers ? "INVALID_LOGIN_CREDENTIALS" : "INVALID_PASSWORD", AUTH_OUT);
      }
    } else if (urec.password_hash.len != 64U ||
               !femu_ct_slice_eq(urec.password_hash, femu_slice_from_bytes((const uint8_t *)got_hex, 64U))) {
      return auth_reply_invalid(arena, private_answers ? "INVALID_LOGIN_CREDENTIALS" : "INVALID_PASSWORD", out_status,
                                out_reason, out_content_type, out_body);
    }
    /* Authenticated first, then the policy's forced upgrade (`validate_existing_password_for_signin`, store.rs
     * 5226-5227): a refusal moves no timestamp and issues nothing. */
    {
      const char *upgrade = auth_policy_refusal(svc, jpw->u.str_val, true, arena);
      if (upgrade != NULL && upgrade[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (upgrade != NULL) return auth_reply_invalid(arena, upgrade, AUTH_OUT);
    }
    /* Enrolled second factors: the sign-in continues at `mfaSignIn`, where beforeSignIn runs. */
    if (auth_second_factor_required(svc, &urec)) {
      /* Production keeps the password sign-in's displayName, empty when the account has none (10690-10698,
       * 10800-10812); the official emulator's pending answer has no profile member. */
      femu_slice_t prefix = femu_slice_from_cstr("{\"kind\":\"identitytoolkit#VerifyPasswordResponse\",\"registered\":true");
      if (auth_mfa_production(svc)) {
        femu_sbuf_t pb;
        femu_sbuf_init(&pb, arena, 128U + urec.display_name.len);
        (void)femu_sbuf_put(&pb, prefix.ptr, prefix.len);
        (void)femu_sbuf_puts(&pb, ",\"displayName\":");
        (void)femu_sbuf_put_json_str(&pb, urec.display_name);
        if (!femu_sbuf_finish_arena(&pb, &prefix)) return auth_reply_oom(arena, AUTH_OUT);
      }
      return auth_begin_second_factor(svc, &urec, femu_slice_from_cstr("password"), prefix, femu_slice_from_bytes(NULL, 0U), now,
                                      arena, AUTH_OUT);
    }
    uint64_t pre_tver = urec.token_version;
    const femu_json_val_t *sess_claims = NULL;
    bool mod_user = false;
    auth_blocking_delta_t pw_delta;
    if (!auth_run_blocking_hook(svc,
                                1U, /* beforeSignIn */
                                &urec,
                                femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSignIn\",\"signInMethod\":\"password\"}"),
                                now,
                                arena,
                                &sess_claims,
                                &mod_user,
                                &pw_delta,
                                out_status,
                                out_reason,
                                out_content_type,
                                out_body)) {
      return true;
    }
    /* Reload live user after `beforeSignIn`, re-verify credential epoch & password hash,
     * and apply ONLY hook deltas onto `live_u` so concurrent Admin SDK updates & indexes stay intact! */
    {
      bool still_found = false;
      auth_user_rec_t live_u;
      if (!load_user_by_uid(&svc->auth_store, uid, arena, &still_found, &live_u, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!still_found) {
        return auth_reply_invalid(arena, "EMAIL_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      /* The credential the password was checked against must still be the account's: the imported hash itself,
       * or this emulator's digest of the password. */
      femu_slice_t checked = imported_hash.ptr != NULL ? imported_hash : femu_slice_from_bytes((const uint8_t *)got_hex, 64U);
      if (live_u.token_version != pre_tver || live_u.password_hash.len != checked.len ||
          !femu_ct_slice_eq(live_u.password_hash, checked)) {
        return auth_reply_invalid(arena, "INVALID_PASSWORD", out_status, out_reason, out_content_type, out_body);
      }
      /* The first successful sign-in against an imported hash replaces it with the digest of the now-known
       * password; `passwordUpdatedAt` stays the import's. */
      if (imported_hash.ptr != NULL) live_u.password_hash = femu_slice_from_bytes((const uint8_t *)got_hex, 64U);
      if (live_u.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      auth_apply_blocking_delta(&live_u, &pw_delta);
      if (live_u.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      urec = live_u;
    }
    /* Every completed sign-in is stored: it moves lastLoginAt and, with a secure token, lastRefreshAt. A legacy
     * token is no issuance (`sign_in_with_password` 10715-10731: `record_sign_in` alone). */
    bool legacy = auth_wants_legacy_token(svc, &jb);
    if (legacy) auth_mark_signed_in_without_token(&urec, now);
    else auth_mark_signed_in(&urec, now);
    /* Staged here, adopted only once the response is built (`finish_token_response`). */
    femu_cow_btree_t staged_u;
    {
      femu_slice_t nujson;
      femu_slice_t uk = auth_uid_key(arena, uid);
      if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &nujson)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_fork_view(&svc->auth_store, &staged_u);
      if (femu_btree_upsert(&staged_u, uk, nujson, NULL) != FEMU_STORE_OK ||
          (legacy && femu_btree_upsert(&staged_u, femu_slice_from_cstr(kAuthLegacyIssuedKey), femu_slice_from_cstr("1"), NULL) != FEMU_STORE_OK)) {
        femu_btree_destroy(&staged_u);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    femu_slice_t id_tok, ref_tok = femu_slice_from_cstr("");
    if (legacy ? !auth_issue_legacy_token(svc, eff_proj, &urec, femu_slice_from_cstr("password"), NULL, now, arena, &id_tok)
               : !issue_user_jwt_and_refresh_ex(svc, eff_proj, &urec, sess_claims, femu_slice_from_cstr("password"), now, arena,
                                                &id_tok, &ref_tok)) {
      femu_btree_destroy(&staged_u);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 512U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyPasswordResponse\",\"registered\":true,\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, uid);
    (void)femu_sbuf_puts(&rb, ",\"email\":");
    (void)femu_sbuf_put_json_str(&rb, urec.email);
    (void)femu_sbuf_puts(&rb, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(&rb, urec.display_name);
    if (urec.photo_url.len > 0U) {
      (void)femu_sbuf_puts(&rb, ",\"profilePicture\":");
      (void)femu_sbuf_put_json_str(&rb, urec.photo_url);
    }
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    if (!legacy) {
      (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
      (void)femu_sbuf_put_json_str(&rb, ref_tok);
      (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"");
    }
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged_u);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged_u);
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3e. `accounts:lookup` (EndUser `idToken` + Admin `localId` / `email` / `phoneNumber` arrays) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("lookup"))) {
    const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    bool strict_lookup = svc->profile.kind == FEMU_PROFILE_STRICT;
    /* Production reads a null token as none (`verify_session_accepting_with_leeway`). */
    if (strict_lookup && jtok != NULL && jtok->kind == FEMU_JSON_NULL) jtok = NULL;
    if (jtok != NULL) {
      femu_slice_t tok_sl = femu_slice_from_cstr("");
      if (jtok->kind == FEMU_JSON_STRING) tok_sl = jtok->u.str_val;
      else if (jtok->kind == FEMU_JSON_ARRAY && jtok->u.array_val.count > 0U &&
               jtok->u.array_val.items[0].kind == FEMU_JSON_STRING) {
        tok_sl = jtok->u.array_val.items[0].u.str_val;
      }
      femu_slice_t uid = femu_slice_from_cstr("");
      const char *terr = "INVALID_ID_TOKEN";
      if (!auth_verify_account_token(svc, eff_proj, tok_sl, now, arena, &uid, &terr)) {
        return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ujson;
      if (!femu_btree_get(&svc->auth_store, auth_uid_key(arena, uid), &ujson)) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 256U + ujson.len);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\",\"users\":[");
      bool written = false;
      if (!auth_put_stored_account_info(&rb, ujson, false, arena, &written, svc->profile.kind)) {
        femu_sbuf_free(&rb);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      (void)femu_sbuf_puts(&rb, "]}");
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }
    /* `federatedUserId` (`federated_identifiers`): an array of `{providerId, rawId}`, judged before anything is
     * looked up. */
    const femu_json_val_t *jfeds = femu_json_object_get(&jb, femu_slice_from_cstr("federatedUserId"));
    if (jfeds != NULL && (jfeds->kind == FEMU_JSON_NULL || !admin_bypass)) jfeds = NULL;
    if (jfeds != NULL && jfeds->kind != FEMU_JSON_ARRAY) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : federatedUserId must be an array of {providerId, rawId}", AUTH_OUT);
    }
    for (size_t i = 0U; jfeds != NULL && i < jfeds->u.array_val.count; i++) {
      const femu_json_val_t *item = &jfeds->u.array_val.items[i];
      if (item->kind != FEMU_JSON_OBJECT) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : federatedUserId must be an array of {providerId, rawId}", AUTH_OUT);
      }
      if (auth_json_str_member(item, "providerId").ptr == NULL || auth_json_str_member(item, "rawId").ptr == NULL) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : federatedUserId items require string providerId and rawId", AUTH_OUT);
      }
    }
    /* Production answers an Admin lookup without identifiers as if it lacked a token (`lookup`, 11107-11110). */
    if (!admin_bypass || auth_lookup_identifier_count(&jb) == 0U) {
      return auth_reply_invalid(arena, "MISSING_ID_TOKEN", out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 256U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\",\"users\":[");
    size_t em = 0U;
    femu_json_val_t singleton;
    const femu_json_val_t *jlids = auth_selector_list(femu_json_object_get(&jb, femu_slice_from_cstr("localId")), &singleton);
    /* An account named by several identifiers is reported once: its stored record is one place in the tree. */
    size_t seen_cap = auth_json_array_count(&jb, "localId") + auth_json_array_count(&jb, "email") +
                      auth_json_array_count(&jb, "phoneNumber") + auth_json_array_count(&jb, "federatedUserId") + 4U;
    size_t seen_count = 0U;
    const uint8_t **seen = (const uint8_t **)femu_arena_alloc(arena, seen_cap * sizeof(const uint8_t *));
    if (seen == NULL) {
      femu_sbuf_free(&rb);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (jlids != NULL && jlids->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < jlids->u.array_val.count; i++) {
        if (jlids->u.array_val.items[i].kind != FEMU_JSON_STRING) continue;
        femu_slice_t uj;
        if (femu_btree_get(&svc->auth_store, auth_uid_key(arena, jlids->u.array_val.items[i].u.str_val), &uj)) {
          if (!auth_lookup_first_time(seen, &seen_count, seen_cap, uj.ptr)) continue;
          bool written = false;
          if (!auth_put_stored_account_info(&rb, uj, em > 0U, arena, &written, svc->profile.kind)) {
            femu_sbuf_free(&rb);
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (written) em++;
        }
      }
    }
    const femu_json_val_t *jems = auth_selector_list(femu_json_object_get(&jb, femu_slice_from_cstr("email")), &singleton);
    if (jems != NULL && jems->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < jems->u.array_val.count; i++) {
        if (jems->u.array_val.items[i].kind != FEMU_JSON_STRING) continue;
        femu_slice_t uj;
        /* Every owner of the address, in creation order (`users_by_email`, store.rs 5282). */
        auth_email_owner_t *owners = NULL;
        size_t owner_count = 0U;
        if (!auth_email_owners(&svc->auth_store, arena, jems->u.array_val.items[i].u.str_val, &owners, &owner_count)) {
          femu_sbuf_free(&rb);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (seen_count + owner_count > seen_cap) {
          /* Room to remember every owner, so that one named twice is still reported once. */
          size_t cap = seen_count + owner_count + seen_cap;
          const uint8_t **grown = (const uint8_t **)femu_arena_alloc(arena, cap * sizeof(const uint8_t *));
          if (grown == NULL) {
            femu_sbuf_free(&rb);
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (seen_count > 0U) memcpy(grown, seen, seen_count * sizeof(const uint8_t *));
          seen = grown;
          seen_cap = cap;
        }
        for (size_t k = 0U; k < owner_count; k++) {
          if (!femu_btree_get(&svc->auth_store, auth_uid_key(arena, owners[k].uid), &uj)) continue;
          if (!auth_lookup_first_time(seen, &seen_count, seen_cap, uj.ptr)) continue;
          bool written = false;
          if (!auth_put_stored_account_info(&rb, uj, em > 0U, arena, &written, svc->profile.kind)) {
            femu_sbuf_free(&rb);
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (written) em++;
        }
      }
    }
    const femu_json_val_t *jphs = auth_selector_list(femu_json_object_get(&jb, femu_slice_from_cstr("phoneNumber")), &singleton);
    if (jphs != NULL && jphs->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < jphs->u.array_val.count; i++) {
        if (jphs->u.array_val.items[i].kind != FEMU_JSON_STRING) continue;
        femu_slice_t uid_r, uj;
        femu_slice_t pk = auth_phone_key(arena, jphs->u.array_val.items[i].u.str_val);
        if (pk.ptr != NULL && femu_btree_get(&svc->auth_store, pk, &uid_r) &&
            femu_btree_get(&svc->auth_store, auth_uid_key(arena, femu_svc_arena_dup(arena, uid_r)), &uj)) {
          if (!auth_lookup_first_time(seen, &seen_count, seen_cap, uj.ptr)) continue;
          bool written = false;
          if (!auth_put_stored_account_info(&rb, uj, em > 0U, arena, &written, svc->profile.kind)) {
            femu_sbuf_free(&rb);
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (written) em++;
        }
      }
    }
    for (size_t i = 0U; jfeds != NULL && i < jfeds->u.array_val.count; i++) {
      const femu_json_val_t *item = &jfeds->u.array_val.items[i];
      femu_slice_t uid_r, uj;
      femu_slice_t fk = auth_idp_key(arena, auth_json_str_member(item, "providerId"), auth_json_str_member(item, "rawId"));
      if (fk.ptr == NULL) {
        femu_sbuf_free(&rb);
        return auth_reply_oom(arena, AUTH_OUT);
      }
      if (femu_btree_get(&svc->auth_store, fk, &uid_r) &&
          femu_btree_get(&svc->auth_store, auth_uid_key(arena, femu_svc_arena_dup(arena, uid_r)), &uj)) {
        if (!auth_lookup_first_time(seen, &seen_count, seen_cap, uj.ptr)) continue;
        bool written = false;
        if (!auth_put_stored_account_info(&rb, uj, em > 0U, arena, &written, svc->profile.kind)) {
          femu_sbuf_free(&rb);
          return auth_reply_oom(arena, AUTH_OUT);
        }
        if (written) em++;
      }
    }
    if (em == 0U) {
      /* No match is an absent `users`, not an empty list (`lookup`, 11148-11153). */
      femu_sbuf_free(&rb);
      femu_sbuf_init(&rb, arena, 64U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\"}");
    } else {
      (void)femu_sbuf_puts(&rb, "]}");
    }
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3f. `accounts:createAuthUri` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("createAuthUri"))) {
    /* Strict reads a `providerId` first, as production answers it (record-oidc 39209e). */
    const femu_json_val_t *jprov = femu_json_object_get(&jb, femu_slice_from_cstr("providerId"));
    if (svc->profile.kind == FEMU_PROFILE_STRICT && jprov != NULL && jprov->kind != FEMU_JSON_NULL) {
      femu_slice_t answer, refusal;
      auth_oidc_outcome_t uri = auth_oidc_create_auth_uri(svc, &jb, arena, &answer, &refusal);
      if (uri == AUTH_OIDC_OOM) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      if (uri == AUTH_OIDC_REFUSED) {
        return auth_oidc_reply_refusal(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
      if (uri == AUTH_OIDC_VERIFIED) {
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        *out_body = answer;
        return true;
      }
      return femu_services_reply_json_err(arena, 501U, "Not Implemented", "UNIMPLEMENTED", "Sign-in with IDP is not yet supported.",
                                          out_status, out_reason, out_content_type, out_body);
    }
    if (jprov == NULL && auth_json_str_member(&jb, "identifier").ptr == NULL)
      return auth_reply_invalid(arena, "MISSING_IDENTIFIER", AUTH_OUT);
    const femu_json_val_t *jcu = femu_json_object_get(&jb, femu_slice_from_cstr("continueUri"));
    if (jcu == NULL || jcu->kind != FEMU_JSON_STRING || jcu->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "MISSING_CONTINUE_URI", out_status, out_reason, out_content_type, out_body);
    }
    if (!valid_http_uri(jcu->u.str_val)) {
      return auth_reply_invalid(arena, "INVALID_CONTINUE_URI", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jpid = femu_json_object_get(&jb, femu_slice_from_cstr("providerId"));
    if (jpid != NULL && jpid->kind == FEMU_JSON_STRING && jpid->u.str_val.len > 0U) {
      return femu_services_reply_json_err(arena, 501U, "Not Implemented", "UNIMPLEMENTED",
                                          "Sign-in with IDP is not yet supported.",
                                          out_status, out_reason, out_content_type, out_body);
    }

    char sid[48];
    uint64_t sid_seq = svc->next_oob_seq;
    int sn = snprintf(sid, sizeof(sid), "sess-%" PRIu64, sid_seq);
    femu_slice_t sid_sl = femu_slice_from_bytes((const uint8_t *)sid, (size_t)sn);

    const femu_json_val_t *jid = femu_json_object_get(&jb, femu_slice_from_cstr("identifier"));
    if (jid == NULL || jid->kind != FEMU_JSON_STRING || jid->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "MISSING_IDENTIFIER", out_status, out_reason, out_content_type, out_body);
    }
    if (!valid_email_identifier(jid->u.str_val)) {
      return auth_reply_invalid(arena, "INVALID_IDENTIFIER", out_status, out_reason, out_content_type, out_body);
    }
    /* Under improved email privacy the answer reveals nothing about the address (`create_auth_uri`). */
    if (auth_load_project_config(svc).improved_email_privacy) {
      femu_sbuf_t hidden;
      femu_sbuf_init(&hidden, arena, 128U);
      (void)femu_sbuf_puts(&hidden, "{\"kind\":\"identitytoolkit#CreateAuthUriResponse\",\"sessionId\":");
      (void)femu_sbuf_put_json_str(&hidden, sid_sl);
      (void)femu_sbuf_put_byte(&hidden, '}');
      if (!femu_sbuf_finish_arena(&hidden, out_body)) {
        return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      }
      svc->next_oob_seq = sid_seq + 1ULL;
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }
    femu_slice_t uid_r;
    bool reg = false;
    auth_user_rec_t urec;
    memset(&urec, 0, sizeof(urec));
    if (femu_btree_get(&svc->auth_store, auth_email_key(arena, jid->u.str_val), &uid_r)) {
      femu_slice_t uid_c = femu_svc_arena_dup(arena, uid_r);
      if (!load_user_by_uid(&svc->auth_store, uid_c, arena, &reg, &urec, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    femu_sbuf_t pm;
    femu_sbuf_init(&pm, arena, 128U);
    size_t pc = 0U;
    if (reg && urec.password_hash.len > 0U) {
      (void)femu_sbuf_puts(&pm, "\"password\"");
      pc++;
    }
    for (size_t i = 0U; reg && i < urec.provider_count; i++) {
      if (pc > 0U) (void)femu_sbuf_put_byte(&pm, ',');
      (void)femu_sbuf_put_json_str(&pm, urec.providers[i].provider_id);
      pc++;
    }
    femu_slice_t pm_sl;
    if (!femu_sbuf_finish_arena(&pm, &pm_sl)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 256U + pm_sl.len * 2U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#CreateAuthUriResponse\",\"registered\":");
    (void)femu_sbuf_puts(&rb, reg ? "true" : "false");
    (void)femu_sbuf_puts(&rb, ",\"sessionId\":");
    (void)femu_sbuf_put_json_str(&rb, sid_sl);
    (void)femu_sbuf_puts(&rb, ",\"allProviders\":[");
    (void)femu_sbuf_put(&rb, pm_sl.ptr, pm_sl.len);
    (void)femu_sbuf_puts(&rb, "],\"signinMethods\":[");
    (void)femu_sbuf_put(&rb, pm_sl.ptr, pm_sl.len);
    (void)femu_sbuf_puts(&rb, "]}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    svc->next_oob_seq = sid_seq + 1ULL;
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3g. `accounts:signInWithIdp` (OAuth IDP sign-in, linking, & unverified-email `needConfirmation`) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithIdp"))) {
    bool strict_signed = svc->profile.kind == FEMU_PROFILE_STRICT && svc->profile.auth_idp_assertions_signed;
    /* Strict keeps bounded local `pendingToken` continuations (`IdpContinuationPolicy::LocalBounded`): one resumed
     * here, before anything else is read, becomes the request it continues, which is verified again. */
    bool resuming = false;
    if (svc->profile.kind == FEMU_PROFILE_STRICT && svc->oidc_request != NULL) {
      femu_slice_t refusal;
      auth_oidc_outcome_t resumed =
          auth_oidc_continuation_begin(svc, default_project_id, strict_signed ? FEMU_OIDC_AUTHORITY_SIGNED : FEMU_OIDC_AUTHORITY_FIXTURE,
                                       &jb, now, arena, svc->oidc_request, &refusal);
      if (resumed == AUTH_OIDC_OOM) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      if (resumed == AUTH_OIDC_REFUSED) {
        return auth_oidc_reply_refusal(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
      resuming = resumed == AUTH_OIDC_VERIFIED;
    }
    const femu_json_val_t *jru = femu_json_object_get(&jb, femu_slice_from_cstr("requestUri"));
    if (jru == NULL || jru->kind != FEMU_JSON_STRING) {
      return auth_reply_invalid(arena, "MISSING_REQUEST_URI", out_status, out_reason, out_content_type, out_body);
    }
    if (!auth_idp_uri_is_absolute(jru->u.str_val)) {
      return auth_reply_invalid(arena, "INVALID_REQUEST_URI", out_status, out_reason, out_content_type, out_body);
    }
    /* Strict with signed assertions (AUTH-FEDERATION owner decision O4) verifies the ID token with the issuer keys
     * of `auth.idpSigners` before anything changes, and reserves a nonce-bearing credential, kept only if the
     * sign-in answers 200 (`femu_auth_dispatch_http1` settles it). */
    auth_oidc_verified_t oidc;
    bool oidc_verified = false;
    bool strict_fixture = svc->profile.kind == FEMU_PROFILE_STRICT && !strict_signed;
    auth_idp_fixture_t fixture = {0};
    if (strict_signed) {
      femu_slice_t refusal;
      auth_oidc_outcome_t verdict = auth_oidc_strict_check(svc, default_project_id, &jb, resuming, now, arena, &oidc, &refusal);
      uint64_t reservation = 0U;
      if (verdict == AUTH_OIDC_VERIFIED) verdict = auth_oidc_reserve(svc, &oidc, now, arena, &refusal, &reservation);
      if (verdict == AUTH_OIDC_OOM) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      if (verdict == AUTH_OIDC_REFUSED) {
        return auth_oidc_reply_refusal(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
      if (verdict == AUTH_OIDC_VERIFIED) {
        oidc_verified = true;
        if (svc->oidc_request != NULL) svc->oidc_request->reservation = reservation;
      }
    } else if (strict_fixture) {
      femu_slice_t refusal;
      auth_oidc_outcome_t verdict = auth_oidc_fixture_check(svc, &jb, arena, &fixture, &refusal);
      if (verdict == AUTH_OIDC_OOM) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      if (verdict == AUTH_OIDC_REFUSED) {
        return auth_oidc_reply_refusal(arena, refusal, out_status, out_reason, out_content_type, out_body);
      }
    }
    femu_slice_t provider_id = femu_slice_from_cstr("");
    femu_slice_t cred_tok = femu_slice_from_cstr("");
    femu_slice_t inbound_id_tok = femu_slice_from_cstr("");
    femu_slice_t inbound_acc_tok = femu_slice_from_cstr("");
    femu_slice_t inbound_ref_tok = femu_slice_from_cstr("");
    if (oidc_verified) {
      provider_id = oidc.provider_id;
      cred_tok = oidc.id_token;
      inbound_id_tok = oidc.id_token;
    } else if (strict_fixture) {
      provider_id = fixture.provider;
      cred_tok = fixture.credential;
      inbound_id_tok = fixture.id_token;
      inbound_acc_tok = fixture.access_token;
      inbound_ref_tok = fixture.refresh_token;
    } else {
      /* Extract `query` and `#fragment` from `requestUri`, then merge `query < postBody < fragment` */
      femu_slice_t ru = jru->u.str_val;
      size_t qmark = SIZE_MAX, hash = SIZE_MAX;
      // tmt:ignore[comparison-boundary,comparison-margin] a '?' or '#' as the last byte, or one past the end, leaves an empty part that sets nothing
      for (size_t i = 0U; i < ru.len; i++) {
        if (ru.ptr[i] == '#' && hash == SIZE_MAX) { hash = i; break; }
        if (ru.ptr[i] == '?' && qmark == SIZE_MAX) qmark = i;
      }
      femu_qparams_t qp_uri, qp_post, qp_frag;
      memset(&qp_uri, 0, sizeof(qp_uri));
      memset(&qp_post, 0, sizeof(qp_post));
      memset(&qp_frag, 0, sizeof(qp_frag));
      if (qmark != SIZE_MAX) {
        size_t qe = (hash != SIZE_MAX) ? hash : ru.len;
        femu_svc_parse_qparams(femu_slice_from_bytes(ru.ptr + qmark + 1U, qe - qmark - 1U), arena, &qp_uri);
      }
      const femu_json_val_t *jpb = femu_json_object_get(&jb, femu_slice_from_cstr("postBody"));
      // tmt:ignore[comparison-boundary,integer-threshold] an empty or one-byte postBody holds no key=value pair to read
      if (jpb != NULL && jpb->kind == FEMU_JSON_STRING && jpb->u.str_val.len > 0U) {
        femu_svc_parse_qparams(jpb->u.str_val, arena, &qp_post);
      }
      // tmt:ignore[comparison-boundary,comparison-margin] an empty or one-byte fragment holds no key=value pair to read
      if (hash != SIZE_MAX && hash + 1U < ru.len) {
        femu_svc_parse_qparams(femu_slice_from_bytes(ru.ptr + hash + 1U, ru.len - hash - 1U), arena, &qp_frag);
      }

      femu_slice_t idp_id_tok = femu_slice_from_cstr("");
      femu_slice_t idp_acc_tok = femu_slice_from_cstr("");
      femu_slice_t idp_ref_tok = femu_slice_from_cstr("");
      femu_slice_t auth_id_tok = femu_slice_from_cstr("");
      femu_slice_t auth_acc_tok = femu_slice_from_cstr("");
      const femu_qparams_t *layers[3] = {&qp_uri, &qp_post, &qp_frag};
      for (size_t l = 0U; l < 3U; l++) {
        femu_slice_t v;
        if (femu_svc_get_qparam(layers[l], "providerId", &v) && v.len > 0U) provider_id = v;
        if (femu_svc_get_qparam(layers[l], "id_token", &v)) {
          idp_id_tok = v;
          if (v.len > 0U) auth_id_tok = v;
        }
        if (femu_svc_get_qparam(layers[l], "oauthIdToken", &v) && v.len > 0U) auth_id_tok = v;
        if (femu_svc_get_qparam(layers[l], "access_token", &v)) {
          idp_acc_tok = v;
          if (v.len > 0U) auth_acc_tok = v;
        }
        if (femu_svc_get_qparam(layers[l], "refresh_token", &v)) idp_ref_tok = v;
      }
      inbound_id_tok = idp_id_tok;
      inbound_acc_tok = idp_acc_tok;
      inbound_ref_tok = idp_ref_tok;
      cred_tok = auth_id_tok.len > 0U ? auth_id_tok : auth_acc_tok;
    }
    if (provider_id.len == 0U || cred_tok.len == 0U) {
      return auth_reply_invalid(arena, "INVALID_CREDENTIAL", out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t raw_sub, a_email, a_dname, a_photo;
    femu_json_val_t fixture_claims;
    bool a_ev = false;
    if (oidc_verified) {
      if (!auth_oidc_user_info(&oidc, arena, &raw_sub, &a_email, &a_ev, &a_dname, &a_photo)) {
        return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
      }
    } else if (!parse_idp_assertion(cred_tok, provider_id, arena, &raw_sub, &a_email, &a_ev, &a_dname, &a_photo, &fixture_claims)) {
      return auth_reply_invalid(arena, "INVALID_IDP_RESPONSE", out_status, out_reason, out_content_type, out_body);
    }

    if (svc->profile.kind == FEMU_PROFILE_STRICT) {
      const femu_slice_t fields[] = {provider_id, raw_sub, a_email, a_dname, a_photo};
      const char *control = auth_federated_text_error(fields);
      if (control != NULL) return auth_reply_invalid(arena, control, out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t ikey = auth_idp_key(arena, provider_id, raw_sub);
    if (ikey.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t existing_idp_uid_ref;
    bool has_existing_idp = femu_btree_get(&svc->auth_store, ikey, &existing_idp_uid_ref);
    femu_slice_t existing_idp_uid = femu_slice_from_cstr("");
    auth_user_rec_t idp_owner_u;
    memset(&idp_owner_u, 0, sizeof(idp_owner_u));
    if (has_existing_idp) {
      existing_idp_uid = femu_svc_arena_dup(arena, existing_idp_uid_ref);
      if (existing_idp_uid_ref.len > 0U && existing_idp_uid.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      bool owner_found = false;
      if (!load_user_by_uid(&svc->auth_store, existing_idp_uid, arena, &owner_found, &idp_owner_u, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!owner_found || !user_has_idp_provider(&idp_owner_u, provider_id, raw_sub)) {
        has_existing_idp = false;
        existing_idp_uid = femu_slice_from_cstr("");
      }
    }

    const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    /* Any non-null `idToken` names a session to link the identity to (reference `sign_in_with_idp`); an empty or
     * non-string one is then refused as an invalid token, never read as absent (which would create an account). */
    bool has_session_tok = (jtok != NULL && jtok->kind != FEMU_JSON_NULL);
    const femu_json_val_t *jret_cred = femu_json_object_get(&jb, femu_slice_from_cstr("returnIdpCredential"));
    bool return_idp_cred = (jret_cred != NULL && jret_cred->kind == FEMU_JSON_BOOL && jret_cred->u.bool_val);

    auth_user_rec_t target_u;
    memset(&target_u, 0, sizeof(target_u));
    bool is_new_user = false;
    bool resolved_by_idp_index = false; /* The federated identity itself selected the (existing) user */
    bool email_recycled = false;
    bool assigned_new_tv = false;
    uint64_t assigned_tv = svc->next_token_version;
    femu_slice_t recycled_old_phone = femu_slice_from_cstr("");
    auth_idp_info_t removed_provs[FEMU_AUTH_MAX_PROVIDERS];
    size_t removed_prov_cnt = 0U;
    uint64_t next_seq_after = svc->next_uid_seq;
    bool used_auto_uid = false;

    /* Keep the provider and account spellings identical to the email index, even when the UTF-8 length changes. */
    femu_slice_t owner_key = {0};
    if (a_email.len != 0U) {
      owner_key = auth_email_key(arena, a_email);
      if (owner_key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
      a_email = auth_stored_email(owner_key);
    }

    if (has_session_tok) {
      femu_slice_t sess_uid;
      const char *terr = "INVALID_ID_TOKEN";
      if (jtok->kind != FEMU_JSON_STRING ||
          !verify_id_token_uid(svc, eff_proj, jtok->u.str_val, now, arena, &sess_uid, &terr)) {
        return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
      }
      if (has_existing_idp && !femu_slice_eq(existing_idp_uid, sess_uid) && oidc_verified) {
        return auth_oidc_link_refusal(&oidc, a_ev, return_idp_cred, "FEDERATED_USER_ID_ALREADY_LINKED", arena, out_status,
                                      out_reason, out_content_type, out_body);
      }
      if (has_existing_idp && !femu_slice_eq(existing_idp_uid, sess_uid)) {
        if (return_idp_cred) {
          femu_sbuf_t rb;
          femu_sbuf_init(&rb, arena, 256U);
          (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"errorMessage\":\"FEDERATED_USER_ID_ALREADY_LINKED\",\"providerId\":");
          (void)femu_sbuf_put_json_str(&rb, provider_id);
          (void)femu_sbuf_puts(&rb, ",\"federatedId\":");
          (void)femu_sbuf_put_json_str(&rb, raw_sub);
          if (a_email.len > 0U) {
            (void)femu_sbuf_puts(&rb, ",\"email\":");
            (void)femu_sbuf_put_json_str(&rb, a_email);
          }
          (void)femu_sbuf_put_byte(&rb, '}');
          if (!femu_sbuf_finish_arena(&rb, out_body)) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          *out_status = 200U;
          *out_reason = "OK";
          *out_content_type = "application/json";
          return true;
        }
        return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED",
                                            out_status, out_reason, out_content_type, out_body);
      }
      bool found = false;
      if (!load_user_by_uid(&svc->auth_store, sess_uid, arena, &found, &target_u, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      /* `strict_oidc_link_refusal`: an address another account holds, checked first, then another identity of a
       * provider the account already has (which keeps its identity). */
      if (oidc_verified) {
        femu_slice_t owner_ref;
        const char *refusal = NULL;
        if (a_email.len > 0U && femu_btree_get(&svc->auth_store, owner_key, &owner_ref) && !femu_slice_eq(owner_ref, target_u.uid)) {
          refusal = "EMAIL_EXISTS";
        }
        for (size_t i = 0U; refusal == NULL && i < target_u.provider_count; i++) {
          if (femu_slice_eq(target_u.providers[i].provider_id, provider_id) && !femu_slice_eq(target_u.providers[i].raw_id, raw_sub)) {
            refusal = "PROVIDER_ALREADY_LINKED";
          }
        }
        if (refusal != NULL) {
          return auth_oidc_link_refusal(&oidc, a_ev, return_idp_cred, refusal, arena, out_status, out_reason, out_content_type,
                                        out_body);
        }
      }
    } else if (has_existing_idp) {
      target_u = idp_owner_u;
      resolved_by_idp_index = true;
    }

    /* Strict OIDC (`sign_in_with_idp_as`): the address is matched only when the project keeps one account per
     * address; `emailRecycled` reports that its owner already linked this provider under another subject. */
    bool oidc_owner_recycled = false;
    bool match_email = !oidc_verified || !auth_load_project_config(svc).allow_duplicate_emails;
    if (!has_session_tok && !has_existing_idp) {
      femu_slice_t em_uid_ref;
      if (match_email && owner_key.ptr != NULL && femu_btree_get(&svc->auth_store, owner_key, &em_uid_ref)) {
        if (!a_ev && oidc_verified) {
          /* The owner must confirm before linking: its ID and the providers it links (an empty list left out). */
          bool owner_found = false;
          auth_user_rec_t owner;
          if (!load_user_by_uid(&svc->auth_store, femu_svc_arena_dup(arena, em_uid_ref), arena, &owner_found, &owner, NULL) ||
              !owner_found) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_sbuf_t x;
          femu_sbuf_init(&x, arena, 256U);
          (void)femu_sbuf_puts(&x, ",\"localId\":");
          (void)femu_sbuf_put_json_str(&x, owner.uid);
          (void)femu_sbuf_puts(&x, ",\"needConfirmation\":true");
          for (size_t i = 0U; i < owner.provider_count; i++) {
            (void)femu_sbuf_puts(&x, i == 0U ? ",\"verifiedProvider\":[" : ",");
            (void)femu_sbuf_put_json_str(&x, owner.providers[i].provider_id);
          }
          if (owner.provider_count > 0U) (void)femu_sbuf_put_byte(&x, ']');
          femu_slice_t extra;
          if (!femu_sbuf_finish_arena(&x, &extra)) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          return auth_oidc_reply_base(&oidc, a_ev, extra, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!a_ev) {
          /* Unverified email collision -> `200 OK` `needConfirmation: true`, no tokens minted! */
          femu_sbuf_t rb;
          femu_sbuf_init(&rb, arena, 256U);
          (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"needConfirmation\":true,\"email\":");
          (void)femu_sbuf_put_json_str(&rb, a_email);
          (void)femu_sbuf_puts(&rb, ",\"providerId\":");
          (void)femu_sbuf_put_json_str(&rb, provider_id);
          (void)femu_sbuf_puts(&rb, ",\"federatedId\":");
          (void)femu_sbuf_put_json_str(&rb, raw_sub);
          (void)femu_sbuf_put_byte(&rb, '}');
          if (!femu_sbuf_finish_arena(&rb, out_body)) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          *out_status = 200U;
          *out_reason = "OK";
          *out_content_type = "application/json";
          return true;
        }
        bool found = false;
        if (!load_user_by_uid(&svc->auth_store, femu_svc_arena_dup(arena, em_uid_ref), arena, &found, &target_u, NULL) || !found) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        for (size_t i = 0U; oidc_verified && i < target_u.provider_count; i++) {
          if (femu_slice_eq(target_u.providers[i].provider_id, provider_id) && !femu_slice_eq(target_u.providers[i].raw_id, raw_sub)) {
            oidc_owner_recycled = true;
          }
        }
    if (!target_u.email_verified && !target_u.disabled) {
          /* Verified IDP assertion onto an unverified account recycles old unverified credentials (`store.rs:4606-4612, 4653-4678`) */
          email_recycled = true;
          assigned_new_tv = true;
          target_u.password_hash = femu_slice_from_cstr("");
          recycled_old_phone = target_u.phone_number;
          target_u.phone_number = femu_slice_from_cstr("");
          for (size_t i = 0U; i < target_u.provider_count && removed_prov_cnt < FEMU_AUTH_MAX_PROVIDERS; i++) {
            removed_provs[removed_prov_cnt++] = target_u.providers[i];
          }
          target_u.provider_count = 0U;
          target_u.email_verified = true;
          /* `recycle_account_for_verified_idp_email`: nothing minted under the old owner survives. */
          auth_advance_valid_since(&target_u, now);
          target_u.tokens_revoked = target_u.tokens_revoked || svc->profile.kind == FEMU_PROFILE_STRICT;
          auth_assign_emulator_valid_since(&target_u, now);
        }
      } else {
        if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &target_u.uid, &next_seq_after)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        target_u.email = a_email;
        target_u.email_verified = a_ev;
        /* Strict OIDC: a new account does not take an address another account holds
         * (`DuplicateIdpEmail::Omitted`, record-saml 7789f0, observed for OIDC). */
        if (oidc_verified && a_email.len > 0U &&
            auth_email_taken(&svc->auth_store, arena, a_email, femu_slice_from_bytes(NULL, 0U))) {
          target_u.email = femu_slice_from_cstr("");
          target_u.email_verified = false;
        }
        target_u.federated_created = oidc_verified;
        target_u.display_name = a_dname;
        target_u.photo_url = a_photo;
        target_u.token_version = assigned_tv;
        assigned_new_tv = true;
        is_new_user = true;
        used_auto_uid = true;
      }
    }

    if (target_u.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }

    /* Strict OIDC (record-oidc 39209e): a returning account signs in with its stored identity, so its profile and
     * provider information stay as they were (`stored_identity_or`); a link sets no address (`link_federated`);
     * otherwise the identity's name and picture replace the account's (`link_profile_from_identity`). */
    bool oidc_keeps_address = oidc_verified && (has_session_tok || resolved_by_idp_index);
    femu_slice_t oidc_dname = a_dname, oidc_photo = a_photo;
    if (oidc_verified && resolved_by_idp_index) {
      oidc_dname = femu_slice_from_cstr("");
      oidc_photo = femu_slice_from_cstr("");
      for (size_t i = 0U; i < target_u.provider_count; i++) {
        if (femu_slice_eq(target_u.providers[i].provider_id, provider_id) && femu_slice_eq(target_u.providers[i].raw_id, raw_sub)) {
          oidc_dname = target_u.providers[i].display_name;
          oidc_photo = target_u.providers[i].photo_url;
        }
      }
    }
    bool claim_email = false;
    if (oidc_keeps_address) {
      /* Nothing about the address. */
    } else if (target_u.email.len == 0U && a_email.len > 0U) {
      femu_slice_t cek = auth_email_key(arena, a_email);
      if (cek.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      /* Only an address no other account holds: an address several accounts share after a strict import is not
       * given to another one by a link (`link_federated`, store.rs 4462-4500, sets no address). */
      if (!auth_email_taken(&svc->auth_store, arena, a_email, target_u.uid)) {
        target_u.email = a_email;
        target_u.email_verified = a_ev;
        claim_email = true;
      }
    } else if (a_ev && a_email.len > 0U && ascii_case_eq(target_u.email, a_email)) {
      target_u.email_verified = true;
    }
    if (oidc_verified) {
      if (!has_session_tok && oidc_dname.len > 0U) target_u.display_name = oidc_dname;
      if (!has_session_tok && oidc_photo.len > 0U) target_u.photo_url = oidc_photo;
    } else {
      // tmt:ignore[comparison-boundary] an empty name over an empty name changes nothing
      if (target_u.display_name.len == 0U && a_dname.len > 0U) target_u.display_name = a_dname;
      // tmt:ignore[comparison-boundary] an empty photo over an empty photo changes nothing
      if (target_u.photo_url.len == 0U && a_photo.len > 0U) target_u.photo_url = a_photo;
    }

    bool p_exists = false;
    for (size_t i = 0U; i < target_u.provider_count; i++) {
      if (oidc_verified && resolved_by_idp_index && femu_slice_eq(target_u.providers[i].provider_id, provider_id) &&
          femu_slice_eq(target_u.providers[i].raw_id, raw_sub)) {
        p_exists = true; /* the stored identity, unchanged */
        break;
      }
      if (femu_slice_eq(target_u.providers[i].provider_id, provider_id)) {
        // tmt:ignore[comparison-boundary,integer-threshold] after a recycle the account has no identity left, so at most one is replaced here
        if (!femu_slice_eq(target_u.providers[i].raw_id, raw_sub) && removed_prov_cnt < FEMU_AUTH_MAX_PROVIDERS) {
          removed_provs[removed_prov_cnt++] = target_u.providers[i];
        }
        target_u.providers[i].raw_id = raw_sub;
        if (a_email.len > 0U) target_u.providers[i].email = a_email;
        if (a_dname.len > 0U) target_u.providers[i].display_name = a_dname;
        if (a_photo.len > 0U) target_u.providers[i].photo_url = a_photo;
        p_exists = true;
        break;
      }
    }
    if (!p_exists) {
      if (target_u.provider_count >= FEMU_AUTH_MAX_PROVIDERS) {
        return auth_reply_invalid(arena, "PROVIDER_LIMIT_EXCEEDED",
                                            out_status, out_reason, out_content_type, out_body);
      }
      auth_idp_info_t *np = &target_u.providers[target_u.provider_count++];
      *np = (auth_idp_info_t){0};
      np->provider_id = provider_id;
      np->raw_id = raw_sub;
      np->email = a_email;
      np->display_name = a_dname;
      np->photo_url = a_photo;
    }

    if (used_auto_uid) {
      svc->next_uid_seq = next_seq_after;
      used_auto_uid = false;
    }
    /* An existing account with second factors stops at them (reference `finish_sign_in_with_attributes_and_credentials`,
     * which every IdP result reaches, a link included): the identity is linked as the assertion asks, the answer is
     * the assertion's own members with a pending credential, and the hooks run when the second factor completes. */
    if (!is_new_user && auth_second_factor_required(svc, &target_u)) {
      femu_cow_btree_t gate_staged;
      femu_btree_fork_view(&svc->auth_store, &gate_staged);
      bool staged_ok = true;
      // tmt:ignore[comparison-boundary,integer-threshold] removing an absent key succeeds, and a stored phone number is at least eight bytes
      if (recycled_old_phone.len > 0U) {
        staged_ok = auth_phone_remove_owner(&gate_staged, arena, recycled_old_phone, target_u.uid);
      }
      for (size_t i = 0U; staged_ok && i < removed_prov_cnt; i++) {
        femu_slice_t oik = auth_idp_key(arena, removed_provs[i].provider_id, removed_provs[i].raw_id);
        staged_ok = auth_remove_owner(&gate_staged, arena, auth_provider_index(oik), target_u.uid);
      }
      femu_slice_t gek = (claim_email && target_u.email.len > 0U) ? auth_email_key(arena, target_u.email)
                                                                  : femu_slice_from_cstr("");
      staged_ok = staged_ok && auth_add_owner(&gate_staged, arena, auth_provider_index(ikey), target_u.uid) &&
                  (gek.len == 0U || femu_btree_upsert(&gate_staged, gek, target_u.uid, NULL) == FEMU_STORE_OK);
      femu_sbuf_t pb;
      femu_sbuf_init(&pb, arena, 256U);
      (void)femu_sbuf_puts(&pb, "{\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"federatedId\":");
      (void)femu_sbuf_put_json_str(&pb, raw_sub);
      (void)femu_sbuf_puts(&pb, ",\"providerId\":");
      (void)femu_sbuf_put_json_str(&pb, provider_id);
      if (target_u.email.len > 0U) {
        (void)femu_sbuf_puts(&pb, target_u.email_verified ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
      }
      if (email_recycled) (void)femu_sbuf_puts(&pb, ",\"emailRecycled\":true");
      (void)femu_sbuf_puts(&pb, ",\"isNewUser\":false");
      femu_slice_t gate_prefix;
      if (!staged_ok || !femu_sbuf_finish_arena(&pb, &gate_prefix)) {
        femu_btree_destroy(&gate_staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_json_val_t gate_attributes;
      if (oidc_verified && !auth_oidc_sign_in_attributes(&oidc, arena, &gate_attributes)) {
        femu_btree_destroy(&gate_staged);
        return auth_reply_oom(arena, AUTH_OUT);
      }
      uint64_t gate_tv = svc->next_token_version;
      if (assigned_new_tv) target_u.token_version = gate_tv;
      femu_slice_t gate_blocking_ctx = {0}, gate_profile = {0};
      /* A pending sign-in exposes only the verified attributes retained with that credential. */
      if (oidc_verified && svc->on_auth_blocking && svc->profile.functions_auth_blocking_token_production &&
          femu_json_write(&gate_attributes, arena, &gate_profile) != FEMU_JSON_OK) {
        femu_btree_destroy(&gate_staged);
        return auth_reply_oom(arena, AUTH_OUT);
      }
      if (svc->on_auth_blocking != NULL && svc->profile.auth_forward_inbound_credentials) {
        uint8_t allow_mask = 0U;
        if (svc->on_auth_blocking_policy != NULL) {
          allow_mask = svc->on_auth_blocking_policy(svc->trigger_ctx, 1U /* beforeSignIn */);
        } else {
          const femu_profile_t *bp = &svc->profile;
          if (!bp->auth_blocking_forward_present || bp->auth_blocking_forward_id_token) allow_mask |= 1U;
          if (!bp->auth_blocking_forward_present || bp->auth_blocking_forward_access_token) allow_mask |= 2U;
          if (!bp->auth_blocking_forward_present || bp->auth_blocking_forward_refresh_token) allow_mask |= 4U;
        }
        femu_slice_t kept_id = (allow_mask & 1U) != 0U ? inbound_id_tok : femu_slice_from_bytes(NULL, 0U);
        femu_slice_t kept_acc = (allow_mask & 2U) != 0U ? inbound_acc_tok : femu_slice_from_bytes(NULL, 0U);
        femu_slice_t kept_ref = (allow_mask & 4U) != 0U ? inbound_ref_tok : femu_slice_from_bytes(NULL, 0U);
        if (kept_id.len > 0U || kept_acc.len > 0U || kept_ref.len > 0U) {
          if (!auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeSignIn", provider_id,
                                           kept_id, kept_acc, kept_ref, gate_profile, &gate_blocking_ctx)) {
            femu_btree_destroy(&gate_staged);
            return auth_reply_oom(arena, AUTH_OUT);
          }
        }
      }
      if (gate_profile.len && !gate_blocking_ctx.len) {
        femu_slice_t empty = {0};
        if (!auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeSignIn", provider_id,
                                         empty, empty, empty, gate_profile, &gate_blocking_ctx)) {
          femu_btree_destroy(&gate_staged);
          return auth_reply_oom(arena, AUTH_OUT);
        }
      }
      bool answered = auth_begin_second_factor_staged_ex(
          svc, &target_u, provider_id, oidc_verified ? &gate_attributes : NULL, gate_blocking_ctx, gate_prefix,
          &gate_staged, now, arena, out_status, out_reason, out_content_type, out_body);
      if (answered && *out_status == 200U && assigned_new_tv) svc->next_token_version = gate_tv + 1ULL;
      return answered;
    }
    femu_slice_t blocking_profile = {0};
    if (svc->on_auth_blocking && svc->profile.kind == FEMU_PROFILE_STRICT &&
        svc->profile.functions_auth_blocking_token_production &&
        !auth_blocking_profile(arena, provider_id, oidc_verified ? &oidc.claims : &fixture_claims, &blocking_profile))
      return auth_reply_oom(arena, AUTH_OUT);
    uint64_t idp_pre_tver = target_u.token_version;
    femu_slice_t ujson, id_tok, ref_tok = femu_slice_from_cstr("");
    femu_slice_t uk = auth_uid_key(arena, target_u.uid);
    const femu_json_val_t *idp_sess_claims = NULL;
    auth_blocking_delta_t idp_delta;
    memset(&idp_delta, 0, sizeof(idp_delta));
    bool oidc_recheck = oidc_verified && svc->on_auth_blocking != NULL;
    if (is_new_user) {
      if (is_enduser_accounts) {
        uint16_t qst = 400U;
        const char *qdenial = auth_signup_quota_reserve(svc, default_project_id, now, arena, &qst);
        if (qdenial != NULL) {
          if (strcmp(qdenial, "INTERNAL") == 0) return auth_reply_oom(arena, AUTH_OUT);
          if (qst == 500U) return auth_reply_quota_unavailable(arena, AUTH_OUT);
          return auth_reply_invalid(arena, qdenial, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t bc_ctx;
      if (!auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeCreate", provider_id,
                                       inbound_id_tok, inbound_acc_tok, inbound_ref_tok, blocking_profile, &bc_ctx)) {
        return auth_reply_oom(arena, AUTH_OUT);
      }
      if (!auth_run_blocking_hook(svc,
                                  0U, /* beforeCreate */
                                  &target_u,
                                  bc_ctx,
                                  now,
                                  arena,
                                  NULL,
                                  NULL,
                                  NULL,
                                  out_status,
                                  out_reason,
                                  out_content_type,
                                  out_body)) {
        return true;
      }
    }
    auth_new_account_refusal_t idp_refusal;
    femu_slice_t bsi_ctx;
    if (!auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeSignIn", provider_id,
                                     inbound_id_tok, inbound_acc_tok, inbound_ref_tok, blocking_profile, &bsi_ctx)) {
      return auth_reply_oom(arena, AUTH_OUT);
    }
    if (!auth_run_before_sign_in_with_ctx(svc, is_new_user, &target_u, bsi_ctx, now, arena, &idp_sess_claims,
                                          &idp_delta, &idp_refusal, out_status, out_reason, out_content_type,
                                          out_body)) {
      return true;
    }
    if (oidc_recheck) {
      auth_oidc_outcome_t trust = auth_oidc_recheck_provider(svc, &oidc, arena);
      if (trust == AUTH_OIDC_OOM) return auth_reply_oom(arena, AUTH_OUT);
      if (trust != AUTH_OIDC_VERIFIED) return auth_reply_invalid(arena, "INVALID_IDP_RESPONSE", AUTH_OUT);
    }
    if (!is_new_user && target_u.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }
    if (is_new_user) {
      femu_slice_t ex_chk;
      if (uk.ptr != NULL && femu_btree_get(&svc->auth_store, uk, &ex_chk)) {
        return auth_reply_invalid(arena, "DUPLICATE_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
      }
      if (femu_btree_get(&svc->auth_store, ikey, &ex_chk)) {
        return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED", out_status, out_reason, out_content_type, out_body);
      }
      if (target_u.email.len > 0U && !email_recycled) {
        femu_slice_t ek_chk = auth_email_key(arena, target_u.email);
        if (ek_chk.ptr != NULL && auth_email_taken(&svc->auth_store, arena, target_u.email, femu_slice_from_bytes(NULL, 0U))) {
          return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
        }
      }
    } else {
      /* Reload live existing user after `beforeSignIn` and re-validate liveness, credential epoch, & IdP index */
      bool still_found = false;
      auth_user_rec_t live_u;
      if (!load_user_by_uid(&svc->auth_store, target_u.uid, arena, &still_found, &live_u, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!still_found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (live_u.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      if (live_u.token_version != idp_pre_tver) {
        return auth_reply_invalid(arena, "TOKEN_EXPIRED", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ik_owner;
      bool ik_live = femu_btree_get(&svc->auth_store, ikey, &ik_owner);
      if (ik_live && !femu_slice_eq(ik_owner, live_u.uid)) {
        return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED", out_status, out_reason, out_content_type, out_body);
      }
      /* The user was chosen BY this federated identity. If it was unlinked while the hook ran, the same
       * request would no longer resolve to this user, so it must not link the identity back and sign in
       * (the reference re-runs the request on the live store and compares the resulting uid). */
      if (resolved_by_idp_index && (!ik_live || !user_has_idp_provider(&live_u, provider_id, raw_sub))) {
        return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : identity changed while the hook was running", out_status, out_reason, out_content_type, out_body);
      }
      removed_prov_cnt = 0U;
      recycled_old_phone = femu_slice_from_cstr("");
      claim_email = false;
      if (email_recycled) {
        if (live_u.email_verified || !ascii_case_eq(live_u.email, a_email)) {
          return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED", out_status, out_reason, out_content_type, out_body);
        }
        live_u.password_hash = femu_slice_from_cstr("");
        recycled_old_phone = live_u.phone_number;
        live_u.phone_number = femu_slice_from_cstr("");
        for (size_t i = 0U; i < live_u.provider_count && removed_prov_cnt < FEMU_AUTH_MAX_PROVIDERS; i++) {
          removed_provs[removed_prov_cnt++] = live_u.providers[i];
        }
        live_u.provider_count = 0U;
        live_u.email_verified = true;
        auth_advance_valid_since(&live_u, now);
        live_u.tokens_revoked = live_u.tokens_revoked || svc->profile.kind == FEMU_PROFILE_STRICT;
        auth_assign_emulator_valid_since(&live_u, now);
      } else if (!oidc_keeps_address) {
        if (live_u.email.len == 0U && a_email.len > 0U) {
          femu_slice_t cek = auth_email_key(arena, a_email);
          if (cek.ptr == NULL) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          /* As before the hooks: only an address no other account holds. */
          if (!auth_email_taken(&svc->auth_store, arena, a_email, live_u.uid)) {
            live_u.email = a_email;
            live_u.email_verified = a_ev;
            claim_email = true;
          }
        } else if (a_ev && a_email.len > 0U && ascii_case_eq(live_u.email, a_email)) {
          live_u.email_verified = true;
        }
      }
      if (oidc_verified) {
        if (!has_session_tok && oidc_dname.len > 0U) live_u.display_name = oidc_dname;
        if (!has_session_tok && oidc_photo.len > 0U) live_u.photo_url = oidc_photo;
      } else {
        // tmt:ignore[comparison-boundary] an empty name over an empty name changes nothing
        if (live_u.display_name.len == 0U && a_dname.len > 0U) live_u.display_name = a_dname;
        // tmt:ignore[comparison-boundary] an empty photo over an empty photo changes nothing
        if (live_u.photo_url.len == 0U && a_photo.len > 0U) live_u.photo_url = a_photo;
      }

      bool p_ex2 = false;
      for (size_t i = 0U; i < live_u.provider_count; i++) {
        if (oidc_verified && resolved_by_idp_index && femu_slice_eq(live_u.providers[i].provider_id, provider_id) &&
            femu_slice_eq(live_u.providers[i].raw_id, raw_sub)) {
          p_ex2 = true; /* the stored identity, unchanged */
          break;
        }
        if (femu_slice_eq(live_u.providers[i].provider_id, provider_id)) {
          // tmt:ignore[comparison-boundary,integer-threshold] after a recycle the account has no identity left, so at most one is replaced here
          if (!femu_slice_eq(live_u.providers[i].raw_id, raw_sub) && removed_prov_cnt < FEMU_AUTH_MAX_PROVIDERS) {
            removed_provs[removed_prov_cnt++] = live_u.providers[i];
          }
          live_u.providers[i].raw_id = raw_sub;
          if (a_email.len > 0U) live_u.providers[i].email = a_email;
          if (a_dname.len > 0U) live_u.providers[i].display_name = a_dname;
          if (a_photo.len > 0U) live_u.providers[i].photo_url = a_photo;
          p_ex2 = true;
          break;
        }
      }
      if (!p_ex2) {
        // tmt:ignore[comparison-boundary,integer-threshold] the limit was enforced before the blocking function ran, which cannot add identities
        if (live_u.provider_count >= FEMU_AUTH_MAX_PROVIDERS) {
          return auth_reply_invalid(arena, "PROVIDER_LIMIT_EXCEEDED",
                                              out_status, out_reason, out_content_type, out_body);
        }
        auth_idp_info_t *np = &live_u.providers[live_u.provider_count++];
        *np = (auth_idp_info_t){0};
        np->provider_id = provider_id;
        np->raw_id = raw_sub;
        np->email = a_email;
        np->display_name = a_dname;
        np->photo_url = a_photo;
      }
      auth_apply_blocking_delta(&live_u, &idp_delta);
      if (live_u.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      target_u = live_u;
    }
    if (assigned_new_tv) {
      assigned_tv = svc->next_token_version;
      target_u.token_version = assigned_tv;
    }
    if (is_new_user) auth_mark_created(&target_u, now);
    auth_mark_signed_in(&target_u, now);
    bool kept_without_session = auth_new_account_kept_without_session(is_new_user, &idp_refusal, &target_u);
    femu_json_val_t sign_in_attributes;
    if (uk.ptr == NULL || !serialize_stored_user(&target_u, arena, &ujson) ||
        (oidc_verified && !auth_oidc_sign_in_attributes(&oidc, arena, &sign_in_attributes)) ||
        !issue_user_tokens(svc, eff_proj, &target_u, idp_sess_claims, oidc_verified ? &sign_in_attributes : NULL, provider_id,
                           NULL, false, NULL, now, arena, &id_tok, oidc_verified ? NULL : &ref_tok)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    // tmt:ignore[comparison-boundary,integer-threshold] removing an absent key succeeds, and a stored phone number is at least eight bytes
    if (recycled_old_phone.len > 0U) {
      if (!auth_phone_remove_owner(&staged, arena, recycled_old_phone, target_u.uid)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    for (size_t i = 0U; i < removed_prov_cnt; i++) {
      femu_slice_t oik = auth_idp_key(arena, removed_provs[i].provider_id, removed_provs[i].raw_id);
      if (!auth_remove_owner(&staged, arena, auth_provider_index(oik), target_u.uid)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    femu_slice_t tek = ((is_new_user || claim_email) && target_u.email.len > 0U)
                           ? auth_email_key(arena, target_u.email)
                           : femu_slice_from_cstr("");
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        !auth_add_owner(&staged, arena, auth_provider_index(ikey), target_u.uid) ||
        ((is_new_user || claim_email) && target_u.email.len > 0U &&
         (tek.ptr == NULL || femu_btree_upsert(&staged, tek, target_u.uid, NULL) != FEMU_STORE_OK))) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (oidc_verified && !kept_without_session) {
      femu_svc_err_t refresh = auth_oidc_refresh_stage(svc, &staged, default_project_id, &target_u, provider_id,
                                                      &sign_in_attributes, idp_sess_claims, NULL, now, arena, &ref_tok);
      if (refresh != FEMU_SVC_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(refresh, arena, AUTH_OUT);
      }
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 512U);
    if (oidc_verified) {
      /* `strict_oidc_answer` over `idp_response_base`, `isNewUser` only when true, the stored account deciding
       * `emailVerified` when its address is the identity's (`stored_email_verified`). */
      bool answer_verified = (target_u.email.len > 0U && femu_slice_eq(target_u.email, a_email)) ? target_u.email_verified : a_ev;
      (void)femu_sbuf_put_byte(&rb, '{');
      bool based = auth_oidc_put_answer_base(&oidc, answer_verified, arena, &rb);
      (void)femu_sbuf_puts(&rb, ",\"localId\":");
      (void)femu_sbuf_put_json_str(&rb, target_u.uid);
      if (oidc_owner_recycled) (void)femu_sbuf_puts(&rb, ",\"emailRecycled\":true");
      if (is_new_user) (void)femu_sbuf_puts(&rb, ",\"isNewUser\":true");
      (void)femu_sbuf_puts(&rb, ",\"idToken\":");
      (void)femu_sbuf_put_json_str(&rb, id_tok);
      (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
      (void)femu_sbuf_put_json_str(&rb, ref_tok);
      (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"}");
      if (!based) rb.oom = true; /* finishing then fails, and frees the buffer */
    } else {
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#VerifyAssertionResponse\",\"federatedId\":");
    (void)femu_sbuf_put_json_str(&rb, raw_sub);
    (void)femu_sbuf_puts(&rb, ",\"providerId\":");
    (void)femu_sbuf_put_json_str(&rb, provider_id);
    (void)femu_sbuf_puts(&rb, ",\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, target_u.uid);
    if (target_u.email.len > 0U) {
      (void)femu_sbuf_puts(&rb, ",\"email\":");
      (void)femu_sbuf_put_json_str(&rb, target_u.email);
      (void)femu_sbuf_puts(&rb, target_u.email_verified ? ",\"emailVerified\":true" : ",\"emailVerified\":false");
    }
    if (email_recycled) {
      (void)femu_sbuf_puts(&rb, ",\"emailRecycled\":true");
    }
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\",\"isNewUser\":");
    (void)femu_sbuf_puts(&rb, is_new_user ? "true}" : "false}");
    }
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new_user && !auth_stage_user_event(svc, 0U, &target_u, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new_user && !auth_signup_quota_commit(svc, now, arena)) {
      femu_btree_destroy(&staged);
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return auth_reply_quota_unavailable(arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    if (assigned_new_tv) svc->next_token_version = assigned_tv + 1ULL;
    if (used_auto_uid) svc->next_uid_seq = next_seq_after;
    if (is_new_user) auth_commit_user_event(svc);
    if (kept_without_session) {
      return auth_reply_kept_new_account(&idp_refusal, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3h. `accounts:sendOobCode` (EndUser & Admin `returnOobLink`) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("sendOobCode"))) {
    /* The Admin generator (project and tenant routes) refuses an array or scalar body before reading it, as the
     * reference does since its fix for the panic on such bodies; a `null` body reads as an empty request. */
    if (is_project_accounts && admin_bypass && jb.kind != FEMU_JSON_OBJECT && jb.kind != FEMU_JSON_NULL) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jret = femu_json_object_get(&jb, femu_slice_from_cstr("returnOobLink"));
    bool want_link = (jret != NULL && jret->kind == FEMU_JSON_BOOL && jret->u.bool_val);
    if (want_link && !admin_bypass) {
      return auth_reply_invalid(arena, "INSUFFICIENT_PERMISSION", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jrt = femu_json_object_get(&jb, femu_slice_from_cstr("requestType"));
    if (jrt == NULL || jrt->kind != FEMU_JSON_STRING) {
      return auth_reply_invalid(arena, "MISSING_REQ_TYPE", out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t rtype = jrt->u.str_val;
    /* The official emulator refuses a continue URL that is not absolute once the request type is read (`send_oob_code`
     * 13957); the strict profile checks it in production's words once the address is known (below). */
    femu_slice_t early_url = auth_json_str_member(&jb, "continueUrl");
    bool known_type = femu_slice_eq(rtype, femu_slice_from_cstr("PASSWORD_RESET")) ||
                      femu_slice_eq(rtype, femu_slice_from_cstr("EMAIL_SIGNIN")) ||
                      femu_slice_eq(rtype, femu_slice_from_cstr("VERIFY_EMAIL")) ||
                      femu_slice_eq(rtype, femu_slice_from_cstr("VERIFY_AND_CHANGE_EMAIL"));
    if (svc->profile.kind != FEMU_PROFILE_STRICT && known_type && early_url.len > 0U && !auth_uri_is_absolute(early_url)) {
      return auth_reply_invalid(arena, "INVALID_CONTINUE_URI : ((expected an absolute URI with valid scheme and host))",
                                out_status, out_reason, out_content_type, out_body);
    }
    uint8_t kind_id = 0U;
    const char *mode_str = "resetPassword";
    femu_slice_t email = femu_slice_from_cstr("");
    femu_slice_t new_email = femu_slice_from_cstr("");
    femu_slice_t orig_email = femu_slice_from_cstr("");
    femu_slice_t target_uid = femu_slice_from_cstr("");
    bool has_uid_tver = false;
    bool has_orig_email = false;
    uint64_t uid_tver = 0ULL;

    const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    if (jem != NULL && jem->kind == FEMU_JSON_STRING) email = jem->u.str_val;
    const femu_json_val_t *jnem = femu_json_object_get(&jb, femu_slice_from_cstr("newEmail"));
    if (jnem != NULL && jnem->kind == FEMU_JSON_STRING) new_email = jnem->u.str_val;

    if (femu_slice_eq(rtype, femu_slice_from_cstr("PASSWORD_RESET"))) {
      kind_id = 1U;
      mode_str = "resetPassword";
      /* Only a missing address is MISSING_EMAIL (reference `send_oob_code`: `str_field`); the empty one is
       * looked up, and no account has it. */
      if (jem == NULL || jem->kind != FEMU_JSON_STRING) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t uid_r;
      femu_slice_t reset_key = auth_email_key(arena, email);
      if (reset_key.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!femu_btree_get(&svc->auth_store, reset_key, &uid_r)) {
        /* Improved email privacy: an unknown address is answered as if a mail had been sent, and no code
         * is created, for the Admin link generator too (`send_oob_code`, `hidden`). */
        if (auth_load_project_config(svc).improved_email_privacy) {
          femu_sbuf_t hidden;
          femu_sbuf_init(&hidden, arena, 128U + email.len);
          (void)femu_sbuf_puts(&hidden, "{\"kind\":\"identitytoolkit#GetOobConfirmationCodeResponse\",\"email\":");
          (void)femu_sbuf_put_json_str(&hidden, email);
          (void)femu_sbuf_put_byte(&hidden, '}');
          return auth_reply_json_ok(&hidden, arena, out_status, out_reason, out_content_type, out_body);
        }
        return auth_reply_invalid(arena, "EMAIL_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      target_uid = femu_svc_arena_dup(arena, uid_r);
      bool found = false;
      auth_user_rec_t ur;
      if (!load_user_by_uid(&svc->auth_store, target_uid, arena, &found, &ur, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "EMAIL_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (ur.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      email = ur.email;
      has_uid_tver = true;
      uid_tver = ur.token_version;
    } else if (femu_slice_eq(rtype, femu_slice_from_cstr("EMAIL_SIGNIN"))) {
      kind_id = 2U;
      mode_str = "signIn";
      /* Strict: the Admin generator too is refused while email links are off (`send_oob_code` 13992); the
       * official emulator always has them on. */
      if (svc->profile.kind == FEMU_PROFILE_STRICT) {
        auth_sign_in_switches_t sw = auth_load_sign_in_switches(svc, arena);
        if (!sw.email_enabled || sw.password_required) {
          return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED", out_status, out_reason, out_content_type, out_body);
        }
      }
      if (email.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t link_key = auth_email_key(arena, email);
      if (link_key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
      email = auth_stored_email(link_key);
    } else if (femu_slice_eq(rtype, femu_slice_from_cstr("VERIFY_EMAIL"))) {
      kind_id = 3U;
      mode_str = "verifyEmail";
      const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
      /* Any string `idToken`, the empty one included, selects the account by its session (reference
       * `send_oob_code`: `str_field(body, "idToken").is_some()`). */
      if (jtok != NULL && jtok->kind == FEMU_JSON_STRING) {
        const char *terr = "INVALID_ID_TOKEN";
        if (!auth_verify_account_token(svc, eff_proj, jtok->u.str_val, now, arena, &target_uid, &terr)) {
          return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
        }
      } else if (admin_bypass) {
        /* The Admin generator selects the account by its address (reference `send_oob_code`): no address is
         * MISSING_EMAIL, an unknown one (the empty one included) USER_NOT_FOUND. */
        if (jem == NULL || jem->kind != FEMU_JSON_STRING) {
          return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t uid_r;
        femu_slice_t ek = auth_email_key(arena, email);
        if (ek.ptr == NULL) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_btree_get(&svc->auth_store, ek, &uid_r)) {
          return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
        }
        target_uid = femu_svc_arena_dup(arena, uid_r);
      } else {
        return auth_reply_invalid(arena, "MISSING_ID_TOKEN", out_status, out_reason, out_content_type, out_body);
      }
      bool found = false;
      auth_user_rec_t ur;
      if (!load_user_by_uid(&svc->auth_store, target_uid, arena, &found, &ur, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (ur.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      if (ur.email.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      email = ur.email;
      has_uid_tver = true;
      uid_tver = ur.token_version;
    } else if (femu_slice_eq(rtype, femu_slice_from_cstr("VERIFY_AND_CHANGE_EMAIL"))) {
      kind_id = 4U;
      mode_str = "verifyAndChangeEmail";
      const char *terr = "INVALID_ID_TOKEN";
      if (!resolve_account_uid(svc, eff_proj, &jb, admin_bypass, now, arena, &target_uid, &terr)) {
        if (admin_bypass && strcmp(terr, "MISSING_LOCAL_ID") == 0) {
          /* Neither a session nor an account named: by address, as a verification is (reference
           * `send_oob_code`): no address is MISSING_EMAIL, an unknown one USER_NOT_FOUND. */
          if (jem == NULL || jem->kind != FEMU_JSON_STRING) {
            return auth_reply_invalid(arena, "MISSING_EMAIL", out_status, out_reason, out_content_type, out_body);
          }
          femu_slice_t uid_r;
          femu_slice_t ek = auth_email_key(arena, email);
          if (ek.ptr == NULL) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (!femu_btree_get(&svc->auth_store, ek, &uid_r)) {
            return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
          }
          target_uid = femu_svc_arena_dup(arena, uid_r);
        } else {
          return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
        }
      }
      if (new_email.len == 0U) {
        return auth_reply_invalid(arena, "MISSING_NEW_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      bool found = false;
      auth_user_rec_t ur;
      if (!load_user_by_uid(&svc->auth_store, target_uid, arena, &found, &ur, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      if (ur.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      if (auth_email_taken(&svc->auth_store, arena, new_email, target_uid)) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
      orig_email = ur.email;
      has_orig_email = true;
      email = ur.email.len > 0U ? ur.email : new_email;
      has_uid_tver = true;
      uid_tver = ur.token_version;
    } else {
      return auth_reply_invalid(arena, "INVALID_REQ_TYPE", out_status, out_reason, out_content_type, out_body);
    }

    /* Strict: production's continue-URL checks once the address is known (`send_oob_code` 14076,
     * `unauthorized_continue_url` 14196): a URL without a host, then a host outside `authorizedDomains`. */
    femu_slice_t continue_url = auth_json_str_member(&jb, "continueUrl");
    if (svc->profile.kind == FEMU_PROFILE_STRICT && continue_url.ptr != NULL) {
      femu_slice_t host;
      if (!auth_absolute_uri_host(continue_url, &host)) {
        return auth_reply_invalid(arena, "INVALID_CONTINUE_URI : Missing domain in continue url", out_status, out_reason,
                                  out_content_type, out_body);
      }
      if (!auth_config_authorizes_domain(svc, eff_proj, host, arena)) {
        return auth_reply_invalid(arena, "UNAUTHORIZED_DOMAIN : Domain not allowlisted by project", out_status, out_reason,
                                  out_content_type, out_body);
      }
    }

    /* Identity Platform invokes beforeSendEmail for password reset and email link sign-in. */
    if (svc->profile.kind == FEMU_PROFILE_STRICT && (kind_id == 1U || kind_id == 2U)) {
      femu_sbuf_t email_ctx;
      femu_sbuf_init(&email_ctx, arena, 192U + email.len);
      (void)femu_sbuf_puts(&email_ctx, "{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSendEmail\",\"email\":");
      (void)femu_sbuf_put_json_str(&email_ctx, email);
      (void)femu_sbuf_puts(&email_ctx, ",\"emailType\":");
      (void)femu_sbuf_put_json_str(&email_ctx, kind_id == 2U ? femu_slice_from_cstr("EMAIL_SIGN_IN") : rtype);
      femu_slice_t tenant = auth_tenant_current();
      if (tenant.len) {
        (void)femu_sbuf_puts(&email_ctx, ",\"tenantId\":");
        (void)femu_sbuf_put_json_str(&email_ctx, tenant);
      }
      (void)femu_sbuf_put_byte(&email_ctx, '}');
      femu_slice_t email_ctx_sl;
      if (!femu_sbuf_finish_arena(&email_ctx, &email_ctx_sl)) return auth_reply_oom(arena, AUTH_OUT);
      if (!auth_run_blocking_hook(svc, 2U, NULL, email_ctx_sl, now, arena, NULL, NULL, NULL, AUTH_OUT)) return true;
    }

    uint64_t seq = svc->next_oob_seq;
    uint8_t msg[20] = {'o', 'o', 'b', kind_id};
    femu_tx_pack_u64_be(msg + 4U, svc->db_incarnation);
    femu_tx_pack_u64_be(msg + 12U, seq);
    uint8_t mac[32];
    femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
    char code_buf[64];
    int cn = snprintf(code_buf, sizeof(code_buf), "oob-%" PRIu64 "-%02x%02x%02x%02x%02x%02x%02x%02x",
                      seq, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7]);
    femu_slice_t oob_code = femu_slice_from_bytes((const uint8_t *)code_buf, (size_t)cn);

    femu_slice_t host_hdr = femu_slice_from_cstr("localhost");
    (void)femu_http1_get_header(req, "host", &host_hdr);
    femu_sbuf_t lb;
    femu_sbuf_init(&lb, arena, 160U);
    (void)femu_sbuf_puts(&lb, "http://");
    (void)femu_sbuf_put(&lb, host_hdr.ptr, host_hdr.len);
    (void)femu_sbuf_puts(&lb, "/emulator/action?mode=");
    (void)femu_sbuf_puts(&lb, mode_str);
    (void)femu_sbuf_puts(&lb, "&lang=en&oobCode=");
    (void)femu_sbuf_put(&lb, oob_code.ptr, oob_code.len);
    (void)femu_sbuf_puts(&lb, "&apiKey=fake-api-key");
    const femu_json_val_t *jcont = femu_json_object_get(&jb, femu_slice_from_cstr("continueUrl"));
    if (jcont != NULL && jcont->kind == FEMU_JSON_STRING && jcont->u.str_val.len > 0U) {
      (void)femu_sbuf_puts(&lb, "&continueUrl=");
      static const char kHex[] = "0123456789ABCDEF";
      for (size_t ci = 0U; ci < jcont->u.str_val.len; ci++) {
        uint8_t b = jcont->u.str_val.ptr[ci];
        if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
            b == '-' || b == '_' || b == '.' || b == '~') {
          (void)femu_sbuf_put_byte(&lb, b);
        } else {
          char esc[3] = {'%', kHex[b >> 4U], kHex[b & 0x0FU]};
          (void)femu_sbuf_put(&lb, esc, 3U);
        }
      }
    }
    femu_slice_t oob_link;
    if (!femu_sbuf_finish_arena(&lb, &oob_link)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t ob;
    femu_sbuf_init(&ob, arena, 256U);
    char kh[32];
    int khn = snprintf(kh, sizeof(kh), "{\"state\":1,\"kindId\":%u", (unsigned)kind_id);
    (void)femu_sbuf_put(&ob, kh, (size_t)khn);
    (void)femu_sbuf_puts(&ob, ",\"requestType\":");
    (void)femu_sbuf_put_json_str(&ob, rtype);
    (void)femu_sbuf_puts(&ob, ",\"email\":");
    (void)femu_sbuf_put_json_str(&ob, email);
    (void)femu_sbuf_puts(&ob, ",\"newEmail\":");
    (void)femu_sbuf_put_json_str(&ob, new_email);
    (void)femu_sbuf_puts(&ob, ",\"uid\":");
    (void)femu_sbuf_put_json_str(&ob, target_uid);
    if (has_uid_tver) {
      char tvb[64];
      int tvbn = snprintf(tvb, sizeof(tvb), ",\"hasUidTver\":true,\"uidTver\":%" PRIu64, uid_tver);
      (void)femu_sbuf_put(&ob, tvb, (size_t)tvbn);
    }
    if (has_orig_email) {
      (void)femu_sbuf_puts(&ob, ",\"hasOrigEmail\":true,\"origEmail\":");
      (void)femu_sbuf_put_json_str(&ob, orig_email);
    }
    (void)femu_sbuf_puts(&ob, ",\"oobLink\":");
    (void)femu_sbuf_put_json_str(&ob, oob_link);
    (void)femu_sbuf_put_byte(&ob, '}');
    femu_slice_t orec_sl;
    femu_slice_t okey = auth_oob_key(arena, oob_code);
    if (okey.ptr == NULL || !femu_sbuf_finish_arena(&ob, &orec_sl)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 256U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#GetOobConfirmationCodeResponse\",\"email\":");
    (void)femu_sbuf_put_json_str(&rb, email);
    if (want_link) {
      (void)femu_sbuf_puts(&rb, ",\"oobCode\":");
      (void)femu_sbuf_put_json_str(&rb, oob_code);
      (void)femu_sbuf_puts(&rb, ",\"oobLink\":");
      (void)femu_sbuf_put_json_str(&rb, oob_link);
    }
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_upsert(&staged, okey, orec_sl, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_oob_seq = seq + 1ULL;
    if (svc->auth_log_action_codes_active && !want_link) {
      if (kind_id == 1U) {
        auth_log_notice(svc, "To reset the password for %.*s, follow this link: %.*s&newPassword=NEW_PASSWORD_HERE\n",
                (int)email.len, (const char *)email.ptr, (int)oob_link.len, (const char *)oob_link.ptr);
      } else if (kind_id == 2U) {
        auth_log_notice(svc, "To sign in as %.*s, follow this link: %.*s\n", (int)email.len,
                (const char *)email.ptr, (int)oob_link.len, (const char *)oob_link.ptr);
      } else if (kind_id == 3U) {
        auth_log_notice(svc, "To verify the email address %.*s, follow this link: %.*s\n", (int)email.len,
                (const char *)email.ptr, (int)oob_link.len, (const char *)oob_link.ptr);
      } else if (kind_id == 4U) {
        auth_log_notice(svc, "To verify and change the email address from %.*s to %.*s, follow this link: %.*s\n",
                (int)email.len, (const char *)email.ptr, (int)new_email.len, (const char *)new_email.ptr,
                (int)oob_link.len, (const char *)oob_link.ptr);
      }
      fflush(stdout);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3i. `accounts:resetPassword` (`checkActionCode` inspect without `newPassword` vs single-use `PASSWORD_RESET` consume!) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("resetPassword"))) {
    const femu_json_val_t *jc = femu_json_object_get(&jb, femu_slice_from_cstr("oobCode"));
    if (jc == NULL || jc->kind != FEMU_JSON_STRING || jc->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "MISSING_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jnpw = femu_json_object_get(&jb, femu_slice_from_cstr("newPassword"));
    bool inspect_only = (jnpw == NULL || jnpw->kind == FEMU_JSON_NULL);
    if (!inspect_only && (jnpw->kind != FEMU_JSON_STRING || jnpw->u.str_val.len == 0U)) {
      return auth_reply_invalid(arena, "WEAK_PASSWORD", out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t okey = auth_oob_key(arena, jc->u.str_val);
    femu_slice_t oref;
    uint8_t o_state = 0U, o_kind = 0U;
    femu_json_val_t jo;
    memset(&jo, 0, sizeof(jo));
    if (okey.ptr != NULL && femu_btree_get(&svc->auth_store, okey, &oref)) {
      femu_slice_t ocopy = femu_svc_arena_dup(arena, oref);
      if (femu_json_parse(ocopy, arena, &jo) == FEMU_JSON_OK && jo.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *js = femu_json_object_get(&jo, femu_slice_from_cstr("state"));
        const femu_json_val_t *jk = femu_json_object_get(&jo, femu_slice_from_cstr("kindId"));
        if (js != NULL && js->kind == FEMU_JSON_INT64) o_state = (uint8_t)js->u.int64_val;
        if (jk != NULL && jk->kind == FEMU_JSON_INT64) o_kind = (uint8_t)jk->u.int64_val;
      }
    }
    /* In `checkActionCode` mode (`inspect_only`), accept any live OOB kind `1..=4` (`identity_toolkit.rs:14253-14257`);
     * in consume mode (`!inspect_only`), restrict strictly to `PASSWORD_RESET` (`1U`). */
    // tmt:ignore[comparison-boundary,integer-threshold] stored codes have kind 1-4, and kind 1 selects 1 on either branch
    uint8_t req_kind = (inspect_only && o_kind >= 1U && o_kind <= 4U) ? o_kind : 1U;
    uint8_t trc = FemuStorageAuthSpec_auth_oob_transition(o_state, inspect_only, req_kind, o_kind);
    if (trc == 0U) {
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }

    const femu_json_val_t *jem = femu_json_object_get(&jo, femu_slice_from_cstr("email"));
    const femu_json_val_t *jnem = femu_json_object_get(&jo, femu_slice_from_cstr("newEmail"));
    const femu_json_val_t *jrt_s = femu_json_object_get(&jo, femu_slice_from_cstr("requestType"));
    const femu_json_val_t *juid = femu_json_object_get(&jo, femu_slice_from_cstr("uid"));
    const femu_json_val_t *jhtv = femu_json_object_get(&jo, femu_slice_from_cstr("hasUidTver"));
    const femu_json_val_t *jtv = femu_json_object_get(&jo, femu_slice_from_cstr("uidTver"));
    const femu_json_val_t *jhoe = femu_json_object_get(&jo, femu_slice_from_cstr("hasOrigEmail"));
    const femu_json_val_t *joe = femu_json_object_get(&jo, femu_slice_from_cstr("origEmail"));
    femu_slice_t email = (jem != NULL && jem->kind == FEMU_JSON_STRING) ? jem->u.str_val : femu_slice_from_cstr("");
    femu_slice_t new_email = (jnem != NULL && jnem->kind == FEMU_JSON_STRING) ? jnem->u.str_val : femu_slice_from_cstr("");
    femu_slice_t rtype_str = (jrt_s != NULL && jrt_s->kind == FEMU_JSON_STRING)
                                 ? jrt_s->u.str_val
                                 : femu_slice_from_cstr("PASSWORD_RESET");
    femu_slice_t oob_uid = (juid != NULL && juid->kind == FEMU_JSON_STRING) ? juid->u.str_val : femu_slice_from_cstr("");
    bool has_uid_tver = (jhtv != NULL && jhtv->kind == FEMU_JSON_BOOL && jhtv->u.bool_val &&
                         // tmt:ignore[comparison-boundary,integer-threshold] stored codes carry the account's token version, which starts at 1
                         jtv != NULL && jtv->kind == FEMU_JSON_INT64 && jtv->u.int64_val >= 0LL);
    uint64_t uid_tver = has_uid_tver ? (uint64_t)jtv->u.int64_val : 0ULL;
    bool has_orig_email = (jhoe != NULL && jhoe->kind == FEMU_JSON_BOOL && jhoe->u.bool_val &&
                           joe != NULL && joe->kind == FEMU_JSON_STRING);
    femu_slice_t orig_email = has_orig_email ? joe->u.str_val : femu_slice_from_cstr("");

    if (trc == 1U) {
      /* `checkActionCode` / `verifyPasswordResetCode`: reject codes whose bound account/epoch/email was recycled or changed */
      if (has_uid_tver) {
        femu_slice_t chk_uid = oob_uid;
        if (o_kind == 1U || o_kind == 3U) {
          femu_slice_t ek = auth_email_key(arena, email);
          femu_slice_t cur_uid_ref;
          if (ek.ptr == NULL) {
            return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (!femu_btree_get(&svc->auth_store, ek, &cur_uid_ref)) {
            return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
          }
          chk_uid = femu_svc_arena_dup(arena, cur_uid_ref);
        }
        bool found = false;
        auth_user_rec_t urec;
        if (!load_user_by_uid(&svc->auth_store, chk_uid, arena, &found, &urec, NULL)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!found || (oob_uid.len > 0U && !femu_slice_eq(chk_uid, oob_uid)) || urec.token_version != uid_tver ||
            (o_kind == 4U && has_orig_email && !ascii_case_eq(urec.email, orig_email))) {
          return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 224U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#ResetPasswordResponse\",\"requestType\":");
      (void)femu_sbuf_put_json_str(&rb, rtype_str);
      if (o_kind != 2U) {
        (void)femu_sbuf_puts(&rb, ",\"email\":");
        (void)femu_sbuf_put_json_str(&rb, email);
      }
      if (new_email.len > 0U) {
        (void)femu_sbuf_puts(&rb, ",\"newEmail\":");
        (void)femu_sbuf_put_json_str(&rb, new_email);
      }
      (void)femu_sbuf_put_byte(&rb, '}');
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* Emulator: validate password constraints and policy after OOB code type check and before account lookup, leaving
     * the code unconsumed on refusal (`identity_toolkit.rs:14273`). */
    if (svc->profile.kind == FEMU_PROFILE_EMULATOR) {
      const char *weak = auth_registration_password_refusal(jnpw->u.str_val);
      if (weak == NULL) weak = auth_policy_refusal(svc, jnpw->u.str_val, false, arena);
      if (weak != NULL && weak[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (weak != NULL) return auth_reply_invalid(arena, weak, AUTH_OUT);
    }

    /* Consume `PASSWORD_RESET` (`trc == 2U`): resolve current owner of `email` (`identity_toolkit.rs:14291`)
     * AND enforce bound `(oob_uid, uid_tver)` epoch + active status (`!urec.disabled`)! */
    femu_slice_t ek = auth_email_key(arena, email);
    if (ek.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t cur_uid_ref;
    bool has_owner = (email.len > 0U && femu_btree_get(&svc->auth_store, ek, &cur_uid_ref));
    femu_slice_t cur_uid = has_owner ? femu_svc_arena_dup(arena, cur_uid_ref) : femu_slice_from_cstr("");
    if (has_owner && cur_uid_ref.len > 0U && cur_uid.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    bool found = false;
    auth_user_rec_t urec;
    if (has_owner && !load_user_by_uid(&svc->auth_store, cur_uid, arena, &found, &urec, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    bool epoch_invalid = (!has_owner || !found ||
                          (oob_uid.len > 0U && !femu_slice_eq(cur_uid, oob_uid)) ||
                          (has_uid_tver && urec.token_version != uid_tver));
    /* Strict: the new password is judged as a registration's and by the project's policy once the code's account
     * is known and before the code is spent (`reset_password` 14274-14302, `validate_password_for`). */
    if (!epoch_invalid && svc->profile.kind == FEMU_PROFILE_STRICT) {
      const char *weak = auth_registration_password_refusal(jnpw->u.str_val);
      if (weak == NULL) weak = auth_policy_refusal(svc, jnpw->u.str_val, false, arena);
      if (weak != NULL && weak[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (weak != NULL) return auth_reply_invalid(arena, weak, AUTH_OUT);
    }
    if (epoch_invalid || urec.disabled) {
      /* Spend the stale or disabled-account code (`identity_toolkit.rs:14295, 14308`) */
      femu_cow_btree_t staged_rm;
      femu_btree_fork_view(&svc->auth_store, &staged_rm);
      if (femu_btree_remove(&staged_rm, okey, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged_rm);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged_rm);
      return auth_reply_invalid(arena, epoch_invalid ? "INVALID_OOB_CODE" : "USER_DISABLED",
                                          out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 192U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#ResetPasswordResponse\",\"email\":");
    (void)femu_sbuf_put_json_str(&rb, email);
    (void)femu_sbuf_puts(&rb, ",\"requestType\":\"PASSWORD_RESET\"}");
    femu_slice_t rbody_sl;
    if (!femu_sbuf_finish_arena(&rb, &rbody_sl)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    char pwh[65];
    auth_hash_password_hex(svc, jnpw->u.str_val, pwh);
    uint64_t assigned_tv = svc->next_token_version;
    urec.password_hash = femu_slice_from_bytes((const uint8_t *)pwh, 64U);
    auth_mark_password_set(&urec, now);
    urec.email_verified = true;
    urec.token_version = assigned_tv;

    femu_slice_t ujson;
    femu_slice_t uk = auth_uid_key(arena, cur_uid);
    if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        femu_btree_remove(&staged, okey, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_token_version = assigned_tv + 1ULL;
    *out_body = rbody_sl;
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3j. `accounts:signInWithEmailLink` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithEmailLink"))) {
    const femu_json_val_t *jc = femu_json_object_get(&jb, femu_slice_from_cstr("oobCode"));
    const femu_json_val_t *jem = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    if (jem == NULL || jem->kind != FEMU_JSON_STRING) return auth_reply_invalid(arena, "MISSING_EMAIL", AUTH_OUT);
    if (jc == NULL || jc->kind != FEMU_JSON_STRING) return auth_reply_invalid(arena, "MISSING_OOB_CODE", AUTH_OUT);
    if (jc == NULL || jc->kind != FEMU_JSON_STRING || jc->u.str_val.len == 0U ||
        jem == NULL || jem->kind != FEMU_JSON_STRING || jem->u.str_val.len == 0U) {
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t okey = auth_oob_key(arena, jc->u.str_val);
    femu_slice_t oref;
    uint8_t o_state = 0U, o_kind = 0U;
    femu_json_val_t jo;
    if (okey.ptr != NULL && femu_btree_get(&svc->auth_store, okey, &oref)) {
      femu_slice_t ocopy = femu_svc_arena_dup(arena, oref);
      if (femu_json_parse(ocopy, arena, &jo) == FEMU_JSON_OK && jo.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *js = femu_json_object_get(&jo, femu_slice_from_cstr("state"));
        const femu_json_val_t *jk = femu_json_object_get(&jo, femu_slice_from_cstr("kindId"));
        if (js != NULL && js->kind == FEMU_JSON_INT64) o_state = (uint8_t)js->u.int64_val;
        if (jk != NULL && jk->kind == FEMU_JSON_INT64) o_kind = (uint8_t)jk->u.int64_val;
      }
    }
    if (FemuStorageAuthSpec_auth_oob_transition(o_state, false, 2U /* EMAIL_SIGNIN */, o_kind) != 2U) {
      return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jo_em = femu_json_object_get(&jo, femu_slice_from_cstr("email"));
    femu_slice_t lek = auth_email_key(arena, jem->u.str_val);
    if (lek.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
    femu_slice_t email = auth_stored_email(lek);
    if (jo_em == NULL || jo_em->kind != FEMU_JSON_STRING || !femu_slice_eq(jo_em->u.str_val, email)) {
      return auth_reply_invalid(arena, "INVALID_EMAIL : The email provided does not match the sign-in email address.", AUTH_OUT);
    }
    auth_user_rec_t urec;
    memset(&urec, 0, sizeof(urec));
    bool is_new = false, used_auto = false;
    uint64_t next_seq_after = svc->next_uid_seq;
    femu_slice_t uid_r;
    if (femu_btree_get(&svc->auth_store, lek, &uid_r)) {
      bool found = false;
      if (!load_user_by_uid(&svc->auth_store, femu_svc_arena_dup(arena, uid_r), arena, &found, &urec, NULL) || !found) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (urec.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      /* Enrolled second factors: the link proves the address and is spent; the sign-in continues at
       * `mfaSignIn`, where beforeSignIn runs. */
      if (auth_second_factor_required(svc, &urec)) {
        urec.email_verified = true;
        return auth_begin_second_factor(
            svc, &urec, femu_slice_from_cstr("password"),
            femu_slice_from_cstr("{\"kind\":\"identitytoolkit#EmailLinkSigninResponse\",\"isNewUser\":false"), okey,
            now, arena, AUTH_OUT);
      }
    } else {
      if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &urec.uid, &next_seq_after)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      urec.email = email;
      urec.token_version = svc->next_token_version;
      is_new = true;
      used_auto = true;
    }
    urec.email_verified = true;

    /* Blocking functions: beforeCreate for a new user, beforeSignIn for every email-link sign-in. The hooks
     * may re-enter Auth, so the uid sequence is advanced first and everything the request relied on is
     * re-read from the live store afterwards. */
    if (used_auto) {
      svc->next_uid_seq = next_seq_after;
      used_auto = false;
    }
    uint64_t el_pre_tver = urec.token_version;
    const femu_json_val_t *el_sess_claims = NULL;
    auth_blocking_delta_t el_delta;
    memset(&el_delta, 0, sizeof(el_delta));
    if (is_new &&
        !auth_run_blocking_hook(svc,
                                0U, /* beforeCreate */
                                &urec,
                                femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeCreate\",\"signInMethod\":\"emailLink\"}"),
                                now, arena, NULL, NULL, NULL,
                                out_status, out_reason, out_content_type, out_body)) {
      return true;
    }
    auth_new_account_refusal_t el_refusal;
    if (!auth_run_before_sign_in_with_ctx(svc, is_new, &urec,
          femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSignIn\",\"signInMethod\":\"emailLink\"}"),
          now, arena, &el_sess_claims, &el_delta, &el_refusal, AUTH_OUT)) {
      return true;
    }
    if (!is_new && urec.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }
    {
      femu_slice_t live_ref;
      if (!femu_btree_get(&svc->auth_store, okey, &live_ref)) {
        return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
      }
      bool email_live = femu_btree_get(&svc->auth_store, lek, &live_ref);
      if (is_new) {
        femu_slice_t uk_chk = auth_uid_key(arena, urec.uid);
        femu_slice_t ex_chk;
        if (email_live || (uk_chk.ptr != NULL && femu_btree_get(&svc->auth_store, uk_chk, &ex_chk))) {
          return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : identity changed while the hook was running", out_status, out_reason, out_content_type, out_body);
        }
        urec.token_version = svc->next_token_version;
      } else {
        bool still_found = false;
        auth_user_rec_t live_u;
        if (!load_user_by_uid(&svc->auth_store, urec.uid, arena, &still_found, &live_u, NULL)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!still_found || !email_live || !femu_slice_eq(live_ref, live_u.uid) ||
            !femu_slice_eq(live_u.email, email)) {
          return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : identity changed while the hook was running", out_status, out_reason, out_content_type, out_body);
        }
        if (live_u.token_version != el_pre_tver) {
          return auth_reply_invalid(arena, "TOKEN_EXPIRED", out_status, out_reason, out_content_type, out_body);
        }
        live_u.email_verified = true;
        auth_apply_blocking_delta(&live_u, &el_delta);
        if (live_u.disabled) {
          return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
        }
        urec = live_u;
      }
    }

    if (is_new) auth_mark_created(&urec, now);
    auth_mark_signed_in(&urec, now);
    femu_slice_t ujson, id_tok, ref_tok;
    femu_slice_t uk = auth_uid_key(arena, urec.uid);
    femu_slice_t uek = auth_email_key(arena, urec.email);
    if (uk.ptr == NULL || uek.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson) ||
        !issue_user_jwt_and_refresh_ex(
            svc, eff_proj, &urec, el_sess_claims, femu_slice_from_cstr("password"), now, arena, &id_tok, &ref_tok)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        femu_btree_upsert(&staged, uek, urec.uid, NULL) != FEMU_STORE_OK ||
        femu_btree_remove(&staged, okey, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 384U);
    (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#EmailLinkSigninResponse\",\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, urec.uid);
    (void)femu_sbuf_puts(&rb, ",\"email\":");
    (void)femu_sbuf_put_json_str(&rb, urec.email);
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\",\"isNewUser\":");
    (void)femu_sbuf_puts(&rb, is_new ? "true}" : "false}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new && !auth_stage_user_event(svc, 0U, &urec, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new && !auth_signup_quota_commit(svc, now, arena)) {
      femu_btree_destroy(&staged);
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return auth_reply_quota_unavailable(arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    if (is_new) svc->next_token_version = urec.token_version + 1ULL;
    if (used_auto) svc->next_uid_seq = next_seq_after;
    if (is_new) auth_commit_user_event(svc);
    if (auth_new_account_kept_without_session(is_new, &el_refusal, &urec)) {
      return auth_reply_kept_new_account(&el_refusal, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3k. `accounts:sendVerificationCode` & `accounts:signInWithPhoneNumber` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("sendVerificationCode"))) {
    const femu_json_val_t *jph = femu_json_object_get(&jb, femu_slice_from_cstr("phoneNumber"));
    if (jph == NULL || jph->kind != FEMU_JSON_STRING) return auth_reply_invalid(arena, "MISSING_PHONE_NUMBER", AUTH_OUT);
    if (jph->u.str_val.len < 3U) {
      return auth_reply_invalid(arena, "INVALID_PHONE_NUMBER", out_status, out_reason, out_content_type, out_body);
    }
    /* The reference lists beforeSendSms but does not dispatch it for verification codes. */
    uint64_t seq = svc->next_oob_seq;
    femu_slice_t sinfo, vkey, vrec_sl, vcode;
    if (!auth_draw_phone_code(svc, jph->u.str_val, NULL, now, arena, &sinfo, &vkey, &vrec_sl, &vcode)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 192U);
    /* Production's response is the session alone; the emulator profile names its kind. */
    (void)femu_sbuf_puts(&rb, svc->profile.kind == FEMU_PROFILE_STRICT
                                  ? "{\"sessionInfo\":"
                                  : "{\"kind\":\"identitytoolkit#IdentitytoolkitRelyingpartySendVerificationCodeResponse\",\"sessionInfo\":");
    (void)femu_sbuf_put_json_str(&rb, sinfo);
    (void)femu_sbuf_put_byte(&rb, '}');
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_upsert(&staged, vkey, vrec_sl, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_oob_seq = seq + 1ULL;
    if (svc->auth_log_action_codes_active) {
      auth_log_notice(svc, "To verify the phone number %.*s, use the code %.*s.\n", (int)jph->u.str_val.len,
              (const char *)jph->u.str_val.ptr, (int)vcode.len, (const char *)vcode.ptr);
      fflush(stdout);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithPhoneNumber"))) {
    /* The verified number: by a proof of it under strict (`sign_in_with_temporary_proof`), else by a code. A proof
     * signs in to the number's owner whatever session the request names, and is not spent. */
    const femu_json_val_t *jproof =
        svc->profile.kind == FEMU_PROFILE_STRICT ? femu_json_object_get(&jb, femu_slice_from_cstr("temporaryProof")) : NULL;
    bool by_proof = jproof != NULL && jproof->kind == FEMU_JSON_STRING;
    femu_slice_t vkey, phone;
    const char *code_refusal = by_proof ? auth_check_temporary_proof(svc, &jb, jproof->u.str_val, now, arena, &vkey, &phone)
                                        : auth_check_sign_in_code(svc, &jb, now, arena, &vkey, &phone);
    if (code_refusal != NULL) {
      return code_refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, code_refusal, AUTH_OUT);
    }
    femu_slice_t pkey = auth_phone_key(arena, phone);
    if (pkey.ptr == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    const femu_json_val_t *jtok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    bool has_tok = (!by_proof && jtok != NULL && jtok->kind == FEMU_JSON_STRING && jtok->u.str_val.len > 0U);
    auth_user_rec_t urec;
    memset(&urec, 0, sizeof(urec));
    bool is_new = false, used_auto = false;
    bool resolved_by_phone_index = false; /* The phone number itself selected the (existing) user */
    uint64_t next_seq_after = svc->next_uid_seq;
    femu_slice_t old_phone = femu_slice_from_cstr("");

    if (has_tok) {
      femu_slice_t sess_uid;
      const char *terr = "INVALID_ID_TOKEN";
      if (!auth_verify_account_token(svc, eff_proj, jtok->u.str_val, now, arena, &sess_uid, &terr)) {
        return auth_reply_invalid(arena, terr, out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ex_puid;
      if (femu_btree_get(&svc->auth_store, pkey, &ex_puid) && !femu_slice_eq(ex_puid, sess_uid)) {
        if (svc->profile.kind == FEMU_PROFILE_STRICT) return auth_reply_temporary_proof(svc, vkey, phone, now, arena, AUTH_OUT);
        return auth_reply_invalid(arena, "PHONE_NUMBER_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
      const char *refusal = auth_phone_assignment_refusal(&svc->auth_store, arena, phone, pkey, sess_uid);
      if (refusal != NULL) {
        if (refusal[0] == '\0' || femu_btree_remove(&svc->auth_store, vkey, NULL) != FEMU_STORE_OK) return auth_reply_oom(arena, AUTH_OUT);
        return auth_reply_invalid(arena, refusal, AUTH_OUT);
      }
      bool found = false;
      if (!load_user_by_uid(&svc->auth_store, sess_uid, arena, &found, &urec, NULL) || !found) {
        return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
      }
      old_phone = urec.phone_number;
      urec.phone_number = phone;
    } else {
      femu_slice_t puid_ref;
      if (femu_btree_get(&svc->auth_store, pkey, &puid_ref)) {
        resolved_by_phone_index = true;
        bool found = false;
        if (!load_user_by_uid(&svc->auth_store, femu_svc_arena_dup(arena, puid_ref), arena, &found, &urec, NULL) || !found) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (urec.disabled) {
          return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
        }
        /* Enrolled second factors: the code is spent; the sign-in continues at `mfaSignIn`. */
        if (auth_second_factor_required(svc, &urec)) {
          femu_sbuf_t pb;
          femu_sbuf_init(&pb, arena, 64U);
          (void)femu_sbuf_puts(&pb, "{\"phoneNumber\":");
          (void)femu_sbuf_put_json_str(&pb, phone);
          (void)femu_sbuf_puts(&pb, ",\"isNewUser\":false");
          femu_slice_t prefix;
          if (!femu_sbuf_finish_arena(&pb, &prefix)) return auth_reply_oom(arena, AUTH_OUT);
          return auth_begin_second_factor(svc, &urec, femu_slice_from_cstr("phone"), prefix,
                                          by_proof ? femu_slice_from_cstr("") : vkey, now, arena, AUTH_OUT);
        }
      } else {
        if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &urec.uid, &next_seq_after)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        urec.phone_number = phone;
        urec.token_version = svc->next_token_version;
        is_new = true;
        used_auto = true;
      }
    }

    if (used_auto) {
      svc->next_uid_seq = next_seq_after;
      used_auto = false;
    }
    uint64_t ph_pre_tver = urec.token_version;
    const femu_json_val_t *ph_sess_claims = NULL;
    auth_blocking_delta_t ph_delta;
    memset(&ph_delta, 0, sizeof(ph_delta));
    if (is_new) {
      if (!auth_run_blocking_hook(svc,
                                  0U, /* beforeCreate */
                                  &urec,
                                  femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeCreate\",\"signInMethod\":\"phone\"}"),
                                  now,
                                  arena,
                                  NULL,
                                  NULL,
                                  NULL,
                                  out_status,
                                  out_reason,
                                  out_content_type,
                                  out_body)) {
        return true;
      }
    }
    auth_new_account_refusal_t ph_refusal;
    if (!auth_run_before_sign_in_with_ctx(svc, is_new, &urec,
          femu_slice_from_cstr("{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSignIn\",\"signInMethod\":\"phone\"}"),
          now, arena, &ph_sess_claims, &ph_delta, &ph_refusal, AUTH_OUT)) {
      return true;
    }
    if (!is_new && urec.disabled) {
      return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
    }
    /* Re-verify SMS verification code & phone/UID/account liveness after Blocking Auth hooks */
    {
      femu_slice_t vlive;
      if (!femu_btree_get(&svc->auth_store, vkey, &vlive)) {
        return auth_reply_invalid(arena, "INVALID_CODE", out_status, out_reason, out_content_type, out_body);
      }
      if (is_new) {
        femu_slice_t ex_chk;
        femu_slice_t uk_chk = auth_uid_key(arena, urec.uid);
        if ((uk_chk.ptr != NULL && femu_btree_get(&svc->auth_store, uk_chk, &ex_chk)) ||
            femu_btree_get(&svc->auth_store, pkey, &ex_chk)) {
          return auth_reply_invalid(arena, "PHONE_NUMBER_EXISTS", out_status, out_reason, out_content_type, out_body);
        }
        urec.token_version = svc->next_token_version;
      } else {
        if (has_tok) {
          femu_slice_t sess_uid2;
          const char *terr2 = "INVALID_ID_TOKEN";
          if (!auth_verify_account_token(svc, eff_proj, jtok->u.str_val, now, arena, &sess_uid2, &terr2) ||
              !femu_slice_eq(sess_uid2, urec.uid)) {
            return auth_reply_invalid(arena, terr2, out_status, out_reason, out_content_type, out_body);
          }
        }
        bool still_found = false;
        auth_user_rec_t live_u;
        if (!load_user_by_uid(&svc->auth_store, urec.uid, arena, &still_found, &live_u, NULL)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!still_found) {
          return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
        }
        if (live_u.disabled) {
          return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
        }
        if (live_u.token_version != ph_pre_tver) {
          return auth_reply_invalid(arena, "TOKEN_EXPIRED", out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t pk_owner;
        bool pk_live = femu_btree_get(&svc->auth_store, pkey, &pk_owner);
        if (pk_live && !femu_slice_eq(pk_owner, live_u.uid)) {
          return auth_reply_invalid(arena, "PHONE_NUMBER_EXISTS", out_status, out_reason, out_content_type, out_body);
        }
        if (has_tok) {
          const char *refusal = auth_phone_assignment_refusal(&svc->auth_store, arena, phone, pkey, live_u.uid);
          if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
        }
        /* Same rule as federated sign-in: a number removed while the hook ran must not be set back. */
        if (resolved_by_phone_index && (!pk_live || !femu_slice_eq(live_u.phone_number, phone))) {
          return auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : identity changed while the hook was running", out_status, out_reason, out_content_type, out_body);
        }
        old_phone = live_u.phone_number;
        live_u.phone_number = phone;
        auth_apply_blocking_delta(&live_u, &ph_delta);
        if (live_u.disabled) {
          return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
        }
        urec = live_u;
      }
    }

    if (is_new) auth_mark_created(&urec, now);
    auth_mark_signed_in(&urec, now);
    femu_slice_t ujson, id_tok, ref_tok;
    femu_slice_t uk = auth_uid_key(arena, urec.uid);
    if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &ujson) ||
        !issue_user_jwt_and_refresh_ex(
            svc, eff_proj, &urec, ph_sess_claims, femu_slice_from_cstr("phone"), now, arena, &id_tok, &ref_tok)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (old_phone.len > 0U && !femu_slice_eq(old_phone, phone)) {
      if (!auth_phone_remove_owner(&staged, arena, old_phone, urec.uid)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
        !auth_phone_add_owner(&staged, arena, phone, urec.uid) ||
        (!by_proof && femu_btree_remove(&staged, vkey, NULL) != FEMU_STORE_OK)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 384U);
    (void)femu_sbuf_puts(&rb, "{\"localId\":");
    (void)femu_sbuf_put_json_str(&rb, urec.uid);
    (void)femu_sbuf_puts(&rb, ",\"phoneNumber\":");
    (void)femu_sbuf_put_json_str(&rb, phone);
    (void)femu_sbuf_puts(&rb, ",\"idToken\":");
    (void)femu_sbuf_put_json_str(&rb, id_tok);
    (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
    (void)femu_sbuf_put_json_str(&rb, ref_tok);
    (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\",\"isNewUser\":");
    (void)femu_sbuf_puts(&rb, is_new ? "true}" : "false}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new && !auth_stage_user_event(svc, 0U, &urec, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (is_new && !auth_signup_quota_commit(svc, now, arena)) {
      femu_btree_destroy(&staged);
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return auth_reply_quota_unavailable(arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    if (is_new) svc->next_token_version = urec.token_version + 1ULL;
    if (used_auto) svc->next_uid_seq = next_seq_after;
    if (is_new) auth_commit_user_event(svc);
    if (auth_new_account_kept_without_session(is_new, &ph_refusal, &urec)) {
      return auth_reply_kept_new_account(&ph_refusal, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3l. `accounts:update` (incl. `oobCode` `VERIFY_EMAIL` / `VERIFY_AND_CHANGE_EMAIL`, `deleteAttribute`, `deleteProvider`) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("update"))) {
    const femu_json_val_t *joob = femu_json_object_get(&jb, femu_slice_from_cstr("oobCode"));
    if (joob != NULL && joob->kind == FEMU_JSON_STRING && joob->u.str_val.len > 0U) {
      femu_slice_t okey = auth_oob_key(arena, joob->u.str_val);
      femu_slice_t oref;
      uint8_t o_state = 0U, o_kind = 0U;
      femu_json_val_t jo;
      if (okey.ptr != NULL && femu_btree_get(&svc->auth_store, okey, &oref)) {
        femu_slice_t ocopy = femu_svc_arena_dup(arena, oref);
        if (femu_json_parse(ocopy, arena, &jo) == FEMU_JSON_OK && jo.kind == FEMU_JSON_OBJECT) {
          const femu_json_val_t *js = femu_json_object_get(&jo, femu_slice_from_cstr("state"));
          const femu_json_val_t *jk = femu_json_object_get(&jo, femu_slice_from_cstr("kindId"));
          if (js != NULL && js->kind == FEMU_JSON_INT64) o_state = (uint8_t)js->u.int64_val;
          if (jk != NULL && jk->kind == FEMU_JSON_INT64) o_kind = (uint8_t)jk->u.int64_val;
        }
      }
      if (o_state != 1U || (o_kind != 3U && o_kind != 4U)) {
        return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *juid = femu_json_object_get(&jo, femu_slice_from_cstr("uid"));
      const femu_json_val_t *jem_oob = femu_json_object_get(&jo, femu_slice_from_cstr("email"));
      const femu_json_val_t *jnem = femu_json_object_get(&jo, femu_slice_from_cstr("newEmail"));
      const femu_json_val_t *jhtv = femu_json_object_get(&jo, femu_slice_from_cstr("hasUidTver"));
      const femu_json_val_t *jtv = femu_json_object_get(&jo, femu_slice_from_cstr("uidTver"));
      const femu_json_val_t *jhoe = femu_json_object_get(&jo, femu_slice_from_cstr("hasOrigEmail"));
      const femu_json_val_t *joe = femu_json_object_get(&jo, femu_slice_from_cstr("origEmail"));
      femu_slice_t uid = (juid != NULL && juid->kind == FEMU_JSON_STRING) ? juid->u.str_val : femu_slice_from_cstr("");
      bool has_uid_tver = (jhtv != NULL && jhtv->kind == FEMU_JSON_BOOL && jhtv->u.bool_val &&
                           // tmt:ignore[comparison-boundary,integer-threshold] stored codes carry the account's token version, which starts at 1
                           jtv != NULL && jtv->kind == FEMU_JSON_INT64 && jtv->u.int64_val >= 0LL);
      uint64_t uid_tver = has_uid_tver ? (uint64_t)jtv->u.int64_val : 0ULL;
      bool has_orig_email = (jhoe != NULL && jhoe->kind == FEMU_JSON_BOOL && jhoe->u.bool_val &&
                             joe != NULL && joe->kind == FEMU_JSON_STRING);
      femu_slice_t orig_email = has_orig_email ? joe->u.str_val : femu_slice_from_cstr("");
      bool found = false;
      auth_user_rec_t urec;
      if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!found) {
        return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
      }
      bool stale_email =
          (o_kind == 3U && (jem_oob == NULL || jem_oob->kind != FEMU_JSON_STRING || jem_oob->u.str_val.len == 0U ||
                            !ascii_case_eq(urec.email, jem_oob->u.str_val))) ||
          (o_kind == 4U && has_orig_email && !ascii_case_eq(urec.email, orig_email));
      if ((has_uid_tver && urec.token_version != uid_tver) || stale_email) {
        femu_cow_btree_t staged_rm;
        femu_btree_fork_view(&svc->auth_store, &staged_rm);
        if (femu_btree_remove(&staged_rm, okey, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(&staged_rm);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_btree_adopt_fork(&svc->auth_store, &staged_rm);
        return auth_reply_invalid(arena, "INVALID_OOB_CODE", out_status, out_reason, out_content_type, out_body);
      }
      if (urec.disabled) {
        return auth_reply_invalid(arena, "USER_DISABLED", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t old_email = urec.email;
      if (o_kind == 4U && jnem != NULL && jnem->kind == FEMU_JSON_STRING && jnem->u.str_val.len > 0U) {
        femu_slice_t nek = auth_email_key(arena, jnem->u.str_val);
        if (nek.ptr == NULL) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (auth_email_taken(&svc->auth_store, arena, jnem->u.str_val, uid)) {
          return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
        }
        urec.email = auth_stored_email(nek);
      }
      urec.email_verified = true;
      femu_slice_t ujson;
      femu_slice_t uk = auth_uid_key(arena, uid);
      femu_slice_t uek = urec.email.len > 0U ? auth_email_key(arena, urec.email) : femu_slice_from_cstr("");
      if (uk.ptr == NULL || (urec.email.len > 0U && uek.ptr == NULL) || !serialize_stored_user(&urec, arena, &ujson)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_cow_btree_t staged;
      femu_btree_fork_view(&svc->auth_store, &staged);
      if (old_email.len > 0U && !femu_auth_email_equal(old_email, urec.email)) {
        femu_slice_t oek = auth_email_key(arena, old_email);
        if (oek.ptr == NULL || femu_btree_remove(&staged, oek, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(&staged);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      if ((urec.email.len > 0U && femu_btree_upsert(&staged, uek, uid, NULL) != FEMU_STORE_OK) ||
          femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK ||
          femu_btree_remove(&staged, okey, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t rb;
      femu_sbuf_init(&rb, arena, 256U);
      (void)femu_sbuf_puts(&rb, "{\"kind\":\"identitytoolkit#SetAccountInfoResponse\",\"localId\":");
      (void)femu_sbuf_put_json_str(&rb, uid);
      (void)femu_sbuf_puts(&rb, ",\"email\":");
      (void)femu_sbuf_put_json_str(&rb, urec.email);
      (void)femu_sbuf_puts(&rb, ",\"emailVerified\":true");
      if (svc->profile.kind == FEMU_PROFILE_STRICT) {
        /* Production's answer names the profile, the providers and the redacted hash (`account_update_answer`
         * 14462-14487). */
        auth_put_optional_str(&rb, ",\"displayName\":", urec.display_name);
        auth_put_optional_str(&rb, ",\"photoUrl\":", urec.photo_url);
        auth_put_provider_user_info(&rb, &urec);
        (void)femu_sbuf_puts(&rb, auth_has_password(&urec) ? ",\"passwordHash\":\"" FEMU_AUTH_REDACTED_PASSWORD_HASH "\"" : "");
      }
      (void)femu_sbuf_put_byte(&rb, '}');
      if (!femu_sbuf_finish_arena(&rb, out_body)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_btree_adopt_fork(&svc->auth_store, &staged);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    bool has_admin_only =
        (femu_json_object_get(&jb, femu_slice_from_cstr("customAttributes")) != NULL ||
         femu_json_object_get(&jb, femu_slice_from_cstr("emailVerified")) != NULL ||
         femu_json_object_get(&jb, femu_slice_from_cstr("mfa")) != NULL ||
         femu_json_object_get(&jb, femu_slice_from_cstr("linkProviderUserInfo")) != NULL ||
         femu_json_object_get(&jb, femu_slice_from_cstr("disableUser")) != NULL);
    bool strict_update = svc->profile.kind == FEMU_PROFILE_STRICT;
    if (has_admin_only && !admin_bypass && !strict_update) {
      return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED", out_status, out_reason, out_content_type, out_body);
    }
    /* `linkProviderUserInfo` (`parse_identity`), read before the account is looked at. */
    auth_idp_info_t link = {0};
    bool has_link = false;
    const femu_json_val_t *jlink = femu_json_object_get(&jb, femu_slice_from_cstr("linkProviderUserInfo"));
    if (admin_bypass && jlink != NULL && jlink->kind != FEMU_JSON_NULL) {
      const char *link_refusal = auth_parse_identity(jlink, arena, &link);
      if (link_refusal != NULL && link_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (link_refusal != NULL) return auth_reply_invalid(arena, link_refusal, AUTH_OUT);
      has_link = true;
    }
    /* Official emulator privileged update requires non-empty `localId` before anything else, and when a non-empty
     * `idToken` is also present, the token selects the user and skips the early policy check (`update`, 11703-11752).
     * Under strict, any string `localId` (including empty) takes the `localId` branch and runs early policy validation. */
    const femu_json_val_t *jearly_lid = femu_json_object_get(&jb, femu_slice_from_cstr("localId"));
    const femu_json_val_t *jearly_tok = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
    const femu_json_val_t *jearly_pw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
    bool official_privileged = admin_bypass && !strict_update;
    if (official_privileged &&
        (jearly_lid == NULL || jearly_lid->kind != FEMU_JSON_STRING || jearly_lid->u.str_val.len == 0U)) {
      return auth_reply_invalid(arena, "MISSING_LOCAL_ID", AUTH_OUT);
    }
    bool token_names_the_user =
        official_privileged && jearly_tok != NULL && jearly_tok->kind == FEMU_JSON_STRING && jearly_tok->u.str_val.len > 0U;
    bool use_local_id = admin_bypass && !token_names_the_user && jearly_lid != NULL && jearly_lid->kind == FEMU_JSON_STRING;
    if (use_local_id && jearly_pw != NULL && jearly_pw->kind == FEMU_JSON_STRING &&
        auth_registration_password_refusal(jearly_pw->u.str_val) == NULL) {
      const char *early_refusal = auth_policy_refusal(svc, jearly_pw->u.str_val, false, arena);
      if (early_refusal != NULL && early_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (early_refusal != NULL) return auth_reply_invalid(arena, early_refusal, AUTH_OUT);
    }

    femu_slice_t uid = femu_slice_from_cstr("");
    const char *auth_err = "INVALID_ID_TOKEN";
    if (use_local_id) {
      uid = jearly_lid->u.str_val;
    } else if (!resolve_account_uid(svc, eff_proj, &jb, admin_bypass, now, arena, &uid, &auth_err)) {
      return auth_reply_invalid(arena, auth_err, out_status, out_reason, out_content_type, out_body);
    }
    if (strict_update && !admin_bypass) {
      /* The session is verified; now its administrative fields are judged (`update`, 11783-11804; recording
       * privilege/valid-token-admin-fields). `emailVerified` is dropped (`parse_client_update`). */
      const femu_json_val_t *jclient_ca = femu_json_object_get(&jb, femu_slice_from_cstr("customAttributes"));
      const femu_json_val_t *jclient_dis = femu_json_object_get(&jb, femu_slice_from_cstr("disableUser"));
      if (jclient_ca != NULL && jclient_ca->kind != FEMU_JSON_NULL) {
        return auth_reply_invalid(arena, "INSUFFICIENT_PERMISSION", AUTH_OUT);
      }
      if (jlink != NULL) {
        return auth_reply_invalid(arena, "UNEXPECTED_PARAMETER : link_provider_user_info is not allowed with ID token.", AUTH_OUT);
      }
      if (femu_json_object_get(&jb, femu_slice_from_cstr("mfa")) != NULL ||
          (jclient_dis != NULL && jclient_dis->kind != FEMU_JSON_NULL)) {
        return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED", AUTH_OUT);
      }
    }
    bool found = false;
    auth_user_rec_t urec;
    if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!found) {
      return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t attributes;
    if (!auth_opt_str(&jb, "customAttributes", &attributes)) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : customAttributes must be a string", AUTH_OUT);
    }
    const char *claims_refusal = auth_account_claims(attributes, arena, false, &urec);
    if (claims_refusal != NULL && claims_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
    if (claims_refusal != NULL) return auth_reply_invalid(arena, claims_refusal, AUTH_OUT);

    femu_slice_t old_email = urec.email;
    femu_slice_t old_phone = urec.phone_number;
    auth_idp_info_t old_provs[FEMU_AUTH_MAX_PROVIDERS];
    size_t old_prov_cnt = urec.provider_count;
    // tmt:ignore[comparison-boundary] copying zero identities does nothing
    if (old_prov_cnt > 0U) memcpy(old_provs, urec.providers, old_prov_cnt * sizeof(auth_idp_info_t));

    /* `phoneNumber` (reference `parse_update`): a string, normalized to E.164 before anything is checked against
     * the store; null keeps the number. Whether another account holds it is judged after `deleteProvider`,
     * which clears it. */
    femu_slice_t raw_phone;
    if (!auth_opt_str(&jb, "phoneNumber", &raw_phone)) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : phoneNumber must be a string", out_status, out_reason,
                                out_content_type, out_body);
    }
    if (raw_phone.ptr != NULL) {
      bool phone_oom = false;
      femu_slice_t phone;
      if (!auth_normalize_phone(raw_phone, arena, &phone, &phone_oom)) {
        if (phone_oom) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        return auth_reply_invalid(arena, "INVALID_PHONE_NUMBER", out_status, out_reason, out_content_type, out_body);
      }
      urec.phone_number = phone;
    }

    /* Java string length, so UTF-16 units (`parse_update`: 257 is refused). */
    const femu_json_val_t *jlong_dn = femu_json_object_get(&jb, femu_slice_from_cstr("displayName"));
    if (strict_update && jlong_dn != NULL && jlong_dn->kind == FEMU_JSON_STRING &&
        auth_utf16_units(jlong_dn->u.str_val) > FEMU_AUTH_MAX_DISPLAY_NAME_UTF16_UNITS) {
      return auth_reply_invalid(arena, "INVALID_PROFILE_ATTRIBUTE : Display name too long.", AUTH_OUT);
    }

    /* `deleteAttribute` is read whole before anything is applied (`parse_update`), on both routes. */
    const femu_json_val_t *jda = femu_json_object_get(&jb, femu_slice_from_cstr("deleteAttribute"));
    unsigned delete_mask = 0U;
    size_t delete_bad_index = 0U;
    const char *delete_refusal = auth_delete_attributes(jda, &delete_mask, &delete_bad_index);
    if (delete_refusal != NULL && delete_refusal[0] == '\0') {
      return auth_reply_delete_attribute_value(arena, delete_bad_index, jda->u.array_val.items[delete_bad_index].u.str_val,
                                               AUTH_OUT);
    }
    if (delete_refusal != NULL) return auth_reply_invalid(arena, delete_refusal, AUTH_OUT);

    bool email_changed = false;
    const femu_json_val_t *jnew_em = femu_json_object_get(&jb, femu_slice_from_cstr("email"));
    /* Improved email privacy takes the address change, and its removal, away from the session itself: the new
     * address has to be proved through an out-of-band code. The administrator's update stays (`update`,
     * `self_service`). */
    if ((jnew_em != NULL || (delete_mask & AUTH_DELETE_EMAIL) != 0U) && !admin_bypass &&
        auth_load_project_config(svc).improved_email_privacy) {
      if (jnew_em == NULL) {
        return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED : Please verify the new email before changing email.",
                                  AUTH_OUT);
      }
      bool has_at = jnew_em->kind == FEMU_JSON_STRING && jnew_em->u.str_val.len > 0U &&
                    memchr(jnew_em->u.str_val.ptr, '@', jnew_em->u.str_val.len) != NULL;
      return auth_reply_invalid(arena,
                                has_at ? "OPERATION_NOT_ALLOWED : Please verify the new email before changing email."
                                       : "INVALID_EMAIL",
                                out_status, out_reason, out_content_type, out_body);
    }
    if (jnew_em != NULL) {
      /* Reference `validate_email_update`: the same storability a sign-up requires, for an administrator too. */
      if (jnew_em->kind != FEMU_JSON_STRING || jnew_em->u.str_val.len == 0U ||
          !auth_email_storable(jnew_em->u.str_val)) {
        return auth_reply_invalid(arena, "INVALID_EMAIL", out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t nek = auth_email_key(arena, jnew_em->u.str_val);
      if (nek.ptr == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (auth_email_taken(&svc->auth_store, arena, jnew_em->u.str_val, uid)) {
        return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
      }
      if (!femu_slice_eq(old_email, auth_stored_email(nek))) {
        /* Production keeps `emailVerified` through an administrator's change; a session's own starts
         * unverified (`update`, 11961-11967). */
        if (!(strict_update && admin_bypass)) urec.email_verified = false;
        email_changed = true;
      }
      urec.email = auth_stored_email(nek);
    }

    /* The administrator's `mfa` (`set_phone_factors`): its `enrollments` replace every factor, and without them
     * it clears them; judged against the account as stored, before this request disables it. */
    size_t mfa_factor_count = 0U;
    const femu_json_val_t *jmfa = femu_json_object_get(&jb, femu_slice_from_cstr("mfa"));
    if (jmfa != NULL && jmfa->kind != FEMU_JSON_NULL) {
      const femu_json_val_t *jenr =
          jmfa->kind == FEMU_JSON_OBJECT ? femu_json_object_get(jmfa, femu_slice_from_cstr("enrollments")) : NULL;
      const char *mfa_refusal =
          auth_admin_phone_factors(svc, jenr, urec.disabled, auth_totp_factor_count(&urec), now, arena, &urec.mfa_factors_json,
                                   &mfa_factor_count);
      if (mfa_refusal != NULL && mfa_refusal[0] == '\0') {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (mfa_refusal != NULL) {
        return auth_reply_invalid(arena, mfa_refusal, out_status, out_reason, out_content_type, out_body);
      }
    }
    const femu_json_val_t *jdn = femu_json_object_get(&jb, femu_slice_from_cstr("displayName"));
    /* Strict keeps a member set to the empty string apart from one never set (`Change::Set`). */
    if (jdn != NULL && jdn->kind == FEMU_JSON_STRING) {
      urec.display_name = jdn->u.str_val;
      urec.display_name_empty = strict_update && jdn->u.str_val.len == 0U;
    }
    const femu_json_val_t *jpu = femu_json_object_get(&jb, femu_slice_from_cstr("photoUrl"));
    if (jpu != NULL && jpu->kind == FEMU_JSON_STRING) {
      urec.photo_url = jpu->u.str_val;
      urec.photo_url_empty = strict_update && jpu->u.str_val.len == 0U;
    }
    const femu_json_val_t *jev = femu_json_object_get(&jb, femu_slice_from_cstr("emailVerified"));
    if (strict_update && !admin_bypass) jev = NULL;
    bool verified_before_request = urec.email_verified;
    if (jev != NULL && jev->kind == FEMU_JSON_BOOL) urec.email_verified = jev->u.bool_val;
    const femu_json_val_t *jdis = femu_json_object_get(&jb, femu_slice_from_cstr("disableUser"));
    if (jdis != NULL && jdis->kind == FEMU_JSON_BOOL) urec.disabled = jdis->u.bool_val;
    bool disabling = jdis != NULL && jdis->kind == FEMU_JSON_BOOL && jdis->u.bool_val;

    /* `validSince` (`parse_valid_since`): a string of decimal digits or a non-negative whole number of seconds. */
    bool has_revoke_at = false;
    int64_t revoke_at = 0;
    const femu_json_val_t *jvs = femu_json_object_get(&jb, femu_slice_from_cstr("validSince"));
    if (jvs != NULL) {
      bool digits = jvs->kind == FEMU_JSON_STRING && jvs->u.str_val.len > 0U;
      for (size_t i = 0U; digits && i < jvs->u.str_val.len; i++) {
        digits = jvs->u.str_val.ptr[i] >= '0' && jvs->u.str_val.ptr[i] <= '9';
      }
      if (digits) {
        for (size_t i = 0U; i < jvs->u.str_val.len; i++) {
          int64_t d = (int64_t)(jvs->u.str_val.ptr[i] - '0');
          if (revoke_at > (INT64_MAX - d) / 10) {
            return auth_reply_invalid(arena, "INVALID_ARGUMENT : validSince is out of range", out_status, out_reason,
                                      out_content_type, out_body);
          }
          revoke_at = revoke_at * 10 + d;
        }
      } else if (jvs->kind == FEMU_JSON_INT64 && jvs->u.int64_val >= 0) {
        revoke_at = jvs->u.int64_val;
      } else {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : validSince must be a non-negative whole second", out_status,
                                  out_reason, out_content_type, out_body);
      }
      has_revoke_at = true;
    }

    char new_pw_hex[65] = {0};
    const femu_json_val_t *jnew_pw = femu_json_object_get(&jb, femu_slice_from_cstr("password"));
    bool password_changed = (jnew_pw != NULL && jnew_pw->kind == FEMU_JSON_STRING);
    if (password_changed) {
      /* Reference `validate_password_for`: an account's own change meets the registration rule; an administrator
       * may set a short password (`validate_admin_password`) but not an empty, over-long or control-bearing one. */
      const char *pw_refusal = auth_registration_password_refusal(jnew_pw->u.str_val);
      if (pw_refusal != NULL && admin_bypass && jnew_pw->u.str_val.len > 0U) {
        bool only_short = true;
        size_t units = 0U;
        for (size_t pi = 0U; pi < jnew_pw->u.str_val.len; pi++) {
          uint8_t b = jnew_pw->u.str_val.ptr[pi];
          // tmt:ignore[comparison-boundary,integer-threshold] only passwords the registration rule finds under six units reach here; counting 0xF0 as one keeps them under six
          if ((b & 0xC0U) != 0x80U) units += (b >= 0xF0U) ? 2U : 1U;
          if (b < 0x20U || b == 0x7FU ||
              (b == 0xC2U && pi + 1U < jnew_pw->u.str_val.len && jnew_pw->u.str_val.ptr[pi + 1U] <= 0x9FU)) {
            only_short = false;
          }
        }
        // tmt:ignore[comparison-boundary,integer-threshold] a six-unit password without control characters passes the registration rule and never reaches here
        if (only_short && units < 6U) pw_refusal = NULL;
      }
      if (pw_refusal == NULL) pw_refusal = auth_policy_refusal(svc, jnew_pw->u.str_val, false, arena);
      if (pw_refusal != NULL && pw_refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
      if (pw_refusal != NULL) {
        return auth_reply_invalid(arena, pw_refusal, out_status, out_reason, out_content_type, out_body);
      }
      auth_hash_password_hex(svc, jnew_pw->u.str_val, new_pw_hex);
      urec.password_hash = femu_slice_from_bytes((const uint8_t *)new_pw_hex, 64U);
      auth_mark_password_set(&urec, now);
    }

    /* The deletions (`update`): the address after a new one was set, so both go (`clear_email`), with its
     * verification, which the administrator's removal keeps when it was true and the request's `emailVerified`
     * still sets; the password before a new one is set, so a new one stays (`clear_password`). */
    if ((delete_mask & AUTH_DELETE_DISPLAY_NAME) != 0U) {
      urec.display_name = femu_slice_from_cstr("");
      urec.display_name_empty = false;
    }
    if ((delete_mask & AUTH_DELETE_PHOTO_URL) != 0U) {
      urec.photo_url = femu_slice_from_cstr("");
      urec.photo_url_empty = false;
    }
    if ((delete_mask & AUTH_DELETE_EMAIL) != 0U) {
      urec.email = femu_slice_from_cstr("");
      urec.email_verified = admin_bypass && verified_before_request;
      if (jev != NULL && jev->kind == FEMU_JSON_BOOL) urec.email_verified = jev->u.bool_val;
    }
    if ((delete_mask & AUTH_DELETE_PASSWORD) != 0U && !password_changed) urec.password_hash = femu_slice_from_cstr("");

    /* The identity replaces the account's identity at its provider and is listed last (`link_federated`); the
     * unlinks follow (`update`: link, then unlink). */
    if (has_link) {
      size_t kept = 0U;
      for (size_t k = 0U; k < urec.provider_count; k++) {
        if (!femu_slice_eq(urec.providers[k].provider_id, link.provider_id)) urec.providers[kept++] = urec.providers[k];
      }
      if (kept >= FEMU_AUTH_MAX_PROVIDERS) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : too many linked identities", AUTH_OUT);
      }
      urec.providers[kept++] = link;
      urec.provider_count = kept;
    }
    const femu_json_val_t *jdp = femu_json_object_get(&jb, femu_slice_from_cstr("deleteProvider"));
    if (jdp != NULL && jdp->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < jdp->u.array_val.count; i++) {
        if (jdp->u.array_val.items[i].kind != FEMU_JSON_STRING) continue;
        femu_slice_t dp = jdp->u.array_val.items[i].u.str_val;
        if (femu_slice_eq(dp, femu_slice_from_cstr("password"))) {
          urec.password_hash = femu_slice_from_cstr("");
        } else if (femu_slice_eq(dp, femu_slice_from_cstr("phone"))) {
          urec.phone_number = femu_slice_from_cstr("");
        } else {
          size_t w = 0U;
          for (size_t k = 0U; k < urec.provider_count; k++) {
            if (!femu_slice_eq(urec.providers[k].provider_id, dp)) urec.providers[w++] = urec.providers[k];
          }
          urec.provider_count = w;
        }
      }
    }
    if (raw_phone.ptr != NULL && urec.phone_number.len > 0U) {
      const char *refusal = auth_phone_assignment_refusal(&svc->auth_store, arena, urec.phone_number,
                                                          auth_phone_key(arena, urec.phone_number), uid);
      if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
    }
    /* An identity another account holds is refused, whether or not this request also unlinks it (`update`,
     * 11896-11903). */
    if (has_link) {
      femu_slice_t link_owner;
      femu_slice_t lk = auth_idp_key(arena, link.provider_id, link.raw_id);
      if (lk.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
      if (femu_btree_get(&svc->auth_store, lk, &link_owner) && !femu_slice_eq(link_owner, uid)) {
        return auth_reply_invalid(arena, "FEDERATED_USER_ID_ALREADY_LINKED", AUTH_OUT);
      }
    }

    if (femu_auth_attributes_input(attributes.len, FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES) == 2U) {
      return auth_reply_invalid(arena, "CLAIMS_TOO_LARGE", AUTH_OUT);
    }

    /* A new password or address ends the sessions issued before it (`update`: `implicit_revocation`), and
     * the address change moves `validSince` to its second. Only then does the answer carry tokens, and only
     * for the session's own enabled account: an administrator's update answers none. */
    bool implicit_revocation = password_changed || email_changed;
    bool credentials_changed = implicit_revocation || has_revoke_at;
    /* The session epoch is what a password sign-in in flight compares after its blocking function ran, and
     * an administrator's address change made meanwhile must not refuse that sign-in. So that one change
     * moves `validSince` without ending sessions; the reference ends them as well. */
    bool ends_sessions = password_changed || (email_changed && !admin_bypass);
    uint64_t assigned_tv = svc->next_token_version;
    if (ends_sessions) urec.token_version = assigned_tv;
    /* `update`: a credential change, or disabling in the emulator profile, revokes the earlier seconds
     * (`revoke_tokens`); an address change sets the emulator's `validSince` to its second
     * (`assign_emulator_valid_since`); the administrator's `validSince` is taken as given, earlier or later
     * (`set_valid_since`), and the number 0 leaves the account without the emulator's (`clear_emulator_valid_since`).
     * A client's `validSince` revokes nothing but still answers tokens. */
    if (implicit_revocation || (disabling && svc->profile.kind != FEMU_PROFILE_STRICT)) {
      auth_advance_valid_since(&urec, now);
    }
    if (svc->profile.kind == FEMU_PROFILE_STRICT && (implicit_revocation || (has_revoke_at && admin_bypass))) {
      urec.tokens_revoked = true;
    }
    if (email_changed) auth_assign_emulator_valid_since(&urec, now);
    if (has_revoke_at && admin_bypass) {
      urec.has_valid_since = true;
      urec.valid_since_sec = revoke_at;
      bool number_zero = jvs->kind == FEMU_JSON_INT64 && jvs->u.int64_val == 0;
      urec.has_emulator_valid_since = !number_zero;
      urec.emulator_valid_since_sec = revoke_at;
    }
    bool answers_tokens = credentials_changed && !admin_bypass && !urec.disabled;
    femu_slice_t session_provider = femu_slice_from_cstr("password");
    if (answers_tokens && !password_changed) {
      const femu_json_val_t *jsess = femu_json_object_get(&jb, femu_slice_from_cstr("idToken"));
      if (jsess != NULL && jsess->kind == FEMU_JSON_STRING) {
        session_provider = femu_svc_arena_dup(arena, auth_id_token_sign_in_provider(svc, jsess->u.str_val, arena));
      }
    }
    /* A tenant's credential change without `returnSecureToken` answers a legacy token naming the tenant, and no
     * session (`update` 12074-12091; recording atb/tenant/settings#password-off-update-password). */
    const femu_json_val_t *jsecure = femu_json_object_get(&jb, femu_slice_from_cstr("returnSecureToken"));
    bool secure_asked = jsecure != NULL && jsecure->kind == FEMU_JSON_BOOL && jsecure->u.bool_val;
    bool answers_legacy = answers_tokens && strict_update && auth_tenant_current().len > 0U && !secure_asked;
    if (answers_tokens && !answers_legacy) auth_mark_token_issued(&urec, now);
    femu_slice_t nujson;
    femu_slice_t id_tok = femu_slice_from_cstr("");
    femu_slice_t ref_tok = femu_slice_from_cstr("");
    femu_slice_t uk = auth_uid_key(arena, uid);
    if (uk.ptr == NULL || !serialize_stored_user(&urec, arena, &nujson) ||
        (answers_legacy && !auth_issue_legacy_token(svc, eff_proj, &urec, session_provider, NULL, now, arena, &id_tok)) ||
        (answers_tokens && !answers_legacy &&
         !issue_user_jwt_and_refresh(svc, eff_proj, &urec, session_provider, now, arena, &id_tok, &ref_tok))) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (old_email.len > 0U && (urec.email.len == 0U || !femu_auth_email_equal(old_email, urec.email))) {
      femu_slice_t oek = auth_email_key(arena, old_email);
      if (oek.ptr == NULL || femu_btree_remove(&staged, oek, NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    if (old_phone.len > 0U && !femu_slice_eq(old_phone, urec.phone_number)) {
      if (!auth_phone_remove_owner(&staged, arena, old_phone, urec.uid)) {
        femu_btree_destroy(&staged);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    for (size_t i = 0U; i < old_prov_cnt; i++) {
      bool still_there = false;
      for (size_t k = 0U; k < urec.provider_count; k++) {
        if (femu_slice_eq(old_provs[i].provider_id, urec.providers[k].provider_id) &&
            femu_slice_eq(old_provs[i].raw_id, urec.providers[k].raw_id)) {
          still_there = true;
          break;
        }
      }
      if (!still_there) {
        femu_slice_t oik = auth_idp_key(arena, old_provs[i].provider_id, old_provs[i].raw_id);
        if (!auth_remove_owner(&staged, arena, auth_provider_index(oik), urec.uid)) {
          femu_btree_destroy(&staged);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
    }
    /* The identity this request linked, when it is still there after the unlinks. */
    for (size_t k = 0U; has_link && k < urec.provider_count; k++) {
      if (!femu_slice_eq(urec.providers[k].provider_id, link.provider_id) || !femu_slice_eq(urec.providers[k].raw_id, link.raw_id)) continue;
      femu_slice_t nik = auth_idp_key(arena, link.provider_id, link.raw_id);
      if (!auth_add_owner(&staged, arena, auth_provider_index(nik), uid)) {
        femu_btree_destroy(&staged);
        return auth_reply_oom(arena, AUTH_OUT);
      }
    }
    femu_slice_t uek = urec.email.len > 0U ? auth_email_key(arena, urec.email) : femu_slice_from_cstr("");
    if ((urec.email.len > 0U && (uek.ptr == NULL || femu_btree_upsert(&staged, uek, uid, NULL) != FEMU_STORE_OK)) ||
        (urec.phone_number.len > 0U && !auth_phone_add_owner(&staged, arena, urec.phone_number, uid)) ||
        femu_btree_upsert(&staged, uk, nujson, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    femu_sbuf_t rb;
    femu_sbuf_init(&rb, arena, 384U);
    /* An administrator's answer carries no `newEmail`. */
    auth_put_update_answer(&rb, &urec,
                           (email_changed && !admin_bypass) ? urec.email : femu_slice_from_cstr(""));
    if (answers_tokens) {
      (void)femu_sbuf_puts(&rb, ",\"idToken\":");
      (void)femu_sbuf_put_json_str(&rb, id_tok);
      /* The refresh token and its lifetime only when the request asks with `returnSecureToken`. */
      if (secure_asked) {
        (void)femu_sbuf_puts(&rb, ",\"refreshToken\":");
        (void)femu_sbuf_put_json_str(&rb, ref_tok);
        (void)femu_sbuf_puts(&rb, ",\"expiresIn\":\"3600\"");
      }
    }
    (void)femu_sbuf_puts(&rb, "}");
    if (!femu_sbuf_finish_arena(&rb, out_body)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    if (ends_sessions) svc->next_token_version = assigned_tv + 1ULL;
    svc->next_oob_seq += mfa_factor_count;
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 3m. `accounts:delete` (Cleans `uid/`, `email/`, `phone/`, & all `idp/` indices atomically!) */
  if (femu_slice_eq(cm, femu_slice_from_cstr("delete"))) {
    femu_slice_t uid = femu_slice_from_cstr("");
    const char *auth_err = "INVALID_ID_TOKEN";
    if (!resolve_account_uid(svc, eff_proj, &jb, admin_bypass, now, arena, &uid, &auth_err)) {
      return auth_reply_invalid(arena, auth_err, out_status, out_reason, out_content_type, out_body);
    }
    bool found = false;
    auth_user_rec_t urec;
    if (!load_user_by_uid(&svc->auth_store, uid, arena, &found, &urec, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!found) {
      return auth_reply_invalid(arena, "USER_NOT_FOUND", out_status, out_reason, out_content_type, out_body);
    }
    /* An end user may not delete their account while `client.permissions.disabledUserDeletion` is on
     * (`delete_user_by_id_as`, store.rs 2619); the administrator may. */
    if (!admin_bypass && auth_load_sign_in_switches(svc, arena).disabled_user_deletion) {
      return auth_reply_invalid(arena, "ADMIN_ONLY_OPERATION", out_status, out_reason, out_content_type, out_body);
    }
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (!auth_staged_remove_user(&staged, &urec, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (!auth_stage_user_event(svc, 1U, &urec, now, arena)) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    auth_commit_user_event(svc);
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"kind\":\"identitytoolkit#DeleteAccountResponse\"}");
    return true;
  }

  /* 3n. `accounts:signInWithCustomToken` */
  if (femu_slice_eq(cm, femu_slice_from_cstr("signInWithCustomToken"))) {
    return auth_sign_in_with_custom_token(svc, &jb, eff_proj, now, arena, out_status, out_reason, out_content_type,
                                          out_body);
  }

  /* `accounts:<a method that is none>` on either route. */
  return auth_reply_not_found(out_status, out_reason, out_content_type, out_body);
}

femu_auth_mint_err_t femu_auth_mint_id_token(femu_services_t *svc,
                                             const femu_cow_btree_t *store,
                                             femu_slice_t project_id,
                                             femu_slice_t local_id,
                                             femu_i128_t now,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_id_tok) {
  if (svc == NULL || arena == NULL || out_id_tok == NULL) return FEMU_AUTH_MINT_OOM;
  *out_id_tok = femu_slice_from_bytes(NULL, 0U);
  if (!auth_session_key_ensure(svc)) return FEMU_AUTH_MINT_OOM;
  const femu_cow_btree_t *tree = store != NULL ? store : &svc->auth_store;
  bool found = false;
  auth_user_rec_t u;
  if (!load_user_by_uid(tree, local_id, arena, &found, &u, NULL)) return FEMU_AUTH_MINT_OOM;
  if (!found) return FEMU_AUTH_MINT_USER_NOT_FOUND;
  if (u.disabled) return FEMU_AUTH_MINT_USER_DISABLED;
  if (!issue_user_tokens_ex(svc, project_id, &u, NULL, NULL, auth_record_provider(&u), NULL, false, true, NULL, now,
                            arena, out_id_tok, NULL)) {
    return FEMU_AUTH_MINT_OOM;
  }
  return FEMU_AUTH_MINT_OK;
}

#include "femu_auth_widget_templates.inc"

static bool auth_widget_put_html(femu_sbuf_t *b, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    const char *esc = NULL;
    if (ch == '&') esc = "&amp;";
    else if (ch == '<') esc = "&lt;";
    else if (ch == '>') esc = "&gt;";
    else if (ch == '"') esc = "&quot;";
    else if (ch == '\'') esc = "&#39;";
    if (esc != NULL) {
      if (!femu_sbuf_puts(b, esc)) return false;
    } else {
      if (!femu_sbuf_put_byte(b, ch)) return false;
    }
  }
  return true;
}

static bool auth_widget_put_css_url_html(femu_sbuf_t *b, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    bool safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                c == '-' || c == '_' || c == '.' || c == '~' || c == ':' || c == '/' || c == '?' ||
                c == '#' || c == '[' || c == ']' || c == '@' || c == '!' || c == '$' || c == '&' ||
                c == '*' || c == '+' || c == ',' || c == ';' || c == '=' || c == '%';
    if (safe) {
      if (c == '&') {
        if (!femu_sbuf_puts(b, "&amp;")) return false;
      } else {
        if (!femu_sbuf_put_byte(b, c)) return false;
      }
    } else {
      char esc[8];
      int n = snprintf(esc, sizeof(esc), "\\%x ", (unsigned)c);
      if (n <= 0 || !femu_sbuf_put(b, esc, (size_t)n)) return false;
    }
  }
  return true;
}

static bool auth_widget_put_uri_comp(femu_sbuf_t *b, femu_slice_t s) {
  static const char kHex[] = "0123456789ABCDEF";
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    bool unescaped = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                     c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' ||
                     c == '\'' || c == '(' || c == ')';
    if (unescaped) {
      if (!femu_sbuf_put_byte(b, c)) return false;
    } else {
      char pct[3] = {'%', kHex[(c >> 4U) & 0x0FU], kHex[c & 0x0FU]};
      if (!femu_sbuf_put(b, pct, 3U)) return false;
    }
  }
  return true;
}

static bool auth_widget_query_param(femu_slice_t query, const char *name, femu_arena_t *arena, femu_slice_t *out) {
  size_t nlen = strlen(name);
  size_t i = 0U;
  while (i < query.len) {
    size_t start = i;
    while (i < query.len && query.ptr[i] != '&') i++;
    size_t len = i - start;
    if (i < query.len) i++;
    size_t eq = 0U;
    while (eq < len && query.ptr[start + eq] != '=') eq++;
    if (eq == nlen && memcmp(query.ptr + start, name, nlen) == 0 && eq < len) {
      femu_slice_t raw = femu_slice_from_bytes(query.ptr + start + eq + 1U, len - eq - 1U);
      uint8_t *dec = (uint8_t *)femu_arena_alloc(arena, raw.len + 1U);
      if (!dec) return false;
      size_t wi = 0U;
      for (size_t j = 0U; j < raw.len; j++) {
        if (raw.ptr[j] == '+') {
          dec[wi++] = ' ';
        } else if (raw.ptr[j] == '%' && j + 2U < raw.len) {
          uint8_t hi = raw.ptr[j + 1U], lo = raw.ptr[j + 2U];
          int h = (hi >= '0' && hi <= '9') ? hi - '0' : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10 : (hi >= 'A' && hi <= 'F') ? hi - 'A' + 10 : -1;
          int l = (lo >= '0' && lo <= '9') ? lo - '0' : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10 : (lo >= 'A' && lo <= 'F') ? lo - 'A' + 10 : -1;
          if (h >= 0 && l >= 0) {
            dec[wi++] = (uint8_t)((h << 4) | l);
            j += 2U;
          } else {
            dec[wi++] = raw.ptr[j];
          }
        } else {
          dec[wi++] = raw.ptr[j];
        }
      }
      dec[wi] = '\0';
      *out = femu_slice_from_bytes(dec, wi);
      return wi > 0U;
    }
  }
  return false;
}

typedef struct {
  femu_arena_t *arena;
  femu_sbuf_t *out;
  femu_slice_t provider_id;
  size_t items;
  bool oom;
} auth_widget_scan_t;

static bool auth_widget_scan_cb(femu_slice_t key, femu_slice_t val, void *ud) {
  (void)key;
  auth_widget_scan_t *ctx = (auth_widget_scan_t *)ud;
  if (ctx->oom) return false;
  femu_slice_t copy = femu_svc_arena_dup(ctx->arena, val);
  if (val.len > 0U && copy.ptr == NULL) {
    ctx->oom = true;
    return false;
  }
  femu_json_val_t ju;
  if (femu_auth_parse_stored_user(copy, ctx->arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) {
    return true;
  }
  auth_user_rec_t u;
  parse_stored_user(&ju, &u);
  for (size_t i = 0U; i < u.provider_count; i++) {
    const auth_idp_info_t *p = &u.providers[i];
    if (!femu_slice_eq(p->provider_id, ctx->provider_id)) continue;
    femu_sbuf_t claims;
    femu_sbuf_init(&claims, ctx->arena, 256U);
    bool ok = femu_sbuf_puts(&claims, "{\"aud\":\"\",\"email\":");
    if (ok) ok = (p->email.ptr != NULL) ? femu_sbuf_put_json_str(&claims, p->email) : femu_sbuf_puts(&claims, "null");
    if (ok) ok = femu_sbuf_puts(&claims, ",\"email_verified\":true,\"exp\":0,\"iat\":0,\"iss\":\"\",\"name\":");
    if (ok) ok = (p->display_name.len > 0U || p->display_name_empty)
                     ? femu_sbuf_put_json_str(&claims, p->display_name)
                     : femu_sbuf_puts(&claims, "null");
    if (ok) ok = femu_sbuf_puts(&claims, ",\"picture\":");
    if (ok) ok = (p->photo_url.len > 0U || p->photo_url_empty)
                     ? femu_sbuf_put_json_str(&claims, p->photo_url)
                     : femu_sbuf_puts(&claims, "null");
    if (ok) ok = femu_sbuf_puts(&claims, ",\"sub\":");
    if (ok) ok = femu_sbuf_put_json_str(&claims, p->raw_id);
    if (ok) ok = femu_sbuf_put_byte(&claims, '}');
    if (!ok) { femu_sbuf_free(&claims); ctx->oom = true; return false; }

    if (ctx->items > 0U && !femu_sbuf_put_byte(ctx->out, '\n')) { femu_sbuf_free(&claims); ctx->oom = true; return false; }
    ctx->items++;
    ok = femu_sbuf_puts(ctx->out, "<li class=\"js-reuse-account mdc-list-item mdc-ripple-upgraded\" tabindex=\"0\" data-id-token=\"") &&
         auth_widget_put_uri_comp(ctx->out, femu_slice_from_bytes(claims.buf, claims.len)) &&
         femu_sbuf_puts(ctx->out, "\">\n          <span class=\"mdc-list-item__ripple\"></span>");
    femu_sbuf_free(&claims);
    if (ok) {
      if (p->photo_url.len > 0U) {
        ok = femu_sbuf_puts(ctx->out, "\n            <span class=\"mdc-list-item__graphic profile-photo\" style=\"background-image: url('") &&
             auth_widget_put_css_url_html(ctx->out, p->photo_url) &&
             femu_sbuf_puts(ctx->out, "')\"></span>");
      } else {
        ok = femu_sbuf_puts(ctx->out, "\n            <span class=\"mdc-list-item__graphic material-icons\" aria-hidden=true>person</span>");
      }
    }
    if (ok) {
      ok = femu_sbuf_puts(ctx->out, "\n          <span class=\"mdc-list-item__text\"><span class=\"mdc-list-item__primary-text\">") &&
           (p->display_name.len > 0U ? auth_widget_put_html(ctx->out, p->display_name)
                                     : femu_sbuf_puts(ctx->out, "(No display name)")) &&
           femu_sbuf_puts(ctx->out, "</span>\n          <span class=\"mdc-list-item__secondary-text fallback-secondary-text\" id=\"reuse-email\">") &&
           (p->email.len > 0U ? auth_widget_put_html(ctx->out, p->email) : true) &&
           femu_sbuf_puts(ctx->out, "</span>\n      </li>");
    }
    if (!ok) { ctx->oom = true; return false; }
  }
  return true;
}

bool femu_auth_widget_handle(const femu_services_t *svc,
                             femu_slice_t method,
                             femu_slice_t path_raw,
                             femu_slice_t query_raw,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body) {
  bool is_handler = femu_slice_eq(path_raw, femu_slice_from_cstr("/emulator/auth/handler"));
  bool is_iframe = femu_slice_eq(path_raw, femu_slice_from_cstr("/emulator/auth/iframe"));
  if (!is_handler && !is_iframe) return false;
  if (!femu_slice_eq(method, femu_slice_from_cstr("GET"))) {
    *out_status = 405U;
    *out_reason = "Method Not Allowed";
    *out_content_type = "application/json; charset=utf-8";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\",\"errors\":[{\"message\":\"METHOD_NOT_ALLOWED\",\"domain\":\"global\",\"reason\":\"invalid\"}]}}");
    return true;
  }
  if (is_iframe) {
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "text/html; charset=utf-8";
    *out_body = femu_slice_from_bytes(FEMU_AUTH_IFRAME_HTML, FEMU_AUTH_IFRAME_HTML_LEN);
    return true;
  }
  femu_slice_t api_key = {0}, provider_id = {0};
  if (!auth_widget_query_param(query_raw, "apiKey", arena, &api_key) ||
      !auth_widget_query_param(query_raw, "providerId", arena, &provider_id)) {
    *out_status = 400U;
    *out_reason = "Bad Request";
    *out_content_type = "application/json; charset=utf-8";
    *out_body = femu_slice_from_cstr("{\"authEmulator\":{\"error\":\"missing apiKey or providerId query parameters\"}}");
    return true;
  }
  femu_sbuf_t html;
  femu_sbuf_init(&html, arena, FEMU_AUTH_WIDGET_BEFORE_PROVIDERS_LEN + FEMU_AUTH_WIDGET_AFTER_PROVIDERS_LEN + 512U);
  bool ok = femu_sbuf_put(&html, FEMU_AUTH_WIDGET_BEFORE_PROVIDERS, FEMU_AUTH_WIDGET_BEFORE_PROVIDERS_LEN);
  if (ok) {
    extern const femu_cow_btree_t *auth_project_store_for_api_key(const femu_services_t *svc, femu_slice_t api_key);
    const femu_cow_btree_t *store = auth_project_store_for_api_key(svc, api_key);
    auth_widget_scan_t scan = {.arena = arena, .out = &html, .provider_id = provider_id, .items = 0U, .oom = false};
    femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")};
    femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")};
    (void)femu_btree_range_scan(store, lo, hi, false, 0U, 0U, auth_widget_scan_cb, &scan);
    if (scan.oom) ok = false;
  }
  if (ok) ok = femu_sbuf_put(&html, FEMU_AUTH_WIDGET_AFTER_PROVIDERS, FEMU_AUTH_WIDGET_AFTER_PROVIDERS_LEN);
  if (ok) ok = femu_sbuf_finish_arena(&html, out_body);
  else femu_sbuf_free(&html);
  if (!ok) {
    *out_status = 500U;
    *out_reason = "Internal Server Error";
    *out_content_type = "application/json; charset=utf-8";
    *out_body = femu_slice_from_cstr("{\"authEmulator\":{\"error\":\"internal error\"}}");
    return true;
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "text/html; charset=utf-8";
  return true;
}
