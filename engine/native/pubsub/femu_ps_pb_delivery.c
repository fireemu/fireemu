#include "femu_ps_pb_delivery.h"
#include "femu_ps_numbers.h"
#include "femu_ps_parity.h"
#include "femu_ps_pb_delivery_rules.h"

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

uint32_t femu_ps_pb_stream_lease_seconds(int32_t requested)
  _ensures(requested <= 0 ==> return == 0)
  _ensures(requested > 0 ==> (return >= 10 && return <= 600))
  _ensures((requested >= 10 && requested <= 600) ==> return == (uint32_t)requested)
{
  if (requested <= 0) {
    return 0U;
  }
  if (requested < 10) {
    return 10U;
  }
  if (requested > 600) {
    return 600U;
  }
  return (uint32_t)requested;
}

bool femu_ps_pb_ack_deadline_admitted(int64_t value)
  _ensures(return == (value >= 0 && value <= 600))
{
  return value >= 0LL && value <= 600LL;
}

uint8_t femu_ps_pb_base64url_value(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) ? c - 65 : ((c >= 97 && c <= 122) ? c - 71 :
                      ((c >= 48 && c <= 57) ? c + 4 : (c == 45 ? 62 : (c == 95 ? 63 : 255))))))
{
  return femu_ps_b64url_digit(c);
}

/* A protobuf Duration as the registry's duration, field by field. */
static femu_ps_duration_t duration_of(femu_ps_pb_time_t t)
  _ensures(return.seconds == t.seconds && return.nanos == t.nanos)
{
  femu_ps_duration_t d = {t.seconds, t.nanos};
  return d;
}

/* The opaque ack id of a seed: base64url of the 147 payload bytes (146 in the REST form), terminated. */
size_t femu_ps_ack_token_encode(uint64_t seed, bool compact, _array char *out)
  _requires(out._length > 196)
  _ensures(out._length == _old(out._length))
  _ensures(return == (compact ? 195 : 196) && out[return] == 0)
{
  uint8_t bytes[147] = {0};
  /* Only byte 8 depends on the form; split so the compiler keeps the per-byte branches out of the loops. */
  for (uint32_t i = 0U; i < 8U; i++)
    _invariant(i <= 8 && bytes._length == 147 && out._length == _old(out._length))
  {
    bytes[i] = femu_ps_ack_payload_byte(seed, i, false);
  }
  bytes[8] = femu_ps_ack_payload_byte(seed, 8U, compact);
  for (uint32_t j = 9U; j < 147U; j++)
    _invariant(j >= 9 && j <= 147 && bytes._length == 147 && out._length == _old(out._length))
  {
    bytes[j] = femu_ps_ack_payload_byte(seed, j, false);
  }
  return femu_ps_base64_nopad(bytes, compact ? 146U : 147U, true, out);
}

#ifndef C2PULSE

#include <string.h>

#include "femu_ps_filter.h"
#include "femu_ps_name.h"
#include "generated/femu_ps_pb_schema.h"

static femu_slice_t lit(const char *s) {
  return femu_slice_from_bytes((const uint8_t *)s, strlen(s));
}

static bool slice_is(femu_slice_t s, const char *text) {
  return femu_ps_bytes_equal(s.ptr, s.len, (const uint8_t *)text, strlen(text));
}

static bool fail_named(femu_ps_error_t *err, const char *a, femu_slice_t name, const char *b) {
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, a);
  femu_ps_buf_slice(&m, name);
  femu_ps_buf_str(&m, b);
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
}

static bool fail_arena(femu_ps_error_t *err) {
  return femu_ps_fail_oom(err);
}

/* --- Push endpoints --- */

/* The endpoint shapes are decided by the kernels of femu_ps_pb_delivery_rules.h. */
bool femu_ps_pb_push_endpoint_is_https(femu_slice_t endpoint) {
  return femu_ps_push_is_https(endpoint.ptr, endpoint.len);
}

bool femu_ps_pb_push_endpoint_is_http_uri(femu_slice_t endpoint) {
  return femu_ps_push_http_uri(endpoint.ptr, endpoint.len);
}

bool femu_ps_pb_push_endpoint_is_local(femu_slice_t endpoint) {
  return femu_ps_push_local(endpoint.ptr, endpoint.len);
}

bool femu_ps_pb_map_attrs(femu_arena_t *arena, const femu_ps_pb_msg_t *msg, uint32_t field,
                          const femu_ps_attr_t **attrs, size_t *count) {
  uint32_t n = femu_ps_pb_count(msg, field);
  *attrs = NULL;
  *count = 0U;
  if (n == 0U) return true;
  femu_ps_attr_t *out = femu_arena_alloc(arena, (size_t)n * sizeof(femu_ps_attr_t));
  if (out == NULL) return false;
  for (uint32_t i = 0U; i < n; i++) {
    const femu_ps_pb_entry_t *entry = femu_ps_pb_entry(msg, field, i);
    out[i].key = entry->key;
    out[i].value = entry->value.bytes;
  }
  *attrs = out;
  *count = n;
  return true;
}

bool femu_ps_pb_message_read(femu_arena_t *arena, const femu_ps_pb_msg_t *msg, femu_ps_message_t *out) {
  *out = (femu_ps_message_t){
      .data = femu_ps_pb_str(msg, FEMU_PS_PB_PUBSUB_MESSAGE__DATA),
      .ordering_key = femu_ps_pb_str(msg, FEMU_PS_PB_PUBSUB_MESSAGE__ORDERING_KEY),
      .reference_wire_slack = (uint64_t)femu_ps_pb_scalar_slack(msg, FEMU_PS_PB_PUBSUB_MESSAGE__DATA) +
                              femu_ps_pb_scalar_slack(msg, FEMU_PS_PB_PUBSUB_MESSAGE__ORDERING_KEY)};
  const uint32_t field = FEMU_PS_PB_PUBSUB_MESSAGE__ATTRIBUTES;
  if (!femu_ps_pb_map_attrs(arena, msg, field, &out->attrs, &out->attr_count)) return false;
  for (uint32_t i = 0U; i < out->attr_count; i++) {
    const femu_ps_pb_entry_t *entry = femu_ps_pb_entry(msg, field, i);
    out->reference_wire_slack += (uint64_t)entry->key_slack + entry->value_slack;
  }
  return true;
}

bool femu_ps_pb_push_config_read(femu_arena_t *arena, const femu_ps_pb_msg_t *push, bool strict,
                                 femu_slice_t *endpoint, const femu_ps_attr_t **attributes, size_t *attribute_count,
                                 uint32_t *wrapper, femu_ps_error_t *err) {
  *endpoint = lit("");
  *attributes = NULL;
  *attribute_count = 0U;
  if (!femu_ps_pb_validate_push_config_options(push, err)) return false;
  *wrapper = 0U;
  if (push == NULL) return true;
  const femu_ps_pb_msg_t *raw = femu_ps_pb_sub(push, FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER);
  *wrapper = femu_ps_wrapper_mode(femu_ps_pb_has(push, FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER), raw != NULL,
                                  raw && femu_ps_pb_bool(raw, FEMU_PS_PB_PUSH_CONFIG_NO_WRAPPER__WRITE_METADATA));
  if (*wrapper == 4U || push->slots[FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER].oneof_conflict ||
      push->slots[FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER].oneof_conflict) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "pubsubWrapper and noWrapper are mutually exclusive");
  }
  femu_slice_t e = femu_ps_pb_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT);
  if (e.len != 0U) {
    /* Strict takes any https endpoint, and plain http only to a loopback address. */
    if (!femu_ps_push_endpoint_ok(e.ptr, e.len, strict)) {
      return fail_named(err, "Invalid push endpoint given (endpoint=", e,
                        "). Refer to https://cloud.google.com/pubsub/subscriber#create for more information.");
    }
  }
  if (strict && e.len != 0U) {
    const femu_ps_pb_entry_t *version = femu_ps_pb_map_get(push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES,
                                                           lit("x-goog-version"));
    if (version != NULL && !slice_is(version->value.bytes, "v1")) {
      return fail_named(err, "Invalid push endpoint version given in push config (version=", version->value.bytes,
                        ").");
    }
  }
  *endpoint = e;
  if (e.len == 0U) return true;
  return femu_ps_pb_map_attrs(arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, attributes, attribute_count) ||
         fail_arena(err);
}

/* --- Subscription --- */

/* An optional `Duration` field: absent leaves `*present` false. */
static bool read_optional_duration(const femu_ps_pb_msg_t *msg, uint32_t field, bool retry, bool *present,
                                   femu_ps_duration_t *out, femu_ps_error_t *err) {
  const femu_ps_pb_msg_t *duration = femu_ps_pb_sub(msg, field);
  *present = duration != NULL;
  if (duration == NULL) return true;
  femu_ps_pb_time_t t;
  if (!femu_ps_pb_duration_read(duration, retry, &t, err)) return false;
  *out = duration_of(t);
  return true;
}

/* The dead-letter policy of a `Subscription`: one without a topic counts as absent (convert.rs:639). */
static bool read_dead_letter(const femu_ps_pb_msg_t *sub, femu_ps_subscription_config_t *out, femu_ps_error_t *err) {
  out->has_dead_letter_policy = false;
  out->dead_letter_topic = lit("");
  out->max_delivery_attempts = 0U;
  const femu_ps_pb_msg_t *policy = femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
  if (policy == NULL) return true;
  femu_slice_t topic = femu_ps_pb_str(policy, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC);
  if (topic.len == 0U) return true;
  femu_ps_name_t parsed;
  if (!femu_ps_topic_name_parse(topic, &parsed, err)) return false;
  int64_t attempts = femu_ps_pb_i64(policy, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS);
  uint32_t value = 0U;
  if (!femu_ps_dead_letter_attempts(attempts, FEMU_PS_MIN_DEAD_LETTER_ATTEMPTS, &value)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "maxDeliveryAttempts must be positive");
  }
  out->has_dead_letter_policy = true;
  out->dead_letter_topic = topic;
  out->max_delivery_attempts = value;
  return true;
}

/* The retry policy: an omitted bound takes its default (convert.rs:652). */
static bool read_retry(const femu_ps_pb_msg_t *sub, femu_ps_subscription_config_t *out, femu_ps_error_t *err) {
  const femu_ps_pb_msg_t *policy = femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY);
  out->has_retry_policy = policy != NULL;
  out->retry_minimum_backoff = (femu_ps_duration_t){FEMU_PS_DEFAULT_RETRY_MINIMUM_BACKOFF_SECONDS, 0};
  out->retry_maximum_backoff = (femu_ps_duration_t){FEMU_PS_MAX_RETRY_BACKOFF_SECONDS, 0};
  if (policy == NULL) return true;
  bool present;
  return read_optional_duration(policy, FEMU_PS_PB_RETRY_POLICY__MINIMUM_BACKOFF, true, &present,
                                &out->retry_minimum_backoff, err) &&
         read_optional_duration(policy, FEMU_PS_PB_RETRY_POLICY__MAXIMUM_BACKOFF, true, &present,
                                &out->retry_maximum_backoff, err);
}

static bool read_expiration(const femu_ps_pb_msg_t *sub, bool *has_policy, bool *has_ttl, femu_ps_duration_t *ttl,
                            femu_ps_error_t *err) {
  const femu_ps_pb_msg_t *policy = femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
  *has_policy = policy != NULL;
  *has_ttl = false;
  ttl->seconds = 0;
  ttl->nanos = 0;
  if (policy == NULL) return true;
  return read_optional_duration(policy, FEMU_PS_PB_EXPIRATION_POLICY__TTL, false, has_ttl, ttl, err);
}

/* The ack deadline of a `Subscription`: 0 means the default (convert.rs:632, subscriber.rs:139). */
static bool read_ack_deadline(const femu_ps_pb_msg_t *sub, uint32_t *out, femu_ps_error_t *err) {
  int64_t seconds = femu_ps_pb_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS);
  uint32_t value = 0U;
  if (!femu_ps_ack_deadline_value(seconds, FEMU_PS_DEFAULT_ACK_DEADLINE_SECONDS, &value)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "ackDeadlineSeconds must be positive");
  }
  *out = value;
  return true;
}

bool femu_ps_pb_subscription_read(femu_arena_t *arena, const femu_ps_pb_msg_t *sub,
                                  femu_ps_subscription_config_t *out, femu_ps_error_t *err) {
  memset(out, 0, sizeof(*out));
  if (!femu_ps_pb_validate_subscription_options(sub, err)) return false;
  femu_ps_name_t parsed;
  out->name = femu_ps_pb_str(sub, FEMU_PS_PB_SUBSCRIPTION__NAME);
  if (!femu_ps_subscription_name_parse(out->name, &parsed, err)) return false;
  out->topic = femu_ps_pb_str(sub, FEMU_PS_PB_SUBSCRIPTION__TOPIC);
  if (!femu_ps_topic_name_parse(out->topic, &parsed, err)) return false;
  if (!read_ack_deadline(sub, &out->ack_deadline_seconds, err)) return false;
  femu_ps_filter_t filter;
  femu_slice_t source = femu_ps_pb_str(sub, FEMU_PS_PB_SUBSCRIPTION__FILTER);
  if (!femu_ps_filter_parse(&filter, source.ptr, source.len, err)) return false;
  /* A whitespace-only filter is kept as the empty one (`Filter::as_str`). */
  out->filter = femu_ps_filter_kept(filter.source_len) ? source : lit("");
  if (!read_dead_letter(sub, out, err)) return false;
  if (!read_retry(sub, out, err)) return false;
  if (!femu_ps_pb_push_config_read(arena, femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG), false,
                                   &out->push_endpoint, &out->push_attributes, &out->push_attribute_count, &out->wrapper_mode, err)) {
    return false;
  }
  if (!read_optional_duration(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, false,
                              &out->has_message_retention, &out->message_retention, err)) {
    return false;
  }
  if (!read_expiration(sub, &out->has_expiration_policy, &out->has_expiration_ttl, &out->expiration_ttl, err)) {
    return false;
  }
  out->retain_acked_messages = femu_ps_pb_bool(sub, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES);
  out->enable_message_ordering = femu_ps_pb_bool(sub, FEMU_PS_PB_SUBSCRIPTION__ENABLE_MESSAGE_ORDERING);
  return femu_ps_pb_map_attrs(arena, sub, FEMU_PS_PB_SUBSCRIPTION__LABELS, &out->labels, &out->label_count) ||
         fail_arena(err);
}

bool femu_ps_pb_subscription_read_with_policy(femu_arena_t *arena, const femu_ps_pb_msg_t *sub, bool strict,
                                              femu_ps_subscription_config_t *out, femu_ps_error_t *err) {
  if (!femu_ps_pb_subscription_read(arena, sub, out, err)) return false;
  if (!femu_ps_pb_push_config_read(arena, femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG), strict,
                                   &out->push_endpoint, &out->push_attributes, &out->push_attribute_count, &out->wrapper_mode, err)) {
    return false;
  }
  if (!strict) return true;
  if (!femu_ps_pb_validate_strict_ack_deadline(
          (int32_t)femu_ps_pb_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS), err)) {
    return false;
  }
  if (!out->has_message_retention) {
    /* The smaller of the expiration TTL and seven days. */
    femu_ps_duration_t week = {604800, 0};
    bool shorter = femu_ps_retention_takes_ttl(
        out->has_expiration_policy, out->has_expiration_ttl,
        femu_ps_duration_cmp(out->expiration_ttl.seconds, out->expiration_ttl.nanos, week.seconds, week.nanos));
    out->has_message_retention = true;
    out->message_retention = shorter ? out->expiration_ttl : week;
  }
  return femu_ps_subscription_config_validate_production(out, err);
}

static bool put_duration(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, femu_ps_duration_t d) {
  femu_ps_pb_msg_t *duration = femu_ps_pb_mut_sub(arena, msg, field);
  if (duration == NULL) return false;
  femu_ps_pb_time_t value = {d.seconds, d.nanos};
  femu_ps_pb_time_write(duration, value);
  return true;
}

femu_ps_pb_msg_t *femu_ps_pb_subscription_new(femu_arena_t *arena, const femu_ps_subscription_config_t *c,
                                              femu_slice_t reported_topic, bool strict) {
  femu_ps_pb_msg_t *sub = femu_ps_pb_new(arena, FEMU_PS_PB_DESC_SUBSCRIPTION);
  if (sub == NULL) return NULL;
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__NAME, c->name);
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__TOPIC, reported_topic);
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS,
                     femu_ps_int32_or(c->ack_deadline_seconds, 10));
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ENABLE_MESSAGE_ORDERING, femu_ps_flag_value(c->enable_message_ordering));
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES, femu_ps_flag_value(c->retain_acked_messages));
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__FILTER, c->filter);
  if (strict) femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__STATE, 1 /* ACTIVE */);
  /* Strict reports the resolved defaults of an omitted retention (seven days) and expiration policy (31 days). */
  if (c->has_message_retention || strict) {
    femu_ps_duration_t retention = c->has_message_retention ? c->message_retention : (femu_ps_duration_t){604800, 0};
    if (!put_duration(arena, sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, retention)) return NULL;
  }
  for (size_t i = 0U; i < c->label_count; i++) {
    if (!femu_ps_pb_map_put_str(arena, sub, FEMU_PS_PB_SUBSCRIPTION__LABELS, c->labels[i].key, c->labels[i].value)) {
      return NULL;
    }
  }
  if (c->has_expiration_policy || strict) {
    femu_ps_pb_msg_t *policy = femu_ps_pb_mut_sub(arena, sub, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
    if (policy == NULL) return NULL;
    bool has_ttl = c->has_expiration_policy ? c->has_expiration_ttl : true;
    femu_ps_duration_t ttl = c->has_expiration_policy ? c->expiration_ttl : (femu_ps_duration_t){2678400, 0};
    if (has_ttl && !put_duration(arena, policy, FEMU_PS_PB_EXPIRATION_POLICY__TTL, ttl)) return NULL;
  }
  if (c->has_dead_letter_policy) {
    femu_ps_pb_msg_t *policy = femu_ps_pb_mut_sub(arena, sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
    if (policy == NULL) return NULL;
    femu_ps_pb_set_str(policy, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC, c->dead_letter_topic);
    femu_ps_pb_set_i64(policy, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS,
                       femu_ps_int32_or(c->max_delivery_attempts, 5));
  }
  if (c->has_retry_policy) {
    femu_ps_pb_msg_t *policy = femu_ps_pb_mut_sub(arena, sub, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY);
    if (policy == NULL ||
        !put_duration(arena, policy, FEMU_PS_PB_RETRY_POLICY__MINIMUM_BACKOFF, c->retry_minimum_backoff) ||
        !put_duration(arena, policy, FEMU_PS_PB_RETRY_POLICY__MAXIMUM_BACKOFF, c->retry_maximum_backoff)) {
      return NULL;
    }
  }
  if (c->push_endpoint.len != 0U || strict) {
    femu_ps_pb_msg_t *push = femu_ps_pb_mut_sub(arena, sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG);
    if (push == NULL) return NULL;
    femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, c->push_endpoint);
    if (c->wrapper_mode == 1U && !femu_ps_pb_mut_sub(arena, push, FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER)) return NULL;
    if (c->wrapper_mode >= 2U) {
      femu_ps_pb_msg_t *raw = femu_ps_pb_mut_sub(arena, push, FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER);
      if (!raw || !femu_ps_pb_set_i64(raw, FEMU_PS_PB_PUSH_CONFIG_NO_WRAPPER__WRITE_METADATA, c->wrapper_mode == 3U))
        return NULL;
    }
    for (size_t i = 0U; i < c->push_attribute_count; i++) {
      /* Strict hides the version attribute it adds itself on create and update. */
      if (strict && slice_is(c->push_attributes[i].key, "x-goog-version")) continue;
      if (!femu_ps_pb_map_put_str(arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, c->push_attributes[i].key,
                                  c->push_attributes[i].value)) {
        return NULL;
      }
    }
  }
  return sub;
}

femu_ps_pb_msg_t *femu_ps_pb_subscription_of(femu_arena_t *arena, const femu_ps_registry_t *reg, femu_slice_t name,
                                             bool strict, femu_ps_error_t *err) {
  femu_ps_subscription_config_t config;
  if (!femu_ps_registry_get_subscription(reg, name, &config, err)) return NULL;
  femu_ps_pb_msg_t *sub = femu_ps_pb_subscription_new(arena, &config, femu_ps_registry_reported_topic(reg, name),
                                                      strict);
  if (sub == NULL) fail_arena(err);
  return sub;
}

static bool mask_selects(const femu_ps_pb_msg_t *mask, const char *path) {
  uint32_t n = femu_ps_pb_count(mask, FEMU_PS_PB_FIELD_MASK__PATHS);
  for (uint32_t i = 0U; i < n; i++) {
    if (slice_is(femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, i), path)) return true;
  }
  return false;
}

bool femu_ps_pb_subscription_update_read(femu_arena_t *arena, const femu_ps_registry_t *reg,
                                         const femu_ps_pb_msg_t *request, bool strict, femu_slice_t *name,
                                         femu_ps_subscription_update_t *out, femu_ps_error_t *err) {
  memset(out, 0, sizeof(*out));
  const femu_ps_pb_msg_t *sub = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_SUBSCRIPTION_REQUEST__SUBSCRIPTION);
  if (sub == NULL) return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "update requires a subscription");
  femu_ps_name_t parsed;
  *name = femu_ps_pb_str(sub, FEMU_PS_PB_SUBSCRIPTION__NAME);
  if (!femu_ps_subscription_name_parse(*name, &parsed, err)) return false;
  const femu_ps_pb_msg_t *mask = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_SUBSCRIPTION_REQUEST__UPDATE_MASK);
  if (mask == NULL) return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "update_mask is required");
  /* An empty mask is judged as the single empty path, which is not a known field (subscriber.rs:133). */
  if (femu_ps_mask_is_empty(femu_ps_pb_count(mask, FEMU_PS_PB_FIELD_MASK__PATHS))) {
    return femu_ps_pb_validate_subscription_update_path(lit(""), err);
  }
  if (!femu_ps_pb_validate_subscription_update_mask(mask, err)) return false;
  static const struct {
    uint32_t field;
    const char *path;
  } sinks[] = {{FEMU_PS_PB_SUBSCRIPTION__BIGQUERY_CONFIG, "bigquery_config"},
               {FEMU_PS_PB_SUBSCRIPTION__CLOUD_STORAGE_CONFIG, "cloud_storage_config"},
               {FEMU_PS_PB_SUBSCRIPTION__BIGTABLE_CONFIG, "bigtable_config"}};
  for (size_t i = 0U; i < sizeof(sinks) / sizeof(sinks[0]); i++) {
    if (!mask_selects(mask, sinks[i].path)) continue;
    const femu_ps_pb_msg_t *sink = femu_ps_pb_sub(sub, sinks[i].field);
    if (sink && femu_ps_pb_encoded_len(sink) != 0U)
      return femu_ps_fail(err, FEMU_PS_UNIMPLEMENTED, "subscription sink is not supported by the Pub/Sub emulator");
  }
  if (mask_selects(mask, "message_transforms") && femu_ps_pb_count(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_TRANSFORMS) != 0U)
    return femu_ps_fail(err, FEMU_PS_UNIMPLEMENTED, "subscription.message_transforms is not supported by the Pub/Sub emulator");
  if (mask_selects(mask, "ack_deadline_seconds")) {
    out->set_ack_deadline = true;
    if (!read_ack_deadline(sub, &out->ack_deadline_seconds, err)) return false;
    if (strict && !femu_ps_pb_validate_strict_ack_deadline(
                      (int32_t)femu_ps_pb_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS), err)) {
      return false;
    }
  }
  if (mask_selects(mask, "push_config")) {
    out->set_push_config = true;
    if (!femu_ps_pb_push_config_read(arena, femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG), strict,
                                     &out->push_endpoint, &out->push_attributes, &out->push_attribute_count, &out->wrapper_mode, err)) {
      return false;
    }
  }
  if (mask_selects(mask, "message_retention_duration")) {
    out->set_message_retention = true;
    if (!read_optional_duration(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, false,
                                &out->has_message_retention, &out->message_retention, err)) {
      return false;
    }
  }
  if (mask_selects(mask, "expiration_policy")) {
    out->set_expiration_policy = true;
    if (!read_expiration(sub, &out->has_expiration_policy, &out->has_expiration_ttl, &out->expiration_ttl, err)) {
      return false;
    }
  }
  /* The policies are parsed only after the subscription is known to exist (subscriber.rs:350). */
  femu_ps_subscription_config_t current;
  if (!femu_ps_registry_get_subscription(reg, *name, &current, err)) return false;
  femu_ps_subscription_config_t policies;
  memset(&policies, 0, sizeof(policies));
  if (mask_selects(mask, "dead_letter_policy")) {
    out->set_dead_letter_policy = true;
    if (!read_dead_letter(sub, &policies, err)) return false;
    out->has_dead_letter_policy = policies.has_dead_letter_policy;
    out->dead_letter_topic = policies.dead_letter_topic;
    out->max_delivery_attempts = policies.max_delivery_attempts;
  }
  if (mask_selects(mask, "retry_policy")) {
    out->set_retry_policy = true;
    if (!read_retry(sub, &policies, err)) return false;
    out->has_retry_policy = policies.has_retry_policy;
    out->retry_minimum_backoff = policies.retry_minimum_backoff;
    out->retry_maximum_backoff = policies.retry_maximum_backoff;
  }
  if (mask_selects(mask, "labels")) {
    out->set_labels = true;
    if (!femu_ps_pb_map_attrs(arena, sub, FEMU_PS_PB_SUBSCRIPTION__LABELS, &out->labels, &out->label_count)) {
      return fail_arena(err);
    }
  }
  if (mask_selects(mask, "retain_acked_messages")) {
    out->set_retain_acked_messages = true;
    out->retain_acked_messages = femu_ps_pb_bool(sub, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES);
  }
  return true;
}

/* --- Ack ids (ack_token.rs) --- */

#define ACK_PAYLOAD_BYTES 147U
#define ACK_REST_PAYLOAD_BYTES 146U

bool femu_ps_ack_token_seed(femu_slice_t id, uint64_t *seed) {
  uint64_t value = 0U;
  if (!femu_ps_ack_id_seed(id.ptr, id.len, &value)) return false;
  *seed = value;
  return true;
}

void femu_ps_ack_token_wire(femu_slice_t id, bool strict, bool compact, femu_ps_buf_t *out) {
  uint64_t seed = 0U;
  if (!strict || !femu_ps_ack_token_seed(id, &seed)) {
    femu_ps_buf_slice(out, id);
    return;
  }
  char wire[FEMU_PS_ACK_WIRE_LEN + 1U];
  size_t n = femu_ps_ack_token_encode(seed, compact, wire);
  femu_ps_buf_bytes(out, wire, n);
}

bool femu_ps_ack_token_decode(femu_slice_t wire, char out[FEMU_PS_ACK_INTERNAL_LEN + 1U]) {
  if (wire.len != FEMU_PS_ACK_WIRE_LEN && wire.len != FEMU_PS_ACK_REST_WIRE_LEN) return false;
  /* The seed is the first 64 bits: ten characters and the top four bits of the eleventh. An id is valid exactly when
   * it is the encoding of its own seed, which also settles every later character. */
  uint64_t seed = 0U;
  if (!femu_ps_ack_wire_seed(wire.ptr, wire.len, &seed)) return false;
  char expected[FEMU_PS_ACK_WIRE_LEN + 1U];
  size_t n = femu_ps_ack_token_encode(seed, wire.len == FEMU_PS_ACK_REST_WIRE_LEN, expected);
  if (n != wire.len || memcmp(expected, wire.ptr, n) != 0) return false;
  static const char kHex[] = "0123456789abcdef";
  memcpy(out, "ack-", 4U);
  for (size_t i = 0U; i < 16U; i++) out[4U + i] = kHex[(seed >> (60U - 4U * i)) & 15U];
  out[FEMU_PS_ACK_INTERNAL_LEN] = '\0';
  return true;
}

/* --- Requests --- */

/* The ack ids of a repeated field as broker ids. `required` is strict unary admission (`admission::ack_ids`): at
 * least one id, each one issued here. Otherwise strict decodes the ids it issued and passes the others through
 * (`ack_token::internal`), and the emulator takes every id as it is. */
static bool read_ack_ids(femu_arena_t *arena, const femu_ps_pb_msg_t *msg, uint32_t field, bool strict, bool required,
                         const femu_slice_t **ids, size_t *count, femu_ps_error_t *err) {
  uint32_t n = femu_ps_pb_count(msg, field);
  *ids = NULL;
  *count = 0U;
  if (femu_ps_ack_ids_missing(required, n)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "You have not specified an ack ID in the request.");
  }
  if (n == 0U) return true;
  femu_slice_t *out = femu_arena_alloc(arena, (size_t)n * sizeof(femu_slice_t));
  if (out == NULL) return fail_arena(err);
  for (uint32_t i = 0U; i < n; i++) {
    femu_slice_t id = femu_ps_pb_item_str(msg, field, i);
    out[i] = id;
    if (!strict) continue;
    char internal[FEMU_PS_ACK_INTERNAL_LEN + 1U];
    uint32_t action = femu_ps_ack_id_action(strict, required, femu_ps_ack_token_decode(id, internal));
    if (action == 1U) {
      uint8_t *copy = femu_arena_alloc(arena, FEMU_PS_ACK_INTERNAL_LEN);
      if (copy == NULL) return fail_arena(err);
      memcpy(copy, internal, FEMU_PS_ACK_INTERNAL_LEN);
      out[i] = femu_slice_from_bytes(copy, FEMU_PS_ACK_INTERNAL_LEN);
    } else if (action == 2U) {
      return fail_named(err, "You have passed an invalid ack ID to the service (ack_id=", id, ").");
    }
  }
  *ids = out;
  *count = n;
  return true;
}

static bool fail_ack_deadline(femu_ps_error_t *err, int64_t value) {
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, "Invalid ack deadline given (ack_deadline=");
  if (value < 0) femu_ps_buf_bytes(&m, "-", 1U);
  femu_ps_buf_u64(&m, femu_ps_i64_magnitude(value));
  femu_ps_buf_str(&m, "). The ack deadline must be between 0 and 600 seconds.");
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
}

bool femu_ps_pb_pull_request_read(const femu_ps_registry_t *reg, const femu_ps_pb_msg_t *request, bool strict,
                                  femu_ps_pb_pull_t *out, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  femu_ps_subscription_config_t config;
  out->subscription = femu_ps_pb_str(request, FEMU_PS_PB_PULL_REQUEST__SUBSCRIPTION);
  out->max_messages = 0U;
  out->return_immediately = femu_ps_pb_bool(request, FEMU_PS_PB_PULL_REQUEST__RETURN_IMMEDIATELY);
  if (!femu_ps_subscription_name_parse(out->subscription, &parsed, err)) return false;
  int64_t max = femu_ps_pb_i64(request, FEMU_PS_PB_PULL_REQUEST__MAX_MESSAGES);
  if (strict) {
    if (!femu_ps_registry_get_subscription(reg, out->subscription, &config, err)) return false;
    uint32_t admission = femu_ps_pull_admission(strict, config.push_endpoint.len != 0U, max);
    if (admission == 1U) {
      return femu_ps_fail(err, FEMU_PS_FAILED_PRECONDITION,
                          "This method is not supported for this subscription type.");
    }
    if (admission == 2U) {
      return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                          "You have passed an invalid argument to the service (argument=max_messages).");
    }
  }
  out->max_messages = femu_ps_nonnegative_u32(max);
  /* The emulator reports a missing subscription only after reading the count. */
  return strict || femu_ps_registry_get_subscription(reg, out->subscription, &config, err);
}

bool femu_ps_pb_acknowledge_request_read(femu_arena_t *arena, const femu_ps_pb_msg_t *request, bool strict,
                                         femu_ps_pb_ack_t *out, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  memset(out, 0, sizeof(*out));
  out->subscription = femu_ps_pb_str(request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__SUBSCRIPTION);
  if (!femu_ps_subscription_name_parse(out->subscription, &parsed, err)) return false;
  return read_ack_ids(arena, request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__ACK_IDS, strict, strict, &out->ack_ids,
                      &out->ack_id_count, err);
}

bool femu_ps_pb_modify_ack_deadline_request_read(femu_arena_t *arena, const femu_ps_pb_msg_t *request, bool strict,
                                                 femu_ps_pb_ack_t *out, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  memset(out, 0, sizeof(*out));
  out->subscription = femu_ps_pb_str(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__SUBSCRIPTION);
  if (!femu_ps_subscription_name_parse(out->subscription, &parsed, err)) return false;
  int64_t seconds = femu_ps_pb_i64(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_DEADLINE_SECONDS);
  if (strict) {
    if (!read_ack_ids(arena, request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_IDS, true, true, &out->ack_ids,
                      &out->ack_id_count, err)) {
      return false;
    }
    if (!femu_ps_modify_deadline_ok(true, seconds)) return fail_ack_deadline(err, seconds);
  } else {
    if (!femu_ps_modify_deadline_ok(false, seconds)) return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "ackDeadlineSeconds must be non-negative");
    if (!read_ack_ids(arena, request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_IDS, false, false, &out->ack_ids,
                      &out->ack_id_count, err)) {
      return false;
    }
  }
  out->ack_deadline_seconds = femu_ps_nonnegative_u32(seconds);
  return true;
}

bool femu_ps_pb_streaming_pull_open_read(const femu_ps_registry_t *reg, const femu_ps_pb_msg_t *request, bool strict,
                                         femu_ps_pb_stream_open_t *out, femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  memset(out, 0, sizeof(*out));
  out->subscription = femu_ps_pb_str(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__SUBSCRIPTION);
  if (!femu_ps_subscription_name_parse(out->subscription, &parsed, err)) return false;
  /* The emulator reports a missing subscription from inside the stream. */
  if (!strict) {
    femu_ps_sub_ref_t sub;
    out->has_properties = femu_ps_registry_sub_ref(reg, out->subscription, &sub) && sub.config->enable_message_ordering;
    out->message_ordering_enabled = out->has_properties;
    return true;
  }
  femu_ps_subscription_config_t config;
  if (!femu_ps_registry_get_subscription(reg, out->subscription, &config, err)) return false;
  out->has_properties = true;
  out->message_ordering_enabled = config.enable_message_ordering;
  out->refuse_without_deadline =
      femu_ps_pb_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__STREAM_ACK_DEADLINE_SECONDS) == 0;
  int64_t limit = femu_ps_pb_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MAX_OUTSTANDING_MESSAGES);
  out->message_limit = femu_ps_positive_u64(limit);
  out->has_message_limit = out->message_limit != 0U;
  return true;
}

bool femu_ps_pb_streaming_pull_frame_read(femu_arena_t *arena, const femu_ps_pb_msg_t *request, bool strict,
                                          femu_ps_pb_stream_frame_t *out, femu_ps_error_t *err) {
  memset(out, 0, sizeof(*out));
  uint32_t ids = femu_ps_pb_count(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_ACK_IDS);
  uint32_t deadlines = femu_ps_pb_count(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS);
  if (strict) {
    if (ids != deadlines) {
      return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                          "Invalid arguments provided: the number of ack ids to modify must be equal to the number "
                          "of ack deadlines.");
    }
    for (uint32_t i = 0U; i < deadlines; i++) {
      int64_t seconds = femu_ps_pb_item_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, i);
      if (!femu_ps_pb_ack_deadline_admitted(seconds)) return fail_ack_deadline(err, seconds);
    }
  }
  out->lease_seconds = femu_ps_pb_stream_lease_seconds(
      (int32_t)femu_ps_pb_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__STREAM_ACK_DEADLINE_SECONDS));
  if (!read_ack_ids(arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__ACK_IDS, strict, false, &out->ack_ids,
                    &out->ack_id_count, err)) {
    return false;
  }
  size_t all_ids = 0U;
  if (!read_ack_ids(arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_ACK_IDS, strict, false,
                    &out->modify_ack_ids, &all_ids, err)) {
    return false;
  }
  /* The ids and deadlines are zipped: the longer list's tail is dropped. */
  size_t pairs = femu_ps_frame_pairs(ids, deadlines);
  if (pairs == 0U) return true;
  uint32_t *seconds = femu_arena_alloc(arena, pairs * sizeof(uint32_t));
  if (seconds == NULL) return fail_arena(err);
  for (size_t i = 0U; i < pairs; i++) {
    int64_t value =
        femu_ps_pb_item_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, (uint32_t)i);
    seconds[i] = femu_ps_nonnegative_u32(value);
  }
  out->modify_seconds = seconds;
  out->modify_count = pairs;
  return true;
}

bool femu_ps_pb_seek_request_read(const femu_ps_pb_msg_t *request, bool strict, femu_ps_pb_seek_t *out,
                                  femu_ps_error_t *err) {
  femu_ps_name_t parsed;
  memset(out, 0, sizeof(*out));
  out->subscription = femu_ps_pb_str(request, FEMU_PS_PB_SEEK_REQUEST__SUBSCRIPTION);
  if (!femu_ps_subscription_name_parse(out->subscription, &parsed, err)) return false;
  const femu_ps_pb_msg_t *time = femu_ps_pb_sub(request, FEMU_PS_PB_SEEK_REQUEST__TIME);
  uint32_t target = femu_ps_seek_target(time != NULL, femu_ps_pb_has(request, FEMU_PS_PB_SEEK_REQUEST__SNAPSHOT));
  if (target == 0U) {
    out->time = femu_ps_pb_timestamp_read(time);
    return true;
  }
  if (target == 1U) {
    out->to_snapshot = true;
    out->snapshot = femu_ps_pb_str(request, FEMU_PS_PB_SEEK_REQUEST__SNAPSHOT);
    return true;
  }
  return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                      strict ? "No target was specified in the SeekRequest. Must specify either a time or a snapshot."
                             : "seek requires a time or a snapshot");
}

bool femu_ps_pb_update_snapshot_request_read(femu_arena_t *arena, const femu_ps_pb_msg_t *request, femu_slice_t *name,
                                             const femu_ps_attr_t **labels, size_t *label_count,
                                             femu_ps_error_t *err) {
  *name = lit("");
  *labels = NULL;
  *label_count = 0U;
  const femu_ps_pb_msg_t *snapshot = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_SNAPSHOT_REQUEST__SNAPSHOT);
  if (snapshot == NULL) return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "update requires a snapshot");
  const femu_ps_pb_msg_t *mask = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_SNAPSHOT_REQUEST__UPDATE_MASK);
  if (mask == NULL) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "update requires a non-empty update mask");
  }
  uint32_t paths = femu_ps_pb_count(mask, FEMU_PS_PB_FIELD_MASK__PATHS);
  bool only_labels = paths != 0U;
  for (uint32_t i = 0U; i < paths; i++) {
    femu_slice_t path = femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, i);
    if (!femu_ps_labels_path(path.ptr, path.len)) only_labels = false;
  }
  if (!only_labels) return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "only the labels field can be updated");
  *name = femu_ps_pb_str(snapshot, FEMU_PS_PB_SNAPSHOT__NAME);
  return femu_ps_pb_map_attrs(arena, snapshot, FEMU_PS_PB_SNAPSHOT__LABELS, labels, label_count) || fail_arena(err);
}

void femu_ps_pb_snapshot_creation_error(femu_slice_t requested_name, bool strict, femu_ps_error_t *err) {
  if (!strict || err->message == NULL ||
      strcmp(err->message, "snapshot id must not start with the reserved prefix 'goog'") != 0) {
    return;
  }
  femu_ps_error_reset(err);
  femu_ps_fail_invalid_resource_name(err, requested_name);
}

/* --- Responses --- */

/* `message_to_proto` (convert.rs:92) into a message that is already part of the response. */
static bool fill_message(femu_arena_t *arena, femu_ps_pb_msg_t *out, const femu_ps_pb_received_t *r) {
  femu_ps_pb_set_str(out, FEMU_PS_PB_PUBSUB_MESSAGE__DATA, r->message->data);
  femu_ps_pb_set_str(out, FEMU_PS_PB_PUBSUB_MESSAGE__MESSAGE_ID, r->message_id);
  femu_ps_pb_set_str(out, FEMU_PS_PB_PUBSUB_MESSAGE__ORDERING_KEY, r->message->ordering_key);
  for (size_t i = 0U; i < r->message->attr_count; i++) {
    if (!femu_ps_pb_map_put_str(arena, out, FEMU_PS_PB_PUBSUB_MESSAGE__ATTRIBUTES, r->message->attrs[i].key,
                                r->message->attrs[i].value)) {
      return false;
    }
  }
  femu_ps_pb_msg_t *time = femu_ps_pb_mut_sub(arena, out, FEMU_PS_PB_PUBSUB_MESSAGE__PUBLISH_TIME);
  if (time == NULL) return false;
  femu_ps_pb_time_t value;
  femu_ps_pb_time_from_nanos(r->publish_time_nanos, &value);
  femu_ps_pb_time_write(time, value);
  return true;
}

static bool add_received(femu_arena_t *arena, femu_ps_pb_msg_t *response, uint32_t field,
                         const femu_ps_pb_received_t *received, size_t count, bool report_attempt, bool strict) {
  for (size_t i = 0U; i < count; i++) {
    const femu_ps_pb_received_t *r = &received[i];
    femu_ps_pb_msg_t *out = femu_ps_pb_add_sub(arena, response, field);
    if (out == NULL) return false;
    femu_ps_buf_t wire;
    femu_ps_buf_init(&wire);
    femu_ps_ack_token_wire(r->ack_id, strict, false, &wire);
    uint8_t *ack = wire.failed ? NULL : femu_arena_alloc(arena, wire.len);
    if (ack != NULL && wire.len > 0U) memcpy(ack, wire.ptr, wire.len);
    size_t ack_len = wire.len;
    femu_ps_buf_free(&wire);
    if (ack == NULL) return false;
    femu_ps_pb_set_str(out, FEMU_PS_PB_RECEIVED_MESSAGE__ACK_ID, femu_slice_from_bytes(ack, ack_len));
    femu_ps_pb_msg_t *message = femu_ps_pb_mut_sub(arena, out, FEMU_PS_PB_RECEIVED_MESSAGE__MESSAGE);
    if (message == NULL || !fill_message(arena, message, r)) return false;
    int64_t attempt = femu_ps_int32_or(r->delivery_attempt, INT32_MAX);
    femu_ps_pb_set_i64(out, FEMU_PS_PB_RECEIVED_MESSAGE__DELIVERY_ATTEMPT, report_attempt ? attempt : 0);
  }
  return true;
}

femu_ps_pb_msg_t *femu_ps_pb_pull_response_new(femu_arena_t *arena, const femu_ps_pb_received_t *received,
                                               size_t count, bool report_attempt, bool strict) {
  femu_ps_pb_msg_t *response = femu_ps_pb_new(arena, FEMU_PS_PB_DESC_PULL_RESPONSE);
  if (response == NULL) return NULL;
  return add_received(arena, response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES, received, count, report_attempt,
                      strict)
             ? response
             : NULL;
}

femu_ps_pb_msg_t *femu_ps_pb_streaming_pull_response_new(femu_arena_t *arena, const femu_ps_pb_received_t *received,
                                                         size_t count, bool report_attempt, bool strict,
                                                         bool has_properties, bool message_ordering_enabled) {
  femu_ps_pb_msg_t *response = femu_ps_pb_new(arena, FEMU_PS_PB_DESC_STREAMING_PULL_RESPONSE);
  if (response == NULL) return NULL;
  if (!add_received(arena, response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__RECEIVED_MESSAGES, received, count,
                    report_attempt, strict)) {
    return NULL;
  }
  if (has_properties) {
    femu_ps_pb_msg_t *properties =
        femu_ps_pb_mut_sub(arena, response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__SUBSCRIPTION_PROPERTIES);
    if (properties == NULL) return NULL;
    femu_ps_pb_set_i64(properties,
                       FEMU_PS_PB_STREAMING_PULL_RESPONSE_SUBSCRIPTION_PROPERTIES__MESSAGE_ORDERING_ENABLED,
                       femu_ps_flag_value(message_ordering_enabled));
  }
  return response;
}

#endif /* !C2PULSE */
