#include "femu_ps_pb_resource.h"

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

void femu_ps_pb_time_from_nanos(int64_t total_nanos, _out femu_ps_pb_time_t *out)
  _ensures(out->nanos >= 0 && out->nanos <= 999999999)
{
  int64_t seconds = total_nanos / 1000000000LL;
  int64_t rest = total_nanos % 1000000000LL;
  if (rest < 0LL) {
    rest = rest + 1000000000LL;
    seconds = seconds - 1LL;
  }
  out->seconds = seconds;
  out->nanos = (int32_t)rest;
}

bool femu_ps_pb_duration_is_canonical(int64_t seconds, int32_t nanos)
  _ensures(return == (seconds >= 0 && nanos >= 0 && nanos <= 999999999))
{
  return seconds >= 0LL && nanos >= 0 && nanos <= 999999999;
}

bool femu_ps_pb_strict_ack_deadline_ok(int32_t value)
  _ensures(return == (value == 0 || (value >= 10 && value <= 600)))
{
  return value == 0 || (value >= 10 && value <= 600);
}

#ifndef C2PULSE

#include <stdio.h>
#include <string.h>

#include "generated/femu_ps_pb_schema.h"

static bool slice_is(femu_slice_t s, const char *text) {
  size_t n = strlen(text);
  return s.len == n && memcmp(s.ptr, text, n) == 0;
}

static bool slice_in(femu_slice_t s, const char *const *table, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (slice_is(s, table[i])) return true;
  }
  return false;
}

#define TABLE_LEN(t) (sizeof(t) / sizeof((t)[0]))

/* convert.rs:190 */
static const char *const kSupportedSubscriptionFields[] = {
    "name", "topic", "ack_deadline_seconds", "enable_message_ordering", "retain_acked_messages",
    "message_retention_duration", "filter", "dead_letter_policy", "retry_policy", "push_config", "labels",
    "expiration_policy", "state"};
/* convert.rs:209 */
static const char *const kUnsupportedSubscriptionFields[] = {
    "bigquery_config", "cloud_storage_config", "bigtable_config", "detached", "enable_exactly_once_delivery",
    "topic_message_retention_duration", "analytics_hub_subscription_info", "message_transforms", "tags"};
/* convert.rs:234 */
static const char *const kMutableSubscriptionFields[] = {
    "ack_deadline_seconds", "push_config", "labels", "expiration_policy", "retain_acked_messages",
    "message_retention_duration", "retry_policy", "dead_letter_policy"};
/* convert.rs:249 */
static const char *const kImmutableSubscriptionFields[] = {"name", "topic", "enable_message_ordering", "filter"};
/* convert.rs:296 */
static const char *const kSupportedTopicFields[] = {"name", "labels", "message_storage_policy", "kms_key_name",
                                                    "tags", "state", "satisfies_pzs", "message_retention_duration"};
/* convert.rs:310 */
static const char *const kUnsupportedTopicFields[] = {"schema_settings", "ingestion_data_source_settings",
                                                      "message_transforms"};
/* convert.rs:318 */
static const char *const kStrictRefusedTopicFields[] = {"message_storage_policy", "kms_key_name", "tags"};

bool femu_ps_pb_is_declared_subscription_field(femu_slice_t field) {
  return slice_in(field, kSupportedSubscriptionFields, TABLE_LEN(kSupportedSubscriptionFields)) ||
         slice_in(field, kUnsupportedSubscriptionFields, TABLE_LEN(kUnsupportedSubscriptionFields));
}

bool femu_ps_pb_is_declared_topic_field(femu_slice_t field) {
  return slice_in(field, kSupportedTopicFields, TABLE_LEN(kSupportedTopicFields)) ||
         slice_in(field, kUnsupportedTopicFields, TABLE_LEN(kUnsupportedTopicFields));
}

/* "<before><field><after>" as an error of `code`. Returns false. */
static bool fail_about(femu_ps_error_t *err, femu_ps_code_t code, const char *before, femu_slice_t field,
                       const char *after) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, before);
  femu_ps_buf_slice(&b, field);
  femu_ps_buf_str(&b, after);
  return femu_ps_fail_buf(err, code, &b);
}

static femu_slice_t text(const char *s) {
  return femu_slice_from_bytes((const uint8_t *)s, strlen(s));
}

static bool unsupported_subscription_field(femu_ps_error_t *err, const char *field) {
  return fail_about(err, FEMU_PS_UNIMPLEMENTED, "subscription.", text(field),
                    " is not supported by the Pub/Sub emulator");
}

bool femu_ps_pb_validate_push_config_options(const femu_ps_pb_msg_t *push, femu_ps_error_t *err) {
  if (push == NULL) return true;
  /* An OIDC token with an empty account and audience is the only authentication method admitted. */
  const femu_ps_pb_msg_t *oidc = femu_ps_pb_sub(push, FEMU_PS_PB_PUSH_CONFIG__OIDC_TOKEN);
  if (oidc != NULL && (femu_ps_pb_str(oidc, FEMU_PS_PB_PUSH_CONFIG_OIDC_TOKEN__SERVICE_ACCOUNT_EMAIL).len != 0U ||
                       femu_ps_pb_str(oidc, FEMU_PS_PB_PUSH_CONFIG_OIDC_TOKEN__AUDIENCE).len != 0U)) {
    return unsupported_subscription_field(err, "push_config.authentication_method");
  }
  if (femu_ps_pb_has(push, FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER) ||
      femu_ps_pb_has(push, FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER)) {
    return unsupported_subscription_field(err, "push_config.wrapper");
  }
  return true;
}

bool femu_ps_pb_validate_subscription_options(const femu_ps_pb_msg_t *sub, femu_ps_error_t *err) {
  const char *unsupported = NULL;
  if (femu_ps_pb_has(sub, FEMU_PS_PB_SUBSCRIPTION__BIGQUERY_CONFIG)) {
    unsupported = "bigquery_config";
  } else if (femu_ps_pb_has(sub, FEMU_PS_PB_SUBSCRIPTION__CLOUD_STORAGE_CONFIG)) {
    unsupported = "cloud_storage_config";
  } else if (femu_ps_pb_has(sub, FEMU_PS_PB_SUBSCRIPTION__BIGTABLE_CONFIG)) {
    unsupported = "bigtable_config";
  } else if (femu_ps_pb_bool(sub, FEMU_PS_PB_SUBSCRIPTION__DETACHED)) {
    unsupported = "detached";
  } else if (femu_ps_pb_bool(sub, FEMU_PS_PB_SUBSCRIPTION__ENABLE_EXACTLY_ONCE_DELIVERY)) {
    unsupported = "enable_exactly_once_delivery";
  } else if (femu_ps_pb_has(sub, FEMU_PS_PB_SUBSCRIPTION__TOPIC_MESSAGE_RETENTION_DURATION)) {
    unsupported = "topic_message_retention_duration";
  } else if (femu_ps_pb_has(sub, FEMU_PS_PB_SUBSCRIPTION__ANALYTICS_HUB_SUBSCRIPTION_INFO)) {
    unsupported = "analytics_hub_subscription_info";
  } else if (femu_ps_pb_count(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_TRANSFORMS) != 0U) {
    unsupported = "message_transforms";
  } else if (femu_ps_pb_count(sub, FEMU_PS_PB_SUBSCRIPTION__TAGS) != 0U) {
    unsupported = "tags";
  }
  if (unsupported != NULL) return unsupported_subscription_field(err, unsupported);
  return femu_ps_pb_validate_push_config_options(femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG), err);
}

bool femu_ps_pb_validate_subscription_update_path(femu_slice_t path, femu_ps_error_t *err) {
  if (slice_in(path, kMutableSubscriptionFields, TABLE_LEN(kMutableSubscriptionFields))) return true;
  if (slice_in(path, kImmutableSubscriptionFields, TABLE_LEN(kImmutableSubscriptionFields))) {
    return fail_about(err, FEMU_PS_INVALID_ARGUMENT,
                      "Invalid update_mask provided in the UpdateSubscriptionRequest: the '", path,
                      "' field in the Subscription is not mutable.");
  }
  if (femu_ps_pb_is_declared_subscription_field(path)) {
    return fail_about(err, FEMU_PS_UNIMPLEMENTED, "updating ", path, " is not supported by the Pub/Sub emulator");
  }
  return fail_about(err, FEMU_PS_INVALID_ARGUMENT, "Invalid update_mask provided in the UpdateSubscriptionRequest: '",
                    path,
                    "' is not a known Subscription field. Note that field paths must be of the form 'push_config' "
                    "rather than 'pushConfig'.");
}

bool femu_ps_pb_validate_subscription_update_mask(const femu_ps_pb_msg_t *mask, femu_ps_error_t *err) {
  uint32_t count = femu_ps_pb_count(mask, FEMU_PS_PB_FIELD_MASK__PATHS);
  for (uint32_t i = 0U; i < count; i++) {
    if (!femu_ps_pb_validate_subscription_update_path(femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, i),
                                                      err)) {
      return false;
    }
  }
  return true;
}

/* `unsupported_topic_field` (convert.rs:328). */
static bool unsupported_topic_field(femu_ps_error_t *err, femu_slice_t field, bool strict) {
  bool refused = strict && slice_in(field, kStrictRefusedTopicFields, TABLE_LEN(kStrictRefusedTopicFields));
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, "topic.");
  femu_ps_buf_slice(&b, field);
  if (refused && !slice_is(field, "message_storage_policy")) {
    femu_ps_buf_str(&b, " is refused by the strict profile: ");
    femu_ps_buf_str(&b, slice_is(field, "kms_key_name")
                            ? "production checks the key against Cloud KMS and the Pub/Sub service agent's access to "
                              "it; Fireemu has no Cloud KMS inventory"
                            : "production checks Resource Manager tag keys and values and the caller's permission to "
                              "bind them; Fireemu has no tag inventory");
    femu_ps_buf_str(&b, ", and production's answer is not recorded. Leave the field out, or select profile = "
                        "\"emulator\", which stores it as given and returns it from get and list");
  } else if (refused) {
    femu_ps_buf_str(&b, " is not supported by the strict profile: production checks every "
                        "allowed_persistence_regions entry against Google Cloud's list of Pub/Sub regions and "
                        "answers INVALID_ARGUMENT for one it does not know, and Fireemu has no cited copy of "
                        "that list to check against, so it cannot give production's answer. Leave ");
    femu_ps_buf_slice(&b, field);
    femu_ps_buf_str(&b, " out, or select the emulator profile (profile = \"emulator\"), which stores "
                        "the policy as given and returns it from get, list and update, as the official "
                        "emulator does");
  } else {
    femu_ps_buf_str(&b, " is not supported by the Pub/Sub emulator");
  }
  return femu_ps_fail_buf(err, FEMU_PS_UNIMPLEMENTED, &b);
}

bool femu_ps_pb_validate_topic_options(const femu_ps_pb_msg_t *topic, bool strict, femu_ps_error_t *err) {
  const char *unstored = NULL;
  if (femu_ps_pb_has(topic, FEMU_PS_PB_TOPIC__SCHEMA_SETTINGS)) {
    unstored = "schema_settings";
  } else if (femu_ps_pb_str(topic, FEMU_PS_PB_TOPIC__KMS_KEY_NAME).len != 0U && strict) {
    unstored = "kms_key_name";
  } else if (femu_ps_pb_has(topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY) && strict) {
    unstored = "message_storage_policy";
  } else if (femu_ps_pb_has(topic, FEMU_PS_PB_TOPIC__INGESTION_DATA_SOURCE_SETTINGS)) {
    unstored = "ingestion_data_source_settings";
  } else if (femu_ps_pb_count(topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS) != 0U) {
    unstored = "message_transforms";
  } else if (femu_ps_pb_count(topic, FEMU_PS_PB_TOPIC__TAGS) != 0U && strict) {
    unstored = "tags";
  }
  return unstored == NULL || unsupported_topic_field(err, text(unstored), strict);
}

bool femu_ps_pb_validate_topic_update_options(const femu_ps_pb_msg_t *request, bool strict, femu_ps_error_t *err) {
  const femu_ps_pb_msg_t *mask = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__UPDATE_MASK);
  if (mask == NULL) {
    const femu_ps_pb_msg_t *topic = femu_ps_pb_sub(request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__TOPIC);
    return topic == NULL || femu_ps_pb_validate_topic_options(topic, strict, err);
  }
  uint32_t count = femu_ps_pb_count(mask, FEMU_PS_PB_FIELD_MASK__PATHS);
  for (uint32_t i = 0U; i < count; i++) {
    femu_slice_t path = femu_ps_pb_item_str(mask, FEMU_PS_PB_FIELD_MASK__PATHS, i);
    const uint8_t *dot = path.len > 0U ? memchr(path.ptr, '.', path.len) : NULL;
    femu_slice_t head = dot != NULL ? femu_slice_from_bytes(path.ptr, (size_t)(dot - path.ptr)) : path;
    if (slice_in(head, kUnsupportedTopicFields, TABLE_LEN(kUnsupportedTopicFields)) ||
        (strict && slice_in(head, kStrictRefusedTopicFields, TABLE_LEN(kStrictRefusedTopicFields)))) {
      return unsupported_topic_field(err, head, strict);
    }
    if (slice_is(head, "tags")) {
      return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                          "topic.tags is immutable: tags can only be set when the topic is created");
    }
    bool unknown_policy_member = slice_is(head, "message_storage_policy") && dot != NULL &&
                                 !slice_is(path, "message_storage_policy.allowed_persistence_regions") &&
                                 !slice_is(path, "message_storage_policy.enforce_in_transit");
    if (!femu_ps_pb_is_declared_topic_field(head) || unknown_policy_member) {
      return fail_about(err, FEMU_PS_INVALID_ARGUMENT, "unknown update_mask path ", path, "");
    }
  }
  return true;
}

bool femu_ps_pb_validate_strict_ack_deadline(int32_t value, femu_ps_error_t *err) {
  if (femu_ps_pb_strict_ack_deadline_ok(value)) return true;
  char message[128];
  snprintf(message, sizeof(message),
           "Invalid ack deadline given (ack_deadline=%d). The ack deadline must be between 10 and 600 seconds.",
           (int)value);
  return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, message);
}

bool femu_ps_pb_duration_read(const femu_ps_pb_msg_t *duration, bool retry, femu_ps_pb_time_t *out,
                              femu_ps_error_t *err) {
  out->seconds = femu_ps_pb_i64(duration, FEMU_PS_PB_DURATION__SECONDS);
  out->nanos = (int32_t)femu_ps_pb_i64(duration, FEMU_PS_PB_DURATION__NANOS);
  if (femu_ps_pb_duration_is_canonical(out->seconds, out->nanos)) return true;
  return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                      retry ? "retry policy duration must use non-negative canonical seconds and nanos"
                            : "duration must use non-negative canonical seconds and nanos");
}

femu_ps_pb_time_t femu_ps_pb_timestamp_read(const femu_ps_pb_msg_t *timestamp) {
  femu_ps_pb_time_t t;
  t.seconds = femu_ps_pb_i64(timestamp, FEMU_PS_PB_TIMESTAMP__SECONDS);
  t.nanos = (int32_t)femu_ps_pb_i64(timestamp, FEMU_PS_PB_TIMESTAMP__NANOS);
  return t;
}

void femu_ps_pb_time_write(femu_ps_pb_msg_t *time, femu_ps_pb_time_t value) {
  /* Timestamp and Duration share the layout: seconds = 1, nanos = 2. */
  femu_ps_pb_set_i64(time, FEMU_PS_PB_TIMESTAMP__SECONDS, value.seconds);
  femu_ps_pb_set_i64(time, FEMU_PS_PB_TIMESTAMP__NANOS, value.nanos);
}

void femu_ps_pb_wire_error_message(const femu_ps_error_t *err, femu_ps_buf_t *out) {
  static const char *const kKinds[] = {"topic ", "subscription ", "snapshot ", "dead-letter topic "};
  const char *message = femu_ps_error_message(err);
  size_t len = err->message != NULL ? err->message_len : 0U;
  const char *prefix = NULL;
  const char *suffix = NULL;
  if (err->code == FEMU_PS_NOT_FOUND) {
    prefix = "Resource not found";
    suffix = " not found";
  } else if (err->code == FEMU_PS_ALREADY_EXISTS) {
    prefix = "Resource already exists in the project";
    suffix = " already exists";
  }
  if (prefix != NULL) {
    /* The first kind that prefixes the message decides; its remainder must end with the suffix. */
    for (size_t k = 0U; k < TABLE_LEN(kKinds); k++) {
      size_t kind_len = strlen(kKinds[k]);
      if (len < kind_len || memcmp(message, kKinds[k], kind_len) != 0) continue;
      const char *rest = message + kind_len;
      size_t rest_len = len - kind_len;
      size_t suffix_len = strlen(suffix);
      if (rest_len < suffix_len || memcmp(rest + rest_len - suffix_len, suffix, suffix_len) != 0) break;
      size_t name_len = rest_len - suffix_len;
      size_t slash = name_len;
      while (slash > 0U && rest[slash - 1U] != '/') slash--;
      if (slash == 0U) break;
      femu_ps_buf_str(out, prefix);
      femu_ps_buf_str(out, " (resource=");
      femu_ps_buf_bytes(out, rest + slash, name_len - slash);
      femu_ps_buf_str(out, ").");
      return;
    }
  }
  femu_ps_buf_bytes(out, message, len);
}

static bool put_labels(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, const femu_ps_attr_t *labels,
                       size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (!femu_ps_pb_map_put_str(arena, msg, field, labels[i].key, labels[i].value)) return false;
  }
  return true;
}

static bool put_time(femu_arena_t *arena, femu_ps_pb_msg_t *msg, uint32_t field, int64_t nanos) {
  femu_ps_pb_msg_t *time = femu_ps_pb_mut_sub(arena, msg, field);
  if (time == NULL) return false;
  femu_ps_pb_time_t value;
  femu_ps_pb_time_from_nanos(nanos, &value);
  femu_ps_pb_time_write(time, value);
  return true;
}

femu_ps_pb_msg_t *femu_ps_pb_topic_new(femu_arena_t *arena, femu_slice_t full_name, const femu_ps_attr_t *labels,
                                       size_t label_count) {
  femu_ps_pb_msg_t *topic = femu_ps_pb_new(arena, FEMU_PS_PB_DESC_TOPIC);
  if (topic == NULL) return NULL;
  femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__NAME, full_name);
  return put_labels(arena, topic, FEMU_PS_PB_TOPIC__LABELS, labels, label_count) ? topic : NULL;
}

femu_ps_pb_msg_t *femu_ps_pb_message_new(femu_arena_t *arena, const femu_ps_message_t *message,
                                         femu_slice_t message_id, int64_t publish_time_nanos) {
  femu_ps_pb_msg_t *out = femu_ps_pb_new(arena, FEMU_PS_PB_DESC_PUBSUB_MESSAGE);
  if (out == NULL) return NULL;
  femu_ps_pb_set_str(out, FEMU_PS_PB_PUBSUB_MESSAGE__DATA, message->data);
  femu_ps_pb_set_str(out, FEMU_PS_PB_PUBSUB_MESSAGE__MESSAGE_ID, message_id);
  femu_ps_pb_set_str(out, FEMU_PS_PB_PUBSUB_MESSAGE__ORDERING_KEY, message->ordering_key);
  if (!put_labels(arena, out, FEMU_PS_PB_PUBSUB_MESSAGE__ATTRIBUTES, message->attrs, message->attr_count)) {
    return NULL;
  }
  return put_time(arena, out, FEMU_PS_PB_PUBSUB_MESSAGE__PUBLISH_TIME, publish_time_nanos) ? out : NULL;
}

femu_ps_pb_msg_t *femu_ps_pb_snapshot_new(femu_arena_t *arena, femu_slice_t name, femu_slice_t topic_full_name,
                                          int64_t expire_time_nanos, const femu_ps_attr_t *labels,
                                          size_t label_count) {
  femu_ps_pb_msg_t *out = femu_ps_pb_new(arena, FEMU_PS_PB_DESC_SNAPSHOT);
  if (out == NULL) return NULL;
  femu_ps_pb_set_str(out, FEMU_PS_PB_SNAPSHOT__NAME, name);
  femu_ps_pb_set_str(out, FEMU_PS_PB_SNAPSHOT__TOPIC, topic_full_name);
  if (!put_labels(arena, out, FEMU_PS_PB_SNAPSHOT__LABELS, labels, label_count)) return NULL;
  return put_time(arena, out, FEMU_PS_PB_SNAPSHOT__EXPIRE_TIME, expire_time_nanos) ? out : NULL;
}

#endif /* !C2PULSE */
