#include "femu_ps_service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_ps_flow_rules.h"
#include "femu_ps_core_words.h"
#include "femu_ps_label.h"
#include "femu_ps_pb_delivery.h"
#include "femu_ps_pb_resource.h"
#include "generated/femu_ps_pb_schema.h"

extern _Thread_local femu_ps_service_t *femu_ps_forward_service;

femu_ps_service_t *femu_ps_forward_swap(femu_ps_service_t *next) {
  femu_ps_service_t *previous = femu_ps_forward_service;
  femu_ps_forward_service = next;
  return previous;
}

bool femu_ps_service_init(femu_ps_service_t *svc, const femu_ps_settings_t *settings, femu_ps_reading_t start,
                          femu_ps_error_t *err) {
  memset(svc, 0, sizeof(*svc));
  svc->reg = femu_ps_registry_new();
  if (svc->reg == NULL) return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
  svc->strict = settings->strict;
  femu_ps_registry_broker(svc->reg)->emulator_attributes = !settings->strict;
  if (settings->local_bearer_token != NULL) {
    size_t n = strlen(settings->local_bearer_token);
    svc->local_bearer_token = (char *)malloc(n + 1U);
    if (svc->local_bearer_token == NULL) {
      femu_ps_service_destroy(svc);
      return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
    }
    memcpy(svc->local_bearer_token, settings->local_bearer_token, n + 1U);
  }
  femu_ps_set_seed(svc->reg, settings->seed);
  /* daemon.rs:526 and `configured_pubsub_handle`: the numbers, then strict's enforcement and the grant rule. */
  if (settings->project_number_count > 0U &&
      !femu_ps_set_project_numbers(svc->reg, settings->project_numbers, settings->project_number_count, err)) {
    femu_ps_service_destroy(svc);
    return false;
  }
  if (settings->strict) femu_ps_set_dead_letter_iam_enforcement(svc->reg, true);
  femu_ps_set_dead_letter_grants_required(svc->reg, settings->dead_letter_grants_required);
  femu_ps_set_push_minimum_redelivery_interval(svc->reg, settings->push_minimum_redelivery_nanos);
  femu_ps_delivery_clock_init(&svc->delivery, start.logical, start.wall_nanos, start.still);
  return true;
}

void femu_ps_service_destroy(femu_ps_service_t *svc) {
  if (svc->reg != NULL) femu_ps_registry_free(svc->reg);
  if (svc->local_bearer_token != NULL) {
    /* The token is a secret: wipe it before the memory goes back. */
    volatile char *p = svc->local_bearer_token;
    while (*p != '\0') *p++ = '\0';
    free(svc->local_bearer_token);
  }
  memset(svc, 0, sizeof(*svc));
}

femu_ps_times_t femu_ps_service_times(femu_ps_service_t *svc, femu_ps_reading_t reading) {
  return femu_ps_delivery_clock_times(&svc->delivery, reading.logical, reading.wall_nanos, reading.still);
}

/* --- Admission (admission.rs) --- */

bool femu_ps_admit_max_messages(int64_t value, size_t *out, femu_ps_error_t *err) {
  if (!femu_ps_max_messages_ok(value)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                        "You have passed an invalid argument to the service (argument=max_messages).");
  }
  *out = (size_t)value;
  return true;
}

bool femu_ps_admit_ack_deadline(int64_t value, uint32_t *out, femu_ps_error_t *err) {
  if (!femu_ps_ack_deadline_admits(value)) {
    char text[160];
    (void)snprintf(text, sizeof(text),
                   "Invalid ack deadline given (ack_deadline=%lld). The ack deadline must be between 0 and 600 "
                   "seconds.",
                   (long long)value);
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, text);
  }
  *out = (uint32_t)value;
  return true;
}

bool femu_ps_admit_ack_ids(femu_arena_t *arena, const femu_slice_t *ids, size_t count, femu_slice_t *out,
                           femu_ps_error_t *err) {
  if (femu_ps_no_ack_ids(count)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "You have not specified an ack ID in the request.");
  }
  for (size_t i = 0U; i < count; i++) {
    char internal[FEMU_PS_ACK_INTERNAL_LEN + 1U];
    if (!femu_ps_ack_token_decode(ids[i], internal)) {
      femu_ps_buf_t m;
      femu_ps_buf_init(&m);
      femu_ps_buf_str(&m, "You have passed an invalid ack ID to the service (ack_id=");
      femu_ps_buf_slice(&m, ids[i]);
      femu_ps_buf_str(&m, ").");
      return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &m);
    }
    uint8_t *copy = (uint8_t *)femu_arena_alloc_aligned(arena, FEMU_PS_ACK_INTERNAL_LEN, 1U);
    if (copy == NULL) return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
    memcpy(copy, internal, FEMU_PS_ACK_INTERNAL_LEN);
    out[i] = femu_slice_from_bytes(copy, FEMU_PS_ACK_INTERNAL_LEN);
  }
  return true;
}

bool femu_ps_admit_message_count(size_t count, femu_ps_error_t *err) {
  uint32_t check = femu_ps_message_count_check(count);
  if (check == 1U) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                        "The value for message_count is too small. You passed 0 in the request, but the minimum value "
                        "is 1.");
  }
  if (check == 2U) {
    char text[160];
    (void)snprintf(text, sizeof(text),
                   "The value for message_count is too large. You passed %zu in the request, but the maximum value is "
                   "1000.",
                   count);
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, text);
  }
  return true;
}

bool femu_ps_admit_publish_request_size(uint64_t bytes, femu_ps_error_t *err) {
  uint32_t check = femu_ps_request_size_check(bytes);
  if (check == 1U) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Request payload size exceeds the limit: 10485760 bytes.");
  }
  if (check == 2U) {
    char text[160];
    (void)snprintf(text, sizeof(text),
                   "The value for request_size is too large. You passed %llu in the request, but the maximum value is "
                   "10000000.",
                   (unsigned long long)bytes);
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, text);
  }
  return true;
}

const char *femu_ps_missing_seek_target(bool strict) {
  if (strict) return "No target was specified in the SeekRequest. Must specify either a time or a snapshot.";
  return "seek requires a time or a snapshot";
}

/* --- Operations --- */

bool femu_ps_service_publish(femu_ps_service_t *svc, femu_slice_t topic, const femu_ps_message_t *messages,
                             size_t count, femu_ps_reading_t at, femu_ps_published_t *out, femu_ps_error_t *err) {
  if (femu_ps_strict_batch(svc->strict, count) && femu_ps_registry_topic_exists(svc->reg, topic)) {
    /* `publish_locked`: the topic, the count and each message's own error come before the batch rule. */
    for (size_t i = 0U; i < count; i++) {
      if (!femu_ps_message_validate(&messages[i], false, FEMU_PS_USER_PUBLISH, err)) return false;
    }
    for (size_t i = 1U; i < count; i++) {
      if (!femu_slice_eq(messages[i].ordering_key, messages[0].ordering_key)) {
        return femu_ps_fail(err, FEMU_PS_FAILED_PRECONDITION,
                            "In a single publish request, all messages must have no ordering key or they must all "
                            "have the same ordering key. [code=539b]");
      }
    }
  }
  if (svc->publish_prepared == NULL) return femu_ps_publish(svc->reg, topic, messages, count, at.logical, out, err);
  femu_ps_prepared_t *batch = NULL;
  if (!femu_ps_prepare_publish(svc->reg, topic, messages, count, NULL, FEMU_PS_USER_PUBLISH, at.logical, &batch, err)) return false;
  bool committed = svc->publish_prepared(svc->bridge_ctx, svc->reg, topic, batch, at.logical, out, err);
  femu_ps_prepared_free(batch);
  return committed;
}

bool femu_ps_service_pull(femu_ps_service_t *svc, femu_slice_t subscription, size_t max, bool separate_unkeyed,
                          femu_ps_reading_t at, femu_ps_pull_result_t *result, bool *report, femu_ps_error_t *err) {
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = max;
  request.separate_unkeyed = separate_unkeyed;
  return femu_ps_service_pull_admitted(svc, subscription, &request, at, result, report, err);
}

bool femu_ps_service_pull_admitted(femu_ps_service_t *svc, femu_slice_t subscription,
                                   const femu_ps_pull_request_t *request, femu_ps_reading_t at,
                                   femu_ps_pull_result_t *result, bool *report, femu_ps_error_t *err) {
  femu_ps_times_t times = femu_ps_service_times(svc, at);
  femu_ps_service_t *previous = femu_ps_forward_service;
  femu_ps_forward_service = svc;
  bool pulled = femu_ps_pull_forwarding(svc->reg, subscription, request, times, result, NULL, err);
  femu_ps_forward_service = previous;
  if (!pulled) return false;
  femu_ps_subscription_config_t config;
  femu_ps_error_t ignored;
  femu_ps_error_init(&ignored);
  *report = femu_ps_registry_get_subscription(svc->reg, subscription, &config, &ignored) &&
            config.has_dead_letter_policy;
  femu_ps_error_reset(&ignored);
  return true;
}

bool femu_ps_service_retain_outstanding(femu_ps_service_t *svc, femu_slice_t subscription, femu_slice_t *ack_ids,
                                        size_t *count, femu_ps_reading_t at, femu_ps_error_t *err) {
  return femu_ps_retain_outstanding_ack_ids(svc->reg, subscription, ack_ids, count, femu_ps_service_times(svc, at),
                                            err);
}

bool femu_ps_service_apply_stream_frame(femu_ps_service_t *svc, femu_slice_t subscription, const femu_slice_t *ack_ids,
                                        size_t ack_count, const femu_slice_t *modify_ids, const uint32_t *seconds,
                                        size_t modify_count, femu_ps_reading_t at, femu_ps_error_t *err) {
  if (femu_ps_frame_empty(ack_count, modify_count)) return true;
  femu_ps_times_t times = femu_ps_service_times(svc, at);
  bool ok = femu_ps_expire_lapsed(svc->reg, subscription, times, err) &&
            (ack_count == 0U || femu_ps_acknowledge(svc->reg, subscription, ack_ids, ack_count, NULL, err)) &&
            femu_ps_modify_ack_deadlines(svc->reg, subscription, modify_ids, seconds, modify_count, times, err);
  /* An ack can make room for a pending dead-letter transfer; the reference retries after every applied frame. */
  if (ok) femu_ps_service_retry_dead_letters(svc, at);
  return ok;
}

bool femu_ps_service_acknowledge(femu_ps_service_t *svc, femu_slice_t subscription, const femu_slice_t *ack_ids,
                                 size_t count, femu_ps_reading_t at, femu_ps_error_t *err) {
  femu_ps_times_t times = femu_ps_service_times(svc, at);
  if (!femu_ps_expire_lapsed(svc->reg, subscription, times, err)) return false;
  if (!femu_ps_acknowledge(svc->reg, subscription, ack_ids, count, NULL, err)) return false;
  femu_ps_service_retry_dead_letters(svc, at);
  return true;
}

bool femu_ps_service_modify_ack_deadline(femu_ps_service_t *svc, femu_slice_t subscription,
                                         const femu_slice_t *ack_ids, size_t count, uint32_t seconds,
                                         femu_ps_reading_t at, femu_ps_error_t *err) {
  femu_ps_times_t times = femu_ps_service_times(svc, at);
  if (!femu_ps_expire_lapsed(svc->reg, subscription, times, err)) return false;
  return femu_ps_modify_ack_deadline(svc->reg, subscription, ack_ids, count, seconds, times, err);
}

bool femu_ps_service_seek_to_time(femu_ps_service_t *svc, femu_slice_t subscription, int64_t time_nanos,
                                  femu_ps_reading_t at, femu_ps_error_t *err) {
  /* `seek_to_time` reads the logical clock only. */
  return femu_ps_seek_to_time(svc->reg, subscription, time_nanos, femu_ps_times_logical(at.logical), err);
}

bool femu_ps_service_seek_to_snapshot(femu_ps_service_t *svc, femu_slice_t subscription, femu_slice_t snapshot,
                                      femu_ps_reading_t at, femu_ps_error_t *err) {
  return femu_ps_seek_to_snapshot(svc->reg, subscription, snapshot, femu_ps_times_logical(at.logical), err);
}

void femu_ps_service_retry_dead_letters(femu_ps_service_t *svc, femu_ps_reading_t at) {
  if (svc->forwarding) return;
  svc->forwarding = true;
  femu_ps_error_t ignored;
  femu_ps_error_init(&ignored);
  femu_ps_service_t *previous = femu_ps_forward_service;
  femu_ps_forward_service = svc;
  (void)femu_ps_retry_pending_dead_letters(svc->reg, at.logical, NULL, &ignored);
  femu_ps_forward_service = previous;
  femu_ps_error_reset(&ignored);
  svc->forwarding = false;
}

void femu_ps_service_after_mode_change(femu_ps_service_t *svc, femu_slice_t subscription, femu_ps_reading_t at) {
  femu_ps_times_t times = femu_ps_service_times(svc, at);
  femu_ps_error_t ignored;
  femu_ps_error_init(&ignored);
  (void)femu_ps_convert_to_lease_clock(svc->reg, subscription, times, &ignored);
  femu_ps_error_reset(&ignored);
}

/* --- Wire topics --- */

static femu_slice_t arena_copy(femu_arena_t *arena, femu_slice_t s, bool *ok) {
  if (s.len == 0U) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *p = (uint8_t *)femu_arena_alloc_aligned(arena, s.len, 1U);
  if (p == NULL) {
    *ok = false;
    return femu_slice_from_bytes(NULL, 0U);
  }
  memcpy(p, s.ptr, s.len);
  return femu_slice_from_bytes(p, s.len);
}

/* The pairs of a normalized map<string, string> (key order). */
static bool map_pairs(femu_arena_t *arena, const femu_ps_pb_msg_t *msg, uint32_t field, const femu_ps_attr_t **out,
                      size_t *count) {
  uint32_t n = femu_ps_pb_count(msg, field);
  femu_ps_attr_t *pairs = (femu_ps_attr_t *)femu_arena_calloc(arena, (size_t)n + 1U, sizeof(femu_ps_attr_t));
  if (pairs == NULL) return false;
  for (uint32_t i = 0U; i < n; i++) {
    const femu_ps_pb_entry_t *e = femu_ps_pb_entry(msg, field, i);
    pairs[i].key = e->key;
    pairs[i].value = e->value.bytes;
  }
  *out = pairs;
  *count = n;
  return true;
}

static bool repeated_strings(femu_arena_t *arena, const femu_ps_pb_msg_t *msg, uint32_t field,
                             const femu_slice_t **out, size_t *count) {
  uint32_t n = msg != NULL ? femu_ps_pb_count(msg, field) : 0U;
  femu_slice_t *items = (femu_slice_t *)femu_arena_calloc(arena, (size_t)n + 1U, sizeof(femu_slice_t));
  if (items == NULL) return false;
  for (uint32_t i = 0U; i < n; i++) items[i] = femu_ps_pb_item_str(msg, field, i);
  *out = items;
  *count = n;
  return true;
}

static femu_ps_schema_settings_t read_schema_settings(const femu_ps_pb_msg_t *topic) {
  const femu_ps_pb_msg_t *m = femu_ps_pb_sub(topic, FEMU_PS_PB_TOPIC__SCHEMA_SETTINGS);
  if (!m) return (femu_ps_schema_settings_t){0};
  int encoding = (int)femu_ps_pb_i64(m, FEMU_PS_PB_SCHEMA_SETTINGS__ENCODING);
  return (femu_ps_schema_settings_t){femu_ps_pb_str(m, FEMU_PS_PB_SCHEMA_SETTINGS__SCHEMA),
      femu_ps_pb_str(m, FEMU_PS_PB_SCHEMA_SETTINGS__FIRST_REVISION_ID),
      femu_ps_pb_str(m, FEMU_PS_PB_SCHEMA_SETTINGS__LAST_REVISION_ID),
      encoding || !femu_ps_pb_str(m, FEMU_PS_PB_SCHEMA_SETTINGS__SCHEMA).len ? encoding : 1};
}

bool femu_ps_topic_from_pb(femu_arena_t *arena, const femu_ps_pb_msg_t *topic, bool strict, femu_ps_topic_t *out,
                           femu_ps_error_t *err) {
  memset(out, 0, sizeof(*out));
  if (!femu_ps_pb_validate_topic_options(topic, strict, err)) return false;
  out->schema = read_schema_settings(topic);
  out->name = femu_ps_pb_str(topic, FEMU_PS_PB_TOPIC__NAME);
  if (!map_pairs(arena, topic, FEMU_PS_PB_TOPIC__LABELS, &out->labels, &out->label_count)) {
    return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
  }
  /* `validate_labels` (strict) walks the map in key order; a decoded map is already sorted. */
  uint64_t checked = femu_ps_labels_to_check(strict, out->label_count);
  for (size_t i = 0U; i < checked; i++) {
    if (!femu_ps_label_validate(out->labels[i].key, out->labels[i].value, err)) return false;
  }
  const femu_ps_pb_msg_t *retention = femu_ps_pb_sub(topic, FEMU_PS_PB_TOPIC__MESSAGE_RETENTION_DURATION);
  if (retention != NULL) {
    femu_ps_pb_time_t d;
    if (!femu_ps_pb_duration_read(retention, false, &d, err)) return false;
    out->has_message_retention = true;
    out->message_retention.seconds = d.seconds;
    out->message_retention.nanos = d.nanos;
  }
  const femu_ps_pb_msg_t *policy = femu_ps_pb_sub(topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY);
  if (policy != NULL) {
    out->has_storage_policy = true;
    if (!repeated_strings(arena, policy, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ALLOWED_PERSISTENCE_REGIONS,
                          &out->allowed_persistence_regions, &out->region_count)) {
      return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
    }
    out->enforce_in_transit = femu_ps_pb_bool(policy, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ENFORCE_IN_TRANSIT);
  }
  out->kms_key_name = femu_ps_pb_str(topic, FEMU_PS_PB_TOPIC__KMS_KEY_NAME);
  if (!map_pairs(arena, topic, FEMU_PS_PB_TOPIC__TAGS, &out->tags, &out->tag_count)) {
    return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
  }
  return true;
}

static bool path_is(femu_slice_t path, const char *want) { return femu_slice_eq(path, femu_slice_from_cstr(want)); }

bool femu_ps_topic_update_from_mask(femu_arena_t *arena, const femu_ps_registry_t *reg, femu_slice_t name,
                                    const femu_ps_pb_msg_t *topic, const femu_ps_pb_msg_t *field_mask,
                                    femu_ps_topic_update_t *out, bool *supported, femu_ps_error_t *err) {
  memset(out, 0, sizeof(*out));
  *supported = false;
  uint32_t n = field_mask != NULL ? femu_ps_pb_count(field_mask, FEMU_PS_PB_FIELD_MASK__PATHS) : 0U;
  if (n == 0U) return true;
  uint32_t bits = 0U, schema_mask = 0U;
  for (uint32_t i = 0U; i < n; i++) {
    femu_slice_t path = femu_ps_pb_item_str(field_mask, FEMU_PS_PB_FIELD_MASK__PATHS, i);
    uint32_t selected = femu_ps_schema_mask(path);
    if (selected) {
      schema_mask |= selected;
      continue;
    }
    if (femu_ps_word_message_retention_duration(path.ptr, path.len)) {
      out->set_message_retention = true;
      continue;
    }
    uint32_t bit = femu_ps_topic_mask_bit(path_is(path, "labels"), path_is(path, "kms_key_name"),
                                          path_is(path, "message_storage_policy"),
                                          path_is(path, "message_storage_policy.allowed_persistence_regions"),
                                          path_is(path, "message_storage_policy.enforce_in_transit"));
    if (bit == 0U) return true;
    bits |= bit;
  }
  if (schema_mask) {
    femu_ps_schema_settings_t requested = read_schema_settings(topic);
    out->set_schema = true;
    if (schema_mask != 15U) {
      femu_ps_topic_t stored;
      if (!femu_ps_registry_get_topic(reg, name, &stored, err)) return false;
      out->schema = stored.schema;
    }
    if (schema_mask & 1U) out->schema.name = requested.name;
    if (schema_mask & 2U) out->schema.encoding = requested.encoding;
    if (schema_mask & 4U) out->schema.first = requested.first;
    if (schema_mask & 8U) out->schema.last = requested.last;
  }
  bool labels = (bits & 1U) != 0U, kms = (bits & 2U) != 0U, regions = (bits & 8U) != 0U, enforce = (bits & 16U) != 0U;
  *supported = true;
  bool ok = true;
  if (labels) {
    out->set_labels = true;
    ok = map_pairs(arena, topic, FEMU_PS_PB_TOPIC__LABELS, &out->labels, &out->label_count);
  }
  if (out->set_message_retention) {
    const femu_ps_pb_msg_t *duration = femu_ps_pb_sub(topic, FEMU_PS_PB_TOPIC__MESSAGE_RETENTION_DURATION);
    if (duration != NULL) {
      femu_ps_pb_time_t d;
      if (!femu_ps_pb_duration_read(duration, false, &d, err)) return false;
      out->has_message_retention = true;
      out->message_retention = (femu_ps_duration_t){d.seconds, d.nanos};
    }
  }
  if (kms) {
    out->set_kms_key_name = true;
    out->kms_key_name = femu_ps_pb_str(topic, FEMU_PS_PB_TOPIC__KMS_KEY_NAME);
  }
  const femu_ps_pb_msg_t *requested = femu_ps_pb_sub(topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY);
  uint32_t storage = femu_ps_storage_update(ok, bits);
  if (storage == 1U) {
    out->set_storage_policy = true;
    out->has_storage_policy = requested != NULL;
    if (requested != NULL) {
      ok = repeated_strings(arena, requested, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ALLOWED_PERSISTENCE_REGIONS,
                            &out->allowed_persistence_regions, &out->region_count);
      out->enforce_in_transit = femu_ps_pb_bool(requested, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ENFORCE_IN_TRANSIT);
    }
  } else if (storage == 2U) {
    /* `topic_storage_policy`: the stored policy, or NOT_FOUND. Its strings are copied, since the update replaces
     * the storage they live in. */
    femu_ps_topic_t stored;
    if (!femu_ps_registry_get_topic(reg, name, &stored, err)) return false;
    out->set_storage_policy = true;
    out->has_storage_policy = true;
    uint32_t source = femu_ps_regions_source(regions, stored.has_storage_policy, stored.region_count);
    if (source == 1U) {
      ok = repeated_strings(arena, requested, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ALLOWED_PERSISTENCE_REGIONS,
                            &out->allowed_persistence_regions, &out->region_count);
    } else if (source == 2U) {
      femu_slice_t *copy = (femu_slice_t *)femu_arena_calloc(arena, stored.region_count, sizeof(femu_slice_t));
      ok = copy != NULL;
      for (size_t i = 0U; ok && i < stored.region_count; i++) {
        copy[i] = arena_copy(arena, stored.allowed_persistence_regions[i], &ok);
      }
      out->allowed_persistence_regions = copy;
      out->region_count = stored.region_count;
    }
    out->enforce_in_transit = femu_ps_enforce_in_transit(
        enforce, requested != NULL,
        requested != NULL && femu_ps_pb_bool(requested, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ENFORCE_IN_TRANSIT),
        stored.has_storage_policy, stored.enforce_in_transit);
  }
  if (!ok) return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
  return true;
}
