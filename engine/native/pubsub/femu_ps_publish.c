#include "femu_ps_schema.h"
#include "femu_ps_numbers.h"
#include "femu_ps_delivery.h"
#include "femu_ps_dead_letter.h"
#include "femu_ps_snapshot.h"
#include "femu_ps_flow_rules.h"
#include "femu_ps_registry_rules.h"
#include "femu_snapshot_bytes.h"

/* The publish and deliver half of `PubSubState` (state.rs:2041-2705) over the registry of PS-3: publication in two
 * steps (prepare, commit), and pull, acknowledge and deadline changes by subscription name. */

#include <stdlib.h>
#include <string.h>

/* --- Small helpers --- */

/* memcmp's sign over the shorter length, as -1, 0 or 1. */
static int32_t memcmp_sign(femu_slice_t a, femu_slice_t b) {
  size_t n = a.len < b.len ? a.len : b.len;
  return femu_ps_order_of(n > 0U ? memcmp(a.ptr, b.ptr, n) : 0, 0U, 0U);
}

static bool slice_eq(femu_slice_t a, femu_slice_t b) {
  return femu_ps_same_bytes(a.len, b.len, (a.len == b.len && a.len != 0U) ? memcmp(a.ptr, b.ptr, a.len) : 0);
}

/* "<kind> <name> not found". The reference only ever holds parsed names; a name that could not be one (a control
 * character, a space, a byte outside ASCII) is not echoed, so it reaches no log line or response. */
static bool fail_not_found(femu_ps_error_t *err, const char *kind, femu_slice_t name) {
  bool printable = femu_ps_name_printable(name.ptr, name.len);
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, kind);
  if (printable) {
    femu_ps_buf_str(&m, " ");
    femu_ps_buf_slice(&m, name);
  }
  femu_ps_buf_str(&m, " not found");
  return femu_ps_fail_buf(err, FEMU_PS_NOT_FOUND, &m);
}

static bool find_sub(const femu_ps_registry_t *reg, femu_slice_t name, femu_ps_sub_ref_t *ref, femu_ps_error_t *err) {
  return femu_ps_registry_sub_ref(reg, name, ref) || fail_not_found(err, "subscription", name);
}

/* --- Registry-wide settings --- */

void femu_ps_set_seed(femu_ps_registry_t *reg, uint64_t seed) {
  femu_ps_broker_t *broker = femu_ps_registry_broker(reg);
  int64_t push_minimum = broker->push_minimum_nanos;
  femu_ps_broker_init(broker, seed);
  broker->push_minimum_nanos = push_minimum;
}

void femu_ps_set_push_minimum_redelivery_interval(femu_ps_registry_t *reg, int64_t nanos) {
  nanos = femu_ps_nonnegative_nanos(nanos);
  femu_ps_registry_broker(reg)->push_minimum_nanos = nanos;
  size_t count = femu_ps_registry_subscription_count(reg);
  for (size_t i = 0U; i < count; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    femu_ps_sub_set_push_minimum(ref.state, nanos);
  }
}

int64_t femu_ps_push_minimum_redelivery_interval(const femu_ps_registry_t *reg) {
  return femu_ps_registry_broker(reg)->push_minimum_nanos;
}

/* --- Publication --- */

struct femu_ps_prepared {
  uint8_t *topic; /* the topic's full name */
  size_t topic_len;
  uint64_t topic_incarnation;
  uint64_t initial_counter;
  uint64_t next_counter;
  femu_ps_stored_t **messages;
  size_t count;
  /* The admission: the names of the topic's subscriptions, then of its snapshots, as they were at preparation. */
  femu_slice_t *names;
  size_t subscription_count;
  size_t snapshot_count;
  uint8_t *name_bytes;
  uint64_t snapshot_total; /* the snapshots' retained bytes after the commit (`snapshot_total_bytes`) */
};

void femu_ps_published_init(femu_ps_published_t *published) {
  published->messages = NULL;
  published->count = 0U;
}

void femu_ps_published_free(femu_ps_published_t *published) {
  for (size_t i = 0U; i < published->count; i++) femu_ps_stored_release(published->messages[i]);
  free(published->messages);
  femu_ps_published_init(published);
}

femu_ps_stored_t *const *femu_ps_prepared_messages(const femu_ps_prepared_t *prepared, size_t *count) {
  *count = prepared->count;
  return prepared->messages;
}

void femu_ps_prepared_free(femu_ps_prepared_t *prepared) {
  if (prepared == NULL) return;
  for (size_t i = 0U; i < prepared->count; i++) femu_ps_stored_release(prepared->messages[i]);
  free(prepared->messages);
  free(prepared->names);
  free(prepared->name_bytes);
  free(prepared->topic);
  free(prepared);
}

static int slice_cmp(const void *a, const void *b) {
  const femu_slice_t *x = a;
  const femu_slice_t *y = b;
  return femu_ps_order_of(memcmp_sign(*x, *y), x->len, y->len);
}

/* state.rs:2120: every chosen id is non-empty and no two are equal. */
static bool chosen_ids_ok(const femu_slice_t *ids, size_t count, femu_ps_error_t *err) {
  static const char kMessage[] = "a message identifier must be non-empty and unique within one publication";
  bool any_empty = false;
  for (size_t i = 0U; i < count; i++) any_empty = any_empty || ids[i].len == 0U;
  switch (femu_ps_chosen_ids_plan(any_empty, count, sizeof(femu_slice_t))) {
  case 0U: return true;
  case 1U: return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, kMessage);
  case 2U: return femu_ps_fail_oom(err);
  default: break;
  }
  femu_slice_t *sorted = femu_ps_alloc(count * sizeof(femu_slice_t));
  if (sorted == NULL) return femu_ps_fail_oom(err);
  memcpy(sorted, ids, count * sizeof(femu_slice_t));
  qsort(sorted, count, sizeof(femu_slice_t), slice_cmp);
  bool distinct = true;
  for (size_t i = 1U; i < count && distinct; i++) distinct = !slice_eq(sorted[i - 1U], sorted[i]);
  free(sorted);
  return distinct || femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, kMessage);
}

/* Whether the subscription behind `ref` is a member of `topic`'s set (`topic_subs`, function-owned ones included). */
static bool sub_of_topic(const femu_ps_sub_ref_t *ref, femu_slice_t topic) {
  return femu_ps_topic_member(ref->attached, ref->attached && slice_eq(ref->config->topic, topic));
}

/* The capacity half of `publish_admission` (state.rs:2059-2083): every subscription of the topic that is not
 * function-owned has room for the messages its filter admits. Changes nothing. */
static bool admit_capacity(const femu_ps_registry_t *reg, femu_slice_t topic, femu_ps_stored_t *const *messages,
                           size_t count, femu_ps_error_t *err) {
  size_t subs = femu_ps_registry_subscription_count(reg);
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (!femu_ps_fans_out(sub_of_topic(&ref, topic), ref.function_owned)) continue;
    if (!femu_ps_sub_ensure_enqueue_capacity(ref.state, ref.config, messages, count, ref.filter, err)) return false;
  }
  return true;
}

/* Copies the names of the topic's subscriptions and snapshots into `prepared`. */
static bool record_admission(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_names_t *snapshots,
                             femu_ps_prepared_t *prepared) {
  size_t subs = femu_ps_registry_subscription_count(reg);
  size_t names = snapshots->count;
  size_t bytes = 0U;
  for (size_t i = 0U; i < snapshots->count; i++) bytes = (size_t)scope_bytes_add(bytes, snapshots->items[i].len);
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (!sub_of_topic(&ref, topic)) continue;
    names++;
    bytes = (size_t)scope_bytes_add(bytes, ref.config->name.len);
  }
  prepared->names = femu_ps_alloc((size_t)femu_ps_sat_mul(femu_ps_alloc_size(names), sizeof(femu_slice_t)));
  prepared->name_bytes = femu_ps_alloc((size_t)femu_ps_alloc_size(bytes));
  if (prepared->names == NULL || prepared->name_bytes == NULL) return false;
  uint8_t *cursor = prepared->name_bytes;
  size_t at = 0U;
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (!sub_of_topic(&ref, topic)) continue;
    memcpy(cursor, ref.config->name.ptr, ref.config->name.len);
    prepared->names[at++] = femu_slice_from_bytes(cursor, ref.config->name.len);
    cursor += ref.config->name.len;
  }
  prepared->subscription_count = at;
  for (size_t i = 0U; i < snapshots->count; i++) {
    memcpy(cursor, snapshots->items[i].ptr, snapshots->items[i].len);
    prepared->names[at++] = femu_slice_from_bytes(cursor, snapshots->items[i].len);
    cursor += snapshots->items[i].len;
  }
  prepared->snapshot_count = snapshots->count;
  return true;
}

/* Add server-owned attributes after request validation. stored_new makes an owned, sorted copy. */
static femu_ps_stored_t *store_with_schema(const femu_ps_message_t *message, femu_slice_t id, int64_t now,
                                           femu_ps_schema_settings_t settings, femu_slice_t revision) {
  femu_ps_attr_t attrs[FEMU_PS_MAX_FORWARDED_ATTRIBUTES + 3U];
  attrs[0] = (femu_ps_attr_t){femu_slice_from_cstr("googclient_schemaname"), settings.name};
  attrs[1] = (femu_ps_attr_t){femu_slice_from_cstr("googclient_schemarevisionid"), revision};
  attrs[2] = (femu_ps_attr_t){femu_slice_from_cstr("googclient_schemaencoding"),
                              femu_slice_from_cstr(settings.encoding == 2 ? "BINARY" : "JSON")};
  femu_ps_message_t copy = *message;
  copy.attrs = attrs;
  copy.attr_count = 3U;
  for (size_t i = 0; i < message->attr_count; i++) {
    femu_slice_t key = message->attrs[i].key;
    if (!slice_eq(key, attrs[0].key) && !slice_eq(key, attrs[1].key) && !slice_eq(key, attrs[2].key))
      attrs[copy.attr_count++] = message->attrs[i];
  }
  return femu_ps_stored_new(&copy, id, now);
}

bool femu_ps_prepare_publish(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages,
                             size_t count, const femu_slice_t *chosen_ids, femu_ps_publish_origin_t origin,
                             int64_t now_nanos, femu_ps_prepared_t **out, femu_ps_error_t *err) {
  *out = NULL;
  if (chosen_ids != NULL && !chosen_ids_ok(chosen_ids, count, err)) return false;
  femu_ps_topic_t found;
  if (!femu_ps_registry_topic_exists(reg, topic)) return fail_not_found(err, "topic", topic);
  if (!femu_ps_registry_get_topic(reg, topic, &found, err)) return false;
  if (!femu_ps_publish_count_ok(count)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "a publish request carries at most 1000 messages");
  }
  for (size_t i = 0U; i < count; i++) {
    if (!femu_ps_message_validate(&messages[i], femu_ps_registry_broker(reg)->emulator_attributes, origin, err)) return false;
  }
  femu_slice_t revision = {0};
  if (found.schema.name.len &&
      !femu_ps_schema_publish(reg, found.schema, messages, count, &revision, err))
    return false;
  /* The snapshots of the topic, after those that expired were dropped (state.rs:2157). */
  femu_ps_names_t snapshots;
  if (!femu_ps_registry_list_topic_snapshots(reg, topic, now_nanos, &snapshots, err)) return false;

  femu_ps_broker_t *broker = femu_ps_registry_broker(reg);
  bool ok = false;
  femu_ps_prepared_t *prepared = femu_ps_alloc(sizeof(*prepared));
  if (prepared == NULL) {
    femu_ps_fail_oom(err);
    goto done;
  }
  memset(prepared, 0, sizeof(*prepared));
  prepared->topic = femu_ps_alloc(topic.len);
  prepared->messages = femu_ps_alloc((count == 0U ? 1U : count) * sizeof(*prepared->messages));
  if (prepared->topic == NULL || prepared->messages == NULL) {
    femu_ps_fail_oom(err);
    goto done;
  }
  memcpy(prepared->topic, topic.ptr, topic.len);
  prepared->topic_len = topic.len;
  prepared->topic_incarnation = found.incarnation;
  prepared->initial_counter = broker->message_counter;
  prepared->next_counter = broker->message_counter;
  for (size_t i = 0U; i < count; i++) {
    char numbered[FEMU_PS_MESSAGE_ID_LEN + 1U];
    femu_slice_t id;
    if (chosen_ids != NULL) {
      id = chosen_ids[i];
    } else {
      /* The broker owns the counters 1..=5 * 10^12; the ids repeat after that. */
      if (!femu_ps_message_counter_next(prepared->next_counter, FEMU_PS_MESSAGE_ID_SPAN, &prepared->next_counter)) {
        femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "Pub/Sub message identifier space exhausted");
        goto done;
      }
      femu_ps_message_id(prepared->next_counter, numbered);
      id = femu_slice_from_bytes((const uint8_t *)numbered, FEMU_PS_MESSAGE_ID_LEN);
    }
    femu_ps_stored_t *stored = revision.len ? store_with_schema(&messages[i], id, now_nanos, found.schema, revision)
                                            : femu_ps_stored_new(&messages[i], id, now_nanos);
    if (stored == NULL) {
      femu_ps_fail_oom(err);
      goto done;
    }
    stored->schema_attributes = revision.len != 0;
    prepared->messages[prepared->count++] = stored;
  }
  if (!admit_capacity(reg, topic, prepared->messages, prepared->count, err)) goto done;
  if (!femu_ps_registry_snapshot_publish_total(reg, topic, prepared->messages, prepared->count,
                                               &prepared->snapshot_total, err)) {
    goto done;
  }
  if (!record_admission(reg, topic, &snapshots, prepared)) {
    femu_ps_fail_oom(err);
    goto done;
  }
  ok = true;

done:
  femu_ps_names_free(&snapshots);
  if (ok) {
    *out = prepared;
  } else {
    femu_ps_prepared_free(prepared);
  }
  return ok;
}

/* Whether the topic's subscriptions and snapshots are the ones the preparation saw (state.rs:2227). */
static bool admission_unchanged(const femu_ps_registry_t *reg, const femu_ps_prepared_t *prepared, femu_slice_t topic,
                                const femu_ps_names_t *snapshots) {
  size_t subs = femu_ps_registry_subscription_count(reg);
  size_t at = 0U;
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (!sub_of_topic(&ref, topic)) continue;
    if (!femu_ps_admission_name(at, prepared->subscription_count,
                                at < prepared->subscription_count && slice_eq(prepared->names[at], ref.config->name))) {
      return false;
    }
    at++;
  }
  if (!femu_ps_admission_counts(at, prepared->subscription_count, snapshots->count, prepared->snapshot_count)) return false;
  for (size_t i = 0U; i < snapshots->count; i++) {
    if (!slice_eq(prepared->names[at + i], snapshots->items[i])) return false;
  }
  return true;
}

bool femu_ps_commit_prepared(femu_ps_registry_t *reg, const femu_ps_prepared_t *prepared, int64_t now_nanos,
                             femu_ps_published_t *out, femu_ps_error_t *err) {
  femu_slice_t topic = femu_slice_from_bytes(prepared->topic, prepared->topic_len);
  femu_ps_broker_t *broker = femu_ps_registry_broker(reg);
  femu_ps_topic_t found;
  if (!femu_ps_registry_topic_exists(reg, topic)) return fail_not_found(err, "topic", topic);
  if (!femu_ps_registry_get_topic(reg, topic, &found, err)) return false;
  if (!femu_ps_publication_current(found.incarnation, prepared->topic_incarnation, broker->message_counter,
                                   prepared->initial_counter)) {
    return femu_ps_fail(err, FEMU_PS_FAILED_PRECONDITION, "the prepared Pub/Sub publication is no longer current");
  }
  if (!admit_capacity(reg, topic, prepared->messages, prepared->count, err)) return false;
  uint64_t snapshot_total = 0U;
  if (!femu_ps_registry_snapshot_publish_total(reg, topic, prepared->messages, prepared->count, &snapshot_total, err)) {
    return false;
  }
  /* The messages were published at the preparation; no snapshot can have expired between then and that instant. */
  int64_t publish_time = femu_ps_publish_time(prepared->count, prepared->count > 0U ? prepared->messages[0]->publish_nanos : 0,
                                              now_nanos);
  femu_ps_names_t snapshots;
  if (!femu_ps_registry_list_topic_snapshots(reg, topic, publish_time, &snapshots, err)) return false;
  bool unchanged = admission_unchanged(reg, prepared, topic, &snapshots) && snapshot_total == prepared->snapshot_total;
  femu_ps_names_free(&snapshots);
  if (!unchanged) {
    return femu_ps_fail(err, FEMU_PS_FAILED_PRECONDITION, "the Pub/Sub publication admission changed before commit");
  }

  /* Memory for every append and for the caller's list first: from here on the publication reaches every
   * subscription that admits it, or none. */
  femu_ps_stored_t **list = NULL;
  if (out != NULL && prepared->count > 0U) {
    list = femu_ps_alloc(prepared->count * sizeof(*list));
    if (list == NULL) return femu_ps_fail_oom(err);
  }
  size_t subs = femu_ps_registry_subscription_count(reg);
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (!femu_ps_fans_out(sub_of_topic(&ref, topic), ref.function_owned)) continue;
    if (!femu_ps_sub_reserve(ref.state, prepared->count, err)) {
      free(list);
      return false;
    }
  }
  if (!femu_ps_registry_snapshot_reserve(reg, topic, prepared->count, err)) {
    free(list);
    return false;
  }

  femu_ps_times_t times = femu_ps_times_logical(publish_time);
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (!femu_ps_fans_out(sub_of_topic(&ref, topic), ref.function_owned)) continue;
    for (size_t k = 0U; k < prepared->count; k++) {
      femu_ps_stored_t *stored = prepared->messages[k];
      bool matches = ref.filter == NULL || femu_ps_filter_matches(ref.filter, stored->message.attrs, stored->message.attr_count);
      if (!femu_ps_filter_admits(ref.filter != NULL, matches)) continue;
      /* Room and memory were both secured above: this cannot fail. */
      (void)femu_ps_sub_enqueue(ref.state, ref.config, stored, times, NULL);
    }
  }
  femu_ps_registry_snapshot_retain(reg, topic, prepared->messages, prepared->count, prepared->snapshot_total);
  broker->message_counter = prepared->next_counter;
  if (out != NULL) {
    for (size_t k = 0U; k < prepared->count; k++) list[k] = femu_ps_stored_retain(prepared->messages[k]);
    out->messages = list;
    out->count = prepared->count;
  }
  return true;
}

static bool publish(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages, size_t count,
                    const femu_slice_t *chosen_ids, int64_t now_nanos, femu_ps_published_t *out,
                    femu_ps_error_t *err) {
  femu_ps_prepared_t *prepared = NULL;
  if (!femu_ps_prepare_publish(reg, topic, messages, count, chosen_ids, FEMU_PS_USER_PUBLISH, now_nanos, &prepared, err)) return false;
  bool ok = femu_ps_commit_prepared(reg, prepared, now_nanos, out, err);
  femu_ps_prepared_free(prepared);
  return ok;
}

bool femu_ps_publish(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages, size_t count,
                     int64_t now_nanos, femu_ps_published_t *out, femu_ps_error_t *err) {
  return publish(reg, topic, messages, count, NULL, now_nanos, out, err);
}

bool femu_ps_publish_with_message_ids(femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages,
                                      const femu_slice_t *message_ids, size_t count, int64_t now_nanos,
                                      femu_ps_published_t *out, femu_ps_error_t *err) {
  static const femu_slice_t kNone = {NULL, 0U};
  return publish(reg, topic, messages, count, message_ids != NULL ? message_ids : &kNone, now_nanos, out, err);
}

/* --- Delivery by subscription name --- */

static size_t broker_ack_id(void *ctx, char out[FEMU_PS_ACK_ID_LEN]) {
  char id[FEMU_PS_ACK_ID_LEN + 1U];
  femu_ps_broker_next_ack_id(ctx, id);
  memcpy(out, id, FEMU_PS_ACK_ID_LEN);
  return FEMU_PS_ACK_ID_LEN;
}

bool femu_ps_pull(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_ps_pull_request_t *request,
                  femu_ps_times_t times, femu_ps_pull_result_t *result, femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  /* Redeliver anything whose deadline lapsed before this pull. */
  femu_ps_sub_expire_deadlines(ref.state, ref.config, times);
  femu_ps_pull_options_t options;
  memset(&options, 0, sizeof(options));
  options.max = request->max;
  /* state.rs:2501: the policy limits the attempts only while forwarding is authorized. */
  options.forwarding_authorized = ref.config->has_dead_letter_policy &&
                                  femu_ps_dead_letter_authorized(reg, subscription, ref.config->dead_letter_topic);
  options.separate_unkeyed = request->separate_unkeyed;
  options.has_ack_deadline = request->has_ack_deadline;
  options.ack_deadline_nanos = request->ack_deadline_nanos;
  options.next_ack_id = broker_ack_id;
  options.ack_id_ctx = femu_ps_registry_broker(reg);
  options.admit = request->admit;
  options.admit_ctx = request->admit_ctx;
  options.grpc = request->grpc;
  options.grpc_strict = request->grpc_strict;
  options.grpc_properties = request->grpc_properties;
  options.grpc_ordered = request->grpc_ordered;
  return femu_ps_sub_pull(ref.state, ref.config, times, &options, result, err);
}

bool femu_ps_acknowledge(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids, size_t count,
                         size_t *acked, femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  size_t done = femu_ps_sub_acknowledge(ref.state, ack_ids, count);
  if (acked != NULL) *acked = done;
  return true;
}

bool femu_ps_modify_ack_deadline(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids,
                                 size_t count, uint32_t seconds, femu_ps_times_t times, femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  for (size_t i = 0U; i < count; i++) femu_ps_sub_modify_ack_deadline(ref.state, ref.config, ack_ids[i], seconds, times);
  return true;
}

bool femu_ps_modify_ack_deadlines(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_slice_t *ack_ids,
                                  const uint32_t *seconds, size_t count, femu_ps_times_t times, femu_ps_error_t *err) {
  /* A frame with no change does not look the subscription up (state.rs:2640). */
  if (femu_ps_frame_empty(0U, count)) return true;
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  for (size_t i = 0U; i < count; i++) {
    femu_ps_sub_modify_ack_deadline(ref.state, ref.config, ack_ids[i], seconds[i], times);
  }
  return true;
}

bool femu_ps_retain_outstanding_ack_ids(femu_ps_registry_t *reg, femu_slice_t subscription, femu_slice_t *ack_ids,
                                        size_t *count, femu_ps_times_t times, femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  femu_ps_sub_expire_deadlines(ref.state, ref.config, times);
  size_t kept = 0U;
  for (size_t i = 0U; i < *count; i++) {
    if (femu_ps_sub_is_outstanding(ref.state, ack_ids[i])) ack_ids[kept++] = ack_ids[i];
  }
  *count = kept;
  return true;
}

bool femu_ps_expire_lapsed(femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_times_t times,
                           femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  femu_ps_sub_expire_deadlines(ref.state, ref.config, times);
  return true;
}

void femu_ps_expire_all(femu_ps_registry_t *reg, femu_ps_times_t times) {
  femu_ps_registry_expire_snapshots(reg, times.logical);
  size_t count = femu_ps_registry_subscription_count(reg);
  for (size_t i = 0U; i < count; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    femu_ps_sub_expire_deadlines(ref.state, ref.config, times);
  }
}

bool femu_ps_convert_to_lease_clock(femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_times_t times,
                                    femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  femu_ps_sub_convert_to_lease_clock(ref.state, ref.config, times);
  return true;
}

bool femu_ps_complete_dead_letter(femu_ps_registry_t *reg, femu_slice_t subscription, femu_slice_t message_id,
                                  bool *completed, femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  *completed = femu_ps_sub_complete_forward(ref.state, message_id);
  return true;
}

bool femu_ps_next_deadline(const femu_ps_registry_t *reg, femu_ps_times_t times, int64_t *delivery_nanos) {
  bool found = false;
  int64_t earliest = 0;
  size_t count = femu_ps_registry_subscription_count(reg);
  for (size_t i = 0U; i < count; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    femu_ps_stamp_t next;
    next.clock = femu_ps_sub_lease_clock(ref.config);
    if (!femu_ps_sub_next_pull_deadline(ref.state, ref.config, times, &next.at)) continue;
    int64_t at = femu_ps_stamp_on(next, times, FEMU_PS_CLOCK_DELIVERY);
    earliest = femu_ps_earlier_deadline(found, earliest, at);
    found = true;
  }
  if (found) *delivery_nanos = earliest;
  return found;
}

bool femu_ps_snapshot_source(const femu_ps_registry_t *reg, femu_slice_t subscription, femu_ps_snapshot_source_t *out,
                             femu_ps_error_t *err) {
  femu_ps_sub_ref_t ref;
  if (!find_sub(reg, subscription, &ref, err)) return false;
  out->oldest_unacked_publish_nanos = 0;
  out->has_oldest_unacked = femu_ps_sub_oldest_unacked_publish_time(ref.state, &out->oldest_unacked_publish_nanos);
  return true;
}

/* --- Test hooks --- */

#ifdef FEMU_TEST_ALLOC_COUNTERS
void femu_ps_debug_set_message_counter(femu_ps_registry_t *reg, uint64_t counter) {
  femu_ps_registry_broker(reg)->message_counter = counter;
}

uint64_t femu_ps_debug_message_counter(const femu_ps_registry_t *reg) {
  return femu_ps_registry_broker(reg)->message_counter;
}
#endif
