#include "femu_ps_dead_letter.h"

/* Dead-letter forwarding over the registry (femu_ps_dead_letter.h). The transfer state itself (a pending forward, its
 * attempts, its release) lives in femu_ps_delivery.c; this file decides who may forward, builds the copy, publishes it
 * and completes the source. */

/* --- C-with-PAL kernels --- */

bool femu_ps_dead_letter_exhausted(bool has_limit, uint32_t attempt, uint32_t limit)
  _ensures(return == (has_limit && attempt >= limit))
{
  return has_limit && attempt >= limit;
}

uint32_t femu_ps_fraction_digits(uint32_t nanos)
  _requires(nanos < 1000000000U)
  _ensures(return <= 9U)
  _ensures(nanos == 0U ==> return == 0U)
  _ensures(nanos != 0U ==> return >= 1U)
  _ensures(nanos % 10U != 0U ==> return == 9U)
  _ensures((nanos % 10U == 0U && nanos % 100U != 0U) ==> return == 8U)
  _ensures((nanos % 100U == 0U && nanos % 1000U != 0U) ==> return == 7U)
  _ensures((nanos % 1000U == 0U && nanos % 10000U != 0U) ==> return == 6U)
  _ensures((nanos % 10000U == 0U && nanos % 100000U != 0U) ==> return == 5U)
  _ensures((nanos % 100000U == 0U && nanos % 1000000U != 0U) ==> return == 4U)
  _ensures((nanos % 1000000U == 0U && nanos % 10000000U != 0U) ==> return == 3U)
  _ensures((nanos % 10000000U == 0U && nanos % 100000000U != 0U) ==> return == 2U)
  _ensures((nanos % 100000000U == 0U && nanos != 0U) ==> return == 1U)
{
  if (nanos == 0U) return 0U;
  if (nanos % 100000000U == 0U) return 1U;
  if (nanos % 10000000U == 0U) return 2U;
  if (nanos % 1000000U == 0U) return 3U;
  if (nanos % 100000U == 0U) return 4U;
  if (nanos % 10000U == 0U) return 5U;
  if (nanos % 1000U == 0U) return 6U;
  if (nanos % 100U == 0U) return 7U;
  if (nanos % 10U == 0U) return 8U;
  return 9U;
}

bool femu_ps_project_number_ok(_array const uint8_t *number, size_t len)
  _requires(number._length == len)
  _ensures(len == 0U ==> !return)
  _ensures(len > 20U ==> !return)
  _ensures((len > 0U && number[0] == '0') ==> !return)
{
  if (len == 0U || len > 20U) return false;
  if (number[0U] == 48U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && number._length == len)
  {
    if (number[i] < 48U || number[i] > 57U) return false;
    i = i + 1U;
  }
  return true;
}

#ifndef C2PULSE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_clock.h"
#include "femu_ps_name.h"

static bool fail_oom(femu_ps_error_t *err) {
  femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
  if (err != NULL) err->out_of_memory = true;
  return false;
}

static bool slice_eq(femu_slice_t a, femu_slice_t b) {
  return a.len == b.len && (a.len == 0U || memcmp(a.ptr, b.ptr, a.len) == 0);
}

static int slice_cmp(femu_slice_t a, femu_slice_t b) {
  size_t n = a.len < b.len ? a.len : b.len;
  int order = n == 0U ? 0 : memcmp(a.ptr, b.ptr, n);
  if (order != 0) return order;
  return a.len < b.len ? -1 : (a.len > b.len ? 1 : 0);
}

/* --- Settings --- */

/* The project numbers in project byte order, distinct projects, every slice inside `bytes`. */
struct femu_ps_project_numbers {
  femu_ps_project_number_t *pairs;
  size_t count;
};

void femu_ps_broker_free(femu_ps_broker_t *broker) {
  free(broker->project_numbers);
  broker->project_numbers = NULL;
}

void femu_ps_set_dead_letter_iam_enforcement(femu_ps_registry_t *reg, bool enforce) {
  femu_ps_broker_t *broker = femu_ps_registry_broker(reg);
  broker->dead_letter_iam = enforce;
  broker->dead_letter_grants_required = enforce;
}

void femu_ps_set_dead_letter_grants_required(femu_ps_registry_t *reg, bool required) {
  femu_ps_registry_broker(reg)->dead_letter_grants_required = required;
}

bool femu_ps_dead_letter_iam_enforced(const femu_ps_registry_t *reg) {
  return femu_ps_registry_broker(reg)->dead_letter_iam;
}

bool femu_ps_dead_letter_grants_required(const femu_ps_registry_t *reg) {
  return femu_ps_registry_broker(reg)->dead_letter_grants_required;
}

typedef struct {
  femu_slice_t project;
  size_t index;
} ordered_pair_t;

/* Project byte order; for one project the later pair last. */
static int ordered_pair_cmp(const void *a, const void *b) {
  const ordered_pair_t *x = a;
  const ordered_pair_t *y = b;
  int order = slice_cmp(x->project, y->project);
  if (order != 0) return order;
  return x->index < y->index ? -1 : (x->index > y->index ? 1 : 0);
}

bool femu_ps_set_project_numbers(femu_ps_registry_t *reg, const femu_ps_project_number_t *numbers, size_t count,
                                 femu_ps_error_t *err) {
  femu_ps_broker_t *broker = femu_ps_registry_broker(reg);
  if (count == 0U) {
    femu_ps_broker_free(broker);
    return true;
  }
  if (count > SIZE_MAX / sizeof(ordered_pair_t)) return fail_oom(err);
  ordered_pair_t *order = femu_ps_alloc(count * sizeof(ordered_pair_t));
  if (order == NULL) return fail_oom(err);
  for (size_t i = 0U; i < count; i++) {
    order[i].project = numbers[i].project;
    order[i].index = i;
  }
  qsort(order, count, sizeof(ordered_pair_t), ordered_pair_cmp);
  /* Keep the last pair of each project (`BTreeMap::from` keeps the later value). */
  size_t kept = 0U;
  for (size_t i = 0U; i < count; i++) {
    if (kept > 0U && slice_eq(order[kept - 1U].project, order[i].project)) {
      order[kept - 1U] = order[i];
    } else {
      order[kept++] = order[i];
    }
  }
  /* state.rs:318: in project order, the project, then its number. */
  size_t bytes = 0U;
  for (size_t i = 0U; i < kept; i++) {
    const femu_ps_project_number_t *pair = &numbers[order[i].index];
    if (!femu_ps_validate_project(pair->project, err)) {
      free(order);
      return false;
    }
    if (!femu_ps_project_number_ok(pair->number.ptr, pair->number.len)) {
      free(order);
      return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "Pub/Sub project numbers must be positive decimal strings");
    }
    /* Both are bounded (255 and 20 bytes), so the sum cannot overflow for any list that fits in memory. */
    bytes += pair->project.len + pair->number.len;
  }
  size_t head = sizeof(struct femu_ps_project_numbers) + kept * sizeof(femu_ps_project_number_t);
  struct femu_ps_project_numbers *table = femu_ps_alloc(head + bytes);
  if (table == NULL) {
    free(order);
    return fail_oom(err);
  }
  table->pairs = (femu_ps_project_number_t *)(void *)(table + 1);
  table->count = kept;
  uint8_t *cursor = (uint8_t *)table + head;
  for (size_t i = 0U; i < kept; i++) {
    const femu_ps_project_number_t *pair = &numbers[order[i].index];
    memcpy(cursor, pair->project.ptr, pair->project.len);
    table->pairs[i].project = femu_slice_from_bytes(cursor, pair->project.len);
    cursor += pair->project.len;
    memcpy(cursor, pair->number.ptr, pair->number.len);
    table->pairs[i].number = femu_slice_from_bytes(cursor, pair->number.len);
    cursor += pair->number.len;
  }
  free(order);
  femu_ps_broker_free(broker);
  broker->project_numbers = table;
  return true;
}

bool femu_ps_project_number(const femu_ps_registry_t *reg, femu_slice_t project, femu_slice_t *number) {
  const struct femu_ps_project_numbers *table = femu_ps_registry_broker(reg)->project_numbers;
  if (table == NULL) return false;
  size_t lo = 0U;
  size_t hi = table->count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    int order = slice_cmp(table->pairs[mid].project, project);
    if (order == 0) {
      *number = table->pairs[mid].number;
      return true;
    }
    if (order < 0) {
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  return false;
}

/* --- Transfers --- */

void femu_ps_forwards_init(femu_ps_forwards_t *forwards) {
  forwards->items = NULL;
  forwards->count = 0U;
  forwards->names = NULL;
}

void femu_ps_forwards_free(femu_ps_forwards_t *forwards) {
  for (size_t i = 0U; i < forwards->count; i++) femu_ps_stored_release(forwards->items[i].message);
  free(forwards->items);
  free(forwards->names);
  femu_ps_forwards_init(forwards);
}

#define SERVICE_AGENT_PREFIX "serviceAccount:service-"
#define SERVICE_AGENT_SUFFIX "@gcp-sa-pubsub.iam.gserviceaccount.com"

bool femu_ps_dead_letter_authorized(const femu_ps_registry_t *reg, femu_slice_t source, femu_slice_t destination) {
  const femu_ps_broker_t *broker = femu_ps_registry_broker(reg);
  if (!broker->dead_letter_iam || !broker->dead_letter_grants_required) return true;
  femu_slice_t project;
  femu_slice_t id;
  femu_slice_t number;
  if (!femu_ps_name_split(source, "subscriptions", &project, &id)) return false;
  if (!femu_ps_project_number(reg, project, &number)) return false;
  /* The source project's Pub/Sub service agent (state.rs:404). */
  char member[sizeof(SERVICE_AGENT_PREFIX) + FEMU_PS_PROJECT_NUMBER_MAX + sizeof(SERVICE_AGENT_SUFFIX)];
  size_t len = 0U;
  memcpy(member, SERVICE_AGENT_PREFIX, sizeof(SERVICE_AGENT_PREFIX) - 1U);
  len += sizeof(SERVICE_AGENT_PREFIX) - 1U;
  memcpy(member + len, number.ptr, number.len);
  len += number.len;
  memcpy(member + len, SERVICE_AGENT_SUFFIX, sizeof(SERVICE_AGENT_SUFFIX) - 1U);
  len += sizeof(SERVICE_AGENT_SUFFIX) - 1U;
  femu_slice_t agent = femu_slice_from_bytes((const uint8_t *)member, len);
  static const char kSubscriber[] = "roles/pubsub.subscriber";
  static const char kPublisher[] = "roles/pubsub.publisher";
  return femu_ps_registry_policy_grants(reg, source, femu_slice_from_bytes((const uint8_t *)kSubscriber,
                                                                           sizeof(kSubscriber) - 1U), agent) &&
         femu_ps_registry_policy_grants(reg, destination,
                                        femu_slice_from_bytes((const uint8_t *)kPublisher, sizeof(kPublisher) - 1U),
                                        agent);
}

/* The source subscription's reservation of `forward`, with its attempts; false when it is gone. */
static bool reservation(const femu_ps_registry_t *reg, const femu_ps_forward_t *forward, uint32_t *attempt) {
  femu_ps_sub_ref_t ref;
  if (!femu_ps_registry_sub_ref(reg, forward->source_subscription, &ref)) return false;
  if (!ref.config->has_dead_letter_policy || !slice_eq(ref.config->dead_letter_topic, forward->dead_letter_topic)) {
    return false;
  }
  return femu_ps_sub_forwarding_attempt(ref.state, forward->message, attempt);
}

bool femu_ps_can_commit_dead_letter(const femu_ps_registry_t *reg, const femu_ps_forward_t *forward) {
  uint32_t attempt = 0U;
  return femu_ps_dead_letter_authorized(reg, forward->source_subscription, forward->dead_letter_topic) &&
         reservation(reg, forward, &attempt);
}

void femu_ps_resume_dead_letter(femu_ps_registry_t *reg, const femu_ps_forward_t *forward, femu_ps_times_t times) {
  femu_ps_sub_ref_t ref;
  if (femu_ps_registry_sub_ref(reg, forward->source_subscription, &ref)) {
    femu_ps_sub_resume_forward(ref.state, forward->message, times);
  }
}

size_t femu_ps_dead_letter_publish_time(int64_t publish_nanos, char out[FEMU_PS_DEAD_LETTER_TIME_MAX + 1U]) {
  int64_t seconds = publish_nanos / 1000000000LL;
  int64_t nanos = publish_nanos % 1000000000LL;
  if (nanos < 0) {
    nanos += 1000000000LL;
    seconds -= 1;
  }
  int64_t days = seconds / 86400LL;
  int64_t of_day = seconds % 86400LL;
  if (of_day < 0) {
    of_day += 86400LL;
    days -= 1;
  }
  int64_t year = 0;
  uint32_t month = 0U;
  uint32_t day = 0U;
  femu_civil_from_days(days, &year, &month, &day);
  int n = snprintf(out, FEMU_PS_DEAD_LETTER_TIME_MAX + 1U, "%04lld-%02u-%02uT%02lld:%02lld:%02lld", (long long)year,
                   (unsigned)month, (unsigned)day, (long long)(of_day / 3600LL), (long long)(of_day % 3600LL / 60LL),
                   (long long)(of_day % 60LL));
  /* Every int64 instant lies in the years 1677..2262, so the text is always 19 bytes: snprintf neither fails nor
   * truncates here, and the fraction adds at most 10. */
  size_t len = (size_t)n;
  uint32_t digits = femu_ps_fraction_digits((uint32_t)nanos);
  if (digits > 0U) {
    uint32_t value = (uint32_t)nanos;
    for (uint32_t i = digits; i < 9U; i++) value /= 10U;
    n = snprintf(out + len, FEMU_PS_DEAD_LETTER_TIME_MAX + 1U - len, ".%0*u", (int)digits, (unsigned)value);
    len += (size_t)n;
  }
  memcpy(out + len, "+00:00", 7U);
  return len + 6U;
}

/* The four attribute names a strict transfer sets (state.rs:461-476). */
static const char *const kSourceAttributes[4] = {
    "CloudPubSubDeadLetterSourceSubscription", "CloudPubSubDeadLetterSourceSubscriptionProject",
    "CloudPubSubDeadLetterSourceDeliveryCount", "CloudPubSubDeadLetterSourceTopicPublishTime"};

static bool is_source_attribute(femu_slice_t key) {
  for (size_t i = 0U; i < 4U; i++) {
    if (key.len == strlen(kSourceAttributes[i]) && memcmp(key.ptr, kSourceAttributes[i], key.len) == 0) return true;
  }
  return false;
}

bool femu_ps_prepare_dead_letter_publication(femu_ps_registry_t *reg, const femu_ps_forward_t *forward,
                                             int64_t now_nanos, femu_ps_prepared_t **out, femu_ps_error_t *err) {
  *out = NULL;
  uint32_t attempt = 0U;
  if (!femu_ps_dead_letter_authorized(reg, forward->source_subscription, forward->dead_letter_topic) ||
      !reservation(reg, forward, &attempt)) {
    femu_ps_resume_dead_letter(reg, forward, femu_ps_times_logical(now_nanos));
    return femu_ps_fail(err, FEMU_PS_FAILED_PRECONDITION, "dead-letter forwarding authority is absent");
  }
  femu_ps_message_t message = forward->message->message;
  /* Rust clones the data, ordering key and attributes, discarding spare capacity. */
  message.reference_wire_slack = 0U;
  femu_ps_attr_t *attrs = NULL;
  if (femu_ps_dead_letter_iam_enforced(reg)) {
    /* The source's attributes, with the four source fields set (a source attribute of the same name is replaced). */
    size_t count = message.attr_count;
    attrs = femu_ps_alloc((count + 4U) * sizeof(femu_ps_attr_t));
    if (attrs == NULL) return fail_oom(err);
    size_t kept = 0U;
    for (size_t i = 0U; i < count; i++) {
      if (!is_source_attribute(message.attrs[i].key)) attrs[kept++] = message.attrs[i];
    }
    femu_slice_t project;
    femu_slice_t subscription;
    /* The reservation was found under this name, so it is a subscription name. */
    (void)femu_ps_name_split(forward->source_subscription, "subscriptions", &project, &subscription);
    char attempts[16];
    int n = snprintf(attempts, sizeof(attempts), "%u", (unsigned)attempt);
    char published[FEMU_PS_DEAD_LETTER_TIME_MAX + 1U];
    size_t published_len = femu_ps_dead_letter_publish_time(forward->message->publish_nanos, published);
    femu_slice_t values[4] = {subscription, project,
                              femu_slice_from_bytes((const uint8_t *)attempts, (size_t)n), /* 1..10 digits */
                              femu_slice_from_bytes((const uint8_t *)published, published_len)};
    for (size_t i = 0U; i < 4U; i++) {
      attrs[kept].key = femu_slice_from_bytes((const uint8_t *)kSourceAttributes[i], strlen(kSourceAttributes[i]));
      attrs[kept].value = values[i];
      kept++;
    }
    message.attrs = attrs;
    message.attr_count = kept;
    bool ok = femu_ps_prepare_publish(reg, forward->dead_letter_topic, &message, 1U, NULL, now_nanos, out, err);
    free(attrs);
    return ok;
  }
  return femu_ps_prepare_publish(reg, forward->dead_letter_topic, &message, 1U, NULL, now_nanos, out, err);
}

bool femu_ps_commit_dead_letter(femu_ps_registry_t *reg, const femu_ps_forward_t *forward, int64_t now_nanos,
                                femu_ps_error_t *err) {
  femu_ps_prepared_t *prepared = NULL;
  if (!femu_ps_prepare_dead_letter_publication(reg, forward, now_nanos, &prepared, err)) return false;
  bool ok = femu_ps_commit_prepared(reg, prepared, now_nanos, NULL, err);
  femu_ps_prepared_free(prepared);
  if (!ok) return false;
  /* The publication is visible: the source entry is acknowledged (`complete_dead_letter`, by message id). The
   * reservation was there at the preparation and nothing in between releases it. */
  femu_ps_sub_ref_t ref;
  if (femu_ps_registry_sub_ref(reg, forward->source_subscription, &ref)) {
    (void)femu_ps_sub_complete_forward(ref.state, forward->message->message_id);
  }
  return true;
}

bool femu_ps_has_pending_dead_letters(const femu_ps_registry_t *reg) {
  size_t subs = femu_ps_registry_subscription_count(reg);
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (ref.config->has_dead_letter_policy && femu_ps_sub_pending_forward_count(ref.state) > 0U) return true;
  }
  return false;
}

bool femu_ps_pending_dead_letters(const femu_ps_registry_t *reg, femu_ps_forwards_t *out, femu_ps_error_t *err) {
  femu_ps_forwards_init(out);
  size_t subs = femu_ps_registry_subscription_count(reg);
  size_t total = 0U;
  size_t bytes = 0U;
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (!ref.config->has_dead_letter_policy) continue;
    size_t pending = femu_ps_sub_pending_forwards(ref.state, NULL, 0U);
    if (pending == 0U) continue;
    total += pending;
    bytes += ref.config->name.len + ref.config->dead_letter_topic.len;
  }
  if (total == 0U) return true;
  femu_ps_forward_t *items = femu_ps_alloc(total * sizeof(femu_ps_forward_t));
  uint8_t *names = femu_ps_alloc(bytes == 0U ? 1U : bytes);
  femu_ps_stored_t **records = femu_ps_alloc(total * sizeof(femu_ps_stored_t *));
  if (items == NULL || names == NULL || records == NULL) {
    free(items);
    free(names);
    free(records);
    return fail_oom(err);
  }
  uint8_t *cursor = names;
  size_t at = 0U;
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    if (!ref.config->has_dead_letter_policy) continue;
    size_t pending = femu_ps_sub_pending_forwards(ref.state, records, total);
    if (pending == 0U) continue;
    femu_slice_t source = femu_slice_from_bytes(cursor, ref.config->name.len);
    memcpy(cursor, ref.config->name.ptr, ref.config->name.len);
    cursor += ref.config->name.len;
    femu_slice_t topic = femu_slice_from_bytes(cursor, ref.config->dead_letter_topic.len);
    memcpy(cursor, ref.config->dead_letter_topic.ptr, ref.config->dead_letter_topic.len);
    cursor += ref.config->dead_letter_topic.len;
    for (size_t k = 0U; k < pending; k++) {
      items[at].source_subscription = source;
      items[at].dead_letter_topic = topic;
      items[at].message = femu_ps_stored_retain(records[k]);
      at++;
    }
  }
  free(records);
  out->items = items;
  out->count = at;
  out->names = names;
  return true;
}

bool femu_ps_retry_pending_dead_letters(femu_ps_registry_t *reg, int64_t now_nanos, size_t *forwarded,
                                        femu_ps_error_t *err) {
  if (forwarded != NULL) *forwarded = 0U;
  femu_ps_forwards_t pending;
  if (!femu_ps_pending_dead_letters(reg, &pending, err)) return false;
  size_t done = 0U;
  for (size_t i = 0U; i < pending.count; i++) {
    /* A refused transfer stays pending (or went back to delivery); the next retry tries it again. */
    femu_ps_error_t ignored;
    femu_ps_error_init(&ignored);
    if (femu_ps_commit_dead_letter(reg, &pending.items[i], now_nanos, &ignored)) done++;
    femu_ps_error_reset(&ignored);
  }
  femu_ps_forwards_free(&pending);
  if (forwarded != NULL) *forwarded = done;
  return true;
}

bool femu_ps_pull_forwarding(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_ps_pull_request_t *request,
                             femu_ps_times_t times, femu_ps_pull_result_t *result, size_t *forwarded,
                             femu_ps_error_t *err) {
  if (forwarded != NULL) *forwarded = 0U;
  if (!femu_ps_pull(reg, subscription, request, times, result, err)) return false;
  size_t done = 0U;
  for (size_t i = 0U; i < result->dead_letter_count; i++) {
    femu_ps_sub_ref_t ref;
    /* Publishing changes no subscription's configuration, so the source and its policy are still there. */
    if (!femu_ps_registry_sub_ref(reg, subscription, &ref) || !ref.config->has_dead_letter_policy) break;
    femu_ps_forward_t forward = {subscription, ref.config->dead_letter_topic, result->dead_lettered[i]};
    femu_ps_error_t ignored;
    femu_ps_error_init(&ignored);
    if (femu_ps_commit_dead_letter(reg, &forward, times.logical, &ignored)) done++;
    femu_ps_error_reset(&ignored);
  }
  if (forwarded != NULL) *forwarded = done;
  return true;
}

#endif
