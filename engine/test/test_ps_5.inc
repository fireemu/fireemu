/* PS-5: Pub/Sub dead-letter forwarding and its authority, delivery attempts, and their interplay with ordering keys and
   retry policies (native/pubsub/femu_ps_dead_letter.c, the transfer half of femu_ps_delivery.c; reference:
   crates/fireemu-core-pubsub/src/state.rs:316-500,2425-2592 and its tests at 2920-3240, 3635, 4248-4347,
   subscription.rs:1040-1110,1895-2010, and crates/fireemu-adapter-pubsub/src/lib.rs:1135-1195,2955-3090).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_PS_5 and in
   test/suites/124-ps-5.suite. The differential oracle (tools/diff-oracle/src/pubsub_dead_letter.rs) checks random
   operation sequences against the reference. */

#include "femu_ps_dead_letter.h"
#include "femu_ps_clock_poll.h"
#include "femu_ps_service.h"

#define FEMU_TEST_SUITES_PS_5(X)        \
  X(test_ps_5_kernels)                  \
  X(test_ps_5_publish_time_attribute)   \
  X(test_ps_5_dead_letters_reach_topic) \
  X(test_ps_5_destination_recreated)    \
  X(test_ps_5_resume_releases)          \
  X(test_ps_5_strict_ungranted)         \
  X(test_ps_5_strict_metadata)          \
  X(test_ps_5_attribute_limits)         \
  X(test_ps_5_grants_requirement)       \
  X(test_ps_5_emulator_legacy)          \
  X(test_ps_5_authority_matrix)         \
  X(test_ps_5_project_numbers)          \
  X(test_ps_5_revoked_before_publish)   \
  X(test_ps_5_commit_refusals)          \
  X(test_ps_5_pending_list)             \
  X(test_ps_5_ordering_with_transfers)  \
  X(test_ps_5_retry_with_transfers)     \
  X(test_ps_5_alloc_failure)            \
  X(test_ps_5_stale_copies)             \
  X(test_ps_5_pict)

/* --- Shared helpers --- */

#define PS5_MEMBER "serviceAccount:service-123456789@gcp-sa-pubsub.iam.gserviceaccount.com"
#define PS5_OTHER_MEMBER "serviceAccount:service-987654321@gcp-sa-pubsub.iam.gserviceaccount.com"
#define PS5_SOURCE_TOPIC "projects/demo-model/topics/source"
#define PS5_SOURCE "projects/demo-model/subscriptions/source"
#define PS5_DEAD "projects/demo-other/topics/dead"
#define PS5_SINK "projects/demo-other/subscriptions/sink"
#define PS5_SUBSCRIBER "roles/pubsub.subscriber"
#define PS5_PUBLISHER "roles/pubsub.publisher"

static femu_ps_times_t ps5_ns(int64_t nanos) { return femu_ps_times_logical(nanos); }

/* `pull` of the reference (state.rs:2428). The caller frees the result. */
static femu_ps_pull_result_t ps5_pull(femu_ps_registry_t *reg, const char *sub, size_t max, femu_ps_times_t times,
                                      size_t *forwarded) {
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = max;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  size_t done = 99U;
  PS3_OK(femu_ps_pull_forwarding(reg, ps2_s(sub), &request, times, &result, &done, &err));
  CHECK(done <= result.dead_letter_count);
  if (forwarded != NULL) *forwarded = done;
  return result;
}

/* How many messages one forwarding pull returns (the result is freed). */
static size_t ps5_pull_count(femu_ps_registry_t *reg, const char *sub, size_t max, femu_ps_times_t times) {
  femu_ps_pull_result_t result = ps5_pull(reg, sub, max, times, NULL);
  size_t n = result.received_count;
  femu_ps_pull_result_free(&result);
  return n;
}

/* Pulls one message through the forwarding pull and nacks it; returns its delivery attempt (0 when none came). */
static uint32_t ps5_pull_nack(femu_ps_registry_t *reg, const char *sub, femu_ps_times_t times) {
  femu_ps_pull_result_t result = ps5_pull(reg, sub, 1U, times, NULL);
  uint32_t attempt = 0U;
  if (result.received_count == 1U) {
    attempt = result.received[0].delivery_attempt;
    femu_slice_t id = femu_slice_from_bytes((const uint8_t *)result.received[0].ack_id, result.received[0].ack_id_len);
    PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(sub), &id, 1U, 0U, times, &err));
  }
  femu_ps_pull_result_free(&result);
  return attempt;
}

/* Replaces the policy of `resource` with one binding of `role` to `member`, or with none. */
static void ps5_write_iam(femu_ps_registry_t *reg, const char *resource, const char *role, bool granted,
                          const char *member) {
  femu_ps_policy_t before;
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(resource), &before, &err));
  char etag[FEMU_PS_ETAG_MAX_LEN + 1U];
  CHECK(before.etag.len <= FEMU_PS_ETAG_MAX_LEN);
  memcpy(etag, before.etag.ptr, before.etag.len);
  femu_slice_t members[1] = {ps2_s(member)};
  femu_ps_binding_t binding = {ps2_s(role), members, 1U};
  femu_ps_policy_t after;
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(resource), femu_slice_from_bytes((const uint8_t *)etag, before.etag.len),
                                     true, 3U, &binding, granted ? 1U : 0U, &after, &err));
}

static void ps5_grant_both(femu_ps_registry_t *reg, const char *source, const char *dead, const char *member) {
  ps5_write_iam(reg, source, PS5_SUBSCRIBER, true, member);
  ps5_write_iam(reg, dead, PS5_PUBLISHER, true, member);
}

static void ps5_set_number(femu_ps_registry_t *reg, const char *project, const char *number) {
  femu_ps_project_number_t pair = {ps2_s(project), ps2_s(number)};
  PS3_OK(femu_ps_set_project_numbers(reg, &pair, 1U, &err));
}

/* A subscription with a dead-letter policy of `attempts` towards `dead`. */
static void ps5_create_dl_sub(femu_ps_registry_t *reg, const char *name, const char *topic, const char *dead,
                              uint32_t attempts, bool ordered) {
  femu_ps_subscription_config_t c = ps3_config(name, topic);
  c.has_dead_letter_policy = true;
  c.dead_letter_topic = ps2_s(dead);
  c.max_delivery_attempts = attempts;
  c.enable_message_ordering = ordered;
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
}

static void ps5_publish_at(femu_ps_registry_t *reg, const char *topic, const char *data, const char *key,
                           int64_t nanos) {
  femu_ps_message_t m = ps4_message(data);
  m.ordering_key = ps2_s(key);
  PS3_OK(femu_ps_publish(reg, ps2_s(topic), &m, 1U, nanos, NULL, &err));
}

/* `iam_fixture_at` (state.rs:2939): strict enforcement, the number of demo-model, a source subscription with five
   attempts towards a dead-letter topic of another project, an ordered sink on it, one message published at
   `published_at`. */
static femu_ps_registry_t *ps5_iam_fixture_at(int64_t published_at) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_set_seed(reg, 42U);
  femu_ps_set_dead_letter_iam_enforcement(reg, true);
  ps5_set_number(reg, "demo-model", "123456789");
  PS3_OK(ps3_create_topic(reg, PS5_SOURCE_TOPIC, &err));
  PS3_OK(ps3_create_topic(reg, PS5_DEAD, &err));
  ps5_create_dl_sub(reg, PS5_SOURCE, PS5_SOURCE_TOPIC, PS5_DEAD, 5U, false);
  femu_ps_subscription_config_t sink = ps3_config(PS5_SINK, PS5_DEAD);
  sink.enable_message_ordering = true;
  PS3_OK(femu_ps_registry_create_subscription(reg, &sink, &err));
  ps5_publish_at(reg, PS5_SOURCE_TOPIC, "model", "", published_at);
  return reg;
}

static size_t ps5_pending(const femu_ps_registry_t *reg, const char *sub) {
  return femu_ps_sub_pending_forward_count(ps4_ref(reg, sub).state);
}

/* --- Kernels --- */

static FEMU_TEST_NOINLINE void test_ps_5_kernels(void) {
  for (uint64_t now = 0; now <= 200; ++now) {
    CHECK(femu_ps_forward_due(false, now, 100U) == (now >= 100U));
    CHECK(!femu_ps_forward_due(true, now, 100U));
  }
  CHECK(!femu_ps_dead_letter_exhausted(false, 5U, 5U));
  CHECK(!femu_ps_dead_letter_exhausted(true, 4U, 5U));
  CHECK(femu_ps_dead_letter_exhausted(true, 5U, 5U));
  CHECK(femu_ps_dead_letter_exhausted(true, 6U, 5U));
  CHECK(femu_ps_dead_letter_exhausted(true, UINT32_MAX, 100U));
  CHECK(!femu_ps_dead_letter_exhausted(true, 0U, 5U));

  static const struct {
    uint32_t nanos;
    uint32_t digits;
  } kDigits[] = {{0U, 0U},         {1U, 9U},          {10U, 8U},        {100000000U, 1U}, {120000000U, 2U},
                 {123000000U, 3U}, {123456780U, 8U},  {999999999U, 9U}, {500000000U, 1U}, {100U, 7U},
                 {1000U, 6U},      {10000U, 5U},      {100000U, 4U},    {1000000U, 3U},   {10000000U, 2U},
                 {20U, 8U},        {123456789U, 9U}};
  for (size_t i = 0U; i < sizeof(kDigits) / sizeof(kDigits[0]); i++) {
    CHECK(femu_ps_fraction_digits(kDigits[i].nanos) == kDigits[i].digits);
  }

  static const struct {
    const char *number;
    bool ok;
  } kNumbers[] = {{"1", true},
                  {"123456789", true},
                  {"99999999999999999999", true},
                  {"100000000000000000000", false},
                  {"", false},
                  {"0", false},
                  {"0123", false},
                  {"12a", false},
                  {"-1", false},
                  {"+1", false},
                  {" 1", false},
                  {"1 ", false},
                  {"١٢", false},
                  {"9/", false},
                  {":", false}};
  for (size_t i = 0U; i < sizeof(kNumbers) / sizeof(kNumbers[0]); i++) {
    femu_slice_t n = ps2_s(kNumbers[i].number);
    CHECK(femu_ps_project_number_ok(n.ptr, n.len) == kNumbers[i].ok);
  }
  const uint8_t with_nul[3] = {'1', 0U, '2'};
  CHECK(!femu_ps_project_number_ok(with_nul, 3U));
}

/* state.rs:3103 and the property at 3220: the trimmed fraction and the numeric offset. */
static FEMU_TEST_NOINLINE void test_ps_5_publish_time_attribute(void) {
  static const struct {
    int64_t nanos;
    const char *text;
  } kTimes[] = {
      {0, "1970-01-01T00:00:00+00:00"},
      {10000000000LL, "1970-01-01T00:00:10+00:00"},
      {120000000LL, "1970-01-01T00:00:00.12+00:00"},
      {123000000LL, "1970-01-01T00:00:00.123+00:00"},
      {123456780LL, "1970-01-01T00:00:00.12345678+00:00"},
      {1, "1970-01-01T00:00:00.000000001+00:00"},
      {999999999LL, "1970-01-01T00:00:00.999999999+00:00"},
      {-1, "1969-12-31T23:59:59.999999999+00:00"},
      {-1000000000LL, "1969-12-31T23:59:59+00:00"},
      {1700000000000000000LL, "2023-11-14T22:13:20+00:00"},
      {951782400500000000LL, "2000-02-29T00:00:00.5+00:00"},
      {INT64_MAX, "2262-04-11T23:47:16.854775807+00:00"},
      {INT64_MIN, "1677-09-21T00:12:43.145224192+00:00"},
  };
  for (size_t i = 0U; i < sizeof(kTimes) / sizeof(kTimes[0]); i++) {
    char out[FEMU_PS_DEAD_LETTER_TIME_MAX + 1U];
    size_t len = femu_ps_dead_letter_publish_time(kTimes[i].nanos, out);
    if (len != strlen(kTimes[i].text) || strcmp(out, kTimes[i].text) != 0) {
      fprintf(stderr, "ps5: publish time %lld -> %s\n", (long long)kTimes[i].nanos, out);
    }
    CHECK(len == strlen(kTimes[i].text) && strcmp(out, kTimes[i].text) == 0);
  }
  /* Every instant reads back to itself; the fraction never ends in a zero and is absent only for whole seconds. */
  uint64_t x = 0x9e3779b97f4a7c15ULL;
  for (int round = 0; round < 20000; round++) {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    int64_t nanos = (int64_t)x;
    if (round % 4 == 0) nanos -= nanos % 1000000000LL;
    if (round % 4 == 1) nanos -= nanos % 1000LL;
    char out[FEMU_PS_DEAD_LETTER_TIME_MAX + 1U];
    size_t len = femu_ps_dead_letter_publish_time(nanos, out);
    CHECK(len > 6U && len <= FEMU_PS_DEAD_LETTER_TIME_MAX && strcmp(out + len - 6U, "+00:00") == 0);
    char *dot = strchr(out, '.');
    int64_t sub = nanos % 1000000000LL;
    if (sub < 0) sub += 1000000000LL;
    CHECK((dot == NULL) == (sub == 0));
    if (dot != NULL) CHECK(out[len - 7U] != '0' && (size_t)(out + len - 6U - dot - 1) >= 1U);
    femu_i128_t parsed;
    size_t at = 0U;
    CHECK(femu_parse_rfc3339(femu_slice_from_bytes((const uint8_t *)out, len), &parsed, &at) == FEMU_CLOCK_OK);
    CHECK(femu_i128_eq(parsed, femu_i128_from_i64(nanos)));
  }
}

/* --- The reference's dead-letter scenarios --- */

/* state.rs:4248 */
static FEMU_TEST_NOINLINE void test_ps_5_dead_letters_reach_topic(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_set_seed(reg, 3U);
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/main", &err));
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/dead", &err));
  ps5_create_dl_sub(reg, "projects/p/subscriptions/main-sub", "projects/p/topics/main", "projects/p/topics/dead", 5U,
                    false);
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/dead-sub", "projects/p/topics/dead", &err));
  ps5_publish_at(reg, "projects/p/topics/main", "poison", "", 0);
  int64_t now = 0;
  for (uint32_t i = 0U; i < 5U; i++) {
    CHECK(ps5_pull_count(reg, "projects/p/subscriptions/main-sub", 10U, ps5_ns(now)) == 1U);
    now += ps4_s(11);
    femu_ps_expire_all(reg, ps5_ns(now));
  }
  size_t forwarded = 0U;
  femu_ps_pull_result_t result = ps5_pull(reg, "projects/p/subscriptions/main-sub", 10U, ps5_ns(now), &forwarded);
  CHECK(result.received_count == 0U && result.dead_letter_count == 1U && forwarded == 1U);
  femu_ps_pull_result_free(&result);
  CHECK(!femu_ps_has_pending_dead_letters(reg));
  size_t unacked = 9U;
  femu_ps_sub_retention_accounting(ps4_ref(reg, "projects/p/subscriptions/main-sub").state, &unacked, NULL, NULL);
  CHECK(unacked == 0U);
  result = ps5_pull(reg, "projects/p/subscriptions/dead-sub", 10U, ps5_ns(now), NULL);
  CHECK(result.received_count == 1U && ps2_slice_is(result.received[0].message->message.data, "poison"));
  /* The copy is a new publication: a broker id of its own, published at the transfer, no attributes (emulator). */
  CHECK(result.received[0].message->publish_nanos == now && result.received[0].message->message.attr_count == 0U);
  CHECK(result.received[0].message->message_id.len == FEMU_PS_MESSAGE_ID_LEN);
  CHECK(result.received[0].delivery_attempt == 1U);
  femu_ps_pull_result_free(&result);
  /* Nothing is forwarded twice. */
  CHECK(ps5_pull_count(reg, "projects/p/subscriptions/main-sub", 10U, ps5_ns(now)) == 0U);
  CHECK(ps5_pull_count(reg, "projects/p/subscriptions/dead-sub", 10U, ps5_ns(now + ps4_s(100))) == 1U);
  CHECK(ps5_pull_count(reg, "projects/p/subscriptions/main-sub", 10U, ps5_ns(now + ps4_s(100))) == 0U);
  femu_ps_registry_free(reg);
}

/* state.rs:4283: a missing destination keeps the transfer pending; a re-created one accepts it. */
static FEMU_TEST_NOINLINE void test_ps_5_destination_recreated(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_set_seed(reg, 4U);
  const char *main_topic = "projects/p/topics/main";
  const char *dead_topic = "projects/p/topics/dead";
  const char *source = "projects/p/subscriptions/main-sub";
  const char *dead_sub = "projects/p/subscriptions/dead-sub";
  PS3_OK(ps3_create_topic(reg, main_topic, &err));
  PS3_OK(ps3_create_topic(reg, dead_topic, &err));
  ps5_create_dl_sub(reg, source, main_topic, dead_topic, 5U, false);
  PS3_OK(ps3_create_sub(reg, dead_sub, dead_topic, &err));
  ps5_publish_at(reg, main_topic, "recoverable poison", "", 0);
  int64_t now = 0;
  for (uint32_t i = 0U; i < 5U; i++) {
    CHECK(ps5_pull_count(reg, source, 10U, ps5_ns(now)) == 1U);
    now += ps4_s(11);
    femu_ps_expire_all(reg, ps5_ns(now));
  }
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(dead_topic), &err));
  size_t forwarded = 9U;
  femu_ps_pull_result_t result = ps5_pull(reg, source, 10U, ps5_ns(now), &forwarded);
  CHECK(result.received_count == 0U && result.dead_letter_count == 1U && forwarded == 0U);
  femu_ps_pull_result_free(&result);
  femu_ps_forwards_t pending;
  PS3_OK(femu_ps_pending_dead_letters(reg, &pending, &err));
  CHECK(pending.count == 1U && ps2_slice_is(pending.items[0].source_subscription, source));
  CHECK(ps2_slice_is(pending.items[0].dead_letter_topic, dead_topic));
  CHECK(ps2_slice_is(pending.items[0].message->message.data, "recoverable poison"));
  femu_ps_forwards_free(&pending);
  CHECK(femu_ps_has_pending_dead_letters(reg));
  CHECK(ps5_pull_count(reg, source, 10U, ps5_ns(now)) == 0U);
  /* A retry while the destination is still missing changes nothing. */
  PS3_OK(femu_ps_retry_pending_dead_letters(reg, now, &forwarded, &err));
  CHECK(forwarded == 0U && femu_ps_has_pending_dead_letters(reg));

  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(dead_sub), &err));
  PS3_OK(ps3_create_topic(reg, dead_topic, &err));
  PS3_OK(ps3_create_sub(reg, dead_sub, dead_topic, &err));
  PS3_OK(femu_ps_retry_pending_dead_letters(reg, now, &forwarded, &err));
  CHECK(forwarded == 1U);
  PS3_OK(femu_ps_pending_dead_letters(reg, &pending, &err));
  CHECK(pending.count == 0U && pending.items == NULL);
  femu_ps_forwards_free(&pending);
  CHECK(!femu_ps_has_pending_dead_letters(reg));
  result = ps5_pull(reg, dead_sub, 10U, ps5_ns(now), NULL);
  CHECK(result.received_count == 1U && ps2_slice_is(result.received[0].message->message.data, "recoverable poison"));
  femu_ps_pull_result_free(&result);
  /* A second retry has nothing left to forward. */
  PS3_OK(femu_ps_retry_pending_dead_letters(reg, now, &forwarded, &err));
  CHECK(forwarded == 0U);
  CHECK(ps5_pull_count(reg, dead_sub, 10U, ps5_ns(now + ps4_s(100))) == 1U);

  /* Queue 17 pending forwards: re-entrant call forwards 0, then two ticks forward 16 and 1. */
  now += ps4_s(101);
  for (unsigned i = 0U; i < 17U; ++i) ps5_publish_at(reg, main_topic, "batch", "", now);
  for (unsigned i = 0U; i < 5U; ++i) {
    CHECK(ps5_pull_count(reg, source, 17U, ps5_ns(now)) == 17U);
    now += ps4_s(11);
    femu_ps_expire_all(reg, ps5_ns(now));
  }
  femu_ps_pull_request_t request = {.max = 17U};
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_pull(reg, ps2_s(source), &request, ps5_ns(now), &result, &err));
  CHECK(result.dead_letter_count == 17U);
  femu_ps_pull_result_free(&result);
  femu_ps_service_t svc = {.reg = reg, .forward_tick = true, .forwarding = true};
  femu_ps_reading_t at = {.logical = now};
  femu_ps_service_retry_dead_letters(&svc, at);
  CHECK(ps5_pending(reg, source) == 17U);
  svc.forwarding = false;
  femu_ps_service_retry_dead_letters(&svc, at);
  CHECK(ps5_pending(reg, source) == 1U && svc.forward_cursor == 16U);
  femu_ps_service_retry_dead_letters(&svc, at);
  CHECK(ps5_pending(reg, source) == 0U && !svc.forwarding);
  femu_ps_registry_free(reg);
}

/* state.rs:3635 */
static FEMU_TEST_NOINLINE void test_ps_5_resume_releases(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_set_seed(reg, 42U);
  PS3_OK(ps3_create_topic(reg, "projects/demo-app/topics/jobs", &err));
  PS3_OK(ps3_create_topic(reg, "projects/demo-app/topics/dead-letters", &err));
  ps5_create_dl_sub(reg, "projects/demo-app/subscriptions/jobs-sub", "projects/demo-app/topics/jobs",
                    "projects/demo-app/topics/dead-letters", 5U, false);
  const char *sub = "projects/demo-app/subscriptions/jobs-sub";
  ps5_publish_at(reg, "projects/demo-app/topics/jobs", "x", "", ps4_s(1000));
  int64_t now = ps4_s(1000);
  femu_ps_pull_result_t forwards[8];
  size_t got = 0U;
  for (int i = 0; i <= 5; i++) {
    femu_ps_pull_request_t request;
    memset(&request, 0, sizeof(request));
    request.max = 1U;
    femu_ps_pull_result_init(&forwards[i]);
    PS3_OK(femu_ps_pull(reg, ps2_s(sub), &request, ps5_ns(now), &forwards[i], &err));
    got += forwards[i].dead_letter_count;
    now += ps4_s(11);
    femu_ps_expire_all(reg, ps5_ns(now));
  }
  CHECK(got == 1U && forwards[5].dead_letter_count == 1U);
  femu_ps_forwards_t pending;
  PS3_OK(femu_ps_pending_dead_letters(reg, &pending, &err));
  CHECK(pending.count == 1U);
  CHECK(pending.items[0].message == forwards[5].dead_lettered[0]);
  femu_ps_resume_dead_letter(reg, &pending.items[0], ps5_ns(now));
  femu_ps_forwards_free(&pending);
  PS3_OK(femu_ps_pending_dead_letters(reg, &pending, &err));
  CHECK(pending.count == 0U);
  femu_ps_forwards_free(&pending);
  /* The message is deliverable at once, its attempts kept. */
  femu_ps_pull_result_t result = ps5_pull(reg, sub, 1U, ps5_ns(now), NULL);
  CHECK(result.received_count == 0U && result.dead_letter_count == 1U);
  femu_ps_pull_result_free(&result);
  for (int i = 0; i <= 5; i++) femu_ps_pull_result_free(&forwards[i]);
  femu_ps_registry_free(reg);
}

/* state.rs:3053 */
static FEMU_TEST_NOINLINE void test_ps_5_strict_ungranted(void) {
  femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
  CHECK(femu_ps_dead_letter_iam_enforced(reg) && femu_ps_dead_letter_grants_required(reg));
  int64_t now = ps4_s(1700000000);
  for (uint32_t attempt = 1U; attempt <= 60U; attempt++) {
    if (attempt == 10U) now += ps4_s(720);
    CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(now)) == attempt);
    CHECK(ps5_pull_count(reg, PS5_SINK, 1U, ps5_ns(now)) == 0U);
    CHECK(!femu_ps_has_pending_dead_letters(reg));
  }
  femu_ps_registry_free(reg);
}

static const char *ps5_attr(const femu_ps_stored_t *stored, const char *key) {
  const femu_ps_attr_t *a = femu_ps_attr_find(stored->message.attrs, stored->message.attr_count, ps2_s(key));
  static char value[128];
  if (a == NULL || a->value.len >= sizeof(value)) return NULL;
  memcpy(value, a->value.ptr, a->value.len);
  value[a->value.len] = '\0';
  return value;
}

static bool ps5_attr_is(const femu_ps_stored_t *stored, const char *key, const char *expected) {
  const char *v = ps5_attr(stored, key);
  return v != NULL && strcmp(v, expected) == 0;
}

static bool ps5_unexpected_publish(void *ctx, femu_ps_registry_t *reg, femu_slice_t topic,
                                   const femu_ps_prepared_t *batch, int64_t now, femu_ps_published_t *out,
                                   femu_ps_error_t *err) {
  (void)ctx;
  (void)reg;
  (void)topic;
  (void)batch;
  (void)now;
  (void)out;
  (void)err;
  CHECK(false); /* Invalid user messages must never reach the Functions bridge. */
  return false;
}

#include "femu_ps_schema.h"
static FEMU_TEST_NOINLINE void test_ps_5_attribute_limits(void) {
  char keys[105][16];
  femu_ps_attr_t attrs[105];
  for (unsigned i = 0U; i < 105U; i++) {
    snprintf(keys[i], sizeof(keys[i]), "key%03u", i);
    attrs[i] = (femu_ps_attr_t){ps2_s(keys[i]), ps2_s(keys[i])};
  }
  femu_ps_message_t excess = ps4_message("excess");
  excess.attrs = attrs;
  excess.attr_count = 105U;
  PS3_FAILS_LIKE(femu_ps_message_validate(&excess, false, FEMU_PS_DLQ_FORWARD, &err), FEMU_PS_INVALID_ARGUMENT,
                 "There are too many attributes in the request. The request contains 105 attributes, but the maximum allowed is 104");
  /* A user cannot claim the forwarding allowance, even by supplying a source field. */
  femu_ps_service_t svc = {.reg = femu_ps_registry_new(), .publish_prepared = ps5_unexpected_publish};
  CHECK(svc.reg != NULL);
  PS3_OK(ps3_create_topic(svc.reg, PS5_SOURCE_TOPIC, &err));
  attrs[100].key = ps2_s("CloudPubSubDeadLetterSourceSubscription");
  femu_ps_message_t batch[] = {excess, ps4_message("other")};
  batch[0].attr_count = 101U;
  batch[1].ordering_key = ps2_s("different");
  femu_ps_reading_t at = {0};
  PS3_FAILS_LIKE(femu_ps_service_publish(&svc, ps2_s(PS5_SOURCE_TOPIC), batch, 1U, at, NULL, &err),
                 FEMU_PS_INVALID_ARGUMENT, "There are too many attributes");
  svc.strict = true; /* The message error precedes the batch's ordering-key error. */
  PS3_FAILS_LIKE(femu_ps_service_publish(&svc, ps2_s(PS5_SOURCE_TOPIC), batch, 2U, at, NULL, &err),
                 FEMU_PS_INVALID_ARGUMENT, "There are too many attributes");
  femu_ps_registry_free(svc.reg);
  const size_t counts[] = {0, 98, 100, 1};
  for (int iam = 0; iam <= 1; iam++) {
    for (unsigned c = 0; c < 4; c++) {
      bool plain = c == 3;
      size_t count = counts[c];
      femu_ps_registry_t *reg = femu_ps_registry_new();
      CHECK(reg);
      femu_ps_set_dead_letter_iam_enforcement(reg, iam != 0);
      femu_ps_set_dead_letter_grants_required(reg, false);
      ps_request q = {.action = SC_CREATE, .project = ps2_s("demo-model"), .id = ps2_s("Msg"),
                      .type = 1, .definition = ps2_s("message Msg {}")};
      ps_result result;
      PS3_OK(femu_ps_schema_call(reg, q, 0, &result, &err));
      femu_ps_topic_t topic = {.name = ps2_s(PS5_SOURCE_TOPIC), .schema = {.name = result.first->name, .encoding = 1}};
      if (plain) {
        topic.schema = (femu_ps_schema_settings_t){0};
        femu_ps_registry_broker(reg)->emulator_attributes = true;
      }
      PS3_OK(femu_ps_registry_create_topic(reg, &topic, &err));
      PS3_OK(ps3_create_topic(reg, PS5_DEAD, &err));
      ps5_create_dl_sub(reg, PS5_SOURCE, PS5_SOURCE_TOPIC, PS5_DEAD, 5U, true);
      PS3_OK(ps3_create_sub(reg, PS5_SINK, PS5_DEAD, &err));
      femu_ps_attr_t user = {ps2_s("googclient_schemaname"), ps2_s("custom")};
      femu_ps_message_t m = ps4_message(plain ? "" : "{}");
      m.attrs = plain ? &user : attrs;
      m.attr_count = count;
      PS3_OK(femu_ps_publish(reg, topic.name, &m, 1, 0, NULL, &err));
      for (unsigned attempt = 1; attempt <= 5; attempt++)
        CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(0)) == attempt);
      size_t forwarded = 0;
      femu_ps_pull_result_t r = ps5_pull(reg, PS5_SOURCE, 1, ps5_ns(0), &forwarded);
      CHECK(forwarded == 1);
      femu_ps_pull_result_free(&r);
      r = ps5_pull(reg, PS5_SINK, 1, ps5_ns(0), NULL);
      CHECK(r.received_count == 1);
      if (r.received_count) {
        CHECK(r.received[0].message->message.attr_count == count + (iam ? 4 : 0));
        if (plain) CHECK(ps5_attr_is(r.received[0].message, "googclient_schemaname", "custom"));
        else for (size_t i = 0; i < count; i++) CHECK(ps5_attr_is(r.received[0].message, keys[i], keys[i]));
      }
      femu_ps_pull_result_free(&r);
      femu_ps_registry_free(reg);
    }
  }
  for (size_t count = 96U; count <= 100U; count++) {
    for (int iam = 0; iam <= 1; iam++) {
      for (int expire = 0; expire <= 1; expire++) {
        femu_ps_registry_t *reg = femu_ps_registry_new();
        CHECK(reg != NULL);
        femu_ps_set_dead_letter_iam_enforcement(reg, iam != 0);
        femu_ps_set_dead_letter_grants_required(reg, false);
        PS3_OK(ps3_create_topic(reg, PS5_SOURCE_TOPIC, &err));
        PS3_OK(ps3_create_topic(reg, PS5_DEAD, &err));
        ps5_create_dl_sub(reg, PS5_SOURCE, PS5_SOURCE_TOPIC, PS5_DEAD, 5U, true);
        PS3_OK(ps3_create_sub(reg, PS5_SINK, PS5_DEAD, &err));
        femu_ps_message_t m = ps4_message("head");
        m.ordering_key = ps2_s("same");
        m.attrs = attrs;
        m.attr_count = 101U;
        PS3_FAILS_LIKE(femu_ps_publish(reg, ps2_s(PS5_SOURCE_TOPIC), &m, 1U, 0, NULL, &err),
                       FEMU_PS_INVALID_ARGUMENT, "There are too many attributes");
        m.attr_count = count;
        PS3_OK(femu_ps_publish(reg, ps2_s(PS5_SOURCE_TOPIC), &m, 1U, 0, NULL, &err));
        ps5_publish_at(reg, PS5_SOURCE_TOPIC, "next", "same", 0);
        int64_t now = 0;
        for (uint32_t attempt = 1U; attempt <= 5U; attempt++) {
          if (expire) {
            CHECK(ps5_pull_count(reg, PS5_SOURCE, 1U, ps5_ns(now)) == 1U);
            now += ps4_s(11);
            femu_ps_expire_all(reg, ps5_ns(now));
          } else {
            CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(now)) == attempt);
          }
        }
        size_t forwarded;
        femu_ps_pull_result_t r = ps5_pull(reg, PS5_SOURCE, 2U, ps5_ns(now), &forwarded);
        CHECK(r.received_count == 0U && forwarded == 1U && ps5_pending(reg, PS5_SOURCE) == 0U);
        femu_ps_pull_result_free(&r);
        r = ps5_pull(reg, PS5_SINK, 2U, ps5_ns(now), NULL);
        CHECK(r.received_count == 1U);
        const femu_ps_stored_t *copy = r.received[0].message;
        CHECK(ps2_slice_is(copy->message.data, "head") && ps2_slice_is(copy->message.ordering_key, "same"));
        CHECK(copy->message.attr_count == count + (iam ? 4U : 0U));
        for (size_t i = 0U; i < count; i++) CHECK(ps5_attr_is(copy, keys[i], keys[i]));
        if (iam) {
          CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceDeliveryCount", "5"));
          CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceSubscription", "source"));
          CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceSubscriptionProject", "demo-model"));
          CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceTopicPublishTime", "1970-01-01T00:00:00+00:00"));
        }
        femu_ps_pull_result_free(&r);
        r = ps5_pull(reg, PS5_SOURCE, 2U, ps5_ns(now), NULL);
        CHECK(r.received_count == 1U && ps2_slice_is(r.received[0].message->message.data, "next"));
        femu_ps_pull_result_free(&r);
        femu_ps_registry_free(reg);
      }
    }
  }
}

/* state.rs:3071 and 3103 */
static FEMU_TEST_NOINLINE void test_ps_5_strict_metadata(void) {
  static const struct {
    int64_t nanos;
    const char *text;
  } kCases[] = {{0, "1970-01-01T00:00:00+00:00"},
                {10000000000LL, "1970-01-01T00:00:10+00:00"},
                {120000000LL, "1970-01-01T00:00:00.12+00:00"},
                {123456780LL, "1970-01-01T00:00:00.12345678+00:00"},
                {1, "1970-01-01T00:00:00.000000001+00:00"}};
  for (size_t c = 0U; c < sizeof(kCases) / sizeof(kCases[0]); c++) {
    femu_ps_registry_t *reg = ps5_iam_fixture_at(kCases[c].nanos);
    ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
    CHECK(femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD)));
    int64_t now = kCases[c].nanos;
    for (uint32_t attempt = 1U; attempt <= 5U; attempt++) {
      femu_ps_pull_result_t result = ps5_pull(reg, PS5_SOURCE, 1U, ps5_ns(now), NULL);
      CHECK(result.received_count == 1U && result.received[0].delivery_attempt == attempt);
      CHECK(result.received[0].message->publish_nanos == kCases[c].nanos);
      femu_ps_pull_result_free(&result);
      now += ps4_s(11);
    }
    size_t forwarded = 0U;
    femu_ps_pull_result_t result = ps5_pull(reg, PS5_SOURCE, 1U, ps5_ns(now), &forwarded);
    CHECK(result.received_count == 0U && forwarded == 1U);
    femu_ps_pull_result_free(&result);
    result = ps5_pull(reg, PS5_SINK, 1U, ps5_ns(now), NULL);
    CHECK(result.received_count == 1U);
    const femu_ps_stored_t *copy = result.received[0].message;
    CHECK(copy->publish_nanos == now && now != kCases[c].nanos);
    CHECK(copy->message.attr_count == 4U);
    CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceSubscription", "source"));
    CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceSubscriptionProject", "demo-model"));
    CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceDeliveryCount", "5"));
    CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceTopicPublishTime", kCases[c].text));
    CHECK(ps2_slice_is(copy->message.data, "model"));
    femu_ps_pull_result_free(&result);
    femu_ps_registry_free(reg);
  }

  /* The source's own attributes travel along; every reserved name a publisher forged is overwritten, not duplicated. */
  femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
  ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
  femu_ps_attr_t attrs[5] = {{ps2_s("zeta"), ps2_s("1")},
                             {ps2_s("CloudPubSubDeadLetterSourceDeliveryCount"), ps2_s("forged")},
                             {ps2_s("CloudPubSubDeadLetterSourceSubscription"), ps2_s("forged")},
                             {ps2_s("CloudPubSubDeadLetterSourceSubscriptionProject"), ps2_s("forged")},
                             {ps2_s("CloudPubSubDeadLetterSourceTopicPublishTime"), ps2_s("forged")}};
  femu_ps_message_t m = ps4_message("own");
  m.attrs = attrs;
  m.attr_count = 5U;
  m.ordering_key = ps2_s("k");
  PS3_OK(femu_ps_publish(reg, ps2_s(PS5_SOURCE_TOPIC), &m, 1U, 0, NULL, &err));
  femu_ps_pull_result_t first = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(0), NULL);
  CHECK(first.received_count == 2U);
  femu_ps_pull_result_free(&first);
  int64_t now = 0;
  for (int i = 0; i < 4; i++) {
    now += ps4_s(11);
    femu_ps_pull_result_t again = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(now), NULL);
    CHECK(again.received_count == 2U);
    femu_ps_pull_result_free(&again);
  }
  now += ps4_s(11);
  size_t forwarded = 0U;
  femu_ps_pull_result_t result = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(now), &forwarded);
  CHECK(forwarded == 2U && result.received_count == 0U);
  femu_ps_pull_result_free(&result);
  result = ps5_pull(reg, PS5_SINK, 10U, ps5_ns(now), NULL);
  CHECK(result.received_count == 2U);
  for (size_t i = 0U; i < 2U; i++) {
    const femu_ps_stored_t *copy = result.received[i].message;
    CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceDeliveryCount", "5"));
    CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceSubscription", "source"));
    CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceSubscriptionProject", "demo-model"));
    CHECK(ps5_attr_is(copy, "CloudPubSubDeadLetterSourceTopicPublishTime", "1970-01-01T00:00:00+00:00"));
    if (ps2_slice_is(copy->message.data, "own")) {
      CHECK(copy->message.attr_count == 5U && ps5_attr_is(copy, "zeta", "1"));
      CHECK(ps2_slice_is(copy->message.ordering_key, "k"));
    } else {
      CHECK(copy->message.attr_count == 4U);
    }
  }
  femu_ps_pull_result_free(&result);
  femu_ps_registry_free(reg);
}

/* state.rs:3147: without the grant requirement a strict registry forwards in the strict shape. */
static FEMU_TEST_NOINLINE void test_ps_5_grants_requirement(void) {
  for (int required = 0; required <= 1; required++) {
    femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
    femu_ps_set_dead_letter_grants_required(reg, required != 0);
    CHECK(femu_ps_dead_letter_grants_required(reg) == (required != 0));
    CHECK(femu_ps_dead_letter_iam_enforced(reg));
    CHECK(femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD)) == (required == 0));
    int64_t now = 0;
    for (uint32_t attempt = 1U; attempt <= 5U; attempt++) {
      femu_ps_pull_result_t result = ps5_pull(reg, PS5_SOURCE, 1U, ps5_ns(now), NULL);
      CHECK(result.received_count == 1U && result.received[0].delivery_attempt == attempt);
      femu_ps_pull_result_free(&result);
      now += ps4_s(11);
    }
    CHECK((ps5_pull_count(reg, PS5_SOURCE, 1U, ps5_ns(now)) == 0U) == (required == 0));
    femu_ps_pull_result_t forwarded = ps5_pull(reg, PS5_SINK, 1U, ps5_ns(now), NULL);
    CHECK(forwarded.received_count == (required == 0 ? 1U : 0U));
    if (forwarded.received_count == 1U) {
      CHECK(ps5_attr_is(forwarded.received[0].message, "CloudPubSubDeadLetterSourceDeliveryCount", "5"));
    }
    femu_ps_pull_result_free(&forwarded);
    femu_ps_registry_free(reg);
  }
  femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
  femu_ps_set_dead_letter_grants_required(reg, true);
  CHECK(!femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD)));
  ps5_write_iam(reg, PS5_SOURCE, PS5_SUBSCRIBER, true, PS5_MEMBER);
  CHECK(!femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD)));
  ps5_write_iam(reg, PS5_DEAD, PS5_PUBLISHER, true, PS5_MEMBER);
  CHECK(femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD)));
  /* Turning enforcement on again sets the requirement with it. */
  femu_ps_set_dead_letter_grants_required(reg, false);
  femu_ps_set_dead_letter_iam_enforcement(reg, true);
  CHECK(femu_ps_dead_letter_grants_required(reg));
  femu_ps_set_dead_letter_iam_enforcement(reg, false);
  CHECK(!femu_ps_dead_letter_grants_required(reg) && !femu_ps_dead_letter_iam_enforced(reg));
  femu_ps_registry_free(reg);
}

/* state.rs:3201 */
static FEMU_TEST_NOINLINE void test_ps_5_emulator_legacy(void) {
  femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
  femu_ps_set_dead_letter_iam_enforcement(reg, false);
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(0)) == attempt);
  CHECK(ps5_pull_count(reg, PS5_SOURCE, 1U, ps5_ns(0)) == 0U);
  femu_ps_pull_result_t result = ps5_pull(reg, PS5_SINK, 1U, ps5_ns(0), NULL);
  CHECK(result.received_count == 1U && result.received[0].message->message.attr_count == 0U);
  femu_ps_pull_result_free(&result);
  /* A fresh registry starts in the emulator mode. */
  femu_ps_registry_t *fresh = femu_ps_registry_new();
  CHECK(fresh != NULL && !femu_ps_dead_letter_iam_enforced(fresh) && !femu_ps_dead_letter_grants_required(fresh));
  CHECK(femu_ps_dead_letter_authorized(fresh, ps2_s("projects/a/subscriptions/s"), ps2_s("projects/b/topics/t")));
  femu_ps_registry_free(fresh);
  femu_ps_registry_free(reg);
}

/* The authority of a strict transfer, allowed and refused, including another project's destination, a destination that
   does not exist, grants to the wrong member or role or resource, and another project's service agent. */
static FEMU_TEST_NOINLINE void test_ps_5_authority_matrix(void) {
  enum { GRANT_NONE, GRANT_BOTH, GRANT_SOURCE_ONLY, GRANT_DEAD_ONLY, GRANT_SWAPPED_ROLES, GRANT_OTHER_MEMBER,
         GRANT_OWNER_ROLE, GRANT_DEAD_RECREATED, GRANT_DEAD_DELETED, GRANT_NO_NUMBER, GRANT_WRONG_NUMBER,
         GRANT_OTHER_PROJECT_NUMBER, GRANT_COUNT };
  for (int g = 0; g < GRANT_COUNT; g++) {
    femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
    switch (g) {
      case GRANT_BOTH: ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER); break;
      case GRANT_SOURCE_ONLY: ps5_write_iam(reg, PS5_SOURCE, PS5_SUBSCRIBER, true, PS5_MEMBER); break;
      case GRANT_DEAD_ONLY: ps5_write_iam(reg, PS5_DEAD, PS5_PUBLISHER, true, PS5_MEMBER); break;
      case GRANT_SWAPPED_ROLES:
        ps5_write_iam(reg, PS5_SOURCE, PS5_PUBLISHER, true, PS5_MEMBER);
        ps5_write_iam(reg, PS5_DEAD, PS5_SUBSCRIBER, true, PS5_MEMBER);
        break;
      case GRANT_OTHER_MEMBER: ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_OTHER_MEMBER); break;
      case GRANT_OWNER_ROLE:
        ps5_write_iam(reg, PS5_SOURCE, "roles/owner", true, PS5_MEMBER);
        ps5_write_iam(reg, PS5_DEAD, "roles/owner", true, PS5_MEMBER);
        break;
      case GRANT_DEAD_RECREATED:
        ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
        PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS5_SINK), &err));
        PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS5_DEAD), &err));
        PS3_OK(ps3_create_topic(reg, PS5_DEAD, &err));
        PS3_OK(ps3_create_sub(reg, PS5_SINK, PS5_DEAD, &err));
        break;
      case GRANT_DEAD_DELETED:
        ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
        PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS5_DEAD), &err));
        break;
      case GRANT_NO_NUMBER:
        ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
        PS3_OK(femu_ps_set_project_numbers(reg, NULL, 0U, &err));
        break;
      case GRANT_WRONG_NUMBER:
        ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
        ps5_set_number(reg, "demo-model", "987654321");
        break;
      case GRANT_OTHER_PROJECT_NUMBER:
        /* The destination project's service agent holds both grants: it is not the source project's agent. */
        ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
        ps5_set_number(reg, "demo-other", "123456789");
        break;
      default: break;
    }
    bool allowed = g == GRANT_BOTH;
    CHECK(femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD)) == allowed);
    int64_t now = 0;
    for (uint32_t attempt = 1U; attempt <= 5U; attempt++) {
      CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(now)) == attempt);
    }
    size_t forwarded = 0U;
    femu_ps_pull_result_t result = ps5_pull(reg, PS5_SOURCE, 1U, ps5_ns(now), &forwarded);
    if (allowed) {
      CHECK(result.received_count == 0U && forwarded == 1U);
    } else {
      /* Refused: the policy has no effect and delivery goes on. */
      CHECK(result.received_count == 1U && result.received[0].delivery_attempt == 6U && forwarded == 0U);
      CHECK(result.dead_letter_count == 0U);
    }
    femu_ps_pull_result_free(&result);
    if (g != GRANT_DEAD_DELETED) CHECK(ps5_pull_count(reg, PS5_SINK, 10U, ps5_ns(now)) == (allowed ? 1U : 0U));
    CHECK(!femu_ps_has_pending_dead_letters(reg));
    femu_ps_registry_free(reg);
  }

  /* The same grants in the emulator mode are not needed, and a strict registry without the requirement ignores them. */
  femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
  femu_ps_set_dead_letter_iam_enforcement(reg, false);
  CHECK(femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s("projects/x/topics/none")));
  femu_ps_set_dead_letter_iam_enforcement(reg, true);
  femu_ps_set_dead_letter_grants_required(reg, false);
  CHECK(femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s("projects/x/topics/none")));
  femu_ps_set_dead_letter_grants_required(reg, true);
  /* Names that are not names hold no grant. */
  ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
  CHECK(femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD)));
  CHECK(!femu_ps_dead_letter_authorized(reg, ps2_s(""), ps2_s(PS5_DEAD)));
  CHECK(!femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s("")));
  CHECK(!femu_ps_dead_letter_authorized(reg, ps2_s("projects/demo-model"), ps2_s(PS5_DEAD)));
  CHECK(!femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE "x"), ps2_s(PS5_DEAD)));
  CHECK(!femu_ps_dead_letter_authorized(reg, ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD "\x01")));
  const uint8_t nul_source[] = "projects/demo-model/subscriptions/source\0";
  CHECK(!femu_ps_dead_letter_authorized(reg, femu_slice_from_bytes(nul_source, sizeof(nul_source) - 1U),
                                        ps2_s(PS5_DEAD)));
  /* Another project's subscription is not covered by demo-model's agent (no number for it). */
  PS3_OK(ps3_create_topic(reg, "projects/demo-third/topics/third", &err));
  ps5_create_dl_sub(reg, "projects/demo-third/subscriptions/third-sub", "projects/demo-third/topics/third", PS5_DEAD, 5U, false);
  ps5_write_iam(reg, "projects/demo-third/subscriptions/third-sub", PS5_SUBSCRIBER, true, PS5_MEMBER);
  CHECK(!femu_ps_dead_letter_authorized(reg, ps2_s("projects/demo-third/subscriptions/third-sub"), ps2_s(PS5_DEAD)));
  femu_ps_registry_free(reg);
}

static FEMU_TEST_NOINLINE void test_ps_5_project_numbers(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_slice_t number;
  CHECK(!femu_ps_project_number(reg, ps2_s("p"), &number));
  femu_ps_project_number_t pairs[3] = {{ps2_s("b"), ps2_s("2")}, {ps2_s("a"), ps2_s("1")}, {ps2_s("b"), ps2_s("3")}};
  PS3_OK(femu_ps_set_project_numbers(reg, pairs, 3U, &err));
  CHECK(femu_ps_project_number(reg, ps2_s("a"), &number) && ps2_slice_is(number, "1"));
  /* A later pair for the same project wins (`BTreeMap::from`). */
  CHECK(femu_ps_project_number(reg, ps2_s("b"), &number) && ps2_slice_is(number, "3"));
  /* Zeros after the first digit are digits like any other. */
  femu_ps_project_number_t zeros[2] = {{ps2_s("a"), ps2_s("100")}, {ps2_s("b"), ps2_s("90000000000000000000")}};
  PS3_OK(femu_ps_set_project_numbers(reg, zeros, 2U, &err));
  CHECK(femu_ps_project_number(reg, ps2_s("a"), &number) && ps2_slice_is(number, "100"));
  /* An earlier pair of a project is replaced before validation, so its bad number is never looked at
     (state.rs:316 validates the map). */
  femu_ps_project_number_t shadowed[3] = {{ps2_s("a"), ps2_s("0bad")}, {ps2_s("a"), ps2_s("x")}, {ps2_s("a"), ps2_s("7")}};
  PS3_OK(femu_ps_set_project_numbers(reg, shadowed, 3U, &err));
  CHECK(femu_ps_project_number(reg, ps2_s("a"), &number) && ps2_slice_is(number, "7"));
  /* Projects that are prefixes of one another, and neighbours one byte apart, in a list long enough that the sort is
     not an insertion sort; each later duplicate wins wherever it sits. */
  static const char *const kProjects[] = {"proj-b", "proj", "proj-a", "proj-c", "proj-ab", "proj-b", "pro",
                                          "proj-a", "proj-d", "proj", "proj-c", "proj-b"};
  enum { kPairs = sizeof(kProjects) / sizeof(kProjects[0]) };
  femu_ps_project_number_t mixed[kPairs];
  char digits[kPairs][4];
  for (size_t i = 0U; i < kPairs; i++) {
    snprintf(digits[i], sizeof(digits[i]), "%zu", i + 1U);
    mixed[i].project = ps2_s(kProjects[i]);
    mixed[i].number = ps2_s(digits[i]);
  }
  PS3_OK(femu_ps_set_project_numbers(reg, mixed, kPairs, &err));
  for (size_t i = 0U; i < kPairs; i++) {
    size_t last = i;
    for (size_t j = i + 1U; j < kPairs; j++) {
      if (strcmp(kProjects[j], kProjects[i]) == 0) last = j;
    }
    CHECK(femu_ps_project_number(reg, ps2_s(kProjects[i]), &number) && ps2_slice_is(number, digits[last]));
  }
  /* Adjacent duplicates in a reversed list, the earlier of each with a bad number: the sort must keep every pair in
     input order however far it moves them, or a bad number would be the one kept and validated. */
  enum { kRuns = 48 };
  femu_ps_project_number_t reversed[2 * kRuns];
  char names[kRuns][8];
  char goods[kRuns][4];
  for (size_t i = 0U; i < kRuns; i++) {
    snprintf(names[i], sizeof(names[i]), "pr-%02zu", kRuns - 1U - i);
    snprintf(goods[i], sizeof(goods[i]), "%zu", i + 1U);
    reversed[2U * i].project = ps2_s(names[i]);
    reversed[2U * i].number = ps2_s("0bad");
    reversed[2U * i + 1U].project = ps2_s(names[i]);
    reversed[2U * i + 1U].number = ps2_s(goods[i]);
  }
  PS3_OK(femu_ps_set_project_numbers(reg, reversed, 2U * kRuns, &err));
  for (size_t i = 0U; i < kRuns; i++) {
    CHECK(femu_ps_project_number(reg, ps2_s(names[i]), &number) && ps2_slice_is(number, goods[i]));
  }
  PS3_OK(femu_ps_set_project_numbers(reg, mixed, kPairs, &err));
  static const char *const kAbsent[] = {"p", "proj-", "proj-aa", "proj-e", "proj-0", "q"};
  for (size_t i = 0U; i < sizeof(kAbsent) / sizeof(kAbsent[0]); i++) {
    CHECK(!femu_ps_project_number(reg, ps2_s(kAbsent[i]), &number));
  }
  PS3_OK(femu_ps_set_project_numbers(reg, pairs, 3U, &err));
  CHECK(!femu_ps_project_number(reg, ps2_s("c"), &number));
  CHECK(!femu_ps_project_number(reg, ps2_s(""), &number));

  static const char kNumberError[] = "Pub/Sub project numbers must be positive decimal strings";
  static const char *const kBadNumbers[] = {"", "0", "01", "1x", "x", "-5", "100000000000000000000", " 7", "7\n"};
  for (size_t i = 0U; i < sizeof(kBadNumbers) / sizeof(kBadNumbers[0]); i++) {
    femu_ps_project_number_t bad[2] = {{ps2_s("a"), ps2_s("1")}, {ps2_s("z"), ps2_s(kBadNumbers[i])}};
    PS3_FAILS(femu_ps_set_project_numbers(reg, bad, 2U, &err), FEMU_PS_INVALID_ARGUMENT, kNumberError);
  }
  const uint8_t nul_number[] = {'1', 0U};
  femu_ps_project_number_t with_nul = {ps2_s("a"), femu_slice_from_bytes(nul_number, 2U)};
  PS3_FAILS(femu_ps_set_project_numbers(reg, &with_nul, 1U, &err), FEMU_PS_INVALID_ARGUMENT, kNumberError);
  /* A refused call keeps the numbers that were there. */
  CHECK(femu_ps_project_number(reg, ps2_s("b"), &number) && ps2_slice_is(number, "3"));

  /* The project is validated like any project, before the numbers and in byte order. */
  femu_ps_error_t expected;
  femu_ps_error_init(&expected);
  CHECK(!femu_ps_validate_project(ps2_s(""), &expected));
  femu_ps_project_number_t empty_project[2] = {{ps2_s("z"), ps2_s("x")}, {ps2_s(""), ps2_s("1")}};
  PS3_FAILS(femu_ps_set_project_numbers(reg, empty_project, 2U, &err), expected.code, femu_ps_error_message(&expected));
  femu_ps_error_reset(&expected);
  const uint8_t nul_project[] = {'a', 0U, 'b'};
  CHECK(!femu_ps_validate_project(femu_slice_from_bytes(nul_project, 3U), &expected));
  femu_ps_project_number_t bad_project = {femu_slice_from_bytes(nul_project, 3U), ps2_s("1")};
  PS3_FAILS(femu_ps_set_project_numbers(reg, &bad_project, 1U, &err), expected.code, femu_ps_error_message(&expected));
  femu_ps_error_reset(&expected);
  char long_project[300];
  memset(long_project, 'p', sizeof(long_project) - 1U);
  long_project[sizeof(long_project) - 1U] = '\0';
  CHECK(!femu_ps_validate_project(ps2_s(long_project), &expected));
  femu_ps_project_number_t long_pair = {ps2_s(long_project), ps2_s("1")};
  PS3_FAILS(femu_ps_set_project_numbers(reg, &long_pair, 1U, &err), expected.code, femu_ps_error_message(&expected));
  femu_ps_error_reset(&expected);
  femu_ps_project_number_t slash = {ps2_s("a/b"), ps2_s("1")};
  CHECK(!femu_ps_validate_project(ps2_s("a/b"), &expected));
  PS3_FAILS(femu_ps_set_project_numbers(reg, &slash, 1U, &err), expected.code, femu_ps_error_message(&expected));
  femu_ps_error_reset(&expected);
  CHECK(femu_ps_project_number(reg, ps2_s("a"), &number) && ps2_slice_is(number, "1"));

  /* An empty list clears them; numbers survive a reset of the registry (state.rs:679). */
  PS3_OK(femu_ps_set_project_numbers(reg, pairs, 3U, &err));
  femu_ps_set_dead_letter_iam_enforcement(reg, true);
  femu_ps_registry_clear(reg);
  femu_ps_set_seed(reg, 7U);
  CHECK(femu_ps_project_number(reg, ps2_s("a"), &number) && femu_ps_dead_letter_iam_enforced(reg));
  PS3_OK(femu_ps_set_project_numbers(reg, NULL, 0U, &err));
  CHECK(!femu_ps_project_number(reg, ps2_s("a"), &number));
  femu_ps_registry_free(reg);
}

/* The model at state.rs:3304 (action 11) and lib.rs:3029: authority revoked between the pull and the publication. */
static FEMU_TEST_NOINLINE void test_ps_5_revoked_before_publish(void) {
  femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
  ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(0)) == attempt);
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = 1U;
  femu_ps_pull_result_t outcome;
  femu_ps_pull_result_init(&outcome);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS5_SOURCE), &request, ps5_ns(0), &outcome, &err));
  CHECK(outcome.received_count == 0U && outcome.dead_letter_count == 1U);
  femu_ps_forward_t forward = {ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD), outcome.dead_lettered[0]};
  CHECK(femu_ps_can_commit_dead_letter(reg, &forward));
  ps5_write_iam(reg, PS5_DEAD, PS5_PUBLISHER, false, PS5_MEMBER);
  CHECK(!femu_ps_can_commit_dead_letter(reg, &forward));
  femu_ps_prepared_t *prepared = (femu_ps_prepared_t *)1;
  PS3_FAILS(femu_ps_prepare_dead_letter_publication(reg, &forward, 0, &prepared, &err), FEMU_PS_FAILED_PRECONDITION,
            "dead-letter forwarding authority is absent");
  CHECK(prepared == NULL);
  CHECK(ps5_pull_count(reg, PS5_SINK, 1U, ps5_ns(0)) == 0U);
  CHECK(!femu_ps_has_pending_dead_letters(reg));
  /* The reservation went back to delivery with its attempts. */
  femu_ps_pull_result_t again = ps5_pull(reg, PS5_SOURCE, 1U, ps5_ns(0), NULL);
  CHECK(again.received_count == 1U && again.received[0].delivery_attempt == 6U);
  femu_ps_pull_result_free(&again);
  femu_ps_pull_result_free(&outcome);
  femu_ps_registry_free(reg);

  /* lib.rs:3029: a pending retry rechecks authority and restores source delivery. */
  reg = ps5_iam_fixture_at(0);
  ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(0)) == attempt);
  femu_ps_pull_result_init(&outcome);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS5_SOURCE), &request, ps5_ns(0), &outcome, &err));
  CHECK(outcome.dead_letter_count == 1U && femu_ps_has_pending_dead_letters(reg));
  femu_ps_pull_result_free(&outcome);
  ps5_write_iam(reg, PS5_DEAD, PS5_PUBLISHER, false, PS5_MEMBER);
  size_t forwarded = 9U;
  PS3_OK(femu_ps_retry_pending_dead_letters(reg, 0, &forwarded, &err));
  CHECK(forwarded == 0U && !femu_ps_has_pending_dead_letters(reg));
  CHECK(ps5_pull_count(reg, PS5_SINK, 1U, ps5_ns(0)) == 0U);
  CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(0)) == 6U);
  femu_ps_registry_free(reg);

  /* `commit_dead_letter` reports why it did not forward. */
  reg = ps5_iam_fixture_at(0);
  ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(0)) == attempt);
  femu_ps_pull_result_init(&outcome);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS5_SOURCE), &request, ps5_ns(0), &outcome, &err));
  forward.message = outcome.dead_lettered[0];
  PS3_OK(femu_ps_commit_dead_letter(reg, &forward, ps4_s(5), &err));
  /* A second commit of the same transfer is refused, and puts nothing back into delivery. */
  PS3_FAILS(femu_ps_commit_dead_letter(reg, &forward, ps4_s(5), &err), FEMU_PS_FAILED_PRECONDITION,
            "dead-letter forwarding authority is absent");
  CHECK(ps5_pull_count(reg, PS5_SOURCE, 1U, ps5_ns(ps4_s(6))) == 0U);
  femu_ps_pull_result_t sink = ps5_pull(reg, PS5_SINK, 10U, ps5_ns(ps4_s(6)), NULL);
  CHECK(sink.received_count == 1U && sink.received[0].message->publish_nanos == ps4_s(5));
  femu_ps_pull_result_free(&sink);
  femu_ps_pull_result_free(&outcome);
  femu_ps_registry_free(reg);
}

/* `can_commit_dead_letter`: the reservation must be this exact record of this subscription with this destination. */
static FEMU_TEST_NOINLINE void test_ps_5_commit_refusals(void) {
  {
    femu_ps_registry_t *missing = femu_ps_registry_new();
    CHECK(missing != NULL);
    femu_ps_pull_request_t request;
    memset(&request, 0, sizeof(request));
    request.max = 1U;
    femu_ps_pull_result_t none;
    femu_ps_pull_result_init(&none);
    size_t forwarded = 99U;
    femu_ps_error_t failed;
    femu_ps_error_init(&failed);
    CHECK(!femu_ps_pull_forwarding(missing, ps2_s(PS5_SOURCE), &request, ps5_ns(0), &none, &forwarded, &failed));
    CHECK(failed.code == FEMU_PS_NOT_FOUND && forwarded == 0U);
    femu_ps_error_reset(&failed);
    femu_ps_pull_result_free(&none);
    femu_ps_registry_free(missing);
  }
  static const char *const kAbsent = "dead-letter forwarding authority is absent";
  enum { R_SUB_DELETED, R_SUB_RECREATED, R_TOPIC_CHANGED, R_POLICY_REMOVED, R_COMPLETED, R_OTHER_RECORD, R_FOREIGN_SUB,
         R_RESUMED, R_COUNT };
  for (int r = 0; r < R_COUNT; r++) {
    femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
    femu_ps_set_dead_letter_iam_enforcement(reg, false);
    PS3_OK(ps3_create_topic(reg, "projects/demo-model/topics/elsewhere", &err));
    for (uint32_t attempt = 1U; attempt <= 5U; attempt++) CHECK(ps5_pull_nack(reg, PS5_SOURCE, ps5_ns(0)) == attempt);
    femu_ps_pull_request_t request;
    memset(&request, 0, sizeof(request));
    request.max = 1U;
    femu_ps_pull_result_t outcome;
    femu_ps_pull_result_init(&outcome);
    PS3_OK(femu_ps_pull(reg, ps2_s(PS5_SOURCE), &request, ps5_ns(0), &outcome, &err));
    CHECK(outcome.dead_letter_count == 1U);
    femu_ps_forward_t forward = {ps2_s(PS5_SOURCE), ps2_s(PS5_DEAD), outcome.dead_lettered[0]};
    CHECK(femu_ps_can_commit_dead_letter(reg, &forward));
    femu_ps_stored_t *copy = NULL;
    femu_ps_subscription_update_t update;
    memset(&update, 0, sizeof(update));
    switch (r) {
      case R_SUB_DELETED: PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS5_SOURCE), &err)); break;
      case R_SUB_RECREATED:
        PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS5_SOURCE), &err));
        ps5_create_dl_sub(reg, PS5_SOURCE, PS5_SOURCE_TOPIC, PS5_DEAD, 5U, false);
        break;
      case R_TOPIC_CHANGED:
      case R_POLICY_REMOVED:
        update.set_dead_letter_policy = true;
        update.has_dead_letter_policy = r == R_TOPIC_CHANGED;
        update.dead_letter_topic = ps2_s("projects/demo-model/topics/elsewhere");
        update.max_delivery_attempts = 5U;
        PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(PS5_SOURCE), &update, false, &err));
        break;
      case R_COMPLETED: {
        bool done = false;
        PS3_OK(femu_ps_complete_dead_letter(reg, ps2_s(PS5_SOURCE), outcome.dead_lettered[0]->message_id, &done, &err));
        CHECK(done);
        break;
      }
      case R_OTHER_RECORD:
        /* An equal message under the same id is still another record. */
        copy = femu_ps_stored_new(&outcome.dead_lettered[0]->message, outcome.dead_lettered[0]->message_id,
                                  outcome.dead_lettered[0]->publish_nanos);
        CHECK(copy != NULL);
        forward.message = copy;
        break;
      case R_FOREIGN_SUB: forward.source_subscription = ps2_s(PS5_SINK); break;
      case R_RESUMED: femu_ps_resume_dead_letter(reg, &forward, ps5_ns(0)); break;
      default: break;
    }
    CHECK(!femu_ps_can_commit_dead_letter(reg, &forward));
    femu_ps_prepared_t *prepared = NULL;
    PS3_FAILS(femu_ps_prepare_dead_letter_publication(reg, &forward, 0, &prepared, &err), FEMU_PS_FAILED_PRECONDITION,
              kAbsent);
    PS3_FAILS(femu_ps_commit_dead_letter(reg, &forward, 0, &err), FEMU_PS_FAILED_PRECONDITION, kAbsent);
    CHECK(ps5_pull_count(reg, PS5_SINK, 10U, ps5_ns(0)) == 0U);
    if (r == R_TOPIC_CHANGED || r == R_OTHER_RECORD || r == R_FOREIGN_SUB) {
      /* The refusal released the real reservation only when it named it. */
      CHECK(ps5_pending(reg, PS5_SOURCE) == (r == R_TOPIC_CHANGED ? 0U : 1U));
    }
    if (copy != NULL) femu_ps_stored_release(copy);
    femu_ps_pull_result_free(&outcome);
    femu_ps_registry_free(reg);
  }
}

/* `pending_dead_letters`: name order, log order, and only subscriptions that still have a policy. */
static FEMU_TEST_NOINLINE void test_ps_5_pending_list(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/inbox", &err));
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/dead-a", &err));
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/dead-b", &err));
  ps5_create_dl_sub(reg, "projects/p/subscriptions/s-b", "projects/p/topics/inbox", "projects/p/topics/dead-b", 5U, false);
  ps5_create_dl_sub(reg, "projects/p/subscriptions/s-a", "projects/p/topics/inbox", "projects/p/topics/dead-a", 5U, false);
  ps5_create_dl_sub(reg, "projects/p/subscriptions/s-c", "projects/p/topics/inbox", "projects/p/topics/dead-a", 5U, false);
  ps5_publish_at(reg, "projects/p/topics/inbox", "one", "", 0);
  ps5_publish_at(reg, "projects/p/topics/inbox", "two", "", 0);
  static const char *const kSubs[3] = {"projects/p/subscriptions/s-a", "projects/p/subscriptions/s-b",
                                       "projects/p/subscriptions/s-c"};
  for (int round = 0; round < 5; round++) {
    for (size_t s = 0U; s < 3U; s++) {
      femu_ps_pull_result_t r = ps5_pull(reg, kSubs[s], 10U, ps5_ns(ps4_s(11 * round)), NULL);
      CHECK(r.received_count == 2U);
      femu_ps_pull_result_free(&r);
    }
  }
  /* Destinations without subscriptions accept the copies; delete them so the transfers stay pending. */
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s("projects/p/topics/dead-a"), &err));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s("projects/p/topics/dead-b"), &err));
  for (size_t s = 0U; s < 3U; s++) {
    femu_ps_pull_result_t r = ps5_pull(reg, kSubs[s], 10U, ps5_ns(ps4_s(55)), NULL);
    CHECK(r.received_count == 0U && r.dead_letter_count == 2U);
    femu_ps_pull_result_free(&r);
  }
  femu_ps_forwards_t pending;
  PS3_OK(femu_ps_pending_dead_letters(reg, &pending, &err));
  CHECK(pending.count == 6U);
  static const char *const kOrder[6][3] = {
      {"projects/p/subscriptions/s-a", "projects/p/topics/dead-a", "one"},
      {"projects/p/subscriptions/s-a", "projects/p/topics/dead-a", "two"},
      {"projects/p/subscriptions/s-b", "projects/p/topics/dead-b", "one"},
      {"projects/p/subscriptions/s-b", "projects/p/topics/dead-b", "two"},
      {"projects/p/subscriptions/s-c", "projects/p/topics/dead-a", "one"},
      {"projects/p/subscriptions/s-c", "projects/p/topics/dead-a", "two"},
  };
  for (size_t i = 0U; i < 6U && i < pending.count; i++) {
    CHECK(ps2_slice_is(pending.items[i].source_subscription, kOrder[i][0]));
    CHECK(ps2_slice_is(pending.items[i].dead_letter_topic, kOrder[i][1]));
    CHECK(ps2_slice_is(pending.items[i].message->message.data, kOrder[i][2]));
  }
  femu_ps_forwards_free(&pending);
  femu_ps_forwards_free(&pending);
  /* A subscription whose policy is removed drops out of the list (its entries stay reserved until its next pull). */
  femu_ps_subscription_update_t update;
  memset(&update, 0, sizeof(update));
  update.set_dead_letter_policy = true;
  update.dead_letter_topic = ps2_s("");
  PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(kSubs[1]), &update, false, &err));
  PS3_OK(femu_ps_pending_dead_letters(reg, &pending, &err));
  CHECK(pending.count == 4U && ps2_slice_is(pending.items[2].source_subscription, kSubs[2]));
  femu_ps_forwards_free(&pending);
  CHECK(ps5_pending(reg, kSubs[1]) == 2U);
  femu_ps_pull_result_t r = ps5_pull(reg, kSubs[1], 10U, ps5_ns(ps4_s(55)), NULL);
  CHECK(r.received_count == 2U && r.received[0].delivery_attempt == 6U && ps5_pending(reg, kSubs[1]) == 0U);
  femu_ps_pull_result_free(&r);
  /* The retry of the rest: the destinations come back. */
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/dead-a", &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/sink", "projects/p/topics/dead-a", &err));
  size_t forwarded = 0U;
  PS3_OK(femu_ps_retry_pending_dead_letters(reg, ps4_s(60), &forwarded, &err));
  CHECK(forwarded == 4U && !femu_ps_has_pending_dead_letters(reg));
  r = ps5_pull(reg, "projects/p/subscriptions/sink", 10U, ps5_ns(ps4_s(60)), NULL);
  CHECK(r.received_count == 4U);
  /* The publications keep the pending order. */
  CHECK(ps2_slice_is(r.received[0].message->message.data, "one") && ps2_slice_is(r.received[1].message->message.data, "two"));
  femu_ps_pull_result_free(&r);
  femu_ps_registry_free(reg);
}

/* Ordering keys with transfers: a reserved message holds its key's successors until it completes, a released one is
   delivered before them again, and other keys flow on. */
static FEMU_TEST_NOINLINE void test_ps_5_ordering_with_transfers(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  const char *topic = "projects/p/topics/inbox";
  const char *dead = "projects/p/topics/dead";
  const char *sub = "projects/p/subscriptions/ordered";
  const char *sink = "projects/p/subscriptions/sink";
  PS3_OK(ps3_create_topic(reg, topic, &err));
  PS3_OK(ps3_create_topic(reg, dead, &err));
  ps5_create_dl_sub(reg, sub, topic, dead, 5U, true);
  PS3_OK(ps3_create_sub(reg, sink, dead, &err));
  ps5_publish_at(reg, topic, "a1", "a", 0);
  ps5_publish_at(reg, topic, "b1", "b", 0);
  ps5_publish_at(reg, topic, "u", "", 0);
  /* a1 is nacked five times; a2, published after its first delivery, waits behind the redelivered a1 every time (a
     first delivery does not hold its key, subscription.rs:991); b1 and u are acknowledged at once. */
  int64_t now = 0;
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) {
    if (attempt == 2U) ps5_publish_at(reg, topic, "a2", "a", 0);
    femu_ps_pull_result_t r = ps5_pull(reg, sub, 10U, ps5_ns(now), NULL);
    bool saw_a1 = false;
    for (size_t i = 0U; i < r.received_count; i++) {
      femu_slice_t data = r.received[i].message->message.data;
      CHECK(!ps2_slice_is(data, "a2"));
      femu_slice_t id = femu_slice_from_bytes((const uint8_t *)r.received[i].ack_id, r.received[i].ack_id_len);
      if (ps2_slice_is(data, "a1")) {
        saw_a1 = true;
        CHECK(r.received[i].delivery_attempt == attempt);
        PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(sub), &id, 1U, 0U, ps5_ns(now), &err));
      } else {
        PS3_OK(femu_ps_acknowledge(reg, ps2_s(sub), &id, 1U, NULL, &err));
      }
    }
    CHECK(saw_a1);
    femu_ps_pull_result_free(&r);
  }
  /* The destination is missing: a1 stays reserved and a2 stays held. */
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(dead), &err));
  ps5_publish_at(reg, topic, "b2", "b", 0);
  femu_ps_pull_result_t r = ps5_pull(reg, sub, 10U, ps5_ns(now), NULL);
  CHECK(r.received_count == 1U && ps2_slice_is(r.received[0].message->message.data, "b2"));
  CHECK(r.dead_letter_count == 1U && ps2_slice_is(r.dead_lettered[0]->message.data, "a1"));
  femu_ps_pull_result_free(&r);
  r = ps5_pull(reg, sub, 10U, ps5_ns(now + ps4_s(100)), NULL);
  for (size_t i = 0U; i < r.received_count; i++) CHECK(!ps2_slice_is(r.received[i].message->message.data, "a2"));
  femu_ps_pull_result_free(&r);
  /* Released, a1 comes before a2 again, with its attempts kept. */
  femu_ps_forwards_t pending;
  PS3_OK(femu_ps_pending_dead_letters(reg, &pending, &err));
  CHECK(pending.count == 1U);
  femu_ps_resume_dead_letter(reg, &pending.items[0], ps5_ns(now));
  femu_ps_forwards_free(&pending);
  femu_ps_subscription_update_t update;
  memset(&update, 0, sizeof(update));
  update.set_dead_letter_policy = true;
  update.dead_letter_topic = ps2_s("");
  PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(sub), &update, false, &err));
  r = ps5_pull(reg, sub, 10U, ps5_ns(now + ps4_s(200)), NULL);
  bool a1_first = false;
  for (size_t i = 0U; i < r.received_count; i++) {
    if (ps2_slice_is(r.received[i].message->message.data, "a1")) {
      a1_first = true;
      CHECK(r.received[i].delivery_attempt == 6U);
    }
    CHECK(!ps2_slice_is(r.received[i].message->message.data, "a2"));
  }
  CHECK(a1_first);
  femu_ps_pull_result_free(&r);
  femu_ps_registry_free(reg);

  /* With the destination present, the completed transfer acknowledges a1 and a2 follows in the same pull's wake. */
  reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, topic, &err));
  PS3_OK(ps3_create_topic(reg, dead, &err));
  ps5_create_dl_sub(reg, sub, topic, dead, 5U, true);
  PS3_OK(ps3_create_sub(reg, sink, dead, &err));
  ps5_publish_at(reg, topic, "a1", "a", 0);
  ps5_publish_at(reg, topic, "a2", "a", 0);
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) CHECK(ps5_pull_nack(reg, sub, ps5_ns(0)) == attempt);
  size_t forwarded = 0U;
  r = ps5_pull(reg, sub, 10U, ps5_ns(0), &forwarded);
  /* The pull that reserves a1 does not hand out a2 (the key is held while it reserves). */
  CHECK(forwarded == 1U && r.received_count == 0U);
  femu_ps_pull_result_free(&r);
  r = ps5_pull(reg, sub, 10U, ps5_ns(0), NULL);
  CHECK(r.received_count == 1U && ps2_slice_is(r.received[0].message->message.data, "a2"));
  CHECK(r.received[0].delivery_attempt == 1U);
  femu_ps_pull_result_free(&r);
  r = ps5_pull(reg, sink, 10U, ps5_ns(0), NULL);
  CHECK(r.received_count == 1U && ps2_slice_is(r.received[0].message->message.data, "a1"));
  /* The copy keeps the ordering key. */
  CHECK(ps2_slice_is(r.received[0].message->message.ordering_key, "a"));
  femu_ps_pull_result_free(&r);
  femu_ps_registry_free(reg);
}

/* Retry policies with transfers: the backoff after each failed attempt, then the transfer once the budget is used. */
static FEMU_TEST_NOINLINE void test_ps_5_retry_with_transfers(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  const char *topic = "projects/p/topics/inbox";
  const char *dead = "projects/p/topics/dead";
  const char *sub = "projects/p/subscriptions/retry";
  const char *sink = "projects/p/subscriptions/sink";
  PS3_OK(ps3_create_topic(reg, topic, &err));
  PS3_OK(ps3_create_topic(reg, dead, &err));
  femu_ps_subscription_config_t c = ps3_config(sub, topic);
  c.has_dead_letter_policy = true;
  c.dead_letter_topic = ps2_s(dead);
  c.max_delivery_attempts = 5U;
  c.has_retry_policy = true;
  c.retry_minimum_backoff = ps3_secs(10);
  c.retry_maximum_backoff = ps3_secs(60);
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  PS3_OK(ps3_create_sub(reg, sink, dead, &err));
  ps5_publish_at(reg, topic, "x", "", 0);
  /* Backoffs after attempts 1..4: 10, 20, 40, 60 seconds. */
  static const int64_t kBackoff[4] = {10, 20, 40, 60};
  int64_t now = 0;
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) {
    CHECK(ps5_pull_nack(reg, sub, ps5_ns(now)) == attempt);
    if (attempt == 5U) break;
    CHECK(ps5_pull_count(reg, sub, 1U, ps5_ns(now + ps4_s(kBackoff[attempt - 1U]) - 1)) == 0U);
    now += ps4_s(kBackoff[attempt - 1U]);
  }
  /* After the fifth nack the backoff still applies before the transfer: the message is not due yet. */
  size_t forwarded = 0U;
  femu_ps_pull_result_t r = ps5_pull(reg, sub, 1U, ps5_ns(now + ps4_s(60) - 1), &forwarded);
  CHECK(r.received_count == 0U && r.dead_letter_count == 0U && forwarded == 0U);
  femu_ps_pull_result_free(&r);
  r = ps5_pull(reg, sub, 1U, ps5_ns(now + ps4_s(60)), &forwarded);
  CHECK(r.received_count == 0U && r.dead_letter_count == 1U && forwarded == 1U);
  femu_ps_pull_result_free(&r);
  CHECK(ps5_pull_count(reg, sink, 1U, ps5_ns(now + ps4_s(60))) == 1U);
  femu_ps_registry_free(reg);

  /* An expired lease counts as a failed attempt like a nack; the minimum attempts (5) and the maximum (100). */
  static const uint32_t kBudgets[2] = {5U, 100U};
  for (size_t b = 0U; b < 2U; b++) {
    reg = femu_ps_registry_new();
    CHECK(reg != NULL);
    PS3_OK(ps3_create_topic(reg, topic, &err));
    PS3_OK(ps3_create_topic(reg, dead, &err));
    ps5_create_dl_sub(reg, sub, topic, dead, kBudgets[b], false);
    PS3_OK(ps3_create_sub(reg, sink, dead, &err));
    ps5_publish_at(reg, topic, "y", "", 0);
    now = 0;
    for (uint32_t attempt = 1U; attempt <= kBudgets[b]; attempt++) {
      femu_ps_pull_result_t one = ps5_pull(reg, sub, 1U, ps5_ns(now), NULL);
      CHECK(one.received_count == 1U && one.received[0].delivery_attempt == attempt);
      femu_ps_pull_result_free(&one);
      now += ps4_s(10);
    }
    r = ps5_pull(reg, sub, 1U, ps5_ns(now), &forwarded);
    CHECK(r.received_count == 0U && forwarded == 1U);
    femu_ps_pull_result_free(&r);
    CHECK(ps5_pull_count(reg, sink, 1U, ps5_ns(now)) == 1U);
    femu_ps_registry_free(reg);
  }
}

/* --- Memory --- */

/* A registry with one exhausted message: the next pull reserves and forwards it. */
static femu_ps_registry_t *ps5_alloc_fixture(bool strict) {
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_registry_t *reg = ps5_iam_fixture_at(0);
  if (strict) {
    ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
  } else {
    femu_ps_set_dead_letter_iam_enforcement(reg, false);
  }
  PS3_OK(ps3_create_sub(reg, "projects/demo-other/subscriptions/sink-2", PS5_DEAD, &err));
  ps5_publish_at(reg, PS5_SOURCE_TOPIC, "second", "", 0);
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) {
    femu_ps_pull_result_t r = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(0), NULL);
    CHECK(r.received_count == 2U);
    for (size_t i = 0U; i < r.received_count; i++) {
      femu_slice_t id = femu_slice_from_bytes((const uint8_t *)r.received[i].ack_id, r.received[i].ack_id_len);
      PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS5_SOURCE), &id, 1U, 0U, ps5_ns(0), &err));
    }
    femu_ps_pull_result_free(&r);
  }
  return reg;
}

/* Each transfer is all or nothing: a copy in both sinks and the source entry acknowledged, or no copy anywhere and the
   source entry still reserved (`reserved`; otherwise the pull that would have reserved it did not happen). */
static void ps5_check_transfers(femu_ps_registry_t *reg, bool reserved, size_t *done) {
  size_t sink1 = ps4_entries(reg, PS5_SINK);
  size_t sink2 = ps4_entries(reg, "projects/demo-other/subscriptions/sink-2");
  size_t pending = ps5_pending(reg, PS5_SOURCE);
  femu_ps_sub_ref_t ref = ps4_ref(reg, PS5_SOURCE);
  size_t unacked = 0U;
  femu_ps_sub_retention_accounting(ref.state, &unacked, NULL, NULL);
  CHECK(sink1 == sink2);
  CHECK(sink1 + unacked == 2U);
  CHECK(pending == (reserved ? unacked : 0U));
  *done = sink1;
}

static FEMU_TEST_NOINLINE void test_ps_5_alloc_failure(void) {
  for (int strict = 0; strict <= 1; strict++) {
    /* The forwarding pull: an allocation failure in the pull changes nothing; one in a transfer leaves that transfer
       pending, and the retry completes it. */
    femu_ps_registry_t *reg = ps5_alloc_fixture(strict != 0);
    femu_ps_registry_debug_fail_at(0U);
    femu_ps_pull_result_t r = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(0), NULL);
    size_t allocs = femu_ps_registry_debug_allocs();
    femu_ps_pull_result_free(&r);
    size_t done = 0U;
    ps5_check_transfers(reg, true, &done);
    CHECK(done == 2U && allocs >= 6U);
    femu_ps_registry_free(reg);
    for (size_t fail = 1U; fail <= allocs; fail++) {
      reg = ps5_alloc_fixture(strict != 0);
      femu_ps_buf_t before;
      femu_ps_buf_init(&before);
      ps4_registry_fingerprint(reg, &before);
      femu_ps_pull_request_t request;
      memset(&request, 0, sizeof(request));
      request.max = 10U;
      femu_ps_pull_result_t result;
      femu_ps_pull_result_init(&result);
      femu_ps_error_t err;
      femu_ps_error_init(&err);
      size_t forwarded = 77U;
      femu_ps_registry_debug_fail_at(fail);
      bool ok = femu_ps_pull_forwarding(reg, ps2_s(PS5_SOURCE), &request, ps5_ns(0), &result, &forwarded, &err);
      femu_ps_registry_debug_fail_at(0U);
      if (!ok) {
        CHECK(err.out_of_memory && result.received_count == 0U && result.dead_letter_count == 0U);
        femu_ps_buf_t now;
        femu_ps_buf_init(&now);
        ps4_registry_fingerprint(reg, &now);
        CHECK(ps4_same(&now, &before));
        femu_ps_buf_free(&now);
      } else {
        CHECK(result.dead_letter_count == 2U && forwarded <= 2U);
      }
      femu_ps_error_reset(&err);
      femu_ps_pull_result_free(&result);
      ps5_check_transfers(reg, ok, &done);
      if (ok) CHECK(done == forwarded);
      /* Whatever happened, the retry (or a new pull) finishes the work exactly once. */
      size_t retried = 0U;
      PS3_OK(femu_ps_retry_pending_dead_letters(reg, 0, &retried, &err));
      if (!ok) {
        r = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(0), NULL);
        femu_ps_pull_result_free(&r);
      }
      ps5_check_transfers(reg, true, &done);
      CHECK(done == 2U);
      femu_ps_buf_free(&before);
      femu_ps_registry_free(reg);
    }

    /* The retry of pending transfers. */
    reg = ps5_alloc_fixture(strict != 0);
    PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS5_DEAD), &err));
    r = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(0), NULL);
    /* A deleted destination holds no grant: strict delivers again instead of reserving. */
    CHECK(r.dead_letter_count == (strict != 0 ? 0U : 2U) && r.received_count == (strict != 0 ? 2U : 0U));
    femu_ps_pull_result_free(&r);
    femu_ps_registry_free(reg);
    reg = ps5_alloc_fixture(false);
    femu_ps_registry_debug_fail_at(0U);
    femu_ps_pull_request_t plain;
    memset(&plain, 0, sizeof(plain));
    plain.max = 10U;
    femu_ps_pull_result_init(&r);
    PS3_OK(femu_ps_pull(reg, ps2_s(PS5_SOURCE), &plain, ps5_ns(0), &r, &err));
    femu_ps_pull_result_free(&r);
    femu_ps_registry_debug_fail_at(0U);
    size_t retried = 0U;
    PS3_OK(femu_ps_retry_pending_dead_letters(reg, 0, &retried, &err));
    allocs = femu_ps_registry_debug_allocs();
    CHECK(retried == 2U);
    femu_ps_registry_free(reg);
    for (size_t fail = 1U; fail <= allocs; fail++) {
      reg = ps5_alloc_fixture(false);
      femu_ps_pull_result_init(&r);
      PS3_OK(femu_ps_pull(reg, ps2_s(PS5_SOURCE), &plain, ps5_ns(0), &r, &err));
      femu_ps_pull_result_free(&r);
      femu_ps_error_t err;
      femu_ps_error_init(&err);
      femu_ps_registry_debug_fail_at(fail);
      retried = 77U;
      bool ok = femu_ps_retry_pending_dead_letters(reg, 0, &retried, &err);
      femu_ps_registry_debug_fail_at(0U);
      if (!ok) CHECK(err.out_of_memory && retried == 0U);
      femu_ps_error_reset(&err);
      ps5_check_transfers(reg, true, &done);
      if (ok) CHECK(done == retried);
      PS3_OK(femu_ps_retry_pending_dead_letters(reg, 0, &retried, &err));
      ps5_check_transfers(reg, true, &done);
      CHECK(done == 2U);
      femu_ps_registry_free(reg);
    }
  }

  /* Setting the project numbers is all or nothing. */
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_project_number_t pairs[2] = {{ps2_s("a"), ps2_s("1")}, {ps2_s("b"), ps2_s("2")}};
  PS3_OK(femu_ps_set_project_numbers(reg, pairs, 1U, &err));
  femu_ps_registry_debug_fail_at(0U);
  PS3_OK(femu_ps_set_project_numbers(reg, pairs, 2U, &err));
  size_t allocs = femu_ps_registry_debug_allocs();
  CHECK(allocs >= 1U);
  PS3_OK(femu_ps_set_project_numbers(reg, pairs, 1U, &err));
  femu_slice_t number;
  for (size_t fail = 1U; fail <= allocs; fail++) {
    femu_ps_registry_debug_fail_at(fail);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(!femu_ps_set_project_numbers(reg, pairs, 2U, &err));
    femu_ps_registry_debug_fail_at(0U);
    CHECK(err.out_of_memory);
    femu_ps_error_reset(&err);
    CHECK(femu_ps_project_number(reg, ps2_s("a"), &number) && !femu_ps_project_number(reg, ps2_s("b"), &number));
  }
  femu_ps_registry_free(reg);

  /* The pending list: a failed copy leaves the caller an empty list. */
  reg = ps5_alloc_fixture(false);
  femu_ps_pull_request_t plain;
  memset(&plain, 0, sizeof(plain));
  plain.max = 10U;
  femu_ps_pull_result_t r;
  femu_ps_pull_result_init(&r);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS5_SOURCE), &plain, ps5_ns(0), &r, &err));
  femu_ps_pull_result_free(&r);
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_forwards_t pending;
  PS3_OK(femu_ps_pending_dead_letters(reg, &pending, &err));
  allocs = femu_ps_registry_debug_allocs();
  CHECK(pending.count == 2U && allocs >= 1U);
  femu_ps_forwards_free(&pending);
  for (size_t fail = 1U; fail <= allocs; fail++) {
    femu_ps_registry_debug_fail_at(fail);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(!femu_ps_pending_dead_letters(reg, &pending, &err));
    femu_ps_registry_debug_fail_at(0U);
    CHECK(err.out_of_memory && pending.count == 0U && pending.items == NULL);
    femu_ps_error_reset(&err);
  }
  femu_ps_registry_free(reg);
}

/* --- PS-4's left-overs: stale copies that a reclaim leaves behind the live entries --- */

static FEMU_TEST_NOINLINE void test_ps_5_stale_copies(void) {
  /* [A ACKED, B ACKED, C reserved] reclaims to [C]; the slots behind still hold the old copies. */
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  sub.config.has_dead_letter_policy = true;
  sub.config.dead_letter_topic = ps2_s("projects/demo-app/topics/dead");
  sub.config.max_delivery_attempts = 5U;
  ps4_enqueue(&sub, "A", "a", 100);
  ps4_enqueue(&sub, "B", "b", 100);
  ps4_enqueue(&sub, "C", "c", 100);
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  femu_ps_pull_result_t r = ps4_sub_pull(&sub, 2U, ps4_at(100));
  CHECK(r.received_count == 2U);
  for (size_t i = 0U; i < 2U; i++) CHECK(ps4_ack1(&sub, r.received[i].ack_id) == 1U);
  femu_ps_pull_result_free(&r);
  for (uint32_t attempt = 1U; attempt <= 5U; attempt++) {
    ps4_pull_one(&sub, ps4_at(100), "C", attempt, ack);
    ps4_modify(&sub, ack, 0U, ps4_at(100));
  }
  r = ps4_sub_pull(&sub, 10U, ps4_at(100));
  CHECK(r.dead_letter_count == 1U);
  femu_ps_pull_result_free(&r);
  /* Reach the byte bound so the next enqueue reclaims the acknowledged entries. */
  femu_ps_sub_debug_set_retained_bytes(sub.state, FEMU_PS_MAX_RETAINED_BYTES_PER_SUB);
  ps4_enqueue(&sub, "D", "d", 100);
  CHECK(femu_ps_sub_entry_count(sub.state) == 2U);
  CHECK(femu_ps_sub_pending_forward_count(sub.state) == 1U);
  femu_ps_stored_t *listed[4] = {NULL, NULL, NULL, NULL};
  CHECK(femu_ps_sub_pending_forwards(sub.state, listed, 4U) == 1U && listed[1] == NULL);
  CHECK(ps2_slice_is(listed[0]->message_id, "C"));
  uint32_t attempt = 0U;
  CHECK(femu_ps_sub_forwarding_attempt(sub.state, listed[0], &attempt) && attempt == 5U);
  CHECK(femu_ps_sub_complete_forward(sub.state, ps2_s("C")));
  /* The stale copy of C is not a second reservation. */
  CHECK(!femu_ps_sub_complete_forward(sub.state, ps2_s("C")));
  CHECK(femu_ps_sub_pending_forward_count(sub.state) == 0U);
  CHECK(femu_ps_sub_pending_forwards(sub.state, listed, 4U) == 0U);
  CHECK(!femu_ps_sub_forwarding_attempt(sub.state, listed[0], &attempt));
  ps4_sub_free(&sub);

  /* The same shape, then a revocation: only the live reservation goes back to delivery. */
  ps4_sub_init(&sub);
  sub.config.has_dead_letter_policy = true;
  sub.config.dead_letter_topic = ps2_s("projects/demo-app/topics/dead");
  sub.config.max_delivery_attempts = 5U;
  ps4_enqueue(&sub, "A", "a", 100);
  ps4_enqueue(&sub, "B", "b", 100);
  ps4_enqueue(&sub, "C", "c", 100);
  r = ps4_sub_pull(&sub, 2U, ps4_at(100));
  for (size_t i = 0U; i < 2U; i++) CHECK(ps4_ack1(&sub, r.received[i].ack_id) == 1U);
  femu_ps_pull_result_free(&r);
  for (uint32_t a = 1U; a <= 5U; a++) {
    ps4_pull_one(&sub, ps4_at(100), "C", a, ack);
    ps4_modify(&sub, ack, 0U, ps4_at(100));
  }
  r = ps4_sub_pull(&sub, 10U, ps4_at(100));
  femu_ps_pull_result_free(&r);
  femu_ps_sub_debug_set_retained_bytes(sub.state, FEMU_PS_MAX_RETAINED_BYTES_PER_SUB);
  ps4_enqueue(&sub, "D", "d", 100);
  femu_ps_pull_options_t plain = ps4_options(&sub, 10U);
  plain.forwarding_authorized = false;
  femu_ps_pull_result_init(&r);
  PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &plain, &r, &err));
  CHECK(r.received_count == 2U && femu_ps_sub_entry_count(sub.state) == 2U);
  femu_ps_pull_result_free(&r);
  femu_ps_buf_t fp;
  femu_ps_buf_init(&fp);
  femu_ps_sub_debug_fingerprint(sub.state, &fp);
  femu_ps_buf_free(&fp);
  ps4_sub_free(&sub);

  /* Eight entries fill the first array exactly; a revocation visits them and nothing past them (ASan watches the
     slot after the last). The reservation goes back with its attempts. */
  ps4_sub_init(&sub);
  sub.config.has_dead_letter_policy = true;
  sub.config.dead_letter_topic = ps2_s("projects/demo-app/topics/dead");
  sub.config.max_delivery_attempts = 5U;
  static const char *const kIds[8] = {"m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7"};
  for (size_t i = 0U; i < 8U; i++) ps4_enqueue(&sub, kIds[i], "x", 100);
  for (uint32_t a = 1U; a <= 5U; a++) {
    ps4_pull_one(&sub, ps4_at(100), "m0", a, ack);
    ps4_modify(&sub, ack, 0U, ps4_at(100));
  }
  r = ps4_sub_pull(&sub, 0U, ps4_at(100));
  femu_ps_pull_result_free(&r);
  r = ps4_sub_pull(&sub, 1U, ps4_at(100));
  CHECK(r.dead_letter_count == 1U && ps2_slice_is(r.dead_lettered[0]->message_id, "m0"));
  CHECK(r.received_count == 1U && ps2_slice_is(r.received[0].message->message_id, "m1"));
  femu_ps_pull_result_free(&r);
  CHECK(femu_ps_sub_entry_count(sub.state) == 8U && femu_ps_sub_pending_forward_count(sub.state) == 1U);
  femu_ps_pull_options_t revoked = ps4_options(&sub, 1U);
  revoked.forwarding_authorized = false;
  femu_ps_pull_result_init(&r);
  PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &revoked, &r, &err));
  CHECK(r.received_count == 1U && ps2_slice_is(r.received[0].message->message_id, "m0"));
  CHECK(r.received[0].delivery_attempt == 6U && femu_ps_sub_pending_forward_count(sub.state) == 0U);
  femu_ps_pull_result_free(&r);
  ps4_sub_free(&sub);
}

/* --- PICT --- */

typedef struct {
  bool ordered;
  int retry;    /* 0: none, 1: 10..60 s, 2: 0 s */
  int dead;     /* 0: none, 1: authorized (emulator), 2: strict with grants, 3: strict without grants, 4: missing topic */
  int failure;  /* 0: nack, 1: lease expiry */
  int keys;     /* 0: unkeyed, 1: one key, 2: two keys */
  uint32_t budget;
} ps5_row_t;

static bool ps5_parse_row(char **f, size_t nf, ps5_row_t *row) {
  if (nf != 6U) return false;
  row->ordered = strcmp(f[0], "ordered") == 0;
  row->retry = strcmp(f[1], "none") == 0 ? 0 : (strcmp(f[1], "bounded") == 0 ? 1 : 2);
  row->dead = strcmp(f[2], "none") == 0 ? 0
              : strcmp(f[2], "emulator") == 0 ? 1
              : strcmp(f[2], "strict-granted") == 0 ? 2
              : strcmp(f[2], "strict-ungranted") == 0 ? 3
                                                     : 4;
  row->failure = strcmp(f[3], "nack") == 0 ? 0 : 1;
  row->keys = strcmp(f[4], "unkeyed") == 0 ? 0 : (strcmp(f[4], "one-key") == 0 ? 1 : 2);
  row->budget = (uint32_t)strtoul(f[5], NULL, 10);
  return true;
}

/* The backoff after the `attempt`th failed delivery under the row's retry policy. */
static int64_t ps5_row_backoff(const ps5_row_t *row, uint32_t attempt) {
  if (row->retry != 1) return 0;
  int64_t b = ps4_s(10);
  for (uint32_t i = 1U; i < attempt && b < ps4_s(60); i++) b = b * 2 > ps4_s(60) ? ps4_s(60) : b * 2;
  return b;
}

static void ps5_run_row(const ps5_row_t *row) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  const char *topic = "projects/demo-model/topics/inbox";
  PS3_OK(ps3_create_topic(reg, topic, &err));
  PS3_OK(ps3_create_topic(reg, PS5_DEAD, &err));
  PS3_OK(ps3_create_sub(reg, PS5_SINK, PS5_DEAD, &err));
  femu_ps_subscription_config_t c = ps3_config(PS5_SOURCE, topic);
  c.enable_message_ordering = row->ordered;
  c.has_dead_letter_policy = row->dead != 0;
  c.dead_letter_topic = ps2_s(row->dead != 0 ? PS5_DEAD : "");
  c.max_delivery_attempts = row->budget;
  c.has_retry_policy = row->retry != 0;
  c.retry_minimum_backoff = ps3_secs(row->retry == 1 ? 10 : 0);
  c.retry_maximum_backoff = ps3_secs(row->retry == 1 ? 60 : 0);
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  if (row->dead == 2 || row->dead == 3) {
    femu_ps_set_dead_letter_iam_enforcement(reg, true);
    ps5_set_number(reg, "demo-model", "123456789");
    if (row->dead == 2) ps5_grant_both(reg, PS5_SOURCE, PS5_DEAD, PS5_MEMBER);
  }
  if (row->dead == 4) PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS5_DEAD), &err));
  /* The poisoned message first, then a successor of the same key (or of another key, or unkeyed). */
  const char *key1 = row->keys == 0 ? "" : "k1";
  const char *key2 = row->keys == 1 ? "k1" : (row->keys == 2 ? "k2" : "");
  ps5_publish_at(reg, topic, "poison", key1, 0);
  ps5_publish_at(reg, topic, "next", key2, 0);
  bool forwards = row->dead == 1 || row->dead == 2 || row->dead == 4;
  bool completes = row->dead == 1 || row->dead == 2;
  bool held = row->ordered && row->keys == 1;
  int64_t now = 0;
  uint32_t limit = forwards ? row->budget : row->budget + 2U;
  for (uint32_t attempt = 1U; attempt <= limit; attempt++) {
    /* The first delivery alone: a first delivery does not hold its key (subscription.rs:991). */
    femu_ps_pull_result_t r = ps5_pull(reg, PS5_SOURCE, attempt == 1U ? 1U : 10U, ps5_ns(now), NULL);
    bool saw = false;
    for (size_t i = 0U; i < r.received_count; i++) {
      femu_slice_t data = r.received[i].message->message.data;
      femu_slice_t id = femu_slice_from_bytes((const uint8_t *)r.received[i].ack_id, r.received[i].ack_id_len);
      if (ps2_slice_is(data, "poison")) {
        saw = true;
        CHECK(r.received[i].delivery_attempt == attempt);
        if (row->failure == 0) PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS5_SOURCE), &id, 1U, 0U, ps5_ns(now), &err));
      } else {
        CHECK(!held);
        PS3_OK(femu_ps_acknowledge(reg, ps2_s(PS5_SOURCE), &id, 1U, NULL, &err));
      }
    }
    if (!saw || r.dead_letter_count != 0U) {
      fprintf(stderr, "ps5: row ordered=%d retry=%d dead=%d failure=%d keys=%d budget=%u: attempt %u, %zu received\n",
              (int)row->ordered, row->retry, row->dead, row->failure, row->keys, (unsigned)row->budget,
              (unsigned)attempt, r.received_count);
    }
    CHECK(saw && r.dead_letter_count == 0U);
    femu_ps_pull_result_free(&r);
    /* A lease expiry needs the ack deadline to pass, and the backoff runs from when the expiry is observed; a nack
       starts the backoff at once. */
    if (row->failure == 1) {
      now += ps4_s(10);
      femu_ps_expire_all(reg, ps5_ns(now));
    }
    now += ps5_row_backoff(row, attempt);
  }
  size_t forwarded = 0U;
  femu_ps_pull_result_t r = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(now), &forwarded);
  if (forwards) {
    if (r.dead_letter_count != 1U || forwarded != (completes ? 1U : 0U)) {
      fprintf(stderr, "ps5: row ordered=%d retry=%d dead=%d failure=%d keys=%d budget=%u: %zu reserved, %zu forwarded\n",
              (int)row->ordered, row->retry, row->dead, row->failure, row->keys, (unsigned)row->budget,
              r.dead_letter_count, forwarded);
    }
    CHECK(r.dead_letter_count == 1U && forwarded == (completes ? 1U : 0U));
    for (size_t i = 0U; i < r.received_count; i++) CHECK(!ps2_slice_is(r.received[i].message->message.data, "poison"));
  } else {
    CHECK(r.dead_letter_count == 0U && r.received_count >= 1U);
    CHECK(ps2_slice_is(r.received[0].message->message.data, "poison") && r.received[0].delivery_attempt == limit + 1U);
  }
  /* A held successor waits for the transfer to complete; after it, it flows. */
  bool next_now = false;
  for (size_t i = 0U; i < r.received_count; i++) {
    if (ps2_slice_is(r.received[i].message->message.data, "next")) next_now = true;
  }
  CHECK(!next_now || !held);
  femu_ps_pull_result_free(&r);
  if (forwards) {
    CHECK(femu_ps_has_pending_dead_letters(reg) == !completes);
    if (held) {
      r = ps5_pull(reg, PS5_SOURCE, 10U, ps5_ns(now), NULL);
      CHECK(r.received_count == (completes ? 1U : 0U));
      femu_ps_pull_result_free(&r);
    }
    if (completes) {
      r = ps5_pull(reg, PS5_SINK, 10U, ps5_ns(now), NULL);
      CHECK(r.received_count == 1U && ps2_slice_is(r.received[0].message->message.data, "poison"));
      char budget[16];
      snprintf(budget, sizeof(budget), "%u", (unsigned)row->budget);
      if (row->dead == 2) {
        CHECK(ps5_attr_is(r.received[0].message, "CloudPubSubDeadLetterSourceDeliveryCount", budget));
      } else {
        CHECK(r.received[0].message->message.attr_count == 0U);
      }
      femu_ps_pull_result_free(&r);
    }
  }
  femu_ps_registry_free(reg);
}

static FEMU_TEST_NOINLINE void test_ps_5_pict(void) {
  static const char *const kFiles[2] = {"verification/pict/pubsub-dead-letter.tsv",
                                        "verification/pict/pubsub-dead-letter.seed.tsv"};
  for (size_t file = 0U; file < 2U; file++) {
    FILE *fp = fopen(kFiles[file], "r");
    CHECK(fp != NULL);
    if (fp == NULL) continue;
    char line[512];
    size_t rows = 0U;
    bool header = true;
    while (fgets(line, sizeof(line), fp) != NULL) {
      line[strcspn(line, "\r\n")] = '\0';
      if (header) {
        header = false;
        continue;
      }
      if (line[0] == '\0') continue;
      char *fields[8];
      size_t nf = ps2_split_tabs(line, fields, 8U);
      ps5_row_t row;
      CHECK(ps5_parse_row(fields, nf, &row));
      ps5_run_row(&row);
      rows++;
    }
    fclose(fp);
    CHECK(rows >= (file == 0U ? 20U : 8U));
  }
}
