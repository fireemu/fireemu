/* PS-6: Pub/Sub snapshots that capture messages, their byte budget, and seek to a time or a snapshot
   (native/pubsub/femu_ps_snapshot.c, the seek half of femu_ps_delivery.c, the snapshot admission of
   femu_ps_publish.c; reference: crates/fireemu-core-pubsub/src/state.rs:34-69,1616-2037,2281-2357,2659-2669 and its
   tests at 4372-4735, 4886-4930, 4990-5054, 5224-5322, 5381-5506, subscription.rs:1155-1367 and its tests at
   1959-2060, 2644-2700). test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_PS_6 and
   in test/suites/125-ps-6.suite. The differential oracle (tools/diff-oracle/src/pubsub_snapshot.rs) checks random
   operation sequences against the reference. */

#include "femu_ps_snapshot.h"

#define FEMU_TEST_SUITES_PS_6(X)           \
  X(test_ps_6_kernels)                     \
  X(test_ps_6_seek_to_time)                \
  X(test_ps_6_seek_releases_forwards)      \
  X(test_ps_6_snapshot_replays_backlog)    \
  X(test_ps_6_snapshot_filter_and_missing) \
  X(test_ps_6_retention_exempt)            \
  X(test_ps_6_topic_incarnation)           \
  X(test_ps_6_budget)                      \
  X(test_ps_6_failed_seek)                 \
  X(test_ps_6_names)                       \
  X(test_ps_6_prepared_publication)        \
  X(test_ps_6_alloc_failure)               \
  X(test_ps_6_clear)                       \
  X(test_ps_6_seek_order_and_bounds)       \
  X(test_ps_6_update_recharges)            \
  X(test_ps_6_pict)

/* --- Shared helpers --- */

#define PS6_T "projects/p/topics/events"
#define PS6_SRC "projects/p/subscriptions/source-sub"
#define PS6_RPL "projects/p/subscriptions/replay-sub"
#define PS6_SNAP "projects/p/snapshots/checkpoint"
#define PS6_SEC 1000000000LL

static femu_ps_times_t ps6_at(int64_t seconds) { return femu_ps_times_logical(seconds * PS6_SEC); }

/* A registry with the topic `PS6_T` and the subscription `PS6_SRC` on it. */
static femu_ps_registry_t *ps6_registry(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS6_T, &err));
  PS3_OK(ps3_create_sub(reg, PS6_SRC, PS6_T, &err));
  return reg;
}

/* Publishes one message with `data` (and attribute kind=`kind` unless NULL) at `seconds`. */
static void ps6_publish(femu_ps_registry_t *reg, const char *topic, const char *data, const char *kind,
                        int64_t seconds) {
  femu_ps_message_t m = ps4_message(data);
  femu_ps_attr_t attr = {ps2_s("kind"), ps2_s(kind != NULL ? kind : "")};
  if (kind != NULL) {
    m.attrs = &attr;
    m.attr_count = 1U;
  }
  PS3_OK(femu_ps_publish(reg, ps2_s(topic), &m, 1U, seconds * PS6_SEC, NULL, &err));
}

static femu_ps_pull_result_t ps6_pull(femu_ps_registry_t *reg, const char *sub, size_t max, femu_ps_times_t times) {
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = max;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_pull(reg, ps2_s(sub), &request, times, &result, &err));
  return result;
}

/* The data of the received messages joined by ",", then the result is freed. */
static bool ps6_pull_bodies(femu_ps_registry_t *reg, const char *sub, size_t max, femu_ps_times_t times,
                            const char *expected) {
  femu_ps_pull_result_t result = ps6_pull(reg, sub, max, times);
  char got[512];
  size_t len = 0U;
  got[0] = '\0';
  for (size_t i = 0U; i < result.received_count; i++) {
    femu_slice_t data = result.received[i].message->message.data;
    if (len + data.len + 2U >= sizeof(got)) break;
    if (i > 0U) got[len++] = ',';
    memcpy(got + len, data.ptr, data.len);
    len += data.len;
    got[len] = '\0';
  }
  femu_ps_pull_result_free(&result);
  bool ok = strcmp(got, expected) == 0;
  if (!ok) fprintf(stderr, "ps6: expected [%s], got [%s]\n", expected, got);
  return ok;
}

static size_t ps6_ack(femu_ps_registry_t *reg, const char *sub, const char *ack_id) {
  femu_slice_t id = ps2_s(ack_id);
  size_t acked = 99U;
  PS3_OK(femu_ps_acknowledge(reg, ps2_s(sub), &id, 1U, &acked, &err));
  return acked;
}

static bool ps6_snapshot(femu_ps_registry_t *reg, const char *name, const char *sub, int64_t seconds,
                         femu_ps_error_t *err) {
  return femu_ps_create_snapshot(reg, ps2_s(name), ps2_s(sub), NULL, 0U, seconds * PS6_SEC, NULL, err);
}

/* `snapshot_non_label_bytes` of a snapshot with these name, owner and topic lengths and references. */
static uint64_t ps6_non_label(size_t name, size_t owner, size_t topic, uint64_t references) {
  return 192U + 256U + (88U + name) + (88U + owner) + topic + references;
}

/* `snapshot_shared_message_bytes` of a message without attributes or key, with a seventeen-digit id. */
static uint64_t ps6_shared(size_t data) { return 112U + 16U + data + 88U + 17U; }

/* --- Kernels and byte accounting --- */

static void test_ps_6_kernels(void) {
  CHECK(femu_ps_snapshot_string_bytes(0U) == 88U);
  CHECK(femu_ps_snapshot_string_bytes(17U) == 105U);
  CHECK(femu_ps_snapshot_reference_bytes(17U, true) == 16U + 105U + 105U);
  CHECK(femu_ps_snapshot_reference_bytes(17U, false) == 16U + 105U);
  CHECK(femu_ps_snapshot_reference_bytes(0U, false) == 104U);
  CHECK(femu_ps_snapshot_budget_fits(0U, FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES));
  CHECK(!femu_ps_snapshot_budget_fits(0U, FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES + 1U));
  CHECK(femu_ps_snapshot_budget_fits(FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES, 0U));
  CHECK(!femu_ps_snapshot_budget_fits(FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES, 1U));
  CHECK(!femu_ps_snapshot_budget_fits(FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES + 1U, 0U));
  CHECK(!femu_ps_snapshot_budget_fits(1U, UINT64_MAX));

  /* A message with a key and two attributes: every string is charged with its header. */
  femu_ps_message_t m = ps4_message("payload");
  m.ordering_key = ps2_s("key");
  femu_ps_attr_t attrs[2] = {{ps2_s("b"), ps2_s("22")}, {ps2_s("a"), ps2_s("1")}};
  m.attrs = attrs;
  m.attr_count = 2U;
  femu_ps_stored_t *stored = femu_ps_stored_new(&m, ps2_s("12345"), 0);
  CHECK(stored != NULL);
  CHECK(femu_ps_snapshot_shared_message_bytes(stored) ==
        112U + 16U + 7U + 3U + (88U + 1U + 88U + 2U) + (88U + 1U + 88U + 1U) + (88U + 5U));
  femu_ps_stored_release(stored);
  CHECK(femu_ps_snapshot_label_bytes(NULL, 0U) == 0U);
  CHECK(femu_ps_snapshot_label_bytes(attrs, 2U) == (88U + 1U + 88U + 2U) + (88U + 1U + 88U + 1U));

  /* The id table: inserts, lookups, removals across collisions and growth. */
  femu_ps_id_table_t table;
  femu_ps_id_table_init(&table, true);
  CHECK(femu_ps_id_table_find(&table, ps2_s("x")) == NULL);
  femu_ps_stored_t *records[40];
  for (size_t i = 0U; i < 40U; i++) {
    char id[8];
    snprintf(id, sizeof(id), "id-%zu", i);
    records[i] = femu_ps_stored_new(&m, ps2_s(id), 0);
    CHECK(records[i] != NULL);
    CHECK(femu_ps_id_table_reserve(&table, 1U));
    femu_ps_id_slot_t *slot = femu_ps_id_table_insert(&table, records[i]);
    CHECK(slot->value == 0U);
    slot->value = i + 1U;
  }
  CHECK(table.count == 40U);
  for (size_t i = 0U; i < 40U; i += 2U) femu_ps_id_table_remove(&table, femu_ps_id_table_find(&table, records[i]->message_id));
  CHECK(table.count == 20U);
  for (size_t i = 0U; i < 40U; i++) {
    femu_ps_id_slot_t *slot = femu_ps_id_table_find(&table, records[i]->message_id);
    CHECK((slot != NULL) == (i % 2U == 1U));
    if (slot != NULL) CHECK(slot->value == i + 1U);
  }
  /* A second record with an id already present finds the same slot. */
  femu_ps_stored_t *twin = femu_ps_stored_new(&m, ps2_s("id-1"), 0);
  CHECK(twin != NULL);
  CHECK(femu_ps_id_table_reserve(&table, 1U));
  CHECK(femu_ps_id_table_insert(&table, twin)->value == 2U);
  CHECK(table.count == 20U);
  femu_ps_stored_release(twin);
  for (size_t i = 0U; i < 40U; i++) femu_ps_stored_release(records[i]);
  femu_ps_id_table_free(&table);

  /* Random inserts and removals against a plain model: removal must keep every id of a probe run reachable,
   * including runs that wrap past the end of the table. */
  femu_ps_stored_t *pool[24];
  for (size_t i = 0U; i < 24U; i++) {
    char id[8];
    snprintf(id, sizeof(id), "r%zu", i);
    pool[i] = femu_ps_stored_new(&m, ps2_s(id), 0);
    CHECK(pool[i] != NULL);
  }
  femu_ps_id_table_init(&table, false);
  bool present[24] = {false};
  size_t live = 0U;
  uint64_t state = 0x9e3779b97f4a7c15ULL;
  for (size_t step = 0U; step < 6000U; step++) {
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    size_t k = (size_t)(state >> 33) % 24U;
    if ((state >> 20) % 3U != 0U) {
      CHECK(femu_ps_id_table_reserve(&table, 1U));
      femu_ps_id_slot_t *slot = femu_ps_id_table_insert(&table, pool[k]);
      if (!present[k]) {
        CHECK(slot->value == 0U);
        slot->value = k + 100U;
        present[k] = true;
        live++;
      }
    } else if (present[k]) {
      femu_ps_id_table_remove(&table, femu_ps_id_table_find(&table, pool[k]->message_id));
      present[k] = false;
      live--;
    }
    CHECK(table.count == live);
    for (size_t i = 0U; i < 24U; i++) {
      femu_ps_id_slot_t *slot = femu_ps_id_table_find(&table, pool[i]->message_id);
      CHECK((slot != NULL) == present[i]);
      if (slot != NULL) CHECK(slot->value == i + 100U && slot->owner == pool[i]);
    }
  }
  femu_ps_id_table_free(&table);

  /* Probe runs that wrap: ids whose FNV-1a hash (the table's) puts them at slots 14, 15 and 0 of a 16-slot table,
   * with at most 8 live so the table keeps 16 slots. */
  femu_ps_stored_t *wrap[12];
  size_t found[3] = {0U, 0U, 0U};
  size_t nwrap = 0U;
  for (unsigned candidate = 0U; nwrap < 12U && candidate < 100000U; candidate++) {
    char id[12];
    snprintf(id, sizeof(id), "w%u", candidate);
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0U; id[i] != '\0'; i++) {
      hash ^= (uint8_t)id[i];
      hash *= 1099511628211ULL;
    }
    size_t home = (size_t)(hash & 15U);
    size_t cls = home == 14U ? 0U : home == 15U ? 1U : home == 0U ? 2U : 3U;
    if (cls == 3U || found[cls] == 4U) continue;
    found[cls]++;
    wrap[nwrap] = femu_ps_stored_new(&m, ps2_s(id), 0);
    CHECK(wrap[nwrap] != NULL);
    nwrap++;
  }
  CHECK(nwrap == 12U);
  femu_ps_id_table_init(&table, false);
  bool in[12] = {false};
  live = 0U;
  for (size_t step = 0U; step < 6000U; step++) {
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    size_t k = (size_t)(state >> 33) % 12U;
    if (!in[k] && live < 8U) {
      CHECK(femu_ps_id_table_reserve(&table, 1U));
      femu_ps_id_table_insert(&table, wrap[k])->value = k + 1U;
      in[k] = true;
      live++;
    } else if (in[k]) {
      femu_ps_id_table_remove(&table, femu_ps_id_table_find(&table, wrap[k]->message_id));
      in[k] = false;
      live--;
    }
    CHECK(table.cap == 16U && table.count == live);
    for (size_t i = 0U; i < 12U; i++) {
      femu_ps_id_slot_t *slot = femu_ps_id_table_find(&table, wrap[i]->message_id);
      CHECK((slot != NULL) == in[i]);
      if (slot != NULL) CHECK(slot->value == i + 1U);
    }
  }
  femu_ps_id_table_free(&table);
  for (size_t i = 0U; i < 12U; i++) femu_ps_stored_release(wrap[i]);

  /* A capture grows to hold a batch larger than twice what it has. */
  femu_ps_snap_capture_t capture;
  femu_ps_snap_capture_init(&capture);
  CHECK(femu_ps_snap_capture_reserve(&capture, 8U));
  for (size_t i = 0U; i < 8U; i++) femu_ps_snap_capture_push(&capture, pool[i], i % 2U == 0U);
  CHECK(femu_ps_snap_capture_reserve(&capture, 9U));
  CHECK(capture.cap >= 17U);
  for (size_t i = 8U; i < 17U; i++) femu_ps_snap_capture_push(&capture, pool[i], false);
  CHECK(capture.count == 17U);
  for (size_t i = 0U; i < 24U; i++) {
    CHECK(femu_ps_snap_capture_retained(&capture, pool[i]->message_id) == (i < 17U));
    CHECK(femu_ps_snap_capture_unacked(&capture, pool[i]->message_id) == (i < 8U && i % 2U == 0U));
  }
  femu_ps_snap_capture_free(&capture);
  for (size_t i = 0U; i < 24U; i++) femu_ps_stored_release(pool[i]);
}

/* --- Seek to a time --- */

static void test_ps_6_seek_to_time(void) {
  /* subscription.rs:2644: everything acknowledged; a seek to 150 replays the message published at 200 only. */
  femu_ps_registry_t *reg = ps6_registry();
  ps6_publish(reg, PS6_T, "a", NULL, 100);
  ps6_publish(reg, PS6_T, "b", NULL, 200);
  femu_ps_pull_result_t first = ps6_pull(reg, PS6_SRC, 10U, ps6_at(300));
  CHECK(first.received_count == 2U);
  CHECK(ps6_ack(reg, PS6_SRC, first.received[0].ack_id) == 1U);
  CHECK(ps6_ack(reg, PS6_SRC, first.received[1].ack_id) == 1U);
  femu_ps_pull_result_free(&first);
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 150 * PS6_SEC, ps6_at(300), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(300), "b"));

  /* A seek ends every lease: the earlier ack id does nothing, and the replay starts again at attempt 1. */
  femu_ps_pull_result_t leased = ps6_pull(reg, PS6_SRC, 10U, ps6_at(301));
  CHECK(leased.received_count == 0U); /* "b" is leased by the pull above */
  femu_ps_pull_result_free(&leased);
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 0, ps6_at(301), &err));
  femu_ps_pull_result_t again = ps6_pull(reg, PS6_SRC, 10U, ps6_at(301));
  CHECK(again.received_count == 2U);
  CHECK(again.received[0].delivery_attempt == 1U && again.received[1].delivery_attempt == 1U);
  char held[FEMU_PS_ACK_ID_LEN + 1U];
  memcpy(held, again.received[0].ack_id, sizeof(held));
  femu_ps_pull_result_free(&again);
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 0, ps6_at(302), &err));
  CHECK(ps6_ack(reg, PS6_SRC, held) == 0U);
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(302), "a,b"));

  /* A time exactly at a publication replays it; a time after all of them skips everything. */
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 200 * PS6_SEC, ps6_at(303), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(303), "b"));
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 200 * PS6_SEC + 1, ps6_at(304), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(304), ""));
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_SRC), &ref));
  CHECK(femu_ps_sub_outstanding_count(ref.state) == 0U);
  size_t unacked = 9U;
  femu_ps_sub_retention_accounting(ref.state, &unacked, NULL, NULL);
  CHECK(unacked == 0U);

  /* An ordered subscription seeks too (subscription.rs:1151): the replay keeps each key in publish order. */
  femu_ps_subscription_config_t ordered = ps3_config("projects/p/subscriptions/ordered", PS6_T);
  ordered.enable_message_ordering = true;
  PS3_OK(femu_ps_registry_create_subscription(reg, &ordered, &err));
  const char *keys[4] = {"k", "k", "j", "k"};
  const char *bodies[4] = {"1", "2", "3", "4"};
  for (size_t i = 0U; i < 4U; i++) {
    femu_ps_message_t m = ps4_message(bodies[i]);
    m.ordering_key = ps2_s(keys[i]);
    PS3_OK(femu_ps_publish(reg, ps2_s(PS6_T), &m, 1U, (400 + (int64_t)i * 100) * PS6_SEC, NULL, &err));
  }
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s("projects/p/subscriptions/ordered"), 550 * PS6_SEC, ps6_at(800), &err));
  CHECK(ps6_pull_bodies(reg, "projects/p/subscriptions/ordered", 10U, ps6_at(800), "3,4"));

  /* An unknown subscription is NOT_FOUND and the time does not matter. */
  PS3_FAILS(femu_ps_seek_to_time(reg, ps2_s("projects/p/subscriptions/absent"), 0, ps6_at(1), &err), FEMU_PS_NOT_FOUND,
            "subscription projects/p/subscriptions/absent not found");
  femu_ps_registry_free(reg);

  /* The clock can move back between the historical and ordinary publishes. */
  reg = femu_ps_registry_new();
  femu_ps_topic_t retained = {.name = ps2_s(PS6_T), .has_message_retention = true, .message_retention = {1200, 0}};
  PS3_OK(femu_ps_registry_create_topic(reg, &retained, &err));
  femu_ps_message_t keyed = ps4_message("later");
  keyed.ordering_key = ps2_s("k");
  PS3_OK(femu_ps_publish(reg, retained.name, &keyed, 1U, 200 * PS6_SEC, NULL, &err));
  femu_ps_subscription_config_t short_sub = ps3_config(PS6_SRC, PS6_T);
  short_sub.has_message_retention = true;
  short_sub.message_retention.seconds = 600;
  PS3_OK(femu_ps_registry_create_subscription(reg, &short_sub, &err));
  PS3_OK(femu_ps_registry_create_subscription(reg, &ordered, &err));
  keyed.data = ps2_s("earlier");
  PS3_OK(femu_ps_publish(reg, retained.name, &keyed, 1U, 100 * PS6_SEC, NULL, &err));
  PS3_OK(femu_ps_seek_to_time(reg, ordered.name, 0, ps6_at(900), &err));
  CHECK(ps6_pull_bodies(reg, "projects/p/subscriptions/ordered", 1U, ps6_at(900), "earlier"));
  PS3_OK(femu_ps_seek_to_time(reg, short_sub.name, 0, ps6_at(900), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(900), "earlier,later"));
  PS3_OK(femu_ps_seek_to_time(reg, short_sub.name, 0, ps6_at(901), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(1400), ""));
  femu_ps_topic_update_t shrink = {.set_message_retention = true, .has_message_retention = true,
                                    .message_retention = {600, 0}, .logical_now = 900 * PS6_SEC};
  PS3_OK(femu_ps_registry_update_topic(reg, retained.name, &shrink, false, &err));
  shrink.message_retention.seconds = 1200;
  PS3_OK(femu_ps_registry_update_topic(reg, retained.name, &shrink, false, &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/fresh", PS6_T, &err));
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s("projects/p/subscriptions/fresh"), 0, ps6_at(900), &err));
  CHECK(ps6_pull_bodies(reg, "projects/p/subscriptions/fresh", 10U, ps6_at(900), ""));
  femu_ps_registry_free(reg);

  /* DOC-D06: before subscription creation, inclusive seek target, exclusive expiry. */
  reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_topic_t topic = {.name = ps2_s(PS6_T), .has_message_retention = true, .message_retention = {600, 0}};
  /* No intervening read or publish prunes the history before the extension. */
  PS3_OK(femu_ps_registry_create_topic(reg, &topic, &err));
  ps6_publish(reg, PS6_T, "expired", NULL, 100);
  femu_ps_topic_update_t extend = {.set_message_retention = true, .has_message_retention = true,
                                    .message_retention = {1200, 0}, .logical_now = 701 * PS6_SEC};
  PS3_OK(femu_ps_registry_update_topic(reg, topic.name, &extend, false, &err));
  PS3_OK(ps3_create_sub(reg, PS6_SRC, PS6_T, &err));
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 0, ps6_at(701), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(701), ""));
  femu_ps_registry_free(reg);

  reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(femu_ps_registry_create_topic(reg, &topic, &err));
  PS3_OK(ps3_create_sub(reg, PS6_SRC, PS6_T, &err));
  ps6_publish(reg, PS6_T, "default", NULL, 100);
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 1U, ps6_at(701), "default"));
  femu_ps_registry_free(reg);

  reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(femu_ps_registry_create_topic(reg, &topic, &err));
  ps6_publish(reg, PS6_T, "old", NULL, 100);
  ps6_publish(reg, PS6_T, "new", NULL, 101);
  PS3_OK(ps3_create_sub(reg, PS6_SRC, PS6_T, &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(102), ""));
  ps6_publish(reg, PS6_T, "live", NULL, 103);
#ifdef FEMU_TEST_ALLOC_COUNTERS
  femu_ps_error_t oom;
  femu_ps_error_init(&oom);
  femu_ps_registry_debug_fail_at(1U);
  bool restored = femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 0, ps6_at(104), &oom);
  femu_ps_registry_debug_fail_at(0U);
  CHECK(!restored && oom.out_of_memory);
  femu_ps_error_reset(&oom);
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(104), "live"));
#endif
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 101 * PS6_SEC, ps6_at(104), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(104), "new,live"));
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 0, ps6_at(699), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(699), "old,new,live"));
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 0, ps6_at(700), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(700), "new,live"));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS6_T), &err));
  PS3_OK(femu_ps_registry_create_topic(reg, &topic, &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/fresh", PS6_T, &err));
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s("projects/p/subscriptions/fresh"), 0, ps6_at(700), &err));
  CHECK(ps6_pull_bodies(reg, "projects/p/subscriptions/fresh", 10U, ps6_at(700), ""));
  femu_ps_registry_free(reg);
}

/* --- Seek and dead-letter reservations --- */

#define PS6_DEAD "projects/p/topics/dead"

/* A source with a dead-letter policy of five attempts towards `PS6_DEAD`, whose one message is reserved by the sixth
 * pull and handed back in `held` (a reference the caller releases). The destination was deleted after the
 * subscription was created, so the reservation stays pending. */
static femu_ps_registry_t *ps6_reserved(femu_ps_stored_t **held, int64_t *now) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS6_T, &err));
  femu_ps_subscription_config_t c = ps3_config(PS6_SRC, PS6_T);
  c.has_dead_letter_policy = true;
  c.dead_letter_topic = ps2_s(PS6_DEAD);
  c.max_delivery_attempts = 5U;
  PS3_OK(ps3_create_topic(reg, PS6_DEAD, &err));
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS6_DEAD), &err));
  ps6_publish(reg, PS6_T, "x", NULL, 100);
  int64_t t = 100;
  for (int i = 0; i < 5; i++) {
    femu_ps_pull_result_t r = ps6_pull(reg, PS6_SRC, 10U, ps6_at(t));
    CHECK(r.received_count == 1U);
    femu_ps_pull_result_free(&r);
    t += 11;
  }
  femu_ps_pull_result_t r = ps6_pull(reg, PS6_SRC, 10U, ps6_at(t));
  CHECK(r.received_count == 0U && r.dead_letter_count == 1U);
  *held = femu_ps_stored_retain(r.dead_lettered[0]);
  femu_ps_pull_result_free(&r);
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_SRC), &ref));
  CHECK(femu_ps_sub_pending_forward_count(ref.state) == 1U);
  *now = t;
  return reg;
}

static void ps6_late_commit_refused(femu_ps_registry_t *reg, femu_ps_stored_t *held, int64_t now) {
  /* The destination appears; the superseded transfer still cannot complete or publish. */
  if (!femu_ps_registry_topic_exists(reg, ps2_s(PS6_DEAD))) PS3_OK(ps3_create_topic(reg, PS6_DEAD, &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/sink", PS6_DEAD, &err));
  femu_ps_forward_t forward = {ps2_s(PS6_SRC), ps2_s(PS6_DEAD), held};
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  CHECK(!femu_ps_commit_dead_letter(reg, &forward, now * PS6_SEC, &err));
  femu_ps_error_reset(&err);
  bool completed = true;
  PS3_OK(femu_ps_complete_dead_letter(reg, ps2_s(PS6_SRC), held->message_id, &completed, &err));
  CHECK(!completed);
  CHECK(ps6_pull_bodies(reg, "projects/p/subscriptions/sink", 10U, ps6_at(now), ""));
}

static void test_ps_6_seek_releases_forwards(void) {
  /* subscription.rs:1959: a seek past the reserved message releases the reservation for good. */
  femu_ps_stored_t *held = NULL;
  int64_t now = 0;
  femu_ps_registry_t *reg = ps6_reserved(&held, &now);
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 200 * PS6_SEC, ps6_at(now), &err));
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_SRC), &ref));
  CHECK(femu_ps_sub_pending_forward_count(ref.state) == 0U);
  CHECK(!femu_ps_has_pending_dead_letters(reg));
  ps6_late_commit_refused(reg, held, now);
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(now), ""));
  femu_ps_stored_release(held);
  femu_ps_registry_free(reg);

  /* subscription.rs:1974: a seek before it replays it with a fresh budget; the late transfer is refused. */
  reg = ps6_reserved(&held, &now);
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), 50 * PS6_SEC, ps6_at(now), &err));
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_SRC), &ref));
  CHECK(femu_ps_sub_pending_forward_count(ref.state) == 0U);
  ps6_late_commit_refused(reg, held, now);
  femu_ps_pull_result_t replayed = ps6_pull(reg, PS6_SRC, 10U, ps6_at(now));
  CHECK(replayed.received_count == 1U && replayed.received[0].delivery_attempt == 1U);
  femu_ps_pull_result_free(&replayed);
  femu_ps_stored_release(held);
  femu_ps_registry_free(reg);

  /* A seek to a snapshot taken while the message was reserved replays it (it was unacknowledged) and also supersedes
   * the transfer. */
  reg = ps6_reserved(&held, &now);
  PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_SRC, now, &err));
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), ps2_s(PS6_SNAP), ps6_at(now), &err));
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_SRC), &ref));
  CHECK(femu_ps_sub_pending_forward_count(ref.state) == 0U);
  ps6_late_commit_refused(reg, held, now);
  replayed = ps6_pull(reg, PS6_SRC, 10U, ps6_at(now));
  CHECK(replayed.received_count == 1U && replayed.received[0].delivery_attempt == 1U);
  femu_ps_pull_result_free(&replayed);
  femu_ps_stored_release(held);
  femu_ps_registry_free(reg);
}

/* --- Seek to a snapshot --- */

static void test_ps_6_snapshot_replays_backlog(void) {
  /* state.rs:4372: the acknowledged message stays skipped; the backlog and a later publication replay into a
   * subscription created after the source was deleted. */
  femu_ps_registry_t *reg = ps6_registry();
  femu_ps_message_t two[2] = {ps4_message("acked"), ps4_message("backlog")};
  PS3_OK(femu_ps_publish(reg, ps2_s(PS6_T), two, 2U, 1000 * PS6_SEC, NULL, &err));
  femu_ps_pull_result_t pulled = ps6_pull(reg, PS6_SRC, 10U, ps6_at(1000));
  CHECK(pulled.received_count == 2U);
  CHECK(ps6_ack(reg, PS6_SRC, pulled.received[0].ack_id) == 1U);
  femu_ps_pull_result_free(&pulled);
  femu_ps_snapshot_t snap;
  PS3_OK(femu_ps_create_snapshot(reg, ps2_s(PS6_SNAP), ps2_s(PS6_SRC), NULL, 0U, 1001 * PS6_SEC, &snap, &err));
  CHECK(ps2_slice_is(snap.name, PS6_SNAP) && ps2_slice_is(snap.topic, PS6_T));
  CHECK(snap.created_at_nanos == 1001 * PS6_SEC);
  CHECK(femu_ps_registry_topic_count(reg) == 1U);
  CHECK(ps2_slice_is(femu_ps_registry_topic_name_at(reg, 0U), PS6_T));
  /* The oldest unacknowledged message is one second old. */
  CHECK(snap.expire_at_nanos == 1001 * PS6_SEC + FEMU_PS_SNAPSHOT_TTL_SECONDS * PS6_SEC - PS6_SEC);
  /* The snapshot retains both messages. Only the unacknowledged one will replay. */
  size_t captured = 0U;
  uint64_t bytes = 0U;
  CHECK(femu_ps_registry_snapshot_count(reg) == 1U);
  CHECK(ps2_slice_is(femu_ps_snapshot_resource_at(reg, 0U, &captured, &bytes), PS6_SNAP));
  CHECK(captured == 2U && bytes == strlen("acked") + strlen("backlog"));
  ps6_publish(reg, PS6_T, "future", NULL, 1002);
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS6_SRC), &err));
  PS3_OK(ps3_create_sub(reg, PS6_RPL, PS6_T, &err));
  /* A later publication also stays in the snapshot after its source subscription is deleted. */
  CHECK(ps2_slice_is(femu_ps_snapshot_resource_at(reg, 0U, &captured, &bytes), PS6_SNAP));
  CHECK(captured == 3U && bytes == strlen("acked") + strlen("backlog") + strlen("future"));
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s(PS6_SNAP), ps6_at(1002), &err));
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(1002), "backlog,future"));
  femu_ps_names_t names;
  CHECK(femu_ps_registry_list_snapshots(reg, ps2_s("p"), 1002 * PS6_SEC, &names));
  CHECK(names.count == 1U);
  femu_ps_names_free(&names);

  /* Seeking the source itself back: what it acknowledged since the snapshot comes back; what it acknowledged before
   * stays acknowledged; a message published after the snapshot replays. */
  PS3_OK(ps3_create_sub(reg, PS6_SRC, PS6_T, &err));
  ps6_publish(reg, PS6_T, "m1", NULL, 2000);
  ps6_publish(reg, PS6_T, "m2", NULL, 2001);
  femu_ps_pull_result_t one = ps6_pull(reg, PS6_SRC, 1U, ps6_at(2002));
  CHECK(one.received_count == 1U);
  CHECK(ps6_ack(reg, PS6_SRC, one.received[0].ack_id) == 1U);
  femu_ps_pull_result_free(&one);
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/second", PS6_SRC, 2003, &err));
  ps6_publish(reg, PS6_T, "m3", NULL, 2004);
  femu_ps_pull_result_t all = ps6_pull(reg, PS6_SRC, 10U, ps6_at(2005));
  CHECK(all.received_count == 2U);
  for (size_t i = 0U; i < all.received_count; i++) CHECK(ps6_ack(reg, PS6_SRC, all.received[i].ack_id) == 1U);
  femu_ps_pull_result_free(&all);
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), ps2_s("projects/p/snapshots/second"), ps6_at(2006), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(2006), "m2,m3"));
  /* The other snapshot captured the predecessor's log and every later publication to the topic, all unacknowledged
   * except "acked": the messages this log lacks go after its own (each of which the snapshot holds). */
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), ps2_s(PS6_SNAP), ps6_at(2007), &err));
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(2007), "m1,m2,m3,backlog,future"));
  femu_ps_registry_free(reg);
}

static void test_ps_6_snapshot_filter_and_missing(void) {
  /* state.rs:4416: the target's filter applies to the captured messages and to those published later. */
  femu_ps_registry_t *reg = ps6_registry();
  ps6_publish(reg, PS6_T, "keep", "keep", 100);
  ps6_publish(reg, PS6_T, "drop", "drop", 100);
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/filtered", PS6_SRC, 100, &err));
  ps6_publish(reg, PS6_T, "future-keep", "keep", 100);
  ps6_publish(reg, PS6_T, "future-drop", "drop", 100);
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS6_SRC), &err));
  femu_ps_subscription_config_t c = ps3_config(PS6_RPL, PS6_T);
  c.filter = ps2_s("attributes.kind = \"keep\"");
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s("projects/p/snapshots/filtered"), ps6_at(100), &err));
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(100), "keep,future-keep"));

  /* A subscription with its own later messages: the captured ones go before the first message published at or after
   * the snapshot that the snapshot does not hold (subscription.rs:1330). */
  ps6_publish(reg, PS6_T, "own", "keep", 200);
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s("projects/p/snapshots/filtered"), ps6_at(201), &err));
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(201), "keep,future-keep,own"));
  /* Seeking twice inserts nothing twice. */
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s("projects/p/snapshots/filtered"), ps6_at(202), &err));
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(202), "keep,future-keep,own"));
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_RPL), &ref));
  CHECK(femu_ps_sub_entry_count(ref.state) == 3U);
  femu_ps_registry_free(reg);
}

static void test_ps_6_retention_exempt(void) {
  /* subscription.rs:776,852: entries restored by a snapshot seek do not expire with the subscription's retention. */
  femu_ps_registry_t *reg = ps6_registry();
  femu_ps_subscription_config_t c = ps3_config(PS6_RPL, PS6_T);
  c.has_message_retention = true;
  c.message_retention = ps3_secs(600);
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  ps6_publish(reg, PS6_T, "old", NULL, 100);
  PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_SRC, 100, &err));
  /* Ten minutes later the retention drops it from the replay subscription... */
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(800), ""));
  /* ...the snapshot brings it back, and it no longer expires. */
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s(PS6_SNAP), ps6_at(800), &err));
  femu_ps_expire_all(reg, ps6_at(5000));
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(5000), "old"));
  /* A lease of a restored message that lapses requeues it instead of dropping it. */
  femu_ps_expire_all(reg, ps6_at(5100));
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(5100), "old"));
  /* A later publication is not exempt; a seek to a time keeps each entry's exemption as it was. */
  ps6_publish(reg, PS6_T, "fresh", NULL, 6000);
  PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_RPL), 0, ps6_at(6000), &err));
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(6700), "old"));
  femu_ps_registry_free(reg);
}

static void test_ps_6_topic_incarnation(void) {
  /* state.rs:4528: a re-created topic is another topic. */
  femu_ps_registry_t *reg = ps6_registry();
  ps6_publish(reg, PS6_T, "old", NULL, 100);
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/old-incarnation", PS6_SRC, 100, &err));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS6_T), &err));
  /* The source now reports the deleted topic: it can neither be snapshotted nor seek to the snapshot. */
  PS3_FAILS(ps6_snapshot(reg, "projects/p/snapshots/orphan", PS6_SRC, 100, &err), FEMU_PS_NOT_FOUND,
            "topic _deleted-topic_ not found");
  PS3_FAILS(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), ps2_s("projects/p/snapshots/old-incarnation"), ps6_at(100),
                                     &err),
            FEMU_PS_FAILED_PRECONDITION,
            "The subscription's topic (_deleted-topic_) is different from that of the snapshot (projects/p/topics/events); "
            "they must match in order for Seek work. Note that if a topic is deleted and then re-created with the same "
            "name, it is considered a distinct topic for these purposes.");
  PS3_OK(ps3_create_topic(reg, PS6_T, &err));
  ps6_publish(reg, PS6_T, "new", NULL, 100);
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/target-sub", PS6_T, &err));
  femu_ps_names_t names;
  PS3_OK(femu_ps_registry_list_topic_snapshots(reg, ps2_s(PS6_T), 100 * PS6_SEC, &names, &err));
  CHECK(names.count == 0U);
  femu_ps_names_free(&names);
  PS3_FAILS_LIKE(femu_ps_seek_to_snapshot(reg, ps2_s("projects/p/subscriptions/target-sub"),
                                          ps2_s("projects/p/snapshots/old-incarnation"), ps6_at(100), &err),
                 FEMU_PS_FAILED_PRECONDITION, "The subscription's topic (projects/p/topics/events) is different");
  /* The new topic's publication did not reach the old snapshot. */
  CHECK(femu_ps_snapshot_retained_bytes(reg) ==
        ps6_non_label(36U, 1U, 24U, femu_ps_snapshot_reference_bytes(17U, true)) + ps6_shared(3U));
  femu_ps_registry_free(reg);

  /* state.rs:4569: a snapshot of a subscription in another project than its topic belongs to the subscription's
   * project; a subscription of a third project on that topic may seek to it. */
  reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, "projects/source-project/topics/events", &err));
  PS3_OK(ps3_create_sub(reg, "projects/consumer-project/subscriptions/source-sub", "projects/source-project/topics/events",
                        &err));
  ps6_publish(reg, "projects/source-project/topics/events", "retained", NULL, 100);
  const char *cross = "projects/consumer-project/snapshots/cross-project";
  PS3_OK(ps6_snapshot(reg, cross, "projects/consumer-project/subscriptions/source-sub", 100, &err));
  CHECK(femu_ps_registry_list_snapshots(reg, ps2_s("consumer-project"), 100 * PS6_SEC, &names));
  CHECK(names.count == 1U);
  femu_ps_names_free(&names);
  CHECK(femu_ps_registry_list_snapshots(reg, ps2_s("source-project"), 100 * PS6_SEC, &names));
  CHECK(names.count == 0U);
  femu_ps_names_free(&names);
  PS3_OK(ps3_create_sub(reg, "projects/other-project/subscriptions/target-sub", "projects/source-project/topics/events",
                        &err));
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s("projects/other-project/subscriptions/target-sub"), ps2_s(cross),
                                  ps6_at(100), &err));
  CHECK(ps6_pull_bodies(reg, "projects/other-project/subscriptions/target-sub", 10U, ps6_at(100), "retained"));
  femu_ps_registry_clear_project(reg, ps2_s("source-project"));
  femu_ps_snapshot_t snap;
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s(cross), 100 * PS6_SEC, &snap, &err));
  femu_ps_registry_clear_project(reg, ps2_s("consumer-project"));
  PS3_FAILS(femu_ps_registry_get_snapshot(reg, ps2_s(cross), 100 * PS6_SEC, &snap, &err), FEMU_PS_NOT_FOUND,
            "snapshot projects/consumer-project/snapshots/cross-project not found");
  CHECK(femu_ps_snapshot_retained_bytes(reg) == 0U);
  femu_ps_registry_free(reg);
}

/* --- The byte budget --- */

static void test_ps_6_budget(void) {
  /* state.rs:4492: the bytes come back at deletion and at the TTL boundary. */
  femu_ps_registry_t *reg = ps6_registry();
  ps6_publish(reg, PS6_T, "retained", NULL, 100);
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/deleted", PS6_SRC, 100, &err));
  uint64_t one = ps6_non_label(28U, 1U, 24U, femu_ps_snapshot_reference_bytes(17U, true)) + ps6_shared(8U);
  CHECK(femu_ps_snapshot_retained_bytes(reg) == one);
  /* A second snapshot of the same message pays for its own references only. */
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/other", PS6_SRC, 100, &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) ==
        one + ps6_non_label(26U, 1U, 24U, femu_ps_snapshot_reference_bytes(17U, true)));
  PS3_OK(femu_ps_registry_delete_snapshot(reg, ps2_s("projects/p/snapshots/deleted"), 100 * PS6_SEC, &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) == one - 2U);
  PS3_OK(femu_ps_registry_delete_snapshot(reg, ps2_s("projects/p/snapshots/other"), 100 * PS6_SEC, &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) == 0U);
  /* An acknowledged message is charged a single id copy; a publication after creation is charged as unacknowledged. */
  femu_ps_pull_result_t r = ps6_pull(reg, PS6_SRC, 1U, ps6_at(100));
  CHECK(ps6_ack(reg, PS6_SRC, r.received[0].ack_id) == 1U);
  femu_ps_pull_result_free(&r);
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/expiring", PS6_SRC, 100, &err));
  uint64_t acked = ps6_non_label(29U, 1U, 24U, femu_ps_snapshot_reference_bytes(17U, false)) + ps6_shared(8U);
  CHECK(femu_ps_snapshot_retained_bytes(reg) == acked);
  ps6_publish(reg, PS6_T, "later", NULL, 101);
  CHECK(femu_ps_snapshot_retained_bytes(reg) == acked + femu_ps_snapshot_reference_bytes(17U, true) + ps6_shared(5U));
  /* Labels are charged and released by an update. */
  femu_ps_attr_t label = {ps2_s("environment"), ps2_s("test")};
  femu_ps_snapshot_t snap;
  uint64_t before = femu_ps_snapshot_retained_bytes(reg);
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s("projects/p/snapshots/expiring"), &label, 1U, 101 * PS6_SEC, &snap,
                                          &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) == before + 88U + 11U + 88U + 4U);
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s("projects/p/snapshots/expiring"), NULL, 0U, 101 * PS6_SEC, &snap,
                                          &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) == before);
  /* The snapshot lives seven days from its creation (its only unacknowledged message was published after it). */
  femu_ps_registry_expire_snapshots(reg, (100 + FEMU_PS_SNAPSHOT_TTL_SECONDS) * PS6_SEC - 1);
  CHECK(femu_ps_registry_snapshot_count(reg) == 1U);
  femu_ps_registry_expire_snapshots(reg, (100 + FEMU_PS_SNAPSHOT_TTL_SECONDS) * PS6_SEC);
  CHECK(femu_ps_registry_snapshot_count(reg) == 0U);
  CHECK(femu_ps_snapshot_retained_bytes(reg) == 0U);
  femu_ps_registry_free(reg);

#ifdef FEMU_TEST_ALLOC_COUNTERS
  /* state.rs:4990: an update is refused one byte past the bound and accepted at it, and the labels stay. */
  reg = ps6_registry();
  ps6_publish(reg, PS6_T, "pending", NULL, 100);
  femu_ps_attr_t old_label = {ps2_s("label"), ps2_s("old")};
  PS3_OK(femu_ps_create_snapshot(reg, ps2_s("projects/p/snapshots/edit"), ps2_s(PS6_SRC), &old_label, 1U,
                                 100 * PS6_SEC, NULL, &err));
  femu_ps_attr_t new_label = {ps2_s("label"), ps2_s("newer")};
  /* old 3 bytes, new 5: the update adds 2. */
  femu_ps_snapshot_debug_set_retained_bytes(reg, FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES - 2U + 1U);
  PS3_FAILS(femu_ps_registry_update_snapshot(reg, ps2_s("projects/p/snapshots/edit"), &new_label, 1U, 100 * PS6_SEC,
                                             &snap, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "snapshots retain at most 67108864 bytes");
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/edit"), 100 * PS6_SEC, &snap, &err));
  CHECK(snap.label_count == 1U && ps2_slice_is(snap.labels[0].value, "old"));
  femu_ps_snapshot_debug_set_retained_bytes(reg, FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES - 2U);
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s("projects/p/snapshots/edit"), &new_label, 1U, 100 * PS6_SEC,
                                          &snap, &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) == FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES);
  /* At the bound a new snapshot is refused (after the lifetime check) and nothing changes. */
  PS3_FAILS(ps6_snapshot(reg, "projects/p/snapshots/more", PS6_SRC, 100, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "snapshots retain at most 67108864 bytes");
  CHECK(femu_ps_registry_snapshot_count(reg) == 1U);
  /* A publication to the topic is refused too, before any subscription sees it; another topic is unaffected. */
  femu_ps_message_t m = ps4_message("b");
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS6_T), &m, 1U, 100 * PS6_SEC, NULL, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "snapshots retain at most 67108864 bytes");
  CHECK(ps6_pull_bodies(reg, PS6_SRC, 10U, ps6_at(100), "pending"));
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/other", &err));
  PS3_OK(femu_ps_publish(reg, ps2_s("projects/p/topics/other"), &m, 1U, 100 * PS6_SEC, NULL, &err));
  CHECK(femu_ps_debug_message_counter(reg) == 2U);
  femu_ps_registry_free(reg);
#endif

  /* state.rs:5224: an 8 MiB message is charged once across seven snapshots; a thousand-message publication to a topic
   * whose thousand snapshots would cross the bound is refused for every subscription. */
  reg = ps6_registry();
  size_t big = 8U * 1024U * 1024U;
  char *payload = malloc(big + 1U);
  CHECK(payload != NULL);
  memset(payload, 'a', big);
  payload[big] = '\0';
  ps6_publish(reg, PS6_T, payload, NULL, 100);
  free(payload);
  char name[64];
  for (int i = 0; i < 7; i++) {
    snprintf(name, sizeof(name), "projects/p/snapshots/snapshot-%d", i);
    PS3_OK(ps6_snapshot(reg, name, PS6_SRC, 100, &err));
  }
  uint64_t retained = femu_ps_snapshot_retained_bytes(reg);
  CHECK(retained < 9U * 1024U * 1024U);
  for (int i = 7; i < 1000; i++) {
    snprintf(name, sizeof(name), "projects/p/snapshots/snapshot-%d", i);
    PS3_OK(ps6_snapshot(reg, name, PS6_SRC, 100, &err));
  }
  retained = femu_ps_snapshot_retained_bytes(reg);
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/observer-a", PS6_T, &err));
  femu_ps_message_t *many = calloc(1000U, sizeof(*many));
  CHECK(many != NULL);
  for (size_t i = 0U; i < 1000U; i++) many[i] = ps4_message("b");
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS6_T), many, 1000U, 100 * PS6_SEC, NULL, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "snapshots retain at most 67108864 bytes");
  free(many);
  CHECK(femu_ps_snapshot_retained_bytes(reg) == retained);
  CHECK(ps6_pull_bodies(reg, "projects/p/subscriptions/observer-a", 10U, ps6_at(100), ""));
  for (int i = 0; i < 1000; i++) {
    snprintf(name, sizeof(name), "projects/p/snapshots/snapshot-%d", i);
    PS3_OK(femu_ps_registry_delete_snapshot(reg, ps2_s(name), 100 * PS6_SEC, &err));
  }
  CHECK(femu_ps_snapshot_retained_bytes(reg) == 0U);
  ps6_publish(reg, PS6_T, "accepted", NULL, 100);
  CHECK(ps6_pull_bodies(reg, "projects/p/subscriptions/observer-a", 10U, ps6_at(100), "accepted"));
  femu_ps_registry_free(reg);

  /* state.rs:4886: expiry on publication releases the snapshots due by then, of any topic. */
  reg = ps6_registry();
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/target", &err));
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/standing", PS6_SRC, 200, &err));
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/earlier", PS6_SRC, 50, &err));
  ps6_publish(reg, "projects/p/topics/target", "due", NULL, 50 + FEMU_PS_SNAPSHOT_TTL_SECONDS);
  CHECK(femu_ps_registry_snapshot_count(reg) == 1U);
  ps6_publish(reg, "projects/p/topics/target", "later", NULL, 200 + FEMU_PS_SNAPSHOT_TTL_SECONDS);
  CHECK(femu_ps_registry_snapshot_count(reg) == 0U);
  CHECK(femu_ps_snapshot_retained_bytes(reg) == 0U);
  femu_ps_registry_free(reg);
}

/* --- A failed seek changes nothing --- */

static void test_ps_6_failed_seek(void) {
  /* state.rs:5444 */
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/first", &err));
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/second", &err));
  PS3_OK(ps3_create_sub(reg, PS6_SRC, "projects/p/topics/first", &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/target-sub", "projects/p/topics/first", &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/wrong-target", "projects/p/topics/second", &err));
  ps6_publish(reg, "projects/p/topics/first", "restored", NULL, 100);
  ps6_publish(reg, "projects/p/topics/second", "unchanged", NULL, 100);
  femu_ps_pull_result_t target = ps6_pull(reg, "projects/p/subscriptions/target-sub", 1U, ps6_at(100));
  femu_ps_pull_result_t wrong = ps6_pull(reg, "projects/p/subscriptions/wrong-target", 1U, ps6_at(100));
  CHECK(target.received_count == 1U && wrong.received_count == 1U);
  PS3_OK(ps6_snapshot(reg, "projects/p/snapshots/generation", PS6_SRC, 100, &err));
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s("projects/p/subscriptions/wrong-target"), &ref));
#ifdef FEMU_TEST_ALLOC_COUNTERS
  femu_ps_buf_t before;
  femu_ps_buf_init(&before);
  femu_ps_sub_debug_fingerprint(ref.state, &before);
#endif
  PS3_FAILS(femu_ps_seek_to_snapshot(reg, ps2_s("projects/p/subscriptions/wrong-target"),
                                     ps2_s("projects/p/snapshots/generation"), ps6_at(100), &err),
            FEMU_PS_FAILED_PRECONDITION,
            "The subscription's topic (projects/p/topics/second) is different from that of the snapshot "
            "(projects/p/topics/first); they must match in order for Seek work. Note that if a topic is deleted and "
            "then re-created with the same name, it is considered a distinct topic for these purposes.");
#ifdef FEMU_TEST_ALLOC_COUNTERS
  femu_ps_buf_t after;
  femu_ps_buf_init(&after);
  femu_ps_sub_debug_fingerprint(ref.state, &after);
  CHECK(before.len == after.len && memcmp(before.ptr, after.ptr, before.len) == 0);
  femu_ps_buf_free(&before);
  femu_ps_buf_free(&after);
#endif
  CHECK(ps6_ack(reg, "projects/p/subscriptions/wrong-target", wrong.received[0].ack_id) == 1U);
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s("projects/p/subscriptions/target-sub"),
                                  ps2_s("projects/p/snapshots/generation"), ps6_at(100), &err));
  CHECK(ps6_ack(reg, "projects/p/subscriptions/target-sub", target.received[0].ack_id) == 0U);
  femu_slice_t old = ps2_s(target.received[0].ack_id);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s("projects/p/subscriptions/target-sub"), &old, 1U, 0U, ps6_at(100),
                                     &err));
  CHECK(ps6_pull_bodies(reg, "projects/p/subscriptions/target-sub", 1U, ps6_at(100), "restored"));
  femu_ps_pull_result_free(&target);
  femu_ps_pull_result_free(&wrong);

  /* An absent snapshot or subscription is NOT_FOUND; the snapshot is looked up first (state.rs:2013). */
  PS3_FAILS(femu_ps_seek_to_snapshot(reg, ps2_s("projects/p/subscriptions/absent"), ps2_s("projects/p/snapshots/none"),
                                     ps6_at(100), &err),
            FEMU_PS_NOT_FOUND, "snapshot projects/p/snapshots/none not found");
  PS3_FAILS(femu_ps_seek_to_snapshot(reg, ps2_s("projects/p/subscriptions/absent"),
                                     ps2_s("projects/p/snapshots/generation"), ps6_at(100), &err),
            FEMU_PS_NOT_FOUND, "subscription projects/p/subscriptions/absent not found");
  /* An expired snapshot is gone. */
  PS3_FAILS(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), ps2_s("projects/p/snapshots/generation"),
                                     ps6_at(100 + FEMU_PS_SNAPSHOT_TTL_SECONDS), &err),
            FEMU_PS_NOT_FOUND, "snapshot projects/p/snapshots/generation not found");
  femu_ps_registry_free(reg);
}

/* --- Names --- */

static void test_ps_6_names(void) {
  femu_ps_registry_t *reg = ps6_registry();
  ps6_publish(reg, PS6_T, "m", NULL, 100);
  PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_SRC, 100, &err));
  /* Allowed: the longest snapshot id (255 characters) in the subscription's project. */
  char longest[300];
  int n = snprintf(longest, sizeof(longest), "projects/p/snapshots/s");
  memset(longest + n, 'a', 254U);
  longest[n + 254] = '\0';
  PS3_OK(ps6_snapshot(reg, longest, PS6_SRC, 100, &err));
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), ps2_s(longest), ps6_at(100), &err));

  /* Refused: one character more, NUL and control characters, other shapes; nothing is created. */
  longest[n + 254] = 'a';
  longest[n + 255] = '\0';
  PS3_FAILS_LIKE(ps6_snapshot(reg, longest, PS6_SRC, 100, &err), FEMU_PS_INVALID_ARGUMENT, "");
  PS3_FAILS_LIKE(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), ps2_s(longest), ps6_at(100), &err),
                 FEMU_PS_INVALID_ARGUMENT, "");
  static const struct {
    const char *bytes;
    size_t len;
  } kBad[] = {PS3_BYTES("projects/p/snapshots/a\0b"), PS3_BYTES("projects/p/snapshots/a\nb"),
              PS3_BYTES("projects/p/snapshots/a\x7f"), PS3_BYTES("projects/p/snapshots/"),
              PS3_BYTES("projects/p/subscriptions/x"), PS3_BYTES("projects//snapshots/s1"),
              PS3_BYTES("projects/p/snapshots/goog-x"), PS3_BYTES("projects/p\x01/snapshots/s1")};
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    femu_slice_t bad = femu_slice_from_bytes((const uint8_t *)kBad[i].bytes, kBad[i].len);
    PS3_FAILS_LIKE(femu_ps_create_snapshot(reg, bad, ps2_s(PS6_SRC), NULL, 0U, 100 * PS6_SEC, NULL, &err),
                   FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), bad, ps6_at(100), &err), FEMU_PS_INVALID_ARGUMENT,
                   "");
    PS3_FAILS_LIKE(femu_ps_registry_update_snapshot(reg, bad, NULL, 0U, 100 * PS6_SEC, NULL, &err),
                   FEMU_PS_INVALID_ARGUMENT, "");
  }
  CHECK(femu_ps_registry_snapshot_count(reg) == 2U);
  /* A bad subscription name is refused before the snapshot is looked at (subscriber.rs:829). */
  static const struct {
    const char *bytes;
    size_t len;
  } kBadSubs[] = {PS3_BYTES("projects/p/subscriptions/a\0b"), PS3_BYTES("projects/p/subscriptions/a\tb"),
                  PS3_BYTES("projects/p/topics/events"), PS3_BYTES("")};
  for (size_t i = 0U; i < sizeof(kBadSubs) / sizeof(kBadSubs[0]); i++) {
    femu_slice_t bad = femu_slice_from_bytes((const uint8_t *)kBadSubs[i].bytes, kBadSubs[i].len);
    PS3_FAILS_LIKE(femu_ps_seek_to_snapshot(reg, bad, ps2_s("projects/p/snapshots/none"), ps6_at(100), &err),
                   FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_seek_to_time(reg, bad, 0, ps6_at(100), &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_create_snapshot(reg, ps2_s(""), bad, NULL, 0U, 100 * PS6_SEC, NULL, &err),
                   FEMU_PS_INVALID_ARGUMENT, "");
  }
  /* A snapshot must live in its subscription's project (IDOR): another project's name is refused. */
  PS3_FAILS(ps6_snapshot(reg, "projects/q/snapshots/steal", PS6_SRC, 100, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot and subscription must belong to the same project");
  /* A subscription of another project on another topic cannot seek to it; one on the same topic can (state.rs:4569). */
  PS3_OK(ps3_create_topic(reg, "projects/q/topics/events", &err));
  PS3_OK(ps3_create_sub(reg, "projects/q/subscriptions/other", "projects/q/topics/events", &err));
  PS3_FAILS_LIKE(femu_ps_seek_to_snapshot(reg, ps2_s("projects/q/subscriptions/other"), ps2_s(PS6_SNAP), ps6_at(100),
                                          &err),
                 FEMU_PS_FAILED_PRECONDITION, "The subscription's topic (projects/q/topics/events)");
  PS3_OK(ps3_create_sub(reg, "projects/q/subscriptions/same-topic", PS6_T, &err));
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s("projects/q/subscriptions/same-topic"), ps2_s(PS6_SNAP), ps6_at(100),
                                  &err));
  CHECK(ps6_pull_bodies(reg, "projects/q/subscriptions/same-topic", 10U, ps6_at(100), "m"));
  /* A list of project q does not show p's snapshots. */
  femu_ps_names_t names;
  CHECK(femu_ps_registry_list_snapshots(reg, ps2_s("q"), 100 * PS6_SEC, &names));
  CHECK(names.count == 0U);
  femu_ps_names_free(&names);
  femu_ps_registry_free(reg);
}

/* --- A publication prepared before a snapshot was created --- */

static void test_ps_6_prepared_publication(void) {
  femu_ps_registry_t *reg = ps6_registry();
  femu_ps_message_t m = ps4_message("racing");
  femu_ps_prepared_t *prepared = NULL;
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS6_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, 100 * PS6_SEC, &prepared, &err));
  PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_SRC, 100, &err));
  /* The snapshot would miss the message: the commit is refused (state.rs:2227). */
  PS3_FAILS(femu_ps_commit_prepared(reg, prepared, 100 * PS6_SEC, NULL, &err), FEMU_PS_FAILED_PRECONDITION,
            "the Pub/Sub publication admission changed before commit");
  femu_ps_prepared_free(prepared);
  /* Prepared after the snapshot: the commit reaches it. */
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS6_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, 100 * PS6_SEC, &prepared, &err));
  PS3_OK(femu_ps_commit_prepared(reg, prepared, 100 * PS6_SEC, NULL, &err));
  femu_ps_prepared_free(prepared);
  PS3_OK(ps3_create_sub(reg, PS6_RPL, PS6_T, &err));
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s(PS6_SNAP), ps6_at(100), &err));
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(100), "racing"));
  /* A label update changes the retained bytes: a publication prepared before it is refused too. */
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS6_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, 100 * PS6_SEC, &prepared, &err));
  femu_ps_attr_t label = {ps2_s("k"), ps2_s("v")};
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s(PS6_SNAP), &label, 1U, 100 * PS6_SEC, NULL, &err));
  PS3_FAILS(femu_ps_commit_prepared(reg, prepared, 100 * PS6_SEC, NULL, &err), FEMU_PS_FAILED_PRECONDITION,
            "the Pub/Sub publication admission changed before commit");
  femu_ps_prepared_free(prepared);
  femu_ps_registry_free(reg);
}

/* --- Allocation failures --- */

#ifdef FEMU_TEST_ALLOC_COUNTERS
/* Runs `step` with the n-th allocation failing for n = 1, 2, ... until it succeeds; each failure must report
 * RESOURCE_EXHAUSTED and leave the fingerprint of `sub` and the retained bytes as they were. */
typedef bool (*ps6_step_t)(femu_ps_registry_t *reg, femu_ps_error_t *err);

static void ps6_all_or_nothing(femu_ps_registry_t *reg, const char *sub, ps6_step_t step) {
  for (size_t n = 1U;; n++) {
    femu_ps_sub_ref_t ref;
    CHECK(femu_ps_registry_sub_ref(reg, ps2_s(sub), &ref));
    femu_ps_buf_t before;
    femu_ps_buf_init(&before);
    femu_ps_sub_debug_fingerprint(ref.state, &before);
    uint64_t bytes = femu_ps_snapshot_retained_bytes(reg);
    size_t snapshots = femu_ps_registry_snapshot_count(reg);
    femu_ps_registry_debug_fail_at(n);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    bool ok = step(reg, &err);
    femu_ps_registry_debug_fail_at(0U);
    if (ok) {
      femu_ps_buf_free(&before);
      femu_ps_error_reset(&err);
      break;
    }
    CHECK(err.code == FEMU_PS_RESOURCE_EXHAUSTED && err.out_of_memory);
    femu_ps_error_reset(&err);
    CHECK(femu_ps_registry_sub_ref(reg, ps2_s(sub), &ref));
    femu_ps_buf_t after;
    femu_ps_buf_init(&after);
    femu_ps_sub_debug_fingerprint(ref.state, &after);
    CHECK(before.len == after.len && memcmp(before.ptr, after.ptr, before.len) == 0);
    CHECK(femu_ps_snapshot_retained_bytes(reg) == bytes);
    CHECK(femu_ps_registry_snapshot_count(reg) == snapshots);
    femu_ps_buf_free(&before);
    femu_ps_buf_free(&after);
    CHECK(n < 200U);
  }
}

static bool ps6_step_create(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  return femu_ps_create_snapshot(reg, ps2_s(PS6_SNAP), ps2_s(PS6_SRC), NULL, 0U, 200 * PS6_SEC, NULL, err);
}

static bool ps6_step_publish(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_message_t m[2] = {ps4_message("p1"), ps4_message("p2")};
  return femu_ps_publish(reg, ps2_s(PS6_T), m, 2U, 201 * PS6_SEC, NULL, err);
}

static bool ps6_step_seek(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  return femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s(PS6_SNAP), ps6_at(202), err);
}

static bool ps6_step_update(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_attr_t label = {ps2_s("k"), ps2_s("v")};
  return femu_ps_registry_update_snapshot(reg, ps2_s(PS6_SNAP), &label, 1U, 203 * PS6_SEC, NULL, err);
}
#endif

static void test_ps_6_alloc_failure(void) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  femu_ps_registry_t *reg = ps6_registry();
  for (int i = 0; i < 20; i++) ps6_publish(reg, PS6_T, "m", NULL, 100 + i);
  femu_ps_pull_result_t r = ps6_pull(reg, PS6_SRC, 3U, ps6_at(150));
  CHECK(ps6_ack(reg, PS6_SRC, r.received[0].ack_id) == 1U);
  femu_ps_pull_result_free(&r);
  ps6_all_or_nothing(reg, PS6_SRC, ps6_step_create);
  CHECK(femu_ps_registry_snapshot_count(reg) == 1U);
  PS3_OK(ps3_create_sub(reg, PS6_RPL, PS6_T, &err));
  ps6_all_or_nothing(reg, PS6_RPL, ps6_step_publish);
  ps6_all_or_nothing(reg, PS6_RPL, ps6_step_seek);
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 100U, ps6_at(202), "p1,p2,m,m,m,m,m,m,m,m,m,m,m,m,m,m,m,m,m,m,m"));
  ps6_all_or_nothing(reg, PS6_RPL, ps6_step_update);
  femu_ps_registry_free(reg);
#endif
}

/* --- Reset --- */

static void test_ps_6_clear(void) {
  femu_ps_registry_t *reg = ps6_registry();
  ps6_publish(reg, PS6_T, "m", NULL, 100);
  PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_SRC, 100, &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) > 0U);
  femu_ps_registry_clear(reg);
  CHECK(femu_ps_snapshot_retained_bytes(reg) == 0U);
  CHECK(femu_ps_registry_snapshot_count(reg) == 0U);
  /* After a reset the same message ids come again and are charged afresh. */
  PS3_OK(ps3_create_topic(reg, PS6_T, &err));
  PS3_OK(ps3_create_sub(reg, PS6_SRC, PS6_T, &err));
  ps6_publish(reg, PS6_T, "m", NULL, 100);
  PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_SRC, 100, &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) ==
        ps6_non_label(31U, 1U, 24U, femu_ps_snapshot_reference_bytes(17U, true)) + ps6_shared(1U));
  /* clear_projects_where removes the snapshots of a project that owns nothing else. */
  femu_ps_registry_clear_project(reg, ps2_s("p"));
  CHECK(femu_ps_snapshot_retained_bytes(reg) == 0U);
  femu_ps_registry_free(reg);
}

/* --- PICT --- */

/* --- Where a seek to a snapshot puts what it restores, and its retention bounds --- */

#define PS6_KEEPER "projects/p/subscriptions/keeper"

/* A registry where the snapshot `PS6_SNAP` of `PS6_KEEPER` (filter kind=keep) holds "a1" (published at 100 s,
 * unacknowledged), and `PS6_RPL` (created after "a1") holds "x" (kind=drop, published at `x_nanos`), which the
 * keeper never saw. The snapshot is taken at 500 s, after "x" although `x_nanos` may be later (times are explicit). */
static femu_ps_registry_t *ps6_two_logs(int64_t x_nanos) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS6_T, &err));
  femu_ps_subscription_config_t keeper = ps3_config(PS6_KEEPER, PS6_T);
  keeper.filter = ps2_s("attributes.kind = \"keep\"");
  PS3_OK(femu_ps_registry_create_subscription(reg, &keeper, &err));
  ps6_publish(reg, PS6_T, "a1", "keep", 100);
  PS3_OK(ps3_create_sub(reg, PS6_RPL, PS6_T, &err));
  femu_ps_message_t x = ps4_message("x");
  femu_ps_attr_t drop = {ps2_s("kind"), ps2_s("drop")};
  x.attrs = &drop;
  x.attr_count = 1U;
  PS3_OK(femu_ps_publish(reg, ps2_s(PS6_T), &x, 1U, x_nanos, NULL, &err));
  PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_KEEPER, 500, &err));
  return reg;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
/* The `bytes=` the fingerprint of `sub` reports, i.e. the log's retained bytes. */
static unsigned long long ps6_log_bytes(femu_ps_registry_t *reg, const char *sub) {
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(sub), &ref));
  femu_ps_buf_t fp;
  femu_ps_buf_init(&fp);
  femu_ps_sub_debug_fingerprint(ref.state, &fp);
  char text[256];
  size_t n = fp.len < sizeof(text) - 1U ? fp.len : sizeof(text) - 1U;
  if (n > 0U) memcpy(text, fp.ptr, n);
  text[n] = '\0';
  const char *at = strstr(text, "bytes=");
  unsigned long long bytes = at != NULL ? strtoull(at + 6, NULL, 10) : ULLONG_MAX;
  femu_ps_buf_free(&fp);
  return bytes;
}
#endif

static void test_ps_6_seek_order_and_bounds(void) {
  /* subscription.rs:1271-1286,1332-1345: the restored messages go before the first entry the snapshot does not hold
   * that was published at or after its creation, and such entries replay; older ones are acknowledged. */
  static const int64_t kTimes[4] = {600 * PS6_SEC, 500 * PS6_SEC, 500 * PS6_SEC - 1, 499 * PS6_SEC};
  static const char *const kExpected[4] = {"a1,x", "a1,x", "a1", "a1"};
  for (size_t v = 0U; v < 4U; v++) {
    femu_ps_registry_t *reg = ps6_two_logs(kTimes[v]);
    PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s(PS6_SNAP), ps6_at(700), &err));
#ifdef FEMU_TEST_ALLOC_COUNTERS
    /* The log order: "a1" goes before "x" exactly when "x" replays. */
    femu_ps_sub_ref_t ref;
    CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_RPL), &ref));
    femu_ps_buf_t fp;
    femu_ps_buf_init(&fp);
    femu_ps_sub_debug_fingerprint(ref.state, &fp);
    char text[256];
    size_t n = fp.len < sizeof(text) - 1U ? fp.len : sizeof(text) - 1U;
    if (n > 0U) memcpy(text, fp.ptr, n);
    text[n] = '\0';
    femu_ps_buf_free(&fp);
    /* Each entry is "<id>:<state>:...|"; the first entry follows the header's "|". */
    const char *first = strchr(text, '|');
    const char *second = first != NULL ? strchr(first + 1, '|') : NULL;
    CHECK(first != NULL && second != NULL);
    femu_ps_snapshot_t view;
    const femu_ps_snap_capture_t *capture = NULL;
    PS3_OK(femu_ps_registry_snapshot_capture(reg, ps2_s(PS6_SNAP), 700 * PS6_SEC, &view, &capture, &err));
    femu_slice_t a1 = capture->messages[0]->message_id;
    if (first != NULL && second != NULL) {
      bool a1_first = (size_t)(second - first - 1) > a1.len && memcmp(first + 1, a1.ptr, a1.len) == 0 &&
                      first[1 + a1.len] == ':';
      CHECK(a1_first == (strcmp(kExpected[v], "a1,x") == 0));
    }
#endif
    CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(700), kExpected[v]));
    femu_ps_registry_free(reg);
  }

#ifdef FEMU_TEST_ALLOC_COUNTERS
  /* subscription.rs:1300-1328: a log at its byte bound makes room by dropping its acknowledged entries, and the
   * retained bytes are counted again from what is left. */
  femu_ps_registry_t *reg = ps6_two_logs(200 * PS6_SEC);
  femu_ps_snapshot_t view;
  const femu_ps_snap_capture_t *capture = NULL;
  PS3_OK(femu_ps_registry_snapshot_capture(reg, ps2_s(PS6_SNAP), 500 * PS6_SEC, &view, &capture, &err));
  CHECK(capture->count == 1U);
  uint64_t restored = capture->messages[0]->bytes;
  femu_ps_pull_result_t x = ps6_pull(reg, PS6_RPL, 10U, ps6_at(510));
  CHECK(x.received_count == 1U);
  CHECK(ps6_ack(reg, PS6_RPL, x.received[0].ack_id) == 1U);
  femu_ps_pull_result_free(&x);
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_RPL), &ref));
  femu_ps_sub_debug_set_retained_bytes(ref.state, 1073741824ULL - restored + 1U);
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s(PS6_SNAP), ps6_at(700), &err));
  CHECK(ps6_log_bytes(reg, PS6_RPL) == restored);
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(700), "a1"));
  femu_ps_registry_free(reg);

  /* Without an acknowledged entry nothing makes room: refused, and the log is unchanged. */
  reg = ps6_two_logs(200 * PS6_SEC);
  x = ps6_pull(reg, PS6_RPL, 10U, ps6_at(510));
  CHECK(x.received_count == 1U);
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_RPL), &ref));
  femu_ps_sub_debug_set_retained_bytes(ref.state, 1073741824ULL - restored + 1U);
  femu_ps_buf_t before;
  femu_ps_buf_init(&before);
  femu_ps_sub_debug_fingerprint(ref.state, &before);
  PS3_FAILS(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s(PS6_SNAP), ps6_at(700), &err),
            FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription projects/p/subscriptions/replay-sub cannot restore the snapshot within its retention bounds");
  femu_ps_buf_t after;
  femu_ps_buf_init(&after);
  femu_ps_sub_debug_fingerprint(ref.state, &after);
  CHECK(before.len == after.len && memcmp(before.ptr, after.ptr, before.len) == 0);
  femu_ps_buf_free(&before);
  femu_ps_buf_free(&after);
  /* One byte less and it fits without dropping anything; the lease ends with the seek. */
  femu_ps_sub_debug_set_retained_bytes(ref.state, 1073741824ULL - restored);
  PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_RPL), ps2_s(PS6_SNAP), ps6_at(700), &err));
  CHECK(ps6_ack(reg, PS6_RPL, x.received[0].ack_id) == 0U);
  femu_ps_pull_result_free(&x);
  CHECK(ps6_pull_bodies(reg, PS6_RPL, 10U, ps6_at(700), "a1"));
  femu_ps_registry_free(reg);
#endif
}

/* --- Updating a snapshot's labels re-charges them --- */

static void test_ps_6_update_recharges(void) {
  /* state.rs:1975-1990: the previous bytes are released (saturating) and the new ones charged. */
  femu_ps_registry_t *reg = ps6_registry();
  PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_SRC, 100, &err));
  uint64_t base = femu_ps_snapshot_retained_bytes(reg);
  femu_ps_snapshot_t updated;
  femu_ps_attr_t label = {ps2_s("k"), ps2_s("vv")};
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s(PS6_SNAP), &label, 1U, 100 * PS6_SEC, &updated, &err));
  uint64_t labelled = femu_ps_snapshot_retained_bytes(reg);
  CHECK(labelled == base + (88U + 1U) + (88U + 2U));
#ifdef FEMU_TEST_ALLOC_COUNTERS
  /* Retained bytes one above and one below what the snapshot holds: the rest is kept, or saturates at zero. */
  femu_ps_snapshot_debug_set_retained_bytes(reg, labelled + 1U);
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s(PS6_SNAP), NULL, 0U, 100 * PS6_SEC, &updated, &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) == base + 1U);
  femu_ps_snapshot_debug_set_retained_bytes(reg, base - 1U);
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s(PS6_SNAP), &label, 1U, 100 * PS6_SEC, &updated, &err));
  CHECK(femu_ps_snapshot_retained_bytes(reg) == labelled);
#endif
  femu_ps_registry_free(reg);
}

/* --- PICT (verification/pict/pubsub-seek.pict) --- */

typedef struct {
  int target;       /* 0: time 0 s, 1: time 150 s, 2: time 300 s, 3: snapshot */
  int subscription; /* 0: plain, 1: ordered, 2: filtered, 3: dead-letter */
  int entry;        /* 0: available, 1: leased, 2: acked, 3: reserved */
  bool later;
} ps6_row_t;

static int ps6_index(const char *value, const char *const *names, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(value, names[i]) == 0) return (int)i;
  }
  return -1;
}

static bool ps6_parse_row(char **f, size_t nf, ps6_row_t *row) {
  static const char *const kTargets[4] = {"time-start", "time-middle", "time-end", "snapshot"};
  static const char *const kSubs[4] = {"plain", "ordered", "filtered", "dead-letter"};
  static const char *const kEntries[4] = {"available", "leased", "acked", "reserved"};
  if (nf != 4U) return false;
  row->target = ps6_index(f[0], kTargets, 4U);
  row->subscription = ps6_index(f[1], kSubs, 4U);
  row->entry = ps6_index(f[2], kEntries, 4U);
  row->later = strcmp(f[3], "published") == 0;
  return row->target >= 0 && row->subscription >= 0 && row->entry >= 0 && (row->later || strcmp(f[3], "none") == 0);
}

static void ps6_publish_keyed(femu_ps_registry_t *reg, const char *data, const char *kind, const char *key,
                              int64_t seconds) {
  femu_ps_message_t m = ps4_message(data);
  femu_ps_attr_t attr = {ps2_s("kind"), ps2_s(kind)};
  m.attrs = &attr;
  m.attr_count = 1U;
  m.ordering_key = ps2_s(key);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS6_T), &m, 1U, seconds * PS6_SEC, NULL, &err));
}

static void ps6_run_row(const ps6_row_t *row) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS6_T, &err));
  femu_ps_subscription_config_t c = ps3_config(PS6_SRC, PS6_T);
  c.enable_message_ordering = row->subscription == 1;
  if (row->subscription == 2) c.filter = ps2_s("attributes.kind = \"keep\"");
  if (row->subscription == 3) {
    c.has_dead_letter_policy = true;
    c.dead_letter_topic = ps2_s(PS6_DEAD);
    c.max_delivery_attempts = 5U;
    PS3_OK(ps3_create_topic(reg, PS6_DEAD, &err));
  }
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  /* The destination disappears, so a reservation stays pending. */
  if (row->subscription == 3) PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS6_DEAD), &err));
  ps6_publish_keyed(reg, "m1", "keep", "k", 100);
  ps6_publish_keyed(reg, "m2", "drop", "", 200);

  /* What happens to m1 first. */
  int64_t now = 210;
  char held_ack[FEMU_PS_ACK_ID_LEN + 1U] = "";
  femu_ps_stored_t *held_forward = NULL;
  if (row->entry == 1 || row->entry == 2) {
    femu_ps_pull_result_t r = ps6_pull(reg, PS6_SRC, 1U, ps6_at(now));
    CHECK(r.received_count == 1U);
    if (r.received_count == 1U) memcpy(held_ack, r.received[0].ack_id, sizeof(held_ack));
    femu_ps_pull_result_free(&r);
    if (row->entry == 2) CHECK(ps6_ack(reg, PS6_SRC, held_ack) == 1U);
  } else if (row->entry == 3) {
    for (int i = 0; i < 5; i++) {
      femu_ps_pull_result_t r = ps6_pull(reg, PS6_SRC, 1U, ps6_at(now));
      CHECK(r.received_count == 1U && r.received[0].delivery_attempt == (uint32_t)i + 1U);
      femu_ps_pull_result_free(&r);
      now += 11;
    }
    femu_ps_pull_result_t r = ps6_pull(reg, PS6_SRC, 1U, ps6_at(now));
    CHECK(r.dead_letter_count == 1U);
    if (r.dead_letter_count == 1U) held_forward = femu_ps_stored_retain(r.dead_lettered[0]);
    femu_ps_pull_result_free(&r);
  }
  if (row->target == 3) PS3_OK(ps6_snapshot(reg, PS6_SNAP, PS6_SRC, now, &err));
  if (row->later) ps6_publish_keyed(reg, "m3", "keep", "k", 400);

  static const int64_t kTimes[3] = {0, 150, 300};
  if (row->target == 3) {
    PS3_OK(femu_ps_seek_to_snapshot(reg, ps2_s(PS6_SRC), ps2_s(PS6_SNAP), ps6_at(500), &err));
  } else {
    PS3_OK(femu_ps_seek_to_time(reg, ps2_s(PS6_SRC), kTimes[row->target] * PS6_SEC, ps6_at(500), &err));
  }
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS6_SRC), &ref));
  CHECK(femu_ps_sub_pending_forward_count(ref.state) == 0U);
  if (row->entry == 1) CHECK(ps6_ack(reg, PS6_SRC, held_ack) == 0U);
  if (held_forward != NULL) {
    ps6_late_commit_refused(reg, held_forward, 500);
    femu_ps_stored_release(held_forward);
  }

  /* The replay: m1 unless the seek is past it (or the snapshot saw it acknowledged), m2 unless the filter excludes it
   * or the seek is past it, and m3 whenever it was published. */
  bool m1 = row->target == 0 || (row->target == 3 && row->entry != 2);
  bool m2 = row->subscription != 2 && (row->target <= 1 || row->target == 3);
  char expected[16] = "";
  if (m1) strcat(expected, "m1,");
  if (m2) strcat(expected, "m2,");
  if (row->later) strcat(expected, "m3,");
  if (expected[0] != '\0') expected[strlen(expected) - 1U] = '\0';
  femu_ps_pull_result_t r = ps6_pull(reg, PS6_SRC, 10U, ps6_at(500));
  char got[16] = "";
  for (size_t i = 0U; i < r.received_count && i < 3U; i++) {
    femu_slice_t data = r.received[i].message->message.data;
    if (i > 0U) strcat(got, ",");
    strncat(got, (const char *)data.ptr, data.len);
    /* A fresh budget: the first attempt again. */
    CHECK(r.received[i].delivery_attempt == 1U);
  }
  femu_ps_pull_result_free(&r);
  if (strcmp(got, expected) != 0) {
    fprintf(stderr, "ps6 pict row %d/%d/%d/%d: expected [%s], got [%s]\n", row->target, row->subscription, row->entry,
            (int)row->later, expected, got);
  }
  CHECK(strcmp(got, expected) == 0);
  femu_ps_registry_free(reg);
}

static void test_ps_6_pict(void) {
  static const char *const kFiles[2] = {"verification/pict/pubsub-seek.tsv", "verification/pict/pubsub-seek.seed.tsv"};
  for (size_t file = 0U; file < 2U; file++) {
    FILE *fp = fopen(kFiles[file], "r");
    CHECK(fp != NULL);
    if (fp == NULL) continue;
    char line[256];
    size_t rows = 0U;
    bool header = true;
    while (fgets(line, sizeof(line), fp) != NULL) {
      line[strcspn(line, "\r\n")] = '\0';
      if (header) {
        header = false;
        continue;
      }
      if (line[0] == '\0') continue;
      char *fields[6];
      size_t nf = ps2_split_tabs(line, fields, 6U);
      ps6_row_t row;
      CHECK(ps6_parse_row(fields, nf, &row));
      ps6_run_row(&row);
      rows++;
    }
    fclose(fp);
    CHECK(rows >= (file == 0U ? 20U : 9U));
  }
}
