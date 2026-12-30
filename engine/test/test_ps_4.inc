/* PS-4: Pub/Sub publication, pull, acknowledgement, ack deadlines, redelivery and the delivery clock
   (native/pubsub/femu_ps_clock.c, femu_ps_delivery.c, femu_ps_publish.c; reference:
   crates/fireemu-core-pubsub/src/subscription.rs:253-1149, state.rs:2041-2705,
   crates/fireemu-adapter-pubsub/src/{delivery_clock,ack_token}.rs and
   crates/fireemu-core-types/src/pubsub_message_id.rs). test/test_main.c includes this file; each suite here is listed
   in FEMU_TEST_SUITES_PS_4 and in test/suites/123-ps-4.suite. The message id and ack id vectors were computed apart
   from the implementation (Python); the differential oracle (tools/diff-oracle/src/pubsub_delivery.rs) checks the
   same operations against the reference. */

#include "femu_ps_clock.h"
#include "femu_ps_delivery.h"

#define FEMU_TEST_SUITES_PS_4(X)       \
  X(test_ps_4_ack_lease_lean_corpus)   \
  X(test_ps_4_publish_lean_corpus)     \
  X(test_ps_4_clock_kernels)           \
  X(test_ps_4_stamps)                  \
  X(test_ps_4_delivery_clock)          \
  X(test_ps_4_identifiers)             \
  X(test_ps_4_lease_lifecycle)         \
  X(test_ps_4_backoff)                 \
  X(test_ps_4_dead_letter_pending)     \
  X(test_ps_4_ordering_keys)           \
  X(test_ps_4_retention_bounds)        \
  X(test_ps_4_retention_expiry)        \
  X(test_ps_4_lease_clock_conversion)  \
  X(test_ps_4_publish_fanout)          \
  X(test_ps_4_prepared_publication)    \
  X(test_ps_4_publish_limits)          \
  X(test_ps_4_registry_delivery)       \
  X(test_ps_4_ack_id_isolation)        \
  X(test_ps_4_hostile_input)           \
  X(test_ps_4_deletion_races)          \
  X(test_ps_4_next_deadline)           \
  X(test_ps_4_alloc_failure)           \
  X(test_ps_4_delivery_pict)           \
  X(test_ps_4_ps3_leftovers)          \
  X(test_ps_4_mutation_gaps)

/* --- Shared helpers --- */

#define PS4_SEC 1000000000LL

static int64_t ps4_s(int64_t seconds) { return seconds * PS4_SEC; }

/* Both clocks at `seconds`. */
static femu_ps_times_t ps4_at(int64_t seconds) { return femu_ps_times_logical(ps4_s(seconds)); }

/* The logical clock at `logical`, the delivery clock at `delivery` (seconds). */
static femu_ps_times_t ps4_at2(int64_t logical, int64_t delivery) {
  return femu_ps_times(ps4_s(logical), ps4_s(delivery));
}

static femu_ps_message_t ps4_message(const char *data) {
  femu_ps_message_t m;
  memset(&m, 0, sizeof(m));
  m.data = ps2_s(data);
  m.ordering_key = ps2_s("");
  return m;
}

/* Serial ack ids like the reference tests' `counter()`: `<prefix>1`, `<prefix>2`, ... */
typedef struct {
  unsigned next;
  const char *prefix;
} ps4_serial_t;

static size_t ps4_serial_ack_id(void *ctx, char out[FEMU_PS_ACK_ID_LEN]) {
  ps4_serial_t *serial = ctx;
  char text[32];
  serial->next++;
  int n = snprintf(text, sizeof(text), "%s%u", serial->prefix, serial->next);
  CHECK(n > 0 && (size_t)n <= FEMU_PS_ACK_ID_LEN);
  memcpy(out, text, (size_t)n);
  return (size_t)n;
}

/* One subscription's delivery state on its own, with the configuration of the reference's `cfg()`. */
typedef struct {
  femu_ps_subscription_config_t config;
  femu_ps_sub_state_t *state;
  ps4_serial_t ids;
} ps4_sub_t;

static void ps4_sub_init(ps4_sub_t *sub) {
  sub->config = ps3_config("projects/demo-app/subscriptions/sub-one", "projects/demo-app/topics/topic-one");
  sub->state = femu_ps_sub_state_new();
  CHECK(sub->state != NULL);
  sub->ids.next = 0U;
  sub->ids.prefix = "ack-";
}

static void ps4_sub_free(ps4_sub_t *sub) { femu_ps_sub_state_free(sub->state); }

/* Enqueues a message with id `id`, published at `publish_seconds`, like the reference's `stored()`. */
static void ps4_enqueue_keyed(ps4_sub_t *sub, const char *id, const char *data, const char *ordering_key,
                              int64_t publish_seconds, femu_ps_times_t times) {
  femu_ps_message_t m = ps4_message(data);
  m.ordering_key = ps2_s(ordering_key);
  femu_ps_stored_t *stored = femu_ps_stored_new(&m, ps2_s(id), ps4_s(publish_seconds));
  CHECK(stored != NULL);
  PS3_OK(femu_ps_sub_enqueue(sub->state, &sub->config, stored, times, &err));
  femu_ps_stored_release(stored);
}

static void ps4_enqueue(ps4_sub_t *sub, const char *id, const char *data, int64_t publish_seconds) {
  ps4_enqueue_keyed(sub, id, data, "", publish_seconds, ps4_at(publish_seconds));
}

static femu_ps_pull_options_t ps4_options(ps4_sub_t *sub, size_t max) {
  femu_ps_pull_options_t options;
  memset(&options, 0, sizeof(options));
  options.max = max;
  options.forwarding_authorized = true;
  options.next_ack_id = ps4_serial_ack_id;
  options.ack_id_ctx = &sub->ids;
  return options;
}

/* `SubscriptionState::pull`. The caller frees the result. */
static femu_ps_pull_result_t ps4_sub_pull(ps4_sub_t *sub, size_t max, femu_ps_times_t times) {
  femu_ps_pull_options_t options = ps4_options(sub, max);
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_sub_pull(sub->state, &sub->config, times, &options, &result, &err));
  return result;
}

/* Whether the message ids of `result`, joined by commas, are `expected`. */
static bool ps4_ids_are(const femu_ps_pull_result_t *result, const char *expected) {
  char joined[512];
  size_t at = 0U;
  for (size_t i = 0U; i < result->received_count; i++) {
    femu_slice_t id = result->received[i].message->message_id;
    CHECK(at + id.len + 2U < sizeof(joined));
    if (i > 0U) joined[at++] = ',';
    memcpy(joined + at, id.ptr, id.len);
    at += id.len;
  }
  joined[at] = '\0';
  if (strcmp(joined, expected) != 0) fprintf(stderr, "ps4: expected [%s], got [%s]\n", expected, joined);
  return strcmp(joined, expected) == 0;
}

/* Pulls and checks the delivered message ids; returns the ack id of the first message through `ack` (may be NULL). */
static void ps4_pull_expect(ps4_sub_t *sub, size_t max, femu_ps_times_t times, const char *expected, char *ack) {
  femu_ps_pull_result_t result = ps4_sub_pull(sub, max, times);
  CHECK(ps4_ids_are(&result, expected));
  if (ack != NULL) {
    CHECK(result.received_count > 0U);
    memcpy(ack, result.received[0].ack_id, result.received[0].ack_id_len + 1U);
  }
  femu_ps_pull_result_free(&result);
}

static size_t ps4_ack1(ps4_sub_t *sub, const char *ack_id) {
  femu_slice_t id = ps2_s(ack_id);
  return femu_ps_sub_acknowledge(sub->state, &id, 1U);
}

static void ps4_modify(ps4_sub_t *sub, const char *ack_id, uint32_t seconds, femu_ps_times_t times) {
  femu_ps_sub_modify_ack_deadline(sub->state, &sub->config, ps2_s(ack_id), seconds, times);
}

static size_t ps4_unacked(const ps4_sub_t *sub) {
  size_t unacked = 99999999U;
  femu_ps_sub_retention_accounting(sub->state, &unacked, NULL, NULL);
  return unacked;
}

/* The earliest deadline ahead, by the shortcut and by a full scan: they must agree. -1 is none. */
static int64_t ps4_next_deadline(const ps4_sub_t *sub, femu_ps_times_t times) {
  int64_t fast = -1;
  int64_t scan = -1;
  bool has_fast = femu_ps_sub_next_pull_deadline(sub->state, &sub->config, times, &fast);
  bool has_scan = femu_ps_sub_debug_scan_next_deadline(sub->state, &sub->config, times, &scan);
  CHECK(has_fast == has_scan);
  if (!has_fast) return -1;
  CHECK(fast == scan);
  return fast;
}

static int64_t ps4_next_available(const ps4_sub_t *sub) {
  int64_t at = -1;
  return femu_ps_sub_next_available_at(sub->state, &sub->config, &at) ? at : -1;
}

/* --- Lean corpora --- */

/* tests/pubsub_ack_lease_lean_corpus.rs: one message, 48 traces of pull, expire, modify, ack and complete over pull and
   push subscriptions with and without a retry policy, a push minimum and a dead-letter policy. */
static FEMU_TEST_NOINLINE void test_ps_4_ack_lease_lean_corpus(void) {
  FILE *fp = ps1_open_corpus("test/data/pubsub/lean-pubsub-ack-lease.corpus", 624U);
  char *line = NULL;
  size_t cap = 0U;
  size_t rows = 0U;
  size_t traces = 0U;
  size_t ops = 0U;
  ps4_sub_t sub;
  bool have_sub = false;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    char *f[12];
    size_t nf = ps1_fields(line, f, 12U);
    rows++;
    if (nf == 5U && strcmp(f[0], "trace") == 0) {
      if (have_sub) ps4_sub_free(&sub);
      ps4_sub_init(&sub);
      have_sub = true;
      sub.ids.prefix = "";
      sub.config.name = ps2_s("projects/p/subscriptions/sub");
      sub.config.topic = ps2_s("projects/p/topics/topic");
      if (strcmp(f[4], "forward") == 0) {
        sub.config.has_dead_letter_policy = true;
        sub.config.dead_letter_topic = ps2_s("projects/p/topics/dead");
        sub.config.max_delivery_attempts = 5U;
      }
      if (strcmp(f[2], "bounded") == 0) {
        sub.config.has_retry_policy = true;
        sub.config.retry_minimum_backoff = ps3_secs(2);
        sub.config.retry_maximum_backoff = ps3_secs(8);
      }
      CHECK(strcmp(f[1], "push") == 0 || strcmp(f[1], "pull") == 0);
      if (strcmp(f[1], "push") == 0) sub.config.push_endpoint = ps2_s("local");
      if (strcmp(f[2], "push-min") == 0) femu_ps_sub_set_push_minimum(sub.state, ps4_s(3));
      static const uint8_t kOne[1] = {1U};
      femu_ps_message_t m = ps4_message("");
      m.data = femu_slice_from_bytes(kOne, 1U);
      femu_ps_stored_t *stored = femu_ps_stored_new(&m, ps2_s("message"), 0);
      CHECK(stored != NULL);
      PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, stored, ps4_at(0), &err));
      femu_ps_stored_release(stored);
      traces++;
      continue;
    }
    CHECK(nf == 10U && have_sub);
    femu_ps_times_t times = ps4_at2(strtoll(f[1], NULL, 10), strtoll(f[2], NULL, 10));
    char result[64];
    snprintf(result, sizeof(result), "-");
    if (strcmp(f[0], "pull") == 0) {
      femu_ps_pull_result_t out = ps4_sub_pull(&sub, (size_t)strtoul(f[3], NULL, 10), times);
      CHECK(out.received_count + out.dead_letter_count <= 1U);
      if (out.received_count == 1U) {
        CHECK(ps2_slice_is(out.received[0].message->message_id, "message"));
        snprintf(result, sizeof(result), "pull:%s:%u", out.received[0].ack_id, (unsigned)out.received[0].delivery_attempt);
      } else if (out.dead_letter_count == 1U) {
        CHECK(ps2_slice_is(out.dead_lettered[0]->message_id, "message"));
        snprintf(result, sizeof(result), "forward");
      }
      femu_ps_pull_result_free(&out);
    } else if (strcmp(f[0], "expire") == 0) {
      femu_ps_sub_expire_deadlines(sub.state, &sub.config, times);
    } else if (strcmp(f[0], "modify") == 0) {
      ps4_modify(&sub, f[3], (uint32_t)strtoul(f[4], NULL, 10), times);
    } else if (strcmp(f[0], "ack") == 0) {
      femu_slice_t twice[2] = {ps2_s(f[3]), ps2_s(f[3])};
      snprintf(result, sizeof(result), "ack:%zu", femu_ps_sub_acknowledge(sub.state, twice, 2U));
    } else {
      CHECK(strcmp(f[0], "complete") == 0);
      snprintf(result, sizeof(result), "complete:%s",
               femu_ps_sub_complete_forward(sub.state, ps2_s(f[3])) ? "true" : "false");
    }
    if (strcmp(result, f[5]) != 0) fprintf(stderr, "ps4: lease row %zu: expected %s, got %s\n", rows, f[5], result);
    CHECK(strcmp(result, f[5]) == 0);
    int64_t next = ps4_next_available(&sub);
    if (strcmp(f[6], "-") == 0) {
      CHECK(next == -1);
    } else {
      CHECK(next == ps4_s(strtoll(f[6], NULL, 10)));
    }
    CHECK(femu_ps_sub_outstanding_count(sub.state) == (size_t)strtoul(f[7], NULL, 10));
    CHECK(femu_ps_sub_pending_forward_count(sub.state) == (size_t)strtoul(f[8], NULL, 10));
    CHECK(ps4_unacked(&sub) == (size_t)strtoul(f[9], NULL, 10));
    /* Not in the corpus: the shared-deadline shortcut agrees with a scan after every step. */
    (void)ps4_next_deadline(&sub, times);
    ops++;
  }
  free(line);
  fclose(fp);
  if (have_sub) ps4_sub_free(&sub);
  CHECK(rows == 624U && traces == 48U && ops == 576U);
}

/* tests/pubsub_publish_lean_corpus.rs: the attribute and ordering-key presets. `store` owns the built strings. */
typedef struct {
  char *blocks[128];
  size_t count;
  femu_ps_attr_t attrs[101];
} ps4_presets_t;

static femu_slice_t ps4_preset_text(ps4_presets_t *p, const char *unit, size_t repeat, const char *suffix,
                                    size_t suffix_len) {
  size_t unit_len = strlen(unit);
  size_t len = unit_len * repeat + suffix_len;
  char *text = malloc(len + 1U);
  CHECK(text != NULL && p->count < 128U);
  p->blocks[p->count++] = text;
  for (size_t i = 0U; i < repeat; i++) memcpy(text + i * unit_len, unit, unit_len);
  if (suffix_len > 0U) memcpy(text + unit_len * repeat, suffix, suffix_len);
  text[len] = '\0';
  return femu_slice_from_bytes((const uint8_t *)text, len);
}

static void ps4_presets_free(ps4_presets_t *p) {
  for (size_t i = 0U; i < p->count; i++) free(p->blocks[i]);
  p->count = 0U;
}

static size_t ps4_preset_attributes(ps4_presets_t *p, const char *preset) {
#define PS4_PAIR(k, v)   \
  do {                   \
    p->attrs[0].key = (k); \
    p->attrs[0].value = (v); \
    return 1U;           \
  } while (0)
#define PS4_TEXT(unit, repeat, suffix) ps4_preset_text(p, unit, repeat, suffix, sizeof(suffix) - 1U)
  femu_slice_t empty = ps2_s("");
  if (strcmp(preset, "none") == 0) return 0U;
  if (strcmp(preset, "single") == 0) PS4_PAIR(ps2_s("a"), empty);
  if (strcmp(preset, "hundred") == 0 || strcmp(preset, "hundred-one") == 0) {
    size_t count = strcmp(preset, "hundred") == 0 ? 100U : 101U;
    for (size_t i = 0U; i < count; i++) {
      char key[16];
      int n = snprintf(key, sizeof(key), "k%zu", i);
      p->attrs[i].key = ps4_preset_text(p, key, 1U, "", 0U);
      CHECK(n > 0);
      p->attrs[i].value = empty;
    }
    return count;
  }
  if (strcmp(preset, "empty-key") == 0) PS4_PAIR(empty, empty);
  if (strcmp(preset, "key-max") == 0) PS4_PAIR(PS4_TEXT("k", 256U, ""), empty);
  if (strcmp(preset, "key-over") == 0) PS4_PAIR(PS4_TEXT("k", 257U, ""), empty);
  if (strcmp(preset, "value-max") == 0) PS4_PAIR(ps2_s("a"), PS4_TEXT("v", 1024U, ""));
  if (strcmp(preset, "value-over") == 0) PS4_PAIR(ps2_s("a"), PS4_TEXT("v", 1025U, ""));
  if (strcmp(preset, "unicode-key-max") == 0) PS4_PAIR(PS4_TEXT("\xc3\xa9", 128U, ""), empty);
  if (strcmp(preset, "unicode-key-over") == 0) PS4_PAIR(PS4_TEXT("\xc3\xa9", 128U, "k"), empty);
  if (strcmp(preset, "unicode-value-max") == 0) PS4_PAIR(ps2_s("a"), PS4_TEXT("\xc3\xa9", 512U, ""));
  if (strcmp(preset, "unicode-value-over") == 0) PS4_PAIR(ps2_s("a"), PS4_TEXT("\xc3\xa9", 512U, "v"));
  if (strcmp(preset, "reserved") == 0) PS4_PAIR(ps2_s("goog-x"), empty);
  if (strcmp(preset, "mixed-prefix") == 0) PS4_PAIR(ps2_s("Goog-x"), empty);
  if (strcmp(preset, "nul-key") == 0) PS4_PAIR(PS4_TEXT("a", 1U, "\0"), empty);
  if (strcmp(preset, "nul-value") == 0) PS4_PAIR(ps2_s("a"), PS4_TEXT("v", 1U, "\0"));
  if (strcmp(preset, "long-both") == 0) PS4_PAIR(PS4_TEXT("k", 257U, ""), PS4_TEXT("v", 1025U, ""));
  if (strcmp(preset, "first-error") == 0) {
    p->attrs[0].key = ps2_s("z");
    p->attrs[0].value = PS4_TEXT("v", 1025U, "");
    p->attrs[1].key = ps2_s("a");
    p->attrs[1].value = PS4_TEXT("", 0U, "\0");
    return 2U;
  }
  CHECK(!"unknown attribute preset");
  return 0U;
#undef PS4_PAIR
}

static femu_slice_t ps4_preset_ordering(ps4_presets_t *p, const char *preset) {
  if (strcmp(preset, "none") == 0) return ps2_s("");
  if (strcmp(preset, "one") == 0) return ps2_s("o");
  if (strcmp(preset, "max") == 0) return PS4_TEXT("\xc3\xa9", 512U, "");
  if (strcmp(preset, "over") == 0) return PS4_TEXT("\xc3\xa9", 512U, "o");
  if (strcmp(preset, "nul") == 0) return PS4_TEXT("o", 1U, "\0");
  if (strcmp(preset, "long-nul") == 0) return PS4_TEXT("\xc3\xa9", 512U, "\0");
  CHECK(!"unknown ordering preset");
  return ps2_s("");
#undef PS4_TEXT
}

static bool ps4_contains(const femu_ps_error_t *err, const char *fragment) {
  return err->message != NULL && strstr(err->message, fragment) != NULL;
}

/* Each row is validated like the reference's test, and then published: an admitted message reaches the subscription
   intact and takes the next id, a refused one leaves the counter and the subscription alone and fails with the same
   message as the validation. */
static FEMU_TEST_NOINLINE void test_ps_4_publish_lean_corpus(void) {
  FILE *fp = ps1_open_corpus("test/data/pubsub/lean-pubsub-publish.corpus", 570U);
  char *line = NULL;
  size_t cap = 0U;
  size_t rows = 0U;
  size_t admitted = 0U;
  enum { kMaxData = 10000001 };
  uint8_t *data = calloc(1U, kMaxData);
  CHECK(data != NULL);
  ps4_presets_t presets;
  presets.count = 0U;
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    char *f[6];
    CHECK(ps1_fields(line, f, 6U) == 5U);
    femu_ps_message_t m;
    memset(&m, 0, sizeof(m));
    m.attr_count = ps4_preset_attributes(&presets, f[1]);
    m.attrs = presets.attrs;
    m.ordering_key = ps4_preset_ordering(&presets, f[2]);
    size_t data_len = (size_t)strtoul(f[3], NULL, 10);
    CHECK(data_len <= kMaxData);
    m.data = femu_slice_from_bytes(data, data_len);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    bool ok = femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err);
    static const struct {
      const char *issue;
      const char *fragment;
    } kIssues[] = {
        {"empty", "One or more messages in the publish request is empty."},
        {"dataSize", "message data exceeds 10000000 bytes"},
        {"count", "There are too many attributes in the request."},
        {"keyInvalid", "The request contains an attribute key that is not valid"},
        {"keySize", "has a key that is too large."},
        {"valueSize", "has a value that is too large."},
        {"keyNul", "contains a NUL byte"},
        {"valueNul", "contains a NUL byte"},
        {"totalSize", "message total size exceeds 10000000 bytes"},
        {"orderingSize", "An ordering key in the request is too long."},
        {"orderingNul", "ordering key contains a NUL byte"},
    };
    PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
    uint64_t counter = femu_ps_debug_message_counter(reg);
    femu_ps_published_t published;
    femu_ps_published_init(&published);
    femu_ps_error_t publish_err;
    femu_ps_error_init(&publish_err);
    bool sent = femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &publish_err);
    femu_ps_sub_ref_t ref;
    CHECK(femu_ps_registry_sub_ref(reg, ps2_s(PS3_S), &ref));
    if (strcmp(f[4], "ok") == 0) {
      if (!ok) fprintf(stderr, "ps4: publish row %zu: %s\n", rows, femu_ps_error_message(&err));
      CHECK(ok && sent && published.count == 1U);
      CHECK(femu_ps_debug_message_counter(reg) == counter + 1U);
      const femu_ps_stored_t *stored = published.messages[0];
      CHECK(stored->message.data.len == data_len && stored->message.attr_count == m.attr_count);
      CHECK(stored->message.ordering_key.len == m.ordering_key.len);
      CHECK(femu_ps_sub_entry_count(ref.state) == 1U);
      admitted++;
    } else {
      const char *fragment = NULL;
      for (size_t i = 0U; i < sizeof(kIssues) / sizeof(kIssues[0]); i++) {
        if (strcmp(kIssues[i].issue, f[4]) == 0) fragment = kIssues[i].fragment;
      }
      CHECK(fragment != NULL);
      CHECK(!ok && err.code == FEMU_PS_INVALID_ARGUMENT);
      if (!ps4_contains(&err, fragment)) fprintf(stderr, "ps4: publish row %zu: %s\n", rows, err.message);
      CHECK(ps4_contains(&err, fragment));
      if (strcmp(f[4], "keyNul") == 0) CHECK(strncmp(err.message, "attribute key ", 14U) == 0);
      if (strcmp(f[4], "valueNul") == 0) CHECK(strncmp(err.message, "attribute value ", 16U) == 0);
      CHECK(!sent && published.count == 0U);
      CHECK(publish_err.code == FEMU_PS_INVALID_ARGUMENT && publish_err.message_len == err.message_len);
      CHECK(memcmp(publish_err.message, err.message, err.message_len) == 0);
      CHECK(femu_ps_debug_message_counter(reg) == counter);
      CHECK(femu_ps_sub_entry_count(ref.state) == 0U);
    }
    femu_ps_published_free(&published);
    femu_ps_error_reset(&publish_err);
    femu_ps_error_reset(&err);
    PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS3_S), &err));
    ps4_presets_free(&presets);
    rows++;
  }
  free(line);
  fclose(fp);
  free(data);
  femu_ps_registry_free(reg);
  CHECK(rows == 570U);
  CHECK(admitted > 0U && admitted < rows);
}

/* --- The clock kernels --- */

static FEMU_TEST_NOINLINE void test_ps_4_clock_kernels(void) {
  const int64_t kMax = INT64_MAX;
  const int64_t kMin = INT64_MIN;
  static const struct {
    int64_t a;
    int64_t b;
    int64_t sum;
  } kAdd[] = {
      {0, 0, 0},
      {5, 7, 12},
      {-5, 3, -2},
      {INT64_MAX, 1, INT64_MAX},
      {INT64_MAX - 1, 1, INT64_MAX},
      {INT64_MAX - 1, 2, INT64_MAX},
      {INT64_MAX - 2, 1, INT64_MAX - 1},
      {INT64_MIN, -1, INT64_MIN},
      {INT64_MIN + 1, -1, INT64_MIN},
      {INT64_MIN + 1, -2, INT64_MIN},
      {INT64_MIN + 2, -1, INT64_MIN + 1},
      {INT64_MAX, -1, INT64_MAX - 1},
      {INT64_MIN, 1, INT64_MIN + 1},
      {INT64_MAX, INT64_MIN, -1},
      {INT64_MIN, INT64_MAX, -1},
      {0, INT64_MIN, INT64_MIN},
      {0, INT64_MAX, INT64_MAX},
      {1, INT64_MAX, INT64_MAX},
      {-1, INT64_MIN, INT64_MIN},
      {-1, INT64_MAX, INT64_MAX - 1},
      {1, INT64_MIN, INT64_MIN + 1},
  };
  for (size_t i = 0U; i < sizeof(kAdd) / sizeof(kAdd[0]); i++) {
    if (femu_ps_time_add(kAdd[i].a, kAdd[i].b) != kAdd[i].sum) fprintf(stderr, "ps4: add row %zu\n", i);
    CHECK(femu_ps_time_add(kAdd[i].a, kAdd[i].b) == kAdd[i].sum);
  }
  static const struct {
    int64_t a;
    int64_t b;
    int64_t difference;
  } kSub[] = {
      {0, 0, 0},
      {5, 7, -2},
      {7, 5, 2},
      {INT64_MIN, 1, INT64_MIN},
      {INT64_MIN + 1, 1, INT64_MIN},
      {INT64_MIN + 1, 2, INT64_MIN},
      {INT64_MIN + 2, 1, INT64_MIN + 1},
      {INT64_MAX, -1, INT64_MAX},
      {INT64_MAX - 1, -1, INT64_MAX},
      {INT64_MAX - 1, -2, INT64_MAX},
      {INT64_MAX - 2, -1, INT64_MAX - 1},
      {0, INT64_MIN, INT64_MAX},
      {-1, INT64_MIN, INT64_MAX},
      {-2, INT64_MIN, INT64_MAX - 1},
      {INT64_MAX, INT64_MAX, 0},
      {INT64_MIN, INT64_MIN, 0},
      {INT64_MIN, INT64_MAX, INT64_MIN},
      {INT64_MAX, INT64_MIN, INT64_MAX},
      {0, INT64_MAX, INT64_MIN + 1},
      {-1, INT64_MAX, INT64_MIN},
      {-2, INT64_MAX, INT64_MIN},
  };
  for (size_t i = 0U; i < sizeof(kSub) / sizeof(kSub[0]); i++) {
    if (femu_ps_time_sub(kSub[i].a, kSub[i].b) != kSub[i].difference) fprintf(stderr, "ps4: sub row %zu\n", i);
    CHECK(femu_ps_time_sub(kSub[i].a, kSub[i].b) == kSub[i].difference);
  }

  CHECK(femu_ps_seconds_to_nanos(0) == 0);
  CHECK(femu_ps_seconds_to_nanos(1) == 1000000000LL);
  CHECK(femu_ps_seconds_to_nanos(-1) == -1000000000LL);
  CHECK(femu_ps_seconds_to_nanos(600) == 600000000000LL);
  CHECK(femu_ps_seconds_to_nanos(9223372036LL) == 9223372036000000000LL);
  CHECK(femu_ps_seconds_to_nanos(9223372037LL) == kMax);
  CHECK(femu_ps_seconds_to_nanos(-9223372036LL) == -9223372036000000000LL);
  CHECK(femu_ps_seconds_to_nanos(-9223372037LL) == kMin);
  CHECK(femu_ps_seconds_to_nanos(kMax) == kMax);
  CHECK(femu_ps_seconds_to_nanos(kMin) == kMin);

  CHECK(femu_ps_backoff_double(ps4_s(2), ps4_s(8)) == ps4_s(4));
  CHECK(femu_ps_backoff_double(ps4_s(4), ps4_s(8)) == ps4_s(8));
  CHECK(femu_ps_backoff_double(ps4_s(5), ps4_s(8)) == ps4_s(8));
  CHECK(femu_ps_backoff_double(ps4_s(8), ps4_s(8)) == ps4_s(8));
  CHECK(femu_ps_backoff_double(0, 5) == 0);
  CHECK(femu_ps_backoff_double(3, 7) == 6);
  CHECK(femu_ps_backoff_double(4, 7) == 7);
  CHECK(femu_ps_backoff_double(3, 6) == 6);
  CHECK(femu_ps_backoff_double(9, 8) == 8);
  CHECK(femu_ps_backoff_double(0, 0) == 0);
  CHECK(femu_ps_backoff_double(1, 0) == 0);
  CHECK(femu_ps_backoff_double(kMax / 2, kMax) == kMax - 1);
  CHECK(femu_ps_backoff_double(kMax / 2 + 1, kMax) == kMax);
  CHECK(femu_ps_backoff_double(kMax, kMax) == kMax);

  CHECK(femu_ps_backoff_steps(0U) == 0U);
  CHECK(femu_ps_backoff_steps(1U) == 0U);
  CHECK(femu_ps_backoff_steps(2U) == 1U);
  CHECK(femu_ps_backoff_steps(127U) == 126U);
  CHECK(femu_ps_backoff_steps(128U) == 127U);
  CHECK(femu_ps_backoff_steps(129U) == 127U);
  CHECK(femu_ps_backoff_steps(UINT32_MAX) == 127U);

  /* subscription.rs:786: `retention > 0 && now.saturating_sub(published) >= retention`. */
  CHECK(femu_ps_retention_lapsed(10, 0, 10));
  CHECK(!femu_ps_retention_lapsed(9, 0, 10));
  CHECK(femu_ps_retention_lapsed(11, 0, 10));
  CHECK(!femu_ps_retention_lapsed(10, 0, 0));
  CHECK(!femu_ps_retention_lapsed(10, 0, -1));
  CHECK(!femu_ps_retention_lapsed(kMax, kMin, 0));
  CHECK(!femu_ps_retention_lapsed(0, 10, 5));
  CHECK(!femu_ps_retention_lapsed(5, 5, 1));
  CHECK(femu_ps_retention_lapsed(6, 5, 1));
  CHECK(femu_ps_retention_lapsed(kMax, kMin, 1));
  CHECK(femu_ps_retention_lapsed(kMax, kMin, kMax));
  CHECK(femu_ps_retention_lapsed(kMax, -1, kMax));
  CHECK(femu_ps_retention_lapsed(kMax, 0, kMax));
  CHECK(!femu_ps_retention_lapsed(kMax, 1, kMax));
  CHECK(!femu_ps_retention_lapsed(kMin, kMax, 1));
  CHECK(!femu_ps_retention_lapsed(-5, -3, 1));
  CHECK(femu_ps_retention_lapsed(-3, -5, 2));
  CHECK(!femu_ps_retention_lapsed(-3, -5, 3));

  CHECK(femu_ps_clock_offset_add(0U, 5U, 16U) == 11U);
  CHECK(femu_ps_clock_offset_add(11U, 16U, 16U) == 11U);
  CHECK(femu_ps_clock_offset_add(11U, 20U, 16U) == 11U);
  CHECK(femu_ps_clock_offset_add(11U, 16U, 17U) == 12U);
  CHECK(femu_ps_clock_offset_add(UINT64_MAX - 1U, 0U, 5U) == UINT64_MAX);
  CHECK(femu_ps_clock_offset_add(UINT64_MAX - 5U, 0U, 5U) == UINT64_MAX);
  CHECK(femu_ps_clock_offset_add(UINT64_MAX - 6U, 0U, 5U) == UINT64_MAX - 1U);
  CHECK(femu_ps_clock_offset_add(UINT64_MAX, 0U, 0U) == UINT64_MAX);
  CHECK(femu_ps_clock_offset_add(1U, 0U, UINT64_MAX) == UINT64_MAX);
  CHECK(femu_ps_clock_offset_add(0U, 0U, UINT64_MAX) == UINT64_MAX);

  CHECK(femu_ps_clock_delivery_at(100, 0U) == 100);
  CHECK(femu_ps_clock_delivery_at(100, 11U) == 111);
  CHECK(femu_ps_clock_delivery_at(-100, 11U) == -89);
  CHECK(femu_ps_clock_delivery_at(kMax - 1, 1U) == kMax);
  CHECK(femu_ps_clock_delivery_at(kMax - 2, 1U) == kMax - 1);
  CHECK(femu_ps_clock_delivery_at(kMax - 1, 2U) == kMax);
  CHECK(femu_ps_clock_delivery_at(kMax, 0U) == kMax);
  CHECK(femu_ps_clock_delivery_at(0, UINT64_MAX) == kMax);
  CHECK(femu_ps_clock_delivery_at(0, (uint64_t)INT64_MAX) == kMax);
  CHECK(femu_ps_clock_delivery_at(0, (uint64_t)INT64_MAX + 1U) == kMax);
  CHECK(femu_ps_clock_delivery_at(1, (uint64_t)INT64_MAX - 1U) == kMax);
  CHECK(femu_ps_clock_delivery_at(-5, (uint64_t)INT64_MAX) == kMax - 5);
  CHECK(femu_ps_clock_delivery_at(-5, (uint64_t)INT64_MAX + 1U) == kMax - 4);
  CHECK(femu_ps_clock_delivery_at(-5, (uint64_t)INT64_MAX + 5U) == kMax);
  CHECK(femu_ps_clock_delivery_at(-5, (uint64_t)INT64_MAX + 6U) == kMax);
  CHECK(femu_ps_clock_delivery_at(kMin, (uint64_t)INT64_MAX + 1U) == 0);
  CHECK(femu_ps_clock_delivery_at(kMin, UINT64_MAX) == kMax);
  CHECK(femu_ps_clock_delivery_at(kMin, UINT64_MAX - 1U) == kMax - 1);
  CHECK(femu_ps_clock_delivery_at(kMin, 0U) == kMin);
  CHECK(femu_ps_clock_delivery_at(kMin + 1, UINT64_MAX) == kMax);

  /* subscription.rs:234-249 with the corpus's 2 s..8 s policy and the production default 10 s..600 s. */
  CHECK(femu_ps_retry_backoff(ps4_s(2), ps4_s(8), 0U) == ps4_s(2));
  CHECK(femu_ps_retry_backoff(ps4_s(2), ps4_s(8), 1U) == ps4_s(2));
  CHECK(femu_ps_retry_backoff(ps4_s(2), ps4_s(8), 2U) == ps4_s(4));
  CHECK(femu_ps_retry_backoff(ps4_s(2), ps4_s(8), 3U) == ps4_s(8));
  CHECK(femu_ps_retry_backoff(ps4_s(2), ps4_s(8), 4U) == ps4_s(8));
  CHECK(femu_ps_retry_backoff(ps4_s(3), ps4_s(8), 2U) == ps4_s(6));
  CHECK(femu_ps_retry_backoff(ps4_s(3), ps4_s(8), 3U) == ps4_s(8));
  static const int64_t kDefault[] = {10, 10, 20, 40, 80, 160, 320, 600, 600};
  for (uint32_t attempt = 0U; attempt < 9U; attempt++) {
    CHECK(femu_ps_retry_backoff(ps4_s(10), ps4_s(600), attempt) == ps4_s(kDefault[attempt]));
  }
  CHECK(femu_ps_retry_backoff(ps4_s(10), ps4_s(600), UINT32_MAX) == ps4_s(600));
  /* Either bound at zero: no backoff at all. */
  CHECK(femu_ps_retry_backoff(0, ps4_s(600), 5U) == 0);
  CHECK(femu_ps_retry_backoff(ps4_s(10), 0, 5U) == 0);
  CHECK(femu_ps_retry_backoff(0, 0, 1U) == 0);
  /* A minimum above the maximum (validation refuses it) is returned as it is. */
  CHECK(femu_ps_retry_backoff(ps4_s(9), ps4_s(8), 3U) == ps4_s(9));
  CHECK(femu_ps_retry_backoff(ps4_s(8), ps4_s(8), 3U) == ps4_s(8));
  /* One nanosecond doubled 127 times stops at the maximum instead of overflowing. */
  CHECK(femu_ps_retry_backoff(1, kMax, 128U) == kMax);
  CHECK(femu_ps_retry_backoff(1, kMax, 63U) == 4611686018427387904LL);
  CHECK(femu_ps_retry_backoff(1, kMax, 64U) == kMax);
  CHECK(femu_ps_retry_backoff(1, kMax, 3U) == 4);
}

/* subscription.rs:286-349. */
static FEMU_TEST_NOINLINE void test_ps_4_stamps(void) {
  /* `DeliveryTimes::new` raises a delivery clock that is behind. */
  femu_ps_times_t behind = femu_ps_times(100, 40);
  CHECK(behind.logical == 100 && behind.delivery == 100);
  femu_ps_times_t ahead = femu_ps_times(100, 160);
  CHECK(ahead.logical == 100 && ahead.delivery == 160);
  femu_ps_times_t same = femu_ps_times_logical(7);
  CHECK(same.logical == 7 && same.delivery == 7);
  CHECK(femu_ps_times_at(ahead, FEMU_PS_CLOCK_LOGICAL) == 100);
  CHECK(femu_ps_times_at(ahead, FEMU_PS_CLOCK_DELIVERY) == 160);

  femu_ps_stamp_t now = femu_ps_stamp_now(ahead);
  CHECK(now.at == 100 && now.clock == FEMU_PS_CLOCK_LOGICAL);
  CHECK(femu_ps_stamp_due(now, ahead));

  femu_ps_stamp_t lease = femu_ps_stamp_after(ahead, FEMU_PS_CLOCK_DELIVERY, 10);
  CHECK(lease.at == 170 && lease.clock == FEMU_PS_CLOCK_DELIVERY);
  femu_ps_stamp_t logical_lease = femu_ps_stamp_after(ahead, FEMU_PS_CLOCK_LOGICAL, 10);
  CHECK(logical_lease.at == 110 && logical_lease.clock == FEMU_PS_CLOCK_LOGICAL);
  /* The end of time instead of an overflow. */
  femu_ps_stamp_t far = femu_ps_stamp_after(femu_ps_times(INT64_MAX - 3, INT64_MAX - 3), FEMU_PS_CLOCK_DELIVERY, 10);
  CHECK(far.at == INT64_MAX);
  CHECK(!femu_ps_stamp_due(far, femu_ps_times_logical(INT64_MAX - 1)));
  CHECK(femu_ps_stamp_due(far, femu_ps_times_logical(INT64_MAX)));

  /* Judged on its own clock: delivery 169 is early, 170 is due, whatever the logical clock says. */
  CHECK(!femu_ps_stamp_due(lease, femu_ps_times(100, 169)));
  CHECK(femu_ps_stamp_due(lease, femu_ps_times(100, 170)));
  CHECK(femu_ps_stamp_due(lease, femu_ps_times(100, 171)));
  CHECK(!femu_ps_stamp_due(lease, femu_ps_times_logical(110)));
  CHECK(!femu_ps_stamp_due(logical_lease, femu_ps_times(109, 500)));
  CHECK(femu_ps_stamp_due(logical_lease, femu_ps_times(110, 110)));

  /* `on`: the same clock keeps the instant; the other clock keeps the distance from now. */
  CHECK(femu_ps_stamp_on(lease, ahead, FEMU_PS_CLOCK_DELIVERY) == 170);
  CHECK(femu_ps_stamp_on(lease, ahead, FEMU_PS_CLOCK_LOGICAL) == 110);
  CHECK(femu_ps_stamp_on(logical_lease, ahead, FEMU_PS_CLOCK_DELIVERY) == 170);
  CHECK(femu_ps_stamp_on(logical_lease, ahead, FEMU_PS_CLOCK_LOGICAL) == 110);
  /* A stamp in the past stays as far in the past. */
  femu_ps_stamp_t past = {150, FEMU_PS_CLOCK_DELIVERY};
  CHECK(femu_ps_stamp_on(past, ahead, FEMU_PS_CLOCK_LOGICAL) == 90);
  /* Saturating at both ends. */
  femu_ps_stamp_t end = {INT64_MAX, FEMU_PS_CLOCK_LOGICAL};
  CHECK(femu_ps_stamp_on(end, ahead, FEMU_PS_CLOCK_DELIVERY) == INT64_MAX);
  femu_ps_stamp_t start = {INT64_MIN, FEMU_PS_CLOCK_DELIVERY};
  CHECK(femu_ps_stamp_on(start, ahead, FEMU_PS_CLOCK_LOGICAL) == INT64_MIN);
  femu_ps_times_t wide = femu_ps_times(INT64_MIN, INT64_MAX);
  femu_ps_stamp_t zero_logical = {0, FEMU_PS_CLOCK_LOGICAL};
  CHECK(femu_ps_stamp_on(zero_logical, wide, FEMU_PS_CLOCK_DELIVERY) == INT64_MAX);
  femu_ps_stamp_t zero_delivery = {0, FEMU_PS_CLOCK_DELIVERY};
  CHECK(femu_ps_stamp_on(zero_delivery, wide, FEMU_PS_CLOCK_LOGICAL) == INT64_MIN);

  femu_ps_stamp_t a = {5, FEMU_PS_CLOCK_LOGICAL};
  femu_ps_stamp_t b = {5, FEMU_PS_CLOCK_DELIVERY};
  femu_ps_stamp_t c = {6, FEMU_PS_CLOCK_LOGICAL};
  CHECK(femu_ps_stamp_eq(a, a) && !femu_ps_stamp_eq(a, b) && !femu_ps_stamp_eq(a, c));

  /* The reference's `stamps_are_judged_on_their_own_clock`. */
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  ps4_enqueue(&sub, "1", "a", 100);
  femu_ps_times_t t = ps4_at2(100, 160);
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull_expect(&sub, 1U, t, "1", ack);
  ps4_modify(&sub, ack, 0U, t);
  ps4_pull_expect(&sub, 1U, t, "1", ack);
  CHECK(ps4_next_deadline(&sub, ps4_at2(100, 165)) == ps4_s(170));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(100, 169));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(100, 170));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
  ps4_sub_free(&sub);
}

/* delivery_clock.rs:36-166. */
static FEMU_TEST_NOINLINE void test_ps_4_delivery_clock(void) {
  const uint64_t kSecond = 1000000000ULL;
  const int64_t start = ps4_s(1767225600LL);
  femu_ps_delivery_clock_t clock;
  femu_ps_delivery_clock_init(&clock, start, 0U, true);
  CHECK(femu_ps_delivery_clock_offset(&clock) == 0);
  CHECK(femu_ps_delivery_clock_observe(&clock, start, 0U, true) == start);
  CHECK(femu_ps_delivery_clock_observe(&clock, start, 11U * kSecond, true) == ps4_s(1767225611LL));
  CHECK(femu_ps_delivery_clock_offset(&clock) == ps4_s(11));
  /* An advance of an hour moves it by an hour on top of the 12 s counted while the clock stood still. */
  const int64_t advanced = ps4_s(1767229200LL);
  CHECK(femu_ps_delivery_clock_observe(&clock, advanced, 12U * kSecond, true) == ps4_s(1767229212LL));
  /* On a clock that follows real time nothing is added. */
  femu_ps_delivery_clock_t following;
  femu_ps_delivery_clock_init(&following, start, 0U, false);
  CHECK(femu_ps_delivery_clock_observe(&following, ps4_s(1767225605LL), 5U * kSecond, false) == ps4_s(1767225605LL));
  CHECK(femu_ps_delivery_clock_offset(&following) == 0);
  /* A rewind starts again from the rewound instant. */
  const int64_t rewound = ps4_s(1767000000LL);
  CHECK(femu_ps_delivery_clock_observe(&clock, rewound, 22U * kSecond, true) == rewound);
  CHECK(femu_ps_delivery_clock_offset(&clock) == 0);
  CHECK(femu_ps_delivery_clock_observe(&clock, rewound, 25U * kSecond, true) == rewound + ps4_s(3));

  /* The interval counts in the mode of the earlier reading: a freeze seen now does not count the time before it,
     and a resume seen now still counts it. */
  femu_ps_delivery_clock_init(&clock, 1000, 0U, false);
  CHECK(femu_ps_delivery_clock_observe(&clock, 1000, 50U, true) == 1000);
  CHECK(femu_ps_delivery_clock_observe(&clock, 1000, 80U, false) == 1030);
  CHECK(femu_ps_delivery_clock_observe(&clock, 1000, 90U, false) == 1030);
  /* A wall clock that goes back adds nothing and is not remembered. */
  femu_ps_delivery_clock_init(&clock, 1000, 100U, true);
  CHECK(femu_ps_delivery_clock_observe(&clock, 1000, 40U, true) == 1000);
  CHECK(clock.wall_nanos == 100U);
  CHECK(femu_ps_delivery_clock_observe(&clock, 1000, 130U, true) == 1030);
  /* Exactly the same logical instant is not a rewind; one nanosecond back is. */
  CHECK(femu_ps_delivery_clock_observe(&clock, 1000, 140U, true) == 1040);
  CHECK(femu_ps_delivery_clock_observe(&clock, 999, 150U, true) == 999);
  CHECK(clock.offset_nanos == 0U && clock.wall_nanos == 150U && clock.still);
  /* A rewind takes the mode of the reading that saw it. */
  CHECK(femu_ps_delivery_clock_observe(&clock, 998, 160U, false) == 998);
  CHECK(femu_ps_delivery_clock_observe(&clock, 998, 170U, false) == 998);
  /* The ends: the offset saturates, and so does the delivery time. */
  femu_ps_delivery_clock_init(&clock, INT64_MAX - 5, 0U, true);
  CHECK(femu_ps_delivery_clock_observe(&clock, INT64_MAX - 5, 4U, true) == INT64_MAX - 1);
  CHECK(femu_ps_delivery_clock_observe(&clock, INT64_MAX - 5, 9U, true) == INT64_MAX);
  femu_ps_delivery_clock_init(&clock, 0, 0U, true);
  CHECK(femu_ps_delivery_clock_observe(&clock, 0, UINT64_MAX, true) == INT64_MAX);
  CHECK(femu_ps_delivery_clock_offset(&clock) == INT64_MAX);
  clock.wall_nanos = 0U;
  CHECK(femu_ps_delivery_clock_observe(&clock, 0, 7U, true) == INT64_MAX);
  CHECK(clock.offset_nanos == UINT64_MAX);

  /* One reading of both clocks. */
  femu_ps_delivery_clock_init(&clock, 500, 0U, true);
  femu_ps_times_t times = femu_ps_delivery_clock_times(&clock, 500, 25U, true);
  CHECK(times.logical == 500 && times.delivery == 525);

  /* The reference's property, over a deterministic sequence of readings: the delivery clock is the logical clock
     plus the wall time between readings whose earlier reading saw the clock stand still, since the last rewind. */
  uint64_t rng = 0x9e3779b97f4a7c15ULL;
  for (unsigned round = 0U; round < 200U; round++) {
    int64_t logical = ps4_s(1000);
    uint64_t wall = 0U;
    femu_ps_delivery_clock_init(&clock, logical, wall, true);
    bool previous_still = true;
    int64_t offset = 0;
    int64_t previous = logical;
    for (unsigned step = 0U; step < 40U; step++) {
      rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
      unsigned move = (unsigned)((rng >> 33) % 3U);
      uint64_t wall_step = (rng >> 20) % 5000000000ULL;
      bool still = ((rng >> 60) & 1U) != 0U;
      int64_t before = logical;
      wall += wall_step;
      if (move == 1U) logical += PS4_SEC;
      if (move == 2U) logical -= PS4_SEC;
      if (logical < before) {
        offset = 0;
      } else if (previous_still) {
        offset += (int64_t)wall_step;
      }
      previous_still = still;
      int64_t at = femu_ps_delivery_clock_observe(&clock, logical, wall, still);
      CHECK(at == logical + offset);
      CHECK(femu_ps_delivery_clock_offset(&clock) == offset);
      CHECK(at >= logical);
      if (logical >= before) CHECK(at >= previous);
      previous = at;
    }
  }
}

/* pubsub_message_id.rs:40, state.rs:284 and determinism.rs:65. */
static FEMU_TEST_NOINLINE void test_ps_4_identifiers(void) {
  static const struct {
    uint64_t counter;
    const char *id;
  } kIds[] = {
      {1ULL, "22256180339887499"},
      {2ULL, "22252360679774998"},
      {3ULL, "22258541019662497"},
      {1000ULL, "22250339887499000"},
      {4999999999999ULL, "22258819660112501"},
      {5000000000000ULL, "22255000000000000"},
      {10000000000000ULL, "22250000000000000"},
      {UINT64_MAX, "22251850833760885"},
  };
  for (size_t i = 0U; i < sizeof(kIds) / sizeof(kIds[0]); i++) {
    char id[FEMU_PS_MESSAGE_ID_LEN + 1U];
    memset(id, 'x', sizeof(id));
    femu_ps_message_id(kIds[i].counter, id);
    if (strcmp(id, kIds[i].id) != 0) fprintf(stderr, "ps4: message id %zu: %s\n", i, id);
    CHECK(strcmp(id, kIds[i].id) == 0);
  }

  CHECK(femu_ps_splitmix_next_state(0ULL) == 0x9E3779B97F4A7C15ULL);
  CHECK(femu_ps_splitmix_next_state(0x9E3779B97F4A7C15ULL) == 0x3C6EF372FE94F82AULL);
  CHECK(femu_ps_splitmix_next_state(UINT64_MAX) == 0x9E3779B97F4A7C14ULL);

  static const struct {
    uint64_t seed;
    const char *ids[3];
  } kAcks[] = {
      {0ULL, {"ack-ea6d593d24af26e6", "ack-68d835f6268e3224", "ack-272b2ef9a99ead5f"}},
      {1ULL, {"ack-06bd2d71c2b1285c", "ack-3a87b0afea53788d", "ack-b2871ecadb33207b"}},
      {0x5053554241434b5fULL, {"ack-e220a8397b1dcdaf", "ack-6e789e6aa1b965f4", "ack-06c45d188009454f"}},
      {UINT64_MAX, {"ack-dacb264445c34ac3", "ack-a7f01f1918a05adc", "ack-db2ede4392a2c8ea"}},
  };
  for (size_t i = 0U; i < sizeof(kAcks) / sizeof(kAcks[0]); i++) {
    femu_ps_broker_t broker;
    femu_ps_broker_init(&broker, kAcks[i].seed);
    CHECK(broker.seed == kAcks[i].seed && broker.message_counter == 0U && broker.push_minimum_nanos == 0);
    for (size_t k = 0U; k < 3U; k++) {
      char id[FEMU_PS_ACK_ID_LEN + 1U];
      memset(id, 'x', sizeof(id));
      femu_ps_broker_next_ack_id(&broker, id);
      if (strcmp(id, kAcks[i].ids[k]) != 0) fprintf(stderr, "ps4: ack id %zu/%zu: %s\n", i, k, id);
      CHECK(strcmp(id, kAcks[i].ids[k]) == 0);
    }
    /* `clear`: the stream and the counter start again; the seed and the push minimum stay. */
    broker.message_counter = 9U;
    broker.push_minimum_nanos = 5;
    femu_ps_broker_reset(&broker);
    CHECK(broker.message_counter == 0U && broker.push_minimum_nanos == 5 && broker.seed == kAcks[i].seed);
    char again[FEMU_PS_ACK_ID_LEN + 1U];
    femu_ps_broker_next_ack_id(&broker, again);
    CHECK(strcmp(again, kAcks[i].ids[0]) == 0);
  }

  /* Through the registry: the same seed gives the same ids, and a pull on any subscription draws from one stream. */
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_set_seed(reg, 1ULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/s-1", PS3_T, &err));
  femu_ps_message_t m = ps4_message("x");
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err));
  CHECK(published.count == 1U && ps2_slice_is(published.messages[0]->message_id, "22256180339887499"));
  CHECK(published.messages[0]->publish_nanos == ps4_s(100));
  femu_ps_published_free(&published);
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = 10U;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS3_S), &request, ps4_at(100), &result, &err));
  CHECK(result.received_count == 1U && strcmp(result.received[0].ack_id, "ack-06bd2d71c2b1285c") == 0);
  CHECK(result.received[0].ack_id_len == 20U);
  femu_ps_pull_result_free(&result);
  PS3_OK(femu_ps_pull(reg, ps2_s("projects/p/subscriptions/s-1"), &request, ps4_at(100), &result, &err));
  CHECK(result.received_count == 1U && strcmp(result.received[0].ack_id, "ack-3a87b0afea53788d") == 0);
  femu_ps_pull_result_free(&result);
  /* `clear` restarts both generators (state.rs:693). */
  femu_ps_registry_clear(reg);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err));
  CHECK(ps2_slice_is(published.messages[0]->message_id, "22256180339887499"));
  femu_ps_published_free(&published);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS3_S), &request, ps4_at(100), &result, &err));
  CHECK(strcmp(result.received[0].ack_id, "ack-06bd2d71c2b1285c") == 0);
  femu_ps_pull_result_free(&result);
  femu_ps_registry_free(reg);
}

/* --- One subscription's state machine --- */

/* An admission that refuses; counts how often it was asked. */
static bool ps4_admit_never(void *ctx, femu_ps_stored_t *const *candidates, size_t count) {
  (void)candidates;
  CHECK(count > 0U);
  *(size_t *)ctx += 1U;
  return false;
}

/* Pulls exactly one message and checks its id and delivery attempt; returns its ack id through `ack`. */
static void ps4_pull_one(ps4_sub_t *sub, femu_ps_times_t times, const char *id, uint32_t attempt, char *ack) {
  femu_ps_pull_result_t result = ps4_sub_pull(sub, 1U, times);
  CHECK(result.received_count == 1U && result.dead_letter_count == 0U);
  CHECK(ps2_slice_is(result.received[0].message->message_id, id));
  if (result.received[0].delivery_attempt != attempt) {
    fprintf(stderr, "ps4: attempt %u, expected %u\n", (unsigned)result.received[0].delivery_attempt, (unsigned)attempt);
  }
  CHECK(result.received[0].delivery_attempt == attempt);
  CHECK(result.received[0].ack_id_len == strlen(result.received[0].ack_id));
  if (ack != NULL) memcpy(ack, result.received[0].ack_id, result.received[0].ack_id_len + 1U);
  femu_ps_pull_result_free(&result);
}

static FEMU_TEST_NOINLINE void test_ps_4_lease_lifecycle(void) {
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  CHECK(!femu_ps_sub_has_pending(sub.state, ps4_at(100)) && ps4_next_available(&sub) == -1);
  CHECK(femu_ps_sub_entry_count(sub.state) == 0U && ps4_unacked(&sub) == 0U);
  ps4_pull_expect(&sub, 10U, ps4_at(100), "", NULL);

  /* Deliver, and the lease holds the message until its deadline. */
  ps4_enqueue(&sub, "1", "a", 100);
  CHECK(femu_ps_sub_has_pending(sub.state, ps4_at(100)) && ps4_next_available(&sub) == ps4_s(100));
  CHECK(ps4_unacked(&sub) == 1U && femu_ps_sub_outstanding_count(sub.state) == 0U);
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == -1);
  /* A pull of zero messages delivers nothing and draws no ack id. */
  ps4_pull_expect(&sub, 0U, ps4_at(100), "", NULL);
  CHECK(sub.ids.next == 0U && femu_ps_sub_outstanding_count(sub.state) == 0U);
  ps4_pull_one(&sub, ps4_at(100), "1", 1U, ack);
  CHECK(strcmp(ack, "ack-1") == 0);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  CHECK(femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-1")) && !femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-2")));
  CHECK(femu_ps_sub_has_pending(sub.state, ps4_at(100)) && ps4_next_available(&sub) == -1);
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == ps4_s(110));
  CHECK(ps4_next_deadline(&sub, ps4_at(109)) == ps4_s(110));
  CHECK(ps4_next_deadline(&sub, ps4_at(110)) == -1);
  ps4_pull_expect(&sub, 10U, ps4_at(105), "", NULL);
  CHECK(sub.ids.next == 1U);

  /* The deadline: one nanosecond before it the lease stands, at it the message is available again. */
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, femu_ps_times_logical(ps4_s(110) - 1));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(110));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_unacked(&sub) == 1U);
  CHECK(ps4_next_available(&sub) == ps4_s(110) && femu_ps_sub_has_pending(sub.state, ps4_at(110)));
  CHECK(!femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-1")));
  /* The lapsed lease's ack id is dead: it acknowledges nothing, before and after the redelivery. */
  CHECK(ps4_ack1(&sub, "ack-1") == 0U);
  ps4_pull_one(&sub, ps4_at(110), "1", 2U, ack);
  CHECK(strcmp(ack, "ack-2") == 0);
  CHECK(ps4_ack1(&sub, "ack-1") == 0U && femu_ps_sub_outstanding_count(sub.state) == 1U);
  /* A repeated ack id counts once; an acknowledged message is not delivered again. */
  femu_slice_t twice[2] = {ps2_s("ack-2"), ps2_s("ack-2")};
  CHECK(femu_ps_sub_acknowledge(sub.state, twice, 2U) == 1U);
  CHECK(femu_ps_sub_acknowledge(sub.state, twice, 2U) == 0U);
  CHECK(femu_ps_sub_acknowledge(sub.state, twice, 0U) == 0U);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_unacked(&sub) == 0U);
  CHECK(!femu_ps_sub_has_pending(sub.state, ps4_at(1000)) && ps4_next_available(&sub) == -1);
  CHECK(ps4_next_deadline(&sub, ps4_at(110)) == -1);
  ps4_pull_expect(&sub, 10U, ps4_at(1000), "", NULL);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(2000));
  ps4_pull_expect(&sub, 10U, ps4_at(2000), "", NULL);
  /* The acknowledged entry stays in the log until the bound needs its room. */
  CHECK(femu_ps_sub_entry_count(sub.state) == 1U);

  /* Extension: the new deadline counts from the request, not from the old deadline. */
  ps4_enqueue(&sub, "2", "b", 200);
  ps4_pull_one(&sub, ps4_at(200), "2", 1U, ack);
  CHECK(strcmp(ack, "ack-3") == 0);
  ps4_modify(&sub, "ack-3", 30U, ps4_at(205));
  CHECK(ps4_next_deadline(&sub, ps4_at(205)) == ps4_s(235));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(234));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(235));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
  /* A deadline can also be shortened. */
  ps4_pull_one(&sub, ps4_at(240), "2", 2U, ack);
  ps4_modify(&sub, ack, 1U, ps4_at(240));
  CHECK(ps4_next_deadline(&sub, ps4_at(240)) == ps4_s(241));
  /* Nack: available at once (no retry policy), and the nacked id is dead. */
  ps4_modify(&sub, ack, 0U, ps4_at(240));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_next_available(&sub) == ps4_s(240));
  ps4_modify(&sub, ack, 30U, ps4_at(240));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_ack1(&sub, ack) == 0U);
  ps4_pull_one(&sub, ps4_at(240), "2", 3U, ack);
  CHECK(strcmp(ack, "ack-5") == 0);
  /* Unknown, empty and near-miss ack ids change nothing. */
  ps4_modify(&sub, "nope", 0U, ps4_at(241));
  ps4_modify(&sub, "", 0U, ps4_at(241));
  ps4_modify(&sub, "ack-", 0U, ps4_at(241));
  ps4_modify(&sub, "ack-55", 0U, ps4_at(241));
  ps4_modify(&sub, "ack-6", 99U, ps4_at(241));
  ps4_modify(&sub, "Ack-5", 0U, ps4_at(241));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U && ps4_next_deadline(&sub, ps4_at(241)) == ps4_s(250));
  CHECK(ps4_ack1(&sub, "ack-") == 0U && ps4_ack1(&sub, "ack-55") == 0U && ps4_ack1(&sub, "") == 0U);
  CHECK(ps4_ack1(&sub, "ack-5") == 1U);

  /* A StreamingPull stream deadline replaces the subscription's lease length for that pull. */
  ps4_enqueue(&sub, "3", "c", 300);
  femu_ps_pull_options_t stream = ps4_options(&sub, 10U);
  stream.has_ack_deadline = true;
  stream.ack_deadline_nanos = ps4_s(60);
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(300), &stream, &result, &err));
  CHECK(ps4_ids_are(&result, "3") && strcmp(result.received[0].ack_id, "ack-6") == 0);
  femu_ps_pull_result_free(&result);
  CHECK(ps4_next_deadline(&sub, ps4_at(300)) == ps4_s(360));
  /* Two leases with different deadlines: the earlier one is the next deadline, and only it lapses. */
  ps4_enqueue(&sub, "4", "d", 301);
  ps4_pull_one(&sub, ps4_at(301), "4", 1U, ack);
  CHECK(ps4_next_deadline(&sub, ps4_at(301)) == ps4_s(311));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(310));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 2U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(311));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U && femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-6")));
  CHECK(ps4_next_deadline(&sub, ps4_at(311)) == ps4_s(360));

  /* `max` bounds one pull; the log order is the delivery order. */
  ps4_enqueue(&sub, "5", "e", 320);
  ps4_enqueue(&sub, "6", "f", 320);
  ps4_enqueue(&sub, "7", "g", 320);
  ps4_pull_expect(&sub, 2U, ps4_at(320), "4,5", NULL);
  ps4_pull_expect(&sub, 10U, ps4_at(320), "6,7", NULL);
  ps4_pull_expect(&sub, 10U, ps4_at(320), "", NULL);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 5U && ps4_unacked(&sub) == 5U);
  /* A message not yet published at the reading's instant on its own clock is still available: `enqueue` stamps the
     logical instant, which no clock is behind. */
  CHECK(ps4_next_deadline(&sub, ps4_at(320)) == ps4_s(330));
  ps4_sub_free(&sub);

  /* The reference's `shortened_lease_replaces_uniform_summary_and_due_retry_is_selected`. */
  ps4_sub_init(&sub);
  sub.config.has_retry_policy = true;
  sub.config.retry_minimum_backoff = ps3_secs(2);
  sub.config.retry_maximum_backoff = ps3_secs(2);
  femu_ps_times_t now = ps4_at2(100, 160);
  ps4_enqueue_keyed(&sub, "first", "a", "", 100, now);
  ps4_enqueue_keyed(&sub, "second", "b", "", 100, now);
  ps4_pull_expect(&sub, 2U, now, "first,second", NULL);
  CHECK(ps4_next_deadline(&sub, now) == ps4_s(170));
  ps4_modify(&sub, "ack-1", 5U, now);
  CHECK(ps4_next_deadline(&sub, now) == ps4_s(165));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(100, 164));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 2U);
  femu_ps_times_t elapsed = ps4_at2(100, 165);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, elapsed);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  ps4_modify(&sub, "ack-2", 20U, elapsed);
  CHECK(ps4_next_deadline(&sub, elapsed) == ps4_s(167));
  ps4_pull_expect(&sub, 1U, ps4_at2(100, 166), "", NULL);
  ps4_pull_one(&sub, ps4_at2(100, 167), "first", 2U, NULL);
  ps4_sub_free(&sub);

  /* Extending every lease of a batch to one deadline keeps the shortcut exact; extending one of them does not. */
  ps4_sub_init(&sub);
  ps4_enqueue(&sub, "1", "a", 100);
  ps4_enqueue(&sub, "2", "b", 100);
  ps4_enqueue(&sub, "3", "c", 100);
  ps4_pull_expect(&sub, 3U, ps4_at(100), "1,2,3", NULL);
  ps4_modify(&sub, "ack-1", 10U, ps4_at(100));
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == ps4_s(110));
  ps4_modify(&sub, "ack-2", 40U, ps4_at(100));
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == ps4_s(110));
  ps4_modify(&sub, "ack-1", 40U, ps4_at(100));
  ps4_modify(&sub, "ack-3", 40U, ps4_at(100));
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == ps4_s(140));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(139));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 3U);
  CHECK(ps4_ack1(&sub, "ack-2") == 1U && ps4_ack1(&sub, "ack-3") == 1U);
  /* One lease left: its extension is the shared deadline again. */
  ps4_modify(&sub, "ack-1", 50U, ps4_at(100));
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == ps4_s(150));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(149));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(150));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
  /* A new batch after the old one drained starts a new shared deadline. */
  ps4_enqueue(&sub, "4", "d", 150);
  ps4_pull_expect(&sub, 5U, ps4_at(150), "1,4", NULL);
  CHECK(ps4_next_deadline(&sub, ps4_at(150)) == ps4_s(160));
  /* A second batch with another deadline joins it: the earliest wins. */
  ps4_enqueue(&sub, "5", "e", 155);
  ps4_pull_expect(&sub, 5U, ps4_at(155), "5", NULL);
  CHECK(ps4_next_deadline(&sub, ps4_at(155)) == ps4_s(160));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(160));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  CHECK(ps4_next_deadline(&sub, ps4_at(160)) == ps4_s(165));
  ps4_sub_free(&sub);

  /* A refused admission is a stutter step: no lease, no ack id, no delivery attempt (the reference's
     `denied_output_admission_does_not_lease_or_consume_ack_ids`). */
  ps4_sub_init(&sub);
  ps4_enqueue(&sub, "1", "payload", 100);
  femu_ps_pull_options_t denied = ps4_options(&sub, 10U);
  denied.admit = ps4_admit_never;
  size_t asked = 0U;
  denied.admit_ctx = &asked;
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &denied, &result, &err));
  CHECK(result.received_count == 0U && asked == 1U && femu_ps_sub_outstanding_count(sub.state) == 0U);
  femu_ps_pull_result_free(&result);
  /* Nothing to deliver: the admission is not asked. */
  ps4_pull_one(&sub, ps4_at(100), "1", 1U, ack);
  CHECK(strcmp(ack, "ack-1") == 0);
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &denied, &result, &err));
  CHECK(result.received_count == 0U && asked == 1U);
  femu_ps_pull_result_free(&result);
  ps4_sub_free(&sub);
}

/* subscription.rs:222-250 and the reference tests 1802-1893, 2749-2921. */
static FEMU_TEST_NOINLINE void test_ps_4_backoff(void) {
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  CHECK(femu_ps_sub_lease_clock(&sub.config) == FEMU_PS_CLOCK_DELIVERY);
  CHECK(femu_ps_sub_push_minimum(sub.state) == 0);
  /* No retry policy, pull: at once, whatever the push minimum. */
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 1U, 0) == 0);
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 7U, ps4_s(3)) == 0);
  sub.config.has_retry_policy = true;
  sub.config.retry_minimum_backoff = ps3_secs(2);
  sub.config.retry_maximum_backoff = ps3_secs(8);
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 1U, ps4_s(3)) == ps4_s(2));
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 2U, ps4_s(3)) == ps4_s(4));
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 9U, ps4_s(3)) == ps4_s(8));
  /* Sub-second bounds count in nanoseconds. */
  sub.config.retry_minimum_backoff = ps3_nanos(1500000000LL);
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 1U, 0) == 1500000000LL);
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 2U, 0) == 3000000000LL);
  sub.config.retry_minimum_backoff = ps3_secs(2);

  /* Nack after each delivery: 2, 4, 8, 8 seconds. */
  ps4_enqueue(&sub, "1", "a", 100);
  static const int64_t kWait[] = {2, 4, 8, 8};
  int64_t at = 100;
  for (uint32_t attempt = 1U; attempt <= 4U; attempt++) {
    ps4_pull_one(&sub, ps4_at(at), "1", attempt, ack);
    ps4_modify(&sub, ack, 0U, ps4_at(at));
    int64_t due = at + kWait[attempt - 1U];
    CHECK(ps4_next_available(&sub) == ps4_s(due));
    CHECK(ps4_next_deadline(&sub, ps4_at(at)) == ps4_s(due));
    CHECK(!femu_ps_sub_has_pending(sub.state, ps4_at(due - 1)) && femu_ps_sub_has_pending(sub.state, ps4_at(due)));
    ps4_pull_expect(&sub, 10U, femu_ps_times_logical(ps4_s(due) - 1), "", NULL);
    at = due;
  }
  /* A lapsed deadline backs off by the attempt too (the fifth delivery: still 8 s). */
  ps4_pull_one(&sub, ps4_at(at), "1", 5U, ack);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(at + 10));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_next_available(&sub) == ps4_s(at + 18));
  ps4_sub_free(&sub);

  /* The second delivery's lapse waits the second step. */
  ps4_sub_init(&sub);
  sub.config.has_retry_policy = true;
  sub.config.retry_minimum_backoff = ps3_secs(2);
  sub.config.retry_maximum_backoff = ps3_secs(8);
  ps4_enqueue(&sub, "1", "a", 100);
  ps4_pull_one(&sub, ps4_at(100), "1", 1U, ack);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(110));
  CHECK(ps4_next_available(&sub) == ps4_s(112));
  ps4_pull_one(&sub, ps4_at(112), "1", 2U, ack);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(125));
  CHECK(ps4_next_available(&sub) == ps4_s(129));
  ps4_sub_free(&sub);

  /* A policy with a zero bound redelivers at once. */
  for (int which = 0; which < 2; which++) {
    ps4_sub_init(&sub);
    sub.config.has_retry_policy = true;
    sub.config.retry_minimum_backoff = ps3_secs(which == 0 ? 0 : 10);
    sub.config.retry_maximum_backoff = ps3_secs(which == 0 ? 600 : 0);
    ps4_enqueue(&sub, "1", "a", 100);
    ps4_pull_one(&sub, ps4_at(100), "1", 1U, ack);
    ps4_modify(&sub, ack, 0U, ps4_at(100));
    ps4_pull_one(&sub, ps4_at(100), "1", 2U, ack);
    ps4_sub_free(&sub);
  }

  /* Push without a retry policy: at once by default, after the push minimum when one is configured; on the logical
     clock. */
  ps4_sub_init(&sub);
  sub.config.push_endpoint = ps2_s("http://localhost:9/push");
  CHECK(femu_ps_sub_lease_clock(&sub.config) == FEMU_PS_CLOCK_LOGICAL);
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 3U, ps4_s(3)) == ps4_s(3));
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 3U, 0) == 0);
  ps4_enqueue(&sub, "1", "a", 100);
  ps4_pull_one(&sub, ps4_at2(100, 160), "1", 1U, ack);
  /* The lease is 10 s of logical time: a delivery clock far ahead does not lapse it. */
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(109, 900));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  ps4_modify(&sub, ack, 0U, ps4_at2(100, 160));
  ps4_pull_one(&sub, ps4_at2(100, 160), "1", 2U, ack);
  femu_ps_sub_set_push_minimum(sub.state, ps4_s(3));
  CHECK(femu_ps_sub_push_minimum(sub.state) == ps4_s(3));
  ps4_modify(&sub, ack, 0U, ps4_at2(100, 160));
  CHECK(ps4_next_available(&sub) == ps4_s(103));
  ps4_pull_expect(&sub, 10U, ps4_at2(102, 900), "", NULL);
  ps4_pull_one(&sub, ps4_at(103), "1", 3U, ack);
  /* A lapsed push deadline waits the minimum too. */
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(113));
  CHECK(ps4_next_available(&sub) == ps4_s(116));
  /* A retry policy decides by itself. */
  sub.config.has_retry_policy = true;
  sub.config.retry_minimum_backoff = ps3_secs(2);
  sub.config.retry_maximum_backoff = ps3_secs(8);
  CHECK(femu_ps_sub_redelivery_backoff(&sub.config, 1U, ps4_s(3)) == ps4_s(2));
  ps4_pull_one(&sub, ps4_at(116), "1", 4U, ack);
  ps4_modify(&sub, ack, 0U, ps4_at(116));
  CHECK(ps4_next_available(&sub) == ps4_s(124));
  ps4_sub_free(&sub);

  /* A pull subscription ignores the push minimum. */
  ps4_sub_init(&sub);
  femu_ps_sub_set_push_minimum(sub.state, ps4_s(3));
  ps4_enqueue(&sub, "1", "a", 100);
  ps4_pull_one(&sub, ps4_at(100), "1", 1U, ack);
  ps4_modify(&sub, ack, 0U, ps4_at(100));
  ps4_pull_one(&sub, ps4_at(100), "1", 2U, ack);
  ps4_sub_free(&sub);
}

/* subscription.rs:979-1011, 1054-1063, 913-921. The forwarding itself is PS-5. */
static void ps4_exhaust(ps4_sub_t *sub, uint32_t attempts) {
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  for (uint32_t attempt = 1U; attempt <= attempts; attempt++) {
    ps4_pull_one(sub, ps4_at(100), "1", attempt, ack);
    ps4_modify(sub, ack, 0U, ps4_at(100));
  }
}

static void ps4_dead_letter_sub(ps4_sub_t *sub) {
  ps4_sub_init(sub);
  sub->config.has_dead_letter_policy = true;
  sub->config.dead_letter_topic = ps2_s("projects/demo-app/topics/dead");
  sub->config.max_delivery_attempts = 5U;
  ps4_enqueue(sub, "1", "a", 100);
}

static FEMU_TEST_NOINLINE void test_ps_4_dead_letter_pending(void) {
  ps4_sub_t sub;
  ps4_dead_letter_sub(&sub);
  /* The fifth delivery is still a delivery. */
  ps4_exhaust(&sub, 5U);
  CHECK(sub.ids.next == 5U);
  /* The sixth pull takes the message out of delivery and hands it over for forwarding: no ack id, no attempt. */
  femu_ps_pull_result_t result = ps4_sub_pull(&sub, 10U, ps4_at(100));
  CHECK(result.received_count == 0U && result.dead_letter_count == 1U);
  CHECK(ps2_slice_is(result.dead_lettered[0]->message_id, "1"));
  femu_ps_pull_result_free(&result);
  CHECK(sub.ids.next == 5U && femu_ps_sub_pending_forward_count(sub.state) == 1U);
  CHECK(ps4_unacked(&sub) == 1U && femu_ps_sub_outstanding_count(sub.state) == 0U);
  CHECK(ps4_next_available(&sub) == -1 && !femu_ps_sub_has_pending(sub.state, ps4_at(100)));
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == -1);
  /* While the transfer is pending the message is neither delivered nor handed over again. */
  result = ps4_sub_pull(&sub, 10U, ps4_at(100));
  CHECK(result.received_count == 0U && result.dead_letter_count == 0U);
  femu_ps_pull_result_free(&result);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(1000));
  CHECK(femu_ps_sub_pending_forward_count(sub.state) == 1U);
  /* Completion is by message id and only once. */
  CHECK(!femu_ps_sub_complete_forward(sub.state, ps2_s("2")));
  CHECK(!femu_ps_sub_complete_forward(sub.state, ps2_s("")));
  CHECK(!femu_ps_sub_complete_forward(sub.state, ps2_s("11")));
  CHECK(femu_ps_sub_complete_forward(sub.state, ps2_s("1")));
  CHECK(femu_ps_sub_pending_forward_count(sub.state) == 0U && ps4_unacked(&sub) == 0U);
  CHECK(!femu_ps_sub_complete_forward(sub.state, ps2_s("1")));
  ps4_pull_expect(&sub, 10U, ps4_at(100), "", NULL);
  ps4_sub_free(&sub);

  /* Without the authority to forward, the policy is ignored and delivery goes on. */
  ps4_dead_letter_sub(&sub);
  ps4_exhaust(&sub, 5U);
  femu_ps_pull_options_t plain = ps4_options(&sub, 10U);
  plain.forwarding_authorized = false;
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &plain, &result, &err));
  CHECK(result.received_count == 1U && result.dead_letter_count == 0U && result.received[0].delivery_attempt == 6U);
  femu_ps_pull_result_free(&result);
  /* A message that is not available cannot complete a transfer. */
  CHECK(!femu_ps_sub_complete_forward(sub.state, ps2_s("1")));
  ps4_sub_free(&sub);

  /* A pending transfer whose authority was revoked goes back to delivery at the next pull. */
  ps4_dead_letter_sub(&sub);
  ps4_exhaust(&sub, 5U);
  result = ps4_sub_pull(&sub, 10U, ps4_at(100));
  CHECK(result.dead_letter_count == 1U);
  femu_ps_pull_result_free(&result);
  femu_ps_pull_result_init(&result);
  plain = ps4_options(&sub, 0U);
  plain.forwarding_authorized = false;
  PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &plain, &result, &err));
  CHECK(result.received_count == 0U && femu_ps_sub_pending_forward_count(sub.state) == 0U);
  CHECK(ps4_next_available(&sub) == ps4_s(100));
  femu_ps_pull_result_free(&result);
  /* With the authority back, it is handed over again. */
  result = ps4_sub_pull(&sub, 10U, ps4_at(100));
  CHECK(result.received_count == 0U && result.dead_letter_count == 1U);
  femu_ps_pull_result_free(&result);
  ps4_sub_free(&sub);

  /* A message below the budget next to an exhausted one: one pull delivers the first and hands over the second. */
  ps4_dead_letter_sub(&sub);
  ps4_exhaust(&sub, 5U);
  ps4_enqueue(&sub, "2", "b", 100);
  result = ps4_sub_pull(&sub, 10U, ps4_at(100));
  CHECK(ps4_ids_are(&result, "2") && result.dead_letter_count == 1U);
  CHECK(result.received[0].delivery_attempt == 1U);
  femu_ps_pull_result_free(&result);
  /* A refused admission hands nothing over either. */
  ps4_sub_free(&sub);
  ps4_dead_letter_sub(&sub);
  ps4_exhaust(&sub, 5U);
  ps4_enqueue(&sub, "2", "b", 100);
  femu_ps_pull_options_t denied = ps4_options(&sub, 10U);
  size_t asked = 0U;
  denied.admit = ps4_admit_never;
  denied.admit_ctx = &asked;
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &denied, &result, &err));
  CHECK(result.received_count == 0U && result.dead_letter_count == 0U && asked == 1U);
  CHECK(femu_ps_sub_pending_forward_count(sub.state) == 0U);
  femu_ps_pull_result_free(&result);
  ps4_sub_free(&sub);
}

/* subscription.rs:939-999, 706-728. The retry and dead-letter interplay of ordered delivery is PS-5. */
static FEMU_TEST_NOINLINE void test_ps_4_ordering_keys(void) {
  ps4_sub_t sub;
  femu_ps_times_t t = ps4_at(100);
  /* First delivery on a pull subscription: one batch may carry several messages of a key, in order. A redelivered
     message holds its successors back. */
  ps4_sub_init(&sub);
  sub.config.enable_message_ordering = true;
  ps4_enqueue_keyed(&sub, "a", "1", "k1", 100, t);
  ps4_enqueue_keyed(&sub, "b", "2", "k1", 100, t);
  ps4_enqueue_keyed(&sub, "c", "3", "k2", 100, t);
  ps4_enqueue_keyed(&sub, "d", "4", "", 100, t);
  ps4_pull_expect(&sub, 10U, t, "a,b,c,d", NULL);
  ps4_modify(&sub, "ack-1", 0U, t);
  ps4_modify(&sub, "ack-2", 0U, t);
  ps4_pull_expect(&sub, 10U, t, "a", NULL);
  ps4_pull_expect(&sub, 10U, t, "", NULL);
  CHECK(ps4_ack1(&sub, "ack-5") == 1U);
  ps4_pull_expect(&sub, 10U, t, "b", NULL);
  ps4_sub_free(&sub);

  /* An outstanding message holds the later messages of its key until it is acknowledged. */
  ps4_sub_init(&sub);
  sub.config.enable_message_ordering = true;
  ps4_enqueue_keyed(&sub, "a", "1", "k1", 100, t);
  ps4_pull_expect(&sub, 10U, t, "a", NULL);
  ps4_enqueue_keyed(&sub, "b", "2", "k1", 100, t);
  ps4_enqueue_keyed(&sub, "x", "3", "k2", 100, t);
  ps4_enqueue_keyed(&sub, "y", "4", "k10", 100, t);
  ps4_pull_expect(&sub, 10U, t, "x,y", NULL);
  CHECK(ps4_ack1(&sub, "ack-1") == 1U);
  ps4_pull_expect(&sub, 10U, t, "b", NULL);
  ps4_sub_free(&sub);

  /* A lapsed lease: the message comes back alone for its key. */
  ps4_sub_init(&sub);
  sub.config.enable_message_ordering = true;
  ps4_enqueue_keyed(&sub, "g", "1", "k3", 100, t);
  ps4_enqueue_keyed(&sub, "h", "2", "k3", 100, t);
  ps4_enqueue_keyed(&sub, "x", "3", "k4", 100, t);
  ps4_pull_expect(&sub, 1U, t, "g", NULL);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(110));
  ps4_pull_expect(&sub, 10U, ps4_at(110), "g,x", NULL);
  ps4_sub_free(&sub);

  /* Push: even the first delivery holds the successors of its key. */
  ps4_sub_init(&sub);
  sub.config.enable_message_ordering = true;
  sub.config.push_endpoint = ps2_s("http://localhost:9/push");
  ps4_enqueue_keyed(&sub, "a", "1", "k1", 100, t);
  ps4_enqueue_keyed(&sub, "b", "2", "k1", 100, t);
  ps4_enqueue_keyed(&sub, "c", "3", "", 100, t);
  ps4_enqueue_keyed(&sub, "d", "4", "", 100, t);
  ps4_pull_expect(&sub, 10U, t, "a,c,d", NULL);
  ps4_sub_free(&sub);

  /* Without message ordering the keys mean nothing. */
  ps4_sub_init(&sub);
  ps4_enqueue_keyed(&sub, "a", "1", "k1", 100, t);
  ps4_pull_expect(&sub, 10U, t, "a", NULL);
  ps4_modify(&sub, "ack-1", 0U, t);
  ps4_enqueue_keyed(&sub, "b", "2", "k1", 100, t);
  ps4_pull_expect(&sub, 10U, t, "a,b", NULL);
  ps4_sub_free(&sub);

  /* `SeparateUnkeyed`: while an unkeyed message is deliverable only unkeyed ones are returned; then the keyed. */
  for (int ordered = 0; ordered < 2; ordered++) {
    ps4_sub_init(&sub);
    sub.config.enable_message_ordering = ordered == 1;
    ps4_enqueue_keyed(&sub, "a", "1", "k1", 100, t);
    ps4_enqueue_keyed(&sub, "d", "2", "", 100, t);
    ps4_enqueue_keyed(&sub, "b", "3", "k2", 100, t);
    ps4_enqueue_keyed(&sub, "e", "4", "", 100, t);
    femu_ps_pull_options_t separate = ps4_options(&sub, 10U);
    separate.separate_unkeyed = true;
    femu_ps_pull_result_t result;
    femu_ps_pull_result_init(&result);
    PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, t, &separate, &result, &err));
    CHECK(ps4_ids_are(&result, ordered == 1 ? "d,e" : "a,d,b,e"));
    femu_ps_pull_result_free(&result);
    femu_ps_pull_result_init(&result);
    PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, t, &separate, &result, &err));
    CHECK(ps4_ids_are(&result, ordered == 1 ? "a,b" : ""));
    femu_ps_pull_result_free(&result);
    ps4_sub_free(&sub);
  }

  /* A failed key-set allocation must preserve the delivery time, including the blocked later entry. */
  FILE *fallback = fopen("verification/pict/pubsub-ordered-fallback.tsv", "r");
  CHECK(fallback != NULL);
  char row[96];
  CHECK(fgets(row, sizeof(row), fallback) != NULL);
  size_t rows = 0U;
  while (fgets(row, sizeof(row), fallback) != NULL) {
    char ordering[8], lease[16], allocation[16];
    CHECK(sscanf(row, "%7s %15s %15s", ordering, lease, allocation) == 3);
    bool ordered = strcmp(ordering, "On") == 0;
    bool delayed = strcmp(lease, "Delayed") == 0;
    bool denied = strcmp(allocation, "Denied") == 0;
    CHECK((ordered || strcmp(ordering, "Off") == 0) && (delayed || strcmp(lease, "Held") == 0));
    CHECK(denied || strcmp(allocation, "Granted") == 0);
    ps4_sub_init(&sub);
    sub.config.enable_message_ordering = ordered;
    sub.config.has_retry_policy = true;
    sub.config.retry_minimum_backoff = ps3_secs(5);
    sub.config.retry_maximum_backoff = ps3_secs(5);
    ps4_enqueue_keyed(&sub, "a", "1", "k1", 100, t);
    ps4_enqueue_keyed(&sub, "b", "2", "k1", 100, t);
    ps4_pull_expect(&sub, 1U, t, "a", NULL);
    if (delayed) {
      CHECK(ps4_next_available(&sub) == (ordered ? -1 : ps4_s(100)));
      ps4_modify(&sub, "ack-1", 0U, t);
    }
    femu_ps_registry_debug_fail_at(denied ? 1U : 0U);
    int64_t next = ps4_next_available(&sub);
    CHECK(femu_ps_registry_debug_allocs() == (ordered ? 1U : 0U));
    femu_ps_registry_debug_fail_at(0U);
    CHECK(next == (ordered ? (delayed ? ps4_s(105) : -1) : ps4_s(100)));
    CHECK(ps4_next_available(&sub) == next);
    ps4_sub_free(&sub);
    rows++;
  }
  CHECK(!ferror(fallback) && rows == 8U);
  fclose(fallback);
}

/* --- Retention --- */

#define PS4_SUB_NAME "projects/demo-app/subscriptions/sub-one"

/* subscription.rs:521-677 and the reference tests around 2360-2600. */
static FEMU_TEST_NOINLINE void test_ps_4_retention_bounds(void) {
  CHECK(FEMU_PS_MAX_RETAINED_PER_SUB == 100000U && FEMU_PS_MAX_RETAINED_BYTES_PER_SUB == (1ULL << 30));
  const uint64_t kBytes = FEMU_PS_MAX_RETAINED_BYTES_PER_SUB;
  /* The kernel: both sums within the bounds, with no overflow at the ends. */
  CHECK(femu_ps_retention_fits(0U, 0U, 0U, 0U));
  CHECK(femu_ps_retention_fits(0U, 0U, 100000U, kBytes));
  CHECK(!femu_ps_retention_fits(0U, 0U, 100001U, 0U));
  CHECK(!femu_ps_retention_fits(0U, 0U, 0U, kBytes + 1U));
  CHECK(femu_ps_retention_fits(99999U, kBytes - 1U, 1U, 1U));
  CHECK(!femu_ps_retention_fits(99999U, kBytes - 1U, 2U, 1U));
  CHECK(!femu_ps_retention_fits(99999U, kBytes - 1U, 1U, 2U));
  CHECK(femu_ps_retention_fits(100000U, kBytes, 0U, 0U));
  CHECK(!femu_ps_retention_fits(100000U, 0U, 1U, 0U));
  CHECK(!femu_ps_retention_fits(0U, kBytes, 0U, 1U));
  CHECK(!femu_ps_retention_fits(100001U, 0U, 0U, 0U));
  CHECK(!femu_ps_retention_fits(0U, kBytes + 1U, 0U, 0U));
  CHECK(!femu_ps_retention_fits(1U, 0U, UINT64_MAX, 0U));
  CHECK(!femu_ps_retention_fits(0U, 1U, 0U, UINT64_MAX));
  CHECK(!femu_ps_retention_fits(UINT64_MAX, 0U, 1U, 0U));
  CHECK(!femu_ps_retention_fits(0U, UINT64_MAX, 0U, 1U));
  CHECK(!femu_ps_retention_fits(UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX));

  /* `message_bytes`: data, ordering key, attribute keys and values. */
  femu_ps_attr_t attrs[2] = {{ps2_s("ab"), ps2_s("cd")}, {ps2_s("e"), ps2_s("fghi")}};
  femu_ps_message_t m = ps4_message("abc");
  m.ordering_key = ps2_s("key");
  m.attrs = attrs;
  m.attr_count = 2U;
  femu_ps_stored_t *stored = femu_ps_stored_new(&m, ps2_s("m1"), ps4_s(100));
  CHECK(stored != NULL && stored->bytes == 15U && femu_ps_stored_refs(stored) == 1U);
  CHECK(ps2_slice_is(stored->message_id, "m1") && stored->publish_nanos == ps4_s(100));
  CHECK(ps2_slice_is(stored->message.data, "abc") && ps2_slice_is(stored->message.ordering_key, "key"));
  CHECK(stored->message.attr_count == 2U);
  CHECK(ps2_slice_is(stored->message.attrs[0].key, "ab") && ps2_slice_is(stored->message.attrs[0].value, "cd"));
  CHECK(ps2_slice_is(stored->message.attrs[1].key, "e") && ps2_slice_is(stored->message.attrs[1].value, "fghi"));
  /* The copy owns its bytes. */
  CHECK(stored->message.data.ptr != m.data.ptr && stored->message.attrs != attrs);
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, stored, ps4_at(100), &err));
  CHECK(femu_ps_stored_refs(stored) == 2U);
  CHECK(femu_ps_sub_retained_bytes(sub.state) == 15U && femu_ps_sub_entry_count(sub.state) == 1U);
  size_t unacked = 0U;
  uint64_t unacked_bytes = 0U;
  uint64_t acked_bytes = 9U;
  femu_ps_sub_retention_accounting(sub.state, &unacked, &unacked_bytes, &acked_bytes);
  /* The accounting for the diagnostics counts the data alone. */
  CHECK(unacked == 1U && unacked_bytes == 3U && acked_bytes == 0U);
  ps4_pull_expect(&sub, 1U, ps4_at(100), "m1", NULL);
  CHECK(ps4_ack1(&sub, "ack-1") == 1U);
  femu_ps_sub_retention_accounting(sub.state, &unacked, &unacked_bytes, &acked_bytes);
  CHECK(unacked == 0U && unacked_bytes == 0U && acked_bytes == 3U);
  femu_ps_sub_retention_accounting(sub.state, NULL, NULL, NULL);
  /* An acknowledged message stays retained (and counted) until a bound needs the room. */
  CHECK(femu_ps_sub_retained_bytes(sub.state) == 15U && femu_ps_sub_entry_count(sub.state) == 1U);
  ps4_sub_free(&sub);
  CHECK(femu_ps_stored_refs(stored) == 1U);
  /* Attributes arrive in any order and are stored in key byte order. */
  femu_ps_attr_t unsorted[3] = {{ps2_s("b"), ps2_s("2")}, {ps2_s("a"), ps2_s("1")}, {ps2_s("B"), ps2_s("3")}};
  m.attrs = unsorted;
  m.attr_count = 3U;
  femu_ps_stored_t *sorted = femu_ps_stored_new(&m, ps2_s("m2"), 0);
  CHECK(sorted != NULL && sorted->message.attr_count == 3U);
  CHECK(ps2_slice_is(sorted->message.attrs[0].key, "B") && ps2_slice_is(sorted->message.attrs[0].value, "3"));
  CHECK(ps2_slice_is(sorted->message.attrs[1].key, "a") && ps2_slice_is(sorted->message.attrs[2].key, "b"));
  CHECK(femu_ps_stored_retain(sorted) == sorted && femu_ps_stored_refs(sorted) == 2U);
  femu_ps_stored_release(sorted);
  CHECK(femu_ps_stored_refs(sorted) == 1U);
  femu_ps_stored_release(sorted);
  femu_ps_stored_release(NULL);
  /* An empty message (the validator refuses it; the store does not care). */
  femu_ps_message_t empty = ps4_message("");
  femu_ps_stored_t *nothing = femu_ps_stored_new(&empty, ps2_s(""), -5);
  CHECK(nothing != NULL && nothing->bytes == 0U && nothing->message_id.len == 0U && nothing->publish_nanos == -5);
  femu_ps_stored_release(nothing);

  /* The byte bound: exactly at it is retained, one byte over is refused. */
  femu_ps_message_t one = ps4_message("x");
  femu_ps_stored_t *byte = femu_ps_stored_new(&one, ps2_s("b"), ps4_s(100));
  CHECK(byte != NULL && byte->bytes == 1U);
  femu_ps_stored_t *const batch1[1] = {byte};
  femu_ps_stored_t *const batch2[2] = {byte, byte};
  ps4_sub_init(&sub);
  femu_ps_sub_debug_set_retained_bytes(sub.state, kBytes - 1U);
  PS3_OK(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch1, 1U, NULL, &err));
  PS3_FAILS(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch2, 2U, NULL, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "subscription " PS4_SUB_NAME " cannot retain the complete publish batch");
  CHECK(femu_ps_sub_entry_count(sub.state) == 0U);
  PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err));
  CHECK(femu_ps_sub_retained_bytes(sub.state) == kBytes);
  PS3_FAILS(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription " PS4_SUB_NAME " retains the maximum of 1073741824 message bytes");
  CHECK(femu_ps_sub_entry_count(sub.state) == 1U && femu_ps_sub_retained_bytes(sub.state) == kBytes);
  PS3_FAILS(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch1, 1U, NULL, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "subscription " PS4_SUB_NAME " cannot retain the complete publish batch");
  PS3_OK(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch1, 0U, NULL, &err));
  /* An outstanding message is live: it cannot be reclaimed. */
  ps4_pull_expect(&sub, 1U, ps4_at(100), "b", NULL);
  PS3_FAILS(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription " PS4_SUB_NAME " retains the maximum of 1073741824 message bytes");
  /* Acknowledged, its room counts as reclaimable, and the enqueue reclaims it: the byte count is the sum of what is
     left. */
  CHECK(ps4_ack1(&sub, "ack-1") == 1U);
  PS3_OK(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch1, 1U, NULL, &err));
  PS3_FAILS(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch2, 2U, NULL, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "subscription " PS4_SUB_NAME " cannot retain the complete publish batch");
  CHECK(femu_ps_sub_entry_count(sub.state) == 1U);
  PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err));
  CHECK(femu_ps_sub_entry_count(sub.state) == 1U && femu_ps_sub_retained_bytes(sub.state) == 1U);
  ps4_pull_expect(&sub, 5U, ps4_at(100), "b", NULL);
  ps4_sub_free(&sub);

  /* A reclaim keeps the leases of the entries that move. */
  ps4_sub_init(&sub);
  ps4_enqueue(&sub, "1", "a", 100);
  ps4_enqueue(&sub, "2", "b", 100);
  ps4_enqueue(&sub, "3", "c", 100);
  ps4_enqueue(&sub, "4", "d", 100);
  ps4_pull_expect(&sub, 3U, ps4_at(100), "1,2,3", NULL);
  CHECK(ps4_ack1(&sub, "ack-1") == 1U && ps4_ack1(&sub, "ack-3") == 1U);
  femu_ps_sub_debug_set_retained_bytes(sub.state, kBytes);
  PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err));
  CHECK(femu_ps_sub_entry_count(sub.state) == 3U && femu_ps_sub_retained_bytes(sub.state) == 3U);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U && femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-2")));
  CHECK(ps4_unacked(&sub) == 3U);
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == ps4_s(110));
  ps4_modify(&sub, "ack-2", 30U, ps4_at(100));
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == ps4_s(130));
  ps4_pull_expect(&sub, 5U, ps4_at(100), "4,b", NULL);
  CHECK(ps4_ack1(&sub, "ack-2") == 1U && ps4_unacked(&sub) == 2U);
  /* A pending dead-letter transfer survives a reclaim too. */
  ps4_sub_free(&sub);
  ps4_dead_letter_sub(&sub);
  ps4_exhaust(&sub, 5U);
  ps4_enqueue(&sub, "0", "z", 100);
  femu_ps_pull_result_t result = ps4_sub_pull(&sub, 10U, ps4_at(100));
  CHECK(ps4_ids_are(&result, "0") && result.dead_letter_count == 1U);
  femu_ps_pull_result_free(&result);
  CHECK(ps4_ack1(&sub, "ack-6") == 1U);
  femu_ps_sub_debug_set_retained_bytes(sub.state, kBytes);
  PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err));
  CHECK(femu_ps_sub_entry_count(sub.state) == 2U && femu_ps_sub_pending_forward_count(sub.state) == 1U);
  CHECK(femu_ps_sub_complete_forward(sub.state, ps2_s("1")));
  ps4_sub_free(&sub);

  /* The entry bound. One shared record is enqueued over and over. */
  ps4_sub_init(&sub);
  for (size_t i = 0U; i < FEMU_PS_MAX_RETAINED_PER_SUB - 1U; i++) {
    PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err));
  }
  PS3_OK(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch1, 1U, NULL, &err));
  PS3_FAILS(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch2, 2U, NULL, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "subscription " PS4_SUB_NAME " cannot retain the complete publish batch");
  /* A filter that admits one of the two makes the batch fit. */
  femu_ps_filter_t keep;
  PS3_OK(femu_ps_filter_parse(&keep, (const uint8_t *)"attributes:keep", 15U, &err));
  femu_ps_attr_t keep_attr = {ps2_s("keep"), ps2_s("1")};
  femu_ps_message_t kept_message = ps4_message("y");
  kept_message.attrs = &keep_attr;
  kept_message.attr_count = 1U;
  femu_ps_stored_t *kept = femu_ps_stored_new(&kept_message, ps2_s("k"), ps4_s(100));
  CHECK(kept != NULL);
  femu_ps_stored_t *const mixed[2] = {byte, kept};
  femu_ps_stored_t *const both_kept[2] = {kept, kept};
  PS3_OK(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, mixed, 2U, &keep, &err));
  PS3_FAILS(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, both_kept, 2U, &keep, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "subscription " PS4_SUB_NAME " cannot retain the complete publish batch");
  PS3_OK(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch2, 2U, &keep, &err));
  femu_ps_stored_release(kept);
  PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err));
  CHECK(femu_ps_sub_entry_count(sub.state) == FEMU_PS_MAX_RETAINED_PER_SUB);
  CHECK(femu_ps_sub_retained_bytes(sub.state) == FEMU_PS_MAX_RETAINED_PER_SUB);
  PS3_FAILS(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription " PS4_SUB_NAME " retains the maximum of 100000 messages");
  PS3_FAILS(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch1, 1U, NULL, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "subscription " PS4_SUB_NAME " cannot retain the complete publish batch");
  CHECK(femu_ps_sub_entry_count(sub.state) == FEMU_PS_MAX_RETAINED_PER_SUB);
  /* Every one of them can be outstanding at once, and found again by its ack id. */
  result = ps4_sub_pull(&sub, SIZE_MAX, ps4_at(100));
  CHECK(result.received_count == FEMU_PS_MAX_RETAINED_PER_SUB);
  CHECK(strcmp(result.received[0].ack_id, "ack-1") == 0);
  CHECK(strcmp(result.received[FEMU_PS_MAX_RETAINED_PER_SUB - 1U].ack_id, "ack-100000") == 0);
  femu_ps_pull_result_free(&result);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == FEMU_PS_MAX_RETAINED_PER_SUB);
  CHECK(femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-100000")) && femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-1")));
  CHECK(!femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-100001")));
  PS3_FAILS(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription " PS4_SUB_NAME " retains the maximum of 100000 messages");
  /* One acknowledgement makes room for one. */
  CHECK(ps4_ack1(&sub, "ack-50000") == 1U);
  PS3_OK(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch1, 1U, NULL, &err));
  PS3_FAILS(femu_ps_sub_ensure_enqueue_capacity(sub.state, &sub.config, batch2, 2U, NULL, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "subscription " PS4_SUB_NAME " cannot retain the complete publish batch");
  PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, byte, ps4_at(100), &err));
  CHECK(femu_ps_sub_entry_count(sub.state) == FEMU_PS_MAX_RETAINED_PER_SUB);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == FEMU_PS_MAX_RETAINED_PER_SUB - 1U);
  /* The index was rebuilt over the moved entries. */
  CHECK(femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-49999")) && femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-50001")));
  CHECK(!femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-50000")));
  CHECK(ps4_ack1(&sub, "ack-100000") == 1U && ps4_ack1(&sub, "ack-1") == 1U && ps4_ack1(&sub, "ack-50001") == 1U);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == FEMU_PS_MAX_RETAINED_PER_SUB - 4U);
  /* The lapse of every lease at once. */
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(110));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_unacked(&sub) == FEMU_PS_MAX_RETAINED_PER_SUB - 3U);
  ps4_sub_free(&sub);
  CHECK(femu_ps_stored_refs(byte) == 1U);
  femu_ps_stored_release(byte);
  femu_ps_stored_release(stored);

  /* `reserve` makes room ahead and changes nothing visible. */
  ps4_sub_init(&sub);
  PS3_OK(femu_ps_sub_reserve(sub.state, 0U, &err));
  PS3_OK(femu_ps_sub_reserve(sub.state, 1000U, &err));
  CHECK(femu_ps_sub_entry_count(sub.state) == 0U && femu_ps_sub_retained_bytes(sub.state) == 0U);
  ps4_sub_free(&sub);
  femu_ps_sub_state_free(NULL);
}

/* subscription.rs:776-863 and the reference test at 2923. */
static FEMU_TEST_NOINLINE void test_ps_4_retention_expiry(void) {
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  sub.config.has_message_retention = true;
  sub.config.message_retention = ps3_secs(600);
  int64_t oldest = -1;
  CHECK(!femu_ps_sub_oldest_unacked_publish_time(sub.state, &oldest));
  ps4_enqueue(&sub, "old", "old", 1000);
  ps4_enqueue(&sub, "fresh", "fresh", 2200);
  CHECK(femu_ps_sub_oldest_unacked_publish_time(sub.state, &oldest) && oldest == ps4_s(1000));
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  /* Half a window after the second publish only the fresh message is left. */
  ps4_pull_expect(&sub, 10U, ps4_at(2500), "fresh", ack);
  CHECK(ps4_unacked(&sub) == 1U);
  CHECK(femu_ps_sub_oldest_unacked_publish_time(sub.state, &oldest) && oldest == ps4_s(2200));
  /* A lease extended past the window stays ackable until it lapses. */
  ps4_modify(&sub, ack, 600U, ps4_at(2500));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(2900));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  /* A nack past the window drops the message instead of requeueing it. */
  ps4_modify(&sub, ack, 0U, ps4_at(2900));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_unacked(&sub) == 0U);
  ps4_pull_expect(&sub, 10U, ps4_at(2900), "", NULL);
  CHECK(!femu_ps_sub_oldest_unacked_publish_time(sub.state, &oldest));
  ps4_sub_free(&sub);

  /* The boundary: one nanosecond before the window ends the message is still there. */
  ps4_sub_init(&sub);
  sub.config.has_message_retention = true;
  sub.config.message_retention = ps3_secs(600);
  ps4_enqueue(&sub, "1", "a", 1000);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, femu_ps_times_logical(ps4_s(1600) - 1));
  CHECK(ps4_unacked(&sub) == 1U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(1600));
  CHECK(ps4_unacked(&sub) == 0U);
  /* The window counts on the logical clock: a delivery clock far ahead does not end it. */
  ps4_enqueue(&sub, "2", "b", 2000);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(2599, 9000));
  CHECK(ps4_unacked(&sub) == 1U);
  /* A lease that lapses past the window drops the message; one that lapses inside it requeues it. */
  ps4_pull_expect(&sub, 1U, ps4_at(2100), "2", ack);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(2110));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_unacked(&sub) == 1U);
  ps4_pull_expect(&sub, 1U, ps4_at(2595), "2", ack);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(2604));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U && ps4_unacked(&sub) == 1U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(2605));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_unacked(&sub) == 0U);
  CHECK(ps4_ack1(&sub, ack) == 0U);
  /* A pull drops what expired before it selects. */
  ps4_enqueue(&sub, "3", "c", 3000);
  ps4_enqueue(&sub, "4", "d", 3500);
  ps4_pull_expect(&sub, 10U, ps4_at(3600), "4", NULL);
  /* ... even a pull that asks for nothing. */
  ps4_enqueue(&sub, "5", "e", 3600);
  ps4_pull_expect(&sub, 0U, ps4_at(4200), "", NULL);
  CHECK(ps4_unacked(&sub) == 1U);
  ps4_sub_free(&sub);

  /* Not on an ordered subscription, not on a push subscription, not without an explicit window, and not with a
     window of zero or less. */
  for (int which = 0; which < 5; which++) {
    ps4_sub_init(&sub);
    sub.config.has_message_retention = which != 2;
    sub.config.message_retention = ps3_secs(which == 3 ? 0 : (which == 4 ? -1 : 600));
    sub.config.enable_message_ordering = which == 0;
    if (which == 1) sub.config.push_endpoint = ps2_s("http://localhost:9/push");
    ps4_enqueue(&sub, "1", "a", 1000);
    femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(100000));
    CHECK(ps4_unacked(&sub) == 1U);
    ps4_pull_expect(&sub, 1U, ps4_at(100000), "1", ack);
    /* Nor at the lapse of a lease or at a nack. */
    femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(200000));
    CHECK(ps4_unacked(&sub) == 1U && femu_ps_sub_outstanding_count(sub.state) == 0U);
    ps4_pull_expect(&sub, 1U, ps4_at(200000), "1", ack);
    ps4_modify(&sub, ack, 0U, ps4_at(200000));
    CHECK(ps4_unacked(&sub) == 1U && femu_ps_sub_outstanding_count(sub.state) == 0U);
    ps4_sub_free(&sub);
  }

  /* A message published "after now" (the clock went back) has not aged. */
  ps4_sub_init(&sub);
  sub.config.has_message_retention = true;
  sub.config.message_retention = ps3_secs(600);
  ps4_enqueue_keyed(&sub, "1", "a", "", 5000, ps4_at(100));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(100));
  CHECK(ps4_unacked(&sub) == 1U);
  ps4_sub_free(&sub);
}

/* subscription.rs:482-503. */
static FEMU_TEST_NOINLINE void test_ps_4_lease_clock_conversion(void) {
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  sub.config.has_retry_policy = true;
  sub.config.retry_minimum_backoff = ps3_secs(5);
  sub.config.retry_maximum_backoff = ps3_secs(5);
  femu_ps_times_t t = ps4_at2(100, 160);
  ps4_enqueue_keyed(&sub, "1", "a", "", 100, t);
  ps4_enqueue_keyed(&sub, "2", "b", "", 100, t);
  ps4_enqueue_keyed(&sub, "3", "c", "", 100, t);
  ps4_enqueue_keyed(&sub, "4", "d", "", 100, t);
  ps4_pull_expect(&sub, 3U, t, "1,2,3", NULL);
  CHECK(ps4_ack1(&sub, "ack-1") == 1U);
  /* A lease at delivery 170, a retry at delivery 165, a message available at once (logical 100). */
  ps4_modify(&sub, "ack-3", 0U, t);
  CHECK(ps4_next_deadline(&sub, t) == ps4_s(165));
  CHECK(ps4_next_available(&sub) == ps4_s(100));
  /* The subscription becomes a push subscription: the same distances on the logical clock. */
  sub.config.push_endpoint = ps2_s("http://localhost:9/push");
  femu_ps_sub_convert_to_lease_clock(sub.state, &sub.config, t);
  CHECK(ps4_next_deadline(&sub, t) == ps4_s(105));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(109, 900));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  ps4_pull_expect(&sub, 10U, ps4_at2(104, 900), "4", NULL);
  ps4_pull_expect(&sub, 10U, ps4_at2(105, 105), "3", NULL);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(110, 110));
  /* The lease of message 2 lapsed at logical 110; the leases taken at 104 and 105 stand. */
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 2U && !femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-2")));
  /* Converting twice changes nothing. */
  femu_ps_sub_convert_to_lease_clock(sub.state, &sub.config, ps4_at2(110, 500));
  CHECK(ps4_next_deadline(&sub, ps4_at2(110, 500)) == ps4_s(114));
  ps4_sub_free(&sub);

  /* All leases share a deadline: the shortcut is converted with them. */
  ps4_sub_init(&sub);
  ps4_enqueue_keyed(&sub, "1", "a", "", 100, t);
  ps4_enqueue_keyed(&sub, "2", "b", "", 100, t);
  ps4_pull_expect(&sub, 2U, t, "1,2", NULL);
  CHECK(ps4_next_deadline(&sub, t) == ps4_s(170));
  sub.config.push_endpoint = ps2_s("http://localhost:9/push");
  /* Not converted yet: the stamps are still judged on the delivery clock, and reported on the lease clock. */
  CHECK(ps4_next_deadline(&sub, t) == ps4_s(110));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(100, 169));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 2U);
  femu_ps_sub_convert_to_lease_clock(sub.state, &sub.config, t);
  CHECK(ps4_next_deadline(&sub, t) == ps4_s(110));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(109, 999));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 2U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(110, 110));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
  ps4_sub_free(&sub);

  /* Push to pull: a lease at logical 110 read at (105, 200) is five seconds ahead, so delivery 205. */
  ps4_sub_init(&sub);
  sub.config.push_endpoint = ps2_s("http://localhost:9/push");
  ps4_enqueue_keyed(&sub, "1", "a", "", 100, t);
  ps4_pull_expect(&sub, 1U, t, "1", NULL);
  CHECK(ps4_next_deadline(&sub, t) == ps4_s(110));
  sub.config.push_endpoint = ps2_s("");
  femu_ps_times_t later = ps4_at2(105, 200);
  femu_ps_sub_convert_to_lease_clock(sub.state, &sub.config, later);
  CHECK(ps4_next_deadline(&sub, later) == ps4_s(205));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(180, 204));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(106, 205));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
  ps4_sub_free(&sub);

  /* A due stamp stays due, and one already past stays as far past. */
  ps4_sub_init(&sub);
  ps4_enqueue_keyed(&sub, "1", "a", "", 100, t);
  ps4_pull_expect(&sub, 1U, t, "1", NULL);
  sub.config.push_endpoint = ps2_s("http://localhost:9/push");
  femu_ps_times_t past = ps4_at2(100, 175);
  femu_ps_sub_convert_to_lease_clock(sub.state, &sub.config, past);
  CHECK(ps4_next_deadline(&sub, past) == -1);
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at2(95, 95));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
  ps4_sub_free(&sub);

  /* An empty log and a log of acknowledged messages convert to nothing. */
  ps4_sub_init(&sub);
  femu_ps_sub_convert_to_lease_clock(sub.state, &sub.config, t);
  ps4_enqueue_keyed(&sub, "1", "a", "", 100, t);
  ps4_pull_expect(&sub, 1U, t, "1", NULL);
  CHECK(ps4_ack1(&sub, "ack-1") == 1U);
  sub.config.push_endpoint = ps2_s("http://localhost:9/push");
  femu_ps_sub_convert_to_lease_clock(sub.state, &sub.config, t);
  CHECK(ps4_next_deadline(&sub, t) == -1 && ps4_unacked(&sub) == 0U);
  ps4_sub_free(&sub);
}

/* --- Publication through the registry --- */

#define PS4_T1 "projects/p/topics/t-1"
#define PS4_S1 "projects/p/subscriptions/s-1"
#define PS4_S2 "projects/p/subscriptions/s-2"
#define PS4_S3 "projects/p/subscriptions/s-3"

static femu_ps_sub_ref_t ps4_ref(const femu_ps_registry_t *reg, const char *name) {
  femu_ps_sub_ref_t ref;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s(name), &ref));
  CHECK(ref.state != NULL && ref.config != NULL);
  return ref;
}

static size_t ps4_entries(const femu_ps_registry_t *reg, const char *name) {
  return femu_ps_sub_entry_count(ps4_ref(reg, name).state);
}

/* Publishes one message of `data`; returns its id through `id` (may be NULL). */
static void ps4_publish1(femu_ps_registry_t *reg, const char *topic, const char *data, int64_t seconds, char *id) {
  femu_ps_message_t m = ps4_message(data);
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  PS3_OK(femu_ps_publish(reg, ps2_s(topic), &m, 1U, ps4_s(seconds), &published, &err));
  CHECK(published.count == 1U && published.messages[0]->message_id.len == FEMU_PS_MESSAGE_ID_LEN);
  if (id != NULL) {
    memcpy(id, published.messages[0]->message_id.ptr, FEMU_PS_MESSAGE_ID_LEN);
    id[FEMU_PS_MESSAGE_ID_LEN] = '\0';
  }
  femu_ps_published_free(&published);
}

/* Pulls up to `max` through the registry. The caller frees the result. */
static femu_ps_pull_result_t ps4_pull(femu_ps_registry_t *reg, const char *sub, size_t max, femu_ps_times_t times) {
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = max;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  PS3_OK(femu_ps_pull(reg, ps2_s(sub), &request, times, &result, &err));
  return result;
}

/* Pulls exactly one message and returns its ack id. */
static void ps4_pull1(femu_ps_registry_t *reg, const char *sub, femu_ps_times_t times, char *ack) {
  femu_ps_pull_result_t result = ps4_pull(reg, sub, 1U, times);
  CHECK(result.received_count == 1U && result.received[0].ack_id_len == FEMU_PS_ACK_ID_LEN);
  memcpy(ack, result.received[0].ack_id, FEMU_PS_ACK_ID_LEN + 1U);
  femu_ps_pull_result_free(&result);
}

static size_t ps4_ack(femu_ps_registry_t *reg, const char *sub, const char *ack_id) {
  femu_slice_t id = ps2_s(ack_id);
  size_t acked = 99U;
  PS3_OK(femu_ps_acknowledge(reg, ps2_s(sub), &id, 1U, &acked, &err));
  return acked;
}

static FEMU_TEST_NOINLINE void test_ps_4_publish_fanout(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_topic(reg, PS4_T1, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  femu_ps_subscription_config_t filtered = ps3_config(PS4_S1, PS3_T);
  filtered.filter = ps2_s("attributes:keep");
  PS3_OK(femu_ps_registry_create_subscription(reg, &filtered, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S2, PS4_T1, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S3, PS3_T, &err));
  PS3_OK(femu_ps_registry_mark_function_subscription(reg, ps2_s(PS4_S3), &err));
  femu_ps_sub_ref_t ref = ps4_ref(reg, PS3_S);
  CHECK(ref.attached && !ref.function_owned && ref.filter == NULL);
  CHECK(ps2_slice_is(ref.config->name, PS3_S) && ref.config->ack_deadline_seconds == 10U);
  ref = ps4_ref(reg, PS4_S1);
  CHECK(ref.attached && !ref.function_owned && ref.filter != NULL);
  CHECK(ps4_ref(reg, PS4_S3).function_owned);
  femu_ps_sub_ref_t missing;
  CHECK(!femu_ps_registry_sub_ref(reg, ps2_s("projects/p/subscriptions/nope"), &missing));
  CHECK(femu_ps_registry_subscription_count(reg) == 4U);
  for (size_t i = 0U; i < 4U; i++) {
    static const char *const kOrder[4] = {PS3_S, PS4_S1, PS4_S2, PS4_S3};
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    CHECK(ps2_slice_is(ref.config->name, kOrder[i]) && ref.state == ps4_ref(reg, kOrder[i]).state);
  }

  femu_ps_attr_t keep = {ps2_s("keep"), ps2_s("1")};
  femu_ps_attr_t other = {ps2_s("other"), ps2_s("1")};
  femu_ps_message_t messages[3] = {ps4_message("a"), ps4_message("b"), ps4_message("c")};
  messages[1].attrs = &keep;
  messages[1].attr_count = 1U;
  messages[2].attrs = &other;
  messages[2].attr_count = 1U;
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  CHECK(published.messages == NULL && published.count == 0U);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), messages, 3U, ps4_s(100), &published, &err));
  CHECK(published.count == 3U);
  CHECK(ps2_slice_is(published.messages[0]->message_id, "22256180339887499"));
  CHECK(ps2_slice_is(published.messages[1]->message_id, "22252360679774998"));
  CHECK(ps2_slice_is(published.messages[2]->message_id, "22258541019662497"));
  for (size_t i = 0U; i < 3U; i++) CHECK(published.messages[i]->publish_nanos == ps4_s(100));
  CHECK(ps2_slice_is(published.messages[1]->message.data, "b"));
  CHECK(femu_ps_debug_message_counter(reg) == 3U);
  /* Every attached subscription whose filter admits the message, and no other. */
  CHECK(ps4_entries(reg, PS3_S) == 3U && ps4_entries(reg, PS4_S1) == 1U);
  CHECK(ps4_entries(reg, PS4_S2) == 0U && ps4_entries(reg, PS4_S3) == 0U);
  /* One record, shared: the caller's reference, s-0's and s-1's. */
  CHECK(femu_ps_stored_refs(published.messages[0]) == 2U && femu_ps_stored_refs(published.messages[1]) == 3U);
  /* Available at the publish time. */
  int64_t at = -1;
  ref = ps4_ref(reg, PS3_S);
  CHECK(femu_ps_sub_next_available_at(ref.state, ref.config, &at) && at == ps4_s(100));
  femu_ps_pull_result_t all = ps4_pull(reg, PS3_S, 10U, ps4_at(100));
  CHECK(ps4_ids_are(&all, "22256180339887499,22252360679774998,22258541019662497"));
  femu_ps_pull_result_t some = ps4_pull(reg, PS4_S1, 10U, ps4_at(100));
  CHECK(ps4_ids_are(&some, "22252360679774998"));
  CHECK(some.received[0].message == all.received[1].message && some.received[0].message == published.messages[1]);
  CHECK(femu_ps_stored_refs(published.messages[1]) == 5U);
  CHECK(some.received[0].delivery_attempt == 1U && all.received[2].delivery_attempt == 1U);
  /* Ack ids come from one stream, in delivery order. */
  CHECK(strcmp(all.received[0].ack_id, "ack-ea6d593d24af26e6") == 0);
  CHECK(strcmp(all.received[1].ack_id, "ack-68d835f6268e3224") == 0);
  CHECK(strcmp(all.received[2].ack_id, "ack-272b2ef9a99ead5f") == 0);
  CHECK(strncmp(some.received[0].ack_id, "ack-", 4U) == 0 && strcmp(some.received[0].ack_id, all.received[0].ack_id) != 0);
  femu_ps_pull_result_free(&all);
  femu_ps_pull_result_free(&some);
  CHECK(femu_ps_stored_refs(published.messages[1]) == 3U);
  femu_ps_published_free(&published);
  CHECK(published.messages == NULL && published.count == 0U);
  femu_ps_published_free(&published);

  /* No such topic. */
  femu_ps_message_t m = ps4_message("x");
  PS3_FAILS(femu_ps_publish(reg, ps2_s("projects/p/topics/nope"), &m, 1U, ps4_s(100), &published, &err),
            FEMU_PS_NOT_FOUND, "topic projects/p/topics/nope not found");
  CHECK(published.count == 0U && femu_ps_debug_message_counter(reg) == 3U);
  /* A publish of nothing succeeds and changes nothing; `out` may be NULL. */
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), NULL, 0U, ps4_s(100), &published, &err));
  CHECK(published.count == 0U && femu_ps_debug_message_counter(reg) == 3U && ps4_entries(reg, PS3_S) == 3U);
  femu_ps_published_free(&published);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(101), NULL, &err));
  CHECK(femu_ps_debug_message_counter(reg) == 4U && ps4_entries(reg, PS3_S) == 4U);
  /* A topic with no subscription: the message gets its id and is gone. */
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/lonely", &err));
  PS3_OK(femu_ps_publish(reg, ps2_s("projects/p/topics/lonely"), &m, 1U, ps4_s(101), &published, &err));
  CHECK(published.count == 1U && femu_ps_stored_refs(published.messages[0]) == 1U && femu_ps_debug_message_counter(reg) == 5U);
  femu_ps_published_free(&published);

  /* The caller's ids: stored as given, and the counter stays. */
  femu_ps_message_t pair[2] = {ps4_message("p"), ps4_message("q")};
  femu_slice_t ids[2] = {ps2_s("scheduler-1"), ps2_s("x")};
  PS3_OK(femu_ps_publish_with_message_ids(reg, ps2_s(PS4_T1), pair, ids, 2U, ps4_s(102), &published, &err));
  CHECK(published.count == 2U && ps2_slice_is(published.messages[0]->message_id, "scheduler-1"));
  CHECK(ps2_slice_is(published.messages[1]->message_id, "x"));
  CHECK(published.messages[0]->message_id.ptr != ids[0].ptr);
  femu_ps_published_free(&published);
  CHECK(femu_ps_debug_message_counter(reg) == 5U && ps4_entries(reg, PS4_S2) == 2U);
  /* Empty and repeated ids are refused before anything else, even before the topic is looked up. */
  femu_slice_t empty_id[2] = {ps2_s("a"), ps2_s("")};
  femu_slice_t twice[2] = {ps2_s("same"), ps2_s("same")};
  static const char *const kTopics[2] = {PS4_T1, "projects/p/topics/nope"};
  for (size_t i = 0U; i < 2U; i++) {
    PS3_FAILS(femu_ps_publish_with_message_ids(reg, ps2_s(kTopics[i]), pair, empty_id, 2U, ps4_s(102), &published, &err),
              FEMU_PS_INVALID_ARGUMENT, "a message identifier must be non-empty and unique within one publication");
    PS3_FAILS(femu_ps_publish_with_message_ids(reg, ps2_s(kTopics[i]), pair, twice, 2U, ps4_s(102), &published, &err),
              FEMU_PS_INVALID_ARGUMENT, "a message identifier must be non-empty and unique within one publication");
  }
  PS3_FAILS(femu_ps_publish_with_message_ids(reg, ps2_s("projects/p/topics/nope"), pair, ids, 2U, ps4_s(102), &published, &err),
            FEMU_PS_NOT_FOUND, "topic projects/p/topics/nope not found");
  /* Ids that differ only in length or case are distinct. */
  femu_slice_t near[2] = {ps2_s("id"), ps2_s("id2")};
  PS3_OK(femu_ps_publish_with_message_ids(reg, ps2_s(PS4_T1), pair, near, 2U, ps4_s(102), NULL, &err));
  femu_slice_t cased[2] = {ps2_s("id"), ps2_s("ID")};
  PS3_OK(femu_ps_publish_with_message_ids(reg, ps2_s(PS4_T1), pair, cased, 2U, ps4_s(102), NULL, &err));
  CHECK(ps4_entries(reg, PS4_S2) == 6U && femu_ps_debug_message_counter(reg) == 5U);

  /* A subscription whose topic was deleted gets nothing more, also after the topic is created again. */
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS4_T1), &err));
  CHECK(!ps4_ref(reg, PS4_S2).attached);
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS4_T1), &m, 1U, ps4_s(103), &published, &err), FEMU_PS_NOT_FOUND,
            "topic " PS4_T1 " not found");
  PS3_OK(ps3_create_topic(reg, PS4_T1, &err));
  PS3_OK(femu_ps_publish(reg, ps2_s(PS4_T1), &m, 1U, ps4_s(103), NULL, &err));
  CHECK(ps4_entries(reg, PS4_S2) == 6U && !ps4_ref(reg, PS4_S2).attached);
  /* Its backlog is still there to pull and acknowledge. */
  femu_ps_pull_result_t backlog = ps4_pull(reg, PS4_S2, 10U, ps4_at(103));
  CHECK(backlog.received_count == 6U);
  femu_ps_pull_result_free(&backlog);
  femu_ps_registry_free(reg);
}

/* state.rs:2097-2279 and tests/prepared_publication.rs. */
static FEMU_TEST_NOINLINE void test_ps_4_prepared_publication(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S1, PS3_T, &err));
  femu_ps_message_t m = ps4_message("x");
  femu_ps_prepared_t *first = NULL;
  femu_ps_prepared_t *second = NULL;
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(100), &first, &err));
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(100), &second, &err));
  CHECK(first != NULL && second != NULL);
  /* Nothing is visible and the counter has not moved; both hold the same next id. */
  CHECK(ps4_entries(reg, PS3_S) == 0U && femu_ps_debug_message_counter(reg) == 0U);
  size_t count = 0U;
  femu_ps_stored_t *const *prepared = femu_ps_prepared_messages(first, &count);
  CHECK(count == 1U && ps2_slice_is(prepared[0]->message_id, "22256180339887499"));
  CHECK(prepared[0]->publish_nanos == ps4_s(100));
  prepared = femu_ps_prepared_messages(second, &count);
  CHECK(count == 1U && ps2_slice_is(prepared[0]->message_id, "22256180339887499"));
  /* The commit publishes at the prepared time, whatever the clock says by then. */
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  PS3_OK(femu_ps_commit_prepared(reg, first, ps4_s(200), &published, &err));
  CHECK(published.count == 1U && published.messages[0]->publish_nanos == ps4_s(100));
  femu_ps_published_free(&published);
  CHECK(ps4_entries(reg, PS3_S) == 1U && ps4_entries(reg, PS4_S1) == 1U && femu_ps_debug_message_counter(reg) == 1U);
  int64_t at = -1;
  femu_ps_sub_ref_t ref = ps4_ref(reg, PS3_S);
  CHECK(femu_ps_sub_next_available_at(ref.state, ref.config, &at) && at == ps4_s(100));
  /* The competing publication is no longer current, and committing the same one twice is not either. */
  PS3_FAILS(femu_ps_commit_prepared(reg, second, ps4_s(100), &published, &err), FEMU_PS_FAILED_PRECONDITION,
            "the prepared Pub/Sub publication is no longer current");
  PS3_FAILS(femu_ps_commit_prepared(reg, first, ps4_s(100), &published, &err), FEMU_PS_FAILED_PRECONDITION,
            "the prepared Pub/Sub publication is no longer current");
  CHECK(published.count == 0U && ps4_entries(reg, PS3_S) == 1U && femu_ps_debug_message_counter(reg) == 1U);
  femu_ps_prepared_free(first);
  femu_ps_prepared_free(second);
  femu_ps_prepared_free(NULL);

  /* A subscription created or deleted in between changes the admission. */
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(101), &first, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S2, PS3_T, &err));
  PS3_FAILS(femu_ps_commit_prepared(reg, first, ps4_s(101), NULL, &err), FEMU_PS_FAILED_PRECONDITION,
            "the Pub/Sub publication admission changed before commit");
  CHECK(ps4_entries(reg, PS3_S) == 1U && ps4_entries(reg, PS4_S2) == 0U && femu_ps_debug_message_counter(reg) == 1U);
  /* Back to the same set of names: the commit goes through (the reference compares the names). */
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS4_S2), &err));
  PS3_OK(femu_ps_commit_prepared(reg, first, ps4_s(101), NULL, &err));
  CHECK(ps4_entries(reg, PS3_S) == 2U && femu_ps_debug_message_counter(reg) == 2U);
  femu_ps_prepared_free(first);
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(102), &first, &err));
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS4_S1), &err));
  PS3_FAILS(femu_ps_commit_prepared(reg, first, ps4_s(102), NULL, &err), FEMU_PS_FAILED_PRECONDITION,
            "the Pub/Sub publication admission changed before commit");
  CHECK(ps4_entries(reg, PS3_S) == 2U);
  femu_ps_prepared_free(first);
  /* A subscription on another topic does not. */
  PS3_OK(ps3_create_topic(reg, PS4_T1, &err));
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(102), &first, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S3, PS4_T1, &err));
  PS3_OK(femu_ps_commit_prepared(reg, first, ps4_s(102), NULL, &err));
  CHECK(ps4_entries(reg, PS3_S) == 3U && ps4_entries(reg, PS4_S3) == 0U && femu_ps_debug_message_counter(reg) == 3U);
  femu_ps_prepared_free(first);

  /* A snapshot of the topic taken in between changes the admission too. */
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(103), &first, &err));
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/snap-0", PS3_S, ps4_s(103), &err));
  PS3_FAILS(femu_ps_commit_prepared(reg, first, ps4_s(103), NULL, &err), FEMU_PS_FAILED_PRECONDITION,
            "the Pub/Sub publication admission changed before commit");
  femu_ps_prepared_free(first);
  PS3_OK(femu_ps_registry_delete_snapshot(reg, ps2_s("projects/p/snapshots/snap-0"), ps4_s(103), &err));

  /* The topic deleted: not found. Deleted and created again: another incarnation. */
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS4_T1), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(104), &first, &err));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS4_T1), &err));
  PS3_FAILS(femu_ps_commit_prepared(reg, first, ps4_s(104), NULL, &err), FEMU_PS_NOT_FOUND,
            "topic " PS4_T1 " not found");
  PS3_OK(ps3_create_topic(reg, PS4_T1, &err));
  PS3_FAILS(femu_ps_commit_prepared(reg, first, ps4_s(104), NULL, &err), FEMU_PS_FAILED_PRECONDITION,
            "the prepared Pub/Sub publication is no longer current");
  femu_ps_prepared_free(first);
  CHECK(ps4_entries(reg, PS4_S3) == 0U && femu_ps_debug_message_counter(reg) == 3U);
  /* The id the refused publication held is the next publication's. */
  char id[FEMU_PS_MESSAGE_ID_LEN + 1U];
  ps4_publish1(reg, PS3_T, "y", 104, id);
  char fourth[FEMU_PS_MESSAGE_ID_LEN + 1U];
  femu_ps_message_id(4U, fourth);
  CHECK(strcmp(id, fourth) == 0);

  /* A subscription that filled up in between: the commit is refused whole. */
  PS3_OK(ps3_create_sub(reg, PS4_S1, PS3_T, &err));
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(105), &first, &err));
  femu_ps_sub_debug_set_retained_bytes(ps4_ref(reg, PS4_S1).state, FEMU_PS_MAX_RETAINED_BYTES_PER_SUB);
  PS3_FAILS(femu_ps_commit_prepared(reg, first, ps4_s(105), NULL, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription " PS4_S1 " cannot retain the complete publish batch");
  CHECK(ps4_entries(reg, PS3_S) == 4U && ps4_entries(reg, PS4_S1) == 0U && femu_ps_debug_message_counter(reg) == 4U);
  /* And so is the preparation of the next one. */
  second = NULL;
  PS3_FAILS(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(105), &second, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "subscription " PS4_S1 " cannot retain the complete publish batch");
  CHECK(second == NULL);
  femu_ps_sub_debug_set_retained_bytes(ps4_ref(reg, PS4_S1).state, 0U);
  PS3_OK(femu_ps_commit_prepared(reg, first, ps4_s(105), NULL, &err));
  CHECK(ps4_entries(reg, PS3_S) == 5U && ps4_entries(reg, PS4_S1) == 1U);
  femu_ps_prepared_free(first);

  /* A publication with the caller's ids does not move the counter, but an ordinary publication in between still
     makes it stale. */
  femu_slice_t chosen = ps2_s("chosen");
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, &chosen, FEMU_PS_USER_PUBLISH, ps4_s(106), &first, &err));
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, &chosen, FEMU_PS_USER_PUBLISH, ps4_s(106), &second, &err));
  PS3_OK(femu_ps_commit_prepared(reg, first, ps4_s(106), NULL, &err));
  CHECK(femu_ps_debug_message_counter(reg) == 5U);
  /* The first did not move the counter, so the second is still current. */
  PS3_OK(femu_ps_commit_prepared(reg, second, ps4_s(106), NULL, &err));
  CHECK(ps4_entries(reg, PS3_S) == 7U);
  femu_ps_prepared_free(first);
  femu_ps_prepared_free(second);
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, &chosen, FEMU_PS_USER_PUBLISH, ps4_s(106), &first, &err));
  ps4_publish1(reg, PS3_T, "z", 106, NULL);
  PS3_FAILS(femu_ps_commit_prepared(reg, first, ps4_s(106), NULL, &err), FEMU_PS_FAILED_PRECONDITION,
            "the prepared Pub/Sub publication is no longer current");
  femu_ps_prepared_free(first);

  /* An empty publication commits to nothing. */
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), NULL, 0U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(107), &first, &err));
  prepared = femu_ps_prepared_messages(first, &count);
  CHECK(count == 0U);
  PS3_OK(femu_ps_commit_prepared(reg, first, ps4_s(107), &published, &err));
  CHECK(published.count == 0U && ps4_entries(reg, PS3_S) == 8U);
  femu_ps_published_free(&published);
  femu_ps_prepared_free(first);
  /* A prepared publication outlives the registry it was prepared against. */
  PS3_OK(femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(108), &first, &err));
  femu_ps_registry_free(reg);
  prepared = femu_ps_prepared_messages(first, &count);
  CHECK(count == 1U && ps2_slice_is(prepared[0]->message.data, "x"));
  femu_ps_prepared_free(first);
}

static FEMU_TEST_NOINLINE void test_ps_4_publish_limits(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S1, PS3_T, &err));
  enum { kOver = FEMU_PS_MAX_MESSAGES_PER_PUBLISH + 1U };
  femu_ps_message_t *many = calloc(kOver, sizeof(*many));
  CHECK(many != NULL);
  for (size_t i = 0U; i < kOver; i++) many[i] = ps4_message("m");
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  /* 1000 messages in one request, and not 1001. */
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), many, kOver, ps4_s(100), &published, &err), FEMU_PS_INVALID_ARGUMENT,
            "a publish request carries at most 1000 messages");
  CHECK(published.count == 0U && ps4_entries(reg, PS3_S) == 0U && femu_ps_debug_message_counter(reg) == 0U);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), many, kOver - 1U, ps4_s(100), &published, &err));
  CHECK(published.count == 1000U && ps2_slice_is(published.messages[999]->message_id, "22250339887499000"));
  femu_ps_published_free(&published);
  CHECK(ps4_entries(reg, PS3_S) == 1000U && ps4_entries(reg, PS4_S1) == 1000U);
  CHECK(femu_ps_debug_message_counter(reg) == 1000U);
  /* The order of the refusals: the topic, the count, the messages, the id space. */
  PS3_FAILS(femu_ps_publish(reg, ps2_s("projects/p/topics/nope"), many, kOver, ps4_s(100), &published, &err),
            FEMU_PS_NOT_FOUND, "topic projects/p/topics/nope not found");
  many[0] = ps4_message("");
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), many, kOver, ps4_s(100), &published, &err), FEMU_PS_INVALID_ARGUMENT,
            "a publish request carries at most 1000 messages");
  femu_ps_debug_set_message_counter(reg, FEMU_PS_MESSAGE_ID_SPAN);
  PS3_FAILS_LIKE(femu_ps_publish(reg, ps2_s(PS3_T), many, 2U, ps4_s(100), &published, &err), FEMU_PS_INVALID_ARGUMENT,
                 "One or more messages in the publish request is empty.");
  many[0] = ps4_message("m");
  /* One bad message refuses the whole request, wherever it is. */
  femu_ps_debug_set_message_counter(reg, 1000U);
  many[999] = ps4_message("");
  PS3_FAILS_LIKE(femu_ps_publish(reg, ps2_s(PS3_T), many, 1000U, ps4_s(100), &published, &err),
                 FEMU_PS_INVALID_ARGUMENT, "One or more messages in the publish request is empty.");
  many[999] = ps4_message("m");
  CHECK(ps4_entries(reg, PS3_S) == 1000U && femu_ps_debug_message_counter(reg) == 1000U);

  /* The broker's half of the id space: the counter 5 * 10^12 is the last id. */
  femu_ps_debug_set_message_counter(reg, FEMU_PS_MESSAGE_ID_SPAN - 1U);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), many, 1U, ps4_s(100), &published, &err));
  CHECK(ps2_slice_is(published.messages[0]->message_id, "22255000000000000"));
  femu_ps_published_free(&published);
  CHECK(femu_ps_debug_message_counter(reg) == FEMU_PS_MESSAGE_ID_SPAN);
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), many, 1U, ps4_s(100), &published, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "Pub/Sub message identifier space exhausted");
  CHECK(femu_ps_debug_message_counter(reg) == FEMU_PS_MESSAGE_ID_SPAN && ps4_entries(reg, PS3_S) == 1001U);
  /* A batch that would cross the end is refused whole. */
  femu_ps_debug_set_message_counter(reg, FEMU_PS_MESSAGE_ID_SPAN - 2U);
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), many, 3U, ps4_s(100), &published, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "Pub/Sub message identifier space exhausted");
  CHECK(femu_ps_debug_message_counter(reg) == FEMU_PS_MESSAGE_ID_SPAN - 2U && ps4_entries(reg, PS3_S) == 1001U);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), many, 2U, ps4_s(100), NULL, &err));
  CHECK(femu_ps_debug_message_counter(reg) == FEMU_PS_MESSAGE_ID_SPAN && ps4_entries(reg, PS3_S) == 1003U);
  /* A counter at the end of its type does not wrap. */
  femu_ps_debug_set_message_counter(reg, UINT64_MAX);
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), many, 1U, ps4_s(100), &published, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "Pub/Sub message identifier space exhausted");
  CHECK(femu_ps_debug_message_counter(reg) == UINT64_MAX);
  /* A publish of nothing and one with the caller's ids do not need the space. */
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), many, 0U, ps4_s(100), NULL, &err));
  femu_slice_t chosen = ps2_s("own");
  PS3_OK(femu_ps_publish_with_message_ids(reg, ps2_s(PS3_T), many, &chosen, 1U, ps4_s(100), NULL, &err));
  CHECK(femu_ps_debug_message_counter(reg) == UINT64_MAX && ps4_entries(reg, PS3_S) == 1004U);
  /* `clear` starts the ids again. */
  femu_ps_registry_clear(reg);
  CHECK(femu_ps_debug_message_counter(reg) == 0U);
  free(many);

  /* A full subscription refuses the publication for every subscription of the topic. */
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S1, PS3_T, &err));
  femu_ps_subscription_config_t filtered = ps3_config(PS4_S2, PS3_T);
  filtered.filter = ps2_s("attributes:keep");
  PS3_OK(femu_ps_registry_create_subscription(reg, &filtered, &err));
  femu_ps_sub_ref_t full = ps4_ref(reg, PS4_S1);
  femu_ps_message_t one = ps4_message("x");
  femu_ps_stored_t *byte = femu_ps_stored_new(&one, ps2_s("b"), ps4_s(100));
  CHECK(byte != NULL);
  for (size_t i = 0U; i < FEMU_PS_MAX_RETAINED_PER_SUB - 1U; i++) {
    PS3_OK(femu_ps_sub_enqueue(full.state, full.config, byte, ps4_at(100), &err));
  }
  femu_ps_stored_release(byte);
  femu_ps_message_t two[2] = {ps4_message("1"), ps4_message("2")};
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), two, 2U, ps4_s(100), &published, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription " PS4_S1 " cannot retain the complete publish batch");
  CHECK(ps4_entries(reg, PS3_S) == 0U && ps4_entries(reg, PS4_S1) == FEMU_PS_MAX_RETAINED_PER_SUB - 1U);
  CHECK(femu_ps_debug_message_counter(reg) == 0U && published.count == 0U);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), two, 1U, ps4_s(100), NULL, &err));
  CHECK(ps4_entries(reg, PS3_S) == 1U && ps4_entries(reg, PS4_S1) == FEMU_PS_MAX_RETAINED_PER_SUB);
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), two, 1U, ps4_s(100), &published, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription " PS4_S1 " cannot retain the complete publish batch");
  CHECK(ps4_entries(reg, PS3_S) == 1U && femu_ps_debug_message_counter(reg) == 1U);
  /* The filter decides what counts: the full subscription is s-1, and s-2 admits nothing here, but a full s-2 would
     only refuse what it admits. */
  femu_ps_sub_ref_t picky = ps4_ref(reg, PS4_S2);
  femu_ps_sub_debug_set_retained_bytes(picky.state, FEMU_PS_MAX_RETAINED_BYTES_PER_SUB);
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS4_S1, ps4_at(100), ack);
  CHECK(ps4_ack(reg, PS4_S1, ack) == 1U);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), two, 1U, ps4_s(100), NULL, &err));
  CHECK(ps4_entries(reg, PS3_S) == 2U && ps4_entries(reg, PS4_S1) == FEMU_PS_MAX_RETAINED_PER_SUB);
  femu_ps_attr_t keep = {ps2_s("keep"), ps2_s("1")};
  two[0].attrs = &keep;
  two[0].attr_count = 1U;
  ps4_pull1(reg, PS4_S1, ps4_at(100), ack);
  CHECK(ps4_ack(reg, PS4_S1, ack) == 1U);
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), two, 1U, ps4_s(100), &published, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "subscription " PS4_S2 " cannot retain the complete publish batch");
  CHECK(ps4_entries(reg, PS3_S) == 2U && ps4_entries(reg, PS4_S2) == 0U);
  /* A function-owned subscription is not asked. */
  PS3_OK(femu_ps_registry_mark_function_subscription(reg, ps2_s(PS4_S2), &err));
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), two, 1U, ps4_s(100), NULL, &err));
  CHECK(ps4_entries(reg, PS3_S) == 3U && ps4_entries(reg, PS4_S2) == 0U);
  femu_ps_registry_free(reg);
}

/* state.rs:2478-2705. */
static FEMU_TEST_NOINLINE void test_ps_4_registry_delivery(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  const femu_slice_t nope = ps2_s("projects/p/subscriptions/nope");
  const char *const kMissing = "subscription projects/p/subscriptions/nope not found";
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = 10U;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  femu_slice_t some_id = ps2_s("ack-0000000000000000");
  uint32_t some_seconds = 10U;
  size_t acked = 7U;
  size_t kept = 1U;
  bool completed = true;
  femu_ps_snapshot_source_t source;
  PS3_FAILS(femu_ps_pull(reg, nope, &request, ps4_at(100), &result, &err), FEMU_PS_NOT_FOUND, kMissing);
  CHECK(result.received_count == 0U);
  PS3_FAILS(femu_ps_acknowledge(reg, nope, &some_id, 1U, &acked, &err), FEMU_PS_NOT_FOUND, kMissing);
  PS3_FAILS(femu_ps_acknowledge(reg, nope, NULL, 0U, NULL, &err), FEMU_PS_NOT_FOUND, kMissing);
  PS3_FAILS(femu_ps_modify_ack_deadline(reg, nope, &some_id, 1U, 10U, ps4_at(100), &err), FEMU_PS_NOT_FOUND, kMissing);
  PS3_FAILS(femu_ps_modify_ack_deadline(reg, nope, NULL, 0U, 10U, ps4_at(100), &err), FEMU_PS_NOT_FOUND, kMissing);
  PS3_FAILS(femu_ps_modify_ack_deadlines(reg, nope, &some_id, &some_seconds, 1U, ps4_at(100), &err), FEMU_PS_NOT_FOUND,
            kMissing);
  /* A frame with no change returns before the subscription is looked up (state.rs:2640). */
  PS3_OK(femu_ps_modify_ack_deadlines(reg, nope, NULL, NULL, 0U, ps4_at(100), &err));
  PS3_FAILS(femu_ps_retain_outstanding_ack_ids(reg, nope, &some_id, &kept, ps4_at(100), &err), FEMU_PS_NOT_FOUND,
            kMissing);
  PS3_FAILS(femu_ps_expire_lapsed(reg, nope, ps4_at(100), &err), FEMU_PS_NOT_FOUND, kMissing);
  PS3_FAILS(femu_ps_convert_to_lease_clock(reg, nope, ps4_at(100), &err), FEMU_PS_NOT_FOUND, kMissing);
  PS3_FAILS(femu_ps_complete_dead_letter(reg, nope, ps2_s("1"), &completed, &err), FEMU_PS_NOT_FOUND, kMissing);
  PS3_FAILS(femu_ps_snapshot_source(reg, nope, &source, &err), FEMU_PS_NOT_FOUND, kMissing);

  /* Pull, and a pull after the deadline redelivers under a new ack id. */
  char id1[FEMU_PS_MESSAGE_ID_LEN + 1U];
  ps4_publish1(reg, PS3_T, "a", 100, id1);
  PS3_OK(femu_ps_snapshot_source(reg, ps2_s(PS3_S), &source, &err));
  CHECK(source.has_oldest_unacked && source.oldest_unacked_publish_nanos == ps4_s(100));
  result = ps4_pull(reg, PS3_S, 10U, ps4_at(100));
  CHECK(ps4_ids_are(&result, id1) && result.received[0].delivery_attempt == 1U);
  CHECK(strcmp(result.received[0].ack_id, "ack-ea6d593d24af26e6") == 0);
  femu_ps_pull_result_free(&result);
  result = ps4_pull(reg, PS3_S, 10U, femu_ps_times_logical(ps4_s(110) - 1));
  CHECK(result.received_count == 0U);
  femu_ps_pull_result_free(&result);
  result = ps4_pull(reg, PS3_S, 10U, ps4_at(110));
  CHECK(ps4_ids_are(&result, id1) && result.received[0].delivery_attempt == 2U);
  CHECK(strcmp(result.received[0].ack_id, "ack-68d835f6268e3224") == 0);
  femu_ps_pull_result_free(&result);
  CHECK(ps4_ack(reg, PS3_S, "ack-ea6d593d24af26e6") == 0U);
  /* The core acknowledges whatever is outstanding; the adapter expires first (`femu_ps_expire_lapsed`). */
  PS3_OK(femu_ps_expire_lapsed(reg, ps2_s(PS3_S), ps4_at(119), &err));
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS3_S).state) == 1U);
  PS3_OK(femu_ps_expire_lapsed(reg, ps2_s(PS3_S), ps4_at(120), &err));
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS3_S).state) == 0U);
  CHECK(ps4_ack(reg, PS3_S, "ack-68d835f6268e3224") == 0U);
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS3_S, ps4_at(120), ack);
  femu_slice_t list[3] = {ps2_s(ack), ps2_s("ack-ea6d593d24af26e6"), ps2_s(ack)};
  PS3_OK(femu_ps_acknowledge(reg, ps2_s(PS3_S), list, 3U, &acked, &err));
  CHECK(acked == 1U);
  PS3_OK(femu_ps_acknowledge(reg, ps2_s(PS3_S), list, 3U, NULL, &err));
  PS3_OK(femu_ps_acknowledge(reg, ps2_s(PS3_S), NULL, 0U, &acked, &err));
  CHECK(acked == 0U);
  PS3_OK(femu_ps_snapshot_source(reg, ps2_s(PS3_S), &source, &err));
  CHECK(!source.has_oldest_unacked);

  /* One deadline for a list of ack ids; unknown ids in it are skipped. */
  ps4_publish1(reg, PS3_T, "b", 200, NULL);
  ps4_publish1(reg, PS3_T, "c", 200, NULL);
  result = ps4_pull(reg, PS3_S, 10U, ps4_at(200));
  CHECK(result.received_count == 2U);
  char ack_b[FEMU_PS_ACK_ID_LEN + 1U];
  char ack_c[FEMU_PS_ACK_ID_LEN + 1U];
  memcpy(ack_b, result.received[0].ack_id, sizeof(ack_b));
  memcpy(ack_c, result.received[1].ack_id, sizeof(ack_c));
  femu_ps_pull_result_free(&result);
  int64_t next = -1;
  CHECK(femu_ps_next_deadline(reg, ps4_at(200), &next) && next == ps4_s(210));
  femu_slice_t both[3] = {ps2_s(ack_b), ps2_s("bogus"), ps2_s(ack_c)};
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS3_S), both, 3U, 60U, ps4_at(200), &err));
  CHECK(femu_ps_next_deadline(reg, ps4_at(200), &next) && next == ps4_s(260));
  /* A frame of changes applies in order: the later change of a repeated id wins, and nothing follows a nack. */
  femu_slice_t frame[4] = {ps2_s(ack_b), ps2_s(ack_c), ps2_s(ack_b), ps2_s(ack_c)};
  uint32_t seconds[4] = {20U, 0U, 40U, 90U};
  PS3_OK(femu_ps_modify_ack_deadlines(reg, ps2_s(PS3_S), frame, seconds, 4U, ps4_at(200), &err));
  femu_ps_sub_ref_t ref = ps4_ref(reg, PS3_S);
  CHECK(femu_ps_sub_outstanding_count(ref.state) == 1U && femu_ps_sub_is_outstanding(ref.state, ps2_s(ack_b)));
  CHECK(femu_ps_next_deadline(reg, ps4_at(200), &next) && next == ps4_s(240));
  /* The ids still outstanding, in the caller's order, after lapsed leases were expired. */
  femu_slice_t candidates[4] = {ps2_s(ack_c), ps2_s(ack_b), ps2_s("bogus"), ps2_s(ack_b)};
  kept = 4U;
  PS3_OK(femu_ps_retain_outstanding_ack_ids(reg, ps2_s(PS3_S), candidates, &kept, ps4_at(239), &err));
  CHECK(kept == 2U && ps2_slice_is(candidates[0], ack_b) && ps2_slice_is(candidates[1], ack_b));
  PS3_OK(femu_ps_retain_outstanding_ack_ids(reg, ps2_s(PS3_S), candidates, &kept, ps4_at(240), &err));
  CHECK(kept == 0U && femu_ps_sub_outstanding_count(ref.state) == 0U);
  kept = 0U;
  PS3_OK(femu_ps_retain_outstanding_ack_ids(reg, ps2_s(PS3_S), NULL, &kept, ps4_at(240), &err));
  CHECK(kept == 0U);

  /* The request's options reach the subscription. */
  request.max = 0U;
  PS3_OK(femu_ps_pull(reg, ps2_s(PS3_S), &request, ps4_at(240), &result, &err));
  CHECK(result.received_count == 0U);
  femu_ps_pull_result_free(&result);
  size_t asked = 0U;
  request.max = 10U;
  request.admit = ps4_admit_never;
  request.admit_ctx = &asked;
  uint64_t rng = femu_ps_registry_broker(reg)->ack_rng;
  PS3_OK(femu_ps_pull(reg, ps2_s(PS3_S), &request, ps4_at(240), &result, &err));
  CHECK(result.received_count == 0U && asked == 1U && femu_ps_registry_broker(reg)->ack_rng == rng);
  femu_ps_pull_result_free(&result);
  request.admit = NULL;
  request.has_ack_deadline = true;
  request.ack_deadline_nanos = ps4_s(45);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS3_S), &request, ps4_at(240), &result, &err));
  CHECK(result.received_count == 2U);
  femu_ps_pull_result_free(&result);
  CHECK(femu_ps_next_deadline(reg, ps4_at(240), &next) && next == ps4_s(285));
  request.has_ack_deadline = false;
  /* `expire_all` reaches every subscription. */
  PS3_OK(ps3_create_sub(reg, PS4_S1, PS3_T, &err));
  ps4_publish1(reg, PS3_T, "d", 250, NULL);
  ps4_pull1(reg, PS4_S1, ps4_at(250), ack);
  femu_ps_expire_all(reg, ps4_at(259));
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS4_S1).state) == 1U);
  femu_ps_expire_all(reg, ps4_at(285));
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS4_S1).state) == 0U);
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS3_S).state) == 0U);
  CHECK(!femu_ps_next_deadline(reg, ps4_at(285), &next));
  /* The subscription's own ack deadline, changed through the registry, is the next lease's length. */
  PS3_OK(femu_ps_registry_update_ack_deadline(reg, ps2_s(PS4_S1), 25U, &err));
  ps4_pull1(reg, PS4_S1, ps4_at(300), ack);
  CHECK(femu_ps_next_deadline(reg, ps4_at(300), &next) && next == ps4_s(325));
  CHECK(ps4_ack(reg, PS4_S1, ack) == 1U);
  /* `separate_unkeyed` reaches an ordered subscription. */
  femu_ps_subscription_config_t ordered = ps3_config(PS4_S2, PS3_T);
  ordered.enable_message_ordering = true;
  PS3_OK(femu_ps_registry_create_subscription(reg, &ordered, &err));
  femu_ps_message_t mixed[2] = {ps4_message("k"), ps4_message("u")};
  mixed[0].ordering_key = ps2_s("key");
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), mixed, 2U, ps4_s(300), NULL, &err));
  request.separate_unkeyed = true;
  PS3_OK(femu_ps_pull(reg, ps2_s(PS4_S2), &request, ps4_at(300), &result, &err));
  CHECK(result.received_count == 1U && ps2_slice_is(result.received[0].message->message.data, "u"));
  femu_ps_pull_result_free(&result);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS4_S2), &request, ps4_at(300), &result, &err));
  CHECK(result.received_count == 1U && ps2_slice_is(result.received[0].message->message.data, "k"));
  CHECK(ps2_slice_is(result.received[0].message->message.ordering_key, "key"));
  femu_ps_pull_result_free(&result);
  request.separate_unkeyed = false;

  /* The push minimum: negative reads as zero; every subscription adopts it, and new ones inherit it. */
  CHECK(femu_ps_push_minimum_redelivery_interval(reg) == 0);
  femu_ps_set_push_minimum_redelivery_interval(reg, -5);
  CHECK(femu_ps_push_minimum_redelivery_interval(reg) == 0);
  CHECK(femu_ps_sub_push_minimum(ps4_ref(reg, PS3_S).state) == 0);
  femu_ps_set_push_minimum_redelivery_interval(reg, ps4_s(3));
  CHECK(femu_ps_push_minimum_redelivery_interval(reg) == ps4_s(3));
  CHECK(femu_ps_sub_push_minimum(ps4_ref(reg, PS3_S).state) == ps4_s(3));
  CHECK(femu_ps_sub_push_minimum(ps4_ref(reg, PS4_S2).state) == ps4_s(3));
  femu_ps_subscription_config_t push = ps3_config(PS4_S3, PS3_T);
  push.push_endpoint = ps2_s("http://localhost:9/push");
  PS3_OK(femu_ps_registry_create_subscription(reg, &push, &err));
  CHECK(femu_ps_sub_push_minimum(ps4_ref(reg, PS4_S3).state) == ps4_s(3));
  ps4_publish1(reg, PS3_T, "e", 400, NULL);
  ps4_pull1(reg, PS4_S3, ps4_at(400), ack);
  femu_slice_t nack = ps2_s(ack);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS4_S3), &nack, 1U, 0U, ps4_at(400), &err));
  result = ps4_pull(reg, PS4_S3, 10U, ps4_at(402));
  CHECK(result.received_count == 0U);
  femu_ps_pull_result_free(&result);
  CHECK(femu_ps_next_deadline(reg, ps4_at(402), &next) && next == ps4_s(403));
  result = ps4_pull(reg, PS4_S3, 10U, ps4_at(403));
  CHECK(result.received_count == 1U && result.received[0].delivery_attempt == 2U);
  femu_ps_pull_result_free(&result);
  /* `clear` keeps the setting (state.rs:693 resets the generators only). */
  femu_ps_registry_clear(reg);
  CHECK(femu_ps_push_minimum_redelivery_interval(reg) == ps4_s(3));
  femu_ps_set_push_minimum_redelivery_interval(reg, 0);

  /* The lease clock through the registry: a pull subscription turned into a push subscription. */
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  ps4_publish1(reg, PS3_T, "f", 100, NULL);
  ps4_pull1(reg, PS3_S, ps4_at2(100, 160), ack);
  CHECK(femu_ps_next_deadline(reg, ps4_at2(100, 160), &next) && next == ps4_s(170));
  PS3_OK(femu_ps_registry_update_push_config(reg, ps2_s(PS3_S), ps2_s("http://localhost:9/push"), NULL, 0U, &err));
  PS3_OK(femu_ps_convert_to_lease_clock(reg, ps2_s(PS3_S), ps4_at2(100, 160), &err));
  /* Now due at logical 110, which the timer reads as delivery 170 while the offset is 60 and as 110 once the
     offset is gone. */
  CHECK(femu_ps_next_deadline(reg, ps4_at2(100, 160), &next) && next == ps4_s(170));
  CHECK(femu_ps_next_deadline(reg, ps4_at2(105, 105), &next) && next == ps4_s(110));
  femu_ps_expire_all(reg, ps4_at2(109, 500));
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS3_S).state) == 1U);
  femu_ps_expire_all(reg, ps4_at2(110, 110));
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS3_S).state) == 0U);

  /* Dead letters: handed back by the pull that takes them out of delivery, completed by message id. */
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/dead", &err));
  femu_ps_subscription_config_t dl = ps3_config(PS4_S1, PS3_T);
  dl.has_dead_letter_policy = true;
  dl.dead_letter_topic = ps2_s("projects/p/topics/dead");
  dl.max_delivery_attempts = 5U;
  PS3_OK(femu_ps_registry_create_subscription(reg, &dl, &err));
  char dead_id[FEMU_PS_MESSAGE_ID_LEN + 1U];
  ps4_publish1(reg, PS3_T, "g", 500, dead_id);
  for (unsigned attempt = 0U; attempt < 5U; attempt++) {
    ps4_pull1(reg, PS4_S1, ps4_at(500), ack);
    nack = ps2_s(ack);
    PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS4_S1), &nack, 1U, 0U, ps4_at(500), &err));
  }
  result = ps4_pull(reg, PS4_S1, 10U, ps4_at(500));
  CHECK(result.received_count == 0U && result.dead_letter_count == 1U);
  CHECK(ps2_slice_is(result.dead_lettered[0]->message_id, dead_id));
  femu_ps_pull_result_free(&result);
  PS3_OK(femu_ps_complete_dead_letter(reg, ps2_s(PS4_S1), ps2_s("other"), &completed, &err));
  CHECK(!completed);
  PS3_OK(femu_ps_complete_dead_letter(reg, ps2_s(PS4_S1), ps2_s(dead_id), &completed, &err));
  CHECK(completed);
  PS3_OK(femu_ps_complete_dead_letter(reg, ps2_s(PS4_S1), ps2_s(dead_id), &completed, &err));
  CHECK(!completed);
  femu_ps_registry_free(reg);
}

/* --- Ack ids as capabilities --- */

/* Runs every way of presenting `ack_id` to `sub` and checks that none of them changes its leases. */
static void ps4_refused_everywhere(femu_ps_registry_t *reg, const char *sub, femu_slice_t ack_id) {
  femu_ps_sub_ref_t ref = ps4_ref(reg, sub);
  femu_ps_buf_t before;
  femu_ps_buf_t after;
  femu_ps_buf_init(&before);
  femu_ps_buf_init(&after);
  femu_ps_sub_debug_fingerprint(ref.state, &before);
  size_t acked = 9U;
  uint32_t nack = 0U;
  uint32_t extend = 600U;
  size_t kept = 1U;
  femu_slice_t candidate = ack_id;
  CHECK(!femu_ps_sub_is_outstanding(ref.state, ack_id));
  PS3_OK(femu_ps_acknowledge(reg, ps2_s(sub), &ack_id, 1U, &acked, &err));
  CHECK(acked == 0U);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(sub), &ack_id, 1U, 0U, ps4_at(100), &err));
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(sub), &ack_id, 1U, 600U, ps4_at(100), &err));
  PS3_OK(femu_ps_modify_ack_deadlines(reg, ps2_s(sub), &ack_id, &nack, 1U, ps4_at(100), &err));
  PS3_OK(femu_ps_modify_ack_deadlines(reg, ps2_s(sub), &ack_id, &extend, 1U, ps4_at(100), &err));
  PS3_OK(femu_ps_retain_outstanding_ack_ids(reg, ps2_s(sub), &candidate, &kept, ps4_at(100), &err));
  CHECK(kept == 0U);
  femu_ps_sub_debug_fingerprint(ref.state, &after);
  CHECK(before.len == after.len && before.len > 0U && memcmp(before.ptr, after.ptr, after.len) == 0);
  femu_ps_buf_free(&before);
  femu_ps_buf_free(&after);
}

static FEMU_TEST_NOINLINE void test_ps_4_ack_id_isolation(void) {
  /* The comparison kernel. */
  static const uint8_t kA[5] = {'a', 'b', 'c', 'd', 'e'};
  uint8_t other[5];
  CHECK(femu_ps_ct_equal(kA, kA, 5U) && femu_ps_ct_equal(kA, kA, 0U));
  memcpy(other, kA, 5U);
  CHECK(femu_ps_ct_equal(kA, other, 5U));
  for (size_t i = 0U; i < 5U; i++) {
    for (unsigned bit = 0U; bit < 8U; bit++) {
      memcpy(other, kA, 5U);
      other[i] ^= (uint8_t)(1U << bit);
      CHECK(!femu_ps_ct_equal(kA, other, 5U) && !femu_ps_ct_equal(other, kA, 5U));
      /* The difference is outside the compared prefix. */
      CHECK(femu_ps_ct_equal(kA, other, i));
    }
  }
  /* Differences that cancel in a sum or a product still count. */
  static const uint8_t kX[2] = {0x01, 0xff};
  static const uint8_t kY[2] = {0xff, 0x01};
  static const uint8_t kZ[2] = {0x00, 0x00};
  CHECK(!femu_ps_ct_equal(kX, kY, 2U) && !femu_ps_ct_equal(kX, kZ, 2U) && !femu_ps_ct_equal(kZ, kY, 2U));
  /* The index size: a power of two, at least 8, at least twice the leases. */
  CHECK(femu_ps_index_capacity(0U) == 8U && femu_ps_index_capacity(4U) == 8U && femu_ps_index_capacity(5U) == 16U);
  CHECK(femu_ps_index_capacity(8U) == 16U && femu_ps_index_capacity(9U) == 32U);
  CHECK(femu_ps_index_capacity(65536U) == 131072U && femu_ps_index_capacity(65537U) == 262144U);
  CHECK(femu_ps_index_capacity(100000U) == 262144U);

  /* Two projects, and two subscriptions of one topic. */
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_set_seed(reg, 7U);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S1, PS3_T, &err));
  PS3_OK(ps3_create_topic(reg, "projects/q/topics/t-0", &err));
  PS3_OK(ps3_create_sub(reg, "projects/q/subscriptions/s-0", "projects/q/topics/t-0", &err));
  ps4_publish1(reg, PS3_T, "mine", 100, NULL);
  ps4_publish1(reg, "projects/q/topics/t-0", "theirs", 100, NULL);
  char mine[FEMU_PS_ACK_ID_LEN + 1U];
  char sibling[FEMU_PS_ACK_ID_LEN + 1U];
  char theirs[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS3_S, ps4_at(100), mine);
  ps4_pull1(reg, PS4_S1, ps4_at(100), sibling);
  ps4_pull1(reg, "projects/q/subscriptions/s-0", ps4_at(100), theirs);
  CHECK(strcmp(mine, sibling) != 0 && strcmp(mine, theirs) != 0 && strcmp(sibling, theirs) != 0);
  /* Another project's ack id, and the ack id of the same message on a sibling subscription. */
  ps4_refused_everywhere(reg, PS3_S, ps2_s(theirs));
  ps4_refused_everywhere(reg, PS3_S, ps2_s(sibling));
  ps4_refused_everywhere(reg, PS4_S1, ps2_s(mine));
  ps4_refused_everywhere(reg, "projects/q/subscriptions/s-0", ps2_s(mine));
  /* Forged ids. */
  static const char *const kForged[] = {
      "",        "a",        "ack-",        "ack-0000000000000000", "ack-ffffffffffffffff", "ack-ea6d593d24af26e6",
      "ack-1",   "ACK-0000000000000000", "projects/p/subscriptions/s-0", "../s-1", "%00", "ack-%s%s%s%n",
  };
  for (size_t i = 0U; i < sizeof(kForged) / sizeof(kForged[0]); i++) {
    ps4_refused_everywhere(reg, PS3_S, ps2_s(kForged[i]));
  }
  /* Every single-character change of the real id, a case change of its hex digits, and it cut short or extended. */
  for (size_t i = 0U; i < FEMU_PS_ACK_ID_LEN; i++) {
    char altered[FEMU_PS_ACK_ID_LEN + 1U];
    memcpy(altered, mine, sizeof(altered));
    altered[i] = altered[i] == '0' ? '1' : '0';
    ps4_refused_everywhere(reg, PS3_S, ps2_s(altered));
    memcpy(altered, mine, sizeof(altered));
    altered[i] = (char)(altered[i] ^ 0x80);
    ps4_refused_everywhere(reg, PS3_S, femu_slice_from_bytes((const uint8_t *)altered, FEMU_PS_ACK_ID_LEN));
    if (mine[i] >= 'a' && mine[i] <= 'f') {
      memcpy(altered, mine, sizeof(altered));
      altered[i] = (char)(altered[i] - 'a' + 'A');
      ps4_refused_everywhere(reg, PS3_S, ps2_s(altered));
    }
    ps4_refused_everywhere(reg, PS3_S, femu_slice_from_bytes((const uint8_t *)mine, i));
  }
  char longer[FEMU_PS_ACK_ID_LEN + 2U];
  memcpy(longer, mine, FEMU_PS_ACK_ID_LEN);
  longer[FEMU_PS_ACK_ID_LEN] = '\0';
  /* The real id followed by a NUL, by a space, and after a space. */
  ps4_refused_everywhere(reg, PS3_S, femu_slice_from_bytes((const uint8_t *)longer, FEMU_PS_ACK_ID_LEN + 1U));
  longer[FEMU_PS_ACK_ID_LEN] = ' ';
  ps4_refused_everywhere(reg, PS3_S, femu_slice_from_bytes((const uint8_t *)longer, FEMU_PS_ACK_ID_LEN + 1U));
  memmove(longer + 1, longer, FEMU_PS_ACK_ID_LEN);
  longer[0] = ' ';
  ps4_refused_everywhere(reg, PS3_S, femu_slice_from_bytes((const uint8_t *)longer, FEMU_PS_ACK_ID_LEN + 1U));
  /* A megabyte of id. */
  size_t huge_len = 1U << 20;
  uint8_t *huge = malloc(huge_len);
  CHECK(huge != NULL);
  memset(huge, 'a', huge_len);
  memcpy(huge, mine, FEMU_PS_ACK_ID_LEN);
  ps4_refused_everywhere(reg, PS3_S, femu_slice_from_bytes(huge, huge_len));
  free(huge);
  /* After all of that the three leases stand, and each id works where it was issued, once. */
  CHECK(femu_ps_sub_is_outstanding(ps4_ref(reg, PS3_S).state, ps2_s(mine)));
  CHECK(ps4_ack(reg, PS4_S1, sibling) == 1U && ps4_ack(reg, PS4_S1, sibling) == 0U);
  CHECK(ps4_ack(reg, "projects/q/subscriptions/s-0", theirs) == 1U);
  ps4_refused_everywhere(reg, PS4_S1, ps2_s(sibling));

  /* Reuse: after the lease lapsed, after the redelivery, after a nack and after the ack. */
  femu_ps_expire_all(reg, ps4_at(110));
  ps4_refused_everywhere(reg, PS3_S, ps2_s(mine));
  char second[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS3_S, ps4_at(110), second);
  CHECK(strcmp(second, mine) != 0);
  CHECK(ps4_ack(reg, PS3_S, mine) == 0U);
  femu_slice_t nack = ps2_s(second);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS3_S), &nack, 1U, 0U, ps4_at(110), &err));
  ps4_refused_everywhere(reg, PS3_S, ps2_s(second));
  char third[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS3_S, ps4_at(110), third);
  CHECK(ps4_ack(reg, PS3_S, second) == 0U && ps4_ack(reg, PS3_S, mine) == 0U);
  CHECK(ps4_ack(reg, PS3_S, third) == 1U);
  ps4_refused_everywhere(reg, PS3_S, ps2_s(third));
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS3_S).state) == 0U);

  /* A subscription deleted and created again under its name does not honour the ids of the one before. */
  ps4_publish1(reg, PS3_T, "again", 120, NULL);
  char old_lease[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS3_S, ps4_at(120), old_lease);
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS3_S), &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  ps4_publish1(reg, PS3_T, "fresh", 121, NULL);
  char new_lease[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS3_S, ps4_at(121), new_lease);
  CHECK(strcmp(old_lease, new_lease) != 0);
  ps4_refused_everywhere(reg, PS3_S, ps2_s(old_lease));
  CHECK(ps4_ack(reg, PS3_S, new_lease) == 1U);
  femu_ps_registry_free(reg);

  /* Many leases: each id finds its own message, in any order of removal. */
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  enum { kLeases = 3000 };
  for (int i = 0; i < kLeases; i++) {
    char id[16];
    snprintf(id, sizeof(id), "m%d", i + 1);
    ps4_enqueue(&sub, id, "x", 100);
  }
  femu_ps_pull_result_t result = ps4_sub_pull(&sub, kLeases, ps4_at(100));
  CHECK(result.received_count == (size_t)kLeases);
  for (int i = 0; i < kLeases; i++) {
    char id[16];
    char ack[24];
    snprintf(id, sizeof(id), "m%d", i + 1);
    snprintf(ack, sizeof(ack), "ack-%d", i + 1);
    CHECK(ps2_slice_is(result.received[i].message->message_id, id) && strcmp(result.received[i].ack_id, ack) == 0);
  }
  femu_ps_pull_result_free(&result);
  /* Every third one is acknowledged, every third nacked; the rest stay. */
  for (int i = 0; i < kLeases; i++) {
    char ack[24];
    snprintf(ack, sizeof(ack), "ack-%d", i + 1);
    if (i % 3 == 0) CHECK(ps4_ack1(&sub, ack) == 1U);
    if (i % 3 == 1) ps4_modify(&sub, ack, 0U, ps4_at(100));
  }
  CHECK(femu_ps_sub_outstanding_count(sub.state) == (size_t)kLeases / 3U);
  CHECK(ps4_unacked(&sub) == 2U * (size_t)kLeases / 3U);
  for (int i = 0; i < kLeases; i++) {
    char ack[24];
    snprintf(ack, sizeof(ack), "ack-%d", i + 1);
    CHECK(femu_ps_sub_is_outstanding(sub.state, ps2_s(ack)) == (i % 3 == 2));
  }
  /* The nacked ones come back in log order under new ids; the old ids of both kinds are dead. */
  result = ps4_sub_pull(&sub, kLeases, ps4_at(100));
  CHECK(result.received_count == (size_t)kLeases / 3U);
  CHECK(ps2_slice_is(result.received[0].message->message_id, "m2"));
  CHECK(ps2_slice_is(result.received[1].message->message_id, "m5"));
  CHECK(result.received[0].delivery_attempt == 2U && strcmp(result.received[0].ack_id, "ack-3001") == 0);
  femu_ps_pull_result_free(&result);
  CHECK(ps4_ack1(&sub, "ack-1") == 0U && ps4_ack1(&sub, "ack-2") == 0U);
  /* In reverse order, the rest. */
  for (int i = kLeases + kLeases / 3; i > 0; i--) {
    char ack[24];
    snprintf(ack, sizeof(ack), "ack-%d", i);
    bool live = i > kLeases || (i - 1) % 3 == 2;
    CHECK(ps4_ack1(&sub, ack) == (live ? 1U : 0U));
  }
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_unacked(&sub) == 0U);
  ps4_sub_free(&sub);
}

/* --- Hostile input --- */

static femu_slice_t ps4_repeat(char *buffer, char c, size_t len) {
  memset(buffer, c, len);
  return femu_slice_from_bytes((const uint8_t *)buffer, len);
}

static FEMU_TEST_NOINLINE void test_ps_4_hostile_input(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  static char big[2048];
  static char big2[2048];
  size_t expected = 0U;
  femu_ps_attr_t attr;
  femu_ps_message_t m;

  /* NUL in an attribute key, an attribute value and the ordering key: refused, with nothing stored. */
  static const uint8_t kNul[3] = {'a', 0x00, 'b'};
  femu_slice_t nul = femu_slice_from_bytes(kNul, 3U);
  m = ps4_message("x");
  attr.key = nul;
  attr.value = ps2_s("v");
  m.attrs = &attr;
  m.attr_count = 1U;
  PS3_FAILS_LIKE(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err), FEMU_PS_INVALID_ARGUMENT,
                 "attribute key ");
  attr.key = ps2_s("k");
  attr.value = nul;
  PS3_FAILS_LIKE(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err), FEMU_PS_INVALID_ARGUMENT,
                 "attribute value for ");
  m = ps4_message("x");
  m.ordering_key = nul;
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err), FEMU_PS_INVALID_ARGUMENT,
            "ordering key contains a NUL byte");
  /* Bytes that are not UTF-8 are refused too, without being echoed. */
  static const uint8_t kBadUtf8[2] = {0xff, 0xfe};
  m.ordering_key = femu_slice_from_bytes(kBadUtf8, 2U);
  {
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(!femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err));
    CHECK(err.code == FEMU_PS_INVALID_ARGUMENT && err.message != NULL);
    CHECK(memchr(err.message, 0xff, err.message_len) == NULL);
    femu_ps_error_reset(&err);
  }
  CHECK(ps4_entries(reg, PS3_S) == 0U && femu_ps_debug_message_counter(reg) == 0U && published.count == 0U);
  /* NUL in the data is data. So are control characters in an attribute value and in an ordering key, which the
     reference accepts as well. */
  static const uint8_t kBinary[4] = {0x00, 0x01, 0xff, 0x00};
  m = ps4_message("");
  m.data = femu_slice_from_bytes(kBinary, 4U);
  attr.key = ps2_s("k\x01\x1f");
  attr.value = ps2_s("line\r\n\ttab\x7f");
  m.attrs = &attr;
  m.attr_count = 1U;
  m.ordering_key = ps2_s("o\x1b[0m");
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err));
  CHECK(published.count == 1U && published.messages[0]->message.data.len == 4U);
  CHECK(memcmp(published.messages[0]->message.data.ptr, kBinary, 4U) == 0);
  CHECK(ps2_slice_is(published.messages[0]->message.attrs[0].value, "line\r\n\ttab\x7f"));
  femu_ps_published_free(&published);
  expected++;

  /* The size bounds, at and one over: attribute key 256, value 1024, ordering key 1024, 100 attributes. */
  static const struct {
    size_t key;
    size_t value;
    size_t ordering;
    bool ok;
  } kSizes[] = {
      {256U, 1U, 0U, true},  {257U, 1U, 0U, false},    {1U, 1024U, 0U, true},    {1U, 1025U, 0U, false},
      {1U, 0U, 1024U, true}, {1U, 0U, 1025U, false},   {256U, 1024U, 1024U, true}, {1U, 0U, 0U, true},
      {0U, 1U, 0U, false},   {2000U, 2000U, 2000U, false},
  };
  for (size_t i = 0U; i < sizeof(kSizes) / sizeof(kSizes[0]); i++) {
    m = ps4_message("x");
    attr.key = ps4_repeat(big, 'k', kSizes[i].key);
    attr.value = ps4_repeat(big2, 'v', kSizes[i].value);
    m.attrs = &attr;
    m.attr_count = 1U;
    static char ordering[2048];
    m.ordering_key = ps4_repeat(ordering, 'o', kSizes[i].ordering);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    bool ok = femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), NULL, &err);
    if (ok != kSizes[i].ok) fprintf(stderr, "ps4: size row %zu: %s\n", i, femu_ps_error_message(&err));
    CHECK(ok == kSizes[i].ok);
    CHECK(ok || err.code == FEMU_PS_INVALID_ARGUMENT);
    femu_ps_error_reset(&err);
    if (ok) expected++;
    CHECK(ps4_entries(reg, PS3_S) == expected);
  }
  enum { kAttrs = FEMU_PS_MAX_ATTRIBUTES + 1U };
  static femu_ps_attr_t attrs[kAttrs];
  static char keys[kAttrs][8];
  for (size_t i = 0U; i < kAttrs; i++) {
    snprintf(keys[i], sizeof(keys[i]), "key%03zu", i);
    attrs[i].key = ps2_s(keys[i]);
    attrs[i].value = ps2_s("v");
  }
  m = ps4_message("");
  m.attrs = attrs;
  m.attr_count = kAttrs;
  PS3_FAILS_LIKE(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err), FEMU_PS_INVALID_ARGUMENT,
                 "There are too many attributes in the request. The request contains 101 attributes");
  m.attr_count = kAttrs - 1U;
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err));
  CHECK(published.messages[0]->message.attr_count == 100U && published.messages[0]->bytes == 100U * 7U);
  CHECK(ps2_slice_is(published.messages[0]->message.attrs[99].key, "key099"));
  femu_ps_published_free(&published);
  expected++;
  /* A reserved attribute key. */
  attr.key = ps2_s("googclient");
  attr.value = ps2_s("v");
  m.attrs = &attr;
  m.attr_count = 1U;
  PS3_FAILS_LIKE(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(100), &published, &err), FEMU_PS_INVALID_ARGUMENT,
                 "The request contains an attribute key that is not valid (key=googclient)");
  CHECK(ps4_entries(reg, PS3_S) == expected);

  /* Names that are not names: nothing is found, nothing is echoed raw. */
  static const uint8_t kNulName[] = "projects/p/subscriptions/s-0\0x";
  static const uint8_t kNulTopic[] = "projects/p/topics/t-0\0x";
  femu_slice_t names[5] = {
      ps2_s(""),
      femu_slice_from_bytes(kNulName, sizeof(kNulName) - 1U),
      ps2_s("projects/p/subscriptions/s-0\n"),
      ps2_s("projects/p/subscriptions/S-0"),
      ps2_s("projects/p/topics/t-0"),
  };
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = 10U;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  for (size_t i = 0U; i < 5U; i++) {
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(!femu_ps_pull(reg, names[i], &request, ps4_at(100), &result, &err));
    CHECK(err.code == FEMU_PS_NOT_FOUND && err.message != NULL && strlen(err.message) == err.message_len);
    CHECK(memchr(err.message, '\n', err.message_len) == NULL);
    femu_ps_error_reset(&err);
    size_t acked = 0U;
    femu_ps_error_init(&err);
    CHECK(!femu_ps_acknowledge(reg, names[i], NULL, 0U, &acked, &err) && err.code == FEMU_PS_NOT_FOUND);
    femu_ps_error_reset(&err);
  }
  m = ps4_message("x");
  {
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(!femu_ps_publish(reg, femu_slice_from_bytes(kNulTopic, sizeof(kNulTopic) - 1U), &m, 1U, ps4_s(100), NULL, &err));
    CHECK(err.code == FEMU_PS_NOT_FOUND && err.message != NULL && strlen(err.message) == err.message_len);
    femu_ps_error_reset(&err);
    femu_ps_error_init(&err);
    CHECK(!femu_ps_publish(reg, ps2_s("projects/p/topics/t-0\r\nX: y"), &m, 1U, ps4_s(100), NULL, &err));
    CHECK(err.code == FEMU_PS_NOT_FOUND && memchr(err.message, '\n', err.message_len) == NULL);
    CHECK(memchr(err.message, '\r', err.message_len) == NULL);
    femu_ps_error_reset(&err);
  }
  CHECK(ps4_entries(reg, PS3_S) == expected);

  /* Deadlines at the ends. The core takes any number of seconds (the adapter checks 0..=600): the largest is a
     lease of 136 years, not an overflow. */
  result = ps4_pull(reg, PS3_S, 1U, ps4_at(100));
  CHECK(result.received_count == 1U);
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  memcpy(ack, result.received[0].ack_id, sizeof(ack));
  femu_ps_pull_result_free(&result);
  femu_slice_t id = ps2_s(ack);
  int64_t next = -1;
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS3_S), &id, 1U, UINT32_MAX, ps4_at(100), &err));
  CHECK(femu_ps_next_deadline(reg, ps4_at(100), &next) && next == ps4_s(100) + 4294967295LL * PS4_SEC);
  /* At the end of time the deadline saturates, and the lease still lapses when the clock gets there. */
  femu_ps_times_t end = femu_ps_times_logical(INT64_MAX - 5);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS3_S), &id, 1U, 600U, end, &err));
  CHECK(femu_ps_next_deadline(reg, end, &next) && next == INT64_MAX);
  femu_ps_expire_all(reg, femu_ps_times_logical(INT64_MAX - 1));
  CHECK(femu_ps_sub_is_outstanding(ps4_ref(reg, PS3_S).state, id));
  femu_ps_expire_all(reg, femu_ps_times_logical(INT64_MAX));
  CHECK(!femu_ps_sub_is_outstanding(ps4_ref(reg, PS3_S).state, id));
  CHECK(!femu_ps_next_deadline(reg, femu_ps_times_logical(INT64_MAX), &next));
  /* At the beginning of time a pull still leases for ten seconds. */
  femu_ps_times_t start = femu_ps_times_logical(INT64_MIN);
  femu_ps_registry_clear(reg);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  femu_ps_message_t early = ps4_message("early");
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &early, 1U, INT64_MIN, NULL, &err));
  result = ps4_pull(reg, PS3_S, SIZE_MAX, start);
  CHECK(result.received_count == 1U && result.received[0].message->publish_nanos == INT64_MIN);
  memcpy(ack, result.received[0].ack_id, sizeof(ack));
  femu_ps_pull_result_free(&result);
  CHECK(femu_ps_next_deadline(reg, start, &next) && next == INT64_MIN + ps4_s(10));
  /* A stream deadline below zero is a lease that has already lapsed; one beyond the end of time saturates. */
  id = ps2_s(ack);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS3_S), &id, 1U, 0U, start, &err));
  request.max = 1U;
  request.has_ack_deadline = true;
  request.ack_deadline_nanos = -ps4_s(5);
  PS3_OK(femu_ps_pull(reg, ps2_s(PS3_S), &request, ps4_at(0), &result, &err));
  CHECK(result.received_count == 1U);
  femu_ps_pull_result_free(&result);
  CHECK(!femu_ps_next_deadline(reg, ps4_at(0), &next));
  request.ack_deadline_nanos = INT64_MAX;
  PS3_OK(femu_ps_pull(reg, ps2_s(PS3_S), &request, ps4_at(0), &result, &err));
  CHECK(result.received_count == 1U && result.received[0].delivery_attempt == 3U);
  femu_ps_pull_result_free(&result);
  CHECK(femu_ps_next_deadline(reg, ps4_at(0), &next) && next == INT64_MAX);
  request.ack_deadline_nanos = INT64_MIN;
  femu_ps_expire_all(reg, femu_ps_times_logical(INT64_MAX));
  PS3_OK(femu_ps_pull(reg, ps2_s(PS3_S), &request, femu_ps_times_logical(INT64_MAX), &result, &err));
  CHECK(result.received_count == 1U);
  femu_ps_pull_result_free(&result);
  /* A retention window with the clocks at opposite ends does not overflow. */
  femu_ps_subscription_config_t windowed = ps3_config(PS4_S1, PS3_T);
  windowed.has_message_retention = true;
  windowed.message_retention = ps3_secs(600);
  PS3_OK(femu_ps_registry_create_subscription(reg, &windowed, &err));
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &early, 1U, INT64_MIN, NULL, &err));
  femu_ps_expire_all(reg, femu_ps_times_logical(INT64_MIN + ps4_s(600) - 1));
  size_t unacked = 0U;
  femu_ps_sub_retention_accounting(ps4_ref(reg, PS4_S1).state, &unacked, NULL, NULL);
  CHECK(unacked == 1U);
  femu_ps_expire_all(reg, femu_ps_times_logical(INT64_MAX));
  femu_ps_sub_retention_accounting(ps4_ref(reg, PS4_S1).state, &unacked, NULL, NULL);
  CHECK(unacked == 0U);
  femu_ps_registry_free(reg);
}

/* --- Deletion while messages are in flight --- */

static FEMU_TEST_NOINLINE void test_ps_4_deletion_races(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S1, PS3_T, &err));
  PS3_OK(ps3_create_topic(reg, "projects/q/topics/t-0", &err));
  PS3_OK(ps3_create_sub(reg, "projects/q/subscriptions/s-0", "projects/q/topics/t-0", &err));
  ps4_publish1(reg, PS3_T, "one", 100, NULL);
  ps4_publish1(reg, PS3_T, "two", 100, NULL);
  ps4_publish1(reg, "projects/q/topics/t-0", "other", 100, NULL);
  femu_ps_pull_result_t held = ps4_pull(reg, PS3_S, 1U, ps4_at(100));
  CHECK(held.received_count == 1U);
  char sibling[FEMU_PS_ACK_ID_LEN + 1U];
  char theirs[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS4_S1, ps4_at(100), sibling);
  ps4_pull1(reg, "projects/q/subscriptions/s-0", ps4_at(100), theirs);

  /* The subscription goes away with a lease outstanding and a message undelivered. */
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS3_S), &err));
  femu_slice_t id = ps2_s(held.received[0].ack_id);
  size_t acked = 0U;
  PS3_FAILS(femu_ps_acknowledge(reg, ps2_s(PS3_S), &id, 1U, &acked, &err), FEMU_PS_NOT_FOUND,
            "subscription " PS3_S " not found");
  PS3_FAILS(femu_ps_modify_ack_deadline(reg, ps2_s(PS3_S), &id, 1U, 0U, ps4_at(100), &err), FEMU_PS_NOT_FOUND,
            "subscription " PS3_S " not found");
  /* Its lease is not a lease of the sibling. */
  CHECK(ps4_ack(reg, PS4_S1, held.received[0].ack_id) == 0U);
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS4_S1).state) == 1U);
  /* Created again: an empty log; the old id means nothing; a new publication is delivered. */
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  CHECK(ps4_entries(reg, PS3_S) == 0U);
  CHECK(ps4_ack(reg, PS3_S, held.received[0].ack_id) == 0U);
  ps4_publish1(reg, PS3_T, "three", 101, NULL);
  femu_ps_pull_result_t again = ps4_pull(reg, PS3_S, 10U, ps4_at(101));
  CHECK(again.received_count == 1U && ps2_slice_is(again.received[0].message->message.data, "three"));
  CHECK(ps4_ack(reg, PS3_S, held.received[0].ack_id) == 0U);
  CHECK(ps4_ack(reg, PS3_S, again.received[0].ack_id) == 1U);
  femu_ps_pull_result_free(&again);
  /* The message the deleted subscription delivered is still the caller's to read. */
  CHECK(ps2_slice_is(held.received[0].message->message.data, "one"));

  /* The topic goes away: its subscriptions keep their backlog and leases, and get nothing more. */
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err));
  CHECK(ps2_slice_is(femu_ps_registry_reported_topic(reg, ps2_s(PS4_S1)), "_deleted-topic_"));
  CHECK(!ps4_ref(reg, PS4_S1).attached && ps4_entries(reg, PS4_S1) == 3U);
  CHECK(ps4_ack(reg, PS4_S1, sibling) == 1U);
  femu_ps_pull_result_t rest = ps4_pull(reg, PS4_S1, 10U, ps4_at(101));
  CHECK(rest.received_count == 2U && ps2_slice_is(rest.received[0].message->message.data, "two"));
  /* Only this subscription's leases lapse here: the other project's lease is checked below. */
  PS3_OK(femu_ps_expire_lapsed(reg, ps2_s(PS4_S1), ps4_at(111), &err));
  CHECK(femu_ps_sub_outstanding_count(ps4_ref(reg, PS4_S1).state) == 0U);
  femu_ps_pull_result_free(&rest);
  rest = ps4_pull(reg, PS4_S1, 10U, ps4_at(111));
  CHECK(rest.received_count == 2U && rest.received[0].delivery_attempt == 2U);
  femu_ps_pull_result_free(&rest);
  femu_ps_message_t m = ps4_message("late");
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(111), NULL, &err), FEMU_PS_NOT_FOUND,
            "topic " PS3_T " not found");
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(111), NULL, &err));
  CHECK(ps4_entries(reg, PS4_S1) == 3U && ps4_entries(reg, PS3_S) == 1U);
  /* A subscription created on the new topic is attached to it. */
  PS3_OK(ps3_create_sub(reg, PS4_S2, PS3_T, &err));
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(112), NULL, &err));
  CHECK(ps4_entries(reg, PS4_S2) == 1U && ps4_entries(reg, PS4_S1) == 3U);

  /* One project cleared: the other project's lease stands. */
  femu_ps_registry_clear_project(reg, ps2_s("p"));
  femu_ps_sub_ref_t gone;
  CHECK(!femu_ps_registry_sub_ref(reg, ps2_s(PS4_S1), &gone) && !femu_ps_registry_sub_ref(reg, ps2_s(PS3_S), &gone));
  PS3_FAILS(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(112), NULL, &err), FEMU_PS_NOT_FOUND,
            "topic " PS3_T " not found");
  CHECK(femu_ps_sub_is_outstanding(ps4_ref(reg, "projects/q/subscriptions/s-0").state, ps2_s(theirs)));
  CHECK(ps4_ack(reg, "projects/q/subscriptions/s-0", theirs) == 1U);
  /* Everything cleared with a lease outstanding. */
  ps4_publish1(reg, "projects/q/topics/t-0", "last", 113, NULL);
  ps4_pull1(reg, "projects/q/subscriptions/s-0", ps4_at(113), theirs);
  femu_ps_registry_clear(reg);
  CHECK(femu_ps_registry_subscription_count(reg) == 0U);
  int64_t next = 0;
  CHECK(!femu_ps_next_deadline(reg, ps4_at(113), &next));
  femu_ps_expire_all(reg, ps4_at(200));
  /* The registry freed with leases outstanding and results still held. */
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  ps4_publish1(reg, PS3_T, "kept", 300, NULL);
  femu_ps_pull_result_t kept = ps4_pull(reg, PS3_S, 10U, ps4_at(300));
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), &m, 1U, ps4_s(300), &published, &err));
  femu_ps_registry_free(reg);
  CHECK(kept.received_count == 1U && ps2_slice_is(kept.received[0].message->message.data, "kept"));
  CHECK(femu_ps_stored_refs(kept.received[0].message) == 1U);
  CHECK(published.count == 1U && ps2_slice_is(published.messages[0]->message.data, "late"));
  CHECK(femu_ps_stored_refs(published.messages[0]) == 1U);
  CHECK(ps2_slice_is(held.received[0].message->message.data, "one") && femu_ps_stored_refs(held.received[0].message) == 1U);
  femu_ps_pull_result_free(&kept);
  femu_ps_pull_result_free(&held);
  femu_ps_published_free(&published);
}

/* --- The one timer --- */

static FEMU_TEST_NOINLINE void test_ps_4_next_deadline(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  int64_t next = 5;
  femu_ps_times_t t = ps4_at2(100, 160);
  CHECK(!femu_ps_next_deadline(reg, t, &next));
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  femu_ps_subscription_config_t push = ps3_config(PS4_S1, PS3_T);
  push.push_endpoint = ps2_s("http://localhost:9/push");
  push.ack_deadline_seconds = 20U;
  PS3_OK(femu_ps_registry_create_subscription(reg, &push, &err));
  femu_ps_subscription_config_t retry = ps3_config(PS4_S2, PS3_T);
  retry.has_retry_policy = true;
  retry.retry_minimum_backoff = ps3_secs(4);
  retry.retry_maximum_backoff = ps3_secs(4);
  PS3_OK(femu_ps_registry_create_subscription(reg, &retry, &err));
  CHECK(!femu_ps_next_deadline(reg, t, &next));
  ps4_publish1(reg, PS3_T, "a", 100, NULL);
  /* A message that is available now needs no timer. */
  CHECK(!femu_ps_next_deadline(reg, t, &next));
  char pull_ack[FEMU_PS_ACK_ID_LEN + 1U];
  char push_ack[FEMU_PS_ACK_ID_LEN + 1U];
  char retry_ack[FEMU_PS_ACK_ID_LEN + 1U];
  /* A push lease of 20 s of logical time: 80 s ahead of the delivery clock's 160 minus its 60 s lead. */
  ps4_pull1(reg, PS4_S1, t, push_ack);
  CHECK(femu_ps_next_deadline(reg, t, &next) && next == ps4_s(180));
  /* A pull lease of 10 s of delivery time is earlier. */
  ps4_pull1(reg, PS3_S, t, pull_ack);
  CHECK(femu_ps_next_deadline(reg, t, &next) && next == ps4_s(170));
  /* A retry time 4 s ahead is earlier still. */
  ps4_pull1(reg, PS4_S2, t, retry_ack);
  femu_slice_t id = ps2_s(retry_ack);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS4_S2), &id, 1U, 0U, t, &err));
  CHECK(femu_ps_next_deadline(reg, t, &next) && next == ps4_s(164));
  /* What is due is no longer ahead. */
  CHECK(femu_ps_next_deadline(reg, ps4_at2(100, 164), &next) && next == ps4_s(170));
  CHECK(ps4_ack(reg, PS3_S, pull_ack) == 1U);
  CHECK(femu_ps_next_deadline(reg, ps4_at2(100, 164), &next) && next == ps4_s(184));
  /* The push deadline follows the logical clock: once that moved 15 s with the same lead it is 5 s ahead. */
  CHECK(femu_ps_next_deadline(reg, ps4_at2(115, 175), &next) && next == ps4_s(180));
  CHECK(femu_ps_next_deadline(reg, ps4_at2(115, 300), &next) && next == ps4_s(305));
  CHECK(!femu_ps_next_deadline(reg, ps4_at2(120, 300), &next));
  /* A deadline at the end of time on the logical clock stays there on the delivery clock. */
  id = ps2_s(push_ack);
  femu_ps_times_t late = femu_ps_times(INT64_MAX - ps4_s(5), INT64_MAX - 1);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS4_S1), &id, 1U, 600U, late, &err));
  CHECK(femu_ps_next_deadline(reg, late, &next) && next == INT64_MAX);
  CHECK(ps4_ack(reg, PS4_S1, push_ack) == 1U);
  CHECK(!femu_ps_next_deadline(reg, ps4_at2(120, 300), &next));
  femu_ps_registry_free(reg);
}

/* --- Memory running out --- */

static void ps4_registry_fingerprint(const femu_ps_registry_t *reg, femu_ps_buf_t *out) {
  size_t count = femu_ps_registry_subscription_count(reg);
  for (size_t i = 0U; i < count; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    femu_ps_buf_slice(out, ref.config->name);
    femu_ps_buf_str(out, "=");
    femu_ps_sub_debug_fingerprint(ref.state, out);
    femu_ps_buf_str(out, ";");
  }
  const femu_ps_broker_t *broker = femu_ps_registry_broker(reg);
  femu_ps_buf_u64(out, broker->message_counter);
  femu_ps_buf_str(out, ",");
  femu_ps_buf_u64(out, broker->ack_rng);
}

static bool ps4_same(const femu_ps_buf_t *a, const femu_ps_buf_t *b) {
  return a->len == b->len && (a->len == 0U || memcmp(a->ptr, b->ptr, a->len) == 0);
}

/* With `ps4_alloc_full` set, the logs of the topic's subscriptions are full to their capacity of eight and one more
 * subscription of the topic comes last in registry order, so a publication must grow every log before it appends. */
static bool ps4_alloc_full = false;

/* Three subscriptions on the topic (one filtered, one with a backlog and a lease), one elsewhere. */
static femu_ps_registry_t *ps4_alloc_fixture(void) {
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_topic(reg, PS4_T1, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  femu_ps_subscription_config_t filtered = ps3_config(PS4_S1, PS3_T);
  filtered.filter = ps2_s("attributes:keep");
  PS3_OK(femu_ps_registry_create_subscription(reg, &filtered, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S2, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S3, PS4_T1, &err));
  femu_ps_attr_t keep = {ps2_s("keep"), ps2_s("1")};
  femu_ps_message_t backlog[3] = {ps4_message("b1"), ps4_message("b2"), ps4_message("b3")};
  backlog[1].attrs = &keep;
  backlog[1].attr_count = 1U;
  PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), backlog, 3U, ps4_s(100), NULL, &err));
  if (ps4_alloc_full) {
    PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/s-9", PS3_T, &err));
    femu_ps_message_t more[5] = {ps4_message("b4"), ps4_message("b5"), ps4_message("b6"), ps4_message("b7"),
                                 ps4_message("b8")};
    for (size_t i = 0U; i < 5U; i++) more[i].attrs = &keep, more[i].attr_count = 1U;
    PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), more, 5U, ps4_s(100), NULL, &err));
    femu_ps_message_t fill[3] = {ps4_message("f1"), ps4_message("f2"), ps4_message("f3")};
    for (size_t i = 0U; i < 3U; i++) fill[i].attrs = &keep, fill[i].attr_count = 1U;
    PS3_OK(femu_ps_publish(reg, ps2_s(PS3_T), fill, 3U, ps4_s(100), NULL, &err));
  }
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS4_S2, ps4_at(100), ack);
  return reg;
}

typedef bool (*ps4_alloc_op_t)(femu_ps_registry_t *reg, femu_ps_error_t *err);

static bool ps4_op_publish(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_attr_t keep = {ps2_s("keep"), ps2_s("1")};
  femu_ps_message_t batch[3] = {ps4_message("n1"), ps4_message("n2"), ps4_message("n3")};
  batch[0].attrs = &keep;
  batch[0].attr_count = 1U;
  batch[2].ordering_key = ps2_s("key");
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  bool ok = femu_ps_publish(reg, ps2_s(PS3_T), batch, 3U, ps4_s(101), &published, err);
  CHECK(ok ? published.count == 3U : (published.count == 0U && published.messages == NULL));
  femu_ps_published_free(&published);
  return ok;
}

static bool ps4_op_publish_ids(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_message_t batch[2] = {ps4_message("n1"), ps4_message("n2")};
  femu_slice_t ids[2] = {ps2_s("id-1"), ps2_s("id-2")};
  return femu_ps_publish_with_message_ids(reg, ps2_s(PS3_T), batch, ids, 2U, ps4_s(101), NULL, err);
}

static bool ps4_op_prepare_commit(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_message_t m = ps4_message("n");
  femu_ps_prepared_t *prepared = (femu_ps_prepared_t *)(uintptr_t)1U;
  if (!femu_ps_prepare_publish(reg, ps2_s(PS3_T), &m, 1U, NULL, FEMU_PS_USER_PUBLISH, ps4_s(101), &prepared, err)) {
    CHECK(prepared == NULL);
    return false;
  }
  bool ok = femu_ps_commit_prepared(reg, prepared, ps4_s(101), NULL, err);
  femu_ps_prepared_free(prepared);
  return ok;
}

static bool ps4_op_pull(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = 10U;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  bool ok = femu_ps_pull(reg, ps2_s(PS3_S), &request, ps4_at(100), &result, err);
  size_t expected = ps4_alloc_full ? 10U : 3U;
  CHECK(ok ? result.received_count == expected : (result.received_count == 0U && result.dead_letter_count == 0U));
  femu_ps_pull_result_free(&result);
  return ok;
}

static FEMU_TEST_NOINLINE void test_ps_4_alloc_failure(void) {
  static const struct {
    ps4_alloc_op_t op;
    size_t min_allocs;
  } kOps[] = {{ps4_op_publish, 5U}, {ps4_op_publish_ids, 4U}, {ps4_op_prepare_commit, 3U}, {ps4_op_pull, 2U}};
  for (size_t run = 0U; run < 2U * sizeof(kOps) / sizeof(kOps[0]); run++) {
    size_t k = run % (sizeof(kOps) / sizeof(kOps[0]));
    ps4_alloc_full = run >= sizeof(kOps) / sizeof(kOps[0]);
    femu_ps_registry_t *reg = ps4_alloc_fixture();
    femu_ps_buf_t before;
    femu_ps_buf_init(&before);
    ps4_registry_fingerprint(reg, &before);
    femu_ps_registry_debug_fail_at(0U);
    PS3_OK(kOps[k].op(reg, &err));
    size_t allocs = femu_ps_registry_debug_allocs();
    if (allocs < kOps[k].min_allocs) fprintf(stderr, "ps4: alloc op %zu made %zu allocations\n", k, allocs);
    CHECK(allocs >= kOps[k].min_allocs);
    femu_ps_buf_t after;
    femu_ps_buf_init(&after);
    ps4_registry_fingerprint(reg, &after);
    CHECK(!ps4_same(&before, &after));
    femu_ps_registry_free(reg);

    /* Fail each allocation in turn: the operation reports it, and every subscription, the message counter and the
       ack-id stream are as they were. A publication reached none of the subscriptions; a pull leased nothing. */
    for (size_t fail = 1U; fail <= allocs; fail++) {
      reg = ps4_alloc_fixture();
      femu_ps_registry_debug_fail_at(fail);
      femu_ps_error_t err;
      femu_ps_error_init(&err);
      bool ok = kOps[k].op(reg, &err);
      femu_ps_registry_debug_fail_at(0U);
      if (ok) fprintf(stderr, "ps4: alloc op %zu survived failure %zu of %zu\n", k, fail, allocs);
      CHECK(!ok);
      CHECK(ps3_err_is(&err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory") && err.out_of_memory);
      femu_ps_error_reset(&err);
      femu_ps_buf_t now;
      femu_ps_buf_init(&now);
      ps4_registry_fingerprint(reg, &now);
      CHECK(ps4_same(&now, &before));
      femu_ps_buf_free(&now);
      /* The same operation then succeeds and ends where the unfailed run ended. */
      PS3_OK(kOps[k].op(reg, &err));
      femu_ps_buf_init(&now);
      ps4_registry_fingerprint(reg, &now);
      CHECK(ps4_same(&now, &after));
      femu_ps_buf_free(&now);
      femu_ps_registry_free(reg);
    }
    femu_ps_buf_free(&before);
    femu_ps_buf_free(&after);
  }

  ps4_alloc_full = false;

  /* Acknowledging, changing a deadline, expiring and reading never allocate, so they cannot fail half-way. */
  femu_ps_registry_t *reg = ps4_alloc_fixture();
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  char ack2[FEMU_PS_ACK_ID_LEN + 1U];
  ps4_pull1(reg, PS3_S, ps4_at(100), ack);
  ps4_pull1(reg, PS3_S, ps4_at(100), ack2);
  femu_slice_t id = ps2_s(ack);
  femu_slice_t id2 = ps2_s(ack2);
  uint32_t seconds = 30U;
  size_t kept = 1U;
  int64_t next = 0;
  femu_ps_snapshot_source_t source;
  bool completed = false;
  femu_ps_registry_debug_fail_at(1U);
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS3_S), &id, 1U, 30U, ps4_at(100), &err));
  PS3_OK(femu_ps_modify_ack_deadlines(reg, ps2_s(PS3_S), &id, &seconds, 1U, ps4_at(100), &err));
  PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS3_S), &id2, 1U, 0U, ps4_at(100), &err));
  PS3_OK(femu_ps_retain_outstanding_ack_ids(reg, ps2_s(PS3_S), &id, &kept, ps4_at(100), &err));
  PS3_OK(femu_ps_acknowledge(reg, ps2_s(PS3_S), &id, 1U, NULL, &err));
  PS3_OK(femu_ps_expire_lapsed(reg, ps2_s(PS4_S2), ps4_at(110), &err));
  femu_ps_expire_all(reg, ps4_at(200));
  PS3_OK(femu_ps_convert_to_lease_clock(reg, ps2_s(PS3_S), ps4_at(200), &err));
  PS3_OK(femu_ps_complete_dead_letter(reg, ps2_s(PS3_S), ps2_s("x"), &completed, &err));
  PS3_OK(femu_ps_snapshot_source(reg, ps2_s(PS3_S), &source, &err));
  (void)femu_ps_next_deadline(reg, ps4_at(200), &next);
  femu_ps_set_push_minimum_redelivery_interval(reg, ps4_s(1));
  CHECK(femu_ps_registry_debug_allocs() == 0U);
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_registry_free(reg);

  /* The state machine on its own. */
  femu_ps_message_t m = ps4_message("x");
  femu_ps_registry_debug_fail_at(1U);
  CHECK(femu_ps_stored_new(&m, ps2_s("id"), 0) == NULL);
  femu_ps_registry_debug_fail_at(1U);
  CHECK(femu_ps_sub_state_new() == NULL);
  femu_ps_registry_debug_fail_at(0U);
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  femu_ps_stored_t *stored = femu_ps_stored_new(&m, ps2_s("id"), ps4_s(100));
  CHECK(stored != NULL);
  femu_ps_registry_debug_fail_at(1U);
  {
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(!femu_ps_sub_enqueue(sub.state, &sub.config, stored, ps4_at(100), &err));
    CHECK(err.code == FEMU_PS_RESOURCE_EXHAUSTED && err.out_of_memory);
    femu_ps_error_reset(&err);
    femu_ps_registry_debug_fail_at(1U);
    femu_ps_error_init(&err);
    CHECK(!femu_ps_sub_reserve(sub.state, 4U, &err) && err.out_of_memory);
    femu_ps_error_reset(&err);
  }
  femu_ps_registry_debug_fail_at(0U);
  CHECK(femu_ps_sub_entry_count(sub.state) == 0U && femu_ps_stored_refs(stored) == 1U && femu_ps_sub_retained_bytes(sub.state) == 0U);
  /* After a reservation the enqueues it covers do not allocate. */
  PS3_OK(femu_ps_sub_reserve(sub.state, 3U, &err));
  femu_ps_registry_debug_fail_at(1U);
  for (int i = 0; i < 3; i++) PS3_OK(femu_ps_sub_enqueue(sub.state, &sub.config, stored, ps4_at(100), &err));
  CHECK(femu_ps_registry_debug_allocs() == 0U);
  /* A pull that cannot get its memory leases nothing and draws no ack id. */
  femu_ps_buf_t before;
  femu_ps_buf_t now;
  femu_ps_buf_init(&before);
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_sub_debug_fingerprint(sub.state, &before);
  for (size_t fail = 1U; fail < 8U; fail++) {
    femu_ps_pull_options_t options = ps4_options(&sub, 2U);
    femu_ps_pull_result_t result;
    femu_ps_pull_result_init(&result);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    femu_ps_registry_debug_fail_at(fail);
    bool ok = femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &options, &result, &err);
    size_t allocs = femu_ps_registry_debug_allocs();
    femu_ps_registry_debug_fail_at(0U);
    if (ok) {
      /* Past the last allocation the pull makes. */
      CHECK(fail > 1U && allocs < fail && result.received_count == 2U);
      femu_ps_pull_result_free(&result);
      femu_ps_error_reset(&err);
      break;
    }
    CHECK(fail < 7U);
    CHECK(err.code == FEMU_PS_RESOURCE_EXHAUSTED && err.out_of_memory && result.received_count == 0U);
    femu_ps_error_reset(&err);
    femu_ps_pull_result_free(&result);
    femu_ps_buf_init(&now);
    femu_ps_sub_debug_fingerprint(sub.state, &now);
    CHECK(ps4_same(&now, &before) && sub.ids.next == 0U);
    femu_ps_buf_free(&now);
  }
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 2U && sub.ids.next == 2U);
  femu_ps_buf_free(&before);
  ps4_sub_free(&sub);
  femu_ps_stored_release(stored);
}

/* --- PICT: the settings of a subscription against the operations on a lease --- */

typedef struct {
  bool push;
  int retry; /* 0 none, 1 a 2 s..8 s policy, 2 a policy with a zero minimum */
  bool minimum;
  bool dead;
  bool ordered;
  bool window;
  int64_t lead; /* how far the delivery clock is ahead of the logical clock, seconds */
} ps4_row_t;

/* Both clocks `x` seconds after the publication at logical 100. */
static femu_ps_times_t ps4_row_at(const ps4_row_t *row, int64_t x) { return ps4_at2(100 + x, 100 + x + row->lead); }

/* One nanosecond before `ps4_row_at`. */
static femu_ps_times_t ps4_row_before(const ps4_row_t *row, int64_t x) {
  return femu_ps_times(ps4_s(100 + x) - 1, ps4_s(100 + x + row->lead) - 1);
}

/* The instant `x` on the clock the subscription writes its leases in. */
static int64_t ps4_row_lease_clock(const ps4_row_t *row, int64_t x) {
  return ps4_s(100 + x + (row->push ? 0 : row->lead));
}

/* What the settings imply for the wait after delivery `attempt` (subscription.rs:222). */
static int64_t ps4_row_backoff(const ps4_row_t *row, uint32_t attempt) {
  if (row->retry == 1) return attempt == 1U ? 2 : (attempt == 2U ? 4 : 8);
  if (row->retry == 2) return 0;
  return row->push && row->minimum ? 3 : 0;
}

static void ps4_row_sub(const ps4_row_t *row, ps4_sub_t *sub) {
  ps4_sub_init(sub);
  if (row->push) sub->config.push_endpoint = ps2_s("http://localhost:9/push");
  if (row->retry != 0) {
    sub->config.has_retry_policy = true;
    sub->config.retry_minimum_backoff = ps3_secs(row->retry == 1 ? 2 : 0);
    sub->config.retry_maximum_backoff = ps3_secs(row->retry == 1 ? 8 : 600);
  }
  if (row->dead) {
    sub->config.has_dead_letter_policy = true;
    sub->config.dead_letter_topic = ps2_s("projects/demo-app/topics/dead");
    sub->config.max_delivery_attempts = 5U;
  }
  sub->config.enable_message_ordering = row->ordered;
  if (row->window) {
    sub->config.has_message_retention = true;
    sub->config.message_retention = ps3_secs(600);
  }
  if (row->minimum) femu_ps_sub_set_push_minimum(sub->state, ps4_s(3));
}

static FEMU_TEST_NOINLINE void test_ps_4_delivery_pict(void) {
  FILE *fp = fopen("verification/pict/pubsub-delivery.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  CHECK(strcmp(line, "Delivery\tRetry\tPushMinimum\tDeadLetter\tOrdering\tRetention\tClocks\tOperation\n") == 0);
  size_t rows = 0U;
  size_t forwarded = 0U;
  size_t dropped = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    char *c[9];
    CHECK(ps1_fields(line, c, 9U) == 8U);
    ps4_row_t row;
    CHECK(ps3_is(c[0], "pull") || ps3_is(c[0], "push"));
    row.push = ps3_is(c[0], "push");
    CHECK(ps3_is(c[1], "none") || ps3_is(c[1], "policy") || ps3_is(c[1], "zero"));
    row.retry = ps3_is(c[1], "none") ? 0 : (ps3_is(c[1], "policy") ? 1 : 2);
    CHECK(ps3_is(c[2], "zero") || ps3_is(c[2], "three"));
    row.minimum = ps3_is(c[2], "three");
    CHECK(ps3_is(c[3], "none") || ps3_is(c[3], "five"));
    row.dead = ps3_is(c[3], "five");
    CHECK(ps3_is(c[4], "off") || ps3_is(c[4], "on"));
    row.ordered = ps3_is(c[4], "on");
    CHECK(ps3_is(c[5], "none") || ps3_is(c[5], "window"));
    row.window = ps3_is(c[5], "window");
    CHECK(ps3_is(c[6], "same") || ps3_is(c[6], "ahead"));
    row.lead = ps3_is(c[6], "ahead") ? 60 : 0;
    const char *op = c[7];
    const char *key = row.ordered ? "k" : "";
    char ack[FEMU_PS_ACK_ID_LEN + 1U];
    ps4_sub_t sub;

    /* Ordering: a message whose predecessor on its key is outstanding waits, on an ordered subscription only. */
    ps4_row_sub(&row, &sub);
    ps4_enqueue_keyed(&sub, "a", "1", "k", 100, ps4_row_at(&row, 0));
    ps4_enqueue_keyed(&sub, "b", "2", "k", 100, ps4_row_at(&row, 0));
    ps4_pull_expect(&sub, 1U, ps4_row_at(&row, 0), "a", NULL);
    ps4_pull_expect(&sub, 1U, ps4_row_at(&row, 0), row.ordered ? "" : "b", NULL);
    ps4_sub_free(&sub);

    /* The first lease: ten seconds on the lease clock. */
    ps4_sub_t other;
    ps4_row_sub(&row, &other);
    other.ids.prefix = "other-";
    ps4_enqueue_keyed(&other, "1", "x", key, 100, ps4_row_at(&row, 0));
    ps4_pull_expect(&other, 1U, ps4_row_at(&row, 0), "1", NULL);
    ps4_row_sub(&row, &sub);
    ps4_enqueue_keyed(&sub, "1", "x", key, 100, ps4_row_at(&row, 0));
    ps4_pull_one(&sub, ps4_row_at(&row, 0), "1", 1U, ack);
    CHECK(strcmp(ack, "ack-1") == 0);
    CHECK(ps4_next_deadline(&sub, ps4_row_at(&row, 0)) == ps4_row_lease_clock(&row, 10));

    bool acked = false;
    bool outstanding = true;
    uint32_t attempt = 1U;
    int64_t x = 0;         /* now */
    int64_t available = 0; /* when the message can be delivered again, once it is not outstanding */
    if (ps3_is(op, "ack")) {
      CHECK(ps4_ack1(&sub, "ack-1") == 1U && ps4_ack1(&sub, "ack-1") == 0U);
      acked = true;
    } else if (ps3_is(op, "nack")) {
      x = 1;
      ps4_modify(&sub, "ack-1", 0U, ps4_row_at(&row, x));
      outstanding = false;
      available = x + ps4_row_backoff(&row, 1U);
      CHECK(ps4_ack1(&sub, "ack-1") == 0U);
    } else if (ps3_is(op, "expire")) {
      femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_before(&row, 10));
      CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
      x = 10;
      femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_at(&row, x));
      outstanding = false;
      available = x + ps4_row_backoff(&row, 1U);
    } else if (ps3_is(op, "extend")) {
      x = 5;
      ps4_modify(&sub, "ack-1", 30U, ps4_row_at(&row, x));
      CHECK(ps4_next_deadline(&sub, ps4_row_at(&row, x)) == ps4_row_lease_clock(&row, 35));
      femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_before(&row, 35));
      CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U);
      x = 35;
      femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_at(&row, x));
      outstanding = false;
      available = x + ps4_row_backoff(&row, 1U);
    } else if (ps3_is(op, "stale_ack")) {
      x = 10;
      femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_at(&row, x));
      CHECK(ps4_ack1(&sub, "ack-1") == 0U && ps4_unacked(&sub) == 1U);
      x += ps4_row_backoff(&row, 1U);
      ps4_pull_one(&sub, ps4_row_at(&row, x), "1", 2U, ack);
      CHECK(strcmp(ack, "ack-2") == 0);
      CHECK(ps4_ack1(&sub, "ack-1") == 0U && ps4_ack1(&sub, "ack-2") == 1U);
      acked = true;
    } else {
      CHECK(ps3_is(op, "foreign_ack"));
      CHECK(ps4_ack1(&sub, "other-1") == 0U && ps4_ack1(&other, "ack-1") == 0U);
      ps4_modify(&sub, "other-1", 0U, ps4_row_at(&row, 0));
      ps4_modify(&sub, "other-1", 600U, ps4_row_at(&row, 0));
      ps4_modify(&other, "ack-1", 0U, ps4_row_at(&row, 0));
      CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U && femu_ps_sub_outstanding_count(other.state) == 1U);
      CHECK(ps4_next_deadline(&sub, ps4_row_at(&row, 0)) == ps4_row_lease_clock(&row, 10));
      CHECK(ps4_next_deadline(&other, ps4_row_at(&row, 0)) == ps4_row_lease_clock(&row, 10));
    }
    ps4_sub_free(&other);

    if (acked) {
      /* Never again, whatever the clocks do. */
      CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U && ps4_unacked(&sub) == 0U);
      femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_at(&row, 5000));
      ps4_pull_expect(&sub, 10U, ps4_row_at(&row, 5000), "", NULL);
    } else {
      /* Nack until the dead-letter budget of five deliveries is used up: every redelivery waits its backoff. */
      for (;;) {
        if (outstanding) {
          ps4_modify(&sub, ack, 0U, ps4_row_at(&row, x));
          outstanding = false;
          available = x + ps4_row_backoff(&row, attempt);
        }
        CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
        CHECK(ps4_next_available(&sub) == ps4_row_lease_clock(&row, available));
        if (available > x) {
          CHECK(ps4_next_deadline(&sub, ps4_row_at(&row, x)) == ps4_row_lease_clock(&row, available));
          ps4_pull_expect(&sub, 10U, ps4_row_before(&row, available), "", NULL);
          CHECK(!femu_ps_sub_has_pending(sub.state, ps4_row_before(&row, available)));
        }
        x = available;
        CHECK(femu_ps_sub_has_pending(sub.state, ps4_row_at(&row, x)));
        if (attempt == 5U) break;
        attempt++;
        ps4_pull_one(&sub, ps4_row_at(&row, x), "1", attempt, ack);
        outstanding = true;
      }
      CHECK(x < 500);
      femu_ps_pull_result_t result = ps4_sub_pull(&sub, 10U, ps4_row_at(&row, x));
      if (row.dead) {
        /* Taken out of delivery and handed over for forwarding; not dropped by the retention window. */
        CHECK(result.received_count == 0U && result.dead_letter_count == 1U);
        CHECK(femu_ps_sub_pending_forward_count(sub.state) == 1U);
        femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_at(&row, 600));
        CHECK(ps4_unacked(&sub) == 1U && femu_ps_sub_pending_forward_count(sub.state) == 1U);
        CHECK(femu_ps_sub_complete_forward(sub.state, ps2_s("1")) && ps4_unacked(&sub) == 0U);
        forwarded++;
      } else {
        CHECK(result.received_count == 1U && result.dead_letter_count == 0U);
        CHECK(result.received[0].delivery_attempt == 6U);
        /* The end of the retention window: an unordered pull subscription with a window drops the message when its
           lease lapses; every other subscription redelivers it. */
        femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_before(&row, 600));
        CHECK(ps4_unacked(&sub) == 1U);
        femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_row_at(&row, 600));
        bool drops = row.window && !row.push && !row.ordered;
        CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
        CHECK(ps4_unacked(&sub) == (drops ? 0U : 1U));
        if (drops) dropped++;
        femu_ps_pull_result_t last = ps4_sub_pull(&sub, 10U, ps4_row_at(&row, 700));
        CHECK(last.received_count == (drops ? 0U : 1U));
        if (!drops) CHECK(last.received[0].delivery_attempt == 7U);
        femu_ps_pull_result_free(&last);
      }
      femu_ps_pull_result_free(&result);
    }
    ps4_sub_free(&sub);
    rows++;
  }
  fclose(fp);
  CHECK(rows == 25U && forwarded > 0U && dropped > 0U);
}

/* --- PS-3: the four mutants its tests could not tell apart (2026-12-10-ps-3.md) --- */

static FEMU_TEST_NOINLINE void test_ps_4_ps3_leftovers(void) {
  /* `femu_ps_registry_policy_grants`: the role and the member must both match, in the same binding, whichever
     binding and whichever member it is. */
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  const femu_slice_t viewer = ps2_s("roles/pubsub.viewer");
  const femu_slice_t editor = ps2_s("roles/pubsub.editor");
  const femu_slice_t a = ps2_s("user:a@example.com");
  const femu_slice_t b = ps2_s("user:b@example.com");
  const femu_slice_t c = ps2_s("user:c@example.com");
  const femu_slice_t d = ps2_s("user:d@example.com");
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, a));
  femu_ps_policy_t policy;
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_S), &policy, &err));
  /* A policy written with no binding grants nothing. */
  femu_ps_policy_t written;
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_S), policy.etag, false, 0U, NULL, 0U, &written, &err));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, a));
  /* The first binding of the role has no member and the last one has the member last. */
  femu_slice_t editors[2] = {a, b};
  femu_slice_t viewers[3] = {b, c, d};
  femu_ps_binding_t bindings[4] = {
      {viewer, NULL, 0U},
      {editor, editors, 2U},
      {viewer, viewers, 1U},
      {viewer, viewers + 1, 2U},
  };
  char etag[64];
  CHECK(written.etag.len < sizeof(etag));
  memcpy(etag, written.etag.ptr, written.etag.len);
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_S), femu_slice_from_bytes((const uint8_t *)etag, written.etag.len),
                                     false, 0U, bindings, 4U, NULL, &err));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, b));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, c));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, d));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, a));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), editor, a));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), editor, b));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), editor, c));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), editor, d));
  /* A role is not a member, a member is not a role, and neither matches by prefix or without its case. */
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, viewer));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), b, viewer));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, ps2_s("")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), ps2_s(""), b));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), ps2_s("roles/pubsub.viewer "), b));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, ps2_s("user:B@example.com")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), ps2_s("Roles/pubsub.viewer"), b));
  /* The policy of the subscription says nothing about its topic or about a subscription that does not exist. */
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), viewer, b));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS4_S1), viewer, b));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(""), viewer, b));
  /* It goes with the subscription. */
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS3_S), &err));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, b));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), viewer, b));

  /* `issued_record`: a page token issued twice for the same boundary keeps its boundary, so the second page is the
     same both times, also after the name behind it was deleted. (Two boundaries with one token would need a
     collision of the token hash.) */
  static const char *const kNames[5] = {"projects/p/topics/a", "projects/p/topics/b", "projects/p/topics/c",
                                        "projects/p/topics/d", "projects/p/topics/e"};
  femu_slice_t names[5];
  for (size_t i = 0U; i < 5U; i++) names[i] = ps2_s(kNames[i]);
  femu_ps_page_t page;
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  for (int round = 0; round < 2; round++) {
    PS3_OK(femu_ps_registry_paginate(reg, ps2_s("topics:p"), names, 5U, 2, ps2_s(""), true, &page, &err));
    CHECK(page.first == 0U && page.count == 2U && page.next_page_token.len == FEMU_PS_PAGE_TOKEN_LEN);
    if (round == 1) CHECK(memcmp(token, page.next_page_token.ptr, FEMU_PS_PAGE_TOKEN_LEN) == 0);
    memcpy(token, page.next_page_token.ptr, FEMU_PS_PAGE_TOKEN_LEN);
    token[FEMU_PS_PAGE_TOKEN_LEN] = '\0';
  }
  /* The boundary name is gone from the listing: the token still continues after where it was. */
  femu_slice_t fewer[4] = {names[0], names[2], names[3], names[4]};
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("topics:p"), fewer, 4U, 2, ps2_s(token), true, &page, &err));
  CHECK(page.first == 1U && page.count == 2U);
  /* The same token in another context was never issued there. */
  {
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    CHECK(!femu_ps_registry_paginate(reg, ps2_s("topics:q"), fewer, 4U, 2, ps2_s(token), true, &page, &err));
    CHECK(err.code == FEMU_PS_INVALID_ARGUMENT);
    femu_ps_error_reset(&err);
  }
  femu_ps_registry_free(reg);

  /* `femu_ps_pb_push_endpoint_is_local`: a string shorter than the scheme is not local, and is not read past its
     end (the block is exactly as long as the string, so a sanitizer sees a read of the seventh byte). */
  static const char *const kShort[] = {"", "h", "http:", "http:/", "http:/", "https:"};
  for (size_t i = 0U; i < sizeof(kShort) / sizeof(kShort[0]); i++) {
    size_t len = strlen(kShort[i]);
    uint8_t *exact = malloc(len == 0U ? 1U : len);
    CHECK(exact != NULL);
    memcpy(exact, kShort[i], len);
    CHECK(!femu_ps_pb_push_endpoint_is_local(femu_slice_from_bytes(exact, len)));
    free(exact);
  }
  /* The scheme alone, and a prefix of a local endpoint cut inside the scheme. */
  static const uint8_t kLocal[] = "http://localhost/";
  CHECK(femu_ps_pb_push_endpoint_is_local(femu_slice_from_bytes(kLocal, sizeof(kLocal) - 1U)));
  CHECK(!femu_ps_pb_push_endpoint_is_local(femu_slice_from_bytes(kLocal, 7U)));
  CHECK(femu_ps_pb_push_endpoint_is_local(femu_slice_from_bytes(kLocal, 16U)));
  CHECK(!femu_ps_pb_push_endpoint_is_local(femu_slice_from_bytes(kLocal, 15U)));

  /* `femu_ps_pb_update_snapshot_request_read`: a mask path is a labels path when it is `labels` or starts with
     `labels.`; six-byte and seven-byte paths that are neither are refused. */
  static const struct {
    const char *path;
    bool ok;
  } kPaths[] = {
      {"labels", true},   {"labels.", true},  {"labels.a", true}, {"labelz", false}, {"label.", false},
      {"abels.", false},  {"labels/", false}, {"labelsa", false}, {"labels-", false}, {".labels", false},
      {"xabels.", false}, {"LABELS", false},  {"labels\t", false},
  };
  for (size_t i = 0U; i < sizeof(kPaths) / sizeof(kPaths[0]); i++) {
    ps2_begin();
    femu_ps_pb_msg_t *request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_UPDATE_SNAPSHOT_REQUEST);
    CHECK(request != NULL);
    femu_ps_pb_msg_t *snapshot = femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_UPDATE_SNAPSHOT_REQUEST__SNAPSHOT);
    femu_ps_pb_msg_t *mask = femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_UPDATE_SNAPSHOT_REQUEST__UPDATE_MASK);
    CHECK(snapshot != NULL && mask != NULL);
    CHECK(femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s(kPaths[i].path)));
    femu_slice_t name;
    const femu_ps_attr_t *labels = NULL;
    size_t label_count = 0U;
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    bool ok = femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err);
    if (ok != kPaths[i].ok) fprintf(stderr, "ps4: mask path %zu\n", i);
    CHECK(ok == kPaths[i].ok);
    if (!ok) CHECK(ps3_err_is(&err, FEMU_PS_INVALID_ARGUMENT, "only the labels field can be updated"));
    femu_ps_error_reset(&err);
    ps2_end();
  }
}

/* --- Survivors of the first mutation run over femu_ps_clock.c, femu_ps_delivery.c and femu_ps_publish.c --- */

static void ps4_enqueue_at(ps4_sub_t *sub, const char *id, int64_t publish_nanos) {
  femu_ps_message_t m = ps4_message("x");
  femu_ps_stored_t *stored = femu_ps_stored_new(&m, ps2_s(id), publish_nanos);
  CHECK(stored != NULL);
  PS3_OK(femu_ps_sub_enqueue(sub->state, &sub->config, stored, ps4_at(100), &err));
  femu_ps_stored_release(stored);
}

/* An admission that records the candidates it was shown. */
typedef struct {
  char ids[64];
  size_t count;
} ps4_seen_t;

static bool ps4_admit_record(void *ctx, femu_ps_stored_t *const *candidates, size_t count) {
  ps4_seen_t *seen = ctx;
  size_t at = 0U;
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t id = candidates[i]->message_id;
    CHECK(at + id.len + 2U < sizeof(seen->ids));
    if (i > 0U) seen->ids[at++] = ',';
    memcpy(seen->ids + at, id.ptr, id.len);
    at += id.len;
  }
  seen->ids[at] = '\0';
  seen->count = count;
  return true;
}

static FEMU_TEST_NOINLINE void test_ps_4_mutation_gaps(void) {
  /* Backoff: a 1 ns maximum is a positive bound, and a backoff one below the maximum still doubles up to it. */
  CHECK(femu_ps_retry_backoff(1, 1, 1U) == 1 && femu_ps_retry_backoff(1, 1, 5U) == 1);
  CHECK(femu_ps_retry_backoff(3, 4, 1U) == 3 && femu_ps_retry_backoff(3, 4, 2U) == 4);

  /* The delivery clock remembers a wall reading one nanosecond on, so an equal reading after it adds nothing. */
  femu_ps_delivery_clock_t clock;
  femu_ps_delivery_clock_init(&clock, 0, 100U, true);
  CHECK(femu_ps_delivery_clock_observe(&clock, 0, 101U, true) == 1);
  CHECK(femu_ps_delivery_clock_observe(&clock, 0, 101U, true) == 1);
  CHECK(femu_ps_delivery_clock_offset(&clock) == 1);
  /* An offset of exactly 2^63 reads as the largest offset, never as a negative one. */
  femu_ps_delivery_clock_init(&clock, INT64_MIN, 0U, true);
  CHECK(femu_ps_delivery_clock_observe(&clock, INT64_MIN, 9223372036854775808ULL, true) == 0);
  CHECK(femu_ps_delivery_clock_offset(&clock) == INT64_MAX);

  /* Attribute keys where one is a prefix of the other are stored in key byte order whatever order they came in.
     The byte after the short key in the stored block sorts above the long key's next byte, so a comparison that
     read past the short key would invert the order. */
  static const char *const kOrders[3][3] = {{"ab", "a", NULL}, {"a", "ab", NULL}, {"b", "ab", "a"}};
  static const char *const kValues[3] = {"1", "z", "2"};
  for (size_t o = 0U; o < 3U; o++) {
    femu_ps_attr_t attrs[3];
    size_t n = kOrders[o][2] == NULL ? 2U : 3U;
    for (size_t i = 0U; i < n; i++) attrs[i] = (femu_ps_attr_t){ps2_s(kOrders[o][i]), ps2_s(kValues[i])};
    if (o == 0U) attrs[1].value = ps2_s("z");
    femu_ps_message_t m = ps4_message("d");
    m.attrs = attrs;
    m.attr_count = n;
    femu_ps_stored_t *stored = femu_ps_stored_new(&m, ps2_s("m1"), 0);
    CHECK(stored != NULL && stored->message.attr_count == n);
    CHECK(ps2_slice_is(stored->message.attrs[0].key, "a") && ps2_slice_is(stored->message.attrs[1].key, "ab"));
    if (n == 3U) CHECK(ps2_slice_is(stored->message.attrs[2].key, "b"));
    if (o == 0U) CHECK(ps2_slice_is(stored->message.attrs[0].value, "z"));
    femu_ps_stored_release(stored);
  }

  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS4_S1, PS3_T, &err));

  /* Chosen message ids: "m" twice, with "ma" between them in byte order. The ids share one buffer, so reading past a
     one-byte id sees "z" after the first and "a" after the second. */
  {
    static const char kBuffer[] = "mzma";
    femu_slice_t ids[3] = {femu_slice_from_bytes((const uint8_t *)kBuffer, 1U),
                           femu_slice_from_bytes((const uint8_t *)kBuffer + 2, 2U),
                           femu_slice_from_bytes((const uint8_t *)kBuffer + 2, 1U)};
    femu_ps_message_t ms[3] = {ps4_message("1"), ps4_message("2"), ps4_message("3")};
    /* Every order of the three: a comparison that read past the one-byte ids would order them inconsistently and,
       for some orders, sort the two "m" apart. */
    static const size_t kOrders[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    for (size_t k = 0U; k < 6U; k++) {
      femu_slice_t ordered[3] = {ids[kOrders[k][0]], ids[kOrders[k][1]], ids[kOrders[k][2]]};
      femu_ps_error_t e;
      femu_ps_error_init(&e);
      CHECK(!femu_ps_publish_with_message_ids(reg, ps2_s(PS3_T), ms, ordered, 3U, ps4_s(100), NULL, &e));
      CHECK(ps3_err_is(&e, FEMU_PS_INVALID_ARGUMENT,
                       "a message identifier must be non-empty and unique within one publication"));
      femu_ps_error_reset(&e);
    }
    /* Without the second "m" they are distinct. */
    PS3_OK(femu_ps_publish_with_message_ids(reg, ps2_s(PS3_T), ms, ids, 2U, ps4_s(100), NULL, &err));
    CHECK(ps4_entries(reg, PS3_S) == 2U);
  }

  /* The earliest deadline over subscriptions one nanosecond apart, the later one first in registry order. */
  {
    femu_ps_pull_result_t a = ps4_pull(reg, PS3_S, 10U, femu_ps_times_logical(ps4_s(100) + 1));
    femu_ps_pull_result_t b = ps4_pull(reg, PS4_S1, 10U, femu_ps_times_logical(ps4_s(100)));
    CHECK(a.received_count == 2U && b.received_count == 2U);
    int64_t later = 0;
    int64_t sooner = 0;
    CHECK(femu_ps_sub_next_pull_deadline(ps4_ref(reg, PS3_S).state, ps4_ref(reg, PS3_S).config, ps4_at(100), &later));
    CHECK(femu_ps_sub_next_pull_deadline(ps4_ref(reg, PS4_S1).state, ps4_ref(reg, PS4_S1).config, ps4_at(100),
                                         &sooner));
    CHECK(later == sooner + 1);
    int64_t earliest = 0;
    CHECK(femu_ps_next_deadline(reg, ps4_at(100), &earliest) && earliest == sooner);

    /* Both ids of one frame get the new deadline, the last one too; the same for one deadline over several ids. */
    femu_slice_t *ids = malloc(2U * sizeof(femu_slice_t));
    CHECK(ids != NULL);
    ids[0] = femu_slice_from_bytes((const uint8_t *)a.received[0].ack_id, a.received[0].ack_id_len);
    ids[1] = femu_slice_from_bytes((const uint8_t *)a.received[1].ack_id, a.received[1].ack_id_len);
    uint32_t *seconds = malloc(2U * sizeof(uint32_t));
    CHECK(seconds != NULL);
    seconds[0] = 60U;
    seconds[1] = 60U;
    PS3_OK(femu_ps_modify_ack_deadlines(reg, ps2_s(PS3_S), ids, seconds, 2U, ps4_at(100), &err));
    femu_slice_t *other = malloc(2U * sizeof(femu_slice_t));
    CHECK(other != NULL);
    other[0] = femu_slice_from_bytes((const uint8_t *)b.received[0].ack_id, b.received[0].ack_id_len);
    other[1] = femu_slice_from_bytes((const uint8_t *)b.received[1].ack_id, b.received[1].ack_id_len);
    PS3_OK(femu_ps_modify_ack_deadline(reg, ps2_s(PS4_S1), other, 2U, 60U, ps4_at(100), &err));
    femu_ps_expire_all(reg, ps4_at(130));
    size_t kept = 2U;
    PS3_OK(femu_ps_retain_outstanding_ack_ids(reg, ps2_s(PS3_S), ids, &kept, ps4_at(130), &err));
    CHECK(kept == 2U);
    kept = 2U;
    PS3_OK(femu_ps_retain_outstanding_ack_ids(reg, ps2_s(PS4_S1), other, &kept, ps4_at(130), &err));
    CHECK(kept == 2U);
    free(ids);
    free(seconds);
    free(other);
    femu_ps_pull_result_free(&a);
    femu_ps_pull_result_free(&b);
  }

  /* A negative push minimum reads as zero. */
  femu_ps_set_push_minimum_redelivery_interval(reg, -1);
  CHECK(femu_ps_push_minimum_redelivery_interval(reg) == 0);

  /* A missing subscription is named in the error only when every byte is printable ASCII ('!' to '~'). */
  static const struct {
    const char *name;
    const char *message;
  } kMissing[] = {
      {"projects/p/subscriptions/!x~", "subscription projects/p/subscriptions/!x~ not found"},
      {"projects/p/subscriptions/a b", "subscription not found"},
      {"projects/p/subscriptions/a\x7f", "subscription not found"},
      {"projects/p/subscriptions/a\x1f", "subscription not found"},
      {"projects/p/subscriptions/a\x80", "subscription not found"},
  };
  for (size_t i = 0U; i < sizeof(kMissing) / sizeof(kMissing[0]); i++) {
    femu_ps_error_t e;
    femu_ps_error_init(&e);
    CHECK(!femu_ps_expire_lapsed(reg, ps2_s(kMissing[i].name), ps4_at(100), &e));
    CHECK(ps3_err_is(&e, FEMU_PS_NOT_FOUND, kMissing[i].message));
    femu_ps_error_reset(&e);
  }
  femu_ps_registry_free(reg);

  /* The ack-id index grows while leases are outstanding: the earlier leases stay findable. */
  ps4_sub_t sub;
  ps4_sub_init(&sub);
  for (int i = 1; i <= 12; i++) {
    char id[8];
    snprintf(id, sizeof(id), "m%d", i);
    ps4_enqueue(&sub, id, "x", 100);
  }
  ps4_pull_expect(&sub, 1U, ps4_at(100), "m1", NULL);
  ps4_pull_expect(&sub, 11U, ps4_at(100), "m2,m3,m4,m5,m6,m7,m8,m9,m10,m11,m12", NULL);
  CHECK(femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-1")));
  CHECK(ps4_ack1(&sub, "ack-1") == 1U && ps4_ack1(&sub, "ack-1") == 0U);
  for (int i = 2; i <= 12; i++) {
    char ack[16];
    snprintf(ack, sizeof(ack), "ack-%d", i);
    CHECK(ps4_ack1(&sub, ack) == 1U);
  }
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
  ps4_sub_free(&sub);

  /* Reclaiming acknowledged entries at the byte bound moves the outstanding ones: each is found once. */
  ps4_sub_init(&sub);
  ps4_enqueue(&sub, "m1", "x", 100);
  ps4_enqueue(&sub, "m2", "x", 100);
  ps4_enqueue(&sub, "m3", "x", 100);
  ps4_pull_expect(&sub, 3U, ps4_at(100), "m1,m2,m3", NULL);
  CHECK(ps4_ack1(&sub, "ack-1") == 1U);
  femu_ps_sub_debug_set_retained_bytes(sub.state, FEMU_PS_MAX_RETAINED_BYTES_PER_SUB);
  ps4_enqueue(&sub, "m4", "x", 100);
  CHECK(femu_ps_sub_entry_count(sub.state) == 3U && femu_ps_sub_outstanding_count(sub.state) == 2U);
  CHECK(ps4_ack1(&sub, "ack-3") == 1U && ps4_ack1(&sub, "ack-3") == 0U);
  CHECK(ps4_ack1(&sub, "ack-2") == 1U && ps4_ack1(&sub, "ack-2") == 0U);
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 0U);
  ps4_pull_expect(&sub, 10U, ps4_at(100), "m4", NULL);
  CHECK(ps4_ack1(&sub, "ack-4") == 1U && femu_ps_sub_outstanding_count(sub.state) == 0U);
  ps4_sub_free(&sub);

  /* A reclaim leaves stale copies of moved and dropped entries past the live count. An acknowledged copy there does
     not count as reclaimable room: at the byte bound with nothing acknowledged, the enqueue is refused. */
  ps4_sub_init(&sub);
  ps4_enqueue(&sub, "m1", "x", 100);
  ps4_enqueue(&sub, "m2", "x", 100);
  ps4_enqueue(&sub, "m3", "x", 100);
  ps4_pull_expect(&sub, 3U, ps4_at(100), "m1,m2,m3", NULL);
  CHECK(ps4_ack1(&sub, "ack-2") == 1U && ps4_ack1(&sub, "ack-3") == 1U);
  femu_ps_sub_debug_set_retained_bytes(sub.state, FEMU_PS_MAX_RETAINED_BYTES_PER_SUB);
  ps4_enqueue(&sub, "m4", "x", 100);
  CHECK(femu_ps_sub_entry_count(sub.state) == 2U);
  femu_ps_sub_debug_set_retained_bytes(sub.state, FEMU_PS_MAX_RETAINED_BYTES_PER_SUB);
  {
    femu_ps_message_t m5 = ps4_message("x");
    femu_ps_stored_t *stored = femu_ps_stored_new(&m5, ps2_s("m5"), ps4_s(100));
    CHECK(stored != NULL);
    PS3_FAILS(femu_ps_sub_enqueue(sub.state, &sub.config, stored, ps4_at(100), &err), FEMU_PS_RESOURCE_EXHAUSTED,
              "subscription " PS4_SUB_NAME " retains the maximum of 1073741824 message bytes");
    femu_ps_stored_release(stored);
  }
  CHECK(femu_ps_sub_entry_count(sub.state) == 2U);
  ps4_sub_free(&sub);

  /* A stale outstanding copy past the live count keeps its old deadline; expiring it must not touch the live lease
     whose deadline was extended. */
  ps4_sub_init(&sub);
  ps4_enqueue(&sub, "m1", "x", 100);
  ps4_enqueue(&sub, "m2", "x", 100);
  ps4_enqueue(&sub, "m3", "x", 100);
  ps4_enqueue(&sub, "m4", "x", 100);
  ps4_pull_expect(&sub, 4U, ps4_at(100), "m1,m2,m3,m4", NULL);
  CHECK(ps4_ack1(&sub, "ack-1") == 1U && ps4_ack1(&sub, "ack-2") == 1U);
  femu_ps_sub_debug_set_retained_bytes(sub.state, FEMU_PS_MAX_RETAINED_BYTES_PER_SUB);
  ps4_enqueue(&sub, "m5", "x", 100);
  CHECK(femu_ps_sub_entry_count(sub.state) == 3U && femu_ps_sub_outstanding_count(sub.state) == 2U);
  ps4_modify(&sub, "ack-4", 100U, ps4_at(100));
  femu_ps_sub_expire_deadlines(sub.state, &sub.config, ps4_at(150));
  CHECK(femu_ps_sub_outstanding_count(sub.state) == 1U && femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-4")));
  CHECK(!femu_ps_sub_is_outstanding(sub.state, ps2_s("ack-3")));
  ps4_pull_expect(&sub, 10U, ps4_at(150), "m3,m5", NULL);
  ps4_sub_free(&sub);

  /* The admission sees every candidate of the batch, the last one too, in delivery order. */
  ps4_sub_init(&sub);
  ps4_enqueue(&sub, "m1", "x", 100);
  ps4_enqueue(&sub, "m2", "x", 100);
  ps4_enqueue(&sub, "m3", "x", 100);
  {
    ps4_seen_t seen = {"", 0U};
    femu_ps_pull_options_t options = ps4_options(&sub, 10U);
    options.admit = ps4_admit_record;
    options.admit_ctx = &seen;
    femu_ps_pull_result_t result;
    femu_ps_pull_result_init(&result);
    PS3_OK(femu_ps_sub_pull(sub.state, &sub.config, ps4_at(100), &options, &result, &err));
    CHECK(seen.count == 3U && strcmp(seen.ids, "m1,m2,m3") == 0 && ps4_ids_are(&result, "m1,m2,m3"));
    femu_ps_pull_result_free(&result);
  }
  ps4_sub_free(&sub);

  /* The oldest unacknowledged publish time and the earliest available instant, with the later entry one
     nanosecond earlier than the one before it. */
  ps4_sub_init(&sub);
  ps4_enqueue_at(&sub, "m1", ps4_s(100));
  ps4_enqueue_at(&sub, "m2", ps4_s(100) - 1);
  int64_t oldest = 0;
  CHECK(femu_ps_sub_oldest_unacked_publish_time(sub.state, &oldest) && oldest == ps4_s(100) - 1);
  ps4_pull_expect(&sub, 2U, ps4_at(100), "m1,m2", NULL);
  /* Deadlines one nanosecond apart, the later one first in the log: the shortcut and the full scan agree. */
  ps4_modify(&sub, "ack-1", 10U, femu_ps_times_logical(ps4_s(100) + 1));
  ps4_modify(&sub, "ack-2", 10U, ps4_at(100));
  CHECK(ps4_next_deadline(&sub, ps4_at(100)) == ps4_s(110));
  /* Nacked one nanosecond apart, the later one first: the earliest available instant is the second's. */
  ps4_modify(&sub, "ack-1", 0U, femu_ps_times_logical(ps4_s(200) + 1));
  ps4_modify(&sub, "ack-2", 0U, ps4_at(200));
  int64_t available = 0;
  CHECK(femu_ps_sub_next_available_at(sub.state, &sub.config, &available) && available == ps4_s(200));
  ps4_sub_free(&sub);
}
