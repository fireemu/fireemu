/* Scope capture of one topic, with a symbolic owner decision, incarnation and allocations. */
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memset

#include "../../native/pubsub/femu_ps_registry.c"

#define fail_oom snapshot_fail_oom
#define slice_eq snapshot_slice_eq
#include "../../native/pubsub/femu_ps_snapshot.c"
#undef slice_eq
#undef fail_oom

bool nondet_bool(void);
uint64_t nondet_u64(void);

/* The broker model covers an empty registry, as this fixture contains no subscriptions or snapshots. */
void femu_ps_broker_init(femu_ps_broker_t *broker, uint64_t seed) {
  assert(seed == 0U);
  *broker = (femu_ps_broker_t){0};
}

void femu_ps_broker_reset(femu_ps_broker_t *broker) { assert(broker->project_numbers == NULL); }
void femu_ps_broker_free(femu_ps_broker_t *broker) { assert(broker->project_numbers == NULL); }

#include "../../native/pubsub/femu_ps_error.c"

static bool select_own_topic(void *ctx, femu_slice_t project) {
  assert(project.len == 1U && project.ptr[0] == 'p');
  return *(const bool *)ctx;
}

void proof_ps_scope_registry_capture(void) {
  const uint8_t name[] = "projects/p/topics/sample";
  const uint64_t incarnation = nondet_u64();
  bool selected = nondet_bool();
  topic_entry_t topic = {.view = {.name = femu_slice_from_bytes(name, sizeof(name) - 1U), .incarnation = incarnation},
                         .project = femu_slice_from_bytes(name + 9U, 1U)};
  void *items[] = {&topic};
  femu_ps_registry_t source = {.topics = {.items = items, .count = 1U, .cap = 1U}};
  femu_ps_error_t error = {0};
  femu_ps_scope_snapshot_t *capture = femu_ps_registry_capture_scope(&source, select_own_topic, &selected, &error);
  assert(source.topics.count == 1U && items[0] == &topic && topic.view.incarnation == incarnation);
  if (capture == NULL) {
    assert(error.code == FEMU_PS_RESOURCE_EXHAUSTED && error.out_of_memory);
    if (error.message != NULL) {
      assert(error.message_len == sizeof("out of memory") - 1U);
      assert(memcmp(error.message, "out of memory", sizeof("out of memory")) == 0);
    } else {
      assert(error.message_len == 0U);
    }
    femu_ps_error_reset(&error);
    return;
  }
  assert(error.code == FEMU_PS_OK && !error.out_of_memory);
  assert(capture->registry != &source);
  assert(capture->registry->topics.count == (selected ? 1U : 0U));
  assert(femu_ps_scope_snapshot_retained_bytes(capture) == (selected ? 311U : 0U));
  if (selected) {
    topic_entry_t *saved = capture->registry->topics.items[0];
    assert(saved != &topic && saved->view.name.ptr != name);
    assert(saved->view.incarnation == incarnation);
    assert(saved->view.name.len == sizeof(name) - 1U);
    assert(saved->project.ptr == saved->view.name.ptr + 9U && saved->project.len == 1U);
    assert(saved->project.ptr[0] == 'p');
    saved->view.incarnation = ~incarnation;
    assert(topic.view.incarnation == incarnation);
  }
  femu_ps_scope_snapshot_free(capture);
}

static bool select_project(void *ctx, femu_slice_t project) {
  (void)ctx;
  return project.ptr[0] == 'p';
}

/* The real stage index keeps the foreign pointer and puts the retired entry outside the final visible prefix. */
void proof_ps_scope_registry_merge(void) {
  const unsigned char p[] = "p", f[] = "f";
  const unsigned char a[] = "a", b[] = "b", c[] = "c";
  bool first = nondet_bool();
  topic_entry_t retired = {.view = {.name = femu_slice_from_bytes(a, 1U)}, .project = femu_slice_from_bytes(p, 1U)};
  topic_entry_t foreign = {.view = {.name = femu_slice_from_bytes(b, 1U)}, .project = femu_slice_from_bytes(f, 1U)};
  topic_entry_t restored = {.view = {.name = femu_slice_from_bytes(first ? a : c, 1U)},
                            .project = femu_slice_from_bytes(p, 1U)};
  void *live_items[] = {&retired, &foreign};
  void *saved_items[] = {&restored};
  vec_t live = {.items = live_items, .count = 2U, .cap = 2U};
  vec_t saved = {.items = saved_items, .count = 1U, .cap = 1U};
  vec_t next = {0};
  size_t removed = 0U;
  femu_ps_error_t error = {0};
  bool ok = scope_merge_vector(&next, &live, &saved, topic_owner_key, topic_key,
                               (scope_selection_t){select_project, NULL}, &removed, 2U, "topics", &error);
  assert(live_items[0] == &retired && live_items[1] == &foreign && saved_items[0] == &restored);
  if (ok) {
    assert(next.count == 2U && removed == 1U);
    assert(next.items[0] == (first ? &restored : &foreign));
    assert(next.items[1] == (first ? &foreign : &restored));
    assert(next.items[2] == &retired);
  } else {
    assert(error.code == FEMU_PS_RESOURCE_EXHAUSTED && error.out_of_memory);
    if (error.message != NULL) {
      assert(error.message_len == sizeof("out of memory") - 1U);
      assert(memcmp(error.message, "out of memory", sizeof("out of memory")) == 0);
    } else {
      assert(error.message_len == 0U);
    }
    femu_ps_error_reset(&error);
    assert(next.items == NULL && next.count == 0U && removed == 0U);
  }
  free(next.items);
}
