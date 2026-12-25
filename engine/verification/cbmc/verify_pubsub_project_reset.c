/* Two sorted topics and one subscription. Both selection bits, the consumer and the source are independent. */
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

/* The subscription has no delivery state in this fixture. */
void femu_ps_sub_state_free(femu_ps_sub_state_t *state) { assert(state == NULL); }

static bool reset_selected(void *ctx, femu_slice_t project) {
  assert(project.len == 1U && (project.ptr[0] == 'a' || project.ptr[0] == 'b'));
  return ((const bool *)ctx)[project.ptr[0] == 'b'];
}

void proof_pubsub_project_reset(void) {
  bool selected[2] = {nondet_bool(), nondet_bool()};
  bool owner = nondet_bool();
  bool source = nondet_bool();
  const uint8_t keys[] = {'a', 'b'};
  topic_entry_t *first = calloc(1U, sizeof(*first));
  topic_entry_t *last = calloc(1U, sizeof(*last));
  sub_entry_t *sub = calloc(1U, sizeof(*sub));
  if (first == NULL || last == NULL || sub == NULL) {
    free(first);
    free(last);
    free(sub);
    return;
  }

  first->project = first->view.name = femu_slice_from_bytes(keys, 1U);
  last->project = last->view.name = femu_slice_from_bytes(keys + 1U, 1U);
  sub->project = femu_slice_from_bytes(keys + owner, 1U);
  sub->view.config.topic = femu_slice_from_bytes(keys + source, 1U);
  sub->attached = true;
  void *topics[] = {first, last};
  void *subs[] = {sub};
  femu_ps_registry_t reg = {.topics = {.items = topics, .count = 2U, .cap = 2U},
                            .subs = {.items = subs, .count = 1U, .cap = 1U}};
  bool ok = femu_ps_registry_clear_projects_where(&reg, reset_selected, selected);
  assert(ok);
  assert(reg.topics.count == (selected[0] ? 0U : 1U) + (selected[1] ? 0U : 1U));
  if (!selected[0]) assert(topics[0] == first && first->view.name.ptr == keys);
  if (!selected[1]) assert(topics[reg.topics.count - 1U] == last && last->view.name.ptr == keys + 1U);
  assert(reg.subs.count == (selected[owner] ? 0U : 1U));
  if (!selected[owner]) {
    assert(subs[0] == sub && sub->attached == !selected[source]);
    if (selected[source]) {
      assert(sub->view.config.topic.len == sizeof(FEMU_PS_DELETED_TOPIC) - 1U);
      assert(memcmp(sub->view.config.topic.ptr, FEMU_PS_DELETED_TOPIC, sizeof(FEMU_PS_DELETED_TOPIC) - 1U) == 0);
    } else {
      assert(sub->view.config.topic.len == 1U && sub->view.config.topic.ptr == keys + source);
    }
    sub_free(sub);
  }
  if (!selected[0]) topic_free(first);
  if (!selected[1]) topic_free(last);
}
