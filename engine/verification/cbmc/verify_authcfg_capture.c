/* Distinct projects can have the same app ID. A restore must match both names before publishing a replacement. */
#include <assert.h>
#include <stdatomic.h>

#undef atomic_init
#undef atomic_load_explicit
#define atomic_init(object, value) (*(object) = (value))
#define atomic_load_explicit(object, order) (*(object))
#define FEMU_SCALAR_SCANS 1
#include "../../native/services/femu_appcheck.c"

bool nondet_authcfg_capture(void);

void proof_authcfg_capture(void) {
  ac_project_t projects[2] = {{.id = "p", .id_len = 1U}, {.id = "q", .id_len = 1U}};
  ac_dynamic_token_t one = {.seq = 17U}, two = {.seq = 23U};
  char id[] = "x";
  ac_app_t apps[2] = {
      {.project = 0U, .app_id = id, .app_id_len = 1U, .dynamic = &one, .dynamic_count = 1U},
      {.project = 1U, .app_id = id, .app_id_len = 1U, .dynamic = &two, .dynamic_count = 1U},
  };
  femu_appcheck_t ac = {.served = true, .reg = {.apps = apps, .app_count = 2U, .projects = projects, .project_count = 2U,
                                               .next_debug_token_seq = 24U}};
  const size_t slot = FEMU_APPCHECK_MAX_CAPTURES - 1U;
  assert(!femu_appcheck_capture_dynamic_tokens(&ac, slot + 1U));
  assert(!femu_appcheck_restore_dynamic_tokens(&ac, slot + 1U));
  assert(!femu_appcheck_restore_dynamic_tokens(&ac, slot));
  if (!femu_appcheck_capture_dynamic_tokens(&ac, slot)) {
    assert(!ac.captures[slot].valid && ac.captures[slot].apps == NULL);
    assert(apps[0].dynamic == &one && apps[1].dynamic == &two);
    return;
  }
  assert(ac.captures[slot].valid && ac.captures[slot].app_count == 2U);
  one.seq = 99U;
  two.seq = 98U;
  ac.reg.next_debug_token_seq = 100U;
  apps[0].dynamic = apps[1].dynamic = NULL;
  apps[0].dynamic_count = apps[1].dynamic_count = 0U;
  bool ok = femu_appcheck_restore_dynamic_tokens(&ac, slot);
  assert(ac.reg.next_debug_token_seq == 100U);
  femu_appcheck_drop_dynamic_tokens_capture(&ac, slot);
  assert(!ac.captures[slot].valid && ac.captures[slot].apps == NULL);
  if (ok) {
    assert(apps[0].dynamic_count == 1U && apps[1].dynamic_count == 1U);
    assert(apps[0].dynamic[0].seq == 17U && apps[1].dynamic[0].seq == 23U);
    free(apps[0].dynamic);
    free(apps[1].dynamic);
  } else {
    assert(apps[0].dynamic == NULL && apps[1].dynamic == NULL);
    assert(apps[0].dynamic_count == 0U && apps[1].dynamic_count == 0U);
  }
}

/* A named snapshot charges only the selected project's copied ID, record and dynamic entries. */
void proof_authcfg_named_capture(void) {
  ac_project_t projects[2] = {{.id = "p", .id_len = 1U}, {.id = "q", .id_len = 1U}};
  ac_dynamic_token_t token = {.seq = 7U};
  char id[] = "x";
  ac_app_t apps[2] = {
      {.project = 0U, .app_id = id, .app_id_len = 1U, .dynamic = &token, .dynamic_count = 1U},
      {.project = 1U, .app_id = id, .app_id_len = 1U},
  };
  femu_appcheck_t ac = {.served = true, .reg = {.apps = apps, .app_count = 2U, .projects = projects, .project_count = 2U}};
  bool first = nondet_authcfg_capture();
  femu_slice_t project = femu_slice_from_cstr(first ? "p" : "q");
  femu_appcheck_project_snapshot_t *snapshot = NULL;
  if (!femu_appcheck_capture_project(&ac, project, &snapshot)) {
    assert(snapshot == NULL);
    return;
  }
  assert(snapshot != NULL && snapshot->data.valid && snapshot->data.app_count == 1U);
  assert(snapshot->data.apps[0].project[0] == (first ? 'p' : 'q'));
  assert(snapshot->data.apps[0].count == (first ? 1U : 0U));
  assert(femu_appcheck_project_snapshot_bytes(snapshot) ==
         sizeof(*snapshot) + sizeof(ac_captured_app_t) + 2U + (first ? sizeof(ac_dynamic_token_t) : 0U));
  token.seq = 99U;
  if (first) assert(snapshot->data.apps[0].tokens[0].seq == 7U);
  femu_appcheck_project_snapshot_destroy(snapshot);
}

/* Refresh consumes the stage, resets the selected counter and preserves dynamic registrations and foreign observations. */
void proof_authcfg_session_refresh(void) {
  ac_project_t projects[2] = {
      {.id = "p", .id_len = 1U, .generation = nondet_authcfg_capture() ? UINT64_MAX : 8U, .jti_counter = 12U},
      {.id = "q", .id_len = 1U, .generation = 7U, .jti_counter = 9U},
  };
  uint64_t generation = projects[0].generation;
  ac_dynamic_token_t token = {.seq = 41U};
  ac_app_t app = {.project = 0U, .dynamic = &token, .dynamic_count = 1U};
  ac_observed_project_t observed[2] = {{.project = "p"}, {.project = "q", .touched = 13U}};
  femu_appcheck_t ac = {.served = true, .observed = observed, .observed_count = 2U,
                        .reg = {.apps = &app, .app_count = 1U, .projects = projects, .project_count = 2U}};
  femu_appcheck_project_restore_t *stage = NULL;
  assert(femu_appcheck_prepare_session_transition(NULL, femu_slice_from_cstr("p"), &stage) && stage == NULL);
  assert(!femu_appcheck_prepare_session_transition(&ac, femu_slice_from_cstr(""), &stage) && stage == NULL);
  assert(femu_appcheck_prepare_session_transition(&ac, femu_slice_from_cstr("r"), &stage) && stage == NULL);
  stage = calloc(1U, sizeof(*stage));
  if (stage == NULL) return;
  stage->copy.project[0] = 'p';
  stage->rotate = true;
  stage->epoch[0] = 6U;
  stage->epoch[15] = 5U;
  femu_appcheck_commit_session_refresh(&ac, stage);
  assert(projects[0].generation == (generation == UINT64_MAX ? 0U : 9U));
  assert(projects[0].jti_counter == 0U && projects[0].epoch[0] == 6U && projects[0].epoch[15] == 5U);
  assert(projects[1].generation == 7U && projects[1].jti_counter == 9U);
  assert(ac.observed_count == 1U && observed[0].project[0] == 'q' && observed[0].touched == 13U);
  assert(app.dynamic == &token && app.dynamic_count == 1U && token.seq == 41U);
}
