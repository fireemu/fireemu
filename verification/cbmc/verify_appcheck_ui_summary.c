/* The public App Check projection borrows registry IDs and exports counts and the ready public key ID. */
#include <assert.h>
#include <stdatomic.h>

/* This single-threaded harness models a published atomic value without the Clang-only atomic builtins. */
#undef atomic_init
#undef atomic_load_explicit
#define atomic_init(object, value) (*(object) = (value))
#define atomic_load_explicit(object, order) (*(object))

#include "../../native/services/femu_appcheck.c"

size_t nondet_size_t(void);
bool nondet_bool(void);

void proof_appcheck_ui_summary(void) {
  ac_project_t projects[2] = {{.id = "a", .number = "1"}, {.id = "b", .number = "2"}};
  char alphabet[] = "a";
  char digits[] = "1";
  ac_app_t apps[2] = {
      {.project = nondet_bool() ? 0U : 1U, .app_id = alphabet, .enabled = nondet_bool(),
       .static_count = nondet_size_t(), .dynamic_count = nondet_size_t()},
      {.project = nondet_bool() ? 0U : 1U, .app_id = digits, .enabled = nondet_bool(),
       .static_count = nondet_size_t(), .dynamic_count = nondet_size_t()},
  };
  size_t count = nondet_size_t();
  __CPROVER_assume(count <= 2U);
  bool ready = nondet_bool();
  femu_appcheck_t ac = {.reg = {.projects = projects, .project_count = 2U, .apps = apps, .app_count = count,
                                .ttl_seconds = FEMU_APPCHECK_DEFAULT_TOKEN_TTL_SECONDS},
                        .kid = "key-id"};
  atomic_init(&ac.key_state, ready ? AC_KEY_READY : (nondet_bool() ? AC_KEY_PREPARING : AC_KEY_FAILED));
  const femu_appcheck_t *registry = nondet_bool() ? &ac : NULL;
  femu_appcheck_summary_t summary = femu_appcheck_summary(registry);
  assert(summary.app_count == (registry ? count : 0U));
  assert(summary.token_ttl_seconds == (registry ? FEMU_APPCHECK_DEFAULT_TOKEN_TTL_SECONDS : 0));
  assert(summary.kid == (registry && ready ? ac.kid : NULL));

  size_t index = nondet_size_t();
  femu_appcheck_app_summary_t view = {0};
  femu_appcheck_app_summary_t *out = nondet_bool() ? &view : NULL;
  bool visible = femu_appcheck_app_summary(registry, index, out);
  assert(visible == (registry != NULL && out != NULL && index < count));
  if (visible) {
    const ac_app_t *app = &apps[index];
    assert(view.app_id == app->app_id);
    assert(view.project_id == projects[app->project].id);
    assert(view.project_number == projects[app->project].number);
    assert(view.enabled == app->enabled);
    assert(view.static_digest_count == app->static_count);
    assert(view.dynamic_token_count == app->dynamic_count);
  } else {
    assert(view.app_id == NULL && view.project_id == NULL && view.project_number == NULL && !view.enabled);
    assert(view.static_digest_count == 0U && view.dynamic_token_count == 0U);
  }
}
