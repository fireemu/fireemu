/* The public App Check projection borrows registry IDs and exports counts and the ready public key ID. */
#include <assert.h>
#include <stdatomic.h>

/* This single-threaded harness models a published atomic value without the Clang-only atomic builtins. */
#undef atomic_init
#undef atomic_load_explicit
#define atomic_init(object, value) (*(object) = (value))
#define atomic_load_explicit(object, order) (*(object))

#define FEMU_SCALAR_SCANS 1
#include "../../native/services/femu_appcheck.c"
#include "../../native/base/femu_utf8.c"

size_t nondet_size_t(void);
bool nondet_bool(void);

void proof_appcheck_ui_summary(void) {
  size_t bytes = nondet_size_t();
  bool project = nondet_bool();
  bool accepted = femu_appcheck_metadata_size(bytes, project);
  assert(accepted == (bytes != 0U && bytes <= (project ? FEMU_APPCHECK_MAX_PROJECT_ID_BYTES : FEMU_APPCHECK_MAX_APP_ID_BYTES)));
  if (accepted && project) assert((uint8_t)bytes == bytes);
  ac_project_t projects[2] = {{.id = "p\0a", .id_len = 3U, .number = "1"}, {.id = "p\0b", .id_len = 3U, .number = "2"}};
  char alphabet[] = "a\0b";
  char digits[] = "1";
  ac_app_t apps[2] = {
      {.project = nondet_bool() ? 0U : 1U, .app_id = alphabet, .app_id_len = 3U, .enabled = nondet_bool(),
       .static_count = nondet_size_t(), .dynamic_count = nondet_size_t()},
      {.project = nondet_bool() ? 0U : 1U, .app_id = digits, .app_id_len = 1U, .enabled = nondet_bool(),
       .static_count = nondet_size_t(), .dynamic_count = nondet_size_t()},
  };
  size_t count = nondet_size_t();
  __CPROVER_assume(count <= 2U);
  bool ready = nondet_bool();
  femu_appcheck_t ac = {.reg = {.projects = projects, .project_count = 2U, .apps = apps, .app_count = count,
                                .ttl_seconds = FEMU_APPCHECK_DEFAULT_TOKEN_TTL_SECONDS},
                        .kid = "key-id"};
  femu_slice_t embedded_zero = femu_slice_from_bytes((const uint8_t *)projects[0].id, 3U);
  assert(!ac_registration_id_ok(&ac.reg, embedded_zero, project));
  ac.reg.metadata_only = true;
  assert(ac_registration_id_ok(&ac.reg, embedded_zero, project));
  const uint8_t invalid[] = {0xffU};
  assert(!ac_registration_id_ok(&ac.reg, femu_slice_from_bytes(invalid, 1U), project));
  assert(ac_project_by_id(&ac.reg, femu_slice_from_cstr("p")) == NULL);
  assert(ac_project_by_id(&ac.reg, femu_slice_from_bytes((const uint8_t *)"p\0b", 3U)) == &projects[1]);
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
    assert(view.app_id_len == app->app_id_len);
    assert(view.project_id_len == projects[app->project].id_len);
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
