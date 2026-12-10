#include "femu_session_scope.h"

/* Red stub: every transition refuses. */
void femu_session_snapshots_clear(femu_session_snapshots_t *snaps) { (void)snaps; }
bool femu_session_epoch(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, char out[FEMU_SESSION_EPOCH_HEX + 1U]) {
  (void)svc; (void)project; (void)tenant; out[0] = '\0';
  return false;
}
bool femu_session_epoch_admits(const femu_services_t *svc, femu_slice_t project, const femu_json_val_t *claims) {
  (void)svc; (void)project; (void)claims;
  return true;
}
bool femu_session_store_enter(femu_services_t *svc, femu_slice_t project, femu_arena_t *arena, femu_session_store_scope_t *scope) {
  (void)svc; (void)project; (void)arena; scope->active = false;
  return true;
}
void femu_session_store_leave(femu_services_t *svc, femu_session_store_scope_t *scope) { (void)svc; (void)scope; }
bool femu_session_is_named(const femu_services_t *svc, femu_slice_t project) { (void)svc; (void)project; return false; }
uint16_t femu_session_scope_reset(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session) {
  (void)svc; (void)reg; (void)session; return 500U;
}
uint16_t femu_session_scope_capture(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name,
                                    const char *clock, bool *out_replaced, size_t *out_retained) {
  (void)svc; (void)reg; (void)session; (void)name; (void)clock; (void)out_replaced; (void)out_retained; return 500U;
}
uint16_t femu_session_scope_restore(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name,
                                    const char **out_clock) {
  (void)svc; (void)reg; (void)session; (void)name; (void)out_clock; return 500U;
}
uint16_t femu_session_scope_drop(femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name, size_t *out_retained) {
  (void)reg; (void)session; (void)name; (void)out_retained; return 500U;
}
uint16_t femu_session_scope_remove(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session) {
  (void)svc; (void)reg; (void)session; return 500U;
}
const femu_session_snapshots_t *femu_session_scope_snapshots(const femu_session_registry_t *reg, femu_slice_t session) {
  (void)reg; (void)session; return NULL;
}
femu_slice_t femu_session_snap_name(const femu_session_snap_t *snap) { (void)snap; return femu_slice_from_bytes(NULL, 0U); }
const char *femu_session_snap_clock(const femu_session_snap_t *snap) { (void)snap; return ""; }
bool femu_session_scope_keep_named(femu_services_t *svc, const femu_cow_btree_t *auth_before, const femu_cow_btree_t *storage_before,
                                   const femu_cow_btree_t *firestore_before) {
  (void)svc; (void)auth_before; (void)storage_before; (void)firestore_before; return true;
}
