#include "femu_cow_btree.h"
#ifndef C2PULSE
#include "femu_session_pubsub.h"
#include "femu_snapshot_bytes.h"
#include "femu_scope_epoch.h"
#include "femu_scope_keys.h"
#include "femu_scope_stage.h"
#include "femu_scope_snapshots.h"
#include "femu_storage_bytes_order.h"
#include "femu_svc_same.h"
#include "femu_svc_text_out.h"
#include "femu_tx_pal.h"

#include <stdlib.h>
#include <string.h>

#include "femu_appcheck.h"
#include "femu_firestore_admin.h"
#include "femu_auth_internal.h"
#include "femu_auth_text_scan.h"
#include "femu_crypto.h"
#include "femu_session_registry.h"
#include "femu_fault_plan.h"
#include "femu_rtdb_rest.h"
#include "femu_text_catalog.h"
#endif

typedef struct femu_session_snap {
  char name[65U];
  size_t name_len;
  char clock[64];
  femu_cow_btree_t trees[3]; /* views of the session's Auth store and of the Cloud Storage and Firestore trees */
  uint64_t bytes;
  uint64_t token_serial;
  struct femu_rules_snapshot *rules;
  struct femu_fs_timeline *fs_timelines;
  struct femu_appcheck_project_snapshot *appcheck;
  struct femu_fault_plan *faults;
  struct femu_ps_scope_snapshot *pubsub;
  struct femu_rtdb_snapshot *rtdb;
  struct femu_fs_admin *fs_admin; /* databases, indexes, field configuration and TTL policies */
  struct femu_fs_text_catalog *fs_text;
} femu_session_snap_t;

femu_slice_t femu_session_snap_name(const femu_session_snap_t *snap)
  _ensures(return.len == snap->name_len && return.ptr == (const uint8_t *)_inline_pulse($(snap) +! struct_femu_session_snap_offsetof_name))
{
  return (femu_slice_t){(const uint8_t *)snap->name, snap->name_len};
}

const char *femu_session_snap_clock(const femu_session_snap_t *snap)
  _ensures(return == (const char *)_inline_pulse($(snap) +! struct_femu_session_snap_offsetof_clock))
{
  return snap->clock;
}

uint64_t femu_session_snap_bytes(const femu_session_snap_t *snap)
  _ensures(return == snap->bytes)
{
  return snap->bytes;
}

bool femu_session_snap_has_appcheck(const femu_session_snap_t *snap)
  _ensures(return == (snap->appcheck != NULL))
{
  return snap->appcheck != NULL;
}

#ifndef C2PULSE
struct femu_rtdb_snapshot *femu_session_snap_rtdb(const femu_session_snap_t *snap) {
  return snap != NULL ? snap->rtdb : NULL;
}

void femu_session_snap_attach_rtdb(femu_session_snap_t *snap, struct femu_rtdb_snapshot *rtdb, uint64_t bytes) {
  if (snap == NULL) {
    femu_rtdb_snapshot_destroy(rtdb);
    return;
  }
  femu_rtdb_snapshot_destroy(snap->rtdb);
  snap->rtdb = rtdb;
  snap->bytes = scope_bytes_add(snap->bytes, bytes);
}
_Static_assert(sizeof(((femu_session_snap_t *)0)->name) == FEMU_SESSION_SNAPSHOT_NAME_MAX + 1U, "Snapshot names include their terminator.");

_Static_assert(FEMU_SESSION_SNAPSHOT_NAME_MAX == 64U && FEMU_SESSION_SNAPSHOTS_MAX == 16U, "Snapshot name and slot limits.");
_Static_assert(FEMU_SESSION_SNAPSHOT_BYTES_MAX == 1073741824ULL, "Snapshot byte budget.");
_Static_assert(FEMU_SESSION_TREE_AUTH == 0 && FEMU_SESSION_TREE_STORAGE == 1 && FEMU_SESSION_TREE_FIRESTORE == 2, "Tree numbers used by the staging policy.");
_Static_assert(FEMU_JSON_STRING == 4 && FEMU_SESSION_EPOCH_HEX == 64U && FEMU_SHA256_DIGEST_BYTES == 32U, "Epoch claims use 64 hexadecimal digits.");

static femu_session_registry_t *scope_registry(const femu_services_t *svc) {
  /* The profile borrows the server's registry; the service owns it for the request (single-threaded). */
  return (femu_session_registry_t *)(uintptr_t)svc->profile.auth_sessions;
}

static void snap_free(femu_session_snap_t *snap) {
  if (snap == NULL) return;
  for (size_t i = 0U; i < 3U; i++) femu_btree_destroy(&snap->trees[i]);
  femu_fs_timeline_list_destroy(snap->fs_timelines);
  rules_snapshot_free(snap->rules);
  femu_appcheck_project_snapshot_destroy(snap->appcheck);
  femu_fault_destroy(snap->faults);
  femu_ps_scope_snapshot_free(snap->pubsub);
  femu_rtdb_snapshot_destroy(snap->rtdb);
  femu_fs_admin_destroy(snap->fs_admin);
  femu_fs_text_catalog_release(snap->fs_text);
  free(snap);
}

void femu_session_snapshots_clear(femu_session_snapshots_t *snaps) {
  for (size_t i = 0U; i < snaps->count; i++) snap_free(snaps->items[i]);
  memset(snaps, 0, sizeof(*snaps));
}

/* --- The lifecycle epoch --- */

bool femu_session_is_named(const femu_services_t *svc, femu_slice_t project) {
  const femu_session_registry_t *reg = scope_registry(svc);
  uint64_t serial;
  return reg != NULL && femu_sessions_named_serial(reg, project, &serial, NULL);
}

/* The longest tenant ID an epoch is derived for: a longer one names no tenant this build makes. */
#define SCOPE_EPOCH_TENANT_MAX 128U

bool femu_session_epoch(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, bool token, char out[FEMU_SESSION_EPOCH_HEX + 1U]) {
  out[0] = '\0';
  const femu_session_registry_t *reg = scope_registry(svc);
  uint64_t serial, restored;
  size_t tenant_at, serial_at;
  size_t n = femu_scope_epoch_layout(project.len, tenant.len, &tenant_at, &serial_at);
  if (!reg || !n || !femu_sessions_named_serial(reg, project, &serial, &restored)) return false;
  serial = femu_scope_token_serial(token, serial, restored);
  /* HMAC(secret, label NUL project NUL tenant NUL serial-big-endian). */
  static const char kLabel[] = "femu-session-epoch";
  uint8_t msg[sizeof(kLabel) + FEMU_SESSION_ID_MAX + 1U + SCOPE_EPOCH_TENANT_MAX + 1U + 8U] = {0};
  _Static_assert(sizeof(kLabel) == 19U && FEMU_SESSION_ID_MAX == 63U && SCOPE_EPOCH_TENANT_MAX == 128U && sizeof(msg) == 220U, "Epoch input layout.");
  memcpy(msg, kLabel, sizeof(kLabel));
  if (project.len) memcpy(msg + sizeof(kLabel), project.ptr, project.len);
  if (tenant.len) memcpy(msg + tenant_at, tenant.ptr, tenant.len);
  femu_tx_pack_u64_be(msg + serial_at, serial);
  uint8_t mac[FEMU_SHA256_DIGEST_BYTES];
  if (!femu_hmac_sha256_ok(svc->jwt_secret, femu_slice_from_bytes(msg, n), mac)) return false;
  femu_svc_hex(mac, sizeof(mac), (uint8_t *)out);
  out[FEMU_SESSION_EPOCH_HEX] = '\0';
  return true;
}

bool femu_session_epoch_value_admits(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, const femu_json_val_t *epoch) {
  const femu_session_registry_t *reg = scope_registry(svc);
  /* No registry: no session was ever registered, and no token of this process names an epoch to judge. */
  if (reg == NULL || femu_slice_eq(project, femu_slice_from_cstr(femu_sessions_default_project(reg)))) return true;
  char expected[FEMU_SESSION_EPOCH_HEX + 1U];
  bool current = femu_session_epoch(svc, project, tenant, true, expected);
  bool named = !current && !epoch && femu_session_is_named(svc, project);
  uint32_t kind = current && epoch ? epoch->kind : FEMU_JSON_NULL;
  size_t length = kind == FEMU_JSON_STRING ? epoch->u.str_val.len : 0U;
  uint32_t action = femu_scope_epoch_claim(current, named, epoch != NULL, kind, length);
  if (action != SCOPE_EPOCH_COMPARE) return action == SCOPE_EPOCH_ACCEPT;
  return femu_svc_same(epoch->u.str_val.ptr, length, (const uint8_t *)expected, FEMU_SESSION_EPOCH_HEX);
}

bool femu_session_epoch_admits(const femu_services_t *svc, femu_slice_t project, const femu_json_val_t *claims) {
  /* Object lookup already treats a missing or non-object parent as absent. */
  const femu_json_val_t *fb = femu_json_object_get(claims, femu_slice_from_cstr("firebase"));
  const femu_json_val_t *epoch = femu_json_object_get(fb, femu_slice_from_cstr("fireemu_session_epoch"));
  const femu_json_val_t *tenant = femu_json_object_get(fb, femu_slice_from_cstr("tenant"));
  femu_slice_t tenant_id = tenant != NULL && tenant->kind == FEMU_JSON_STRING ? tenant->u.str_val : femu_slice_from_bytes(NULL, 0U);
  return femu_session_epoch_value_admits(svc, project, tenant_id, epoch);
}

/* --- `store_for` --- */

bool femu_session_store_enter(femu_services_t *svc, femu_slice_t project, femu_arena_t *arena, femu_session_store_scope_t *scope) {
  const femu_session_registry_t *reg = scope_registry(svc);
  uint64_t serial, restored;
  bool named = reg && femu_sessions_named_serial(reg, project, &serial, &restored);
  scope->restored_tokens = named && restored != 0U;
  femu_cow_btree_t tree;
  bool opened = named && auth_project_build_store(svc, project, arena, &tree);
  bool ok = femu_scope_store_switch(named, opened, &scope->active);
  if (scope->active) {
    scope->daemon_store = svc->auth_store;
    svc->auth_store = tree;
  }
  return ok;
}

void femu_session_store_leave(femu_services_t *svc, femu_session_store_scope_t *scope) {
  if (!scope->active) return;
  femu_cow_btree_t tree = svc->auth_store;
  svc->auth_store = scope->daemon_store;
  scope->active = false;
  femu_btree_destroy(&tree);
}

/* --- What a session owns in each tree --- */

/* A selection of keys of one tree: one project's (`project` set), or every named session's (`project` empty). */
typedef struct {
  femu_session_tree_t tree;
  const femu_session_registry_t *reg;
  femu_slice_t project;
} scope_sel_t;

static bool sel_match(const scope_sel_t *sel, femu_slice_t key) {
  if (sel->tree == FEMU_SESSION_TREE_AUTH) return true;
  /* Firestore names the project directly. Storage names a bucket whose owner the registry supplies. */
  bool firestore = sel->tree == FEMU_SESSION_TREE_FIRESTORE;
  size_t start, end;
  if (!femu_scope_owner(key.ptr, key.len, firestore, &start, &end)) return false;
  femu_slice_t segment = femu_slice_from_bytes(key.ptr + start, end - start);
  femu_slice_t project = firestore ? segment : femu_slice_from_cstr(femu_sessions_project_of_bucket(sel->reg, segment));
  if (sel->project.len > 0U) return femu_slice_eq(project, sel->project);
  uint64_t serial;
  return femu_sessions_named_serial(sel->reg, project, &serial, NULL);
}

typedef struct {
  const femu_session_registry_t *reg;
  const femu_slice_t *project; /* NULL: the daemon's own session */
} upload_owner_t;

static bool upload_owned(void *ctx, femu_slice_t bucket) {
  const upload_owner_t *owner = ctx;
  femu_slice_t project = femu_slice_from_cstr(femu_sessions_project_of_bucket(owner->reg, bucket));
  if (owner->project != NULL) return femu_slice_eq(project, *owner->project);
  uint64_t serial;
  return !femu_sessions_named_serial(owner->reg, project, &serial, NULL);
}

void femu_session_scope_clear_uploads(femu_services_t *svc, const femu_slice_t *project) {
  upload_owner_t owner = {scope_registry(svc), project};
  if (owner.reg != NULL) femu_storage_clear_uploads_of(svc, upload_owned, &owner);
  else if (project == NULL) femu_storage_clear_uploads(svc); /* no registry: every bucket is the daemon's */
}

typedef struct {
  const scope_sel_t *sel;
  const femu_cow_btree_t *attachment_source;
  femu_arena_t *arena;
  femu_slice_t *keys;
  size_t count, cap;
  uint64_t bytes;
  bool failed;
} scope_keys_t;

static bool scope_keys_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  scope_keys_t *k = (scope_keys_t *)ctx;
  if (!sel_match(k->sel, key)) return true;
  size_t cap;
  if (key.len == SIZE_MAX || !femu_scope_reserve(k->count, k->cap, SIZE_MAX / sizeof(*k->keys), &cap)) {
    k->failed = true;
    return false;
  }
  if (cap != k->cap) {
    femu_slice_t *keys = (femu_slice_t *)femu_arena_alloc(k->arena, cap * sizeof(*keys));
    if (keys == NULL) {
      k->failed = true;
      return false;
    }
    if (k->count > 0U) memcpy(keys, k->keys, k->count * sizeof(*keys));
    k->keys = keys;
    k->cap = cap;
  }
  uint8_t *copy = (uint8_t *)femu_arena_alloc(k->arena, key.len + 1U);
  if (copy == NULL) {
    k->failed = true;
    return false;
  }
  if (key.len > 0U) memcpy(copy, key.ptr, key.len);
  k->keys[k->count++] = femu_slice_from_bytes(copy, key.len);
  uint64_t charge = scope_bytes_add(key.len, val.len);
  femu_btree_attachment_t *attachment;
  if (k->attachment_source != NULL &&
      femu_btree_get_attached(k->attachment_source, key, NULL, &attachment) && attachment != NULL) {
    charge = scope_bytes_add(charge, attachment->retained_bytes);
  }
  k->bytes = scope_bytes_add(k->bytes, charge);
  return true;
}

/* The keys of `tree` the selection holds (into the arena). The Firestore selection of one project scans its range
 * only. */
static bool scope_collect(const femu_cow_btree_t *tree, const scope_sel_t *sel, femu_arena_t *arena, scope_keys_t *out) {
  memset(out, 0, sizeof(*out));
  out->sel = sel;
  if (sel->tree == FEMU_SESSION_TREE_STORAGE) out->attachment_source = tree;
  out->arena = arena;
  if (tree == NULL) return true;
  femu_range_bound_t from = {FEMU_BOUND_UNBOUNDED, femu_slice_from_bytes(NULL, 0U)};
  femu_range_bound_t to = from;
  uint8_t lo[16U + FEMU_SESSION_ID_MAX], hi[16U + FEMU_SESSION_ID_MAX];
  size_t separator;
  size_t limit = femu_scope_range(sel->tree == FEMU_SESSION_TREE_FIRESTORE, sel->project.len, &separator);
  if (limit) {
    static const char family[] = "projects/";
    _Static_assert(sizeof(family) == 10U && sizeof(lo) >= 73U, "Firestore project scan keys.");
    memcpy(lo, family, sizeof(family) - 1U);
    memcpy(lo + sizeof(family) - 1U, sel->project.ptr, sel->project.len);
    memcpy(hi, lo, separator);
    lo[separator] = (uint8_t)'/';
    hi[separator] = (uint8_t)'0';
    from.kind = FEMU_BOUND_INCLUDED;
    from.key = femu_slice_from_bytes(lo, limit);
    to.kind = FEMU_BOUND_EXCLUDED;
    to.key = femu_slice_from_bytes(hi, limit);
  }
  (void)femu_btree_range_scan(tree, from, to, false, 0U, 0U, scope_keys_cb, out);
  return !out->failed;
}

/* Insert only the selected values and share their attachments by reference. */
static bool scope_copy_keys(const femu_cow_btree_t *from, femu_cow_btree_t *into, const scope_keys_t *keys) {
  for (size_t i = 0U; i < keys->count; i++) {
    femu_slice_t val;
    femu_btree_attachment_t *attachment;
    if (!femu_btree_get_attached(from, keys->keys[i], &val, &attachment) ||
        femu_btree_upsert_attached(into, keys->keys[i], val, attachment, NULL) != FEMU_STORE_OK) {
      return false;
    }
  }
  return true;
}

/* `into` with the selection's keys made `from`'s (`NULL`: none). `into` is a staged tree; `false` when out of
 * memory (the caller then drops it). */
static bool scope_replace(const femu_cow_btree_t *from, femu_cow_btree_t *into, const scope_sel_t *sel, femu_arena_t *arena) {
  scope_keys_t old_keys, new_keys;
  if (!scope_collect(into, sel, arena, &old_keys) || !scope_collect(from, sel, arena, &new_keys)) return false;
  for (size_t i = 0U; i < old_keys.count; i++) {
    if (femu_btree_remove(into, old_keys.keys[i], NULL) != FEMU_STORE_OK) return false;
  }
  return scope_copy_keys(from, into, &new_keys);
}

static femu_cow_btree_t *scope_live(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t project, femu_session_tree_t t) {
  if (t == FEMU_SESSION_TREE_AUTH) return femu_sessions_auth_store(reg, project);
  return t == FEMU_SESSION_TREE_STORAGE ? &svc->storage_store : svc->firestore_store;
}

/* `staged` (a fork of the session's Auth store) with what a reset drops removed. */
static bool scope_reset_auth(const femu_services_t *svc, femu_slice_t project, femu_cow_btree_t *staged, femu_arena_t *arena) {
  scope_sel_t all = {FEMU_SESSION_TREE_AUTH, NULL, femu_slice_from_bytes(NULL, 0U)};
  scope_keys_t keys;
  if (!scope_collect(staged, &all, arena, &keys)) return false;
  bool unset = femu_profile_effective_mfa_state(&svc->profile) == FEMU_MFA_STATE_UNSET;
  for (size_t i = 0U; i < keys.count; i++) {
    femu_slice_t key = keys.keys[i];
    if (!femu_scope_keep_auth(key.ptr, key.len, unset) && femu_btree_remove(staged, key, NULL) != FEMU_STORE_OK) return false;
  }
  return femu_auth_restore_authorized_domains_seed(svc, staged) &&
         femu_auth_seed_tenants(svc, project, staged, svc->auth_seed_clock_ns, arena) &&
         femu_auth_seed_providers(svc, staged, arena);
}

typedef enum { SCOPE_RESET, SCOPE_RESTORE, SCOPE_REMOVE } scope_change_t;
_Static_assert(SCOPE_RESET == 0 && SCOPE_RESTORE == 1 && SCOPE_REMOVE == 2, "Staging operations.");

/* Makes the session's part of the three trees what `change` says, all or none: emptied but for the Auth
 * configuration (`SCOPE_RESET`), what it is in `views` (`SCOPE_RESTORE`), or emptied (`SCOPE_REMOVE`, whose Auth
 * store goes with the session's row). */
static bool scope_put_back(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t project, scope_change_t change,
                           const femu_cow_btree_t *views) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return false;
  femu_cow_btree_t staged[3];
  bool forked[3] = {false, false, false};
  bool ok = true;
  for (size_t t = 0U; t < 3U; t++) {
    femu_cow_btree_t *live = scope_live(svc, reg, project, (femu_session_tree_t)t);
    uint32_t action = femu_scope_stage((uint32_t)t, change, live != NULL);
    if (action == SCOPE_SKIP) continue;
    femu_btree_fork_view(action == SCOPE_RESTORE_AUTH ? &views[t] : live, &staged[t]);
    forked[t] = true;
    if (action == SCOPE_RESET_AUTH || action == SCOPE_RESTORE_AUTH) {
      if (action == SCOPE_RESTORE_AUTH) {
        ok = ok && auth_saml_config_copy(live, &staged[t]) && auth_tenant_restore_providers(live, &staged[t]) &&
             auth_oidc_and_didp_config_drop(&staged[t]) && auth_oidc_and_didp_config_copy(live, &staged[t]);
      } else {
        ok = ok && scope_reset_auth(svc, project, &staged[t], &arena);
      }
      continue;
    }
    scope_sel_t sel = {(femu_session_tree_t)t, reg, project};
    ok = ok && scope_replace(action == SCOPE_RESTORE_SHARED ? &views[t] : NULL, &staged[t], &sel, &arena);
  }
  for (size_t t = 0U; t < 3U; t++) {
    uint32_t action = femu_scope_publish(forked[t], ok);
    if (action == SCOPE_UNTOUCHED) continue;
    if (action == SCOPE_ADOPT) {
      femu_btree_adopt_fork(scope_live(svc, reg, project, (femu_session_tree_t)t), &staged[t]);
    } else {
      femu_btree_destroy(&staged[t]);
    }
  }
  femu_arena_destroy(&arena);
  if (ok) {
    femu_session_scope_clear_uploads(svc, &project); /* no upload of before commits an object into what replaces it */
    femu_services_replace_project(svc, project); /* reads and transactions of before see no more of it */
  }
  return ok;
}

/* --- The transitions --- */

/* The project of the named session `session`: 404 when there is none, 400 for the daemon's own. */
static uint16_t scope_project(const femu_session_registry_t *reg, femu_slice_t session, femu_slice_t *out) {
  const char *project = reg ? femu_sessions_project(reg, session) : NULL;
  uint16_t status = femu_scope_project_status(project != NULL, project && !strcmp(project, femu_sessions_default_project(reg)));
  if (status == 200U) *out = femu_slice_from_cstr(project);
  return status;
}

bool femu_session_default_owns(void *ctx, femu_slice_t project) {
  return !femu_session_is_named(ctx, project);
}

static bool scope_owns_project(void *ctx, femu_slice_t project) {
  return femu_slice_eq(*(const femu_slice_t *)ctx, project);
}

uint16_t femu_session_scope_reset(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session) {
  femu_slice_t project;
  uint16_t st = scope_project(reg, session, &project);
  if (st != 200U) return st;
  femu_fs_text_catalog_t *text;
  if (!femu_text_catalog_prepare_reset(svc, scope_owns_project, &project, &text)) return 500U;
  femu_appcheck_project_restore_t *appcheck = NULL;
  if (!femu_appcheck_prepare_session_transition(svc->appcheck, project, &appcheck) ||
      !scope_put_back(svc, reg, project, SCOPE_RESET, NULL)) {
    femu_appcheck_project_restore_destroy(appcheck);
    femu_fs_text_catalog_release(text);
    return 500U;
  }
  femu_text_catalog_publish(svc, text);
  femu_fs_admin_reset(svc->fs_admin, scope_owns_project, &project);
  femu_fs_timeline_replace(svc, &project, NULL, true);
  femu_appcheck_commit_session_refresh(svc->appcheck, appcheck);
  (void)femu_sessions_advance(reg, session, 0U);
  return 200U;
}

bool femu_session_snap_name_ok(femu_slice_t name) {
  return femu_auth_prefixed_id_ok(name.ptr, name.len, (const uint8_t *)"", 0U, FEMU_SESSION_SNAPSHOT_NAME_MAX);
}

/* The index of `name` in the sorted list, or where it goes (`*found` says which). */
static size_t snap_find(const femu_session_snapshots_t *snaps, femu_slice_t name, bool *found) {
  *found = false;
  size_t at = 0U;
  while (at < snaps->count) {
    femu_slice_t candidate = femu_session_snap_name(snaps->items[at]);
    int order = femu_storage_bytes_cmp(candidate.ptr, candidate.len, name.ptr, name.len);
    if (!femu_scope_search(at, snaps->count, order, &at, found)) break;
  }
  return at;
}

uint64_t femu_session_snapshots_bytes(const femu_session_snapshots_t *snaps) {
  uint64_t total = 0U;
  for (size_t i = 0U; i < snaps->count; i++) total = scope_bytes_add(total, femu_session_snap_bytes(snaps->items[i]));
  return total;
}

uint16_t femu_session_scope_capture_with_pubsub(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session,
                                               femu_slice_t name, const char *clock, femu_ps_registry_t *pubsub,
                                               femu_ps_error_t *ps_error, bool *out_replaced, size_t *out_retained,
                                               uint64_t rtdb_bytes, uint64_t *out_projected_bytes) {
  if (out_projected_bytes != NULL) *out_projected_bytes = 0U;
  femu_slice_t project;
  uint16_t st = scope_project(reg, session, &project);
  if (st != 200U) return st;
  if (!femu_session_snap_name_ok(name)) return 400U;
  femu_session_snapshots_t *snaps = femu_sessions_snapshots(reg, session);
  bool found;
  size_t at = snap_find(snaps, name, &found);
  size_t shift, retained;
  st = femu_scope_insert(snaps->count, at, found, &shift, &retained);
  if (st != 200U) return st;
  femu_session_snap_t *snap = (femu_session_snap_t *)calloc(1U, sizeof(*snap));
  if (snap == NULL) return 500U;
  memcpy(snap->name, name.ptr, name.len);
  snap->name_len = name.len;
  const char *stamp = clock ? clock : "";
  femu_scope_clock((const uint8_t *)stamp, strlen(stamp), (uint8_t *)snap->clock);
  /* The size the snapshot stands for: the session's keys and values in the three trees. */
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    free(snap);
    return 500U;
  }
  bool ok = true;
  for (size_t t = 0U; t < 3U; t++) {
    const femu_cow_btree_t *live = scope_live(svc, reg, project, (femu_session_tree_t)t);
    uint32_t action = femu_scope_capture((uint32_t)t, live != NULL);
    if (action == SCOPE_EMPTY) {
      femu_btree_init(&snap->trees[t]);
      continue;
    }
    scope_sel_t sel = {(femu_session_tree_t)t, reg, project};
    scope_keys_t keys;
    if (action == SCOPE_COPY_STORAGE) {
      /* A fork of the shared tree would also retain other sessions' spill attachments. */
      femu_btree_init(&snap->trees[t]);
      ok = ok && scope_collect(live, &sel, &arena, &keys) && scope_copy_keys(live, &snap->trees[t], &keys);
    } else {
      femu_btree_fork_view(live, &snap->trees[t]);
      /* Provider settings are live control-plane state, including for the snapshot byte limit. */
      if (action == SCOPE_FORK_AUTH) {
        ok = ok && auth_saml_config_drop(&snap->trees[t]) && auth_tenant_drop_providers(&snap->trees[t]) &&
             auth_oidc_and_didp_config_drop(&snap->trees[t]);
      }
      ok = ok && scope_collect(&snap->trees[t], &sel, &arena, &keys);
    }
    if (ok) snap->bytes = scope_bytes_add(snap->bytes, keys.bytes);
  }
  femu_arena_destroy(&arena);
  ok = ok && femu_fault_clone(femu_fault_lookup(reg, project), &snap->faults);
  if (ok) {
    uint64_t serial, restored;
    ok = femu_sessions_named_serial(reg, project, &serial, &restored);
    if (ok) snap->token_serial = femu_scope_token_serial(true, serial, restored);
    snap->rules = rules_snapshot_prepare(svc, NULL, &project);
    ok = ok && snap->rules != NULL;
    for (size_t i = 0U; ok && i < snap->rules->count; i++) {
      snap->bytes = scope_bytes_add(snap->bytes, snap->rules->entries[i].source_len);
    }
  }
  if (ok) snap->bytes = scope_bytes_add(snap->bytes, femu_fault_snapshot_bytes(snap->faults));
  ok = ok && femu_fs_timeline_capture(svc, &project, &snap->fs_timelines);
  if (ok) {
    snap->fs_admin = femu_fs_admin_capture(svc->fs_admin, project);
    ok = snap->fs_admin != NULL;
    if (ok) snap->bytes = scope_bytes_add(snap->bytes, femu_fs_admin_captured_bytes(snap->fs_admin));
  }
  ok = ok && femu_text_catalog_capture(svc, scope_owns_project, &project, &snap->fs_text);
  if (ok) snap->bytes = scope_bytes_add(snap->bytes, femu_text_catalog_bytes(snap->fs_text));
  ok = ok && femu_appcheck_capture_project(svc->appcheck, project, &snap->appcheck);
  if (ok) snap->bytes = scope_bytes_add(snap->bytes, femu_appcheck_project_snapshot_bytes(snap->appcheck));
  if (ok && pubsub != NULL) {
    snap->pubsub = femu_ps_registry_capture_scope(pubsub, scope_owns_project, &project, ps_error);
    ok = snap->pubsub != NULL;
    if (ok) snap->bytes = scope_bytes_add(snap->bytes, femu_ps_scope_snapshot_retained_bytes(snap->pubsub));
  }
  if (!ok) {
    snap_free(snap);
    return 500U;
  }
  uint64_t replaced = found ? femu_session_snap_bytes(snaps->items[at]) : 0U;
  uint64_t projected;
  if (!femu_scope_budget(femu_session_snapshots_bytes(snaps), replaced, scope_bytes_add(snap->bytes, rtdb_bytes), &projected)) {
    if (out_projected_bytes != NULL) *out_projected_bytes = projected;
    snap_free(snap);
    return 429U;
  }
  if (found) {
    snap_free(snaps->items[at]);
  } else if (shift) {
    memmove(&snaps->items[at + 1U], &snaps->items[at], shift * sizeof(snaps->items[0]));
  }
  snaps->count = retained;
  snaps->items[at] = snap;
  if (out_replaced != NULL) *out_replaced = found;
  if (out_retained != NULL) *out_retained = snaps->count;
  return 200U;
}

uint16_t femu_session_scope_capture(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name,
                                    const char *clock, bool *out_replaced, size_t *out_retained) {
  return femu_session_scope_capture_with_pubsub(svc, reg, session, name, clock, NULL, NULL, out_replaced, out_retained, 0U, NULL);
}

uint16_t femu_session_scope_restore_with_pubsub(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session,
                                               femu_slice_t name, femu_ps_registry_t *pubsub, femu_ps_error_t *ps_error,
                                               const char **out_clock) {
  femu_slice_t project;
  uint16_t st = scope_project(reg, session, &project);
  if (st != 200U) return st;
  femu_session_snapshots_t *snaps = femu_sessions_snapshots(reg, session);
  bool found;
  size_t at = snap_find(snaps, name, &found);
  if (!found) return 404U;
  const femu_session_snap_t *snap = snaps->items[at];
  femu_fs_timeline_t *clock = NULL;
  if (!femu_fs_timeline_clone_list(snap->fs_timelines, &clock)) return 500U;
  femu_appcheck_project_restore_t *appcheck;
  if (!femu_appcheck_prepare_project_restore(svc->appcheck, snap->appcheck, &appcheck)) {
    femu_fs_timeline_list_destroy(clock);
    return 500U;
  }
  femu_ps_scope_restore_t *prepared = NULL;
  uint32_t action = femu_scope_listener(snap->pubsub != NULL, pubsub != NULL);
  if (action == SCOPE_CLOSED_PUBSUB) {
    (void)femu_ps_fail(ps_error, FEMU_PS_FAILED_PRECONDITION, "the Pub/Sub listener is closed");
  } else if (action == SCOPE_PREPARE_PUBSUB) {
    prepared = femu_ps_registry_prepare_scope_restore(pubsub, snap->pubsub, scope_owns_project, &project, ps_error);
  }
  femu_fault_plan_t *faults = NULL;
  femu_fs_admin_t *fs_admin = NULL;
  femu_fs_text_catalog_t *text = NULL;
  rules_snapshot_t *rules = rules_snapshot_prepare(svc, snap->rules, &project);
  if (!rules || (action != SCOPE_NO_PUBSUB && prepared == NULL) || !femu_fault_clone(snap->faults, &faults) ||
      !femu_fs_admin_prepare_restore(svc, snap->fs_admin, project, &fs_admin) ||
      !femu_text_catalog_prepare_restore(svc, snap->fs_text, scope_owns_project, &project, &text) ||
      !scope_put_back(svc, reg, project, SCOPE_RESTORE, snap->trees)) {
    rules_snapshot_free(rules);
    femu_fault_destroy(faults);
    femu_fs_admin_destroy(fs_admin);
    femu_fs_text_catalog_release(text);
    femu_fs_timeline_list_destroy(clock);
    femu_appcheck_project_restore_destroy(appcheck);
    femu_ps_scope_restore_free(prepared);
    return 500U;
  }
  /* All fallible work completed before scope_put_back published the trees. No other request or delivery tick can
   * observe this transition in progress. */
  if (prepared != NULL) femu_ps_scope_restore_commit(prepared);
  femu_fault_replace(reg, session, faults);
  femu_fs_admin_commit_restore(svc, project, fs_admin);
  femu_text_catalog_publish(svc, text);
  femu_fs_timeline_replace(svc, &project, clock, true);
  femu_appcheck_commit_project_restore(svc->appcheck, appcheck);
  /* The prepared table borrows the unaffected entries until this ownership transfer. */
  fs_db_rulesets_destroy(svc, &project);
  free(svc->fs_db_rulesets);
  svc->fs_db_rulesets = rules->entries;
  svc->fs_db_ruleset_count = rules->count;
  svc->fs_db_ruleset_cap = rules->capacity;
  if (rules->owned) {
    svc->rules_generation++;
    svc->rules_interval = 0U;
  }
  free(rules);
  (void)femu_sessions_advance(reg, session, svc->profile.kind == FEMU_PROFILE_STRICT ? snap->token_serial : 0U);
  if (out_clock != NULL) *out_clock = femu_session_snap_clock(snap);
  return 200U;
}

uint16_t femu_session_scope_restore(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name,
                                    const char **out_clock) {
  return femu_session_scope_restore_with_pubsub(svc, reg, session, name, NULL, NULL, out_clock);
}

uint16_t femu_session_scope_drop(femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name, size_t *out_retained) {
  femu_slice_t project;
  uint16_t st = scope_project(reg, session, &project);
  if (st != 200U) return st;
  femu_session_snapshots_t *snaps = femu_sessions_snapshots(reg, session);
  bool found;
  size_t at = snap_find(snaps, name, &found);
  size_t shift, retained;
  if (!found || !femu_scope_drop(snaps->count, at, &shift, &retained)) return 404U;
  snap_free(snaps->items[at]);
  if (shift) memmove(&snaps->items[at], &snaps->items[at + 1U], shift * sizeof(snaps->items[0]));
  snaps->count = retained;
  snaps->items[snaps->count] = NULL;
  if (out_retained != NULL) *out_retained = snaps->count;
  return 200U;
}

uint16_t femu_session_scope_remove(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session) {
  femu_slice_t project;
  uint16_t st = scope_project(reg, session, &project);
  if (st != 200U) return st;
  /* An index file still defines its entries for whoever owns the project next. */
  femu_fs_text_catalog_t *text;
  if (!femu_text_catalog_prepare_reset(svc, scope_owns_project, &project, &text)) return 500U;
  femu_appcheck_project_restore_t *appcheck = NULL;
  if (!femu_appcheck_prepare_session_transition(svc->appcheck, project, &appcheck) ||
      !scope_put_back(svc, reg, project, SCOPE_REMOVE, NULL)) {
    femu_appcheck_project_restore_destroy(appcheck);
    femu_fs_text_catalog_release(text);
    return 500U;
  }
  femu_text_catalog_publish(svc, text);
  femu_fs_admin_reset(svc->fs_admin, scope_owns_project, &project);
  femu_fs_timeline_replace(svc, &project, NULL, false);
  femu_appcheck_commit_project_restore(svc->appcheck, appcheck);
  fs_db_rulesets_destroy(svc, &project);
  return femu_sessions_remove(reg, session);
}

const femu_session_snapshots_t *femu_session_scope_snapshots(const femu_session_registry_t *reg, femu_slice_t session) {
  return reg != NULL ? femu_sessions_snapshots((femu_session_registry_t *)(uintptr_t)reg, session) : NULL;
}

/* --- The daemon's checkpoints, reset and restore --- */

typedef struct {
  scope_sel_t selection;
  femu_cow_btree_t *view;
  bool failed;
} default_capture_t;

static bool exclude_named_key(femu_slice_t key, femu_slice_t value, void *ctx) {
  (void)value;
  default_capture_t *capture = ctx;
  if (!sel_match(&capture->selection, key)) return true;
  bool removed = false;
  if (femu_btree_remove(capture->view, key, &removed) != FEMU_STORE_OK || !removed) {
    capture->failed = true;
    return false;
  }
  return true;
}

bool femu_session_scope_stage_default(const femu_services_t *svc, femu_session_tree_t kind, const femu_cow_btree_t *live, femu_cow_btree_t *out) {
  const femu_session_registry_t *reg = scope_registry(svc);
  femu_btree_fork_view(live, out);
  if (!femu_scope_carry(reg ? femu_sessions_count(reg) : 0U, true, kind)) return true;

  /* The live root keeps every borrowed key alive while removals copy paths in the private view. */
  default_capture_t capture = {{kind, reg, femu_slice_from_bytes(NULL, 0U)}, out, false};
  const femu_range_bound_t all = {FEMU_BOUND_UNBOUNDED, femu_slice_from_bytes(NULL, 0U)};
  size_t visited = femu_btree_range_scan(live, all, all, false, 0U, 0U, exclude_named_key, &capture);
  uint64_t version;
  if (!femu_scope_storage_view(capture.failed, visited, live->entry_count, live->commit_version, &version)) {
    femu_btree_destroy(out);
    return false;
  }
  out->commit_version = version;
  return true;
}

bool femu_session_scope_carry_named(const femu_services_t *svc, femu_session_tree_t kind, const femu_cow_btree_t *live, femu_cow_btree_t *next) {
  const femu_session_registry_t *reg = scope_registry(svc);
  /* The named sessions' Auth stores are their rows', not in the daemon's tree: nothing to carry. */
  if (!femu_scope_carry(reg ? femu_sessions_count(reg) : 0U, live != NULL, kind)) return true;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return false;
  scope_sel_t sel = {kind, reg, femu_slice_from_bytes(NULL, 0U)};
  bool ok = scope_replace(live, next, &sel, &arena);
  femu_arena_destroy(&arena);
  return ok;
}

bool femu_session_scope_stage_tree(femu_cow_btree_t *live, const femu_slice_t *checkpoint, femu_cow_btree_t *out_next) {
  if (checkpoint == NULL) {
    femu_btree_init(out_next);
    return true;
  }
  /* As `femu_auth_tenant_stage_replacement` does: looking at the target takes no allocation and is undone at once. */
  femu_cow_btree_t back;
  femu_btree_fork_view(live, &back);
  const uint64_t version = live->commit_version;
  const uint64_t epoch = live->epoch;
  femu_store_err_t e = femu_btree_restore(live, *checkpoint);
  femu_btree_fork_view(live, out_next);
  femu_btree_adopt_fork(live, &back);
  live->commit_version = version;
  live->epoch = epoch;
  if (e != FEMU_STORE_OK) femu_btree_destroy(out_next);
  return e == FEMU_STORE_OK;
}
#endif
