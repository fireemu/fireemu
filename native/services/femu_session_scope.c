#include "femu_session_pubsub.h"
#include "femu_snapshot_bytes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_appcheck.h"
#include "femu_auth_internal.h"
#include "femu_crypto.h"
#include "femu_session_registry.h"
#include "femu_fault_plan.h"

struct femu_session_snap {
  char name[FEMU_SESSION_SNAPSHOT_NAME_MAX + 1U];
  size_t name_len;
  char clock[64];
  femu_cow_btree_t trees[3]; /* views of the session's Auth store and of the Cloud Storage and Firestore trees */
  uint64_t bytes;
  femu_fs_timeline_t *fs_timelines;
  femu_appcheck_project_snapshot_t *appcheck;
  femu_fault_plan_t *faults;
  femu_ps_scope_snapshot_t *pubsub;
};

static femu_session_registry_t *scope_registry(const femu_services_t *svc) {
  /* The profile borrows the server's registry; the service owns it for the request (single-threaded). */
  return (femu_session_registry_t *)(uintptr_t)svc->profile.auth_sessions;
}

static void snap_free(femu_session_snap_t *snap) {
  if (snap == NULL) return;
  for (size_t i = 0U; i < 3U; i++) femu_btree_destroy(&snap->trees[i]);
  femu_fs_timeline_list_destroy(snap->fs_timelines);
  femu_appcheck_project_snapshot_destroy(snap->appcheck);
  femu_fault_destroy(snap->faults);
  femu_ps_scope_snapshot_free(snap->pubsub);
  free(snap);
}

void femu_session_snapshots_clear(femu_session_snapshots_t *snaps) {
  for (size_t i = 0U; i < snaps->count; i++) snap_free(snaps->items[i]);
  memset(snaps, 0, sizeof(*snaps));
}

femu_slice_t femu_session_snap_name(const femu_session_snap_t *snap) {
  return femu_slice_from_bytes((const uint8_t *)snap->name, snap->name_len);
}

const char *femu_session_snap_clock(const femu_session_snap_t *snap) {
  return snap->clock;
}

uint64_t femu_session_snap_bytes(const femu_session_snap_t *snap) {
  return snap->bytes;
}

bool femu_session_snap_has_appcheck(const femu_session_snap_t *snap) {
  return snap->appcheck != NULL;
}

/* --- The lifecycle epoch --- */

bool femu_session_is_named(const femu_services_t *svc, femu_slice_t project) {
  const femu_session_registry_t *reg = scope_registry(svc);
  uint64_t serial;
  return reg != NULL && femu_sessions_named_serial(reg, project, &serial);
}

/* The longest tenant ID an epoch is derived for: a longer one names no tenant this build makes. */
#define SCOPE_EPOCH_TENANT_MAX 128U

bool femu_session_epoch(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, char out[FEMU_SESSION_EPOCH_HEX + 1U]) {
  out[0] = '\0';
  const femu_session_registry_t *reg = scope_registry(svc);
  uint64_t serial;
  if (reg == NULL || project.len > FEMU_SESSION_ID_MAX || tenant.len > SCOPE_EPOCH_TENANT_MAX ||
      !femu_sessions_named_serial(reg, project, &serial)) {
    return false;
  }
  /* HMAC(secret, label NUL project NUL tenant NUL serial-big-endian): a project ID and a tenant ID hold no NUL. */
  static const char kLabel[] = "femu-session-epoch";
  uint8_t msg[sizeof(kLabel) + FEMU_SESSION_ID_MAX + 1U + SCOPE_EPOCH_TENANT_MAX + 1U + 8U];
  size_t n = sizeof(kLabel); /* the label and its NUL */
  memcpy(msg, kLabel, n);
  if (project.len > 0U) memcpy(msg + n, project.ptr, project.len);
  n += project.len;
  msg[n++] = 0U;
  if (tenant.len > 0U) memcpy(msg + n, tenant.ptr, tenant.len);
  n += tenant.len;
  msg[n++] = 0U;
  for (unsigned shift = 64U; shift > 0U; shift -= 8U) msg[n++] = (uint8_t)(serial >> (shift - 8U));
  uint8_t mac[FEMU_SHA256_DIGEST_BYTES];
  if (!femu_hmac_sha256_ok(svc->jwt_secret, femu_slice_from_bytes(msg, n), mac)) return false;
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0U; i < FEMU_SHA256_DIGEST_BYTES; i++) {
    out[2U * i] = kHex[mac[i] >> 4];
    out[2U * i + 1U] = kHex[mac[i] & 0x0FU];
  }
  out[FEMU_SESSION_EPOCH_HEX] = '\0';
  return true;
}

bool femu_session_epoch_value_admits(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, const femu_json_val_t *epoch) {
  const femu_session_registry_t *reg = scope_registry(svc);
  /* No registry: no session was ever registered, and no token of this process names an epoch to judge. */
  if (reg == NULL || femu_slice_eq(project, femu_slice_from_cstr(femu_sessions_default_project(reg)))) return true;
  char expected[FEMU_SESSION_EPOCH_HEX + 1U];
  if (!femu_session_epoch(svc, project, tenant, expected)) {
    /* Not a named session's project: a token that names an epoch is of a session that is gone. (A named session's
     * tenant ID too long to be one has no epoch either, and is refused.) */
    return epoch == NULL && !femu_session_is_named(svc, project);
  }
  return epoch != NULL && epoch->kind == FEMU_JSON_STRING && epoch->u.str_val.len == FEMU_SESSION_EPOCH_HEX &&
         memcmp(epoch->u.str_val.ptr, expected, FEMU_SESSION_EPOCH_HEX) == 0;
}

bool femu_session_epoch_admits(const femu_services_t *svc, femu_slice_t project, const femu_json_val_t *claims) {
  const femu_json_val_t *fb =
      claims != NULL && claims->kind == FEMU_JSON_OBJECT ? femu_json_object_get(claims, femu_slice_from_cstr("firebase")) : NULL;
  bool fb_object = fb != NULL && fb->kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *epoch = fb_object ? femu_json_object_get(fb, femu_slice_from_cstr("fireemu_session_epoch")) : NULL;
  const femu_json_val_t *tenant = fb_object ? femu_json_object_get(fb, femu_slice_from_cstr("tenant")) : NULL;
  femu_slice_t tenant_id = tenant != NULL && tenant->kind == FEMU_JSON_STRING ? tenant->u.str_val : femu_slice_from_bytes(NULL, 0U);
  return femu_session_epoch_value_admits(svc, project, tenant_id, epoch);
}

/* --- `store_for` --- */

bool femu_session_store_enter(femu_services_t *svc, femu_slice_t project, femu_arena_t *arena, femu_session_store_scope_t *scope) {
  scope->active = false;
  if (!femu_session_is_named(svc, project)) return true;
  femu_cow_btree_t tree;
  if (!auth_project_build_store(svc, project, arena, &tree)) return false;
  scope->daemon_store = svc->auth_store;
  svc->auth_store = tree;
  scope->active = true;
  return true;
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

static bool starts_with(femu_slice_t s, const char *prefix, size_t n) {
  return s.len >= n && memcmp(s.ptr, prefix, n) == 0;
}

/* Whether `project` is the selection's (a named session's project, for the selection of every one). */
static bool sel_project(const scope_sel_t *sel, femu_slice_t project) {
  if (sel->project.len > 0U) return femu_slice_eq(project, sel->project);
  uint64_t serial;
  return femu_sessions_named_serial(sel->reg, project, &serial);
}

/* The segment of `key` after `skip` bytes, up to the next `/` (or the end). */
static femu_slice_t segment_after(femu_slice_t key, size_t skip) {
  size_t end = skip;
  while (end < key.len && key.ptr[end] != '/') end++;
  return femu_slice_from_bytes(key.ptr + skip, end - skip);
}

/* Whether `key` starts with `family`, then a project of the selection, then `/`. */
static bool sel_project_key(const scope_sel_t *sel, femu_slice_t key, const char *family, size_t n) {
  if (!starts_with(key, family, n)) return false;
  femu_slice_t project = segment_after(key, n);
  return n + project.len < key.len && sel_project(sel, project);
}

static bool sel_match(const scope_sel_t *sel, femu_slice_t key) {
  if (sel->tree == FEMU_SESSION_TREE_AUTH) return true; /* the session's own store (`femu_sessions_auth_store`) */
  if (sel->tree == FEMU_SESSION_TREE_FIRESTORE) return sel_project_key(sel, key, "projects/", 9U);
  /* Cloud Storage: `<family>/<bucket>[/...]`, the bucket's project (`project_of_bucket`). */
  size_t slash = 0U;
  while (slash < key.len && key.ptr[slash] != '/') slash++;
  if (slash + 1U >= key.len) return false;
  femu_slice_t bucket = segment_after(key, slash + 1U);
  return bucket.len > 0U && sel_project(sel, femu_slice_from_cstr(femu_sessions_project_of_bucket(sel->reg, bucket)));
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
  if (k->count == k->cap) {
    size_t cap = k->cap == 0U ? 64U : 2U * k->cap;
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
  uint64_t charge = (uint64_t)key.len + (uint64_t)val.len;
  femu_btree_attachment_t *attachment;
  if (k->attachment_source != NULL &&
      femu_btree_get_attached(k->attachment_source, key, NULL, &attachment) && attachment != NULL) {
    charge += attachment->retained_bytes;
  }
  k->bytes = charge > UINT64_MAX - k->bytes ? UINT64_MAX : k->bytes + charge;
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
  const char *family = sel->tree == FEMU_SESSION_TREE_FIRESTORE ? "projects/" : NULL;
  uint8_t lo[16U + FEMU_SESSION_ID_MAX], hi[16U + FEMU_SESSION_ID_MAX];
  if (family != NULL && sel->project.len > 0U && sel->project.len <= FEMU_SESSION_ID_MAX) {
    size_t f = strlen(family);
    memcpy(lo, family, f);
    memcpy(lo + f, sel->project.ptr, sel->project.len);
    memcpy(hi, lo, f + sel->project.len);
    lo[f + sel->project.len] = (uint8_t)'/';
    hi[f + sel->project.len] = (uint8_t)'0'; /* the byte after '/' */
    from.kind = FEMU_BOUND_INCLUDED;
    from.key = femu_slice_from_bytes(lo, f + sel->project.len + 1U);
    to.kind = FEMU_BOUND_EXCLUDED;
    to.key = femu_slice_from_bytes(hi, f + sel->project.len + 1U);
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

/* Whether a session reset keeps the Auth key `key`: the project's configuration (`cfg/...`, `femu_auth_config.c`)
 * and its provider configurations, as store.rs `clear`
 * keeps the config. The multi-factor configuration goes back to the declared seed when the profile declares one
 * (`restore_mfa_seed`; an absent `cfg/mfa` reads as the seed). Accounts, tokens, codes and tenants go. */
static bool scope_reset_keeps(const femu_services_t *svc, femu_slice_t key) {
  static const char *const kPrefixes[] = {"cfg/", "oidc/", "didp/", "saml/"};
  static const char *const kKeys[] = {"oidcseq", "didpseq", "samlseq"};
  if (femu_slice_eq(key, femu_slice_from_cstr("cfg/mfa"))) {
    return femu_profile_effective_mfa_state(&svc->profile) == FEMU_MFA_STATE_UNSET;
  }
  for (size_t i = 0U; i < sizeof(kPrefixes) / sizeof(kPrefixes[0]); i++) {
    if (starts_with(key, kPrefixes[i], strlen(kPrefixes[i]))) return true;
  }
  for (size_t i = 0U; i < sizeof(kKeys) / sizeof(kKeys[0]); i++) {
    if (femu_slice_eq(key, femu_slice_from_cstr(kKeys[i]))) return true;
  }
  return false;
}

/* `staged` (a fork of the session's Auth store) with what a reset drops removed. */
static bool scope_reset_auth(const femu_services_t *svc, femu_slice_t project, femu_cow_btree_t *staged, femu_arena_t *arena) {
  scope_sel_t all = {FEMU_SESSION_TREE_AUTH, NULL, femu_slice_from_bytes(NULL, 0U)};
  scope_keys_t keys;
  if (!scope_collect(staged, &all, arena, &keys)) return false;
  for (size_t i = 0U; i < keys.count; i++) {
    if (!scope_reset_keeps(svc, keys.keys[i]) && femu_btree_remove(staged, keys.keys[i], NULL) != FEMU_STORE_OK) return false;
  }
  return femu_auth_restore_authorized_domains_seed(svc, staged) &&
         femu_auth_seed_tenants(svc, project, staged, svc->auth_seed_clock_ns, arena) &&
         femu_auth_seed_providers(svc, staged, arena);
}

typedef enum { SCOPE_RESET, SCOPE_RESTORE, SCOPE_REMOVE } scope_change_t;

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
    if (live == NULL) continue;
    if (t == FEMU_SESSION_TREE_AUTH) {
      if (change == SCOPE_REMOVE) continue;
      femu_btree_fork_view(change == SCOPE_RESTORE ? &views[t] : live, &staged[t]);
      forked[t] = true;
      if (change == SCOPE_RESTORE) {
        ok = ok && auth_saml_config_copy(live, &staged[t]) && auth_tenant_restore_providers(live, &staged[t]) &&
             auth_oidc_and_didp_config_drop(&staged[t]) && auth_oidc_and_didp_config_copy(live, &staged[t]);
      } else {
        ok = ok && scope_reset_auth(svc, project, &staged[t], &arena);
      }
      continue;
    }
    femu_btree_fork_view(live, &staged[t]);
    forked[t] = true;
    scope_sel_t sel = {(femu_session_tree_t)t, reg, project};
    ok = ok && scope_replace(change == SCOPE_RESTORE ? &views[t] : NULL, &staged[t], &sel, &arena);
  }
  for (size_t t = 0U; t < 3U; t++) {
    if (!forked[t]) continue;
    if (ok) {
      femu_btree_adopt_fork(scope_live(svc, reg, project, (femu_session_tree_t)t), &staged[t]);
    } else {
      femu_btree_destroy(&staged[t]);
    }
  }
  femu_arena_destroy(&arena);
  if (ok) femu_services_replace_project(svc, project); /* reads and transactions of before see no more of it */
  return ok;
}

/* --- The transitions --- */

/* The project of the named session `session`: 404 when there is none, 400 for the daemon's own. */
static uint16_t scope_project(const femu_session_registry_t *reg, femu_slice_t session, femu_slice_t *out) {
  if (reg == NULL) return 404U;
  const char *project = femu_sessions_project(reg, session);
  if (project == NULL) return 404U;
  if (strcmp(project, femu_sessions_default_project(reg)) == 0) return 400U;
  *out = femu_slice_from_cstr(project);
  return 200U;
}

uint16_t femu_session_scope_reset(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session) {
  femu_slice_t project;
  uint16_t st = scope_project(reg, session, &project);
  if (st != 200U) return st;
  femu_appcheck_project_restore_t *appcheck;
  if (!femu_appcheck_prepare_session_transition(svc->appcheck, project, &appcheck)) return 500U;
  if (!scope_put_back(svc, reg, project, SCOPE_RESET, NULL)) {
    femu_appcheck_project_restore_destroy(appcheck);
    return 500U;
  }
  femu_fs_timeline_replace(svc, &project, NULL);
  femu_appcheck_commit_session_refresh(svc->appcheck, appcheck);
  (void)femu_sessions_advance(reg, session);
  return 200U;
}

bool femu_session_snap_name_ok(femu_slice_t name) {
  if (name.len < 1U || name.len > FEMU_SESSION_SNAPSHOT_NAME_MAX) return false;
  for (size_t i = 0U; i < name.len; i++) {
    uint8_t ch = name.ptr[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-')) {
      return false;
    }
  }
  return true;
}

/* The index of `name` in the sorted list, or where it goes (`*found` says which). */
static size_t snap_find(const femu_session_snapshots_t *snaps, femu_slice_t name, bool *found) {
  *found = false;
  size_t at = 0U;
  while (at < snaps->count) {
    int order = femu_slice_cmp(femu_session_snap_name(snaps->items[at]), name);
    if (order == 0) {
      *found = true;
      return at;
    }
    if (order > 0) break;
    at++;
  }
  return at;
}

uint64_t femu_session_snapshots_bytes(const femu_session_snapshots_t *snaps) {
  uint64_t total = 0U;
  for (size_t i = 0U; i < snaps->count; i++) total += snaps->items[i]->bytes;
  return total;
}

static bool pubsub_owns_project(void *ctx, femu_slice_t project) {
  return femu_slice_eq(*(const femu_slice_t *)ctx, project);
}

uint16_t femu_session_scope_capture_with_pubsub(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session,
                                               femu_slice_t name, const char *clock, femu_ps_registry_t *pubsub,
                                               femu_ps_error_t *ps_error, bool *out_replaced, size_t *out_retained,
                                               uint64_t *out_projected_bytes) {
  if (out_projected_bytes != NULL) *out_projected_bytes = 0U;
  femu_slice_t project;
  uint16_t st = scope_project(reg, session, &project);
  if (st != 200U) return st;
  if (!femu_session_snap_name_ok(name)) return 400U;
  femu_session_snapshots_t *snaps = femu_sessions_snapshots(reg, session);
  bool found;
  size_t at = snap_find(snaps, name, &found);
  if (!found && snaps->count >= FEMU_SESSION_SNAPSHOTS_MAX) return 429U;
  femu_session_snap_t *snap = (femu_session_snap_t *)calloc(1U, sizeof(*snap));
  if (snap == NULL) return 500U;
  memcpy(snap->name, name.ptr, name.len);
  snap->name_len = name.len;
  (void)snprintf(snap->clock, sizeof(snap->clock), "%s", clock != NULL ? clock : "");
  /* The size the snapshot stands for: the session's keys and values in the three trees. */
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    free(snap);
    return 500U;
  }
  bool ok = true;
  for (size_t t = 0U; t < 3U; t++) {
    const femu_cow_btree_t *live = scope_live(svc, reg, project, (femu_session_tree_t)t);
    if (live == NULL) {
      femu_btree_init(&snap->trees[t]);
      continue;
    }
    scope_sel_t sel = {(femu_session_tree_t)t, reg, project};
    scope_keys_t keys;
    if (t == FEMU_SESSION_TREE_STORAGE) {
      /* A fork of the shared tree would also retain other sessions' spill attachments. */
      femu_btree_init(&snap->trees[t]);
      ok = ok && scope_collect(live, &sel, &arena, &keys) && scope_copy_keys(live, &snap->trees[t], &keys);
    } else {
      femu_btree_fork_view(live, &snap->trees[t]);
      /* Provider settings are live control-plane state, including for the snapshot byte limit. */
      if (t == FEMU_SESSION_TREE_AUTH) {
        ok = ok && auth_saml_config_drop(&snap->trees[t]) && auth_tenant_drop_providers(&snap->trees[t]) &&
             auth_oidc_and_didp_config_drop(&snap->trees[t]);
      }
      ok = ok && scope_collect(&snap->trees[t], &sel, &arena, &keys);
    }
    if (ok) snap->bytes = scope_bytes_add(snap->bytes, keys.bytes);
  }
  femu_arena_destroy(&arena);
  ok = ok && femu_fault_clone(femu_fault_lookup(reg, project), &snap->faults);
  if (ok) snap->bytes = scope_bytes_add(snap->bytes, femu_fault_snapshot_bytes(snap->faults));
  ok = ok && femu_fs_timeline_capture(svc, &project, &snap->fs_timelines);
  ok = ok && femu_appcheck_capture_project(svc->appcheck, project, &snap->appcheck);
  if (ok) snap->bytes = scope_bytes_add(snap->bytes, femu_appcheck_project_snapshot_bytes(snap->appcheck));
  if (ok && pubsub != NULL) {
    snap->pubsub = femu_ps_registry_capture_scope(pubsub, pubsub_owns_project, &project, ps_error);
    ok = snap->pubsub != NULL;
    if (ok) snap->bytes = scope_bytes_add(snap->bytes, femu_ps_scope_snapshot_retained_bytes(snap->pubsub));
  }
  if (!ok) {
    snap_free(snap);
    return 500U;
  }
  uint64_t others = femu_session_snapshots_bytes(snaps) - (found ? snaps->items[at]->bytes : 0U);
  uint64_t projected = scope_bytes_add(others, snap->bytes);
  if (projected > FEMU_SESSION_SNAPSHOT_BYTES_MAX) {
    if (out_projected_bytes != NULL) *out_projected_bytes = projected;
    snap_free(snap);
    return 429U;
  }
  if (found) {
    snap_free(snaps->items[at]);
  } else {
    memmove(&snaps->items[at + 1U], &snaps->items[at], (snaps->count - at) * sizeof(snaps->items[0]));
    snaps->count++;
  }
  snaps->items[at] = snap;
  if (out_replaced != NULL) *out_replaced = found;
  if (out_retained != NULL) *out_retained = snaps->count;
  return 200U;
}

uint16_t femu_session_scope_capture(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name,
                                    const char *clock, bool *out_replaced, size_t *out_retained) {
  return femu_session_scope_capture_with_pubsub(svc, reg, session, name, clock, NULL, NULL, out_replaced, out_retained, NULL);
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
  if (snap->pubsub != NULL) {
    if (pubsub == NULL) {
      (void)femu_ps_fail(ps_error, FEMU_PS_FAILED_PRECONDITION, "the Pub/Sub listener is closed");
    } else {
      prepared = femu_ps_registry_prepare_scope_restore(pubsub, snap->pubsub, pubsub_owns_project, &project, ps_error);
    }
  }
  femu_fault_plan_t *faults = NULL;
  if ((snap->pubsub != NULL && prepared == NULL) || !femu_fault_clone(snap->faults, &faults) ||
      !scope_put_back(svc, reg, project, SCOPE_RESTORE, snap->trees)) {
    femu_fault_destroy(faults);
    femu_fs_timeline_list_destroy(clock);
    femu_appcheck_project_restore_destroy(appcheck);
    femu_ps_scope_restore_free(prepared);
    return 500U;
  }
  /* All fallible work completed before scope_put_back published the trees. No other request or delivery tick can
   * observe this transition in progress. */
  if (prepared != NULL) femu_ps_scope_restore_commit(prepared);
  femu_fault_replace(reg, session, faults);
  femu_fs_timeline_replace(svc, &project, clock);
  femu_appcheck_commit_project_restore(svc->appcheck, appcheck);
  (void)femu_sessions_advance(reg, session);
  if (out_clock != NULL) *out_clock = snap->clock;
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
  if (!found) return 404U;
  snap_free(snaps->items[at]);
  memmove(&snaps->items[at], &snaps->items[at + 1U], (snaps->count - at - 1U) * sizeof(snaps->items[0]));
  snaps->count--;
  snaps->items[snaps->count] = NULL;
  if (out_retained != NULL) *out_retained = snaps->count;
  return 200U;
}

uint16_t femu_session_scope_remove(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session) {
  femu_slice_t project;
  uint16_t st = scope_project(reg, session, &project);
  if (st != 200U) return st;
  femu_appcheck_project_restore_t *appcheck;
  if (!femu_appcheck_prepare_session_transition(svc->appcheck, project, &appcheck)) return 500U;
  if (!scope_put_back(svc, reg, project, SCOPE_REMOVE, NULL)) {
    femu_appcheck_project_restore_destroy(appcheck);
    return 500U;
  }
  femu_fs_timeline_replace(svc, &project, NULL);
  femu_appcheck_commit_project_restore(svc->appcheck, appcheck);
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
} storage_capture_t;

static bool exclude_named_storage(femu_slice_t key, femu_slice_t value, void *ctx) {
  (void)value;
  storage_capture_t *capture = ctx;
  if (!sel_match(&capture->selection, key)) return true;
  bool removed = false;
  if (femu_btree_remove(capture->view, key, &removed) != FEMU_STORE_OK || !removed) {
    capture->failed = true;
    return false;
  }
  return true;
}

bool femu_session_scope_stage_default_storage(const femu_services_t *svc, femu_cow_btree_t *out) {
  const femu_cow_btree_t *live = &svc->storage_store;
  const femu_session_registry_t *reg = scope_registry(svc);
  femu_btree_fork_view(live, out);
  if (reg == NULL || femu_sessions_count(reg) < 2U) return true;

  /* The live root keeps every borrowed key alive while removals copy paths in the private view. */
  storage_capture_t capture = {{FEMU_SESSION_TREE_STORAGE, reg, femu_slice_from_bytes(NULL, 0U)}, out, false};
  const femu_range_bound_t all = {FEMU_BOUND_UNBOUNDED, femu_slice_from_bytes(NULL, 0U)};
  size_t visited = femu_btree_range_scan(live, all, all, false, 0U, 0U, exclude_named_storage, &capture);
  if (capture.failed || visited != live->entry_count) {
    femu_btree_destroy(out);
    return false;
  }
  out->commit_version = live->commit_version;
  return true;
}

bool femu_session_scope_carry_named(const femu_services_t *svc, femu_session_tree_t kind, const femu_cow_btree_t *live, femu_cow_btree_t *next) {
  const femu_session_registry_t *reg = scope_registry(svc);
  /* The named sessions' Auth stores are their rows', not in the daemon's tree: nothing to carry. */
  if (reg == NULL || femu_sessions_count(reg) < 2U || live == NULL || kind == FEMU_SESSION_TREE_AUTH) return true;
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
