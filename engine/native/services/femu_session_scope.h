#ifndef FEMU_SESSION_SCOPE_H
#define FEMU_SESSION_SCOPE_H

/* What a named session of the control API owns, and the transitions that act on it alone (reference
 * `fireemu/src/sessions.rs` `create`/`reset_scope`/`remove` 170-331, `fireemu-adapter-http/src/control.rs`
 * `session_route` 1892-2060, `reset_session` 2063-2100, `snapshot_route` 2870-3060).
 *
 * A session registered for project p (not the daemon's) owns:
 *   - its Auth store: a tree of its own that the registry's row holds (`femu_sessions_auth_store`), its tenants
 *     included, as the reference gives each session its own `AuthStore`;
 *   - its runtime Firestore rules and documents: the keys `projects/<p>/` of the Firestore tree;
 *   - its Cloud Storage objects: the keys `obj/`, `ver/` and `bkt/` of the buckets the registry gives to p.
 * A reset of the session wipes its data and nothing else (its Auth configuration stays); its snapshots hold views of
 * its Auth store and of the two other trees. Public snapshots also hold the project's Pub/Sub resources when the
 * listener is open. A restore replaces the captured project state; deleting the session wipes its trees and
 * drops its snapshots and its Auth store. The daemon's reset and restore keep every named session's part as it is
 * (the reference's `Scope::AllExcept`); its Auth store is not in the daemon's tree at all.
 *
 * The lifecycle epoch (reference store.rs `AuthLifecycleEpoch` 1290-1311, `register_session` 7803-7880, `clear`
 * 2222-2248, `restore_into` 6409-6413): every registration, reset and restore of a named session draws the next value
 * of one daemon-wide serial (the registry's), and the ID tokens issued in that project and its tenants name an epoch
 * derived from it (`firebase.fireemu_session_epoch`). Strict restores recover the saved ID token epoch while OIDC keeps the fresh serial. Verification checks the selected epoch
 * (jwt.rs `validate_token_claims` 1418-1430, `WrongSessionEpoch`). The daemon's project has no epoch and judges none.
 * The epoch is an HMAC under the process's secret, so a restart moves it as well, and it tells nothing of the secret.
 *
 * The server runs one request at a time; none of these functions is reentrant. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_json.h"
#include "femu_services.h"

/* Snapshots own their compiled rules and source text. Configured bucket targets are immutable server configuration. */
typedef struct femu_rules_snapshot {
  femu_cel_ruleset_t *firestore, *storage;
  char *fs_source, *storage_source;
  size_t fs_len, storage_len;
  const femu_storage_targets_t *targets;
  femu_fs_database_ruleset_t *entries;
  size_t count, capacity, owned; /* Owned prefix followed by borrowed sibling entries during named restore. */
} rules_snapshot_t;

void rules_snapshot_free(rules_snapshot_t *rules);
rules_snapshot_t *rules_snapshot_prepare(const femu_services_t *svc, const rules_snapshot_t *saved, const femu_slice_t *owner);
void fs_db_rulesets_destroy(femu_services_t *svc, const femu_slice_t *owner);

typedef struct femu_session_registry femu_session_registry_t;

#define FEMU_SESSION_SNAPSHOTS_MAX 16U                    /* reference `MAX_SNAPSHOTS_PER_SESSION` */
#define FEMU_SESSION_SNAPSHOT_BYTES_MAX (1ULL << 30)      /* reference `MAX_SNAPSHOT_BYTES_PER_SESSION` */
#define FEMU_SESSION_SNAPSHOT_NAME_MAX 64U                /* `[A-Za-z0-9._-]`, 1 to 64 */
#define FEMU_SESSION_EPOCH_HEX 64U                        /* the claim's length */

typedef struct femu_session_snap femu_session_snap_t;

/* A session's snapshots, sorted by name. Owned by the registry's row. */
typedef struct {
  femu_session_snap_t *items[FEMU_SESSION_SNAPSHOTS_MAX];
  size_t count;
} femu_session_snapshots_t;

/* Releases every snapshot. */
void femu_session_snapshots_clear(femu_session_snapshots_t *snaps);

/* --- The lifecycle epoch --- */

/* Select the ID token epoch when token is true and the live lifecycle epoch otherwise. Returns true and 64
 * lowercase hex digits plus a NUL in `out` when `project` is a registered session other than the daemon's. */
bool femu_session_epoch(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, bool token, char out[FEMU_SESSION_EPOCH_HEX + 1U]);

/* Whether `claims` (a token's payload) carry the epoch a verification for `project` expects: the daemon's project
 * expects none and judges none; a registered session's project expects exactly its current one for the tenant the
 * claims name (`firebase.tenant`); any other project expects none, and a token that names one is refused (it was
 * issued by a session that is gone). */
bool femu_session_epoch_admits(const femu_services_t *svc, femu_slice_t project, const femu_json_val_t *claims);

/* The same judgement of an epoch claim already taken out (`NULL`: the token names none), for tenant `tenant`: the
 * legacy token carries it as a claim of its own. */
bool femu_session_epoch_value_admits(const femu_services_t *svc, femu_slice_t project, femu_slice_t tenant, const femu_json_val_t *epoch);

/* --- The project's Auth store, for a verification outside Auth (`store_for`) --- */

typedef struct {
  bool active;
  bool restored_tokens;
  femu_cow_btree_t daemon_store;
} femu_session_store_scope_t;

/* Installs the Auth store of `project` in `svc->auth_store` when it is a registered session other than the daemon's
 * (`scope->active`); otherwise leaves the daemon's. The store is a fork view of the one the session's row owns: it
 * copies nothing of the session, so a verification costs the same whatever the session holds, and the nodes it reads
 * stay alive until `femu_session_store_leave` even when the session is reset, restored or removed meanwhile. Only for
 * reading: `femu_session_store_leave` discards whatever was written. `false` when out of memory (nothing installed). */
bool femu_session_store_enter(femu_services_t *svc, femu_slice_t project, femu_arena_t *arena, femu_session_store_scope_t *scope);
void femu_session_store_leave(femu_services_t *svc, femu_session_store_scope_t *scope);

/* Predicate for default reset, capture and restore. The context is the live services instance. */
bool femu_session_default_owns(void *ctx, femu_slice_t project);

/* Whether `project` is a registered session other than the daemon's. */
bool femu_session_is_named(const femu_services_t *svc, femu_slice_t project);

/* --- The transitions of one named session (the control routes call these) ---
 * Each answers an HTTP status: 200, 404 (no such session or snapshot), 400 (a name that is no snapshot name, or the
 * daemon's session, whose routes are the server's), 429 (the budget), 500 (out of memory: nothing changed). */

/* `POST /v1/sessions/{s}/reset`: wipes the session's data and moves its epoch on. Its Auth configuration stays
 * (store.rs `clear` 2222-2248 keeps it; `apply_project_reset` 7621-7690 puts the declared multi-factor seed back and
 * drops the tenants), and so do its snapshots. */
uint16_t femu_session_scope_reset(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session);

/* `POST /v1/sessions/{s}/snapshots`: captures the session's state as `name`, replacing one of that name.
 * `clock` (an RFC 3339 text, at most 63 bytes) is what the snapshot answers with. `*out_replaced`, `*out_retained`
 * say what happened. */
uint16_t femu_session_scope_capture(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name,
                                    const char *clock, bool *out_replaced, size_t *out_retained);

/* `POST /v1/sessions/{s}/snapshots/{name}:restore`: puts the session's state back as it was, and moves its epoch on.
 * `*out_clock` is the snapshot's clock text (owned by the registry). */
uint16_t femu_session_scope_restore(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name,
                                    const char **out_clock);

/* `DELETE /v1/sessions/{s}/snapshots/{name}`. */
uint16_t femu_session_scope_drop(femu_session_registry_t *reg, femu_slice_t session, femu_slice_t name, size_t *out_retained);

/* `DELETE /v1/sessions/{s}`: wipes what the session owns, then deregisters it (its snapshots and its serial go). */
uint16_t femu_session_scope_remove(femu_services_t *svc, femu_session_registry_t *reg, femu_slice_t session);

/* The snapshots a session holds (`NULL`: no such named session). */
const femu_session_snapshots_t *femu_session_scope_snapshots(const femu_session_registry_t *reg, femu_slice_t session);
/* The name, clock and size (the session's keys and values it holds, in bytes) of a snapshot. */
femu_slice_t femu_session_snap_name(const femu_session_snap_t *snap);
const char *femu_session_snap_clock(const femu_session_snap_t *snap);
uint64_t femu_session_snap_bytes(const femu_session_snap_t *snap);
struct femu_rtdb_snapshot;
bool femu_session_snap_has_appcheck(const femu_session_snap_t *snap);
struct femu_rtdb_snapshot *femu_session_snap_rtdb(const femu_session_snap_t *snap);
void femu_session_snap_attach_rtdb(femu_session_snap_t *snap, struct femu_rtdb_snapshot *rtdb, uint64_t bytes);
/* The size of every snapshot of a session. */
uint64_t femu_session_snapshots_bytes(const femu_session_snapshots_t *snaps);
/* Whether `name` is a snapshot name: 1 to 64 of `[A-Za-z0-9._-]`. */
bool femu_session_snap_name_ok(femu_slice_t name);

/* --- The daemon's reset and restore keep the named sessions ---
 * The daemon stages each tree that replaces its own (a reset or a restore of its snapshot) and, before publishing it,
 * makes every named session's part of it the live tree's (`Scope::AllExcept`). */

typedef enum { FEMU_SESSION_TREE_AUTH = 0, FEMU_SESSION_TREE_STORAGE = 1, FEMU_SESSION_TREE_FIRESTORE = 2 } femu_session_tree_t;

/* Stages the daemon's Storage snapshot without keys owned by a named session at capture time. The live tree stays untouched. On success the caller owns the staged tree with the live commit version. On failure the view has been destroyed. */
bool femu_session_scope_stage_default_storage(const femu_services_t *svc, femu_cow_btree_t *out);

/* Removes from `next` what a named session owns, and copies in what it owns in `live`. `false` when out of memory
 * (`next` is then partly written: the caller drops it). Nothing to do without named sessions. */
/* Drops the resumable uploads of one session's project, or, with `project` NULL, those of the daemon's own session: a
 * reset, restore or removal ends the uploads of the world it replaces and of no other. */
void femu_session_scope_clear_uploads(femu_services_t *svc, const femu_slice_t *project);

bool femu_session_scope_carry_named(const femu_services_t *svc, femu_session_tree_t kind, const femu_cow_btree_t *live,
                                    femu_cow_btree_t *next);

/* The tree `live` becomes at a restore of its checkpoint `*checkpoint`, or at a reset (`NULL`: empty), as a separate
 * tree; `live` is left as it was. `false`: no such checkpoint. */
bool femu_session_scope_stage_tree(femu_cow_btree_t *live, const femu_slice_t *checkpoint, femu_cow_btree_t *out_next);

#endif
