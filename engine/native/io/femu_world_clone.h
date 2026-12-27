#ifndef FEMU_WORLD_CLONE_H
#define FEMU_WORLD_CLONE_H

/* Test worlds: copies of a running daemon for tests that must not see each other's writes.
 *
 *   POST   /v1/worlds        `{"name"?, "functions"?: "none"|"isolate"}`   201 with the world, its control token and environment
 *   GET    /v1/worlds        the live worlds, without their control tokens
 *   GET    /v1/worlds/{id}   one of them; 404 for any other id
 *   DELETE /v1/worlds/{id}   closes the world; deleting it again answers the same
 *
 * The routes answer on the control port of the daemon that was started. A world answers 409 to a creation and 404 to
 * the others: a copy of a copy would outlive the source its rulesets and settings are borrowed from.
 *
 * A world is a `femu_server_t` of its own inside the same process: its own listeners on free ports of 127.0.0.1, its own
 * clock, secrets, sessions and compiled Security Rules. The documents, accounts, objects and Realtime Database trees
 * are shared copy-on-write, so making a world copies no B-tree node whatever the size of the data. The nodes' reference
 * counts use atomic updates while reactor shards are running.
 *
 * Functions: `"isolate"` starts a worker of the world's own from the same source, with the world's ports and clock in its
 * environment, a Functions port, and Cloud Tasks and Eventarc where the parent has them. Its queues begin empty: an
 * event, a task or a Function's Pub/Sub message the parent still has to deliver stays with the parent. The worker ends
 * with the world. `"none"` leaves all of that out. While the parent runs Functions a request must say which.
 *
 * Not copied: Hosting, the UI, the Hub, snapshots, open transactions, listeners and uploads. A Pub/Sub push subscription
 * keeps its endpoint, so the parent and each world push their own copy of a message there.
 *
 * Lifetime (femu_world_clone_rules.h, verification/tla/WorldCloneLifecycle.tla): a world is published only when its
 * rules are compiled, its listeners bound and its worker ready. Inline worlds are freed between root turns.
 * A shard exclusively owns its worlds until destruction and reports completion to the root. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_server.h"
#include "femu_world_clone_rules.h"

/* The user data under which the root's event loop watches each world's own loop. */
#define FEMU_WORLD_LOOP_TAG ((void *)(uintptr_t)7U)

/* Names one world for as long as the daemon runs: a generation is never given out twice. 0 names none. */
typedef struct {
  uint64_t generation;
} femu_world_ref_t;

/* Makes and publishes a world of `root`. `name` may be empty: the world is then called by its id. `functions` is a
 * FEMU_WORLD_FUNCTIONS_* mode. Returns FEMU_WORLD_BUSY while the root pumps, FEMU_WORLD_ADMIT_* on admission,
 * FEMU_WORLD_CREATE_FAILED when memory, a descriptor or a
 * ruleset failed on the way, or FEMU_WORLD_START_FAILED when its Functions did not start (femu_worlds_start_error says
 * why); unless it is FEMU_WORLD_ADMIT_OK nothing changed, and no descriptor and no process is left. */
#define FEMU_WORLD_CREATE_FAILED 6U
#define FEMU_WORLD_START_FAILED 7U
#define FEMU_WORLD_BUSY 8U
uint32_t femu_worlds_create(femu_server_t *root, femu_slice_t name, uint32_t functions, femu_world_ref_t *out);
/* Why the Functions of the last world did not start; empty when they did. Valid until the next creation. */
const char *femu_worlds_start_error(const femu_server_t *root);
/* Inline only. A shard-owned world can be destroyed concurrently and is never exposed here. */
femu_server_t *femu_worlds_get(const femu_server_t *root, femu_world_ref_t ref);
/* Sharded deletion waits for destruction. Inline deletion defers reclamation until the root unwinds. */
bool femu_worlds_delete(femu_server_t *root, femu_world_ref_t ref);
/* The live worlds, and those that still hold memory because the outermost turn has not ended yet. */
size_t femu_worlds_shards(const femu_server_t *root);
int femu_worlds_wait(femu_server_t *root, femu_io_event_t *events, size_t cap, int timeout);
size_t femu_worlds_live(const femu_server_t *root);
size_t femu_worlds_held(const femu_server_t *root);

/* --- The root's reactor (femu_server.c) --- */

/* What is due in every live world before the shared wait: the shortest of `timeout_ms` and the waits they allow. */
int femu_worlds_turn_begin(femu_server_t *root, int timeout_ms);
/* One turn without a wait for every live world, beginning with another one each time. */
void femu_worlds_turn_end(femu_server_t *root);
/* Lets the root's reactor run once without a wait, on behalf of `world`, which waits inside one of its own turns or its
 * start. A root that has to stop stops the world as well. Does nothing for a server that is no world. */
void femu_worlds_yield(femu_server_t *world);
/* Frees the closed worlds, unless a turn or a nested pump of the root is on the stack. */
void femu_worlds_reap(femu_server_t *root);
/* Frees every world, when the root stops. */
void femu_worlds_destroy(femu_server_t *root);

/* The control port's route entry (listed in femu_server.c). */
bool femu_worlds_control_route(femu_server_t *srv,
                               const femu_http1_req_t *req,
                               bool control_token_ok,
                               femu_i128_t now,
                               femu_server_route_reply_t *reply);

#endif
