#ifndef FEMU_PS_PORT_H
#define FEMU_PS_PORT_H

/* Pub/Sub on its own port (reference `fireemu-adapter-pubsub/src/connection.rs` `serve_pubsub`): HTTP/1 requests go to
 * the REST surface (femu_ps_rest.h), HTTP/2 to the gRPC services. A strict unary Pull that finds nothing is held and
 * polled every 25 ms for at most 20 s (lib.rs `pull_unary`). StreamingPull streams (femu_ps_stream.h) and push
 * subscriptions (femu_ps_pusher.h) are looked at after each request and every 25 ms.
 *
 * The settings come from `femu_server_product_port_t.settings` (a `femu_ps_settings_t`, which must outlive the server);
 * without them the port runs the server profile's defaults with no token. The logical clock is the server's virtual
 * clock; it stands still unless it follows real time. */

#include "femu_product_port.h"
#include "femu_ps_service.h"

extern const femu_product_ops_t femu_ps_product_ops;

/* Borrows the service of a running server for the current request (NULL when the port is closed). */
femu_ps_service_t *femu_ps_port_service(femu_server_t *srv);
/* Gives the Pub/Sub port of a new test world a deep copy of the parent's resources, messages and delivery clock, without
 * the subscriptions the Functions runtime owns. True as well when neither server has the port. `false`: out of memory,
 * or only one of the two has it. */
bool femu_ps_port_clone(femu_server_t *parent, femu_server_t *child);
/* Commit a named project reset, or all projects outside named sessions when `project` is NULL. */
void femu_ps_port_reset_scope(femu_server_t *srv, const femu_slice_t *project);
/* Apply a committed shared-clock change before any observer can enqueue another one. */
void femu_ps_port_clock_changed(femu_server_t *srv);
/* Rescans streaming and push deliveries on the next event-loop tick after a control-plane commit. */
void femu_ps_port_invalidate_delivery(femu_server_t *srv);
/* Its push dispatcher (NULL when the port is not open). For tests. */
struct femu_ps_pusher *femu_ps_port_pusher(femu_server_t *srv);
/* How many strict gRPC Pulls are waiting for a message or their deadline. For tests. */
size_t femu_ps_port_waiting_pulls(femu_server_t *srv);

#endif
