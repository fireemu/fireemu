#ifndef FEMU_EVENTARC_PORT_H
#define FEMU_EVENTARC_PORT_H

#include "femu_eventarc.h"
#include "femu_functions.h"
#include "femu_functions_runtime.h"
#include "femu_product_port.h"

extern const femu_product_ops_t femu_eventarc_product_ops;

/* Rebuild Eventarc TriggerRegistry from the currently loaded Functions manifest. */
void femu_eventarc_sync_manifest(femu_server_t *srv, const femu_fn_registry_t *manifest);

/* Dispatch published Eventarc events into the Functions outbox.
 * Returns 0 on success, 1 on capacity exceeded, 2 on invalid event, 3 on unavailable. */
int femu_fn_eventarc_dispatch(femu_fn_runtime_t *rt, const femu_ea_registry_t *reg, const char *channel,
                              const femu_ea_published_event_t *evs, size_t count, uint32_t *delivered);

/* Resolve a registered Eventarc trigger name to a loaded Functions export name, or NULL. */
const char *femu_fn_eventarc_resolve_fn(const femu_fn_runtime_t *rt, const char *project,
                                        const char *trigger_name, const femu_ea_parsed_trigger_t *parsed);

#endif
