#ifndef FEMU_PRODUCT_REGISTRY_H
#define FEMU_PRODUCT_REGISTRY_H

/* The products that listen on a port of their own (`femu_product_port.h`): the Realtime Database and Pub/Sub. This
 * file is where a product is registered and where the daemon decides which of them start.
 *
 * To register a product: define its `femu_product_ops_t` in the product's own file, declare it here, and name it in
 * its row of `k_products` in `femu_product_registry.c` (one line per product). Until then the row names the
 * placeholder below, which opens the port and answers that the product is not implemented, so the configuration, the
 * command line, `ready.json` and the conformance adapter already carry the port.
 *
 * Reference: `config.rs` 1268-1280 and 2131-2134 (the addresses and "starts only when configured or asked for"),
 * `Selection::parse` 3051-3118 (`--only`), `main.rs` 3388-3398 (the variables a child process reads). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_product_port.h"
#include "femu_slice.h"

typedef enum {
  FEMU_PRODUCT_DATABASE = 0,
  FEMU_PRODUCT_PUBSUB = 1,
  FEMU_PRODUCT_TASKS = 2,
  FEMU_PRODUCT_EVENTARC = 3,
  FEMU_PRODUCT_COUNT
} femu_product_id_t;

/* The name `--only` and `firebase.json`'s `emulators` use (`database`, `pubsub`); `NULL` for an unknown id. */
const char *femu_product_name(femu_product_id_t id);
/* The official emulator's port (9000, 8085); 0 for an unknown id. */
uint16_t femu_product_default_port(femu_product_id_t id);
/* The variable a client reads to find the product (`FIREBASE_DATABASE_EMULATOR_HOST`, `PUBSUB_EMULATOR_HOST`), whose
 * value is a bare `host:port`; `NULL` for an unknown id. */
const char *femu_product_env_name(femu_product_id_t id);
/* What the product's port serves: the registered ops, or the placeholder; `NULL` for an unknown id. */
const femu_product_ops_t *femu_product_ops(femu_product_id_t id);
/* Whether `id` still answers with the placeholder. */
bool femu_product_is_placeholder(femu_product_id_t id);

/* The placeholders: every HTTP/1 request (a WebSocket upgrade included) is answered 501 with a JSON error naming the
 * product, and every gRPC method is UNIMPLEMENTED. They keep no state. */
extern const femu_product_ops_t femu_product_unimplemented_database_ops;
extern const femu_product_ops_t femu_product_unimplemented_pubsub_ops;

/* --- Which products start --- */

/* Explicit product selections, including support emulators with no independent product port. */
typedef struct {
  bool given; /* `--only` was passed */
  bool named[FEMU_PRODUCT_COUNT];
  bool hosting;
  femu_slice_t functions_codebase;
  unsigned appcheck_targets; /* Selected shared products, Functions, and App Check. */
} femu_product_selection_t;

/* Trim Unicode whitespace in an argument or allow-file entry. */
femu_slice_t femu_cli_trim(const char *start, const char *end);

/* Reads the `--only` list (`NULL`: not given). Names are separated by commas and trimmed; empty ones are skipped.
 * Only functions and storage take a nonempty qualifier. On failure clear the entire selection and report the first invalid item. */
bool femu_product_selection_parse(const char *only, femu_product_selection_t *out, char *err, size_t err_cap);

/* Report the same parse errors on stderr without truncating the offending argument. */
bool femu_product_selection_cli(const char *only, femu_product_selection_t *out, const char *prefix);

/* One product's port as the sources set it, weakest first: `daemon.<name>Port`, `emulators.<name>.port`, then the
 * command line flag. */
typedef struct {
  bool configured; /* any source named the product */
  uint16_t port;   /* the last source's port; the default when a source enabled it without a port */
} femu_product_port_request_t;

void femu_product_port_request_init(femu_product_port_request_t *r, femu_product_id_t id);
/* A source names the product, with a port (`has_port`) or without one (the current port stays). */
void femu_product_port_request_set(femu_product_port_request_t *r, bool has_port, uint16_t port);

/* Whether the product starts: without `--only`, when it was configured; with it, when it was named (reference
 * `starts.pubsub` / `starts.database`). */
bool femu_product_starts(const femu_product_selection_t *sel, femu_product_id_t id, const femu_product_port_request_t *r);

/* Fills `cfg->product_ports[id]` for each product that starts (enabled, the port, the ops and the `ready.json`
 * variable). Keep the configured port in disabled slots for automatic control port allocation. */
void femu_product_ports_apply(femu_server_config_t *cfg, const femu_product_selection_t *sel,
                              const femu_product_port_request_t requests[FEMU_PRODUCT_COUNT]);

#endif
