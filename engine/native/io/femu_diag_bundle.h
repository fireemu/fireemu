#ifndef FEMU_DIAG_BUNDLE_H
#define FEMU_DIAG_BUNDLE_H

/* `GET /v1/sessions/default/diagnostics/bundle`: what a failed run needs to be understood later, as one JSON object.
 *
 * It is meant to be kept as a CI artifact, so it must not carry a credential. Every text that did not come from this
 * program's own source goes through `femu_diag_cut` (femu_diag_redact.h), which shows it up to its first secret and
 * replaces the rest with "[REDACTED]". The route always asks for the control token, on loopback too. */

#include "femu_server.h"

#define FEMU_DIAG_BUNDLE_PATH "/v1/sessions/default/diagnostics/bundle"

/* The monotonic clock in milliseconds, which `femu_server_t.started_ms` is read from. */
uint64_t femu_diag_uptime_clock_ms(void);

/* The control port's route entry (listed in `femu_server.c`). */
bool femu_diag_bundle_route(femu_server_t *srv, const femu_http1_req_t *req, bool control_token_ok, femu_i128_t now,
                            femu_server_route_reply_t *reply);

#endif
