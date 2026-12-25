#ifndef FEMU_FN_AWAIT_H
#define FEMU_FN_AWAIT_H

#include "femu_server.h"

/* All sessions can wait for broker deliveries. Only the default session owns Functions. */
void femu_fn_await_idle(femu_server_t *srv, femu_conn_t *conn, const femu_http1_req_t *req, femu_slice_t session);
void femu_fn_await_poll(femu_server_t *srv);

#endif
