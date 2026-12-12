#ifndef FEMU_FN_AWAIT_H
#define FEMU_FN_AWAIT_H

#include "femu_server.h"

/* The default session can wait on Pub/Sub even without a Functions worker. */
void femu_fn_await_idle(femu_server_t *srv, femu_conn_t *conn, const femu_http1_req_t *req);
void femu_fn_await_poll(femu_server_t *srv);

#endif
