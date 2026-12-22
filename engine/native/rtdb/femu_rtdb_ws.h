#ifndef FEMU_RTDB_WS_H
#define FEMU_RTDB_WS_H

#include "femu_rtdb_rest.h"

#define FEMU_RTDB_WS_LIMIT 16777216U

static inline bool femu_rtdb_ws_fits(uint32_t held, uint32_t incoming)
  _ensures(return == (held <= 16777216 && incoming <= 16777216 - held))
{
  return held <= 16777216U && incoming <= 16777216U - held;
}

/* The reactor owns sessions. A send callback may mark the connection closed, but must defer disposal until dispatch returns. */
typedef struct femu_rtdb_ws femu_rtdb_ws_t;
typedef bool (*femu_rtdb_ws_send_t)(void *ctx, femu_slice_t frame);
femu_rtdb_ws_t *femu_rtdb_ws_open(femu_rtdb_db_t *db, femu_slice_t ns, femu_slice_t host, int64_t now,
                                   femu_rtdb_ws_send_t send, void *ctx);
bool femu_rtdb_ws_failed(const femu_rtdb_ws_t *ws);
femu_slice_t femu_rtdb_ws_namespace(const femu_rtdb_ws_t *ws);
uint64_t femu_rtdb_ws_for_long_polling(femu_rtdb_ws_t *ws);
/* Zero continues, -1 drops the socket, a positive result is a WebSocket close code. */
int femu_rtdb_ws_receive(femu_rtdb_ws_t *ws, femu_slice_t frame, int64_t now, const femu_rtdb_rest_observer_t *observer);
void femu_rtdb_ws_disconnect(femu_rtdb_ws_t *ws, int64_t now, const femu_rtdb_rest_observer_t *observer);
#endif
