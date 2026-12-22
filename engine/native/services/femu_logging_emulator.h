#ifndef FEMU_LOGGING_EMULATOR_H
#define FEMU_LOGGING_EMULATOR_H
#include "femu_json.h"

#define FEMU_LOG_CLIENT_CAP 32U
#define FEMU_LOG_HISTORY_CAP 1000U
typedef struct femu_log_bus femu_log_bus_t;
typedef struct femu_log_subscription femu_log_subscription_t;
typedef struct {
  const char *level;
  femu_slice_t message;
  int64_t timestamp;
  const char *emulator, *function;
  bool user;
  /* A worker object is untrusted. Only transport splat arrays may override the level and message. */
  const femu_json_val_t *fields;
} femu_log_input_t;

/* The caller owns bundle and next results. Release subscriptions before destroying the bus. */
char *femu_log_bundle(const femu_log_input_t *input);
femu_log_bus_t *femu_log_create(void);
void femu_log_publish(femu_log_bus_t *bus, const femu_log_input_t *input);
femu_log_subscription_t *femu_log_subscribe(femu_log_bus_t *bus);
char *femu_log_next(femu_log_subscription_t *sub);
void femu_log_unsubscribe(femu_log_subscription_t *sub);
/* Serve one already connected nonblocking socket. The caller retains the descriptor. */
void femu_log_serve(femu_log_bus_t *bus, int fd, uint32_t timeout_ms);
/* Takes ownership of a nonblocking socket, including on rejection. */
bool femu_log_dispatch(femu_log_bus_t *bus, int fd);
bool femu_log_start(femu_log_bus_t *bus, int listener);
/* Also accepts from `listener` (or none, for -1) once the log has started. The bus owns it. Call at most once. */
void femu_log_set_companion(femu_log_bus_t *bus, int listener);
#ifdef FEMU_TEST_ALLOC_COUNTERS
size_t femu_log_debug_retained(femu_log_bus_t *bus);
#endif
void femu_log_destroy(femu_log_bus_t *bus);
#endif
