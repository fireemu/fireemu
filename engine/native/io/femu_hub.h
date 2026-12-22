#ifndef FEMU_HUB_H
#define FEMU_HUB_H

#include "femu_product_registry.h"

#define FEMU_HUB_SLOT (FEMU_PRODUCT_COUNT + 1U)
#define FEMU_HUB_BODY_LIMIT 65536U
typedef struct {
  size_t noncurrent, versioned, labeled, public_read;
  bool auth_tenants;
} femu_hub_omissions_t;

typedef const char *(*femu_hub_export_fn)(femu_server_t *, const char *, femu_hub_omissions_t *);
extern const femu_product_ops_t femu_hub_ops;
const char *femu_hub_temp_dir(char *user_tmp, size_t capacity);
/* Printed after a clock advance while Functions run with the default `functions.clock.date`. */
#define FEMU_FUNCTIONS_CLOCK_NOTE \
  "note: Functions Date is \"real\"; set functions.clock.date = \"virtual\" to advance Date.now() inside functions."

/* The process that the project's discovery file names, or 0 when it names no live suite of this user. */
long femu_hub_live_suite(const char *project);
void femu_hub_publish(femu_server_t *srv, const char *control_host, const char *env);

#endif
