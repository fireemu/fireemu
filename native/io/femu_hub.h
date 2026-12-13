#ifndef FEMU_HUB_H
#define FEMU_HUB_H

#include "femu_product_registry.h"

#define FEMU_HUB_SLOT (FEMU_PRODUCT_COUNT + 1U)
typedef bool (*femu_hub_export_fn)(femu_server_t *, const char *);
extern const femu_product_ops_t femu_hub_ops;
void femu_hub_publish(femu_server_t *srv, const char *control_host, const char *env);

#endif
