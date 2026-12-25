#ifndef FEMU_AUTH_ARTIFACT_IMPORT_H
#define FEMU_AUTH_ARTIFACT_IMPORT_H

#include "femu_services.h"

/* Install all rows at a single server instant, independently of the times in the file. */
const char *femu_auth_artifact_import_accounts_at(femu_services_t *svc, femu_slice_t document,
                                                  femu_arena_t *arena, femu_i128_t imported_at);

bool femu_auth_artifact_import_tenant(femu_services_t *svc, femu_slice_t id, femu_slice_t document,
                                      femu_arena_t *arena);

#endif
