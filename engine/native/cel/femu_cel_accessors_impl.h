#ifndef FEMU_CEL_ACCESSORS_IMPL_H
#define FEMU_CEL_ACCESSORS_IMPL_H

/* Included once by femu_cel.c. These accessors only read the handle, so the
 * program stays opaque in their PAL ownership contracts. */
#include "femu_cel_program.h"

uint8_t femu_cel_get_rules_version(_nullable const femu_cel_ruleset_t *rs) {
  return rs != NULL ? rs->rules_version : 2U;
}

femu_cel_coverage_t *femu_cel_coverage(_nullable const femu_cel_ruleset_t *rs, femu_cel_service_t service) {
  if (rs == NULL) return NULL;
  if ((unsigned)service >= 2U) return NULL;
  return rs->coverage[service];
}

#endif
