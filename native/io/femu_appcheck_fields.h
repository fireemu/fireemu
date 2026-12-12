#ifndef FEMU_APPCHECK_FIELDS_H
#define FEMU_APPCHECK_FIELDS_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* A malformed enabled flag precedes the required identifiers, regardless of JSON key order. */
static inline uint32_t femu_appcheck_field_problem(bool enabled_ok, bool project_ok, bool number_ok, bool app_ok)
  _ensures(return <= 4U)
  _ensures((return == 0U) == (enabled_ok && project_ok && number_ok && app_ok))
  _ensures((return == 1U) == !enabled_ok)
  _ensures((return == 2U) == (enabled_ok && !project_ok))
  _ensures((return == 3U) == (enabled_ok && project_ok && !number_ok))
  _ensures((return == 4U) == (enabled_ok && project_ok && number_ok && !app_ok))
{
  if (!enabled_ok) return 1U;
  if (!project_ok) return 2U;
  if (!number_ok) return 3U;
  return app_ok ? 0U : 4U;
}

#ifndef C2PULSE
#include "femu_json.h"

static inline uint32_t femu_appcheck_row_problem(const femu_json_val_t *enabled, const femu_json_val_t *project,
                                                const femu_json_val_t *number, const femu_json_val_t *app) {
  return femu_appcheck_field_problem(enabled == NULL || enabled->kind == FEMU_JSON_BOOL,
                                     project != NULL && project->kind == FEMU_JSON_STRING,
                                     number != NULL && number->kind == FEMU_JSON_STRING,
                                     app != NULL && app->kind == FEMU_JSON_STRING);
}
#endif

#endif
