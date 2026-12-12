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

/* Unknown keys and malformed modes stop the scan. A disabled service is reported only after the scan. */
static inline uint32_t femu_appcheck_service_problem(bool known, bool valid, bool enabled, bool off, bool recorded)
  _ensures(return <= 3U)
  _ensures((return == 1U) == !known)
  _ensures((return == 2U) == (known && !valid))
  _ensures((return == 3U) == (known && valid && !enabled && !off && !recorded))
{
  if (!known) return 1U;
  if (!valid) return 2U;
  return enabled || off || recorded ? 0U : 3U;
}

#ifndef C2PULSE
#include "femu_appcheck.h"
#include "femu_json.h"

static inline bool femu_appcheck_parse_mode(const femu_json_val_t *v, femu_appcheck_mode_t *out) {
  if (v->kind != FEMU_JSON_STRING) return false;
  if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr("off"))) *out = FEMU_APPCHECK_MODE_OFF;
  else if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr("unenforced"))) *out = FEMU_APPCHECK_MODE_UNENFORCED;
  else if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr("enforced"))) *out = FEMU_APPCHECK_MODE_ENFORCED;
  else return false;
  return true;
}

static inline uint32_t femu_appcheck_row_problem(const femu_json_val_t *enabled, const femu_json_val_t *project,
                                                const femu_json_val_t *number, const femu_json_val_t *app) {
  return femu_appcheck_field_problem(enabled == NULL || enabled->kind == FEMU_JSON_BOOL,
                                     project != NULL && project->kind == FEMU_JSON_STRING,
                                     number != NULL && number->kind == FEMU_JSON_STRING,
                                     app != NULL && app->kind == FEMU_JSON_STRING);
}
#endif

#endif
