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

#include "femu_appcheck.h"

#define FEMU_MODE_OFF(text, len) (len == 3 && text[0] == 111 && text[1] == 102 && text[2] == 102)
#define FEMU_MODE_UNENFORCED(text, len) (len == 10 && text[0] == 117 && text[1] == 110 && text[2] == 101 && text[3] == 110 && \
    text[4] == 102 && text[5] == 111 && text[6] == 114 && text[7] == 99 && \
    text[8] == 101 && text[9] == 100)
#define FEMU_MODE_ENFORCED(text, len) (len == 8 && text[0] == 101 && text[1] == 110 && text[2] == 102 && text[3] == 111 && \
    text[4] == 114 && text[5] == 99 && text[6] == 101 && text[7] == 100)

static inline bool femu_appcheck_parse_mode(_array const uint8_t *text, size_t len, femu_appcheck_mode_t *out)
  _requires(text._length == len)
  _ensures(!return ==> *out == _old(*out))
  _ensures(return == (FEMU_MODE_OFF(text, len) || FEMU_MODE_UNENFORCED(text, len) || FEMU_MODE_ENFORCED(text, len)))
  _ensures(FEMU_MODE_OFF(text, len) ==> *out == FEMU_APPCHECK_MODE_OFF)
  _ensures(FEMU_MODE_UNENFORCED(text, len) ==> *out == FEMU_APPCHECK_MODE_UNENFORCED)
  _ensures(FEMU_MODE_ENFORCED(text, len) ==> *out == FEMU_APPCHECK_MODE_ENFORCED)
{
  if (len == 3U && text[0] == 'o' && text[1] == 'f' && text[2] == 'f') {
    *out = FEMU_APPCHECK_MODE_OFF;
  } else if (len == 10U && text[0] == 'u' && text[1] == 'n' && text[2] == 'e' && text[3] == 'n' &&
           text[4] == 'f' && text[5] == 'o' && text[6] == 'r' && text[7] == 'c' &&
           text[8] == 'e' && text[9] == 'd') {
    *out = FEMU_APPCHECK_MODE_UNENFORCED;
  } else if (len == 8U && text[0] == 'e' && text[1] == 'n' && text[2] == 'f' && text[3] == 'o' &&
           text[4] == 'r' && text[5] == 'c' && text[6] == 'e' && text[7] == 'd') {
    *out = FEMU_APPCHECK_MODE_ENFORCED;
  } else {
    return false;
  }
  return true;
}

#undef FEMU_MODE_OFF
#undef FEMU_MODE_UNENFORCED
#undef FEMU_MODE_ENFORCED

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
