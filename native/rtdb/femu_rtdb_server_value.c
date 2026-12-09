#include "femu_rtdb_server_value.h"

#include <string.h>

static bool bytes_are(const uint8_t *text, size_t len, const char *lit) {
  size_t n = strlen(lit);
  return len == n && (n == 0U || memcmp(text, lit, n) == 0);
}

femu_rtdb_err_t femu_rtdb_sv_parse(const femu_rtdb_sv_spec_t *spec, femu_rtdb_sv_t *out) {
  if (spec == NULL) {
    return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
  }
  if (spec->kind == FEMU_RTDB_JSON_STRING) {
    if (spec->text == NULL || !bytes_are(spec->text, spec->text_len, "timestamp")) {
      return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
    }
    out->kind = FEMU_RTDB_SV_TIMESTAMP;
    out->delta = femu_rtdb_number_int(0);
    return FEMU_RTDB_OK;
  }
  /* `{"increment": <number>}` and nothing else (server_value.rs:110-114,122-131). */
  if (spec->kind != FEMU_RTDB_JSON_OBJECT || spec->members != 1U || !spec->has_increment ||
      spec->increment_kind != FEMU_RTDB_JSON_NUMBER) {
    return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
  }
  out->kind = FEMU_RTDB_SV_INCREMENT;
  out->delta = spec->increment;
  return FEMU_RTDB_OK;
}

bool femu_rtdb_sv_is_placeholder(const femu_rtdb_sv_spec_t *spec) {
  femu_rtdb_sv_t sv;
  return femu_rtdb_sv_parse(spec, &sv) == FEMU_RTDB_OK;
}

bool femu_rtdb_sv_sibling_allowed(const uint8_t *key, size_t len) {
  return key != NULL && (bytes_are(key, len, FEMU_RTDB_SERVER_VALUE_KEY) || bytes_are(key, len, ".priority"));
}

femu_rtdb_number_t femu_rtdb_sv_resolve(const femu_rtdb_sv_t *sv, const femu_rtdb_number_t *existing,
                                        int64_t now_millis) {
  if (sv->kind == FEMU_RTDB_SV_TIMESTAMP) {
    return femu_rtdb_number_int(now_millis);
  }
  return existing != NULL ? femu_rtdb_number_increment(*existing, sv->delta) : sv->delta;
}
