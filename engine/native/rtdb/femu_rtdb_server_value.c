#include "femu_rtdb_server_value.h"
#include "femu_rtdb_payload_plan.h"

_Static_assert(FEMU_RTDB_JSON_OBJECT == 5 && FEMU_RTDB_JSON_NUMBER == 2, "sv_increment kinds");

femu_rtdb_err_t femu_rtdb_sv_parse(const femu_rtdb_sv_spec_t *spec, femu_rtdb_sv_t *out) {
  if (spec == NULL) {
    return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
  }
  if (spec->kind == FEMU_RTDB_JSON_STRING) {
    if (spec->text == NULL || !sv_timestamp(spec->text, spec->text_len)) {
      return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
    }
    out->kind = FEMU_RTDB_SV_TIMESTAMP;
    out->delta = femu_rtdb_number_int(0);
    return FEMU_RTDB_OK;
  }
  /* `{"increment": <number>}` and nothing else (server_value.rs:110-114,122-131). */
  size_t members = spec->kind == FEMU_RTDB_JSON_OBJECT ? spec->members : 0U;
  bool present = members == 1U && spec->has_increment;
  if (!sv_increment(spec->kind, members, present, present ? spec->increment_kind : FEMU_RTDB_JSON_NULL)) {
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

bool femu_rtdb_sv_sibling_allowed(_array const uint8_t *key, size_t len) {
  if (key == NULL) return false;
  if (len == 3U) return key[0] == '.' && key[1] == 's' && key[2] == 'v';
  if (len != 9U) return false;
  return key[0] == '.' && key[1] == 'p' && key[2] == 'r' && key[3] == 'i' && key[4] == 'o' && key[5] == 'r' &&
         key[6] == 'i' && key[7] == 't' && key[8] == 'y';
}

femu_rtdb_number_t femu_rtdb_sv_resolve(const femu_rtdb_sv_t *sv, const femu_rtdb_number_t *existing,
                                        int64_t now_millis) {
  if (sv->kind == FEMU_RTDB_SV_TIMESTAMP) {
    return femu_rtdb_number_int(now_millis);
  }
  return existing != NULL ? femu_rtdb_number_increment(*existing, sv->delta) : sv->delta;
}
