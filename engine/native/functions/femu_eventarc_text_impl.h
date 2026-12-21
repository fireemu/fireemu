#ifndef FEMU_EVENTARC_TEXT_IMPL_H
#define FEMU_EVENTARC_TEXT_IMPL_H

/* Public parsers, included by femu_eventarc_strict.c. */
#include "femu_eventarc_text.h"

bool femu_ea_base64_len(const char *text, size_t len, size_t *out_len) {
  return femu_ea_base64_size((const uint8_t *)text, len, out_len);
}

bool femu_ea_parse_rfc3339_ts(const char *text, size_t len, int64_t *out_sec, uint32_t *out_nsec) {
  return femu_ea_ts_parse((const uint8_t *)text, len, out_sec, out_nsec);
}

#endif
