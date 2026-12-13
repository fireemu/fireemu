#ifndef FEMU_PIPELINE_VALUE_WIRE_H
#define FEMU_PIPELINE_VALUE_WIRE_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* 0 denotes a shared digit, 1 a standard digit, 2 a URL-safe digit and 3 a refusal. */
static inline uint32_t femu_pipeline_digit(uint8_t c)
  _ensures((return == 0) == ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57)))
  _ensures((return == 1) == (c == 43 || c == 47))
  _ensures((return == 2) == (c == 45 || c == 95))
  _ensures(return <= 3)
{
  if ((c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U)) return 0U;
  if (c == 43U || c == 47U) return 1U;
  if (c == 45U || c == 95U) return 2U;
  return 3U;
}

#ifndef C2PULSE
/* ExecutePipeline bytesValue strips all trailing padding and forbids mixed alphabets. */
static inline bool femu_pipeline_bytes_valid(const uint8_t *bytes, size_t len) {
  while (len && bytes[len - 1U] == '=') --len;
  if (len % 4U == 1U) return false;
  uint32_t alphabet = 0U;
  for (size_t i = 0U; i < len; ++i) {
    alphabet |= femu_pipeline_digit(bytes[i]);
    if (alphabet == 3U) return false;
  }
  return true;
}
#endif
#endif
