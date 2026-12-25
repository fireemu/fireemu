#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#undef memcpy
#undef memmove

#include "../../native/base/femu_utf8.c"

uint8_t nondet_u8(void);
size_t nondet_size(void);

/* Independent mathematical RFC 3629 reference decoder on a single code point */
static size_t ref_rfc3629_decode(const uint8_t *b, size_t rem, uint32_t *out_cp) {
  if (rem == 0U) {
    return 0U;
  }
  uint32_t b0 = b[0U];
  if (b0 <= 0x7FU) {
    *out_cp = b0;
    return 1U;
  }
  if ((b0 & 0xE0U) == 0xC0U) {
    if (rem < 2U || (b[1U] & 0xC0U) != 0x80U) {
      return 0U;
    }
    uint32_t cp = ((b0 & 0x1FU) << 6) | (b[1U] & 0x3FU);
    if (cp < 0x80U) {
      return 0U; /* overlong */
    }
    *out_cp = cp;
    return 2U;
  }
  if ((b0 & 0xF0U) == 0xE0U) {
    if (rem < 3U || (b[1U] & 0xC0U) != 0x80U || (b[2U] & 0xC0U) != 0x80U) {
      return 0U;
    }
    uint32_t cp = ((b0 & 0x0FU) << 12) | ((uint32_t)(b[1U] & 0x3FU) << 6) | (b[2U] & 0x3FU);
    if (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU)) {
      return 0U; /* overlong or UTF-16 surrogate */
    }
    *out_cp = cp;
    return 3U;
  }
  if ((b0 & 0xF8U) == 0xF0U) {
    if (rem < 4U || (b[1U] & 0xC0U) != 0x80U || (b[2U] & 0xC0U) != 0x80U ||
        (b[3U] & 0xC0U) != 0x80U) {
      return 0U;
    }
    uint32_t cp = ((b0 & 0x07U) << 18) | ((uint32_t)(b[1U] & 0x3FU) << 12) |
                  ((uint32_t)(b[2U] & 0x3FU) << 6) | (b[3U] & 0x3FU);
    if (cp < 0x10000U || cp > 0x10FFFFU) {
      return 0U; /* overlong or > U+10FFFF */
    }
    *out_cp = cp;
    return 4U;
  }
  return 0U;
}

/* Prove exact equivalence between `femu_utf8_validate` + `femu_utf8_utf16_units` and RFC 3629 on 0..6 bytes */
void proof_utf8_rfc3629_equiv(void) {
  uint8_t buf[6];
  size_t len = nondet_size();
  __CPROVER_assume(len <= 6U);
  for (size_t i = 0U; i < 6U; i++) {
    buf[i] = nondet_u8();
  }

  bool ref_ok = true;
  size_t ref_units = 0U;
  size_t pos = 0U;
  while (pos < len) {
    uint32_t cp = 0U;
    size_t w = ref_rfc3629_decode(buf + pos, len - pos, &cp);
    if (w == 0U) {
      ref_ok = false;
      break;
    }
    ref_units += (cp >= 0x10000U) ? 2U : 1U;
    pos += w;
  }

  bool prod_ok = femu_utf8_validate(buf, len);
  assert(prod_ok == ref_ok);

  size_t prod_units = 999U;
  bool units_ok = femu_utf8_utf16_units(buf, len, &prod_units);
  assert(units_ok == ref_ok);
  if (ref_ok) {
    assert(prod_units == ref_units);
  }
}

/* Prove memory/bounds safety of Firestore ID validation on arbitrary 0..6 byte inputs */
void proof_firestore_id_safety(void) {
  uint8_t buf[6];
  size_t len = nondet_size();
  __CPROVER_assume(len <= 6U);
  for (size_t i = 0U; i < 6U; i++) {
    buf[i] = nondet_u8();
  }
  femu_slice_t s = femu_slice_from_bytes(buf, len);
  femu_path_err_t e = femu_firestore_validate_id(s);
  if (len == 0U) {
    assert(e == FEMU_PATH_ERR_EMPTY_ID);
  }
  if (e == FEMU_PATH_OK) {
    assert(femu_utf8_validate(buf, len));
    assert(!(len >= 4U && buf[0] == '_' && buf[1] == '_' && buf[len - 2U] == '_' && buf[len - 1U] == '_'));
  }
}
