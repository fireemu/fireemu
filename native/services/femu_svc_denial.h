#ifndef FEMU_SVC_DENIAL_H
#define FEMU_SVC_DENIAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The last entry in the method table is the fallback for an unrecognized CEL method. */
static inline uint32_t fs_cel_method_name(uint32_t method)
  _ensures(return == (method <= 4 ? method : 5))
  _ensures(return < 6)
{
  return method < 5U ? method : 5U;
}

#define FEMU_SVC_PRINT_HEX(x) ((_specint)(x) + ((x) < 10 ? 48 : 87))

static inline uint8_t femu_svc_diagnostic_hex(uint8_t nibble)
  _requires(nibble < 16)
  _ensures((_specint)return == FEMU_SVC_PRINT_HEX(nibble))
{
  return (uint8_t)(nibble + (nibble < 10U ? 48U : 87U));
}

/* Return exactly the spelling of one byte. Control bytes use the shortest lowercase hexadecimal escape. */
static inline size_t femu_svc_denial_octet(_array uint8_t *out, uint8_t c)
  _requires(out._length >= 6)
  _ensures(out._length == _old(out._length) && 1 <= return && return <= 6)
  _ensures(return == (c == 34 || c == 92 ? 2 : c < 16 ? 5 : c < 32 || c == 127 ? 6 : 1))
  _ensures(return == 1 ==> out[0] == c)
  _ensures(return == 2 ==> out[0] == 92 && out[1] == c)
  _ensures(return >= 5 ==> out[0] == 92 && out[1] == 117 && out[2] == 123 && out[return - 1] == 125)
  _ensures(return == 5 ==> (_specint)out[3] == FEMU_SVC_PRINT_HEX(c))
  _ensures(return == 6 ==> (_specint)out[3] == FEMU_SVC_PRINT_HEX(c / 16) &&
                           (_specint)out[4] == FEMU_SVC_PRINT_HEX(c % 16))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  if (c == 34U || c == 92U) {
    out[0] = 92U;
    out[1] = c;
    return 2U;
  }
  if (c < 32U || c == 127U) {
    out[0] = 92U;
    out[1] = 117U;
    out[2] = 123U;
    if (c < 16U) {
      out[3] = femu_svc_diagnostic_hex(c);
      out[4] = 125U;
      return 5U;
    }
    out[3] = femu_svc_diagnostic_hex((uint8_t)(c / 16U));
    out[4] = femu_svc_diagnostic_hex((uint8_t)(c % 16U));
    out[5] = 125U;
    return 6U;
  }
  out[0] = c;
  return 1U;
}

/* The cap counts original bytes. An absent identity or an inactive log never displays a UID. */
static inline size_t femu_svc_log_prefix(bool visible, size_t length)
  _ensures(return == (!visible ? 0 : length < 200 ? length : 200))
  _ensures(return <= length && return <= 200)
{
  if (!visible) return 0U;
  return length < 200U ? length : 200U;
}

#endif
