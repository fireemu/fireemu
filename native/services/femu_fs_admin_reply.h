#ifndef FEMU_FS_ADMIN_REPLY_H
#define FEMU_FS_ADMIN_REPLY_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_reply */

/* Publish the borrowed bytes without accessing them. A null pointer paired with an empty payload is preserved. */
static inline bool fsa_ok(_out uint16_t *status, _out const uint8_t **data, _out size_t *length, _plain const uint8_t *json, size_t len)
  _ensures(return && *status == 200 && *length == len && *data == json)
{
  *status = 200U;
  *data = json;
  *length = len;
  return true;
}

/* Unknown methods on a recognized resource use a plain-text 404, including the trailing newline. */
static inline bool fsa_not_found_text(_out uint16_t *status, _out const uint8_t **data, _out size_t *length)
  _ensures(return && *status == 404 && *length == 10)
  _ensures(*data == ((const uint8_t *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (78y :: 111y :: 116y :: 32y :: 70y :: 111y :: 117y :: 110y :: 100y :: 10y :: 0y :: []))))
{
  *status = 404U;
  *data = (const uint8_t *)"Not Found\n";
  *length = 10U;
  return true;
}

/* PAL group: femu_fs_admin_truth */

/* The caller projects the active JSON union member. Objects and arrays are truthy even when empty. */
static inline bool femu_fs_admin_truth(uint32_t kind, bool boolean, int64_t signed_value, uint64_t unsigned_value, double number, size_t len)
  _ensures(kind == 0 ==> !return)
  _ensures(kind == 1 ==> return == boolean)
  _ensures(kind == 2 ==> return == (signed_value != 0))
  _ensures(kind == 7 ==> return == (unsigned_value != 0))
  _ensures(kind == 4 ==> return == (len > 0))
  _ensures(_inline_pulse(pure (($(kind) == 3ul) ==> ($(return) == not (Float64.ieee_eq $(number) (Float64.of_literal "0"))))))
  _ensures((kind == 5 || kind == 6 || kind > 7) ==> return)
{
  if (kind == 0U) return false;
  if (kind == 1U) return boolean;
  if (kind == 2U) return signed_value != 0;
  if (kind == 7U) return unsigned_value != 0U;
  if (kind == 3U) return number != 0.0;
  if (kind == 4U) return len > 0U;
  return true;
}

#endif
