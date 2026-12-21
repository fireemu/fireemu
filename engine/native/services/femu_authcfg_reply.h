#ifndef FEMU_AUTHCFG_REPLY_H
#define FEMU_AUTHCFG_REPLY_H

#include <stddef.h>
#include <stdbool.h>
#include "pal.h"

/* A violation embeds its description twice and its optional field once. A plain refusal embeds only the message. */
static inline size_t femu_authcfg_reply_capacity(bool violation, size_t message, size_t field, size_t limit)
  _ensures(!violation ==> ((_specint)return == (2 * (_specint)message + 96 > (_specint)limit ? 0 : 2 * (_specint)message + 96)))
  _ensures(violation ==> ((_specint)return == (4 * (_specint)message + 2 * (_specint)field + 256 > (_specint)limit ? 0 :
                                             4 * (_specint)message + 2 * (_specint)field + 256)))
  _ensures(return <= limit)
{
  if (!violation) {
    if (limit < 96U || message > (limit - 96U) / 2U) return 0U;
    return 2U * message + 96U;
  }
  if (limit < 256U || message > (limit - 256U) / 4U) return 0U;
  size_t base = 4U * message + 256U;
  if (field > (limit - base) / 2U) return 0U;
  return base + 2U * field;
}

#endif
