#ifndef FEMU_AUTH_ARTIFACT_PROVIDERS_H
#define FEMU_AUTH_ARTIFACT_PROVIDERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Reject missing or unsupported identities, skip derived rows, and append only within capacity. */
static inline uint32_t femu_auth_artifact_provider(bool supported, bool derived, size_t used, size_t capacity)
  _ensures(!supported ==> return == 0)
  _ensures(supported && derived ==> return == 1)
  _ensures(supported && !derived && used >= capacity ==> return == 0)
  _ensures(supported && !derived && used < capacity ==> return == 2)
  _ensures(return == 2 ==> used < capacity)
{
  if (!supported) return 0U;
  if (derived) return 1U;
  return used < capacity ? 2U : 0U;
}

#endif
