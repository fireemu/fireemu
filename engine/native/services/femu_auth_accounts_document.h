#ifndef FEMU_AUTH_ACCOUNTS_DOCUMENT_H
#define FEMU_AUTH_ACCOUNTS_DOCUMENT_H
#include <stdbool.h>
#include "pal.h"

static inline bool femu_auth_accounts_shape(bool object, bool present, bool array)
  _ensures(return == (object && (!present || array)))
{
  return object && (!present || array);
}
#endif
