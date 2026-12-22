#ifndef FEMU_FS_OVERRIDE_POLICY_H
#define FEMU_FS_OVERRIDE_POLICY_H
#include <stdbool.h>
#include "pal.h"

/* Deploy checks field presence before inspecting any mode values. */
static inline bool femu_fs_override_missing_mode(bool deploy, bool order, bool array)
  _ensures(return == (deploy && ((order && array) || (!order && !array))))
{
  return deploy && order == array;
}
#endif
