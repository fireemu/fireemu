#ifndef FEMU_FS_ADMIN_BATCH_STATUS_H
#define FEMU_FS_ADMIN_BATCH_STATUS_H
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_batch_status */

/* The initial existence check cannot refuse a data-plane mode. Only bulk deletion forwards invalid-argument admission errors. */
static inline const char *femu_fs_batch_admission(uint32_t error, bool bulk, bool check_mode)
  _ensures((error == 7) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (80y :: 69y :: 82y :: 77y :: 73y :: 83y :: 83y :: 73y :: 79y :: 78y :: 95y :: 68y :: 69y :: 78y :: 73y :: 69y :: 68y :: 0y :: []))))
  _ensures((error == 5 && check_mode) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (70y :: 65y :: 73y :: 76y :: 69y :: 68y :: 95y :: 80y :: 82y :: 69y :: 67y :: 79y :: 78y :: 68y :: 73y :: 84y :: 73y :: 79y :: 78y :: 0y :: []))))
  _ensures((error == 2 && bulk) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 95y :: 65y :: 82y :: 71y :: 85y :: 77y :: 69y :: 78y :: 84y :: 0y :: []))))
  _ensures(!((error == 7) || (error == 5 && check_mode) || (error == 2 && bulk)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 78y :: 84y :: 69y :: 82y :: 78y :: 65y :: 76y :: 0y :: []))))
{
  if (error == 7) return "PERMISSION_DENIED";
  if (error == 5 && check_mode) return "FAILED_PRECONDITION";
  if (error == 2 && bulk) return "INVALID_ARGUMENT";
  return "INTERNAL";
}

/* Conflicts with a live transaction and a deadlock both surface as ABORTED. */
static inline const char *femu_fs_batch_stage_error(uint32_t error)
  _ensures((error == 9) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (82y :: 69y :: 83y :: 79y :: 85y :: 82y :: 67y :: 69y :: 95y :: 69y :: 88y :: 72y :: 65y :: 85y :: 83y :: 84y :: 69y :: 68y :: 0y :: []))))
  _ensures((error == 2) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 95y :: 65y :: 82y :: 71y :: 85y :: 77y :: 69y :: 78y :: 84y :: 0y :: []))))
  _ensures((error == 6 || error == 11 || error == 12) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (65y :: 66y :: 79y :: 82y :: 84y :: 69y :: 68y :: 0y :: []))))
  _ensures(!((error == 9) || (error == 2) || (error == 6 || error == 11 || error == 12)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 78y :: 84y :: 69y :: 82y :: 78y :: 65y :: 76y :: 0y :: []))))
{
  if (error == 9) return "RESOURCE_EXHAUSTED";
  if (error == 2) return "INVALID_ARGUMENT";
  if (error == 6 || error == 11 || error == 12) return "ABORTED";
  return "INTERNAL";
}

/* A failed write without a service message uses the operation-specific fallback. */
static inline const char *femu_fs_batch_stage_message(uint32_t error, bool importing)
  _ensures((error == 9 && importing) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (82y :: 101y :: 115y :: 111y :: 117y :: 114y :: 99y :: 101y :: 32y :: 101y :: 120y :: 104y :: 97y :: 117y :: 115y :: 116y :: 101y :: 100y :: 46y :: 0y :: []))))
  _ensures((error == 9 && !importing) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 118y :: 101y :: 110y :: 116y :: 32y :: 113y :: 117y :: 101y :: 117y :: 101y :: 32y :: 101y :: 120y :: 104y :: 97y :: 117y :: 115y :: 116y :: 101y :: 100y :: 0y :: []))))
  _ensures((error == 2 && importing) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 32y :: 100y :: 111y :: 99y :: 117y :: 109y :: 101y :: 110y :: 116y :: 32y :: 105y :: 110y :: 32y :: 101y :: 120y :: 112y :: 111y :: 114y :: 116y :: 46y :: 0y :: []))))
  _ensures((error == 2 && !importing) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (84y :: 114y :: 97y :: 110y :: 115y :: 97y :: 99y :: 116y :: 105y :: 111y :: 110y :: 32y :: 116y :: 111y :: 111y :: 32y :: 98y :: 105y :: 103y :: 46y :: 32y :: 68y :: 101y :: 99y :: 114y :: 101y :: 97y :: 115y :: 101y :: 32y :: 116y :: 114y :: 97y :: 110y :: 115y :: 97y :: 99y :: 116y :: 105y :: 111y :: 110y :: 32y :: 115y :: 105y :: 122y :: 101y :: 46y :: 0y :: []))))
  _ensures((error == 6 || error == 11 || error == 12) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (65y :: 98y :: 111y :: 114y :: 116y :: 101y :: 100y :: 32y :: 100y :: 117y :: 101y :: 32y :: 116y :: 111y :: 32y :: 99y :: 114y :: 111y :: 115y :: 115y :: 45y :: 116y :: 114y :: 97y :: 110y :: 115y :: 97y :: 99y :: 116y :: 105y :: 111y :: 110y :: 32y :: 99y :: 111y :: 110y :: 116y :: 101y :: 110y :: 116y :: 105y :: 111y :: 110y :: 46y :: 0y :: []))))
  _ensures(!((error == 9 && importing) || (error == 9 && !importing) || (error == 2 && importing) || (error == 2 && !importing) || (error == 6 || error == 11 || error == 12)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 117y :: 116y :: 32y :: 111y :: 102y :: 32y :: 109y :: 101y :: 109y :: 111y :: 114y :: 121y :: 0y :: []))))
{
  if (error == 9 && importing) return "Resource exhausted.";
  if (error == 9 && !importing) return "event queue exhausted";
  if (error == 2 && importing) return "Invalid document in export.";
  if (error == 2 && !importing) return "Transaction too big. Decrease transaction size.";
  if (error == 6 || error == 11 || error == 12) return "Aborted due to cross-transaction contention.";
  return "out of memory";
}

#endif
