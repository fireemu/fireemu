#ifndef FEMU_FS_CATALOG_NAMES_H
#define FEMU_FS_CATALOG_NAMES_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_catalog_names */

/* The database descriptors have wire spellings and defaults that are independent of how they are stored. */
static inline const char *fsa_type_name(uint32_t value)
  _ensures((value == 1) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (68y :: 65y :: 84y :: 65y :: 83y :: 84y :: 79y :: 82y :: 69y :: 95y :: 77y :: 79y :: 68y :: 69y :: 0y :: []))))
  _ensures(!((value == 1)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (70y :: 73y :: 82y :: 69y :: 83y :: 84y :: 79y :: 82y :: 69y :: 95y :: 78y :: 65y :: 84y :: 73y :: 86y :: 69y :: 0y :: []))))
{
  if (value == 1) return "DATASTORE_MODE";
  return "FIRESTORE_NATIVE";
}

static inline const char *fsa_edition_name(uint32_t value)
  _ensures((value == 1) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (69y :: 78y :: 84y :: 69y :: 82y :: 80y :: 82y :: 73y :: 83y :: 69y :: 0y :: []))))
  _ensures(!((value == 1)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (83y :: 84y :: 65y :: 78y :: 68y :: 65y :: 82y :: 68y :: 0y :: []))))
{
  if (value == 1) return "ENTERPRISE";
  return "STANDARD";
}

static inline const char *fsa_concurrency_name(uint32_t value)
  _ensures((value == 1) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (79y :: 80y :: 84y :: 73y :: 77y :: 73y :: 83y :: 84y :: 73y :: 67y :: 0y :: []))))
  _ensures((value == 2) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (79y :: 80y :: 84y :: 73y :: 77y :: 73y :: 83y :: 84y :: 73y :: 67y :: 95y :: 87y :: 73y :: 84y :: 72y :: 95y :: 69y :: 78y :: 84y :: 73y :: 84y :: 89y :: 95y :: 71y :: 82y :: 79y :: 85y :: 80y :: 83y :: 0y :: []))))
  _ensures(!((value == 1) || (value == 2)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (80y :: 69y :: 83y :: 83y :: 73y :: 77y :: 73y :: 83y :: 84y :: 73y :: 67y :: 0y :: []))))
{
  if (value == 1) return "OPTIMISTIC";
  if (value == 2) return "OPTIMISTIC_WITH_ENTITY_GROUPS";
  return "PESSIMISTIC";
}

/* The HTTP reason phrase is used by the data-plane route for both successful and refused Admin calls. */
static inline const char *fsa_reason(uint16_t status)
  _ensures((status == 200) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (79y :: 75y :: 0y :: []))))
  _ensures((status == 400) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (66y :: 97y :: 100y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 0y :: []))))
  _ensures((status == 403) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (70y :: 111y :: 114y :: 98y :: 105y :: 100y :: 100y :: 101y :: 110y :: 0y :: []))))
  _ensures((status == 404) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (78y :: 111y :: 116y :: 32y :: 70y :: 111y :: 117y :: 110y :: 100y :: 0y :: []))))
  _ensures((status == 409) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (67y :: 111y :: 110y :: 102y :: 108y :: 105y :: 99y :: 116y :: 0y :: []))))
  _ensures((status == 429) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (84y :: 111y :: 111y :: 32y :: 77y :: 97y :: 110y :: 121y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 115y :: 0y :: []))))
  _ensures((status == 501) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (78y :: 111y :: 116y :: 32y :: 73y :: 109y :: 112y :: 108y :: 101y :: 109y :: 101y :: 110y :: 116y :: 101y :: 100y :: 0y :: []))))
  _ensures(!((status == 200) || (status == 400) || (status == 403) || (status == 404) || (status == 409) || (status == 429) || (status == 501)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 110y :: 116y :: 101y :: 114y :: 110y :: 97y :: 108y :: 32y :: 83y :: 101y :: 114y :: 118y :: 101y :: 114y :: 32y :: 69y :: 114y :: 114y :: 111y :: 114y :: 0y :: []))))
{
  if (status == 200) return "OK";
  if (status == 400) return "Bad Request";
  if (status == 403) return "Forbidden";
  if (status == 404) return "Not Found";
  if (status == 409) return "Conflict";
  if (status == 429) return "Too Many Requests";
  if (status == 501) return "Not Implemented";
  return "Internal Server Error";
}

/* The ordinal in the REST code table maps to the status used in the error envelope. Unknown codes are INTERNAL. */
static inline uint16_t femu_fs_catalog_http_status(size_t index)
  _ensures(return == (index < 2 ? 400 : index == 2 ? 403 : index == 3 ? 404 : index < 6 ? 409 :
                      index == 6 ? 429 : index == 8 ? 501 : 500))
{
  if (index < 2U) return 400U;
  if (index == 2U) return 403U;
  if (index == 3U) return 404U;
  if (index < 6U) return 409U;
  if (index == 6U) return 429U;
  if (index == 8U) return 501U;
  return 500U;
}

#endif
