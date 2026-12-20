#ifndef FEMU_FS_GRPC_FIELDS_H
#define FEMU_FS_GRPC_FIELDS_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* These four requests reject a wrong wire type for a known field. Unknown numbers still pass through the decoder. */
static inline bool femu_fs_grpc_collection_ids_wire(uint32_t field, uint8_t wire)
  _ensures(return == (field == 0 || field > 4 || (field == 2 ? wire == 0 : wire == 2)))
{
  if (field == 2U) return wire == 0U;
  return field == 0U || field > 4U || wire == 2U;
}

static inline bool femu_fs_grpc_partition_wire(uint32_t field, uint8_t wire)
  _ensures(return == (field == 0 || field > 6 || ((field == 3 || field == 5) ? wire == 0 : wire == 2)))
{
  if (field == 3U || field == 5U) return wire == 0U;
  return field == 0U || field > 6U || wire == 2U;
}

static inline bool femu_fs_grpc_documents_wire(uint32_t field, uint8_t wire)
  _ensures(return == (field == 0 || field == 5 || field == 9 || field == 11 || field > 12 ||
                      ((field == 3 || field == 12) ? wire == 0 : wire == 2)))
{
  if (field == 3U || field == 12U) return wire == 0U;
  if (field == 1U || field == 2U || field == 4U || (field >= 6U && field <= 8U) || field == 10U)
    return wire == 2U;
  return true;
}

static inline bool femu_fs_grpc_batch_write_wire(uint32_t field, uint8_t wire)
  _ensures(return == (field == 0 || field > 3 || wire == 2))
{
  if (field >= 1U && field <= 3U) return wire == 2U;
  return true;
}

/* Other requests skip unrecognized fields, including a familiar number with an unexpected wire type. */
static inline bool femu_fs_grpc_range_field(uint32_t field, uint8_t wire, uint32_t last)
  _ensures(return == (wire == 2 && field >= 1 && field <= last))
{
  return wire == 2U && field > 0U && field <= last;
}

static inline bool femu_fs_grpc_get_field(uint32_t field, uint8_t wire)
  _ensures(return == (wire == 2 && (field == 1 || field == 2 || field == 3 || field == 5)))
{
  return wire == 2U && ((field >= 1U && field <= 3U) || field == 5U);
}

static inline bool femu_fs_grpc_batch_get_field(uint32_t field, uint8_t wire)
  _ensures(return == (wire == 2 && (field == 1 || field == 2 || field == 3 || field == 4 || field == 5 || field == 7)))
{
  return wire == 2U && ((field >= 1U && field <= 5U) || field == 7U);
}

static inline bool femu_fs_grpc_query_field(uint32_t field, uint8_t wire)
  _ensures(return == (wire == 2 && (field == 1 || field == 2 || field == 5 || field == 6 || field == 7 || field == 10)))
{
  return wire == 2U && (field == 1U || field == 2U || (field >= 5U && field <= 7U) || field == 10U);
}

static inline bool femu_fs_grpc_aggregate_field(uint32_t field, uint8_t wire)
  _ensures(return == (wire == 2 && (field == 1 || field == 2 || field == 4 || field == 5 || field == 6 || field == 8)))
{
  return wire == 2U && (field == 1U || field == 2U || (field >= 4U && field <= 6U) || field == 8U);
}

/* In the Listen request and response readers, zero selects the skip path. Preserve the original wire type for skipping. */
static inline uint32_t femu_fs_grpc_listen_field(uint32_t field, uint8_t wire)
  _ensures(return == (((wire == 2 && (field == 1 || field == 2)) || (wire == 0 && field == 3)) ? field : 0))
{
  if (field == 3U && wire == 0U) return field;
  if ((field == 1U || field == 2U) && wire == 2U) return field;
  return 0U;
}

static inline uint32_t femu_fs_grpc_target_field(uint32_t field, uint8_t wire)
  _ensures(return == (((wire == 2 && (field == 2 || field == 3 || field == 4 || field == 11)) ||
                       (wire == 0 && (field == 5 || field == 6))) ? field : 0))
{
  if (wire == 0U && (field == 5U || field == 6U)) return field;
  if (wire == 2U && ((field >= 2U && field <= 4U) || field == 11U)) return field;
  return 0U;
}

static inline uint32_t femu_fs_grpc_target_change_field(uint32_t field, uint8_t wire)
  _ensures(return == (((wire == 0 && (field == 1 || field == 2)) ||
                       (wire == 2 && (field == 3 || field == 4 || field == 6))) ? field : 0))
{
  if (wire == 0U && (field == 1U || field == 2U)) return field;
  if (wire == 2U && (field == 3U || field == 4U || field == 6U)) return field;
  return 0U;
}

static inline uint32_t femu_fs_grpc_document_change_field(uint32_t field, uint8_t wire)
  _ensures(return == (((wire == 2 && field == 1) || (wire == 0 && (field == 5 || field == 6))) ? field : 0))
{
  if (wire == 2U && field == 1U) return field;
  if (wire == 0U && (field == 5U || field == 6U)) return field;
  return 0U;
}

/* DocumentDelete carries removed_target_ids in field 6. DocumentRemove carries them in field 2. */
static inline uint32_t femu_fs_grpc_removal_field(uint32_t field, uint8_t wire, bool deleted)
  _ensures(return == (((wire == 2 && (field == 1 || field == 4)) ||
                       (wire == 0 && field == (deleted ? 6 : 2))) ? field : 0))
{
  if (wire == 2U && (field == 1U || field == 4U)) return field;
  if (wire == 0U && field == (deleted ? 6U : 2U)) return field;
  return 0U;
}

#endif
