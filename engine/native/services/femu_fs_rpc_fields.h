#ifndef FEMU_FS_RPC_FIELDS_H
#define FEMU_FS_RPC_FIELDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Field decisions return zero for a skippable tag. Only a recognized field with the right wire type changes the destination. */
static inline uint32_t femu_fs_rpc_timestamp_field(uint32_t field, uint32_t wire)
  _ensures(return == (wire == 0 && (field == 1 || field == 2) ? field : 0))
{
  if (wire != 0U || field > 2U) return 0U;
  return field;
}

/* Read selectors retain the low 32 bits. Ordinary timestamps reject invalid nanos before narrowing. The failure value is outside uint32_t. */
static inline uint64_t femu_fs_rpc_nanos(uint64_t raw, bool selector)
  _ensures(return == (!selector && raw >= 1000000000 ? 4294967296 : raw % 4294967296))
{
  if (!selector && raw >= 1000000000ULL) return 4294967296ULL;
  return raw % 4294967296ULL;
}

/* Decode a protobuf int64 without an out-of-range conversion to a signed type. */
static inline int64_t femu_fs_rpc_int64(uint64_t raw)
  _ensures(raw < 9223372036854775808 ==> (_specint)return == (_specint)raw)
  _ensures(raw >= 9223372036854775808 ==> (_specint)return == (_specint)raw - 18446744073709551616)
{
  if (raw < 9223372036854775808ULL) return (int64_t)raw;
  return -1LL - (int64_t)(18446744073709551615ULL - raw);
}

/* A scalar wrapper has one value field. Reject a truncated fixed64 before copying its eight bytes. */
static inline uint32_t femu_fs_rpc_wrapper(uint32_t field, uint32_t wire, bool fixed, uint32_t remaining)
  _ensures(return == (field != 1 || (fixed ? wire != 1 : wire != 0) ? 0 : fixed && remaining < 8 ? 2 : 1))
{
  if (field != 1U || wire != (fixed ? 1U : 0U)) return 0U;
  return fixed && remaining < 8U ? 2U : 1U;
}

/* Precondition rejects a wrong wire type or a change of oneof alternative (3). Repeating the same alternative is valid. */
static inline uint32_t femu_fs_rpc_precondition(uint32_t field, uint32_t wire, bool exists, bool update_time)
  _ensures(return == (field == 1 ? (wire == 0 && !update_time ? 1 : 3) : field == 2 ? (wire == 2 && !exists ? 2 : 3) : 0))
{
  if (field == 1U) return wire != 0U || update_time ? 3U : 1U;
  if (field == 2U) return wire != 2U || exists ? 3U : 2U;
  return 0U;
}

/* TransactionOptions skips unknown tags and rejects a conflicting read-only or read-write arm (1). */
static inline uint32_t femu_fs_rpc_tx_option(uint32_t field, uint32_t wire, bool seen_ro, bool seen_rw)
  _ensures(return == (wire != 2 ? 0 : field == 2 ? (seen_rw ? 1 : 2) : field == 3 ? (seen_ro ? 1 : 3) : 0))
{
  if (wire != 2U) return 0U;
  if (field == 2U) return seen_rw ? 1U : 2U;
  if (field == 3U) return seen_ro ? 1U : 3U;
  return 0U;
}

/* DocumentMask and Projection store the first 32 entries. Further entries are still decoded. */
static inline size_t femu_fs_rpc_mask_next(size_t count)
  _ensures(return == (count < 32 ? count + 1 : count))
  _ensures(return != count ==> (count < 32 && return <= 32))
{
  return count < 32U ? count + 1U : count;
}

/* Classify a field transform as a path (1), server time (2), numeric operand (3), or array operand (6). */
static inline uint32_t femu_fs_rpc_transform_field(uint32_t field, uint32_t wire)
  _ensures(return == (wire == 0 && field == 2 ? 2 : wire != 2 ? 0 : field == 1 ? 1 :
                      field >= 3 && field <= 5 ? 3 : field == 6 || field == 7 ? 6 : 0))
{
  if (field == 2U && wire == 0U) return 2U;
  if (wire != 2U) return 0U;
  if (field == 1U) return 1U;
  if (field >= 3U && field <= 5U) return 3U;
  if (field == 6U || field == 7U) return 6U;
  return 0U;
}

static inline bool femu_fs_rpc_transform_valid(size_t path_len, size_t operators)
  _ensures(return == (path_len != 0 && operators == 1))
{
  return path_len > 0U && operators == 1U;
}

/* In the first pass only operation arms and repeated update transforms are needed. Masks and preconditions belong to the decoding pass. */
static inline uint32_t femu_fs_rpc_write_field(uint32_t field, uint32_t wire, bool counting)
  _ensures(return == (wire == 2 && 1 <= field && field <= 7 && !(counting && (field == 3 || field == 4)) ? field : 0))
{
  if (wire != 2U || field > 7U) return 0U;
  if (counting && (field == 3U || field == 4U)) return 0U;
  return field;
}

/* The last payload wins for the operation oneof. Masks, preconditions and transforms are independent of that choice. */
static inline bool femu_fs_rpc_write_selected(uint32_t field, uint32_t payload, uint32_t last)
  _ensures(return == (payload == last || (field != 1 && field != 2 && field != 5 && field != 6)))
{
  if (field == 1U || field == 2U || field == 5U || field == 6U) return payload == last;
  return true;
}

static inline bool femu_fs_rpc_write_valid(uint32_t last, size_t transforms, bool document_transform)
  _ensures(return == (last != 0 && transforms <= 500 && (!document_transform || transforms == 0)))
{
  if (last == 0U || transforms > 500U) return false;
  return !document_transform || transforms == 0U;
}

static inline bool femu_fs_rpc_document_transform(size_t name_len, size_t transforms)
  _ensures(return == (name_len != 0 && 1 <= transforms && transforms <= 500))
{
  return transforms != 0U && transforms <= 500U && name_len != 0U;
}

/* A repeated field can require non-null storage even for an empty list. The caller supplies SIZE_MAX divided by the element size. */
static inline size_t femu_fs_rpc_array_slots(size_t count, size_t max_slots)
  _ensures(return == (count > max_slots || max_slots == 0 ? 0 : count == 0 ? 1 : count))
  _ensures(return <= max_slots)
{
  size_t slots = count == 0U ? 1U : count;
  return slots <= max_slots ? slots : 0U;
}
#endif
