#ifndef FEMU_FS_WRITE_POLICY_H
#define FEMU_FS_WRITE_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Write.operation has four alternatives: update, delete, verify and transform. */
static inline bool femu_fs_write_operation(uint32_t field)
  _ensures(return == (field == 1 || field == 2 || field == 5 || field == 6))
{
  return field == 1U || field == 2U || field == 5U || field == 6U;
}

/* An exhausted parser takes precedence over the generic object-shape diagnostic. */
static inline uint32_t femu_fs_write_json_status(bool exhausted, bool parsed, bool object)
  _ensures(return == (exhausted ? 8 : parsed && object ? 0 : 3))
{
  if (exhausted) return 8U;
  return parsed && object ? 0U : 3U;
}

#define FEMU_FS_WRITE_ARRAY 1U
#define FEMU_FS_WRITE_BAD_ARRAY 2U

/* A missing writes field and an explicit JSON null both denote an empty batch. */
static inline uint32_t femu_fs_write_json_array(bool present, uint32_t kind)
  _ensures(return == (!present || kind == 0 ? 0 : kind == 5 ? 1 : 2))
{
  if (!present || kind == 0U) return 0U;
  return kind == 5U ? FEMU_FS_WRITE_ARRAY : FEMU_FS_WRITE_BAD_ARRAY;
}

/* The validator has checked the alphabet and padding. Normalize both alphabets and skip CR, LF and padding. */
#define FEMU_FS_WRITE_NO_BYTE 256U
static inline uint32_t femu_fs_write_char(uint8_t byte)
  _ensures(return == (byte == 10 || byte == 13 || byte == 61 ? 256 : byte == 45 ? 43 : byte == 95 ? 47 : byte))
{
  if (byte == 10U || byte == 13U || byte == 61U) return FEMU_FS_WRITE_NO_BYTE;
  if (byte == 45U) return 43U;
  if (byte == 95U) return 47U;
  return byte;
}

/* The low pending bits of the previous sextet precede the next six. The first sextet produces no byte. */
static inline uint32_t femu_fs_write_octet(uint8_t previous, uint8_t digit, uint32_t *pending)
  _requires(previous < 64 && digit < 64)
  _requires(*pending == 0 || *pending == 2 || *pending == 4 || *pending == 6)
  _ensures(*pending == (_old(*pending) == 0 ? 6 : _old(*pending) - 2))
  _ensures((_old(*pending) == 0) == (return == 256))
  _ensures(_old(*pending) != 0 ==> return < 256)
  _ensures(_old(*pending) == 6 ==> return == previous * 4 + digit / 16)
  _ensures(_old(*pending) == 4 ==> return == (previous % 16) * 16 + digit / 4)
  _ensures(_old(*pending) == 2 ==> return == (previous % 4) * 64 + digit)
{
  uint32_t bits = *pending;
  if (bits == 0U) {
    *pending = 6U;
    return FEMU_FS_WRITE_NO_BYTE;
  }
  *pending = bits - 2U;
  if (bits == 6U) return (uint32_t)previous * 4U + (uint32_t)digit / 16U;
  if (bits == 4U) return ((uint32_t)previous % 16U) * 16U + (uint32_t)digit / 4U;
  return ((uint32_t)previous % 4U) * 64U + (uint32_t)digit;
}

/* Terminal classifications are observed by the transport even when the first frame has no database. */
static inline uint32_t femu_fs_write_terminal(bool open, bool empty, size_t id, size_t token, size_t writes)
  _ensures(return == (empty ? 2 : !open && token > 0 && id == 0 && writes == 0 ? 1 : 0))
{
  if (empty) return 2U;
  if (!open && token > 0U && id == 0U && writes == 0U) return 1U;
  return 0U;
}

#define FEMU_FS_WRITE_MISSING_DATABASE 1U
#define FEMU_FS_WRITE_RESUME_ID 2U
#define FEMU_FS_WRITE_RESUME_TOKEN 3U
#define FEMU_FS_WRITE_NONEMPTY_BATCH 4U

static inline uint32_t femu_fs_write_handshake(size_t database, size_t id, size_t token, size_t writes)
  _ensures(return == (database == 0 ? 1 : id != 0 ? 2 : token != 0 ? 3 : writes != 0 ? 4 : 0))
{
  if (database == 0U) return FEMU_FS_WRITE_MISSING_DATABASE;
  if (id != 0U) return FEMU_FS_WRITE_RESUME_ID;
  if (token != 0U) return FEMU_FS_WRITE_RESUME_TOKEN;
  if (writes != 0U) return FEMU_FS_WRITE_NONEMPTY_BATCH;
  return 0U;
}

#define FEMU_FS_WRITE_NAMED_ACK 1U
#define FEMU_FS_WRITE_SHORT_OR_LONG 2U
#define FEMU_FS_WRITE_CHECK_ACK 3U

/* Only an unnamed continuation carrying exactly sixteen bytes may read the two eight-byte token fields. */
static inline uint32_t femu_fs_write_ack(size_t database, size_t id, size_t token)
  _ensures(return == (database != 0 || id != 0 ? 1 : token == 0 ? 0 : token == 16 ? 3 : 2))
  _ensures(return == 3 ==> token == 16)
{
  if (database != 0U || id != 0U) return FEMU_FS_WRITE_NAMED_ACK;
  if (token == 0U) return 0U;
  return token == 16U ? FEMU_FS_WRITE_CHECK_ACK : FEMU_FS_WRITE_SHORT_OR_LONG;
}

/* Preserve the existing unsigned sequence rollover. Failed publications restore the saved sequence. */
static inline uint64_t femu_fs_write_advance(uint64_t issued)
  _ensures(issued == 18446744073709551615 ==> return == 0)
  _ensures(issued < 18446744073709551615 ==> return == issued + 1)
{
  return issued == UINT64_MAX ? 0ULL : issued + 1ULL;
}

/* A truncated or failed decimal formatting operation cannot supply a byte count to an encoder. */
static inline uint32_t femu_fs_grpc_print_length(int32_t written, uint32_t capacity)
  _ensures(return == 0 || return < capacity)
  _ensures((_specint)return == (written > 0 && (_specint)written < (_specint)capacity ? (_specint)written : 0))
{
  if (written <= 0 || (uint32_t)written >= capacity) return 0U;
  return (uint32_t)written;
}

#endif
