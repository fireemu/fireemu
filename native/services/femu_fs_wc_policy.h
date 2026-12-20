#ifndef FEMU_FS_WC_POLICY_H
#define FEMU_FS_WC_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Exactly one arm must be present, and a supplied database must be a string. */
#define FEMU_FS_WC_ADD 2U
#define FEMU_FS_WC_REMOVE 3U
static inline uint32_t femu_fs_wc_request(bool database, uint32_t kind, bool add, bool remove)
  _ensures(return == ((database && kind != 4) || add == remove ? 0 : add ? 2 : 3))
{
  if ((database && kind != 4U) || add == remove) return 0U;
  return add ? FEMU_FS_WC_ADD : FEMU_FS_WC_REMOVE;
}

/* The stream diagnoses an absent target type after ID admission. A conflicting type fails here. */
#define FEMU_FS_WC_DOCUMENTS 1U
#define FEMU_FS_WC_QUERY 2U
#define FEMU_FS_WC_CONFLICT 3U
static inline uint32_t femu_fs_wc_target(bool documents, bool query)
  _ensures(return == (documents && query ? 3 : documents ? 1 : query ? 2 : 0))
{
  if (documents) return query ? FEMU_FS_WC_CONFLICT : FEMU_FS_WC_DOCUMENTS;
  return query ? FEMU_FS_WC_QUERY : 0U;
}

/* An unsupported array cardinality is distinct from a malformed object, array or name. */
static inline uint32_t femu_fs_wc_documents(bool object, size_t members, bool array, size_t count, bool string)
  _ensures(return == (!object || members != 1 || !array ? 3 : count != 1 ? 12 : string ? 0 : 3))
  _ensures(return == 0 ==> object && members == 1 && array && count == 1 && string)
{
  if (!object || members != 1U || !array) return 3U;
  if (count != 1U) return 12U;
  return string ? 0U : 3U;
}

static inline uint32_t femu_fs_wc_decode(bool valid, bool exhausted)
  _ensures(return == (exhausted ? 8 : valid ? 0 : 3))
{
  if (exhausted) return 8U;
  return valid ? 0U : 3U;
}

/* The path and operator trade places between FieldFilter and UnaryFilter. The operator is a varint tag. */
static inline void femu_fs_wc_filter_tags(bool unary, _out uint32_t *path, _out uint8_t *op, _out uint32_t *outer)
  _ensures(*path == (unary ? 2 : 1))
  _ensures(*op == (unary ? 8 : 16))
  _ensures(*outer == (unary ? 3 : 2))
{
  *path = unary ? 2U : 1U;
  *op = unary ? 8U : 16U;
  *outer = unary ? 3U : 2U;
}

/* Numeric and named directions are accepted, with ascending as the default. */
static inline uint8_t femu_fs_wc_direction(bool numeric, int64_t value, bool descending_name)
  _ensures(return == ((numeric ? value == 2 : descending_name) ? 2 : 1))
{
  if (numeric) return value == 2LL ? 2U : 1U;
  return descending_name ? 2U : 1U;
}

/* One complete, length-delimited ListenResponse, using one of the five supported oneof arms. */
static inline bool femu_fs_wc_payload(uint32_t field, uint8_t wire, size_t consumed, size_t length)
  _ensures(return == (field >= 2 && field <= 6 && wire == 2 && consumed == length))
{
  return wire == 2U && consumed == length && field >= 2U && field <= 6U;
}

/* Strict ProtoJSON omits the default enum value and the empty repeated list independently. */
static inline bool femu_fs_wc_defaults(uint64_t type, uint64_t types, size_t count, bool strict,
                                      _out bool *show_type, _out bool *show_count)
  _ensures(return == (type < types))
  _ensures(*show_type == (!strict || type != 0))
  _ensures(*show_count == (!strict || count != 0))
{
  *show_type = !strict || type != 0U;
  *show_count = !strict || count != 0U;
  return type < types;
}

/* A full response list rejects the extra ID without changing the count or any previously decoded ID. */
static inline bool femu_fs_wc_append_id(_array int32_t *ids, size_t capacity, size_t *count, int32_t id)
  _requires(capacity <= ids._length)
  _ensures(return == (_old(*count) < capacity))
  _ensures(return ==> *count == _old(*count) + 1 && *count <= capacity && ids[_old(*count)] == id)
  _ensures(!return ==> *count == _old(*count))
  _ensures(_forall(size_t i, i < ids._length && (!return || i != _old(*count)) ==> ids[i] == _old(ids[i])))
{
  size_t n = *count;
  if (n >= capacity) return false;
  ids[n] = id;
  *count = n + 1U;
  return true;
}

#endif
