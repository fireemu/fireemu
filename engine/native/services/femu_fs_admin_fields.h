#ifndef FEMU_FS_ADMIN_FIELDS_H
#define FEMU_FS_ADMIN_FIELDS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_fields */

/* Enterprise supports individual TTL reads and updates. Datastore does not use this API. */
static inline bool femu_fs_field_supported(bool datastore, bool enterprise, bool individual, bool index)
  _ensures(return == (!datastore && (!enterprise || (individual && !index))))
{
  return !datastore && (!enterprise || (individual && !index));
}

/* A PATCH requires an individual path. GET is valid on both kinds of resource. */
static inline uint32_t femu_fs_field_method(bool patch, bool get, size_t len)
  _ensures(return == (patch ? (len > 0 ? 3 : 0) : get ? (len > 0 ? 2 : 1) : 0))
{
  if (patch) return len > 0U ? 3U : 0U;
  if (!get) return 0U;
  return len > 0U ? 2U : 1U;
}

/* Only parameters that apply to this method and resource must be unique. */
static inline bool femu_fs_field_unique(uint32_t method, bool mask, bool filter, bool size, bool token)
  _ensures(return == ((method == 3 && mask) || (method == 1 && (filter || size || token))))
{
  if (method == 3U) return mask;
  if (method != 1U) return false;
  return filter || size || token;
}

/* The built-in default group is visible only through a wildcard read. Both names must fit in their catalog records. */
static inline bool femu_fs_field_resource(size_t project, size_t database, bool valid, bool wildcard, bool patch, bool builtin)
  _ensures(return == (project < 64 && database < 64 && (valid || (wildcard && !patch && builtin))))
{
  if (project >= 64U || database >= 64U) return false;
  return valid || (wildcard && !patch && builtin);
}

/* Repeated paths are idempotent. Reject an unknown nonempty path without changing either selection. */
static inline bool femu_fs_field_mask(bool empty, bool is_index, bool is_ttl, bool *index, bool *ttl)
  _ensures(return == (empty || is_index || is_ttl))
  _ensures(*index == (_old(*index) || is_index))
  _ensures(*ttl == (_old(*ttl) || (!is_index && is_ttl)))
{
  if (is_index) *index = true;
  else if (is_ttl) *ttl = true;
  else return empty;
  return true;
}

/* Validate the resource before the selection. Use members only when the explicit mask selected nothing. Index takes priority over TTL. */
static inline uint32_t femu_fs_field_target(bool body, bool wildcard, bool index, bool ttl, bool index_member, bool ttl_member)
  _ensures(return == (!body ? 1 : wildcard ? 2 : index ? 4 : ttl ? 5 : index_member ? 4 : ttl_member ? 5 : 3))
  _ensures(return == 4 ==> (index || (!ttl && index_member)))
{
  if (!body) return 1U;
  if (wildcard) return 2U;
  if (index) return 4U;
  if (ttl) return 5U;
  if (index_member) return 4U;
  return ttl_member ? 5U : 3U;
}

/* A clear accepts both null and an absent configuration. A non-null value must be a JSON object. */
static inline uint32_t femu_fs_field_value(bool present, bool null_value, bool object, bool index)
  _ensures(return == ((!present || null_value) ? 0 : object ? 1 : index ? 2 : 3))
{
  if (!present || null_value) return 0U;
  if (object) return 1U;
  return index ? 2U : 3U;
}

/* PAL group: femu_fs_admin_page */

/* Match whole filter expressions. Bit 0 selects TTL, bit 1 selects index overrides. */
static inline uint32_t femu_fs_field_filter(bool ttl, bool colon, bool equal, bool ttl_first_colon,
                                           bool ttl_first_equal, bool index_first_colon, bool index_first_equal)
  _ensures(return == (ttl ? 1 : (colon || equal) ? 2 :
           (ttl_first_colon || ttl_first_equal || index_first_colon || index_first_equal) ? 3 : 0))
{
  if (ttl) return 1U;
  if (colon || equal) return 2U;
  return ttl_first_colon || ttl_first_equal || index_first_colon || index_first_equal ? 3U : 0U;
}

/* The first twelve hexadecimal digits identify this listing. The last eight encode the next offset in big-endian order. */
static inline bool femu_fs_field_token_digit(size_t at, int32_t digit, uint8_t digest, uint32_t *offset)
  _requires(at < 20)
  _ensures(return == (digit >= 0 && digit <= 15 &&
           (at < 12 ? ((_specint)digit == (at % 2 == 0 ? (_specint)digest / 16 : (_specint)digest % 16)) : _old(*offset) <= 268435455)))
  _ensures((_specint)*offset == ((return && at >= 12) ? (_specint)_old(*offset) * 16 + (_specint)digit : (_specint)_old(*offset)))
{
  if (digit < 0 || digit > 15) return false;
  if (at < 12U) return digit == (at % 2U == 0U ? digest / 16 : digest % 16);
  if (*offset > 268435455U) return false;
  *offset = *offset * 16U + (uint32_t)digit;
  return true;
}

/* Zero and oversized page sizes select 100. Offsets beyond the end yield an empty page. */
static inline size_t femu_fs_field_page_end(size_t count, size_t offset, uint64_t requested)
  _ensures((offset >= count) ==> return == offset)
  _ensures((offset < count) ==> (offset < return && return <= count && return - offset <= 100))
  _ensures((offset < count) ==> ((_specint)return - (_specint)offset <= (requested == 0 || requested > 100 ? 100 : (_specint)requested)))
  _ensures((offset < count && return < count) ==> ((_specint)return - (_specint)offset == (requested == 0 || requested > 100 ? 100 : (_specint)requested)))
{
  if (offset >= count) return offset;
  size_t limit = requested == 0U || requested > 100U ? 100U : (size_t)requested;
  if (count - offset <= limit) return count;
  return offset + limit;
}

#endif
