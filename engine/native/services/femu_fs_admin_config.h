#ifndef FEMU_FS_ADMIN_CONFIG_H
#define FEMU_FS_ADMIN_CONFIG_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_config */

/* The first truthy member wins in file order: order, arrayConfig, vectorConfig, searchConfig, then the legacy mode. */
static inline uint32_t femu_fs_config_field(size_t key, bool ascending, bool descending, bool contains, bool legacy_contains)
  _ensures(return == ((key == 0 || key == 4) ? (ascending ? 1 : descending ? 2 : (key == 4 && legacy_contains) ? 3 : 0) :
                      (key == 1 && contains) ? 3 : key == 2 ? 4 : key == 3 ? 5 : 0))
{
  if (key == 0U || key == 4U) {
    if (ascending) return 1U;
    if (descending) return 2U;
    return key == 4U && legacy_contains ? 3U : 0U;
  }
  if (key == 1U && contains) return 3U;
  if (key == 2U) return 4U;
  return key == 3U ? 5U : 0U;
}

/* Emulator mode gives an invalid, truthy non-string value precedence over the search-only refusal. */
static inline uint32_t femu_fs_config_search(bool deploy, bool search, bool invalid_truthy, bool order, bool array)
  _ensures(return == (!search ? 0 : (!deploy && invalid_truthy) ? 1 : (deploy || (!order && !array)) ? 2 : 0))
{
  if (!search) return 0U;
  if (!deploy && invalid_truthy) return 1U;
  return deploy || (!order && !array) ? 2U : 0U;
}

/* A vector requires no competing mode, an in-range dimension and a flat object. Report a bad dimension before missing flat. */
static inline uint32_t femu_fs_config_vector(bool order, bool array, bool vector, uint32_t dim, bool flat)
  _ensures(return == ((!vector || order || array) ? 0 : (dim < 1 || dim > 2048) ? 1 : !flat ? 2 : 3))
  _ensures(return == 3 ==> (1 <= dim && dim <= 2048 && flat))
{
  if (!vector || order || array) return 0U;
  if (dim == 0U || dim > 2048U) return 1U;
  return flat ? 3U : 2U;
}

/* The deploy profile requires an array even on a TTL-only override. Invalid TTL types are reported first. */
static inline uint32_t femu_fs_config_override(bool ttl, bool boolean, bool deploy, bool array)
  _ensures(return == ((ttl && !boolean) ? 1 : !array ? (deploy ? 2 : 0) : 3))
  _ensures(return == 3 ==> array)
{
  if (ttl && !boolean) return 1U;
  if (!array) return deploy ? 2U : 0U;
  return 3U;
}

/* PAL group: femu_fs_admin_config_limits */

/* A failed insertion into the shared catalog reports a group conflict before the database limit. Other failures are allocation errors. */
static inline uint32_t femu_fs_config_ttl_error(size_t count, size_t position)
  _requires(count <= 64 && position <= count)
  _ensures(return == (position < count ? 1 : count == 64 ? 2 : 3))
  _ensures(return == 1 ==> position < 64)
{
  if (position < count) return 1U;
  return count == 64U ? 2U : 3U;
}

/* Report the cause alone when the location and cause do not both fit in the diagnostic buffer. */
static inline bool femu_fs_config_truncated(int32_t written, size_t capacity)
  _ensures(return == (written < 0 || (_specint)written >= (_specint)capacity))
{
  return written < 0 || (uint32_t)written >= capacity;
}

/* A replacement is allowed even at capacity. Refusal preserves the slot count, and successful insertion claims one unused slot. */
static inline uint32_t femu_fs_config_slot(bool replacing, size_t *count, _out size_t *slot)
  _ensures(*slot == _old(*count))
  _ensures(return == (replacing ? 1 : *slot >= 101 ? 0 : 2))
  _ensures((_specint)*count == (_specint)*slot + (return == 2 ? 1 : 0))
  _ensures(return == 2 ==> *slot < 101)
{
  *slot = *count;
  if (replacing) return 1U;
  if (*count >= 101U) return 0U;
  *count = *count + 1U;
  return 2U;
}

/* Ordinary configurations consume one definition slot while search indexes are counted separately. */
static inline bool femu_fs_config_definition(bool search, size_t total, size_t *ordinary, _out size_t *slot)
  _requires(*ordinary < total)
  _ensures(return == !search)
  _ensures(*slot == _old(*ordinary) && *slot < total && *ordinary <= total)
  _ensures((_specint)*ordinary == (_specint)*slot + (search ? 0 : 1))
{
  (void)total;
  *slot = *ordinary;
  if (search) return false;
  *ordinary = *ordinary + 1U;
  return true;
}

#endif
