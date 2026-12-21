#ifndef FEMU_AUTH_SAML_SCAN_H
#define FEMU_AUTH_SAML_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A repeated mask member or an unknown member rejects the patch. Only a new in-range member changes the set. */
static inline bool femu_saml_mark(_array uint8_t *seen, size_t count, size_t field)
  _requires(seen._length == count)
  _ensures(seen._length == count)
  _ensures(return == (field < count && _old(seen[field]) == 0))
  _ensures(_forall(size_t k, k < count ==> seen[k] == (return && k == field ? 1 : _old(seen[k]))))
{
  if (field >= count) return false;
  if (seen[field] != 0U) return false;
  seen[field] = 1U;
  return true;
}

/* The signRequest leaf can unset the flag by omitting idpConfig or setting it to null. Every other nested path needs its parent object. */
static inline bool femu_saml_patch_parent(size_t field, bool idp_object, bool idp_absent, bool sp_object)
  _ensures(return == (field < 2 || field == 10 || (2 <= field && field <= 6 && idp_object) ||
                      (field == 6 && idp_absent) || (7 <= field && field <= 9 && sp_object)))
{
  if (field < 2U || field == 10U) return true;
  if (field == 6U && idp_absent) return true;
  if (field <= 6U) return idp_object;
  if (field <= 9U) return sp_object;
  return false;
}

/* The certificate collection is mandatory, with a maximum of eight entries. */
static inline bool femu_saml_certificate_count(bool array, size_t count)
  _ensures(return == (array && count >= 1 && count <= 8))
{
  return array && count != 0U && count <= 8U;
}

/* PATCH takes only the update mask. Create and list never collect it. */
static inline bool femu_saml_query_key(bool patch, bool mask, bool id, bool page_size, bool page_token)
  _ensures(return == (patch ? mask : (id || page_size || page_token)))
{
  if (patch) return mask;
  return id || page_size || page_token;
}

#define FEMU_SAML_QUERY_REJECT 0U
#define FEMU_SAML_QUERY_REPLACE 1U
#define FEMU_SAML_QUERY_APPEND 2U
/* A repeated key replaces its earlier value except for updateMask. Reject a new key if no free slot remains. */
static inline uint32_t femu_saml_query_slot(bool patch, size_t index, size_t used, size_t capacity)
  _requires(index <= used && used <= capacity)
  _ensures(return == (index < used ? (patch ? 0 : 1) : (index < capacity ? 2 : 0)))
  _ensures(return != 0 ==> index < capacity)
{
  if (index < used) return patch ? FEMU_SAML_QUERY_REJECT : FEMU_SAML_QUERY_REPLACE;
  if (index >= capacity) return FEMU_SAML_QUERY_REJECT;
  return FEMU_SAML_QUERY_APPEND;
}

/* Only keys with a nonempty suffix can occupy a preallocated row. */
static inline size_t femu_saml_collect_bytes(size_t len, size_t prefix, size_t count, size_t capacity)
  _ensures(return == (len > prefix && count < capacity ? len - prefix : 0))
  _ensures(return > 0 ==> (prefix + return == len && count + 1 <= capacity))
{
  if (len <= prefix || count >= capacity) return 0U;
  return len - prefix;
}

#define FEMU_SAML_MISSING 0U
#define FEMU_SAML_REMOVE 1U
#define FEMU_SAML_FETCH 2U
#define FEMU_SAML_CREATE 3U
#define FEMU_SAML_UPDATE 4U
/* A missing item is refused before a delete. A create checks for duplicates after validating the document. */
static inline uint32_t femu_saml_operation(bool item, bool get, bool deleting, bool found)
  _ensures(return == ((item || get) && !found ? 0 : (deleting ? 1 : (get ? 2 : (item ? 4 : 3)))))
  _ensures((return == 2 || return == 4) ==> found)
{
  if ((item || get) && !found) return FEMU_SAML_MISSING;
  if (deleting) return FEMU_SAML_REMOVE;
  if (get) return FEMU_SAML_FETCH;
  return item ? FEMU_SAML_UPDATE : FEMU_SAML_CREATE;
}

#define FEMU_SAML_CREATE_OK 0U
#define FEMU_SAML_CREATE_INVALID 1U
#define FEMU_SAML_CREATE_DUPLICATE 2U
#define FEMU_SAML_CREATE_LIMIT 3U
static inline uint32_t femu_saml_create_check(bool valid, bool found, size_t count, size_t limit)
  _ensures(return == (!valid ? 1 : (found ? 2 : (count >= limit ? 3 : 0))))
  _ensures(return == 0 ==> (valid && !found && count + 1 <= limit))
{
  if (!valid) return FEMU_SAML_CREATE_INVALID;
  if (found) return FEMU_SAML_CREATE_DUPLICATE;
  if (count >= limit) return FEMU_SAML_CREATE_LIMIT;
  return FEMU_SAML_CREATE_OK;
}

#define FEMU_SAML_PARSE_OK 0U
#define FEMU_SAML_PARSE_OOM 1U
#define FEMU_SAML_PARSE_INVALID 2U
/* Report arena exhaustion separately from malformed input. */
static inline uint32_t femu_saml_parse_result(bool exhausted, bool parsed, bool object)
  _ensures(return == (exhausted ? 1 : (parsed && object ? 0 : 2)))
{
  if (exhausted) return FEMU_SAML_PARSE_OOM;
  return parsed && object ? FEMU_SAML_PARSE_OK : FEMU_SAML_PARSE_INVALID;
}

#endif
