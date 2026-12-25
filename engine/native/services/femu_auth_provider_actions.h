#ifndef FEMU_AUTH_PROVIDER_ACTIONS_H
#define FEMU_AUTH_PROVIDER_ACTIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_IDP_SUPPORTED_NEXT 0U
#define FEMU_IDP_SUPPORTED_DECLINE 1U
#define FEMU_IDP_SUPPORTED_REFUSE 2U
#define FEMU_IDP_SUPPORTED_LIST 3U

/* Only the strict GET route exposes the list of supported providers. Other recognized requests continue to the normal provider routes. */
static inline uint32_t femu_idp_supported_operation(bool strict, bool emulator, bool path, bool get, bool owner)
  _ensures(return == (!strict && !emulator ? 1 : (!strict || !path ? 0 : (!get ? 1 : (owner ? 3 : 2)))))
{
  if (!strict && !emulator) return FEMU_IDP_SUPPORTED_DECLINE;
  if (!strict || !path) return FEMU_IDP_SUPPORTED_NEXT;
  if (!get) return FEMU_IDP_SUPPORTED_DECLINE;
  return owner ? FEMU_IDP_SUPPORTED_LIST : FEMU_IDP_SUPPORTED_REFUSE;
}

#define FEMU_IDP_LIST 0U
#define FEMU_IDP_CREATE 1U
#define FEMU_IDP_READ 2U
#define FEMU_IDP_DELETE 3U
#define FEMU_IDP_UPDATE 4U

/* The route admission check has already rejected methods inappropriate for a collection or an item. */
static inline uint32_t femu_idp_operation(bool item, bool post, bool get, bool deleting)
  _ensures(return == (item ? (get ? 2 : (deleting ? 3 : 4)) : (post ? 1 : 0)))
{
  if (!item) return post ? FEMU_IDP_CREATE : FEMU_IDP_LIST;
  if (get) return FEMU_IDP_READ;
  return deleting ? FEMU_IDP_DELETE : FEMU_IDP_UPDATE;
}

#define FEMU_IDP_TARGET_OIDC 0U
#define FEMU_IDP_TARGET_DEFAULT 1U
#define FEMU_IDP_TARGET_SAML 2U
#define FEMU_IDP_TARGET_BAD_PROJECT 3U

/* The SAML owner route also checks the project chosen by the session dispatcher. */
static inline uint32_t femu_idp_target(uint32_t collection, bool same_project)
  _ensures(return == (collection == 1 ? 1 : (collection == 2 ? (same_project ? 2 : 3) : 0)))
{
  if (collection == 1U) return FEMU_IDP_TARGET_DEFAULT;
  if (collection == 2U) return same_project ? FEMU_IDP_TARGET_SAML : FEMU_IDP_TARGET_BAD_PROJECT;
  return FEMU_IDP_TARGET_OIDC;
}

#define FEMU_IDP_INPUT_OK 0U
#define FEMU_IDP_INPUT_ID 1U
#define FEMU_IDP_INPUT_INVALID 2U

/* The strict invalid-ID message takes precedence over the shape of the submitted body. */
static inline uint32_t femu_idp_create_input(bool strict, bool valid_id, bool object)
  _ensures(return == (strict && !valid_id ? 1 : (!valid_id || !object ? 2 : 0)))
{
  if (!valid_id) return strict ? FEMU_IDP_INPUT_ID : FEMU_IDP_INPUT_INVALID;
  return object ? FEMU_IDP_INPUT_OK : FEMU_IDP_INPUT_INVALID;
}

#define FEMU_IDP_INSERT 0U
#define FEMU_IDP_DUPLICATE 1U
#define FEMU_IDP_SCAN_FAILED 2U
#define FEMU_IDP_QUOTA 3U

/* An existing ID wins over quota and requires no scan. Never read the count of an unsuccessful scan. */
static inline uint32_t femu_idp_insert_result(bool found, bool scanned, size_t count, size_t limit)
  _ensures(return == (found ? 1 : (!scanned ? 2 : (count >= limit ? 3 : 0))))
  _ensures(return == 0 ==> count < limit && scanned && !found)
{
  if (found) return FEMU_IDP_DUPLICATE;
  if (!scanned) return FEMU_IDP_SCAN_FAILED;
  if (count >= limit) return FEMU_IDP_QUOTA;
  return FEMU_IDP_INSERT;
}

/* Replay a present OIDC array before a present SAML array. An explicitly empty collection still clears its previous rows. */
static inline uint8_t femu_idp_next_collection(uint8_t start, bool oidc, bool saml)
  _ensures(return == (start == 0 && oidc ? 0 : (start <= 1 && saml ? 1 : 2)))
  _ensures(return < 2 ==> start <= return)
{
  if (start == 0U && oidc) return 0U;
  if (start <= 1U && saml) return 1U;
  return 2U;
}

#endif
