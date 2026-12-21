#ifndef FEMU_AUTH_TENANT_ACCESS_H
#define FEMU_AUTH_TENANT_ACCESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_auth_tenant_routes.h"
#include "femu_auth_time_scan.h"

/* A positive signed request is capped at 1000. A supplied cursor needs half its encoded length and one spare byte even for the bare marker. */
static inline size_t femu_tn_page_request(bool parsed, int64_t requested, size_t token, _out size_t *decoded, _out size_t *capacity)
  _ensures(return == (!parsed || requested <= 0 ? 20 : (requested > 1000 ? 1000 : requested)))
  _ensures(return > 0 && return <= 1000)
  _ensures(*decoded == token / 2 && *capacity == (token == 0 ? 0 : token / 2 + 1))
  _ensures(token > 0 ==> *decoded < *capacity && *capacity <= token)
{
  *decoded = token / 2U;
  *capacity = token == 0U ? 0U : *decoded + 1U;
  bool sized = parsed && requested > 0;
  return (size_t)femu_auth_page_size(sized, sized ? (uint64_t)requested : 0U, 20U, 1000U);
}

/* The first unequal byte decides whether the ID is beyond the cursor. For equal prefixes the longer name follows the shorter one. */
static inline bool femu_tn_page_after(_array const uint8_t *id, size_t len, _array const uint8_t *cursor, size_t bytes,
                                       _out size_t *common)
  _requires(len <= id._length && bytes <= cursor._length)
  _ensures(*common <= len && *common <= bytes && _forall(size_t i, i < *common ==> id[i] == cursor[i]))
  _ensures(*common < len && *common < bytes ==> id[*common] != cursor[*common])
  _ensures(return == (*common < len && (*common == bytes || id[*common] > cursor[*common])))
{
  *common = 0U;
  size_t i = 0U;
  while (i < len && i < bytes)
    _invariant(i <= len && i <= bytes && len <= id._length && bytes <= cursor._length)
    _invariant(_forall(size_t k, k < i ==> id[k] == cursor[k]))
    _decreases(len - i)
  {
    if (id[i] != cursor[i]) {
      *common = i;
      return id[i] > cursor[i];
    }
    i++;
  }
  *common = i;
  return i < len;
}

#define FEMU_TN_ITEM_ANSWERED 0U
#define FEMU_TN_ITEM_MISSING 1U
#define FEMU_TN_ITEM_WRITE 2U
#define FEMU_TN_ITEM_REMOVE 3U
#define FEMU_TN_ITEM_READ 4U

/* The PATCH validator can reply even for an absent tenant. Neither a validation reply nor a missing tenant permits a write. */
static inline uint8_t femu_tn_item_action(uint8_t operation, bool found, bool answered)
  _ensures(return == (operation == 4 && answered ? 0 : (!found ? 1 : (operation == 4 ? 2 : (operation == 5 ? 3 : 4)))))
  _ensures(return == 2 ==> found && operation == 4 && !answered)
{
  if (operation == FEMU_TN_PATCH && answered) return FEMU_TN_ITEM_ANSWERED;
  if (!found) return FEMU_TN_ITEM_MISSING;
  if (operation == FEMU_TN_PATCH) return FEMU_TN_ITEM_WRITE;
  if (operation == FEMU_TN_DELETE) return FEMU_TN_ITEM_REMOVE;
  return FEMU_TN_ITEM_READ;
}

/* A tombstone changes the public refusal message. A client configuration lookup uses the v2 envelope. */
static inline const char *femu_tn_missing_reason(bool deleted, bool client_config, _out bool *v2)
  _ensures(*v2 == client_config)
  _ensures(deleted ==> return == (const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (84y :: 69y :: 78y :: 65y :: 78y :: 84y :: 95y :: 68y :: 69y :: 76y :: 69y :: 84y :: 69y :: 68y :: 0y :: [])))
  _ensures(!deleted ==> return == (const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 95y :: 84y :: 69y :: 78y :: 65y :: 78y :: 84y :: 95y :: 73y :: 68y :: 0y :: [])))
{
  *v2 = client_config;
  if (deleted) return "TENANT_DELETED";
  return "INVALID_TENANT_ID";
}

/* The unnamed Admin account creation route is POST on accounts. A custom method must instead be in the Admin method table. */
static inline bool femu_tn_official_admin(size_t method, bool listed, bool post, bool accounts)
  _ensures(return == (method == 0 ? (post && accounts) : listed))
{
  if (method == 0U) return post && accounts;
  return listed;
}

#endif
