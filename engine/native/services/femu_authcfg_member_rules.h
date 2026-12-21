#ifndef FEMU_AUTHCFG_MEMBER_RULES_H
#define FEMU_AUTHCFG_MEMBER_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum { FEMU_AUTHCFG_ORIGINAL, FEMU_AUTHCFG_REQUEST, FEMU_AUTHCFG_PHONE_ONLY } femu_authcfg_source_t;

/* Whole replacement starts from the supplied member. A whole reCAPTCHA clear keeps just the existing phone settings. */
static inline femu_authcfg_source_t femu_authcfg_member_source(bool whole, bool recaptcha, bool supplied)
  _ensures(return == (!whole ? 0 : (recaptcha && !supplied ? 2 : 1)))
{
  if (!whole) return FEMU_AUTHCFG_ORIGINAL;
  if (supplied || !recaptcha) return FEMU_AUTHCFG_REQUEST;
  return FEMU_AUTHCFG_PHONE_ONLY;
}

typedef enum {
  FEMU_AUTHCFG_INITIAL,
  FEMU_AUTHCFG_WRITTEN,
  FEMU_AUTHCFG_UNSET,
  FEMU_AUTHCFG_CLEAR_LIST,
  FEMU_AUTHCFG_CLEAR_DEFAULT
} femu_authcfg_leaf_t;

/* A missing leaf resets to its project default. A region oneof clears the opposite side before the write. */
static inline femu_authcfg_leaf_t femu_authcfg_member_leaf(bool supplied, bool region, bool by_default, bool list_only,
                                                          bool recaptcha, size_t depth, bool defender, bool written_false)
  _ensures(!supplied ==> return == 0)
  _ensures(supplied && region && by_default ==> return == 3)
  _ensures(supplied && region && !by_default && list_only ==> return == 4)
  _ensures(supplied && !(region && (by_default || list_only)) ==>
           return == (recaptcha && depth == 2 && defender && written_false ? 2 : 1))
{
  if (!supplied) return FEMU_AUTHCFG_INITIAL;
  if (region && by_default) return FEMU_AUTHCFG_CLEAR_LIST;
  if (region && list_only) return FEMU_AUTHCFG_CLEAR_DEFAULT;
  if (recaptcha && depth == 2U && defender && written_false) return FEMU_AUTHCFG_UNSET;
  return FEMU_AUTHCFG_WRITTEN;
}

typedef struct {
  bool enforcement;
  bool bot_score;
  bool toll_fraud;
} femu_authcfg_phone_defaults_t;

/* Absent fields receive defaults. A present null is still a supplied field. */
static inline femu_authcfg_phone_defaults_t femu_authcfg_phone_defaults(bool object, bool enforcement, bool bot, bool toll)
  _ensures(return.enforcement == (object && !enforcement))
  _ensures(return.bot_score == (object && !bot))
  _ensures(return.toll_fraud == (object && !toll))
{
  femu_authcfg_phone_defaults_t add = {false, false, false};
  if (object) {
    add.enforcement = !enforcement;
    add.bot_score = !bot;
    add.toll_fraud = !toll;
  }
  return add;
}

#endif
