#ifndef FEMU_AUTHCFG_VALUE_RULES_H
#define FEMU_AUTHCFG_VALUE_RULES_H

#include "femu_svc_ascii.h"

/* A refusal decided while reading or checking a body, answered later. */
typedef enum {
  CFG_ERR_NONE = 0,
  CFG_ERR_INVALID,
  CFG_ERR_REFUSAL,
  CFG_ERR_VIOLATION,
  CFG_ERR_PRECONDITION,
  CFG_ERR_OOM
} cfg_err_kind_t;

static inline bool cfg_fail(_out cfg_err_kind_t *out, cfg_err_kind_t kind)
  _ensures(!return && *out == kind)
{
  *out = kind;
  return false;
}

/* An incomplete diagnostic must never become a user-visible validation error. */
static inline cfg_err_kind_t femu_authcfg_diagnostic(bool violation, bool have_message, bool have_value)
  _ensures(return == (!have_message || !have_value ? 5 : (violation ? 3 : 2)))
{
  if (!have_message || !have_value) return CFG_ERR_OOM;
  return violation ? CFG_ERR_VIOLATION : CFG_ERR_REFUSAL;
}

typedef enum { FEMU_AUTHCFG_BAD_BOOL = 0, FEMU_AUTHCFG_FALSE, FEMU_AUTHCFG_TRUE } femu_authcfg_bool_t;

#define FEMU_AUTHCFG_LOWER(i) FEMU_SVC_LOWER(s[i])
#define FEMU_AUTHCFG_TRUE_WORD \
  ((len == 1 && (s[0] == 49 || FEMU_AUTHCFG_LOWER(0) == 116 || FEMU_AUTHCFG_LOWER(0) == 121)) || \
   (len == 3 && FEMU_AUTHCFG_LOWER(0) == 121 && FEMU_AUTHCFG_LOWER(1) == 101 && FEMU_AUTHCFG_LOWER(2) == 115) || \
   (len == 4 && FEMU_AUTHCFG_LOWER(0) == 116 && FEMU_AUTHCFG_LOWER(1) == 114 && FEMU_AUTHCFG_LOWER(2) == 117 && FEMU_AUTHCFG_LOWER(3) == 101))
#define FEMU_AUTHCFG_FALSE_WORD \
  (len == 0 || (len == 1 && (s[0] == 48 || FEMU_AUTHCFG_LOWER(0) == 102 || FEMU_AUTHCFG_LOWER(0) == 110)) || \
   (len == 2 && FEMU_AUTHCFG_LOWER(0) == 110 && FEMU_AUTHCFG_LOWER(1) == 111) || \
   (len == 5 && FEMU_AUTHCFG_LOWER(0) == 102 && FEMU_AUTHCFG_LOWER(1) == 97 && FEMU_AUTHCFG_LOWER(2) == 108 && \
    FEMU_AUTHCFG_LOWER(3) == 115 && FEMU_AUTHCFG_LOWER(4) == 101))

/* The caller passes the part before the first NUL, preserving the original C string comparison. */
static inline femu_authcfg_bool_t femu_authcfg_bool_word(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_AUTHCFG_TRUE_WORD ? 2 : (FEMU_AUTHCFG_FALSE_WORD ? 1 : 0)))
{
  if (len == 0U) return FEMU_AUTHCFG_FALSE;
  uint8_t first = femu_svc_lower(s[0]);
  if (len == 1U) {
    if (first == '1' || first == 't' || first == 'y') return FEMU_AUTHCFG_TRUE;
    if (first == '0' || first == 'f' || first == 'n') return FEMU_AUTHCFG_FALSE;
  }
  if (len == 2U && first == 'n' && femu_svc_lower(s[1]) == 'o') return FEMU_AUTHCFG_FALSE;
  if (len == 3U && first == 'y' && femu_svc_lower(s[1]) == 'e' && femu_svc_lower(s[2]) == 's') return FEMU_AUTHCFG_TRUE;
  if (len == 4U && first == 't' && femu_svc_lower(s[1]) == 'r' && femu_svc_lower(s[2]) == 'u' && femu_svc_lower(s[3]) == 'e') {
    return FEMU_AUTHCFG_TRUE;
  }
  if (len == 5U && first == 'f' && femu_svc_lower(s[1]) == 'a' && femu_svc_lower(s[2]) == 'l' &&
      femu_svc_lower(s[3]) == 's' && femu_svc_lower(s[4]) == 'e') return FEMU_AUTHCFG_FALSE;
  return FEMU_AUTHCFG_BAD_BOOL;
}

#undef FEMU_AUTHCFG_LOWER
#undef FEMU_AUTHCFG_TRUE_WORD
#undef FEMU_AUTHCFG_FALSE_WORD

/* Proto int32 accepts both endpoints. The int64 field keeps the entire parsed signed range. */
static inline bool femu_authcfg_integer_fits(int64_t value, bool bits32)
  _ensures(return == (!bits32 || (-2147483648 <= value && value <= 2147483647)))
{
  return !bits32 || (value >= INT32_MIN && value <= INT32_MAX);
}

/* Non-negative JSON integers can be carried losslessly into policies and quotas. */
static inline bool femu_authcfg_unsigned(bool integer, int64_t value, _out uint64_t *out)
  _ensures(return == (integer && value >= 0))
  _ensures(return ==> (_specint)*out == (_specint)value)
  _ensures(!return ==> *out == 0)
{
  *out = 0U;
  if (!integer || value < 0) return false;
  *out = (uint64_t)value;
  return true;
}

typedef enum { FEMU_AUTHCFG_REJECT = 0, FEMU_AUTHCFG_AS_IS, FEMU_AUTHCFG_TO_STRING, FEMU_AUTHCFG_TO_FLOAT } femu_authcfg_coercion_t;

/* Float fields accept signed integers and doubles directly. Strings accept all scalar numbers and booleans. */
static inline femu_authcfg_coercion_t femu_authcfg_coercion(bool text, uint32_t kind)
  _ensures(text ==> return == (kind == 4 ? 1 : (kind == 1 || kind == 2 || kind == 3 || kind == 7 ? 2 : 0)))
  _ensures(!text ==> return == (kind == 4 ? 3 : (kind == 2 || kind == 3 ? 1 : 0)))
{
  if (kind == 4U) return text ? FEMU_AUTHCFG_AS_IS : FEMU_AUTHCFG_TO_FLOAT;
  if (kind == 2U || kind == 3U) return text ? FEMU_AUTHCFG_TO_STRING : FEMU_AUTHCFG_AS_IS;
  if (text && (kind == 1U || kind == 7U)) return FEMU_AUTHCFG_TO_STRING;
  return FEMU_AUTHCFG_REJECT;
}

#endif
