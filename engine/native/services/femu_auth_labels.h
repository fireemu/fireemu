#ifndef FEMU_AUTH_LABELS_H
#define FEMU_AUTH_LABELS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Auth's and the profile's tables from a number to a fixed text, proved with PAL: each contract names the bytes of the
 * text returned for each input. The C files that use them check the numbers against the enums. */

/* The string literal with these bytes (its closing 0 included), written with ::, since a `;` ends a declaration for
 * scripts/check-proved-c.py. */
#define FEMU_AUTH_LITERAL(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

/* The refusal of a password at sign-up, by femu_auth_password_refusal's code; `NULL` for none. */
static inline const char *femu_auth_password_refusal_text(uint32_t code)
  /* WEAK_PASSWORD : Password should be at least 6 characters */
  _ensures((code == 1 || code == 3) ==> return == FEMU_AUTH_LITERAL(87y :: 69y :: 65y :: 75y :: 95y :: 80y :: 65y :: 83y :: 83y :: 87y :: 79y :: 82y :: 68y :: 32y :: 58y :: 32y :: 80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 32y :: 115y :: 104y :: 111y :: 117y :: 108y :: 100y :: 32y :: 98y :: 101y :: 32y :: 97y :: 116y :: 32y :: 108y :: 101y :: 97y :: 115y :: 116y :: 32y :: 54y :: 32y :: 99y :: 104y :: 97y :: 114y :: 97y :: 99y :: 116y :: 101y :: 114y :: 115y :: 0y :: []))
  /* PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Password cannot be longer than 4096 characters */
  _ensures(code == 2 ==> return == FEMU_AUTH_LITERAL(80y :: 65y :: 83y :: 83y :: 87y :: 79y :: 82y :: 68y :: 95y :: 68y :: 79y :: 69y :: 83y :: 95y :: 78y :: 79y :: 84y :: 95y :: 77y :: 69y :: 69y :: 84y :: 95y :: 82y :: 69y :: 81y :: 85y :: 73y :: 82y :: 69y :: 77y :: 69y :: 78y :: 84y :: 83y :: 32y :: 58y :: 32y :: 80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 32y :: 99y :: 97y :: 110y :: 110y :: 111y :: 116y :: 32y :: 98y :: 101y :: 32y :: 108y :: 111y :: 110y :: 103y :: 101y :: 114y :: 32y :: 116y :: 104y :: 97y :: 110y :: 32y :: 52y :: 48y :: 57y :: 54y :: 32y :: 99y :: 104y :: 97y :: 114y :: 97y :: 99y :: 116y :: 101y :: 114y :: 115y :: 0y :: []))
  _ensures((code != 1 && code != 3 && code != 2) ==>
           return == NULL)
{
  if (code == 1U || code == 3U) return "WEAK_PASSWORD : Password should be at least 6 characters";
  if (code == 2U) return "PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Password cannot be longer than 4096 characters";
  return NULL;
}


/* The refusal of a custom token's uid, by femu_auth_uid_refusal's code; `NULL` for none. */
static inline const char *femu_auth_uid_refusal_text(uint32_t code)
  /* MISSING_IDENTIFIER */
  _ensures(code == 1 ==> return == FEMU_AUTH_LITERAL(77y :: 73y :: 83y :: 83y :: 73y :: 78y :: 71y :: 95y :: 73y :: 68y :: 69y :: 78y :: 84y :: 73y :: 70y :: 73y :: 69y :: 82y :: 0y :: []))
  /* INVALID_LOCAL_ID */
  _ensures(code == 2 ==> return == FEMU_AUTH_LITERAL(73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 95y :: 76y :: 79y :: 67y :: 65y :: 76y :: 95y :: 73y :: 68y :: 0y :: []))
  _ensures((code != 1 && code != 2) ==>
           return == NULL)
{
  if (code == 1U) return "MISSING_IDENTIFIER";
  if (code == 2U) return "INVALID_LOCAL_ID";
  return NULL;
}


/* The name of a multi-factor state (`auth_mfa_state_t`). */
static inline const char *femu_auth_mfa_state_name(uint8_t state)
  /* ENABLED */
  _ensures(state == 1 ==> return == FEMU_AUTH_LITERAL(69y :: 78y :: 65y :: 66y :: 76y :: 69y :: 68y :: 0y :: []))
  /* MANDATORY */
  _ensures(state == 2 ==> return == FEMU_AUTH_LITERAL(77y :: 65y :: 78y :: 68y :: 65y :: 84y :: 79y :: 82y :: 89y :: 0y :: []))
  /* DISABLED */
  _ensures((state != 1 && state != 2) ==>
           return == FEMU_AUTH_LITERAL(68y :: 73y :: 83y :: 65y :: 66y :: 76y :: 69y :: 68y :: 0y :: []))
{
  if (state == 1U) return "ENABLED";
  if (state == 2U) return "MANDATORY";
  return "DISABLED";
}


#endif
