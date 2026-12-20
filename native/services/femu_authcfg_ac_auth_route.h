#ifndef FEMU_AUTHCFG_AC_AUTH_ROUTE_H
#define FEMU_AUTHCFG_AC_AUTH_ROUTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_AUTHCFG_AC_V(n) (len == 2 && s[0] == 118 && s[1] == n)
#define FEMU_AUTHCFG_AC_PROJECTS (len == 8 && s[0] == 112 && s[1] == 114 && s[2] == 111 && s[3] == 106 && s[4] == 101 && s[5] == 99 && s[6] == 116 && s[7] == 115)
#define FEMU_AUTHCFG_AC_ACCOUNTS (len == 8 && s[0] == 97 && s[1] == 99 && s[2] == 99 && s[3] == 111 && s[4] == 117 && s[5] == 110 && s[6] == 116 && s[7] == 115)
#define FEMU_AUTHCFG_AC_TOKEN (len == 5 && s[0] == 116 && s[1] == 111 && s[2] == 107 && s[3] == 101 && s[4] == 110)
#define FEMU_AUTHCFG_AC_EMULATOR (len == 8 && s[0] == 101 && s[1] == 109 && s[2] == 117 && s[3] == 108 && s[4] == 97 && s[5] == 116 && s[6] == 111 && s[7] == 114)

/* The App Check gate recognizes a broader set of Auth paths than the handler that performs the operation. */
static inline uint8_t femu_authcfg_ac_auth_word(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_AUTHCFG_AC_V(49) ? 1 : (FEMU_AUTHCFG_AC_V(50) ? 2 :
             (FEMU_AUTHCFG_AC_PROJECTS ? 3 : (FEMU_AUTHCFG_AC_ACCOUNTS ? 4 :
             (FEMU_AUTHCFG_AC_TOKEN ? 5 : (FEMU_AUTHCFG_AC_EMULATOR ? 6 : 0)))))))
{
  if (len == 2U && s[0] == 'v' && s[1] == '1') return 1U;
  if (len == 2U && s[0] == 'v' && s[1] == '2') return 2U;
  if (len == 8U && s[0] == 'p' && s[1] == 'r' && s[2] == 'o' && s[3] == 'j' && s[4] == 'e' && s[5] == 'c' &&
      s[6] == 't' && s[7] == 's') return 3U;
  if (len == 8U && s[0] == 'a' && s[1] == 'c' && s[2] == 'c' && s[3] == 'o' && s[4] == 'u' && s[5] == 'n' &&
      s[6] == 't' && s[7] == 's') return 4U;
  if (len == 5U && s[0] == 't' && s[1] == 'o' && s[2] == 'k' && s[3] == 'e' && s[4] == 'n') return 5U;
  if (len == 8U && s[0] == 'e' && s[1] == 'm' && s[2] == 'u' && s[3] == 'l' && s[4] == 'a' && s[5] == 't' &&
      s[6] == 'o' && s[7] == 'r') return 6U;
  return 0U;
}

#undef FEMU_AUTHCFG_AC_V
#undef FEMU_AUTHCFG_AC_PROJECTS
#undef FEMU_AUTHCFG_AC_ACCOUNTS
#undef FEMU_AUTHCFG_AC_TOKEN
#undef FEMU_AUTHCFG_AC_EMULATOR

typedef struct {
  bool active;
  size_t project;
  uint8_t privilege;
} femu_authcfg_ac_auth_gate_t;

#define FEMU_AUTHCFG_AC_CONTROL (n >= 5 && part[0] == 6 && part[1] == 1 && part[2] == 3)
#define FEMU_AUTHCFG_AC_BASE (host ? 1 : 0)
#define FEMU_AUTHCFG_AC_VERSION (n >= FEMU_AUTHCFG_AC_BASE + 2 && (part[FEMU_AUTHCFG_AC_BASE] == 1 || part[FEMU_AUTHCFG_AC_BASE] == 2))
#define FEMU_AUTHCFG_AC_ADMIN (FEMU_AUTHCFG_AC_VERSION && n >= FEMU_AUTHCFG_AC_BASE + 3 && part[FEMU_AUTHCFG_AC_BASE + 1] == 3 && \
                               (query || (n >= FEMU_AUTHCFG_AC_BASE + 4 && part[FEMU_AUTHCFG_AC_BASE + 3] == 4)))
#define FEMU_AUTHCFG_AC_CLIENT (FEMU_AUTHCFG_AC_VERSION && (part[FEMU_AUTHCFG_AC_BASE + 1] == 4 || part[FEMU_AUTHCFG_AC_BASE + 1] == 5))

/* A project index of five means use the default. A path alone never confers a privilege. */
static inline femu_authcfg_ac_auth_gate_t femu_authcfg_ac_auth_gate(_array const uint8_t *part, size_t n, bool host, bool query, bool admin)
  _requires(part._length == 5)
  _ensures(return.active == (FEMU_AUTHCFG_AC_CONTROL || FEMU_AUTHCFG_AC_ADMIN || FEMU_AUTHCFG_AC_CLIENT))
  _ensures(return.project == (FEMU_AUTHCFG_AC_CONTROL ? 3 : (FEMU_AUTHCFG_AC_ADMIN ? FEMU_AUTHCFG_AC_BASE + 2 : 5)))
  _ensures(return.privilege == (!admin ? 0 : (FEMU_AUTHCFG_AC_CONTROL ? 5 : (FEMU_AUTHCFG_AC_ADMIN ? 2 : 0))))
  _ensures(return.active ==> n > 0)
  _ensures(return.project == 5 || return.project < n)
{
  femu_authcfg_ac_auth_gate_t gate = {false, 5U, 0U};
  if (n >= 5U && part[0] == 6U && part[1] == 1U && part[2] == 3U) {
    gate.active = true;
    gate.project = 3U;
    if (admin) gate.privilege = 5U;
    return gate;
  }
  size_t base = host ? 1U : 0U;
  if (n < base + 2U || (part[base] != 1U && part[base] != 2U)) return gate;
  if (part[base + 1U] == 3U && n >= base + 3U && (query || (n >= base + 4U && part[base + 3U] == 4U))) {
    gate.active = true;
    gate.project = base + 2U;
    if (admin) gate.privilege = 2U;
  } else {
    gate.active = part[base + 1U] == 4U || part[base + 1U] == 5U;
  }
  return gate;
}

#undef FEMU_AUTHCFG_AC_CONTROL
#undef FEMU_AUTHCFG_AC_BASE
#undef FEMU_AUTHCFG_AC_VERSION
#undef FEMU_AUTHCFG_AC_ADMIN
#undef FEMU_AUTHCFG_AC_CLIENT
#endif
