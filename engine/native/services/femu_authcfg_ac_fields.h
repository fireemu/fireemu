#ifndef FEMU_AUTHCFG_AC_FIELDS_H
#define FEMU_AUTHCFG_AC_FIELDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_AUTHCFG_AC_SERVICE_SLOT_0 (len == 4 && s[0] == 97 && s[1] == 117 && s[2] == 116 && s[3] == 104)
#define FEMU_AUTHCFG_AC_SERVICE_SLOT_1 (len == 9 && s[0] == 102 && s[1] == 105 && s[2] == 114 && s[3] == 101 && s[4] == 115 && s[5] == 116 && s[6] == 111 && s[7] == 114 && s[8] == 101)
#define FEMU_AUTHCFG_AC_SERVICE_SLOT_2 (len == 7 && s[0] == 115 && s[1] == 116 && s[2] == 111 && s[3] == 114 && s[4] == 97 && s[5] == 103 && s[6] == 101)

/* Database spells observation-only mode "metrics". */
static inline uint8_t femu_database_mode(bool off, bool metrics, bool enforced)
  _ensures(return == (off ? 0 : (metrics ? 1 : (enforced ? 2 : 3))))
{
  if (off) return 0U;
  if (metrics) return 1U;
  return enforced ? 2U : 3U;
}

/* Only these three configured service slots can index the modes array. */
static inline uint8_t femu_authcfg_ac_service_slot(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_AUTHCFG_AC_SERVICE_SLOT_0 ? 0 : (FEMU_AUTHCFG_AC_SERVICE_SLOT_1 ? 1 : (FEMU_AUTHCFG_AC_SERVICE_SLOT_2 ? 2 : 3))))
  _ensures(return <= 3)
{
  if (len == 4U && s[0] == 'a' && s[1] == 'u' && s[2] == 't' && s[3] == 'h') return 0U;
  if (len == 9U && s[0] == 'f' && s[1] == 'i' && s[2] == 'r' && s[3] == 'e' && s[4] == 's' && s[5] == 't' && s[6] == 'o' && s[7] == 'r' && s[8] == 'e') return 1U;
  if (len == 7U && s[0] == 's' && s[1] == 't' && s[2] == 'o' && s[3] == 'r' && s[4] == 'a' && s[5] == 'g' && s[6] == 'e') return 2U;
  return 3U;
}

#undef FEMU_AUTHCFG_AC_SERVICE_SLOT_0
#undef FEMU_AUTHCFG_AC_SERVICE_SLOT_1
#undef FEMU_AUTHCFG_AC_SERVICE_SLOT_2

#define FEMU_AUTHCFG_AC_SERVICE_MODE_0 (len == 3 && s[0] == 111 && s[1] == 102 && s[2] == 102)
#define FEMU_AUTHCFG_AC_SERVICE_MODE_1 (len == 10 && s[0] == 117 && s[1] == 110 && s[2] == 101 && s[3] == 110 && s[4] == 102 && s[5] == 111 && s[6] == 114 && s[7] == 99 && s[8] == 101 && s[9] == 100)
#define FEMU_AUTHCFG_AC_SERVICE_MODE_2 (len == 8 && s[0] == 101 && s[1] == 110 && s[2] == 102 && s[3] == 111 && s[4] == 114 && s[5] == 99 && s[6] == 101 && s[7] == 100)

/* Return the stored mode, or 3 for an unknown spelling. */
static inline uint8_t femu_authcfg_ac_service_mode(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_AUTHCFG_AC_SERVICE_MODE_0 ? 0 : (FEMU_AUTHCFG_AC_SERVICE_MODE_1 ? 1 : (FEMU_AUTHCFG_AC_SERVICE_MODE_2 ? 2 : 3))))
  _ensures(return <= 3)
{
  if (len == 3U && s[0] == 'o' && s[1] == 'f' && s[2] == 'f') return 0U;
  if (len == 10U && s[0] == 'u' && s[1] == 'n' && s[2] == 'e' && s[3] == 'n' && s[4] == 'f' && s[5] == 'o' && s[6] == 'r' && s[7] == 'c' && s[8] == 'e' && s[9] == 'd') return 1U;
  if (len == 8U && s[0] == 'e' && s[1] == 'n' && s[2] == 'f' && s[3] == 'o' && s[4] == 'r' && s[5] == 'c' && s[6] == 'e' && s[7] == 'd') return 2U;
  return 3U;
}

#undef FEMU_AUTHCFG_AC_SERVICE_MODE_0
#undef FEMU_AUTHCFG_AC_SERVICE_MODE_1
#undef FEMU_AUTHCFG_AC_SERVICE_MODE_2

#define FEMU_AUTHCFG_AC_SETTING_0 (!storage && len == 10 && s[0] == 114 && s[1] == 101 && s[2] == 103 && s[3] == 105 && s[4] == 115 && s[5] == 116 && s[6] == 101 && s[7] == 114 && s[8] == 101 && s[9] == 100)
#define FEMU_AUTHCFG_AC_SETTING_1 (!storage && len == 3 && s[0] == 97 && s[1] == 110 && s[2] == 121)
#define FEMU_AUTHCFG_AC_SETTING_2 (storage && len == 10 && s[0] == 99 && s[1] == 97 && s[2] == 112 && s[3] == 97 && s[4] == 98 && s[5] == 105 && s[6] == 108 && s[7] == 105 && s[8] == 116 && s[9] == 121)
#define FEMU_AUTHCFG_AC_SETTING_3 (storage && len == 8 && s[0] == 108 && s[1] == 111 && s[2] == 111 && s[3] == 112 && s[4] == 98 && s[5] == 97 && s[6] == 99 && s[7] == 107)

/* Storage and debug settings have disjoint spelling pairs. A result of 2 is an error. */
static inline uint8_t femu_authcfg_ac_setting(_array const uint8_t *s, size_t len, bool storage)
  _requires(len <= s._length)
  _ensures(return == (FEMU_AUTHCFG_AC_SETTING_0 ? 0 : (FEMU_AUTHCFG_AC_SETTING_1 ? 1 : (FEMU_AUTHCFG_AC_SETTING_2 ? 0 : (FEMU_AUTHCFG_AC_SETTING_3 ? 1 : 2)))))
  _ensures(return <= 2)
{
  if (!storage && len == 10U && s[0] == 'r' && s[1] == 'e' && s[2] == 'g' && s[3] == 'i' && s[4] == 's' && s[5] == 't' && s[6] == 'e' && s[7] == 'r' && s[8] == 'e' && s[9] == 'd') return 0U;
  if (!storage && len == 3U && s[0] == 'a' && s[1] == 'n' && s[2] == 'y') return 1U;
  if (storage && len == 10U && s[0] == 'c' && s[1] == 'a' && s[2] == 'p' && s[3] == 'a' && s[4] == 'b' && s[5] == 'i' && s[6] == 'l' && s[7] == 'i' && s[8] == 't' && s[9] == 'y') return 0U;
  if (storage && len == 8U && s[0] == 'l' && s[1] == 'o' && s[2] == 'o' && s[3] == 'p' && s[4] == 'b' && s[5] == 'a' && s[6] == 'c' && s[7] == 'k') return 1U;
  return 2U;
}

#undef FEMU_AUTHCFG_AC_SETTING_0
#undef FEMU_AUTHCFG_AC_SETTING_1
#undef FEMU_AUTHCFG_AC_SETTING_2
#undef FEMU_AUTHCFG_AC_SETTING_3

#endif
