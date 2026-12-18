#ifndef FEMU_FS_WEBCHANNEL_FORM_H
#define FEMU_FS_WEBCHANNEL_FORM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_text_out.h"

/* Form fields, names and acknowledgements of the WebChannel transport (femu_fs_webchannel.c). */

/* A field name as sent can decode to `key` bytes: no shorter, and at most three bytes for each. */
static inline bool femu_wc_key_fits(size_t raw, size_t key)
  _ensures(return == (key <= raw && (_specint)raw <= 3 * (_specint)key))
{
  if (raw < key) return false;
  return raw / 3U < key || (raw / 3U == key && raw % 3U == 0U);
}

/* Writes a byte as it stands in a JSON string (`"`, the backslash and control bytes escaped) and returns its length. */
static inline size_t femu_wc_json_escape(uint8_t c, _array uint8_t *out)
  _requires(out._length == 6)
  _ensures(out._length == 6)
  _ensures((c == 34 || c == 92) ==> (return == 2 && out[0] == 92 && out[1] == c))
  _ensures(c < 32 ==> (return == 6 && out[0] == 92 && out[1] == 117 && out[2] == 48 && out[3] == 48 &&
                       (_specint)out[4] == FEMU_SVC_HEX(c / 16) && (_specint)out[5] == FEMU_SVC_HEX(c % 16)))
  _ensures((c >= 32 && c != 34 && c != 92) ==> (return == 1 && out[0] == c))
{
  if (c == 34U || c == 92U) {
    out[0] = 92U;
    out[1] = c;
    return 2U;
  }
  if (c >= 32U) {
    out[0] = c;
    return 1U;
  }
  out[0] = 92U;
  out[1] = 117U;
  out[2] = 48U;
  out[3] = 48U;
  out[4] = femu_svc_hex_char((uint8_t)(c / 16U));
  out[5] = femu_svc_hex_char((uint8_t)(c % 16U));
  return 6U;
}

#define FEMU_WC_PROJECTS(s) \
  (s[0] == 112 && s[1] == 114 && s[2] == 111 && s[3] == 106 && s[4] == 101 && s[5] == 99 && s[6] == 116 && s[7] == 115 && s[8] == 47)

/* The project id of `projects/<id>/...` goes from 9 to the returned place; 0 for any other name. */
static inline size_t femu_wc_project_end(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((return == 0) == !(len >= 9 && FEMU_WC_PROJECTS(s)))
  _ensures(return > 0 ==> (9 <= return && return <= len && (return < len ==> s[return] == 47) &&
                           _forall(size_t j, (9 <= j && j < return) ==> s[j] != 47)))
{
  if (len < 9U) return 0U;
  if (s[0] != 112U || s[1] != 114U || s[2] != 111U || s[3] != 106U || s[4] != 101U) return 0U;
  if (s[5] != 99U || s[6] != 116U || s[7] != 115U || s[8] != 47U) return 0U;
  return femu_svc_find(s, 9U, len, 47U);
}

/* A client's acknowledgement of array `aid`: 0 refused (it was never committed), 2 the last array of an ended stream is
 * acknowledged, 1 any other. */
static inline uint32_t femu_wc_ack_verdict(uint64_t aid, uint64_t committed, uint64_t acknowledged, bool ended, uint64_t terminal)
  _ensures(return == (aid > committed ? 0 : (ended && (aid >= terminal || acknowledged >= terminal)) ? 2 : 1))
{
  if (aid > committed) return 0U;
  return ended && (aid >= terminal || acknowledged >= terminal) ? 2U : 1U;
}

/* A `SID` that names a session: some text, and not `null`. */
static inline bool femu_wc_sid_present(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && !(len == 4 && s[0] == 110 && s[1] == 117 && s[2] == 108 && s[3] == 108)))
{
  if (len != 4U) return len > 0U;
  return !(s[0] == 110U && s[1] == 117U && s[2] == 108U && s[3] == 108U);
}

/* A held response that has been silent until its deadline. */
static inline bool femu_wc_silence_due(bool held, uint64_t now, uint64_t deadline)
  _ensures(return == (held && now >= deadline))
{
  return held && now >= deadline;
}

#endif
