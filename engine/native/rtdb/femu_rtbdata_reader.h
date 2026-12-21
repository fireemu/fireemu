#ifndef FEMU_RTBDATA_READER_H
#define FEMU_RTBDATA_READER_H

#include "femu_rtdb_json.h"

/* The reader needs only two locations: exactly d.b.p and any descendant of d.b.authvar, including the value itself. */
typedef enum {
  RTB_LOC_OTHER,
  RTB_LOC_ROOT,
  RTB_LOC_DATA,
  RTB_LOC_BODY,
  RTB_LOC_PATH,
  RTB_LOC_AUTHVAR
} rtbdata_location_t;

typedef enum {
  RTB_LABEL_OTHER,
  RTB_LABEL_D,
  RTB_LABEL_B,
  RTB_LABEL_P,
  RTB_LABEL_AUTHVAR
} rtbdata_label_t;

static inline rtbdata_label_t rtbdata_frame_label(_array const uint8_t *key, size_t len)
  _requires(key._length == len)
  _ensures((return == RTB_LABEL_D) == (len == 1 && key[0] == 100))
  _ensures((return == RTB_LABEL_B) == (len == 1 && key[0] == 98))
  _ensures((return == RTB_LABEL_P) == (len == 1 && key[0] == 112))
  _ensures((return == RTB_LABEL_AUTHVAR) == (len == 7 && key[0] == 97 && key[1] == 117 && key[2] == 116 &&
                                            key[3] == 104 && key[4] == 118 && key[5] == 97 && key[6] == 114))
  _ensures(return == RTB_LABEL_OTHER || return == RTB_LABEL_D || return == RTB_LABEL_B ||
           return == RTB_LABEL_P || return == RTB_LABEL_AUTHVAR)
{
  if (len == 1U) {
    if (key[0] == 'd') return RTB_LABEL_D;
    if (key[0] == 'b') return RTB_LABEL_B;
    if (key[0] == 'p') return RTB_LABEL_P;
  }
  if (len == 7U && key[0] == 'a' && key[1] == 'u' && key[2] == 't' && key[3] == 'h' && key[4] == 'v' &&
      key[5] == 'a' && key[6] == 'r') return RTB_LABEL_AUTHVAR;
  return RTB_LABEL_OTHER;
}

/* Array items use RTB_LABEL_OTHER. The recursive reader keeps the parent value on its call stack. */
static inline rtbdata_location_t enter(rtbdata_location_t parent, rtbdata_label_t label)
  _ensures(return == (parent == RTB_LOC_AUTHVAR ? RTB_LOC_AUTHVAR :
                      (parent == RTB_LOC_ROOT && label == RTB_LABEL_D ? RTB_LOC_DATA :
                       (parent == RTB_LOC_DATA && label == RTB_LABEL_B ? RTB_LOC_BODY :
                        (parent == RTB_LOC_BODY && label == RTB_LABEL_P ? RTB_LOC_PATH :
                         (parent == RTB_LOC_BODY && label == RTB_LABEL_AUTHVAR ? RTB_LOC_AUTHVAR : RTB_LOC_OTHER))))))
{
  if (parent == RTB_LOC_AUTHVAR) return RTB_LOC_AUTHVAR;
  if (parent == RTB_LOC_ROOT && label == RTB_LABEL_D) return RTB_LOC_DATA;
  if (parent == RTB_LOC_DATA && label == RTB_LABEL_B) return RTB_LOC_BODY;
  if (parent == RTB_LOC_BODY && label == RTB_LABEL_P) return RTB_LOC_PATH;
  if (parent == RTB_LOC_BODY && label == RTB_LABEL_AUTHVAR) return RTB_LOC_AUTHVAR;
  return RTB_LOC_OTHER;
}

typedef enum {
  RTB_TOKEN_DEEP,
  RTB_TOKEN_NULL,
  RTB_TOKEN_TRUE,
  RTB_TOKEN_FALSE,
  RTB_TOKEN_STRING,
  RTB_TOKEN_ARRAY,
  RTB_TOKEN_OBJECT,
  RTB_TOKEN_NUMBER
} rtbdata_token_t;

/* The number scanner rejects every remaining non-number. The depth limit is checked before dispatch. */
static inline rtbdata_token_t rtbdata_json_token(uint8_t c, size_t depth)
  _ensures(return == (depth > 512 ? RTB_TOKEN_DEEP :
                      (c == 110 ? RTB_TOKEN_NULL : (c == 116 ? RTB_TOKEN_TRUE :
                       (c == 102 ? RTB_TOKEN_FALSE : (c == 34 ? RTB_TOKEN_STRING :
                        (c == 91 ? RTB_TOKEN_ARRAY : (c == 123 ? RTB_TOKEN_OBJECT : RTB_TOKEN_NUMBER))))))))
{
  if (depth > FEMU_RTDB_JSON_MAX_NESTING) return RTB_TOKEN_DEEP;
  if (c == 'n') return RTB_TOKEN_NULL;
  if (c == 't') return RTB_TOKEN_TRUE;
  if (c == 'f') return RTB_TOKEN_FALSE;
  if (c == '"') return RTB_TOKEN_STRING;
  if (c == '[') return RTB_TOKEN_ARRAY;
  if (c == '{') return RTB_TOKEN_OBJECT;
  return RTB_TOKEN_NUMBER;
}

/* Consume exactly one comma or closing delimiter, keeping the original position on refusal. */
static inline int rtbdata_json_separator(_array const uint8_t *text, size_t len, size_t *cursor, uint8_t close)
  _requires(text._length == len && *cursor <= len && close != 44)
  _ensures(return == (_old(*cursor) == len ? -1 : (text[_old(*cursor)] == 44 ? 1 :
                      (text[_old(*cursor)] == close ? 0 : -1))))
  _ensures(*cursor == (return < 0 ? _old(*cursor) : (_specint)_old(*cursor) + 1) && *cursor <= len)
{
  size_t at = *cursor;
  if (at == len) return -1;
  uint8_t c = text[at];
  if (c != ',' && c != close) return -1;
  *cursor = at + 1U;
  return c == ',' ? 1 : 0;
}

/* Check both spans before advancing the input cursor and extending the decoded string. */
static inline bool rtbdata_json_raw_span(uint8_t c, size_t width, size_t end, size_t used, size_t cap,
                                         size_t *cursor, _out size_t *after)
  _ensures(return == (c >= 32 && width > 0 && (_specint)_old(*cursor) + width <= end && (_specint)used + width <= cap))
  _ensures(return ==> (*cursor == (_specint)_old(*cursor) + width && *after == (_specint)used + width))
  _ensures(!return ==> (*cursor == _old(*cursor) && *after == used))
{
  size_t at = *cursor;
  *after = used;
  if (c < 0x20U || width == 0U || at > end || width > end - at || used > cap || width > cap - used) return false;
  *cursor = at + width;
  *after = used + width;
  return true;
}

/* Prefix readers leave the cursor at the end of the value. An allocation failure wins over a parse refusal. */
static inline femu_rtdb_json_read_err_t rtbdata_json_status(bool oom, bool parsed, bool prefix, size_t at, size_t len)
  _ensures(return == (oom ? FEMU_RTDB_JSON_READ_OOM :
                      (!parsed || (!prefix && at < len) ? FEMU_RTDB_JSON_READ_SYNTAX : FEMU_RTDB_JSON_READ_OK)))
{
  if (oom) return FEMU_RTDB_JSON_READ_OOM;
  if (!parsed || (!prefix && at < len)) return FEMU_RTDB_JSON_READ_SYNTAX;
  return FEMU_RTDB_JSON_READ_OK;
}

/* Claims distinguish integer syntax beyond i64 from decimal syntax even when the latter became an infinity string. */
static inline bool rtbdata_json_iat(femu_rtdb_json_kind_t kind, int marker)
  _ensures(return == (marker == 1 && (kind == FEMU_RTDB_JSON_NUMBER || kind == FEMU_RTDB_JSON_STRING)))
{
  return (kind == FEMU_RTDB_JSON_NUMBER || kind == FEMU_RTDB_JSON_STRING) && marker == 1;
}

/* Select the member policy at this depth. Official mode falls back to last-wins above its starting depth. */
static inline femu_rtdb_json_members_t rtbdata_json_policy(femu_rtdb_json_members_t mode, size_t from, size_t depth)
  _ensures(return == (mode == FEMU_RTDB_JSON_MEMBERS_OFFICIAL && depth >= from ? FEMU_RTDB_JSON_MEMBERS_OFFICIAL :
                      (mode == FEMU_RTDB_JSON_MEMBERS_UNION ? FEMU_RTDB_JSON_MEMBERS_UNION : FEMU_RTDB_JSON_MEMBERS_LAST)))
{
  if (mode == FEMU_RTDB_JSON_MEMBERS_OFFICIAL && depth >= from) return FEMU_RTDB_JSON_MEMBERS_OFFICIAL;
  if (mode == FEMU_RTDB_JSON_MEMBERS_UNION) return FEMU_RTDB_JSON_MEMBERS_UNION;
  return FEMU_RTDB_JSON_MEMBERS_LAST;
}

#endif
