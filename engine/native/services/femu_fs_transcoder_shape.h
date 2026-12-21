#ifndef FEMU_FS_TRANSCODER_SHAPE_H
#define FEMU_FS_TRANSCODER_SHAPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_fs_query_input.h"

typedef enum {
  FS_TC_MESSAGE = 0,
  FS_TC_ENUM = 1,
  FS_TC_INT32 = 2,
  FS_TC_INT64 = 3,
  FS_TC_BOOL = 4,
  FS_TC_DOUBLE = 5,
  FS_TC_STR = 6,
  FS_TC_BYTES = 7,
  FS_TC_TIMESTAMP = 8,
  FS_TC_WRAP_INT32 = 9,
  FS_TC_WRAP_INT64 = 10,
  FS_TC_WRAP_DOUBLE = 11,
  FS_TC_VALUE_MAP = 12
} fs_tc_kind_t;

/* Both the canonical JSON spelling and the proto field name designate the same schema field. */
static inline bool femu_fs_tc_key(_array const uint8_t *key, size_t length, _array const uint8_t *json, size_t n,
                                   _array const uint8_t *proto, size_t m)
  _requires(length <= key._length && n <= json._length && m <= proto._length)
  _ensures(return == ((length == n && _forall(size_t i, i < n ==> key[i] == json[i])) ||
                      (length == m && _forall(size_t j, j < m ==> key[j] == proto[j]))))
{
  if (femu_fs_qinput_name(key, length, json, n, false)) return true;
  return femu_fs_qinput_name(key, length, proto, m, false);
}

/* Wrapper diagnostics use the scalar type, including when the message form is malformed. */
static inline uint32_t femu_fs_tc_underlying(uint32_t kind)
  _ensures(return == (kind == 9 ? 2 : kind == 10 ? 3 : kind == 11 ? 5 : kind))
{
  if (kind == FS_TC_WRAP_INT32) return FS_TC_INT32;
  if (kind == FS_TC_WRAP_INT64) return FS_TC_INT64;
  if (kind == FS_TC_WRAP_DOUBLE) return FS_TC_DOUBLE;
  return kind;
}

#define FEMU_FS_TC_NOT_INTEGER 0U
#define FEMU_FS_TC_READ_INTEGER 1U
#define FEMU_FS_TC_CAST_INTEGER 2U
#define FEMU_FS_TC_PARSE_INTEGER 3U

/* The caller supplies the two floating-point tests. Neither a fractional number nor a magnitude of at least 9e18 may be cast. */
static inline uint32_t femu_fs_tc_integer_source(uint32_t kind, bool integral, bool magnitude_ok)
  _ensures(return == (kind == 2 ? 1 : kind == 3 && integral && magnitude_ok ? 2 : kind == 4 ? 3 : 0))
{
  if (kind == FEMU_FS_Q_INT) return FEMU_FS_TC_READ_INTEGER;
  if (kind == FEMU_FS_Q_STRING) return FEMU_FS_TC_PARSE_INTEGER;
  if (kind == FEMU_FS_Q_DOUBLE && integral && magnitude_ok) return FEMU_FS_TC_CAST_INTEGER;
  return FEMU_FS_TC_NOT_INTEGER;
}

static inline bool femu_fs_tc_integer_range(int64_t value, int64_t lower, int64_t upper)
  _ensures(return == (lower <= value && value <= upper))
{
  return value >= lower && value <= upper;
}

#define FEMU_FS_TC_SCALAR_INVALID 0U
#define FEMU_FS_TC_SCALAR_VALID 1U
#define FEMU_FS_TC_SCALAR_ENUM_NAME 2U
#define FEMU_FS_TC_SCALAR_INT32 3U
#define FEMU_FS_TC_SCALAR_INT64 4U
#define FEMU_FS_TC_SCALAR_BOOL_TEXT 5U
#define FEMU_FS_TC_SCALAR_DOUBLE_TEXT 6U

/* A numeric enum needs no range check at this layer. Boolean and double strings have separate grammars. */
static inline uint32_t femu_fs_tc_scalar(uint32_t field, uint32_t kind)
  _ensures(return == (field == 1 ? (kind == 0 || kind == 2 ? 1 : kind == 4 ? 2 : 0) :
                      field == 2 ? 3 : field == 3 ? 4 :
                      field == 4 ? (kind == 1 ? 1 : kind == 4 ? 5 : 0) :
                      field == 5 ? (kind == 2 || kind == 3 ? 1 : kind == 4 ? 6 : 0) :
                      (field == 6 || field == 7) && kind == 4 ? 1 : 0))
{
  if (field == FS_TC_ENUM) {
    if (kind == FEMU_FS_Q_NULL || kind == FEMU_FS_Q_INT) return FEMU_FS_TC_SCALAR_VALID;
    if (kind == FEMU_FS_Q_STRING) return FEMU_FS_TC_SCALAR_ENUM_NAME;
  } else if (field == FS_TC_INT32) {
    return FEMU_FS_TC_SCALAR_INT32;
  } else if (field == FS_TC_INT64) {
    return FEMU_FS_TC_SCALAR_INT64;
  } else if (field == FS_TC_BOOL) {
    if (kind == FEMU_FS_Q_BOOL) return FEMU_FS_TC_SCALAR_VALID;
    if (kind == FEMU_FS_Q_STRING) return FEMU_FS_TC_SCALAR_BOOL_TEXT;
  } else if (field == FS_TC_DOUBLE) {
    if (kind == FEMU_FS_Q_INT || kind == FEMU_FS_Q_DOUBLE) return FEMU_FS_TC_SCALAR_VALID;
    if (kind == FEMU_FS_Q_STRING) return FEMU_FS_TC_SCALAR_DOUBLE_TEXT;
  } else if ((field == FS_TC_STR || field == FS_TC_BYTES) && kind == FEMU_FS_Q_STRING) {
    return FEMU_FS_TC_SCALAR_VALID;
  }
  return FEMU_FS_TC_SCALAR_INVALID;
}

static inline bool femu_fs_tc_boolean_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 4 && s[0] == 116 && s[1] == 114 && s[2] == 117 && s[3] == 101) ||
                      (n == 5 && s[0] == 102 && s[1] == 97 && s[2] == 108 && s[3] == 115 && s[4] == 101)))
{
  if (n == 4U) return s[0] == 't' && s[1] == 'r' && s[2] == 'u' && s[3] == 'e';
  return n == 5U && s[0] == 'f' && s[1] == 'a' && s[2] == 'l' && s[3] == 's' && s[4] == 'e';
}

/* These three spellings are the only non-finite doubles the JSON transcoder accepts as text. */
#define FEMU_FS_TC_INFINITY(s, k) ((s)[k] == 73 && (s)[(k)+1] == 110 && (s)[(k)+2] == 102 && (s)[(k)+3] == 105 && \
                                   (s)[(k)+4] == 110 && (s)[(k)+5] == 105 && (s)[(k)+6] == 116 && (s)[(k)+7] == 121)
static inline bool femu_fs_tc_nonfinite_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 3 && s[0] == 78 && s[1] == 97 && s[2] == 78) || (n == 8 && FEMU_FS_TC_INFINITY(s, 0)) ||
                      (n == 9 && s[0] == 45 && FEMU_FS_TC_INFINITY(s, 1))))
{
  if (n == 3U) return s[0] == 'N' && s[1] == 'a' && s[2] == 'N';
  if (n != 8U && n != 9U) return false;
  if (n == 9U && s[0] != '-') return false;
  size_t i = n - 8U;
  return s[i] == 'I' && s[i + 1U] == 'n' && s[i + 2U] == 'f' && s[i + 3U] == 'i' &&
         s[i + 4U] == 'n' && s[i + 5U] == 'i' && s[i + 6U] == 't' && s[i + 7U] == 'y';
}
#undef FEMU_FS_TC_INFINITY

#define FEMU_FS_TC_REJECT 0U
#define FEMU_FS_TC_MESSAGE 1U
#define FEMU_FS_TC_MAP 2U
#define FEMU_FS_TC_WRAPPER 3U
#define FEMU_FS_TC_TIME 4U
#define FEMU_FS_TC_SCALAR 5U

/* Dispatch before reading a JSON union member. An object wrapper can contain another wrapper. */
static inline uint32_t femu_fs_tc_visit(uint32_t field, uint32_t kind)
  _ensures(return == (field == 0 ? (kind == 6 ? 1 : 0) : field == 12 ? (kind == 6 ? 2 : 0) :
                      field == 9 || field == 10 || field == 11 ? 3 : field == 8 ? (kind == 4 ? 4 : 0) : 5))
{
  if (field == FS_TC_MESSAGE) return kind == FEMU_FS_Q_OBJECT ? FEMU_FS_TC_MESSAGE : FEMU_FS_TC_REJECT;
  if (field == FS_TC_VALUE_MAP) return kind == FEMU_FS_Q_OBJECT ? FEMU_FS_TC_MAP : FEMU_FS_TC_REJECT;
  if (field == FS_TC_WRAP_INT32 || field == FS_TC_WRAP_INT64 || field == FS_TC_WRAP_DOUBLE) return FEMU_FS_TC_WRAPPER;
  if (field == FS_TC_TIMESTAMP) return kind == FEMU_FS_Q_STRING ? FEMU_FS_TC_TIME : FEMU_FS_TC_REJECT;
  return FEMU_FS_TC_SCALAR;
}

static inline bool femu_fs_tc_unwrap(uint32_t kind, size_t count, bool value_key)
  _ensures(return == (kind == 6 && count == 1 && value_key))
{
  return kind == FEMU_FS_Q_OBJECT && count == 1U && value_key;
}

#define FEMU_FS_TC_UNKNOWN_FIELD 1U
#define FEMU_FS_TC_DEFAULT_FIELD 2U
#define FEMU_FS_TC_SET_FIELD 3U

/* Unknown keys remain errors even when their value is null. NullValue is the only enum for which a null sets the field. */
static inline uint32_t femu_fs_tc_field(bool known, uint32_t value, uint32_t field, bool null_enum)
  _ensures(return == (!known ? 1 : value == 0 && !(field == 1 && null_enum) ? 2 : 3))
{
  if (!known) return FEMU_FS_TC_UNKNOWN_FIELD;
  if (value == FEMU_FS_Q_NULL && (field != FS_TC_ENUM || !null_enum)) return FEMU_FS_TC_DEFAULT_FIELD;
  return FEMU_FS_TC_SET_FIELD;
}

#define FEMU_FS_TC_SINGLE 1U
#define FEMU_FS_TC_ARRAY 2U

static inline uint32_t femu_fs_tc_repetition(bool repeated, uint32_t kind)
  _ensures(return == (!repeated ? 1 : kind == 5 ? 2 : 0))
{
  if (!repeated) return FEMU_FS_TC_SINGLE;
  return kind == FEMU_FS_Q_ARRAY ? FEMU_FS_TC_ARRAY : FEMU_FS_TC_REJECT;
}

/* Enum and message fields borrow their schema URL. All other kinds select a static type label. */
static inline const char *fs_tc_kind_name(uint32_t kind, _nullable const char *enum_url, _nullable const char *message_url)
  _ensures(kind == 1 ==> return == enum_url)
  _ensures(kind == 0 ==> return == message_url)
  _ensures(kind != 0 && kind != 1 ==> return != NULL)
{
  switch (femu_fs_tc_underlying(kind)) {
    case FS_TC_INT32: return "TYPE_INT32";
    case FS_TC_INT64: return "TYPE_INT64";
    case FS_TC_DOUBLE: return "TYPE_DOUBLE";
    case FS_TC_BOOL: return "TYPE_BOOL";
    case FS_TC_STR: return "TYPE_STRING";
    case FS_TC_BYTES: return "TYPE_BYTES";
    case FS_TC_ENUM: return enum_url;
    case FS_TC_TIMESTAMP: return "type.googleapis.com/google.protobuf.Timestamp";
    case FS_TC_MESSAGE: return message_url;
    case FS_TC_VALUE_MAP: return "type.googleapis.com/google.firestore.v1.MapValue.FieldsEntry";
    default: return "";
  }
}

#endif
