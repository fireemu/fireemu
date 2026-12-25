#ifndef FEMU_RTBDATA_MEMBERS_H
#define FEMU_RTBDATA_MEMBERS_H

#include "femu_rtdb_node.h"

typedef enum {
  RTB_MEMBER_CHILD,
  RTB_MEMBER_VALUE,
  RTB_MEMBER_PRIORITY,
  RTB_MEMBER_SERVER
} rtbdata_member_t;

/* Identify reserved keys by their entire byte sequences, without relying on NUL termination. */
static inline rtbdata_member_t rtbdata_member_name(_array const uint8_t *key, size_t len)
  _requires(key._length == len)
  _ensures((return == RTB_MEMBER_VALUE) == (len == 6 && key[0] == 46 && key[1] == 118 && key[2] == 97 &&
                                            key[3] == 108 && key[4] == 117 && key[5] == 101))
  _ensures((return == RTB_MEMBER_PRIORITY) == (len == 9 && key[0] == 46 && key[1] == 112 && key[2] == 114 &&
                                               key[3] == 105 && key[4] == 111 && key[5] == 114 && key[6] == 105 &&
                                               key[7] == 116 && key[8] == 121))
  _ensures((return == RTB_MEMBER_SERVER) == (len == 3 && key[0] == 46 && key[1] == 115 && key[2] == 118))
  _ensures(return == RTB_MEMBER_VALUE || return == RTB_MEMBER_PRIORITY ||
           return == RTB_MEMBER_SERVER || return == RTB_MEMBER_CHILD)
{
  if (len == 3U && key[0] == '.' && key[1] == 's' && key[2] == 'v') return RTB_MEMBER_SERVER;
  if (len == 6U && key[0] == '.' && key[1] == 'v' && key[2] == 'a' && key[3] == 'l' && key[4] == 'u' &&
      key[5] == 'e') return RTB_MEMBER_VALUE;
  if (len == 9U && key[0] == '.' && key[1] == 'p' && key[2] == 'r' && key[3] == 'i' && key[4] == 'o' &&
      key[5] == 'r' && key[6] == 'i' && key[7] == 't' && key[8] == 'y') return RTB_MEMBER_PRIORITY;
  return RTB_MEMBER_CHILD;
}

/* A null, number, string or an object holding a server value can be a priority. */
static inline bool may_be_priority(femu_rtdb_json_kind_t kind, bool has_server_value)
  _ensures(return == (kind == FEMU_RTDB_JSON_NULL || kind == FEMU_RTDB_JSON_NUMBER ||
                      kind == FEMU_RTDB_JSON_STRING || (kind == FEMU_RTDB_JSON_OBJECT && has_server_value)))
{
  if (kind == FEMU_RTDB_JSON_OBJECT) return has_server_value;
  return kind == FEMU_RTDB_JSON_NULL || kind == FEMU_RTDB_JSON_NUMBER || kind == FEMU_RTDB_JSON_STRING;
}

/* A server value is "timestamp" or a single numeric "increment" member. */
static inline bool is_placeholder(femu_rtdb_json_kind_t kind, size_t count, bool timestamp, bool numeric_increment)
  _ensures(return == ((kind == FEMU_RTDB_JSON_STRING && timestamp) ||
                      (kind == FEMU_RTDB_JSON_OBJECT && count == 1 && numeric_increment)))
{
  if (kind == FEMU_RTDB_JSON_STRING) return timestamp;
  return kind == FEMU_RTDB_JSON_OBJECT && count == 1U && numeric_increment;
}

/* Last-wins bodies accumulate these flags over all nested objects, including replaced members. */
static inline void rtbdata_last_flags(size_t count, bool repeated, bool value, bool server, bool priority, bool null_value,
                                       bool *irregular, bool *mixed)
  _ensures(*mixed == (_old(*mixed) || repeated || ((value || server) && count > (priority ? 2 : 1))))
  _ensures(*irregular == (_old(*irregular) || repeated || ((value || server) && count > (priority ? 2 : 1)) ||
                          (value && null_value)))
{
  if (repeated || ((value || server) && count > (priority ? 2U : 1U))) {
    *irregular = true;
    *mixed = true;
  } else if (value && null_value) {
    *irregular = true;
  }
}

typedef enum {
  RTB_OFFICIAL_REFUSE,
  RTB_OFFICIAL_PRIORITY,
  RTB_OFFICIAL_LEAF,
  RTB_OFFICIAL_CHILD
} rtbdata_action_t;

/* Apply one member in encounter order. A valid server value can replace children. A plain value cannot. */
static inline rtbdata_action_t rtbdata_official_step(rtbdata_member_t name, femu_rtdb_json_kind_t kind, bool valid,
                                                      bool leaf, bool nothing, bool *written)
  _ensures(name == RTB_MEMBER_PRIORITY ==> return == (valid ? RTB_OFFICIAL_PRIORITY : RTB_OFFICIAL_REFUSE))
  _ensures(name == RTB_MEMBER_SERVER ==> return == (valid ? RTB_OFFICIAL_LEAF : RTB_OFFICIAL_REFUSE))
  _ensures(name == RTB_MEMBER_VALUE ==> return == (_old(*written) || kind == FEMU_RTDB_JSON_NULL ||
           kind == FEMU_RTDB_JSON_OBJECT || kind == FEMU_RTDB_JSON_ARRAY ? RTB_OFFICIAL_REFUSE : RTB_OFFICIAL_LEAF))
  _ensures(name == RTB_MEMBER_CHILD ==> return == (leaf ? RTB_OFFICIAL_REFUSE : RTB_OFFICIAL_CHILD))
  _ensures(*written == (_old(*written) || (return == RTB_OFFICIAL_CHILD && !nothing)))
{
  if (name == RTB_MEMBER_PRIORITY) return valid ? RTB_OFFICIAL_PRIORITY : RTB_OFFICIAL_REFUSE;
  if (name == RTB_MEMBER_SERVER) return valid ? RTB_OFFICIAL_LEAF : RTB_OFFICIAL_REFUSE;
  if (name == RTB_MEMBER_VALUE) {
    if (*written || kind == FEMU_RTDB_JSON_NULL || kind == FEMU_RTDB_JSON_OBJECT || kind == FEMU_RTDB_JSON_ARRAY) {
      return RTB_OFFICIAL_REFUSE;
    }
    return RTB_OFFICIAL_LEAF;
  }
  if (leaf) return RTB_OFFICIAL_REFUSE;
  if (!nothing) *written = true;
  return RTB_OFFICIAL_CHILD;
}

/* Each distinct key opens one output slot. An empty duplicate leaves its predecessor in place. */
static inline bool rtbdata_official_keep(size_t i, size_t count, bool same, bool nothing, size_t *kept, _out size_t *at)
  _ensures(return == (_old(*kept) <= i && i < count && (_old(*kept) == 0 || !same || !nothing)))
  _ensures((_old(*kept) > i || i >= count) ==> (*at == 0 && *kept == _old(*kept)))
  _ensures((_old(*kept) <= i && i < count) ==> (*at <= i && *at + 1 == *kept && *kept <= count))
  _ensures((_old(*kept) <= i && i < count) ==>
           *kept == (_old(*kept) > 0 && same ? _old(*kept) : (_specint)_old(*kept) + 1))
{
  size_t n = *kept;
  if (n > i || i >= count) {
    *at = 0U;
    return false;
  }
  if (n > 0U && same) {
    *at = n - 1U;
    return !nothing;
  }
  *at = n;
  *kept = n + 1U;
  return true;
}

#endif
