#ifndef FEMU_FS_GRPC_DECIDE_H
#define FEMU_FS_GRPC_DECIDE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_grpc_json */

/* A single UTF-8 byte may need the two-byte short escape or a six-byte control escape in a JSON string. */
#define FEMU_FS_JSON_HEX(d) ((d) < 10 ? (d) + 48 : (d) + 87)

static inline size_t femu_fs_grpc_quote(uint8_t c, _array uint8_t *out)
  _requires(out._length == 6)
  _ensures(out._length == 6)
  _ensures(return == (c < 32 ? 6 : (c == 34 || c == 92) ? 2 : 1))
  _ensures(return == 1 ==> out[0] == c)
  _ensures(return == 2 ==> (out[0] == 92 && out[1] == c))
  _ensures(return == 6 ==> (out[0] == 92 && out[1] == 117 && out[2] == 48 && out[3] == 48 &&
            (_specint)out[4] == (_specint)c / 16 + 48 && (_specint)out[5] == FEMU_FS_JSON_HEX((_specint)c % 16)))
{
  if (c < 32U) {
    out[0] = 92U;
    out[1] = 'u';
    out[2] = '0';
    out[3] = '0';
    out[4] = (uint8_t)(48U + c / 16U);
    uint8_t digit = (uint8_t)(c % 16U);
    out[5] = (uint8_t)(digit < 10U ? digit + 48U : digit + 87U);
    return 6U;
  }
  if (c == 34U || c == 92U) {
    out[0] = 92U;
    out[1] = c;
    return 2U;
  }
  out[0] = c;
  return 1U;
}

/* The JSON bridge accepts int64 numbers and decimal text up to the length of INT64_MIN. */
static inline uint32_t femu_fs_grpc_number_source(uint32_t json, size_t len)
  _ensures(return == (json == 2 ? 1 : (json == 4 && len > 0 && len <= 20) ? 2 : 0))
{
  if (json == 2U) return 1U;
  if (json != 4U || len == 0U || len > 20U) return 0U;
  return 2U;
}

/* Numeric enum values outside the nonnegative int32 range are encoded as the default. */
static inline uint32_t femu_fs_grpc_enum_number(int64_t n)
  _ensures((_specint)return == ((n < 0 || n > 2147483647) ? 0 : (_specint)n))
{
  if (n < 0 || n > 2147483647) return 0U;
  return (uint32_t)n;
}

/* A repeated string keeps empty positions. A singular string omits its default. */
static inline bool femu_fs_grpc_emit_string(uint32_t json, size_t len, bool repeated)
  _ensures(return == (json == 4 && (repeated || len > 0)))
{
  return json == 4U && (repeated || len > 0U);
}

/* Omit a missing or implicit false value. An explicitly present optional false has a zero payload. */
static inline uint32_t femu_fs_grpc_bool_payload(uint32_t json, bool value, bool optional)
  _ensures(return == (json != 1 ? 2 : value ? 1 : optional ? 0 : 2))
{
  if (json != 1U || (!value && !optional)) return 2U;
  return value ? 1U : 0U;
}

/* At depth 16, an object itself is valid but a nested object would exceed the recursion limit. */
static inline uint32_t femu_fs_grpc_encode_message(uint32_t depth, uint32_t json)
  _ensures(return == (depth > 16 ? 0 : json == 6 ? 2 : 1))
{
  if (depth > 16U) return 0U;
  return json == 6U ? 2U : 1U;
}

/* PAL group: femu_fs_grpc_wire */

/* The reader skips unrequested values of any supported wire type. Fixed-width requested fields are errors. */
static inline int32_t femu_fs_grpc_occurrence(uint32_t requested, uint32_t number, uint32_t wire)
  _ensures(return == (requested != number ? 0 : (wire == 0 || wire == 2) ? 1 : -1))
{
  if (requested != number) return 0;
  return wire == 0U || wire == 2U ? 1 : -1;
}

/* The request decoder accepts varints for booleans, integers and enums, and length-delimited strings and submessages. */
static inline bool femu_fs_grpc_wire_fits(uint32_t kind, uint32_t wire)
  _ensures(return == (((kind == 0 || (kind >= 5 && kind <= 7)) && wire == 2) || (kind >= 1 && kind <= 4 && wire == 0)))
{
  if (kind > 7U) return false;
  if (kind >= 1U && kind <= 4U) return wire == 0U;
  return wire == 2U;
}

/* Select a named enum only for an in-range ordinal. Others are rendered as int32 values. */
static inline size_t femu_fs_grpc_enum_index(uint64_t value, size_t count)
  _ensures(return <= count && (_specint)return == ((_specint)value < (_specint)count ? (_specint)value : (_specint)count))
{
  if (value >= (uint64_t)count) return count;
  return (size_t)value;
}

/* The first element opens the field. Later occurrences in an array only need a comma. */
static inline uint32_t femu_fs_grpc_separator(bool first, size_t seen)
  _ensures(return == (seen > 0 ? 2 : first ? 0 : 1))
{
  if (seen > 0U) return 2U;
  return first ? 0U : 1U;
}

/* A decoded timestamp or duration uses the last occurrence of each varint field. */
static inline bool femu_fs_grpc_time_field(int32_t result, uint32_t wire)
  _ensures(return == (result == 0 && wire == 0))
{
  return result == 0 && wire == 0U;
}

/* PAL group: femu_fs_grpc_time */

/* A Timestamp has an unsigned fraction. A Duration may also have a negative fraction when its seconds are nonpositive. */
static inline bool femu_fs_grpc_time_valid(bool timestamp, int64_t seconds, int32_t nanos)
  _ensures(return == (timestamp ? (nanos >= 0 && nanos < 1000000000) :
            (nanos > -1000000000 && nanos < 1000000000 && (seconds >= 0 || nanos <= 0) && (seconds <= 0 || nanos >= 0))))
{
  if (nanos >= 1000000000) return false;
  if (timestamp) return nanos >= 0;
  if (nanos <= -1000000000) return false;
  return (seconds >= 0 || nanos <= 0) && (seconds <= 0 || nanos >= 0);
}

/* Unsigned magnitude includes INT64_MIN without evaluating its signed negation. */
static inline uint64_t femu_fs_grpc_magnitude(int64_t n)
  _ensures((_specint)return == (n < 0 ? -(_specint)n : (_specint)n))
{
  if (n >= 0) return (uint64_t)n;
  return (uint64_t)(-(n + 1)) + 1U;
}

/* Split a native signed quotient and remainder into floor seconds and a nonnegative subsecond part. */
static inline int64_t femu_fs_grpc_floor_time(int64_t quotient, int32_t rem, _out int32_t *nanos)
  _requires(rem > -1000000000 && rem < 1000000000)
  _requires(rem >= 0 || quotient > -9223372036854775807 - 1)
  _ensures(*nanos >= 0 && *nanos < 1000000000)
  _ensures((_specint)return * 1000000000 + (_specint)*nanos == (_specint)quotient * 1000000000 + (_specint)rem)
{
  if (rem < 0) {
    *nanos = rem + 1000000000;
    return quotient - 1;
  }
  *nanos = rem;
  return quotient;
}

/* Both subfields are omitted for a zero value. Their containing message is still emitted. */
static inline uint32_t femu_fs_grpc_time_parts(int64_t seconds, int32_t nanos)
  _ensures(return == ((seconds == 0 ? 0 : 1) + (nanos == 0 ? 0 : 2)))
{
  uint32_t mask = seconds == 0 ? 0U : 1U;
  return nanos == 0 ? mask : mask + 2U;
}

/* PAL group: femu_fs_grpc_reply */

/* A handled request returns its exact status and message, even for success. */
static inline bool ga_refuse(uint32_t code, const char *message, _out uint32_t *out_status, _out const char **out_message)
  _ensures(return && *out_status == code && *out_message == message)
{
  *out_status = code;
  *out_message = message;
  return true;
}

/* A REST failure wins over unsupported credentials. A preencoded response is never encoded again. */
static inline uint32_t femu_fs_grpc_reply(uint16_t status, bool credentials, bool encoded)
  _ensures(return == (status != 200 ? 1 : credentials ? 2 : encoded ? 3 : 0))
{
  if (status != 200U) return 1U;
  if (credentials) return 2U;
  return encoded ? 3U : 0U;
}

/* A method without a response type has an empty response, even if there is no JSON to parse. */
static inline uint32_t femu_fs_grpc_encode_reply(bool response, bool parsed)
  _ensures(return == (!response ? 0 : parsed ? 1 : 2))
{
  if (!response) return 0U;
  return parsed ? 1U : 2U;
}

/* RPC status names follow numeric order through UNAVAILABLE. DATA_LOSS has no name in the Admin REST mapping. */
static inline uint32_t femu_fs_grpc_status_number(size_t index)
  _ensures((_specint)return == (index < 14 ? (_specint)index + 1 : index == 14 ? 16 : 2))
{
  if (index < 14U) return (uint32_t)index + 1U;
  return index == 14U ? 16U : 2U;
}

#endif
