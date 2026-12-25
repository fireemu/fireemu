#ifndef FEMU_FN_RUNTIME_DELIVERY_H
#define FEMU_FN_RUNTIME_DELIVERY_H

#include "femu_fn_runtime_rules.h"

/* Charge the serialized event, its raw payload and its three routing labels. Refuse overflow before exposing any partial result. */
static inline bool femu_fn_rt_record_bytes(uint64_t name, uint64_t type, uint64_t subject, uint64_t json, uint64_t raw,
                                            _out uint64_t *bytes)
  _ensures(return == ((_specint)name + (_specint)type + (_specint)subject + (_specint)json + (_specint)raw <= 18446744073709551615))
  _ensures(return ==> (_specint)*bytes == (_specint)name + (_specint)type + (_specint)subject + (_specint)json + (_specint)raw)
  _ensures(!return ==> *bytes == 0)
{
  uint64_t total;
  *bytes = 0U;
  if (!femu_fn_rt_add_bytes(json, raw, &total)) return false;
  if (!femu_fn_rt_add_bytes(total, name, &total)) return false;
  if (!femu_fn_rt_add_bytes(total, type, &total)) return false;
  if (!femu_fn_rt_add_bytes(total, subject, &total)) return false;
  *bytes = total;
  return true;
}

/* These totals belong to the staging transaction. Failed matches must leave both counters unchanged. */
static inline bool femu_fn_rt_eventarc_reserve(uint64_t charge, uint64_t max_records, uint64_t max_bytes,
                                               uint64_t *records, uint64_t *bytes)
  _ensures(return == (_old(*records) < max_records && _old(*bytes) < max_bytes &&
                      (_specint)_old(*bytes) + (_specint)charge <= (_specint)max_bytes))
  _ensures(*records == (return ? _old(*records) + 1 : _old(*records)))
  _ensures(*bytes == (return ? _old(*bytes) + charge : _old(*bytes)))
  _ensures(return ==> (*records <= max_records && *bytes <= max_bytes))
{
  if (!femu_fn_rt_quota_admits(*records, max_records, *bytes, max_bytes, charge)) return false;
  *records += 1U;
  *bytes += charge;
  return true;
}

/* A held Auth event owns a flexible array of fixed-width names followed immediately by a copy of the JSON body. */
static inline bool femu_fn_rt_auth_storage(uint64_t base, uint32_t count, uint32_t width, uint64_t body,
                                           uint64_t limit, _out uint64_t *bytes)
  _ensures(return == ((_specint)base + (_specint)count * (_specint)width + (_specint)body <= (_specint)limit))
  _ensures(return ==> (*bytes <= limit && (_specint)*bytes == (_specint)base + (_specint)count * (_specint)width + (_specint)body))
  _ensures(!return ==> *bytes == 0)
{
  *bytes = 0U;
  uint64_t names = (uint64_t)count * (uint64_t)width;
  if (base > limit || names > limit - base || body > limit - base - names) return false;
  *bytes = base + names + body;
  return true;
}

/* The fixed part counts the UUID and closing brace. Every match needs its own envelope and user data. */
static inline bool rt_auth_delivery_bytes(uint64_t fixed, uint64_t project, uint64_t type, uint64_t time, uint64_t user,
                                          uint32_t count, uint64_t limit, _out uint64_t *bytes)
  _ensures(return == (count > 0 && ((_specint)fixed + (_specint)project + (_specint)type + (_specint)time + (_specint)user)
                      * (_specint)count <= (_specint)limit))
  _ensures(return ==> (*bytes <= limit && (_specint)*bytes == ((_specint)fixed + (_specint)project + (_specint)type +
                       (_specint)time + (_specint)user) * (_specint)count))
  _ensures(!return ==> *bytes == 0)
{
  uint64_t record;
  *bytes = 0U;
  if (!femu_fn_rt_record_bytes(project, type, time, fixed, user, &record)) return false;
  if (!femu_fn_rt_deliveries_fit(record, count, limit)) return false;
  *bytes = record * (uint64_t)count;
  return true;
}

/* Encode exactly 32 bytes as lowercase hex. Each output pair denotes the two nibbles of the same input byte. */
static inline void femu_fn_rt_secret_hex(_array const uint8_t *raw, _array uint8_t *text)
  _requires(raw._length >= 32 && text._length >= 65)
  _ensures(text._length == _old(text._length) && text[64] == 0)
  _ensures(_forall(size_t j, j < 32 ==> text[2 * j] == (raw[j] / 16 < 10 ? 48 : 87) + raw[j] / 16))
  _ensures(_forall(size_t j, j < 32 ==> text[2 * j + 1] == (raw[j] % 16 < 10 ? 48 : 87) + raw[j] % 16))
{
  size_t i = 0U;
  while (i < 32U)
    _invariant(i <= 32 && raw._length >= 32 && text._length == _old(text._length) && text._length >= 65)
    _invariant(_forall(size_t j, j < i ==> text[2 * j] == (raw[j] / 16 < 10 ? 48 : 87) + raw[j] / 16))
    _invariant(_forall(size_t j, j < i ==> text[2 * j + 1] == (raw[j] % 16 < 10 ? 48 : 87) + raw[j] % 16))
    _decreases(32 - i)
  {
    text[2U * i] = femu_fn_rt_hex_char(raw[i] / 16U);
    text[2U * i + 1U] = femu_fn_rt_hex_char(raw[i] % 16U);
    i++;
  }
  text[64] = 0U;
}

#endif
