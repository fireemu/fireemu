#ifndef FEMU_AUTH_ARTIFACT_RULES_H
#define FEMU_AUTH_ARTIFACT_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A malformed login timestamp wins over a malformed refresh. The login flag is published only on success. */
static inline uint32_t femu_auth_artifact_activity(bool login_text, bool login, bool decimal, bool refresh_text,
                                                  bool refresh, bool timestamp, _out bool *recorded)
  _ensures(return == (!login_text || (login && !decimal) ? 1 : (!refresh_text || (refresh && !timestamp) ? 2 : 0)))
  _ensures(*recorded == (return == 0 && login))
{
  *recorded = false;
  if (!login_text || (login && !decimal)) return 1U;
  if (!refresh_text || (refresh && !timestamp)) return 2U;
  *recorded = login;
  return 0U;
}

/* A duplicate record takes priority over version exhaustion. Refused rows never consume a version. */
static inline uint32_t femu_auth_artifact_register(bool key, bool duplicate, uint64_t version, _out uint64_t *next)
  _ensures(return == (!key ? 1 : (duplicate ? 2 : ((_specint)version == 18446744073709551615 ? 1 : 0))))
  _ensures((_specint)*next == (return == 0 ? (_specint)version + 1 : (_specint)version))
  _ensures(return == 0 ==> *next > version)
{
  *next = version;
  if (!key) return 1U;
  if (duplicate) return 2U;
  if (version == UINT64_MAX) return 1U;
  *next = version + 1U;
  return 0U;
}

/* Check-only mode and a failed import both discard the fork and preserve the current version. */
static inline bool femu_auth_artifact_publish(bool store, bool failed, uint64_t current, uint64_t staged, _out uint64_t *version)
  _ensures(return == (store && !failed))
  _ensures(*version == (store && !failed ? staged : current))
{
  bool publish = store && !failed;
  *version = publish ? staged : current;
  return publish;
}

/* Stable tie-breaking is by original scan position, including epochs beyond INT64_MAX. */
static inline int32_t femu_auth_artifact_order(uint64_t a, uint64_t b, size_t i, size_t j)
  _ensures(return == (a < b ? -1 : (a > b ? 1 : (i < j ? -1 : (i > j ? 1 : 0)))))
  _ensures((return == 0) == (a == b && i == j))
{
  if (a < b) return -1;
  if (a > b) return 1;
  if (i < j) return -1;
  return i > j ? 1 : 0;
}

/* Ignore secondary indexes and known settings. Distinguish account records from unsupported settings and other state. */
static inline uint32_t femu_auth_artifact_storage(bool ignored, bool account, bool settings)
  _ensures(return == (ignored ? 1 : (account ? 2 : (settings ? 3 : 0))))
{
  if (ignored) return 1U;
  if (account) return 2U;
  return settings ? 3U : 0U;
}

/* The ordinary file format has no fields for password state or custom authentication. Both timestamps are required. */
static inline bool femu_auth_artifact_exportable(size_t hash, bool custom, bool updated, bool created, bool valid_since)
  _ensures(return == (hash == 0 && !custom && !updated && created && valid_since))
{
  return hash == 0U && !custom && !updated && created && valid_since;
}

/* Verify both the scan length and allocated element count before deciding whether sorting is necessary. */
static inline uint32_t femu_auth_artifact_sort(size_t count, size_t capacity, size_t max_elements)
  _ensures(return == (count > capacity || capacity > max_elements ? 0 : (count > 1 ? 2 : 1)))
  _ensures(return != 0 ==> (count <= capacity && count <= max_elements))
{
  if (count > capacity || capacity > max_elements) return 0U;
  return count > 1U ? 2U : 1U;
}

#endif
