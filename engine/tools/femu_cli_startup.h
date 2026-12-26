#ifndef FEMU_CLI_STARTUP_H
#define FEMU_CLI_STARTUP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* `exec` under strict explains, when it ends, the requests refused for want of Security Rules, unless the output is
 * quiet. */
static inline bool cli_unruled_report(bool exec, bool strict, bool quiet, uint64_t firestore, uint64_t storage, uint64_t database)
  _ensures(return == (exec && strict && !quiet && (firestore > 0 || storage > 0 || database > 0)))
{
  return exec && strict && !quiet && (firestore > 0U || storage > 0U || database > 0U);
}

#define CLI_CLOCK_UNSET 0U
#define CLI_CLOCK_AT_START 1U
#define CLI_CLOCK_FREEZE_NOW 2U
#define CLI_CLOCK_FREEZE_AT_START 3U

/* A frozen clock without a configured start samples real time exactly once. */
static inline uint32_t cli_initial_clock(bool start, bool frozen)
  _ensures(return == (frozen ? (start ? 3 : 2) : (start ? 1 : 0)))
  _ensures((return >= 2) == frozen)
  _ensures((return == 0) == (!start && !frozen))
{
  if (frozen) return start ? CLI_CLOCK_FREEZE_AT_START : CLI_CLOCK_FREEZE_NOW;
  return start ? CLI_CLOCK_AT_START : CLI_CLOCK_UNSET;
}

#define CLI_STORAGE_SKIP 0U
#define CLI_STORAGE_CANONICAL 1U
#define CLI_STORAGE_FIREBASE 2U
#define CLI_STORAGE_RESOLVE_ONLY 3U
#define CLI_STORAGE_COMPILE_TARGETS 4U

/* The project mapping still needs validation when --only disables Storage. */
static inline uint32_t cli_storage_plan(size_t count, bool first_named, bool disabled)
  _ensures(return == (count > 0 && first_named ? (disabled ? 3 : 4) : disabled ? 0 : count == 0 ? 1 : 2))
  _ensures((return >= 3) == (count > 0 && first_named))
  _ensures((return == 0 || return == 3) == disabled)
{
  if (count != 0U && first_named) return disabled ? CLI_STORAGE_RESOLVE_ONLY : CLI_STORAGE_COMPILE_TARGETS;
  if (disabled) return CLI_STORAGE_SKIP;
  return count ? CLI_STORAGE_FIREBASE : CLI_STORAGE_CANONICAL;
}

/* Installation requires the entire binding set to fit. On failure cleanup may still release the owned prefix. */
static inline bool cli_rule_span(bool owned, size_t count, size_t capacity, _out size_t *end)
  _ensures(return == (!owned || count <= capacity))
  _ensures(*end == (!owned ? 0 : count < capacity ? count : capacity))
  _ensures(*end <= count && *end <= capacity)
  _ensures(return && owned ==> *end == count)
  _ensures(*end > 0 ==> owned)
{
  *end = !owned ? 0U : count < capacity ? count : capacity;
  return !owned || count <= capacity;
}

#define CLI_RULE_READ_FAILURE 0U
#define CLI_RULE_LOAD_FAILURE 1U
#define CLI_RULE_DETAIL 2U

/* Strip trailing CR/LF from a parser diagnostic so control-character escaping does not print literal \x0a. */
static inline size_t cli_trim_trailing_newlines(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return <= len)
  _ensures(return > 0 ==> (text[return - 1] != 10 && text[return - 1] != 13))
  _ensures(_forall(size_t i, (return <= i && i < len) ==> (text[i] == 10 || text[i] == 13)))
{
  size_t n = len;
  while (n > 0U && (text[n - 1U] == 10U || text[n - 1U] == 13U))
    _invariant(n <= len)
    _invariant(_forall(size_t i, (n <= i && i < len) ==> (text[i] == 10 || text[i] == 13)))
    _decreases(n)
  {
    n--;
  }
  return n;
}

/* A detailed parser diagnostic wins over the generic read or load message. Bound the printf precision before narrowing. */
static inline uint32_t cli_rule_diagnostic(bool detail, bool loaded, size_t len, size_t limit, _out size_t *precision)
  _requires(limit >= 64)
  _ensures(return == (detail ? 2 : loaded ? 1 : 0))
  _ensures(*precision == (detail ? (len > limit ? limit : len) : 64))
  _ensures(*precision <= limit)
{
  *precision = 64U;
  if (!detail) return loaded ? CLI_RULE_LOAD_FAILURE : CLI_RULE_READ_FAILURE;
  *precision = len > limit ? limit : len;
  return CLI_RULE_DETAIL;
}

#define CLI_DB_DEFAULT 0U
#define CLI_DB_NO_RULES 1U
#define CLI_DB_COMPILE 2U

/* Named databases never inherit the rules of (default). */
static inline uint32_t cli_database_rules(bool is_default, bool named_rules)
  _ensures(return == (is_default ? 0 : named_rules ? 2 : 1))
  _ensures((return == 2) == (!is_default && named_rules))
{
  if (is_default) return CLI_DB_DEFAULT;
  return named_rules ? CLI_DB_COMPILE : CLI_DB_NO_RULES;
}

#define CLI_EXPORT_PARENT_FAILURE 0U
#define CLI_EXPORT_PARENT_LOOP 1U
#define CLI_EXPORT_MISSING 2U
#define CLI_EXPORT_OPEN 3U
#define CLI_EXPORT_INSPECT 4U

/* A missing parent during the trusted walk is a different failure from a missing suffix beneath a valid anchor. */
static inline uint32_t cli_export_plan(bool anchor, bool not_found, bool missing, bool shared)
  _ensures(return == (!anchor ? (not_found ? 1 : 0) : missing ? 2 : shared ? 4 : 3))
  _ensures((return >= 3) == (anchor && !missing))
  _ensures((return == 4) == (anchor && !missing && shared))
{
  if (!anchor) return not_found ? CLI_EXPORT_PARENT_LOOP : CLI_EXPORT_PARENT_FAILURE;
  if (missing) return CLI_EXPORT_MISSING;
  return shared ? CLI_EXPORT_INSPECT : CLI_EXPORT_OPEN;
}

#define CLI_CONFIG_NONE 0U
#define CLI_CONFIG_EXPLICIT 1U
#define CLI_CONFIG_SEARCH 2U

/* An explicit canonical file may be combined with --firebase-json. The latter only suppresses the search. */
static inline uint32_t cli_config_plan(bool explicit_config, bool firebase_flag, bool no_discovery)
  _ensures(return == (explicit_config ? 1 : (firebase_flag || no_discovery) ? 0 : 2))
  _ensures((return == 2) == (!explicit_config && !firebase_flag && !no_discovery))
{
  if (explicit_config) return CLI_CONFIG_EXPLICIT;
  return firebase_flag || no_discovery ? CLI_CONFIG_NONE : CLI_CONFIG_SEARCH;
}

#define CLI_FIREBASE_NONE 0U
#define CLI_FIREBASE_REFERENCE 1U
#define CLI_FIREBASE_FLAG 2U
#define CLI_FIREBASE_DISCOVERED 3U

static inline uint32_t cli_firebase_plan(bool discovered, bool flag, bool canonical, bool reference)
  _ensures(return == (discovered ? 3 : flag ? 2 : canonical && reference ? 1 : 0))
  _ensures((return == 1) == (!discovered && !flag && canonical && reference))
{
  if (discovered) return CLI_FIREBASE_DISCOVERED;
  if (flag) return CLI_FIREBASE_FLAG;
  return canonical && reference ? CLI_FIREBASE_REFERENCE : CLI_FIREBASE_NONE;
}

static inline bool cli_skipped_firebase(bool explicit_config, bool loaded, bool regular)
  _ensures(return == (explicit_config && !loaded && regular))
{
  return explicit_config && !loaded && regular;
}

#endif
