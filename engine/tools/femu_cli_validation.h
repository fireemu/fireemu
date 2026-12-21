#ifndef FEMU_CLI_VALIDATION_H
#define FEMU_CLI_VALIDATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define CLI_IGNORED_SKIP 0U
#define CLI_IGNORED_CHOICES 1U
#define CLI_IGNORED_TYPED 2U

/* Limits and bind have their own readers. A nullable null does not need a type or choices check. */
static inline uint32_t cli_ignored_check(bool present, bool null_value, bool nullable, bool limits, bool bind, bool choices)
  _ensures(return == (!present || (null_value && nullable) || limits || bind ? 0 : choices ? 1 : 2))
  _ensures((return != 0) == (present && (!null_value || !nullable) && !limits && !bind))
{
  if (!present || (null_value && nullable) || limits || bind) return CLI_IGNORED_SKIP;
  return choices ? CLI_IGNORED_CHOICES : CLI_IGNORED_TYPED;
}

#define CLI_VALUE_OK 0U
#define CLI_VALUE_TYPE 1U
#define CLI_VALUE_NEGATIVE 2U
#define CLI_VALUE_ARRAY 3U
#define CLI_VALUE_OBJECT 4U
#define CLI_VALUE_ABSENT 5U

/* A large positive JSON integer may use the unsigned representation. A wrong type wins over a negative value. */
static inline uint32_t cli_ignored_type(uint32_t expected, uint32_t actual, bool negative)
  _ensures(return == (expected != actual && !(expected == 2 && actual == 7) ? 1 :
                      actual == 2 && negative ? 2 : actual == 5 ? 3 : actual == 6 ? 4 : 0))
  _ensures((return == 2) == (negative && actual == 2 && expected == 2))
{
  if (actual != expected && !(expected == 2U && actual == 7U)) return CLI_VALUE_TYPE;
  if (actual == 2U && negative) return CLI_VALUE_NEGATIVE;
  if (actual == 5U) return CLI_VALUE_ARRAY;
  if (actual == 6U) return CLI_VALUE_OBJECT;
  return CLI_VALUE_OK;
}

static inline uint32_t cli_visibility_delay(bool present, uint32_t kind, bool negative)
  _ensures(return == (!present ? 5 : (kind != 2 && kind != 7) ? 1 : (kind == 2 && negative) ? 2 : 0))
  _ensures((return == 0) == (present && (kind == 7 || (kind == 2 && !negative))))
{
  if (!present) return CLI_VALUE_ABSENT;
  return cli_ignored_type(2U, kind, negative);
}

#define CLI_CHOICE_VALID 0U
#define CLI_CHOICE_OOM 1U
#define CLI_CHOICE_UNKNOWN 2U
#define CLI_CHOICE_TYPE 3U

static inline uint32_t cli_choice_problem(bool allocation_failed, bool matches, bool string_value)
  _ensures(return == (allocation_failed ? 1 : matches ? 0 : string_value ? 2 : 3))
{
  if (allocation_failed) return CLI_CHOICE_OOM;
  if (matches) return CLI_CHOICE_VALID;
  return string_value ? CLI_CHOICE_UNKNOWN : CLI_CHOICE_TYPE;
}

/* Cross-field errors use the reference order and only explicitly supplied settings participate. */
#define CLI_CROSS_OK 0U
#define CLI_CROSS_PIPELINE 1U
#define CLI_CROSS_SEARCH 2U
#define CLI_CROSS_LAG 3U
#define CLI_CROSS_SCORE 4U

static inline uint32_t cross_field_error(bool pipeline_proxy, bool upstream, bool virtual_lag, bool has_lag,
                                         bool strict_validation, bool exact_score)
  _ensures(return == (pipeline_proxy ? 1 : upstream ? 2 : virtual_lag && !has_lag ? 3 : strict_validation && exact_score ? 4 : 0))
  _ensures((return == 0) == (!pipeline_proxy && !upstream && (!virtual_lag || has_lag) && (!strict_validation || !exact_score)))
  _ensures(return <= 4)
{
  if (pipeline_proxy) return CLI_CROSS_PIPELINE;
  if (upstream) return CLI_CROSS_SEARCH;
  if (virtual_lag && !has_lag) return CLI_CROSS_LAG;
  if (strict_validation && exact_score) return CLI_CROSS_SCORE;
  return CLI_CROSS_OK;
}

#define CLI_LINT_ABSENT 0U
#define CLI_LINT_ALLOWED 1U
#define CLI_LINT_DENIED 2U

/* The same presence decision populates both the denied list and the complete list of ineffective settings. */
static inline uint32_t cli_lint_entry(bool present, bool allowed)
  _ensures(return == (!present ? 0 : allowed ? 1 : 2))
  _ensures((return == 2) == (present && !allowed))
{
  if (!present) return CLI_LINT_ABSENT;
  return allowed ? CLI_LINT_ALLOWED : CLI_LINT_DENIED;
}

/* A file name with no slash uses ".". In "/name" the parent still includes the leading slash. */
static inline bool cli_inspection_parent(size_t basename, size_t capacity, _out size_t *prefix)
  _ensures(*prefix == (basename <= 1 ? basename : basename - 1))
  _ensures(*prefix <= basename)
  _ensures(return == (*prefix < capacity))
{
  size_t parent = basename > 1U ? basename - 1U : basename;
  *prefix = parent;
  return parent < capacity;
}

#define CLI_DOCUMENT_SKIP 0U
#define CLI_DOCUMENT_VALIDATE 1U
#define CLI_DOCUMENT_DEPLOYMENT 2U

/* Unversioned JSON is a deployment document. TOML and unparsed input still go through the canonical reader. */
static inline uint32_t cli_inspection_document(bool present, bool json, bool parsed, bool versioned)
  _ensures(return == (!present ? 0 : json && parsed && !versioned ? 2 : 1))
  _ensures((return == 2) == (present && json && parsed && !versioned))
{
  if (!present) return CLI_DOCUMENT_SKIP;
  if (json && parsed && !versioned) return CLI_DOCUMENT_DEPLOYMENT;
  return CLI_DOCUMENT_VALIDATE;
}

#endif
