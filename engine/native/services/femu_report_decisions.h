#ifndef FEMU_REPORT_DECISIONS_H
#define FEMU_REPORT_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

enum { REPORT_NULL_MEMBER = 1, REPORT_MISSING_MEMBER, REPORT_EVAL_LIMIT, REPORT_EVAL_ERROR };

/* A failed member access carries more information than the generic evaluation error. */
static inline uint32_t femu_report_error(uint32_t kind, size_t member_len, bool null_member)
  _ensures(return == (member_len > 0 ? (null_member ? 1 : 2) : (kind == 18 ? 3 : 4)))
{
  if (member_len) return null_member ? 1U : 2U;
  return kind == 18U ? 3U : 4U;
}

enum { REPORT_ALLOWED, REPORT_DENIED, REPORT_UNMATCHED };
static inline uint32_t femu_report_reason_fields(bool allowed, bool firestore, bool evaluated, _out bool *show_path)
  _ensures(return == (allowed ? 0 : evaluated ? 1 : 2))
  _ensures(*show_path == (!allowed && firestore))
{
  *show_path = !allowed && firestore;
  if (allowed) return 0U;
  return evaluated ? 1U : 2U;
}

/* Storage retains its whole path. Firestore reports the database separately from the document path. */
static inline size_t femu_report_path_start(bool firestore, size_t count, _out bool *database)
  _ensures(return == (firestore ? 3 : 0))
  _ensures(*database == (firestore && count > 1))
  _ensures(*database ==> 1 < count)
{
  *database = firestore && count > 1U;
  return firestore ? 3U : 0U;
}

/* Round the subsecond part of the wall clock down to the start of its millisecond. */
static inline uint32_t femu_report_timestamp(uint32_t nanos)
  _ensures(return % 1000000 == 0)
  _ensures(return <= nanos && nanos - return < 1000000)
{
  return nanos / 1000000U * 1000000U;
}

/* Only observations of the selected request contribute to the first evaluated line. */
static inline bool femu_report_expression(uint64_t last, uint64_t serial, uint32_t first, uint32_t line, _out uint32_t *next)
  _ensures(return == (last == serial))
  _ensures(*next == (last == serial && first == 0 ? line : first))
{
  *next = first == 0U && last == serial ? line : first;
  return last == serial;
}

/* A serialized object contributes the bytes strictly between its two braces. */
static inline bool femu_report_claim_bytes(bool encoded, size_t len, _out size_t *bytes)
  _ensures(return == (encoded && len >= 2))
  _ensures(*bytes == (return ? len - 2 : 0))
  _ensures(return ==> *bytes + 2 == len)
{
  *bytes = 0U;
  if (!encoded || len < 2U) return false;
  *bytes = len - 2U;
  return true;
}

enum { REPORT_NONE, REPORT_CLEAR, REPORT_REPLAY, REPORT_LIST, REPORT_INSPECT };
static inline uint32_t femu_report_operation(bool clear, bool play, bool list, bool inspect)
  _ensures(return == (clear ? 1 : play ? 2 : list ? 3 : inspect ? 4 : 0))
{
  if (clear) return 1U;
  if (play) return 2U;
  if (list) return 3U;
  return inspect ? 4U : 0U;
}

/* A failed arena transfer always falls back to the JSON error response, even on the HTML route. */
static inline uint16_t femu_report_finish(uint16_t code, bool html, bool copied, _out bool *as_html)
  _ensures(return == (copied ? code : 500))
  _ensures(*as_html == (copied && html))
{
  *as_html = html && copied;
  return copied ? code : 500U;
}

/* Validate the trimmed database identifier after the caller has substituted the default. */
static inline bool femu_report_database(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len <= 63 && _forall(size_t j, j < len ==> s[j] != 47)))
{
  if (len > 63U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= 63 && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != 47))
    _decreases(len - i)
  {
    if (s[i] == 47U) return false;
    i++;
  }
  return true;
}

#endif
