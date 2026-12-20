#ifndef FEMU_EVENTARC_SCOPE_H
#define FEMU_EVENTARC_SCOPE_H

#include "femu_eventarc_segments.h"

/* Match projects/{project}/locations/{location}/. A dash accepts all locations. Keep the previous 255-byte limit for the prefix ending at locations/. */
static inline bool in_scope(_array const uint8_t *s, size_t n, _array const uint8_t *project, size_t pn,
                            _array const uint8_t *location, size_t ln, _array const uint8_t *projects, _array const uint8_t *locations)
  _requires(n <= s._length && pn <= project._length && ln <= location._length)
  _requires(9 <= projects._length && 11 <= locations._length)
  _ensures(return == (pn <= 235 && 20 + pn <= n &&
                      _forall(size_t j, j < 9 ==> s[j] == projects[j]) &&
                      _forall(size_t j, j < pn ==> s[9 + j] == project[j]) &&
                      _forall(size_t j, j < 11 ==> s[9 + pn + j] == locations[j]) &&
                      ((ln == 1 && location[0] == 45) ||
                       (ln < n - (20 + pn) && s[20 + pn + ln] == 47 &&
                        _forall(size_t j, j < ln ==> s[20 + pn + j] == location[j])))))
{
  if (pn > 235U || n < 20U + pn) return false;
  if (!femu_ea_match_at(s, n, 0U, projects, 9U)) return false;
  if (!femu_ea_match_at(s, n, 9U, project, pn)) return false;
  if (!femu_ea_match_at(s, n, 9U + pn, locations, 11U)) return false;
  if (ln == 1U && location[0] == '-') return true;
  size_t start = 20U + pn;
  if (ln >= n - start || s[start + ln] != '/') return false;
  return femu_ea_match_at(s, n, start, location, ln);
}

#endif
