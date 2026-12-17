#ifndef FEMU_HOSTING_DATE_H
#define FEMU_HOSTING_DATE_H
#include <locale.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>
#ifdef __APPLE__
#include <xlocale.h>
#endif

#include "pal.h"

#define HOSTING_IMF "%a, %d %b %Y %H:%M:%S GMT"

/* The `tm_year` of a date read with format `format`: httpdate maps the two-digit year 69 of the RFC 850 form (format
 * 1) to 2069, unlike POSIX %y. */
static inline int hosting_http_year(size_t format, int year)
  _ensures(return == ((format == 1 && year == 69) ? 169 : year))
{
  return (format == 1U && year == 69) ? 169 : year;
}

/* IMF-fixdate writes four digits: years 0 to 9999, that is `tm_year` -1900 to 8099. */
static inline bool hosting_year_ok(int year)
  _ensures(return == (year >= -1900 && year <= 8099))
{
  return year >= -1900 && year <= 8099;
}

#ifndef C2PULSE

/* Keep LC_TIME local to this thread, including on systems without strptime_l. */
static bool hosting_parse_date(const char *since, time_t *date) {
  static const char *const formats[] = {HOSTING_IMF, "%A, %d-%b-%y %H:%M:%S GMT", "%a %b %e %H:%M:%S %Y", "%a %b %d %H:%M:%S %Y"};
  const char *space = " \t\r\n\v\f";
  since += strspn(since, space);
  locale_t english = newlocale(LC_TIME_MASK, "C", (locale_t)0);
  if (!english) return false;
  locale_t old = uselocale(english);
  bool valid = false;
  for (size_t i = 0; old && i < sizeof formats / sizeof formats[0]; ++i) {
    struct tm parsed = {0};
    char *end = strptime(since, formats[i], &parsed);
    if (!end || end[strspn(end, space)]) continue;
    /* httpdate maps 69 to 2069, unlike POSIX %y. */
    parsed.tm_year = hosting_http_year(i, parsed.tm_year);
    /* IMF-fixdate uses four digits. Pre-epoch dates, including time_t -1, can be emitted as Last-Modified. */
    if (!hosting_year_ok(parsed.tm_year)) continue;
    char canonical[64];
    /* Darwin timegm rejects years before 1900. Shift by five complete Gregorian cycles, then undo the shift in seconds. */
    bool shift = parsed.tm_year < 0;
    if (shift) parsed.tm_year += 2000;
    time_t instant = timegm(&parsed);
    if (shift) instant -= 5LL * 146097 * 86400;
    struct tm utc;
    if (!gmtime_r(&instant, &utc)) continue;
    size_t n = strftime(canonical, sizeof canonical, formats[i], &utc);
    if (n && n == (size_t)(end - since) && !memcmp(since, canonical, n)) {
      *date = instant;
      valid = true;
      break;
    }
  }
  if (old) uselocale(old);
  freelocale(english);
  return valid;
}

static bool hosting_format_date(time_t value, char out[64]) {
  struct tm tm;
  if (!gmtime_r(&value, &tm) || !hosting_year_ok(tm.tm_year)) return false;
  locale_t english = newlocale(LC_TIME_MASK, "C", (locale_t)0);
  if (!english) return false;
  size_t n = strftime_l(out, 64, HOSTING_IMF, &tm, english);
  freelocale(english);
  return n != 0;
}
#endif /* !C2PULSE */
#undef HOSTING_IMF
#endif
