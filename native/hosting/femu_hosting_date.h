#ifndef FEMU_HOSTING_DATE_H
#define FEMU_HOSTING_DATE_H
#include <locale.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>
#ifdef __APPLE__
#include <xlocale.h>
#endif

#define HOSTING_IMF "%a, %d %b %Y %H:%M:%S GMT"

/* Keep LC_TIME local to this thread, including on systems without strptime_l. */
static bool hosting_parse_date(const char *since, struct tm *date) {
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
    if (i == 1 && parsed.tm_year == 69) parsed.tm_year = 169;
    if (parsed.tm_year < 70 || parsed.tm_year > 8099) continue;
    char canonical[64];
    time_t instant = timegm(&parsed);
    if (!gmtime_r(&instant, date)) continue;
    size_t n = strftime(canonical, sizeof canonical, formats[i], date);
    if (n && n == (size_t)(end - since) && !memcmp(since, canonical, n)) {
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
  if (!gmtime_r(&value, &tm)) return false;
  locale_t english = newlocale(LC_TIME_MASK, "C", (locale_t)0);
  if (!english) return false;
  size_t n = strftime_l(out, 64, HOSTING_IMF, &tm, english);
  freelocale(english);
  return n != 0;
}
#undef HOSTING_IMF
#endif
