#ifndef FEMU_HOSTING_DATE_H
#define FEMU_HOSTING_DATE_H
#include <locale.h>
#include <stdbool.h>
#include <stdint.h>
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

#ifdef _WIN32
#include <stdio.h>

static bool hosting_parse_date(const char *since, time_t *date) {
  static const char *const wdays_short[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static const char *const wdays_long[7] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
  static const char *const months[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  const char *space = " \t\r\n\v\f";
  since += strspn(since, space);
  size_t len = strlen(since);
  while (len > 0U && strchr(space, since[len - 1U]) != NULL) len--;
  int wday = -1, day = -1, mon = -1, year = -1, hour = -1, min = -1, sec = -1;
  int fmt = -1;
  /* Format 0: IMF-fixdate "Sun, 06 Nov 1994 08:49:37 GMT" (29 chars) */
  if (len == 29U && since[3] == ',' && since[4] == ' ' && since[7] == ' ' && since[11] == ' ' &&
      since[16] == ' ' && since[19] == ':' && since[22] == ':' && memcmp(since + 25, " GMT", 4) == 0) {
    for (int i = 0; i < 7; i++) if (memcmp(since, wdays_short[i], 3) == 0) { wday = i; break; }
    for (int i = 0; i < 12; i++) if (memcmp(since + 8, months[i], 3) == 0) { mon = i; break; }
    if (wday >= 0 && mon >= 0 &&
        since[5] >= '0' && since[5] <= '9' && since[6] >= '0' && since[6] <= '9' &&
        since[12] >= '0' && since[12] <= '9' && since[13] >= '0' && since[13] <= '9' &&
        since[14] >= '0' && since[14] <= '9' && since[15] >= '0' && since[15] <= '9' &&
        since[17] >= '0' && since[17] <= '9' && since[18] >= '0' && since[18] <= '9' &&
        since[20] >= '0' && since[20] <= '9' && since[21] >= '0' && since[21] <= '9' &&
        since[23] >= '0' && since[23] <= '9' && since[24] >= '0' && since[24] <= '9') {
      day = (since[5] - '0') * 10 + (since[6] - '0');
      year = (since[12] - '0') * 1000 + (since[13] - '0') * 100 + (since[14] - '0') * 10 + (since[15] - '0');
      hour = (since[17] - '0') * 10 + (since[18] - '0');
      min = (since[20] - '0') * 10 + (since[21] - '0');
      sec = (since[23] - '0') * 10 + (since[24] - '0');
      fmt = 0;
    }
  }
  /* Format 1: RFC 850 "Sunday, 06-Nov-94 08:49:37 GMT" */
  if (fmt < 0) {
    const char *comma = memchr(since, ',', len);
    if (comma != NULL) {
      size_t wlen = (size_t)(comma - since);
      for (int i = 0; i < 7; i++) {
        if (strlen(wdays_long[i]) == wlen && memcmp(since, wdays_long[i], wlen) == 0) { wday = i; break; }
      }
      const char *p = comma + 1;
      size_t rem = len - wlen - 1U;
      if (wday >= 0 && rem == 23U && p[0] == ' ' && p[3] == '-' && p[7] == '-' && p[10] == ' ' &&
          p[13] == ':' && p[16] == ':' && memcmp(p + 19, " GMT", 4) == 0) {
        for (int i = 0; i < 12; i++) if (memcmp(p + 4, months[i], 3) == 0) { mon = i; break; }
        if (mon >= 0 &&
            p[1] >= '0' && p[1] <= '9' && p[2] >= '0' && p[2] <= '9' &&
            p[8] >= '0' && p[8] <= '9' && p[9] >= '0' && p[9] <= '9' &&
            p[11] >= '0' && p[11] <= '9' && p[12] >= '0' && p[12] <= '9' &&
            p[14] >= '0' && p[14] <= '9' && p[15] >= '0' && p[15] <= '9' &&
            p[17] >= '0' && p[17] <= '9' && p[18] >= '0' && p[18] <= '9') {
          day = (p[1] - '0') * 10 + (p[2] - '0');
          int yy = (p[8] - '0') * 10 + (p[9] - '0');
          int tm_y = hosting_http_year(1U, yy < 69 ? yy + 100 : yy);
          year = tm_y + 1900;
          hour = (p[11] - '0') * 10 + (p[12] - '0');
          min = (p[14] - '0') * 10 + (p[15] - '0');
          sec = (p[17] - '0') * 10 + (p[18] - '0');
          fmt = 1;
        }
      }
    }
  }
  /* Format 2/3: ANSI C asctime "Sun Nov  6 08:49:37 1994" or "Sun Nov 06 08:49:37 1994" (24 chars) */
  if (fmt < 0 && len == 24U && since[3] == ' ' && since[7] == ' ' && since[10] == ' ' &&
      since[13] == ':' && since[16] == ':' && since[19] == ' ') {
    wday = -1;
    mon = -1;
    for (int i = 0; i < 7; i++) if (memcmp(since, wdays_short[i], 3) == 0) { wday = i; break; }
    for (int i = 0; i < 12; i++) if (memcmp(since + 4, months[i], 3) == 0) { mon = i; break; }
    if (wday >= 0 && mon >= 0 &&
        (since[8] == ' ' || (since[8] >= '0' && since[8] <= '9')) &&
        since[9] >= '0' && since[9] <= '9' &&
        since[11] >= '0' && since[11] <= '9' && since[12] >= '0' && since[12] <= '9' &&
        since[14] >= '0' && since[14] <= '9' && since[15] >= '0' && since[15] <= '9' &&
        since[17] >= '0' && since[17] <= '9' && since[18] >= '0' && since[18] <= '9' &&
        since[20] >= '0' && since[20] <= '9' && since[21] >= '0' && since[21] <= '9' &&
        since[22] >= '0' && since[22] <= '9' && since[23] >= '0' && since[23] <= '9') {
      day = (since[8] == ' ' ? 0 : (since[8] - '0') * 10) + (since[9] - '0');
      hour = (since[11] - '0') * 10 + (since[12] - '0');
      min = (since[14] - '0') * 10 + (since[15] - '0');
      sec = (since[17] - '0') * 10 + (since[18] - '0');
      year = (since[20] - '0') * 1000 + (since[21] - '0') * 100 + (since[22] - '0') * 10 + (since[23] - '0');
      fmt = 2;
    }
  }
  if (fmt < 0 || !hosting_year_ok(year - 1900) || day < 1 || day > 31 ||
      hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
    return false;
  }
  static const int mdays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  bool leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
  int maxd = mdays[mon] + (mon == 1 && leap ? 1 : 0);
  if (day > maxd) return false;
  int64_t y = (int64_t)year - (mon < 2 ? 1 : 0);
  int64_t era = (y >= 0 ? y : y - 399) / 400;
  int64_t yoe = y - era * 400;
  int64_t m = (int64_t)mon + 1;
  int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + (int64_t)day - 1;
  int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  int64_t days = era * 146097 + doe - 719468;
  int calc_wday = (int)((days + 4) % 7);
  if (calc_wday < 0) calc_wday += 7;
  if (calc_wday != wday) return false;
  *date = (time_t)(days * 86400LL + (int64_t)hour * 3600LL + (int64_t)min * 60LL + (int64_t)sec);
  return true;
}

static bool hosting_format_date(time_t value, char out[64]) {
  static const char *const wdays[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static const char *const months[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  int64_t secs = (int64_t)value;
  int64_t days = secs >= 0 ? secs / 86400LL : (secs - 86399LL) / 86400LL;
  int64_t rem = secs - days * 86400LL;
  int hour = (int)(rem / 3600LL);
  int min = (int)((rem % 3600LL) / 60LL);
  int sec = (int)(rem % 60LL);
  int wday = (int)((days + 4) % 7);
  if (wday < 0) wday += 7;
  int64_t z = days + 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  int64_t doe = z - era * 146097;
  int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = yoe + era * 400;
  int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  int64_t mp = (5 * doy + 2) / 153;
  int day = (int)(doy - (153 * mp + 2) / 5 + 1);
  int mon = (int)(mp + (mp < 10 ? 3 : -9)) - 1;
  y += (mon <= 1);
  if (!hosting_year_ok((int)(y - 1900))) return false;
  int n = snprintf(out, 64, "%s, %02d %s %04d %02d:%02d:%02d GMT",
                   wdays[wday], day, months[mon], (int)y, hour, min, sec);
  return n > 0 && n < 64;
}

#else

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

#endif /* _WIN32 */
#endif /* !C2PULSE */
#undef HOSTING_IMF
#endif
