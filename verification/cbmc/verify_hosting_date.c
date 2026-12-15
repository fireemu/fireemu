/* Abstract libc's calendar and locale operations. Model one token, optional allocation failure and thread-local restoration. */
#include <assert.h>
#include <locale.h>
#include <time.h>
#include <string.h>
#include <stdbool.h>
#ifdef __APPLE__
#include <xlocale.h>
#endif

extern bool nondet_bool(void);
extern int nondet_int(void);
static char previous, english;
static void *active = &previous;
static bool allocated;
static bool retry;
static int attempts, boundary_year;

static void *acquire(void) {
  allocated = retry || nondet_bool();
  return allocated ? &english : NULL;
}
static void *select_locale(void *p) {
  void *old = active;
  active = p;
  return old;
}
static void release(void *p) {
  assert(allocated && p == &english && active == &previous);
  allocated = false;
}
static char *parse_token(const char *p, struct tm *date) {
  assert(active == &english);
  if (retry) {
    date->tm_year = attempts++ == 0 ? (nondet_bool() ? -1901 : 8100) : boundary_year;
    return (char *)p + 1;
  }
  date->tm_year = nondet_int();
  return nondet_bool() ? (char *)p + 1 : NULL;
}
static size_t render(char *s, size_t size) {
  assert(allocated && size >= 2);
  if (!retry && nondet_bool()) return 0;
  s[0] = 'X';
  s[1] = 0;
  return 1;
}
/* Neither token contains whitespace. The renderer always emits one byte on success. */
#define strspn(p, chars) 0
#define memcmp(a, b, n) ((a)[0] - (b)[0])
#define locale_t void *
#define newlocale(mask, name, base) acquire()
#define uselocale(p) select_locale(p)
#define freelocale(p) release(p)
#define strptime(p, format, date) parse_token(p, date)
#define strftime(out, n, format, date) render(out, n)
#define strftime_l(out, n, format, date, loc) render(out, n)
#define timegm(p) (assert((p)->tm_year >= 0 && (p)->tm_year <= 8099), 0)
#define gmtime_r(t, p) ((retry || nondet_bool()) ? ((p)->tm_year = nondet_int(), (p)) : NULL)
#include "femu_hosting_date.h"

void proof_hosting_date(void) {
  time_t date = 0;
  char input[] = {nondet_bool() ? 'X' : 'Y', 0};
  char out[64];
  if (hosting_parse_date(input, &date)) assert(input[0] == 'X');
  assert(active == &previous && !allocated);
  /* An out-of-range first token must not prevent a valid fallback. */
  retry = true;
  boundary_year = nondet_bool() ? -1900 : 8099;
  input[0] = 'X';
  bool valid = hosting_parse_date(input, &date);
  assert(valid && attempts == 2);
  assert(date == (boundary_year < 0 ? -63113904000LL : 0));
  assert(active == &previous && !allocated);
  retry = false;
  if (hosting_format_date(0, out)) assert(out[0] == 'X' && !out[1]);
  assert(active == &previous && !allocated);
}
