/* The differential test of femu_parse_f64 / femu_parse_f32 against Rust's `str::parse` (tools/dec2flt-oracle).
 *
 *   dec2flt_diff gen <seed> <count>   writes <count> texts, one per line, from the random families below
 *   dec2flt_diff check --expected N    reads the oracle's lines `<f64 hex|-> <f32 hex|-> <text>` and compares
 *
 * scripts/dec2flt-diff.sh joins them: gen (and test/dec2flt_cases.py) | oracle | check. The check is built with
 * ASan and UBSan. */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_dec2flt.h"

static uint64_t g_state;

static uint64_t rnd(void) {
  /* splitmix64 */
  uint64_t z = (g_state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

static size_t below(size_t n) { return n == 0 ? 0 : (size_t)(rnd() % n); }

static size_t digits(uint8_t *o, size_t n, size_t count) {
  /* Mostly any digit, with runs of zeros and nines that make ties and carries. */
  size_t style = below(4);
  for (size_t i = 0; i < count; i++) {
    uint8_t d;
    if (style == 0) d = (uint8_t)('0' + below(10));
    else if (style == 1) d = below(3) == 0 ? (uint8_t)('0' + below(10)) : '0';
    else if (style == 2) d = below(3) == 0 ? (uint8_t)('0' + below(10)) : '9';
    else d = below(20) == 0 ? (uint8_t)('0' + below(10)) : (below(2) ? '0' : '5');
    o[n++] = d;
  }
  return n;
}

/* Random digit strings of 1 to 800 digits with random exponents. */
static size_t gen_random(uint8_t *o) {
  size_t n = 0;
  size_t s = below(4);
  if (s == 1) o[n++] = '-';
  if (s == 2) o[n++] = '+';
  size_t total = 1 + (below(4) == 0 ? below(800) : below(40));
  size_t whole = below(total + 1);
  n = digits(o, n, whole);
  if (whole < total || below(4) == 0) {
    o[n++] = '.';
    n = digits(o, n, total - whole);
  }
  if (below(3) != 0) {
    o[n++] = below(2) ? 'e' : 'E';
    size_t es = below(3);
    if (es == 1) o[n++] = '-';
    if (es == 2) o[n++] = '+';
    size_t width = below(8) == 0 ? 1 + below(30) : 1 + below(3);
    if (below(4) == 0) {
      /* Exponents that put the value near the subnormal and overflow boundaries. */
      long target = (long)(below(2) ? 308 : -324) - (long)whole + (long)below(40) - 20;
      if (es == 1) target = -target;
      if (es == 0 && target < 0) target = -target;
      if (target < 0) target = -target;
      n += (size_t)snprintf((char *)o + n, 24, "%ld", target);
    } else {
      for (size_t i = 0; i < width; i++) o[n++] = (uint8_t)('0' + below(10));
    }
  }
  return n;
}

/* The distribution of the RTDB lane's harness (gen_number), which hit the macOS strtod abort about once per 1M. */
static size_t gen_rtdb(uint8_t *o) {
  size_t n = 0;
  if (below(2)) o[n++] = '-';
  size_t int_len = below(10) == 0 ? 0 : 1 + below(below(8) == 0 ? 420 : 25);
  if (int_len == 0) o[n++] = '0';
  else {
    o[n++] = (uint8_t)('1' + below(9));
    for (size_t i = 1; i < int_len; i++) o[n++] = (uint8_t)(below(3) == 0 ? '0' : '0' + below(10));
  }
  if (below(2)) {
    o[n++] = '.';
    size_t f = 1 + below(below(8) == 0 ? 420 : 25);
    for (size_t i = 0; i < f; i++) o[n++] = (uint8_t)(below(3) == 0 ? '0' : '0' + below(10));
  }
  if (below(2)) {
    o[n++] = below(2) ? 'e' : 'E';
    size_t s = below(3);
    if (s == 1) o[n++] = '-';
    if (s == 2) o[n++] = '+';
    size_t e = 1 + below(below(6) == 0 ? 30 : 4);
    for (size_t i = 0; i < e; i++) o[n++] = (uint8_t)('0' + below(10));
  }
  return n;
}

/* Near representable values: a random double's shortest round trip, then a perturbed tail. */
static size_t gen_near(uint8_t *o) {
  uint64_t bits = rnd();
  if (below(2)) bits &= 0x7FFFFFFFFFFFFFFFULL;
  if (below(8) == 0) bits &= 0x800FFFFFFFFFFFFFULL; /* subnormal */
  if (((bits >> 52) & 0x7FF) == 0x7FF) bits ^= 0x0010000000000000ULL;
  double d;
  memcpy(&d, &bits, sizeof d);
  int prec = 15 + (int)below(4);
  int n = snprintf((char *)o, 64, "%.*e", prec, d);
  char *e = strchr((char *)o, 'e');
  size_t mant_end = (size_t)(e - (char *)o);
  char exp[16];
  snprintf(exp, sizeof exp, "%s", e);
  size_t m = mant_end;
  switch (below(5)) {
    case 0: /* the last digit +-1 */
      if (o[m - 1] >= '1' && o[m - 1] <= '8') o[m - 1] = (uint8_t)(o[m - 1] + (below(2) ? 1 : -1));
      break;
    case 1: { /* a long tail of zeros then a digit */
      size_t z = below(700);
      for (size_t i = 0; i < z; i++) o[m++] = '0';
      o[m++] = (uint8_t)('0' + below(10));
      break;
    }
    case 2: { /* 5 then zeros (a decimal tie on the printed digits) and maybe a final 1 */
      o[m++] = '5';
      size_t z = below(700);
      for (size_t i = 0; i < z; i++) o[m++] = '0';
      if (below(2)) o[m++] = '1';
      break;
    }
    case 3: { /* 4 then nines */
      o[m++] = '4';
      size_t z = below(700);
      for (size_t i = 0; i < z; i++) o[m++] = '9';
      break;
    }
    default:
      break;
  }
  size_t el = strlen(exp);
  memcpy(o + m, exp, el);
  (void)n;
  return m + el;
}

/* Short texts over the grammar's alphabet and a few letters: acceptance must match. */
static size_t gen_grammar(uint8_t *o) {
  static const char alpha[] = "0123456789..eE+-+-iInNfFaAtTyY x_";
  static const char *const words[] = {"inf", "INF", "Infinity", "infinitY", "nan", "NaN", "nAn", "infinit",
                                      "infinityy", "in", "-nan", "+inf", "+Infinity", "-iNf", "nan0", "1e", "1e+",
                                      ".", "-.", "+.", ".e1", "1.e1", ".1e-1", "00.00e00", "-0", "+0.0e-0"};
  if (below(4) == 0) {
    const char *w = words[below(sizeof words / sizeof words[0])];
    size_t l = strlen(w);
    memcpy(o, w, l);
    return l;
  }
  size_t len = below(14);
  for (size_t i = 0; i < len; i++) o[i] = (uint8_t)alpha[below(sizeof alpha - 1)];
  return len;
}

static int gen(uint64_t seed, uint64_t count) {
  g_state = seed;
  static uint8_t buf[4096];
  for (uint64_t it = 0; it < count; it++) {
    size_t n;
    switch (it % 8) {
      case 0: case 1: case 2: n = gen_random(buf); break;
      case 3: case 4: n = gen_rtdb(buf); break;
      case 5: case 6: n = gen_near(buf); break;
      default: n = gen_grammar(buf); break;
    }
    buf[n++] = '\n';
    if (fwrite(buf, 1, n, stdout) != n) return 1;
  }
  return fflush(stdout) != 0;
}

static int hexval(const char *s, size_t n, uint64_t *v) {
  uint64_t x = 0;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
    if (d < 0) return 0;
    x = x * 16 + (uint64_t)d;
  }
  *v = x;
  return 1;
}

static int check(uint64_t expected) {
  size_t cap = 1 << 16;
  char *line = malloc(cap);
  if (!line) return 2;
  uint64_t total = 0, mismatches = 0, accepted = 0;
  size_t len = 0;
  int c;
  for (;;) {
    len = 0;
    while ((c = getchar()) != EOF && c != '\n') {
      if (len + 1 >= cap) {
        cap *= 2;
        char *grown = realloc(line, cap);
        if (!grown) {
          free(line);
          return 2;
        }
        line = grown;
      }
      line[len++] = (char)c;
    }
    if (c == EOF) {
      if (ferror(stdin) || len != 0) {
        fprintf(stderr, "dec2flt_diff: %s\n", ferror(stdin) ? "read error" : "truncated oracle line");
        free(line);
        return 2;
      }
      break;
    }
    line[len] = 0;
    /* <f64> <f32> <text> */
    char *sp1 = memchr(line, ' ', len);
    char *sp2 = sp1 ? memchr(sp1 + 1, ' ', len - (size_t)(sp1 + 1 - line)) : NULL;
    if (!sp1 || !sp2) {
      fprintf(stderr, "malformed oracle line %llu\n", (unsigned long long)total);
      free(line);
      return 2;
    }
    const uint8_t *text = (const uint8_t *)sp2 + 1;
    size_t tn = len - (size_t)(sp2 + 1 - line);
    uint64_t want64 = 0, want32 = 0;
    bool ok64 = *line != '-' && hexval(line, (size_t)(sp1 - line), &want64);
    bool ok32 = sp1[1] != '-' && hexval(sp1 + 1, (size_t)(sp2 - sp1 - 1), &want32);
    double d = 0;
    float f = 0;
    bool got64 = femu_parse_f64(text, tn, &d);
    bool got32 = femu_parse_f32(text, tn, &f);
    uint64_t b64;
    uint32_t b32;
    memcpy(&b64, &d, sizeof b64);
    memcpy(&b32, &f, sizeof b32);
    bool bad = got64 != ok64 || (ok64 && b64 != want64) || got32 != ok32 || (ok32 && b32 != (uint32_t)want32);
    if (bad) {
      mismatches++;
      if (mismatches <= 20)
        fprintf(stderr, "MISMATCH #%llu: [%.*s] rust f64 %s%016llx f32 %s%08llx, ours f64 %d %016llx f32 %d %08x\n",
                (unsigned long long)total, (int)(tn > 200 ? 200 : tn), (const char *)text, ok64 ? "" : "err ",
                (unsigned long long)want64, ok32 ? "" : "err ", (unsigned long long)want32, got64,
                (unsigned long long)b64, got32, b32);
    }
    accepted += ok64;
    total++;
  }
  printf("dec2flt_diff: %llu texts (%llu floats), %llu mismatches\n", (unsigned long long)total,
         (unsigned long long)accepted, (unsigned long long)mismatches);
  free(line);
  if (!total || total != expected) {
    fprintf(stderr, "expected %llu comparisons, got %llu\n", (unsigned long long)expected, (unsigned long long)total);
    return 2;
  }
  return mismatches != 0;
}

int main(int argc, char **argv) {
  if (argc == 4 && strcmp(argv[1], "gen") == 0)
    return gen(strtoull(argv[2], NULL, 10), strtoull(argv[3], NULL, 10));
  if (argc == 4 && strcmp(argv[1], "check") == 0 && strcmp(argv[2], "--expected") == 0) {
    errno = 0;
    char *end;
    unsigned long long expected = strtoull(argv[3], &end, 10);
    if (argv[3][0] >= '0' && argv[3][0] <= '9' && !errno && !*end && expected <= UINT64_MAX)
      return check((uint64_t)expected);
  }
  fprintf(stderr, "usage: dec2flt_diff gen <seed> <count> | dec2flt_diff check --expected N\n");
  return 2;
}
