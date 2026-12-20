#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "femu_fn_database.h"

int main(int argc, char **argv) {
  /* Run identical windows through the ordinary libc paths and the PAL scalar build. The optional file stores every result for byte-for-byte comparison. */
  assert(argc == 1 || argc == 2);
  FILE *results = argc == 2 ? fopen(argv[1], "wb") : NULL;
  assert(argc == 1 || results);
  FILE *table = fopen("verification/pict/functions-core-database.tsv", "r");
  char row[128];
  assert(table && fgets(row, sizeof row, table));
  unsigned rows = 0U;
  uint32_t state = 0x13579bdfU;
  for (unsigned trial = 0; trial < 1048576U; trial++) {
    state = state * 1664525U + 1013904223U;
    size_t n = (state >> 12U) % 257U;
    unsigned placement = (state >> 2U) & 3U, star = (state >> 4U) & 3U, mismatch = (state >> 6U) & 3U;
    if (!feof(table) && fgets(row, sizeof row, table)) {
      char p[16], s[16], m[16];
      assert(sscanf(row, "%zu%15s%15s%15s", &n, p, s, m) == 4 && n <= 256U);
      placement = !strcmp(p, "aligned") ? 0U : !strcmp(p, "left") ? 1U : !strcmp(p, "right") ? 2U : 3U;
      star = !strcmp(s, "none") ? 0U : !strcmp(s, "first") ? 1U : !strcmp(s, "last") ? 2U : 3U;
      mismatch = !strcmp(m, "none") ? 0U : !strcmp(m, "first") ? 1U : !strcmp(m, "middle") ? 2U : 3U;
      rows++;
    }
    char a[260], b[260];
    size_t at = placement == 3U ? sizeof a - n : placement == 1U ? 1U : 0U;
    size_t bt = placement == 3U ? sizeof b - n : placement == 2U ? 3U : 0U;
    memset(a, '*', sizeof a);
    memset(b, '!', sizeof b);
    for (size_t i = 0; i < n; i++) {
      state = state * 1664525U + 1013904223U;
      char c = (char)(state >> 24U);
      a[at + i] = c == '*' ? '\0' : c;
    }
    if (n >= 4U) {
      a[at + 1U] = '\0';
      a[at + 2U] = (char)0xff;
    }
    if (n && (star & 1U)) a[at] = '*';
    if (n && (star & 2U)) a[at + n - 1U] = '*';
    memcpy(b + bt, a + at, n);
    if (n && mismatch) b[bt + (mismatch == 1U ? 0U : mismatch == 2U ? n / 2U : n - 1U)] ^= 1;

    size_t found = fn_database_star(a + at, n);
    bool equal = fn_database_tail(a, at, b, bt, n);
    size_t expected = !n || !star ? n : (star & 1U) ? 0U : n - 1U;
    if (found != expected || equal != (!n || !mismatch)) {
      fprintf(stderr, "Database scan mismatch at trial %u, length %zu, offsets %zu and %zu, star %zu expected %zu, equality %d expected %d\n",
              trial, n, at, bt, found, expected, equal, !n || !mismatch);
      return 1;
    }
    if (results) {
      uint8_t record[] = {(uint8_t)found, (uint8_t)(found >> 8U), (uint8_t)equal};
      assert(fwrite(record, 1U, sizeof record, results) == sizeof record);
    }
  }
  assert(feof(table) && !ferror(table) && rows >= 14U);
  assert(fclose(table) == 0);
  if (results) assert(fclose(results) == 0);
  printf("Database scans passed for 1048576 byte windows including %u PICT rows\n", rows);

  assert(fn_database_glob("prod-*", 6, "prod-a", 6));
  assert(!fn_database_glob("a*a", 3, "a", 1));
  assert(fn_database_pattern("/items/{id=a*}"));
  assert(!fn_database_pattern("/{id}/{id}"));
  assert(!fn_database_pattern("/items/**"));
  assert(!fn_database_pattern("/items/{bad-name}"));
  assert(fn_database_glob("a", 1, "a", 1));
  assert(fn_database_glob("a*b", 3, "ab", 2));
  assert(!fn_database_glob("a", 1, "ab", 2));
  assert(fn_database_pattern("/{x}"));
  assert(!fn_database_pattern("/{x=}"));
  assert(!fn_database_pattern("/{}"));
  assert(!fn_database_pattern("/{bad"));
  char deep[68] = "";
  for (int i = 0; i < 32; i++) strcat(deep, "/x");
  assert(fn_database_pattern(deep));
  strcat(deep, "/x");
  assert(!fn_database_pattern(deep));
  return 0;
}
