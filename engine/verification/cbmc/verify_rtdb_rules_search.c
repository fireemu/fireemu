/* Check the two KMP searches against independent left-to-right comparisons. The same arbitrary UTF-16 words and their low bytes exercise separate tables. */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>

#include "../../native/rtdb/femu_rtdb_rules_match_scan.h"

uint16_t nondet_u16(void);
size_t nondet_size(void);

void proof_rtdb_rules_search(void) {
  uint16_t hay[4], pat[3];
  uint8_t bytes[4], needle[3];
  femu_rtdb_match_border_t wide[3], narrow[3];
  size_t n = nondet_size(), m = nondet_size();
  __CPROVER_assume(n <= 4U && m <= 3U);
  for (size_t i = 0U; i < 4U; i++) {
    hay[i] = nondet_u16();
    bytes[i] = (uint8_t)hay[i];
  }
  for (size_t i = 0U; i < 3U; i++) {
    pat[i] = nondet_u16();
    needle[i] = (uint8_t)pat[i];
  }
  if (m != 0U) {
    femu_rtdb_match_bytes_table(needle, m, narrow);
    femu_rtdb_match_units_table(pat, m, wide);
  }
  size_t first_wide = n, first_byte = n;
  for (size_t i = 0U; i + m <= n; i++) {
    bool same_units = true, same_bytes = true;
    for (size_t j = 0U; j < m; j++) {
      if (hay[i + j] != pat[j]) same_units = false;
      if (bytes[i + j] != needle[j]) same_bytes = false;
    }
    if (same_units && first_wide == n) first_wide = i;
    if (same_bytes && first_byte == n) first_byte = i;
  }
  assert(search_bytes(bytes, n, needle, m, narrow) == first_byte);
  assert(search_units(hay, n, pat, m, wide) == first_wide);
}
