#include <assert.h>
#include "../native/services/femu_auth_settings_pal.h"

int main(void) {
  const int64_t versions[] = {INT64_MIN, -1, 0, 1, 2, 3, INT64_MAX};
  const size_t counts[] = {0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, SIZE_MAX};
  for (size_t i = 0; i < sizeof(counts) / sizeof(*counts); ++i) {
    for (size_t j = 0; j < sizeof(counts) / sizeof(*counts); ++j) {
      for (size_t k = 0; k < sizeof(counts) / sizeof(*counts); ++k) {
        const size_t x = counts[i], y = counts[j], z = counts[k];
        assert(femu_auth_settings_members(x, y, z) == (x > 0U && x <= z && y == x));
        for (size_t v = 0; v < sizeof(versions) / sizeof(*versions); ++v) {
          const bool valid = versions[v] >= 1 && versions[v] <= 2 && x == 4U && y == 1U && z == 0U;
          assert(femu_auth_settings_envelope(versions[v], x, y, z, true) == valid);
          assert(!femu_auth_settings_envelope(versions[v], x, y, z, false));
        }
      }
    }
  }
  return 0;
}
