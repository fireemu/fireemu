#ifndef FEMU_COUNT_POWER_H
#define FEMU_COUNT_POWER_H
#include <math.h>
#include <stdint.h>

/* The cube root of a count, rounded to the nearest double on every platform. C leaves cbrt's last bit open: glibc's
 * cbrt(2) is one unit too high, so text search ranked the same documents differently on Linux and macOS. One Newton
 * step from cbrt's value, with y*y*y - n kept exact enough by fma, gives the correctly rounded value. */
static inline double femu_cube_root(uint32_t count) {
  if (count == 0U) return 0.0;
  double n = (double)count;
  double y = cbrt(n);
  double square = y * y;
  double square_rest = fma(y, y, -square);
  double cube = square * y;
  double cube_rest = fma(square, y, -cube) + square_rest * y;
  return y - ((cube - n) + cube_rest) / (3.0 * square);
}

/* count^(3/4), rounded to the nearest double on every platform: pow's last bit depends on the C library. sqrt and fma
 * are exact operations of IEEE 754, so the root and the root of the root each carry their rounding error along. */
static inline double femu_three_quarter_power(uint32_t count) {
  if (count == 0U) return 0.0;
  double n = (double)count;
  double root = sqrt(n);
  double root_rest = fma(-root, root, n) / (2.0 * root);
  double fourth = sqrt(root);
  double fourth_rest = (fma(-fourth, fourth, root) + root_rest) / (2.0 * fourth);
  double power = root * fourth;
  return power + (fma(root, fourth, -power) + (root * fourth_rest + root_rest * fourth));
}
#endif
