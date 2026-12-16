#ifndef FEMU_VECTOR_DISTANCE_H
#define FEMU_VECTOR_DISTANCE_H
#include <math.h>
#include <stdbool.h>
#include <stddef.h>

/* Vector distances from +, *, / and sqrt in a fixed order, so that every platform answers the same bits: hypot's last
 * bit belongs to the C library, and the build turns fused multiply-add off (-ffp-contract=off). The order is the one
 * of fireemu's core. Each function returns false when the distance is not finite or not defined. */

/* Scales by the largest component seen so far, so that the squares neither overflow nor vanish. */
static inline bool femu_vector_euclidean(const double *a, const double *b, size_t n, double *out) {
  double scale = 0.0, sum = 0.0;
  for (size_t i = 0U; i < n; ++i) {
    double part = fabs(a[i] - b[i]);
    if (!isfinite(part)) return false;
    if (part == 0.0) continue;
    if (scale == 0.0) {
      scale = part;
      sum = 1.0;
    } else if (part > scale) {
      double ratio = scale / part;
      sum = 1.0 + sum * ratio * ratio;
      scale = part;
    } else {
      double ratio = part / scale;
      sum += ratio * ratio;
    }
  }
  *out = scale * sqrt(sum);
  return isfinite(*out);
}

static inline bool femu_vector_dot(const double *a, const double *b, size_t n, double *out) {
  double dot = 0.0;
  for (size_t i = 0U; i < n; ++i) {
    dot += a[i] * b[i];
    if (!isfinite(dot)) return false;
  }
  *out = dot;
  return true;
}

static inline bool femu_vector_scale(const double *a, size_t n, double *scale, double *norm) {
  double largest = 0.0, sum = 0.0;
  for (size_t i = 0U; i < n; ++i) {
    if (!isfinite(a[i])) return false;
    largest = fmax(largest, fabs(a[i]));
  }
  if (largest == 0.0) return false;
  for (size_t i = 0U; i < n; ++i) {
    double part = a[i] / largest;
    sum += part * part;
  }
  *scale = largest;
  *norm = sqrt(sum);
  return true;
}

/* findNearest normalizes both vectors first and keeps the distance in 0..2. */
static inline bool femu_vector_cosine(const double *a, const double *b, size_t n, double *out) {
  double a_scale, a_norm, b_scale, b_norm, dot = 0.0;
  if (!femu_vector_scale(a, n, &a_scale, &a_norm) || !femu_vector_scale(b, n, &b_scale, &b_norm)) return false;
  for (size_t i = 0U; i < n; ++i) dot += (a[i] / a_scale / a_norm) * (b[i] / b_scale / b_norm);
  *out = 1.0 - fmin(1.0, fmax(-1.0, dot));
  return true;
}

/* A pipeline divides by the square root of the product of both squared norms, without normalizing. */
static inline bool femu_vector_pipeline_cosine(const double *a, const double *b, size_t n, double *out) {
  double dot = 0.0, aa = 0.0, bb = 0.0;
  for (size_t i = 0U; i < n; ++i) {
    dot += a[i] * b[i];
    aa += a[i] * a[i];
    bb += b[i] * b[i];
  }
  double product = aa * bb;
  if (!isfinite(dot) || !isfinite(product) || product <= 0.0) return false;
  *out = 1.0 - dot / sqrt(product);
  return isfinite(*out);
}
#endif
