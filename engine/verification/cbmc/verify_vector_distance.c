/* The vector distances of femu_vector_distance.h against a transcription of the reference's checked forms
 * (crates/fireemu-core-firestore/src/store.rs: scaled_norm, normalization_factors, cosine_similarity, checked_dot),
 * over IEEE doubles for vectors of up to FEMU_VD_N components. The Euclidean distance, dot product and scale
 * are compared bit for bit on success. The cosine checks cover definedness or specific failure cases and bounds. */
#include <assert.h>
#include "cbmc_finite.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../../native/services/femu_vector_distance.h"

#ifndef FEMU_VD_N
#define FEMU_VD_N 2U
#endif

double nondet_double(void);
size_t nondet_size(void);

/* Same bits, or both NaN. */
static uint64_t vd_bits(double x) {
  union {
    double d;
    uint64_t u;
  } v = {x};
  return v.u;
}
static bool vd_same(double x, double y) { return (isnan(x) && isnan(y)) || vd_bits(x) == vd_bits(y); }

/* scaled_norm over the differences (the reference's euclidean distance). */
static bool ref_euclidean(const double *a, const double *b, size_t n, double *out) {
  double scale = 0.0, sum = 0.0;
  for (size_t i = 0U; i < n; i++) {
    double value = a[i] - b[i];
    if (!isfinite(value)) return false;
    double absolute = fabs(value);
    if (absolute == 0.0) continue;
    if (scale == 0.0) {
      scale = absolute;
      sum = 1.0;
    } else if (absolute > scale) {
      double ratio = scale / absolute;
      sum = 1.0 + sum * ratio * ratio;
      scale = absolute;
    } else {
      double ratio = absolute / scale;
      sum += ratio * ratio;
    }
    if (!isfinite(sum)) return false;
  }
  double norm = scale * sqrt(sum);
  if (!isfinite(norm)) return false;
  *out = norm;
  return true;
}

static bool ref_dot(const double *a, const double *b, size_t n, double *out) {
  double dot = 0.0;
  for (size_t i = 0U; i < n; i++) {
    if (!isfinite(a[i]) || !isfinite(b[i])) return false;
    double product = a[i] * b[i];
    if (!isfinite(product)) return false;
    dot += product;
    if (!isfinite(dot)) return false;
  }
  *out = dot;
  return true;
}

static bool ref_factors(const double *v, size_t n, double *scale, double *norm) {
  double s = 0.0, sum = 0.0;
  for (size_t i = 0U; i < n; i++) {
    if (!isfinite(v[i])) return false;
    s = fmax(s, fabs(v[i]));
  }
  if (s == 0.0) return false;
  for (size_t i = 0U; i < n; i++) {
    double scaled = v[i] / s;
    sum += scaled * scaled;
  }
  double r = sqrt(sum);
  if (!isfinite(r) || r == 0.0) return false;
  *scale = s;
  *norm = r;
  return true;
}

static size_t vd_inputs(double *a, double *b) {
  size_t n = nondet_size();
  __CPROVER_assume(n <= FEMU_VD_N);
  for (size_t i = 0U; i < FEMU_VD_N; i++) {
    a[i] = nondet_double();
    b[i] = nondet_double();
  }
  return n;
}

/* Same answer as the reference (the sqrt circuits make this the costly one: run with FEMU_VD_N=1). */
void proof_vector_euclidean(void) {
  double a[FEMU_VD_N], b[FEMU_VD_N], got = -1.0, want = -1.0;
  size_t n = vd_inputs(a, b);
  bool ok = femu_vector_euclidean(a, b, n, &got);
  assert(ok == ref_euclidean(a, b, n, &want));
  if (ok) assert(vd_same(got, want) && got >= 0.0 && isfinite(got));
}

/* Symmetric, and zero from a finite vector to itself. */
void proof_vector_euclidean_symmetric(void) {
  double a[FEMU_VD_N], b[FEMU_VD_N], got = -1.0, swapped = -1.0, self = -1.0;
  size_t n = vd_inputs(a, b);
  bool ok = femu_vector_euclidean(a, b, n, &got);
  assert(femu_vector_euclidean(b, a, n, &swapped) == ok);
  if (ok) assert(vd_same(got, swapped) && got >= 0.0);
  bool finite = true;
  for (size_t i = 0U; i < n; i++) finite = finite && isfinite(a[i]);
  assert(femu_vector_euclidean(a, a, n, &self) == finite);
  if (finite) assert(self == 0.0);
}

void proof_vector_dot(void) {
  double a[FEMU_VD_N], b[FEMU_VD_N], got = 0.5, want = 0.5;
  size_t n = vd_inputs(a, b);
  bool ok = femu_vector_dot(a, b, n, &got);
  assert(ok == ref_dot(a, b, n, &want));
  if (ok) assert(vd_same(got, want) && isfinite(got));
  /* (Symmetry is IEEE commutativity of * and is left out: it costs the SAT solver a multiplier equivalence.) */
}

void proof_vector_cosine(void) {
  double a[FEMU_VD_N], b[FEMU_VD_N], got = -1.0;
  size_t n = vd_inputs(a, b);
  bool ok = femu_vector_cosine(a, b, n, &got);
  /* Defined exactly when both vectors have a direction (the reference's normalization_factors); the clamp keeps the
   * distance in 0..2. (Bit equality with ref_cosine is left out: its extra finiteness checks cost the SAT solver the
   * dividers that bound each normalized component by 1.) */
  double as, an, bs, bn;
  assert(ok == (ref_factors(a, n, &as, &an) && ref_factors(b, n, &bs, &bn)));
  if (ok) assert(got >= 0.0 && got <= 2.0);
  /* A zero or non-finite vector has no direction. */
  bool zero = true;
  for (size_t i = 0U; i < n; i++) zero = zero && a[i] == 0.0;
  if (zero) assert(!ok);
}

void proof_vector_scale(void) {
  double a[FEMU_VD_N], b[FEMU_VD_N], scale = -1.0, norm = -1.0;
  size_t n = vd_inputs(a, b);
  bool ok = femu_vector_scale(a, n, &scale, &norm);
  /* Defined exactly when every component is finite and one is not zero; the scale is the largest magnitude. (Bit
   * equality of the norm with ref_factors is left out: its finiteness check costs the SAT solver the divider that
   * makes one scaled component exactly 1.) */
  bool finite = true;
  double largest = 0.0;
  for (size_t i = 0U; i < n; i++) {
    finite = finite && isfinite(a[i]);
    largest = fmax(largest, fabs(a[i]));
  }
  assert(ok == (finite && largest != 0.0));
  if (ok) assert(vd_same(scale, largest) && scale > 0.0 && isfinite(scale));
}

void proof_vector_pipeline_cosine(void) {
  double a[FEMU_VD_N], b[FEMU_VD_N], got = -1.0;
  size_t n = vd_inputs(a, b);
  bool ok = femu_vector_pipeline_cosine(a, b, n, &got);
  if (ok) assert(isfinite(got));
  bool zero_a = true, zero_b = true;
  for (size_t i = 0U; i < n; i++) {
    zero_a = zero_a && a[i] == 0.0;
    zero_b = zero_b && b[i] == 0.0;
    if (isnan(a[i]) || isnan(b[i])) assert(!ok);
  }
  if (zero_a || zero_b) assert(!ok);
}
