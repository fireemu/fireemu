#ifndef FEMU_PIPELINE_SEED_IMPL_H
#define FEMU_PIPELINE_SEED_IMPL_H

/* This implementation belongs to femu_fs_pipeline.c. */
#include <stdbool.h>
#include <stdint.h>
#include "femu_fs_scalar.h"

/* The reference keeps expression draws and row sampling in separate streams, each indexed by request number. */
_include_pulse(PipelineSeed,
  let request_seed (seed request tag: FStar.UInt64.t) : FStar.UInt64.t =
    let gamma = 11400714819323198485uL in
    let state = FStar.UInt64.add_mod (FStar.UInt64.logxor seed tag) (FStar.UInt64.mul_mod request gamma) in
    FemuFsScalar.mix (FStar.UInt64.add_mod state gamma)
)

static inline uint64_t femu_sample_seed(uint64_t seed, uint64_t request, bool expression)
  _ensures(expression ==> (_specint)return == (_specint)_inline_pulse(FStar.UInt64.v (PipelineSeed.request_seed $(seed) $(request) 19518875394788935uL)))
  _ensures(!expression ==> (_specint)return == (_specint)_inline_pulse(FStar.UInt64.v (PipelineSeed.request_seed $(seed) $(request) 91539935087685uL)))
{
  uint64_t tag = expression ? UINT64_C(0x0045585052524e47) : UINT64_C(0x53414d504c45);
  uint64_t state = (seed ^ tag) + request * UINT64_C(0x9e3779b97f4a7c15);
  return femu_fs_splitmix64(&state);
}

uint64_t femu_pipeline_expression_seed(uint64_t seed, uint64_t request)
  _ensures((_specint)return == (_specint)_inline_pulse(FStar.UInt64.v (PipelineSeed.request_seed $(seed) $(request) 19518875394788935uL)))
{
  return femu_sample_seed(seed, request, true);
}

#endif
