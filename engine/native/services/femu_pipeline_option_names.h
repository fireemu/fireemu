#ifndef FEMU_PIPELINE_OPTION_NAMES_H
#define FEMU_PIPELINE_OPTION_NAMES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Only a string-valued index_mode passes structured option validation. */
static inline bool femu_pipeline_index_mode(bool index_mode, bool text)
  _ensures(return == (index_mode && text))
{
  return index_mode && text;
}

/* 0 reports an unknown option, 1 reports an unsupported stage and 2 adds the strict annotation. */
static inline uint32_t femu_pipeline_stage_option_refusal(bool strict, bool unsupported)
  _ensures((return == 0) == (!strict && !unsupported))
  _ensures((return == 1) == (!strict && unsupported))
  _ensures((return == 2) == strict)
{
  if (strict) return 2U;
  return unsupported ? 1U : 0U;
}

#endif
