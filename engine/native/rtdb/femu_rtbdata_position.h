#ifndef FEMU_RTBDATA_POSITION_H
#define FEMU_RTBDATA_POSITION_H

#include "femu_rtdb_json_scan.h"

/* Remember the coordinates of a key's opening quote. The next query resumes at that quote. */
static inline void position(_array const uint8_t *text, size_t at, size_t *mark, uint64_t *line, uint64_t *column)
  _requires(*mark <= at && at <= text._length)
  _requires(*line + (_specint)(at - *mark) < UINT64_MAX && *column + (_specint)(at - *mark) < UINT64_MAX)
  _ensures(*mark == at)
  _ensures((_Bool)_inline_pulse(UInt64.v $(*line) = RtdbJsonPosition.line (reveal val_text) (SizeT.v $(_old(*mark)))
                                  (SizeT.v $(at)) (UInt64.v $(_old(*line)))))
  _ensures((_Bool)_inline_pulse(UInt64.v $(*column) = RtdbJsonPosition.column (reveal val_text) (SizeT.v $(_old(*mark)))
                                  (SizeT.v $(at)) (UInt64.v $(_old(*column)))))
{
  uint64_t next_line;
  uint64_t next_column;
  femu_rtdb_json_position(text, *mark, at, *line, *column, &next_line, &next_column);
  *line = next_line;
  *column = next_column;
  *mark = at;
}

#endif
