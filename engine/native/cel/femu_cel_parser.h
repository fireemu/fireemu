#ifndef FEMU_CEL_PARSER_H
#define FEMU_CEL_PARSER_H

#include "femu_bytes_decide.h"
#include "femu_cel_text.h"

/* The parser requests only single-character punctuation. A two-character operator must never match its first byte. */
static inline bool tok_is_punct(uint32_t kind, _array const uint8_t *text, size_t len, uint8_t symbol)
  _requires(len <= text._length)
  _ensures(return == (kind == 5 && len == 1 && text[0] == symbol))
{
  return kind == 5U && len == 1U && text[0] == symbol;
}

static inline bool tok_is_ident(uint32_t kind, _array const uint8_t *text, size_t len, _array const uint8_t *word, size_t n)
  _requires(text._length == len && word._length == n)
  _ensures(return == (kind == 1 && len == n && _forall(size_t j, j < n ==> text[j] == word[j])))
{
  return kind == 1U && femu_bytes_eq(text, len, word, n);
}

/* Keep the zero-based cursor for the next token. An earlier offset starts a fresh scan at the beginning. */
static inline void parser_line_col(_array const uint8_t *src, size_t offset, size_t *seen_pos, uint32_t *seen_line, uint32_t *seen_col,
                                   _out uint32_t *out_line, _out uint32_t *out_col)
  _requires(offset <= src._length && offset < 262144)
  _requires(*seen_line <= *seen_pos && *seen_col <= *seen_pos)
  _ensures(*seen_pos == offset && *seen_line <= offset && *seen_col <= offset)
  _ensures(*out_line == *seen_line + 1 && *out_col == *seen_col + 1)
  _ensures(offset < _old(*seen_pos) ==> (_Bool)_inline_pulse(UInt32.v $(*seen_line) == CelLineCol.lines (reveal val_src) 0 (SizeT.v $(offset)) 0))
  _ensures(offset < _old(*seen_pos) ==> (_Bool)_inline_pulse(UInt32.v $(*seen_col) == CelLineCol.cols (reveal val_src) 0 (SizeT.v $(offset)) 0))
  _ensures(offset >= _old(*seen_pos) ==> (_Bool)_inline_pulse(UInt32.v $(*seen_line) == CelLineCol.lines (reveal val_src)
      (SizeT.v $(_old(*seen_pos))) (SizeT.v $(offset)) (UInt32.v $(_old(*seen_line)))))
  _ensures(offset >= _old(*seen_pos) ==> (_Bool)_inline_pulse(UInt32.v $(*seen_col) == CelLineCol.cols (reveal val_src)
      (SizeT.v $(_old(*seen_pos))) (SizeT.v $(offset)) (UInt32.v $(_old(*seen_col)))))
{
  size_t from = *seen_pos;
  uint32_t line = *seen_line;
  uint32_t col = *seen_col;
  if (offset < from) {
    from = 0U;
    line = 0U;
    col = 0U;
  }
  uint32_t next_line = 0U, next_col = 0U;
  femu_cel_line_col(src, from, offset, line, col, &next_line, &next_col);
  *seen_pos = offset;
  *seen_line = next_line;
  *seen_col = next_col;
  *out_line = next_line + 1U;
  *out_col = next_col + 1U;
}

#define CEL_MATCH_MARKER(marker, length) (len == length && _forall(size_t j, j < length ==> s[j] == marker[j]))

/* A literal segment (0), a placeholder for one segment (1), or an abstract prefix spanning several segments (2). Storage restricts markers to the final segment. */
static inline uint8_t cel_req_seg_form(bool abstract, bool storage, size_t idx, size_t count, _array const uint8_t *s, size_t len,
                                      _array const uint8_t *single, size_t ns, _array const uint8_t *prefix, size_t np, _array const uint8_t *list, size_t nl)
  _requires(idx < count && s._length == len && single._length == ns && prefix._length == np && list._length == nl)
  _ensures(return <= 2)
  _ensures(!abstract || (storage && idx + 1 != count) ==> return == 0)
  _ensures(abstract && (!storage || idx + 1 == count) ==> ((return == 2) == (CEL_MATCH_MARKER(prefix, np) || CEL_MATCH_MARKER(list, nl))))
  _ensures(abstract && (!storage || idx + 1 == count) && return != 2 ==> ((return == 1) == CEL_MATCH_MARKER(single, ns)))
{
  if (!femu_cel_abstract_pos(abstract, storage, idx, count)) return 0U;
  if (femu_bytes_eq(s, len, prefix, np) || femu_bytes_eq(s, len, list, nl)) return 2U;
  return femu_bytes_eq(s, len, single, ns) ? 1U : 0U;
}

#undef CEL_MATCH_MARKER
#endif
