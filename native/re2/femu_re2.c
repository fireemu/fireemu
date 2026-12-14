#include "femu_re2.h"

void femu_re2_bitset256_invert(_array uint64_t *words)
  _requires(words._length == 4)
{
  uint32_t i = 0U;
  while (i < 4U)
    _invariant(i <= 4U && words._length == 4)
  {
    words[i] = ~words[i];
    i = i + 1U;
  }
}

#ifndef C2PULSE

#include <stdlib.h>
#include <string.h>

#include "FemuRe2Spec.h"

#define FEMU_RE2_FLAG_ICASE   1U
#define FEMU_RE2_FLAG_DOT_ALL 2U

/* Named Unicode classes (`NamedClass` in `fireemu_core_rules::regex`) */
enum {
  RE2_NC_ALPHA  = 1U << 0,
  RE2_NC_DIGIT  = 1U << 1,
  RE2_NC_ALNUM  = 1U << 2,
  RE2_NC_SPACE  = 1U << 3,
  RE2_NC_UPPER  = 1U << 4,
  RE2_NC_LOWER  = 1U << 5,
  RE2_NC_PUNCT  = 1U << 6,
  RE2_NC_XDIGIT = 1U << 7,
  RE2_NC_WORD   = 1U << 8,
  RE2_NC_NUMBER = 1U << 9,
  RE2_NC_ASCII  = 1U << 10,
  RE2_NC_CNTRL  = 1U << 11,
  RE2_NC_PRINT  = 1U << 12,
  RE2_NC_GRAPH  = 1U << 13,
  RE2_NC_BLANK  = 1U << 14,
  RE2_NC_NON_ASCII_ALL = 1U << 15 /* Complement of ASCII-only class (`\D`, `\W`, `\S`, `[:^...:]`) */
};

typedef enum {
  RE2_POSIX_ALNUM = 0,
  RE2_POSIX_ALPHA,
  RE2_POSIX_ASCII,
  RE2_POSIX_BLANK,
  RE2_POSIX_CNTRL,
  RE2_POSIX_DIGIT,
  RE2_POSIX_GRAPH,
  RE2_POSIX_LOWER,
  RE2_POSIX_PRINT,
  RE2_POSIX_PUNCT,
  RE2_POSIX_SPACE,
  RE2_POSIX_UPPER,
  RE2_POSIX_WORD,
  RE2_POSIX_XDIGIT
} re2_posix_kind_t;

static uint32_t decode_utf8_cp(const uint8_t *p, size_t w) {
  if (w == 1U) {
    return (uint32_t)p[0];
  }
  if (w == 2U) {
    return (((uint32_t)p[0] & 0x1FU) << 6U) | ((uint32_t)p[1] & 0x3FU);
  }
  if (w == 3U) {
    return (((uint32_t)p[0] & 0x0FU) << 12U) |
           (((uint32_t)p[1] & 0x3FU) << 6U) |
           ((uint32_t)p[2] & 0x3FU);
  }
  return (((uint32_t)p[0] & 0x07U) << 18U) |
         (((uint32_t)p[1] & 0x3FU) << 12U) |
         (((uint32_t)p[2] & 0x3FU) << 6U) |
         ((uint32_t)p[3] & 0x3FU);
}

static size_t encode_utf8_cp(uint32_t cp, uint8_t out[4]) {
  if (cp <= 0x7FU) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp <= 0x7FFU) {
    out[0] = (uint8_t)(0xC0U | (cp >> 6U));
    out[1] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 2U;
  }
  if (cp <= 0xFFFFU) {
    out[0] = (uint8_t)(0xE0U | (cp >> 12U));
    out[1] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
    out[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U | (cp >> 18U));
  out[1] = (uint8_t)(0x80U | ((cp >> 12U) & 0x3FU));
  out[2] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
  out[3] = (uint8_t)(0x80U | (cp & 0x3FU));
  return 4U;
}

static bool is_ascii_punct_cp(uint32_t cp) {
  return (cp >= 0x21U && cp <= 0x2FU) ||
         (cp >= 0x3AU && cp <= 0x40U) ||
         (cp >= 0x5BU && cp <= 0x60U) ||
         (cp >= 0x7BU && cp <= 0x7EU);
}

static bool is_unicode_control(uint32_t cp) {
  return cp <= 0x1FU || (cp >= 0x7FU && cp <= 0x9FU);
}

static bool is_unicode_whitespace(uint32_t cp) {
  return (cp >= 0x09U && cp <= 0x0DU) || cp == 0x20U || cp == 0x85U || cp == 0xA0U ||
         cp == 0x1680U || (cp >= 0x2000U && cp <= 0x200AU) || cp == 0x2028U ||
         cp == 0x2029U || cp == 0x202FU || cp == 0x205FU || cp == 0x3000U;
}

static uint32_t unicode_simple_lower(uint32_t cp) {
  if (cp < 128U) {
    return (uint32_t)FemuRe2Spec_re2_ascii_lower((uint8_t)cp);
  }
  if ((cp >= 0x00C0U && cp <= 0x00D6U) || (cp >= 0x00D8U && cp <= 0x00DEU)) {
    return cp + 32U;
  }
  if (cp == 0x0178U) {
    return 0x00FFU;
  }
  if (cp >= 0x0100U && cp <= 0x0177U) {
    if (cp == 0x0130U) {
      return cp;
    }
    return (cp & 1U) == 0U ? (cp + 1U) : cp;
  }
  if (cp == 0x017FU) {
    return 's';
  }
  if (cp == 0x212AU) {
    return 'k';
  }
  if ((cp >= 0x0391U && cp <= 0x03A1U) || (cp >= 0x03A3U && cp <= 0x03ABU)) {
    return cp + 32U;
  }
  if (cp == 0x03C2U) {
    return 0x03C3U;
  }
  if (cp >= 0x0410U && cp <= 0x042FU) {
    return cp + 32U;
  }
  if (cp == 0x0401U) {
    return 0x0451U;
  }
  if (cp >= 0xFF21U && cp <= 0xFF3AU) {
    return cp + 32U;
  }
  return cp;
}

static uint32_t unicode_simple_upper(uint32_t cp) {
  if (cp < 128U) {
    return (cp >= 'a' && cp <= 'z') ? (cp - 32U) : cp;
  }
  if ((cp >= 0x00E0U && cp <= 0x00F6U) || (cp >= 0x00F8U && cp <= 0x00FEU)) {
    return cp - 32U;
  }
  if (cp == 0x00FFU) {
    return 0x0178U;
  }
  if (cp >= 0x0100U && cp <= 0x0177U) {
    if (cp == 0x0131U) {
      return cp;
    }
    return (cp & 1U) == 1U ? (cp - 1U) : cp;
  }
  if (cp == 0x017FU) {
    return 'S';
  }
  if (cp == 0x212AU) {
    return 'K';
  }
  if ((cp >= 0x03B1U && cp <= 0x03C1U) || (cp >= 0x03C3U && cp <= 0x03CBU)) {
    return cp - 32U;
  }
  if (cp == 0x03C2U) {
    return 0x03A3U;
  }
  if (cp >= 0x0430U && cp <= 0x044FU) {
    return cp - 32U;
  }
  if (cp == 0x0451U) {
    return 0x0401U;
  }
  if (cp >= 0xFF41U && cp <= 0xFF5AU) {
    return cp - 32U;
  }
  return cp;
}

static bool is_unicode_upper(uint32_t cp) {
  if (cp >= 'A' && cp <= 'Z') return true;
  if ((cp >= 0x00C0U && cp <= 0x00D6U) || (cp >= 0x00D8U && cp <= 0x00DEU)) return true;
  if (cp >= 0x0100U && cp <= 0x0178U && (cp & 1U) == 0U) return true;
  if ((cp >= 0x0391U && cp <= 0x03A1U) || (cp >= 0x03A3U && cp <= 0x03ABU)) return true;
  if (cp == 0x0401U || (cp >= 0x0410U && cp <= 0x042FU)) return true;
  if (cp == 0x212AU || (cp >= 0xFF21U && cp <= 0xFF3AU)) return true;
  return false;
}

static bool is_unicode_lower(uint32_t cp) {
  if (cp >= 'a' && cp <= 'z') return true;
  if (cp == 0x00B5U || cp == 0x00DFU || cp == 0x00FFU) return true;
  if ((cp >= 0x00E0U && cp <= 0x00F6U) || (cp >= 0x00F8U && cp <= 0x00FEU)) return true;
  if (cp >= 0x0101U && cp <= 0x0177U && (cp & 1U) == 1U) return true;
  if (cp == 0x017FU) return true;
  if (cp >= 0x03B1U && cp <= 0x03CBU) return true;
  if (cp == 0x0451U || (cp >= 0x0430U && cp <= 0x044FU)) return true;
  if (cp >= 0xFF41U && cp <= 0xFF5AU) return true;
  return false;
}

static bool is_unicode_alpha(uint32_t cp) {
  if (is_unicode_upper(cp) || is_unicode_lower(cp)) return true;
  if (cp == 0x00AAU || cp == 0x00BAU) return true;
  if (cp >= 0x0180U && cp <= 0x02AFU) return true;
  if (cp >= 0x0370U && cp <= 0x058FU) {
    /* Exclude non-alphabetic punctuation, modifier symbols, and unassigned codepoints in 0x0370..0x058F */
    if (cp == 0x0375U || cp == 0x0378U || cp == 0x0379U || cp == 0x037EU ||
        (cp >= 0x0380U && cp <= 0x0385U) || cp == 0x0387U || cp == 0x038BU ||
        cp == 0x038DU || cp == 0x03A2U || (cp >= 0x0482U && cp <= 0x0489U) ||
        cp == 0x0530U || (cp >= 0x0557U && cp <= 0x055FU) || cp >= 0x0588U) {
      return false;
    }
    return true;
  }
  if (cp >= 0x05D0U && cp <= 0x05EAU) return true;
  if (cp >= 0x0620U && cp <= 0x064AU) return true;
  if (cp >= 0x0904U && cp <= 0x0939U) return true;
  if (cp >= 0x1E00U && cp <= 0x1EFFU) return true;
  if (cp >= 0x3041U && cp <= 0x3096U) return true;
  if (cp >= 0x30A1U && cp <= 0x30FAU) return true;
  if (cp >= 0x3400U && cp <= 0x9FFFU) return true;
  if (cp >= 0xAC00U && cp <= 0xD7AFU) return true;
  if (cp >= 0x20000U && cp <= 0x2FA1FU) return true;
  return false;
}

static bool is_unicode_number(uint32_t cp) {
  if (cp >= '0' && cp <= '9') return true;
  if (cp == 0x00B2U || cp == 0x00B3U || cp == 0x00B9U) return true;
  if (cp >= 0x00BCU && cp <= 0x00BEU) return true;
  if (cp >= 0x0660U && cp <= 0x0669U) return true;
  if (cp >= 0x06F0U && cp <= 0x06F9U) return true;
  if (cp >= 0x0966U && cp <= 0x096FU) return true;
  if (cp >= 0x2160U && cp <= 0x2188U) return true;
  if (cp >= 0x2460U && cp <= 0x249BU) return true;
  if (cp >= 0x3007U && cp <= 0x3007U) return true;
  if (cp >= 0xFF10U && cp <= 0xFF19U) return true;
  return false;
}

static bool posix_contains_ascii(re2_posix_kind_t k, uint32_t cp) {
  if (cp >= 128U) {
    return false;
  }
  switch (k) {
    case RE2_POSIX_ALNUM:
      return (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
    case RE2_POSIX_ALPHA:
      return (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
    case RE2_POSIX_ASCII:
      return cp <= 127U;
    case RE2_POSIX_BLANK:
      return cp == ' ' || cp == '\t';
    case RE2_POSIX_CNTRL:
      return cp <= 0x1FU || cp == 0x7FU;
    case RE2_POSIX_DIGIT:
      return cp >= '0' && cp <= '9';
    case RE2_POSIX_GRAPH:
      return cp >= 0x21U && cp <= 0x7EU;
    case RE2_POSIX_LOWER:
      return cp >= 'a' && cp <= 'z';
    case RE2_POSIX_PRINT:
      return cp >= 0x20U && cp <= 0x7EU;
    case RE2_POSIX_PUNCT:
      return is_ascii_punct_cp(cp);
    case RE2_POSIX_SPACE:
      return cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' || cp == 0x0BU || cp == 0x0CU;
    case RE2_POSIX_UPPER:
      return cp >= 'A' && cp <= 'Z';
    case RE2_POSIX_WORD:
      return FemuRe2Spec_re2_is_word_byte((uint8_t)cp);
    case RE2_POSIX_XDIGIT:
      return (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'F') || (cp >= 'a' && cp <= 'f');
  }
  return false;
}

static bool posix_contains_folded(re2_posix_kind_t k, uint32_t cp, bool icase) {
  if (!icase) {
    return posix_contains_ascii(k, cp);
  }
  uint32_t c = cp;
  if (c == 0x017FU) c = 's';
  else if (c == 0x212AU) c = 'k';
  if (posix_contains_ascii(k, c)) return true;
  if (c < 128U) {
    uint32_t lo = (uint32_t)FemuRe2Spec_re2_ascii_lower((uint8_t)c);
    uint32_t hi = (c >= 'a' && c <= 'z') ? (c - 32U) : c;
    return posix_contains_ascii(k, lo) || posix_contains_ascii(k, hi);
  }
  return false;
}

static bool named_class_raw_hit(uint16_t bit, uint32_t cp) {
  switch (bit) {
    case RE2_NC_ALPHA:  return is_unicode_alpha(cp);
    case RE2_NC_DIGIT:  return cp >= '0' && cp <= '9';
    case RE2_NC_ALNUM:  return is_unicode_alpha(cp) || is_unicode_number(cp);
    case RE2_NC_SPACE:  return is_unicode_whitespace(cp);
    case RE2_NC_UPPER:  return is_unicode_upper(cp);
    case RE2_NC_LOWER:  return is_unicode_lower(cp);
    case RE2_NC_PUNCT:  return is_ascii_punct_cp(cp);
    case RE2_NC_XDIGIT: return (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'F') || (cp >= 'a' && cp <= 'f');
    case RE2_NC_WORD:   return is_unicode_alpha(cp) || is_unicode_number(cp) || cp == '_';
    case RE2_NC_NUMBER: return is_unicode_number(cp);
    case RE2_NC_ASCII:  return cp <= 127U;
    case RE2_NC_CNTRL:  return is_unicode_control(cp);
    case RE2_NC_PRINT:  return !is_unicode_control(cp);
    case RE2_NC_GRAPH:  return !is_unicode_control(cp) && !is_unicode_whitespace(cp);
    case RE2_NC_BLANK:  return cp == ' ' || cp == '\t';
    default:            return false;
  }
}

static bool named_item_matches(uint16_t bit, bool positive, uint32_t cp, bool icase) {
  bool raw = (named_class_raw_hit(bit, cp) == positive);
  if (raw) return true;
  if (!icase) return false;
  uint32_t lo = unicode_simple_lower(cp);
  uint32_t hi = unicode_simple_upper(cp);
  return (named_class_raw_hit(bit, lo) == positive) || (named_class_raw_hit(bit, hi) == positive);
}

static bool cp_in_range_folded(uint32_t lo, uint32_t hi, uint32_t cp, bool icase) {
  if (cp >= lo && cp <= hi) return true;
  if (!icase) return false;
  uint32_t cl = unicode_simple_lower(cp);
  uint32_t cu = unicode_simple_upper(cp);
  return (cl >= lo && cl <= hi) || (cu >= lo && cu <= hi);
}

static bool cp_equals_folded(uint32_t actual, uint32_t expected, bool icase) {
  if (actual == expected) return true;
  if (!icase) return false;
  return unicode_simple_lower(actual) == unicode_simple_lower(expected);
}

static bool eval_class_match(const femu_re2_class_t *cls, uint32_t cp) {
  if (cp < 128U) {
    return femu_re2_bitset256_test(cls->ascii_bits, (uint8_t)cp);
  }
  bool found = false;
  if ((cls->named_neg_mask & RE2_NC_NON_ASCII_ALL) != 0U) {
    /* Complement of an ASCII-only class (`\D`, `\S`, `\W`, `[:^alpha:]`), except `\W`/`[:^...:]` under `(?i)` on U+017F / U+212A */
    found = true;
  }
  /* Special case: under `(?i)`, U+017F ('s') and U+212A ('k') fold into ASCII letters */
  if (!found && cls->case_insensitive && (cp == 0x017FU || cp == 0x212AU)) {
    uint8_t folded = (cp == 0x017FU) ? (uint8_t)'s' : (uint8_t)'k';
    bool ascii_hit = femu_re2_bitset256_test(cls->ascii_bits, folded);
    /* `ascii_bits` already incorporates `cls->negated`! */
    if (ascii_hit != cls->negated) {
      found = true;
    }
  }
  for (uint16_t i = 0U; !found && i < cls->range_count; i++) {
    if (cp_in_range_folded(cls->ranges[i].lo, cls->ranges[i].hi, cp, cls->case_insensitive)) {
      found = true;
    }
  }
  for (uint16_t b = 0U; !found && b < 15U; b++) {
    uint16_t mask = (uint16_t)(1U << b);
    if ((cls->named_pos_mask & mask) != 0U &&
        named_item_matches(mask, true, cp, cls->case_insensitive)) {
      found = true;
    }
    if (!found && (cls->named_neg_mask & mask) != 0U &&
        named_item_matches(mask, false, cp, cls->case_insensitive)) {
      found = true;
    }
  }
  return found != cls->negated;
}

/* --- AST & Pattern Parser --- */

typedef enum {
  RE2_AST_EMPTY = 0,
  RE2_AST_CHAR,
  RE2_AST_ANY,
  RE2_AST_CLASS,
  RE2_AST_ASSERT,
  RE2_AST_GROUP,
  RE2_AST_SEQ,
  RE2_AST_ALT,
  RE2_AST_REPEAT
} re2_ast_kind_t;

typedef struct re2_ast_node re2_ast_node_t;

struct re2_ast_node {
  re2_ast_kind_t kind;
  uint8_t flags;
  uint16_t aux; /* class index, assert kind, or group index (`0` = non-capturing) */
  uint32_t cp;
  uint32_t min_rep;
  uint32_t max_rep;
  bool has_max;
  bool greedy;
  re2_ast_node_t *left;
  re2_ast_node_t *right;
  re2_ast_node_t *next_sibling;
};

#define RE2_MAX_AST_NODES 4096U

typedef struct {
  const uint32_t *cps;
  size_t len;
  size_t pos;
  uint8_t flags;
  bool multi_line;
  uint32_t groups;
  uint32_t depth;
  femu_re2_err_t err;

  femu_re2_class_t *class_buf;
  uint32_t class_cap;
  uint32_t class_count;

  re2_ast_node_t *ast_pool;
  uint32_t ast_count;
  uint32_t ast_cap;
} re2_parser_t;

static re2_ast_node_t *alloc_ast(re2_parser_t *p, re2_ast_kind_t kind) {
  if (p->ast_count >= p->ast_cap) {
    p->err = FEMU_RE2_ERR_STATE_LIMIT;
    return NULL;
  }
  re2_ast_node_t *n = &p->ast_pool[p->ast_count++];
  memset(n, 0, sizeof(*n));
  n->kind = kind;
  return n;
}

static size_t posix_class_width_cps(const uint32_t *cps, size_t len, size_t start) {
  if (start + 4U > len || cps[start] != '[' || cps[start + 1U] != ':') {
    return 0U;
  }
  size_t idx = start + 2U;
  if (idx < len && cps[idx] == '^') {
    idx++;
  }
  while (idx < len) {
    uint32_t c = cps[idx];
    bool alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    if (!alnum) break;
    idx++;
  }
  if (idx + 1U >= len || cps[idx] != ':' || cps[idx + 1U] != ']') {
    return 0U;
  }
  return (idx + 2U) - start;
}

static femu_re2_err_t check_pattern_nesting_cps(const uint32_t *cps, size_t len) {
  size_t idx = 0U;
  uint32_t depth = 0U;
  bool in_class = false;
  bool class_first = false;
  while (idx < len) {
    uint32_t ch = cps[idx];
    if (ch == '\\') {
      if (in_class) class_first = false;
      idx += 2U;
      continue;
    }
    if (in_class) {
      size_t pw = posix_class_width_cps(cps, len, idx);
      if (pw > 0U) {
        class_first = false;
        idx += pw;
        continue;
      }
      if (ch == ']' && !class_first) {
        in_class = false;
      }
      class_first = false;
      idx++;
      continue;
    }
    if (ch == '[') {
      in_class = true;
      class_first = true;
      if (idx + 1U < len && cps[idx + 1U] == '^') {
        idx++;
      }
    } else if (ch == '(') {
      depth++;
      if (depth > FEMU_RE2_MAX_GROUP_DEPTH) {
        return FEMU_RE2_ERR_NESTING_TOO_DEEP;
      }
    } else if (ch == ')' && depth > 0U) {
      depth--;
    }
    idx++;
  }
  return FEMU_RE2_OK;
}

static bool parse_posix_name(const uint32_t *cps, size_t n, re2_posix_kind_t *out) {
  char buf[16];
  if (n == 0U || n >= sizeof(buf)) return false;
  for (size_t i = 0U; i < n; i++) {
    if (cps[i] >= 128U) return false;
    buf[i] = (char)cps[i];
  }
  buf[n] = '\0';
  if (strcmp(buf, "alnum") == 0)  { *out = RE2_POSIX_ALNUM; return true; }
  if (strcmp(buf, "alpha") == 0)  { *out = RE2_POSIX_ALPHA; return true; }
  if (strcmp(buf, "ascii") == 0)  { *out = RE2_POSIX_ASCII; return true; }
  if (strcmp(buf, "blank") == 0)  { *out = RE2_POSIX_BLANK; return true; }
  if (strcmp(buf, "cntrl") == 0)  { *out = RE2_POSIX_CNTRL; return true; }
  if (strcmp(buf, "digit") == 0)  { *out = RE2_POSIX_DIGIT; return true; }
  if (strcmp(buf, "graph") == 0)  { *out = RE2_POSIX_GRAPH; return true; }
  if (strcmp(buf, "lower") == 0)  { *out = RE2_POSIX_LOWER; return true; }
  if (strcmp(buf, "print") == 0)  { *out = RE2_POSIX_PRINT; return true; }
  if (strcmp(buf, "punct") == 0)  { *out = RE2_POSIX_PUNCT; return true; }
  if (strcmp(buf, "space") == 0)  { *out = RE2_POSIX_SPACE; return true; }
  if (strcmp(buf, "upper") == 0)  { *out = RE2_POSIX_UPPER; return true; }
  if (strcmp(buf, "word") == 0)   { *out = RE2_POSIX_WORD; return true; }
  if (strcmp(buf, "xdigit") == 0) { *out = RE2_POSIX_XDIGIT; return true; }
  return false;
}

static bool parse_named_unicode(const uint32_t *cps, size_t n, uint16_t *out_bit) {
  char buf[32];
  if (n == 0U || n >= sizeof(buf)) return false;
  for (size_t i = 0U; i < n; i++) {
    if (cps[i] >= 128U) return false;
    buf[i] = (char)cps[i];
  }
  buf[n] = '\0';
  if (strcmp(buf, "alpha") == 0 || strcmp(buf, "Alpha") == 0 ||
      strcmp(buf, "L") == 0 || strcmp(buf, "Letter") == 0) {
    *out_bit = RE2_NC_ALPHA;
    return true;
  }
  if (strcmp(buf, "digit") == 0 || strcmp(buf, "Nd") == 0) {
    *out_bit = RE2_NC_DIGIT;
    return true;
  }
  if (strcmp(buf, "alnum") == 0 || strcmp(buf, "Alnum") == 0) {
    *out_bit = RE2_NC_ALNUM;
    return true;
  }
  if (strcmp(buf, "space") == 0 || strcmp(buf, "Space") == 0 ||
      strcmp(buf, "Zs") == 0 || strcmp(buf, "White_Space") == 0) {
    *out_bit = RE2_NC_SPACE;
    return true;
  }
  if (strcmp(buf, "upper") == 0 || strcmp(buf, "Upper") == 0 || strcmp(buf, "Lu") == 0) {
    *out_bit = RE2_NC_UPPER;
    return true;
  }
  if (strcmp(buf, "lower") == 0 || strcmp(buf, "Lower") == 0 || strcmp(buf, "Ll") == 0) {
    *out_bit = RE2_NC_LOWER;
    return true;
  }
  if (strcmp(buf, "punct") == 0 || strcmp(buf, "Punct") == 0 || strcmp(buf, "P") == 0) {
    *out_bit = RE2_NC_PUNCT;
    return true;
  }
  if (strcmp(buf, "xdigit") == 0 || strcmp(buf, "XDigit") == 0) {
    *out_bit = RE2_NC_XDIGIT;
    return true;
  }
  if (strcmp(buf, "word") == 0 || strcmp(buf, "Word") == 0) {
    *out_bit = RE2_NC_WORD;
    return true;
  }
  if (strcmp(buf, "N") == 0 || strcmp(buf, "Number") == 0) {
    *out_bit = RE2_NC_NUMBER;
    return true;
  }
  if (strcmp(buf, "ascii") == 0 || strcmp(buf, "ASCII") == 0) {
    *out_bit = RE2_NC_ASCII;
    return true;
  }
  if (strcmp(buf, "cntrl") == 0 || strcmp(buf, "Cc") == 0) {
    *out_bit = RE2_NC_CNTRL;
    return true;
  }
  if (strcmp(buf, "print") == 0 || strcmp(buf, "Print") == 0) {
    *out_bit = RE2_NC_PRINT;
    return true;
  }
  if (strcmp(buf, "graph") == 0 || strcmp(buf, "Graph") == 0) {
    *out_bit = RE2_NC_GRAPH;
    return true;
  }
  if (strcmp(buf, "blank") == 0 || strcmp(buf, "Blank") == 0) {
    *out_bit = RE2_NC_BLANK;
    return true;
  }
  return false;
}

typedef enum {
  ESC_CHAR = 0,
  ESC_PERL_DIGIT,
  ESC_PERL_WORD,
  ESC_PERL_SPACE,
  ESC_NAMED,
  ESC_ASSERT
} re2_esc_kind_t;

typedef struct {
  re2_esc_kind_t kind;
  bool positive;
  uint32_t val; /* cp, named mask bit, or assert kind */
} re2_esc_item_t;

static bool parse_hex_digit(uint32_t c, uint32_t *out) {
  if (c >= '0' && c <= '9') { *out = c - '0'; return true; }
  if (c >= 'A' && c <= 'F') { *out = c - 'A' + 10U; return true; }
  if (c >= 'a' && c <= 'f') { *out = c - 'a' + 10U; return true; }
  return false;
}

static bool parse_escape_item(re2_parser_t *p, bool in_class, re2_esc_item_t *out) {
  if (p->pos >= p->len) {
    p->err = FEMU_RE2_ERR_SYNTAX;
    return false;
  }
  uint32_t e = p->cps[p->pos++];
  memset(out, 0, sizeof(*out));
  switch (e) {
    case 'd': out->kind = ESC_PERL_DIGIT; out->positive = true; return true;
    case 'D': out->kind = ESC_PERL_DIGIT; out->positive = false; return true;
    case 'w': out->kind = ESC_PERL_WORD;  out->positive = true; return true;
    case 'W': out->kind = ESC_PERL_WORD;  out->positive = false; return true;
    case 's': out->kind = ESC_PERL_SPACE; out->positive = true; return true;
    case 'S': out->kind = ESC_PERL_SPACE; out->positive = false; return true;
    case 'n': out->kind = ESC_CHAR; out->val = '\n'; return true;
    case 't': out->kind = ESC_CHAR; out->val = '\t'; return true;
    case 'r': out->kind = ESC_CHAR; out->val = '\r'; return true;
    case 'f': out->kind = ESC_CHAR; out->val = 0x0CU; return true;
    case 'v': out->kind = ESC_CHAR; out->val = 0x0BU; return true;
    case 'a': out->kind = ESC_CHAR; out->val = 0x07U; return true;
    case '0': {
      uint32_t val = 0U;
      for (uint32_t k = 0U; k < 2U && p->pos < p->len; k++) {
        uint32_t d = p->cps[p->pos];
        if (d < '0' || d > '7') break;
        p->pos++;
        val = val * 8U + (d - '0');
      }
      out->kind = ESC_CHAR;
      out->val = val;
      return true;
    }
    case '1': case '2': case '3': case '4': case '5':
    case '6': case '7': case '8': case '9':
      p->err = FEMU_RE2_ERR_BACKREF_UNSUPPORTED;
      return false;
    case 'x': {
      uint64_t val = 0ULL;
      size_t count = 0U;
      if (p->pos < p->len && p->cps[p->pos] == '{') {
        p->pos++;
        while (p->pos < p->len) {
          uint32_t hv = 0U;
          if (!parse_hex_digit(p->cps[p->pos], &hv)) break;
          p->pos++;
          count++;
          if (val <= 0x10FFFFULL) {
            val = (val << 4U) | (uint64_t)hv;
          }
        }
        if (p->pos >= p->len || p->cps[p->pos] != '}' || count == 0U) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          return false;
        }
        p->pos++;
      } else {
        for (uint32_t k = 0U; k < 2U; k++) {
          uint32_t hv = 0U;
          if (p->pos >= p->len || !parse_hex_digit(p->cps[p->pos], &hv)) {
            p->err = FEMU_RE2_ERR_SYNTAX;
            return false;
          }
          p->pos++;
          val = (val << 4U) | (uint64_t)hv;
        }
      }
      if (val > 0x10FFFFULL || (val >= 0xD800ULL && val <= 0xDFFFULL)) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        return false;
      }
      out->kind = ESC_CHAR;
      out->val = (uint32_t)val;
      return true;
    }
    case 'p':
    case 'P': {
      size_t name_start = p->pos;
      size_t name_len = 0U;
      if (p->pos < p->len && p->cps[p->pos] == '{') {
        p->pos++;
        name_start = p->pos;
        while (p->pos < p->len && p->cps[p->pos] != '}') {
          p->pos++;
        }
        if (p->pos >= p->len || p->cps[p->pos] != '}') {
          p->err = FEMU_RE2_ERR_SYNTAX;
          return false;
        }
        name_len = p->pos - name_start;
        p->pos++;
      } else {
        if (p->pos >= p->len) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          return false;
        }
        name_start = p->pos;
        name_len = 1U;
        p->pos++;
      }
      uint16_t bit = 0U;
      if (!parse_named_unicode(&p->cps[name_start], name_len, &bit)) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        return false;
      }
      out->kind = ESC_NAMED;
      out->positive = (e == 'p');
      out->val = bit;
      return true;
    }
    case 'b': case 'B': case 'A': case 'z': {
      if (in_class) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        return false;
      }
      out->kind = ESC_ASSERT;
      if (e == 'b') out->val = FEMU_RE2_ASSERT_WORD_BOUNDARY;
      else if (e == 'B') out->val = FEMU_RE2_ASSERT_NOT_WORD_BOUNDARY;
      else if (e == 'A') out->val = FEMU_RE2_ASSERT_TEXT_START;
      else out->val = FEMU_RE2_ASSERT_TEXT_END;
      return true;
    }
    default:
      if (is_ascii_punct_cp(e) || e == ' ') {
        out->kind = ESC_CHAR;
        out->val = e;
        return true;
      }
      p->err = FEMU_RE2_ERR_SYNTAX;
      return false;
  }
}

static bool add_class_range(femu_re2_class_t *cls, uint32_t lo, uint32_t hi, femu_re2_err_t *err) {
  for (uint32_t b = 0U; b < 128U; b++) {
    if (cp_in_range_folded(lo, hi, b, cls->case_insensitive)) {
      femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
    }
  }
  /* Also record range if it can match any non-ASCII codepoint (incl. U+017F / U+212A under `(?i)`) */
  if (hi >= 128U || cls->case_insensitive) {
    if (cls->range_count >= FEMU_RE2_MAX_CLASS_RANGES) {
      *err = FEMU_RE2_ERR_STATE_LIMIT;
      return false;
    }
    cls->ranges[cls->range_count].lo = lo;
    cls->ranges[cls->range_count].hi = hi;
    cls->range_count++;
  }
  return true;
}

static void apply_esc_to_class(femu_re2_class_t *cls, const re2_esc_item_t *esc) {
  switch (esc->kind) {
    case ESC_PERL_DIGIT:
      for (uint32_t b = 0U; b < 128U; b++) {
        bool is_d = (b >= '0' && b <= '9');
        if (is_d == esc->positive) femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
      }
      if (!esc->positive) cls->named_neg_mask |= RE2_NC_NON_ASCII_ALL;
      break;
    case ESC_PERL_WORD:
      for (uint32_t b = 0U; b < 128U; b++) {
        bool is_w = posix_contains_folded(RE2_POSIX_WORD, b, cls->case_insensitive);
        if (is_w == esc->positive) femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
      }
      if (!esc->positive) cls->named_neg_mask |= RE2_NC_NON_ASCII_ALL;
      break;
    case ESC_PERL_SPACE:
      /* Perl `\s` excludes `\v` (`0x0B`), matching `regex.rs:253 & 1636` */
      for (uint32_t b = 0U; b < 128U; b++) {
        bool is_s = (b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == 0x0CU);
        if (is_s == esc->positive) femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
      }
      if (!esc->positive) cls->named_neg_mask |= RE2_NC_NON_ASCII_ALL;
      break;
    case ESC_NAMED:
      for (uint32_t b = 0U; b < 128U; b++) {
        if (named_item_matches((uint16_t)esc->val, esc->positive, b, cls->case_insensitive)) {
          femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
        }
      }
      if (esc->positive) cls->named_pos_mask |= (uint16_t)esc->val;
      else cls->named_neg_mask |= (uint16_t)esc->val;
      break;
    default:
      break;
  }
}

static void finalize_class(femu_re2_class_t *cls) {
  if (cls->negated) {
    /* Invert ASCII 0..127 bits; non-ASCII applies `found != cls->negated` at eval time */
    femu_re2_bitset256_invert(cls->ascii_bits);
    cls->ascii_bits[2] = 0ULL;
    cls->ascii_bits[3] = 0ULL;
  }
}

static re2_ast_node_t *parse_alt(re2_parser_t *p);

static re2_ast_node_t *make_single_esc_class(re2_parser_t *p, const re2_esc_item_t *esc) {
  if (p->class_count >= p->class_cap) {
    p->err = FEMU_RE2_ERR_STATE_LIMIT;
    return NULL;
  }
  uint32_t idx = p->class_count++;
  femu_re2_class_t *cls = &p->class_buf[idx];
  memset(cls, 0, sizeof(*cls));
  cls->negated = false;
  cls->case_insensitive = (p->flags & FEMU_RE2_FLAG_ICASE) != 0U;
  apply_esc_to_class(cls, esc);
  finalize_class(cls);

  re2_ast_node_t *n = alloc_ast(p, RE2_AST_CLASS);
  if (n == NULL) return NULL;
  n->flags = p->flags;
  n->aux = (uint16_t)idx;
  return n;
}

static re2_ast_node_t *parse_bracket_class(re2_parser_t *p) {
  if (p->class_count >= p->class_cap) {
    p->err = FEMU_RE2_ERR_STATE_LIMIT;
    return NULL;
  }
  uint32_t idx = p->class_count++;
  femu_re2_class_t *cls = &p->class_buf[idx];
  memset(cls, 0, sizeof(*cls));
  cls->case_insensitive = (p->flags & FEMU_RE2_FLAG_ICASE) != 0U;

  if (p->pos < p->len && p->cps[p->pos] == '^') {
    cls->negated = true;
    p->pos++;
  }
  bool first = true;
  for (;;) {
    if (p->pos + 1U < p->len && p->cps[p->pos] == '[' && p->cps[p->pos + 1U] == ':') {
      size_t save = p->pos;
      p->pos += 2U;
      bool neg_item = false;
      if (p->pos < p->len && p->cps[p->pos] == '^') {
        neg_item = true;
        p->pos++;
      }
      size_t name_start = p->pos;
      while (p->pos < p->len) {
        uint32_t c = p->cps[p->pos];
        bool alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        if (!alnum) break;
        p->pos++;
      }
      size_t name_len = p->pos - name_start;
      if (p->pos + 1U < p->len && p->cps[p->pos] == ':' && p->cps[p->pos + 1U] == ']') {
        p->pos += 2U;
        re2_posix_kind_t pk = RE2_POSIX_ALNUM;
        if (!parse_posix_name(&p->cps[name_start], name_len, &pk)) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          return NULL;
        }
        for (uint32_t b = 0U; b < 128U; b++) {
          bool hit = posix_contains_folded(pk, b, cls->case_insensitive);
          if (hit == !neg_item) {
            femu_re2_bitset256_set(cls->ascii_bits, (uint8_t)b);
          }
        }
        if (neg_item) {
          cls->named_neg_mask |= RE2_NC_NON_ASCII_ALL;
        }
        first = false;
        continue;
      }
      p->pos = save;
    }

    if (p->pos >= p->len) {
      p->err = FEMU_RE2_ERR_SYNTAX;
      return NULL;
    }
    uint32_t c = p->cps[p->pos++];
    if (c == ']' && !first) {
      break;
    }
    first = false;

    uint32_t lo = c;
    if (c == '\\') {
      re2_esc_item_t esc;
      if (!parse_escape_item(p, true, &esc)) return NULL;
      if (esc.kind == ESC_CHAR) {
        lo = esc.val;
      } else {
        apply_esc_to_class(cls, &esc);
        continue;
      }
    }

    if (p->pos + 1U < p->len && p->cps[p->pos] == '-' && p->cps[p->pos + 1U] != ']') {
      p->pos++;
      uint32_t hi_c = p->cps[p->pos++];
      uint32_t hi = hi_c;
      if (hi_c == '\\') {
        re2_esc_item_t esc;
        if (!parse_escape_item(p, true, &esc)) return NULL;
        if (esc.kind != ESC_CHAR) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          return NULL;
        }
        hi = esc.val;
      }
      if (hi < lo) {
        p->err = FEMU_RE2_ERR_SYNTAX;
        return NULL;
      }
      if (!add_class_range(cls, lo, hi, &p->err)) return NULL;
    } else {
      if (!add_class_range(cls, lo, lo, &p->err)) return NULL;
    }
  }

  finalize_class(cls);
  re2_ast_node_t *n = alloc_ast(p, RE2_AST_CLASS);
  if (n == NULL) return NULL;
  n->flags = p->flags;
  n->aux = (uint16_t)idx;
  return n;
}

static re2_ast_node_t *parse_group(re2_parser_t *p) {
  if (p->depth + 1U > FEMU_RE2_MAX_GROUP_DEPTH) {
    p->err = FEMU_RE2_ERR_NESTING_TOO_DEEP;
    return NULL;
  }
  p->depth++;

  uint8_t outer_flags = p->flags;
  bool outer_ml = p->multi_line;
  bool capturing = true;

  if (p->pos < p->len && p->cps[p->pos] == '?') {
    p->pos++;
    capturing = false;
    if (p->pos >= p->len) {
      p->err = FEMU_RE2_ERR_SYNTAX;
      p->depth--;
      return NULL;
    }
    uint32_t nxt = p->cps[p->pos];
    if (nxt == ':') {
      p->pos++;
    } else if (nxt == '=' || nxt == '!' || nxt == '<' || nxt == '>' || nxt == 'P') {
      p->err = FEMU_RE2_ERR_LOOKAROUND_UNSUPPORTED;
      p->depth--;
      return NULL;
    } else {
      bool negate = false;
      for (;;) {
        if (p->pos >= p->len) {
          p->err = FEMU_RE2_ERR_SYNTAX;
          p->depth--;
          return NULL;
        }
        uint32_t fc = p->cps[p->pos++];
        if (fc == 'i') {
          if (negate) p->flags &= (uint8_t)~FEMU_RE2_FLAG_ICASE;
          else p->flags |= FEMU_RE2_FLAG_ICASE;
        } else if (fc == 's') {
          if (negate) p->flags &= (uint8_t)~FEMU_RE2_FLAG_DOT_ALL;
          else p->flags |= FEMU_RE2_FLAG_DOT_ALL;
        } else if (fc == 'm') {
          p->multi_line = !negate;
        } else if (fc == 'U') {
          /* Accepted flag in `regex.rs` */
        } else if (fc == '-') {
          negate = true;
        } else if (fc == ':') {
          break;
        } else if (fc == ')') {
          /* Inline `(?flags)` keeps modified flags active in enclosing scope (`regex.rs:614`) */
          p->depth--;
          return alloc_ast(p, RE2_AST_EMPTY);
        } else {
          p->err = FEMU_RE2_ERR_SYNTAX;
          p->depth--;
          return NULL;
        }
      }
    }
  }

  uint16_t group_idx = 0U;
  if (capturing) {
    p->groups++;
    if (p->groups <= FEMU_RE2_MAX_GROUPS) {
      group_idx = (uint16_t)p->groups;
    }
  }

  re2_ast_node_t *inner = parse_alt(p);
  if (inner == NULL) {
    p->depth--;
    return NULL;
  }
  if (p->pos >= p->len || p->cps[p->pos] != ')') {
    p->err = FEMU_RE2_ERR_SYNTAX;
    p->depth--;
    return NULL;
  }
  p->pos++;
  p->flags = outer_flags;
  p->multi_line = outer_ml;
  p->depth--;

  re2_ast_node_t *g = alloc_ast(p, RE2_AST_GROUP);
  if (g == NULL) return NULL;
  g->aux = group_idx;
  g->left = inner;
  return g;
}

static re2_ast_node_t *parse_atom(re2_parser_t *p) {
  if (p->pos >= p->len) {
    p->err = FEMU_RE2_ERR_SYNTAX;
    return NULL;
  }
  uint32_t c = p->cps[p->pos++];
  switch (c) {
    case '.': {
      re2_ast_node_t *n = alloc_ast(p, RE2_AST_ANY);
      if (n != NULL) n->flags = p->flags;
      return n;
    }
    case '^': {
      re2_ast_node_t *n = alloc_ast(p, RE2_AST_ASSERT);
      if (n != NULL) {
        n->aux = p->multi_line ? FEMU_RE2_ASSERT_LINE_START : FEMU_RE2_ASSERT_TEXT_START;
      }
      return n;
    }
    case '$': {
      re2_ast_node_t *n = alloc_ast(p, RE2_AST_ASSERT);
      if (n != NULL) {
        n->aux = p->multi_line ? FEMU_RE2_ASSERT_LINE_END : FEMU_RE2_ASSERT_TEXT_END;
      }
      return n;
    }
    case '(':
      return parse_group(p);
    case ')':
    case '*':
    case '+':
    case '?':
      p->err = FEMU_RE2_ERR_SYNTAX;
      return NULL;
    case '[':
      return parse_bracket_class(p);
    case '\\': {
      re2_esc_item_t esc;
      if (!parse_escape_item(p, false, &esc)) return NULL;
      if (esc.kind == ESC_CHAR) {
        re2_ast_node_t *n = alloc_ast(p, RE2_AST_CHAR);
        if (n != NULL) {
          n->flags = p->flags;
          n->cp = esc.val;
        }
        return n;
      }
      if (esc.kind == ESC_ASSERT) {
        re2_ast_node_t *n = alloc_ast(p, RE2_AST_ASSERT);
        if (n != NULL) n->aux = (uint16_t)esc.val;
        return n;
      }
      return make_single_esc_class(p, &esc);
    }
    default: {
      re2_ast_node_t *n = alloc_ast(p, RE2_AST_CHAR);
      if (n != NULL) {
        n->flags = p->flags;
        n->cp = c;
      }
      return n;
    }
  }
}

static re2_ast_node_t *parse_quantified(re2_parser_t *p, re2_ast_node_t *atom) {
  if (p->pos >= p->len) return atom;
  uint32_t c = p->cps[p->pos];
  uint32_t min_rep = 0U;
  uint32_t max_rep = 0U;
  bool has_max = false;

  if (c == '*') {
    min_rep = 0U;
    has_max = false;
    p->pos++;
  } else if (c == '+') {
    min_rep = 1U;
    has_max = false;
    p->pos++;
  } else if (c == '?') {
    min_rep = 0U;
    max_rep = 1U;
    has_max = true;
    p->pos++;
  } else if (c == '{') {
    size_t save = p->pos;
    p->pos++;
    uint64_t mn = 0ULL;
    size_t d1 = 0U;
    while (p->pos < p->len && p->cps[p->pos] >= '0' && p->cps[p->pos] <= '9') {
      if (mn <= 10000ULL) mn = mn * 10ULL + (uint64_t)(p->cps[p->pos] - '0');
      p->pos++;
      d1++;
    }
    if (d1 == 0U) {
      /* Literal `'{'` when not followed by digits (`regex.rs:494`) */
      p->pos = save;
      return atom;
    }
    uint64_t mx = mn;
    has_max = true;
    if (p->pos < p->len && p->cps[p->pos] == ',') {
      p->pos++;
      size_t d2 = 0U;
      mx = 0ULL;
      while (p->pos < p->len && p->cps[p->pos] >= '0' && p->cps[p->pos] <= '9') {
        if (mx <= 10000ULL) mx = mx * 10ULL + (uint64_t)(p->cps[p->pos] - '0');
        p->pos++;
        d2++;
      }
      if (d2 == 0U) {
        has_max = false;
      }
    }
    if (p->pos >= p->len || p->cps[p->pos] != '}') {
      p->err = FEMU_RE2_ERR_SYNTAX;
      return NULL;
    }
    p->pos++;
    uint32_t min32 = mn > 10000ULL ? 10000U : (uint32_t)mn;
    uint32_t max32 = mx > 10000ULL ? 10000U : (uint32_t)mx;
    if (!femu_re2_repeat_bounds_valid(min32, max32, has_max)) {
      p->err = FEMU_RE2_ERR_REPEAT_RANGE;
      return NULL;
    }
    min_rep = min32;
    max_rep = max32;
  } else {
    return atom;
  }

  bool greedy = true;
  if (p->pos < p->len && p->cps[p->pos] == '?') {
    greedy = false;
    p->pos++;
  }

  re2_ast_node_t *rep = alloc_ast(p, RE2_AST_REPEAT);
  if (rep == NULL) return NULL;
  rep->left = atom;
  rep->min_rep = min_rep;
  rep->max_rep = max_rep;
  rep->has_max = has_max;
  rep->greedy = greedy;
  return rep;
}

static re2_ast_node_t *parse_seq(re2_parser_t *p) {
  re2_ast_node_t *head = NULL;
  re2_ast_node_t *tail = NULL;
  while (p->pos < p->len) {
    uint32_t c = p->cps[p->pos];
    if (c == '|' || c == ')') break;
    re2_ast_node_t *atom = parse_atom(p);
    if (atom == NULL) return NULL;
    re2_ast_node_t *item = parse_quantified(p, atom);
    if (item == NULL) return NULL;
    if (head == NULL) {
      head = item;
      tail = item;
    } else {
      tail->next_sibling = item;
      tail = item;
    }
  }
  if (head == NULL) {
    return alloc_ast(p, RE2_AST_EMPTY);
  }
  if (head->next_sibling == NULL) {
    return head;
  }
  re2_ast_node_t *seq = alloc_ast(p, RE2_AST_SEQ);
  if (seq == NULL) return NULL;
  seq->left = head;
  return seq;
}

static re2_ast_node_t *parse_alt(re2_parser_t *p) {
  re2_ast_node_t *first = parse_seq(p);
  if (first == NULL) return NULL;
  if (p->pos >= p->len || p->cps[p->pos] != '|') {
    return first;
  }
  p->pos++;
  re2_ast_node_t *rest = parse_alt(p);
  if (rest == NULL) return NULL;
  re2_ast_node_t *alt = alloc_ast(p, RE2_AST_ALT);
  if (alt == NULL) return NULL;
  alt->left = first;
  alt->right = rest;
  return alt;
}

/* --- Thompson / PikeVM Bytecode Emitter --- */

typedef struct {
  femu_re2_inst_t *insts;
  uint32_t cap;
  uint32_t count;
  femu_re2_err_t err;
} re2_emitter_t;

static bool emit_alloc(re2_emitter_t *e, uint8_t op, uint32_t *out_pc) {
  if (!femu_re2_can_emit_states(e->count, 1U, e->cap)) {
    e->err = FEMU_RE2_ERR_STATE_LIMIT;
    return false;
  }
  uint32_t pc = e->count++;
  memset(&e->insts[pc], 0, sizeof(e->insts[pc]));
  e->insts[pc].op = op;
  e->insts[pc].out = pc + 1U;
  *out_pc = pc;
  return true;
}

static bool emit_ast(re2_emitter_t *e, const re2_ast_node_t *n) {
  if (n == NULL) return true;
  switch (n->kind) {
    case RE2_AST_EMPTY:
      return true;
    case RE2_AST_CHAR: {
      uint32_t pc = 0U;
      if (!emit_alloc(e, FEMU_RE2_OP_CHAR, &pc)) return false;
      e->insts[pc].flags = n->flags;
      e->insts[pc].cp = n->cp;
      return true;
    }
    case RE2_AST_ANY: {
      uint32_t pc = 0U;
      if (!emit_alloc(e, FEMU_RE2_OP_ANY, &pc)) return false;
      e->insts[pc].flags = n->flags;
      return true;
    }
    case RE2_AST_CLASS: {
      uint32_t pc = 0U;
      if (!emit_alloc(e, FEMU_RE2_OP_CLASS, &pc)) return false;
      e->insts[pc].flags = n->flags;
      e->insts[pc].aux = n->aux;
      return true;
    }
    case RE2_AST_ASSERT: {
      uint32_t pc = 0U;
      if (!emit_alloc(e, FEMU_RE2_OP_ASSERT, &pc)) return false;
      e->insts[pc].aux = n->aux;
      return true;
    }
    case RE2_AST_GROUP: {
      if (n->aux > 0U) {
        uint32_t s1 = 0U;
        if (!emit_alloc(e, FEMU_RE2_OP_SAVE, &s1)) return false;
        e->insts[s1].aux = (uint16_t)(2U * n->aux);
      }
      if (!emit_ast(e, n->left)) return false;
      if (n->aux > 0U) {
        uint32_t s2 = 0U;
        if (!emit_alloc(e, FEMU_RE2_OP_SAVE, &s2)) return false;
        e->insts[s2].aux = (uint16_t)(2U * n->aux + 1U);
      }
      return true;
    }
    case RE2_AST_SEQ: {
      for (const re2_ast_node_t *cur = n->left; cur != NULL; cur = cur->next_sibling) {
        if (!emit_ast(e, cur)) return false;
      }
      return true;
    }
    case RE2_AST_ALT: {
      uint32_t split_pc = 0U;
      if (!emit_alloc(e, FEMU_RE2_OP_SPLIT, &split_pc)) return false;
      uint32_t a_start = e->count;
      if (!emit_ast(e, n->left)) return false;
      uint32_t jmp_pc = 0U;
      if (!emit_alloc(e, FEMU_RE2_OP_JMP, &jmp_pc)) return false;
      uint32_t b_start = e->count;
      if (!emit_ast(e, n->right)) return false;
      uint32_t end_pc = e->count;
      e->insts[split_pc].out = a_start;
      e->insts[split_pc].out1 = b_start;
      e->insts[jmp_pc].out = end_pc;
      return true;
    }
    case RE2_AST_REPEAT: {
      for (uint32_t r = 0U; r < n->min_rep; r++) {
        if (!emit_ast(e, n->left)) return false;
      }
      if (n->has_max) {
        uint32_t opt_count = n->max_rep - n->min_rep;
        for (uint32_t r = 0U; r < opt_count; r++) {
          uint32_t split_pc = 0U;
          uint32_t enter_pc = 0U;
          if (!emit_alloc(e, FEMU_RE2_OP_SPLIT, &split_pc)) return false;
          if (!emit_alloc(e, FEMU_RE2_OP_EPS_ENTER, &enter_pc)) return false;
          if (!emit_ast(e, n->left)) return false;
          uint32_t guard_pc = 0U;
          if (!emit_alloc(e, FEMU_RE2_OP_EPS_GUARD, &guard_pc)) return false;
          uint32_t end_pc = e->count;
          e->insts[enter_pc].aux = (uint16_t)guard_pc;
          e->insts[enter_pc].out = enter_pc + 1U;
          e->insts[guard_pc].out = end_pc;
          if (n->greedy) {
            e->insts[split_pc].out = enter_pc;
            e->insts[split_pc].out1 = end_pc;
          } else {
            e->insts[split_pc].out = end_pc;
            e->insts[split_pc].out1 = enter_pc;
          }
        }
      } else {
        uint32_t split_pc = 0U;
        if (!emit_alloc(e, FEMU_RE2_OP_SPLIT, &split_pc)) return false;
        uint32_t body_start = e->count;
        if (!emit_ast(e, n->left)) return false;
        uint32_t jmp_pc = 0U;
        if (!emit_alloc(e, FEMU_RE2_OP_JMP, &jmp_pc)) return false;
        uint32_t end_pc = e->count;
        e->insts[jmp_pc].out = split_pc;
        if (n->greedy) {
          e->insts[split_pc].out = body_start;
          e->insts[split_pc].out1 = end_pc;
        } else {
          e->insts[split_pc].out = end_pc;
          e->insts[split_pc].out1 = body_start;
        }
      }
      return true;
    }
  }
  return false;
}

femu_re2_err_t femu_re2_compile_into(femu_slice_t pattern,
                                     femu_re2_inst_t *inst_buf,
                                     uint32_t inst_cap,
                                     femu_re2_class_t *class_buf,
                                     uint32_t class_cap,
                                     femu_re2_prog_t *out_prog) {
  if (out_prog == NULL || inst_buf == NULL || inst_cap == 0U ||
      (pattern.len > 0U && pattern.ptr == NULL)) {
    return FEMU_RE2_ERR_SYNTAX;
  }
  memset(out_prog, 0, sizeof(*out_prog));
  if (pattern.len > FEMU_RE2_MAX_PATTERN_BYTES) {
    return FEMU_RE2_ERR_PATTERN_TOO_LONG;
  }
  if (pattern.len > 0U && !femu_utf8_validate(pattern.ptr, pattern.len)) {
    return FEMU_RE2_ERR_INVALID_UTF8;
  }

  /* Decode UTF-8 pattern and expand `\Q...\E` quoted literals (`<= 2 * 2048` codepoints) */
  uint32_t small_raw_cps[32];
  uint32_t small_exp_cps[66];
  uint32_t *raw_cps = small_raw_cps;
  uint32_t *exp_cps = small_exp_cps;
  bool heap_cps_bufs = false;
  if (pattern.len > 32U) {
    raw_cps = (uint32_t *)malloc(FEMU_RE2_MAX_PATTERN_BYTES * sizeof(uint32_t));
    exp_cps = (uint32_t *)malloc((FEMU_RE2_MAX_PATTERN_BYTES * 2U + 2U) * sizeof(uint32_t));
    if (raw_cps == NULL || exp_cps == NULL) {
      free(raw_cps);
      free(exp_cps);
      return FEMU_RE2_ERR_OOM;
    }
    heap_cps_bufs = true;
  }

  size_t raw_len = 0U;
  size_t at = 0U;
  while (at < pattern.len) {
    size_t w = femu_utf8_step(pattern.ptr, pattern.len, at);
    if (w == 0U) {
      if (heap_cps_bufs) {
        free(raw_cps);
        free(exp_cps);
      }
      return FEMU_RE2_ERR_INVALID_UTF8;
    }
    raw_cps[raw_len++] = decode_utf8_cp(pattern.ptr + at, w);
    at += w;
  }

  size_t exp_len = 0U;
  bool quoting = false;
  size_t idx = 0U;
  while (idx < raw_len) {
    uint32_t c = raw_cps[idx];
    if (quoting) {
      if (c == '\\' && idx + 1U < raw_len && raw_cps[idx + 1U] == 'E') {
        quoting = false;
        idx += 2U;
        continue;
      }
      if (is_ascii_punct_cp(c)) {
        exp_cps[exp_len++] = '\\';
      }
      exp_cps[exp_len++] = c;
      idx++;
    } else {
      if (c == '\\' && idx + 1U < raw_len) {
        if (raw_cps[idx + 1U] == 'Q') {
          quoting = true;
          idx += 2U;
          continue;
        }
        exp_cps[exp_len++] = c;
        exp_cps[exp_len++] = raw_cps[idx + 1U];
        idx += 2U;
        continue;
      }
      exp_cps[exp_len++] = c;
      idx++;
    }
  }

  femu_re2_err_t nest_err = check_pattern_nesting_cps(exp_cps, exp_len);
  if (nest_err != FEMU_RE2_OK) {
    if (heap_cps_bufs) {
      free(raw_cps);
      free(exp_cps);
    }
    return nest_err;
  }

  re2_ast_node_t small_ast_pool[64];
  re2_ast_node_t *ast_pool = small_ast_pool;
  uint32_t ast_cap = 64U;
  bool heap_ast = false;
  if (exp_len > 24U) {
    ast_pool = (re2_ast_node_t *)malloc(RE2_MAX_AST_NODES * sizeof(re2_ast_node_t));
    if (ast_pool == NULL) {
      if (heap_cps_bufs) {
        free(raw_cps);
        free(exp_cps);
      }
      return FEMU_RE2_ERR_OOM;
    }
    ast_cap = RE2_MAX_AST_NODES;
    heap_ast = true;
  }

  re2_parser_t p;
  memset(&p, 0, sizeof(p));
  p.cps = exp_cps;
  p.len = exp_len;
  p.class_buf = class_buf;
  p.class_cap = class_cap;
  p.ast_pool = ast_pool;
  p.ast_cap = ast_cap;

  re2_ast_node_t *root = parse_alt(&p);
  if (root == NULL) {
    if (heap_ast) free(ast_pool);
    if (heap_cps_bufs) {
      free(raw_cps);
      free(exp_cps);
    }
    return p.err != FEMU_RE2_OK ? p.err : FEMU_RE2_ERR_SYNTAX;
  }
  if (p.pos < p.len) {
    if (heap_ast) free(ast_pool);
    if (heap_cps_bufs) {
      free(raw_cps);
      free(exp_cps);
    }
    return FEMU_RE2_ERR_SYNTAX;
  }
  if (heap_cps_bufs) {
    free(raw_cps);
    free(exp_cps);
  }

  re2_emitter_t em;
  memset(&em, 0, sizeof(em));
  em.insts = inst_buf;
  em.cap = inst_cap;

  bool ok = emit_ast(&em, root);
  uint32_t match_pc = 0U;
  if (ok) {
    ok = emit_alloc(&em, FEMU_RE2_OP_MATCH, &match_pc);
  }
  if (heap_ast) free(ast_pool);
  if (!ok) {
    return em.err != FEMU_RE2_OK ? em.err : FEMU_RE2_ERR_STATE_LIMIT;
  }
  inst_buf[match_pc].out = match_pc;

  out_prog->num_states = em.count;
  out_prog->start_pc = 0U;
  out_prog->num_groups = p.groups <= FEMU_RE2_MAX_GROUPS ? p.groups : FEMU_RE2_MAX_GROUPS;
  out_prog->heap_owned = false;
  out_prog->insts = inst_buf;
  out_prog->num_classes = p.class_count;
  out_prog->classes = class_buf;
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_compile(femu_slice_t pattern, femu_re2_prog_t *out_prog) {
  if (out_prog == NULL) return FEMU_RE2_ERR_SYNTAX;
  memset(out_prog, 0, sizeof(*out_prog));

  femu_re2_inst_t *inst_tmp =
      (femu_re2_inst_t *)malloc(FEMU_RE2_MAX_STATES * sizeof(femu_re2_inst_t));
  femu_re2_class_t *cls_tmp =
      (femu_re2_class_t *)malloc(FEMU_RE2_MAX_CLASSES * sizeof(femu_re2_class_t));
  if (inst_tmp == NULL || cls_tmp == NULL) {
    free(inst_tmp);
    free(cls_tmp);
    return FEMU_RE2_ERR_OOM;
  }

  femu_re2_prog_t tmp;
  femu_re2_err_t err = femu_re2_compile_into(
      pattern, inst_tmp, FEMU_RE2_MAX_STATES, cls_tmp, FEMU_RE2_MAX_CLASSES, &tmp);
  if (err != FEMU_RE2_OK) {
    free(inst_tmp);
    free(cls_tmp);
    return err;
  }

  femu_re2_inst_t *shrunk_inst =
      (femu_re2_inst_t *)malloc(tmp.num_states * sizeof(femu_re2_inst_t));
  femu_re2_class_t *shrunk_cls = NULL;
  if (tmp.num_classes > 0U) {
    shrunk_cls = (femu_re2_class_t *)malloc(tmp.num_classes * sizeof(femu_re2_class_t));
  }
  if (shrunk_inst == NULL || (tmp.num_classes > 0U && shrunk_cls == NULL)) {
    free(shrunk_inst);
    free(shrunk_cls);
    free(inst_tmp);
    free(cls_tmp);
    return FEMU_RE2_ERR_OOM;
  }
  memcpy(shrunk_inst, inst_tmp, tmp.num_states * sizeof(femu_re2_inst_t));
  if (tmp.num_classes > 0U) {
    memcpy(shrunk_cls, cls_tmp, tmp.num_classes * sizeof(femu_re2_class_t));
  }
  free(inst_tmp);
  free(cls_tmp);

  *out_prog = tmp;
  out_prog->heap_owned = true;
  out_prog->insts = shrunk_inst;
  out_prog->classes = shrunk_cls;
  return FEMU_RE2_OK;
}

void femu_re2_destroy(femu_re2_prog_t *prog) {
  if (prog == NULL) return;
  if (prog->heap_owned) {
    free(prog->insts);
    free(prog->classes);
  }
  memset(prog, 0, sizeof(*prog));
}

/* --- Linear-Time PikeVM / Thompson Sparse-Set Executor --- */

enum {
  DFS_EXPLORE = 0,
  DFS_RESTORE_CAP = 1,
  DFS_RESTORE_EPS = 2
};

static bool eval_assertion(uint16_t kind,
                           const uint32_t *cps,
                           size_t cp_len,
                           size_t pos) {
  bool has_before = (pos > 0U);
  bool has_after = (pos < cp_len);
  uint32_t before = has_before ? cps[pos - 1U] : 0U;
  uint32_t after = has_after ? cps[pos] : 0U;
  switch (kind) {
    case FEMU_RE2_ASSERT_TEXT_START:
      return !has_before;
    case FEMU_RE2_ASSERT_TEXT_END:
      return !has_after;
    case FEMU_RE2_ASSERT_LINE_START:
      return !has_before || before == '\n';
    case FEMU_RE2_ASSERT_LINE_END:
      return !has_after || after == '\n';
    case FEMU_RE2_ASSERT_WORD_BOUNDARY: {
      bool wb = has_before && before < 128U && FemuRe2Spec_re2_is_word_byte((uint8_t)before);
      bool wa = has_after && after < 128U && FemuRe2Spec_re2_is_word_byte((uint8_t)after);
      return FemuRe2Spec_re2_is_word_boundary(wb, wa);
    }
    case FEMU_RE2_ASSERT_NOT_WORD_BOUNDARY: {
      bool wb = has_before && before < 128U && FemuRe2Spec_re2_is_word_byte((uint8_t)before);
      bool wa = has_after && after < 128U && FemuRe2Spec_re2_is_word_byte((uint8_t)after);
      return !FemuRe2Spec_re2_is_word_boundary(wb, wa);
    }
    default:
      return false;
  }
}

/* Iterative DFS epsilon-closure adding consuming states to `out_list` in strict priority order.
 * Uses Pulse-extracted `FemuRe2Spec_re2_sparse_add` so each NFA state is explored at most once
 * per input position `pos` (`O(|N|)` per step). */
static uint32_t add_thread_eps(const femu_re2_prog_t *prog,
                               femu_re2_scratch_t *sc,
                               uint32_t *out_list,
                               uint32_t out_count,
                               int32_t *out_caps,
                               uint32_t num_slots,
                               uint32_t entry_pc,
                               int32_t *working_caps,
                               uint32_t *vis_count_io,
                               uint32_t gen,
                               const uint32_t *cps,
                               size_t cp_len,
                               size_t pos) {
  uint32_t sp = 0U;
  uint32_t max_stack = sc->cap_states * 3U;
  sc->dfs_kind[sp] = DFS_EXPLORE;
  sc->dfs_pc[sp] = entry_pc;
  sp++;

  while (sp > 0U) {
    sp--;
    uint8_t kind = sc->dfs_kind[sp];
    if (kind == DFS_RESTORE_CAP) {
      working_caps[sc->dfs_slot[sp]] = sc->dfs_val[sp];
      continue;
    }
    if (kind == DFS_RESTORE_EPS) {
      sc->eps_blocked[sc->dfs_slot[sp]] = 0U;
      continue;
    }

    uint32_t pc = sc->dfs_pc[sp];
    if (pc >= prog->num_states) continue;

    uint32_t prev_vis = *vis_count_io;
    uint32_t next_vis = FemuRe2Spec_re2_sparse_add(
        sc->visited_dense, sc->visited_sparse, prog->num_states, prev_vis, pc, gen);
    if (next_vis == prev_vis) {
      continue;
    }
    *vis_count_io = next_vis;

    const femu_re2_inst_t *inst = &prog->insts[pc];
    switch (inst->op) {
      case FEMU_RE2_OP_JMP:
        if (sp < max_stack) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      case FEMU_RE2_OP_SPLIT:
        /* Push `out1` first so `out` (higher priority) is popped and explored first */
        if (sp + 2U <= max_stack) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out1;
          sp++;
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      case FEMU_RE2_OP_SAVE: {
        uint32_t slot = inst->aux;
        if (slot < num_slots && sp + 2U <= max_stack) {
          sc->dfs_kind[sp] = DFS_RESTORE_CAP;
          sc->dfs_slot[sp] = slot;
          sc->dfs_val[sp] = working_caps[slot];
          sp++;
          working_caps[slot] = (int32_t)pos;
        }
        if (sp < max_stack) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      }
      case FEMU_RE2_OP_EPS_ENTER: {
        uint32_t gpc = inst->aux;
        if (gpc < prog->num_states && sp + 2U <= max_stack) {
          sc->dfs_kind[sp] = DFS_RESTORE_EPS;
          sc->dfs_slot[sp] = gpc;
          sp++;
          sc->eps_blocked[gpc] = 1U;
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      }
      case FEMU_RE2_OP_EPS_GUARD:
        if (sc->eps_blocked[pc] == 0U && sp < max_stack) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      case FEMU_RE2_OP_ASSERT:
        if (eval_assertion(inst->aux, cps, cp_len, pos) && sp < max_stack) {
          sc->dfs_kind[sp] = DFS_EXPLORE;
          sc->dfs_pc[sp] = inst->out;
          sp++;
        }
        break;
      case FEMU_RE2_OP_CHAR:
      case FEMU_RE2_OP_ANY:
      case FEMU_RE2_OP_CLASS:
      case FEMU_RE2_OP_MATCH:
        if (out_count < prog->num_states) {
          out_list[out_count] = pc;
          if (num_slots > 0U && out_caps != NULL) {
            memcpy(&out_caps[(size_t)out_count * num_slots],
                   working_caps,
                   (size_t)num_slots * sizeof(int32_t));
          }
          out_count++;
        }
        break;
      default:
        break;
    }
  }
  return out_count;
}

static bool inst_consumes_cp(const femu_re2_prog_t *prog,
                             const femu_re2_inst_t *inst,
                             uint32_t cp) {
  bool icase = (inst->flags & FEMU_RE2_FLAG_ICASE) != 0U;
  bool dot_all = (inst->flags & FEMU_RE2_FLAG_DOT_ALL) != 0U;
  switch (inst->op) {
    case FEMU_RE2_OP_CHAR:
      return cp_equals_folded(cp, inst->cp, icase);
    case FEMU_RE2_OP_ANY:
      return dot_all || cp != '\n';
    case FEMU_RE2_OP_CLASS:
      return inst->aux < prog->num_classes && eval_class_match(&prog->classes[inst->aux], cp);
    default:
      return false;
  }
}

static bool alloc_heap_scratch(uint32_t num_states, uint32_t num_slots, femu_re2_scratch_t *sc) {
  memset(sc, 0, sizeof(*sc));
  sc->cap_states = num_states;
  sc->visited_dense = (uint32_t *)calloc(num_states, sizeof(uint32_t));
  sc->visited_sparse = (uint32_t *)malloc(num_states * sizeof(uint32_t));
  sc->clist = (uint32_t *)malloc(num_states * sizeof(uint32_t));
  sc->nlist = (uint32_t *)malloc(num_states * sizeof(uint32_t));
  sc->dfs_pc = (uint32_t *)malloc((size_t)num_states * 3U * sizeof(uint32_t));
  sc->dfs_kind = (uint8_t *)malloc((size_t)num_states * 3U * sizeof(uint8_t));
  sc->dfs_slot = (uint32_t *)malloc((size_t)num_states * 3U * sizeof(uint32_t));
  sc->dfs_val = (int32_t *)malloc((size_t)num_states * 3U * sizeof(int32_t));
  sc->eps_blocked = (uint8_t *)calloc(num_states, sizeof(uint8_t));
  if (num_slots > 0U) {
    sc->cur_caps = (int32_t *)malloc((size_t)num_states * num_slots * sizeof(int32_t));
    sc->next_caps = (int32_t *)malloc((size_t)num_states * num_slots * sizeof(int32_t));
  }
  if (sc->visited_dense == NULL || sc->visited_sparse == NULL || sc->clist == NULL ||
      sc->nlist == NULL || sc->dfs_pc == NULL || sc->dfs_kind == NULL || sc->dfs_slot == NULL ||
      sc->dfs_val == NULL || sc->eps_blocked == NULL ||
      (num_slots > 0U && (sc->cur_caps == NULL || sc->next_caps == NULL))) {
    free(sc->visited_dense);
    free(sc->visited_sparse);
    free(sc->clist);
    free(sc->nlist);
    free(sc->dfs_pc);
    free(sc->dfs_kind);
    free(sc->dfs_slot);
    free(sc->dfs_val);
    free(sc->eps_blocked);
    free(sc->cur_caps);
    free(sc->next_caps);
    memset(sc, 0, sizeof(*sc));
    return false;
  }
  return true;
}

static void free_heap_scratch(femu_re2_scratch_t *sc) {
  free(sc->visited_dense);
  free(sc->visited_sparse);
  free(sc->clist);
  free(sc->nlist);
  free(sc->dfs_pc);
  free(sc->dfs_kind);
  free(sc->dfs_slot);
  free(sc->dfs_val);
  free(sc->eps_blocked);
  free(sc->cur_caps);
  free(sc->next_caps);
  memset(sc, 0, sizeof(*sc));
}

/* Run PikeVM anchored at `start_pos`.
 * If `require_full_end` is true (`is_full_match`), only accepts `OP_MATCH` at `pos == cp_len`.
 * Otherwise (`replace_all` / `split`), returns the leftmost-first / greedy-or-lazy match starting
 * at `start_pos`. */
static bool run_pikevm_at(const femu_re2_prog_t *prog,
                          femu_re2_scratch_t *sc,
                          const uint32_t *cps,
                          size_t cp_len,
                          size_t start_pos,
                          bool require_full_end,
                          uint32_t *gen_io,
                          size_t *out_end,
                          int32_t *out_best_caps,
                          uint32_t num_slots) {
  int32_t init_caps[FEMU_RE2_MAX_CAPTURE_SLOTS];
  for (uint32_t i = 0U; i < num_slots; i++) {
    init_caps[i] = -1;
  }

  memset(sc->visited_dense, 0, (size_t)prog->num_states * sizeof(uint32_t));
  memset(sc->eps_blocked, 0, (size_t)prog->num_states * sizeof(uint8_t));
  uint32_t gen = 1U;
  (void)gen_io;

  uint32_t vis_cnt = 0U;
  uint32_t ccount = add_thread_eps(prog,
                                   sc,
                                   sc->clist,
                                   0U,
                                   sc->cur_caps,
                                   num_slots,
                                   prog->start_pc,
                                   init_caps,
                                   &vis_cnt,
                                   gen++,
                                   cps,
                                   cp_len,
                                   start_pos);

  bool matched = false;
  size_t best_end = start_pos;

  for (size_t pos = start_pos; pos <= cp_len; pos++) {
    if (ccount == 0U) {
      break;
    }

    uint32_t ncount = 0U;
    uint32_t step_vis = 0U;
    uint32_t step_gen = gen++;

    for (uint32_t ti = 0U; ti < ccount; ti++) {
      uint32_t pc = sc->clist[ti];
      const femu_re2_inst_t *inst = &prog->insts[pc];
      if (inst->op == FEMU_RE2_OP_MATCH) {
        if (require_full_end) {
          if (pos == cp_len) {
            best_end = pos;
            if (num_slots > 0U && out_best_caps != NULL) {
              memcpy(out_best_caps,
                     &sc->cur_caps[(size_t)ti * num_slots],
                     (size_t)num_slots * sizeof(int32_t));
            }
            *out_end = best_end;
            return true;
          }
          continue;
        } else {
          matched = true;
          best_end = pos;
          if (num_slots > 0U && out_best_caps != NULL) {
            memcpy(out_best_caps,
                   &sc->cur_caps[(size_t)ti * num_slots],
                   (size_t)num_slots * sizeof(int32_t));
          }
          /* Cut off all lower-priority threads at `pos`; higher-priority threads `0..ti-1` already advanced */
          break;
        }
      }

      if (pos < cp_len && inst_consumes_cp(prog, inst, cps[pos])) {
        int32_t thread_caps[FEMU_RE2_MAX_CAPTURE_SLOTS];
        if (num_slots > 0U) {
          memcpy(thread_caps,
                 &sc->cur_caps[(size_t)ti * num_slots],
                 (size_t)num_slots * sizeof(int32_t));
        }
        ncount = add_thread_eps(prog,
                                sc,
                                sc->nlist,
                                ncount,
                                sc->next_caps,
                                num_slots,
                                inst->out,
                                thread_caps,
                                &step_vis,
                                step_gen,
                                cps,
                                cp_len,
                                pos + 1U);
      }
    }

    uint32_t *tmp_list = sc->clist;
    sc->clist = sc->nlist;
    sc->nlist = tmp_list;

    int32_t *tmp_caps = sc->cur_caps;
    sc->cur_caps = sc->next_caps;
    sc->next_caps = tmp_caps;

    ccount = ncount;
  }

  *out_end = best_end;
  return matched;
}

static femu_re2_err_t decode_text_cps(femu_slice_t text,
                                      uint32_t **out_cps,
                                      size_t **out_byte_offs,
                                      size_t *out_cp_len) {
  if (text.len > 0U && !femu_utf8_validate(text.ptr, text.len)) {
    return FEMU_RE2_ERR_INVALID_UTF8;
  }
  uint32_t *cps = (uint32_t *)malloc((text.len + 1U) * sizeof(uint32_t));
  size_t *offs = (size_t *)malloc((text.len + 2U) * sizeof(size_t));
  if (cps == NULL || offs == NULL) {
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }
  size_t cp_len = 0U;
  size_t at = 0U;
  while (at < text.len) {
    size_t w = femu_utf8_step(text.ptr, text.len, at);
    if (w == 0U) {
      free(cps);
      free(offs);
      return FEMU_RE2_ERR_INVALID_UTF8;
    }
    offs[cp_len] = at;
    cps[cp_len] = decode_utf8_cp(text.ptr + at, w);
    cp_len++;
    at += w;
  }
  offs[cp_len] = text.len;
  *out_cps = cps;
  *out_byte_offs = offs;
  *out_cp_len = cp_len;
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_is_full_match_with_scratch(const femu_re2_prog_t *prog,
                                                   femu_slice_t text,
                                                   femu_re2_scratch_t *scratch,
                                                   bool *out_matched) {
  if (prog == NULL || scratch == NULL || out_matched == NULL ||
      scratch->cap_states < prog->num_states ||
      (text.len > 0U && text.ptr == NULL)) {
    return FEMU_RE2_ERR_SYNTAX;
  }
  *out_matched = false;
  if (text.len > 0U && !femu_utf8_validate(text.ptr, text.len)) {
    return FEMU_RE2_ERR_INVALID_UTF8;
  }

#ifndef FEMU_RE2_SMALL_STACK_CPS
#define FEMU_RE2_SMALL_STACK_CPS 64U
#endif
  /* Fast stack path for short strings (including CBMC harnesses — zero heap allocations!) */
  uint32_t stack_cps[FEMU_RE2_SMALL_STACK_CPS] = {0};
  uint32_t *cps = stack_cps;
  bool heap_cps = false;
  if (text.len > FEMU_RE2_SMALL_STACK_CPS) {
    cps = (uint32_t *)malloc((text.len + 1U) * sizeof(uint32_t));
    if (cps == NULL) return FEMU_RE2_ERR_OOM;
    heap_cps = true;
  }
  size_t cp_len = 0U;
  size_t at = 0U;
  while (at < text.len) {
    size_t w = femu_utf8_step(text.ptr, text.len, at);
    if (w == 0U) {
      if (heap_cps) free(cps);
      return FEMU_RE2_ERR_INVALID_UTF8;
    }
    cps[cp_len++] = decode_utf8_cp(text.ptr + at, w);
    at += w;
  }

  size_t end_pos = 0U;
  uint32_t gen = 1U;
  *out_matched =
      run_pikevm_at(prog, scratch, cps, cp_len, 0U, true, &gen, &end_pos, NULL, 0U);
  if (heap_cps) free(cps);
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_is_full_match(const femu_re2_prog_t *prog,
                                      femu_slice_t text,
                                      bool *out_matched) {
  if (prog == NULL || out_matched == NULL) return FEMU_RE2_ERR_SYNTAX;
  femu_re2_scratch_t sc;
  if (!alloc_heap_scratch(prog->num_states, 0U, &sc)) {
    return FEMU_RE2_ERR_OOM;
  }
  femu_re2_err_t err = femu_re2_is_full_match_with_scratch(prog, text, &sc, out_matched);
  free_heap_scratch(&sc);
  return err;
}

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} re2_dyn_buf_t;

static bool dyn_buf_append(re2_dyn_buf_t *b, const uint8_t *src, size_t n) {
  if (n == 0U) return true;
  if (n > SIZE_MAX - b->len) return false;
  size_t need = b->len + n;
  if (need > b->cap) {
    size_t ncap = b->cap == 0U ? 64U : b->cap;
    while (ncap < need) {
      if (ncap > SIZE_MAX / 2U) {
        ncap = need;
        break;
      }
      ncap *= 2U;
    }
    uint8_t *nbuf = (uint8_t *)realloc(b->buf, ncap);
    if (nbuf == NULL) return false;
    b->buf = nbuf;
    b->cap = ncap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  return true;
}

static bool expand_replacement(re2_dyn_buf_t *out,
                               femu_slice_t rep,
                               femu_slice_t text,
                               const size_t *byte_offs,
                               size_t start_cp,
                               size_t end_cp,
                               const int32_t *caps,
                               uint32_t num_groups) {
  size_t i = 0U;
  while (i < rep.len) {
    if (rep.ptr[i] != '$') {
      if (!dyn_buf_append(out, &rep.ptr[i], 1U)) return false;
      i++;
      continue;
    }
    i++;
    if (i < rep.len && rep.ptr[i] == '$') {
      uint8_t dollar = '$';
      if (!dyn_buf_append(out, &dollar, 1U)) return false;
      i++;
    } else if (i < rep.len && rep.ptr[i] >= '0' && rep.ptr[i] <= '9') {
      uint64_t n = 0ULL;
      while (i < rep.len && rep.ptr[i] >= '0' && rep.ptr[i] <= '9') {
        if (n <= 1000ULL) {
          n = n * 10ULL + (uint64_t)(rep.ptr[i] - '0');
        }
        i++;
      }
      if (n == 0ULL) {
        size_t b0 = byte_offs[start_cp];
        size_t b1 = byte_offs[end_cp];
        if (!dyn_buf_append(out, text.ptr + b0, b1 - b0)) return false;
      } else if (n <= (uint64_t)num_groups) {
        int32_t c0 = caps[2U * (uint32_t)n];
        int32_t c1 = caps[2U * (uint32_t)n + 1U];
        if (c0 >= 0 && c1 >= c0) {
          size_t b0 = byte_offs[(size_t)c0];
          size_t b1 = byte_offs[(size_t)c1];
          if (!dyn_buf_append(out, text.ptr + b0, b1 - b0)) return false;
        }
      }
    } else {
      uint8_t dollar = '$';
      if (!dyn_buf_append(out, &dollar, 1U)) return false;
    }
  }
  return true;
}

bool femu_re2_find_from(const femu_re2_prog_t *prog, femu_slice_t text, size_t start_byte,
                        femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U]) {
  if (!prog || !groups || prog->num_groups > FEMU_RE2_MAX_GROUPS || start_byte > text.len) return false;
  uint32_t *cps = NULL;
  size_t *offs = NULL;
  size_t cp_len = 0U;
  femu_re2_err_t derr = decode_text_cps(text, &cps, &offs, &cp_len);
  if (derr != FEMU_RE2_OK) return false;

  uint32_t num_slots = 2U * (prog->num_groups + 1U);
  femu_re2_scratch_t sc;
  if (!alloc_heap_scratch(prog->num_states, num_slots, &sc)) {
    free(cps);
    free(offs);
    return false;
  }

  bool found = false;
  uint32_t gen = 1U;
  for (size_t i = 0; i <= cp_len; i++) {
    if (offs[i] < start_byte) continue;
    int32_t caps[FEMU_RE2_MAX_CAPTURE_SLOTS];
    for (uint32_t k = 0; k < num_slots; k++) caps[k] = -1;
    size_t end = i;
    if (!run_pikevm_at(prog, &sc, cps, cp_len, i, false, &gen, &end, caps, num_slots)) continue;
    groups[0] = femu_slice_from_bytes(text.ptr ? text.ptr + offs[i] : NULL, offs[end] - offs[i]);
    for (uint32_t k = 1; k <= prog->num_groups; k++) {
      int32_t lo = caps[2*k], hi = caps[2*k+1];
      if (lo >= 0 && hi >= lo && (size_t)hi <= cp_len && text.ptr)
        groups[k] = femu_slice_from_bytes(text.ptr + offs[lo], offs[hi] - offs[lo]);
    }
    found = true;
    break;
  }
  free_heap_scratch(&sc);
  free(offs);
  free(cps);
  return found;
}

bool femu_re2_find(const femu_re2_prog_t *prog, femu_slice_t text,
                   femu_slice_t groups[FEMU_RE2_MAX_GROUPS + 1U]) {
  return femu_re2_find_from(prog, text, 0U, groups);
}

femu_re2_err_t femu_re2_replace_all(const femu_re2_prog_t *prog,
                                    femu_slice_t text,
                                    femu_slice_t replacement,
                                    femu_arena_t *arena,
                                    femu_slice_t *out_result) {
  if (prog == NULL || arena == NULL || out_result == NULL ||
      (text.len > 0U && text.ptr == NULL) ||
      (replacement.len > 0U && replacement.ptr == NULL)) {
    return FEMU_RE2_ERR_SYNTAX;
  }
  *out_result = femu_slice_from_bytes(NULL, 0U);
  if (replacement.len > 0U && !femu_utf8_validate(replacement.ptr, replacement.len)) {
    return FEMU_RE2_ERR_INVALID_UTF8;
  }

  uint32_t *cps = NULL;
  size_t *offs = NULL;
  size_t cp_len = 0U;
  femu_re2_err_t derr = decode_text_cps(text, &cps, &offs, &cp_len);
  if (derr != FEMU_RE2_OK) return derr;

  uint32_t num_slots = 2U * (prog->num_groups + 1U);
  femu_re2_scratch_t sc;
  if (!alloc_heap_scratch(prog->num_states, num_slots, &sc)) {
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }

  re2_dyn_buf_t out = {NULL, 0U, 0U};
  size_t i = 0U;
  uint32_t gen = 1U;
  bool ok = true;

  while (i <= cp_len) {
    int32_t best_caps[FEMU_RE2_MAX_CAPTURE_SLOTS];
    for (uint32_t k = 0U; k < num_slots; k++) best_caps[k] = -1;
    size_t end_cp = i;
    bool found = run_pikevm_at(
        prog, &sc, cps, cp_len, i, false, &gen, &end_cp, best_caps, num_slots);
    if (found && end_cp > i) {
      if (!expand_replacement(&out, replacement, text, offs, i, end_cp, best_caps, prog->num_groups)) {
        ok = false;
        break;
      }
      i = end_cp;
    } else if (found) {
      /* Empty match: emit replacement and advance one codepoint (`regex.rs:1123`) */
      if (!expand_replacement(&out, replacement, text, offs, i, end_cp, best_caps, prog->num_groups)) {
        ok = false;
        break;
      }
      if (i < cp_len) {
        size_t b0 = offs[i];
        size_t b1 = offs[i + 1U];
        if (!dyn_buf_append(&out, text.ptr + b0, b1 - b0)) {
          ok = false;
          break;
        }
      }
      i++;
    } else {
      if (i < cp_len) {
        size_t b0 = offs[i];
        size_t b1 = offs[i + 1U];
        if (!dyn_buf_append(&out, text.ptr + b0, b1 - b0)) {
          ok = false;
          break;
        }
      }
      i++;
    }
  }

  free_heap_scratch(&sc);
  free(cps);
  free(offs);

  if (!ok) {
    free(out.buf);
    return FEMU_RE2_ERR_OOM;
  }

  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, out.len == 0U ? 1U : out.len);
  if (dst == NULL) {
    free(out.buf);
    return FEMU_RE2_ERR_OOM;
  }
  if (out.len > 0U) {
    memcpy(dst, out.buf, out.len);
  }
  free(out.buf);
  (void)encode_utf8_cp;
  *out_result = femu_slice_from_bytes(dst, out.len);
  return FEMU_RE2_OK;
}

femu_re2_err_t femu_re2_split(const femu_re2_prog_t *prog,
                              femu_slice_t text,
                              femu_arena_t *arena,
                              femu_slice_t **out_parts,
                              size_t *out_count) {
  if (prog == NULL || arena == NULL || out_parts == NULL || out_count == NULL ||
      (text.len > 0U && text.ptr == NULL)) {
    return FEMU_RE2_ERR_SYNTAX;
  }
  *out_parts = NULL;
  *out_count = 0U;

  uint32_t *cps = NULL;
  size_t *offs = NULL;
  size_t cp_len = 0U;
  femu_re2_err_t derr = decode_text_cps(text, &cps, &offs, &cp_len);
  if (derr != FEMU_RE2_OK) return derr;

  femu_re2_scratch_t sc;
  if (!alloc_heap_scratch(prog->num_states, 0U, &sc)) {
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }

  femu_slice_t *parts = (femu_slice_t *)malloc((cp_len + 2U) * sizeof(femu_slice_t));
  if (parts == NULL) {
    free_heap_scratch(&sc);
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }

  size_t part_count = 0U;
  size_t last = 0U;
  size_t at = 0U;
  uint32_t gen = 1U;
  bool cut_pair = false;

  while (at <= cp_len) {
    size_t end_cp = at;
    bool found = run_pikevm_at(prog, &sc, cps, cp_len, at, false, &gen, &end_cp, NULL, 0U);
    if (!found) {
      at++;
      continue;
    }
    size_t b0 = offs[last];
    size_t b1 = offs[at];
    parts[part_count++] = femu_slice_from_bytes(text.ptr + b0, b1 - b0);
    last = end_cp;
    if (end_cp > at) {
      at = end_cp;
    } else {
      if (at < cp_len && cps[at] > 0xFFFFU) {
        /* Empty match immediately before supplementary char cuts surrogate pair (`eval.rs:5431`) */
        cut_pair = true;
        break;
      }
      at++;
    }
  }

  if (cut_pair) {
    free(parts);
    free_heap_scratch(&sc);
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_CUT_SURROGATE_PAIR;
  }

  parts[part_count++] =
      femu_slice_from_bytes(text.ptr + offs[last], offs[cp_len] - offs[last]);
  while (part_count > 0U && parts[part_count - 1U].len == 0U) {
    part_count--;
  }
  if (part_count == 0U) {
    parts[part_count++] = femu_slice_from_bytes(text.ptr, 0U);
  }

  femu_slice_t *arena_parts = (femu_slice_t *)femu_arena_alloc(arena, part_count * sizeof(femu_slice_t));
  if (arena_parts == NULL) {
    free(parts);
    free_heap_scratch(&sc);
    free(cps);
    free(offs);
    return FEMU_RE2_ERR_OOM;
  }
  for (size_t k = 0U; k < part_count; k++) {
    if (parts[k].len == 0U) {
      arena_parts[k] = femu_slice_from_bytes((const uint8_t *)"", 0U);
    } else {
      uint8_t *cp_buf = (uint8_t *)femu_arena_alloc(arena, parts[k].len);
      if (cp_buf == NULL) {
        free(parts);
        free_heap_scratch(&sc);
        free(cps);
        free(offs);
        return FEMU_RE2_ERR_OOM;
      }
      memcpy(cp_buf, parts[k].ptr, parts[k].len);
      arena_parts[k] = femu_slice_from_bytes(cp_buf, parts[k].len);
    }
  }

  free(parts);
  free_heap_scratch(&sc);
  free(cps);
  free(offs);

  *out_parts = arena_parts;
  *out_count = part_count;
  return FEMU_RE2_OK;
}

#endif /* C2PULSE */
