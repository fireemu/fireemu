#ifndef FEMU_AUTH_WIDGET_ESCAPE_H
#define FEMU_AUTH_WIDGET_ESCAPE_H

#include "femu_auth_text_out.h"

/* HTML text nodes use the five named escapes below. Every other byte is copied unchanged. */
static inline size_t femu_auth_widget_entity(uint8_t c, _array uint8_t *out)
  _requires(out._length == 6)
  _ensures(out._length == 6 && return > 0 && return <= 6)
  _ensures(c == 38 ==> (return == 5 && out[0] == 38 && out[1] == 97 && out[2] == 109 && out[3] == 112 && out[4] == 59))
  _ensures(c == 60 ==> (return == 4 && out[0] == 38 && out[1] == 108 && out[2] == 116 && out[3] == 59))
  _ensures(c == 62 ==> (return == 4 && out[0] == 38 && out[1] == 103 && out[2] == 116 && out[3] == 59))
  _ensures(c == 34 ==> (return == 6 && out[0] == 38 && out[1] == 113 && out[2] == 117 && out[3] == 111 && out[4] == 116 && out[5] == 59))
  _ensures(c == 39 ==> (return == 5 && out[0] == 38 && out[1] == 35 && out[2] == 51 && out[3] == 57 && out[4] == 59))
  _ensures((c != 38 && c != 60 && c != 62 && c != 34 && c != 39) ==> (return == 1 && out[0] == c))
{
  uint32_t entity = femu_auth_html_escape(c);
  if (entity == 0U) {
    out[0] = c;
    return 1U;
  }
  out[0] = '&';
  if (entity == 2U || entity == 3U) {
    out[1] = entity == 2U ? 'l' : 'g';
    out[2] = 't';
    out[3] = ';';
    return 4U;
  }
  if (entity == 4U) {
    out[1] = 'q';
    out[2] = 'u';
    out[3] = 'o';
    out[4] = 't';
    out[5] = ';';
    return 6U;
  }
  out[1] = entity == 1U ? 'a' : '#';
  out[2] = entity == 1U ? 'm' : '3';
  out[3] = entity == 1U ? 'p' : '9';
  out[4] = ';';
  return 5U;
}

#define FEMU_AUTH_WIDGET_CSS(c) (FEMU_AUTH_ALNUM(c) || c == 45 || c == 95 || c == 46 || c == 126 || c == 58 || c == 47 || \
                                 c == 63 || c == 35 || c == 91 || c == 93 || c == 64 || c == 33 || c == 36 || c == 38 || \
                                 c == 42 || c == 43 || c == 44 || c == 59 || c == 61 || c == 37)

/* The URL is inside a quoted style attribute. Escape ampersands as HTML and terminate each CSS escape with one space. */
static inline size_t auth_widget_put_css_url_html(uint8_t c, _array uint8_t *out)
  _requires(out._length == 6)
  _ensures(out._length == 6 && return > 0 && return <= 5)
  _ensures(c == 38 ==> (return == 5 && out[0] == 38 && out[1] == 97 && out[2] == 109 && out[3] == 112 && out[4] == 59))
  _ensures((FEMU_AUTH_WIDGET_CSS(c) && c != 38) ==> (return == 1 && out[0] == c))
  _ensures(!FEMU_AUTH_WIDGET_CSS(c) ==> (out[0] == 92 && out[return - 1] == 32 && out[return - 2] == FEMU_AUTH_HEX_LOWER(c % 16)))
  _ensures((!FEMU_AUTH_WIDGET_CSS(c) && c < 16) ==> return == 3)
  _ensures((!FEMU_AUTH_WIDGET_CSS(c) && c >= 16) ==> (return == 4 && out[1] == FEMU_AUTH_HEX_LOWER(c / 16)))
{
  if (femu_auth_css_url_safe(c)) {
    if (c == '&') return femu_auth_widget_entity(c, out);
    out[0] = c;
    return 1U;
  }
  out[0] = '\\';
  uint8_t low = (uint8_t)FEMU_AUTH_HEX_LOWER(c % 16U);
  if (c < 16U) {
    out[1] = low;
    out[2] = ' ';
    return 3U;
  }
  out[1] = (uint8_t)FEMU_AUTH_HEX_LOWER(c / 16U);
  out[2] = low;
  out[3] = ' ';
  return 4U;
}

#define FEMU_AUTH_WIDGET_PLAIN(c) (FEMU_AUTH_ALNUM(c) || c == 45 || c == 95 || c == 46 || c == 33 || c == 126 || c == 42 || \
                                   c == 39 || c == 40 || c == 41)
#define FEMU_AUTH_URI_HEX(v) ((v) < 10 ? (v) + 48 : (v) + 55)

/* The data attribute carries the URI component encoding of the complete JSON claim document. */
static inline size_t auth_widget_put_uri_comp(uint8_t c, _array uint8_t *out)
  _requires(out._length == 6)
  _ensures(out._length == 6)
  _ensures(FEMU_AUTH_WIDGET_PLAIN(c) ==> (return == 1 && out[0] == c))
  _ensures(!FEMU_AUTH_WIDGET_PLAIN(c) ==> (return == 3 && out[0] == 37 && out[1] == FEMU_AUTH_URI_HEX(c / 16) &&
                                          out[2] == FEMU_AUTH_URI_HEX(c % 16)))
{
  if (femu_auth_uri_comp_plain(c)) {
    out[0] = c;
    return 1U;
  }
  out[0] = '%';
  out[1] = (uint8_t)FEMU_AUTH_URI_HEX(c / 16U);
  out[2] = (uint8_t)FEMU_AUTH_URI_HEX(c % 16U);
  return 3U;
}

#undef FEMU_AUTH_WIDGET_PLAIN
#undef FEMU_AUTH_WIDGET_CSS

#endif
