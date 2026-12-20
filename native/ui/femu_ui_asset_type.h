#ifndef FEMU_UI_ASSET_TYPE_H
#define FEMU_UI_ASSET_TYPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The extension follows the last dot. With no dot, the reference uses the entire name. */
static inline size_t femu_ui_extension_start(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len && (return == 0 || s[return - 1] == 46))
  _ensures(_forall(size_t j, return <= j && j < len ==> s[j] != 46))
{
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, i <= j && j < len ==> s[j] != 46))
    _decreases(i)
  {
    if (s[i - 1U] == '.') return i;
    i--;
  }
  return 0U;
}

#define FEMU_ASSET_TEXT(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))
#define FEMU_UI_EXT_HTML(e, n) ((n) == 4 && (e)[0] == 104 && (e)[1] == 116 && (e)[2] == 109 && (e)[3] == 108)
#define FEMU_UI_EXT_JS(e, n) ((n) == 2 && (e)[0] == 106 && (e)[1] == 115)
#define FEMU_UI_EXT_MJS(e, n) ((n) == 3 && (e)[0] == 109 && (e)[1] == 106 && (e)[2] == 115)
#define FEMU_UI_EXT_CSS(e, n) ((n) == 3 && (e)[0] == 99 && (e)[1] == 115 && (e)[2] == 115)
#define FEMU_UI_EXT_JSON(e, n) ((n) == 4 && (e)[0] == 106 && (e)[1] == 115 && (e)[2] == 111 && (e)[3] == 110)
#define FEMU_UI_EXT_MAP(e, n) ((n) == 3 && (e)[0] == 109 && (e)[1] == 97 && (e)[2] == 112)
#define FEMU_UI_EXT_WEBMANIFEST(e, n) ((n) == 11 && (e)[0] == 119 && (e)[1] == 101 && (e)[2] == 98 && (e)[3] == 109 && (e)[4] == 97 && (e)[5] == 110 && (e)[6] == 105 && (e)[7] == 102 && (e)[8] == 101 && (e)[9] == 115 && (e)[10] == 116)
#define FEMU_UI_EXT_SVG(e, n) ((n) == 3 && (e)[0] == 115 && (e)[1] == 118 && (e)[2] == 103)
#define FEMU_UI_EXT_PNG(e, n) ((n) == 3 && (e)[0] == 112 && (e)[1] == 110 && (e)[2] == 103)
#define FEMU_UI_EXT_ICO(e, n) ((n) == 3 && (e)[0] == 105 && (e)[1] == 99 && (e)[2] == 111)
#define FEMU_UI_EXT_WOFF2(e, n) ((n) == 5 && (e)[0] == 119 && (e)[1] == 111 && (e)[2] == 102 && (e)[3] == 102 && (e)[4] == 50)
#define FEMU_UI_EXT_WOFF(e, n) ((n) == 4 && (e)[0] == 119 && (e)[1] == 111 && (e)[2] == 102 && (e)[3] == 102)
#define FEMU_UI_EXT_TXT(e, n) ((n) == 3 && (e)[0] == 116 && (e)[1] == 120 && (e)[2] == 116)

/* As with other UI labels, the contract identifies the bytes through the final NUL. */
static inline const char *femu_ui_extension_type(_array const uint8_t *e, size_t n)
  _requires(n <= e._length)
  _ensures((FEMU_UI_EXT_HTML(e, n)) ==> return == FEMU_ASSET_TEXT(116y :: 101y :: 120y :: 116y :: 47y :: 104y :: 116y :: 109y :: 108y :: 59y :: 32y :: 99y :: 104y :: 97y :: 114y :: 115y :: 101y :: 116y :: 61y :: 117y :: 116y :: 102y :: 45y :: 56y :: 0y :: []))
  _ensures((FEMU_UI_EXT_JS(e, n) || FEMU_UI_EXT_MJS(e, n)) ==> return == FEMU_ASSET_TEXT(116y :: 101y :: 120y :: 116y :: 47y :: 106y :: 97y :: 118y :: 97y :: 115y :: 99y :: 114y :: 105y :: 112y :: 116y :: 59y :: 32y :: 99y :: 104y :: 97y :: 114y :: 115y :: 101y :: 116y :: 61y :: 117y :: 116y :: 102y :: 45y :: 56y :: 0y :: []))
  _ensures((FEMU_UI_EXT_CSS(e, n)) ==> return == FEMU_ASSET_TEXT(116y :: 101y :: 120y :: 116y :: 47y :: 99y :: 115y :: 115y :: 59y :: 32y :: 99y :: 104y :: 97y :: 114y :: 115y :: 101y :: 116y :: 61y :: 117y :: 116y :: 102y :: 45y :: 56y :: 0y :: []))
  _ensures((FEMU_UI_EXT_JSON(e, n) || FEMU_UI_EXT_MAP(e, n) || FEMU_UI_EXT_WEBMANIFEST(e, n)) ==> return == FEMU_ASSET_TEXT(97y :: 112y :: 112y :: 108y :: 105y :: 99y :: 97y :: 116y :: 105y :: 111y :: 110y :: 47y :: 106y :: 115y :: 111y :: 110y :: 59y :: 32y :: 99y :: 104y :: 97y :: 114y :: 115y :: 101y :: 116y :: 61y :: 117y :: 116y :: 102y :: 45y :: 56y :: 0y :: []))
  _ensures((FEMU_UI_EXT_SVG(e, n)) ==> return == FEMU_ASSET_TEXT(105y :: 109y :: 97y :: 103y :: 101y :: 47y :: 115y :: 118y :: 103y :: 43y :: 120y :: 109y :: 108y :: 0y :: []))
  _ensures((FEMU_UI_EXT_PNG(e, n)) ==> return == FEMU_ASSET_TEXT(105y :: 109y :: 97y :: 103y :: 101y :: 47y :: 112y :: 110y :: 103y :: 0y :: []))
  _ensures((FEMU_UI_EXT_ICO(e, n)) ==> return == FEMU_ASSET_TEXT(105y :: 109y :: 97y :: 103y :: 101y :: 47y :: 120y :: 45y :: 105y :: 99y :: 111y :: 110y :: 0y :: []))
  _ensures((FEMU_UI_EXT_WOFF2(e, n)) ==> return == FEMU_ASSET_TEXT(102y :: 111y :: 110y :: 116y :: 47y :: 119y :: 111y :: 102y :: 102y :: 50y :: 0y :: []))
  _ensures((FEMU_UI_EXT_WOFF(e, n)) ==> return == FEMU_ASSET_TEXT(102y :: 111y :: 110y :: 116y :: 47y :: 119y :: 111y :: 102y :: 102y :: 0y :: []))
  _ensures((FEMU_UI_EXT_TXT(e, n)) ==> return == FEMU_ASSET_TEXT(116y :: 101y :: 120y :: 116y :: 47y :: 112y :: 108y :: 97y :: 105y :: 110y :: 59y :: 32y :: 99y :: 104y :: 97y :: 114y :: 115y :: 101y :: 116y :: 61y :: 117y :: 116y :: 102y :: 45y :: 56y :: 0y :: []))
  _ensures(!((FEMU_UI_EXT_HTML(e, n)) ||
              (FEMU_UI_EXT_JS(e, n) || FEMU_UI_EXT_MJS(e, n)) ||
              (FEMU_UI_EXT_CSS(e, n)) ||
              (FEMU_UI_EXT_JSON(e, n) || FEMU_UI_EXT_MAP(e, n) || FEMU_UI_EXT_WEBMANIFEST(e, n)) ||
              (FEMU_UI_EXT_SVG(e, n)) ||
              (FEMU_UI_EXT_PNG(e, n)) ||
              (FEMU_UI_EXT_ICO(e, n)) ||
              (FEMU_UI_EXT_WOFF2(e, n)) ||
              (FEMU_UI_EXT_WOFF(e, n)) ||
              (FEMU_UI_EXT_TXT(e, n))) ==>
           return == FEMU_ASSET_TEXT(97y :: 112y :: 112y :: 108y :: 105y :: 99y :: 97y :: 116y :: 105y :: 111y :: 110y :: 47y :: 111y :: 99y :: 116y :: 101y :: 116y :: 45y :: 115y :: 116y :: 114y :: 101y :: 97y :: 109y :: 0y :: []))
{
  if (n == 4U && e[0] == 'h' && e[1] == 't' && e[2] == 'm' && e[3] == 'l') return "text/html; charset=utf-8";
  if (n == 2U && e[0] == 'j' && e[1] == 's') return "text/javascript; charset=utf-8";
  if (n == 3U && e[0] == 'm' && e[1] == 'j' && e[2] == 's') return "text/javascript; charset=utf-8";
  if (n == 3U && e[0] == 'c' && e[1] == 's' && e[2] == 's') return "text/css; charset=utf-8";
  if (n == 4U && e[0] == 'j' && e[1] == 's' && e[2] == 'o' && e[3] == 'n') return "application/json; charset=utf-8";
  if (n == 3U && e[0] == 'm' && e[1] == 'a' && e[2] == 'p') return "application/json; charset=utf-8";
  if (n == 11U && e[0] == 'w' && e[1] == 'e' && e[2] == 'b' && e[3] == 'm' && e[4] == 'a' && e[5] == 'n' && e[6] == 'i' && e[7] == 'f' && e[8] == 'e' && e[9] == 's' && e[10] == 't') return "application/json; charset=utf-8";
  if (n == 3U && e[0] == 's' && e[1] == 'v' && e[2] == 'g') return "image/svg+xml";
  if (n == 3U && e[0] == 'p' && e[1] == 'n' && e[2] == 'g') return "image/png";
  if (n == 3U && e[0] == 'i' && e[1] == 'c' && e[2] == 'o') return "image/x-icon";
  if (n == 5U && e[0] == 'w' && e[1] == 'o' && e[2] == 'f' && e[3] == 'f' && e[4] == '2') return "font/woff2";
  if (n == 4U && e[0] == 'w' && e[1] == 'o' && e[2] == 'f' && e[3] == 'f') return "font/woff";
  if (n == 3U && e[0] == 't' && e[1] == 'x' && e[2] == 't') return "text/plain; charset=utf-8";
  return "application/octet-stream";
}
#undef FEMU_UI_EXT_HTML
#undef FEMU_UI_EXT_JS
#undef FEMU_UI_EXT_MJS
#undef FEMU_UI_EXT_CSS
#undef FEMU_UI_EXT_JSON
#undef FEMU_UI_EXT_MAP
#undef FEMU_UI_EXT_WEBMANIFEST
#undef FEMU_UI_EXT_SVG
#undef FEMU_UI_EXT_PNG
#undef FEMU_UI_EXT_ICO
#undef FEMU_UI_EXT_WOFF2
#undef FEMU_UI_EXT_WOFF
#undef FEMU_UI_EXT_TXT

#define FEMU_UI_HASHED(file, s, n) ((file) && (n) >= 7 && (s)[0] == 97 && (s)[1] == 115 && (s)[2] == 115 && (s)[3] == 101 && (s)[4] == 116 && (s)[5] == 115 && (s)[6] == 47)

static inline const char *femu_ui_asset_cache_header(bool file, _array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(FEMU_UI_HASHED(file, s, n) ==> return == FEMU_ASSET_TEXT(112y :: 117y :: 98y :: 108y :: 105y :: 99y :: 44y :: 32y :: 109y :: 97y :: 120y :: 45y :: 97y :: 103y :: 101y :: 61y :: 51y :: 49y :: 53y :: 51y :: 54y :: 48y :: 48y :: 48y :: 44y :: 32y :: 105y :: 109y :: 109y :: 117y :: 116y :: 97y :: 98y :: 108y :: 101y :: 0y :: []))
  _ensures(!FEMU_UI_HASHED(file, s, n) ==> return == FEMU_ASSET_TEXT(110y :: 111y :: 45y :: 99y :: 97y :: 99y :: 104y :: 101y :: 0y :: []))
{
  if (file && n >= 7U && s[0] == 'a' && s[1] == 's' && s[2] == 's' && s[3] == 'e' && s[4] == 't' && s[5] == 's' && s[6] == '/') {
    return "public, max-age=31536000, immutable";
  }
  return "no-cache";
}
#undef FEMU_UI_HASHED
#undef FEMU_ASSET_TEXT

#endif
