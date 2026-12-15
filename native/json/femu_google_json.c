#include "femu_google_json.h"
#include <stdio.h>

static bool append(femu_google_buf_t *out, femu_slice_t text) {
  if (out->len > out->capacity || text.len > out->capacity - out->len) return false;
  if (text.len) memcpy(out->data + out->len, text.ptr, text.len);
  out->len += text.len;
  return true;
}

#define PUT(s) append(out, femu_slice_from_cstr(s))

bool femu_google_field(femu_google_buf_t *out, femu_slice_t name) {
  return (!out->len || PUT(".")) && append(out, name);
}

bool femu_google_index(femu_google_buf_t *out, size_t index, bool map_entry) {
  char digits[3 * sizeof(size_t) + 3];
  snprintf(digits, sizeof(digits), "[%zu]", index);
  return PUT(digits) && (!map_entry || PUT(".value"));
}

bool femu_google_map_key(femu_google_buf_t *out, femu_slice_t key) {
  return PUT("[") && append(out, key) && PUT("]");
}

bool femu_google_echo(femu_google_buf_t *out, femu_slice_t text) {
  if (text.len <= 1024) return append(out, text);
  text.len = 1024;
  while (text.len && (text.ptr[text.len] & 0xc0) == 0x80) text.len--;
  return append(out, text) && PUT("...");
}

static bool escaped(femu_google_buf_t *out, femu_slice_t key) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < key.len; i++) {
    uint8_t c = key.ptr[i];
    const char *escape;
    switch (c) {
      case '"': escape = "\\\""; break;
      case '\\': escape = "\\\\"; break;
      case '\b': escape = "\\b"; break;
      case '\f': escape = "\\f"; break;
      case '\n': escape = "\\n"; break;
      case '\r': escape = "\\r"; break;
      case '\t': escape = "\\t"; break;
      default:
        if (c < 32) {
          char code[] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15], 0};
          if (!PUT(code)) return false;
        } else if (!append(out, femu_slice_from_bytes(key.ptr + i, 1))) return false;
        continue;
    }
    if (!PUT(escape)) return false;
  }
  return true;
}

bool femu_google_quote(femu_google_buf_t *out, femu_google_quote_t mode, femu_slice_t key) {
  if (!PUT("\"")) return false;
  switch (mode) {
    case FEMU_GOOGLE_JSON: return escaped(out, key) && PUT("\"");
    case FEMU_GOOGLE_BOUNDED: return femu_google_echo(out, key) && PUT("\"");
    case FEMU_GOOGLE_RAW: return append(out, key) && PUT("\"");
  }
  return false;
}

static bool location(femu_google_buf_t *out, femu_slice_t path) {
  return !path.len || (PUT(" at '") && append(out, path) && PUT("'"));
}

bool femu_google_message(femu_google_buf_t *out, femu_google_form_t form, femu_slice_t path,
                         femu_slice_t kind, femu_slice_t value) {
  switch (form) {
    case FEMU_GOOGLE_UNKNOWN:
    case FEMU_GOOGLE_ROOT:
      return PUT("Invalid JSON payload received. Unknown name ") && append(out, value) &&
             location(out, path) && PUT(form == FEMU_GOOGLE_ROOT ? ": Root element must be a message." : ": Cannot find field.");
    case FEMU_GOOGLE_INVALID:
      return PUT("Invalid value") && location(out, path) &&
             (!kind.len || (PUT(" (") && append(out, kind) && PUT(")"))) && PUT(", ") && append(out, value);
    case FEMU_GOOGLE_ONEOF:
      return PUT("Invalid value") && location(out, path) && PUT(" (oneof), oneof field '") &&
             append(out, kind) && PUT("' is already set. Cannot set '") && append(out, value) && PUT("'");
  }
  return false;
}
#undef PUT
