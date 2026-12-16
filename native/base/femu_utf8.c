#include "femu_slice.h"
#include "femu_simd_scan.h"

bool femu_utf8_validate(_array const uint8_t *text, size_t size)
  _requires(text._length == size)
{
  size_t at = 0U;
  while (at < size)
    _invariant(at <= size)
  {
#ifndef C2PULSE
    /* A character outside ASCII at once would only pay for the scan. */
    while (size - at >= 16U && text[at] < 0x80U) {
      if (femu_simd_any_non_ascii16(text + at)) {
        at += femu_simd_first_non_ascii16(text + at);
        break;
      }
      at += 16U;
    }
    if (at >= size) {
      break;
    }
#endif
    size_t step = femu_utf8_step(text, size, at);
    if (step == 0U) {
      return false;
    }
    at = at + step;
  }
  return true;
}

/* Zero represents either an empty input or malformed UTF-8. */
static inline size_t femu_utf8_count_utf16_units(_array const uint8_t *text, size_t size)
  _requires(text._length == size)
  _ensures(return <= size)
{
  size_t at = 0U;
  size_t units = 0U;
  while (at < size)
    _invariant(at <= size && units <= at && (at == 0 || units > 0))
  {
#ifndef C2PULSE
    /* A character outside ASCII at once would only pay for the scan. */
    while (size - at >= 16U && text[at] < 0x80U) {
      if (femu_simd_any_non_ascii16(text + at)) {
        uint32_t hit = femu_simd_first_non_ascii16(text + at);
        at += hit;
        units += hit;
        break;
      }
      at += 16U;
      units += 16U;
    }
    if (at >= size) {
      break;
    }
#endif
    size_t step = femu_utf8_step(text, size, at);
    if (step == 0U) {
      return 0U;
    }
    size_t add_units = step == 4U ? 2U : 1U;
    at = at + step;
    units = units + add_units;
  }
  _assert(at == size && (size == 0 || units > 0));
  return units;
}

bool femu_utf8_utf16_units(_array const uint8_t *text, size_t size, _out size_t *out_units)
  _requires(text._length == size)
  _ensures(return == (size == 0 || *out_units > 0))
  _ensures(!return ==> *out_units == 0)
  _ensures(return ==> *out_units <= size)
{
  size_t units = femu_utf8_count_utf16_units(text, size);
  *out_units = units;
  return size == 0U || units > 0U;
}

/* PAL-verified check for reserved `__.*__` identifier pattern (`len >= 4 && starts_with("__") && ends_with("__")`) */
bool femu_is_dunder_reserved(_array const uint8_t *seg, size_t len)
  _requires(seg._length == len)
  _ensures(return ==> len >= 4)
  _ensures(len < 4 ==> !return)
{
  if (len < 4U) {
    return false;
  }
  return seg[0U] == 95U && seg[1U] == 95U &&
         seg[len - 2U] == 95U && seg[len - 1U] == 95U;
}

#ifndef C2PULSE

static bool has_unicode_control(const uint8_t *p, size_t len) {
  size_t at = 0U;
  while (at < len) {
    uint8_t b0 = p[at];
    if (b0 <= 0x1FU || b0 == 0x7FU) {
      return true;
    }
    /* C1 control characters U+0080..U+009F encode as 0xC2 0x80..0x9F in UTF-8 */
    if (b0 == 0xC2U && len - at >= 2U && p[at + 1U] >= 0x80U && p[at + 1U] <= 0x9FU) {
      return true;
    }
    size_t step = femu_utf8_step(p, len, at);
    at += step == 0U ? 1U : step;
  }
  return false;
}

bool femu_utf8_has_control_char(femu_slice_t s) {
  if (s.len == 0U || s.ptr == NULL) {
    return false;
  }
  return has_unicode_control(s.ptr, s.len);
}

static bool is_valid_kebab_ascii_id(femu_slice_t s) {
  if (s.ptr == NULL || s.len == 0U || s.len > FEMU_MAX_PROJECT_DB_ID_BYTES) {
    return false;
  }
  if (s.ptr[0U] == '-' || s.ptr[s.len - 1U] == '-') {
    return false;
  }
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
    if (!ok) {
      return false;
    }
  }
  return true;
}

static bool is_valid_database_id(femu_slice_t s) {
  static const uint8_t kDefaultDb[9] = {'(', 'd', 'e', 'f', 'a', 'u', 'l', 't', ')'};
  if (s.len == 9U && s.ptr != NULL && memcmp(s.ptr, kDefaultDb, 9U) == 0) {
    return true;
  }
  return is_valid_kebab_ascii_id(s);
}

femu_path_err_t femu_firestore_validate_id(femu_slice_t seg) {
  if (seg.len == 0U || seg.ptr == NULL) {
    return FEMU_PATH_ERR_EMPTY_ID;
  }
  if (!femu_utf8_validate(seg.ptr, seg.len)) {
    return FEMU_PATH_ERR_INVALID_UTF8;
  }
  for (size_t i = 0U; i < seg.len; i++) {
    if (seg.ptr[i] == '/') {
      return FEMU_PATH_ERR_SLASH_IN_ID;
    }
  }
  if (has_unicode_control(seg.ptr, seg.len)) {
    return FEMU_PATH_ERR_CONTROL_CHAR;
  }
  if (seg.len > FEMU_MAX_ID_UTF8_BYTES) {
    return FEMU_PATH_ERR_ID_TOO_LONG;
  }
  if ((seg.len == 1U && seg.ptr[0U] == '.') ||
      (seg.len == 2U && seg.ptr[0U] == '.' && seg.ptr[1U] == '.')) {
    return FEMU_PATH_ERR_DOT_RESERVED;
  }
  if (femu_is_dunder_reserved(seg.ptr, seg.len)) {
    return FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED;
  }
  return FEMU_PATH_OK;
}

femu_path_err_t femu_firestore_validate_field_name(femu_slice_t name, bool allow_dunder_name) {
  if (name.len == 0U || name.ptr == NULL) {
    return FEMU_PATH_ERR_EMPTY_ID;
  }
  if (!femu_utf8_validate(name.ptr, name.len)) {
    return FEMU_PATH_ERR_INVALID_UTF8;
  }
  if (has_unicode_control(name.ptr, name.len)) {
    return FEMU_PATH_ERR_CONTROL_CHAR;
  }
  if (name.len > FEMU_MAX_FIELD_NAME_BYTES) {
    return FEMU_PATH_ERR_ID_TOO_LONG;
  }
  if (femu_is_dunder_reserved(name.ptr, name.len)) {
    static const uint8_t kDunderName[8] = {'_', '_', 'n', 'a', 'm', 'e', '_', '_'};
    if (allow_dunder_name && name.len == 8U && memcmp(name.ptr, kDunderName, 8U) == 0) {
      return FEMU_PATH_OK;
    }
    return FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED;
  }
  return FEMU_PATH_OK;
}

static bool find_subslice(femu_slice_t hay, const char *needle, size_t needle_len, size_t *out_pos) {
  if (hay.len < needle_len || needle_len == 0U) {
    return false;
  }
  const uint8_t first = (uint8_t)needle[0U];
  const size_t limit = hay.len - needle_len;
  for (size_t pos = 0U; pos <= limit; pos++) {
    if (hay.ptr[pos] == first && memcmp(hay.ptr + pos, needle, needle_len) == 0) {
      *out_pos = pos;
      return true;
    }
  }
  return false;
}

femu_path_err_t femu_firestore_parse_document_path(femu_slice_t resource_name,
                                                   femu_doc_path_view_t *out_view) {
  if (resource_name.ptr == NULL || out_view == NULL) {
    return FEMU_PATH_ERR_MISSING_PREFIX;
  }
  if (!femu_utf8_validate(resource_name.ptr, resource_name.len)) {
    return FEMU_PATH_ERR_INVALID_UTF8;
  }
  static const char kProjPrefix[] = "projects/";
  static const char kDbMid[] = "/databases/";
  static const char kDocMid[] = "/documents/";

  if (resource_name.len < sizeof(kProjPrefix) - 1U ||
      memcmp(resource_name.ptr, kProjPrefix, sizeof(kProjPrefix) - 1U) != 0) {
    return FEMU_PATH_ERR_MISSING_PREFIX;
  }
  femu_slice_t after_proj =
      femu_slice_from_bytes(resource_name.ptr + (sizeof(kProjPrefix) - 1U),
                            resource_name.len - (sizeof(kProjPrefix) - 1U));

  size_t db_pos = 0U;
  if (!find_subslice(after_proj, kDbMid, sizeof(kDbMid) - 1U, &db_pos)) {
    return FEMU_PATH_ERR_MISSING_PREFIX;
  }
  femu_slice_t project_id = femu_slice_from_bytes(after_proj.ptr, db_pos);
  femu_slice_t after_db_kw =
      femu_slice_from_bytes(after_proj.ptr + db_pos + (sizeof(kDbMid) - 1U),
                            after_proj.len - db_pos - (sizeof(kDbMid) - 1U));

  size_t doc_pos = 0U;
  if (!find_subslice(after_db_kw, kDocMid, sizeof(kDocMid) - 1U, &doc_pos)) {
    return FEMU_PATH_ERR_MISSING_PREFIX;
  }
  femu_slice_t database_id = femu_slice_from_bytes(after_db_kw.ptr, doc_pos);
  femu_slice_t rel =
      femu_slice_from_bytes(after_db_kw.ptr + doc_pos + (sizeof(kDocMid) - 1U),
                            after_db_kw.len - doc_pos - (sizeof(kDocMid) - 1U));

  if (!is_valid_kebab_ascii_id(project_id)) {
    return FEMU_PATH_ERR_INVALID_PROJECT_ID;
  }
  if (!is_valid_database_id(database_id)) {
    return FEMU_PATH_ERR_INVALID_DATABASE_ID;
  }
  if (rel.len == 0U) {
    return FEMU_PATH_ERR_EMPTY_ID;
  }

  /* Split `rel` on '/' and validate each segment as CollectionId / DocumentId,
     bounding `seg_count` while preserving even/odd parity so `uint32_t` never wraps. */
  uint32_t seg_count = 0U;
  size_t seg_start = 0U;
  for (size_t i = 0U; i <= rel.len; i++) {
    if (i == rel.len || rel.ptr[i] == '/') {
      femu_slice_t seg = femu_slice_from_bytes(rel.ptr + seg_start, i - seg_start);
      femu_path_err_t err = femu_firestore_validate_id(seg);
      if (err != FEMU_PATH_OK) {
        return err;
      }
      if (seg_count < FEMU_MAX_SUBCOLLECTION_DEPTH * 2U + 2U) {
        seg_count += 1U;
      } else {
        seg_count = (seg_count == FEMU_MAX_SUBCOLLECTION_DEPTH * 2U + 2U)
                        ? (FEMU_MAX_SUBCOLLECTION_DEPTH * 2U + 3U)
                        : (FEMU_MAX_SUBCOLLECTION_DEPTH * 2U + 2U);
      }
      seg_start = i + 1U;
    }
  }

  if ((seg_count & 1U) != 0U) {
    return FEMU_PATH_ERR_ODD_SEGMENTS;
  }
  uint32_t pairs = seg_count / 2U;
  if (pairs > FEMU_MAX_SUBCOLLECTION_DEPTH) {
    return FEMU_PATH_ERR_DEPTH_EXCEEDED;
  }
  /* Pre-addition check for Firestore charged bytes (`16 + sum(seg_len + 1) == rel.len + 17`) */
  if (rel.len > FEMU_MAX_DOCUMENT_NAME_BYTES - 17U) {
    return FEMU_PATH_ERR_NAME_TOO_LONG;
  }
  size_t charged = rel.len + 17U;

  out_view->project_id = project_id;
  out_view->database_id = database_id;
  out_view->relative_path = rel;
  out_view->collection_depth = pairs;
  out_view->charged_bytes = (uint32_t)charged;
  return FEMU_PATH_OK;
}

#endif /* !C2PULSE */
