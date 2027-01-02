#include "femu_slice.h"
#include "femu_simd_scan.h"

bool femu_utf8_validate(_array const uint8_t *text, size_t size)
  _requires(text._length == size)
  _ensures((_Bool)_inline_pulse($(return) == Utf16.valid (reveal val_text) 0))
{
  size_t at = 0U;
  while (at < size)
    _invariant(at <= size)
    _invariant((_Bool)_inline_pulse(Utf16.valid (reveal val_text) 0 == Utf16.valid (reveal val_text) (SizeT.v $(at))))
    _decreases(size - at)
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
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == Utf16.count (reveal val_text) 0 0))
{
  size_t at = 0U;
  size_t units = 0U;
  while (at < size)
    _invariant(at <= size && units <= at && (at == 0 || units > 0))
    _invariant((_Bool)_inline_pulse(Utf16.count (reveal val_text) 0 0 == Utf16.count (reveal val_text) (SizeT.v $(at)) (SizeT.v $(units))))
    _decreases(size - at)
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
  _ensures((_Bool)_inline_pulse(SizeT.v $(*out_units) == Utf16.count (reveal val_text) 0 0))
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
  _ensures(return == (len >= 4 && seg[0] == 95 && seg[1] == 95 && seg[len - 2] == 95 && seg[len - 1] == 95))
{
  if (len < 4U) {
    return false;
  }
  return seg[0U] == 95U && seg[1U] == 95U &&
         seg[len - 2U] == 95U && seg[len - 1U] == 95U;
}

/* A C0 control character or DEL. */
static inline bool femu_utf8_control_byte(uint8_t c)
  _ensures(return == (c < 32 || c == 127))
{
  return c < 32U || c == 127U;
}

/* U+0080..U+009F are the bytes C2 80..C2 9F, and C2 never continues another character. */
static inline bool femu_utf8_c1_pair(uint8_t lead, uint8_t next)
  _ensures(return == (lead == 194 && next >= 128 && next <= 159))
{
  return lead == 194U && next >= 128U && next <= 159U;
}

static inline bool femu_utf8_has_control_scalar(_array const uint8_t *text, size_t size)
  _requires(size <= text._length)
  _ensures(!return ==> _forall(size_t j, j < size ==> (text[j] >= 32 && text[j] != 127)))
  _ensures(!return ==> _forall(size_t j, (0 < j && j < size) ==> !(text[j - 1] == 194 && text[j] >= 128 && text[j] <= 159)))
  _ensures((_forall(size_t j, j < size ==> (text[j] >= 32 && text[j] != 127)) &&
            _forall(size_t j, (0 < j && j < size) ==> !(text[j - 1] == 194 && text[j] >= 128 && text[j] <= 159))) ==> !return)
{
  uint8_t before = 0U;
  size_t at = 0U;
  while (at < size)
    _invariant(at <= size && size <= text._length)
    _invariant(at == 0 ? before == 0 : before == text[at - 1])
    _invariant(_forall(size_t j, j < at ==> (text[j] >= 32 && text[j] != 127)))
    _invariant(_forall(size_t j, (0 < j && j < at) ==> !(text[j - 1] == 194 && text[j] >= 128 && text[j] <= 159)))
    _decreases(size - at)
  {
    uint8_t c = text[at];
    if (femu_utf8_control_byte(c) || femu_utf8_c1_pair(before, c)) return true;
    before = c;
    at = at + 1U;
  }
  return false;
}

static inline bool femu_utf8_has_control(const uint8_t *text, size_t size) {
#if defined(FEMU_SIMD_BACKEND_NEON) || defined(FEMU_SIMD_BACKEND_SSE2)
  /* A skipped ASCII prefix cannot end with the C1 lead byte 0xC2. */
  if (size >= 16U && text[0] >= 0x20U && text[0] < 0x7FU) {
    while (size >= 16U && !femu_simd_any_ctl_or_non_ascii16(text)) {
      text += 16U;
      size -= 16U;
    }
  }
#endif
  return femu_utf8_has_control_scalar(text, size);
}

static inline bool femu_utf8_has_byte(_array const uint8_t *text, size_t size, uint8_t wanted)
  _requires(size <= text._length)
  _ensures(!return ==> _forall(size_t j, j < size ==> text[j] != wanted))
  _ensures(_forall(size_t j, j < size ==> text[j] != wanted) ==> !return)
{
  size_t at = 0U;
  while (at < size)
    _invariant(at <= size && size <= text._length)
    _invariant(_forall(size_t j, j < at ==> text[j] != wanted))
    _decreases(size - at)
  {
    if (text[at] == wanted) return true;
    at = at + 1U;
  }
  return false;
}

#define FEMU_KEBAB(c) ((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45)

static inline bool femu_kebab_byte(uint8_t c)
  _ensures(return == FEMU_KEBAB(c))
{
  return (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) || c == 45U;
}

/* A project or database id: lower case letters, digits and hyphens, with no hyphen at either end. */
static inline bool femu_kebab_id(_array const uint8_t *text, size_t size)
  _requires(size <= text._length)
  _ensures(return ==> (size > 0 && text[0] != 45 && text[size - 1] != 45))
  _ensures(return ==> _forall(size_t j, j < size ==> FEMU_KEBAB(text[j])))
  _ensures((size > 0 && text[0] != 45 && text[size - 1] != 45 && _forall(size_t j, j < size ==> FEMU_KEBAB(text[j]))) ==> return)
{
  if (size == 0U || text[0] == 45U || text[size - 1U] == 45U) return false;
  size_t at = 0U;
  while (at < size)
    _invariant(at <= size && size <= text._length)
    _invariant(_forall(size_t j, j < at ==> FEMU_KEBAB(text[j])))
    _decreases(size - at)
  {
    if (!femu_kebab_byte(text[at])) return false;
    at = at + 1U;
  }
  return true;
}

/* `needle` is at `at`. */
static inline bool femu_bytes_at(_array const uint8_t *text, size_t at, _array const uint8_t *needle, size_t len)
  _requires(len <= needle._length && at <= text._length && len <= text._length - at)
  _ensures(return ==> _forall(size_t j, j < len ==> text[at + j] == needle[j]))
  _ensures(_forall(size_t j, j < len ==> text[at + j] == needle[j]) ==> return)
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= needle._length && at <= text._length && len <= text._length - at)
    _invariant(_forall(size_t j, j < i ==> text[at + j] == needle[j]))
    _decreases(len - i)
  {
    if (text[at + i] != needle[i]) return false;
    i = i + 1U;
  }
  return true;
}

/* The first place of `needle`, or `size`. */
static inline size_t femu_bytes_find(_array const uint8_t *text, size_t size, _array const uint8_t *needle, size_t len)
  _requires(size <= text._length && len <= needle._length && len > 0)
  _ensures(return <= size)
  _ensures(return < size ==> len <= size - return)
  _ensures(return < size ==> _forall(size_t j, j < len ==> text[return + j] == needle[j]))
  _ensures(_forall(size_t p, (p < return && len <= size - p) ==> !_forall(size_t j, j < len ==> text[p + j] == needle[j])))
{
  size_t at = 0U;
  while (at < size && len <= size - at)
    _invariant(at <= size && size <= text._length && len <= needle._length && len > 0)
    _invariant(_forall(size_t p, (p < at && len <= size - p) ==> !_forall(size_t j, j < len ==> text[p + j] == needle[j])))
    _decreases(size - at)
  {
    if (femu_bytes_at(text, at, needle, len)) return at;
    at = at + 1U;
  }
  return size;
}

/* One segment more. Past the deepest path only odd or even is kept, so the count never wraps. */
static inline uint32_t femu_path_segments_next(uint32_t count)
  _requires(count <= 2 * FEMU_MAX_SUBCOLLECTION_DEPTH + 3)
  _ensures(return <= 2 * FEMU_MAX_SUBCOLLECTION_DEPTH + 3)
  _ensures(return % 2 != count % 2)
  _ensures(count < 2 * FEMU_MAX_SUBCOLLECTION_DEPTH + 2 ==> return == count + 1)
  _ensures(count >= 2 * FEMU_MAX_SUBCOLLECTION_DEPTH + 2 ==> return >= 2 * FEMU_MAX_SUBCOLLECTION_DEPTH + 2)
{
  return count < 2 * FEMU_MAX_SUBCOLLECTION_DEPTH + 3U ? count + 1U : 2 * FEMU_MAX_SUBCOLLECTION_DEPTH + 2U;
}

#ifndef C2PULSE
#include "femu_order_key_decide.h"

bool femu_utf8_has_control_char(femu_slice_t s) {
  if (s.len == 0U || s.ptr == NULL) {
    return false;
  }
  return femu_utf8_has_control(s.ptr, s.len);
}

static bool is_valid_kebab_ascii_id(femu_slice_t s) {
  return s.ptr != NULL && s.len <= FEMU_MAX_PROJECT_DB_ID_BYTES && femu_kebab_id(s.ptr, s.len);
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
  if (femu_utf8_has_byte(seg.ptr, seg.len, '/')) {
    return FEMU_PATH_ERR_SLASH_IN_ID;
  }
  if (femu_utf8_has_control(seg.ptr, seg.len)) {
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
  /* Production Firestore accepts NUL (U+0000) and control characters in document field names and
   * nested map keys (see spec/compatibility/observations/2027-01-02-fs-nul-and-control-field-names.json). */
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
  if (needle_len == 0U) return false;
  *out_pos = femu_bytes_find(hay.ptr, hay.len, (const uint8_t *)needle, needle_len);
  return *out_pos < hay.len;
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
      uint64_t key;
      if (err == FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED && (seg_count & 1U) && femu_ok_numeric_id(seg.ptr, seg.len, &key))
        err = FEMU_PATH_OK;
      if (err != FEMU_PATH_OK) {
        return err;
      }
      seg_count = femu_path_segments_next(seg_count);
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
