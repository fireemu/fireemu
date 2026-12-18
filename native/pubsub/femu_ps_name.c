#include "femu_ps_name.h"

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

bool femu_ps_is_id_byte(uint8_t b)
  _ensures(return == ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 46 || b == 95 ||
                      b == 126 || b == 37 || b == 43 || b == 45))
{
  return (b >= 48U && b <= 57U) || (b >= 65U && b <= 90U) || (b >= 97U && b <= 122U) || b == 46U || b == 95U ||
         b == 126U || b == 37U || b == 43U || b == 45U;
}

femu_ps_id_shape_t femu_ps_id_shape(_array const uint8_t *id, size_t len, _out size_t *bad_at)
  _requires(id._length == len)
  _ensures(return == 1 ==> (len < 3 || len > 255))
  _ensures((len < 3 || len > 255) ==> return == 1)
  _ensures(return == 0 ==> (len >= 3 && len <= 255 && id[0] >= 65 && id[0] <= 122 && (id[0] <= 90 || id[0] >= 97)))
  _ensures(return == 3 ==> *bad_at < len)
{
  *bad_at = 0U;
  if (len < 3U || len > 255U) {
    return FEMU_PS_ID_BAD_LENGTH;
  }
  uint8_t first = id[0U];
  if (!((first >= 65U && first <= 90U) || (first >= 97U && first <= 122U))) {
    return FEMU_PS_ID_BAD_FIRST;
  }
  size_t i = 1U;
  while (i < len)
    _invariant(i >= 1 && i <= len && id._length == len)
  {
    if (!femu_ps_is_id_byte(id[i])) {
      *bad_at = i;
      return FEMU_PS_ID_BAD_BYTE;
    }
    i = i + 1U;
  }
  if (len >= 4U && id[0U] == 103U && id[1U] == 111U && id[2U] == 111U && id[3U] == 103U) {
    return FEMU_PS_ID_RESERVED;
  }
  return FEMU_PS_ID_OK;
}

#ifndef C2PULSE

#include <string.h>

#include "femu_ps_core_rules.h"

static const char kInvalidResourcePrefix[] = "Invalid resource name given (name=";
static const char kInvalidResourceSuffix[] =
    "). Refer to https://cloud.google.com/pubsub/docs/pubsub-basics#resource_names for more information.";

/* Appends `s` as Rust's `String::from_utf8_lossy` would show it (a `&str` is always UTF-8, so this only matters for
 * bytes the reference can never receive). */
static void buf_lossy(femu_ps_buf_t *b, femu_slice_t s) {
  size_t at = 0U;
  while (at < s.len) {
    size_t step = femu_utf8_step(s.ptr, s.len, at);
    if (step == 0U) {
      femu_ps_buf_str(b, "\xEF\xBF\xBD");
      at++;
    } else {
      femu_ps_buf_bytes(b, s.ptr + at, step);
      at += step;
    }
  }
}

bool femu_ps_fail_invalid_resource_name(femu_ps_error_t *err, femu_slice_t full) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, kInvalidResourcePrefix);
  buf_lossy(&b, full);
  femu_ps_buf_str(&b, kInvalidResourceSuffix);
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
}

bool femu_ps_validate_project(femu_slice_t project, femu_ps_error_t *err) {
  uint32_t shape = femu_ps_project_shape(project.ptr, project.len);
  if (shape == 1U) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "project id is empty");
  }
  if (shape == 2U) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "project id exceeds 255 bytes");
  }
  if (shape == 3U) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "project id must not contain '/'");
  }
  size_t at = 0U;
  while (at < project.len) {
    size_t step = 0U;
    uint32_t c = femu_ps_utf8_scalar_at(project.ptr, project.len, at, &step);
    if (step == 0U) {
      return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "project id is not valid UTF-8");
    }
    /* `char::is_control`: the Unicode `Cc` category, U+0000..U+001F and U+007F..U+009F. */
    if (femu_ps_is_control(c)) {
      femu_ps_buf_t b;
      femu_ps_buf_init(&b);
      femu_ps_buf_str(&b, "project id has a control character at byte ");
      femu_ps_buf_u64(&b, (uint64_t)at);
      return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
    }
    at += step;
  }
  return true;
}

bool femu_ps_validate_resource_id(femu_slice_t id, const char *kind, femu_ps_error_t *err) {
  size_t bad_at = 0U;
  femu_ps_id_shape_t shape = femu_ps_id_shape(id.ptr, id.len, &bad_at);
  if (shape == FEMU_PS_ID_OK) {
    return true;
  }
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, kind);
  switch (shape) {
    case FEMU_PS_ID_BAD_LENGTH: femu_ps_buf_str(&b, " id must be 3..=255 characters"); break;
    case FEMU_PS_ID_BAD_FIRST: femu_ps_buf_str(&b, " id must start with a letter"); break;
    case FEMU_PS_ID_BAD_BYTE:
      femu_ps_buf_str(&b, " id has an invalid character at byte ");
      femu_ps_buf_u64(&b, (uint64_t)bad_at);
      femu_ps_buf_str(&b, "; allowed: letters, digits and . _ ~ % + -");
      break;
    default:
      /* The snapshot diagnostic is the shared `SNAPSHOT_RESERVED_PREFIX_DIAGNOSTIC`, which reads the same. */
      femu_ps_buf_str(&b, " id must not start with the reserved prefix 'goog'");
      break;
  }
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
}

bool femu_ps_name_split(femu_slice_t full, const char *collection, femu_slice_t *project, femu_slice_t *id) {
  size_t coll_len = strlen(collection);
  size_t project_end = 0U;
  if (!femu_ps_name_split_at(full.ptr, full.len, (const uint8_t *)collection, coll_len, &project_end)) return false;
  /* `projects/` is 9 bytes; the id follows `/{collection}/`. */
  *project = femu_slice_from_bytes(full.ptr + 9U, project_end - 9U);
  *id = femu_slice_from_bytes(full.ptr + project_end + coll_len + 2U, full.len - project_end - coll_len - 2U);
  return true;
}

/* Validates both parts; a refusal of either reports `full`. */
static bool name_check(femu_slice_t full, femu_slice_t project, femu_slice_t id, const char *kind, femu_ps_name_t *out,
                       femu_ps_error_t *err) {
  if (!femu_ps_validate_project(project, NULL) || !femu_ps_validate_resource_id(id, kind, NULL)) {
    return femu_ps_fail_invalid_resource_name(err, full);
  }
  out->project = project;
  out->id = id;
  out->deleted_sentinel = false;
  return true;
}

static bool name_parse(femu_slice_t full, const char *collection, const char *kind, femu_ps_name_t *out,
                       femu_ps_error_t *err) {
  femu_slice_t project;
  femu_slice_t id;
  if (!femu_ps_name_split(full, collection, &project, &id)) {
    return femu_ps_fail_invalid_resource_name(err, full);
  }
  return name_check(full, project, id, kind, out, err);
}

bool femu_ps_topic_name_parse(femu_slice_t full, femu_ps_name_t *out, femu_ps_error_t *err) {
  static const char kDeleted[] = FEMU_PS_DELETED_TOPIC;
  if (full.len == sizeof(kDeleted) - 1U && memcmp(full.ptr, kDeleted, full.len) == 0) {
    out->project = femu_slice_from_bytes(full.ptr, 0U);
    out->id = full;
    out->deleted_sentinel = true;
    return true;
  }
  return name_parse(full, "topics", "topic", out, err);
}

bool femu_ps_subscription_name_parse(femu_slice_t full, femu_ps_name_t *out, femu_ps_error_t *err) {
  return name_parse(full, "subscriptions", "subscription", out, err);
}

static bool name_new(femu_slice_t project, femu_slice_t id, const char *collection, const char *kind,
                     femu_ps_name_t *out, femu_ps_error_t *err) {
  if (femu_ps_validate_project(project, NULL) && femu_ps_validate_resource_id(id, kind, NULL)) {
    out->project = project;
    out->id = id;
    out->deleted_sentinel = false;
    return true;
  }
  femu_ps_buf_t full;
  femu_ps_buf_init(&full);
  femu_ps_buf_str(&full, "projects/");
  femu_ps_buf_slice(&full, project);
  femu_ps_buf_bytes(&full, "/", 1U);
  femu_ps_buf_str(&full, collection);
  femu_ps_buf_bytes(&full, "/", 1U);
  femu_ps_buf_slice(&full, id);
  if (full.failed) {
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &full);
  }
  bool ok = femu_ps_fail_invalid_resource_name(err, femu_slice_from_bytes((const uint8_t *)full.ptr, full.len));
  femu_ps_buf_free(&full);
  return ok;
}

bool femu_ps_topic_name_new(femu_slice_t project, femu_slice_t topic, femu_ps_name_t *out, femu_ps_error_t *err) {
  return name_new(project, topic, "topics", "topic", out, err);
}

bool femu_ps_subscription_name_new(femu_slice_t project, femu_slice_t subscription, femu_ps_name_t *out,
                                   femu_ps_error_t *err) {
  return name_new(project, subscription, "subscriptions", "subscription", out, err);
}

size_t femu_ps_name_format(const femu_ps_name_t *name, const char *collection, char *out, size_t cap) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  if (name->deleted_sentinel) {
    femu_ps_buf_str(&b, FEMU_PS_DELETED_TOPIC);
  } else {
    femu_ps_buf_str(&b, "projects/");
    femu_ps_buf_slice(&b, name->project);
    femu_ps_buf_bytes(&b, "/", 1U);
    femu_ps_buf_str(&b, collection);
    femu_ps_buf_bytes(&b, "/", 1U);
    femu_ps_buf_slice(&b, name->id);
  }
  size_t n = 0U;
  if (!b.failed && b.len < cap) {
    memcpy(out, b.ptr, b.len + 1U);
    n = b.len;
  } else if (cap > 0U) {
    out[0] = '\0';
  }
  femu_ps_buf_free(&b);
  return n;
}

#endif /* !C2PULSE */
