#include "femu_ps_message.h"

#include <string.h>

static const char kQuotasRef[] = ". Refer to https://cloud.google.com/pubsub/quotas for more information.";

/* Byte-wise order of two keys, as `BTreeMap<String, _>` iterates them. */
static int key_cmp(femu_slice_t a, femu_slice_t b) {
  size_t n = a.len < b.len ? a.len : b.len;
  int c = n > 0U ? memcmp(a.ptr, b.ptr, n) : 0;
  if (c != 0) return c;
  return a.len < b.len ? -1 : (a.len > b.len ? 1 : 0);
}

static bool has_nul(femu_slice_t s) {
  return s.len > 0U && memchr(s.ptr, 0, s.len) != NULL;
}

static bool fail_invalid_key(femu_ps_error_t *err, femu_slice_t key) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, "The request contains an attribute key that is not valid (key=");
  femu_ps_buf_slice(&b, key);
  femu_ps_buf_str(&b, "). Attribute keys must be non-empty and must not begin with 'goog' (case-insensitive).");
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
}

static bool fail_too_large(femu_ps_error_t *err, femu_slice_t key, const char *what, size_t size, unsigned max) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, "The attribute ");
  femu_ps_buf_debug_str(&b, key.ptr, key.len);
  femu_ps_buf_str(&b, " in the request has a ");
  femu_ps_buf_str(&b, what);
  femu_ps_buf_str(&b, " that is too large. The size is ");
  femu_ps_buf_u64(&b, (uint64_t)size);
  femu_ps_buf_str(&b, " bytes, but the maximum allowed is ");
  femu_ps_buf_u64(&b, (uint64_t)max);
  femu_ps_buf_str(&b, kQuotasRef);
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
}

static bool fail_nul(femu_ps_error_t *err, const char *before, femu_slice_t key) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, before);
  femu_ps_buf_debug_str(&b, key.ptr, key.len);
  femu_ps_buf_str(&b, " contains a NUL byte");
  return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
}

/* `validate_attribute` (message.rs:78-109). */
static bool validate_attribute(femu_slice_t key, femu_slice_t value, femu_ps_error_t *err) {
  if (key.len == 0U) {
    return fail_invalid_key(err, key);
  }
  if (!femu_utf8_validate(key.ptr, key.len)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "attribute key is not valid UTF-8");
  }
  if (key.len > FEMU_PS_MAX_ATTR_KEY_BYTES) {
    return fail_too_large(err, key, "key", key.len, FEMU_PS_MAX_ATTR_KEY_BYTES);
  }
  if (!femu_utf8_validate(value.ptr, value.len)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "attribute value is not valid UTF-8");
  }
  if (value.len > FEMU_PS_MAX_ATTR_VALUE_BYTES) {
    return fail_too_large(err, key, "value", value.len, FEMU_PS_MAX_ATTR_VALUE_BYTES);
  }
  if (key.len >= 4U && memcmp(key.ptr, "goog", 4U) == 0) {
    return fail_invalid_key(err, key);
  }
  if (has_nul(key)) {
    return fail_nul(err, "attribute key ", key);
  }
  if (has_nul(value)) {
    return fail_nul(err, "attribute value for ", key);
  }
  return true;
}

bool femu_ps_message_validate(const femu_ps_message_t *msg, femu_ps_error_t *err) {
  if (msg->data.len == 0U && msg->attr_count == 0U) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT,
                        "One or more messages in the publish request is empty. Each message must contain either "
                        "non-empty data, or at least one attribute.");
  }
  if (msg->data.len > FEMU_PS_MAX_DATA_BYTES) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "message data exceeds 10000000 bytes");
  }
  if (msg->attr_count > FEMU_PS_MAX_ATTRIBUTES) {
    femu_ps_buf_t b;
    femu_ps_buf_init(&b);
    femu_ps_buf_str(&b, "There are too many attributes in the request. The request contains ");
    femu_ps_buf_u64(&b, (uint64_t)msg->attr_count);
    femu_ps_buf_str(&b, " attributes, but the maximum allowed is 100");
    femu_ps_buf_str(&b, kQuotasRef);
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
  }
  /* Visit the attributes in key order so the first refusal is the reference's (insertion sort of <= 100 indexes). */
  uint8_t order[FEMU_PS_MAX_ATTRIBUTES];
  for (size_t i = 0U; i < msg->attr_count; i++) {
    size_t j = i;
    while (j > 0U && key_cmp(msg->attrs[order[j - 1U]].key, msg->attrs[i].key) > 0) {
      order[j] = order[j - 1U];
      j--;
    }
    order[j] = (uint8_t)i;
  }
  uint64_t total = (uint64_t)msg->data.len;
  for (size_t i = 0U; i < msg->attr_count; i++) {
    const femu_ps_attr_t *a = &msg->attrs[order[i]];
    if (!validate_attribute(a->key, a->value, err)) {
      return false;
    }
    total += (uint64_t)a->key.len + (uint64_t)a->value.len;
  }
  if (total > FEMU_PS_MAX_TOTAL_BYTES) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "message total size exceeds 10000000 bytes");
  }
  if (msg->ordering_key.len > FEMU_PS_MAX_ORDERING_KEY_BYTES) {
    femu_ps_buf_t b;
    femu_ps_buf_init(&b);
    femu_ps_buf_str(&b, "An ordering key in the request is too long. The length is ");
    femu_ps_buf_u64(&b, (uint64_t)msg->ordering_key.len);
    femu_ps_buf_str(&b, " characters, but the maximum allowed is 1024");
    femu_ps_buf_str(&b, kQuotasRef);
    return femu_ps_fail_buf(err, FEMU_PS_INVALID_ARGUMENT, &b);
  }
  if (!femu_utf8_validate(msg->ordering_key.ptr, msg->ordering_key.len)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "ordering key is not valid UTF-8");
  }
  if (has_nul(msg->ordering_key)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "ordering key contains a NUL byte");
  }
  return true;
}

const femu_ps_attr_t *femu_ps_attr_find(const femu_ps_attr_t *attrs, size_t count, femu_slice_t key) {
  for (size_t i = 0U; i < count; i++) {
    if (attrs[i].key.len == key.len && (key.len == 0U || memcmp(attrs[i].key.ptr, key.ptr, key.len) == 0)) {
      return &attrs[i];
    }
  }
  return NULL;
}
