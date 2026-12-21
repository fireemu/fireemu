#include "femu_auth_internal.h"
#include "femu_auth_scan.h"
#include "femu_auth_saml_xml.h"
#include "femu_auth_saml_conditions_rules.h"
#include "femu_storage_form.h"

#define ASSERT_NS "urn:oasis:names:tc:SAML:2.0:assertion"
#define PROTO_NS "urn:oasis:names:tc:SAML:2.0:protocol"
#define EACH(node, parent, local) for (sx *node = sx_child(parent, ASSERT_NS, local); node; node = sx_next(node, ASSERT_NS, local))
#define STR femu_slice_from_cstr

typedef struct {
  const char *key;
  sx *node;
  size_t order;
} saml_attribute_t;

static int saml_attribute_compare(const void *a, const void *b) {
  const saml_attribute_t *x = a, *y = b;
  int cmp = strcmp(x->key, y->key);
  if (cmp) return cmp;
  return (x->order > y->order) - (x->order < y->order);
}

/* 同名の属性は文書順に結合し、値が一つの場合だけスカラーにする。 */
static bool saml_attributes(sx *assertion, femu_sbuf_t *out) {
  size_t count = 0;
  EACH(statement, assertion, "AttributeStatement") {
    EACH(attr, statement, "Attribute") {
      if (sx_attr(attr, "Name")) count++;
    }
  }
  if (!count) return true;
  saml_attribute_t *items = femu_arena_calloc(out->arena, count, sizeof(*items));
  if (!items) return false;
  size_t n = 0;
  EACH(statement, assertion, "AttributeStatement") {
    EACH(attr, statement, "Attribute") {
      const char *key = sx_attr(attr, "Name");
      if (key) {
        items[n] = (saml_attribute_t){key, attr, n};
        n++;
      }
    }
  }
  qsort(items, n, sizeof(*items), saml_attribute_compare);
  for (size_t i = 0; i < n;) {
    if (i) femu_sbuf_puts(out, ",");
    femu_sbuf_put_json_str(out, STR(items[i].key));
    femu_sbuf_puts(out, ":");
    size_t end = i, values = 0;
    while (end < n && strcmp(items[i].key, items[end].key) == 0) {
      EACH(value, items[end].node, "AttributeValue") values++;
      end++;
    }
    if (saml_attribute_array(values)) femu_sbuf_puts(out, "[");
    bool first = true;
    for (; i < end; i++) {
      EACH(value, items[i].node, "AttributeValue") {
        const char *text = sx_text(value);
        if (!text) return false;
        if (!first) femu_sbuf_puts(out, ",");
        femu_sbuf_put_json_str(out, STR(text));
        first = false;
      }
    }
    if (saml_attribute_array(values)) femu_sbuf_puts(out, "]");
  }
  return !out->oom;
}

static void saml_instant(femu_i128_t instant, char out[FEMU_RFC3339_MAX_BYTES]) {
  size_t n;
  if (femu_format_rfc3339(instant, false, out, &n) != FEMU_CLOCK_OK) return;
  if (n == 20U) memcpy(out + 19, ".000Z", 6);
  else memcpy(out + 23, "Z", 2);
}

static bool saml_error(femu_sbuf_t *out, const char *format, const char *a, const char *b) {
  int n = snprintf(NULL, 0, format, a, b);
  if (n < 0) return false;
  char *message = femu_arena_alloc(out->arena, (size_t)n + 1U);
  if (!message || snprintf(message, (size_t)n + 1U, format, a, b) != n) return false;
  return femu_sbuf_puts(out, "{\"error\":") && femu_sbuf_put_json_str(out, STR(message)) && femu_sbuf_puts(out, "}");
}

#define REFUSE(format, a, b) saml_error(out, "INVALID_IDP_RESPONSE : " format, a, b)

static bool saml_claims(sx *response, sx *assertion, const char *callback, const char *idp, const char *sp,
                        const char *request, femu_i128_t now, femu_sbuf_t *out) {
  sx *subject = sx_child(assertion, ASSERT_NS, "Subject");
  const char *name = sx_text(sx_child(subject, ASSERT_NS, "NameID"));
  femu_slice_t sub = femu_storage_form_trim(STR(name ? name : ""));
  if (!sub.len || femu_auth_has_control(sub.ptr, sub.len)) return femu_sbuf_puts(out, "{\"error\":\"INVALID_IDP_RESPONSE\"}");
  const char *status = sx_attr(sx_child(sx_child(response, PROTO_NS, "Status"), PROTO_NS, "StatusCode"), "Value");
  const char *destination = sx_attr(response, "Destination");
  sx *issuer_node = sx_child(assertion, ASSERT_NS, "Issuer");
  const char *issuer = sx_text(issuer_node);
  if (issuer_node && !issuer) return false;
  femu_slice_t trimmed = femu_storage_form_trim(STR(issuer ? issuer : ""));
  sx *conditions = sx_child(assertion, ASSERT_NS, "Conditions");
  bool restricted = false, allowed = false;
  EACH(restriction, conditions, "AudienceRestriction") {
    EACH(audience, restriction, "Audience") {
      const char *value = sx_text(audience);
      if (!value) return false;
      restricted = true;
      if (femu_slice_eq(femu_storage_form_trim(STR(value)), STR(sp))) allowed = true;
    }
  }
  switch (saml_condition_failure(!status || !strcmp(status, "urn:oasis:names:tc:SAML:2.0:status:Success"),
                                 !destination || !strcmp(destination, callback), !issuer_node || femu_slice_eq(trimmed, STR(idp)),
                                 restricted, allowed)) {
    case 1: return REFUSE("SAMLResponse status code not SUCCESS, instead it is: %s", status, "");
    case 2: return REFUSE("SAMLResponse destination %s does not match RP callback URL %s.", destination, callback);
    case 3: {
      char *copy = femu_arena_alloc(out->arena, trimmed.len + 1U);
      if (!copy) return false;
      memcpy(copy, trimmed.ptr, trimmed.len);
      copy[trimmed.len] = 0;
      return REFUSE("Assertion has Issuer %s which is different from expected Issuer %s.", copy, idp);
    }
    case 4: return REFUSE("All <AudienceRestriction>s should contain the SAML RP entity ID: '%s'.", sp, "");
  }
  sx *data = NULL;
  EACH(confirmation, subject, "SubjectConfirmation") {
    const char *method = sx_attr(confirmation, "Method");
    if (method && !strcmp(method, "urn:oasis:names:tc:SAML:2.0:cm:bearer")) {
      data = sx_child(confirmation, ASSERT_NS, "SubjectConfirmationData");
      if (data) break;
    }
  }
  const char *times[] = {sx_attr(conditions, "NotBefore"), sx_attr(conditions, "NotOnOrAfter"), sx_attr(data, "NotOnOrAfter")};
  for (size_t i = 0; i < 3; i++) {
    femu_i128_t limit;
    if (!times[i] || femu_parse_rfc3339(STR(times[i]), &limit, NULL) != FEMU_CLOCK_OK) continue;
    if (saml_time_refused(i == 0, femu_i128_cmp(now, limit))) {
      char at[FEMU_RFC3339_MAX_BYTES], bound[FEMU_RFC3339_MAX_BYTES];
      saml_instant(now, at);
      saml_instant(limit, bound);
      if (!i) return REFUSE("Current instant, %s, is before NotBefore attribute, %s", at, bound);
      return REFUSE("Current instant, %s, is on or after NotOnOrAfter attribute, %s", at, bound);
    }
  }
  const char *a = sx_attr(response, "InResponseTo"), *b = sx_attr(data, "InResponseTo");
  switch (saml_correlation(request != NULL, a && b, request && a && b && !strcmp(request, a) && !strcmp(request, b))) {
    case 1: return REFUSE("InResponseTo attribute must be present in both Response and SubjectConfirmationData.", "", "");
    case 2: return REFUSE("InResponseTo in both Response and SubjectConfirmationData must match the request ID.", "", "");
  }
  femu_sbuf_puts(out, "{\"attributes\":{");
  if (!saml_attributes(assertion, out)) return false;
  femu_sbuf_puts(out, "}");
  if (saml_subject_email(sub.ptr, sub.len)) {
    femu_slice_t key = auth_email_key(out->arena, sub);
    if (!key.ptr || key.len < 6U) return false;
    femu_sbuf_puts(out, ",\"email\":");
    femu_sbuf_put_json_str(out, femu_slice_from_bytes(key.ptr + 6U, key.len - 6U));
    femu_sbuf_puts(out, ",\"email_verified\":true");
  }
  femu_sbuf_puts(out, ",\"sub\":");
  femu_sbuf_put_json_str(out, sub);
  return femu_sbuf_puts(out, "}");
}

size_t saml_conditions(sx *response, sx *assertion, const char *callback, const char *idp, const char *sp,
                       const char *request, int64_t seconds, uint32_t nanos, uint8_t *output, size_t capacity) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) return 0;
  femu_sbuf_t out;
  femu_sbuf_init(&out, &arena, 512U);
  size_t len = 0;
  if (saml_claims(response, assertion, callback, idp, sp, request, femu_i128_from_sec_nanos(seconds, nanos), &out)
      && !out.oom && out.len <= capacity) {
    len = out.len;
    memcpy(output, out.buf, len);
  }
  femu_sbuf_free(&out);
  femu_arena_destroy(&arena);
  return len;
}
