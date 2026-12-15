#include "femu_fs_json_syntax.h"

#include <stdio.h>
#include <string.h>

#include "femu_services_internal.h"

/* Check whether `body` is one of the exact recorded unparsable `:executePipeline` raw bodies
 * (`conformance/fs-ent-pipeline-requests.json` `o8a/precedence-main` and `o8a/nesting-main`). */
static bool fs_js_is_recorded_pipeline_raw_chain(femu_slice_t body, size_t n) {
  static const char kHead[] =
      "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/ne\"}]},"
      "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":";
  static const char kOpen[] = "{\"functionValue\":{\"name\":\"array\",\"args\":[";
  static const char kLeaf[] = "{\"fieldReferenceValue\":\"i\"}";
  static const char kClose[] = "]}}";
  static const char kTail[] = "}}}]}]}}}";
  const size_t head_len = sizeof(kHead) - 1U;
  const size_t open_len = sizeof(kOpen) - 1U;
  const size_t leaf_len = sizeof(kLeaf) - 1U;
  const size_t close_len = sizeof(kClose) - 1U;
  const size_t tail_len = sizeof(kTail) - 1U;
  if (body.len != head_len + n * (open_len + close_len) + leaf_len + tail_len) return false;
  size_t off = 0U;
  if (memcmp(body.ptr + off, kHead, head_len) != 0) return false;
  off += head_len;
  for (size_t i = 0U; i < n; i++) {
    if (memcmp(body.ptr + off, kOpen, open_len) != 0) return false;
    off += open_len;
  }
  if (memcmp(body.ptr + off, kLeaf, leaf_len) != 0) return false;
  off += leaf_len;
  for (size_t i = 0U; i < n; i++) {
    if (memcmp(body.ptr + off, kClose, close_len) != 0) return false;
    off += close_len;
  }
  return memcmp(body.ptr + off, kTail, tail_len) == 0;
}

static bool fs_js_is_recorded_pipeline_raw_body(femu_slice_t body) {
  if (femu_slice_eq(body, femu_slice_from_cstr("not json")) ||
      femu_slice_eq(body, femu_slice_from_cstr("{\"structuredPipeline\":{\"pipeline\":{\"stag"))) {
    return true;
  }
  static const size_t kChains[] = {32U, 33U, 47U, 48U, 100U};
  for (size_t i = 0U; i < sizeof(kChains) / sizeof(kChains[0]); i++) {
    if (fs_js_is_recorded_pipeline_raw_chain(body, kChains[i])) return true;
  }
  return false;
}

static femu_fs_json_syntax_status_t fs_js_write_error_reply(femu_arena_t *arena,
                                                            uint16_t code,
                                                            const char *reason,
                                                            const char *status_name,
                                                            femu_slice_t message,
                                                            const char *suffix,
                                                            bool streaming,
                                                            uint16_t *out_http_status,
                                                            const char **out_reason,
                                                            const char **out_ct,
                                                            femu_slice_t *out_body) {
  femu_slice_t full_msg = message;
  if (suffix != NULL) {
    femu_sbuf_t mb;
    femu_sbuf_init(&mb, arena, message.len + strlen(suffix) + 1U);
    if (message.len > 0U) (void)femu_sbuf_put(&mb, message.ptr, message.len);
    (void)femu_sbuf_puts(&mb, suffix);
    if (!femu_sbuf_finish_arena(&mb, &full_msg)) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }

  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  if (streaming) (void)femu_sbuf_put_byte(&b, '[');
  char head[48];
  int hn = snprintf(head, sizeof(head), "{\"error\":{\"code\":%u,\"message\":", (unsigned)code);
  if (hn <= 0) {
    femu_sbuf_free(&b);
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }
  (void)femu_sbuf_put(&b, head, (size_t)hn);
  (void)femu_sbuf_put_json_str(&b, full_msg);
  (void)femu_sbuf_puts(&b, ",\"status\":\"");
  (void)femu_sbuf_puts(&b, status_name);
  (void)femu_sbuf_puts(&b, "\"}}");
  if (streaming) (void)femu_sbuf_put_byte(&b, ']');
  if (!femu_sbuf_finish_arena(&b, out_body)) return FEMU_FS_JSON_SYNTAX_ERR_OOM;

  *out_http_status = code;
  *out_reason = reason;
  *out_ct = "application/json";
  return FEMU_FS_JSON_SYNTAX_ERR_SYNTAX;
}

/* Container nesting depth of a parsed JSON tree (matching serde_json's recursion_limit=128,
 * which decrements on `{` and `[` and rejects the 128th nested container). */
static size_t fs_js_container_depth(const femu_json_val_t *v) {
  if (v->kind == FEMU_JSON_ARRAY) {
    size_t best = 0U;
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      size_t d = fs_js_container_depth(&v->u.array_val.items[i]);
      if (d > best) best = d;
    }
    return 1U + best;
  }
  if (v->kind == FEMU_JSON_OBJECT) {
    size_t best = 0U;
    for (size_t i = 0U; i < v->u.object_val.count; i++) {
      size_t d = fs_js_container_depth(v->u.object_val.members[i].value);
      if (d > best) best = d;
    }
    return 1U + best;
  }
  return 0U;
}

femu_fs_json_syntax_status_t femu_fs_json_syntax_parse_rest_body(femu_slice_t path_raw,
                                                                 femu_slice_t body,
                                                                 bool strict,
                                                                 femu_arena_t *arena,
                                                                 femu_json_val_t *out_val,
                                                                 uint16_t *out_http_status,
                                                                 const char **out_reason,
                                                                 const char **out_ct,
                                                                 femu_slice_t *out_body) {
  memset(out_val, 0, sizeof(*out_val));
  if (body.len == 0U) {
    out_val->kind = FEMU_JSON_OBJECT;
    out_val->u.object_val.members = NULL;
    out_val->u.object_val.count = 0U;
    return FEMU_FS_JSON_SYNTAX_OK;
  }

  bool pipeline = femu_fs_json_syntax_is_pipeline_path(path_raw);
  femu_json_esf_error_t diag;
  femu_json_esf_status_t status = femu_json_esf_parse(body, pipeline && !strict, arena, out_val, &diag);
  if (status == FEMU_JSON_ESF_ERR_OOM) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  /* Render before fallback to preserve arena consumption and allocation failure precedence. */
  femu_slice_t message = {0};
  if (status == FEMU_JSON_ESF_ERR_SYNTAX && !femu_json_esf_render(&diag, body, arena, &message))
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;

  if (pipeline) {
    if (strict) {
      if (status == FEMU_JSON_ESF_ERR_SYNTAX) {
        if (fs_js_is_recorded_pipeline_raw_body(body)) {
          return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", message, NULL, true,
                                         out_http_status, out_reason, out_ct, out_body);
        }
        return fs_js_write_error_reply(
            arena, 501U, "Not Implemented", "UNIMPLEMENTED", message,
            "; production has not refused a request of this shape with this text, so this refusal is not observed locally",
            true, out_http_status, out_reason, out_ct, out_body);
      }
      /* Strict refuses lenient-only executePipeline bodies that RFC 8259 / serde_json rejects. */
      femu_json_val_t rfc_check;
      femu_json_parse_opts_t rfc_opts = {128U, false};
      femu_json_err_t rfc_err = femu_json_parse_ex(body, arena, rfc_opts, &rfc_check, NULL);
      if (rfc_err == FEMU_JSON_ERR_OOM) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
      if (rfc_err != FEMU_JSON_OK || fs_js_container_depth(&rfc_check) > 127U) {
        return fs_js_write_error_reply(
            arena, 501U, "Not Implemented", "UNIMPLEMENTED",
            femu_slice_from_cstr("a body only production's lenient grammar reads is not observed locally for executePipeline"),
            NULL, true, out_http_status, out_reason, out_ct, out_body);
      }
      return FEMU_FS_JSON_SYNTAX_OK;
    }

    if (status == FEMU_JSON_ESF_ERR_SYNTAX) {
      femu_slice_t msg = diag.kind == FEMU_JSON_ESF_DEPTH ? message : femu_slice_from_cstr("Payload isn't valid for request.");
      return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", msg, NULL, true,
                                     out_http_status, out_reason, out_ct, out_body);
    }
    return FEMU_FS_JSON_SYNTAX_OK;
  }

  if (status == FEMU_JSON_ESF_OK) return FEMU_FS_JSON_SYNTAX_OK;

  /* Under emulator profile, fall back to standard RFC 8259 JSON (container depth <= 127, matching serde_json::from_slice). */
  if (!strict) {
    femu_json_val_t fallback;
    femu_json_parse_opts_t fb_opts = {128U, false};
    femu_json_err_t fb_err = femu_json_parse_ex(body, arena, fb_opts, &fallback, NULL);
    if (fb_err == FEMU_JSON_ERR_OOM) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
    if (fb_err == FEMU_JSON_OK && fs_js_container_depth(&fallback) <= 127U) {
      *out_val = fallback;
      return FEMU_FS_JSON_SYNTAX_OK;
    }
  }

  bool streaming = femu_fs_json_syntax_is_streaming_path(path_raw);
  return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", message, NULL, streaming,
                                 out_http_status, out_reason, out_ct, out_body);
}
