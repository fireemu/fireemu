#include "femu_fs_json_syntax.h"

#include <string.h>

#include "femu_services_internal.h"

#include "femu_fs_pipeline_chain.h"
#include "femu_fs_json_decisions.h"
#include "femu_fs_syntax_reply.h"

/* The two recorded short bodies are the first 40 bytes and the last eight. Repeat the opener and closer for the recorded nesting depths. */
static const uint8_t kRecordedPipeline[] =
      "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/ne\"}]},"
      "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":"
      "{\"functionValue\":{\"name\":\"array\",\"args\":["
      "{\"fieldReferenceValue\":\"i\"}"
      "]}}"
      "}}}]}]}}}"
      "not json";
_Static_assert(sizeof(kRecordedPipeline) == 242U, "Recorded pipeline template size");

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
    size_t capacity = femu_fs_message_capacity(message.len, strlen(suffix), SIZE_MAX);
    if (capacity == 0U) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
    femu_sbuf_init(&mb, arena, capacity);
    if (message.len > 0U) (void)femu_sbuf_put(&mb, message.ptr, message.len);
    (void)femu_sbuf_puts(&mb, suffix);
    if (!femu_sbuf_finish_arena(&mb, &full_msg)) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }

  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  if (streaming) (void)femu_sbuf_put_byte(&b, '[');
  uint8_t head[] = "{\"error\":{\"code\":000,\"message\":";
  femu_fs_status_digits(code, head + sizeof("{\"error\":{\"code\":") - 1U);
  (void)femu_sbuf_put(&b, head, sizeof(head) - 1U);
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
static uint32_t fs_js_container_depth(const femu_json_val_t *v) {
  if (v->kind == FEMU_JSON_ARRAY) {
    uint32_t best = 1U;
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      uint32_t d = fs_js_container_depth(&v->u.array_val.items[i]);
      best = femu_fs_js_enclosing_depth(best, d);
    }
    return best;
  }
  if (v->kind == FEMU_JSON_OBJECT) {
    uint32_t best = 1U;
    for (size_t i = 0U; i < v->u.object_val.count; i++) {
      uint32_t d = fs_js_container_depth(v->u.object_val.members[i].value);
      best = femu_fs_js_enclosing_depth(best, d);
    }
    return best;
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
  femu_json_esf_status_t status = femu_json_esf_visit_ex(body, pipeline && !strict, !pipeline, arena, out_val, &diag, NULL, NULL);
  if (status == FEMU_JSON_ESF_ERR_OOM) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  /* Render before fallback to preserve arena consumption and allocation failure precedence. */
  femu_slice_t message = {0};
  if (status == FEMU_JSON_ESF_ERR_SYNTAX && !femu_json_esf_render(&diag, body, arena, &message))
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;

  uint32_t plan = femu_fs_js_rest_plan(pipeline, strict, status == FEMU_JSON_ESF_ERR_SYNTAX);
  if (plan == FEMU_FS_JS_ACCEPT) return FEMU_FS_JSON_SYNTAX_OK;

  if (plan == FEMU_FS_JS_CHECK_RECORDED) {
    if (fs_js_is_recorded_pipeline_raw_body(body.ptr, body.len, kRecordedPipeline)) {
      return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", message, NULL, true,
                                     out_http_status, out_reason, out_ct, out_body);
    }
    return fs_js_write_error_reply(
        arena, 501U, "Not Implemented", "UNIMPLEMENTED", message,
        "; production has not refused a request of this shape with this text, so this refusal is not observed locally",
        true, out_http_status, out_reason, out_ct, out_body);
  }

  if (plan == FEMU_FS_JS_PIPELINE_ERROR) {
    femu_slice_t msg = diag.kind == FEMU_JSON_ESF_DEPTH ? message : femu_slice_from_cstr("Payload isn't valid for request.");
    return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", msg, NULL, true,
                                   out_http_status, out_reason, out_ct, out_body);
  }

  /* The strict pipeline uses the RFC parse as a check. The emulator REST fallback consumes its result. */
  if (plan == FEMU_FS_JS_CHECK_RFC || plan == FEMU_FS_JS_TRY_FALLBACK) {
    femu_json_val_t rfc;
    femu_json_parse_opts_t opts = {128U, false};
    femu_json_err_t err = femu_json_parse_ex(body, arena, opts, &rfc, NULL);
    if (err == FEMU_JSON_ERR_OOM) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
    if (femu_fs_js_rfc_accept(err == FEMU_JSON_OK, err == FEMU_JSON_OK ? fs_js_container_depth(&rfc) : 0U)) {
      if (plan == FEMU_FS_JS_TRY_FALLBACK) *out_val = rfc;
      return FEMU_FS_JSON_SYNTAX_OK;
    }
    if (plan == FEMU_FS_JS_CHECK_RFC) {
      return fs_js_write_error_reply(
          arena, 501U, "Not Implemented", "UNIMPLEMENTED",
          femu_slice_from_cstr("a body only production's lenient grammar reads is not observed locally for executePipeline"),
          NULL, true, out_http_status, out_reason, out_ct, out_body);
    }
  }

  bool streaming = femu_fs_json_syntax_is_streaming_path(path_raw);
  return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", message, NULL, streaming,
                                 out_http_status, out_reason, out_ct, out_body);
}
