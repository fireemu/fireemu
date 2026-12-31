/* --- Admin `POST projects/{p}/accounts` (`admin_create`) --- */

/* What an account creation request asks for, each text bounded and free of control characters. */
typedef struct {
  femu_slice_t uid, email, password, phone, display_name, photo_url;
  bool email_verified, disabled;
} auth_admin_create_request_t;

/* Reads and judges the request in the reference's order. Returns the refusal's message, NULL when the
 * request holds, or "" when out of memory. */
static const char *auth_admin_create_parse(const femu_services_t *svc,
                                           const femu_json_val_t *jb,
                                           femu_arena_t *arena,
                                           auth_admin_create_request_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t raw_phone;
  if (!auth_opt_str(jb, "email", &out->email)) return "INVALID_ARGUMENT : email must be a string";
  if (!auth_opt_str(jb, "password", &out->password) ||
      !auth_opt_str(jb, "phoneNumber", &raw_phone) || !auth_opt_str(jb, "localId", &out->uid) ||
      !auth_opt_str(jb, "displayName", &out->display_name) || !auth_opt_str(jb, "photoUrl", &out->photo_url) ||
      !auth_opt_bool(jb, "emailVerified", false, &out->email_verified) ||
      !auth_opt_bool(jb, "disabled", false, &out->disabled)) {
    return "INVALID_ARGUMENT : a member has the wrong type";
  }
  if (out->password.ptr != NULL) {
    const char *weak = femu_auth_password_refusal_text(femu_auth_password_refusal(out->password.ptr, out->password.len));
    if (weak != NULL) return weak;
    /* The account's password is set as a change (`set_password`, store.rs 5052-5059). */
    weak = auth_config_password_policy_refusal(svc, out->password, false, NULL, arena);
    if (weak != NULL) return weak;
  }
  if (raw_phone.ptr != NULL) {
    bool oom = false;
    if (!auth_normalize_phone(raw_phone, arena, &out->phone, &oom)) return oom ? "" : "INVALID_PHONE_NUMBER : Invalid format.";
    femu_slice_t owner;
    if (auth_index_names(&svc->auth_store, auth_phone_key(arena, out->phone), &owner)) return "PHONE_NUMBER_EXISTS";
  }
  bool name_control = femu_auth_has_control(out->display_name.ptr, out->display_name.len);
  uint32_t invalid = femu_auth_profile_error(name_control, !name_control && femu_auth_has_control(out->photo_url.ptr, out->photo_url.len),
                                            out->display_name.len, out->photo_url.len, FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES);
  if (invalid == 1U) return "INVALID_ARGUMENT : displayName must not contain control characters";
  if (invalid == 2U) return "INVALID_ARGUMENT : photoUrl must not contain control characters";
  if (invalid == 3U) {
    return "INVALID_ARGUMENT : a profile member is too long";
  }
  if (out->email.ptr != NULL && !femu_auth_email_storable(out->email.ptr, out->email.len, femu_utf8_validate(out->email.ptr, out->email.len))) return "INVALID_EMAIL";
  return NULL;
}

static const char *auth_admin_phone_factors(const femu_services_t *svc,
                                            const femu_json_val_t *entries,
                                            bool account_disabled,
                                            const auth_user_rec_t *existing,
                                            femu_i128_t now,
                                            femu_arena_t *arena,
                                            femu_slice_t *out_json,
                                            size_t *out_count);

/* The administrator creates an account with any of an address, a password, a number, a profile and phone
 * second factors (`mfaInfo`), enabled or not; it has not signed in. Nothing is stored unless every part holds. */
static bool auth_admin_create(femu_services_t *svc,
                              const femu_json_val_t *jb,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  auth_admin_create_request_t want;
  const char *refusal = auth_admin_create_parse(svc, jb, arena, &want);
  if (refusal != NULL && refusal[0] == '\0') return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
  femu_slice_t factors_json;
  size_t factor_count = 0U;
  refusal = auth_admin_phone_factors(svc, femu_json_object_get(jb, femu_slice_from_cstr("mfaInfo")), want.disabled, NULL, now,
                                     arena, &factors_json, &factor_count);
  if (refusal != NULL && refusal[0] == '\0') return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
  uint64_t units = femu_auth_utf16_units(want.uid.ptr, want.uid.len);
  uint32_t invalid_uid = femu_auth_uid_error(units, FEMU_AUTH_MAX_LOCAL_ID_UTF16_UNITS,
                                            units <= FEMU_AUTH_MAX_LOCAL_ID_UTF16_UNITS && femu_auth_has_control(want.uid.ptr, want.uid.len));
  if (invalid_uid == 1U) {
    return auth_reply_backend_error(out_status, out_reason, out_content_type, out_body);
  }
  if (invalid_uid == 2U) {
    return auth_reply_invalid(arena, "INVALID_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
  }
  auth_user_rec_t rec;
  memset(&rec, 0, sizeof(rec));
  uint64_t next_seq = svc->next_uid_seq;
  const femu_json_val_t *local_id = femu_json_object_get(jb, femu_slice_from_cstr("localId"));
  bool generated = want.uid.len == 0U &&
                   (svc->profile.kind != FEMU_PROFILE_STRICT || !local_id || local_id->kind != FEMU_JSON_STRING);
  if (generated) {
    if (!alloc_unique_auto_uid(svc->jwt_secret, &svc->auth_store, svc->next_uid_seq, arena, &rec.uid, &next_seq)) {
      return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
    }
  } else {
    femu_slice_t existing;
    if (auth_index_names(&svc->auth_store, auth_uid_key(arena, want.uid), &existing)) {
      return auth_reply_invalid(arena, "DUPLICATE_LOCAL_ID", out_status, out_reason, out_content_type, out_body);
    }
    rec.uid = want.uid;
  }
  if (want.email.len > 0U && auth_email_taken(&svc->auth_store, arena, want.email, femu_slice_from_bytes(NULL, 0U))) {
    return auth_reply_invalid(arena, "EMAIL_EXISTS", out_status, out_reason, out_content_type, out_body);
  }
  char password_hex[65];
  rec.email = femu_slice_from_cstr("");
  if (want.email.len > 0U) {
    femu_slice_t key = auth_email_key(arena, want.email);
    if (key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
    rec.email = auth_stored_email(key);
  }
  rec.email_verified = want.email.len > 0U && want.email_verified;
  rec.phone_number = want.phone;
  rec.display_name = want.display_name;
  rec.photo_url = want.photo_url;
  rec.disabled = want.disabled;
  rec.admin_created = svc->profile.kind == FEMU_PROFILE_STRICT;
  rec.mfa_factors_json = factors_json;
  rec.token_version = svc->next_token_version;
  auth_mark_created(AUTH_CREATED_FIELDS(&rec), auth_instant_millis(now));
  if (want.password.ptr != NULL) {
    auth_hash_password_hex(svc, want.password, password_hex);
    rec.password_hash = femu_slice_from_bytes((const uint8_t *)password_hex, 64U);
    auth_mark_password_set(AUTH_PASSWORD_FIELDS(&rec), auth_instant_millis(now));
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 192U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"identitytoolkit#SignupNewUserResponse\",\"localId\":");
  (void)femu_sbuf_put_json_str(&b, rec.uid);
  (void)femu_sbuf_puts(&b, ",\"email\":");
  /* Admin creation echoes the input spelling, including in strict mode. */
  (void)femu_sbuf_put_json_str(&b, want.email.len > 0U ? want.email : rec.email);
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t answer;
  if (!femu_sbuf_finish_arena(&b, &answer)) return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);

  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (!auth_staged_put_user(&staged, &rec, arena)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  if (!auth_stage_user_event(svc, 0U, &rec, false, now, arena)) {
    femu_btree_destroy(&staged);
    return femu_services_reply_svc_err(FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type,
                                       out_body);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  svc->next_token_version = rec.token_version + 1ULL;
  svc->next_oob_seq += factor_count;
  if (generated) svc->next_uid_seq = next_seq;
  auth_commit_user_event(svc);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = answer;
  return true;
}

/* --- Management API `customAttributes` (`parse_custom_claims`) --- */

/* Both management routes parse the same object. The batch limit is reported as a row error. */
static const char *auth_account_claims(femu_slice_t text, femu_arena_t *arena, bool batch, auth_user_rec_t *user) {
  if (!femu_auth_attributes_parse(batch, text.ptr != NULL, text.len)) return NULL;
  if (text.len > FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES) return "CLAIMS_TOO_LARGE";
  femu_json_val_t *claims = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
  femu_slice_t copy = femu_svc_arena_dup(arena, text);
  if (claims == NULL || copy.ptr == NULL) return "";
  femu_auth_attributes_result_t read = femu_auth_read_attributes(copy, arena, claims);
  if (read.kind != FEMU_ATTRIBUTES_OBJECT) return read.kind == FEMU_ATTRIBUTES_OOM ? "" : read.message;
  for (size_t i = 0U; i < claims->u.object_val.count; i++) {
    femu_slice_t name = claims->u.object_val.members[i].key;
    uint32_t invalid = femu_auth_custom_name_error(name.len, name.len != 0U && FEMU_AUTH_NAMED(name, kAuthReservedClaims));
    if (invalid == 1U) return "FORBIDDEN_CLAIM : ";
    if (invalid == 0U) continue;
    /* Production names only the claim. */
    size_t capacity = femu_auth_record_size(24U, name.len, 0U, SIZE_MAX);
    if (capacity == 0U) return "";
    char *message = (char *)femu_arena_alloc(arena, capacity);
    if (message == NULL) return "";
    snprintf(message, capacity, "FORBIDDEN_CLAIM : %.*s", (int)name.len, (const char *)name.ptr);
    return message;
  }
  user->custom_claims = claims;
  user->custom_attributes_text = copy;
  return NULL;
}

/* --- Admin `accounts:batchCreate` (`admin_batch_create`) --- */

#define FEMU_AUTH_BATCH_MAX_ROWS 1000U

/* A proto3 JSON decoding refusal as production sends it (reference `proto_field_error`): the gRPC status name, an
 * `errors` entry without a domain, and a `BadRequest` violation naming the proto field. */
static bool auth_reply_proto_field_error(femu_arena_t *arena,
                                         femu_slice_t field,
                                         femu_slice_t message,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  femu_sbuf_t b;
  size_t fixed = femu_auth_record_size(256U, field.len, field.len, SIZE_MAX);
  size_t capacity = femu_auth_message_capacity(message.len, fixed, SIZE_MAX);
  if (fixed == 0U || capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"errors\":[{\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, ",\"reason\":\"invalid\"}],\"status\":\"INVALID_ARGUMENT\"");
  (void)femu_sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":");
  (void)femu_sbuf_put_json_str(&b, field);
  (void)femu_sbuf_puts(&b, ",\"description\":");
  (void)femu_sbuf_put_json_str(&b, message);
  (void)femu_sbuf_puts(&b, "}]}]}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_content_type = "application/json";
  return true;
}



/* A row's millisecond timestamp (`createdAt`, `lastLoginAt`): an integer or its decimal text. `*present` is false
 * for an absent or null member; `false` for a value that is neither. */
static bool auth_batch_millis(const femu_json_val_t *row, const char *name, bool *present, int64_t *out) {
  const femu_json_val_t *v = row->kind == FEMU_JSON_OBJECT ? femu_json_object_get(row, femu_slice_from_cstr(name)) : NULL;
  uint32_t action = femu_auth_batch_date(v == NULL || v->kind == FEMU_JSON_NULL,
                                         v != NULL && v->kind == FEMU_JSON_INT64, v != NULL && v->kind == FEMU_JSON_STRING);
  *present = action != 0U;
  if (action == 0U) return true;
  if (action == 1U) {
    *out = v->u.int64_val;
    return true;
  }
  return action == 2U && femu_svc_decimal_i64(v->u.str_val.ptr, 0U, v->u.str_val.len, out);
}

/* Decode timestamps in both profiles and byte fields only in strict. A malformed field
 * rejects the whole request before any row is imported. Return true when a reply was written. */
static bool auth_batch_rows_undecodable(const femu_json_val_t *rows,
                                        bool strict,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_content_type,
                                        femu_slice_t *out_body) {
  static const char *const kMillis[2][2] = {{"createdAt", "created_at"}, {"lastLoginAt", "last_login_at"}};
  static const char *const kBytes[2][2] = {{"passwordHash", "password"}, {"salt", "salt"}};
  size_t byte_count = femu_auth_batch_byte_count(strict);
  for (size_t i = 0U; i < rows->u.array_val.count; i++) {
    const femu_json_val_t *row = &rows->u.array_val.items[i];
    if (row->kind != FEMU_JSON_OBJECT) continue;
    const char *type = NULL;
    const char *member = NULL;
    const femu_json_val_t *value = NULL;
    for (size_t k = 0U; k < 2U && type == NULL; k++) {
      bool present;
      int64_t millis;
      if (auth_batch_millis(row, kMillis[k][0], &present, &millis)) continue;
      type = "TYPE_INT64";
      member = kMillis[k][1];
      value = femu_json_object_get(row, femu_slice_from_cstr(kMillis[k][0]));
    }
    for (size_t k = 0U; k < byte_count && type == NULL; k++) {
      const femu_json_val_t *v = femu_json_object_get(row, femu_slice_from_cstr(kBytes[k][0]));
      bool text = v != NULL && v->kind == FEMU_JSON_STRING;
      bool marker = text && femu_svc_prefix(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)"fakeHash:", sizeof("fakeHash:") - 1U);
      bool valid = text && !marker && femu_pwhash_base64_valid(v->u.str_val);
      if (!femu_auth_batch_byte_check(v != NULL, text, marker, valid)) continue;
      type = "TYPE_BYTES";
      member = kBytes[k][1];
      value = v;
    }
    if (type == NULL) continue;
    char field[64];
    size_t fn = femu_google_indexed(field, sizeof(field), "users", i, false, member);
    femu_sbuf_t msg;
    femu_sbuf_init(&msg, arena, 160U);
    if (type[5] == 'B') {
      (void)femu_sbuf_puts(&msg, "Base64 decoding failed for ");
      auth_put_rust_debug_str(&msg, value->u.str_val);
    } else {
      femu_slice_t text;
      if (femu_json_write(value, arena, &text) != FEMU_JSON_OK) {
        femu_sbuf_free(&msg);
        return auth_reply_oom(arena, AUTH_OUT);
      }
      (void)femu_sbuf_put(&msg, text.ptr, text.len);
    }
    femu_slice_t detail;
    if (!femu_sbuf_finish_arena(&msg, &detail)) return auth_reply_oom(arena, AUTH_OUT);
    femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr(field),
                                                   femu_slice_from_cstr(type), FEMU_GOOGLE_LITERAL, detail);
    if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
    return auth_reply_proto_field_error(arena, femu_slice_from_bytes((const uint8_t *)field, (size_t)fn), message, AUTH_OUT);
  }
  return false;
}

typedef struct {
  femu_slice_t key;
  size_t index;
  size_t split;
} auth_batch_key_t;

static int auth_batch_key_cmp(const void *pa, const void *pb) {
  const auth_batch_key_t *a = (const auth_batch_key_t *)pa;
  const auth_batch_key_t *b = (const auth_batch_key_t *)pb;
  int order = femu_slice_cmp(a->key, b->key);
  return femu_auth_batch_order(order, a->index, b->index);
}

static const auth_batch_key_t *auth_batch_first_repeat(const auth_batch_key_t *keys, size_t count) {
  const auth_batch_key_t *found = NULL;
  size_t earliest = SIZE_MAX;
  for (size_t i = 1U; i < count; i++) {
    bool equal = femu_slice_eq(keys[i - 1U].key, keys[i].key);
    if (femu_auth_batch_earlier_repeat(equal, keys[i].index, earliest)) {
      found = &keys[i];
      earliest = found->index;
    }
  }
  return found;
}

static const femu_json_val_t *auth_batch_providers(const femu_json_val_t *row) {
  const femu_json_val_t *items = femu_json_object_get(row, femu_slice_from_cstr("providerUserInfo"));
  return items != NULL && items->kind == FEMU_JSON_ARRAY ? items : NULL;
}

/* The emulator compares the literal joined string, even when a component contains a colon.
 * Keep the original split point for the diagnostic about the second occurrence. */
static bool auth_batch_provider_keys(const femu_json_val_t *rows, femu_arena_t *arena,
                                     auth_batch_key_t **out_keys, size_t *out_count) {
  const femu_json_val_t *items = rows->u.array_val.items;
  size_t total = 0U;
  for (size_t i = 0U; i < rows->u.array_val.count; i++) {
    const femu_json_val_t *list = auth_batch_providers(&items[i]);
    if (list == NULL) continue;
    if (list->u.array_val.count == 0U) continue;
    total = femu_auth_owner_buffer(total, list->u.array_val.count, SIZE_MAX / sizeof(auth_batch_key_t));
    if (total == 0U) return false;
  }
  if (total < 2U) return true;
  auth_batch_key_t *keys = (auth_batch_key_t *)femu_arena_calloc(arena, total, sizeof(*keys));
  if (keys == NULL) return false;
  size_t used = 0U;
  for (size_t i = 0U; i < rows->u.array_val.count; i++) {
    const femu_json_val_t *list = auth_batch_providers(&items[i]);
    if (list == NULL) continue;
    for (size_t j = 0U; j < list->u.array_val.count; j++) {
      const femu_json_val_t *item = &list->u.array_val.items[j];
      femu_slice_t provider, raw = {0};
      bool provider_type = auth_opt_str(item, "providerId", &provider);
      bool raw_type = provider_type && provider.ptr != NULL && auth_opt_str(item, "rawId", &raw);
      if (!femu_auth_batch_identity(provider_type, provider.ptr != NULL, raw_type, raw.ptr != NULL)) continue;
      if (!femu_auth_batch_provider_fits(provider.len, raw.len, SIZE_MAX)) return false;
      size_t length = provider.len + 1U + raw.len;
      uint8_t *joined = (uint8_t *)femu_arena_alloc(arena, length);
      if (joined == NULL) return false;
      memcpy(joined, provider.ptr, provider.len);
      joined[provider.len] = ':';
      memcpy(joined + provider.len + 1U, raw.ptr, raw.len);
      keys[used] = (auth_batch_key_t){femu_slice_from_bytes(joined, length), used, provider.len};
      used++;
    }
  }
  *out_keys = keys;
  *out_count = used;
  return true;
}

/* Report the first repeated key of this kind, or an empty slice on success. Only allocation failure returns false. */
static bool auth_batch_key_refusal(const femu_json_val_t *rows, uint32_t kind, bool strict,
                                    femu_arena_t *arena, femu_slice_t *message) {
  auth_batch_key_t *keys = NULL;
  size_t used = 0U;
  *message = (femu_slice_t){0};
  if (kind == FEMU_BATCH_PROVIDER) {
    if (!auth_batch_provider_keys(rows, arena, &keys, &used)) return false;
  } else {
    size_t count = rows->u.array_val.count;
    keys = (auth_batch_key_t *)femu_arena_calloc(arena, count, sizeof(*keys));
    if (keys == NULL) return false;
    for (size_t i = 0U; i < count; i++) {
      const femu_json_val_t *row = &rows->u.array_val.items[i];
      femu_slice_t key;
      if (kind == FEMU_BATCH_EMAIL) {
        key = auth_json_str_member(row, "email");
        uint32_t action = femu_auth_batch_email(key.len, strict);
        if (action == 0U) continue;
        if (action == 2U) key = auth_email_key(arena, key);
        if (key.ptr == NULL) return false;
      } else {
        if (!auth_opt_str(row, "localId", &key)) continue;
        if (key.ptr == NULL) key = femu_slice_from_cstr("");
      }
      keys[used++] = (auth_batch_key_t){key, i, 0U};
    }
  }
  if (used < 2U) return true;
  qsort(keys, used, sizeof(*keys), auth_batch_key_cmp);
  const auth_batch_key_t *found = auth_batch_first_repeat(keys, used);
  if (found == NULL) return true;
  femu_sbuf_t text;
  femu_sbuf_init(&text, arena, 128U);
  if (kind == FEMU_BATCH_PROVIDER) {
    size_t start, count;
    if (!femu_auth_batch_split(found->key.len, found->split, &start, &count)) {
      femu_sbuf_free(&text);
      return false;
    }
    (void)femu_sbuf_puts(&text, "DUPLICATE_RAW_ID : Provider id(");
    (void)femu_sbuf_put(&text, found->key.ptr, found->split);
    (void)femu_sbuf_puts(&text, "), Raw id(");
    (void)femu_sbuf_put(&text, found->key.ptr + start, count);
    (void)femu_sbuf_put_byte(&text, ')');
  } else {
    femu_slice_t spelling = kind == FEMU_BATCH_EMAIL
        ? auth_json_str_member(&rows->u.array_val.items[found->index], "email") : found->key;
    (void)femu_sbuf_puts(&text, kind == FEMU_BATCH_EMAIL ? "DUPLICATE_EMAIL : " : "DUPLICATE_LOCAL_ID : ");
    (void)femu_sbuf_put(&text, spelling.ptr, spelling.len);
  }
  return femu_sbuf_finish_arena(&text, message);
}

static void auth_put_row_error(femu_sbuf_t *errors, size_t index, femu_slice_t local_id, const char *message) {
  char head[48];
  int n = snprintf(head, sizeof(head), "%s{\"index\":%zu", errors->len > 0U ? "," : "", index);
  (void)femu_sbuf_put(errors, head, femu_auth_formatted_size(n, sizeof(head)));
  if (local_id.ptr != NULL) {
    (void)femu_sbuf_puts(errors, ",\"localId\":");
    (void)femu_sbuf_put_json_str(errors, local_id);
  }
  (void)femu_sbuf_puts(errors, ",\"message\":");
  (void)femu_sbuf_put_json_str(errors, femu_slice_from_cstr(message));
  (void)femu_sbuf_put_byte(errors, '}');
}

/* The federated identities of an imported row; `password` and `phone` entries are derived, not stored. */
static const char *auth_batch_provider_display(const femu_json_val_t *item, auth_idp_info_t *dst) {
  if (!auth_opt_str(item, "displayName", &dst->display_name)) return "INVALID_ARGUMENT : displayName must be a string";
  if (!auth_opt_str(item, "photoUrl", &dst->photo_url)) return "INVALID_ARGUMENT : photoUrl must be a string";
  femu_auth_import_empty(dst->display_name.ptr != NULL, dst->display_name.len, dst->photo_url.ptr != NULL, dst->photo_url.len,
                         &dst->display_name_empty, &dst->photo_url_empty);
  return NULL;
}

static const char *auth_batch_row_providers(const femu_json_val_t *row, auth_user_rec_t *rec) {
  const femu_json_val_t *items = femu_json_object_get(row, femu_slice_from_cstr("providerUserInfo"));
  if (items == NULL || items->kind != FEMU_JSON_ARRAY) return NULL;
  for (size_t i = 0U; i < items->u.array_val.count; i++) {
    const femu_json_val_t *item = &items->u.array_val.items[i];
    femu_slice_t provider_id, raw_id, email;
    if (!auth_opt_str(item, "providerId", &provider_id)) return "INVALID_ARGUMENT : providerId must be a string";
    bool derived = femu_slice_eq(provider_id, femu_slice_from_cstr("password")) ||
                   femu_slice_eq(provider_id, femu_slice_from_cstr("phone"));
    bool raw_text = auth_opt_str(item, "rawId", &raw_id);
    bool email_text = auth_opt_str(item, "email", &email);
    uint32_t issue = femu_auth_batch_provider_issue(derived, raw_text, provider_id.len > 0U && raw_id.len > 0U, email_text);
    if (issue == 1U) continue;
    if (issue == 2U) return "INVALID_ARGUMENT : rawId must be a string";
    if (issue == 3U) return "federatedId or (providerId & rawId) is required";
    if (issue == 4U) return "INVALID_ARGUMENT : email must be a string";
    size_t next;
    if (!femu_auth_import_slot(rec->provider_count, FEMU_AUTH_MAX_PROVIDERS, &next)) return "PROVIDER_LIMIT_EXCEEDED";
    auth_idp_info_t *dst = &rec->providers[rec->provider_count];
    rec->provider_count = next;
    dst->provider_id = provider_id;
    dst->raw_id = raw_id;
    dst->email = email;
    const char *error = auth_batch_provider_display(item, dst);
    if (error != NULL) return error;
  }
  return NULL;
}

/* One stored factor: `{"mfaEnrollmentId","displayName"?,"enrolledAt","phoneInfo"}`. */
static void auth_put_stored_phone_factor(femu_sbuf_t *b,
                                         femu_slice_t enrollment_id,
                                         femu_slice_t display_name,
                                         femu_i128_t enrolled_at,
                                         bool proto_time,
                                         femu_slice_t phone) {
  /* Production writes the time as a protobuf Timestamp (`mfa_info` 13799-13806). */
  char when[FEMU_RFC3339_MAX_BYTES];
  size_t when_len = 0U;
  if (femu_format_rfc3339(enrolled_at, proto_time, when, &when_len) != FEMU_CLOCK_OK) when_len = 0U;
  (void)femu_sbuf_puts(b, "{\"mfaEnrollmentId\":");
  (void)femu_sbuf_put_json_str(b, enrollment_id);
  if (display_name.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(b, display_name);
  }
  (void)femu_sbuf_puts(b, ",\"enrolledAt\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_bytes((const uint8_t *)when, when_len));
  if (when_len == 0U) {
    femu_timestamp_t ts = femu_services_i128_to_ts(enrolled_at);
    if (femu_auth_factor_edge(ts.seconds) != 0U) {
      char parts[96];
      (void)snprintf(parts, sizeof(parts), ",\"utcSeconds\":%" PRId64 ",\"utcNanos\":%u", ts.seconds, (unsigned)ts.nanos);
      (void)femu_sbuf_puts(b, parts);
    }
  }
  (void)femu_sbuf_puts(b, ",\"phoneInfo\":");
  (void)femu_sbuf_put_json_str(b, phone);
  (void)femu_sbuf_put_byte(b, '}');
}

/* One stored TOTP factor: `{"mfaEnrollmentId","displayName"?,"enrolledAt","totpSecret","lastStep"?}`. The secret
 * is base32; it is written nowhere else but the account's record. */
static void auth_put_stored_totp_factor(femu_sbuf_t *b,
                                        femu_slice_t enrollment_id,
                                        femu_slice_t display_name,
                                        femu_slice_t enrolled_at,
                                        femu_slice_t secret,
                                        const uint64_t *last_step) {
  (void)femu_sbuf_puts(b, "{\"mfaEnrollmentId\":");
  (void)femu_sbuf_put_json_str(b, enrollment_id);
  if (display_name.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(b, display_name);
  }
  (void)femu_sbuf_puts(b, ",\"enrolledAt\":");
  (void)femu_sbuf_put_json_str(b, enrolled_at);
  (void)femu_sbuf_puts(b, ",\"totpSecret\":");
  (void)femu_sbuf_put_json_str(b, secret);
  if (last_step != NULL) {
    char n[48];
    int len = snprintf(n, sizeof(n), ",\"lastStep\":%" PRIu64, *last_step);
    (void)femu_sbuf_put(b, n, femu_auth_formatted_size(len, sizeof(n)));
  }
  (void)femu_sbuf_put_byte(b, '}');
}

/* The reference accepts ASCII lowercase and stops decoding at the first padding character. Use the existing
 * base32 codec for the alphabet and decode, then store the normalized text privately in the account. */
static const char *auth_import_totp_secret(femu_slice_t secret, femu_arena_t *arena, femu_slice_t *out) {
  size_t len = femu_svc_find(secret.ptr, 0U, secret.len, (uint8_t)'=');
  if (len == 0U) {
    *out = femu_slice_from_cstr("");
    return NULL;
  }
  uint8_t *normalized = (uint8_t *)femu_arena_alloc_aligned(arena, len, 1U);
  if (normalized == NULL) return "";
  femu_auth_ascii_upper_copy(secret.ptr, len, normalized, len);
  *out = femu_slice_from_bytes(normalized, len);
  size_t bytes = femu_auth_base32_payload(len);
  uint8_t *decoded = bytes == 0U ? NULL : (uint8_t *)femu_arena_alloc_aligned(arena, bytes, 1U);
  if (bytes > 0U && decoded == NULL) return "";
  size_t decoded_len;
  if (!femu_base32_decode(*out, decoded, bytes, &decoded_len)) return "totpInfo.sharedSecretKey is not base32";
  return NULL;
}

static const char *auth_batch_factor_fields(const femu_json_val_t *item, femu_slice_t *enrollment_id,
                                            femu_slice_t *name, femu_slice_t *enrolled_text, femu_slice_t *phone) {
  static const char *const errors[] = {
      NULL,
      "INVALID_ARGUMENT : mfaEnrollmentId must be a string",
      "INVALID_ARGUMENT : displayName must be a string",
      "INVALID_ARGUMENT : enrolledAt must be a string",
      "INVALID_ARGUMENT : phoneInfo must be a string",
  };
  bool id_ok = auth_opt_str(item, "mfaEnrollmentId", enrollment_id);
  bool name_ok = auth_opt_str(item, "displayName", name);
  bool time_ok = auth_opt_str(item, "enrolledAt", enrolled_text);
  bool phone_ok = auth_opt_str(item, "phoneInfo", phone);
  return errors[femu_auth_mfa_import_error(id_ok, name_ok, time_ok, phone_ok)];
}

/* Imported factors require verified email. The emulator also accepts the Rust artifact's private TOTP shape.
 * Missing IDs and times default to the input position and import instant, or strict's UUID and milliseconds. */
static const char *auth_batch_row_factors(const femu_services_t *svc,
                                          const femu_json_val_t *row,
                                          femu_i128_t now,
                                          femu_arena_t *arena,
                                          uint64_t *next_enrollment_seq,
                                          auth_user_rec_t *rec) {
  const femu_json_val_t *items = femu_json_object_get(row, femu_slice_from_cstr("mfaInfo"));
  bool array = items != NULL && items->kind == FEMU_JSON_ARRAY;
  uint32_t account = femu_auth_mfa_import_account(array, array ? items->u.array_val.count : 0U, rec->email.len, rec->email_verified);
  if (account == 0U) return NULL;
  if (account == 1U) return "Second factor account requires email to be presented.";
  if (account == 2U) return "Second factor account requires email to be verified.";
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_put_byte(&b, '[');
  bool production = auth_mfa_production(svc->profile.kind);
  for (size_t i = 0U; i < items->u.array_val.count; i++) {
    const femu_json_val_t *item = &items->u.array_val.items[i];
    const femu_json_val_t *totp = femu_json_object_get(item, femu_slice_from_cstr("totpInfo"));
    uint64_t enrollment_seq;
    if (!femu_auth_mfa_import_source(production, totp != NULL && totp->kind != FEMU_JSON_NULL, next_enrollment_seq, &enrollment_seq)) {
      femu_sbuf_free(&b);
      return "Importing TOTP MFA is not supported.";
    }
    femu_slice_t enrollment_id, name, enrolled_text, phone;
    const char *field_error = auth_batch_factor_fields(item, &enrollment_id, &name, &enrolled_text, &phone);
    if (field_error != NULL) {
      femu_sbuf_free(&b);
      return field_error;
    }
    femu_i128_t enrolled_at = auth_factor_time(auth_mfa_production(svc->profile.kind), now, true);
    bool number = phone.ptr != NULL && femu_auth_phone_e164(phone.ptr, phone.len);
    bool control = number && femu_auth_has_control(enrollment_id.ptr, enrollment_id.len);
    uint32_t source = femu_auth_mfa_import_id(phone.ptr != NULL, number, control, enrollment_id.len, production);
    if (source == 0U) {
      femu_sbuf_free(&b);
      return "Phone number format is invalid";
    }
    if (source == 2U) {
      enrollment_id = auth_new_enrollment_id(svc, enrollment_seq, arena);
      if (enrollment_id.ptr == NULL) {
        femu_sbuf_free(&b);
        return "";
      }
    } else if (source == 3U) {
      char suffix[32];
      int n = snprintf(suffix, sizeof(suffix), "-mfa-%zu", i);
      size_t capacity = femu_auth_record_size(sizeof(suffix), rec->uid.len, 0U, SIZE_MAX);
      size_t length = femu_auth_formatted_size(n, sizeof(suffix));
      if (capacity == 0U || length == 0U) {
        femu_sbuf_free(&b);
        return "";
      }
      femu_sbuf_t id;
      femu_sbuf_init(&id, arena, capacity);
      (void)femu_sbuf_put(&id, rec->uid.ptr, rec->uid.len);
      if (!femu_sbuf_put(&id, (const uint8_t *)suffix, length) ||
          !femu_sbuf_finish_arena(&id, &enrollment_id)) {
        femu_sbuf_free(&id);
        femu_sbuf_free(&b);
        return "";
      }
    }
    if (enrolled_text.ptr != NULL && femu_parse_rfc3339(enrolled_text, &enrolled_at, NULL) != FEMU_CLOCK_OK) {
      enrolled_at = auth_factor_time(auth_mfa_production(svc->profile.kind), now, true);
    }
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    if (phone.ptr != NULL) {
      auth_put_stored_phone_factor(&b, enrollment_id, name, enrolled_at, production, phone);
    } else {
      femu_slice_t secret = auth_json_str_member(totp, "sharedSecretKey");
      const char *refusal = secret.ptr == NULL ? "Second factor not supported." : auth_import_totp_secret(secret, arena, &secret);
      if (refusal != NULL) {
        femu_sbuf_free(&b);
        return refusal;
      }
      char when[FEMU_RFC3339_MAX_BYTES];
      size_t when_len = 0U;
      if (femu_format_rfc3339(enrolled_at, false, when, &when_len) != FEMU_CLOCK_OK) when_len = 0U;
      auth_put_stored_totp_factor(&b, enrollment_id, name,
                                  femu_slice_from_bytes((const uint8_t *)when, when_len), secret, NULL);
    }
  }
  (void)femu_sbuf_put_byte(&b, ']');
  return femu_sbuf_finish_arena(&b, &rec->mfa_factors_json) ? NULL : "";
}


static const char *auth_batch_import_bytes(femu_slice_t text, bool strict, const char *error, femu_arena_t *arena,
                                            const femu_pwhash_spec_t **spec, femu_slice_t *bytes) {
  uint32_t mode = femu_auth_batch_byte_mode(strict, femu_pwhash_base64_valid(text));
  if (mode == 2U) return error;
  if (mode == 1U) {
    *spec = NULL;
    *bytes = text;
    return NULL;
  }
  return femu_pwhash_base64_decode(text, arena, bytes) ? NULL : "";
}

/* The password credential of an imported row (`batch_row_password`, `batch_row_imported_hash`), or the
 * row's refusal ("" when out of memory). A `rawPassword`, or a hash in the emulator's reversible `fakeHash` form,
 * is stored as this emulator's own digest; any other hash is kept with the request's spec (`spec`, NULL when the
 * request names no algorithm: such a hash is a credential no password matches) and checked at sign-in. An empty
 * hash is no credential. Production stamps an imported password, raw or hashed, with the import time. */
static const char *auth_batch_row_password(const femu_services_t *svc,
                                           const femu_json_val_t *row,
                                           const femu_pwhash_spec_t *spec,
                                           femu_i128_t now,
                                           femu_arena_t *arena,
                                           auth_user_rec_t *rec) {
  femu_slice_t raw, hash_text = {0}, salt_text;
  femu_slice_t plain = femu_slice_from_bytes(NULL, 0U);
  const bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  /* Members are read as the reference reads them: the hash only without a raw password, the salt only with a raw
   * password or a hash to import. */
  bool raw_text = auth_opt_str(row, "rawPassword", &raw);
  bool hash_string = raw_text && raw.ptr == NULL && auth_opt_str(row, "passwordHash", &hash_text);
  uint32_t source = femu_auth_password_source(raw_text, raw.ptr != NULL, hash_string, hash_text.ptr != NULL);
  if (source == 1U) return "INVALID_ARGUMENT : rawPassword must be a string";
  if (source == 3U) return "INVALID_ARGUMENT : passwordHash must be a string";
  if (source == 0U) return NULL;
  static const char kFake[] = "fakeHash:salt=";
  static const char kFakePassword[] = ":password=";
  if (source == 2U) {
    /* `validate_imported_password`: production stores a raw password below the minimum length; the maximum and the
     * control-character refusal are local bounds. */
    switch (femu_auth_imported_password_code(raw.ptr, raw.len)) {
      case 1U: return "PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Password cannot be longer than 4096 characters";
      case 2U: return "WEAK_PASSWORD : Password should be at least 6 characters";
      default: break;
    }
    if (!auth_opt_str(row, "salt", &salt_text)) return "INVALID_ARGUMENT : salt must be a string";
    plain = raw;
  } else if (femu_svc_prefix(hash_text.ptr, hash_text.len, (femu_slice_from_cstr(kFake)).ptr, (femu_slice_from_cstr(kFake)).len)) {
    size_t at = sizeof(kFake) - 1U;
    size_t mark = sizeof(kFakePassword) - 1U;
    size_t end, suffix;
    while (femu_auth_marker_span(at, mark, hash_text.len, &end, &suffix)) {
      if (memcmp(hash_text.ptr + at, kFakePassword, mark) != 0) {
        at++;
        continue;
      }
      plain = femu_slice_from_bytes(hash_text.ptr + end, suffix);
      if (plain.ptr == NULL) plain = femu_slice_from_cstr("");
      const char *refusal = femu_auth_password_refusal_text(femu_auth_password_refusal(plain.ptr, plain.len));
      if (refusal != NULL) return refusal;
      break;
    }
  }
  if (plain.ptr != NULL) {
    char *hex = (char *)femu_arena_alloc(arena, 65U);
    if (hex == NULL) return "";
    auth_hash_password_hex(svc, plain, hex);
    rec->password_hash = femu_slice_from_bytes((const uint8_t *)hex, 64U);
  } else {
    femu_slice_t hash, salt = femu_slice_from_cstr("");
    const char *refusal = auth_batch_import_bytes(hash_text, strict, "INVALID_PASSWORD_HASH", arena, &spec, &hash);
    if (refusal != NULL) return refusal;
    if (hash.len == 0U) return NULL;
    if (!auth_opt_str(row, "salt", &salt_text)) return "INVALID_ARGUMENT : salt must be a string";
    if (salt_text.ptr != NULL) {
      refusal = auth_batch_import_bytes(salt_text, strict, "INVALID_SALT", arena, &spec, &salt);
      if (refusal != NULL) return refusal;
    }
    if (!auth_imported_hash_encode(spec, hash, salt, arena, &rec->password_hash)) return "";
  }
  rec->has_password_updated_at = true;
  rec->password_updated_at_ms = auth_instant_millis(now);
  return NULL;
}

/* The parsed factors already have their default enrollment IDs. */
static bool auth_import_duplicate_factor_ids(const femu_slice_t *ids, size_t count) {
  for (size_t j = 0U; j < count; j++) {
    for (size_t k = 0U; k < j; k++) {
      if (femu_auth_text_is(ids[j].ptr, ids[j].len, ids[k].ptr, ids[k].len)) return true;
    }
  }
  return false;
}

/* Only called on parsed factors within the account limit, after applying ID defaults. */
static const char *auth_batch_stored_factor_refusal(const femu_json_val_t *items, size_t count) {
  static const char *const errors[] = {
      NULL,
      "an imported second factor has an empty enrollment id, or two share one",
      "an imported second factor has a display name with a control character",
  };
  femu_slice_t ids[FEMU_AUTH_MAX_FACTORS_PER_USER];
  bool control_name = false;
  for (size_t i = 0U; i < count; i++) {
    ids[i] = auth_json_str_member(&items[i], "mfaEnrollmentId");
    femu_slice_t display_name = auth_json_str_member(&items[i], "displayName");
    control_name = control_name || femu_auth_has_control(display_name.ptr, display_name.len);
  }
  return errors[femu_auth_mfa_batch_error(auth_import_duplicate_factor_ids(ids, count), control_name)];
}

/* Decode row fields in adapter order. The store checks control characters after the emulator's conflicts. */
static const char *auth_read_import_profile(const femu_json_val_t *row, auth_user_rec_t *rec,
                                            femu_slice_t *claims_text) {
  bool id_text = auth_opt_str(row, "localId", &rec->uid);
  bool email_text = id_text && rec->uid.len > 0U && auth_opt_str(row, "email", &rec->email);
  bool email = email_text && rec->email.ptr != NULL;
  bool at = email && femu_svc_find(rec->email.ptr, 0U, rec->email.len, (uint8_t)'@') < rec->email.len;
  uint32_t profile = femu_auth_import_profile(id_text, rec->uid.len, email_text, email, at);
  if (profile == 1U) return "INVALID_ARGUMENT : localId must be a string";
  if (profile == 2U) return "localId is missing";
  if (profile == 3U) return "INVALID_ARGUMENT : email must be a string";
  if (profile == 4U) return "email is invalid";
  if (!email) rec->email = femu_slice_from_cstr("");
  bool phone_text = auth_opt_str(row, "phoneNumber", &rec->phone_number);
  bool phone = rec->phone_number.ptr != NULL;
  bool number = phone && femu_auth_phone_e164(rec->phone_number.ptr, rec->phone_number.len);
  bool claims = phone_text && (!phone || number) && auth_opt_str(row, "customAttributes", claims_text);
  uint32_t contact = femu_auth_import_contact(phone_text, phone, number, claims);
  if (contact == 1U) return "INVALID_ARGUMENT : phoneNumber must be a string";
  if (contact == 2U) return "phone number format is invalid";
  if (contact == 3U) return "INVALID_ARGUMENT : customAttributes must be a string";
  return NULL;
}

static const char *auth_read_import_display(const femu_json_val_t *row, auth_user_rec_t *rec) {
  if (!auth_opt_str(row, "displayName", &rec->display_name)) return "INVALID_ARGUMENT : displayName must be a string";
  if (!auth_opt_str(row, "photoUrl", &rec->photo_url)) return "INVALID_ARGUMENT : photoUrl must be a string";
  if (!auth_opt_bool(row, "disabled", false, &rec->disabled)) return "INVALID_ARGUMENT : disabled must be a boolean";
  femu_auth_import_empty(rec->display_name.ptr != NULL, rec->display_name.len, rec->photo_url.ptr != NULL, rec->photo_url.len,
                         &rec->display_name_empty, &rec->photo_url_empty);
  return NULL;
}

static const char *auth_stored_import_profile(const auth_user_rec_t *rec) {
  static const char *const errors[] = {NULL, "invalid local id", "invalid email"};
  bool invalid_uid = (size_t)femu_auth_utf16_units(rec->uid.ptr, rec->uid.len) > FEMU_AUTH_MAX_LOCAL_ID_UTF16_UNITS || femu_auth_has_control(rec->uid.ptr, rec->uid.len);
  bool invalid_email = rec->email.len > 0U && !femu_auth_email_storable(rec->email.ptr, rec->email.len, femu_utf8_validate(rec->email.ptr, rec->email.len));
  bool invalid_text = femu_auth_has_control(rec->display_name.ptr, rec->display_name.len) || femu_auth_has_control(rec->photo_url.ptr, rec->photo_url.len);
  return errors[femu_auth_batch_profile_issue(invalid_uid, invalid_email, invalid_text)];
}

static const char *auth_batch_shape_refusal(bool provider, femu_json_kind_t kind,
                                            const femu_json_val_t *items, size_t count) {
  static const char *const errors[] = {
      NULL,
      "INVALID_ARGUMENT : mfaInfo must be an array",
      "INVALID_ARGUMENT : mfaInfo entries must be objects",
      "INVALID_ARGUMENT : providerUserInfo must be an array",
      "INVALID_ARGUMENT : providerUserInfo entries must be objects",
  };
  if (kind == FEMU_JSON_NULL) return NULL;
  bool objects = true;
  for (size_t i = 0U; i < count; i++) {
    if (items[i].kind != FEMU_JSON_OBJECT) {
      objects = false;
      break;
    }
  }
  return errors[femu_auth_batch_shape_error(provider, kind == FEMU_JSON_ARRAY, objects)];
}

static const char *auth_batch_array_refusal(const femu_json_val_t *field, bool provider) {
  if (field == NULL) return NULL;
  if (field->kind != FEMU_JSON_ARRAY) return auth_batch_shape_refusal(provider, field->kind, NULL, 0U);
  return auth_batch_shape_refusal(provider, FEMU_JSON_ARRAY, field->u.array_val.items, field->u.array_val.count);
}

/* One imported row as an account, or the row refusal (an empty message means allocation failure). */
static const char *auth_batch_row_user(const femu_services_t *svc,
                                       const femu_json_val_t *row,
                                       const femu_pwhash_spec_t *spec,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint64_t *next_enrollment_seq,
                                       auth_user_rec_t *rec) {
  memset(rec, 0, sizeof(*rec));
  if (row->kind != FEMU_JSON_OBJECT) return "localId is missing";
  const char *shape = auth_batch_array_refusal(femu_json_object_get(row, femu_slice_from_cstr("mfaInfo")), false);
  if (shape != NULL) return shape;
  shape = auth_batch_array_refusal(femu_json_object_get(row, femu_slice_from_cstr("providerUserInfo")), true);
  if (shape != NULL) return shape;
  femu_slice_t claims_text;
  const char *profile_refusal = auth_read_import_profile(row, rec, &claims_text);
  if (profile_refusal != NULL) return profile_refusal;
  const char *claims_refusal = auth_account_claims(claims_text, arena, true, rec);
  if (claims_refusal != NULL) return claims_refusal;
  const char *refusal = auth_batch_row_providers(row, rec);
  if (refusal != NULL) return refusal;
  if (!auth_opt_bool(row, "emailVerified", false, &rec->email_verified)) return "INVALID_ARGUMENT : emailVerified must be a boolean";
  refusal = auth_batch_row_factors(svc, row, now, arena, next_enrollment_seq, rec);
  if (refusal != NULL) return refusal;
  refusal = auth_batch_row_password(svc, row, spec, now, arena, rec);
  if (refusal != NULL) return refusal;
  refusal = auth_read_import_display(row, rec);
  if (refusal != NULL) return refusal;
  auth_mark_created(AUTH_CREATED_FIELDS(rec), auth_instant_millis(now));
  auth_decode_last_refresh_at(auth_json_str_member(row, "lastRefreshAt"), rec);
  /* The row's own times (`millis_field`); `validSince` stays the import's second. The batch route still limits times to 18 digits. */
  bool present = false;
  int64_t millis = 0;
  bool valid = auth_batch_millis(row, "createdAt", &present, &millis);
  if (femu_auth_import_millis(valid, present, millis)) {
    rec->created_at_ms = millis;
  }
  valid = auth_batch_millis(row, "lastLoginAt", &present, &millis);
  if (femu_auth_import_millis(valid, present, millis)) {
    rec->has_last_login_at = true;
    rec->last_login_at_ms = millis;
  }
  return NULL;
}

static bool auth_artifact_optional_text(const femu_json_val_t *object, const char *key, femu_slice_t *out) {
  const femu_json_val_t *value = femu_json_object_get(object, femu_slice_from_cstr(key));
  *out = auth_json_str_member(object, key);
  return value == NULL || out->ptr != NULL;
}

/* File input ignores Base32 padding anywhere and re-encodes the decoded bytes in canonical form. */
static bool auth_artifact_totp_key(femu_slice_t in, femu_arena_t *arena, femu_slice_t *out) {
  uint8_t encoded[103];
  size_t len = 0U;
  for (size_t i = 0U; i < in.len; i++) {
    uint8_t symbol;
    size_t next;
    uint32_t action = femu_auth_artifact_symbol(in.ptr[i], len, sizeof(encoded), &symbol, &next);
    if (action == 0U) return false;
    if (action == 2U) encoded[len] = symbol;
    len = next;
  }
  uint8_t bytes[64];
  size_t byte_count = 0U;
  bool decoded = femu_base32_decode(femu_slice_from_bytes(encoded, len), bytes, sizeof(bytes), &byte_count);
  return femu_auth_artifact_key_length(decoded, byte_count, sizeof(bytes)) &&
         femu_base32_encode(femu_slice_from_bytes(bytes, byte_count), arena, out) == FEMU_CRYPTO_OK;
}

static const char *auth_artifact_read_factor(const femu_json_val_t *factor, const auth_user_rec_t *rec,
                                             bool production, size_t index, femu_sbuf_t *buffer, femu_arena_t *arena,
                                             femu_slice_t *id) {
  const char *invalid = "invalid Auth MFA artifact";
  static const char *const keys[] = {"mfaEnrollmentId", "displayName", "phoneInfo", "unobfuscatedPhoneInfo",
                                     "enrolledAt", "totpInfo"};
  femu_slice_t name, phone, clear_phone, time;
  if (!auth_json_only_members(factor, keys, sizeof(keys) / sizeof(keys[0]))) return invalid;
  bool names = auth_artifact_optional_text(factor, "mfaEnrollmentId", id) &&
               auth_artifact_optional_text(factor, "displayName", &name);
  bool phones = names && auth_artifact_optional_text(factor, "phoneInfo", &phone) &&
                auth_artifact_optional_text(factor, "unobfuscatedPhoneInfo", &clear_phone);
  if (!femu_auth_artifact_controls(names, phones, phones && femu_auth_has_control(id->ptr, id->len),
                                   phones && femu_auth_has_control(name.ptr, name.len),
                                   phones && femu_auth_has_control(phone.ptr, phone.len),
                                   phones && femu_auth_has_control(clear_phone.ptr, clear_phone.len)) ||
      !auth_artifact_optional_text(factor, "enrolledAt", &time)) return invalid;
  if (id->len == 0U) {
    char suffix[32];
    int n = snprintf(suffix, sizeof(suffix), "-factor-%zu", index);
    size_t length = femu_auth_formatted_size(n, sizeof(suffix));
    if (length == 0U) return invalid;
    femu_sbuf_t generated;
    femu_sbuf_init(&generated, arena, 128U);
    (void)femu_sbuf_put(&generated, rec->uid.ptr, rec->uid.len);
    (void)femu_sbuf_put(&generated, (const uint8_t *)suffix, length);
    if (!femu_sbuf_finish_arena(&generated, id)) return invalid;
  }
  femu_i128_t when = femu_i128_from_sec_nanos(auth_millis_whole_second(rec->created_at_ms), femu_auth_refresh_nanos(rec->created_at_ms, 0U));
  bool valid_time = time.ptr == NULL || femu_parse_rfc3339(time, &when, NULL) == FEMU_CLOCK_OK;
  const femu_json_val_t *totp = femu_json_object_get(factor, femu_slice_from_cstr("totpInfo"));
  femu_slice_t secret = {0};
  if (totp != NULL) {
    static const char *const totp_fields[] = {"sharedSecretKey"};
    if (!auth_json_only_members(totp, totp_fields, 1U) ||
        !auth_artifact_optional_text(totp, "sharedSecretKey", &secret)) return invalid;
  }
  if (clear_phone.ptr != NULL) phone = clear_phone;
  uint32_t diagnostic = femu_auth_artifact_diagnostic(valid_time, phone.ptr != NULL, secret.ptr != NULL);
  if (diagnostic != 0U) {
    femu_sbuf_t message;
    femu_sbuf_init(&message, arena, 128U);
    (void)femu_sbuf_puts(&message, "account ");
    (void)femu_sbuf_put(&message, rec->uid.ptr, rec->uid.len);
    (void)femu_sbuf_puts(&message, diagnostic == 1U ? ": invalid mfaInfo.enrolledAt"
                                                   : ": a second factor is neither a phone nor a TOTP factor");
    femu_slice_t text;
    if (!femu_sbuf_finish_arena(&message, &text)) return "out of memory";
    return (const char *)text.ptr;
  }
  if (secret.ptr == NULL) {
    auth_put_stored_phone_factor(buffer, *id, name, when, production, phone);
  } else {
    char when_text[FEMU_RFC3339_MAX_BYTES];
    size_t len;
    if (!auth_artifact_totp_key(secret, arena, &secret) ||
        femu_format_rfc3339(when, production, when_text, &len) != FEMU_CLOCK_OK) return invalid;
    auth_put_stored_totp_factor(buffer, *id, name, femu_slice_from_bytes((const uint8_t *)when_text, len), secret, NULL);
  }
  return NULL;
}

static const char *auth_artifact_read_factors(const femu_json_val_t *row, auth_user_rec_t *rec,
                                              bool production, femu_arena_t *arena) {
  const char *invalid = "invalid Auth MFA artifact";
  const femu_json_val_t *items = femu_json_object_get(row, femu_slice_from_cstr("mfaInfo"));
  bool array = items != NULL && items->kind == FEMU_JSON_ARRAY;
  size_t count = array ? items->u.array_val.count : 0U;
  uint32_t action = femu_auth_artifact_factor_list(items != NULL, array, count, FEMU_AUTH_MAX_FACTORS_PER_USER);
  if (action == 0U) return NULL;
  if (action == 1U) return invalid;
  femu_slice_t ids[FEMU_AUTH_MAX_FACTORS_PER_USER];
  femu_sbuf_t buffer;
  femu_sbuf_init(&buffer, arena, 256U);
  (void)femu_sbuf_put_byte(&buffer, '[');
  for (size_t i = 0U; i < count; i++) {
    if (i > 0U) (void)femu_sbuf_put_byte(&buffer, ',');
    const char *refusal = auth_artifact_read_factor(&items->u.array_val.items[i], rec, production, i, &buffer, arena, &ids[i]);
    if (refusal != NULL) {
      femu_sbuf_free(&buffer);
      return refusal;
    }
  }
  if (auth_import_duplicate_factor_ids(ids, count)) {
    femu_sbuf_free(&buffer);
    return invalid;
  }
  (void)femu_sbuf_put_byte(&buffer, ']');
  return femu_sbuf_finish_arena(&buffer, &rec->mfa_factors_json) ? NULL : invalid;
}

static const char *auth_artifact_read_activity(const femu_json_val_t *row, auth_user_rec_t *rec) {
  femu_slice_t login, refresh = {0};
  bool login_text = auth_artifact_optional_text(row, "lastLoginAt", &login);
  bool decimal = login.ptr != NULL && femu_svc_decimal_i64(login.ptr, 0U, login.len, &rec->last_login_at_ms);
  bool refresh_text = login_text && (login.ptr == NULL || decimal) && auth_artifact_optional_text(row, "lastRefreshAt", &refresh);
  bool timestamp = refresh.ptr != NULL && auth_decode_last_refresh_at(refresh, rec);
  uint32_t error = femu_auth_artifact_activity(login_text, login.ptr != NULL, decimal, refresh_text,
                                              refresh.ptr != NULL, timestamp, &rec->has_last_login_at);
  if (error == 1U) return "invalid lastLoginAt";
  if (error == 2U) return "invalid lastRefreshAt";
  return NULL;
}

/* Phone and password entries are derived from account fields. Keep linked profiles in file order. */
static bool auth_artifact_providers(const femu_json_val_t *row, auth_user_rec_t *rec) {
  const femu_json_val_t *providers = femu_json_object_get(row, femu_slice_from_cstr("providerUserInfo"));
  if (providers == NULL) return true;
  if (providers->kind != FEMU_JSON_ARRAY) return false;
  static const char *const fields[] = {"providerId", "rawId", "federatedId", "email", "displayName", "photoUrl", "phoneNumber", "screenName"};
  for (size_t i = 0U; i < providers->u.array_val.count; i++) {
    const femu_json_val_t *provider = &providers->u.array_val.items[i];
    if (!auth_json_only_members(provider, fields, sizeof(fields) / sizeof(fields[0]))) return false;
    for (size_t j = 0U; j < provider->u.object_val.count; j++) {
      const femu_json_val_t *v = provider->u.object_val.members[j].value;
      if (v->kind != FEMU_JSON_STRING || femu_auth_has_control(v->u.str_val.ptr, v->u.str_val.len)) return false;
    }
    femu_slice_t id = auth_json_str_member(provider, "providerId");
    bool derived = femu_slice_eq(id, femu_slice_from_cstr("phone")) || femu_slice_eq(id, femu_slice_from_cstr("password"));
    bool supported = id.ptr != NULL && !femu_slice_eq(id, femu_slice_from_cstr("emailLink"));
    uint32_t action = femu_auth_artifact_provider(supported, derived, rec->provider_count, FEMU_AUTH_MAX_PROVIDERS);
    if (action == 0U) return false;
    if (action == 1U) continue;
    auth_idp_info_t *dst = &rec->providers[rec->provider_count++];
    dst->provider_id = id;
    dst->raw_id = auth_json_str_member(provider, "rawId");
    dst->email = auth_json_str_member(provider, "email");
    auth_read_provider_display(dst, provider);
  }
  return true;
}

/* Decode each row before publishing any of an ordinary artifact's accounts. */
static const char *auth_read_artifact_row(const femu_json_val_t *row, const femu_services_t *svc, femu_arena_t *arena,
                                          bool production, auth_user_rec_t *rec) {
  const char *invalid = "invalid ordinary Auth account artifact";
  if (row->kind != FEMU_JSON_OBJECT) return invalid;
  static const char *const keys[] = {
      "localId", "email", "emailVerified", "displayName", "photoUrl", "disabled", "createdAt", "validSince", "mfaInfo",
      "lastLoginAt", "lastRefreshAt", "phoneNumber", "providerUserInfo", "customAttributes",
      "passwordHash", "salt", "passwordUpdatedAt", "customAuth", "version", "initialEmail", "emailLinkSignin", "tenantId",
  };
  if (!auth_json_only_members(row, keys, sizeof(keys) / sizeof(keys[0]))) return "unsupported Auth account fields";
  femu_slice_t tenant;
  if (!auth_artifact_optional_text(row, "tenantId", &tenant) ||
      (tenant.ptr && (!svc || !tenant.len || !femu_slice_eq(tenant, auth_tenant_current())))) return invalid;
  /* The HTTP import helpers accept null as missing. The file codec requires a value of the declared type. */
  for (size_t i = 0U; i < row->u.object_val.count; i++) {
    if (row->u.object_val.members[i].value->kind == FEMU_JSON_NULL) return invalid;
  }
  memset(rec, 0, sizeof(*rec));
  femu_slice_t attributes, phone, created, since, pw_hash, salt_text;
  if (!auth_artifact_optional_text(row, "phoneNumber", &phone) ||
      auth_read_import_profile(row, rec, &attributes) != NULL || !auth_artifact_providers(row, rec) ||
      !auth_opt_bool(row, "emailVerified", false, &rec->email_verified) ||
      !auth_opt_bool(row, "customAuth", false, &rec->custom_auth) ||
      !auth_opt_bool(row, "emailLinkSignin", false, &rec->email_link_signin) ||
      !auth_artifact_optional_text(row, "initialEmail", &rec->initial_email) ||
      auth_read_import_display(row, rec) != NULL || auth_stored_import_profile(rec) != NULL ||
      femu_auth_profile_error(false, false, rec->display_name.len, rec->photo_url.len, FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES) != 0U ||
      !auth_artifact_optional_text(row, "createdAt", &created) ||
      !auth_artifact_optional_text(row, "validSince", &since) ||
      !auth_artifact_optional_text(row, "passwordHash", &pw_hash) ||
      !auth_artifact_optional_text(row, "salt", &salt_text) ||
      (created.ptr != NULL && !femu_svc_decimal_i64(created.ptr, 0U, created.len, &rec->created_at_ms)) ||
      (since.ptr != NULL && !femu_svc_decimal_i64(since.ptr, 0U, since.len, &rec->valid_since_sec))) {
    return invalid;
  }
  const femu_json_val_t *jver = femu_json_object_get(row, femu_slice_from_cstr("version"));
  if (jver != NULL && (jver->kind != FEMU_JSON_INT64 || jver->u.int64_val < 0)) return invalid;
  const femu_json_val_t *jpwu = femu_json_object_get(row, femu_slice_from_cstr("passwordUpdatedAt"));
  if (jpwu != NULL) {
    if (jpwu->kind != FEMU_JSON_INT64) return invalid;
    rec->has_password_updated_at = true;
    rec->password_updated_at_ms = jpwu->u.int64_val;
  }
  if (pw_hash.ptr != NULL && pw_hash.len > 0U) {
    static const char kHmacPrefix[] = "femuHmacSha256:";
    static const char kImpPrefix[] = "femuImported:";
    static const char kFakePrefix[] = "fakeHash:salt=";
    static const char kFakePwSep[] = ":password=";
    if (femu_svc_prefix(pw_hash.ptr, pw_hash.len, (const uint8_t *)kHmacPrefix, sizeof(kHmacPrefix) - 1U)) {
      femu_slice_t b64 = femu_slice_from_bytes(pw_hash.ptr + sizeof(kHmacPrefix) - 1U,
                                               pw_hash.len - (sizeof(kHmacPrefix) - 1U));
      femu_slice_t digest = {0}, key_bytes = {0};
      if (salt_text.ptr == NULL || salt_text.len == 0U || !femu_pwhash_base64_valid(b64) ||
          !femu_pwhash_base64_valid(salt_text)) {
        return invalid;
      }
      if (!femu_pwhash_base64_decode(b64, arena, &digest) || !femu_pwhash_base64_decode(salt_text, arena, &key_bytes)) {
        return "out of memory";
      }
      if (digest.len != 32U || key_bytes.len == 0U || key_bytes.len > 64U) return invalid;
      femu_pwhash_spec_t spec;
      memset(&spec, 0, sizeof(spec));
      spec.algorithm = FEMU_PWHASH_HMAC;
      spec.family = FEMU_PWHASH_FAMILY_SHA256;
      spec.key = key_bytes;
      if (!auth_imported_hash_encode(&spec, digest, femu_slice_from_bytes(NULL, 0U), arena, &rec->password_hash)) {
        return "out of memory";
      }
    } else if (femu_svc_prefix(pw_hash.ptr, pw_hash.len, (const uint8_t *)kImpPrefix, sizeof(kImpPrefix) - 1U)) {
      femu_slice_t b64 = femu_slice_from_bytes(pw_hash.ptr + sizeof(kImpPrefix) - 1U,
                                               pw_hash.len - (sizeof(kImpPrefix) - 1U));
      femu_slice_t raw = {0};
      if (!femu_pwhash_base64_valid(b64)) return invalid;
      if (!femu_pwhash_base64_decode(b64, arena, &raw)) return "out of memory";
      if (!auth_password_hash_is_imported(raw)) return invalid;
      rec->password_hash = raw;
    } else if (femu_svc_prefix(pw_hash.ptr, pw_hash.len, (const uint8_t *)kFakePrefix, sizeof(kFakePrefix) - 1U)) {
      const uint8_t *rest = pw_hash.ptr + sizeof(kFakePrefix) - 1U;
      size_t rest_len = pw_hash.len - (sizeof(kFakePrefix) - 1U);
      size_t sep_len = sizeof(kFakePwSep) - 1U;
      size_t found = rest_len + 1U;
      for (size_t k = 0U; k + sep_len <= rest_len; k++) {
        if (memcmp(rest + k, kFakePwSep, sep_len) == 0) {
          found = k;
          break;
        }
      }
      if (found > rest_len) return invalid;
      femu_slice_t plain = femu_slice_from_bytes(rest + found + sep_len, rest_len - found - sep_len);
      if (svc != NULL) {
        char *hex = (char *)femu_arena_alloc(arena, 65U);
        if (hex == NULL) return "out of memory";
        auth_hash_password_hex(svc, plain, hex);
        rec->password_hash = femu_slice_from_bytes((const uint8_t *)hex, 64U);
      }
    } else if (femu_slice_eq(pw_hash, femu_slice_from_cstr(FEMU_AUTH_REDACTED_PASSWORD_HASH))) {
      if (!auth_imported_hash_encode(NULL, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), arena,
                                     &rec->password_hash)) {
        return "out of memory";
      }
    } else {
      return invalid;
    }
  }
  uint32_t action = femu_auth_attributes_input(attributes.len, FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES);
  if (action == 2U) return invalid;
  if (action == 1U) {
    femu_json_val_t *claims = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(*claims));
    if (claims == NULL) return "out of memory";
    /* An export holds the text as it was sent, so whatever the management API accepts comes back here. */
    femu_auth_attributes_kind_t kind = femu_auth_read_attributes(attributes, arena, claims).kind;
    if (kind == FEMU_ATTRIBUTES_OOM) return "out of memory";
    if (kind != FEMU_ATTRIBUTES_OBJECT) return invalid;
    for (size_t i = 0U; i < claims->u.object_val.count; i++) {
      femu_slice_t name = claims->u.object_val.members[i].key;
      if (!femu_auth_attributes_name(name.len, FEMU_AUTH_NAMED(name, kAuthReservedClaims))) return invalid;
    }
    rec->custom_claims = claims;
    rec->custom_attributes_text = attributes;
  }
  rec->valid_since_sec = femu_auth_artifact_since(since.ptr != NULL, rec->valid_since_sec, rec->created_at_ms);
  const char *factor_refusal = auth_artifact_read_factors(row, rec, production, arena);
  if (factor_refusal != NULL) return factor_refusal;
  const char *activity_refusal = auth_artifact_read_activity(row, rec);
  if (activity_refusal != NULL) return activity_refusal;
  rec->has_created_at = true;
  rec->has_valid_since = true;
  rec->admin_created = true;
  rec->email_verified_recorded = true;
  rec->has_emulator_valid_since = true;
  int64_t floor_sec = auth_millis_whole_second(rec->created_at_ms);
  rec->emulator_valid_since_sec = since.ptr != NULL ? rec->valid_since_sec : floor_sec;
  rec->tokens_revoked = femu_auth_artifact_after_creation(since.ptr != NULL, rec->valid_since_sec, floor_sec,
                                                         rec->created_at_ms % 1000LL != 0LL);
  return NULL;
}

static const char *auth_read_artifact_accounts(femu_slice_t document, femu_arena_t *arena, bool production,
                                               femu_services_t *svc, const femu_i128_t *imported_at) {
  femu_json_val_t parsed;
  const char *invalid = "invalid ordinary Auth account artifact";
  if (femu_json_parse(document, arena, &parsed) != FEMU_JSON_OK) return invalid;
  /* AccountsFile::parse only reads users. The download kind belongs to the canonical export. */
  const bool object = parsed.kind == FEMU_JSON_OBJECT;
  const femu_json_val_t *users = femu_json_object_get(&parsed, femu_slice_from_cstr("users"));
  if (!femu_auth_accounts_shape(object, users != NULL, users != NULL && users->kind == FEMU_JSON_ARRAY)) return invalid;
  if (users == NULL) return NULL;
  femu_cow_btree_t staged;
  if (svc != NULL) femu_btree_fork_view(&svc->auth_store, &staged);
  else femu_btree_init(&staged);
  uint64_t initial_version = svc != NULL ? svc->next_token_version : 1U;
  uint64_t version = initial_version;
  const char *refusal = NULL;
  for (size_t i = 0U; i < users->u.array_val.count; i++) {
    auth_user_rec_t rec;
    refusal = auth_read_artifact_row(&users->u.array_val.items[i], svc, arena, production, &rec);
    if (refusal != NULL) break;
    if (imported_at != NULL) auth_advance_valid_since(&rec.has_emulator_valid_since, &rec.emulator_valid_since_sec, auth_millis_whole_second(auth_instant_millis(*imported_at)), true);
    femu_slice_t key = auth_uid_key(arena, rec.uid);
    femu_slice_t previous;
    uint64_t next;
    bool duplicate = key.ptr != NULL && femu_btree_get(&staged, key, &previous);
    uint32_t action = femu_auth_artifact_register(key.ptr != NULL, duplicate, version, &next);
    if (action == 1U) { refusal = "out of memory"; break; }
    if (action == 2U) { refusal = "duplicate Auth account localId"; break; }
    rec.token_version = version;
    version = next;
    if (rec.email.len > 0U) {
      femu_slice_t email_key = auth_email_key(arena, rec.email);
      if (email_key.ptr == NULL) { refusal = "out of memory"; break; }
      rec.email = auth_stored_email(email_key);
      if (!auth_import_email_owners(&staged, arena, email_key, &rec)) { refusal = "out of memory"; break; }
    }
    if (!auth_staged_put_user(&staged, &rec, arena)) { refusal = "out of memory"; break; }
  }
  uint64_t result;
  if (femu_auth_artifact_publish(svc != NULL, refusal != NULL, initial_version, version, &result)) {
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    svc->next_token_version = result;
  } else {
    femu_btree_destroy(&staged);
  }
  return refusal;
}

const char *femu_auth_artifact_check_accounts(femu_slice_t document, femu_arena_t *arena) {
  return auth_read_artifact_accounts(document, arena, false, NULL, NULL);
}

const char *femu_auth_artifact_import_accounts(femu_services_t *svc, femu_slice_t document, femu_arena_t *arena) {
  return auth_read_artifact_accounts(document, arena, auth_mfa_production(svc->profile.kind), svc, NULL);
}

const char *femu_auth_artifact_import_accounts_at(femu_services_t *svc, femu_slice_t document,
                                                  femu_arena_t *arena, femu_i128_t imported_at) {
  return auth_read_artifact_accounts(document, arena, auth_mfa_production(svc->profile.kind), svc, &imported_at);
}

typedef struct {
  uint64_t order;
  size_t index;
  femu_slice_t value;
} auth_artifact_item_t;

typedef struct {
  femu_arena_t *arena;
  const char *error;
  auth_artifact_item_t *items;
  size_t count;
  size_t capacity;
  bool unknown;
  femu_auth_artifact_omissions_t omitted;
} auth_artifact_export_t;

static int auth_artifact_item_cmp(const void *a, const void *b) {
  const auth_artifact_item_t *left = (const auth_artifact_item_t *)a;
  const auth_artifact_item_t *right = (const auth_artifact_item_t *)b;
  return femu_auth_artifact_order(left->order, right->order, left->index, right->index);
}

static bool auth_artifact_export_one(femu_slice_t key, femu_slice_t value, void *opaque) {
  auth_artifact_export_t *export = (auth_artifact_export_t *)opaque;
  if (femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"tenant/", 7U)) {
    export->omitted.tenants = true;
    return true;
  }
  if (femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"oidc/", 5U)) export->omitted.oidc++;
  if (femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"saml/", 5U)) export->omitted.saml++;
  if (femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"didp/", 5U)) export->omitted.default_idps++;
  bool ignored = femu_slice_eq(key, femu_slice_from_cstr("tseq")) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"tn/", 3U) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"tgone/", 6U) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"tpast/", 6U) ||
      femu_slice_eq(key, femu_slice_from_cstr(kAuthLegacyIssuedKey)) ||
      femu_slice_eq(key, femu_slice_from_cstr(kOidcRefreshBudgetKey)) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"or/", 3U) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"vcode/", 6U) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"oob/", 4U) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"phone/", sizeof("phone/") - 1U) || femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"phoneown/", sizeof("phoneown/") - 1U) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"email/", sizeof("email/") - 1U) || femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"emailown/", sizeof("emailown/") - 1U) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"idp/", sizeof("idp/") - 1U) || femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"idpown/", sizeof("idpown/") - 1U) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"oidc/", sizeof("oidc/") - 1U) || femu_slice_eq(key, femu_slice_from_cstr("oidcseq")) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"saml/", sizeof("saml/") - 1U) || femu_slice_eq(key, femu_slice_from_cstr("samlseq")) ||
      femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"didp/", sizeof("didp/") - 1U) || femu_slice_eq(key, femu_slice_from_cstr("didpseq")) ||
      femu_slice_eq(key, femu_slice_from_cstr(kAuthEmailOwnerSeq)) || auth_artifact_is_project_config_key(key);
  bool account = !ignored && femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"uid/", sizeof("uid/") - 1U);
  bool settings = !ignored && !account && femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"cfg/", sizeof("cfg/") - 1U);
  uint32_t kind = femu_auth_artifact_storage(ignored, account, settings);
  if (kind == 1U) return true;
  if (kind == 0U) {
    export->error = "unrecognized Auth storage key";
    return false;
  }
  if (kind == 3U) {
    export->unknown = true;
    return true;
  }
  femu_json_val_t parsed;
  if (femu_auth_parse_stored_user(value, export->arena, &parsed) != FEMU_JSON_OK || parsed.kind != FEMU_JSON_OBJECT) {
    export->error = "invalid stored Auth account";
    return false;
  }
  auth_user_rec_t rec;
  parse_stored_user(&parsed, &rec);
  if (!femu_auth_artifact_exportable(rec.has_created_at, rec.has_valid_since)) {
    export->error = "unsupported Auth account fields";
    return false;
  }
  if (export->count == export->capacity) {
    size_t cap = femu_auth_scan_grow(export->capacity, 16U, sizeof(*export->items), SIZE_MAX);
    if (cap == 0U) {
      export->error = "out of memory";
      return false;
    }
    auth_artifact_item_t *items = femu_arena_alloc(export->arena, cap * sizeof(*items));
    if (items == NULL) { export->error = "out of memory"; return false; }
    if (export->count > 0U) memcpy(items, export->items, export->count * sizeof(*items));
    export->items = items;
    export->capacity = cap;
  }
  export->items[export->count] = (auth_artifact_item_t){femu_auth_refresh_epoch(rec.refresh_epoch, rec.token_version), export->count, value};
  export->count++;
  return true;
}

const char *femu_auth_artifact_export_accounts(const femu_services_t *svc, femu_arena_t *arena, femu_slice_t *out, femu_auth_artifact_omissions_t *omitted) {
  femu_sbuf_t output;
  femu_sbuf_init(&output, arena, 256U);
  (void)femu_sbuf_puts(&output, "{\"kind\":\"identitytoolkit#DownloadAccountResponse\",\"users\":[");
  auth_artifact_export_t export = {.arena = arena};
  femu_range_bound_t bound = {FEMU_BOUND_UNBOUNDED, femu_slice_from_cstr("")};
  (void)femu_btree_range_scan(&svc->auth_store, bound, bound, false, 0U, 0U, auth_artifact_export_one, &export);
  if (export.unknown) fprintf(stderr, "warning: omitted unsupported Auth configuration rows from export\n");
  if (omitted) *omitted = export.omitted;
  if (export.error != NULL) {
    femu_sbuf_free(&output);
    return export.error;
  }
  uint32_t order = femu_auth_artifact_sort(export.count, export.capacity, SIZE_MAX / sizeof(*export.items));
  if (order == 0U) {
    femu_sbuf_free(&output);
    return "out of memory";
  }
  if (order == 2U) qsort(export.items, export.count, sizeof(*export.items), auth_artifact_item_cmp);
  for (size_t i = 0U; i < export.count; i++) {
    femu_json_val_t parsed;
    if (femu_auth_parse_stored_user(export.items[i].value, arena, &parsed) != FEMU_JSON_OK) {
      femu_sbuf_free(&output);
      return "invalid stored Auth account";
    }
    auth_user_rec_t rec;
    parse_stored_user(&parsed, &rec);
    rec.admin_created = true;
    rec.email_verified_recorded = true;
    if (rec.password_hash.len > 0U) {
      if (auth_password_hash_is_imported(rec.password_hash)) {
        femu_slice_t b64 = {0};
        if (femu_base64_std_encode(rec.password_hash, arena, &b64) != FEMU_CRYPTO_OK) {
          femu_sbuf_free(&output);
          return "out of memory";
        }
        static const char kImpPrefix[] = "femuImported:";
        size_t pfx = sizeof(kImpPrefix) - 1U;
        uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, pfx + b64.len);
        if (buf == NULL) {
          femu_sbuf_free(&output);
          return "out of memory";
        }
        memcpy(buf, kImpPrefix, pfx);
        if (b64.len > 0U) memcpy(buf + pfx, b64.ptr, b64.len);
        rec.download_hash = femu_slice_from_bytes(buf, pfx + b64.len);
        rec.download_salt = femu_slice_from_cstr("");
      } else if (rec.password_hash.len == 64U) {
        uint8_t raw_mac[32];
        bool hex_ok = true;
        for (size_t j = 0U; j < 32U; j++) {
          uint32_t hi = femu_auth_artifact_hex_nibble(rec.password_hash.ptr[j * 2U]);
          uint32_t lo = femu_auth_artifact_hex_nibble(rec.password_hash.ptr[j * 2U + 1U]);
          if (hi >= 16U || lo >= 16U) {
            hex_ok = false;
            break;
          }
          raw_mac[j] = (uint8_t)((hi << 4) | lo);
        }
        if (hex_ok) {
          femu_slice_t b64_mac = {0}, b64_key = {0};
          if (femu_base64_std_encode(femu_slice_from_bytes(raw_mac, 32U), arena, &b64_mac) != FEMU_CRYPTO_OK ||
              femu_base64_std_encode(svc->password_secret, arena, &b64_key) != FEMU_CRYPTO_OK) {
            femu_sbuf_free(&output);
            return "out of memory";
          }
          static const char kHmacPrefix[] = "femuHmacSha256:";
          size_t pfx = sizeof(kHmacPrefix) - 1U;
          uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, pfx + b64_mac.len);
          if (buf == NULL) {
            femu_sbuf_free(&output);
            return "out of memory";
          }
          memcpy(buf, kHmacPrefix, pfx);
          if (b64_mac.len > 0U) memcpy(buf + pfx, b64_mac.ptr, b64_mac.len);
          rec.download_hash = femu_slice_from_bytes(buf, pfx + b64_mac.len);
          rec.download_salt = b64_key;
        }
      }
    }
    if (i > 0U) (void)femu_sbuf_put_byte(&output, ',');
    if (!auth_put_account_info(&output, &rec, arena, FEMU_PROFILE_EMULATOR, true)) {
      femu_sbuf_free(&output);
      return "could not serialize the Auth account or its MFA factors";
    }
  }
  (void)femu_sbuf_puts(&output, "]}");
  return femu_sbuf_finish_arena(&output, out) ? NULL : "out of memory";
}

/* An active email owner takes precedence over the non-overwrite check. */
static const char *auth_batch_row_conflict(const femu_cow_btree_t *tree,
                                           const auth_user_rec_t *rec,
                                           bool exists,
                                           bool allow_overwrite,
                                           uint32_t email_mode,
                                           femu_arena_t *arena,
                                           char *why,
                                           size_t why_cap) {
  femu_slice_t owner, key = {0};
  if (email_mode != FEMU_BATCH_EMAIL_SHARE && rec->email.len > 0U) {
    key = auth_email_key(arena, rec->email);
    if (key.ptr == NULL) return "";
  }
  bool indexed = auth_index_names(tree, key, &owner);
  uint32_t conflict = femu_auth_batch_conflict(indexed, indexed && femu_slice_eq(owner, rec->uid),
                                                email_mode == FEMU_BATCH_EMAIL_SANITY, exists, allow_overwrite);
  if (conflict == 1U) return "email exists in other account in database";
  if (conflict == 2U) {
    static const char prefix[] = "((Auth Emulator does not support importing duplicate email: ";
    static const char suffix[] = "))";
    size_t length = femu_auth_batch_error_size(rec->email.len, sizeof(prefix) - 1U + sizeof(suffix), SIZE_MAX);
    if (length == 0U) return "";
    if (length > why_cap) {
      why = (char *)femu_arena_alloc(arena, length);
      if (why == NULL) return "";
    }
    memcpy(why, prefix, sizeof(prefix) - 1U);
    memcpy(why + sizeof(prefix) - 1U, rec->email.ptr, rec->email.len);
    memcpy(why + length - sizeof(suffix), suffix, sizeof(suffix));
    return why;
  }
  /* Strict passes `allow_overwrite`: production upserts by localId whatever the request says. */
  if (conflict == 3U) return "localId belongs to an existing account - can not overwrite.";
  const char *profile_error = auth_stored_import_profile(rec);
  if (profile_error != NULL) return profile_error;
  /* The store validates provider text after the emulator checks existing accounts.
   * Row errors omit the prefix used by the corresponding HTTP request errors. */
  for (size_t i = 0U; i < rec->provider_count; i++) {
    const auth_idp_info_t *p = &rec->providers[i];
    const femu_slice_t fields[] = {p->provider_id, p->raw_id, p->email, p->display_name, p->photo_url};
    const char *error = auth_federated_text_error(fields);
    if (error != NULL) return error + sizeof("INVALID_ARGUMENT : ") - 1U;
  }
  /* The store checks the size after identity conflicts and profile validation. */
  if (femu_auth_attributes_input(rec->custom_attributes_text.len, FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES) == 2U) {
    snprintf(why, why_cap, "limit exceeded: AUTH-LIMIT-CUSTOM-CLAIMS-BYTES: %zu exceeds maximum %u (InclusiveMaximum, BoundaryConformance)",
             rec->custom_attributes_text.len, FEMU_AUTH_CUSTOM_CLAIMS_MAX_BYTES);
    return why;
  }
  return NULL;
}

/* Imports the rows one by one into a staged tree; a refused row is reported by index and the others are
 * still imported. No account event is staged for an import. */
static bool auth_admin_batch_create(femu_services_t *svc,
                                    const femu_json_val_t *jb,
                                    femu_i128_t now,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  const femu_json_val_t *rows = femu_json_object_get(jb, femu_slice_from_cstr("users"));
  bool allow_overwrite = false;
  char why[420];
  bool array = rows != NULL && rows->kind == FEMU_JSON_ARRAY;
  size_t count = array ? rows->u.array_val.count : 0U;
  bool option = count > 0U && auth_opt_bool(jb, "allowOverwrite", false, &allow_overwrite);
  uint32_t input = femu_auth_batch_input(array, count, option);
  if (input == 1U) {
    return auth_reply_invalid(arena, "MISSING_USER_ACCOUNT", out_status, out_reason, out_content_type, out_body);
  }
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (input == 2U) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : allowOverwrite must be a boolean", out_status, out_reason,
                              out_content_type, out_body);
  }
  const femu_json_val_t *flag = femu_json_object_get(jb, femu_slice_from_cstr("sanityCheck"));
  bool sanity = flag != NULL && flag->kind == FEMU_JSON_BOOL && flag->u.bool_val;
  bool duplicates = !strict && sanity && auth_load_project_config(svc).allow_duplicate_emails;
  for (uint32_t kind = FEMU_BATCH_EMAIL; kind <= FEMU_BATCH_UID; kind++) {
    if (!femu_auth_batch_check_key(kind, strict, sanity, duplicates, allow_overwrite)) continue;
    femu_slice_t message;
    if (!auth_batch_key_refusal(rows, kind, strict, arena, &message)) return auth_reply_oom(arena, AUTH_OUT);
    if (message.len != 0U) return auth_reply_identity_text(arena, 400U, "Bad Request", message, 0U, AUTH_OUT);
  }
  femu_pwhash_spec_t spec;
  bool has_spec = false;
  if (auth_batch_rows_undecodable(rows, strict, arena, AUTH_OUT)) return true;
  const femu_json_val_t *algorithm = femu_json_object_get(jb, femu_slice_from_cstr("hashAlgorithm"));
  if (algorithm != NULL && algorithm->kind != FEMU_JSON_NULL) {
    const char *refusal = femu_pwhash_spec_from_options(jb, arena, &spec);
    if (refusal != NULL && refusal[0] == '\0') return auth_reply_oom(arena, AUTH_OUT);
    if (refusal != NULL && !femu_auth_batch_ignore_option_error(strict, algorithm->kind == FEMU_JSON_STRING)) {
      return auth_reply_invalid(arena, refusal, AUTH_OUT);
    }
    has_spec = refusal == NULL;
  }
  femu_sbuf_t errors;
  femu_sbuf_init(&errors, arena, 256U);
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool oom = false;
  uint64_t token_version = svc->next_token_version;
  uint64_t next_enrollment_seq = svc->next_oob_seq;
  for (size_t i = 0U; i < rows->u.array_val.count && !oom; i++) {
    auth_user_rec_t rec, previous;
    femu_slice_t email_key = {0};
    bool exists = false;
    const char *refusal = auth_batch_row_user(svc, &rows->u.array_val.items[i], has_spec ? &spec : NULL, now, arena, &next_enrollment_seq, &rec);
    if (refusal == NULL) {
      oom = !load_user_by_uid(&staged, rec.uid, arena, &exists, &previous, NULL);
      if (oom) break;
      femu_slice_t spelling = rec.email;
      if (spelling.len > 0U) {
        email_key = auth_email_key(arena, spelling);
        if (email_key.ptr == NULL) {
          oom = true;
          break;
        }
        rec.email = auth_stored_email(email_key);
      }
      uint32_t mode = femu_auth_batch_email_mode(strict, femu_slice_eq(spelling, rec.email), sanity, duplicates);
      refusal = auth_batch_row_conflict(&staged, &rec, exists, allow_overwrite || strict, mode, arena, why, sizeof(why));
    }
    if (refusal == NULL) {
      const femu_json_val_t *factors = femu_json_object_get(&rows->u.array_val.items[i], femu_slice_from_cstr("mfaInfo"));
      if (factors != NULL && factors->kind == FEMU_JSON_ARRAY && factors->u.array_val.count > FEMU_AUTH_MAX_FACTORS_PER_USER) {
        refusal = "an imported account has more than 5 second factors";
      }
    }
    if (refusal == NULL && rec.mfa_factors_json.len > 0U) {
      femu_json_val_t factors;
      bool parsed = femu_json_parse(rec.mfa_factors_json, arena, &factors) == FEMU_JSON_OK;
      bool list = parsed && factors.kind == FEMU_JSON_ARRAY;
      uint32_t result = femu_auth_batch_factor_result(parsed, list, list ? factors.u.array_val.count : 0U, FEMU_AUTH_MAX_FACTORS_PER_USER);
      if (result == 1U) {
        refusal = "";
      } else if (result == 2U) {
        refusal = "an imported account has more than 5 second factors";
      } else {
        refusal = auth_batch_stored_factor_refusal(factors.u.array_val.items, factors.u.array_val.count);
      }
    }
    uint32_t action = femu_auth_batch_row_result(refusal != NULL, refusal != NULL && refusal[0] == '\0');
    if (action != 0U) {
      oom = action == 1U;
      if (!oom) auth_put_row_error(&errors, i, femu_slice_from_bytes(NULL, 0U), refusal);
      continue;
    }
    rec.token_version = token_version;
    token_version = femu_auth_uid_sequence(token_version, false);
    /* `import_user_record`: the emulator's `validSince` is the row's own second. */
    rec.has_emulator_valid_since = rec.has_valid_since;
    rec.emulator_valid_since_sec = rec.valid_since_sec;
    /* Both profiles record the import as administrative creation and expose its verification flag. */
    rec.admin_created = true;
    rec.email_verified_recorded = true;
    /* Strict: the imported account is revoked when its `validSince` is past its creation second. */
    rec.tokens_revoked = femu_auth_batch_revoked(strict, rec.tokens_revoked, rec.has_valid_since, rec.has_created_at,
                                                  rec.valid_since_sec, auth_millis_whole_second(rec.created_at_ms));
    oom = exists && !auth_staged_remove_user(&staged, &previous, arena);
    oom = oom || !auth_import_email_owners(&staged, arena, email_key, &rec);
    oom = oom || !auth_staged_put_user(&staged, &rec, arena);
  }
  femu_slice_t error_rows;
  bool has_errors = errors.len > 0U;
  if (oom || !femu_sbuf_finish_arena(&errors, &error_rows)) {
    if (oom) femu_sbuf_free(&errors);
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_t b;
  size_t capacity = femu_auth_record_size(96U, error_rows.len, 0U, SIZE_MAX);
  if (capacity == 0U) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"identitytoolkit#UploadAccountResponse\"");
  if (has_errors) {
    (void)femu_sbuf_puts(&b, ",\"error\":[");
    (void)femu_sbuf_put(&b, error_rows.ptr, error_rows.len);
    (void)femu_sbuf_put_byte(&b, ']');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  svc->next_token_version = token_version;
  svc->next_oob_seq = next_enrollment_seq;
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* --- The Administrator's Factors (`parse_phone_factors`, `check_phone_factors`, `set_phone_factors`) --- */

static size_t auth_totp_factor_count(const auth_user_rec_t *u);
static bool auth_totp_last_step(const femu_json_val_t *factor, uint64_t *out);
static const femu_json_val_t *auth_find_phone_factor(const auth_user_rec_t *u, femu_slice_t enrollment_id);
static const femu_json_val_t *auth_find_totp_factor(const auth_user_rec_t *u, femu_slice_t enrollment_id);

/* Replace the complete list. Matching factors retain omitted enrollment times and server-side TOTP state. */
static const char *auth_admin_phone_factors(const femu_services_t *svc,
                                            const femu_json_val_t *entries,
                                            bool account_disabled,
                                            const auth_user_rec_t *existing,
                                            femu_i128_t now,
                                            femu_arena_t *arena,
                                            femu_slice_t *out_json,
                                            size_t *out_count) {
  *out_count = 0U;
  if (entries == NULL || entries->kind == FEMU_JSON_NULL) {
    *out_json = femu_slice_from_cstr("");
    return NULL;
  }
  if (entries->kind != FEMU_JSON_ARRAY) return "INVALID_ARGUMENT : enrollments must be an array";
  size_t unlisted = existing ? auth_totp_factor_count(existing) : 0U;
  size_t n = entries->u.array_val.count;
  for (size_t i = 0U; i < n; i++) {
    const femu_json_val_t *item = &entries->u.array_val.items[i];
    femu_slice_t phone = auth_json_str_member(item, "phoneInfo");
    const femu_json_val_t *totp = phone.ptr == NULL && item->kind == FEMU_JSON_OBJECT
        ? femu_json_object_get(item, femu_slice_from_cstr("totpInfo")) : NULL;
    bool number = phone.ptr != NULL && femu_auth_phone_e164(phone.ptr, phone.len);
    femu_slice_t name;
    bool text = number && auth_opt_str(item, "displayName", &name);
    uint32_t error = femu_auth_admin_enrollment(phone.ptr != NULL, totp != NULL && totp->kind != FEMU_JSON_NULL, number, text);
    if (error == 1U && existing && totp->kind == FEMU_JSON_OBJECT &&
        auth_find_totp_factor(existing, auth_json_str_member(item, "mfaEnrollmentId"))) {
      if (!auth_opt_str(item, "displayName", &name)) return "INVALID_ARGUMENT : displayName must be a string";
      if (unlisted) unlisted--;
      continue;
    }
    if (error == 1U) return "UNSUPPORTED_SECOND_FACTOR : attempting to add a new TOTP enrollment";
    if (error == 2U) return "INVALID_ARGUMENT : only phone second factors (phoneInfo) can be enrolled by an admin";
    if (error == 3U) return "INVALID_PHONE_NUMBER : Invalid format.";
    if (error == 4U) return "INVALID_ARGUMENT : displayName must be a string";
  }
  for (size_t i = 0U; i < n; i++) {
    femu_slice_t name;
    (void)auth_opt_str(&entries->u.array_val.items[i], "displayName", &name);
    if (femu_auth_has_control(name.ptr, name.len)) return "INVALID_ARGUMENT : displayName must not contain control characters";
    if (name.len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES) return "INVALID_ARGUMENT : a profile member is too long";
  }
  uint32_t limit = femu_auth_admin_factor_limit(n, unlisted, FEMU_AUTH_MAX_FACTORS_PER_USER, account_disabled);
  if (limit == 1U) return "USER_DISABLED";
  if (limit == 2U) return "SECOND_FACTOR_LIMIT_EXCEEDED";
  if (limit == 0U) {
    *out_json = femu_slice_from_cstr("");
    return NULL;
  }
  femu_slice_t ids[FEMU_AUTH_MAX_FACTORS_PER_USER];
  femu_i128_t times[FEMU_AUTH_MAX_FACTORS_PER_USER];
  bool production = auth_mfa_production(svc->profile.kind);
  for (size_t i = 0U; i < n; i++) {
    const femu_json_val_t *item = &entries->u.array_val.items[i];
    femu_slice_t when = {0};
    ids[i] = (femu_slice_t){0};
    if (existing && (!auth_opt_str(item, "mfaEnrollmentId", &ids[i]) ||
                     ids[i].len > FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES || femu_auth_has_control(ids[i].ptr, ids[i].len)))
      return "INVALID_ARGUMENT : invalid mfaEnrollmentId";
    if (existing && !auth_opt_str(item, "enrolledAt", &when)) return "INVALID_ARGUMENT : invalid enrolledAt";
    if (existing && ids[i].len && !when.ptr) {
      const femu_json_val_t *stored = auth_json_str_member(item, "phoneInfo").ptr
          ? auth_find_phone_factor(existing, ids[i]) : auth_find_totp_factor(existing, ids[i]);
      if (stored) when = auth_json_str_member(stored, "enrolledAt");
    }
    if (!ids[i].len) ids[i] = auth_new_enrollment_id(svc, svc->next_oob_seq + (uint64_t)i, arena);
    if (!ids[i].ptr) return "";
    times[i] = auth_factor_time(production, now, true);
    if (when.len && femu_parse_rfc3339(when, &times[i], NULL) != FEMU_CLOCK_OK)
      return "INVALID_ARGUMENT : invalid enrolledAt";
  }
  if (auth_import_duplicate_factor_ids(ids, n)) return "INVALID_ARGUMENT : duplicate mfaEnrollmentId";
  femu_sbuf_t b;
  size_t capacity = femu_auth_admin_factor_capacity(n, SIZE_MAX);
  if (capacity == 0U) return "";
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t i = 0U; i < n; i++) {
    const femu_json_val_t *item = &entries->u.array_val.items[i];
    femu_slice_t name;
    (void)auth_opt_str(item, "displayName", &name);
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    femu_slice_t phone = auth_json_str_member(item, "phoneInfo");
    if (phone.ptr) {
      auth_put_stored_phone_factor(&b, ids[i], name, times[i], production, phone);
    } else {
      const femu_json_val_t *stored = auth_find_totp_factor(existing, ids[i]);
      char timestamp[FEMU_RFC3339_MAX_BYTES];
      size_t length = 0U;
      if (!stored || femu_format_rfc3339(times[i], production, timestamp, &length) != FEMU_CLOCK_OK) {
        femu_sbuf_free(&b);
        return "";
      }
      femu_slice_t when = femu_slice_from_bytes((const uint8_t *)timestamp, length);
      if (!name.ptr) name = auth_json_str_member(stored, "displayName");
      uint64_t step;
      auth_put_stored_totp_factor(&b, ids[i], name, when, auth_json_str_member(stored, "totpSecret"),
                                  auth_totp_last_step(stored, &step) ? &step : NULL);
    }
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (!femu_sbuf_finish_arena(&b, out_json)) return "";
  *out_count = n;
  return NULL;
}

/* --- Admin `accounts:batchDelete` (`admin_batch_delete`) --- */

/* Deletes up to 1000 accounts by uid. An enabled account is skipped with a row error unless `force` is set;
 * an unknown uid is skipped silently; no account event is staged (production fires none for `deleteUsers`). */
static bool auth_admin_batch_delete(femu_services_t *svc,
                                    const femu_json_val_t *jb,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  const femu_json_val_t *ids = femu_json_object_get(jb, femu_slice_from_cstr("localIds"));
  const femu_json_val_t *jforce = femu_json_object_get(jb, femu_slice_from_cstr("force"));
  bool force = jforce != NULL && jforce->kind == FEMU_JSON_BOOL && jforce->u.bool_val;
  bool array = ids != NULL && ids->kind == FEMU_JSON_ARRAY;
  uint32_t input = femu_auth_batch_delete_input(ids != NULL, array, array ? ids->u.array_val.count : 0U, FEMU_AUTH_BATCH_MAX_ROWS);
  if (input == 1U) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : localIds must be an array of strings", out_status, out_reason,
                              out_content_type, out_body);
  }
  if (input == 2U) {
    return auth_reply_invalid(arena, "LOCAL_ID_LIST_EXCEEDS_LIMIT", out_status, out_reason, out_content_type, out_body);
  }
  for (size_t i = 0U; i < ids->u.array_val.count; i++) {
    if (ids->u.array_val.items[i].kind != FEMU_JSON_STRING) {
      return auth_reply_invalid(arena, "INVALID_ARGUMENT : localIds must be an array of strings", out_status, out_reason,
                                out_content_type, out_body);
    }
  }
  femu_sbuf_t errors;
  femu_sbuf_init(&errors, arena, 128U);
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool oom = false;
  for (size_t i = 0U; i < ids->u.array_val.count && !oom; i++) {
    femu_slice_t uid = ids->u.array_val.items[i].u.str_val;
    auth_user_rec_t rec;
    bool found = false;
    oom = !load_user_by_uid(&staged, uid, arena, &found, &rec, NULL);
    uint32_t action = femu_auth_batch_delete_row(oom, found, !oom && found && rec.disabled, force);
    if (action == 0U) continue;
    if (action == 1U) {
      auth_put_row_error(&errors, i, uid, "NOT_DISABLED : Disable the account before batch deletion.");
      continue;
    }
    oom = (svc->profile.kind == FEMU_PROFILE_STRICT && !auth_stage_retire_links(&staged, arena, 0U, rec.uid, rec.email)) ||
          !auth_staged_remove_user(&staged, &rec, arena);
  }
  femu_slice_t error_rows;
  bool has_errors = errors.len > 0U;
  if (oom || !femu_sbuf_finish_arena(&errors, &error_rows)) {
    if (oom) femu_sbuf_free(&errors);
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_t b;
  size_t capacity = femu_auth_record_size(32U, error_rows.len, 0U, SIZE_MAX);
  if (capacity == 0U) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_put_byte(&b, '{');
  if (has_errors) {
    (void)femu_sbuf_puts(&b, "\"errors\":[");
    (void)femu_sbuf_put(&b, error_rows.ptr, error_rows.len);
    (void)femu_sbuf_put_byte(&b, ']');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* A row of the strict query (`UserSortField::value`, `matching_page`). */
typedef enum { AUTH_SORT_LOCAL_ID, AUTH_SORT_NAME, AUTH_SORT_CREATED_AT, AUTH_SORT_LAST_LOGIN_AT, AUTH_SORT_EMAIL } auth_sort_field_t;

typedef struct {
  auth_user_rec_t rec;
  auth_sort_field_t field;
  bool desc;
} auth_sorted_row_t;

/* By the field, reversed when descending; ties in ascending ID order in both directions. The ID order itself is
 * reversed whole. */
static int cmp_auth_sorted_rows(const void *a, const void *b) {
  const auth_sorted_row_t *ra = (const auth_sorted_row_t *)a;
  const auth_sorted_row_t *rb = (const auth_sorted_row_t *)b;
  int by_id = femu_slice_cmp(ra->rec.uid, rb->rec.uid);
  int c = 0;
  switch (ra->field) {
    case AUTH_SORT_NAME:
      c = auth_cmp_optional_text(ra->rec.display_name.len > 0U || ra->rec.display_name_empty,
                                 rb->rec.display_name.len > 0U || rb->rec.display_name_empty,
                                 femu_slice_cmp(ra->rec.display_name, rb->rec.display_name));
      break;
    case AUTH_SORT_EMAIL:
      c = auth_cmp_optional_text(ra->rec.email.len > 0U, rb->rec.email.len > 0U, femu_slice_cmp(ra->rec.email, rb->rec.email));
      break;
    case AUTH_SORT_CREATED_AT:
      c = femu_auth_cmp_optional_i64(true, ra->rec.has_created_at ? ra->rec.created_at_ms : 0, true,
                                     rb->rec.has_created_at ? rb->rec.created_at_ms : 0);
      break;
    case AUTH_SORT_LAST_LOGIN_AT:
      c = femu_auth_cmp_optional_i64(ra->rec.has_last_login_at, ra->rec.last_login_at_ms, rb->rec.has_last_login_at,
                                     rb->rec.last_login_at_ms);
      break;
    default:
      return femu_auth_query_order(true, ra->desc, 0, by_id);
  }
  return femu_auth_query_order(false, ra->desc, c, by_id);
}

/* `query_i64`: absent or null is the default, a string or a whole number its value; anything else is refused. */
static bool auth_query_i64(const femu_json_val_t *v, int64_t fallback, int64_t *out) {
  *out = fallback;
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind == FEMU_JSON_INT64) {
    *out = v->u.int64_val;
    return true;
  }
  int64_t n;
  if (v->kind != FEMU_JSON_STRING || !femu_svc_decimal_i64(v->u.str_val.ptr, 0U, v->u.str_val.len, &n)) return false;
  *out = n;
  return true;
}

typedef struct {
  femu_sbuf_t *body;
  bool list;
  size_t count;
  int selector;
  femu_slice_t selected;
} auth_query_output_t;

/* Only stored account objects count. The UID range already supplies the requested order. */
static bool auth_query_emit(femu_slice_t key, femu_slice_t value, void *opaque) {
  (void)key;
  auth_query_output_t *out = opaque;
  femu_sbuf_t *body = out->body;
  femu_json_val_t stored;
  femu_json_err_t parsed = femu_auth_parse_stored_user(value, body->arena, &stored);
  size_t next;
  uint32_t action = femu_auth_query_scan(parsed == FEMU_JSON_ERR_OOM, parsed == FEMU_JSON_OK,
                                         parsed == FEMU_JSON_OK && stored.kind == FEMU_JSON_OBJECT, out->list,
                                         out->count, SIZE_MAX, &next);
  if (action == 0U) {
    body->oom = true;
    return false;
  }
  if (action == 1U) return true;
  auth_user_rec_t rec;
  parse_stored_user(&stored, &rec);
  if (out->selector != 0 && !auth_query_matches(out->selector, rec.email.len, femu_auth_email_equal(rec.email, out->selected),
      rec.phone_number.len, femu_slice_eq(rec.phone_number, out->selected), femu_slice_eq(rec.uid, out->selected))) return true;
  if (action == 3U) {
    if (out->count != 0U) (void)femu_sbuf_put_byte(body, ',');
    if (!auth_put_account_info(body, &rec, body->arena, FEMU_PROFILE_EMULATOR, false)) body->oom = true;
  }
  out->count = next;
  return !body->oom;
}

static bool auth_admin_query_emulator(const femu_services_t *svc,
                                      uint32_t mode, int selector, femu_slice_t selected,
                                      femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body) {
  if (mode == FEMU_AUTH_QUERY_UNIMPLEMENTED) {
    *out_status = 501U;
    *out_reason = "Not Implemented";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr(
        "{\"error\":{\"code\":501,\"errors\":[{\"message\":\"expression is not implemented.\",\"reason\":\"unimplemented\"}],"
        "\"message\":\"expression is not implemented.\",\"status\":\"NOT_IMPLEMENTED\"}}");
    return true;
  }
  bool list = mode != FEMU_AUTH_QUERY_COUNT;
  femu_sbuf_t body;
  femu_sbuf_init(&body, arena, 256U);
  (void)femu_sbuf_puts(&body, list ? "{\"userInfo\":[" : "{");
  auth_query_output_t out = {.body = &body, .list = list, .selector = selector, .selected = selected};
  (void)femu_btree_range_scan(&svc->auth_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")},
                              mode == FEMU_AUTH_QUERY_DESC, 0U, 0U, auth_query_emit, &out);
  if (list) (void)femu_sbuf_puts(&body, "],");
  char text[64];
  (void)snprintf(text, sizeof(text), "\"recordsCount\":\"%zu\"}", out.count);
  (void)femu_sbuf_puts(&body, text);
  return auth_reply_json_ok(&body, arena, AUTH_OUT);
}

/* `accounts:query` (`admin_query`, identity_toolkit.rs 12354-12414; `parse_admin_query_expressions`,
 * `validate_production_admin_query_enums`, `production_admin_query_page`): typed expressions of which the first is
 * evaluated (email over phoneNumber over userId; an item without a non-empty selector is no constraint), the count
 * alone, or in strict mode a page sorted by the named field whose `recordsCount` is its own size and whose `userInfo` is absent
 * when it is empty. */
static bool auth_admin_query(const femu_services_t *svc,
                             const femu_json_val_t *jb,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body) {
  int selector = 0;
  femu_slice_t selected = femu_slice_from_cstr("");
  const femu_json_val_t *jexpr = femu_json_object_get(jb, femu_slice_from_cstr("expression"));
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  uint32_t mode = strict ? 0U : femu_auth_query_fields(jexpr, femu_json_object_get(jb, femu_slice_from_cstr("returnUserInfo")),
                                                       femu_json_object_get(jb, femu_slice_from_cstr("order")));
  if (!strict && mode == FEMU_AUTH_QUERY_UNIMPLEMENTED) return auth_admin_query_emulator(svc, mode, selector, selected, arena, AUTH_OUT);
  bool array = jexpr != NULL && jexpr->kind == FEMU_JSON_ARRAY;
  bool object = jexpr != NULL && jexpr->kind == FEMU_JSON_OBJECT;
  size_t clauses;
  if (!femu_auth_query_expression(auth_json_has_non_null(jexpr), object, array, array ? jexpr->u.array_val.count : 0U, &clauses))
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid expression array", AUTH_OUT);
  {
    static const char *const kSelectors[] = {"email", "phoneNumber", "userId"};
    for (size_t e = 0U; e < clauses; e++) {
      const femu_json_val_t *item = object ? jexpr : &jexpr->u.array_val.items[e];
      if (item->kind != FEMU_JSON_OBJECT) return auth_reply_invalid(arena, "INVALID_ARGUMENT : expression must be an object", AUTH_OUT);
      if (!auth_json_only_members(item, kSelectors, sizeof(kSelectors) / sizeof(kSelectors[0]))) {
        return auth_reply_invalid(arena, "INVALID_ARGUMENT : unknown expression field", AUTH_OUT);
      }
      for (size_t m = 0U; m < item->u.object_val.count; m++) {
        const femu_json_val_t *value = item->u.object_val.members[m].value;
        bool text = value->kind == FEMU_JSON_STRING;
        size_t length = text ? value->u.str_val.len : 0U;
        bool control = text && length <= 4096U && femu_auth_has_control(value->u.str_val.ptr, length);
        if (!femu_auth_query_value(value->kind == FEMU_JSON_NULL, text, length, control)) {
          return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid expression selector", AUTH_OUT);
        }
      }
      femu_slice_t choices[3] = {0};
      if (e == 0U) {
        for (size_t k = 0U; k < 3U; k++) choices[k] = auth_json_str_member(item, kSelectors[k]);
      }
      uint32_t choice = femu_auth_query_primary(e == 0U, choices[0].len, choices[1].len, choices[2].len);
      if (choice > 0U) {
        selector = (int)choice;
        selected = choices[choice - 1U];
      }
    }
  }
  if (!strict) return auth_admin_query_emulator(svc, mode, selector, selected, arena, AUTH_OUT);
  bool return_user_info = true;
  if (!auth_opt_bool(jb, "returnUserInfo", true, &return_user_info)) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : returnUserInfo must be a boolean", AUTH_OUT);
  }
  auth_sort_field_t field = AUTH_SORT_LOCAL_ID;
  const femu_json_val_t *jsort = femu_json_object_get(jb, femu_slice_from_cstr("sortBy"));
  if (jsort != NULL && jsort->kind != FEMU_JSON_NULL) {
    femu_slice_t name = auth_json_str_member(jb, "sortBy");
    if (name.ptr == NULL) return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid sortBy", AUTH_OUT);
    _Static_assert(AUTH_SORT_LOCAL_ID == 0 && AUTH_SORT_NAME == 1 && AUTH_SORT_CREATED_AT == 2 &&
                   AUTH_SORT_LAST_LOGIN_AT == 3 && AUTH_SORT_EMAIL == 4, "The query decoder returns the sort field index");
    uint32_t sort = femu_auth_query_sort(femu_slice_eq(name, femu_slice_from_cstr("NAME")),
                                         femu_slice_eq(name, femu_slice_from_cstr("CREATED_AT")),
                                         femu_slice_eq(name, femu_slice_from_cstr("LAST_LOGIN_AT")),
                                         femu_slice_eq(name, femu_slice_from_cstr("USER_EMAIL")),
                                         femu_slice_eq(name, femu_slice_from_cstr("USER_ID")),
                                         femu_slice_eq(name, femu_slice_from_cstr("SORT_BY_FIELD_UNSPECIFIED")));
    if (sort == 5U) {
      femu_sbuf_t msg;
      size_t capacity = femu_auth_record_size(160U, name.len, name.len, SIZE_MAX);
      if (capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
      femu_sbuf_init(&msg, arena, capacity);
      auth_put_rust_debug_str(&msg, name);
      femu_slice_t detail;
      if (!femu_sbuf_finish_arena(&msg, &detail)) return auth_reply_oom(arena, AUTH_OUT);
      femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr("sort_by"),
                                                     femu_slice_from_cstr("type.googleapis.com/google.cloud.identitytoolkit.v1.QueryUserInfoRequest.SortByField"), FEMU_GOOGLE_LITERAL, detail);
      if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
      return auth_reply_proto_field_error(arena, femu_slice_from_cstr("sort_by"), message, AUTH_OUT);
    }
    field = (auth_sort_field_t)sort;
  }
  const femu_json_val_t *jorder = femu_json_object_get(jb, femu_slice_from_cstr("order"));
  femu_slice_t order = auth_json_str_member(jb, "order");
  bool text = order.ptr != NULL;
  uint32_t direction = femu_auth_query_direction(auth_json_has_non_null(jorder), text,
      text && femu_slice_eq(order, femu_slice_from_cstr("DESC")),
      text && femu_slice_eq(order, femu_slice_from_cstr("ASC")),
      text && femu_slice_eq(order, femu_slice_from_cstr("ORDER_UNSPECIFIED")));
  if (direction == 0U) return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid order", AUTH_OUT);
  bool desc = direction == 2U;
  const femu_json_val_t *jlimit = femu_json_object_get(jb, femu_slice_from_cstr("limit"));
  const femu_json_val_t *joffset = femu_json_object_get(jb, femu_slice_from_cstr("offset"));
  int64_t limit = 500, offset = 0;
  bool limit_ok = return_user_info && auth_query_i64(jlimit, 500, &limit);
  bool offset_ok = limit_ok && limit >= 0 && limit <= 10000 && auth_query_i64(joffset, 0, &offset);
  uint32_t window = femu_auth_query_window(return_user_info, auth_json_has_non_null(jlimit), auth_json_has_non_null(joffset),
                                           limit_ok, limit, offset_ok, offset);
  if (window == 1U) return auth_reply_invalid(arena, "INVALID_ARGUMENT : limit and offset require returnUserInfo", AUTH_OUT);
  if (window == 2U) return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid limit", AUTH_OUT);
  if (window == 3U) return auth_reply_invalid(arena, "INVALID_ARGUMENT : invalid offset", AUTH_OUT);
  if (window == 4U) return auth_reply_backend_error(out_status, out_reason, out_content_type, out_body);

  auth_scan_ctx_t sc;
  memset(&sc, 0, sizeof(sc));
  sc.arena = arena;
  sc.pfx = femu_slice_from_cstr("uid/");
  (void)femu_btree_range_scan(&svc->auth_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")}, false, 0U, 0U, auth_scan_cb, &sc);
  if (sc.oom) return auth_reply_oom(arena, AUTH_OUT);
  size_t capacity = femu_auth_owner_buffer(sc.count, 1U, SIZE_MAX / sizeof(auth_sorted_row_t));
  if (capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
  auth_sorted_row_t *rows = (auth_sorted_row_t *)femu_arena_alloc(arena, capacity * sizeof(auth_sorted_row_t));
  if (rows == NULL) return auth_reply_oom(arena, AUTH_OUT);
  size_t matched = 0U;
  for (size_t i = 0U; i < sc.count; i++) {
    femu_json_val_t stored;
    if (femu_auth_parse_stored_user(sc.vals[i], arena, &stored) != FEMU_JSON_OK || stored.kind != FEMU_JSON_OBJECT) continue;
    auth_user_rec_t *user = &rows[matched].rec;
    parse_stored_user(&stored, user);
    bool email = selector == 1 && user->email.len > 0U && femu_auth_email_equal(user->email, selected);
    bool phone = selector == 2 && user->phone_number.len > 0U && femu_slice_eq(user->phone_number, selected);
    if (!auth_query_matches(selector, user->email.len, email, user->phone_number.len, phone,
                            selector == 3 && femu_slice_eq(user->uid, selected))) continue;
    rows[matched].field = field;
    rows[matched].desc = desc;
    matched++;
  }
  femu_sbuf_t rb;
  femu_sbuf_init(&rb, arena, 256U);
  char count_text[64];
  if (!return_user_info) {
    int cn = snprintf(count_text, sizeof(count_text), "{\"recordsCount\":\"%zu\"}", matched);
    (void)femu_sbuf_put(&rb, count_text, femu_auth_formatted_size(cn, sizeof(count_text)));
    return auth_reply_json_ok(&rb, arena, AUTH_OUT);
  }
  if (matched > 1U) qsort(rows, matched, sizeof(auth_sorted_row_t), cmp_auth_sorted_rows);
  size_t first;
  size_t page = femu_auth_query_page(matched, (uint64_t)offset, (size_t)limit, &first);
  int cn = snprintf(count_text, sizeof(count_text), "{\"recordsCount\":\"%zu\"", page);
  (void)femu_sbuf_put(&rb, count_text, femu_auth_formatted_size(cn, sizeof(count_text)));
  for (size_t i = 0U; i < page; i++) {
    (void)femu_sbuf_puts(&rb, i == 0U ? ",\"userInfo\":[" : ",");
    if (!auth_put_account_info(&rb, &rows[first + i].rec, arena, svc->profile.kind, false)) {
      femu_sbuf_free(&rb);
      return auth_reply_oom(arena, AUTH_OUT);
    }
  }
  (void)femu_sbuf_puts(&rb, page > 0U ? "]}" : "}");
  return auth_reply_json_ok(&rb, arena, AUTH_OUT);
}

/* --- Admin `projects/{p}:createSessionCookie` (`create_session_cookie`, emulator profile) --- */

#define FEMU_AUTH_SESSION_COOKIE_MIN_SECONDS 300LL
#define FEMU_AUTH_SESSION_COOKIE_MAX_SECONDS 1209600LL

/* The official emulator's `Number(validDuration) || two weeks` in whole seconds: zero, blank text and a
 * value that is no number mean the maximum; a fraction is truncated. */
static int64_t auth_session_cookie_duration(const femu_json_val_t *v) {
  double number = 0.0;
  if (v == NULL || v->kind == FEMU_JSON_NULL) return FEMU_AUTH_SESSION_COOKIE_MAX_SECONDS;
  if (v->kind == FEMU_JSON_INT64) number = (double)v->u.int64_val;
  else if (v->kind == FEMU_JSON_DOUBLE) number = v->u.double_val;
  else if (v->kind == FEMU_JSON_BOOL) number = v->u.bool_val ? 1.0 : 0.0;
  else if (v->kind == FEMU_JSON_STRING) {
    /* `text.trim().parse::<f64>()`: Rust's float grammar at any length, after trimming Unicode white space. */
    femu_slice_t text = femu_storage_form_trim(v->u.str_val);
    if (!femu_parse_f64(text.ptr, text.len, &number)) number = 0.0;
  }
  uint32_t action = femu_auth_cookie_number(isfinite(number), number == 0.0,
                                             number >= 9223372036854775808.0, number < -9223372036854775808.0);
  if (action == 1U) return FEMU_AUTH_SESSION_COOKIE_MAX_SECONDS;
  if (action == 2U) return INT64_MAX;
  if (action == 3U) return INT64_MIN;
  return (int64_t)number;
}

/* The claims of a session's ID token under the cookie issuer and lifetime. */
static bool auth_session_cookie_payload(const femu_json_val_t *claims,
                                        femu_slice_t project_id,
                                        int64_t issued_at,
                                        int64_t lifetime,
                                        femu_arena_t *arena,
                                        femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_put_byte(&b, '{');
  for (size_t i = 0U; i < claims->u.object_val.count; i++) {
    femu_slice_t name = claims->u.object_val.members[i].key;
    femu_slice_t value;
    if (femu_auth_cookie_rewrite(name.ptr, name.len)) continue;
    if (femu_json_write(claims->u.object_val.members[i].value, arena, &value) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put_json_str(&b, name);
    (void)femu_sbuf_put_byte(&b, ':');
    (void)femu_sbuf_put(&b, value.ptr, value.len);
    (void)femu_sbuf_put_byte(&b, ',');
  }
  char times[96];
  int n = snprintf(times, sizeof(times), "\"iat\":%" PRId64 ",\"exp\":%" PRId64 ",\"iss\":", issued_at, auth_sat_add_i64(issued_at, lifetime));
  size_t length = femu_auth_formatted_size(n, sizeof(times));
  size_t capacity = femu_auth_record_size(64U, project_id.len, 0U, SIZE_MAX);
  if (length == 0U || capacity == 0U) {
    femu_sbuf_free(&b);
    return false;
  }
  (void)femu_sbuf_put(&b, times, length);
  femu_sbuf_t iss;
  femu_sbuf_init(&iss, arena, capacity);
  (void)femu_sbuf_puts(&iss, "https://session.firebase.google.com/");
  (void)femu_sbuf_put(&iss, project_id.ptr, project_id.len);
  femu_slice_t issuer;
  if (!femu_sbuf_finish_arena(&iss, &issuer)) {
    femu_sbuf_free(&b);
    return false;
  }
  (void)femu_sbuf_put_json_str(&b, issuer);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out);
}

/* Re-issues a verified session's claims as an unsigned session cookie valid for 5 minutes to 2 weeks. */
static bool auth_create_session_cookie(femu_services_t *svc,
                                       const femu_json_val_t *jb,
                                       femu_slice_t project_id,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  const femu_json_val_t *jduration = femu_json_object_get(jb, femu_slice_from_cstr("validDuration"));
  int64_t lifetime = 0;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool text = jduration != NULL && jduration->kind == FEMU_JSON_STRING;
  bool integer = jduration != NULL && jduration->kind == FEMU_JSON_INT64;
  bool parsed = strict && (text || integer) && auth_query_i64(jduration, 0, &lifetime);
  uint32_t decoding = femu_auth_cookie_decoding(strict, auth_json_has_non_null(jduration), text, integer, parsed);
  if (decoding == 1U) {
    femu_slice_t shown;
    if (femu_json_write(jduration, arena, &shown) != FEMU_JSON_OK) return auth_reply_oom(arena, AUTH_OUT);
    femu_slice_t message = femu_google_description(arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr("valid_duration"),
                                                   femu_slice_from_cstr("TYPE_INT64"), FEMU_GOOGLE_LITERAL, shown);
    if (!message.ptr) return auth_reply_oom(arena, AUTH_OUT);
    return auth_reply_proto_field_error(arena, femu_slice_from_cstr("valid_duration"), message, AUTH_OUT);
  }
  if (decoding == 0U) lifetime = auth_session_cookie_duration(jduration);
  const femu_json_val_t *jtok = femu_json_object_get(jb, femu_slice_from_cstr("idToken"));
  const char *refusal = NULL;
  femu_slice_t uid;
  femu_json_val_t claims;
  memset(&claims, 0, sizeof(claims));
  uint32_t error = femu_auth_cookie_refusal(!auth_json_has_non_null(jtok), jtok != NULL && jtok->kind == FEMU_JSON_STRING,
                                            lifetime, FEMU_AUTH_SESSION_COOKIE_MIN_SECONDS, FEMU_AUTH_SESSION_COOKIE_MAX_SECONDS);
  if (error == 1U) refusal = "MISSING_ID_TOKEN";
  else if (error == 2U) refusal = "INVALID_ID_TOKEN";
  else if (error == 3U) refusal = "INVALID_DURATION";
  else {
    const char *token_err = "INVALID_ID_TOKEN";
    if (!verify_id_token_uid(svc, project_id, jtok->u.str_val, now, arena, &uid, &token_err)) refusal = token_err;
    else if (!auth_decode_session_jwt(svc, jtok->u.str_val, arena, &claims)) refusal = "INVALID_ID_TOKEN";
  }
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, out_status, out_reason, out_content_type, out_body);
  femu_slice_t payload, cookie;
  if (!auth_session_cookie_payload(&claims, project_id, femu_services_i128_to_ts(now).seconds, lifetime, arena, &payload) ||
      !auth_encode_session_jwt(svc, false, payload, arena, &cookie)) {
    return auth_reply_oom(arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, cookie.len + 32U);
  (void)femu_sbuf_puts(&b, "{\"sessionCookie\":");
  (void)femu_sbuf_put_json_str(&b, cookie);
  (void)femu_sbuf_put_byte(&b, '}');
  return auth_reply_json_ok(&b, arena, out_status, out_reason, out_content_type, out_body);
}

/* An Admin route of Identity Toolkit (reference `routes.rs`, `RouteClass::Admin`): everything below a project of
 * `identitytoolkit.googleapis.com/v1/projects/`, `/v2/projects/` and `/admin/v2/projects/`, and the spellings
 * without the host this emulator also serves (`v1/projects/{p}/accounts...`, `v1/projects/{p}:queryAccounts`,
 * `v1/projects/{p}:createSessionCookie`, `[admin/]v2/projects/{p}/config`). `v1/projects/{p}/databases/...` is
 * Firestore's, not Auth's. The decision is the proved femu_auth_route_admin. */
bool femu_auth_is_admin_route(const femu_rest_path_t *rp) {
  if (rp == NULL) return false;
  uint8_t codes[8] = {0};
  uint8_t method = 0U;
  auth_route_codes(rp, codes, &method);
  return femu_auth_cookie_slash(codes, rp->segment_count, method) || femu_auth_route_admin(codes, rp->segment_count, method);
}

/* --- Second Factors (`identity_toolkit.rs`: `mfa_enrollment_*`, `mfa_sign_in_*`, `finish_sign_in`; `store.rs`) ---
 *
 * The state, all of it in the Auth store:
 *  - A phone code (`vcode/<session>`) names its purpose: a phone sign-in (no purpose), an enrollment (`enroll`,
 *    with the account), or the second step of a sign-in (`mfaSignIn`, with the account, the pending credential
 *    and the factor). Strict project enrollment codes have no time limit. Configured test numbers can reuse their MFA codes.
 *  - Strict project sign-ins remain usable after success. Completed entries yield space to new challenges at the account limit.
 * A refused request changes none of them. */

#define FEMU_AUTH_PENDING_KEY_BYTES 24U
#define FEMU_AUTH_PENDING_KEY_CHARS 32U
#define FEMU_AUTH_MAX_PENDING_CREDENTIAL_BYTES 2048U

/* The whole seconds and the nanoseconds below one of an instant, as the two last arguments of femu_auth_expired. */
#define AUTH_SECONDS_NANOS(now) femu_services_i128_to_ts(now).seconds, femu_services_i128_to_ts(now).nanos

static bool auth_totp_entry_expired_grace(const femu_json_val_t *entry, int64_t ttl_seconds, int64_t grace_seconds,
                                          femu_i128_t now) {
  int64_t at = 0;
  bool has = auth_json_int_member(entry, "at", &at);
  int64_t sub_ns = 0;
  (void)auth_json_int_member(entry, "atSubNs", &sub_ns);
  femu_timestamp_t stamp = femu_svc_instant_parts(now);
  return femu_auth_totp_expired(has, at, sub_ns, ttl_seconds, grace_seconds, stamp.seconds, stamp.nanos);
}

bool auth_json_int_member(const femu_json_val_t *obj, const char *name, int64_t *out) {
  const femu_json_val_t *v = obj != NULL && obj->kind == FEMU_JSON_OBJECT ? femu_json_object_get(obj, femu_slice_from_cstr(name)) : NULL;
  if (v == NULL || v->kind != FEMU_JSON_INT64) return false;
  *out = v->u.int64_val;
  return true;
}

/* A request member read as the reference's `str_field` reads it: a string, else absent (`ptr == NULL`). */
femu_slice_t auth_str_field(const femu_json_val_t *obj, const char *name) {
  femu_slice_t v = {0};
  if (obj != NULL && obj->kind == FEMU_JSON_OBJECT) (void)auth_opt_str(obj, name, &v);
  return v;
}

/* --- Outstanding codes (store.rs `sweep_transient_credentials`, `create_oob_code`, `send_verification_code`) --- */

typedef enum { AUTH_CODES_LINK, AUTH_CODES_PHONE, AUTH_CODES_PROOF } auth_codes_t;
typedef enum { AUTH_ROOM_MADE, AUTH_ROOM_FULL, AUTH_ROOM_OOM } auth_room_t;

#define FEMU_AUTH_OOB_CODE_TTL_SECONDS 3600U
#define FEMU_AUTH_OOB_CODE_RETENTION_SECONDS 86400U /* strict answers EXPIRED_OOB_CODE for a day more */
#define FEMU_AUTH_OOB_CODE_YIELD_SECONDS 3900U      /* production still answered an email link this old */
#define FEMU_AUTH_ENROLL_CODE_YIELD_SECONDS 1805U   /* and a phone enrollment session this old */
#define FEMU_AUTH_TEMPORARY_PROOF_TTL_SECONDS 3600U
#define AUTH_CODES_FULL_ERROR "QUOTA_EXCEEDED : too many outstanding codes; consume or expire some first"

/* What `record` is at `now`, by femu_auth_code_standing. An enrollment session gives its place up only to its own
 * account, `enrolling`. */
static uint32_t auth_code_standing(const femu_services_t *svc, auth_codes_t kind, const femu_json_val_t *record,
                                   femu_slice_t enrolling, femu_i128_t now, int64_t *created) {
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  *created = 0;
  bool timed = auth_json_int_member(record, kind == AUTH_CODES_LINK ? "createdMs" : "createdAt", created);
  if (!timed) return 0U;
  if (kind == AUTH_CODES_LINK) {
    int64_t action = 0;
    bool lasting = auth_json_int_member(record, "kindId", &action) && strict && action != 1;
    uint32_t kept = FEMU_AUTH_OOB_CODE_TTL_SECONDS + FEMU_AUTH_OOB_CODE_RETENTION_SECONDS;
    return femu_auth_code_standing(timed, lasting, femu_clock_millis_aged(*created, now, FEMU_AUTH_OOB_CODE_TTL_SECONDS),
                                   strict && !femu_clock_millis_aged(*created, now, kept),
                                   femu_clock_millis_aged(*created, now, FEMU_AUTH_OOB_CODE_YIELD_SECONDS));
  }
  if (kind == AUTH_CODES_PROOF) {
    return femu_auth_code_standing(timed, false, femu_clock_millis_aged(*created, now, FEMU_AUTH_TEMPORARY_PROOF_TTL_SECONDS), false, false);
  }
  bool lasting = strict && !auth_tenant_current().len &&
                 femu_slice_eq(auth_json_str_member(record, "purpose"), femu_slice_from_cstr("enroll"));
  bool own = enrolling.len > 0U && femu_slice_eq(auth_json_str_member(record, "uid"), enrolling);
  return femu_auth_code_standing(timed, lasting, femu_clock_millis_aged(*created, now, FEMU_AUTH_SMS_CODE_TTL_SECONDS), false,
                                 own && femu_clock_millis_aged(*created, now, FEMU_AUTH_ENROLL_CODE_YIELD_SECONDS));
}

/* Whether an email action code is over outside strict, where each lives an hour and is unknown afterwards. Strict
 * answers an expired one where it reads it. */
static bool auth_link_lapsed(const femu_services_t *svc, const femu_json_val_t *record, femu_i128_t now) {
  int64_t created;
  return svc->profile.kind != FEMU_PROFILE_STRICT &&
         auth_code_standing(svc, AUTH_CODES_LINK, record, (femu_slice_t){0}, now, &created) == 1U;
}

/* Drops from `staged` the codes of `kind` that are over, and says whether one more may be added. `enrolling` is the
 * account a phone enrollment session under production's rules is for, else empty. */
static auth_room_t auth_make_code_room(const femu_services_t *svc, femu_cow_btree_t *staged, auth_codes_t kind,
                                       femu_slice_t enrolling, femu_i128_t now, femu_arena_t *arena) {
  bool link = kind == AUTH_CODES_LINK;
  auth_scan_ctx_t codes = {.arena = arena, .pfx = femu_slice_from_cstr(link ? "oob/" : "vcode/")};
  (void)femu_btree_range_scan(staged, (femu_range_bound_t){FEMU_BOUND_INCLUDED, codes.pfx},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(link ? "oob0" : "vcode0")},
                              false, 0U, 0U, auth_scan_cb, &codes);
  if (codes.oom) return AUTH_ROOM_OOM;
  size_t total = 0U, own = 0U, expired = 0U;
  femu_slice_t oldest = {0};
  int64_t oldest_created = 0;
  uint64_t oldest_sequence = 0U;
  for (size_t i = 0U; i < codes.count; i++) {
    bool proof = femu_svc_prefix(codes.keys[i].ptr, codes.keys[i].len, (const uint8_t *)"proof-", 6U);
    if (proof != (kind == AUTH_CODES_PROOF)) continue;
    codes.keys[i] = link ? auth_oob_key(arena, codes.keys[i]) : auth_vcode_key(arena, codes.keys[i]);
    femu_json_val_t record;
    if (codes.keys[i].ptr == NULL || femu_json_parse(codes.vals[i], arena, &record) != FEMU_JSON_OK) return AUTH_ROOM_OOM;
    int64_t created;
    uint32_t standing = auth_code_standing(svc, kind, &record, enrolling, now, &created);
    if (standing == 1U) {
      if (femu_btree_remove(staged, codes.keys[i], NULL) != FEMU_STORE_OK) return AUTH_ROOM_OOM;
      continue;
    }
    total++;
    if (enrolling.len > 0U && femu_slice_eq(auth_json_str_member(&record, "uid"), enrolling) &&
        femu_slice_eq(auth_json_str_member(&record, "purpose"), femu_slice_from_cstr("enroll"))) own++;
    if (standing == 2U) codes.keys[expired++] = codes.keys[i];
    size_t from, to;
    uint64_t sequence = femu_auth_code_number(codes.keys[i].ptr, codes.keys[i].len, &from, &to);
    if (standing == 3U && femu_auth_code_older(oldest.ptr != NULL, created, sequence, oldest_created, oldest_sequence)) {
      oldest = codes.keys[i];
      oldest_created = created;
      oldest_sequence = sequence;
    }
  }
  if (!femu_auth_codes_full(total, own)) return AUTH_ROOM_MADE;
  for (size_t i = 0U; i < expired; i++) {
    if (femu_btree_remove(staged, codes.keys[i], NULL) != FEMU_STORE_OK) return AUTH_ROOM_OOM;
  }
  total -= expired;
  if (!femu_auth_codes_full(total, own)) return AUTH_ROOM_MADE;
  if (oldest.ptr == NULL) return AUTH_ROOM_FULL;
  if (femu_btree_remove(staged, oldest, NULL) != FEMU_STORE_OK) return AUTH_ROOM_OOM;
  return femu_auth_codes_full(total - 1U, own > 0U ? own - 1U : 0U) ? AUTH_ROOM_FULL : AUTH_ROOM_MADE;
}

/* What a phone code is for. */
typedef struct {
  const char *purpose; /* NULL for a phone sign-in, "enroll" or "mfaSignIn" */
  femu_slice_t uid;
  femu_slice_t pending;       /* mfaSignIn: the pending credential */
  femu_slice_t enrollment_id; /* mfaSignIn: the factor */
} auth_code_purpose_t;

/* A new phone code (`send_verification_code`) for sequence number `svc->next_oob_seq`: its session, and the
 * record to store under `*out_key`. The caller advances the sequence once it stores the record. */
static bool auth_draw_phone_code(const femu_services_t *svc,
                                 femu_slice_t phone,
                                 const auth_code_purpose_t *purpose,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_slice_t *out_session,
                                 femu_slice_t *out_key,
                                 femu_slice_t *out_val,
                                 femu_slice_t *out_code) {
  uint64_t seq = svc->next_oob_seq;
  uint8_t msg[20] = {'v', 'c', 'o', 'd'};
  femu_tx_pack_u64_be(msg + 4U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 12U, seq);
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  uint32_t digits = femu_auth_sms_number(mac[8], mac[9], mac[10]);
  char sinfo_buf[64], code_buf[16], at_buf[48];
  int sn = snprintf(sinfo_buf, sizeof(sinfo_buf), "vsess-%" PRIu64 "-%02x%02x%02x%02x", seq, mac[0], mac[1], mac[2], mac[3]);
  int cn = snprintf(code_buf, sizeof(code_buf), "%06u", (unsigned)digits);
  int an = snprintf(at_buf, sizeof(at_buf), ",\"createdAt\":%" PRId64, auth_instant_millis(now));
  size_t session_len = femu_auth_formatted_size(sn, sizeof(sinfo_buf));
  size_t code_len = femu_auth_formatted_size(cn, sizeof(code_buf));
  size_t time_len = femu_auth_formatted_size(an, sizeof(at_buf));
  if (session_len == 0U || code_len != 6U || time_len == 0U) return false;
  *out_session = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)sinfo_buf, session_len));
  if (out_session->ptr == NULL) return false;
  *out_key = auth_vcode_key(arena, *out_session);
  if (out_key->ptr == NULL) return false;
  femu_sbuf_t vb;
  femu_sbuf_init(&vb, arena, 256U);
  (void)femu_sbuf_puts(&vb, "{\"state\":1,\"phoneNumber\":");
  (void)femu_sbuf_put_json_str(&vb, phone);
  (void)femu_sbuf_puts(&vb, ",\"code\":");
  /* A number the project lists under `signIn.phoneNumber.testPhoneNumbers` always gets its configured code
   * (store.rs 4260). */
  femu_slice_t code = femu_slice_from_bytes((const uint8_t *)code_buf, code_len);
  femu_slice_t test_code;
  if (auth_test_phone_code(svc, phone, arena, &test_code)) code = test_code;
  if (out_code != NULL) {
    *out_code = femu_svc_arena_dup(arena, code);
    if (out_code->ptr == NULL) return false;
  }
  (void)femu_sbuf_put_json_str(&vb, code);
  (void)femu_sbuf_put(&vb, at_buf, time_len);
  bool named = purpose != NULL && purpose->purpose != NULL;
  uint32_t fields = femu_auth_sms_purpose(named, named && purpose->pending.ptr != NULL);
  if (fields != 0U) {
    (void)femu_sbuf_puts(&vb, ",\"purpose\":");
    (void)femu_sbuf_put_json_str(&vb, femu_slice_from_cstr(purpose->purpose));
    (void)femu_sbuf_puts(&vb, ",\"uid\":");
    (void)femu_sbuf_put_json_str(&vb, purpose->uid);
    if (fields == 2U) {
      (void)femu_sbuf_puts(&vb, ",\"pending\":");
      (void)femu_sbuf_put_json_str(&vb, purpose->pending);
      (void)femu_sbuf_puts(&vb, ",\"enrollmentId\":");
      (void)femu_sbuf_put_json_str(&vb, purpose->enrollment_id);
    }
  }
  (void)femu_sbuf_put_byte(&vb, '}');
  return femu_sbuf_finish_arena(&vb, out_val);
}

/* An outstanding phone code as `check_phone_code` reads it. */
typedef struct {
  femu_slice_t key;
  femu_slice_t phone;
  femu_slice_t purpose; /* empty for a phone sign-in */
  femu_slice_t uid;
  femu_slice_t pending;
  femu_slice_t enrollment_id;
} auth_phone_code_t;

/* `check_phone_code`: NULL when `code` is the live code of `session` (it is not consumed here), else the
 * refusal: an unknown or expired session, then a wrong code. "" when out of memory. */
static const char *auth_check_phone_code(const femu_services_t *svc,
                                         femu_slice_t session,
                                         femu_slice_t code,
                                         femu_i128_t now,
                                         femu_arena_t *arena,
                                         auth_phone_code_t *out) {
  memset(out, 0, sizeof(*out));
  out->key = auth_vcode_key(arena, session);
  if (out->key.ptr == NULL) return "";
  femu_slice_t ref;
  if (!femu_btree_get(&svc->auth_store, out->key, &ref)) return "INVALID_SESSION_INFO";
  femu_slice_t copy = femu_svc_arena_dup(arena, ref);
  if (ref.len > 0U && copy.ptr == NULL) return "";
  femu_json_val_t jv;
  if (femu_json_parse(copy, arena, &jv) != FEMU_JSON_OK || jv.kind != FEMU_JSON_OBJECT) return "INVALID_SESSION_INFO";
  int64_t state = 1, created_ms = 0;
  bool state_present = auth_json_int_member(&jv, "state", &state);
  bool timed = auth_json_int_member(&jv, "createdAt", &created_ms);
  bool long_session = svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len &&
                      femu_slice_eq(auth_json_str_member(&jv, "purpose"), femu_slice_from_cstr("enroll"));
  bool expired = timed && !long_session && femu_auth_expired(created_ms, 0U, FEMU_AUTH_SMS_CODE_TTL_SECONDS, AUTH_SECONDS_NANOS(now));
  if (!femu_auth_sms_active(state_present, state, timed, expired)) return "INVALID_SESSION_INFO";
  femu_slice_t expected = auth_json_str_member(&jv, "code");
  out->phone = auth_json_str_member(&jv, "phoneNumber");
  bool equal = expected.ptr != NULL && out->phone.ptr != NULL && femu_ct_slice_eq(expected, code);
  uint32_t result = femu_auth_sms_result(expected.ptr != NULL, out->phone.ptr != NULL, equal);
  if (result == 1U) return "INVALID_SESSION_INFO";
  if (result == 2U) return "INVALID_CODE";
  out->purpose = auth_json_str_member(&jv, "purpose");
  if (out->purpose.ptr == NULL) out->purpose = femu_slice_from_cstr("");
  out->uid = auth_json_str_member(&jv, "uid");
  out->pending = auth_json_str_member(&jv, "pending");
  out->enrollment_id = auth_json_str_member(&jv, "enrollmentId");
  return NULL;
}

/* --- What the Project's Sign-In Configuration Refuses (identity_toolkit.rs 4966-4980) --- */

static bool auth_body_is(const femu_json_val_t *body, const char *name, const char *want) {
  femu_slice_t v = auth_json_str_member(body, name);
  return v.ptr != NULL && femu_auth_text_is(v.ptr, v.len, (const uint8_t *)want, strlen(want));
}

static bool auth_body_has_id_token(const femu_json_val_t *body) {
  return auth_json_has_non_null(femu_json_object_get(body, femu_slice_from_cstr("idToken")));
}

static bool auth_store_names(const femu_services_t *svc, femu_slice_t key) {
  femu_slice_t found;
  return key.ptr != NULL && femu_btree_get(&svc->auth_store, key, &found);
}

/* `project_provider_denial` (6435) with the project's providers read as `tenant_policy_denial_with_metadata`
 * (9459, not strict) reads a tenant's: a phone code or phone sign-in while phone is off, a password sign-in or
 * reset while email is off, an anonymous sign-up while anonymous is off; then an email link while links are off
 * (email off, or a password required) and a password sign-up while email is off. A password reset mail is still
 * sent while email is off. */
static const char *auth_provider_denial(const auth_sign_in_switches_t *sw, femu_slice_t method, const femu_json_val_t *body) {
  bool sign_up = femu_slice_eq(method, femu_slice_from_cstr("signUp"));
  bool phone = femu_slice_eq(method, femu_slice_from_cstr("sendVerificationCode")) ||
               femu_slice_eq(method, femu_slice_from_cstr("signInWithPhoneNumber"));
  bool password = femu_slice_eq(method, femu_slice_from_cstr("signInWithPassword")) ||
                  femu_slice_eq(method, femu_slice_from_cstr("resetPassword"));
  uint32_t denial = femu_auth_method_denial(sw->phone_enabled, sw->email_enabled, phone, password);
  if (denial == 1U) return "OPERATION_NOT_ALLOWED";
  if (denial == 2U) return "PASSWORD_LOGIN_DISABLED";
  bool has_email = auth_json_str_member(body, "email").ptr != NULL;
  bool has_password = auth_json_str_member(body, "password").ptr != NULL;
  bool links_user = auth_body_has_id_token(body);
  denial = femu_auth_signup_denial(sign_up, has_email, has_password, links_user, sw->anonymous_enabled, sw->email_enabled);
  if (denial == 2U) return "ADMIN_ONLY_OPERATION";
  bool send_oob = femu_slice_eq(method, femu_slice_from_cstr("sendOobCode"));
  bool link = femu_auth_link_denial(send_oob, send_oob && auth_body_is(body, "requestType", "PASSWORD_RESET"),
                                    femu_slice_eq(method, femu_slice_from_cstr("signInWithEmailLink")),
                                    send_oob && auth_body_is(body, "requestType", "EMAIL_SIGNIN"),
                                    sw->email_enabled, sw->password_required);
  if (link || denial == 1U) return "OPERATION_NOT_ALLOWED";
  return NULL;
}

/* `request_may_create_end_user` (9599): whether the request would make a new account. A new IdP user is not
 * checked here. */
static bool auth_may_create_end_user(const femu_services_t *svc,
                                     femu_slice_t method,
                                     const femu_json_val_t *body,
                                     femu_i128_t now,
                                     femu_arena_t *arena) {
  bool custom = femu_slice_eq(method, femu_slice_from_cstr("signInWithCustomToken"));
  uint32_t route = femu_auth_signup_route(femu_slice_eq(method, femu_slice_from_cstr("signUp")), custom,
                                          !custom && auth_body_has_id_token(body),
                                          femu_slice_eq(method, femu_slice_from_cstr("signInWithEmailLink")),
                                          femu_slice_eq(method, femu_slice_from_cstr("signInWithPhoneNumber")));
  if (route == 1U) return true;
  if (route == 2U) {
    femu_slice_t token = auth_json_str_member(body, "token");
    femu_json_val_t payload;
    femu_slice_t uid;
    bool jwt;
    if (token.ptr == NULL || auth_custom_token_payload(svc, token, femu_slice_from_cstr(""), false, true, arena, &payload, &jwt) != NULL ||
        !auth_custom_token_uid(&payload, arena, &uid, NULL) || uid.len == 0U) {
      return false;
    }
    return !auth_store_names(svc, auth_uid_key(arena, uid));
  }
  if (route == 3U) {
    femu_slice_t email = auth_json_str_member(body, "email");
    return email.ptr != NULL && !auth_store_names(svc, auth_email_key(arena, email));
  }
  if (route == 4U) {
    femu_slice_t session = auth_json_str_member(body, "sessionInfo");
    femu_slice_t code = auth_json_str_member(body, "code");
    auth_phone_code_t verified;
    if (session.ptr == NULL || code.ptr == NULL || auth_check_phone_code(svc, session, code, now, arena, &verified) != NULL) {
      return false;
    }
    return !auth_store_names(svc, auth_phone_key(arena, verified.phone));
  }
  return false;
}

/* The refusals before an `accounts:` route runs: the project's providers for an end user's request outside a
 * tenant, the client permission `disabledUserSignup` for one that would make an account (`ADMIN_ONLY_OPERATION`,
 * `end_user_client_permission_denial` 9548), and in the strict profile a phone code or an administrator's
 * email-link mail for an address no account holds while sign-up is off (`new_account_code_denial` 9566). */
static const char *auth_config_denial(const femu_services_t *svc,
                                      femu_slice_t method,
                                      bool end_user,
                                      const femu_json_val_t *body,
                                      femu_i128_t now,
                                      femu_arena_t *arena) {
  auth_sign_in_switches_t sw = auth_load_sign_in_switches(svc, arena);
  femu_slice_t tenant = {0};
  if (end_user) tenant = auth_json_str_member(body, "tenantId");
  bool provider;
  bool guard = femu_auth_guard_scope(end_user, tenant.ptr != NULL, tenant.len, sw.disabled_user_signup, &provider);
  if (provider) {
    const char *denial = auth_provider_denial(&sw, method, body);
    if (denial != NULL) return denial;
  }
  if (guard && auth_may_create_end_user(svc, method, body, now, arena)) return "ADMIN_ONLY_OPERATION";
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool linked = strict && sw.disabled_user_signup && auth_body_has_id_token(body);
  bool send = !end_user && femu_slice_eq(method, femu_slice_from_cstr("sendOobCode"));
  uint32_t lookup = femu_auth_guard_lookup(strict, sw.disabled_user_signup, linked, end_user,
                                           femu_slice_eq(method, femu_slice_from_cstr("sendVerificationCode")),
                                           send && auth_body_is(body, "requestType", "EMAIL_SIGNIN"));
  if (lookup == 1U) {
    femu_slice_t phone = auth_json_str_member(body, "phoneNumber");
    if (phone.ptr != NULL && !auth_store_names(svc, auth_phone_key(arena, phone))) return "ADMIN_ONLY_OPERATION";
  }
  if (lookup == 2U) {
    femu_slice_t email = auth_json_str_member(body, "email");
    if (email.ptr != NULL && !auth_store_names(svc, auth_email_key(arena, email))) return "ADMIN_ONLY_OPERATION";
  }
  return NULL;
}

/* `absolute_uri_host` (identity_toolkit.rs 16098): the host of an absolute URI (a scheme of a letter then letters,
 * digits, `+`, `-` or `.`), without user info, port or brackets; `false` for none or an empty one. */

static bool auth_absolute_uri_host(femu_slice_t uri, femu_slice_t *out_host) {
  if (!femu_auth_uri_absolute(uri.ptr, uri.len)) return false;
  size_t marker = femu_auth_uri_marker(uri.ptr, uri.len);
  if (marker == uri.len) return false;
  size_t authority = marker + 3U;
  size_t end = femu_auth_uri_authority_end(uri.ptr, authority, uri.len);
  size_t host = femu_auth_uri_host_start(uri.ptr, authority, end);
  bool bracket = host < end && uri.ptr[host] == (uint8_t)'[';
  size_t stop = femu_svc_find(uri.ptr, host, end, bracket ? (uint8_t)']' : (uint8_t)':');
  size_t start, length;
  if (!femu_auth_uri_host_bounds(host, stop, end, bracket, &start, &length)) return false;
  *out_host = femu_slice_from_bytes(uri.ptr + start, length);
  return true;
}

/* A listed code's place: the sequence number its session names (`vsess-<seq>-...`), then its key. */
typedef struct {
  uint64_t seq;
  size_t index;
} auth_seq_order_t;

static int cmp_auth_seq_order(const void *a, const void *b) {
  const auth_seq_order_t *x = (const auth_seq_order_t *)a;
  const auth_seq_order_t *y = (const auth_seq_order_t *)b;
  return femu_auth_artifact_order(x->seq, y->seq, x->index, y->index);
}

/* --- Pending Sign-Ins --- */

/* The key of a pending credential, drawn like a generated uid: base64url of HMAC-SHA256 over the sequence
 * number under the instance's CSPRNG secret, so one cannot be predicted from another. */
static bool auth_pending_key(const femu_services_t *svc, uint64_t seq, femu_arena_t *arena, femu_slice_t *out_key) {
  uint8_t msg[32];
  uint8_t mac[32];
  memcpy(msg, "femu-mfa-pending", 16U);
  femu_tx_pack_u64_be(msg + 16U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 24U, seq);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  return femu_base64url_encode(femu_slice_from_bytes(mac, FEMU_AUTH_PENDING_KEY_BYTES), arena, out_key) == FEMU_CRYPTO_OK &&
         out_key->len == FEMU_AUTH_PENDING_KEY_CHARS;
}

/* `mfaPendingCredential`: the account's uid in base64url, a dot, and the key. */
static bool auth_pending_credential(femu_slice_t uid, femu_slice_t key, femu_arena_t *arena, femu_slice_t *out) {
  femu_slice_t b64_uid;
  if (femu_base64url_encode(uid, arena, &b64_uid) != FEMU_CRYPTO_OK) return false;
  femu_sbuf_t b;
  size_t capacity = femu_auth_record_size(2U, b64_uid.len, key.len, SIZE_MAX);
  if (capacity == 0U) return false;
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_put(&b, b64_uid.ptr, b64_uid.len);
  (void)femu_sbuf_put_byte(&b, '.');
  (void)femu_sbuf_put(&b, key.ptr, key.len);
  return femu_sbuf_finish_arena(&b, out);
}

/* The account a credential names and its key; `false` for text that is no credential. */
static bool auth_parse_pending_credential(femu_slice_t cred, femu_arena_t *arena, femu_slice_t *out_uid, femu_slice_t *out_key) {
  size_t dot = 0U;
  if (!femu_auth_pending_credential_dot(cred.ptr, cred.len, FEMU_AUTH_MAX_PENDING_CREDENTIAL_BYTES,
                                        FEMU_AUTH_PENDING_KEY_CHARS, &dot)) {
    return false;
  }
  *out_key = femu_slice_from_bytes(cred.ptr + dot + 1U, cred.len - dot - 1U);
  return femu_base64url_decode(femu_slice_from_bytes(cred.ptr, dot), arena, out_uid) == FEMU_CRYPTO_OK &&
         out_uid->len > 0U;
}

/* Whether `u` holds a live pending sign-in of key `key`, and the first factor's provider it began with. Every
 * entry is compared, in constant time. */
static bool auth_find_pending(const auth_user_rec_t *u, femu_slice_t key, femu_i128_t now, femu_slice_t *out_provider, int64_t *started) {
  bool found = false;
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    const femu_json_val_t *p = &u->mfa_pending->u.array_val.items[i];
    int64_t at = 0;
    femu_slice_t k = auth_json_str_member(p, "key");
    bool timed = k.ptr != NULL && auth_json_int_member(p, "at", &at);
    bool equal = timed && femu_ct_slice_eq(k, key);
    bool expired = equal && femu_auth_expired(at, 0U, FEMU_AUTH_PENDING_SIGN_IN_TTL_SECONDS, AUTH_SECONDS_NANOS(now));
    bool replace;
    found = femu_auth_pending_select(found, k.ptr != NULL, timed, equal, expired, &replace);
    if (replace) *out_provider = auth_json_str_member(p, "provider");
    if (replace && started != NULL) *started = at;
  }
  return found;
}

/* Attributes are tied to the verified pending credential, not the account. */
static bool auth_pending_attributes(const auth_user_rec_t *u, femu_slice_t key, femu_arena_t *arena,
                                    const femu_json_val_t **out) {
  const femu_json_val_t *encoded = NULL;
  *out = NULL;
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    const femu_json_val_t *p = &u->mfa_pending->u.array_val.items[i];
    femu_slice_t k = auth_json_str_member(p, "key");
    if (k.ptr != NULL && femu_ct_slice_eq(k, key)) {
      encoded = femu_json_object_get(p, femu_slice_from_cstr("attributes64"));
      const femu_json_val_t *legacy = femu_json_object_get(p, femu_slice_from_cstr("attributes"));
      *out = legacy != NULL && legacy->kind == FEMU_JSON_OBJECT ? legacy : NULL;
    }
  }
  uint32_t source = femu_auth_optional_value(encoded == NULL, encoded != NULL && encoded->kind == FEMU_JSON_STRING);
  if (source == 0U) return true;
  if (source != 1U) return false;
  femu_slice_t text;
  if (femu_base64url_decode(encoded->u.str_val, arena, &text) != FEMU_CRYPTO_OK) return false;
  femu_json_val_t *attributes = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(*attributes));
  if (attributes == NULL || femu_json_parse(text, arena, attributes) != FEMU_JSON_OK || attributes->kind != FEMU_JSON_OBJECT) return false;
  *out = attributes;
  return true;
}

static bool auth_pending_blocking_ctx(const auth_user_rec_t *u, femu_slice_t key, femu_slice_t provider,
                                      femu_arena_t *arena, femu_slice_t *out) {
  const femu_json_val_t *encoded = NULL;
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    const femu_json_val_t *p = &u->mfa_pending->u.array_val.items[i];
    femu_slice_t k = auth_json_str_member(p, "key");
    if (k.ptr != NULL && femu_ct_slice_eq(k, key)) {
      encoded = femu_json_object_get(p, femu_slice_from_cstr("blockingCtx64"));
    }
  }
  uint32_t source = femu_auth_optional_value(encoded == NULL, encoded != NULL && encoded->kind == FEMU_JSON_STRING);
  if (source == 0U) {
    femu_slice_t empty = femu_slice_from_cstr("");
    return auth_build_idp_blocking_ctx(arena, "providers/cloud.auth/eventTypes/user.beforeSignIn",
                                       provider, empty, empty, empty, empty, out);
  }
  if (source != 1U) return false;
  femu_slice_t decoded;
  if (femu_base64url_decode(encoded->u.str_val, arena, &decoded) != FEMU_CRYPTO_OK) return false;
  *out = decoded;
  return true;
}

_Static_assert(FEMU_AUTH_TOTP_PERIOD_SECONDS == 30 && FEMU_AUTH_TOTP_DIGITS == 6U &&
               FEMU_AUTH_TOTP_SESSION_TTL_SECONDS == 900 && FEMU_AUTH_TOTP_DEFAULT_WINDOW == 1U &&
               FEMU_AUTH_ADJACENT_UNSET == 255U, "The verified factor defaults must agree with the service profile");

static size_t auth_live_pending_signins_count(const auth_user_rec_t *u, femu_i128_t now) {
  size_t n = 0U;
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    int64_t at = 0;
    const femu_json_val_t *entry = &u->mfa_pending->u.array_val.items[i];
    if (femu_json_object_get(entry, femu_slice_from_cstr("completed"))) continue;
    bool timed = auth_json_int_member(entry, "at", &at);
    bool expired = timed && femu_auth_expired(at, 0U, FEMU_AUTH_PENDING_SIGN_IN_TTL_SECONDS, AUTH_SECONDS_NANOS(now));
    n = femu_auth_pending_count(n, timed, expired, SIZE_MAX);
  }
  return n;
}

/* The account's live pending second-factor sessions (`MfaState::pending_count`): its unfinished sign-ins and its
 * open TOTP enrollments. */
static size_t auth_live_pending_count(const femu_services_t *svc, const auth_user_rec_t *u, femu_i128_t now) {
  size_t n = auth_live_pending_signins_count(u, now);
  int64_t totp_ttl = auth_totp_ttl_secs(svc != NULL ? svc->profile.auth_totp_enrollment_session_ttl_seconds : 0);
  for (size_t i = 0U; u->mfa_totp_enroll != NULL && i < u->mfa_totp_enroll->u.array_val.count; i++) {
    bool expired = auth_totp_entry_expired_grace(&u->mfa_totp_enroll->u.array_val.items[i], totp_ttl, 0, now);
    n = femu_auth_pending_count(n, true, expired, SIZE_MAX);
  }
  return n;
}

/* Rewrites the account's pending sign-ins: the live ones without `drop_key`, and a new one of `add_key` (when
 * not empty) begun now with `add_provider`. */
static bool auth_pending_rebuild_ex(auth_user_rec_t *u, bool complete,
                                    femu_slice_t drop_key,
                                    femu_slice_t add_key,
                                    femu_slice_t add_provider,
                                    const femu_json_val_t *attributes,
                                    femu_slice_t blocking_ctx,
                                    femu_i128_t now,
                                    femu_arena_t *arena) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 128U);
  bool any = false;
  /* The oldest completed sign-in yields its slot when a new challenge needs it. */
  bool evict = add_key.len && u->mfa_pending && u->mfa_pending->u.array_val.count >= FEMU_AUTH_MAX_PENDING_PER_USER;
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t i = 0U; u->mfa_pending != NULL && i < u->mfa_pending->u.array_val.count; i++) {
    const femu_json_val_t *p = &u->mfa_pending->u.array_val.items[i];
    int64_t at = 0;
    femu_slice_t k = auth_json_str_member(p, "key");
    bool timed = k.ptr != NULL && auth_json_int_member(p, "at", &at);
    bool expired = timed && femu_auth_expired(at, 0U, FEMU_AUTH_PENDING_SIGN_IN_TTL_SECONDS, AUTH_SECONDS_NANOS(now));
    bool equal = timed && !expired && drop_key.len > 0U && femu_ct_slice_eq(k, drop_key);
    bool completed = femu_json_object_get(p, femu_slice_from_cstr("completed")) != NULL;
    if (evict && (completed || expired)) {
      evict = false;
      continue;
    }
    if (!femu_auth_pending_keep(k.ptr != NULL, timed, expired, drop_key.len, equal && !complete)) continue;
    femu_slice_t text;
    if (femu_json_write(p, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    if (any) (void)femu_sbuf_put_byte(&b, ',');
    any = true;
    if (complete && equal && !completed) {
      if (!text.len || text.ptr[text.len - 1U] != '}') return false;
      (void)femu_sbuf_put(&b, text.ptr, text.len - 1U);
      (void)femu_sbuf_puts(&b, ",\"completed\":true}");
    } else {
      (void)femu_sbuf_put(&b, text.ptr, text.len);
    }
  }
  bool write_attributes, write_context;
  if (femu_auth_pending_fields(add_key.len, attributes != NULL, blocking_ctx.len, &write_attributes, &write_context)) {
    char at_buf[48];
    int an = snprintf(at_buf, sizeof(at_buf), ",\"at\":%" PRId64 ",\"provider\":", auth_instant_millis(now));
    if (any) (void)femu_sbuf_put_byte(&b, ',');
    any = true;
    (void)femu_sbuf_puts(&b, "{\"key\":");
    (void)femu_sbuf_put_json_str(&b, add_key);
    (void)femu_sbuf_put(&b, at_buf, femu_auth_formatted_size(an, sizeof(at_buf)));
    (void)femu_sbuf_put_json_str(&b, add_provider);
    if (write_attributes) {
      femu_slice_t text, encoded;
      if (femu_json_write(attributes, arena, &text) != FEMU_JSON_OK ||
          femu_base64url_encode(text, arena, &encoded) != FEMU_CRYPTO_OK) {
        femu_sbuf_free(&b);
        return false;
      }
      (void)femu_sbuf_puts(&b, ",\"attributes64\":");
      (void)femu_sbuf_put_json_str(&b, encoded);
    }
    if (write_context) {
      femu_slice_t encoded;
      if (femu_base64url_encode(blocking_ctx, arena, &encoded) != FEMU_CRYPTO_OK) {
        femu_sbuf_free(&b);
        return false;
      }
      (void)femu_sbuf_puts(&b, ",\"blockingCtx64\":");
      (void)femu_sbuf_put_json_str(&b, encoded);
    }
    (void)femu_sbuf_put_byte(&b, '}');
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (!any) {
    femu_sbuf_free(&b);
    u->mfa_pending_json = femu_slice_from_cstr("");
    return true;
  }
  return femu_sbuf_finish_arena(&b, &u->mfa_pending_json);
}

static bool auth_pending_rebuild(auth_user_rec_t *u, bool complete, femu_slice_t key, femu_i128_t now, femu_arena_t *arena) {
  femu_slice_t empty = femu_slice_from_cstr("");
  return auth_pending_rebuild_ex(u, complete, key, empty, empty, NULL, empty, now, arena);
}

/* --- Enrolled Factors --- */

/* The enrolled phone factor of id `enrollment_id`, or NULL. */
static const femu_json_val_t *auth_find_phone_factor(const auth_user_rec_t *u, femu_slice_t enrollment_id) {
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(f, "mfaEnrollmentId");
    bool equal = id.ptr != NULL && femu_slice_eq(id, enrollment_id);
    if (femu_auth_factor_kind(id.ptr != NULL, equal, equal && auth_json_str_member(f, "phoneInfo").ptr != NULL, true)) return f;
  }
  return NULL;
}

static bool auth_has_phone_factor_number(const auth_user_rec_t *u, femu_slice_t phone) {
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    femu_slice_t number = auth_json_str_member(&u->mfa_factors->u.array_val.items[i], "phoneInfo");
    if (number.ptr != NULL && femu_auth_text_is(number.ptr, number.len, phone.ptr, phone.len)) return true;
  }
  return false;
}

/* A factor to add to an account: a phone factor, or (with `phone.ptr == NULL`) a TOTP factor of `totp_secret`
 * whose code of step `last_step` was the one that enrolled it. */
typedef struct {
  femu_slice_t enrollment_id;
  femu_slice_t display_name; /* `ptr == NULL` when the request names none */
  femu_slice_t phone;
  femu_slice_t totp_secret;
  uint64_t last_step;
  bool proto_time; /* its time is written as a protobuf Timestamp (production's rules) */
} auth_new_factor_t;

/* Rewrites the account's factors: every one but `drop_id` (`*out_dropped` says whether it was there), then
 * `add` when given, enrolled now. */
static bool auth_factors_rebuild(auth_user_rec_t *u,
                                 femu_slice_t drop_id,
                                 bool *out_dropped,
                                 const auth_new_factor_t *add,
                                 femu_i128_t now,
                                 femu_arena_t *arena) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  size_t n = 0U;
  *out_dropped = false;
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(f, "mfaEnrollmentId");
    bool equal = drop_id.ptr != NULL && id.ptr != NULL && femu_slice_eq(id, drop_id);
    if (femu_auth_factor_remove(drop_id.ptr != NULL, id.ptr != NULL, equal, *out_dropped, out_dropped)) continue;
    femu_slice_t text;
    if (femu_json_write(f, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put(&b, text.ptr, text.len);
  }
  size_t next;
  uint32_t action = femu_auth_factor_append(add != NULL, add != NULL && add->phone.ptr != NULL, n, SIZE_MAX, &next);
  if (action == 1U) {
    femu_sbuf_free(&b);
    return false;
  }
  if (action >= 2U) {
    if (n > 0U) (void)femu_sbuf_put_byte(&b, ',');
    n = next;
    if (action == 2U) {
      auth_put_stored_phone_factor(&b, add->enrollment_id, add->display_name, now, add->proto_time, add->phone);
    } else {
      char when[FEMU_RFC3339_MAX_BYTES];
      size_t when_len = 0U;
      if (femu_format_rfc3339(now, add->proto_time, when, &when_len) != FEMU_CLOCK_OK) when_len = 0U;
      auth_put_stored_totp_factor(&b, add->enrollment_id, add->display_name,
                                  femu_slice_from_bytes((const uint8_t *)when, when_len), add->totp_secret, &add->last_step);
    }
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (n == 0U) {
    femu_sbuf_free(&b);
    u->mfa_factors_json = femu_slice_from_cstr("");
    return true;
  }
  return femu_sbuf_finish_arena(&b, &u->mfa_factors_json);
}

/* The provider an account's own tokens name (`id_token_claims`): its password, else its first linked identity,
 * its number, a custom-token sign-in, or none of them. */
static femu_slice_t auth_record_provider(const auth_user_rec_t *u) {
  if (u->email_link_signin) return femu_slice_from_cstr("password");
  uint32_t source = femu_auth_record_source(u->password_hash.len, u->provider_count, u->phone_number.len, u->custom_auth);
  if (source == 1U) return femu_slice_from_cstr("password");
  if (source == 2U) return u->providers[0].provider_id;
  if (source == 3U) return femu_slice_from_cstr("phone");
  return femu_slice_from_cstr(source == 4U ? "custom" : "anonymous");
}

/* --- TOTP (`totp.rs`, `mfa.rs` `match_code` and `match_step_window`) --- */

/* `totp_window`: the steps accepted on either side of the current one, the project's when TOTP is on there,
 * else the store's default (from `auth.totp.windowSteps` when configured). */
static unsigned auth_totp_window(const femu_services_t *svc, const auth_mfa_config_t *c) {
  bool enabled = femu_auth_totp_enabled((uint8_t)c->state, c->has_totp, (uint8_t)c->totp_state);
  bool configured = svc != NULL && svc->profile.auth_totp_configured;
  return femu_auth_factor_window(enabled, c->adjacent_intervals, configured, configured ? svc->profile.auth_totp_window_steps : 0U);
}

/* The base32 secret's raw bytes; `false` for none or a malformed one (which then verifies nothing). */
static bool auth_totp_secret_bytes(femu_slice_t secret_b32, uint8_t raw[64], size_t *out_len) {
  return secret_b32.len > 0U && femu_base32_decode(secret_b32, raw, 64U, out_len) && *out_len > 0U;
}

static uint32_t auth_totp_code_at(const femu_services_t *svc, const uint8_t *raw, size_t raw_len, uint64_t step) {
  return femu_hotp(femu_slice_from_bytes(raw, raw_len), step, auth_totp_digits_count(svc != NULL ? svc->profile.auth_totp_digits : 0));
}

typedef enum { AUTH_TOTP_NO_MATCH, AUTH_TOTP_REPLAYED, AUTH_TOTP_ACCEPTED } auth_totp_match_t;

/* `match_step_window`: the first step within `window` of the current one whose code is `code` and which comes
 * after `last` (when `has_last`); REPLAYED when only steps at or before `last` match. */
static auth_totp_match_t auth_totp_match(const femu_services_t *svc,
                                         femu_slice_t secret_b32,
                                         unsigned window,
                                         bool has_last,
                                         uint64_t last,
                                         uint32_t code,
                                         femu_i128_t now,
                                         uint64_t *out_step) {
  uint8_t raw[64];
  size_t raw_len = 0U;
  if (!auth_totp_secret_bytes(secret_b32, raw, &raw_len)) return AUTH_TOTP_NO_MATCH;
  uint64_t current = auth_totp_step(svc != NULL ? svc->profile.auth_totp_period_seconds : 0U, now);
  uint64_t low, high;
  femu_auth_factor_interval(current, window, &low, &high);
  bool replayed = false;
  auth_totp_match_t result = AUTH_TOTP_NO_MATCH;
  for (uint64_t step = low;; step++) {
    bool equal = auth_totp_code_at(svc, raw, raw_len, step) == code;
    uint32_t action = femu_auth_factor_match(equal, has_last, step, last);
    if (action == 1U) replayed = true;
    if (action == 2U) {
      *out_step = step;
      result = AUTH_TOTP_ACCEPTED;
      break;
    }
    if (step == high) break;
  }
  femu_auth_wipe(raw, sizeof(raw), sizeof(raw));
  if (result == AUTH_TOTP_ACCEPTED) return result;
  return replayed ? AUTH_TOTP_REPLAYED : AUTH_TOTP_NO_MATCH;
}

/* `parse_code`: up to 8 ASCII digits as a string, or a JSON integer that fits 32 bits. */
static bool auth_totp_code(const femu_json_val_t *v, uint32_t *out) {
  if (v == NULL) return false;
  if (v->kind == FEMU_JSON_INT64) {
    if (!femu_auth_totp_int_ok(v->u.int64_val)) return false;
    *out = (uint32_t)v->u.int64_val;
    return true;
  }
  uint32_t n;
  if (v->kind != FEMU_JSON_STRING || !femu_auth_totp_digits(v->u.str_val.ptr, v->u.str_val.len, &n)) return false;
  *out = n;
  return true;
}

/* A factor's `lastStep`, when it has one. */
static bool auth_totp_last_step(const femu_json_val_t *factor, uint64_t *out) {
  int64_t last = 0;
  bool integer = auth_json_int_member(factor, "lastStep", &last);
  uint64_t step;
  if (!femu_auth_factor_last(integer, last, &step)) return false;
  *out = step;
  return true;
}

/* The enrolled TOTP factor of id `enrollment_id` (one without a number), or NULL. */
static const femu_json_val_t *auth_find_totp_factor(const auth_user_rec_t *u, femu_slice_t enrollment_id) {
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(f, "mfaEnrollmentId");
    bool equal = id.ptr != NULL && femu_slice_eq(id, enrollment_id);
    if (femu_auth_factor_kind(id.ptr != NULL, equal, equal && auth_json_str_member(f, "phoneInfo").ptr != NULL, false)) return f;
  }
  return NULL;
}

static size_t auth_totp_factor_count(const auth_user_rec_t *u) {
  size_t n = 0U;
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    bool totp = auth_json_str_member(&u->mfa_factors->u.array_val.items[i], "phoneInfo").ptr == NULL;
    n = femu_auth_pending_count(n, totp, false, SIZE_MAX);
  }
  return n;
}

/* Whether a sign-in of an account must ask for one of its factors (store.rs `second_factor_required_for`
 * 4017-4034): always under the emulator's rules; under production's while the scope's MFA is on, and in the project
 * also for an account with a TOTP factor (production skipped only a phone factor; fail closed). A tenant with its
 * MFA off asks for none. */
static bool auth_second_factor_required(const femu_services_t *svc, const auth_user_rec_t *u) {
  bool enrolled = u->mfa_factors != NULL;
  bool production = enrolled && auth_mfa_production(svc->profile.kind);
  bool enabled = production && auth_load_mfa_config(svc).state != AUTH_MFA_DISABLED;
  size_t tenant = production && !enabled ? auth_tenant_current().len : 0U;
  size_t totp = production && !enabled && tenant == 0U ? auth_totp_factor_count(u) : 0U;
  return femu_auth_factor_required(enrolled, production, enabled, tenant, totp);
}

_Static_assert(AUTH_MFA_DISABLED == 0, "SMS enrollment checks use the disabled project state");

/* Rewrites the account's factors with the TOTP factor `enrollment_id` now last used at `step`. */
static bool auth_factors_with_last_step(auth_user_rec_t *u, femu_slice_t enrollment_id, uint64_t step, femu_arena_t *arena) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t i = 0U; u->mfa_factors != NULL && i < u->mfa_factors->u.array_val.count; i++) {
    const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[i];
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    femu_slice_t id = auth_json_str_member(f, "mfaEnrollmentId");
    bool equal = id.ptr != NULL && femu_slice_eq(id, enrollment_id);
    if (femu_auth_factor_kind(id.ptr != NULL, equal, equal && auth_json_str_member(f, "phoneInfo").ptr != NULL, false)) {
      auth_put_stored_totp_factor(&b, id, auth_json_str_member(f, "displayName"), auth_json_str_member(f, "enrolledAt"),
                                  auth_json_str_member(f, "totpSecret"), &step);
      continue;
    }
    femu_slice_t text;
    if (femu_json_write(f, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put(&b, text.ptr, text.len);
  }
  (void)femu_sbuf_put_byte(&b, ']');
  return femu_sbuf_finish_arena(&b, &u->mfa_factors_json);
}

/* `enroll-` followed by 16 hex digits drawn under the process secret and the sequence's last four decimal digits
 * (`pending_enrollment_id`). */
static bool auth_totp_session_id(const femu_services_t *svc, uint64_t seq, femu_arena_t *arena, femu_slice_t *out) {
  uint8_t msg[33];
  uint8_t mac[32];
  memcpy(msg, "femu-totp-session", 17U);
  femu_tx_pack_u64_be(msg + 17U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 25U, seq);
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  char buf[32];
  int n = snprintf(buf, sizeof(buf), "enroll-%02x%02x%02x%02x%02x%02x%02x%02x%04u", mac[0], mac[1], mac[2], mac[3],
                   mac[4], mac[5], mac[6], mac[7], (unsigned)(seq % 10000U));
  size_t length = femu_auth_formatted_size(n, sizeof(buf));
  if (length == 0U) return false;
  *out = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)buf, length));
  return out->ptr != NULL;
}

/* The open enrollment session `session` of the account (compared in constant time), expired or not, or NULL. */
static const femu_json_val_t *auth_find_totp_session(const auth_user_rec_t *u, femu_slice_t session) {
  const femu_json_val_t *found = NULL;
  for (size_t i = 0U; u->mfa_totp_enroll != NULL && i < u->mfa_totp_enroll->u.array_val.count; i++) {
    const femu_json_val_t *e = &u->mfa_totp_enroll->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(e, "session");
    if (id.ptr != NULL && femu_ct_slice_eq(id, session)) found = e;
  }
  return found;
}

static bool auth_totp_entry_earlier(const femu_json_val_t *a, const femu_json_val_t *b) {
  int64_t a_ms = 0, a_sub = 0, b_ms = 0, b_sub = 0;
  (void)auth_json_int_member(a, "at", &a_ms);
  (void)auth_json_int_member(a, "atSubNs", &a_sub);
  (void)auth_json_int_member(b, "at", &b_ms);
  (void)auth_json_int_member(b, "atSubNs", &b_sub);
  int32_t order = femu_auth_instant_order(a_ms, a_sub, b_ms, b_sub);
  if (order != 0) return order < 0;
  return femu_slice_cmp(auth_json_str_member(a, "session"), auth_json_str_member(b, "session")) < 0;
}

/* Rewrites the account's enrollment sessions: the live ones without `drop` (when not empty), and a new one of
 * `add_session` and `add_secret` (when not empty) opened now. Under strict, expired sessions are retained for
 * 86400s and evicted earliest-expired-first (ties broken by session id) to keep pending sign-ins + enrollments
 * within `FEMU_AUTH_MAX_PENDING_PER_USER` (`store.rs:2299`, `mfa.rs:709`). */
static bool auth_totp_sessions_rebuild_ex(const femu_services_t *svc,
                                          auth_user_rec_t *u,
                                          femu_slice_t drop,
                                          femu_slice_t add_session,
                                          femu_slice_t add_secret,
                                          size_t reserve_extra,
                                          femu_i128_t now,
                                          femu_arena_t *arena) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 128U);
  size_t n = 0U;
  int64_t totp_ttl = auth_totp_ttl_secs(svc != NULL ? svc->profile.auth_totp_enrollment_session_ttl_seconds : 0);
  bool strict_retain = svc != NULL && svc->profile.kind == FEMU_PROFILE_STRICT;
  int64_t retain_grace = strict_retain ? 86400LL : 0LL;
  size_t total_in = u->mfa_totp_enroll != NULL ? u->mfa_totp_enroll->u.array_val.count : 0U;
  size_t live_signins = auth_live_pending_signins_count(u, now);
  size_t max_keep = femu_auth_enrollment_room(live_signins, reserve_extra, add_session.len > 0U, FEMU_AUTH_MAX_PENDING_PER_USER);
  size_t *keep_idx = NULL;
  bool *keep_exp = NULL;
  size_t keep_cnt = 0U;
  uint32_t allocation = femu_auth_enrollment_arrays(total_in, SIZE_MAX / sizeof(size_t), SIZE_MAX / sizeof(bool));
  if (allocation == 1U) {
    femu_sbuf_free(&b);
    return false;
  }
  if (allocation == 2U) {
    keep_idx = (size_t *)femu_arena_alloc(arena, total_in * sizeof(size_t));
    keep_exp = (bool *)femu_arena_alloc(arena, total_in * sizeof(bool));
    if (keep_idx == NULL || keep_exp == NULL) {
      femu_sbuf_free(&b);
      return false;
    }
  }
  for (size_t i = 0U; i < total_in; i++) {
    const femu_json_val_t *e = &u->mfa_totp_enroll->u.array_val.items[i];
    femu_slice_t id = auth_json_str_member(e, "session");
    bool expired = id.ptr != NULL && auth_totp_entry_expired_grace(e, totp_ttl, retain_grace, now);
    bool equal = id.ptr != NULL && !expired && drop.len > 0U && femu_ct_slice_eq(id, drop);
    if (!femu_auth_pending_keep(id.ptr != NULL, true, expired, drop.len, equal)) continue;
    keep_idx[keep_cnt] = i;
    keep_exp[keep_cnt] = auth_totp_entry_expired_grace(e, totp_ttl, 0, now);
    keep_cnt++;
  }
  while (keep_cnt > max_keep) {
    size_t victim = 0U;
    const femu_json_val_t *entries = u->mfa_totp_enroll->u.array_val.items;
    for (size_t k = 1U; k < keep_cnt; k++) {
      bool earlier = keep_exp[k] == keep_exp[victim] && auth_totp_entry_earlier(&entries[keep_idx[k]], &entries[keep_idx[victim]]);
      if (femu_auth_enrollment_victim(keep_exp[victim], keep_exp[k], earlier)) victim = k;
    }
    size_t from, tail;
    if (!femu_auth_enrollment_tail(victim, keep_cnt, &from, &tail)) {
      femu_sbuf_free(&b);
      return false;
    }
    if (tail > 0U) {
      memmove(keep_idx + victim, keep_idx + from, tail * sizeof(*keep_idx));
      memmove(keep_exp + victim, keep_exp + from, tail * sizeof(*keep_exp));
    }
    keep_cnt--;
  }
  (void)femu_sbuf_put_byte(&b, '[');
  for (size_t k = 0U; k < keep_cnt; k++) {
    const femu_json_val_t *e = &u->mfa_totp_enroll->u.array_val.items[keep_idx[k]];
    femu_slice_t text;
    if (femu_json_write(e, arena, &text) != FEMU_JSON_OK) {
      femu_sbuf_free(&b);
      return false;
    }
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put(&b, text.ptr, text.len);
  }
  if (add_session.len > 0U) {
    if (n++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_puts(&b, "{\"session\":");
    (void)femu_sbuf_put_json_str(&b, add_session);
    (void)femu_sbuf_puts(&b, ",\"secret\":");
    (void)femu_sbuf_put_json_str(&b, add_secret);
    femu_timestamp_t nts = femu_services_i128_to_ts(now);
    int64_t sub_ns = (int64_t)(nts.nanos % 1000000U);
    char at_buf[64];
    int an = snprintf(at_buf, sizeof(at_buf), ",\"at\":%" PRId64 ",\"atSubNs\":%" PRId64 "}",
                      auth_instant_millis(now), sub_ns);
    size_t length = femu_auth_formatted_size(an, sizeof(at_buf));
    if (length == 0U) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put(&b, at_buf, length);
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (n == 0U) {
    femu_sbuf_free(&b);
    u->mfa_totp_enroll_json = femu_slice_from_cstr("");
    return true;
  }
  return femu_sbuf_finish_arena(&b, &u->mfa_totp_enroll_json);
}

/* Stores the account as it now stands. */
bool auth_store_user(femu_services_t *svc, const auth_user_rec_t *u, femu_arena_t *arena) {
  femu_slice_t ujson;
  femu_slice_t uk = auth_uid_key(arena, u->uid);
  if (uk.ptr == NULL || !serialize_stored_user(u, arena, &ujson)) return false;
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (femu_btree_upsert(&staged, uk, ujson, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    return false;
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  return true;
}

/* One `totpCodes` entry (`emulator_totp_codes`), members in name order. */
static void auth_put_totp_code_entry(const femu_services_t *svc,
                                     femu_sbuf_t *b,
                                     femu_slice_t uid,
                                     femu_slice_t secret_b32,
                                     femu_slice_t enrollment_id, /* `ptr == NULL` for an enrollment session */
                                     femu_slice_t display_name,
                                     bool has_last,
                                     uint64_t last,
                                     unsigned window,
                                     femu_i128_t now) {
  uint8_t raw[64];
  size_t raw_len = 0U;
  uint32_t code = 0U;
  int64_t period = auth_totp_period_secs(svc != NULL ? svc->profile.auth_totp_period_seconds : 0);
  uint32_t digits = auth_totp_digits_count(svc != NULL ? svc->profile.auth_totp_digits : 0);
  if (auth_totp_secret_bytes(secret_b32, raw, &raw_len)) {
    code = auth_totp_code_at(svc, raw, raw_len, auth_totp_step(svc != NULL ? svc->profile.auth_totp_period_seconds : 0U, now));
  }
  femu_auth_wipe(raw, sizeof(raw), sizeof(raw));
  uint64_t accepted = 0U;
  bool already_used = enrollment_id.ptr != NULL &&
                      auth_totp_match(svc, secret_b32, window, has_last, last, code, now, &accepted) == AUTH_TOTP_REPLAYED;
  int64_t seconds = (int64_t)femu_auth_totp_step(femu_services_i128_to_ts(now).seconds, 1);
  char text[160];
  int n;
  size_t length;
  (void)femu_sbuf_put_byte(b, '{');
  if (already_used) {
    __int128 next_start = ((__int128)last + (__int128)1) * (__int128)period;
    uint64_t adv_u64 = femu_auth_enrollment_delay((uint64_t)(next_start >> 64U), (uint64_t)next_start, (uint64_t)seconds);
    n = snprintf(text, sizeof(text), "\"advanceSeconds\":%" PRIu64 ",", adv_u64);
    length = femu_auth_formatted_size(n, sizeof(text));
    if (length == 0U) {
      b->oom = true;
      return;
    }
    (void)femu_sbuf_put(b, text, length);
  }
  n = snprintf(text, sizeof(text), "\"alreadyUsed\":%s,\"clockRunning\":%s,\"code\":\"%0*u\"",
               already_used ? "true" : "false", svc->auth_clock_frozen ? "false" : "true", (int)digits, (unsigned)code);
  length = femu_auth_formatted_size(n, sizeof(text));
  if (length == 0U) {
    b->oom = true;
    return;
  }
  (void)femu_sbuf_put(b, text, length);
  if (display_name.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(b, display_name);
  }
  if (enrollment_id.ptr != NULL) {
    (void)femu_sbuf_puts(b, ",\"mfaEnrollmentId\":");
    (void)femu_sbuf_put_json_str(b, enrollment_id);
  } else {
    (void)femu_sbuf_puts(b, ",\"pendingEnrollment\":true");
  }
  n = snprintf(text, sizeof(text), ",\"periodSeconds\":%" PRId64 ",\"secondsRemaining\":%" PRId64 ",\"uid\":",
               period, femu_auth_enrollment_remaining(seconds, period));
  length = femu_auth_formatted_size(n, sizeof(text));
  if (length == 0U) {
    b->oom = true;
    return;
  }
  (void)femu_sbuf_put(b, text, length);
  (void)femu_sbuf_put_json_str(b, uid);
  (void)femu_sbuf_put_byte(b, '}');
}

static int cmp_auth_slices(const void *a, const void *b) {
  return femu_slice_cmp(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

/* `GET /emulator/v1/projects/{p}[/tenants/{t}]/totpCodes` (`emulator_totp_codes`, codes revealed): accounts in
 * uid order; for each, its TOTP factors in enrollment order and then its open enrollment sessions by session id.
 * Never a secret. */
static bool auth_emulator_totp_codes(const femu_services_t *svc,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  auth_scan_ctx_t sc;
  memset(&sc, 0, sizeof(sc));
  sc.arena = arena;
  sc.pfx = femu_slice_from_cstr("uid/");
  (void)femu_btree_range_scan(&svc->auth_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("uid/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("uid0")}, false, 0U, 0U,
                              auth_scan_cb, &sc);
  if (sc.oom) return auth_reply_oom(arena, AUTH_OUT);
  auth_mfa_config_t config = auth_load_mfa_config(svc);
  unsigned window = auth_totp_window(svc, &config);
  int64_t totp_ttl = auth_totp_ttl_secs(svc != NULL ? svc->profile.auth_totp_enrollment_session_ttl_seconds : 0);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"totpCodes\":[");
  size_t emitted = 0U;
  for (size_t i = 0U; i < sc.count; i++) {
    femu_json_val_t ju;
    if (femu_auth_parse_stored_user(sc.vals[i], arena, &ju) != FEMU_JSON_OK || ju.kind != FEMU_JSON_OBJECT) continue;
    auth_user_rec_t u;
    memset(&u, 0, sizeof(u));
    parse_stored_user(&ju, &u);
    for (size_t f = 0U; u.mfa_factors != NULL && f < u.mfa_factors->u.array_val.count; f++) {
      const femu_json_val_t *factor = &u.mfa_factors->u.array_val.items[f];
      femu_slice_t secret = auth_json_str_member(factor, "totpSecret");
      bool phone = auth_json_str_member(factor, "phoneInfo").ptr != NULL;
      if (!femu_auth_enrollment_display(factor->kind == FEMU_JSON_OBJECT, phone, secret.len)) continue;
      uint64_t last = 0U;
      bool has_last = auth_totp_last_step(factor, &last);
      if (emitted++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
      auth_put_totp_code_entry(svc, &b, u.uid, secret, auth_json_str_member(factor, "mfaEnrollmentId"),
                               auth_json_str_member(factor, "displayName"), has_last, last, window, now);
    }
    size_t open = 0U;
    femu_slice_t *ids = NULL;
    if (u.mfa_totp_enroll != NULL) {
      size_t count = femu_auth_owner_buffer(u.mfa_totp_enroll->u.array_val.count, 1U, SIZE_MAX / sizeof(femu_slice_t));
      if (count == 0U) return auth_reply_oom(arena, AUTH_OUT);
      ids = (femu_slice_t *)femu_arena_alloc(arena, count * sizeof(femu_slice_t));
      if (ids == NULL) return auth_reply_oom(arena, AUTH_OUT);
      for (size_t e = 0U; e < u.mfa_totp_enroll->u.array_val.count; e++) {
        const femu_json_val_t *entry = &u.mfa_totp_enroll->u.array_val.items[e];
        femu_slice_t id = auth_json_str_member(entry, "session");
        if (id.ptr == NULL || auth_totp_entry_expired_grace(entry, totp_ttl, 0, now)) {
          continue;
        }
        ids[open++] = id;
      }
      qsort(ids, open, sizeof(ids[0]), cmp_auth_slices);
    }
    for (size_t e = 0U; e < open; e++) {
      const femu_json_val_t *entry = auth_find_totp_session(&u, ids[e]);
      if (entry == NULL) continue;
      if (emitted++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
      auth_put_totp_code_entry(svc, &b, u.uid, auth_json_str_member(entry, "secret"), femu_slice_from_bytes(NULL, 0U),
                               femu_slice_from_bytes(NULL, 0U), false, 0U, window, now);
    }
  }
  (void)femu_sbuf_puts(&b, "]}");
  return auth_reply_json_ok(&b, arena, AUTH_OUT);
}

/* --- Shared Steps --- */

/* The session of an enrollment request (`verify_enrollment_session`) or of a withdrawal
 * (`verify_honouring_legacy`): the account and the first factor its token names. The enrollment routes refuse a
 * missing token as an invalid one. NULL when it holds; "" when out of memory. */
static const char *auth_mfa_session(femu_services_t *svc,
                                    femu_slice_t project,
                                    const femu_json_val_t *jb,
                                    bool missing_is_invalid,
                                    femu_i128_t now,
                                    femu_arena_t *arena,
                                    auth_user_rec_t *out_user,
                                    femu_slice_t *out_provider) {
  const femu_json_val_t *jtok = femu_json_object_get(jb, femu_slice_from_cstr("idToken"));
  bool missing = jtok == NULL || jtok->kind == FEMU_JSON_NULL;
  uint32_t subject = femu_auth_mfa_subject(missing, !missing && jtok->kind == FEMU_JSON_STRING, missing_is_invalid);
  if (subject != 0U) return subject == 1U ? "INVALID_ID_TOKEN" : "MISSING_ID_TOKEN";
  femu_slice_t uid;
  const char *token_err = "INVALID_ID_TOKEN";
  if (!auth_verify_account_token(svc, project, jtok->u.str_val, now, arena, &uid, &token_err)) return token_err;
  bool found = false;
  bool loaded = load_user_by_uid(&svc->auth_store, uid, arena, &found, out_user, NULL);
  uint32_t account = femu_auth_mfa_account(loaded, found);
  if (account != 0U) return account == 1U ? "" : "USER_NOT_FOUND";
  *out_provider = auth_id_token_sign_in_provider(svc, jtok->u.str_val, arena);
  return NULL;
}

/* `phone_enrollment_refusal`: a first factor that cannot carry a second one, an unverified address (when
 * required), and for a number, one that is no E.164 number or one already enrolled. */
static const char *auth_phone_enrollment_refusal(femu_slice_t provider,
                                                 const auth_user_rec_t *u,
                                                 const femu_slice_t *phone,
                                                 bool require_verified_email) {
  static const char *const kIneligible[] = {"anonymous", "phone", "custom", "gc.apple.com"};
  bool unsupported = false;
  for (size_t i = 0U; i < sizeof(kIneligible) / sizeof(kIneligible[0]); i++) {
    if (femu_slice_eq(provider, femu_slice_from_cstr(kIneligible[i]))) {
      unsupported = true;
      break;
    }
  }
  bool check_phone = !unsupported && (!require_verified_email || u->email_verified) && phone != NULL;
  bool valid = check_phone && femu_auth_phone_e164(phone->ptr, phone->len);
  bool enrolled = valid && auth_has_phone_factor_number(u, *phone);
  uint32_t refusal = femu_auth_mfa_enroll(unsupported, require_verified_email, u->email_verified, phone != NULL, valid, enrolled);
  if (refusal == 1U) return "UNSUPPORTED_FIRST_FACTOR : MFA is not available for the given first factor.";
  if (refusal == 2U) return "UNVERIFIED_EMAIL : Need to verify email first before enrolling second factors.";
  if (refusal == 3U) return "INVALID_PHONE_NUMBER : Invalid format.";
  if (refusal == 4U) return "SECOND_FACTOR_EXISTS : Phone number already enrolled as second factor for this account.";
  return NULL;
}

/* Clearing the Admin override restores manifest selection, as for the other blocking events. */
static bool auth_before_sms(femu_services_t *svc, femu_slice_t phone, auth_user_rec_t *user, bool enrollment,
                            femu_i128_t now, femu_arena_t *arena,
                            uint16_t *out_status, const char **out_reason, const char **out_content_type,
                            femu_slice_t *out_body) {
  femu_slice_t test_code;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool test_phone = strict && auth_test_phone_code(svc, phone, arena, &test_code);
  if (!femu_auth_sms_hook_available(strict, test_phone)) return true;
  femu_auth_blocking_config_t api;
  if (!femu_auth_blocking_config(svc, 3U, arena, &api)) {
    (void)auth_reply_oom(arena, AUTH_OUT);
    return false;
  }
  bool callback_ready = !svc->auth_named_project_active && svc->on_auth_blocking;
  uint8_t action = femu_auth_sms_action(api.name.len != 0U, callback_ready);
  if (action != 2U) {
    if (action == 0U) return true;
    (void)auth_reply_invalid(arena, "BLOCKING_FUNCTION_ERROR_RESPONSE : SMS handler unavailable", AUTH_OUT);
    return false;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 192U);
  (void)femu_sbuf_puts(&b, "{\"eventType\":\"providers/cloud.auth/eventTypes/user.beforeSendSms\",\"phoneNumber\":");
  (void)femu_sbuf_put_json_str(&b, phone);
  static const char *const types[] = {"SIGN_IN_OR_SIGN_UP", "MULTI_FACTOR_ENROLLMENT", "MULTI_FACTOR_SIGN_IN"};
  (void)femu_sbuf_puts(&b, ",\"smsType\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(types[femu_auth_sms_type_code(user != NULL, enrollment)]));
  femu_slice_t tenant = auth_tenant_current();
  if (tenant.len) {
    (void)femu_sbuf_puts(&b, ",\"tenantId\":");
    (void)femu_sbuf_put_json_str(&b, tenant);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t ctx;
  if (!femu_sbuf_finish_arena(&b, &ctx)) {
    (void)auth_reply_oom(arena, AUTH_OUT);
    return false;
  }
  return auth_run_blocking_hook_classified(svc, 3U, user, ctx, now, arena, NULL, NULL, NULL, NULL, AUTH_OUT);
}

/* Stores a new phone code and answers its session as `{"<member>":{"sessionInfo":...}}`; the code itself is
 * read from the emulator's list, never from the answer. */
static bool auth_send_mfa_code(femu_services_t *svc,
                               auth_user_rec_t *user,
                               femu_slice_t phone,
                               const auth_code_purpose_t *purpose,
                               const char *member,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  bool enrollment = strcmp(purpose->purpose, "enroll") == 0;
  if (!auth_before_sms(svc, phone, user, enrollment, now, arena, AUTH_OUT)) return true;
  femu_slice_t session, key, val, phone_code;
  if (!auth_draw_phone_code(svc, phone, purpose, now, arena, &session, &key, &val, &phone_code)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 96U);
  (void)femu_sbuf_puts(&b, "{\"");
  (void)femu_sbuf_puts(&b, member);
  (void)femu_sbuf_puts(&b, "\":{\"sessionInfo\":");
  (void)femu_sbuf_put_json_str(&b, session);
  (void)femu_sbuf_puts(&b, "}}");
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  /* Under production's rules an enrollment session has no lifetime, so its account is held to a number of them. */
  bool lasting = enrollment &&
                 svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len;
  auth_room_t room = auth_make_code_room(svc, &staged, AUTH_CODES_PHONE, lasting ? purpose->uid : (femu_slice_t){0}, now, arena);
  if (room == AUTH_ROOM_FULL) {
    femu_btree_destroy(&staged);
    return auth_reply_invalid(arena, AUTH_CODES_FULL_ERROR, AUTH_OUT);
  }
  bool stored = room == AUTH_ROOM_MADE && femu_btree_upsert(&staged, key, val, NULL) == FEMU_STORE_OK;
  bool finished = stored && femu_sbuf_finish_arena(&b, out_body);
  uint64_t next;
  if (!femu_auth_mfa_published(stored, finished, svc->next_oob_seq, &next)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  svc->next_oob_seq = next;
  if (svc->auth_log_action_codes_active) {
    const char *verb = (purpose != NULL && purpose->purpose != NULL && strcmp(purpose->purpose, "mfaSignIn") == 0)
                           ? "To sign in with MFA using"
                           : "To enroll MFA with";
    auth_log_notice(svc, "%s %.*s, use the code %.*s.\n", verb, (int)phone.len, (const char *)phone.ptr,
            (int)phone_code.len, (const char *)phone_code.ptr);
    fflush(stdout);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* Stores the account (removing the code `consumed_key` when given) and answers its new tokens, as the
 * multi-factor routes do (`token_only_response`): `{idToken, refreshToken}`, and `expiresIn` too for a
 * withdrawal. */
static bool auth_commit_and_reply_tokens(femu_services_t *svc,
                                         femu_slice_t project_id,
                                         auth_user_rec_t *u,
                                         femu_slice_t consumed_key,
                                         const femu_json_val_t *session_claims,
                                         const femu_json_val_t *attributes,
                                         femu_slice_t provider,
                                         const auth_second_factor_t *second_factor,
                                         bool with_expires_in,
                                         femu_i128_t now,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  auth_mark_token_issued(AUTH_REFRESH_FIELDS(u), femu_svc_instant_parts(now));
  femu_slice_t ujson, id_tok, ref_tok;
  femu_slice_t uk = auth_uid_key(arena, u->uid);
  if (uk.ptr == NULL || !serialize_stored_user(u, arena, &ujson) ||
      !issue_user_tokens_ex(svc, project_id, u, session_claims, attributes, provider, second_factor, false, false, NULL, now, arena, &id_tok,
                         &ref_tok)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  /* The scoped refresh record also carries second-factor claims for password and phone sessions. */
  static const femu_json_val_t empty_attributes = {.kind = FEMU_JSON_OBJECT};
  if (svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len && second_factor != NULL && attributes == NULL)
    attributes = &empty_attributes;
  if (attributes != NULL) {
    femu_svc_err_t err = auth_oidc_refresh_stage(svc, &staged, project_id, u, provider, attributes, session_claims, second_factor, now, arena, &ref_tok);
    if (err != FEMU_SVC_OK) {
      femu_btree_destroy(&staged);
      return femu_services_reply_svc_err(err, arena, AUTH_OUT);
    }
  }
  femu_sbuf_t b;
  size_t capacity = femu_auth_record_size(64U, id_tok.len, ref_tok.len, SIZE_MAX);
  if (capacity == 0U) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "{\"idToken\":");
  (void)femu_sbuf_put_json_str(&b, id_tok);
  (void)femu_sbuf_puts(&b, ",\"refreshToken\":");
  (void)femu_sbuf_put_json_str(&b, ref_tok);
  if (with_expires_in) (void)femu_sbuf_puts(&b, ",\"expiresIn\":\"3600\"");
  (void)femu_sbuf_put_byte(&b, '}');
  bool saved = femu_btree_upsert(&staged, uk, ujson, NULL) == FEMU_STORE_OK;
  bool removed = saved && consumed_key.len > 0U && femu_btree_remove(&staged, consumed_key, NULL) == FEMU_STORE_OK;
  bool finished = saved && (consumed_key.len == 0U || removed) && femu_sbuf_finish_arena(&b, out_body);
  if (!femu_auth_mfa_consume(saved, consumed_key.len, removed, finished)) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* --- First Factor Done, Second Factor Required (`finish_sign_in_with_attributes_and_credentials`) --- */

/* A first factor verified for an account with enrolled factors: no token, a pending credential and the
 * factors with each number hidden but its last four digits. `prefix` opens the answer with the route's own
 * members; `staged` is a fork of the store holding the first factor's own changes (a spent code, a linked
 * identity), adopted with the account or destroyed. Refused when the account already holds
 * FEMU_AUTH_MAX_PENDING_PER_USER live pending sign-ins. */
static bool auth_begin_second_factor_staged_ex(femu_services_t *svc,
                                               auth_user_rec_t *u,
                                               femu_slice_t provider,
                                               const femu_json_val_t *attributes,
                                               femu_slice_t blocking_ctx,
                                               femu_slice_t prefix,
                                               femu_cow_btree_t *staged,
                                               femu_i128_t now,
                                               femu_arena_t *arena,
                                               uint16_t *out_status,
                                               const char **out_reason,
                                               const char **out_content_type,
                                               femu_slice_t *out_body) {
  uint32_t reservation = femu_auth_mfa_reserve(auth_live_pending_count(svc, u, now), FEMU_AUTH_MAX_PENDING_PER_USER, u->mfa_totp_enroll != NULL);
  if (reservation == 0U) {
    femu_btree_destroy(staged);
    return auth_reply_invalid(arena, "QUOTA_EXCEEDED : too many pending second-factor sessions for this user", AUTH_OUT);
  }
  if (reservation == 2U &&
      !auth_totp_sessions_rebuild_ex(svc, u, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U),
                                     femu_slice_from_bytes(NULL, 0U), 1U, now, arena)) {
    femu_btree_destroy(staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_slice_t key, cred, ujson;
  femu_slice_t uk = auth_uid_key(arena, u->uid);
  if (uk.ptr == NULL || !auth_pending_key(svc, svc->next_oob_seq, arena, &key) ||
      !auth_pending_credential(u->uid, key, arena, &cred) ||
      !auth_pending_rebuild_ex(u, false, femu_slice_from_cstr(""), key, provider, attributes, blocking_ctx, now, arena) ||
      !serialize_stored_user(u, arena, &ujson)) {
    femu_btree_destroy(staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_put(&b, prefix.ptr, prefix.len);
  (void)femu_sbuf_puts(&b, ",\"localId\":");
  (void)femu_sbuf_put_json_str(&b, u->uid);
  auth_put_profile_str(&b, ",\"email\":", u->email, false);
  auth_put_profile_str(&b, ",\"profilePicture\":", u->photo_url, false);
  (void)femu_sbuf_puts(&b, ",\"mfaPendingCredential\":");
  (void)femu_sbuf_put_json_str(&b, cred);
  (void)femu_sbuf_puts(&b, ",\"mfaInfo\":");
  auth_put_mfa_info(&b, u->mfa_factors, true);
  (void)femu_sbuf_put_byte(&b, '}');
  bool stored = femu_btree_upsert(staged, uk, ujson, NULL) == FEMU_STORE_OK;
  bool finished = stored && femu_sbuf_finish_arena(&b, out_body);
  uint64_t next;
  if (!femu_auth_mfa_published(stored, finished, svc->next_oob_seq, &next)) {
    femu_btree_destroy(staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  femu_btree_adopt_fork(&svc->auth_store, staged);
  svc->next_oob_seq = next;
  if (femu_auth_mfa_log(svc->auth_log_action_codes_active, svc->profile.auth_totp_reveal_codes,
                        u->mfa_factors != NULL, u->mfa_factors != NULL && u->mfa_factors->kind == FEMU_JSON_ARRAY)) {
    uint64_t step = auth_totp_step(svc != NULL ? svc->profile.auth_totp_period_seconds : 0U, now);
    int64_t period = auth_totp_period_secs(svc != NULL ? svc->profile.auth_totp_period_seconds : 0);
    femu_timestamp_t ts = femu_services_i128_to_ts(now);
    int64_t rem = femu_auth_enrollment_remaining(ts.seconds, period);
    unsigned digs = (unsigned)auth_totp_digits_count(svc != NULL ? svc->profile.auth_totp_digits : 0);
    femu_slice_t tenant = auth_tenant_current();
    for (size_t fi = 0U; fi < u->mfa_factors->u.array_val.count; fi++) {
      const femu_json_val_t *f = &u->mfa_factors->u.array_val.items[fi];
      if (f->kind != FEMU_JSON_OBJECT) continue;
      femu_slice_t secret = auth_json_str_member(f, "totpSecret");
      if (secret.len == 0U) continue;
      uint8_t dec_raw[64];
      size_t dec_len = 0U;
      if (!femu_base32_decode(secret, dec_raw, sizeof(dec_raw), &dec_len)) continue;
      uint32_t tcode = auth_totp_code_at(svc, dec_raw, dec_len, step);
      char shown[16];
      (void)snprintf(shown, sizeof(shown), "%0*u", (int)digs, (unsigned)tcode);
      femu_auth_wipe(dec_raw, sizeof(dec_raw), sizeof(dec_raw));
      femu_slice_t fid = auth_json_str_member(f, "mfaEnrollmentId");
      if (tenant.len > 0U) {
        auth_log_notice(svc, "To sign in with TOTP MFA as user %.*s (tenant %.*s) factor %.*s, use the code %s (%" PRId64 "s left).\n",
                (int)u->uid.len, (const char *)u->uid.ptr,
                (int)tenant.len, (const char *)tenant.ptr,
                (int)fid.len, (const char *)fid.ptr,
                shown, rem);
      } else {
        auth_log_notice(svc, "To sign in with TOTP MFA as user %.*s factor %.*s, use the code %s (%" PRId64 "s left).\n",
                (int)u->uid.len, (const char *)u->uid.ptr,
                (int)fid.len, (const char *)fid.ptr,
                shown, rem);
      }
      fflush(stdout);
    }
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* Spend the first factor's code in the same fork as the new pending session. */
static bool auth_begin_second_factor(femu_services_t *svc,
                                     auth_user_rec_t *u,
                                     femu_slice_t provider,
                                     femu_slice_t prefix,
                                     femu_slice_t consumed_key,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  if (consumed_key.len > 0U && femu_btree_remove(&staged, consumed_key, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  return auth_begin_second_factor_staged_ex(svc, u, provider, NULL, femu_slice_from_bytes(NULL, 0U), prefix, &staged, now, arena, AUTH_OUT);
}

/* --- `POST /v2/accounts/mfaEnrollment:{start,finalize,withdraw}` --- */

static const char kEnrollmentConflict[] = "Invalid value (oneof), oneof field 'enrollment_info' is already set. Cannot set 'phoneEnrollmentInfo'";

static bool auth_mfa_enrollment_start(femu_services_t *svc,
                                      const femu_json_val_t *jb,
                                      femu_slice_t project_id,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body) {
  auth_user_rec_t u;
  femu_slice_t provider;
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len;
  const char *refusal = auth_mfa_session(svc, project_id, jb, true, now, arena, &u, &provider);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  const femu_json_val_t *jphone = femu_json_object_get(jb, femu_slice_from_cstr("phoneEnrollmentInfo"));
  if (jphone != NULL) {
    if (production && femu_json_object_get(jb, femu_slice_from_cstr("totpEnrollmentInfo")) != NULL)
      return auth_reply_invalid(arena, kEnrollmentConflict, AUTH_OUT);
    if (production && u.mfa_factors && u.mfa_factors->u.array_val.count >= FEMU_AUTH_MAX_FACTORS_PER_USER)
      return auth_reply_invalid(arena, "SECOND_FACTOR_LIMIT_EXCEEDED : Too many second factors enrolled for this account.", AUTH_OUT);
    /* Production refuses a phone factor while the scope does not enable SMS second factors (13408-13414); a tenant
     * is judged by its own configuration, not the project's. */
    if (auth_mfa_production(svc->profile.kind)) {
      auth_mfa_config_t sms = auth_load_mfa_config(svc);
      if (!auth_sms_factors_enabled((uint32_t)sms.state, sms.phone_sms)) {
        return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED : SMS based MFA not enabled.", AUTH_OUT);
      }
    }
    femu_slice_t number = auth_json_str_member(jphone, "phoneNumber");
    if (number.ptr == NULL) number = femu_slice_from_cstr("");
    refusal = auth_phone_enrollment_refusal(provider, &u, &number, true);
    if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
    auth_code_purpose_t purpose = {"enroll", u.uid, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U)};
    return auth_send_mfa_code(svc, &u, number, &purpose, "phoneSessionInfo", now, arena, AUTH_OUT);
  }
  if (femu_json_object_get(jb, femu_slice_from_cstr("totpEnrollmentInfo")) == NULL) {
    return auth_reply_invalid(arena, svc->profile.kind == FEMU_PROFILE_STRICT ? "Request contains an invalid argument." : "INVALID_ARGUMENT : totpEnrollmentInfo or phoneEnrollmentInfo is required", AUTH_OUT);
  }
  /* TOTP is on when the project's `mfa` config enables it (production). The fireemu `auth.totp` extension turns
   * it on too under the emulator profile (`mfa_enrollment_start` 13443-13452). */
  if (production) {
    femu_json_val_t claims;
    int64_t login;
    if (auth_decode_session_jwt(svc, auth_str_field(jb, "idToken"), arena, &claims) &&
        auth_json_int_member(&claims, "auth_time", &login) && auth_sat_add_i64(login, 333) <= femu_services_i128_to_ts(now).seconds)
      return auth_reply_invalid(arena, "CREDENTIAL_TOO_OLD_LOGIN_AGAIN", AUTH_OUT);
  }
  auth_mfa_config_t config = auth_load_mfa_config(svc);
  bool enabled = femu_auth_totp_enabled((uint8_t)config.state, config.has_totp, (uint8_t)config.totp_state);
  uint32_t availability = femu_auth_mfa_provider(svc->profile.kind == FEMU_PROFILE_STRICT, svc->profile.auth_totp_configured, enabled);
  if (availability != 0U) {
    /* Production's words under strict, the official emulator's otherwise (`mfa_enrollment_start` 13443-13452). */
    return auth_reply_invalid(arena, availability == 1U ? "OPERATION_NOT_ALLOWED : TOTP based MFA not enabled."
                                                                               : "INVALID_ARGUMENT : ((Missing phoneEnrollmentInfo.))",
                              AUTH_OUT);
  }
  refusal = auth_phone_enrollment_refusal(provider, &u, NULL, true);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
  size_t factors = u.disabled ? 0U : auth_totp_factor_count(&u);
  size_t live = !u.disabled && factors < FEMU_AUTH_MAX_TOTP_FACTORS_PER_USER ? auth_live_pending_count(svc, &u, now) : 0U;
  uint32_t limit = femu_auth_mfa_limits(u.disabled, factors, FEMU_AUTH_MAX_TOTP_FACTORS_PER_USER, live, FEMU_AUTH_MAX_PENDING_PER_USER);
  if (limit == 1U) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
  if (limit == 2U) return auth_reply_invalid(arena, svc->profile.kind == FEMU_PROFILE_STRICT ? "SECOND_FACTOR_LIMIT_EXCEEDED : Too many TOTP based second factors enrolled for this account." : "SECOND_FACTOR_EXISTS", AUTH_OUT);
  if (limit == 3U) {
    return auth_reply_invalid(arena, "QUOTA_EXCEEDED : too many pending second-factor sessions for this user", AUTH_OUT);
  }
  uint8_t raw[FEMU_AUTH_TOTP_SECRET_BYTES];
  femu_slice_t secret, session;
  if (!femu_crypto_random_bytes(raw, sizeof(raw))) {
    return auth_reply_backend_error(AUTH_OUT);
  }
  bool encoded = femu_base32_encode(femu_slice_from_bytes(raw, sizeof(raw)), arena, &secret) == FEMU_CRYPTO_OK;
  femu_auth_wipe(raw, sizeof(raw), sizeof(raw));
  if (!encoded || !auth_totp_session_id(svc, svc->next_oob_seq, arena, &session) ||
      !auth_totp_sessions_rebuild_ex(svc, &u, femu_slice_from_bytes(NULL, 0U), session, secret, 0U, now, arena)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  /* The session's end, truncated to microseconds, with the shortest fraction (`finalizeEnrollmentTime`). */
  femu_timestamp_t ts = femu_services_i128_to_ts(now);
  char ends[FEMU_RFC3339_MAX_BYTES];
  size_t ends_len = 0U;
  int64_t totp_ttl = auth_totp_ttl_secs(svc != NULL ? svc->profile.auth_totp_enrollment_session_ttl_seconds : 0);
  int64_t end_secs = auth_sat_add_i64(ts.seconds, totp_ttl);
  if (femu_format_rfc3339(femu_i128_from_sec_nanos(end_secs, femu_auth_factor_precision(ts.nanos, false)),
                          true, ends, &ends_len) != FEMU_CLOCK_OK) {
    ends_len = 0U;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"totpSessionInfo\":{\"finalizeEnrollmentTime\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_bytes((const uint8_t *)ends, ends_len));
  char meta[96];
  size_t length;
  int mn = snprintf(meta, sizeof(meta), ",\"hashingAlgorithm\":\"SHA1\",\"periodSec\":%" PRId64 ",\"sessionInfo\":",
                    auth_totp_period_secs(svc != NULL ? svc->profile.auth_totp_period_seconds : 0));
  length = femu_auth_formatted_size(mn, sizeof(meta));
  if (length == 0U) {
    femu_sbuf_free(&b);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  (void)femu_sbuf_put(&b, meta, length);
  (void)femu_sbuf_put_json_str(&b, session);
  (void)femu_sbuf_puts(&b, ",\"sharedSecretKey\":");
  (void)femu_sbuf_put_json_str(&b, secret);
  mn = snprintf(meta, sizeof(meta), ",\"verificationCodeLength\":%u}}", (unsigned)auth_totp_digits_count(svc != NULL ? svc->profile.auth_totp_digits : 0));
  length = femu_auth_formatted_size(mn, sizeof(meta));
  if (length == 0U) {
    femu_sbuf_free(&b);
    return auth_reply_oom(arena, AUTH_OUT);
  }
  (void)femu_sbuf_put(&b, meta, length);
  femu_slice_t resp_body;
  bool finished = femu_sbuf_finish_arena(&b, &resp_body);
  bool stored = finished && auth_store_user(svc, &u, arena);
  uint64_t next;
  if (!femu_auth_mfa_published(stored, finished, svc->next_oob_seq, &next)) return auth_reply_oom(arena, AUTH_OUT);
  svc->next_oob_seq = next;
  if (svc->auth_log_action_codes_active && svc->profile.auth_totp_reveal_codes) {
    uint8_t dec_raw[FEMU_AUTH_TOTP_SECRET_BYTES];
    size_t dec_len = 0U;
    if (femu_base32_decode(secret, dec_raw, sizeof(dec_raw), &dec_len)) {
      uint64_t step = auth_totp_step(svc != NULL ? svc->profile.auth_totp_period_seconds : 0U, now);
      uint32_t tcode = auth_totp_code_at(svc, dec_raw, dec_len, step);
      femu_auth_wipe(dec_raw, sizeof(dec_raw), sizeof(dec_raw));
      int64_t period = auth_totp_period_secs(svc != NULL ? svc->profile.auth_totp_period_seconds : 0);
      int64_t rem = femu_auth_enrollment_remaining(ts.seconds, period);
      unsigned digs = (unsigned)auth_totp_digits_count(svc != NULL ? svc->profile.auth_totp_digits : 0);
      char shown[16];
      (void)snprintf(shown, sizeof(shown), "%0*u", (int)digs, (unsigned)tcode);
      femu_slice_t tenant = auth_tenant_current();
      if (tenant.len > 0U) {
        auth_log_notice(svc, "To enroll TOTP MFA for user %.*s (project %.*s, tenant %.*s), use the code %s (%" PRId64 "s left).\n",
                (int)u.uid.len, (const char *)u.uid.ptr,
                (int)project_id.len, (const char *)project_id.ptr,
                (int)tenant.len, (const char *)tenant.ptr,
                shown, rem);
      } else {
        auth_log_notice(svc, "To enroll TOTP MFA for user %.*s (project %.*s), use the code %s (%" PRId64 "s left).\n",
                (int)u.uid.len, (const char *)u.uid.ptr,
                (int)project_id.len, (const char *)project_id.ptr,
                shown, rem);
      }
      fflush(stdout);
    }
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = resp_body;
  return true;
}

/* The TOTP enrollment's finalize (`finalize_totp_enrollment`): the account's own open session, then its code
 * within the window. A refusal changes nothing, except that under the emulator profile an expired session is
 * removed as it is reported (strict retains it so retries still answer `SESSION_EXPIRED`, `store.rs:5729`). */
static bool auth_mfa_enrollment_finalize_totp(femu_services_t *svc,
                                              const femu_json_val_t *jb,
                                              femu_slice_t project_id,
                                              auth_user_rec_t *u,
                                              femu_slice_t provider,
                                              femu_i128_t now,
                                              femu_arena_t *arena,
                                              uint16_t *out_status,
                                              const char **out_reason,
                                              const char **out_content_type,
                                              femu_slice_t *out_body) {
  const char *refusal = auth_phone_enrollment_refusal(provider, u, NULL, true);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
  const femu_json_val_t *info = femu_json_object_get(jb, femu_slice_from_cstr("totpVerificationInfo"));
  femu_slice_t session = auth_str_field(info, "sessionInfo");
  const femu_json_val_t *open = session.ptr == NULL ? NULL : auth_find_totp_session(u, session);
  femu_slice_t display_name = auth_str_field(jb, "displayName");
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len;
  if (production) {
    if (session.len && femu_ct_slice_eq(session, u->completed_totp_session))
      return auth_reply_invalid(arena, "TOO_MANY_ENROLLMENT_ATTEMPTS : restart enrollment", AUTH_OUT);
    if (open == NULL) return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
    if (display_name.ptr == NULL)
      return auth_reply_invalid(arena, "MISSING_DISPLAY_NAME : display name cannot be empty", AUTH_OUT);
  }
  uint32_t code = 0U;
  if (session.ptr == NULL ||
      !auth_totp_code(info != NULL && info->kind == FEMU_JSON_OBJECT
                          ? femu_json_object_get(info, femu_slice_from_cstr("verificationCode"))
                          : NULL,
                      &code)) {
    return auth_reply_invalid(arena, "INVALID_CODE : missing sessionInfo or verificationCode", AUTH_OUT);
  }
  bool expired = open != NULL && auth_totp_entry_expired_grace(open, auth_totp_ttl_secs(svc->profile.auth_totp_enrollment_session_ttl_seconds), 0, now);
  uint32_t state = femu_auth_mfa_expiration(open != NULL, expired, svc->profile.kind == FEMU_PROFILE_STRICT, u->disabled);
  if (state == 1U) return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
  if (state == 2U || state == 3U) {
    if (state == 2U) {
      if (!auth_totp_sessions_rebuild_ex(svc, u, session, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), 0U, now, arena) ||
          !auth_store_user(svc, u, arena)) {
        return auth_reply_oom(arena, AUTH_OUT);
      }
    }
    return auth_reply_invalid(arena, "SESSION_EXPIRED", AUTH_OUT);
  }
  if (state == 4U) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
  femu_slice_t secret = auth_json_str_member(open, "secret");
  auth_mfa_config_t config = auth_load_mfa_config(svc);
  uint64_t step = 0U;
  if (auth_totp_match(svc, secret, auth_totp_window(svc, &config), false, 0U, code, now, &step) != AUTH_TOTP_ACCEPTED) {
    return auth_reply_invalid(arena, "INVALID_CODE", AUTH_OUT);
  }
  /* An empty name is none; a name is bounded and free of control characters (this emulator's rule). */
  if (display_name.len == 0U) display_name = femu_slice_from_bytes(NULL, 0U);
  uint32_t name_error = femu_auth_mfa_name(femu_auth_has_control(display_name.ptr, display_name.len), display_name.len, FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES);
  if (name_error == 1U) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : displayName must not contain control characters", AUTH_OUT);
  }
  if (name_error == 2U) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : a profile member is too long", AUTH_OUT);
  }
  /* Judged again here, so two sessions opened side by side cannot both enrol. */
  size_t total = u->mfa_factors != NULL ? u->mfa_factors->u.array_val.count : 0U;
  uint32_t room = femu_auth_mfa_room(true, auth_totp_factor_count(u), FEMU_AUTH_MAX_TOTP_FACTORS_PER_USER, total, FEMU_AUTH_MAX_FACTORS_PER_USER);
  if (room == 1U) return auth_reply_invalid(arena, svc->profile.kind == FEMU_PROFILE_STRICT ? "SECOND_FACTOR_LIMIT_EXCEEDED : Too many TOTP based second factors enrolled for this account." : "SECOND_FACTOR_EXISTS", AUTH_OUT);
  if (room == 2U) {
    return auth_reply_invalid(arena, "SECOND_FACTOR_LIMIT_EXCEEDED", AUTH_OUT);
  }
  auth_new_factor_t factor = {auth_new_enrollment_id(svc, svc->next_oob_seq, arena), display_name, femu_slice_from_bytes(NULL, 0U),
                              secret, step, auth_mfa_production(svc->profile.kind)};
  bool dropped = false;
  if (factor.enrollment_id.ptr == NULL ||
      !auth_factors_rebuild(u, femu_slice_from_bytes(NULL, 0U), &dropped, &factor, auth_factor_time(auth_mfa_production(svc->profile.kind), now, false), arena) ||
      !auth_totp_sessions_rebuild_ex(svc, u, session, femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), 0U, now, arena)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  if (production) u->completed_totp_session = session;
  auth_second_factor_t second = {femu_slice_from_cstr("totp"), factor.enrollment_id};
  if (!auth_commit_and_reply_tokens(svc, project_id, u, femu_slice_from_bytes(NULL, 0U), NULL, NULL, auth_record_provider(u), &second,
                                    false, now, arena, AUTH_OUT)) {
    return false;
  }
  uint64_t next;
  bool object = *out_status == 200U && out_body->len > 1U && out_body->ptr[0] == '{';
  uint32_t published = femu_auth_mfa_enrollment_reply(*out_status, auth_mfa_production(svc->profile.kind),
                                                      *out_status == 200U ? out_body->len : 0U, object, svc->next_oob_seq, &next);
  if (published == 0U) return true;
  svc->next_oob_seq = next;
  /* Production's answer names the factor's kind (13575-13581). */
  if (published == 2U) {
    femu_sbuf_t b;
    size_t capacity = femu_auth_owner_buffer(out_body->len, 24U, SIZE_MAX);
    if (capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
    femu_sbuf_init(&b, arena, capacity);
    (void)femu_sbuf_puts(&b, "{\"totpAuthInfo\":{},");
    (void)femu_sbuf_put(&b, out_body->ptr + 1U, out_body->len - 1U);
    if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  }
  return true;
}

static bool auth_mfa_enrollment_finalize(femu_services_t *svc,
                                         const femu_json_val_t *jb,
                                         femu_slice_t project_id,
                                         femu_i128_t now,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  auth_user_rec_t u;
  femu_slice_t provider;
  const char *refusal = auth_mfa_session(svc, project_id, jb, true, now, arena, &u, &provider);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  const femu_json_val_t *jphone = femu_json_object_get(jb, femu_slice_from_cstr("phoneVerificationInfo"));
  if (jphone == NULL) return auth_mfa_enrollment_finalize_totp(svc, jb, project_id, &u, provider, now, arena, AUTH_OUT);
  refusal = auth_phone_enrollment_refusal(provider, &u, NULL, false);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
  femu_slice_t code = auth_str_field(jphone, "code");
  femu_slice_t session = auth_str_field(jphone, "sessionInfo");
  uint32_t missing = femu_auth_mfa_required_pair(code.len, session.len);
  if (missing == 1U) return auth_reply_invalid(arena, "MISSING_CODE", AUTH_OUT);
  if (missing == 2U) return auth_reply_invalid(arena, "MISSING_SESSION_INFO", AUTH_OUT);
  auth_phone_code_t verified;
  refusal = auth_check_phone_code(svc, session, code, now, arena, &verified);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  bool purpose = femu_slice_eq(verified.purpose, femu_slice_from_cstr("enroll"));
  bool same = purpose && verified.uid.ptr != NULL && femu_slice_eq(verified.uid, u.uid);
  if (femu_auth_mfa_binding(true, purpose, verified.uid.ptr != NULL, same, false, false, false) != 0U) {
    return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
  }
  refusal = auth_phone_enrollment_refusal(provider, &u, &verified.phone, false);
  if (refusal != NULL) return auth_reply_invalid(arena, refusal, AUTH_OUT);
  /* Judged before the code is consumed, so a refused name does not burn it. */
  femu_slice_t display_name = auth_str_field(jb, "displayName");
  uint32_t name_error = femu_auth_mfa_name(femu_auth_has_control(display_name.ptr, display_name.len), display_name.len, FEMU_AUTH_MAX_ACCOUNT_TEXT_BYTES);
  if (name_error == 1U) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : displayName must not contain control characters", AUTH_OUT);
  }
  if (name_error == 2U) {
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : a profile member is too long", AUTH_OUT);
  }
  if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
  size_t total = u.mfa_factors != NULL ? u.mfa_factors->u.array_val.count : 0U;
  if (femu_auth_mfa_room(false, 0U, 0U, total, FEMU_AUTH_MAX_FACTORS_PER_USER) == 2U) {
    return auth_reply_invalid(arena, "SECOND_FACTOR_LIMIT_EXCEEDED", AUTH_OUT);
  }
  auth_new_factor_t factor = {auth_new_enrollment_id(svc, svc->next_oob_seq, arena), display_name, verified.phone,
                              femu_slice_from_bytes(NULL, 0U), 0U, auth_mfa_production(svc->profile.kind)};
  bool dropped = false;
  if (factor.enrollment_id.ptr == NULL ||
      !auth_factors_rebuild(&u, femu_slice_from_bytes(NULL, 0U), &dropped, &factor, auth_factor_time(auth_mfa_production(svc->profile.kind), now, false), arena)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  if (svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len) {
    u.tokens_revoked = true;
    auth_advance_valid_since(&u.has_valid_since, &u.valid_since_sec, auth_millis_whole_second(auth_instant_millis(now)), false);
  }
  auth_second_factor_t second = {femu_slice_from_cstr("phone"), factor.enrollment_id};
  femu_slice_t test_code;
  bool retain = svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len &&
                auth_test_phone_code(svc, verified.phone, arena, &test_code);
  femu_slice_t consumed = retain ? femu_slice_from_cstr("") : verified.key;
  if (!auth_commit_and_reply_tokens(svc, project_id, &u, consumed, NULL, NULL, auth_record_provider(&u), &second, false,
                                    now, arena, AUTH_OUT)) {
    return false;
  }
  uint64_t next;
  (void)femu_auth_mfa_enrollment_reply(*out_status, false, 0U, false, svc->next_oob_seq, &next);
  svc->next_oob_seq = next;
  return true;
}

static bool auth_mfa_enrollment_withdraw(femu_services_t *svc,
                                         const femu_json_val_t *jb,
                                         femu_slice_t project_id,
                                         femu_i128_t now,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body) {
  auth_user_rec_t u;
  femu_slice_t provider;
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len;
  const char *refusal = auth_mfa_session(svc, project_id, jb, production, now, arena, &u, &provider);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  femu_slice_t enrollment_id = auth_str_field(jb, "mfaEnrollmentId");
  if (production && !enrollment_id.len) return auth_reply_invalid(arena, "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
  bool dropped = false;
  bool rebuilt = enrollment_id.ptr != NULL && auth_factors_rebuild(&u, enrollment_id, &dropped, NULL, now, arena);
  uint32_t result = femu_auth_mfa_withdraw(enrollment_id.ptr != NULL, rebuilt, dropped);
  if (result == 1U) return auth_reply_invalid(arena, production ? "MFA_ENROLLMENT_NOT_FOUND" : "MISSING_MFA_ENROLLMENT_ID", AUTH_OUT);
  if (result == 2U) return auth_reply_oom(arena, AUTH_OUT);
  if (result == 3U) return auth_reply_invalid(arena, "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
  auth_second_factor_t second = {0};
  /* Preserve only the assertion on the authenticated session, unless that factor was withdrawn. */
  if (production) {
    u.tokens_revoked = true;
    int64_t second_now = auth_millis_whole_second(auth_instant_millis(now));
    auth_advance_valid_since(&u.has_valid_since, &u.valid_since_sec, second_now, false);
    auth_advance_valid_since(&u.has_emulator_valid_since, &u.emulator_valid_since_sec, second_now, true);
    femu_json_val_t claims;
    if (!auth_decode_session_jwt(svc, auth_str_field(jb, "idToken"), arena, &claims)) return auth_reply_oom(arena, AUTH_OUT);
    const femu_json_val_t *fb = femu_json_object_get(&claims, femu_slice_from_cstr("firebase"));
    if (fb && fb->kind == FEMU_JSON_OBJECT) {
      femu_slice_t id = auth_json_str_member(fb, "second_factor_identifier");
      femu_slice_t kind = auth_json_str_member(fb, "sign_in_second_factor");
      if (kind.len && id.len && !femu_slice_eq(id, enrollment_id)) second = (auth_second_factor_t){kind, id};
    }
  }
  return auth_commit_and_reply_tokens(svc, project_id, &u, femu_slice_from_bytes(NULL, 0U), NULL, NULL, auth_record_provider(&u),
                                      second.enrollment_id.len ? &second : NULL, !production, now, arena, AUTH_OUT);
}

/* --- `POST /v2/accounts/mfaSignIn:{start,finalize}` --- */

/* The account and provider of a live pending credential; `*out_found` false when it names none. `false` only
 * when out of memory. */
static bool auth_load_pending(const femu_services_t *svc,
                              femu_slice_t cred,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              bool *out_found,
                              auth_user_rec_t *out_user,
                              femu_slice_t *out_key,
                              femu_slice_t *out_provider, int64_t *started, bool *orphaned) {
  *out_found = false;
  femu_slice_t uid;
  bool parsed = auth_parse_pending_credential(cred, arena, &uid, out_key);
  bool account = false;
  bool loaded = parsed && load_user_by_uid(&svc->auth_store, uid, arena, &account, out_user, NULL);
  if (orphaned) *orphaned = loaded && !account;
  bool pending = loaded && account && auth_find_pending(out_user, *out_key, now, out_provider, started);
  return femu_auth_mfa_loaded(parsed, loaded, account, pending, out_found);
}

static bool auth_mfa_sign_in_start(femu_services_t *svc,
                                   const femu_json_val_t *jb,
                                   femu_i128_t now,
                                   femu_arena_t *arena,
                                   uint16_t *out_status,
                                   const char **out_reason,
                                   const char **out_content_type,
                                   femu_slice_t *out_body) {
  femu_slice_t pending = auth_str_field(jb, "mfaPendingCredential");
  femu_slice_t enrollment_id = auth_str_field(jb, "mfaEnrollmentId");
  uint32_t missing = femu_auth_mfa_required_pair(pending.len, enrollment_id.len);
  if (missing == 1U) {
    return auth_reply_invalid(arena, "MISSING_MFA_PENDING_CREDENTIAL : Request does not have MFA pending credential.", AUTH_OUT);
  }
  if (missing == 2U) {
    return auth_reply_invalid(arena, "MISSING_MFA_ENROLLMENT_ID : No second factor identifier is provided.", AUTH_OUT);
  }
  bool found = false;
  auth_user_rec_t u;
  femu_slice_t key, provider;
  int64_t started = 0;
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len;
  if (!auth_load_pending(svc, pending, now, arena, &found, &u, &key, &provider, &started, NULL)) return auth_reply_oom(arena, AUTH_OUT);
  if (production && found && femu_auth_challenge_due(started, auth_instant_millis(now), 602000))
    return auth_reply_invalid(arena, "INVALID_MFA_PENDING_CREDENTIAL : MFA pending credential is expired.", AUTH_OUT);
  /* A disabled account may still receive a code. Finalization checks its current status. */
  const femu_json_val_t *info = femu_json_object_get(jb, femu_slice_from_cstr("phoneSignInInfo"));
  if (info && info->kind != FEMU_JSON_OBJECT)
    return auth_reply_invalid(arena, "INVALID_ARGUMENT : phoneSignInInfo must be an object", AUTH_OUT);
  bool phone = found && info != NULL;
  const femu_json_val_t *factor = phone ? auth_find_phone_factor(&u, enrollment_id) : NULL;
  uint32_t challenge = femu_auth_mfa_challenge(found, !phone, factor != NULL);
  if (challenge == 1U) return auth_reply_invalid(arena, "INVALID_MFA_PENDING_CREDENTIAL", AUTH_OUT);
  if (challenge == 2U) {
    return auth_reply_invalid(arena, svc->profile.kind == FEMU_PROFILE_STRICT ? "Request contains an invalid argument." : "INVALID_ARGUMENT : TOTP sign-in has no start step; call mfaSignIn:finalize", AUTH_OUT);
  }
  if (production && !factor && auth_find_totp_factor(&u, enrollment_id))
    return auth_reply_invalid(arena, "INVALID_PHONE_NUMBER : Invalid format.", AUTH_OUT);
  if (challenge == 3U) return auth_reply_invalid(arena, "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
  auth_code_purpose_t purpose = {"mfaSignIn", u.uid, pending, enrollment_id};
  return auth_send_mfa_code(svc, &u, auth_json_str_member(factor, "phoneInfo"), &purpose, "phoneResponseInfo", now, arena, AUTH_OUT);
}

/* The phone step's finalize (`finalize_phone_sign_in`, `finalize_phone_mfa_sign_in`): the code, then that it was
 * sent for this pending sign-in, then the account. beforeSignIn runs on the completed sign-in, after which the
 * account, the pending sign-in, the factor and the code are read again. */
static bool auth_mfa_sign_in_finalize_phone(femu_services_t *svc,
                                            femu_slice_t pending,
                                            const femu_json_val_t *jphone,
                                            femu_slice_t project_id,
                                            femu_i128_t now,
                                            femu_arena_t *arena,
                                            uint16_t *out_status,
                                            const char **out_reason,
                                            const char **out_content_type,
                                            femu_slice_t *out_body) {
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len;
  femu_slice_t session = auth_json_str_member(jphone, "sessionInfo");
  femu_slice_t code = auth_json_str_member(jphone, "code");
  if (session.ptr == NULL || code.ptr == NULL) {
    return auth_reply_invalid(arena, "INVALID_CODE : missing sessionInfo or code", AUTH_OUT);
  }
  auth_phone_code_t verified;
  const char *refusal = auth_check_phone_code(svc, session, code, now, arena, &verified);
  if (refusal != NULL) return refusal[0] == '\0' ? auth_reply_oom(arena, AUTH_OUT) : auth_reply_invalid(arena, refusal, AUTH_OUT);
  bool purpose = femu_slice_eq(verified.purpose, femu_slice_from_cstr("mfaSignIn"));
  bool matches = purpose && verified.uid.ptr != NULL && verified.pending.ptr != NULL && verified.enrollment_id.ptr != NULL &&
                 femu_ct_slice_eq(verified.pending, pending);
  uint32_t binding = femu_auth_mfa_binding(false, purpose, verified.uid.ptr != NULL, false, verified.pending.ptr != NULL,
                                           verified.enrollment_id.ptr != NULL, matches);
  if (binding == 1U) return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
  if (binding == 2U) return auth_reply_invalid(arena, "INVALID_MFA_PENDING_CREDENTIAL", AUTH_OUT);
  const femu_json_val_t *session_claims = NULL;
  auth_blocking_delta_t delta;
  memset(&delta, 0, sizeof(delta));
  for (int pass = 0; pass < 2; pass++) {
    bool found = false;
    auth_user_rec_t u;
    femu_slice_t key, provider = femu_slice_from_bytes(NULL, 0U);
    if (!auth_load_pending(svc, pending, now, arena, &found, &u, &key, &provider, NULL, NULL)) return auth_reply_oom(arena, AUTH_OUT);
    bool same = found && femu_slice_eq(u.uid, verified.uid);
    bool account = false;
    auth_user_rec_t owner;
    bool loaded = !same && load_user_by_uid(&svc->auth_store, verified.uid, arena, &account, &owner, NULL);
    uint32_t identity = femu_auth_mfa_phone_identity(found, same, loaded, account);
    if (identity == 1U) return auth_reply_oom(arena, AUTH_OUT);
    if (identity != 0U) return auth_reply_invalid(arena, identity == 2U ? "INVALID_SESSION_INFO" : "USER_NOT_FOUND", AUTH_OUT);
    if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
    if (auth_find_phone_factor(&u, verified.enrollment_id) == NULL) {
      return auth_reply_invalid(arena, "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
    }
    if (pass == 0) {
      femu_slice_t bsi_ctx;
      if (!auth_pending_blocking_ctx(&u, key, provider, arena, &bsi_ctx)) return auth_reply_oom(arena, AUTH_OUT);
      if (!auth_run_blocking_hook_classified(svc, 1U, /* beforeSignIn */ &u, bsi_ctx,
                                  now, arena, &session_claims, NULL, &delta, NULL, AUTH_OUT)) {
        return true;
      }
      /* The hook may have let other requests run: read everything again. */
      femu_slice_t live;
      if (!femu_btree_get(&svc->auth_store, verified.key, &live)) return auth_reply_invalid(arena, "INVALID_SESSION_INFO", AUTH_OUT);
      continue;
    }
    auth_apply_blocking_delta(&u, &delta);
    if (u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
    const femu_json_val_t *attributes;
    if (!auth_pending_attributes(&u, key, arena, &attributes)) return auth_reply_oom(arena, AUTH_OUT);
    if (!auth_pending_rebuild(&u, production, key, now, arena)) {
      return auth_reply_oom(arena, AUTH_OUT);
    }
    auth_mark_signed_in(AUTH_LOGIN_FIELDS(&u), femu_svc_instant_parts(now), false);
    if (provider.ptr == NULL || provider.len == 0U) provider = auth_record_provider(&u);
    auth_second_factor_t second = {femu_slice_from_cstr("phone"), verified.enrollment_id};
    femu_slice_t test_code;
    bool retain = production && auth_test_phone_code(svc, verified.phone, arena, &test_code);
    femu_slice_t consumed = retain ? femu_slice_from_cstr("") : verified.key;
    return auth_commit_and_reply_tokens(svc, project_id, &u, consumed, session_claims, attributes, provider, &second, false, now,
                                        arena, AUTH_OUT);
  }
  return auth_reply_oom(arena, AUTH_OUT);
}

static bool auth_mfa_sign_in_finalize(femu_services_t *svc,
                                      const femu_json_val_t *jb,
                                      femu_slice_t project_id,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint16_t *out_status,
                                      const char **out_reason,
                                      const char **out_content_type,
                                      femu_slice_t *out_body) {
  bool production = svc->profile.kind == FEMU_PROFILE_STRICT && !auth_tenant_current().len;
  femu_slice_t pending = auth_str_field(jb, "mfaPendingCredential");
  if (pending.ptr == NULL || (production && !pending.len)) return auth_reply_invalid(arena, production ? "Request contains an invalid argument." : "MISSING_MFA_PENDING_CREDENTIAL", AUTH_OUT);
  const femu_json_val_t *jphone = femu_json_object_get(jb, femu_slice_from_cstr("phoneVerificationInfo"));
  if (jphone != NULL && (!production || jphone->kind != FEMU_JSON_NULL)) {
    /* A tenant's SMS second factors are judged before the verification session (13666-13672). */
    if (femu_auth_mfa_uses_project_sms(auth_mfa_production(svc->profile.kind), jphone->kind != FEMU_JSON_NULL, auth_tenant_current().len)) {
      auth_mfa_config_t sms = auth_load_mfa_config(svc);
      if (!auth_sms_factors_enabled((uint32_t)sms.state, sms.phone_sms)) {
        return auth_reply_invalid(arena, "OPERATION_NOT_ALLOWED : SMS based MFA not enabled.", AUTH_OUT);
      }
    }
    return auth_mfa_sign_in_finalize_phone(svc, pending, jphone, project_id, now, arena, AUTH_OUT);
  }
  femu_slice_t enrollment_id = auth_str_field(jb, "mfaEnrollmentId");
  if (enrollment_id.len == 0U) {
    return auth_reply_invalid(arena, production ? "Request contains an invalid argument." : "MISSING_MFA_ENROLLMENT_ID : No second factor identifier is provided.", AUTH_OUT);
  }
  const femu_json_val_t *info = femu_json_object_get(jb, femu_slice_from_cstr("totpVerificationInfo"));
  uint32_t code = 0U;
  if (!auth_totp_code(info != NULL && info->kind == FEMU_JSON_OBJECT
                          ? femu_json_object_get(info, femu_slice_from_cstr("verificationCode"))
                          : NULL,
                      &code)) {
    return auth_reply_invalid(arena, production ? "Request contains an invalid argument." : "INVALID_CODE : missing verificationCode", AUTH_OUT);
  }
  /* `finalize_totp_sign_in`: the pending sign-in, the account, its TOTP factor, then the code within the window
   * and after the factor's last accepted step. beforeSignIn runs on the completed sign-in, after which all of it
   * is read and judged again. */
  const femu_json_val_t *session_claims = NULL;
  auth_blocking_delta_t delta;
  memset(&delta, 0, sizeof(delta));
  for (int pass = 0; pass < 2; pass++) {
    bool found = false;
    auth_user_rec_t u;
    femu_slice_t key, provider = femu_slice_from_bytes(NULL, 0U);
    int64_t started = 0;
    bool orphaned = false;
    if (!auth_load_pending(svc, pending, now, arena, &found, &u, &key, &provider, &started, &orphaned))
      return auth_reply_oom(arena, AUTH_OUT);
    if (production && !found)
      return auth_reply_invalid(arena, orphaned ? "USER_NOT_FOUND" : "INVALID_PENDING_TOKEN", AUTH_OUT);
    const femu_json_val_t *factor = found && (production || !u.disabled) ? auth_find_totp_factor(&u, enrollment_id) : NULL;
    uint32_t challenge = femu_auth_mfa_challenge(found, found && !production && u.disabled, factor != NULL);
    if (challenge == 1U) return auth_reply_invalid(arena, "INVALID_MFA_PENDING_CREDENTIAL", AUTH_OUT);
    if (challenge == 2U) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
    if (challenge == 3U) return auth_reply_invalid(arena, production ? "INVALID_MFA_ENROLLMENT_ID" : "MFA_ENROLLMENT_NOT_FOUND", AUTH_OUT);
    if (production && femu_auth_challenge_due(started, auth_instant_millis(now), 300000))
      return auth_reply_invalid(arena, "TOTP_CHALLENGE_TIMEOUT : TOTP challenge timeout, provide first factor again.", AUTH_OUT);
    uint64_t last = 0U, step = 0U;
    bool has_last = auth_totp_last_step(factor, &last);
    auth_mfa_config_t config = auth_load_mfa_config(svc);
    auth_totp_match_t verdict = auth_totp_match(svc, auth_json_str_member(factor, "totpSecret"),
                                                auth_totp_window(svc, &config),
                                                has_last, last, code, now, &step);
    uint32_t action = femu_auth_mfa_replay(verdict == AUTH_TOTP_ACCEPTED, verdict == AUTH_TOTP_REPLAYED,
                                             svc->profile.kind == FEMU_PROFILE_STRICT, pass == 0);
    if (action == 1U) return auth_reply_invalid(arena, "INVALID_CODE", AUTH_OUT);
    if (action == 2U) return auth_reply_invalid(arena, "INVALID_CODE : verification code already used", AUTH_OUT);
    if (action == 3U) {
      femu_slice_t bsi_ctx;
      if (!auth_pending_blocking_ctx(&u, key, provider, arena, &bsi_ctx)) return auth_reply_oom(arena, AUTH_OUT);
      if (!auth_run_blocking_hook_classified(svc, 1U, /* beforeSignIn */ &u, bsi_ctx,
                                  now, arena, &session_claims, NULL, &delta, NULL, AUTH_OUT)) {
        return true;
      }
      continue;
    }
    auth_apply_blocking_delta(&u, &delta);
    if (!production && u.disabled) return auth_reply_invalid(arena, "USER_DISABLED", AUTH_OUT);
    const femu_json_val_t *attributes;
    if (!auth_pending_attributes(&u, key, arena, &attributes)) return auth_reply_oom(arena, AUTH_OUT);
    if (!auth_pending_rebuild(&u, production, key, now, arena) ||
        !auth_factors_with_last_step(&u, enrollment_id, step, arena)) {
      return auth_reply_oom(arena, AUTH_OUT);
    }
    auth_mark_signed_in(AUTH_LOGIN_FIELDS(&u), femu_svc_instant_parts(now), false);
    if (provider.ptr == NULL || provider.len == 0U) provider = auth_record_provider(&u);
    auth_second_factor_t second = {femu_slice_from_cstr("totp"), enrollment_id};
    return auth_commit_and_reply_tokens(svc, project_id, &u, femu_slice_from_bytes(NULL, 0U), session_claims, attributes, provider, &second,
                                        false, now, arena, AUTH_OUT);
  }
  return auth_reply_oom(arena, AUTH_OUT);
}

static bool auth_dispatch_mfa_routes(femu_services_t *svc,
                                     femu_slice_t resource,
                                     femu_slice_t method,
                                     femu_slice_t body,
                                     femu_slice_t project_id,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  femu_json_val_t jb;
  memset(&jb, 0, sizeof(jb));
  if (body.len == 0U) {
    jb.kind = FEMU_JSON_OBJECT;
  } else if (femu_json_parse(body, arena, &jb) != FEMU_JSON_OK) {
    return auth_reply_invalid(arena, "Malformed JSON", AUTH_OUT);
  }
  uint32_t route = femu_auth_mfa_route(femu_slice_eq(resource, femu_slice_from_cstr("mfaEnrollment")),
                                        femu_slice_eq(method, femu_slice_from_cstr("start")),
                                        femu_slice_eq(method, femu_slice_from_cstr("finalize")),
                                        femu_slice_eq(method, femu_slice_from_cstr("withdraw")));
  if (route == 1U) return auth_mfa_enrollment_start(svc, &jb, project_id, now, arena, AUTH_OUT);
  if (route == 2U) return auth_mfa_sign_in_start(svc, &jb, now, arena, AUTH_OUT);
  if (route == 3U) return auth_mfa_enrollment_finalize(svc, &jb, project_id, now, arena, AUTH_OUT);
  if (route == 4U) return auth_mfa_sign_in_finalize(svc, &jb, project_id, now, arena, AUTH_OUT);
  if (route == 5U) return auth_mfa_enrollment_withdraw(svc, &jb, project_id, now, arena, AUTH_OUT);
  return auth_reply_not_found(AUTH_OUT);
}

/* The second-factor routes. Under strict a 400 is answered in the v2 API's shape (`v2_error_shape`, identity_toolkit.rs
 * 10583-10589 around every MFA handler): the message, and `status: INVALID_ARGUMENT` in place of the `errors` list. */
static bool auth_dispatch_mfa(femu_services_t *svc,
                              femu_slice_t resource,
                              femu_slice_t method,
                              femu_slice_t body,
                              femu_slice_t project_id,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  bool answered = auth_dispatch_mfa_routes(svc, resource, method, body, project_id, now, arena, AUTH_OUT);
  if (!femu_auth_mfa_error(answered, svc->profile.kind == FEMU_PROFILE_STRICT, answered ? *out_status : 0U)) return answered;
  femu_json_val_t answer;
  femu_slice_t copy = femu_svc_arena_dup(arena, *out_body);
  if (copy.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
  if (femu_json_parse(copy, arena, &answer) != FEMU_JSON_OK || answer.kind != FEMU_JSON_OBJECT) return answered;
  const femu_json_val_t *error = femu_json_object_get(&answer, femu_slice_from_cstr("error"));
  femu_slice_t message = auth_json_str_member(error, "message");
  if (message.ptr == NULL) return answered;
  femu_sbuf_t b;
  size_t capacity = femu_auth_record_size(96U, message.len, message.len, SIZE_MAX);
  if (capacity == 0U) return auth_reply_oom(arena, AUTH_OUT);
  femu_sbuf_init(&b, arena, capacity);
  (void)femu_sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)femu_sbuf_put_json_str(&b, message);
  if (femu_slice_eq(message, femu_slice_from_cstr(kEnrollmentConflict))) {
    (void)femu_sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"description\":");
    (void)femu_sbuf_put_json_str(&b, message);
    (void)femu_sbuf_puts(&b, "}]}]");
  }
  (void)femu_sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\"}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  return true;
}

