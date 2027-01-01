/* Strict single-bucket IAM fields use creation time when no separate enablement time was recorded. */
static void se_put_bucket_members(femu_sbuf_t *b, bool uniform, const femu_st_bucket_conf_t *conf,
                                  femu_i128_t creation) {
  femu_i128_t base = creation, lock;
  char stamp[FEMU_RFC3339_MAX_BYTES];
  bool locked = uniform && (!conf->has_ubla_enabled_at_ms || femu_i128_from_millis_checked(conf->ubla_enabled_at_ms, &base)) &&
                femu_i128_checked_add(base, femu_i128_from_sec_nanos(90 * 86400, 0U), &lock) &&
                femu_format_rfc3339(lock, true, stamp, NULL) == FEMU_CLOCK_OK;
  const char *ubla = uniform ? "true" : "false";
  (void)femu_sbuf_puts(b, ",\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":");
  (void)femu_sbuf_puts(b, ubla);
  if (locked) se_put_time_field(b, "lockedTime", femu_slice_from_cstr(stamp));
  (void)femu_sbuf_puts(b, "},\"bucketPolicyOnly\":{\"enabled\":");
  (void)femu_sbuf_puts(b, ubla);
  if (locked) se_put_time_field(b, "lockedTime", femu_slice_from_cstr(stamp));
  (void)femu_sbuf_put_byte(b, '}');
  se_put_field(b, "publicAccessPrevention", conf->public_access_prevention.len ? conf->public_access_prevention
                                                                            : femu_slice_from_cstr("inherited"));
  (void)femu_sbuf_put_byte(b, '}');
}

static const char k_bucket_epoch[] = "1970-01-01T00:00:00.000Z";

/* The list stub and the detailed JSON API response have a common member order. A list entry reads its
 * configuration from the store. A single-bucket response uses the configuration already loaded by the request. */
static bool se_put_bucket_resource(se_ctx_t *c, femu_sbuf_t *b, femu_slice_t bucket, const femu_st_bucket_conf_t *conf,
                                   bool detailed) {
  femu_st_bucket_conf_t local;
  bool single = conf != NULL;
  if (conf == NULL) {
    if (!se_bucket_conf(c, bucket, &local)) return false;
    conf = &local;
  }
  bool uniform;
  uint64_t revision;
  uint32_t version = femu_storage_bucket_config(detailed, conf->versioning, conf->uniform_access, conf->metageneration,
                                               &uniform, &revision);
  uint32_t labels = femu_storage_bucket_labels(single, conf->label_count, conf->label_cap, conf->label_keys != NULL,
                                              conf->label_values != NULL);
  if (labels == 2U) return false;
  char etag[24], num[32];
  if (detailed) (void)femu_st_bucket_etag(revision, etag, sizeof(etag));
  (void)femu_sbuf_puts(b, "{\"kind\":\"storage#bucket\",\"name\":");
  (void)femu_sbuf_put_json_str(b, bucket);
  se_put_field(b, "id", bucket);
  se_put_field(b, "selfLink", se_fmt(c, "http://%.*s/v1/b/%.*s", (int)c->host.len, (const char *)c->host.ptr,
                                      (int)bucket.len, (const char *)bucket.ptr));
  femu_slice_t created = conf->created.len ? conf->created : femu_slice_from_cstr(k_bucket_epoch);
  se_put_field(b, "timeCreated", created);
  se_put_field(b, "updated", conf->updated.len ? conf->updated : created);
  if (conf->created.len)
    (void)femu_sbuf_puts(b, conf->default_hold ? ",\"defaultEventBasedHold\":true" : ",\"defaultEventBasedHold\":false");
  if (conf->retention_period.len) {
    (void)femu_sbuf_puts(b, ",\"retentionPolicy\":{\"retentionPeriod\":");
    (void)femu_sbuf_put_json_str(b, conf->retention_period);
    se_put_field(b, "effectiveTime", conf->retention_time);
    (void)femu_sbuf_put_byte(b, '}');
  }
  const femu_json_val_t *objects[] = {conf->lifecycle, conf->website};
  for (size_t i = 0; i < 2; ++i) {
    if (!objects[i]) continue;
    femu_slice_t json;
    if (femu_json_write(objects[i], c->arena, &json) != FEMU_JSON_OK) return false;
    (void)femu_sbuf_puts(b, i ? ",\"website\":" : ",\"lifecycle\":");
    (void)femu_sbuf_put(b, json.ptr, json.len);
  }
  se_put_field(b, "projectNumber", femu_slice_from_cstr("000000000000"));
  if (detailed) {
    (void)snprintf(num, sizeof(num), "%" PRIu64, revision);
    se_put_field(b, "metageneration", femu_slice_from_cstr(num));
  } else {
    se_put_field(b, "metageneration", femu_slice_from_cstr("1"));
  }
  if (conf->cors != NULL) {
    femu_slice_t rules;
    if (femu_json_write(conf->cors, c->arena, &rules) != FEMU_JSON_OK) return false;
    (void)femu_sbuf_puts(b, ",\"cors\":");
    (void)femu_sbuf_put(b, rules.ptr, rules.len);
  }
  static const char *const k_types[] = {"region", "multi-region", "dual-region"};
  femu_slice_t location = conf->location.len > 0U ? conf->location : femu_slice_from_cstr("US");
  se_put_field(b, "location", location);
  se_put_field(b, "storageClass", conf->storage_class.len > 0U ? conf->storage_class : femu_slice_from_cstr("STANDARD"));
  se_put_field(b, "etag", femu_slice_from_cstr(detailed ? etag : "===="));
  se_put_field(b, "locationType", femu_slice_from_cstr(k_types[femu_storage_location_type(location.ptr, location.len)]));
  if (version > 0U) {
    (void)femu_sbuf_puts(b, version == 2U ? ",\"versioning\":{\"enabled\":true}" : ",\"versioning\":{\"enabled\":false}");
  }
  if (single) {
    femu_i128_t creation;
    if (femu_parse_rfc3339(created, &creation, NULL) != FEMU_CLOCK_OK) {
      creation = femu_i128_from_sec_nanos(1767225600LL, 0U);
    }
    if (detailed) se_put_bucket_members(b, uniform, conf, creation);
    uint64_t generation = femu_storage_bucket_generation(creation.hi, creation.lo);
    if (generation == 0U) generation = 1767225600000000000ULL;
    (void)snprintf(num, sizeof(num), "%" PRIu64, generation);
    se_put_field(b, "generation", femu_slice_from_cstr(num));
  }
  if (detailed) {
    (void)snprintf(num, sizeof(num), "%" PRIu64, conf->retention_seconds);
    (void)femu_sbuf_puts(b, ",\"softDeletePolicy\":{\"retentionDurationSeconds\":");
    (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(num));
    if (conf->retention_seconds)
      se_put_field(b, "effectiveTime", conf->soft_time.len ? conf->soft_time : created);
    (void)femu_sbuf_puts(b, "},\"satisfiesPZI\":true");
  } else if (conf->public_access_prevention.len) {
    (void)femu_sbuf_puts(b, ",\"iamConfiguration\":{\"publicAccessPrevention\":");
    (void)femu_sbuf_put_json_str(b, conf->public_access_prevention);
    (void)femu_sbuf_put_byte(b, '}');
  }
  if (labels == 1U) {
    (void)femu_sbuf_puts(b, ",\"labels\":{");
    for (size_t i = 0U; i < conf->label_count; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(b, ',');
      (void)femu_sbuf_put_json_str(b, conf->label_keys[i]);
      (void)femu_sbuf_put_byte(b, ':');
      (void)femu_sbuf_put_json_str(b, conf->label_values[i]);
    }
    (void)femu_sbuf_put_byte(b, '}');
  }
  (void)femu_sbuf_put_byte(b, '}');
  return true;
}

typedef struct {
  femu_arena_t *arena;
  femu_slice_t *names;
  size_t count, cap;
  bool failed;
} se_bucket_scan_t;

static bool se_collect_bucket(se_bucket_scan_t *scan, femu_slice_t bucket) {
  if (scan->names != NULL && femu_slice_eq(scan->names[scan->count - 1U], bucket)) return true;
  if (scan->count == scan->cap) {
    size_t cap = femu_storage_listing_growth(scan->cap, 16U, SIZE_MAX / sizeof(*scan->names));
    if (cap == 0U) {
      scan->failed = true;
      return false;
    }
    femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(scan->arena, cap * sizeof(*scan->names));
    if (names == NULL) {
      scan->failed = true;
      return false;
    }
    if (scan->names != NULL) memcpy(names, scan->names, scan->count * sizeof(*names));
    scan->names = names;
    scan->cap = cap;
  }
  /* These are slices of the store's keys, which remain live throughout this read-only request. */
  scan->names[scan->count++] = bucket;
  return true;
}

static bool se_bucket_object_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  (void)val;
  if (key.len < 5U || !femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"obj/", 4U)) return true;
  size_t end = femu_svc_find(key.ptr, 4U, key.len, '/');
  return se_collect_bucket((se_bucket_scan_t *)raw, femu_slice_from_bytes(key.ptr + 4U, end - 4U));
}

static bool se_bucket_config_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  se_bucket_scan_t *scan = (se_bucket_scan_t *)raw;
  femu_st_bucket_conf_t conf;
  if (!femu_st_bucket_conf_parse(val, scan->arena, &conf)) {
    scan->failed = true;
    return false;
  }
  /* The `bkt/` range supplies the name. Both true and false establish bucket presence. */
  return (conf.uniform_access < 0 && !conf.public_access_prevention.len) ||
         se_collect_bucket(scan, femu_slice_from_bytes(key.ptr + 4U, key.len - 4U));
}

static int se_cmp_bucket_names(const void *lhs, const void *rhs) {
  return femu_slice_cmp(*(const femu_slice_t *)lhs, *(const femu_slice_t *)rhs);
}

/* `gcs_list_buckets`: the default bucket, followed by the name-sorted union of live-object buckets and buckets
 * with an IAM setting configured. Under strict, configured declarations follow those store names. */
static bool se_gcs_buckets(se_ctx_t *c) {
  const femu_storage_settings_t *settings = c->svc->storage_settings;
  femu_slice_t def = se_fmt(c, "%.*s.%s", (int)c->project.len, (const char *)c->project.ptr,
                            femu_storage_default_suffix(settings));
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#buckets\",\"items\":[");
  if (!se_put_bucket_resource(c, &b, def, NULL, false)) return se_oom(c);
  se_bucket_scan_t scan = {.arena = c->arena};
  (void)femu_btree_range_scan(&c->svc->storage_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("obj/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("obj0")}, false, 0U, 0U,
                              se_bucket_object_cb, &scan);
  if (scan.failed) return se_oom(c);
  (void)femu_btree_range_scan(&c->svc->storage_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("bkt/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("bkt0")}, false, 0U, 0U,
                              se_bucket_config_cb, &scan);
  if (scan.failed) return se_oom(c);
  if (scan.names != NULL) qsort(scan.names, scan.count, sizeof(*scan.names), se_cmp_bucket_names);
  femu_slice_t previous = def;
  for (size_t i = 0U; i < scan.count; i++) {
    femu_slice_t name = scan.names[i];
    if (femu_slice_eq(name, def) || femu_slice_eq(name, previous)) continue;
    previous = name;
    (void)femu_sbuf_put_byte(&b, ',');
    if (!se_put_bucket_resource(c, &b, name, NULL, false)) return se_oom(c);
  }
  if (c->strict && settings != NULL) {
    /* `declared_config_buckets`: both lists merged in name order, each name once. */
    femu_slice_t last = femu_slice_from_bytes(NULL, 0U);
    for (;;) {
      femu_slice_t next = femu_slice_from_bytes(NULL, 0U);
      const femu_storage_names_t *lists[2] = {&settings->buckets, &settings->public_buckets};
      for (size_t l = 0U; l < 2U; l++) {
        for (size_t i = 0U; i < lists[l]->count; i++) {
          femu_slice_t name = lists[l]->items[i];
          if (femu_storage_declared_next(last.ptr != NULL, last.ptr != NULL ? femu_slice_cmp(name, last) : 0,
                                          next.ptr != NULL, next.ptr != NULL ? femu_slice_cmp(name, next) : 0)) next = name;
        }
      }
      if (next.ptr == NULL) break;
      last = next;
      if (femu_slice_eq(next, def) ||
          (scan.names != NULL && bsearch(&next, scan.names, scan.count, sizeof(*scan.names), se_cmp_bucket_names) != NULL)) {
        continue;
      }
      (void)femu_sbuf_put_byte(&b, ',');
      if (!se_put_bucket_resource(c, &b, next, NULL, false)) return se_oom(c);
    }
  }
  (void)femu_sbuf_puts(&b, "]}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* --- JSON API Dialect: the Bucket Resource (reference `gcs_bucket`, `bucket_resource`,
 * `add_recorded_bucket_members`, `gcs_bucket_delete`) --- */

/* The bucket resource: the listing stub plus generation and the strict members production adds (the
 * metageneration and its etag, `softDeletePolicy`, `iamConfiguration`, `satisfiesPZI`), the versioning state when it
 * was configured, and the labels. The framing orders the members as production writes them. */
static bool se_bucket_resource_json(se_ctx_t *c, femu_slice_t bucket, const femu_st_bucket_conf_t *conf,
                                    femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(c->strict ? 768U : 512U, bucket.len, 2U, SIZE_MAX));
  if (!se_put_bucket_resource(c, &b, bucket, conf, c->strict)) {
    femu_sbuf_free(&b);
    return false;
  }
  return femu_sbuf_finish_arena(&b, out);
}

/* `parse_label_changes`: string values set a label and, in a patch, `null` removes one. `false` for any other
 * shape (the caller answers 400). */
static bool se_label_changes(se_ctx_t *c, const femu_json_val_t *v, bool patch, femu_st_bucket_conf_t *conf) {
  if (v->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    if (!femu_storage_label_kind_ok((uint32_t)v->u.object_val.members[i].value->kind, patch)) return false;
  }
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    const femu_json_member_t *m = &v->u.object_val.members[i];
    bool remove = m->value->kind == FEMU_JSON_NULL;
    if (!femu_st_bucket_conf_label(conf, m->key, remove ? femu_slice_from_cstr("") : m->value->u.str_val, remove,
                                   c->arena)) {
      return false;
    }
  }
  return true;
}

/* Zero disables soft deletion. Otherwise keep the requested duration in seconds. */
static bool se_soft_delete(femu_slice_t key, const femu_json_val_t *v, femu_st_bucket_conf_t *conf) {
  if (!se_is(key, "softDeletePolicy")) return false;
  if (v->kind != FEMU_JSON_OBJECT || v->u.object_val.count != 1U) return false;
  const femu_json_val_t *r = femu_json_object_get(v, femu_slice_from_cstr("retentionDurationSeconds"));
  if (r == NULL) return false;
  femu_slice_t text = r->kind == FEMU_JSON_STRING ? r->u.str_val : femu_slice_from_cstr("");
  uint64_t n = 0U;
  if (!femu_storage_zero_retention((uint32_t)r->kind, r->kind == FEMU_JSON_INT64 ? r->u.int64_val : 1, text.ptr, text.len)) {
    if (r->kind == FEMU_JSON_INT64 && r->u.int64_val > 0) n = (uint64_t)r->u.int64_val;
    else if (!femu_svc_parse_u64_strict(text, &n)) return false;
    if (!femu_storage_retention_period(n)) return false;
  }
  conf->retention_seconds = n;
  conf->soft_time = conf->updated;
  return true;
}

/* Preserve millisecond ordering even when the virtual clock is frozen. */
static bool se_bucket_timestamp(se_ctx_t *c, femu_st_bucket_conf_t *conf, bool create) {
  if (!create && !conf->created.len) conf->created = femu_slice_from_cstr(k_bucket_epoch);
  if (!conf->updated.len) conf->updated = conf->created;
  char stamp[40];
  se_time_ms(se_now_rfc3339(c), stamp);
  femu_i128_t previous, next;
  if (conf->updated.len && femu_parse_rfc3339(conf->updated, &previous, NULL) == FEMU_CLOCK_OK &&
      femu_i128_checked_add(previous, femu_i128_from_sec_nanos(0, 1000000U), &next) && femu_i128_cmp(next, c->now) > 0) {
    char full[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(next, true, full, NULL) != FEMU_CLOCK_OK) return false;
    se_time_ms(femu_slice_from_cstr(full), stamp);
  }
  conf->updated = femu_svc_arena_dup(c->arena, femu_slice_from_cstr(stamp));
  if (!conf->updated.ptr) return false;
  if (!conf->created.len) conf->created = conf->updated;
  if (!conf->soft_time.len) conf->soft_time = conf->created;
  return true;
}

static bool se_bucket_placement(se_ctx_t *c, femu_slice_t key, const femu_json_val_t *value,
                                femu_st_bucket_conf_t *conf, bool create) {
  if (se_is(key, "defaultEventBasedHold")) {
    if (value->kind != FEMU_JSON_BOOL) return false;
    conf->default_hold = value->u.bool_val;
    return true;
  }
  if (se_is(key, "website")) {
    if (value->kind != FEMU_JSON_NULL && value->kind != FEMU_JSON_OBJECT)
      return false;
    conf->website = value->kind == FEMU_JSON_NULL ? NULL : value;
    return true;
  }
  if (se_is(key, "lifecycle") && value->kind == FEMU_JSON_NULL) {
    conf->lifecycle = NULL;
    return true;
  }
  if (se_is(key, "retentionPolicy")) {
    if (value->kind == FEMU_JSON_NULL) {
      conf->retention_time = conf->retention_period = (femu_slice_t){0};
      return true;
    }
    const femu_json_val_t *period = femu_json_object_get(value, femu_slice_from_cstr("retentionPeriod"));
    uint64_t seconds;
    if (period && period->kind == FEMU_JSON_INT64 && period->u.int64_val >= 0) seconds = (uint64_t)period->u.int64_val;
    else if (!period || period->kind != FEMU_JSON_STRING || !femu_svc_parse_u64_strict(period->u.str_val, &seconds))
      return false;
    conf->retention_period = se_fmt(c, "%" PRIu64, seconds);
    if (!conf->retention_period.len) return false;
    conf->retention_time = conf->updated;
    return true;
  }
  if (se_is(key, "lifecycle") && value->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *rules = femu_json_object_get(value, femu_slice_from_cstr("rule"));
    bool array = rules != NULL && rules->kind == FEMU_JSON_ARRAY;
    bool empty = femu_storage_empty_lifecycle(value->u.object_val.count, array, array ? rules->u.array_val.count : 0U);
    if (!empty) {
      if (!array || !rules->u.array_val.count) return false;
      for (size_t i = 0; i < rules->u.array_val.count; ++i) {
        const femu_json_val_t *rule = &rules->u.array_val.items[i];
        const femu_json_val_t *action = femu_json_object_get(rule, femu_slice_from_cstr("action"));
        const femu_json_val_t *type = femu_json_object_get(action, femu_slice_from_cstr("type"));
        const femu_json_val_t *condition = femu_json_object_get(rule, femu_slice_from_cstr("condition"));
        if (!femu_storage_lifecycle_rule(value->u.object_val.count, array, type && type->kind == FEMU_JSON_STRING,
                                         condition && condition->kind == FEMU_JSON_OBJECT)) return false;
      }
    }
    conf->lifecycle = empty ? NULL : value;
    return true;
  }
  if (!create && !se_is(key, "storageClass")) return false;
  if (value->kind != FEMU_JSON_STRING || !femu_storage_place_word(value->u.str_val.ptr, value->u.str_val.len)) return false;
  if (se_is(key, "locationType")) return true;
  femu_slice_t *slot = se_is(key, "location") ? &conf->location : se_is(key, "storageClass") ? &conf->storage_class : NULL;
  if (slot == NULL) return false;
  uint8_t *copy = (uint8_t *)femu_arena_alloc(c->arena, value->u.str_val.len);
  if (copy == NULL) return false;
  femu_storage_place_copy(value->u.str_val.ptr, value->u.str_val.len, copy);
  if (slot == &conf->location && femu_storage_location_type(copy, value->u.str_val.len) == 0U &&
      !femu_storage_region_form(copy, value->u.str_val.len)) return false;
  *slot = femu_slice_from_bytes(copy, value->u.str_val.len);
  if (slot == &conf->storage_class &&
      !femu_storage_bucket_class(se_is(*slot, "STANDARD"), se_is(*slot, "NEARLINE"), se_is(*slot, "COLDLINE"),
                                 se_is(*slot, "ARCHIVE"), se_is(*slot, "MULTI_REGIONAL"), se_is(*slot, "REGIONAL"),
                                 se_is(*slot, "DURABLE_REDUCED_AVAILABILITY"))) return false;
  return true;
}

/* Bucket collection POST and single-resource GET, PATCH, PUT and DELETE. */
static bool se_gcs_bucket(se_ctx_t *c, femu_slice_t bucket, bool create) {
  if (create) {
    const femu_json_val_t *doc = NULL;
    if (c->req->body.len == 0U || !se_parse_metadata_json(c, c->req->body, false, &doc)) return se_gcs_parse_error(c, true);
    const femu_json_val_t *name =
        doc->kind == FEMU_JSON_OBJECT ? femu_json_object_get(doc, femu_slice_from_cstr("name")) : NULL;
    if (name == NULL || name->kind != FEMU_JSON_STRING) return se_gcs_err(c, 400U, femu_slice_from_cstr("Required"), "required");
    bucket = name->u.str_val;
  }
  femu_slice_t method = c->req->method;
  bool patch = se_is(method, "PATCH");
  if (!se_names_ok(c, bucket, NULL)) return true;
  uint32_t operation = femu_storage_bucket_operation(create, se_bucket_exists(c, bucket), se_is(method, "DELETE"), patch);
  if (operation == 4U) {
    return se_gcs_err(c, 409U, femu_slice_from_cstr("Your previous request to create the named bucket succeeded and you already own it."),
                      "conflict");
  }
  if (operation == 0U) {
    return se_gcs_err(c, 404U, femu_slice_from_cstr("The specified bucket does not exist."), "notFound");
  }
  if (operation == 1U) {
    /* Removing a configuration never hides a default or a declared bucket. */
    if (se_bucket_has_objects(c, bucket)) {
      return se_gcs_err(c, 409U, femu_slice_from_cstr("The bucket you tried to delete is not empty."), "conflict");
    }
    femu_slice_t key;
    if (!femu_st_bucket_conf_key(bucket, c->arena, &key)) return se_oom(c);
    (void)femu_btree_remove(&c->svc->storage_store, key, NULL);
    se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, bucket, &conf) || (operation == 2U && !se_bucket_timestamp(c, &conf, create))) return se_oom(c);
  if (operation == 2U) {
    const femu_json_val_t *doc = NULL;
    if (!se_parse_body_json(c, c->req->body, &doc)) return se_gcs_parse_error(c, true);
    if (doc->kind != FEMU_JSON_OBJECT) {
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid JSON payload"), "invalid");
    }
    const femu_json_val_t *iam = femu_json_object_get(doc, femu_slice_from_cstr("iamConfiguration"));
    const femu_json_val_t *pap = femu_json_object_get(iam, femu_slice_from_cstr("publicAccessPrevention"));
    if (pap) {
      if (pap->kind != FEMU_JSON_STRING || !femu_storage_pap_valid(pap->u.str_val.ptr, pap->u.str_val.len))
        return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid publicAccessPrevention"), "invalid");
      conf.public_access_prevention = pap->u.str_val;
    }
    int versioning = -1, uniform = create ? 0 : -1;
    for (size_t i = 0U; i < doc->u.object_val.count; i++) {
      femu_slice_t key = doc->u.object_val.members[i].key;
      const femu_json_val_t *value = doc->u.object_val.members[i].value;
      if (se_is(key, "cors")) {
        static const femu_json_val_t empty = {.kind = FEMU_JSON_ARRAY};
        conf.cors = value->kind == FEMU_JSON_NULL ? &empty : value;
        femu_storage_bucket_cors_t parsed = {0};
        char error[256];
        if (!femu_storage_parse_cors(c->arena, conf.cors, &parsed, error, sizeof(error))) {
          if (c->arena->allocation_failed) return se_oom(c);
          return se_gcs_err(c, 400U, se_fmt(c, "Invalid cors: %s", error), "invalid");
        }
        continue;
      }
      bool placement = se_bucket_placement(c, key, value, &conf, create);
      if (c->arena->allocation_failed) return se_oom(c);
      bool same = value->kind == FEMU_JSON_STRING && femu_slice_eq(value->u.str_val, bucket);
      bool retention = (create || c->strict) && se_soft_delete(key, value, &conf);
      uint32_t field = femu_storage_bucket_field(c->strict, create, se_is(key, "labels"), se_is(key, "iamConfiguration"),
                                                placement, retention, se_is(key, "name"), same, se_is(key, "versioning"));
      if (field == 1U) {
        if (!se_label_changes(c, value, patch, &conf)) {
          return se_gcs_err(c, 400U, femu_slice_from_cstr("labels must be an object of strings"), "invalid");
        }
        continue;
      }
      if (pap && value == iam && field != 2U && value->u.object_val.count == 1U) continue;
      if (field == 2U) {
        const femu_json_val_t *u = femu_json_object_get(value, femu_slice_from_cstr("uniformBucketLevelAccess"));
        const femu_json_val_t *bpo = femu_json_object_get(value, femu_slice_from_cstr("bucketPolicyOnly"));
        size_t known = (size_t)(pap != NULL) + (size_t)(u != NULL) + (size_t)(bpo != NULL);
        if (value->kind == FEMU_JSON_OBJECT && value->u.object_val.count != known)
          return se_gcs_err(c, 400U, femu_slice_from_cstr("Unsupported iamConfiguration field"), "invalid");
        if (pap && u == NULL) continue;
        const femu_json_val_t *e = femu_json_object_get(u, femu_slice_from_cstr("enabled"));
        bool boolean = e != NULL && e->kind == FEMU_JSON_BOOL;
        uniform = femu_storage_bucket_enabled(false, boolean, boolean && e->u.bool_val, 0U);
        if (uniform < 0) {
          return se_gcs_err(c, 400U, femu_slice_from_cstr("uniformBucketLevelAccess must have a boolean enabled"),
                            "invalid");
        }
        continue;
      }
      if (field == 3U) continue;
      if (field == 5U) {
        return se_gcs_err(c, 400U, se_fmt(c, "bucket name must be %.*s", (int)bucket.len, (const char *)bucket.ptr), "invalid");
      }
      if (field == 0U) {
        if (create && value->kind == FEMU_JSON_NULL && !se_is(key, "location") && !se_is(key, "locationType") &&
            !se_is(key, "storageClass") && !se_is(key, "softDeletePolicy")) {
          continue;
        }
        FEMU_TRIAGE_NOTE(!c->strict && patch && se_is(key, "softDeletePolicy"), &c->svc->strict_divergences, storage_soft_delete, FEMU_NOTE_DELETE,
                         "note: storage: emulator refused PATCH softDeletePolicy (400). Use --profile strict.\n");
        return se_gcs_err(c, 400U, se_fmt(c, "unsupported bucket field: %.*s", (int)key.len, (const char *)key.ptr),
                          "invalid");
      }
      const femu_json_val_t *enabled =
          value->kind == FEMU_JSON_OBJECT ? femu_json_object_get(value, femu_slice_from_cstr("enabled")) : NULL;
      bool boolean = enabled != NULL && enabled->kind == FEMU_JSON_BOOL;
      versioning = femu_storage_bucket_enabled(true, boolean, boolean && enabled->u.bool_val,
                                              boolean ? value->u.object_val.count : 0U);
      if (versioning < 0) {
        return se_gcs_err(c, 400U, femu_slice_from_cstr("versioning must be an object with a boolean enabled"),
                          "invalid");
      }
    }
    bool was_uniform = conf.uniform_access > 0;
    conf.metageneration = femu_storage_bucket_patch(c->strict, patch, conf.metageneration, conf.versioning, conf.uniform_access,
                                                  versioning, uniform, &conf.versioning, &conf.uniform_access);
    conf.ubla_enabled_at_ms = femu_storage_ubla_time(was_uniform, conf.uniform_access > 0, conf.has_ubla_enabled_at_ms,
                                                    conf.ubla_enabled_at_ms, (int64_t)(femu_i128_to_native(c->now) / 1000000),
                                                    &conf.has_ubla_enabled_at_ms);
    femu_slice_t key, stored;
    if (!femu_st_bucket_conf_key(bucket, c->arena, &key) || !femu_st_bucket_conf_write(&conf, c->arena, &stored) ||
        femu_btree_upsert(&c->svc->storage_store, key, stored, NULL) != FEMU_STORE_OK) return se_oom(c);
  }
  femu_slice_t json;
  if (!se_bucket_resource_json(c, bucket, &conf, &json)) return se_oom(c);
  return se_reply_json(c, 200U, json);
}
