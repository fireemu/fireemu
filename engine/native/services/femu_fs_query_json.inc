/* --- Query-String & REST StructuredQuery / Commit Parsers --- */

#define FS_DECODE_EMPTY_PATH "Invalid empty property path string."
#define FS_DECODE_NEAREST_LIMIT "FindNearest.limit must be a positive integer of no more than 1000"

_Static_assert(FEMU_JSON_INT64 == 2 && FEMU_JSON_STRING == 4, "JSON operator tags");
_Static_assert(FEMU_AGG_COUNT == 1 && FEMU_AGG_SUM == 2 && FEMU_AGG_AVG == 3, "Aggregation tags");
_Static_assert(FEMU_DIST_UNSPECIFIED == 0 && FEMU_DIST_EUCLIDEAN == 1 && FEMU_DIST_COSINE == 2 && FEMU_DIST_DOT_PRODUCT == 3, "Distance tags");

/* Keep the wire defaults until the target decoder applies the semantic checks. */
typedef struct {
  const femu_json_val_t *path;
  int64_t op;
  bool has_value;
  femu_value_t value;
} fs_rq_simple_filter_t;

static const femu_json_val_t *fs_rest_member(const femu_json_val_t *object, const char *json, const char *proto, bool strict);
static const char *fs_rq_unary_filter(const femu_json_val_t *filter, bool strict, fs_rq_simple_filter_t *out);

typedef struct {
  const char *name;
  int64_t number;
} fs_tc_enum_value_t;

typedef struct {
  const char *type_url;
  const fs_tc_enum_value_t *values;
  size_t count;
} fs_tc_enum_t;

static const fs_tc_enum_value_t kFsFieldOperatorValues[] = {
    {"OPERATOR_UNSPECIFIED", 0}, {"LESS_THAN", 1}, {"LESS_THAN_OR_EQUAL", 2}, {"GREATER_THAN", 3},
    {"GREATER_THAN_OR_EQUAL", 4}, {"EQUAL", 5}, {"NOT_EQUAL", 6}, {"ARRAY_CONTAINS", 7},
    {"IN", 8}, {"ARRAY_CONTAINS_ANY", 9}, {"NOT_IN", 10}};
static const fs_tc_enum_t kFsFieldOperator;
static const fs_tc_enum_value_t *fs_tc_named_value(const fs_tc_enum_t *e, femu_slice_t text, bool fold);

static bool parse_json_filter(const femu_json_val_t *jf,
                              bool strict,
                              femu_arena_t *arena,
                              uint32_t depth,
                              femu_query_filter_t *out) {
  if (!femu_fs_filter_depth(jf != NULL && jf->kind == FEMU_JSON_OBJECT, depth)) return false;
  memset(out, 0, sizeof(*out));

  const femu_json_val_t *jff = femu_json_object_get(jf, femu_slice_from_cstr("fieldFilter"));
  if (jff != NULL && jff->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jfield = femu_json_object_get(jff, femu_slice_from_cstr("field"));
    const femu_json_val_t *jop = femu_json_object_get(jff, femu_slice_from_cstr("op"));
    const femu_json_val_t *jval = femu_json_object_get(jff, femu_slice_from_cstr("value"));
    bool text = jop != NULL && jop->kind == FEMU_JSON_STRING;
    const fs_tc_enum_value_t *op = text ? fs_tc_named_value(&kFsFieldOperator, jop->u.str_val, strict) : NULL;
    bool integer = jop != NULL && jop->kind == FEMU_JSON_INT64;
    uint32_t numbered = femu_fs_enum_operator(integer, integer ? jop->u.int64_val : 0, FEMU_QOP_NOT_IN);
    if (numbered != 0U) op = &kFsFieldOperatorValues[numbered];
    bool unspecified = op ? op->number == 0 : jop != NULL && fs_json_enum_unspecified(jop->kind,
        text && femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("OPERATOR_UNSPECIFIED")));
    uint32_t problem = femu_fs_filter_problem(jfield != NULL, jfield != NULL && jfield->kind == FEMU_JSON_OBJECT,
                                               jop != NULL, unspecified, text || op != NULL, jval != NULL);
    if (problem == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
    if (problem == 2U) return false;
    if (problem == 3U) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown FieldFilter operator.");
    if (problem == 4U) return femu_svc_request_refuse(&s_fs_decode_detail, "Cannot convert firestore.v1.Value with type unset.");
    const femu_json_val_t *jfp = femu_json_object_get(jfield, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;

    if (!op || op->number == 0) return false;
    out->fop = (femu_query_fop_t)op->number;

    if (!femu_fs_json_to_value(jval, arena, &out->value) ||
        !fs_query_map_size_valid(jfp->u.str_val, &out->value, arena)) return false;
    out->kind = FEMU_FILTER_FIELD;
    out->field_path = femu_svc_arena_dup(arena, jfp->u.str_val);
    if (strict && femu_slice_eq(out->field_path, femu_slice_from_cstr("`__name__`")))
      out->field_path = femu_slice_from_cstr("__name__");
    return true;
  }

  const femu_json_val_t *juf = fs_rest_member(jf, "unaryFilter", "unary_filter", strict);
  if (juf != NULL) {
    fs_rq_simple_filter_t decoded;
    const char *refusal = fs_rq_unary_filter(juf, strict, &decoded);
    if (refusal) return femu_svc_request_refuse(&s_fs_decode_detail, refusal);
    femu_slice_t path = decoded.path ? decoded.path->u.str_val : femu_slice_from_cstr("");
    uint32_t decision = femu_listen_unary_operator(decoded.path != NULL, fs_field_path_is_valid(path), (uint64_t)decoded.op);
    if (decision == FEMU_FILTER_NO_OPERAND) return femu_svc_request_refuse(&s_fs_decode_detail, "Unsupported UnaryFilter operand type (non-FIELD).");
    if (decision == FEMU_FILTER_NO_PATH) return femu_svc_request_refuse(&s_fs_decode_detail, fs_field_path_refusal(arena, path));
    if (decision == FEMU_FILTER_BAD_OPERATOR) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown UnaryFilter operator.");
    out->kind = FEMU_FILTER_UNARY;
    out->uop = (femu_query_uop_t)decoded.op;
    out->field_path = femu_svc_arena_dup(arena, path);
    return true;
  }

  const femu_json_val_t *jcf = femu_json_object_get(jf, femu_slice_from_cstr("compositeFilter"));
  if (jcf != NULL && jcf->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jop = femu_json_object_get(jcf, femu_slice_from_cstr("op"));
    const femu_json_val_t *jarr = femu_json_object_get(jcf, femu_slice_from_cstr("filters"));
    bool text = jop != NULL && jop->kind == FEMU_JSON_STRING;
    /* `CompositeFilter.Operator`: 1 AND, 2 OR. */
    bool integer = jop != NULL && jop->kind == FEMU_JSON_INT64;
    uint32_t numbered = femu_fs_enum_operator(integer, integer ? jop->u.int64_val : 0, 2U);
    bool unspecified = jop != NULL && numbered == 0U && fs_json_enum_unspecified(jop->kind,
        text && femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("OPERATOR_UNSPECIFIED")));
    uint32_t problem = femu_fs_composite_problem(jop != NULL, unspecified, text || numbered != 0U, jarr != NULL && jarr->kind == FEMU_JSON_ARRAY);
    if (problem == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, "Unsupported CompositeFilter operator.");
    if (problem != 0U) return false;
    if (numbered == 1U || (text && femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("AND")))) out->kind = FEMU_FILTER_AND;
    else if (numbered == 2U || (text && femu_slice_eq(jop->u.str_val, femu_slice_from_cstr("OR")))) out->kind = FEMU_FILTER_OR;
    else return false;
    size_t cnt = jarr->u.array_val.count;
    femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_query_filter_t));
    if (subs == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      if (!parse_json_filter(&jarr->u.array_val.items[i], strict, arena, depth + 1U, &subs[i])) return false;
    }
    out->subfilters = subs;
    out->sub_count = cnt;
    return true;
  }

  if (jff == NULL && jcf == NULL) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown Filter type.");
  return false;
}

static bool parse_json_cursor(const femu_json_val_t *jc,
                              bool default_before,
                              femu_arena_t *arena,
                              femu_query_cursor_t *out) {
  if (jc == NULL || jc->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jvals = femu_json_object_get(jc, femu_slice_from_cstr("values"));
  const femu_json_val_t *jbef = femu_json_object_get(jc, femu_slice_from_cstr("before"));
  if (jvals != NULL && jvals->kind != FEMU_JSON_ARRAY) return false;
  size_t cnt = jvals ? jvals->u.array_val.count : 0U;
  femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_value_t));
  if (vs == NULL) return false;
  for (size_t i = 0U; i < cnt; i++) {
    if (!femu_fs_json_to_value(&jvals->u.array_val.items[i], arena, &vs[i])) return false;
  }
  out->present = true;
  bool boolean = jbef != NULL && jbef->kind == FEMU_JSON_BOOL;
  out->before = femu_fs_cursor_before(boolean, boolean && jbef->u.bool_val, default_before);
  out->values = vs;
  out->value_count = cnt;
  return true;
}

static bool fs_rust_parse_int(femu_slice_t text, bool wide, int64_t *out);

/* A query's `offset` / `limit` as the reference reads it (`rest/json.rs` int32): a number, its
 * decimal text, or `{"value": ...}` of either. Absent and null are no value (`*present` false). */
static bool fs_json_query_count(const femu_json_val_t *v, bool *present, int64_t *out) {
  *present = false;
  *out = 0LL;
  while (v != NULL && v->kind == FEMU_JSON_OBJECT) v = femu_json_object_get(v, femu_slice_from_cstr("value"));
  uint32_t source = femu_fs_query_count_source(v != NULL, v != NULL && v->kind == FEMU_JSON_NULL,
                                               v != NULL && v->kind == FEMU_JSON_INT64, v != NULL && v->kind == FEMU_JSON_STRING);
  if (source == 0U) return true;
  *present = true;
  if (source == 1U) {
    *out = v->u.int64_val;
    return true;
  }
  return source == 2U && fs_rust_parse_int(v->u.str_val, false, out);
}

typedef struct {
  int64_t offset;
  int64_t limit;
  bool has_limit;
} fs_rest_query_counts_t;

static bool parse_json_structured_query(const femu_json_val_t *jsq,
                                        bool strict,
                                        femu_slice_t parent_rel,
                                        femu_arena_t *arena,
                                        const fs_rest_query_counts_t *strict_counts,
                                        femu_structured_query_t *out) {
  if (jsq == NULL || jsq->kind != FEMU_JSON_OBJECT) return false;
  memset(out, 0, sizeof(*out));
  out->parent_doc = parent_rel;

  const femu_json_val_t *jfrom = femu_json_object_get(jsq, femu_slice_from_cstr("from"));
  if (jfrom != NULL && !(jfrom->kind == FEMU_JSON_ARRAY && jfrom->u.array_val.count == 0U)) {
    if (jfrom->kind == FEMU_JSON_ARRAY && femu_fs_query_cardinality_error(false, jfrom->u.array_val.count))
      return femu_svc_request_refuse(&s_fs_decode_detail, "StructuredQuery.from cannot have more than one collection selector.");
    if (jfrom->kind != FEMU_JSON_ARRAY || jfrom->u.array_val.count != 1U ||
        jfrom->u.array_val.items[0].kind != FEMU_JSON_OBJECT) {
      return false;
    }
    const femu_json_val_t *jf0 = &jfrom->u.array_val.items[0];
    const femu_json_val_t *jcid = femu_json_object_get(jf0, femu_slice_from_cstr("collectionId"));
    const femu_json_val_t *jall = femu_json_object_get(jf0, femu_slice_from_cstr("allDescendants"));
    if (jcid != NULL && jcid->kind == FEMU_JSON_STRING) {
      out->collection_id = femu_svc_arena_dup(arena, jcid->u.str_val);
    }
    if (jall != NULL && jall->kind == FEMU_JSON_BOOL) {
      out->all_descendants = jall->u.bool_val;
    }
  }

  const femu_json_val_t *jwhere = femu_json_object_get(jsq, femu_slice_from_cstr("where"));
  if (jwhere != NULL) {
    femu_query_filter_t *wf = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
    if (wf == NULL || !parse_json_filter(jwhere, strict, arena, 0U, wf)) return false;
    out->where = wf;
  }

  const femu_json_val_t *jord = femu_json_object_get(jsq, femu_slice_from_cstr("orderBy"));
  if (jord != NULL) {
    if (jord->kind != FEMU_JSON_ARRAY) return false; /* no bound on the clause count, as `rest/json.rs` */
    size_t cnt = jord->u.array_val.count;
    femu_query_order_t *ords = (femu_query_order_t *)femu_arena_alloc(arena, (cnt == 0U ? 1U : cnt) * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      const femu_json_val_t *oi = &jord->u.array_val.items[i];
      if (oi->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jf = femu_json_object_get(oi, femu_slice_from_cstr("field"));
      const femu_json_val_t *jd = femu_json_object_get(oi, femu_slice_from_cstr("direction"));
      if (jf == NULL) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
      if (jf->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jfp = femu_json_object_get(jf, femu_slice_from_cstr("fieldPath"));
      if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
      ords[i].field_path = femu_svc_arena_dup(arena, jfp->u.str_val);
      /* `DESCENDING`, or its enum number 2 (`rest/json.rs`: `Some(2) => Descending`). */
      bool numeric = jd != NULL && jd->kind == FEMU_JSON_INT64;
      bool descending = jd != NULL && jd->kind == FEMU_JSON_STRING && femu_slice_eq(jd->u.str_val, femu_slice_from_cstr("DESCENDING"));
      ords[i].descending = femu_fs_order_descending(descending, numeric, numeric ? jd->u.int64_val : 0LL);
    }
    out->order_by = ords;
    out->order_count = cnt;
  }

  const femu_json_val_t *jstart = femu_json_object_get(jsq, femu_slice_from_cstr("startAt"));
  if (jstart != NULL && !parse_json_cursor(jstart, false, arena, &out->start_at)) return false;

  const femu_json_val_t *jend = femu_json_object_get(jsq, femu_slice_from_cstr("endAt"));
  if (jend != NULL && !parse_json_cursor(jend, false, arena, &out->end_at)) return false;

  bool count_present = false;
  int64_t count = 0LL;
  if (strict_counts != NULL) {
    count = strict_counts->offset;
  } else if (!fs_json_query_count(femu_json_object_get(jsq, femu_slice_from_cstr("offset")), &count_present, &count)) {
    return false;
  }
  uint32_t narrowed;
  if (!femu_fs_query_count_value(count, &narrowed)) return femu_svc_request_refuse(&s_fs_decode_detail, kFsNegativeOffset);
  out->offset = narrowed;

  if (strict_counts != NULL) {
    count = strict_counts->limit;
    count_present = strict_counts->has_limit;
  } else if (!fs_json_query_count(femu_json_object_get(jsq, femu_slice_from_cstr("limit")), &count_present, &count)) {
    return false;
  }
  if (!femu_fs_query_count_value(count, &narrowed)) return femu_svc_request_refuse(&s_fs_decode_detail, kFsNegativeLimit);
  if (count_present) {
    out->has_limit = true;
    out->limit = narrowed;
  }

  const femu_json_val_t *jsel = femu_json_object_get(jsq, femu_slice_from_cstr("select"));
  if (jsel != NULL && jsel->kind == FEMU_JSON_OBJECT) {
    out->select_present = true;
    const femu_json_val_t *jfs = femu_json_object_get(jsel, femu_slice_from_cstr("fields"));
    if (jfs != NULL && jfs->kind == FEMU_JSON_ARRAY && jfs->u.array_val.count > 0U) {
      size_t cnt = jfs->u.array_val.count;
      femu_slice_t *fps = (femu_slice_t *)femu_arena_alloc(arena, cnt * sizeof(femu_slice_t));
      if (fps == NULL) return false;
      for (size_t i = 0U; i < cnt; i++) {
        const femu_json_val_t *fi = &jfs->u.array_val.items[i];
        if (fi->kind != FEMU_JSON_OBJECT) return false;
        const femu_json_val_t *jfp = femu_json_object_get(fi, femu_slice_from_cstr("fieldPath"));
        if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) return false;
        fps[i] = femu_svc_arena_dup(arena, jfp->u.str_val);
      }
      out->select_mask.field_paths = fps;
      out->select_mask.count = cnt;
    }
  }

  const femu_json_val_t *jfn = femu_json_object_get(jsq, femu_slice_from_cstr("findNearest"));
  if (jfn != NULL) {
    if (jfn->kind != FEMU_JSON_OBJECT) return false;
    if (strict) {
      if (out->has_limit) return femu_svc_request_refuse(&s_fs_decode_detail, "A query limit cannot be used with FindNearest");
      if (out->offset) return femu_svc_request_refuse(&s_fs_decode_detail, "A query offset cannot be used with FindNearest");
      if (jstart || jend) return femu_svc_request_refuse(&s_fs_decode_detail, "A cursor cannot be used with FindNearest");
    }
    const femu_json_val_t *jvf = femu_json_object_get(jfn, femu_slice_from_cstr("vectorField"));
    const femu_json_val_t *jqv = femu_json_object_get(jfn, femu_slice_from_cstr("queryVector"));
    const femu_json_val_t *jdm = femu_json_object_get(jfn, femu_slice_from_cstr("distanceMeasure"));
    const femu_json_val_t *jflim = femu_json_object_get(jfn, femu_slice_from_cstr("limit"));
    /* Production's texts in the reference's order (`decode.rs` decode_find_nearest). */
    if (jvf != NULL && jvf->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jvfp = jvf != NULL ? femu_json_object_get(jvf, femu_slice_from_cstr("fieldPath")) : NULL;
    if (jvfp != NULL && jvfp->kind != FEMU_JSON_STRING) return false;
    if (jvfp == NULL || jvfp->u.str_val.len == 0U) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
    if (jqv == NULL) return femu_svc_request_refuse(&s_fs_decode_detail, "Cannot convert firestore.v1.Value with type unset.");
    femu_value_t qvec;
    if (!femu_fs_json_to_value(jqv, arena, &qvec)) return false;
    if (qvec.kind != FEMU_VAL_VECTOR) return femu_svc_request_refuse(&s_fs_decode_detail, "Query Value must be of type vector.");
    bool numeric = jdm != NULL && jdm->kind == FEMU_JSON_INT64;
    bool text = jdm != NULL && jdm->kind == FEMU_JSON_STRING;
    int64_t number = numeric ? jdm->u.int64_val : 0LL;
    bool unspecified = text && femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("DISTANCE_MEASURE_UNSPECIFIED"));
    uint32_t problem = femu_fs_nearest_problem(jdm != NULL, unspecified, numeric, number, jflim != NULL);
    if (problem == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, "Unknown Distance Measure.");
    if (problem == 2U) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_NEAREST_LIMIT);
    femu_distance_measure_t dm = (femu_distance_measure_t)femu_fs_wire_distance(
        numeric, number, text && femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("EUCLIDEAN")),
        text && femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("COSINE")),
        text && femu_slice_eq(jdm->u.str_val, femu_slice_from_cstr("DOT_PRODUCT")));
    if (dm == FEMU_DIST_UNSPECIFIED) return false;

    int64_t fn_lim = -1LL;
    if (jflim->kind == FEMU_JSON_INT64) fn_lim = jflim->u.int64_val;
    else if (jflim->kind == FEMU_JSON_STRING) {
      if (!femu_svc_request_integer(jflim->u.str_val.ptr, jflim->u.str_val.len, &fn_lim)) return false;
    } else if (jflim->kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jlv = femu_json_object_get(jflim, femu_slice_from_cstr("value"));
      if (jlv != NULL && jlv->kind == FEMU_JSON_INT64) fn_lim = jlv->u.int64_val;
      else if (jlv != NULL && jlv->kind == FEMU_JSON_STRING &&
               !femu_svc_request_integer(jlv->u.str_val.ptr, jlv->u.str_val.len, &fn_lim)) return false;
    }
    if (!femu_find_nearest_valid_limit(fn_lim)) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_NEAREST_LIMIT);

    out->find_nearest.present = true;
    out->find_nearest.vector_field = femu_svc_arena_dup(arena, jvfp->u.str_val);
    out->find_nearest.query_dims = qvec.u.vector_val.dims;
    out->find_nearest.query_dim_count = qvec.u.vector_val.count;
    out->find_nearest.measure = dm;
    out->find_nearest.limit = (uint32_t)fn_lim;

    const femu_json_val_t *jdrf = femu_json_object_get(jfn, femu_slice_from_cstr("distanceResultField"));
    if (jdrf != NULL) {
      if (jdrf->kind != FEMU_JSON_STRING) return false;
      out->find_nearest.distance_result_field = femu_svc_arena_dup(arena, jdrf->u.str_val);
    }
    const femu_json_val_t *jdth = femu_json_object_get(jfn, femu_slice_from_cstr("distanceThreshold"));
    if (jdth != NULL) {
      double dth = 0.0;
      if (jdth->kind == FEMU_JSON_DOUBLE) dth = jdth->u.double_val;
      else if (jdth->kind == FEMU_JSON_INT64) dth = (double)jdth->u.int64_val;
      else if (jdth->kind == FEMU_JSON_STRING) {
        if (!femu_parse_f64(jdth->u.str_val.ptr, jdth->u.str_val.len, &dth)) return false;
      } else if (jdth->kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jdv = femu_json_object_get(jdth, femu_slice_from_cstr("value"));
        if (jdv != NULL && jdv->kind == FEMU_JSON_DOUBLE) dth = jdv->u.double_val;
        else if (jdv != NULL && jdv->kind == FEMU_JSON_INT64) dth = (double)jdv->u.int64_val;
        else return false;
      } else {
        return false;
      }
      if (!strict && !isfinite(dth)) return false;
      out->find_nearest.has_distance_threshold = true;
      out->find_nearest.distance_threshold = dth;
    }
  }
  return true;
}

static bool parse_json_structured_aggregation_query(const femu_json_val_t *jsaq,
                                                    bool strict,
                                                    femu_slice_t parent_rel,
                                                    femu_arena_t *arena,
                                                    femu_structured_query_t *out_sq,
                                                    femu_aggregation_t *out_aggs,
                                                    size_t *out_agg_cnt) {
  if (jsaq == NULL || jsaq->kind != FEMU_JSON_OBJECT) return false;
  memset(out_sq, 0, sizeof(*out_sq));
  out_sq->parent_doc = parent_rel;
  *out_agg_cnt = 0U;

  const femu_json_val_t *jsq = femu_json_object_get(jsaq, femu_slice_from_cstr("structuredQuery"));
  if (jsq != NULL) {
    if (!parse_json_structured_query(jsq, strict, parent_rel, arena, NULL, out_sq)) return false;
  }
  const femu_json_val_t *jaggs = femu_json_object_get(jsaq, femu_slice_from_cstr("aggregations"));
  bool array = jaggs != NULL && jaggs->kind == FEMU_JSON_ARRAY;
  size_t acnt = array ? jaggs->u.array_val.count : 0U;
  uint32_t problem = femu_fs_aggregate_problem(jaggs != NULL, array, acnt);
  if (problem == 1U) return femu_svc_request_refuse(&s_fs_decode_detail, "Aggregations can not be empty.");
  if (problem != 0U) return false;
  for (size_t i = 0U; i < acnt; i++) {
    const femu_json_val_t *ai = &jaggs->u.array_val.items[i];
    if (ai->kind != FEMU_JSON_OBJECT) return false;
    memset(&out_aggs[i], 0, sizeof(out_aggs[i]));
    const femu_json_val_t *jal = femu_json_object_get(ai, femu_slice_from_cstr("alias"));
    if (jal != NULL) {
      if (jal->kind != FEMU_JSON_STRING) return false;
      if (strict && jal->u.str_val.len > FEMU_MAX_FIELD_NAME_BYTES)
        return femu_svc_request_refuse(&s_fs_decode_detail, "The property.name is longer than 1500 bytes.");
      if (strict && jal->u.str_val.len && femu_fs_reserved_name(jal->u.str_val.ptr, jal->u.str_val.len))
        return femu_svc_request_refuse(&s_fs_decode_detail, fs_fmt(arena, "The property.name \"%.*s\" is reserved.",
            (int)jal->u.str_val.len, (const char *)jal->u.str_val.ptr));
      out_aggs[i].alias = femu_svc_arena_dup(arena, jal->u.str_val);
    }
    const femu_json_val_t *jcnt = femu_json_object_get(ai, femu_slice_from_cstr("count"));
    const femu_json_val_t *jsum = femu_json_object_get(ai, femu_slice_from_cstr("sum"));
    const femu_json_val_t *javg = femu_json_object_get(ai, femu_slice_from_cstr("avg"));
    uint32_t operation = femu_fs_aggregate_kind(jcnt != NULL, jsum != NULL, javg != NULL);
    if (operation == 0U) return femu_svc_request_refuse(&s_fs_decode_detail, "Operator field in Aggregation is not set.");
    if (operation == FEMU_AGG_COUNT) {
      if (jcnt->kind != FEMU_JSON_OBJECT) return false;
      out_aggs[i].op = FEMU_AGG_COUNT;
      const femu_json_val_t *jup = femu_json_object_get(jcnt, femu_slice_from_cstr("upTo"));
      if (jup != NULL) {
        int64_t uv = -1LL;
        if (jup->kind == FEMU_JSON_INT64) uv = jup->u.int64_val;
        else if (jup->kind == FEMU_JSON_STRING) {
          if (!femu_svc_request_integer(jup->u.str_val.ptr, jup->u.str_val.len, &uv)) return false;
        } else if (jup->kind == FEMU_JSON_OBJECT) {
          const femu_json_val_t *jvv = femu_json_object_get(jup, femu_slice_from_cstr("value"));
          if (jvv != NULL && jvv->kind == FEMU_JSON_INT64) uv = jvv->u.int64_val;
          else if (jvv != NULL && jvv->kind == FEMU_JSON_STRING &&
                   !femu_svc_request_integer(jvv->u.str_val.ptr, jvv->u.str_val.len, &uv)) return false;
        }
        if (uv < 0LL) return femu_svc_request_refuse(&s_fs_decode_detail, kFsCountNegative);
        out_aggs[i].has_up_to = true;
        out_aggs[i].up_to = uv;
      }
    } else {
      const femu_json_val_t *jop_obj = operation == FEMU_AGG_SUM ? jsum : javg;
      if (jop_obj->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jf = femu_json_object_get(jop_obj, femu_slice_from_cstr("field"));
      if (jf == NULL) return femu_svc_request_refuse(&s_fs_decode_detail, FS_DECODE_EMPTY_PATH);
      if (jf->kind != FEMU_JSON_OBJECT) return false;
      const femu_json_val_t *jfp = femu_json_object_get(jf, femu_slice_from_cstr("fieldPath"));
      if (jfp == NULL || jfp->kind != FEMU_JSON_STRING || jfp->u.str_val.len == 0U) return false;
      out_aggs[i].op = (femu_agg_op_t)operation;
      out_aggs[i].field_path = femu_svc_arena_dup(arena, jfp->u.str_val);
    }
  }
  *out_agg_cnt = acnt;
  return true;
}
