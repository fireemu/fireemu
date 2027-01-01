/* --- REST query bodies as the reference reads them (`rest/json.rs` structured_query_from_json
 * and aggregation_query_from_json, `rest/mod.rs` query_parse_status, `rest/transcode.rs`) ---
 *
 * The reference parses a `:runQuery` / `:runAggregationQuery` body into its proto and refuses the
 * first member it cannot read, in its own words. Strict requests with unary filters first pass
 * through the schema checker. When the first parse refusal is an unknown field
 * filter operator, the emulator profile answers as production's JSON transcoder would instead:
 * every violation of the whole body against the request's proto schema, as a `BadRequest`. */

/* The reference parser's refusal of an operator name or number that names no
 * `FieldFilter.Operator`. */
static const char kFsUnknownFieldOperator[] = "unknown field filter operator";
/* A member the document value decoder refuses: answered with the generic text. */
static const char kFsQueryValueRefused[] = "Invalid argument";
static const char kFsQueryJsonRefused[] = "Invalid JSON value";
static const char kFsQueryOom[] = "Out of memory";

static const fs_tc_enum_value_t kFsCompositeOperatorValues[] = {{"OPERATOR_UNSPECIFIED", 0}, {"AND", 1}, {"OR", 2}};
static const fs_tc_enum_value_t kFsUnaryOperatorValues[] = {
    {"OPERATOR_UNSPECIFIED", 0}, {"IS_NAN", 2}, {"IS_NULL", 3}, {"IS_NOT_NAN", 4}, {"IS_NOT_NULL", 5}};
static const fs_tc_enum_value_t kFsDirectionValues[] = {{"DIRECTION_UNSPECIFIED", 0}, {"ASCENDING", 1}, {"DESCENDING", 2}};
static const fs_tc_enum_value_t kFsDistanceMeasureValues[] = {
    {"DISTANCE_MEASURE_UNSPECIFIED", 0}, {"EUCLIDEAN", 1}, {"COSINE", 2}, {"DOT_PRODUCT", 3}};
static const fs_tc_enum_value_t kFsNullValueValues[] = {{"NULL_VALUE", 0}};

#define FS_TC_ENUM(values, url) {url, values, sizeof(values) / sizeof(values[0])}
static const fs_tc_enum_t kFsFieldOperator =
    FS_TC_ENUM(kFsFieldOperatorValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator");
static const fs_tc_enum_t kFsCompositeOperator = FS_TC_ENUM(
    kFsCompositeOperatorValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.CompositeFilter.Operator");
static const fs_tc_enum_t kFsUnaryOperator =
    FS_TC_ENUM(kFsUnaryOperatorValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.UnaryFilter.Operator");
static const fs_tc_enum_value_t kFsConcurrencyValues[] = {
    {"CONCURRENCY_MODE_UNSPECIFIED", 0}, {"OPTIMISTIC", 1}, {"PESSIMISTIC", 2}};
static const fs_tc_enum_t kFsConcurrency =
    FS_TC_ENUM(kFsConcurrencyValues, "type.googleapis.com/google.firestore.v1.TransactionOptions.ConcurrencyMode");
static const fs_tc_enum_t kFsDirection =
    FS_TC_ENUM(kFsDirectionValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.Direction");
static const fs_tc_enum_t kFsDistanceMeasure = FS_TC_ENUM(
    kFsDistanceMeasureValues, "type.googleapis.com/google.firestore.v1.StructuredQuery.FindNearest.DistanceMeasure");
static const fs_tc_enum_t kFsNullValue = FS_TC_ENUM(kFsNullValueValues, "type.googleapis.com/google.protobuf.NullValue");
#undef FS_TC_ENUM

/* The JSON transcoder folds ASCII case. The request parser otherwise requires an exact match. */
static const fs_tc_enum_value_t *fs_tc_named_value(const fs_tc_enum_t *e, femu_slice_t text, bool fold) {
  for (size_t i = 0U; i < e->count; i++) {
    const char *name = e->values[i].name;
    size_t length = strlen(name);
    if (text.len == 0U ? length == 0U : femu_fs_qinput_name(text.ptr, text.len, (const uint8_t *)name, length, fold)) {
      return &e->values[i];
    }
  }
  return NULL;
}

static const femu_json_val_t *fs_jget(const femu_json_val_t *v, const char *key) {
  return femu_json_object_get(v, femu_slice_from_cstr(key));
}

#include "femu_fs_query_null.h"

/* Rust's `str::parse` of a signed integer: an optional sign, then at least one ASCII digit, within the range of `i64`
 * when `wide`, else of `i32`. `*out` is written only on success. */
static bool fs_rust_parse_int(femu_slice_t text, bool wide, int64_t *out) {
  uint64_t negative, positive;
  femu_fs_query_limits(wide, &negative, &positive);
  int64_t value;
  if (!femu_fs_parse_int(text.ptr, text.len, negative, positive, &value)) return false;
  *out = value;
  return true;
}


/* --- The reference parser's order and texts --- */

static const char *fs_rq_field_reference(const femu_json_val_t *v) {
  const femu_json_val_t *path = fs_jget(v, "fieldPath");
  return femu_fs_query_path(v != NULL, path ? path->kind : FEMU_FS_Q_MISSING) ? NULL : "field.fieldPath is required";
}

static const char *fs_rq_decode_value(const femu_json_val_t *v, femu_arena_t *arena, femu_value_t *decoded) {
  bool oom = false;
  if (json_to_value_depth(v, arena, 0U, decoded, &oom, false) && fs_value_timestamps_in_range(decoded, 0U)) return NULL;
  const char *parse_error = oom ? NULL : fs_json_value_problem_ex(v, NULL, arena, &oom, NULL);
  uint32_t error = femu_fs_query_value_error(oom, parse_error != NULL, s_fs_map_detail != NULL);
  if (error == FEMU_FS_Q_OOM) return kFsQueryOom;
  if (error == FEMU_FS_Q_JSON) {
    s_fs_map_detail = parse_error;
    return kFsQueryJsonRefused;
  }
  return error == FEMU_FS_Q_DETAIL ? s_fs_map_detail : kFsQueryValueRefused;
}

/* `int32`: a number, a decimal string, or `{"value": n}`; absent and null are no value. */
static const char *fs_rq_int32(const femu_json_val_t *v, const char *refusal) {
  while (v != NULL && v->kind == FEMU_JSON_OBJECT) v = fs_jget(v, "value");
  uint32_t kind = v ? v->kind : FEMU_FS_Q_MISSING;
  uint32_t action = femu_fs_query_integer(kind, kind == FEMU_JSON_INT64 ? v->u.int64_val : 0, false);
  int64_t n;
  if (action == FEMU_FS_Q_PARSE) return fs_rust_parse_int(v->u.str_val, false, &n) ? NULL : refusal;
  return action == FEMU_FS_Q_ACCEPT ? NULL : refusal;
}

static const char *fs_rq_cursor(const femu_json_val_t *v, femu_arena_t *arena) {
  if (fs_jnull(v)) return NULL;
  const femu_json_val_t *values = fs_jget(v, "values");
  uint32_t shape = femu_fs_query_items(v->kind, true, values ? values->kind : FEMU_FS_Q_MISSING);
  if (shape == FEMU_FS_Q_BAD_OUTER) return "cursor must be an object";
  if (shape == FEMU_FS_Q_BAD_INNER) return "cursor.values must be an array";
  if (shape == FEMU_FS_Q_ITEMS) {
    for (size_t i = 0U; i < values->u.array_val.count; i++) {
      femu_value_t decoded;
      const char *refusal = fs_rq_decode_value(&values->u.array_val.items[i], arena, &decoded);
      if (refusal != NULL) return refusal;
    }
  }
  const femu_json_val_t *before = fs_jget(v, "before");
  if (!femu_fs_query_optional(before ? before->kind : FEMU_FS_Q_MISSING, FEMU_FS_Q_BOOL, true)) return "cursor.before must be a boolean";
  return NULL;
}

/* An enum member read as the reference reads `op`: a known name, or a number within int32. */
static const char *fs_rq_enum_number(const femu_json_val_t *v,
                                     const fs_tc_enum_t *e,
                                     const char *unknown_name,
                                     const char *wrong_type,
                                     bool field,
                                     bool fold,
                                     int64_t *number) {
  uint32_t kind = v ? v->kind : FEMU_FS_Q_MISSING;
  int64_t value = kind == FEMU_JSON_INT64 ? v->u.int64_val : 0;
  uint32_t action = femu_fs_query_enum(kind, value, field);
  if (action == FEMU_FS_Q_ENUM_UNKNOWN) return unknown_name;
  if (action == FEMU_FS_Q_ENUM_TYPE) return wrong_type;
  if (action == FEMU_FS_Q_ENUM_NAME) {
    const fs_tc_enum_value_t *entry = fs_tc_named_value(e, v->u.str_val, fold);
    if (!entry) return unknown_name;
    value = entry->number;
  }
  if (number) *number = value;
  return NULL;
}

static const char *fs_rq_field_filter(const femu_json_val_t *filter, bool strict, femu_arena_t *arena, fs_rq_simple_filter_t *out) {
  const femu_json_val_t *field = fs_jget(filter, "field");
  const char *refusal = fs_rq_field_reference(field);
  if (refusal) return refusal;
  out->path = fs_jget(field, "fieldPath");
  const femu_json_val_t *op = fs_jget(filter, "op");
  refusal = fs_rq_enum_number(op, &kFsFieldOperator, kFsUnknownFieldOperator,
                              "fieldFilter.op must be a string or enum number", true, strict, &out->op);
  if (refusal) return refusal;
  const femu_json_val_t *value = fs_jget(filter, "value");
  out->has_value = value != NULL;
  return out->has_value ? fs_rq_decode_value(value, arena, &out->value) : NULL;
}

static const femu_json_val_t *fs_rest_member(const femu_json_val_t *object, const char *json, const char *proto, bool strict) {
  const femu_json_val_t *value = fs_jget(object, json);
  const femu_json_val_t *alias = proto ? fs_jget(object, proto) : NULL;
  uint32_t member = femu_rest_unary_member(strict, value != NULL, fs_jnull(value), !fs_jnull(alias));
  if (member == 2U) return alias;
  return member == 1U ? value : NULL;
}

static const char *fs_rq_unary_filter(const femu_json_val_t *filter, bool strict, fs_rq_simple_filter_t *out) {
  const femu_json_val_t *op = fs_rest_member(filter, "op", NULL, strict);
  bool fold = femu_fs_query_fold_unary(strict, op ? op->kind : FEMU_FS_Q_MISSING);
  const char *refusal = fs_rq_enum_number(op, &kFsUnaryOperator, "unknown unary filter operator",
                                          "unaryFilter.op must be a string or enum number", false, fold, &out->op);
  if (refusal) return refusal;
  const femu_json_val_t *field = fs_rest_member(filter, "field", NULL, strict);
  out->path = fs_rest_member(field, "fieldPath", "field_path", strict);
  if (!femu_fs_query_path(field != NULL, out->path ? out->path->kind : FEMU_FS_Q_MISSING)) return "field.fieldPath is required";
  out->has_value = false;
  return NULL;
}

static const char *fs_rq_filter(const femu_json_val_t *v, bool strict, femu_arena_t *arena) {
  const femu_json_val_t *composite = fs_jget(v, "compositeFilter");
  const femu_json_val_t *field = composite ? NULL : fs_jget(v, "fieldFilter");
  const femu_json_val_t *unary = composite || field ? NULL : fs_rest_member(v, "unaryFilter", "unary_filter", strict);
  uint32_t kind = femu_fs_query_filter(composite != NULL, field != NULL, unary != NULL);
  if (kind == FEMU_FS_Q_COMPOSITE) {
    if (composite->kind != FEMU_JSON_OBJECT) return "compositeFilter must be an object";
    const char *refusal = fs_rq_enum_number(fs_jget(composite, "op"), &kFsCompositeOperator, "unknown composite filter operator",
                                            "compositeFilter.op must be a string or enum number", false, false, NULL);
    if (refusal != NULL) return refusal;
    const femu_json_val_t *filters = fs_jget(composite, "filters");
    uint32_t shape = femu_fs_query_items(composite->kind, false, filters ? filters->kind : FEMU_FS_Q_MISSING);
    if (shape == FEMU_FS_Q_NO_ITEMS) return NULL;
    if (shape == FEMU_FS_Q_BAD_INNER) return "compositeFilter.filters must be an array";
    for (size_t i = 0U; i < filters->u.array_val.count; i++) {
      refusal = fs_rq_filter(&filters->u.array_val.items[i], strict, arena);
      if (refusal != NULL) return refusal;
    }
    return NULL;
  }
  fs_rq_simple_filter_t decoded;
  if (kind == FEMU_FS_Q_FIELD) return fs_rq_field_filter(field, strict, arena, &decoded);
  return kind == FEMU_FS_Q_UNARY ? fs_rq_unary_filter(unary, strict, &decoded) : NULL;
}

/* The code points Rust's `{:?}` of a string writes as `\u{..}` (`char::escape_debug`: control
 * characters, grapheme extenders, and what `core::unicode::printable` takes as unprintable), as
 * inclusive ranges in order. Generated with rustc 1.100.0 by printing `{:?}` of every
 * one-character string; `\0 \t \n \r` have escapes of their own and are not listed. */
static const femu_fs_debug_range_t kFsRustDebugEscaped[] = {
    {0x1, 0x8}, {0xB, 0xC}, {0xE, 0x1F}, {0x7F, 0xA0}, {0xAD, 0xAD}, {0x300, 0x36F}, {0x378, 0x379}, {0x380, 0x383},
    {0x38B, 0x38B}, {0x38D, 0x38D}, {0x3A2, 0x3A2}, {0x483, 0x489}, {0x530, 0x530}, {0x557, 0x557}, {0x590, 0x5BD},
    {0x5BF, 0x5BF}, {0x5C1, 0x5C2}, {0x5C4, 0x5C5}, {0x5C7, 0x5CF}, {0x5EB, 0x5EE}, {0x5F5, 0x605}, {0x610, 0x61A},
    {0x61C, 0x61C}, {0x64B, 0x65F}, {0x670, 0x670}, {0x6D6, 0x6DD}, {0x6DF, 0x6E4}, {0x6E7, 0x6E8}, {0x6EA, 0x6ED},
    {0x70E, 0x70F}, {0x711, 0x711}, {0x730, 0x74C}, {0x7A6, 0x7B0}, {0x7B2, 0x7BF}, {0x7EB, 0x7F3}, {0x7FB, 0x7FD},
    {0x816, 0x819}, {0x81B, 0x823}, {0x825, 0x827}, {0x829, 0x82F}, {0x83F, 0x83F}, {0x859, 0x85D}, {0x85F, 0x85F},
    {0x86B, 0x86F}, {0x890, 0x89F}, {0x8CA, 0x902}, {0x93A, 0x93A}, {0x93C, 0x93C}, {0x941, 0x948}, {0x94D, 0x94D},
    {0x951, 0x957}, {0x962, 0x963}, {0x981, 0x981}, {0x984, 0x984}, {0x98D, 0x98E}, {0x991, 0x992}, {0x9A9, 0x9A9},
    {0x9B1, 0x9B1}, {0x9B3, 0x9B5}, {0x9BA, 0x9BC}, {0x9BE, 0x9BE}, {0x9C1, 0x9C6}, {0x9C9, 0x9CA}, {0x9CD, 0x9CD},
    {0x9CF, 0x9DB}, {0x9DE, 0x9DE}, {0x9E2, 0x9E5}, {0x9FE, 0xA02}, {0xA04, 0xA04}, {0xA0B, 0xA0E}, {0xA11, 0xA12},
    {0xA29, 0xA29}, {0xA31, 0xA31}, {0xA34, 0xA34}, {0xA37, 0xA37}, {0xA3A, 0xA3D}, {0xA41, 0xA58}, {0xA5D, 0xA5D},
    {0xA5F, 0xA65}, {0xA70, 0xA71}, {0xA75, 0xA75}, {0xA77, 0xA82}, {0xA84, 0xA84}, {0xA8E, 0xA8E}, {0xA92, 0xA92},
    {0xAA9, 0xAA9}, {0xAB1, 0xAB1}, {0xAB4, 0xAB4}, {0xABA, 0xABC}, {0xAC1, 0xAC8}, {0xACA, 0xACA}, {0xACD, 0xACF},
    {0xAD1, 0xADF}, {0xAE2, 0xAE5}, {0xAF2, 0xAF8}, {0xAFA, 0xB01}, {0xB04, 0xB04}, {0xB0D, 0xB0E}, {0xB11, 0xB12},
    {0xB29, 0xB29}, {0xB31, 0xB31}, {0xB34, 0xB34}, {0xB3A, 0xB3C}, {0xB3E, 0xB3F}, {0xB41, 0xB46}, {0xB49, 0xB4A},
    {0xB4D, 0xB5B}, {0xB5E, 0xB5E}, {0xB62, 0xB65}, {0xB78, 0xB82}, {0xB84, 0xB84}, {0xB8B, 0xB8D}, {0xB91, 0xB91},
    {0xB96, 0xB98}, {0xB9B, 0xB9B}, {0xB9D, 0xB9D}, {0xBA0, 0xBA2}, {0xBA5, 0xBA7}, {0xBAB, 0xBAD}, {0xBBA, 0xBBE},
    {0xBC0, 0xBC0}, {0xBC3, 0xBC5}, {0xBC9, 0xBC9}, {0xBCD, 0xBCF}, {0xBD1, 0xBE5}, {0xBFB, 0xC00}, {0xC04, 0xC04},
    {0xC0D, 0xC0D}, {0xC11, 0xC11}, {0xC29, 0xC29}, {0xC3A, 0xC3C}, {0xC3E, 0xC40}, {0xC45, 0xC57}, {0xC5B, 0xC5B},
    {0xC5E, 0xC5F}, {0xC62, 0xC65}, {0xC70, 0xC76}, {0xC81, 0xC81}, {0xC8D, 0xC8D}, {0xC91, 0xC91}, {0xCA9, 0xCA9},
    {0xCB4, 0xCB4}, {0xCBA, 0xCBC}, {0xCBF, 0xCC0}, {0xCC2, 0xCC2}, {0xCC5, 0xCDB}, {0xCDF, 0xCDF}, {0xCE2, 0xCE5},
    {0xCF0, 0xCF0}, {0xCF4, 0xD01}, {0xD0D, 0xD0D}, {0xD11, 0xD11}, {0xD3B, 0xD3C}, {0xD3E, 0xD3E}, {0xD41, 0xD45},
    {0xD49, 0xD49}, {0xD4D, 0xD4D}, {0xD50, 0xD53}, {0xD57, 0xD57}, {0xD62, 0xD65}, {0xD80, 0xD81}, {0xD84, 0xD84},
    {0xD97, 0xD99}, {0xDB2, 0xDB2}, {0xDBC, 0xDBC}, {0xDBE, 0xDBF}, {0xDC7, 0xDCF}, {0xDD2, 0xDD7}, {0xDDF, 0xDE5},
    {0xDF0, 0xDF1}, {0xDF5, 0xE00}, {0xE31, 0xE31}, {0xE34, 0xE3E}, {0xE47, 0xE4E}, {0xE5C, 0xE80}, {0xE83, 0xE83},
    {0xE85, 0xE85}, {0xE8B, 0xE8B}, {0xEA4, 0xEA4}, {0xEA6, 0xEA6}, {0xEB1, 0xEB1}, {0xEB4, 0xEBC}, {0xEBE, 0xEBF},
    {0xEC5, 0xEC5}, {0xEC7, 0xECF}, {0xEDA, 0xEDB}, {0xEE0, 0xEFF}, {0xF18, 0xF19}, {0xF35, 0xF35}, {0xF37, 0xF37},
    {0xF39, 0xF39}, {0xF48, 0xF48}, {0xF6D, 0xF7E}, {0xF80, 0xF84}, {0xF86, 0xF87}, {0xF8D, 0xFBD}, {0xFC6, 0xFC6},
    {0xFCD, 0xFCD}, {0xFDB, 0xFFF}, {0x102D, 0x1030}, {0x1032, 0x1037}, {0x1039, 0x103A}, {0x103D, 0x103E},
    {0x1058, 0x1059}, {0x105E, 0x1060}, {0x1071, 0x1074}, {0x1082, 0x1082}, {0x1085, 0x1086}, {0x108D, 0x108D},
    {0x109D, 0x109D}, {0x10C6, 0x10C6}, {0x10C8, 0x10CC}, {0x10CE, 0x10CF}, {0x115F, 0x1160}, {0x1249, 0x1249},
    {0x124E, 0x124F}, {0x1257, 0x1257}, {0x1259, 0x1259}, {0x125E, 0x125F}, {0x1289, 0x1289}, {0x128E, 0x128F},
    {0x12B1, 0x12B1}, {0x12B6, 0x12B7}, {0x12BF, 0x12BF}, {0x12C1, 0x12C1}, {0x12C6, 0x12C7}, {0x12D7, 0x12D7},
    {0x1311, 0x1311}, {0x1316, 0x1317}, {0x135B, 0x135F}, {0x137D, 0x137F}, {0x139A, 0x139F}, {0x13F6, 0x13F7},
    {0x13FE, 0x13FF}, {0x1680, 0x1680}, {0x169D, 0x169F}, {0x16F9, 0x16FF}, {0x1712, 0x171E}, {0x1732, 0x1734},
    {0x1737, 0x173F}, {0x1752, 0x175F}, {0x176D, 0x176D}, {0x1771, 0x177F}, {0x17B4, 0x17B5}, {0x17B7, 0x17BD},
    {0x17C6, 0x17C6}, {0x17C9, 0x17D3}, {0x17DD, 0x17DF}, {0x17EA, 0x17EF}, {0x17FA, 0x17FF}, {0x180B, 0x180F},
    {0x181A, 0x181F}, {0x1879, 0x187F}, {0x1885, 0x1886}, {0x18A9, 0x18A9}, {0x18AB, 0x18AF}, {0x18F6, 0x18FF},
    {0x191F, 0x1922}, {0x1927, 0x1928}, {0x192C, 0x192F}, {0x1932, 0x1932}, {0x1939, 0x193F}, {0x1941, 0x1943},
    {0x196E, 0x196F}, {0x1975, 0x197F}, {0x19AC, 0x19AF}, {0x19CA, 0x19CF}, {0x19DB, 0x19DD}, {0x1A17, 0x1A18},
    {0x1A1B, 0x1A1D}, {0x1A56, 0x1A56}, {0x1A58, 0x1A60}, {0x1A62, 0x1A62}, {0x1A65, 0x1A6C}, {0x1A73, 0x1A7F},
    {0x1A8A, 0x1A8F}, {0x1A9A, 0x1A9F}, {0x1AAE, 0x1B03}, {0x1B34, 0x1B3D}, {0x1B42, 0x1B44}, {0x1B4D, 0x1B4D},
    {0x1B6B, 0x1B73}, {0x1B80, 0x1B81}, {0x1BA2, 0x1BA5}, {0x1BA8, 0x1BAD}, {0x1BE6, 0x1BE6}, {0x1BE8, 0x1BE9},
    {0x1BED, 0x1BED}, {0x1BEF, 0x1BFB}, {0x1C2C, 0x1C33}, {0x1C36, 0x1C3A}, {0x1C4A, 0x1C4C}, {0x1C8B, 0x1C8F},
    {0x1CBB, 0x1CBC}, {0x1CC8, 0x1CD2}, {0x1CD4, 0x1CE0}, {0x1CE2, 0x1CE8}, {0x1CED, 0x1CED}, {0x1CF4, 0x1CF4},
    {0x1CF8, 0x1CF9}, {0x1CFB, 0x1CFF}, {0x1DC0, 0x1DFF}, {0x1F16, 0x1F17}, {0x1F1E, 0x1F1F}, {0x1F46, 0x1F47},
    {0x1F4E, 0x1F4F}, {0x1F58, 0x1F58}, {0x1F5A, 0x1F5A}, {0x1F5C, 0x1F5C}, {0x1F5E, 0x1F5E}, {0x1F7E, 0x1F7F},
    {0x1FB5, 0x1FB5}, {0x1FC5, 0x1FC5}, {0x1FD4, 0x1FD5}, {0x1FDC, 0x1FDC}, {0x1FF0, 0x1FF1}, {0x1FF5, 0x1FF5},
    {0x1FFF, 0x200F}, {0x2028, 0x202F}, {0x205F, 0x206F}, {0x2072, 0x2073}, {0x20C5, 0x20FF}, {0x218C, 0x218F},
    {0x242A, 0x243F}, {0x244B, 0x245F}, {0x2B74, 0x2B75}, {0x2CEF, 0x2CF1}, {0x2CF4, 0x2CF8}, {0x2D26, 0x2D26},
    {0x2D28, 0x2D2C}, {0x2D2E, 0x2D2F}, {0x2D68, 0x2D6E}, {0x2D71, 0x2D7F}, {0x2D97, 0x2D9F}, {0x2DA7, 0x2DA7},
    {0x2DAF, 0x2DAF}, {0x2DB7, 0x2DB7}, {0x2DBF, 0x2DBF}, {0x2DC7, 0x2DC7}, {0x2DCF, 0x2DCF}, {0x2DD7, 0x2DD7},
    {0x2DDF, 0x2DFF}, {0x2E5E, 0x2E5F}, {0x2E64, 0x2E7F}, {0x2E9A, 0x2E9A}, {0x2EF4, 0x2EFF}, {0x2FD6, 0x2FEF},
    {0x3000, 0x3000}, {0x302A, 0x302F}, {0x3040, 0x3040}, {0x3097, 0x309A}, {0x3100, 0x3104}, {0x3130, 0x3130},
    {0x3164, 0x3164}, {0x318F, 0x318F}, {0x31E6, 0x31EE}, {0x321F, 0x321F}, {0xA48D, 0xA48F}, {0xA4C7, 0xA4CF},
    {0xA62C, 0xA63F}, {0xA66F, 0xA672}, {0xA674, 0xA67D}, {0xA69E, 0xA69F}, {0xA6F0, 0xA6F1}, {0xA6F8, 0xA6FF},
    {0xA7DE, 0xA7E1}, {0xA7E3, 0xA7F0}, {0xA802, 0xA802}, {0xA806, 0xA806}, {0xA80B, 0xA80B}, {0xA825, 0xA826},
    {0xA82C, 0xA82F}, {0xA83A, 0xA83F}, {0xA878, 0xA87F}, {0xA8C4, 0xA8CD}, {0xA8DA, 0xA8F1}, {0xA8FF, 0xA8FF},
    {0xA926, 0xA92D}, {0xA947, 0xA951}, {0xA953, 0xA95E}, {0xA97D, 0xA982}, {0xA9B3, 0xA9B3}, {0xA9B6, 0xA9B9},
    {0xA9BC, 0xA9BD}, {0xA9C0, 0xA9C0}, {0xA9CE, 0xA9CE}, {0xA9DA, 0xA9DD}, {0xA9E5, 0xA9E5}, {0xA9FF, 0xA9FF},
    {0xAA29, 0xAA2E}, {0xAA31, 0xAA32}, {0xAA35, 0xAA3F}, {0xAA43, 0xAA43}, {0xAA4C, 0xAA4C}, {0xAA4E, 0xAA4F},
    {0xAA5A, 0xAA5B}, {0xAA7C, 0xAA7C}, {0xAAB0, 0xAAB0}, {0xAAB2, 0xAAB4}, {0xAAB7, 0xAAB8}, {0xAABE, 0xAABF},
    {0xAAC1, 0xAAC1}, {0xAAC3, 0xAADA}, {0xAAEC, 0xAAED}, {0xAAF6, 0xAB00}, {0xAB07, 0xAB08}, {0xAB0F, 0xAB10},
    {0xAB17, 0xAB1F}, {0xAB27, 0xAB27}, {0xAB2F, 0xAB2F}, {0xAB6E, 0xAB6F}, {0xABE5, 0xABE5}, {0xABE8, 0xABE8},
    {0xABED, 0xABEF}, {0xABFA, 0xABFF}, {0xD7A4, 0xD7AF}, {0xD7C7, 0xD7CA}, {0xD7FC, 0xF8FF}, {0xFA6E, 0xFA6F},
    {0xFADA, 0xFAFF}, {0xFB07, 0xFB12}, {0xFB18, 0xFB1C}, {0xFB1E, 0xFB1E}, {0xFB37, 0xFB37}, {0xFB3D, 0xFB3D},
    {0xFB3F, 0xFB3F}, {0xFB42, 0xFB42}, {0xFB45, 0xFB45}, {0xFDD0, 0xFDEF}, {0xFE00, 0xFE0F}, {0xFE1A, 0xFE2F},
    {0xFE53, 0xFE53}, {0xFE67, 0xFE67}, {0xFE6C, 0xFE6F}, {0xFE75, 0xFE75}, {0xFEFD, 0xFF00}, {0xFFA0, 0xFFA0},
    {0xFFBF, 0xFFC1}, {0xFFC8, 0xFFC9}, {0xFFD0, 0xFFD1}, {0xFFD8, 0xFFD9}, {0xFFDD, 0xFFDF}, {0xFFE7, 0xFFE7},
    {0xFFEF, 0xFFFB}, {0xFFFE, 0xFFFF}, {0x1000C, 0x1000C}, {0x10027, 0x10027}, {0x1003B, 0x1003B},
    {0x1003E, 0x1003E}, {0x1004E, 0x1004F}, {0x1005E, 0x1007F}, {0x100FB, 0x100FF}, {0x10103, 0x10106},
    {0x10134, 0x10136}, {0x1018F, 0x1018F}, {0x1019D, 0x1019F}, {0x101A1, 0x101CF}, {0x101FD, 0x1027F},
    {0x1029D, 0x1029F}, {0x102D1, 0x102E0}, {0x102FC, 0x102FF}, {0x10324, 0x1032C}, {0x1034B, 0x1034F},
    {0x10376, 0x1037F}, {0x1039E, 0x1039E}, {0x103C4, 0x103C7}, {0x103D6, 0x103FF}, {0x1049E, 0x1049F},
    {0x104AA, 0x104AF}, {0x104D4, 0x104D7}, {0x104FC, 0x104FF}, {0x10528, 0x1052F}, {0x10564, 0x1056E},
    {0x1057B, 0x1057B}, {0x1058B, 0x1058B}, {0x10593, 0x10593}, {0x10596, 0x10596}, {0x105A2, 0x105A2},
    {0x105B2, 0x105B2}, {0x105BA, 0x105BA}, {0x105BD, 0x105BF}, {0x105F4, 0x105FF}, {0x10737, 0x1073F},
    {0x10756, 0x1075F}, {0x10768, 0x1077F}, {0x10786, 0x10786}, {0x107B1, 0x107B1}, {0x107C0, 0x107FF},
    {0x10806, 0x10807}, {0x10809, 0x10809}, {0x10836, 0x10836}, {0x10839, 0x1083B}, {0x1083D, 0x1083E},
    {0x10856, 0x10856}, {0x1089F, 0x108A6}, {0x108B0, 0x108DF}, {0x108F3, 0x108F3}, {0x108F6, 0x108FA},
    {0x1091C, 0x1091E}, {0x1093A, 0x1093E}, {0x1095A, 0x1097F}, {0x109B8, 0x109BB}, {0x109D0, 0x109D1},
    {0x10A01, 0x10A0F}, {0x10A14, 0x10A14}, {0x10A18, 0x10A18}, {0x10A36, 0x10A3F}, {0x10A49, 0x10A4F},
    {0x10A59, 0x10A5F}, {0x10AA0, 0x10ABF}, {0x10AE5, 0x10AEA}, {0x10AF7, 0x10AFF}, {0x10B36, 0x10B38},
    {0x10B56, 0x10B57}, {0x10B73, 0x10B77}, {0x10B92, 0x10B98}, {0x10B9D, 0x10BA8}, {0x10BB0, 0x10BFF},
    {0x10C49, 0x10C7F}, {0x10CB3, 0x10CBF}, {0x10CF3, 0x10CF9}, {0x10D24, 0x10D2F}, {0x10D3A, 0x10D3F},
    {0x10D66, 0x10D6D}, {0x10D86, 0x10D8D}, {0x10D90, 0x10E5F}, {0x10E7F, 0x10E7F}, {0x10EAA, 0x10EAC},
    {0x10EAE, 0x10EAF}, {0x10EB2, 0x10EC1}, {0x10EC8, 0x10EC8}, {0x10ECB, 0x10ECF}, {0x10EEF, 0x10EFF},
    {0x10F28, 0x10F2F}, {0x10F46, 0x10F50}, {0x10F5A, 0x10F6F}, {0x10F82, 0x10F85}, {0x10F8A, 0x10FAF},
    {0x10FCC, 0x10FDF}, {0x10FF7, 0x10FFF}, {0x11001, 0x11001}, {0x11038, 0x11046}, {0x1104E, 0x11051},
    {0x11070, 0x11070}, {0x11073, 0x11074}, {0x11076, 0x11081}, {0x110B3, 0x110B6}, {0x110B9, 0x110BA},
    {0x110BD, 0x110BD}, {0x110C2, 0x110CF}, {0x110E9, 0x110EF}, {0x110FA, 0x11102}, {0x11127, 0x1112B},
    {0x1112D, 0x11135}, {0x11148, 0x1114F}, {0x11173, 0x11173}, {0x11177, 0x11181}, {0x111B6, 0x111BE},
    {0x111C0, 0x111C0}, {0x111C9, 0x111CC}, {0x111CF, 0x111CF}, {0x111E0, 0x111E0}, {0x111F5, 0x111FF},
    {0x11212, 0x11212}, {0x1122F, 0x11231}, {0x11234, 0x11237}, {0x1123E, 0x1123E}, {0x11241, 0x1127F},
    {0x11287, 0x11287}, {0x11289, 0x11289}, {0x1128E, 0x1128E}, {0x1129E, 0x1129E}, {0x112AA, 0x112AF},
    {0x112DF, 0x112DF}, {0x112E3, 0x112EF}, {0x112FA, 0x11301}, {0x11304, 0x11304}, {0x1130D, 0x1130E},
    {0x11311, 0x11312}, {0x11329, 0x11329}, {0x11331, 0x11331}, {0x11334, 0x11334}, {0x1133A, 0x1133C},
    {0x1133E, 0x1133E}, {0x11340, 0x11340}, {0x11345, 0x11346}, {0x11349, 0x1134A}, {0x1134D, 0x1134F},
    {0x11351, 0x1135C}, {0x11364, 0x1137F}, {0x1138A, 0x1138A}, {0x1138C, 0x1138D}, {0x1138F, 0x1138F},
    {0x113B6, 0x113B6}, {0x113B8, 0x113B8}, {0x113BB, 0x113C9}, {0x113CB, 0x113CB}, {0x113CE, 0x113D0},
    {0x113D2, 0x113D2}, {0x113D6, 0x113D6}, {0x113D9, 0x113FF}, {0x11438, 0x1143F}, {0x11442, 0x11444},
    {0x11446, 0x11446}, {0x1145C, 0x1145C}, {0x1145E, 0x1145E}, {0x11462, 0x1147F}, {0x114B0, 0x114B0},
    {0x114B3, 0x114B8}, {0x114BA, 0x114BA}, {0x114BD, 0x114BD}, {0x114BF, 0x114C0}, {0x114C2, 0x114C3},
    {0x114C8, 0x114CF}, {0x114DA, 0x1157F}, {0x115AF, 0x115AF}, {0x115B2, 0x115B7}, {0x115BC, 0x115BD},
    {0x115BF, 0x115C0}, {0x115DC, 0x115FF}, {0x11633, 0x1163A}, {0x1163D, 0x1163D}, {0x1163F, 0x11640},
    {0x11645, 0x1164F}, {0x1165A, 0x1165F}, {0x1166D, 0x1167F}, {0x116AB, 0x116AB}, {0x116AD, 0x116AD},
    {0x116B0, 0x116B7}, {0x116BA, 0x116BF}, {0x116CA, 0x116CF}, {0x116E4, 0x116FF}, {0x1171B, 0x1171D},
    {0x1171F, 0x1171F}, {0x11722, 0x11725}, {0x11727, 0x1172F}, {0x11747, 0x117FF}, {0x1182F, 0x11837},
    {0x11839, 0x1183A}, {0x1183C, 0x1189F}, {0x118F3, 0x118FE}, {0x11907, 0x11908}, {0x1190A, 0x1190B},
    {0x11914, 0x11914}, {0x11917, 0x11917}, {0x11930, 0x11930}, {0x11936, 0x11936}, {0x11939, 0x1193E},
    {0x11943, 0x11943}, {0x11947, 0x1194F}, {0x1195A, 0x1199F}, {0x119A8, 0x119A9}, {0x119D4, 0x119DB},
    {0x119E0, 0x119E0}, {0x119E5, 0x119FF}, {0x11A01, 0x11A0A}, {0x11A33, 0x11A38}, {0x11A3B, 0x11A3E},
    {0x11A47, 0x11A4F}, {0x11A51, 0x11A56}, {0x11A59, 0x11A5B}, {0x11A8A, 0x11A96}, {0x11A98, 0x11A99},
    {0x11AA3, 0x11AAF}, {0x11AF9, 0x11AFF}, {0x11B0B, 0x11B60}, {0x11B62, 0x11B64}, {0x11B66, 0x11B66},
    {0x11B68, 0x11BBF}, {0x11BE2, 0x11BEF}, {0x11BFA, 0x11BFF}, {0x11C09, 0x11C09}, {0x11C30, 0x11C3D},
    {0x11C3F, 0x11C3F}, {0x11C46, 0x11C4F}, {0x11C6D, 0x11C6F}, {0x11C90, 0x11CA8}, {0x11CAA, 0x11CB0},
    {0x11CB2, 0x11CB3}, {0x11CB5, 0x11CFF}, {0x11D07, 0x11D07}, {0x11D0A, 0x11D0A}, {0x11D31, 0x11D45},
    {0x11D47, 0x11D4F}, {0x11D5A, 0x11D5F}, {0x11D66, 0x11D66}, {0x11D69, 0x11D69}, {0x11D8F, 0x11D92},
    {0x11D95, 0x11D95}, {0x11D97, 0x11D97}, {0x11D99, 0x11D9F}, {0x11DAA, 0x11DAF}, {0x11DDC, 0x11DDF},
    {0x11DEA, 0x11DF0}, {0x11DF2, 0x11EDF}, {0x11EF3, 0x11EF4}, {0x11EF9, 0x11F01}, {0x11F11, 0x11F11},
    {0x11F36, 0x11F3D}, {0x11F40, 0x11F42}, {0x11F5A, 0x11FAF}, {0x11FB1, 0x11FBF}, {0x11FF2, 0x11FFE},
    {0x1239A, 0x123FF}, {0x12544, 0x1254F}, {0x12687, 0x12F8F}, {0x12FF3, 0x12FFF}, {0x13430, 0x13440},
    {0x13447, 0x1345F}, {0x143FB, 0x143FF}, {0x14647, 0x160FF}, {0x1611E, 0x16129}, {0x1612D, 0x1612F},
    {0x1613A, 0x167FF}, {0x16A39, 0x16A3F}, {0x16A5F, 0x16A5F}, {0x16A6A, 0x16A6D}, {0x16ABF, 0x16ABF},
    {0x16ACA, 0x16ACF}, {0x16AEE, 0x16AF4}, {0x16AF6, 0x16AFF}, {0x16B30, 0x16B36}, {0x16B46, 0x16B4F},
    {0x16B5A, 0x16B5A}, {0x16B62, 0x16B62}, {0x16B78, 0x16B7C}, {0x16B90, 0x16D3F}, {0x16D7A, 0x16E3F},
    {0x16E9B, 0x16E9F}, {0x16EB9, 0x16EBA}, {0x16ED4, 0x16EFF}, {0x16F4B, 0x16F4F}, {0x16F88, 0x16F92},
    {0x16FA0, 0x16FDF}, {0x16FE4, 0x16FF1}, {0x16FF7, 0x16FFF}, {0x18CDB, 0x18CFE}, {0x18D21, 0x18D7F},
    {0x18DF3, 0x18DFF}, {0x19192, 0x1919F}, {0x191D3, 0x1AFEF}, {0x1AFF4, 0x1AFF4}, {0x1AFFC, 0x1AFFC},
    {0x1AFFF, 0x1AFFF}, {0x1B129, 0x1B131}, {0x1B133, 0x1B14F}, {0x1B153, 0x1B154}, {0x1B156, 0x1B163},
    {0x1B169, 0x1B16F}, {0x1B2FC, 0x1BBFF}, {0x1BC6B, 0x1BC6F}, {0x1BC7D, 0x1BC7F}, {0x1BC89, 0x1BC8F},
    {0x1BC9A, 0x1BC9B}, {0x1BC9D, 0x1BC9E}, {0x1BCA0, 0x1CBFF}, {0x1CCFD, 0x1CCFF}, {0x1CEB4, 0x1CEB9},
    {0x1CED1, 0x1CED1}, {0x1CED5, 0x1CEDC}, {0x1CEFE, 0x1CF4F}, {0x1CFC4, 0x1CFFF}, {0x1D0F6, 0x1D0FF},
    {0x1D127, 0x1D128}, {0x1D165, 0x1D169}, {0x1D16D, 0x1D182}, {0x1D185, 0x1D18B}, {0x1D1AA, 0x1D1AD},
    {0x1D242, 0x1D244}, {0x1D246, 0x1D252}, {0x1D25B, 0x1D25C}, {0x1D25F, 0x1D25F}, {0x1D280, 0x1D2BF},
    {0x1D2D4, 0x1D2DF}, {0x1D2F4, 0x1D2FF}, {0x1D357, 0x1D35F}, {0x1D379, 0x1D3FF}, {0x1D455, 0x1D455},
    {0x1D49D, 0x1D49D}, {0x1D4A0, 0x1D4A1}, {0x1D4A3, 0x1D4A4}, {0x1D4A7, 0x1D4A8}, {0x1D4AD, 0x1D4AD},
    {0x1D4BA, 0x1D4BA}, {0x1D4BC, 0x1D4BC}, {0x1D4C4, 0x1D4C4}, {0x1D506, 0x1D506}, {0x1D50B, 0x1D50C},
    {0x1D515, 0x1D515}, {0x1D51D, 0x1D51D}, {0x1D53A, 0x1D53A}, {0x1D53F, 0x1D53F}, {0x1D545, 0x1D545},
    {0x1D547, 0x1D549}, {0x1D551, 0x1D551}, {0x1D6A7, 0x1D6A7}, {0x1D7CC, 0x1D7CD}, {0x1DA00, 0x1DA36},
    {0x1DA3B, 0x1DA6C}, {0x1DA75, 0x1DA75}, {0x1DA84, 0x1DA84}, {0x1DA8C, 0x1DAFF}, {0x1DB1D, 0x1DEFF},
    {0x1DF82, 0x1DF8F}, {0x1DF97, 0x1DFCC}, {0x1E000, 0x1E02F}, {0x1E06E, 0x1E0FF}, {0x1E12D, 0x1E136},
    {0x1E13E, 0x1E13F}, {0x1E14A, 0x1E14D}, {0x1E150, 0x1E28F}, {0x1E2AE, 0x1E2BF}, {0x1E2EC, 0x1E2EF},
    {0x1E2FA, 0x1E2FE}, {0x1E300, 0x1E4CF}, {0x1E4EC, 0x1E4EF}, {0x1E4FA, 0x1E5CF}, {0x1E5EE, 0x1E5EF},
    {0x1E5FB, 0x1E5FE}, {0x1E600, 0x1E6BF}, {0x1E6DF, 0x1E6DF}, {0x1E6E3, 0x1E6E3}, {0x1E6E6, 0x1E6E6},
    {0x1E6EE, 0x1E6EF}, {0x1E6F5, 0x1E6FD}, {0x1E700, 0x1E7DF}, {0x1E7E7, 0x1E7E7}, {0x1E7EC, 0x1E7EC},
    {0x1E7EF, 0x1E7EF}, {0x1E7FF, 0x1E7FF}, {0x1E8C5, 0x1E8C6}, {0x1E8D0, 0x1E8FF}, {0x1E944, 0x1E94A},
    {0x1E94C, 0x1E94F}, {0x1E95A, 0x1E95D}, {0x1E960, 0x1EC70}, {0x1ECB5, 0x1ED00}, {0x1ED3E, 0x1EDFF},
    {0x1EE04, 0x1EE04}, {0x1EE20, 0x1EE20}, {0x1EE23, 0x1EE23}, {0x1EE25, 0x1EE26}, {0x1EE28, 0x1EE28},
    {0x1EE33, 0x1EE33}, {0x1EE38, 0x1EE38}, {0x1EE3A, 0x1EE3A}, {0x1EE3C, 0x1EE41}, {0x1EE43, 0x1EE46},
    {0x1EE48, 0x1EE48}, {0x1EE4A, 0x1EE4A}, {0x1EE4C, 0x1EE4C}, {0x1EE50, 0x1EE50}, {0x1EE53, 0x1EE53},
    {0x1EE55, 0x1EE56}, {0x1EE58, 0x1EE58}, {0x1EE5A, 0x1EE5A}, {0x1EE5C, 0x1EE5C}, {0x1EE5E, 0x1EE5E},
    {0x1EE60, 0x1EE60}, {0x1EE63, 0x1EE63}, {0x1EE65, 0x1EE66}, {0x1EE6B, 0x1EE6B}, {0x1EE73, 0x1EE73},
    {0x1EE78, 0x1EE78}, {0x1EE7D, 0x1EE7D}, {0x1EE7F, 0x1EE7F}, {0x1EE8A, 0x1EE8A}, {0x1EE9C, 0x1EEA0},
    {0x1EEA4, 0x1EEA4}, {0x1EEAA, 0x1EEAA}, {0x1EEBC, 0x1EEEF}, {0x1EEF2, 0x1EFFF}, {0x1F02C, 0x1F02F},
    {0x1F094, 0x1F09F}, {0x1F0AF, 0x1F0B0}, {0x1F0C0, 0x1F0C0}, {0x1F0D0, 0x1F0D0}, {0x1F0F6, 0x1F0FF},
    {0x1F1AF, 0x1F1E5}, {0x1F203, 0x1F20F}, {0x1F23C, 0x1F23F}, {0x1F249, 0x1F24F}, {0x1F252, 0x1F25F},
    {0x1F266, 0x1F2FF}, {0x1F6DA, 0x1F6DB}, {0x1F6ED, 0x1F6EF}, {0x1F6FD, 0x1F6FF}, {0x1F7DC, 0x1F7DF},
    {0x1F7EC, 0x1F7EF}, {0x1F80C, 0x1F80F}, {0x1F848, 0x1F84F}, {0x1F85A, 0x1F85F}, {0x1F888, 0x1F88F},
    {0x1F8AE, 0x1F8AF}, {0x1F8BC, 0x1F8BF}, {0x1F8C2, 0x1F8CF}, {0x1F8D9, 0x1F8FF}, {0x1FA58, 0x1FA5F},
    {0x1FA6E, 0x1FA6F}, {0x1FA7D, 0x1FA7F}, {0x1FAC7, 0x1FAC7}, {0x1FAC9, 0x1FACB}, {0x1FADE, 0x1FADE},
    {0x1FAEC, 0x1FAEE}, {0x1FAFB, 0x1FAFF}, {0x1FB93, 0x1FB93}, {0x1FBFB, 0x1FFFF}, {0x2A6E0, 0x2A6FF},
    {0x2B81F, 0x2B81F}, {0x2CEAE, 0x2CEAF}, {0x2EBE1, 0x2EBEF}, {0x2EE5E, 0x2F7FF}, {0x2FA1E, 0x2FFFF},
    {0x3134B, 0x3134F}, {0x3347A, 0x3CFFF}, {0x3FC40, 0x10FFFF},
};

/* Rust's `{:?}` of a string (`<str as Debug>::fmt`): quoted, with `\t \r \n \\ \" \0`, and every
 * other character `fs_rust_debug_escapes` names as `\u{hex}`. A byte that starts no well-formed
 * UTF-8 sequence is copied as it is (the JSON decoder lets none through). */
static void fs_put_rust_debug_str(svc_buf_t *b, femu_slice_t s) {
  (void)sbuf_put_byte(b, '"');
  size_t i = 0U;
  while (i < s.len) {
    uint8_t ch = s.ptr[i];
    size_t width = femu_utf8_step(s.ptr, s.len, i);
    if (width == 0U) width = 1U;
    uint32_t cp = femu_fs_debug_codepoint(s.ptr + i, width);
    uint8_t escape = femu_fs_debug_escape(ch);
    if (escape != 0U) {
      uint8_t pair[] = {'\\', escape};
      (void)sbuf_put(b, pair, sizeof(pair));
    } else if (fs_rust_debug_escapes(kFsRustDebugEscaped, sizeof(kFsRustDebugEscaped) / sizeof(kFsRustDebugEscaped[0]), cp)) {
      char esc[16];
      int n = snprintf(esc, sizeof(esc), "\\u{%" PRIx32 "}", cp);
      (void)sbuf_put(b, esc, (size_t)n);
    } else {
      (void)sbuf_put(b, s.ptr + i, width);
    }
    i += width;
  }
  (void)sbuf_put_byte(b, '"');
}

char *femu_services_debug_string(femu_slice_t text) {
  svc_buf_t b;
  sbuf_init(&b, NULL, 0U);
  fs_put_rust_debug_str(&b, text);
  if (!sbuf_put_byte(&b, 0U)) {
    sbuf_free(&b);
    return NULL;
  }
  return (char *)b.buf;
}

static const char *fs_rq_order_direction(const femu_json_val_t *v, femu_arena_t *arena) {
  uint32_t kind = v ? v->kind : FEMU_FS_Q_MISSING;
  bool known = kind == FEMU_JSON_STRING && fs_tc_named_value(&kFsDirection, v->u.str_val, false) != NULL;
  uint32_t action = femu_fs_query_direction(kind, kind == FEMU_JSON_INT64 ? v->u.int64_val : 0, known);
  if (action == FEMU_FS_Q_ACCEPT) return NULL;
  if (action == FEMU_FS_Q_REJECT) return "orderBy.direction must be a string or enum number";
  svc_buf_t b;
  sbuf_init(&b, arena, 64U);
  (void)sbuf_puts(&b, "unknown order direction ");
  if (v->kind == FEMU_JSON_STRING) {
    fs_put_rust_debug_str(&b, v->u.str_val);
  } else {
    char n[24];
    int k = snprintf(n, sizeof(n), "%lld", (long long)v->u.int64_val);
    (void)sbuf_put(&b, n, (size_t)k);
  }
  (void)sbuf_put_byte(&b, '\0');
  femu_slice_t text;
  if (!sbuf_finish_arena(&b, &text)) return kFsQueryOom;
  return (const char *)text.ptr;
}

static const char *fs_query_vector_problem(const femu_json_val_t *vector) {
  const femu_json_val_t *array = fs_vector_array_payload(fs_jget(fs_value_payload(vector, "mapValue"), "fields"));
  const femu_json_val_t *values = fs_jget(array, "values");
  uint32_t kind = values ? values->kind : FEMU_FS_Q_MISSING;
  uint32_t action = femu_fs_qinput_vector(array ? array->kind : FEMU_FS_Q_MISSING, kind,
                                         kind == FEMU_JSON_ARRAY ? values->u.array_val.count : 0U);
  if (action == FEMU_FS_Q_VECTOR_VALUE) return kFsQueryValueRefused;
  if (action == FEMU_FS_Q_VECTOR_EMPTY) return "Cannot have a zero length vector.";
  const char *invalid = "findNearest query vector must contain between 1 and 2048 finite dimensions";
  /* The decoder already rejected this nonempty vector. Numeric elements leave only NaN or excess width. */
  for (size_t i = values->u.array_val.count; i; --i) {
    const femu_json_val_t *item = values->u.array_val.items + (i - 1);
    if (!fs_value_payload(item, "doubleValue") && !fs_value_payload(item, "integerValue"))
      return "invalid value: vector element is not a number";
  }
  return invalid;
}

static const char *fs_rq_find_nearest(const femu_json_val_t *v, femu_arena_t *arena) {
  static const char *const kKeys[] = {"vectorField", "queryVector", "distanceMeasure",
                                      "limit", "distanceResultField", "distanceThreshold"};
  if (v->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(v, kKeys, sizeof(kKeys) / sizeof(kKeys[0]))) {
    return kFsPayloadInvalid;
  }
  const char *refusal = fs_rq_field_reference(fs_jget(v, "vectorField"));
  if (refusal != NULL) return refusal;
  const femu_json_val_t *query_vector = fs_jget(v, "queryVector");
  if (query_vector) {
    femu_value_t decoded;
    refusal = fs_rq_decode_value(query_vector, arena, &decoded);
    if (refusal) return refusal == kFsQueryValueRefused ? fs_query_vector_problem(query_vector) : refusal;
    if (decoded.kind == FEMU_VAL_VECTOR) {
      for (size_t i = decoded.u.vector_val.count; i; --i)
        if (!isfinite(decoded.u.vector_val.dims[i - 1])) return "findNearest query vector must contain between 1 and 2048 finite dimensions";
    }
  }
  refusal = fs_rq_enum_number(fs_jget(v, "distanceMeasure"), &kFsDistanceMeasure, "unknown distance measure",
                              "findNearest.distanceMeasure must be a string or enum number", false, false, NULL);
  if (refusal != NULL) return refusal;
  if ((refusal = fs_rq_int32(fs_jget(v, "limit"), "findNearest.limit must be an int32")) != NULL) return refusal;
  const femu_json_val_t *result_field = fs_jget(v, "distanceResultField");
  if (!femu_fs_query_optional(result_field ? result_field->kind : FEMU_FS_Q_MISSING, FEMU_FS_Q_STRING, false)) {
    return "findNearest.distanceResultField must be a string";
  }
  const femu_json_val_t *threshold = fs_jget(v, "distanceThreshold");
  double unused = 0.0;
  bool parsed = threshold && threshold->kind == FEMU_JSON_STRING &&
                femu_parse_f64(threshold->u.str_val.ptr, threshold->u.str_val.len, &unused);
  if (!femu_fs_qinput_threshold(threshold ? threshold->kind : FEMU_FS_Q_MISSING, parsed)) {
    return "findNearest.distanceThreshold must be a number";
  }
  return NULL;
}

static const char *fs_rq_from_order_select(const femu_json_val_t *v, femu_arena_t *arena) {
  if (v->kind != FEMU_JSON_OBJECT) return "structuredQuery must be an object";
  const femu_json_val_t *from = fs_jget(v, "from");
  if (!fs_jnull(from)) {
    if (from->kind != FEMU_JSON_ARRAY) return "from must be an array";
    for (size_t i = 0U; i < from->u.array_val.count; i++) {
      const femu_json_val_t *item = &from->u.array_val.items[i];
      const femu_json_val_t *id = fs_jget(item, "collectionId");
      const femu_json_val_t *all = fs_jget(item, "allDescendants");
      uint32_t issue = femu_fs_query_collection(item->kind, id ? id->kind : FEMU_FS_Q_MISSING, all ? all->kind : FEMU_FS_Q_MISSING);
      if (issue == FEMU_FS_Q_BAD_SELECTOR) return "from elements must be objects";
      if (issue == FEMU_FS_Q_BAD_COLLECTION) return "from.collectionId must be a string";
      if (issue == FEMU_FS_Q_BAD_DESCENDANTS) return "from.allDescendants must be a boolean";
    }
  }
  const char *refusal = NULL;
  const femu_json_val_t *order_by = fs_jget(v, "orderBy");
  if (!fs_jnull(order_by)) {
    if (order_by->kind != FEMU_JSON_ARRAY) return "orderBy must be an array";
    for (size_t i = 0U; i < order_by->u.array_val.count; i++) {
      const femu_json_val_t *item = &order_by->u.array_val.items[i];
      if (item->kind != FEMU_JSON_OBJECT) return "orderBy elements must be objects";
      if ((refusal = fs_rq_order_direction(fs_jget(item, "direction"), arena)) != NULL) return refusal;
      if ((refusal = fs_rq_field_reference(fs_jget(item, "field"))) != NULL) return refusal;
    }
  }
  const femu_json_val_t *select = fs_jget(v, "select");
  const femu_json_val_t *fields = fs_jget(select, "fields");
  uint32_t shape = femu_fs_query_items(select ? select->kind : FEMU_FS_Q_MISSING, true, fields ? fields->kind : FEMU_FS_Q_MISSING);
  if (shape == FEMU_FS_Q_BAD_OUTER) return "select must be an object";
  if (shape == FEMU_FS_Q_BAD_INNER) return "select.fields must be an array";
  if (shape == FEMU_FS_Q_ITEMS) {
    for (size_t i = 0U; i < fields->u.array_val.count; i++) {
      if ((refusal = fs_rq_field_reference(&fields->u.array_val.items[i])) != NULL) return refusal;
    }
  }
  return NULL;
}

static const char *fs_rq_structured_query(const femu_json_val_t *v, femu_arena_t *arena, bool strict, bool counts_checked) {
  const char *refusal = fs_rq_from_order_select(v, arena);
  if (refusal) return refusal;
  const femu_json_val_t *find_nearest = fs_jget(v, "findNearest");
  if (!fs_jnull(find_nearest) && (refusal = fs_rq_find_nearest(find_nearest, arena)) != NULL) return refusal;
  const femu_json_val_t *where = fs_jget(v, "where");
  if (!fs_jnull(where) && (refusal = fs_rq_filter(where, strict, arena)) != NULL) return refusal;
  if ((refusal = fs_rq_cursor(fs_jget(v, "startAt"), arena)) != NULL) return refusal;
  if ((refusal = fs_rq_cursor(fs_jget(v, "endAt"), arena)) != NULL) return refusal;
  if (counts_checked) return NULL;
  if ((refusal = fs_rq_int32(fs_jget(v, "offset"), "offset must be an int32")) != NULL) return refusal;
  return fs_rq_int32(fs_jget(v, "limit"), "limit must be an int32");
}

static const char *fs_rq_aggregation_query(const femu_json_val_t *v, femu_arena_t *arena, bool strict) {
  const femu_json_val_t *aggregations = fs_jget(v, "aggregations");
  const char *refusal = NULL;
  if (!fs_jnull(aggregations)) {
    if (aggregations->kind != FEMU_JSON_ARRAY) return "aggregations must be an array";
    for (size_t i = 0U; i < aggregations->u.array_val.count; i++) {
      const femu_json_val_t *a = &aggregations->u.array_val.items[i];
      const femu_json_val_t *count = fs_jget(a, "count");
      const femu_json_val_t *sum = fs_jget(a, "sum");
      const femu_json_val_t *avg = fs_jget(a, "avg");
      uint32_t aggregate = femu_fs_query_aggregate(count != NULL, sum != NULL, avg != NULL);
      if (aggregate == FEMU_FS_Q_COUNT) {
        /* `upTo`: a wrapper's `{"value": ...}` at any depth; an empty one is no cap. */
        const femu_json_val_t *up_to = fs_jget(count, "upTo");
        while (up_to != NULL && up_to->kind == FEMU_JSON_OBJECT) up_to = fs_jget(up_to, "value");
        uint32_t kind = up_to ? up_to->kind : FEMU_FS_Q_MISSING;
        uint32_t action = femu_fs_query_integer(kind, kind == FEMU_JSON_INT64 ? up_to->u.int64_val : 0, true);
        int64_t n;
        if (action == FEMU_FS_Q_REJECT || (action == FEMU_FS_Q_PARSE && !fs_rust_parse_int(up_to->u.str_val, true, &n))) {
          return "count.upTo must be an int64";
        }
      } else if (aggregate == FEMU_FS_Q_SUM || aggregate == FEMU_FS_Q_AVG) {
        refusal = fs_rq_field_reference(fs_jget(aggregate == FEMU_FS_Q_SUM ? sum : avg, "field"));
      }
      if (refusal != NULL) return refusal;
    }
  }
  const femu_json_val_t *query = fs_jget(v, "structuredQuery");
  return query != NULL ? fs_rq_structured_query(query, arena, strict, false) : NULL;
}

/* The reference's first refusal of a `:runQuery` (or `:runAggregationQuery`) body, or NULL when
 * its parser reads the body (`rest/mod.rs` run_query, run_aggregation_query). */
static const char *fs_rq_body(const femu_json_val_t *body, bool aggregation, bool strict, bool counts_checked, femu_arena_t *arena) {
  static const char *const kQueryKeys[] = {"structuredQuery", "transaction", "newTransaction", "new_transaction", "read_time",
                                           "readTime", "explainOptions", "requestOptions", "parent"};
  static const char *const kAggregationKeys[] = {"structuredAggregationQuery", "transaction", "newTransaction", "new_transaction", "read_time",
                                                 "readTime", "explainOptions", "requestOptions", "parent"};
  const char *const *keys = aggregation ? kAggregationKeys : kQueryKeys;
  bool allowed = body->kind == FEMU_JSON_OBJECT && fs_json_keys_within(body, keys, sizeof(kQueryKeys) / sizeof(*kQueryKeys));
  const femu_json_val_t *query = allowed ? fs_jget(body, keys[0]) : NULL;
  uint32_t action = femu_fs_query_body(body->kind, allowed, query != NULL, aggregation);
  if (action == FEMU_FS_Q_BAD_BODY) return kFsPayloadInvalid;
  if (action == FEMU_FS_Q_NO_QUERY) return "only structured queries are supported";
  if (action == FEMU_FS_Q_NO_AGGREGATION) return "Only structured aggregation queries are supported.";
  if (action == FEMU_FS_Q_AGGREGATION) return fs_rq_aggregation_query(query, arena, strict);
  return fs_rq_structured_query(query, arena, strict, counts_checked);
}

/* --- Production's JSON transcoder (`rest/transcode.rs` check_body), for the two query methods --- */

struct fs_tc_field {
  const char *json;
  const char *proto;
  fs_tc_kind_t kind;
  const fs_tc_schema_t *message; /* FS_TC_MESSAGE */
  const fs_tc_enum_t *enumeration; /* FS_TC_ENUM */
  bool repeated;
  const char *oneof;
};

#define FS_TC_F(json, proto, kind) {json, proto, kind, NULL, NULL, false, NULL}
#define FS_TC_M(json, proto, schema) {json, proto, FS_TC_MESSAGE, &schema, NULL, false, NULL}
#define FS_TC_E(json, proto, e) {json, proto, FS_TC_ENUM, NULL, &e, false, NULL}
#define FS_TC_RM(json, proto, schema) {json, proto, FS_TC_MESSAGE, &schema, NULL, true, NULL}
#define FS_TC_OF(json, proto, kind, oneof) {json, proto, kind, NULL, NULL, false, oneof}
#define FS_TC_OM(json, proto, schema, oneof) {json, proto, FS_TC_MESSAGE, &schema, NULL, false, oneof}
#define FS_TC_SCHEMA(name, url, fields) \
  static const fs_tc_schema_t name = {url, fields, sizeof(fields) / sizeof(fields[0])}

static const fs_tc_schema_t kTcValue;
static const fs_tc_schema_t kTcFilter;

static const fs_tc_field_t kTcLatLngFields[] = {FS_TC_F("latitude", "latitude", FS_TC_DOUBLE),
                                                FS_TC_F("longitude", "longitude", FS_TC_DOUBLE)};
FS_TC_SCHEMA(kTcLatLng, "type.googleapis.com/google.type.LatLng", kTcLatLngFields);
static const fs_tc_field_t kTcArrayValueFields[] = {FS_TC_RM("values", "values", kTcValue)};
FS_TC_SCHEMA(kTcArrayValue, "type.googleapis.com/google.firestore.v1.ArrayValue", kTcArrayValueFields);
static const fs_tc_field_t kTcMapValueFields[] = {FS_TC_F("fields", "fields", FS_TC_VALUE_MAP)};
FS_TC_SCHEMA(kTcMapValue, "type.googleapis.com/google.firestore.v1.MapValue", kTcMapValueFields);
static const fs_tc_field_t kTcFunctionFields[] = {FS_TC_F("name", "name", FS_TC_STR),
                                                  FS_TC_RM("args", "args", kTcValue),
                                                  FS_TC_F("options", "options", FS_TC_VALUE_MAP)};
FS_TC_SCHEMA(kTcFunction, "type.googleapis.com/google.firestore.v1.Function", kTcFunctionFields);
static const fs_tc_field_t kTcStageFields[] = {FS_TC_F("name", "name", FS_TC_STR),
                                               FS_TC_RM("args", "args", kTcValue),
                                               FS_TC_F("options", "options", FS_TC_VALUE_MAP)};
FS_TC_SCHEMA(kTcStage, "type.googleapis.com/google.firestore.v1.Pipeline.Stage", kTcStageFields);
static const fs_tc_field_t kTcPipelineFields[] = {FS_TC_RM("stages", "stages", kTcStage)};
FS_TC_SCHEMA(kTcPipeline, "type.googleapis.com/google.firestore.v1.Pipeline", kTcPipelineFields);
static const fs_tc_field_t kTcValueFields[] = {
    {"nullValue", "null_value", FS_TC_ENUM, NULL, &kFsNullValue, false, "value_type"},
    FS_TC_OF("booleanValue", "boolean_value", FS_TC_BOOL, "value_type"),
    FS_TC_OF("integerValue", "integer_value", FS_TC_INT64, "value_type"),
    FS_TC_OF("doubleValue", "double_value", FS_TC_DOUBLE, "value_type"),
    FS_TC_OF("timestampValue", "timestamp_value", FS_TC_TIMESTAMP, "value_type"),
    FS_TC_OF("stringValue", "string_value", FS_TC_STR, "value_type"),
    FS_TC_OF("bytesValue", "bytes_value", FS_TC_BYTES, "value_type"),
    FS_TC_OF("referenceValue", "reference_value", FS_TC_STR, "value_type"),
    FS_TC_OM("geoPointValue", "geo_point_value", kTcLatLng, "value_type"),
    FS_TC_OM("arrayValue", "array_value", kTcArrayValue, "value_type"),
    FS_TC_OM("mapValue", "map_value", kTcMapValue, "value_type"),
    FS_TC_OF("fieldReferenceValue", "field_reference_value", FS_TC_STR, "value_type"),
    FS_TC_OF("variableReferenceValue", "variable_reference_value", FS_TC_STR, "value_type"),
    FS_TC_OM("functionValue", "function_value", kTcFunction, "value_type"),
    FS_TC_OM("pipelineValue", "pipeline_value", kTcPipeline, "value_type"),
};
static const fs_tc_schema_t kTcValue = {"type.googleapis.com/google.firestore.v1.Value", kTcValueFields,
                                        sizeof(kTcValueFields) / sizeof(kTcValueFields[0])};

static femu_slice_t fs_value_key(femu_slice_t key) {
  for (size_t i = 0U; i < kTcValue.count; ++i) {
    femu_slice_t name = femu_slice_from_cstr(kTcValue.fields[i].json);
    femu_slice_t proto = femu_slice_from_cstr(kTcValue.fields[i].proto);
    if (key.len && femu_fs_tc_key(key.ptr, key.len, name.ptr, name.len, proto.ptr, proto.len)) return name;
  }
  return femu_slice_from_cstr("");
}
static const fs_tc_field_t kTcFieldReferenceFields[] = {FS_TC_F("fieldPath", "field_path", FS_TC_STR)};
FS_TC_SCHEMA(kTcFieldReference, "type.googleapis.com/google.firestore.v1.StructuredQuery.FieldReference",
             kTcFieldReferenceFields);
static const fs_tc_field_t kTcProjectionFields[] = {FS_TC_RM("fields", "fields", kTcFieldReference)};
FS_TC_SCHEMA(kTcProjection, "type.googleapis.com/google.firestore.v1.StructuredQuery.Projection", kTcProjectionFields);
static const fs_tc_field_t kTcCollectionSelectorFields[] = {
    FS_TC_F("collectionId", "collection_id", FS_TC_STR), FS_TC_F("allDescendants", "all_descendants", FS_TC_BOOL)};
FS_TC_SCHEMA(kTcCollectionSelector, "type.googleapis.com/google.firestore.v1.StructuredQuery.CollectionSelector",
             kTcCollectionSelectorFields);
static const fs_tc_field_t kTcCompositeFilterFields[] = {FS_TC_E("op", "op", kFsCompositeOperator),
                                                         FS_TC_RM("filters", "filters", kTcFilter)};
FS_TC_SCHEMA(kTcCompositeFilter, "type.googleapis.com/google.firestore.v1.StructuredQuery.CompositeFilter",
             kTcCompositeFilterFields);
static const fs_tc_field_t kTcFieldFilterFields[] = {FS_TC_M("field", "field", kTcFieldReference),
                                                     FS_TC_E("op", "op", kFsFieldOperator),
                                                     FS_TC_M("value", "value", kTcValue)};
FS_TC_SCHEMA(kTcFieldFilter, "type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter",
             kTcFieldFilterFields);
static const fs_tc_field_t kTcUnaryFilterFields[] = {FS_TC_E("op", "op", kFsUnaryOperator),
                                                     FS_TC_OM("field", "field", kTcFieldReference, "operand_type")};
FS_TC_SCHEMA(kTcUnaryFilter, "type.googleapis.com/google.firestore.v1.StructuredQuery.UnaryFilter",
             kTcUnaryFilterFields);
static const fs_tc_field_t kTcFilterFields[] = {
    FS_TC_OM("compositeFilter", "composite_filter", kTcCompositeFilter, "filter_type"),
    FS_TC_OM("fieldFilter", "field_filter", kTcFieldFilter, "filter_type"),
    FS_TC_OM("unaryFilter", "unary_filter", kTcUnaryFilter, "filter_type"),
};
static const fs_tc_schema_t kTcFilter = {"type.googleapis.com/google.firestore.v1.StructuredQuery.Filter",
                                         kTcFilterFields, sizeof(kTcFilterFields) / sizeof(kTcFilterFields[0])};
static const fs_tc_field_t kTcOrderFields[] = {FS_TC_M("field", "field", kTcFieldReference),
                                               FS_TC_E("direction", "direction", kFsDirection)};
FS_TC_SCHEMA(kTcOrder, "type.googleapis.com/google.firestore.v1.StructuredQuery.Order", kTcOrderFields);
static const fs_tc_field_t kTcCursorFields[] = {FS_TC_RM("values", "values", kTcValue),
                                                FS_TC_F("before", "before", FS_TC_BOOL)};
FS_TC_SCHEMA(kTcCursor, "type.googleapis.com/google.firestore.v1.Cursor", kTcCursorFields);
static const fs_tc_field_t kTcFindNearestFields[] = {
    FS_TC_M("vectorField", "vector_field", kTcFieldReference),
    FS_TC_M("queryVector", "query_vector", kTcValue),
    FS_TC_E("distanceMeasure", "distance_measure", kFsDistanceMeasure),
    FS_TC_F("limit", "limit", FS_TC_WRAP_INT32),
    FS_TC_F("distanceResultField", "distance_result_field", FS_TC_STR),
    FS_TC_F("distanceThreshold", "distance_threshold", FS_TC_WRAP_DOUBLE),
};
FS_TC_SCHEMA(kTcFindNearest, "type.googleapis.com/google.firestore.v1.StructuredQuery.FindNearest",
             kTcFindNearestFields);
static const fs_tc_field_t kTcStructuredQueryFields[] = {
    FS_TC_M("select", "select", kTcProjection),
    FS_TC_RM("from", "from", kTcCollectionSelector),
    FS_TC_M("where", "where", kTcFilter),
    FS_TC_RM("orderBy", "order_by", kTcOrder),
    FS_TC_M("startAt", "start_at", kTcCursor),
    FS_TC_M("endAt", "end_at", kTcCursor),
    FS_TC_F("offset", "offset", FS_TC_INT32),
    FS_TC_F("limit", "limit", FS_TC_WRAP_INT32),
    FS_TC_M("findNearest", "find_nearest", kTcFindNearest),
};
FS_TC_SCHEMA(kTcStructuredQuery, "type.googleapis.com/google.firestore.v1.StructuredQuery", kTcStructuredQueryFields);
static const fs_tc_field_t kTcCountFields[] = {FS_TC_F("upTo", "up_to", FS_TC_WRAP_INT64)};
FS_TC_SCHEMA(kTcCount, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery.Aggregation.Count",
             kTcCountFields);
static const fs_tc_field_t kTcFieldAggregationFields[] = {FS_TC_M("field", "field", kTcFieldReference)};
FS_TC_SCHEMA(kTcSum, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery.Aggregation.Sum",
             kTcFieldAggregationFields);
FS_TC_SCHEMA(kTcAvg, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery.Aggregation.Avg",
             kTcFieldAggregationFields);
static const fs_tc_field_t kTcAggregationFields[] = {
    FS_TC_OM("count", "count", kTcCount, "operator"),
    FS_TC_OM("sum", "sum", kTcSum, "operator"),
    FS_TC_OM("avg", "avg", kTcAvg, "operator"),
    FS_TC_F("alias", "alias", FS_TC_STR),
};
FS_TC_SCHEMA(kTcAggregation, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery.Aggregation",
             kTcAggregationFields);
static const fs_tc_field_t kTcStructuredAggregationQueryFields[] = {
    FS_TC_OM("structuredQuery", "structured_query", kTcStructuredQuery, "query_type"),
    FS_TC_RM("aggregations", "aggregations", kTcAggregation),
};
FS_TC_SCHEMA(kTcStructuredAggregationQuery, "type.googleapis.com/google.firestore.v1.StructuredAggregationQuery",
             kTcStructuredAggregationQueryFields);
static const fs_tc_field_t kTcExplainOptionsFields[] = {FS_TC_F("analyze", "analyze", FS_TC_BOOL)};
FS_TC_SCHEMA(kTcExplainOptions, "type.googleapis.com/google.firestore.v1.ExplainOptions", kTcExplainOptionsFields);
static const fs_tc_field_t kTcReadOnlyFields[] = {
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector")};
FS_TC_SCHEMA(kTcReadOnly, "type.googleapis.com/google.firestore.v1.TransactionOptions.ReadOnly", kTcReadOnlyFields);
static const fs_tc_field_t kTcReadWriteFields[] = {
    FS_TC_F("retryTransaction", "retry_transaction", FS_TC_BYTES),
    FS_TC_E("concurrencyMode", "concurrency_mode", kFsConcurrency)};
FS_TC_SCHEMA(kTcReadWrite, "type.googleapis.com/google.firestore.v1.TransactionOptions.ReadWrite", kTcReadWriteFields);
static const fs_tc_field_t kTcTransactionOptionsFields[] = {FS_TC_OM("readOnly", "read_only", kTcReadOnly, "mode"),
                                                            FS_TC_OM("readWrite", "read_write", kTcReadWrite, "mode")};
FS_TC_SCHEMA(kTcTransactionOptions, "type.googleapis.com/google.firestore.v1.TransactionOptions",
             kTcTransactionOptionsFields);
static const fs_tc_field_t kTcRequestOptionsFields[] = {
    {"requestTags", "request_tags", FS_TC_STR, NULL, NULL, true, NULL}};
FS_TC_SCHEMA(kTcRequestOptions, "type.googleapis.com/google.firestore.v1.RequestOptions", kTcRequestOptionsFields);
static const fs_tc_field_t kTcStructuredPipelineFields[] = {
    FS_TC_M("pipeline", "pipeline", kTcPipeline),
    FS_TC_F("options", "options", FS_TC_VALUE_MAP)};
FS_TC_SCHEMA(kTcStructuredPipeline, "type.googleapis.com/google.firestore.v1.StructuredPipeline", kTcStructuredPipelineFields);
static const fs_tc_field_t kTcExecutePipelineFields[] = {
    FS_TC_F("database", "database", FS_TC_STR),
    FS_TC_OM("structuredPipeline", "structured_pipeline", kTcStructuredPipeline, "pipeline_type"),
    FS_TC_OF("transaction", "transaction", FS_TC_BYTES, "consistency_selector"),
    FS_TC_OM("newTransaction", "new_transaction", kTcTransactionOptions, "consistency_selector"),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_F("autoCommitTransaction", "auto_commit_transaction", FS_TC_BOOL),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions)};
FS_TC_SCHEMA(kTcExecutePipeline, "type.googleapis.com/google.firestore.v1.ExecutePipelineRequest", kTcExecutePipelineFields);
static const fs_tc_field_t kTcRunQueryFields[] = {
    FS_TC_F("parent", "parent", FS_TC_STR),
    FS_TC_OM("structuredQuery", "structured_query", kTcStructuredQuery, "query_type"),
    FS_TC_OF("transaction", "transaction", FS_TC_BYTES, "consistency_selector"),
    FS_TC_OM("newTransaction", "new_transaction", kTcTransactionOptions, "consistency_selector"),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_M("explainOptions", "explain_options", kTcExplainOptions),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions),
};
FS_TC_SCHEMA(kTcRunQuery, "type.googleapis.com/google.firestore.v1.RunQueryRequest", kTcRunQueryFields);
static const fs_tc_field_t kTcRunAggregationQueryFields[] = {
    FS_TC_F("parent", "parent", FS_TC_STR),
    FS_TC_OM("structuredAggregationQuery", "structured_aggregation_query", kTcStructuredAggregationQuery, "query_type"),
    FS_TC_OF("transaction", "transaction", FS_TC_BYTES, "consistency_selector"),
    FS_TC_OM("newTransaction", "new_transaction", kTcTransactionOptions, "consistency_selector"),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_M("explainOptions", "explain_options", kTcExplainOptions),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions),
};
FS_TC_SCHEMA(kTcRunAggregationQuery, "type.googleapis.com/google.firestore.v1.RunAggregationQueryRequest",
             kTcRunAggregationQueryFields);
static const fs_tc_field_t kTcPartitionQueryFields[] = {
    FS_TC_F("parent", "parent", FS_TC_STR),
    FS_TC_OM("structuredQuery", "structured_query", kTcStructuredQuery, "query_type"),
    FS_TC_F("partitionCount", "partition_count", FS_TC_INT64),
    FS_TC_F("pageToken", "page_token", FS_TC_STR),
    FS_TC_F("pageSize", "page_size", FS_TC_INT32),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions),
};
FS_TC_SCHEMA(kTcPartitionQuery, "type.googleapis.com/google.firestore.v1.PartitionQueryRequest", kTcPartitionQueryFields);
static const fs_tc_field_t kTcListCollectionIdsFields[] = {
    FS_TC_F("parent", "parent", FS_TC_STR),
    FS_TC_F("pageSize", "page_size", FS_TC_INT32),
    FS_TC_F("pageToken", "page_token", FS_TC_STR),
    FS_TC_OF("readTime", "read_time", FS_TC_TIMESTAMP, "consistency_selector"),
    FS_TC_M("requestOptions", "request_options", kTcRequestOptions),
};
FS_TC_SCHEMA(kTcListCollectionIds, "type.googleapis.com/google.firestore.v1.ListCollectionIdsRequest",
             kTcListCollectionIdsFields);
/* バッチの他のフィールドは各メソッドが検査する。 */
static const fs_tc_field_t kTcBatchDatabaseFields[] = {FS_TC_F("database", "database", FS_TC_STR)};
FS_TC_SCHEMA(kTcBatchDatabase, NULL, kTcBatchDatabaseFields);
#undef FS_TC_F
#undef FS_TC_M
#undef FS_TC_E
#undef FS_TC_RM
#undef FS_TC_OF
#undef FS_TC_OM
#undef FS_TC_SCHEMA

#include "femu_fs_transcoder_echo.h"

/* Compact JSON of `v` as serde_json writes it (members in key order), within the echo bound. */
static void fs_tc_echo_json(femu_google_buf_t *w, const femu_json_val_t *v) {
  if (w->len >= w->capacity) return;
  switch (v->kind) {
    case FEMU_JSON_NULL: w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, "null", 4U); return;
    case FEMU_JSON_BOOL: {
      const char *value = v->u.bool_val ? "true" : "false";
      w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, value, strlen(value));
      return;
    }
    case FEMU_JSON_INT64: {
      char n[24];
      (void)snprintf(n, sizeof(n), "%lld", (long long)v->u.int64_val);
      w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, n, strlen(n));
      return;
    }
    case FEMU_JSON_DOUBLE: {
      char n[FEMU_JSON_F64_MAX_BYTES];
      (void)femu_json_format_f64(v->u.double_val, n);
      w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, n, strlen(n));
      return;
    }
    case FEMU_JSON_STRING:
      (void)femu_google_quote(w, FEMU_GOOGLE_JSON, v->u.str_val);
      return;
    case FEMU_JSON_ARRAY:
      w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, "[", 1U);
      for (size_t i = 0U;; i++) {
        uint32_t step = femu_fs_tc_echo_item(i, v->u.array_val.count, w->len, w->capacity);
        if (step == FEMU_FS_TC_END) break;
        if (step == FEMU_FS_TC_NEXT) w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, ",", 1U);
        fs_tc_echo_json(w, &v->u.array_val.items[i]);
      }
      w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, "]", 1U);
      return;
    case FEMU_JSON_OBJECT:
      w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, "{", 1U);
      for (size_t i = 0U;; i++) {
        uint32_t step = femu_fs_tc_echo_item(i, v->u.object_val.count, w->len, w->capacity);
        if (step == FEMU_FS_TC_END) break;
        if (step == FEMU_FS_TC_NEXT) w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, ",", 1U);
        femu_json_val_t key;
        memset(&key, 0, sizeof(key));
        key.kind = FEMU_JSON_STRING;
        key.u.str_val = v->u.object_val.members[i].key;
        fs_tc_echo_json(w, &key);
        w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, ":", 1U);
        fs_tc_echo_json(w, v->u.object_val.members[i].value);
      }
      w->len = fs_tc_bounded_puts(w->data, w->len, w->capacity, "}", 1U);
      return;
    default: return;
  }
}

/* The path of the member being checked (`structured_query.where.filters[1]`), within the bound. */
static femu_slice_t fs_tc_path(const fs_tc_checker_t *c) {
  char data[FS_TC_MAX_ECHO + 1];
  femu_google_buf_t path = {data, sizeof(data), 0};
  for (size_t i = 0U; i < c->depth; i++) {
    if (femu_fs_tc_echo_item(i, FS_TC_MAX_PATH, path.len, path.capacity) == FEMU_FS_TC_END) break;
    const fs_tc_segment_t *s = &c->path[i];
    if (s->field ? !femu_google_field(&path, femu_slice_from_cstr(s->field)) : !femu_google_index(&path, s->index, s->entry)) break;
  }
  char text[FS_TC_MAX_ECHO + 3];
  femu_google_buf_t b = {text, sizeof(text), 0};
  (void)femu_google_echo(&b, femu_slice_from_bytes((const uint8_t *)data, path.len));
  return femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)text, b.len));
}

/* Records a violation at the current path. `kind` selects its text:
 * 0 `Invalid value at '<path>' (<type>), <value>`, 1 an unknown member `key`, 2 a second member
 * `key` of `oneof`, 3 a refused timestamp of member `json` (`problem`). */
typedef struct {
  int kind;
  const char *type_name;
  const femu_json_val_t *value;
  femu_slice_t key;
  const char *oneof;
  const char *json;
  const char *problem;
} fs_tc_violation_t;

static void fs_tc_refuse(fs_tc_checker_t *c, const fs_tc_violation_t *v) {
  if (fs_tc_full(c->count) || c->oom) return;
  femu_slice_t path_sl = fs_tc_path(c);
  femu_slice_t desc;
  uint32_t kind = femu_fs_tc_diagnostic(v->kind);
  if (kind == FEMU_FS_TC_UNKNOWN) {
    desc = femu_google_description(c->arena, FEMU_GOOGLE_UNKNOWN, path_sl, (femu_slice_t){0}, FEMU_GOOGLE_BOUNDED, v->key);
  } else if (kind == FEMU_FS_TC_TIMESTAMP) {
    const char *detail = fs_fmt(c->arena, "Field '%s', %s", v->json, v->problem);
    if (!detail) { c->oom = true; return; }
    desc = femu_google_description(c->arena, FEMU_GOOGLE_INVALID, path_sl, femu_slice_from_cstr(v->type_name),
                                   FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(detail));
  } else {
    /* One extra byte distinguishes an exact fit from a cut through a UTF-8 sequence. */
    char prefix[FS_TC_MAX_ECHO + 1];
    femu_google_buf_t json = {prefix, sizeof(prefix), 0};
    femu_slice_t value = v->key;
    if (kind == FEMU_FS_TC_VALUE) {
      fs_tc_echo_json(&json, v->value);
      value = femu_slice_from_bytes((const uint8_t *)json.data, json.len);
    }
    char data[FS_TC_MAX_ECHO + 3];
    femu_google_buf_t b = {data, sizeof(data), 0};
    (void)femu_google_echo(&b, value);
    desc = femu_google_description(c->arena, kind == FEMU_FS_TC_VALUE ? FEMU_GOOGLE_INVALID : FEMU_GOOGLE_ONEOF, path_sl,
                                   femu_slice_from_cstr(kind == FEMU_FS_TC_VALUE ? v->type_name : v->oneof), FEMU_GOOGLE_LITERAL,
                                   femu_slice_from_bytes((const uint8_t *)data, b.len));
  }
  size_t next;
  if (!femu_fs_tc_commit(c->count, path_sl.ptr != NULL, desc.ptr != NULL, &next)) {
    c->oom = true;
    return;
  }
  c->fields[c->count] = path_sl;
  c->descriptions[c->count] = desc;
  c->count = next;
}

static void fs_tc_refuse_value(fs_tc_checker_t *c, const fs_tc_field_t *f, const femu_json_val_t *value) {
  fs_tc_violation_t v;
  memset(&v, 0, sizeof(v));
  v.kind = 0;
  v.type_name = fs_tc_kind_name(f->kind, f->enumeration ? f->enumeration->type_url : NULL,
                                f->message ? f->message->type_url : NULL);
  v.value = value;
  fs_tc_refuse(c, &v);
}

/* An integer from a JSON number (a double with no fraction counts) or a decimal string. */
static bool fs_tc_integer(const femu_json_val_t *v, int64_t min, int64_t max, int64_t *out) {
  bool floating = v->kind == FEMU_JSON_DOUBLE;
  double d = floating ? v->u.double_val : 0.0;
  uint32_t source = femu_fs_tc_integer_source(v->kind, floating && d == floor(d), floating && fabs(d) < 9.0e18);
  int64_t n;
  if (source == FEMU_FS_TC_READ_INTEGER) n = v->u.int64_val;
  else if (source == FEMU_FS_TC_CAST_INTEGER) n = (int64_t)d;
  else if (source == FEMU_FS_TC_PARSE_INTEGER) {
    if (!fs_rust_parse_int(v->u.str_val, true, &n)) return false;
  } else return false;
  if (!femu_fs_tc_integer_range(n, min, max)) return false;
  if (out != NULL) *out = n;
  return true;
}

/* A double from its text: exactly `NaN`, `Infinity` or `-Infinity`, else a decimal that stays finite. */
static bool fs_tc_double_text(femu_slice_t text, double *out) {
  if (!femu_parse_f64(text.ptr, text.len, out)) return false;
  return isfinite(*out) || femu_fs_tc_nonfinite_text(text.ptr, text.len);
}

/* Whether the transcoder takes `v` for a scalar or enum member (`transcode.rs` check_scalar). */
static bool fs_tc_scalar_ok(const fs_tc_field_t *f, const femu_json_val_t *v) {
  if (f->kind == FS_TC_DOUBLE && v->kind == FEMU_JSON_UINT64) return true;
  switch (femu_fs_tc_scalar(f->kind, v->kind)) {
    case FEMU_FS_TC_SCALAR_VALID: return true;
    case FEMU_FS_TC_SCALAR_ENUM_NAME:
      return fs_tc_named_value(f->enumeration, v->u.str_val, true) != NULL;
    case FEMU_FS_TC_SCALAR_INT32: return fs_tc_integer(v, INT32_MIN, INT32_MAX, NULL);
    case FEMU_FS_TC_SCALAR_INT64: return fs_tc_integer(v, INT64_MIN, INT64_MAX, NULL);
    case FEMU_FS_TC_SCALAR_BOOL_TEXT:
      return v->u.str_val.len && femu_fs_tc_boolean_text(v->u.str_val.ptr, v->u.str_val.len);
    case FEMU_FS_TC_SCALAR_DOUBLE_TEXT: {
      double d = 0.0;
      return fs_tc_double_text(v->u.str_val, &d);
    }
    default: return false;
  }
}

static void fs_tc_message(fs_tc_checker_t *c, const fs_tc_schema_t *schema, const femu_json_val_t *object);

static void fs_tc_kind(fs_tc_checker_t *c, const fs_tc_field_t *f, const femu_json_val_t *v) {
  switch (femu_fs_tc_visit(f->kind, v->kind)) {
    case FEMU_FS_TC_MESSAGE:
      fs_tc_message(c, f->message, v);
      return;
    case FEMU_FS_TC_MAP:
      for (size_t i = 0U; i < v->u.object_val.count && !fs_tc_full(c->count) && !c->oom; i++) {
        const femu_json_val_t *entry = v->u.object_val.members[i].value;
        if (entry->kind != FEMU_JSON_OBJECT) continue;
        if (!fs_tc_push(c, NULL, i, true)) return;
        fs_tc_message(c, &kTcValue, entry);
        c->depth--;
      }
      return;
    case FEMU_FS_TC_WRAPPER: {
      size_t count = v->kind == FEMU_JSON_OBJECT ? v->u.object_val.count : 0U;
      bool value_key = count == 1U && femu_slice_eq(v->u.object_val.members[0].key, femu_slice_from_cstr("value"));
      if (femu_fs_tc_unwrap(v->kind, count, value_key)) {
        fs_tc_kind(c, f, v->u.object_val.members[0].value);
        return;
      }
      fs_tc_field_t inner = *f;
      inner.kind = (fs_tc_kind_t)femu_fs_tc_underlying(f->kind);
      if (!fs_tc_push(c, "value", 0U, false)) return;
      fs_tc_kind(c, &inner, v);
      c->depth--;
      return;
    }
    case FEMU_FS_TC_TIME: {
      femu_slice_t text = v->u.str_val;
      size_t first_dash, first_dot;
      const char *problem = fs_tc_timestamp_problem(text.len ? text.ptr : (const uint8_t *)"", text.len, &first_dash, &first_dot);
      if (problem != NULL) {
        fs_tc_violation_t t;
        memset(&t, 0, sizeof(t));
        t.kind = 3;
        t.type_name = "type.googleapis.com/google.protobuf.Timestamp";
        t.json = f->json;
        t.problem = problem;
        fs_tc_refuse(c, &t);
      }
      return;
    }
    case FEMU_FS_TC_SCALAR:
      if (fs_tc_scalar_ok(f, v)) return;
      break;
    default: break;
  }
  fs_tc_refuse_value(c, f, v);
}

static void fs_tc_message(fs_tc_checker_t *c, const fs_tc_schema_t *schema, const femu_json_val_t *object) {
  const char *oneofs[FS_TC_MAX_ONEOFS];
  size_t oneof_count = 0U;
  for (size_t i = 0U; i < object->u.object_val.count; i++) {
    if (fs_tc_full(c->count) || c->oom) break;
    femu_slice_t key = object->u.object_val.members[i].key;
    const femu_json_val_t *value = object->u.object_val.members[i].value;
    const fs_tc_field_t *f = NULL;
    for (size_t k = 0U; k < schema->count && f == NULL; k++) {
      femu_slice_t json = femu_slice_from_cstr(schema->fields[k].json);
      femu_slice_t proto = femu_slice_from_cstr(schema->fields[k].proto);
      if (key.len && femu_fs_tc_key(key.ptr, key.len, json.ptr, json.len, proto.ptr, proto.len)) f = &schema->fields[k];
    }
    uint32_t action = femu_fs_tc_field(f != NULL, f ? value->kind : FEMU_FS_Q_MISSING, f ? f->kind : 0U, f && f->enumeration == &kFsNullValue);
    if (action == FEMU_FS_TC_UNKNOWN_FIELD) {
      fs_tc_violation_t u;
      memset(&u, 0, sizeof(u));
      u.kind = 1;
      u.key = key;
      fs_tc_refuse(c, &u);
      continue;
    }
    if (action == FEMU_FS_TC_DEFAULT_FIELD) continue;
    if (f->oneof != NULL) {
      bool seen = false;
      for (size_t k = 0U; k < oneof_count; k++) seen = seen || strcmp(oneofs[k], f->oneof) == 0;
      size_t next;
      uint32_t group = femu_fs_tc_group(seen, oneof_count, &next);
      if (group == FEMU_FS_TC_DUPLICATE_GROUP) {
        fs_tc_violation_t o;
        memset(&o, 0, sizeof(o));
        o.kind = 2;
        o.key = key;
        o.oneof = f->oneof;
        fs_tc_refuse(c, &o);
        continue;
      }
      if (group == FEMU_FS_TC_RECORD_GROUP) {
        oneofs[oneof_count] = f->oneof;
        oneof_count = next;
      }
    }
    if (!fs_tc_push(c, f->proto, 0U, false)) return;
    uint32_t repetition = femu_fs_tc_repetition(f->repeated, value->kind);
    if (repetition == FEMU_FS_TC_SINGLE) {
      fs_tc_kind(c, f, value);
    } else if (repetition == FEMU_FS_TC_ARRAY) {
      for (size_t k = 0U; k < value->u.array_val.count && !fs_tc_full(c->count) && !c->oom; k++) {
        if (!fs_tc_push(c, NULL, k, false)) return;
        fs_tc_kind(c, f, &value->u.array_val.items[k]);
        c->depth--;
      }
    } else {
      fs_tc_refuse_value(c, f, value);
    }
    c->depth--;
  }
}

static void fs_tc_root(fs_tc_checker_t *c, const fs_tc_schema_t *schema, const femu_json_val_t *body) {
  if (femu_fs_tc_visit(FS_TC_MESSAGE, body->kind) == FEMU_FS_TC_MESSAGE) {
    fs_tc_message(c, schema, body);
  } else {
    c->descriptions[0] = femu_google_description(c->arena, FEMU_GOOGLE_ROOT, (femu_slice_t){0}, (femu_slice_t){0}, FEMU_GOOGLE_RAW, (femu_slice_t){0});
    if (!c->descriptions[0].ptr) c->oom = true;
    c->count = 1U;
  }
}

static bool fs_tc_descriptions(const fs_tc_checker_t *c, femu_slice_t *message) {
  size_t capacity = 0U;
  for (size_t i = 0U; i < c->count; i++) {
    size_t next;
    if (!femu_fs_tc_join(capacity, i != 0U, c->descriptions[i].len, SIZE_MAX - 1U, &next)) return false;
    capacity = next;
  }
  svc_buf_t m;
  sbuf_init(&m, c->arena, capacity);
  for (size_t i = 0U; i < c->count; i++) {
    if (i > 0U) (void)sbuf_put_byte(&m, '\n');
    (void)sbuf_put(&m, c->descriptions[i].ptr, c->descriptions[i].len);
  }
  return sbuf_finish_arena(&m, message);
}

/* Production's `BadRequest` with all reported transcoder violations. Returns false when the body passes. */
static bool fs_reply_schema_refusal(const femu_json_val_t *body,
                                    const fs_tc_schema_t *schema,
                                    bool streaming,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_ct,
                                    femu_slice_t *out_body) {
  fs_tc_checker_t *c = (fs_tc_checker_t *)femu_arena_alloc(arena, sizeof(fs_tc_checker_t));
  if (c != NULL) {
    memset(c, 0, sizeof(*c));
    c->arena = arena;
    fs_tc_root(c, schema, body);
  }
  uint32_t response = femu_fs_tc_response(c != NULL, c && c->oom, c ? c->count : 0U, streaming);
  if (response == FEMU_FS_TC_PASS) return false;
  if (response == FEMU_FS_TC_OOM || response == FEMU_FS_TC_STREAM_OOM) {
    if (response == FEMU_FS_TC_STREAM_OOM) (void)reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    else (void)reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    return true;
  }
  svc_buf_t b;
  sbuf_init(&b, arena, 512U);
  if (response == FEMU_FS_TC_STREAM_REPLY) (void)sbuf_put_byte(&b, '[');
  (void)sbuf_puts(&b, "{\"error\":{\"code\":400,\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[");
  for (size_t i = 0U; i < c->count; i++) {
    if (i > 0U) (void)sbuf_put_byte(&b, ',');
    (void)sbuf_puts(&b, "{\"description\":");
    (void)sbuf_put_json_str(&b, c->descriptions[i]);
    if (c->fields[i].len > 0U) {
      (void)sbuf_puts(&b, ",\"field\":");
      (void)sbuf_put_json_str(&b, c->fields[i]);
    }
    (void)sbuf_put_byte(&b, '}');
  }
  (void)sbuf_puts(&b, "]}],\"message\":");
  femu_slice_t message;
  if (!fs_tc_descriptions(c, &message)) b.oom = true;
  else (void)sbuf_put_json_str(&b, message);
  (void)sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\"}}");
  if (response == FEMU_FS_TC_STREAM_REPLY) (void)sbuf_put_byte(&b, ']');
  if (!sbuf_finish_arena(&b, out_body)) {
    if (streaming) (void)reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    else (void)reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    return true;
  }
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_ct = "application/json";
  return true;
}

/* The JSON parser bounds the nesting of composite filters. */
static bool fs_rq_has_unary(const femu_json_val_t *where) {
  bool json = fs_jget(where, "unaryFilter") != NULL;
  bool proto = !json && fs_jget(where, "unary_filter") != NULL;
  const femu_json_val_t *filters = json || proto ? NULL : fs_jget(fs_jget(where, "compositeFilter"), "filters");
  uint32_t action = femu_fs_tc_unary(json, proto, filters ? filters->kind : FEMU_FS_Q_MISSING);
  if (action == FEMU_FS_TC_HAS_UNARY) return true;
  if (action == FEMU_FS_TC_SEARCH_UNARY) {
    for (size_t i = 0U; i < filters->u.array_val.count; i++) {
      if (fs_rq_has_unary(&filters->u.array_val.items[i])) return true;
    }
  }
  return false;
}

/* Answers a `:runQuery` / `:runAggregationQuery` body the reference's parser refuses, in its
 * words (`rest/mod.rs` query_parse_status); false when the parser reads it. */
static bool fs_reply_query_parse_refusal(const femu_json_val_t *body,
                                         bool production,
                                         bool aggregation,
                                         bool counts_checked,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_ct,
                                         femu_slice_t *out_body) {
  const fs_tc_schema_t *schema = aggregation ? &kTcRunAggregationQuery : &kTcRunQuery;
  /* Production's transcoder refuses a body that is not the request message (a root that is not an object, a
   * top-level name the message lacks) before any other check. */
  if (production && fs_reply_schema_refusal(body, schema, true, arena, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  /* `explainOptions` other than `{"analyze": <bool>}` is the transcoder's refusal, before any other check. */
  const femu_json_val_t *eo = body->kind == FEMU_JSON_OBJECT ? fs_jget(body, "explainOptions") : NULL;
  if (!fs_jnull(eo) &&
      fs_reply_schema_refusal(body, schema, true, arena, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  const femu_json_val_t *query = fs_jget(body, aggregation ? "structuredAggregationQuery" : "structuredQuery");
  const femu_json_val_t *structured = aggregation ? fs_jget(query, "structuredQuery") : query;
  bool unary = production && fs_rq_has_unary(fs_jget(structured, "where"));
  if (femu_fs_tc_recheck(production, query ? query->kind : FEMU_FS_Q_MISSING, unary) &&
      fs_reply_schema_refusal(body, schema, true, arena, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  const char *refusal = fs_rq_body(body, aggregation, production, counts_checked, arena);
  if (refusal == kFsQueryJsonRefused) {
    if (production && fs_reply_schema_refusal(body, schema, true, arena, out_status, out_reason, out_ct, out_body)) return true;
    refusal = s_fs_map_detail;
  }
  uint32_t issue = femu_fs_tc_query_refusal(refusal != NULL, refusal == kFsQueryOom, refusal == kFsQueryValueRefused,
                                            refusal == kFsUnknownFieldOperator);
  if (issue == FEMU_FS_TC_PASS) return false;
  if (issue == FEMU_FS_TC_OOM) {
    return reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  if (issue == FEMU_FS_TC_INVALID) {
    return reply_svc_err_stream(NULL, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_ct, out_body);
  }
  if (issue == FEMU_FS_TC_SCHEMA &&
      fs_reply_schema_refusal(body, schema, true, arena, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  femu_slice_t inner;
  (void)reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", refusal, out_status, out_reason, out_ct, &inner);
  svc_buf_t b;
  if (!femu_fs_listing_groups_fit(inner.len, 2U, SIZE_MAX - 1U)) {
    return reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  sbuf_init(&b, arena, inner.len + 2U);
  (void)sbuf_put_byte(&b, '[');
  (void)sbuf_put(&b, inner.ptr, inner.len);
  (void)sbuf_put_byte(&b, ']');
  if (!sbuf_finish_arena(&b, out_body)) {
    return reply_svc_err_stream(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  return true;
}

/* The strict ProtoJSON offset is scalar. Limit permits unwrapping a single value field at every level. */
static bool fs_rest_query_counts(const femu_json_val_t *query, fs_rest_query_counts_t *out) {
  const femu_json_val_t *offset = fs_jget(query, "offset");
  const femu_json_val_t *limit = fs_jget(query, "limit");
  *out = (fs_rest_query_counts_t){0};
  if (!fs_jnull(offset) && !fs_tc_integer(offset, INT32_MIN, INT32_MAX, &out->offset)) return false;
  out->has_limit = !fs_jnull(limit);
  if (!out->has_limit) return true;
  for (;;) {
    size_t count = limit->kind == FEMU_JSON_OBJECT ? limit->u.object_val.count : 0U;
    bool value_key = count == 1U && femu_slice_eq(limit->u.object_val.members[0].key, femu_slice_from_cstr("value"));
    if (!femu_fs_tc_unwrap(limit->kind, count, value_key)) break;
    limit = limit->u.object_val.members[0].value;
  }
  return fs_tc_integer(limit, INT32_MIN, INT32_MAX, &out->limit);
}

/* Only the strict decoder normalizes counts. The emulator consults the schema for unknown field operators. */
static bool fs_partition_parse_refusal(const femu_json_val_t *body,
                                       const femu_json_val_t *query,
                                       fs_rest_query_counts_t *counts,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_content_type,
                                       femu_slice_t *out_body) {
  bool strict = counts != NULL;
  if (strict && !fs_rest_query_counts(query, counts)) FS_PARTITION_REFUSE(kFsPayloadInvalid);
  const char *refusal = fs_rq_structured_query(query, arena, strict, strict);
  uint32_t action = femu_fs_tc_partition_refusal(strict, refusal != NULL, refusal == kFsUnknownFieldOperator,
                                                 refusal == kFsQueryOom, refusal == kFsQueryJsonRefused);
  if (action == FEMU_FS_TC_PASS) return false;
  if (action == FEMU_FS_TC_SCHEMA &&
      fs_reply_schema_refusal(body, &kTcPartitionQuery, false, arena, out_status, out_reason, out_content_type, out_body)) return true;
  if (action == FEMU_FS_TC_OOM)
    return reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  if (action == FEMU_FS_TC_DETAIL) refusal = s_fs_map_detail;
  FS_PARTITION_REFUSE(refusal);
}

#undef FS_PARTITION_REFUSE

/* Decode a REST RunQuery request without looking up snapshots or transactions.
 * False means the response already contains the request error. */
/* A REST parent document `segments[6..end)` with an ID Firestore refuses: notes the full name so the INVALID_ARGUMENT
 * reply carries production's "invalid parent: segment N: ..." text (`fs_doc_name_refusal`), as the reference's
 * `parse_parent` does for ListDocuments and RunQuery. */
static bool fs_note_rest_parent(const femu_rest_path_t *route, size_t end, femu_arena_t *arena) {
  if (femu_fs_tc_parent(end, FEMU_REST_MAX_SEGMENTS) != FEMU_FS_TC_DOCUMENT) return false;
  bool refused = false;
  for (size_t i = 6U; i < end && !refused; i++) {
    femu_slice_t id = route->segments[i];
    uint64_t key;
    refused = !femu_fs_query_key_segment(femu_firestore_validate_id(id), i % 2U == 0U, femu_ok_numeric_id(id.ptr, id.len, &key));
  }
  if (!refused) return false;
  svc_buf_t name;
  sbuf_init(&name, arena, 128U);
  for (size_t i = 1U;; i++) {
    uint32_t step = femu_fs_tc_segment(i, end, FEMU_REST_MAX_SEGMENTS, false);
    if (step == FEMU_FS_TC_END) break;
    if (step == FEMU_FS_TC_NEXT) (void)sbuf_put_byte(&name, '/');
    (void)sbuf_put(&name, route->segments[i].ptr, route->segments[i].len);
  }
  femu_slice_t full;
  if (sbuf_finish_arena(&name, &full)) s_fs_refused_name = full;
  return true;
}

static bool fs_decode_rest_run_query(femu_services_t *svc,
                                     const femu_rest_path_t *route,
                                     const femu_json_val_t *parsed_body,
                                     femu_arena_t *arena,
                                     femu_json_val_t *out_json,
                                     femu_structured_query_t *out_query,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_ct,
                                     femu_slice_t *out_body) {
  femu_slice_t parent_rel = femu_slice_from_cstr("");
  uint32_t path = femu_fs_tc_parent(route->segment_count, FEMU_REST_MAX_SEGMENTS);
  if (path == FEMU_FS_TC_BAD_PATH) {
    (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_ct, out_body);
    return false;
  }
  if (path != FEMU_FS_TC_ROOT_PATH) {
    svc_buf_t parent;
    sbuf_init(&parent, arena, 128U);
    for (size_t i = 6U;; i++) {
      uint32_t step = femu_fs_tc_segment(i, route->segment_count, FEMU_REST_MAX_SEGMENTS, true);
      if (step == FEMU_FS_TC_END) break;
      if (step == FEMU_FS_TC_NEXT) (void)sbuf_put_byte(&parent, '/');
      (void)sbuf_put(&parent, route->segments[i].ptr, route->segments[i].len);
    }
    if (!sbuf_finish_arena(&parent, &parent_rel)) {
      (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
      return false;
    }
  }

  if (path == FEMU_FS_TC_COLLECTION && svc->profile.kind == FEMU_PROFILE_STRICT) {
    if (route->segment_count == 7U && fs_jget(parsed_body, "structuredQuery") != NULL) {
      (void)reply_fs_field_violation("Invalid JSON payload received. Unknown name \"structuredQuery\" at 'document': Cannot find field.",
                                     femu_slice_from_cstr("document"), arena, out_status, out_reason, out_ct, out_body);
      return false;
    }
    svc_buf_t name;
    sbuf_init(&name, arena, 128U);
    for (size_t i = 1U; i < route->segment_count; i++) {
      if (i > 1U) (void)sbuf_put_byte(&name, '/');
      (void)sbuf_put(&name, route->segments[i].ptr, route->segments[i].len);
    }
    femu_value_t key = {.kind = FEMU_VAL_REFERENCE};
    femu_svc_err_t error = FEMU_SVC_ERR_OOM;
    if (sbuf_finish_arena(&name, &key.u.slice_val))
      error = fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_cursor_document_refusal(&key, arena));
    (void)reply_svc_err_stream(svc, error, arena, out_status, out_reason, out_ct, out_body);
    return false;
  }

  *out_json = *parsed_body;
  const femu_json_val_t *query = out_json->kind == FEMU_JSON_OBJECT
                                    ? fs_jget(out_json, "structuredQuery")
                                    : NULL;
  fs_rest_query_counts_t counts;
  const fs_rest_query_counts_t *strict_counts = NULL;
  if (femu_fs_tc_normalize(svc->profile.kind == FEMU_PROFILE_STRICT, query ? query->kind : FEMU_FS_Q_MISSING)) {
    if (!fs_rest_query_counts(query, &counts)) {
      if (!fs_reply_schema_refusal(out_json, &kTcRunQuery, true, arena, out_status, out_reason, out_ct, out_body)) {
        (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_ct, out_body);
      }
      return false;
    }
    strict_counts = &counts;
  }
  if (fs_reply_query_parse_refusal(out_json, svc->profile.kind == FEMU_PROFILE_STRICT, false, strict_counts != NULL, arena, out_status, out_reason, out_ct, out_body)) {
    return false;
  }
  if (strict_counts) {
    bool oom = false;
    const char *problem = fs_cursor_typed_bytes_problem(query, arena, &oom);
    femu_svc_err_t error = (femu_svc_err_t)femu_fs_tc_cursor_error(problem != NULL, oom);
    if (error != FEMU_SVC_OK) {
      if (error == FEMU_SVC_ERR_INVALID_ARGUMENT) error = fs_record_error(svc, error, problem);
      (void)reply_svc_err_stream(svc, error, arena, out_status, out_reason, out_ct, out_body);
      return false;
    }
  }
  /* The reference reads the parent before the query. */
  if (fs_note_rest_parent(route, route->segment_count, arena)) {
    (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_ct, out_body);
    return false;
  }
  if (query == NULL || !parse_json_structured_query(query, strict_counts != NULL, parent_rel, arena, strict_counts, out_query)) {
    if (s_fs_decode_detail != NULL) {
      (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, s_fs_decode_detail);
    }
    (void)reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_ct, out_body);
    return false;
  }
  return true;
}

static bool fs_reply_foreign_run_query(femu_services_t *svc,
                                        const femu_rest_path_t *route,
                                        const femu_json_val_t *parsed_body,
                                        femu_arena_t *arena,
                                        uint16_t *out_status,
                                        const char **out_reason,
                                        const char **out_ct,
                                        femu_slice_t *out_body) {
  femu_json_val_t json;
  femu_structured_query_t query;
  if (!fs_decode_rest_run_query(svc, route, parsed_body, arena, &json, &query, out_status, out_reason, out_ct, out_body)) {
    return true;
  }
  femu_svc_err_t nearest = validate_find_nearest_clause(svc, &query);
  fs_json_read_selector_t selector;
  femu_svc_err_t selected = nearest == FEMU_SVC_OK ? fs_parse_json_read_selector(svc, &json, arena, &selector) : FEMU_SVC_OK;
  femu_svc_err_t validation = FEMU_SVC_OK;
  if (nearest == FEMU_SVC_OK && selected == FEMU_SVC_OK) {
    validation = validate_structured_query(svc, arena, &query, route->segments[2], route->segments[4]);
  }
  femu_svc_err_t err = (femu_svc_err_t)femu_fs_tc_foreign(nearest, selected, validation);
  return reply_svc_err_stream(svc, err, arena, out_status, out_reason, out_ct, out_body);
}

#include "femu_fs_rpc_fields.h"
#include "femu_fs_rpc_query.h"
#include "femu_fs_managed_policy.h"
#include "femu_fs_resource_scan.h"
#include "femu_fs_routes.h"
#include "femu_svc_ascii.h"

_Static_assert(FEMU_FS_ADMIN_DB_UNKNOWN == 0 && FEMU_FS_ADMIN_DB_LIVE == 1 && FEMU_FS_ADMIN_DB_DELETED == 2 &&
               FEMU_FS_ADMIN_DB_DATASTORE == 3 && FEMU_FS_ADMIN_DB_NO_NATIVE_ACCESS == 4, "Firestore catalog states");
_Static_assert(FEMU_VAL_REFERENCE == 7 && FEMU_VAL_ARRAY == 9 && FEMU_VAL_MAP == 11 && FEMU_MAX_NESTING_DEPTH == 20,
               "Firestore import traversal");

/* --- Firestore REST route table (reference `rest/mod.rs` `classify` / `CUSTOM_METHODS`) --- */

/* The plain-text 404 the reference answers for a path or method its route table does not hold. */
static bool reply_not_found_text(uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_ct,
                                 femu_slice_t *out_body) {
  *out_status = 404U;
  *out_reason = "Not Found";
  *out_ct = "text/plain; charset=utf-8";
  *out_body = femu_slice_from_cstr("Not Found\n");
  return true;
}

/* Index zero denotes an absent method. A nonempty suffix must match the candidate in full. */
static const char *const fs_method_names[] = {
    "", "commit", "batchWrite", "batchGet", "beginTransaction", "rollback", "runQuery",
    "runAggregationQuery", "listCollectionIds", "partitionQuery", "executePipeline"};
_Static_assert(sizeof(fs_method_names) / sizeof(fs_method_names[0]) == FEMU_FS_METHOD_PIPELINE + 1, "Firestore method table");

static femu_svc_err_t fs_admit_database(femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_arena_t *arena);

static femu_svc_err_t fs_admin_refusal(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                        femu_arena_t *arena, bool *out_live);

/* Pipeline execution uses the Firestore decoder and store helpers defined above. */
#include "femu_pipeline_exec.inc"


bool femu_services_valid_project_database(femu_slice_t project, femu_slice_t database) {
  return femu_fs_lowercase_id(project.ptr, project.len) && femu_fs_database_id(database.ptr, database.len);
}

bool femu_services_declare_database(femu_services_t *svc, femu_slice_t database_id) {
  if (!femu_fs_database_id(database_id.ptr, database_id.len) || database_id.len >= FEMU_FS_DATABASE_ID_MAX) return false;
  for (size_t i = 0U; i < svc->fs_declared_db_count; i++) {
    if (femu_fs_byte_key_matches((const uint8_t *)svc->fs_declared_db[i], svc->fs_declared_db_len[i],
                                    database_id.ptr, database_id.len)) {
      return true;
    }
  }
  if (svc->fs_declared_db_count >= FEMU_FS_MAX_DECLARED_DATABASES) return false;
  if (svc->fs_declared_db_count == svc->fs_declared_db_capacity) {
    size_t next = femu_capacity_next(svc->fs_declared_db_capacity, FEMU_FS_MAX_DECLARED_DATABASES);
    void *entries = realloc(svc->fs_declared_db, next * sizeof(*svc->fs_declared_db));
    if (!entries) return false;
    svc->fs_declared_db = entries;
    svc->fs_declared_db_capacity = next;
  }
  size_t k = svc->fs_declared_db_count++;
  memcpy(svc->fs_declared_db[k], database_id.ptr, database_id.len);
  svc->fs_declared_db_len[k] = (uint8_t)database_id.len;
  return true;
}

/* Whether a database exists without a request having created it (reference `local.rs`
 * `database_exists_unprompted`): `(default)`, or one declared. */
bool fs_database_exists_unprompted(const femu_services_t *svc, femu_slice_t db) {
  if (femu_fs_default_database(db.ptr, db.len)) return true;
  for (size_t i = 0U; i < svc->fs_declared_db_count; i++) {
    if (femu_fs_byte_key_matches((const uint8_t *)svc->fs_declared_db[i], svc->fs_declared_db_len[i], db.ptr, db.len)) {
      return true;
    }
  }
  return false;
}

/* Production's NOT_FOUND text for a database that does not exist (`DecodeError::UnknownDatabase`). */
static const char *fs_unknown_database_text(femu_arena_t *arena, femu_slice_t proj, femu_slice_t db) {
  return fs_fmt(arena,
                "The database %.*s does not exist for project %.*s Please visit "
                "https://console.cloud.google.com/datastore/setup?project=%.*s to add a Cloud Datastore or "
                "Cloud Firestore database. ",
                (int)db.len, (const char *)db.ptr, (int)proj.len, (const char *)proj.ptr, (int)proj.len,
                (const char *)proj.ptr);
}

/* What the Admin catalog says of a data-plane request (reference `local.rs` `admin_refusal`, `catalog.rs`
 * `data_plane_refusal`), under either profile and in production's words, as the reference's: a Datastore-mode
 * database and an Enterprise database without Firestore data access are FAILED_PRECONDITION; a database that exists
 * without a create (`(default)`, the declared ones) and was deleted is NOT_FOUND. `*out_live`: the catalog holds the
 * database (it exists whatever the profile's implicit creation says). */
static femu_svc_err_t fs_admin_refusal(femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_arena_t *arena,
                                       bool *out_live) {
  *out_live = false;
  femu_fs_admin_db_state_t state = femu_fs_admin_database_state(svc, proj, db);
  bool declared = state == FEMU_FS_ADMIN_DB_DELETED && fs_database_exists_unprompted(svc, db);
  switch (femu_fs_catalog_action(state, true, declared)) {
    case FEMU_FS_ADMIN_DB_DATASTORE:
      svc->fs_err_detail = fs_fmt(arena,
                                  "The Cloud Firestore API is not available for Firestore in Datastore Mode database "
                                  "projects/%.*s/databases/%.*s.",
                                  (int)proj.len, (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
      svc->fs_err_detail_code = FEMU_SVC_ERR_FAILED_PRECONDITION;
      return FEMU_SVC_ERR_FAILED_PRECONDITION;
    case FEMU_FS_ADMIN_DB_NO_NATIVE_ACCESS:
      svc->fs_err_detail =
          "Access to this database via the Firestore in Native mode API is disabled. Database Data Access modes are "
          "configured when a database is created, and cannot be changed.";
      svc->fs_err_detail_code = FEMU_SVC_ERR_FAILED_PRECONDITION;
      return FEMU_SVC_ERR_FAILED_PRECONDITION;
    case FEMU_FS_ADMIN_DB_LIVE:
      *out_live = true;
      return FEMU_SVC_OK;
    case FEMU_FS_ADMIN_DB_DELETED:
      svc->fs_err_detail = fs_unknown_database_text(arena, proj, db);
      svc->fs_err_detail_code = FEMU_SVC_ERR_NOT_FOUND;
      return FEMU_SVC_ERR_NOT_FOUND;
    case FEMU_FS_ADMIN_DB_UNKNOWN:
      break;
  }
  return FEMU_SVC_OK;
}

/* Whether a data-plane request may reach the database `db` of project `proj` (reference `local.rs` `open_database`
 * and `admin_refusal`): with `projects.unknownProjects` `refuse` under the strict profile only the daemon's project
 * and the projects of its named sessions exist (`Permission denied on resource project {p}.`); then the Admin
 * catalog's refusals (`fs_admin_refusal`); without implicit database creation (strict) a database nothing created is
 * production's NOT_FOUND; an id that cannot be a database names none under either profile. */
static femu_svc_err_t fs_admit_database(femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_arena_t *arena) {
  if (femu_fs_project_restricted(svc->profile.kind == FEMU_PROFILE_STRICT, svc->profile.refuse_unknown_projects, svc->project_id.len) &&
      !femu_slice_eq(proj, svc->project_id) && !femu_session_is_named(svc, proj)) {
    return fs_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED,
                   fs_fmt(arena, "Permission denied on resource project %.*s.", (int)proj.len, (const char *)proj.ptr));
  }
  bool live = false;
  femu_svc_err_t refusal = fs_admin_refusal(svc, proj, db, arena, &live);
  if (refusal != FEMU_SVC_OK || live) return refusal;
  bool valid = femu_fs_database_id(db.ptr, db.len);
  bool implicit = svc->profile.implicit_database_creation;
  bool declared = valid && !implicit && fs_database_exists_unprompted(svc, db);
  if (!femu_fs_database_available(valid, declared, implicit, false, false)) {
    femu_slice_t ignored;
    if (valid && svc->profile.kind == FEMU_PROFILE_STRICT && !svc->fs_notes_suppressed &&
        !femu_btree_get(&svc->fs_noted_databases, db, &ignored)) {
      bool first = false;
      if (svc->fs_noted_databases.entry_count >= FEMU_FS_MAX_NOTED_DATABASES) {
        svc->fs_notes_suppressed = true;
        fprintf(stderr, "note: firestore: further undeclared-database notes are suppressed (%u databases were reported)\n",
                FEMU_FS_MAX_NOTED_DATABASES);
      } else if (femu_btree_upsert(&svc->fs_noted_databases, db, femu_slice_from_cstr(""), &first) == FEMU_STORE_OK && first) {
        fprintf(stderr, "note: firestore: strict refuses undeclared database '%.*s' as production does. Declare it in the firebase.json firestore array or use --profile emulator.\n", (int)db.len, (const char *)db.ptr);
      }
    }
    return fs_record_error(svc, FEMU_SVC_ERR_NOT_FOUND, fs_unknown_database_text(arena, proj, db));
  }
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_managed_admit_database(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                              bool check_mode, femu_arena_t *arena, femu_slice_t *out_msg) {
  if (out_msg != NULL) *out_msg = femu_slice_from_bytes(NULL, 0U);
  if (femu_fs_project_restricted(svc->profile.kind == FEMU_PROFILE_STRICT, svc->profile.refuse_unknown_projects, svc->project_id.len) &&
      !femu_slice_eq(proj, svc->project_id) && !femu_session_is_named(svc, proj)) {
    femu_svc_err_t err = fs_fail(svc, FEMU_SVC_ERR_PERMISSION_DENIED,
                                 fs_fmt(arena, "Permission denied on resource project %.*s.", (int)proj.len,
                                        (const char *)proj.ptr));
    if (out_msg != NULL && svc->fs_err_detail != NULL) *out_msg = femu_slice_from_cstr(svc->fs_err_detail);
    return err;
  }
  if (!check_mode) {
    /* The existence check precedes empty-filter validation. Both incompatible modes still denote catalog entries. */
    femu_fs_admin_db_state_t state = femu_fs_admin_database_state(svc, proj, db);
    bool hidden = state == FEMU_FS_ADMIN_DB_DELETED && fs_database_exists_unprompted(svc, db);
    uint32_t action = femu_fs_catalog_action(state, false, hidden);
    if (action == FEMU_FS_ADMIN_DB_LIVE) return FEMU_SVC_OK;
    if (action == FEMU_FS_ADMIN_DB_DELETED) {
      femu_svc_err_t err = fs_record_error(svc, FEMU_SVC_ERR_NOT_FOUND, fs_unknown_database_text(arena, proj, db));
      if (out_msg != NULL && svc->fs_err_detail != NULL) *out_msg = femu_slice_from_cstr(svc->fs_err_detail);
      return err;
    }
  } else {
    bool live = false;
    femu_svc_err_t refusal = fs_admin_refusal(svc, proj, db, arena, &live);
    if (refusal != FEMU_SVC_OK) {
      if (out_msg != NULL && svc->fs_err_detail != NULL) *out_msg = femu_slice_from_cstr(svc->fs_err_detail);
      return refusal;
    }
    if (live) return FEMU_SVC_OK;
  }
  bool declared = fs_database_exists_unprompted(svc, db);
  bool implicit = svc->profile.implicit_database_creation;
  bool timeline = !declared && implicit && fs_timeline_lookup(svc, proj, db) != NULL;
  if (!femu_fs_database_available(femu_fs_database_id(db.ptr, db.len), declared, implicit, timeline, true)) {
    femu_svc_err_t err = fs_record_error(svc, FEMU_SVC_ERR_NOT_FOUND, fs_unknown_database_text(arena, proj, db));
    if (out_msg != NULL && svc->fs_err_detail != NULL) *out_msg = femu_slice_from_cstr(svc->fs_err_detail);
    return err;
  }
  return FEMU_SVC_OK;
}

femu_svc_err_t femu_fs_managed_stage_delete(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                            const femu_slice_t *keys, const femu_slice_t *vals, size_t count,
                                            femu_i128_t now, femu_arena_t *arena, femu_cow_btree_t *out_staged,
                                            uint64_t *out_bytes, femu_i128_t *out_commit_ns,
                                            femu_slice_t *out_err_msg) {
  *out_bytes = 0ULL;
  if (out_commit_ns != NULL) *out_commit_ns = now;
  if (out_err_msg != NULL) *out_err_msg = femu_slice_from_bytes(NULL, 0U);
  femu_btree_init(out_staged);
  if (count == 0U || svc->firestore_store == NULL) return FEMU_SVC_OK;
  /* Check pessimistic transaction locks across all doomed documents before staging or emitting triggers. */
  size_t slots = femu_fs_rpc_array_slots(count, SIZE_MAX / sizeof(tx_lock_change_t));
  tx_lock_change_t *changes = slots ? (tx_lock_change_t *)femu_arena_alloc(arena, slots * sizeof(*changes)) : NULL;
  if (changes == NULL) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0U; i < count; i++) {
    changes[i].name = keys[i];
    changes[i].after = femu_slice_from_bytes(NULL, 0U);
    changes[i].has_after = false;
    changes[i].has_transform = false;
  }
  femu_svc_err_t lerr = tx_lock_check(svc, NULL, tx_compute_db_hash64(proj, db), changes, count, now, arena);
  if (lerr != FEMU_SVC_OK) return lerr;

  femu_fs_timeline_t *timeline = fs_timeline_prepare_commit(svc, proj, db, now);
  if (timeline == NULL) return FEMU_SVC_ERR_OOM;
  /* Monotonic logical commit timestamp shared by history timeline and delete triggers. */
  femu_i128_t commit_ns = next_firestore_commit_ns(svc, proj, db, now);
  if (out_commit_ns != NULL) *out_commit_ns = commit_ns;

  femu_btree_fork_view(svc->firestore_store, out_staged);
  uint64_t total_bytes = 0ULL;
  for (size_t i = 0U; i < count; i++) {
    femu_fs_doc_t doc;
    bool oom = false;
    bool decoded = decode_stored_doc_bytes_ex(keys[i], vals[i], arena, &doc, &oom);
    if (!decoded) {
      femu_fs_managed_abort_delete(svc, out_staged);
      return FEMU_SVC_ERR_OOM;
    }
    /* Apply the Commit route delete window check (strict mode enforces transaction-size limit on deletes). */
    femu_svc_err_t derr = fs_delete_charge(svc, keys[i], &doc.fields_map, FEMU_FS_ROUTE_COMMIT, now, arena);
    if (derr != FEMU_SVC_OK) {
      femu_fs_managed_abort_delete(svc, out_staged);
      if (out_err_msg != NULL && svc->fs_err_detail != NULL) *out_err_msg = femu_slice_from_cstr(svc->fs_err_detail);
      return derr;
    }
    total_bytes += femu_fs_document_name_size(keys[i]) + 32ULL + fs_value_size(&doc.fields_map, 0U);
    if (femu_btree_remove(out_staged, keys[i], NULL) != FEMU_STORE_OK) {
      femu_fs_managed_abort_delete(svc, out_staged);
      return FEMU_SVC_ERR_OOM;
    }
    if (svc->on_fs_stage_mutated != NULL) {
      if (!svc->on_fs_stage_mutated(svc->trigger_ctx, keys[i], &doc, NULL, NULL, true, commit_ns)) {
        femu_fs_managed_abort_delete(svc, out_staged);
        return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
      }
    }
  }
  for (size_t i = 0; i < count; i++) history_replace(svc, timeline, keys[i]);
  *out_bytes = total_bytes;
  return FEMU_SVC_OK;
}

void femu_fs_managed_commit_delete(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                   femu_cow_btree_t *staged, femu_i128_t commit_ns) {
  femu_fs_timeline_t *timeline = fs_timeline_lookup(svc, proj, db);
  femu_btree_adopt_fork(svc->firestore_store, staged);
  if (timeline != NULL) {
    record_firestore_commit(svc, timeline, commit_ns);
  } else {
    svc->mutation_seq++;
  }
  if (svc->on_trigger_batch_commit != NULL) {
    svc->on_trigger_batch_commit(svc->trigger_ctx);
  }
}

void femu_fs_managed_abort_delete(femu_services_t *svc, femu_cow_btree_t *staged) {
  femu_btree_destroy(staged);
  if (svc != NULL && svc->on_trigger_batch_abort != NULL) {
    svc->on_trigger_batch_abort(svc->trigger_ctx);
  }
}

bool femu_fs_managed_decode_doc(femu_slice_t key, femu_slice_t val, femu_arena_t *arena, femu_value_t *out_fields_map) {
  femu_fs_doc_t doc;
  bool oom = false;
  if (!decode_stored_doc_bytes_ex(key, val, arena, &doc, &oom)) return false;
  *out_fields_map = doc.fields_map;
  return true;
}

static bool fs_managed_retarget_value(const femu_value_t *in, femu_slice_t src_prefix, femu_slice_t dst_prefix,
                                      femu_arena_t *arena, femu_value_t *out, unsigned depth) {
  *out = *in;
  uint32_t action = femu_fs_import_action(in->kind, depth);
  if (action == FEMU_VAL_REFERENCE) {
    femu_slice_t r = in->u.slice_val;
    size_t rem = femu_fs_reference_suffix(r.ptr, r.len, src_prefix.ptr, src_prefix.len);
    if (rem) {
      size_t bytes = femu_fs_import_name_bytes(dst_prefix.len, rem, false, SIZE_MAX);
      if (!bytes) return false;
      uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, bytes);
      if (buf == NULL) return false;
      memcpy(buf, dst_prefix.ptr, dst_prefix.len);
      memcpy(buf + dst_prefix.len, r.ptr + src_prefix.len, rem);
      buf[bytes - 1U] = '\0';
      out->u.slice_val = femu_slice_from_bytes(buf, bytes - 1U);
    }
    return true;
  }
  if (action == FEMU_VAL_ARRAY && in->u.array_val.count > 0U) {
    size_t slots = femu_fs_rpc_array_slots(in->u.array_val.count, SIZE_MAX / sizeof(femu_value_t));
    if (!slots) return false;
    femu_value_t *items = (femu_value_t *)femu_arena_alloc(arena, slots * sizeof(*items));
    if (items == NULL) return false;
    for (size_t i = 0U; i < in->u.array_val.count; i++) {
      if (!fs_managed_retarget_value(&in->u.array_val.items[i], src_prefix, dst_prefix, arena, &items[i], depth + 1U)) {
        return false;
      }
    }
    out->u.array_val.items = items;
    return true;
  }
  if (action == FEMU_VAL_MAP && in->u.map_val.count > 0U) {
    size_t slots = femu_fs_rpc_array_slots(in->u.map_val.count, SIZE_MAX / sizeof(femu_map_entry_t));
    if (!slots) return false;
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, slots * sizeof(*ents));
    if (ents == NULL) return false;
    for (size_t i = 0U; i < in->u.map_val.count; i++) {
      femu_value_t *nv = (femu_value_t *)femu_arena_alloc(arena, sizeof(*nv));
      if (nv == NULL) return false;
      if (!fs_managed_retarget_value(in->u.map_val.entries[i].value, src_prefix, dst_prefix, arena, nv, depth + 1U)) {
        return false;
      }
      ents[i].key = in->u.map_val.entries[i].key;
      ents[i].value = nv;
    }
    out->u.map_val.entries = ents;
    return true;
  }
  return true;
}

femu_svc_err_t femu_fs_managed_stage_import(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                            const femu_slice_t *src_projs, const femu_slice_t *src_dbs,
                                            const femu_slice_t *rel_paths, const femu_value_t *fields_maps,
                                            size_t count, femu_i128_t now, femu_arena_t *arena,
                                            femu_cow_btree_t *out_staged, femu_i128_t *out_commit_ns,
                                            femu_slice_t *out_err_msg) {
  if (out_commit_ns != NULL) *out_commit_ns = now;
  if (out_err_msg != NULL) *out_err_msg = femu_slice_from_bytes(NULL, 0U);
  femu_btree_init(out_staged);
  if (count == 0U || svc->firestore_store == NULL) return FEMU_SVC_OK;

  femu_fs_timeline_t *timeline = fs_timeline_prepare_commit(svc, proj, db, now);
  if (timeline == NULL) return FEMU_SVC_ERR_OOM;
  femu_i128_t commit_ns = next_firestore_commit_ns(svc, proj, db, now);
  if (out_commit_ns != NULL) *out_commit_ns = commit_ns;
  femu_timestamp_t ts = femu_services_i128_to_ts(commit_ns);

  char dst_pref_buf[320];
  int dn = snprintf(dst_pref_buf, sizeof(dst_pref_buf), "projects/%.*s/databases/%.*s/documents", (int)proj.len,
                    (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
  size_t dst_len = femu_fs_import_prefix_length(dn);
  if (dst_len == 0U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  femu_slice_t dst_prefix = femu_slice_from_bytes((const uint8_t *)dst_pref_buf, dst_len);

  femu_btree_fork_view(svc->firestore_store, out_staged);
  size_t slots = femu_fs_rpc_array_slots(count, SIZE_MAX / sizeof(tx_lock_change_t));
  tx_lock_change_t *changes = slots ? (tx_lock_change_t *)femu_arena_alloc(arena, slots * sizeof(*changes)) : NULL;
  if (changes == NULL) {
    femu_fs_managed_abort_delete(svc, out_staged);
    return FEMU_SVC_ERR_OOM;
  }

  for (size_t i = 0U; i < count; i++) {
    size_t bytes = femu_fs_import_name_bytes(dst_prefix.len, rel_paths[i].len, true, SIZE_MAX);
    uint8_t *full_buf = bytes ? (uint8_t *)femu_arena_alloc(arena, bytes) : NULL;
    if (full_buf == NULL) {
      femu_fs_managed_abort_delete(svc, out_staged);
      return FEMU_SVC_ERR_OOM;
    }
    size_t full_len = bytes - 1U;
    memcpy(full_buf, dst_prefix.ptr, dst_prefix.len);
    full_buf[dst_prefix.len] = (uint8_t)'/';
    memcpy(full_buf + dst_prefix.len + 1U, rel_paths[i].ptr, rel_paths[i].len);
    full_buf[full_len] = '\0';
    femu_slice_t doc_name = femu_slice_from_bytes(full_buf, full_len);
    femu_doc_path_view_t dvw;
    if (fs_parse_doc_name(arena, doc_name, &dvw) != FEMU_PATH_OK) {
      femu_fs_managed_abort_delete(svc, out_staged);
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }

    char src_pref_buf[320];
    int sn = snprintf(src_pref_buf, sizeof(src_pref_buf), "projects/%.*s/databases/%.*s/documents",
                      (int)src_projs[i].len, (const char *)src_projs[i].ptr, (int)src_dbs[i].len,
                      (const char *)src_dbs[i].ptr);
    femu_value_t mapped = fields_maps[i];
    size_t src_len = femu_fs_import_prefix_length(sn);
    if (src_len) {
      femu_slice_t src_prefix = femu_slice_from_bytes((const uint8_t *)src_pref_buf, src_len);
      if (!femu_slice_eq(src_prefix, dst_prefix)) {
        if (!fs_managed_retarget_value(&fields_maps[i], src_prefix, dst_prefix, arena, &mapped, 0U)) {
          femu_fs_managed_abort_delete(svc, out_staged);
          return FEMU_SVC_ERR_OOM;
        }
      }
    }
    if (fs_fields_refused(svc, arena, doc_name, &mapped, true) || !validate_fields_map_write(&mapped, svc->profile.firestore_enterprise) ||
        !femu_fs_document_fits(femu_fs_document_name_size(doc_name), fs_value_size(&mapped, 0U), svc->profile.firestore_enterprise)) {
      femu_fs_managed_abort_delete(svc, out_staged);
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }

    femu_fs_doc_t cur;
    bool exists = false;
    femu_slice_t raw_cur;
    if (femu_btree_get(out_staged, doc_name, &raw_cur)) {
      bool oom = false;
      if (!decode_stored_doc_bytes_ex(doc_name, raw_cur, arena, &cur, &oom)) {
        femu_fs_managed_abort_delete(svc, out_staged);
        return FEMU_SVC_ERR_OOM;
      }
      exists = true;
    }
    femu_fs_doc_t ndoc = {0};
    ndoc.name = doc_name;
    ndoc.fields_map = mapped;
    ndoc.create_time = exists ? cur.create_time : ts;
    ndoc.update_time = ts;
    if (!save_stored_doc(out_staged, &ndoc, arena, svc->profile.firestore_enterprise)) {
      femu_fs_managed_abort_delete(svc, out_staged);
      return FEMU_SVC_ERR_OOM;
    }
    changes[i].name = doc_name;
    changes[i].after = femu_slice_from_bytes(NULL, 0U);
    changes[i].has_after = false;
    changes[i].has_transform = false;
    /* Imports restore data without staging Functions events. */
  }

  /* M3: Resolve `changes[i].after` from the final staged B-tree AFTER all upserts complete so
   * duplicate keys in an import never leave dangling pointers to replaced B-tree values. */
  for (size_t i = 0U; i < count; i++) {
    changes[i].has_after = femu_btree_get(out_staged, changes[i].name, &changes[i].after);
  }

  femu_svc_err_t lerr = tx_lock_check(svc, NULL, tx_compute_db_hash64(proj, db), changes, count, now, arena);
  if (lerr != FEMU_SVC_OK) {
    femu_fs_managed_abort_delete(svc, out_staged);
    return lerr;
  }
  for (size_t i = 0; i < count; i++) history_replace(svc, timeline, changes[i].name);
  return FEMU_SVC_OK;
}

/* The project and database of a resource name `projects/{p}/databases/{d}[/...]`; false when it names none. */
static bool fs_resource_database(femu_slice_t resource, femu_slice_t *out_proj, femu_slice_t *out_db) {
  const size_t n = sizeof("projects/") - 1U;
  if (resource.len <= n || !femu_svc_prefix(resource.ptr, resource.len, (const uint8_t *)"projects/", n)) return false;
  size_t p_end = femu_svc_find(resource.ptr, n, resource.len, '/');
  size_t d_st = femu_fs_database_start(resource.len, p_end);
  if (!d_st || !femu_svc_prefix(resource.ptr + p_end, resource.len - p_end, (const uint8_t *)"/databases/", 11U)) return false;
  size_t d_end = femu_svc_find(resource.ptr, d_st, resource.len, '/');
  *out_proj = femu_slice_from_bytes(resource.ptr + n, p_end - n);
  *out_db = femu_slice_from_bytes(resource.ptr + d_st, d_end - d_st);
  return true;
}

/* The same segment syntax applies to collection IDs and document IDs. */
const char *femu_fs_identifier_problem(femu_slice_t collection, char diagnostic[128]) {
  if (collection.len > FEMU_MAX_ID_UTF8_BYTES) {
    (void)snprintf(diagnostic, 128U, "identifier is %zu UTF-8 bytes, maximum is %u", collection.len, FEMU_MAX_ID_UTF8_BYTES);
    return diagnostic;
  }
  switch (femu_firestore_validate_id(collection)) {
  case FEMU_PATH_OK: return NULL;
  case FEMU_PATH_ERR_EMPTY_ID: return "identifier is empty";
  case FEMU_PATH_ERR_DOT_RESERVED: return "identifier must not be '.' or '..'";
  case FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED: return "identifier matches reserved pattern __.*__";
  case FEMU_PATH_ERR_CONTROL_CHAR: {
    size_t at = femu_fs_first_control(collection.ptr, collection.len);
    if (at < collection.len) {
      (void)snprintf(diagnostic, 128U, "identifier contains a control character at byte offset %zu", at);
      return diagnostic;
    }
    break;
  }
  default: break;
  }
  return "Invalid collection id";
}

/* Resolve Firestore REST path decoding failures before reading credentials or a document.
 * The generic splitter also serves other products and rejects NUL immediately. Here each
 * segment first checks all escapes, then UTF-8, then slashes, in the Firestore order. */
static bool fs_reply_path_decode_error(const femu_http1_req_t *req, bool production, femu_rest_path_t *route,
                                       femu_wire_err_t *route_error, femu_arena_t *arena,
                                       uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  femu_slice_t raw = req->path_raw;
  size_t rel = femu_fs_documents_relative(raw.ptr, raw.len);
  if (!rel) return false;
  bool custom_method = false;
  size_t last_segment = femu_svc_after_last(raw.ptr, 0U, raw.len, '/');
  size_t suffix = femu_svc_after_last(raw.ptr, last_segment, raw.len, ':');
  if (suffix > last_segment) {
    femu_slice_t method = femu_slice_from_bytes(raw.ptr + suffix, raw.len - suffix);
    uint32_t id = femu_fs_method_candidate(method.len, method.len == 8U ? method.ptr[1] : 0U);
    const char *expected = fs_method_names[id];
    if (!id || !femu_fs_byte_key_matches(method.ptr, method.len, (const uint8_t *)expected, strlen(expected))) {
      return reply_not_found_text(status, reason, ct, out);
    }
    size_t segments = femu_fs_resource_slashes(raw.ptr, suffix - 1U);
    custom_method = femu_fs_custom_suffix(id, production, segments, suffix - 1U > rel);
    if (custom_method) raw.len = suffix - 1U;
  }
  const char *error = NULL;
  size_t preceding = 0U;
  /* Firestore decodes NUL in an ID like any other byte and refuses it when it validates the name ("identifier
   * contains a control character"). The splitter stops at the segment that decodes to NUL, so the rest of the route
   * is completed here, from that segment on; other splitter callers keep their control-byte policy. */
  uint32_t completion = *route_error == FEMU_WIRE_ERR_CONTROL_CHAR && custom_method == (route->custom_method.len > 0U) ? 1U : 0U;
  for (size_t start = 1U; start < raw.len;) {
    size_t end = femu_svc_find(raw.ptr, start, raw.len, '/');
    bool nul = false;
    femu_slice_t segment = femu_slice_from_bytes(raw.ptr + start, end - start);
    femu_slice_t decoded = segment;
    if (femu_svc_find(segment.ptr, 0U, segment.len, '%') < segment.len) {
      if (!femu_rtdb_escapes_well_formed(segment.ptr, segment.len)) {
        error = "malformed percent escape in path";
        break;
      }
      if (!femu_svc_percent_decode_bytes(segment, false, arena, &decoded)) {
        return reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      }
      if (!femu_utf8_validate(decoded.ptr, decoded.len)) {
        error = "path segment is not UTF-8";
        break;
      }
      if (femu_svc_find(decoded.ptr, 0U, decoded.len, '/') < decoded.len) {
        size_t last = 0U;
        femu_slice_t relative = femu_slice_from_bytes(raw.ptr + rel, raw.len - rel);
        if (!custom_method && femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
            femu_fs_create_collection_slash(relative, &last)) {
          femu_slice_t collection;
          if (!femu_rtdb_percent_decode(relative.ptr + last, relative.len - last, false, arena, &collection)) {
            return reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
          }
          svc_buf_t message;
          sbuf_init(&message, arena, 128U);
          (void)sbuf_puts(&message, "Collection id \"");
          (void)sbuf_put(&message, collection.ptr, collection.len);
          (void)sbuf_puts(&message, "\" is invalid because it contains \"/\".");
          return fs_reply_list_diagnostic(&message, NULL, status, reason, ct, out);
        }
        error = "encoded '/' in a path segment";
        break;
      }
      nul = completion == 1U && femu_svc_find(decoded.ptr, 0U, decoded.len, 0U) < decoded.len;
    }
    completion = femu_fs_route_completion(completion, preceding == route->segment_count, nul, route->segment_count, FEMU_REST_MAX_SEGMENTS);
    if (completion == 2U) route->segments[route->segment_count++] = decoded;
    if (end == raw.len) break;
    preceding++;
    start = end + 1U;
  }
  if (!error && completion == 2U) *route_error = FEMU_WIRE_OK;
  if (!error) return false;
  return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", error, status, reason, ct, out);
}

bool femu_services_dispatch_http1(femu_services_t *svc,
                                  const femu_http1_req_t *req,
                                  femu_slice_t default_project_id,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_content_type,
                                  femu_http_header_t *out_extra_hdrs,
                                  size_t *out_extra_hdr_count,
                                  femu_slice_t *out_body) {
  *out_extra_hdr_count = 0U;
  fs_note_request_time(&svc->has_fs_created_ns, &svc->fs_created_ns, now);
  svc->fs_err_detail = NULL;
  s_fs_map_detail = NULL;
  s_fs_field_violation.message = NULL;
  s_fs_decode_detail = NULL;
  s_fs_refused_name = femu_slice_from_bytes(NULL, 0U);

  femu_qparams_t qp;
  femu_svc_parse_qparams(req->query_raw, arena, &qp);
  fs_query_parameters_t params = {qp.keys, qp.vals, qp.count};

  /* Note: Privileged rules hot-reload (`PUT /v1/rules` on Control port and
   * `PUT /emulator/v1/projects/...:securityRules` on Firestore port) is handled exclusively
   * in `femu_server.c` after browser privileged-route + control-token admission! */

  femu_slice_t auth_hdr = femu_slice_from_bytes(NULL, 0U);
  (void)femu_http1_get_header(req, "authorization", &auth_hdr);
  femu_cel_auth_t auth;
  bool admin_bypass = false;
  femu_svc_err_t auth_err = FEMU_SVC_ERR_UNAUTHENTICATED;
  bool firestore = req->path_raw.len && http_request_is_firestore(req->path_raw.ptr, req->path_raw.len);
  femu_json_val_t fs_body;
  memset(&fs_body, 0, sizeof(fs_body));
  if (firestore) {
    femu_fs_json_syntax_status_t bst = femu_fs_json_syntax_parse_rest_body(
        req->path_raw, req->body, svc->profile.kind == FEMU_PROFILE_STRICT, arena, &fs_body,
        out_status, out_reason, out_content_type, out_body);
    if (bst == FEMU_FS_JSON_SYNTAX_ERR_OOM ||
        (bst == FEMU_FS_JSON_SYNTAX_OK && req->query_raw.len != 0U &&
         !fs_expand_query_parameters(&params, req->query_raw, arena))) {
      if (femu_fs_json_syntax_is_streaming_path(req->path_raw)) {
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (bst != FEMU_FS_JSON_SYNTAX_OK) return true;
  }
  femu_rest_path_t rp;
  femu_wire_err_t rp_err = FEMU_WIRE_OK;
  bool have_pre_rp = svc->pre_parsed_rp != NULL && femu_slice_eq(svc->pre_parsed_rp_raw, req->path_raw);
  if (have_pre_rp) {
    const femu_rest_path_t *pre = svc->pre_parsed_rp;
    rp_err = svc->pre_parsed_rp_err;
    rp.segment_count = pre->segment_count;
    rp.custom_method = pre->custom_method;
    memcpy(rp.segments, pre->segments, pre->segment_count * sizeof(rp.segments[0]));
    if (pre->segment_count < sizeof(rp.segments) / sizeof(rp.segments[0])) {
      rp.segments[pre->segment_count] = femu_slice_from_bytes(NULL, 0U);
    }
  } else if (firestore) {
    rp_err = femu_rest_split_and_decode_path(req->path_raw, arena, &rp);
  } else {
    rp.segment_count = 0U;
  }
  if (svc->assertion_firestore) {
    femu_slice_t unused;
    bool allowed = firestore && rp_err == FEMU_WIRE_OK && FEMU_FS_ASSERTION_REST(req, rp);
    bool tx = fs_jget(&fs_body, "transaction") || fs_list_query_scalar(&params, "transaction", NULL, &unused);
    bool begin = fs_jget(&fs_body, "newTransaction") || fs_jget(&fs_body, "new_transaction") ||
                 fs_list_query_scalar(&params, "newTransaction", "new_transaction", &unused);
    bool explain = fs_jget(&fs_body, "explainOptions") || fs_jget(&fs_body, "explain_options") ||
                   fs_list_query_scalar(&params, "explainOptions", "explain_options", &unused);
    if (!femu_fs_assertion_read(allowed, tx, begin, explain)) {
      FEMU_TRIAGE_COUNT_IF(svc, assertion_port_write, true);
      return reply_json_err(arena, 400U, "Bad Request", "FAILED_PRECONDITION", FEMU_FS_ASSERTION_ERROR,
                            out_status, out_reason, out_content_type, out_body);
    }
  }
  if (rp_err != FEMU_WIRE_OK && rp_err != FEMU_WIRE_ERR_OOM && memchr(req->path_raw.ptr, '%', req->path_raw.len) &&
      fs_reply_path_decode_error(req, svc->profile.kind == FEMU_PROFILE_STRICT, &rp, &rp_err, arena,
                                 out_status, out_reason, out_content_type, out_body)) return true;
  femu_slice_t audience = svc->project_id;
  if (firestore) {
    if (rp_err == FEMU_WIRE_OK && rp.segment_count >= 3U && rp.segments[2].len > 0U) audience = rp.segments[2];
  } else {
    audience = http_request_audience(svc, req, arena);
  }
  femu_bearer_result_t signed_result = {0};
  static const char kStorage[] = "/v0/b/";
  bool storage = !firestore && femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)kStorage, sizeof(kStorage) - 1U);
  bool auth_ok = firestore
                     ? fs_extract_bearer(svc, auth_hdr, audience, now, arena, &auth, &admin_bypass, &auth_err,
                                         false, &signed_result)
                 : storage
                     ? femu_auth_extract_storage_bearer(svc, auth_hdr, now, arena, &auth, &admin_bypass)
                     : auth_extract_bearer_checked(svc, auth_hdr, audience, now, 0, arena, &auth, &admin_bypass, NULL);
  if (!auth_ok) {
    const char *rpc = firestore ? fs_rest_transcoded_method(req) : NULL;
    if (rpc != NULL && auth_err == FEMU_SVC_ERR_UNAUTHENTICATED && svc->fs_err_detail == kFsInvalidCredentials) {
      return reply_fs_credentials_missing(rpc, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (rpc != NULL && auth_err == FEMU_SVC_ERR_PERMISSION_DENIED && strcmp(rpc, "RunQuery") == 0) {
      femu_rest_path_t route;
      femu_bearer_verdict_t verdict = fs_foreign_run_query_caller(svc, req, audience, now, arena, &signed_result, &route);
      if (verdict == FEMU_BEARER_OK) {
        return fs_reply_foreign_run_query(svc, &route, &fs_body, arena, out_status, out_reason, out_content_type,
                                          out_body);
      }
      if (verdict == FEMU_BEARER_EXPIRED) {
        FEMU_TRIAGE_COUNT_IF(svc, auth_expired_token, svc->profile.kind == FEMU_PROFILE_STRICT);
        auth_err = fs_fail(svc, FEMU_SVC_ERR_UNAUTHENTICATED, kFsExpiredCredentials);
      }
    }
    return reply_svc_err_fmt(svc, auth_err, firestore, arena, out_status, out_reason, out_content_type, out_body);
  }

  /* 1. Firebase Storage (`/v0/b/{bucket}/o[...]`) & GCS Admin (`/b/...`, `/storage/v1/b/...`, `/upload/...`, `/download/...`)
   * Dispatched before `femu_rest_split_and_decode_path` because Storage object names use `%2F` inside a single path component. */
  if (femu_storage_dispatch_http1(svc,
                                  req,
                                  &qp,
                                  default_project_id,
                                  &auth,
                                  admin_bypass,
                                  auth_hdr,
                                  now,
                                  arena,
                                  out_status,
                                  out_reason,
                                  out_content_type,
                                  out_extra_hdrs,
                                  out_extra_hdr_count,
                                  out_body)) {
    return true;
  }

  if (!firestore && !have_pre_rp) rp_err = femu_rest_split_and_decode_path(req->path_raw, arena, &rp);
  if (rp_err == FEMU_WIRE_ERR_OOM) {
    return reply_svc_err_fmt(svc, FEMU_SVC_ERR_OOM, firestore, arena, out_status, out_reason, out_content_type, out_body);
  }
  if (rp_err != FEMU_WIRE_OK) {
    return false;
  }

  /* 2. Identity Toolkit Auth REST, Secure Token JWT refresh, & Auth Emulator Inspection / Wipe */
  femu_slice_t appcheck_project = default_project_id;
  if (femu_auth_preflight_emulator_api_key(svc, req, &rp, &qp, default_project_id, arena, &appcheck_project,
                                           out_status, out_reason, out_content_type, out_body)) {
    FEMU_TRIAGE_COUNT_IF(svc, request_limits, *out_status == 413U && svc->profile.kind == FEMU_PROFILE_STRICT);
    return true;
  }
  if (!femu_appcheck_gate_auth_http1(svc->appcheck, req, &rp, appcheck_project, admin_bypass, now, arena, out_status,
                                     out_reason, out_content_type, out_body)) {
    return true; /* App Check denied the request before any Auth work */
  }
  femu_slice_t location = {0};
  if (femu_auth_dispatch_http1(svc,
                               &location,
                               req,
                               &rp,
                               &qp,
                               default_project_id,
                               admin_bypass,
                               now,
                               arena,
                               out_status,
                               out_reason,
                               out_content_type,
                               out_body)) {
    if (*out_status == 303U && location.len)
      out_extra_hdrs[(*out_extra_hdr_count)++] = (femu_http_header_t){femu_slice_from_cstr("Location"), location};
    return true;
  }

  /* 5. Firestore REST v1 (`/v1/projects/{project}/databases/{db}/documents...`) */
  // tmt:ignore[integer-threshold] the slots past the segment count are zeroed, so a fifth one never reads 'documents'
  if (rp.segment_count >= 6U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("projects")) &&
      femu_slice_eq(rp.segments[3], femu_slice_from_cstr("databases")) &&
      femu_slice_eq(rp.segments[5], femu_slice_from_cstr("documents"))) {
    femu_slice_t proj = rp.segments[2];
    femu_slice_t db = rp.segments[4];

    bool post = femu_slice_eq(req->method, femu_slice_from_cstr("POST"));
    uint32_t method = femu_fs_method_candidate(rp.custom_method.len, rp.custom_method.len == 8U ? rp.custom_method.ptr[1] : 0U);
    const char *expected = fs_method_names[method];
    if (rp.custom_method.len && (!method || !post ||
        !femu_fs_byte_key_matches(rp.custom_method.ptr, rp.custom_method.len, (const uint8_t *)expected, strlen(expected)))) {
      return reply_not_found_text(out_status, out_reason, out_content_type, out_body);
    }
    bool appcheck_owner =
        svc->rules_disabled ? femu_slice_eq(auth_hdr, femu_slice_from_cstr("Bearer owner")) : admin_bypass;
    if (!femu_appcheck_gate_firestore_http1(svc->appcheck, req, proj, rp.custom_method, appcheck_owner, now, arena,
                                            out_status, out_reason, out_content_type, out_body)) {
      return true; /* App Check denied the request before Security Rules and any effect */
    }
    const char *rpc = fs_rest_transcoded_method(req);
    const char *operation = rpc ? fs_fault_operation(femu_slice_from_cstr(rpc)) : NULL;
    femu_fault_t fault = femu_fault_decide(svc, proj, operation, NULL, NULL);
    const femu_i128_t request_times[] = {now, fault.after};
    now = request_times[fault.delayed_commit];
    if (fault.http) {
      svc->fault_drop = fault.drop;
      return reply_json_err(arena, fault.http, fault.http == 503 ? "Service Unavailable" :
                            fault.http == 504 ? "Gateway Timeout" : fault.http == 409 ? "Conflict" : "Error",
                            fault.status, fault.message, out_status, out_reason, out_content_type, out_body);
    }

    /* Enterprise pipelines validate the request before admitting the database for the read.
     * On a Standard database in the emulator profile, or on any non-root documents path,
     * `:executePipeline` names no route (`rest/mod.rs:1572` -> plain-text 404 Not Found). */
    if (method == FEMU_FS_METHOD_PIPELINE) {
      uint32_t route = femu_fs_pipeline_route(rp.segment_count, svc->profile.kind == FEMU_PROFILE_STRICT,
                                               svc->profile.firestore_enterprise, post);
      if (route == 1U) {
        return fs_pipeline_collection(svc, proj, db, req->body, &fs_body, &auth, admin_bypass, now, arena,
                                      out_status, out_reason, out_content_type, out_body, NULL);
      }
      if (femu_fs_pipeline_edition_refused(rp.segment_count, svc->profile.firestore_enterprise, post)) fs_edition_note(svc);
      if (route == 2U) {
        return reply_not_found_text(out_status, out_reason, out_content_type, out_body);
      }
      if (post && !svc->profile.firestore_enterprise) {
        /* Standard databases return a streamed FailedPrecondition with edition guidance. */
        *out_status = 400U;
        *out_reason = "Bad Request";
        *out_content_type = "application/json";
        *out_body = femu_slice_from_cstr(
            "[{\"error\":{\"code\":400,\"message\":\"Pipeline Operations are only available for Firestore databases in Enterprise edition.\\n\\n"
            "Please switch to an Enterprise edition database to take advantage of such functionality.\","
            "\"status\":\"FAILED_PRECONDITION\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\","
            "\"reason\":\"PIPELINE_REQUIRES_ENTERPRISE_EDITION\",\"domain\":\"firestore.googleapis.com\"},"
            "{\"@type\":\"type.googleapis.com/google.rpc.Help\",\"links\":[{\"description\":\"Learn more about Firestore database editions\","
            "\"url\":\"https://cloud.google.com/firestore/docs/editions\"}]}]}}]");
        return true;
      }
    }

    bool valid_db = femu_fs_database_id(db.ptr, db.len);
    uint32_t collection = femu_fs_collection_route(method, rp.segment_count, post, valid_db);
    bool collection_route = collection != 0U;
    bool defer_database = collection == 2U;
    femu_svc_err_t admit = defer_database ? FEMU_SVC_OK : fs_admit_database(svc, proj, db, arena);
    bool stream_read = fs_is_streaming_custom_method(method);
    /* A valid read against a missing database validates its inputs before returning the admission error. */
    bool database_missing = admit == FEMU_SVC_ERR_NOT_FOUND && valid_db &&
                            femu_fs_defer_missing(method, rp.segment_count, femu_slice_eq(req->method, femu_slice_from_cstr("GET")));
    if (admit != FEMU_SVC_OK && !database_missing) {
      if (admit == FEMU_SVC_ERR_PERMISSION_DENIED && svc->fs_err_detail != NULL) {
        svc_buf_t b;
        sbuf_init(&b, arena, 1024U);
        const char *consumer = fs_fmt(arena, "projects/%.*s", (int)proj.len, (const char *)proj.ptr);
        if (!consumer) return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        femu_slice_t message = femu_slice_from_cstr(svc->fs_err_detail);
        if (stream_read) (void)sbuf_put_byte(&b, '[');
        (void)sbuf_puts(&b, "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":");
        (void)sbuf_put_json_str(&b, message);
        (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"googleapis.com\","
                            "\"reason\":\"CONSUMER_INVALID\",\"metadata\":{\"service\":\"firestore.googleapis.com\",\"consumer\":");
        (void)sbuf_put_json_str(&b, femu_slice_from_cstr(consumer));
        (void)sbuf_puts(&b, ",\"containerInfo\":");
        (void)sbuf_put_json_str(&b, proj);
        (void)sbuf_puts(&b, "}},{\"@type\":\"type.googleapis.com/google.rpc.LocalizedMessage\",\"locale\":\"en-US\",\"message\":");
        (void)sbuf_put_json_str(&b, message);
        (void)sbuf_puts(&b, "},{\"@type\":\"type.googleapis.com/google.rpc.Help\",\"links\":[{\"description\":\"Google developers console\","
                            "\"url\":\"https://console.developers.google.com\"}]}]}}");
        if (stream_read) (void)sbuf_put_byte(&b, ']');
        if (!sbuf_finish_arena(&b, out_body)) return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        *out_status = 403U;
        *out_reason = "Forbidden";
        *out_content_type = "application/json";
        return true;
      }
      /* A name that cannot be a database id names no database (`decode.rs` `UnknownDatabase`). */
      if (stream_read) {
        return reply_svc_err_stream(svc, admit, arena, out_status, out_reason, out_content_type, out_body);
      }
      return reply_svc_err(svc, admit, arena, out_status, out_reason, out_content_type, out_body);
    }

    /* SDKが本文にも指定したリソースは、デコード済みのURLと完全一致するときだけ受け取る。 */
    static const fs_tc_schema_t *const resource_schemas[FEMU_FS_METHOD_PIPELINE + 1] = {
        [FEMU_FS_METHOD_BATCH_GET] = &kTcBatchDatabase, [FEMU_FS_METHOD_BATCH_WRITE] = &kTcBatchDatabase,
        [FEMU_FS_METHOD_QUERY] = &kTcRunQuery, [FEMU_FS_METHOD_AGGREGATE] = &kTcRunAggregationQuery,
        [FEMU_FS_METHOD_LIST_IDS] = &kTcListCollectionIds, [FEMU_FS_METHOD_PARTITION] = &kTcPartitionQuery};
    const fs_tc_schema_t *schema = resource_schemas[method];
    const bool batch = schema == &kTcBatchDatabase;
    const femu_json_val_t *resource = schema ? fs_jget(&fs_body, batch ? "database" : "parent") : NULL;
    const bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    if (resource != NULL && !(strict && resource->kind == FEMU_JSON_NULL)) {
      /* strictではURLとの不一致よりもProtoJSONの型違反を優先する。 */
      if (strict) {
        femu_json_member_t member = {femu_slice_from_cstr("database"), resource};
        femu_json_val_t database = {.kind = FEMU_JSON_OBJECT, .u.object_val = {&member, 1U}};
        if (fs_reply_schema_refusal(batch ? &database : &fs_body, schema, stream_read, arena,
                                    out_status, out_reason, out_content_type, out_body)) return true;
      }
      size_t end = batch ? 5U : rp.segment_count;
      svc_buf_t name;
      sbuf_init(&name, arena, 128U);
      for (size_t i = 1U;; i++) {
        uint32_t step = femu_fs_tc_segment(i, end, FEMU_REST_MAX_SEGMENTS, false);
        if (step == FEMU_FS_TC_END) break;
        if (step == FEMU_FS_TC_NEXT) (void)sbuf_put_byte(&name, '/');
        (void)sbuf_put(&name, rp.segments[i].ptr, rp.segments[i].len);
      }
      femu_slice_t full;
      if (!sbuf_finish_arena(&name, &full))
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      if (resource->kind != FEMU_JSON_STRING ||
          !femu_fs_byte_key_matches(full.ptr, full.len, resource->u.str_val.ptr, resource->u.str_val.len)) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsPayloadInvalid);
        if (stream_read) return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
    }

    /* 5.0. `:beginTransaction` & `:rollback` */
    if (method == FEMU_FS_METHOD_BEGIN &&
        rp.segment_count == 6U) {
      if (fs_body.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jopt = femu_json_object_get(&fs_body, femu_slice_from_cstr("options"));
      parsed_tx_opts_t opts;
      if (!parse_json_tx_options(svc, jopt, false, arena, &opts)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      uint8_t tok32[FEMU_TX_TOKEN_BYTES];
      femu_svc_err_t be = tx_begin(svc, admin_bypass, opts.mode_read_only, proj, db, opts.concurrency_mode, opts.is_read_only, opts.has_read_time, opts.read_time_ns, opts.retry_tok, now, tok32);
      if (be != FEMU_SVC_OK) {
        return reply_svc_err(svc, be, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (svc->rest_handoff) *svc->rest_handoff = svc->next_tx_id - 1U;
      femu_slice_t b64;
      if (femu_base64_std_encode(femu_slice_from_bytes(tok32, FEMU_TX_TOKEN_BYTES), arena, &b64) !=
          FEMU_CRYPTO_OK) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc_buf_t rb;
      sbuf_init(&rb, arena, 96U);
      (void)sbuf_puts(&rb, "{\"transaction\":\"");
      (void)sbuf_put(&rb, b64.ptr, b64.len);
      (void)sbuf_puts(&rb, "\"}");
      if (!sbuf_finish_arena(&rb, out_body)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    if (method == FEMU_FS_METHOD_ROLLBACK &&
        rp.segment_count == 6U) {
      if (fs_body.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jtx = femu_json_object_get(&fs_body, femu_slice_from_cstr("transaction"));
      femu_slice_t tok_raw;
      if (jtx == NULL || jtx->kind != FEMU_JSON_STRING || jtx->u.str_val.len == 0U) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_svc_err_t re = fs_decode_rest_transaction(svc, jtx->u.str_val, arena, &tok_raw, "transaction");
      if (re == FEMU_SVC_OK) re = tx_rollback(svc, proj, db, tok_raw, now);
      if (re != FEMU_SVC_OK) {
        return reply_svc_err(svc, re, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_cstr("{}");
      return true;
    }

    /* 5.1. `:batchWrite` and `:listCollectionIds` */
    if (method == FEMU_FS_METHOD_BATCH_WRITE) {
      if (rp.segment_count != 6U) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      return rest_batch_write(svc, proj, db, &fs_body, &auth, admin_bypass, now, arena, out_status, out_reason,
                              out_content_type, out_body);
    }
    if (method == FEMU_FS_METHOD_LIST_IDS) {
      /* The parent is the database root or a document, never a collection. */
      if (svc->profile.kind != FEMU_PROFILE_STRICT && !femu_fs_route_parent(rp.segment_count)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      svc_buf_t pr;
      sbuf_init(&pr, arena, 128U);
      for (size_t k = 6U; k < rp.segment_count; k++) {
        if (k > 6U) (void)sbuf_put_byte(&pr, '/');
        (void)sbuf_put(&pr, rp.segments[k].ptr, rp.segments[k].len);
      }
      femu_slice_t lc_parent;
      if (!sbuf_finish_arena(&pr, &lc_parent)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      return rest_list_collection_ids(svc, proj, db, lc_parent, &fs_body, params, admin_bypass, now, arena, out_status,
                                      out_reason, out_content_type, out_body);
    }
    if (method == FEMU_FS_METHOD_PARTITION) {
      /* The parent is the database root (a document below it is an ancestor query, which is
       * refused after the body is read), never a collection. */
      if (!femu_fs_route_parent(rp.segment_count)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (rp.segment_count > 6U) {
        for (size_t si = 6U; si < rp.segment_count; si++) {
          if (rp.segments[si].len == 0U) {
            return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
        }
      }
      // tmt:ignore[comparison-boundary,integer-threshold] the count is 6 or an even number from 8 here, and the slot past the count is zeroed
      femu_slice_t pq_parent = rp.segment_count > 6U ? rp.segments[6] : femu_slice_from_cstr("");
      return rest_partition_query(svc, proj, db, pq_parent, &fs_body, admin_bypass, now, arena, out_status,
                                  out_reason, out_content_type, out_body);
    }

    /* 5a. `:runQuery` */
    if (method == FEMU_FS_METHOD_QUERY) {
      femu_json_val_t jbody;
      femu_structured_query_t sq;
      if (!fs_decode_rest_run_query(svc, &rp, &fs_body, arena, &jbody, &sq, out_status, out_reason,
                                    out_content_type, out_body)) {
        return true;
      }
      if (database_missing) {
        femu_svc_err_t shape = validate_structured_query(svc, arena, &sq, proj, db);
        if (shape == FEMU_SVC_OK) shape = validate_find_nearest_clause(svc, &sq);
        if (shape != FEMU_SVC_OK) {
          return reply_svc_err_stream(svc, shape, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      fs_explain_t explain = fs_json_explain(&jbody);
      femu_tx_entry_t *rtx = NULL;
      const femu_cow_btree_t *rtree = svc->firestore_store;
      femu_i128_t read_ns;
      femu_slice_t new_tx_b64 = femu_slice_from_cstr("");
      /* Latest queries (plain or explain) sample the current snapshot without advancing the write floor. */
      femu_svc_err_t cerr = parse_json_read_consistency(svc, admin_bypass, proj, db, &jbody, database_missing,
                                                         now, arena, &rtx, &rtree, &read_ns, &new_tx_b64);
      if (cerr != FEMU_SVC_OK) {
        return reply_svc_err_stream(svc, cerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_fs_plan_t plan;
      femu_svc_err_t gerr = fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, &sq, false, NULL, 0U, explain, now, arena, &plan);
      if (gerr != FEMU_SVC_OK) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, gerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      uint64_t explain_started = fs_monotonic_ns();
      femu_fs_doc_t *docs = NULL;
      size_t dcnt = 0U;
      size_t skipped = 0U;
      femu_svc_err_t qerr = femu_fs_run_query_ex(
          svc, proj, db, &sq, rtree, true, &auth, admin_bypass, now, arena, &docs, &dcnt, &skipped);
      if (qerr != FEMU_SVC_OK) {
        // tmt:ignore[integer-threshold] a new transaction id is the base64 of its bytes, never a single character
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, qerr, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (rtx != NULL && !tx_record_query_read(svc, rtx, proj, db, &sq, now, arena)) {
        if (new_tx_b64.len > 0U) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (explain == FS_EXPLAIN_PLAN) {
        /* A plan-only explain answers the plan alone (`local.rs` run_query, `query_responses(&[], None, ..)`). */
        svc_buf_t eb;
        sbuf_init(&eb, arena, 256U);
        (void)sbuf_put_byte(&eb, '[');
        if (new_tx_b64.len > 0U) {
          (void)sbuf_puts(&eb, "{\"transaction\":\"");
          (void)sbuf_put(&eb, new_tx_b64.ptr, new_tx_b64.len);
          (void)sbuf_puts(&eb, "\"},");
        }
        (void)sbuf_put_byte(&eb, '{');
        bool ok = fs_explain_put(&eb, &sq, false, NULL, 0U, &plan, NULL, arena);
        (void)sbuf_puts(&eb, "}]");
        if (!ok || !sbuf_finish_arena(&eb, out_body)) {
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }
      fs_explain_exec_t exec = {(int64_t)dcnt, (uint64_t)dcnt + skipped, false, 0U, 0U};
      if (explain == FS_EXPLAIN_ANALYZE && plan.scan_count > 0U) {
        femu_svc_err_t xerr = fs_explain_index_entries(svc, proj, db, rtree, &sq, false, NULL, 0U, &plan, now, arena,
                                                       &exec.index_entries);
        if (xerr != FEMU_SVC_OK) {
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
          return reply_svc_err_stream(svc, xerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        exec.has_index_entries = true;
      }
      exec.duration_ns = femu_fs_query_elapsed(explain_started, fs_monotonic_ns());

      char rtime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      /* Rows in the reference's order (`local.rs` query_responses): a new transaction is its own
       * leading element; a skipped count leads the documents, or stands alone with the read time
       * when no document follows. */
      (void)sbuf_put_byte(&rb, '[');
      {
        size_t elem = 0U;
        // tmt:ignore[integer-threshold] a new transaction id is the base64 of its bytes, never a single character
        if (new_tx_b64.len > 0U) {
          (void)sbuf_puts(&rb, "{\"transaction\":\"");
          (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
          (void)sbuf_puts(&rb, "\"}");
          elem++;
        }
        if (dcnt == 0U || skipped > 0U) {
          if (elem > 0U) (void)sbuf_put_byte(&rb, ',');
          elem++;
          (void)sbuf_puts(&rb, "{\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_put_byte(&rb, '"');
          if (skipped > 0U) {
            char sk[40];
            int skn = snprintf(sk, sizeof(sk), ",\"skippedResults\":%zu", skipped);
            (void)sbuf_put(&rb, sk, (size_t)skn);
          }
          (void)sbuf_put_byte(&rb, '}');
        }
        for (size_t i = 0U; i < dcnt; i++) {
          if (elem > 0U) (void)sbuf_put_byte(&rb, ',');
          elem++;
          femu_slice_t dj;
          if (!femu_fs_doc_to_json(&docs[i], NULL, arena, &dj)) {
            sbuf_free(&rb);
            if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
            return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          (void)sbuf_puts(&rb, "{\"document\":");
          (void)sbuf_put(&rb, dj.ptr, dj.len);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        }
      }
      if (explain == FS_EXPLAIN_ANALYZE && rb.len > 1U) {
        /* The metrics ride on the last element. */
        rb.len--;
        (void)sbuf_put_byte(&rb, ',');
        if (!fs_explain_put(&rb, &sq, false, NULL, 0U, &plan, &exec, arena)) rb.oom = true;
        (void)sbuf_put_byte(&rb, '}');
      }
      (void)sbuf_put_byte(&rb, ']');
      if (!sbuf_finish_arena(&rb, out_body)) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5a.2. `:runAggregationQuery` */
    if (method == FEMU_FS_METHOD_AGGREGATE) {
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      if (rp.segment_count > 6U) {
        svc_buf_t pr;
        sbuf_init(&pr, arena, 128U);
        for (size_t k = 6U; k < rp.segment_count; k++) {
          if (k > 6U) (void)sbuf_put_byte(&pr, '/');
          (void)sbuf_put(&pr, rp.segments[k].ptr, rp.segments[k].len);
        }
        if (!sbuf_finish_arena(&pr, &parent_rel)) {
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_json_val_t jbody = fs_body;
      if (fs_reply_query_parse_refusal(&jbody, svc->profile.kind == FEMU_PROFILE_STRICT, true, false, arena, out_status, out_reason, out_content_type, out_body)) {
        return true;
      }
      if (jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jsaq =
          femu_json_object_get(&jbody, femu_slice_from_cstr("structuredAggregationQuery"));
      femu_structured_query_t sq;
      femu_aggregation_t aggs[5];
      size_t agg_cnt = 0U;
      const femu_json_val_t *items = fs_jget(jsaq, "aggregations");
      if (svc->profile.kind == FEMU_PROFILE_STRICT && items && items->kind == FEMU_JSON_ARRAY &&
          items->u.array_val.count > sizeof(aggs) / sizeof(aggs[0])) {
        size_t count = items->u.array_val.count;
        const char *json = fs_fmt(arena, "[{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\","
            "\"message\":\"The maximum number of aggregations allowed in an aggregation query is 5. Received: %zu\","
            "\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"firestore.googleapis.com\","
            "\"reason\":\"TOO_MANY_AGGREGATIONS\",\"metadata\":{\"actual_aggregations\":\"%zu\",\"max_aggregations\":\"5\"}}]}}]", count, count);
        if (!json) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        *out_status = 400U;
        *out_reason = "Bad Request";
        *out_content_type = "application/json";
        *out_body = femu_slice_from_cstr(json);
        return true;
      }
      if (!parse_json_structured_aggregation_query(jsaq, svc->profile.kind == FEMU_PROFILE_STRICT, parent_rel, arena, &sq, aggs, &agg_cnt)) {
        if (s_fs_decode_detail != NULL) (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, s_fs_decode_detail);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_structured_query_t norm_q;
      femu_slice_t agg_req_fields[5];
      size_t agg_req_cnt = 0U;
      femu_slice_t aliases[5];
      femu_svc_err_t perr = prepare_aggregation_query_plan(svc,
          &sq, aggs, agg_cnt, arena, &norm_q, database_missing ? aliases : NULL, agg_req_fields, &agg_req_cnt);
      if (perr == FEMU_SVC_OK && database_missing) {
        perr = validate_structured_query_shape(svc, arena, &sq, proj, db);
        if (perr == FEMU_SVC_OK) {
          femu_query_order_t *o_unused = NULL;
          size_t oc_unused = 0U;
          perr = fs_prepare_query_order(svc, proj, db, &sq, arena, &o_unused, &oc_unused);
        }
        if (perr == FEMU_SVC_OK) {
          perr = validate_structured_query_limits(svc, arena, &sq, sq.order_count);
        }
      }
      if (perr != FEMU_SVC_OK) {
        return reply_svc_err_stream(svc, perr, arena, out_status, out_reason, out_content_type, out_body);
      }
      fs_explain_t explain = fs_json_explain(&jbody);
      bool latest = fs_json_agg_is_latest(&jbody);
      bool zero_latest = explain == FS_EXPLAIN_NONE && latest && fs_all_counts_capped_at_zero(aggs, agg_cnt);
      femu_tx_entry_t *rtx = NULL;
      const femu_cow_btree_t *rtree = svc->firestore_store;
      femu_i128_t read_ns;
      femu_slice_t new_tx_b64 = femu_slice_from_cstr("");
      if (zero_latest && !database_missing) {
        read_ns = femu_i128_from_i64(-1000LL);
      } else {
        femu_svc_err_t cerr = parse_json_read_consistency(
            svc, admin_bypass, proj, db, &jbody, database_missing, now, arena, &rtx, &rtree, &read_ns, &new_tx_b64);
        if (cerr != FEMU_SVC_OK) {
          return reply_svc_err_stream(svc, cerr, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_fs_plan_t plan;
      femu_svc_err_t gerr = fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, &sq, true, aggs, agg_cnt, explain, now, arena, &plan);
      if (gerr != FEMU_SVC_OK) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, gerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      uint64_t explain_started = fs_monotonic_ns();
      femu_map_entry_t *agg_ents = NULL;
      size_t agg_out_cnt = 0U;
      femu_svc_err_t aerr = femu_fs_run_aggregation_query(
          svc, proj, db, &sq, aggs, agg_cnt, rtree, &auth, admin_bypass, now, arena, &agg_ents, &agg_out_cnt);
      if (aerr != FEMU_SVC_OK) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, aerr, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (rtx != NULL &&
          !tx_record_query_read_ex(
              svc, rtx, proj, db, &norm_q, agg_req_fields, agg_req_cnt, (femu_slice_t){0}, now, arena)) {
        if (new_tx_b64.len > 0U) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (explain != FS_EXPLAIN_NONE) {
        femu_svc_err_t xerr = fs_reply_aggregation_explain(svc, proj, db, rtree, &sq, aggs, agg_cnt, &plan, explain,
                                                           agg_ents, agg_out_cnt, read_ns, new_tx_b64, explain_started,
                                                           now, arena, out_body);
        if (xerr != FEMU_SVC_OK) {
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
          return reply_svc_err_stream(svc, xerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      char rtime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      (void)sbuf_puts(&rb, "[{\"result\":{\"aggregateFields\":{");
      for (size_t i = 0U; i < agg_out_cnt; i++) {
        if (i > 0U) (void)sbuf_put_byte(&rb, ',');
        (void)sbuf_put_json_str(&rb, agg_ents[i].key);
        (void)sbuf_put_byte(&rb, ':');
        if (!write_value_json(&rb, agg_ents[i].value)) rb.oom = true;
      }
      (void)sbuf_puts(&rb, "}},\"readTime\":\"");
      (void)sbuf_puts(&rb, rtime);
      (void)sbuf_put_byte(&rb, '"');
      if (new_tx_b64.len > 0U) {
        (void)sbuf_puts(&rb, ",\"transaction\":\"");
        (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
        (void)sbuf_put_byte(&rb, '"');
      }
      (void)sbuf_puts(&rb, "}]");
      if (!sbuf_finish_arena(&rb, out_body)) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5b. `:batchGet` */
    if (method == FEMU_FS_METHOD_BATCH_GET &&
        rp.segment_count == 6U) {
      femu_json_val_t jbody = fs_body;
      if (jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      static const char *const kBatchGetKeys[] = {"database", "documents", "mask", "transaction", "newTransaction", "new_transaction", "read_time", "readTime"};
      if (!fs_json_keys_within(&jbody, kBatchGetKeys, sizeof(kBatchGetKeys) / sizeof(kBatchGetKeys[0]))) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Payload isn't valid for request.");
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jdocs = femu_json_object_get(&jbody, femu_slice_from_cstr("documents"));
      if (jdocs != NULL && jdocs->kind == FEMU_JSON_NULL) jdocs = NULL;
      const char *documents_error = NULL;
      if (jdocs != NULL) {
        if (jdocs->kind != FEMU_JSON_ARRAY) {
          documents_error = "documents must be an array";
        } else {
          for (size_t i = 0U; i < jdocs->u.array_val.count; i++) {
            if (jdocs->u.array_val.items[i].kind != FEMU_JSON_STRING) {
              documents_error = fs_fmt(arena, "documents[%zu] must be a string", i);
              if (!documents_error) {
                return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
              }
              break;
            }
          }
        }
      }
      if (documents_error) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, documents_error);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jtx, *jrt, *jntx;
      if (!fs_tx_field(&jbody, "transaction", NULL, true, &jtx) ||
          !fs_tx_field(&jbody, "readTime", "read_time", true, &jrt) ||
          !fs_tx_field(&jbody, "newTransaction", "new_transaction", true, &jntx) ||
          femu_fs_rest_selectors_conflict(jtx != NULL, jrt != NULL, jntx != NULL)) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                        "transaction, readTime and newTransaction are mutually exclusive");
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      /* No documents is an empty stream. */
      size_t bg_cnt = jdocs != NULL ? jdocs->u.array_val.count : 0U;
      femu_slice_t *bg_names = NULL;
      // tmt:ignore[comparison-boundary] the arena gives a usable pointer for a zero-size request, and nothing is written to it
      if (bg_cnt > 0U) {
        bg_names = (femu_slice_t *)femu_arena_alloc(arena, bg_cnt * sizeof(femu_slice_t));
        if (bg_names == NULL) {
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_fs_mask_t bmask = {NULL, 0U};
      const femu_json_val_t *jmask = femu_json_object_get(&jbody, femu_slice_from_cstr("mask"));
      if (jmask != NULL) {
        if (jmask->kind != FEMU_JSON_OBJECT) {
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        const femu_json_val_t *jfps = femu_json_object_get(jmask, femu_slice_from_cstr("fieldPaths"));
        if (jfps != NULL) {
          if (jfps->kind != FEMU_JSON_ARRAY) {
            return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          size_t mcnt = jfps->u.array_val.count;
          // tmt:ignore[comparison-boundary] an empty array gives an empty mask either way, and a mask with no paths projects nothing
          if (mcnt > 0U) {
            femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, mcnt * sizeof(femu_slice_t));
            if (arr == NULL) {
              return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
            }
            for (size_t m = 0U; m < mcnt; m++) {
              if (jfps->u.array_val.items[m].kind != FEMU_JSON_STRING) {
                return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
              }
              arr[m] = jfps->u.array_val.items[m].u.str_val;
            }
            bmask.field_paths = arr;
            bmask.count = mcnt;
          }
        }
      }

      femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &bmask, false);
      if (mask_err != FEMU_SVC_OK) {
        return reply_svc_err_stream(svc, mask_err, arena, out_status, out_reason, out_content_type, out_body);
      }

      /* Pre-validate all document paths and enforce `(proj, db)` scope boundary */
      for (size_t i = 0U; i < bg_cnt; i++) {
        bg_names[i] = jdocs->u.array_val.items[i].u.str_val;
        femu_doc_path_view_t dvw;
        if (fs_parse_doc_name(arena, bg_names[i], &dvw) != FEMU_PATH_OK) {
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_slice_eq(dvw.project_id, proj) || !femu_slice_eq(dvw.database_id, db)) {
          const char *detail = fs_fmt(arena, "document %.*s does not belong to database projects/%.*s/databases/%.*s",
                                      (int)bg_names[i].len, (const char *)bg_names[i].ptr, (int)proj.len,
                                      (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
          femu_svc_err_t err = detail != NULL ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, detail) : FEMU_SVC_ERR_OOM;
          return reply_svc_err_stream(svc, err, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_tx_entry_t *rtx = NULL;
      const femu_cow_btree_t *rtree = svc->firestore_store;
      femu_i128_t read_ns = eff_firestore_now(svc, proj, db, now);
      femu_slice_t new_tx_b64 = femu_slice_from_cstr("");
      femu_svc_err_t cerr = parse_json_read_consistency(svc, admin_bypass, proj, db, &jbody, database_missing,
                                                        now, arena, &rtx, &rtree, &read_ns, &new_tx_b64);
      if (cerr != FEMU_SVC_OK) {
        return reply_svc_err_stream(svc, cerr, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_fs_doc_t *batch_docs;
      size_t found_count;
      if (!fs_batch_get_order(rtree, bg_names, &bg_cnt, arena, &batch_docs, &found_count)) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      char rtime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(read_ns, true, rtime, NULL);
      svc_read_budget_t batch_budget;
      memset(&batch_budget, 0, sizeof(batch_budget));
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      (void)sbuf_put_byte(&rb, '[');
      size_t elem = 0U;
      // tmt:ignore[integer-threshold] a new transaction id is the base64 of its bytes, never a single character
      if (new_tx_b64.len > 0U) {
        (void)sbuf_puts(&rb, "{\"transaction\":\"");
        (void)sbuf_put(&rb, new_tx_b64.ptr, new_tx_b64.len);
        (void)sbuf_puts(&rb, "\"}");
        elem++;
      }
      for (size_t i = 0U; i < bg_cnt; i++) {
        femu_slice_t dname = bg_names[i];
        femu_doc_path_view_t dvw;
        (void)femu_firestore_parse_document_path(dname, &dvw);
        bool exists = i < found_count;
        femu_fs_doc_t doc = exists ? batch_docs[i] : (femu_fs_doc_t){0};
        femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                       &dvw,
                                                       FEMU_CEL_METHOD_GET,
                                                       &auth,
                                                       admin_bypass,
                                                       now,
                                                       exists ? &doc.fields_map : NULL,
                                                       false,
                                                       NULL,
                                                       false,
                                                       0LL,
                                                       false,
                                                       0LL,
                                                       rtree,
                                                       NULL,
                                                       FEMU_CEL_DOC_READS_SINGLE,
                                                       &batch_budget,
                                                       false, NULL, NULL,
                                                       arena);
        if (rerr != FEMU_SVC_OK) {
          sbuf_free(&rb);
          if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
          return reply_svc_err_stream(svc, rerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (rtx != NULL && !tx_record_doc_read(rtx, dname)) {
          sbuf_free(&rb);
          if (new_tx_b64.len > 0U) tx_slot_clear(svc, rtx);
          return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (elem > 0U) (void)sbuf_put_byte(&rb, ',');
        elem++;
        if (exists) {
          femu_slice_t dj;
          if (!femu_fs_doc_to_json(&doc, bmask.count > 0U ? &bmask : NULL, arena, &dj)) {
            sbuf_free(&rb);
            if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
            return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          (void)sbuf_puts(&rb, "{\"found\":");
          (void)sbuf_put(&rb, dj.ptr, dj.len);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        } else {
          (void)sbuf_puts(&rb, "{\"missing\":");
          (void)sbuf_put_json_str(&rb, dname);
          (void)sbuf_puts(&rb, ",\"readTime\":\"");
          (void)sbuf_puts(&rb, rtime);
          (void)sbuf_puts(&rb, "\"}");
        }
      }
      (void)sbuf_put_byte(&rb, ']');
      if (!sbuf_finish_arena(&rb, out_body)) {
        if (new_tx_b64.len > 0U && rtx != NULL) tx_slot_clear(svc, rtx);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* 5c. `:commit` (Atomic multi-write batch + all 6 `FieldTransform`s + `verify` + MVCC transactions!) */
    if (method == FEMU_FS_METHOD_COMMIT &&
        rp.segment_count == 6U) {
      femu_json_val_t jbody = fs_body;
      if (jbody.kind != FEMU_JSON_OBJECT) {
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      const femu_json_val_t *jwrites = femu_json_object_get(&jbody, femu_slice_from_cstr("writes"));
      if (jwrites != NULL && jwrites->kind == FEMU_JSON_NULL) jwrites = NULL;
      if (jwrites != NULL && jwrites->kind != FEMU_JSON_ARRAY) {
        fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "writes must be an array");
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      bool has_tx = false;
      femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
      const femu_json_val_t *jtx = femu_json_object_get(&jbody, femu_slice_from_cstr("transaction"));
      if (jtx != NULL && jtx->kind != FEMU_JSON_NULL) {
        if (jtx->kind != FEMU_JSON_STRING) {
          fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "transaction must be a base64 string");
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (jtx->u.str_val.len != 0U) {
          femu_crypto_err_t decoded = fs_json_bytes_decode(jtx->u.str_val, arena, &tx_tok);
          if (decoded == FEMU_CRYPTO_ERR_OOM) {
            return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (decoded != FEMU_CRYPTO_OK) {
            svc_buf_t message;
            sbuf_init(&message, arena, 128U);
            fs_bytes_problem(&message, "transaction", jtx->u.str_val);
            return fs_reply_list_diagnostic(&message, NULL, out_status, out_reason, out_content_type, out_body);
          }
          has_tx = true;
        }
      }

      size_t wcnt = jwrites != NULL ? jwrites->u.array_val.count : 0U;
      fs_write_op_t *ops = NULL;
      if (wcnt > 0U) {
        ops = (fs_write_op_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_write_op_t));
        if (ops == NULL) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t parse_err = fs_rest_parse_writes(svc, jwrites, ops, wcnt, arena, false);
        if (parse_err != FEMU_SVC_OK) {
          return reply_svc_err(svc, parse_err, arena, out_status, out_reason, out_content_type, out_body);
        }
      }

      femu_cow_btree_t final_tree;
      fs_staged_write_t *staged = NULL;
      femu_i128_t commit_ns = now;
      bool has_mut = false;
      femu_tx_entry_t *matched_tx = NULL;
      femu_slice_t precond_target = {0};
      femu_fs_charge_cache_t cache = {0};
      femu_fs_charge_cache_t *previous = femu_fs_charge_cache;
      femu_fs_charge_cache = &cache;
      femu_svc_err_t serr = stage_write_batch(svc, FEMU_FS_ROUTE_COMMIT,
                                              proj,
                                              db,
                                              ops,
                                              wcnt,
                                              has_tx,
                                              tx_tok,
                                              &auth,
                                              admin_bypass,
                                              now,
                                              arena,
                                              &final_tree,
                                              &staged,
                                              &commit_ns,
                                              &has_mut,
                                              &matched_tx,
                                              has_tx ? NULL : &precond_target, true);
      femu_fs_charge_cache = previous;
      femu_arena_destroy(&cache.arena);
      if (serr != FEMU_SVC_OK) {
        if (precond_target.ptr) (void)fs_rest_write_precond_refusal(svc, serr, precond_target, false, (femu_timestamp_t){0}, (femu_timestamp_t){0}, arena);
        return reply_svc_err(svc, serr, arena, out_status, out_reason, out_content_type, out_body);
      }

      /* Format `CommitResponse` into `arena` BEFORE adopting `final_tree` so OOM leaves zero partial state! */
      char ctime[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(commit_ns, true, ctime, NULL);
      svc_buf_t rb;
      sbuf_init(&rb, arena, 256U);
      /* With no write there is no result and no commit time (`rest/mod.rs`, emulator profile). */
      (void)sbuf_puts(&rb, wcnt == 0U ? "{" : "{\"writeResults\":[");
      for (size_t i = 0U; i < wcnt; i++) {
        if (i > 0U) (void)sbuf_put_byte(&rb, ',');
        fs_put_write_result_json(&rb, &staged[fs_pipeline_pending(matched_tx) + i]);
      }
      if (wcnt > 0U || (matched_tx && (matched_tx->pipeline_count || svc->profile.kind == FEMU_PROFILE_STRICT))) {
        if (wcnt > 0U) (void)sbuf_puts(&rb, "],");
        (void)sbuf_puts(&rb, "\"commitTime\":\"");
        (void)sbuf_puts(&rb, ctime);
        (void)sbuf_put_byte(&rb, '"');
      }
      (void)sbuf_put_byte(&rb, '}');
      if (!sbuf_finish_arena(&rb, out_body)) {
        femu_btree_destroy(&final_tree);
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      femu_svc_err_t publish_error = try_commit_staged_write_batch(
          svc, proj, db, &final_tree, staged, wcnt, &auth, admin_bypass, has_mut, now, commit_ns, matched_tx);
      if (publish_error != FEMU_SVC_OK) {
        return reply_svc_err(svc, publish_error, arena, out_status, out_reason, out_content_type, out_body);
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      return true;
    }

    /* The reference treats "/documents/" and "/documents" as the same document target. */
    if (collection_route && femu_fs_document_root_slash(rp.segment_count, rp.segments[rp.segment_count - 1U].len == 0U)) {
      rp.segment_count = 6U;
      collection_route = false;
    }

    /* Validate response projection and strict write query names before changing storage. */
    femu_fs_mask_t response_mask = {0};
    femu_slice_t doc_id = femu_slice_from_cstr("");
    static const char *const mask_aliases[2] = {NULL, "mask.field_paths"};
    bool body_oom = false;
    const char *body_problem = NULL;
    bool is_patch = femu_slice_eq(req->method, femu_slice_from_cstr("PATCH"));
    uint32_t write_kind = femu_fs_write_query_kind(true, collection_route, post, is_patch, false);
    if (write_kind != 0U) {
      if (strict && req->body.len != 0U)
        body_problem = fs_document_typed_bytes_problem(&fs_body, NULL, arena, &body_oom);
      if (body_problem) {
        (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, body_problem);
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!extract_query_mask_entries(svc, &params, "mask.fieldPaths", mask_aliases[strict], arena,
                                      &response_mask, NULL, true, post ? &doc_id : NULL,
                                      femu_fs_write_query_kind(strict, collection_route, post, is_patch, false) == 2U))
        return reply_svc_err(svc, arena->allocation_failed ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                             arena, out_status, out_reason, out_content_type, out_body);
      femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &response_mask, false);
      if (mask_err != FEMU_SVC_OK)
        return reply_svc_err(svc, mask_err, arena, out_status, out_reason, out_content_type, out_body);
    }

    /* 5d. Collection routes (`rp.segment_count >= 7`, odd segment count: `CreateDocument` & `ListDocuments`) */
    if (collection_route) {
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      // tmt:ignore[comparison-boundary,integer-threshold] the count is odd here: 7 builds an empty parent either way, and 9 or more exceeds 8 as well
      if (rp.segment_count > 7U) {
        svc_buf_t pr;
        sbuf_init(&pr, arena, 128U);
        for (size_t k = 6U; k + 1U < rp.segment_count; k++) {
          if (k > 6U) (void)sbuf_put_byte(&pr, '/');
          (void)sbuf_put(&pr, rp.segments[k].ptr, rp.segments[k].len);
        }
        if (!sbuf_finish_arena(&pr, &parent_rel)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
      femu_slice_t col_id = rp.segments[rp.segment_count - 1U];

      if (femu_slice_eq(req->method, femu_slice_from_cstr("POST"))) {
        /* `CreateDocument`: `?documentId={id}` or auto-generated ID */
        femu_value_t fields;
        if (body_oom || !parse_doc_fields_value_ex(&fs_body, req->body.len == 0U, arena, &fields, NULL, &body_oom, &body_problem)) {
          if (body_problem) return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", body_problem,
                                                  out_status, out_reason, out_content_type, out_body);
          return reply_svc_err(svc, body_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                               arena, out_status, out_reason, out_content_type, out_body);
        }
        char diagnostic[128];
        const char *problem = femu_fs_identifier_problem(col_id, diagnostic);
        if (problem) return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", problem,
                                           out_status, out_reason, out_content_type, out_body);
        /* Resolve document syntax before looking up a syntactically valid database. */
        if (defer_database) {
          admit = fs_admit_database(svc, proj, db, arena);
          if (admit != FEMU_SVC_OK)
            return reply_svc_err(svc, admit, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (doc_id.len == 0U) {
          char auto_id[FEMU_FS_AUTO_ID_LEN];
          if (!fs_generate_auto_id(auto_id)) {
            return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
          }
          doc_id = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)auto_id, sizeof(auto_id)));
        }
        svc_buf_t dn;
        sbuf_init(&dn, arena, 256U);
        for (size_t k = 1U; k < rp.segment_count; k++) {
          (void)sbuf_put(&dn, rp.segments[k].ptr, rp.segments[k].len);
          (void)sbuf_put_byte(&dn, '/');
        }
        (void)sbuf_put(&dn, doc_id.ptr, doc_id.len);
        femu_slice_t doc_name;
        if (!sbuf_finish_arena(&dn, &doc_name)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }

        femu_fs_doc_t created;
        femu_svc_err_t cerr = femu_fs_create_doc(
            svc, doc_name, &fields, &auth, admin_bypass, now, arena, &created);
        if (cerr != FEMU_SVC_OK) {
          if (cerr == FEMU_SVC_ERR_ALREADY_EXISTS)
            (void)fs_rest_write_precond_refusal(svc, cerr, doc_name, true, (femu_timestamp_t){0}, (femu_timestamp_t){0}, arena);
          return reply_svc_err(svc, cerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_fs_doc_to_json(&created, &response_mask, arena, out_body)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
        /* `ListDocuments` */
        (void)fs_note_rest_parent(&rp, rp.segment_count - 1U, arena);
        return rest_list_documents(svc, proj, db, parent_rel, col_id, params, &auth, admin_bypass,
                                   database_missing, now, arena, out_status, out_reason, out_content_type, out_body);
      }
    }

    /* Decode the root and DELETE on a collection for the same path diagnostics as a document. */
    if (method == 0U &&
        (!collection_route || femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")))) {
      svc_buf_t dn;
      sbuf_init(&dn, arena, 256U);
      for (size_t k = 1U; k < rp.segment_count; k++) {
        if (k > 1U) (void)sbuf_put_byte(&dn, '/');
        (void)sbuf_put(&dn, rp.segments[k].ptr, rp.segments[k].len);
      }
      femu_slice_t doc_name;
      if (!sbuf_finish_arena(&dn, &doc_name)) {
        return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      if (collection_route) {
        s_fs_refused_name = doc_name;
        return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
        femu_doc_path_view_t dvw;
        if (fs_parse_doc_name(arena, doc_name, &dvw) != FEMU_PATH_OK) {
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_fs_mask_t mask;
        femu_fs_precond_t pc_unused;
        static const char *const rt_aliases[2] = {NULL, "read_time"};
        bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
        if (!extract_query_mask_entries(svc, &params, "mask.fieldPaths", mask_aliases[strict], arena, &mask, &pc_unused, false, NULL, false)) {
          return reply_svc_err(svc, arena->allocation_failed ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                               arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &mask, false);
        if (mask_err != FEMU_SVC_OK) {
          return reply_svc_err(svc, mask_err, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_slice_t q_tx = femu_slice_from_cstr("");
        femu_slice_t q_rt = femu_slice_from_cstr("");
        bool has_q_tx = fs_list_query_scalar(&params, "transaction", NULL, &q_tx);
        bool has_q_rt = fs_list_query_scalar(&params, "readTime", rt_aliases[strict], &q_rt) && q_rt.len > 0U;
        if (has_q_tx && has_q_rt) {
          return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
        }

        const femu_cow_btree_t *rtree = svc->firestore_store;
        femu_tx_entry_t *rtx = NULL;
        if (has_q_rt) {
          femu_i128_t rns;
          if (femu_parse_rfc3339(q_rt, &rns, NULL) != FEMU_CLOCK_OK) {
            return reply_svc_err(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_svc_err_t err = fs_check_read_time(svc, proj, db, femu_services_i128_to_ts(rns), now, &rns);
          if (err != FEMU_SVC_OK) {
            return reply_svc_err(svc, err, arena, out_status, out_reason, out_content_type, out_body);
          }
          if (database_missing) {
            return reply_svc_err(svc, FEMU_SVC_ERR_NOT_FOUND, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_svc_err_t rte = lookup_read_time_tree(svc, proj, db, rns, &rtree);
          if (rte != FEMU_SVC_OK) {
            return reply_svc_err(svc, rte, arena, out_status, out_reason, out_content_type, out_body);
          }
        } else if (has_q_tx) {
          femu_slice_t tok_raw;
          femu_svc_err_t err = fs_decode_rest_transaction(svc, q_tx, arena, &tok_raw, "transaction");
          if (err == FEMU_SVC_OK && database_missing) err = tx_refuse_missing_database_read(svc, proj, db, tok_raw);
          if (err == FEMU_SVC_OK && tok_raw.len == 0U) {
            err = fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "missing transaction");
          }
          if (err != FEMU_SVC_OK) {
            return reply_svc_err(svc, err, arena, out_status, out_reason, out_content_type, out_body);
          }
          femu_i128_t rns;
          femu_svc_err_t te = tx_touch_for_read(svc, proj, db, tok_raw, now, &rtx, &rtree, &rns);
          if (te != FEMU_SVC_OK) {
            return reply_svc_err(svc, te, arena, out_status, out_reason, out_content_type, out_body);
          }
        } else if (database_missing) {
          return reply_svc_err(svc, FEMU_SVC_ERR_NOT_FOUND, arena, out_status, out_reason, out_content_type, out_body);
        }
        bool exists = false;
        femu_fs_doc_t doc;
        if (!load_stored_doc(rtree, doc_name, arena, &exists, &doc)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                       &dvw,
                                                       FEMU_CEL_METHOD_GET,
                                                       &auth,
                                                       admin_bypass,
                                                       now,
                                                       exists ? &doc.fields_map : NULL,
                                                       false,
                                                       NULL,
                                                       false,
                                                       0LL,
                                                       false,
                                                       0LL,
                                                       rtree,
                                                       NULL,
                                                       FEMU_CEL_DOC_READS_SINGLE,
                                                       NULL,
                                                       false, NULL, NULL,
                                                       arena);
        if (rerr != FEMU_SVC_OK) {
          return reply_svc_err(svc, rerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (rtx != NULL && !tx_record_doc_read(rtx, doc_name)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!exists) {
          return reply_json_err(arena, 404U, "Not Found", "NOT_FOUND", fs_doc_not_found_msg(arena, doc_name),
                                out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_fs_doc_to_json(&doc, &mask, arena, out_body)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("PATCH"))) {
        femu_fs_mask_t umask;
        femu_fs_precond_t pc;
        femu_value_t fields;
        static const char *const kPatchMaskAlias[2] = {NULL, "update_mask.field_paths"};
        if (body_oom ||
            !extract_query_mask_entries(svc, &params, "updateMask.fieldPaths",
                                        kPatchMaskAlias[svc->profile.kind == FEMU_PROFILE_STRICT],
                                        arena, &umask, &pc, true, NULL, false) ||
            !parse_doc_fields_value_ex(&fs_body, req->body.len == 0U, arena, &fields, NULL, &body_oom, &body_problem)) {
          if (body_problem) return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", body_problem,
                                                  out_status, out_reason, out_content_type, out_body);
          body_oom |= arena->allocation_failed;
          return reply_svc_err(svc, body_oom ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                               arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &umask, false);
        if (mask_err != FEMU_SVC_OK) {
          return reply_svc_err(svc, mask_err, arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_fs_doc_t updated;
        femu_svc_err_t uerr = fs_update_doc(
            svc,
            doc_name,
            &fields,
            umask.count > 0U ? &umask : NULL,
            &pc,
            &auth,
            admin_bypass,
            now,
            arena,
            &updated,
            true);
        if (uerr != FEMU_SVC_OK) {
          return reply_svc_err(svc, uerr, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (!femu_fs_doc_to_json(&updated, &response_mask, arena, out_body)) {
          return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        return true;
      }

      if (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE"))) {
        femu_fs_mask_t unused_m;
        femu_fs_precond_t pc;
        if (!extract_query_mask_entries(svc, &params, "mask.fieldPaths", NULL, arena, &unused_m, &pc, true, NULL, false) ||
            !fs_mask_paths_are_valid(&unused_m)) {
          static const femu_svc_err_t kMaskErr[2] = {FEMU_SVC_ERR_INVALID_ARGUMENT, FEMU_SVC_ERR_OOM};
          return reply_svc_err(svc, kMaskErr[arena->allocation_failed],
                               arena, out_status, out_reason, out_content_type, out_body);
        }
        femu_svc_err_t derr = fs_delete_doc(
            svc,
            doc_name,
            &pc,
            &auth,
            admin_bypass,
            now,
            arena,
            true);
        if (derr != FEMU_SVC_OK) {
          return reply_svc_err(svc, derr, arena, out_status, out_reason, out_content_type, out_body);
        }
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        *out_body = femu_slice_from_cstr("{}");
        return true;
      }
    }

    /* No other method on a collection or document path is routed. */
    if (method == 0U) {
      return reply_not_found_text(out_status, out_reason, out_content_type, out_body);
    }
  }

  return false;
}

