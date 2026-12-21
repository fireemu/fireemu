#ifndef FEMU_RTDB_ERROR_H
#define FEMU_RTDB_ERROR_H

/* Errors of the Realtime Database core: the kinds of the reference's `ErrorKind`
 * (fireemu-core-database/src/error.rs). The kinds are stable; the transport layers choose the status codes and
 * the wording. */

typedef enum {
  FEMU_RTDB_OK = 0,
  /* A key is empty, is not UTF-8, or contains a forbidden character. */
  FEMU_RTDB_ERR_INVALID_KEY,
  /* A path string cannot name a location (`.priority` in the middle, `.info` past the first key). */
  FEMU_RTDB_ERR_INVALID_PATH,
  /* A path, written keys included, is longer than the path byte limit. */
  FEMU_RTDB_ERR_PATH_TOO_LONG,
  /* The written data reaches deeper than the depth limit. */
  FEMU_RTDB_ERR_PATH_TOO_DEEP,
  /* A string value is longer than the string byte limit. */
  FEMU_RTDB_ERR_STRING_TOO_LONG,
  /* The data is not a valid Realtime Database value. */
  FEMU_RTDB_ERR_INVALID_DATA,
  /* A priority is neither null, a number nor a string. */
  FEMU_RTDB_ERR_INVALID_PRIORITY,
  /* A server value placeholder (`.sv`) is unknown or malformed. */
  FEMU_RTDB_ERR_INVALID_SERVER_VALUE,
  /* Two paths of one multipath update overlap. */
  FEMU_RTDB_ERR_OVERLAPPING_UPDATE,
  /* A priority write names a location that holds nothing. */
  FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE,
  /* The location is read-only (`.info`). */
  FEMU_RTDB_ERR_READ_ONLY_PATH,
  /* Query parameters that cannot be combined with the chosen order. */
  FEMU_RTDB_ERR_INVALID_QUERY,
  /* Memory ran out; nothing was changed. Not a kind of the reference, which aborts instead. */
  FEMU_RTDB_ERR_OOM,
} femu_rtdb_err_t;

/* The reference's name of the kind (`InvalidKey`, ...), "Ok" for success. */
static inline const char *femu_rtdb_err_name(femu_rtdb_err_t err) {
  switch (err) {
    case FEMU_RTDB_OK: return "Ok";
    case FEMU_RTDB_ERR_INVALID_KEY: return "InvalidKey";
    case FEMU_RTDB_ERR_INVALID_PATH: return "InvalidPath";
    case FEMU_RTDB_ERR_PATH_TOO_LONG: return "PathTooLong";
    case FEMU_RTDB_ERR_PATH_TOO_DEEP: return "PathTooDeep";
    case FEMU_RTDB_ERR_STRING_TOO_LONG: return "StringTooLong";
    case FEMU_RTDB_ERR_INVALID_DATA: return "InvalidData";
    case FEMU_RTDB_ERR_INVALID_PRIORITY: return "InvalidPriority";
    case FEMU_RTDB_ERR_INVALID_SERVER_VALUE: return "InvalidServerValue";
    case FEMU_RTDB_ERR_OVERLAPPING_UPDATE: return "OverlappingUpdate";
    case FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE: return "PriorityOnAbsentNode";
    case FEMU_RTDB_ERR_READ_ONLY_PATH: return "ReadOnlyPath";
    case FEMU_RTDB_ERR_INVALID_QUERY: return "InvalidQuery";
    case FEMU_RTDB_ERR_OOM: return "OutOfMemory";
  }
  return "Unknown";
}

#endif
