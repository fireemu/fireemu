#ifndef FEMU_CLI_INSPECTION_H
#define FEMU_CLI_INSPECTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define CLI_INSPECT_MISSING 0U
#define CLI_INSPECT_UNKNOWN 1U
#define CLI_INSPECT_MANIFEST 2U
#define CLI_INSPECT_SCHEMA 3U
#define CLI_INSPECT_VIEW 4U

static inline uint32_t cli_inspect_command(int argc, bool manifest, bool schema, bool lint, bool show)
  _ensures(return == (argc >= 2 && manifest ? 2 : argc < 3 ? 0 : schema ? 3 : lint || show ? 4 : 1))
  _ensures(return >= 3 ==> argc >= 3)
{
  if (argc >= 2 && manifest) return CLI_INSPECT_MANIFEST;
  if (argc < 3) return CLI_INSPECT_MISSING;
  if (schema) return CLI_INSPECT_SCHEMA;
  return lint || show ? CLI_INSPECT_VIEW : CLI_INSPECT_UNKNOWN;
}

#define CLI_OPT_UNKNOWN 0U
#define CLI_OPT_JSON 1U
#define CLI_OPT_EXPLICIT 2U
#define CLI_OPT_CHANGED 3U
#define CLI_OPT_DENY 4U
#define CLI_OPT_DENY_SKIPS 5U
#define CLI_OPT_NO_DISCOVERY 6U
#define CLI_OPT_CONFIG 7U
#define CLI_OPT_FIREBASE 8U
#define CLI_OPT_ONLY 9U
#define CLI_OPT_PROJECT 10U
#define CLI_OPT_ALLOW 11U
#define CLI_OPT_ALLOW_FILE 12U

/* The command controls which switches are known. A lint option is an error in a show or capabilities invocation. */
static inline uint32_t cli_option_role(uint32_t id, bool manifest, bool show)
  _ensures(return == (id == 1 || (id >= 7 && id <= 9) ||
                      ((id == 2 || id == 3) && show) ||
                      ((id == 6 || id == 10) && manifest) ||
                      ((id == 4 || id == 5 || id == 11 || id == 12) && !show && !manifest) ? id : 0))
  _ensures(return <= 12)
{
  if (id == CLI_OPT_JSON || (id >= CLI_OPT_CONFIG && id <= CLI_OPT_ONLY)) return id;
  if (show && (id == CLI_OPT_EXPLICIT || id == CLI_OPT_CHANGED)) return id;
  if (manifest && (id == CLI_OPT_NO_DISCOVERY || id == CLI_OPT_PROJECT)) return id;
  if (!show && !manifest && (id == CLI_OPT_DENY || id == CLI_OPT_DENY_SKIPS || id == CLI_OPT_ALLOW || id == CLI_OPT_ALLOW_FILE))
    return id;
  return CLI_OPT_UNKNOWN;
}

/* The cursor stays at a switch, advances to a required value, or stops at argc for a missing value. */
static inline int cli_option_cursor(int current, int argc, uint32_t role)
  _requires(0 <= current && current < argc && role <= 12)
  _ensures(current <= return && return <= argc)
  _ensures(return == (role >= 7 ? current + 1 : current))
  _ensures((return == argc) == (role >= 7 && current == argc - 1))
{
  (void)argc;
  if (role >= CLI_OPT_CONFIG) return current + 1;
  return current;
}

#define CLI_SCHEMA_STDOUT 0U
#define CLI_SCHEMA_FILE 1U
#define CLI_SCHEMA_MISSING 2U
#define CLI_SCHEMA_UNKNOWN 3U
#define CLI_SCHEMA_EXTRA 4U

/* Diagnose an unknown flag before an extra argument. */
static inline uint32_t cli_schema_args(int argc, bool output_flag)
  _requires(argc >= 3)
  _ensures(return == (argc == 3 ? 0 : !output_flag ? 3 : argc > 5 ? 4 : argc == 4 ? 2 : 1))
  _ensures((return == 1) == (argc == 5 && output_flag))
  _ensures(return == 4 ==> argc > 5)
{
  if (argc == 3) return CLI_SCHEMA_STDOUT;
  if (!output_flag) return CLI_SCHEMA_UNKNOWN;
  if (argc > 5) return CLI_SCHEMA_EXTRA;
  return argc == 4 ? CLI_SCHEMA_MISSING : CLI_SCHEMA_FILE;
}

#define CLI_SCHEMA_CREATE 0U
#define CLI_SCHEMA_REPLACE 1U
#define CLI_SCHEMA_STAT_ERROR 2U
#define CLI_SCHEMA_LINK 3U
#define CLI_SCHEMA_NOT_REGULAR 4U

static inline uint32_t cli_schema_target(bool exists, bool missing, bool regular, bool symlink)
  _ensures(return == (!exists ? (missing ? 0 : 2) : regular ? 1 : symlink ? 3 : 4))
  _ensures((return < 2) == ((!exists && missing) || (exists && regular)))
{
  if (!exists) return missing ? CLI_SCHEMA_CREATE : CLI_SCHEMA_STAT_ERROR;
  if (regular) return CLI_SCHEMA_REPLACE;
  return symlink ? CLI_SCHEMA_LINK : CLI_SCHEMA_NOT_REGULAR;
}

#define CLI_WRITE_ERROR 0U
#define CLI_WRITE_RETRY 1U
#define CLI_WRITE_PROGRESS 2U

/* Never advance on EINTR or a zero write. A positive write consumes at most the bytes left. */
static inline uint32_t cli_schema_progress(size_t position, size_t length, size_t written, bool failed,
                                           bool interrupted, _out size_t *next)
  _requires(position <= length)
  _ensures(return == (failed ? (interrupted ? 1 : 0) : written == 0 || written > length - position ? 0 : 2))
  _ensures(position <= *next && *next <= length)
  _ensures((return == 2) == (*next > position))
  _ensures((_specint)*next == (_specint)position + (return == 2 ? (_specint)written : 0))
{
  *next = position;
  if (failed) return interrupted ? CLI_WRITE_RETRY : CLI_WRITE_ERROR;
  if (!written || written > length - position) return CLI_WRITE_ERROR;
  *next = position + written;
  return CLI_WRITE_PROGRESS;
}

/* Failure to flush supersedes an earlier write error. EPIPE is a normal end of output. */
static inline int cli_output_error(int prior, bool flush_failed, int flush_error, bool stream_error,
                                   int pipe_error, int io_error)
  _ensures(return == ((flush_failed ? flush_error : prior) == pipe_error ? 0 :
                      (flush_failed ? flush_error : prior) != 0 ? (flush_failed ? flush_error : prior) :
                      stream_error ? io_error : 0))
{
  int error = flush_failed ? flush_error : prior;
  if (error == pipe_error) return 0;
  if (error) return error;
  return stream_error ? io_error : 0;
}

/* A broken pipe is harmless for streamed commands, including after a partial write. */
static inline bool cli_output_complete(size_t written, size_t expected, bool flushed, bool broken_pipe)
  _ensures(return == ((written == expected && flushed) || broken_pipe))
{
  return broken_pipe || (written == expected && flushed);
}

static inline size_t cli_print_width(size_t bytes, size_t maximum)
  _ensures(return == (bytes < maximum ? bytes : maximum))
  _ensures(return <= bytes && return <= maximum)
{
  return bytes > maximum ? maximum : bytes;
}

#endif
