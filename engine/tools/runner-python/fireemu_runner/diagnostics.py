"""Turning a failure into text without trusting the failure.

An exception raised by user code can run user code when it is turned into text (`__str__`, `__repr__`, a
chained cause). With one process environment shared by every invocation, that text must be made while the
failing invocation still holds its place in the secret gate, and a failure to make it must not lose the result.
"""

import inspect
import os
import traceback


def rewrite_snapshot_paths(text: str) -> str:
    """Replace temporary snapshot directory paths with the original user source path when known."""
    snapshot = os.environ.get("FIREEMU_SNAPSHOT_SOURCE")
    original = os.environ.get("FIREEMU_ORIGINAL_SOURCE")
    if snapshot and original and snapshot != original:
        return text.replace(snapshot, original)
    return text


def describe(error: BaseException) -> tuple[str, str]:
    """`(traceback text, short text)` of `error`; never raises, whatever the error's methods do."""
    try:
        diagnostic = rewrite_snapshot_paths("".join(traceback.format_exception(error)))
    except BaseException:
        diagnostic = f"{type(error).__name__}: (the error could not be formatted)\n"
    try:
        text = rewrite_snapshot_paths(str(error) or type(error).__name__)
    except BaseException:
        text = type(error).__name__
    return diagnostic, text


ASYNC_HANDLER = (
    "the function is an async handler: the Python SDK never awaits a handler, so its body would never run "
    "(production skips it silently); declare it with def"
)


def is_async_handler(function) -> bool:
    """Whether the user's function behind an SDK wrapper is a coroutine function."""
    try:
        return inspect.iscoroutinefunction(inspect.unwrap(function))
    except ValueError:  # a cycle of __wrapped__ links: not something this can decide
        return False


def discovery_failure(error, source, function=None):
    """Use Python's structured location, preferring the innermost user frame."""
    try:
        frames = [(f.filename, f.lineno, f.name) for f in traceback.extract_tb(error.__traceback__)]
        if isinstance(error, SyntaxError) and error.filename:
            frames.append((error.filename, error.lineno, None))
        location = ""
        for filename, line, name in reversed(frames):
            if filename.startswith("<"):
                continue
            relative = os.path.relpath(filename, source)
            if relative == ".." or relative.startswith(".." + os.sep):
                continue
            if {"venv", ".venv", "site-packages", "dist-packages"}.intersection(relative.split(os.sep)[:-1]):
                continue
            location = relative + (f":{line}" if line else "") + ": "
            if not function and name and not name.startswith("<"):
                function = name
            break
        label = f"{function}: " if function else ""
        reason = error.msg if isinstance(error, SyntaxError) else str(error)
        return rewrite_snapshot_paths(f"{location}{label}{type(error).__name__}: {reason}")[:1024]
    except BaseException:
        return type(error).__name__
