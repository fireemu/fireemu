import { createEffect, createSignal, Show, type Component } from "solid-js";
import { t } from "../i18n";

/**
 * Formats a JSON string with 2-space indentation while preserving raw number literals verbatim
 * (so int64 literals like 9007199254740993 are never rounded by JSON.parse/stringify).
 * Returns `null` if invalid.
 */
export const formatJsonText = (raw: string): string | null => {
  try {
    JSON.parse(raw);
  } catch {
    return null;
  }
  let out = "";
  let indent = 0;
  let i = 0;
  const len = raw.length;
  const pad = () => "  ".repeat(indent);
  const skipWs = () => {
    while (i < len && (raw[i] === " " || raw[i] === "\t" || raw[i] === "\n" || raw[i] === "\r")) {
      i++;
    }
  };
  while (i < len) {
    skipWs();
    if (i >= len) break;
    const ch = raw[i];
    if (ch === '"') {
      const start = i;
      i++;
      while (i < len) {
        if (raw[i] === "\\") {
          i += 2;
        } else if (raw[i] === '"') {
          i++;
          break;
        } else {
          i++;
        }
      }
      out += raw.slice(start, i);
    } else if (ch === "{" || ch === "[") {
      const close = ch === "{" ? "}" : "]";
      i++;
      skipWs();
      if (raw[i] === close) {
        i++;
        out += ch + close;
      } else {
        indent++;
        out += `${ch}\n${pad()}`;
      }
    } else if (ch === "}" || ch === "]") {
      indent = Math.max(0, indent - 1);
      out += `\n${pad()}${ch}`;
      i++;
    } else if (ch === ":") {
      out += ": ";
      i++;
    } else if (ch === ",") {
      out += `,\n${pad()}`;
      i++;
    } else {
      const start = i;
      while (i < len) {
        const c = raw[i];
        if (c === undefined || ",]} \t\n\r".includes(c)) break;
        i++;
      }
      out += raw.slice(start, i);
    }
  }
  return out;
};

/**
 * Binds `Ctrl+Shift+F` / `Cmd+Shift+F` inside code textareas to invoke `onFormat`,
 * leaving `Tab` unhandled so keyboard navigation out of textareas remains intact.
 */
export const onCodeEditorKeyDown = (event: KeyboardEvent, onFormat?: () => void): void => {
  if (
    onFormat &&
    (event.metaKey || event.ctrlKey) &&
    event.shiftKey &&
    event.key.toLowerCase() === "f"
  ) {
    event.preventDefault();
    onFormat();
  }
};

/** Compact toolbar paired with JSON / Rules editors: line count + optional Format JSON action. */
export const CodeEditorToolbar: Component<{
  value: string;
  onFormat?: (formatted: string) => void;
  disabled?: boolean;
  testId?: string;
}> = (props) => {
  const [formatError, setFormatError] = createSignal(false);
  createEffect(() => {
    void props.value;
    setFormatError(false);
  });
  const lineCount = () => (props.value ? props.value.split("\n").length : 0);
  const handleFormat = () => {
    if (props.disabled) return;
    const formatted = formatJsonText(props.value);
    if (formatted === null) {
      setFormatError(true);
      return;
    }
    setFormatError(false);
    props.onFormat?.(formatted);
  };
  return (
    <div class="mb-1 flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
      <span>{t("editor.lines", { lines: lineCount() })}</span>
      <div class="flex items-center gap-2">
        <Show when={formatError()}>
          <span role="alert" class="text-danger">
            {t("editor.invalidJson")}
          </span>
        </Show>
        <Show when={props.onFormat}>
          <button
            type="button"
            class="btn btn-sm"
            disabled={props.disabled}
            data-testid={props.testId ? `${props.testId}-format` : undefined}
            onClick={handleFormat}
          >
            {t("editor.formatJson")}
          </button>
        </Show>
      </div>
    </div>
  );
};
