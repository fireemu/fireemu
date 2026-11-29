import {
  createEffect,
  createMemo,
  createSignal,
  For,
  Show,
  onCleanup,
  type Component,
  type Accessor,
  untrack,
} from "solid-js";
import { t } from "../i18n";
import { appHref, firestoreHref, storageHref } from "../lib/hrefs";
import { appState } from "../state";
import {
  AsyncButton,
  ConfirmButton,
  ErrorBanner,
  FetchState,
  Notice,
  Section,
  StatusBadge,
} from "../components/common";
import { CodeEditorToolbar } from "../components/CodeEditorToolbar";
import {
  dropRules,
  getRules,
  putRules,
  ruleCoverage,
  rulesRequests,
  rulesDiagnostics,
  clearRulesDiagnostics,
  type RulesExprValue,
  type RulesRequest,
  type RuleCoverage,
} from "../api/control";
import { coverageRows, coverageSummary, sourceRange } from "../lib/coverage";
import { buildCoverageHeatmap } from "../lib/rulesCoverageHeatmap";
import { createLeaveGuard, LeavePrompt } from "../lib/unsaved";
import { settle } from "../api/client";
import { createScopedFetch } from "../lib/rules-state";

/** The editor is daemon-shared; scope remounts still discard session-owned drafts and callbacks. */
const RulesEditor: Component<{ which: "firestore" | "storage"; title: string; scope: string }> = (
  props,
) => {
  const info = createScopedFetch(
    () => props.scope,
    () => settle(getRules(props.which)),
  );
  const [draft, setDraft] = createSignal<string | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [notice, setNotice] = createSignal<string | null>(null);
  let alive = true;
  let revision = 0;
  let mutation = 0;
  onCleanup(() => {
    alive = false;
    mutation++;
  });
  const source = () => draft() ?? info.data()?.source ?? "";
  const dirty = () => draft() !== null && draft() !== (info.data()?.source ?? "");
  const guard = createLeaveGuard(dirty);
  const save = async () => {
    const submitted = source();
    const atRevision = revision;
    const mine = ++mutation;
    setError(null);
    setNotice(null);
    const result = await putRules(props.which, submitted);
    if (!alive || mine !== mutation) return;
    result.match(
      () => {
        info.replace({ loaded: true, source: submitted });
        if (revision === atRevision) setDraft(null);
        setNotice(t("rules.saved"));
        void info.refetch();
      },
      (e) => setError(e.message),
    );
  };
  const drop = async () => {
    const atRevision = revision;
    const mine = ++mutation;
    setError(null);
    setNotice(null);
    const result = await dropRules(props.which);
    if (!alive || mine !== mutation) return;
    result.match(
      () => {
        info.replace({ loaded: false, source: "" });
        if (revision === atRevision) setDraft(null);
        void info.refetch();
      },
      (e) => setError(e.message),
    );
  };
  return (
    <Section
      title={props.title}
      actions={
        <>
          <Show when={info.data()}>
            <span class="badge">
              {info.data()?.loaded ? t("rules.loaded") : t("rules.notLoaded")}
            </span>
          </Show>
          <AsyncButton class="btn" onClick={info.refetch} testId={`rules-${props.which}-refresh`}>
            {t("rules.refresh")}
          </AsyncButton>
          <AsyncButton class="btn btn-primary" onClick={save} testId={`rules-${props.which}-save`}>
            {t("rules.replace")}
          </AsyncButton>
          <ConfirmButton
            label={t("rules.drop")}
            question={t("rules.dropConfirm", { which: props.which })}
            onConfirm={drop}
            testId={`rules-${props.which}-drop`}
          />
        </>
      }
    >
      <LeavePrompt guard={guard} subject={t("rules.editorSubject", { which: props.which })} />
      <p class="mb-2 text-sm">{t("rules.daemonShared")}</p>
      <ErrorBanner message={error()} />
      <Notice message={notice()} />
      <FetchState
        loading={info.loading() && info.data() === undefined}
        error={info.data() === undefined ? info.error() : null}
        stale={info.data() !== undefined ? info.error() : null}
        onRetry={info.refetch}
      >
        <Show when={info.loading()}>
          <p role="status">{t("rules.refreshing")}</p>
        </Show>
        <CodeEditorToolbar value={source()} />
        <label class="label" for={`rules-${props.which}`}>
          {dirty() ? t("rules.draftSource") : t("rules.currentSource")}
        </label>
        <textarea
          id={`rules-${props.which}`}
          class="input mono h-72"
          spellcheck={false}
          value={source()}
          onInput={(e) => {
            revision++;
            setDraft(e.currentTarget.value);
          }}
        />
      </FetchState>
    </Section>
  );
};

/** Value outcomes are independent of the request's allow/deny outcome. */
const describe = (value: RulesExprValue): string => {
  switch (value.kind) {
    case "bool":
      return String(value.bool);
    case "int":
      return value.int ?? "";
    case "float":
      return String(value.float);
    case "string":
      return JSON.stringify(value.string ?? "");
    case "composite":
      return value.type ?? "value";
    case "undefined":
      return `${t("rules.evaluationError")}: undefined: ${value.cause?.message ?? ""}`;
    default:
      return "null";
  }
};

type Position = { currentOffset: number; endOffset: number };
const sameRange = (selected: Position | null, candidate: Position): boolean =>
  selected !== null &&
  selected.currentOffset === candidate.currentOffset &&
  selected.endOffset === candidate.endOffset;
/** A read-only pre preserves CRLF and UTF-16 exactly; no textarea newline normalization. */
const RecordedSource: Component<{
  source: string | null | undefined;
  position: Position | null;
  testId: string;
  identity: string;
  unavailable?: boolean;
}> = (props) => {
  let highlighted: HTMLElement | undefined;
  const range = () =>
    props.position && typeof props.source === "string" && !props.unavailable
      ? sourceRange(props.source, props.position.currentOffset, props.position.endOffset)
      : null;
  createEffect(() => {
    if (range())
      queueMicrotask(
        () => highlighted?.isConnected && highlighted.scrollIntoView?.({ block: "nearest" }),
      );
  });
  return (
    <div class="mt-3">
      <h3 class="font-semibold">{t("rules.recordedSource")}</h3>
      <p class="text-sm">{props.identity}</p>
      <Show
        when={typeof props.source === "string" && !props.unavailable}
        fallback={<p role="status">{t("rules.sourceUnavailable")}</p>}
      >
        <p class="text-sm">{t("rules.navigationHelp")}</p>
        <Show when={props.position && !range()}>
          <p role="status">{t("rules.rangeUnavailable")}</p>
        </Show>
        <pre
          class="mono max-h-80 overflow-auto whitespace-pre-wrap rounded border p-3"
          tabIndex={0}
          aria-label={t("rules.recordedSource")}
          data-testid={`${props.testId}-source`}
        >
          <Show when={range()} fallback={props.source}>
            {(r) => (
              <>
                {props.source!.slice(0, r().start)}
                <mark
                  class="bg-[var(--fe-mark-bg)] text-[var(--fe-mark-fg)] outline-2 outline-[var(--fe-mark-outline)]"
                  data-testid={`${props.testId}-highlight`}
                  ref={(node) => {
                    highlighted = node;
                  }}
                >
                  {props.source!.slice(r().start, r().end)}
                </mark>
                {props.source!.slice(r().end)}
              </>
            )}
          </Show>
        </pre>
      </Show>
    </div>
  );
};

/** Native buttons support Tab/Enter/Space; arrows/Home/End move and select expressions. */
const moveExpression = (event: KeyboardEvent) => {
  const button = event.currentTarget as HTMLButtonElement;
  const buttons = Array.from(
    button.closest("tbody")?.querySelectorAll<HTMLButtonElement>("button:not(:disabled)") ?? [],
  );
  const index = buttons.indexOf(button);
  const next =
    event.key === "Home"
      ? 0
      : event.key === "End"
        ? buttons.length - 1
        : event.key === "ArrowDown"
          ? Math.min(index + 1, buttons.length - 1)
          : event.key === "ArrowUp"
            ? Math.max(index - 1, 0)
            : -1;
  if (next >= 0) {
    event.preventDefault();
    buttons[next]?.focus();
    buttons[next]?.click();
  }
};

/** Remember an interval snapshot only while it remains the visible fallback. */
export const createPreviousInterval = <T,>(current: Accessor<T | undefined>) => {
  const [previous, setPrevious] = createSignal<T | undefined>();
  createEffect(() => {
    if (untrack(previous) !== current()) setPrevious(undefined);
  });
  onCleanup(() => setPrevious(undefined));
  return { previous, remember: () => setPrevious(() => current()) };
};

const formatRulePath = (method: string, path: string): string => {
  if (method !== "list") return path;
  return path
    .split("/")
    .map((seg) => (seg === "fireemu-any-prefix" ? "**" : seg === "fireemu-placeholder" ? "*" : seg))
    .join("/");
};

const formatRuleTime = (recordedAt?: string): string => {
  if (!recordedAt) return "—";
  const match = recordedAt.match(/T(\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)/);
  return match ? `${match[1]}Z` : recordedAt;
};

const ruleResourceHref = (
  service: string,
  method: string,
  path: string,
  database?: string | null,
): string | null => {
  const trimmed = path.replace(/^\/+/, "");
  if (!trimmed) return null;
  if (service === "firestore") {
    // Collection-group queries match across subcollections rather than one concrete resource.
    if (trimmed.includes("fireemu-any-prefix")) return null;
    const dbMatch = trimmed.match(/^databases\/([^/]+)\/documents\/(.*)$/);
    const effectiveDb = database || dbMatch?.[1] || "(default)";
    const docPart = dbMatch ? dbMatch[2]! : trimmed;
    const segments = docPart.split("/").filter((seg) => seg && seg !== "fireemu-placeholder");
    if (segments.length === 0) return null;
    const clean = method === "list" ? segments.join("/") : docPart;
    return appHref(firestoreHref(clean, effectiveDb));
  }
  if (service === "storage") {
    const match = trimmed.match(/^b\/([^/]+)\/o(?:\/(.*))?$/);
    if (!match) return null;
    const bucket = match[1]!;
    const objectPath = (match[2] ?? "").replace(/^\/+/, "");
    if (method === "list") {
      return appHref(storageHref(objectPath.replace(/\/+$/, ""), bucket));
    }
    const slash = objectPath.lastIndexOf("/");
    const folder = slash > 0 ? objectPath.slice(0, slash) : "";
    return appHref(storageHref(folder, bucket));
  }
  return null;
};

const expressionSnippet = (
  content: string | null | undefined,
  currentOffset: number,
  endOffset: number,
): string => {
  if (!content) return "";
  const range = sourceRange(content, currentOffset, endOffset);
  if (!range) return "";
  const collapsed = content.slice(range.start, range.end).replace(/\s+/g, " ").trim();
  return collapsed.length > 60 ? `${collapsed.slice(0, 57)}…` : collapsed;
};

const RulesRequestsPanel: Component<{ scope: string; session: string; revision: number }> = (
  props,
) => {
  const list = createScopedFetch(
    () => props.scope,
    () => settle(rulesRequests(props.session)),
  );
  const [selected, setSelected] = createSignal<string | null>(null);
  const [position, setPosition] = createSignal<Position | null>(null);
  const [deniedOnly, setDeniedOnly] = createSignal(false);
  const [filterQuery, setFilterQuery] = createSignal("");
  const [databaseFilter, setDatabaseFilter] = createSignal("");
  const interval = createPreviousInterval(list.data);
  createEffect(() => {
    const revision = props.revision;
    if (revision > 0)
      untrack(() => {
        setSelected(null);
        setPosition(null);
        interval.remember();
        void list.refetch();
      });
  });
  const requests = () => list.data()?.requests ?? [];
  const availableDatabases = createMemo(() => {
    const names = new Set<string>();
    for (const db of list.data()?.databases ?? []) {
      if (db.loaded) names.add(db.database);
    }
    for (const r of requests()) {
      if (r.service === "firestore" && r.database) names.add(r.database);
    }
    return [...names];
  });
  const diagnosticScope = createMemo(() => {
    const parts: string[] = [];
    const dbs = availableDatabases();
    if (dbs.length > 0) {
      parts.push(`Firestore (${dbs.join(", ")})`);
    } else if (list.data()?.loaded) {
      parts.push("Firestore ((default))");
    }
    if (list.data()?.storageLoaded) {
      parts.push("Storage");
    }
    return parts.join(" · ");
  });
  const anyLoaded = () =>
    Boolean(list.data()?.loaded) ||
    Boolean(list.data()?.storageLoaded) ||
    (list.data()?.databases?.some((db) => db.loaded) ?? false);
  const filteredRequests = createMemo(() => {
    const q = filterQuery().trim().toLowerCase();
    const db = databaseFilter();
    return requests().filter((r) => {
      if (deniedOnly() && r.allowed) return false;
      if (db && (r.service !== "firestore" || (r.database ?? "(default)") !== db)) return false;
      if (!q) return true;
      return (
        r.path.toLowerCase().includes(q) ||
        r.method.toLowerCase().includes(q) ||
        r.service.toLowerCase().includes(q) ||
        (r.database?.toLowerCase().includes(q) ?? false) ||
        (r.uid?.toLowerCase().includes(q) ?? false)
      );
    });
  });
  const generationFor = (r: RulesRequest): string | null => {
    if (r.service === "firestore" && r.database) {
      const entry = list.data()?.databases?.find((d) => d.database === r.database);
      if (entry?.generation) return entry.generation;
    }
    return list.data()?.generation ?? null;
  };
  const identity = (r: RulesRequest) =>
    JSON.stringify([
      props.scope,
      r.service,
      r.database ?? "",
      generationFor(r),
      r.sequence,
      r.recordedAt ?? "",
      r.path,
    ]);
  const current = () => requests().find((r) => identity(r) === selected());
  const traceSource = () => {
    const req = current();
    if (!req) return null;
    if (req.service === "storage") {
      return typeof list.data()?.storageSource === "string" ? list.data()!.storageSource! : null;
    }
    if (req.service === "firestore") {
      if (req.database) {
        const entry = list.data()?.databases?.find((d) => d.database === req.database);
        if (entry && typeof entry.source === "string") return entry.source;
      }
      return typeof list.data()?.source === "string" ? list.data()!.source! : null;
    }
    return null;
  };
  const sourceAvailable = () => {
    const req = current();
    const gen = req ? generationFor(req) : (list.data()?.generation ?? null);
    return traceSource() !== null && typeof gen === "string" && /^\d+$/.test(gen);
  };
  createEffect(() => {
    if (!current()) {
      setSelected(null);
      setPosition(null);
    }
  });
  return (
    <Section
      title={t("rules.requests")}
      actions={
        <AsyncButton class="btn" onClick={list.refetch} testId="rules-requests-refresh">
          {t("rules.refresh")}
        </AsyncButton>
      }
    >
      <Show when={interval.previous() !== undefined && interval.previous() === list.data()}>
        <p role="status">{t("rules.diagnosticsPreviousInterval")}</p>
      </Show>
      <FetchState
        loading={list.loading() && list.data() === undefined}
        error={list.data() === undefined ? list.error() : null}
        stale={list.data() !== undefined ? list.error() : null}
        onRetry={list.refetch}
      >
        <Show when={list.loading()}>
          <p role="status">{t("rules.refreshing")}</p>
        </Show>
        <Show when={anyLoaded()} fallback={<p>{t("rules.notLoaded")}</p>}>
          <Show when={diagnosticScope()}>
            {(scope) => (
              <p class="mb-2 text-xs text-muted" data-testid="rules-requests-scope">
                {t("rules.scopeLabel", { scope: scope() })}
              </p>
            )}
          </Show>
          <Show when={requests().length > 0} fallback={<p>{t("rules.requestsNone")}</p>}>
            <div class="mb-3 flex flex-wrap items-center gap-3">
              <label class="flex items-center gap-1.5 text-sm">
                <input
                  type="checkbox"
                  data-testid="rules-filter-denied"
                  checked={deniedOnly()}
                  onChange={(e) => setDeniedOnly(e.currentTarget.checked)}
                />
                {t("rules.filterDeniedOnly")}
              </label>
              <Show when={availableDatabases().length > 1}>
                <select
                  class="input w-auto"
                  data-testid="rules-filter-database"
                  aria-label={t("rules.filterDatabase")}
                  value={databaseFilter()}
                  onChange={(e) => setDatabaseFilter(e.currentTarget.value)}
                >
                  <option value="">{t("rules.filterAllDatabases")}</option>
                  <For each={availableDatabases()}>{(db) => <option value={db}>{db}</option>}</For>
                </select>
              </Show>
              <input
                class="input w-64 max-w-full"
                data-testid="rules-filter-query"
                placeholder={t("rules.filterPath")}
                aria-label={t("rules.filterPath")}
                value={filterQuery()}
                onInput={(e) => setFilterQuery(e.currentTarget.value)}
              />
            </div>
            <table class="table" data-testid="rules-requests">
              <thead>
                <tr>
                  <th>{t("rules.time")}</th>
                  <th>{t("rules.method")}</th>
                  <th>{t("rules.path")}</th>
                  <th>{t("rules.uid")}</th>
                  <th>{t("rules.decision")}</th>
                  <th>{t("rules.trace")}</th>
                </tr>
              </thead>
              <tbody>
                <For each={filteredRequests()}>
                  {(r) => {
                    const resourceHref = () =>
                      ruleResourceHref(r.service, r.method, r.path, r.database);
                    const serviceLabel = () =>
                      r.service === "firestore" && r.database && r.database !== "(default)"
                        ? `${r.service} · ${r.database}`
                        : r.service;
                    return (
                      <tr>
                        <td class="mono whitespace-nowrap" title={r.recordedAt ?? ""}>
                          {formatRuleTime(r.recordedAt)}
                        </td>
                        <td class="mono">
                          {r.method} ({serviceLabel()})
                        </td>
                        <td class="mono" title={r.path}>
                          <Show when={resourceHref()} fallback={formatRulePath(r.method, r.path)}>
                            {(href) => (
                              <a
                                class="link"
                                href={href()}
                                data-testid={`rules-request-resource-${r.service}-${r.sequence}`}
                              >
                                {formatRulePath(r.method, r.path)}
                              </a>
                            )}
                          </Show>
                        </td>
                        <td class="mono">{r.uid ?? "-"}</td>
                        <td>
                          <StatusBadge tone={r.allowed ? "success" : "danger"}>
                            {r.allowed ? t("rules.allowed") : t("rules.denied")}
                          </StatusBadge>
                        </td>
                        <td>
                          <button
                            type="button"
                            class="btn"
                            aria-expanded={selected() === identity(r)}
                            data-testid={`rules-request-trace-${r.sequence}`}
                            onClick={() => {
                              const opening = selected() !== identity(r);
                              setSelected(opening ? identity(r) : null);
                              setPosition(opening ? (r.expressions[0] ?? null) : null);
                            }}
                          >
                            {t("rules.trace")}
                          </button>
                        </td>
                      </tr>
                    );
                  }}
                </For>
              </tbody>
            </table>
            <Show when={current()}>
              {(r) => (
                <>
                  <p class="mt-3">
                    {t("rules.decision")}: {r().allowed ? t("rules.allowed") : t("rules.denied")} —{" "}
                    {r().reason || t("rules.noReason")}
                  </p>
                  <table class="table mt-3" data-testid="rules-request-expressions">
                    <thead>
                      <tr>
                        <th>{t("rules.position")}</th>
                        <th>{t("rules.values")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={r().expressions}>
                        {(e, index) => (
                          <tr>
                            <td>
                              <button
                                type="button"
                                class="btn mono"
                                disabled={
                                  !sourceAvailable() ||
                                  sourceRange(traceSource()!, e.currentOffset, e.endOffset) === null
                                }
                                aria-pressed={sameRange(position(), e)}
                                data-testid={`rules-request-expression-${index()}`}
                                onKeyDown={moveExpression}
                                onClick={() => setPosition(e)}
                              >
                                {e.line}:{e.column}
                              </button>
                              <Show
                                when={
                                  sourceAvailable() &&
                                  sourceRange(traceSource()!, e.currentOffset, e.endOffset) === null
                                }
                              >
                                <span class="text-sm">{t("rules.rangeUnavailable")}</span>
                              </Show>
                            </td>
                            <td class="mono">
                              {e.values.length
                                ? e.values.map((v) => `${describe(v.value)} ×${v.count}`).join(", ")
                                : t("rules.unreached")}
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                  <RecordedSource
                    source={traceSource()}
                    unavailable={!sourceAvailable()}
                    position={position()}
                    testId="rules-request"
                    identity={t("rules.traceIdentity", {
                      service: r().service,
                      generation: generationFor(r()) ?? "?",
                      sequence: r().sequence,
                    })}
                  />
                </>
              )}
            </Show>
          </Show>
        </Show>
      </FetchState>
    </Section>
  );
};

const RulesCoveragePanel: Component<{ scope: string; project: string; revision: number }> = (
  props,
) => {
  const cov = createScopedFetch(
    () => props.scope,
    () => settle(ruleCoverage(props.project)),
  );
  const [selection, setSelection] = createSignal<{
    snapshot: RuleCoverage;
    position: Position;
  } | null>(null);
  // The range belongs to its complete coverage response, even before effects clear old selection.
  const position = () =>
    selection()?.snapshot === cov.data() ? (selection()?.position ?? null) : null;
  const setPosition = (position: Position | null) =>
    setSelection(position && cov.data() ? { snapshot: cov.data()!, position } : null);
  const interval = createPreviousInterval(cov.data);
  createEffect(() => {
    const revision = props.revision;
    if (revision > 0)
      untrack(() => {
        setPosition(null);
        interval.remember();
        void cov.refetch();
      });
  });
  const rows = () => (cov.data() ? coverageRows(cov.data()!.report) : []);
  const summary = () => (cov.data() ? coverageSummary(cov.data()!) : { reached: 0, total: 0 });
  const file = () =>
    cov.data()?.rules.files.length === 1 ? cov.data()!.rules.files[0] : undefined;
  createEffect(() => {
    cov.data();
    setPosition(null);
  });
  return (
    <Section
      title={t("rules.coverage")}
      actions={
        <AsyncButton class="btn" onClick={cov.refetch} testId="rules-coverage-refresh">
          {t("rules.refresh")}
        </AsyncButton>
      }
    >
      <Show when={interval.previous() !== undefined && interval.previous() === cov.data()}>
        <p role="status">{t("rules.diagnosticsPreviousInterval")}</p>
      </Show>
      <FetchState
        loading={cov.loading() && cov.data() === undefined}
        error={cov.data() === undefined ? cov.error() : null}
        stale={cov.data() !== undefined ? cov.error() : null}
        onRetry={cov.refetch}
      >
        <Show when={cov.loading()}>
          <p role="status">{t("rules.refreshing")}</p>
        </Show>
        <Show
          when={(cov.data()?.rules.files.length ?? 0) > 0}
          fallback={<p>{t("rules.coverageUnconfigured")}</p>}
        >
          <Show when={rows().length > 0} fallback={<p>{t("rules.coverageNone")}</p>}>
            <p class="mb-2" data-testid="rules-coverage-summary">
              {t("rules.coverageReached", summary())}
            </p>
            <table class="table" data-testid="rules-coverage">
              <thead>
                <tr>
                  <th>{t("rules.position")}</th>
                  <th>{t("rules.expression")}</th>
                  <th>{t("rules.values")}</th>
                </tr>
              </thead>
              <tbody>
                <For each={rows()}>
                  {(row, index) => (
                    <tr>
                      <td>
                        <button
                          type="button"
                          class="btn mono"
                          disabled={
                            !file() ||
                            sourceRange(file()!.content, row.currentOffset, row.endOffset) === null
                          }
                          aria-pressed={sameRange(position(), row)}
                          data-testid={`rules-coverage-expression-${index()}`}
                          onKeyDown={moveExpression}
                          onClick={() => setPosition(row)}
                        >
                          {row.line}:{row.column}
                        </button>
                        <Show
                          when={
                            file() &&
                            sourceRange(file()!.content, row.currentOffset, row.endOffset) === null
                          }
                        >
                          <span class="text-sm">{t("rules.rangeUnavailable")}</span>
                        </Show>
                      </td>
                      <td class="mono text-xs text-secondary">
                        {expressionSnippet(file()?.content, row.currentOffset, row.endOffset) ||
                          "—"}
                      </td>
                      <td class="mono">{row.summary}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
            <RecordedSource
              source={file()?.content}
              unavailable={!file()}
              position={position()}
              testId="rules-coverage"
              identity={t("rules.coverageIdentity", { file: file()?.name ?? "?" })}
            />
            <Show when={file()}>
              {(f) => (
                <details class="mt-4" data-testid="rules-coverage-heatmap">
                  <summary class="cursor-pointer text-sm font-medium">
                    {t("rules.heatmapTitle")}
                  </summary>
                  <p class="my-1 text-xs text-muted">{t("rules.heatmapLegend")}</p>
                  <div class="mono max-h-80 overflow-auto rounded-control border border-line-subtle bg-sunken text-xs">
                    <For each={buildCoverageHeatmap(f().content, cov.data()!.report)}>
                      {(line) => (
                        <div
                          class="flex gap-2 px-2 py-0.5"
                          classList={{
                            "bg-success-subtle text-success": line.state === "covered",
                            "bg-warning-subtle text-warning": line.state === "partial",
                            "bg-danger-subtle text-danger": line.state === "unreached",
                          }}
                        >
                          <span class="w-10 shrink-0 select-none text-right text-secondary">
                            {line.lineNumber}
                          </span>
                          <span class="w-4 shrink-0 select-none text-center" aria-hidden="true">
                            {line.state === "covered"
                              ? "✓"
                              : line.state === "partial"
                                ? "◐"
                                : line.state === "unreached"
                                  ? "✗"
                                  : ""}
                          </span>
                          <Show when={line.state !== "none"}>
                            <span class="sr-only">
                              {line.state === "covered"
                                ? t("rules.covCovered")
                                : line.state === "partial"
                                  ? t("rules.covPartial")
                                  : t("rules.covUnreached")}
                            </span>
                          </Show>
                          <span class="w-14 shrink-0 select-none text-right">
                            {line.hitCount > 0
                              ? `×${line.hitCount}`
                              : line.state === "unreached"
                                ? "0"
                                : ""}
                          </span>
                          <span class="whitespace-pre">{line.text}</span>
                        </div>
                      )}
                    </For>
                  </div>
                </details>
              )}
            </Show>
          </Show>
        </Show>
      </FetchState>
    </Section>
  );
};

const RulesDiagnosticsPanel: Component<{
  scope: string;
  session: string;
  onCleared: () => void;
}> = (props) => {
  const info = createScopedFetch(
    () => props.scope,
    () => settle(rulesDiagnostics(props.session)),
  );
  const [error, setError] = createSignal<string | null>(null);
  const [uncertain, setUncertain] = createSignal(false);
  const [clearing, setClearing] = createSignal(false);
  let alive = true;
  onCleanup(() => {
    alive = false;
  });
  const refresh = async () => {
    if (clearing()) return;
    await info.refetch();
    if (alive && !info.error()) {
      setUncertain(false);
      setError(null);
    }
  };
  const validIdentity = () =>
    info.data()?.service === "firestore" &&
    /^\d+$/.test(info.data()?.generation ?? "") &&
    /^\d+$/.test(info.data()?.interval ?? "");
  const clear = async () => {
    const displayed = info.data();
    if (
      !displayed ||
      !validIdentity() ||
      info.error() ||
      info.loading() ||
      uncertain() ||
      clearing()
    )
      return;
    setError(null);
    setClearing(true);
    const result = await clearRulesDiagnostics(
      props.session,
      displayed.generation,
      displayed.interval,
    );
    if (!alive) return;
    setClearing(false);
    result.match(
      (next) => {
        info.replace(next);
        props.onCleared();
      },
      (failure) => {
        setError(failure.message);
        setUncertain(true);
      },
    );
  };
  return (
    <Section
      title={t("rules.diagnosticsTitle")}
      actions={
        <>
          <AsyncButton onClick={refresh} disabled={clearing()} testId="rules-diagnostics-refresh">
            {t("rules.refresh")}
          </AsyncButton>
          <AsyncButton
            onClick={clear}
            testId="rules-diagnostics-clear"
            disabled={
              !validIdentity() ||
              !info.data()?.loaded ||
              info.loading() ||
              !!info.error() ||
              uncertain()
            }
          >
            {t("rules.diagnosticsClear")}
          </AsyncButton>
        </>
      }
    >
      <p>{t("rules.diagnosticsBoundary")}</p>
      <p>{t("rules.diagnosticsWarning")}</p>
      <ErrorBanner message={error()} />
      <Show when={uncertain()}>
        <p role="status">{t("rules.diagnosticsUnknown")}</p>
      </Show>
      <FetchState
        loading={info.loading() && !info.data()}
        error={!info.data() ? info.error() : null}
        stale={info.data() ? info.error() : null}
        onRetry={refresh}
      >
        <Show when={info.loading()}>
          <p role="status">{t("rules.refreshing")}</p>
        </Show>
        <Show when={info.data()}>
          {(d) => (
            <div data-testid="rules-diagnostics-stats">
              <p>
                {t("rules.diagnosticsCounts", {
                  generation: d().generation,
                  interval: d().interval,
                  expressions: d().expressionCount,
                  values: d().distinctValueCount,
                  observations: d().observationCount,
                  traces: d().requestTraceCount,
                  capacity: d().requestTraceCapacity,
                })}
              </p>
              <p>{t("rules.diagnosticsEstimate", { bytes: d().estimatedCoverageBytes })}</p>
              <Show when={!d().loaded}>
                <p>{t("rules.diagnosticsUnconfigured")}</p>
              </Show>
            </div>
          )}
        </Show>
      </FetchState>
    </Section>
  );
};

type RulesTab = "all" | "editors" | "requests" | "coverage";

const RULES_TABS: readonly [
  RulesTab,
  "rules.viewAll" | "rules.viewEditors" | "rules.viewRequests" | "rules.viewCoverage",
][] = [
  ["all", "rules.viewAll"],
  ["editors", "rules.viewEditors"],
  ["requests", "rules.viewRequests"],
  ["coverage", "rules.viewCoverage"],
];

const Rules: Component = () => {
  const scope = () => JSON.stringify([appState.session(), appState.project()]);
  const [tab, setTab] = createSignal<RulesTab>("all");
  const onTabKeyDown = (event: KeyboardEvent) => {
    const idx = RULES_TABS.findIndex(([id]) => id === tab());
    let next = -1;
    if (event.key === "ArrowRight") next = (idx + 1) % RULES_TABS.length;
    else if (event.key === "ArrowLeft") next = (idx - 1 + RULES_TABS.length) % RULES_TABS.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = RULES_TABS.length - 1;
    if (next >= 0) {
      event.preventDefault();
      const target = RULES_TABS[next]![0];
      setTab(target);
      document.getElementById(`rules-tab-${target}`)?.focus();
    }
  };
  return (
    <div>
      <h1 class="page-title mb-4">{t("rules.title")}</h1>
      <Show when={!appState.config().rulesEnforced}>
        <div class="mb-4 rounded-control border border-warning-line p-3 text-sm">
          {t("rules.enforcedOff")}
        </div>
      </Show>
      <div
        class="mb-4 flex overflow-x-auto border-b border-line-subtle"
        role="tablist"
        aria-label={t("rules.title")}
        onKeyDown={onTabKeyDown}
      >
        <For each={RULES_TABS}>
          {([id, labelKey]) => (
            <button
              type="button"
              role="tab"
              id={`rules-tab-${id}`}
              class="tab shrink-0"
              aria-selected={tab() === id}
              aria-controls="rules-tabpanel"
              tabIndex={tab() === id ? 0 : -1}
              data-testid={`rules-tab-${id}`}
              onClick={() => setTab(id)}
            >
              {t(labelKey)}
            </button>
          )}
        </For>
      </div>
      <div id="rules-tabpanel" role="tabpanel" aria-labelledby={`rules-tab-${tab()}`}>
        <Show when={scope()} keyed>
          {(key) => {
            const [session, project] = JSON.parse(key) as [string, string];
            const [diagnosticRevision, setDiagnosticRevision] = createSignal(0);
            return (
              <>
                <Show when={tab() === "all" || tab() === "editors"}>
                  <RulesEditor which="firestore" title={t("rules.firestore")} scope={key} />
                  <RulesEditor which="storage" title={t("rules.storage")} scope={key} />
                </Show>
                <Show when={tab() === "all" || tab() === "requests" || tab() === "coverage"}>
                  <Show
                    when={session === "default"}
                    fallback={<p>{t("rules.diagnosticsUnsupported")}</p>}
                  >
                    <RulesDiagnosticsPanel
                      scope={key}
                      session={session}
                      onCleared={() => setDiagnosticRevision((n) => n + 1)}
                    />
                  </Show>
                </Show>
                <Show when={tab() === "all" || tab() === "requests"}>
                  <RulesRequestsPanel
                    scope={key}
                    session={session}
                    revision={diagnosticRevision()}
                  />
                </Show>
                <Show when={tab() === "all" || tab() === "coverage"}>
                  <RulesCoveragePanel
                    scope={key}
                    project={project}
                    revision={diagnosticRevision()}
                  />
                </Show>
              </>
            );
          }}
        </Show>
      </div>
    </div>
  );
};
export default Rules;
