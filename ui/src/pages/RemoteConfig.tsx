import { createMemo, createResource, createSignal, For, Show, type Component } from "solid-js";
import { errorOf, settle, type ApiError, type TextReply } from "../api/client";
import { publishRemoteConfigUpdate } from "../api/control";
import {
  getRemoteConfigTemplate,
  listRemoteConfigVersions,
  publishRemoteConfigTemplate,
  rollbackRemoteConfig,
  validateRemoteConfigTemplate,
  type RemoteConfigTemplate,
} from "../api/remoteConfig";
import { CodeEditorToolbar, onCodeEditorKeyDown } from "../components/CodeEditorToolbar";
import {
  AsyncButton,
  ConfirmButton,
  CopyButton,
  ErrorBanner,
  FetchState,
  Field,
  Notice,
  RelativeTime,
  Section,
  StatusBadge,
} from "../components/common";
import { t } from "../i18n";
import { createLeaveGuard, LeavePrompt } from "../lib/unsaved";
import { appState } from "../state";

type RcTab = "template" | "versions" | "trigger";

const parseTemplate = (raw: string): RemoteConfigTemplate | null => {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as RemoteConfigTemplate;
    }
  } catch {
    /* Invalid JSON is reported on validate/publish. */
  }
  return null;
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);

const indexConditions = (items: unknown) => {
  if (items === undefined) return new Map<string, unknown>();
  if (!Array.isArray(items)) return null;
  const indexed = new Map<string, unknown>();
  for (const item of items) {
    if (!isRecord(item) || typeof item.name !== "string" || indexed.has(item.name)) return null;
    indexed.set(item.name, item);
  }
  return indexed;
};

const isParameterValue = (obj: unknown) =>
  isRecord(obj) && (typeof obj.value === "string" || typeof obj.useInAppDefault === "boolean");

const rebase = (base: unknown, local: unknown, latest: unknown, root = true): unknown => {
  if (JSON.stringify(base) === JSON.stringify(local)) return latest;
  if (isParameterValue(local) || isParameterValue(latest)) return local;
  if (!isRecord(local) || !isRecord(latest) || (base !== undefined && !isRecord(base))) {
    return local;
  }
  const original = base ?? {};
  const result = new Map(Object.entries(latest));
  for (const key of new Set([...Object.keys(original), ...Object.keys(local)])) {
    const read = (obj: Record<string, unknown>) => (Object.hasOwn(obj, key) ? obj[key] : undefined);
    const value =
      root && key === "conditions"
        ? rebaseConditions(original[key], local[key], latest[key])
        : rebase(read(original), read(local), read(latest), false);
    if (value === undefined) result.delete(key);
    else result.set(key, value);
  }
  return Object.fromEntries(result);
};

const rebaseConditions = (base: unknown, local: unknown, latest: unknown) => {
  const original = indexConditions(base);
  const edited = indexConditions(local);
  const remote = indexConditions(latest);
  if (!original || !edited || !remote) return local;
  // Preserve remote priority unless the draft reordered existing conditions.
  const retained = [...original.keys()].filter((name) => edited.has(name));
  const editedRetained = [...edited.keys()].filter((name) => original.has(name));
  const reordered = editedRetained.some((name, i) => name !== retained[i]);
  const names = reordered
    ? new Set([...edited.keys(), ...remote.keys()])
    : new Set([...remote.keys(), ...edited.keys()]);
  const merged = [];
  for (const name of names) {
    const item = rebase(original.get(name), edited.get(name), remote.get(name), false);
    if (item !== undefined) merged.push(item);
  }
  return merged.length || local !== undefined ? merged : undefined;
};

const diffLines = (before: unknown, after: unknown, path = ""): string[] => {
  if (isRecord(before) && isRecord(after)) {
    return [...new Set([...Object.keys(before), ...Object.keys(after)])].flatMap((key) =>
      diffLines(
        Object.hasOwn(before, key) ? before[key] : undefined,
        Object.hasOwn(after, key) ? after[key] : undefined,
        path + "/" + key.replaceAll("~", "~0").replaceAll("/", "~1"),
      ),
    );
  }
  if (JSON.stringify(before) === JSON.stringify(after)) return [];
  const lines = [];
  if (before !== undefined) lines.push(`- ${path} ${JSON.stringify(before)}`);
  if (after !== undefined) lines.push(`+ ${path} ${JSON.stringify(after)}`);
  return lines;
};

const concreteEtag = (etag?: string | null) => (etag?.trim() && etag.trim() !== "*" ? etag : null);

const RemoteConfigScope: Component<{ project: string; isDefault: boolean }> = (props) => {
  const defaultProject = () => appState.config().project || props.project;
  const [tab, setTab] = createSignal<RcTab>("template");
  const [draft, setDraft] = createSignal<string | null>(null);
  const [draftBase, setDraftBase] = createSignal<TextReply | null>(null);
  const [draftState, setDraftState] = createSignal<"editing" | "stale" | "rebased">("editing");
  const [reapplying, setReapplying] = createSignal(false);
  const [publishing, setPublishing] = createSignal(false);
  const [forcePublish, setForcePublish] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [notice, setNotice] = createSignal<string | null>(null);

  // Quick parameter adder
  const [paramKey, setParamKey] = createSignal("");
  const [paramType, setParamType] = createSignal<"STRING" | "BOOLEAN" | "NUMBER" | "JSON">(
    "STRING",
  );
  const [paramVal, setParamVal] = createSignal("");

  // Synthetic onConfigUpdated trigger
  const [triggerBody, setTriggerBody] = createSignal(
    JSON.stringify(
      {
        versionNumber: 1,
        updateOrigin: "CONSOLE",
        updateType: "INCREMENTAL_UPDATE",
        description: "Local emulator trigger",
      },
      null,
      2,
    ),
  );

  const [tplRes, { refetch: refetchTpl, mutate: setTemplate }] = createResource(
    defaultProject,
    (p) => settle(getRemoteConfigTemplate(p)),
  );
  const [versionsRes, { refetch: refetchVersions }] = createResource(defaultProject, (p) =>
    settle(listRemoteConfigVersions(p)),
  );

  const serverReply = () => tplRes()?.unwrapOr(null) ?? null;
  const serverSource = () => serverReply()?.body ?? "{}";
  const currentEtag = () => serverReply()?.etag ?? null;
  const source = () => draft() ?? serverSource();
  const dirty = () => draft() !== null && draft() !== serverSource();
  const guard = createLeaveGuard(dirty);

  const editDraft = (next: string) => {
    if (draft() === null) {
      setDraftBase(serverReply());
    }
    setDraft(next);
  };

  const parsedServer = createMemo(() => parseTemplate(serverSource()));
  const parsedDraft = createMemo(() => parseTemplate(source()) ?? parsedServer());
  const parameters = createMemo(() => {
    const raw = parsedDraft()?.parameters;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return [];
    return Object.entries(raw).flatMap(([name, value]) => {
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        return [[name, {} as NonNullable<RemoteConfigTemplate["parameters"]>[string]] as const];
      }
      return [[name, value] as const];
    });
  });
  const conditions = createMemo(() => {
    const raw = parsedDraft()?.conditions;
    if (!Array.isArray(raw)) return [];
    return raw.filter(
      (c): c is { name: string; expression: string } =>
        Boolean(c) &&
        typeof c === "object" &&
        typeof c.name === "string" &&
        typeof c.expression === "string",
    );
  });
  const versions = () => versionsRes()?.unwrapOr({ versions: [] }).versions ?? [];

  const unavailable = () =>
    tplRes()?.match(
      () => false,
      (e) => e.status === 503,
    ) ?? false;

  const refreshAll = async () => {
    await Promise.all([refetchTpl(), refetchVersions()]);
  };

  let diffHeading: HTMLHeadingElement | undefined;

  const clearDraft = () => {
    setForcePublish(false);
    setNotice(null);
    setDraftState("editing");
    setDraft(null);
    setDraftBase(null);
  };

  const reapply = async () => {
    const base = draftBase();
    if (!base || draftState() !== "stale" || reapplying()) return;
    setError(null);
    setNotice(null);
    setReapplying(true);
    try {
      const fresh = await getRemoteConfigTemplate(defaultProject());
      if (base !== draftBase() || draftState() !== "stale") return;
      if (fresh.isErr()) {
        setError(fresh.error.message);
        return;
      }
      const reply = fresh.value;
      if (!concreteEtag(reply.etag)) {
        setError(t("remoteConfig.reapplyMissingEtag"));
        return;
      }
      const original = base.etag === null ? {} : parseTemplate(base.body);
      const local = parseTemplate(source());
      const latest = parseTemplate(reply.body);
      if (!original || !local || !latest) {
        setError(t("editor.invalidJson"));
        return;
      }
      setTemplate(fresh);
      setDraft(JSON.stringify(rebase(original, local, latest), null, 2));
      setDraftBase(reply);
      setForcePublish(false);
      setDraftState("rebased");
      setNotice(t("remoteConfig.reapplied"));
      diffHeading?.focus();
    } finally {
      setReapplying(false);
    }
  };

  const preview = createMemo(() => {
    if (draftState() !== "rebased") return "";
    const local = parseTemplate(source());
    if (!local) return t("editor.invalidJson");
    return (
      diffLines(parseTemplate(draftBase()!.body), local).join("\n") || t("remoteConfig.noChanges")
    );
  });

  const requestBase = () => (draft() === null ? serverReply() : draftBase());

  const resolveIfMatch = async (base: TextReply | null) => {
    if (forcePublish()) return "*";
    const tag = concreteEtag(base?.etag);
    if (tag) return tag;
    if (base?.etag === null) {
      const fresh = await getRemoteConfigTemplate(defaultProject());
      if (base !== requestBase()) return null;
      if (fresh.isErr()) {
        setError(fresh.error.message);
        return null;
      }
      if (fresh.value.etag === null) return "*";
      if (draft() !== null) setDraftState("stale");
    }
    setError(t("remoteConfig.firstPublishStale"));
    return null;
  };

  const handleFailure = (base: TextReply | null, err: ApiError) => {
    if (base !== requestBase()) return;
    if (err.status === 412 && draft() !== null) setDraftState("stale");
    setError(err.message);
  };

  const validate = async () => {
    setError(null);
    setNotice(null);
    const base = requestBase();
    const sent = source();
    const ifMatch = await resolveIfMatch(base);
    if (!ifMatch) return;
    const res = await validateRemoteConfigTemplate(defaultProject(), sent, ifMatch);
    res.match(
      () => {
        if (base === requestBase() && source() === sent && !publishing()) {
          setNotice(t("remoteConfig.validated"));
        }
      },
      (e) => handleFailure(base, e),
    );
  };

  const publish = async () => {
    setError(null);
    setNotice(null);
    setPublishing(true);
    try {
      const base = requestBase();
      const ifMatch = await resolveIfMatch(base);
      if (!ifMatch) return;
      const sent = source();
      const res = await publishRemoteConfigTemplate(defaultProject(), sent, ifMatch);
      if (res.isErr()) {
        handleFailure(base, res.error);
        return;
      }
      const reply = res.value;
      const next = parseTemplate(reply.body);
      setForcePublish(false);
      if (source() === sent && requestBase() === base) {
        clearDraft();
      } else if (draft() !== null) {
        if (requestBase() === base) {
          setDraftBase(reply);
          setDraftState("editing");
        } else {
          setDraftState("stale");
        }
      }
      setTemplate(res);
      setNotice(t("remoteConfig.published", { version: next?.version?.versionNumber ?? "?" }));
      void refreshAll();
    } finally {
      setPublishing(false);
    }
  };

  const addQuickParameter = () => {
    const key = paramKey().trim();
    if (!key) return;
    setError(null);
    const current = parseTemplate(source());
    if (current === null) {
      setError(t("editor.invalidJson"));
      return;
    }
    const existing = current.parameters?.[key];
    const next: RemoteConfigTemplate = {
      ...current,
      parameters: {
        ...current.parameters,
        [key]: {
          ...existing,
          valueType: paramType(),
          defaultValue: { value: paramVal() },
        },
      },
    };
    editDraft(JSON.stringify(next, null, 2));
    setParamKey("");
    setParamVal("");
  };

  const rcTabs: readonly RcTab[] = ["template", "versions", "trigger"];
  const onTabKeyDown = (event: KeyboardEvent) => {
    const idx = rcTabs.indexOf(tab());
    let next = -1;
    if (event.key === "ArrowRight") next = (idx + 1) % rcTabs.length;
    else if (event.key === "ArrowLeft") next = (idx - 1 + rcTabs.length) % rcTabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = rcTabs.length - 1;
    if (next >= 0) {
      event.preventDefault();
      const target = rcTabs[next]!;
      setTab(target);
      document.getElementById(`rc-tab-${target}`)?.focus();
    }
  };

  const sendTrigger = async () => {
    setError(null);
    setNotice(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(triggerBody());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setError(t("remoteConfig.triggerObjectOnly"));
      return;
    }
    const res = await publishRemoteConfigUpdate(
      appState.session(),
      parsed as Record<string, unknown>,
    );
    res.match(
      () => setNotice(t("remoteConfig.triggered")),
      (e) => setError(e.message),
    );
  };

  return (
    <div>
      <div class="mb-4 flex flex-wrap items-center justify-between gap-2">
        <h1 class="page-title">{t("remoteConfig.title")}</h1>
        <AsyncButton class="btn" disabled={reapplying()} onClick={refreshAll} testId="rc-refresh">
          {t("app.refresh")}
        </AsyncButton>
      </div>
      <LeavePrompt guard={guard} subject={t("remoteConfig.title")} />
      <Show when={!props.isDefault}>
        <div class="callout callout-warning mb-4" data-testid="rc-session-mismatch">
          {t("remoteConfig.defaultOnly", { project: defaultProject() })}
        </div>
      </Show>
      <ErrorBanner message={error()} />
      <Notice message={notice()} />
      <Show
        when={!unavailable() && appState.config().remoteConfigEnabled !== false}
        fallback={
          <div class="callout callout-warning" data-testid="rc-unavailable">
            {t("remoteConfig.notAttached")}
          </div>
        }
      >
        <div
          class="mb-4 flex overflow-x-auto border-b border-line-subtle"
          role="tablist"
          aria-label={t("remoteConfig.title")}
          onKeyDown={onTabKeyDown}
        >
          <button
            type="button"
            role="tab"
            id="rc-tab-template"
            class="tab shrink-0"
            aria-selected={tab() === "template"}
            aria-controls="rc-tabpanel"
            tabIndex={tab() === "template" ? 0 : -1}
            data-testid="rc-tab-template"
            onClick={() => setTab("template")}
          >
            {t("remoteConfig.template")} ({parameters().length})
          </button>
          <button
            type="button"
            role="tab"
            id="rc-tab-versions"
            class="tab shrink-0"
            aria-selected={tab() === "versions"}
            aria-controls="rc-tabpanel"
            tabIndex={tab() === "versions" ? 0 : -1}
            data-testid="rc-tab-versions"
            onClick={() => setTab("versions")}
          >
            {t("remoteConfig.versions")} ({versions().length})
          </button>
          <button
            type="button"
            role="tab"
            id="rc-tab-trigger"
            class="tab shrink-0"
            aria-selected={tab() === "trigger"}
            aria-controls="rc-tabpanel"
            tabIndex={tab() === "trigger" ? 0 : -1}
            data-testid="rc-tab-trigger"
            onClick={() => setTab("trigger")}
          >
            {t("remoteConfig.triggerEvent")}
          </button>
        </div>

        <div id="rc-tabpanel" role="tabpanel" aria-labelledby={`rc-tab-${tab()}`}>
          <Show when={tab() === "template"}>
            <Section title={t("remoteConfig.template")}>
              <FetchState
                loading={tplRes.loading && !tplRes()}
                error={errorOf(tplRes())}
                onRetry={async () => {
                  await refetchTpl();
                }}
              >
                <div class="mb-4 grid gap-3 sm:grid-cols-2">
                  <Field label={t("remoteConfig.version")}>
                    <Show
                      when={parsedServer()?.version?.versionNumber}
                      fallback={
                        <StatusBadge tone="neutral">{t("remoteConfig.unpublished")}</StatusBadge>
                      }
                    >
                      {(ver) => (
                        <span class="mono" data-testid="rc-current-version">
                          v{ver()}
                          <Show when={parsedServer()?.version?.updateTime}>
                            {(at) => <RelativeTime value={at()} />}
                          </Show>
                        </span>
                      )}
                    </Show>
                    <Show when={dirty()}>
                      <StatusBadge tone="warning" class="ml-2">
                        {t("remoteConfig.draftTag")}
                      </StatusBadge>
                    </Show>
                  </Field>
                  <Field label={t("remoteConfig.etag")} mono>
                    <Show when={currentEtag()} fallback={<span class="text-muted">—</span>}>
                      {(tag) => (
                        <span class="inline-flex items-center gap-2">
                          <span data-testid="rc-etag">{tag()}</span>
                          <CopyButton value={tag()} subject={t("remoteConfig.etag")} />
                        </span>
                      )}
                    </Show>
                  </Field>
                </div>

                <div class="mb-4">
                  <h3 class="mb-2 font-semibold">{t("remoteConfig.parameters")}</h3>
                  <Show
                    when={parameters().length > 0}
                    fallback={
                      <p class="mb-3 text-sm text-muted">{t("remoteConfig.noParameters")}</p>
                    }
                  >
                    <div class="table-scroll mb-3">
                      <table class="table" data-testid="rc-params-table">
                        <thead>
                          <tr>
                            <th>{t("remoteConfig.parameterName")}</th>
                            <th>{t("remoteConfig.valueType")}</th>
                            <th>{t("remoteConfig.defaultValue")}</th>
                            <th>{t("remoteConfig.conditionalValues")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          <For each={parameters()}>
                            {([name, param]) => (
                              <tr>
                                <td class="mono font-medium">{name}</td>
                                <td>
                                  <span class="type-chip">{param.valueType ?? "STRING"}</span>
                                </td>
                                <td class="mono break-all">
                                  {param.defaultValue?.useInAppDefault
                                    ? t("remoteConfig.inAppDefault")
                                    : (param.defaultValue?.value ?? "")}
                                </td>
                                <td class="mono text-xs text-secondary">
                                  {Object.entries(
                                    param.conditionalValues &&
                                      typeof param.conditionalValues === "object" &&
                                      !Array.isArray(param.conditionalValues)
                                      ? param.conditionalValues
                                      : {},
                                  )
                                    .map(([cond, v]) => {
                                      const entry =
                                        v && typeof v === "object"
                                          ? (v as { value?: string; useInAppDefault?: boolean })
                                          : null;
                                      return `${cond}: ${entry?.useInAppDefault ? t("remoteConfig.inAppDefault") : (entry?.value ?? "")}`;
                                    })
                                    .join(", ") || "—"}
                                </td>
                              </tr>
                            )}
                          </For>
                        </tbody>
                      </table>
                    </div>
                  </Show>

                  <div class="inset mb-4 p-3">
                    <div class="mb-2 text-sm font-semibold">{t("remoteConfig.addParameter")}</div>
                    <div class="flex flex-wrap items-end gap-2">
                      <label class="text-sm">
                        <span class="label">{t("remoteConfig.parameterName")}</span>
                        <input
                          class="input mono w-48"
                          data-testid="rc-quick-key"
                          placeholder="feature_banner"
                          disabled={!props.isDefault}
                          value={paramKey()}
                          onInput={(e) => setParamKey(e.currentTarget.value)}
                        />
                      </label>
                      <label class="text-sm">
                        <span class="label">{t("remoteConfig.valueType")}</span>
                        <select
                          class="input"
                          data-testid="rc-quick-type"
                          disabled={!props.isDefault}
                          value={paramType()}
                          onChange={(e) =>
                            setParamType(
                              e.currentTarget.value as "STRING" | "BOOLEAN" | "NUMBER" | "JSON",
                            )
                          }
                        >
                          <option value="STRING">STRING</option>
                          <option value="BOOLEAN">BOOLEAN</option>
                          <option value="NUMBER">NUMBER</option>
                          <option value="JSON">JSON</option>
                        </select>
                      </label>
                      <label class="min-w-48 flex-1 text-sm">
                        <span class="label">{t("remoteConfig.paramValue")}</span>
                        <input
                          class="input mono"
                          data-testid="rc-quick-value"
                          placeholder="true"
                          disabled={!props.isDefault}
                          value={paramVal()}
                          onInput={(e) => setParamVal(e.currentTarget.value)}
                        />
                      </label>
                      <button
                        type="button"
                        class="btn"
                        data-testid="rc-quick-add"
                        disabled={!props.isDefault || !paramKey().trim()}
                        onClick={addQuickParameter}
                      >
                        {t("remoteConfig.addParameter")}
                      </button>
                    </div>
                  </div>
                </div>

                <Show when={conditions().length > 0}>
                  <div class="mb-4">
                    <h3 class="mb-2 font-semibold">{t("remoteConfig.conditions")}</h3>
                    <table class="table" data-testid="rc-conditions-table">
                      <thead>
                        <tr>
                          <th>{t("remoteConfig.conditionName")}</th>
                          <th>{t("remoteConfig.expression")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={conditions()}>
                          {(c) => (
                            <tr>
                              <td class="mono font-medium">{c.name}</td>
                              <td class="mono">{c.expression}</td>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </div>
                </Show>

                <label class="label" for="rc-template-json">
                  {t("remoteConfig.templateJson")}
                </label>
                <CodeEditorToolbar
                  value={source()}
                  disabled={!props.isDefault}
                  onFormat={(formatted) => editDraft(formatted)}
                  testId="rc-json"
                />
                <textarea
                  id="rc-template-json"
                  class="input mono h-72"
                  spellcheck={false}
                  data-testid="rc-template-editor"
                  disabled={!props.isDefault}
                  value={source()}
                  onInput={(e) => editDraft(e.currentTarget.value)}
                  onKeyDown={(e) =>
                    onCodeEditorKeyDown(e, () => {
                      if (!props.isDefault) return;
                      try {
                        editDraft(JSON.stringify(JSON.parse(source()), null, 2));
                      } catch {
                        /* Ignore invalid JSON on shortcut. */
                      }
                    })
                  }
                />
                <Show when={draftState() === "rebased"}>
                  <h3
                    ref={(el) => {
                      diffHeading = el;
                    }}
                    id="rc-diff-heading"
                    tabIndex={-1}
                    class="mt-3 font-semibold"
                  >
                    {t("remoteConfig.diffPreview", { etag: draftBase()?.etag ?? "" })}
                  </h3>
                  <pre
                    role="region"
                    tabIndex={0}
                    aria-labelledby="rc-diff-heading"
                    class="inset overflow-auto p-3 text-sm"
                    data-testid="rc-diff"
                  >
                    {preview()}
                  </pre>
                </Show>
                <div class="mt-3 flex flex-wrap items-center gap-3">
                  <Show when={draftState() === "stale"}>
                    <AsyncButton
                      class="btn"
                      disabled={!props.isDefault || tplRes.loading || reapplying() || publishing()}
                      testId="rc-reapply"
                      onClick={reapply}
                    >
                      {t("remoteConfig.reapply")}
                    </AsyncButton>
                  </Show>
                  <AsyncButton
                    class="btn btn-primary"
                    disabled={!props.isDefault || reapplying() || publishing()}
                    testId="rc-publish"
                    onClick={publish}
                  >
                    {t("remoteConfig.publish")}
                  </AsyncButton>
                  <AsyncButton
                    class="btn"
                    disabled={!props.isDefault}
                    testId="rc-validate"
                    onClick={validate}
                  >
                    {t("remoteConfig.validate")}
                  </AsyncButton>
                  <Show when={dirty()}>
                    <button
                      type="button"
                      class="btn"
                      data-testid="rc-discard-draft"
                      onClick={() => {
                        clearDraft();
                        setError(null);
                      }}
                    >
                      {t("remoteConfig.discardDraft")}
                    </button>
                  </Show>
                  <label class="flex items-center gap-1.5 text-sm">
                    <input
                      type="checkbox"
                      checked={forcePublish()}
                      disabled={!props.isDefault}
                      onChange={(e) => setForcePublish(e.currentTarget.checked)}
                    />
                    {t("remoteConfig.forcePublish")}
                  </label>
                </div>
              </FetchState>
            </Section>
          </Show>

          <Show when={tab() === "versions"}>
            <Section title={t("remoteConfig.versions")}>
              <FetchState
                loading={versionsRes.loading && !versionsRes()}
                error={errorOf(versionsRes())}
                onRetry={async () => {
                  await refetchVersions();
                }}
                empty={versions().length === 0}
                emptyMessage={t("remoteConfig.noVersions")}
              >
                <div class="table-scroll">
                  <table class="table" data-testid="rc-versions-table">
                    <thead>
                      <tr>
                        <th>{t("remoteConfig.versionNumber")}</th>
                        <th>{t("remoteConfig.updateType")}</th>
                        <th>{t("remoteConfig.updateTime")}</th>
                        <th>{t("remoteConfig.description")}</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      <For each={versions()}>
                        {(v) => (
                          <tr data-testid={`rc-version-${v.versionNumber}`}>
                            <td class="mono font-medium">v{v.versionNumber}</td>
                            <td>
                              <StatusBadge tone={v.updateType === "ROLLBACK" ? "warning" : "info"}>
                                {v.updateType ?? "UPDATE"}
                              </StatusBadge>
                            </td>
                            <td class="mono whitespace-nowrap">
                              {v.updateTime ?? ""}
                              <RelativeTime value={v.updateTime} />
                            </td>
                            <td>{v.description ?? "—"}</td>
                            <td class="text-right">
                              <ConfirmButton
                                class="btn btn-sm"
                                disabled={!props.isDefault}
                                label={t("remoteConfig.rollback")}
                                question={t("remoteConfig.rollbackConfirm", {
                                  version: v.versionNumber,
                                })}
                                testId={`rc-rollback-${v.versionNumber}`}
                                onConfirm={async () => {
                                  const res = await rollbackRemoteConfig(
                                    defaultProject(),
                                    v.versionNumber,
                                  );
                                  res.match(
                                    (rolled) => {
                                      clearDraft();
                                      setNotice(
                                        t("remoteConfig.rolledBack", {
                                          source: v.versionNumber,
                                          version: rolled.version?.versionNumber ?? "?",
                                        }),
                                      );
                                      void refreshAll();
                                    },
                                    (e) => setError(e.message),
                                  );
                                }}
                              />
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                </div>
              </FetchState>
            </Section>
          </Show>

          <Show when={tab() === "trigger"}>
            <Section title={t("remoteConfig.triggerEvent")}>
              <p class="hint mb-3">{t("remoteConfig.triggerHint")}</p>
              <CodeEditorToolbar
                value={triggerBody()}
                disabled={!props.isDefault}
                onFormat={setTriggerBody}
                testId="rc-trigger"
              />
              <label class="label" for="rc-trigger-payload">
                {t("remoteConfig.triggerPayload")}
              </label>
              <textarea
                id="rc-trigger-payload"
                class="input mono h-40"
                spellcheck={false}
                data-testid="rc-trigger-payload"
                disabled={!props.isDefault}
                value={triggerBody()}
                onInput={(e) => setTriggerBody(e.currentTarget.value)}
              />
              <div class="mt-3">
                <AsyncButton
                  class="btn btn-primary"
                  disabled={!props.isDefault}
                  testId="rc-trigger-send"
                  onClick={sendTrigger}
                >
                  {t("remoteConfig.triggerSend")}
                </AsyncButton>
              </div>
            </Section>
          </Show>
        </div>
      </Show>
    </div>
  );
};

const RemoteConfig: Component = () => (
  <Show when={JSON.stringify([appState.session(), appState.project()])} keyed>
    {(_scope) => (
      <RemoteConfigScope
        project={appState.project()}
        isDefault={appState.session() === "default"}
      />
    )}
  </Show>
);

export default RemoteConfig;
