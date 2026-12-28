import { createLivePoll } from "../lib/livePoll";
import {
  createEffect,
  createMemo,
  createResource,
  createSignal,
  For,
  onCleanup,
  onMount,
  Show,
  type Component,
} from "solid-js";
import { t } from "../i18n";
import { createLeaveGuard, LeavePrompt } from "../lib/unsaved";
import { appState } from "../state";
import {
  AsyncButton,
  ConfirmButton,
  CopyButton,
  CopyField,
  ErrorBanner,
  Notice,
  RelativeTime,
  Section,
  Spinner,
  StatusBadge,
} from "../components/common";
import { CodeEditorToolbar } from "../components/CodeEditorToolbar";
import { moveClock } from "../api/control";
import {
  createUser,
  deleteAllUsers,
  deleteUser,
  getConfig,
  listOobCodes,
  listTotpCodes,
  listUsers,
  listVerificationCodes,
  lookupUser,
  patchConfig,
  updateUser,
  type UserInfo,
  type UserUpdate,
} from "../api/auth";
import { settle } from "../api/client";

/** How often the Auth page re-reads the pending codes, so a code a flow in another tab just
 * issued shows up without a reload. */
export const CODE_POLL_MS = 3000;

const formatMillis = (value: string | undefined): string => {
  if (!value) return "";
  const n = Number(value);
  return Number.isFinite(n) ? new Date(n).toISOString() : value;
};

const NewUserForm: Component<{ project: string; onDone: () => void; onCancel: () => void }> = (
  props,
) => {
  const [email, setEmail] = createSignal("");
  const [password, setPassword] = createSignal("");
  const [phone, setPhone] = createSignal("");
  const [displayName, setDisplayName] = createSignal("");
  const [uid, setUid] = createSignal("");
  const [emailVerified, setEmailVerified] = createSignal(false);
  const [claims, setClaims] = createSignal("");
  const guard = createLeaveGuard(() =>
    Boolean(
      email() || password() || phone() || displayName() || uid() || emailVerified() || claims(),
    ),
  );
  const [error, setError] = createSignal<string | null>(null);
  const save = async () => {
    setError(null);
    let customAttributes: string | undefined;
    const rawClaims = claims().trim();
    if (rawClaims !== "") {
      try {
        const parsed: unknown = JSON.parse(rawClaims);
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
          setError(t("auth.customClaimsInvalid"));
          return;
        }
        customAttributes = JSON.stringify(parsed);
      } catch {
        setError(t("auth.customClaimsInvalid"));
        return;
      }
    }
    const user = {
      ...(email() ? { email: email() } : {}),
      ...(password() ? { password: password() } : {}),
      ...(phone() ? { phoneNumber: phone() } : {}),
      ...(displayName() ? { displayName: displayName() } : {}),
      ...(uid() ? { localId: uid() } : {}),
      ...(emailVerified() ? { emailVerified: true } : {}),
    };
    const r = await createUser(props.project, user);
    if (r.isErr()) {
      setError(r.error.message);
      return;
    }
    if (customAttributes) {
      const updated = await updateUser(props.project, {
        localId: r.value.localId,
        customAttributes,
      });
      if (updated.isErr()) {
        setError(updated.error.message);
        return;
      }
    }
    props.onDone();
  };
  return (
    <div class="card mb-4" data-testid="new-user">
      <h3 class="mb-2 font-semibold">{t("auth.addUser")}</h3>
      <LeavePrompt guard={guard} subject={t("auth.addUser")} />
      <ErrorBanner message={error()} />
      <div class="grid gap-2 md:grid-cols-2">
        <label class="text-sm">
          <span class="label">{t("auth.email")}</span>
          <input
            class="input"
            data-testid="new-user-email"
            value={email()}
            onInput={(e) => setEmail(e.currentTarget.value)}
          />
        </label>
        <label class="text-sm">
          <span class="label">{t("auth.password")}</span>
          <input
            class="input"
            type="password"
            data-testid="new-user-password"
            value={password()}
            onInput={(e) => setPassword(e.currentTarget.value)}
          />
        </label>
        <label class="text-sm">
          <span class="label">{t("auth.phone")}</span>
          <input
            class="input"
            placeholder="+15555550100"
            value={phone()}
            onInput={(e) => setPhone(e.currentTarget.value)}
          />
        </label>
        <label class="text-sm">
          <span class="label">{t("auth.displayName")}</span>
          <input
            class="input"
            data-testid="new-user-name"
            value={displayName()}
            onInput={(e) => setDisplayName(e.currentTarget.value)}
          />
        </label>
        <label class="text-sm">
          <span class="label">{t("auth.uid")}</span>
          <input
            class="input mono"
            placeholder={t("auth.uidOptional")}
            value={uid()}
            onInput={(e) => setUid(e.currentTarget.value)}
          />
        </label>
        <label class="flex items-center gap-2 pt-4 text-sm">
          <input
            type="checkbox"
            data-testid="new-user-verified"
            checked={emailVerified()}
            onChange={(e) => setEmailVerified(e.currentTarget.checked)}
          />
          {t("auth.emailVerifiedCreate")}
        </label>
        <label class="text-sm md:col-span-2">
          <span class="label">{t("auth.customClaimsOptional")}</span>
          <input
            class="input mono"
            data-testid="new-user-claims"
            placeholder='{"role":"admin"}'
            value={claims()}
            onInput={(e) => setClaims(e.currentTarget.value)}
          />
        </label>
      </div>
      <div class="mt-3 flex gap-2">
        <AsyncButton class="btn btn-primary" onClick={save} testId="new-user-save">
          {t("app.save")}
        </AsyncButton>
        <button type="button" class="btn" onClick={() => guard.request(props.onCancel)}>
          {t("app.cancel")}
        </button>
      </div>
    </div>
  );
};

/**
 * Edits one user. The parent keys this component by project and UID, so a different target
 * always gets a fresh editor: the draft below belongs to `props.uid` alone. `props.user` is
 * the latest record of that UID (it refreshes after a save); the inputs start from the
 * record at mount and are never overwritten by a refresh.
 */
const UserEditor: Component<{
  project: string;
  uid: string;
  user: UserInfo;
  onDirty: (dirty: boolean) => void;
  onSaved: () => void;
  onClose: () => void;
}> = (props) => {
  const initial = {
    email: props.user.email ?? "",
    phone: props.user.phoneNumber ?? "",
    displayName: props.user.displayName ?? "",
    photoUrl: props.user.photoUrl ?? "",
    verified: props.user.emailVerified ?? false,
    claims: props.user.customAttributes ?? "{}",
  };
  const [email, setEmail] = createSignal(initial.email);
  const [password, setPassword] = createSignal("");
  const [phone, setPhone] = createSignal(initial.phone);
  const [displayName, setDisplayName] = createSignal(initial.displayName);
  const [photoUrl, setPhotoUrl] = createSignal(initial.photoUrl);
  const [verified, setVerified] = createSignal(initial.verified);
  const [claims, setClaims] = createSignal(initial.claims);
  const [error, setError] = createSignal<string | null>(null);
  const [notice, setNotice] = createSignal<string | null>(null);
  const project = props.project;
  const localId = props.uid;
  const [base, setBase] = createSignal(initial);
  let disposed = false;
  const current = () =>
    !disposed &&
    props.uid === localId &&
    props.project === project &&
    props.user?.localId === localId;
  const draft = () => ({
    email: email(),
    phone: phone(),
    displayName: displayName(),
    photoUrl: photoUrl(),
    verified: verified(),
    claims: claims(),
  });
  const dirty = () => {
    const next = draft();
    return (
      password() !== "" ||
      (Object.keys(next) as (keyof typeof next)[]).some((k) => next[k] !== base()[k])
    );
  };
  createEffect(() => props.onDirty(dirty()));
  onCleanup(() => {
    disposed = true;
    props.onDirty(false);
  });
  const apply = async (update: Omit<UserUpdate, "localId">, saved?: () => void) => {
    if (!current()) return;
    setError(null);
    setNotice(null);
    const r = await updateUser(project, { localId, ...update });
    if (!current()) return;
    r.match(
      () => {
        saved?.();
        setNotice(t("auth.saved"));
        props.onSaved();
      },
      (e) => setError(e.message),
    );
  };
  const save = async () => {
    const before = base(),
      next = draft();
    const update: Omit<UserUpdate, "localId"> = {};
    if (next.claims !== before.claims) {
      const raw = next.claims || "{}";
      try {
        const parsed: unknown = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error();
      } catch {
        setError(t("auth.customClaimsInvalid"));
        return;
      }
      update.customAttributes = raw;
    }
    const remove: string[] = [];
    for (const [key, attribute] of [
      ["email", "EMAIL"],
      ["displayName", "DISPLAY_NAME"],
      ["photoUrl", "PHOTO_URL"],
    ] as const) {
      if (next[key] === before[key]) continue;
      if (next[key]) update[key] = next[key];
      else remove.push(attribute);
    }
    if (remove.length) update.deleteAttribute = remove;
    if (next.phone !== before.phone) {
      if (next.phone) update.phoneNumber = next.phone;
      else update.deleteProvider = ["phone"];
    }
    if (next.verified !== before.verified) update.emailVerified = next.verified;
    const secret = password();
    if (secret) update.password = secret;
    if (!dirty()) return;
    await apply(update, () => {
      setBase(next);
      if (password() === secret) setPassword("");
    });
  };
  const withdraw = (enrollmentId: string) =>
    apply({
      mfa: {
        enrollments: (props.user.mfaInfo ?? []).filter((m) => m.mfaEnrollmentId !== enrollmentId),
      },
    });
  return (
    <div class="card mb-4" data-testid="user-editor">
      <div class="mb-2 flex items-center justify-between">
        <h3 class="font-semibold">{t("auth.editUser")}</h3>
        <button type="button" class="btn" onClick={props.onClose}>
          {t("app.close")}
        </button>
      </div>
      <ErrorBanner message={error()} />
      <Notice message={notice()} />
      <CopyField label={t("auth.uid")} value={props.uid} testId="edit-uid" />
      <div class="mb-2 flex flex-wrap gap-1">
        <StatusBadge tone={props.user.disabled ? "neutral" : "success"}>
          {props.user.disabled ? t("auth.disabled") : t("auth.enabled")}
        </StatusBadge>
        <Show when={props.user.emailVerified}>
          <StatusBadge tone="success">{t("auth.emailVerified")}</StatusBadge>
        </Show>
        <Show when={(props.user.mfaInfo?.length ?? 0) > 0}>
          <StatusBadge tone="info">{t("auth.mfa")}</StatusBadge>
        </Show>
      </div>
      <div class="grid gap-2 md:grid-cols-2">
        <label class="text-sm">
          <span class="label">{t("auth.email")}</span>
          <input
            class="input"
            data-testid="edit-email"
            value={email()}
            onInput={(e) => setEmail(e.currentTarget.value)}
          />
        </label>
        <label class="text-sm">
          <span class="label">{t("auth.password")}</span>
          <input
            class="input"
            type="password"
            placeholder={t("auth.passwordKeep")}
            value={password()}
            onInput={(e) => setPassword(e.currentTarget.value)}
          />
        </label>
        <label class="text-sm">
          <span class="label">{t("auth.phone")}</span>
          <input
            data-testid="edit-phone"
            class="input"
            value={phone()}
            onInput={(e) => setPhone(e.currentTarget.value)}
          />
        </label>
        <label class="text-sm">
          <span class="label">{t("auth.displayName")}</span>
          <input
            class="input"
            data-testid="edit-name"
            value={displayName()}
            onInput={(e) => setDisplayName(e.currentTarget.value)}
          />
        </label>
        <label class="text-sm">
          <span class="label">{t("auth.photoUrl")}</span>
          <input
            class="input"
            value={photoUrl()}
            onInput={(e) => setPhotoUrl(e.currentTarget.value)}
          />
        </label>
        <label class="flex items-center gap-2 pt-4 text-sm">
          <input
            type="checkbox"
            checked={verified()}
            onChange={(e) => setVerified(e.currentTarget.checked)}
          />
          {t("auth.emailVerified")}
        </label>
      </div>
      <label class="mt-2 block text-sm">
        <span class="label">{t("auth.customClaims")}</span>
        <textarea
          class="input mono h-20"
          data-testid="edit-claims"
          value={claims()}
          onInput={(e) => setClaims(e.currentTarget.value)}
        />
      </label>
      <div class="mt-3">
        <div class="label">{t("auth.mfa")}</div>
        <Show
          when={(props.user.mfaInfo?.length ?? 0) > 0}
          fallback={<p class="text-sm text-muted">{t("auth.mfaNone")}</p>}
        >
          <ul class="space-y-1 text-sm">
            <For each={props.user.mfaInfo ?? []}>
              {(m) => (
                <li class="flex items-center gap-2">
                  <span class="mono">{m.mfaEnrollmentId}</span>
                  <span>{m.phoneInfo ?? (m.totpInfo ? "TOTP" : "")}</span>
                  <span class="text-muted">{m.displayName}</span>
                  <AsyncButton class="btn" onClick={() => withdraw(m.mfaEnrollmentId)}>
                    {t("auth.mfaWithdraw")}
                  </AsyncButton>
                </li>
              )}
            </For>
          </ul>
        </Show>
      </div>
      <div class="mt-3 flex flex-wrap gap-2">
        <AsyncButton class="btn btn-primary" onClick={save} testId="edit-save">
          {t("app.save")}
        </AsyncButton>
        <AsyncButton
          class="btn"
          onClick={() => apply({ disableUser: !props.user.disabled })}
          testId="edit-toggle-disabled"
        >
          {props.user.disabled ? t("auth.enable") : t("auth.disable")}
        </AsyncButton>
      </div>
    </div>
  );
};

/** Only factor kinds belong in the list; enrollment details stay in the editor. */
export const MfaSummary: Component<{ enrollments?: UserInfo["mfaInfo"] }> = (props) => (
  <>
    {props.enrollments?.length
      ? props.enrollments
          .map((factor) =>
            factor.totpInfo
              ? t("auth.mfaTotp")
              : factor.phoneInfo
                ? t("auth.mfaPhone")
                : t("auth.mfaUnknown"),
          )
          .join(", ")
      : t("auth.mfaNone")}
  </>
);

const AuthScope: Component<{ project: string }> = (props) => {
  // Capture the target once. A different session/project mounts a new scope, so pending
  // mutations and reads can never pick up the new header's project.
  const targetProject = props.project;
  const project = () => targetProject;
  let active = true;
  let loadGeneration = 0;
  onCleanup(() => {
    active = false;
    loadGeneration += 1;
  });
  const [query, setQuery] = createSignal("");
  const [localFilter, setLocalFilter] = createSignal("");
  const [statusFilter, setStatusFilter] = createSignal<"all" | "active" | "disabled" | "mfa">(
    "all",
  );
  const [users, setUsers] = createSignal<UserInfo[]>([]);
  const [configText, setConfigText] = createSignal<string | null>(null);
  const [configBusy, setConfigBusy] = createSignal(false);
  const [configError, setConfigError] = createSignal<string | null>(null);
  const [configNotice, setConfigNotice] = createSignal<string | null>(null);
  const filteredUsers = createMemo(() => {
    const q = localFilter().trim().toLowerCase();
    const st = statusFilter();
    return users().filter((u) => {
      if (st === "active" && u.disabled) return false;
      if (st === "disabled" && !u.disabled) return false;
      if (st === "mfa" && (u.mfaInfo?.length ?? 0) === 0) return false;
      if (!q) return true;
      return (
        u.localId.toLowerCase().includes(q) ||
        (u.email?.toLowerCase().includes(q) ?? false) ||
        (u.displayName?.toLowerCase().includes(q) ?? false) ||
        (u.phoneNumber?.toLowerCase().includes(q) ?? false)
      );
    });
  });
  const loadConfig = async () => {
    setConfigError(null);
    setConfigNotice(null);
    setConfigBusy(true);
    const r = await getConfig(project());
    if (!active) return;
    setConfigBusy(false);
    r.match(
      (cfg) => setConfigText(JSON.stringify(cfg, null, 2)),
      (e) => setConfigError(e.message),
    );
  };
  const saveConfig = async () => {
    if (configText() === null) return;
    setConfigError(null);
    setConfigNotice(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(configText()!);
    } catch (e) {
      setConfigError(e instanceof Error ? e.message : String(e));
      return;
    }
    setConfigBusy(true);
    const r = await patchConfig(project(), parsed);
    if (!active) return;
    setConfigBusy(false);
    r.match(
      (cfg) => {
        setConfigText(JSON.stringify(cfg, null, 2));
        setConfigNotice(t("auth.configSaved"));
      },
      (e) => setConfigError(e.message),
    );
  };
  const advanceForTotp = (seconds: number) =>
    appState.clockGuard.run(async () => {
      setError(null);
      setNotice(null);
      appState.invalidatePolls();
      const r = await moveClock(appState.session(), { action: "advance", move: { seconds } });
      r.match(
        (c) => {
          appState.applyClockMutation(c);
          setNotice(t("auth.totpAdvanced", { seconds }));
          void refetchTotpCodes();
        },
        (e) => setError(e.message),
      );
    });
  const [appliedQuery, setAppliedQuery] = createSignal("");
  let searchInput: HTMLInputElement | undefined;
  const [nextToken, setNextToken] = createSignal<string | undefined>(undefined);
  const [loading, setLoading] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [notice, setNotice] = createSignal<string | null>(null);
  const [adding, setAdding] = createSignal(false);
  const [selectedRecord, setSelectedRecord] = createSignal<UserInfo | null>(null);
  const selected = () => selectedRecord()?.localId ?? null;
  const setSelected = (uid: string | null) =>
    setSelectedRecord(users().find((user) => user.localId === uid) ?? null);
  const [editorDirty, setEditorDirty] = createSignal(false);
  const guard = createLeaveGuard(editorDirty);
  /** Changes the edited user (or closes the editor) once any unsaved draft is settled. */
  const select = (uid: string | null) => guard.request(() => setSelected(uid));
  const [codes, { refetch: refetchCodes }] = createResource(project, (p) =>
    settle(listOobCodes(p)),
  );
  const [phoneCodes, { refetch: refetchPhoneCodes }] = createResource(project, (p) =>
    settle(listVerificationCodes(p)),
  );
  const [totpCodes, { refetch: refetchTotpCodes }] = createResource(project, (p) =>
    settle(listTotpCodes(p)),
  );

  onMount(() => {
    // Skip a tick while the tab is hidden or the previous read has not answered yet.
    const timer = window.setInterval(() => {
      if (document.hidden) return;
      if (!codes.loading) void refetchCodes();
      if (!phoneCodes.loading) void refetchPhoneCodes();
      if (!totpCodes.loading) void refetchTotpCodes();
    }, CODE_POLL_MS);
    onCleanup(() => window.clearInterval(timer));
  });

  let userTable: HTMLTableElement | undefined;
  const confirmingDelete = () => userTable?.querySelector('[role="alertdialog"]');
  const load = async (token?: string, background = false) => {
    if (!active) return;
    const generation = ++loadGeneration;
    if (!background) {
      setLoading(true);
      setError(null);
    }
    const q = background ? appliedQuery() : query().trim();
    let r = q && !token ? await lookupUser(project(), q) : await listUsers(project(), token);
    if (background && !q && r.isOk()) {
      const collected = [...(r.value.users ?? [])];
      let next = r.value.nextPageToken;
      while (next && collected.length < users().length) {
        if (!active || generation !== loadGeneration) return;
        r = await listUsers(project(), next);
        if (r.isErr()) return;
        collected.push(...(r.value.users ?? []));
        next = r.value.nextPageToken;
      }
      r = r.map((page) => ({ ...page, users: collected }));
    }
    if (!active || generation !== loadGeneration) return;
    if (background && confirmingDelete()) return;
    setLoading(false);
    r.match(
      (page) => {
        setAppliedQuery(token ? "" : q);
        const updated = page.users?.find((user) => user.localId === selected());
        if (updated) setSelectedRecord(updated);
        const incoming = page.users ?? [];
        if (!background || JSON.stringify(incoming) !== JSON.stringify(users()))
          setUsers(token ? [...users(), ...incoming] : incoming);
        setNextToken(q ? undefined : page.nextPageToken);
      },
      (e) => {
        if (e.status === 400 && e.message.startsWith("USER_NOT_FOUND")) {
          setAppliedQuery(q);
          setUsers([]);
          setNextToken(undefined);
        } else {
          if (!background) setError(e.message);
        }
      },
    );
  };
  createLivePoll(async () => {
    if (!loading() && !confirmingDelete()) await load(undefined, true);
  });
  const refreshAll = async () => {
    await load();
    if (!active) return;
    void refetchCodes();
    void refetchPhoneCodes();
  };
  void load();
  const selectedUser = selectedRecord;
  return (
    <div>
      <h1 class="page-title mb-4">{t("auth.title")}</h1>
      <Section
        title={t("auth.users")}
        actions={
          <>
            <input
              ref={(el) => {
                searchInput = el;
              }}
              class="input min-w-0 w-full sm:w-64"
              data-testid="user-search"
              placeholder={t("auth.search")}
              aria-label={t("auth.search")}
              value={query()}
              onInput={(e) => setQuery(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void load();
              }}
            />
            <AsyncButton class="btn" onClick={() => refreshAll()} testId="user-refresh">
              {t("app.refresh")}
            </AsyncButton>
            <button
              type="button"
              class="btn btn-primary"
              data-testid="add-user"
              onClick={() => setAdding(true)}
            >
              {t("auth.addUser")}
            </button>
            <ConfirmButton
              label={t("auth.deleteAll")}
              question={t("auth.deleteAllConfirm", { project: project() })}
              testId="delete-all-users"
              onConfirm={async () => {
                const r = await deleteAllUsers(project());
                r.match(
                  () => {
                    setEditorDirty(false);
                    setSelected(null);
                    void refreshAll();
                  },
                  (e) => setError(e.message),
                );
              }}
            />
          </>
        }
      >
        <ErrorBanner message={error()} />
        <Notice message={notice()} />
        <Show when={adding()}>
          <NewUserForm
            project={project()}
            onDone={() => {
              setAdding(false);
              setNotice(t("app.create"));
              void refreshAll();
            }}
            onCancel={() => setAdding(false)}
          />
        </Show>
        <LeavePrompt guard={guard} subject={t("auth.editorSubject", { uid: selected() ?? "" })} />
        <Show when={selectedUser() ? `${project()}/${selected() ?? ""}` : null} keyed>
          {(_key) => (
            <UserEditor
              project={project()}
              uid={selected() ?? ""}
              user={selectedUser() as UserInfo}
              onDirty={setEditorDirty}
              onSaved={() => void refreshAll()}
              onClose={() => select(null)}
            />
          )}
        </Show>
        <Show when={!loading() || users().length > 0} fallback={<Spinner />}>
          <Show
            when={users().length > 0}
            fallback={
              <Show
                when={appliedQuery().length > 0}
                fallback={<p class="text-sm text-muted">{t("auth.noUsers")}</p>}
              >
                <div
                  class="flex flex-wrap items-center gap-2 text-sm text-muted"
                  role="status"
                  data-testid="auth-search-empty"
                >
                  <span>{t("auth.noMatchingUser", { query: appliedQuery() })}</span>
                  <button
                    type="button"
                    class="btn btn-sm"
                    data-testid="clear-user-search"
                    onClick={() => {
                      setQuery("");
                      searchInput?.focus();
                      void load();
                    }}
                  >
                    {t("auth.clearSearch")}
                  </button>
                </div>
              </Show>
            }
          >
            <div class="mb-3 flex flex-wrap items-center gap-2">
              <input
                class="input min-w-0 flex-1 sm:max-w-xs"
                data-testid="user-local-filter"
                placeholder={t("auth.filterLocal")}
                aria-label={t("auth.filterLocal")}
                value={localFilter()}
                onInput={(e) => setLocalFilter(e.currentTarget.value)}
              />
              <select
                class="input w-44"
                data-testid="user-status-filter"
                aria-label={t("auth.filterStatus")}
                value={statusFilter()}
                onChange={(e) =>
                  setStatusFilter(e.currentTarget.value as "all" | "active" | "disabled" | "mfa")
                }
              >
                <option value="all">{t("auth.filterAll")}</option>
                <option value="active">{t("auth.filterActive")}</option>
                <option value="disabled">{t("auth.filterDisabled")}</option>
                <option value="mfa">{t("auth.filterMfa")}</option>
              </select>
            </div>
            <Show
              when={filteredUsers().length > 0}
              fallback={
                <div
                  class="flex flex-wrap items-center gap-2 text-sm text-muted"
                  role="status"
                  data-testid="auth-filter-empty"
                >
                  <span>{t("auth.filteredOut", { count: users().length })}</span>
                  <button
                    type="button"
                    class="btn btn-sm"
                    data-testid="clear-user-filters"
                    onClick={() => {
                      setLocalFilter("");
                      setStatusFilter("all");
                    }}
                  >
                    {t("auth.clearFilters")}
                  </button>
                </div>
              }
            >
              <div
                class="max-w-full overflow-x-auto"
                role="region"
                aria-label={t("auth.users")}
                tabindex="0"
              >
                <table
                  ref={(el) => {
                    userTable = el;
                  }}
                  class="table"
                  data-testid="user-table"
                >
                  <thead>
                    <tr>
                      <th>{t("auth.uid")}</th>
                      <th>{t("auth.email")}</th>
                      <th>{t("auth.phone")}</th>
                      <th>{t("auth.displayName")}</th>
                      <th>{t("auth.providers")}</th>
                      <th>{t("auth.mfa")}</th>
                      <th>{t("auth.created")}</th>
                      <th>{t("auth.lastSignIn")}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    <For each={filteredUsers()}>
                      {(u) => (
                        <tr
                          class={u.disabled ? "opacity-60" : ""}
                          data-testid={`user-row-${u.localId}`}
                        >
                          <td class="mono max-w-[10rem] truncate" title={u.localId}>
                            <button
                              type="button"
                              class="link truncate max-w-full"
                              onClick={() => select(u.localId)}
                            >
                              {u.localId}
                            </button>
                          </td>
                          <td>
                            <div>
                              {u.email}
                              <Show when={u.emailVerified}>
                                <span class="ml-1 text-xs text-success">
                                  ({t("auth.emailVerified")})
                                </span>
                              </Show>
                            </div>
                            <Show when={u.customAttributes && u.customAttributes !== "{}"}>
                              <div
                                class="mono mt-0.5 max-w-xs truncate text-xs text-muted"
                                title={u.customAttributes}
                                data-testid={`user-claims-${u.localId}`}
                              >
                                {u.customAttributes}
                              </div>
                            </Show>
                          </td>
                          <td class="mono">{u.phoneNumber}</td>
                          <td>{u.displayName}</td>
                          <td class="text-xs">
                            {(u.providerUserInfo ?? []).map((p) => p.providerId).join(", ")}
                          </td>
                          <td class="text-xs">
                            <MfaSummary enrollments={u.mfaInfo} />
                          </td>
                          <td class="mono text-xs">
                            <div class="flex flex-col">
                              <span class="whitespace-nowrap">{formatMillis(u.createdAt)}</span>
                              <RelativeTime value={formatMillis(u.createdAt)} />
                            </div>
                          </td>
                          <td class="mono text-xs">
                            <div class="flex flex-col">
                              <span class="whitespace-nowrap">{formatMillis(u.lastLoginAt)}</span>
                              <RelativeTime value={formatMillis(u.lastLoginAt)} />
                            </div>
                          </td>
                          <td class="text-right">
                            <Show when={u.disabled}>
                              <StatusBadge tone="neutral">{t("auth.disabled")}</StatusBadge>
                            </Show>
                            <ConfirmButton
                              label={t("app.delete")}
                              question={t("auth.deleteUserConfirm", { uid: u.localId })}
                              testId={`delete-user-${u.localId}`}
                              onConfirm={async () => {
                                const r = await deleteUser(project(), u.localId);
                                r.match(
                                  () => {
                                    if (selected() === u.localId) setSelected(null);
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
            </Show>
          </Show>
          <Show when={nextToken()}>
            <AsyncButton class="btn mt-2" onClick={() => load(nextToken())}>
              {t("auth.more")}
            </AsyncButton>
          </Show>
        </Show>
      </Section>
      <p class="mb-2 text-sm text-muted" data-testid="auth-codes-hint">
        {t("auth.codesHint")}
      </p>
      <div class="grid gap-4 md:grid-cols-2">
        <Section title={t("auth.oobCodes")}>
          <Show when={codes.latest !== undefined} fallback={<Spinner />}>
            <Show
              when={(codes.latest?.unwrapOr({ oobCodes: [] }).oobCodes.length ?? 0) > 0}
              fallback={<p class="text-sm text-muted">{t("auth.noOobCodes")}</p>}
            >
              <table class="table" data-testid="oob-table">
                <thead>
                  <tr>
                    <th>{t("auth.email")}</th>
                    <th>{t("auth.oobType")}</th>
                    <th>{t("auth.oobCode")}</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={codes.latest?.unwrapOr({ oobCodes: [] }).oobCodes ?? []}>
                    {(c) => (
                      <tr>
                        <td>{c.email}</td>
                        <td class="text-xs">{c.requestType}</td>
                        <td class="mono break-all">
                          <div class="flex flex-wrap items-center gap-1.5">
                            <a href={c.oobLink} class="link" target="_blank" rel="noreferrer">
                              {c.oobCode}
                            </a>
                            <CopyButton value={c.oobCode} subject={t("auth.oobCode")} />
                          </div>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </Show>
          </Show>
        </Section>
        <Section title={t("auth.totpCodes")}>
          <Show when={totpCodes.latest !== undefined} fallback={<Spinner />}>
            <Show
              when={totpCodes.latest?.isOk()}
              fallback={
                <Show
                  when={totpCodes.latest?.match(
                    () => false,
                    (e) => e.status === 404,
                  )}
                  fallback={
                    <div data-testid="totp-error">
                      <ErrorBanner
                        message={totpCodes.latest?.match(
                          () => null,
                          (e) => e.message,
                        )}
                      />
                    </div>
                  }
                >
                  <p class="text-sm text-muted" data-testid="totp-off">
                    {t("auth.totpCodesOff")}
                  </p>
                </Show>
              }
            >
              <Show
                when={(totpCodes.latest?.unwrapOr({ totpCodes: [] }).totpCodes.length ?? 0) > 0}
                fallback={<p class="text-sm text-muted">{t("auth.noTotpCodes")}</p>}
              >
                <table class="table" data-testid="totp-table">
                  <thead>
                    <tr>
                      <th>{t("auth.uid")}</th>
                      <th>{t("auth.totpFactor")}</th>
                      <th>{t("auth.oobCode")}</th>
                      <th>{t("auth.totpSecondsLeft")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <For each={totpCodes.latest?.unwrapOr({ totpCodes: [] }).totpCodes ?? []}>
                      {(c) => (
                        <tr>
                          <td class="mono">{c.uid}</td>
                          <td>
                            {c.pendingEnrollment
                              ? t("auth.totpPending")
                              : (c.displayName ?? c.mfaEnrollmentId)}
                          </td>
                          <td class="mono">
                            <div class="flex items-center gap-1.5">
                              <span>{c.code}</span>
                              <CopyButton value={c.code} subject={t("auth.oobCode")} />
                            </div>
                          </td>
                          <td>
                            <Show
                              when={c.alreadyUsed}
                              fallback={
                                c.clockRunning === false
                                  ? t("auth.totpClockStill")
                                  : `${c.secondsRemaining}s`
                              }
                            >
                              {(() => {
                                const secs =
                                  c.advanceSeconds ?? c.periodSeconds ?? c.secondsRemaining;
                                return (
                                  <div class="flex flex-wrap items-center gap-1.5">
                                    <span>{t("auth.totpAlreadyUsed", { seconds: secs })}</span>
                                    <AsyncButton
                                      class="btn btn-sm"
                                      disabled={appState.clockGuard.pending()}
                                      testId={`totp-advance-${c.uid}`}
                                      onClick={() => advanceForTotp(secs)}
                                    >
                                      {t("auth.advanceTotp", { seconds: secs })}
                                    </AsyncButton>
                                  </div>
                                );
                              })()}
                            </Show>
                          </td>
                        </tr>
                      )}
                    </For>
                  </tbody>
                </table>
              </Show>
            </Show>
          </Show>
        </Section>
        <Section title={t("auth.verificationCodes")}>
          <Show when={phoneCodes.latest !== undefined} fallback={<Spinner />}>
            <Show
              when={
                (phoneCodes.latest?.unwrapOr({ verificationCodes: [] }).verificationCodes.length ??
                  0) > 0
              }
              fallback={<p class="text-sm text-muted">{t("auth.noVerificationCodes")}</p>}
            >
              <table class="table">
                <thead>
                  <tr>
                    <th>{t("auth.phone")}</th>
                    <th>{t("auth.oobCode")}</th>
                    <th>{t("auth.sessionInfo")}</th>
                  </tr>
                </thead>
                <tbody>
                  <For
                    each={
                      phoneCodes.latest?.unwrapOr({ verificationCodes: [] }).verificationCodes ?? []
                    }
                  >
                    {(c) => (
                      <tr>
                        <td class="mono">{c.phoneNumber}</td>
                        <td class="mono">
                          <div class="flex items-center gap-1.5">
                            <span>{c.code}</span>
                            <CopyButton value={c.code} subject={t("auth.oobCode")} />
                          </div>
                        </td>
                        <td class="mono break-all text-xs">{c.sessionInfo}</td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </Show>
          </Show>
        </Section>
      </div>
      <Section
        title={t("auth.config")}
        actions={
          <>
            <AsyncButton
              class="btn"
              disabled={configBusy()}
              testId="auth-config-load"
              onClick={loadConfig}
            >
              {configText() === null ? t("app.refresh") : t("app.refresh")}
            </AsyncButton>
            <Show when={configText() !== null}>
              <AsyncButton
                class="btn btn-primary"
                disabled={configBusy()}
                testId="auth-config-save"
                onClick={saveConfig}
              >
                {t("app.save")}
              </AsyncButton>
            </Show>
          </>
        }
      >
        <p class="mb-2 text-sm text-secondary">{t("auth.configHint")}</p>
        <ErrorBanner message={configError()} />
        <Notice message={configNotice()} />
        <Show when={configText() !== null}>
          <CodeEditorToolbar
            value={configText()!}
            onFormat={setConfigText}
            testId="auth-config-format"
          />
          <label class="label" for="auth-config-json">
            {t("auth.configJson")}
          </label>
          <textarea
            id="auth-config-json"
            data-testid="auth-config-json"
            class="input mono h-48"
            spellcheck={false}
            value={configText()!}
            onInput={(e) => setConfigText(e.currentTarget.value)}
          />
        </Show>
      </Section>
    </div>
  );
};

const Auth: Component = () => (
  <Show when={JSON.stringify([appState.session(), appState.project()])} keyed>
    {(_scope) => <AuthScope project={appState.project()} />}
  </Show>
);

export default Auth;
