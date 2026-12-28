import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, waitFor } from "@solidjs/testing-library";
import { errAsync, okAsync, ResultAsync } from "neverthrow";
import { MemoryRouter, Route } from "@solidjs/router";
import Auth, { CODE_POLL_MS } from "./Auth";
import * as auth from "../api/auth";
import type { OobCodeInfo } from "../api/auth";

vi.mock("../api/auth", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/auth")>()),
  listUsers: vi.fn(),
  updateUser: vi.fn(),
  createUser: vi.fn(),
  lookupUser: vi.fn(),
  listOobCodes: vi.fn(),
  listVerificationCodes: vi.fn(),
  listTotpCodes: vi.fn(),
}));

const mount = () =>
  render(() => (
    <MemoryRouter>
      <Route path="/" component={Auth} />
    </MemoryRouter>
  ));

const verify: OobCodeInfo = {
  email: "person@example.com",
  requestType: "VERIFY_EMAIL",
  oobCode: "code-1",
  oobLink: "http://127.0.0.1:9099/emulator/action?mode=verifyEmail&oobCode=code-1",
};

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  vi.mocked(auth.listUsers)
    .mockReset()
    .mockReturnValue(okAsync({ users: [] }));
  vi.mocked(auth.lookupUser)
    .mockReset()
    .mockReturnValue(okAsync({ users: [] }));
  vi.mocked(auth.listOobCodes)
    .mockReset()
    .mockReturnValue(okAsync({ oobCodes: [] }));
  vi.mocked(auth.listVerificationCodes)
    .mockReset()
    .mockReturnValue(okAsync({ verificationCodes: [] }));
  vi.mocked(auth.listTotpCodes)
    .mockReset()
    .mockReturnValue(okAsync({ totpCodes: [] }));
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("Auth codes", () => {
  it("shows the current TOTP code of each factor and refreshes it", async () => {
    const ui = mount();
    await waitFor(() => expect(ui.getByText("No TOTP factors or enrollments")).toBeTruthy());
    vi.mocked(auth.listTotpCodes).mockReturnValue(
      okAsync({
        totpCodes: [
          {
            uid: "user-1",
            mfaEnrollmentId: "factor-1",
            displayName: "laptop",
            code: "012345",
            secondsRemaining: 17,
          },
          { uid: "user-2", pendingEnrollment: true, code: "999000", secondsRemaining: 4 },
        ],
      }),
    );
    await vi.advanceTimersByTimeAsync(CODE_POLL_MS);
    await waitFor(() => expect(ui.getByTestId("totp-table")).toBeTruthy());
    expect(ui.getByText("012345")).toBeTruthy();
    expect(ui.getByText("17s")).toBeTruthy();
    expect(ui.getByText("laptop")).toBeTruthy();
    expect(ui.getByText("Enrollment in progress")).toBeTruthy();
    vi.mocked(auth.listTotpCodes).mockReturnValue(
      okAsync({
        totpCodes: [
          {
            uid: "user-1",
            mfaEnrollmentId: "factor-1",
            code: "543210",
            secondsRemaining: 30,
          },
        ],
      }),
    );
    await vi.advanceTimersByTimeAsync(CODE_POLL_MS);
    await waitFor(() => expect(ui.getByText("543210")).toBeTruthy());
  });

  it("says when the clock stands still and when the current code was already used", async () => {
    vi.mocked(auth.listTotpCodes).mockReturnValue(
      okAsync({
        totpCodes: [
          {
            uid: "user-1",
            mfaEnrollmentId: "factor-1",
            code: "215853",
            secondsRemaining: 30,
            alreadyUsed: true,
            clockRunning: false,
            periodSeconds: 30,
            advanceSeconds: 60,
          },
          {
            uid: "user-2",
            pendingEnrollment: true,
            code: "999000",
            secondsRemaining: 30,
            alreadyUsed: false,
            clockRunning: false,
            periodSeconds: 30,
          },
        ],
      }),
    );
    const ui = mount();
    await waitFor(() => expect(ui.getByTestId("totp-table")).toBeTruthy());
    expect(ui.getByText("Already used: advance the clock by 60s (Runtime page)")).toBeTruthy();
    expect(ui.getByText("Until the clock moves")).toBeTruthy();
    expect(ui.queryByText("30s")).toBeNull();
  });

  it("shows another failure as an error, not as the reveal being off", async () => {
    vi.mocked(auth.listTotpCodes).mockReturnValue(errAsync({ status: 500, message: "INTERNAL" }));
    const ui = mount();
    await waitFor(() => expect(ui.getByTestId("totp-error").textContent).toContain("INTERNAL"));
    expect(ui.queryByTestId("totp-off")).toBeNull();
  });

  it("says the reveal is off when the route is absent", async () => {
    vi.mocked(auth.listTotpCodes).mockReturnValue(errAsync({ status: 404, message: "Not Found" }));
    const ui = mount();
    await waitFor(() => expect(ui.getByTestId("totp-off")).toBeTruthy());
  });

  // User report (0.54.0): a person following a flow in another tab (TOTP enrollment needs a
  // verified email) had to reload the page to see the code the flow had just issued.
  it("shows a code issued after the page opened without a reload", async () => {
    const ui = mount();
    await waitFor(() => expect(ui.getByText("No pending email action codes")).toBeTruthy());
    expect(ui.getByTestId("auth-codes-hint")).toBeTruthy();
    vi.mocked(auth.listOobCodes).mockReturnValue(okAsync({ oobCodes: [verify] }));
    await vi.advanceTimersByTimeAsync(CODE_POLL_MS);
    await waitFor(() => expect(ui.getByTestId("oob-table")).toBeTruthy());
    const link = ui.getByText("code-1") as HTMLAnchorElement;
    expect(link.getAttribute("href")).toBe(verify.oobLink);
  });

  it("keeps the table on screen while it refreshes", async () => {
    vi.mocked(auth.listOobCodes).mockReturnValue(okAsync({ oobCodes: [verify] }));
    const ui = mount();
    await waitFor(() => expect(ui.getByTestId("oob-table")).toBeTruthy());
    // The next read never answers: the table stays, no spinner replaces it.
    vi.mocked(auth.listOobCodes).mockReturnValue(
      new ResultAsync(new Promise(() => {})) as ReturnType<typeof auth.listOobCodes>,
    );
    await vi.advanceTimersByTimeAsync(CODE_POLL_MS);
    expect(ui.getByTestId("oob-table")).toBeTruthy();
  });

  it("stops polling once the page is left", async () => {
    const ui = mount();
    await waitFor(() => expect(auth.listOobCodes).toHaveBeenCalled());
    ui.unmount();
    const calls = vi.mocked(auth.listOobCodes).mock.calls.length;
    await vi.advanceTimersByTimeAsync(CODE_POLL_MS * 3);
    expect(vi.mocked(auth.listOobCodes).mock.calls.length).toBe(calls);
  });

  it("does not start another read while one is still pending", async () => {
    const ui = mount();
    await waitFor(() => expect(ui.getByText("No pending email action codes")).toBeTruthy());
    vi.mocked(auth.listOobCodes).mockReturnValue(
      new ResultAsync(new Promise(() => {})) as ReturnType<typeof auth.listOobCodes>,
    );
    const before = vi.mocked(auth.listOobCodes).mock.calls.length;
    await vi.advanceTimersByTimeAsync(CODE_POLL_MS * 3);
    expect(vi.mocked(auth.listOobCodes).mock.calls.length).toBe(before + 1);
  });

  it("pauses while the tab is hidden", async () => {
    const ui = mount();
    await waitFor(() => expect(auth.listOobCodes).toHaveBeenCalled());
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
    const before = vi.mocked(auth.listOobCodes).mock.calls.length;
    await vi.advanceTimersByTimeAsync(CODE_POLL_MS * 3);
    expect(vi.mocked(auth.listOobCodes).mock.calls.length).toBe(before);
    expect(auth.listUsers).toHaveBeenCalledTimes(1);
    hidden.mockRestore();
    await vi.advanceTimersByTimeAsync(CODE_POLL_MS);
    expect(vi.mocked(auth.listOobCodes).mock.calls.length).toBe(before + 1);
    ui.unmount();
  });
});

describe("Auth user lookup", () => {
  it("distinguishes an empty lookup result from an empty project and clears back to the list", async () => {
    const birder = { localId: "uid-1", email: "birder@example.test" };
    vi.mocked(auth.listUsers).mockReturnValue(okAsync({ users: [birder] }));
    vi.mocked(auth.lookupUser).mockReturnValue(
      errAsync({ status: 400, message: "USER_NOT_FOUND" }),
    );
    const ui = mount();
    await waitFor(() => expect(ui.getByTestId("user-row-uid-1")).toBeTruthy());

    const search = ui.getByTestId("user-search") as HTMLInputElement;
    expect(search.placeholder).toContain("exact");
    fireEvent.input(search, { target: { value: "birder" } });
    fireEvent.keyDown(search, { key: "Enter" });

    await waitFor(() => expect(ui.getByTestId("auth-search-empty")).toBeTruthy());
    expect(ui.getByTestId("auth-search-empty").getAttribute("role")).toBe("status");
    expect(ui.getByTestId("auth-search-empty").textContent).toContain(
      'No matching user for "birder"',
    );
    expect(ui.queryByText("No users")).toBeNull();

    fireEvent.click(ui.getByTestId("clear-user-search"));
    await waitFor(() => expect(ui.getByTestId("user-row-uid-1")).toBeTruthy());
    expect(search.value).toBe("");
    expect(document.activeElement).toBe(search);
    expect(ui.queryByTestId("auth-search-empty")).toBeNull();
  });

  it("shows the empty lookup state when lookup succeeds with zero users", async () => {
    const birder = { localId: "uid-1", email: "birder@example.test" };
    vi.mocked(auth.listUsers).mockReturnValue(okAsync({ users: [birder] }));
    vi.mocked(auth.lookupUser).mockReturnValue(okAsync({ users: [] }));
    const ui = mount();
    await waitFor(() => expect(ui.getByTestId("user-row-uid-1")).toBeTruthy());

    const search = ui.getByTestId("user-search") as HTMLInputElement;
    fireEvent.input(search, { target: { value: "nobody@example.test" } });
    fireEvent.keyDown(search, { key: "Enter" });

    await waitFor(() => expect(ui.getByTestId("auth-search-empty")).toBeTruthy());
    expect(ui.getByTestId("auth-search-empty").textContent).toContain(
      'No matching user for "nobody@example.test"',
    );
  });

  it("explains when a loaded lookup match is hidden by an active status filter and lets the user clear filters", async () => {
    const birder = { localId: "uid-1", email: "birder@example.test", disabled: false };
    vi.mocked(auth.listUsers).mockReturnValue(okAsync({ users: [birder] }));
    vi.mocked(auth.lookupUser).mockReturnValue(okAsync({ users: [birder] }));
    const ui = mount();
    await waitFor(() => expect(ui.getByTestId("user-row-uid-1")).toBeTruthy());

    fireEvent.change(ui.getByTestId("user-status-filter"), { target: { value: "disabled" } });
    const search = ui.getByTestId("user-search") as HTMLInputElement;
    fireEvent.input(search, { target: { value: "birder@example.test" } });
    fireEvent.keyDown(search, { key: "Enter" });

    await waitFor(() => expect(ui.getByTestId("auth-filter-empty")).toBeTruthy());
    expect(ui.getByTestId("auth-filter-empty").getAttribute("role")).toBe("status");
    expect(ui.queryByTestId("user-table")).toBeNull();

    fireEvent.click(ui.getByTestId("clear-user-filters"));
    await waitFor(() => expect(ui.getByTestId("user-row-uid-1")).toBeTruthy());
  });

  it("shows No users without a clear button when the project has no users", async () => {
    const ui = mount();
    await waitFor(() => expect(ui.getByText("No users")).toBeTruthy());
    expect(ui.queryByTestId("auth-search-empty")).toBeNull();
    expect(ui.queryByTestId("clear-user-search")).toBeNull();
  });
});

it("refreshes users without resetting the add form and stops on disposal", async () => {
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  fireEvent.click(ui.getByTestId("add-user"));
  const email = ui.getByTestId("new-user-email") as HTMLInputElement;
  fireEvent.input(email, { target: { value: "draft@example.org" } });
  vi.mocked(auth.listUsers).mockReturnValue(okAsync({ users: [{ localId: "external" }] }));
  await vi.advanceTimersByTimeAsync(5000);
  expect(ui.getByTestId("user-row-external")).toBeTruthy();
  expect(ui.getByTestId("new-user-email")).toHaveProperty("value", "draft@example.org");
  ui.unmount();
  await vi.advanceTimersByTimeAsync(5000);
  expect(auth.listUsers).toHaveBeenCalledTimes(2);
});

it("does not overlap slow user polls or submit an unfinished lookup", async () => {
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  fireEvent.input(ui.getByTestId("user-search"), { target: { value: "unfinished" } });
  vi.mocked(auth.listUsers).mockReturnValue(
    ResultAsync.fromSafePromise(new Promise<auth.UserPage>(() => {})),
  );
  await vi.advanceTimersByTimeAsync(15000);
  expect(auth.lookupUser).not.toHaveBeenCalled();
  expect(auth.listUsers).toHaveBeenCalledTimes(2);
});

it("preserves a delete confirmation opened during a user poll", async () => {
  const user = { localId: "current" };
  vi.mocked(auth.listUsers).mockReturnValueOnce(okAsync({ users: [user] }));
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  let finish!: (page: auth.UserPage) => void;
  vi.mocked(auth.listUsers).mockReturnValueOnce(
    ResultAsync.fromSafePromise(
      new Promise<auth.UserPage>((resolve) => {
        finish = resolve;
      }),
    ),
  );
  await vi.advanceTimersByTimeAsync(5000);
  fireEvent.click(ui.getByTestId("delete-user-current"));
  finish({ users: [{ ...user }, { localId: "external" }] });
  await vi.advanceTimersByTimeAsync(0);
  expect(ui.getByTestId("delete-user-current-confirm")).toBeTruthy();
});

it("keeps profile attributes added by a poll after the editor opened", async () => {
  const user = { localId: "current" };
  vi.mocked(auth.listUsers).mockReturnValueOnce(okAsync({ users: [user] }));
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  fireEvent.click(ui.getByText("current"));
  vi.mocked(auth.listUsers).mockReturnValue(
    okAsync({
      users: [{ ...user, displayName: "External", photoUrl: "https://example.org/photo" }],
    }),
  );
  await vi.advanceTimersByTimeAsync(5000);
  expect(ui.getByTestId("user-row-current").textContent).toContain("External");
  fireEvent.input(ui.getByTestId("edit-email"), { target: { value: "new@example.org" } });
  const update = vi.mocked(auth.updateUser).mockReturnValueOnce(okAsync(user));
  fireEvent.click(ui.getByTestId("edit-save"));
  await vi.advanceTimersByTimeAsync(0);
  expect(update.mock.lastCall?.[1]).toMatchObject({ email: "new@example.org" });
  expect(update.mock.lastCall?.[1]).not.toHaveProperty("deleteAttribute");
});

it("keeps existing profile attributes when saving an unrelated edit", async () => {
  const user = {
    localId: "current",
    displayName: "Current",
    photoUrl: "https://example.org/photo",
  };
  vi.mocked(auth.listUsers).mockReturnValueOnce(okAsync({ users: [user] }));
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  fireEvent.click(ui.getByText("current"));
  fireEvent.input(ui.getByTestId("edit-email"), { target: { value: "new@example.org" } });
  const update = vi.mocked(auth.updateUser).mockReturnValueOnce(okAsync(user));
  fireEvent.click(ui.getByTestId("edit-save"));
  await vi.advanceTimersByTimeAsync(0);
  expect(update.mock.lastCall?.[1]).toEqual({ localId: "current", email: "new@example.org" });
  expect(update.mock.lastCall?.[1]).not.toHaveProperty("deleteAttribute");
});

it("clears both contacts and preserves exact claim tokens", async () => {
  const user = {
    localId: "current",
    email: "a@example.org",
    phoneNumber: "+12345678900",
    emailVerified: true,
    customAttributes: '{"id":9007199254740993}',
  };
  vi.mocked(auth.listUsers).mockReturnValue(okAsync({ users: [user] }));
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  fireEvent.click(ui.getByTestId("user-row-current").querySelector("button")!);
  const update = vi.mocked(auth.updateUser).mockReturnValue(okAsync(user));
  fireEvent.input(ui.getByTestId("edit-name"), { target: { value: "New" } });
  fireEvent.click(ui.getByTestId("edit-save"));
  await vi.advanceTimersByTimeAsync(0);
  expect(update.mock.lastCall?.[1]).toEqual({ localId: "current", displayName: "New" });
  for (const field of ["email", "phone"])
    fireEvent.input(ui.getByTestId("edit-" + field), { target: { value: "" } });
  const raw = '{"id":9007199254740993,"role":"admin"}';
  fireEvent.input(ui.getByTestId("edit-claims"), { target: { value: raw } });
  fireEvent.click(ui.getByTestId("edit-save"));
  await vi.advanceTimersByTimeAsync(0);
  expect(update.mock.lastCall?.[1]).toEqual({
    localId: "current",
    deleteAttribute: ["EMAIL"],
    deleteProvider: ["phone"],
    customAttributes: raw,
  });
});

it("rejects invalid claims and sends only changed flags, password and cleared claims", async () => {
  const user = { localId: "one", customAttributes: '{"role":true}' };
  vi.mocked(auth.listUsers).mockReturnValue(okAsync({ users: [user] }));
  const update = vi.mocked(auth.updateUser).mockReset().mockReturnValue(okAsync(user));
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  fireEvent.click(ui.getByText("one"));
  const save = async () => {
    fireEvent.click(ui.getByTestId("edit-save"));
    await vi.advanceTimersByTimeAsync(0);
  };
  await save();
  for (const value of ["null", "true", "[]", "{"]) {
    fireEvent.input(ui.getByTestId("edit-claims"), { target: { value } });
    await save();
  }
  expect(update).not.toHaveBeenCalled();
  fireEvent.input(ui.getByTestId("edit-claims"), { target: { value: "" } });
  const editor = ui.getByTestId("user-editor");
  fireEvent.click(editor.querySelector('input[type="checkbox"]')!);
  await save();
  expect(update.mock.lastCall?.[1]).toEqual({
    localId: "one",
    emailVerified: true,
    customAttributes: "{}",
  });
  const password = editor.querySelector('input[type="password"]')!;
  fireEvent.input(password, { target: { value: "secret1" } });
  await save();
  expect(update.mock.lastCall?.[1]).toEqual({ localId: "one", password: "secret1" });
  expect(password).toHaveProperty("value", "");
  fireEvent.input(password, { target: { value: "secret2" } });
  fireEvent.click(ui.getByTestId("edit-save"));
  fireEvent.input(password, { target: { value: "next" } });
  await vi.advanceTimersByTimeAsync(0);
  expect(password).toHaveProperty("value", "next");
});

it("does not apply an old editor's save after switching users", async () => {
  const users = [{ localId: "one" }, { localId: "two" }];
  vi.mocked(auth.listUsers).mockReturnValue(okAsync({ users }));
  const update = vi.mocked(auth.updateUser).mockReset().mockReturnValue(okAsync({}));
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  fireEvent.click(ui.getByText("one"));
  fireEvent.input(ui.getByTestId("edit-name"), { target: { value: "old" } });
  const stale = ui.getByTestId("edit-save");
  fireEvent.click(ui.getByText("two"));
  fireEvent.click(ui.getByTestId("unsaved-discard"));
  fireEvent.click(stale);
  fireEvent.click(ui.getByTestId("edit-save"));
  await vi.advanceTimersByTimeAsync(0);
  expect(update).not.toHaveBeenCalled();
  fireEvent.input(ui.getByTestId("edit-name"), { target: { value: "new" } });
  fireEvent.click(ui.getByTestId("edit-save"));
  expect(update.mock.lastCall?.[1]).toEqual({ localId: "two", displayName: "new" });
});

it("keeps large integers in new user claims", async () => {
  vi.mocked(auth.createUser).mockReturnValueOnce(okAsync({ localId: "new" }));
  vi.mocked(auth.updateUser).mockReturnValueOnce(okAsync({}));
  const ui = mount();
  await vi.advanceTimersByTimeAsync(0);
  fireEvent.click(ui.getByTestId("add-user"));
  const raw = '{"number":9007199254740993}';
  fireEvent.input(ui.getByTestId("new-user-claims"), { target: { value: raw } });
  fireEvent.click(ui.getByTestId("new-user-save"));
  await waitFor(() =>
    expect(vi.mocked(auth.updateUser).mock.lastCall?.[1]).toEqual({
      localId: "new",
      customAttributes: raw,
    }),
  );
});
