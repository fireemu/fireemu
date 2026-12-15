import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, waitFor } from "@solidjs/testing-library";
import { Route, Router } from "@solidjs/router";
import { errAsync, okAsync, ResultAsync } from "neverthrow";
import * as control from "../api/control";
import * as rc from "../api/remoteConfig";
import { appState } from "../state";
import RemoteConfig from "./RemoteConfig";

vi.mock("../api/remoteConfig", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/remoteConfig")>()),
  getRemoteConfigTemplate: vi.fn(),
  validateRemoteConfigTemplate: vi.fn(),
  publishRemoteConfigTemplate: vi.fn(),
  listRemoteConfigVersions: vi.fn(),
  rollbackRemoteConfig: vi.fn(),
}));

vi.mock("../api/control", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/control")>()),
  publishRemoteConfigUpdate: vi.fn(),
}));

const SAMPLE = JSON.stringify(
  {
    parameters: {
      welcome_text: { valueType: "STRING", defaultValue: { value: "Hello" } },
    },
    version: { versionNumber: "2", updateType: "INCREMENTAL_UPDATE" },
  },
  null,
  2,
);

beforeEach(() => {
  appState.setSessions([{ name: "default", project: "demo-rc" }]);
  appState.setSession("default");
  appState.setConfig({ ...appState.config(), project: "demo-rc", remoteConfigEnabled: true });
  vi.mocked(rc.getRemoteConfigTemplate).mockImplementation(() =>
    okAsync({ status: 200, body: SAMPLE, etag: "etag-fireemu-2" }),
  );
  vi.mocked(rc.validateRemoteConfigTemplate).mockImplementation(() =>
    okAsync({ status: 200, body: SAMPLE, etag: "etag-fireemu-2-0" }),
  );
  vi.mocked(rc.publishRemoteConfigTemplate).mockImplementation(() =>
    okAsync({
      status: 200,
      body: JSON.stringify({ version: { versionNumber: "3" } }),
      etag: "etag-fireemu-3",
    }),
  );
  vi.mocked(rc.listRemoteConfigVersions).mockImplementation(() =>
    okAsync({
      versions: [
        { versionNumber: "2", updateType: "INCREMENTAL_UPDATE", description: "second" },
        { versionNumber: "1", updateType: "FORCED_UPDATE", description: "first" },
      ],
    }),
  );
  vi.mocked(rc.rollbackRemoteConfig).mockImplementation(() =>
    okAsync({ version: { versionNumber: "4", updateType: "ROLLBACK" } }),
  );
  vi.mocked(control.publishRemoteConfigUpdate).mockImplementation(() => okAsync({ delivered: 1 }));
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("RemoteConfig page", () => {
  it("renders parameters, adds a quick parameter, validates, publishes and rolls back", async () => {
    const ui = render(() => (
      <Router>
        <Route path="*" component={() => <RemoteConfig />} />
      </Router>
    ));
    await waitFor(() => expect(ui.getByTestId("rc-params-table")).toBeTruthy());
    expect(ui.getByTestId("rc-params-table").textContent).toContain("welcome_text");
    expect(ui.getByTestId("rc-etag").textContent).toBe("etag-fireemu-2");

    fireEvent.input(ui.getByTestId("rc-quick-key"), { target: { value: "dark_banner" } });
    fireEvent.change(ui.getByTestId("rc-quick-type"), { target: { value: "BOOLEAN" } });
    fireEvent.input(ui.getByTestId("rc-quick-value"), { target: { value: "true" } });
    fireEvent.click(ui.getByTestId("rc-quick-add"));

    fireEvent.click(ui.getByTestId("rc-validate"));
    await waitFor(() => expect(rc.validateRemoteConfigTemplate).toHaveBeenCalled());

    fireEvent.click(ui.getByTestId("rc-publish"));
    await waitFor(() => expect(rc.publishRemoteConfigTemplate).toHaveBeenCalled());
    await waitFor(() => expect(ui.getByText(/Published version 3/)).toBeTruthy());

    fireEvent.click(ui.getByTestId("rc-tab-versions"));
    await waitFor(() => expect(ui.getByTestId("rc-version-1")).toBeTruthy());
    fireEvent.click(ui.getByTestId("rc-rollback-1"));
    fireEvent.click(ui.getByTestId("rc-rollback-1-confirm"));
    await waitFor(() => expect(rc.rollbackRemoteConfig).toHaveBeenCalledWith("demo-rc", "1"));

    fireEvent.click(ui.getByTestId("rc-tab-trigger"));
    fireEvent.click(ui.getByTestId("rc-trigger-send"));
    await waitFor(() => expect(control.publishRemoteConfigUpdate).toHaveBeenCalled());
  });

  it("refuses quick-add on invalid JSON without wiping draft and preserves conditionalValues on existing key", async () => {
    const withCond = JSON.stringify(
      {
        parameters: {
          welcome_text: {
            valueType: "STRING",
            defaultValue: { value: "Hello" },
            conditionalValues: { ios: { value: "Hi iOS" } },
          },
        },
        version: { versionNumber: "2" },
      },
      null,
      2,
    );
    vi.mocked(rc.getRemoteConfigTemplate).mockReturnValue(
      okAsync({ status: 200, body: withCond, etag: "etag-v2" }),
    );
    const ui = render(() => (
      <Router>
        <Route path="*" component={() => <RemoteConfig />} />
      </Router>
    ));
    await waitFor(() => expect(ui.getByTestId("rc-template-editor")).toBeTruthy());
    const editor = ui.getByTestId("rc-template-editor") as HTMLTextAreaElement;

    // Update existing key preserves conditionalValues.
    fireEvent.input(ui.getByTestId("rc-quick-key"), { target: { value: "welcome_text" } });
    fireEvent.input(ui.getByTestId("rc-quick-value"), { target: { value: "Updated" } });
    fireEvent.click(ui.getByTestId("rc-quick-add"));
    expect(JSON.parse(editor.value).parameters.welcome_text.conditionalValues).toEqual({
      ios: { value: "Hi iOS" },
    });

    // Invalid JSON draft is preserved when quick-add fails.
    fireEvent.input(editor, { target: { value: "{ invalid" } });
    fireEvent.input(ui.getByTestId("rc-quick-key"), { target: { value: "other" } });
    fireEvent.click(ui.getByTestId("rc-quick-add"));
    expect(editor.value).toBe("{ invalid");
    expect(ui.getByRole("alert")).toBeTruthy();

    // Null parameter entries in JSON draft do not crash the live preview table.
    fireEvent.input(editor, { target: { value: '{"parameters":{"bad":null}}' } });
    await waitFor(() => expect(ui.getByTestId("rc-params-table").textContent).toContain("bad"));

    // Discard draft restores the fetched server template.
    fireEvent.click(ui.getByTestId("rc-discard-draft"));
    await waitFor(() => expect(editor.value).toContain("welcome_text"));
  });

  describe("preconditions", () => {
    const UNPUBLISHED = { status: 200, body: "{}\n", etag: null };
    const PUBLISHED_B = {
      status: 200,
      etag: "etag-v1",
      body: JSON.stringify({
        parameters: { b: { defaultValue: { value: "remote" } } },
        version: { versionNumber: "1" },
      }),
    };
    const DRAFT_A = JSON.stringify({ parameters: { a: { defaultValue: { value: "local" } } } });
    const mountPage = () =>
      render(() => (
        <Router>
          <Route path="*" component={() => <RemoteConfig />} />
        </Router>
      ));
    const sentIfMatch = () => vi.mocked(rc.publishRemoteConfigTemplate).mock.calls.map((c) => c[2]);

    it("refuses to publish a draft started on an unpublished template once another client published", async () => {
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValueOnce(okAsync(UNPUBLISHED));
      const ui = mountPage();
      const editor = (await waitFor(() =>
        ui.getByTestId("rc-template-editor"),
      )) as HTMLTextAreaElement;
      fireEvent.input(editor, { target: { value: DRAFT_A } });
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValue(okAsync(PUBLISHED_B));
      fireEvent.click(ui.getByTestId("rc-publish"));
      await waitFor(() => expect(ui.getByRole("alert")).toBeTruthy());
      expect(rc.publishRemoteConfigTemplate).not.toHaveBeenCalled();
      fireEvent.click(ui.getByTestId("rc-reapply"));
      await ui.findByTestId("rc-diff");
      expect(JSON.parse(editor.value).parameters).toEqual({
        ...JSON.parse(DRAFT_A).parameters,
        ...JSON.parse(PUBLISHED_B.body).parameters,
      });
    });

    it("does not let a stale draft inherit the ETag a refresh loads", async () => {
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValueOnce(okAsync(UNPUBLISHED));
      const ui = mountPage();
      const editor = (await waitFor(() =>
        ui.getByTestId("rc-template-editor"),
      )) as HTMLTextAreaElement;
      fireEvent.input(editor, { target: { value: DRAFT_A } });
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValue(okAsync(PUBLISHED_B));
      fireEvent.click(ui.getByTestId("rc-refresh"));
      await waitFor(() => expect(ui.getByTestId("rc-etag").textContent).toBe("etag-v1"));
      expect(editor.value).toBe(DRAFT_A);
      fireEvent.click(ui.getByTestId("rc-publish"));
      await waitFor(() => expect(ui.getByRole("alert")).toBeTruthy());
      expect(rc.publishRemoteConfigTemplate).not.toHaveBeenCalled();
    });

    it("sends the draft's own base ETag, never the one a refresh loaded or a wildcard", async () => {
      const ui = mountPage();
      const editor = (await waitFor(() =>
        ui.getByTestId("rc-template-editor"),
      )) as HTMLTextAreaElement;
      fireEvent.input(editor, { target: { value: DRAFT_A } });
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValue(okAsync(PUBLISHED_B));
      fireEvent.click(ui.getByTestId("rc-refresh"));
      await waitFor(() => expect(ui.getByTestId("rc-etag").textContent).toBe("etag-v1"));
      fireEvent.click(ui.getByTestId("rc-publish"));
      await waitFor(() => expect(rc.publishRemoteConfigTemplate).toHaveBeenCalled());
      expect(sentIfMatch()).toEqual(["etag-fireemu-2"]);
    });

    const staleDraft = async () => {
      const ui = mountPage();
      const editor = (await ui.findByTestId("rc-template-editor")) as HTMLTextAreaElement;
      fireEvent.input(editor, { target: { value: SAMPLE.replace("Hello", "Local") } });
      vi.mocked(rc.publishRemoteConfigTemplate).mockReturnValueOnce(
        errAsync({ status: 412, message: "Stale template" }),
      );
      fireEvent.click(ui.getByTestId("rc-publish"));
      await ui.findByText("Stale template");
      return { ui, editor };
    };

    it("rebases only on explicit reapply and previews changes before conditional publish", async () => {
      const { ui, editor } = await staleDraft();
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValueOnce(okAsync(PUBLISHED_B));
      fireEvent.click(ui.getByTestId("rc-refresh"));
      await waitFor(() => expect(ui.getByTestId("rc-etag").textContent).toBe("etag-v1"));
      expect(ui.queryByTestId("rc-diff")).toBeNull();
      const latest = JSON.parse(SAMPLE.replace("Hello", "Remote"));
      latest.parameters.b = JSON.parse(PUBLISHED_B.body).parameters.b;
      latest.version.versionNumber = "4";
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValueOnce(
        okAsync({ status: 200, body: JSON.stringify(latest), etag: "etag-v4" }),
      );
      fireEvent.click(ui.getByTestId("rc-reapply"));
      const diff = await ui.findByTestId("rc-diff");
      expect(diff.textContent).toContain("Remote");
      expect(diff.textContent).toContain("Local");
      expect(sentIfMatch()).toEqual(["etag-fireemu-2"]);
      latest.parameters.welcome_text.defaultValue.value = "Local";
      expect(JSON.parse(editor.value)).toEqual(latest);
      fireEvent.click(ui.getByTestId("rc-publish"));
      await ui.findByText(/Published version 3/);
      expect(sentIfMatch()).toEqual(["etag-fireemu-2", "etag-v4"]);
      expect(JSON.parse(vi.mocked(rc.publishRemoteConfigTemplate).mock.calls[1]![1])).toEqual(
        latest,
      );
      expect(ui.queryByTestId("rc-diff")).toBeNull();
    });

    it.each([null, "*"])("keeps the draft and original precondition for ETag %s", async (etag) => {
      const { ui, editor } = await staleDraft();
      const original = editor.value;
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValueOnce(okAsync({ ...PUBLISHED_B, etag }));
      fireEvent.click(ui.getByTestId("rc-reapply"));
      await ui.findByText(/concrete ETag/);
      expect(editor.value).toBe(original);
      expect(ui.queryByTestId("rc-diff")).toBeNull();
      fireEvent.click(ui.getByTestId("rc-publish"));
      await waitFor(() => expect(sentIfMatch()).toEqual(["etag-fireemu-2", "etag-fireemu-2"]));
    });

    it("rechecks unpublished state before each validation and first publish", async () => {
      vi.mocked(rc.getRemoteConfigTemplate).mockReturnValue(okAsync(UNPUBLISHED));
      const ui = mountPage();
      fireEvent.input(await ui.findByTestId("rc-template-editor"), { target: { value: DRAFT_A } });
      fireEvent.click(ui.getByTestId("rc-validate"));
      await waitFor(() =>
        expect(rc.validateRemoteConfigTemplate).toHaveBeenCalledWith("demo-rc", DRAFT_A, "*"),
      );
      expect(rc.getRemoteConfigTemplate).toHaveBeenCalledTimes(2);
      fireEvent.click(ui.getByTestId("rc-publish"));
      await ui.findByText(/Published version 3/);
      expect(rc.getRemoteConfigTemplate).toHaveBeenCalledTimes(4);
      expect(sentIfMatch()).toEqual(["*"]);
    });

    it("clears force on discard and successful publish", async () => {
      const ui = mountPage();
      const editor = await ui.findByTestId("rc-template-editor");
      const force = ui.getByRole("checkbox") as HTMLInputElement;
      fireEvent.input(editor, { target: { value: DRAFT_A } });
      fireEvent.click(force);
      fireEvent.click(ui.getByTestId("rc-discard-draft"));
      expect(force.checked).toBe(false);
      fireEvent.input(editor, { target: { value: DRAFT_A } });
      fireEvent.click(force);
      fireEvent.click(ui.getByTestId("rc-publish"));
      await ui.findByText(/Published version 3/);
      expect(sentIfMatch()).toEqual(["*"]);
      expect(force.checked).toBe(false);
    });

    it("reapplies after validation conflicts, merging conditions by name and values atomically", async () => {
      const condition = (name: string, expression: string) => ({ name, expression });
      const template = (value: object, conditions: object[]) =>
        JSON.stringify({
          parameters: { flag: { defaultValue: value, conditionalValues: { a: value } } },
          conditions,
        });
      const a = condition("a", "old");
      const b = condition("b", "old");
      const local = condition("a", "local");
      const remote = condition("b", "remote");
      const added = condition("c", "new");
      vi.mocked(rc.getRemoteConfigTemplate)
        .mockReturnValueOnce(
          okAsync({ status: 200, body: template({ value: "a" }, [a, b]), etag: "v1" }),
        )
        .mockReturnValueOnce(
          okAsync({
            status: 200,
            body: template({ useInAppDefault: true }, [a, remote, added]),
            etag: "v2",
          }),
        );
      vi.mocked(rc.validateRemoteConfigTemplate).mockReturnValueOnce(
        errAsync({ status: 412, message: "Stale" }),
      );
      const ui = mountPage();
      const editor = (await ui.findByTestId("rc-template-editor")) as HTMLTextAreaElement;
      fireEvent.input(editor, { target: { value: template({ value: "x" }, [local, b]) } });
      fireEvent.click(ui.getByTestId("rc-validate"));
      const reapply = await ui.findByTestId("rc-reapply");
      const force = ui.getByRole("checkbox") as HTMLInputElement;
      fireEvent.click(force);
      fireEvent.click(reapply);
      const diff = await ui.findByRole("region", { name: /Draft changes against v2/ });
      expect(diff.tabIndex).toBe(0);
      const heading = ui.getByRole("heading", { name: /Draft changes against v2/ });
      expect(heading.tabIndex).toBe(-1);
      expect(document.activeElement).toBe(heading);
      expect(ui.getByText(/Draft reapplied/).closest('[role="status"]')).toBeTruthy();
      expect(force.checked).toBe(false);
      expect(JSON.parse(editor.value)).toEqual(
        JSON.parse(template({ value: "x" }, [local, remote, added])),
      );
    });

    it("keeps edits made during publish and uses the returned ETag next", async () => {
      let finish!: () => void;
      const pending = new Promise<void>((resolve) => {
        finish = resolve;
      });
      vi.mocked(rc.publishRemoteConfigTemplate).mockReturnValueOnce(
        ResultAsync.fromSafePromise(
          pending.then(() => ({ status: 200, body: DRAFT_A, etag: "v3" })),
        ),
      );
      const ui = mountPage();
      const editor = (await ui.findByTestId("rc-template-editor")) as HTMLTextAreaElement;
      fireEvent.input(editor, { target: { value: DRAFT_A } });
      const force = ui.getByRole("checkbox") as HTMLInputElement;
      fireEvent.click(force);
      fireEvent.click(ui.getByTestId("rc-publish"));
      await waitFor(() => expect(sentIfMatch()).toEqual(["*"]));
      const updated = DRAFT_A.replace("local", "edited");
      fireEvent.input(editor, { target: { value: updated } });
      finish();
      await ui.findByText(/Published version/);
      expect(editor.value).toBe(updated);
      expect(force.checked).toBe(false);
      fireEvent.click(ui.getByTestId("rc-publish"));
      await waitFor(() =>
        expect(rc.publishRemoteConfigTemplate).toHaveBeenLastCalledWith("demo-rc", updated, "v3"),
      );
    });
  });
});
