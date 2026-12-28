import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, waitFor } from "@solidjs/testing-library";
import { Route, Router } from "@solidjs/router";
import { okAsync } from "neverthrow";
import Firestore from "./Firestore";
import * as firestoreApi from "../api/firestore";
import * as firestoreQueryApi from "../api/firestoreQuery";
import * as controlApi from "../api/control";
import { appState } from "../state";

vi.mock("../api/firestore", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/firestore")>();
  return {
    ...actual,
    listCollectionIds: vi.fn(),
    listDocuments: vi.fn(),
    getDocument: vi.fn(),
    createDocument: vi.fn(),
    listDatabases: vi.fn(),
  };
});

vi.mock("../api/firestoreQuery", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/firestoreQuery")>();
  return {
    ...actual,
    loadMissingIndexes: vi.fn(),
    clearMissingIndexes: vi.fn(),
  };
});

vi.mock("../api/control", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/control")>();
  return {
    ...actual,
    sweepFirestoreTtl: vi.fn(),
    expireFirestoreListeners: vi.fn(),
  };
});

vi.mock("../api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/client")>()),
  subscribe: vi.fn(() => () => {}),
}));

const mountAt = (path: string) => {
  window.history.replaceState(null, "", path);
  return render(() => (
    <Router>
      <Route path="/firestore/*path" component={Firestore} />
    </Router>
  ));
};

beforeEach(() => {
  vi.clearAllMocks();
  appState.setSession("default");
  appState.setSessions([{ name: "default", project: "demo-app" }]);
  appState.setConfig({
    ...appState.config(),
    project: "demo-app",
    firestoreMissingIndexesMode: "refuse",
    firestoreIndexesFile: "firestore.indexes.json",
  });
  vi.mocked(firestoreApi.listDatabases).mockReturnValue(okAsync(["(default)"]));
  vi.mocked(firestoreApi.listCollectionIds).mockReturnValue(okAsync({ collectionIds: ["notes"] }));
  vi.mocked(firestoreApi.listDocuments).mockReturnValue(okAsync({ documents: [] }));
  vi.mocked(firestoreApi.getDocument).mockReturnValue(
    okAsync({
      name: "projects/demo-app/databases/(default)/documents/notes/n1",
      fields: { title: { stringValue: "Hello" } },
      createTime: "2026-11-29T00:00:00Z",
      updateTime: "2026-11-29T00:00:00Z",
    }),
  );
  vi.mocked(firestoreQueryApi.loadMissingIndexes).mockReturnValue(
    okAsync({
      dropped: 0,
      truncated: false,
      missingIndexes: [
        {
          project: "demo-app",
          database: "(default)",
          name: "projects/demo-app/databases/(default)",
          message:
            "The query requires an index. You can create it here: https://console.firebase.google.com/v1/r/project/demo-app/firestore/indexes?create_composite=abc",
          index: {
            collectionGroup: "notes",
            queryScope: "COLLECTION",
            fields: [
              { fieldPath: "status", order: "ASCENDING" },
              { fieldPath: "createdAt", order: "DESCENDING" },
            ],
          },
        },
      ],
      indexesJson: {
        "projects/demo-app/databases/(default)": {
          indexes: [
            {
              collectionGroup: "notes",
              queryScope: "COLLECTION",
              fields: [
                { fieldPath: "status", order: "ASCENDING" },
                { fieldPath: "createdAt", order: "DESCENDING" },
              ],
            },
          ],
          fieldOverrides: [],
        },
      },
    }),
  );
  vi.mocked(controlApi.sweepFirestoreTtl).mockReturnValue(okAsync({ deletedDocumentCount: 0 }));
  vi.mocked(controlApi.expireFirestoreListeners).mockReturnValue(okAsync({ expired: 0 }));
});

describe("Firestore page dogfood fixes", () => {
  it("gives the document JSON editor an accessible name and links its editing hint", async () => {
    const view = mountAt("/firestore/notes/n1");
    await view.findByText(/Hello/);
    const editBtn = await view.findByTestId("document-edit");
    fireEvent.click(editBtn);
    const jsonModeBtn = await view.findByTestId("doc-edit-mode-json");
    fireEvent.click(jsonModeBtn);
    const editor = await view.findByRole("textbox", { name: "Document JSON" });
    expect(editor.getAttribute("aria-describedby")).toBe("document-json-editor-hint");
    expect(view.container.querySelector("#document-json-editor-hint")?.textContent).toBeTruthy();
  });

  it("shows the effective strict refuse mode, merge command, and puts local index JSON before the production error", async () => {
    const view = mountAt("/firestore");
    const panel = await view.findByTestId("firestore-missing-indexes-panel");
    const summary = panel.querySelector("summary")!;
    fireEvent.click(summary);
    await waitFor(() =>
      expect(view.getByTestId("firestore-missing-indexes-mode").textContent).toBe(
        "Strict (refuse)",
      ),
    );
    await view.findByText(/collectionGroup/);
    expect(view.getByTestId("firestore-missing-indexes-hint").textContent).not.toContain(
      "only in strict report mode",
    );
    expect(view.getByTestId("firestore-missing-indexes-merge").textContent).toContain(
      "fireemu up --write-missing-indexes",
    );
    expect(view.getByTestId("firestore-missing-indexes-merge").textContent).toContain(
      "firestore.indexes.json",
    );
    const text = panel.textContent ?? "";
    expect(text.indexOf('"collectionGroup": "notes"')).toBeGreaterThan(-1);
    expect(text.indexOf('"collectionGroup": "notes"')).toBeLessThan(
      text.indexOf("Production-shaped SDK error"),
    );
  });

  it("explains single-database replay scope in named database missing-index merge hint", async () => {
    const view = mountAt("/firestore?db=review-notes");
    const panel = await view.findByTestId("firestore-missing-indexes-panel");
    fireEvent.click(panel.querySelector("summary")!);
    const mergeBox = await view.findByTestId("firestore-missing-indexes-merge");
    expect(mergeBox.textContent).toContain("run queries only against review-notes");
    expect(mergeBox.textContent).toContain("multiple databases refuses to write");
    expect(mergeBox.textContent).toContain("review-notes.indexes.json");
  });

  it("preserves timestamp, reference, and large integer types across NewDocumentForm Fields->JSON switch and blocks switching on invalid input", async () => {
    vi.mocked(firestoreApi.createDocument).mockReturnValue(
      okAsync({
        name: "projects/demo-app/databases/(default)/documents/notes/doc-1",
        fields: {},
      }),
    );
    const view = mountAt("/firestore/notes");
    const addBtn = await view.findByTestId("add-document");
    fireEvent.click(addBtn);
    await view.findByTestId("new-document");

    // Enter an invalid timestamp first and verify switching to JSON stays in Fields mode with an error
    const addFieldBtn = view.getByTestId("add-field");
    fireEvent.click(addFieldBtn);
    fireEvent.click(addFieldBtn);
    fireEvent.click(addFieldBtn);

    const rows = view.getByTestId("new-document").querySelectorAll("tbody tr");
    const rowControls = (idx: number) => {
      const row = rows[idx];
      if (!row) throw new Error(`missing field row ${idx}`);
      const inputs = row.querySelectorAll<HTMLInputElement>("input");
      const name = inputs[0];
      const value = inputs[1];
      const select = row.querySelector<HTMLSelectElement>("select");
      if (!name || !value || !select) throw new Error(`missing controls in field row ${idx}`);
      return { name, type: select, value };
    };

    fireEvent.input(rowControls(0).name, { target: { value: "createdAt" } });
    fireEvent.change(rowControls(0).type, { target: { value: "timestamp" } });
    fireEvent.input(rowControls(0).value, { target: { value: "not-a-timestamp" } });

    fireEvent.click(view.getByTestId("new-doc-mode-json"));
    expect(view.queryByTestId("new-doc-json")).toBeNull();
    expect(view.getByTestId("new-document").textContent).toContain("createdAt");

    // Fix timestamp and populate reference, large integer, and a text field
    fireEvent.input(rowControls(0).value, { target: { value: "2026-01-31T23:59:00Z" } });
    fireEvent.input(rowControls(1).name, { target: { value: "author" } });
    fireEvent.change(rowControls(1).type, { target: { value: "reference" } });
    fireEvent.input(rowControls(1).value, { target: { value: "users/u1" } });

    fireEvent.input(rowControls(2).name, { target: { value: "bigId" } });
    fireEvent.change(rowControls(2).type, { target: { value: "number" } });
    fireEvent.input(rowControls(2).value, { target: { value: "9007199254740993" } });

    fireEvent.input(rowControls(3).name, { target: { value: "note" } });
    fireEvent.input(rowControls(3).value, { target: { value: "before" } });

    fireEvent.click(view.getByTestId("new-doc-mode-json"));
    const jsonArea = (await view.findByTestId("new-doc-json")) as HTMLTextAreaElement;
    const edited = JSON.parse(jsonArea.value);
    edited.note = "after";
    fireEvent.input(jsonArea, { target: { value: JSON.stringify(edited, null, 2) } });

    fireEvent.click(view.getByTestId("new-document-save"));
    await waitFor(() => expect(firestoreApi.createDocument).toHaveBeenCalledTimes(1));

    const firstCall = vi.mocked(firestoreApi.createDocument).mock.calls[0];
    expect(firstCall).toBeDefined();
    const [, , , submittedFields] = firstCall!;
    expect(submittedFields.createdAt).toEqual({ timestampValue: "2026-01-31T23:59:00Z" });
    expect(submittedFields.author).toEqual({
      referenceValue: "projects/demo-app/databases/(default)/documents/users/u1",
    });
    expect(submittedFields.bigId).toEqual({ integerValue: "9007199254740993" });
    expect(submittedFields.note).toEqual({ stringValue: "after" });
  });
});

it.each([{ stringValue: '"quoted"' + "x".repeat(150) }, { integerValue: "9007199254740993" }])(
  "copies and immediately filters the full value %o",
  async (value) => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    vi.mocked(firestoreApi.getDocument).mockReturnValue(
      okAsync({
        name: "projects/demo-app/databases/(default)/documents/notes/n1",
        fields: { title: value },
      }),
    );
    const view = mountAt("/firestore/notes/n1");
    fireEvent.click(await view.findByLabelText("Copy title"));
    expect(writeText).toHaveBeenCalledWith(Object.values(value)[0]);
    fireEvent.click(view.getByLabelText("Query title"));
    const filter = await view.findByTestId("query-filter-0");
    expect(Array.from(filter.querySelectorAll("input"), (i) => i.value)).toEqual([
      "title",
      Object.values(value)[0],
    ]);
  },
);

afterEach(() => vi.unstubAllGlobals());

it("copies a null value as JSON null", async () => {
  const writeText = vi.fn().mockResolvedValue(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  vi.mocked(firestoreApi.getDocument).mockReturnValue(
    okAsync({
      name: "projects/demo-app/databases/(default)/documents/notes/n1",
      fields: { title: { nullValue: null } },
    }),
  );
  const view = mountAt("/firestore/notes/n1");
  fireEvent.click(await view.findByLabelText("Copy title"));
  expect(writeText).toHaveBeenCalledWith("null");
});
