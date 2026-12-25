import { cleanup, render } from "@solidjs/testing-library";
import { okAsync } from "neverthrow";
import { afterEach, expect, it, vi } from "vitest";
import * as api from "../api/appcheck";
import { appState } from "../state";
import AppCheck from "./AppCheck";

const initialConfig = appState.config();

afterEach(() => {
  appState.setConfig(initialConfig);
  cleanup();
  vi.restoreAllMocks();
});

it("shows the disabled notice without requesting observations", async () => {
  appState.setConfig({ ...appState.config(), appCheckEnabled: false });
  vi.spyOn(api, "appCheckSummary").mockReturnValue(
    okAsync({ enabled: false, apps: [], modes: [], kid: null }),
  );
  const observations = vi.spyOn(api, "appCheckObservations");
  const ui = render(() => <AppCheck />);
  await ui.findByTestId("appcheck-disabled");
  expect(observations).not.toHaveBeenCalled();
});

it("requests observations for the active session when enabled", async () => {
  vi.spyOn(api, "appCheckSummary").mockReturnValue(
    okAsync({ enabled: true, apps: [], modes: [], kid: null }),
  );
  const observations = vi.spyOn(api, "appCheckObservations").mockReturnValue(
    okAsync({
      session: "default",
      project: appState.project(),
      policyGeneration: 1,
      counters: [],
      observations: [],
    }),
  );
  const ui = render(() => <AppCheck />);
  await ui.findByTestId("appcheck-refresh-observations");
  expect(observations).toHaveBeenCalledWith("default");
});
