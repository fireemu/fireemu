import "./record/isolation.mjs";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { LOCAL_RUN, materializeLocal, startFireemu, stop } from "./local.mjs";
import { PROJECT, functionOfRole } from "./plan.mjs";

const binary = process.env.FIREEMU_BIN;
const python = process.env.FIREEMU_ADMIN_PYTHON;
for (const profile of ["strict", "emulator"]) {
  test(`Admin enqueue and delete (${profile})`, { skip: !binary }, async (t) => {
    const root = mkdtempSync(join(tmpdir(), "admin-queue-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const { child, tasksHost } = await startFireemu({
      binary: resolve(binary),
      profile,
      root,
      firebaseJson: materializeLocal(root),
      productionExact: true,
    });
    try {
      const env = {
        PATH: process.env.PATH ?? "",
        HOME: root,
        TMPDIR: root,
        CLOUD_TASKS_EMULATOR_HOST: tasksHost,
        GCLOUD_PROJECT: PROJECT,
        QUEUE: functionOfRole(LOCAL_RUN, "tqdef"),
      };
      await t.test("Node", () => {
        execFileSync(
          process.execPath,
          [
            "--input-type=module",
            "-e",
            `
          import { initializeApp } from "firebase-admin/app";
          import { getFunctions } from "firebase-admin/functions";
          const queue = getFunctions(initializeApp({ projectId: process.env.GCLOUD_PROJECT })).taskQueue(process.env.QUEUE);
          for (const delayed of [true, false]) for (const named of [true, false]) {
            const id = "node-" + delayed;
            await queue.enqueue({ sample: true }, {
              ...(named && { id }),
              ...(delayed && { scheduleDelaySeconds: 120 }),
            });
            // Node enqueue returns void. Only pending tasks have deterministic deletion.
            if (named && delayed) await queue.delete(id);
          }
        `,
          ],
          { env, cwd: new URL(".", import.meta.url), timeout: 30000 },
        );
      });
      await t.test("Python", { skip: !python }, () => {
        execFileSync(
          python,
          [
            "-B",
            "-c",
            `
import os
from firebase_admin import functions, initialize_app
initialize_app(options={"projectId": os.environ["GCLOUD_PROJECT"]})
queue = functions.task_queue(os.environ["QUEUE"])
for delayed in (True, False):
    for named in (True, False):
        expected = f"python-{delayed}" if named else None
        options = functions.TaskOptions(task_id=expected, schedule_delay_seconds=120 if delayed else None)
        actual = queue.enqueue({"data": {"sample": True}}, options)
        assert actual and "/" not in actual and (not named or actual == expected), actual
        if delayed:
            queue.delete(actual)
        `,
          ],
          { env, timeout: 30000 },
        );
      });
    } finally {
      await stop(child);
    }
  });
}
