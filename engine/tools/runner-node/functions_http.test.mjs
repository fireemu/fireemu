import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFile, mkdir, mkdtemp, readFile, rm, symlink, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";

const modules = process.env.FIREEMU_TEST_NODE_MODULES;
const rows = await readFile(new URL("../../verification/pict/functions-http.tsv", import.meta.url), "utf8");
function source(version, express) {
  return `
const handler = (req, res) => {
  if (req.path === "/log") {
    process.stderr.write("ordinary-worker-log\\n");
    return res.sendStatus(204);
  }
  if (req.path === "/crash") {
    process.stderr.write("before-crash-v${version}\\n");
    res.end("scheduled");
    setTimeout(() => { throw new Error("boom-async"); }, 20);
    return;
  }
  if (req.path === "/status") return res.set("X-Xhr", String(req.xhr)).sendStatus(204);
  if (req.path === "/proxy") return res.json([req.ip, req.protocol, req.get("host")]);
  res.locals.version = ${version};
  res.cookie("a", "one two").clearCookie("b").location("/next").vary("Accept").append("X-Test", "ok");
  res.jsonp([res.locals.version, !!req.hostname, !!req.ip, req.protocol, req.secure, req.xhr,
    req.is("json"), req.accepts("html", "json"), req.body.n, req.rawBody.length,
    ${express ? 'require("express").request.isPrototypeOf(req) && require("express").response.isPrototypeOf(res)' : 'true'}]);
};
exports.api = ${express ? 'require("firebase-functions/v2/https").onRequest(handler)' :
    'Object.assign(handler, { __endpoint: { platform: "gcfv2", httpsTrigger: {} } })'};`;
}

for (const row of rows.trim().split("\n").slice(1)) {
  const [count, sdk, isolation] = row.split("\t");
  const express = sdk === "yes";
  test(row, { skip: express && !modules && "Set FIREEMU_TEST_NODE_MODULES for Express" }, async () => {
    const root = await mkdtemp(join(tmpdir(), "functions-http-"));
    try {
      const bin = join(root, "fireemu");
      await copyFile(new URL("../../build/femu_cli", import.meta.url), bin);
      await mkdir(join(root, "runner-node"));
      for (const [name, path] of [["index", "../../../tools/runner-node/index.mjs"], ["femu_runner", "./femu_runner.mjs"]]) {
        await symlink(new URL(path, import.meta.url), join(root, "runner-node", name + ".mjs"));
      }
      const functions = [];
      for (const name of ["api", "jobs"].slice(0, Number(count))) {
        functions.push({ source: name, ignore: ["*.log"], codebase: name, runtime: "nodejs22" });
        await mkdir(join(root, name));
        await writeFile(join(root, name, "package.json"), '{"main":"index.js"}');
        if (express) await symlink(resolve(modules), join(root, name, "node_modules"));
        await writeFile(join(root, name, "index.js"), source(1, express).replace("exports.api", "exports." + name));
      }
      await writeFile(join(root, "firebase.json"), JSON.stringify({ functions }));
      await writeFile(join(root, "settings.json"), JSON.stringify({ schemaVersion: 1, functions: { isolation } }));
      const command = isolation === "function" ? "exec" : "up";
      const strict = count === "2";
      const child = spawn(bin, [command, "--profile", strict ? "strict" : "emulator", "--project", "demo-http", "--only", "functions", "--owner-stdin",
        "--config", "settings.json", "--firebase-json", "firebase.json", "--ready-file", "ready.json",
        "--http-port", "0", "--functions-port", "0", "--tasks-port", "0", "--eventarc-port", "0", "--ui-port", "auto", "--hub-port", "auto", "--logging-port", "0",
        ...(command === "exec" ? ["--", process.execPath, "-e", "setTimeout(() => process.exit(1), 30000)"] : [])],
        { cwd: root, env: { PATH: process.env.PATH, HOME: root, TMPDIR: root } });
      let log = "", stderr = "";
      child.stderr.on("data", data => { stderr += data; });
      for (const stream of [child.stdout, child.stderr]) stream.on("data", data => { log += data; });
      const closed = new Promise(resolve => child.once("close", resolve));
      try {
        let ready;
        for (let i = 0; i < 200 && child.exitCode === null && !ready; i++) {
          await delay(50);
          ready = await readFile(join(root, "ready.json"), "utf8").catch(() => null);
        }
        assert.ok(ready, log);
        const info = JSON.parse(ready);
        const url = "http://" + info.environment.FIREEMU_FUNCTIONS_HOST + "/demo-http/us-central1/api";
        const status = await fetch(url + "/status");
        assert.equal(status.status, 204);
        assert.equal(status.headers.get("x-xhr"), "false");
        assert.equal(await status.text(), "");
        if (express) {
          const headers = { "X-Forwarded-For": "192.0.2.7", "X-Forwarded-Proto": "https" };
          for (const extra of [{}, { "If-None-Match": "*" }]) {
            const response = await fetch(url + "/proxy", { headers: { ...headers, ...extra } });
            assert.equal(response.status, 200);
            assert.equal(response.headers.get("etag"), null);
            assert.deepEqual(await response.json(), [strict ? "127.0.0.1" : "192.0.2.7", strict ? "http" : "https", new URL(url).host]);
          }
        }
        async function current() {
          const r = await fetch(url + "?callback=cb", { method: "POST", body: '{"n":3}',
            headers: { "Content-Type": "application/json", Accept: "application/json", "X-Requested-With": "XMLHttpRequest" } });
          const body = await r.text();
          assert.equal(r.status, 200, body);
          assert.equal(r.headers.get("location"), "/next");
          assert.equal(r.headers.get("x-test"), "ok");
          assert.match(r.headers.get("vary"), /Accept/);
          assert.match(r.headers.get("set-cookie"), /a=one%20two.*b=;.*Expires=/i);
          const [version, ...values] = JSON.parse(body.match(/cb\((.*)\);/)[1]);
          assert.deepEqual(values, [true, true, "http", false, true, "json", "json", 3, 7, true]);
          return version;
        }
        assert.equal(await current(), 1);
        if (count === "1") {
          const file = join(root, "api/index.js");
          for (const version of [2, 3]) {
            await writeFile(file, source(version, express));
            const start = Date.now();
            while (await current() !== version) {
              assert.ok(Date.now() - start < 2000, log);
              await delay(50);
            }
            const logs = new URL("/v1/sessions/default/functions/logs", info.controlUrl);
            const warnings = () => stderr.match(/^warning: functions\[api\]: Node reload rejected: .* \(previous generation continues serving\)$/gm) ?? [];
            for (const suffix of version === 2 ? ["", " "] : [""]) {
              const readLogs = async () => (await fetch(logs, { headers: { Authorization: "Bearer " + info.controlToken } })).text();
              const refusals = text => (text.match(/reload refused/g) ?? []).length;
              const before = refusals(await readLogs());
              await writeFile(file, "exports.api = (" + suffix);
              for (let i = 0; i < 40 && (refusals(await readLogs()) === before || warnings().length < version - 1); i++) {
                await delay(50);
              }
              assert.ok(refusals(await readLogs()) > before);
              assert.equal(warnings().length, version - 1, stderr);
              assert.equal(await current(), version);
            }
          }
          if (!express && isolation === "codebase") {
            await writeFile(file, source(4, false));
            for (let i = 0; i < 60 && await current() !== 4; ++i) await delay(50);
            assert.equal(await current(), 4);
            const logs = new URL("/v1/sessions/default/functions/logs", info.controlUrl);
            const readLogs = async () => (await fetch(logs, { headers: { Authorization: "Bearer " + info.controlToken } })).text();
            const restartPaused = async () => (await (await fetch(new URL("/v1/sessions/default/functions", info.controlUrl),
              { headers: { Authorization: "Bearer " + info.controlToken } })).json()).restartPaused;
            assert.equal((await fetch(url + "/log")).status, 204);
            for (let i = 0; i < 40 && !(await readLogs()).includes("ordinary-worker-log"); i++) await delay(50);
            assert.match(await readLogs(), /ordinary-worker-log/);
            assert.doesNotMatch(stderr, /ordinary-worker-log/);
            const env = join(root, "api", ".env");
            const future = join(root, "api", "future.txt");
            await writeFile(env, "VALUE=one\n");
            await writeFile(future, "future");
            await utimes(future, 2100000000, 2100000000);
            for (const edit of ["env", "delete", "source", null]) {
              for (let crash = 0; crash < 6; crash++) {
                const exits = () => (stderr.match(/Functions runner exited with status/g) ?? []).length;
                const before = exits();
                const start = stderr.length;
                assert.equal(await (await fetch(url + "/crash")).text(), "scheduled");
                for (let i = 0; i < 100 && exits() === before; ++i) await delay(50);
                assert.equal(exits(), before + 1, stderr.slice(-1500));
                const crashLog = stderr.slice(start);
                assert.match(crashLog, /boom-async/);
                assert.equal((crashLog.match(/^before-crash-v[45]$/gm) ?? []).length, 1, crashLog);
              }
              await writeFile(join(root, "api", "worker.log"), String(edit));
              await delay(1100);
              assert.match(stderr, /warning: Functions runner exceeded/);
              assert.equal(await restartPaused(), true);
              const paused = await fetch(url);
              assert.equal(paused.status, 503);
              assert.match(await paused.text(), /waiting for restart/);
              if (edit === "env") await writeFile(env, "VALUE=updated\n");
              if (edit === "delete") await rm(future);
              if (edit === "source") await writeFile(file, source(5, false));
              const deadline = Date.now() + (edit ? 5000 : 35000);
              while ((await fetch(url + "/status")).status === 503) {
                assert.ok(Date.now() < deadline, stderr.slice(-1500));
                await delay(200);
              }
              assert.equal(await current(), edit === "env" || edit === "delete" ? 4 : 5);
              assert.equal(await restartPaused(), false);
              assert.match(await readLogs(), /before-crash-v4/);
              assert.match(await readLogs(), /boom-async/);
              assert.match(await readLogs(), /Functions runner exited with status/);
            }
          }
        }
      } finally {
        child.stdin.end();
        await closed;
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
}

const urlRows = await readFile(new URL("../../verification/pict/runner-url.tsv", import.meta.url), "utf8");
for (const generation of ["1", "2"]) {
  test(`gen${generation} function-relative URLs through Hosting and direct requests`, async (t) => {
    const root = await mkdtemp(join(tmpdir(), "functions-url-"));
    t.after(() => rm(root, { recursive: true, force: true }));
    await mkdir(join(root, "public"));
    await mkdir(join(root, "functions"));
    await writeFile(join(root, "functions/package.json"), '{"main":"index.js"}');
    await writeFile(join(root, "functions/index.js"), `
      exports.echo = Object.assign((req, res) => {
        if (req.url === "/dir") {
          res.writeHead(301, { location: req.originalUrl + "/" });
          return res.end();
        }
        res.end(JSON.stringify([req.url, req.originalUrl, req.headers.host, req.headers["x-forwarded-host"]]));
      }, { __endpoint: { platform: "gcfv${generation}", httpsTrigger: {} } });
    `);
    await writeFile(join(root, "firebase.json"), JSON.stringify({
      hosting: { public: "public", rewrites: [{ source: "**", function: "echo" }] },
    }));
    const bin = new URL("../../build/femu_cli", import.meta.url).pathname;
    const child = spawn(bin, ["up", "--only", "hosting,functions", "--project", "demo-http",
      "--firebase-json", "firebase.json", "--functions", "functions", "--owner-stdin",
      "--runner-script", new URL("./femu_runner.mjs", import.meta.url).pathname,
      "--hosting-port", "0", "--functions-port", "0", "--http-port", "0", "--ui-port", "auto",
      "--hub-port", "auto", "--logging-port", "0", "--ready-file", "ready.json"],
      { cwd: root, env: { PATH: process.env.PATH, HOME: root, TMPDIR: root } });
    const closed = new Promise(resolve => child.once("close", resolve));
    let log = "";
    for (const stream of [child.stdout, child.stderr]) stream.on("data", data => { log += data; });
    try {
      let ready;
      for (let i = 0; i < 200 && child.exitCode === null && !ready; i++) {
        await delay(50);
        ready = await readFile(join(root, "ready.json"), "utf8").catch(() => null);
      }
      assert.ok(ready, log);
      const { environment } = JSON.parse(ready);
      for (const row of urlRows.trim().split(/\r?\n/).slice(1)) {
        const [gen, ingress, kind] = row.split("\t");
        if (gen !== generation) continue;
        const path = { root: "", nested: "/web/child", query: "/web?q=%2F&q=b", redirect: "/dir" }[kind];
        const host = ingress === "hosting" ? environment.FIREEMU_HOSTING_HOST
          : environment.FIREEMU_FUNCTIONS_HOST + "/demo-http/us-central1/echo";
        const response = await fetch("http://" + host + path, { redirect: "manual" });
        if (kind === "redirect") {
          assert.equal(response.status, 301, row);
          assert.equal(response.headers.get("location"), "/dir/", row);
        } else {
          assert.equal(response.status, 200, row);
          assert.deepEqual(await response.json(), [
            path || "/", path || "/", environment.FIREEMU_FUNCTIONS_HOST,
            ingress === "hosting" ? environment.FIREEMU_HOSTING_HOST : null,
          ], row);
        }
      }
    } finally {
      child.stdin.end();
      await closed;
    }
  });
}
