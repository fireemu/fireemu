// Runs gRPC cases against one Pub/Sub server and writes what it answered (status, message, response bytes).
//
//   node tools/pubsub-grpc-oracle/oracle.mjs <ref|femu> <binary> <config.json> <cases.json> <out.json>
//
// The reference's conformance tree provides @grpc/grpc-js and protobufjs (FEMU_REFERENCE_DIR, default
// ~/work/firebase-emulator). Requests are encoded with protobufjs from `request` (or taken from `requestHex` as is);
// responses are kept as hex, so a comparison is byte for byte. In a request, an array holding the string
// "${ackIds:<case>}" gets the ack ids of that earlier Pull case in its place.

import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync, writeFileSync, openSync, existsSync } from "node:fs";
import net from "node:net";
import { tmpdir, homedir } from "node:os";
import { join } from "node:path";

const reference = process.env.FEMU_REFERENCE_DIR ?? join(homedir(), "work", "firebase-emulator");
const conformance = join(reference, "conformance");
const require = createRequire(join(conformance, "package.json"));
const grpc = require("@grpc/grpc-js");
const protobuf = require("protobufjs");

export function loadRoot() {
  const includes = [
    join(conformance, "node_modules", "@google-cloud", "pubsub", "build", "protos"),
    join(conformance, "node_modules", "google-gax", "build", "protos"),
  ];
  const root = new protobuf.Root();
  root.resolvePath = (_origin, target) => {
    for (const dir of includes) {
      const candidate = join(dir, target);
      if (existsSync(candidate)) return candidate;
    }
    return target;
  };
  root.loadSync("google/pubsub/v1/pubsub.proto", { keepCase: true });
  root.resolveAll();
  return root;
}

const freePort = () =>
  new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitForPort(port, child) {
  const deadline = Date.now() + 60000;
  for (;;) {
    if (child.exitCode !== null) throw new Error("server exited before listening");
    const open = await new Promise((resolve) => {
      const socket = net.connect(port, "127.0.0.1", () => {
        socket.end();
        resolve(true);
      });
      socket.on("error", () => resolve(false));
    });
    if (open) return;
    if (Date.now() > deadline) throw new Error("server did not start");
    await sleep(100);
  }
}

function substitute(value, ackIds) {
  if (Array.isArray(value)) {
    const out = [];
    for (const item of value) {
      const m = typeof item === "string" ? /^\$\{ackIds:(.+)\}$/.exec(item) : null;
      if (m) out.push(...(ackIds.get(m[1]) ?? []));
      else out.push(substitute(item, ackIds));
    }
    return out;
  }
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = substitute(v, ackIds);
    return out;
  }
  return value;
}

export async function runCases(root, port, cases) {
  const client = new grpc.Client(`127.0.0.1:${port}`, grpc.credentials.createInsecure());
  const ackIds = new Map();
  const results = [];
  for (const c of cases) {
    const [service, method] = c.method.split("/");
    const svc = root.lookupService(`google.pubsub.v1.${service}`);
    const rpc = svc.methods[method] ?? svc.methods.GetTopic ?? svc.methods.GetSubscription;
    const requestType = root.lookupType(rpc.requestType);
    const responseType = root.lookupType(rpc.responseType);
    let bytes;
    if (c.requestHex !== undefined) {
      bytes = Buffer.from(c.requestHex, "hex");
    } else {
      const object = substitute(c.request ?? {}, ackIds);
      bytes = Buffer.from(requestType.encode(requestType.fromObject(object)).finish());
    }
    const path = c.path ?? `/google.pubsub.v1.${service}/${method}`;
    const metadata = new grpc.Metadata();
    for (const value of c.authorization ?? []) metadata.add("authorization", value);
    if (c.apiKey) metadata.add("x-goog-api-key", c.apiKey);
    const answer = await new Promise((resolve) => {
      client.makeUnaryRequest(
        path,
        (b) => b,
        (b) => b,
        bytes,
        metadata,
        { deadline: Date.now() + (c.deadlineMs ?? 10000) },
        (error, response) => {
          if (error) resolve({ code: error.code, details: error.details, response: null });
          else resolve({ code: 0, details: "", response: Buffer.from(response).toString("hex") });
        },
      );
    });
    if (answer.response !== null && method === "Pull") {
      const decoded = responseType.decode(Buffer.from(answer.response, "hex"));
      ackIds.set(c.name, (decoded.received_messages ?? []).map((m) => m.ack_id));
    }
    results.push({ name: c.name, path, authorization: c.authorization ?? [], sent: bytes.toString("hex"), ...answer });
  }
  client.close();
  return results;
}

export async function withServer(kind, binary, config, body) {
  const port = await freePort();
  const work = mkdtempSync(join(tmpdir(), "ps-grpc-oracle-"));
  const args =
    kind === "ref"
      ? ["up", "--config", config, "--only", "pubsub", "--pubsub-port", String(port), "--ui-port", "0", "--hub-port",
         "0", "--logging-port", "0", "--log-verbosity", "quiet"]
      : ["up", "--config", config, "--only", "pubsub", "--pubsub-port", String(port)];
  const child = spawn(binary, args, { cwd: work, stdio: ["pipe", "ignore", openSync(join(work, "stderr.txt"), "w")] });
  try {
    await waitForPort(port, child);
    return await body(port);
  } finally {
    child.stdin.end();
    child.kill("SIGTERM");
    const exited = new Promise((resolve) => child.once("exit", resolve));
    const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
    await exited;
    clearTimeout(timer);
  }
}

if (process.argv[1] && process.argv[1].endsWith("oracle.mjs")) {
  const [kind, binary, config, casesPath, outPath] = process.argv.slice(2);
  const cases = JSON.parse(readFileSync(casesPath, "utf8"));
  const root = loadRoot();
  const results = await withServer(kind, binary, config, (port) => runCases(root, port, cases));
  writeFileSync(outPath, JSON.stringify(results, null, 1));
}
