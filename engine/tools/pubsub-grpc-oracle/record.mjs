// Records the reference's answers to the Pub/Sub gRPC unary cases into test/data/pubsub/grpc-oracle.json.
//
//   node tools/pubsub-grpc-oracle/record.mjs [<reference fireemu binary>]
//   node tools/pubsub-grpc-oracle/record.mjs --compare build/femu_cli
//
// The default binary is ~/work/firebase-emulator/target/debug/fireemu. Every set runs on a fresh server with a frozen
// clock at 2026-01-02T03:04:05Z and the default seed, so the answers (message ids, ack ids, publish times) are
// deterministic. test_ps_7_grpc_oracle (test/test_ps_7.inc) replays each set's request bytes against
// femu_ps_grpc_unary and compares status, message and response bytes.

import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { loadRoot, runCases, withServer } from "./oracle.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..", "..");
const target = join(repo, "test", "data", "pubsub", "grpc-oracle.json");
const CLOCK = "2026-01-02T03:04:05Z";
const TOKEN = "s3cret-token"; // a fixture value, not a secret

const P = "projects/demo-app";
const T = (id) => `${P}/topics/${id}`;
const S = (id) => `${P}/subscriptions/${id}`;
const N = (id) => `${P}/snapshots/${id}`;
const hex = (s) => Buffer.from(s, "utf8").toString("hex");

const mainCases = [
  // Topics.
  { name: "createTopic", method: "Publisher/CreateTopic", request: { name: T("orders"), labels: { team: "a" } } },
  { name: "createTopicDup", method: "Publisher/CreateTopic", request: { name: T("orders") } },
  { name: "createTopicShort", method: "Publisher/CreateTopic", request: { name: T("ab") } },
  { name: "createTopicBadProject", method: "Publisher/CreateTopic", request: { name: "projects//topics/abc" } },
  { name: "createTopicEmpty", method: "Publisher/CreateTopic", request: {} },
  { name: "createTopicGoog", method: "Publisher/CreateTopic", request: { name: T("goog-topic") } },
  {
    name: "createTopicOptions",
    method: "Publisher/CreateTopic",
    request: {
      name: T("archive"),
      message_retention_duration: { seconds: 3600 },
      message_storage_policy: { allowed_persistence_regions: ["us-east1", "us-east1"], enforce_in_transit: true },
      kms_key_name: "projects/demo-app/locations/us/keyRings/r/cryptoKeys/k",
      tags: { "demo-app/env": "prod" },
    },
  },
  { name: "createTopicRetentionShort", method: "Publisher/CreateTopic", request: { name: T("short-ret"), message_retention_duration: { seconds: 60 } } },
  { name: "createTopicBadLabel", method: "Publisher/CreateTopic", request: { name: T("labelled"), labels: { "Bad Key": "v" } } },
  { name: "createTopicSchema", method: "Publisher/CreateTopic", request: { name: T("schema-topic"), schema_settings: { schema: `${P}/schemas/s` } } },
  { name: "createTopicPzs", method: "Publisher/CreateTopic", request: { name: T("pzs-topic"), satisfies_pzs: true } },
  { name: "createDeadLetterTopic", method: "Publisher/CreateTopic", request: { name: T("dead") } },
  { name: "getTopic", method: "Publisher/GetTopic", request: { topic: T("orders") } },
  { name: "getTopicOptions", method: "Publisher/GetTopic", request: { topic: T("archive") } },
  { name: "getTopicMissing", method: "Publisher/GetTopic", request: { topic: T("missing") } },
  { name: "getTopicBadName", method: "Publisher/GetTopic", request: { topic: "topics/orders" } },
  { name: "updateTopicLabels", method: "Publisher/UpdateTopic", request: { topic: { name: T("orders"), labels: { team: "b" } }, update_mask: { paths: ["labels"] } } },
  { name: "updateTopicRetention", method: "Publisher/UpdateTopic", request: { topic: { name: T("orders"), message_retention_duration: { seconds: 7200 } }, update_mask: { paths: ["message_retention_duration"] } } },
  { name: "updateTopicInTransit", method: "Publisher/UpdateTopic", request: { topic: { name: T("orders"), message_storage_policy: { allowed_persistence_regions: ["us-east1"], enforce_in_transit: true } }, update_mask: { paths: ["message_storage_policy.enforce_in_transit"] } } },
  { name: "updateTopicRegions", method: "Publisher/UpdateTopic", request: { topic: { name: T("orders"), message_storage_policy: { allowed_persistence_regions: ["us-east1", "europe-west1"] } }, update_mask: { paths: ["message_storage_policy.allowed_persistence_regions"] } } },
  { name: "updateTopicNoMask", method: "Publisher/UpdateTopic", request: { topic: { name: T("orders") } } },
  { name: "updateTopicNoTopic", method: "Publisher/UpdateTopic", request: { update_mask: { paths: ["labels"] } } },
  { name: "updateTopicBadPath", method: "Publisher/UpdateTopic", request: { topic: { name: T("orders") }, update_mask: { paths: ["name"] } } },
  { name: "updateTopicMissing", method: "Publisher/UpdateTopic", request: { topic: { name: T("missing") }, update_mask: { paths: ["labels"] } } },
  { name: "listTopics", method: "Publisher/ListTopics", request: { project: P } },
  { name: "listTopicsPage", method: "Publisher/ListTopics", request: { project: P, page_size: 2 } },
  { name: "listTopicsBadToken", method: "Publisher/ListTopics", request: { project: P, page_token: "nonsense" } },
  { name: "listTopicsNegative", method: "Publisher/ListTopics", request: { project: P, page_size: -1 } },
  { name: "listTopicsBadProject", method: "Publisher/ListTopics", request: { project: "demo-app" } },
  { name: "listTopicsOther", method: "Publisher/ListTopics", request: { project: "projects/other-app" } },

  // Subscriptions.
  { name: "createSub", method: "Subscriber/CreateSubscription", request: { name: S("orders-sub"), topic: T("orders"), ack_deadline_seconds: 20, labels: { a: "1" } } },
  { name: "createSubDup", method: "Subscriber/CreateSubscription", request: { name: S("orders-sub"), topic: T("orders") } },
  { name: "createSubMissingTopic", method: "Subscriber/CreateSubscription", request: { name: S("lost-sub"), topic: T("missing") } },
  { name: "createSubNoTopic", method: "Subscriber/CreateSubscription", request: { name: S("no-topic-sub") } },
  { name: "createSubShortAck", method: "Subscriber/CreateSubscription", request: { name: S("short-ack"), topic: T("orders"), ack_deadline_seconds: 5 } },
  { name: "createSubLongAck", method: "Subscriber/CreateSubscription", request: { name: S("long-ack"), topic: T("orders"), ack_deadline_seconds: 601 } },
  { name: "createSubNegativeAck", method: "Subscriber/CreateSubscription", request: { name: S("neg-ack"), topic: T("orders"), ack_deadline_seconds: -3 } },
  { name: "createSubFilter", method: "Subscriber/CreateSubscription", request: { name: S("filtered"), topic: T("orders"), filter: 'attributes.kind = "x"' } },
  { name: "createSubBadFilter", method: "Subscriber/CreateSubscription", request: { name: S("bad-filter"), topic: T("orders"), filter: "attributes.kind =" } },
  {
    name: "createSubDeadLetter",
    method: "Subscriber/CreateSubscription",
    request: { name: S("dl-sub"), topic: T("orders"), dead_letter_policy: { dead_letter_topic: T("dead"), max_delivery_attempts: 5 }, retry_policy: { minimum_backoff: { seconds: 10 }, maximum_backoff: { seconds: 60 } } },
  },
  { name: "createSubDeadLetterLow", method: "Subscriber/CreateSubscription", request: { name: S("dl-low"), topic: T("orders"), dead_letter_policy: { dead_letter_topic: T("dead"), max_delivery_attempts: 2 } } },
  { name: "createSubPush", method: "Subscriber/CreateSubscription", request: { name: S("push-sub"), topic: T("orders"), push_config: { push_endpoint: "http://127.0.0.1:9/push", attributes: { "x-goog-version": "v1beta1" } } } },
  { name: "createSubPushPlain", method: "Subscriber/CreateSubscription", request: { name: S("push-plain"), topic: T("orders"), push_config: { push_endpoint: "https://example.com/push" } } },
  { name: "getSubPushPlain", method: "Subscriber/GetSubscription", request: { subscription: S("push-plain") } },
  { name: "createSubPushBad", method: "Subscriber/CreateSubscription", request: { name: S("push-bad"), topic: T("orders"), push_config: { push_endpoint: "ftp://example.com/" } } },
  { name: "createSubRetention", method: "Subscriber/CreateSubscription", request: { name: S("retained"), topic: T("orders"), retain_acked_messages: true, message_retention_duration: { seconds: 1200 }, expiration_policy: { ttl: { seconds: 86400 } } } },
  { name: "createSubOrdering", method: "Subscriber/CreateSubscription", request: { name: S("ordered"), topic: T("orders"), enable_message_ordering: true } },
  { name: "createSubExactlyOnce", method: "Subscriber/CreateSubscription", request: { name: S("exactly"), topic: T("orders"), enable_exactly_once_delivery: true } },
  { name: "createSubBigQuery", method: "Subscriber/CreateSubscription", request: { name: S("bq-sub"), topic: T("orders"), bigquery_config: { table: "p.d.t" } } },
  { name: "getSub", method: "Subscriber/GetSubscription", request: { subscription: S("orders-sub") } },
  { name: "getSubDeadLetter", method: "Subscriber/GetSubscription", request: { subscription: S("dl-sub") } },
  { name: "getSubPush", method: "Subscriber/GetSubscription", request: { subscription: S("push-sub") } },
  { name: "getSubMissing", method: "Subscriber/GetSubscription", request: { subscription: S("missing") } },
  { name: "getSubBadName", method: "Subscriber/GetSubscription", request: { subscription: "orders-sub" } },
  { name: "updateSubLabels", method: "Subscriber/UpdateSubscription", request: { subscription: { name: S("orders-sub"), labels: { b: "2" } }, update_mask: { paths: ["labels"] } } },
  { name: "updateSubAck", method: "Subscriber/UpdateSubscription", request: { subscription: { name: S("orders-sub"), ack_deadline_seconds: 30 }, update_mask: { paths: ["ack_deadline_seconds"] } } },
  { name: "updateSubAckZero", method: "Subscriber/UpdateSubscription", request: { subscription: { name: S("orders-sub") }, update_mask: { paths: ["ack_deadline_seconds"] } } },
  { name: "updateSubNoMask", method: "Subscriber/UpdateSubscription", request: { subscription: { name: S("orders-sub") } } },
  { name: "updateSubEmptyMask", method: "Subscriber/UpdateSubscription", request: { subscription: { name: S("orders-sub") }, update_mask: {} } },
  { name: "updateSubNoSub", method: "Subscriber/UpdateSubscription", request: { update_mask: { paths: ["labels"] } } },
  { name: "updateSubBadPath", method: "Subscriber/UpdateSubscription", request: { subscription: { name: S("orders-sub") }, update_mask: { paths: ["topic"] } } },
  { name: "updateSubMissing", method: "Subscriber/UpdateSubscription", request: { subscription: { name: S("missing") }, update_mask: { paths: ["labels"] } } },
  { name: "updateSubPush", method: "Subscriber/UpdateSubscription", request: { subscription: { name: S("push-sub"), push_config: {} }, update_mask: { paths: ["push_config"] } } },
  { name: "listSubs", method: "Subscriber/ListSubscriptions", request: { project: P } },
  { name: "listSubsPage", method: "Subscriber/ListSubscriptions", request: { project: P, page_size: 3 } },
  { name: "listSubsBadProject", method: "Subscriber/ListSubscriptions", request: { project: "projects/a/b" } },
  { name: "listTopicSubs", method: "Publisher/ListTopicSubscriptions", request: { topic: T("orders") } },
  { name: "listTopicSubsMissing", method: "Publisher/ListTopicSubscriptions", request: { topic: T("missing") } },
  { name: "listTopicSubsBadName", method: "Publisher/ListTopicSubscriptions", request: { topic: "x" } },

  // Publish and pull.
  { name: "publish", method: "Publisher/Publish", request: { topic: T("orders"), messages: [{ data: hex("hello"), attributes: { kind: "x" } }, { data: hex("world") }] } },
  { name: "publishMissing", method: "Publisher/Publish", request: { topic: T("missing"), messages: [{ data: hex("x") }] } },
  { name: "publishBadName", method: "Publisher/Publish", request: { topic: "t", messages: [{ data: hex("x") }] } },
  { name: "publishNone", method: "Publisher/Publish", request: { topic: T("orders") } },
  { name: "publishEmptyMessage", method: "Publisher/Publish", request: { topic: T("orders"), messages: [{}] } },
  { name: "publishOrdered", method: "Publisher/Publish", request: { topic: T("orders"), messages: [{ data: hex("o1"), ordering_key: "k" }, { data: hex("o2"), ordering_key: "k" }] } },
  { name: "publishIdIgnored", method: "Publisher/Publish", request: { topic: T("orders"), messages: [{ data: hex("id"), message_id: "client-id", publish_time: { seconds: 5 } }] } },
  { name: "publishGoogAttr", method: "Publisher/Publish", request: { topic: T("orders"), messages: [{ data: hex("g"), attributes: { googkey: "v" } }] } },
  { name: "pull", method: "Subscriber/Pull", request: { subscription: S("orders-sub"), max_messages: 2, return_immediately: true } },
  { name: "pullRest", method: "Subscriber/Pull", request: { subscription: S("orders-sub"), max_messages: 10, return_immediately: true } },
  { name: "pullZero", method: "Subscriber/Pull", request: { subscription: S("orders-sub"), return_immediately: true } },
  { name: "pullMissing", method: "Subscriber/Pull", request: { subscription: S("missing"), max_messages: 1, return_immediately: true } },
  { name: "pullBadName", method: "Subscriber/Pull", request: { subscription: "s", max_messages: 1, return_immediately: true } },
  { name: "pullPush", method: "Subscriber/Pull", request: { subscription: S("push-sub"), max_messages: 1, return_immediately: true } },
  { name: "pullTooMany", method: "Subscriber/Pull", request: { subscription: S("orders-sub"), max_messages: 1001, return_immediately: true } },
  { name: "pullDeadLetter", method: "Subscriber/Pull", request: { subscription: S("dl-sub"), max_messages: 10, return_immediately: true } },
  { name: "pullFiltered", method: "Subscriber/Pull", request: { subscription: S("filtered"), max_messages: 10, return_immediately: true } },
  { name: "modack", method: "Subscriber/ModifyAckDeadline", request: { subscription: S("orders-sub"), ack_ids: ["${ackIds:pull}"], ack_deadline_seconds: 60 } },
  { name: "modackLong", method: "Subscriber/ModifyAckDeadline", request: { subscription: S("orders-sub"), ack_ids: ["${ackIds:pull}"], ack_deadline_seconds: 601 } },
  { name: "modackNegative", method: "Subscriber/ModifyAckDeadline", request: { subscription: S("orders-sub"), ack_ids: ["${ackIds:pull}"], ack_deadline_seconds: -1 } },
  { name: "modackNone", method: "Subscriber/ModifyAckDeadline", request: { subscription: S("orders-sub"), ack_deadline_seconds: 10 } },
  { name: "modackMissing", method: "Subscriber/ModifyAckDeadline", request: { subscription: S("missing"), ack_ids: ["${ackIds:pull}"], ack_deadline_seconds: 10 } },
  { name: "ack", method: "Subscriber/Acknowledge", request: { subscription: S("orders-sub"), ack_ids: ["${ackIds:pull}"] } },
  { name: "ackAgain", method: "Subscriber/Acknowledge", request: { subscription: S("orders-sub"), ack_ids: ["${ackIds:pull}"] } },
  { name: "ackNone", method: "Subscriber/Acknowledge", request: { subscription: S("orders-sub") } },
  { name: "ackGarbage", method: "Subscriber/Acknowledge", request: { subscription: S("orders-sub"), ack_ids: ["not-an-ack-id"] } },
  { name: "ackMissing", method: "Subscriber/Acknowledge", request: { subscription: S("missing"), ack_ids: ["${ackIds:pullRest}"] } },
  { name: "ackRest", method: "Subscriber/Acknowledge", request: { subscription: S("orders-sub"), ack_ids: ["${ackIds:pullRest}"] } },
  { name: "modifyPush", method: "Subscriber/ModifyPushConfig", request: { subscription: S("orders-sub"), push_config: { push_endpoint: "http://localhost:9/p" } } },
  { name: "modifyPushBack", method: "Subscriber/ModifyPushConfig", request: { subscription: S("orders-sub") } },
  { name: "modifyPushMissing", method: "Subscriber/ModifyPushConfig", request: { subscription: S("missing") } },

  // Snapshots and seek.
  { name: "createSnapshot", method: "Subscriber/CreateSnapshot", request: { name: N("snap"), subscription: S("orders-sub"), labels: { s: "1" } } },
  { name: "createSnapshotDup", method: "Subscriber/CreateSnapshot", request: { name: N("snap"), subscription: S("orders-sub") } },
  { name: "createSnapshotGoog", method: "Subscriber/CreateSnapshot", request: { name: N("goog-snap"), subscription: S("orders-sub") } },
  { name: "createSnapshotNoSub", method: "Subscriber/CreateSnapshot", request: { name: N("snap2"), subscription: S("missing") } },
  { name: "createSnapshotBadName", method: "Subscriber/CreateSnapshot", request: { name: "snap3", subscription: S("orders-sub") } },
  { name: "getSnapshot", method: "Subscriber/GetSnapshot", request: { snapshot: N("snap") } },
  { name: "getSnapshotMissing", method: "Subscriber/GetSnapshot", request: { snapshot: N("missing") } },
  { name: "listSnapshots", method: "Subscriber/ListSnapshots", request: { project: P } },
  { name: "listTopicSnapshots", method: "Publisher/ListTopicSnapshots", request: { topic: T("orders") } },
  { name: "listTopicSnapshotsMissing", method: "Publisher/ListTopicSnapshots", request: { topic: T("missing") } },
  { name: "updateSnapshot", method: "Subscriber/UpdateSnapshot", request: { snapshot: { name: N("snap"), labels: { s: "2" } }, update_mask: { paths: ["labels"] } } },
  { name: "updateSnapshotBadMask", method: "Subscriber/UpdateSnapshot", request: { snapshot: { name: N("snap") }, update_mask: { paths: ["topic"] } } },
  { name: "updateSnapshotNoMask", method: "Subscriber/UpdateSnapshot", request: { snapshot: { name: N("snap") } } },
  { name: "updateSnapshotNone", method: "Subscriber/UpdateSnapshot", request: {} },
  { name: "seekTime", method: "Subscriber/Seek", request: { subscription: S("orders-sub"), time: { seconds: 1767323000 } } },
  { name: "pullAfterSeek", method: "Subscriber/Pull", request: { subscription: S("orders-sub"), max_messages: 10, return_immediately: true } },
  { name: "seekSnapshot", method: "Subscriber/Seek", request: { subscription: S("orders-sub"), snapshot: N("snap") } },
  { name: "seekSnapshotMissing", method: "Subscriber/Seek", request: { subscription: S("orders-sub"), snapshot: N("missing") } },
  { name: "seekNone", method: "Subscriber/Seek", request: { subscription: S("orders-sub") } },
  { name: "seekMissingSub", method: "Subscriber/Seek", request: { subscription: S("missing"), time: { seconds: 1 } } },
  { name: "deleteSnapshot", method: "Subscriber/DeleteSnapshot", request: { snapshot: N("snap") } },
  { name: "deleteSnapshotAgain", method: "Subscriber/DeleteSnapshot", request: { snapshot: N("snap") } },

  // Deletion and the rest of the surface.
  { name: "detach", method: "Publisher/DetachSubscription", request: { subscription: S("orders-sub") } },
  { name: "deleteSub", method: "Subscriber/DeleteSubscription", request: { subscription: S("filtered") } },
  { name: "deleteSubAgain", method: "Subscriber/DeleteSubscription", request: { subscription: S("filtered") } },
  { name: "deleteTopic", method: "Publisher/DeleteTopic", request: { topic: T("orders") } },
  { name: "deleteTopicAgain", method: "Publisher/DeleteTopic", request: { topic: T("orders") } },
  { name: "getSubDetached", method: "Subscriber/GetSubscription", request: { subscription: S("orders-sub") } },
  { name: "listTopicsAfter", method: "Publisher/ListTopics", request: { project: P } },

  // Bytes that do not decode, and a method neither service has.
  { name: "truncated", method: "Publisher/GetTopic", requestHex: "0a05616263" },
  { name: "notUtf8", method: "Publisher/GetTopic", requestHex: "0a02fffe" },
  { name: "nestedNotUtf8", method: "Publisher/CreateTopic", requestHex: "0a1870726f6a656374732f64656d6f2d6170702f746f706963732f781a020aff" },
  { name: "wrongWireType", method: "Subscriber/GetSubscription", requestHex: "0d01020304" },
  { name: "unknownField", method: "Publisher/GetTopic", requestHex: "0a1d70726f6a656374732f64656d6f2d6170702f746f706963732f617263686976659a0601ff" },
  { name: "unknownMethod", method: "Publisher/GetTopic", path: "/google.pubsub.v1.Publisher/Nope", request: {} },
  { name: "unknownSubscriberMethod", method: "Subscriber/GetSubscription", path: "/google.pubsub.v1.Subscriber/Nope", request: {} },
];

const authCases = [
  { name: "none", method: "Publisher/ListTopics", request: { project: P } },
  { name: "right", method: "Publisher/ListTopics", request: { project: P }, authorization: [`Bearer ${TOKEN}`] },
  { name: "wrong", method: "Publisher/ListTopics", request: { project: P }, authorization: ["Bearer nope"] },
  { name: "lower", method: "Publisher/ListTopics", request: { project: P }, authorization: [`bearer ${TOKEN}`] },
  { name: "bare", method: "Publisher/ListTopics", request: { project: P }, authorization: [TOKEN] },
  { name: "rightCreate", method: "Publisher/CreateTopic", request: { name: T("authed") }, authorization: [`Bearer ${TOKEN}`] },
  { name: "wrongCreate", method: "Publisher/CreateTopic", request: { name: T("intruder") }, authorization: ["Bearer x"] },
  { name: "noneSubscriber", method: "Subscriber/ListSubscriptions", request: { project: P } },
  { name: "wrongSubscriber", method: "Subscriber/ListSubscriptions", request: { project: P }, authorization: ["Bearer x"] },
  { name: "noneBadBytes", method: "Publisher/GetTopic", requestHex: "0a05616263" },
  { name: "rightBadBytes", method: "Publisher/GetTopic", requestHex: "0a05616263", authorization: [`Bearer ${TOKEN}`] },
  { name: "noneUnknown", method: "Publisher/GetTopic", path: "/google.pubsub.v1.Publisher/Nope", request: {} },
  { name: "listAfter", method: "Publisher/ListTopics", request: { project: P }, authorization: [`Bearer ${TOKEN}`] },
];

const SETS = [
  ["main-emulator", mainCases, false, null],
  ["main-strict", mainCases, true, null],
  ["auth-strict-token", authCases, true, TOKEN],
  ["auth-emulator-token", authCases, false, TOKEN],
  ["auth-strict", authCases, true, null],
];

function configFor(work, set, strict, token) {
  const config = { schemaVersion: 1, profile: strict ? "strict" : "emulator", daemon: { clockStart: CLOCK } };
  if (token !== null) config.pubsub = { authentication: { localBearerToken: token } };
  const path = join(work, `${set}.config.json`);
  writeFileSync(path, JSON.stringify(config));
  return path;
}

const root = loadRoot();
const work = mkdtempSync(join(tmpdir(), "ps-grpc-record-"));

if (process.argv[2] === "--compare") {
  const binary = resolve(process.argv[3]);
  const recorded = JSON.parse(readFileSync(target, "utf8"));
  let differ = 0;
  for (const entry of recorded) {
    const config = configFor(work, entry.set, entry.strict, entry.token);
    const cases = entry.cases.map((c) => ({ name: c.name, method: "Publisher/GetTopic", path: c.path, requestHex: c.sent, authorization: c.authorization }));
    const got = await withServer("femu", binary, config, (port) => runCases(root, port, cases));
    // tonic writes `#` as `%23`, which grpc-js's decodeURI leaves in place; femu's encoder never escapes it (and the
    // reference's strict middleware restores it). Both decode to the same text, which is what is compared.
    const text = (details) => details.replaceAll("%23", "#");
    entry.cases.forEach((want, i) => {
      const g = got[i];
      if (want.code !== g.code || text(want.details) !== text(g.details) || want.response !== g.response) {
        differ++;
        console.log(entry.set, want.name, `want ${want.code} ${JSON.stringify(want.details)}`, `got ${g.code} ${JSON.stringify(g.details)}`);
      }
    });
  }
  console.log(differ, "cases differ");
  process.exit(differ === 0 ? 0 : 1);
}

const binary = process.argv[2] ?? join(homedir(), "work", "firebase-emulator", "target", "debug", "fireemu");
const out = [];
for (const [set, cases, strict, token] of SETS) {
  const config = configFor(work, set, strict, token);
  const answers = await withServer("ref", binary, config, (port) => runCases(root, port, cases));
  out.push({ set, strict, token, cases: answers });
}
writeFileSync(target, JSON.stringify(out, null, 1) + "\n");
console.log(target, out.reduce((n, s) => n + s.cases.length, 0), "cases");
