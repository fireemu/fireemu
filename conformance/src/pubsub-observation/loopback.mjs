// The endpoint override for local dry runs of the observation recorder. It accepts only a loopback
// host with a port and rewrites only the Pub/Sub REST origin; the recording path never loads it,
// and record.mjs refuses to start while an override variable is set.
import { createRequire } from "node:module";

const LOOPBACK = /^(127\.0\.0\.1|localhost|\[::1\]):[0-9]{1,5}$/;
export const OVERRIDE_VARIABLES = Object.freeze([
  "PUBSUB_EMULATOR_HOST",
  "FIREEMU_PUBSUB_OBSERVATION_ENDPOINT",
]);

export function refuseEndpointOverride(env) {
  if (OVERRIDE_VARIABLES.some((name) => env[name] !== undefined))
    throw new Error("endpoint override refused in record mode");
}

export function loopbackEndpoint(host, { fetch = globalThis.fetch, grpc = null } = {}) {
  if (typeof host !== "string" || !LOOPBACK.test(host))
    throw new Error("loopback-only endpoint override");
  const rest = (url, init) => {
    const target = new URL(url);
    if (target.origin !== "https://pubsub.googleapis.com")
      throw new Error("non-Pub/Sub origin refused");
    return fetch(`http://${host}${target.pathname}${target.search}`, init);
  };
  const channel = grpc ?? createRequire(import.meta.url)("@grpc/grpc-js");
  return {
    host,
    fetch: rest,
    client: () =>
      new channel.Client(host, channel.credentials.createInsecure(), { "grpc.enable_retries": 0 }),
  };
}
