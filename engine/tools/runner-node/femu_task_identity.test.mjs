import assert from "node:assert/strict";
import test from "node:test";
import { localTaskAuthorization } from "./femu_task_identity.mjs";

test("local task identity matches the unsigned OIDC claim shape", () => {
  const issued = 1769932800;
  const identity = { serviceAccountEmail: "task-worker@example.iam.gserviceaccount.com", audience: "fixture-audience" };
  const [header, body, signature] = localTaskAuthorization(identity, issued).slice("Bearer ".length).split(".");
  assert.deepEqual(JSON.parse(Buffer.from(header, "base64url")), { alg: "none", typ: "JWT" });
  assert.equal(signature, "");
  assert.deepEqual(JSON.parse(Buffer.from(body, "base64url")), {
    aud: identity.audience,
    email: identity.serviceAccountEmail,
    email_verified: true,
    exp: issued + 3600,
    iat: issued,
    iss: "https://accounts.google.com",
    sub: "07605911021574446886",
  });
});
