// Local Tasks emulate the shape and claims of an OIDC identity without a Google signing key.
export function localTaskAuthorization(identity, issued) {
  const { serviceAccountEmail, audience } = identity;
  let hash = 1n;
  for (const byte of Buffer.from(serviceAccountEmail)) {
    hash = BigInt.asUintN(64, hash * 1_099_511_628_211n + BigInt(byte));
  }
  const claims = {
    aud: audience,
    email: serviceAccountEmail,
    email_verified: true,
    exp: issued + 3600,
    iat: issued,
    iss: "https://accounts.google.com",
    sub: String(hash % 10_000_000_000_000_000_000n).padStart(20, "0"),
  };
  const header = Buffer.from('{"alg":"none","typ":"JWT"}').toString("base64url");
  const body = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `Bearer ${header}.${body}.`;
}
