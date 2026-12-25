// Parses each line of stdin (a JSON string) with the WHATWG URL parser of Node (new URL) and writes one JSON object
// per line: null when the input is not a URL, else its parts and its serialized origin.
import { createInterface } from "node:readline";

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line) continue;
  const input = JSON.parse(line);
  let out = null;
  try {
    const u = new URL(input);
    out = {
      protocol: u.protocol, username: u.username, password: u.password, hostname: u.hostname, port: u.port,
      pathname: u.pathname, search: u.search, hash: u.hash, origin: u.origin,
    };
  } catch {
    out = null;
  }
  process.stdout.write(JSON.stringify(out) + "\n");
}
