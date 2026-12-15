// Use only synthetic fixtures. Avoid forwarding FirebaseError text to the output.
const path = require("node:path");
const root = path.resolve(process.argv[2], "conformance/node_modules/firebase-tools");
if (require(path.join(root, "package.json")).version !== "15.28.2") {
  throw Error("Expected firebase-tools 15.28.2");
}
const {parseStrict} = require(path.join(root, "lib/functions/env.js"));
const {FirebaseError} = require(path.join(root, "lib/error.js"));
for (const input of JSON.parse(require("node:fs").readFileSync(0, "utf8"))) {
  try {
    const entries = parseStrict(input);
    const pairs = Object.keys(entries).sort().map(k => k + "=" + Buffer.from(entries[k]).toString("hex"));
    console.log(["OK", ...pairs].join("\t"));
  } catch (e) {
    if (!(e instanceof FirebaseError)) throw e;
    console.log("ERR");
  }
}
