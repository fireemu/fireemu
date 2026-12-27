import { writeFileSync } from "node:fs";

const [version, output] = process.argv.slice(2);
if (!version || !output) {
  throw new Error("Usage: node scripts/generate-engine-sbom.mjs <version> <out-path>");
}

// One inventory covers all release platforms. System libraries have no single release version.
const bom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    component: {
      type: "application",
      name: "fireemu",
      version,
      description: "C11 emulator engine built with F*, Pulse and PAL",
    },
  },
  components: [
    {
      type: "library",
      name: "zlib",
      version: "1.3.1",
      description: "Statically linked on Linux and Windows. macOS uses system zlib.",
      licenses: [{ license: { id: "Zlib" } }],
    },
    {
      type: "library",
      name: "musl",
      description: "Linux targets only",
      licenses: [{ license: { id: "MIT" } }],
    },
    {
      type: "library",
      name: "mimalloc",
      version: "3.7.3",
      description: "Statically linked multi-threaded allocator on Linux targets only.",
      licenses: [{ license: { id: "MIT" } }],
    },
    {
      type: "data",
      name: "mime-types",
      version: "3.0.2",
      licenses: [{ license: { id: "MIT" } }],
    },
    {
      type: "data",
      name: "Unicode",
      licenses: [{ license: { id: "Unicode-3.0" } }],
    },
    {
      type: "data",
      name: "IANA tzdb",
      licenses: [{ license: { name: "Public domain" } }],
    },
    {
      type: "application",
      name: "Emulator UI",
      version,
      licenses: [{ license: { id: "Apache-2.0" } }],
    },
  ],
};

writeFileSync(output, JSON.stringify(bom, null, 2) + "\n");
