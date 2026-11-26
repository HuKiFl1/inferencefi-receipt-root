import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { serializeVectors } from "./vectors.js";
import { serializeVectorsV3 } from "./vectors-v3.js";

const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors");
for (const [file, body] of [
  ["if-d8-v2.json", serializeVectors()],
  ["if-d8-v3.json", serializeVectorsV3()],
] as const) {
  const out = join(dir, file);
  writeFileSync(out, body);
  console.log(`wrote ${out}`);
}
