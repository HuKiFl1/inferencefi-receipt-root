import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as lib from "../src/index.js";
import { serializeVectorsV4 } from "../scripts/vectors-v4.js";
import { V4_ERROR_CODES } from "./helpers.js";
import { VECTORS_V4_PATH, loadVectorsV4, replayAllV4 } from "./replay-v4.js";

describe("vectors/if-d8-v4.json", () => {
  it("is exactly what the generator produces (run `npm run vectors` after changing scripts/vectors-v4.ts)", () => {
    expect(readFileSync(VECTORS_V4_PATH, "utf8")).toBe(serializeVectorsV4());
  });

  it("replays through the reference implementation", () => {
    replayAllV4(lib, loadVectorsV4());
  });

  it("reaches every v0.4 error code and the double-dip cases the brief names", () => {
    const v = loadVectorsV4();
    const steps = v.scenario.steps as { op: string; note: string; expect?: string }[];
    const expects = new Set(steps.map((s) => s.expect).filter(Boolean));
    for (const c of V4_ERROR_CODES) expect(expects, c).toContain(c);
    for (const c of ["OK", "TimeoutNotReached", "StaleRoot", "AttestationMismatch", "AlreadySettled", "RootsFrozen", "ProofRejected"]) expect(expects, c).toContain(c);
    const notes = steps.map((s) => s.note).join("\n");
    for (const needle of [
      "cross-kind",
      "forged proof",
      "replays U1 under the epoch-2 checkpoint",
      "presented as epoch 1",
      "unsubmitted epoch",
      "tagged by the hook: no reclaim",
      "the redeem is refused",
      "the hook refuses its Settled leaf",
      "left no trace",
      "another consumer",
    ]) {
      expect(notes, needle).toContain(needle);
    }
    expect(steps.filter((s) => s.expect === "OK").length).toBeGreaterThan(0);
    expect(v.scenario.epochs.map((e: { honest: boolean }) => e.honest)).toEqual([true, true, false]);
    const names = v.attestationCases.cases.map((c: { name: string }) => c.name);
    expect(names).toContain("canonical");
    expect(names).toContain("trailing zero word");
    expect(v.format.unservedTypehash).toBe(lib.bytesToHex(lib.keccak256(lib.utf8(v.format.unservedLeafType))));
    expect(v.format.unservedTypehash).not.toBe(v.format.settledLeafTypehash);
  });
});
