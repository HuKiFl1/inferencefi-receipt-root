import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  type Hex,
  LEAF_TYPEHASH,
  type MixedEpoch,
  OmerMinterConsumerModel,
  ReceiptJobHookModel,
  type Settlement,
  U64_MAX,
  U128_MAX,
  UNSERVED_ENCODING_BYTES,
  UNSERVED_KEY_TAG,
  UNSERVED_LEAF_TYPE,
  UNSERVED_TYPEHASH,
  type UnservedRecord,
  UnservedProofVerifierModel,
  buildMixedEpoch,
  buildTree,
  bytesToHex,
  decodeUnservedAttestation,
  encodeHookData,
  encodeSettlement,
  encodeUnserved,
  encodeUnservedAttestation,
  isReceiptRootError,
  keccak256,
  leafOf,
  proofFor,
  unservedFromJson,
  unservedKeyOf,
  unservedLeafOf,
  unservedToJson,
  utf8,
  validateUnserved,
  verifyRawProof,
  verifyUnservedInRoots,
} from "../src/index.js";
import { CHAIN, GENESIS, MANAGER, MODEL, POOL, RUNS, addr, arbHex32, label, newRoots, settlement } from "./helpers.js";

const code = (fn: () => unknown): string => {
  try {
    fn();
    return "OK";
  } catch (e) {
    if (isReceiptRootError(e)) return e.code;
    throw e;
  }
};

function record(ch: number, closed: bigint, o: Partial<UnservedRecord> = {}): UnservedRecord {
  return {
    genesis: GENESIS,
    channelId: label(`ch/${ch}`),
    agent: label(`agent/${ch}`),
    miner: label(`miner/${ch}`),
    modelHash: MODEL,
    escrow: 10_000n,
    openedBlock: closed > 100n ? closed - 100n : 0n,
    expiryBlock: closed > 10n ? closed - 10n : 0n,
    closedBlock: closed,
    closedBlockHash: label(`bh/${closed}`),
    eventIndex: 0n,
    ...o,
  };
}

const arbRecord = fc
  .record({
    genesis: arbHex32,
    channelId: arbHex32,
    agent: arbHex32,
    miner: arbHex32,
    modelHash: arbHex32,
    escrow: fc.bigInt({ min: 0n, max: U128_MAX }),
    blocks: fc.array(fc.bigInt({ min: 0n, max: U64_MAX }), { minLength: 3, maxLength: 3 }),
    closedBlockHash: arbHex32,
    eventIndex: fc.bigInt({ min: 0n, max: (1n << 32n) - 1n }),
  })
  .map(({ blocks, ...r }): UnservedRecord => {
    const [a, b, c] = [...blocks].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
    return { ...r, openedBlock: a!, expiryBlock: b!, closedBlock: c! };
  });

const att = (recordEpoch: bigint, u: UnservedRecord, proof: readonly Hex[]) => encodeUnservedAttestation({ recordEpoch, record: u, proof });
const pfU = (e: MixedEpoch, u: UnservedRecord) => e.unserved.find((i) => i.leaf === unservedLeafOf(u))!.proof;
const pfS = (e: MixedEpoch, s: Settlement) => e.settled.find((i) => i.leaf === leafOf(s))!.proof;

function mixed(epoch: bigint, fromBlock: bigint, toBlock: bigint, settlements: Settlement[], unserved: UnservedRecord[]): MixedEpoch {
  return buildMixedEpoch({ genesis: GENESIS, epoch, fromBlock, toBlock, toBlockHash: label(`head/${toBlock}`), settlements, unserved });
}

describe("FlopUnservedLeaf format", () => {
  it("typehash and key tag are keccak256 of their strings, distinct from the Settled typehash", () => {
    expect(UNSERVED_TYPEHASH).toBe(bytesToHex(keccak256(utf8(UNSERVED_LEAF_TYPE))));
    expect(UNSERVED_KEY_TAG).toBe(bytesToHex(keccak256(utf8("InferenceFi.IF-D8.unservedKey.v1"))));
    expect(UNSERVED_TYPEHASH).not.toBe(LEAF_TYPEHASH);
  });

  it("property: the encoding is 384 bytes led by the typehash; the leaf is its double keccak", () => {
    fc.assert(
      fc.property(arbRecord, (u) => {
        const enc = encodeUnserved(u);
        expect(enc.length).toBe(UNSERVED_ENCODING_BYTES);
        expect(bytesToHex(enc.subarray(0, 32))).toBe(UNSERVED_TYPEHASH);
        expect(unservedLeafOf(u)).toBe(bytesToHex(keccak256(keccak256(enc))));
        expect(unservedFromJson(unservedToJson(u))).toEqual(u);
      }),
      { numRuns: RUNS },
    );
  });

  it("property: no unserved record shares a leaf or a preimage length with any Settled reading of its fields", () => {
    fc.assert(
      fc.property(arbRecord, fc.bigInt({ min: 0n, max: U128_MAX }), (u, gn) => {
        const s: Settlement = {
          genesis: u.genesis,
          channelId: u.channelId,
          settledBlock: u.closedBlock,
          settledBlockHash: u.closedBlockHash,
          eventIndex: u.eventIndex,
          agent: u.agent,
          miner: u.miner,
          modelHash: u.modelHash,
          aggregateGn: gn,
          minerPaid: 0n,
          burned: 0n,
          escrow: u.escrow,
        };
        expect(encodeSettlement(s).length).not.toBe(encodeUnserved(u).length);
        expect(leafOf(s)).not.toBe(unservedLeafOf(u));
      }),
      { numRuns: RUNS },
    );
  });

  it("refuses records out of field order or width", () => {
    const u = record(1, 500n);
    expect(code(() => validateUnserved(u))).toBe("OK");
    expect(code(() => validateUnserved({ ...u, openedBlock: u.expiryBlock + 1n }))).toBe("INVALID_INPUT");
    expect(code(() => validateUnserved({ ...u, expiryBlock: u.closedBlock + 1n }))).toBe("INVALID_INPUT");
    expect(code(() => validateUnserved({ ...u, escrow: U128_MAX + 1n }))).toBe("INVALID_INPUT");
    expect(code(() => validateUnserved({ ...u, eventIndex: 1n << 32n }))).toBe("INVALID_INPUT");
    expect(code(() => validateUnserved({ ...u, channelId: "0x12" as Hex }))).toBe("INVALID_INPUT");
  });

  it("the dedupe key depends on genesis and channel only", () => {
    const u = record(1, 500n);
    expect(unservedKeyOf(u.genesis, u.channelId)).toBe(unservedKeyOf(GENESIS, record(1, 900n, { escrow: 1n }).channelId));
    expect(unservedKeyOf(u.genesis, u.channelId)).not.toBe(unservedKeyOf(label("g2"), u.channelId));
    expect(unservedKeyOf(u.genesis, u.channelId)).not.toBe(unservedKeyOf(u.genesis, label("ch/2")));
  });
});

describe("attestation bytes", () => {
  it("property: encode / decode round-trips and is the only accepted form", () => {
    fc.assert(
      fc.property(arbRecord, fc.bigInt({ min: 0n, max: U64_MAX }), fc.array(arbHex32, { maxLength: 4 }), fc.nat(), fc.nat(255), (u, e, proof, at, byte) => {
        const hex = att(e, u, proof);
        const d = decodeUnservedAttestation(hex);
        expect(d).toEqual({ recordEpoch: e, record: u, proof });
        const bytes = Buffer.from(hex.slice(2), "hex");
        const i = at % bytes.length;
        if (bytes[i] === byte) return;
        bytes[i] = byte;
        const mutated = `0x${bytes.toString("hex")}` as Hex;
        const r = code(() => decodeUnservedAttestation(mutated));
        if (r === "OK") expect(encodeUnservedAttestation(decodeUnservedAttestation(mutated))).toBe(mutated);
        else expect(r).toBe("BadAttestation");
      }),
      { numRuns: RUNS },
    );
  });
});

describe("buildMixedEpoch", () => {
  const s1 = settlement(1, 1_100n);
  const u2 = record(2, 1_500n);

  it("puts both kinds in one tree and counts both", () => {
    const e = mixed(1n, 1_000n, 1_999n, [s1], [u2]);
    expect(e.msg.count).toBe(2n);
    expect(verifyRawProof(e.msg.root, leafOf(s1), pfS(e, s1))).toBe(true);
    expect(verifyRawProof(e.msg.root, unservedLeafOf(u2), pfU(e, u2))).toBe(true);
    expect(mixed(1n, 1_000n, 1_999n, [], []).msg.count).toBe(0n);
  });

  it("refuses what an honest attester must never sign", () => {
    const base = { genesis: GENESIS, epoch: 2n, fromBlock: 2_000n, toBlock: 2_999n, toBlockHash: label("h") };
    const u = record(5, 2_500n);
    const cases: [string, () => unknown][] = [
      ["record closed before the epoch", () => buildMixedEpoch({ ...base, settlements: [], unserved: [record(5, 1_999n)] })],
      ["record closed after the epoch", () => buildMixedEpoch({ ...base, settlements: [], unserved: [record(5, 3_000n)] })],
      ["record of another genesis", () => buildMixedEpoch({ ...base, settlements: [], unserved: [{ ...u, genesis: label("g2") }] })],
      ["two different records for one channel", () => buildMixedEpoch({ ...base, settlements: [], unserved: [u, { ...u, eventIndex: 1n }] })],
      ["record for a channel served in this epoch", () => buildMixedEpoch({ ...base, settlements: [settlement(5, 2_100n)], unserved: [u] })],
      ["record for a channel served earlier", () => buildMixedEpoch({ ...base, settlements: [], unserved: [u], history: { served: new Set([u.channelId]), unserved: new Set() } })],
      ["record for a channel already closed unserved", () => buildMixedEpoch({ ...base, settlements: [], unserved: [u], history: { served: new Set(), unserved: new Set([u.channelId]) } })],
      ["settlement for a channel already closed unserved", () => buildMixedEpoch({ ...base, settlements: [settlement(5, 2_100n)], unserved: [], history: { served: new Set(), unserved: new Set([u.channelId]) } })],
    ];
    for (const [name, fn] of cases) expect(code(fn), name).toBe("INVALID_INPUT");
    expect(buildMixedEpoch({ ...base, settlements: [], unserved: [u, u] }).msg.count).toBe(1n);
  });

  it("property: each member verifies as its own kind and never as the other", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 6 }), fc.integer({ min: 1, max: 6 }), (ns, nu) => {
        const ss = Array.from({ length: ns }, (_, i) => settlement(100 + i, 1_000n + BigInt(i)));
        const us = Array.from({ length: nu }, (_, i) => record(200 + i, 1_200n + BigInt(i)));
        const e = mixed(1n, 1_000n, 1_999n, ss, us);
        const roots = newRoots(1_000n);
        roots.submit(e.msg, true);
        for (const s of ss) expect(roots.verify(1n, s, pfS(e, s))).toBe(true);
        for (const u of us) {
          expect(verifyUnservedInRoots(roots, 1n, u, pfU(e, u))).toBe(true);
          const asSettled: Settlement = { ...settlement(0, u.closedBlock), channelId: u.channelId, agent: u.agent, miner: u.miner, settledBlockHash: u.closedBlockHash, escrow: u.escrow };
          expect(roots.verify(1n, asSettled, pfU(e, u))).toBe(false);
        }
      }),
      { numRuns: Math.min(RUNS, 30) },
    );
  });
});

describe("UnservedProofVerifierModel", () => {
  const M1 = addr("m1");
  const M2 = addr("m2");
  function setup() {
    const roots = newRoots(1_000n);
    const s1 = settlement(1, 1_100n);
    const u2 = record(2, 1_500n);
    const u3 = record(3, 1_600n);
    const e1 = mixed(1n, 1_000n, 1_999n, [s1], [u2, u3]);
    roots.submit(e1.msg, true);
    return { roots, v: new UnservedProofVerifierModel(roots), s1, u2, u3, e1 };
  }

  it("spends once per consumer and channel, whatever the checkpoint epoch", () => {
    const { roots, v, u2, e1 } = setup();
    const a = att(1n, u2, pfU(e1, u2));
    expect(v.verifyUnserved(GENESIS, u2.channelId, 1n, a, M1)).toEqual({ lastFinalizedHeight: u2.openedBlock, owed: 0n });
    expect(code(() => v.verifyUnserved(GENESIS, u2.channelId, 1n, a, M1))).toBe("UnservedSpent");
    roots.submit(mixed(2n, 2_000n, 2_999n, [], []).msg, true);
    expect(code(() => v.verifyUnserved(GENESIS, u2.channelId, 2n, a, M1))).toBe("UnservedSpent");
    expect(code(() => v.verifyUnserved(GENESIS, u2.channelId, 2n, a, M2))).toBe("OK");
    expect([v.isSpent(M1, GENESIS, u2.channelId), v.isSpent(M2, GENESIS, u2.channelId), v.isSpent(addr("m3"), GENESIS, u2.channelId)]).toEqual([true, true, false]);
  });

  it("binds the record to its epoch and to the checkpoint", () => {
    const { roots, v, u2, e1 } = setup();
    expect(code(() => v.verifyUnserved(GENESIS, u2.channelId, 1n, att(2n, u2, pfU(e1, u2)), M1))).toBe("UnservedProofRejected");
    roots.submit(mixed(2n, 2_000n, 2_999n, [], []).msg, true);
    expect(code(() => v.verifyUnserved(GENESIS, u2.channelId, 2n, att(2n, u2, pfU(e1, u2)), M1))).toBe("UnservedProofRejected");
    expect(code(() => v.verifyUnserved(GENESIS, u2.channelId, 2n, att(1n, u2, pfU(e1, u2)), M1))).toBe("OK");
    expect(code(() => v.verifyUnserved(label("g2"), u2.channelId, 2n, att(1n, u2, pfU(e1, u2)), M2))).toBe("AttestationMismatch");
  });

  it("served and unserved exclude each other", () => {
    const { v, s1, u2, u3, e1 } = setup();
    v.recordServed(1n, s1, pfS(e1, s1));
    expect(v.isServed(s1.channelId)).toBe(true);
    v.recordUnserved(1n, u2, pfU(e1, u2));
    expect(code(() => v.recordServed(1n, { ...s1, channelId: u2.channelId }, pfS(e1, s1)))).toBe("ProofRejected");
    expect(code(() => v.recordUnserved(1n, u3, pfU(e1, u2)))).toBe("UnservedProofRejected");
    expect(v.isUnserved(u3.channelId)).toBe(false);
  });

  it("checkpoint() undoes every change", () => {
    const { v, s1, u2, e1 } = setup();
    const undo = v.checkpoint();
    v.recordServed(1n, s1, pfS(e1, s1));
    v.verifyUnserved(GENESIS, u2.channelId, 1n, att(1n, u2, pfU(e1, u2)), M1);
    undo();
    expect([v.isServed(s1.channelId), v.isUnserved(u2.channelId), v.isSpent(M1, GENESIS, u2.channelId), v.frozen]).toEqual([false, false, false, false]);
  });

  it("a reclaim that fails its timeout leaves the verifier untouched", () => {
    const { roots, v, u2, e1 } = setup();
    const minter = new OmerMinterConsumerModel(roots, v, { evmChainId: CHAIN, stalenessBlocks: 1_000n, challengeWindowBlocks: 1n, reclaimPolicy: "anyone", address: M1, served: v });
    const l = {
      lockId: label("lock"),
      channelId: u2.channelId,
      agent: u2.agent,
      miner: u2.miner,
      modelHash: MODEL,
      payer: addr("payer"),
      provider: addr("provider"),
      lender: addr("lender"),
      lenderPrincipal: 3n,
      payerDeposit: 1n,
      omerPerGnNum: 1n,
      omerPerGnDen: 1n,
      minFlopBlock: 1n,
    };
    const ctx = { chainId: CHAIN, caller: addr("anyone") };
    minter.open(ctx, l);
    expect(code(() => minter.reclaim(ctx, l.lockId, 1n, att(1n, u2, pfU(e1, u2))))).toBe("TimeoutNotReached");
    expect([v.isUnserved(u2.channelId), v.isSpent(M1, GENESIS, u2.channelId)]).toEqual([false, false]);
  });

  it("the hook records served only when it binds the job", () => {
    const { roots, v, s1, e1 } = setup();
    const hook = new ReceiptJobHookModel(roots, { evmChainId: CHAIN, poolManager: MANAGER, pools: [{ poolId: POOL, modelHashes: [MODEL] }], served: v });
    const ctx = { chainId: CHAIN, caller: MANAGER };
    expect(code(() => hook.tag(ctx, POOL, encodeHookData({ epoch: 1n, settlement: s1, proof: [] })))).toBe("ProofRejected");
    expect(v.isServed(s1.channelId)).toBe(false);
    hook.tag(ctx, POOL, encodeHookData({ epoch: 1n, settlement: s1, proof: pfS(e1, s1) }));
    expect(v.isServed(s1.channelId)).toBe(true);
  });

  it("freezes only on a proven contradiction, and then refuses every reclaim", () => {
    const roots = newRoots(1_000n);
    const s1 = settlement(1, 1_100n);
    const u1 = record(1, 1_500n);
    const u1b = record(1, 1_600n);
    const leaves = [leafOf(s1), unservedLeafOf(u1), unservedLeafOf(u1b)];
    const dishonest = { genesis: GENESIS, epoch: 1n, fromBlock: 1_000n, toBlock: 1_999n, toBlockHash: label("h"), count: 3n };
    const t = buildTree(leaves);
    roots.submit({ ...dishonest, root: t.root }, true);
    const v = new UnservedProofVerifierModel(roots);
    const p = (l: Hex) => proofFor(t, l);
    expect(code(() => v.proveConflict(1n, s1, p(leafOf(s1)), 1n, record(2, 1_500n), p(unservedLeafOf(u1))))).toBe("NotAConflict");
    expect(code(() => v.proveDoubleUnserved(1n, u1, p(unservedLeafOf(u1)), 1n, u1, p(unservedLeafOf(u1))))).toBe("NotAConflict");
    expect(v.frozen).toBe(false);
    const w = new UnservedProofVerifierModel(roots);
    w.proveDoubleUnserved(1n, u1, p(unservedLeafOf(u1)), 1n, u1b, p(unservedLeafOf(u1b)));
    expect(w.frozen).toBe(true);
    v.proveConflict(1n, s1, p(leafOf(s1)), 1n, u1, p(unservedLeafOf(u1)));
    expect(v.frozen).toBe(true);
    expect(code(() => v.verifyUnserved(GENESIS, u1.channelId, 1n, att(1n, u1, p(unservedLeafOf(u1))), M1))).toBe("VerifierFrozen");
    expect(code(() => v.proveConflict(1n, s1, p(leafOf(s1)), 1n, u1, p(unservedLeafOf(u1))))).toBe("VerifierFrozen");
  });

  it("property: random operation sequences never leave a channel both served and unserved, or spent while not unserved", () => {
    const roots = newRoots(1_000n);
    const ss = [0, 1, 2].map((i) => settlement(10 + i, 1_100n + BigInt(i)));
    const us = [0, 1, 2].map((i) => record(20 + i, 1_200n + BigInt(i)));
    // A dishonest root also holds unserved records for the settled channels.
    const cross = ss.map((s, i) => record(10 + i, 1_300n + BigInt(i)));
    const t = buildTree([...ss.map(leafOf), ...us.map(unservedLeafOf), ...cross.map(unservedLeafOf)]);
    roots.submit({ genesis: GENESIS, epoch: 1n, fromBlock: 1_000n, toBlock: 1_999n, toBlockHash: label("h"), count: 9n, root: t.root }, true);
    const allU = [...us, ...cross];
    const op = fc.oneof(
      fc.record({ k: fc.constant("served" as const), i: fc.nat(2) }),
      fc.record({ k: fc.constant("unserved" as const), i: fc.nat(5), c: fc.nat(2) }),
      fc.record({ k: fc.constant("conflict" as const), i: fc.nat(2) }),
    );
    fc.assert(
      fc.property(fc.array(op, { maxLength: 25 }), (ops) => {
        const v = new UnservedProofVerifierModel(roots);
        const consumers = [addr("c0"), addr("c1"), addr("c2")];
        let conflictProven = false;
        for (const o of ops) {
          if (o.k === "served") code(() => v.recordServed(1n, ss[o.i]!, proofFor(t, leafOf(ss[o.i]!))));
          else if (o.k === "unserved") {
            const u = allU[o.i]!;
            code(() => v.verifyUnserved(GENESIS, u.channelId, 1n, att(1n, u, proofFor(t, unservedLeafOf(u))), consumers[o.c]!));
          } else if (code(() => v.proveConflict(1n, ss[o.i]!, proofFor(t, leafOf(ss[o.i]!)), 1n, cross[o.i]!, proofFor(t, unservedLeafOf(cross[o.i]!)))) === "OK") conflictProven = true;
          for (const u of allU) {
            expect(v.isServed(u.channelId) && v.isUnserved(u.channelId)).toBe(false);
            for (const c of consumers) if (v.isSpent(c, GENESIS, u.channelId)) expect(v.isUnserved(u.channelId)).toBe(true);
          }
          expect(v.frozen).toBe(conflictProven);
        }
      }),
      { numRuns: RUNS },
    );
  });
});
