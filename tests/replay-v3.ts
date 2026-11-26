import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type * as Lib from "../src/index.js";
import type { M } from "./replay.js";

/** Replays vectors/if-d8-v3.json against a copy of the library (the real one, or a mutant). */
type Hex = Lib.Hex;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type J = Record<string, any>;

export const VECTORS_V3_PATH = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors", "if-d8-v3.json");
export const loadVectorsV3 = (): J => JSON.parse(readFileSync(VECTORS_V3_PATH, "utf8")) as J;

const big = (v: string | number): bigint => BigInt(v);
const msgOf = (j: J): Lib.RootMsg => ({
  genesis: j.genesis,
  epoch: big(j.epoch),
  fromBlock: big(j.fromBlock),
  toBlock: big(j.toBlock),
  toBlockHash: j.toBlockHash,
  count: big(j.count),
  root: j.root,
});
const lockOf = (j: J): Lib.LockInput => ({
  lockId: j.lockId,
  channelId: j.channelId,
  agent: j.agent,
  miner: j.miner,
  modelHash: j.modelHash,
  payer: j.payer,
  provider: j.provider,
  lender: j.lender,
  lenderPrincipal: big(j.lenderPrincipal),
  payerDeposit: big(j.payerDeposit),
  omerPerGnNum: big(j.omerPerGnNum),
  omerPerGnDen: big(j.omerPerGnDen),
  minFlopBlock: big(j.minFlopBlock),
});

function outcome(m: M, fn: () => void): string {
  try {
    fn();
    return "OK";
  } catch (e) {
    if (m.isReceiptRootError(e)) return e.code;
    throw e;
  }
}

/** A record as raw JSON, without the field-order check, for the verify cases that break it on purpose. */
function rawRecord(j: J): Lib.UnservedRecord {
  return {
    genesis: j.genesis,
    channelId: j.channelId,
    agent: j.agent,
    miner: j.miner,
    modelHash: j.modelHash,
    escrow: big(j.escrow),
    openedBlock: big(j.openedBlock),
    expiryBlock: big(j.expiryBlock),
    closedBlock: big(j.closedBlock),
    closedBlockHash: j.closedBlockHash,
    eventIndex: big(j.eventIndex),
  };
}

export function replayFormatV3(m: M, v: J): void {
  const f = v.format;
  assert.equal(m.UNSERVED_LEAF_TYPE, f.unservedLeafType, "UNSERVED_LEAF_TYPE");
  assert.equal(m.UNSERVED_TYPEHASH, f.unservedTypehash, "UNSERVED_TYPEHASH");
  assert.equal(m.bytesToHex(m.keccak256(m.utf8(f.unservedLeafType))), f.unservedTypehash, "typehash of the type string");
  assert.equal(m.LEAF_TYPEHASH, f.settledLeafTypehash, "LEAF_TYPEHASH");
  assert.equal(m.UNSERVED_KEY_TAG, f.unservedKeyTag, "UNSERVED_KEY_TAG");
  assert.equal(m.bytesToHex(m.keccak256(m.utf8(f.unservedKeyTagString))), f.unservedKeyTag, "key tag of the string");
  assert.equal(m.UNSERVED_ENCODING_BYTES, f.unservedEncodingBytes, "encoding length");

  for (const c of v.unservedLeaves) {
    const u = m.unservedFromJson(c.record);
    assert.equal(m.bytesToHex(m.encodeUnserved(u)), c.encoding, `encoding ${c.name}`);
    assert.equal(m.unservedLeafOf(u), c.leaf, `leaf ${c.name}`);
    assert.equal(m.unservedKeyOf(u.genesis, u.channelId), c.key, `key ${c.name}`);
  }

  const x = v.crossKind;
  const s = m.settlementFromJson(x.settlement);
  const u = m.unservedFromJson(x.record);
  assert.equal(m.bytesToHex(m.encodeSettlement(s)), x.settledEncoding, "cross-kind settled encoding");
  assert.equal(m.bytesToHex(m.encodeUnserved(u)), x.unservedEncoding, "cross-kind unserved encoding");
  assert.equal(m.leafOf(s), x.settledLeaf, "cross-kind settled leaf");
  assert.equal(m.unservedLeafOf(u), x.unservedLeaf, "cross-kind unserved leaf");
  assert.notEqual(x.settledLeaf, x.unservedLeaf, "cross-kind leaves differ");
  assert.equal(m.verifyRawProof(x.root, x.settledLeaf, x.settledProof), true, "cross-kind settled member");
  assert.equal(m.verifyRawProof(x.root, x.unservedLeaf, x.unservedProof), true, "cross-kind unserved member");

  for (const t of v.mixedTrees) {
    const msg = msgOf(t.msg);
    const built = m.buildMixedEpoch({
      genesis: msg.genesis,
      epoch: msg.epoch,
      fromBlock: msg.fromBlock,
      toBlock: msg.toBlock,
      toBlockHash: msg.toBlockHash,
      settlements: t.settled.map((it: J) => m.settlementFromJson(it.settlement)),
      unserved: t.unserved.map((it: J) => m.unservedFromJson(it.record)),
    });
    assert.deepEqual(built.msg, msg, `mixed ${t.name} message`);
    const roots = new m.FlopReceiptRootModel({ genesis: msg.genesis, startBlock: msg.fromBlock, chainId: big(v.scenario.params.evmChainId), verifyingContract: v.scenario.params.rootsAddress });
    roots.submit(msg, true);
    for (const it of t.settled) {
      assert.equal(m.leafOf(m.settlementFromJson(it.settlement)), it.leaf, `mixed ${t.name} settled leaf`);
      assert.deepEqual(built.settled.find((b) => b.leaf === it.leaf)?.proof, it.proof, `mixed ${t.name} settled proof`);
      assert.equal(roots.verify(1n, m.settlementFromJson(it.settlement), it.proof), true, `mixed ${t.name} settled verify`);
    }
    for (const it of t.unserved) {
      const r = m.unservedFromJson(it.record);
      assert.equal(m.unservedLeafOf(r), it.leaf, `mixed ${t.name} unserved leaf`);
      assert.deepEqual(built.unserved.find((b) => b.leaf === it.leaf)?.proof, it.proof, `mixed ${t.name} unserved proof`);
      assert.equal(m.verifyUnservedInRoots(roots, 1n, r, it.proof), true, `mixed ${t.name} unserved verify`);
    }
  }

  const bc = v.builderCases;
  const bh = { served: new Set<Hex>(bc.history.served), unserved: new Set<Hex>(bc.history.unserved) };
  for (const c of bc.cases) {
    const input = {
      genesis: bc.epoch.genesis,
      epoch: big(bc.epoch.epoch),
      fromBlock: big(bc.epoch.fromBlock),
      toBlock: big(bc.epoch.toBlock),
      toBlockHash: bc.epoch.toBlockHash,
      settlements: c.settlements.map((x: Lib.SettlementJson) => m.settlementFromJson(x)),
      unserved: c.records.map((x: Lib.UnservedJson) => m.unservedFromJson(x)),
      history: bh,
    };
    assert.equal(outcome(m, () => m.buildMixedEpoch(input)), c.expect, `builder case ${c.name}`);
  }

  for (const c of v.unservedVerifyCases) {
    const msg = msgOf(c.msg);
    const roots = new m.FlopReceiptRootModel({ genesis: msg.genesis, startBlock: msg.fromBlock, chainId: big(v.scenario.params.evmChainId), verifyingContract: v.scenario.params.rootsAddress });
    assert.equal(roots.digest(msg), c.digest, `unserved verify case ${c.name} digest`);
    roots.submit(msg, true);
    assert.equal(m.verifyUnservedInRoots(roots, big(c.epoch), rawRecord(c.record), c.proof), c.expect, `unserved verify case ${c.name}`);
  }

  const ac = v.attestationCases;
  const want = { recordEpoch: big(ac.decoded.recordEpoch), record: m.unservedFromJson(ac.decoded.record), proof: ac.decoded.proof as Hex[] };
  for (const c of ac.cases) {
    assert.equal(outcome(m, () => m.decodeUnservedAttestation(c.hex)), c.expect, `attestation case ${c.name}`);
    if (c.expect === "OK") {
      const got = m.decodeUnservedAttestation(c.hex);
      assert.equal(m.encodeUnservedAttestation(got), c.hex, `attestation case ${c.name} re-encoded`);
      assert.equal(got.recordEpoch, want.recordEpoch, `attestation case ${c.name} recordEpoch`);
      assert.deepEqual(got.record, want.record, `attestation case ${c.name} record`);
    }
  }
}

export function replayScenarioV3(m: M, v: J): void {
  const sc = v.scenario;
  const p = sc.params;
  const chain = big(p.evmChainId);
  const roots = new m.FlopReceiptRootModel({ genesis: p.genesis, startBlock: big(p.startBlock), chainId: chain, verifyingContract: p.rootsAddress });
  const verifiers: Record<string, Lib.UnservedProofVerifierModel> = {
    main: new m.UnservedProofVerifierModel(roots),
    aux: new m.UnservedProofVerifierModel(roots),
    fresh: new m.UnservedProofVerifierModel(roots),
  };
  const main = verifiers.main!;
  const hook = new m.ReceiptJobHookModel(roots, { evmChainId: chain, poolManager: p.poolManager, pools: p.pools, served: main });
  const mp = {
    evmChainId: chain,
    stalenessBlocks: big(p.minter.stalenessBlocks),
    challengeWindowBlocks: big(p.minter.challengeWindowBlocks),
    reclaimPolicy: p.minter.reclaimPolicy as Lib.ReclaimPolicy,
    served: main,
  };
  const minters: Record<string, Lib.OmerMinterConsumerModel> = {
    m1: new m.OmerMinterConsumerModel(roots, main, { ...mp, address: p.minter.consumers.m1 }),
    m2: new m.OmerMinterConsumerModel(roots, main, { ...mp, address: p.minter.consumers.m2 }),
  };
  const tuple = (s: Lib.Settled) => [s.owed, s.toProvider, s.toLender, s.toPayer, s.overrun, s.lenderShortfall].map(String);
  const ctx = (caller: Hex) => ({ chainId: chain, caller });

  const history = { served: new Set<Hex>(), unserved: new Set<Hex>() };
  for (const [e, ep] of (sc.epochs as J[]).entries()) {
    const msg = msgOf(ep.msg);
    const input = {
      genesis: msg.genesis,
      epoch: msg.epoch,
      fromBlock: msg.fromBlock,
      toBlock: msg.toBlock,
      toBlockHash: msg.toBlockHash,
      settlements: ep.settled.map((it: J) => m.settlementFromJson(it.settlement)),
      unserved: ep.unserved.map((it: J) => m.unservedFromJson(it.record)),
    };
    assert.deepEqual(m.buildMixedEpoch(input).msg, msg, `epoch ${e + 1} message`);
    const withHistory = outcome(m, () => m.buildMixedEpoch({ ...input, history }));
    assert.equal(withHistory, ep.honest ? "OK" : "INVALID_INPUT", `epoch ${e + 1}: the honest builder, given the history, ${ep.honest ? "accepts" : "refuses"} it`);
    for (const x of input.settlements) history.served.add(x.channelId);
    for (const x of input.unserved) history.unserved.add(x.channelId);
  }

  for (const [i, st] of (sc.steps as J[]).entries()) {
    const what = `v3 step ${i} (${st.note})`;
    const s = st.settlement ? m.settlementFromJson(st.settlement) : undefined;
    if (s) assert.equal(m.leafOf(s), st.leaf, `${what} leaf`);
    const vf = st.verifier ? verifiers[st.verifier]! : main;
    switch (st.op) {
      case "submit":
        assert.equal(roots.digest(msgOf(st.msg)), st.digest, `${what} digest`);
        assert.equal(outcome(m, () => roots.submit(msgOf(st.msg), st.quorum)), st.expect, what);
        break;
      case "freeze":
        assert.equal(outcome(m, () => roots.freeze(msgOf(st.msgA), true, msgOf(st.msgB), true)), st.expect, what);
        break;
      case "tag": {
        assert.equal(m.encodeHookData({ epoch: big(st.epoch), settlement: s!, proof: st.proof }), st.hookData, `${what} hookData`);
        let job: string | undefined;
        assert.equal(outcome(m, () => (job = hook.tag(ctx(st.caller), st.poolId, st.hookData).jobId)), st.expect, what);
        assert.equal(job, st.jobId ?? undefined, `${what} jobId`);
        break;
      }
      case "open":
        assert.equal(outcome(m, () => minters[st.consumer]!.open(ctx(p.poolManager), lockOf(st.lock))), st.expect, what);
        break;
      case "redeem": {
        let r: string[] | undefined;
        assert.equal(outcome(m, () => (r = tuple(minters[st.consumer]!.redeem(ctx(st.caller), st.lockId, big(st.epoch), s!, st.proof)))), st.expect, what);
        assert.deepEqual(r, st.payouts ?? undefined, `${what} payouts`);
        break;
      }
      case "reclaim": {
        let r: string[] | undefined;
        assert.equal(outcome(m, () => (r = tuple(minters[st.consumer]!.reclaim(ctx(st.caller), st.lockId, big(st.epoch), st.attestation)))), st.expect, what);
        assert.deepEqual(r, st.payouts ?? undefined, `${what} payouts`);
        break;
      }
      case "consume": {
        let f: Lib.UnservedFacts | undefined;
        assert.equal(outcome(m, () => (f = vf.verifyUnserved(st.genesis, st.channelId, big(st.epoch), st.attestation, st.caller))), st.expect, what);
        if (st.expect === "OK") assert.deepEqual([f!.lastFinalizedHeight.toString(), f!.owed.toString()], [st.lastFinalizedHeight, st.owed], `${what} facts`);
        break;
      }
      case "recordServed":
        assert.equal(outcome(m, () => vf.recordServed(big(st.epoch), s!, st.proof)), st.expect, what);
        break;
      case "recordUnserved": {
        const r = m.unservedFromJson(st.record);
        assert.equal(m.unservedLeafOf(r), st.leaf, `${what} leaf`);
        assert.equal(outcome(m, () => vf.recordUnserved(big(st.epoch), r, st.proof)), st.expect, what);
        break;
      }
      case "proveConflict": {
        const r = m.unservedFromJson(st.record);
        assert.equal(m.unservedLeafOf(r), st.unservedLeaf, `${what} unserved leaf`);
        assert.equal(outcome(m, () => vf.proveConflict(big(st.sEpoch), s!, st.sProof, big(st.uEpoch), r, st.uProof)), st.expect, what);
        break;
      }
      case "proveDoubleUnserved": {
        const r1 = m.unservedFromJson(st.record1);
        const r2 = m.unservedFromJson(st.record2);
        assert.equal(m.unservedLeafOf(r1), st.leaf1, `${what} leaf1`);
        assert.equal(m.unservedLeafOf(r2), st.leaf2, `${what} leaf2`);
        assert.equal(outcome(m, () => vf.proveDoubleUnserved(big(st.e1), r1, st.proof1, big(st.e2), r2, st.proof2)), st.expect, what);
        break;
      }
      case "check": {
        assert.deepEqual([vf.isServed(st.channelId), vf.isUnserved(st.channelId), vf.frozen], [st.served, st.unserved, st.frozen], what);
        for (const sp of st.spent as J[]) {
          const c = (p.minter.consumers[sp.consumer] ?? sp.consumer) as Hex;
          assert.equal(vf.isSpent(c, p.genesis, st.channelId), sp.spent, `${what} spent by ${sp.consumer}`);
        }
        break;
      }
      default:
        throw new Error(`unknown op ${String(st.op)}`);
    }
  }
}

export function replayAllV3(m: M, v: J): void {
  replayFormatV3(m, v);
  replayScenarioV3(m, v);
}
