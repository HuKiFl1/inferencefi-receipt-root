/**
 * IF-D8 v0.3 vectors: the proposed FlopUnservedLeaf kind, in the same
 * sorted-pair tree and under the same EIP-712 ReceiptRoot as flop-receipt-root
 * v0.3.2's Settled leaves, and the UnservedProofVerifier that a reclaim uses.
 * As in v2, every expected outcome is written by hand and `buildVectorsV3`
 * throws if a model disagrees. All identifiers are synthetic labels.
 */
import {
  ErrorCode,
  FlopReceiptRootModel,
  type Hex,
  LEAF_TYPEHASH,
  type LockInput,
  MAX_PROOF,
  type MixedEpoch,
  OmerMinterConsumerModel,
  ReceiptJobHookModel,
  type RootMsg,
  type Settlement,
  U64_MAX,
  U128_MAX,
  UNSERVED_ENCODING_BYTES,
  UNSERVED_KEY_TAG,
  UNSERVED_KEY_TAG_STRING,
  UNSERVED_LEAF_TYPE,
  UNSERVED_TYPEHASH,
  type UnservedFacts,
  type UnservedRecord,
  UnservedProofVerifierModel,
  ZERO32,
  buildMixedEpoch,
  buildTree,
  bytes32Word,
  bytesToHex,
  concatBytes,
  decodeUnservedAttestation,
  digest712,
  encodeHookData,
  encodeSettlement,
  encodeUnserved,
  encodeUnservedAttestation,
  jobIdOf,
  keccak256,
  leafOf,
  processProof,
  proofFor,
  settlementToJson,
  uintWord,
  unservedKeyOf,
  unservedLeafOf,
  unservedToJson,
  verifyRawProof,
  verifyUnservedInRoots,
} from "../src/index.js";
import {
  EVM_CHAIN_ID,
  GENESIS,
  MODEL_X,
  N,
  O,
  POOL_A,
  POOL_MANAGER,
  type PayoutTuple,
  ROOTS_ADDRESS,
  START_BLOCK,
  W,
  address,
  expectEqual,
  flip,
  label,
  lock,
  outcome,
  selectorOf,
  settle,
  toJson,
  tuple,
} from "./vectors.js";

export interface UnservedOpts {
  readonly ch: string;
  readonly opened: bigint;
  readonly expiry: bigint;
  readonly closed: bigint;
  readonly idx?: bigint;
  readonly escrow?: bigint;
}

export function unserved(o: UnservedOpts): UnservedRecord {
  return {
    genesis: GENESIS,
    channelId: label(`channel/${o.ch}`),
    agent: label(`agent/${o.ch}`),
    miner: label(`miner/${o.ch}`),
    modelHash: MODEL_X,
    escrow: o.escrow ?? 10_000n,
    openedBlock: o.opened,
    expiryBlock: o.expiry,
    closedBlock: o.closed,
    closedBlockHash: label(`block/${o.closed}`),
    eventIndex: o.idx ?? 0n,
  };
}

const U32_MAX = (1n << 32n) - 1n;

/** The leaf of a record with no field-order check, for roots that dishonest attesters could sign. */
function rawUnservedLeaf(u: UnservedRecord): Hex {
  const enc = concatBytes(
    bytes32Word(UNSERVED_TYPEHASH),
    bytes32Word(u.genesis),
    bytes32Word(u.channelId),
    bytes32Word(u.agent),
    bytes32Word(u.miner),
    bytes32Word(u.modelHash),
    uintWord(u.escrow, 128),
    uintWord(u.openedBlock, 64),
    uintWord(u.expiryBlock, 64),
    uintWord(u.closedBlock, 64),
    bytes32Word(u.closedBlockHash),
    uintWord(u.eventIndex, 32),
  );
  return bytesToHex(keccak256(keccak256(enc)));
}

const ATTESTATION_LAYOUT =
  "abi.encode(uint64 recordEpoch, UnservedRecord u, bytes32[] proof): word 0 recordEpoch, words 1-11 the record fields in type order, word 12 the proof offset (416), word 13 the proof length n, then n words; total 448 + 32n bytes, nothing else accepted";

// ---------------------------------------------------------------- static sections

function unservedLeafVectors() {
  const cases: { name: string; u: UnservedRecord }[] = [
    { name: "typical", u: unserved({ ch: "v3-enc-1", opened: 1_234n, expiry: 1_300n, closed: 1_301n, idx: 4n, escrow: 50_000_000_000_000_000n }) },
    { name: "zero", u: { ...unserved({ ch: "v3-enc-2", opened: 0n, expiry: 0n, closed: 0n }), escrow: 0n } },
    { name: "opened = expiry = closed", u: unserved({ ch: "v3-enc-3", opened: 7n, expiry: 7n, closed: 7n }) },
    { name: "uint-boundaries", u: unserved({ ch: "v3-enc-4", opened: U64_MAX, expiry: U64_MAX, closed: U64_MAX, idx: U32_MAX, escrow: U128_MAX }) },
  ];
  return cases.map((c) => {
    const encoding = encodeUnserved(c.u);
    expectEqual(`unserved encoding ${c.name} length`, encoding.length, UNSERVED_ENCODING_BYTES);
    return { name: c.name, record: unservedToJson(c.u), encoding: bytesToHex(encoding), leaf: unservedLeafOf(c.u), key: unservedKeyOf(c.u.genesis, c.u.channelId) };
  });
}

/** One FLOP event seen as both kinds: every shared field equal, yet no byte of the two preimages lines up. */
function crossKindVectors() {
  const s = settle({ ch: "v3-xk", block: 1_500n, idx: 2n, gn: 0n, paid: 0n, burned: 0n });
  const u: UnservedRecord = {
    genesis: s.genesis,
    channelId: s.channelId,
    agent: s.agent,
    miner: s.miner,
    modelHash: s.modelHash,
    escrow: s.escrow,
    openedBlock: s.settledBlock,
    expiryBlock: s.settledBlock,
    closedBlock: s.settledBlock,
    closedBlockHash: s.settledBlockHash,
    eventIndex: s.eventIndex,
  };
  const se = encodeSettlement(s);
  const ue = encodeUnserved(u);
  expectEqual("cross-kind encodings differ in length", [se.length, ue.length], [416, 384]);
  expectEqual("cross-kind first words", [bytesToHex(se.subarray(0, 32)), bytesToHex(ue.subarray(0, 32))], [LEAF_TYPEHASH, UNSERVED_TYPEHASH]);
  expectEqual("cross-kind leaves differ", leafOf(s) === unservedLeafOf(u), false);
  const tree = buildTree([leafOf(s), unservedLeafOf(u)]);
  const sp = proofFor(tree, leafOf(s));
  const up = proofFor(tree, unservedLeafOf(u));
  expectEqual("cross-kind: both members of one tree", [verifyRawProof(tree.root, leafOf(s), sp), verifyRawProof(tree.root, unservedLeafOf(u), up)], [true, true]);
  return {
    settlement: settlementToJson(s),
    record: unservedToJson(u),
    settledEncoding: bytesToHex(se),
    unservedEncoding: bytesToHex(ue),
    settledLeaf: leafOf(s),
    unservedLeaf: unservedLeafOf(u),
    root: tree.root,
    settledProof: sp,
    unservedProof: up,
  };
}

function mixedTreeVectors() {
  const shapes: [number, number][] = [
    [0, 1],
    [1, 1],
    [2, 3],
    [5, 4],
    [1, 8],
  ];
  return shapes.map(([ns, nu]) => {
    const name = `settled=${ns},unserved=${nu}`;
    const settlements = Array.from({ length: ns }, (_, i) => settle({ ch: `v3-mt-${ns}-${nu}-s${i}`, block: 1_000n + BigInt(i), gn: BigInt(i + 1) }));
    const records = Array.from({ length: nu }, (_, i) => unserved({ ch: `v3-mt-${ns}-${nu}-u${i}`, opened: 1_000n, expiry: 1_100n + BigInt(i), closed: 1_200n + BigInt(i), idx: BigInt(i) }));
    const e = buildMixedEpoch({ genesis: GENESIS, epoch: 1n, fromBlock: 1_000n, toBlock: 1_999n, toBlockHash: label("v3/mt/head"), settlements, unserved: records });
    expectEqual(`${name} count`, e.msg.count, BigInt(ns + nu));
    for (const it of e.settled) expectEqual(`${name} settled member`, verifyRawProof(e.msg.root, it.leaf, it.proof), true);
    for (const it of e.unserved) expectEqual(`${name} unserved member`, verifyRawProof(e.msg.root, it.leaf, it.proof), true);
    return mixedEpochJson(name, e);
  });
}

function mixedEpochJson(name: string, e: MixedEpoch) {
  return {
    name,
    msg: e.msg,
    settled: e.settled.map((it) => ({ settlement: settlementToJson(it.settlement), leaf: it.leaf, proof: it.proof })),
    unserved: e.unserved.map((it) => ({ record: unservedToJson(it.record), leaf: it.leaf, proof: it.proof })),
  };
}

/** What an honest attester's epoch builder must refuse: one violation per case. */
function builderCases() {
  const base = { genesis: GENESIS, epoch: 2n, fromBlock: 2_000n, toBlock: 2_999n, toBlockHash: label("v3/bc/head") };
  const servedBefore = settle({ ch: "v3-bc-served", block: 1_500n });
  const unservedBefore = unserved({ ch: "v3-bc-unserved", opened: 1_000n, expiry: 1_400n, closed: 1_500n });
  const history = { served: [servedBefore.channelId], unserved: [unservedBefore.channelId] };
  const okS = settle({ ch: "v3-bc-s", block: 2_100n });
  const okU = unserved({ ch: "v3-bc-u", opened: 2_000n, expiry: 2_400n, closed: 2_500n });
  const sameChannelAsOkS = unserved({ ch: "v3-bc-s", opened: 2_000n, expiry: 2_400n, closed: 2_600n });
  const cases: { name: string; settlements: Settlement[]; records: UnservedRecord[]; expect: string }[] = [
    { name: "honest epoch", settlements: [okS], records: [okU], expect: "OK" },
    { name: "the same record twice is one leaf", settlements: [], records: [okU, okU], expect: "OK" },
    { name: "record closed before the epoch", settlements: [], records: [unserved({ ch: "v3-bc-u", opened: 1_000n, expiry: 1_900n, closed: 1_999n })], expect: ErrorCode.INVALID_INPUT },
    { name: "record closed after the epoch", settlements: [], records: [unserved({ ch: "v3-bc-u", opened: 2_000n, expiry: 2_900n, closed: 3_000n })], expect: ErrorCode.INVALID_INPUT },
    { name: "record of another genesis", settlements: [], records: [{ ...okU, genesis: label("other-genesis") }], expect: ErrorCode.INVALID_INPUT },
    { name: "two different records for one channel", settlements: [], records: [okU, { ...okU, eventIndex: 1n }], expect: ErrorCode.INVALID_INPUT },
    { name: "record for a channel settled in this epoch", settlements: [okS], records: [sameChannelAsOkS], expect: ErrorCode.INVALID_INPUT },
    { name: "record for a channel settled in an earlier epoch", settlements: [], records: [unserved({ ch: "v3-bc-served", opened: 1_000n, expiry: 2_000n, closed: 2_500n })], expect: ErrorCode.INVALID_INPUT },
    { name: "record for a channel already closed unserved", settlements: [], records: [unserved({ ch: "v3-bc-unserved", opened: 1_000n, expiry: 1_400n, closed: 2_500n })], expect: ErrorCode.INVALID_INPUT },
    { name: "settlement for a channel already closed unserved", settlements: [settle({ ch: "v3-bc-unserved", block: 2_100n })], records: [], expect: ErrorCode.INVALID_INPUT },
    { name: "settlement outside the epoch", settlements: [settle({ ch: "v3-bc-s", block: 3_000n })], records: [], expect: ErrorCode.INVALID_INPUT },
  ];
  const h = { served: new Set(history.served), unserved: new Set(history.unserved) };
  for (const c of cases) expectEqual(`builder case ${c.name}`, outcome(() => buildMixedEpoch({ ...base, settlements: c.settlements, unserved: c.records, history: h })), c.expect);
  return {
    epoch: base,
    history,
    cases: cases.map((c) => ({ name: c.name, settlements: c.settlements.map(settlementToJson), records: c.records.map(unservedToJson), expect: c.expect })),
  };
}

/** `verify`'s rules for the unserved kind, against roots the honest builder would never produce. */
function unservedVerifyCases() {
  const base = { genesis: GENESIS, epoch: 1n, fromBlock: 5_000n, toBlock: 5_999n, toBlockHash: label("v3/block/5999") };
  const sib = (n: number) => Array.from({ length: n }, (_, i) => label(`v3/sibling/${i}`));
  const at = (closed: bigint, o: Partial<UnservedRecord> = {}): UnservedRecord => ({ ...unserved({ ch: `v3-verify-${closed}`, opened: 4_000n, expiry: 4_500n, closed }), ...o });
  type Opt = { verifyEpoch?: bigint; count?: bigint; root?: Hex };
  const one = (name: string, x: UnservedRecord, proof: readonly Hex[], expect: boolean, o: Opt = {}) => {
    const msg: RootMsg = { ...base, count: o.count ?? 1n, root: o.root ?? processProof(rawUnservedLeaf(x), proof) };
    return { name, msg, epoch: o.verifyEpoch ?? 1n, record: x, proof, expect };
  };
  const edge = buildTree([unservedLeafOf(at(5_000n)), unservedLeafOf(at(5_999n))]);
  const cases = [
    one("proof of exactly MAX_PROOF siblings", at(5_100n), sib(MAX_PROOF), true),
    one("proof of MAX_PROOF + 1 siblings under a signed root", at(5_100n), sib(MAX_PROOF + 1), false),
    one("record of another genesis inside a signed root", at(5_100n, { genesis: label("other-genesis") }), sib(2), false),
    one("closed one block before the epoch", at(4_999n), sib(2), false),
    one("closed one block after the epoch", at(6_000n), sib(2), false),
    one("closed on the first block", at(5_000n), proofFor(edge, unservedLeafOf(at(5_000n))), true, { count: 2n, root: edge.root }),
    one("closed on the last block", at(5_999n), proofFor(edge, unservedLeafOf(at(5_999n))), true, { count: 2n, root: edge.root }),
    one("expiry after the close, under a signed root", at(5_100n, { expiryBlock: 5_101n }), sib(2), false),
    one("opened after expiry, under a signed root", at(5_100n, { openedBlock: 4_600n }), sib(2), false),
    one("epoch that was never submitted", at(5_100n), sib(2), false, { verifyEpoch: 2n }),
    one("empty epoch", at(5_100n), [], false, { count: 0n, root: ZERO32 }),
  ];
  for (const c of cases) {
    const m = new FlopReceiptRootModel({ genesis: GENESIS, startBlock: base.fromBlock, chainId: EVM_CHAIN_ID, verifyingContract: ROOTS_ADDRESS });
    m.submit(c.msg, true);
    expectEqual(`unserved verify case ${c.name}`, verifyUnservedInRoots(m, c.epoch, c.record, c.proof), c.expect);
  }
  return cases.map((c) => ({ ...c, record: unservedToJson(c.record), digest: digest712(c.msg, EVM_CHAIN_ID, ROOTS_ADDRESS) }));
}

/** One (recordEpoch, record, proof) has exactly one accepted attestation byte string. */
function attestationCases() {
  const d = { recordEpoch: 7n, record: unserved({ ch: "v3-att", opened: 1_000n, expiry: 1_100n, closed: 1_234n, idx: 5n }), proof: [label("v3/p/0"), label("v3/p/1")] };
  const ok = encodeUnservedAttestation(d);
  const body = ok.slice(2);
  const words = Array.from({ length: body.length / 64 }, (_, i) => body.slice(64 * i, 64 * (i + 1)));
  const join = (ws: string[]): Hex => `0x${ws.join("")}`;
  const num = (n: bigint) => n.toString(16).padStart(64, "0");
  const dirty = (i: number) => words.map((w, j) => (j === i ? `01${w.slice(2)}` : w));
  const put = (i: number, w: string) => words.map((x, j) => (j === i ? w : x));
  const cases = [
    { name: "canonical", hex: ok, expect: "OK" },
    { name: "canonical, empty proof", hex: encodeUnservedAttestation({ ...d, proof: [] }), expect: "OK" },
    { name: "trailing zero word", hex: join([...words, "00".repeat(32)]), expect: "BadAttestation" },
    { name: "proof offset 448 with a padding word", hex: join([...words.slice(0, 12), num(448n), "00".repeat(32), ...words.slice(13)]), expect: "BadAttestation" },
    { name: "proof offset 448, nothing else changed", hex: join(put(12, num(448n))), expect: "BadAttestation" },
    { name: "dirty high bits in recordEpoch", hex: join(dirty(0)), expect: "BadAttestation" },
    { name: "dirty high bits in escrow", hex: join(dirty(6)), expect: "BadAttestation" },
    { name: "dirty high bits in openedBlock", hex: join(dirty(7)), expect: "BadAttestation" },
    { name: "dirty high bits in closedBlock", hex: join(dirty(9)), expect: "BadAttestation" },
    { name: "dirty high bits in eventIndex", hex: join(dirty(11)), expect: "BadAttestation" },
    { name: "proof length larger than the data", hex: join(put(13, num(3n))), expect: "BadAttestation" },
    { name: "proof length 2^255", hex: join(put(13, num(1n << 255n))), expect: "BadAttestation" },
    { name: "openedBlock after expiryBlock", hex: join(put(7, num(1_101n))), expect: "BadAttestation" },
    { name: "expiryBlock after closedBlock", hex: join(put(8, num(1_235n))), expect: "BadAttestation" },
    { name: "cut inside the head", hex: join(words.slice(0, 10)), expect: "BadAttestation" },
    { name: "empty", hex: "0x" as Hex, expect: "BadAttestation" },
  ];
  for (const c of cases) expectEqual(`attestation case ${c.name}`, outcome(() => decodeUnservedAttestation(c.hex)), c.expect);
  expectEqual("attestation canonical length", (ok.length - 2) / 2, 448 + 32 * d.proof.length);
  return { decoded: { ...d, record: unservedToJson(d.record) }, cases: cases.map((c) => ({ ...c, selector: selectorOf(c.expect) })) };
}

// ---------------------------------------------------------------- scenario

type MinterKey = "m1" | "m2";
type VerifierKey = "main" | "aux" | "fresh";
type Spent = { consumer: MinterKey | Hex; spent: boolean };

type Step =
  | { op: "submit"; note: string; msg: RootMsg; quorum: boolean; expect: string }
  | { op: "freeze"; note: string; msgA: RootMsg; msgB: RootMsg; expect: string }
  | { op: "tag"; note: string; caller: Hex; poolId: Hex; epoch: bigint; settlement: Settlement; proof: readonly Hex[]; expect: string; jobId?: Hex }
  | { op: "open"; note: string; consumer: MinterKey; lock: LockInput; expect: string }
  | { op: "redeem"; note: string; consumer: MinterKey; caller: Hex; lockId: Hex; epoch: bigint; settlement: Settlement; proof: readonly Hex[]; expect: string; payouts?: PayoutTuple }
  | { op: "reclaim"; note: string; consumer: MinterKey; caller: Hex; lockId: Hex; epoch: bigint; attestation: Hex; expect: string; payouts?: PayoutTuple }
  | { op: "consume"; note: string; verifier: VerifierKey; caller: Hex; genesis: Hex; channelId: Hex; epoch: bigint; attestation: Hex; expect: string; lastFinalizedHeight?: bigint; owed?: bigint }
  | { op: "recordServed"; note: string; verifier: VerifierKey; caller: Hex; epoch: bigint; settlement: Settlement; proof: readonly Hex[]; expect: string }
  | { op: "recordUnserved"; note: string; verifier: VerifierKey; caller: Hex; epoch: bigint; record: UnservedRecord; proof: readonly Hex[]; expect: string }
  | { op: "proveConflict"; note: string; verifier: VerifierKey; caller: Hex; sEpoch: bigint; settlement: Settlement; sProof: readonly Hex[]; uEpoch: bigint; record: UnservedRecord; uProof: readonly Hex[]; expect: string }
  | { op: "proveDoubleUnserved"; note: string; verifier: VerifierKey; caller: Hex; e1: bigint; record1: UnservedRecord; proof1: readonly Hex[]; e2: bigint; record2: UnservedRecord; proof2: readonly Hex[]; expect: string }
  | { op: "check"; note: string; verifier: VerifierKey; channelId: Hex; served: boolean; unserved: boolean; frozen: boolean; spent: readonly Spent[] };

export const MINTER_1 = address("v3/minter-1");
export const MINTER_2 = address("v3/minter-2");
const STRANGER = address("v3/stranger");
const CONSUMER_X = address("v3/consumer-X");

function scenario() {
  // Epoch 1 (1000..1999) and epoch 2 (2000..2999) are honest mixed epochs. Epoch 3 (3000..3999) is
  // a root that a dishonest quorum could sign: every contradiction in it must be refused or provable.
  const s = {
    a: settle({ ch: "v3-A", block: 1_100n }),
    b: settle({ ch: "v3-B", block: 1_200n, idx: 1n }),
    c: settle({ ch: "v3-C", block: 2_100n, gn: 1_000n }),
    u3Settled: settle({ ch: "v3-U3", block: 3_050n, gn: 1_000n }),
  };
  const u = {
    u1: unserved({ ch: "v3-U1", opened: 1_400n, expiry: 1_480n, closed: 1_500n }),
    u2: unserved({ ch: "v3-U2", opened: 1_900n, expiry: 1_950n, closed: 1_990n, idx: 1n }),
    u3: unserved({ ch: "v3-U3", opened: 2_000n, expiry: 2_400n, closed: 2_500n }),
    a: unserved({ ch: "v3-A", opened: 1_000n, expiry: 3_000n, closed: 3_100n }),
    b: unserved({ ch: "v3-B", opened: 1_000n, expiry: 3_000n, closed: 3_150n }),
    c: unserved({ ch: "v3-C", opened: 1_000n, expiry: 3_000n, closed: 3_200n }),
    u1Again: unserved({ ch: "v3-U1", opened: 1_400n, expiry: 1_480n, closed: 3_300n }),
  };
  const e1 = buildMixedEpoch({ genesis: GENESIS, epoch: 1n, fromBlock: 1_000n, toBlock: 1_999n, toBlockHash: label("v3/block/1999"), settlements: [s.a, s.b], unserved: [u.u1, u.u2] });
  const history = { served: new Set([s.a.channelId, s.b.channelId]), unserved: new Set([u.u1.channelId, u.u2.channelId]) };
  const e2 = buildMixedEpoch({ genesis: GENESIS, epoch: 2n, fromBlock: 2_000n, toBlock: 2_999n, toBlockHash: label("v3/block/2999"), settlements: [s.c], unserved: [u.u3], history });
  const e3In = { genesis: GENESIS, epoch: 3n, fromBlock: 3_000n, toBlock: 3_999n, toBlockHash: label("v3/block/3999"), settlements: [s.u3Settled], unserved: [u.a, u.b, u.c, u.u1Again] };
  const history2 = { served: new Set([...history.served, s.c.channelId]), unserved: new Set([...history.unserved, u.u3.channelId]) };
  expectEqual("the honest builder refuses epoch 3", outcome(() => buildMixedEpoch({ ...e3In, history: history2 })), ErrorCode.INVALID_INPUT);
  const e3 = buildMixedEpoch(e3In);

  const pfS = (e: MixedEpoch, x: Settlement) => e.settled.find((i) => i.leaf === leafOf(x))!.proof;
  const pfU = (e: MixedEpoch, x: UnservedRecord) => e.unserved.find((i) => i.leaf === unservedLeafOf(x))!.proof;
  const att = (recordEpoch: bigint, x: UnservedRecord, proof: readonly Hex[]): Hex => encodeUnservedAttestation({ recordEpoch, record: x, proof });
  const forgedU = (e: MixedEpoch, x: UnservedRecord) => [flip(pfU(e, x)[0]!), ...pfU(e, x).slice(1)];
  const forgedS = (e: MixedEpoch, x: Settlement) => [flip(pfS(e, x)[0]!), ...pfS(e, x).slice(1)];
  const OK_RECLAIM: PayoutTuple = [0n, 0n, O(3n), O(1n), 0n, 0n];

  const L = {
    u1: lock("v3-L-U1", "v3-U1"),
    u2: lock("v3-L-U2", "v3-U2"),
    a: lock("v3-L-A", "v3-A"),
    b: lock("v3-L-B", "v3-B"),
    c: lock("v3-L-C", "v3-C"),
    u3: lock("v3-L-U3", "v3-U3"),
  };
  const M2 = { u1: lock("v3-M2-U1", "v3-U1"), u3: lock("v3-M2-U3", "v3-U3") };

  const tag = (note: string, e: MixedEpoch, x: Settlement, expect: string, proof?: readonly Hex[]): Step => ({
    op: "tag",
    note,
    caller: POOL_MANAGER,
    poolId: POOL_A,
    epoch: e.msg.epoch,
    settlement: x,
    proof: proof ?? pfS(e, x),
    expect,
    ...(expect === "OK" ? { jobId: jobIdOf(x) } : {}),
  });
  const open = (consumer: MinterKey, l: LockInput): Step => ({ op: "open", note: `${consumer} opens ${l.lockId.slice(0, 10)}`, consumer, lock: l, expect: "OK" });
  const reclaim = (note: string, consumer: MinterKey, l: LockInput, epoch: bigint, attestation: Hex, expect: string, payouts?: PayoutTuple): Step => ({
    op: "reclaim",
    note,
    consumer,
    caller: l.lender,
    lockId: l.lockId,
    epoch,
    attestation,
    expect,
    ...(payouts ? { payouts } : {}),
  });
  const redeem = (note: string, consumer: MinterKey, l: LockInput, e: MixedEpoch, x: Settlement, expect: string, payouts?: PayoutTuple): Step => ({
    op: "redeem",
    note,
    consumer,
    caller: l.provider,
    lockId: l.lockId,
    epoch: e.msg.epoch,
    settlement: x,
    proof: pfS(e, x),
    expect,
    ...(payouts ? { payouts } : {}),
  });
  const consume = (note: string, epoch: bigint, x: UnservedRecord, attestation: Hex, expect: string, verifier: VerifierKey = "main"): Step => ({
    op: "consume",
    note,
    verifier,
    caller: CONSUMER_X,
    genesis: GENESIS,
    channelId: x.channelId,
    epoch,
    attestation,
    expect,
    ...(expect === "OK" ? { lastFinalizedHeight: x.openedBlock, owed: 0n } : {}),
  });
  const check = (note: string, channelId: Hex, served: boolean, unservedNow: boolean, frozen: boolean, spent: readonly Spent[] = [], verifier: VerifierKey = "main"): Step => ({
    op: "check",
    note,
    verifier,
    channelId,
    served,
    unserved: unservedNow,
    frozen,
    spent,
  });
  const conflict = (note: string, sE: MixedEpoch, x: Settlement, sProof: readonly Hex[], uE: MixedEpoch, y: UnservedRecord, uProof: readonly Hex[], expect: string): Step => ({
    op: "proveConflict",
    note,
    verifier: "main",
    caller: STRANGER,
    sEpoch: sE.msg.epoch,
    settlement: x,
    sProof,
    uEpoch: uE.msg.epoch,
    record: y,
    uProof,
    expect,
  });
  const doubleU = (note: string, verifier: VerifierKey, a: [MixedEpoch, UnservedRecord], b: [MixedEpoch, UnservedRecord], expect: string): Step => ({
    op: "proveDoubleUnserved",
    note,
    verifier,
    caller: STRANGER,
    e1: a[0].msg.epoch,
    record1: a[1],
    proof1: pfU(a[0], a[1]),
    e2: b[0].msg.epoch,
    record2: b[1],
    proof2: pfU(b[0], b[1]),
    expect,
  });

  /** A Settled-shaped reading of U1's fields, under U1's proof. */
  const u1AsSettlement: Settlement = {
    genesis: u.u1.genesis,
    channelId: u.u1.channelId,
    settledBlock: u.u1.closedBlock,
    settledBlockHash: u.u1.closedBlockHash,
    eventIndex: u.u1.eventIndex,
    agent: u.u1.agent,
    miner: u.u1.miner,
    modelHash: u.u1.modelHash,
    aggregateGn: 1n,
    minerPaid: 0n,
    burned: 0n,
    escrow: u.u1.escrow,
  };
  /** An unserved-shaped reading of B's Settled fields, under B's proof. */
  const bAsUnserved: UnservedRecord = {
    genesis: s.b.genesis,
    channelId: s.b.channelId,
    agent: s.b.agent,
    miner: s.b.miner,
    modelHash: s.b.modelHash,
    escrow: s.b.escrow,
    openedBlock: s.b.settledBlock,
    expiryBlock: s.b.settledBlock,
    closedBlock: s.b.settledBlock,
    closedBlockHash: s.b.settledBlockHash,
    eventIndex: s.b.eventIndex,
  };

  const steps: Step[] = [
    { op: "submit", note: "epoch 1: two Settled and two unserved leaves in one tree", msg: e1.msg, quorum: true, expect: "OK" },
    tag("pool A tags A@1100; the hook records A served", e1, s.a, "OK"),
    check("A is served", s.a.channelId, true, false, false),
    ...Object.values(L).map((l) => open("m1", l)),
    ...Object.values(M2).map((l) => open("m2", l)),

    // ---- reclaim on a proven unserved record
    reclaim("U1 unserved: opened 1400, 1400 + 100 + 20 <= 1999; lender 3, payer 1", "m1", L.u1, 1n, att(1n, u.u1, pfU(e1, u.u1)), "OK", OK_RECLAIM),
    check("U1 unserved, spent by m1 only", u.u1.channelId, false, true, false, [{ consumer: "m1", spent: true }, { consumer: "m2", spent: false }]),
    reclaim("the lock is terminal", "m1", L.u1, 1n, att(1n, u.u1, pfU(e1, u.u1)), "AlreadySettled"),
    reclaim("U2 opened 1900: 1999 < 2020", "m1", L.u2, 1n, att(1n, u.u2, pfU(e1, u.u2)), "TimeoutNotReached"),
    check("the failed reclaim left no trace", u.u2.channelId, false, false, false, [{ consumer: "m1", spent: false }]),
    reclaim("record of another channel", "m1", L.a, 1n, att(1n, u.u1, pfU(e1, u.u1)), "AttestationMismatch"),
    reclaim("record of another genesis", "m1", L.u2, 1n, att(1n, { ...u.u2, genesis: label("other-genesis") }, pfU(e1, u.u2)), "AttestationMismatch"),
    reclaim("forged proof", "m1", L.u2, 1n, att(1n, u.u2, forgedU(e1, u.u2)), "UnservedProofRejected"),
    reclaim("record epoch after the checkpoint epoch", "m1", L.u2, 1n, att(2n, u.u2, pfU(e1, u.u2)), "UnservedProofRejected"),
    reclaim("non-canonical attestation (trailing word)", "m1", L.u2, 1n, `${att(1n, u.u2, pfU(e1, u.u2))}${"00".repeat(32)}` as Hex, "BadAttestation"),
    reclaim("empty attestation", "m1", L.u2, 1n, "0x", "BadAttestation"),
    reclaim("cross-kind: B's Settled leaf read as an unserved record", "m1", L.b, 1n, att(1n, bAsUnserved, pfS(e1, s.b)), "UnservedProofRejected"),
    tag("cross-kind: U1's unserved leaf read as a Settlement", e1, u1AsSettlement, "ProofRejected", pfU(e1, u.u1)),

    // ---- the spend nullifier is per consumer and per channel, not per epoch
    consume("consumer X spends U1", 1n, u.u1, att(1n, u.u1, pfU(e1, u.u1)), "OK"),
    consume("consumer X again", 1n, u.u1, att(1n, u.u1, pfU(e1, u.u1)), "UnservedSpent"),
    { op: "submit", note: "epoch 2", msg: e2.msg, quorum: true, expect: "OK" },
    consume("consumer X replays U1 under the epoch-2 checkpoint", 2n, u.u1, att(1n, u.u1, pfU(e1, u.u1)), "UnservedSpent"),
    reclaim("epoch 1 is no longer the latest root", "m1", L.u2, 1n, att(1n, u.u2, pfU(e1, u.u2)), "StaleRoot"),
    reclaim("U2's epoch-1 record under the epoch-2 checkpoint: 2999 >= 2020", "m1", L.u2, 2n, att(1n, u.u2, pfU(e1, u.u2)), "OK", OK_RECLAIM),
    reclaim("m2's own lock on U1: another consumer, its own escrow", "m2", M2.u1, 2n, att(1n, u.u1, pfU(e1, u.u1)), "OK", OK_RECLAIM),
    check("U1 spent by m1, m2 and X", u.u1.channelId, false, true, false, [{ consumer: "m1", spent: true }, { consumer: "m2", spent: true }, { consumer: CONSUMER_X, spent: true }]),
    reclaim("U3's record presented as epoch 1", "m1", L.u3, 2n, att(1n, u.u3, pfU(e2, u.u3)), "UnservedProofRejected"),
    consume("U3's record presented as the unsubmitted epoch 3", 3n, u.u3, att(3n, u.u3, pfU(e2, u.u3)), "UnservedProofRejected"),
    consume("U3's epoch-2 record under the older epoch-1 checkpoint", 1n, u.u3, att(2n, u.u3, pfU(e2, u.u3)), "UnservedProofRejected"),
    consume("consumer X spends U3", 2n, u.u3, att(2n, u.u3, pfU(e2, u.u3)), "OK"),

    // ---- every path that pays on a Settled leaf records the channel served
    redeem("redeem C@2100: 1000 G_n = 1 OMER; the minter records C served", "m1", L.c, e2, s.c, "OK", [O(1n), O(1n), O(3n), 0n, 0n, 0n]),
    { op: "recordServed", note: "anyone may record B served", verifier: "main", caller: STRANGER, epoch: 1n, settlement: s.b, proof: pfS(e1, s.b), expect: "OK" },
    { op: "recordServed", note: "forged Settled proof", verifier: "main", caller: STRANGER, epoch: 1n, settlement: s.b, proof: forgedS(e1, s.b), expect: "ProofRejected" },
    check("C is served", s.c.channelId, true, false, false),
    check("B is served", s.b.channelId, true, false, false),

    // ---- a contradicting root: refused at every consumer, then provable
    { op: "submit", note: "epoch 3: a quorum signs a Settled for U3 and unserved records for A, B, C and U1 again", msg: e3.msg, quorum: true, expect: "OK" },
    tag("U3 was recorded unserved: the hook refuses its Settled leaf", e3, s.u3Settled, "ChannelUnserved"),
    redeem("m2's lock on U3: the redeem is refused", "m2", M2.u3, e3, s.u3Settled, "ChannelUnserved"),
    { op: "recordServed", note: "U3 cannot be recorded served", verifier: "main", caller: STRANGER, epoch: 3n, settlement: s.u3Settled, proof: pfS(e3, s.u3Settled), expect: "ChannelUnserved" },
    reclaim("A was tagged by the hook: no reclaim", "m1", L.a, 3n, att(3n, u.a, pfU(e3, u.a)), "ChannelServed"),
    reclaim("B was recorded served by a stranger: no reclaim", "m1", L.b, 3n, att(3n, u.b, pfU(e3, u.b)), "ChannelServed"),
    consume("C was redeemed: no consumer may spend its unserved record", 3n, u.c, att(3n, u.c, pfU(e3, u.c)), "ChannelServed"),
    { op: "recordUnserved", note: "A cannot be recorded unserved", verifier: "main", caller: STRANGER, epoch: 3n, record: u.a, proof: pfU(e3, u.a), expect: "ChannelServed" },
    { op: "recordUnserved", note: "recording U1 unserved again is a no-op", verifier: "main", caller: STRANGER, epoch: 1n, record: u.u1, proof: pfU(e1, u.u1), expect: "OK" },
    conflict("B's Settled and U1's record are different channels", e1, s.b, pfS(e1, s.b), e1, u.u1, pfU(e1, u.u1), "NotAConflict"),
    conflict("A's Settled with a forged unserved proof", e1, s.a, pfS(e1, s.a), e3, u.a, forgedU(e3, u.a), "NotAConflict"),
    conflict("A settled in epoch 1 and closed unserved in epoch 3: freeze", e1, s.a, pfS(e1, s.a), e3, u.a, pfU(e3, u.a), "OK"),
    check("the verifier is frozen", s.a.channelId, true, false, true),
    conflict("already frozen", e1, s.a, pfS(e1, s.a), e3, u.a, pfU(e3, u.a), "VerifierFrozen"),
    reclaim("no reclaim through a frozen verifier", "m1", L.u3, 3n, att(2n, u.u3, pfU(e2, u.u3)), "VerifierFrozen"),
    consume("no spend through a frozen verifier", 3n, u.u3, att(2n, u.u3, pfU(e2, u.u3)), "VerifierFrozen"),
    { op: "recordUnserved", note: "no unserved record through a frozen verifier", verifier: "main", caller: STRANGER, epoch: 1n, record: u.u1, proof: pfU(e1, u.u1), expect: "VerifierFrozen" },
    doubleU("main is frozen", "main", [e1, u.u1], [e3, u.u1Again], "VerifierFrozen"),
    doubleU("the same record twice is not a conflict", "aux", [e1, u.u1], [e1, u.u1], "NotAConflict"),
    doubleU("two unserved records for U1 in epochs 1 and 3: freeze", "aux", [e1, u.u1], [e3, u.u1Again], "OK"),
    doubleU("aux is frozen", "aux", [e1, u.u1], [e3, u.u1Again], "VerifierFrozen"),
    check("aux is frozen and recorded nothing", u.u1.channelId, false, false, true, [], "aux"),

    // ---- FlopReceiptRoot's own freeze stops everything first
    { op: "freeze", note: "two quorum-signed roots for epoch 3", msgA: e3.msg, msgB: { ...e3.msg, root: label("v3/rival-root") }, expect: "OK" },
    reclaim("frozen roots: the minter refuses before asking the verifier", "m1", L.u3, 3n, att(2n, u.u3, pfU(e2, u.u3)), "RootsFrozen"),
    consume("frozen roots: an unfrozen verifier proves no unserved record", 3n, u.u3, att(2n, u.u3, pfU(e2, u.u3)), "UnservedProofRejected", "fresh"),
    { op: "recordServed", note: "frozen roots verify no Settled leaf", verifier: "main", caller: STRANGER, epoch: 1n, settlement: s.b, proof: pfS(e1, s.b), expect: "ProofRejected" },
  ];

  // ---- run the models and hold them to the expectations above
  const roots = new FlopReceiptRootModel({ genesis: GENESIS, startBlock: START_BLOCK, chainId: EVM_CHAIN_ID, verifyingContract: ROOTS_ADDRESS });
  const verifiers = { main: new UnservedProofVerifierModel(roots), aux: new UnservedProofVerifierModel(roots), fresh: new UnservedProofVerifierModel(roots) };
  const v = verifiers.main;
  const hook = new ReceiptJobHookModel(roots, { evmChainId: EVM_CHAIN_ID, poolManager: POOL_MANAGER, pools: [{ poolId: POOL_A, modelHashes: [MODEL_X] }], served: v });
  const mp = { evmChainId: EVM_CHAIN_ID, stalenessBlocks: N, challengeWindowBlocks: W, reclaimPolicy: "channel-parties" as const, served: v };
  const minters = { m1: new OmerMinterConsumerModel(roots, v, { ...mp, address: MINTER_1 }), m2: new OmerMinterConsumerModel(roots, v, { ...mp, address: MINTER_2 }) };
  const minterAddress = { m1: MINTER_1, m2: MINTER_2 };
  const ctx = (caller: Hex = POOL_MANAGER) => ({ chainId: EVM_CHAIN_ID, caller });

  for (const [i, st] of steps.entries()) {
    const what = `v3 scenario step ${i} (${st.note})`;
    switch (st.op) {
      case "submit":
        expectEqual(what, outcome(() => roots.submit(st.msg, st.quorum)), st.expect);
        break;
      case "freeze":
        expectEqual(what, outcome(() => roots.freeze(st.msgA, true, st.msgB, true)), st.expect);
        break;
      case "tag": {
        let job: Hex | undefined;
        expectEqual(what, outcome(() => (job = hook.tag(ctx(st.caller), st.poolId, encodeHookData(st)).jobId)), st.expect);
        expectEqual(`${what} jobId`, job, st.jobId);
        break;
      }
      case "open":
        expectEqual(what, outcome(() => minters[st.consumer].open(ctx(), st.lock)), st.expect);
        break;
      case "redeem": {
        let p: PayoutTuple | undefined;
        expectEqual(what, outcome(() => (p = tuple(minters[st.consumer].redeem(ctx(st.caller), st.lockId, st.epoch, st.settlement, st.proof)))), st.expect);
        expectEqual(`${what} payouts`, p, st.payouts);
        break;
      }
      case "reclaim": {
        let p: PayoutTuple | undefined;
        expectEqual(what, outcome(() => (p = tuple(minters[st.consumer].reclaim(ctx(st.caller), st.lockId, st.epoch, st.attestation)))), st.expect);
        expectEqual(`${what} payouts`, p, st.payouts);
        break;
      }
      case "consume": {
        let f: UnservedFacts | undefined;
        expectEqual(what, outcome(() => (f = verifiers[st.verifier].verifyUnserved(st.genesis, st.channelId, st.epoch, st.attestation, st.caller))), st.expect);
        expectEqual(`${what} facts`, f && [f.lastFinalizedHeight, f.owed], st.expect === "OK" ? [st.lastFinalizedHeight, st.owed] : undefined);
        break;
      }
      case "recordServed":
        expectEqual(what, outcome(() => verifiers[st.verifier].recordServed(st.epoch, st.settlement, st.proof)), st.expect);
        break;
      case "recordUnserved":
        expectEqual(what, outcome(() => verifiers[st.verifier].recordUnserved(st.epoch, st.record, st.proof)), st.expect);
        break;
      case "proveConflict":
        expectEqual(what, outcome(() => verifiers[st.verifier].proveConflict(st.sEpoch, st.settlement, st.sProof, st.uEpoch, st.record, st.uProof)), st.expect);
        break;
      case "proveDoubleUnserved":
        expectEqual(what, outcome(() => verifiers[st.verifier].proveDoubleUnserved(st.e1, st.record1, st.proof1, st.e2, st.record2, st.proof2)), st.expect);
        break;
      case "check": {
        const x = verifiers[st.verifier];
        expectEqual(what, [x.isServed(st.channelId), x.isUnserved(st.channelId), x.frozen], [st.served, st.unserved, st.frozen]);
        for (const sp of st.spent) {
          const c = sp.consumer === "m1" || sp.consumer === "m2" ? minterAddress[sp.consumer] : sp.consumer;
          expectEqual(`${what} spent by ${sp.consumer}`, x.isSpent(c, GENESIS, st.channelId), sp.spent);
        }
        break;
      }
    }
  }

  const jsonSteps = steps.map((st) => {
    const selector = "expect" in st ? selectorOf(st.expect) : undefined;
    switch (st.op) {
      case "submit":
        return { ...st, selector, digest: digest712(st.msg, EVM_CHAIN_ID, ROOTS_ADDRESS) };
      case "tag":
        return { ...st, selector, settlement: settlementToJson(st.settlement), leaf: leafOf(st.settlement), hookData: encodeHookData(st) };
      case "redeem":
      case "recordServed":
        return { ...st, selector, settlement: settlementToJson(st.settlement), leaf: leafOf(st.settlement) };
      case "recordUnserved":
        return { ...st, selector, record: unservedToJson(st.record), leaf: unservedLeafOf(st.record) };
      case "proveConflict":
        return { ...st, selector, settlement: settlementToJson(st.settlement), leaf: leafOf(st.settlement), record: unservedToJson(st.record), unservedLeaf: unservedLeafOf(st.record) };
      case "proveDoubleUnserved":
        return { ...st, selector, record1: unservedToJson(st.record1), record2: unservedToJson(st.record2), leaf1: unservedLeafOf(st.record1), leaf2: unservedLeafOf(st.record2) };
      default:
        return { ...st, selector };
    }
  });

  return {
    params: {
      genesis: GENESIS,
      startBlock: START_BLOCK,
      evmChainId: EVM_CHAIN_ID,
      rootsAddress: ROOTS_ADDRESS,
      attesters: 3,
      threshold: 2,
      poolManager: POOL_MANAGER,
      pools: [{ poolId: POOL_A, modelHashes: [MODEL_X] }],
      minter: {
        stalenessBlocks: N,
        challengeWindowBlocks: W,
        reclaimPolicy: "channel-parties",
        consumers: { m1: MINTER_1, m2: MINTER_2 },
        note: "m1 and m2 share the main verifier as attestor and served registry; the addresses are the TS models' consumer ids (Foundry uses the deployed minters)",
      },
      verifiers: { main: "wired into the hook and both minters", aux: "unwired, same roots", fresh: "unwired, same roots, never frozen" },
    },
    epochs: [e1, e2, e3].map((e, i) => ({ ...mixedEpochJson(`epoch ${i + 1}`, e), honest: i < 2 })),
    steps: jsonSteps,
  };
}

export function buildVectorsV3() {
  return toJson({
    name: "inferencefi-receipt-root",
    version: 3,
    format: {
      extends: "vectors/if-d8-v2.json (flop-receipt-root v0.3.2 format, unchanged)",
      status: "proposal: the unserved leaf kind is not part of flop-receipt-root v0.3.2",
      unservedLeafType: UNSERVED_LEAF_TYPE,
      unservedTypehash: UNSERVED_TYPEHASH,
      settledLeafTypehash: LEAF_TYPEHASH,
      unservedLeaf: "keccak256(keccak256(abi.encode(UNSERVED_TYPEHASH, genesis, channelId, agent, miner, modelHash, escrow, openedBlock, expiryBlock, closedBlock, closedBlockHash, eventIndex)))",
      unservedEncodingBytes: UNSERVED_ENCODING_BYTES,
      settledEncodingBytes: 416,
      fieldRule: "openedBlock <= expiryBlock <= closedBlock",
      tree: "the Settled leaves and the unserved leaves of an epoch form ONE sorted-pair tree; RootMsg and its count cover both kinds",
      verify: "as FlopReceiptRoot.verify: not frozen, proof <= 64, accepted non-empty epoch, contract genesis, fromBlock <= closedBlock <= toBlock, sorted-pair path to the root",
      unservedKey: 'keccak256(abi.encode(UNSERVED_KEY_TAG, genesis, channelId)); UNSERVED_KEY_TAG = keccak256("InferenceFi.IF-D8.unservedKey.v1")',
      unservedKeyTag: UNSERVED_KEY_TAG,
      unservedKeyTagString: UNSERVED_KEY_TAG_STRING,
      attestation: ATTESTATION_LAYOUT,
      reclaimFacts: "lastFinalizedHeight = openedBlock, owed = 0",
    },
    unservedLeaves: unservedLeafVectors(),
    crossKind: crossKindVectors(),
    mixedTrees: mixedTreeVectors(),
    builderCases: builderCases(),
    unservedVerifyCases: unservedVerifyCases(),
    attestationCases: attestationCases(),
    scenario: scenario(),
  });
}

export function serializeVectorsV3(): string {
  return `${JSON.stringify(buildVectorsV3(), null, 2)}\n`;
}
