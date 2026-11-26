import { type Hex, U64_MAX, U128_MAX, bytesToHex, concatBytes, hexToBytes, isHex, utf8 } from "../bytes.js";
import { ErrorCode, fail, isReceiptRootError } from "../errors.js";
import { keccak256 } from "../hash/index.js";
import { bytes32Word, readWord, uintWord, wordToUint } from "./abi.js";
import { EMPTY_ROOT, MAX_PROOF, buildTree, processProof, proofFor } from "./merkle.js";
import type { FlopReceiptRootModel } from "./receiptRoot.js";
import type { RootMsg } from "./rootmsg.js";
import { type Settlement, leafOf, validateSettlement } from "./settlement.js";

/**
 * Proposed second leaf kind for the flop-receipt-root tree: a channel that
 * reached its terminal close on FLOP by expiry, with no Settled or
 * force_settled event in its lifetime. It is a record of a finalized
 * condition, keyed to the block of the terminal close.
 *
 * Unserved ⇔ all of:
 *  1. the channel's terminal transition happened at `closedBlock`, event
 *     `eventIndex`, and it was an expiry close (not Settled, not force_settled);
 *  2. the channel has no Settled or force_settled event at any block from
 *     `openedBlock` to `closedBlock` (and none can follow a terminal close);
 *  3. `closedBlock` is FLOP-finalized and lies inside the epoch's
 *     `[fromBlock, toBlock]`, whose head `toBlockHash` the root message pins.
 */
export interface UnservedRecord {
  readonly genesis: Hex;
  readonly channelId: Hex;
  readonly agent: Hex;
  readonly miner: Hex;
  readonly modelHash: Hex;
  readonly escrow: bigint;
  readonly openedBlock: bigint;
  readonly expiryBlock: bigint;
  readonly closedBlock: bigint;
  readonly closedBlockHash: Hex;
  readonly eventIndex: bigint;
}

export const UNSERVED_LEAF_TYPE =
  "FlopUnservedLeaf(bytes32 genesis,bytes32 channelId,bytes32 agent,bytes32 miner,bytes32 modelHash,uint128 escrow,uint64 openedBlock,uint64 expiryBlock,uint64 closedBlock,bytes32 closedBlockHash,uint32 eventIndex)";
export const UNSERVED_TYPEHASH: Hex = bytesToHex(keccak256(utf8(UNSERVED_LEAF_TYPE)));

/** `abi.encode(UNSERVED_TYPEHASH, ...fields)`: 12 words, 384 bytes (a Settled encoding is 416). */
export const UNSERVED_ENCODING_BYTES = 384;

/** Consumer-side dedupe key: one unserved record per channel, ever. */
export const UNSERVED_KEY_TAG_STRING = "InferenceFi.IF-D8.unservedKey.v1";
export const UNSERVED_KEY_TAG: Hex = bytesToHex(keccak256(utf8(UNSERVED_KEY_TAG_STRING)));

const U32_MAX = (1n << 32n) - 1n;

export function validateUnserved(u: UnservedRecord): void {
  for (const k of ["genesis", "channelId", "agent", "miner", "modelHash", "closedBlockHash"] as const) {
    if (!isHex(u[k], 32)) fail(ErrorCode.INVALID_INPUT, `${k} must be 32 bytes of lowercase 0x-hex`);
  }
  const widths = [
    ["escrow", U128_MAX],
    ["openedBlock", U64_MAX],
    ["expiryBlock", U64_MAX],
    ["closedBlock", U64_MAX],
    ["eventIndex", U32_MAX],
  ] as const;
  for (const [k, max] of widths) {
    const v = u[k];
    if (typeof v !== "bigint" || v < 0n || v > max) fail(ErrorCode.INVALID_INPUT, `${k} = ${String(v)} is out of range`);
  }
  if (u.openedBlock > u.expiryBlock || u.expiryBlock > u.closedBlock) {
    fail(ErrorCode.INVALID_INPUT, `need openedBlock <= expiryBlock <= closedBlock, got ${u.openedBlock}, ${u.expiryBlock}, ${u.closedBlock}`);
  }
}

function unservedWords(u: UnservedRecord): Uint8Array[] {
  return [
    bytes32Word(u.genesis, "genesis"),
    bytes32Word(u.channelId, "channelId"),
    bytes32Word(u.agent, "agent"),
    bytes32Word(u.miner, "miner"),
    bytes32Word(u.modelHash, "modelHash"),
    uintWord(u.escrow, 128, "escrow"),
    uintWord(u.openedBlock, 64, "openedBlock"),
    uintWord(u.expiryBlock, 64, "expiryBlock"),
    uintWord(u.closedBlock, 64, "closedBlock"),
    bytes32Word(u.closedBlockHash, "closedBlockHash"),
    uintWord(u.eventIndex, 32, "eventIndex"),
  ];
}

export function encodeUnserved(u: UnservedRecord): Uint8Array {
  validateUnserved(u);
  return concatBytes(bytes32Word(UNSERVED_TYPEHASH), ...unservedWords(u));
}

/** `keccak256(keccak256(abi.encode(UNSERVED_TYPEHASH, ...)))`: the same double hash as a Settled leaf. */
export function unservedLeafOf(u: UnservedRecord): Hex {
  return bytesToHex(keccak256(keccak256(encodeUnserved(u))));
}

/** `keccak256(abi.encode(UNSERVED_KEY_TAG, genesis, channelId))`. */
export function unservedKeyOf(genesis: Hex, channelId: Hex): Hex {
  return bytesToHex(keccak256(concatBytes(bytes32Word(UNSERVED_KEY_TAG), bytes32Word(genesis, "genesis"), bytes32Word(channelId, "channelId"))));
}

/**
 * The `FlopReceiptRoot.verify` rules applied to an unserved record: not
 * frozen, at most 64 siblings, an accepted non-empty epoch, the contract's
 * genesis, `closedBlock` inside the epoch, and the sorted-pair path to its root.
 */
export function verifyUnservedInRoots(roots: FlopReceiptRootModel, epoch: bigint, u: UnservedRecord, proof: readonly Hex[]): boolean {
  if (roots.frozen || proof.length > MAX_PROOF) return false;
  const e = roots.epochs(epoch);
  if (e === undefined || e.root === EMPTY_ROOT || u.genesis !== roots.genesis) return false;
  if (u.closedBlock < e.fromBlock || u.closedBlock > e.toBlock) return false;
  try {
    return processProof(unservedLeafOf(u), proof) === e.root;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- attestation bytes

/** What a reclaim carries: the epoch that roots the record, the record, and its proof. */
export interface UnservedAttestation {
  readonly recordEpoch: bigint;
  readonly record: UnservedRecord;
  readonly proof: readonly Hex[];
}

const RECORD_WORDS = 11;
const HEAD_WORDS = 1 + RECORD_WORDS + 1;

/** `abi.encode(uint64 recordEpoch, UnservedRecord u, bytes32[] proof)`. */
export function encodeUnservedAttestation(a: UnservedAttestation): Hex {
  validateUnserved(a.record);
  return bytesToHex(
    concatBytes(
      uintWord(a.recordEpoch, 64, "recordEpoch"),
      ...unservedWords(a.record),
      uintWord(BigInt(32 * HEAD_WORDS), 256),
      uintWord(BigInt(a.proof.length), 256),
      ...a.proof.map((p) => bytes32Word(p, "proof element")),
    ),
  );
}

/** Canonical encoding only, like the hookData decoder; any defect is `BadAttestation`. */
export function decodeUnservedAttestation(hex: Hex): UnservedAttestation {
  try {
    const data = hexToBytes(hex);
    const w = (i: number) => readWord(data, i);
    const b32 = (i: number): Hex => bytesToHex(w(i));
    if (wordToUint(w(HEAD_WORDS - 1), 256) !== BigInt(32 * HEAD_WORDS)) fail(ErrorCode.INVALID_INPUT, "non-canonical proof offset");
    const n = wordToUint(w(HEAD_WORDS), 256);
    if (BigInt(data.length) !== 32n * (BigInt(HEAD_WORDS) + 1n + n)) fail(ErrorCode.INVALID_INPUT, "length does not match the proof length");
    const record: UnservedRecord = {
      genesis: b32(1),
      channelId: b32(2),
      agent: b32(3),
      miner: b32(4),
      modelHash: b32(5),
      escrow: wordToUint(w(6), 128),
      openedBlock: wordToUint(w(7), 64),
      expiryBlock: wordToUint(w(8), 64),
      closedBlock: wordToUint(w(9), 64),
      closedBlockHash: b32(10),
      eventIndex: wordToUint(w(11), 32),
    };
    const proof: Hex[] = [];
    for (let i = 0; i < Number(n); i++) proof.push(b32(HEAD_WORDS + 1 + i));
    validateUnserved(record);
    return { recordEpoch: wordToUint(w(0), 64), record, proof };
  } catch (e) {
    if (isReceiptRootError(e, ErrorCode.INVALID_INPUT)) fail(ErrorCode.BadAttestation, e.message);
    throw e;
  }
}

// ---------------------------------------------------------------- JSON

export interface UnservedJson {
  readonly genesis: string;
  readonly channelId: string;
  readonly agent: string;
  readonly miner: string;
  readonly modelHash: string;
  readonly escrow: string;
  readonly openedBlock: string;
  readonly expiryBlock: string;
  readonly closedBlock: string;
  readonly closedBlockHash: string;
  readonly eventIndex: string;
}

export function unservedToJson(u: UnservedRecord): UnservedJson {
  return {
    genesis: u.genesis,
    channelId: u.channelId,
    agent: u.agent,
    miner: u.miner,
    modelHash: u.modelHash,
    escrow: u.escrow.toString(),
    openedBlock: u.openedBlock.toString(),
    expiryBlock: u.expiryBlock.toString(),
    closedBlock: u.closedBlock.toString(),
    closedBlockHash: u.closedBlockHash,
    eventIndex: u.eventIndex.toString(),
  };
}

export function unservedFromJson(j: UnservedJson): UnservedRecord {
  const u: UnservedRecord = {
    genesis: j.genesis.toLowerCase() as Hex,
    channelId: j.channelId.toLowerCase() as Hex,
    agent: j.agent.toLowerCase() as Hex,
    miner: j.miner.toLowerCase() as Hex,
    modelHash: j.modelHash.toLowerCase() as Hex,
    escrow: BigInt(j.escrow),
    openedBlock: BigInt(j.openedBlock),
    expiryBlock: BigInt(j.expiryBlock),
    closedBlock: BigInt(j.closedBlock),
    closedBlockHash: j.closedBlockHash.toLowerCase() as Hex,
    eventIndex: BigInt(j.eventIndex),
  };
  validateUnserved(u);
  return u;
}

// ---------------------------------------------------------------- shared-tree epoch builder

export interface MixedEpochInput {
  readonly genesis: Hex;
  readonly epoch: bigint;
  readonly fromBlock: bigint;
  readonly toBlock: bigint;
  readonly toBlockHash: Hex;
  readonly settlements: readonly Settlement[];
  readonly unserved: readonly UnservedRecord[];
  /**
   * Channels seen in earlier epochs. A builder must refuse an unserved record
   * for a channel that ever settled, and anything for a channel already closed
   * unserved; only it can see the whole history.
   */
  readonly history?: { readonly served: ReadonlySet<Hex>; readonly unserved: ReadonlySet<Hex> };
}

export interface MixedEpoch {
  readonly msg: RootMsg;
  readonly settled: readonly { readonly settlement: Settlement; readonly leaf: Hex; readonly proof: readonly Hex[] }[];
  readonly unserved: readonly { readonly record: UnservedRecord; readonly leaf: Hex; readonly proof: readonly Hex[] }[];
}

/** One sorted-pair tree over both leaf kinds; `count` counts both. */
export function buildMixedEpoch(input: MixedEpochInput): MixedEpoch {
  const inRange = (b: bigint) => b >= input.fromBlock && b <= input.toBlock;
  const settled = new Map<string, Settlement>();
  const servedHere = new Set<Hex>();
  for (const s of input.settlements) {
    validateSettlement(s);
    if (s.genesis !== input.genesis || !inRange(s.settledBlock)) fail(ErrorCode.INVALID_INPUT, `settlement outside this epoch or genesis`);
    const k = `${s.channelId}:${s.settledBlock}:${s.eventIndex}`;
    const prev = settled.get(k);
    if (prev !== undefined && leafOf(prev) !== leafOf(s)) fail(ErrorCode.INVALID_INPUT, `two different settlements for event ${k}`);
    settled.set(k, s);
    servedHere.add(s.channelId);
  }
  const unserved = new Map<Hex, UnservedRecord>();
  for (const u of input.unserved) {
    validateUnserved(u);
    if (u.genesis !== input.genesis || !inRange(u.closedBlock)) fail(ErrorCode.INVALID_INPUT, `unserved record outside this epoch or genesis`);
    const prev = unserved.get(u.channelId);
    if (prev !== undefined && unservedLeafOf(prev) !== unservedLeafOf(u)) fail(ErrorCode.INVALID_INPUT, `two unserved records for channel ${u.channelId}`);
    if (servedHere.has(u.channelId) || input.history?.served.has(u.channelId)) fail(ErrorCode.INVALID_INPUT, `channel ${u.channelId} was served`);
    if (input.history?.unserved.has(u.channelId)) fail(ErrorCode.INVALID_INPUT, `channel ${u.channelId} already closed unserved`);
    unserved.set(u.channelId, u);
  }
  for (const c of servedHere) {
    if (input.history?.unserved.has(c)) fail(ErrorCode.INVALID_INPUT, `channel ${c} settled after closing unserved`);
  }
  const ss = [...settled.values()];
  const us = [...unserved.values()];
  const leaves = [...ss.map(leafOf), ...us.map(unservedLeafOf)];
  const base = { genesis: input.genesis, epoch: input.epoch, fromBlock: input.fromBlock, toBlock: input.toBlock, toBlockHash: input.toBlockHash };
  if (leaves.length === 0) return { msg: { ...base, count: 0n, root: EMPTY_ROOT }, settled: [], unserved: [] };
  const tree = buildTree(leaves);
  return {
    msg: { ...base, count: BigInt(leaves.length), root: tree.root },
    settled: ss.map((s) => ({ settlement: s, leaf: leafOf(s), proof: proofFor(tree, leafOf(s)) })),
    unserved: us.map((u) => ({ record: u, leaf: unservedLeafOf(u), proof: proofFor(tree, unservedLeafOf(u)) })),
  };
}
