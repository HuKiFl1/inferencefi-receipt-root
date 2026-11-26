import type { Hex } from "../bytes.js";
import { ErrorCode, fail } from "../errors.js";
import type { FlopReceiptRootModel } from "../format/receiptRoot.js";
import type { Settlement } from "../format/settlement.js";
import {
  type UnservedRecord,
  decodeUnservedAttestation,
  unservedKeyOf,
  unservedLeafOf,
  verifyUnservedInRoots,
} from "../format/unserved.js";
import type { UnservedAttestor, UnservedFacts } from "./minter.js";

/** What a Settled-paying consumer calls so a served channel can never be reclaimed, and vice versa. */
export interface ServedRegistry {
  recordServed(epoch: bigint, s: Settlement, proof: readonly Hex[]): void;
}

/**
 * The real replacement for `UNSERVED_ATTESTOR_STUB`. It proves "unserved" from
 * a FlopUnservedLeaf in the same FlopReceiptRoot tree as the Settled leaves,
 * and keeps the one piece of cross-consumer state that rules out double-dipping:
 * which channels have been seen served and which unserved.
 *
 * - `recordServed` (permissionless, called by the hook and by redeem): a proven
 *   Settled leaf marks its channel served; refused if it was recorded unserved.
 * - `verifyUnserved` (the reclaim path): a proven unserved record marks the
 *   channel unserved; refused if it was seen served; spent once per consumer
 *   and channel, whatever epoch roots it.
 * - `proveConflict` / `proveDoubleUnserved` (permissionless): two attested
 *   facts that cannot both be true freeze the verifier for good.
 */
export class UnservedProofVerifierModel implements UnservedAttestor, ServedRegistry {
  readonly #roots: FlopReceiptRootModel;
  readonly #served = new Set<Hex>();
  readonly #unserved = new Map<Hex, Hex>();
  readonly #spent = new Set<string>();
  #frozen = false;

  constructor(roots: FlopReceiptRootModel) {
    this.#roots = roots;
  }

  checkpoint(): () => void {
    const served = new Set(this.#served);
    const unserved = new Map(this.#unserved);
    const spent = new Set(this.#spent);
    const frozen = this.#frozen;
    return () => {
      this.#served.clear();
      for (const c of served) this.#served.add(c);
      this.#unserved.clear();
      for (const [c, l] of unserved) this.#unserved.set(c, l);
      this.#spent.clear();
      for (const k of spent) this.#spent.add(k);
      this.#frozen = frozen;
    };
  }

  get frozen(): boolean {
    return this.#frozen;
  }
  isServed(channelId: Hex): boolean {
    return this.#served.has(channelId);
  }
  isUnserved(channelId: Hex): boolean {
    return this.#unserved.has(channelId);
  }
  isSpent(consumer: Hex, genesis: Hex, channelId: Hex): boolean {
    return this.#spent.has(`${consumer}:${unservedKeyOf(genesis, channelId)}`);
  }

  verifyUnservedProof(epoch: bigint, u: UnservedRecord, proof: readonly Hex[]): boolean {
    return verifyUnservedInRoots(this.#roots, epoch, u, proof);
  }

  recordServed(epoch: bigint, s: Settlement, proof: readonly Hex[]): void {
    if (!this.#roots.verify(epoch, s, proof)) fail(ErrorCode.ProofRejected, `settlement not proven in epoch ${epoch}`);
    if (this.#unserved.has(s.channelId)) fail(ErrorCode.ChannelUnserved, `channel ${s.channelId} was recorded unserved`);
    this.#served.add(s.channelId);
  }

  recordUnserved(epoch: bigint, u: UnservedRecord, proof: readonly Hex[]): void {
    if (this.#frozen) fail(ErrorCode.VerifierFrozen, "conflicting attestations were proven");
    if (!this.verifyUnservedProof(epoch, u, proof)) fail(ErrorCode.UnservedProofRejected, `unserved record not proven in epoch ${epoch}`);
    if (this.#served.has(u.channelId)) fail(ErrorCode.ChannelServed, `channel ${u.channelId} was seen served`);
    if (!this.#unserved.has(u.channelId)) this.#unserved.set(u.channelId, unservedLeafOf(u));
  }

  verifyUnserved(genesis: Hex, channelId: Hex, epoch: bigint, attestation: Hex, consumer: Hex = `0x${"00".repeat(20)}`): UnservedFacts {
    if (this.#frozen) fail(ErrorCode.VerifierFrozen, "conflicting attestations were proven");
    const a = decodeUnservedAttestation(attestation);
    if (a.record.genesis !== genesis || a.record.channelId !== channelId) fail(ErrorCode.AttestationMismatch, "record is for another genesis or channel");
    if (a.recordEpoch > epoch) fail(ErrorCode.UnservedProofRejected, `record epoch ${a.recordEpoch} is after checkpoint epoch ${epoch}`);
    this.recordUnserved(a.recordEpoch, a.record, a.proof);
    const spent = `${consumer}:${unservedKeyOf(genesis, channelId)}`;
    if (this.#spent.has(spent)) fail(ErrorCode.UnservedSpent, `channel ${channelId} already reclaimed by ${consumer}`);
    this.#spent.add(spent);
    return { lastFinalizedHeight: a.record.openedBlock, owed: 0n };
  }

  /** A Settled leaf and an unserved record for one channel: the attesters signed a contradiction. */
  proveConflict(sEpoch: bigint, s: Settlement, sProof: readonly Hex[], uEpoch: bigint, u: UnservedRecord, uProof: readonly Hex[]): void {
    if (this.#frozen) fail(ErrorCode.VerifierFrozen, "already frozen");
    const both = this.#roots.verify(sEpoch, s, sProof) && this.verifyUnservedProof(uEpoch, u, uProof);
    if (!both || s.genesis !== u.genesis || s.channelId !== u.channelId) fail(ErrorCode.NotAConflict, "not a proven Settled and unserved pair for one channel");
    this.#frozen = true;
  }

  /** Two different unserved records for one channel: also a contradiction, since the close is terminal. */
  proveDoubleUnserved(e1: bigint, u1: UnservedRecord, p1: readonly Hex[], e2: bigint, u2: UnservedRecord, p2: readonly Hex[]): void {
    if (this.#frozen) fail(ErrorCode.VerifierFrozen, "already frozen");
    const both = this.verifyUnservedProof(e1, u1, p1) && this.verifyUnservedProof(e2, u2, p2);
    if (!both || u1.channelId !== u2.channelId || unservedLeafOf(u1) === unservedLeafOf(u2)) {
      fail(ErrorCode.NotAConflict, "not two different proven unserved records for one channel");
    }
    this.#frozen = true;
  }
}
