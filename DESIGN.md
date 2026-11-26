# IF-D8: the hook jobId as a Flop receipt root

**Status:** proposal v0.3 for Inference Finance decision IF-D8, pending the
spec owner and palmer, and pending the remaining answers to
[flop-receipt-root issue #4](https://github.com/xbtMelchizedek/flop-receipt-root/issues/4)
(Q4, the hook jobId, is answered in commit 19042c3 and the comment on that
issue). Nothing here is adopted, deployed or audited.

**This version adopts flop-receipt-root 19042c3** (tag `v0.3.2` plus the
normative jobId; leaf and root format unchanged, commit
`19042c3e05d6cc259ae2c1c67294f558143ac990`). Inference Finance consumers should use one receipt-root format,
and that format is xbtMelchizedek's. This repo no longer defines a leaf, a tree
or a root message of its own. It is the **consumer layer** on top of it: the
hook's jobId mapping, AgentRewards (IF-F11) and OmerMinter (IF-F12), written as
a TypeScript reference, Solidity reference contracts, and shared vectors.

## 0. Recommendation

- **hookData** = `abi.encode(uint64 epoch, Settlement s, bytes32[] proof)`.
- **jobId** is the **event key**, not the leaf hash:
  `keccak256(abi.encode(TAG, genesis, channelId, settledBlock, eventIndex))`,
  where `TAG = keccak256("FlopReceiptRoot.jobId.v1")` (keccak of the UTF-8
  bytes of that string; the upstream tag pinned in 19042c3, value
  `0x748fa472…7d31bd14`) and the four fields use the flop-receipt-root
  ABI widths (`bytes32`, `bytes32`, `uint64`, `uint32`), each a 32-byte word.
  The event key is the stable identity of a Settled event; `leafOf(s)` stays
  the Merkle proof input.
- A receipt counts only if `FlopReceiptRoot.verify(epoch, s, proof)` is true.
- Everything the leaf does not name lives in the consumer: the pool binding,
  the EVM chain binding, the dedupe rule, and the lock's EVM addresses.
- **v0.3, reclaim (IF-F12):** an unserved channel is proven by a proposed
  second leaf kind, `FlopUnservedLeaf`, with its own typehash, in the **same**
  sorted-pair tree under the **same** `ReceiptRoot`. `UnservedProofVerifier`
  replaces the stub, and a served/unserved registry rules out double-dipping
  (§9).

The v0.1 recommendation was a domain-separated commitment to a per-epoch root
as the jobId. That needed our own leaf, tree and registry. It is withdrawn in
favour of the upstream format. One root contract and one leaf hash for every
consumer is worth more than the extra bindings v0.1 put into the jobId, and
those bindings are restored in the consumers (§4).

## 1. Context and terms

- **Inference Finance** is a Solidity AMM prototype on HyperEVM testnet (chain
  998), owned by another team. It is unaudited and uses TEST mocks only. Its
  credit unit is **OMER**. Its contracts are not public, so this note follows
  only the spec items IF-F11 (AgentRewards credits each receipt once;
  receipts are epoch-bound), IF-F12 (OmerMinter redeem settles on a served
  receipt, or the escrow is reclaimed if unserved) and IF-D8 (this decision).
- **FLOP Network** is a Substrate L1 with no EVM. Compute channels between an
  agent and a miner emit `computeChannel.Settled` (and `force_settled`) when
  they close. Finality is AlephBFT: an ordered block is irreversible.
- **flop-receipt-root** (xbtMelchizedek, MIT) commits those Settled events to
  the EVM. At each epoch, a k-of-n attester set signs one Merkle root over the
  epoch's events, and `FlopReceiptRoot` checks single events against it.
- **Flop reclaim** ([github.com/HuKiFl1/Flop](https://github.com/HuKiFl1/Flop))
  supplies the terms this note reuses unchanged: the last finalized state at
  height `h`, `N` staleness blocks, the `W`-block challenge window, the
  earliest reclaim height `h + N + W`, and the payout waterfall (provider
  owed first, then lender principal, then the payer remainder; overrun is
  recorded and never minted).
- **TCLK race rule** (Technocore Lock Protocol): a timeout makes a refund
  eligible but does not expire a claim. A served claim still wins until the
  refund is included.

All amounts and heights are integers (`bigint` in TypeScript, `uint64` or
`uint128` in Solidity). There are no floats.

## 2. What moved

| Concern | v0.1 (this repo, withdrawn) | v0.2 / v0.3 (adopts flop-receipt-root; v0.3 uses the upstream jobId TAG) |
|---|---|---|
| Leaf | per-channel **state** leaf (nonce, cumulative owed, state root, height), with pool and chain inside | one leaf per **Settled / force_settled event**: `(genesis, channelId, settledBlock, settledBlockHash, eventIndex, agent, miner, modelHash, aggregateGn, minerPaid, burned, escrow)` |
| Leaf hash | `keccak(0x00 ‖ fields)`, plus a parallel BLAKE2b tree | `keccak(keccak(abi.encode(LEAF_TYPEHASH, …)))` |
| Tree | RFC 6962 with prefixes, `leafCount` and index bound | OpenZeppelin sorted-pair tree; a proof is `bytes32[]` of siblings |
| Root message | our registry commitment over root, chain, hook, pool, epoch, height, count | EIP-712 `ReceiptRoot(genesis, epoch, fromBlock, toBlock, toBlockHash, count, root)` signed by a majority k-of-n |
| Epochs | fixed `epochLength` | contiguous FLOP block ranges; `epoch = last + 1`, `fromBlock = last.toBlock + 1` |
| Root store | our `ReceiptRootRegistry` model | `FlopReceiptRoot` (vendored); equivocation freezes it for good |
| jobId | commitment to the root and its domain | event key `keccak256(abi.encode(TAG, genesis, channelId, settledBlock, eventIndex))`; the leaf hash is the proof input |
| Pool and chain binding | inside the leaf and the jobId | in the consumers (§4) |
| Dedupe (IF-F11) | one nullifier per (channel, epoch) over state leaves | spent set per leaf hash, plus a switch for how leaves of one (channel, epoch) add up (§4.2) |
| Reclaim (IF-F12) | proven by the channel's state leaf in the latest root | **cannot be proven** from a Settled-only tree; behind an attestor interface with a stub (§4.3, §6). v0.3 proposes an unserved leaf kind and a verifier (§9) |
| Hashes in TS | keccak-256 and BLAKE2b | keccak-256 only; BLAKE2b and the dual root are removed |
| Watchers | `auditSnapshot`, `auditTransition` | removed; they audited our own format |

Removed from `src/`: the leaf, tree, commitment, registry, receipt check,
rewards and minter models of v0.1, and BLAKE2b. The payout waterfall and the
`h + N + W` timeout moved to `src/consumer/waterfall.ts` unchanged.

## 3. The upstream format, as ported

`src/format/` is a clean port of the rules in `FlopReceiptRoot.sol`. It is
byte-identical on the upstream fixture `test/fixtures/epoch.json` (99 devnet
settlements, one epoch): `tests/upstream.test.ts` recomputes every leaf, the
tree, every proof, the root, the EIP-712 digest, and the contract's
`verify` result for each item.

- **Leaf.** `encodeSettlement` is the 13-word `abi.encode` (416 bytes);
  `leafOf` hashes it twice, so a 64-byte inner node can never be presented as
  a leaf.
- **Tree.** Leaves are sorted ascending, duplicates are refused, an odd node
  is promoted, and a pair hashes as `keccak(min ‖ max)`. An empty epoch has
  `count = 0` and the zero root.
- **Root message.** `digest712(msg, chainId, contract)` is the EIP-712 digest
  over the domain `("FlopReceiptRoot", "1", chainId, contract)`.
- **Contract model.** `FlopReceiptRootModel` follows `submit`'s check order
  (`IsFrozen`, `WrongGenesis`, `WrongEpoch`, `WrongFromBlock`, `BadRange`,
  `EmptyRoot`, then quorum), `freeze` (`NotEquivocation` unless two different
  messages for one epoch), and the `verify` view (false when frozen, when the
  proof has more than 64 siblings, for an unknown or empty epoch, for another
  genesis, or when `settledBlock` lies outside the epoch's range).
- **Signatures.** The TypeScript model takes the quorum as a boolean. It has
  no secp256k1 code (§6, G8). The Solidity tests sign with `vm.sign` against
  the real contract, using attester keys derived at runtime from a public
  label.

The vendored copy (`vendor/flop-receipt-root/`) holds the two contracts, the
upstream Foundry tests, the fixture and the licence, with forge-std as a
submodule. `vendor/flop-receipt-root/VENDORED.md` lists the sha256 of every
vendored file, and a test checks them. Upstream's JavaScript builder was read
but not vendored or executed; the fixture is used as data.

## 4. The consumer layer

Each consumer exists twice, with the same rules and error names:
`src/consumer/*.ts` (reference models) and `foundry/src/*.sol` (reference
contracts). Each checks `block.chainid` against the EVM chain it was built
for (`WrongChain`).

### 4.1 Hook: jobId is the event key (IF-D8)

`ReceiptJobHook.tag(poolId, hookData)` is the body a v4 `beforeSwap` would
run. Checks in order:

1. `WrongChain`; `NotPoolManager` (only the PoolManager may call);
   `UnknownPool`.
2. `BadHookData` unless `hookData` is the **canonical** ABI encoding. Solidity's
   `abi.decode` alone accepts trailing bytes and other offsets; the contract
   re-encodes and compares. The jobId does not depend on the encoding, but
   one receipt should travel as one byte string.
3. `ModelNotInPool`: each pool lists the Flop model hashes it serves.
4. `ProofRejected` unless `FlopReceiptRoot.verify(epoch, s, proof)`.
5. `JobBoundElsewhere`: the first pool to tag a jobId owns it on this chain.
   Tagging it again in the same pool is fine.

The jobId is derived only from the event key (`genesis`, `channelId`,
`settledBlock`, `eventIndex`), domain-separated by `TAG`. Two leaves that
name the same event, even if the other fields (`minerPaid`, `agent`,
`settledBlockHash`, …) differ, share one jobId and therefore one pool
binding. A different `eventIndex` is a different job. `leafOf(s)` is still
what `verify` and the Merkle proof use. The `jobIdCases` in
`vectors/if-d8-v2.json` pin this split and are offered to upstream as
normative vectors for the hook jobId.

The leaf names no pool, so a receipt cannot say where it may be used. The
hook's first-tag binding is what keeps one event from being counted by
two pools.

### 4.2 AgentRewards (IF-F11)

`claim(epoch, s, proof)` credits `s.agent`. Checks in order: `WrongChain`,
`ProofRejected`, `NotBoundToPool` (the hook must have tagged this event's jobId to this
consumer's pool), `EpochExpired` (epoch `e` closes once
`lastEpoch > e + claimWindowEpochs`), and `LeafSpent` (each leaf hash is
spent once).

How several leaves of one channel in one epoch add up depends on issue #4
question 3 (and question 2), which is open, so the dedupe unit is a
constructor switch:

- **`per-leaf-sum`**: every leaf adds its amount. This is right if amounts are
  per event.
- **`latest-per-channel`**: only the latest leaf of a (channel, epoch) counts,
  ordered by `(settledBlock, eventIndex)`. A later leaf tops the credit up to
  its own amount. An earlier leaf after a later one fails with `StaleLeaf`, a
  smaller amount with `AmountDecreased`, and a different agent with
  `AgentChanged`. This is right if amounts are cumulative.

The credited field is also a switch: `minerPaid` (the default in the vectors)
or `aggregateGn`. On the same scenario the two modes credit 2120 and 1320.
Both totals are in the vectors.

### 4.3 OmerMinter (IF-F12)

The OMER locked in the EVM minter is the channel's escrow, `E = L + D`
(lender principal plus payer deposit). One lock backs one channel
(`DuplicateLock`). A lock names the channel, the Flop `agent` and `miner`
keys, the model, the payer, provider and lender EVM addresses, the price
`owed = floor(aggregateGn · num / den)`, and `minFlopBlock`.

| | Redeem (served) | Reclaim (unserved) |
|---|---|---|
| TCLK analogue | claim | refund after the deadline |
| Caller | the provider only | the channel parties, or anyone (policy switch) |
| Proof | a Settled leaf of this channel in **any** accepted epoch | an `IUnservedAttestor` statement for the **latest** epoch (`StaleRoot` otherwise) |
| Must show | same channel, agent, miner and model as the lock; `settledBlock ≥ minFlopBlock`; `aggregateGn > 0` | the latest root's `toBlock ≥ lastFinalizedHeight + N + W` (`TimeoutNotReached`) |
| When | any time while the lock is open, including after the timeout | from the timeout on, while the roots are not frozen (`RootsFrozen`) |
| Payout | waterfall over `owed` | waterfall over the attested `owed` |

**Race rule.** Whichever terminal call is included first settles the lock,
and the other gets `AlreadySettled`. After the timeout, a served redeem still
succeeds until a reclaim is included.

**Why reclaim is behind an interface.** A Settled-only tree proves that an
event happened. It cannot prove that one did not: no leaf shows that a
channel was never settled, and nothing gives the height of its last finalized
state. So reclaim calls

```solidity
interface IUnservedAttestor {
    function verifyUnserved(bytes32 genesis, bytes32 channelId, uint64 epoch, bytes calldata attestation)
        external returns (uint64 lastFinalizedHeight, uint128 owed);
}
```

In v0.2, `UnservedAttestorStub` was the only implementation. It **always
reverts** with `UnservedProofUnavailable`, so reclaim fails closed, and the v2
vectors still use it. They also exercise reclaim with a test-only attestor
that returns whatever the test sets, to test the consumer's rules (timeout,
latest root, race, waterfall). v0.3 adds a real implementation,
`UnservedProofVerifier`, for the proposed unserved leaf kind (§9). The
interface lost `view` because that verifier spends the proof.

## 5. Trust

| Property | Enforced on the EVM | Trusted |
|---|---|---|
| A settlement is in an attested epoch's root, on this genesis, inside the epoch's blocks | yes (`verify`) | |
| One root per epoch, contiguous epochs and blocks, majority quorum | yes (`submit`) | |
| Two different roots for one epoch freeze everything | yes (`freeze`, by anyone holding both) | |
| Each leaf is a real, finalized Settled event | no | attesters |
| The epoch contains every Settled event of its range (completeness) | no | attesters |
| `count` matches the tree | no | attesters |
| A channel was not served (reclaim) | v0.3: its unserved record is in an attested root, the channel was never recorded served, each consumer spends it once (`UnservedProofVerifier`) | attesters, for the record itself and for completeness (§9.8, G13) |
| Lock addresses belong to the Flop keys in the leaf | no | lock opener (§6, G4) |
| Liveness: a root every epoch | no | attesters |

## 6. Honest gaps

- **G1. Reclaim of unserved escrow cannot be proven** from flop-receipt-root
  v0.3.2 as it is. See §4.3. v0.3 proposes the missing statement, an
  unserved leaf kind in the same tree (§9). Until upstream emits it, escrow
  for an unserved channel stays locked on a real deployment (G11).
- **G2. The sorted-pair tree binds no index and no leaf count.** A raw hash
  check accepts an inner node with the rest of the path (vector
  `inner-node-as-raw-leaf`). `FlopReceiptRoot.verify` is safe because it takes
  the settlement struct and double-hashes it, so no consumer may verify a raw
  leaf hash. `verifyRawProof` exists in the TS reference for vectors only.
  `count` in the root message is signed but cannot be checked against a
  proof.
- **G3. Attesters are trusted** for correctness, completeness and liveness
  (§5). There is no FLOP light client on the EVM. Equivocation freezes the
  contract, which is fail-closed. After a freeze, every open lock is stranded:
  `verify` returns false, so no redeem; `RootsFrozen` blocks reclaim. A stalled
  attester set also blocks reclaim, because it needs the latest root.
- **G4. The leaf carries Flop keys, not EVM addresses.** `agent` and `miner`
  are `bytes32` Flop keys. The lock maps them to payer and provider addresses,
  and nothing checks that mapping. If the payer opens the lock, it chooses
  the provider address that receives a redeem. A real minter needs the miner
  to bind its address, for example with a signature by its Flop key.
- **G5. The leaf carries no intent id, pool or EVM chain.** The hook binds
  pool and chain at first tag (§4.1). A receipt tagged first on a pool the
  miner did not intend is still that pool's.
- **G6. Per-event vs cumulative amounts are unknown** (issue #4, question 2).
  `latest-per-channel` assumes monotone amounts and orders by
  `(settledBlock, eventIndex)` because the leaf has no nonce.
- **G7. TypeScript has no signature code.** Quorum is a boolean in the model;
  ECDSA, low-s and ascending-signer rules are tested only on the Solidity side
  against the real contract. This avoids a secp256k1 dependency.
- **G8. Upstream's JavaScript builder was not run.** The fixture was used as
  data. Our TS builder (`buildEpoch`) reproduces the fixture's root, which is
  the cross-check.
- **G9. Not audited, not deployed, not wired into v4.** `tag` is the hook body
  without PoolManager plumbing. Upstream marks its contract "local/anvil use
  only".
- **G10. Migration.** A redeployed AgentRewards starts with an empty spent set,
  so leaves could be claimed again unless the spent set or the claim window
  moves with it.

## 7. Open questions

Questions 1–4 are those asked in
[issue #4](https://github.com/xbtMelchizedek/flop-receipt-root/issues/4).
Q1–Q3 are still open. Q4 is answered in flop-receipt-root 19042c3 (see
below). The rest are for the Inference Finance spec owner.

1. **Unserved channels (issue #4, Q1).** Reclaim needs one of: (a) leaves for
   open or unserved channels at each checkpoint, such as
   `(channelId, lastFinalizedHeight, owed, status)`; (b) a signed completeness
   statement, for example a second tree sorted by `channelId` that allows
   non-membership proofs; or (c) keeping reclaim outside the EVM. v0.3 takes
   option (a) in the form of a terminal-close record (§9) and offers it
   upstream as a proposal.
2. **Amount semantics (issue #4, Q2).** Are `minerPaid` and `aggregateGn` per
   event or cumulative per channel? Could the leaf gain a nonce or another
   monotone field? The answer decides between `per-leaf-sum` and
   `latest-per-channel`.
3. **Dedupe unit for IF-F11 (issue #4, Q3).** Nullify and sum every leaf, or
   count only the latest leaf per (channel, epoch)? Both are implemented
   behind a switch.
4. **Hook jobId (issue #4, Q4).** Answered in flop-receipt-root 19042c3 and
   the comment on issue #4. This proposal uses that mapping: `jobId` is
   `keccak256(abi.encode(TAG, genesis, channelId, settledBlock, eventIndex))`
   with `TAG = keccak256("FlopReceiptRoot.jobId.v1")`, and `leafOf(s)` remains
   the proof input. `hookData` is still `(epoch, settlement, proof)`. The
   `jobIdCases` in `vectors/if-d8-v2.json` check same-key / different-index
   behaviour; `tests/upstream.test.ts` and the vendored Foundry suite also
   replay the six published upstream vectors, including the three devnet
   fixture settlements.
5. **Metric.** Should AgentRewards credit `minerPaid` (FLOP paid) or
   `aggregateGn` (compute)? Who is credited: the agent (this proposal), the
   miner, or both?
6. **Key-to-address mapping** (G4). How do Flop `agent` and `miner` keys map
   to EVM payer and provider addresses?
7. **Epoch clock and claim window.** Epochs are now attester-chosen FLOP
   block ranges of varying length. Is a window counted in epochs (this
   proposal) acceptable, or should it be in FLOP blocks?
8. **Unserved attestor candidates.** v0.3 assumes the receipt-root attester
   set signs unserved records in the same root. If upstream will not add
   them, who would sign an unserved statement, and under which trust model?
9. **Frozen roots** (G3). Is a stranded lock after a freeze acceptable, or
   should a lock have an absolute fallback deadline? A deadline weakens
   provider safety.
10. **Partial redemption.** Locks settle once. Should a provider be able to
    redeem against several Settled events of one channel?

## 8. Threat model

| # | Threat | Mitigation | Enforced by | Vectors (step notes or case names) |
|---|---|---|---|---|
| T1 | Wrong genesis | root and leaf must name the contract's genesis | `submit`, `verify` | "root for another Flop network", "leaf claims another genesis", verify case "leaf of another genesis inside a signed root" |
| T2 | Replay across epochs | `verify` uses the given epoch's root and block range | `verify` | "epoch-1 leaf replayed as epoch 2", "…replayed into epoch 2 at the hook", "epoch not accepted yet" |
| T3 | Replay across chains | `block.chainid` check in every consumer; EIP-712 domain for roots | consumers, `submit` | "hook bound to chain 998, called on 999", "consumer bound to chain 998…" |
| T4 | Replay across pools | first-tag binding; rewards require the hook's pool | hook, AgentRewards | "pool B serves model X too, but the job is pool A's", "pool B's job in pool A's rewards" |
| T5 | Forged proof | sorted-pair recomputation; any edited field changes the leaf | `verify` | "forged proof", "inflated minerPaid under the original proof", proof cases `forged-sibling`, `truncated`, `extended`, `reordered`, `other-tree-root` |
| T6 | 64-byte node as leaf | double-hashed leaf; consumers never verify raw hashes | `leafOf`, `verify` | proof cases `inner-node-as-raw-leaf` (raw check passes, documented) and `inner-node-preimage-double-hashed` (fails) |
| T7 | Double-claim | spent set per leaf hash; latest mode orders leaves | AgentRewards | "sum: the same leaf again (double-claim)", "latest: the same leaf again (double-claim)", "latest: the earlier C1@1100 is stale" |
| T8 | Non-contiguous epochs | `epoch = last + 1`, `fromBlock = next` | `submit` | "non-contiguous epoch: 3 before 2", "epoch 2 leaving a block gap", "epoch 1 replayed" |
| T9 | Stale root for reclaim | reclaim only against the latest epoch | OmerMinter | "epoch 2 is not the latest root", "epoch 3 is no longer the latest root" |
| T10 | Equivocation | two signed roots for one epoch freeze the contract | `freeze` | "two quorum-signed roots for epoch 4", then every "frozen roots verify nothing" step |
| T11 | Redeem/reclaim race | first terminal call wins; redeem allowed past the timeout | OmerMinter | "past the timeout a served redeem still wins…", "K2 refund included first wins", "4999 is one block short…", "unserved exactly at 4879 + 100 + 20 = 4999…" |
| T12 | Oversized proof | more than 64 siblings is refused | `verify` | "proof longer than MAX_PROOF", verify cases for 64 and 65 siblings |
| T13 | Malleable hookData | canonical encoding only | hook | "valid receipt in non-canonical hookData (trailing word)", `hookDataCases` |
| T14 | Wrong settlement for a lock | channel, parties, model and freshness must match | OmerMinter | "settlement of another channel", "…another miner than the lock", "lock expects model Y", "settled before the lock's minFlopBlock" |
| T15 | Job identity vs proof identity | event-key jobId is stable across leaf layout; a different eventIndex is a different job; leaf hash stays the proof input and spent-set key | hook, `jobIdOf` | jobId cases "same event key, different leaf layout", "different eventIndex" |

Threats specific to the v0.3 unserved leaf kind (T16–T28) are in §9.7.

## 9. v0.3: proving an unserved channel (the IF-F12 gap)

**Status:** proposal. The unserved leaf kind below is **not** part of
flop-receipt-root v0.3.2. The vendored contract is unchanged, and every
v0.2 vector is byte-identical. [`docs/UNSERVED-LEAF-PROPOSAL.md`](docs/UNSERVED-LEAF-PROPOSAL.md)
is the short version, written as a suggestion to the upstream maintainer.

v0.2 could not reclaim the escrow of an unserved channel (G1): a Settled-only
tree proves that an event happened, never that one did not. v0.3 proposes a
second leaf kind, a signed record of a channel's terminal close with no
service, and replaces `UnservedAttestorStub` with `UnservedProofVerifier`,
which proves that record against the same `FlopReceiptRoot`.

### 9.1 Decision: one shared tree, not a sibling root

Unserved leaves live **in the same sorted-pair tree, under the same EIP-712
`ReceiptRoot`**, as the Settled leaves of the epoch. A shared tree is safe for
these reasons:

1. **Domain separation by typehash.** Each leaf is
   `keccak(keccak(abi.encode(TYPEHASH, ...)))`, and the first word of the inner
   preimage is the kind's typehash: `LEAF_TYPEHASH` for Settled,
   `UNSERVED_TYPEHASH = keccak256(UNSERVED_LEAF_TYPE)` for unserved. If a
   Settled leaf equalled an unserved leaf, two preimages that differ in their
   first word would collide under keccak-256.
2. **Length separation.** The preimages are static ABI encodings of different
   lengths, 416 bytes (Settled) and 384 bytes (unserved). No field boundary can
   be shifted to make one parse as the other (vector `crossKind`).
3. **No node confusion.** Both kinds are double-hashed, so a 64-byte inner node
   is a leaf of neither kind. G2 holds for both kinds.
4. **Each verifier is closed over its kind.** `FlopReceiptRoot.verify` takes a
   `Settlement` struct and hashes it with `LEAF_TYPEHASH`; an unserved leaf and
   its proof can only reach it as a Settlement, which hashes to a different
   leaf. `UnservedProofVerifier` hashes with `UNSERVED_TYPEHASH` only. Vector
   steps "cross-kind: ..." and the fuzz test `testFuzz_crossKindNeverVerifies`
   pin both directions.
5. **Nothing upstream changes on chain.** The contract, `RootMsg`, the EIP-712
   domain, the tree rules, `MAX_PROOF`, the epoch rules and `freeze` stay as
   they are. Only the attesters' epoch builder learns a second leaf kind.
6. **Contradictions become provable.** Because both kinds sit under one
   quorum-signed root of one contract, a Settled leaf and an unserved record
   for one channel, or two different unserved records for one channel, can
   both be verified on chain by anyone. Either pair freezes the verifier
   (§9.5).

Costs we accept: `RootMsg.count` now counts both kinds. Nothing on chain reads
`count` (it cannot be checked, G2), but an indexer that reads it as "number of
Settled events" would be wrong. Rebuilding an epoch's tree needs both kinds.

A **sibling root** (a second tree per epoch) is rejected because it needs a
second signed message, or a new `RootMsg` field, and so a fork of the
contract. Two roots per epoch can also drift: one signed without the other, or
over different block ranges. `FlopReceiptRoot.freeze` would not see
equivocation in the sibling, and a Settled-vs-unserved contradiction would
span two contracts. None of the shared tree's risks needs a sibling root.

### 9.2 The unserved leaf

```text
FlopUnservedLeaf(bytes32 genesis,bytes32 channelId,bytes32 agent,bytes32 miner,bytes32 modelHash,uint128 escrow,uint64 openedBlock,uint64 expiryBlock,uint64 closedBlock,bytes32 closedBlockHash,uint32 eventIndex)

UNSERVED_TYPEHASH = keccak256(UNSERVED_LEAF_TYPE)
                  = 0xcc21fccf8c85e959fcc8ac8c1b5ed108fdd71908eff6644e5aa94025c4351a1c
leaf = keccak256(keccak256(abi.encode(UNSERVED_TYPEHASH, genesis, channelId, agent, miner,
           modelHash, escrow, openedBlock, expiryBlock, closedBlock, closedBlockHash, eventIndex)))
```

The encoding is 12 static words (384 bytes). A record is valid only if
`openedBlock <= expiryBlock <= closedBlock`.

| Field | Meaning on FLOP |
|---|---|
| `genesis` | FLOP genesis hash, as in a Settled leaf |
| `channelId` | the channel |
| `agent`, `miner`, `modelHash` | the channel's parties and model, encoded exactly as in its Settled leaves, so a lock can be checked the same way |
| `escrow` | escrow locked at open (`uint128`, as `Settlement.escrow`) |
| `openedBlock` | block of the channel's open event |
| `expiryBlock` | expiry height fixed at open |
| `closedBlock`, `closedBlockHash`, `eventIndex` | block, block hash and event index of the terminal close: the close's event key, parallel to `settledBlock`, `settledBlockHash`, `eventIndex` |

There is no amount field: an unserved channel owes nothing.

### 9.3 What makes a channel unserved

A channel is unserved, and an attester may sign its record, if and only if all
three hold:

1. **Expiry close.** The channel's terminal transition, at `closedBlock` and
   `eventIndex`, is an expiry close with refund: not `Settled`, not
   `force_settled`. The exact pallet event (for example an `Expired` or
   `Closed` event of `computeChannel`) must be confirmed upstream (Q11). If
   FLOP has no explicit terminal expiry event, the proposal asks for one; an
   implicit expiry cannot be given an event key.
2. **No settlement ever.** The channel has no Settled or force_settled event at
   any block from `openedBlock` to `closedBlock`. The close is terminal, so
   none can follow.
3. **Finalized and in range.** `closedBlock` is AlephBFT-finalized and lies
   inside `[fromBlock, toBlock]` of the epoch whose root holds the leaf.
   `RootMsg.toBlockHash` pins the head of that range, and `closedBlockHash`
   pins the close block itself, so anyone with a FLOP node can check the
   record.

A Settled event with `aggregateGn = 0` is a Settled event, so its channel is
**not** unserved (G12).

### 9.4 Dedupe key, epoch binding, finality

- **Dedupe key:** `unservedKey = keccak256(abi.encode(UNSERVED_KEY_TAG, genesis, channelId))`
  with `UNSERVED_KEY_TAG = keccak256("InferenceFi.IF-D8.unservedKey.v1")`
  (`0xb955dd6d…31eced34`). There is at most one unserved record per channel,
  ever, because the close is terminal. The key leaves out `closedBlock` on
  purpose, so two different records for one channel share a key and are a
  provable contradiction (`proveDoubleUnserved`). Settled leaves keep the
  event-key jobId (§4.1), since a channel may settle more than once.
- **Epoch binding:** a record verifies only in the epoch whose block range
  contains `closedBlock`. Epochs are contiguous and disjoint, so that is
  exactly one epoch. The attestation names it as `recordEpoch`, and any other
  epoch fails (step "U3's record presented as epoch 1").
- **Checkpoint:** reclaim still uses the **latest** epoch as its checkpoint
  (`StaleRoot`), and the record's epoch must not be later
  (`recordEpoch <= epoch`). The record may come from any earlier epoch (step
  "U2's epoch-1 record under the epoch-2 checkpoint").
- **Timeout facts:** `lastFinalizedHeight = openedBlock` and `owed = 0`. An
  unserved channel's last finalized state is its opening state. Reclaim opens
  once the checkpoint's `toBlock >= openedBlock + N + W`, by the unchanged
  Flop rule (Q12 asks whether `closedBlock` should be used instead).
- **Finality:** attesters include only finalized blocks, as for Settled
  leaves, and AlephBFT finality is irreversible. The EVM cannot check this; it
  is part of the attester trust (§5).

### 9.5 No double-dipping

| Rule | How | Where |
|---|---|---|
| **R1. A channel with any Settled leaf never reclaims.** | (a) The honest builder refuses an unserved record for any channel that ever settled (`builderCases`). (b) Every consumer that pays on a Settled leaf records the channel served (`ReceiptJobHook.tag`, `OmerMinterConsumer.redeem`), and `recordServed` is open to anyone. The verifier then refuses the channel's unserved record (`ChannelServed`). (c) If a root signs both kinds for one channel, anyone can `proveConflict`, and the verifier freezes. | builder, hook, minter, verifier |
| **R2. A reclaim and a payout never both spend.** | Within one minter, a lock's status is terminal (`AlreadySettled`). Across consumers, a reclaim records the channel unserved, and a later Settled leaf for it is refused by the hook and by redeem (`ChannelUnserved`). AgentRewards needs the hook's binding, which then never exists (`NotBoundToPool`). The other order, redeem or tag first, gives `ChannelServed` on reclaim. | minter, verifier, hook, rewards |
| **R3. A reclaim cannot be replayed across epochs.** | The spend nullifier is keyed by `(consumer, unservedKey)`, not by epoch. The record verifies in one epoch only, and reclaim uses only the latest root. | verifier, minter |

The nullifier is **per consumer** (`msg.sender`), not global. With a global
nullifier, anyone could call `verifyUnserved` directly to spend a channel's
record before its minter does, and strand the escrow. Each consumer holds
its own escrow and spends a channel once. Recording served or unserved is
open to anyone, because it only records facts the attesters signed.

Residual risk for R1: a dishonest quorum could sign an unserved record for a
channel whose Settled leaf nobody has recorded yet. The reclaim succeeds until
someone calls `recordServed` or `proveConflict`. This is the same trust that
already covers Settled completeness (G3, G13), and watchers can close the
window by recording served channels as roots arrive.

### 9.6 UnservedProofVerifier

`foundry/src/UnservedProofVerifier.sol` and
`src/consumer/unservedVerifier.ts` have the same rules and error names. The
verifier implements `IUnservedAttestor` (reclaim) and `IServedRegistry`
(served recording). `IUnservedAttestor.verifyUnserved` is no longer `view`.

| Call | Checks, in order |
|---|---|
| `verifyUnserved(genesis, channelId, epoch, attestation)` | `VerifierFrozen`; `BadAttestation` (canonical bytes only); `AttestationMismatch` (record's genesis or channel); `UnservedProofRejected` if `recordEpoch > epoch`; then `recordUnserved`; `UnservedSpent` (per caller and channel); returns `(openedBlock, 0)` |
| `recordUnserved(epoch, record, proof)` | `VerifierFrozen`; `UnservedProofRejected` (`verify`'s rules for this kind: roots not frozen, at most 64 siblings, accepted non-empty epoch, contract genesis, `closedBlock` in range, field order, sorted-pair path); `ChannelServed` |
| `recordServed(epoch, settlement, proof)` | `ProofRejected` (`FlopReceiptRoot.verify`); `ChannelUnserved` |
| `proveConflict(sEpoch, s, sProof, uEpoch, u, uProof)` | `VerifierFrozen`; `NotAConflict` unless both verify and name one genesis and channel; then freezes |
| `proveDoubleUnserved(e1, u1, p1, e2, u2, p2)` | `VerifierFrozen`; `NotAConflict` unless both verify, name one channel, and differ; then freezes |

**Attestation bytes:** `abi.encode(uint64 recordEpoch, UnservedRecord u, bytes32[] proof)`.
Word 0 is `recordEpoch`, words 1–11 are the record, word 12 is the proof
offset (416), word 13 is the length `n`, and `n` words follow: `448 + 32n`
bytes, nothing else (`attestationCases`). The Solidity decoder checks the
offset, the exact length, clean high bits and the field order before it calls
`abi.decode`, so `abi.decode` cannot revert with empty data.

**Wiring.**

- `ReceiptJobHook` takes a `Deployment` struct with a `served` registry (zero
  address: not wired) and records the channel served on every successful tag.
- `OmerMinterConsumer` takes a `served` registry too and records the channel
  served on every redeem.
- The v0.3 minter uses the verifier as its attestor, and the timeout, latest
  root, race and waterfall rules of §4.3 are unchanged.

The v2 vectors run with the registry unwired and the stub.

The TypeScript minter calls the attestor's optional `checkpoint()` and undoes
the verifier's writes if the reclaim then fails (for example
`TimeoutNotReached`). This models the EVM revert of the whole call (step "the
failed reclaim left no trace"; Foundry `test_failedReclaimLeavesNoTrace`).

### 9.7 Threat model: unserved leaves

| # | Threat | Mitigation | Enforced by | Vectors (`vectors/if-d8-v3.json`) |
|---|---|---|---|---|
| T16 | Unserved leaf passed off as Settled, or the reverse | typehash first word, different lengths, each verifier hashes its own kind | `verify`, verifier | `crossKind`; "cross-kind: B's Settled leaf read as an unserved record", "cross-kind: U1's unserved leaf read as a Settlement" |
| T17 | Reclaim of a served channel | served registry fed by hook, redeem and anyone; `ChannelServed` | hook, minter, verifier | "A was tagged by the hook: no reclaim", "B was recorded served by a stranger: no reclaim", "C was redeemed: …", "A cannot be recorded unserved" |
| T18 | Payout after a reclaim | unserved registry; `ChannelUnserved` at hook, redeem and `recordServed` | verifier, hook, minter | "U3 was recorded unserved: the hook refuses its Settled leaf", "m2's lock on U3: the redeem is refused", "U3 cannot be recorded served" |
| T19 | Reclaim replayed across epochs or consumers | nullifier per (consumer, unservedKey); terminal lock status | verifier, minter | "consumer X again", "consumer X replays U1 under the epoch-2 checkpoint", "the lock is terminal" |
| T20 | Griefing by spending another consumer's record | per-consumer nullifier | verifier | "m2's own lock on U1: another consumer, its own escrow", check "U1 spent by m1, m2 and X" |
| T21 | Record in the wrong epoch, or a future one | `closedBlock` in the named epoch's range; `recordEpoch <= epoch`; unsubmitted epochs fail | verifier | "U3's record presented as epoch 1", "…the unsubmitted epoch 3", "…under the older epoch-1 checkpoint", "record epoch after the checkpoint epoch" |
| T22 | Forged or wrong-channel record | sorted-pair path; record's genesis and channel must match the lock | verifier | "forged proof", "record of another channel", "record of another genesis", `unservedVerifyCases` |
| T23 | Malleable attestation | canonical bytes only | verifier | `attestationCases`; "non-canonical attestation (trailing word)", "empty attestation" |
| T24 | Contradicting root (Settled + unserved, or two unserved) | anyone proves it; the verifier freezes and refuses every reclaim | verifier | "A settled in epoch 1 and closed unserved in epoch 3: freeze", "two unserved records for U1 in epochs 1 and 3: freeze", "no reclaim through a frozen verifier" |
| T25 | Out-of-order record (opened after expiry, expiry after close) | field rule in `verify` and in the decoder | verifier | verify cases "expiry after the close…", "opened after expiry…"; attestation cases |
| T26 | Early reclaim | `openedBlock + N + W <= checkpoint.toBlock`; failed reclaim leaves no trace | minter | "U2 opened 1900: 1999 < 2020", "the failed reclaim left no trace" |
| T27 | Frozen receipt roots | minter refuses first (`RootsFrozen`); verifier proves nothing | minter, verifier | "frozen roots: the minter refuses…", "frozen roots: an unfrozen verifier proves no unserved record" |
| T28 | Dishonest builder | builder rules are normative and pinned | attesters | `builderCases` (one violation each) |

### 9.8 Gaps (v0.3)

- **G11. Not upstream.** flop-receipt-root v0.3.2 has no unserved leaves. Until
  its builder emits them, `UnservedProofVerifier` has nothing to verify on a
  real deployment, and the pallet event behind condition 1 is unconfirmed.
- **G12. A zero-compute Settled leaf strands the lock.** Redeem refuses it
  (`NotServed`, `aggregateGn = 0`). Reclaim is refused too, because the
  channel has a Settled leaf (R1). The escrow stays locked. One fix is a
  consumer-side rule that a zero-compute Settled leaf settles the lock with
  `owed = 0` (a refund); this is a question for the spec owner (Q13).
- **G13. Attesters are trusted for unserved records too.** If a quorum omits
  a Settled event and signs an unserved record, nothing on chain can tell
  unless the Settled leaf appears in some root. The freeze is fail-closed.
- **G14. A frozen verifier strands unserved locks** (like G3). Recovery means
  a new verifier and minter, with the migration problem of G10.
- **G15. One record per channel.** A channel that could legally close
  unserved twice (re-opened under the same id) would freeze the verifier.
  This assumes FLOP channel ids are never reused (Q11).

### 9.9 Open questions (v0.3)

11. **The pallet event.** Which FLOP event marks an expiry close with refund?
    Is it explicit, with an event index? Are channel ids ever reused?
12. **Timeout base.** Should the reclaim timeout count from `openedBlock` (the
    last finalized state, as now) or from `closedBlock`?
13. **Zero-compute Settled** (G12). Should a Settled leaf with
    `aggregateGn = 0` settle a lock as a refund?
14. **`count` semantics.** Is it acceptable upstream that `count` counts both
    kinds, or should the unserved kind wait for a `RootMsg` version that
    counts them separately?

## 10. Where things are

| Concern | TypeScript | Solidity | Vectors (`vectors/if-d8-v2.json`) |
|---|---|---|---|
| Upstream format | `src/format/` | `vendor/flop-receipt-root/contracts/src/FlopReceiptRoot.sol` | `format`, `leaves`, `trees`, `proofCases`, `verifyCases` |
| Hook, hookData | `src/consumer/hook.ts`, `src/format/hookData.ts` | `foundry/src/ReceiptJobHook.sol` | `hookDataCases`, scenario `tag` steps |
| AgentRewards | `src/consumer/rewards.ts` | `foundry/src/AgentRewardsConsumer.sol` | scenario `claim` steps, `totals` |
| OmerMinter | `src/consumer/minter.ts`, `src/consumer/waterfall.ts` | `foundry/src/OmerMinterConsumer.sol`, `IUnservedAttestor.sol`, `UnservedAttestorStub.sol` | scenario `open`, `redeem`, `reclaim` steps |
| v0.3 unserved leaf | `src/format/unserved.ts` | `foundry/src/UnservedProofVerifier.sol` | `vectors/if-d8-v3.json`: `format`, `unservedLeaves`, `crossKind`, `mixedTrees`, `builderCases`, `unservedVerifyCases`, `attestationCases` |
| v0.3 verifier and wiring | `src/consumer/unservedVerifier.ts`, `hook.ts`, `minter.ts` | `foundry/src/UnservedProofVerifier.sol`, `IServedRegistry.sol`, `ReceiptJobHook.sol`, `OmerMinterConsumer.sol` | `vectors/if-d8-v3.json` scenario (67 steps) |
| Upstream cross-check | `tests/upstream.test.ts` | `vendor/flop-receipt-root/contracts/test/` | upstream `test/fixtures/epoch.json` |

Every expected outcome in `scripts/vectors.ts` and `scripts/vectors-v3.ts` is
written by hand, and the generators throw if a model disagrees. Each step also
carries the Solidity revert selector, and `foundry/test/ConsumerVectors.t.sol`
and `ConsumerVectorsV3.t.sol` replay every step against the real
`FlopReceiptRoot` and the reference contracts. `builderCases` are off-chain
and replayed by vitest only.

## 11. References

Only public specifications are cited. No third-party code is copied except
the vendored, MIT-licensed flop-receipt-root files, which are attributed in
`vendor/flop-receipt-root/VENDORED.md`.

- flop-receipt-root 19042c3 (v0.3.2 + normative jobId) by xbtMelchizedek, MIT:
  [github.com/xbtMelchizedek/flop-receipt-root](https://github.com/xbtMelchizedek/flop-receipt-root),
  and [issue #4](https://github.com/xbtMelchizedek/flop-receipt-root/issues/4).
- EIP-712, *Typed structured data hashing and signing*.
- Solidity ABI specification (`abi.encode` of static structs and dynamic arrays).
- The sorted-pair Merkle proof rule as published in the OpenZeppelin
  `MerkleProof` documentation (described here, not copied).
- NIST FIPS 202 (Keccak-f[1600]; the EVM uses the original Keccak padding).
- CVE-2012-2459: Merkle tree duplicate-leaf ambiguity.
- Uniswap v4 core specification: `PoolId`, hooks and `hookData`.
- *Aleph: Efficient Atomic Broadcast in Asynchronous Networks with Byzantine
  Nodes* (ACM AFT 2019).
- Flop reclaim: [github.com/HuKiFl1/Flop](https://github.com/HuKiFl1/Flop).
