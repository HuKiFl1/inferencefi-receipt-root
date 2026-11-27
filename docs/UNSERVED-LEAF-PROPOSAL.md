# Proposal: an unserved-channel leaf for flop-receipt-root

*A suggestion for the flop-receipt-root maintainer, offered for discussion.
It is an idea, not a request to merge anything, and it changes no code in
flop-receipt-root.*

## The problem it would solve

flop-receipt-root v0.3.2 commits Settled and force_settled events. That lets
an EVM consumer prove that a channel **was** served. It cannot prove that a
channel was **not** served: no leaf shows an absence. A consumer that holds
escrow for a channel, such as a minter that should refund an expired,
unserved channel, has no way to release it on chain. This is question 1 of
[issue #4](https://github.com/xbtMelchizedek/flop-receipt-root/issues/4).

## The idea

Commit a second leaf kind, a record of a channel's terminal close with no
service, **alongside the Settled leaves, in the same sorted-pair tree, under
the same EIP-712 `ReceiptRoot`**. Nothing in `FlopReceiptRoot.sol` would need
to change. Only the attesters' epoch builder would learn a second kind.

```text
FlopUnservedLeaf(bytes32 genesis,bytes32 channelId,bytes32 agent,bytes32 miner,bytes32 modelHash,uint128 escrow,uint64 openedBlock,uint64 expiryBlock,uint64 closedBlock,bytes32 closedBlockHash,uint32 eventIndex)

UNSERVED_TYPEHASH = keccak256(<the type string above>)
leaf = keccak256(keccak256(abi.encode(UNSERVED_TYPEHASH, <the 11 fields in order>)))
```

The encoding has the same shape as `leafOf`: the typehash first, static
fields, double-hashed, and `openedBlock <= expiryBlock <= closedBlock`.

**When a builder would emit it.** A builder would emit a record for a channel
only if all three hold:

1. Its terminal transition at `(closedBlock, eventIndex)` is an expiry close
   with refund, not Settled and not force_settled.
2. It has no Settled or force_settled event from `openedBlock` to
   `closedBlock`.
3. `closedBlock` is finalized and inside the epoch's
   `[fromBlock, toBlock]`.

That makes at most one record per channel, in exactly one epoch. A builder
would refuse a record for any channel that ever settled, a second record for
the same channel, and a settlement for a channel already closed unserved.

## Why the same tree seems safe

- The first word of every leaf preimage is its typehash, and the two
  encodings differ in length (416 and 384 bytes). An unserved leaf equal to a
  Settled leaf would need a keccak-256 collision.
- Both kinds are double-hashed, so inner nodes stay out of both.
- `verify` takes a `Settlement` and hashes it with `LEAF_TYPEHASH`, so it can
  never accept an unserved leaf. A separate verifier would hash only the
  unserved kind.
- Because both kinds are signed under one root, contradictions are provable
  on chain by anyone: a Settled leaf and an unserved record for one channel,
  or two unserved records for one channel. A consumer can freeze on either.

A sibling root would avoid sharing `count`, but it would need a second signed
message or a new `RootMsg` field, could drift from the Settled root, and
would sit outside `freeze`.

## What it would cost

- `RootMsg.count` would count both kinds.
- Tree rebuilders and indexers would need to know the second kind.
- The exact FLOP event for an expiry close needs your knowledge of the
  pallet. If there is no explicit terminal event with an index, the idea
  needs one.

## Material you may reuse

Vectors in the upstream format (MIT), if they help:

- `vectors/if-d8-v4.json`: unserved leaf encodings, cross-kind cases, mixed
  trees with proofs for both kinds, `verify`-rule cases for the new kind,
  builder conformance cases, and a 67-step consumer scenario.
- A reference verifier, replayed against an unmodified `FlopReceiptRoot`
  v0.3.2: `foundry/src/UnservedProofVerifier.sol`.

## Questions for you

1. Does FLOP emit an explicit expiry-close event, with an event index, and
   are channel ids ever reused?
2. Would you rather keep `count` for Settled events only, which would mean a
   new `RootMsg` version?
3. Is a terminal-close record the right shape, or would you prefer a
   per-checkpoint status leaf for every open channel, which is heavier but
   would also cover channels that are still open?
