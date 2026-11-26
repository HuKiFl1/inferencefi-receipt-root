# inferencefi-receipt-root

The **consumer layer** for Inference Finance on top of xbtMelchizedek's
[flop-receipt-root](https://github.com/xbtMelchizedek/flop-receipt-root)
**19042c3** (v0.3.2 plus the normative jobId; leaf and root format unchanged).
Inference Finance is a Solidity AMM prototype on HyperEVM testnet
(chain 998). It is unaudited and uses TEST mocks only. It integrates the
**FLOP Network** through Settled compute-channel receipts.

This repo is a **proposal for decision IF-D8**, pending the spec owner and
palmer. Nothing in it is adopted, deployed or audited.

**Short answer:** a swap's `hookData` is `(epoch, settlement, proof)` and its
`jobId` is the event key
`keccak256(abi.encode(TAG, genesis, channelId, settledBlock, eventIndex))`,
with `TAG = keccak256("FlopReceiptRoot.jobId.v1")` (the upstream tag pinned in 19042c3 / issue #4). The leaf hash stays the
proof input. There is one root format, and it is upstream's. The argument, the
consumer rules, the open
questions (tied to upstream
[issue #4](https://github.com/xbtMelchizedek/flop-receipt-root/issues/4)) and
the gaps are in [DESIGN.md](DESIGN.md).

**v0.3** closes the reclaim gap (IF-F12) with a proposal: a second leaf kind,
`FlopUnservedLeaf`, with its own typehash, in the **same** sorted-pair tree
under the **same** `ReceiptRoot` as the Settled leaves. `UnservedProofVerifier`
replaces `UnservedAttestorStub`, and a served/unserved registry stops a
channel from being both paid and refunded. See DESIGN.md §9 and the
suggestion to upstream in
[`docs/UNSERVED-LEAF-PROPOSAL.md`](docs/UNSERVED-LEAF-PROPOSAL.md).

## What is here

| Path | What it is |
|---|---|
| [`DESIGN.md`](DESIGN.md) | Design note v0.3: it adopts flop-receipt-root 19042c3 (v0.3.2 + normative jobId), lists what moved from v0.1, gives the consumer rules, trust, gaps, open questions and the threat model. §9 is the unserved-channel proof: the shared-tree decision, the leaf and typehash, the unserved condition, the dedupe key, epoch binding, the double-dip rules, the verifier and its threat model. |
| [`docs/UNSERVED-LEAF-PROPOSAL.md`](docs/UNSERVED-LEAF-PROPOSAL.md) | Short suggestion to the upstream maintainer: the unserved leaf kind as an idea, with costs and questions. |
| `src/format/` | TypeScript port of the upstream format: Settlement leaf, sorted-pair tree and proofs, EIP-712 root message, a model of `FlopReceiptRoot`, and the hookData codec. It is byte-identical to the upstream fixture. `unserved.ts` adds the proposed unserved leaf, its attestation codec and a mixed-epoch builder. |
| `src/consumer/` | Reference models of the hook (jobId is the event key; the leaf hash is the proof input), AgentRewards (IF-F11, with a dedupe switch), OmerMinter (IF-F12: redeem by Settled leaf, reclaim through an unserved attestor) and `UnservedProofVerifierModel` (v0.3). The v0.2 stub is kept for the v2 vectors. |
| `foundry/src/` | The same consumers as Solidity reference contracts, built on the vendored `FlopReceiptRoot`, plus `UnservedProofVerifier.sol` and `IServedRegistry.sol` (v0.3). |
| `foundry/test/` | Replays both vector files against the real `FlopReceiptRoot` and the reference contracts, plus fuzz tests of the consumer and verifier rules. |
| `vectors/if-d8-v2.json` | Shared vectors in the upstream format: leaves, trees, adversarial proofs, `verify`, hookData and jobId cases, and a 109-step hook, rewards and minter scenario. Each step has its Solidity revert selector. jobId cases use the upstream TAG; `tests/upstream.test.ts` also replays the six published flop-receipt-root jobId vectors. |
| `vectors/if-d8-v3.json` | v0.3 vectors: unserved leaves, cross-kind cases, mixed trees, builder conformance cases, `verify` rules and attestation bytes for the new kind, and a 67-step scenario with honest and contradicting epochs (positive and negative cases, each with its revert selector). |
| `vendor/flop-receipt-root/` | Vendored upstream 19042c3 (contracts, Foundry tests, epoch and jobId fixtures, licence; forge-std as a submodule). See [`VENDORED.md`](vendor/flop-receipt-root/VENDORED.md). |
| `tests/` | vitest: upstream cross-check, format and consumer property tests (fast-check), vector replay, and mutation tests. |

## Running it

Requirements: Node.js 20 or newer, and [Foundry](https://book.getfoundry.sh/)
for the Solidity tests (solc 0.8.28 is fetched on first run). Clone with
submodules, or run `git submodule update --init` to fetch forge-std.

```bash
npm ci                    # or: npm install
npm test                  # vitest
npm run typecheck
npm run build             # emits dist/
npm run vectors           # regenerates vectors/if-d8-v2.json and if-d8-v3.json (byte-identical)
npm run forge             # both Foundry suites:
npm run forge:consumers   #   cd foundry && forge test
npm run forge:upstream    #   cd vendor/flop-receipt-root && forge test
npm run check             # typecheck + vitest + both Foundry suites
```

Property tests run 100 cases each. Run more with `PROPERTY_RUNS=1000 npm test`.
`tests/vectors.test.ts` and `tests/vectors-v3.test.ts` fail if the committed
JSON differs from what the generators produce.

`tests/mutation.test.ts` applies 61 single-point bugs to a copy of `src/`, for
example a single-hashed leaf, an unsorted pair hash, `verify` ignoring the
genesis or the block range, no spent set, reclaim on a stale root, a timeout
off by one, or owed rounded up. The v0.3 bugs include an unserved leaf without
its typehash, no served check, a global spend nullifier, a record epoch after
the checkpoint, the hook or redeem not recording served, and a failed reclaim
not rolled back. Each mutant must make the v2 or v3 vector replay fail, and
the unmutated copy must pass.

## What this does not solve

- **Reclaim of unserved escrow cannot be proven** from flop-receipt-root
  v0.3.2 as it is. v0.3 proposes the missing unserved leaf kind and ships a
  verifier for it, but upstream does not emit those leaves yet.
- **A zero-compute Settled leaf strands its lock**: redeem refuses it, and
  reclaim is refused because the channel has a Settled leaf (DESIGN.md §9.8).
- **Attesters are trusted** for correctness, completeness and liveness. A
  freeze strands open locks.
- **Flop keys are not EVM addresses.** The mapping from the leaf's
  `agent` and `miner` to payout addresses is open.

The full list is in DESIGN.md §6 and §9.8.

## Attribution and clean room

`vendor/flop-receipt-root/` is xbtMelchizedek's work, MIT licensed
(Copyright (c) 2026 xbtMelchizedek), vendored unchanged at commit `19042c3`.
Everything else is original. The TypeScript port was written from the
contract's rules and checked against the upstream fixture. keccak-256 is
implemented from NIST FIPS 202, and `@noble/hashes` (MIT) is a dev-only
oracle in the tests. There is no secp256k1 code in TypeScript; signatures are
tested in Foundry only.

## Licence

MIT. Copyright (c) 2026 HuKiFl1. See [LICENSE](LICENSE). The vendored
directory keeps its own licence.
