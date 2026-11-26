// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FlopReceiptRoot} from "flop-receipt-root/FlopReceiptRoot.sol";
import {OmerMinterConsumer} from "../src/OmerMinterConsumer.sol";
import {UnservedProofVerifier} from "../src/UnservedProofVerifier.sol";
import {Base} from "./Base.t.sol";

/// Fuzz and unit tests for UnservedProofVerifier against the unmodified FlopReceiptRoot v0.3.2.
contract ConsumerUnitV3Test is Base {
    UnservedProofVerifier v;

    function setUp() public {
        _loadFrom("../vectors/if-d8-v3.json");
        _deployRoots(1_000);
        v = new UnservedProofVerifier(roots);
    }

    function _rec(bytes32 seed, uint64 opened, uint64 expiry, uint64 closed) internal view returns (UnservedProofVerifier.UnservedRecord memory u) {
        u.genesis = roots.GENESIS();
        u.channelId = keccak256(abi.encode("ch", seed));
        u.agent = keccak256(abi.encode("agent", seed));
        u.miner = keccak256(abi.encode("miner", seed));
        u.modelHash = keccak256(abi.encode("model", seed));
        u.escrow = uint128(uint256(seed));
        u.openedBlock = opened;
        u.expiryBlock = expiry;
        u.closedBlock = closed;
        u.closedBlockHash = keccak256(abi.encode("bh", closed));
        u.eventIndex = uint32(uint256(seed) >> 128);
    }

    function _sorted(uint64 a, uint64 b, uint64 c) internal pure returns (uint64, uint64, uint64) {
        if (a > b) (a, b) = (b, a);
        if (b > c) (b, c) = (c, b);
        if (a > b) (a, b) = (b, a);
        return (a, b, c);
    }

    function _single(bytes32 leaf) internal {
        _submit(FlopReceiptRoot.RootMsg(roots.GENESIS(), 1, 1_000, 1_999, keccak256("head"), 1, leaf));
    }

    function testFuzz_attestationRoundTrips(uint64 e, bytes32 seed, uint64 a, uint64 b, uint64 c, uint8 n) public view {
        (a, b, c) = _sorted(a, b, c);
        UnservedProofVerifier.UnservedRecord memory u = _rec(seed, a, b, c);
        bytes32[] memory proof = new bytes32[](n % 8);
        for (uint256 i; i < proof.length; ++i) proof[i] = keccak256(abi.encode(seed, i));
        bytes memory enc = abi.encode(e, u, proof);
        assertEq(enc.length, 448 + 32 * proof.length);
        (uint64 e2, UnservedProofVerifier.UnservedRecord memory u2, bytes32[] memory p2) = v.decodeAttestation(enc);
        assertEq(e2, e);
        assertEq(keccak256(abi.encode(u2)), keccak256(abi.encode(u)));
        assertEq(p2, proof);
    }

    /// Any one-byte change is either refused as BadAttestation or is itself the canonical encoding of what it decodes to.
    function testFuzz_attestationIsCanonical(bytes32 seed, uint16 at, uint8 value) public view {
        UnservedProofVerifier.UnservedRecord memory u = _rec(seed, 1_000, 1_100, 1_200);
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = keccak256("p0");
        proof[1] = keccak256("p1");
        bytes memory enc = abi.encode(uint64(7), u, proof);
        enc[at % enc.length] = bytes1(value);
        try v.decodeAttestation(enc) returns (uint64 e, UnservedProofVerifier.UnservedRecord memory x, bytes32[] memory p) {
            assertEq(abi.encode(e, x, p), enc);
        } catch (bytes memory err) {
            assertEq(bytes4(err), UnservedProofVerifier.BadAttestation.selector);
        }
    }

    function testFuzz_trailingOrTruncatedIsRefused(bytes32 seed, uint8 cut, bytes memory tail) public {
        vm.assume(tail.length > 0);
        bytes memory enc = abi.encode(uint64(1), _rec(seed, 1, 2, 3), new bytes32[](1));
        vm.expectRevert(UnservedProofVerifier.BadAttestation.selector);
        v.decodeAttestation(bytes.concat(enc, tail));
        bytes memory shortEnc = new bytes(uint256(cut) % enc.length);
        for (uint256 i; i < shortEnc.length; ++i) shortEnc[i] = enc[i];
        vm.expectRevert(UnservedProofVerifier.BadAttestation.selector);
        v.decodeAttestation(shortEnc);
    }

    /// A Settled leaf never verifies as an unserved record built from its fields, and the reverse.
    function testFuzz_crossKindNeverVerifies(bytes32 seed, uint64 block_, uint32 idx, uint128 gn, bool settledRoot) public {
        block_ = uint64(bound(block_, 1_000, 1_999));
        FlopReceiptRoot.Settlement memory s = FlopReceiptRoot.Settlement({
            genesis: roots.GENESIS(),
            channelId: keccak256(abi.encode("ch", seed)),
            settledBlock: block_,
            settledBlockHash: keccak256(abi.encode("bh", block_)),
            eventIndex: idx,
            agent: keccak256(abi.encode("agent", seed)),
            miner: keccak256(abi.encode("miner", seed)),
            modelHash: keccak256(abi.encode("model", seed)),
            aggregateGn: gn,
            minerPaid: 0,
            burned: 0,
            escrow: uint128(uint256(seed))
        });
        UnservedProofVerifier.UnservedRecord memory u = UnservedProofVerifier.UnservedRecord({
            genesis: s.genesis,
            channelId: s.channelId,
            agent: s.agent,
            miner: s.miner,
            modelHash: s.modelHash,
            escrow: s.escrow,
            openedBlock: block_,
            expiryBlock: block_,
            closedBlock: block_,
            closedBlockHash: s.settledBlockHash,
            eventIndex: idx
        });
        _single(settledRoot ? roots.leafOf(s) : v.unservedLeafOf(u));
        bytes32[] memory none = new bytes32[](0);
        assertEq(roots.verify(1, s, none), settledRoot);
        assertEq(v.verifyUnservedProof(1, u, none), !settledRoot);
    }

    function testFuzz_spentOncePerConsumer(address a, address b, bytes32 seed) public {
        vm.assume(a != b);
        UnservedProofVerifier.UnservedRecord memory u = _rec(seed, 1_100, 1_150, 1_200);
        _single(v.unservedLeafOf(u));
        bytes memory att = abi.encode(uint64(1), u, new bytes32[](0));
        bytes32 g = roots.GENESIS();
        vm.prank(a);
        (uint64 h, uint128 owed) = v.verifyUnserved(g, u.channelId, 1, att);
        assertEq(h, 1_100);
        assertEq(owed, 0);
        vm.prank(a);
        vm.expectRevert(UnservedProofVerifier.UnservedSpent.selector);
        v.verifyUnserved(g, u.channelId, 1, att);
        vm.prank(b);
        v.verifyUnserved(g, u.channelId, 1, att);
        assertTrue(v.isSpent(a, v.unservedKeyOf(g, u.channelId)));
        assertTrue(v.isSpent(b, v.unservedKeyOf(g, u.channelId)));
    }

    function testFuzz_outOfOrderRecordNeverVerifies(bytes32 seed, uint64 a, uint64 b, uint64 c) public {
        vm.assume(a > b || b > c);
        UnservedProofVerifier.UnservedRecord memory u = _rec(seed, a, b, c);
        u.closedBlock = uint64(bound(c, 1_000, 1_999));
        vm.assume(u.openedBlock > u.expiryBlock || u.expiryBlock > u.closedBlock);
        _single(v.unservedLeafOf(u));
        assertFalse(v.verifyUnservedProof(1, u, new bytes32[](0)));
        bytes32 g = roots.GENESIS();
        vm.expectRevert(UnservedProofVerifier.BadAttestation.selector);
        v.verifyUnserved(g, u.channelId, 1, abi.encode(uint64(1), u, new bytes32[](0)));
    }

    /// The EVM reverts the verifier's writes with a failed reclaim: a later, valid reclaim still succeeds.
    function test_failedReclaimLeavesNoTrace() public {
        OmerMinterConsumer m = new OmerMinterConsumer(roots, v, block.chainid, 1_000, 1, OmerMinterConsumer.ReclaimPolicy.Anyone, v);
        UnservedProofVerifier.UnservedRecord memory u = _rec(keccak256("lock"), 1_100, 1_150, 1_200);
        _single(v.unservedLeafOf(u));
        OmerMinterConsumer.LockInput memory l = OmerMinterConsumer.LockInput({
            lockId: keccak256("lock-id"),
            channelId: u.channelId,
            agent: u.agent,
            miner: u.miner,
            modelHash: u.modelHash,
            payer: address(0xA1),
            provider: address(0xA2),
            lender: address(0xA3),
            lenderPrincipal: 3,
            payerDeposit: 1,
            omerPerGnNum: 1,
            omerPerGnDen: 1,
            minFlopBlock: 1
        });
        m.open(l);
        bytes memory att = abi.encode(uint64(1), u, new bytes32[](0));
        vm.expectRevert(OmerMinterConsumer.TimeoutNotReached.selector);
        m.reclaim(l.lockId, 1, att);
        assertEq(v.unservedLeaf(u.channelId), bytes32(0));
        assertFalse(v.isSpent(address(m), v.unservedKeyOf(roots.GENESIS(), u.channelId)));
        _submit(FlopReceiptRoot.RootMsg(roots.GENESIS(), 2, 2_000, 2_200, keccak256("head-2"), 0, bytes32(0)));
        OmerMinterConsumer.Payout memory p = m.reclaim(l.lockId, 2, att);
        assertEq(p.toLender, 3);
        assertEq(p.toPayer, 1);
        assertTrue(v.isSpent(address(m), v.unservedKeyOf(roots.GENESIS(), u.channelId)));
    }
}
