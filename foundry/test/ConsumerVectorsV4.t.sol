// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FlopReceiptRoot} from "flop-receipt-root/FlopReceiptRoot.sol";
import {IServedRegistry} from "../src/IServedRegistry.sol";
import {OmerMinterConsumer} from "../src/OmerMinterConsumer.sol";
import {ReceiptJobHook} from "../src/ReceiptJobHook.sol";
import {UnservedProofVerifier} from "../src/UnservedProofVerifier.sol";
import {Base} from "./Base.t.sol";

/// Replays vectors/if-d8-v4.json against the unmodified vendored FlopReceiptRoot v0.3.2, the
/// UnservedProofVerifier and the reference consumers wired to it. Every step's revert selector
/// must equal the vector's `selector`. `builderCases` are off-chain (the attesters' epoch builder)
/// and are replayed by vitest only.
contract ConsumerVectorsV4Test is Base {
    string constant P = ".scenario.params";

    ReceiptJobHook hook;
    OmerMinterConsumer m1;
    OmerMinterConsumer m2;
    UnservedProofVerifier mainV;
    UnservedProofVerifier auxV;
    UnservedProofVerifier freshV;
    uint256 chain;

    function setUp() public {
        _loadFrom("../vectors/if-d8-v4.json");
        chain = _u(string.concat(P, ".evmChainId"));
    }

    function _deployAll() internal {
        _deployRoots(uint64(_u(string.concat(P, ".startBlock"))));
        mainV = new UnservedProofVerifier(roots);
        auxV = new UnservedProofVerifier(roots);
        freshV = new UnservedProofVerifier(roots);
        ReceiptJobHook.PoolConfig[] memory pools = new ReceiptJobHook.PoolConfig[](1);
        pools[0] = ReceiptJobHook.PoolConfig(_b(string.concat(P, ".pools[0].poolId")), _proof(string.concat(P, ".pools[0].modelHashes")));
        assertFalse(_has(string.concat(P, ".pools[1]")));
        hook = new ReceiptJobHook(
            ReceiptJobHook.Deployment(roots, chain, vm.parseJsonAddress(json, string.concat(P, ".poolManager")), mainV), pools
        );
        uint64 nBlocks = uint64(_u(string.concat(P, ".minter.stalenessBlocks")));
        uint64 wBlocks = uint64(_u(string.concat(P, ".minter.challengeWindowBlocks")));
        assertEq(_s(string.concat(P, ".minter.reclaimPolicy")), "channel-parties");
        m1 = new OmerMinterConsumer(roots, mainV, chain, nBlocks, wBlocks, OmerMinterConsumer.ReclaimPolicy.ChannelParties, mainV);
        m2 = new OmerMinterConsumer(roots, mainV, chain, nBlocks, wBlocks, OmerMinterConsumer.ReclaimPolicy.ChannelParties, mainV);
    }

    function _record(string memory p) internal view returns (UnservedProofVerifier.UnservedRecord memory u) {
        u.genesis = _b(string.concat(p, ".genesis"));
        u.channelId = _b(string.concat(p, ".channelId"));
        u.agent = _b(string.concat(p, ".agent"));
        u.miner = _b(string.concat(p, ".miner"));
        u.modelHash = _b(string.concat(p, ".modelHash"));
        u.escrow = uint128(_u(string.concat(p, ".escrow")));
        u.openedBlock = uint64(_u(string.concat(p, ".openedBlock")));
        u.expiryBlock = uint64(_u(string.concat(p, ".expiryBlock")));
        u.closedBlock = uint64(_u(string.concat(p, ".closedBlock")));
        u.closedBlockHash = _b(string.concat(p, ".closedBlockHash"));
        u.eventIndex = uint32(_u(string.concat(p, ".eventIndex")));
    }

    function _encode(UnservedProofVerifier.UnservedRecord memory u, bytes32 typehash) internal pure returns (bytes memory) {
        bytes memory head = abi.encode(typehash, u.genesis, u.channelId, u.agent, u.miner, u.modelHash);
        return bytes.concat(head, abi.encode(u.escrow, u.openedBlock, u.expiryBlock, u.closedBlock, u.closedBlockHash, u.eventIndex));
    }

    // ---------------------------------------------------------------- static sections

    function test_format() public {
        _deployRoots(1);
        UnservedProofVerifier v = new UnservedProofVerifier(roots);
        assertEq(v.UNSERVED_TYPEHASH(), keccak256(bytes(_s(".format.unservedLeafType"))));
        assertEq(v.UNSERVED_TYPEHASH(), _b(".format.unservedTypehash"));
        assertEq(roots.LEAF_TYPEHASH(), _b(".format.settledLeafTypehash"));
        assertTrue(v.UNSERVED_TYPEHASH() != roots.LEAF_TYPEHASH());
        assertEq(v.UNSERVED_KEY_TAG(), keccak256("InferenceFi.IF-D8.unservedKey.v1"));
        assertEq(v.UNSERVED_KEY_TAG(), _b(".format.unservedKeyTag"));
        uint256 n;
        for (uint256 i; _has(_at(".unservedLeaves", i)); ++i) {
            string memory p = _at(".unservedLeaves", i);
            string memory name = _s(string.concat(p, ".name"));
            UnservedProofVerifier.UnservedRecord memory u = _record(string.concat(p, ".record"));
            bytes memory enc = _encode(u, v.UNSERVED_TYPEHASH());
            assertEq(enc.length, 384, name);
            assertEq(enc, vm.parseJsonBytes(json, string.concat(p, ".encoding")), name);
            assertEq(v.unservedLeafOf(u), keccak256(bytes.concat(keccak256(enc))), name);
            assertEq(v.unservedLeafOf(u), _b(string.concat(p, ".leaf")), name);
            assertEq(v.unservedKeyOf(u.genesis, u.channelId), _b(string.concat(p, ".key")), name);
            ++n;
        }
        assertEq(n, 4);
    }

    function test_crossKind() public {
        _deployRoots(1_000);
        UnservedProofVerifier v = new UnservedProofVerifier(roots);
        FlopReceiptRoot.Settlement memory s = _settlement(".crossKind.settlement");
        UnservedProofVerifier.UnservedRecord memory u = _record(".crossKind.record");
        assertEq(_encode(u, v.UNSERVED_TYPEHASH()), vm.parseJsonBytes(json, ".crossKind.unservedEncoding"));
        assertEq(vm.parseJsonBytes(json, ".crossKind.settledEncoding").length, 416);
        assertEq(roots.leafOf(s), _b(".crossKind.settledLeaf"));
        assertEq(v.unservedLeafOf(u), _b(".crossKind.unservedLeaf"));
        assertTrue(roots.leafOf(s) != v.unservedLeafOf(u));
        _submit(FlopReceiptRoot.RootMsg(roots.GENESIS(), 1, 1_000, 1_999, keccak256("xk head"), 2, _b(".crossKind.root")));
        bytes32[] memory sp = _proof(".crossKind.settledProof");
        bytes32[] memory up = _proof(".crossKind.unservedProof");
        assertTrue(roots.verify(1, s, sp));
        assertTrue(v.verifyUnservedProof(1, u, up));
        assertFalse(roots.verify(1, s, up));
        assertFalse(v.verifyUnservedProof(1, u, sp));
    }

    /// Every member of every mixed tree verifies as its own kind in a real FlopReceiptRoot epoch.
    function test_mixedTreesVerifyOnChain() public {
        uint256 trees;
        for (uint256 t; _has(_at(".mixedTrees", t)); ++t) {
            string memory p = _at(".mixedTrees", t);
            uint256 snap = vm.snapshotState();
            FlopReceiptRoot.RootMsg memory m = _msg(string.concat(p, ".msg"));
            _deployRoots(m.fromBlock);
            UnservedProofVerifier v = new UnservedProofVerifier(roots);
            _submit(m);
            uint256 members;
            for (uint256 i; _has(_at(string.concat(p, ".settled"), i)); ++i) {
                string memory it = _at(string.concat(p, ".settled"), i);
                FlopReceiptRoot.Settlement memory s = _settlement(string.concat(it, ".settlement"));
                assertEq(roots.leafOf(s), _b(string.concat(it, ".leaf")));
                assertTrue(roots.verify(m.epoch, s, _proof(string.concat(it, ".proof"))), _s(string.concat(p, ".name")));
                ++members;
            }
            for (uint256 i; _has(_at(string.concat(p, ".unserved"), i)); ++i) {
                string memory it = _at(string.concat(p, ".unserved"), i);
                UnservedProofVerifier.UnservedRecord memory u = _record(string.concat(it, ".record"));
                assertEq(v.unservedLeafOf(u), _b(string.concat(it, ".leaf")));
                assertTrue(v.verifyUnservedProof(m.epoch, u, _proof(string.concat(it, ".proof"))), _s(string.concat(p, ".name")));
                ++members;
            }
            assertEq(members, m.count);
            vm.revertToState(snap);
            ++trees;
        }
        assertEq(trees, 5);
    }

    function test_unservedVerifyCases() public {
        uint256 n;
        for (uint256 i; _has(_at(".unservedVerifyCases", i)); ++i) {
            string memory c = _at(".unservedVerifyCases", i);
            uint256 snap = vm.snapshotState();
            FlopReceiptRoot.RootMsg memory m = _msg(string.concat(c, ".msg"));
            _deployRoots(m.fromBlock);
            UnservedProofVerifier v = new UnservedProofVerifier(roots);
            assertEq(roots.digest(m), _b(string.concat(c, ".digest")));
            _submit(m);
            bool got = v.verifyUnservedProof(
                uint64(_u(string.concat(c, ".epoch"))), _record(string.concat(c, ".record")), _proof(string.concat(c, ".proof"))
            );
            assertEq(got, vm.parseJsonBool(json, string.concat(c, ".expect")), _s(string.concat(c, ".name")));
            vm.revertToState(snap);
            ++n;
        }
        assertEq(n, 11);
    }

    function test_attestationCases() public {
        _deployRoots(1);
        UnservedProofVerifier v = new UnservedProofVerifier(roots);
        string memory d = ".attestationCases.decoded";
        UnservedProofVerifier.UnservedRecord memory want = _record(string.concat(d, ".record"));
        uint256 n;
        for (uint256 i; _has(_at(".attestationCases.cases", i)); ++i) {
            string memory c = _at(".attestationCases.cases", i);
            bytes memory hex_ = vm.parseJsonBytes(json, string.concat(c, ".hex"));
            bytes4 sel = bytes4(vm.parseJsonBytes(json, string.concat(c, ".selector")));
            bytes memory ret = _expect(address(v), address(this), abi.encodeCall(v.decodeAttestation, (hex_)), sel, _s(string.concat(c, ".name")));
            if (sel == bytes4(0)) {
                (uint64 e, UnservedProofVerifier.UnservedRecord memory u, bytes32[] memory proof) =
                    abi.decode(ret, (uint64, UnservedProofVerifier.UnservedRecord, bytes32[]));
                assertEq(e, _u(string.concat(d, ".recordEpoch")));
                assertEq(keccak256(abi.encode(u)), keccak256(abi.encode(want)));
                assertEq(abi.encode(e, u, proof), hex_);
            }
            ++n;
        }
        assertEq(n, 16);
    }

    /// Every member of the scenario's epochs verifies on chain, honest or not.
    function test_epochsVerifyOnChain() public {
        _deployAll();
        uint256 members;
        for (uint256 e; _has(_at(".scenario.epochs", e)); ++e) {
            string memory p = _at(".scenario.epochs", e);
            FlopReceiptRoot.RootMsg memory m = _msg(string.concat(p, ".msg"));
            _submit(m);
            for (uint256 i; _has(_at(string.concat(p, ".settled"), i)); ++i) {
                string memory it = _at(string.concat(p, ".settled"), i);
                assertTrue(roots.verify(m.epoch, _settlement(string.concat(it, ".settlement")), _proof(string.concat(it, ".proof"))));
                ++members;
            }
            for (uint256 i; _has(_at(string.concat(p, ".unserved"), i)); ++i) {
                string memory it = _at(string.concat(p, ".unserved"), i);
                assertTrue(mainV.verifyUnservedProof(m.epoch, _record(string.concat(it, ".record")), _proof(string.concat(it, ".proof"))));
                ++members;
            }
        }
        assertEq(roots.lastEpoch(), 3);
        assertEq(members, 4 + 2 + 5);
    }

    // ---------------------------------------------------------------- scenario

    function test_scenario() public {
        _deployAll();
        uint256 steps;
        for (uint256 i; _has(_at(".scenario.steps", i)); ++i) {
            string memory st = _at(".scenario.steps", i);
            string memory op = _s(string.concat(st, ".op"));
            string memory what = string.concat("v3 step ", vm.toString(i), " (", _s(string.concat(st, ".note")), ")");
            if (_eq(op, "submit")) _stepSubmit(st, what);
            else if (_eq(op, "freeze")) _stepFreeze(st, what);
            else if (_eq(op, "tag")) _stepTag(st, what);
            else if (_eq(op, "open")) _stepOpen(st, what);
            else if (_eq(op, "redeem")) _stepRedeem(st, what);
            else if (_eq(op, "reclaim")) _stepReclaim(st, what);
            else if (_eq(op, "consume")) _stepConsume(st, what);
            else if (_eq(op, "recordServed")) _stepRecordServed(st, what);
            else if (_eq(op, "recordUnserved")) _stepRecordUnserved(st, what);
            else if (_eq(op, "proveConflict")) _stepProveConflict(st, what);
            else if (_eq(op, "proveDoubleUnserved")) _stepProveDoubleUnserved(st, what);
            else if (_eq(op, "check")) _stepCheck(st, what);
            else revert(string.concat("unknown op ", op));
            ++steps;
        }
        assertEq(steps, 67);
    }

    function _sel(string memory st) internal view returns (bytes4) {
        return bytes4(vm.parseJsonBytes(json, string.concat(st, ".selector")));
    }

    function _caller(string memory st) internal view returns (address) {
        return vm.parseJsonAddress(json, string.concat(st, ".caller"));
    }

    function _minter(string memory st) internal view returns (OmerMinterConsumer) {
        return _eq(_s(string.concat(st, ".consumer")), "m1") ? m1 : m2;
    }

    function _verifier(string memory st) internal view returns (UnservedProofVerifier) {
        string memory k = _s(string.concat(st, ".verifier"));
        if (_eq(k, "main")) return mainV;
        if (_eq(k, "aux")) return auxV;
        assertEq(k, "fresh");
        return freshV;
    }

    function _stepSubmit(string memory st, string memory what) internal {
        FlopReceiptRoot.RootMsg memory m = _msg(string.concat(st, ".msg"));
        assertEq(roots.digest(m), _b(string.concat(st, ".digest")), what);
        uint256 n = vm.parseJsonBool(json, string.concat(st, ".quorum")) ? 2 : 1;
        _expect(address(roots), address(this), abi.encodeCall(roots.submit, (m, _sign(m, n))), _sel(st), what);
    }

    function _stepFreeze(string memory st, string memory what) internal {
        FlopReceiptRoot.RootMsg memory a = _msg(string.concat(st, ".msgA"));
        FlopReceiptRoot.RootMsg memory b = _msg(string.concat(st, ".msgB"));
        _expect(address(roots), address(this), abi.encodeCall(roots.freeze, (a, _sign(a, 2), b, _sign(b, 2))), _sel(st), what);
    }

    function _stepTag(string memory st, string memory what) internal {
        FlopReceiptRoot.Settlement memory s = _settlement(string.concat(st, ".settlement"));
        bytes memory hd = vm.parseJsonBytes(json, string.concat(st, ".hookData"));
        assertEq(roots.leafOf(s), _b(string.concat(st, ".leaf")), what);
        assertEq(abi.encode(uint64(_u(string.concat(st, ".epoch"))), s, _proof(string.concat(st, ".proof"))), hd, what);
        bytes4 sel = _sel(st);
        bytes memory ret = _expect(address(hook), _caller(st), abi.encodeCall(hook.tag, (_b(string.concat(st, ".poolId")), hd)), sel, what);
        if (sel == bytes4(0)) assertEq(abi.decode(ret, (bytes32)), _b(string.concat(st, ".jobId")), what);
    }

    function _stepOpen(string memory st, string memory what) internal {
        OmerMinterConsumer m = _minter(st);
        _expect(address(m), address(this), abi.encodeCall(m.open, (_lock(string.concat(st, ".lock")))), _sel(st), what);
    }

    function _stepRedeem(string memory st, string memory what) internal {
        OmerMinterConsumer m = _minter(st);
        FlopReceiptRoot.Settlement memory s = _settlement(string.concat(st, ".settlement"));
        assertEq(roots.leafOf(s), _b(string.concat(st, ".leaf")), what);
        bytes memory data = abi.encodeCall(
            m.redeem, (_b(string.concat(st, ".lockId")), uint64(_u(string.concat(st, ".epoch"))), s, _proof(string.concat(st, ".proof")))
        );
        bytes4 sel = _sel(st);
        bytes memory ret = _expect(address(m), _caller(st), data, sel, what);
        if (sel == bytes4(0)) _checkPayout(st, ret, what);
    }

    function _stepReclaim(string memory st, string memory what) internal {
        OmerMinterConsumer m = _minter(st);
        bytes memory data = abi.encodeCall(
            m.reclaim,
            (_b(string.concat(st, ".lockId")), uint64(_u(string.concat(st, ".epoch"))), vm.parseJsonBytes(json, string.concat(st, ".attestation")))
        );
        bytes4 sel = _sel(st);
        bytes memory ret = _expect(address(m), _caller(st), data, sel, what);
        if (sel == bytes4(0)) _checkPayout(st, ret, what);
    }

    function _stepConsume(string memory st, string memory what) internal {
        UnservedProofVerifier v = _verifier(st);
        bytes memory data = abi.encodeCall(
            v.verifyUnserved,
            (
                _b(string.concat(st, ".genesis")),
                _b(string.concat(st, ".channelId")),
                uint64(_u(string.concat(st, ".epoch"))),
                vm.parseJsonBytes(json, string.concat(st, ".attestation"))
            )
        );
        bytes4 sel = _sel(st);
        bytes memory ret = _expect(address(v), _caller(st), data, sel, what);
        if (sel == bytes4(0)) {
            (uint64 h, uint128 owed) = abi.decode(ret, (uint64, uint128));
            assertEq(h, _u(string.concat(st, ".lastFinalizedHeight")), what);
            assertEq(owed, _u(string.concat(st, ".owed")), what);
        }
    }

    function _stepRecordServed(string memory st, string memory what) internal {
        UnservedProofVerifier v = _verifier(st);
        FlopReceiptRoot.Settlement memory s = _settlement(string.concat(st, ".settlement"));
        assertEq(roots.leafOf(s), _b(string.concat(st, ".leaf")), what);
        bytes memory data = abi.encodeCall(v.recordServed, (uint64(_u(string.concat(st, ".epoch"))), s, _proof(string.concat(st, ".proof"))));
        _expect(address(v), _caller(st), data, _sel(st), what);
    }

    function _stepRecordUnserved(string memory st, string memory what) internal {
        UnservedProofVerifier v = _verifier(st);
        UnservedProofVerifier.UnservedRecord memory u = _record(string.concat(st, ".record"));
        assertEq(v.unservedLeafOf(u), _b(string.concat(st, ".leaf")), what);
        bytes memory data = abi.encodeCall(v.recordUnserved, (uint64(_u(string.concat(st, ".epoch"))), u, _proof(string.concat(st, ".proof"))));
        _expect(address(v), _caller(st), data, _sel(st), what);
    }

    function _stepProveConflict(string memory st, string memory what) internal {
        UnservedProofVerifier v = _verifier(st);
        UnservedProofVerifier.UnservedRecord memory u = _record(string.concat(st, ".record"));
        assertEq(v.unservedLeafOf(u), _b(string.concat(st, ".unservedLeaf")), what);
        bytes memory data = abi.encodeCall(
            v.proveConflict,
            (
                uint64(_u(string.concat(st, ".sEpoch"))),
                _settlement(string.concat(st, ".settlement")),
                _proof(string.concat(st, ".sProof")),
                uint64(_u(string.concat(st, ".uEpoch"))),
                u,
                _proof(string.concat(st, ".uProof"))
            )
        );
        _expect(address(v), _caller(st), data, _sel(st), what);
    }

    function _stepProveDoubleUnserved(string memory st, string memory what) internal {
        UnservedProofVerifier v = _verifier(st);
        bytes memory data = abi.encodeCall(
            v.proveDoubleUnserved,
            (
                uint64(_u(string.concat(st, ".e1"))),
                _record(string.concat(st, ".record1")),
                _proof(string.concat(st, ".proof1")),
                uint64(_u(string.concat(st, ".e2"))),
                _record(string.concat(st, ".record2")),
                _proof(string.concat(st, ".proof2"))
            )
        );
        _expect(address(v), _caller(st), data, _sel(st), what);
    }

    function _stepCheck(string memory st, string memory what) internal view {
        UnservedProofVerifier v = _verifier(st);
        bytes32 ch = _b(string.concat(st, ".channelId"));
        assertEq(v.isServed(ch), vm.parseJsonBool(json, string.concat(st, ".served")), what);
        assertEq(v.unservedLeaf(ch) != bytes32(0), vm.parseJsonBool(json, string.concat(st, ".unserved")), what);
        assertEq(v.frozen(), vm.parseJsonBool(json, string.concat(st, ".frozen")), what);
        bytes32 key = v.unservedKeyOf(roots.GENESIS(), ch);
        for (uint256 i; _has(_at(string.concat(st, ".spent"), i)); ++i) {
            string memory sp = _at(string.concat(st, ".spent"), i);
            string memory c = _s(string.concat(sp, ".consumer"));
            address who = _eq(c, "m1") ? address(m1) : _eq(c, "m2") ? address(m2) : vm.parseAddress(c);
            assertEq(v.isSpent(who, key), vm.parseJsonBool(json, string.concat(sp, ".spent")), what);
        }
    }
}
