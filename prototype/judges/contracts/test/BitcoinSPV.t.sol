// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {BitcoinSPV} from "../src/BitcoinSPV.sol";
import {HeaderRelay} from "../src/HeaderRelay.sol";
import {BtcBuilder, Assertions} from "./BitcoinTestBuilder.sol";

contract BitcoinSPVTest is Assertions {
    // ---- One block really mined by Bitcoin Core (regtest, 2026-12-17,
    // ---- height 102: coinbase + one segwit wallet payment). No code in
    // ---- this repository produced these bytes; the parser, the Merkle
    // ---- proofs, the witness commitment and the relay must all agree
    // ---- with Core about them. Hashes below are internal order.
    bytes constant CORE_PREV_HEADER =
        hex"00000020b39c912797003fdabd3d2e6dce9cd598bc01d1f35d08eb6d222b14c6d9863f65b2481941cf7cae7442932fb249499196d9df751dde3123dc5fedb3be5fe4e923de1b246bffff7f2000000000";
    bytes constant CORE_HEADER =
        hex"00000020d6bd229f340d9340b272721d50d8c98cf650b791245c60a044e3540680918a4e2e58dd75f292fb1177b398bc8613309bee9485a997767c2425de54b420be945bde1b246bffff7f2000000000";
    bytes constant CORE_COINBASE =
        hex"020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff020166feffffff0282f7052a010000001600147a7275ceab7a7e903b3de9affa2a07d141f3b33e0000000000000000266a24aa21a9ed10700192ba2511d159e0e32b5e8d5cd5c1b542aed75df054ad64ec714f5db8ee0120000000000000000000000000000000000000000000000000000000000000000065000000";
    bytes constant CORE_TX =
        hex"02000000000101b53e3eb46337e3a62b9a6b7ab8cbc8b18f770002d690141040f54db4bfdefb3e0000000000fdffffff02fe1a152101000000160014f520825696225a3ee4fbc930e37f51b3aed04c1380d1f008000000001600143ae876452a504970fee409ec06b642e38412d21f024730440220674203a72a11c798806564a0b2af43bda7c7f12fbd299d81fffcaa7854eff70d02204ec8eb6207c1fd46b2608805ea7b1ee52aa39d0155727bf8156e08c321ae461501210309c1b29b2d7fbd26985d12433f857c94b4cb22ee17dcc35d32ea94cb96ea37700a000000";
    bytes32 constant CORE_HASH = 0xa25ff27f0fb169a5d5e5314cfc0cbe0201ef63e49ab16e355a3378552366870d;
    bytes32 constant CORE_TXID = 0x4d83bd3347c2dcf5477a684d65e85163922712211889d61f6252b1bd73ef0285;
    bytes32 constant CORE_WTXID = 0x3285f2fd39e828e5c7bdeec07b388d48c23c3a4f22ac0e38ed9e8a19bc6109a4;
    bytes32 constant CORE_COINBASE_TXID = 0x86aa340f6e1684d4ae5a9655bee5f7f5dbc7649e1ace5c3263575b2bfc6785b2;

    function testRealCoreBlockParsesAndProves() public {
        BitcoinSPV.Header memory h = BitcoinSPV.parseHeader(CORE_HEADER);
        assertEq32(h.hash, CORE_HASH, "header hash disagrees with Core");
        assertEq(h.bits, 0x207fffff, "bits");
        assertEq(h.timestamp, 1797528542, "timestamp");
        assertTrue(BitcoinSPV.checkPoW(h.hash, h.bits), "Core header fails PoW here");
        // Display order is the reverse, and only the reverse.
        assertEq32(
            BitcoinSPV.reverse32(h.hash),
            0x0d8766235578335a356eb19ae463ef0102be0cfc4c31e5d5a569b10f7ff25fa2,
            "display hash"
        );

        BitcoinSPV.ParsedTx memory tx_ = BitcoinSPV.parseTx(CORE_TX);
        assertEq32(tx_.txid, CORE_TXID, "txid disagrees with Core");
        assertEq32(tx_.wtxid, CORE_WTXID, "wtxid disagrees with Core");
        assertTrue(tx_.segwit && tx_.inputs.length == 1 && tx_.outputs.length == 2, "shape");
        assertEq(tx_.inputs[0].witness.length, 2, "witness stack");
        assertEq(tx_.outputs[0].value, 4_849_998_590, "output value in sats");

        BitcoinSPV.ParsedTx memory cb = BitcoinSPV.parseTx(CORE_COINBASE);
        assertEq32(cb.txid, CORE_COINBASE_TXID, "coinbase txid");
        assertTrue(BitcoinSPV.isCoinbase(cb), "coinbase not recognised");

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = CORE_COINBASE_TXID;
        assertTrue(BitcoinSPV.verifyMerkle(tx_.txid, proof, 1, h.merkleRoot), "tx inclusion");
        proof[0] = bytes32(0);
        bytes32 wroot = BitcoinSPV.merkleRootFromProof(tx_.wtxid, proof, 1);
        (bool found, bytes32 commitment) = BitcoinSPV.witnessCommitment(cb);
        (bool ok, bytes32 reserved) = BitcoinSPV.coinbaseReservedValue(cb);
        assertTrue(found && ok, "commitment or reserved value missing");
        assertEq32(
            BitcoinSPV.dsha256(abi.encodePacked(wroot, reserved)), commitment, "witness commitment disagrees"
        );

        // And the relay accepts Core's own header on Core's parent.
        HeaderRelay relay = new HeaderRelay(101, CORE_PREV_HEADER, 0, BtcBuilder.REGTEST_POW_LIMIT, true);
        bytes[] memory batch = new bytes[](1);
        batch[0] = CORE_HEADER;
        assertEq(relay.submitHeaders(batch), 1, "relay refused a Core header");
        assertEq32(relay.tipHash(), CORE_HASH, "tip");
        assertTrue(relay.isConfirmed(CORE_HASH, 1), "confirmed at depth 1");
        assertFalse(relay.isConfirmed(CORE_HASH, 2), "not yet depth 2");
    }

    // -------------------------------------------------------- targets/bits

    function extTarget(uint32 bits) external pure returns (uint256) {
        return BitcoinSPV.targetFromBits(bits);
    }

    function testTargetsAndWork() public {
        assertEq(
            BitcoinSPV.targetFromBits(0x1d00ffff),
            0x00000000ffff0000000000000000000000000000000000000000000000000000,
            "genesis target"
        );
        assertEq(BitcoinSPV.targetFromBits(0x207fffff), BtcBuilder.REGTEST_POW_LIMIT, "regtest target");
        assertEq(BitcoinSPV.bitsFromTarget(BtcBuilder.MAINNET_POW_LIMIT), 0x1d00ffff, "compact limit");
        assertEq(BitcoinSPV.blockWork(0x207fffff), 2, "regtest work");
        assertEq(BitcoinSPV.blockWork(0x1d00ffff), 4295032833, "genesis work");
        uint32[5] memory samples = [uint32(0x1d00ffff), 0x207fffff, 0x1702a5c1, 0x1b0404cb, 0x0300ffff];
        for (uint256 i = 0; i < samples.length; i++) {
            assertEq(
                BitcoinSPV.bitsFromTarget(BitcoinSPV.targetFromBits(samples[i])), samples[i], "bits round trip"
            );
        }
        vm.expectRevert();
        this.extTarget(0x1d80ffff); // negative
        vm.expectRevert();
        this.extTarget(0x1d000000); // zero
        vm.expectRevert();
        this.extTarget(0x2300ffff); // overflow
    }

    /// Vectors from an independent Python implementation of Bitcoin's
    /// retarget (kept in the working notes), not from this contract.
    function testRetargetVectors() public pure {
        uint256 m = BtcBuilder.MAINNET_POW_LIMIT;
        assertEq(BitcoinSPV.retargetBits(0x1702a5c1, 1700000000, 1701209600, m), 0x1702a5c1, "on schedule");
        assertEq(BitcoinSPV.retargetBits(0x1702a5c1, 1700000000, 1700604800, m), 0x170152e0, "twice as fast");
        assertEq(BitcoinSPV.retargetBits(0x1702a5c1, 1700000000, 1702419200, m), 0x17054b82, "twice as slow");
        assertEq(BitcoinSPV.retargetBits(0x1702a5c1, 1700000000, 1700120960, m), 0x1700a970, "fast clamp");
        assertEq(BitcoinSPV.retargetBits(0x1702a5c1, 1700000000, 1712096000, m), 0x170a9704, "slow clamp");
        // A clock that ran backwards lands on the lower clamp, as in Core.
        assertEq(BitcoinSPV.retargetBits(0x1702a5c1, 1700000000, 1699000000, m), 0x1700a970, "negative timespan");
        assertEq(BitcoinSPV.retargetBits(0x1d00ffff, 1700000000, 1704838400, m), 0x1d00ffff, "capped at limit");
        // Regtest-sized target: the one-bit shift path, no overflow.
        assertEq(
            BitcoinSPV.retargetBits(0x207fffff, 1700000000, 1700604800, BtcBuilder.REGTEST_POW_LIMIT),
            0x203fffff,
            "large target shift"
        );
    }

    // -------------------------------------------------------------- Merkle

    function testMerkleOddTreeAndFalseProof() public pure {
        bytes32[] memory leaves = new bytes32[](5);
        for (uint256 i = 0; i < 5; i++) leaves[i] = keccak256(abi.encodePacked("leaf", i));
        bytes32 root = BtcBuilder.merkleRoot(leaves);
        for (uint256 i = 0; i < 5; i++) {
            assertTrue(BitcoinSPV.verifyMerkle(leaves[i], BtcBuilder.merkleProof(leaves, i), i, root), "inclusion");
        }
        bytes32[] memory bad = BtcBuilder.merkleProof(leaves, 2);
        bad[0] = bytes32(uint256(bad[0]) ^ 1);
        assertFalse(BitcoinSPV.verifyMerkle(leaves[2], bad, 2, root), "tampered sibling accepted");
        assertFalse(
            BitcoinSPV.verifyMerkle(leaves[2], BtcBuilder.merkleProof(leaves, 2), 3, root), "wrong index accepted"
        );
        assertFalse(
            BitcoinSPV.verifyMerkle(keccak256("not in block"), BtcBuilder.merkleProof(leaves, 2), 2, root),
            "absent leaf accepted"
        );
    }

    // --------------------------------------------------------- tx parsing

    function extParse(bytes calldata raw) external pure returns (bytes32) {
        return BitcoinSPV.parseTx(raw).txid;
    }

    function testVersionIsSignedInt32() public {
        // TX_FORMAT.md D7: nVersion is a signed int32. All-ones read
        // unsigned is 2^32-1, which passes a >= 2 BIP 68 gate that
        // -1 must fail; boundaries pinned, honest shapes unmoved.
        bytes memory raw = BtcBuilder.legacyTx(bytes32(uint256(1)), 0, 50);
        bytes memory rest = BitcoinSPV.slice(raw, 4, raw.length - 4);
        assertTrue(BitcoinSPV.parseTx(abi.encodePacked(hex"ffffffff", rest)).version == -1, "all-ones");
        assertTrue(
            BitcoinSPV.parseTx(abi.encodePacked(hex"00000080", rest)).version == type(int32).min, "int32 min"
        );
        assertTrue(
            BitcoinSPV.parseTx(abi.encodePacked(hex"ffffff7f", rest)).version == type(int32).max, "int32 max"
        );
        assertTrue(BitcoinSPV.parseTx(abi.encodePacked(hex"00000000", rest)).version == 0, "zero");
        assertTrue(BitcoinSPV.parseTx(CORE_TX).version == 2, "Core tx version");
        assertTrue(BitcoinSPV.parseHeader(CORE_HEADER).version == 0x20000000, "Core header version");
    }

    function testParseWitnessAndTxidInvariance() public {
        bytes[] memory stack = new bytes[](3);
        stack[0] = BtcBuilder.filler(64, 1);
        stack[1] = new bytes(0);
        stack[2] = BtcBuilder.filler(33, 9);
        bytes memory raw = BtcBuilder.spendTx(bytes32(uint256(0xabc)), 7, stack, 123_456, 3);
        BitcoinSPV.ParsedTx memory p = BitcoinSPV.parseTx(raw);
        assertEq32(p.inputs[0].prevTxid, bytes32(uint256(0xabc)), "outpoint txid");
        assertEq(p.inputs[0].vout, 7, "vout");
        assertEq(p.inputs[0].witness.length, 3, "stack length");
        assertEq(p.inputs[0].witness[1].length, 0, "empty slot kept empty");
        assertEq(p.outputs[0].value, 123_456, "value");

        // The fact the whole design stands on: changing the witness
        // changes the wtxid and never the txid.
        stack[0] = BtcBuilder.filler(64, 99);
        BitcoinSPV.ParsedTx memory q =
            BitcoinSPV.parseTx(BtcBuilder.spendTx(bytes32(uint256(0xabc)), 7, stack, 123_456, 3));
        assertEq32(p.txid, q.txid, "witness moved the txid");
        assertTrue(p.wtxid != q.wtxid, "witness did not move the wtxid");

        BitcoinSPV.ParsedTx memory legacy = BitcoinSPV.parseTx(BtcBuilder.legacyTx(bytes32(uint256(1)), 0, 50));
        assertFalse(legacy.segwit, "legacy read as segwit");
        assertEq32(legacy.txid, legacy.wtxid, "legacy wtxid");

        vm.expectRevert();
        this.extParse(BitcoinSPV.slice(raw, 0, raw.length - 1)); // truncated
        vm.expectRevert();
        this.extParse(abi.encodePacked(raw, bytes1(0x00))); // trailing
        // Non-canonical compact size: 1 input written in the long form.
        bytes memory fat = abi.encodePacked(
            BtcBuilder.le32(2), bytes1(0xfd), bytes2(0x0100), BitcoinSPV.slice(raw, 7, raw.length - 7)
        );
        vm.expectRevert();
        this.extParse(fat);
    }

    // ------------------------------------------------- authorized-set tree

    function _authorized603() internal pure returns (bytes32[] memory leaves, bytes32 root) {
        bytes32[] memory txids = new bytes32[](603);
        for (uint256 i = 0; i < 603; i++) {
            // Spaced, ascending stand-ins for 603 CET txids: same tree
            // size and proof depth (1024 leaves, 10 siblings) as the
            // real set; the rehearsal uses the real txids.
            txids[i] = bytes32((i + 1) << 200 | uint256(keccak256(abi.encodePacked("cet", i))) >> 64);
        }
        leaves = BtcBuilder.sortedLeaves(txids);
        root = BtcBuilder.sortedRoot(leaves);
    }

    function testNonMembership603() public pure {
        (bytes32[] memory leaves, bytes32 root) = _authorized603();
        assertEq(leaves.length, 1024, "padded size");
        bytes32 outsider = bytes32((uint256(300) << 200) + 12345);
        (bytes32 pred, uint256 idx, bytes32[] memory pp, bytes32 succ, bytes32[] memory sp) =
            BtcBuilder.nonMembership(leaves, outsider);
        assertEq(pp.length, 10, "proof depth");
        assertTrue(BitcoinSPV.verifyNonMembership(root, outsider, pred, idx, pp, succ, sp), "outsider refused");

        // Both ends, thanks to the sentinels.
        bytes32 low = bytes32(uint256(1));
        (pred, idx, pp, succ, sp) = BtcBuilder.nonMembership(leaves, low);
        assertTrue(BitcoinSPV.verifyNonMembership(root, low, pred, idx, pp, succ, sp), "low end");
        bytes32 high = bytes32(type(uint256).max - 1);
        (pred, idx, pp, succ, sp) = BtcBuilder.nonMembership(leaves, high);
        assertTrue(BitcoinSPV.verifyNonMembership(root, high, pred, idx, pp, succ, sp), "high end");
    }

    function testMemberCannotProveNonMembership() public pure {
        (bytes32[] memory leaves, bytes32 root) = _authorized603();
        uint256 k = 301;
        bytes32 member = leaves[k];
        // Straddle that includes the member as successor: strictness fails.
        assertFalse(
            BitcoinSPV.verifyNonMembership(
                root, member, leaves[k - 1], k - 1, BtcBuilder.sortedProof(leaves, k - 1), member,
                BtcBuilder.sortedProof(leaves, k)
            ),
            "member as successor"
        );
        // The real forgery: skip the member's leaf. The successor proof
        // is genuine for k+1, but adjacency checks it at k, and the root
        // does not come out.
        assertFalse(
            BitcoinSPV.verifyNonMembership(
                root, member, leaves[k - 1], k - 1, BtcBuilder.sortedProof(leaves, k - 1), leaves[k + 1],
                BtcBuilder.sortedProof(leaves, k + 1)
            ),
            "skipped leaf accepted"
        );
        // Wrong root, tampered sibling, wrong index.
        bytes32 outsider = bytes32((uint256(300) << 200) + 12345);
        (bytes32 pred, uint256 idx, bytes32[] memory pp, bytes32 succ, bytes32[] memory sp) =
            BtcBuilder.nonMembership(leaves, outsider);
        assertFalse(BitcoinSPV.verifyNonMembership(keccak256("other"), outsider, pred, idx, pp, succ, sp), "root");
        pp[0] = bytes32(uint256(pp[0]) ^ 1);
        assertFalse(BitcoinSPV.verifyNonMembership(root, outsider, pred, idx, pp, succ, sp), "tampered proof");
    }
}
