// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {BitcoinSPV} from "../src/BitcoinSPV.sol";

// Test-only builder of *correctly constructed synthetic* Bitcoin data:
// real serializations, real double-SHA256 Merkle trees, a real BIP-141
// witness commitment and headers actually mined against the regtest
// target in the test itself. Synthetic means the signatures inside a
// witness are 64-byte fillers and no Bitcoin node judged the scripts —
// that leg is the regtest rehearsal's, and one block really mined by
// Bitcoin Core is embedded in BitcoinSPV.t.sol so the parser is also
// checked against bytes no code here produced.

interface VmT {
    function prank(address sender) external;
    function deal(address account, uint256 balance) external;
    function warp(uint256 timestamp) external;
    function expectRevert() external;
}

abstract contract Assertions {
    VmT constant vm = VmT(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    function assertTrue(bool c, string memory m) internal pure {
        require(c, m);
    }

    function assertFalse(bool c, string memory m) internal pure {
        require(!c, m);
    }

    function assertEq(uint256 a, uint256 b, string memory m) internal pure {
        require(a == b, m);
    }

    function assertEq32(bytes32 a, bytes32 b, string memory m) internal pure {
        require(a == b, m);
    }
}

library BtcBuilder {
    uint32 constant REGTEST_BITS = 0x207fffff;
    // Regtest proof-of-work limit: 0x7fffff00...00 (2^255 - 2^232).
    uint256 constant REGTEST_POW_LIMIT = 0x7fffff0000000000000000000000000000000000000000000000000000000000;
    uint256 constant MAINNET_POW_LIMIT = 0x00000000ffff0000000000000000000000000000000000000000000000000000;

    function le32(uint32 v) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes1(uint8(v)), bytes1(uint8(v >> 8)), bytes1(uint8(v >> 16)), bytes1(uint8(v >> 24)));
    }

    function le64(uint64 v) internal pure returns (bytes memory b) {
        b = new bytes(8);
        for (uint256 i = 0; i < 8; i++) b[i] = bytes1(uint8(v >> (8 * i)));
    }

    function varint(uint256 v) internal pure returns (bytes memory) {
        if (v < 0xfd) return abi.encodePacked(bytes1(uint8(v)));
        if (v <= 0xffff) return abi.encodePacked(bytes1(0xfd), bytes1(uint8(v)), bytes1(uint8(v >> 8)));
        return abi.encodePacked(bytes1(0xfe), le32(uint32(v)));
    }

    function filler(uint256 n, uint8 seed) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i = 0; i < n; i++) b[i] = bytes1(uint8(uint256(seed) + i));
    }

    /// One-input segwit spend with the given witness stack.
    function spendTx(bytes32 prevTxid, uint32 vout, bytes[] memory stack, uint64 value, uint8 outTag)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory script = abi.encodePacked(bytes1(0x51), bytes1(0x20), filler(32, outTag));
        bytes memory wit = varint(stack.length);
        for (uint256 i = 0; i < stack.length; i++) {
            wit = abi.encodePacked(wit, varint(stack[i].length), stack[i]);
        }
        bytes memory head =
            abi.encodePacked(le32(2), bytes2(0x0001), varint(1), prevTxid, le32(vout), varint(0), le32(0xfffffffe));
        bytes memory tail = abi.encodePacked(varint(1), le64(value), varint(script.length), script, wit, le32(0));
        return abi.encodePacked(head, tail);
    }

    /// One-input transaction with no witness at all.
    function legacyTx(bytes32 prevTxid, uint32 vout, uint64 value) internal pure returns (bytes memory) {
        bytes memory script = abi.encodePacked(bytes1(0x51), bytes1(0x20), filler(32, 0x77));
        bytes memory head =
            abi.encodePacked(le32(1), varint(1), prevTxid, le32(vout), varint(0), le32(0xffffffff));
        return abi.encodePacked(head, varint(1), le64(value), varint(script.length), script, le32(0));
    }

    function coinbaseTx(bytes32 commitment, bytes32 reserved, uint32 tag) internal pure returns (bytes memory) {
        bytes memory scriptSig = abi.encodePacked(le32(tag), bytes4(0x73617464)); // "satd"
        bytes memory commitScript = abi.encodePacked(bytes1(0x6a), bytes1(0x24), bytes4(0xaa21a9ed), commitment);
        bytes memory head = abi.encodePacked(
            le32(2), bytes2(0x0001), varint(1), bytes32(0), le32(0xffffffff), varint(scriptSig.length), scriptSig
        );
        bytes memory mid = abi.encodePacked(
            le32(0xffffffff), varint(2), le64(5_000_000_000), varint(1), bytes1(0x51), le64(0),
            varint(commitScript.length), commitScript
        );
        return abi.encodePacked(head, mid, varint(1), varint(32), reserved, le32(0));
    }

    // ------------------------------------------------------- Merkle trees

    function merkleRoot(bytes32[] memory leaves) internal pure returns (bytes32) {
        bytes32[] memory cur = leaves;
        while (cur.length > 1) {
            uint256 n = (cur.length + 1) / 2;
            bytes32[] memory next = new bytes32[](n);
            for (uint256 i = 0; i < n; i++) {
                bytes32 right = (2 * i + 1 < cur.length) ? cur[2 * i + 1] : cur[2 * i];
                next[i] = BitcoinSPV.dsha256(abi.encodePacked(cur[2 * i], right));
            }
            cur = next;
        }
        return cur[0];
    }

    function merkleProof(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory) {
        uint256 depth = 0;
        uint256 m = leaves.length;
        while (m > 1) {
            depth++;
            m = (m + 1) / 2;
        }
        bytes32[] memory proof = new bytes32[](depth);
        bytes32[] memory cur = leaves;
        uint256 idx = index;
        for (uint256 d = 0; d < depth; d++) {
            uint256 sib = idx ^ 1;
            proof[d] = sib < cur.length ? cur[sib] : cur[idx];
            uint256 n = (cur.length + 1) / 2;
            bytes32[] memory next = new bytes32[](n);
            for (uint256 i = 0; i < n; i++) {
                bytes32 right = (2 * i + 1 < cur.length) ? cur[2 * i + 1] : cur[2 * i];
                next[i] = BitcoinSPV.dsha256(abi.encodePacked(cur[2 * i], right));
            }
            cur = next;
            idx >>= 1;
        }
        return proof;
    }

    // ------------------------------------------------------------- blocks

    struct Block {
        bytes header;
        bytes32 hash;
        bytes coinbase;
        bytes32[] txids; // coinbase first
        bytes32[] wtxids; // coinbase slot is zero, per BIP-141
    }

    /// Mine (really iterate the nonce) a header at an easy target.
    function mineHeader(bytes32 prevHash, bytes32 root, uint32 timestamp, uint32 bits)
        internal
        pure
        returns (bytes memory raw, bytes32 hash)
    {
        for (uint32 nonce = 0; nonce < 1_000_000; nonce++) {
            raw = abi.encodePacked(le32(0x20000000), prevHash, root, le32(timestamp), le32(bits), le32(nonce));
            hash = BitcoinSPV.dsha256(raw);
            if (BitcoinSPV.checkPoW(hash, bits)) return (raw, hash);
        }
        revert("could not mine test header");
    }

    /// A header whose hash does NOT meet the target (nonce searched for
    /// failure, so the negative test is never a coin flip).
    function unminedHeader(bytes32 prevHash, bytes32 root, uint32 timestamp, uint32 bits)
        internal
        pure
        returns (bytes memory raw)
    {
        for (uint32 nonce = 0; nonce < 1_000_000; nonce++) {
            raw = abi.encodePacked(le32(0x20000000), prevHash, root, le32(timestamp), le32(bits), le32(nonce));
            if (!BitcoinSPV.checkPoW(BitcoinSPV.dsha256(raw), bits)) return raw;
        }
        revert("every nonce mined?!");
    }

    /// Assemble a block around non-coinbase transactions: witness tree
    /// first (coinbase wtxid is zero, so no circle), commitment into the
    /// coinbase, then the txid tree and a mined header.
    function buildBlock(bytes32 prevHash, uint32 timestamp, uint32 bits, uint32 tag, bytes[] memory txs)
        internal
        pure
        returns (Block memory b)
    {
        uint256 n = txs.length + 1;
        b.txids = new bytes32[](n);
        b.wtxids = new bytes32[](n);
        for (uint256 i = 0; i < txs.length; i++) {
            BitcoinSPV.ParsedTx memory p = BitcoinSPV.parseTx(txs[i]);
            b.txids[i + 1] = p.txid;
            b.wtxids[i + 1] = p.wtxid;
        }
        bytes32 reserved = bytes32(uint256(0x5eed) + tag);
        bytes32 wroot = merkleRoot(b.wtxids);
        bytes32 commitment = BitcoinSPV.dsha256(abi.encodePacked(wroot, reserved));
        b.coinbase = coinbaseTx(commitment, reserved, tag);
        b.txids[0] = BitcoinSPV.parseTx(b.coinbase).txid;
        (b.header, b.hash) = mineHeader(prevHash, merkleRoot(b.txids), timestamp, bits);
    }

    function emptyBlock(bytes32 prevHash, uint32 timestamp, uint32 bits, uint32 tag)
        internal
        pure
        returns (Block memory)
    {
        return buildBlock(prevHash, timestamp, bits, tag, new bytes[](0));
    }

    // ---------------------------------------------- sorted authorized set

    /// Leaves per the shared convention: sentinels, ascending txids,
    /// padded with the max sentinel to a power of two.
    function sortedLeaves(bytes32[] memory txids) internal pure returns (bytes32[] memory) {
        bytes32[] memory s = new bytes32[](txids.length);
        for (uint256 i = 0; i < txids.length; i++) s[i] = txids[i];
        for (uint256 i = 1; i < s.length; i++) {
            bytes32 v = s[i];
            uint256 j = i;
            while (j > 0 && uint256(s[j - 1]) > uint256(v)) {
                s[j] = s[j - 1];
                j--;
            }
            s[j] = v;
        }
        uint256 count = s.length + 2;
        uint256 size = 1;
        while (size < count) size <<= 1;
        bytes32[] memory leaves = new bytes32[](size);
        leaves[0] = bytes32(0);
        for (uint256 i = 0; i < s.length; i++) leaves[i + 1] = s[i];
        for (uint256 i = s.length + 1; i < size; i++) leaves[i] = bytes32(type(uint256).max);
        return leaves;
    }

    function sortedRoot(bytes32[] memory leaves) internal pure returns (bytes32) {
        bytes32[] memory cur = new bytes32[](leaves.length);
        for (uint256 i = 0; i < leaves.length; i++) cur[i] = BitcoinSPV.sortedLeaf(leaves[i]);
        while (cur.length > 1) {
            bytes32[] memory next = new bytes32[](cur.length / 2);
            for (uint256 i = 0; i < next.length; i++) {
                next[i] = BitcoinSPV.sortedNode(cur[2 * i], cur[2 * i + 1]);
            }
            cur = next;
        }
        return cur[0];
    }

    function sortedProof(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory) {
        uint256 depth = 0;
        uint256 m = leaves.length;
        while (m > 1) {
            depth++;
            m >>= 1;
        }
        bytes32[] memory proof = new bytes32[](depth);
        bytes32[] memory cur = new bytes32[](leaves.length);
        for (uint256 i = 0; i < leaves.length; i++) cur[i] = BitcoinSPV.sortedLeaf(leaves[i]);
        uint256 idx = index;
        for (uint256 d = 0; d < depth; d++) {
            proof[d] = cur[idx ^ 1];
            bytes32[] memory next = new bytes32[](cur.length / 2);
            for (uint256 i = 0; i < next.length; i++) {
                next[i] = BitcoinSPV.sortedNode(cur[2 * i], cur[2 * i + 1]);
            }
            cur = next;
            idx >>= 1;
        }
        return proof;
    }

    /// Adjacent predecessor/successor for a non-member. Reverts if the
    /// txid is a member — which is the point, and a test checks it the
    /// other way by forging the straddle.
    function nonMembership(bytes32[] memory leaves, bytes32 txid)
        internal
        pure
        returns (bytes32 pred, uint256 predIndex, bytes32[] memory predProof, bytes32 succ, bytes32[] memory succProof)
    {
        for (uint256 i = 0; i + 1 < leaves.length; i++) {
            if (uint256(leaves[i]) < uint256(txid) && uint256(txid) < uint256(leaves[i + 1])) {
                return (leaves[i], i, sortedProof(leaves, i), leaves[i + 1], sortedProof(leaves, i + 1));
            }
        }
        revert("txid is a member (or a sentinel)");
    }
}
