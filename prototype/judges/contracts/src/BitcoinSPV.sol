// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title BitcoinSPV — parsing and proof primitives for the theft tribunal
/// @notice Everything a contract needs to check, by itself, that a given
///   raw Bitcoin transaction (witness included) really is in a given
///   block: double-SHA256, 80-byte headers, proof-of-work targets from
///   compact bits, Bitcoin Merkle inclusion, full raw-transaction parsing
///   (witness stripped for the txid, witness stacks kept for attribution),
///   the coinbase witness commitment (BIP-141), difficulty retarget math,
///   and non-membership in a sorted Merkle tree of authorized txids.
///
/// @dev Byte order, exactly (the shared convention of this prototype):
///   - txid / wtxid / block hash / Merkle root as `bytes32` are the raw
///     double-SHA256 output bytes (Bitcoin internal order), NEVER the
///     reversed hex that explorers display. `reverse32` converts.
///   - The one place endianness bites: proof of work compares the block
///     hash as a little-endian 256-bit number against the target, so the
///     numeric value is `uint256(reverse32(hash))`, not `uint256(hash)`.
///   - Bitcoin Merkle proofs: standard double-SHA256 pairs, index bits
///     least-significant first.
///   - Authorized-set tree: txids sorted ascending as `uint256`, plus the
///     sentinels `bytes32(0)` and `bytes32(type(uint256).max)`, padded
///     with copies of the max sentinel to a power of two.
///     leaf = sha256(0x00 || txid); node = sha256(0x01 || left || right).
///     The 0x00/0x01 domain bytes stop a leaf being passed off as a node
///     (or a proof of the wrong height reaching the same root).
///
///   Honest limits of SPV itself, named where the code is: inclusion in a
///   header proves the transaction is in that block, not that the block
///   is valid in full (a contract does not re-run Bitcoin script), and
///   not that the block survives a deep reorg. The tribunal therefore
///   demands accumulated-work headers plus confirmations, and treats
///   "Core already verified the signatures" as true only for a block the
///   real network built on. A coalition that can out-mine the honest
///   chain for the confirmation depth can feed the relay a fake history;
///   that is the standard SPV assumption, priced by the confirmation
///   depth, not removed by this library.
///
///   Local prototype only: regtest and local EVM, no real money.
library BitcoinSPV {
    // ------------------------------------------------------------- hashes

    function dsha256(bytes memory data) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(data)));
    }

    /// Reverse the 32 bytes: internal order <-> display order, and the
    /// little-endian numeric value of a hash.
    function reverse32(bytes32 x) internal pure returns (bytes32) {
        uint256 v = uint256(x);
        uint256 r = 0;
        for (uint256 i = 0; i < 32; i++) {
            r = (r << 8) | (v & 0xff);
            v >>= 8;
        }
        return bytes32(r);
    }

    // ------------------------------------------------------------ headers

    struct Header {
        int32 version; // nVersion is a signed int32 in Bitcoin's serialization
        bytes32 prevHash; // internal order, as serialized
        bytes32 merkleRoot; // internal order, as serialized
        uint32 timestamp;
        uint32 bits;
        uint32 nonce;
        bytes32 hash; // dsha256 of the 80 bytes, internal order
    }

    function parseHeader(bytes memory raw) internal pure returns (Header memory h) {
        require(raw.length == 80, "header is not 80 bytes");
        h.version = readI32LE(raw, 0);
        h.prevHash = readBytes32(raw, 4);
        h.merkleRoot = readBytes32(raw, 36);
        h.timestamp = readU32LE(raw, 68);
        h.bits = readU32LE(raw, 72);
        h.nonce = readU32LE(raw, 76);
        h.hash = dsha256(raw);
    }

    /// Compact bits -> 256-bit target, with Bitcoin's own refusals:
    /// negative, zero and overflowing encodings are invalid, not clamped.
    function targetFromBits(uint32 bits) internal pure returns (uint256) {
        uint256 exponent = uint256(bits) >> 24;
        uint256 mantissa = uint256(bits) & 0x007fffff;
        require(bits & 0x00800000 == 0, "negative target");
        require(mantissa != 0, "zero target");
        // Bitcoin's overflow rule (arith_uint256::SetCompact).
        require(
            exponent <= 34 && (mantissa <= 0xff || exponent <= 33)
                && (mantissa <= 0xffff || exponent <= 32),
            "target overflow"
        );
        if (exponent <= 3) {
            return mantissa >> (8 * (3 - exponent));
        }
        return mantissa << (8 * (exponent - 3));
    }

    /// 256-bit target -> compact bits, Bitcoin's canonical encoding
    /// (arith_uint256::GetCompact): the mantissa is the top three bytes,
    /// shifted one byte if its top bit would read as the sign bit.
    function bitsFromTarget(uint256 target) internal pure returns (uint32) {
        require(target != 0, "zero target");
        uint256 size = 0;
        uint256 t = target;
        while (t != 0) {
            size++;
            t >>= 8;
        }
        uint256 mantissa;
        if (size <= 3) {
            mantissa = target << (8 * (3 - size));
        } else {
            mantissa = target >> (8 * (size - 3));
        }
        if (mantissa & 0x00800000 != 0) {
            mantissa >>= 8;
            size++;
        }
        return uint32((size << 24) | (mantissa & 0x007fffff));
    }

    /// Proof of work: the hash, read little-endian, at or below target.
    function checkPoW(bytes32 blockHash, uint32 bits) internal pure returns (bool) {
        return uint256(reverse32(blockHash)) <= targetFromBits(bits);
    }

    /// Work one block represents: 2^256 / (target + 1), computed without
    /// overflowing as (~target) / (target + 1) + 1. Accumulated work,
    /// never height, decides which fork is the chain.
    function blockWork(uint32 bits) internal pure returns (uint256) {
        uint256 target = targetFromBits(bits);
        return (~target) / (target + 1) + 1;
    }

    /// The difficulty retarget, exactly as Bitcoin does it every 2016
    /// blocks: scale the old target by (actual timespan / two weeks),
    /// the timespan clamped to [two weeks / 4, two weeks * 4], the
    /// result capped at the network proof-of-work limit, then rounded
    /// through the compact encoding (the rounding is consensus: the
    /// next block must carry these bits, not the exact quotient).
    /// `periodStart` is the timestamp of the first block of the ending
    /// period (height - 2016) and `periodEnd` of its last (height - 1) —
    /// Bitcoin's well-known off-by-one, kept, because headers obey it.
    /// Note what is NOT here: the testnet minimum-difficulty exception
    /// (a block 20 minutes late may use the limit). A relay for such a
    /// network needs that rule too; this one names the gap instead of
    /// quietly accepting easy blocks.
    function retargetBits(uint32 prevBits, uint32 periodStart, uint32 periodEnd, uint256 powLimit)
        internal
        pure
        returns (uint32)
    {
        uint256 targetTimespan = 14 days; // 1_209_600 seconds
        // Timestamps can go backwards inside a period; Bitcoin computes
        // this in signed 64-bit and then clamps, so a negative timespan
        // lands on the lower clamp, never on a huge unsigned number.
        int256 actual = int256(uint256(periodEnd)) - int256(uint256(periodStart));
        if (actual < int256(targetTimespan / 4)) actual = int256(targetTimespan / 4);
        if (actual > int256(targetTimespan * 4)) actual = int256(targetTimespan * 4);
        uint256 target = targetFromBits(prevBits);
        // target * actual overflows 256 bits for a large target (Core
        // shifts right one bit and, past mainnet-sized limits, would
        // wrap; regtest never retargets, so it never meets the case).
        // Dividing first is exact — q*actual + r*actual/T is the same
        // integer — matches Core bit for bit at mainnet-sized limits,
        // and the early cap handles a result too large to represent,
        // which the limit would have cut anyway.
        uint256 q = target / targetTimespan;
        uint256 r = target % targetTimespan;
        if (q > powLimit / uint256(actual)) return bitsFromTarget(powLimit);
        target = q * uint256(actual) + (r * uint256(actual)) / targetTimespan;
        if (target > powLimit) target = powLimit;
        return bitsFromTarget(target);
    }

    // --------------------------------------------------------- Merkle (tx)

    /// Root of a Bitcoin Merkle proof: double-SHA256 pairs, the index's
    /// bits least-significant first saying on which side the leaf sits.
    /// Bitcoin duplicates the last leaf of an odd row, which a proof
    /// expresses by simply carrying the duplicate as the sibling; the
    /// mutation that duplication allows (a block whose transaction list
    /// can be padded to the same root) does not let anyone insert a
    /// transaction that was not mined, only repeat one that was — and a
    /// repeated theft is still a theft.
    function merkleRootFromProof(bytes32 leaf, bytes32[] memory proof, uint256 index)
        internal
        pure
        returns (bytes32)
    {
        require(proof.length <= 30, "merkle proof too deep");
        require(index < (uint256(1) << proof.length) || proof.length == 0 && index == 0, "index out of tree");
        bytes32 cur = leaf;
        uint256 idx = index;
        for (uint256 i = 0; i < proof.length; i++) {
            if (idx & 1 == 0) {
                cur = dsha256(abi.encodePacked(cur, proof[i]));
            } else {
                cur = dsha256(abi.encodePacked(proof[i], cur));
            }
            idx >>= 1;
        }
        return cur;
    }

    function verifyMerkle(bytes32 leaf, bytes32[] memory proof, uint256 index, bytes32 root)
        internal
        pure
        returns (bool)
    {
        return merkleRootFromProof(leaf, proof, index) == root;
    }

    // ------------------------------------------- sorted authorized-set tree

    function sortedLeaf(bytes32 txid) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x00), txid));
    }

    function sortedNode(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x01), left, right));
    }

    function sortedRootFromProof(bytes32 txid, bytes32[] memory proof, uint256 index)
        internal
        pure
        returns (bytes32)
    {
        require(proof.length <= 32, "sorted proof too deep");
        bytes32 cur = sortedLeaf(txid);
        uint256 idx = index;
        for (uint256 i = 0; i < proof.length; i++) {
            cur = (idx & 1 == 0) ? sortedNode(cur, proof[i]) : sortedNode(proof[i], cur);
            idx >>= 1;
        }
        return cur;
    }

    /// `txid` is NOT in the committed set: the predecessor and successor
    /// leaves are adjacent in the tree (indices i and i+1), both prove
    /// against the root, and the txid sorts strictly between them. A
    /// member can never produce this: any adjacent pair straddling it
    /// would have to skip its own leaf, and adjacency forbids the skip.
    /// The sentinels (0 and 2^256-1) are what make the ends provable;
    /// padding copies of the max sentinel cannot help a forger, because
    /// a predecessor must sort strictly below the txid.
    function verifyNonMembership(
        bytes32 root,
        bytes32 txid,
        bytes32 predTxid,
        uint256 predIndex,
        bytes32[] memory predProof,
        bytes32 succTxid,
        bytes32[] memory succProof
    ) internal pure returns (bool) {
        if (predProof.length != succProof.length || predProof.length == 0 || predProof.length > 32) {
            return false;
        }
        if (!(uint256(predTxid) < uint256(txid) && uint256(txid) < uint256(succTxid))) return false;
        uint256 leaves = uint256(1) << predProof.length;
        if (predIndex + 1 >= leaves) return false;
        if (sortedRootFromProof(predTxid, predProof, predIndex) != root) return false;
        if (sortedRootFromProof(succTxid, succProof, predIndex + 1) != root) return false;
        return true;
    }

    // ---------------------------------------------------- raw transactions

    struct TxInput {
        bytes32 prevTxid; // internal order, as serialized
        uint32 vout;
        bytes scriptSig;
        uint32 sequence;
        bytes[] witness; // empty for a non-segwit transaction
    }

    struct TxOutput {
        uint64 value; // satoshis
        bytes scriptPubKey;
    }

    struct ParsedTx {
        int32 version; // signed, as serialized: all-ones is -1, never 2^32-1 (which would pass a >= 2 BIP 68 gate)
        bool segwit;
        TxInput[] inputs;
        TxOutput[] outputs;
        uint32 locktime;
        bytes32 txid; // witness stripped; fixed before anyone signs
        bytes32 wtxid; // full serialization; equals txid if non-segwit
    }

    /// Parse a full raw transaction and refuse anything Bitcoin would
    /// refuse at the serialization layer: truncated fields, trailing
    /// bytes, non-canonical compact sizes, a segwit marker without the
    /// flag, empty input or output lists. What this deliberately does
    /// NOT do is judge scripts or signatures — inclusion in a confirmed
    /// block is the evidence that the network already did.
    function parseTx(bytes memory raw) internal pure returns (ParsedTx memory tx_) {
        require(raw.length >= 10, "tx too short");
        uint256 pos = 0;
        tx_.version = readI32LE(raw, pos);
        pos += 4;
        if (raw[pos] == 0x00) {
            require(raw[pos + 1] == 0x01, "bad segwit flag");
            tx_.segwit = true;
            pos += 2;
        }
        uint256 bodyStart = pos; // inputs..outputs, the txid's middle
        uint256 nIn;
        (nIn, pos) = readVarint(raw, pos);
        require(nIn > 0 && nIn <= raw.length, "bad input count");
        tx_.inputs = new TxInput[](nIn);
        for (uint256 i = 0; i < nIn; i++) {
            TxInput memory inp;
            inp.prevTxid = readBytes32(raw, pos);
            pos += 32;
            inp.vout = readU32LE(raw, pos);
            pos += 4;
            uint256 n;
            (n, pos) = readVarint(raw, pos);
            inp.scriptSig = slice(raw, pos, n);
            pos += n;
            inp.sequence = readU32LE(raw, pos);
            pos += 4;
            inp.witness = new bytes[](0);
            tx_.inputs[i] = inp;
        }
        uint256 nOut;
        (nOut, pos) = readVarint(raw, pos);
        require(nOut > 0 && nOut <= raw.length, "bad output count");
        tx_.outputs = new TxOutput[](nOut);
        for (uint256 i = 0; i < nOut; i++) {
            TxOutput memory out_;
            out_.value = readU64LE(raw, pos);
            pos += 8;
            uint256 n;
            (n, pos) = readVarint(raw, pos);
            out_.scriptPubKey = slice(raw, pos, n);
            pos += n;
            tx_.outputs[i] = out_;
        }
        uint256 bodyEnd = pos;
        if (tx_.segwit) {
            for (uint256 i = 0; i < nIn; i++) {
                uint256 k;
                (k, pos) = readVarint(raw, pos);
                require(k <= raw.length, "bad witness count");
                bytes[] memory stack = new bytes[](k);
                for (uint256 j = 0; j < k; j++) {
                    uint256 n;
                    (n, pos) = readVarint(raw, pos);
                    stack[j] = slice(raw, pos, n);
                    pos += n;
                }
                tx_.inputs[i].witness = stack;
            }
        }
        tx_.locktime = readU32LE(raw, pos);
        pos += 4;
        require(pos == raw.length, "trailing bytes after tx");
        if (tx_.segwit) {
            tx_.txid = dsha256(
                abi.encodePacked(slice(raw, 0, 4), slice(raw, bodyStart, bodyEnd - bodyStart), slice(raw, raw.length - 4, 4))
            );
            tx_.wtxid = dsha256(raw);
        } else {
            tx_.txid = dsha256(raw);
            tx_.wtxid = tx_.txid;
        }
    }

    /// The BIP-141 witness commitment inside a coinbase: an OP_RETURN
    /// output `6a 24 aa21a9ed <32 bytes>`. If several match, Bitcoin
    /// uses the one with the highest output index; so does this.
    /// Returns false rather than reverting when absent, so the caller
    /// decides what absence means (for the tribunal: no proof).
    function witnessCommitment(ParsedTx memory coinbase) internal pure returns (bool found, bytes32 commitment) {
        for (uint256 i = 0; i < coinbase.outputs.length; i++) {
            bytes memory s = coinbase.outputs[i].scriptPubKey;
            if (
                s.length >= 38 && s[0] == 0x6a && s[1] == 0x24 && s[2] == 0xaa && s[3] == 0x21 && s[4] == 0xa9
                    && s[5] == 0xed
            ) {
                found = true;
                commitment = readBytes32(s, 6);
            }
        }
    }

    /// The coinbase's witness reserved value: exactly one 32-byte stack
    /// item on its single input, as BIP-141 requires of a block that
    /// carries a commitment.
    function coinbaseReservedValue(ParsedTx memory coinbase) internal pure returns (bool ok, bytes32 reserved) {
        if (coinbase.inputs.length != 1) return (false, bytes32(0));
        bytes[] memory w = coinbase.inputs[0].witness;
        if (w.length != 1 || w[0].length != 32) return (false, bytes32(0));
        return (true, readBytes32(w[0], 0));
    }

    function isCoinbase(ParsedTx memory tx_) internal pure returns (bool) {
        return tx_.inputs.length == 1 && tx_.inputs[0].prevTxid == bytes32(0)
            && tx_.inputs[0].vout == 0xffffffff;
    }

    // --------------------------------------------------------- byte reader

    function readU32LE(bytes memory b, uint256 pos) internal pure returns (uint32) {
        require(pos + 4 <= b.length, "read past end");
        return uint32(uint8(b[pos])) | (uint32(uint8(b[pos + 1])) << 8) | (uint32(uint8(b[pos + 2])) << 16)
            | (uint32(uint8(b[pos + 3])) << 24);
    }

    /// Signed little-endian int32: the version fields, exactly as
    /// Bitcoin serializes them. Two's complement spelled out, so no
    /// conversion rule is left to guess at the boundaries.
    function readI32LE(bytes memory b, uint256 pos) internal pure returns (int32) {
        uint32 u = readU32LE(b, pos);
        if (u < 0x80000000) return int32(u);
        return -int32(~u) - 1;
    }

    function readU64LE(bytes memory b, uint256 pos) internal pure returns (uint64) {
        require(pos + 8 <= b.length, "read past end");
        uint64 v = 0;
        for (uint256 i = 0; i < 8; i++) {
            v |= uint64(uint8(b[pos + i])) << uint64(8 * i);
        }
        return v;
    }

    function readBytes32(bytes memory b, uint256 pos) internal pure returns (bytes32 out_) {
        require(pos + 32 <= b.length, "read past end");
        assembly {
            out_ := mload(add(add(b, 0x20), pos))
        }
    }

    /// Compact size, canonical only: Bitcoin rejects a small number in
    /// a long encoding, and accepting one here would let two different
    /// serializations claim to be the same transaction.
    function readVarint(bytes memory b, uint256 pos) internal pure returns (uint256 value, uint256 next) {
        require(pos < b.length, "read past end");
        uint8 first = uint8(b[pos]);
        if (first < 0xfd) {
            return (first, pos + 1);
        } else if (first == 0xfd) {
            require(pos + 3 <= b.length, "read past end");
            value = uint256(uint8(b[pos + 1])) | (uint256(uint8(b[pos + 2])) << 8);
            require(value >= 0xfd, "non-canonical varint");
            return (value, pos + 3);
        } else if (first == 0xfe) {
            value = readU32LE(b, pos + 1);
            require(value > 0xffff, "non-canonical varint");
            return (value, pos + 5);
        } else {
            value = readU64LE(b, pos + 1);
            require(value > 0xffffffff, "non-canonical varint");
            return (value, pos + 9);
        }
    }

    function slice(bytes memory b, uint256 pos, uint256 n) internal pure returns (bytes memory out_) {
        require(pos + n <= b.length, "read past end");
        out_ = new bytes(n);
        // Word at a time: a guarded witness is most of a kilobyte, and
        // copying it byte by byte was most of a theft proof's gas.
        // Writing past `n` inside the last word is safe — the allocation
        // is rounded up and the length word governs what is read.
        assembly {
            let src := add(add(b, 0x20), pos)
            let dst := add(out_, 0x20)
            let end := add(dst, n)
            for {} lt(dst, end) {} {
                mstore(dst, mload(src))
                dst := add(dst, 0x20)
                src := add(src, 0x20)
            }
        }
    }
}
