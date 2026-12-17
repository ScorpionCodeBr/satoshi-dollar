// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {BitcoinSPV} from "./BitcoinSPV.sol";

/// @title HeaderRelay — Bitcoin headers a contract can check by itself
/// @notice Anyone may submit headers; nobody is trusted. A header is
///   stored only if it links to a stored parent, carries the bits the
///   difficulty rules demand for its height, and its hash meets that
///   target. Forks are stored side by side and the tip is whichever
///   stored header has the most accumulated work — never the tallest,
///   never the last submitted. The tribunal asks this contract one
///   question: is this block an ancestor of the heaviest tip, deep
///   enough?
///
/// @dev What a checkpoint is, honestly: the constructor's starting
///   header is trusted, because a contract cannot replay Bitcoin from
///   genesis. Everything after it is checked; the checkpoint itself
///   must be a real, deeply buried block chosen in the open, and a
///   wrong one poisons the relay forever (there is no admin to fix it,
///   on purpose — deploy a new relay). Relative accumulated work
///   starts at zero at the checkpoint, which is sound because every
///   stored chain shares that ancestor.
///
///   Rules implemented: linkage, proof of work, pinned bits for a
///   no-retarget network (regtest), the full 2016-block retarget
///   otherwise, median-time-past and the two-hour future limit on the
///   retarget path. Rules NOT implemented, named: the testnet
///   minimum-difficulty exception; block-version and soft-fork
///   signalling rules (they do not change which chain has the work);
///   the first retarget after a mid-period checkpoint relies on the
///   constructor's `periodStartTimestamp`, one more number the
///   checkpoint must get right. Timestamps are not policed on the
///   no-retarget path, because pinned difficulty leaves a lying clock
///   nothing to steal — and regtest clocks are set by hand.
///
///   Liveness is an assumption, not a mechanism: somebody must keep
///   submitting headers, and a proof is only as fresh as the tip.
///   Submitting is permissionless and a theft presenter can always
///   submit the headers their own proof needs, so the incentive sits
///   with the person who needs the fact.
///
///   Local prototype only: regtest and local EVM, no real money.
contract HeaderRelay {
    uint256 public constant RETARGET_INTERVAL = 2016;
    /// How far back from the tip `isConfirmed` will walk. A proof
    /// presented later than this many blocks after the theft cannot be
    /// checked here — about four weeks of Bitcoin blocks at target
    /// interval, fewer days when blocks come fast and more when they
    /// come slow, which is why the recommended unbonding is 45 days
    /// and not 30 (THEFT_TRIBUNAL.md section 5). Bounded so one call
    /// cannot be made to walk forever. Declared, not hidden:
    /// watchtowers must present inside the window.
    uint256 public constant MAX_ANCESTOR_WALK = 4032;

    uint256 public immutable powLimit;
    bool public immutable noRetarget;

    struct StoredHeader {
        bytes32 prevHash;
        bytes32 merkleRoot;
        uint256 cumulativeWork; // relative to the checkpoint
        uint64 height;
        uint32 timestamp;
        uint32 bits;
        uint32 periodStart; // timestamp of this difficulty period's first block
        bool known;
    }

    mapping(bytes32 => StoredHeader) internal _headers;
    bytes32 public tipHash;
    bytes32 public immutable checkpointHash;

    event HeaderStored(bytes32 indexed hash, uint256 height, bytes32 prevHash);
    event TipMoved(bytes32 indexed hash, uint256 height, uint256 cumulativeWork);

    /// @param checkpointHeight height of the trusted starting block
    /// @param checkpointHeader its full 80 bytes (hash, root, bits and
    ///        timestamp are read from it, not passed separately, so they
    ///        cannot disagree with each other)
    /// @param periodStartTimestamp timestamp of the first block of the
    ///        checkpoint's difficulty period (height rounded down to a
    ///        multiple of 2016); ignored when `noRetarget_` is set
    /// @param powLimit_ the network's proof-of-work limit as a target
    ///        (mainnet 2^224-1 shaped 0x00000000ffff..., regtest
    ///        0x7fffff...); retargets are capped at it
    /// @param noRetarget_ pin the checkpoint's bits forever (regtest)
    constructor(
        uint256 checkpointHeight,
        bytes memory checkpointHeader,
        uint32 periodStartTimestamp,
        uint256 powLimit_,
        bool noRetarget_
    ) {
        BitcoinSPV.Header memory h = BitcoinSPV.parseHeader(checkpointHeader);
        require(powLimit_ > 0, "no pow limit");
        require(BitcoinSPV.targetFromBits(h.bits) <= powLimit_, "checkpoint bits above limit");
        require(BitcoinSPV.checkPoW(h.hash, h.bits), "checkpoint has no proof of work");
        powLimit = powLimit_;
        noRetarget = noRetarget_;
        checkpointHash = h.hash;
        tipHash = h.hash;
        _headers[h.hash] = StoredHeader({
            prevHash: h.prevHash, // not stored itself; walks stop here
            merkleRoot: h.merkleRoot,
            cumulativeWork: 0,
            height: uint64(checkpointHeight),
            timestamp: h.timestamp,
            bits: h.bits,
            periodStart: (checkpointHeight % RETARGET_INTERVAL == 0) ? h.timestamp : periodStartTimestamp,
            known: true
        });
        emit HeaderStored(h.hash, checkpointHeight, h.prevHash);
        emit TipMoved(h.hash, checkpointHeight, 0);
    }

    // -------------------------------------------------------------- views

    function getHeader(bytes32 hash)
        external
        view
        returns (
            bool known,
            uint256 height,
            bytes32 prevHash,
            bytes32 merkleRoot,
            uint32 timestamp,
            uint32 bits,
            uint256 cumulativeWork
        )
    {
        StoredHeader storage s = _headers[hash];
        return (s.known, s.height, s.prevHash, s.merkleRoot, s.timestamp, s.bits, s.cumulativeWork);
    }

    function tipHeight() external view returns (uint256) {
        return _headers[tipHash].height;
    }

    function merkleRootOf(bytes32 hash) external view returns (bytes32) {
        require(_headers[hash].known, "unknown header");
        return _headers[hash].merkleRoot;
    }

    /// The bits a child of `parentHash` must carry. Exposed so a
    /// presenter (and a test) can ask before submitting.
    function expectedBits(bytes32 parentHash) public view returns (uint32) {
        StoredHeader storage p = _headers[parentHash];
        require(p.known, "unknown parent");
        return _expectedBits(p, uint256(p.height) + 1);
    }

    function _expectedBits(StoredHeader storage p, uint256 height) internal view returns (uint32) {
        if (noRetarget || height % RETARGET_INTERVAL != 0) {
            return p.bits;
        }
        return BitcoinSPV.retargetBits(p.bits, p.periodStart, p.timestamp, powLimit);
    }

    /// Is `blockHash` on the heaviest stored chain with at least
    /// `minConfirmations` confirmations (the block itself counts as
    /// one, as Bitcoin counts)? Walks from the tip down to the block's
    /// height and compares hashes — a fork block at the same height
    /// fails, however much work sits on its own branch, until its
    /// branch actually becomes the heaviest. The walk costs roughly
    /// one cold storage read per block of depth, so a proof at the
    /// recommended 144 confirmations pays roughly 280k gas more for
    /// the walk than the rehearsal's proof at 12 did, and the
    /// 4032-block bound is also a gas bound. Checkpointed ancestors
    /// would cut this; an exception path can afford the walk.
    function isConfirmed(bytes32 blockHash, uint256 minConfirmations) public view returns (bool) {
        StoredHeader storage b = _headers[blockHash];
        if (!b.known) return false;
        StoredHeader storage tip = _headers[tipHash];
        if (b.height > tip.height) return false;
        uint256 depth = uint256(tip.height) - uint256(b.height);
        if (depth + 1 < minConfirmations) return false;
        if (depth > MAX_ANCESTOR_WALK) return false;
        bytes32 cur = tipHash;
        for (uint256 i = 0; i < depth; i++) {
            cur = _headers[cur].prevHash;
        }
        return cur == blockHash;
    }

    function confirmationsOf(bytes32 blockHash) external view returns (uint256) {
        StoredHeader storage b = _headers[blockHash];
        if (!b.known || b.height > _headers[tipHash].height) return 0;
        if (!isConfirmed(blockHash, 1)) return 0;
        return uint256(_headers[tipHash].height) - uint256(b.height) + 1;
    }

    // ---------------------------------------------------------- submission

    /// Submit headers in chain order (a batch may extend any stored
    /// fork). Already-stored headers are skipped, so resubmitting an
    /// overlap is harmless; one invalid header reverts the batch, so a
    /// presenter learns immediately instead of storing a silent gap.
    /// Returns how many were newly stored.
    function submitHeaders(bytes[] calldata rawHeaders) external returns (uint256 stored) {
        for (uint256 i = 0; i < rawHeaders.length; i++) {
            if (_submitOne(rawHeaders[i])) stored++;
        }
    }

    function submitHeader(bytes calldata rawHeader) external returns (bool) {
        return _submitOne(rawHeader);
    }

    function _submitOne(bytes calldata raw) internal returns (bool) {
        BitcoinSPV.Header memory h = BitcoinSPV.parseHeader(raw);
        if (_headers[h.hash].known) return false;
        StoredHeader storage p = _headers[h.prevHash];
        require(p.known, "parent not stored");
        uint256 height = uint256(p.height) + 1;
        require(h.bits == _expectedBits(p, height), "bits break the difficulty rules");
        require(BitcoinSPV.targetFromBits(h.bits) <= powLimit, "bits above pow limit");
        require(BitcoinSPV.checkPoW(h.hash, h.bits), "no proof of work");
        if (!noRetarget) {
            // A lying clock is how difficulty is stolen; police it
            // where difficulty can move. The future limit reads this
            // chain's clock, which is the only clock a contract has.
            require(uint256(h.timestamp) <= block.timestamp + 2 hours, "timestamp too far in the future");
            require(h.timestamp > _medianTimePast(h.prevHash), "timestamp at or below median time past");
        }
        uint256 work = p.cumulativeWork + BitcoinSPV.blockWork(h.bits);
        _headers[h.hash] = StoredHeader({
            prevHash: h.prevHash,
            merkleRoot: h.merkleRoot,
            cumulativeWork: work,
            height: uint64(height),
            timestamp: h.timestamp,
            bits: h.bits,
            periodStart: (height % RETARGET_INTERVAL == 0) ? h.timestamp : p.periodStart,
            known: true
        });
        emit HeaderStored(h.hash, height, h.prevHash);
        // Strictly more work moves the tip; a tie keeps the chain the
        // relay already had, as Bitcoin nodes keep the first seen.
        if (work > _headers[tipHash].cumulativeWork) {
            tipHash = h.hash;
            emit TipMoved(h.hash, height, work);
        }
        return true;
    }

    /// Median of the last eleven timestamps ending at `hash`, or of as
    /// many as the relay holds near the checkpoint (the checkpoint's
    /// own ancestors are not stored; the rule tightens to full strength
    /// eleven blocks later, declared).
    function _medianTimePast(bytes32 hash) internal view returns (uint32) {
        uint32[11] memory times;
        uint256 n = 0;
        bytes32 cur = hash;
        while (n < 11 && _headers[cur].known) {
            times[n++] = _headers[cur].timestamp;
            cur = _headers[cur].prevHash;
        }
        // Insertion sort; eleven elements need nothing cleverer.
        for (uint256 i = 1; i < n; i++) {
            uint32 v = times[i];
            uint256 j = i;
            while (j > 0 && times[j - 1] > v) {
                times[j] = times[j - 1];
                j--;
            }
            times[j] = v;
        }
        return times[n / 2];
    }
}
