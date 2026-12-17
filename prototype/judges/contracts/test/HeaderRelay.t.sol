// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {BitcoinSPV} from "../src/BitcoinSPV.sol";
import {HeaderRelay} from "../src/HeaderRelay.sol";
import {BtcBuilder, Assertions} from "./BitcoinTestBuilder.sol";

contract HeaderRelayTest is Assertions {
    uint32 constant BITS = BtcBuilder.REGTEST_BITS;
    uint32 constant T0 = 1_700_000_000;

    event log_named_uint(string key, uint256 val);

    function _relay() internal returns (HeaderRelay relay, bytes32 checkpoint) {
        BtcBuilder.Block memory g = BtcBuilder.emptyBlock(bytes32(0), T0, BITS, 100);
        relay = new HeaderRelay(100, g.header, 0, BtcBuilder.REGTEST_POW_LIMIT, true);
        checkpoint = g.hash;
    }

    function _chain(HeaderRelay relay, bytes32 from, uint256 count, uint32 tagBase)
        internal
        returns (bytes32[] memory hashes)
    {
        hashes = new bytes32[](count);
        bytes[] memory batch = new bytes[](count);
        bytes32 prev = from;
        for (uint256 i = 0; i < count; i++) {
            BtcBuilder.Block memory b =
                BtcBuilder.emptyBlock(prev, T0 + uint32(600 * (i + 1)), BITS, tagBase + uint32(i));
            batch[i] = b.header;
            hashes[i] = b.hash;
            prev = b.hash;
        }
        relay.submitHeaders(batch);
    }

    function testChainConfirmationsAndGas() public {
        (HeaderRelay relay, bytes32 cp) = _relay();
        BtcBuilder.Block memory b1 = BtcBuilder.emptyBlock(cp, T0 + 600, BITS, 101);
        bytes[] memory one = new bytes[](1);
        one[0] = b1.header;
        uint256 g0 = gasleft();
        relay.submitHeaders(one);
        emit log_named_uint("gas submitHeaders x1", g0 - gasleft());

        bytes32[] memory rest = _chain(relay, b1.hash, 5, 200);
        assertEq(relay.tipHeight(), 106, "tip height");
        assertEq32(relay.tipHash(), rest[4], "tip hash");
        assertEq(relay.confirmationsOf(b1.hash), 6, "confirmations count the block itself");
        assertTrue(relay.isConfirmed(b1.hash, 6), "deep enough");
        assertFalse(relay.isConfirmed(b1.hash, 7), "not deep enough");
        assertFalse(relay.isConfirmed(keccak256("never mined"), 1), "unknown block confirmed");

        // Resubmitting an overlap is a no-op, not an error.
        assertEq(relay.submitHeaders(one), 0, "resubmit stored something");

        // A batch of six, for the presenter's real cost.
        bytes[] memory batch = new bytes[](6);
        bytes32 prev = rest[4];
        for (uint256 i = 0; i < 6; i++) {
            BtcBuilder.Block memory b = BtcBuilder.emptyBlock(prev, T0 + 7200 + uint32(600 * i), BITS, 300 + uint32(i));
            batch[i] = b.header;
            prev = b.hash;
        }
        g0 = gasleft();
        relay.submitHeaders(batch);
        emit log_named_uint("gas submitHeaders x6", g0 - gasleft());
    }

    function testRefusesNoPoWWrongBitsUnknownParent() public {
        (HeaderRelay relay, bytes32 cp) = _relay();
        bytes memory unmined = BtcBuilder.unminedHeader(cp, keccak256("root"), T0 + 600, BITS);
        vm.expectRevert();
        relay.submitHeader(unmined);

        // Mined, but at bits the pinned-difficulty network never allows.
        (bytes memory easy,) = BtcBuilder.mineHeader(cp, keccak256("root"), T0 + 600, 0x203fffff);
        vm.expectRevert();
        relay.submitHeader(easy);

        (bytes memory orphan,) = BtcBuilder.mineHeader(keccak256("no parent"), keccak256("root"), T0 + 600, BITS);
        vm.expectRevert();
        relay.submitHeader(orphan);

        vm.expectRevert();
        relay.submitHeader(hex"00112233"); // not 80 bytes
    }

    function testLighterForkNeverBecomesTip() public {
        (HeaderRelay relay, bytes32 cp) = _relay();
        bytes32[] memory main = _chain(relay, cp, 4, 200);
        // A fork from the checkpoint, three blocks: stored, lighter.
        bytes32[] memory fork = _chain(relay, cp, 3, 900);
        assertEq32(relay.tipHash(), main[3], "lighter fork took the tip");
        assertFalse(relay.isConfirmed(fork[0], 1), "fork block confirmed on the main chain");
        assertEq(relay.confirmationsOf(fork[2]), 0, "fork confirmations");
        // Tie: first-seen chain keeps the tip.
        bytes32[] memory tie = _chain(relay, fork[2], 1, 950);
        assertEq32(relay.tipHash(), main[3], "a tie moved the tip");
        // Strictly more work: the fork IS the chain now, and the old
        // main block stops being confirmed. This is a reorg, in public.
        bytes32[] memory over = _chain(relay, tie[0], 1, 960);
        assertEq32(relay.tipHash(), over[0], "heavier fork refused");
        assertTrue(relay.isConfirmed(fork[0], 5), "new chain block not confirmed");
        assertFalse(relay.isConfirmed(main[0], 1), "reorged-out block still confirmed");
    }

    /// The non-regtest path, end to end at a real retarget boundary:
    /// checkpoint at 2015, a period that ran twice as fast as schedule,
    /// so block 2016 must carry the harder bits and only those.
    function testRetargetBoundaryAndClockRules() public {
        uint32 periodStart = T0;
        uint32 lastOfPeriod = T0 + 604_800; // half of two weeks
        BtcBuilder.Block memory cp = BtcBuilder.emptyBlock(bytes32(0), lastOfPeriod, BITS, 2015);
        HeaderRelay relay = new HeaderRelay(2015, cp.header, periodStart, BtcBuilder.REGTEST_POW_LIMIT, false);
        vm.warp(lastOfPeriod + 3600);

        assertEq(relay.expectedBits(cp.hash), 0x203fffff, "retarget bits");
        // Old bits at the boundary: refused, however well mined.
        (bytes memory stale,) = BtcBuilder.mineHeader(cp.hash, keccak256("r"), lastOfPeriod + 600, BITS);
        vm.expectRevert();
        relay.submitHeader(stale);
        // A clock at or below median time past: refused.
        (bytes memory backwards,) = BtcBuilder.mineHeader(cp.hash, keccak256("r"), lastOfPeriod, 0x203fffff);
        vm.expectRevert();
        relay.submitHeader(backwards);
        // More than two hours into this chain's future: refused.
        (bytes memory future,) =
            BtcBuilder.mineHeader(cp.hash, keccak256("r"), lastOfPeriod + 3600 + 7201, 0x203fffff);
        vm.expectRevert();
        relay.submitHeader(future);

        BtcBuilder.Block memory b = BtcBuilder.emptyBlock(cp.hash, lastOfPeriod + 600, 0x203fffff, 2016);
        assertTrue(relay.submitHeader(b.header), "retargeted block refused");
        assertEq(relay.tipHeight(), 2016, "height");
        // Inside the new period the bits are pinned again.
        assertEq(relay.expectedBits(b.hash), 0x203fffff, "mid-period bits moved");
        // Work, not height: the harder block is worth more than a
        // regtest-easy one.
        assertTrue(BitcoinSPV.blockWork(0x203fffff) > BitcoinSPV.blockWork(BITS), "work ignores difficulty");
    }

    function testCheckpointMustHavePoW() public {
        bytes memory unmined = BtcBuilder.unminedHeader(bytes32(0), keccak256("r"), T0, BITS);
        vm.expectRevert();
        new HeaderRelay(0, unmined, 0, BtcBuilder.REGTEST_POW_LIMIT, true);
    }
}
