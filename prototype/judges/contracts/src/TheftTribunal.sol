// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {BitcoinSPV} from "./BitcoinSPV.sol";
import {HeaderRelay} from "./HeaderRelay.sol";

/// @title TheftTribunal — the court that can see the theft
/// @notice Bitcoin script cannot see a theft transaction, so the native
///   bond (prototype/remediation/BONDED_JUDGES.md) punishes equivocation
///   and stops there. This contract is the missing adjudicator: judges
///   lock a bond here, consent vault by vault to be liable for a guarded
///   UTXO, and if anyone proves — with Bitcoin headers, Merkle proofs
///   and the coinbase witness commitment, all checked in this contract,
///   nobody's permission asked — that the UTXO was spent by a
///   transaction outside the set committed before funding, the signing
///   judges' bonds are seized, the presenter is paid a bounty and the
///   registered beneficiaries are compensated pro-rata.
///
///   Theft is not judged by intent, price or vote. For a registered
///   outpoint it is exactly two facts:
///     1. a confirmed Bitcoin transaction spends the outpoint, and
///     2. its txid is not in the authorized set (the 603 presigned CETs
///        plus the refunds — txids are fixed before funding because the
///        witness is not part of a txid).
///   Non-membership is proved against a sorted Merkle root by adjacent
///   predecessor/successor leaves. Who signed comes from the witness
///   stack: in the guarded leaf each guard has one CHECKSIGADD slot, an
///   empty slot did not sign, and a non-empty slot in a confirmed block
///   is a signature the Bitcoin network already verified (BIP-342
///   rejects invalid non-empty signatures outright). The witness itself
///   is bound to the block by the coinbase witness commitment, so the
///   presenter cannot invent a stack.
///
/// @dev Honest limits, stated where the code is:
///   - The bond asset lives on THIS chain. A Bitcoin bond cannot be
///     seized by an EVM contract, so theft coverage is denominated in
///     an asset whose price against bitcoin moves; who re-checks
///     coverage as it moves, and how often, is an oracle problem this
///     contract names and does not solve. `coverage` is a number fixed
///     at registration, in bond-asset units.
///   - SPV, not a full node: inclusion in the heaviest relayed chain at
///     the required depth, still heaviest after the challenge window
///     wherever the relay's walk can tell. A coalition that can
///     out-mine the honest chain for that depth AND keep the honest
///     headers out of the relay for the whole window, a theft buried
///     by a deeper reorg, or headers nobody ever submits are outside
///     what any SPV court can see.
///   - Not provable here, ever: one false price signed once ("false"
///     needs a price source somebody trusts), silence, miner censorship
///     of the settlement, a theft below the confirmation depth.
///   - Register only UTXOs whose every spend path is judge-gated and
///     whose legitimate spends are enumerable in advance. The guarded
///     vault qualifies (one leaf, presigned set). The settlement escrow
///     does NOT yet: its authorized payout set depends on a holder
///     snapshot whose trustless commitment does not exist, and its
///     user fallback leaf is a legitimate spend no presigned set can
///     list — registering it today would make an honest recovery look
///     like a theft. The mechanism is generic; that input is missing.
///   - Attribution falls back to collective slashing (below), which can
///     punish an honest judge when thieves spend through a path the
///     registration did not describe. That is the declared price of
///     "never no slashing"; judges consent to it per vault, and a
///     one-leaf vault leaves thieves no other path to take.
///   - One incident per vault (a UTXO spends once), no admin, no
///     upgrade key, no pause. Local prototype: regtest and local EVM
///     only, no real money, nothing deployed.
contract TheftTribunal {
    HeaderRelay public immutable relay;
    /// Confirmations a theft block needs. Recommended 144
    /// (THEFT_TRIBUNAL.md section 5, the one set of numbers the
    /// contract, the document and the cost arithmetic all state):
    /// about a day of Bitcoin work, past the depth after which Bitcoin
    /// itself trusts a coinbase, and cheap here because a theft proof
    /// is an exception, not a daily operation. Depth alone never executes a
    /// sentence. A proved theft is lodged, the relay tip it stood on
    /// is recorded, and `challengeWindow` (below) must pass before
    /// anyone may finalize it — during which a heavier honest chain
    /// relayed by anyone dismisses the case. The deployer chooses; a regtest
    /// rehearsal will choose far less, and that number must never be
    /// quoted as the security parameter.
    uint256 public immutable minConfirmations;
    /// Delay between asking to leave and touching the bond.
    /// Recommended 45 days, and the arithmetic is executable in
    /// tribunal_costs.py: the padded proof pipeline (confirmations 3
    /// days, detection 2, censorship 14 — on a layer 2 with a
    /// sequencer, forced inclusion plus the canonical exit alone run
    /// to roughly 10-14 days, BONDED_JUDGES.md) must land inside the
    /// relay's 4032-block walk even when blocks come fast, and the
    /// bond must outlast that same window even when they come slow,
    /// which 30 days does not guarantee. Anything under two weeks is a
    /// declaration that censorship is not in the threat model, and a
    /// bond that could leave sooner than the proof window would be
    /// theater. The per-vault liability end is the second clock and
    /// must be set at least this far past the vault's last live day.
    uint256 public immutable unbondingDelay;
    /// Presenter bounty, in basis points of what was seized. It is paid
    /// before compensation, deliberately: a proof nobody is paid to
    /// present compensates nobody, and coverage is sized with a safety
    /// margin (1.5x reachable in SECURITY_PROFILE.md) that absorbs a
    /// small bounty. EXAMPLE 100 bps; it must be sized against proof
    /// gas plus relay catch-up in the stress gas regime, not the spot
    /// regime (THEFT_TRIBUNAL.md section 7), or the proof nobody can
    /// afford to present compensates nobody either.
    uint256 public immutable bountyBps;
    /// How long a lodged proof waits before its sentence may execute.
    /// Recommended 18 days, and the arithmetic is executable in
    /// tribunal_costs.py: noticing a lodged case (2 days, padded) plus
    /// landing the honest headers under censorship (14 days, padded)
    /// is 16, which must fit inside this window with slack, and this
    /// window must fit inside the relay's 4,032-block walk even when
    /// blocks come fast (21 days, padded down), or the challenger
    /// could arrive after the walk can no longer tell the chains
    /// apart. 16 < 18 < 21. The price is named: victims of a real
    /// theft wait this long for compensation that immediate slashing
    /// paid at once, and the accused judges' bonds are frozen for it.
    /// That buys the one thing immediate slashing never had — a stale
    /// relay plus a mined fork is no longer enough, because the fork
    /// must still be the heaviest chain the relay holds after everyone
    /// has had 18 days to feed it the honest one.
    uint256 public immutable challengeWindow;

    struct Judge {
        uint256 bond;
        uint256 exitRequestedAt; // 0 = not exiting
        uint256 liabilityUntil; // latest liabilityEnd consented to
        bool slashed; // forever: a slashed address never judges again
    }

    mapping(address => Judge) public judges;

    /// Seized money above one vault's coverage, kept — not burned — for
    /// what the same keys can still reach. A patient coalition steals
    /// vault one, is slashed, and the rest of the supply is still there
    /// with the same keys (SECURITY_PROFILE.md); the reserve is what
    /// pays the second vault's victims when the bonds are already gone.
    /// It is mutual across vaults in this contract, declared: one
    /// contract, one judge set's wreckage, one reserve.
    uint256 public reservePool;

    struct VaultRegistration {
        bytes32 outpointTxid; // internal order (raw dsha256 bytes)
        uint32 vout;
        bytes32 authorizedRoot; // sorted tree, see BitcoinSPV
        address[] judges;
        /// Per judge, the ABSOLUTE witness stack index (0 = first item
        /// serialized, the bottom of the stack) whose non-emptiness
        /// means "this guard signed". Guarded vault witness is
        /// [HP, U, G7, G6, G5, G4, G3, G2, G1, script, control], so
        /// guard i (0-based, leaf order) sits at slot 8 - i. The
        /// contract hardcodes no guess: registration states it, judges
        /// check it before consenting.
        uint256[] judgeWitnessSlots;
        bytes32 leafScriptHash; // plain sha256(leaf script bytes)
        uint256 expectedStackLength; // annex excluded; 11 for the vault
        uint256 minJudgeSigners; // leaf threshold; 5 for the vault
        address[] beneficiaries;
        uint256[] sharesBps; // sums to exactly 10000
        uint256 coverage; // bond-asset units, the most victims are paid
        uint256 minBondPerJudge; // checked when a judge consents
        /// Bonds stay locked at least until here: vault end plus the
        /// full proof window (confirmations, watchtower, censorship).
        /// A registration that sets it short is a registration whose
        /// judges can walk away before the proof lands; beneficiaries
        /// should read it before trusting the vault.
        uint256 liabilityEnd;
    }

    struct TheftProof {
        uint256 vaultId;
        bytes rawTx; // full serialization, witness included
        uint256 inputIndex; // which input spends the registered outpoint
        bytes32 blockHash; // internal order
        bytes32[] txMerkleProof;
        uint256 txIndex; // in the block; never 0 (that is the coinbase)
        bytes32[] wtxidMerkleProof;
        bytes coinbaseRawTx;
        bytes32[] coinbaseMerkleProof;
        bytes32 predTxid;
        uint256 predIndex;
        bytes32[] predProof;
        bytes32 succTxid;
        bytes32[] succProof;
    }

    struct Vault {
        bytes32 outpointTxid;
        uint32 vout;
        bytes32 authorizedRoot;
        bytes32 leafScriptHash;
        uint256 expectedStackLength;
        uint256 minJudgeSigners;
        uint256 coverage;
        uint256 minBondPerJudge;
        uint256 liabilityEnd;
        address[] judgeSet;
        uint256[] slots;
        address[] beneficiaries;
        uint256[] sharesBps;
        uint256 consents;
        bool active;
        bool incident;
        bool collective; // incident was slashed without attribution
        bytes32 theftTxid;
        uint256 compensationTotal; // fixed at slash time; no race
        uint256 compensationPool; // still unclaimed
        uint256 claimedCount;
    }

    Vault[] internal _vaults;
    /// The summed-coverage gate (THEFT_TRIBUNAL.md section 4). Consent
    /// used to check only that a judge's bond met one vault's floor, so
    /// one bond could be promised to vault after vault: a judge with a
    /// bond of 100 consented, in the test that named this gap, to two
    /// live vaults of 80 coverage each. Now every consent commits a
    /// charge against the bond, and a consent that would take the sum
    /// above the bond is refused. The charge for one vault is
    /// ceil(coverage / minJudgeSigners), not the whole coverage: at
    /// least that many judges must sign a theft (or the whole set is
    /// slashed collectively), so the thieves' charges always sum to at
    /// least the coverage, which is the security profile's sizing
    /// (only the thieves can be slashed; charging every judge the full
    /// coverage would multiply the capital by the threshold and price
    /// a different product). A single-judge vault charges its whole
    /// coverage, as it should. What the gate does NOT enforce, named:
    /// the safety margin above 1x coverage (bond size and the vault's
    /// floor are the parties' sizing, section 2), the bond asset's
    /// price drift after registration (no price ever enters here), and
    /// a halt on new consents after an incident. The bounty is paid
    /// from what was seized before compensation, so bonds sitting
    /// exactly at this gate with no margin and no reserve can leave
    /// victims the bounty short; the margin exists for that too.
    /// `committedCoverage` may include charges whose liability has
    /// passed but nobody has released yet: it is an upper bound on
    /// live commitment, never an understatement.
    mapping(address => uint256) public committedCoverage;
    mapping(uint256 => mapping(address => uint256)) public coverageCommittedFor;
    mapping(uint256 => mapping(address => bool)) public hasConsented;
    mapping(uint256 => mapping(address => uint256)) public shareOf; // bps
    mapping(uint256 => mapping(address => bool)) public hasClaimed;
    mapping(uint256 => mapping(address => bool)) public wasSlashedFor;

    event BondLocked(address indexed judge, uint256 amount, uint256 totalBond);
    event ExitRequested(address indexed judge, uint256 at, uint256 liabilityUntil);
    event BondWithdrawn(address indexed judge, uint256 amount);
    event VaultRegistered(uint256 indexed vaultId, bytes32 outpointTxid, uint32 vout, uint256 coverage);
    event VaultConsented(uint256 indexed vaultId, address indexed judge, uint256 consents);
    event VaultActive(uint256 indexed vaultId);
    event TheftProven(
        uint256 indexed vaultId,
        bytes32 theftTxid,
        address indexed presenter,
        bool collective,
        uint256 seized,
        uint256 bounty,
        uint256 compensation
    );
    event JudgeSlashed(uint256 indexed vaultId, address indexed judge, uint256 bond);
    event CompensationClaimed(uint256 indexed vaultId, address indexed beneficiary, uint256 paid);
    event CoverageReleased(uint256 indexed vaultId, address indexed judge, uint256 amount);
    event TheftLodged(uint256 indexed vaultId, bytes32 theftTxid, address indexed presenter, bytes32 lodgedTip, uint256 finalizableAt);
    event TheftDismissed(uint256 indexed vaultId, bytes32 theftTxid, address indexed challenger);
    event BountyWithdrawn(address indexed presenter, uint256 amount);

    /// A proved-but-not-yet-sentenced theft. `lodgedTip` is the relay
    /// tip whose chain contained the theft block when the proof was
    /// checked, so later questions are asked about that tip — fresh
    /// at lodging — never about the theft block itself, which a late
    /// proof may have lodged near the edge of the relay's walk.
    struct PendingCase {
        bool open;
        address presenter;
        bytes32 theftTxid;
        bytes32 lodgedTip;
        uint256 lodgedTipHeight;
        uint256 lodgedAt;
        bool attributed;
        uint256 signerMask; // bit i = judgeSet[i] signed; at most 32 judges
    }

    mapping(uint256 => PendingCase) public pendingCases;
    /// Open cases per judge. While one stands the bond cannot leave,
    /// its coverage cannot be released and no new vault may be
    /// consented to: a liability end that passes during the window is
    /// not a door, which is what lets the window be long enough to
    /// matter. The griefing price is named: a valid SPV proof on a
    /// fork that later loses freezes the named judges for the window
    /// — expensive to mount at real difficulty, and bounded.
    mapping(address => uint256) public pendingCaseCount;
    /// Bounties credited at sentence time, pulled by the presenter.
    /// Push payment at finalize time would let a presenter who can no
    /// longer receive ether block a sentence forever; the court does
    /// not depend on the presenter's wallet still working.
    mapping(address => uint256) public bountyOwed;

    constructor(
        address relay_,
        uint256 minConfirmations_,
        uint256 unbondingDelay_,
        uint256 bountyBps_,
        uint256 challengeWindow_
    ) {
        require(relay_ != address(0), "no relay");
        require(minConfirmations_ > 0, "no confirmations");
        require(unbondingDelay_ > 0, "no unbonding delay");
        require(bountyBps_ <= 2000, "bounty above 20%");
        require(challengeWindow_ > 0, "no challenge window");
        relay = HeaderRelay(relay_);
        minConfirmations = minConfirmations_;
        unbondingDelay = unbondingDelay_;
        bountyBps = bountyBps_;
        challengeWindow = challengeWindow_;
    }

    // --------------------------------------------------------------- bonds

    function lockBond() external payable {
        Judge storage j = judges[msg.sender];
        require(!j.slashed, "slashed judges do not return");
        require(msg.value > 0, "empty bond");
        j.bond += msg.value;
        j.exitRequestedAt = 0; // topping up cancels a pending exit
        emit BondLocked(msg.sender, msg.value, j.bond);
    }

    function requestUnbonding() external {
        Judge storage j = judges[msg.sender];
        require(j.bond > 0 && !j.slashed, "no bond");
        j.exitRequestedAt = block.timestamp;
        emit ExitRequested(msg.sender, block.timestamp, j.liabilityUntil);
    }

    /// The bond leaves only after BOTH clocks: the unbonding delay
    /// since the request, and the latest liability the judge consented
    /// to. Either alone is a door: delay alone lets a judge exit under
    /// a live vault by asking early; liability alone lets a theft on
    /// the last day outrun the proof. There is no partial withdrawal,
    /// so this is also the only way a bond shrinks short of slashing,
    /// and it cannot shrink under live coverage: `liabilityUntil` is
    /// the latest liability end consented to, so once it has passed no
    /// commitment is live, released or not. Expired charges nobody
    /// released stay in `committedCoverage` as bookkeeping a returning
    /// judge clears with `releaseCoverage`; they can only make the
    /// gate stricter, never looser.
    function withdrawBond() external {
        Judge storage j = judges[msg.sender];
        require(j.exitRequestedAt != 0, "exit not requested");
        require(block.timestamp >= j.exitRequestedAt + unbondingDelay, "unbonding delay not served");
        require(block.timestamp > j.liabilityUntil, "still liable for a vault");
        require(pendingCaseCount[msg.sender] == 0, "a lodged case freezes this bond");
        uint256 amount = j.bond;
        require(amount > 0, "no bond");
        j.bond = 0;
        j.exitRequestedAt = 0;
        emit BondWithdrawn(msg.sender, amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }

    // -------------------------------------------------------- registration

    /// Anyone may register; registration alone binds nobody. The same
    /// outpoint may be registered more than once, deliberately: a
    /// uniqueness rule would let a squatter block a real vault forever
    /// with a fake root no judge consents to. Liability begins only
    /// when every named judge consents, so judges are the filter — and
    /// a judge who consents twice to one outpoint has consented twice.
    function registerVault(VaultRegistration calldata r) external returns (uint256 vaultId) {
        uint256 n = r.judges.length;
        require(n > 0 && n <= 32, "bad judge count");
        require(r.judgeWitnessSlots.length == n, "slots do not match judges");
        require(r.authorizedRoot != bytes32(0), "no authorized root");
        require(r.leafScriptHash != bytes32(0), "no leaf script hash");
        require(r.expectedStackLength >= n + 2 && r.expectedStackLength <= 64, "bad stack length");
        require(r.minJudgeSigners > 0 && r.minJudgeSigners <= n, "bad threshold");
        require(r.coverage > 0, "no coverage");
        require(r.liabilityEnd > block.timestamp, "liability already over");
        require(r.beneficiaries.length > 0 && r.beneficiaries.length <= 256, "bad beneficiaries");
        require(r.sharesBps.length == r.beneficiaries.length, "shares do not match");
        for (uint256 i = 0; i < n; i++) {
            require(r.judges[i] != address(0), "zero judge");
            // A signature slot, never the script or the control block.
            require(r.judgeWitnessSlots[i] < r.expectedStackLength - 2, "slot is script or control");
            for (uint256 k = i + 1; k < n; k++) {
                require(r.judges[i] != r.judges[k], "judge twice");
                require(r.judgeWitnessSlots[i] != r.judgeWitnessSlots[k], "slot twice");
            }
        }
        uint256 totalShares = 0;
        for (uint256 i = 0; i < r.beneficiaries.length; i++) {
            require(r.beneficiaries[i] != address(0) && r.sharesBps[i] > 0, "bad beneficiary");
            totalShares += r.sharesBps[i];
            for (uint256 k = i + 1; k < r.beneficiaries.length; k++) {
                require(r.beneficiaries[i] != r.beneficiaries[k], "beneficiary twice");
            }
        }
        require(totalShares == 10000, "shares are not 100%");

        vaultId = _vaults.length;
        Vault storage v = _vaults.push();
        v.outpointTxid = r.outpointTxid;
        v.vout = r.vout;
        v.authorizedRoot = r.authorizedRoot;
        v.leafScriptHash = r.leafScriptHash;
        v.expectedStackLength = r.expectedStackLength;
        v.minJudgeSigners = r.minJudgeSigners;
        v.coverage = r.coverage;
        v.minBondPerJudge = r.minBondPerJudge;
        v.liabilityEnd = r.liabilityEnd;
        for (uint256 i = 0; i < n; i++) {
            v.judgeSet.push(r.judges[i]);
            v.slots.push(r.judgeWitnessSlots[i]);
        }
        for (uint256 i = 0; i < r.beneficiaries.length; i++) {
            v.beneficiaries.push(r.beneficiaries[i]);
            v.sharesBps.push(r.sharesBps[i]);
            shareOf[vaultId][r.beneficiaries[i]] = r.sharesBps[i];
        }
        emit VaultRegistered(vaultId, r.outpointTxid, r.vout, r.coverage);
    }

    /// Liability by consent, one judge at a time. Consenting means: my
    /// bond answers for this outpoint, this authorized root, these
    /// slots, until this liability end. A judge must check the UTXO is
    /// unspent and the root is the real presigned set BEFORE consenting
    /// — the contract cannot check either, and consent to a wrong root
    /// is consent to be slashed for a legitimate settlement. That check
    /// is the judge's whole job at registration, and it is why nobody
    /// can be made liable by somebody else's transaction.
    function confirmVault(uint256 vaultId) external {
        Vault storage v = _vaults[vaultId];
        require(!v.incident, "vault already judged");
        require(block.timestamp <= v.liabilityEnd, "liability already over");
        Judge storage j = judges[msg.sender];
        require(!j.slashed, "slashed");
        require(j.bond >= v.minBondPerJudge && j.bond > 0, "bond below this vault's floor");
        require(!hasConsented[vaultId][msg.sender], "already consented");
        require(pendingCaseCount[msg.sender] == 0, "a lodged case freezes this judge");
        bool named = false;
        for (uint256 i = 0; i < v.judgeSet.length; i++) {
            if (v.judgeSet[i] == msg.sender) named = true;
        }
        require(named, "not a judge of this vault");
        // The summed-coverage gate: this vault's charge on top of
        // everything the judge's keys already answer for must fit
        // inside the bond standing here now. Equal passes; one wei
        // over is refused. Topping the bond up is how capacity grows.
        uint256 charge = _coverageCharge(v);
        require(committedCoverage[msg.sender] + charge <= j.bond, "summed coverage above bond");
        committedCoverage[msg.sender] += charge;
        coverageCommittedFor[vaultId][msg.sender] = charge;
        hasConsented[vaultId][msg.sender] = true;
        v.consents++;
        if (v.liabilityEnd > j.liabilityUntil) j.liabilityUntil = v.liabilityEnd;
        j.exitRequestedAt = 0; // new liability cancels a pending exit
        emit VaultConsented(vaultId, msg.sender, v.consents);
        if (v.consents == v.judgeSet.length) {
            v.active = true;
            emit VaultActive(vaultId);
        }
    }

    /// One judge's charge for one vault: ceil(coverage / threshold),
    /// rounding against the judge so the thieves' charges never sum
    /// to less than the coverage. See `committedCoverage`.
    function _coverageCharge(Vault storage v) internal view returns (uint256) {
        return (v.coverage + v.minJudgeSigners - 1) / v.minJudgeSigners;
    }

    function coverageChargeOf(uint256 vaultId) external view returns (uint256) {
        return _coverageCharge(_vaults[vaultId]);
    }

    /// Free one judge's charge for one vault — callable by anyone,
    /// because freeing expired bookkeeping harms nobody and a judge
    /// should not need to be awake for it. Never early: without an
    /// incident the charge stands until the vault's liability end has
    /// passed, the same clock that lets the bond itself leave, and
    /// the registration must set that end past the full proof window
    /// (section 5). A vault that merely looks finished — settled by
    /// a committed transaction, refunded, quiet — frees nothing
    /// here: this contract cannot see an honest settlement, and a
    /// charge released on appearances is a bond promised twice while
    /// a theft proof for the first vault could still land and be
    /// paid. The price is real and named: capital stays committed
    /// for the whole liability window even after an honest cycle, so
    /// cycles must be sized with that overlap counted. An adjudicated
    /// vault is the other case and needs no call: the sentence itself
    /// releases every judge's charge for that vault, because one
    /// incident per vault means no second proof for it can ever be
    /// heard. A proof presented after the liability end is still
    /// heard against whatever stands (the reserve, bonds not yet
    /// withdrawn); what ends at the liability end is the promise
    /// that this judge's bond is still here.
    function releaseCoverage(uint256 vaultId, address judge) external {
        Vault storage v = _vaults[vaultId];
        require(!pendingCases[vaultId].open, "a lodged case freezes this coverage");
        require(v.incident || block.timestamp > v.liabilityEnd, "coverage still live");
        uint256 amount = coverageCommittedFor[vaultId][judge];
        require(amount > 0, "nothing committed");
        coverageCommittedFor[vaultId][judge] = 0;
        committedCoverage[judge] -= amount;
        emit CoverageReleased(vaultId, judge, amount);
    }

    // ------------------------------------------------------------ the proof

    /// Prove the theft and LODGE it; the sentence is a later call,
    /// after the challenge window (`finalizeTheft`), unless a heavier
    /// chain dismisses the case first (`challengeTheft`).
    /// Checks, in order: the vault is live and unjudged; the block is
    /// on the heaviest relayed chain deep enough; the transaction
    /// spends the registered outpoint; its txid is outside the
    /// committed set; the txid is in the block's Merkle tree; the
    /// coinbase is in the same tree at index 0; and the witness is the
    /// one the block committed to (wtxid tree -> witness root ->
    /// coinbase commitment). Only then are signers read off the stack.
    ///
    /// Attribution: the stack (a Taproot annex, if present, set aside —
    /// thieves must not be able to force collective slashing, and
    /// honest judges to be punished, by appending an annex) must have
    /// exactly the registered length, the registered leaf script, and
    /// at least the threshold of judge slots carrying a 64- or 65-byte
    /// signature (65 = explicit sighash byte), every other judge slot
    /// empty. If any of that fails for a confirmed unauthorized spend,
    /// the whole judge set is slashed: an undescribed spend path must
    /// never be a door out of punishment.
    function proveTheft(TheftProof calldata p) external {
        Vault storage v = _vaults[p.vaultId];
        require(v.active, "vault not active");
        require(!v.incident, "vault already judged");
        require(!pendingCases[p.vaultId].open, "a case is already lodged");
        require(relay.isConfirmed(p.blockHash, minConfirmations), "block not confirmed on heaviest chain");
        require(p.txIndex > 0, "coinbase cannot spend a vault");
        require(
            p.txMerkleProof.length == p.wtxidMerkleProof.length
                && p.txMerkleProof.length == p.coinbaseMerkleProof.length && p.txMerkleProof.length > 0,
            "proofs are not one block's trees"
        );

        (bytes32 theftTxid, bytes[] memory stack) = _verifyProof(v, p);
        (bool attributed, bool[] memory signed) = _attribute(v, stack);
        uint256 mask = 0;
        for (uint256 i = 0; i < signed.length; i++) {
            if (signed[i]) mask |= uint256(1) << i;
        }
        pendingCases[p.vaultId] = PendingCase({
            open: true,
            presenter: msg.sender,
            theftTxid: theftTxid,
            lodgedTip: relay.tipHash(),
            lodgedTipHeight: relay.tipHeight(),
            lodgedAt: block.timestamp,
            attributed: attributed,
            signerMask: mask
        });
        for (uint256 i = 0; i < v.judgeSet.length; i++) {
            pendingCaseCount[v.judgeSet[i]]++;
        }
        emit TheftLodged(
            p.vaultId, theftTxid, msg.sender, relay.tipHash(), block.timestamp + challengeWindow
        );
    }

    /// Is the lodged chain provably no longer the relay's heaviest?
    /// Three answers, because the walk is bounded: the lodged tip is
    /// on the heaviest chain; it provably is not (a heavier fork the
    /// relay now holds does not contain it, or the tip is below its
    /// height); or the walk can no longer reach far enough to tell.
    /// Only the second dismisses a case — an unreachable lodged tip
    /// is not evidence of a fork, and treating it as one would let
    /// thieves win by waiting for their own case to age out.
    function _lodgedChainLost(PendingCase storage c) internal view returns (bool lost, bool tellable) {
        uint256 tipHeight = relay.tipHeight();
        if (tipHeight < c.lodgedTipHeight) return (true, true);
        if (tipHeight - c.lodgedTipHeight > relay.MAX_ANCESTOR_WALK()) return (false, false);
        return (!relay.isConfirmed(c.lodgedTip, 1), true);
    }

    function _closeCase(uint256 vaultId, Vault storage v) internal {
        delete pendingCases[vaultId];
        for (uint256 i = 0; i < v.judgeSet.length; i++) {
            pendingCaseCount[v.judgeSet[i]]--;
        }
    }

    /// Anyone may dismiss a lodged case whose chain has provably lost:
    /// relay the honest heavier headers, then call this. No bond
    /// moves, no incident is recorded, and the vault may be proved
    /// again — but only by a proof on the chain that is heaviest
    /// then, since lodging re-checks confirmations from scratch.
    function challengeTheft(uint256 vaultId) external {
        PendingCase storage c = pendingCases[vaultId];
        require(c.open, "no lodged case");
        (bool lost, bool tellable) = _lodgedChainLost(c);
        require(tellable, "the walk can no longer tell the chains apart");
        require(lost, "the lodged chain is still the heaviest");
        bytes32 theftTxid = c.theftTxid;
        _closeCase(vaultId, _vaults[vaultId]);
        emit TheftDismissed(vaultId, theftTxid, msg.sender);
    }

    /// Execute a lodged sentence after the window. Callable by
    /// anyone; the bounty belongs to the presenter who lodged the
    /// proof, not to whoever happens to finalize. If the walk can
    /// still tell and the lodged chain has lost, this refuses even
    /// though nobody bothered to challenge — negligence is not a
    /// second door to slashing on a fork. If the walk can no longer
    /// tell, the window itself was the defense and it has been
    /// served: that residual is the optimistic premise, named.
    function finalizeTheft(uint256 vaultId) external {
        PendingCase storage c = pendingCases[vaultId];
        require(c.open, "no lodged case");
        require(block.timestamp >= c.lodgedAt + challengeWindow, "challenge window still open");
        (bool lost, bool tellable) = _lodgedChainLost(c);
        require(!(tellable && lost), "the lodged chain lost; challenge it");
        Vault storage v = _vaults[vaultId];
        address presenter = c.presenter;
        bytes32 theftTxid = c.theftTxid;
        bool attributed = c.attributed;
        uint256 mask = c.signerMask;
        _closeCase(vaultId, v);
        bool[] memory signed = new bool[](v.judgeSet.length);
        for (uint256 i = 0; i < signed.length; i++) {
            signed[i] = (mask >> i) & 1 == 1;
        }
        _sentence(vaultId, v, theftTxid, attributed, signed, presenter);
    }

    function withdrawBounty() external {
        uint256 amount = bountyOwed[msg.sender];
        require(amount > 0, "no bounty owed");
        bountyOwed[msg.sender] = 0;
        emit BountyWithdrawn(msg.sender, amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }

    /// Every Bitcoin fact, checked; returns only what the sentence
    /// needs. Split from `proveTheft` for the compiler's stack, and
    /// because verification and punishment deserve separate reading.
    function _verifyProof(Vault storage v, TheftProof calldata p)
        internal
        view
        returns (bytes32 theftTxid, bytes[] memory stack)
    {
        BitcoinSPV.ParsedTx memory tx_ = BitcoinSPV.parseTx(p.rawTx);
        require(p.inputIndex < tx_.inputs.length, "no such input");
        require(
            tx_.inputs[p.inputIndex].prevTxid == v.outpointTxid && tx_.inputs[p.inputIndex].vout == v.vout,
            "does not spend the registered outpoint"
        );
        require(
            BitcoinSPV.verifyNonMembership(
                v.authorizedRoot, tx_.txid, p.predTxid, p.predIndex, p.predProof, p.succTxid, p.succProof
            ),
            "txid is not proven outside the authorized set"
        );

        bytes32 merkleRoot = relay.merkleRootOf(p.blockHash);
        require(
            BitcoinSPV.verifyMerkle(tx_.txid, p.txMerkleProof, p.txIndex, merkleRoot),
            "transaction not in the block"
        );
        BitcoinSPV.ParsedTx memory coinbase = BitcoinSPV.parseTx(p.coinbaseRawTx);
        require(BitcoinSPV.isCoinbase(coinbase), "not a coinbase");
        require(
            BitcoinSPV.verifyMerkle(coinbase.txid, p.coinbaseMerkleProof, 0, merkleRoot),
            "coinbase not in the block"
        );
        (bool found, bytes32 commitment) = BitcoinSPV.witnessCommitment(coinbase);
        require(found, "no witness commitment");
        (bool reservedOk, bytes32 reserved) = BitcoinSPV.coinbaseReservedValue(coinbase);
        require(reservedOk, "no witness reserved value");
        bytes32 witnessRoot = BitcoinSPV.merkleRootFromProof(tx_.wtxid, p.wtxidMerkleProof, p.txIndex);
        require(
            BitcoinSPV.dsha256(abi.encodePacked(witnessRoot, reserved)) == commitment,
            "witness is not the one the block committed to"
        );

        return (tx_.txid, tx_.inputs[p.inputIndex].witness);
    }

    function _sentence(
        uint256 vaultId,
        Vault storage v,
        bytes32 theftTxid,
        bool attributed,
        bool[] memory signed,
        address presenter
    ) internal {
        // Sentence. State first, money last.
        v.incident = true;
        v.collective = !attributed;
        v.theftTxid = theftTxid;
        // This vault can never be judged again (one incident, one
        // UTXO), so its charge on every judge ends with the sentence:
        // honest judges get that capacity back at once, and for the
        // slashed it is bookkeeping only — their bond is taken whole
        // below, they never judge again, and their charges for OTHER
        // live vaults stay recorded, which is the honest statement
        // that those vaults now stand on the reserve, not on bonds.
        for (uint256 i = 0; i < v.judgeSet.length; i++) {
            address judge = v.judgeSet[i];
            uint256 amount = coverageCommittedFor[vaultId][judge];
            if (amount > 0) {
                coverageCommittedFor[vaultId][judge] = 0;
                committedCoverage[judge] -= amount;
                emit CoverageReleased(vaultId, judge, amount);
            }
        }
        uint256 seized = 0;
        for (uint256 i = 0; i < v.judgeSet.length; i++) {
            if (attributed && !signed[i]) continue; // the honest keep their bond
            address judge = v.judgeSet[i];
            Judge storage j = judges[judge];
            uint256 bond = j.bond;
            j.bond = 0;
            j.slashed = true;
            j.exitRequestedAt = 0;
            wasSlashedFor[vaultId][judge] = true;
            seized += bond;
            emit JudgeSlashed(vaultId, judge, bond);
        }
        uint256 bounty = (seized * bountyBps) / 10000;
        uint256 available = seized - bounty + reservePool;
        uint256 compensation = available < v.coverage ? available : v.coverage;
        reservePool = available - compensation;
        v.compensationTotal = compensation;
        v.compensationPool = compensation;
        bountyOwed[presenter] += bounty; // pulled, never pushed: see bountyOwed
        emit TheftProven(vaultId, theftTxid, presenter, !attributed, seized, bounty, compensation);
    }

    function _attribute(Vault storage v, bytes[] memory stack)
        internal
        view
        returns (bool attributed, bool[] memory signed)
    {
        signed = new bool[](v.judgeSet.length);
        uint256 len = stack.length;
        // Taproot annex: a last item starting 0x50 is not part of the
        // script stack (BIP-341). Set it aside before measuring.
        if (len >= 2 && stack[len - 1].length > 0 && stack[len - 1][0] == 0x50) {
            len--;
        }
        if (len != v.expectedStackLength) return (false, signed);
        if (sha256(stack[len - 2]) != v.leafScriptHash) return (false, signed);
        if (stack[len - 1].length < 33) return (false, signed); // control block
        uint256 count = 0;
        for (uint256 i = 0; i < v.judgeSet.length; i++) {
            uint256 n = stack[v.slots[i]].length;
            if (n == 64 || n == 65) {
                signed[i] = true;
                count++;
            } else if (n != 0) {
                return (false, signed); // a slot that is neither signature nor empty
            }
        }
        if (count < v.minJudgeSigners) return (false, signed);
        return (true, signed);
    }

    /// Pro-rata by the shares fixed at registration, from the total
    /// fixed at slash time: early claimants cannot dilute late ones and
    /// nobody races. Floor division; when the last beneficiary has
    /// claimed, the dust goes to the reserve instead of being locked.
    function claimCompensation(uint256 vaultId) external {
        Vault storage v = _vaults[vaultId];
        require(v.incident, "no incident");
        uint256 share = shareOf[vaultId][msg.sender];
        require(share > 0, "not a beneficiary");
        require(!hasClaimed[vaultId][msg.sender], "already claimed");
        hasClaimed[vaultId][msg.sender] = true;
        v.claimedCount++;
        uint256 paid = (v.compensationTotal * share) / 10000;
        v.compensationPool -= paid;
        if (v.claimedCount == v.beneficiaries.length) {
            reservePool += v.compensationPool;
            v.compensationPool = 0;
        }
        emit CompensationClaimed(vaultId, msg.sender, paid);
        if (paid > 0) {
            (bool ok,) = msg.sender.call{value: paid}("");
            require(ok, "payment failed");
        }
    }

    // --------------------------------------------------------------- views

    function vaultCount() external view returns (uint256) {
        return _vaults.length;
    }

    function getVault(uint256 vaultId)
        external
        view
        returns (
            bytes32 outpointTxid,
            uint32 vout,
            bytes32 authorizedRoot,
            uint256 coverage,
            uint256 liabilityEnd,
            uint256 consents,
            bool active,
            bool incident,
            bool collective,
            bytes32 theftTxid,
            uint256 compensationTotal,
            uint256 compensationPool
        )
    {
        Vault storage v = _vaults[vaultId];
        return (
            v.outpointTxid,
            v.vout,
            v.authorizedRoot,
            v.coverage,
            v.liabilityEnd,
            v.consents,
            v.active,
            v.incident,
            v.collective,
            v.theftTxid,
            v.compensationTotal,
            v.compensationPool
        );
    }

    function vaultJudges(uint256 vaultId) external view returns (address[] memory, uint256[] memory) {
        return (_vaults[vaultId].judgeSet, _vaults[vaultId].slots);
    }

    function vaultBeneficiaries(uint256 vaultId) external view returns (address[] memory, uint256[] memory) {
        return (_vaults[vaultId].beneficiaries, _vaults[vaultId].sharesBps);
    }
}
