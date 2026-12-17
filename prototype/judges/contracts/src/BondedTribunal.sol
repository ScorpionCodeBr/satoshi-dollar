// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title BondedTribunal — local prototype, NOT a deployed system
/// @notice Minimal executable core of two designs that share one shape:
///   (1) hybrid tribunal: the bitcoin stays on Bitcoin, a contract chain
///       (layer 1 or layer 2) holds only judge/custodian bonds and judges
///       objective evidence;
///   (2) bonded-custodian wrapped token: a custodian may mint only while
///       its bond covers what it custodies.
/// @dev Honest limits, stated where the code is:
///   - Evidence here is an ECDSA signature by the bonded party's registered
///     evidence key. A real Bitcoin theft is a Schnorr signature inside a
///     Bitcoin transaction, so a production contract must additionally
///     verify a Bitcoin SPV inclusion proof and the Schnorr signature (or
///     a zero-knowledge proof of both). That verifier is NOT implemented
///     here; the gas measured for `slashUnauthorized` is therefore a floor,
///     never the cost of a real theft proof.
///   - `valueWei` is the custodied bitcoin valued in bond-asset units at
///     registration. Who attests that value, and how often coverage is
///     re-checked as prices move, is an oracle problem this prototype
///     names and does not solve. Coverage is enforced at mint time only.
///   - One compensation incident at a time; no upgrade key, no admin, no
///     price feed, no real money. Regtest/local EVM only.
contract BondedTribunal {
    uint256 public immutable ratioBps; // bond >= ratioBps/10000 * custodied value
    uint256 public immutable unbondingDelay; // seconds

    struct Party {
        uint256 bond;
        uint256 custodiedValue; // bond-asset units, valued at registration
        uint256 exitRequestedAt; // 0 = not exiting
        address evidenceKey; // key whose signatures count as evidence
        bool slashed;
    }

    mapping(address => Party) public parties;
    mapping(bytes32 => bool) public usedDeposit;
    mapping(address => mapping(bytes32 => bool)) public authorizedSpend;

    // Wrapped token, deliberately bare (no allowances): mint/redeem/claim
    // are the operations whose cost and refusal rules we want to measure.
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    // Compensation snapshot taken at slash time, so late claimants are not
    // diluted by early ones and nobody races.
    uint256 public compensationPool; // bond-asset units still unclaimed
    uint256 public compensationSnapshotPool;
    uint256 public compensationSnapshotSupply;

    event BondLocked(address indexed party, uint256 amount, uint256 totalBond);
    event Minted(address indexed custodian, address indexed to, uint256 amount);
    event Redeemed(address indexed holder, uint256 amount);
    event Slashed(address indexed party, uint256 bond, bytes32 evidence);
    event ExitRequested(address indexed party, uint256 at);
    event Withdrawn(address indexed party, uint256 amount);
    event CompensationClaimed(address indexed holder, uint256 burned, uint256 paid);

    constructor(uint256 ratioBps_, uint256 unbondingDelay_) {
        require(ratioBps_ >= 10000, "ratio below 100%");
        ratioBps = ratioBps_;
        unbondingDelay = unbondingDelay_;
    }

    /// Lock (or top up) a bond and register the evidence key once.
    function lockBond(address evidenceKey) external payable {
        Party storage p = parties[msg.sender];
        require(!p.slashed, "slashed");
        require(msg.value > 0, "empty bond");
        if (p.evidenceKey == address(0)) {
            require(evidenceKey != address(0), "no evidence key");
            p.evidenceKey = evidenceKey;
        } else {
            require(evidenceKey == p.evidenceKey, "evidence key is pinned");
        }
        p.bond += msg.value;
        p.exitRequestedAt = 0; // topping up cancels a pending exit
        emit BondLocked(msg.sender, msg.value, p.bond);
    }

    function requiredBond(uint256 custodiedValue) public view returns (uint256) {
        // Ceiling division: coverage must never round in the custodian's favor.
        return (custodiedValue * ratioBps + 9999) / 10000;
    }

    /// Mint against a bitcoin deposit. Refused without bond coverage, and a
    /// deposit id can be used exactly once (double-mint exclusion, given
    /// the deposit id really commits to the Bitcoin transaction).
    function mint(bytes32 depositId, address to, uint256 amount, uint256 valueWei) external {
        Party storage p = parties[msg.sender];
        require(!p.slashed, "slashed");
        require(p.exitRequestedAt == 0, "exiting");
        require(amount > 0 && valueWei > 0, "empty mint");
        require(!usedDeposit[depositId], "deposit already minted");
        uint256 newCustodied = p.custodiedValue + valueWei;
        require(p.bond >= requiredBond(newCustodied), "bond does not cover custody");
        usedDeposit[depositId] = true;
        p.custodiedValue = newCustodied;
        balanceOf[to] += amount;
        totalSupply += amount;
        emit Minted(msg.sender, to, amount);
    }

    /// A spend the bonded party declares in advance (in a real design: the
    /// committed CET/refund/roll set, registered by hash before funding).
    function authorizeSpend(bytes32 spendHash) external {
        require(parties[msg.sender].evidenceKey != address(0), "not bonded");
        authorizedSpend[msg.sender][spendHash] = true;
    }

    /// Burn wrapped tokens; releasing the bitcoin is the custodian's
    /// off-chain duty, and refusing it is what the bond exists for.
    function redeem(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount && amount > 0, "bad redeem");
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
        emit Redeemed(msg.sender, amount);
    }

    /// Plain holder-to-holder transfer (the daily operation, if the token
    /// itself lives on the contract chain).
    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount && amount > 0, "bad transfer");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function spendDigest(bytes32 spendHash) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("SATD-BONDED-SPEND:", spendHash));
    }

    function attestationDigest(uint256 epoch, bytes32 statement) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("SATD-ATTEST:", epoch, statement));
    }

    function _signer(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        // Reject malleable high-s signatures.
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "high s");
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0), "bad signature");
        return signer;
    }

    /// Objective proof 1: the party's own evidence key signed a spend that
    /// is not in its authorized set. A false accusation fails because the
    /// accuser cannot produce that signature.
    function slashUnauthorized(address party, bytes32 spendHash, uint8 v, bytes32 r, bytes32 s) external {
        Party storage p = parties[party];
        require(!p.slashed && p.bond > 0, "nothing to slash");
        require(!authorizedSpend[party][spendHash], "spend was authorized");
        require(_signer(spendDigest(spendHash), v, r, s) == p.evidenceKey, "not the party's signature");
        _slash(party, spendHash);
    }

    /// Objective proof 2: two different statements signed for one epoch
    /// (equivocation). Note what this does NOT catch: signing one false
    /// statement once. See economics.py.
    function slashEquivocation(
        address party,
        uint256 epoch,
        bytes32 statementA,
        uint8 vA, bytes32 rA, bytes32 sA,
        bytes32 statementB,
        uint8 vB, bytes32 rB, bytes32 sB
    ) external {
        Party storage p = parties[party];
        require(!p.slashed && p.bond > 0, "nothing to slash");
        require(statementA != statementB, "same statement");
        require(_signer(attestationDigest(epoch, statementA), vA, rA, sA) == p.evidenceKey, "bad sig A");
        require(_signer(attestationDigest(epoch, statementB), vB, rB, sB) == p.evidenceKey, "bad sig B");
        _slash(party, keccak256(abi.encodePacked(epoch, statementA, statementB)));
    }

    function _slash(address party, bytes32 evidence) internal {
        Party storage p = parties[party];
        uint256 bond = p.bond;
        p.bond = 0;
        p.slashed = true;
        // Holders first: the whole bond becomes compensation. If the bond
        // is smaller than the loss, claims are pro-rata by snapshot.
        compensationPool += bond;
        compensationSnapshotPool = compensationPool;
        compensationSnapshotSupply = totalSupply;
        emit Slashed(party, bond, evidence);
    }

    /// Burn tokens for a pro-rata share of the slashed bond. Floor
    /// division; the dust remainder stays in the pool, declared.
    function claimCompensation(uint256 amount) external {
        require(compensationSnapshotSupply > 0, "no incident");
        require(balanceOf[msg.sender] >= amount && amount > 0, "bad claim");
        uint256 paid = (compensationSnapshotPool * amount) / compensationSnapshotSupply;
        require(paid <= compensationPool, "pool exhausted");
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
        compensationPool -= paid;
        emit CompensationClaimed(msg.sender, amount, paid);
        (bool ok, ) = msg.sender.call{value: paid}("");
        require(ok, "payment failed");
    }

    /// Honest exit: custody must be handed back first, then the bond waits
    /// out the delay so late evidence still lands on money.
    function requestExit() external {
        Party storage p = parties[msg.sender];
        require(p.bond > 0 && !p.slashed, "no bond");
        require(p.custodiedValue == 0, "still custodying");
        p.exitRequestedAt = block.timestamp;
        emit ExitRequested(msg.sender, block.timestamp);
    }

    /// Custody returned (in a real design this needs the redemption/SPV
    /// evidence, not the custodian's word — named limit of the prototype).
    function releaseCustody(uint256 valueWei) external {
        Party storage p = parties[msg.sender];
        require(valueWei <= p.custodiedValue, "releasing more than custodied");
        p.custodiedValue -= valueWei;
    }

    function withdrawBond() external {
        Party storage p = parties[msg.sender];
        require(p.exitRequestedAt != 0, "exit not requested");
        require(block.timestamp >= p.exitRequestedAt + unbondingDelay, "unbonding delay");
        require(p.custodiedValue == 0, "still custodying");
        uint256 amount = p.bond;
        p.bond = 0;
        p.exitRequestedAt = 0;
        emit Withdrawn(msg.sender, amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }
}
