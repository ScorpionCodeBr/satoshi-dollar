"""Confirmation tracking: a fake chain with real headers, attacked.

Labelled emulation, deterministic: the chain here is built by this
file -- its own merkle tree, its own nonce search against regtest
bits, no code shared with the tracker -- so a tracker that merely
believed its inputs would fail these tests, and one that recomputes
them passes.  Bitcoin Core's verdict on the same state machine
(mempool, pin, package, reorg by ``invalidateblock``, full-RBF
double-spend) is ``prototype/regtest/rehearse_confirmation_tracking.py``.

The claim under test is narrow and total: ``live`` happens only for
the exact frozen transaction, exact vault output, N confirmations
derived from verified headers, inside the funding window -- and
every neighbour (0-conf, 5 of 6, pinned, double-spent, reorged out,
late, spent, forged, replayed, another vault's) is not live.
"""
import copy, hashlib, sys, time, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
for _d in ("coverage", "satd-oracle", "frost", "guard"):
    sys.path.insert(0, str(HERE.parent.parent / _d))
import buffered_coverage as bc
import confirmation_tracking as ct
import funding_cpfp as fc
import funding_v2 as fv
import bip340, outcome_v2 as ec, taproot_scripts as ts

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

def dsha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()

P2TR = lambda s: b"\x51\x20" + H(s)
P2WPKH = lambda s: b"\x00\x14" + H(s)[:20]
_N, _G = bip340._N, bip340._G
def _pub(name):
    s = int.from_bytes(H("confirm-test", name), "big") % (_N - 1) + 1
    x, y = ec._jac_mul(s, _G)
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")

USER, HP = _pub("user"), _pub("hp")
GUARDS = tuple(_pub(f"guard-{i}")[1:] for i in range(1, 8))
SCRIPTS = bc.SettlementScripts(P2TR("a"), P2TR("b"), P2TR("c"), P2TR("d"))
CREATED = 1_700_000_000
CHECKPOINT = ct.Checkpoint(800_000, H("checkpoint").hex())
POLICY = ct.TrackingPolicy(expected_bits=ct.REGTEST_BITS)

def make_plan(fee=300, mint=1_000_000, created=CREATED, coin=""):
    p0 = 9_000_000
    buffer = fv.policy_buffer_sats(mint * 100_000_000 // p0)
    t = fv.VaultTermsV2(
        vault_id=H(USER, HP, *(v.to_bytes(8, "big")
                               for v in (p0, mint, created))),
        user_pubkey=USER, hp_pubkey=HP, p0_cents=p0, mint_cents=mint,
        created_at=created, vault_script=ts.vault_script(GUARDS, USER, HP),
        buffer_sats=buffer, settlement_scripts=SCRIPTS, cet_fee_sats=1_000,
        guard_xonly=GUARDS)
    c = t.collateral_sats
    ins = [fv.FundingInput(H("user-coin", coin).hex(), 0, c + 500_000,
                           "user", P2WPKH("u")),
           fv.FundingInput(H("hp-coin", coin).hex(), 1, c + 400_000,
                           "hp", P2WPKH("h"))]
    return fv.FundingPlan(t, tuple(ins), fee, P2WPKH("uc"), P2WPKH("hc"))

# ------------------------------------------- independent bytes and chain
def raw_tx(spends, value=100_000, script=None, locktime=0):
    """This file's own serializer; nothing imported from the tracker."""
    script = script or P2WPKH("somewhere")
    b = (2).to_bytes(4, "little") + bytes([len(spends)])
    for txid, vout in spends:
        b += bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")
        b += b"\x00" + (0xFFFFFFFF).to_bytes(4, "little")
    b += b"\x01" + value.to_bytes(8, "little")
    b += bytes([len(script)]) + script + locktime.to_bytes(4, "little")
    return b

def txid(raw): return dsha(raw)[::-1].hex()

def merkle_iterative(txids):
    level = [bytes.fromhex(t)[::-1] for t in txids]
    while len(level) > 1:
        level += [level[-1]] if len(level) % 2 else []
        level = [dsha(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]

def merkle_recursive(txids):
    """The oracle's tree, written a second way on purpose."""
    def go(hashes):
        if len(hashes) == 1: return hashes[0]
        if len(hashes) % 2: hashes = hashes + [hashes[-1]]
        return go([dsha(a + b) for a, b in zip(hashes[::2], hashes[1::2])])
    return go([bytes.fromhex(t)[::-1] for t in txids])

class FakeChain:
    """Real 80-byte headers, mined here; forks keep a prefix, change salt."""
    def __init__(self, salt="main", specs=()):
        self.salt, self.specs = salt, list(specs)   # (txids, time, salt)

    def add(self, txids=(), time=None, n=1):
        for _ in range(n):
            i = len(self.specs)
            filler = H("coinbase", self.salt, i).hex()
            self.specs.append(((filler,) + tuple(txids),
                               CREATED + 600 * (i + 1) if time is None else time,
                               self.salt))
            txids, time = (), None
        return self

    def fork(self, keep, salt):
        return FakeChain(salt, self.specs[:keep])

    def evidence(self, raws=()):
        blocks, prev = [], CHECKPOINT.hash_hex
        for txids, when, _ in self.specs:
            header = bytearray()
            header += (0x20000000).to_bytes(4, "little")
            header += bytes.fromhex(prev)[::-1]
            header += merkle_iterative(txids)
            header += when.to_bytes(4, "little")
            header += ct.REGTEST_BITS.to_bytes(4, "little")
            nonce = 0
            while True:
                h = bytes(header) + nonce.to_bytes(4, "little")
                if int.from_bytes(dsha(h), "little") <= \
                        0x7FFFFF << (8 * (0x20 - 3)):
                    break
                nonce += 1
            blocks.append(ct.BlockEvidence(h, tuple(txids)))
            prev = dsha(h)[::-1].hex()
        return ct.ChainEvidence(tuple(blocks), tuple(raws))

class Base(unittest.TestCase):
    def setUp(self):
        self.plan = make_plan()
        self.t = ct.FundingTracker(self.plan, CHECKPOINT, POLICY)
        self.child = fc.build_anchor_cpfp(
            self.plan,
            (fc.BumperInput(H("bumper").hex(), 2, 200_000, P2WPKH("b")),),
            P2WPKH("back"), 50_000)
        self.pin = fc.build_anchor_cpfp(self.plan, (), P2WPKH("back"), 240)
        user_in = next(i for i in self.plan.inputs if i.owner == "user")
        self.conflict = raw_tx([(user_in.txid_hex, user_in.vout)],
                               value=1_000_000)
        self.spender = raw_tx([(self.plan.txid_hex, 0)], value=22_000_000)

    def see(self, chain, raws=(), pool=(), at=CREATED + 3600, tracker=None):
        return (tracker or self.t).observe(
            chain.evidence(raws) if isinstance(chain, FakeChain) else chain,
            ct.MempoolEvidence(tuple(pool)), observed_at=at)

    def funded_chain(self, confs=6, **kw):
        c = FakeChain(**kw).add().add([self.plan.txid_hex])
        return c.add(n=confs - 1)

class LiveOnlyAtDepth(Base):
    def test_five_is_not_six_and_six_is_live(self):
        v = self.see(self.funded_chain(5), [self.plan.raw])
        self.assertEqual((v["state"], v["confirmations"], v["live"]),
                         ("confirming", 5, False))
        with self.assertRaisesRegex(ct.TrackingError, "not live"):
            self.t.require_live()
        v = self.see(self.funded_chain(6), [self.plan.raw])
        self.assertEqual((v["state"], v["confirmations"]), ("live", 6))
        self.assertEqual(v["block_height"], 800_002)   # derived, not claimed
        self.assertEqual(v["tip_height"], 800_007)
        self.assertEqual(self.t.require_live()["txid"], self.plan.txid_hex)

    def test_oracle_rederives_the_verdict_byte_for_byte(self):
        chain = self.funded_chain(6)
        evidence = chain.evidence([self.plan.raw])
        v = self.t.observe(evidence, observed_at=CREATED + 3600)
        # Headers: linkage, merkle (recursive oracle), work, by hand.
        prev = CHECKPOINT.hash_hex
        for block in evidence.blocks:
            self.assertEqual(block.header[4:36][::-1].hex(), prev)
            self.assertEqual(block.header[36:68],
                             merkle_recursive(block.txids))
            self.assertLessEqual(int.from_bytes(dsha(block.header), "little"),
                                 0x7FFFFF << (8 * 29))
            prev = dsha(block.header)[::-1].hex()
        self.assertEqual(v["tip_hash"], prev)
        heights = [800_001 + i for i, b in enumerate(evidence.blocks)
                   if self.plan.txid_hex in b.txids]
        self.assertEqual(v["confirmations"],
                         800_000 + len(evidence.blocks) - heights[0] + 1)
        # The vault output, read at its byte offset in the frozen tx:
        # 4 version + 1 count + 2*41 inputs + 1 count, then 8-byte value.
        raw = self.plan.raw
        at = 4 + 1 + 2 * 41 + 1
        self.assertEqual(int.from_bytes(raw[at:at + 8], "little"),
                         22_228_615)
        self.assertEqual(raw[at + 9:at + 9 + 34],
                         bytes(self.plan.terms.vault_script))
        self.assertEqual(dsha(raw)[::-1].hex(), v["txid"])

    def test_witness_serialization_from_a_chain_is_the_same_transaction(self):
        raw = self.plan.raw
        body, locktime = raw[4:-4], raw[-4:]
        witness = b"".join(b"\x02\x47" + bytes(71) + b"\x21" + bytes(33)
                           for _ in self.plan.inputs)
        segwit = raw[:4] + b"\x00\x01" + body + witness + locktime
        self.assertEqual(ct.strip_witness(segwit), raw)
        v = self.see(self.funded_chain(6), [segwit])
        self.assertEqual(v["state"], "live")

    def test_inclusion_without_bytes_is_refused(self):
        with self.assertRaisesRegex(ct.TrackingError, "bytes were not"):
            self.see(self.funded_chain(6), [])
        self.assertEqual(self.t.state, "broadcast_unseen")  # nothing moved

    def test_same_chain_reobserved_is_not_a_replay(self):
        self.see(self.funded_chain(6), [self.plan.raw])
        v = self.see(self.funded_chain(6), [self.plan.raw],
                     at=CREATED + 3700)
        self.assertEqual(v["state"], "live")

    def test_anchor_spent_by_a_stranger_after_depth_changes_nothing(self):
        v = self.see(self.funded_chain(6), [self.plan.raw],
                     pool=[self.pin.raw])
        self.assertEqual(v["state"], "live")   # the anchor's job is done

class MempoolStates(Base):
    def test_unseen_zero_conf_package_pin(self):
        empty = FakeChain().add()
        self.assertEqual(self.see(empty)["state"], "broadcast_unseen")
        self.assertEqual(self.see(empty, pool=[self.plan.raw])["state"],
                         "in_mempool")
        self.t.register_cpfp_child(self.child.raw)
        v = self.see(empty, pool=[self.plan.raw, self.child.raw])
        self.assertEqual((v["state"], v["confirmations"], v["live"]),
                         ("in_mempool_cpfp", 0, False))
        # The stranger's anchor child is a pin -- and beside the honest
        # child too, because no honest mempool holds both spends.
        self.assertEqual(self.see(empty, pool=[self.plan.raw,
                                               self.pin.raw])["state"],
                         "anchor_pinned")
        self.assertEqual(self.see(empty, pool=[self.plan.raw, self.child.raw,
                                               self.pin.raw])["state"],
                         "anchor_pinned")

    def test_unregistered_helpful_child_is_still_a_pin(self):
        v = self.see(FakeChain().add(), pool=[self.plan.raw, self.child.raw])
        self.assertEqual(v["state"], "anchor_pinned")

    def test_child_registration_refuses_vault_and_funding_inputs(self):
        anchor = (self.plan.txid_hex, 3)
        with self.assertRaisesRegex(ct.TrackingError, "vault"):
            self.t.register_cpfp_child(raw_tx([anchor, (self.plan.txid_hex, 0)]))
        user_in = self.plan.inputs[0]
        with self.assertRaisesRegex(ct.TrackingError, "double-spend"):
            self.t.register_cpfp_child(
                raw_tx([anchor, (user_in.txid_hex, user_in.vout)]))
        with self.assertRaisesRegex(ct.TrackingError, "anchor"):
            self.t.register_cpfp_child(raw_tx([(H("x").hex(), 0)]))

    def test_double_spend_outranks_everything_in_the_mempool(self):
        empty = FakeChain().add()
        v = self.see(empty, pool=[self.conflict])
        self.assertEqual(v["state"], "double_spend_in_mempool")
        self.assertEqual(v["conflict_txid"], txid(self.conflict))
        self.t.register_cpfp_child(self.child.raw)
        forged = self.see(empty, pool=[self.plan.raw, self.child.raw,
                                       self.conflict])
        self.assertEqual(forged["state"], "double_spend_in_mempool")
        self.assertFalse(forged["live"])

    def test_malformed_mempool_bytes_refuse_the_whole_observation(self):
        with self.assertRaises(ct.TrackingError):
            self.see(FakeChain().add(), pool=[self.plan.raw, b"\x02\x00"])
        self.assertEqual(self.t.state, "broadcast_unseen")

class DoubleSpendAndAbort(Base):
    def test_conflict_confirming_then_terminal_abort_no_resurrection(self):
        c = FakeChain().add().add([txid(self.conflict)]).add(n=2)
        v = self.see(c, [self.conflict])
        self.assertEqual((v["state"], v["confirmations"]),
                         ("conflict_confirming", 3))
        v = self.see(FakeChain().add().add([txid(self.conflict)]).add(n=5),
                     [self.conflict])
        self.assertEqual(v["state"], "aborted_double_spend")
        # A deeper reorg resurrects the funding transaction at depth 10.
        # The vault does not come back with it.
        v = self.see(self.funded_chain(10, salt="resurrection"),
                     [self.plan.raw])
        self.assertEqual((v["state"], v["live"]),
                         ("aborted_double_spend", False))
        self.assertIn("resurrection_refused",
                      [a["alarm"] for a in self.t.alarms])

    def test_chain_holding_funding_and_its_conflict_is_forged(self):
        c = FakeChain().add([self.plan.txid_hex]).add([txid(self.conflict)])
        with self.assertRaisesRegex(ct.TrackingError, "forged whole"):
            self.see(c.add(n=6), [self.plan.raw, self.conflict])

class Forgery(Base):
    def test_txid_slipped_into_a_mined_block_fails_the_merkle_root(self):
        evidence = FakeChain().add(n=7).evidence([self.plan.raw])
        blocks = list(evidence.blocks)
        b = blocks[1]
        blocks[1] = ct.BlockEvidence(b.header, b.txids + (self.plan.txid_hex,))
        with self.assertRaisesRegex(ct.TrackingError, "merkle"):
            self.t.observe(ct.ChainEvidence(tuple(blocks), (self.plan.raw,)),
                           observed_at=CREATED + 3600)

    def test_chain_from_another_checkpoint_proves_nothing(self):
        other = ct.FundingTracker(
            self.plan, ct.Checkpoint(800_000, H("elsewhere").hex()), POLICY)
        with self.assertRaisesRegex(ct.TrackingError, "checkpoint"):
            self.see(self.funded_chain(6), [self.plan.raw], tracker=other)

    def test_bits_a_header_claims_for_itself_are_not_work(self):
        evidence = self.funded_chain(6).evidence([self.plan.raw])
        blocks = list(evidence.blocks)
        h = bytearray(blocks[0].header)
        h[72:76] = (0x2100FFFF).to_bytes(4, "little")   # easier, self-declared
        blocks[0] = ct.BlockEvidence(bytes(h), blocks[0].txids)
        with self.assertRaisesRegex(ct.TrackingError, "policy bits"):
            self.t.observe(ct.ChainEvidence(tuple(blocks), (self.plan.raw,)),
                           observed_at=CREATED + 3600)

    def test_header_that_did_no_work_is_refused(self):
        evidence = self.funded_chain(6).evidence([self.plan.raw])
        blocks = list(evidence.blocks)
        h = bytearray(blocks[-1].header)
        nonce = 0
        while True:                       # find a nonce that fails
            h[76:80] = nonce.to_bytes(4, "little")
            if int.from_bytes(dsha(bytes(h)), "little") > 0x7FFFFF << (8 * 29):
                break
            nonce += 1
        blocks[-1] = ct.BlockEvidence(bytes(h), blocks[-1].txids)
        with self.assertRaisesRegex(ct.TrackingError, "proof-of-work"):
            self.t.observe(ct.ChainEvidence(tuple(blocks), (self.plan.raw,)),
                           observed_at=CREATED + 3600)

    def test_one_satoshi_neighbour_confirmed_is_not_this_vault(self):
        neighbour = make_plan(fee=301)     # same vault terms, different txid
        self.assertNotEqual(neighbour.txid_hex, self.plan.txid_hex)
        c = FakeChain().add().add([neighbour.txid_hex]).add(n=9)
        v = self.see(c, [neighbour.raw])
        # It spends the same funding inputs: a conflict, at depth.
        self.assertEqual((v["state"], v["live"]),
                         ("aborted_double_spend", False))

    def test_another_vaults_confirmed_funding_replayed_here(self):
        other = make_plan(mint=2_000_000, coin="other")
        c = FakeChain().add().add([other.txid_hex]).add(n=9)
        v = self.see(c, [other.raw])
        self.assertEqual((v["state"], v["live"], v["confirmations"]),
                         ("broadcast_unseen", False, 0))

    def test_duplicate_txid_and_two_blocks_refused(self):
        c = FakeChain().add([self.plan.txid_hex, self.plan.txid_hex])
        with self.assertRaisesRegex(ct.TrackingError, "twice"):
            self.see(c, [self.plan.raw])
        c = FakeChain().add([self.plan.txid_hex]).add([self.plan.txid_hex])
        with self.assertRaisesRegex(ct.TrackingError, "two blocks"):
            self.see(c, [self.plan.raw])

    def test_superseded_tip_replayed_is_refused(self):
        live = self.funded_chain(6)
        self.see(live, [self.plan.raw])
        self.see(self.funded_chain(7), [self.plan.raw])
        with self.assertRaisesRegex(ct.TrackingError, "superseded"):
            self.see(live, [self.plan.raw])
        self.assertEqual(self.t.state, "live")   # refused, not rewound

class Reorg(Base):
    def test_deep_reorg_demotes_live_and_only_depth_restores_it(self):
        main = self.funded_chain(8)               # live at 8
        v = self.see(main, [self.plan.raw])
        self.assertEqual((v["state"], v["confirmations"]), ("live", 8))
        # A longer chain forks below the funding block and drops it.
        fork = main.fork(keep=1, salt="heavier").add(n=10)
        v = self.see(fork, [], pool=[self.plan.raw])
        self.assertEqual((v["state"], v["live"], v["reorg_depth"]),
                         ("reorged_out", False, 8))
        with self.assertRaises(ct.TrackingError):
            self.t.require_live()
        # Back in, shallow: confirming, still not live.  At N: live,
        # with the alarm record intact.
        back = main.fork(keep=1, salt="heavier").add(n=10) \
                   .add([self.plan.txid_hex])
        v = self.see(back, [self.plan.raw])
        self.assertEqual((v["state"], v["confirmations"]), ("confirming", 1))
        v = self.see(copy.deepcopy(back).add(n=5), [self.plan.raw])
        self.assertEqual(v["state"], "live")
        self.assertIn("funding_reorged_out", [a["alarm"] for a in self.t.alarms])
        self.assertIn("reorg", [a["alarm"] for a in self.t.alarms])

    def test_reorg_replacing_funding_with_the_conflict(self):
        main = self.funded_chain(6)
        self.see(main, [self.plan.raw])
        fork = main.fork(keep=1, salt="thief") \
                   .add([txid(self.conflict)]).add(n=7)
        v = self.see(fork, [self.conflict])
        self.assertEqual(v["state"], "aborted_double_spend")
        self.assertIn("funding_replaced_by_conflict",
                      [a["alarm"] for a in self.t.alarms])

    def test_shallow_reorg_keeping_funding_at_depth_stays_live_alarmed(self):
        main = self.funded_chain(8)
        self.see(main, [self.plan.raw])
        fork = main.fork(keep=7, salt="tip").add(n=3)   # funding untouched
        v = self.see(fork, [self.plan.raw])
        self.assertEqual((v["state"], v["reorg_depth"]), ("live", 2))
        self.assertTrue(self.t.alarms)

class WindowAndSpend(Base):
    def test_confirmed_too_late_is_never_live(self):
        late = CREATED + 6 * 3600 + 1
        c = FakeChain().add().add([self.plan.txid_hex], time=late).add(n=9)
        v = self.see(c, [self.plan.raw], at=late + 7200)
        self.assertEqual((v["state"], v["live"], v["confirmations"]),
                         ("confirmed_too_late", False, 10))

    def test_exactly_at_the_deadline_still_counts(self):
        c = FakeChain().add().add([self.plan.txid_hex],
                                  time=CREATED + 6 * 3600).add(n=5)
        self.assertEqual(self.see(c, [self.plan.raw],
                                  at=CREATED + 7 * 3600)["state"], "live")

    def test_unconfirmed_past_the_window_expires_even_in_the_mempool(self):
        v = self.see(FakeChain().add(), pool=[self.plan.raw],
                     at=CREATED + 6 * 3600 + 1)
        self.assertEqual((v["state"], v["in_mempool"]),
                         ("expired_unconfirmed", True))

    def test_vault_spent_and_spend_pending_are_not_live(self):
        c = self.funded_chain(6)
        v = self.see(c, [self.plan.raw], pool=[self.spender])
        self.assertEqual(v["state"], "vault_spend_pending")
        c2 = self.funded_chain(6).add([txid(self.spender)])
        v = self.see(c2, [self.plan.raw, self.spender])
        self.assertEqual((v["state"], v["live"]), ("vault_spent", False))

    def test_spend_before_funding_is_forged(self):
        c = FakeChain().add([txid(self.spender)]).add([self.plan.txid_hex])
        with self.assertRaisesRegex(ct.TrackingError, "before it was funded"):
            self.see(c.add(n=6), [self.plan.raw, self.spender])

class Policy(Base):
    def test_bits_have_no_default_and_may_be_a_function_of_height(self):
        with self.assertRaises(TypeError):
            ct.TrackingPolicy()
        t = ct.FundingTracker(self.plan, CHECKPOINT, ct.TrackingPolicy(
            expected_bits=lambda h: ct.REGTEST_BITS,
            required_confirmations=3))
        v = self.see(self.funded_chain(3), [self.plan.raw], tracker=t)
        self.assertEqual(v["state"], "live")
        self.assertEqual(POLICY.required_confirmations, 6)
        self.assertEqual(POLICY.confirm_within_seconds, 21_600)

    def test_broadcast_ack_alone_never_reaches_live(self):
        # FundingSession.fund ends "funded" on a broadcaster's word;
        # the tracker starts unseen and an empty world keeps it there.
        self.assertEqual(self.t.state, "broadcast_unseen")
        v = self.see(ct.ChainEvidence((), ()))
        self.assertEqual((v["state"], v["tip_height"]),
                         ("broadcast_unseen", 800_000))

class EvidenceCaps(Base):
    """Declared caps: refused whole and fast, never truncated.

    Before these caps a 5,000-transaction mempool dump was parsed
    and classified whole (measured 1.28 s on shared CPU, 20,000 in
    5.58 s, one 8.2 MB transaction in 4.19 s) and a block listing
    100,001 txids was merkle-checked (1.77 s) -- linear, unbounded,
    and all of it evidence no honest case needs.  The security
    half matters as much: a cap that truncated could drop exactly
    the conflict that changes the verdict, so past a cap the whole
    observation is refused and no state moves.
    """
    def junk(self, n):
        return [raw_tx([(H("junk", i).hex(), 0)]) for i in range(n)]

    def test_the_caps_are_the_derived_numbers(self):
        self.assertEqual((ct.BLOCK_WEIGHT_LIMIT, ct.MAX_TXIDS_PER_BLOCK,
                          ct.MAX_RAW_TX_BYTES),
                         (4_000_000, 16_666, 4_000_000))
        self.assertEqual(ct.MAX_TXIDS_PER_BLOCK, 4_000_000 // 240)
        self.assertEqual((POLICY.max_blocks, POLICY.max_raw_txs,
                          POLICY.max_raw_bytes), (4_032, 128, 1_000_000))
        self.assertEqual(POLICY.max_blocks, 28 * 144)
        for kw in ({"max_blocks": 0}, {"max_raw_txs": True},
                   {"max_raw_bytes": -1}):
            with self.assertRaises(ct.TrackingError):
                ct.TrackingPolicy(expected_bits=ct.REGTEST_BITS, **kw)

    def test_a_mempool_dump_is_refused_fast_and_moves_nothing(self):
        dump = self.junk(5_000)
        started = time.perf_counter()
        with self.assertRaisesRegex(ct.TrackingError, "mempool dump"):
            self.see(FakeChain().add(), pool=dump)
        self.assertLess(time.perf_counter() - started, 1.0)
        self.assertEqual((self.t.state, self.t.history, self.t.alarms),
                         ("broadcast_unseen", [], []))

    def test_at_the_cap_the_verdict_is_the_uncapped_one(self):
        empty = self.see(FakeChain().add())
        full = self.see(FakeChain().add(), pool=self.junk(128),
                        tracker=ct.FundingTracker(self.plan, CHECKPOINT,
                                                  POLICY))
        self.assertEqual(full["state"], empty["state"])
        # The relevant transaction at the cap still decides.
        v = self.see(FakeChain().add(),
                     pool=self.junk(127) + [self.conflict],
                     tracker=ct.FundingTracker(self.plan, CHECKPOINT,
                                               POLICY))
        self.assertEqual(v["state"], "double_spend_in_mempool")
        v = self.see(self.funded_chain(6), [self.plan.raw],
                     tracker=ct.FundingTracker(self.plan, CHECKPOINT,
                                               POLICY))
        self.assertEqual((v["state"], v["confirmations"]), ("live", 6))

    def test_a_conflict_past_the_cap_is_refused_never_dropped(self):
        # Truncating to 128 would lose the conflict and report a
        # clean mempool; refusing whole is the only safe answer.
        with self.assertRaisesRegex(ct.TrackingError, "nothing here truncates"):
            self.see(FakeChain().add(),
                     pool=self.junk(128) + [self.conflict])
        with self.assertRaisesRegex(ct.TrackingError, "past the policy cap"):
            self.see(FakeChain().add(), self.junk(129))

    def test_raw_bytes_and_the_unmineable_transaction(self):
        with self.assertRaisesRegex(ct.TrackingError, "never truncated"):
            self.see(FakeChain().add(), pool=[b"\x02" * 1_000_001])
        with self.assertRaisesRegex(ct.TrackingError, "never be mined"):
            ct.parse_tx_any(b"\x02" * (ct.MAX_RAW_TX_BYTES + 1))
        with self.assertRaisesRegex(ct.TrackingError, "non-bytes"):
            self.see(FakeChain().add(), pool=["not bytes"])

    def test_blocks_and_txids_per_block(self):
        small = ct.FundingTracker(self.plan, CHECKPOINT, ct.TrackingPolicy(
            expected_bits=ct.REGTEST_BITS, max_blocks=3))
        self.assertEqual(self.see(FakeChain().add(n=3),
                                  tracker=small)["tip_height"], 800_003)
        with self.assertRaisesRegex(ct.TrackingError, "re-baseline"):
            self.see(FakeChain().add(n=4), tracker=small)
        # Count judged before header or merkle: a bogus header with
        # an impossible list is refused for the list, unworked.
        impossible = ct.ChainEvidence((ct.BlockEvidence(
            bytes(80), tuple(H("x", i).hex()
                             for i in range(ct.MAX_TXIDS_PER_BLOCK + 1))),))
        with self.assertRaisesRegex(ct.TrackingError, "no such block"):
            self.see(impossible)


if __name__ == "__main__":
    unittest.main()
