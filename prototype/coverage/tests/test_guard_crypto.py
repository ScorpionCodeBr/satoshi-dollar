"""Guard-signature cryptography tests (gap item 2, signature half).

Oracle discipline: the equation, the sighash and the leaf are locked
to bytes printed by the Rust itself
(``satd-vault/examples/guard_crypto_vector.rs``, run 2026-12-17;
regenerate with ``cargo run --offline --example
guard_crypto_vector``) -- a Python signer grading a Python verifier
would prove only that they share their bugs.  The test-only signer
below exists to build *attacks* (honest signatures in the wrong
place: another CET, subset, form, point, guard), never as the
evidence that the equation is musig2's; the Rust vector is that, and
the adapted signatures must also pass the repo's BIP-340 verifier.

The whole 21 x 603 bundle with real signatures is
``measure_guard_crypto.py`` beside the module (minutes in stdlib
Python, so measured and reported, not hidden in the unit suite);
here every entry-level check runs on real signatures and the bundle
gate is proved to refuse garbage, which is the defect that existed:
before this module, hash-shaped blobs passed every Python check.
"""
import hashlib, sys, unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import buffered_coverage as bc, combined_coverage as cc, guard_crypto as gc
sys.path.insert(0, str(HERE.parent.parent / "satd-oracle"))
sys.path.insert(0, str(HERE.parent.parent / "frost"))
sys.path.insert(0, str(HERE.parent.parent / "guard"))
import bip340, outcome_v2 as ec, taproot_scripts as ts

V = dict(line.split() for line in """user_pubkey 02100f6d8cbf94afb6fc58e9c384b9b3a6516091373a83c869f4e24a9d2bb4a494
hp_pubkey 0245d3b9ce0f54f4d6a17edfe3f9e0993b94d6b299c1a6e5a728ff036ecd9e139f
guard_xonly_1 139a73e067b846d69d5d4de3b88c735c067f0557511e782f3dd87ecfd3195504
guard_xonly_2 2a11e21661f99ff09a5006d1dc7cc778d4d7ccbc06f84c8329c00a280ebb9a58
guard_xonly_3 691bd880d76edaf00d60a2315af271e710deb072b28f29abb12e1d8bfde4a6a9
guard_xonly_4 265d28f93388e97f5978e48f6c5f7c9b35b9adaeec0cdc055951d6c6db8aebff
guard_xonly_5 9087bed406f15250d65028b1d1045359fb356a4badfb1663e341875b7c06b502
guard_xonly_6 ed1c7ad85d123615ca2a720f740ecacde1c41bd1a50482590af8818644ed9052
guard_xonly_7 2ddc4aaf8644e5f24a75c480dfe3ba793cca51474b5c1d0da34c48e3703cbd15
leaf 20139a73e067b846d69d5d4de3b88c735c067f0557511e782f3dd87ecfd3195504ac202a11e21661f99ff09a5006d1dc7cc778d4d7ccbc06f84c8329c00a280ebb9a58ba20691bd880d76edaf00d60a2315af271e710deb072b28f29abb12e1d8bfde4a6a9ba20265d28f93388e97f5978e48f6c5f7c9b35b9adaeec0cdc055951d6c6db8aebffba209087bed406f15250d65028b1d1045359fb356a4badfb1663e341875b7c06b502ba20ed1c7ad85d123615ca2a720f740ecacde1c41bd1a50482590af8818644ed9052ba202ddc4aaf8644e5f24a75c480dfe3ba793cca51474b5c1d0da34c48e3703cbd15ba55a26920100f6d8cbf94afb6fc58e9c384b9b3a6516091373a83c869f4e24a9d2bb4a494ad2045d3b9ce0f54f4d6a17edfe3f9e0993b94d6b299c1a6e5a728ff036ecd9e139fac
vault_script 5120256482cb25a07b3b0812790d03c40d0c475f41ae1ab431e934a823dc30af97e9
script_holder_escrow 5120c8096092802ac5016bb15b3d5a13930b48590970f7625b0613c09cceb658b4ea
script_hp_leg_escrow 5120eda4f8be9ecf4f8daf0428d648b7480d8bee054d37de714ac604434b8b958ae3
script_hp_fee 51201fe3c9f48ff2310ec9294d31694535e48445d9ba54a0668f7862df4c255240cf
script_fund 5120422da8d377c462750694c3e74892d901393906ff31ef4c411d2bd9d9920e44fd
funding_txid 0707070707070707070707070707070707070707070707070707070707070707
unbuffered_151_raw 020000000107070707070707070707070707070707070707070707070707070707070707070000000000feffffff0338a2870000000000225120c8096092802ac5016bb15b3d5a13930b48590970f7625b0613c09cceb658b4ea7e6ecb00000000002251201fe3c9f48ff2310ec9294d31694535e48445d9ba54a0668f7862df4c255240cff0000000000000000451024e7300000000
unbuffered_151_prevout_sats 22222222
unbuffered_151_sighash 6a81ed9cec4fb05dddf577eafe5fafb0b660cffafe780bbe4d74afa2d24cf666
unbuffered_151_adaptor_point 02eff032de6a7a9cb13c85958bf30a220c5030ba877c5c313890accaaa5bf99eba
unbuffered_151_attestation_scalar 1bd93f18e0a754bf38860e65ca9440eb4e861d876dfe65b16779e6b50f1ffb2b
unbuffered_151_guard_sig_1 03cf6e4d7738a1936a538ea7107e4a3dedfc918eb499dd45dfb9545110ba521e6161876036ab1cb73253070c0c866c7f4b38d1b90bdc52f6001835443925eed675
unbuffered_151_adapted_sig_1 e15d9c506de1e37f56231ff92c27294572a768c61c8c85a3a431ed5b311e7a087d609f4f8bc40bf18b8d1a725100c0368757d6934a515bb17faf2aee350ed1a0
unbuffered_151_guard_sig_2 035005db3e62897f56b162587565781d6c2f88f866775eb5f0834f7d1411b560cbf4a09c3eb96c6ba0fc85185aa0ef8cc61f317be64c98efcbc6f1dd36e83bd6df
unbuffered_151_adapted_sig_2 eb07cd7db6d3df8fa2dde09e850dc8472a2c5220e43919c4f742ba29854fa864d8c75d25d8c516e1c3ff09f4d65b4bdad0ab5e5ede9a8a1a5f77f681d91bdbb4
unbuffered_151_guard_sig_3 03db51f6b11dd1ae1a1c6d56280c9f283eeda5b58b6d97adc81f68e3aa65c4a5bcd7543fce016cef011a197ce1b29e1d6d492d0539d8644c0da126a40a1ce2006e
unbuffered_151_adapted_sig_3 f126bf7e6df5a275f27c673ef9447a156045fcf087c9929ab071b3c416322f52bb7b00b520c59a41e1936e7be809dc81faa6e7b26a65e65c39acbd550dc20543
unbuffered_151_guard_sig_4 037f9469941f5717d4a347f0288732cb59f6fc4b3f44dd0e3b119ab9b4d1dcb695df8eb4a025634179110a0580669672cb0c32ced6b5f017ad8ff740688512c72e
unbuffered_151_adapted_sig_4 2cd22eb686be6f4808a672a6ecf00d9d9569227e90a6ab8ec7ff5d439f567081c3b5758744bbecb9d883f71a9c0231dfbdacb14f47f1b1fc287d59b375f2cc03
unbuffered_151_guard_sig_5 03054d0c761f32c357c77a8486b8e2fd7982b9f1d74c74920794ed38c9c82e397a0fddd8431dc8821080048c9b3548f697e7c9dd0f3898a0fbf5824eb5e2bb8874
unbuffered_151_adapted_sig_5 1b11c66b6fde5752b4693c9fd7f408899cea37e96c18d83b510ca3e7fa1eb1b62bb7175bfe6fd6cfb88a9b00ffdd3783364ffa96a69706ad5cfc356af1db839f
buffered_0_raw 020000000107070707070707070707070707070707070707070707070707070707070707070000000000feffffff02af29530100000000225120c8096092802ac5016bb15b3d5a13930b48590970f7625b0613c09cceb658b4eaf0000000000000000451024e7300000000
buffered_0_prevout_sats 22228615
buffered_0_sighash eb28c26d896b0941163921378cdae37de6f8b19e842c0d625cf8cd17521ccb24
buffered_0_adaptor_point 03954c04483dcd3dacd67758e159479f6e5f9a759d09a269c9430dc603572a8620
buffered_0_attestation_scalar 63db5952c5fb838e89300b4f682f5c110ef43a985869bb5bbc6b0b565e5c1f3f
buffered_0_guard_sig_1 03e426deceaea4cdc576ee267efe160608124a37316d6d8ab3214dcfd93c684f5cf3259923fad01599c9dd61b3bb4bad8f2488b4e71852542e06e479f617d0e04c
buffered_0_adapted_sig_1 c09d35fbddfe89340a0cd8e54ef88ac54d0269530cfae5b5228f521dad8d8e818f4a3fd134d4920b40ad5664531c517e15947a4ebfe898d24a796e9fb974c10d
buffered_0_guard_sig_2 02c894e900eff743e181e33ed8e5972f0b2839af589a3d14940fe2757f3c5dafcd5dfe32a1bb45435b2460c110b88b75ef873cb6eb27bed1d2298faf1266b0fc62
buffered_0_adapted_sig_2 2aaadb5a382d8a7b4f1d4717367f1a88187c96ac9f4299c84da1c6f1bd8316ebfa22d94ef549bfcc9b30b5c1505c19dd32f759397e9db6b22cf70248d88b1e64
buffered_0_guard_sig_3 02090d9d099b430b3f6f1415f55b1ff478ddab24d3c009eb4ebb65284149e2224a2d63ddbc8f5f511e74abdee91237ac36763e7ecfb9de5d47b1e09085a1ecdd53
buffered_0_adapted_sig_3 ff90eb0ac1d94a5313f765afd5acac01a105e203c4cca8a5fb374512e3dc05aa913f370f555ad4acfddbea387a6708478532b968124818a36e4b9bdc0048fc92
buffered_0_guard_sig_4 02165c080822e7d4b6eb372f03d988065a7ba9a308c07db9e2df3696e256d014524725527d606f0ad8a6f27718b8979a23f3ccec6ba236e0a2bfff2d2583a849c6
buffered_0_adapted_sig_4 0ba650b0c5b996477183923f4cdaacea284dcdb6213480e467e6a79ff6fe80f5ab00abd0266a8e673022826820c6f63502c12703faa09bfe7c6a387be2046905
buffered_0_guard_sig_5 037d4a0f5616973247776a406018edfbd933e8a1badcd08804c047fd27b82078777db6321693c41912554340760ed07ce8106708dbd422be1f6985d29641f15401
buffered_0_adapted_sig_5 0672bd56d23476793e62a848f62b7acacd6040f6c1f122868569ad9b33ce5c9119dad8c3cdc89583cc133526a6a120d70172ce437bb902c3ad1ac73fe39534c2
buffered_151_raw 020000000107070707070707070707070707070707070707070707070707070707070707070000000000feffffff0538a2870000000000225120c8096092802ac5016bb15b3d5a13930b48590970f7625b0613c09cceb658b4ea7e6ecb0000000000225120eda4f8be9ecf4f8daf0428d648b7480d8bee054d37de714ac604434b8b958ae3fb130000000000002251201fe3c9f48ff2310ec9294d31694535e48445d9ba54a0668f7862df4c255240cffe04000000000000225120422da8d377c462750694c3e74892d901393906ff31ef4c411d2bd9d9920e44fdf0000000000000000451024e7300000000
buffered_151_prevout_sats 22228615
buffered_151_sighash e0cc022286ed9b656f395b35d51d4479d4d72857d287b360a11261363c6b6204
buffered_151_adaptor_point 02eff032de6a7a9cb13c85958bf30a220c5030ba877c5c313890accaaa5bf99eba
buffered_151_attestation_scalar 1bd93f18e0a754bf38860e65ca9440eb4e861d876dfe65b16779e6b50f1ffb2b
buffered_151_guard_sig_1 0350f960e02a10b647beff468b6cbac7ed9a4b090caf7b4e357612340cbf761532b7ce3214cdd72f256d59acda931e0c184971c34f2127a4dec03629618772507f
buffered_151_adapted_sig_1 ad328c78afe800d8f9f649782a0392cf7aad0ca467440f73ae9cba161884eecbd3a7712dae7e83e4a5dfbb405db24d0397f7e0d68f260a9027b0101696924baa
buffered_151_guard_sig_2 020c92d72f1883c9e1a9a4c7dde7e90cd05ae16749012f25b33ba8972c1bcacdb7895dc6a3454c1cbc82dae5ce7e6248c9785584f849fd1d31ac86a60e4a437a34
buffered_151_adapted_sig_2 589c36cc7cd3d99680eb1fc06da727888b784abf468c7534a28ba5a453dc28fba53705bc25f3717bbb60f43448f689b4c6dba27fb7fb82e314008cc35963755f
buffered_151_guard_sig_3 03ba1e2e50c8d6327baff730538c963f0761c9706e6d8e86ae4dd2b911903af0616ddd25eae572705f1e38d398200dc4c7c02e171873d1f98c9041fa9c36a16674
buffered_151_adapted_sig_3 c0d74da24b8012462f4f38b77d05e10cef3aaf22d914c389c04bb7d49d276c9489b66503c619c51e56bee1fdeaa205b30eb4349fe1d05f3df7bbe15145c1619f
buffered_151_guard_sig_4 0248ea54647ee795f1ccef44bef4eaf91c0fad224c5518ea2fadbe983e08e92f5f6f2a79dc82d0f57913a626fa9bc0f9c4fbc1bf407474f5c6284e84cd5a619b80
buffered_151_adapted_sig_4 635d6e60cff4c58cfec137ad8d2ecbbb7a34cc241545445adc52bec00bca97b153513ac3a229a0b9db201894d12cb8d9ad3ba1b906769014c0d49e184b41a055
buffered_151_guard_sig_5 0350f698586382bdc205ab393f12c0dd1b009fc33fdfd1e91ee765394753002526becd7543b8ab9ddea2508b3ea3443f709d078219a018038af37facdf55903832
buffered_151_adapted_sig_5 c7937e9139f8f87a4f1b93328574d6696b1d8ea5d1c4f343912496bbe25a2f14daa6b45c9952f29ddad699a46dd8805beb8d9fa10e16693c5af9939464b0335d
buffered_602_raw 020000000107070707070707070707070707070707070707070707070707070707070707070000000000feffffff055831150000000000225120c8096092802ac5016bb15b3d5a13930b48590970f7625b0613c09cceb658b4ea5edf3d0100000000225120eda4f8be9ecf4f8daf0428d648b7480d8bee054d37de714ac604434b8b958ae3fb130000000000002251201fe3c9f48ff2310ec9294d31694535e48445d9ba54a0668f7862df4c255240cffe04000000000000225120422da8d377c462750694c3e74892d901393906ff31ef4c411d2bd9d9920e44fdf0000000000000000451024e7300000000
buffered_602_prevout_sats 22228615
buffered_602_sighash 7d37d5d2d99ab4b5718962e998328ff34fed1702fc2ebb4ade5a0fee2e0b4060
buffered_602_adaptor_point 0314df9ba1701dbdc9b3cadf58e63db0a585fdf75d17512478771bd25b5e364e18
buffered_602_attestation_scalar 4557389630943301c59ec88a5c2a6cf51a787981f87304016a9809c439f6dc46
buffered_602_guard_sig_1 026aedaef5ca28d3d9df9b629bfad20bb560abc6a343bb81e2795ea50a9b53bca61aa5d4cbd06c9d1daad3157ffa13201383ddc44c71637391a40700d93340bbfe
buffered_602_adapted_sig_1 6506402e66fefda84ec99fd373ffc15267849f574710b941d0aecebd0f750bfad54e9c359fd86a1be5344cf59de8b31d241427b128390fcbf94155a1c98020f9
buffered_602_guard_sig_2 036879152af8752e196cb2bf9b6ffb7498b14c028fa76fe9762c7a20a32a543e22c5ac31f0b72905b040d8c6d269b7c843cc47f9fc4957d6e847cc9e707250a6fc
buffered_602_adapted_sig_2 8e1c0ff08b234833cbfd1fb1ba7051b7154bd6cfcbeae159d4a3911db8ba323b0b036a86e7bd38b206778f5cc5e2353a2c11969792823aadf29249a7dc114201
buffered_602_guard_sig_3 0377a1d2890be9093e53969e2878b2c24bf356ec1f4d06a98c6bc4f642fd4c49bde42e8ba9a58d09282eb403086fdf711b3ef70a55266486ffd4e0bb2a690e144f
buffered_602_adapted_sig_3 4c3e845b8d69f441307500e3cf2e5e93d317dc35d17478f011c0d03487d6fed69ed7531374f8d62669153a7e13b50426247e90d32df182fe6a48b1662f173809
buffered_602_guard_sig_4 03c98caba755ecff71aefd19ee232003f7513497f2baeae517386fbfa303af2b817f07463abaa9c4855bf95a5af5c440f371d339dde0a4086fd9bc6c5805f1ca13
buffered_602_adapted_sig_4 2a31e8d7c848e9a9638f3822e6f6e2bd0facefa1eff037601dbd1fbffc0f7e5739b00da48a159183965a91d09999d3fe575ac05be831046e6f246293cbfaedcd
buffered_602_guard_sig_5 0360a6dfbc1026e737d05bfd728fd593f574ecdde5d78484ddc65156cceeb1467a2161c9b328b94c10607911e1fb704f2fc850b68706648275b02cdc6bbf0b8095
buffered_602_adapted_sig_5 e733717a59ae8507ce0ff29dc3ebfac59f166a34bfa627b169a4b5d37d329cc666b90249594d7f122617da6c579abc24e2c93008fed786771ac4e62ff9025cdb""".splitlines())
hx = lambda name: bytes.fromhex(V[name])
N, P, G = bip340._N, bip340._P, bip340._G

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

# --- test-only signer: musig2 sign_solo_adaptor, for building attacks
def compressed(point):
    return (b"\x02" if point[1] % 2 == 0 else b"\x03") + point[0].to_bytes(32, "big")

def sign_adaptor(secret_int, sighash, point_bytes, seed=b""):
    pub = ec._jac_mul(secret_int, G)
    d = secret_int if pub[1] % 2 == 0 else N - secret_int
    k = int.from_bytes(H(b"test-nonce", secret_int.to_bytes(32, "big"),
                         sighash, point_bytes, seed), "big") % N or 1
    nonce = ec._jac_mul(k, G)
    t = gc._decode_compressed(point_bytes, "point")
    adapted = ec._jac_to_affine(ec._jac_add_affine(ec._jac_from_affine(nonce), t))
    if adapted[1] % 2: k = N - k
    e = int.from_bytes(bip340._tagged_hash(
        "BIP0340/challenge",
        adapted[0].to_bytes(32, "big") + pub[0].to_bytes(32, "big") + sighash),
        "big") % N
    return compressed(nonce) + ((k + e * d) % N).to_bytes(32, "big")

# --- one buffered vault, keys independent of the Rust fixture
SECRETS = {i: int.from_bytes(H("guard-secret", i), "big") % (N - 1) + 1
           for i in range(1, 8)}
GUARD_KEYS = tuple(ec._jac_mul(SECRETS[i], G)[0].to_bytes(32, "big")
                   for i in range(1, 8))
USER = bip340.compressed_pubkey(H("user-secret"))
HP = bip340.compressed_pubkey(H("hp-secret"))
P2TR = lambda s: b"\x51\x20" + H(s)
SCRIPTS = bc.SettlementScripts(P2TR("holder"), P2TR("hp-leg"),
                               P2TR("hp-fee"), P2TR("fund"))
TERMS = bc.BufferedTerms(9_000_000, 1_000_000, 6_393)
FUNDING, FEE = H("funding").hex(), 1_000
CETS = bc.expected_cets(TERMS, SCRIPTS, FEE, FUNDING, 0)
PAIRS = tuple((c.outcome_index, c.raw) for c in CETS)
LEAF = ts.guarded_leaf(GUARD_KEYS, USER, HP)
VAULT = ts.vault_script(GUARD_KEYS, USER, HP)
SIGHASHES = gc.sighashes_for_cets(PAIRS, TERMS.total_sats, VAULT, LEAF)
A, B = cc.signer_subsets()[0], cc.signer_subsets()[-1]   # (1..5), (3..7)
REAL = {(A, 0), (A, 151), (A, 602), (B, 151)}
# Announced points: real curve points where signatures are checked,
# distinct labelled fillers elsewhere (never decoded by these tests).
ANNOUNCED = {}
for subset, index in cc.expected_entries():
    if (subset, index) in REAL:
        t = int.from_bytes(H("announced", subset, index), "big") % (N - 1) + 1
        ANNOUNCED[(subset, index)] = compressed(ec._jac_mul(t, G))
    else:
        ANNOUNCED[(subset, index)] = b"\x02" + H("filler", subset, index)
VERIFIER = gc.BundleCryptoVerifier(GUARD_KEYS, SIGHASHES, ANNOUNCED)
GUARDS = (1, 2, 3, 4, 5)

def honest_entry(subset=A, index=151, guards=GUARDS, point=None, sighash=None):
    point = point or ANNOUNCED[(subset, index)]
    return cc.BundleEntry(
        subset, index, point, guards,
        tuple(sign_adaptor(SECRETS[g], sighash or SIGHASHES[index], point)
              for g in guards))

ENTRIES = {key: honest_entry(*key) for key in REAL}


class RustVector(unittest.TestCase):
    def test_leaf_vault_and_escrow_are_the_rust_bytes(self):
        guards = tuple(hx(f"guard_xonly_{i}") for i in range(1, 8))
        self.assertEqual(ts.guarded_leaf(guards, hx("user_pubkey"),
                                         hx("hp_pubkey")), hx("leaf"))
        self.assertEqual(ts.vault_script(guards, hx("user_pubkey"),
                                         hx("hp_pubkey")), hx("vault_script"))
        # The guard round's open pin, closed for the escrow too:
        # maturity (created + 7d) + 180 days, the Rust fixture.
        self.assertEqual(
            ts.escrow_script(guards, hx("user_pubkey"),
                             1_700_000_000 + 187 * 86_400),
            hx("script_holder_escrow"))

    def test_buffered_cets_are_the_rust_bytes(self):
        scripts = bc.SettlementScripts(hx("script_holder_escrow"),
                                       hx("script_hp_leg_escrow"),
                                       hx("script_hp_fee"), hx("script_fund"))
        cets = bc.expected_cets(TERMS, scripts, FEE, V["funding_txid"], 0)
        for index in (0, 151, 602):
            self.assertEqual(cets[index].raw, hx(f"buffered_{index}_raw"))

    def test_every_rust_signature_verifies_and_adapts_to_bip340(self):
        for tag in ("unbuffered_151", "buffered_0", "buffered_151",
                    "buffered_602"):
            sighash = gc.tapscript_sighash(
                hx(f"{tag}_raw"),
                [(int(V[f"{tag}_prevout_sats"]), hx("vault_script"))],
                0, hx("leaf"))
            self.assertEqual(sighash, hx(f"{tag}_sighash"), tag)
            for i in range(1, 6):
                sig = hx(f"{tag}_guard_sig_{i}")
                self.assertTrue(gc.verify_guard_adaptor(
                    hx(f"guard_xonly_{i}"), sig, sighash,
                    hx(f"{tag}_adaptor_point")), (tag, i))
                adapted = gc.adapt_guard_signature(
                    sig, hx(f"{tag}_attestation_scalar"))
                self.assertEqual(adapted, hx(f"{tag}_adapted_sig_{i}"))
                self.assertTrue(bip340.schnorr_verify(
                    hx(f"guard_xonly_{i}"), sighash, adapted))

    def test_cross_form_replay_is_refused(self):
        # Same outcome, same adaptor point, same guards -- the forms
        # differ only in the transaction and prevout, and that is
        # exactly what the sighash must separate.
        self.assertEqual(V["unbuffered_151_adaptor_point"],
                         V["buffered_151_adaptor_point"])
        for sig_form, hash_form in (("unbuffered", "buffered"),
                                    ("buffered", "unbuffered")):
            with self.assertRaises(gc.GuardCryptoError):
                gc.verify_guard_adaptor(
                    hx("guard_xonly_1"), hx(f"{sig_form}_151_guard_sig_1"),
                    hx(f"{hash_form}_151_sighash"),
                    hx("buffered_151_adaptor_point"))

    def test_wrong_guard_wrong_cet_and_garbage_are_refused(self):
        sig, sh, pt = (hx("buffered_151_guard_sig_1"),
                       hx("buffered_151_sighash"),
                       hx("buffered_151_adaptor_point"))
        cases = [
            (hx("guard_xonly_2"), sig, sh, pt),                  # wrong key
            (hx("guard_xonly_1"), sig, hx("buffered_602_sighash"), pt),
            (hx("guard_xonly_1"), sig, sh, hx("buffered_0_adaptor_point")),
            (hx("guard_xonly_1"), H("garbage") + H("more") + b"\x02", sh, pt),
            (hx("guard_xonly_1"), b"", sh, pt),                  # absent
            (hx("guard_xonly_1"), sig[:64], sh, pt),             # truncated
            (hx("guard_xonly_1"), hx("buffered_151_adapted_sig_1"), sh, pt),
            (hx("guard_xonly_1"), sig[:33] + bytes(32), sh, pt),          # s=0
            (hx("guard_xonly_1"), sig[:33] + N.to_bytes(32, "big"), sh, pt),
            (hx("guard_xonly_1"), b"\x04" + sig[1:], sh, pt),    # bad prefix
            (hx("guard_xonly_1"), b"\x02" + bytes(32) + sig[33:], sh, pt),
            (hx("guard_xonly_1"), sig, sh, b"\x02" + bytes(32)),  # point off curve
            (hx("guard_xonly_1"), sig[:64] + bytes([sig[64] ^ 1]), sh, pt),
        ]
        for args in cases:
            with self.assertRaises(gc.GuardCryptoError, msg=str(args[1][:8])):
                gc.verify_guard_adaptor(*args)

    def test_nonce_cancelling_the_point_is_refused(self):
        point = gc._decode_compressed(hx("buffered_151_adaptor_point"), "t")
        sig = compressed((point[0], P - point[1])) + (7).to_bytes(32, "big")
        with self.assertRaises(gc.GuardCryptoError):
            gc.verify_guard_adaptor(hx("guard_xonly_1"), sig,
                                    hx("buffered_151_sighash"),
                                    hx("buffered_151_adaptor_point"))

    def test_sighash_commits_to_everything_it_should(self):
        raw, prev = hx("buffered_151_raw"), [(22_228_615, hx("vault_script"))]
        base = gc.tapscript_sighash(raw, prev, 0, hx("leaf"))
        theft = bytearray(raw); theft[-20] ^= 1       # an output byte
        variants = [
            gc.tapscript_sighash(bytes(theft), prev, 0, hx("leaf")),
            gc.tapscript_sighash(raw, [(22_228_614, hx("vault_script"))],
                                 0, hx("leaf")),
            gc.tapscript_sighash(raw, [(22_228_615, P2TR("other"))],
                                 0, hx("leaf")),
            gc.tapscript_sighash(raw, prev, 0, hx("leaf") + b"\x51"),
        ]
        self.assertEqual(len({base, *variants}), 5)
        for bad in (raw + b"\x00", raw[:4] + b"\x00" + raw[5:],
                    raw[:4] + b"\xfd\x01\x00" + raw[5:], raw[:-1]):
            with self.assertRaises(gc.GuardCryptoError):
                gc.tapscript_sighash(bad, prev, 0, hx("leaf"))
        with self.assertRaises(gc.GuardCryptoError):
            gc.tapscript_sighash(raw, [], 0, hx("leaf"))

    def test_fixed_base_tables_equal_plain_multiplication(self):
        table = gc._FixedBase(G)
        for k in (1, 2, 255, 256, N - 1,
                  int.from_bytes(H("scalar", 1), "big") % N,
                  int.from_bytes(H("scalar", 2), "big") % N):
            self.assertEqual(ec._jac_to_affine(table.mul(k)),
                             ec._jac_mul(k, G))


class EntryGate(unittest.TestCase):
    def refuse(self, entry):
        with self.assertRaises(gc.GuardCryptoError):
            VERIFIER.verify_entry(entry)

    def test_honest_entries_verify_tails_included(self):
        for entry in ENTRIES.values():
            self.assertTrue(VERIFIER.verify_entry(entry))

    def test_signatures_swapped_between_cets_guards_subsets(self):
        e151, e602 = ENTRIES[(A, 151)], ENTRIES[(A, 602)]
        swap = lambda e, sigs: replace(e, guard_signatures=sigs)
        self.refuse(swap(e151, (e602.guard_signatures[0],)
                         + e151.guard_signatures[1:]))          # other CET
        sigs = list(e151.guard_signatures); sigs[0], sigs[1] = sigs[1], sigs[0]
        self.refuse(swap(e151, tuple(sigs)))                     # other guard
        self.refuse(swap(e151, (ENTRIES[(B, 151)].guard_signatures[0],)
                         + e151.guard_signatures[1:]))          # other subset
        self.refuse(swap(e151, (compressed(G) + (9).to_bytes(32, "big"),)
                         + e151.guard_signatures[1:]))          # garbage
        self.refuse(swap(e151, e151.guard_signatures[:4] + (b"",)))

    def test_whole_entry_swap_needs_the_announced_pin_and_gets_it(self):
        # The adversarial fact this design is built on: the equation
        # alone cannot see a whole entry moved between subsets --
        # B's signatures are honest over this CET under B's point.
        moved = replace(ENTRIES[(B, 151)], subset=A)
        self.assertTrue(gc.verify_guard_adaptor(
            GUARD_KEYS[0], moved.guard_signatures[0], SIGHASHES[151],
            moved.adaptor_point))
        self.refuse(moved)      # the announced pin sees it

    def test_attacker_point_with_honest_signatures_is_refused(self):
        t = int.from_bytes(H("attacker scalar"), "big") % (N - 1) + 1
        entry = honest_entry(A, 151, point=compressed(ec._jac_mul(t, G)))
        self.refuse(entry)

    def test_signature_over_another_transaction_is_refused(self):
        theft = bytearray(CETS[151].raw); theft[-20] ^= 1
        sh = gc.tapscript_sighash(bytes(theft),
                                  [(TERMS.total_sats, VAULT)], 0, LEAF)
        self.refuse(honest_entry(A, 151, sighash=sh))
        # And over the same CET under another leaf or amount.
        for sh in (gc.tapscript_sighash(CETS[151].raw,
                                        [(TERMS.total_sats, VAULT)],
                                        0, LEAF + b"\x51"),
                   gc.tapscript_sighash(CETS[151].raw,
                                        [(TERMS.total_sats - 6_393, VAULT)],
                                        0, LEAF)):
            self.refuse(honest_entry(A, 151, sighash=sh))

    def test_guard_set_defects_and_off_grid_entries(self):
        e = ENTRIES[(A, 151)]
        self.refuse(replace(e, guard_ids=(1, 1, 3, 4, 5)))
        self.refuse(replace(e, guard_ids=(1, 2, 3, 4, 8)))
        self.refuse(replace(e, guard_ids=(1, 2, 3, 4),
                            guard_signatures=e.guard_signatures[:4]))
        self.refuse(replace(e, outcome_index=603))
        self.refuse(replace(e, subset=(1, 2, 3, 4, 5, 6)))   # stress subset

    def test_constructor_pins_are_exact(self):
        for keys, sh, ann in [
                (GUARD_KEYS[:6], SIGHASHES, ANNOUNCED),
                (GUARD_KEYS[:6] + GUARD_KEYS[:1], SIGHASHES, ANNOUNCED),
                (GUARD_KEYS, {k: v for k, v in SIGHASHES.items() if k},
                 ANNOUNCED),
                (GUARD_KEYS, SIGHASHES,
                 {k: v for k, v in ANNOUNCED.items() if k != (A, 0)}),
                (GUARD_KEYS, SIGHASHES, {**ANNOUNCED, (A, 0): ANNOUNCED[(A, 151)]}),
        ]:
            with self.assertRaises(gc.GuardCryptoError):
                gc.BundleCryptoVerifier(keys, sh, ann)


class BundleAndFundingGate(unittest.TestCase):
    def garbage_bundle(self):
        return [cc.BundleEntry(s, i, ANNOUNCED[(s, i)], GUARDS,
                               # A real curve nonce and an in-range
                               # scalar: only the equation can refuse it.
                               tuple(compressed(G) + (int.from_bytes(
                                         H("sig", s, i, g), "big") % (N - 1)
                                         + 1).to_bytes(32, "big")
                                     for g in GUARDS))
                for s, i in cc.expected_entries()]

    def test_shape_perfect_garbage_bundle_is_refused(self):
        # Exactly what passed every Python check before this module.
        entries = self.garbage_bundle()
        self.assertEqual(cc.verify_bundle(entries)["guard_signatures"],
                         63_315)
        with self.assertRaises(gc.GuardCryptoError):
            VERIFIER.verify_entries(entries)
        with self.assertRaises(gc.GuardCryptoError):
            gc.verify_buffered_bundle_crypto(
                entries, TERMS, SCRIPTS, FEE, FUNDING, 0, PAIRS,
                guard_xonly=GUARD_KEYS, user_pubkey=USER, hp_pubkey=HP,
                announced_points=ANNOUNCED, vault_script=VAULT)

    def test_wrong_vault_script_is_refused_by_name(self):
        with self.assertRaisesRegex(gc.GuardCryptoError, "guarded leaf"):
            gc.verify_buffered_bundle_crypto(
                self.garbage_bundle(), TERMS, SCRIPTS, FEE, FUNDING, 0,
                PAIRS, guard_xonly=GUARD_KEYS, user_pubkey=USER,
                hp_pubkey=HP, announced_points=ANNOUNCED,
                vault_script=P2TR("somebody else"))

    def test_funding_hook_is_real_and_pinned(self):
        hook = gc.buffered_funding_verifier(
            TERMS, SCRIPTS, FEE, FUNDING, 0, guard_xonly=GUARD_KEYS,
            user_pubkey=USER, hp_pubkey=HP, announced_points=ANNOUNCED,
            vault_script=VAULT)
        envelope = SimpleNamespace(cet_txs=PAIRS, funding_txid_hex=FUNDING,
                                   funding_vout=0)
        self.assertTrue(hook(ENTRIES[(A, 151)], envelope))
        bad = replace(ENTRIES[(A, 151)],
                      guard_signatures=(H("blob") + H("b") + b"\x02",)
                      + ENTRIES[(A, 151)].guard_signatures[1:])
        self.assertFalse(hook(bad, envelope))
        # The hook cannot be borrowed for another vault's CETs.
        other = SimpleNamespace(
            cet_txs=tuple((c.outcome_index, c.raw) for c in bc.expected_cets(
                TERMS, SCRIPTS, FEE, H("other funding").hex(), 0)),
            funding_txid_hex=H("other funding").hex(), funding_vout=0)
        self.assertFalse(hook(ENTRIES[(A, 151)], other))
        tampered = SimpleNamespace(
            cet_txs=PAIRS[:151] + ((151, CETS[152].raw),) + PAIRS[152:],
            funding_txid_hex=FUNDING, funding_vout=0)
        self.assertFalse(hook(ENTRIES[(A, 151)], tampered))


if __name__ == "__main__":
    unittest.main()
