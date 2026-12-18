#!/usr/bin/env python3
# Copyright (c) 2026 Ivan Bešević (Independent Researcher)
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end regtest test for BIP-360 P2MR (OP_2) and OP_CHECKSIG_WOTSC (0xbc).

Exercises real funding, mempool acceptance, mining, exact weight/vsize verification,
and rejection of tampered witnesses on a live bitcoind -regtest node across all
five certified post-quantum profiles:
  - 196 B WOTS+C (m=0 and m=1)
  - 211 B hybrid WOTS+C (m=1)
  - 243 B strict-antichain WOTS+C (m=1)
  - 259 B fast-verify WOTS+C (m=0 and m=1, 1,493 SHA-256 verify ops)
  - 325 B stateful XMSS-WOTS+C (q=256, h=8, m=1)
"""

import hashlib
import struct

from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_string,
)
from test_framework.script import (
    CScript,
    CScriptOp,
    LEAF_VERSION_TAPSCRIPT,
    OP_2,
    SIGHASH_DEFAULT,
    TaggedHash,
    TaprootSignatureHash,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

OP_CHECKSIG_WOTSC = CScriptOp(0xbc)

PROFILES = {
    "wotsc_128_196B_g20": {
        "radices": [1024] * 12,
        "xof_bits": 120,
        "b_z": 8,
        "target_sum": 7135,
        "ctr_bytes": 4,
        "sig_bytes": 196,
    },
    "wotsc_128_211B_g12": {
        "radices": [1024] * 11 + [512] * 2,
        "xof_bits": 128,
        "b_z": 0,
        "target_sum": 7136,
        "ctr_bytes": 3,
        "sig_bytes": 211,
    },
    "wotsc_128_strict_243B_g12": {
        "radices": [1024] * 5 + [512] * 10,
        "xof_bits": 140,
        "b_z": 0,
        "target_sum": 6084,
        "ctr_bytes": 3,
        "sig_bytes": 243,
    },
    "wotsc_128_fast_259B_g12": {
        "radices": [256] * 16,
        "xof_bits": 128,
        "b_z": 0,
        "target_sum": 2589,
        "ctr_bytes": 3,
        "sig_bytes": 259,
    },
}


def sha256_n(data: bytes, n: int = 16) -> bytes:
    return hashlib.sha256(data).digest()[:n]


def chain_iter(pk_seed: bytes, chain_idx: int, start_step: int, count: int, val: bytes) -> bytes:
    prefix = b"WOTSC_F" + pk_seed + struct.pack(">H", chain_idx)
    cur = val
    for off in range(count):
        cur = hashlib.sha256(prefix + struct.pack(">H", start_step + off) + cur).digest()[:16]
    return cur


def derive_sk(sk_seed: bytes, pk_seed: bytes, chain_idx: int) -> bytes:
    return hashlib.sha256(b"WOTSC_SK" + sk_seed + pk_seed + struct.pack(">H", chain_idx)).digest()[:16]


def compress_pk(pk_seed: bytes, tips: list[bytes]) -> bytes:
    return hashlib.sha256(b"WOTSC_PK" + pk_seed + b"".join(tips)).digest()[:16]


def decode_digest_xof(profile: dict, pk_seed: bytes, msg32: bytes, ctr: int):
    xof_b = profile["xof_bits"]
    b_z = profile["b_z"]
    total_bits = xof_b + b_z
    radices = profile["radices"]
    target_sum = profile["target_sum"]

    h = hashlib.sha256(b"WOTSC_MSG" + pk_seed + msg32 + struct.pack(">IB", ctr, 0)).digest()
    raw = int.from_bytes(h, "big") & ((1 << total_bits) - 1)
    if (raw >> xof_b) != 0:
        return None
    digits = []
    s = 0
    for w in radices:
        d = raw % w
        raw //= w
        digits.append(d)
        s += d
    if raw != 0 or s != target_sum:
        return None
    return digits


def wotsc_keygen(profile: dict, sk_seed: bytes, pk_seed: bytes) -> bytes:
    tips = []
    for i, w in enumerate(profile["radices"]):
        sk_i = derive_sk(sk_seed, pk_seed, i)
        tips.append(chain_iter(pk_seed, i, 0, w - 1, sk_i))
    return pk_seed + compress_pk(pk_seed, tips)


def wotsc_sign(profile: dict, sk_seed: bytes, pk_seed: bytes, msg32: bytes, max_ctr: int = 1 << 24) -> bytes:
    xof_b = profile["xof_bits"]
    b_z = profile["b_z"]
    total_bits = xof_b + b_z
    mask_total = (1 << total_bits) - 1
    radices = profile["radices"]
    shifts = [w.bit_length() - 1 for w in radices]
    masks = [w - 1 for w in radices]
    target_sum = profile["target_sum"]
    ctr_bytes = profile["ctr_bytes"]

    base_hash = hashlib.sha256(b"WOTSC_MSG" + pk_seed + msg32)
    pack_ctr = struct.Struct(">IB").pack

    for ctr in range(max_ctr):
        h_obj = base_hash.copy()
        h_obj.update(pack_ctr(ctr, 0))
        raw = int.from_bytes(h_obj.digest(), "big") & mask_total
        if (raw >> xof_b) != 0:
            continue
        rem = raw
        s = 0
        for m, sh in zip(masks, shifts):
            s += rem & m
            rem >>= sh
        if s == target_sum:
            digits = decode_digest_xof(profile, pk_seed, msg32, ctr)
            assert digits is not None
            chains = []
            for i, d in enumerate(digits):
                sk_i = derive_sk(sk_seed, pk_seed, i)
                chains.append(chain_iter(pk_seed, i, 0, d, sk_i))
            ctr_be = ctr.to_bytes(4, "big")[4 - ctr_bytes:]
            sig = ctr_be + b"".join(chains)
            assert len(sig) == profile["sig_bytes"]
            return sig
    raise RuntimeError("WOTS+C counter search exhausted")


def xmss_leaf_sk_seed(master_sk: bytes, pk_seed: bytes, leaf_idx: int) -> bytes:
    return hashlib.sha256(b"XMSS_LEAF_SK" + master_sk + pk_seed + struct.pack(">I", leaf_idx)).digest()[:16]


def xmss_leaf_hash(pk_seed: bytes, leaf_idx: int, wots_root: bytes) -> bytes:
    return hashlib.sha256(b"XMSS_LEAF" + pk_seed + struct.pack(">I", leaf_idx) + wots_root).digest()[:16]


def xmss_node_hash(pk_seed: bytes, level: int, pos: int, left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"XMSS_NODE" + pk_seed + struct.pack(">BI", level, pos) + left + right).digest()[:16]


def xmss_build_for_leaf(master_sk: bytes, pk_seed: bytes, target_leaf: int, height: int = 8):
    """Build a valid h=8 (q=256) XMSS-WOTS+C public key and authentication path for target_leaf."""
    p196 = PROFILES["wotsc_128_196B_g20"]
    num_leaves = 1 << height
    leaves = []
    for idx in range(num_leaves):
        if idx == target_leaf:
            leaf_sk = xmss_leaf_sk_seed(master_sk, pk_seed, idx)
            wots_pk = wotsc_keygen(p196, leaf_sk, pk_seed)
            wots_root = wots_pk[16:]
        else:
            # Deterministic sibling leaf root for fast regtest construction.
            wots_root = hashlib.sha256(b"TEST_SIBLING_LEAF" + pk_seed + struct.pack(">I", idx)).digest()[:16]
        leaves.append(xmss_leaf_hash(pk_seed, idx, wots_root))

    level_nodes = leaves
    auth_path = []
    idx = target_leaf
    for lvl in range(1, height + 1):
        auth_path.append(level_nodes[idx ^ 1])
        next_level = []
        for pos in range(0, len(level_nodes), 2):
            next_level.append(xmss_node_hash(pk_seed, lvl, pos // 2, level_nodes[pos], level_nodes[pos + 1]))
        level_nodes = next_level
        idx >>= 1
    pk_root = level_nodes[0]
    return pk_seed + pk_root, auth_path


def xmss_sign_leaf(master_sk: bytes, pk_seed: bytes, leaf_idx: int, auth_path: list[bytes], msg32: bytes) -> bytes:
    p196 = PROFILES["wotsc_128_196B_g20"]
    leaf_sk = xmss_leaf_sk_seed(master_sk, pk_seed, leaf_idx)
    wots_sig = wotsc_sign(p196, leaf_sk, pk_seed, msg32)
    sig = bytes([leaf_idx]) + wots_sig + b"".join(auth_path)
    assert len(sig) == 325
    return sig


def build_p2mr_output(pubkey32: bytes, sibling_hash: bytes | None = None):
    leaf_script = CScript([pubkey32, OP_CHECKSIG_WOTSC])
    tapleaf = TaggedHash("TapLeaf", bytes([LEAF_VERSION_TAPSCRIPT]) + ser_string(bytes(leaf_script)))
    if sibling_hash is None:
        root = tapleaf
        control_block = bytes([LEAF_VERSION_TAPSCRIPT])
    else:
        a, b = (tapleaf, sibling_hash) if tapleaf <= sibling_hash else (sibling_hash, tapleaf)
        root = TaggedHash("TapBranch", a + b)
        control_block = bytes([LEAF_VERSION_TAPSCRIPT]) + sibling_hash
    spk = CScript([OP_2, root])
    return spk, leaf_script, control_block, root


class P2MRWotsCTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)

        # Confirm p2mr_wotsc deployment is active on regtest.
        dep_info = node.getdeploymentinfo()
        assert "p2mr_wotsc" in dep_info["deployments"]
        assert_equal(dep_info["deployments"]["p2mr_wotsc"]["active"], True)
        self.log.info("Confirmed consensus deployment 'p2mr_wotsc' is active on regtest.")

        # Mine initial mature UTXOs.
        self.generate(wallet, 110)

        dest_spk_1 = CScript([OP_2, hashlib.sha256(b"p2mr_dest_1").digest()])
        dest_spk_2 = CScript([OP_2, hashlib.sha256(b"p2mr_dest_2").digest()])
        sib_hash = hashlib.sha256(b"p2mr_recovery_sibling_leaf").digest()

        test_cases = [
            ("wotsc_128_196B_g20", 0, 785, 197),
            ("wotsc_128_196B_g20", 1, 817, 205),
            ("wotsc_128_211B_g12", 1, 832, 208),
            ("wotsc_128_strict_243B_g12", 1, 864, 216),
            ("wotsc_128_fast_259B_g12", 0, 850, 213),
            ("wotsc_128_fast_259B_g12", 1, 882, 221),
            ("xmss_wotsc_128_q256_325B", 1, 948, 237),
        ]

        for idx, (profile_name, depth, expected_wu, expected_vb) in enumerate(test_cases):
            self.log.info(f"=== Testing {profile_name} (m={depth}) ===")
            sk_seed = hashlib.sha256(f"sk_{profile_name}_{depth}_{idx}".encode()).digest()[:16]
            pk_seed = hashlib.sha256(f"pk_{profile_name}_{depth}_{idx}".encode()).digest()[:16]

            if profile_name == "xmss_wotsc_128_q256_325B":
                leaf_idx = 42
                pubkey32, auth_path = xmss_build_for_leaf(sk_seed, pk_seed, leaf_idx)
            else:
                pubkey32 = wotsc_keygen(PROFILES[profile_name], sk_seed, pk_seed)
                auth_path = None

            p2mr_spk, leaf_script, control_block, _ = build_p2mr_output(
                pubkey32, sibling_hash=sib_hash if depth == 1 else None
            )

            # 1. Fund the BIP-360 P2MR (OP_2 <32B root>) output and confirm it in a block.
            fund_amount = 1_000_000  # 0.01 BTC
            fund = wallet.send_to(from_node=node, scriptPubKey=p2mr_spk, amount=fund_amount)
            self.generate(node, 1)
            fund_txid = fund["txid"]
            fund_vout = fund["sent_vout"]

            # 2. Build a standard 1-in, 2-out P2MR spending transaction (137 non-witness bytes).
            spend_tx = CTransaction()
            spend_tx.version = 2
            spend_tx.nLockTime = 0
            spend_tx.vin = [CTxIn(COutPoint(int(fund_txid, 16), fund_vout), b"", 0xfffffffd)]
            spend_tx.vout = [
                CTxOut(750_000, dest_spk_1),
                CTxOut(249_000, dest_spk_2),  # 1,000 sat fee
            ]

            spent_utxos = [CTxOut(fund_amount, p2mr_spk)]
            sighash = TaprootSignatureHash(
                spend_tx, spent_utxos, SIGHASH_DEFAULT, 0,
                scriptpath=True, leaf_script=leaf_script,
            )

            if profile_name == "xmss_wotsc_128_q256_325B":
                sig = xmss_sign_leaf(sk_seed, pk_seed, 42, auth_path, sighash)
            else:
                sig = wotsc_sign(PROFILES[profile_name], sk_seed, pk_seed, sighash)

            # 3. Verify bitcoind REJECTS tampered transactions before accepting the valid one.
            def make_tx_hex(wit_stack):
                tx_copy = CTransaction(spend_tx)
                w = CTxInWitness()
                w.scriptWitness.stack = wit_stack
                tx_copy.wit.vtxinwit = [w]
                return tx_copy.serialize().hex()

            # 3a. Mutated signature counter/prefix byte -> rejected
            bad_sig_ctr = bytearray(sig)
            bad_sig_ctr[2] ^= 0x01
            assert_raises_rpc_error(-26, "Invalid WOTS+C signature",
                                    node.sendrawtransaction, make_tx_hex([bytes(bad_sig_ctr), bytes(leaf_script), control_block]))

            # 3b. Mutated signature chain byte -> rejected
            bad_sig_chain = bytearray(sig)
            bad_sig_chain[20] ^= 0x80
            assert_raises_rpc_error(-26, "Invalid WOTS+C signature",
                                    node.sendrawtransaction, make_tx_hex([bytes(bad_sig_chain), bytes(leaf_script), control_block]))

            # 3c. Truncated signature (invalid length) -> rejected
            assert_raises_rpc_error(-26, "Invalid WOTS+C signature size",
                                    node.sendrawtransaction, make_tx_hex([sig[:-1], bytes(leaf_script), control_block]))

            # 3d. Non-zero parity bit in P2MR control block -> rejected
            bad_ctrl_parity = bytearray(control_block)
            bad_ctrl_parity[0] |= 0x01
            assert_raises_rpc_error(-26, "Witness program hash mismatch",
                                    node.sendrawtransaction, make_tx_hex([sig, bytes(leaf_script), bytes(bad_ctrl_parity)]))

            # 3e. Mutated Merkle sibling in control block (for m=1) -> rejected
            if depth == 1:
                bad_ctrl_sib = bytearray(control_block)
                bad_ctrl_sib[5] ^= 0x80
                assert_raises_rpc_error(-26, "Witness program hash mismatch",
                                        node.sendrawtransaction, make_tx_hex([sig, bytes(leaf_script), bytes(bad_ctrl_sib)]))

            # 3f. Key-path spend attempt (single stack item) -> rejected
            assert_raises_rpc_error(-26, None,
                                    node.sendrawtransaction, make_tx_hex([sig]))

            # 4. Broadcast valid signed P2MR WOTS+C transaction to live bitcoind mempool!
            valid_hex = make_tx_hex([sig, bytes(leaf_script), control_block])
            spend_txid = node.sendrawtransaction(valid_hex)
            assert spend_txid in node.getrawmempool()

            # 5. Verify exact weight & vsize reported by live bitcoind!
            decoded = node.getrawtransaction(spend_txid, True)
            assert_equal(decoded["weight"], expected_wu)
            assert_equal(decoded["vsize"], expected_vb)

            # 6. Mine block and verify confirmation!
            block_hash = self.generate(node, 1)[0]
            assert spend_txid not in node.getrawmempool()
            confirmed = node.getrawtransaction(spend_txid, True, block_hash)
            assert_equal(confirmed["confirmations"], 1)
            self.log.info(
                f"  PASS {profile_name} (m={depth}): txid={spend_txid[:16]}... "
                f"sig={len(sig)} B weight={decoded['weight']} WU vsize={decoded['vsize']} vB (confirmed!)"
            )

        self.log.info("ALL BIP-360 P2MR + OP_CHECKSIG_WOTSC regtest functional tests PASSED!")


if __name__ == "__main__":
    P2MRWotsCTest(__file__).main()
