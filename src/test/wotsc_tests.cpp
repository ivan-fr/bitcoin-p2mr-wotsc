// Copyright (c) 2026 Ivan Bešević (Independent Researcher)
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/p2mr_wotsc_vectors.json.h>

#include <bech32.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <hash.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/wotsc.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace {

uint256 ParseRawBytes32(const std::string& hex)
{
    const auto bytes = ParseHex(hex);
    BOOST_REQUIRE_EQUAL(bytes.size(), 32U);
    uint256 out;
    std::memcpy(out.begin(), bytes.data(), 32);
    return out;
}

std::string EncodeP2MRBech32m(const std::string& hrp, std::span<const unsigned char> prog32)
{
    std::vector<unsigned char> data;
    data.push_back(2); // SegWit witness version 2 (BIP-360 P2MR)
    ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, prog32.begin(), prog32.end());
    return bech32::Encode(bech32::Encoding::BECH32M, hrp, data);
}

CScript BuildP2MRScriptPubKey(const uint256& root)
{
    return CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
}

CScript BuildWotsCLeafScript(std::span<const unsigned char> pubkey)
{
    BOOST_REQUIRE(wotsc::IsValidPubKey(pubkey));
    return CScript() << std::vector<unsigned char>(pubkey.begin(), pubkey.end()) << OP_CHECKSIG_WOTSC;
}

struct ParsedPositiveVector {
    std::string name;
    std::string profile_id;
    std::vector<unsigned char> pk_seed;
    std::vector<unsigned char> pk_root;
    std::vector<unsigned char> pubkey32;
    std::vector<unsigned char> pubkey;
    std::vector<unsigned char> leaf_script_bytes;
    uint256 tapleaf_hash;
    std::vector<unsigned char> control_block;
    uint256 p2mr_root;
    CScript p2mr_spk;
    std::string bech32m_addr;
    CMutableTransaction mtx;
    std::vector<CTxOut> spent_outputs;
    uint256 tap_sighash;
    std::vector<unsigned char> signature;
    int64_t weight_wu{0};
    int64_t vbytes{0};
};

ParsedPositiveVector ParseVector(const UniValue& v)
{
    ParsedPositiveVector p;
    p.name = v["name"].get_str();
    p.profile_id = v["profile_id"].get_str();
    p.pk_seed = ParseHex(v["pk_seed_hex"].get_str());
    p.pk_root = ParseHex(v["pk_root_hex"].get_str());
    p.pubkey32.insert(p.pubkey32.end(), p.pk_seed.begin(), p.pk_seed.end());
    p.pubkey32.insert(p.pubkey32.end(), p.pk_root.begin(), p.pk_root.end());
    if (v.exists("profile_tag_hex")) {
        const auto tag_bytes = ParseHex(v["profile_tag_hex"].get_str());
        BOOST_REQUIRE_EQUAL(tag_bytes.size(), 1U);
        const auto tagged = wotsc::MakeTaggedPubKey(tag_bytes[0], p.pubkey32);
        p.pubkey.assign(tagged.begin(), tagged.end());
    } else {
        p.pubkey = p.pubkey32;
    }
    p.leaf_script_bytes = ParseHex(v["leaf_script_hex"].get_str());
    const CScript expected_leaf = BuildWotsCLeafScript(p.pubkey);
    BOOST_REQUIRE(std::vector<unsigned char>(expected_leaf.begin(), expected_leaf.end()) == p.leaf_script_bytes);
    p.tapleaf_hash = ParseRawBytes32(v["tapleaf_hash_hex"].get_str());
    p.control_block = ParseHex(v["control_block_hex"].get_str());
    p.p2mr_root = ParseRawBytes32(v["p2mr_root_hex"].get_str());
    const auto spk_bytes = ParseHex(v["p2mr_script_pubkey_hex"].get_str());
    p.p2mr_spk = CScript(spk_bytes.begin(), spk_bytes.end());
    p.bech32m_addr = v["p2mr_bech32m_address"].get_str();
    p.tap_sighash = ParseRawBytes32(v["tap_sighash_hex"].get_str());
    p.signature = ParseHex(v["signature_hex"].get_str());
    p.weight_wu = v["weight_wu"].getInt<int64_t>();
    p.vbytes = v["vbytes"].getInt<int64_t>();

    const UniValue& tx_obj = v["tx"];
    const std::string non_wit_hex = tx_obj["non_witness_tx_hex"].get_str();
    BOOST_REQUIRE(DecodeHexTx(p.mtx, non_wit_hex, /*try_no_witness=*/true, /*try_witness=*/false));
    BOOST_REQUIRE_EQUAL(p.mtx.vin.size(), 1U);
    p.mtx.vin[0].scriptWitness.stack = {p.signature, p.leaf_script_bytes, p.control_block};
    p.spent_outputs = {CTxOut{tx_obj["spent_value_sats"].getInt<CAmount>(), p.p2mr_spk}};
    return p;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(wotsc_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(p2mr_wotsc_positive_vectors)
{
    UniValue root;
    BOOST_REQUIRE(root.read(json_tests::p2mr_wotsc_vectors));
    const UniValue& pos = root["positive_vectors"];
    BOOST_REQUIRE(pos.isArray());
    BOOST_REQUIRE_EQUAL(pos.size(), 10U);

    constexpr unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR_WOTSC;

    for (size_t i = 0; i < pos.size(); ++i) {
        const auto vec = ParseVector(pos[i]);
        BOOST_TEST_MESSAGE("Verifying positive vector: " << vec.name << " (" << vec.profile_id << ")");

        // 1. TapLeaf and BIP-360 P2MR Merkle commitment match bit-for-bit.
        const uint256 computed_leaf = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, vec.leaf_script_bytes);
        BOOST_CHECK(computed_leaf == vec.tapleaf_hash);

        const uint256 computed_root = ComputeP2MRMerkleRoot(vec.control_block, computed_leaf);
        BOOST_CHECK(computed_root == vec.p2mr_root);

        // 2. scriptPubKey and Bech32m bc1z address match bit-for-bit.
        BOOST_CHECK(BuildP2MRScriptPubKey(computed_root) == vec.p2mr_spk);
        const std::string addr = EncodeP2MRBech32m("bc", {computed_root.begin(), 32});
        BOOST_CHECK_EQUAL(addr, vec.bech32m_addr);

        // 3. Exact BIP-141 transaction weight and vbytes match.
        const CTransaction tx{vec.mtx};
        BOOST_CHECK_EQUAL(GetTransactionWeight(tx), vec.weight_wu);
        BOOST_CHECK_EQUAL(GetVirtualTransactionSize(tx), vec.vbytes);

        // 4. Exact BIP-341 script-path TapSighash matches bit-for-bit.
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{vec.spent_outputs});
        BOOST_REQUIRE(txdata.m_bip341_taproot_ready);

        ScriptExecutionData execdata;
        execdata.m_annex_present = false;
        execdata.m_annex_init = true;
        execdata.m_tapleaf_hash = computed_leaf;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFFUL;
        execdata.m_codeseparator_pos_init = true;

        uint256 computed_sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(computed_sighash, execdata, tx, 0, SIGHASH_DEFAULT,
                                           SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL));
        BOOST_CHECK(computed_sighash == vec.tap_sighash);

        // 5. Direct WOTS+C / XMSS-WOTS+C signature verification passes (both 32B untagged and 33B tagged).
        BOOST_CHECK(wotsc::VerifySignature(vec.signature, vec.pubkey, computed_sighash));
        if (vec.pubkey.size() == wotsc::WOTSC_PUBKEY_SIZE) {
            BOOST_CHECK(wotsc::VerifyRawSignature(vec.signature, vec.pubkey32, computed_sighash));
        }

        // 6. Full Bitcoin Core VerifyScript execution passes cleanly.
        ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
        TransactionSignatureChecker checker(&tx, 0, vec.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(VerifyScript(CScript(), vec.p2mr_spk, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_wotsc_negative_vectors)
{
    UniValue root;
    BOOST_REQUIRE(root.read(json_tests::p2mr_wotsc_vectors));
    const UniValue& pos = root["positive_vectors"];
    const UniValue& neg = root["negative_vectors"];
    BOOST_REQUIRE(neg.isArray());
    BOOST_REQUIRE_EQUAL(neg.size(), 16U);

    std::map<std::string, ParsedPositiveVector> by_name;
    for (size_t i = 0; i < pos.size(); ++i) {
        auto v = ParseVector(pos[i]);
        by_name.emplace(v.name, std::move(v));
    }

    constexpr unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR_WOTSC;

    for (size_t i = 0; i < neg.size(); ++i) {
        const UniValue& nv = neg[i];
        const std::string name = nv["name"].get_str();
        const std::string kind = nv["kind"].get_str();
        BOOST_TEST_MESSAGE("Testing negative vector: " << name << " (" << kind << ")");

        if (kind == "non_minimal_compact_size") {
            const auto bytes = ParseHex(nv["bytes_hex"].get_str());
            DataStream ds{bytes};
            BOOST_CHECK_THROW(ReadCompactSize(ds), std::ios_base::failure);
        } else if (kind == "invalid_bech32m") {
            const auto dec = bech32::Decode(nv["address"].get_str());
            BOOST_CHECK(dec.encoding == bech32::Encoding::INVALID);
        } else if (kind == "wrong_tagged_hash") {
            const std::string wrong_tag = nv["wrong_tag"].get_str();
            const auto leaf_bytes = ParseHex(nv["leaf_script_hex"].get_str());
            const uint256 expected = ParseRawBytes32(nv["expected_tapleaf_hash_hex"].get_str());
            const uint256 wrong_hash = (HashWriter{TaggedHash(wrong_tag)} << TAPROOT_LEAF_TAPSCRIPT << CompactSizeWriter(leaf_bytes.size()) << leaf_bytes).GetSHA256();
            BOOST_CHECK(wrong_hash != expected);
        } else if (kind == "mutated_witness") {
            const auto& base = by_name.at(nv["base_vector"].get_str());
            const std::string target = nv["mutate_target"].get_str();
            const size_t byte_idx = nv["byte_index"].getInt<size_t>();
            const unsigned char xor_mask = static_cast<unsigned char>(nv["xor_mask"].getInt<int>());

            if (target == "sighash") {
                uint256 bad_sighash = base.tap_sighash;
                bad_sighash.begin()[byte_idx] ^= xor_mask;
                BOOST_CHECK(!wotsc::VerifySignature(base.signature, base.pubkey, bad_sighash));
            } else {
                CMutableTransaction bad_mtx = base.mtx;
                if (target == "signature") {
                    bad_mtx.vin[0].scriptWitness.stack[0].at(byte_idx) ^= xor_mask;
                } else if (target == "control_block") {
                    bad_mtx.vin[0].scriptWitness.stack[2].at(byte_idx) ^= xor_mask;
                } else {
                    BOOST_FAIL("Unexpected mutate_target: " + target);
                }
                const CTransaction bad_tx{bad_mtx};
                PrecomputedTransactionData txdata;
                txdata.Init(bad_tx, std::vector<CTxOut>{base.spent_outputs});
                ScriptError serror = SCRIPT_ERR_OK;
                TransactionSignatureChecker checker(&bad_tx, 0, base.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
                BOOST_CHECK(!VerifyScript(CScript(), base.p2mr_spk, &bad_tx.vin[0].scriptWitness, flags, checker, &serror));
                if (target == "signature") {
                    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG);
                } else {
                    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
                }
            }
        } else if (kind == "mutated_leaf_recommit") {
            const auto& base = by_name.at(nv["base_vector"].get_str());
            const unsigned char new_tag = static_cast<unsigned char>(nv["new_profile_tag"].getInt<int>());
            const std::string expected_err = nv["expected_error"].get_str();
            std::vector<unsigned char> bad_leaf = base.leaf_script_bytes;
            BOOST_REQUIRE_EQUAL(bad_leaf.size(), 35U);
            BOOST_REQUIRE_EQUAL(bad_leaf[0], 0x21U);
            bad_leaf[1] = new_tag;

            const uint256 new_leaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, bad_leaf);
            const uint256 new_root = ComputeP2MRMerkleRoot(base.control_block, new_leaf_hash);
            const CScript new_spk = BuildP2MRScriptPubKey(new_root);

            CMutableTransaction bad_mtx = base.mtx;
            bad_mtx.vin[0].scriptWitness.stack = {base.signature, bad_leaf, base.control_block};
            const CTransaction bad_tx{bad_mtx};
            std::vector<CTxOut> new_spent{CTxOut{base.spent_outputs[0].nValue, new_spk}};
            PrecomputedTransactionData txdata;
            txdata.Init(bad_tx, std::vector<CTxOut>{new_spent});
            ScriptError serror = SCRIPT_ERR_OK;
            TransactionSignatureChecker checker(&bad_tx, 0, new_spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
            BOOST_CHECK(!VerifyScript(CScript(), new_spk, &bad_tx.vin[0].scriptWitness, flags, checker, &serror));
            if (expected_err == "pubkey_invalid") {
                BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_PUBKEYTYPE);
            } else if (expected_err == "sig_invalid") {
                BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG);
            } else {
                BOOST_FAIL("Unexpected expected_error: " + expected_err);
            }
        } else {
            BOOST_FAIL("Unexpected negative vector kind: " + kind);
        }
    }

    // Additional consensus edge-case checks on base vector 0.
    const auto& base0 = by_name.at("P2MR_WOTSC_196B_m0_SingleLeaf");
    {
        // 1. Key-path spend attempt (single stack item) MUST fail on BIP-360 P2MR.
        CMutableTransaction mtx = base0.mtx;
        mtx.vin[0].scriptWitness.stack = {base0.signature};
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{base0.spent_outputs});
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&tx, 0, base0.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), base0.p2mr_spk, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    }
    {
        // 2. Zero parity bit in P2MR control block (0xc0) MUST fail per BIP-360 v0.13.0 (c[0] & 1 == 1).
        CMutableTransaction mtx = base0.mtx;
        mtx.vin[0].scriptWitness.stack[2][0] = 0xc0;
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{base0.spent_outputs});
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&tx, 0, base0.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), base0.p2mr_spk, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    }
    {
        // 3. Invalid control block size (2 bytes) MUST fail with SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE.
        CMutableTransaction mtx = base0.mtx;
        mtx.vin[0].scriptWitness.stack[2] = {0xc1, 0x00};
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{base0.spent_outputs});
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&tx, 0, base0.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), base0.p2mr_spk, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
    }
    {
        // 4. Invalid signature size (195 B) MUST fail with SCRIPT_ERR_WOTSC_SIG_SIZE.
        CMutableTransaction mtx = base0.mtx;
        mtx.vin[0].scriptWitness.stack[0].pop_back();
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{base0.spent_outputs});
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&tx, 0, base0.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), base0.p2mr_spk, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG_SIZE);
    }
    {
        // 5. Explicit 0x00 (SIGHASH_DEFAULT) suffix (197 B ending in 0x00) MUST fail with SCRIPT_ERR_WOTSC_SIG_HASHTYPE.
        CMutableTransaction mtx = base0.mtx;
        mtx.vin[0].scriptWitness.stack[0].push_back(0x00);
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{base0.spent_outputs});
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&tx, 0, base0.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), base0.p2mr_spk, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG_HASHTYPE);
    }
    {
        // 6. Empty signature pushes false (matching Tapscript OP_CHECKSIG empty-sig semantics).
        CMutableTransaction mtx = base0.mtx;
        mtx.vin[0].scriptWitness.stack[0].clear();
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{base0.spent_outputs});
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&tx, 0, base0.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), base0.p2mr_spk, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_EVAL_FALSE);
    }
    {
        // 7. Truncated pubkey (31 B) in leaf script MUST fail with SCRIPT_ERR_PUBKEYTYPE.
        std::vector<unsigned char> short_pk(31, 0x42);
        CScript bad_leaf = CScript() << short_pk << OP_CHECKSIG_WOTSC;
        std::vector<unsigned char> bad_leaf_bytes(bad_leaf.begin(), bad_leaf.end());
        uint256 bad_leaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, bad_leaf_bytes);
        CScript bad_spk = BuildP2MRScriptPubKey(bad_leaf_hash);
        CMutableTransaction mtx = base0.mtx;
        mtx.vin[0].scriptWitness.stack = {base0.signature, bad_leaf_bytes, {static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)}};
        const CTransaction tx{mtx};
        std::vector<CTxOut> spent{CTxOut{base0.spent_outputs[0].nValue, bad_spk}};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::move(spent));
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&tx, 0, base0.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), bad_spk, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_PUBKEYTYPE);
    }
    {
        // 8. Validation-weight DoS budget exhaustion MUST fail with SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT.
        // Duplicate (sig, pk) 10 times so 10 * 50 = 500 > witness_size (~245) + 50.
        CScript dos_leaf;
        for (int k = 0; k < 10; ++k) {
            dos_leaf << OP_DUP << base0.pubkey32 << OP_CHECKSIG_WOTSC << OP_DROP;
        }
        dos_leaf << base0.pubkey32 << OP_CHECKSIG_WOTSC;
        std::vector<unsigned char> dos_leaf_bytes(dos_leaf.begin(), dos_leaf.end());
        uint256 dos_root = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, dos_leaf_bytes);
        CScript dos_spk = BuildP2MRScriptPubKey(dos_root);

        // Sign a valid 259 B fast-verify sig for this leaf so earlier checks pass until budget runs out.
        const std::array<unsigned char, 16> sk_seed = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                                       0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01};
        const std::array<unsigned char, 16> pk_seed = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                                       0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10};
        const auto pk259 = wotsc::Keygen(wotsc::PROFILE_WOTSC_259B_FAST, sk_seed, pk_seed);
        CScript dos_leaf2;
        for (int k = 0; k < 12; ++k) {
            dos_leaf2 << OP_DUP << std::vector<unsigned char>(pk259.begin(), pk259.end()) << OP_CHECKSIG_WOTSC << OP_DROP;
        }
        dos_leaf2 << std::vector<unsigned char>(pk259.begin(), pk259.end()) << OP_CHECKSIG_WOTSC;
        std::vector<unsigned char> dos_leaf2_bytes(dos_leaf2.begin(), dos_leaf2.end());
        uint256 dos_root2 = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, dos_leaf2_bytes);
        CScript dos_spk2 = BuildP2MRScriptPubKey(dos_root2);

        CMutableTransaction mtx = base0.mtx;
        mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(259, 0), dos_leaf2_bytes, {static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)}};
        std::vector<CTxOut> spent{CTxOut{base0.spent_outputs[0].nValue, dos_spk2}};
        PrecomputedTransactionData txdata;
        txdata.Init(mtx, std::vector<CTxOut>{spent});

        ScriptExecutionData execdata;
        execdata.m_annex_present = false;
        execdata.m_annex_init = true;
        execdata.m_tapleaf_hash = dos_root2;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFFUL;
        execdata.m_codeseparator_pos_init = true;
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, mtx, 0, SIGHASH_DEFAULT,
                                           SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL));
        auto sig259 = wotsc::Sign(wotsc::PROFILE_WOTSC_259B_FAST, sk_seed, pk_seed, sighash);
        BOOST_REQUIRE(sig259.has_value());
        mtx.vin[0].scriptWitness.stack[0] = *sig259;

        const CTransaction tx{mtx};
        // Witness serialized size is ~259 + ~460 + 1 < 750; 13 checks * 50 = 650, add enough checks to exceed.
        // Instead use OP_OVER / minimal script (each repeat is 2 bytes: OP_DUP OP_OVER ... -> 12 checks with 37-byte leaf!).
        CScript compact_dos;
        compact_dos << std::vector<unsigned char>(pk259.begin(), pk259.end()); // stack: [sig, pk]
        for (int k = 0; k < 8; ++k) {
            compact_dos << OP_2DUP << OP_CHECKSIG_WOTSC << OP_DROP; // 3 bytes per check -> 8*3 = 24 B!
        }
        compact_dos << OP_CHECKSIG_WOTSC;
        std::vector<unsigned char> cdos_bytes(compact_dos.begin(), compact_dos.end());
        uint256 cdos_root = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, cdos_bytes);
        CScript cdos_spk = BuildP2MRScriptPubKey(cdos_root);

        CMutableTransaction cmtx = base0.mtx;
        cmtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(259, 0), cdos_bytes, {static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)}};
        std::vector<CTxOut> cspent{CTxOut{base0.spent_outputs[0].nValue, cdos_spk}};
        PrecomputedTransactionData ctxdata;
        ctxdata.Init(cmtx, std::vector<CTxOut>{cspent});
        execdata.m_tapleaf_hash = cdos_root;
        uint256 csighash;
        BOOST_REQUIRE(SignatureHashSchnorr(csighash, execdata, cmtx, 0, SIGHASH_DEFAULT,
                                           SigVersion::TAPSCRIPT, ctxdata, MissingDataBehavior::ASSERT_FAIL));
        auto csig = wotsc::Sign(wotsc::PROFILE_WOTSC_259B_FAST, sk_seed, pk_seed, csighash);
        BOOST_REQUIRE(csig.has_value());
        cmtx.vin[0].scriptWitness.stack[0] = *csig;
        // Total witness stack size is ~326 B -> budget = 326 + 50 = 376.
        // 8th check deducts 8*50 = 400 > 376 -> MUST fail with SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT!
        const CTransaction ctx{cmtx};
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&ctx, 0, cspent[0].nValue, ctxdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), cdos_spk, &ctx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_wotsc_fast_259B_and_sighash_all)
{
    constexpr unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR_WOTSC;
    const std::array<unsigned char, 16> sk_seed = {0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
                                                   0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90};
    const std::array<unsigned char, 16> pk_seed = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
                                                   0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01};
    const auto pubkey = wotsc::Keygen(wotsc::PROFILE_WOTSC_259B_FAST, sk_seed, pk_seed);
    const CScript leaf_script = BuildWotsCLeafScript(pubkey);
    const std::vector<unsigned char> leaf_bytes(leaf_script.begin(), leaf_script.end());
    const uint256 tapleaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_bytes);
    const CScript p2mr_spk = BuildP2MRScriptPubKey(tapleaf_hash);

    // Construct a standard 1-in, 2-out P2MR transaction (137 non-witness bytes).
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.nLockTime = 880000;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0}, CScript{}, 0xfffffffdU);
    mtx.vout.emplace_back(750000, p2mr_spk);
    mtx.vout.emplace_back(249000, p2mr_spk);
    mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(259, 0), leaf_bytes, {static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)}};

    std::vector<CTxOut> spent{CTxOut{1000000, p2mr_spk}};
    PrecomputedTransactionData txdata;
    txdata.Init(mtx, std::vector<CTxOut>{spent});
    BOOST_REQUIRE(txdata.m_bip341_taproot_ready);

    ScriptExecutionData execdata;
    execdata.m_annex_present = false;
    execdata.m_annex_init = true;
    execdata.m_tapleaf_hash = tapleaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFFUL;
    execdata.m_codeseparator_pos_init = true;

    // 1. Default SIGHASH_DEFAULT (259 B sig)
    uint256 sighash_default;
    BOOST_REQUIRE(SignatureHashSchnorr(sighash_default, execdata, mtx, 0, SIGHASH_DEFAULT,
                                       SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL));
    uint32_t ctr = 0;
    auto sig_default = wotsc::Sign(wotsc::PROFILE_WOTSC_259B_FAST, sk_seed, pk_seed, sighash_default, 1U << 20, &ctr);
    BOOST_REQUIRE(sig_default.has_value());
    BOOST_CHECK_EQUAL(sig_default->size(), wotsc::WOTSC_259B_FAST_SIG_SIZE);

    mtx.vin[0].scriptWitness.stack[0] = *sig_default;
    const CTransaction tx_default{mtx};
    BOOST_TEST_MESSAGE("259 B fast-verify P2MR (m=0): ctr=" << ctr
                       << " weight=" << GetTransactionWeight(tx_default)
                       << " WU vsize=" << GetVirtualTransactionSize(tx_default) << " vB");
    BOOST_CHECK_EQUAL(GetTransactionWeight(tx_default), 850);
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(tx_default), 213);

    ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
    TransactionSignatureChecker checker_def(&tx_default, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
    BOOST_CHECK(VerifyScript(CScript(), p2mr_spk, &tx_default.vin[0].scriptWitness, flags, checker_def, &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

    // 2. Explicit SIGHASH_ALL (260 B sig = 259 B || 0x01)
    uint256 sighash_all;
    BOOST_REQUIRE(SignatureHashSchnorr(sighash_all, execdata, mtx, 0, SIGHASH_ALL,
                                       SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL));
    auto sig_all = wotsc::Sign(wotsc::PROFILE_WOTSC_259B_FAST, sk_seed, pk_seed, sighash_all, 1U << 20);
    BOOST_REQUIRE(sig_all.has_value());
    sig_all->push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(sig_all->size(), wotsc::WOTSC_259B_FAST_SIG_SIZE + 1);

    mtx.vin[0].scriptWitness.stack[0] = *sig_all;
    const CTransaction tx_all{mtx};
    TransactionSignatureChecker checker_all(&tx_all, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
    BOOST_CHECK(VerifyScript(CScript(), p2mr_spk, &tx_all.vin[0].scriptWitness, flags, checker_all, &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_wotsc_tagged_profiles_05_06_07)
{
    constexpr unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR_WOTSC;

    struct TaggedProfileSpec {
        const wotsc::WotsCProfile* profile;
        uint8_t wrong_same_len_tag;
        int64_t expected_wu;
        int64_t expected_vb;
    };

    const std::array<TaggedProfileSpec, 3> specs = {{
        {&wotsc::PROFILE_WOTSC_196B_OPT, wotsc::WOTSC_PROFILE_TAG_196B, 786, 197},
        {&wotsc::PROFILE_WOTSC_243B_FAST, wotsc::WOTSC_PROFILE_TAG_243B_STRICT, 833, 209},
        {&wotsc::PROFILE_WOTSC_258B_G10, wotsc::WOTSC_PROFILE_TAG_259B_FAST, 850, 213},
    }};

    for (size_t idx = 0; idx < specs.size(); ++idx) {
        const auto& spec = specs[idx];
        const auto& prof = *spec.profile;
        const std::array<unsigned char, 16> sk_seed = {
            static_cast<unsigned char>(0x31 + idx), 0x42, 0x53, 0x64, 0x75, 0x86, 0x97, 0xa8,
            0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e, 0x1f, 0x20};
        const std::array<unsigned char, 16> pk_seed = {
            static_cast<unsigned char>(0x81 + idx), 0x72, 0x63, 0x54, 0x45, 0x36, 0x27, 0x18,
            0x09, 0xfa, 0xeb, 0xdc, 0xcd, 0xbe, 0xaf, 0x90};

        const auto pk32 = wotsc::Keygen(prof, sk_seed, pk_seed);
        const auto tagged_pk = wotsc::MakeTaggedPubKey(prof.tag, pk32);
        const CScript leaf_script = BuildWotsCLeafScript(tagged_pk);
        const std::vector<unsigned char> leaf_bytes(leaf_script.begin(), leaf_script.end());
        const uint256 tapleaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_bytes);
        const CScript p2mr_spk = BuildP2MRScriptPubKey(tapleaf_hash);

        CMutableTransaction mtx;
        mtx.version = 2;
        mtx.nLockTime = 880000 + static_cast<uint32_t>(idx);
        mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), static_cast<uint32_t>(idx)}, CScript{}, 0xfffffffdU);
        mtx.vout.emplace_back(750000, p2mr_spk);
        mtx.vout.emplace_back(249000, p2mr_spk);
        mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(prof.sig_bytes, 0), leaf_bytes, {static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)}};

        std::vector<CTxOut> spent{CTxOut{1000000, p2mr_spk}};
        PrecomputedTransactionData txdata;
        txdata.Init(mtx, std::vector<CTxOut>{spent});
        BOOST_REQUIRE(txdata.m_bip341_taproot_ready);

        ScriptExecutionData execdata;
        execdata.m_annex_present = false;
        execdata.m_annex_init = true;
        execdata.m_tapleaf_hash = tapleaf_hash;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFFUL;
        execdata.m_codeseparator_pos_init = true;

        // 1. Valid SIGHASH_DEFAULT spend directly through VerifyScript / OP_CHECKSIG_WOTSC.
        uint256 sighash_def;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash_def, execdata, mtx, 0, SIGHASH_DEFAULT,
                                           SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL));
        uint32_t ctr = 0;
        const uint32_t max_ctr = (prof.ctr_bytes == 4) ? (1U << 25) : ((prof.ctr_bytes == 3) ? (1U << 24) : 65536U);
        auto sig_def = wotsc::Sign(prof, sk_seed, pk_seed, sighash_def, max_ctr, &ctr);
        BOOST_REQUIRE_MESSAGE(sig_def.has_value(), std::string("Signing failed for ") + prof.id);
        BOOST_CHECK_EQUAL(sig_def->size(), prof.sig_bytes);

        mtx.vin[0].scriptWitness.stack[0] = *sig_def;
        const CTransaction tx_def{mtx};
        BOOST_TEST_MESSAGE("Tagged profile " << prof.id << " (tag=0x" << std::hex << static_cast<int>(prof.tag)
                           << std::dec << ", m=0): ctr=" << ctr
                           << " weight=" << GetTransactionWeight(tx_def)
                           << " WU vsize=" << GetVirtualTransactionSize(tx_def) << " vB");
        BOOST_CHECK_EQUAL(GetTransactionWeight(tx_def), spec.expected_wu);
        BOOST_CHECK_EQUAL(GetVirtualTransactionSize(tx_def), spec.expected_vb);

        ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
        TransactionSignatureChecker checker_def(&tx_def, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(VerifyScript(CScript(), p2mr_spk, &tx_def.vin[0].scriptWitness, flags, checker_def, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

        // 2. Valid explicit SIGHASH_ALL (0x01) suffix spend (proves zero collision with 0x01/0x03/0x08 lengths).
        uint256 sighash_all;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash_all, execdata, mtx, 0, SIGHASH_ALL,
                                           SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL));
        auto sig_all = wotsc::Sign(prof, sk_seed, pk_seed, sighash_all, max_ctr);
        BOOST_REQUIRE(sig_all.has_value());
        sig_all->push_back(SIGHASH_ALL);
        BOOST_CHECK_EQUAL(sig_all->size(), prof.sig_bytes + 1);

        CMutableTransaction mtx_all = mtx;
        mtx_all.vin[0].scriptWitness.stack[0] = *sig_all;
        const CTransaction tx_all{mtx_all};
        TransactionSignatureChecker checker_all(&tx_all, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(VerifyScript(CScript(), p2mr_spk, &tx_all.vin[0].scriptWitness, flags, checker_all, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

        // 3. Negative tamper: 1-bit flip in signature body MUST fail with SCRIPT_ERR_WOTSC_SIG.
        {
            CMutableTransaction bad_mtx = mtx;
            bad_mtx.vin[0].scriptWitness.stack[0].back() ^= 0x01;
            const CTransaction bad_tx{bad_mtx};
            serror = SCRIPT_ERR_OK;
            TransactionSignatureChecker checker(&bad_tx, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
            BOOST_CHECK(!VerifyScript(CScript(), p2mr_spk, &bad_tx.vin[0].scriptWitness, flags, checker, &serror));
            BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG);
        }

        // 4. Negative tamper: truncated signature MUST fail with SCRIPT_ERR_WOTSC_SIG_SIZE.
        {
            CMutableTransaction bad_mtx = mtx;
            bad_mtx.vin[0].scriptWitness.stack[0].pop_back();
            const CTransaction bad_tx{bad_mtx};
            serror = SCRIPT_ERR_OK;
            TransactionSignatureChecker checker(&bad_tx, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
            BOOST_CHECK(!VerifyScript(CScript(), p2mr_spk, &bad_tx.vin[0].scriptWitness, flags, checker, &serror));
            BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG_SIZE);
        }

        // 5. Negative tamper: explicit 0x00 (SIGHASH_DEFAULT) suffix MUST fail with SCRIPT_ERR_WOTSC_SIG_HASHTYPE.
        {
            CMutableTransaction bad_mtx = mtx;
            bad_mtx.vin[0].scriptWitness.stack[0].push_back(SIGHASH_DEFAULT);
            const CTransaction bad_tx{bad_mtx};
            serror = SCRIPT_ERR_OK;
            TransactionSignatureChecker checker(&bad_tx, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
            BOOST_CHECK(!VerifyScript(CScript(), p2mr_spk, &bad_tx.vin[0].scriptWitness, flags, checker, &serror));
            BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG_HASHTYPE);
        }

        // 6. Negative tamper: cross-profile tag mismatch MUST fail cleanly.
        {
            const auto wrong_pk = wotsc::MakeTaggedPubKey(spec.wrong_same_len_tag, pk32);
            const CScript wrong_leaf = BuildWotsCLeafScript(wrong_pk);
            const std::vector<unsigned char> wrong_leaf_bytes(wrong_leaf.begin(), wrong_leaf.end());
            const uint256 wrong_root = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, wrong_leaf_bytes);
            const CScript wrong_spk = BuildP2MRScriptPubKey(wrong_root);

            CMutableTransaction bad_mtx = mtx;
            bad_mtx.vin[0].scriptWitness.stack = {*sig_def, wrong_leaf_bytes, {static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)}};
            const CTransaction bad_tx{bad_mtx};
            std::vector<CTxOut> wrong_spent{CTxOut{1000000, wrong_spk}};
            PrecomputedTransactionData wrong_txdata;
            wrong_txdata.Init(bad_tx, std::vector<CTxOut>{wrong_spent});
            serror = SCRIPT_ERR_OK;
            TransactionSignatureChecker checker(&bad_tx, 0, wrong_spent[0].nValue, wrong_txdata, MissingDataBehavior::ASSERT_FAIL);
            BOOST_CHECK(!VerifyScript(CScript(), wrong_spk, &bad_tx.vin[0].scriptWitness, flags, checker, &serror));
            const auto expected_wrong_len = wotsc::ExpectedRawSigSizeForTag(spec.wrong_same_len_tag);
            BOOST_REQUIRE(expected_wrong_len.has_value());
            if (*expected_wrong_len == sig_def->size()) {
                BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG);
            } else {
                BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WOTSC_SIG_SIZE);
            }
        }
    }

    // 7. Unknown 33-byte profile tags (0x00, 0x09, 0xff) and 34-byte pubkey MUST fail with SCRIPT_ERR_PUBKEYTYPE.
    const std::vector<std::vector<unsigned char>> bad_pubkeys = {
        std::vector<unsigned char>(33, 0x00),
        std::vector<unsigned char>(33, 0x09),
        std::vector<unsigned char>(33, 0xff),
        std::vector<unsigned char>(34, 0x05),
    };
    for (const auto& bad_pk : bad_pubkeys) {
        const CScript bad_leaf = CScript() << bad_pk << OP_CHECKSIG_WOTSC;
        const std::vector<unsigned char> bad_leaf_bytes(bad_leaf.begin(), bad_leaf.end());
        const uint256 bad_root = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, bad_leaf_bytes);
        const CScript bad_spk = BuildP2MRScriptPubKey(bad_root);

        CMutableTransaction bad_mtx;
        bad_mtx.version = 2;
        bad_mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0}, CScript{}, 0xfffffffdU);
        bad_mtx.vout.emplace_back(999000, bad_spk);
        bad_mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(196, 0x01), bad_leaf_bytes, {static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)}};
        const CTransaction bad_tx{bad_mtx};
        std::vector<CTxOut> bad_spent{CTxOut{1000000, bad_spk}};
        PrecomputedTransactionData bad_txdata;
        bad_txdata.Init(bad_tx, std::vector<CTxOut>{bad_spent});
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker(&bad_tx, 0, bad_spent[0].nValue, bad_txdata, MissingDataBehavior::ASSERT_FAIL);
        BOOST_CHECK(!VerifyScript(CScript(), bad_spk, &bad_tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_PUBKEYTYPE);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_wotsc_verify_benchmark)
{
    UniValue root;
    BOOST_REQUIRE(root.read(json_tests::p2mr_wotsc_vectors));
    const UniValue& pos = root["positive_vectors"];

    struct BenchCase {
        std::string label;
        uint32_t verif_ops;
        const wotsc::WotsCProfile* explicit_profile;
        std::vector<unsigned char> sig;
        std::vector<unsigned char> pk;
        uint256 sighash;
    };
    std::vector<BenchCase> cases;

    // 0x01 (196B), 0x02 (211B), 0x03 (243B strict), 0x04 (325B XMSS) from deterministic vectors
    const std::array<std::pair<size_t, uint32_t>, 4> vec_specs = {{{0, 5143}, {2, 5141}, {3, 4143}, {4, 5151}}};
    for (const auto& [idx, ops] : vec_specs) {
        const auto v = ParseVector(pos[idx]);
        cases.push_back({v.profile_id, ops, nullptr, v.signature, v.pubkey32, v.tap_sighash});
    }

    // Add 259B fast-verify (1,493 ops) plus stars-and-bars optimal profiles 0x05 (196B opt),
    // 0x06 (243B fast), and 0x07 (258B G<=2^10).
    const std::array<unsigned char, 16> sk_seed = {0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67,
                                                   0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98};
    const std::array<unsigned char, 16> pk_seed = {0x55, 0xaa, 0x55, 0xaa, 0x11, 0x22, 0x33, 0x44,
                                                   0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb};
    uint256 bench_msg;
    std::memset(bench_msg.begin(), 0x42, 32);

    const std::array<const wotsc::WotsCProfile*, 4> extra_profiles = {
        &wotsc::PROFILE_WOTSC_259B_FAST,
        &wotsc::PROFILE_WOTSC_196B_OPT,
        &wotsc::PROFILE_WOTSC_243B_FAST,
        &wotsc::PROFILE_WOTSC_258B_G10,
    };
    for (const auto* prof : extra_profiles) {
        const auto pk = wotsc::Keygen(*prof, sk_seed, pk_seed);
        uint32_t ctr = 0;
        const uint32_t max_ctr = (prof->ctr_bytes == 4) ? (1U << 25) : ((prof->ctr_bytes == 3) ? (1U << 24) : 65536U);
        auto sig = wotsc::Sign(*prof, sk_seed, pk_seed, bench_msg, max_ctr, &ctr);
        BOOST_REQUIRE_MESSAGE(sig.has_value(), std::string("Signing failed for ") + prof->id);
        BOOST_CHECK_EQUAL(sig->size(), prof->sig_bytes);
        // Verify positive and 1-bit tamper negative through both VerifyProfile and tagged VerifySignature.
        BOOST_REQUIRE(wotsc::VerifyProfile(*prof, *sig, pk, bench_msg));
        const auto tagged_pk = wotsc::MakeTaggedPubKey(prof->tag, pk);
        BOOST_REQUIRE(wotsc::VerifySignature(*sig, tagged_pk, bench_msg));
        auto bad_sig = *sig;
        bad_sig.back() ^= 0x01;
        BOOST_CHECK(!wotsc::VerifyProfile(*prof, bad_sig, pk, bench_msg));
        BOOST_CHECK(!wotsc::VerifySignature(bad_sig, tagged_pk, bench_msg));
        cases.push_back({prof->id, prof->verif_ops, prof, *sig,
                         std::vector<unsigned char>(pk.begin(), pk.end()), bench_msg});
    }

    constexpr int WARMUP = 20;
    constexpr int ITERS = 200;

    for (const auto& bc : cases) {
        auto verify_once = [&]() -> bool {
            if (bc.explicit_profile != nullptr) {
                return wotsc::VerifyProfile(*bc.explicit_profile, bc.sig, bc.pk, bc.sighash);
            }
            return wotsc::VerifyRawSignature(bc.sig, bc.pk, bc.sighash);
        };
        for (int i = 0; i < WARMUP; ++i) {
            BOOST_REQUIRE(verify_once());
        }
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < ITERS; ++i) {
            BOOST_REQUIRE(verify_once());
        }
        const auto t1 = std::chrono::steady_clock::now();
        const double total_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
        const double us_per_sig = total_us / ITERS;
        const double sigs_per_sec = 1e6 / us_per_sig;
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(2)
            << "BENCH " << bc.label << " (" << bc.sig.size() << " B, " << bc.verif_ops
            << " SHA-256 ops): " << us_per_sig << " us/verify (" << sigs_per_sec << " verif/s)";
        BOOST_TEST_MESSAGE(oss.str());
    }
}

BOOST_AUTO_TEST_SUITE_END()
