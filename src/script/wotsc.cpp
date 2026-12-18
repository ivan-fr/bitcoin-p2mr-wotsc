// Copyright (c) 2026 Ivan Bešević (Independent Researcher)
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/wotsc.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <script/interpreter.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>

namespace wotsc {

namespace {

constexpr std::array<uint32_t, 12> RADICES_196B = {
    1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024,
};

constexpr std::array<uint32_t, 13> RADICES_211B = {
    1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 512, 512,
};

constexpr std::array<uint32_t, 15> RADICES_243B = {
    1024, 1024, 1024, 1024, 1024, 512, 512, 512, 512, 512, 512, 512, 512, 512, 512,
};

constexpr std::array<uint32_t, 16> RADICES_259B_FAST = {
    256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256,
};

constexpr std::array<uint32_t, 12> RADICES_196B_OPT = {
    1626, 1626, 1626, 1626, 1626, 1626, 1625, 1625, 1625, 1625, 1625, 1625,
};

constexpr std::array<uint32_t, 15> RADICES_243B_FAST = {
    371, 371, 371, 371, 371, 371, 371, 371, 370, 370, 370, 370, 370, 370, 370,
};

constexpr std::array<uint32_t, 16> RADICES_258B_G10 = {
    256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256, 256,
};

/** Fixed 256-bit unsigned integer (8 little-endian uint32_t limbs) for exact zero-allocation XOF decoding. */
struct Uint256Limbs {
    std::array<uint32_t, 8> limbs{};

    static Uint256Limbs FromBE32(const unsigned char block[32]) noexcept
    {
        Uint256Limbs out;
        for (size_t i = 0; i < 8; ++i) {
            out.limbs[7 - i] = ReadBE32(block + 4 * i);
        }
        return out;
    }

    void MaskLowBits(size_t bits) noexcept
    {
        assert(bits <= 256);
        const size_t full = bits / 32;
        const size_t rem = bits % 32;
        size_t zero_from = full;
        if (rem > 0 && full < 8) {
            limbs[full] &= ((uint32_t{1} << rem) - 1);
            zero_from = full + 1;
        }
        for (size_t i = zero_from; i < 8; ++i) {
            limbs[i] = 0;
        }
    }

    bool FitsInBits(size_t bits) const noexcept
    {
        assert(bits <= 256);
        const size_t full = bits / 32;
        const size_t rem = bits % 32;
        size_t check_from = full;
        if (rem > 0 && full < 8) {
            if ((limbs[full] >> rem) != 0) return false;
            check_from = full + 1;
        }
        for (size_t i = check_from; i < 8; ++i) {
            if (limbs[i] != 0) return false;
        }
        return true;
    }

    bool IsZero() const noexcept
    {
        for (uint32_t limb : limbs) {
            if (limb != 0) return false;
        }
        return true;
    }

    static Uint256Limbs FromU32(uint32_t v) noexcept
    {
        Uint256Limbs out;
        out.limbs[0] = v;
        return out;
    }

    void MulU32(uint32_t rhs) noexcept
    {
        uint64_t carry = 0;
        for (size_t i = 0; i < 8; ++i) {
            const uint64_t prod = static_cast<uint64_t>(limbs[i]) * static_cast<uint64_t>(rhs) + carry;
            limbs[i] = static_cast<uint32_t>(prod);
            carry = prod >> 32;
        }
        assert(carry == 0);
    }

    bool IsLt(const Uint256Limbs& other) const noexcept
    {
        for (size_t i = 8; i-- > 0;) {
            if (limbs[i] != other.limbs[i]) {
                return limbs[i] < other.limbs[i];
            }
        }
        return false;
    }

    static Uint256Limbs ProductOfRadices(std::span<const uint32_t> radices) noexcept
    {
        Uint256Limbs prod = FromU32(1);
        for (uint32_t w : radices) {
            prod.MulU32(w);
        }
        return prod;
    }

    uint32_t DivModU32(uint32_t d) noexcept
    {
        assert(d > 0);
        uint64_t rem = 0;
        const uint64_t d64 = d;
        for (size_t i = 8; i-- > 0;) {
            const uint64_t cur = (rem << 32) | static_cast<uint64_t>(limbs[i]);
            limbs[i] = static_cast<uint32_t>(cur / d64);
            rem = cur % d64;
        }
        return static_cast<uint32_t>(rem);
    }
};

/** Single-block (43-byte) SHA-256 chain iteration matching SHA256("WOTSC_F" || pk_seed || u16BE(i) || u16BE(step) || x)[0..16]. */
void ChainIterInPlace(const unsigned char pk_seed[WOTSC_N],
                      uint16_t chain_idx,
                      uint32_t start_step,
                      uint32_t count,
                      unsigned char val[WOTSC_N]) noexcept
{
    // "WOTSC_F" (7) + pk_seed (16) + chain_idx (2) + step (2) + val (16) = 43 bytes (< 56 B, single SHA-256 block).
    unsigned char buf[43];
    static constexpr unsigned char PREFIX[7] = {'W', 'O', 'T', 'S', 'C', '_', 'F'};
    std::memcpy(buf, PREFIX, 7);
    std::memcpy(buf + 7, pk_seed, WOTSC_N);
    WriteBE16(buf + 23, chain_idx);
    std::memcpy(buf + 27, val, WOTSC_N);

    unsigned char digest[CSHA256::OUTPUT_SIZE];
    for (uint32_t offset = 0; offset < count; ++offset) {
        WriteBE16(buf + 25, static_cast<uint16_t>(start_step + offset));
        CSHA256().Write(buf, sizeof(buf)).Finalize(digest);
        std::memcpy(buf + 27, digest, WOTSC_N);
    }
    std::memcpy(val, buf + 27, WOTSC_N);
}

void DeriveSk(const unsigned char sk_seed[WOTSC_N],
              const unsigned char pk_seed[WOTSC_N],
              uint16_t chain_idx,
              unsigned char out[WOTSC_N]) noexcept
{
    // "WOTSC_SK" (8) + sk_seed (16) + pk_seed (16) + chain_idx (2) = 42 bytes
    unsigned char buf[42];
    static constexpr unsigned char PREFIX[8] = {'W', 'O', 'T', 'S', 'C', '_', 'S', 'K'};
    std::memcpy(buf, PREFIX, 8);
    std::memcpy(buf + 8, sk_seed, WOTSC_N);
    std::memcpy(buf + 24, pk_seed, WOTSC_N);
    WriteBE16(buf + 40, chain_idx);

    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(buf, sizeof(buf)).Finalize(digest);
    std::memcpy(out, digest, WOTSC_N);
}

void CompressPk(const unsigned char pk_seed[WOTSC_N],
                const unsigned char* tips,
                size_t num_chains,
                unsigned char out[WOTSC_N]) noexcept
{
    static constexpr unsigned char PREFIX[8] = {'W', 'O', 'T', 'S', 'C', '_', 'P', 'K'};
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(PREFIX, 8)
        .Write(pk_seed, WOTSC_N)
        .Write(tips, num_chains * WOTSC_N)
        .Finalize(digest);
    std::memcpy(out, digest, WOTSC_N);
}

void XmssLeafSkSeed(const unsigned char master_sk[WOTSC_N],
                    const unsigned char pk_seed[WOTSC_N],
                    uint32_t leaf_idx,
                    unsigned char out[WOTSC_N]) noexcept
{
    static constexpr unsigned char PREFIX[12] = {'X', 'M', 'S', 'S', '_', 'L', 'E', 'A', 'F', '_', 'S', 'K'};
    unsigned char idx_be[4];
    WriteBE32(idx_be, leaf_idx);
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(PREFIX, 12)
        .Write(master_sk, WOTSC_N)
        .Write(pk_seed, WOTSC_N)
        .Write(idx_be, 4)
        .Finalize(digest);
    std::memcpy(out, digest, WOTSC_N);
}

void XmssLeafHash(const unsigned char pk_seed[WOTSC_N],
                  uint32_t leaf_idx,
                  const unsigned char wots_root[WOTSC_N],
                  unsigned char out[WOTSC_N]) noexcept
{
    static constexpr unsigned char PREFIX[9] = {'X', 'M', 'S', 'S', '_', 'L', 'E', 'A', 'F'};
    unsigned char idx_be[4];
    WriteBE32(idx_be, leaf_idx);
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(PREFIX, 9)
        .Write(pk_seed, WOTSC_N)
        .Write(idx_be, 4)
        .Write(wots_root, WOTSC_N)
        .Finalize(digest);
    std::memcpy(out, digest, WOTSC_N);
}

void XmssNodeHash(const unsigned char pk_seed[WOTSC_N],
                  uint8_t level,
                  uint32_t pos,
                  const unsigned char left[WOTSC_N],
                  const unsigned char right[WOTSC_N],
                  unsigned char out[WOTSC_N]) noexcept
{
    static constexpr unsigned char PREFIX[9] = {'X', 'M', 'S', 'S', '_', 'N', 'O', 'D', 'E'};
    unsigned char pos_be[4];
    WriteBE32(pos_be, pos);
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(PREFIX, 9)
        .Write(pk_seed, WOTSC_N)
        .Write(&level, 1)
        .Write(pos_be, 4)
        .Write(left, WOTSC_N)
        .Write(right, WOTSC_N)
        .Finalize(digest);
    std::memcpy(out, digest, WOTSC_N);
}

bool DecodeDigestXOFStack(const WotsCProfile& profile,
                          const unsigned char pk_seed[WOTSC_N],
                          const unsigned char msg32[32],
                          uint32_t ctr,
                          uint32_t digits_out[16]) noexcept
{
    const size_t total_bits = profile.xof_bits + profile.b_z;
    assert(total_bits <= 256);
    assert(profile.radices.size() <= 16);

    static constexpr unsigned char PREFIX[9] = {'W', 'O', 'T', 'S', 'C', '_', 'M', 'S', 'G'};
    unsigned char ctr_be[4];
    WriteBE32(ctr_be, ctr);
    const unsigned char block_idx = 0;

    unsigned char block[CSHA256::OUTPUT_SIZE];
    CSHA256()
        .Write(PREFIX, 9)
        .Write(pk_seed, WOTSC_N)
        .Write(msg32, 32)
        .Write(ctr_be, 4)
        .Write(&block_idx, 1)
        .Finalize(block);

    Uint256Limbs raw = Uint256Limbs::FromBE32(block);
    raw.MaskLowBits(total_bits);

    // 1. Check b_z leading zero bits: (raw >> xof_bits) == 0.
    if (!raw.FitsInBits(profile.xof_bits)) {
        return false;
    }

    // 2. Exact rejection sampling onto {0, ..., prod(radices) - 1} for arbitrary hybrid radices.
    const Uint256Limbs w_prod = Uint256Limbs::ProductOfRadices(profile.radices);
    if (!raw.IsLt(w_prod)) {
        return false;
    }

    // 3. Mixed-radix extraction and exact fixed-sum check.
    uint32_t sum = 0;
    const size_t l = profile.radices.size();
    for (size_t i = 0; i < l; ++i) {
        const uint32_t d = raw.DivModU32(profile.radices[i]);
        digits_out[i] = d;
        sum += d;
    }
    if (!raw.IsZero() || sum != profile.target_sum) {
        return false;
    }
    return true;
}

bool ComputeWotsCRootFromRawSig(const WotsCProfile& profile,
                                const unsigned char pk_seed[WOTSC_N],
                                const unsigned char msg32[32],
                                std::span<const unsigned char> raw_sig,
                                unsigned char computed_root[WOTSC_N]) noexcept
{
    if (raw_sig.size() != profile.sig_bytes) return false;

    // Decode big-endian ctr_bytes counter into u32.
    unsigned char ctr_buf[4] = {0, 0, 0, 0};
    std::memcpy(ctr_buf + (4 - profile.ctr_bytes), raw_sig.data(), profile.ctr_bytes);
    const uint32_t ctr = ReadBE32(ctr_buf);

    uint32_t digits[16];
    if (!DecodeDigestXOFStack(profile, pk_seed, msg32, ctr, digits)) {
        return false;
    }

    const size_t l = profile.radices.size();
    unsigned char tips[16 * WOTSC_N];
    size_t off = profile.ctr_bytes;
    for (size_t i = 0; i < l; ++i) {
        unsigned char* tip = tips + i * WOTSC_N;
        std::memcpy(tip, raw_sig.data() + off, WOTSC_N);
        off += WOTSC_N;
        const uint32_t rem = (profile.radices[i] - 1) - digits[i];
        ChainIterInPlace(pk_seed, static_cast<uint16_t>(i), digits[i], rem, tip);
    }

    CompressPk(pk_seed, tips, l, computed_root);
    return true;
}

bool VerifyWotsCProfile(const WotsCProfile& profile,
                        std::span<const unsigned char> raw_sig,
                        std::span<const unsigned char> pubkey32,
                        const uint256& sighash) noexcept
{
    unsigned char computed_root[WOTSC_N];
    if (!ComputeWotsCRootFromRawSig(profile, pubkey32.data(), sighash.data(), raw_sig, computed_root)) {
        return false;
    }
    return std::memcmp(computed_root, pubkey32.data() + WOTSC_N, WOTSC_N) == 0;
}

bool VerifyXmssQ256(std::span<const unsigned char> raw_sig,
                    std::span<const unsigned char> pubkey32,
                    const uint256& sighash) noexcept
{
    if (raw_sig.size() != XMSS_Q256_325B_SIG_SIZE) return false;

    const unsigned char* pk_seed = pubkey32.data();
    const unsigned char* pk_root = pubkey32.data() + WOTSC_N;
    const uint32_t leaf_idx = raw_sig[0];

    unsigned char wots_root[WOTSC_N];
    if (!ComputeWotsCRootFromRawSig(PROFILE_WOTSC_196B, pk_seed, sighash.data(),
                                    raw_sig.subspan(1, WOTSC_196B_SIG_SIZE), wots_root)) {
        return false;
    }

    unsigned char cur[WOTSC_N];
    XmssLeafHash(pk_seed, leaf_idx, wots_root, cur);

    uint32_t idx = leaf_idx;
    for (size_t lvl = 0; lvl < XMSS_Q256_HEIGHT; ++lvl) {
        const unsigned char* sib = raw_sig.data() + 1 + WOTSC_196B_SIG_SIZE + lvl * WOTSC_N;
        const uint8_t level = static_cast<uint8_t>(lvl + 1);
        const uint32_t parent_pos = idx >> 1;
        unsigned char next[WOTSC_N];
        if ((idx & 1U) == 0) {
            XmssNodeHash(pk_seed, level, parent_pos, cur, sib, next);
        } else {
            XmssNodeHash(pk_seed, level, parent_pos, sib, cur, next);
        }
        std::memcpy(cur, next, WOTSC_N);
        idx = parent_pos;
    }

    return std::memcmp(cur, pk_root, WOTSC_N) == 0;
}

} // namespace

// Grinding expectations under independent uniform draws prior to counter truncation:
// - Domain-accepted grinding: W / N (where W = prod(radices), N = |A_S|)
// - Raw single-draw counter-mode XOF grinding: 2^(xof_bits + b_z) / N

// 0x01: W/N = 4,093.26, raw XOF 2^(120+8)/N = 1,047,875.45 <= 2^20
const WotsCProfile PROFILE_WOTSC_196B{
    .tag = WOTSC_PROFILE_TAG_196B,
    .id = "wotsc_128_196B_g20",
    .radices = RADICES_196B,
    .xof_bits = 120,
    .b_z = 8,
    .target_sum = 7135,
    .ctr_bytes = 4,
    .sig_bytes = WOTSC_196B_SIG_SIZE,
    .verif_ops = 5143,
};

// 0x02: W/N = 4,093.07, raw XOF 2^128/N = 4,093.07 <= 2^12 (power-of-two domain, b_z = 0)
const WotsCProfile PROFILE_WOTSC_211B{
    .tag = WOTSC_PROFILE_TAG_211B,
    .id = "wotsc_128_211B_g12",
    .radices = RADICES_211B,
    .xof_bits = 128,
    .b_z = 0,
    .target_sum = 7136,
    .ctr_bytes = 3,
    .sig_bytes = WOTSC_211B_SIG_SIZE,
    .verif_ops = 5141,
};

// 0x03: W/N = 4,093.06, raw XOF 2^140/N = 4,093.06 <= 2^12 (strict antichain, power-of-two domain, b_z = 0)
const WotsCProfile PROFILE_WOTSC_243B{
    .tag = WOTSC_PROFILE_TAG_243B_STRICT,
    .id = "wotsc_128_strict_243B_g12",
    .radices = RADICES_243B,
    .xof_bits = 140,
    .b_z = 0,
    .target_sum = 6084,
    .ctr_bytes = 3,
    .sig_bytes = WOTSC_243B_SIG_SIZE,
    .verif_ops = 4143,
};

// 0x08: W/N = 4,079.75, raw XOF 2^128/N = 4,079.75 <= 2^12 (power-of-two domain, b_z = 0)
const WotsCProfile PROFILE_WOTSC_259B_FAST{
    .tag = WOTSC_PROFILE_TAG_259B_FAST,
    .id = "wotsc_128_fast_259B_g12",
    .radices = RADICES_259B_FAST,
    .xof_bits = 128,
    .b_z = 0,
    .target_sum = 2589,
    .ctr_bytes = 3,
    .sig_bytes = WOTSC_259B_FAST_SIG_SIZE,
    .verif_ops = 1493,
};

// 0x05: 2^128 < W < 2^129 (rejection-sampled non-power-of-two domain, b_z = 0)
//       Domain-accepted W/N = 1,047,952.75 <= 2^20; raw single-draw 129-bit XOF 2^129/N = 2,095,886.23 <= 2^21.
const WotsCProfile PROFILE_WOTSC_196B_OPT{
    .tag = WOTSC_PROFILE_TAG_196B_OPT,
    .id = "wotsc_128_opt_196B_g20",
    .radices = RADICES_196B_OPT,
    .xof_bits = 129,
    .b_z = 0,
    .target_sum = 15033,
    .ctr_bytes = 4,
    .sig_bytes = WOTSC_196B_SIG_SIZE,
    .verif_ops = 4463,
};

// 0x06: 2^128 < W < 2^129 (rejection-sampled non-power-of-two domain, b_z = 0)
//       Domain-accepted W/N = 65,419.05 <= 2^16; raw single-draw 129-bit XOF 2^129/N = 130,668.33 <= 2^17.
const WotsCProfile PROFILE_WOTSC_243B_FAST{
    .tag = WOTSC_PROFILE_TAG_243B_FAST,
    .id = "wotsc_128_fast_243B_g16",
    .radices = RADICES_243B_FAST,
    .xof_bits = 129,
    .b_z = 0,
    .target_sum = 3953,
    .ctr_bytes = 3,
    .sig_bytes = WOTSC_243B_SIG_SIZE,
    .verif_ops = 1592,
};

// 0x07: W/N = 1,023.25, raw XOF 2^128/N = 1,023.25 <= 2^10 (power-of-two domain, b_z = 0)
const WotsCProfile PROFILE_WOTSC_258B_G10{
    .tag = WOTSC_PROFILE_TAG_258B_G10,
    .id = "wotsc_128_fast_258B_g10",
    .radices = RADICES_258B_G10,
    .xof_bits = 128,
    .b_z = 0,
    .target_sum = 2278,
    .ctr_bytes = 2,
    .sig_bytes = WOTSC_258B_G10_SIG_SIZE,
    .verif_ops = 1804,
};

bool IsValidProfileTag(uint8_t tag) noexcept
{
    return tag >= WOTSC_PROFILE_TAG_196B && tag <= WOTSC_PROFILE_TAG_259B_FAST;
}

bool IsValidPubKey(std::span<const unsigned char> pubkey) noexcept
{
    if (pubkey.size() == WOTSC_PUBKEY_SIZE) {
        return true;
    }
    if (pubkey.size() == WOTSC_TAGGED_PUBKEY_SIZE) {
        return IsValidProfileTag(pubkey[0]);
    }
    return false;
}

std::array<unsigned char, WOTSC_TAGGED_PUBKEY_SIZE> MakeTaggedPubKey(
    uint8_t profile_tag,
    std::span<const unsigned char> pubkey32) noexcept
{
    assert(IsValidProfileTag(profile_tag));
    assert(pubkey32.size() == WOTSC_PUBKEY_SIZE);
    std::array<unsigned char, WOTSC_TAGGED_PUBKEY_SIZE> out{};
    out[0] = profile_tag;
    std::memcpy(out.data() + 1, pubkey32.data(), WOTSC_PUBKEY_SIZE);
    return out;
}

std::optional<size_t> ExpectedRawSigSizeForTag(uint8_t tag) noexcept
{
    switch (tag) {
    case WOTSC_PROFILE_TAG_196B:
    case WOTSC_PROFILE_TAG_196B_OPT:
        return WOTSC_196B_SIG_SIZE;
    case WOTSC_PROFILE_TAG_211B:
        return WOTSC_211B_SIG_SIZE;
    case WOTSC_PROFILE_TAG_243B_STRICT:
    case WOTSC_PROFILE_TAG_243B_FAST:
        return WOTSC_243B_SIG_SIZE;
    case WOTSC_PROFILE_TAG_XMSS_325B:
        return XMSS_Q256_325B_SIG_SIZE;
    case WOTSC_PROFILE_TAG_258B_G10:
        return WOTSC_258B_G10_SIG_SIZE;
    case WOTSC_PROFILE_TAG_259B_FAST:
        return WOTSC_259B_FAST_SIG_SIZE;
    default:
        return std::nullopt;
    }
}

bool IsValidRawSigSize(size_t len) noexcept
{
    return len == WOTSC_196B_SIG_SIZE ||
           len == WOTSC_211B_SIG_SIZE ||
           len == WOTSC_243B_SIG_SIZE ||
           len == WOTSC_259B_FAST_SIG_SIZE ||
           len == XMSS_Q256_325B_SIG_SIZE;
}

bool SplitSigAndHashType(std::span<const unsigned char> sig,
                         std::span<const unsigned char>& raw_sig_out,
                         uint8_t& hash_type_out,
                         ScriptError* serror) noexcept
{
    if (IsValidRawSigSize(sig.size())) {
        raw_sig_out = sig;
        hash_type_out = SIGHASH_DEFAULT;
        return true;
    }
    if (!sig.empty() && IsValidRawSigSize(sig.size() - 1)) {
        const uint8_t ht = sig.back();
        if (ht == SIGHASH_DEFAULT) {
            if (serror) *serror = SCRIPT_ERR_WOTSC_SIG_HASHTYPE;
            return false;
        }
        raw_sig_out = sig.subspan(0, sig.size() - 1);
        hash_type_out = ht;
        return true;
    }
    if (serror) *serror = SCRIPT_ERR_WOTSC_SIG_SIZE;
    return false;
}

bool SplitSigAndHashType(std::span<const unsigned char> sig,
                         std::span<const unsigned char> pubkey,
                         std::span<const unsigned char>& raw_sig_out,
                         uint8_t& hash_type_out,
                         ScriptError* serror) noexcept
{
    if (pubkey.size() == WOTSC_PUBKEY_SIZE) {
        return SplitSigAndHashType(sig, raw_sig_out, hash_type_out, serror);
    }
    if (pubkey.size() == WOTSC_TAGGED_PUBKEY_SIZE) {
        const auto expected = ExpectedRawSigSizeForTag(pubkey[0]);
        if (!expected) {
            if (serror) *serror = SCRIPT_ERR_PUBKEYTYPE;
            return false;
        }
        if (sig.size() == *expected) {
            raw_sig_out = sig;
            hash_type_out = SIGHASH_DEFAULT;
            return true;
        }
        if (sig.size() == *expected + 1) {
            const uint8_t ht = sig.back();
            if (ht == SIGHASH_DEFAULT) {
                if (serror) *serror = SCRIPT_ERR_WOTSC_SIG_HASHTYPE;
                return false;
            }
            raw_sig_out = sig.subspan(0, *expected);
            hash_type_out = ht;
            return true;
        }
        if (serror) *serror = SCRIPT_ERR_WOTSC_SIG_SIZE;
        return false;
    }
    if (serror) *serror = SCRIPT_ERR_PUBKEYTYPE;
    return false;
}

std::optional<std::vector<uint32_t>> DecodeDigestXOF(const WotsCProfile& profile,
                                                     std::span<const unsigned char> pk_seed,
                                                     std::span<const unsigned char> msg32,
                                                     uint32_t ctr)
{
    if (pk_seed.size() != WOTSC_N || msg32.size() != 32) return std::nullopt;
    uint32_t digits[16];
    if (!DecodeDigestXOFStack(profile, pk_seed.data(), msg32.data(), ctr, digits)) {
        return std::nullopt;
    }
    return std::vector<uint32_t>(digits, digits + profile.radices.size());
}

bool VerifyProfile(const WotsCProfile& profile,
                   std::span<const unsigned char> raw_sig,
                   std::span<const unsigned char> pubkey32,
                   const uint256& sighash) noexcept
{
    if (pubkey32.size() != WOTSC_PUBKEY_SIZE) return false;
    return VerifyWotsCProfile(profile, raw_sig, pubkey32, sighash);
}

bool VerifyRawSignature(std::span<const unsigned char> raw_sig,
                        std::span<const unsigned char> pubkey32,
                        const uint256& sighash) noexcept
{
    if (pubkey32.size() != WOTSC_PUBKEY_SIZE) return false;
    switch (raw_sig.size()) {
    case WOTSC_196B_SIG_SIZE:
        return VerifyWotsCProfile(PROFILE_WOTSC_196B, raw_sig, pubkey32, sighash);
    case WOTSC_211B_SIG_SIZE:
        return VerifyWotsCProfile(PROFILE_WOTSC_211B, raw_sig, pubkey32, sighash);
    case WOTSC_243B_SIG_SIZE:
        return VerifyWotsCProfile(PROFILE_WOTSC_243B, raw_sig, pubkey32, sighash);
    case WOTSC_259B_FAST_SIG_SIZE:
        return VerifyWotsCProfile(PROFILE_WOTSC_259B_FAST, raw_sig, pubkey32, sighash);
    case XMSS_Q256_325B_SIG_SIZE:
        return VerifyXmssQ256(raw_sig, pubkey32, sighash);
    default:
        return false;
    }
}

bool VerifySignature(std::span<const unsigned char> raw_sig,
                     std::span<const unsigned char> pubkey,
                     const uint256& sighash) noexcept
{
    if (pubkey.size() == WOTSC_PUBKEY_SIZE) {
        return VerifyRawSignature(raw_sig, pubkey, sighash);
    }
    if (pubkey.size() != WOTSC_TAGGED_PUBKEY_SIZE) {
        return false;
    }
    const uint8_t tag = pubkey[0];
    const auto pk32 = pubkey.subspan(1, WOTSC_PUBKEY_SIZE);
    switch (tag) {
    case WOTSC_PROFILE_TAG_196B:
        return VerifyWotsCProfile(PROFILE_WOTSC_196B, raw_sig, pk32, sighash);
    case WOTSC_PROFILE_TAG_211B:
        return VerifyWotsCProfile(PROFILE_WOTSC_211B, raw_sig, pk32, sighash);
    case WOTSC_PROFILE_TAG_243B_STRICT:
        return VerifyWotsCProfile(PROFILE_WOTSC_243B, raw_sig, pk32, sighash);
    case WOTSC_PROFILE_TAG_XMSS_325B:
        return VerifyXmssQ256(raw_sig, pk32, sighash);
    case WOTSC_PROFILE_TAG_196B_OPT:
        return VerifyWotsCProfile(PROFILE_WOTSC_196B_OPT, raw_sig, pk32, sighash);
    case WOTSC_PROFILE_TAG_243B_FAST:
        return VerifyWotsCProfile(PROFILE_WOTSC_243B_FAST, raw_sig, pk32, sighash);
    case WOTSC_PROFILE_TAG_258B_G10:
        return VerifyWotsCProfile(PROFILE_WOTSC_258B_G10, raw_sig, pk32, sighash);
    case WOTSC_PROFILE_TAG_259B_FAST:
        return VerifyWotsCProfile(PROFILE_WOTSC_259B_FAST, raw_sig, pk32, sighash);
    default:
        return false;
    }
}

std::array<unsigned char, WOTSC_PUBKEY_SIZE> Keygen(const WotsCProfile& profile,
                                                    std::span<const unsigned char> sk_seed16,
                                                    std::span<const unsigned char> pk_seed16)
{
    assert(sk_seed16.size() == WOTSC_N);
    assert(pk_seed16.size() == WOTSC_N);
    const size_t l = profile.radices.size();
    unsigned char tips[16 * WOTSC_N];
    for (size_t i = 0; i < l; ++i) {
        unsigned char* tip = tips + i * WOTSC_N;
        DeriveSk(sk_seed16.data(), pk_seed16.data(), static_cast<uint16_t>(i), tip);
        ChainIterInPlace(pk_seed16.data(), static_cast<uint16_t>(i), 0, profile.radices[i] - 1, tip);
    }
    std::array<unsigned char, WOTSC_PUBKEY_SIZE> pubkey{};
    std::memcpy(pubkey.data(), pk_seed16.data(), WOTSC_N);
    CompressPk(pk_seed16.data(), tips, l, pubkey.data() + WOTSC_N);
    return pubkey;
}

std::optional<std::vector<unsigned char>> Sign(const WotsCProfile& profile,
                                               std::span<const unsigned char> sk_seed16,
                                               std::span<const unsigned char> pk_seed16,
                                               const uint256& sighash,
                                               uint32_t max_ctr,
                                               uint32_t* ctr_out)
{
    assert(sk_seed16.size() == WOTSC_N);
    assert(pk_seed16.size() == WOTSC_N);
    assert(profile.ctr_bytes >= 1 && profile.ctr_bytes <= 4);

    const uint64_t ctr_cap = (profile.ctr_bytes == 4) ? (uint64_t{1} << 32) : (uint64_t{1} << (8 * profile.ctr_bytes));
    const uint64_t ctr_limit = std::min<uint64_t>(max_ctr, ctr_cap);

    uint32_t digits[16];
    for (uint64_t ctr64 = 0; ctr64 < ctr_limit; ++ctr64) {
        const uint32_t ctr = static_cast<uint32_t>(ctr64);
        if (!DecodeDigestXOFStack(profile, pk_seed16.data(), sighash.data(), ctr, digits)) {
            continue;
        }
        std::vector<unsigned char> sig(profile.sig_bytes);
        unsigned char ctr_be[4];
        WriteBE32(ctr_be, ctr);
        std::memcpy(sig.data(), ctr_be + (4 - profile.ctr_bytes), profile.ctr_bytes);
        size_t off = profile.ctr_bytes;
        for (size_t i = 0; i < profile.radices.size(); ++i) {
            unsigned char* elem = sig.data() + off;
            DeriveSk(sk_seed16.data(), pk_seed16.data(), static_cast<uint16_t>(i), elem);
            ChainIterInPlace(pk_seed16.data(), static_cast<uint16_t>(i), 0, digits[i], elem);
            off += WOTSC_N;
        }
        if (ctr_out) *ctr_out = ctr;
        return sig;
    }
    return std::nullopt;
}

std::pair<std::array<unsigned char, WOTSC_PUBKEY_SIZE>, std::vector<std::array<unsigned char, WOTSC_N>>>
XmssKeygenQ256(std::span<const unsigned char> master_sk16,
               std::span<const unsigned char> pk_seed16)
{
    assert(master_sk16.size() == WOTSC_N);
    assert(pk_seed16.size() == WOTSC_N);
    constexpr size_t NUM_LEAVES = size_t{1} << XMSS_Q256_HEIGHT;
    std::vector<std::array<unsigned char, WOTSC_N>> leaves(NUM_LEAVES);

    for (size_t idx = 0; idx < NUM_LEAVES; ++idx) {
        unsigned char leaf_sk[WOTSC_N];
        XmssLeafSkSeed(master_sk16.data(), pk_seed16.data(), static_cast<uint32_t>(idx), leaf_sk);
        const auto leaf_pk = Keygen(PROFILE_WOTSC_196B, leaf_sk, pk_seed16);
        XmssLeafHash(pk_seed16.data(), static_cast<uint32_t>(idx), leaf_pk.data() + WOTSC_N, leaves[idx].data());
    }

    auto level_nodes = leaves;
    for (size_t lvl = 1; lvl <= XMSS_Q256_HEIGHT; ++lvl) {
        std::vector<std::array<unsigned char, WOTSC_N>> next(level_nodes.size() / 2);
        for (size_t pos = 0; pos < next.size(); ++pos) {
            XmssNodeHash(pk_seed16.data(), static_cast<uint8_t>(lvl), static_cast<uint32_t>(pos),
                         level_nodes[2 * pos].data(), level_nodes[2 * pos + 1].data(), next[pos].data());
        }
        level_nodes = std::move(next);
    }

    std::array<unsigned char, WOTSC_PUBKEY_SIZE> pubkey{};
    std::memcpy(pubkey.data(), pk_seed16.data(), WOTSC_N);
    std::memcpy(pubkey.data() + WOTSC_N, level_nodes[0].data(), WOTSC_N);
    return {pubkey, std::move(leaves)};
}

std::optional<std::vector<unsigned char>> XmssSignQ256(
    std::span<const unsigned char> master_sk16,
    std::span<const unsigned char> pk_seed16,
    uint8_t leaf_idx,
    const std::vector<std::array<unsigned char, WOTSC_N>>& leaves_level0,
    const uint256& sighash,
    uint32_t max_ctr)
{
    constexpr size_t NUM_LEAVES = size_t{1} << XMSS_Q256_HEIGHT;
    if (leaves_level0.size() != NUM_LEAVES) return std::nullopt;

    unsigned char leaf_sk[WOTSC_N];
    XmssLeafSkSeed(master_sk16.data(), pk_seed16.data(), leaf_idx, leaf_sk);
    const auto wots_sig = Sign(PROFILE_WOTSC_196B, leaf_sk, pk_seed16, sighash, max_ctr);
    if (!wots_sig) return std::nullopt;

    std::vector<unsigned char> out;
    out.reserve(XMSS_Q256_325B_SIG_SIZE);
    out.push_back(leaf_idx);
    out.insert(out.end(), wots_sig->begin(), wots_sig->end());

    auto level_nodes = leaves_level0;
    size_t idx = leaf_idx;
    for (size_t lvl = 1; lvl <= XMSS_Q256_HEIGHT; ++lvl) {
        const auto& sib = level_nodes[idx ^ 1U];
        out.insert(out.end(), sib.begin(), sib.end());
        std::vector<std::array<unsigned char, WOTSC_N>> next(level_nodes.size() / 2);
        for (size_t pos = 0; pos < next.size(); ++pos) {
            XmssNodeHash(pk_seed16.data(), static_cast<uint8_t>(lvl), static_cast<uint32_t>(pos),
                         level_nodes[2 * pos].data(), level_nodes[2 * pos + 1].data(), next[pos].data());
        }
        level_nodes = std::move(next);
        idx >>= 1;
    }
    return out;
}

} // namespace wotsc
