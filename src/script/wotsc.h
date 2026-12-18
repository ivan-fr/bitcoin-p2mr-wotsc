// Copyright (c) 2026 Ivan Bešević (Independent Researcher)
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_WOTSC_H
#define BITCOIN_SCRIPT_WOTSC_H

#include <script/script_error.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace wotsc {

/** Security parameter n = 16 bytes (128-bit classical / 64-bit Grover preimage). */
static constexpr size_t WOTSC_N = 16;
/** P2MR WOTS+C public key commitment size: pk_seed (16 B) || pk_root (16 B). */
static constexpr size_t WOTSC_PUBKEY_SIZE = 32;
/** Stateful XMSS-WOTS+C tree height (q = 2^8 = 256 one-time leaves). */
static constexpr size_t XMSS_Q256_HEIGHT = 8;

/** Raw wire signature lengths (without optional 1-byte non-default sighash suffix). */
static constexpr size_t WOTSC_196B_SIG_SIZE = 196;
static constexpr size_t WOTSC_211B_SIG_SIZE = 211;
static constexpr size_t WOTSC_243B_SIG_SIZE = 243;
static constexpr size_t WOTSC_259B_FAST_SIG_SIZE = 259;
static constexpr size_t XMSS_Q256_325B_SIG_SIZE = 325;

/** Fixed certified parameter set for a hybrid-radix WOTS+C profile. */
struct WotsCProfile {
    const char* id;
    std::span<const uint32_t> radices;
    size_t xof_bits;     //!< B = bitlen(prod(radices) - 1)
    size_t b_z;          //!< Leading zero bits required in counter-mode XOF slice
    uint32_t target_sum; //!< Fixed digit sum S
    size_t ctr_bytes;    //!< Big-endian counter serialization length (3 or 4 bytes)
    size_t sig_bytes;    //!< Exact wire signature length (ctr_bytes + l * 16)
    uint32_t verif_ops;  //!< Constant SHA-256 calls per valid verification
};

extern const WotsCProfile PROFILE_WOTSC_196B;
extern const WotsCProfile PROFILE_WOTSC_211B;
extern const WotsCProfile PROFILE_WOTSC_243B;
extern const WotsCProfile PROFILE_WOTSC_259B_FAST;
extern const WotsCProfile PROFILE_WOTSC_196B_OPT;
extern const WotsCProfile PROFILE_WOTSC_243B_FAST;
extern const WotsCProfile PROFILE_WOTSC_258B_G10;

/** Return true iff len is one of the 5 certified raw signature lengths. */
bool IsValidRawSigSize(size_t len) noexcept;

/** Split a Tapscript OP_CHECKSIG_WOTSC signature into raw signature bytes and BIP-341 hash_type.
 *  - Raw lengths {196, 211, 243, 259, 325} imply hash_type = SIGHASH_DEFAULT (0x00).
 *  - Raw length + 1 appends an explicit non-zero BIP-341 hash_type byte.
 */
bool SplitSigAndHashType(std::span<const unsigned char> sig,
                         std::span<const unsigned char>& raw_sig_out,
                         uint8_t& hash_type_out,
                         ScriptError* serror = nullptr) noexcept;

/** Counter-mode SHA-256 XOF digest decoder matching P2MRVerifier.lean and rust_verifier bit-for-bit. */
std::optional<std::vector<uint32_t>> DecodeDigestXOF(const WotsCProfile& profile,
                                                     std::span<const unsigned char> pk_seed,
                                                     std::span<const unsigned char> msg32,
                                                     uint32_t ctr);

/** Verify a raw WOTS+C or stateful XMSS-WOTS+C signature (without sighash byte) against
 *  a 32-byte public key (pk_seed || pk_root) and 32-byte BIP-341 TapSighash.
 *  Dispatches unambiguously by exact raw signature length.
 */
bool VerifyRawSignature(std::span<const unsigned char> raw_sig,
                        std::span<const unsigned char> pubkey32,
                        const uint256& sighash) noexcept;

/** Verify a raw WOTS+C signature against an explicit certified profile (supports both
 *  power-of-two and consecutive non-power-of-two hybrid radices via exact rejection sampling).
 */
bool VerifyProfile(const WotsCProfile& profile,
                   std::span<const unsigned char> raw_sig,
                   std::span<const unsigned char> pubkey32,
                   const uint256& sighash) noexcept;

/** Deterministic keygen for a single-use WOTS+C profile; returns 32-byte pk_seed || pk_root. */
std::array<unsigned char, WOTSC_PUBKEY_SIZE> Keygen(const WotsCProfile& profile,
                                                    std::span<const unsigned char> sk_seed16,
                                                    std::span<const unsigned char> pk_seed16);

/** Deterministic signer for a single-use WOTS+C profile; returns raw wire signature bytes. */
std::optional<std::vector<unsigned char>> Sign(const WotsCProfile& profile,
                                               std::span<const unsigned char> sk_seed16,
                                               std::span<const unsigned char> pk_seed16,
                                               const uint256& sighash,
                                               uint32_t max_ctr = (1U << 24),
                                               uint32_t* ctr_out = nullptr);

/** Deterministic keygen for stateful XMSS-WOTS+C (h = 8, q = 256); returns 32-byte pubkey and 256 level-0 leaves. */
std::pair<std::array<unsigned char, WOTSC_PUBKEY_SIZE>, std::vector<std::array<unsigned char, WOTSC_N>>>
XmssKeygenQ256(std::span<const unsigned char> master_sk16,
               std::span<const unsigned char> pk_seed16);

/** Deterministic signer for leaf_idx in [0, 255] of stateful XMSS-WOTS+C; returns 325-byte raw wire signature. */
std::optional<std::vector<unsigned char>> XmssSignQ256(
    std::span<const unsigned char> master_sk16,
    std::span<const unsigned char> pk_seed16,
    uint8_t leaf_idx,
    const std::vector<std::array<unsigned char, WOTSC_N>>& leaves_level0,
    const uint256& sighash,
    uint32_t max_ctr = (1U << 24));

} // namespace wotsc

#endif // BITCOIN_SCRIPT_WOTSC_H
