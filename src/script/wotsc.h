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
/** Untagged P2MR WOTS+C public key commitment size: pk_seed (16 B) || pk_root (16 B). */
static constexpr size_t WOTSC_PUBKEY_SIZE = 32;
/** Profile-tagged P2MR WOTS+C public key commitment size: profile_tag (1 B) || pk_seed (16 B) || pk_root (16 B). */
static constexpr size_t WOTSC_TAGGED_PUBKEY_SIZE = 33;
/** Stateful XMSS-WOTS+C tree height (q = 2^8 = 256 one-time leaves). */
static constexpr size_t XMSS_Q256_HEIGHT = 8;

/** Explicit 1-byte profile tags for 33-byte profile-tagged public keys in OP_CHECKSIG_WOTSC.
 *  Binding profile_tag inside the TapLeaf public key eliminates all wire-length ambiguity
 *  (e.g., 0x05 196 B vs. 0x01 196 B, 0x06 243 B vs. 0x03 243 B, and 0x07 258 B + 1 B sighash
 *  vs. 0x08 259 B) while preserving 100% backward compatibility for 32-byte untagged keys.
 */
static constexpr uint8_t WOTSC_PROFILE_TAG_196B = 0x01;
static constexpr uint8_t WOTSC_PROFILE_TAG_211B = 0x02;
static constexpr uint8_t WOTSC_PROFILE_TAG_243B_STRICT = 0x03;
static constexpr uint8_t WOTSC_PROFILE_TAG_XMSS_325B = 0x04;
static constexpr uint8_t WOTSC_PROFILE_TAG_196B_OPT = 0x05;
static constexpr uint8_t WOTSC_PROFILE_TAG_243B_FAST = 0x06;
static constexpr uint8_t WOTSC_PROFILE_TAG_258B_G10 = 0x07;
static constexpr uint8_t WOTSC_PROFILE_TAG_259B_FAST = 0x08;

/** Raw wire signature lengths (without optional 1-byte non-default sighash suffix). */
static constexpr size_t WOTSC_196B_SIG_SIZE = 196;
static constexpr size_t WOTSC_211B_SIG_SIZE = 211;
static constexpr size_t WOTSC_243B_SIG_SIZE = 243;
static constexpr size_t WOTSC_258B_G10_SIG_SIZE = 258;
static constexpr size_t WOTSC_259B_FAST_SIG_SIZE = 259;
static constexpr size_t XMSS_Q256_325B_SIG_SIZE = 325;

/** Fixed certified parameter set for a hybrid-radix WOTS+C profile.
 *
 *  Grinding-unit note:
 *  Let W = prod(radices) be the accepted mixed-radix domain size and N = |A_S| the count of
 *  fixed-sum tuples. Under independent uniform draws prior to counter truncation:
 *   - Domain-accepted grinding expectation is W / N.
 *   - Raw single-draw counter-mode XOF grinding expectation is 2^(xof_bits + b_z) / N.
 *  For power-of-two profiles with b_z = 0 (0x02, 0x03, 0x07, 0x08), W = 2^xof_bits so both
 *  quantities are identical. For 0x01/0x04 (b_z = 8), the 8-bit zero prefix adds a 2^8 factor.
 *  For non-power-of-two rejection-sampled profiles 0x05 and 0x06 (2^128 < W < 2^129),
 *  raw single-draw 129-bit XOF grinding is ~2x the domain-accepted W / N budget
 *  (0x05: W/N <= 2^20 vs. raw XOF <= 2^21; 0x06: W/N <= 2^16 vs. raw XOF <= 2^17).
 */
struct WotsCProfile {
    uint8_t tag;         //!< Canonical 1-byte profile tag (0x01..0x08)
    const char* id;
    std::span<const uint32_t> radices;
    size_t xof_bits;     //!< B = bitlen(prod(radices) - 1)
    size_t b_z;          //!< Leading zero bits required in counter-mode XOF slice
    uint32_t target_sum; //!< Fixed digit sum S
    size_t ctr_bytes;    //!< Big-endian counter serialization length (2, 3, or 4 bytes)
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

/** Return true iff tag is a recognized profile tag in {0x01..0x08}. */
bool IsValidProfileTag(uint8_t tag) noexcept;

/** Return true iff pubkey is a valid 32-byte untagged key or 33-byte profile-tagged key. */
bool IsValidPubKey(std::span<const unsigned char> pubkey) noexcept;

/** Build a 33-byte profile-tagged public key: profile_tag || pubkey32. */
std::array<unsigned char, WOTSC_TAGGED_PUBKEY_SIZE> MakeTaggedPubKey(
    uint8_t profile_tag,
    std::span<const unsigned char> pubkey32) noexcept;

/** Return the expected raw wire signature size (without sighash byte) for a profile tag. */
std::optional<size_t> ExpectedRawSigSizeForTag(uint8_t tag) noexcept;

/** Return true iff len is one of the 5 length-dispatched raw signature lengths (32-byte pubkey mode). */
bool IsValidRawSigSize(size_t len) noexcept;

/** Split a Tapscript OP_CHECKSIG_WOTSC signature into raw signature bytes and BIP-341 hash_type
 *  for 32-byte untagged public keys (length-dispatched across {196, 211, 243, 259, 325}).
 *  - Raw lengths {196, 211, 243, 259, 325} imply hash_type = SIGHASH_DEFAULT (0x00).
 *  - Raw length + 1 appends an explicit non-zero BIP-341 hash_type byte.
 */
bool SplitSigAndHashType(std::span<const unsigned char> sig,
                         std::span<const unsigned char>& raw_sig_out,
                         uint8_t& hash_type_out,
                         ScriptError* serror = nullptr) noexcept;

/** Split a Tapscript OP_CHECKSIG_WOTSC signature into raw signature bytes and BIP-341 hash_type
 *  using pubkey to determine either:
 *  - 32-byte untagged pubkey: length-based dispatch over {196, 211, 243, 259, 325}.
 *  - 33-byte tagged pubkey (tag || pk_seed || pk_root): exact length for tag in {0x01..0x08}.
 */
bool SplitSigAndHashType(std::span<const unsigned char> sig,
                         std::span<const unsigned char> pubkey,
                         std::span<const unsigned char>& raw_sig_out,
                         uint8_t& hash_type_out,
                         ScriptError* serror = nullptr) noexcept;

/** Counter-mode SHA-256 XOF digest decoder matching P2MRVerifier.lean and rust_verifier bit-for-bit. */
std::optional<std::vector<uint32_t>> DecodeDigestXOF(const WotsCProfile& profile,
                                                     std::span<const unsigned char> pk_seed,
                                                     std::span<const unsigned char> msg32,
                                                     uint32_t ctr);

/** Verify a raw WOTS+C or stateful XMSS-WOTS+C signature (without sighash byte) against
 *  a 32-byte untagged public key (pk_seed || pk_root) and 32-byte BIP-341 TapSighash.
 *  Dispatches unambiguously by exact raw signature length.
 */
bool VerifyRawSignature(std::span<const unsigned char> raw_sig,
                        std::span<const unsigned char> pubkey32,
                        const uint256& sighash) noexcept;

/** Verify a raw WOTS+C or stateful XMSS-WOTS+C signature (without sighash byte) against
 *  either a 32-byte untagged public key (length-dispatched) or a 33-byte profile-tagged
 *  public key (explicit profile tag dispatch across 0x01..0x08).
 */
bool VerifySignature(std::span<const unsigned char> raw_sig,
                     std::span<const unsigned char> pubkey,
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
