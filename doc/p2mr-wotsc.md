# Experimental BIP-360 P2MR (`OP_2`) + `OP_CHECKSIG_WOTSC` (`0xbc`) Branch

**Author:** Ivan Bešević (Independent Researcher)  
**Base:** Bitcoin Core `v30.5` (`p2mr-wotsc` branch)  
**Formal Specification & Lean 4 Proof Suite:** [`crypto-bitcoin-pq-sigs-lean4` (`v1.6.5`)](https://github.com/ivan-fr/crypto-bitcoin-pq-sigs-lean4)

> **Experimental Research Prototype:** This branch is a consensus-research implementation active by default on `regtest` (and configurable via `-vbparams=p2mr_wotsc:...` on `signet`/`testnet`). It is **not** intended for mainnet deployment.

---

## Overview

This branch implements:

1. **BIP-360 v0.13.0 Pay-to-Merkle-Root (`P2MR`, witness version 2, `OP_2 <32B root>`, Bech32m `bc1z` / `bcrt1z`):**
   - Script-path-only SegWit v2 outputs with **no key-path spend** (eliminating long-exposure quantum key harvesting), following official draft BIP-360 v0.13.0 (`bitcoin/bips/blob/master/bip-0360.mediawiki`, Dec. 4, 2026).
   - Control block layout: `1 byte (leaf_version | 0x01) || 32 * m` Merkle sibling bytes (`0 <= m <= 128`, mandatory LSB `(control[0] & 1) == 1`, i.e., `0xc1` for Tapscript `leaf_version = control[0] & 0xfe = 0xc0`, no 32-byte internal key, depth-zero scripts executed normally).
   - Official BIP-341/BIP-342 tagged hashes (`TapLeaf`, `TapBranch`, `TapSighash`).
   - *Experimental policy extension beyond BIP-360:* mempool standardness (`AreInputsStandard` / `IsWitnessStandard`) permits P2MR leaf-version `0xc0` witness stack items up to `MAX_SCRIPT_ELEMENT_SIZE` (`520 B`) rather than BIP-342 Tapscript's 80-byte relay policy when `DEPLOYMENT_P2MR_WOTSC` is active.

2. **Experimental Extension — `OP_CHECKSIG_WOTSC` (`0xbc`, redefining Tapscript `OP_SUCCESS188` under leaf version `0xc0`, outside BIP-360 itself):**
   - Zero-external-dependency C++20 verifier (`src/script/wotsc.{h,cpp}`) using Bitcoin Core's native hardware-accelerated `CSHA256` directly.
   - Exact counter-mode `SHA-256` XOF mixed-radix decoder (including exact non-power-of-two rejection sampling `raw < prod(radices)`) matching the formal `crypto-bitcoin-pq-sigs-lean4` `v1.6.5` Lean 4 specification (`P2MRVerifier.lean`, `WotsCExactDP.lean`, `StarsAndBarsBound.lean`) and Rust/C99/Python reference verifiers bit-for-bit (including both 32-byte untagged and 33-byte profile-tagged public keys across all 8 profiles `0x01`–`0x08`).
   - BIP-342 validation-weight (`sigop`) budget deduction (`VALIDATION_WEIGHT_PER_SIGOP_PASSED = 50`) enforced in consensus on every non-empty signature check.
   - **Unambiguous, deterministic dispatch across all 8 certified 128-bit classical / 64-bit Grover profiles** (`0x01`–`0x08`, all `<= 325 B < 520 B`, supporting both default `SIGHASH_DEFAULT` and explicit 1-byte non-default BIP-341 sighash suffixes):
     - **32-byte untagged public keys (`pk_seed (16 B) || pk_root (16 B)`):** backward-compatible length-based dispatch across the five pairwise-distinct primary lengths (`196 B` -> `0x01`, `211 B` -> `0x02`, `243 B` -> `0x03`, `259 B` -> `0x08`, `325 B` -> `0x04`).
     - **33-byte profile-tagged public keys (`profile_tag (1 B) || pk_seed (16 B) || pk_root (16 B)`):** explicit tag dispatch over `profile_tag ∈ {0x01..0x08}`, wiring `0x05` (`196 B` opt), `0x06` (`243 B` fast), and `0x07` (`258 B` low-grinding) — as well as explicit domain-separated pinning of `0x01`–`0x04` and `0x08` — directly into `OP_CHECKSIG_WOTSC` with zero wire-length ambiguity (including explicit `+1 B` sighash suffixes) and only `+1 WU` (`+0.25 vB`) witness overhead. Invalid pubkey lengths (`!= 32, 33`) or unknown tags fail with `SCRIPT_ERR_PUBKEYTYPE`.

---

## Certified Profiles, Grinding Units & Live `bitcoind` Measurements

> **Grinding-Unit Convention (Domain-Accepted `W / N` vs. Raw Single-Draw XOF `2^(B + b_z) / N`):**  
> Let $W = \prod_i w_i$ denote the accepted mixed-radix domain size and $N = |A_S|$ the exact count of valid fixed-sum digit tuples. The table below reports **both** theoretical expectations under independent uniform draws prior to counter truncation:
> - **Domain-accepted grinding (`W / N`):** expected trials given a uniform draw already inside the accepted domain $\{0, \dots, W - 1\}$.
> - **Raw single-draw XOF grinding (`2^(B + b_z) / N`):** expected counter-mode `SHA-256` XOF evaluations per signature, accounting for both any leading-zero prefix (`b_z` bits) and non-power-of-two rejection (`raw < W`).
>
> For power-of-two profiles with `b_z = 0` (`0x02`, `0x03`, `0x07`, `0x08`), $W = 2^B$ so `W / N == 2^(B + b_z) / N`. For `0x01` and `0x04` (`b_z = 8`), the 8-bit zero prefix multiplies `W / N` by `2^8 = 256`. For the non-power-of-two stars-and-bars profiles **`0x05`** and **`0x06`** ($2^{128} < W < 2^{129}$), single-draw 129-bit XOF rejection has acceptance rate $W / 2^{129} \approx 0.50$, so raw XOF grinding is $\approx 2\times$ the domain-accepted ratio (`0x05`: $W/N \le 2^{20}$ vs. raw XOF $\le 2^{21}$; `0x06`: $W/N \le 2^{16}$ vs. raw XOF $\le 2^{17}$).

### Primary Length-Dispatched Profiles (32 B Untagged or 33 B Tagged PubKey)

| Profile ID (Tag) | Mode | Radices | `B` / `b_z` | Fixed Sum `S` | Domain `W / N` | Raw XOF `2^(B+b_z) / N` | Sig (B) | Exact `SHA-256` Calls | Live `bitcoind` 1-in 2-out (`m=0` / `m=1`, 32 B pk) | C++ Verify Latency (ARM64 SHA-NI) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `wotsc_128_196B_g20` (`0x01`) | 1-time UTXO | `1024×12` | `120 / 8` | `7,135` | `4,093.26` | `1,047,875.45` (`<= 2^20`) | **196** | `5,143` | **785 WU (197 vB)** / **817 WU (205 vB)** | `153.5 µs` (`6,513/s`) |
| `wotsc_128_211B_g12` (`0x02`) | 1-time Hybrid | `1024×11 + 512×2` | `128 / 0` | `7,136` | `4,093.07` | `4,093.07` (`<= 2^12`) | **211** | `5,141` | `800 WU (200 vB)` / **832 WU (208 vB)** | `152.9 µs` (`6,540/s`) |
| `wotsc_128_strict_243B_g12` (`0x03`) | 1-time Strict Antichain | `1024×5 + 512×10` | `140 / 0` | `6,084` | `4,093.06` | `4,093.06` (`<= 2^12`) | **243** | `4,143` | `832 WU (208 vB)` / **864 WU (216 vB)** | `123.2 µs` (`8,117/s`) |
| `xmss_wotsc_128_q256_325B` (`0x04`) | Stateful XMSS (`q=256`, `h=8`) | `1024×12` + 8-lvl tree | `120 / 8` | `7,135` | `4,093.26` | `1,047,875.45` (`<= 2^20`) | **325** | `5,151` | `916 WU (229 vB)` / **948 WU (237 vB)** | `152.6 µs` (`6,555/s`) |
| `wotsc_128_fast_259B_g12` (`0x08`) | 1-time Fast-Verify | `256×16` | `128 / 0` | `2,589` | `4,079.75` | `4,079.75` (`<= 2^12`) | **259** | **1,493** | **850 WU (213 vB)** / **882 WU (221 vB)** | **46.1 µs** (**21,717/s**) |

### Stars-and-Bars Near-Optimal & Low-Grinding Profiles (33 B Tagged PubKey in `OP_CHECKSIG_WOTSC`)

Wired directly into live `OP_CHECKSIG_WOTSC` script validation (`VerifyScript` and `bitcoind -regtest`) via 33-byte profile-tagged public keys (`profile_tag || pk_seed || pk_root`):

| Profile ID (Tag) | Mode | Radices | `B` / `b_z` | Fixed Sum `S` | Domain `W / N` | Raw XOF `2^(B+b_z) / N` | Sig (B) | Exact `SHA-256` Calls | Live `bitcoind` 1-in 2-out (`m=0`, 33 B tagged pk) | C++ Verify Latency (ARM64 SHA-NI) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `wotsc_128_opt_196B_g20` (`0x05`) | 1-time Near-Optimal | `1626×6 + 1625×6` | `129 / 0` | `15,033` | `1,047,952.75` (`<= 2^20`) | `2,095,886.23` (`<= 2^21`) | **196** | `4,463` | **786 WU (197 vB)** | `136.7 µs` (`7,315/s`) |
| `wotsc_128_fast_243B_g16` (`0x06`) | 1-time Fast-Verify Hybrid | `371×8 + 370×7` | `129 / 0` | `3,953` | `65,419.05` (`<= 2^16`) | `130,668.33` (`<= 2^17`) | **243** | **1,592** | **833 WU (209 vB)** | **48.3 µs** (**20,719/s**) |
| `wotsc_128_fast_258B_g10` (`0x07`) | 1-time Low-Grind Fast-Verify | `256×16` | `128 / 0` | `2,278` | `1,023.25` (`<= 2^10`) | `1,023.25` (`<= 2^10`) | **258** | `1,804` | **850 WU (213 vB)** | `55.6 µs` (`17,992/s`) |

*Note on `crypto-bitcoin-pq-sigs-lean4` `v1.6.5` formalization scope (`265/265` audited public theorems):* `v1.6.5` formally certifies the exact DP counting specification, universal inclusion-exclusion-to-DP equivalence (`ieCountHybrid_eq_dpCount`), end-to-end `FORS+C` rational soundness (`certifyForsC_sound`), universal stars-and-bars verification-cost lower bound (sharp relaxed binomial threshold `V_SB = 4,426` at `l = 12`, `G <= 2^20`, not claimed attained by finite radices), exact counter-mode XOF bijection, instrumented message-level `SHA-256` invocation counting (`verifyWotsCCounted_snd_exact_of_accept`, distinct from raw 64-byte compression blocks), official BIP-360 v0.13.0 `p2mr_construction.json` vectors (`0xc1`/`0xfb`), deterministic 1-time `WOTS+C` / `TapBranch` witness extraction and pairwise-disjoint abstract fixed-index Merkle+`WOTS+C` / `d`-layer hypertree dichotomies (retaining all supplied root, layer, leaf-key, and query parameters), non-vacuous symbolic `RatQ` ROM/QROM advantage composition, and exact 0.01-bit accounting across all 46 profiles under a declared stylized per-primitive coefficient model (probabilistic/QROM adversary semantics, compressed-oracle proofs, concrete multi-target/grinding constants, executable `XMSS_LEAF`/`FORS+C` verification, and `SHA-256` cryptographic assumptions remain external).

---

## Build & Verification

### 1. Build `bitcoind`, `bitcoin-cli`, and `test_bitcoin`

```bash
cmake -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_GUI=OFF \
  -DENABLE_WALLET=OFF \
  -DWITH_ZMQ=OFF \
  -DBUILD_TESTS=ON \
  -DBUILD_TX=ON \
  -DBUILD_UTIL=OFF \
  -DENABLE_IPC=OFF
cmake --build build -j$(nproc 2>/dev/null || sysctl -n hw.ncpu) --target bitcoind bitcoin-cli test_bitcoin
```

### 2. Run C++ Boost Unit Tests & Verification Benchmarks

> **Test Scope:** The 75 C++ Boost test cases below (`5` `wotsc_tests` cases + `70` Bitcoin Core consensus/script regression test cases, extended from the prior 74-case subset with `p2mr_wotsc_tagged_profiles_05_06_07`) are a **targeted consensus/script subset** of Bitcoin Core's full upstream `test_bitcoin` suite—not the entire upstream Bitcoin Core unit/functional test matrix.

```bash
# P2MR + OP_CHECKSIG_WOTSC positive vectors (10, covering all 8 profiles 0x01-0x08),
# negative vectors (16), edge cases, live VerifyScript checks for 0x05/0x06/0x07 tagged profiles + 259B, and latency benchmarks:
./build/bin/test_bitcoin --run_test=wotsc_tests --log_level=message

# Targeted Bitcoin Core consensus/script regression subset (70 Boost test cases):
./build/bin/test_bitcoin --run_test=script_tests,script_standard_tests,script_segwit_tests,script_p2sh_tests,script_assets_tests,sighash_tests,sigopcount_tests,bech32_tests,transaction_tests,txvalidation_tests,versionbits_tests
```

### 3. Run Live `bitcoind -regtest` End-to-End Functional Test (with Live 10/10 Rust Cross-Verification)

```bash
python3 test/functional/feature_p2mr_wotsc.py \
  --configfile=build/test/config.ini \
  --rust-verifier=/path/to/crypto-bitcoin-pq-sigs-lean4/rust_verifier/target/release/btc-pq-sigs-verifier
```

This starts an actual `bitcoind -regtest` node, confirms `p2mr_wotsc` activation via `getdeploymentinfo`, funds BIP-360 P2MR (`OP_2`) outputs, verifies rejection of mutated signatures / invalid sizes / explicit `0x00` sighash suffixes / control blocks / parity bits / key-path spends, broadcasts and mines **10** valid confirmed spends covering **all eight profiles** (`0x01`–`0x08`, including `0x05`, `0x06`, and `0x07` via 33-byte profile-tagged public keys), asserts exact `weight` and `vsize` via `getrawtransaction`, and (when `--rust-verifier` is supplied, as enforced in CI) passes all **10/10** confirmed on-chain `txinwitness` stacks (plus 40/40 tampered rejections) directly into the zero-dependency Rust reference verifier (`btc-pq-sigs-verifier verify-witness`).
