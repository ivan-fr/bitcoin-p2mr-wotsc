# Experimental BIP-360 P2MR (`OP_2`) + `OP_CHECKSIG_WOTSC` (`0xbc`) Branch

**Author:** Ivan Bešević (Independent Researcher)  
**Base:** Bitcoin Core `v30.5` (`p2mr-wotsc` branch)  
**Formal Specification & Lean 4 Proof Suite:** [`crypto-bitcoin-pq-sigs-lean4` (`v1.4.0`)](https://github.com/ivan-fr/crypto-bitcoin-pq-sigs-lean4)

> **Experimental Research Prototype:** This branch is a consensus-research implementation active by default on `regtest` (and configurable via `-vbparams=p2mr_wotsc:...` on `signet`/`testnet`). It is **not** intended for mainnet deployment.

---

## Overview

This branch implements:

1. **BIP-360 Pay-to-Merkle-Root (`P2MR`, witness version 2, `OP_2 <32B root>`, Bech32m `bc1z` / `bcrt1z`):**
   - Script-path-only SegWit v2 outputs with **no key-path spend** (eliminating long-exposure quantum key harvesting).
   - Control block layout: `1 byte (leaf_version | 0x00) || 32 * m` Merkle sibling bytes (`0 <= m <= 128`, parity bit strictly `0`, no 32-byte internal key).
   - Official BIP-341 tagged hashes (`TapLeaf`, `TapBranch`, `TapSighash`).
   - Policy standardness (`AreInputsStandard` / `IsWitnessStandard`) allowing P2MR witness stack items up to `MAX_SCRIPT_ELEMENT_SIZE` (`520 B`) when `DEPLOYMENT_P2MR_WOTSC` is active.

2. **`OP_CHECKSIG_WOTSC` (`0xbc`, redefining Tapscript `OP_SUCCESS188` under leaf version `0xc0`):**
   - Zero-external-dependency C++20 verifier (`src/script/wotsc.{h,cpp}`) using Bitcoin Core's native hardware-accelerated `CSHA256` directly.
   - Exact counter-mode `SHA-256` XOF mixed-radix decoder matching the formal Lean 4 verifier (`P2MRVerifier.lean`) and Rust/C99/Python reference verifiers bit-for-bit.
   - BIP-342 validation-weight (`sigop`) budget deduction (`VALIDATION_WEIGHT_PER_SIGOP_PASSED = 50`) enforced in consensus on every non-empty signature check.
   - Unambiguous length-based dispatch across **five** certified 128-bit classical / 64-bit Grover profiles (all `<= 325 B < 520 B`, supporting both default `SIGHASH_DEFAULT` and explicit 1-byte non-default BIP-341 sighash suffixes):

| Profile ID | Mode | Radices | `B` / `b_z` | Fixed Sum `S` | Sig (B) | Exact `SHA-256` Ops | Live `bitcoind` 1-in 2-out (`m=0` / `m=1`) | C++ Verify Latency (ARM64 SHA-NI) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `wotsc_128_196B_g20` (`0x01`) | 1-time UTXO | `1024×12` | `120 / 8` | `7,135` | **196** | `5,143` | **785 WU (197 vB)** / **817 WU (205 vB)** | `153.5 µs` (`6,513/s`) |
| `wotsc_128_211B_g12` (`0x02`) | 1-time Hybrid | `1024×11 + 512×2` | `128 / 0` | `7,136` | **211** | `5,141` | `800 WU (200 vB)` / **832 WU (208 vB)** | `152.9 µs` (`6,540/s`) |
| `wotsc_128_strict_243B_g12` (`0x03`) | 1-time Strict Antichain | `1024×5 + 512×10` | `140 / 0` | `6,084` | **243** | `4,143` | `832 WU (208 vB)` / **864 WU (216 vB)** | `123.2 µs` (`8,117/s`) |
| `xmss_wotsc_128_q256_325B` (`0x04`) | Stateful XMSS (`q=256`, `h=8`) | `1024×12` + 8-lvl tree | `120 / 8` | `7,135` | **325** | `5,151` | `916 WU (229 vB)` / **948 WU (237 vB)** | `152.6 µs` (`6,555/s`) |
| `wotsc_128_fast_259B_g12` | 1-time Fast-Verify (`G<=2^12`) | `256×16` | `128 / 0` | `2,589` | **259** | **1,493** | **850 WU (213 vB)** / **882 WU (221 vB)** | **46.1 µs** (**21,717/s**) |

### Additional Stars-and-Bars Near-Optimal Profiles (Certified in `src/script/wotsc.cpp`)

`src/script/wotsc.cpp` also implements exact non-power-of-two rejection sampling (`raw < prod(radices)`) for three stars-and-bars information-theoretic near-optimal `b_z = 0` profiles verified and benchmarked in `wotsc_tests`:

| Profile ID | Mode | Radices | `B` / `b_z` | Fixed Sum `S` | Sig (B) | Exact `SHA-256` Ops | C++ Verify Latency (ARM64 SHA-NI) |
|---|---|---|---:|---:|---:|---:|---:|
| `wotsc_128_opt_196B_g20` (`0x05`) | 1-time Info-Theoretic Near-Opt (`G<=2^20`) | `1626×6 + 1625×6` | `129 / 0` | `15,033` | **196** | `4,463` | `136.7 µs` (`7,315/s`) |
| `wotsc_128_fast_243B_g16` (`0x06`) | 1-time Fast-Verify Hybrid (`G<=2^16`) | `371×8 + 370×7` | `129 / 0` | `3,953` | **243** | **1,592** | **48.3 µs** (**20,719/s**) |
| `wotsc_128_fast_258B_g10` (`0x07`) | 1-time Low-Grind Fast-Verify (`G<=2^10`) | `256×16` | `128 / 0` | `2,278` | **258** | `1,804` | `55.6 µs` (`17,992/s`) |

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

```bash
# P2MR + OP_CHECKSIG_WOTSC positive vectors (5), negative vectors (9), edge cases, and latency benchmark:
./build/bin/test_bitcoin --run_test=wotsc_tests --log_level=message

# Existing Bitcoin Core consensus regression suite:
./build/bin/test_bitcoin --run_test=script_tests,script_standard_tests,script_segwit_tests,script_p2sh_tests,script_assets_tests,sighash_tests,sigopcount_tests,bech32_tests,transaction_tests,txvalidation_tests,versionbits_tests
```

### 3. Run Live `bitcoind -regtest` End-to-End Functional Test

```bash
python3 test/functional/feature_p2mr_wotsc.py --configfile=build/test/config.ini
```

This starts an actual `bitcoind -regtest` node, confirms `p2mr_wotsc` activation via `getdeploymentinfo`, funds BIP-360 P2MR (`OP_2`) outputs, verifies rejection of mutated signatures / control blocks / parity bits / key-path spends, broadcasts and mines valid spends for all five profiles, and asserts exact `weight` and `vsize` via `getrawtransaction`.
