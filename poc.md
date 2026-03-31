# PoC Guide for monero-oxide Security Review

## Overview

monero-oxide is a collection of Rust libraries implementing the Monero protocol: zero-knowledge proofs, wallet functionality, and FROSTLASS threshold signing. This is a cryptographic library audit — there are no smart contracts or on-chain deployments. All PoCs are pure Rust tests.

## PoC Template

A ready-to-use PoC test crate exists at `tests/poc/`. It includes:
- Pre-configured imports for all monero-oxide crate layers (ed25519, CLSAG, MLSAG, Bulletproofs, transactions, addresses)
- Helper functions for keypair generation, ring construction, CLSAG signing, key image computation
- Embedded real Monero blockchain test vectors (transactions, CLSAG signatures, ring data, addresses)
- Serde types for deserializing test vector JSON

### Running PoCs

```bash
# Run the PoC test
cargo test -p monero-oxide-poc test_poc -- --nocapture

# Run a specific named test
cargo test -p monero-oxide-poc <test_name> -- --nocapture

# Run all tests in the PoC crate
cargo test -p monero-oxide-poc -- --nocapture
```

### Writing a PoC

Edit `tests/poc/src/lib.rs`. Add your test function alongside or replacing `test_poc`:

```rust
#[test]
fn test_poc() {
    // 1. Set up cryptographic context (keys, commitments, rings)
    // 2. Demonstrate the vulnerability
    // 3. Assert the impact
}
```

### Available Helpers

| Helper | Purpose |
|--------|---------|
| `random_keypair()` | Generate (private_scalar, public_point) |
| `random_commitment(amount)` | Pedersen commitment with random mask |
| `build_clsag_ring(size, real_idx, amount)` | Build ring with signer at index |
| `compute_key_image(sk)` | H_p(pk) * sk |
| `sign_clsag(ring, idx, sk, commitment, msg)` | Full CLSAG sign ceremony |
| `compressed_point(json_val)` | Decode hex JSON to CompressedPoint |
| `scalar(json_val)` | Decode hex JSON to Scalar |
| `tx_vectors()` | Load all 5 real transaction test vectors |

### Embedded Test Vectors

| Constant | Content |
|----------|---------|
| `TRANSACTIONS_JSON` | 5 real Monero txs: v1 (legacy), v2 RCT types 0/5/6 |
| `CLSAG_TX_JSON` | Real CLSAG tx with Bulletproof+ (2 inputs) |
| `RING_DATA_JSON` | Real ring members (16 per ring, keys + masks) |
| `ADDRESSES_JSON` | 24 real Monero addresses (mainnet, testnet, subaddress, integrated, guaranteed) |

### Type Conversion Gotchas

- `Scalar::from(dalek_scalar)` and `scalar.into() -> DScalar` are **inherent methods**, not Rust `From`/`Into` traits
- `Point::from(edwards_point)` and `point.into() -> EdwardsPoint` are also inherent
- Basepoint multiplication: `&scalar * ED25519_BASEPOINT_TABLE` (ref on scalar, not on table)
- `Decoys::new()` takes `u8` for `signer_index`, not `usize`
- `Decoys::new()` returns `Option<Self>`, not `Result`
- `CompressedPoint::decompress()` checks canonical encoding but does NOT check torsion-freedom
- `<[u8; 32]>::from(scalar)` is a trait impl; `scalar.into()` goes to `DScalar`

## Bounty Program Rules (Immunefi)

- **Rewards**: Critical $100k, High $10k, Medium $5k, Low $1k (paid in XMR)
- **PoC required** for all severity levels
- **Local testing only** — no mainnet or public testnet interaction
- **Known issues excluded** — check github.com/monero-oxide/monero-oxide/issues, github.com/Cuprate/cuprate/issues, github.com/serai-dex/serai/issues
- **Primacy of Impact** — any qualifying impact across the full codebase is in scope

### In-Scope Impacts by Severity

**Critical/High:**
- Unintended recovery of private spend keys
- Signing unintended messages
- False reporting of received funds
- Ability to forge proofs with default features
- Incorrect/incomplete cryptographic formulae in verifiers
- Incompatibilities requiring reimplementation of notable sections

**Low:**
- Cryptographic formulae issues in provers
- Non-constant-time secret data implementations
- Undocumented panics in public APIs
- Undocumented transaction fingerprints
- Wallet/consensus protocol incompatibilities

## Architecture Quick Reference

```
monero-oxide/
├── io/              -- Serialization (VarInt, read/write)
├── primitives/      -- keccak256, bounds
├── ed25519/         -- Scalar, Point, CompressedPoint, Commitment
├── ringct/
│   ├── clsag/       -- CLSAG sign/verify (current Monero)
│   ├── mlsag/       -- MLSAG verify (legacy)
│   ├── borromean/   -- Borromean range proofs (legacy)
│   └── bulletproofs/ -- Bulletproof/Bulletproof+ prove/verify
├── src/             -- Transaction, Block, RingCT types, merkle
├── wallet/
│   ├── address/     -- MoneroAddress encoding/decoding
│   ├── base58/      -- Base58 with Keccak256 checksum
│   └── src/         -- Scanner, ViewPair, send, decoys, extra
├── epee/            -- EPEE binary format (no-alloc)
└── interface/       -- Daemon RPC traits and transport
```

## Full API Reference

See `docs-summary.md` in the project root for complete public API documentation of all crates.
