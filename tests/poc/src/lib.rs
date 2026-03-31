// SPDX-License-Identifier: MIT
//
// monero-oxide PoC Test Harness
// =============================
// Security research template for the monero-oxide Rust Monero library.
//
// Usage:
//   cargo test -p monero-oxide-poc -- --nocapture
//   cargo test -p monero-oxide-poc <test_name> -- --nocapture
//
// This template provides direct access to all cryptographic layers:
//   - Ed25519 primitives (Scalar, Point, CompressedPoint, Commitment)
//   - CLSAG linkable ring signatures (sign, verify)
//   - MLSAG linkable ring signatures (verify)
//   - Bulletproof / Bulletproof+ range proofs (prove, verify, batch)
//   - Borromean range proofs (verify, legacy)
//   - Transaction parsing and verification
//   - Address encoding/decoding
//   - Base58 with Keccak256 checksum
//
// Type Conversion Gotchas:
//   - Scalar::from(dalek_scalar) and scalar.into() -> DScalar are INHERENT methods,
//     not Rust From/Into traits. <[u8; 32]>::from(scalar) IS a trait impl.
//   - Point::from(edwards_point) and point.into() -> EdwardsPoint are also INHERENT.
//   - Basepoint multiplication: use `&scalar * ED25519_BASEPOINT_TABLE` (ref on scalar).
//   - Decoys::new() takes u8 for signer_index, not usize.
//   - Decoys::new() returns Option<Self>, not Result.

#![allow(missing_docs)]
#![allow(non_snake_case)]
#![allow(unused_imports)]
#![allow(clippy::as_conversions)]
#![allow(clippy::std_instead_of_core)]
#![allow(clippy::std_instead_of_alloc)]
#![allow(clippy::alloc_instead_of_core)]

// ============================================================================
// CORE CRYPTO PRIMITIVES
// ============================================================================
use core::ops::Deref;

use rand_core::{RngCore, CryptoRng, OsRng};
use zeroize::Zeroizing;
use curve25519_dalek::{
    constants::{ED25519_BASEPOINT_TABLE, ED25519_BASEPOINT_POINT},
    scalar::Scalar as DScalar,
    edwards::EdwardsPoint,
    traits::IsIdentity,
};

// ============================================================================
// MONERO-OXIDE CRATE IMPORTS
// ============================================================================

// --- Layer 1: Serialization & Hashing ---
use monero_io::VarInt;
use monero_primitives::keccak256;

// --- Layer 2: Ed25519 Types ---
use monero_ed25519::{
    Scalar,           // Reduced Ed25519 scalar (private keys, nonces, challenges)
    UnreducedScalar,  // Non-reduced scalar (from protocol, needs reduction)
    Point,            // Decompressed Ed25519 point (public keys, key images)
    CompressedPoint,  // Compressed 32-byte point (serialized form)
    Commitment,       // Pedersen commitment: mask*G + amount*H
};

// --- Layer 3: Ring Signatures ---
use monero_clsag::{
    Clsag,            // CLSAG signature (modern Monero, post-2020)
    ClsagContext,     // Signing context (decoys + commitment)
    Decoys,           // Ring member selection
    ClsagError,       // Verification/signing errors
};

use monero_mlsag::{
    Mlsag,                        // MLSAG signature (legacy, pre-CLSAG)
    RingMatrix,                   // Ring structure for MLSAG
    AggregateRingMatrixBuilder,   // Builder for aggregate MLSAG rings
    MlsagError,                   // MLSAG errors
};

// --- Layer 4: Range Proofs ---
use monero_bulletproofs::{
    Bulletproof,      // Original + Plus range proofs
    BatchVerifier,    // Efficient batch verification
};

use monero_borromean::BorromeanRange; // Legacy range proofs

// --- Layer 5: Address & Encoding ---
use monero_base58;
use monero_address::{
    MoneroAddress,    // Full Monero address
    AddressType,      // Legacy, Integrated, Subaddress, Featured
    Network,          // Mainnet, Testnet, Stagenet
};

// --- Layer 6: Transaction & Block Types ---
use monero_oxide::{
    transaction::{Transaction, NotPruned, Timelock, Input, Output},
    ringct::{RctType, RctPrunable},
    block::Block,
};

// ============================================================================
// REAL PROTOCOL TEST VECTORS (embedded from monero-oxide test data)
// ============================================================================

// Real Monero transactions: v1, v2 (RCT types 0, 5, 6)
const TRANSACTIONS_JSON: &str =
    include_str!("../../../monero-oxide/src/tests/vectors/transactions.json");

// Real CLSAG transaction with Bulletproof+ (RCT type 6, 2 inputs)
const CLSAG_TX_JSON: &str =
    include_str!("../../../monero-oxide/src/tests/vectors/clsag_tx.json");

// Real ring member data (16 members per ring, keys + commitment masks)
const RING_DATA_JSON: &str =
    include_str!("../../../monero-oxide/src/tests/vectors/ring_data.json");

// Real Monero addresses (mainnet, testnet, subaddress, integrated, guaranteed)
const ADDRESSES_JSON: &str =
    include_str!("../../../monero-oxide/wallet/address/src/vectors/featured_addresses.json");

// ============================================================================
// TEST VECTOR DESERIALIZATION TYPES
// ============================================================================

#[derive(serde::Deserialize)]
struct TxVector {
    id: String,
    hex: String,
    signature_hash: String,
    tx: serde_json::Value,
}

#[derive(serde::Deserialize)]
struct ClsagTxVector {
    hex: String,
    tx: serde_json::Value,
}

#[derive(serde::Deserialize)]
struct RingMember {
    key: serde_json::Value,
    mask: serde_json::Value,
}

#[derive(serde::Deserialize)]
struct AddressVector {
    address: String,
    network: String,
    spend: String,
    view: String,
    subaddress: bool,
    integrated: bool,
    #[serde(default)]
    payment_id: Option<Vec<u8>>,
    guaranteed: bool,
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/// Decode a hex string to a 32-byte CompressedPoint.
fn compressed_point_from_hex(hex_str: &str) -> CompressedPoint {
    CompressedPoint::from(<[u8; 32]>::try_from(hex::decode(hex_str).unwrap()).unwrap())
}

/// Decode a hex JSON value to a CompressedPoint.
fn compressed_point(val: &serde_json::Value) -> CompressedPoint {
    compressed_point_from_hex(val.as_str().unwrap())
}

/// Decode a hex JSON value to a Scalar.
fn scalar(val: &serde_json::Value) -> Scalar {
    Scalar::read(&mut hex::decode(val.as_str().unwrap()).unwrap().as_slice()).unwrap()
}

/// Load all transaction test vectors.
fn tx_vectors() -> Vec<TxVector> {
    serde_json::from_str(TRANSACTIONS_JSON).unwrap()
}

/// Generate a random Ed25519 keypair: (private_scalar, public_point).
fn random_keypair() -> (Zeroizing<Scalar>, Point) {
    let sk = Zeroizing::new(Scalar::random(&mut OsRng));
    let sk_dalek: DScalar = sk.deref().clone().into();
    let pk_edwards: EdwardsPoint = &sk_dalek * ED25519_BASEPOINT_TABLE;
    let pk = CompressedPoint::from(pk_edwards.compress().to_bytes())
        .decompress()
        .expect("generated point must be valid");
    (sk, pk)
}

/// Generate a Pedersen commitment for a given amount with a random mask.
fn random_commitment(amount: u64) -> Commitment {
    Commitment::new(Scalar::random(&mut OsRng), amount)
}

/// Build a CLSAG ring with `ring_size` members, placing the real signer at `real_index`.
/// Returns (ring, signer_private_key, signer_commitment).
fn build_clsag_ring(
    ring_size: usize,
    real_index: usize,
    amount: u64,
) -> (Vec<[Point; 2]>, Zeroizing<Scalar>, Commitment) {
    assert!(real_index < ring_size, "real_index must be < ring_size");

    let mask = Scalar::random(&mut OsRng);
    let commitment = Commitment::new(mask, amount);
    let mut signer_key = Zeroizing::new(Scalar::ZERO);
    let mut ring = Vec::with_capacity(ring_size);

    for i in 0..ring_size {
        let (sk, pk) = random_keypair();
        let member_commitment = if i == real_index {
            signer_key = sk;
            commitment.commit()
        } else {
            random_commitment(OsRng.next_u64()).commit()
        };
        ring.push([pk, member_commitment]);
    }

    (ring, signer_key, commitment)
}

/// Compute the key image for a given private key: H_p(pk) * sk
fn compute_key_image(sk: &Scalar) -> Point {
    let sk_dalek: DScalar = sk.clone().into();
    let pk_edwards: EdwardsPoint = &sk_dalek * ED25519_BASEPOINT_TABLE;
    let hp = Point::biased_hash(pk_edwards.compress().0);
    let hp_edwards: EdwardsPoint = hp.into();
    let result = hp_edwards * sk_dalek;
    CompressedPoint::from(result.compress().to_bytes())
        .decompress()
        .expect("key image must be valid")
}

/// Sign a CLSAG and return (signature, pseudo_out, key_image_compressed).
fn sign_clsag(
    ring: &[[Point; 2]],
    real_index: usize,
    sk: &Zeroizing<Scalar>,
    commitment: Commitment,
    msg_hash: [u8; 32],
) -> (Clsag, Point, CompressedPoint) {
    let positions: Vec<u64> = (1..=u64::try_from(ring.len()).unwrap()).collect();
    let decoys = Decoys::new(
        positions,
        u8::try_from(real_index).unwrap(),
        ring.to_vec(),
    )
    .unwrap();
    let ctx = ClsagContext::new(decoys, commitment).unwrap();

    let sum_outputs = Scalar::random(&mut OsRng);
    let (clsag, pseudo_out) = Clsag::sign(
        &mut OsRng,
        vec![(Zeroizing::new(*sk.deref()), ctx)],
        sum_outputs,
        msg_hash,
    )
    .unwrap()
    .swap_remove(0);

    let key_image = compute_key_image(sk.deref());
    let ki_compressed = key_image.compress();

    (clsag, pseudo_out, ki_compressed)
}

// ============================================================================
// PoC TEST — Write your exploit / finding here
// ============================================================================

#[test]
fn test_poc() {
    // Your PoC goes here.
    //
    // Example workflow:
    //   1. Set up cryptographic context (keys, commitments, rings)
    //   2. Demonstrate the vulnerability
    //   3. Assert the impact (e.g., forged proof verifies, key recovered, etc.)
    //
    // Run with: cargo test -p monero-oxide-poc test_poc -- --nocapture
}
