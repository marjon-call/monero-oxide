# monero-oxide Rustdoc Summary

Comprehensive API reference for all monero-oxide workspace crates, extracted from the project's rustdoc documentation. This serves as a quick reference for security auditing.

---

## 1. `monero_oxide` (umbrella crate)

A modern Monero transaction library. Usable under no-std. Recommends `overflow-checks = true` even for release builds.

**Re-exports:**
- `pub use monero_io as io`
- `pub use monero_ed25519 as ed25519`
- `pub use monero_primitives as primitives`

**Modules:**
- `block` -- Block structs and functionality
- `merkle` -- Merkle tree functionality (exports `merkle_root` to calculate Merkle root from leaves)
- `ring_signatures` -- Ring Signature structs (legacy, pre-RingCT)
- `ringct` -- RingCT structs and functionality
- `transaction` -- Transaction structs and functionality

**Constants:**
- `BLOCK_TIME: usize` -- Monero's block time target, in seconds (120)
- `COINBASE_LOCK_WINDOW: usize` -- Minimum blocks a coinbase output is locked for (60)
- `DEFAULT_LOCK_WINDOW: usize` -- Minimum blocks an output is locked for (10)

**Features:**
- `std` (default): more efficient internals
- `compile-time-generators` (default): derives generators at compile-time
- `multisig`: enables multisig across all dependencies

---

## 2. `monero_ed25519`

Ed25519 functionality as within the Monero protocol. Abstraction layer so the API does not bind to any specific elliptic curve implementation.

### `Scalar`

Reduced Ed25519 scalar. Implements `ConstantTimeEq`, `ConditionallySelectable`, `Zeroize`.

| Method | Signature | Notes |
|--------|-----------|-------|
| `ZERO` | `const Scalar` | Additive identity |
| `ONE` | `const Scalar` | Multiplicative identity |
| `INV_EIGHT` | `const Scalar` | `8^{-1} mod l`, used to clear small-order subgroup terms |
| `write` | `fn write<W: Write>(&self, w: &mut W) -> Result<()>` | May run in variable time |
| `read` | `fn read<R: Read>(r: &mut R) -> Result<Scalar>` | Reads canonically-encoded scalar, rejects unreduced |
| `from` | `fn from(scalar: DScalar) -> Self` | `#[doc(hidden)]` inherent method, NOT a trait impl |
| `into` | `fn into(self) -> DScalar` | `#[doc(hidden)]` inherent method, NOT a trait impl |
| `random` | `fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self` | `#[doc(hidden)]` |
| `hash` | `fn hash(data: impl AsRef<[u8]>) -> Self` | `keccak256(data) % l`. **Panics** if result is zero |

**Trait impls:** `From<Scalar> for [u8; 32]`

### `UnreducedScalar`

Non-reduced scalar from the protocol. Represents a scalar before reduction modulo `l`.

### `Point`

Decompressed Ed25519 point. Implements `ConstantTimeEq`, `ConditionallySelectable`, `Zeroize`.

| Method | Signature | Notes |
|--------|-----------|-------|
| `biased_hash` | `fn biased_hash(bytes: [u8; 32]) -> Self` | Elligator 2 hash-to-point (constant-time). Comparable to Monero's `hash_to_ec` |
| `compress` | `fn compress(self) -> CompressedPoint` | |
| `from` | `fn from(point: EdwardsPoint) -> Self` | `#[doc(hidden)]` inherent method |
| `into` | `fn into(self) -> EdwardsPoint` | `#[doc(hidden)]` inherent method |
| `key_image` | `fn key_image(self) -> Option<EdwardsPoint>` | `#[doc(hidden)]`. Returns `None` if identity or torsioned |

### `CompressedPoint`

Compressed 32-byte Ed25519 point. Checks canonical encoding on decompress (unlike `curve25519-dalek`).

| Method/Const | Signature | Notes |
|--------------|-----------|-------|
| `IDENTITY` | `const CompressedPoint` | Encoding of the identity point |
| `G` | `const CompressedPoint` | Ed25519 generator |
| `H` | `const CompressedPoint` | Monero's H generator (for Pedersen commitments) |
| `read` | `fn read<R: Read>(r: &mut R) -> Result<CompressedPoint>` | Does NOT check decompressibility |
| `write` | `fn write<W: Write>(&self, w: &mut W) -> Result<()>` | |
| `to_bytes` | `fn to_bytes(&self) -> [u8; 32]` | Raw bytes, no validity guarantees |
| `decompress` | `fn decompress(&self) -> Option<Point>` | Checks canonical encoding. Does NOT check torsion-freedom |

**Trait impls:** `From<[u8; 32]> for CompressedPoint`, `ConstantTimeEq`, `PartialOrd`, `Ord`, `Hash`

**Security note:** `decompress()` bans non-canonical encodings (unreduced field elements, `-0`) but does NOT check the point is in the prime-order subgroup. Torsioned points can decompress successfully.

### `Commitment`

Pedersen commitment: `mask * G + amount * H`.

| Method | Signature | Notes |
|--------|-----------|-------|
| `new` | `fn new(mask: Scalar, amount: u64) -> Self` | |
| `commit` | `fn commit(&self) -> Point` | Returns `mask*G + amount*H` |
| `zero` | `fn zero() -> Commitment` | Commitment to 0 with mask 0 |
| `mask` | field `pub mask: Scalar` | |
| `amount` | field `pub amount: u64` | |

---

## 3. `monero_io`

Serialization functions for the Monero protocol binary format.

**Functions:**

| Function | Signature | Notes |
|----------|-----------|-------|
| `read_byte` | `fn read_byte<R: Read>(r: &mut R) -> Result<u8>` | |
| `read_bytes` | `fn read_bytes<R: Read, const N: usize>(r: &mut R) -> Result<[u8; N]>` | |
| `read_u16` | `fn read_u16<R: Read>(r: &mut R) -> Result<u16>` | Little-endian |
| `read_u32` | `fn read_u32<R: Read>(r: &mut R) -> Result<u32>` | Little-endian |
| `read_u64` | `fn read_u64<R: Read>(r: &mut R) -> Result<u64>` | Little-endian |
| `read_raw_vec` | `fn read_raw_vec<R, T, F>(f: F, len: usize, r: &mut R) -> Result<Vec<T>>` | No length-prefix, no bound check |
| `read_array` | `fn read_array<R, T, F, const N: usize>(f: F, r: &mut R) -> Result<[T; N]>` | Constant-length |
| `read_vec` | `fn read_vec<R, T, F>(f: F, length_bound: Option<usize>, r: &mut R) -> Result<Vec<T>>` | Length-prefixed, optional bound |
| `write_byte` | `fn write_byte<W: Write>(byte: &u8, w: &mut W) -> Result<()>` | |
| `write_raw_vec` | `fn write_raw_vec<T, W, F>(f: F, values: &[T], w: &mut W) -> Result<()>` | No length-prefix |
| `write_vec` | `fn write_vec<T, W, F>(f: F, values: &[T], w: &mut W) -> Result<()>` | Length-prefixed |

**`VarInt` trait:** Monero's variable-length integer encoding for numbers of low norm.

**Security note:** `read_raw_vec` has no bound check -- callers must validate length. `read_vec` with `length_bound: Some(n)` errors if the decoded length exceeds `n`.

---

## 4. `monero_primitives`

Primitive structures and functions.

| Item | Type | Notes |
|------|------|-------|
| `keccak256` | `fn keccak256(data: impl AsRef<[u8]>) -> [u8; 32]` | The Keccak-256 hash function |
| `const_max` | macro | `const`-context max |
| `const_min` | macro | `const`-context min |

---

## 5. `monero_clsag`

CLSAG (Concise Linkable Spontaneous Anonymous Group) linkable ring signatures. The current signature scheme used in Monero.

### `Clsag`

| Field | Type | Notes |
|-------|------|-------|
| `D` | `CompressedPoint` | Difference of commitment randomnesses, scaling the key image generator |
| `s` | `Vec<Scalar>` | Responses for each ring member |
| `c1` | `Scalar` | First challenge in the ring |

| Method | Signature | Notes |
|--------|-----------|-------|
| `sign` | `fn sign<R: RngCore + CryptoRng>(rng, inputs: Vec<(Zeroizing<Scalar>, ClsagContext)>, sum_outputs: Scalar, msg_hash: [u8; 32]) -> Result<Vec<(Clsag, Point)>, ClsagError>` | Signs CLSAGs for all inputs. Last input's mask is derived to balance commitments. **WARNING:** assumes `msg_hash` already binds all necessary data |
| `verify` | `fn verify(&self, ring: Vec<[CompressedPoint; 2]>, I: &CompressedPoint, pseudo_out: &CompressedPoint, msg_hash: &[u8; 32]) -> Result<(), ClsagError>` | |
| `write` | `fn write<W: Write>(&self, w: &mut W) -> Result<()>` | |
| `read` | `fn read<R: Read>(decoys: usize, r: &mut R) -> Result<Clsag>` | |

### `ClsagContext`

| Method | Signature | Notes |
|--------|-----------|-------|
| `new` | `fn new(decoys: Decoys, commitment: Commitment) -> Result<ClsagContext, ClsagError>` | Validates commitment matches signer's ring member. Variable-time |

### `Decoys`

| Method | Signature | Notes |
|--------|-----------|-------|
| `new` | `fn new(offsets: Vec<u64>, signer_index: u8, ring: Vec<[Point; 2]>) -> Option<Self>` | Returns `Option`, not `Result`. `signer_index` is `u8` |
| `len` | `fn len(&self) -> usize` | |
| `offsets` | `fn offsets(&self) -> &[u64]` | Offset-encoded positions |
| `positions` | `fn positions(&self) -> Vec<u64>` | Absolute positions (variable-time) |
| `signer_index` | `fn signer_index(&self) -> u8` | |
| `ring` | `fn ring(&self) -> &[[Point; 2]]` | |
| `signer_ring_members` | `fn signer_ring_members(&self) -> [Point; 2]` | Variable-time |
| `write` / `read` / `serialize` | | Non-standard serialization |

### `ClsagError`

Variants: `InvalidRing`, `InvalidKey`, `InvalidCommitment`, `InvalidImage`, `InvalidD`, `InvalidS`, `InvalidC1`

**Security notes:**
- `sign` handles commitment mask balancing: `sum(input_masks) == sum(output_masks)`. Last input's mask is derived.
- `verify` checks: ring non-empty, `s.len() == ring.len()`, key image valid (not identity, torsion-free), D not identity after cofactor clearing.
- The Fiat-Shamir transcript assumes `msg_hash` already binds all necessary context.
- `Decoys::new` runs constant-time validation of ring size and signer index, but variable-time on offsets and ring length.
- Max ring size: `u8::MAX` (255).

---

## 6. `monero_mlsag`

MLSAG (Multilayered Linkable Spontaneous Anonymous Group) linkable ring signatures. Legacy scheme.

### `Mlsag`

| Field | Type |
|-------|------|
| `ss` | `Vec<Vec<Scalar>>` |
| `cc` | `Scalar` |

| Method | Signature |
|--------|-----------|
| `verify` | `fn verify(&self, msg: &[u8; 32], ring: &RingMatrix, key_images: &[CompressedPoint]) -> Result<(), MlsagError>` |
| `write` | `fn write<W: Write>(&self, w: &mut W) -> Result<()>` |
| `read` | `fn read<R: Read>(decoys: usize, ss_2_elements: usize, r: &mut R) -> Result<Mlsag>` |

### `AggregateRingMatrixBuilder`

| Method | Signature |
|--------|-----------|
| `new` | `fn new(commitments: &[CompressedPoint], fee: u64) -> Result<Self, MlsagError>` |
| `push_ring` | `fn push_ring(&mut self, ring: &[[CompressedPoint; 2]]) -> Result<(), MlsagError>` |
| `build` | `fn build(self) -> Result<RingMatrix, MlsagError>` |

### `MlsagError`

Variants: `InvalidRing`, `InvalidAmountOfKeyImages`, `InvalidSs`, `InvalidKeyImage`, `InvalidCi`

---

## 7. `monero_bulletproofs`

Bulletproofs(+) range proofs. Supports both original Bulletproofs and Bulletproofs+.

### `Bulletproof` (enum)

Variants: `Original(AggregateRangeProof)`, `Plus(AggregateRangeProof)`

| Method | Signature | Notes |
|--------|-----------|-------|
| `prove` | `fn prove<R: RngCore + CryptoRng>(rng, outputs: Vec<Commitment>) -> Result<Bulletproof, BulletproofError>` | Original Bulletproof |
| `prove_plus` | `fn prove_plus<R: RngCore + CryptoRng>(rng, outputs: Vec<Commitment>) -> Result<Bulletproof, BulletproofError>` | Bulletproof+ |
| `verify` | `fn verify<R: RngCore + CryptoRng>(&self, rng, commitments: &[CompressedPoint]) -> bool` | Single verification. `#[must_use]` |
| `batch_verify` | `fn batch_verify<R: RngCore + CryptoRng>(&self, rng, verifier: &mut BatchVerifier, commitments: &[CompressedPoint]) -> bool` | Accumulates into batch. `#[must_use]` |
| `write` | `fn write<W: Write>(&self, w: &mut W) -> Result<()>` | |
| `read` | `fn read<R: Read>(r: &mut R) -> Result<Bulletproof>` | |

### `BatchVerifier`

| Method | Signature |
|--------|-----------|
| `new` | `fn new() -> Self` |
| `verify` | `fn verify(self) -> bool` | Consumes self, returns aggregate result |

### `BulletproofError`

Variants: `NoCommitments`, `TooManyCommitments`, `InvalidCommitments`, `InvalidProof`

**Constants:**
- `MAX_COMMITMENTS: usize` -- Maximum commitments per proof (16)

---

## 8. `monero_borromean`

Legacy range proofs using Borromean ring signatures.

### `BorromeanRange`

| Field | Type |
|-------|------|
| `sigs` | `BorromeanSignatures` |
| `bit_commitments` | `[CompressedPoint; 64]` |

| Method | Signature |
|--------|-----------|
| `verify` | `fn verify(&self, commitment: &CompressedPoint) -> bool` |
| `read` | `fn read<R: Read>(r: &mut R) -> Result<BorromeanRange>` |
| `write` | `fn write<W: Write>(&self, w: &mut W) -> Result<()>` |

---

## 9. `monero_address`

Monero address encoding/decoding.

### `MoneroAddress` (type alias for `Address<MoneroBytes>`)

| Method | Signature | Notes |
|--------|-----------|-------|
| `new` | `fn new(network: Network, kind: AddressType, spend: Point, view: Point) -> Self` | |
| `from_str` | `fn from_str(network: Network, addr: &str) -> Result<Self, AddressError>` | |
| `network` | `fn network(&self) -> Network` | |
| `kind` | `fn kind(&self) -> &AddressType` | |
| `spend` | `fn spend(&self) -> Point` | |
| `view` | `fn view(&self) -> Point` | |
| `is_subaddress` | `fn is_subaddress(&self) -> bool` | |
| `payment_id` | `fn payment_id(&self) -> Option<[u8; 8]>` | |
| `is_guaranteed` | `fn is_guaranteed(&self) -> bool` | |
| `to_string` | `fn to_string(&self) -> String` | |
| `with_payment_id` | `fn with_payment_id(&self, id: [u8; 8]) -> Result<Self, AddressError>` | |

### `Network`

Variants: `Mainnet`, `Testnet`, `Stagenet`

### `AddressType`

Variants: `Legacy`, `LegacyIntegrated([u8; 8])`, `Subaddress`, `Featured { subaddress: bool, payment_id: Option<[u8; 8]>, guaranteed: bool }`

### `SubaddressIndex`

Struct for subaddress derivation indices.

---

## 10. `monero_base58`

Monero's base58 encoding with Keccak-256 checksum.

| Function | Signature | Notes |
|----------|-----------|-------|
| `encode` | `fn encode(bytes: &[u8]) -> String` | Raw encoding |
| `decode` | `fn decode(data: &str) -> Option<Vec<u8>>` | Raw decoding |
| `encode_check` | `fn encode_check(data: Vec<u8>) -> String` | With 4-byte Keccak-256 checksum |
| `decode_check` | `fn decode_check(data: &str) -> Option<Vec<u8>>` | Validates checksum |

---

## 11. `monero_epee`

EPEE "portable storage" binary format. Bespoke self-describing typed binary format for Monero daemon RPC.

**Design:** No-std, no-alloc, non-recursive, non-allocating. Uses ~1 KiB stack memory. Designed to be trivially verifiable against panics and resource exhaustion.

| Type | Notes |
|------|-------|
| `Epee` | Decoder for an EPEE-encoded object |
| `EpeeEntry` | An item within an EPEE-encoded object |
| `ArrayIterator` | Iterator over an array |
| `FieldIterator` | Iterator over fields |
| `EpeeError` | Decoding errors |
| `BytesLike` | Byte-like type from io module |
| `String` | EPEE string type |
| `HEADER` | The EPEE header bytes |
| `VERSION` | Supported EPEE protocol version |

**Security note:** Does NOT support Array type (type 13). Explicitly hardened against resource exhaustion.

---

## 12. `monero_interface`

Traits for interfacing with the Monero network.

Two tiers:
- `Unvalidated*` -- data from arbitrary source, minimal validation
- `Validated*` -- data from potentially trusted source with certain guarantees

**Traits (re-exported):**
- `ProvidesUnvalidatedBlockchain`
- `ProvidesBlockchain`
- Traits from: `provides_blockchain_meta`, `provides_transactions`, `provides_outputs`, `provides_scannable_blocks`, `provides_decoys`, `provides_fee_rates`

**Security warning:** Neither tier promises complete accuracy. Using an untrusted interface may ALWAYS inject invalid data unless the caller behaves as a full node. Interfaces learn request patterns which may reveal information (cites ePrint 2020/220).

---

## 13. `monero_daemon_rpc`

Connection to a Monero daemon, satisfying all `monero-interface` traits.

### `MoneroDaemon`

| Method | Notes |
|--------|-------|
| Various RPC methods | Implements all interface traits |
| `response_size_limits(bool)` | Enable/disable response size limits |

### `HttpTransport` trait

Defines an HTTP transport usable with a Monero daemon.

**Security note:** Will NOT create allocations based on claimed response length alone. A response must actually include claimed data. Prevents OOM from malicious daemon claiming `u64::MAX` length.

---

## 14. `monero_simple_request_rpc`

Concrete HTTP(S) transport implementation.

### `SimpleRequestTransport`

Connects to a Monero daemon via `simple-request`. Has `DEFAULT_TIMEOUT` constant and supports digest authentication.

---

## 15. `monero_wallet`

Wallet functionality: scanning, sending, FROST-inspired threshold multisig (FROSTLASS).

**Key types:**

| Type | Notes |
|------|-------|
| `ViewPair` | View keypair for scanning |
| `GuaranteedViewPair` | View keypair with guaranteed subaddress detection |
| `Scanner` | Scans transactions for outputs |
| `GuaranteedScanner` | Scanner with guaranteed subaddress detection |
| `WalletOutput` | A scanned output |
| `Timelocked` | Wraps outputs that may be timelocked |
| `OutputWithDecoys` | Output ready for spending (with ring members) |
| `ViewPairError` | Error constructing view pair |
| `ScanError` | Error during scanning |

**Submodules:** `send` (transaction construction), `extra` (transaction extra fields), `decoys` (ring member selection)

**Critical caveats:**
- Attempts to create on-chain txs identical to wallet2
- Attempts to not be detectable as `monero-wallet` when scanning
- Attempts to not reveal spent outputs to connected RPC node
- Does NOT have identical RPC behavior to wallet2 (may be detected by remote node)
- Only supports CLSAG -- cannot spend non-RingCT outputs
- Does NOT act as a wallet (no state, no output selection)

---

## Security-Critical Areas for Audit

1. **Cryptographic verifiers** (`monero_clsag::Clsag::verify`, `monero_mlsag::Mlsag::verify`, `monero_bulletproofs::Bulletproof::verify`, `monero_borromean::BorromeanRange::verify`) -- incorrect verifiers are Critical severity
2. **Key handling** (`monero_ed25519::Scalar`, `monero_wallet::ViewPair`) -- private spend key recovery is Critical
3. **Commitment math** (`monero_ed25519::Commitment`) -- false fund reporting is Critical
4. **Signing** (`monero_clsag::Clsag::sign`) -- signing unintended messages is Critical
5. **Proof generation** (`monero_bulletproofs::Bulletproof::prove/prove_plus`) -- forgeable proofs with default features is Critical/High
6. **Point validation** (`CompressedPoint::decompress`) -- does NOT check torsion-freedom, only canonical encoding
7. **Serialization** (`monero_io`, `monero_epee`) -- resource exhaustion, malformed input handling
8. **Address encoding** (`monero_address`, `monero_base58`) -- protocol incompatibilities
9. **Constant-time operations** -- non-constant-time secret data is Low severity
10. **RPC interface** (`monero_daemon_rpc`) -- allocation-safe deserialization, privacy leaks
