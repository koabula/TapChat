# OpenMLS adapter sources

TapChat uses the published OpenMLS 0.8.1 protocol and storage interfaces.
The credential and RustCrypto adapters below still depend upstream on
`ed25519-dalek` 2, which requires `curve25519-dalek` 4. The two local
Cargo patches let the adapters use Dalek 3 with `curve25519-dalek` 5.1
for RUSTSEC-2026-0620. The [MIT license](LICENSE) applies to both packages.

| Crates.io package | OpenMLS source revision | SHA-256 of the upstream .crate archive |
|---|---|---|
| openmls_basic_credential 0.5.0 | [6b85f0e](https://github.com/openmls/openmls/tree/6b85f0edc560b4fe0f5b9266092947a774614f3f/basic_credential) | `983e8be1457dd6f316f409292cec334af3b57b49a19deadc925c83c3c35e15b6` |
| openmls_rust_crypto 0.5.1 | [47dbede](https://github.com/openmls/openmls/tree/47dbedecad0c1fd8eb5368d582250ebfcc1e1ce6/openmls_rust_crypto) | `fafcc8a3552b10fbb3ab757cccaf1a34081e826ca819f49aa7e6645b1d95c00f` |

## Local changes

The copies include each archive's `src/`, README and normalized Cargo
manifest without its generated header. Compare against those files to audit
the following changes.

- Both manifests use `ed25519-dalek` 3 and `zeroize` 1. The P-256 and
  Ed25519 providers now use different versions of the Signer trait.
- In `openmls_basic_credential/src/lib.rs` and
  `openmls_rust_crypto/src/provider.rs`, Ed25519 key generation keeps the
  original OS and provider RNGs respectively. Fill a temporary zeroizing
  Ed25519 seed through the existing RNG interface, propagate RNG failures,
  and pass the seed to Dalek's `SigningKey::from_bytes`. Signing, strict
  verification and serialization use the same upstream calls as before.

Remove the two patches when compatible published adapters use the updated
Dalek stack. Check the resolved tree, run the workspace tests and verify
that a persisted session from the previous dependency set resumes and can
exchange messages in both directions.
