# TapChat hpke-rs patches

This directory contains the three build-time packages used by TapChat from
`celabshq/hpke-rs` commit
`e1a4b12d3e630c713a89e97a2a91e4a597f3fc82`. The source is licensed under
MPL-2.0.

The local changes cover the package manifests and the X25519 RNG call.

- `libcrux-sha3` is pinned to `0.0.10`; the published `hpke-rs 0.6.1`
  package pinned `0.0.8`, while the recorded upstream commit pinned `0.0.9`.
- The optional libcrux backend (`hpke-rs-libcrux`, the `libcrux` feature and
  the features that only forwarded to it) is removed. TapChat never enabled it,
  and Cargo locks optional dependencies, so its `libcrux-kem 0.0.9`
  (RUSTSEC-2026-0330, RUSTSEC-2026-0331) sat in Cargo.lock. The one
  `cfg(feature = "libcrux")` in `src/lib.rs` is declared as an expected cfg.
- The three packages retain their upstream internal path relationships because
  the recorded commit changed their shared provider API.
- Development-only dependencies and benchmark targets are removed because the
  local source is excluded from TapChat's workspace.
- The RustCrypto backend uses `x25519-dalek` 3 for `curve25519-dalek` 5.1.
  Its `StaticSecret::random_from_rng` takes the provider's existing
  `HpkeRustCryptoPrng` directly. That wrapper implements `rand_core` 0.10
  and forwards to the same underlying generator used by the previous call.
  This is the only local Rust source change.

This removes the versions affected by RUSTSEC-2026-0207,
RUSTSEC-2026-0208, RUSTSEC-2026-0212, RUSTSEC-2026-0330 and RUSTSEC-2026-0331
from Cargo.lock. The X25519 update also removes the dependency on the
4.x branch of `curve25519-dalek` affected by RUSTSEC-2026-0620.

Remove this directory and all three root `[patch.crates-io]` entries after an
upstream hpke-rs release adopts compatible fixed libcrux and Dalek dependencies.
