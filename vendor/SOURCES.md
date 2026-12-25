# Vendored sources

## lean-sphincs

| What | Value |
| :--- | :---- |
| Address | https://github.com/ethereum/lean-sphincs (GitHub forwards it to `ethereum/lean-sphincs-specs`) |
| Commit | `f563f22fd4c0b08921627a74915a1b9e7422285d` |
| Commit date | 2026-12-23 |
| Copied | the folder `evm/` into `lean-sphincs/`, and `LICENSE-APACHE` and `LICENSE-MIT` from the root |
| License | MIT or Apache-2.0 |

The repository's README says: "Under audit. The scheme is currently undergoing an audit and may change for security reasons. Do not use in production."

The files are never edited here. `lean-sphincs.sha256` holds the SHA-256 of each one, and `tools/check-vendor.py` fails on a changed, missing or extra file.
