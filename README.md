# SigmaOS-openpgpkey

> SigmaOS OpenPGP key manager

Manages OpenPGP keys for SigmaOS — generate/list/add/remove keys used for
package signing, email, and artifact verification.

## Details

- **Kind:** binary (`sigmaos_openpgpkey`)
- **Language:** Rust
- **Maturity:** implemented — see `COMPONENT.toml`
- **License:** GPL-3.0-or-later

## Build & Test

```sh
cargo build --release
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Usage

```sh
sigmaos-openpgpkey <add|list|remove> [key-id|path]
sigmaos-openpgpkey --help
```

## See Also

- [SigmaOS-gnupg](https://github.com/AaryanSinghChauhan09/SigmaOS-gnupg)
- [SigmaOS-package-signing](https://github.com/AaryanSinghChauhan09/SigmaOS-package-signing)
