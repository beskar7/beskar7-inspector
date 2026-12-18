# Contributing to beskar7-inspector

`beskar7-inspector` is part of the Beskar7 project. The project's
[contribution guide](https://github.com/beskar7/beskar7/blob/main/CONTRIBUTING.md) applies here: its scope, where to
ask and report, the DCO sign-off on every commit, AI-assisted contributions and what reviewers expect. How the project
makes decisions is in [GOVERNANCE.md](https://github.com/beskar7/beskar7/blob/main/GOVERNANCE.md). This page adds what
is specific to the inspector.

## Issues

This repository has no issue tracker. Open issues about the inspector in
[`beskar7/beskar7`](https://github.com/beskar7/beskar7/issues). Report a vulnerability privately, as
[SECURITY.md](SECURITY.md) describes. Pull requests for inspector code go to this repository.

## Build and test

You need the Rust toolchain. The crate must also build on its minimum supported Rust version, `rust-version` in
[Cargo.toml](Cargo.toml), which CI checks. `make image` needs Docker, and `make test-vm` needs `qemu-system-x86_64`.

```bash
make check     # cargo fmt --check, cargo clippy -D warnings and cargo test (unit and contract tests)
make image     # build build/vmlinuz and build/initrd.img in Docker
make test-vm   # boot the image in QEMU; without a live controller it stops after cmdline parsing
```

Run `make check` before you open a pull request. CI runs it too, together with the minimum Rust version build, the
contract fixture check and the supply-chain checks.

## Changes that need extra care

- **The contract.** The controller and the inspector talk over a versioned wire contract that `beskar7` owns
  ([docs/inspector-contract.md](https://github.com/beskar7/beskar7/blob/main/docs/inspector-contract.md)). A wire
  change starts in `beskar7`: the spec, its fixtures and a `contract/<version>` tag. This repository then copies the
  fixtures byte for byte from that tag into [test/contract/](test/contract/), as
  [test/contract/README.md](test/contract/README.md) describes. Never edit the copies by hand.
- **Disk writes.** Every write the inspector makes to a disk is destructive. Keep the device identity check before
  each write, the same disk eligibility rules, and a `--dry-run` path that writes nothing.
- **Secrets.** Never log the bearer token, the boot nonce, the full kernel cmdline, user-data or the join secret.
- **Kernel modules and firmware.** A new module goes into [modules.list](modules.list), and the firmware it needs must
  be covered by [firmware-licenses/WHENCE](firmware-licenses/WHENCE), with its licence text in
  [firmware-licenses/](firmware-licenses/).
- **Documentation.** The [README](README.md) and [docs/](docs/) describe only what the inspector does today.
