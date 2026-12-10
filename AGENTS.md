# AGENTS.md

beskar7-inspector is the ramdisk that the Beskar7 controller PXE-boots on a bare-metal host. It is one static Rust
binary (`x86_64-unknown-linux-musl`) running as the initramfs `/init`. It probes hardware, reports to the
controller, then writes the OS image to disk and reboots; in clean mode it wipes disks, in inspect mode it only reports.
`README.md` has the layout and the full behavior of each mode.

## Checks

```bash
make check     # cargo fmt --check, clippy -D warnings, cargo test (unit + contract)
make image     # build/vmlinuz + build/initrd.img, needs docker
make test-vm   # boots the image in QEMU; stops after cmdline parsing without a live controller
```

CI also builds on the MSRV (`rust-version` in `Cargo.toml`). Code must compile on it.

## Contract with beskar7

The wire contract lives in the beskar7 repo: `docs/inspector-contract.md` is the spec, `test/contract/` the fixtures.
beskar7 owns it. This repo implements one version of it and checks that with copies of the fixtures.

- `test/contract/` holds byte-copies of beskar7's fixtures, taken at the tag in `test/contract/CONTRACT_REF`.
  Never edit them by hand; copy them again from the tag.
- `CONTRACT_VERSION` in `src/lib.rs` must equal `test/contract/VERSION`.
- To adopt a new version, in one PR: set `CONTRACT_REF` to the new `contract/<version>` tag, copy every fixture from
  that tag, bump `CONTRACT_VERSION`, update the version in `README.md` and `test/contract/README.md`, and make the
  code and tests match. The beskar7 tag must exist first.
- A new fixture file also goes into the file list of the `contract-sync` job in `.github/workflows/ci.yml`;
  the job only diffs the files it lists.
- A wire change the inspector needs starts in beskar7 (spec, fixtures, tag), never here. Open the issue in
  `beskar7/beskar7`.
- Stay compatible with older and newer controllers inside `v4.x`: ignore unknown or non-`beskar7.*` cmdline keys,
  treat a `404` from a newer endpoint as "not available", and leave out report fields whose value is unknown.

## Rules

- No shell, busybox or external tools at runtime: every probe and syscall runs in-process.
- Every disk write is destructive. Re-check device identity (`st_rdev`) before writing, select disks with the
  same eligibility rules as today, and keep the `--dry-run` path free of writes.
- Never log the bearer token, boot nonce, full cmdline, user-data or join secret. Keep secrets in zeroizing
  buffers, and write the join secret only to the `0600` root file on the verified `COS_OEM` partition.
- Callbacks use verified TLS with the CA from the cmdline; the target image is trusted only through
  `beskar7.target-digest`.
- A new kernel module goes into `modules.list`; firmware it needs must be covered by `firmware-licenses/WHENCE`
  with its licence text in `firmware-licenses/` (`tests/firmware_licenses.rs` checks this).
- Describe in the README only behavior that exists today.
