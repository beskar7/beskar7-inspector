<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/beskar7-horizontal-color-dark.svg">
    <img src="docs/images/beskar7-horizontal-color-light.svg" alt="Beskar7" width="420">
  </picture>
</p>

<p align="center">
  <b>beskar7-inspector: the hardware inspection and provisioning ramdisk for Beskar7.</b>
</p>

<p align="center">
  <a href="https://github.com/beskar7/beskar7-inspector/actions/workflows/ci.yml"><img src="https://github.com/beskar7/beskar7-inspector/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/beskar7/beskar7-inspector/releases/latest"><img src="https://img.shields.io/github/v/release/beskar7/beskar7-inspector" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/beskar7/beskar7-inspector" alt="License"></a>
</p>

The inspector is the ramdisk that [Beskar7](https://github.com/beskar7/beskar7), a Cluster API infrastructure
provider for bare-metal hosts, PXE-boots on each server. It's one static Rust binary that runs as the initramfs
`/init`. It probes the hardware, reports to the Beskar7 controller, then writes the target OS image to disk and
reboots into it, or powers off so Beskar7 can start it. There's no shell, busybox or external tool: every probe and
disk write happens inside the binary.

## Getting started

You don't need to build it. Each release publishes `vmlinuz` and `initrd.img` for your boot server:

```bash
TAG=v0.8.0   # the release you install
REL=https://github.com/beskar7/beskar7-inspector/releases/download/$TAG
curl -fsSLO $REL/vmlinuz
curl -fsSLO $REL/initrd.img
curl -fsSLO $REL/sha256sums.txt
sha256sum -c sha256sums.txt --ignore-missing
```

To check the signature and pick the release that matches your controller, see [Install](docs/install.md).
Beskar7's [iPXE setup guide](https://github.com/beskar7/beskar7/blob/main/docs/ipxe-setup.md) covers the rest of
the boot server.

## Documentation

The [documentation index](docs/README.md) lists every page:

- [How it works](docs/how-it-works.md) and [Console output](docs/console.md)
- [Hardware support](docs/hardware.md)
- [Security posture](docs/security.md) and [Licensing](docs/licensing.md)
- [Development](docs/development.md)

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the inspector's build and test steps and points to
the project-wide guide. Open issues in [`beskar7/beskar7`](https://github.com/beskar7/beskar7/issues), and report
vulnerabilities privately as [SECURITY.md](SECURITY.md) describes. The project's
[governance](https://github.com/beskar7/beskar7/blob/main/GOVERNANCE.md),
[maintainers](MAINTAINERS.md) and [Code of Conduct](CODE_OF_CONDUCT.md) are shared with `beskar7`.

## License

Copyright 2026 The Beskar7 Authors.

The inspector is licensed under the [Apache License, Version 2.0](LICENSE). The boot artifacts also carry
third-party components under their own licenses: the Linux kernel and its modules, the firmware it ships, and the
Rust crates and toolchain parts linked into `/init` (see [Licensing](docs/licensing.md)).
