# beskar7-inspector documentation

These pages describe the inspector itself. To set up Beskar7 and its boot server, start with the
[Beskar7 docs](https://github.com/beskar7/beskar7/tree/main/docs). The wire contract between the two is
[`docs/inspector-contract.md`](https://github.com/beskar7/beskar7/blob/main/docs/inspector-contract.md) in the
beskar7 repo.

- [Install](install.md): download, verify and serve the boot files, and match them to your controller.
- [How it works](how-it-works.md): the provision, clean and inspect modes, the UEFI boot entry and the config drive.
- [Console output](console.md): what the inspector prints on the host's console.
- [Hardware support](hardware.md): the drivers and firmware it ships, and what to do when one is missing.
- [Security posture](security.md): TLS, the image digest, and how it handles the join secret.
- [Licensing](licensing.md): the kernel, firmware and Rust code it ships, where their source is, and the package list.
- [Development](development.md): build, test, lint, and the code layout.
