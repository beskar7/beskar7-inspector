# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning. Releases up to `v0.9.0` are
described on the [releases page](https://github.com/beskar7/beskar7-inspector/releases).

## [Unreleased]

### Added

- **Target images from an OCI registry
  ([beskar7#372](https://github.com/beskar7/beskar7/issues/372), contract `v5.3`).** `beskar7.target` takes
  `oci://<registry>/<repository>[:<tag>]` for a raw disk image, and `beskar7.target-digest` is then the digest of its
  manifest. Every chunk is checked against its digest, and empty parts of the disk are zeroed, not downloaded. An image
  from a plain `oras push` works too, zeros included. The registry must allow anonymous pulls. `http(s)` images work as
  before. See [How it works](docs/how-it-works.md).
- **Choose the target disk by size, type and model
  ([beskar7#334](https://github.com/beskar7/beskar7/issues/334), contract `v5.4`).** The inspector takes the smallest
  eligible disk that meets all of `beskar7.disk-min-gb`, `beskar7.disk-max-gb`, `beskar7.disk-type` and
  `beskar7.disk-model`. When no disk does, the run fails before anything is written, and the console says what each disk
  missed. They cannot be set together with the `beskar7.disk` pin. Without them the disk is picked as before. See
  [Describing the target disk](docs/how-it-works.md#describing-the-target-disk).
- **A shorter form of the callback CA
  ([beskar7#537](https://github.com/beskar7/beskar7/issues/537), contract `v5.5`).** The inspector also reads the CA from
  `beskar7.ca-der`, which the controller sends when the kernel command line is too long with `beskar7.ca`. The
  certificates get the same checks in both forms. A boot with both parameters, or with neither, is refused.

### Changed

- **The inspector keeps retrying through a controller outage
  ([beskar7#367](https://github.com/beskar7/beskar7/issues/367)).** It used to give up on the provisioning report and on
  `/network-data` after 5 tries, about 7.5 seconds when the controller refuses connections. It now retries both until
  `beskar7.timeout` runs out (30 minutes by default). That is now one limit for the whole run, counted from the start of
  the inspector, so **the wait for bootstrap data gets only what is left of it**. A `401` still stops the run at once.
  Upgrade the controller to `v0.17.0` or later first: with an older one, a late report can still install a machine that
  has already failed ([beskar7#369](https://github.com/beskar7/beskar7/issues/369)).
