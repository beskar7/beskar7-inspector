# Install

You don't need to build the inspector. Each release publishes the two boot files your
boot server serves, plus their checksums. Beskar7's
[iPXE setup guide](https://github.com/beskar7/beskar7/blob/main/docs/ipxe-setup.md) covers the
rest of the boot server setup.

## Download the files

```bash
TAG=v0.9.0   # the release you install
REL=https://github.com/beskar7/beskar7-inspector/releases/download/$TAG
curl -fsSLO $REL/vmlinuz
curl -fsSLO $REL/initrd.img
curl -fsSLO $REL/sha256sums.txt
sha256sum -c sha256sums.txt --ignore-missing
```

## Verify the files

These files boot your hardware, so verify them before you serve them. Releases are
signed with [cosign](https://docs.sigstore.dev/) keyless signing (no long-lived key),
bound to the release workflow run of that tag. Verify against the exact tag you
install, and that the run was started by the tag push:

```bash
IDENTITY=https://github.com/beskar7/beskar7-inspector/.github/workflows/release.yml@refs/tags/$TAG
ISSUER=https://token.actions.githubusercontent.com

curl -fsSLO $REL/sha256sums.txt.cosign.bundle
cosign verify-blob --bundle sha256sums.txt.cosign.bundle \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  --certificate-github-workflow-trigger push \
  sha256sums.txt
```

Releases up to v0.5.0 were built in the old `projectbeskar` org: for those, use
`IDENTITY=https://github.com/projectbeskar/beskar7-inspector/.github/workflows/release.yml@refs/tags/$TAG`.

If the check fails, the files didn't come from this project's release workflow, so
don't boot them.

## Serve the files

Serve both files from one directory and point `Beskar7Machine.spec.inspectionImageURL`
at that directory. The controller appends `/vmlinuz` and `/initrd.img` when it
renders the per-host iPXE script.

## Matching the inspector to your controller

The controller and inspector share a **versioned wire contract**. A controller
speaking contract `vN` requires an inspector implementing `vN`. Every release
states its contract version, ships it as `contract-version.txt`, and tags its
container image accordingly, so you can pull the right one without guessing:

```bash
# the contract version your controller speaks: test/contract/VERSION in the beskar7 repo
docker pull ghcr.io/beskar7/beskar7-inspector:contract-v5.2
```

Only released contract versions have an image. The code and docs on `main` can already be at a newer one.

Images from v0.5.1 on are published under `ghcr.io/beskar7`. Images up to v0.5.0
stay at their old path, `ghcr.io/projectbeskar/beskar7-inspector`.

The image carries both files at `/vmlinuz` and `/initrd.img` (convenient for
air-gapped mirrors). It has no base image and nothing to run, so copy the files out
of it:

```bash
cid=$(docker create ghcr.io/beskar7/beskar7-inspector:contract-v5.2)
docker cp $cid:/vmlinuz . && docker cp $cid:/initrd.img . && docker rm $cid
```

You can still build from source, see [Development](development.md).
