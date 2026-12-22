//! Raw disk images stored in an OCI registry (contract v5.3 §8.3).
//!
//! With `beskar7.target=oci://<registry>/<repository>[:<tag>]` the image is an OCI
//! artifact whose layers are ranges of the disk. `beskar7.target-digest` pins the
//! manifest, the manifest pins every blob, and neither TLS nor the registry is
//! trusted (§8.1).
//!
//!   * [`reference`] parses the `oci://` reference.
//!   * [`registry`] talks to the registry: scheme, anonymous token, redirects, retries.
//!   * [`auth`] reads the challenge that says where to get the token.
//!   * [`tls_probe`] tells a registry without TLS from a failed request.
//!   * [`resolver`] keeps redirects and token realms off local addresses.
//!   * [`names`] holds the neutral and the KubeSwift media types.
//!   * [`manifest`] turns the manifest and config into a checked [`ImagePlan`].
//!   * [`write`] zeroes the gaps of the plan and writes its chunks.
//!
//! [`OciImage::resolve`] makes every check that needs only the manifest and config,
//! so an image it refuses never reaches the disk.

mod auth;
pub mod manifest;
mod names;
pub mod reference;
pub mod registry;
mod resolver;
mod tls_probe;
pub mod write;

#[cfg(test)]
mod tests;

use crate::image::{ImageError, Sha256Digest};
use crate::logger::{format_bytes, TARGET_IMAGE};

use manifest::{ImagePlan, Manifest};
use reference::OciReference;
use registry::{Limits, Registry};
use write::TargetDevice;

/// An OCI image whose manifest and config passed every check that comes before the write.
pub struct OciImage {
    registry: Registry,
    plan: ImagePlan,
}

impl OciImage {
    /// Check the manifest pinned by `digest` and its config for a disk of `disk_bytes`, writing nothing.
    pub fn resolve(
        reference: &OciReference,
        digest: &Sha256Digest,
        disk_bytes: u64,
    ) -> Result<Self, ImageError> {
        log::info!(target: TARGET_IMAGE, "fetching {reference}, manifest {digest}");
        Self::resolve_from(
            Registry::connect(reference, Limits::default())?,
            digest,
            disk_bytes,
        )
    }

    fn resolve_from(
        mut registry: Registry,
        digest: &Sha256Digest,
        disk_bytes: u64,
    ) -> Result<Self, ImageError> {
        let manifest = Manifest::parse(&registry.fetch_manifest(digest)?)?;
        let config = manifest
            .config_blob()?
            .map(|blob| registry.fetch_config(&blob))
            .transpose()?;
        let plan = ImagePlan::new(&manifest, config.as_deref(), disk_bytes)?;
        log::info!(
            target: TARGET_IMAGE,
            "{} disk image, {} to download in {} chunks",
            format_bytes(plan.total_size),
            format_bytes(plan.download_bytes()),
            plan.chunks.len()
        );
        Ok(Self { registry, plan })
    }

    /// Write the image to `dev` and return its disk size; after an error the disk MUST NOT be booted (§8.3).
    pub fn write_to<D: TargetDevice>(&mut self, dev: &mut D) -> Result<u64, ImageError> {
        write::write_plan(&mut self.registry, &self.plan, dev)?;
        Ok(self.plan.total_size)
    }
}
