//! The disk image manifest and config, and the checks made before the first write (§8.3).

use serde::Deserialize;

use super::names::Names;
use crate::clean::Extent;
use crate::image::{ImageError, Sha256Digest};

/// Media type of the only manifest kind the inspector accepts.
pub const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
/// The placeholder for the layer of an all-zero disk, or for the config of a one-layer image.
const EMPTY_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";
const FORMAT_RAW: &str = "raw";
/// Largest config the inspector fetches (§8.3).
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// `totalSize` and every chunk offset are multiples of this (§8.3).
const SECTOR_BYTES: u64 = 512;

/// A disk image manifest whose types were checked.
#[derive(Debug)]
pub struct Manifest {
    names: Names,
    config: Option<Descriptor>,
    layers: Vec<Descriptor>,
}

/// The fields of an OCI image manifest the inspector reads.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawManifest {
    media_type: Option<String>,
    artifact_type: Option<String>,
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    #[serde(default)]
    annotations: Annotations,
}

#[derive(Debug, Default, Deserialize)]
struct Annotations {
    #[serde(rename = "rawdisk.chunk.offset")]
    rawdisk_offset: Option<String>,
    #[serde(rename = "kubeswift.io/chunk-offset")]
    kubeswift_offset: Option<String>,
}

impl Annotations {
    /// The chunk offset under `names`, refused when the other set's annotation is there too.
    fn chunk_offset(&self, names: Names) -> Result<Option<&str>, ImageError> {
        let (own, other) = match names {
            Names::RawDisk => (&self.rawdisk_offset, &self.kubeswift_offset),
            Names::KubeSwift => (&self.kubeswift_offset, &self.rawdisk_offset),
        };
        if other.is_some() {
            return Err(ImageError::UnsupportedImage(
                "a chunk offset uses the other set of names",
            ));
        }
        Ok(own.as_deref())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImageConfig {
    total_size: u64,
    format: String,
}

/// A blob to fetch, pinned by digest and size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// Its SHA-256.
    pub digest: Sha256Digest,
    /// Its exact size in bytes.
    pub size: u64,
}

/// One range of the disk and the blob that fills it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// Byte offset on the disk.
    pub offset: u64,
    /// The bytes that go there.
    pub blob: Blob,
}

/// What to write: every byte up to `total_size` is in exactly one chunk or gap.
#[derive(Debug, PartialEq, Eq)]
pub struct ImagePlan {
    /// Size of the disk image.
    pub total_size: u64,
    /// The chunks, by offset.
    pub chunks: Vec<Chunk>,
    /// The ranges no chunk covers, which must read as zeros.
    pub gaps: Vec<Extent>,
}

impl Manifest {
    /// Parse manifest bytes that already matched their digest, and check their types.
    pub fn parse(bytes: &[u8]) -> Result<Self, ImageError> {
        let manifest: RawManifest = serde_json::from_slice(bytes)
            .map_err(|_| ImageError::UnsupportedImage("the manifest is not valid"))?;
        if manifest
            .media_type
            .as_deref()
            .is_some_and(|t| t != MANIFEST_MEDIA_TYPE)
        {
            return Err(ImageError::UnsupportedImage("not an image manifest"));
        }
        let names = manifest
            .artifact_type
            .as_deref()
            .and_then(Names::from_artifact_type)
            .ok_or(ImageError::UnsupportedImage("unknown artifact type"))?;
        Ok(Self {
            names,
            config: manifest.config,
            layers: manifest.layers,
        })
    }

    /// The checked config blob, or `None` for the empty config of a one-layer image.
    pub fn config_blob(&self) -> Result<Option<Blob>, ImageError> {
        const UNKNOWN: ImageError = ImageError::UnsupportedImage("unknown config type");
        let config = self.config.as_ref().ok_or(UNKNOWN)?;
        if config.media_type == EMPTY_MEDIA_TYPE && self.names.allows_one_layer() {
            return Ok(None);
        }
        if config.media_type != self.names.config_media_type() {
            return Err(UNKNOWN);
        }
        if config.size > MAX_CONFIG_BYTES {
            return Err(ImageError::UnsupportedImage("the config is too large"));
        }
        config.blob().map(Some)
    }

    /// The chunks, by offset.
    fn chunks(&self) -> Result<Vec<Chunk>, ImageError> {
        let layers: Vec<&Descriptor> = self
            .layers
            .iter()
            .filter(|layer| layer.media_type != EMPTY_MEDIA_TYPE)
            .collect();
        let default_offset = (self.names.allows_one_layer() && layers.len() == 1).then_some(0);
        let mut chunks = layers
            .into_iter()
            .map(|layer| layer.chunk(self.names, default_offset))
            .collect::<Result<Vec<_>, _>>()?;
        chunks.sort_by_key(|c| (c.offset, c.blob.size));
        Ok(chunks)
    }
}

impl Descriptor {
    fn blob(&self) -> Result<Blob, ImageError> {
        let digest = Sha256Digest::parse(&self.digest)
            .map_err(|_| ImageError::UnsupportedImage("a blob digest is not sha256"))?;
        Ok(Blob {
            digest,
            size: self.size,
        })
    }

    /// The chunk this layer holds, at `default_offset` when it names no offset.
    fn chunk(&self, names: Names, default_offset: Option<u64>) -> Result<Chunk, ImageError> {
        if self.media_type != names.chunk_media_type() {
            return Err(ImageError::UnsupportedImage("unknown layer type"));
        }
        let offset = self
            .annotations
            .chunk_offset(names)?
            .map_or(default_offset, parse_decimal)
            .filter(|offset| offset % SECTOR_BYTES == 0)
            .ok_or(ImageError::UnsupportedImage("a chunk offset is not valid"))?;
        Ok(Chunk {
            offset,
            blob: self.blob()?,
        })
    }
}

/// Digits only: `u64::from_str` also takes a leading `+`.
fn parse_decimal(value: &str) -> Option<u64> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

impl ImagePlan {
    /// Check `manifest` and the config [`Manifest::config_blob`] names against a disk of `disk_bytes`.
    pub fn new(
        manifest: &Manifest,
        config: Option<&[u8]>,
        disk_bytes: u64,
    ) -> Result<Self, ImageError> {
        let chunks = manifest.chunks()?;
        let total_size = match config {
            Some(config) => configured_size(config)?,
            None => one_layer_size(&chunks)?,
        };
        if total_size == 0 || total_size % SECTOR_BYTES != 0 {
            return Err(ImageError::UnsupportedImage("the disk size is not valid"));
        }
        if total_size > disk_bytes {
            return Err(ImageError::TooLarge {
                max_bytes: disk_bytes,
            });
        }
        let gaps = gaps(&chunks, total_size)?;
        Ok(Self {
            total_size,
            chunks,
            gaps,
        })
    }

    /// Bytes to fetch for all chunks.
    pub fn download_bytes(&self) -> u64 {
        self.chunks.iter().map(|c| c.blob.size).sum()
    }
}

/// The disk size the image config gives.
fn configured_size(config: &[u8]) -> Result<u64, ImageError> {
    let config: ImageConfig = serde_json::from_slice(config)
        .map_err(|_| ImageError::UnsupportedImage("the config is not valid"))?;
    if config.format != FORMAT_RAW {
        return Err(ImageError::UnsupportedImage("the format is not raw"));
    }
    Ok(config.total_size)
}

/// The disk size of an image without a config: its only chunk is the whole disk.
fn one_layer_size(chunks: &[Chunk]) -> Result<u64, ImageError> {
    match chunks {
        [disk] if disk.offset == 0 => Ok(disk.blob.size),
        _ => Err(ImageError::UnsupportedImage(
            "an image without a config needs one chunk at offset 0",
        )),
    }
}

/// The ranges of a `total_size` disk that the sorted `chunks` leave uncovered.
/// Refuses chunks that overlap or end past the disk image.
fn gaps(chunks: &[Chunk], total_size: u64) -> Result<Vec<Extent>, ImageError> {
    let mut gaps = Vec::new();
    let mut covered = 0;
    for chunk in chunks {
        if chunk.offset < covered {
            return Err(ImageError::UnsupportedImage("chunks overlap"));
        }
        let end = chunk
            .offset
            .checked_add(chunk.blob.size)
            .filter(|end| *end <= total_size)
            .ok_or(ImageError::UnsupportedImage("a chunk ends past the disk"))?;
        push_gap(&mut gaps, covered, chunk.offset);
        covered = end;
    }
    push_gap(&mut gaps, covered, total_size);
    Ok(gaps)
}

fn push_gap(gaps: &mut Vec<Extent>, start: u64, end: u64) {
    if start < end {
        gaps.push(Extent {
            start,
            len: end - start,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const DISK: u64 = 1 << 20;

    fn layer(offset: &str, size: u64) -> Value {
        json!({
            "mediaType": Names::KubeSwift.chunk_media_type(),
            "digest": Sha256Digest::of(offset.as_bytes()).to_string(),
            "size": size,
            "annotations": {"kubeswift.io/chunk-offset": offset},
        })
    }

    fn manifest(layers: Value) -> Value {
        json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST_MEDIA_TYPE,
            "artifactType": Names::KubeSwift.artifact_type(),
            "config": {
                "mediaType": Names::KubeSwift.config_media_type(),
                "digest": Sha256Digest::of(b"config").to_string(),
                "size": 6,
            },
            "layers": layers,
        })
    }

    fn parse(manifest: &Value) -> Result<Manifest, ImageError> {
        Manifest::parse(manifest.to_string().as_bytes())
    }

    fn plan_with(layers: Value, config: Value) -> Result<ImagePlan, ImageError> {
        let manifest = parse(&manifest(layers)).expect("manifest");
        ImagePlan::new(&manifest, Some(config.to_string().as_bytes()), DISK)
    }

    fn plan(layers: Value) -> Result<ImagePlan, ImageError> {
        plan_with(layers, json!({"totalSize": 8192, "format": "raw"}))
    }

    fn refused<T: std::fmt::Debug>(result: Result<T, ImageError>) -> &'static str {
        match result {
            Err(ImageError::UnsupportedImage(why)) => why,
            other => panic!("expected UnsupportedImage, got {other:?}"),
        }
    }

    fn ext(start: u64, len: u64) -> Extent {
        Extent { start, len }
    }

    #[test]
    fn chunks_are_sorted_and_every_other_byte_is_a_gap() {
        let p = plan(json!([layer("4096", 1000), layer("512", 512)])).expect("plan");
        let offsets: Vec<u64> = p.chunks.iter().map(|c| c.offset).collect();
        assert_eq!(offsets, [512, 4096]);
        assert_eq!(p.gaps, [ext(0, 512), ext(1024, 3072), ext(5096, 3096)]);
        assert_eq!(p.download_bytes(), 1512);
    }

    #[test]
    fn a_full_disk_has_no_gap_and_an_empty_one_is_all_gap() {
        let full = plan(json!([layer("0", 4096), layer("4096", 4096)])).expect("plan");
        assert!(full.gaps.is_empty());

        let empty = plan(json!([{
            "mediaType": EMPTY_MEDIA_TYPE,
            "digest": Sha256Digest::of(b"{}").to_string(),
            "size": 2,
        }]))
        .expect("plan");
        assert!(empty.chunks.is_empty());
        assert_eq!(empty.gaps, [ext(0, 8192)]);
    }

    #[test]
    fn bad_chunks_are_refused() {
        for (layers, why) in [
            (
                json!([layer("0", 1024), layer("512", 512)]),
                "chunks overlap",
            ),
            (json!([layer("0", 512), layer("0", 512)]), "chunks overlap"),
            (json!([layer("8192", 1)]), "a chunk ends past the disk"),
            (
                json!([layer("512", u64::MAX)]),
                "a chunk ends past the disk",
            ),
            (json!([layer("100", 512)]), "a chunk offset is not valid"),
            (json!([layer("+512", 512)]), "a chunk offset is not valid"),
            (json!([layer("-512", 512)]), "a chunk offset is not valid"),
            (json!([layer("", 512)]), "a chunk offset is not valid"),
        ] {
            assert_eq!(refused(plan(layers.clone())), why, "{layers}");
        }
        let mut no_offset = layer("0", 512);
        no_offset.as_object_mut().unwrap().remove("annotations");
        assert_eq!(
            refused(plan(json!([no_offset]))),
            "a chunk offset is not valid"
        );
        let mut tarball = layer("0", 512);
        tarball["mediaType"] = json!("application/vnd.oci.image.layer.v1.tar+gzip");
        assert_eq!(refused(plan(json!([tarball]))), "unknown layer type");
        let mut sha512 = layer("0", 512);
        sha512["digest"] = json!("sha512:abc");
        assert_eq!(
            refused(plan(json!([sha512]))),
            "a blob digest is not sha256"
        );
    }

    #[test]
    fn bad_configs_are_refused() {
        for (config, why) in [
            (
                json!({"totalSize": 8192, "format": "qcow2"}),
                "the format is not raw",
            ),
            (
                json!({"totalSize": 0, "format": "raw"}),
                "the disk size is not valid",
            ),
            (
                json!({"totalSize": 1000, "format": "raw"}),
                "the disk size is not valid",
            ),
            (
                json!({"totalSize": -512, "format": "raw"}),
                "the config is not valid",
            ),
            (json!({"format": "raw"}), "the config is not valid"),
        ] {
            assert_eq!(refused(plan_with(json!([]), config.clone())), why);
        }
    }

    #[test]
    fn the_image_must_fit_the_disk() {
        let config = |size: u64| json!({"totalSize": size, "format": "raw"});
        assert!(plan_with(json!([]), config(DISK)).is_ok());
        assert!(matches!(
            plan_with(json!([]), config(DISK + 512)),
            Err(ImageError::TooLarge { max_bytes: DISK })
        ));
    }

    #[test]
    fn other_manifest_kinds_are_refused() {
        let index = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "artifactType": Names::KubeSwift.artifact_type(),
            "manifests": [],
        });
        assert_eq!(refused(parse(&index)), "not an image manifest");

        let mut container = manifest(json!([]));
        container.as_object_mut().unwrap().remove("artifactType");
        assert_eq!(refused(parse(&container)), "unknown artifact type");

        assert_eq!(
            refused(Manifest::parse(b"not json")),
            "the manifest is not valid"
        );
    }

    #[test]
    fn the_config_blob_is_checked_before_it_is_fetched() {
        let mut other = manifest(json!([]));
        other["config"]["mediaType"] = json!("application/vnd.oci.image.config.v1+json");
        assert_eq!(
            refused(parse(&other).unwrap().config_blob()),
            "unknown config type"
        );

        let mut large = manifest(json!([]));
        large["config"]["size"] = json!(MAX_CONFIG_BYTES + 1);
        assert_eq!(
            refused(parse(&large).unwrap().config_blob()),
            "the config is too large"
        );
    }
}
