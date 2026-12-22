//! The two sets of names a disk image can use (§8.3).

const RAWDISK_ARTIFACT_TYPE: &str = "application/vnd.rawdisk.image.v1";
const RAWDISK_CONFIG_MEDIA_TYPE: &str = "application/vnd.rawdisk.config.v1+json";
const RAWDISK_CHUNK_MEDIA_TYPE: &str = "application/vnd.rawdisk.chunk.v1";

const KUBESWIFT_ARTIFACT_TYPE: &str = "application/vnd.kubeswift.vmimage.v1";
const KUBESWIFT_CONFIG_MEDIA_TYPE: &str = "application/vnd.kubeswift.vmimage.config.v1+json";
const KUBESWIFT_CHUNK_MEDIA_TYPE: &str = "application/vnd.kubeswift.vmdisk.chunk.v1";

/// The set of names a manifest uses; its `artifactType` picks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Names {
    /// The neutral names, which also allow a one-layer image.
    RawDisk,
    /// The names `swiftctl image publish` writes.
    KubeSwift,
}

impl Names {
    pub(super) fn from_artifact_type(artifact_type: &str) -> Option<Self> {
        [Self::RawDisk, Self::KubeSwift]
            .into_iter()
            .find(|names| names.artifact_type() == artifact_type)
    }

    pub(super) fn artifact_type(self) -> &'static str {
        match self {
            Self::RawDisk => RAWDISK_ARTIFACT_TYPE,
            Self::KubeSwift => KUBESWIFT_ARTIFACT_TYPE,
        }
    }

    pub(super) fn config_media_type(self) -> &'static str {
        match self {
            Self::RawDisk => RAWDISK_CONFIG_MEDIA_TYPE,
            Self::KubeSwift => KUBESWIFT_CONFIG_MEDIA_TYPE,
        }
    }

    pub(super) fn chunk_media_type(self) -> &'static str {
        match self {
            Self::RawDisk => RAWDISK_CHUNK_MEDIA_TYPE,
            Self::KubeSwift => KUBESWIFT_CHUNK_MEDIA_TYPE,
        }
    }

    /// Whether a lone chunk may leave out its offset, and the image its config.
    pub(super) fn allows_one_layer(self) -> bool {
        self == Self::RawDisk
    }
}
