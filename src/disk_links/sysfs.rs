//! The sysfs devices a disk hangs from.

use std::fs;
use std::path::{Path, PathBuf};

/// Every device directory has this file; class directories in between do not.
const UEVENT_FILE: &str = "uevent";
const SUBSYSTEM_LINK: &str = "subsystem";

/// One device directory below `/sys/devices`.
pub(super) struct Device {
    pub(super) dir: PathBuf,
    pub(super) name: String,
    /// `None` for a device on no bus, such as a PCI root or an ATA port.
    pub(super) subsystem: Option<String>,
}

impl Device {
    fn at(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            name: last_component(dir).unwrap_or_default(),
            subsystem: fs::read_link(dir.join(SUBSYSTEM_LINK))
                .ok()
                .and_then(|target| last_component(&target)),
        }
    }
}

/// The disk at `disk_dir` (a `/sys/block` entry) and the devices above it, nearest
/// first. Empty when the entry does not resolve.
pub(super) fn device_chain(disk_dir: &Path) -> Vec<Device> {
    let Ok(dir) = fs::canonicalize(disk_dir) else {
        return Vec::new();
    };
    dir.ancestors()
        .filter(|dir| dir.join(UEVENT_FILE).exists())
        .map(Device::at)
        .collect()
}

fn last_component(path: &Path) -> Option<String> {
    path.file_name()?.to_str().map(str::to_string)
}
