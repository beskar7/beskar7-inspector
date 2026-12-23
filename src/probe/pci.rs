//! PCI collector: the report's `pciDevices[]` (contract v5.1 §6), one entry per
//! function under `/sys/bus/pci/devices`, bridges and virtual functions included.
//!
//! The list is complete or empty, never partial (§6.1): a function removed during
//! the scan is skipped, any other read error, a malformed value or too many functions empties the list.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use nix::libc;

use crate::logger::TARGET_INSPECT;
use crate::report::PciDevice;

/// Kernel PCI device directory: one subdirectory per function, named by address.
const SYSFS_PCI_DEVICES: &str = "/sys/bus/pci/devices";
const VENDOR_FILE: &str = "vendor";
const DEVICE_FILE: &str = "device";
const CLASS_FILE: &str = "class";
const NUMA_NODE_FILE: &str = "numa_node";
/// Hex digits of a vendor or device ID.
const ID_DIGITS: usize = 4;
/// Hex digits of a class code: class, subclass and programming interface.
const CLASS_DIGITS: usize = 6;
/// The prefix sysfs puts on the hex attributes.
const HEX_PREFIX: &str = "0x";
/// `numaNode` when the kernel does not know it.
const NUMA_NODE_UNKNOWN: i32 = -1;
/// Most entries the contract allows in `pciDevices` (§6.1).
const MAX_PCI_DEVICES: usize = 2048;

/// Why the PCI list is sent empty. Carries only sysfs paths and I/O errors.
#[derive(Debug, thiserror::Error)]
pub enum PciError {
    /// A directory or attribute could not be read.
    #[error("reading {path}")]
    Read {
        /// The path that failed.
        path: PathBuf,
        /// The underlying read error.
        #[source]
        source: io::Error,
    },
    /// An attribute did not hold the hex value the contract expects.
    #[error("{path} is not a {digits}-digit hex value")]
    Malformed {
        /// The attribute path.
        path: PathBuf,
        /// The number of hex digits expected.
        digits: usize,
    },
    /// The host has more functions than the contract allows.
    #[error("{count} PCI functions found, the contract allows {MAX_PCI_DEVICES}")]
    TooMany {
        /// The number of functions found.
        count: usize,
    },
}

/// Collect every PCI function from the live `/sys/bus/pci/devices`, or `[]` (logged)
/// when any of it cannot be read or the list is over [`MAX_PCI_DEVICES`].
pub fn collect() -> Vec<PciDevice> {
    collect_from(Path::new(SYSFS_PCI_DEVICES)).unwrap_or_else(|e| {
        let cause = std::error::Error::source(&e)
            .map(|s| format!(": {s}"))
            .unwrap_or_default();
        log::warn!(target: TARGET_INSPECT, "reporting no PCI devices, {e}{cause}");
        Vec::new()
    })
}

/// Read every function under `dir` (a `/sys/bus/pci/devices`-shaped directory),
/// sorted by address.
fn collect_from(dir: &Path) -> Result<Vec<PciDevice>, PciError> {
    let read_err = |source| PciError::Read {
        path: dir.to_path_buf(),
        source,
    };
    let mut addresses = Vec::new();
    for entry in fs::read_dir(dir).map_err(read_err)? {
        let name = entry.map_err(read_err)?.file_name();
        // Kernel PCI addresses are ASCII; anything else is not a function.
        let Ok(name) = name.into_string() else {
            continue;
        };
        addresses.push(name);
    }
    addresses.sort();

    let mut devices = Vec::with_capacity(addresses.len());
    for address in addresses {
        if let Some(device) = read_function(&dir.join(&address), address)? {
            devices.push(device);
        }
    }

    if devices.len() > MAX_PCI_DEVICES {
        return Err(PciError::TooMany {
            count: devices.len(),
        });
    }

    Ok(devices)
}

/// Read one function, or `None` when it was removed during the scan.
fn read_function(function: &Path, address: String) -> Result<Option<PciDevice>, PciError> {
    let Some(vendor_id) = read_hex(&function.join(VENDOR_FILE), ID_DIGITS)? else {
        return Ok(None);
    };
    let Some(device_id) = read_hex(&function.join(DEVICE_FILE), ID_DIGITS)? else {
        return Ok(None);
    };
    let Some(class_code) = read_hex(&function.join(CLASS_FILE), CLASS_DIGITS)? else {
        return Ok(None);
    };

    Ok(Some(PciDevice {
        address,
        vendor_id,
        device_id,
        class_code,
        numa_node: numa_node(&function.join(NUMA_NODE_FILE)),
    }))
}

/// Read a `0x`-prefixed hex attribute as `digits` lower-case hex digits; `None` when
/// its function was removed.
fn read_hex(path: &Path, digits: usize) -> Result<Option<String>, PciError> {
    parse_hex(fs::read_to_string(path), path, digits)
}

/// Whether a read failed because the function is gone: `ENOENT` on open, `ENODEV` on read.
fn is_removed(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENODEV))
}

/// Interpret the result of reading the hex attribute at `path`.
fn parse_hex(
    read: io::Result<String>,
    path: &Path,
    digits: usize,
) -> Result<Option<String>, PciError> {
    let raw = match read {
        Ok(raw) => raw,
        Err(e) if is_removed(&e) => return Ok(None),
        Err(source) => {
            return Err(PciError::Read {
                path: path.to_path_buf(),
                source,
            })
        }
    };

    let value = raw.trim();
    let value = value.strip_prefix(HEX_PREFIX).unwrap_or(value);
    if value.len() != digits || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PciError::Malformed {
            path: path.to_path_buf(),
            digits,
        });
    }

    Ok(Some(value.to_ascii_lowercase()))
}

/// The function's NUMA node, or [`NUMA_NODE_UNKNOWN`] when the file is missing,
/// unreadable or holds no node.
fn numa_node(path: &Path) -> i32 {
    super::read_trimmed(path)
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|&n| n >= 0)
        .unwrap_or(NUMA_NODE_UNKNOWN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::testutil::{write, Scratch};

    /// Write a function's four attributes under `root`, as sysfs shows them.
    fn function(root: &Path, address: &str, ids: [&str; 3], numa: Option<&str>) {
        let [vendor, device, class] = ids;
        write(
            root,
            &format!("{address}/{VENDOR_FILE}"),
            &format!("{vendor}\n"),
        );
        write(
            root,
            &format!("{address}/{DEVICE_FILE}"),
            &format!("{device}\n"),
        );
        write(
            root,
            &format!("{address}/{CLASS_FILE}"),
            &format!("{class}\n"),
        );
        if let Some(numa) = numa {
            write(
                root,
                &format!("{address}/{NUMA_NODE_FILE}"),
                &format!("{numa}\n"),
            );
        }
    }

    fn device(address: &str, ids: [&str; 3], numa_node: i32) -> PciDevice {
        let [vendor_id, device_id, class_code] = ids;
        PciDevice {
            address: address.into(),
            vendor_id: vendor_id.into(),
            device_id: device_id.into(),
            class_code: class_code.into(),
            numa_node,
        }
    }

    #[test]
    fn lists_every_function_sorted_by_address() {
        let dir = Scratch::new("pci-list");
        let root = dir.path();
        function(
            root,
            "0000:17:00.0",
            ["0x10DE", "0x2331", "0x030200"],
            Some("1"),
        );
        function(
            root,
            "10000:01:00.0",
            ["0x144d", "0xa824", "0x010802"],
            Some("-1"),
        );
        // A bridge without a `numa_node` file, and a virtual function.
        function(root, "0000:00:00.0", ["0x8086", "0x347a", "0x060400"], None);
        function(
            root,
            "0000:4b:02.0",
            ["0x8086", "0x1565", "0x020000"],
            Some("0"),
        );
        write(root, "0000:4b:02.0/physfn/vendor", "0x8086\n");

        let got = collect_from(root).unwrap();
        assert_eq!(
            got,
            [
                device("0000:00:00.0", ["8086", "347a", "060400"], -1),
                device("0000:17:00.0", ["10de", "2331", "030200"], 1),
                device("0000:4b:02.0", ["8086", "1565", "020000"], 0),
                device("10000:01:00.0", ["144d", "a824", "010802"], -1),
            ]
        );
    }

    #[test]
    fn a_function_removed_during_the_scan_is_skipped() {
        let dir = Scratch::new("pci-gone");
        let root = dir.path();
        function(
            root,
            "0000:00:00.0",
            ["0x8086", "0x347a", "0x060400"],
            Some("0"),
        );
        write(root, "0000:4b:00.2/vendor", "0x8086\n");

        let got = collect_from(root).unwrap();
        assert_eq!(got, [device("0000:00:00.0", ["8086", "347a", "060400"], 0)]);
    }

    #[test]
    fn only_enoent_and_enodev_mean_the_function_was_removed() {
        let path = Path::new("0000:17:00.0/vendor");
        for errno in [libc::ENOENT, libc::ENODEV] {
            let read = Err(io::Error::from_raw_os_error(errno));
            assert_eq!(parse_hex(read, path, ID_DIGITS).unwrap(), None, "{errno}");
        }
        for errno in [libc::EIO, libc::EACCES] {
            let read = Err(io::Error::from_raw_os_error(errno));
            let err = parse_hex(read, path, ID_DIGITS).unwrap_err();
            assert!(matches!(err, PciError::Read { .. }), "{errno}: {err:?}");
        }
    }

    #[test]
    fn a_malformed_attribute_empties_the_whole_list() {
        for class in ["0x0302", "0x03020z", ""] {
            let dir = Scratch::new("pci-bad");
            let root = dir.path();
            function(
                root,
                "0000:00:00.0",
                ["0x8086", "0x347a", "0x060400"],
                Some("0"),
            );
            function(root, "0000:17:00.0", ["0x10de", "0x2331", class], Some("0"));

            let err = collect_from(root).unwrap_err();
            assert!(
                matches!(err, PciError::Malformed { .. }),
                "{class}: {err:?}"
            );
        }
    }

    #[test]
    fn an_unreadable_attribute_empties_the_whole_list() {
        let dir = Scratch::new("pci-unreadable");
        let root = dir.path();
        function(
            root,
            "0000:00:00.0",
            ["0x8086", "0x347a", "0x060400"],
            Some("0"),
        );
        // A directory where the file should be: reading it fails with EISDIR, not ENOENT.
        fs::create_dir_all(root.join("0000:17:00.0/vendor")).unwrap();

        let err = collect_from(root).unwrap_err();
        assert!(matches!(err, PciError::Read { .. }), "{err:?}");
    }

    #[test]
    fn more_functions_than_the_contract_allows_empties_the_whole_list() {
        let dir = Scratch::new("pci-cap");
        let root = dir.path();
        let add = |n: usize| {
            let address = format!("0000:{:02x}:{:02x}.{}", n >> 8, (n >> 3) & 0x1f, n & 7);
            function(root, &address, ["0x8086", "0x1565", "0x020000"], None);
        };

        (0..MAX_PCI_DEVICES).for_each(add);
        assert_eq!(collect_from(root).unwrap().len(), MAX_PCI_DEVICES);

        add(MAX_PCI_DEVICES);
        let err = collect_from(root).unwrap_err();
        assert!(
            matches!(err, PciError::TooMany { count } if count == MAX_PCI_DEVICES + 1),
            "{err:?}"
        );
    }

    #[test]
    fn a_missing_devices_directory_is_an_error() {
        let dir = Scratch::new("pci-none");
        let err = collect_from(&dir.path().join("absent")).unwrap_err();
        assert!(matches!(err, PciError::Read { .. }), "{err:?}");
    }

    #[test]
    fn an_unknown_numa_node_is_minus_one() {
        let dir = Scratch::new("pci-numa");
        let root = dir.path();
        for (raw, want) in [("0", 0), ("3", 3), ("-1", -1), ("junk", -1), ("", -1)] {
            write(root, NUMA_NODE_FILE, raw);
            assert_eq!(numa_node(&root.join(NUMA_NODE_FILE)), want, "{raw:?}");
        }
        // A directory in its place: a read error other than ENOENT.
        assert_eq!(numa_node(root), NUMA_NODE_UNKNOWN);
    }
}
