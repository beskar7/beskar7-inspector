//! System-identity collector: the report's scalar fields.
//!
//! Sources (all firmware-truth or kernel-truth, no shelling out):
//!   * **SMBIOS Type 1 (System Information)** — `manufacturer`, `model`
//!     (Product Name), `serialNumber`, `systemUUID` (v4.5).
//!   * **SMBIOS Type 0 (BIOS Information)** — `firmwareVersion` (BIOS Version).
//!   * **`/sys/firmware/efi`** — its existence is the canonical UEFI-vs-Legacy
//!     signal the kernel itself uses; present ⇒ `"UEFI"`, absent ⇒ `"Legacy"`
//!     (contract §6).
//!
//! Field offsets are from DSP0134 and are measured from the start of the
//! structure, so they index straight into the formatted area exposed by
//! [`Structure`].

use std::path::Path;

use super::cleaned;
use crate::smbios::{Structure, Version};

/// SMBIOS structure type: BIOS Information (DSP0134 §7.1).
const TYPE_BIOS: u8 = 0;
/// SMBIOS structure type: System Information (DSP0134 §7.2).
const TYPE_SYSTEM: u8 = 1;

/// Type 0 offset: BIOS Version (string).
const OFF_BIOS_VERSION: usize = 0x05;
/// Type 1 offset: Manufacturer (string).
const OFF_SYS_MANUFACTURER: usize = 0x04;
/// Type 1 offset: Product Name (string).
const OFF_SYS_PRODUCT: usize = 0x05;
/// Type 1 offset: Serial Number (string).
const OFF_SYS_SERIAL: usize = 0x07;
/// Type 1 offset: UUID (16 bytes, SMBIOS 2.1+).
const OFF_SYS_UUID: usize = 0x08;
/// Length of the Type 1 UUID field.
const UUID_LEN: usize = 16;
/// From this SMBIOS version on, the first three UUID fields are little-endian.
const UUID_LITTLE_ENDIAN_SINCE: Version = Version::new(2, 6);

/// Canonical sysfs marker for UEFI boot: the kernel only creates this directory
/// when booted via UEFI.
pub const EFI_SYSFS_PATH: &str = "/sys/firmware/efi";

const BOOT_MODE_UEFI: &str = "UEFI";
const BOOT_MODE_LEGACY: &str = "Legacy";

/// The report's scalar identity fields, sourced from SMBIOS + the EFI marker.
///
/// Absent SMBIOS strings become empty (the report fields are `omitempty` on the
/// controller side); `boot_mode` is always one of `"UEFI"` / `"Legacy"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemInfo {
    pub manufacturer: String,
    pub model: String,
    pub serial_number: String,
    pub firmware_version: String,
    pub boot_mode: String,
}

impl SystemInfo {
    /// Collect from the parsed SMBIOS table and live sysfs.
    pub fn collect(structures: &[Structure]) -> Self {
        Self::from_parts(structures, Path::new(EFI_SYSFS_PATH).exists())
    }

    /// Pure mapping used by [`collect`](Self::collect) and the tests.
    /// `efi_present` is whether [`EFI_SYSFS_PATH`] exists.
    pub fn from_parts(structures: &[Structure], efi_present: bool) -> Self {
        let system = find_type(structures, TYPE_SYSTEM);
        let bios = find_type(structures, TYPE_BIOS);

        SystemInfo {
            manufacturer: cleaned(system.and_then(|s| s.string(OFF_SYS_MANUFACTURER))),
            model: cleaned(system.and_then(|s| s.string(OFF_SYS_PRODUCT))),
            serial_number: cleaned(system.and_then(|s| s.string(OFF_SYS_SERIAL))),
            firmware_version: cleaned(bios.and_then(|s| s.string(OFF_BIOS_VERSION))),
            boot_mode: if efi_present {
                BOOT_MODE_UEFI
            } else {
                BOOT_MODE_LEGACY
            }
            .to_string(),
        }
    }
}

/// The Type 1 UUID in the `/sys/class/dmi/id/product_uuid` form (contract §6). Like the
/// kernel, the first three fields are little-endian from SMBIOS 2.6 on and as stored below.
///
/// `None` when there is no UUID, it is all `00` (not present) or all `FF` (not set), or the
/// version is unknown, since the byte order then can't be told.
pub fn system_uuid(structures: &[Structure], version: Option<Version>) -> Option<String> {
    let little_endian = version? >= UUID_LITTLE_ENDIAN_SINCE;
    let system = find_type(structures, TYPE_SYSTEM)?;
    let mut b: Vec<u8> = (OFF_SYS_UUID..OFF_SYS_UUID + UUID_LEN)
        .map(|off| system.byte(off))
        .collect::<Option<_>>()?;
    if b.iter().all(|&x| x == 0x00) || b.iter().all(|&x| x == 0xff) {
        return None;
    }
    if little_endian {
        b[0..4].reverse();
        b[4..6].reverse();
        b[6..8].reverse();
    }
    let hex = |bytes: &[u8]| bytes.iter().map(|x| format!("{x:02x}")).collect::<String>();
    Some(format!(
        "{}-{}-{}-{}-{}",
        hex(&b[0..4]),
        hex(&b[4..6]),
        hex(&b[6..8]),
        hex(&b[8..10]),
        hex(&b[10..16]),
    ))
}

/// The first structure of the given type, if any. SMBIOS permits at most one
/// Type 0 and one Type 1, but defend against firmware that emits extras by
/// taking the first.
fn find_type(structures: &[Structure], header_type: u8) -> Option<&Structure> {
    structures.iter().find(|s| s.header_type == header_type)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smbios::{encode_structure, parse_table};

    // Type 1 (System Information) formatted area, offsets 0x04..=0x07:
    //   0x04 Manufacturer (str#), 0x05 Product (str#), 0x06 Version (str#),
    //   0x07 Serial (str#). Indices below select the strings declared after.
    fn system_structure() -> Vec<u8> {
        // formatted starts at offset 0x04: [manufacturer=1, product=2,
        // version=3, serial=4].
        encode_structure(
            TYPE_SYSTEM,
            0x0001,
            &[1, 2, 3, 4],
            &["Dell Inc.", "PowerEdge R650", "01", "ABCD123"],
        )
    }

    // Type 0 (BIOS Information): 0x04 Vendor (str#), 0x05 BIOS Version (str#).
    fn bios_structure() -> Vec<u8> {
        encode_structure(TYPE_BIOS, 0x0000, &[1, 2], &["Dell Inc.", "2.10.2"])
    }

    fn table(blobs: &[Vec<u8>]) -> Vec<Structure> {
        let mut raw = Vec::new();
        for b in blobs {
            raw.extend_from_slice(b);
        }
        raw.extend(encode_structure(127, 0x7f00, &[], &[])); // end of table
        parse_table(&raw).expect("valid table")
    }

    #[test]
    fn maps_type1_and_type0_with_uefi() {
        let structures = table(&[bios_structure(), system_structure()]);
        let info = SystemInfo::from_parts(&structures, true);
        assert_eq!(info.manufacturer, "Dell Inc.");
        assert_eq!(info.model, "PowerEdge R650");
        assert_eq!(info.serial_number, "ABCD123");
        assert_eq!(info.firmware_version, "2.10.2");
        assert_eq!(info.boot_mode, "UEFI");
    }

    #[test]
    fn absent_efi_marker_is_legacy() {
        let structures = table(&[bios_structure(), system_structure()]);
        let info = SystemInfo::from_parts(&structures, false);
        assert_eq!(info.boot_mode, "Legacy");
    }

    #[test]
    fn padded_strings_are_trimmed() {
        let system = encode_structure(
            TYPE_SYSTEM,
            0x0001,
            &[1, 2, 0, 3],
            &["  Supermicro  ", "X11\t", "SN-77  "],
        );
        let structures = table(&[system]);
        let info = SystemInfo::from_parts(&structures, true);
        assert_eq!(info.manufacturer, "Supermicro");
        assert_eq!(info.model, "X11");
        assert_eq!(info.serial_number, "SN-77");
    }

    #[test]
    fn missing_structures_yield_empty_strings_not_panic() {
        // Only an end-of-table marker: no Type 0, no Type 1.
        let structures = table(&[]);
        let info = SystemInfo::from_parts(&structures, true);
        assert_eq!(info.manufacturer, "");
        assert_eq!(info.model, "");
        assert_eq!(info.serial_number, "");
        assert_eq!(info.firmware_version, "");
        assert_eq!(info.boot_mode, "UEFI"); // boot mode is independent of SMBIOS
    }

    /// A Type 1 structure carrying `uuid` at offset 0x08.
    fn system_with_uuid(uuid: [u8; UUID_LEN]) -> Vec<u8> {
        let mut formatted = vec![1, 2, 0, 0];
        formatted.extend_from_slice(&uuid);
        encode_structure(TYPE_SYSTEM, 0x0001, &formatted, &["ACME", "Server9000"])
    }

    /// The bytes of the golden report's systemUUID on SMBIOS 2.6+.
    const RAW_UUID: [u8; UUID_LEN] = [
        0x44, 0x45, 0x4c, 0x4c, 0x42, 0x00, 0x10, 0x35, 0x80, 0x51, 0xb4, 0xc0, 0x4f, 0x56, 0x54,
        0x31,
    ];

    #[test]
    fn from_smbios_2_6_the_first_three_fields_are_little_endian() {
        let structures = table(&[system_with_uuid(RAW_UUID)]);
        for version in [Version::new(2, 6), Version::new(3, 2)] {
            assert_eq!(
                system_uuid(&structures, Some(version)).as_deref(),
                Some("4c4c4544-0042-3510-8051-b4c04f565431"),
                "{version:?}"
            );
        }
    }

    #[test]
    fn before_smbios_2_6_the_uuid_is_read_as_stored() {
        let structures = table(&[system_with_uuid(RAW_UUID)]);
        assert_eq!(
            system_uuid(&structures, Some(Version::new(2, 5))).as_deref(),
            Some("44454c4c-4200-1035-8051-b4c04f565431")
        );
    }

    #[test]
    fn an_unknown_version_omits_the_uuid() {
        let structures = table(&[system_with_uuid(RAW_UUID)]);
        assert_eq!(system_uuid(&structures, None), None);
    }

    #[test]
    fn an_all_zero_or_all_ff_uuid_is_omitted() {
        for fill in [0x00, 0xff] {
            let structures = table(&[system_with_uuid([fill; UUID_LEN])]);
            assert_eq!(
                system_uuid(&structures, Some(Version::new(2, 8))),
                None,
                "{fill:#x}"
            );
        }
    }

    #[test]
    fn a_type1_without_a_uuid_field_has_no_uuid() {
        let v = Some(Version::new(2, 8));
        assert_eq!(system_uuid(&table(&[system_structure()]), v), None);
        assert_eq!(system_uuid(&table(&[]), v), None);
    }

    #[test]
    fn not_specified_string_index_yields_empty() {
        // Serial field references string #0 ("not specified").
        let system = encode_structure(TYPE_SYSTEM, 0x0001, &[1, 2, 0, 0], &["ACME", "Server9000"]);
        let structures = table(&[system]);
        let info = SystemInfo::from_parts(&structures, true);
        assert_eq!(info.manufacturer, "ACME");
        assert_eq!(info.model, "Server9000");
        assert_eq!(info.serial_number, "");
    }
}
