//! Inspection report wire types — the producer side of the Beskar7
//! controller↔inspector contract (`docs/inspector-contract.md`, §6, contract v1).
//!
//! These structs serialize to exactly the JSON the controller decodes into
//! `InspectionReportRequest` (`controllers/inspection_handler.go`). The shared
//! golden fixture (`test/contract/golden_inspection_report.json`, byte-identical
//! in both repos) is the anti-drift guard: a schema change here that diverges
//! from the contract fails the round-trip test in `tests/contract.rs` and the Go
//! test in beskar7 (`controllers/inspection_contract_test.go`), forcing a
//! coordinated contract bump.
//!
//! Conventions that make the drift guard bite:
//!   * Field order mirrors the contract for human-diff friendliness (serde emits
//!     in declaration order).
//!   * No `skip_serializing_if` on the v1 fields: they are always serialized, so a
//!     struct field the fixture does not carry surfaces as a JSON key the golden
//!     value lacks (reverse-drift catch). Only the optional v4.5 fields skip a
//!     `None`, because §6.1 says an unknown value is omitted, never sent empty.
//!     The v5.1 `pciDevices` list is always sent, `[]` when unknown.
//!   * `deny_unknown_fields`: a fixture field the structs do not model fails to
//!     decode with a clear error (forward-drift catch). The inspector is the
//!     report *producer* and never decodes reports in production, so strict
//!     decoding costs nothing operationally.

use serde::{Deserialize, Serialize};

/// Top-level inspection report — the POST body for
/// `/api/v1/inspection/{namespace}/{hostName}` (§4.2).
///
/// `namespace`/`hostName` are URL path parameters, not body fields (§4.2), and
/// are deliberately absent here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectionReport {
    pub manufacturer: String,
    pub model: String,
    pub serial_number: String,
    pub cpus: Vec<Cpu>,
    pub memory: Vec<MemoryModule>,
    pub disks: Vec<Disk>,
    pub nics: Vec<Nic>,
    /// `"UEFI"` or `"Legacy"` (§6).
    pub boot_mode_detected: String,
    pub firmware_version: String,
    /// v4.5, optional: the contract version this inspector implements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_version: Option<String>,
    /// v4.5, optional: SMBIOS Type 1 UUID, lower-case `8-4-4-4-12`.
    #[serde(
        default,
        rename = "systemUUID",
        skip_serializing_if = "Option::is_none"
    )]
    pub system_uuid: Option<String>,
    /// v4.5, optional: MAC of the provisioning NIC, one of `nics[].macAddress`.
    #[serde(
        default,
        rename = "bootMACAddress",
        skip_serializing_if = "Option::is_none"
    )]
    pub boot_mac_address: Option<String>,
    /// v4.5, optional: the §9.1 step 2 disk, one of `disks[].name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_disk: Option<String>,
    /// v5.1, always sent: every PCI function, sorted by address; `[]` when none or unreadable.
    pub pci_devices: Vec<PciDevice>,
}

impl InspectionReport {
    /// Set `bootMACAddress` to the MAC of the `nics[]` entry named `iface`, if any (§6.1).
    pub fn set_boot_nic(&mut self, iface: &str) {
        self.boot_mac_address = self
            .nics
            .iter()
            .find(|n| n.name == iface && !n.mac_address.is_empty())
            .map(|n| n.mac_address.clone());
    }

    /// Set `targetDisk` only if it names one of `disks[]` (§6.1).
    pub fn set_target_disk(&mut self, name: &str) {
        self.target_disk = self
            .disks
            .iter()
            .any(|d| d.name == name)
            .then(|| name.to_string());
    }
}

/// One entry **per physical CPU package** (SMBIOS Type 4).
///
/// §6.1: the controller sums `cpus[].cores` for `MinCPUCores`. Emit one entry
/// per package with that package's real core count — never one entry per logical
/// processor, and never the per-socket core count repeated. (The legacy bash
/// inspector got this wrong.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cpu {
    pub id: String,
    pub vendor: String,
    pub model: String,
    pub cores: u32,
    pub threads: u32,
    pub frequency: String,
}

/// One entry per populated DIMM (SMBIOS Type 17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemoryModule {
    pub id: String,
    /// DRAM type, e.g. `"DDR4"`.
    #[serde(rename = "type")]
    pub mem_type: String,
    /// §6.1: MUST carry a unit suffix the controller accepts —
    /// `GB`/`GiB`/`MB`/`MiB`/`TB`/`TiB`. A bare integer is rejected by the
    /// controller's `parseMemoryCapacityGB`.
    pub capacity: String,
    pub speed: String,
}

/// One entry per disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Disk {
    pub name: String,
    pub model: String,
    /// §6.1: summed for `MinDiskGB`; integer GB.
    #[serde(rename = "sizeGB")]
    pub size_gb: u64,
    /// `"HDD"`, `"SSD"`, or `"NVMe"` (§6).
    #[serde(rename = "type")]
    pub disk_type: String,
    pub serial_number: String,
}

/// One entry per NIC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Nic {
    pub name: String,
    pub mac_address: String,
    pub driver: String,
    pub speed: String,
    /// §6.1: a real JSON array of individual address strings — never a single
    /// comma-joined string.
    pub ip_addresses: Vec<String>,
}

/// One entry per PCI function under `/sys/bus/pci/devices` (v5.1 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PciDevice {
    /// The sysfs directory name, `domain:bus:device.function`.
    pub address: String,
    /// 4 lower-case hex digits, no `0x`.
    #[serde(rename = "vendorID")]
    pub vendor_id: String,
    /// 4 lower-case hex digits, no `0x`.
    #[serde(rename = "deviceID")]
    pub device_id: String,
    /// 6 lower-case hex digits, no `0x`: class, subclass and programming interface.
    #[serde(rename = "classCode")]
    pub class_code: String,
    /// The NUMA node, `-1` when unknown.
    #[serde(rename = "numaNode")]
    pub numa_node: i32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> InspectionReport {
        InspectionReport {
            manufacturer: String::new(),
            model: String::new(),
            serial_number: String::new(),
            cpus: Vec::new(),
            memory: Vec::new(),
            disks: vec![Disk {
                name: "/dev/sda".into(),
                model: String::new(),
                size_gb: 100,
                disk_type: "SSD".into(),
                serial_number: String::new(),
            }],
            nics: vec![Nic {
                name: "eno1".into(),
                mac_address: "aa:bb:cc:dd:ee:01".into(),
                driver: String::new(),
                speed: String::new(),
                ip_addresses: Vec::new(),
            }],
            boot_mode_detected: "UEFI".into(),
            firmware_version: String::new(),
            contract_version: None,
            system_uuid: None,
            boot_mac_address: None,
            target_disk: None,
            pci_devices: Vec::new(),
        }
    }

    #[test]
    fn the_boot_nic_and_target_disk_are_set_only_when_listed() {
        let mut r = report();
        r.set_boot_nic("eno1");
        r.set_target_disk("/dev/sda");
        assert_eq!(r.boot_mac_address.as_deref(), Some("aa:bb:cc:dd:ee:01"));
        assert_eq!(r.target_disk.as_deref(), Some("/dev/sda"));

        r.set_boot_nic("eno2");
        r.set_target_disk("/dev/sdb");
        assert_eq!(r.boot_mac_address, None);
        assert_eq!(r.target_disk, None);
    }

    #[test]
    fn unknown_optional_fields_are_omitted_not_sent_empty() {
        let json = serde_json::to_value(report()).expect("serialize");
        for key in [
            "contractVersion",
            "systemUUID",
            "bootMACAddress",
            "targetDisk",
        ] {
            assert!(
                json.get(key).is_none(),
                "{key} must be omitted when unknown"
            );
        }
        assert_eq!(json["pciDevices"], serde_json::json!([]));
    }
}
