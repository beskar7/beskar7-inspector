//! The `Generic` deploy after the image write (contract v5 §9.5): add the `CIDATA`
//! config drive, re-read the table, run the ESP step, then find, format and fill
//! the drive, discarding it on any failure after it was added (step 6).
//!
//! The steps sit behind [`GenericSteps`] so the order and the cleanup are tested
//! without a disk; [`RealSteps`] runs them on the target. Every failure after the
//! add is a [`RunError::ConfigDriveStep`], whose callback reason names the config
//! drive ([`step_reason`], §9.5 step 6.4).
//!
//! ## Secret hygiene (§9)
//! Reasons are fixed strings, so neither a path, an errno nor the join secret
//! reaches the wire.

use crate::config_drive::{self, AddedDrive, ConfigDrive, ConfigDriveError, DiscardEntry};
use crate::deploy::{self, DeployError, OemArtifacts, Part};
use crate::esp::EspError;
use crate::logger::TARGET_DEPLOY;
use crate::run::{esp_step, RunError};
use crate::target_disk::TargetDisk;

/// A `Generic` step that runs after the config drive entry may be on the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveStep {
    /// Flushing the table that holds the new entry.
    Flush,
    /// Re-reading the partition table so the kernel exposes the drive.
    Reread,
    /// The ESP boot entry step.
    Esp,
    /// Finding the drive among the target disk's partitions.
    Find,
    /// Formatting the drive vfat.
    Format,
    /// Writing `user-data`, `meta-data` and `network-config`.
    Inject,
}

/// The `Generic` deploy steps, each run on the target disk.
pub(crate) trait GenericSteps {
    /// Add the config drive entry (§9.5 steps 1-2).
    fn add(&self) -> Result<AddedDrive, ConfigDriveError>;
    /// Re-read the target disk's partition table.
    fn reread(&self) -> Result<(), RunError>;
    /// Register the UEFI boot entry for the ESP; returns its number when registered.
    fn esp(&self) -> Result<Option<u16>, RunError>;
    /// Find the drive the kernel exposes for `added`.
    fn find(&self, added: &AddedDrive) -> Result<ConfigDrive, RunError>;
    /// Format `drive` vfat.
    fn format(&self, drive: &ConfigDrive) -> Result<(), RunError>;
    /// Write the drive's files.
    fn inject(&self, drive: &ConfigDrive) -> Result<(), RunError>;
    /// Zero `added` and per `entry` remove it, best-effort (§9.5 step 6).
    fn discard(&self, added: &AddedDrive, entry: DiscardEntry);
}

/// The [`GenericSteps`] of a real deploy on `target`.
pub(crate) struct RealSteps<'a> {
    /// The selected target disk.
    pub target: &'a TargetDisk,
    /// `beskar7.hostname`, written as `local-hostname`.
    pub hostname: &'a str,
    /// The per-host data the drive carries.
    pub artifacts: &'a OemArtifacts<'a>,
}

impl GenericSteps for RealSteps<'_> {
    fn add(&self) -> Result<AddedDrive, ConfigDriveError> {
        log::info!(target: TARGET_DEPLOY, "adding the config drive to {}", self.target.dev_path());
        config_drive::add_partition(self.target)
    }

    fn reread(&self) -> Result<(), RunError> {
        log::info!(target: TARGET_DEPLOY, "re-reading the partition table of {}", self.target.dev_path());
        Ok(deploy::reread_partition_table(self.target)?)
    }

    fn esp(&self) -> Result<Option<u16>, RunError> {
        esp_step(self.target)
    }

    fn find(&self, added: &AddedDrive) -> Result<ConfigDrive, RunError> {
        Ok(config_drive::find_partition(self.target, added)?)
    }

    fn format(&self, drive: &ConfigDrive) -> Result<(), RunError> {
        log::info!(target: TARGET_DEPLOY, "writing the host config to the config drive {}", drive.dev_path());
        Ok(deploy::format_config_drive(drive)?)
    }

    fn inject(&self, drive: &ConfigDrive) -> Result<(), RunError> {
        let meta_data = config_drive::meta_data(self.artifacts.provider_id, self.hostname);
        deploy::inject_config_drive(
            drive,
            &deploy::ConfigDriveArtifacts {
                user_data: self.artifacts.user_data,
                meta_data: &meta_data,
                network_config: self.artifacts.network_data,
            },
        )?;
        log::info!(
            target: TARGET_DEPLOY,
            "config drive written to {} ({} bytes)",
            drive.dev_path(),
            drive.size_bytes()
        );
        Ok(())
    }

    fn discard(&self, added: &AddedDrive, entry: DiscardEntry) {
        if let Err(e) = config_drive::discard(self.target, added, entry) {
            log::warn!(target: TARGET_DEPLOY, "could not discard the config drive: {e}");
        }
    }
}

/// Run the `Generic` steps. A failed add that may have left the entry on the disk,
/// and any failure after it, discards the drive ([`discard_entry_for`]) and
/// returns the failure as a [`RunError::ConfigDriveStep`]. On success returns the
/// disk's UEFI boot entry number, when one was registered.
pub(crate) fn deploy_generic(steps: &impl GenericSteps) -> Result<Option<u16>, RunError> {
    let added = match steps.add() {
        Ok(added) => added,
        Err(e) => {
            // Only a failed flush follows the table write; any other add failure wrote nothing.
            let Some(added) = e.added() else {
                return Err(e.into());
            };
            steps.discard(&added, DiscardEntry::Remove);
            return Err(in_step(DriveStep::Flush)(e.into()));
        }
    };
    let failure = match fill_config_drive(steps, &added) {
        Ok(boot_entry) => return Ok(boot_entry),
        Err(failure) => failure,
    };
    steps.discard(&added, discard_entry_for(&failure));
    Err(failure)
}

/// The steps after the add: re-read, the ESP step, then find, format and fill the drive (§9.5 steps 3-5).
fn fill_config_drive(
    steps: &impl GenericSteps,
    added: &AddedDrive,
) -> Result<Option<u16>, RunError> {
    steps.reread().map_err(in_step(DriveStep::Reread))?;
    let boot_entry = steps.esp().map_err(in_step(DriveStep::Esp))?;
    let drive = steps.find(added).map_err(in_step(DriveStep::Find))?;
    steps.format(&drive).map_err(in_step(DriveStep::Format))?;
    steps.inject(&drive).map_err(in_step(DriveStep::Inject))?;

    Ok(boot_entry)
}

/// Tag a failure with the step it happened in.
fn in_step(step: DriveStep) -> impl FnOnce(RunError) -> RunError {
    move |source| RunError::ConfigDriveStep {
        step,
        source: Box::new(source),
    }
}

/// Whether the failure cleanup removes the config drive's table entry (§9.5 step
/// 6): a failed unmount keeps it, so the release wipe can still find the partition.
pub(crate) fn discard_entry_for(failure: &RunError) -> DiscardEntry {
    let RunError::ConfigDriveStep { source, .. } = failure else {
        return DiscardEntry::Remove;
    };
    match **source {
        RunError::Deploy(DeployError::Unmount {
            part: Part::ConfigDrive,
            ..
        }) => DiscardEntry::Keep,
        _ => DiscardEntry::Remove,
    }
}

/// The callback reason of a failure in `step`, which names the config drive (§9.5
/// step 6.4) and keeps which step broke.
pub(crate) fn step_reason(step: DriveStep, source: &RunError) -> &'static str {
    match step {
        DriveStep::Flush => "config drive: flushing the partition table failed",
        DriveStep::Reread if is_device_error(source) => "config drive: disk error",
        DriveStep::Reread => "config drive: partition re-read failed",
        DriveStep::Esp => esp_reason(source),
        DriveStep::Find => "config drive: partition not found",
        DriveStep::Format | DriveStep::Inject if is_device_error(source) => {
            "config drive: partition device error"
        }
        DriveStep::Format => "config drive: format failed",
        DriveStep::Inject => "config drive: write failed",
    }
}

/// The reason of a failed ESP step after the drive was added, as on Kairos but naming the drive.
fn esp_reason(source: &RunError) -> &'static str {
    match source {
        _ if is_device_error(source) => "config drive: disk error",
        RunError::Esp(_) => "config drive: ESP GPT read failed",
        RunError::Deploy(DeployError::EspWrite { .. }) => "config drive: ESP write failed",
        RunError::Deploy(_) => "config drive: ESP loader check failed",
        _ => "config drive: ESP step failed",
    }
}

/// Whether `source` is opening or identity-checking a device node.
fn is_device_error(source: &RunError) -> bool {
    matches!(
        source,
        RunError::Esp(EspError::Device(_))
            | RunError::Deploy(
                DeployError::OpenTarget { .. }
                    | DeployError::NotABlockDevice { .. }
                    | DeployError::Stat { .. }
                    | DeployError::NoDeviceNumber { .. }
                    | DeployError::DeviceIdentityMismatch { .. }
                    | DeployError::BadDeviceNumber { .. }
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpt::Placed;
    use std::cell::RefCell;

    const ADDED: AddedDrive = AddedDrive {
        block_size: 512,
        placed: Placed {
            number: 2,
            first_lba: 2048,
            last_lba: 18431,
        },
        volume_id: 1,
    };

    /// What [`FakeSteps`] does at the add.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum AddOutcome {
        Added,
        /// Failed before writing the table.
        Refused,
        /// Wrote the table, then the flush failed.
        Unsynced,
    }

    /// Records the steps run and fails the one it is told to.
    struct FakeSteps {
        add: AddOutcome,
        fail: Option<(DriveStep, fn() -> RunError)>,
        calls: RefCell<Vec<String>>,
    }

    impl FakeSteps {
        fn new(add: AddOutcome, fail: Option<(DriveStep, fn() -> RunError)>) -> Self {
            FakeSteps {
                add,
                fail,
                calls: RefCell::new(Vec::new()),
            }
        }

        fn run(&self, step: DriveStep) -> Result<(), RunError> {
            self.calls.borrow_mut().push(format!("{step:?}"));
            match self.fail {
                Some((at, error)) if at == step => Err(error()),
                _ => Ok(()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl GenericSteps for FakeSteps {
        fn add(&self) -> Result<AddedDrive, ConfigDriveError> {
            self.calls.borrow_mut().push("Add".into());
            match self.add {
                AddOutcome::Added => Ok(ADDED),
                AddOutcome::Refused => Err(ConfigDriveError::NotFound { disk: "sda".into() }),
                AddOutcome::Unsynced => Err(ConfigDriveError::Unsynced {
                    disk: "sda".into(),
                    added: ADDED,
                    source: std::io::Error::from_raw_os_error(5),
                }),
            }
        }
        fn reread(&self) -> Result<(), RunError> {
            self.run(DriveStep::Reread)
        }
        fn esp(&self) -> Result<Option<u16>, RunError> {
            self.run(DriveStep::Esp)?;
            Ok(Some(GENERIC_BOOT_ENTRY))
        }
        fn find(&self, added: &AddedDrive) -> Result<ConfigDrive, RunError> {
            self.run(DriveStep::Find)?;
            Ok(ConfigDrive {
                kname: "sda2".into(),
                dev_number: "8:2".into(),
                block_size: added.block_size,
                placed: added.placed,
                volume_id: added.volume_id,
            })
        }
        fn format(&self, _: &ConfigDrive) -> Result<(), RunError> {
            self.run(DriveStep::Format)
        }
        fn inject(&self, _: &ConfigDrive) -> Result<(), RunError> {
            self.run(DriveStep::Inject)
        }
        fn discard(&self, added: &AddedDrive, entry: DiscardEntry) {
            assert_eq!(*added, ADDED);
            self.calls.borrow_mut().push(format!("Discard({entry:?})"));
        }
    }

    fn io() -> std::io::Error {
        std::io::Error::from_raw_os_error(5)
    }
    fn reread_failed() -> RunError {
        RunError::Deploy(DeployError::Reread {
            path: "/dev/sda".into(),
            source: nix::errno::Errno::EIO,
        })
    }
    fn esp_failed() -> RunError {
        RunError::Deploy(DeployError::EspWrite {
            step: "writing the marker",
            source: io(),
        })
    }
    fn not_found() -> RunError {
        RunError::ConfigDrive(ConfigDriveError::NotFound { disk: "sda".into() })
    }
    fn format_failed() -> RunError {
        RunError::Deploy(DeployError::ConfigDriveFormat(io()))
    }
    fn write_failed() -> RunError {
        RunError::Deploy(DeployError::ConfigDriveWrite(io()))
    }
    fn unmount_failed() -> RunError {
        RunError::Deploy(DeployError::Unmount {
            part: Part::ConfigDrive,
            path: "/run/beskar7-cidata".into(),
            source: nix::errno::Errno::EBUSY,
        })
    }

    const ALL_STEPS: [&str; 6] = ["Add", "Reread", "Esp", "Find", "Format", "Inject"];

    /// The boot entry number the fake ESP step registers.
    const GENERIC_BOOT_ENTRY: u16 = 0x0006;

    #[test]
    fn a_deploy_without_a_failure_runs_every_step_and_discards_nothing() {
        let steps = FakeSteps::new(AddOutcome::Added, None);
        let boot_entry = deploy_generic(&steps).unwrap();
        assert_eq!(steps.calls(), ALL_STEPS);
        assert_eq!(boot_entry, Some(GENERIC_BOOT_ENTRY));
    }

    #[test]
    fn every_failure_after_the_add_stops_there_and_removes_the_drive() {
        let cases: [(DriveStep, fn() -> RunError); 6] = [
            (DriveStep::Reread, reread_failed),
            (DriveStep::Esp, esp_failed),
            (DriveStep::Find, not_found),
            (DriveStep::Format, format_failed),
            (DriveStep::Inject, write_failed),
            (DriveStep::Inject, unmount_failed),
        ];
        for (step, error) in cases {
            let steps = FakeSteps::new(AddOutcome::Added, Some((step, error)));
            let failure = deploy_generic(&steps).unwrap_err();

            let entry = if matches!(error(), RunError::Deploy(DeployError::Unmount { .. })) {
                DiscardEntry::Keep
            } else {
                DiscardEntry::Remove
            };
            let ran = ALL_STEPS
                .iter()
                .position(|s| *s == format!("{step:?}"))
                .unwrap();
            let mut expected: Vec<String> =
                ALL_STEPS[..=ran].iter().map(|s| s.to_string()).collect();
            expected.push(format!("Discard({entry:?})"));
            assert_eq!(steps.calls(), expected, "{step:?}");
            assert!(
                matches!(failure, RunError::ConfigDriveStep { step: s, .. } if s == step),
                "{step:?}: {failure:?}"
            );
        }
    }

    #[test]
    fn a_refused_add_discards_nothing() {
        let steps = FakeSteps::new(AddOutcome::Refused, None);
        let failure = deploy_generic(&steps).unwrap_err();
        assert_eq!(steps.calls(), ["Add"]);
        assert!(matches!(failure, RunError::ConfigDrive(_)), "{failure:?}");
    }

    #[test]
    fn an_add_whose_flush_failed_removes_the_entry_it_may_have_left() {
        let steps = FakeSteps::new(AddOutcome::Unsynced, None);
        let failure = deploy_generic(&steps).unwrap_err();
        assert_eq!(steps.calls(), ["Add", "Discard(Remove)"]);
        assert!(matches!(
            failure,
            RunError::ConfigDriveStep {
                step: DriveStep::Flush,
                ..
            }
        ));
    }

    #[test]
    fn only_a_failed_config_drive_unmount_keeps_the_entry() {
        let unmount = |part| {
            in_step(DriveStep::Inject)(RunError::Deploy(DeployError::Unmount {
                part,
                path: "/run/beskar7-cidata".into(),
                source: nix::errno::Errno::EBUSY,
            }))
        };
        assert_eq!(
            discard_entry_for(&unmount(Part::ConfigDrive)),
            DiscardEntry::Keep
        );
        assert_eq!(discard_entry_for(&unmount(Part::Esp)), DiscardEntry::Remove);
        for failure in [
            write_failed(),
            format_failed(),
            not_found(),
            unmount_failed(),
        ] {
            assert_eq!(
                discard_entry_for(&failure),
                DiscardEntry::Remove,
                "untagged {failure:?}"
            );
        }
    }

    #[test]
    fn every_reason_after_the_add_names_the_config_drive_and_the_step() {
        let device = || {
            RunError::Deploy(DeployError::OpenTarget {
                path: "/dev/sda2".into(),
                source: io(),
            })
        };
        let cases: [(DriveStep, RunError, &str); 13] = [
            (
                DriveStep::Flush,
                RunError::ConfigDrive(ConfigDriveError::NotFound { disk: "sda".into() }),
                "config drive: flushing the partition table failed",
            ),
            (
                DriveStep::Reread,
                reread_failed(),
                "config drive: partition re-read failed",
            ),
            (DriveStep::Reread, device(), "config drive: disk error"),
            (
                DriveStep::Esp,
                RunError::Esp(EspError::BadGpt { disk: "sda".into() }),
                "config drive: ESP GPT read failed",
            ),
            (
                DriveStep::Esp,
                esp_failed(),
                "config drive: ESP write failed",
            ),
            (
                DriveStep::Esp,
                RunError::Deploy(DeployError::EspLoaderMissing {
                    path: "\\EFI\\BOOT\\BOOTX64.EFI",
                }),
                "config drive: ESP loader check failed",
            ),
            (DriveStep::Esp, device(), "config drive: disk error"),
            (
                DriveStep::Find,
                not_found(),
                "config drive: partition not found",
            ),
            (
                DriveStep::Format,
                format_failed(),
                "config drive: format failed",
            ),
            (
                DriveStep::Format,
                device(),
                "config drive: partition device error",
            ),
            (
                DriveStep::Inject,
                write_failed(),
                "config drive: write failed",
            ),
            (
                DriveStep::Inject,
                unmount_failed(),
                "config drive: write failed",
            ),
            (
                DriveStep::Inject,
                device(),
                "config drive: partition device error",
            ),
        ];
        for (step, source, reason) in cases {
            assert_eq!(step_reason(step, &source), reason, "{step:?} {source:?}");
            assert!(reason.starts_with("config drive: "));
        }
    }
}
