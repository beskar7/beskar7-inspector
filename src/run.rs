//! PID 1 orchestration: the two-phase enroll/provision pipeline (contract §9),
//! the cleaning run when booted with `beskar7.mode=clean` (v4.4 §9.3), or the
//! inspect run when booted with `beskar7.mode=inspect` (v4.5 §9.4).
//!
//! [`run`] is the whole inspector run, composed from the already-tested modules:
//!
//! ```text
//! mount pseudo-filesystems (/proc /sys /dev /run /tmp)   [skipped in --dry-run]
//! parse /proc/cmdline (beskar7.*)                        cmdline::BootParams
//! ── Phase 1: enroll & inspect (always) ───────────────────────────────────────
//! probe hardware → InspectionReport                     probe::collect
//! select the target disk                                target_disk::select
//! POST the report (202 = success, retried)              client::submit_report
//! ── --dry-run stops here ─────────────────────────────────────────────────────
//! ── Phase 2: provision (when bootstrap is ready) ─────────────────────────────
//! poll GET /bootstrap (404/5xx = not ready)             client::fetch_bootstrap
//! GET /network-data (404 = none, 409 = fail the host)    client::fetch_network_data
//! write the digest-pinned image to the disk             deploy::write_image
//! [generic] add the CIDATA drive (GPT: move the backup   config_drive::add_partition
//!   header first; MBR: a free primary slot)
//! re-read the partition table                           deploy::reread_partition_table
//! locate the ESP on the target disk (UEFI boot only)    esp::find_esp_partition
//! check its loader, write marker (+ startup.nsh)       deploy::prepare_esp
//! add/reuse its Boot####, place it after network ones   efiboot::ensure_disk_boot_entry
//!   (an NVRAM failure is logged, not fatal)
//! locate COS_OEM on the target disk                     oem::find_oem_partition
//! mount COS_OEM, inject 99_beskar7.yaml + provider-id   deploy::inject_oem_config
//!   (+ network-data when the host has any)
//! [generic, instead of COS_OEM] format CIDATA vfat      deploy::format_config_drive
//! [generic] write user-data, meta-data, network-config  deploy::inject_config_drive
//!   (on a failure after the drive was added: zero it,  config_drive::discard
//!   and remove its entry unless the unmount failed)
//! zero the user-data buffer                             drop(user_data)
//! POST the provisioned-complete callback (202)          client::provisioned
//! reboot(2)                                             deploy::reboot_now
//!   or, with beskar7.handoff=power-off (v5.2):
//!   set BootNext to the disk's Boot#### (a failure is   efiboot::set_boot_next
//!   logged, not fatal), then power off                  deploy::power_off_now
//! ```
//!
//! With `beskar7.mode=clean` (v4.4 §9.3) the run brings up the network, wipes
//! every eligible disk ([`crate::clean`]), reports `/cleaned` or `/clean-failed`,
//! and powers off. It never inspects, fetches bootstrap data or writes an image.
//!
//! With `beskar7.mode=inspect` (v4.5 §9.4) the run brings up the network, probes,
//! posts the report and powers off, also when the network or the report fails.
//! It never calls another endpoint or touches a disk. Everything after the probe
//! goes through the [`Host`] trait, so the tests can check which calls each mode makes.
//!
//! `beskar7.timeout` is one budget for the whole run, counted from the start of
//! [`run`]: the report, the bootstrap poll and the network data fetch share it
//! ([`retry_within`], [`poll_bootstrap`]).
//!
//! ## Secret hygiene (§9)
//! The bearer token lives in a [`Secret`](crate::secret::Secret) (redacted in
//! `Debug`, zeroed on drop). The fetched bootstrap **user-data is the join
//! secret**: it is held in a [`Zeroizing`] buffer, passed only to
//! [`deploy::inject_oem_config`] (which writes it to the `0600` `COS_OEM` file)
//! or, for `beskar7.layout=generic`, to [`deploy::inject_config_drive`] (the vfat
//! `CIDATA` drive, which has no file modes), and explicitly dropped, which zeroes
//! it, before the reboot. The network data comes
//! from a Secret too and gets the same treatment. Nothing here logs the token, the
//! user-data, the network data, or the full cmdline; [`RunError`] carries only
//! non-secret module errors. At PID-1 start (non-dry-run) `mlockall` pins all
//! pages so these secrets never reach swap.
//!
//! The zeroing happens on every *return* path (success and `?`-propagated error)
//! because the [`Zeroizing`]/[`Secret`](crate::secret::Secret) destructors run as
//! the `run` frame unwinds. The crate builds with `panic = "abort"`, so a *panic*
//! between fetch and drop would skip those destructors — bounded by the swapless /
//! `mlockall` guarantee (the secret stays in RAM, never swap, and the aborting
//! PID 1 runs nothing further).

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::clean::{self, CleanError};
use crate::client::{CallbackClient, ClientError};
use crate::cmdline::{BootMode, BootParams, CmdlineError, Handoff, ImageLayout};
use crate::config_drive::ConfigDriveError;
use crate::deploy::{self, DeployError, OemArtifacts, Part};
use crate::disk_links::LinkError;
use crate::efiboot::{self, BootEntry, EfiBootError};
use crate::esp::{self, EspError, EspPartition};
use crate::generic_deploy::{self, DriveStep, RealSteps};
use crate::gpt::GptError;
use crate::image::DEFAULT_MAX_IMAGE_BYTES;
use crate::logger::{
    self, format_bytes, TARGET_BOOT, TARGET_BOOTSTRAP, TARGET_CALLBACK, TARGET_CLEAN,
    TARGET_DEPLOY, TARGET_DISK, TARGET_ESP, TARGET_INSPECT, TARGET_NETWORK,
};
use crate::mbr::MbrError;
use crate::net::{self, NetError};
use crate::oem::{self, OemError};
use crate::partition_table::TableError;
use crate::probe;
use crate::report::InspectionReport;
use crate::target_disk::{self, DiskError, TargetDisk};

/// The wait between two `GET /bootstrap` polls (§9.2), and between two rounds of the
/// client's retries while the controller is unreachable.
const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Default `beskar7.timeout`. 30 minutes, matching the bearer token's
/// order-of-magnitude lifetime; on expiry the host is re-driven by the controller
/// (fresh nonce/token, §9.2).
const DEFAULT_RUN_BUDGET: Duration = Duration::from_secs(30 * 60);

/// Errors from a full inspector run. Variants carry only non-secret module errors
/// and fixed strings — never the token, user-data, or cmdline (§9).
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// Mounting a pseudo-filesystem the init needs (`/proc`, `/sys`, …) failed.
    #[error("mounting {target}")]
    Mount {
        /// The mountpoint.
        target: String,
        /// The mount errno.
        #[source]
        source: nix::errno::Errno,
    },
    /// Parsing the kernel cmdline failed (missing/invalid `beskar7.*`).
    #[error(transparent)]
    Cmdline(#[from] CmdlineError),
    /// Bringing up the provisioning network (NIC select / DHCP / netlink) failed.
    #[error(transparent)]
    Net(#[from] NetError),
    /// Selecting the target disk failed (none eligible or matching, or a bad pin).
    #[error(transparent)]
    Disk(#[from] DiskError),
    /// Building the callback client or submitting the report failed.
    #[error(transparent)]
    Client(#[from] ClientError),
    /// Phase 2 gave up waiting for the bootstrap user-data within `beskar7.timeout`.
    #[error("timed out waiting for bootstrap data")]
    BootstrapTimeout,
    /// Phase 2 aborted the bootstrap fetch on a non-retryable error (e.g. an
    /// expired/invalid bearer token — `401`/`403`). The host is re-driven by the
    /// controller with a fresh token (§9.2).
    #[error("bootstrap fetch aborted (not retryable): {0}")]
    BootstrapAborted(#[source] ClientError),
    /// Fetching the host's network data failed (§4.6), including a `409` refusal.
    /// Reported through provision-failed: the host must not install without it.
    #[error("network data fetch failed: {0}")]
    NetworkData(#[source] ClientError),
    /// Locating the EFI System Partition on the target disk failed.
    #[error(transparent)]
    Esp(#[from] EspError),
    /// Locating the `COS_OEM` partition on the target disk failed.
    #[error(transparent)]
    Oem(#[from] OemError),
    /// Placing or finding the `Generic` layout's config drive failed (v5 §9.5).
    #[error(transparent)]
    ConfigDrive(#[from] ConfigDriveError),
    /// A `Generic` step failed after the config drive was added; its reason names the drive (v5 §9.5 step 6).
    #[error("config drive step {step:?}: {source}")]
    ConfigDriveStep {
        /// The step that failed.
        step: DriveStep,
        /// What went wrong in it.
        #[source]
        source: Box<RunError>,
    },
    /// A deploy step (write/re-read/mount/inject/reboot) failed.
    #[error(transparent)]
    Deploy(#[from] DeployError),
    /// The cleaning run could not wipe every disk.
    #[error(transparent)]
    Clean(#[from] CleanError),
}

/// Run the inspector. With `dry_run`, performs **Phase 1 only** (mounts are
/// skipped, the report is submitted, and it returns `Ok` without fetching
/// bootstrap data, writing any disk, or rebooting) — the CI / report-only mode
/// (§9.0). Otherwise it runs both phases and, on success, **does not return** (the
/// host reboots in [`deploy::reboot_now`]). In clean mode it runs [`run_clean`]
/// instead, which powers the host off on success. In inspect mode it runs Phase 1
/// only and powers the host off ([`after_probe`]).
pub fn run(dry_run: bool) -> Result<(), RunError> {
    // Taken first, so driver loading and DHCP count against `beskar7.timeout` too.
    let started = Instant::now();

    if !dry_run {
        mount_pseudo_filesystems()?;
        // Pin all current and future pages so the in-RAM secrets (token,
        // user-data) can never be paged to swap — making §9's swapless guarantee
        // a runtime invariant rather than a deployment assumption. Before the
        // cmdline parse, so the token is never held in unlocked memory.
        // Best-effort: a host without CAP_IPC_LOCK falls back to the
        // swapless-ramdisk assumption.
        lock_memory();
        logger::use_active_consoles();
    }

    let params = BootParams::from_proc_cmdline()?;
    logger::set_debug(params.debug);
    log::debug!(target: TARGET_BOOT, "debug logging on (beskar7.debug)");

    let mut boot_iface = None;
    if !dry_run {
        // Load the curated storage/network/fs drivers so /sys/block and
        // /sys/class/net are populated before probing, and ext4 is available for
        // the COS_OEM mount (D-012). Best-effort; must run after /proc,/sys,/dev
        // are mounted and before the probe reads /sys. It takes BOOTIF so its
        // settle wait holds out for the NIC that PXE-booted, not just any NIC.
        crate::modules::load_drivers(params.bootif.as_deref());
        // Bring up the provisioning NIC (DHCP) so the callback is reachable — the
        // NIC driver was loaded above, but the link is down and unaddressed, and
        // kernel ip=dhcp can't help with a module loaded post-boot (D-013). Needs
        // the cmdline (for BOOTIF), so it runs after the parse and before probe.
        let net = match net::bring_up_provisioning_network(&params) {
            Ok(net) => net,
            Err(e) => {
                log::error!(target: TARGET_NETWORK, "not up: {e}");
                return fail_before_report(&params, dry_run, e.into());
            }
        };
        log::info!(
            target: TARGET_NETWORK,
            "up on {} ({}/{})",
            net.iface,
            net.ip,
            net.prefix_len
        );
        // Write DHCP-provided DNS (option 6) so a hostname beskar7.api resolves.
        // Best-effort: an IP-literal beskar7.api (the recommended form, §8.2) needs
        // no resolver, so a write failure must not abort provisioning.
        if let Err(e) = net::write_resolv_conf(&net.dns) {
            log::warn!(target: TARGET_NETWORK, "could not write /etc/resolv.conf: {e}");
        }
        boot_iface = Some(net.iface);
    }

    if params.mode == BootMode::Clean {
        return run_clean(&params, dry_run);
    }

    // ── Phase 1: enroll & inspect (always) ──────────────────────────────────
    log::info!(target: TARGET_INSPECT, "probing hardware");
    let mut report = probe::collect();
    log_probe_summary(&report);
    // Select the target disk now so the choice (or its absence) is logged during
    // enrollment; it is only *required* for Phase 2. min_bytes is 0 here — the
    // image size is unknown until the stream, and deploy caps the write at the
    // disk's capacity (§8.1).
    let target = target_disk::select(&params.disk, &report.disks, 0);
    match &target {
        Ok(t) => log::info!(
            target: TARGET_DISK,
            "target {} ({})",
            t.dev_path(),
            format_bytes(t.size_bytes)
        ),
        Err(e) => log::warn!(target: TARGET_DISK, "no target disk yet: {e}"),
    }
    if let Some(iface) = &boot_iface {
        report.set_boot_nic(iface);
    }
    if let Ok(t) = &target {
        report.set_target_disk(&t.dev_path());
    }

    let client = match CallbackClient::new(&params) {
        Ok(client) => client,
        Err(e) => return fail_before_report(&params, dry_run, e.into()),
    };
    let host = LiveHost {
        params: &params,
        client,
        started,
    };
    after_probe(&params, dry_run, Probed { report, target }, &host)
}

/// Log what the probe found: a summary line, and per-device detail in debug.
/// The report holds hardware facts only, nothing secret.
fn log_probe_summary(report: &InspectionReport) {
    log::info!(
        target: TARGET_INSPECT,
        "{} {}: {} CPUs, {} memory modules, {} disks, {} NICs, {} PCI functions, {} boot",
        report.manufacturer,
        report.model,
        report.cpus.len(),
        report.memory.len(),
        report.disks.len(),
        report.nics.len(),
        report.pci_devices.len(),
        report.boot_mode_detected
    );
    for nic in &report.nics {
        log::debug!(
            target: TARGET_INSPECT,
            "nic {} {} driver={} speed={} ips=[{}]",
            nic.name,
            nic.mac_address,
            nic.driver,
            nic.speed,
            nic.ip_addresses.join(", ")
        );
    }
    for disk in &report.disks {
        log::debug!(
            target: TARGET_INSPECT,
            "disk {} {} {} GB {}",
            disk.name,
            disk.disk_type,
            disk.size_gb,
            disk.model
        );
    }
}

/// What the probe found: the report and the target disk choice.
struct Probed {
    report: InspectionReport,
    target: Result<TargetDisk, DiskError>,
}

/// Everything a run does after the probe that reaches outside the inspector: the
/// callbacks, the disk writes, the power actions and the clock. A trait so the
/// tests can record which of them each mode calls.
trait Host {
    fn submit_report(&self, report: &InspectionReport) -> Result<(), ClientError>;
    fn fetch_bootstrap(&self) -> Result<Vec<u8>, ClientError>;
    fn fetch_network_data(&self) -> Result<Option<Vec<u8>>, ClientError>;
    fn provision_failed(&self, reason: &'static str) -> Result<(), ClientError>;
    /// Returns the disk's UEFI boot entry number, when one was registered.
    fn deploy(
        &self,
        target: &TargetDisk,
        artifacts: &OemArtifacts<'_>,
    ) -> Result<Option<u16>, RunError>;
    fn provisioned(&self) -> Result<(), ClientError>;
    fn set_boot_next(&self, number: u16) -> Result<(), EfiBootError>;
    fn reboot(&self) -> DeployError;
    fn power_off(&self) -> DeployError;
    fn sleep(&self, d: Duration);
    /// Time since the start of the run.
    fn elapsed(&self) -> Duration;
}

/// The real [`Host`]: the callback client, the disk and the kernel.
struct LiveHost<'a> {
    params: &'a BootParams,
    client: CallbackClient,
    started: Instant,
}

impl Host for LiveHost<'_> {
    fn submit_report(&self, report: &InspectionReport) -> Result<(), ClientError> {
        self.client.submit_report(report)
    }
    fn fetch_bootstrap(&self) -> Result<Vec<u8>, ClientError> {
        self.client.fetch_bootstrap()
    }
    fn fetch_network_data(&self) -> Result<Option<Vec<u8>>, ClientError> {
        self.client.fetch_network_data()
    }
    fn provision_failed(&self, reason: &'static str) -> Result<(), ClientError> {
        self.client.provision_failed(reason)
    }
    fn deploy(
        &self,
        target: &TargetDisk,
        artifacts: &OemArtifacts<'_>,
    ) -> Result<Option<u16>, RunError> {
        run_deploy_steps(target, self.params, artifacts)
    }
    fn provisioned(&self) -> Result<(), ClientError> {
        self.client.provisioned()
    }
    fn set_boot_next(&self, number: u16) -> Result<(), EfiBootError> {
        efiboot::set_boot_next(number)
    }
    fn reboot(&self) -> DeployError {
        deploy::reboot_now()
    }
    fn power_off(&self) -> DeployError {
        deploy::power_off_now()
    }
    fn sleep(&self, d: Duration) {
        sleep(d)
    }
    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

/// A failure before any report could be sent. An inspect run still powers off
/// ([`end_inspect`]); the other modes hand it back to `main`, which parks.
fn fail_before_report(params: &BootParams, dry_run: bool, e: RunError) -> Result<(), RunError> {
    if params.mode != BootMode::Inspect {
        return Err(e);
    }
    end_inspect(Err(e), dry_run, deploy::power_off_now)
}

/// The run after the probe: an inspect run posts the report and powers off, a
/// provisioning run posts the report and, unless `dry_run`, deploys and hands off
/// ([`hand_off`]).
fn after_probe(
    params: &BootParams,
    dry_run: bool,
    probed: Probed,
    host: &impl Host,
) -> Result<(), RunError> {
    let Probed { report, target } = probed;
    let budget = params.timeout.unwrap_or(DEFAULT_RUN_BUDGET);

    if params.mode == BootMode::Inspect {
        let result =
            retry_within(host, budget, || host.submit_report(&report)).map_err(RunError::from);
        match &result {
            Ok(()) => log::info!(target: TARGET_INSPECT, "report accepted"),
            Err(e) => log::error!(target: TARGET_INSPECT, "report not accepted: {e}"),
        }
        return end_inspect(result, dry_run, || host.power_off());
    }

    log::info!(target: TARGET_INSPECT, "sending report");
    retry_within(host, budget, || host.submit_report(&report))?;
    log::info!(target: TARGET_INSPECT, "report accepted");

    if dry_run {
        log::info!(target: TARGET_BOOT, "--dry-run, stopping after Phase 1");
        return Ok(());
    }

    // ── Phase 2: provision (when bootstrap data is ready) ───────────────────
    // A missing target disk is fatal for provisioning. It is reported before the
    // bootstrap poll: no disk appears later (there is no hotplug window), and the
    // controller, which has the report, would otherwise wait out its deployment
    // timeout.
    let target = require_target(target, |reason| host.provision_failed(reason))?;
    log::info!(
        target: TARGET_BOOTSTRAP,
        "waiting for bootstrap data (polling every {}s, {}s left)",
        POLL_INTERVAL.as_secs(),
        budget.saturating_sub(host.elapsed()).as_secs()
    );
    let user_data = Zeroizing::new(poll_bootstrap(host, budget)?);
    log::info!(target: TARGET_BOOTSTRAP, "data received");

    // Fetched before the disk write, so a refusal never costs a wiped disk (§4.6).
    let fetched = retry_within(host, budget, || host.fetch_network_data());
    let network_data =
        require_network_data(fetched, |reason| host.provision_failed(reason))?.map(Zeroizing::new);
    match &network_data {
        Some(data) => log::info!(
            target: TARGET_BOOTSTRAP,
            "network data received ({} bytes)",
            data.len()
        ),
        None => log::info!(target: TARGET_BOOTSTRAP, "no network data for this host"),
    }
    log::info!(target: TARGET_DEPLOY, "provisioning {}", target.dev_path());

    let artifacts = OemArtifacts {
        user_data: &user_data,
        provider_id: &params.provider_id,
        network_data: network_data.as_ref().map(|data| data.as_slice()),
    };

    // The destructive deploy steps. A failure is reported to the controller
    // before the existing abort/halt, like a missing disk above.
    let boot_entry = match host.deploy(&target, &artifacts) {
        Ok(boot_entry) => boot_entry,
        Err(e) => {
            return Err(report_provision_failure(e, |reason| {
                host.provision_failed(reason)
            }))
        }
    };

    // Zero the join secret and the network data before handing control to the firmware (§9.1 step 6).
    // The provisioned callback below carries no secret, so it is safe to fire
    // after the secret is gone.
    drop(user_data);
    drop(network_data);

    // Tell the controller the deploy succeeded BEFORE rebooting (D-015): the host
    // is about to reboot into the target OS and never runs the inspector again, so
    // a silent reboot would leave the controller unable to confirm provisioning.
    // As critical as the inspection POST — a retries-exhausted failure propagates
    // (as RunError::Client) rather than rebooting silently, so the controller can
    // re-drive the host.
    host.provisioned()?;
    log::info!(target: TARGET_CALLBACK, "provisioned callback accepted");

    hand_off(params.handoff, boot_entry, host)
}

/// The §9.1 step 7 handoff after a `2xx` on `/provisioned`: reboot, or with
/// [`Handoff::PowerOff`] (v5.2) set `BootNext` to the disk's entry and power off, so
/// the controller starts the first boot. Returns only when the reboot or power-off fails.
fn hand_off(handoff: Handoff, boot_entry: Option<u16>, host: &impl Host) -> Result<(), RunError> {
    if handoff == Handoff::Reboot {
        log::info!(target: TARGET_BOOT, "provisioned, rebooting into the target OS");
        return Err(RunError::Deploy(host.reboot()));
    }

    set_boot_next(boot_entry, host);
    log::info!(
        target: TARGET_BOOT,
        "provisioned, powering off for the controller to start the target OS"
    );
    Err(RunError::Deploy(host.power_off()))
}

/// Point `BootNext` at the disk's entry. A failure is only logged: the entry in
/// `BootOrder` and the controller's `/boot` refusal still bring the host to the disk.
fn set_boot_next(boot_entry: Option<u16>, host: &impl Host) {
    let Some(number) = boot_entry else {
        log::info!(target: TARGET_ESP, "no UEFI boot entry for the disk, BootNext not set");
        return;
    };
    let Err(e) = host.set_boot_next(number) else {
        log::info!(target: TARGET_ESP, "BootNext set to Boot{number:04X}");
        return;
    };

    let cause = std::error::Error::source(&e)
        .map(|s| format!(": {s}"))
        .unwrap_or_default();
    log::warn!(
        target: TARGET_ESP,
        "warning: BootNext not set to Boot{number:04X} ({e}{cause}); powering off anyway"
    );
}

/// The cleaning run (v4.4 §9.3): wipe every eligible disk, report, power off.
/// With `dry_run` it only prints what it would wipe and contacts nobody.
fn run_clean(params: &BootParams, dry_run: bool) -> Result<(), RunError> {
    if dry_run {
        for (disk, ranges) in clean::plan() {
            match ranges {
                Ok(r) => log::info!(
                    target: TARGET_CLEAN,
                    "--dry-run, would wipe {} ({} ranges)",
                    disk.dev_path(),
                    r.len()
                ),
                Err(e) => log::info!(
                    target: TARGET_CLEAN,
                    "--dry-run, would fail on {}: {e}",
                    disk.dev_path()
                ),
            }
        }
        return Ok(());
    }

    let client = CallbackClient::new(params)?;
    log::info!(target: TARGET_CLEAN, "wiping every eligible disk");
    report_clean(
        clean::wipe_all_disks(),
        || client.cleaned(),
        |reason| client.clean_failed(reason),
    )?;
    log::info!(target: TARGET_CLEAN, "cleaned callback accepted, powering off");
    Err(RunError::Deploy(deploy::power_off_now()))
}

/// Run `call`, starting a new round of the client's retries every [`POLL_INTERVAL`]
/// while the controller is unreachable and the run is within `budget`. Any other
/// result, such as a `401`, ends it at once. A spent budget still allows one round.
fn retry_within<T>(
    host: &impl Host,
    budget: Duration,
    mut call: impl FnMut() -> Result<T, ClientError>,
) -> Result<T, ClientError> {
    loop {
        match call() {
            Err(ClientError::RetriesExhausted(last)) if can_wait(host, budget) => {
                log::warn!(
                    target: TARGET_CALLBACK,
                    "controller not reachable yet ({last}), next round in {}s",
                    POLL_INTERVAL.as_secs()
                );
                host.sleep(POLL_INTERVAL);
            }
            result => return result,
        }
    }
}

/// Whether the run is still within `budget` after one more [`POLL_INTERVAL`].
fn can_wait(host: &impl Host, budget: Duration) -> bool {
    host.elapsed() + POLL_INTERVAL < budget
}

/// End an inspect run (v4.5 §9.4): power off on success and on failure, so the
/// host is never left running. Only `--dry-run` hands `result` back instead.
fn end_inspect(
    result: Result<(), RunError>,
    dry_run: bool,
    power_off: impl FnOnce() -> DeployError,
) -> Result<(), RunError> {
    if dry_run {
        return result;
    }
    log::info!(target: TARGET_BOOT, "inspect run done, powering off");
    Err(RunError::Deploy(power_off()))
}

/// Report a wipe outcome: `/cleaned` only when every disk was wiped, otherwise
/// `/clean-failed` (best effort) and the failure, which parks PID 1 (§4.7, §4.8).
fn report_clean(
    wiped: Result<Vec<String>, CleanError>,
    cleaned: impl FnOnce() -> Result<(), ClientError>,
    clean_failed: impl FnOnce(&str) -> Result<(), ClientError>,
) -> Result<(), RunError> {
    let e = match wiped {
        Ok(disks) => {
            log::info!(target: TARGET_CLEAN, "wiped {}", disks.join(", "));
            return cleaned().map_err(RunError::from);
        }
        Err(e) => e,
    };
    log::error!(target: TARGET_CLEAN, "cleaning failed: {e}");
    let reason = e.reason();
    match clean_failed(&reason) {
        Ok(()) => log::info!(target: TARGET_CLEAN, "clean-failed callback accepted ({reason})"),
        Err(cb) => log::warn!(target: TARGET_CLEAN, "clean-failed callback did not land: {cb}"),
    }
    Err(RunError::Clean(e))
}

/// The target disk Phase 2 deploys to, or — when selection failed — the failure,
/// after reporting it through `provision_failed` ([`report_provision_failure`]).
fn require_target(
    target: Result<crate::target_disk::TargetDisk, DiskError>,
    provision_failed: impl FnOnce(&'static str) -> Result<(), ClientError>,
) -> Result<crate::target_disk::TargetDisk, RunError> {
    target.map_err(|e| report_provision_failure(e.into(), provision_failed))
}

/// The host's network data (`None` on a `404`), or the fetch failure after
/// reporting it through `provision_failed` ([`report_provision_failure`]).
fn require_network_data(
    fetched: Result<Option<Vec<u8>>, ClientError>,
    provision_failed: impl FnOnce(&'static str) -> Result<(), ClientError>,
) -> Result<Option<Vec<u8>>, RunError> {
    fetched.map_err(|e| report_provision_failure(RunError::NetworkData(e), provision_failed))
}

/// Report a Phase 2 failure through the provision-failed callback (D-015 v4.1),
/// then hand the failure back to propagate. The inspection report was accepted,
/// so the controller is waiting on this host; the callback lets it fail the
/// machine now instead of at its deployment timeout. Best-effort: a callback that
/// does not land (after its own retries, or a v4 controller's `404`) must NOT loop
/// or mask the failure — it is logged (non-secret) and the original error is
/// returned, which parks PID 1 so the controller still times the host out.
fn report_provision_failure(
    e: RunError,
    provision_failed: impl FnOnce(&'static str) -> Result<(), ClientError>,
) -> RunError {
    let reason = provision_failure_reason(&e);
    match provision_failed(reason) {
        Ok(()) => log::info!(
            target: TARGET_DEPLOY,
            "provision-failed callback accepted ({reason})"
        ),
        Err(cb) => log::warn!(
            target: TARGET_DEPLOY,
            "provision-failed callback did not land: {cb}"
        ),
    }
    e
}

/// Run the destructive deploy steps in order — write the digest-pinned image,
/// re-read the partition table, register the UEFI boot entry for the ESP, locate
/// `COS_OEM`, inject the per-host config — each gated by the one before (§9.1
/// step 5). With `beskar7.layout=generic` the config drive replaces `COS_OEM`
/// (v5 §9.5): it is added right after the write and discarded if a later step
/// fails ([`generic_deploy::deploy_generic`]). The ESP step runs first so that its failure leaves no join secret on
/// the disk. Returns the disk's UEFI boot entry number when one was registered, or
/// the first failing step's [`RunError`]; the caller reports it through
/// [`report_provision_failure`].
fn run_deploy_steps(
    target: &crate::target_disk::TargetDisk,
    params: &BootParams,
    artifacts: &OemArtifacts<'_>,
) -> Result<Option<u16>, RunError> {
    deploy::write_image(
        target,
        &params.target,
        &params.target_digest,
        DEFAULT_MAX_IMAGE_BYTES,
    )?;
    let ImageLayout::Generic { hostname } = &params.layout else {
        log::info!(target: TARGET_DEPLOY, "re-reading the partition table of {}", target.dev_path());
        deploy::reread_partition_table(target)?;
        let boot_entry = esp_step(target)?;
        let oem_partition = oem::find_oem_partition(target)?;
        log::info!(target: TARGET_DEPLOY, "writing the host config to COS_OEM");
        deploy::inject_oem_config(&oem_partition, artifacts)?;
        return Ok(boot_entry);
    };

    // Generic (v5 §9.5): the config drive takes COS_OEM's place. It is added before
    // the re-read so the kernel sees it, and discarded on any later failure.
    generic_deploy::deploy_generic(&RealSteps {
        target,
        hostname,
        artifacts,
    })
}

/// The ESP boot entry step shared by both layouts: it runs before any join secret
/// is written, so its failure leaves none on the disk. Returns the boot entry
/// number, or `None` when no entry was registered.
pub(crate) fn esp_step(target: &crate::target_disk::TargetDisk) -> Result<Option<u16>, RunError> {
    esp_boot_entry_step(
        std::path::Path::new(crate::probe::system::EFI_SYSFS_PATH).exists(),
        || esp::find_esp_partition(target),
        |esp| {
            for disk in esp::other_disks_with_guid(target, &esp.gpt.unique_guid) {
                log::warn!(
                    target: TARGET_ESP,
                    "/dev/{disk} also has a partition with the ESP's GUID {}; the firmware \
                     may boot either disk",
                    esp::guid_string(&esp.gpt.unique_guid)
                );
            }
            register_boot_entry(
                esp,
                |esp| {
                    let prepared = deploy::prepare_esp(esp)?;
                    log::info!(target: TARGET_ESP, "{}", esp_prepared_line(&prepared, esp));
                    Ok(())
                },
                efiboot::ensure_disk_boot_entry,
            )
        },
    )
}

/// The ESP step of [`run_deploy_steps`], over injected `find` (locate the ESP) and
/// `register` (check its loader, write the boot entry) so the skip policy is
/// unit-tested. On a legacy BIOS boot (`efi` false) there is no NVRAM to write, and
/// an image with no GPT or no ESP ([`EspError::is_absent`]) has nothing to point
/// an entry at: both log and skip with `None`. A GPT read error is returned (hard
/// failure), as is whatever `register` returns.
fn esp_boot_entry_step(
    efi: bool,
    find: impl FnOnce() -> Result<EspPartition, EspError>,
    register: impl FnOnce(&EspPartition) -> Result<Option<u16>, RunError>,
) -> Result<Option<u16>, RunError> {
    if !efi {
        log::info!(target: TARGET_ESP, "legacy BIOS boot, skipping the UEFI boot entry");
        return Ok(None);
    }
    match find() {
        Ok(esp) => register(&esp),
        Err(e) if e.is_absent() => {
            log::info!(target: TARGET_ESP, "{e}, skipping the UEFI boot entry");
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// Prepare the located ESP (`verify`: check its loader, write the marker and the
/// `startup.nsh` fallback), then register its UEFI boot entry (`ensure`), both
/// injected so the failure policy is unit-tested:
///   * a `verify` failure — no loader, or an I/O error mounting, reading or
///     writing the ESP — points at the image or the disk and is returned (hard
///     failure): a disk without the loader cannot boot under UEFI anyway. A full
///     or read-only ESP is not a failure: it only skips the optional fallback;
///   * an `ensure` failure — efivarfs mount, NVRAM read or write (boot order locked
///     in setup, NVRAM full, …) — is logged and the deploy carries on. The
///     `startup.nsh` fallback and the firmware's removable-media fallback can
///     still boot the disk, so the host is never worse off than without the entry.
///
/// Returns the entry number, or `None` when `ensure` left no entry in place.
fn register_boot_entry(
    esp: &EspPartition,
    verify: impl FnOnce(&EspPartition) -> Result<(), DeployError>,
    ensure: impl FnOnce(&EspPartition) -> Result<BootEntry, EfiBootError>,
) -> Result<Option<u16>, RunError> {
    verify(esp)?;
    let entry = ensure(esp);
    log::info!(target: TARGET_ESP, "{}", boot_entry_line(&entry, esp));

    Ok(match entry {
        Ok(entry) => Some(entry.number),
        Err(e) => e.entry_number(),
    })
}

/// The console line for [`register_boot_entry`]'s outcome, e.g. `UEFI boot entry
/// Boot0006 created for /dev/vda1 (BootOrder 0000,0001 -> 0000,0006,0001)`, or the
/// warning (with the underlying errno) when the NVRAM refused it.
fn boot_entry_line(result: &Result<BootEntry, EfiBootError>, esp: &EspPartition) -> String {
    let order = |o: &[u16]| {
        o.iter()
            .map(|n| format!("{n:04X}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    match result {
        Ok(entry) => format!(
            "UEFI boot entry Boot{:04X} {} for {} (BootOrder {} -> {})",
            entry.number,
            entry.outcome,
            esp.dev_path(),
            order(&entry.previous_order),
            order(&entry.boot_order)
        ),
        Err(e) => {
            let cause = std::error::Error::source(e)
                .map(|s| format!(": {s}"))
                .unwrap_or_default();
            let dev = esp.dev_path();
            if let Some(number) = e.entry_number() {
                return format!(
                    "warning: UEFI boot entry Boot{number:04X} in place for {dev}, but BootOrder \
                     not updated ({e}{cause})"
                );
            }
            format!(
                "warning: UEFI boot entry not registered ({e}{cause}); leaving the firmware's \
                 removable-media fallback to boot {dev}"
            )
        }
    }
}

/// The console line for [`deploy::prepare_esp`]'s outcome: the marker, and whether
/// our `startup.nsh` was written or the image's own left in place.
fn esp_prepared_line(prepared: &deploy::EspPrepared, esp: &EspPartition) -> String {
    let dev = esp.dev_path();
    let marker = &prepared.marker;
    match &prepared.startup_nsh {
        deploy::StartupNsh::Written { replaced: false } => {
            format!("ESP {dev} prepared: marker {marker}, startup.nsh fallback written")
        }
        deploy::StartupNsh::Written { replaced: true } => format!(
            "ESP {dev} prepared: marker {marker}, startup.nsh fallback written, replacing \
             ours from an earlier deploy"
        ),
        deploy::StartupNsh::LeftInPlace(path) => format!(
            "ESP {dev} prepared: the image's own {path} left in place, no startup.nsh \
             fallback or marker written"
        ),
        deploy::StartupNsh::NotWritten(cause) => format!(
            "warning: ESP {dev}: startup.nsh fallback not written ({cause}); the deploy \
             carries on without it"
        ),
    }
}

/// A short, secret-free reason string for the provision-failed callback, derived
/// from which Phase 2 step failed. The strings name the failing step only — never
/// the image bytes, the join secret, device names or paths, or status codes — so
/// they are safe to put on the wire and in a log (§9); the console line carries
/// the detail. The `/clean-failed` reason differs on purpose: it names the failed
/// disk and its errno ([`CleanError::reason`]), never a secret. `&'static str` because the controller uses the reason for
/// operator-facing diagnosis, not machine parsing.
fn provision_failure_reason(e: &RunError) -> &'static str {
    match e {
        RunError::Disk(d) => disk_error_reason(d),
        RunError::Deploy(d) => deploy_error_reason(d),
        // Opening or identity-checking the whole disk to read its GPT failed.
        RunError::Esp(EspError::Device(d)) => deploy_error_reason(d),
        // Reading or parsing the freshly-written GPT failed. (No GPT / no ESP is a
        // skip, not an error, so it never reaches here.)
        RunError::Esp(_) => "ESP GPT read failed",
        // find_oem_partition failed — the freshly-written image had no locatable
        // COS_OEM partition to inject into.
        RunError::Oem(_) => "COS_OEM partition not found",
        RunError::ConfigDrive(ConfigDriveError::Device(d)) => deploy_error_reason(d),
        RunError::ConfigDrive(ConfigDriveError::Table { source, .. }) => table_error_reason(source),
        RunError::ConfigDrive(_) => "config drive failed",
        RunError::ConfigDriveStep { step, source } => generic_deploy::step_reason(*step, source),
        RunError::NetworkData(ClientError::NetworkDataRefused) => "network data refused",
        RunError::NetworkData(_) => "network data fetch failed",
        // Only Disk/Deploy/Esp/Oem errors are reported, but keep the match total so a
        // future step cannot silently fall through without a reason.
        _ => "deploy failed",
    }
}

/// Map a [`DiskError`] (target-disk selection, §9.1 step 2) to its callback reason.
fn disk_error_reason(e: &DiskError) -> &'static str {
    match e {
        DiskError::NoEligibleDisk => "no eligible target disk",
        DiskError::NoMatchingDisk => "no disk matches the requirements",
        DiskError::InvalidRequirements(_) => "invalid target disk requirements",
        DiskError::PinNotFound { .. } => "pinned target disk not found",
        DiskError::PinNotBlockDevice { .. } => "pinned target disk is not a block device",
        DiskError::PinNotWholeDisk { .. } => "pinned target disk is a partition",
        DiskError::PinIneligible { .. } => "pinned target disk is ineligible",
        DiskError::PinLink { reason, .. } => link_error_reason(reason),
    }
}

/// The reason for a `/dev/disk/by-*` pin that does not name exactly one disk.
fn link_error_reason(e: &LinkError) -> &'static str {
    match e {
        LinkError::UnsupportedDirectory => "pinned target disk link is not supported",
        LinkError::Partition => "pinned target disk is a partition",
        LinkError::NoDisk => "pinned target disk not found",
        LinkError::SeveralDisks { .. } => "pinned target disk link matches several disks",
    }
}

/// The reason for a config drive partition table failure; each one names the config drive.
fn table_error_reason(e: &TableError) -> &'static str {
    match e {
        TableError::NoTable => "no partition table for the config drive",
        TableError::Gpt(GptError::NoSpace) | TableError::Mbr(MbrError::NoSpace) => {
            "no space for the config drive"
        }
        TableError::Mbr(MbrError::NoFreeSlot) => "no free MBR slot for the config drive",
        TableError::Mbr(MbrError::DiskTooLarge) => {
            "disk too large for the config drive on an MBR image"
        }
        _ => "config drive failed",
    }
}

/// Map a [`DeployError`] to its short, secret-free callback reason (§9). Groups the
/// step's variants: image fetch/digest, whole-disk write/identity, partition
/// re-read, the ESP loader check, and `COS_OEM` mount/inject.
fn deploy_error_reason(e: &DeployError) -> &'static str {
    use crate::image::ImageError;
    match e {
        DeployError::Image(ImageError::DigestMismatch { .. }) => "image digest mismatch",
        DeployError::Image(ImageError::InvalidDigestFormat) => "invalid image digest",
        DeployError::Image(ImageError::UnsupportedScheme) => "unsupported image URL scheme",
        DeployError::Image(ImageError::TooLarge { .. }) => "image too large",
        DeployError::Image(ImageError::InvalidReference) => "invalid OCI image reference",
        DeployError::Image(ImageError::UnsupportedImage(_)) => "unsupported OCI image",
        DeployError::Image(ImageError::RegistryAuth) => "image registry refused anonymous pull",
        DeployError::Image(ImageError::BlobSize { .. }) => "image blob size mismatch",
        DeployError::Image(
            ImageError::Http(_)
            | ImageError::Transport(_)
            | ImageError::Read(_)
            | ImageError::LocalAddress
            | ImageError::BadRedirect
            | ImageError::DownloadTimeout,
        ) => "image fetch failed",
        DeployError::Image(ImageError::Write(_)) | DeployError::Sync(_) => {
            "whole-disk write failed"
        }
        DeployError::OpenTarget { .. }
        | DeployError::NotABlockDevice { .. }
        | DeployError::Stat { .. }
        | DeployError::NoDeviceNumber { .. }
        | DeployError::DeviceIdentityMismatch { .. }
        | DeployError::BadDeviceNumber { .. } => "target disk error",
        DeployError::Reread { .. } => "partition re-read failed",
        DeployError::Mountpoint { part, .. }
        | DeployError::MakeNode { part, .. }
        | DeployError::Mount { part, .. }
        | DeployError::Unmount { part, .. } => match part {
            Part::Esp => "ESP loader check failed",
            Part::Oem => "COS_OEM inject failed",
            Part::ConfigDrive => "config drive failed",
        },
        DeployError::EspLoaderMissing { .. } | DeployError::EspLoaderCheck { .. } => {
            "ESP loader check failed"
        }
        DeployError::EspWrite { .. } => "ESP write failed",
        DeployError::ConfigDriveFormat(_) | DeployError::ConfigDriveWrite(_) => {
            "config drive failed"
        }
        DeployError::ConfigWrite(_)
        | DeployError::ProviderIdWrite(_)
        | DeployError::NetworkDataWrite(_) => "COS_OEM inject failed",
        // reboot_now's error never flows through run_deploy_steps (it runs after a
        // successful deploy), but keep the match total.
        DeployError::Reboot(_) => "deploy failed",
    }
}

/// `mlockall(MCL_CURRENT|MCL_FUTURE)` so no page — including the heap holding the
/// bearer token and the join secret — is ever swapped out (§9). Best-effort: on
/// failure (e.g. no `CAP_IPC_LOCK`) it warns and relies on the swapless-ramdisk
/// assumption, rather than aborting provisioning.
fn lock_memory() {
    use nix::sys::mman::{mlockall, MlockAllFlags};
    if let Err(e) = mlockall(MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE) {
        log::warn!(
            target: TARGET_BOOT,
            "mlockall failed ({e}); secret pages rely on the ramdisk being swapless (§9)"
        );
    }
}

/// The pseudo-filesystems the init mounts, with their flags. `/dev` (devtmpfs) and
/// `/run` (tmpfs) must allow device nodes — `/dev` for the kernel's device nodes,
/// `/run` for the private `COS_OEM` block node `deploy` `mknod`s — so they omit
/// `MS_NODEV`; the rest get `nodev,nosuid,noexec`. (`/run` keeping device nodes is
/// load-bearing for the deploy mount design — see the regression test.)
fn mount_specs() -> [(
    &'static str,
    &'static str,
    &'static str,
    nix::mount::MsFlags,
); 5] {
    use nix::mount::MsFlags;
    let hardened = MsFlags::MS_NODEV | MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC;
    let dev_ok = MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC;
    [
        ("proc", "/proc", "proc", hardened),
        ("sysfs", "/sys", "sysfs", hardened),
        ("devtmpfs", "/dev", "devtmpfs", dev_ok),
        ("tmpfs", "/run", "tmpfs", dev_ok),
        ("tmpfs", "/tmp", "tmpfs", hardened),
    ]
}

/// Mount the pseudo-filesystems ([`mount_specs`]). An already-mounted filesystem
/// (`EBUSY`, e.g. a kernel-auto-mounted devtmpfs) is tolerated.
fn mount_pseudo_filesystems() -> Result<(), RunError> {
    for (src, target, fstype, flags) in mount_specs() {
        mount_one(src, target, fstype, flags)?;
    }
    Ok(())
}

/// Mount one pseudo-filesystem, creating the mountpoint and tolerating `EBUSY`
/// (already mounted).
fn mount_one(
    src: &str,
    target: &str,
    fstype: &str,
    flags: nix::mount::MsFlags,
) -> Result<(), RunError> {
    let _ = std::fs::create_dir_all(target);
    match nix::mount::mount(Some(src), target, Some(fstype), flags, None::<&str>) {
        Ok(()) | Err(nix::errno::Errno::EBUSY) => Ok(()),
        Err(source) => Err(RunError::Mount {
            target: target.to_string(),
            source,
        }),
    }
}

/// The production sleeper (isolated so the tests' [`Host`] can fake it).
fn sleep(d: Duration) {
    std::thread::sleep(d);
}

/// Poll `GET /bootstrap` until it returns the user-data, a non-retryable error
/// aborts, or the run's `budget` is spent (§9.2). A not-ready result
/// (`404`/`5xx`/transient) sleeps [`POLL_INTERVAL`] and retries; an auth or
/// otherwise-fatal result aborts immediately. A spent budget still allows one poll.
fn poll_bootstrap(host: &impl Host, budget: Duration) -> Result<Vec<u8>, RunError> {
    loop {
        let e = match host.fetch_bootstrap() {
            Ok(data) => return Ok(data),
            Err(e) => e,
        };
        if classify_poll(&e) == PollVerdict::Abort {
            return Err(RunError::BootstrapAborted(e));
        }
        if !can_wait(host, budget) {
            return Err(RunError::BootstrapTimeout);
        }
        log::info!(
            target: TARGET_BOOTSTRAP,
            "not ready yet ({e}), next try in {}s ({}s left)",
            POLL_INTERVAL.as_secs(),
            budget.saturating_sub(host.elapsed()).as_secs()
        );
        host.sleep(POLL_INTERVAL);
    }
}

/// Whether a failed `GET /bootstrap` means "not ready yet, keep polling" or "stop".
#[derive(Debug, PartialEq, Eq)]
enum PollVerdict {
    /// The bootstrap data is not available yet (or a transient error) — retry.
    NotReady,
    /// A non-retryable failure (expired token, protocol/config error) — abort.
    Abort,
}

/// Classify a [`ClientError`] from the bootstrap poll. `404` and `5xx` are
/// "not ready" (the opaque 404 covers both not-ready and resolution failures,
/// §4.3); `401`/`403` and a too-large body are fatal; transient network errors
/// keep polling; configuration errors (CA/TLS/serialize) abort.
fn classify_poll(e: &ClientError) -> PollVerdict {
    match e {
        ClientError::Http(401) | ClientError::Http(403) => PollVerdict::Abort,
        ClientError::Http(404) => PollVerdict::NotReady,
        ClientError::Http(code) if (500..600).contains(code) => PollVerdict::NotReady,
        ClientError::Http(_) => PollVerdict::Abort,
        ClientError::BootstrapTooLarge => PollVerdict::Abort,
        // The client already retried transient failures internally; if one still
        // surfaced, keep polling — the controller may still be minting the secret.
        ClientError::RetriesExhausted(_) | ClientError::Transport(_) | ClientError::Body => {
            PollVerdict::NotReady
        }
        // CA decode/invalid/empty, TLS setup, serialize: deterministic config
        // errors that retrying cannot fix.
        _ => PollVerdict::Abort,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    #[test]
    fn config_drive_step_display_keeps_the_cause() {
        let failure = RunError::ConfigDriveStep {
            step: DriveStep::Format,
            source: Box::new(RunError::Deploy(DeployError::DeviceIdentityMismatch {
                path: "/dev/vda".into(),
                expected: "252:0".into(),
                found: "252:16".into(),
            })),
        };
        let line = failure.to_string();
        assert!(line.starts_with("config drive step Format: "), "{line}");
        assert!(
            line.contains("/dev/vda") && line.contains("252:16"),
            "{line}"
        );
    }

    #[test]
    fn classify_poll_retries_404_and_5xx() {
        assert_eq!(
            classify_poll(&ClientError::Http(404)),
            PollVerdict::NotReady
        );
        for code in [500, 502, 503, 504] {
            assert_eq!(
                classify_poll(&ClientError::Http(code)),
                PollVerdict::NotReady
            );
        }
        assert_eq!(
            classify_poll(&ClientError::Transport("reset".into())),
            PollVerdict::NotReady
        );
        assert_eq!(
            classify_poll(&ClientError::RetriesExhausted(Box::new(ClientError::Http(
                503
            )))),
            PollVerdict::NotReady
        );
    }

    #[test]
    fn classify_poll_aborts_on_auth_and_config_errors() {
        assert_eq!(classify_poll(&ClientError::Http(401)), PollVerdict::Abort);
        assert_eq!(classify_poll(&ClientError::Http(403)), PollVerdict::Abort);
        assert_eq!(classify_poll(&ClientError::Http(400)), PollVerdict::Abort);
        assert_eq!(
            classify_poll(&ClientError::BootstrapTooLarge),
            PollVerdict::Abort
        );
        assert_eq!(classify_poll(&ClientError::CaDecode), PollVerdict::Abort);
        assert_eq!(classify_poll(&ClientError::CaEmpty), PollVerdict::Abort);
    }

    #[test]
    fn poll_returns_data_once_ready() {
        let host = FakeHost {
            bootstrap_results: script((0..3).map(|_| Err(ClientError::Http(404)))),
            ..FakeHost::new(vec![])
        };
        let out = poll_bootstrap(&host, DEFAULT_RUN_BUDGET).expect("eventually ready");
        assert_eq!(out, USER_DATA);
        assert_eq!(host.calls(), [Call::FetchBootstrap; 4]); // 3 not-ready + 1 ready
        assert_eq!(host.elapsed(), CALL_TIME * 4 + POLL_INTERVAL * 3);
    }

    #[test]
    fn poll_aborts_immediately_on_auth_failure() {
        let host = FakeHost {
            bootstrap_results: script([Err(ClientError::Http(401))]),
            ..FakeHost::new(vec![])
        };
        let out = poll_bootstrap(&host, DEFAULT_RUN_BUDGET);
        assert!(matches!(out, Err(RunError::BootstrapAborted(_))));
        assert_eq!(host.calls(), [Call::FetchBootstrap]);
    }

    #[test]
    fn run_mount_allows_device_nodes_but_proc_does_not() {
        use nix::mount::MsFlags;
        let specs = mount_specs();
        let flags_of = |mp: &str| specs.iter().find(|(_, t, _, _)| *t == mp).unwrap().3;

        // /run MUST keep device nodes — deploy mknod's the private COS_OEM block
        // node there and mounts it; adding MS_NODEV would silently break injection.
        assert!(
            !flags_of("/run").contains(MsFlags::MS_NODEV),
            "/run must NOT be MS_NODEV (deploy mknod's a block node there)"
        );
        assert!(
            !flags_of("/dev").contains(MsFlags::MS_NODEV),
            "/dev needs nodes"
        );
        // The rest are fully hardened.
        for mp in ["/proc", "/sys", "/tmp"] {
            assert!(
                flags_of(mp).contains(MsFlags::MS_NODEV),
                "{mp} should be MS_NODEV"
            );
        }
        // nosuid,noexec everywhere.
        for (_, mp, _, flags) in specs {
            assert!(flags.contains(MsFlags::MS_NOSUID), "{mp} should be nosuid");
            assert!(flags.contains(MsFlags::MS_NOEXEC), "{mp} should be noexec");
        }
    }

    #[test]
    fn config_drive_failures_have_their_own_reasons() {
        use crate::config_drive::ConfigDriveError;
        let table = |source| {
            RunError::ConfigDrive(ConfigDriveError::Table {
                disk: "sda".into(),
                source,
            })
        };
        for (source, reason) in [
            (
                TableError::NoTable,
                "no partition table for the config drive",
            ),
            (
                TableError::Gpt(GptError::NoSpace),
                "no space for the config drive",
            ),
            (
                TableError::Mbr(MbrError::NoSpace),
                "no space for the config drive",
            ),
            (
                TableError::Mbr(MbrError::NoFreeSlot),
                "no free MBR slot for the config drive",
            ),
            (
                TableError::Mbr(MbrError::DiskTooLarge),
                "disk too large for the config drive on an MBR image",
            ),
            (
                TableError::Gpt(GptError::NoFreeEntry),
                "config drive failed",
            ),
            (TableError::Gpt(GptError::BadGpt), "config drive failed"),
        ] {
            assert_eq!(provision_failure_reason(&table(source)), reason);
            assert!(reason.contains("config drive"), "{reason}");
        }
        assert_eq!(
            provision_failure_reason(&RunError::ConfigDrive(ConfigDriveError::NotFound {
                disk: "sda".into()
            })),
            "config drive failed"
        );
        assert_eq!(
            provision_failure_reason(&RunError::Deploy(DeployError::ConfigDriveWrite(
                std::io::ErrorKind::Other.into()
            ))),
            "config drive failed"
        );
    }

    #[test]
    fn deploy_reason_names_the_failing_step_without_secrets() {
        use crate::image::ImageError;

        // Image-stage failures map to image-specific reasons.
        assert_eq!(
            deploy_error_reason(&DeployError::Image(ImageError::DigestMismatch {
                expected: "sha256:aa".into(),
                computed: "sha256:bb".into(),
            })),
            "image digest mismatch"
        );
        assert_eq!(
            deploy_error_reason(&DeployError::Image(ImageError::TooLarge { max_bytes: 1 })),
            "image too large"
        );
        assert_eq!(
            deploy_error_reason(&DeployError::Image(ImageError::Http(500))),
            "image fetch failed"
        );
        for (error, reason) in [
            (ImageError::InvalidReference, "invalid OCI image reference"),
            (
                ImageError::UnsupportedImage("chunks overlap"),
                "unsupported OCI image",
            ),
            (
                ImageError::RegistryAuth,
                "image registry refused anonymous pull",
            ),
            (
                ImageError::BlobSize {
                    expected: 2,
                    got: 1,
                },
                "image blob size mismatch",
            ),
        ] {
            assert_eq!(deploy_error_reason(&DeployError::Image(error)), reason);
        }
        // The whole-disk write (image write to the sink, or the flush).
        assert_eq!(
            deploy_error_reason(&DeployError::Sync(std::io::Error::other("x"))),
            "whole-disk write failed"
        );
        // Partition re-read.
        assert_eq!(
            deploy_error_reason(&DeployError::Reread {
                path: "/dev/sda".into(),
                source: nix::errno::Errno::EIO,
            }),
            "partition re-read failed"
        );
        // COS_OEM inject — the ConfigWrite source is an IO error only, never the
        // join secret, and the reason names the step, not the contents.
        assert_eq!(
            deploy_error_reason(&DeployError::ConfigWrite(std::io::Error::other("x"))),
            "COS_OEM inject failed"
        );

        // The ESP loader check has its own reason, distinct from COS_OEM.
        assert_eq!(
            deploy_error_reason(&DeployError::Mount {
                part: Part::Esp,
                dev: "/dev/sda1".into(),
                source: nix::errno::Errno::EIO,
            }),
            "ESP loader check failed"
        );
        assert_eq!(
            deploy_error_reason(&DeployError::Mount {
                part: Part::Oem,
                dev: "/dev/sda2".into(),
                source: nix::errno::Errno::ENODEV,
            }),
            "COS_OEM inject failed"
        );
        assert_eq!(
            deploy_error_reason(&DeployError::EspLoaderMissing {
                path: deploy::ESP_LOADER_PATH,
            }),
            "ESP loader check failed"
        );
        assert_eq!(
            deploy_error_reason(&DeployError::EspLoaderCheck {
                path: deploy::ESP_LOADER_PATH,
                source: std::io::Error::other("x"),
            }),
            "ESP loader check failed"
        );
        assert_eq!(
            provision_failure_reason(&RunError::Esp(EspError::BadGpt { disk: "sda".into() })),
            "ESP GPT read failed"
        );
        // A whole-disk open/identity failure while reading the GPT is a disk error.
        assert_eq!(
            provision_failure_reason(&RunError::Esp(EspError::Device(
                DeployError::NoDeviceNumber {
                    path: "/dev/sda".into(),
                }
            ))),
            "target disk error"
        );

        // The Oem (find-partition) error path has its own reason.
        assert_eq!(
            provision_failure_reason(&RunError::Oem(crate::oem::OemError::NotFound {
                disk: "nvme0n1".into(),
            })),
            "COS_OEM partition not found"
        );

        // Every reason is short and contains no obvious secret marker. (A static
        // smoke check — the real guarantee is that the strings are fixed literals.)
        for r in [
            deploy_error_reason(&DeployError::Sync(std::io::Error::other("x"))),
            provision_failure_reason(&RunError::Oem(crate::oem::OemError::NotFound {
                disk: "nvme0n1".into(),
            })),
        ] {
            assert!(r.len() < 64, "reason {r:?} should be short");
            assert!(!r.contains("Bearer"), "reason {r:?} must not name a token");
        }
    }

    // --- the ESP boot-entry step: skip when absent, fail hard otherwise --------

    fn located_esp() -> EspPartition {
        EspPartition {
            kname: "sda1".into(),
            dev_number: "8:1".into(),
            gpt: crate::esp::GptEsp {
                number: 1,
                unique_guid: [7; 16],
                first_lba: 2048,
                last_lba: 3071,
            },
        }
    }

    #[test]
    fn esp_step_skips_on_legacy_boot_without_looking_for_the_esp() {
        let got = esp_boot_entry_step(
            false,
            || panic!("legacy boot must not read the GPT"),
            |_| panic!("legacy boot must not register an entry"),
        );
        assert_eq!(got.unwrap(), None);
    }

    #[test]
    fn esp_step_skips_when_the_image_has_no_gpt_or_no_esp() {
        for absent in [
            EspError::NoGpt { disk: "sda".into() },
            EspError::NotFound { disk: "sda".into() },
        ] {
            let got = esp_boot_entry_step(
                true,
                || Err(absent),
                |_| panic!("no ESP, nothing to register"),
            );
            assert_eq!(got.unwrap(), None, "an absent ESP is a skip");
        }
    }

    #[test]
    fn esp_step_fails_hard_on_a_gpt_read_error() {
        let got = esp_boot_entry_step(
            true,
            || {
                Err(EspError::ReadGpt {
                    disk: "sda".into(),
                    source: std::io::Error::from_raw_os_error(nix::libc::EIO),
                })
            },
            |_| panic!("unreachable"),
        );
        let err = got.unwrap_err();
        assert_eq!(provision_failure_reason(&err), "ESP GPT read failed");
    }

    #[test]
    fn esp_step_fails_hard_on_an_io_error_on_a_located_esp() {
        // The ESP was found, but mounting it hit an I/O error: a bad disk.
        let got = esp_boot_entry_step(
            true,
            || Ok(located_esp()),
            |esp| {
                Err(RunError::Deploy(DeployError::Mount {
                    part: Part::Esp,
                    dev: esp.dev_path(),
                    source: nix::errno::Errno::EIO,
                }))
            },
        );
        let err = got.unwrap_err();
        assert_eq!(provision_failure_reason(&err), "ESP loader check failed");
    }

    fn boot_entry(outcome: efiboot::Outcome) -> BootEntry {
        BootEntry {
            number: 6,
            outcome,
            previous_order: vec![0, 1],
            boot_order: vec![0, 6, 1],
        }
    }

    #[test]
    fn a_refused_nvram_write_does_not_fail_the_deploy() {
        // Boot order locked in setup, NVRAM full, efivarfs missing: logged, and the
        // deploy carries on to COS_OEM — never worse than without the entry.
        for e in [
            EfiBootError::WriteVar {
                name: "Boot0001".into(),
                source: std::io::Error::from_raw_os_error(nix::libc::ENOSPC),
            },
            EfiBootError::Mount(nix::errno::Errno::ENODEV),
            EfiBootError::BadBootOrder,
        ] {
            let got = register_boot_entry(&located_esp(), |_| Ok(()), |_| Err(e));
            assert_eq!(
                got.unwrap(),
                None,
                "an NVRAM failure is not a deploy failure"
            );
        }
    }

    #[test]
    fn a_registered_entry_returns_its_number() {
        let got = register_boot_entry(
            &located_esp(),
            |_| Ok(()),
            |_| Ok(boot_entry(efiboot::Outcome::Reused)),
        );
        assert_eq!(got.unwrap(), Some(6));
    }

    #[test]
    fn a_refused_boot_order_still_returns_the_entry_for_boot_next() {
        let refused = || EfiBootError::WriteBootOrder {
            number: 6,
            source: std::io::Error::from_raw_os_error(nix::libc::EIO),
        };
        let got = register_boot_entry(&located_esp(), |_| Ok(()), |_| Err(refused()));
        assert_eq!(got.unwrap(), Some(6));

        let line = boot_entry_line(&Err(refused()), &located_esp());
        assert!(
            line.starts_with("warning: UEFI boot entry Boot0006 in place for /dev/sda1"),
            "{line}"
        );
    }

    #[test]
    fn a_located_esp_without_its_loader_still_fails_the_deploy() {
        let ensured = std::cell::Cell::new(false);
        let got = register_boot_entry(
            &located_esp(),
            |_| {
                Err(DeployError::EspLoaderMissing {
                    path: deploy::ESP_LOADER_PATH,
                })
            },
            |_| {
                ensured.set(true);
                Ok(boot_entry(efiboot::Outcome::Created))
            },
        );
        let err = got.unwrap_err();
        assert_eq!(provision_failure_reason(&err), "ESP loader check failed");
        assert!(
            !ensured.get(),
            "no NVRAM write for an ESP that failed the check"
        );
    }

    #[test]
    fn boot_entry_line_shows_the_order_before_and_after() {
        assert_eq!(
            boot_entry_line(&Ok(boot_entry(efiboot::Outcome::Replaced)), &located_esp()),
            "UEFI boot entry Boot0006 replaced for /dev/sda1 (BootOrder 0000,0001 -> 0000,0006,0001)"
        );
        let warning = boot_entry_line(
            &Err(EfiBootError::WriteVar {
                name: "BootOrder".into(),
                source: std::io::Error::from_raw_os_error(nix::libc::ENOSPC),
            }),
            &located_esp(),
        );
        assert!(
            warning.starts_with(
                "warning: UEFI boot entry not registered (writing UEFI variable BootOrder: "
            ),
            "{warning}"
        );
        assert!(
            warning.contains("removable-media fallback to boot /dev/sda1"),
            "{warning}"
        );
    }

    #[test]
    fn esp_step_registers_a_located_esp() {
        let mut seen = None;
        let got = esp_boot_entry_step(
            true,
            || Ok(located_esp()),
            |esp| {
                seen = Some(esp.kname.clone());
                Ok(Some(6))
            },
        )
        .unwrap();
        assert_eq!(seen.as_deref(), Some("sda1"));
        assert_eq!(got, Some(6));
    }

    // --- a missing target disk is reported, not left to time out -------------

    fn some_disk() -> crate::target_disk::TargetDisk {
        crate::target_disk::TargetDisk {
            kname: "nvme0n1".into(),
            size_bytes: 1 << 30,
            dev_number: "259:0".into(),
        }
    }

    // --- clean mode: /cleaned only when every disk was wiped ----------------------

    // --- after the probe: which calls each mode makes ------------------------------

    /// A call the run made to the [`Host`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Call {
        SubmitReport,
        FetchBootstrap,
        FetchNetworkData,
        ProvisionFailed,
        Deploy,
        Provisioned,
        SetBootNext(u16),
        Reboot,
        PowerOff,
    }

    /// The boot entry number the fake deploy registers.
    const DISK_BOOT_ENTRY: u16 = 0x0006;

    /// Each report, bootstrap and network data call costs this much on the fake clock,
    /// like the client's own retries.
    const CALL_TIME: Duration = Duration::from_secs(8);

    /// The user-data the fake controller serves.
    const USER_DATA: &[u8] = b"#cloud-config";

    /// The answers a [`FakeHost`] call gives, in order.
    type Script<T> = RefCell<VecDeque<Result<T, ClientError>>>;

    fn script<T>(results: impl IntoIterator<Item = Result<T, ClientError>>) -> Script<T> {
        RefCell::new(results.into_iter().collect())
    }

    /// A [`Host`] that records every call and answers the report, the bootstrap and
    /// the network data from their scripts (then a success). The deploy registers
    /// [`DISK_BOOT_ENTRY`] unless `boot_entry` says otherwise, and `BootNext` and
    /// `/provisioned` succeed unless told to fail. Its clock only moves on those three
    /// calls and sleeps.
    struct FakeHost {
        calls: RefCell<Vec<Call>>,
        report_results: Script<()>,
        bootstrap_results: Script<Vec<u8>>,
        network_data_results: Script<Option<Vec<u8>>>,
        boot_entry: Option<u16>,
        boot_next_fails: bool,
        provisioned_fails: bool,
        elapsed: Cell<Duration>,
    }

    impl FakeHost {
        fn new(report_results: Vec<Result<(), ClientError>>) -> Self {
            FakeHost {
                calls: RefCell::new(Vec::new()),
                report_results: script(report_results),
                bootstrap_results: script([]),
                network_data_results: script([]),
                boot_entry: Some(DISK_BOOT_ENTRY),
                boot_next_fails: false,
                provisioned_fails: false,
                elapsed: Cell::new(Duration::ZERO),
            }
        }

        fn record(&self, call: Call) {
            self.calls.borrow_mut().push(call);
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.borrow().clone()
        }

        fn advance(&self, d: Duration) {
            self.elapsed.set(self.elapsed.get() + d);
        }
    }

    impl Host for FakeHost {
        fn submit_report(&self, _: &InspectionReport) -> Result<(), ClientError> {
            self.record(Call::SubmitReport);
            self.advance(CALL_TIME);
            self.report_results
                .borrow_mut()
                .pop_front()
                .unwrap_or(Ok(()))
        }
        fn fetch_bootstrap(&self) -> Result<Vec<u8>, ClientError> {
            self.record(Call::FetchBootstrap);
            self.advance(CALL_TIME);
            self.bootstrap_results
                .borrow_mut()
                .pop_front()
                .unwrap_or(Ok(USER_DATA.to_vec()))
        }
        fn fetch_network_data(&self) -> Result<Option<Vec<u8>>, ClientError> {
            self.record(Call::FetchNetworkData);
            self.advance(CALL_TIME);
            self.network_data_results
                .borrow_mut()
                .pop_front()
                .unwrap_or(Ok(None))
        }
        fn provision_failed(&self, _: &'static str) -> Result<(), ClientError> {
            self.record(Call::ProvisionFailed);
            Ok(())
        }
        fn deploy(&self, _: &TargetDisk, _: &OemArtifacts<'_>) -> Result<Option<u16>, RunError> {
            self.record(Call::Deploy);
            Ok(self.boot_entry)
        }
        fn provisioned(&self) -> Result<(), ClientError> {
            self.record(Call::Provisioned);
            if self.provisioned_fails {
                return Err(ClientError::Http(401));
            }
            Ok(())
        }
        fn set_boot_next(&self, number: u16) -> Result<(), EfiBootError> {
            self.record(Call::SetBootNext(number));
            if self.boot_next_fails {
                return Err(EfiBootError::Mount(nix::errno::Errno::ENODEV));
            }
            Ok(())
        }
        fn reboot(&self) -> DeployError {
            self.record(Call::Reboot);
            DeployError::Reboot(nix::errno::Errno::EPERM)
        }
        fn power_off(&self) -> DeployError {
            self.record(Call::PowerOff);
            DeployError::Reboot(nix::errno::Errno::EPERM)
        }
        fn sleep(&self, d: Duration) {
            self.advance(d);
        }
        fn elapsed(&self) -> Duration {
            self.elapsed.get()
        }
    }

    const DIGEST: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// Boot params for `mode` (`""` for a provisioning boot), plus `extra` keys.
    fn params(mode: &str, extra: &str) -> BootParams {
        let mode = if mode.is_empty() {
            String::new()
        } else {
            format!("beskar7.mode={mode}")
        };
        BootParams::parse(&format!(
            "beskar7.api=https://h:8082 beskar7.namespace=ns beskar7.host=h beskar7.token=tok \
             beskar7.target=https://t beskar7.target-digest={DIGEST} beskar7.provider-id=b7://ns/h \
             beskar7.ca=Zm9v {mode} {extra}"
        ))
        .expect("valid cmdline")
    }

    fn probed() -> Probed {
        Probed {
            report: serde_json::from_str(
                r#"{"manufacturer":"","model":"","serialNumber":"","cpus":[],"memory":[],
                    "disks":[],"nics":[],"bootModeDetected":"UEFI","firmwareVersion":"",
                    "pciDevices":[]}"#,
            )
            .expect("valid report"),
            target: Ok(some_disk()),
        }
    }

    fn unreachable<T>() -> Result<T, ClientError> {
        Err(ClientError::RetriesExhausted(Box::new(ClientError::Http(
            503,
        ))))
    }

    #[test]
    fn an_inspect_run_sends_the_report_and_powers_off_and_nothing_else() {
        let host = FakeHost::new(vec![]);
        let result = after_probe(&params("inspect", ""), false, probed(), &host);
        assert!(matches!(
            result,
            Err(RunError::Deploy(DeployError::Reboot(_)))
        ));
        assert_eq!(host.calls(), [Call::SubmitReport, Call::PowerOff]);
    }

    #[test]
    fn a_provisioning_run_goes_on_to_deploy_and_reboot() {
        // The contrast to the inspect run: the same fake sees every step here.
        let host = FakeHost::new(vec![]);
        let result = after_probe(&params("", ""), false, probed(), &host);
        assert!(matches!(
            result,
            Err(RunError::Deploy(DeployError::Reboot(_)))
        ));
        assert_eq!(
            host.calls(),
            [
                Call::SubmitReport,
                Call::FetchBootstrap,
                Call::FetchNetworkData,
                Call::Deploy,
                Call::Provisioned,
                Call::Reboot,
            ]
        );
    }

    /// The calls of a provisioning run up to and including `/provisioned`.
    const PROVISION_CALLS: [Call; 5] = [
        Call::SubmitReport,
        Call::FetchBootstrap,
        Call::FetchNetworkData,
        Call::Deploy,
        Call::Provisioned,
    ];

    /// The power-off handoff cmdline parameter.
    const HANDOFF_POWER_OFF: &str = "beskar7.handoff=power-off";

    #[test]
    fn a_power_off_handoff_sets_boot_next_and_powers_off_instead_of_rebooting() {
        let host = FakeHost::new(vec![]);
        let result = after_probe(&params("", HANDOFF_POWER_OFF), false, probed(), &host);
        assert!(matches!(
            result,
            Err(RunError::Deploy(DeployError::Reboot(_)))
        ));
        let mut want = PROVISION_CALLS.to_vec();
        want.extend([Call::SetBootNext(DISK_BOOT_ENTRY), Call::PowerOff]);
        assert_eq!(host.calls(), want);
    }

    #[test]
    fn a_failed_boot_next_write_still_powers_off() {
        let host = FakeHost {
            boot_next_fails: true,
            ..FakeHost::new(vec![])
        };
        after_probe(&params("", HANDOFF_POWER_OFF), false, probed(), &host).unwrap_err();
        let mut want = PROVISION_CALLS.to_vec();
        want.extend([Call::SetBootNext(DISK_BOOT_ENTRY), Call::PowerOff]);
        assert_eq!(host.calls(), want);
    }

    #[test]
    fn without_a_disk_boot_entry_the_handoff_powers_off_without_boot_next() {
        let host = FakeHost {
            boot_entry: None,
            ..FakeHost::new(vec![])
        };
        after_probe(&params("", HANDOFF_POWER_OFF), false, probed(), &host).unwrap_err();
        let mut want = PROVISION_CALLS.to_vec();
        want.push(Call::PowerOff);
        assert_eq!(host.calls(), want);
    }

    #[test]
    fn a_run_without_a_matching_disk_reports_then_fails_and_never_asks_for_bootstrap() {
        let host = FakeHost::new(vec![]);
        let probed = Probed {
            target: Err(DiskError::NoMatchingDisk),
            ..probed()
        };
        let result = after_probe(&params("", ""), false, probed, &host);
        assert!(matches!(
            result,
            Err(RunError::Disk(DiskError::NoMatchingDisk))
        ));
        assert_eq!(host.calls(), [Call::SubmitReport, Call::ProvisionFailed]);
    }

    #[test]
    fn a_failed_provisioned_report_parks_without_boot_next_or_power_off() {
        for extra in ["", HANDOFF_POWER_OFF] {
            let host = FakeHost {
                provisioned_fails: true,
                ..FakeHost::new(vec![])
            };
            let result = after_probe(&params("", extra), false, probed(), &host);
            assert!(
                matches!(result, Err(RunError::Client(ClientError::Http(401)))),
                "{extra}: {result:?}"
            );
            assert_eq!(host.calls(), PROVISION_CALLS, "{extra}");
        }
    }

    #[test]
    fn a_failed_inspect_report_still_powers_off() {
        // beskar7.debug changes nothing: there is no debug shell to keep the host up for.
        for extra in ["", "beskar7.debug=true"] {
            let host = FakeHost::new(vec![Err(ClientError::Http(401))]);
            after_probe(&params("inspect", extra), false, probed(), &host).unwrap_err();
            assert_eq!(
                host.calls(),
                [Call::SubmitReport, Call::PowerOff],
                "{extra}"
            );
        }
    }

    #[test]
    fn a_dry_run_inspect_sends_the_report_and_stays_up() {
        let host = FakeHost::new(vec![]);
        after_probe(&params("inspect", ""), true, probed(), &host).expect("dry run ok");
        assert_eq!(host.calls(), [Call::SubmitReport]);

        let host = FakeHost::new(vec![Err(ClientError::Http(401))]);
        let result = after_probe(&params("inspect", ""), true, probed(), &host);
        assert!(matches!(
            result,
            Err(RunError::Client(ClientError::Http(401)))
        ));
        assert_eq!(host.calls(), [Call::SubmitReport]);
    }

    #[test]
    fn an_inspect_report_is_retried_while_the_controller_is_down() {
        let host = FakeHost::new(vec![unreachable(), unreachable()]);
        after_probe(&params("inspect", ""), false, probed(), &host).unwrap_err();
        assert_eq!(
            host.calls(),
            [
                Call::SubmitReport,
                Call::SubmitReport,
                Call::SubmitReport,
                Call::PowerOff,
            ]
        );
    }

    #[test]
    fn inspect_report_retries_stop_at_the_timeout() {
        // 60 s budget, 8 s per try plus 5 s between tries: tries start at 0, 13, 26, 39 and 52.
        let host = FakeHost::new((0..10).map(|_| unreachable()).collect());
        let result = after_probe(
            &params("inspect", "beskar7.timeout=60"),
            true,
            probed(),
            &host,
        );
        assert!(matches!(
            result,
            Err(RunError::Client(ClientError::RetriesExhausted(_)))
        ));
        assert_eq!(host.calls(), [Call::SubmitReport; 5]);
        assert!(host.elapsed.get() <= Duration::from_secs(60));
    }

    #[test]
    fn an_unauthorized_inspect_report_is_not_retried() {
        let host = FakeHost::new(vec![Err(ClientError::Http(401)), Ok(())]);
        after_probe(&params("inspect", ""), true, probed(), &host).unwrap_err();
        assert_eq!(host.calls(), [Call::SubmitReport]);
    }

    // --- one beskar7.timeout budget for the whole run ------------------------------

    #[test]
    fn a_provisioning_report_is_retried_while_the_controller_is_down() {
        let host = FakeHost::new(vec![unreachable(), unreachable()]);
        after_probe(&params("", ""), false, probed(), &host).unwrap_err();
        let mut want = vec![Call::SubmitReport; 2];
        want.extend(PROVISION_CALLS);
        want.push(Call::Reboot);
        assert_eq!(host.calls(), want);
    }

    #[test]
    fn an_unauthorized_provisioning_report_is_not_retried() {
        let host = FakeHost::new(vec![Err(ClientError::Http(401))]);
        let result = after_probe(&params("", ""), false, probed(), &host);
        assert!(matches!(
            result,
            Err(RunError::Client(ClientError::Http(401)))
        ));
        assert_eq!(host.calls(), [Call::SubmitReport]);
    }

    #[test]
    fn network_data_is_retried_while_the_controller_is_down() {
        let host = FakeHost {
            network_data_results: script([unreachable(), unreachable()]),
            ..FakeHost::new(vec![])
        };
        after_probe(&params("", ""), false, probed(), &host).unwrap_err();
        assert_eq!(
            host.calls(),
            [
                Call::SubmitReport,
                Call::FetchBootstrap,
                Call::FetchNetworkData,
                Call::FetchNetworkData,
                Call::FetchNetworkData,
                Call::Deploy,
                Call::Provisioned,
                Call::Reboot,
            ]
        );
    }

    #[test]
    fn network_data_retries_stop_at_the_timeout_and_report_the_failure() {
        // Report and bootstrap end at 16 s, so the 60 s budget has rounds at 16, 29, 42 and 55.
        let host = FakeHost {
            network_data_results: script((0..10).map(|_| unreachable())),
            ..FakeHost::new(vec![])
        };
        let result = after_probe(&params("", "beskar7.timeout=60"), false, probed(), &host);
        assert!(matches!(
            result,
            Err(RunError::NetworkData(ClientError::RetriesExhausted(_)))
        ));
        let mut want = vec![Call::SubmitReport, Call::FetchBootstrap];
        want.extend([Call::FetchNetworkData; 4]);
        want.push(Call::ProvisionFailed);
        assert_eq!(host.calls(), want);
    }

    #[test]
    fn a_refused_network_data_is_not_retried() {
        let host = FakeHost {
            network_data_results: script([Err(ClientError::NetworkDataRefused)]),
            ..FakeHost::new(vec![])
        };
        after_probe(&params("", ""), false, probed(), &host).unwrap_err();
        assert_eq!(
            host.calls(),
            [
                Call::SubmitReport,
                Call::FetchBootstrap,
                Call::FetchNetworkData,
                Call::ProvisionFailed,
            ]
        );
    }

    #[test]
    fn the_report_the_poll_and_network_data_share_one_deadline() {
        // Calls start every 13 s after a failure and 8 s after a success: 0, 13, 21, 34, 42 and 55.
        let host = FakeHost {
            bootstrap_results: script([Err(ClientError::Http(404))]),
            network_data_results: script((0..10).map(|_| unreachable())),
            ..FakeHost::new(vec![unreachable()])
        };
        after_probe(&params("", "beskar7.timeout=60"), false, probed(), &host).unwrap_err();
        assert_eq!(
            host.calls(),
            [
                Call::SubmitReport,
                Call::SubmitReport,
                Call::FetchBootstrap,
                Call::FetchBootstrap,
                Call::FetchNetworkData,
                Call::FetchNetworkData,
                Call::ProvisionFailed,
            ]
        );
    }

    #[test]
    fn a_spent_budget_still_gives_each_call_one_round() {
        let host = FakeHost {
            elapsed: Cell::new(DEFAULT_RUN_BUDGET * 2),
            network_data_results: script([unreachable()]),
            ..FakeHost::new(vec![])
        };
        after_probe(&params("", ""), false, probed(), &host).unwrap_err();
        assert_eq!(
            host.calls(),
            [
                Call::SubmitReport,
                Call::FetchBootstrap,
                Call::FetchNetworkData,
                Call::ProvisionFailed,
            ]
        );
    }

    #[test]
    fn the_bootstrap_poll_stops_at_the_timeout() {
        // The report ends at 8 s, so the 60 s budget has polls at 8, 21, 34 and 47.
        let host = FakeHost {
            bootstrap_results: script((0..10).map(|_| Err(ClientError::Http(404)))),
            ..FakeHost::new(vec![])
        };
        let result = after_probe(&params("", "beskar7.timeout=60"), false, probed(), &host);
        assert!(matches!(result, Err(RunError::BootstrapTimeout)));
        let mut want = vec![Call::SubmitReport];
        want.extend([Call::FetchBootstrap; 4]);
        assert_eq!(host.calls(), want);
    }

    #[test]
    fn a_huge_timeout_does_not_panic() {
        let timeout = format!("beskar7.timeout={}", u64::MAX);
        for mode in ["", "inspect"] {
            let host = FakeHost::new(vec![unreachable()]);
            after_probe(&params(mode, &timeout), false, probed(), &host).unwrap_err();
            assert_eq!(host.calls()[..2], [Call::SubmitReport; 2], "{mode}");
        }
    }

    #[test]
    fn a_failure_before_the_report_ends_a_dry_run_inspect_without_power_off() {
        // Not dry run would power the real host off, so only the dry-run half is testable here.
        let e = || RunError::Client(ClientError::CaEmpty);
        let result = fail_before_report(&params("inspect", ""), true, e());
        assert!(matches!(
            result,
            Err(RunError::Client(ClientError::CaEmpty))
        ));
        let result = fail_before_report(&params("", ""), false, e());
        assert!(matches!(
            result,
            Err(RunError::Client(ClientError::CaEmpty))
        ));
    }

    #[test]
    fn a_full_wipe_reports_cleaned_only() {
        let cleaned = Cell::new(0u32);
        let out = report_clean(
            Ok(vec!["sda".into()]),
            || {
                cleaned.set(cleaned.get() + 1);
                Ok(())
            },
            |reason| panic!("reported clean-failed {reason:?} after a full wipe"),
        );
        assert!(out.is_ok());
        assert_eq!(cleaned.get(), 1);
    }

    #[test]
    fn a_failed_wipe_reports_clean_failed_and_never_cleaned() {
        for e in [
            CleanError::NoDisks,
            CleanError::Disks(vec!["/dev/sda: open: EBUSY".into()]),
            CleanError::Unwiped(vec!["/dev/sdb".into()]),
        ] {
            let expected = e.reason();
            let reported = std::cell::RefCell::new(Vec::new());
            let out = report_clean(
                Err(e),
                || panic!("reported cleaned after a failed wipe"),
                |reason| {
                    reported.borrow_mut().push(reason.to_string());
                    Ok(())
                },
            );
            assert!(matches!(out, Err(RunError::Clean(_))));
            assert_eq!(*reported.borrow(), vec![expected]);
        }
    }

    #[test]
    fn a_lost_clean_failed_callback_does_not_mask_the_failure() {
        let out = report_clean(
            Err(CleanError::NoDisks),
            || panic!("reported cleaned after a failed wipe"),
            |_| Err(ClientError::Http(404)),
        );
        assert!(matches!(out, Err(RunError::Clean(CleanError::NoDisks))));
    }

    #[test]
    fn a_refused_cleaned_callback_fails_the_run() {
        // No power-off: the run parks and the controller times the host out.
        let out = report_clean(
            Ok(vec!["sda".into()]),
            || Err(ClientError::Http(401)),
            |reason| panic!("reported clean-failed {reason:?} after a full wipe"),
        );
        assert!(out.is_err());
    }

    #[test]
    fn a_missing_target_disk_is_reported_then_returned() {
        // The inspection report was accepted, so the controller is waiting on this
        // host: without the callback the machine only fails at its deployment
        // timeout (20 minutes by default).
        let reported = std::cell::RefCell::new(Vec::new());
        let out = require_target(Err(DiskError::NoEligibleDisk), |reason| {
            reported.borrow_mut().push(reason);
            Ok(())
        });
        assert!(matches!(
            out,
            Err(RunError::Disk(DiskError::NoEligibleDisk))
        ));
        assert_eq!(*reported.borrow(), vec!["no eligible target disk"]);
    }

    #[test]
    fn an_unusable_pinned_disk_is_reported_too() {
        let reported = std::cell::RefCell::new(Vec::new());
        let out = require_target(
            Err(DiskError::PinNotWholeDisk {
                kname: "sda1".into(),
            }),
            |reason| {
                reported.borrow_mut().push(reason);
                Ok(())
            },
        );
        assert!(matches!(
            out,
            Err(RunError::Disk(DiskError::PinNotWholeDisk { .. }))
        ));
        assert_eq!(
            *reported.borrow(),
            vec!["pinned target disk is a partition"]
        );
    }

    #[test]
    fn a_selected_target_disk_reports_nothing() {
        let out = require_target(Ok(some_disk()), |reason| {
            panic!("reported {reason:?} for a usable disk")
        });
        assert_eq!(out.expect("the disk").kname, "nvme0n1");
    }

    #[test]
    fn a_failed_callback_does_not_mask_the_missing_disk() {
        // Best-effort, like the deploy-step funnel: a callback that does not land
        // (a v4 controller's 404, retries exhausted) leaves the original error.
        let calls = Cell::new(0u32);
        let out = require_target(Err(DiskError::NoEligibleDisk), |_| {
            calls.set(calls.get() + 1);
            Err(ClientError::Http(404))
        });
        assert!(matches!(
            out,
            Err(RunError::Disk(DiskError::NoEligibleDisk))
        ));
        assert_eq!(calls.get(), 1, "reported once, not retried here");
    }

    // --- network data: fetched before the disk write, a refusal fails the host --

    #[test]
    fn network_data_is_passed_through_without_a_report() {
        for fetched in [Some(b"network: {}\n".to_vec()), None] {
            let out = require_network_data(Ok(fetched.clone()), |reason| {
                panic!("reported {reason:?} for a good fetch")
            });
            assert_eq!(out.expect("the network data"), fetched);
        }
    }

    #[test]
    fn a_refused_network_data_is_reported_then_returned() {
        let reported = std::cell::RefCell::new(Vec::new());
        let out = require_network_data(Err(ClientError::NetworkDataRefused), |reason| {
            reported.borrow_mut().push(reason);
            Ok(())
        });
        assert!(matches!(
            out,
            Err(RunError::NetworkData(ClientError::NetworkDataRefused))
        ));
        assert_eq!(*reported.borrow(), vec!["network data refused"]);
    }

    #[test]
    fn an_unauthorized_network_data_fetch_aborts_the_deploy() {
        let reported = std::cell::RefCell::new(Vec::new());
        let out = require_network_data(Err(ClientError::Http(401)), |reason| {
            reported.borrow_mut().push(reason);
            Ok(())
        });
        assert!(matches!(
            out,
            Err(RunError::NetworkData(ClientError::Http(401)))
        ));
        assert_eq!(*reported.borrow(), vec!["network data fetch failed"]);
    }

    #[test]
    fn a_failed_network_data_fetch_is_reported_too() {
        let reported = std::cell::RefCell::new(Vec::new());
        let out = require_network_data(
            Err(ClientError::RetriesExhausted(Box::new(ClientError::Http(
                503,
            )))),
            |reason| {
                reported.borrow_mut().push(reason);
                Ok(())
            },
        );
        assert!(matches!(out, Err(RunError::NetworkData(_))));
        assert_eq!(*reported.borrow(), vec!["network data fetch failed"]);
    }

    #[test]
    fn a_network_data_write_failure_is_a_cos_oem_inject_failure() {
        assert_eq!(
            deploy_error_reason(&DeployError::NetworkDataWrite(std::io::Error::other("x"))),
            "COS_OEM inject failed"
        );
    }

    #[test]
    fn disk_reasons_name_the_cause_without_device_names() {
        use crate::disk_requirements::RequirementsError;
        use crate::target_disk::Ineligible;
        let pin_link = |reason| DiskError::PinLink {
            pin: "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4".into(),
            reason,
        };
        let cases = [
            (DiskError::NoEligibleDisk, "no eligible target disk"),
            (
                DiskError::NoMatchingDisk,
                "no disk matches the requirements",
            ),
            (
                DiskError::InvalidRequirements(RequirementsError::WithPin),
                "invalid target disk requirements",
            ),
            (
                DiskError::PinNotFound {
                    pin: "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4".into(),
                },
                "pinned target disk not found",
            ),
            (
                DiskError::PinNotBlockDevice {
                    kname: "ttyS0".into(),
                },
                "pinned target disk is not a block device",
            ),
            (
                DiskError::PinNotWholeDisk {
                    kname: "sda1".into(),
                },
                "pinned target disk is a partition",
            ),
            (
                DiskError::PinIneligible {
                    kname: "sdb".into(),
                    reason: Ineligible::Removable,
                },
                "pinned target disk is ineligible",
            ),
            (
                pin_link(LinkError::UnsupportedDirectory),
                "pinned target disk link is not supported",
            ),
            (
                pin_link(LinkError::Partition),
                "pinned target disk is a partition",
            ),
            (pin_link(LinkError::NoDisk), "pinned target disk not found"),
            (
                pin_link(LinkError::SeveralDisks {
                    knames: "sdb, ttyS0".into(),
                }),
                "pinned target disk link matches several disks",
            ),
        ];
        for (err, want) in cases {
            let got = provision_failure_reason(&RunError::Disk(err));
            assert_eq!(got, want);
            for name in ["wwn-0x5000c500a1b2c3d4", "ttyS0", "sda1", "sdb", "/dev/"] {
                assert!(!got.contains(name), "reason {got:?} names a device");
            }
        }
    }

    // --- the ESP preparation line and reason --------------------------------

    #[test]
    fn esp_prepared_line_says_whether_our_script_was_written() {
        let prepared = |startup_nsh| deploy::EspPrepared {
            marker: "0123456789abcdef".into(),
            startup_nsh,
        };
        assert_eq!(
            esp_prepared_line(
                &prepared(deploy::StartupNsh::Written { replaced: false }),
                &located_esp()
            ),
            "ESP /dev/sda1 prepared: marker 0123456789abcdef, startup.nsh fallback written"
        );
        assert_eq!(
            esp_prepared_line(
                &prepared(deploy::StartupNsh::Written { replaced: true }),
                &located_esp()
            ),
            "ESP /dev/sda1 prepared: marker 0123456789abcdef, startup.nsh fallback written, replacing ours from an earlier deploy"
        );
        assert_eq!(
            esp_prepared_line(
                &prepared(deploy::StartupNsh::LeftInPlace(r"\startup.nsh".into())),
                &located_esp()
            ),
            r"ESP /dev/sda1 prepared: the image's own \startup.nsh left in place, no startup.nsh fallback or marker written"
        );
        let skipped = esp_prepared_line(
            &prepared(deploy::StartupNsh::NotWritten(
                "No space left on device (os error 28)".into(),
            )),
            &located_esp(),
        );
        assert_eq!(
            skipped,
            "warning: ESP /dev/sda1: startup.nsh fallback not written (No space left on device (os error 28)); the deploy carries on without it"
        );
    }

    #[test]
    fn an_esp_write_failure_has_its_own_reason() {
        assert_eq!(
            deploy_error_reason(&DeployError::EspWrite {
                step: "writing the marker",
                source: std::io::Error::other("x"),
            }),
            "ESP write failed"
        );
    }
}
